"""A link between two networks ends (backlog 698; docs/design/federation.md, "Ending a link"): with one command, on the page, in Kiwi
Server and in the API. What it leaves on this side goes whole, also after a cut; the other side is told while the link is still there,
and says so until its own admin ends it there or the link is made again."""
import argparse
import base64
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import certs, cli, config, control as controlmod, controlsync, federation, leaving, linkinfo, machineagent, partmove, rotate, ui, uihtml, util, zone  # noqa: E402
from kiwiserver import roles as roles_mod  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402
from test_link_ca import Net, cut_at  # noqa: E402
import test_unsaved  # noqa: E402

import yaml  # noqa: E402

GROUPS = {"family": {"subnet": "10.9.3.0/24", "reach": ["nodes", "corp"]}, "guests": {"subnet": "10.9.4.0/24", "reach": ["corp"], "block": ["corp"]}}


def entry(n, **more):
    return dict({"endpoint": "192.0.2.%d" % n, "public_key": base64.b64encode(bytes([n] * 32)).decode(), "mesh": "10.%d.0.0/16" % (20 + n), "domain": "net%d" % n,
                 "dns": "10.%d.0.1" % (20 + n), "share": ["papaya"]}, **more)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestThisSide(Base):
    """A network with a master and a node, linked with `beet`, `corp` and `dill`."""

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16", "vpn-server": {"groups": GROUPS}}), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master()},
            "papaya": {"role": "node", "node": {"vpn_ip": "10.9.0.11", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}}}})
        self.path, self.far = self.f.path, os.path.join(self.tmp, "far")
        certs.ensure_ca(self.far, name_constraints=["net2"], key_type="ecdsa-p256")
        write(os.path.join(self.tmp, "secrets", "wg.conf"), "[Interface]\nAddress = 10.9.0.11/24\n")
        write(os.path.join(self.tmp, "federation.yaml"), federation.dump({
            "beet": entry(1), "corp": entry(2, ca=util.read_text(os.path.join(self.far, "kiwiCA.pem"))), "dill": entry(3)}))

    def cli(self, *args, answer=None):
        out, stdin = io.StringIO(), io.StringIO(answer or "")
        stdin.isatty = lambda: answer is not None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(sys, "stdin", stdin), \
                mock.patch("builtins.input", lambda q="": out.write(q) and answer):
            rc = cli.main(list(args))
        return rc, out.getvalue()

    def files(self):
        """{machine: its stack's files and settings as one text}, as the next apply brings them."""
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=self.path, roles_dir=None))
        r = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms)
        out = {}
        for h in fleet.hosts.values():
            files = r.bundle(h, r.prepare(h)).files
            out[h.name] = {k: v[0].decode("utf-8", "replace") if isinstance(v[0], bytes) else str(v[0]) for k, v in files.items()}
        return out

    def addresses(self):
        return federation.addresses(config.Fleet.load(self.path))

    def left(self):
        """What of corp is still anywhere in this network's files."""
        found = []
        for base, _d, names in os.walk(self.tmp):
            for n in names:
                p = os.path.join(base, n)
                if "/far" not in base and "/out" not in base and ("corp" in n or b"corp" in util.read_bytes(p)):
                    found.append(os.path.relpath(p, self.tmp))
        return sorted(found)

    def kept_of_corp(self):
        """What this network keeps by the name of corp beside federation.yaml."""
        ca = self.f.resolve_path("secrets/ca")
        write(os.path.join(ca, "linked", "corp", "web.pem"), "x")
        write(os.path.join(ca, "hosts", "papaya.home", "alias-corp.pem"), "x")
        write(os.path.join(ca, "hosts", "papaya.home", "alias-dill.pem"), "x")
        write(self.f.resolve_path("secrets/rotation.json"), json.dumps({"ca": {"begun": "2026-12-22", "skip": ["corp", "dill"]}}))

    def test_all_of_it_goes_and_the_other_links_stay_as_they_are(self):
        self.kept_of_corp()
        before, had = self.files(), self.addresses()
        self.assertIn("10.22.0.0/16", before["gate"]["km-vpn-server/start.sh"])
        self.assertTrue([k for k in before["papaya"] if k.startswith("kiwi/ca/linked-corp")])
        self.assertFalse(self.cli("link", self.path, "--end", "corp", "--yes")[0])
        self.assertEqual(sorted(federation.partners(self.tmp)), ["beet", "dill"])
        self.assertEqual(self.left(), [])
        self.assertFalse(leaving.waits(self.tmp))
        self.assertEqual(rotate.load(self.f)["ca"]["skip"], ["dill"])
        self.assertTrue(os.path.isfile(self.f.resolve_path("secrets/ca/hosts/papaya.home/alias-dill.pem")))
        after = self.files()
        for name, files in after.items():
            for rel, text in files.items():
                self.assertNotIn("10.22.", text, (name, rel))
                self.assertNotIn("net2", text, (name, rel))
        self.assertFalse([k for k in after["papaya"] if k.startswith("kiwi/ca/linked-")])
        # beet and dill come from the addresses they had: a web server that was not applied yet takes nobody for another one
        self.assertEqual(self.addresses(), {n: a for n, a in had.items() if n != "corp"})
        groups = yaml.safe_load(util.read_text(self.path))["defaults"]["master"]["vpn-server"]["groups"]
        self.assertEqual((groups["family"]["reach"], groups["guests"]["reach"], groups["guests"]["block"]), (["nodes"], [], []))

    def test_the_last_link_takes_the_whole_link_off_the_master(self):
        for n in ("beet", "corp", "dill"):
            self.assertFalse(self.cli("link", self.path, "--end", n, "--yes")[0])
        gate = self.files()["gate"]
        self.assertFalse([k for k in gate if "fed-" in k])
        self.assertNotIn("KIWI_FED", gate["km-vpn-server/start.sh"])
        self.assertNotIn("51822", "".join(gate.values()))

    def test_the_question_says_what_stops_and_a_no_changes_nothing(self):
        before = util.read_text(os.path.join(self.tmp, "federation.yaml"))
        rc, out = self.cli("link", self.path, "--end", "corp", answer="n")
        self.assertTrue(rc)
        self.assertIn("corp no longer reaches papaya.", out)
        self.assertIn("VPN groups that lose it: family, guests.", out)
        rc, out = self.cli("link", self.path, "--end", "corp", "--yes", "--dry-run")
        self.assertFalse(rc)
        self.assertIn("corp no longer reaches papaya.", out)
        self.assertTrue(self.cli("link", self.path, "--dry-run")[0])
        rc, out = self.cli("link", self.path, "--end", "corp")          # nobody to ask
        self.assertTrue(rc)
        self.assertIn("--yes", out)
        self.assertIn("no linked network called nobody (beet, corp, dill)", self.cli("link", self.path, "--end", "nobody", "--yes")[1])
        self.assertEqual(util.read_text(os.path.join(self.tmp, "federation.yaml")), before)
        self.assertFalse(self.cli("link", self.path, "--end", "corp", answer="y")[0])
        self.assertNotIn("corp", federation.partners(self.tmp))

    def test_with_a_control_node_it_ends_there_and_nothing_here(self):
        """Kiwi Server's End link… runs this command too, its question asked before (--yes)."""
        with open(os.path.join(HERE, "..", "gui", "kiwi-server-gui"), encoding="utf-8") as fh:
            gui = fh.read()
        self.assertIn('self.win.spawn(["link", self.win.doc.path, "--end", name, "--yes"]', gui)
        self.assertIn('"link-end": lambda name: self.end_link(name)', gui)
        asked = []

        class Api:
            def call(self, *what):
                asked.append(what)
                return 200, {"ended": "corp", "apply": ["gate", "papaya"]}
        with mock.patch.object(cli, "to_control_node", lambda *a: True), mock.patch.object(controlsync, "api_for", lambda *a, **k: (Api(), None)), \
                mock.patch.object(controlsync, "on_node", lambda d, f, do, said: said(do())), mock.patch.object(leaving, "end_link") as here:
            rc, out = self.cli("link", self.path, "--end", "corp", "--yes")
        self.assertFalse(rc)
        self.assertEqual((asked, here.called), ([("POST", "/api/federation/end", {"name": "corp"})], False))
        self.assertIn("apply %s gate papaya" % self.path, out)

    def test_a_cut_at_any_write_ends_it_whole_or_not_at_all(self):
        self.kept_of_corp()
        self.f.seed()
        whole = os.path.join(tempfile.mkdtemp(), "net")
        self.addCleanup(shutil.rmtree, os.path.dirname(whole), True)
        shutil.copytree(self.tmp, whole)
        n, ended = 0, 0
        while True:
            n += 1
            shutil.rmtree(self.tmp)
            shutil.copytree(whole, self.tmp)
            cut = cut_at(n)
            with cut:
                leaving.end_link(config.Fleet.load(self.path), "corp")
            begun = leaving.waits(self.tmp)
            cli.load(argparse.Namespace(fleet=self.path, roles_dir=None, cmd="list"))     # the next command
            if begun or "corp" not in federation.partners(self.tmp):
                ended += 1
                self.assertEqual(self.left(), [], "cut %d" % n)
            else:
                self.assertIn("corp", util.read_text(self.path))        # (not begun: as it was)
            self.assertFalse(leaving.waits(self.tmp), "cut %d" % n)
            if cut.state["n"] < n:
                break
        self.assertGreater(ended, 4)

    def test_nothing_is_finished_while_a_control_node_still_opens_its_files(self):
        """federation.yaml not decrypted yet: the note stays, or the network came back with the encrypted file and nobody ended it."""
        path, note = os.path.join(self.tmp, "federation.yaml"), self.f.resolve_path(leaving.NOTE)
        write(note, json.dumps({"network/corp": {}}))
        os.rename(path, path + ".kept")
        write(path + ".age", "x")
        leaving.finish(self.path)
        self.assertTrue(leaving.waits(self.tmp))
        os.rename(path + ".kept", path)
        leaving.finish(self.path)
        self.assertFalse(leaving.waits(self.tmp))
        self.assertEqual(sorted(federation.partners(self.tmp)), ["beet", "dill"])

    def test_linked_again_afterwards_nobody_gets_anothers_address(self):
        had = self.addresses()
        self.cli("link", self.path, "--end", "beet", "--yes")
        federation.write(self.tmp, "acorn", entry(5), now=self.addresses())
        now = self.addresses()
        self.assertEqual({n: now[n] for n in ("corp", "dill")}, {n: had[n] for n in ("corp", "dill")})
        self.assertEqual(len(set(now.values())), 3)
        federation.write(self.tmp, "beet", entry(1), now=now)
        self.assertEqual({n: a for n, a in self.addresses().items() if n != "beet"}, now)
        self.assertEqual(len(set(self.addresses().values())), 4)

    def test_a_layout_that_cannot_be_changed_in_place_is_written_anew(self):
        data = yaml.safe_load(util.read_text(self.path))
        write(self.path, "# mine\n" + yaml.safe_dump(data, default_flow_style=True))
        self.assertFalse(self.cli("link", self.path, "--end", "corp", "--yes")[0])
        self.assertEqual(federation.named_in(util.read_text(self.path), "corp"), [])

    def test_a_nodes_containers_ask_for_the_other_networks_names_from_its_first_apply_on(self):
        """The names of a linked network are in no records: Nextcloud found the other cloud only after a second apply, once the
        node's agent held a zone (lab, 29 Dec 2026)."""
        def servers(reports):
            fleet, roles, ms = cli.load(argparse.Namespace(fleet=self.path, roles_dir=None))
            r = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms)
            seen = []
            real = cli.baselinemod.Renderer.render
            with mock.patch.object(cli.baselinemod.Renderer, "render", lambda s, spec: seen.append(list(spec.name_servers)) or real(s, spec)), \
                    mock.patch.dict(os.environ, {zone.REPORTS: reports}):
                b = r.bundle(fleet.hosts["papaya"], r.prepare(fleet.hosts["papaya"]))
            return seen[-1], b.names_ask
        reports = os.path.join(self.tmp, "ram", "reports")
        first = servers(reports)
        self.assertEqual(first[1], "")                                  # (the machine itself: as before)
        write(os.path.join(reports, "papaya.txt"), "kiwi-engine agent 5\nkiwi-engine names %s\n" % ("ab" * 32))
        self.assertTrue(servers(reports)[0])
        self.assertEqual(first[0], servers(reports)[0])                 # (and no container restarts for the second one)
        os.remove(os.path.join(self.tmp, "federation.yaml"))
        os.remove(os.path.join(reports, "papaya.txt"))
        self.assertEqual(servers(reports), ([], ""))                    # without a linked network: as it was

    def test_an_app_that_moved_leaves_no_link_in_force_behind(self):
        """What the links fill in is the machines' and never the fleet file's: a move wrote it there, and with the last link ended the
        master would have kept its door open for that network."""
        data = yaml.safe_load(util.read_text(self.path))
        data["hosts"]["papaya"]["node"]["modules"] = ["paste", "reverse-proxy", "vpn-client"]
        data["hosts"]["lychee"] = {"role": "node", "node": {"vpn_ip": "10.9.0.12", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}}
        write(self.path, yaml.safe_dump(data))
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=self.path, roles_dir=None))
        self.assertIn("federation", fleet.hosts["papaya"].cfg["node"]["reverse-proxy"])
        moved = partmove.plan(fleet, roles, ms, "paste", "papaya", "lychee")["data"]
        partmove.write_fleet(fleet, moved)
        said = yaml.safe_load(util.read_text(self.path))
        self.assertIn("paste", said["hosts"]["lychee"]["node"]["modules"])
        self.assertNotIn("federation", str(said))
        self.assertIn("corp", config.Fleet.load(self.path).hosts["gate"].cfg["master"]["vpn-server"]["federation"])
        # written there by a release before this one
        said["hosts"]["gate"]["master"].setdefault("vpn-server", {})["federation"] = {"corp": entry(2)}
        said["hosts"]["papaya"]["node"]["reverse-proxy"] = {"public": False, "federation": {"names": {"web.papaya.home": {"allow": ["10.22.0.0/16"]}}}}
        write(self.path, yaml.safe_dump(said))
        os.remove(os.path.join(self.tmp, "federation.yaml"))
        hosts = config.Fleet.load(self.path).hosts
        self.assertNotIn("federation", hosts["gate"].cfg["master"]["vpn-server"])
        self.assertEqual(hosts["papaya"].cfg["node"]["reverse-proxy"], {"public": False})

    def test_no_change_is_written_from_the_filled_in_data(self):
        for name in ("cli.py", "partmove.py"):
            text = util.read_text(os.path.join(HERE, "..", "lib", "kiwiserver", name))
            self.assertNotRegex(text, r"(changed_data|chosen|swapped)\((fleet|f)\.raw\b")

    def test_a_block_that_is_a_word_or_a_machine_too_stays(self):
        text = yaml.safe_dump({"hosts": {"papaya": {}}, "defaults": {"master": {"vpn-server": {"groups": {
            "a": {"reach": ["Internet", "nodes"], "block": ["internet"]}, "b": {"reach": ["papaya"], "block": ["papaya", "corp"]}}}}}})
        at = ["defaults", "master", "vpn-server", "groups"]
        self.assertEqual(federation.named_in(text, "internet"), [(at + ["a", "reach"], ["nodes"])])
        self.assertEqual(federation.named_in(text, "papaya"), [(at + ["b", "reach"], [])])      # (it named the network: never opens the machine)
        self.assertEqual(federation.named_in(text, "corp"), [(at + ["b", "block"], ["papaya"])])

    def test_a_store_that_cannot_be_written_leaves_the_link_as_it_was(self):
        self.f.seed()

        def full():
            raise OSError(28, "No space left on device")
        with self.assertRaises(OSError):
            leaving.end_link(config.Fleet.load(self.path), "corp", full)
        self.assertFalse(leaving.waits(self.tmp))
        cli.load(argparse.Namespace(fleet=self.path, roles_dir=None, cmd="list"))
        self.assertIn("corp", federation.partners(self.tmp))


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class TestTheOtherSide(unittest.TestCase):
    """What a network does with the last words of a linked one: it keeps them and says them; nothing else."""

    def setUp(self):
        self.base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.one, self.two = Net(self.base, "one"), Net(self.base, "two")
        self.one.link(self.two)
        self.two.link(self.one)

    def said(self, **what):
        text = base64.b64encode(json.dumps(what).encode()).decode()
        (_name, got), = linkinfo.said(("link_info=two %s\n" % text).encode())
        linkinfo.keep(self.one.heard, "two", got, 1)
        return linkinfo.take(self.one.fleet, "two", linkinfo.heard(self.one.heard, "two"), 1_800_000_000)

    def test_it_is_kept_and_nothing_goes_by_itself(self):
        self.one.takes(self.two)
        before, files = self.one.entry(self.two), sorted(os.listdir(os.path.join(self.one.ca, "linked", "two")))
        self.assertEqual(self.said(ended=True), (["two ended the link"], []))
        self.assertEqual(self.said(ended=True), ([], []))               # once
        now = self.one.entry(self.two)
        self.assertRegex(now["ended"], r"^20\d\d-\d\d-\d\d$")
        self.assertEqual(dict(now, ended=None), before)
        self.assertEqual(sorted(os.listdir(os.path.join(self.one.ca, "linked", "two"))), files)

    def test_only_its_own_word_counts(self):
        for what in ({}, {"ended": "yes"}, {"ended": 1}, {"trusts": "a"}):
            self.said(**what)
            self.assertIsNone(self.one.entry(self.two)["ended"], what)

    def test_the_machines_get_nothing_new_from_it(self):
        def given():
            data = {"defaults": {"domain": "home"}, "hosts": {"gate": {"role": "master"}, "web": {"role": "node"}}}
            federation.inject(self.one.dir, data)
            return data
        before = given()
        self.said(ended=True)
        self.assertEqual(given(), before)

    def test_a_rotation_does_not_wait_for_it(self):
        rotate.ca(self.one.fleet, say=lambda *a: None)
        self.assertIn("two", self.one.waits())
        self.said(ended=True)
        shutil.rmtree(self.one.heard)                                   # its control node restarted since
        self.assertEqual(self.one.waits(), {})

    def test_linked_again_it_is_forgotten(self):
        self.said(ended=True)
        done, _refused = self.one.takes(self.two)                       # it says what a linked network says
        self.assertIn("two linked this network again", done)
        self.assertIsNone(self.one.entry(self.two)["ended"])
        self.said(ended=True)
        self.one.link(self.two)                                         # or its link file is taken again
        self.assertIsNone(self.one.entry(self.two)["ended"])


class TestTheLastWords(unittest.TestCase):
    """linkinfo.GOODBYE as a master runs it before the next stack goes on, with a stand-in for the container runtime."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.at = os.path.join(self.t, "km-vpn-server", "fed-link", "fed-link.json")
        self.rows = [{"name": "kiwi2", "at": "10.10.0.1", "mesh": "10.10.0.0/16", "tell": {"trusts": "a"}},
                     {"name": "corp", "at": "10.12.0.1", "mesh": "10.12.0.0/16", "tell": {"trusts": "b"}}]
        write(self.at, json.dumps(self.rows))
        write(os.path.join(self.t, "rt"), """#!/bin/bash
echo "$*" | head -n 1 | cut -c1-60 >> %(t)s/asked
case "$*" in
*-fed-link*) while [ "$1" != python3 ]; do shift; done; code=${3//\\/app\\/fed-link.json/%(at)s}; exec %(py)s -c "$code" ;;
*wg-fed*) printf 'A\\t10.10.0.0/16\\nB\\t10.12.0.0/16 0.0.0.0/0\\n'; printf 'A\\t%%s\\nB\\t%%s\\n' "$(cat %(t)s/shook)" 0 ;;
esac
""" % {"t": self.t, "py": sys.executable, "at": self.at.replace("/", "\\/")})
        os.chmod(os.path.join(self.t, "rt"), 0o755)
        write(os.path.join(self.t, "shook"), str(int(time.time()) - 60))

    def run_it(self, new, wait="0"):
        r = subprocess.run(["bash", "-euc", linkinfo.GOODBYE + 'link_goodbye "$1" km "$2"', "-", self.t, os.path.join(self.t, "rt")],
                           input="" if new is None else json.dumps(new), capture_output=True, text=True, env=dict(os.environ, KIWI_GOODBYE=wait))
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout, json.loads(util.read_text(self.at))

    def test_the_network_that_goes_is_told_and_no_other(self):
        said, now = self.run_it(self.rows[1:])
        self.assertIn("its master is told", said)
        self.assertEqual([(x["name"], x["tell"]) for x in now], [("kiwi2", {"ended": True}), ("corp", {"trusts": "b"})])
        self.assertEqual(os.stat(self.at).st_mode & 0o777, 0o644)       # (fed-link reads it as nobody)

    def test_the_last_one_too(self):
        _said, now = self.run_it(None)
        self.assertEqual([x["tell"] for x in now], [{"ended": True}] * 2)

    def test_nobody_waits_for_one_that_is_away_or_never_joined(self):
        began = time.monotonic()
        self.assertEqual(self.run_it(self.rows[:1], wait="30")[0], "")      # corp: no handshake ever
        write(os.path.join(self.t, "shook"), str(int(time.time()) - 600))
        self.assertEqual(self.run_it(self.rows[1:], wait="30")[0], "")
        self.assertLess(time.monotonic() - began, 20)

    def test_a_change_that_ends_no_link_tells_nobody(self):
        renamed = [dict(self.rows[0], name="kiwi-two", tell={})] + self.rows[1:]
        renumbered = [dict(self.rows[0], at="10.77.0.1", mesh="10.77.0.0/16", tell={})] + self.rows[1:]
        for new in (self.rows, renamed, renumbered):
            self.assertEqual(self.run_it(new), ("", self.rows))
        self.assertFalse(os.path.exists(self.at + ".new"))
        os.remove(self.at)
        r = subprocess.run(["bash", "-euc", linkinfo.GOODBYE + 'link_goodbye "$1" km /nowhere </dev/null', "-", self.t])
        self.assertEqual(r.returncode, 0)                               # (a machine without a link)

    def test_both_ways_to_a_machine_say_it_before_the_stack_goes_on(self):
        agent = machineagent.SCRIPT
        self.assertLess(agent.index('|| link_goodbye "$(of_stack'), agent.index('apply_pieces "$stack" apply "$1"'))
        self.assertIn(linkinfo.GOODBYE.strip("\n"), agent)
        write(os.path.join(self.t, "new", "stack.sh"), "KS_STACK_DIR=%s\nKS_STACK_PREFIX=km\nKS_STACK_RUNTIME=%s/rt\n" % (self.t, self.t))
        write(os.path.join(self.t, "new", "km-vpn-server", "fed-link", "fed-link.json"), json.dumps(self.rows[1:]))
        write(os.path.join(self.t, "new", "km-vpn-server", "start.sh"), "#!/bin/sh\n")
        write(os.path.join(self.t, "stack"), "#!/bin/bash\ngrep -c '\"ended\": true' %s > %s/told\n" % (self.at, self.t))
        os.chmod(os.path.join(self.t, "stack"), 0o755)
        part = agent[agent.index("whole() {"):agent.index("ssh_cert() {")]
        r = subprocess.run(["bash", "-c", 'eng=$1 stack=$1/stack\n' + part + 'run_pieces "$1/new" "" 0', "-", self.t],
                           capture_output=True, text=True, env=dict(os.environ, KIWI_GOODBYE="0"))
        self.assertEqual((r.returncode, util.read_text(os.path.join(self.t, "told"))), (0, "1\n"), r.stderr)


class TestTheRole(Base):
    def test_a_masters_role_says_it_first_and_a_nodes_never(self):
        f = self.fleet({"defaults": self.base_defaults(master={"mesh_subnet": "10.9.0.0/16"}), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master()}, "papaya": {"role": "node", "node": {"vpn_ip": "10.9.0.11", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}}}})
        write(os.path.join(self.tmp, "secrets", "wg.conf"), "[Interface]\nAddress = 10.9.0.11/24\n")
        write(os.path.join(self.tmp, "federation.yaml"), federation.dump({"beet": entry(1)}))
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        r = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms)
        gate, papaya = (r.script(fleet.hosts[n])[0] for n in ("gate", "papaya"))
        self.assertIn("ks_role_apply() {\n    ks_goodbye\n", gate)
        self.assertNotIn("goodbye", papaya)
        step = gate[gate.index("ks_goodbye() {"):gate.index("\n}\n", gate.index("ks_goodbye() {")) + 3]
        rows = {k: next(x for x in gate.splitlines() if x.startswith("KS_FILES[stack/km-vpn-server/%s]=" % k)) for k in ("fed-link/fed-link.json", "start.sh")}

        def says(step, *rows):
            got = subprocess.run(["bash", "-euc", "declare -A KS_FILES=(); KS_STACK_PREFIX=km KS_STACK_DIR=/d KS_STACK_RUNTIME=podman\n%s\n"
                                  'link_goodbye() { echo "$*"; cat; }\n%s\nks_goodbye' % ("\n".join(rows), step)], capture_output=True, text=True)
            self.assertEqual((got.returncode, got.stderr), (0, ""))
            return got.stdout
        whole = says(step, *rows.values())
        self.assertEqual(whole.splitlines()[0], "/d km podman")
        self.assertEqual([x["name"] for x in json.loads(whole.split("\n", 1)[1])], ["beet"])
        self.assertEqual(says(step, rows["start.sh"]), "/d km podman\n")             # (the last link went)
        self.assertEqual(says(step), "")                                             # (not read: nobody is told that a link ended)
        # the same script beside its files, as a machine's pieces bring it
        h = fleet.hosts["gate"]
        pieces = r.bundle(h, r.prepare(h))
        folded = roles_mod.render_script(h, roles["master"], "1", bundle=pieces, folder=True)
        folded = folded[0] if isinstance(folded, tuple) else folded
        beside = folded[folded.index("ks_goodbye() {"):folded.index("\n}\n", folded.index("ks_goodbye() {")) + 3]
        self.assertEqual(says("KS_BUNDLE_DIR=%s/nothing\n" % self.tmp + beside), "")
        for k, v in pieces.files.items():
            if "vpn-server/" in k:
                write(os.path.join(self.tmp, "pieces", k), v[0].decode() if isinstance(v[0], bytes) else v[0])
        self.assertEqual(says("KS_BUNDLE_DIR=%s/pieces\n" % self.tmp + beside), whole)


class TestTheControlNode(test_unsaved.Restarted):
    """Its page and its API, with the files encrypted on the disk as on a real one."""

    def setUp(self):
        super().setUp()
        self.restart()
        path = os.path.realpath(self.c.fleet_path)
        data = yaml.safe_load(util.read_text(path)) or {}
        role = next(iter({(h or {}).get("role") for h in data["hosts"].values()} - {None, "bare"}), "master")
        data.setdefault("defaults", {}).setdefault(role, {}).setdefault("vpn-server", {})["groups"] = {
            "family": {"subnet": "10.8.3.0/24", "reach": ["nodes", "corp"]}}
        util.write_text(path, yaml.safe_dump(data), 0o600)
        with open(os.path.join(self.c.fleet_dir, "federation.yaml"), "w") as fh:
            fh.write(federation.dump({"beet": entry(1), "corp": entry(2)}))
        self.c._keep_in_ram("federation.yaml")
        self.c._save()

    def test_it_ends_from_the_api_and_is_on_the_disk(self):
        self.assertEqual(self.call("POST", "/api/federation/end", {"name": "nobody"})[0], 404)
        self.assertEqual(self.call("POST", "/api/federation/end", {"name": "corp", "more": 1})[0], 400)
        row = self.call("GET", "/api/federation")[1]["corp"]
        self.assertEqual((row["ended"], row["end_ask"][0], row["end_ask"][2]), ("", "End the link with corp?", "End link"))
        self.assertIn("VPN groups that lose it: family.", row["end_ask"][1])
        status, out = self.call("POST", "/api/federation/end", {"name": "corp"})
        self.assertEqual((status, out["ended"]), (200, "corp"))
        self.assertIsInstance(out["apply"], list)
        self.assertFalse(leaving.waits(self.c.fleet_dir))
        self.assertIn("ended the link with another network", self.said())
        self.c.lock_store()                     # (what the disk has, both files)
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual(sorted(self.c.federation()), ["beet"])
        self.assertEqual(self.c.link_groups("corp"), [])

    def test_a_cut_between_the_two_files_is_finished_after_the_restart(self):
        real, done = util.settle, []

        def settle(tmp, to):
            if to.endswith(".yaml.age"):
                if done:
                    raise OSError("the power went")
                done.append(to)
            real(tmp, to)
        with mock.patch.object(util, "settle", settle), self.assertRaises((KiwiError, OSError)):
            self.c.end_link("corp")
        self.assertEqual(len(done), 1)
        shutil.rmtree(self.c.store.runtime())   # (what was in memory)
        for name in ("secrets", "fleet.yaml", "federation.yaml"):
            os.remove(os.path.join(self.c.fleet_dir, name))
        self.c = controlmod.Control(self.c.fleet_path, run_dir=os.path.join(self.tmp, "ram"), kiwi_cmd=["true"])
        self.c.look = lambda *a, **kw: None
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c.save_again()                     # (the loop's round, unless the login saved already)
        self.assertFalse(leaving.waits(self.c.fleet_dir))
        self.c.lock_store()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual((sorted(self.c.federation()), self.c.link_groups("corp")), (["beet"], []))

    def test_a_closed_store_says_so_to_a_controller_and_nothing_to_a_stranger(self):
        """The command `link` said "refused (role)" while the control node's secret store was closed (lab, 29 Dec 2026)."""
        with mock.patch.object(self.c, "locked", lambda: True), mock.patch.object(self.c, "role_of", lambda *a, **k: ""):
            status, out = self.call("GET", "/api/fleet/revision")
            self.assertEqual((status, out.get("error"), out.get("closed")), (403, "role", True))      # (an older app reads what it read)
            api = controlsync.Api(self.url)
            api.token = "tok"
            with mock.patch.object(self.c, "controller", lambda t: "pixel" if t == "tok" else None), mock.patch.object(controlsync, "logged_in", lambda: ""):
                status, out = api.call("GET", "/api/fleet/revision")
            self.assertEqual((status, out["error"]), (403, "its secret store is closed: open it first"))
            status, out = self.stranger("/api/fleet/revision")
            self.assertEqual(status, 401)
            self.assertNotIn("closed", out)
        with mock.patch.object(self.c, "role_of", lambda *a, **k: ""):  # an open one: it is the role
            status, out = self.call("GET", "/api/fleet/revision")
            self.assertEqual((status, out["error"], "closed" in out), (403, "role", False))

    def stranger(self, path):
        import urllib.error
        import urllib.request
        try:
            with urllib.request.urlopen(self.url + path) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()


for _n in dir(test_unsaved.Restarted):          # (its set-up alone: its tests run in test_unsaved)
    if _n.startswith("test_"):
        setattr(TestTheControlNode, _n, None)


class Ctx:
    tok, outside = "", None

    def act(self, do, *_a):
        verb, _c, rest = do.partition(":")
        return {"post": "/" + verb, "fields": {"name": rest.split(",") if "," in rest else rest}}

    def __getattr__(self, _n):
        return lambda *a, **k: None


class TestThePlace(unittest.TestCase):
    P = {"share": ["cloud.papaya", "lychee"], "mesh": "10.10.0.0/16", "domain": "internal", "from": ["10.10.3.0/24"],
         "groups": {"devices": "10.10.3.0/24"}}

    def test_the_question_names_what_stops_on_both_sides(self):
        def ask(p=None, **kw):
            return ui.link_end_ask("kiwi2", dict(self.P, **(p or {})), **kw)[1].split("\n")
        self.assertEqual(ask(theirs=["git.plum"], groups=["family"]), [
            "kiwi2 (devices) no longer reaches cloud.papaya, lychee.", "You no longer reach git.plum there.", "VPN groups that lose it: family."])
        self.assertEqual(ask({"share": []}, theirs=[]), ["Nothing is shared."])
        self.assertEqual(ask({"share": []}), ["What it shares with you is not known."])     # half made: it never answered
        self.assertEqual(ask({"share": [], "exit": ["family"]}, theirs=[])[1], "Your master is the exit again for family.")
        self.assertEqual(ask({"share": [], "exit": True}, theirs=[])[1], "Your master is the exit again.")
        self.assertEqual(ask({"share": [], "internet": True}, theirs=[])[1], "kiwi2 loses its exit through your master.")

    def test_it_is_behind_the_menu_of_the_network_and_no_button(self):
        place = ui.linked_networks({"kiwi2": self.P}, opened={"kiwi2": ["git.plum"]}, groups={"kiwi2": ["family"]})
        g = next(p for p in place["parts"] if p["kind"] == "sheet")["parts"][0]
        self.assertEqual([(e["label"], e["do"], e["apart"]) for e in g["menu"]], [("End link…", "link-end:kiwi2", True)])
        self.assertNotIn("End link…", json.dumps(g["rows"], ensure_ascii=False))
        page = str(uihtml.draw([g], Ctx()))
        self.assertIn('title="More for kiwi2"', page)
        self.assertIn('action="/link-end"', page)

    def test_the_other_network_ended_it(self):
        place = ui.linked_networks({"kiwi2": dict(self.P, ended="2026-12-29")})
        first = next(p for p in place["parts"] if p["kind"] == "sheet")["parts"][0]["rows"][0]
        self.assertEqual((first["title"], [b["do"] for b in first["buttons"]]), ("kiwi2 ended the link", ["link-end:kiwi2"]))
        self.assertTrue(first["buttons"][0]["ask"])

    def test_after_it_one_apply_names_the_machines(self):
        place = ui.linked_networks({}, ended="kiwi2", apply=["gate", "papaya"])
        said = place["parts"][0]["rows"][0]
        self.assertEqual((said["title"], said["sub"]), ("Link with kiwi2 ended", "gate, papaya: at next apply"))
        self.assertEqual([(b["label"], b["do"]) for b in said["buttons"]], [("Apply", "apply-these:gate,papaya")])
        page = str(uihtml.draw(place["parts"][:1], Ctx()))
        self.assertIn('name="name" value="gate"', page)
        self.assertIn('name="name" value="papaya"', page)


if __name__ == "__main__":
    unittest.main()
