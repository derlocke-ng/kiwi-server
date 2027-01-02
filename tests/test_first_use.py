"""A newcomer's first networks, as the first-run setup makes them from a person's answers (the first-use walk of
15 December 2026, backlog 113): one machine that does everything with its backups at an outside provider; two machines
at home; a machine on site and one at another place added later."""
import contextlib
import io
import os
import shutil
import tempfile
import unittest

from kiwi_test import own_network

import yaml

from kiwiserver import cli, config, recovery, roles as rolesmod, setup


def answers(*nodes, **more):
    a = {"admin_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7hOZ0k1mFqX4x0v0m3o0c0o0c0o0c0o0c0o0c0o0c0 t", "store": False,
         "master_where": "vps", "master_address": "203.0.113.7", "master_name": "sorbet", "exit": "direct",
         "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1",
         "nodes": [{"name": n, "preset": p, "address": "192.168.1.%d" % (20 + i)} for i, (n, p) in enumerate(nodes)]}
    a.update(more)
    return a


OUTSIDE = {"backup": "outside", "backup_url": "sftp://u12345.your-storagebox.de:23/kiwi", "backup_user": "u12345",
           "backup_password": "test-value"}


class FirstUse(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-first-use-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        own_network(self)

    def network(self, a):
        data, _made = setup.make(a, self.tmp)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        setup.write(self.path, data)
        return data

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(argv)) or 0
            except SystemExit as e:
                rc = e.code or 0
        return rc, out.getvalue() + err.getvalue()

    def valid(self):
        rc, said = self.run_cli("validate", self.path)
        self.assertEqual(rc, 0, said)
        self.assertNotIn("error:", said)

    def readiness(self):
        """Its readiness once its machines are installed. Before that nothing of them is a gap, and nothing is well."""
        f = config.Fleet.load(self.path)
        rc, said = self.run_cli("recovery", self.path)
        self.assertEqual(rc, 0, said)
        for wrong in ("keeps data", "keeps two copies", "backs up"):
            self.assertNotIn(wrong, said.split("Scenarios")[0])
        self.assertRegex(said, r"not installed yet: checked once (it is|they are)")
        cli.record_applied(f, *f.hosts)
        rc, said = self.run_cli("recovery", self.path)
        self.assertEqual(rc, 0, said)
        return " ".join(said.split("Scenarios")[0].split())

    def test_one_machine_for_everything_with_its_backups_outside(self):
        data = self.network(answers(("papaya", "cloud-gateway"), **OUTSIDE))
        node = data["hosts"]["papaya"]["node"]
        for part in ("gateway", "dns", "cloud", "vault", "backup", "backup-server"):
            self.assertIn(part, node["modules"])
        self.assertEqual(node["backup"], {"servers": ["https://backup.papaya.home"], "restore_test": "weekly"})
        self.assertEqual(node["backup-server"]["offsite_url"], OUTSIDE["backup_url"])
        self.valid()
        said = self.readiness()
        self.assertNotIn("only on itself", said)
        self.assertIn("papaya backs up every night, to itself, with an offsite copy", said)
        # set up is not seen: no status check has reported a copy yet, and none is claimed
        self.assertIn("? 3-2-1 (two copies, one elsewhere) is set up. The last status check did not say that every copy is there: papaya.", said)
        # and the server lets it in: it is on its own list of clients
        f = config.Fleet.load(self.path)
        self.assertEqual(cli.backup_clients_of(f.hosts["papaya"]), ["papaya.home"])

    def test_two_machines_at_home_back_up_to_each_other(self):
        data = self.network(answers(("papaya", "gateway"), ("lychee", "cloud"), backup="machine"))
        self.assertEqual(data["hosts"]["lychee"]["node"]["backup"]["servers"], ["https://backup.papaya.home"])
        self.assertEqual(data["hosts"]["papaya"]["node"]["backup"]["servers"], ["https://backup.lychee.home"])
        self.valid()
        said = self.readiness()
        self.assertNotIn("has no backup", said)
        self.assertNotIn("does not take the backups", said)
        self.assertNotIn("keeps two copies", said)       # one copy, in the same place: never called well
        self.assertIn("lychee and papaya keep every copy in the same place", said)

    def test_a_ticked_backup_server_takes_the_backups(self):
        """A machine with Backup server ticked is where the backups go, not the first machine that keeps no files (the
        lab of backlog 510: the gateway got the backup server, and the ticked backup node only sent its own backups)."""
        a = answers(("papaya", "gateway"), ("lychee", "cloud"), ("pomelo", "minimal"), backup="machine")
        a["nodes"][2]["apps"] = ["reverse-proxy", "backup-server"]
        hosts = self.network(a)["hosts"]
        for name in ("papaya", "lychee"):
            self.assertEqual(hosts[name]["node"]["backup"]["servers"], ["https://backup.pomelo.home"], name)
        self.assertNotIn("backup-server", hosts["papaya"]["node"]["modules"])
        # its own go to the machine with the files, which takes them
        self.assertEqual(hosts["pomelo"]["node"]["backup"]["servers"], ["https://backup.lychee.home"])
        self.assertIn("backup-server", hosts["lychee"]["node"]["modules"])
        self.valid()
        a = answers(("papaya", "gateway"), ("lychee", "cloud"), ("pomelo", "minimal"), **OUTSIDE)
        a["nodes"][2]["apps"] = ["reverse-proxy", "backup-server"]
        hosts = self.network(a)["hosts"]
        self.assertEqual(hosts["pomelo"]["node"]["backup-server"]["offsite_url"], OUTSIDE["backup_url"])
        for name in ("papaya", "lychee", "pomelo"):
            self.assertEqual(hosts[name]["node"]["backup"]["servers"], ["https://backup.pomelo.home"], name)
            self.assertEqual(name == "pomelo", "backup-server" in hosts[name]["node"]["modules"], name)

    def test_two_machines_with_an_outside_provider(self):
        data = self.network(answers(("papaya", "gateway"), ("lychee", "cloud"), **OUTSIDE))
        self.assertIn("offsite_url", data["hosts"]["papaya"]["node"]["backup-server"])
        self.assertNotIn("backup-server", data["hosts"]["lychee"]["node"]["modules"])
        self.valid()
        said = self.readiness()
        self.assertIn("did not say that every copy is there: lychee and papaya.", said)
        self.assertNotIn("keeps two copies", said)

    def test_without_backups_nothing_says_all_is_well(self):
        self.network(answers(("papaya", "cloud-gateway")))
        self.valid()
        said = self.readiness()
        self.assertIn("gap papaya keeps data", said)
        self.assertNotIn("keeps two copies", said)

    def test_a_machine_added_later_can_be_built(self):
        self.network(answers(("papaya", "cloud-gateway")))
        rc, said = self.run_cli("add", self.path, "node", "plum", "--preset", "gateway")
        self.assertEqual(rc, 0, said)
        with open(self.path) as f:
            self.assertEqual(yaml.safe_load(f)["hosts"]["plum"]["disk"], "auto")
        rc, said = self.run_cli("validate", self.path)
        self.assertEqual(rc, 0, said)
        self.assertNotIn("no disk:", said)

    def test_a_machine_runs_the_apps_that_were_ticked(self):
        """The owner, 15 Dec 2026: "why can't we choose more apps?" Every app of the picker makes a network that
        validates, one at a time and all together; the preset's own list is written as the preset alone."""
        groups, starts = setup.apps_catalogue()
        names = [x["name"] for g in groups for x in g["apps"]]
        self.assertIn("immich", names)
        self.assertNotIn("vpn-client", names)       # every machine has it
        self.assertNotIn("backup", names)           # asked by the question about backups
        a = answers(("papaya", "cloud"), backup="later")
        a["nodes"][0]["apps"] = names
        data = self.network(a)
        mods = data["hosts"]["papaya"]["node"]["modules"]
        self.assertEqual(len(mods), len(set(mods)))             # tang, control: ticked and given anyway
        self.assertEqual(set(mods), set(names) | {"mesh"})
        self.valid()
        a["nodes"][0]["apps"] = next(s["apps"] for s in starts if s["preset"] == "cloud")
        data, _made = setup.make(a, self.tmp)
        self.assertEqual(data["hosts"]["papaya"]["node"]["modules"], ["mesh", "reverse-proxy", "cloud", "vault", "portainer", "accounts", "tang"])
        # photos on a gateway are files too: they are what is backed up
        a = answers(("papaya", "gateway"), ("lychee", "minimal"), backup="machine")
        a["nodes"][0]["apps"] = ["reverse-proxy", "gateway", "dns", "immich"]
        data = self.network(a)
        self.assertEqual(data["hosts"]["papaya"]["node"]["backup"]["servers"], ["https://backup.lychee.home"])
        self.valid()

    def test_apps_without_a_master_and_names_that_are_none(self):
        a = answers(("papaya", "cloud"), master_where="none")
        a["nodes"][0]["apps"] = ["cloud", "gateway", "xmpp", "tor"]
        self.assertEqual(setup.check(a)["nodes.0.apps"],
                         "gateway, xmpp and tor need the VPN, which comes with a master: untick them for now.")
        a["nodes"][0]["apps"] = ["reverse-proxy", "cloud", "immich"]
        self.assertEqual(setup.check(a), {})
        self.network(a)
        self.valid()
        a = answers(("papaya", "cloud"))
        a["nodes"][0]["apps"] = ["cloud", "castle"]
        self.assertIn("castle is no app", setup.check(a)["nodes.0.apps"])
        a["nodes"][0]["apps"] = []
        self.assertIn("Tick one app", setup.check(a)["nodes.0.apps"])

    def test_the_terminal_takes_more_apps_by_name(self):
        typed = iter(["", "2", "203.0.113.7", "2", "", "1", "?", "immich git -portainer", "", "", ""])
        found = {"subnet": "192.168.1.0/24", "gateway": "192.168.1.1", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8",
                 "addresses": ["192.168.1.31"], "ssh_key": "", "this": ""}
        said = []
        a = setup.ask(found, read=lambda prompt: next(typed), show=said.append)
        self.assertEqual(a["nodes"][0]["apps"], ["reverse-proxy", "cloud", "vault", "accounts", "immich", "git"])    # (Accounts: 187)
        self.assertIn("Now: reverse-proxy, cloud, vault, portainer, accounts.", " ".join("\n".join(said).split()))
        self.assertIn("immich: ", "\n".join(said))

    def test_the_phone_is_asked_what_the_first_machine_does(self):
        """Kiwi draws no fields of a machine: GET /api/setup of a machine from the starter stick asks it as a question
        of its own, and takes its answer (the app's session, 15 Dec 2026)."""
        import json
        import urllib.error
        import urllib.request
        from unittest import mock
        from test_kiwiserver import _have_web, serve_app
        if not _have_web():
            self.skipTest("fastapi or uvicorn not installed")
        from kiwiserver import control, web
        path = os.path.join(self.tmp, "node", "fleet.yaml")
        os.makedirs(os.path.dirname(path))
        c = control.Control(path, run_dir=os.path.join(self.tmp, "ram"))
        found = {"subnet": "192.168.1.0/24", "gateway": "192.168.1.1", "timezone": "UTC", "keyboard": "us",
                 "locale": "en_US.UTF-8", "addresses": [], "ssh_key": "", "this": "192.168.1.20"}
        with mock.patch.object(setup, "detect", lambda probe=True: dict(found)):
            _server, port = serve_app(self, web.make_app(c), log_level="error")
            url = "http://127.0.0.1:%d/api/setup" % port
            with urllib.request.urlopen(url) as r:
                steps = json.load(r)["steps"]
            qs = {q["id"]: q for st in steps for q in st["questions"]}
            self.assertEqual([o["value"] for o in qs["this_preset"]["options"]], list(setup.PRESETS))
            self.assertEqual([o["value"] for o in qs["backup"]["options"]], ["outside", "later"])      # one machine

            def post(answers):
                body = json.dumps({"code": "x", "password": "p", "answers": answers}).encode()
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(req)
                with e.exception as err:
                    return json.load(err)["wrong"]
            self.assertNotIn("this_apps", qs)           # (an older Kiwi would draw it as a text field)
            with urllib.request.urlopen(url + "?apps=1") as r:
                got = json.load(r)
            home = next(st for st in got["steps"] if st["id"] == "home")["questions"]
            self.assertEqual([(q["id"], q["type"]) for q in home[:2]], [("this_preset", "choice"), ("this_apps", "apps")])
            self.assertEqual(home[1]["preset"], "this_preset")
            self.assertEqual([p["preset"] for p in got["presets"]], list(rolesmod.discover()["node"].presets))
            self.assertIn("immich", [x["name"] for g in got["apps"] for x in g["apps"]])
            self.assertIn("castle is no app", post({"this_apps": ["cloud", "castle"]})["this_apps"])
            self.assertIn("A list of apps", post({"this_apps": "cloud"})["this_apps"])
            self.assertIn("untick it", post({"this_apps": ["cloud", "gateway"], "master_where": "none"})["this_apps"])

            def code(value):
                req = urllib.request.Request(url + "/code", data=json.dumps({"code": value}).encode(),
                                             headers={"Content-Type": "application/json"})
                try:
                    with urllib.request.urlopen(req) as r:
                        return r.status, json.load(r)
                except urllib.error.HTTPError as e:
                    with e:
                        return e.code, json.load(e)
            self.assertEqual(code(c.setup_code()), (200, {"ok": True}))
            status, wrong = code("nope")
            self.assertEqual(status, 400)
            self.assertIn("not the setup code", wrong["wrong"]["code"])
            self.assertIn("with a master", post({"this_preset": "cloud-gateway", "master_where": "none"})["this_preset"])
            self.assertIn("One of cloud", post({"this_preset": "castle"})["this_preset"])
            wrong = post({"this_preset": "cloud-gateway", "master_where": "vps", "master_address": "203.0.113.7", "exit": "direct"})
            self.assertEqual(sorted(wrong), ["controller", "controller.key", "controller.name", "password"])

    def conf(self, name, address):
        d = os.path.join(self.tmp, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, name + ".conf"), "w") as f:
            f.write("[Interface]\nAddress = %s/24\n[Peer]\nEndpoint = 203.0.113.7:51820\n" % address)

    def test_the_first_device_may_open_the_control_page(self):
        """The first device of a network is its maker's: it is suggested a group that opens the admin pages. In `family`
        it could not open the control page once that moved onto the VPN, and nothing else could."""
        import json
        data = self.network(answers(("papaya", "cloud-gateway")))
        groups = data["defaults"]["master"]["vpn-server"]["groups"]
        at = lambda g, n: groups[g]["subnet"].replace(".0/24", ".%d" % n)       # noqa: E731

        def listed():
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["list", self.path, "--porcelain"])
            return json.loads(out.getvalue())
        got = listed()
        self.assertEqual((got["default_group"], got["admin_groups"]), ("devices", ["devices"]))
        self.conf("annas-phone", at("family", 2))               # one with the apps only: still nobody opens the page
        self.conf("kiwi-join", at("devices", 9))                # a one-time place is nobody's device
        self.assertEqual(listed()["default_group"], "devices")
        self.conf("my-phone", at("devices", 3))
        self.assertEqual(listed()["default_group"], "family")

    def test_connect_puts_the_first_computer_where_it_opens_the_page(self):
        """Step 3 of docs/first-network.md, `kiwi-server connect`: the first computer took the group family, and the control
        page then said "This page opens on the VPN only" to the network's maker (the lab of backlog 510). As the pages
        suggest it: devices for the first one, family once a device opens the admin pages; --group still chooses."""
        from unittest import mock
        data = self.network(answers(("papaya", "cloud-gateway")))
        groups = data["defaults"]["master"]["vpn-server"]["groups"]
        at = lambda g, n: groups[g]["subnet"].replace(".0/24", ".%d" % n)       # noqa: E731
        ran = []

        def enroll(argv):
            ran.append(argv)
            return 0
        with mock.patch.object(cli, "main", enroll), mock.patch("kiwiserver.connect.have_networkmanager", lambda: False):
            cli.cmd_connect(cli.build_parser().parse_args(["connect", self.path, "--name", "laptop"]))
            self.conf("laptop", at("devices", 2))
            cli.cmd_connect(cli.build_parser().parse_args(["connect", self.path, "--name", "desk"]))
            cli.cmd_connect(cli.build_parser().parse_args(["connect", self.path, "--name", "other", "--group", "guests"]))
        self.assertEqual([a[a.index("--group") + 1] if "--group" in a else None for a in ran], ["devices", "family", "guests"])

    def test_the_page_moves_only_when_a_device_can_follow(self):
        """"Set up" of the machine the first-run page runs on moves the page onto the VPN. Until a device that may
        open it has connected, its card puts that first (a person locked themselves out of the new network for good)."""
        from unittest import mock
        from kiwiserver import control
        c = control.Control(os.path.join(self.tmp, "x", "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"))
        rows, seen = [], {}
        with mock.patch.object(c, "fleet_info", lambda *a, **k: {"admin_groups": ["devices"], "hosts": []}), \
                mock.patch.object(c, "device_rows", lambda: rows), \
                mock.patch.object(c, "device_seen", lambda n: {"name": n, "seen": seen.get(n, 0)}):
            self.assertEqual(c.page_reach(), {"ok": False, "waiting": []})
            rows.append({"name": "annas-phone", "groups": ["family"], "admin": False})
            seen["annas-phone"] = 5
            self.assertEqual(c.page_reach(), {"ok": False, "waiting": []})      # connected, but the apps only
            rows.append({"name": "my-phone", "groups": ["devices"], "admin": True})
            self.assertEqual(c.page_reach(), {"ok": False, "waiting": ["my-phone"]})
            seen["my-phone"] = 5
            self.assertEqual(c.page_reach(), {"ok": True, "waiting": []})
            self.assertEqual(c.own_group(), "devices")
            # restored here from a network backup: the master still knows when the PC that burnt connected last. That one opens
            # nothing any more; one that is on the VPN now does, before it is published and after. A mark that cannot be read counts
            on = []
            with mock.patch.object(c, "device_seen", lambda n: {"name": n, "seen": seen.get(n, 0), "on": on if n == "z-phone" else []}):
                for name, said in ((c.RESTORED, '{"at": 1000, "made": 10}\n'), (c.WAS_RESTORED, '{"at": 1000}\n'), (c.WAS_RESTORED, "")):
                    with open(os.path.join(c.dir, name), "w", encoding="utf-8") as fh:
                        fh.write(said)
                    self.assertEqual(c.page_reach(), {"ok": False, "waiting": ["my-phone"], "restored": True}, name)
                    # the one added last stands last of twelve: each look asks eight, and the next look the others
                    rows[2:] = [{"name": "old-%d" % i, "groups": ["devices"], "admin": True} for i in range(10)] + [
                        {"name": "z-phone", "groups": ["devices"], "admin": True}]
                    on[:] = ["sorbet"]
                    self.assertEqual([c.page_reach()["ok"] for _ in range(3)][1:], [True, True], name)
                    on[:] = []
                    self.assertTrue(c.page_reach()["ok"])          # it sleeps again: it has shown that it can
                    del rows[2:]                                    # (removed: it counts no more)
                    self.assertFalse(c.page_reach()["ok"])
                    os.remove(os.path.join(c.dir, name))

    def test_a_device_before_the_master_runs_is_refused_in_words(self):
        from unittest import mock
        from kiwiserver import control
        from kiwiserver.util import KiwiError
        c = control.Control(os.path.join(self.tmp, "y", "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram2"))
        info = {"hosts": [{"name": "sorbet", "role": "master", "phase": "build"}], "admin_groups": ["devices"]}
        with mock.patch.object(c, "fleet_info", lambda *a, **k: info), mock.patch.object(c, "locked", lambda: False), \
                mock.patch.object(c, "_pushed", lambda: True), mock.patch.object(c, "kiwi", ["false"]):
            with self.assertRaisesRegex(KiwiError, "sorbet is not set up yet. Devices join the VPN once it runs."):
                c.add_device("my-phone", public_key="A" * 43 + "=")

    def test_a_name_that_leads_back_here_is_no_machine(self):
        """An ad-blocking DNS server answers :: for a name it does not know: a login there knocked on this computer."""
        from unittest import mock
        from kiwiserver import remote
        for got, want in ((["::"], True), (["0.0.0.0"], True), (["127.0.0.1", "::1"], True), (["203.0.113.7"], False), ([], False)):
            with mock.patch("socket.getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (g, 0)) for g in got]):
                self.assertEqual(remote.leads_nowhere("sorbet.home"), want, got)
        self.assertFalse(remote.leads_nowhere("127.0.0.1"))
        self.assertFalse(remote.leads_nowhere("localhost"))

    def test_a_name_no_dns_server_answers_is_given_up_in_seconds(self):
        """The simulated network, 26 Dec 2026 (backlog 523, finding 26): after a power cut at home every DNS server waited,
        and `ring` reached a machine whose LAN address the network has after 8 minutes. Its name is given up after
        NAME_WAIT seconds, and not asked again for a minute; an address is tried as before."""
        import threading
        import time
        from unittest import mock
        from kiwiserver import remote
        never, asked = threading.Event(), []
        self.addCleanup(never.set)

        def hangs(*a, **k):
            asked.append(a[0])
            never.wait(10)
            return []
        with mock.patch("socket.getaddrinfo", hangs), mock.patch.object(remote, "NAME_WAIT", 0.3), \
                mock.patch.object(remote, "_slow", {}):
            began = time.monotonic()
            self.assertTrue(remote.leads_nowhere("sudachi.internal"))
            self.assertFalse(remote._answers("sudachi.internal", 22, timeout=1))
            self.assertFalse(remote._answers("sudachi.internal", 2222, timeout=1))
            self.assertLess(time.monotonic() - began, 2)
            self.assertEqual(asked, ["sudachi.internal"])                       # (once: not again within the minute)
            self.assertFalse(remote.leads_nowhere("10.86.0.13"))                 # an address: no name to ask
        self.assertEqual(asked, ["sudachi.internal"])

    def test_the_control_node_knows_its_own_machine(self):
        """The starter's page takes its machine over as 127.0.0.1. Its key counts for the machine's own addresses then:
        its name leads back into the container, and the control node could not log in to its own machine."""
        from unittest import mock
        from kiwiserver import config, remote
        self.network(answers(("papaya", "cloud-gateway")))
        fleet = config.Fleet.load(self.path)
        known = os.path.join(self.tmp, "known")
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7b2b0Yt9aYk0yq0mZr3Yk1m2v0xJ3cQ9n5y0l1p2aB"
        with open(known, "w") as f:
            f.write("127.0.0.1 %s\n" % key)
        papaya = fleet.hosts["papaya"]
        fixed = str(papaya.cfg["network"]["address"]).split("/")[0]
        tried = []
        with mock.patch.object(remote, "KNOWN_HOSTS", known), \
                mock.patch.object(remote, "_answers", lambda a, *r, **k: tried.append(a) or a == fixed):
            self.assertIsNone(remote.answering(papaya))                     # on any other computer: not known
            with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "papaya"}):
                self.assertEqual(remote.answering(papaya), "core@" + fixed)
                self.assertEqual(remote.answering(papaya), "core@" + fixed)
                with open(known) as f:
                    text = f.read()
                self.assertEqual(text.count("%s %s\n" % (fixed, key)), 1)   # once
                boss = next(h for h in fleet.hosts.values() if h.role == "master")
                self.assertIsNone(remote.answering(boss))                   # no other machine gets that key
                with open(known) as f:
                    self.assertEqual(f.read(), text)

    def test_a_machine_added_later_backs_up_to_the_networks_server(self):
        """The app Backup ticked under Add machine: the machine got its VPN place and then failed, "node.backup.servers is
        required". It backs up to the network's server now, or to its own; with none, Add says what is missing."""
        from kiwiserver.util import KiwiError

        def added(n, name, *apps):
            setup.add_home_machine(self.path, "minimal", "192.168.1.%d" % n, name, "debian", modules=list(apps), as_is=True)
            with open(self.path) as f:
                return yaml.safe_load(f)["hosts"][name]["node"]
        self.network(answers(("papaya", "cloud-gateway"), **OUTSIDE))
        self.assertEqual(added(60, "lychee", "paste", "backup", "backup-server")["backup"],
                         {"servers": ["https://backup.papaya.home"], "restore_test": "weekly"})
        self.assertNotIn("backup", added(61, "fig", "paste"))
        self.valid()
        self.network(answers(("papaya", "cloud-gateway")))                  # a network without a backup server
        with self.assertRaisesRegex(KiwiError, "this network has none yet. Add the app Backup server"):
            added(60, "lychee", "paste", "backup")
        self.assertEqual(added(60, "lychee", "paste", "backup", "backup-server")["backup"]["servers"], ["https://backup.lychee.home"])
        self.valid()

    def test_back_up_to_another_machine_sets_both_sides(self):
        """Backlog 114: a person typed the app into one machine's settings and an address into the other's. One action:
        `backups NAME --to MACHINE`, the same job for the page, Kiwi and Kiwi Server."""
        from unittest import mock
        from kiwiserver import control, ui
        from kiwiserver.util import KiwiError
        self.network(answers(("papaya", "cloud-gateway"), ("lychee", "minimal"), **OUTSIDE))
        setup.add_home_machine(self.path, "minimal", "192.168.1.60", "fig", "debian", modules=["paste"], as_is=True)
        real, applied = cli.main, []

        def node(name):
            with open(self.path, encoding="utf-8") as f:
                return yaml.safe_load(f)["hosts"][name]["node"]

        def to(name, server):
            with mock.patch.object(cli, "main", lambda argv: applied.append(argv[2:]) or 0), mock.patch.object(cli, "check", lambda *a, **k: None), \
                    contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(real(["backups", self.path, name, "--to", server]) or 0, 0)
            return said.getvalue()
        first = list(node("papaya")["backup"]["servers"])
        self.assertIn("papaya backs up to fig every night from now on", to("papaya", "fig"))
        self.assertEqual(applied, [["fig", "papaya"]])                      # the server first
        self.assertEqual(node("papaya")["backup"]["servers"], first + ["https://backup.fig.home"])
        self.assertIn("backup-server", node("fig")["modules"])
        self.assertIn("paste", node("fig")["modules"])
        to("fig", "papaya")                                                 # one without backups: both apps, a restore test
        self.assertEqual(node("fig")["backup"], {"servers": ["https://backup.papaya.home"], "restore_test": "weekly"})
        self.valid()
        self.assertEqual(cli.backs_up_to(config.Fleet.load(self.path).hosts["papaya"])[-1], "fig")
        del applied[:]
        self.assertIn("already", to("fig", "papaya"))
        self.assertEqual(applied, [])
        for name, server, why in (("papaya", "papaya", "its own second copy"), ("sorbet", "papaya", "is the network's master")):
            with self.assertRaisesRegex(KiwiError, why):
                setup.back_up_to(config.Fleet.load(self.path), name, server)
        # the job, as each surface starts it
        c = control.Control(self.path, run_dir=os.path.join(self.tmp, "ram3"))
        for got in (c.argv("backup-to", ["papaya", "fig"]), c.argv("backup-to", ["papaya"], module="fig")):
            self.assertEqual(got[-5:], ["backups", c.fleet_path, "papaya", "--to", "fig"])
        with self.assertRaises(KiwiError):
            c.argv("backup-to", ["papaya"])
        # what Backups offers: every machine that does not take them yet, the backup servers first
        ms = [{"name": n, "standby_of": "", "role": r, "phase": p, "modules": mods} for n, r, p, mods in (
            ("papaya", "node", "applied", ["backup"]), ("lychee", "node", "applied", []), ("fig", "node", "applied", ["backup-server"]),
            ("plum", "node", "build", []), ("sorbet", "master", "applied", []))]
        net = {"machines": ms, "info": {"hosts": [{"name": "papaya", "backs_up_to": ["papaya"]}]}}
        self.assertEqual([(p["label"], p["do"]) for p in ui.backup_places(net, "papaya")],
                         [("Back up to fig too", "backup-to:fig:papaya"), ("Back up to lychee too", "backup-to:lychee:papaya")])
        self.assertEqual(ui.backup_places(net, "lychee")[0]["label"], "Back up to fig")
        self.assertEqual(ui.backup_places(net, "sorbet"), [])               # a master: refused, so not offered

    def test_what_the_backup_question_refuses(self):
        one = answers(("papaya", "cloud"))
        self.assertIn("second machine", setup.check(dict(one, backup="machine"))["backup"])
        bad = setup.check(dict(one, backup="outside", backup_url="ftp://x", backup_user="", backup_password=""))
        self.assertEqual(sorted(bad), ["backup_password", "backup_url", "backup_user"])
        self.assertIn("nothing to back up", setup.check(dict(answers(), backup="machine"))["backup"])
        alone = dict(one, master_where="none", backup="outside", **{k: v for k, v in OUTSIDE.items() if k != "backup"})
        self.assertIn("with a master", setup.check(alone)["backup"])
        self.assertIn("with a master", setup.check(dict(answers(("papaya", "cloud-gateway")), master_where="none"))["nodes.0.preset"])
        self.assertEqual(setup.check(one), {})

    def test_every_preset_of_the_questions_is_one_of_the_role(self):
        self.assertEqual(sorted(setup.PRESETS), sorted(rolesmod.discover()["node"].presets))

    def test_a_provider_that_does_not_answer_is_no_fault_of_the_file(self):
        phase, said = cli.next_step(config.Fleet.load(self.write_plain()), {}, None, ["riseup: its API does not answer (x)"], "")
        self.assertEqual((phase, said), ("invalid", "try again in a while: riseup: its API does not answer (x)"))

    def write_plain(self):
        self.network(answers(("papaya", "cloud")))
        return self.path


if __name__ == "__main__":
    unittest.main()
