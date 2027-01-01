"""Unlock disk of a PC or laptop with Kiwi Agent (backlog 461; docs/design/unlock.md, "Who may be unlocked"): its Tang servers answer
for it for its minutes, it says that it waits wherever a machine does, in the same words, and "Unlock all" never opens one."""
import base64
import contextlib
import hashlib
import io
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_api_forms import FormsBase  # noqa: E402
from test_unlock_groups import NOW, Network  # noqa: E402
from test_tang_keys import Sandbox  # noqa: E402
from kiwiserver import clientagent, cli, config, machtable, pcboot, roles as rolesmod, rotate, tangkeys, ui, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Base(Network):
    def servers(self, f):
        return unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))

    def pressed(self, f, names, away=(), **k):
        """Unlock disk for these: ([(Tang server, command, names, minutes)], what was said, whether it failed)."""
        asked, err = [], io.StringIO()

        def ask(server, ring, command, names, minutes=0, number=None):
            if ring in away:
                raise KiwiError("%s does not answer" % server.name)
            asked.append((ring, command, sorted(names), minutes))
            return ""
        with mock.patch.object(tangkeys, "ask", ask), mock.patch.object(unlock, "waiting_place", lambda *a, **k: None), \
                contextlib.redirect_stdout(err), contextlib.redirect_stderr(err):
            try:
                cli.unlock_disks(f, self.servers(f), names, **k)
                failed = False
            except KiwiError as e:
                err.write(str(e))
                failed = True
        return asked, err.getvalue(), failed


class TestBootSSH(Base):
    def test_only_the_pc_can_opt_in(self):
        f = self.network(defaults={"unlock": {"ssh": True, "groups": {"secure-dev": "automatic"}}})
        pcs = clientagent.names(f)
        self.assertFalse(pcboot.setting(pcs["dev-book"]))
        b = machtable.desk_settings(pcs["dev-1"], managed=True, rings=[])
        self.assertFalse(pcboot.setting(dict(b, install={"ssh": True})))
        for value in (True, False):
            f = self.network(pcs={"desk": ("10.8.20.2", {"ssh": value})})
            self.assertEqual(f.errors, [])
            b = machtable.desk_settings(clientagent.names(f)["desk"], managed=True, rings=["infra"], network_rings=["infra"])
            self.assertIs(pcboot.setting(machtable.desk_settings(b, managed=False, rings=[])), value)

    def test_the_profile_and_disk_unlock_row_stay_the_same(self):
        f = self.network(pcs={"dev-1": self.PCS["dev-1"]})

        def shown():
            row, = unlock.pcs_now(unlock.pc_rows(f, self.servers(f)), {})
            return ui.unlock_pc(row), clientagent.profile(f, "dev-1")

        before = shown()
        f.raw["clients"]["dev-1"]["unlock"]["ssh"] = True
        self.assertEqual(shown(), before)

    def test_only_booleans(self):
        for value in (None, 0, 1, "true", "false", "", [], {}):
            with self.subTest(value=value):
                f = self.network(pcs={"desk": ("10.8.20.2", {"ssh": value})})
                self.assertIn("Use true or false for clients.desk.unlock.ssh.", f.errors)
                self.assertFalse(pcboot.setting(clientagent.names(f)["desk"]))


class TestUnlockDisk(Base):
    def test_its_tang_servers_answer_for_its_minutes(self):
        f = self.network(pcs={"dev-1": ("10.8.20.2", {"rings": ["infra"], "at_boot": "on-demand"}), "dev-2": ("10.8.20.3", {"rings": ["infra"], "minutes": 12})})
        asked, said, failed = self.pressed(f, ["dev-1"])
        self.assertEqual((asked, failed), ([("infra", "open", ["dev-1", "dev-1.now"], 5)], False))
        self.assertIn("dev-1 unlocks now if it waits, or at its next start, until ", said)
        self.assertEqual(self.pressed(f, ["dev-2"])[0][0][3], 12)
        self.assertEqual(self.pressed(f, ["dev-2"], minutes=3)[0][0][3], 3)
        self.assertEqual(self.pressed(f, ["dev-1"], person=False)[0][0][2], ["dev-1"])          # (no person: no emergency key)

    def test_beside_a_machine_and_after_the_machine_that_runs_its_tang_server(self):
        f = self.network()
        asked, _said, failed = self.pressed(f, ["dev-1", "fig"])
        self.assertEqual(([x[2] for x in asked], failed), ([["fig", "fig.now"], ["dev-1", "dev-1.now"]], False))

    def test_what_cannot_be_unlocked_is_said(self):
        f = self.network()
        for name, words in (("dev-book", "dev-book has no Tang server: its LUKS password at its screen"), ("nobody", "no such machine")):
            asked, said, failed = self.pressed(f, [name])
            self.assertEqual((asked, failed), ([], True), name)
            self.assertIn(words, said)
        asked, said, failed = self.pressed(f, ["dev-1"], away=["infra"])
        self.assertEqual((asked, failed), ([], True))
        self.assertIn("dev-1: none of its Tang servers could be told: its LUKS password at its screen", said)
        for more in ({"planned": True}, {"ring": "infra"}, {"address": "192.0.2.9"}):       # (a machine's ways; nothing plans a PC's restart)
            self.assertEqual(self.pressed(f, ["dev-1"], **more)[0::2], ([], True), more)

    def test_unlock_all_is_for_the_machines(self):
        f, sent = self.network(), []
        with mock.patch.object(cli, "waits_for_tang", return_value={"fig", "dev-1"}), mock.patch.object(unlock, "waiting_place", return_value=None), \
                mock.patch.object(cli, "unlock_by_control", lambda fleet, names, args: sent.append(names) or True):
            self.assertEqual(cli.main(["unlock", f.path, "--all"]), 0)
            self.assertEqual(sent, [["fig"]])
            with mock.patch.object(cli, "waits_for_tang", return_value={"dev-1"}):
                self.assertEqual(cli.main(["unlock", f.path, "--all"]), 0)
                self.assertEqual(sent, [["fig"]])
            self.assertEqual(cli.main(["unlock", f.path, "dev-1"]), 0)
            self.assertEqual(sent, [["fig"], ["dev-1"]])


def binding(fleet, home, away=None):
    lines = clientagent.profile(fleet, "dev-1", unlock=home, away=away).splitlines()
    sums = {k: hashlib.sha256(base64.b64decode(v)).hexdigest()[:12] for k, v in (x.split(maxsplit=1) for x in lines if x.startswith(b"unlock"))}
    return [sums[b"unlock"], sums.get(b"unlock_away", "")]


class TestANewTangKey(Base):
    """`rotate tang` for a PC or laptop: with the script that runs in the Tang server's container, and Kiwi Agent's steps by hand."""

    def setUp(self):
        super().setUp()
        self.s = Sandbox(self)
        self.enterContext(mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp))
        self.enterContext(mock.patch.dict(tangkeys._HEARD, clear=True))

    def ask(self, server, ring, command, names, minutes=0, number=None):
        return self.s.t(command, *([str(minutes)] if minutes else []), *sorted(names)).stdout

    def adv(self, name):
        return util.read_text(os.path.join(self.s.db(), "machines", name + ".adv"))

    def test_the_key_before_opens_it_until_its_disk_has_the_new_one(self):
        f = self.network(pcs={"dev-1": self.PCS["dev-1"]})
        self.s.t("keys", "dev-1", "lychee")
        was = self.adv("dev-1")
        with mock.patch.object(tangkeys, "ask", self.ask):
            rotate.pc_tang(f, "dev-1", {"rings": ["infra"]}, self.servers(f), say=lambda *_a: None)
            new = self.adv("dev-1")
            self.assertNotEqual(new, was)
            self.assertEqual(self.adv("dev-1.old"), was)
            # it may be off and in somebody else's hands: the rotation alone lets nothing answer
            self.assertEqual((self.s.answers("dev-1"), self.s.answers("dev-1.old")), (False, False))
            tangkeys.lend(f, self.servers(f), ["dev-1"], rotate.PC_LEND)                                # (Control.pc_bind_tick, once it reported)
            self.assertEqual((self.s.answers("dev-1"), self.s.answers("dev-1.old")), (True, True))
            self.assertEqual(json.loads(util.read_text(f.resolve_path(tangkeys.ADVS)))["papaya/infra"], {"dev-1": new.strip()})  # what its next profile names
            self.assertEqual(tangkeys.renewed(f), ["dev-1"])
            rotate.pc_tang(f, "dev-1", {"rings": ["infra"]}, self.servers(f), say=lambda *_a: None)      # cut off and asked for again: the same key
            self.assertEqual(self.adv("dev-1"), new)
            tree = clientagent.unlock_tree("dev-1", f.raw["clients"]["dev-1"], self.servers(f), cli._pc_adv(f))
            home, _ = binding(f, tree)
            for report in ("", "bound_to 0123456789ab", "bound_to %s\naway_to 0123456789ab" % home):
                clientagent.keep(self.tmp, "dev-1", report.encode())
                with self.assertRaises(KiwiError):
                    rotate.pc_tang_done(f, "dev-1", {"rings": ["infra"]}, self.servers(f))
                self.assertEqual(self.adv("dev-1.old"), was)
            clientagent.keep(self.tmp, "dev-1", ("bound_to " + home).encode())
            changed = {"rings": ["infra"], "via": {"infra": "http://192.168.9.9:7500"}}
            with self.assertRaises(KiwiError):
                rotate.pc_tang_done(f, "dev-1", changed, self.servers(f))
            self.assertEqual(self.adv("dev-1.old"), was)
            rotate.pc_tang_done(f, "dev-1", {"rings": ["infra"]}, self.servers(f), say=lambda *_a: None)
        self.assertFalse(os.path.exists(os.path.join(self.s.db(), "machines", "dev-1.old.jwk")))
        self.assertFalse(self.s.answers("dev-1"))               # On demand again
        self.assertEqual((self.adv("dev-1"), tangkeys.renewed(f)), (new, []))

    def test_a_failed_refresh_cannot_retire_the_only_working_key(self):
        f = self.network()
        servers, name = self.servers(f), "dev-1"
        block = f.raw["clients"][name]
        def ask(server, ring, command, names, **kwargs):
            if command == "keys":
                raise KiwiError("Tang did not answer.")
            return self.ask(server, ring, command, names, **kwargs)
        with mock.patch.object(tangkeys, "ask", self.ask):
            old = clientagent.unlock_tree(name, block, servers, cli._pc_adv(f))
        clientagent.keep(self.tmp, name, ("bound_to " + binding(f, old)[0]).encode())
        tangkeys.note_renewed(f, name, binding(f, old))  # A previous attempt left its own expectation.
        with mock.patch.object(tangkeys, "ask", ask):
            with self.assertRaisesRegex(KiwiError, "did not answer"):
                rotate.pc_tang(f, name, block["unlock"], servers)
            self.assertEqual(clientagent.unlock_tree(name, block, servers, cli._pc_adv(f)), old)
            self.assertEqual(tangkeys.renewed(f), [name])       # (it goes on with the PC's next report)
            with self.assertRaises(KiwiError):
                rotate.pc_tang_done(f, name, block["unlock"], servers)
            self.assertEqual(json.loads(self.adv(name + ".old")), old["pins"]["tang"][0]["adv"])

    def test_with_an_emergency_key_and_without_a_tang_server(self):
        two = {"rings": ["infra", "home"]}
        self.assertEqual(rotate.pc_keys("dev-1", two), ["dev-1", "dev-1.now"])
        self.assertEqual(rotate.pc_keys("dev-1", dict(two, threshold=1)), ["dev-1"])
        f = self.network()
        with self.assertRaisesRegex(KiwiError, "dev-book is bound to no Tang server"):
            rotate.pc_tang(f, "dev-book", {}, self.servers(f))
        self.assertEqual(tangkeys.renewed(f), [])

    def test_the_command_for_machines_and_pcs(self):
        f, done = self.network(), []
        with mock.patch.object(rotate, "machine_tang", lambda fleet, h, *a: done.append(("machine", h.name))), \
                mock.patch.object(rotate, "pc_tang", lambda fleet, n, u, s: done.append(("pc", n, u["rings"]))), \
                mock.patch.object(rotate, "pc_tang_done", lambda fleet, n, u, s: done.append(("bound", n))):
            cli.main(["rotate", f.path, "tang", "dev-1", "fig"])
            cli.main(["rotate", f.path, "tang", "dev-1", "--bound"])
        self.assertEqual(done, [("pc", "dev-1", ["infra"]), ("machine", "fig"), ("bound", "dev-1")])

    def test_a_repeated_laptop_never_selects_all_machines(self):
        f = self.network()
        with mock.patch.object(rotate, "machine_tang") as machine, mock.patch.object(rotate, "pc_tang") as pc:
            self.assertEqual(cli.main(["rotate", f.path, "tang", "dev-1", "dev-1"]), 0)
            machine.assert_not_called()
            self.assertEqual([c.args[1] for c in pc.call_args_list], ["dev-1"])

    def test_removed_meanwhile(self):
        f = self.network()
        tangkeys.note_renewed(f, "dev-1")
        with mock.patch.object(tangkeys, "ask", lambda *a, **k: ""):
            tangkeys.forget_machine(f, self.servers(f), "dev-1")
        self.assertEqual(tangkeys.renewed(f), [])


class TestItWaits(unittest.TestCase):
    def test_by_the_word_of_its_tang_server_and_not_when_it_has_reported_since(self):
        for seen, asked, waits in ((None, None, False), (None, 1000, True), (1000 - 600, 1000, True), (1000, 1000, False), (1030, 1000, False),
                                   (1000 - 60, 1000, False), (1000 - 91, 1000, True), (1000, None, False)):
            self.assertEqual(clientagent.waits_for_unlock({"name": "dev-1", "seen": seen}, asked), waits, (seen, asked))


class TestTheRows(Base):
    def rows(self, f, said=None, times=None):
        return {p["name"]: p for p in unlock.pcs_now(unlock.pc_rows(f, self.servers(f)), times or {}, said)}

    def test_in_a_machines_words(self):
        f = self.network()
        got = self.rows(f, {"dev-1": {"facts": {"crypt": 1, "clevis": 1, "chassis": "laptop"}, "waits": True}, "dev-2": {"facts": {"crypt": 0}},
                            "desk-1": {"facts": {"crypt": 1, "clevis": 0}}})
        self.assertEqual({n: (p["kind"], p["chip"], p["line"], p["waits"], p["can"]) for n, p in got.items()}, {
            "alone": ("PC", "Tang", "On demand · via papaya", False, True), "desk-1": ("PC", "LUKS password", "Its disk is not bound to Tang yet", False, False),
            "dev-1": ("laptop", "Tang", "On demand · via papaya", True, True), "dev-2": ("PC", "", "Not encrypted", False, False),
            "dev-book": ("PC", "LUKS password", "Typed at its screen", False, False)})
        machine = next(r for r in unlock.picture(f, self.roles, self.ms) if r["name"] == "fig")
        self.assertEqual((machine["chip"], machine["line"]), ("Tang", "via papaya"))
        self.assertEqual((self.rows(f)["dev-2"]["chip"], self.rows(f)["dev-2"]["line"]), ("Tang", "via papaya"))     # (nothing heard of it yet)

    def test_a_tang_server_switched_off_and_a_running_time(self):
        f = self.network()
        servers = self.servers(f)
        servers["infra"][0].module_settings["tang"]["stopped"] = ["infra"]
        rows = {p["name"]: p for p in unlock.pcs_now(unlock.pc_rows(f, servers), {})}
        self.assertEqual(rows["dev-1"]["line"], "papaya off: waits for Unlock disk")
        p = self.rows(f, times={"secure-dev": {"until": NOW, "hours": 8, "by": "mira"}})["dev-1"]
        with mock.patch.object(ui, "clock_at", lambda x: "17:12"):
            self.assertEqual(ui.unlock_pc_line(p), "Automatic until 17:12 · via papaya")
        self.assertFalse(ui.unlock_pc(p).get("buttons"))

    def test_on_disk_unlock(self):
        f = self.network()
        pcs = list(self.rows(f, {"dev-1": {"facts": {"crypt": 1, "clevis": 1}, "waits": True}}).values())
        machine = {"name": "lychee", "way": "by itself", "line": "via papaya", "chip": "Tang", "rings": [], "power_cut": "opens"}
        place = ui.nbde([machine], ("ok", ""), pcs=pcs)
        top = place["parts"][0]["rows"][0]
        self.assertEqual((top["title"], [b["do"] for b in top["buttons"]]), ("dev-1 waits for unlock", ["run:unlock:dev-1"]))
        rows = {r["title"]: r for p in place["parts"] if p.get("title") == "PCs and laptops" for r in p["rows"]}
        self.assertEqual(sorted(rows), ["alone", "desk-1", "dev-1", "dev-2", "dev-book"])
        self.assertEqual(rows["dev-1"]["pills"], [("Tang", "acc"), ("Waiting for unlock", "warn")])
        self.assertEqual({n: [b["style"] for b in r.get("buttons") or []] for n, r in rows.items()},
                         {"dev-1": ["suggested"], "desk-1": ["flat"], "alone": ["flat"], "dev-2": [], "dev-book": []})
        self.assertNotIn("PCs and laptops", [p.get("title") for p in ui.nbde([machine], ("ok", ""))["parts"]])
        for p in pcs:
            self.assertLessEqual(len(ui.unlock_pc_line(p)), 50)

    def test_on_the_command_line(self):
        out = []
        f = self.network()
        unlock.say_picture(unlock.picture(f, self.roles, self.ms), out=out.append, pcs=list(self.rows(f).values()))
        self.assertIn("PCs and laptops", out)
        self.assertTrue([x for x in out if x.split() == "dev-1 On demand · via papaya [Tang]".split()], out)

    def test_in_the_tables_and_on_its_page(self):
        report = {"name": "dev-1", "state": "away", "seen": 1000, "facts": {"crypt": 1, "clevis": 1}, "waits": True}
        d = machtable.desktops({"dev-1": {}}, {"dev-1": report})[0]
        self.assertEqual((d["state"], d["level"], machtable.DESKTOP_WORDS[d["state"]]), ("unlock", "warn", "Waiting for unlock"))
        r = ui.desktop_row({"name": "dev-1", "kind": "", "report": report})
        self.assertEqual((r["cells"]["state"]["text"], r["menu"][0]["do"]), ("Waiting for unlock", "run:unlock:dev-1"))
        v = {"name": "dev-1", "row": d, "report": report, "block": {"unlock": {"rings": ["infra"]}}}
        place = ui.desktop_place(v)
        self.assertEqual((place["parts"][0]["kind"], place["parts"][0]["title"], place["parts"][0]["button"]["do"]), ("banner", "Waiting for unlock", "run:unlock:dev-1"))
        self.assertEqual(place["menu"][0]["label"], "Unlock disk")
        self.assertNotIn("banner", [p["kind"] for p in ui.desktop_place(dict(v, locked=True))["parts"]])
        self.assertNotIn("Unlock disk", [m["label"] for m in ui.desktop_place(dict(v, block={}, report=dict(report, waits=False)))["menu"]])
        group = ui.waiting_part({"machines": [], "pcs_waiting": ["dev-1"]})[0]
        self.assertEqual([(x["title"], x["go"], x["buttons"][0]["do"]) for x in group["rows"]], [("dev-1", "/desktops/dev-1", "run:unlock:dev-1")])
        self.assertFalse(group.get("buttons"))


class TestOnTheControlNode(FormsBase):
    PCS, network = Network.PCS, Network.network

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared"))

    def waits(self, *names, seen=None):
        """papaya's report says that these ask its Tang server in vain; dev-1 reported `seen` seconds ago."""
        os.makedirs(os.path.join(self.c.reports_dir, "clients"), exist_ok=True)
        util.write_text(os.path.join(self.c.reports_dir, "papaya.txt"), "tang_asks=infra %s,\n" % ",".join(names))
        path = clientagent.report_path(self.c.reports_dir, "dev-1")
        util.write_text(path, "crypt 1\nclevis 1\nchassis laptop\n")
        os.utime(path, (time.time() - (seen or 0),) * 2)

    def test_said_wherever_a_machine_says_it(self):
        self.log_in()
        self.network()
        self.waits("dev-1", "fig", seen=900)
        row = next(c for c in self.c.clients() if c["name"] == "dev-1")
        self.assertTrue(row["waits"])
        self.assertEqual(self.c.pcs_waiting(), ["dev-1"])
        machine = {"name": "fig", "way": "by itself", "line": "via papaya", "chip": "Tang", "rings": [], "power_cut": "opens"}
        with mock.patch.object(self.c, "unlock_picture", lambda: [dict(machine)]), mock.patch.object(self.c, "unlock_kit_state", lambda who: {}):
            got = self.call("GET", "/api/unlock")
            status, page = self.ask("/unlock")
        self.assertEqual((got[0], {p["name"]: (p["kind"], p["waits"]) for p in got[1].get("pcs") or []}.get("dev-1")), (200, ("laptop", True)), got[1])
        self.assertEqual(status, 200)
        self.assertIn("dev-1 waits for unlock", page)
        self.assertIn("PCs and laptops", page)
        for path in ("/desktops/dev-1", "/", "/machines", "/devices"):
            status, page = self.ask(path)
            self.assertEqual((status, "Waiting for unlock" in page), (200, True), path)
        with mock.patch.object(self.c, "watch_of", lambda t: "phone" if t == "w" else None), mock.patch.object(self.c, "role_of", lambda *a, **k: "admin"):
            got = self.call("GET", "/api/watch", token="w")[1]
        self.assertEqual([(w["name"], "away" in w) for w in got["waiting_pcs"]], [("dev-1", False)])
        rows = [dict(r, waits_away=True) if r["name"] == "dev-1" else r for r in self.c.clients()]
        with mock.patch.object(self.c, "watch_of", lambda t: "phone" if t == "w" else None), mock.patch.object(self.c, "role_of", lambda *a, **k: "admin"), \
                mock.patch.object(self.c, "clients", lambda *a, **k: rows):
            self.assertEqual([(w["name"], w.get("away")) for w in self.call("GET", "/api/watch", token="w")[1]["waiting_pcs"]], [("dev-1", True)])
        self.assertNotIn("dev-1", [w["name"] for w in got["waiting"]])
        self.waits("dev-1", seen=0)                                 # it reported since: it runs
        self.assertEqual(self.c.pcs_waiting(), [])
        self.assertNotIn("waits", next(c for c in self.c.clients() if c["name"] == "dev-1"))

    def test_the_button_is_a_job_like_a_machines(self):
        self.log_in()
        self.network()
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts, **k: started.append((action, list(hosts))) or "20261230-200000-abcdef"):
            self.assertEqual(self.call("POST", "/api/jobs", {"action": "unlock", "hosts": ["dev-1"]})[0], 200)
        self.assertEqual(started, [("unlock", ["dev-1"])])
        self.assertEqual(self.c.argv("unlock", ["dev-1"])[-2:], [self.c.fleet_path, "dev-1"])
        self.assertTrue(self.c.has_pc("dev-1"))
        self.assertFalse(self.c.has_pc("fig"))

    def test_an_offline_pc_keeps_only_the_binding_it_reported(self):
        self.log_in()
        name = "dev-2"
        f = self.network()
        old, new = (hashlib.sha256(p).hexdigest()[:12] for p in (b"old", b"new"))
        row = {"name": name, "state": "on", "seen": 990, "facts": {"bound_to": old}}
        policy = self.enterContext(mock.patch.object(self.c, "_pc_policy", side_effect=lambda n, line="unlock": "" if line == "unlock_away" else want))
        self.enterContext(mock.patch.object(self.c, "clients", return_value=[row]))
        self.enterContext(mock.patch("kiwiserver.control.subprocess.run", return_value=mock.Mock(returncode=0)))
        self.enterContext(mock.patch.object(self.c, "_sync_store"))
        settle = self.enterContext(mock.patch.object(self.c, "_settle_tang"))
        want = old
        self.c.pc_bind_tick(now=1000)
        self.assertEqual(tangkeys.bound_to(f)[name]["on"], {"infra": "papaya"})
        tangkeys.keep_applied(f)
        self.assertNotIn("dev-1", tangkeys.applied(f))     # never confirmed
        f.raw["clients"][name]["unlock"]["rings"] = ["home"]
        f = self.fleet(f.raw)
        want = new
        row["state"] = "away"
        policy.reset_mock()
        self.c.pc_bind_tick(now=1000)
        policy.assert_not_called()
        self.assertIn(name, tangkeys.allowed(f, "infra"))
        self.assertIn(name, tangkeys.allowed(f, "home"))
        f.raw["clients"][name]["unlock"]["at_boot"] = "on-demand"
        self.assertIn(name, tangkeys.bound(f, "infra"))
        self.assertNotIn(name, tangkeys.allowed(f, "infra"))
        self.assertNotIn(name, tangkeys.allowed(f, "home"))
        del f.raw["clients"][name]["unlock"]["at_boot"]
        row["state"] = "on"
        self.c.pc_bind_tick(now=1000)                    # still on the old binding
        self.assertIn(name, tangkeys.allowed(f, "infra"))
        settle.reset_mock()
        row["facts"]["bound_to"] = new
        self.c.pc_bind_tick(now=1001)
        self.c.pc_bind_tick(now=1002)
        settle.assert_called_once_with()
        self.assertNotIn(name, tangkeys.bound(f, "infra"))
        self.assertEqual(tangkeys.bound_to(f)[name]["on"], {"home": "lime"})

    def test_only_a_report_of_unbinding_releases_the_old_server(self):
        self.log_in()
        name, f = "dev-2", self.network()
        row = {"name": name, "state": "away", "seen": 990, "facts": {}}
        self.enterContext(mock.patch.object(self.c, "clients", return_value=[row]))
        self.enterContext(mock.patch.object(self.c, "_sync_store"))
        settle = self.enterContext(mock.patch.object(self.c, "_settle_tang"))
        for keep, report in (({}, {"unlock": "unbound"}), ({"at_boot": "automatic"}, {"crypt": 1, "clevis": 0})):
            with self.subTest(keep=keep):
                tangkeys.applied_now(f, name, {"rings": ["infra"]})
                f.raw["clients"][name] = {"unlock": dict(keep, rings=["infra"])}
                self.fleet(f.raw)
                self.c.set_computer(name, rings=[])
                f = config.Fleet.load(self.c.fleet_path)
                self.assertEqual(f.raw["clients"][name], {"unlock": keep} if keep else {})
                if not keep:
                    # The fleet file can also leave just the PC's name.
                    with mock.patch.dict(f.raw["clients"], {name: None}):
                        self.assertIn(name, tangkeys.allowed(f, "infra"))
                settle.reset_mock()
                for state, seen, facts in (("away", 990, report), ("on", 10, report), ("on", 990, {}),
                                            ("on", 990, {"unlock": "bound", "agent": "76"}),
                                            ("on", 990, {"bound_to": "123456789abc"})):
                    row.update(state=state, seen=seen, facts=facts)
                    self.c.pc_bind_tick(now=1000)
                    self.assertIn(name, tangkeys.allowed(f, "infra"))
                settle.assert_not_called()
                row.update(facts=report)
                if keep:
                    self.c._pc_bind_tried = {name: ["123456789abc", {}]}
                with mock.patch("kiwiserver.control.subprocess.run", return_value=mock.Mock(returncode=0)) as run:
                    self.c.pc_bind_tick(now=1000)
                    self.c.pc_bind_tick(now=1001)
                    if keep:
                        self.assertEqual([call.args[0][-3:] for call in run.call_args_list], [[name, "--lend", "--over"]])
                    else:
                        run.assert_not_called()
                self.assertNotIn(name, tangkeys.applied(f))
                settle.assert_called_once_with()
                self.assertNotIn(name, tangkeys.allowed(f, "infra"))
                self.c.set_computer(name, rings=["home"])
                f = config.Fleet.load(self.c.fleet_path)
                self.assertNotIn(name, tangkeys.allowed(f, "infra"))
                self.assertIn(name, tangkeys.allowed(f, "home"))

    def test_a_binding_without_a_known_host_is_saved_once_under_the_gate(self):
        self.log_in()
        f = self.network()
        name, have = "dev-2", "0123456789ab"
        row = {"name": name, "state": "on", "seen": 990, "facts": {"bound_to": have}}
        got = {"rings": ["infra"], "threshold": 1}
        locks = []
        apply = tangkeys.applied_now

        def record(*args):
            locks.append(self.c.lock.locked())
            apply(*args)

        with mock.patch.object(self.c, "clients", return_value=[row]), mock.patch.object(self.c, "_pc_policy", return_value=have), \
                mock.patch.object(self.c, "_pc_wants", return_value={name: got}), mock.patch.object(tangkeys, "applied_now", record), \
                mock.patch.object(self.c, "_sync_store", side_effect=lambda: locks.append(self.c.lock.locked())):
            self.c.pc_bind_tick(now=1000)
            self.assertEqual(tangkeys.applied(f)[name], got)
            self.c.pc_bind_tick(now=1001)
        self.assertEqual(locks, [True, True])

    def test_rotation_and_confirmation_are_exclusive(self):
        self.log_in()
        f, name = self.network(), "dev-2"
        tangkeys.applied_now(f, name, {"rings": ["infra"]})
        apply = tangkeys.applied_now

        def record(*args):
            from concurrent.futures import ThreadPoolExecutor
            def can_enter():
                if not tangkeys._LOCK.acquire(blocking=False):
                    return False
                tangkeys._LOCK.release()
                return True
            with ThreadPoolExecutor(1) as pool:
                self.assertFalse(pool.submit(can_enter).result())
            apply(*args)

        with mock.patch.object(tangkeys, "applied_now", record):
            tangkeys.note_renewed(f, name)
        tangkeys.applied_now(f, name, {"rings": ["infra"]})
        self.assertNotIn(name, tangkeys.applied(f))

    def test_a_cached_policy_neither_retires_a_key_nor_ends_a_loan(self):
        self.log_in()
        f, name = self.network(), "dev-2"
        home = hashlib.sha256(b'{"t":1}').hexdigest()[:12]
        row = {"name": name, "state": "on", "facts": {"bound_to": home}}
        self.c._pc_fallback.add((name, home, False))
        self.c._pc_bind_tried = {name: [home, {}]}
        with self.subTest("loan"):
            self.assertEqual(self.asked_for(f, row, reports=[(1000, "home")]), [])
            self.assertIn(name, self.c._pc_bind_tried)
        tangkeys.note_renewed(f, name, [home, ""])
        with self.subTest("rotation"):
            self.assertEqual(self.asked_for(f, row, reports=[(1001, "home")]), [])
        self.c._pc_fallback.clear()
        self.assertEqual(self.asked_for(f, row, reports=[(1002, "home")]), [["tang", name, "--bound"]])

    def test_cached_away_policy_cannot_end_a_loan_or_rotation(self):
        self.log_in()
        f, name = self.network(), "dev-2"
        f.raw["clients"][name]["unlock"]["away"] = "on-demand"
        policy = {"t": 1}
        have = hashlib.sha256(clientagent.policy_bytes(policy)).hexdigest()[:12]
        row = dict(name=name, state="on", seen=990, facts=dict(bound_to=have, away_to=have))
        util.write_text(os.path.join(self.c.run, "client-unlock", name + ".away.json"), json.dumps(policy))
        self.c._pc_bind_tried = {name: [have + have, {}]}
        with mock.patch.object(self.c, "clients", return_value=[row]), mock.patch.object(self.c, "_sync_store"), \
                mock.patch.object(self.c, "_pc_policy", return_value=have), mock.patch("kiwiserver.control.subprocess.run") as run:
            run.return_value = mock.Mock(returncode=1, stderr="offline")
            self.assertEqual(self.c._client_unlock(f, name, away=True), policy)
            run.return_value = mock.Mock(returncode=0, stdout=json.dumps(policy), stderr="")
            self.c._client_unlock(f, name)
            self.assertEqual(self.c.pc_bind_tick(now=1000), [])
            self.assertIn(name, self.c._pc_bind_tried)
            tangkeys.note_renewed(f, name, [have, have])
            self.assertEqual(self.c.pc_bind_tick(now=1001), [])
            self.c._client_unlock(f, name, away=True)
            self.assertEqual(self.c.pc_bind_tick(now=1002), [name])
            self.assertEqual(run.call_args.args[0][-1], "--bound")

    def test_a_save_during_the_policy_check_does_not_confirm_other_servers(self):
        self.log_in()
        name, f = "dev-2", self.network()
        have = "123456789abc"
        row = {"name": name, "state": "on", "seen": 990, "facts": {"bound_to": have}}
        def policy(n, line="unlock"):
            if line == "unlock_away":
                f.raw["clients"][name]["unlock"]["rings"] = ["home"]
                self.fleet(f.raw)
                return ""
            return have
        tangkeys.applied_now(f, name, {"rings": ["infra"]})
        with mock.patch.object(self.c, "clients", return_value=[row]), mock.patch.object(self.c, "_pc_policy", policy), \
                mock.patch.object(self.c, "_sync_store"), mock.patch.object(self.c, "_settle_tang"):
            self.c.pc_bind_tick(now=1000)
        self.assertIn(name, tangkeys.allowed(self.fleet(f.raw), "infra"))

    def test_a_cached_policy_is_no_confirmation_of_the_new_settings(self):
        self.log_in()
        f, name = self.network(), "dev-2"
        tangkeys.applied_now(f, name, {"rings": ["home"]})
        old = {"t": 1, "pins": {"tang": [{"url": "http://192.168.2.40:7500", "adv": {}}]}}
        util.write_text(os.path.join(self.c.run, "client-unlock", name + ".json"), json.dumps(old))
        have = hashlib.sha256(clientagent.policy_bytes(old)).hexdigest()[:12]
        row = {"name": name, "state": "on", "seen": 990, "facts": {"bound_to": have}}
        with mock.patch.object(self.c, "clients", return_value=[row]), mock.patch.object(self.c, "_sync_store"), \
                mock.patch.object(self.c, "_settle_tang"), mock.patch("kiwiserver.control.subprocess.run", return_value=mock.Mock(returncode=1, stderr="offline")):
            self.assertEqual(self.c._pc_policy(name), have)
            self.c.pc_bind_tick(now=1000)
            # The next profile lookup can succeed while the tick still has the old checksum.
            def policy(n, line="unlock"):
                if line == "unlock":
                    return have
                with mock.patch("kiwiserver.control.subprocess.run", return_value=mock.Mock(returncode=0, stdout='{"t":1}', stderr="")):
                    self.c._client_unlock(f, n)
                return ""
            with mock.patch.object(self.c, "_pc_policy", policy):
                self.c.pc_bind_tick(now=1001)
        self.assertIn(name, tangkeys.allowed(f, "home"))

    def test_a_second_report_with_a_new_binding_counts_at_once(self):
        self.log_in()
        self.network()
        with mock.patch.object(self.c, "_client_asks", return_value=("key", None)), mock.patch.object(self.c, "_has_new"), mock.patch.object(self.c, "_desk_joined"):
            for key in ("bound_to", "away_to", "away_full"):
                for have in ("0123456789ab", "123456789abc"):
                    with self.subTest(key=key, have=have):
                        self.c.client_report("dev-2", "", "", "", (key + " " + have).encode())
                        self.assertEqual(self.c._desk_facts("dev-2").get(key), have)
            for state in ("bound", "unbound"):
                self.c.client_report("dev-2", "", "", "", ("unlock " + state).encode())
                self.assertEqual(self.c._desk_facts("dev-2").get("unlock"), state)

    def test_no_old_binding_after_removal_or_rotation(self):
        self.log_in()
        f, name = self.network(), "dev-2"
        tangkeys.applied_now(f, name, {"rings": ["home"]})
        block = f.raw["clients"].pop(name)
        self.assertNotIn(name, tangkeys.bound(f, "home"))
        f.raw["clients"][name] = block
        tangkeys.note_renewed(f, name)
        self.assertNotIn(name, tangkeys.applied(f))
        self.assertNotIn(name, tangkeys.bound(f, "home"))
        # A concurrent write of the binding file can bring back the record from before rotation.
        tangkeys.applied_now(f, name, {"rings": ["home"]})
        self.assertNotIn(name, tangkeys.allowed(f, "home"))
        row = {"name": name, "state": "on", "seen": 990, "facts": {"bound_to": "123456789abc"}}
        with mock.patch.object(self.c, "clients", return_value=[row]), mock.patch.object(self.c, "_pc_policy", return_value="123456789abc"), \
                mock.patch("kiwiserver.control.subprocess.run", return_value=mock.Mock(returncode=0)), mock.patch.object(self.c, "_sync_store"):
            self.c.pc_bind_tick(now=1000)
        tangkeys.note_renewed(f, name, False)
        self.assertNotIn(name, tangkeys.applied(f))

    def test_its_disk_is_bound_anew_and_the_key_before_goes(self):
        """The control node's part: Kiwi Agent binds the disk by the binding it has, so the Tang servers answer meanwhile, and not on and on."""
        import base64
        import hashlib
        import subprocess
        self.log_in()
        f, ran = self.network(), []
        old, new = (hashlib.sha256(x).hexdigest()[:12] for x in (b'{"t":1}', b'{"t":2}'))
        profile = b"kind x\nunlock " + base64.b64encode(b'{"t":2}') + b"\n"
        row = {"name": "dev-1", "state": "on", "seen": 0, "facts": {"unlock": "bound", "bound_to": old}}
        tangkeys.note_renewed(f, "dev-1", [new, ""])
        def run(argv, **kwargs):
            if "--lend" in argv:
                self.assertFalse(self.c.lock._alone)
            if "--bound" in argv:
                self.assertTrue(self.c.lock._alone)
                self.assertEqual(kwargs["env"].get("KIWI_AGENT_REPORTS"), self.c.reports_dir)
            ran.append(argv[len(self.c.kiwi):])
            return subprocess.CompletedProcess(argv, 0, "", "")
        with mock.patch.object(self.c, "clients", lambda: [row]), mock.patch.object(self.c, "_client_profile", lambda n: (profile, "x")), \
                mock.patch("kiwiserver.control.subprocess.run", run), mock.patch.object(self.c, "_sync_store", lambda: None):
            with mock.patch.object(self.c, "_client_profile", return_value=(b"unlock " + base64.b64encode(b'{"t":1}'), "x")):
                self.assertEqual((self.c.pc_bind_tick(now=0), ran), ([], []))
            row["state"] = "away"
            self.assertEqual((self.c.pc_bind_tick(now=0), ran), ([], []))
            row["state"] = "on"
            for now in (61, 170, 5000):                                 # its last report is older than a minute: it may be off by now
                self.assertEqual((self.c.pc_bind_tick(now=now), ran), ([], []), now)
            for now in (6000, 6060, 6600, 7200, 7800, 9000):
                row["seen"] = now - 30
                self.c.pc_bind_tick(now=now)
            self.assertEqual(ran, [["unlock", self.c.fleet_path, "dev-1", "--lend"]] * 3)          # (three times, ten minutes apart)
            self.assertEqual(self.c._pc_policy("dev-1"), new)
            del ran[:]
            row["facts"]["bound_to"], row["seen"] = new, 9050
            self.assertEqual(self.c.pc_bind_tick(now=9060), ["dev-1"])
            self.assertEqual(ran, [["rotate", self.c.fleet_path, "tang", "dev-1", "--bound"]])
            tangkeys.note_renewed(f, "dev-1", False)
            del ran[:]
            self.assertEqual((self.c.pc_bind_tick(now=9100), ran), ([], []))
            row["facts"]["bound_to"], row["seen"] = old, 9990           # another Tang server chosen: the same, and over as soon as it is bound
            self.c.pc_bind_tick(now=9999)
            row["facts"]["bound_to"], row["seen"] = new, 10050
            self.c.pc_bind_tick(now=10060)
            self.assertEqual(ran, [["unlock", self.c.fleet_path, "dev-1", "--lend"], ["unlock", self.c.fleet_path, "dev-1", "--lend", "--over"]])
            del ran[:]
            row["facts"], row["seen"] = {"unlock": "bound"}, 20000      # an agent from before says nothing: left alone
            self.assertEqual((self.c.pc_bind_tick(now=20010), ran), ([], []))
            row["facts"] = {"unlock": "bound", "agent": "76"}           # bound by hand, and nobody answered yet: it is lent, and no key goes for it
            self.assertEqual(clientagent.tang_waits(f, [row]), {})
            tangkeys.note_renewed(f, "dev-1", [new, ""])
            self.assertEqual(clientagent.tang_waits(f, [row]), {"dev-1": "Its disk takes the new key within minutes."})
            self.c.pc_bind_tick(now=20010)
            self.assertEqual(ran, [["unlock", self.c.fleet_path, "dev-1", "--lend"]])
            tangkeys.note_renewed(f, "dev-1", False)

    def test_a_new_key_is_not_left_half_done_when_away_from_home_changed(self):
        """Its two policies were noted with the new key. Away from home was set to Off before its next report: they never came together again, and
        the key before answered on at home (lab, 31 Dec 2026)."""
        import base64
        import hashlib
        import subprocess
        self.log_in()
        f, ran = self.network(), []
        home, one = (hashlib.sha256(x).hexdigest()[:12] for x in (b'{"t":1}', b'{"t":1,"away":1}'))
        run = lambda argv, **k: ran.append(argv[len(self.c.kiwi) + 2:]) or subprocess.CompletedProcess(argv, 1, "", "not yet")     # noqa: E731
        unlock, more = b"unlock " + base64.b64encode(b'{"t":1}') + b"\n", b"unlock_away " + base64.b64encode(b'{"t":1,"away":1}') + b"\n"
        for profile, facts, asked in ((unlock, {}, 3), (unlock + more, {"away_full": one}, 3), (unlock + more, {"away_boot": "image"}, 3), (unlock, {"away_to": "0123456789ab"}, 0),
                                      (unlock + more, {"away_to": "0123456789ab", "away_full": one}, 0)):
            row = {"name": "dev-1", "state": "on", "facts": dict(facts, bound_to=home)}
            tangkeys.note_renewed(f, "dev-1", [home, "ba9876543210"])
            del ran[:]
            self.c.__dict__.pop("_pc_bound_asked", None)
            with mock.patch.object(self.c, "clients", lambda: [row]), mock.patch.object(self.c, "_client_profile", lambda n: (profile, "x")), \
                    mock.patch("kiwiserver.control.subprocess.run", run), mock.patch.object(self.c, "_sync_store", lambda: None), mock.patch.object(util, "warn"):
                for now in range(1000, 2260, 60):           # 21 reports, one a minute: asked with the first (685 s, lab, 1 Jan 2027), then every ten minutes
                    row["seen"] = now - 10
                    self.c.pc_bind_tick(now=now)
                    self.assertEqual(len(ran), min(asked, 1 + (now - 1000) // 600))
            self.assertEqual(ran, [["tang", "dev-1", "--bound"]] * asked, facts)

    def asked_for(self, f, row, argv_rc=0, reports=(), policy=b'{"t":1}'):
        """What the control node starts for these reports: [(the time, place)]."""
        import base64
        import subprocess
        ran = []
        run = lambda argv, **k: ran.append(argv[len(self.c.kiwi) + 2:]) or subprocess.CompletedProcess(argv, argv_rc, "", "no answer")     # noqa: E731
        with mock.patch.object(self.c, "clients", lambda: [row]), mock.patch.object(self.c, "_client_profile", lambda n: (b"unlock " + base64.b64encode(policy) + b"\n", "x")), \
                mock.patch("kiwiserver.control.subprocess.run", run), mock.patch.object(self.c, "_sync_store", lambda: None), mock.patch.object(util, "warn"):
            for now, place in reports:
                row["seen"], row["facts"]["place"] = now - 10, place
                self.c.pc_bind_tick(now=now)
        return ran

    def test_a_key_before_that_cannot_go_now_is_not_asked_for_every_minute(self):
        """Its Tang server is away: the same command ran with every report, up to three minutes each."""
        import hashlib
        self.log_in()
        f, home = self.network(), hashlib.sha256(b'{"t":1}').hexdigest()[:12]
        tangkeys.note_renewed(f, "dev-1", [home, ""])
        row = {"name": "dev-1", "state": "on", "facts": {"bound_to": home}}
        self.assertEqual(self.asked_for(f, row, 1, [(now, "here") for now in range(1000, 2260, 60)]), [["tang", "dev-1", "--bound"]] * 3)

    def test_a_second_new_key_soon_after_the_first_waits_for_nothing(self):
        """The time of the first one's end was still noted when the second began before another report: its key before answered 529 s longer (lab, 1 Jan 2027)."""
        import hashlib
        self.log_in()
        f, home = self.network(), hashlib.sha256(b'{"t":1}').hexdigest()[:12]
        bound, second = [["tang", "dev-1", "--bound"]], hashlib.sha256(b'{"t":2}').hexdigest()[:12]
        row = {"name": "dev-1", "state": "on", "facts": {"bound_to": home}}
        tangkeys.note_renewed(f, "dev-1", [home, ""])
        self.assertEqual(self.asked_for(f, row, 0, [(1000, "here")]), bound)
        row["facts"]["bound_to"] = second
        tangkeys.note_renewed(f, "dev-1", [second, ""])
        self.assertEqual(self.asked_for(f, row, 0, [(1060, "here")], policy=b'{"t":2}'), bound)

    def test_away_from_home_its_three_tries_are_not_used_up_for_home(self):
        self.log_in()
        f = self.network()
        row = {"name": "dev-1", "state": "on", "facts": {"bound_to": "0123456789ab"}}
        self.assertEqual(len(self.asked_for(f, row, 0, [(now, "hotel") for now in range(1000, 9000, 60)])), 3)
        self.assertEqual(len(self.asked_for(f, row, 0, [(now, "home") for now in range(9000, 17000, 60)])), 3)
        # One that goes to and fro gets no more than that
        self.assertEqual(self.asked_for(f, row, 0, [(now, ("home", "hotel")[now // 60 % 2]) for now in range(17040, 25000, 60)]), [])

    def test_a_rotation_that_was_cut_off_goes_on(self):
        """One Tang server had its new key, the other not yet, and the note was gone: the key before answered there for good (outside review)."""
        import base64
        import hashlib
        import subprocess
        self.log_in()
        f, ran = self.network(), []
        home = hashlib.sha256(b'{"t":1}').hexdigest()[:12]
        tangkeys.note_renewed(f, "dev-1")
        self.c._pc_fallback.add(("dev-1", home, False))

        def run(argv, **k):
            ran.append(argv[len(self.c.kiwi) + 2:])
            if len(ran) == 2:       # (the second try reaches them all)
                tangkeys.note_renewed(f, "dev-1", [home, ""])
                self.c._pc_fallback.clear()
            return subprocess.CompletedProcess(argv, 0, "", "")
        row = {"name": "dev-1", "state": "on", "facts": {"bound_to": home}}
        with mock.patch.object(self.c, "clients", lambda: [row]), mock.patch.object(self.c, "_client_profile", lambda n: (b"unlock " + base64.b64encode(b'{"t":1}') + b"\n", "x")), \
                mock.patch("kiwiserver.control.subprocess.run", run), mock.patch.object(self.c, "_sync_store", lambda: None):
            for now in range(1000, 1720, 60):
                row["seen"] = now - 10
                self.c.pc_bind_tick(now=now)
        self.assertEqual(ran[:3], [["tang", "dev-1"], ["tang", "dev-1"], ["tang", "dev-1", "--bound"]])

    def test_its_slot_for_away_from_home_is_bound_the_same_way(self):
        """Only the two new bindings together allow retirement."""
        import base64
        import hashlib
        import subprocess
        self.log_in()
        f, ran = self.network(), []
        home, new, old = (hashlib.sha256(x).hexdigest()[:12] for x in (b'{"t":1}', b'{"t":1,"new":1}', b'{"t":1,"old":1}'))
        lines = [b"unlock " + base64.b64encode(b'{"t":1}'), b"unlock_away " + base64.b64encode(b'{"t":1,"new":1}')]
        run = lambda argv, **k: ran.append(argv[len(self.c.kiwi) + 2:]) or subprocess.CompletedProcess(argv, 0, "", "")     # noqa: E731
        lend, over, bound = ["dev-1", "--lend"], ["dev-1", "--lend", "--over"], ["tang", "dev-1", "--bound"]
        for facts, renewed, want in (({}, False, [lend, over]), ({"away_to": old}, True, [lend, bound]), ({"away_to": old, "away_full": new}, True, []),
                                      ({"away_boot": "image"}, True, [bound]), ({"away_to": new}, False, [])):
            row = {"name": "dev-1", "state": "on", "seen": 990, "facts": dict(facts, bound_to=home)}
            tangkeys.note_renewed(f, "dev-1", [home, new] if renewed else False)
            del ran[:]
            self.c.__dict__.pop("_pc_bind_tried", None)
            self.c.__dict__.pop("_pc_bound_asked", None)
            with mock.patch.object(self.c, "clients", lambda: [row]), mock.patch.object(self.c, "_client_profile", lambda n: (b"\n".join(lines) + b"\n", "x")), \
                    mock.patch("kiwiserver.control.subprocess.run", run), mock.patch.object(self.c, "_sync_store", lambda: None):
                self.c.pc_bind_tick(now=1000)
                row["facts"]["away_to"] = new
                if len(want) > 1:
                    self.c.pc_bind_tick(now=1010)
            self.assertEqual(ran, want, facts)

    def test_a_tang_server_that_is_away_does_not_hold_up_the_timer(self):
        """Its questions wait up to three minutes for each PC, and the same timer unlocks the machines that wait."""
        import threading
        self.log_in()
        asked, goes = [], threading.Event()
        def tick():
            asked.append(1)
            goes.wait(20)
            if len(asked) == 2:
                raise KiwiError("no answer")
        with mock.patch.object(self.c, "pc_bind_tick", tick), mock.patch.object(util, "warn") as warned:
            began = time.monotonic()
            for _ in range(3):
                self.c.pc_bind_beside()
            self.assertLess(time.monotonic() - began, 5)
            goes.set()
            self.c._pc_binding.join(20)
            self.assertEqual(len(asked), 1)         # (one at a time)
            self.c.pc_bind_beside()
            self.c._pc_binding.join(20)
            self.assertEqual((len(asked), warned.call_count), (2, 1))

    def test_ring_off_confirmation_names_the_only_laptop(self):
        self.log_in()
        self.network(pcs={"dev-1": self.PCS["dev-1"]})
        machines = [{"name": "papaya", "serves": [{"ring": "infra", "on": True, "unlocks": [], "alone": []}]}]
        with mock.patch.object(self.c, "unlock_picture", return_value=machines):
            status, action, _ = self.call("POST", "/api/act", {"do": "ring:off:infra", "here": "/unlock"})
        self.assertEqual(status, 200)
        self.assertIn("Dev-1 then waits for Unlock disk after a restart.", action["confirm"])
        self.assertNotIn("No machine waits", action["confirm"])

    def test_a_failed_server_lookup_does_not_claim_a_server_is_missing(self):
        self.log_in()
        self.network()
        self.waits()
        with mock.patch.object(machtable, "rings_of", side_effect=OSError("unreadable")):
            status, page = self.ask("/desktops/dev-1")
        self.assertEqual(status, 200)
        self.assertNotIn("No machine runs the Tang server", page)
        self.assertIn("encrypted, bound to the network", page)

    def test_a_tang_server_names_the_pcs_it_unlocks(self):
        """Turning it off keeps them waiting too: the question before it said that no machine waits."""
        from kiwiserver import ui
        pc = lambda n, rings, need=1: {"name": n, "rings": [{"ring": r, "server": r, "on": True} for r in rings], "threshold": need}      # noqa: E731
        serves = lambda on=True, who=(), alone=(): [{"name": "papaya", "serves": [{"ring": "infra", "on": on, "unlocks": list(who), "alone": list(alone)}]}]    # noqa: E731
        one, three = [pc("dev-1", ["infra"])], [pc("dev-1", ["infra"]), pc("dev-2", ["infra", "home"], 2), pc("desk-1", ["infra", "home"]), pc("desk-2", ["home"])]
        ask = lambda *a: ui.tang_rows(*a)[0]["switch"]["ask"][1].split(". ")[0]             # noqa: E731
        self.assertEqual(ui.tang_rows(serves(), one)[0]["sub"], "Unlocks dev-1")
        self.assertEqual(ui.tang_rows(serves(who=["fig"]), three)[0]["sub"], "Unlocks fig and 3 PCs")
        self.assertEqual(ask(serves(), one), "Dev-1 then waits for Unlock disk after a restart")
        self.assertEqual(ask(serves(who=["fig"]), three), "2 PCs then wait for Unlock disk after a restart")
        self.assertEqual(ask(serves(who=["fig"], alone=["fig"]), one), "Fig and dev-1 then wait for Unlock disk after a restart")
        self.assertEqual(ask(serves(who=["fig"]), three[2:3]), "No machine waits for it.")
        self.assertEqual(ui.tang_rows(serves(False, who=["fig"]), three)[0]["sub"], "Off: 2 PCs wait for you")

    def test_what_a_new_key_waits_for(self):
        f = self.network()
        tangkeys.note_renewed(f, "dev-1")
        for state, facts, words in (("away", {"bound_to": "0" * 12}, "offline"), ("never", {}, "to report"), ("on", {"crypt": 1}, "update its agent"),
                                    ("on", {"bound_to": "0" * 12}, "within minutes")):
            self.assertIn(words, clientagent.tang_waits(f, [{"name": "dev-1", "state": state, "facts": facts}])["dev-1"])
        self.assertEqual(clientagent.parse("bound_to 0123456789ab\n")["bound_to"], "0123456789ab")
        self.assertNotIn("bound_to", clientagent.parse("bound_to ../../x\n"))


if __name__ == "__main__":
    unittest.main()
