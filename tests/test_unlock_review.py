"""The outside review of Disk unlock (26 Dec 2026): each finding found true here, with the test that failed before its repair.
Saving from a machine's row (unlockset.py, ui.py), the shared `validate`, a refusal of the control node, the Tang key rotation
script, the planned restart, the control node's own Unlock disk beside other jobs, the window's guard and the LUKS password's
way on the control node's LAN."""
import os
import shutil
import sys
import unittest
from unittest import mock

import test_kiwiserver as t
import test_tang_keys
import test_unlock_set as us
from kiwiserver import cli, config, controlsync, form, luks, tangkeys, ui, unlock, unlockset, util
from kiwiserver.util import KiwiError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def picture_row(**kw):
    """A machine's row of unlock.picture with what Disk unlock's controls read."""
    return dict({"name": "lychee", "way": "Tang", "target": "debian", "rings": [{"ring": "infra", "server": "papaya", "path": "the LAN"}],
                 "threshold": 1, "over_ssh": True, "ssh_from": [], "ssh_nets": [], "leash_min": 0, "leash_can": True}, **kw)


SERVES = [{"name": "papaya", "serves": [{"ring": "infra"}]}, {"name": "lime", "serves": [{"ring": "home"}]}]


class TestTheRow(us.Controls):
    def test_the_last_tang_server_without_boot_ssh_says_only_its_password_is_left(self):
        """Finding 1: with Boot SSH off, turning off its last Tang server still promised Unlock disk."""
        m = picture_row(over_ssh=False)
        sw = next(r["switch"] for r in ui.tang_controls(SERVES + [m], m) if r["title"] == "papaya")
        self.assertEqual(sw["ask"][1], "After Apply only its LUKS password at its screen unlocks it.")
        m = picture_row()
        sw = next(r["switch"] for r in ui.tang_controls(SERVES + [m], m) if r["title"] == "papaya")
        self.assertIn("Unlock disk", sw["ask"][1])

    def test_its_only_tang_server_on_its_lan_stays_while_reboot_on_tang_loss_is_on(self):
        """Finding 3: Reboot on Tang loss was checked only when it was set, not when its Tang server went."""
        m = picture_row(leash_min=15, rings=[{"ring": "infra", "server": "papaya", "path": "the LAN"},
                                             {"ring": "home", "server": "lime", "path": "by tunnel"}])
        with self.assertRaisesRegex(KiwiError, "needs a Tang server on its LAN. Turn it off first"):
            unlockset.check(m, "tang-off", "infra")
        unlockset.check(m, "tang-off", "home")              # (another one: fine)
        unlockset.check(dict(m, leash_min=0), "tang-off", "infra")

    def test_a_leash_that_cannot_work_is_refused_before_the_disk_changes(self):
        """Finding 3: an apply found the leash impossible only after it had bound the disk anew."""
        f = us.network(self, lychee={"leash": 15})
        h = f.hosts["lychee"]
        rebind = mock.Mock()
        with mock.patch.object(unlock, "tree", return_value={"pin": "tang"}), \
                mock.patch.object(unlock.luks, "current_key", lambda host: "k"), \
                mock.patch.object(unlock.remote, "run", lambda *a, **k: b""), \
                mock.patch.object(unlock, "_rebind", rebind), \
                mock.patch.object(unlock, "leash_script", mock.Mock(side_effect=KiwiError("lychee: unlock.leash needs a Tang server"))):
            with self.assertRaisesRegex(KiwiError, "unlock.leash needs"):
                unlock.bind(h, object(), {})
        rebind.assert_not_called()

    def test_without_tang_servers_an_apply_takes_its_leash_away(self):
        """Finding 3: the apply of a machine without Tang servers never ran REMOVE_LEASH."""
        src = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", "cli.py"))
        # (before the binding goes: that may have to wait for the machine's next start, and its Tang servers may be gone by then)
        self.assertRegex(src, r"(?s)def without_tang\(.*remote\.run\(tgt, unlock\.REMOVE_LEASH\).*unlock\.unbind_rings\(h, tgt\).*def renew_boot_ssh\(")

    def test_allowed_networks_as_typed_on_the_settings_tab_go_from_the_row(self):
        """Finding 4: 192.168.2.7 typed on the Settings tab was compared with 192.168.2.7/32 and stayed."""
        f = us.network(self, ssh_from=["192.168.2.7", "10.8.0.0/16"])
        f = self.set_from_row(f, "fig", "from-off", "192.168.2.7/32")
        self.assertEqual(self.shown(f, "fig", "ssh_from"), ["10.8.0.0/16"])

    def test_the_last_inherited_network_is_refused_in_words(self):
        """Finding 4: with the network's own Allowed networks, turning the last one off changed nothing, silently."""
        f = us.network(self)
        raw = util.read_text(f.path).replace("defaults:\n", "defaults:\n  unlock:\n    ssh_from:\n    - 10.8.0.0/16\n", 1)
        util.write_text(f.path, raw)
        f = config.Fleet.load(f.path)
        with self.assertRaisesRegex(KiwiError, "its last network: without one, the network's ones apply"):
            unlockset.typed(self.groups(f, "fig"), "fig", "from-off", "10.8.0.0/16")
        m = picture_row(target="ucore", ssh_from=["10.8.0.0/16"], ssh_nets=[["10.8.0.0/16", "VPN"]])
        sw = next(r["switch"] for r in ui.boot_ssh_controls(m, True, 1)["expand"] if r["title"] == "10.8.0.0/16")
        self.assertEqual(sw["ask"][0], "Boot SSH from anywhere?")          # (one picked: off means any address)

    def test_reboot_on_tang_loss_is_5_to_60_minutes_on_the_row_and_in_settings(self):
        """Finding 5: the row took 90 minutes, and `validate` took any number (3 and 1000 too)."""
        f = us.network(self)
        with self.assertRaisesRegex(KiwiError, "0 \\(off\\) or 5 to 60 minutes"):
            self.set_from_row(f, "lychee", "leash", "90")
        for bad in (3, 90, 1000):
            f = us.network(self, lychee={"leash": bad})
            self.assertIn("lychee: unlock.leash is 0 (off) or 5 to 60 minutes", f.hosts["lychee"].validate(self.roles))
        for fine in (0, 5, 60, True):
            f = us.network(self, lychee={"leash": fine})
            self.assertFalse([e for e in f.hosts["lychee"].validate(self.roles) if "leash" in e], fine)

    def test_allowed_networks_on_dropbear_are_refused_with_or_without_tang_servers(self):
        """Finding 5: Debian without Tang servers, and Armbian, took Allowed networks that Dropbear ignores."""
        f = us.network(self, lychee={"rings": [], "ssh_from": ["10.8.0.0/16"]})
        self.assertTrue([e for e in f.hosts["lychee"].validate(self.roles) if "ssh_from works on CoreOS only" in e])

    def test_validate_refuses_its_own_tang_server_in_the_rows_words(self):
        """Brief 2c: `validate` and the Settings tab took a machine's own Tang server; only an apply refused it."""
        f = us.network(self)
        data = config.Fleet.load(f.path)
        doc = form.Doc.parse(util.read_text(f.path))
        doc.apply("lime", {("unlock", "rings"): ["home"]})        # (lime runs the Tang server home)
        util.write_text(f.path, doc.dump())
        f = config.Fleet.load(f.path)
        self.assertIn("lime: unlock.rings: lime runs this Tang server: it cannot unlock itself", f.hosts["lime"].validate(self.roles))
        with self.assertRaisesRegex(KiwiError, "lime runs this Tang server: it cannot unlock itself"):
            unlockset.typed(self.groups(data, "lime"), "lime", "tang-on", "home")

    def test_allowed_networks_hold_for_a_controllers_key_too(self):
        """Finding 14: on CoreOS the fleet's unlock key had from=, a controller's own key (it sends the LUKS password too) not."""
        f = us.network(self, ssh_from=["10.8.0.0/16"])
        h = f.hosts["fig"]
        with mock.patch.object(unlock, "authorized_line", lambda host: "fleet-key"), \
                mock.patch.object(unlock, "controller_keys", lambda fleet: {"phone": "ssh-ed25519 AAAAphone phone"}):
            lines = unlock.authorized_lines(h)
        self.assertEqual(lines[1], 'restrict,from="10.8.0.0/16",command="%s" ssh-ed25519 AAAAphone' % unlock._COREOS_COMMAND)
        with mock.patch.object(unlock, "authorized_line", lambda host: "fleet-key"), \
                mock.patch.object(unlock, "controller_keys", lambda fleet: {"phone": "ssh-ed25519 AAAAphone phone"}):
            self.assertNotIn("from=", unlock.authorized_lines(us.network(self).hosts["fig"])[1])

    def test_boot_ssh_off_says_a_tunnels_tang_servers_go_with_it(self):
        """Finding 12: a machine whose Tang servers come by tunnel (its openers use Boot SSH) was told only about its password."""
        m = picture_row(target="coreos", tunnel=True)
        ask = ui.boot_ssh_controls(m, True, 1)["switch"]["ask"]
        self.assertEqual(ask[1], "Its Tang servers reach lychee over Boot SSH: it then waits at its screen. Apply makes it so.")

    def test_two_of_three_is_said_so(self):
        """Finding 15: two required out of three was "all" in the Boot SSH row."""
        m = picture_row(threshold=2, rings=[{"ring": r, "server": s, "path": "the LAN"} for r, s in
                                            (("infra", "papaya"), ("home", "lime"), ("far", "medlar"))])
        ssh = next(r for r in ui.ways_to_unlock(SERVES + [m], m) if r["title"] == unlock.SSH)
        self.assertEqual(ssh["sub"], "Not used: 2 of 3 Tang servers are required")

    def test_a_tang_server_switched_off_is_said_off_inside_its_row(self):
        """Finding 15: a Tang server switched off still said "Unlocks lychee" inside the machine's row."""
        m = picture_row(rings=[{"ring": "infra", "server": "papaya", "path": "the LAN", "on": False}])
        r = next(r for r in ui.tang_controls(SERVES + [m], m) if r["title"] == "papaya")
        self.assertEqual(r["sub"], "Off: lychee waits for you")

    def test_not_applied_says_why_an_apply_is_needed(self):
        """The coordinator's check of 26 Dec 2026: a saved unlock setting waits for an apply (web.APPLY_ONLY); its row says why."""
        m = picture_row()
        r = ui.ways_to_unlock(SERVES + [m], m, pending=True)[0]
        self.assertEqual(r["title"], "Not applied")
        self.assertIn("LUKS password", r["info"])
        self.assertLessEqual(len(r["info"]), 140)


class TestTheControlNodesAnswer(unittest.TestCase):
    def test_a_refusal_for_this_account_is_a_refusal_not_a_node_away(self):
        """Finding 6: a 403 (or 423) raised, `control settings` said "not reached", and Kiwi Server saved it into its own copy."""
        for status, body, said in ((403, {"error": "role", "needs": "admin"}, "your account may not change settings there"),
                                   (423, {"error": "frozen"}, "frozen")):
            api = mock.Mock()
            api.call.return_value = (status, body)
            with mock.patch.object(controlsync, "api_for", lambda d, k=None, timeout=0: (api, None)):
                got = controlsync.settings_api("/nowhere", [{"host": "lychee", "values": {"unlock.ssh": "no"}}])
            self.assertEqual((got["done"], got["error"], got["host"]), (0, said, "lychee"))

    def test_kiwi_server_takes_a_refused_change_back(self):
        """Finding 7: a change the control node refused stayed in Kiwi Server's document, and the next Save sent it again
        (Kiwi Server's window is not run here: what its unlock_set does is read from its source)."""
        src = util.read_text(os.path.join(ROOT, "gui", "kiwi-server-gui"))
        body = src[src.index("    def unlock_set(self, what, value, host):"):]
        body = body[:body.index("\n    def ", 10)]
        self.assertRegex(body, r"had = copy\.deepcopy\(self\.doc\.data\)[\s\S]*if where == \"node\" and done is False:"
                               r"[\s\S]*self\.doc\.data, self\.doc\.dirty = had, False")


class TestTheRotation(unittest.TestCase):
    def setUp(self):
        self.s = test_tang_keys.Sandbox(self)

    def test_a_rotation_cut_off_after_its_copy_is_finished_and_the_machine_keeps_answering(self):
        """Finding 16: cut off after the copy of its key, `new` skipped it next time, and `done` took the current key's link."""
        self.s.t("may", "1", "quince")
        self.s.t("new", "quince")                       # (its first key)
        m = os.path.join(self.s.db(), "machines")
        old = open(os.path.join(m, "quince.thp")).read()
        for e in ("jwk", "thp", "adv"):                 # (where it was cut off)
            shutil.copy(os.path.join(m, "quince." + e), os.path.join(m, "quince.old." + e))
        self.s.t("new", "quince")
        self.assertNotEqual(open(os.path.join(m, "quince.thp")).read(), old)
        self.assertTrue(self.s.answers("quince") and self.s.answers("quince.old"))
        self.s.t("done", "quince")
        self.assertTrue(self.s.answers("quince"))

    def test_done_never_takes_a_key_its_name_still_holds(self):
        self.s.t("may", "1", "quince")
        self.s.t("new", "quince")                       # (its first key)
        m = os.path.join(self.s.db(), "machines")
        for e in ("jwk", "thp", "adv"):
            shutil.copy(os.path.join(m, "quince." + e), os.path.join(m, "quince.old." + e))
        self.s.t("done", "quince")
        self.assertTrue(self.s.answers("quince"))

    def test_cut_off_after_its_advertisement_went_it_gets_a_new_key(self):
        self.s.t("may", "1", "quince")
        self.s.t("new", "quince")                       # (its first key)
        m = os.path.join(self.s.db(), "machines")
        old = open(os.path.join(m, "quince.thp")).read()
        for e in ("jwk", "thp", "adv"):
            shutil.copy(os.path.join(m, "quince." + e), os.path.join(m, "quince.old." + e))
        os.remove(os.path.join(m, "quince.adv"))
        self.s.t("new", "quince")
        self.assertTrue(os.path.getsize(os.path.join(m, "quince.adv")))
        self.assertNotEqual(open(os.path.join(m, "quince.thp")).read(), old)
        self.assertTrue(self.s.answers("quince") and self.s.answers("quince.old"))


class TestTheControlNode(t.Base):
    def test_after_a_planned_restart_its_password_is_no_longer_sent_by_itself(self):
        """Finding 20: the planned minutes stayed open after the restart, so the watchdog would send the LUKS
        password at a second, unplanned restart within them."""
        f = us.network(self)
        cli.change_state(f, lambda st: st.setdefault("unlock_planned", {}).__setitem__("lychee", 4e9))
        self.assertEqual(unlock.minutes_until(cli.fleet_state(f), "lychee"), 4e9)
        with mock.patch.object(unlock, "ring_servers", lambda fleet, resolve: {}), \
                mock.patch.object(tangkeys, "shut", lambda fleet, servers, names, until: {}):
            cli.planned_over(f, {}, {}, f.hosts["lychee"])
        self.assertEqual(unlock.minutes_until(cli.fleet_state(f), "lychee"), 0)

    def test_its_own_unlock_beside_other_jobs_opens_no_emergency_key_and_sends_no_password(self):
        """Finding 21: the control node's own Unlock disk beside a running job took a person's way: emergency key, password."""
        f = us.network(self, lychee={"ssh": True})
        let = mock.Mock(return_value={"lychee": ["papaya"]})
        typed = mock.Mock()
        with mock.patch.object(tangkeys, "let", let), mock.patch.object(unlock, "wanted", lambda h: True), \
                mock.patch.object(unlock, "waiting_place", lambda h, tunnels=True: ("192.168.2.61", 2222)), \
                mock.patch.object(unlock, "_forwarded_rings", lambda h: []), mock.patch.object(cli, "_left_boot", lambda h, tunnels: False), \
                mock.patch.object(unlock, "type_key", typed):
            with self.assertRaisesRegex(KiwiError, "not unlocked: lychee"):
                cli.unlock_disks(f, {}, ["lychee"], person=False)
        self.assertFalse(let.call_args.kwargs["person"])
        typed.assert_not_called()
        self.assertTrue(cli.build_parser().parse_args(["unlock", f.path, "lychee", "--no-emergency"]).no_emergency)
        src = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", "control.py"))
        self.assertIn('self.start("unlock", [name], user="control", at="no-emergency")', src)

    def test_the_windows_guard_asks_the_control_node_before_it_waits(self):
        """Finding 22: the window restart's ExecCondition waited for silent Tang servers before the window's script could ask."""
        script = unlock.RINGS_ANSWER
        loop = script[script.index("until check; do"):]
        self.assertIn('if [ "${2:-}" = window ] && [ -z "$asked" ]', loop)
        self.assertIn("> /run/kiwi-server/tang.ask", loop)
        self.assertLess(loop.index("tang.ask"), loop.index("sleep 30"))

    def test_its_password_goes_only_to_its_address_on_the_control_nodes_lan(self):
        """Finding 25: on_control_lan checked one address, type_key then tried every one (its name, a public one)."""
        f = us.network(self, lychee={"ssh": True})
        h = f.hosts["lychee"]
        with mock.patch.object(unlock.remote, "addresses", lambda host: ["lychee", "192.168.2.61", "203.0.113.7", "10.8.0.9"]), \
                mock.patch.object(unlock.remote, "_mesh_address", lambda host: "10.8.0.9"), \
                mock.patch.object(unlock, "_lan", lambda host: None):
            self.assertEqual(unlock.lan_ways(h, None), [("192.168.2.61", 2222, None)])
            self.assertTrue(unlock.on_control_lan(h, None))
        with self.assertRaisesRegex(KiwiError, "not on the control node's LAN"):
            unlock.type_key(h, tunnels=False, ways=[])
        src = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", "cli.py"))
        self.assertIn("unlock.type_key(h, tunnels=False, ways=unlock.lan_ways(h, agentmod.control_host(h.fleet))", src)


class TestTheBindingStaysUntilItIsBoundAnew(us.Controls):
    """Save changes a machine's settings, not its disk: the Tang servers its disk is bound to answer for it until it is bound
    anew (tangkeys.allowed, the binding on record in tangkeys.APPLIED)."""
    HOME, INFRA = "http://192.168.2.40:7500", "http://192.168.2.30:7500"

    def control(self, f, rows=()):
        from kiwiserver import control as controlmod
        c = controlmod.Control(f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"))
        self.settled = []
        for name, value in (("locked", lambda: False), ("_problems", lambda: []), ("save_fleet", lambda: None),
                            ("fleet_info", lambda **_k: {}), ("audit", lambda *a, **k: None),
                            ("_settle_tang", lambda: self.settled.append(1)), ("status", lambda: {"hosts": list(rows)})):
            p = mock.patch.object(c, name, value)
            p.start()
            self.addCleanup(p.stop)
        return c

    def lists(self, f):
        """{Tang server: whom it may always answer for}, as `unlock --settle` tells them (a start of the control node: all
        read from its files)."""
        f = config.Fleet.load(f.path)
        said = {}
        with mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, minutes=0, number=None: said.__setitem__(r, sorted(names))):
            self.assertEqual(tangkeys.settle(f, {"infra": (f.hosts["papaya"], 7500), "home": (f.hosts["lime"], 7500)}), {})
        return said

    def test_after_save_its_old_tang_server_answers_until_its_report_says_it_is_bound_anew(self):
        f = us.network(self)                                # lychee is bound to infra (papaya)
        self.assertEqual(self.lists(f), {"infra": ["fig", "lychee"], "home": []})
        c = self.control(f)
        c.save_settings("lychee", {("unlock", "rings"): ["home"]})          # its only Tang server swapped, nothing applied
        self.assertEqual(self.shown(config.Fleet.load(f.path), "lychee", "rings"), ["home"])
        self.assertEqual(self.settled, [1])
        # a restart now, of the control node and of lychee: infra still answers for it, home already does
        self.assertEqual(self.lists(f), {"infra": ["fig", "lychee"], "home": ["lychee"]})
        # its report: its agent could not bind it yet: nothing changes
        for status in ("waits A data disk is missing.", ""):
            waits = {"host": "lychee", "facts": {"tang_urls": [self.HOME], "rings_bind": status}}
            self.assertEqual(self.control(f, [waits]).applied_tick(), [])
        self.assertEqual(self.lists(f)["infra"], ["fig", "lychee"])
        # its report: bound to home now: infra lets it go
        done = {"host": "lychee", "facts": {"tang_urls": [self.HOME], "rings_bind": "bound 1798000000"}}
        c = self.control(f, [done])
        self.assertEqual(c.applied_tick(), ["lychee"])
        self.assertEqual(self.settled, [1])
        self.assertEqual(self.lists(f), {"infra": ["fig"], "home": ["lychee"]})
        self.assertEqual(c.applied_tick(), [])              # (once)

    def test_a_tang_server_that_lost_its_keys(self):
        """Installed anew without them: the report of before says "ok" and the same Tang server. Only a binding since then ends it, by its agent
        (another Tang server opened the disk for it) or by the control node, when the agent says that it cannot."""
        f = us.network(self)
        tangkeys.keep_applied(f)
        with mock.patch.object(tangkeys.time, "time", return_value=1798000000), mock.patch.object(util, "warn"):
            tangkeys._lost(f, "papaya", "infra", ["lychee"])
        url = "http://203.0.113.5:7500"
        c = self.control(f)
        with mock.patch.object(luks, "current_key", return_value="test-key"):
            url = c._binds()["lychee"][0][0]
        for said, bound, job in (("ok", False, False), ("bound 1797999999", False, False), ("waits Its new Tang binding waits.", False, True),
                                 ("bound 1798000005", True, False)):
            c = self.control(f, [{"host": "lychee", "state": "ok", "facts": {"encryption": "bound", "tang_urls": [url], "rings_bind": said}}])
            jobs = []
            with mock.patch.object(luks, "current_key", return_value="test-key"), mock.patch.object(c, "_tang_there", lambda p: True), \
                    mock.patch.object(c, "start", lambda action, hosts, user="", jobs=jobs: jobs.append((action, hosts)) or "job-1"):
                c.bind_tick()
            self.assertEqual(jobs, [("nbde-bind", ["lychee"])] if job else [], said)
            self.assertEqual((c.applied_tick(), bool(tangkeys.lost(f, "lychee"))), (["lychee"] if bound else [], not bound), said)

    def test_a_tang_server_whose_keys_went_without_an_apply(self):
        """Its folder was emptied: nobody asked it for a key until the network changed, and the disk of a machine without Boot SSH would have
        waited at its next start (the lab, 31 Dec 2026). Its report says it: it is to answer for that machine, and has no key for it."""
        f = us.network(self)
        tangkeys.keep_applied(f)
        with mock.patch.object(luks, "current_key", return_value="test-key"):
            url = self.control(f)._binds()["lychee"][0][0]
        on = tangkeys.bound_to(f)["lychee"]
        ring = on["rings"][0]
        server = (on.get("on") or {}).get(ring) or "papaya"
        for always, now, there, job in ((["lychee"], ["lychee"], server, False), (["lychee"], [], server, True), ([], [], server, False),
                                        (["fig"], [], server, False), (["lychee"], [], "fig", False)):
            c = self.control(f, [{"host": "lychee", "state": "ok", "facts": {"encryption": "bound", "tang_urls": [url], "rings_bind": "ok"}},
                                 {"host": there, "state": "ok", "facts": {"tang_said": {ring: {"silent": False, "always": always, "now": now, "n": 5}}}}])
            jobs = []
            with mock.patch.object(luks, "current_key", return_value="test-key"), mock.patch.object(c, "_tang_there", lambda p: True), \
                    mock.patch.object(c, "start", lambda action, hosts, user="", jobs=jobs: jobs.append((action, hosts)) or "job-1"):
                c.bind_tick()
                c.bind_tick()           # (its report of before the bind: not again at once)
            self.assertEqual(jobs, [("nbde-bind", ["lychee"])] if job else [], (always, now, there))

    def test_a_silent_key_can_be_missing_or_replaced(self):
        import json
        import fake_token
        from kiwiserver import facts
        for mode in ("planned", "on-demand"):
            f = us.network(self, lychee={"at_boot": mode})
            tangkeys.keep_applied(f)
            keys = [{"kty": "EC", "crv": "P-521", "x": "x", "y": "y", "key_ops": ["deriveKey"]}]
            adv = json.dumps({"payload": fake_token.b64({"keys": keys})})
            util.write_text(f.resolve_path(tangkeys.ADVS), json.dumps({"papaya/infra": {"lychee": adv}}))
            row = {"host": "lychee", "state": "ok", "facts": {"encryption": "bound", "tang_urls": [self.INFRA], "rings_bind": "ok"}}
            server = {"host": "papaya", "state": "ok"}
            c = self.control(f, [row, server])
            present = 'Ei20ZQRsQNOiZPe-XRWvrDDXiUb9C5lFHxKwqDa_rIM'
            with mock.patch.object(c, "_tang_there", return_value=True) as up, mock.patch.object(c, "start", return_value="job") as start:
                def reported(have):
                    return facts.parse("tang_keys=infra " + "s" * 43 + "\ntang_said=infra always: now: n:2 keys:" + have + ".")
                different = "lychee:" + "z" * 43 + ","
                for have in ("lychee:" + present + ",", different + "lychee.old:" + present + ","):
                    server["facts"] = reported(have)
                    self.assertIsNone(c.bind_tick())
                server["facts"] = reported("")
                server["state"] = "down"
                self.assertIsNone(c.bind_tick())
                server["state"] = "ok"
                server["host"] = "lime"
                self.assertIsNone(c.bind_tick())
                server["host"] = "papaya"
                up.assert_not_called()
                up.return_value = False
                self.assertIsNone(c.bind_tick())
                start.assert_not_called()
                up.return_value = True
                self.assertEqual(c.bind_tick(now=10000), "job")
                self.assertIsNone(c.bind_tick(now=10060))
                start.assert_called_once_with("nbde-bind", ["lychee"], user="control")
                server["facts"] = reported(different)
                row["state"] = "down"
                week = 7 * 86400
                self.assertIsNone(c.bind_tick(now=10000 + week))
                row["state"] = "ok"
                self.assertEqual(c.bind_tick(now=10060 + week), "job")
                self.assertIsNone(c.bind_tick(now=10120 + week))

    def test_the_signing_key_in_an_older_report_can_also_show_a_new_folder(self):
        import json
        import fake_token
        from kiwiserver import facts
        f = us.network(self, lychee={"at_boot": "on-demand"})
        tangkeys.keep_applied(f)
        key = {"kty": "EC", "crv": "P-521", "x": "x", "y": "y", "key_ops": ["verify"]}
        adv = json.dumps({"payload": fake_token.b64({"keys": [key]})})
        util.write_text(f.resolve_path(tangkeys.ADVS), json.dumps({"papaya/infra": {"lychee": adv}}))
        row = {"host": "lychee", "state": "ok", "facts": {"encryption": "bound", "tang_urls": [self.INFRA]}}
        server = {"host": "papaya", "state": "ok"}
        c = self.control(f, [row, server])
        with mock.patch.object(c, "_tang_there", return_value=True) as up, mock.patch.object(c, "start", return_value="job"):
            for signs in ("", "short", "z" * 43 + ",Ei20ZQRsQNOiZPe-XRWvrDDXiUb9C5lFHxKwqDa_rIM"):
                server["facts"] = facts.parse("tang_keys=infra " + signs)
                self.assertIsNone(c.bind_tick())
            up.assert_not_called()
            server["facts"] = facts.parse("tang_keys=infra " + "z" * 43)
            self.assertEqual(c.bind_tick(), "job")
            self.assertIsNone(c.bind_tick())

    def test_only_the_pc_whose_key_was_lost_gets_a_new_policy_on_its_next_report(self):
        import json
        from kiwiserver import clientagent, machineagent
        f = us.network(self)
        f.raw["clients"] = {n: {"unlock": {"at_boot": "on-demand", "rings": ["infra"]}} for n in ("desk", "laptop")}
        server = {"host": "papaya", "state": "ok", "facts": {"tang_keys": {"infra": ["s" * 43]},
                  "tang_said": {"infra": {"always": [], "now": [], "keys": {"desk": "t" * 43, "laptop": "u" * 43}}}}}
        c = self.control(f, [server])
        util.write_text(f.resolve_path(tangkeys.ADVS), json.dumps({"papaya/infra": {"desk": "{}", "laptop": "{}"}}))
        with mock.patch.object(config.Fleet, "load", return_value=f), mock.patch.object(c, "_desk_facts", return_value={}), \
                mock.patch.object(c, "_client_unlock", return_value={}) as policy, mock.patch.object(clientagent, "profile", return_value=b"profile"), \
                mock.patch.object(c, "_modules", return_value={}), mock.patch.object(machineagent, "url"), mock.patch.object(machineagent, "addresses"), \
                mock.patch.object(c, "_from_before", return_value={}), mock.patch.object(c, "_client_keys", return_value={}):
            def reports():
                for pc in ("desk", "laptop"):
                    c.client_answer(pc, "", b"")
            reports()
            reports()
            self.assertEqual(policy.call_count, 2)
            server["state"] = "down"
            del server["facts"]["tang_said"]["infra"]["keys"]["desk"]
            reports()
            self.assertEqual(policy.call_count, 2)
            server["state"] = "ok"
            server["facts"]["tang_keys"]["infra"] = []
            server["facts"]["tang_said"]["infra"]["always"] = ["desk"]
            reports()
            self.assertEqual(policy.call_count, 2)
            server["facts"]["tang_keys"]["infra"] = ["s" * 43]
            server["facts"]["tang_said"]["infra"]["always"] = []
            reports()
            reports()
            self.assertEqual([call.args[1] for call in policy.call_args_list], ["desk", "laptop", "desk"])

            # A PC that has been away for a week already needs a fresh profile. Its fetch costs no second policy call.
            c._reads.clear()
            policy.reset_mock()
            reports()
            reports()
            self.assertEqual(policy.call_count, 2)

    def test_a_second_save_before_the_bind_keeps_the_binding_its_disk_has(self):
        f = us.network(self)
        c = self.control(f)
        c.save_settings("lychee", {("unlock", "rings"): ["infra", "home"]})
        c.save_settings("lychee", {("unlock", "rings"): ["home"]})
        self.assertEqual(tangkeys.applied(config.Fleet.load(f.path))["lychee"], {"rings": ["infra"], "threshold": 1})
        self.assertEqual(self.lists(f)["infra"], ["fig", "lychee"])
        # Unlock disk asks every Tang server its disk or its settings name
        asked = []
        with mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, minutes=0, number=None: asked.append(r)):
            g = config.Fleet.load(f.path)
            tangkeys.let(g, {"infra": (g.hosts["papaya"], 7500), "home": (g.hosts["lime"], 7500)}, ["lychee"], 5)
        self.assertEqual(sorted(asked), ["home", "infra"])

    def test_an_applys_bind_is_the_binding_on_record(self):
        f = us.network(self)
        self.control(f).save_settings("lychee", {("unlock", "rings"): ["home"]})
        g = config.Fleet.load(f.path)
        with mock.patch.object(unlock, "tree", return_value={"pin": "tang"}), \
                mock.patch.object(unlock.luks, "current_key", lambda host: "k"), \
                mock.patch.object(unlock.remote, "run", lambda *a, **k: b""), \
                mock.patch.object(unlock, "_rebind", lambda *a, **k: True), \
                mock.patch.object(unlock, "leash_script", lambda *a: ""), \
                mock.patch.object(unlock, "data_disks", lambda *a, **k: {}), \
                mock.patch.object(unlock, "_initramfs_ssh", lambda *a: None):
            unlock.bind(g.hosts["lychee"], object(), {})
        self.assertEqual(tangkeys.applied(g)["lychee"], {"rings": ["home"], "threshold": 1})
        self.assertEqual(self.lists(f), {"infra": ["fig"], "home": ["lychee"]})
        # no Tang server any more, and its bindings removed: none on record
        with mock.patch.object(unlock, "wanted", lambda h: False), mock.patch.object(unlock.luks, "current_key", lambda h: "k"), \
                mock.patch.object(unlock.remote, "run", lambda *a, **k: b"unbound /dev/vda5 1\n"):
            unlock.unbind_rings(g.hosts["lychee"], object())
        self.assertNotIn("lychee", tangkeys.applied(g))

    def test_a_machine_removed_leaves_no_binding_on_record(self):
        f = us.network(self)
        self.control(f).save_settings("lychee", {("unlock", "rings"): ["home"]})
        g = config.Fleet.load(f.path)
        with mock.patch.object(tangkeys, "ask", lambda *a, **k: ""):
            tangkeys.forget_machine(g, {"infra": (g.hosts["papaya"], 7500)}, "lychee")
        self.assertNotIn("lychee", tangkeys.applied(g))


if __name__ == "__main__":
    unittest.main()
