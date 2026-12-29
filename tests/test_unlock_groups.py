"""A VPN group's PCs and laptops unlock by themselves for some hours (backlog 460; docs/design/unlock.md): the Tang server ends the time
itself, by its machine's uptime; only the control node's word begins one; never a machine, never a computer of another group; a
Stop holds; nothing new where there is no such group; who may."""
import json
import os
import shutil
import sys
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver as t  # noqa: E402
import test_unlock_set as us  # noqa: E402
from test_api_forms import FormsBase  # noqa: E402
from test_tang_keys import Sandbox  # noqa: E402
from kiwiserver import cli, config, control as controlmod, fleetstate, may, roles as rolesmod, tangkeys, timeline, ui, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

NOW = 1767000000                # the control node's time
HOUR = 3600


class TestTheTangServerEndsIt(unittest.TestCase):
    """SCRIPT in the Tang server's container, with an uptime of the test's own and a clock that is wrong."""

    def setUp(self):
        self.s = Sandbox(self)
        self.s.env["KT_UPTIME"] = os.path.join(self.s.root, "uptime")
        self.up(1000)
        self.clock(86400)                                       # (1970: a board without a battery)
        self.s.t("keys", "dev-1", "dev-2", "quince", "dev-1.now")

    def up(self, seconds):
        util.write_text(self.s.env["KT_UPTIME"], "%d.50 9.99\n" % seconds)
        self.at = seconds

    def clock(self, seconds):
        """`date +%s` there."""
        path = os.path.join(self.s.bin, "date")
        util.write_text(path, "#!/bin/sh\necho %d\n" % seconds)
        os.chmod(path, 0o755)

    def restart(self):
        shutil.rmtree(self.s.ram())
        os.makedirs(self.s.ram())

    def open(self, *names):
        return [n for n in names or ("dev-1", "dev-2", "quince") if self.s.answers(n)]

    def test_until_its_end_and_not_longer_without_the_control_node(self):
        self.s.t("may", "4", "dev-1@%d" % (NOW + 8 * HOUR), "quince", at=NOW)
        self.assertEqual(self.open(), ["dev-1", "quince"])
        self.assertFalse(self.s.answers("dev-1.now"))           # (the emergency key: only a person's Unlock disk)
        self.up(1000 + 8 * HOUR - 120)
        self.s.t("fill")
        self.assertEqual(self.open(), ["dev-1", "quince"])
        for clock in (86400, NOW - HOUR, NOW + 90 * HOUR):      # whatever its clock says
            self.clock(clock)
            self.up(1000 + 8 * HOUR - 60)                       # the last look before the end
            self.s.t("fill")
            self.assertEqual(self.open(), ["quince"])
        self.up(1000 + 20 * HOUR)
        self.s.t("fill")
        self.assertEqual(self.open(), ["quince"])

    def test_its_clock_ends_nothing_early(self):
        self.clock(NOW + 90 * HOUR)
        self.s.t("may", "4", "dev-1@%d" % (NOW + HOUR), at=NOW)
        self.s.t("fill")
        self.assertEqual(self.open(), ["dev-1"])

    def test_the_same_end_told_again_is_never_longer(self):
        end = "dev-1@%d" % (NOW + HOUR)
        self.s.t("may", "4", end, at=NOW)
        self.up(1000 + 1800)
        self.s.t("may", "4", end, at=NOW - 5 * HOUR)            # the control node's clock went back
        self.up(1000 + HOUR)
        self.s.t("fill")
        self.assertEqual(self.open(), [])
        self.s.t("may", "4", end, at=NOW - 5 * HOUR)            # ...and it says it once more after the end
        self.assertEqual(self.open(), [])
        self.s.t("may", "5", "dev-1@%d" % (NOW + 3 * HOUR), at=NOW + HOUR)      # a new time a person started
        self.assertEqual(self.open(), ["dev-1"])

    def test_stop(self):
        for until in (NOW + HOUR, 0):
            self.s.t("may", "4", "dev-1@%d" % until, "dev-2@%d" % until, "quince", at=NOW)
            self.assertEqual(self.open(), ["dev-1", "dev-2", "quince"])
            self.s.t("may", "5", "quince", at=NOW + 60)
            self.assertEqual(self.open(), ["quince"])
            shutil.rmtree(os.path.join(self.s.db(), "machines"))
            self.s.t("keys", "dev-1", "dev-2", "quince", "dev-1.now")

    def test_until_switched_off_has_no_end(self):
        self.s.t("may", "4", "dev-1@0", at=NOW)
        self.up(1000 + 900 * HOUR)
        self.s.t("fill")
        self.assertEqual(self.open(), ["dev-1"])

    def test_after_a_start_only_the_control_nodes_word_begins_it(self):
        """A Stop it slept through: by its own list, or another Tang host's, it would open what somebody stopped."""
        for until in (NOW + 8 * HOUR, 0):
            names = ("dev-1@%d" % until, "quince")
            self.s.t("may", "4", *names, at=NOW)
            self.restart()
            self.clock(int(os.stat(os.path.join(self.s.db(), "machines", "may")).st_mtime) + 300)      # (confirmed within a day)
            self.s.t("fill")
            self.assertEqual(self.open(), [])
            self.s.t("heard", "4", *names, at=NOW)                  # another Tang host holds the same list
            self.assertEqual(self.open(), ["quince"])
            self.restart()
            self.s.t("fill")
            self.up(self.at + tangkeys.ALONE + 5)
            self.assertIn("by its own list: quince", self.s.t("fill").stdout)
            self.assertEqual(self.open(), ["quince"])
            self.s.t("may", "4", *names, at=NOW + HOUR)             # the control node's answer
            self.assertEqual(self.open(), ["dev-1", "quince"])
        self.s.t("may", "9", "dev-1@%d" % (NOW + 8 * HOUR), at=NOW + 9 * HOUR)      # its end passed while it was off
        self.assertEqual(self.open(), [])

    def test_another_tang_host_can_tell_it_the_end_of_one(self):
        self.s.t("may", "4", "dev-1@0", "dev-2@0", at=NOW)
        self.s.t("heard", "5", "dev-2@0", "quince@0", at=NOW)
        self.assertEqual(self.open(), ["dev-2"])

    def test_no_time_is_longer_than_a_day(self):
        self.s.t("may", "4", "dev-1@%d" % (NOW + 30 * HOUR), "dev-2@x", "@5", "quince@", at=NOW)
        self.assertEqual(self.open(), [])
        self.assertEqual(self.s.t("may", "5", ok=False, at="soon").returncode, 2)

    def test_unlock_disk_beside_it_keeps_its_minutes(self):
        self.s.t("may", "4", "dev-1@%d" % (NOW + HOUR), at=NOW)
        self.s.t("open", "5", "dev-1")
        self.s.t("may", "5", at=NOW + 60)                           # Stop
        self.assertEqual(self.open(), ["dev-1"])
        self.up(1000 + 301)
        self.s.t("fill")
        self.assertEqual(self.open(), [])

    def test_the_signed_line_with_its_time(self):
        name, end = "kn-tang-infra", "dev-1@%d" % (NOW + HOUR)
        path = os.path.join(self.s.root, "answer")
        good = tangkeys.line("k-lychee", "lychee", name, 7, [end, "quince"], NOW)
        bad = [good.replace(" %d " % NOW, " %d " % (NOW - 8 * HOUR)), good.replace(end, "dev-1@0"), good.replace(end, "dev-2@%d" % (NOW + HOUR))]
        util.write_text(path, "\n".join(bad) + "\n")
        got = self.s.h("take", path)
        self.assertEqual((self.open(), got.stderr.count("did not sign")), ([], 3))
        util.write_text(path, good + "\n")
        self.s.h("take", path)
        self.assertEqual(self.open(), ["dev-1", "quince"])


class TestAMachineNotAppliedYet(unittest.TestCase):
    def test_a_script_that_ends_no_time_is_given_none(self):
        """The script that lies on the Tang server's machine ends the time. One from before this release has no such look: the
        computers stay silent there until its machine is applied."""
        import subprocess
        import tempfile
        d = tempfile.mkdtemp(prefix="unlock-groups-")
        self.addCleanup(shutil.rmtree, d, True)
        path, sent = os.path.join(d, "kiwi-tang-keys"), []
        server = types.SimpleNamespace(name="lime", role_settings={"runtime": "podman"}, module_settings={"tang": {}})
        with mock.patch.object(tangkeys, "PATH", path), mock.patch.object(tangkeys.remote, "reach", lambda s: "t"), \
                mock.patch("kiwiserver.rings.container", lambda s, r: "kn-tang-infra"), \
                mock.patch.object(tangkeys.remote, "run", lambda tgt, script, data: sent.append(script) or b""):
            tangkeys.ask(server, "infra", "may", ["dev-1@%d" % NOW, "quince"], number=7)
        for there, names in ((None, ["quince"]), ("fill() {\n}\n", ["quince"]), (tangkeys.HOST_SCRIPT, ["dev-1@%d" % NOW, "quince"])):
            if there:
                util.write_text(path, there)
            got = subprocess.run(["sh", "-c", sent[0]], input='echo "$@"', text=True, capture_output=True, timeout=30)
            words = got.stdout.split()
            self.assertEqual((words[:5], words[6:]), (["podman", "kn-tang-infra", "0", "may", "7"], names), got.stderr)


class Network(us.Controls):
    """papaya's Tang server infra unlocks lychee (a machine) and the PCs; sorbet is the master with two VPN groups."""
    PCS = {"dev-1": ("10.8.20.2", {"rings": ["infra"], "at_boot": "on-demand"}), "dev-2": ("10.8.20.3", {"rings": ["infra"]}),
           "dev-book": ("10.8.20.4", {}), "desk-1": ("10.8.30.2", {"rings": ["infra"], "at_boot": "on-demand"}),
           "alone": ("10.8.0.77", {"rings": ["infra"], "at_boot": "on-demand"})}

    def network(self, defaults=None, member_of=None, pcs=None, lychee=None):
        raw = us.network(self, lychee=lychee).raw
        raw["defaults"].update(defaults or {})
        raw["hosts"]["sorbet"] = {"role": "master", "network": {"dhcp": True}, "disk": "/dev/sda", "master": {"vpn-server": dict(
            {"wg_host": "vpn.example.org", "groups": {"secure-dev": {"subnet": "10.8.20.0/24"}, "office": {"subnet": "10.8.30.0/24"},
                                                      "family": {"subnet": "10.8.40.0/24"}}}, **({"member_of": member_of} if member_of else {}))}}
        pcs = self.PCS if pcs is None else pcs
        raw["clients"] = {n: {"unlock": dict(u)} for n, (_a, u) in pcs.items()}
        for n, (address, _u) in pcs.items():
            t.write(os.path.join(self.tmp, "secrets", "devices", n + ".conf"), "[Interface]\nPrivateKey = x\nAddress = %s/32\n" % address)
        return self.fleet(raw)

    def give(self, f, group, hours=8, by="mira", now=NOW):
        return tangkeys.set_group_time(f, group, hours, by, now)

    def allowed(self, f, now=NOW, **k):
        return tangkeys.allowed(f, "infra", now=now, **k)


class TestWhoIsOpened(Network):
    def test_the_groups_computers_and_nobody_else(self):
        """Not a machine (one On demand whose address lies in the group, one that member_of names), not a PC of another group or of none."""
        f = self.network(member_of={"lychee": ["secure-dev"]}, lychee={"at_boot": "on-demand"})
        self.assertEqual(self.allowed(f), ["dev-2", "fig"])
        end = self.give(f, "secure-dev")["until"]
        self.assertEqual(end, NOW + 8 * HOUR)
        self.assertEqual(self.allowed(f), ["dev-1@%d" % end, "dev-2", "fig"])       # (dev-2: Automatic by its own At boot, without an end)
        self.assertEqual(self.allowed(f, stopped=True), [])                         # its Tang server switched off
        self.assertEqual(self.allowed(f, now=end), ["dev-2", "fig"])                # over
        self.assertEqual(self.allowed(f, now=NOW - HOUR), ["dev-2", "fig"])         # the clock went back: more left than was given
        self.assertTrue(tangkeys.stop_group_time(f, "secure-dev"))
        self.assertFalse(tangkeys.stop_group_time(f, "secure-dev"))
        self.assertEqual(self.allowed(f), ["dev-2", "fig"])

    def test_on_the_full_minute_and_for_a_day_at_most(self):
        f = self.network()
        self.assertEqual(self.give(f, "office", 1, now=NOW + 13)["until"], NOW + HOUR + 60)
        self.assertEqual(self.give(f, "office", 0)["until"], 0)
        for hours in (-1, 25, True, "8", 1.5, None):
            with self.assertRaises(KiwiError):
                self.give(f, "office", hours)
        fleetstate.change(f.dir, lambda s: s["unlock_groups"].update(office={"until": NOW + 99 * HOUR, "hours": 99}, x="y", family={"until": "0"}))
        self.assertEqual(tangkeys.group_times(f, NOW), {})

    def test_in_several_groups_the_time_that_ends_last_counts(self):
        f = self.network(member_of={"dev-1": ["office", "secure-dev"]})
        first, last = self.give(f, "secure-dev", 1)["until"], self.give(f, "office", 4)["until"]
        self.assertIn("dev-1@%d" % last, self.allowed(f))
        tangkeys.stop_group_time(f, "office")
        self.assertIn("dev-1@%d" % first, self.allowed(f))
        self.give(f, "office", 0)
        self.assertIn("dev-1@0", self.allowed(f))

    def test_out_of_the_group_it_is_opened_no_longer(self):
        f = self.network()
        self.give(f, "secure-dev")
        self.assertTrue(any(n.startswith("dev-1@") for n in self.allowed(f)))
        f = self.network(member_of={"dev-1": []})
        self.assertFalse(any(n.startswith("dev-1") for n in self.allowed(f)))
        os.remove(os.path.join(self.tmp, "secrets", "devices", "dev-1.conf"))        # its address cannot be read: in no group
        self.assertFalse(any(n.startswith("dev-1") for n in self.allowed(self.network(pcs={}))))

    def test_the_pause_leaves_a_time_a_person_started(self):
        f = self.network({"unlock": {"paused": True}})
        end = self.give(f, "secure-dev")["until"]
        self.assertEqual(self.allowed(f), ["dev-1@%d" % end, "dev-2@%d" % end])

    def test_the_computers_own_at_boot_then_its_groups_then_the_networks(self):
        f = self.network({"unlock": {"groups": {"secure-dev": "on-demand", "office": "automatic"}}}, member_of={"dev-2": ["office", "secure-dev"]})
        self.assertEqual(f.errors, [])
        self.assertEqual(self.allowed(f), ["fig", "lychee"])                        # several groups: the strictest; dev-1's, desk-1's own
        f = self.network({"unlock": {"at_boot": "on-demand", "groups": {"secure-dev": "automatic"}}})
        self.assertEqual(self.allowed(f), ["dev-2"])
        bad = self.network({"unlock": {"groups": {"office": "sometimes"}}})
        self.assertTrue(any("defaults.unlock.groups.office" in e for e in bad.errors))
        bad = self.network(lychee={"groups": {"office": "planned"}})
        self.assertTrue(any("goes under defaults:" in e for e in bad.hosts["lychee"].validate(self.roles)))

    def test_a_backup_brings_no_time_back(self):
        f = self.network()
        self.give(f, "secure-dev", 0)
        state = util.read_bytes(fleetstate.path(f.dir))
        self.assertNotIn(b"unlock_groups", fleetstate.restored(state))
        self.assertEqual(fleetstate.restored(b"no json"), b"no json")
        self.assertEqual(fleetstate.restored(b'{"applied": {}}'), b'{"applied": {}}')


class TestOnTheControlNode(Network):
    def control(self, f):
        c = controlmod.Control(f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: NOW)
        self.logged, self.settled = [], []
        for name, value in (("locked", lambda: False), ("_settle_tang", lambda: self.settled.append(1)),
                            ("audit", lambda user, what, **more: self.logged.append((user, what, more)))):
            p = mock.patch.object(c, name, value)
            p.start()
            self.addCleanup(p.stop)
        return c

    def test_start_and_stop(self):
        f = self.network()
        c = self.control(f)
        self.assertEqual([(g["name"], [m["name"] for m in g["members"]], g["can"]) for g in c.unlock_groups()],
                         [("office", ["desk-1"], True), ("secure-dev", ["dev-1", "dev-2", "dev-book"], True)])
        got = c.unlock_group("secure-dev", 8, user="account:mira")
        self.assertEqual((got["until"], got["by"]), (NOW + 8 * HOUR, "mira"))
        self.assertEqual({r: n for _r, _c, names in c._tangs()["papaya"] for r, n in [("infra", names)]},
                         {"infra": ["dev-1@%d" % got["until"], "dev-2", "fig", "lychee"]})
        with c.lock:                                    # a job has the network's data: Stop does not wait for it
            self.assertIsNone(c.unlock_group("secure-dev", user="account:mira", stop=True)["until"])
        self.assertEqual(c._tangs()["papaya"][0][2], ["dev-2", "fig", "lychee"])
        self.assertEqual(self.logged, [("account:mira", "unlock-group", {"group": "secure-dev", "hours": 8, "until": NOW + 8 * HOUR}),
                                       ("account:mira", "unlock-group-stop", {"group": "secure-dev"})])
        self.assertEqual(self.settled, [1, 1])

    def test_what_is_refused(self):
        c = self.control(self.network(pcs=dict(self.PCS, **{"den": ("10.8.40.2", {})})))
        for group, hours, stop, words in (("nobody", 8, False, "no VPN group nobody"), ("family", 8, False, "has a Tang server"),
                                          ("secure-dev", 25, False, "1 to 24 hours"), ("secure-dev", 0, True, "no time is running")):
            with self.assertRaisesRegex(KiwiError, words):
                c.unlock_group(group, hours, stop=stop)
        self.assertEqual((self.logged, self.settled, fleetstate.read(self.tmp).get("unlock_groups")), ([], [], None))

    def test_a_computer_that_changes_its_groups_is_told_to_the_tang_servers(self):
        c = self.control(self.network())
        c._audit_groups("admin", "dev-1", {"groups": []})
        self.assertEqual(self.settled, [])
        c.unlock_group("secure-dev", 1)
        c._audit_groups("admin", "dev-1", {"groups": []})
        self.assertEqual(self.settled, [1, 1])

    def test_at_boot_of_a_group_is_a_job_of_who_may_change_settings(self):
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        self.assertEqual(controlmod.not_taken("at-boot", [], "on-demand", "secure-dev"), "")
        self.assertEqual(controlmod.Control.argv(me, "at-boot", [], "on-demand", "secure-dev"),
                         ["kiwi-server", "unlock", "f", "--group=secure-dev", "--at-boot", "on-demand"])
        for hosts, group in ((["lychee"], "secure-dev"), ([], "--all")):
            with self.assertRaises(KiwiError):
                controlmod.Control.argv(me, "at-boot", hosts, "on-demand", group)

    def test_who_may(self):
        """As Unlock disk: an operator. A viewer starts none and stops none."""
        for route in ("/unlock/group", "/api/unlock/group"):
            self.assertEqual(may.takes("POST", route), may.job_needs("unlock"))
        self.assertEqual([may.allows(r, may.takes("POST", "/unlock/group")) for r in may.ROLES], [False, True, True])
        self.assertEqual(may.takes("POST", "/unlock/at-boot"), "settings")


class TestTheCommandLine(Network):
    def run_cli(self, f, *args):
        said, asked = [], []
        with mock.patch.object(util, "say", said.append), mock.patch.object(util, "warn", said.append), \
                mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, **k: asked.append((r, cmd, list(names))) or ""), \
                mock.patch("getpass.getuser", lambda: "mira"):
            self.rc = cli.main(["unlock", f.path] + list(args))
        return said, asked

    def test_for_stop_and_at_boot(self):
        f = self.network()
        said, asked = self.run_cli(f, "--group", "secure-dev", "--for", "8h")
        self.assertRegex(said[-1], r"^secure-dev: 3 PCs · Automatic until (tomorrow )?\d\d:\d\d · mira$")
        until = tangkeys.group_times(f)["secure-dev"]["until"]
        self.assertAlmostEqual(until, time.time() + 8 * HOUR, delta=90)
        self.assertIn(("infra", "may", ["dev-1@%d" % until, "dev-2", "fig", "lychee"]), asked)
        said, asked = self.run_cli(f, "--group", "secure-dev", "--stop")
        self.assertIn(("infra", "may", ["dev-2", "fig", "lychee"]), asked)
        said, asked = self.run_cli(f, "--group", "secure-dev", "--at-boot", "on-demand")
        self.assertIn(("infra", "may", ["fig", "lychee"]), asked)
        self.assertEqual(config.Fleet.load(f.path).defaults["unlock"]["groups"], {"secure-dev": "on-demand"})
        self.run_cli(f, "--group", "secure-dev", "--for", "on")
        self.assertEqual(tangkeys.group_times(f)["secure-dev"]["until"], 0)

    def test_a_groups_at_boot_takes_only_a_less_strict_own_one(self):
        f = self.network(pcs=dict(self.PCS, **{"dev-2": ("10.8.20.3", {"rings": ["infra"], "at_boot": "automatic"})}))
        self.run_cli(f, "--group", "secure-dev", "--at-boot", "planned")
        now = config.Fleet.load(f.path).raw["clients"]
        self.assertEqual((now["dev-1"]["unlock"].get("at_boot"), now["dev-2"]["unlock"].get("at_boot")), ("on-demand", None))
        self.assertEqual(now["desk-1"]["unlock"]["at_boot"], "on-demand")

    def test_what_is_refused(self):
        f = self.network()
        for args in (["--group", "nobody", "--for", "8"], ["--group", "secure-dev"], ["--group", "secure-dev", "--for", "25h"], ["--for", "8"], ["--stop"],
                     ["lychee", "--group", "secure-dev", "--for", "8"], ["--group", "secure-dev", "--for", "8", "--stop"]):
            said, asked = self.run_cli(f, *args)
            self.assertTrue(self.rc, args)
            self.assertEqual(asked, [], args)
        self.assertEqual(tangkeys.group_times(f), {})


class TestTheRows(Network):
    def rows(self, f, said=None, now=NOW):
        servers = unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))
        return unlock.groups_now(unlock.group_rows(f, servers), tangkeys.group_times(f, now), said)

    def test_a_network_without_groups_or_computers_sees_nothing_new(self):
        for pcs in ({}, {"alone": self.PCS["alone"]}):
            self.assertEqual(self.rows(self.network(pcs=pcs)), [])
        machine = {"name": "lychee", "way": "by itself", "line": "via papaya", "chip": "Tang", "rings": [], "power_cut": "opens"}
        titles = [p.get("title") for p in ui.nbde([machine], ("ok", ""), groups=[])["parts"]]
        self.assertNotIn("VPN groups", titles)

    def group(self, **more):
        g = {"name": "secure-dev", "at_boot": "", "until": None, "hours": None, "by": "", "can": True, "members": [
            {"name": "dev-1", "kind": "PC", "chip": "Tang", "acts": "on-demand"}, {"name": "dev-2", "kind": "PC", "chip": "Tang off", "acts": "on-demand"},
            {"name": "dev-book", "kind": "laptop", "chip": "LUKS password", "acts": ""}]}
        return dict(g, **more)

    def test_the_approved_row(self):
        r = ui.unlock_group(self.group())
        self.assertEqual((r["title"], r["sub"]), ("secure-dev", "2 PCs, 1 laptop · On demand"))
        self.assertEqual([(b["label"], b["do"]) for b in r["buttons"]], [("Automatic for 8 h", "unlock-group:8:secure-dev")])
        self.assertEqual([m["label"] for m in r["menu"]], ["1 hour", "4 hours", "24 hours", "Until I switch it off"])
        self.assertEqual([(x["title"], x.get("sub") or "", x["pills"]) for x in r["expand"]],
                         [("dev-1", "", [("Tang", "acc")]), ("dev-2", "", [("Tang off", "dim")]), ("dev-book", "", [("LUKS password", "dim")])])
        with mock.patch.object(ui, "clock_at", lambda x: "17:12"):
            r = ui.unlock_group(self.group(until=NOW, by="mira"))
            self.assertEqual((r["sub"], [b["label"] for b in r["buttons"]], r.get("menu") or []), ("2 PCs, 1 laptop · Automatic until 17:12 · mira", ["Stop"], []))
            for by in ("mira", "a-person-with-a-very-long-account-name"):
                self.assertLessEqual(len(ui.unlock_group_line(self.group(until=NOW, by=by))), 50)
        self.assertEqual(ui.unlock_group_line(self.group(until=0, by="mira")), "2 PCs, 1 laptop · Automatic · mira")

    def test_what_its_computers_have_themselves(self):
        g = self.group(can=True)
        g["members"][0]["acts"] = "automatic"
        r = ui.unlock_group(g)
        self.assertEqual((r["sub"], r["menu"][-1]), ("2 PCs, 1 laptop · 1 of 2 On demand", {"label": "On demand", "do": "at-boot-group:on-demand:secure-dev"}))
        g["members"][1]["acts"] = "automatic"
        r = ui.unlock_group(dict(g, can=False))
        self.assertEqual((r["sub"], r.get("buttons") or [], [m["label"] for m in r["menu"]]), ("2 PCs, 1 laptop · Automatic", [], ["On demand"]))
        for m in g["members"]:
            m["acts"] = ""
        r = ui.unlock_group(dict(g, can=False))                     # none has a Tang server: nothing to press
        self.assertEqual((r["sub"], r.get("buttons") or [], r.get("menu") or []), ("2 PCs, 1 laptop", [], []))

    def test_a_laptop_and_its_chip_by_what_its_agent_said(self):
        from kiwiserver import clientagent
        self.assertEqual(clientagent.parse("chassis laptop\ncrypt 1\nclevis 1\n")["chassis"], "laptop")
        self.assertNotIn("chassis", clientagent.parse("chassis spaceship\n"))
        got = {m["name"]: (m["kind"], m["chip"]) for m in self.rows(self.network(), {
            "dev-1": {"chassis": "laptop", "crypt": 1, "clevis": 0}, "dev-2": {"crypt": 1, "clevis": 1}, "dev-book": {"crypt": 0}})[1]["members"]}
        self.assertEqual(got, {"dev-1": ("laptop", "LUKS password"), "dev-2": ("PC", "Tang"), "dev-book": ("PC", "Not encrypted")})

    def test_activity_names_the_group_and_its_end(self):
        log = [{"time": "2026-12-29T10:00:00+0100", "user": "admin", "person": "mira", "what": "unlock-group", "group": "secure-dev", "hours": 8, "until": NOW},
               {"time": "2026-12-29T10:05:00+0100", "user": "admin", "person": "mira", "what": "unlock-group-stop", "group": "secure-dev"},
               {"time": "2026-12-29T10:06:00+0100", "user": "admin", "what": "at-boot", "hosts": [], "at": "on-demand", "group": "secure-dev", "job": "j"}]
        got = {i["action"]: (i["what"], i["line"], i["who"]) for i in (timeline._logged(e) for e in log)}
        self.assertEqual(got["unlock-group"], ("Automatic unlock for a VPN group", "secure-dev · until %s" % util.at(NOW, "%-d %b %H:%M"), "mira"))
        self.assertEqual(got["unlock-group-stop"], ("Stopped automatic unlock of a VPN group", "secure-dev", "mira"))
        self.assertEqual(got["at-boot"][1], "On demand for the VPN group secure-dev")


class TestTheApi(FormsBase):
    def test_the_route(self):
        self.log_in()
        asked = []
        group = {"name": "secure-dev", "until": NOW, "members": []}
        with mock.patch.object(self.c, "unlock_group", lambda *a: asked.append(a) or group), \
                mock.patch.object(self.c, "unlock_picture", lambda: []), mock.patch.object(self.c, "unlock_groups", lambda: [group]), \
                mock.patch.object(self.c, "unlock_kit_state", lambda who: {}):
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "hours": 8})[:2], (200, {"group": group}))
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "stop": True})[0], 200)
            for bad in ({}, {"group": "secure-dev"}, {"group": "secure-dev", "hours": "8"}, {"group": "secure-dev", "hours": True}, {"group": "", "hours": 8},
                        {"group": "secure-dev", "hours": 8, "stop": True}, {"group": "secure-dev", "stop": False}, {"group": ["x"], "hours": 8}):
                self.assertEqual(self.call("POST", "/api/unlock/group", bad)[0], 400, bad)
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "hours": 8}, token="")[0], 401)
            got = self.call("GET", "/api/unlock")
            self.assertEqual((got[0], got[1].get("groups")), (200, [group]), got[1])
        self.assertEqual(asked, [("secure-dev", 8, "phone", False), ("secure-dev", 0, "phone", True)])


if __name__ == "__main__":
    unittest.main()
