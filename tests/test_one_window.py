"""One maintenance window for everything on a machine (backlog 264): its apps' weekly image update (kiwi-stack's timer,
Sunday 00:00 within two hours) runs inside the machine's window where the fleet file chose one. Where nobody chose one,
and where weekly_update is set, nothing changes. Two masters in use never update at the same time."""
import os
import shlex
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import VERSION, roles as rolesmod, windows  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

DROPIN = "/etc/systemd/system/kiwi-stack-update.timer.d/10-kiwi-window.conf"
TIMER = "/etc/systemd/system/kiwi-stack-update.timer"
WED = {"days": ["Wed"], "time": "03:30", "length_minutes": 90}


class TestOneWindow(Base):
    def net(self, updates=None, node=None, gate=None, gateb=None, masters=1, own=None):
        """A network: a master (or two in use) and the node sh3. `updates`: Defaults' window; `node`: sh3's role block;
        `own`: sh3's own settings."""
        write(os.path.join(self.tmp, "secrets", "sh3.kiwi.conf"),
              "[Interface]\nPrivateKey = k\nAddress = 10.8.0.7/24\n\n[Peer]\nPublicKey = p\nAllowedIPs = 0.0.0.0/0\nEndpoint = v:51820\n")
        hosts = {"gate": dict({"role": "master", "master": self.master()}, **(gate or {})),
                 "sh3": dict({"role": "node", "node": dict({"preset": "minimal"}, **(node or {}))}, **(own or {}))}
        if masters == 2:
            hosts["gate-b"] = dict({"role": "master", "master": self.master(mesh_subnet="10.9.0.0/16")}, **(gateb or {}))
        return self.fleet({"defaults": self.base_defaults(**({"updates": updates} if updates is not None else {})), "hosts": hosts})

    def at(self, f, name="sh3"):
        h = f.hosts[name]
        self.prepare(h)
        return windows.images(h)

    def test_nobody_chose_a_window_and_nothing_changes(self):
        f = self.net()
        self.assertFalse(windows.chosen(f.hosts["sh3"]))
        self.assertIsNone(self.at(f))
        self.assertIsNone(self.at(f, "gate"))
        self.assertIsNone(self.at(self.net(updates={"release": True})))             # (no day, no time: not a window chosen)
        self.assertIsNone(self.at(self.net(updates={"enabled": False, "time": "02:00"})))       # its updates are off
        text, make = windows.images_dropin(f.hosts["sh3"])
        self.assertEqual((text.splitlines()[1:], make), (["[Timer]"], False))       # (changes nothing, and is not made)

    def test_the_image_update_runs_inside_the_window_somebody_chose(self):
        self.assertEqual(self.at(self.net(updates=WED)), ("Wed *-*-* 03:30:00", 60))     # started by 04:30: half an hour left
        self.assertEqual(self.at(self.net(updates=WED), "gate"), ("Wed *-*-* 03:30:00", 60))
        self.assertEqual(self.at(self.net(own={"updates": {"time": "22:15"}})), ("Sun *-*-* 22:15:00", 60))   # its own block
        self.assertEqual(self.at(self.net(updates={"days": ["Sun", "Sat"], "time": "01:00"})), ("Sat *-*-* 01:00:00", 60))
        self.assertEqual(self.at(self.net(updates={"days": [], "time": "01:00"})), ("Sun *-*-* 01:00:00", 60))    # every day: once a week
        self.assertEqual(self.at(self.net(updates=dict(WED, length_minutes=20)))[1], 0)          # a short one: at its start
        self.assertEqual(self.at(self.net(updates=dict(WED, length_minutes=600)))[1], 120)       # never later than kiwi-stack's two hours
        text, make = windows.images_dropin(self.net(updates=WED).hosts["sh3"])
        self.assertTrue(make)
        self.assertEqual(text.splitlines()[1:], ["[Timer]", "OnCalendar=", "OnCalendar=Wed *-*-* 03:30:00", "RandomizedDelaySec=60min"])

    def test_a_weekly_update_somebody_set_is_kept(self):
        self.assertIsNone(self.at(self.net(updates=WED, node={"weekly_update": "Mon *-*-* 02:00"})))
        self.assertIsNone(self.at(self.net(updates=WED, node={"weekly_update": ""})))            # never: as it says

    def test_two_masters_never_update_at_the_same_time(self):
        f = self.net(masters=2)                                     # nobody chose a window: kiwi-stack's two hours, in halves
        self.assertEqual([m.name for m in f.masters()], ["gate", "gate-b"])
        self.assertEqual(self.at(f, "gate"), ("Sun *-*-* 00:00:00", 30))
        self.assertEqual(self.at(f, "gate-b"), ("Sun *-*-* 01:00:00", 30))
        self.assertIsNone(self.at(f))                               # any other machine: as it was
        f = self.net(updates=WED, masters=2)                        # one window for both: the first half, the second half
        self.assertEqual(self.at(f, "gate"), ("Wed *-*-* 03:30:00", 15))
        self.assertEqual(self.at(f, "gate-b"), ("Wed *-*-* 04:15:00", 15))
        self.assertEqual(self.at(f), ("Wed *-*-* 03:30:00", 60))
        f = self.net(updates={"days": ["Sun"], "time": "23:30", "length_minutes": 120}, masters=2)       # past midnight
        self.assertEqual(self.at(f, "gate-b"), ("Mon *-*-* 00:30:00", 30))
        f = self.net(updates=dict(WED, length_minutes=40), masters=2)       # too short for two: still one after the other
        self.assertEqual((self.at(f, "gate"), self.at(f, "gate-b")), (("Wed *-*-* 03:30:00", 0), ("Wed *-*-* 04:00:00", 0)))
        # windows that do not meet: each in its own
        f = self.net(updates=WED, masters=2, gateb={"updates": {"days": ["Fri"], "time": "02:00"}})
        self.assertEqual((self.at(f, "gate"), self.at(f, "gate-b")), (("Wed *-*-* 03:30:00", 60), ("Fri *-*-* 02:00:00", 60)))
        # a weekly_update somebody set on one of them is kept, and the other one is as it would be alone
        f = self.net(masters=2, gateb={"master": self.master(mesh_subnet="10.9.0.0/16", weekly_update="Mon *-*-* 02:00")})
        self.assertEqual((self.at(f, "gate"), self.at(f, "gate-b")), (None, None))
        # one master in use, and a standby master: as any machine
        self.assertIsNone(self.at(self.net(), "gate"))

    def test_window_values_agree(self):
        from kiwiserver import pieces
        self.assertEqual(pieces.window_of(dict(WED, days=["sun", "Mon"])), "Sun,Mon@03:30+90")     # (as it always read them)
        for key, value in (("length_minutes", 1441), ("length_minutes", 1.5), ("enabled", "false"), ("release", "false"), ("days", "")):
            with self.subTest(key=key):
                u = dict(WED, **{key: value})
                h = self.net(updates=u).hosts["sh3"]
                self.assertTrue(any("updates." + key in e for e in h.validate(self.roles)))
                self.assertIsNone(windows.parse(u))
                self.assertEqual(pieces.window_of(u), "-")        # the agent reads no window from it either
                valid = self.net(updates=WED).hosts["sh3"]
                role = self.prepare(valid)
                valid.cfg["updates"][key] = value
                with self.assertRaises(rolesmod.KiwiError):
                    rolesmod.render_script(valid, role, VERSION)

    def test_the_agents_window_reads_what_validate_reads(self):
        from kiwiserver import pieces
        for u in ("disabled", ["x"], dict(WED, days=1), dict(WED, days=["sundial"]), dict(WED, length_minutes=float("inf"))):
            with self.subTest(u=u):
                self.assertTrue(windows.problems(u))
                self.assertEqual(pieces.window_of(u), "-")
        self.assertEqual(pieces.window_of(None), "-")
        self.assertEqual(pieces.window_of(dict(WED, days=[])), "Mon,Tue,Wed,Thu,Fri,Sat,Sun@03:30+90")
        for key in ("time", "length_minutes"):                      # (a block without one of them: no window, no error)
            self.assertEqual(pieces.window_of({k: v for k, v in WED.items() if k != key}), "-")

    def test_what_a_machine_renders_with_is_the_window_its_agent_gets(self):
        """Read as a fleet file is, with what sh3 inherits; "sun" is no day of the fleet file's, though the agent's window reads it."""
        from kiwiserver import pieces
        for updates, own, window in ((dict(WED, days=[]), None, "Mon,Tue,Wed,Thu,Fri,Sat,Sun@03:30+90"), (WED, {"time": "22:15"}, "Wed@22:15+90"),
                                     (WED, {"days": ["Sat", "Sun"], "length_minutes": 1}, "Sat,Sun@03:30+1"), (WED, {"enabled": False}, "-")):
            with self.subTest(updates=updates, own=own):
                h = self.net(updates=updates, own={"updates": own} if own else None).hosts["sh3"]
                role = self.prepare(h)
                self.assertFalse([e for e in h.validate(self.roles) if "updates" in e])
                self.assertTrue(rolesmod.render_script(h, role, VERSION))
                self.assertEqual(pieces.window_of(h.updates()), window)
        h = self.net(updates=dict(WED, days=["sun"])).hosts["sh3"]
        self.assertTrue([e for e in h.validate(self.roles) if "updates.days" in e])

    def test_what_our_own_forms_write_is_never_refused(self):
        """An apply refuses an updates block with a mistake (roles.render_script). What the settings form and the API (the same code)
        save, the built-in defaults, the setup's and the example's pass; what is out of bounds is refused at Save, on its field."""
        import copy
        import itertools
        import yaml
        from kiwiserver import config, form, pieces, setup
        from test_app_changes import TARGETS, schema
        typed = {"enabled": ("yes", "no"), "days": ("", " ", "Sun", "Mon Tue Wed Thu Fri Sat Sun", " Sat  Sun "),
                 "time": ("", "00:00", "03:30", "22:15", " 23:59 "), "length_minutes": ("", "1", " 90 ", "0090", "+90", "1440", 90),
                 "release": ("yes", "no")}
        shown = {f["path"][1] for _title, fields in form.BASE_GROUPS for f in fields if f["path"][0] == "updates"}
        self.assertEqual(shown, set(typed))             # (a new field of the form belongs in here)
        start = {"defaults": {}, "hosts": {"sh3": {"role": "node", "node": {"preset": "minimal"}}}}
        for host in (None, "sh3"):
            for had in ({}, {"updates": {"enabled": False, "days": ["Mon"], "time": "01:00", "length_minutes": 30}}):
                data = copy.deepcopy(start)
                (data["defaults"] if host is None else data["hosts"][host]).update(copy.deepcopy(had))
                found = form.groups(schema(), TARGETS, form.Doc(data), host)
                fields = {f["path"][1]: f["name"] for g in found for f in g["fields"] if f["path"][0] == "updates"}
                keys = sorted(fields)
                for values in itertools.product(*(typed[k] for k in keys)):
                    got, secrets, _error, wrong = form.posted(found, {fields[k]: v for k, v in zip(keys, values)})
                    self.assertFalse(wrong, values)
                    changes, wrong = form.changes(found, dict(got, **secrets))
                    self.assertFalse(wrong, values)
                    doc = form.Doc(copy.deepcopy(data))
                    doc.apply(host, changes)
                    saved = yaml.safe_load(yaml.safe_dump(doc.data)) if values[0] == typed[keys[0]][0] else doc.data
                    u = dict(config.DEFAULTS["updates"], **(saved["defaults"].get("updates") or {}))
                    u.update((saved["hosts"]["sh3"].get("updates") or {}))
                    self.assertEqual(windows.problems(u), [], (host, had, dict(zip(keys, values))))
                    self.assertEqual(pieces.window_of(u) == "-", not u["enabled"], u)       # (the agent reads it too)
        self.assertEqual(windows.problems(config.DEFAULTS["updates"]), [])
        made, _files = setup.make({"domain": "papaya.example", "timezone": "UTC", "keyboard": "us", "admin_key": "generate",
                                    "master_address": "203.0.113.7"}, self.tmp)
        self.assertEqual(windows.problems(made["defaults"]["updates"]), [])
        with open(os.path.join(os.path.dirname(__file__), "..", "examples", "fleet.yaml")) as fh:
            self.assertEqual(windows.problems(dict(config.DEFAULTS["updates"], **yaml.safe_load(fh)["defaults"]["updates"])), [])
        # what a person types wrong: `validate` names it, which is what Save asks (Control.save_settings)
        for key, value in (("length_minutes", 0), ("length_minutes", 1441), ("time", "3:30"), ("days", ["Sunday"])):
            errors = self.net(updates=dict(WED, **{key: value})).hosts["sh3"].validate(self.roles)
            self.assertTrue(any("updates." + key in e for e in errors), key)

    def test_no_days_is_every_day(self):
        self.assertEqual(windows.problems(dict(WED, days=None)), [])
        self.assertEqual(windows.parse(dict(WED, days=None))[0], list(range(7)))

    def test_a_short_window_caps_the_delay(self):
        from kiwiserver.targets.coreos import install as coreos
        from kiwiserver.targets.debian import install as debian
        h = self.net(updates=dict(WED, length_minutes=1)).hosts["sh3"]
        for timer in (coreos.staged_reboot_units(h)[1]["contents"], debian.reboot_units(h)[1]):
            self.assertIn("RandomizedDelaySec=0min", timer)

    def test_the_times_of_two_masters_meet_or_not(self):
        self.assertTrue(windows._meet((6, 0, 120), (6, 60, 120)))
        self.assertFalse(windows._meet((6, 0, 120), (6, 120, 120)))
        self.assertTrue(windows._meet((6, 23 * 60, 120), (0, 30, 60)))              # Sunday night into Monday
        self.assertFalse(windows._meet((2, 210, 90), (4, 120, 90)))

    # ---- on the machine: the role's window step writes kiwi-stack's timer a drop-in --------------------------------
    def step(self, script, root):
        lines = script.splitlines()
        files = [ln for ln in lines if ln.startswith(("declare -A KS_WINDOW_FILES", "KS_WINDOW_FILES[", "KS_WINDOW_HOW[", "KS_WINDOW_ORDER="))]
        fn = script[script.index("ks_update_window() {"):]
        fn = fn[:fn.index("\n}\n") + 3]
        sh = ("set -euo pipefail\nsystemctl() { echo \"systemctl $*\"; }\nks_say() { echo \"say $*\"; }\n" + "\n".join(files) +
              "\n" + fn + "KS_WINDOW_ROOT=%s\nks_update_window\n" % shlex.quote(root))
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def script(self, f, name="sh3"):
        h = f.hosts[name]
        role = self.prepare(h)
        return rolesmod.render_script(h, role, VERSION)

    def test_the_window_step_writes_the_timers_drop_in(self):
        root = os.path.join(self.tmp, "machine")
        text = self.script(self.net(updates=WED))
        self.assertEqual(self.step(text, root), "")                                 # no timer of kiwi-stack's here: nothing made
        self.assertFalse(os.path.exists(root + DROPIN))
        write(root + TIMER, "[Timer]\nOnCalendar=Sun *-*-* 00:00:00\nRandomizedDelaySec=2h\n")
        said = self.step(text, root)
        with open(root + DROPIN) as fh:
            self.assertEqual(fh.read().splitlines()[1:], ["[Timer]", "OnCalendar=", "OnCalendar=Wed *-*-* 03:30:00", "RandomizedDelaySec=60min"])
        # the timer is persistent: stopped before systemd reads its new calendar, started after (never try-restart)
        calls = ["systemctl is-active -q kiwi-stack-update.timer", "systemctl stop kiwi-stack-update.timer",
                 "systemctl daemon-reload", "systemctl start kiwi-stack-update.timer"]
        self.assertEqual([x for x in said.splitlines() if x.startswith("systemctl")], calls)
        self.assertEqual(self.step(text, root), "")                                 # as it is already: nothing done
        # systemd counts a persistent timer from its last run with the calendar it has now, and would start the update
        # at once where the new time lies between that run and now (proven with a real systemd:
        # tests/drills/image-timer-systemd.sh). Its stamp is set to now while it is stopped
        stamp = root + "/var/lib/systemd/timers/stamp-kiwi-stack-update.timer"
        write(stamp, "")
        os.utime(stamp, (1000, 1000))                                               # its last run: long ago
        self.assertEqual(self.step(text, root), "")                                 # nothing changed: its stamp is left
        self.assertEqual(os.path.getmtime(stamp), 1000)
        said = self.step(self.script(self.net(updates=dict(WED, time="04:00"))), root)
        self.assertEqual([x for x in said.splitlines() if x.startswith("systemctl")], calls)
        self.assertGreater(os.path.getmtime(stamp), __import__("time").time() - 60)
        plain = self.script(self.net())
        self.assertIn("systemctl start kiwi-stack-update.timer", self.step(plain, root))
        with open(root + DROPIN) as fh:
            self.assertEqual(fh.read().splitlines()[1:], ["[Timer]"])
        # and where nobody ever chose one, none is made
        other = os.path.join(self.tmp, "other")
        write(other + TIMER, "[Timer]\n")
        self.assertEqual(self.step(plain, other), "")
        self.assertFalse(os.path.exists(other + DROPIN))
        # a timer that never ran has no stamp: none is made (systemd makes it when the timer starts, and runs nothing)
        self.step(text, other)
        self.assertTrue(os.path.exists(other + DROPIN))
        self.assertFalse(os.path.exists(other + "/var/lib/systemd/timers/stamp-kiwi-stack-update.timer"))

    def test_weekly_update_never_has_no_drop_in(self):
        text = self.script(self.net(updates=WED, node={"weekly_update": ""}))
        self.assertNotIn("10-kiwi-window.conf", text)


if __name__ == "__main__":
    unittest.main()
