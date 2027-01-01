"""Self-unlock (selfunlock.py, docs/design/self-unlock.md): a machine's TPM unlocks its own disk at its next restart, once. What a
real TPM, LUKS header and power cut do with it: tests/drills/self-unlock.py."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from kiwiserver import areas, atrest, bootopen, careful, cli, config, control as controlmod, facts, form, machineagent as agent, may, power, selfunlock, targets, timeline, turns, ui, unlock, util
from kiwiserver.targets.coreos import install as coreos
from kiwiserver.util import KiwiError
import fake_luks
from test_kiwiserver import Base, StoreBase, WebBase, _have_web, have

AGE = have("age") and have("age-keygen")
WINDOW = {"time": "04:15", "length_minutes": 90, "days": ["Sun"], "enabled": True}
OURS = "2: tpm2 '{\"hash\":\"sha256\",\"key\":\"ecc\",\"pcr_bank\":\"sha256\",\"pcr_ids\":\"7\"}'"
TANG = "1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://192.0.2.61:7500\"}]}}'"
STANDIN = "3: sss '{\"t\":1,\"pins\":{\"tpm2\":[{\"hash\":\"sha256\",\"key\":\"ecc\"}]}}'"


QUESTION = "11111111-2222-3333-4444-555555555555"


def machine(target="debian", **cfg):
    return types.SimpleNamespace(name="damson", target=target, cfg={"unlock": cfg, "debian": {"encrypt": True}}, updates=lambda: dict(WINDOW))


class Fakes(unittest.TestCase):
    """The scripts with the machine's tools stood in for, and its folders in a temporary one."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-self-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        for d in ("bin", "run/kiwi-server", "lib", "sbin"):
            os.makedirs(os.path.join(self.tmp, d))

    def fake(self, name, body, where="bin"):
        path = os.path.join(self.tmp, where, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\necho \"$*\" >> %s/%s.log\n%s\n" % (self.tmp, name, body))
        os.chmod(path, 0o755)

    def log(self, name):
        try:
            with open(os.path.join(self.tmp, name + ".log")) as fh:
                return fh.read().splitlines()
        except OSError:
            return []

    def put(self, path, text=""):
        with open(os.path.join(self.tmp, path), "w") as fh:
            fh.write(text)

    def there(self, path):
        return os.path.exists(os.path.join(self.tmp, path))

    def here(self, text):
        return (text.replace("/usr/local/sbin/", self.tmp + "/sbin/").replace("/run/", self.tmp + "/run/")
                .replace("/var/lib/kiwi-server", self.tmp + "/lib").replace("/sys/class/tpm", self.tmp + "/tpm").replace("/etc/crypttab", self.tmp + "/crypttab"))

    def sh(self, text, *args):
        return subprocess.run(["sh", "-c", self.here(text), "x"] + list(args), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env={"PATH": self.bin + ":" + os.environ["PATH"], "HOME": self.tmp})


class TestTheWindow(Fakes):
    """Its maintenance window with Self-unlock for updates: turned on first, then the restart."""
    BEGIN = 1_800_000_000
    START = 120

    def window(self, host, answers="", rings=None, key=None, tpm="2"):
        """The window's restart. `answers`: what happens when its agent reports. `rings`, `key`: its guards' exit codes."""
        t = self.tmp
        for f in [f for f in os.listdir(t) if f.endswith(".log")]:
            os.remove(os.path.join(t, f))
        self.put("now", str(self.BEGIN + self.START))
        self.put("run/reboot-required")
        os.makedirs(os.path.join(t, "tpm", "tpm0"), exist_ok=True)
        self.put("tpm/tpm0/tpm_version_major", tpm)
        self.fake("date", 'case "$*" in *-d*) echo %d ;; *) cat %s/now ;; esac' % (self.BEGIN, t))
        self.fake("sleep", 'n=$(cat %s/now); echo $((n + $1)) > %s/now' % (t, t))
        self.fake("busctl", "")
        self.fake("rpm-ostree", "echo '{}'")
        self.fake("findmnt", "echo /dev/mapper/root")
        self.fake("lsblk", "echo crypt")
        self.fake("systemctl", 'case "$*" in\nshow*) echo "{ OnCalendar=Sun *-*-* 04:15:00 ; next_elapse=x }" ;;\n'
                               '*kiwi-agent*) [ -e %s/run/kiwi-server/self-unlock.ask ] && echo asked >> %s/asked.log; %s ;;\nesac\nexit 0' % (t, t, answers))
        self.fake("kiwi-agent", "", "sbin")
        for name, rc in (("kiwi-rings-answer", rings), ("kiwi-key-only", key)):
            if rc is not None:
                self.fake(name, "exit %s" % rc, "sbin")
        out = self.sh("set -- kiwi-reboot-if-required\n" + targets.window_restart_sh(host)).stdout
        return out, "reboot" in self.log("systemctl")

    def on(self, ready="exit 0"):       # what the control node does: the machine has the script, and its question is answered
        return ("printf '#!/bin/sh\\necho \"$*\" >> %s/unlock.log\\n[ \"$1\" != ready ] || %s\\n' > %s/sbin/kiwi-self-unlock; "
                "chmod 755 %s/sbin/kiwi-self-unlock; rm -f %s/run/kiwi-server/self-unlock.ask" % (self.tmp, ready, self.tmp, self.tmp, self.tmp))

    def test_it_asks_and_restarts_once_it_is_on(self):
        said, restarted = self.window(machine(self="updates"), self.on(), rings=0, key=0)
        self.assertEqual((self.log("asked"), restarted), (["asked"], True), said)
        self.assertIn("Self-unlock is on", said)
        self.assertNotIn("1800", self.log("kiwi-rings-answer"))         # its Tang servers are not waited for
        self.assertFalse(self.there("run/kiwi-server/self-unlock.ask"))

    def test_without_the_switch_it_asks_nothing(self):
        for h in (machine(), machine(self=False)):
            said, restarted = self.window(h, self.on(), rings=0)
            self.assertEqual((self.log("asked"), restarted), ([], True), said)

    def test_no_answer_is_the_update_of_today(self):
        said, restarted = self.window(machine(self="updates"), rings=1)
        self.assertEqual((self.log("asked"), restarted), (["asked"], False), said)
        self.assertEqual(self.log("kiwi-rings-answer")[0], "1800")      # its Tang servers get their half hour
        self.assertFalse(self.there("run/kiwi-server/self-unlock.ask"))
        said, restarted = self.window(machine(self="updates"), rings=0)
        self.assertTrue(restarted, said)
        said, restarted = self.window(machine(self="updates"), key=1)   # its LUKS password only, and nobody sends it
        self.assertFalse(restarted)
        self.assertIn("nobody would unlock its disk", said)

    def test_it_is_not_asked_before_a_firmware_update_or_without_a_tpm(self):
        said, restarted = self.window(machine(self="updates"), self.on(), rings=1, tpm="")
        self.assertEqual((self.log("asked"), restarted), ([], False), said)
        self.put("run/kiwi-server/firmware-waits")
        said, restarted = self.window(machine(self="updates"), self.on(), rings=1)
        self.assertEqual((self.log("asked"), restarted), ([], False), said)
        self.assertIn(": > " + selfunlock.FIRMWARE, __import__("kiwiserver.firmware").firmware.MARK)

    def test_held_back_to_the_next_window_it_is_taken_back(self):
        # a backup job begins while the control node turns it on, and runs through the window
        answer = self.on() + "; echo 'kn-backup.service loaded activating start x' > %s/job" % self.tmp
        self.fake("systemctl", "")
        with mock.patch.object(targets, "RESTART_GUARDS", targets.RESTART_GUARDS.replace(
                "systemctl list-units --no-legend", "cat %s/job 2>/dev/null; : --no-legend" % self.tmp)):
            said, restarted = self.window(machine(self="updates"), answer, rings=0)
        self.assertFalse(restarted, said)
        self.assertEqual(self.log("unlock")[-1], "off update")

    def test_a_reboot_that_is_refused_leaves_nothing_on(self):
        with mock.patch.object(targets, "WINDOW_RESTART", targets.WINDOW_RESTART.replace("systemctl reboot &&", "systemctl reboot; false &&")):
            said, _ = self.window(machine(self="updates"), self.on(), rings=0)
        self.assertIn("the reboot was refused", said)
        self.assertTrue(self.there("run/kiwi-server/restart-held"))
        self.assertEqual(self.log("unlock")[-1], "off update")
        self.assertFalse(self.there("run/kiwi-server/going-down"))      # (its Tang clients' reports: it does not go)

    def two(self, rc=0):
        """One of two masters: `rc` 0, it has its turn at once."""
        self.put("lib/master-turn.sh", "echo \"$1\" >> %s/turn.log\n[ $1 != restart ] || { echo 'lychee does not answer'; exit %d; }\n" % (self.tmp, rc))
        return mock.patch.object(turns, "other", lambda host: types.SimpleNamespace(name="lychee"))

    def test_a_missing_turn_helper_on_a_pair_stops_the_restart(self):
        with mock.patch.object(turns, "other", return_value=types.SimpleNamespace(name="lychee")):
            said, restarted = self.window(machine(), rings=0)
        self.assertFalse(restarted, said)
        self.assertIn("Apply", said)
        self.assertTrue(self.there("run/kiwi-server/restart-held"))

    def test_a_window_denied_its_turn_does_not_disarm_the_running_job(self):
        self.fake("kiwi-self-unlock", "exit 0", "sbin")
        with self.two(1):
            said, restarted = self.window(machine(self="updates"), rings=0)
        self.assertFalse(restarted, said)
        self.assertNotIn("off update", self.log("kiwi-self-unlock"))

    def test_one_of_two_masters_waits_for_its_turn_then_has_it_turned_on(self):
        with self.two():
            said, restarted = self.window(machine(self="updates"), "echo asked >> %s/turn.log; " % self.tmp + self.on(), rings=0)
            self.assertEqual((self.log("turn"), restarted), (["restart", "asked"], True), said)      # (its turn stays: the other one waits)
            self.assertEqual(self.log("unlock"), ["ready"] * len(self.log("unlock")))
        with self.two(1):                                       # the other one is away: nothing is turned on
            said, restarted = self.window(machine(self="updates"), self.on(), rings=0)
        self.assertEqual((self.log("turn"), self.log("asked"), restarted), (["restart"], [], False), said)

    def test_a_stopped_window_returns_its_turn_and_disarms_self_unlock(self):
        self.fake("flock", 'kill -TERM "$PPID"')
        with self.two():
            said, restarted = self.window(machine(self="updates"), self.on(), rings=0)
        self.assertFalse(restarted, said)
        self.assertEqual(self.log("turn"), ["restart", "done"])
        self.assertEqual(self.log("unlock")[-1], "off update")

    def test_one_of_two_masters_gives_its_turn_back(self):
        # a backup job begins meanwhile, and runs through the window; or the reboot is refused
        self.fake("systemctl", "")
        job = targets.RESTART_GUARDS.replace("systemctl list-units --no-legend", "cat %s/job 2>/dev/null; : --no-legend" % self.tmp)
        refused = targets.WINDOW_RESTART.replace("systemctl reboot &&", "systemctl reboot; false &&")
        for text, more in ((job, "; echo 'kn-backup.service loaded activating start x' > %s/job" % self.tmp), (refused, "")):
            with self.two(), mock.patch.object(targets, "RESTART_GUARDS" if text == job else "WINDOW_RESTART", text):
                said, _ = self.window(machine(self="updates"), self.on() + more, rings=0)
            self.assertEqual((self.log("turn")[-1], self.log("unlock")[-1]), ("done", "off update"), said)

    def test_it_does_not_wait_past_its_windows_end(self):
        """Its turn came late, or a backup job ran long: nobody answers, and its Tang servers open it in time."""
        with mock.patch.object(self, "START", 90 * 60 - 200):
            said, restarted = self.window(machine(self="updates"), rings=0)
        self.assertEqual((self.log("asked"), restarted), (["asked"], True), said)

    def test_coreos_with_the_switch_reboots_in_its_window_not_zincati(self):
        self.assertFalse(coreos.stages(machine("coreos", rings=[])))
        self.assertTrue(coreos.stages(machine("coreos", rings=[], self="updates")))


class TestTheGuards(Fakes):
    """May it restart by itself (unlock.RINGS_ANSWER, INSTALL_KEY_ONLY)?"""
    opens = ("exit 0",)

    def ask(self, script, *args):
        self.fake("findmnt", "echo /dev/mapper/root")
        self.fake("lsblk", "printf '%s\\n' '/dev/mapper/root crypt' '/dev/sda2 part'")
        self.fake("clevis", "[ \"$2\" = list ] && cat <<'X'\n%s\nX\n%s" % (TANG, self.opens[0]))
        self.fake("curl", "exit 7")
        shutil.rmtree(os.path.join(self.tmp, "luks-pass"), True)
        return self.sh(script.replace("command -v clevis-luks-pass", "false"), *args).returncode

    def key_only(self):
        return unlock.INSTALL_KEY_ONLY.split("<<'KIWI_EOF'\n")[1].split("KIWI_EOF")[0]

    def test_yes_while_it_is_on(self):
        for script in (unlock.RINGS_ANSWER, self.key_only()):
            self.assertEqual(self.ask(script), 1)
            self.fake("kiwi-self-unlock", '[ "$1" = ready ] && echo /dev/sda2', "sbin")
            self.assertEqual(self.ask(script), 0)
            self.fake("kiwi-self-unlock", "exit 1", "sbin")             # off, or a firmware update comes with it
            self.assertEqual(self.ask(script), 1)

    def test_only_the_disk_its_tpm_opens_is_not_asked(self):
        """Another disk its boot waits for is asked as before: a Tang server that does not answer, a password nobody types."""
        self.fake("kiwi-self-unlock", '[ "$1" = ready ] && echo /dev/sda2', "sbin")
        for script in (unlock.RINGS_ANSWER, self.key_only()):
            for line, rc in (("data /dev/sdb1 none luks", 1), ("data /dev/sdb1 none luks,nofail", 0), ("root /dev/sda2 none luks", 0), ("# data /dev/sdb1 none luks", 0)):
                self.put("crypttab", line + "\n")
                with mock.patch.object(self, "opens", ("[ \"$2\" != pass ]",)):
                    self.assertEqual(self.ask(script), rc, line)
        self.put("crypttab", "data /dev/sdb1 /etc/keys/data luks\n")
        self.assertEqual(self.ask(self.key_only()), 0)                  # (a key file opens it)

    def test_the_window_that_has_it_turned_on_is_let_through_and_no_other(self):
        for script, args in ((unlock.RINGS_ANSWER, ("0", "window")), (self.key_only(), ("window",))):
            for h, rc in ((machine(), 1), (machine(self="updates"), 0)):
                self.put("lib/window-restart.sh", targets.window_restart_sh(h))
                self.assertEqual(self.ask(script, *args), rc)
                self.assertEqual(self.ask(script), 1)                   # (Update asks without the word: what is true now)
        for unit in (unlock.INSTALL_RINGS_ANSWER, unlock.INSTALL_KEY_ONLY):
            self.assertRegex(unit, r"ExecCondition=\S+( 1800)? window")


class TestAnApplyLeavesIt(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-self-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m = fake_luks.Disks(self.tmp)

    def bindings(self, named):
        h = self.m.head()
        h["slots"].update({"31": {"key": "a", "rounds": 1000}, "3": {"key": "b", "rounds": 1000}})
        h["tokens"].update({"1": {"type": "clevis", "keyslots": ["31"], "pin": "tpm2"}, "2": {"type": "clevis", "keyslots": ["3"], "pin": "tpm2"}})
        if named:
            h["tokens"]["3"] = {"type": selfunlock.TOKEN, "keyslots": [], "slot": named}
        self.m.set_head(h)
        return [ln.split(":")[0] for ln in self.m.sh(selfunlock.BINDINGS + "bindings %s" % self.m.own).stdout.splitlines()]

    def test_only_the_slot_its_header_names_is_left_out(self):
        self.assertEqual(self.bindings(""), ["1", "31", "3"])           # another TPM binding goes with an apply, as before
        self.assertEqual(self.bindings("31"), ["1", "3"])
        self.assertEqual(self.bindings("1"), ["1", "31", "3"])          # (one that names a Tang binding hides nothing)

    def test_what_lists_a_disks_bindings_asks_so(self):
        for script in (unlock.LIST_SCRIPT, unlock.DROP_TPM_SCRIPT, facts.PROBE):
            self.assertIn(selfunlock.BINDINGS, script)
        self.assertNotIn("clevis luks list", unlock.LIST_SCRIPT.replace(selfunlock.BINDINGS, ""))
        self.assertIn("grep -v", agent.SCRIPT.split("\nring_bind() {")[1].split("\n}")[0])

    def test_a_full_header_keeps_self_unlock_too(self):
        self.bindings("31")
        before = self.m.head()
        self.m.put("no-bind")
        self.m.script("kiwi-self-unlock", 'echo "self $*" >> %s/log; [ "$1" != off ] || rm -f %s/no-bind' % (self.tmp, self.tmp), "sbin")
        r = self.m.sh(unlock.BIND_SCRIPT, data="%s\n%s\n%s\n1\n" % (self.m.PASSWORD, self.m.own, fake_luks.TANG))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.m.head(), before)
        self.assertEqual(self.m.log("self"), [])

    def test_the_leash_takes_it_back_before_it_locks_the_machine(self):
        text = unlock.LEASH_SCRIPT
        self.assertLess(text.index(selfunlock.PATH + " off"), text.index("systemctl reboot"))


class TestTheMachinesScript(unittest.TestCase):
    """The machine's side over a header stood in for (fake_luks.py): what a real one, a real TPM and a real power cut do with it
    is tests/drills/self-unlock.py."""
    OTHERS = ("nvme0n1p3", "nvme1n1p3")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-self-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.m = fake_luks.Disks(self.tmp, self.OTHERS)
        self.was = self.m.head()

    def run_it(self, *args, data=""):
        return self.m.sh(selfunlock.SCRIPT, *args, data=data)

    def on(self, *args):
        return self.run_it("on", *(args or ("3600", "restart")), data=self.m.PASSWORD + "\n")

    def named(self):
        return [t["slot"] for t in self.m.head()["tokens"].values() if t["type"] == selfunlock.TOKEN]

    def nothing_left(self, what=""):
        """The header as it was before, and every other disk's too."""
        self.assertEqual(self.m.head(), self.was, what)
        for d in self.m.others:
            self.assertEqual(self.m.head(d), self.was, what)

    def test_on_for_one_restart(self):
        r = self.on()
        self.assertRegex(r.stdout, r"^on \d+\n$", r.stderr)
        self.assertEqual((sorted(self.m.head()["slots"], key=int), self.named()), (["0", "1", "31"], ["31"]))      # (no binding of its own takes one from the top)
        self.assertRegex(self.run_it("state").stdout, r"^on \d+ restart\n$")
        self.assertEqual((self.run_it("ready").returncode, self.run_it("ready").stdout), (0, self.m.own + "\n"))
        self.assertEqual(self.m.timers(), ["kiwi-self-unlock-over.timer"])
        self.assertEqual(self.run_it("start").returncode, 0)            # (before its restart its unit does nothing)
        self.assertEqual(self.named(), ["31"])
        self.m.boot()
        self.assertEqual((self.run_it("state").stdout, self.run_it("ready").returncode), ("stuck\n", 1))
        self.assertEqual(self.run_it("start").returncode, 0)
        self.nothing_left()
        self.assertTrue(self.m.there("run/kiwi-server/self-unlock.start"))
        self.assertEqual(self.run_it("state").stdout, "")
        self.m.boot()
        self.assertEqual(self.run_it("start").returncode, 0)            # each start looks
        self.assertFalse(self.m.there("run/kiwi-server/self-unlock.start"))

    def test_other_peoples_disks_are_not_touched_and_not_asked(self):
        """Two foreign LUKS2 disks listed first, which open with the same password."""
        for args, data in ((("on", "3600", "restart"), self.m.PASSWORD), (("ready",), ""), (("state",), ""), (("off",), ""), (("start",), "")):
            r = self.run_it(*args, data=data)
            self.assertFalse([ln for ln in self.m.log() + [r.stdout, r.stderr] for n in self.OTHERS if n in ln], args)
        self.nothing_left()

    def test_which_disk_is_not_guessed(self):
        self.m.on([self.m.own, self.m.others[0]])
        self.assertEqual(self.on().stdout, "no several\n")
        self.m.on([])
        self.assertEqual(self.on().stdout, "no system\n")
        self.assertEqual(self.run_it("off").returncode, 1)              # (none found: what its header has is not known to be gone)
        self.nothing_left()
        self.m.on([self.m.own])
        self.assertEqual((self.run_it("off").returncode, self.run_it("state").stdout), (0, ""))

    def test_a_header_that_cannot_be_read_is_not_empty(self):
        """cryptsetup fails once at each place where the header is read: nothing of anybody else's goes, no success is claimed
        while something is left, and once it can be read again it is all gone."""
        seen = set()
        for first in ("on", "off", "start", "over"):
            for n in range(1, 14):
                self.m.set_head(self.was)
                self.m.boot()
                if first != "on":
                    self.assertEqual(self.on().returncode, 0)
                    if first == "start":
                        self.m.boot()
                self.m.gone("dumps")
                self.m.put("unread", str(n))
                r = self.on() if first == "on" else self.run_it(first)
                hit, at = int(open(self.tmp + "/dumps").read()) >= n, "%s, read %d: %s%s" % (first, n, r.stdout, r.stderr)
                self.m.gone("unread")
                h = self.m.head()
                for k in ("0", "1"):
                    self.assertEqual(h["slots"].get(k), self.was["slots"][k], at)
                self.assertEqual(h["tokens"]["0"], self.was["tokens"]["0"], at)
                if hit:
                    seen.add((first, n))
                if first != "on" and h != self.was:
                    self.assertNotEqual(r.returncode, 0, at)
                if first == "on" and r.returncode:
                    self.assertRegex(r.stdout, r"^no [a-z0-9]+( left)?\n$")
                    self.assertEqual(" left" in r.stdout, h != self.was, at)
                if "on" in r.stdout.split():
                    self.assertEqual(self.run_it("ready").returncode, 0, at)
                self.assertEqual(self.run_it("off").returncode, 0, at)
                self.nothing_left(at)
        self.assertEqual({f for f, _n in seen}, {"on", "off", "start", "over"})
        self.assertGreater(len(seen), 12)

    def test_the_power_goes_after_each_change(self):
        for what in ("on", "off", "start"):
            for n in range(1, 9):
                self.m.set_head(self.was)
                self.m.boot()
                if what != "on":
                    self.on()
                    if what == "start":
                        self.m.boot()
                self.m.gone("writes")
                self.m.put("cut", str(n))
                r = self.on() if what == "on" else self.run_it(what)
                at = "%s, change %d" % (what, n)
                h = self.m.head()
                extra = [s for s in h["slots"] if s not in self.was["slots"]]
                self.assertLessEqual(set(extra), set(self.named()), at)      # no slot in it that its header does not name
                self.assertEqual({k: h["slots"][k] for k in ("0", "1")}, self.was["slots"], at)
                self.m.boot()
                self.assertEqual(self.run_it("start").returncode, 0, at)
                self.nothing_left(at)
                if r.returncode != -9:
                    self.assertGreater(n, 3 if what == "on" else 2, at)
                    break

    def test_a_slot_not_proven_ours_stays(self):
        self.on()
        mine = self.m.head()
        for what, slot, token in (("a password", {"key": "x"}, None), ("another tool's", {"key": "x", "rounds": 1000}, {"type": "systemd-tpm2", "keyslots": ["31"]}),
                                  ("Tang's", {"key": "x", "rounds": 1000}, {"type": "clevis", "keyslots": ["31"], "pin": "sss"})):
            h = dict(mine, slots=dict(mine["slots"], **{"31": slot}), tokens={k: v for k, v in mine["tokens"].items() if v["keyslots"] != ["31"]})
            if token:
                h["tokens"]["7"] = token
            self.m.set_head(h)
            self.assertEqual(self.run_it("off").returncode, 1, what)    # and its own token stays with it: reported, not forgotten
            self.assertEqual((self.m.head()["slots"].get("31"), self.m.head()["tokens"].get("7"), self.named()), (slot, token, ["31"]), what)
            self.assertEqual(self.run_it("state").stdout, "stuck\n", what)
            self.assertEqual(self.on().stdout, "no before left\n", what)
        only = dict(mine, slots={"31": mine["slots"]["31"]})
        self.m.set_head(only)
        self.assertEqual(self.run_it("off").returncode, 1)              # the last way in
        self.assertEqual(self.m.head()["slots"], only["slots"])

    def test_a_clevis_with_other_rounds(self):
        """Its token names the slot, so it is Self-unlock's whatever Clevis made of it (before 19: cryptsetup's own rounds)."""
        self.m.put("rounds", "200000")
        for end in ("off", "over", "start"):
            self.assertRegex(self.on().stdout, r"^on \d+\n$")
            if end == "start":
                self.m.boot()
            r = self.run_it(end)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.nothing_left(end)

    def test_what_the_next_start_would_not_take_away_does_not_stay(self):
        with mock.patch.object(selfunlock, "SCRIPT", selfunlock.SCRIPT.replace("    tpm2) echo ours ;;", "    tpm2) echo other ;;")):
            self.assertEqual(self.on().stdout, "no bind left\n")
        self.assertFalse(self.m.there("run/kiwi-server/self-unlock"))
        self.assertEqual(self.run_it("left").returncode, 0)
        self.nothing_left()

    def test_what_fails_is_reported_and_tried_again(self):
        unread = " ".join(str(i) for i in range(1, 99))
        self.on()                                                       # the header cannot be read after the start
        self.m.boot()
        self.m.put("unread", unread)
        self.assertEqual((self.run_it("start").returncode, self.run_it("state").stdout), (1, "stuck\n"))
        self.m.gone("unread", "dumps")
        self.assertEqual((self.run_it("start").returncode, self.run_it("state").stdout), (0, ""))
        self.nothing_left()
        self.on("604800", "restart")                                    # nor when it is turned on a second time
        self.m.gone("dumps")
        self.m.put("unread", " ".join(str(i) for i in range(2, 99)))
        r = self.on()
        self.assertEqual((r.stdout, self.named()), ("no before left\n", ["31"]))
        self.assertTrue([ln for ln in self.m.log("systemd-run") if "kiwi-self-unlock-left" in ln and "--on-active=60" in ln], self.m.log("systemd-run"))
        self.m.gone("unread", "dumps")
        self.assertEqual(self.run_it("state").stdout, "stuck\n")
        self.assertEqual((self.run_it("left").returncode, self.run_it("state").stdout), (0, ""))
        self.nothing_left()

    def test_the_password_is_in_no_file_and_no_command_line(self):
        for shell in [s for s in ("sh", "dash", "bash") if shutil.which(s)]:
            self.m.put("meanwhile", "grep -rl %s %s/run %s/log > %s/found; kill -TERM $PPID" % (self.m.PASSWORD, self.tmp, self.tmp, self.tmp))
            self.m.sh("trap '' TERM\n" + selfunlock.SCRIPT, "on", "3600", "restart", data=self.m.PASSWORD + "\n", shell=shell)
            self.assertEqual(open(self.tmp + "/found").read(), "", shell)
            self.m.gone("meanwhile")
            self.assertEqual(subprocess.run(["grep", "-rl", self.m.PASSWORD, self.tmp + "/run"], capture_output=True, text=True).stdout, "", shell)
            self.run_it("off")
            self.nothing_left(shell)
        self.assertNotIn("mktemp", selfunlock.SCRIPT)

    def test_a_connection_that_ends_leaves_a_state_that_is_known(self):
        """The script goes on without it, or ends in the middle: on for its hours, or gone with its timer."""
        for word, on in (("ends \"$left.timer\"\n", True), ("    fine=\n", False)):
            self.assertEqual(selfunlock.SCRIPT.count(word), 1)
            self.m.sh(selfunlock.SCRIPT.replace(word, word + "    kill -HUP $$\n"), "on", "3600", "restart", data=self.m.PASSWORD + "\n")
            self.assertEqual(self.run_it("state").stdout.split()[:1], ["on"] if on else ["stuck"])
            self.assertIn("kiwi-self-unlock-%s.timer" % ("over" if on else "left"), self.m.timers())
            self.assertEqual(self.run_it("off" if on else "left").returncode, 0)
            self.nothing_left(word)

    def test_a_slot_that_is_gone_lets_nothing_restart(self):
        self.on()
        named = next(t for t in self.m.head()["tokens"].values() if t["type"] == selfunlock.TOKEN)
        for why, change in (("its slot", lambda: self.m.set_head(dict(self.was, tokens=dict(self.was["tokens"], **{"1": named})))), ("its TPM", lambda: self.m.put("no-tpm")),
                            ("locked", lambda: self.m.put("lockout", "  inLockout:   1")), ("firmware", lambda: self.m.put("run/kiwi-server/firmware-waits")),
                            ("its header", lambda: self.m.put("unread", " ".join(str(i) for i in range(1, 99))))):
            self.assertEqual(self.run_it("ready").returncode, 0)
            change()
            self.assertEqual((self.run_it("ready").returncode, self.run_it("ready").stdout), (1, ""), why)
            if why in ("its slot", "its TPM"):                          # and an update does not take it for on
                r = self.on("3600", "update")
                self.assertEqual("on" in r.stdout.split(), why == "its slot", why)      # (that one is made anew, and tried)
            self.m.gone("no-tpm", "lockout", "unread", "dumps", "run/kiwi-server/firmware-waits")
            self.run_it("off")
            self.on()

    def test_a_question_that_is_over_turns_nothing_on(self):
        ask, q = "run/kiwi-server/self-unlock.ask", "11111111-2222-3333-4444-555555555555"
        self.assertEqual(self.on("3600", "update", q).stdout, "no asked\n")         # it gave up
        self.m.put(ask, q.replace("1", "9") + "\n")
        self.assertEqual(self.on("3600", "update", q).stdout, "no asked\n")         # the next window's
        self.assertTrue(self.m.there(ask))
        self.m.put(ask, q + "\n")
        os.utime(os.path.join(self.tmp, ask), (time.time() - 700,) * 2)
        self.assertEqual(self.on("3600", "update", q).stdout, "no asked\n")
        self.nothing_left()
        self.m.put(ask, q + "\n")
        self.m.put("meanwhile", "rm -f %s/%s" % (self.tmp, ask))                    # it gives up while the TPM takes its seconds
        self.assertEqual(self.on("3600", "update", q).stdout, "no asked\n")
        self.nothing_left()
        self.m.gone("meanwhile")
        self.m.put(ask, q + "\n")
        self.assertEqual(self.run_it("off").returncode, 0)                          # a person's Off answers it too
        self.assertEqual(self.on("3600", "update", q).stdout, "no asked\n")
        self.m.put(ask, q + "\n")
        self.assertRegex(self.on("3600", "update", q).stdout, r"^on \d+\n$")
        self.assertFalse(self.m.there(ask))

    def test_taken_back_for_an_update_leaves_a_persons(self):
        self.on()
        self.assertEqual(self.run_it("off", "update").returncode, 0)
        self.assertEqual(self.named(), ["31"])
        self.assertRegex(self.on("3600", "update").stdout, r"^on \d+\n$")           # (a person's own is on: the update uses it)
        self.assertIn("restart", self.run_it("state").stdout)
        self.run_it("off")
        self.on("3600", "update")
        self.assertEqual(self.run_it("off", "update").returncode, 0)
        self.nothing_left()
        self.assertEqual(self.m.timers(), [])

    def test_what_breaks_off_is_gone_or_said(self):
        self.m.put("no-tpm")
        self.assertEqual(self.on().stdout, "no tried\n")
        self.nothing_left()
        self.m.gone("no-tpm")
        self.m.put("no-bind")
        self.assertEqual(self.on().stdout, "no bind\n")
        self.nothing_left()
        self.m.gone("no-bind")
        self.m.put("no-timer")
        self.assertEqual(self.on().stdout, "no timer\n")
        self.nothing_left()
        self.m.gone("no-timer")
        # what it made cannot be removed now: said, reported at once, and tried again
        self.m.put("no-tpm")
        self.m.put("meanwhile", "echo %s > %s/unread" % (" ".join(str(i) for i in range(1, 99)), self.tmp))
        self.m.gone("dumps")
        self.assertEqual(self.on().stdout, "no header left\n")
        self.assertTrue([ln for ln in self.m.log("systemd-run") if "kiwi-self-unlock-left" in ln and "--on-active=60" in ln], self.m.log("systemd-run"))
        self.m.gone("meanwhile", "unread", "no-tpm")
        self.assertEqual(self.run_it("state").stdout, "stuck\n")
        self.assertEqual(self.run_it("left").returncode, 0)
        self.nothing_left()

    def test_a_marker_and_a_tpm_token_both_need_a_place(self):
        head = self.m.head()
        head["tokens"].update({str(i): {"type": "another", "keyslots": []} for i in range(1, 31)})
        self.m.set_head(head)
        self.assertEqual(self.on().stdout, "no room\n")
        self.assertEqual(self.m.head(), head)
        self.assertFalse(any("bind" in line for line in self.m.log("clevis")))

    def test_a_failed_read_of_the_json_area_does_not_count_as_free_space(self):
        self.m.script("dd", "exit 1")
        self.assertEqual(self.on().stdout, "no room\n")
        self.nothing_left()

    def test_why_not_before_anything_is_written(self):
        def why(*args):
            out = self.on(*args).stdout
            self.nothing_left(out)
            return out
        self.assertEqual(self.run_it("on", "3600", "restart", data="wrong\n").stdout, "no disk\n")
        self.assertEqual(self.run_it("on", "3600", "restart").stdout, "no password\n")
        self.m.put("lockout", "  inLockout:                 1\n")
        self.assertEqual(why(), "no locked\n")
        self.m.gone("lockout")
        self.m.put("run/kiwi-server/firmware-waits")                    # firmware, or Secure Boot's keys: another PCR 7 at the next start
        self.assertEqual(why(), "no firmware\n")
        self.assertEqual(why("3600", "update"), "no firmware\n")
        self.m.gone("run/kiwi-server/firmware-waits")
        self.m.put("tpm/tpm0/tpm_version_major", "1\n")
        self.assertEqual(why(), "no tpm\n")
        self.m.put("tpm/tpm0/tpm_version_major", "2\n")
        with open(self.m.own, "r+b") as fh:
            fh.seek(4096)
            fh.write(b"x" * (12288 - 1600))
        self.assertEqual(why(), "no room\n")
        self.m.set_head({"version": 1, "slots": {"0": {"key": self.m.PASSWORD}}, "tokens": {}})
        self.assertEqual(self.on().stdout, "no luks1\n")

    def test_the_files_put_back_without_the_header(self):
        """A snapshot from before: no script, no unit, and the slot still in the header."""
        self.on()
        probe = atrest.OWN_DISKS + selfunlock.BINDINGS + "kv() { echo \"$1=$2\"; }\nkiwi_disk=%s\n" % self.m.own + selfunlock.PROBE
        self.assertIn("self_unlock=stuck\n", self.m.sh(probe).stdout)
        ran = []
        selfunlock.turn_off(machine(), "t", run=lambda tgt, script: ran.append(script) or b"off\n")
        self.assertLess(ran[0].index("kiwi_put " + selfunlock.PATH), ran[0].index(selfunlock.PATH + " off"))
        self.run_it("off")
        self.assertNotIn("stuck", self.m.sh(probe).stdout)

    def test_every_reason_has_words(self):
        body = selfunlock.SCRIPT.split("\non)\n")[1].split("\noff)\n")[0]
        said = set(re.findall(r"\b(?:no|undo) ([a-z0-9]+)(?=[;}\n ]|$)", body))
        said |= {"busy"} | set(re.findall(r'echo "no ([a-z0-9]+)"', selfunlock.INSTALL + selfunlock.PREPARE_DEBIAN))
        self.assertGreater(len(said), 15)
        self.assertEqual(said - set(selfunlock.WHY_NOT), set())
        self.assertEqual(set(selfunlock.WHY_NOT) - said, {"ram"})
        for w in list(selfunlock.WHY_NOT.values()) + [selfunlock.LEFT, selfunlock.INFO]:
            self.assertLessEqual(len(w), 140)


class TestTurnedOn(unittest.TestCase):
    def on(self, answers, host=None, **kw):
        asked = []

        def run(tgt, script, data=b""):
            asked.append((script, data))
            return answers[len(asked) - 1].encode()
        with mock.patch.object(selfunlock.luks, "current_key", return_value="the-luks-password"):
            try:
                return selfunlock.turn_on(host or machine(), "t", run=run, **kw), asked
            except KiwiError as e:
                return str(e), asked

    def test_the_password_goes_on_its_input_and_the_hours_are_a_setting(self):
        until, asked = self.on(["installed\n", "on 1800000000\n"])
        self.assertEqual(until, 1800000000)
        self.assertEqual(asked[1], ("%s on 28800 restart || true" % selfunlock.PATH, b"the-luks-password\n"))
        self.assertNotIn("the-luks-password", asked[0][0] + asked[1][0])
        self.assertIn(" on 7200 restart", self.on(["installed\n", "on 1\n"], machine(self_hours=2))[1][1][0])
        self.assertIn(" on 3600 update", self.on(["installed\n", "on 1\n"], why="update")[1][1][0])
        for bad in (0, 169, "x"):
            self.assertRaises(KiwiError, selfunlock.hours, machine(), bad)

    def test_why_not(self):
        self.assertEqual(self.on(["installed\n", "no locked\n"])[0], "damson: Self-unlock is not on. Its TPM is locked after power cuts. Try again later.")
        self.assertIn("no TPM 2.0", self.on(["no tpm\n"])[0])
        self.assertIn("did not say why", self.on(["installed\n", ""])[0])
        said, asked = self.on([], machine("coreos-ram"))
        self.assertEqual((asked, "RAM" in said), ([], True))
        for why in ("restart", "update"):
            self.assertIn("Self-unlock is not on. Its firmware or Secure Boot keys were updated", self.on(["installed\n", "no firmware\n"], why=why)[0])

    def test_the_connection_ends_and_the_machine_is_asked(self):
        for state, want in (("on 1800000000 restart\n", "damson: The connection ended, but Self-unlock is on until %s." % util.at(1800000000)),
                            ("", "damson: Self-unlock is not on: the connection ended."),
                            ("stuck\n", "damson: Self-unlock is not on: the connection ended. " + selfunlock.LEFT), (None, "Its next report says whether it is on.")):
            ran = []

            def run(tgt, script, data=b"", state=state, ran=ran):
                ran.append(script)
                if len(ran) == 1:
                    return b"installed\n"
                if len(ran) == 2 or state is None:
                    raise KiwiError("exit status 255")
                return state.encode()
            with mock.patch.object(selfunlock.luks, "current_key", return_value="the-luks-password"), self.assertRaises(KiwiError) as e:
                selfunlock.turn_on(machine(), "t", run=run)
            self.assertIn(want, str(e.exception))
            self.assertIn("flock -w", ran[2])                           # (it may still be at it there)

    def test_its_unit_is_on_the_disk_before_the_header_names_a_slot(self):
        for t in ("debian", "coreos"):
            self.assertRegex(selfunlock.install_text(machine(t)), r"\nsync\b[^\n]*\necho installed\n$")

    def test_debians_boot_system_gets_the_tpm_once(self):
        self.assertIn("clevis-tpm2", selfunlock.install_text(machine("debian")))
        self.assertNotIn("apt-get", selfunlock.install_text(machine("ucore")))

    def test_off_says_when_it_stays(self):
        self.assertRaises(KiwiError, selfunlock.turn_off, machine(), "t", run=lambda t, s: b"slot 2 is the only one\nstays\n")
        selfunlock.turn_off(machine(), "t", run=lambda t, s: b"off\n")

    def test_a_cut_during_self_unlock_takes_back_only_the_updates_key(self):
        run = mock.Mock()
        h = machine(self="updates")
        with mock.patch.object(selfunlock, "turn_on", side_effect=KeyboardInterrupt), mock.patch.object(selfunlock, "turn_off") as off:
            with self.assertRaises(KeyboardInterrupt):
                cli.self_unlock_for_update(h, reach=lambda _: "t", run=run)
            off.assert_called_once_with(h, "t", selfunlock.UPDATE, run=run)

    def test_an_update_goes_on_without_it(self):
        ran = lambda t, s, d=b"": b"no tpm\n"       # noqa: E731
        with mock.patch.object(selfunlock.luks, "current_key", return_value="pw"), mock.patch.object(util, "say"):
            self.assertFalse(cli.self_unlock_for_update(machine(), run=lambda *a: self.fail("not asked"), reach=lambda h: "t"))
            self.assertFalse(cli.self_unlock_for_update(machine(self="updates"), run=ran, reach=lambda h: "t"))
            plain = machine(self="updates")                     # (the network's default reaches it too: nothing said each time)
            plain.cfg["debian"] = {"encrypt": False}
            self.assertFalse(cli.self_unlock_for_update(plain, run=lambda *a: self.fail("not asked"), reach=lambda h: "t"))
            self.assertTrue(cli.self_unlock_for_update(machine(self="updates"), run=lambda t, s, d=b"": b"installed\non 5\n", reach=lambda h: "t"))


class TestAPersonsReboot(unittest.TestCase):
    def test_a_refused_reboot_is_an_error_and_takes_it_back(self):
        """systemctl's answer counts; a connection that ends with the machine is no refusal (255)."""
        for rc, want in ((1, False), (0, True)):
            d = tempfile.mkdtemp(prefix="kiwi-self-")
            self.addCleanup(shutil.rmtree, d, True)
            with open(d + "/systemctl", "w") as fh:
                fh.write('#!/bin/sh\n[ "$1" = reboot ] || exit 0\nexit %d\n' % rc)
            os.chmod(d + "/systemctl", 0o755)
            os.symlink(shutil.which("true"), d + "/busctl")
            ran = []

            def go(tgt, script, d=d, ran=ran):
                r = subprocess.run(["sh", "-c", script.replace("/run/", d + "/")], capture_output=True, text=True, env={"PATH": d + ":" + os.environ["PATH"]})
                ran.append(r)
                if r.returncode:
                    raise KiwiError("exit status %d" % r.returncode)
                return r.stdout.encode()
            with mock.patch.object(power.remote, "reach", return_value="t"), mock.patch.object(util, "say"):
                if want:
                    power.run(machine(), "restart", runner=go)
                else:
                    self.assertRaises(KiwiError, power.run, machine(), "restart", runner=go)
            self.assertEqual("ok" in ran[0].stdout, want)
            self.assertEqual(os.path.exists(d + "/kiwi-server/going-down"), want)

    def test_a_stopped_power_job_takes_back_its_self_unlock(self):
        h = machine()
        h.role = "node"
        args = cli.build_parser().parse_args(["power", "x.yaml", h.name, "restart", "--self-unlock", "--yes"])
        fleet = types.SimpleNamespace(select=lambda names: [h], masters=lambda: [])
        with mock.patch.object(cli, "load", return_value=(fleet, {}, {})), mock.patch.object(cli, "forward_to_control", return_value=False), \
                mock.patch.object(cli, "unlock_too"), mock.patch.object(cli.remote, "reach", return_value="t"), \
                mock.patch.object(selfunlock, "turn_on"), mock.patch.object(selfunlock, "turn_off") as off, \
                mock.patch.object(power, "what", return_value=[]), mock.patch.object(power, "run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                cli.cmd_power(args)
            off.assert_called_once_with(h, "t")

    def test_hours_alone_turn_nothing_on(self):
        for given in (["--hours", "8"], ["--hours", "8", "--manual"], ["--question", "x"], ["--self", "off", "--hours", "8"], ["--self", "update"],
                      ["--self", "on", "--question", "11111111-2222-3333-4444-555555555555"]):
            args = cli.build_parser().parse_args(["unlock", "x.yaml", "damson"] + given)
            fleet = types.SimpleNamespace(select=lambda names: [machine()])
            with mock.patch.object(cli, "load", return_value=(fleet, {}, {})), mock.patch.object(selfunlock, "turn_on") as on, \
                    mock.patch.object(cli, "forward_to_control", side_effect=AssertionError):
                self.assertRaises(KiwiError, cli.cmd_unlock, args)
                on.assert_not_called()

    def test_a_machine_with_it_on_is_not_held_back(self):
        """Its disk opens only when someone unlocks it, says the fleet file; with Self-unlock on it does so itself."""
        h = types.SimpleNamespace(name="x", target="debian", cfg={"unlock": {"rings": [], "threshold": 1}, "debian": {"encrypt": True}})
        self.assertEqual(careful.kept_from_restart(h, "t", run=lambda t, s: b"asked\n" if "echo asked" in s else b"self-unlock\n"), "")
        self.assertEqual(careful.kept_from_restart(h, "t", run=lambda t, s: b""), careful.PERSON)
        self.assertEqual(careful.kept_from_restart(h), careful.PERSON)

        def silent(tgt, script):
            raise KiwiError("exit status 255")
        self.assertEqual(careful.kept_from_restart(h, "t", run=silent), careful.PERSON)


class TestWhatItSays(unittest.TestCase):
    def test_the_report(self):
        f = facts.parse("now=1000\napplied=x\nclock=yes\ntpm=2\nluks=0\nself_unlock=on 4600 restart\n", local_now=1100)
        self.assertEqual((f["tpm2"], f["self_unlock"], f["encryption"]), (True, {"until": 4700, "why": "restart"}, "key"))
        note = next(n for n in facts.assess(f, now=1100)[2] if n.title == "Self-unlock")
        self.assertEqual((note.line, note.info), ("Until %s" % util.at(4700), selfunlock.INFO))
        f = facts.parse("now=1000\napplied=x\nclock=yes\ntpm=\nluks=1\nself_unlock=stuck\n", local_now=1100)
        self.assertFalse(f["tpm2"])
        p = next(p for p in facts.assess(f, now=1100)[1] if p["key"] == "self-unlock-stuck")
        self.assertEqual((p["level"], p["title"]), ("bad", "Self-unlock still on"))
        self.assertNotIn("self_unlock", facts.parse("now=1000\nself_unlock=\n", local_now=1100))

    def test_why_a_machine_has_none(self):
        self.assertEqual(selfunlock.cannot("by itself", {"tpm2": True, "encryption": "bound"}), "")
        self.assertEqual(selfunlock.cannot("by itself", {"tpm2": False, "encryption": "bound"}), "It has no TPM 2.0.")
        self.assertIn("not encrypted", selfunlock.cannot("by a person", {"tpm2": True, "encryption": "none"}))
        self.assertIn("RAM", selfunlock.cannot("in RAM", {}))
        self.assertIn("not reported", selfunlock.cannot("by a person", None))
        self.assertEqual(selfunlock.cannot("by itself", {"tpm2": True, "encryption": "bound", "firmware_waits": True}), selfunlock.WHY_NOT["firmware"])
        row = {"way": "by itself", "self_unlock": {"updates": True, "hours": 8}}
        self.assertEqual(selfunlock.shown(row, {"tpm2": True, "encryption": "bound", "self_unlock": {"until": 5, "why": "restart"}}),
                         {"updates": True, "hours": 8, "can": True, "why": "", "until": 5, "stuck": False, "for": "restart"})

    def test_ended_without_a_restart(self):
        on, off = b"now=1000\nself_unlock=on 1500 restart\n", b"now=%d\nself_unlock=\n"
        self.assertTrue(selfunlock.ended(on, off % 1520))
        self.assertFalse(selfunlock.ended(on, off % 1100))                              # a person took it back
        self.assertFalse(selfunlock.ended(on, on))
        self.assertFalse(selfunlock.ended(on, b"now=1520\nself_unlock=stuck\n"))
        self.assertFalse(selfunlock.ended(on, (off % 1520) + b"self_started=restart\n"))    # its restart had it
        self.assertTrue(selfunlock.ended(b"now=1\nself_unlock=on 1500 update\n", off % 100))    # the window did not restart it
        self.assertFalse(selfunlock.ended(b"", off % 1520))

    def test_what_a_restart_with_it_means(self):
        said = power.words("restart", opens="by a person", self_unlock=True)
        self.assertEqual(said, ["It is away for a few minutes, then back by itself.", "Its TPM unlocks its disk, once. " + selfunlock.THEFT])

    def test_too_few_tang_servers_answered_it_was_its_tpm(self):
        boot = bootopen.boot_of("60", "", [], "kept 28.20", 100, 1800000000)
        said = lambda **kw: bootopen.resolve(boot, {}, bound=["a", "b"], threshold=2, answers=[("crumble", "a", boot["opened"])], **kw)      # noqa: E731
        self.assertIsNone(said(tpm=True))
        self.assertEqual(said(tpm=True, waited=True)["how"], "tpm")
        self.assertEqual(said(waited=True)["how"], "tang")
        self.assertEqual(bootopen.words(said(tpm=True, waited=True))[0], "Unlocked itself (TPM)")


class TestItsButtons(unittest.TestCase):
    """What the control page and Kiwi Server both draw (ui.py, areas.py)."""

    def rows(self, updates=False, **facts_):
        """Its one row (Self-unlock), opening to Self-unlock once and Self-unlock for updates (the owner's two names, 25 Dec 2026)."""
        m = dict(name="quince", way="by itself", self_unlock={"updates": updates, "hours": 8})
        return ui.self_unlock_rows(dict(m, self_unlock=selfunlock.shown(m, dict({"tpm2": True, "encryption": "bound"}, **facts_))))

    def two(self, **kw):
        row, = self.rows(**kw)
        return row, row.get("expand") or []

    def test_its_switch_says_until_when_and_asks_first(self):
        row, (once, for_updates) = self.two()
        self.assertEqual((row["title"], row["sub"], row["value"]), ("Self-unlock", "By TPM: once, or for updates", "Off"))
        self.assertIn("Not safe if the machine is stolen", row["info"])
        self.assertEqual((once["title"], once["switch"]["on"], once["switch"]["do"]), ("Self-unlock once", False, "run:self-unlock-on:quince"))
        self.assertIn(selfunlock.THEFT, once["switch"]["ask"][1])
        self.assertEqual((for_updates["title"], for_updates["switch"]["on"]), ("Self-unlock for updates", False))
        self.assertEqual(for_updates["switch"]["do"], "unlock-set:self:updates:quince")
        self.assertIn(selfunlock.THEFT, for_updates["switch"]["ask"][1])
        row, (once, for_updates) = self.two(updates=True, self_unlock={"until": 1800000000, "why": "restart"})
        self.assertRegex(row["sub"], r"^On for the next reboot, until .*\d\d:\d\d$")
        self.assertEqual((once["switch"]["on"], once["switch"]["do"], "ask" in once["switch"], for_updates["switch"]["on"]), (True, "run:self-unlock-off:quince", False, True))
        self.assertIn("On for its update", self.two(self_unlock={"until": 1800000000, "why": "update"})[0]["sub"])
        stuck, (once, _u) = self.two(self_unlock={"stuck": True})
        self.assertEqual((once["switch"]["on"], stuck["sub"]), (True, "Still on: its key slot was not removed"))

    def test_without_a_tpm_it_says_why(self):
        row, = self.rows(tpm2=False)
        self.assertEqual((row["sub"], row.get("switch"), row.get("expand")), ("It has no TPM 2.0", None, None))

    def test_after_new_secure_boot_keys_it_says_why_and_can_still_be_turned_off(self):
        row, (for_updates,) = self.two(updates=True, firmware_waits=True)
        self.assertEqual((row["sub"], row.get("switch"), for_updates["switch"]["do"]), (selfunlock.WHY_NOT["firmware"].rstrip("."), None, "unlock-set:self:off:quince"))
        for was in ({"until": 1800000000, "why": "restart"}, {"stuck": True}):
            self.assertEqual(self.two(firmware_waits=True, self_unlock=was)[1][0]["switch"]["do"], "run:self-unlock-off:quince")

    def test_each_way_to_turn_it_on_says_what_a_theft_means(self):
        self.assertIn(selfunlock.THEFT, power.words("restart", opens="by itself", self_unlock=True)[-1])
        self.assertIn("within 1 hour.", selfunlock.ask("quince", {"hours": 1})[1])
        field = next(f for _title, fields in form.BASE_GROUPS for f in fields if f["path"] == ("unlock", "self"))
        self.assertIn("steals", field["help"])

    def test_titles_have_three_words_at_most(self):
        menu = next(e for e in areas.MACHINE_MENU if e[0] == "reboot-self")
        for title in [menu[1].rstrip("…")] + [r["title"] for r in self.rows() + self.rows()[0]["expand"]]:
            self.assertLessEqual(len(title.split()), 3, title)


class TestTheSettings(Base):
    def test_off_by_default_and_checked(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"quince": {"role": "node"}}})
        h = f.hosts["quince"]
        self.assertEqual(selfunlock.settings(h), {"updates": False, "hours": 8})
        self.assertEqual((targets.AGENT, targets.KEY_ONLY), (agent.SCRIPT_PATH, unlock.KEY_ONLY_PATH))
        for good in ({"self": "updates", "self_hours": 168}, {"self": False}, {"self": "off"}):
            h.cfg["unlock"] = dict(h.cfg["unlock"], **good)
            self.assertEqual([e for e in h.validate(self.roles) if "unlock.self" in e], [])
        f = self.fleet({"defaults": dict(self.base_defaults(), unlock={"self": "updates"}), "hosts": {"quince": {"role": "node"}, "lychee": {"role": "node", "unlock": {"self": "off"}}}})
        self.assertEqual({n: selfunlock.updates(x) for n, x in f.hosts.items()}, {"quince": True, "lychee": False})     # (one machine off where the network has it on)
        for bad in ({"self": "always"}, {"self_hours": 0}, {"self_hours": 169}, {"self_hours": "8"}, {"self_hours": True}):
            h.cfg["unlock"] = dict({"rings": [], "threshold": 1}, **bad)
            self.assertEqual(len([e for e in h.validate(self.roles) if "unlock.self" in e]), 1, bad)


@unittest.skipUnless(AGE, "age not installed")
class TestTheControlNode(StoreBase):
    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"crumble": {}, "damson": {"unlock": {"self": "updates"}}}})
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.c._back = lambda name, *a, **k: None
        self.c.publish = lambda *a, **k: None
        self.fl = config.Fleet.load(self.f.path)
        self.jobs = []

    def report(self, name, *lines, boot="one", now=None):
        body = ("\n".join(("now=%d" % (now or time.time()),) + lines) + "\n").encode()
        self.sent = getattr(self, "sent", int(time.time())) + 1
        when = str(self.sent)
        with mock.patch.object(self.c, "start", side_effect=lambda a, h, **kw: self.jobs.append((a, h, kw))):
            self.assertIsNone(self.c.report(name, when, boot, agent.signature(agent.key(self.fl, self.fl.hosts[name]), name, when, boot, body), body))

    # (asked within its maintenance window; outside it: test_unlock_hardening)
    @mock.patch("kiwiserver.pieces.window_ends", lambda *a: 1800000000)
    def test_a_window_that_asks_has_it_turned_on_once_where_the_settings_say_so(self):
        self.report("damson", "self_ask=" + QUESTION)
        self.report("damson", "self_ask=" + QUESTION)
        self.assertEqual(self.jobs, [("self-unlock-on", ["damson"], {"user": "control", "at": "update:" + QUESTION})])
        self.report("damson", "self_ask=1800000000")                    # no question of a window
        self.report("crumble", "self_ask=" + QUESTION)                   # its word alone turns nothing on
        self.assertEqual(len(self.jobs), 1)
        for i in range(50):                                             # a machine cannot fill this node with jobs
            self.report("damson", "self_ask=%08d%s" % (i, QUESTION[8:]))
        self.assertEqual(len(self.jobs), 1)
        had, at, window = self.c._self_asked["damson"]
        self.c._self_asked["damson"] = had, at - 86400 + 600, window
        self.report("damson", "self_ask=" + QUESTION.replace("1", "2"))                    # the next window
        self.assertEqual(len(self.jobs), 2)
        with mock.patch.object(config.Host, "updates", lambda h: dict(WINDOW, time="05:00")):
            self.report("damson", "self_ask=" + QUESTION.replace("1", "3"))                # another time set: another window
        self.assertEqual(len(self.jobs), 3)
        with mock.patch.object(config.Host, "updates", lambda h: dict(WINDOW, enabled=False)):
            self.report("damson", "self_ask=" + QUESTION.replace("1", "4"))                # no window at all
        self.assertEqual(len(self.jobs), 3)

    def test_one_job_at_a_time_turns_it_on(self):
        stay = threading.Event()
        self.addCleanup(stay.set)
        with mock.patch.object(self.c, "_run", lambda *a, **kw: stay.wait(60)):     # (it stays waiting)
            first = self.c.start("self-unlock-on", ["damson"], user="admin")
            with self.assertRaisesRegex(KiwiError, "damson: Self-unlock is being turned on already"):
                self.c.start("self-unlock-on", ["damson"], user="control", at="update:" + QUESTION)
            self.assertEqual([j["id"] for j in self.c.jobs()], [first])
            self.assertEqual(len([e for e in self.c.audit_tail(20) if e["what"] == "self-unlock-on"]), 1)
            self.c.start("self-unlock-on", ["crumble"], user="admin")   # another machine
            self.c.start("self-unlock-off", ["damson"], user="admin")   # and Off is not held up
            self.c._write(dict(self.c.job(first), state="done"))
            self.c.start("self-unlock-on", ["damson"], user="admin")
            stay.set()
            until = time.monotonic() + 20
            while any(j["state"] in ("waiting", "running") for j in self.c.jobs()) and time.monotonic() < until:
                time.sleep(0.05)

    def test_the_end_of_its_hours_is_in_the_audit_log(self):
        t = int(time.time())
        self.report("damson", "self_unlock=on %d restart" % (t + 10), now=t)
        self.report("damson", "self_unlock=", now=t + 60)
        self.report("damson", "self_unlock=", now=t + 120)
        e, = [e for e in self.c.audit_tail(20) if e["what"] == "self-unlock over"]
        self.assertEqual(e["hosts"], ["damson"])

    def test_who_unlocked_it(self):
        lines = ("uptime=100", "luks=0", "boot_took=60", "boot_log=dropbear 900 start 4.00 %d" % (time.time() - 96), "boot_clevis=kept 28.20")
        self.report("damson", *lines, "self_started=restart")
        self.assertEqual(self.c.opened()["damson"]["how"], "tpm")
        e, = [e for e in self.c.audit_tail(20) if e["what"] == "disk unlocked"]
        self.assertEqual((e["how"], timeline.merge(log=[e])[0]["what"]), ("tpm", "Unlocked the disk · TPM"))

    def test_the_jobs(self):
        argv = lambda *a: self.c.argv(*a)[len(self.c.kiwi):]            # noqa: E731
        path = self.f.path
        self.assertEqual(argv("reboot", ["damson"], "self"), ["power", path, "damson", "restart", "--yes", "--self-unlock"])
        self.assertEqual(argv("reboot", ["damson"], ""), ["power", path, "damson", "restart", "--yes"])
        self.assertEqual(argv("self-unlock-on", ["damson"], "12"), ["unlock", path, "damson", "--self", "on", "--hours", "12"])
        self.assertEqual(argv("self-unlock-on", ["damson"], "update:" + QUESTION), ["unlock", path, "damson", "--self", "update", "--question", QUESTION])
        self.assertEqual(argv("self-unlock-off", ["damson"], ""), ["unlock", path, "damson", "--self", "off"])
        self.assertEqual([controlmod.not_taken(a, ["damson"], at) for a, at in (("reboot", "self"), ("self-unlock-on", "8"), ("self-unlock-off", ""))], [""] * 3)
        self.assertTrue(controlmod.not_taken("self-unlock-off", ["damson"], "8"))
        broke = {"action": "reboot", "state": "failed", "hosts": ["damson"], "summary": {"steps": []}}
        self.assertIsNotNone(self.c.retry(dict(broke, ask={})))
        self.assertIsNone(self.c.retry(dict(broke, ask={"at": "self"})))        # chosen again, with its question
        for bad in (("reboot", ["damson"], "x"), ("reboot", ["damson", "crumble"], "self"), ("poweroff", ["damson"], "self"), ("self-unlock-on", ["damson"], "8; id"), ("self-unlock-on", ["damson"], "update"), ("self-unlock-on", ["damson"], "update:x; id"),
                    ("self-unlock-on", [], ""), ("self-unlock-on", ["damson", "crumble"], "")):
            self.assertRaises(KiwiError, self.c.argv, *bad)

    def test_admins_only(self):
        self.assertEqual(may.job_needs("reboot"), "jobs")
        for a, at in (("reboot", "self"), ("self-unlock-on", ""), ("self-unlock-on", "8"), ("self-unlock-off", "")):
            self.assertEqual(may.job_needs(a, at), "settings")


@unittest.skipUnless(AGE and _have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(WebBase):
    def test_the_reboot_it_asked_about_is_the_one_that_starts(self):
        """/run hands on how it was asked: a reboot without Self-unlock would wait at its disk."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        name, started = sorted(self.f.hosts)[0], []
        token = re.search(r'name="csrf" value="([^"]+)"', self.ask("/machines")[1]).group(1)
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: started.append((action, list(hosts), kw["at"])) or "j1"):
            for action, at in (("reboot", "self"), ("self-unlock-on", ""), ("self-unlock-off", "")):
                self.assertEqual(self.ask("/run", {"csrf": token, "action": action, "host": name, "at": at})[0], 303)
        self.assertEqual(started, [("reboot", [name], "self"), ("self-unlock-on", [name], ""), ("self-unlock-off", [name], "")])


if __name__ == "__main__":
    unittest.main()
