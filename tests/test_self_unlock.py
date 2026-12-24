"""Self-unlock (selfunlock.py, docs/design/self-unlock.md): a machine's TPM unlocks its own disk at its next restart, once. What a
real TPM, LUKS header and power cut do with it: tests/drills/self-unlock.sh."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from kiwiserver import bootopen, careful, cli, config, control as controlmod, facts, machineagent as agent, may, power, selfunlock, targets, timeline, unlock, util
from kiwiserver.targets import coreos
from kiwiserver.util import KiwiError
from test_kiwiserver import Base, StoreBase, have

AGE = have("age") and have("age-keygen")
WINDOW = {"time": "04:15", "length_minutes": 90, "days": ["Sun"], "enabled": True}
OURS = "2: tpm2 '{\"hash\":\"sha256\",\"key\":\"ecc\",\"pcr_bank\":\"sha256\",\"pcr_ids\":\"7\"}'"
TANG = "1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://192.0.2.61:7500\"}]}}'"
STANDIN = "3: sss '{\"t\":1,\"pins\":{\"tpm2\":[{\"hash\":\"sha256\",\"key\":\"ecc\"}]}}'"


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
                .replace("/var/lib/kiwi-server", self.tmp + "/lib").replace("/sys/class/tpm", self.tmp + "/tpm"))

    def sh(self, text, *args):
        return subprocess.run(["sh", "-c", self.here(text), "x"] + list(args), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env={"PATH": self.bin + ":" + os.environ["PATH"], "HOME": self.tmp})


class TestTheWindow(Fakes):
    """Its maintenance window with Self-unlock for updates: turned on first, then the restart."""
    BEGIN = 1_800_000_000

    def window(self, host, answers="", rings=None, key=None, tpm="2"):
        """The window's restart. `answers`: what happens when its agent reports. `rings`, `key`: its guards' exit codes."""
        t = self.tmp
        for f in [f for f in os.listdir(t) if f.endswith(".log")]:
            os.remove(os.path.join(t, f))
        self.put("now", str(self.BEGIN + 120))
        self.put("run/reboot-required")
        os.makedirs(os.path.join(t, "tpm", "tpm0"), exist_ok=True)
        self.put("tpm/tpm0/tpm_version_major", tpm)
        self.fake("date", 'case "$*" in *-d*) echo %d ;; *) cat %s/now ;; esac' % (self.BEGIN, t))
        self.fake("sleep", 'n=$(cat %s/now); echo $((n + $1)) > %s/now' % (t, t))
        self.fake("busctl", "")
        self.fake("rpm-ostree", "echo '{}'")
        self.fake("blkid", "echo /dev/sda2")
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
        with mock.patch.object(targets, "WINDOW_RESTART", targets.WINDOW_RESTART.replace(
                "systemctl list-units --no-legend", "cat %s/job 2>/dev/null; : --no-legend" % self.tmp)):
            said, restarted = self.window(machine(self="updates"), answer, rings=0)
        self.assertFalse(restarted, said)
        self.assertEqual(self.log("unlock")[-1], "off update")

    def test_coreos_with_the_switch_reboots_in_its_window_not_zincati(self):
        self.assertFalse(coreos.stages(machine("coreos", rings=[])))
        self.assertTrue(coreos.stages(machine("coreos", rings=[], self="updates")))


class TestTheGuards(Fakes):
    """May it restart by itself (unlock.RINGS_ANSWER, INSTALL_KEY_ONLY)?"""

    def ask(self, script, *args):
        self.fake("lsblk", "echo 'sda2 crypto_LUKS'")
        self.fake("clevis", "[ \"$2\" = list ] && cat <<'X'\n%s\nX\nexit 0" % TANG)
        self.fake("curl", "exit 7")
        shutil.rmtree(os.path.join(self.tmp, "luks-pass"), True)
        return self.sh(script.replace("command -v clevis-luks-pass", "false"), *args).returncode

    def key_only(self):
        return unlock.INSTALL_KEY_ONLY.split("<<'KIWI_EOF'\n")[1].split("KIWI_EOF")[0]

    def test_yes_while_it_is_on(self):
        for script in (unlock.RINGS_ANSWER, self.key_only()):
            self.assertEqual(self.ask(script), 1)
            self.fake("kiwi-self-unlock", '[ "$1" = ready ]', "sbin")
            self.assertEqual(self.ask(script), 0)
            self.fake("kiwi-self-unlock", "exit 1", "sbin")             # off, or a firmware update comes with it
            self.assertEqual(self.ask(script), 1)

    def test_the_window_that_has_it_turned_on_is_let_through_and_no_other(self):
        for script, args in ((unlock.RINGS_ANSWER, ("0", "window")), (self.key_only(), ("window",))):
            for h, rc in ((machine(), 1), (machine(self="updates"), 0)):
                self.put("lib/window-restart.sh", targets.window_restart_sh(h))
                self.assertEqual(self.ask(script, *args), rc)
                self.assertEqual(self.ask(script), 1)                   # (Update asks without the word: what is true now)
        for unit in (unlock.INSTALL_RINGS_ANSWER, unlock.INSTALL_KEY_ONLY):
            self.assertRegex(unit, r"ExecCondition=\S+( 1800)? window")


class TestAnApplyLeavesIt(Fakes):
    def bindings(self, note):
        self.fake("clevis", "cat <<'X'\n%s\n%s\n%s\nX" % (TANG, OURS, STANDIN))
        if note:
            self.put("lib/self-unlock", note)
        return [ln[0] for ln in self.sh(selfunlock.BINDINGS + "bindings /dev/sda2").stdout.splitlines()]

    def test_only_the_slot_its_note_names_is_left_out(self):
        self.assertEqual(self.bindings(""), ["1", "2", "3"])            # another TPM binding goes with an apply, as before
        self.assertEqual(self.bindings("state=on\nslot=2\n"), ["1", "3"])
        self.assertEqual(self.bindings("state=on\nslot=1\n"), ["1", "2", "3"])      # (a note that names another's slot hides nothing)
        self.assertEqual(self.bindings("state=on\nslot=2 3\n"), ["1", "2", "3"])

    def test_what_lists_a_disks_bindings_asks_so(self):
        for script in (unlock.LIST_SCRIPT, unlock.DROP_TPM_SCRIPT, facts.PROBE):
            self.assertIn(selfunlock.BINDINGS, script)
        self.assertNotIn("clevis luks list", unlock.LIST_SCRIPT.replace(selfunlock.BINDINGS, ""))
        self.assertIn("grep -v", agent.SCRIPT.split("\nrings() {")[1].split("\n}")[0])

    def test_no_room_for_the_tang_servers_it_gives_its_own_up_first(self):
        self.fake("clevis", 'case "$*" in *bind*) [ -e %s/room ] ;; esac' % self.tmp)
        self.fake("kiwi-self-unlock", '[ "$1" != off ] || : > %s/room' % self.tmp, "sbin")
        self.put("lib/self-unlock", "state=on\nslot=2\n")
        script = unlock.BIND_SCRIPT.replace("mktemp -d /run/", "mktemp -d %s/run/" % self.tmp)
        r = subprocess.run(["sh", "-c", script.replace("/usr/local/sbin/", self.tmp + "/sbin/").replace("/var/lib/kiwi-server", self.tmp + "/lib")], input="key\n/dev/sda2\n{}\n1\n", capture_output=True, text=True,
                           env={"PATH": self.bin + ":" + os.environ["PATH"]})
        self.assertEqual((r.returncode, r.stdout.split("\n")[0]), (0, "self-unlock off"), r.stderr)
        done = [ln.split()[1] for ln in self.log("clevis")]
        self.assertEqual(done, ["bind", "bind", "unbind"])              # (the old Tang binding goes after the new one is there)

    def test_the_leash_takes_it_back_before_it_locks_the_machine(self):
        text = unlock.LEASH_SCRIPT
        self.assertLess(text.index(selfunlock.PATH + " off"), text.index("systemctl reboot"))


class TestTheMachinesScript(Fakes):
    """What it says without touching a disk."""

    def setUp(self):
        super().setUp()
        with open("/proc/sys/kernel/random/boot_id") as fh:
            self.boot = fh.read().strip()

    def note(self, state="on", boot=None, until=3600, why="restart"):
        self.put("lib/self-unlock", "state=%s\nuuid=x\nslot=2\nuntil=%d\nboot=%s\nwhy=%s\n" % (state, time.time() + until, boot or self.boot, why))

    def run_it(self, *args):
        return self.sh(selfunlock.SCRIPT, *args)

    def test_state_and_ready(self):
        self.assertEqual((self.run_it("state").stdout, self.run_it("ready").returncode), ("", 1))
        self.note()
        self.assertRegex(self.run_it("state").stdout, r"^on \d+ restart\n$")
        self.assertEqual(self.run_it("ready").returncode, 0)
        self.put("run/kiwi-server/firmware-waits")
        self.assertEqual(self.run_it("ready").returncode, 1)
        for left in ({"boot": "another"}, {"until": -600}, {"state": "binding", "until": -600}):
            self.note(**left)
            self.assertEqual((self.run_it("state").stdout, self.run_it("ready").returncode), ("stuck\n", 1), left)
        self.note(until=-30)                                            # its timer is at it
        self.assertEqual(self.run_it("state").stdout, "")

    def test_taken_back_for_an_update_leaves_a_persons(self):
        self.note()
        self.assertEqual(self.run_it("off", "update").returncode, 0)
        self.assertTrue(self.there("lib/self-unlock"))

    def test_before_its_restart_the_start_unit_does_nothing(self):
        self.note()
        self.assertEqual(self.run_it("start").returncode, 0)
        self.assertTrue(self.there("lib/self-unlock"))
        self.assertFalse(self.there("run/kiwi-server/self-unlock.start"))

    def test_the_disk_not_found_is_no_success(self):
        """The note stays, the unit tries again, and the machine reports it."""
        self.note(boot="another")
        self.fake("blkid", "exit 2")
        self.assertEqual(self.run_it("start").returncode, 1)
        self.assertTrue(self.there("lib/self-unlock"))
        self.assertIn("Restart=on-failure", selfunlock.SERVICE)

    def test_a_locked_tpm_is_said_before_anything_is_written(self):
        os.makedirs(os.path.join(self.tmp, "tpm", "tpm0"))
        self.put("tpm/tpm0/tpm_version_major", "2\n")
        self.fake("tpm2_getcap", "echo '  inLockout:                 1'")
        r = subprocess.run(["sh", "-c", self.here(selfunlock.SCRIPT), "x", "on", "3600", "restart"], input="pw\n", capture_output=True, text=True,
                           env={"PATH": self.bin + ":" + os.environ["PATH"]})
        self.assertEqual((r.returncode, r.stdout), (1, "no locked\n"))
        self.assertFalse(self.there("lib/self-unlock"))

    def test_every_reason_has_words(self):
        said = set(re.findall(r"\bno ([a-z0-9]+)(?=[;}\n ]|$)", selfunlock.SCRIPT.split("case ${1:-} in\non)")[1].split("off|over)")[0]))
        said |= {"busy"} | set(re.findall(r'echo "no ([a-z0-9]+)"', selfunlock.INSTALL + selfunlock.PREPARE_DEBIAN))
        self.assertGreater(len(said), 10)
        self.assertEqual(said - set(selfunlock.WHY_NOT), set())
        for w in list(selfunlock.WHY_NOT.values()) + [selfunlock.INFO, selfunlock.FIRMWARE_WAITS]:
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
        with mock.patch.object(util, "warn") as warned:                 # a person is told, an update does without
            self.on(["firmware\ninstalled\n", "on 1\n"])
            self.assertIn("firmware update", warned.call_args[0][0])
        said, asked = self.on(["firmware\ninstalled\n"], why="update")
        self.assertEqual((len(asked), "firmware update" in said), (1, True))

    def test_debians_boot_system_gets_the_tpm_once(self):
        self.assertIn("clevis-tpm2", selfunlock.install_text(machine("debian")))
        self.assertNotIn("apt-get", selfunlock.install_text(machine("ucore")))

    def test_off_says_when_it_stays(self):
        self.assertRaises(KiwiError, selfunlock.turn_off, machine(), "t", run=lambda t, s: b"slot 2 is the only one\nstays\n")
        selfunlock.turn_off(machine(), "t", run=lambda t, s: b"off\n")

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
    def test_a_machine_with_it_on_is_not_held_back(self):
        """Its disk opens only when someone unlocks it, says the fleet file; with Self-unlock on it does so itself."""
        h = types.SimpleNamespace(name="x", target="debian", cfg={"unlock": {"rings": [], "threshold": 1}, "debian": {"encrypt": True}})
        self.assertEqual(careful.kept_from_restart(h, "t", run=lambda t, s: b"self-unlock\n"), "")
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
        self.assertEqual(said, ["It is away for a few minutes, then back by itself.", "Its TPM unlocks its disk, once. Not secure if the machine is stolen meanwhile."])

    def test_too_few_tang_servers_answered_it_was_its_tpm(self):
        boot = bootopen.boot_of("60", "", [], "kept 28.20", 100, 1800000000)
        said = lambda **kw: bootopen.resolve(boot, {}, bound=["a", "b"], threshold=2, answers=[("crumble", "a", boot["opened"])], **kw)      # noqa: E731
        self.assertIsNone(said(tpm=True))
        self.assertEqual(said(tpm=True, waited=True)["how"], "tpm")
        self.assertEqual(said(waited=True)["how"], "tang")
        self.assertEqual(bootopen.words(said(tpm=True, waited=True))[0], "Unlocked itself (TPM)")


class TestTheSettings(Base):
    def test_off_by_default_and_checked(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"quince": {"role": "node"}}})
        h = f.hosts["quince"]
        self.assertEqual(selfunlock.settings(h), {"updates": False, "hours": 8})
        self.assertEqual((targets.AGENT, targets.KEY_ONLY), (agent.SCRIPT_PATH, unlock.KEY_ONLY_PATH))
        for good in ({"self": "updates", "self_hours": 168}, {"self": False}, {"self": ""}):
            h.cfg["unlock"] = dict(h.cfg["unlock"], **good)
            self.assertEqual([e for e in h.validate(self.roles) if "unlock.self" in e], [])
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
        self.c._back = lambda name: None
        self.c.publish = lambda *a, **k: None
        self.fl = config.Fleet.load(self.f.path)
        self.jobs = []

    def report(self, name, *lines, boot="one", now=None):
        body = ("\n".join(("now=%d" % (now or time.time()),) + lines) + "\n").encode()
        when = str(int(time.time()))
        self.c._reported_at.pop(name, None)
        with mock.patch.object(self.c, "start", side_effect=lambda a, h, **kw: self.jobs.append((a, h, kw))):
            self.assertIsNone(self.c.report(name, when, boot, agent.signature(agent.key(self.fl, self.fl.hosts[name]), name, when, boot, body), body))

    def test_a_window_that_asks_has_it_turned_on_once_where_the_settings_say_so(self):
        self.report("damson", "self_ask=1800000000")
        self.report("damson", "self_ask=1800000000")
        self.assertEqual(self.jobs, [("self-unlock-on", ["damson"], {"user": "control", "at": "update"})])
        self.report("crumble", "self_ask=1800000000")                   # its word alone turns nothing on
        self.assertEqual(len(self.jobs), 1)
        self.report("damson", "self_ask=1800600000")                    # the next window
        self.assertEqual(len(self.jobs), 2)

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
        self.assertEqual(argv("self-unlock-on", ["damson"], "update"), ["unlock", path, "damson", "--self", "update"])
        self.assertEqual(argv("self-unlock-off", ["damson"], ""), ["unlock", path, "damson", "--self", "off"])
        for bad in (("reboot", ["damson", "crumble"], "self"), ("poweroff", ["damson"], "self"), ("self-unlock-on", ["damson"], "8; id"),
                    ("self-unlock-on", [], ""), ("self-unlock-on", ["damson", "crumble"], "")):
            self.assertRaises(KiwiError, self.c.argv, *bad)

    def test_admins_only(self):
        self.assertEqual(may.job_needs("reboot"), "jobs")
        for a, at in (("reboot", "self"), ("self-unlock-on", ""), ("self-unlock-on", "8"), ("self-unlock-off", "")):
            self.assertEqual(may.job_needs(a, at), "settings")


if __name__ == "__main__":
    unittest.main()
