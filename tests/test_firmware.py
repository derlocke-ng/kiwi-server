"""Firmware updates through fwupd (lib/kiwiserver/firmware.py; the owner, 8 Dec 2026): what a machine says
of them, the button shown only while fwupd offers one, the job's command line, and the words when the
firmware refuses the write. fwupd and systemd are stood in for: nothing here touches a machine."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
os.environ["KIWI_SERVER_HOME"] = ROOT

import yaml  # noqa: E402

from kiwiserver import cli, control as controlmod, facts, firmware, remote, timeline  # noqa: E402
from kiwiserver.targets import coreos as coreos_t  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+test+kiwi+server+key+0000000000000000000 test@kiwi"
BASE = "now=1000\napplied=x\nos=Debian GNU/Linux 13 (trixie)\nclock=yes\nuptime=99999\n"
WINDOW = {"enabled": True, "days": ["Sun"], "time": "03:30", "length_minutes": 90}

# what `fwupdmgr get-updates --json` prints (json-glib's layout): a BIOS with two newer releases, newest
# first, a key database, and a device without a release
FWUPD = r'''{
  "Devices" : [
    {
      "Name" : "System Firmware",
      "DeviceId" : "a45df35ac0e948ee180fe216a5f703f32dda163f",
      "Guid" : [
        "230c8b18-8d9b-53ec-838b-6cfc0383493a"
      ],
      "Summary" : "UEFI ESRT device, \"quoted\" {not a brace} | bar",
      "Flags" : [
        "internal",
        "updatable",
        "needs-reboot"
      ],
      "Version" : "0.1.2",
      "InstallDuration" : 60,
      "Releases" : [
        {
          "Name" : "ThinkPad P14s System Update",
          "Description" : "<p>Fixes \\ and | things</p>",
          "Version" : "0.1.4",
          "Size" : 13501,
          "Flags" : [
            "trusted-payload",
            "is-upgrade"
          ]
        },
        {
          "Name" : "ThinkPad P14s System Update",
          "Version" : "0.1.3"
        }
      ]
    },
    {
      "Name" : "UEFI db",
      "Version" : "2011",
      "Releases" : [
        {
          "Version" : "2023"
        }
      ]
    },
    {
      "Name" : "Without releases",
      "Version" : "1"
    }
  ]
}
'''
FOUND = ["ThinkPad P14s System Update|0.1.2|0.1.4", "UEFI db|2011|2023"]


def have(tool):
    return shutil.which(tool) is not None


class TestWhatAMachineSays(unittest.TestCase):
    def test_a_machine_without_fwupd_says_nothing_and_gets_no_button(self):
        f = facts.parse(BASE, local_now=1000)
        self.assertNotIn("fwupd", f)
        self.assertNotIn("firmware", f)
        _state, _problems, notes = facts.assess(f, now=1000)
        self.assertFalse([n for n in notes if "fwupd" in n])
        self.assertIsNone(firmware.offer(f, "quince", "debian", WINDOW))

    def test_fwupd_with_nothing_to_offer_is_no_button_either(self):
        f = facts.parse(BASE + "fwupd=yes\n", local_now=1000)
        self.assertEqual((f["fwupd"], f["firmware"]), (True, []))
        self.assertFalse([n for n in facts.assess(f, now=1000)[2] if "fwupd" in n])
        self.assertIsNone(firmware.offer(f, "quince", "debian", WINDOW))

    def test_the_updates_fwupd_offers_are_listed_as_a_note_and_offered(self):
        f = facts.parse(BASE + "fwupd=yes\n" + "".join("firmware=%s\n" % x for x in FOUND)
                        + "firmware=garbage\nfirmware=no newer||\n", local_now=1000)
        self.assertEqual(f["firmware"], [{"name": "ThinkPad P14s System Update", "version": "0.1.2", "to": "0.1.4"},
                                         {"name": "UEFI db", "version": "2011", "to": "2023"}])
        state, problems, notes = facts.assess(f, now=1000)
        self.assertEqual((state, problems), ("ok", []))         # an update on offer is nothing broken
        self.assertIn("fwupd offers 2 firmware updates: ThinkPad P14s System Update from 0.1.2 to 0.1.4, "
                      "UEFI db from 2011 to 2023", notes)
        fw = firmware.offer(f, "quince", "debian", WINDOW)
        self.assertEqual(fw["count"], 2)
        self.assertEqual(fw["ask"], "Install the firmware updates on quince? ThinkPad P14s System Update from 0.1.2 to 0.1.4, "
                                    "UEFI db from 2011 to 2023. It restarts in its update window (Sunday from 03:30) to finish them.")
        self.assertTrue(fw["ask_now"].startswith("Install the firmware updates on quince and restart it now?"))
        self.assertIn("It is gone for a few minutes, then back by itself.", fw["ask_now"])
        self.assertIn("It is the master", firmware.offer(f, "sorbet", "debian", WINDOW, "master")["now"])
        self.assertIn("control page", firmware.offer(f, "papaya", "ucore", WINDOW, "node", ["control"])["now"])
        # the look at fwupd itself is no unit of the machine's to show
        f = facts.parse(BASE + "kiwi_units=kiwi-firmware-look.service:active:running kiwi-runbook.service:inactive:dead\n")
        self.assertEqual([u["name"] for u in f["kiwi_units"]], ["kiwi-runbook"])

    def test_the_secure_boot_certificate_gets_the_button_while_fwupd_offers_an_update(self):
        sb = BASE + "failed=bootloader-update.service\nsecureboot_ca=missing\nfwupd=yes\n"
        p = next(x for x in facts.assess(facts.parse(sb + "firmware=Secure Boot Signature Database|2011|2023\n"), now=1000)[1]
                 if x["key"] == "secureboot-ca")
        self.assertEqual(p["actions"][0], {"label": "Install firmware updates", "run": "firmware"})
        self.assertIn("Install firmware updates on its page, then a restart", p["hint"])
        self.assertIn("firmware updater fwupd", p["hint"])
        p = next(x for x in facts.assess(facts.parse(sb), now=1000)[1] if x["key"] == "secureboot-ca")
        self.assertEqual([a for a in p["actions"] if a.get("run") == "firmware"], [])     # none offered: no button
        self.assertEqual(facts.ACTIONS.get("secureboot-ca"), None)                         # the table itself stays as it was

    def test_the_restart_that_finishes_them(self):
        self.assertEqual(firmware.restart("ucore", WINDOW),
                         ("It restarts in its update window (Sunday from 03:30) to finish them.", True))
        for target in ("debian", "armbian"):
            self.assertTrue(firmware.restart(target, WINDOW)[1], target)
        self.assertEqual(firmware.restart("debian", dict(WINDOW, days=[]))[0],
                         "It restarts in its update window (every day from 03:30) to finish them.")
        # Fedora CoreOS's window (Zincati) restarts for a new system only; no window: the next restart
        self.assertEqual(firmware.restart("coreos", WINDOW),
                         ("They are finished at its next restart: its update window restarts it for a new system only.", False))
        self.assertEqual(firmware.restart("debian", dict(WINDOW, enabled=False)), ("They are finished at its next restart.", False))
        self.assertEqual(firmware.restart("coreos-ram", WINDOW)[1], False)


@unittest.skipUnless(have("awk") and have("sh") and have("find") and have("timeout"), "awk, sh, find or timeout missing")
class TestOnTheMachine(unittest.TestCase):
    """The scripts as a machine runs them, with fwupdmgr, systemd-run and rpm-ostree stood in for."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-firmware-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for tool in ("sh", "bash", "find", "touch", "mkdir", "cat", "awk", "head", "mv", "rm", "timeout", "chmod", "grep",
                     "printf", "env", "sleep"):
            if have(tool):
                os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        self.log = os.path.join(self.tmp, "log")
        os.makedirs(self.log)
        self.run_dir = os.path.join(self.tmp, "run")

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\necho \"$*\" >> %s/%s\n%s\n" % (self.log, name, body))
        os.chmod(path, 0o755)

    def fwupd(self, answer=FWUPD, rc=0):
        with open(os.path.join(self.tmp, "answer"), "w") as fh:
            fh.write(answer)
        self.fake("fwupdmgr", "cat %s/answer\nexit %d" % (self.tmp, rc))

    def calls(self, name):
        try:
            with open(os.path.join(self.log, name)) as fh:
                return fh.read().splitlines()
        except OSError:
            return []

    def here(self, script):
        """The script with this test's folders for /run and /var/lib."""
        return script.replace("/run/", self.run_dir + "/").replace("/var/lib/kiwi-server/", self.tmp + "/lib/")

    def sh(self, script, shell="sh"):
        return subprocess.run([shell, "-c", script], capture_output=True, text=True,
                              env={"PATH": self.bin, "HOME": self.tmp}).stdout

    def test_the_reader_of_fwupds_answer(self):
        for flags in ([], ["--posix"]) if "gawk" in os.path.realpath(shutil.which("awk")) else ([],):
            out = subprocess.run(["awk"] + flags + [firmware.AWK], input=FWUPD, capture_output=True, text=True)
            self.assertEqual(out.stdout.splitlines(), FOUND, flags)
            one_line = subprocess.run(["awk"] + flags + [firmware.AWK], input=FWUPD.replace("\n", ""), capture_output=True, text=True)
            self.assertEqual(one_line.stdout.splitlines(), FOUND, flags)
        for nothing in ('{ "Devices" : [ ] }', "", "not json {", 'WARNING: "unterminated'):
            self.assertEqual(subprocess.run(["awk", firmware.AWK], input=nothing, capture_output=True, text=True).stdout, "", nothing)

    def probe(self):
        return self.sh("kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + self.here(firmware.PROBE))

    def test_the_probe_asks_fwupd_in_a_unit_of_its_own_at_most_every_six_hours(self):
        self.fwupd()
        # (a unit of its own: the agent's unit takes what it started with it; here it runs at once)
        self.fake("systemd-run", 'while [ $# -gt 0 ] && [ "$1" != /bin/sh ]; do shift; done\nshift\nexec sh "$@"')
        said = self.probe()
        self.assertEqual(said.splitlines(), ["fwupd=yes"] + ["firmware=" + x for x in FOUND])
        self.assertEqual(self.calls("fwupdmgr"), ["get-updates --json --no-metadata-check --no-remote-check --no-unreported-check"])
        self.assertIn("--unit=kiwi-firmware-look", self.calls("systemd-run")[0])
        self.assertEqual(self.probe(), said)                       # within six hours: its last answer, fwupd not asked
        self.assertEqual(len(self.calls("fwupdmgr")), 1)
        cache = os.path.join(self.run_dir, "kiwi-server", "firmware")
        os.utime(cache, (os.path.getmtime(cache) - 7 * 3600,) * 2)
        self.fwupd(rc=1, answer="")                                 # an answer fwupd did not give keeps the last one
        self.assertEqual(self.probe(), said)
        self.assertEqual(len(self.calls("fwupdmgr")), 2)
        os.utime(cache, (os.path.getmtime(cache) - 7 * 3600,) * 2)
        self.fwupd(rc=2, answer='{\n  "Devices" : [ ]\n}\n')       # nothing to offer (2: nothing to do)
        self.assertEqual(self.probe().splitlines(), ["fwupd=yes"])

    def test_without_fwupd_the_probe_says_nothing(self):
        self.fake("systemd-run", "exit 0")
        self.assertEqual(self.probe(), "")
        self.assertEqual(self.calls("systemd-run"), [])

    def test_the_install_runs_fwupd_without_a_question_and_says_how_it_went(self):
        cache = os.path.join(self.run_dir, "kiwi-server", "firmware")
        os.makedirs(os.path.dirname(cache))
        open(cache, "w").close()
        self.fake("fwupdmgr", "echo 'Successfully installed firmware'")
        said = self.sh(self.here(firmware.INSTALL))
        self.assertEqual(self.calls("fwupdmgr"), [firmware.COMMAND.split(" ", 1)[1]])
        self.assertIn("update -y --no-reboot-check --no-metadata-check --no-remote-check --no-unreported-check",
                      self.calls("fwupdmgr")[0])
        self.assertTrue(said.endswith("kiwi-firmware: 0\n"), said)
        self.assertEqual(firmware.said(said, "quince"), ("installed", "quince: the firmware updates are installed"))
        self.assertFalse(os.path.exists(cache))                    # its next look asks fwupd again
        # the firmware takes changes signed by its maker only: the words say so, and what to do
        self.fake("fwupdmgr", "echo 'Writing...'\necho 'failed to write data to efivarfs: Error writing to file descriptor: "
                              "Permission denied' >&2\nexit 1")
        state, words = firmware.said(self.sh(self.here(firmware.INSTALL)), "lemonaide")
        self.assertEqual(state, "refused")
        self.assertTrue(words.startswith("lemonaide's firmware refused the update (Permission denied): it takes changes "
                                         "signed by its maker only."), words)
        self.assertIn("Restore Factory Keys", words)
        os.remove(os.path.join(self.bin, "fwupdmgr"))
        self.assertEqual(firmware.said(self.sh(self.here(firmware.INSTALL)), "quince")[0], "none")

    def test_after_the_install_its_update_window_restarts_it(self):
        lib = os.path.join(self.tmp, "lib")
        os.makedirs(lib)
        script = os.path.join(lib, "staged-reboot.sh")
        with open(script, "w") as fh:                               # a uCore machine installed before this
            fh.write("#!/usr/bin/env bash\nif rpm-ostree status --json | grep -Eq '\"staged\" *: *true'; then systemctl reboot; fi\n")
        self.sh(self.here(firmware.mark_script()))
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "reboot-required")))
        with open(script) as fh:
            self.assertEqual(fh.read(), self.here(coreos_t.STAGED_REBOOT_SH))
        # Debian and Armbian: no such script, none is made (their window's restart looks for the file already)
        os.remove(script)
        self.sh(self.here(firmware.mark_script()))
        self.assertFalse(os.path.exists(script))

    @unittest.skipUnless(have("bash"), "bash missing")
    def test_ucores_window_restarts_for_a_new_system_or_for_an_update_that_waits(self):
        self.fake("rpm-ostree", "echo '{\"deployments\": [{\"staged\": false}]}'")
        self.fake("systemctl", "exit 0")
        script = self.here(coreos_t.STAGED_REBOOT_SH)
        self.assertIn("no staged update", self.sh(script, "bash"))
        self.assertEqual(self.calls("systemctl"), [])
        os.makedirs(self.run_dir)
        open(os.path.join(self.run_dir, "reboot-required"), "w").close()
        self.assertIn("an update waits for a restart", self.sh(script, "bash"))
        self.assertEqual(self.calls("systemctl"), ["reboot"])


class TestTheJob(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-firmware-job-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        with open(self.path, "w") as fh:
            yaml.safe_dump({"defaults": {"target": "ucore", "role": "bare", "domain": "kiwi", "timezone": "Europe/Berlin",
                                         "disk": "/dev/sda", "admin": {"user": "core", "password": "pw", "ssh_keys": [KEY]}},
                            "hosts": {"quince": {"target": "debian"}, "core1": {"target": "coreos"}}}, fh)

    def run_cli(self, *args, answer="System Firmware|0.1.2|0.1.4\nkiwi-firmware: 0\n"):
        sent = []

        def run(tgt, script, *a, **kw):
            sent.append(script)
            if script == firmware.LIST:
                return b"System Firmware|0.1.2|0.1.4\nkiwi-firmware: listed\n"
            if script == firmware.INSTALL:
                return answer.encode()
            return b"ok\n"
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(remote, "run", run), mock.patch.object(remote, "reach", lambda h, o=None: "core@" + h.name), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc or 0, out.getvalue(), err.getvalue(), sent

    def test_the_page_starts_it_as_a_job_with_these_words(self):
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="/n/fleet.yaml")
        self.assertEqual(controlmod.Control.argv(me, "firmware", ["quince"]), ["kiwi-server", "firmware", "/n/fleet.yaml", "quince", "--yes"])
        self.assertEqual(controlmod.Control.argv(me, "firmware-now", ["quince"])[-2:], ["--yes", "--now"])
        for hosts in ([], ["a", "b"]):
            with self.assertRaises(cli.KiwiError):
                controlmod.Control.argv(me, "firmware", hosts)
        for action in ("firmware", "firmware-now"):
            self.assertIn(action, controlmod.ACTIONS)
            self.assertIn(action, controlmod.CHANGES)               # the audit log says who
            self.assertIn(action, controlmod.Control.SIDE_BY_SIDE)  # it works on its machine only
            self.assertIn(action, timeline.VERBS)
            self.assertIn(action, timeline.DOING)
        self.assertEqual(firmware.COMMAND, "fwupdmgr update -y --no-reboot-check --no-metadata-check --no-remote-check "
                                           "--no-unreported-check")

    def test_without_yes_it_lists_them_and_installs_nothing(self):
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent, [firmware.LIST])
        self.assertIn("quince: fwupd offers 1 firmware update: System Firmware from 0.1.2 to 0.1.4", out)
        self.assertIn("It restarts in its update window (Sunday from 03:30) to finish them.", out)
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--porcelain")
        self.assertEqual(json.loads(out)["updates"], [{"name": "System Firmware", "version": "0.1.2", "to": "0.1.4"}])

    def test_installed_then_restarted_in_its_update_window_or_now(self):
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent, [firmware.INSTALL, firmware.mark_script()])
        self.assertIn("quince: It restarts in its update window (Sunday from 03:30) to finish them.", out)
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--now")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent[0], firmware.INSTALL)
        self.assertTrue(sent[1].endswith("systemctl reboot --no-block; echo ok"), sent)
        self.assertIn("'firmware updates installed (kiwi-server firmware)' > /run/kiwi-server/going-down", sent[1])
        rc, out, err, sent = self.run_cli("firmware", self.path, "core1", "--yes")
        self.assertIn("core1: They are finished at its next restart: its update window restarts it for a new system only.", out)

    def test_a_refusal_is_said_in_words_and_nothing_waits_for_a_restart(self):
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes",
                                          answer="failed to write data to efivarfs: Permission denied\nkiwi-firmware: 1\n")
        self.assertEqual(rc, 1)
        self.assertIn("quince's firmware refused the update (Permission denied): it takes changes signed by its maker only.", err)
        self.assertIn("failed to write data to efivarfs: Permission denied", out)     # fwupd's own words, in the job's log
        self.assertEqual(sent, [firmware.INSTALL])                                    # no restart marked
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", answer="Device is busy\nkiwi-firmware: 1\n")
        self.assertEqual(rc, 1)
        self.assertIn("fwupd did not install the firmware updates on quince: Device is busy", err)
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", answer="No updates available\nkiwi-firmware: 2\n")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent, [firmware.INSTALL])
        self.assertIn("fwupd has no firmware update for quince now", out + err)
        self.assertEqual(firmware.said("", "quince")[0], "failed")


class TestTheApp(unittest.TestCase):
    """The app is not started here (test_app_starts walks it): its button and question read the same offer."""

    def test_the_app_asks_with_the_updates_and_offers_a_restart_now(self):
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("fw = self.firmware_of(name)\n        if live and live.get(\"ok\") and fw:", src)
        self.assertIn('["firmware", self.doc.path, name, "--yes"] + (["--now"] if r == "now" else [])', src)
        self.assertIn('if a.get("run") == "firmware" and self.doc.path:', src)       # a problem's button asks too

    def test_the_made_up_network_has_a_machine_with_an_update(self):
        sys.path.insert(0, os.path.join(ROOT, "tests", "drills"))
        self.addCleanup(sys.path.pop, 0)
        import madeup
        listed, status = madeup.answers()
        row = next(h for h in listed["hosts"] if h["name"] == "kumquat")
        f = next(h for h in status["hosts"] if h["host"] == "kumquat")["facts"]
        fw = firmware.offer(f, "kumquat", row["target"], row["updates"], row["role"], row["modules"])
        self.assertEqual(fw["list"], "System Firmware from 0.1.2 to 0.1.4")
        self.assertEqual(fw["restart"], "It restarts in its update window (Sunday from 03:30) to finish them.")


if __name__ == "__main__":
    unittest.main()
