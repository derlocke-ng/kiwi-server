"""Firmware updates through fwupd (lib/kiwiserver/firmware.py; the owner, 8 Dec 2026): what a machine says
of them, the button shown only while fwupd offers one, the job's command line, the updates it installs
(those the person was shown, device by device), the restart that finishes them, and the words when the
firmware refuses the write. fwupd and systemd are stood in for: nothing here touches a machine."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from kiwi_test import checkout as setUpModule, own_network  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

import yaml  # noqa: E402

from kiwiserver import cli, control as controlmod, facts, firmware, remote, targets, timeline, unlock  # noqa: E402
from kiwiserver.targets.coreos import install as coreos_t  # noqa: E402
from kiwiserver.targets.debian import install as debian_t  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+test+kiwi+server+key+0000000000000000000 test@kiwi"
BASE = "now=1000\napplied=x\nos=Debian GNU/Linux 13 (trixie)\nclock=yes\nuptime=99999\n"
WINDOW = {"enabled": True, "days": ["Sun"], "time": "03:30", "length_minutes": 90}
BIOS, DB = "a45df35ac0e948ee180fe216a5f703f32dda163f", "5bc922b7c0e948ee180fe216a5f703f32dda1640"
HOST = types.SimpleNamespace(cfg={}, updates=lambda: dict(WINDOW))         # a machine's settings, as window_restart_sh reads them

# what `fwupdmgr get-updates --json` prints (json-glib's layout): a BIOS with two newer releases, newest
# first, that needs a restart; the key database, which does not; a device without a release
FWUPD = r'''{
  "Devices" : [
    {
      "Name" : "System Firmware",
      "DeviceId" : "%s",
      "Guid" : [
        "230c8b18-8d9b-53ec-838b-6cfc0383493a"
      ],
      "Summary" : "UEFI ESRT device, \"quoted\" {not a brace} | bar",
      "Plugin" : "uefi_capsule",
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
            "needs-reboot"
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
      "DeviceId" : "%s",
      "Plugin" : "uefi_db",
      "Flags" : [
        "internal",
        "updatable"
      ],
      "Version" : "2011",
      "Releases" : [
        {
          "Name" : "Secure Boot Signature Database",
          "Version" : "2023"
        }
      ]
    },
    {
      "Name" : "Without releases",
      "DeviceId" : "0000000000000000000000000000000000000001",
      "Version" : "1"
    }
  ]
}
''' % (BIOS, DB)
FOUND = [BIOS + "|uefi_capsule|restart|0.1.2|0.1.4|ThinkPad P14s System Update",
         DB + "|uefi_db|-|2011|2023|Secure Boot Signature Database"]


def have(tool):
    return shutil.which(tool) is not None


def offered(*lines, how="window"):
    return facts.parse(BASE + "fwupd=yes\nfirmware_restart=%s\n" % how + "".join("firmware=%s\n" % x for x in lines),
                       local_now=1000)


class TestWhatAMachineSays(unittest.TestCase):
    def test_a_machine_without_fwupd_says_nothing_and_gets_no_button(self):
        f = facts.parse(BASE, local_now=1000)
        self.assertNotIn("fwupd", f)
        self.assertNotIn("firmware", f)
        _state, _problems, notes = facts.assess(f, now=1000)
        self.assertFalse([n for n in notes if "fwupd" in n])
        self.assertIsNone(firmware.offer(f, "quince", "debian", WINDOW))

    def test_fwupd_with_nothing_to_offer_is_no_button_either(self):
        f = offered()
        self.assertEqual((f["fwupd"], f["firmware"], f["firmware_restart"]), (True, [], "window"))
        self.assertFalse([n for n in facts.assess(f, now=1000)[2] if "fwupd" in n])
        self.assertIsNone(firmware.offer(f, "quince", "debian", WINDOW))

    def test_the_updates_fwupd_offers_are_listed_as_a_note_and_offered_with_what_was_shown(self):
        f = offered(*FOUND + ["firmware=garbage", "nothex|a|-|1|2|x", BIOS + "|p|-|1||no newer"])
        self.assertEqual(f["firmware"], [
            {"id": BIOS, "plugin": "uefi_capsule", "restart": True, "version": "0.1.2", "to": "0.1.4",
             "name": "ThinkPad P14s System Update"},
            {"id": DB, "plugin": "uefi_db", "restart": False, "version": "2011", "to": "2023",
             "name": "Secure Boot Signature Database"}])
        state, problems, notes = facts.assess(f, now=1000)
        self.assertEqual((state, problems), ("ok", []))         # an update on offer is nothing broken
        self.assertIn("2 firmware updates: ThinkPad P14s System Update from 0.1.2 to 0.1.4, "
                      "Secure Boot Signature Database from 2011 to 2023", notes)
        fw = firmware.offer(f, "quince", "debian", WINDOW)
        self.assertEqual(fw["ask"], "Install the firmware updates on quince? ThinkPad P14s System Update from 0.1.2 to 0.1.4, "
                                    "Secure Boot Signature Database from 2011 to 2023. It reboots in its maintenance window "
                                    "(Sunday from 03:30) to finish them.")
        self.assertTrue(fw["needs_restart"])
        self.assertTrue(fw["ask_now"].startswith("Install the firmware updates on quince and reboot it now?"))
        self.assertEqual(fw["only"].split(","), [firmware.token(u) for u in f["firmware"]])
        self.assertRegex(fw["only"], firmware.TOKENS)
        # a version that changed changes the token: the job installs nothing then
        self.assertNotEqual(firmware.token(dict(f["firmware"][0], to="0.1.5")), firmware.token(f["firmware"][0]))
        # none that needs a restart: no restart is said, and none is offered
        fw = firmware.offer(offered(FOUND[1]), "quince", "debian", WINDOW)
        self.assertEqual((fw["needs_restart"], fw["restart"]), (False, "None of them needs a reboot."))
        self.assertIn("It is the master", firmware.offer(f, "sorbet", "debian", WINDOW, "master")["now"])
        self.assertIn("control page", firmware.offer(f, "papaya", "ucore", WINDOW, "node", ["control"])["now"])
        # the look at fwupd itself is no unit of the machine's to show
        f = facts.parse(BASE + "kiwi_units=kiwi-firmware-look.service:active:running kiwi-runbook.service:inactive:dead\n")
        self.assertEqual([u["name"] for u in f["kiwi_units"]], ["kiwi-runbook"])

    def test_the_secure_boot_certificate_gets_the_button_only_while_fwupd_offers_the_db_update(self):
        sb = "failed=bootloader-update.service\nsecureboot_ca=missing\n"

        def problem(*lines):
            f = facts.parse(BASE + sb + "fwupd=yes\n" + "".join("firmware=%s\n" % x for x in lines), local_now=1000)
            return next(x for x in facts.assess(f, now=1000)[1] if x["key"] == "secureboot-ca")
        p = problem(*FOUND)
        self.assertEqual(p["actions"][0], {"label": "Install firmware updates", "run": "firmware"})
        self.assertIn("Install firmware updates on its page, then a reboot", p["hint"])
        for lines in ((), (FOUND[0],), (DB + "|uefi_dbx|-|371|397|Secure Boot dbx",)):     # no db update: as it was
            p = problem(*lines)
            self.assertEqual([a for a in p["actions"] if a.get("run") == "firmware"], [], lines)
            self.assertEqual(p["hint"], facts.HINTS["secureboot-ca"], lines)
        self.assertNotIn("Install firmware updates", facts.HINTS["secureboot-ca"])
        self.assertNotIn("fwupdmgr", facts.SECUREBOOT_OFFERED)                    # a button, never a command
        for name, plugin, db in (("UEFI db", "-", True), ("Secure Boot Signature Database", "-", True),
                                 ("UEFI Secure Boot Forbidden Signature Database", "-", False), ("UEFI dbx", "-", False),
                                 ("Whatever", "uefi-db", True), ("System Firmware", "uefi_capsule", False)):
            self.assertEqual(firmware.is_db({"name": name, "plugin": plugin}), db, name)

    def test_a_window_restart_held_back_is_a_problem_that_says_who_held_it(self):
        """Never silent (the review of 8 Dec): the window's restart left to the next window because fwupd's lock
        held it to the window's end is a problem on the machine's page, with who held it."""
        f = facts.parse(BASE + "reboot=yes\nrestart_held=900 fwupd (Updating System Firmware)\n", local_now=1000)
        self.assertEqual(f["restart_held"], {"age": 100, "who": "fwupd (Updating System Firmware)"})
        p = next(x for x in facts.assess(f, now=1000)[1] if x["key"] == "restart-held")
        self.assertEqual(p["text"], "its reboot in the maintenance window was held back until the window's end by fwupd "
                                    "(Updating System Firmware): the update waits for the next window")
        self.assertEqual((p["level"], p["hint"]), ("warn", facts.HINTS["restart-held"]))
        # nothing waits for a restart any more: nothing to say
        f = facts.parse(BASE + "restart_held=900 fwupd (x)\n", local_now=1000)
        self.assertFalse([x for x in facts.assess(f, now=1000)[1] if x["key"] == "restart-held"])

    def test_the_restart_that_finishes_them_is_the_one_that_comes(self):
        self.assertEqual(firmware.restart("ucore", WINDOW, "window"),
                         ("It reboots in its maintenance window (Sunday from 03:30) to finish them.", True))
        self.assertEqual(firmware.restart("debian", dict(WINDOW, days=[]), "window")[0],
                         "It reboots in its maintenance window (every day from 03:30) to finish them.")
        said, window = firmware.restart("debian", WINDOW, "window rings")
        self.assertTrue(window)
        self.assertIn("Only when the Tang servers its disk is bound to answer then; else in a later window.", said)
        # its disk opens with its key only: no restart by itself, and it says so
        self.assertEqual(firmware.restart("ucore", WINDOW, "key"),
                         ("It does not reboot automatically, because its disk then waits for its LUKS password: they are finished "
                          "at its next reboot.", False))
        self.assertIn("Its disk waits for its LUKS password: Unlock disk on its page sends it.", firmware.now_words("node", [], "key"))
        # no window restart there (rings forwarded by hand, updates off): the next restart
        self.assertEqual(firmware.restart("debian", WINDOW, "none"),
                         ("It does not reboot automatically for them: they are finished at its next reboot.", False))
        self.assertEqual(firmware.restart("debian", dict(WINDOW, enabled=False), "window")[1], False)
        # Fedora CoreOS's window (Zincati) restarts for a new system only
        self.assertEqual(firmware.restart("coreos", WINDOW, "none"),
                         ("They are finished at its next reboot: its maintenance window reboots it for a new OS image only.", False))
        self.assertEqual(firmware.restart("coreos-ram", WINDOW, "")[1], False)
        self.assertEqual((firmware.KEY_ONLY, firmware.RINGS_ANSWER), (unlock.KEY_ONLY_PATH, unlock.RINGS_ANSWER_PATH))


@unittest.skipUnless(have("awk") and have("sh") and have("find") and have("timeout"), "awk, sh, find or timeout missing")
class TestOnTheMachine(unittest.TestCase):
    """The scripts as a machine runs them, with fwupdmgr, systemd-run, systemctl, systemd-inhibit and rpm-ostree
    stood in for. CI's Ubuntu runs them with mawk, as Debian and Armbian have it."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-firmware-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for tool in ("sh", "bash", "find", "touch", "mkdir", "cat", "awk", "head", "mv", "rm", "timeout", "chmod", "grep", "sed", "tr",
                     "env", "sleep"):
            if have(tool):
                os.symlink(shutil.which(tool), os.path.join(self.bin, tool))
        self.log = os.path.join(self.tmp, "log")
        os.makedirs(self.log)
        self.run_dir = os.path.join(self.tmp, "run")

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        if os.path.lexists(path):           # a stand-in for a tool linked in: the link goes, never the tool
            os.remove(path)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\necho \"$*\" >> %s/%s\n%s\n" % (self.log, name, body))
        os.chmod(path, 0o755)

    def fwupd(self, answer=FWUPD, rc=0):
        with open(os.path.join(self.tmp, "answer"), "w") as fh:
            fh.write(answer)
        self.fake("fwupdmgr", 'case $1 in get-updates) cat %s/answer; exit %d ;; esac' % (self.tmp, rc))

    def calls(self, name):
        try:
            with open(os.path.join(self.log, name)) as fh:
                return fh.read().splitlines()
        except OSError:
            return []

    def here(self, script):
        """The script with this test's folders for /run, /var/lib, /usr/local/sbin and /etc/systemd."""
        return (script.replace("/run/", self.run_dir + "/").replace("/var/lib/kiwi-server", self.tmp + "/lib")
                .replace("/usr/local/sbin/", self.tmp + "/sbin/").replace("/etc/systemd/system/", self.tmp + "/units/"))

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
        self.assertEqual([firmware.parse_line(x)["id"] for x in FOUND], [BIOS, DB])

    def probe(self):
        return self.sh("kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + self.here(firmware.PROBE))

    def unit_like(self):
        """systemd-run as a unit of its own would: the look runs, here at once."""
        self.fake("systemd-run", 'while [ $# -gt 0 ] && [ "$1" != /bin/sh ]; do shift; done\nshift\nexec sh "$@"')

    def test_the_probe_asks_fwupd_in_a_unit_of_its_own_at_most_every_six_hours(self):
        self.fwupd()
        self.unit_like()
        self.fake("systemctl", 'case "$*" in "is-enabled kiwi-reboot-if-required.timer") echo enabled ;; *) echo disabled ;; esac')
        said = self.probe()
        self.assertEqual(said.splitlines(), ["fwupd=yes", "firmware_restart=window"] + ["firmware=" + x for x in FOUND])
        # fwupd's list fetched first, once a day, as fwupd-refresh.timer is off here (uCore)
        self.assertEqual(self.calls("fwupdmgr"), ["refresh --no-remote-check --no-unreported-check",
                                                  "get-updates --json --no-metadata-check --no-remote-check --no-unreported-check"])
        self.assertIn("--unit=kiwi-firmware-look", self.calls("systemd-run")[0])
        self.assertEqual(self.probe(), said)                       # within six hours: its last answer, fwupd not asked
        self.assertEqual(len(self.calls("fwupdmgr")), 2)
        cache = os.path.join(self.run_dir, "kiwi-server", "firmware")
        os.utime(cache, (os.path.getmtime(cache) - 7 * 3600,) * 2)
        self.fwupd(rc=1, answer="")                                 # an answer fwupd did not give keeps the last one
        self.assertEqual(self.probe(), said)
        self.assertEqual(self.calls("fwupdmgr")[2:], ["get-updates --json --no-metadata-check --no-remote-check "
                                                      "--no-unreported-check"])     # (fetched today already)
        refreshed = os.path.join(self.tmp, "lib", "fwupd-refreshed")
        os.utime(refreshed, (os.path.getmtime(refreshed) - 25 * 3600,) * 2)
        os.utime(cache, (os.path.getmtime(cache) - 7 * 3600,) * 2)
        self.fwupd(rc=2, answer='{\n  "Devices" : [ ]\n}\n')       # nothing to offer (2: nothing to do)
        self.assertEqual(self.probe().splitlines(), ["fwupd=yes", "firmware_restart=window"])
        self.assertEqual(self.calls("fwupdmgr")[3], "refresh --no-remote-check --no-unreported-check")    # a day later

    def test_where_the_system_fetches_fwupds_list_itself_the_look_does_not(self):
        self.fwupd()
        self.unit_like()
        self.fake("systemctl", 'case "$*" in "is-enabled fwupd-refresh.timer") echo enabled ;; *) echo disabled ;; esac')
        self.assertIn("firmware_restart=none", self.probe())
        self.assertEqual([c.split()[0] for c in self.calls("fwupdmgr")], ["get-updates"])

    def test_what_restarts_it_is_what_the_machine_is_set_up_for(self):
        self.fwupd()
        self.fake("systemd-run", "exit 0")
        self.fake("systemctl", 'case "$*" in "is-enabled kiwi-staged-reboot.timer") echo enabled ;; *) echo disabled ;; esac')
        sbin = os.path.join(self.tmp, "sbin")
        os.makedirs(sbin)
        self.assertIn("firmware_restart=window\n", self.probe())
        rings = os.path.join(sbin, "kiwi-rings-answer")
        with open(rings, "w") as fh:
            fh.write("#!/bin/sh\n")
        os.chmod(rings, 0o755)
        self.assertIn("firmware_restart=window rings\n", self.probe())
        key = os.path.join(sbin, "kiwi-key-only")
        with open(key, "w") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        os.chmod(key, 0o755)
        self.assertIn("firmware_restart=key\n", self.probe())

    def test_the_probe_says_who_held_the_window_restart_back(self):
        line = next(x for x in facts.PROBE.splitlines() if x.startswith("if [ -f /run/kiwi-server/restart-held ]"))
        run = "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + self.here(line)
        self.assertEqual(self.sh(run), "")
        os.makedirs(os.path.join(self.run_dir, "kiwi-server"))
        with open(os.path.join(self.run_dir, "kiwi-server", "restart-held"), "w") as fh:
            fh.write("1800005340 fwupd (Updating System Firmware)\n")
        self.assertEqual(self.sh(run), "restart_held=1800005340 fwupd (Updating System Firmware) \n")

    def test_without_fwupd_the_probe_says_nothing(self):
        self.fake("systemd-run", "exit 0")
        self.assertEqual(self.probe(), "")
        self.assertEqual(self.calls("systemd-run"), [])

    def test_the_install_takes_device_after_device_and_says_how_each_went(self):
        cache = os.path.join(self.run_dir, "kiwi-server", "firmware")
        os.makedirs(os.path.dirname(cache))
        open(cache, "w").close()
        self.fake("fwupdmgr", 'case "$*" in *%s*) echo "Successfully installed firmware" ;; '
                              '*) echo "Writing..."; echo "failed to write data to efivarfs: Permission denied" >&2; exit 1 ;; esac' % BIOS)
        said = self.sh(self.here(firmware.install_script([BIOS, DB, "x; reboot"])))
        self.assertEqual(self.calls("fwupdmgr"), [firmware.COMMAND.split(" ", 1)[1] + " " + i for i in (BIOS, DB)])
        self.assertIn("update -y --no-reboot-check --no-metadata-check --no-remote-check --no-unreported-check",
                      self.calls("fwupdmgr")[0])
        self.assertFalse(os.path.exists(cache))                    # its next look asks fwupd again
        done, there = firmware.results(said)
        self.assertTrue(there)
        self.assertEqual([(r["id"], r["rc"]) for r in done], [(BIOS, 0), (DB, 1)])
        found = [firmware.parse_line(x) for x in FOUND]
        got = firmware.outcome("lemonaide", found, done)
        self.assertEqual([u["id"] for u in got["installed"]], [BIOS])
        self.assertTrue(got["restart"])                            # the BIOS needs one: fwupd says so for it
        self.assertEqual(got["words"][0], "lemonaide: installed ThinkPad P14s System Update from 0.1.2 to 0.1.4")
        # the firmware takes changes signed by its maker only: the words say so, and what to do
        self.assertTrue(got["words"][1].startswith("lemonaide's firmware refused the update of Secure Boot Signature Database "
                                                   "(Permission denied): it takes changes signed by its maker only."), got["words"])
        self.assertIn("Restore Factory Keys", got["words"][1])
        # only the db, refused: nothing installed, nothing waits for a restart
        got = firmware.outcome("lemonaide", found[1:], done)
        self.assertEqual((got["installed"], got["restart"], len(got["refused"])), ([], False, 1))
        os.remove(os.path.join(self.bin, "fwupdmgr"))
        self.assertFalse(firmware.results(self.sh(self.here(firmware.install_script([BIOS]))))[1])

    def test_before_the_first_install_the_window_restart_is_brought_up_to_date(self):
        lib, units = os.path.join(self.tmp, "lib"), os.path.join(self.tmp, "units")
        os.makedirs(lib)
        os.makedirs(units)
        staged, unit = os.path.join(lib, "staged-reboot.sh"), os.path.join(units, "kiwi-reboot-if-required.service")
        window = os.path.join(lib, "window-restart.sh")
        for path in (staged, unit):                                 # as a machine installed before this has them
            with open(path, "w") as fh:
                fh.write("#!/usr/bin/env bash\nsystemctl reboot\n")
        self.fake("systemctl", "exit 0")
        self.sh(self.here(firmware.prepare_script(HOST)))
        for path in (staged, window):
            with open(path) as fh:
                self.assertEqual(fh.read(), self.here(targets.window_restart_sh(HOST)), path)
        with open(unit) as fh:
            self.assertEqual(fh.read(), self.here(debian_t.REBOOT_SERVICE))
        self.assertEqual(self.calls("systemctl"), ["daemon-reload"])
        self.sh(self.here(firmware.prepare_script(HOST)))           # once: what is current stays
        self.assertEqual(self.calls("systemctl"), ["daemon-reload"])
        for path in (staged, unit, window):                         # a machine without them gets none
            os.remove(path)
        self.sh(self.here(firmware.prepare_script(HOST)))
        self.assertEqual([p for p in (staged, unit, window) if os.path.exists(p)], [])

    # ---- the update window's restart (targets.window_restart_sh), with the clock stood in for ----
    BEGIN = 1_800_000_000          # the window's beginning, 04:15 by its timer

    def clock(self, now, sleep_adds="$1", locks="", after=None):
        """The stand-ins: `date` (the window's beginning for -d, else the time now), `sleep` (moves the time on),
        `busctl` (logind's locks: `locks`, and from the `after`-th call on none), `systemctl` (the timer's time)."""
        for name, text in (("now", str(now)), ("locks", locks), ("asked", "0")):
            with open(os.path.join(self.tmp, name), "w") as fh:
                fh.write(text)
        t = self.tmp
        self.fake("date", 'case "$*" in *-d*) echo %d ;; *) cat %s/now ;; esac' % (self.BEGIN, t))
        self.fake("sleep", 'n=$(cat %s/now); echo $((n + %s)) > %s/now' % (t, sleep_adds, t))
        self.fake("busctl", 'n=$(cat %s/asked); echo $((n + 1)) > %s/asked\n%s cat %s/locks'
                  % (t, t, "[ \"$n\" -ge %d ] ||" % after if after is not None else "", t))
        self.fake("systemctl", 'case "$1" in show) echo "{ OnCalendar=Sun *-*-* 04:15:00 ; next_elapse=Sun 2027-01-17 04:15:00 CET }" ;; esac')
        self.fake("rpm-ostree", "echo '{\"deployments\": [{\"staged\": false}]}'")
        os.makedirs(os.path.join(self.run_dir, "kiwi-server"), exist_ok=True)
        open(os.path.join(self.run_dir, "reboot-required"), "w").close()

    def window(self, shell="sh", timer="kiwi-reboot-if-required"):
        return self.sh("set -- %s\n" % timer + self.here(targets.window_restart_sh(HOST)), shell)

    def restarted(self):
        return [c for c in self.calls("systemctl") if c == "reboot"] == ["reboot"]

    def held(self):
        try:
            with open(os.path.join(self.run_dir, "kiwi-server", "restart-held")) as fh:
                return fh.read()
        except OSError:
            return None

    OTHERS = ('a(ssssuu) 5 "sleep" "ModemManager" "ModemManager needs to reset devices" "delay" 0 806 '
              '"shutdown" "gnome-session" "user session \\"anna\\": shutdown block" "block" 1000 99 '
              '"shutdown:sleep" "fwupd" "Updating System Firmware" "block-weak" 0 4242 '
              '"shutdown" "fwupd" "a delay" "delay" 0 4243 "sleep" "fwupd" "no shutdown" "block" 0 4245')
    FWUPD = OTHERS.replace("a(ssssuu) 5", "a(ssssuu) 6") + ' "shutdown:sleep:idle" "fwupd" "Updating System Firmware" "block" 0 4244'

    def test_the_window_restart_waits_for_fwupds_lock_only(self):
        for shell in ("sh", "bash") if have("bash") else ("sh",):
            # other locks (a session's, one that only weakly blocks, a delay, fwupd's for sleep only) hold nothing back
            self.clock(self.BEGIN + 120, locks=self.OTHERS)
            self.assertIn("an update waits for a restart (", self.window(shell))
            self.assertTrue(self.restarted(), shell)
            self.assertEqual(self.calls("sleep"), [])
            with open(os.path.join(self.run_dir, "kiwi-server", "going-down")) as fh:
                self.assertEqual(fh.read(), "an update (its update window)\n")
            self.assertTrue([c for c in self.calls("date") if "today 04:15" in c])     # the window as its timer has it
            shutil.rmtree(self.log)
            os.makedirs(self.log)

    def test_while_fwupd_writes_it_waits_by_the_clock_until_the_windows_end_and_says_who_held_it(self):
        for shell in ("sh", "bash") if have("bash") else ("sh",):
            self.clock(self.BEGIN + 120, locks=self.FWUPD)
            said = self.window(shell)
            self.assertIn("but fwupd (Updating System Firmware) held the restart back until the window's end: the next "
                          "window", said)
            self.assertFalse(self.restarted())
            end = self.BEGIN + 90 * 60
            # every half minute, by the clock, until a minute before the window's end
            self.assertEqual(len(self.calls("sleep")), (end - 60 - (self.BEGIN + 120) + 29) // 30)
            at, who = self.held().split(" ", 1)
            self.assertGreaterEqual(int(at), end - 60)
            self.assertEqual(who, "fwupd (Updating System Firmware)\n")
            # asleep in between (the machine suspended): it wakes past the window's end, and does not restart
            shutil.rmtree(self.log)
            os.makedirs(self.log)
            self.clock(self.BEGIN + 120, sleep_adds="3 * 3600", locks=self.FWUPD)
            self.window(shell)
            self.assertFalse(self.restarted())
            self.assertEqual(len(self.calls("sleep")), 1)
            shutil.rmtree(self.log)
            os.makedirs(self.log)
            # fwupd is done after a minute and a half: it restarts, and nothing says held any more
            self.clock(self.BEGIN + 120, locks=self.FWUPD, after=3)
            self.window(shell)
            self.assertTrue(self.restarted())
            self.assertEqual(len(self.calls("sleep")), 3)
            self.assertIsNone(self.held())
            shutil.rmtree(self.log)
            os.makedirs(self.log)

    def test_never_after_the_windows_end_and_only_while_its_rings_answer(self):
        self.clock(self.BEGIN + 95 * 60)                             # started after its end (a timer late, by hand)
        self.assertIn("but its update window is over: the next window", self.window())
        self.assertFalse(self.restarted())
        sbin = os.path.join(self.tmp, "sbin")
        os.makedirs(sbin)
        rings = os.path.join(sbin, "kiwi-rings-answer")
        with open(rings, "w") as fh:
            fh.write("#!/bin/sh\nexit $(cat %s/rings)\n" % self.tmp)
        os.chmod(rings, 0o755)
        for answer, restarts in (("1", False), ("0", True)):       # asked again right before the restart
            with open(os.path.join(self.tmp, "rings"), "w") as fh:
                fh.write(answer)
            self.clock(self.BEGIN + 60)
            said = self.window()
            self.assertEqual(self.restarted(), restarts, said)
            if not restarts:
                self.assertIn("the rings that open its disk do not answer", said)
            shutil.rmtree(self.log)
            os.makedirs(self.log)
        self.clock(self.BEGIN + 60)
        os.remove(os.path.join(self.run_dir, "reboot-required"))   # nothing waits: nothing to do
        self.assertIn("no reboot required", self.window())
        self.assertFalse(self.restarted())

    def test_the_debian_unit_and_ucores_run_the_same_restart(self):
        self.assertEqual(debian_t.REBOOT_SERVICE.splitlines()[-1],
                         "ExecStart=/bin/sh /var/lib/kiwi-server/window-restart.sh kiwi-reboot-if-required")
        self.assertEqual(coreos_t.staged_reboot_sh(HOST), targets.window_restart_sh(HOST))
        self.assertEqual(targets.RINGS_ANSWER, unlock.RINGS_ANSWER_PATH)
        self.assertNotIn("check-inhibitors", targets.window_restart_sh(HOST))

    def test_every_write_of_the_held_file_is_made_whole_through_new(self):
        """A reader of the held file (facts.PROBE) never sees it empty or half written: each write goes to HELD_FILE.new,
        then mv -f, in every form of the script (one of two masters, Self-unlock for updates)."""
        held = targets.HELD_FILE

        def master(name, cfg):
            return types.SimpleNamespace(name=name, role="master", cfg=cfg, updates=lambda: dict(WINDOW))
        for cfg in ({}, {"unlock": {"self": "updates"}}):
            gate, other = master("gate", cfg), master("gate-b", {})
            gate.fleet = other.fleet = types.SimpleNamespace(masters=lambda g=gate, o=other: [g, o])
            for host, two in ((types.SimpleNamespace(cfg=cfg, updates=lambda: dict(WINDOW)), False), (gate, True)):
                text = targets.window_restart_sh(host)
                self.assertEqual("master-turn.sh restart" in text, two, cfg)
                writes = [(line, to) for line in text.splitlines() for to in re.findall(r">>?\s*(\S+)", line) if to.startswith(held)]
                # its warm standby's, fwupd's and a backup job's line (and the masters' turn's)
                self.assertEqual(len(writes), 4 if two else 3, (cfg, two))
                for line, to in writes:
                    self.assertEqual(to, held + ".new", line)
                    self.assertIn("> %s.new && mv -f %s.new %s" % (held, held, held), line)


class TestTheJob(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-firmware-job-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        own_network(self)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        with open(self.path, "w") as fh:
            yaml.safe_dump({"defaults": {"target": "ucore", "role": "bare", "domain": "kiwi", "timezone": "Europe/Berlin",
                                         "disk": "/dev/sda", "admin": {"user": "core", "password": "pw", "ssh_keys": [KEY]}},
                            "hosts": {"quince": {"target": "debian"}, "core1": {"target": "coreos"}}}, fh)
        self.found = [firmware.parse_line(x) for x in FOUND]
        self.only = firmware.tokens(self.found)

    def run_cli(self, *args, listed=None, how="window", installed=None, after=()):
        """`listed`: what fwupd offers when the job asks first; `after`: when it asks again after the install."""
        sent, kept = [], []
        lists = [FOUND if listed is None else listed, list(after)]
        installed = {BIOS: ("Successfully installed firmware", 0), DB: ("Done", 0)} if installed is None else installed

        def run(tgt, script, data=None, *a, **kw):
            sent.append(script)
            if script.endswith(firmware.LIST):
                now = lists.pop(0) if lists else []
                return ("kiwi-restart: %s\n%s\nkiwi-firmware: listed\n" % (how, "\n".join(now))).encode()
            if script == firmware.KEEP:
                kept.append(data.decode())
            if "kiwi-firmware-device" in script:
                ids = script.split("for id in ", 1)[1].split(";", 1)[0].split()
                return "".join("kiwi-firmware-device: %s\n%s\nkiwi-firmware: %s %d\n" % (i, installed[i][0], i, installed[i][1])
                               for i in ids).encode()
            return b"ok\n"
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(remote, "run", run), mock.patch.object(remote, "reach", lambda h, o=None: "core@" + h.name), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        self.kept = kept
        return rc or 0, out.getvalue(), err.getvalue(), sent

    def test_the_page_starts_it_as_a_job_with_the_updates_it_showed(self):
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="/n/fleet.yaml")
        self.assertEqual(controlmod.Control.argv(me, "firmware", ["quince"], self.only),
                         ["kiwi-server", "firmware", "/n/fleet.yaml", "quince", "--yes", "--only", self.only])
        self.assertEqual(controlmod.Control.argv(me, "firmware-now", ["quince"], self.only)[-3:], ["--only", self.only, "--now"])
        for hosts, at in (([], self.only), (["a", "b"], self.only), (["quince"], ""), (["quince"], "x; reboot"),
                          (["quince"], self.only + ",")):
            with self.assertRaises(cli.KiwiError):
                controlmod.Control.argv(me, "firmware", hosts, at)
        for action in ("firmware", "firmware-now"):
            self.assertIn(action, controlmod.ACTIONS)
            self.assertIn(action, controlmod.CHANGES)               # the audit log says who
            self.assertIn(action, controlmod.Control.SIDE_BY_SIDE)  # it works on its machine only
            self.assertIn(action, timeline.VERBS)
            self.assertIn(action, timeline.DOING)
        self.assertEqual(firmware.COMMAND, "fwupdmgr update -y --no-reboot-check --no-metadata-check --no-remote-check "
                                           "--no-unreported-check")
        self.assertNotIn("x; reboot", firmware.install_script([BIOS, "x; reboot"]))

    def test_without_yes_it_lists_them_and_installs_nothing(self):
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince")
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent, [firmware.LIST])                    # nothing prepared, nothing installed
        self.assertIn("quince: 2 firmware updates: ThinkPad P14s System Update from 0.1.2 to 0.1.4, "
                      "Secure Boot Signature Database from 2011 to 2023", out)
        self.assertIn("It reboots in its maintenance window (Sunday from 03:30) to finish them.", out)
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--porcelain")
        self.assertEqual([u["token"] for u in json.loads(out)["updates"]], self.only.split(","))

    def test_what_was_shown_is_installed_and_its_window_restarts_it_or_now(self):
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only)
        self.assertEqual(rc, 0, err)
        self.assertIn(targets.WINDOW_MARK, sent[0])                 # its window's restart brought up to date first
        self.assertTrue(sent[0].endswith(firmware.LIST))
        self.assertEqual(sent[1:], [firmware.install_script([BIOS, DB]), firmware.LIST, firmware.KEEP, firmware.MARK])
        self.assertEqual(self.kept, [""])                           # the page's list: nothing on offer any more
        self.assertIn("quince: It reboots in its maintenance window (Sunday from 03:30) to finish them.", out)
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--now", "--only", self.only)
        self.assertEqual(rc, 0, err)
        self.assertTrue(sent[-1].endswith("systemctl reboot --no-block || { rm -f /run/kiwi-server/going-down; exit 1; }; echo ok"), sent)
        self.assertIn("'firmware updates installed (kiwi-server firmware)' > /run/kiwi-server/going-down", sent[-1])
        # only the db, which needs no restart: nothing is marked, nothing restarts
        only_db = firmware.tokens(self.found[1:])
        for more in ([], ["--now"]):
            rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", only_db, *more)
            self.assertEqual(rc, 0, err)
            # (but its Secure Boot keys are others from the next start on: Self-unlock is told, and nothing else)
            self.assertEqual(sent[1:], [firmware.install_script([DB]), firmware.LIST, firmware.KEEP, firmware.WAITS])
            self.assertNotIn("reboot-required", firmware.WAITS)
            self.assertIn("quince: none of them needs a reboot", out)
        # its disk opens with its key only: no window restart comes, and it says so
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, how="key")
        self.assertIn("quince: It does not reboot automatically, because its disk then waits for its LUKS password", out)
        rc, out, err, sent = self.run_cli("firmware", self.path, "core1", "--yes", "--only", self.only, how="none")
        self.assertIn("core1: They are finished at its next reboot: its maintenance window reboots it for a new OS image only.", out)

    def test_a_composite_devices_parts_count_as_installed_when_fwupd_no_longer_offers_them(self):
        """fwupd updates a composite device's parts together: the second's own install has nothing to do (2)."""
        composite = {BIOS: ("Done", 2), DB: ("Successfully installed firmware", 0)}
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, installed=composite)
        self.assertEqual(rc, 0, err)
        self.assertIn("quince: installed ThinkPad P14s System Update from 0.1.2 to 0.1.4, Secure Boot Signature Database", out)
        self.assertEqual(sent[-1], firmware.MARK)                    # the BIOS's restart, as fwupd's flag says
        # still offered afterwards: it had nothing to do, and is not counted
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, installed=composite,
                                          after=FOUND[:1])
        self.assertIn("quince: fwupd had nothing to install for ThinkPad P14s System Update", out)
        self.assertEqual(self.kept, [FOUND[0] + "\n"])
        self.assertNotIn(firmware.MARK, sent)                        # the db needs none

    def test_a_list_that_changed_since_it_was_shown_installs_nothing_and_the_page_gets_the_new_one(self):
        newer = [FOUND[0].replace("|0.1.4|", "|0.1.5|"), FOUND[1]]       # a BIOS release came in meanwhile
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, listed=newer)
        self.assertEqual(rc, 1)
        self.assertIn("the firmware updates fwupd offers on quince changed since they were shown (a45df35a): nothing was "
                      "installed", err)
        self.assertEqual(sent[1:], [firmware.KEEP])                  # asked, the new list kept for the page, nothing else
        self.assertEqual(self.kept, ["\n".join(newer) + "\n"])
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, listed=FOUND[1:])
        self.assertEqual(rc, 1)                                     # one of them is gone
        # one more on offer than was shown: only what was shown is installed
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", firmware.tokens(self.found[:1]),
                                          after=FOUND[1:])
        self.assertEqual(rc, 0, err)
        self.assertEqual(sent[1], firmware.install_script([BIOS]))
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", "nonsense")
        self.assertEqual(rc, 1)
        self.assertEqual(sent, [])

    def test_a_refusal_is_said_in_words_and_what_was_installed_still_restarts(self):
        refused = {BIOS: ("Successfully installed firmware", 0), DB: ("failed to write data to efivarfs: Permission denied", 1)}
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, installed=refused,
                                          after=FOUND[1:])
        self.assertEqual(rc, 1)
        self.assertIn("quince: installed ThinkPad P14s System Update from 0.1.2 to 0.1.4", out)
        self.assertIn("quince: It reboots in its maintenance window", out)                # the BIOS still needs its restart
        self.assertEqual(sent[-1], firmware.MARK)
        self.assertIn("quince's firmware refused the update of Secure Boot Signature Database (Permission denied): it takes "
                      "changes signed by its maker only.", err)
        self.assertIn("failed to write data to efivarfs: Permission denied", out)     # fwupd's own words, in the job's log
        # the db alone, refused: nothing marked
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", firmware.tokens(self.found[1:]),
                                          installed=refused, after=FOUND[1:])
        self.assertEqual(rc, 1)
        self.assertNotIn(firmware.MARK, sent)
        busy = {BIOS: ("Device is busy", 1), DB: ("No updates available", 2)}
        rc, out, err, sent = self.run_cli("firmware", self.path, "quince", "--yes", "--only", self.only, installed=busy,
                                          after=FOUND)
        self.assertEqual(rc, 1)
        self.assertIn("fwupd did not install ThinkPad P14s System Update on quince: Device is busy", err)
        self.assertIn("quince: fwupd had nothing to install for Secure Boot Signature Database", out)


class TestTheApp(unittest.TestCase):
    """The app is not started here (test_app_starts walks it): its button and question read the same offer."""

    def test_the_app_asks_with_the_updates_and_installs_only_those(self):
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn("fw = self.firmware_of(name)\n        if live and live.get(\"ok\") and fw:", src)
        self.assertIn('["firmware", self.doc.path, name, "--yes", "--only", fw["only"]] + (["--now"] if r == "now" else [])', src)
        self.assertIn('if fw["needs_restart"]:\n            dlg.add_response("now", "Install and reboot now")', src)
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
        self.assertEqual(fw["restart"], "It reboots in its maintenance window (Sunday from 03:30) to finish them.")
        self.assertEqual(f["firmware"], [firmware.parse_line("%s|uefi_capsule|restart|0.1.2|0.1.4|System Firmware"
                                                             % f["firmware"][0]["id"])])        # what the probe would say


if __name__ == "__main__":
    unittest.main()
