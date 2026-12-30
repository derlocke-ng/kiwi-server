"""Run Dropbear's forced command with a stand-in for cryptroot-unlock."""
import os
import re
import subprocess
from unittest import mock

import test_kiwiserver as server
from kiwiserver import cli, luks, remote, unlock, util


class BootDisk(server.Base):
    card = "The board does not see its SD card. Take it out and put it back in, or try another card."
    disk = "The board does not see its disk. Take it out and put it back in, or try another disk."
    timeout = "Error: Timeout reached while waiting for askpass."
    ways = [("192.168.1.34", 2222, None)]

    def setUp(self):
        super().setUp()
        f = self.fleet({"hosts": {"fig": {"target": "armbian", "armbian": {"board": "orangepi4-lts", "encrypt": True,
                                                                            "builder": "lime"}}}})
        self.h = f.hosts["fig"]
        util.write_text(luks.key_file(self.h), "this password")
        util.write_text(self.tmp + "/cryptroot-unlock", '#!/bin/sh\ncat >> "$LOG"\necho "$MSG" >&2\nexit "$RC"\n', 0o755)
        self.enterContext(mock.patch.object(remote, "_answers", return_value=True))
        self.enterContext(mock.patch.object(unlock, "_over", return_value=unlock.ANSWERS))

    def boot(self, table, error=None, rc=1, phone=False):
        line = unlock.controller_line("ssh-ed25519 key") if phone else unlock.authorized_line(self.h)
        command = re.search('command="([^"]+)"', line)[1]
        command = command.replace("/cryptroot/crypttab", self.tmp + "/crypttab").replace("/dev/", self.tmp + "/dev/")
        util.write_text(self.tmp + "/crypttab", table.replace("/dev/", self.tmp + "/dev/"))
        log = self.tmp + "/sent"
        util.write_text(log, "")
        env = dict(os.environ, PATH=self.tmp + ":" + os.environ["PATH"], LOG=log, MSG=error or self.timeout, RC=str(rc),
                   SSH_ORIGINAL_COMMAND="unlock")
        r = subprocess.run(["sh", "-c", command], env=env, input=b"this password", capture_output=True, timeout=3)
        self.assertEqual(util.read_bytes(log), b"this password")
        self.assertEqual(r.returncode, rc, r.stderr)
        return r

    def failure(self, result):
        runner = mock.Mock(return_value=result)
        with self.assertRaises(util.KiwiError) as caught:
            unlock.type_key(self.h, runner=runner, ways=self.ways)
        self.assertEqual(runner.call_count, 1)
        return str(caught.exception)

    def test_missing_source_in_the_boot_system(self):
        for source, expected in (("/dev/mmcblk0p2", self.card), ("UUID=1234-abcd", self.card),
                                 ("/dev/nvme0n1p2", self.disk), ("/dev/sda2", self.disk)):
            with self.subTest(source=source):
                result = self.boot("# the encrypted root\narmbian-root %s none luks\n" % source)
                self.assertEqual(self.failure(result), expected)
        self.h.target = "debian"
        self.assertEqual(self.failure(self.boot("root UUID=1234 none luks\n", phone=True)), self.disk)

    def test_a_present_disk_or_ambiguous_source_is_not_called_missing(self):
        util.write_text(self.tmp + "/dev/disk/by-uuid/1234", "")
        for table in ("root UUID=1234 none luks\n", "", "root unknown none luks\n",
                      "a /dev/sda none luks\nb /dev/mmcblk0p2 none luks\n"):
            said = self.failure(self.boot(table))
            self.assertIn("No password was tried.", said)
            self.assertNotIn("does not see", said)
            self.assertNotIn("counts tries", said)

    def test_only_a_timeout_waiting_for_askpass_has_this_meaning(self):
        table = "root /dev/mmcblk0p2 none luks\n"
        error = self.failure(self.boot(table, "No key available with this passphrase. this password"))
        self.assertIn("counts tries", error)
        self.assertNotIn("this password", error)
        self.assertNotIn("SD card", error)
        with mock.patch.object(unlock, "_over", return_value=""):
            for rc, message in ((0, "OK"), (1, "Error: Timeout reached while waiting for PID 71.")):
                result = self.boot(table, message, rc)
                self.assertTrue(unlock.type_key(self.h, runner=mock.Mock(return_value=result), ways=self.ways))

    def test_older_boot_system_that_went_away_can_still_succeed(self):
        reply = subprocess.CompletedProcess([], 1, b"", self.timeout.encode())
        self.assertIn("No password was tried.", self.failure(reply))
        with mock.patch.object(unlock, "_over", return_value=""):
            self.assertTrue(unlock.type_key(self.h, runner=mock.Mock(return_value=reply), ways=self.ways))

    def test_a_disk_that_is_there_may_just_have_been_opened(self):
        util.write_text(self.tmp + "/dev/mmcblk0p2", "")
        reply = self.boot("root /dev/mmcblk0p2 none luks\n")
        self.assertIn(b"kiwi-unlock-device present", reply.stdout)
        with mock.patch.object(unlock, "_over", return_value="its boot system still answers") as over:
            self.assertIn("No password was tried.", self.failure(reply))
            over.assert_called_once()
        with mock.patch.object(unlock, "_over", return_value=""):       # (its Tang server or the console was quicker)
            self.assertTrue(unlock.type_key(self.h, runner=mock.Mock(return_value=reply), ways=self.ways))

    def test_a_known_non_sd_disk_with_a_uuid(self):
        self.h.cfg["disk"] = "/dev/nvme0n1"
        self.assertEqual(self.failure(self.boot("root UUID=1234-abcd none luks\n")), self.disk)

    def test_no_second_password_even_when_a_replacement_is_pending(self):
        result = self.boot("root /dev/mmcblk1p2 none luks\n")
        util.write_text(luks._path(self.h.fleet, self.h.name, "renew"), "the pending password")
        self.assertEqual(self.failure(result), self.card)
        luks.install_key(self.h)
        util.write_text(luks.install_boot_file(self.h), "accepted")
        runner = mock.Mock(side_effect=[subprocess.CompletedProcess([], 255, b"", b"Host key verification failed"), result])
        with self.assertRaisesRegex(util.KiwiError, self.card):
            unlock.type_key(self.h, runner=runner, ways=self.ways)
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(util.read_text(luks.install_boot_file(self.h)), "accepted")

    def test_unlock_job_keeps_the_same_diagnosis(self):
        result = self.boot("root /dev/mmcblk0p2 none luks\n")
        with mock.patch.object(unlock, "_send_password", return_value=result), self.assertRaises(util.KiwiError) as caught:
            cli.unlock_disks(self.h.fleet, {}, ["fig"], address=self.ways[0][0])
        self.assertEqual(str(caught.exception), self.card)
