"""Run Dropbear's forced command with a stand-in for cryptroot-unlock."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_kiwiserver as server
from kiwiserver import cli, luks, remote, unlock, util
from kiwiserver.targets import _bootimages as images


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


class ImageHelpers(unittest.TestCase):
    def setUp(self):
        self.boot = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def shell(self, script, *args, ok=True):
        result = subprocess.run(["sh", "-c", script, "test", *args], cwd=self.boot, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def test_timeout_stops_both_builders(self):
        lock = str(self.boot / "lock")
        for code in (images.boot_lock(lock) + "boot_lock || exit 1\n", images.lock_conf(lock)):
            self.assertEqual(self.shell("flock() { return 1; }\n" + code + "echo ran", ok=False), "")
            self.assertEqual(self.shell(code + 'echo "$KIWI_BOOT_LOCKED"'), "1\n")

    def test_strict_lock_waits_only_on_the_build_host(self):
        lock = self.boot / "client's locks/boot lock"
        script = images.lock_conf(str(lock)) + 'echo "${KIWI_BOOT_LOCKED:-}"'
        self.assertEqual(self.shell(script), "\n")
        lock.parent.mkdir()
        self.assertEqual(self.shell(script), "1\n")
        self.assertTrue(lock.exists())

    def test_strict_lock_is_inherited_by_the_next_hook(self):
        conf = images.lock_conf(str(self.boot / "lock"), strict=True)
        script = 'flock() { echo "$*"; }\n' + conf + conf + 'sh -c \'echo "$KIWI_BOOT_LOCKED"\''
        self.assertEqual(self.shell(script), "-w 900 8\n1\n")

    def test_room_counts_only_unreserved_blocks(self):
        script = r'''
stat() {
    case $3 in
        "%a %S") echo "3 4096" ;;
        "%f %S") echo "10 4096" ;;
        *) return 1 ;;
    esac
}
'''
        self.assertEqual(self.shell(script + images.room(str(self.boot)) + "room"), "12\n")

    def test_inventory_ignores_backups_and_orders_each_kernel_once(self):
        for name in ("vmlinuz-6.1", "vmlinuz-6.2", "initramfs-6.1.img", "initramfs-6.10.img", "initramfs-6.4.img.bak", "initramfs-6.5.img.new",
                     "initramfs-6.4.bak.img", "vmlinuz-6.5.new", "vmlinuz-0-rescue-abc", "initramfs-0-rescue-abc.img", "initramfs-6.6kdump.img"):
            (self.boot / name).touch()
        script = images.kernels(str(self.boot), "initramfs-", ".img")
        self.assertEqual(self.shell(script + "t=. boots=6.1; kernels; cat order"), "6.2\n6.10\n6.1\n")

    def test_marks_follow_inputs_and_the_public_key(self):
        hook = images.sum_hook("settings", "host_key", marks="/etc/marks", public="head -n 1 \"$k\"")
        (self.boot / "settings").write_text("one")
        key = self.boot / "host_key"
        key.write_text("ssh-first\nprivate")
        mark = self.shell(hook, "sum").strip()
        key.write_text("ssh-first\nother")
        self.shell("DESTDIR=.\n" + hook)
        self.assertTrue((self.boot / "etc/marks" / mark).is_file())
        key.write_text("ssh-second\nother")
        changed = self.shell(hook, "sum").strip()
        self.assertNotEqual(mark, changed)
        (self.boot / "settings").write_text("two")
        self.assertNotEqual(changed, self.shell(hook, "sum").strip())

    def test_unreadable_key_changes_the_mark_when_its_size_changes(self):
        hook = images.sum_hook("", "host_key", public="false")
        key = self.boot / "host_key"
        key.write_text("invalid")
        before = self.shell(hook, "sum")
        key.write_text("still invalid")
        self.assertNotEqual(before, self.shell(hook, "sum"))

    def test_dracut_lists_the_mark_after_the_file_details(self):
        script = images.inspect_image("lsinitrd") + r'''
lsinitrd() {
    echo "-rw------- 1 root root 0 Jan 1 01:00 etc/kiwi-boot/$1"
    return 0
}
t=. i=right now=right
has
'''
        self.shell(script)
        self.shell(script.replace("i=right", "i=wrong"), ok=False)
        self.shell(script.replace("-rw-------", "lrwxrwxrwx"), ok=False)
        self.shell(script.replace("return 0", "return 1"), ok=False)

    def test_dracut_reports_the_server_in_images_and_backups(self):
        script = r'''
lsinitrd() { echo "-rwxr-xr-x 1 root root 25 Jan 1 01:00 $entry"; }
note() { :; }
room() { echo 10; }
t=. v=6 i=initramfs-6.img state= why=full entry=$1 there=1 e=list
touch "$i.bak"
: > res
result() {
''' + images.result("lsinitrd", "usr/sbin/sshd") + "}\nresult\ncat res\n" + images.check_backups(
            "*.bak", "lsinitrd", "usr/sbin/sshd", "initramfs-", backup='echo "$why"')
        self.assertEqual(self.shell(script, "usr/sbin/sshd"), "image 6 failed 10 ssh full\nleft\n")
        self.assertEqual(self.shell(script, "usr/sbin/sshd.old"), "image 6 failed 10 - full\n")

    def test_invalid_build_arguments_do_not_start_the_builder(self):
        script = images.private_build(str(self.boot), "touch built", "cat") + '\nbuild_image "$@"'
        for version, name, need, mark in (("-f", "image", "1", "ab"), ("a/b", "image", "1", "ab"), ("", "image", "1", "ab"),
                                          ("6", "../image", "1", "ab"), ("6", "image", "0", "ab"), ("6", "image", "1", r"a\tb"),
                                          ("6", "image", "1", ""), ("6", "image", "1", "xx")):
            with self.subTest(version=version, name=name, need=need, mark=mark):
                (self.boot / "built").unlink(missing_ok=True)
                self.shell(script, version, name, need, mark, ok=False)
                self.assertFalse((self.boot / "built").exists())

    def test_image_name_is_one_safe_filename(self):
        script = images.private_build(str(self.boot), 'touch built; echo etc/kiwi-boot/ab > "$i"', "cat") + '\nbuild_image 6 "$1" 1 ab'
        for name in ("", ".hidden", "-x", "_x", "~backup", "+x", "a/b", "a b", "a\nb", "a;b", "a*", "aé"):
            with self.subTest(name=name):
                (self.boot / "built").unlink(missing_ok=True)
                self.shell(script, name, ok=False)
                self.assertFalse((self.boot / "built").exists())
        for name in ("0", "initrd-6.2_a+Z~1"):
            self.shell(script, name)
            self.assertTrue((self.boot / name).is_file())

    def test_refuse_a_symlink_even_when_its_target_is_missing(self):
        script = images.private_build(str(self.boot), 'touch built; echo etc/kiwi-boot/ab > "$i"', "cat")
        image = self.boot / "initrd"
        image.symlink_to("old")
        for exists in (False, True):
            with self.subTest(exists=exists):
                if exists:
                    (self.boot / "old").write_text("current")
                self.shell(script + "\nbuild_image 6 initrd 1 ab", ok=False)
                self.assertTrue(image.is_symlink())
                self.assertFalse((self.boot / "built").exists())

    def test_image_named_list_does_not_collide_with_the_listing(self):
        script = images.private_build(str(self.boot), 'echo archive > "$i"', "reader")
        self.shell(script + r'''
reader() { echo etc/kiwi-boot/ab; }
build_image 6 list 1 ab
''')
        self.assertEqual((self.boot / "list").read_text(), "archive\n")

    def test_stale_builds_are_removed_before_measuring_space(self):
        stale = self.boot / ".kiwi-boot.abandoned"
        stale.mkdir()
        (stale / "image").write_text("partial")
        (self.boot / ".kiwi-boot-other").touch()
        script = images.private_build(str(self.boot), 'echo etc/kiwi-boot/ab > "$i"', "cat")
        self.shell(script + r'''
stat() {
    [ ! -e .kiwi-boot.abandoned ] || return 1
    command stat "$@"
}
build_image 6 initrd 1 ab
''')
        self.assertFalse(stale.exists())
        self.assertTrue((self.boot / ".kiwi-boot-other").exists())

    def test_no_empty_cleanup_on_mktemp_failure(self):
        script = images.private_build(str(self.boot), "touch built", "cat")
        self.shell(script + r'''
mktemp() { return 1; }
rm() { for f; do [ -n "$f" ] || touch empty; done; }
build_image 6 initrd 1 ab
''', ok=False)
        self.assertFalse((self.boot / "empty").exists())
        self.assertFalse((self.boot / "built").exists())

    def test_build_helpers_leave_the_callers_functions_alone(self):
        script = images.private_build(str(self.boot), 'echo etc/kiwi-boot/ab > "$i"', "cat")
        self.assertEqual(self.shell("room() { echo space; }\nhas() { echo image; }\n" + script +
                                    "\nbuild_image 6 initrd 1 ab || exit 1\nroom; has"), "space\nimage\n")

    def test_interrupt_removes_the_private_build(self):
        image = self.boot / "initrd"
        image.write_text("old")
        script = images.private_build(str(self.boot), 'sh ./builder "$signal" "$i"', "cat")
        (self.boot / "builder").write_text('echo etc/kiwi-boot/ab > "$2"\necho "$1"\nkill -"$1" "$PPID"\n')
        for signal in ("TERM", "HUP", "INT"):
            with self.subTest(signal=signal):
                self.assertEqual(self.shell(script + '\nsignal=$1; build_image 6 initrd 1 ab', signal, ok=False), signal + "\n")
                self.assertEqual(image.read_text(), "old")
                self.assertFalse(list(self.boot.glob(".kiwi-boot.*")))

    def test_boot_without_an_inode_table(self):
        script = images.private_build(str(self.boot), 'echo etc/kiwi-boot/ab > "$i"', "cat") + r'''
stat() {
    case $3 in
        %c|%d) echo 0 ;;
        *) echo "100 4096" ;;
    esac
}
build_image 6 initrd 1 ab
'''
        self.shell(script)
        self.assertEqual((self.boot / "initrd").stat().st_mode & 0o777, 0o600)

    def test_replace_in_one_rename_after_checking_the_whole_listing(self):
        current = self.boot / "initramfs-6.img"
        current.write_text("original")
        script = images.private_build(str(self.boot), 'builder "$v" "$i"', "lsinitrd") + r'''
builder() {
    [ "$1" = 6 ] || return 1
    echo new > "$2"
    chmod 0644 "$2"
    stat -c %i "$2" > inode
}
lsinitrd() {
    echo "-rw------- 1 root root 0 Jan 1 01:00 etc/kiwi-boot/ab"
    [ "$failure" != read ]
}
mv() {
    [ "$1" = -fT ] && [ "$3" = "$PWD/initramfs-6.img" ] || return 1
    [ "$(cat "$3")" = original ] && [ "$(stat -c %a "$2")" = 600 ] || return 1
    echo rename
    command mv "$@"
}
failure=$1
build_image 6 initramfs-6.img 1 ab
'''
        self.assertEqual(self.shell(script, "read", ok=False), "")
        self.assertEqual(current.read_text(), "original")
        self.assertFalse(list(self.boot.glob(".kiwi-boot.*")))
        self.assertEqual(self.shell(script, "success"), "rename\n")
        self.assertEqual(current.read_text(), "new\n")
        self.assertEqual(current.stat().st_ino, int((self.boot / "inode").read_text()))
        self.assertEqual(current.stat().st_mode & 0o777, 0o600)

    def test_only_a_complete_private_image_can_replace_the_selected_one(self):
        old = self.boot / "initrd-1"
        current = self.boot / "initrd-2"
        old.write_text("old")
        current.write_text("current")
        script = images.private_build(str(self.boot), 'builder "$v" "$i"', "reader") + r'''
builder() {
    touch built
    [ "$1" = 2 ] && [ "$(cat initrd-2)" = current ] || return 1
    [ "${2%/*/*}" = "$PWD" ] && [ "$(stat -c %a "${2%/*}")" = 700 ] || return 1
    if [ "$failure" = link ]; then ln -s "$PWD/other" "$2"; else echo "etc/kiwi-boot/$mark" > "$2"; fi
    [ "$failure" != build ]
}
reader() {
    cat "$1"
    [ "$failure" != read ]
}
failure=$1 mark=abcd
echo "etc/kiwi-boot/$mark" > other
case $failure in
    space) stat() { case "$*" in *%d*) echo 100 ;; *) echo '1 512' ;; esac; } ;;
    unknown) stat() { case "$*" in *%d*) echo 100 ;; *) return 1 ;; esac; } ;;
    inodes) stat() { case $3 in %c) echo 100 ;; %d) echo 0 ;; *) echo '100 4096' ;; esac; } ;;
    mark) mark=wrong ;;
    sync) sync() { return 1; } ;;
esac
build_image 2 initrd-2 10 abcd
'''
        for failure in ("space", "unknown", "inodes", "build", "link", "mark", "read", "sync"):
            with self.subTest(failure=failure):
                self.shell(script, failure, ok=False)
                self.assertEqual(current.read_text(), "current")
                self.assertEqual((self.boot / "built").exists(), failure not in ("space", "unknown", "inodes"))
                self.assertFalse(list(self.boot.glob(".kiwi-boot.*")))
        self.shell(script, "")
        self.assertEqual(current.read_text(), "etc/kiwi-boot/abcd\n")
        self.assertEqual(current.stat().st_mode & 0o777, 0o600)
        self.assertEqual(old.read_text(), "old")
