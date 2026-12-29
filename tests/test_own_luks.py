"""A machine's LUKS password of a person's own (the owner, 23 Dec 2026: "if we set one, it uses them. If it's empty, it
generates one"): typed, kept in the secret store until the disk has it, given to the disk by New LUKS password, by the first
apply, or by the next one. Whatever is cut off, the key of the disk is always in the store's file."""
import concurrent.futures
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_ui import SheetCtx  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import backup, cli, logins, luks, remote, ui, uihtml, unlock, util  # noqa: E402
from kiwiserver.targets.debian import install as debian  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

OWN = "correct horse 7 battery!"


class Disk:
    """One encrypted disk, and what luks.SWAP_SCRIPT does with it."""

    def __init__(self, key):
        self.key = key

    def run(self, tgt, script, data=None, **kw):
        if script != luks.SWAP_SCRIPT:
            return b"uuid-1 " if script == luks.DISKS_SCRIPT else b""
        once, new, now = data.decode().split("\n")[:3]
        if self.key == once:
            if once == new:             # (cryptsetup changes it, and the old one still opens it: the script says exit 3)
                raise KiwiError("the replaced key did not check out")
            self.key = new
            return b"swapped /dev/vda5\n"
        return b"already /dev/vda5\n" if self.key == new else b"current /dev/vda5\n" if now and self.key == now else b"none\n"


class TestOwnLuks(Base):
    def machine(self, once="", key=""):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {"role": "bare", "target": "debian", "debian": {"encrypt": True}}}})
        h = f.hosts["fig"]
        if once:
            write(luks.once_file(h), once)
        if key:
            write(luks.key_file(h), key)
        return h

    def left(self, h):
        d = os.path.dirname(luks.key_file(h))
        return sorted(f for f in os.listdir(d) if f.endswith((".once", ".key", ".own", ".next", ".renew")))

    def test_only_one_run_reads_and_replaces_a_machines_password(self):
        h = self.machine(once="first", key="older")
        disk = Disk("first")
        started, read, go = threading.Event(), threading.Event(), threading.Event()
        original = luks._read

        def watch(path):
            if started.is_set() and not go.is_set():
                read.set()
            return original(path)

        def wait():
            if not go.is_set():
                started.set()
                self.assertTrue(go.wait(5))

        with mock.patch.object(remote, "run", disk.run), mock.patch.object(luks, "_read", watch), \
                concurrent.futures.ThreadPoolExecutor(3) as pool:
            first = pool.submit(luks.swap, h, "fig", wait)      # .next is written, the disk has not taken it yet
            self.assertTrue(started.wait(5))
            second = pool.submit(luks.swap, h, "fig")
            renew = pool.submit(luks.renew, h, "fig")
            try:
                self.assertFalse(read.wait(0.3))
            finally:
                go.set()
            for run in (first, second, renew):
                run.result()
        self.assertEqual((disk.key, self.left(h)), (luks.current_key(h), ["fig.key"]))

    def test_two_machines_can_change_passwords_together(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {}, "pear": {}}})
        self.assertEqual([h.name for h in f.select(["pear", "fig", "pear"])], ["pear", "fig"])
        both = threading.Barrier(2)
        disks = {name: Disk("old") for name in f.hosts}

        def run(tgt, *args):
            both.wait(3)
            return disks[tgt].run(tgt, *args)
        with mock.patch.object(remote, "run", run), concurrent.futures.ThreadPoolExecutor(2) as pool:
            for h in f.hosts.values():
                write(luks.key_file(h), "old")
            list(pool.map(lambda h: luks.renew(h, h.name), f.hosts.values()))
        for name, h in f.hosts.items():
            self.assertEqual(disks[name].key, luks.current_key(h))

    def test_what_a_password_of_ones_own_may_be(self):
        h = self.machine(key="old-old-old-1")
        for wrong, says in (("short", "12 characters at least"), ("x" * 513, "512 characters at most"), ("Straßenbahn 1234", "without accents"),
                            ("two\nlines of it", "without accents"), ("a\ttab in it all", "without accents"), (OWN + " ", "no space at its start or end"), (" " + OWN, "no space")):
            with self.assertRaisesRegex(KiwiError, says):
                luks.choose(h, wrong)
        self.assertEqual(self.left(h), ["fig.key"])
        luks.choose(h, OWN)
        self.assertEqual((luks.chosen(h), oct(os.stat(luks.own_file(h)).st_mode & 0o777)), (OWN, "0o600"))
        self.assertEqual(luks.shown_key(h), "old-old-old-1")          # what opens the disk now, until it has the other
        luks.choose(h, "")                                          # none any more: the next one is generated
        self.assertEqual(self.left(h), ["fig.key"])
        luks.choose(h, "old-old-old-1")                              # the one it has: nothing to do
        self.assertEqual(self.left(h), ["fig.key"])

    def test_the_one_the_disk_has_already_is_said_and_no_run_makes_another(self):
        """Typed again by somebody who was not sure whether it had worked: the run went on and gave the disk a generated one."""
        h = self.machine(key=OWN)
        with self.assertRaisesRegex(KiwiError, "fig has this LUKS password already"):
            luks.refuse_same(h, OWN)
        for other in ("", "another one of mine"):
            luks.refuse_same(h, other)
        with mock.patch("sys.stdin", io.StringIO(OWN + "\n")), mock.patch.object(luks, "renew") as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["rotate", h.fleet.path, "luks", "fig", "--own"]), 1)
        self.assertIn("fig has this LUKS password already", err.getvalue())
        run.assert_not_called()
        # a run that was cut off left one that the disk may have: the typed one is given to it then
        write(os.path.join(os.path.dirname(luks.key_file(h)), "fig.renew"), "maybe-on-the-disk")
        luks.refuse_same(h, OWN)
        luks.choose(h, OWN)
        disk = Disk("maybe-on-the-disk")
        with mock.patch.object(remote, "run", disk.run):
            luks.renew(h, "core@fig")
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))

    def test_the_disk_gets_it(self):
        h, disk = self.machine(key="old-old-old-1"), Disk("old-old-old-1")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", disk.run):
            luks.renew(h, "core@fig")
            self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))
            luks.renew(h, "core@fig")                               # nothing typed: generated
        self.assertEqual((disk.key, self.left(h)), (luks.current_key(h), ["fig.key"]))
        self.assertRegex(disk.key, "^[%s]{%d}$" % (luks.ALPHABET, luks.KEY_LENGTH))

    def test_the_first_apply_gives_it_and_the_install_media_never_hold_it(self):
        h = self.machine(once="one-time-14ch")
        luks.choose(h, OWN)
        self.assertEqual(luks.install_key(h), "one-time-14ch")
        disk = Disk("one-time-14ch")
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))

    def test_the_first_boot_uses_the_installer_password_even_after_a_change_of_settings(self):
        h = self.machine(once="first")
        h.cfg["debian"]["passphrase"] = OWN
        h.cfg["unlock"]["ssh"] = True
        h.cfg["network"].update(dhcp=False, address="192.168.1.23/24")
        self.assertTrue(luks.at_first_boot(h))
        self.assertEqual((luks.shown_key(h), logins.disk(h)[0]["password"]), ("first", "first"))
        with mock.patch.object(remote, "speaks_ssh", side_effect=[True, False]):
            self.assertEqual(cli._first_boot_waits(h), "192.168.1.23")
        sent = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
        with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"):
            unlock.type_key(h, runner=sent, ways=[("192.168.1.23", 2222, None)])
        self.assertEqual(sent.call_args.kwargs["input"], b"first")
        write(h.fleet.resolve_path("secrets/known_hosts"), "192.168.1.23 ssh-ed25519 OLD\n")
        self.assertFalse(luks.at_first_boot(h))
        self.assertEqual(luks.shown_key(h), OWN)
        # Either disk may be in it. Next offers Unlock, which checks the boot system that answers.
        with mock.patch.object(cli, "load", return_value=(h.fleet, self.roles, self.ms)), mock.patch.object(cli, "main", return_value=0) as run, \
                mock.patch.object(cli, "next_step", return_value=("install", "")), mock.patch.object(remote, "speaks_ssh", side_effect=[True, False]), \
                mock.patch.object(cli, "_has_started", return_value=False), mock.patch.object(remote, "_answers", return_value=False):
            cli.cmd_next(cli.build_parser().parse_args(["next", h.fleet.path, h.name, "--yes"]))
        run.assert_called_once_with(["unlock", h.fleet.path, h.name, "--manual"])

    def test_a_password_on_debian_media_stays_until_the_first_apply(self):
        h = self.machine()
        h.cfg["debian"]["passphrase"] = OWN
        luks.install_key(h)
        h.cfg["debian"]["passphrase"] = "later"
        self.assertFalse(luks.at_first_boot(h))       # only a one-time password goes to an unknown boot system
        self.assertEqual((luks.shown_key(h), logins.disk(h)[0]["password"]), (OWN, OWN))

    def test_a_known_debian_boot_can_use_an_earlier_installer(self):
        h = self.machine(once="generated")
        h.cfg["unlock"]["ssh"] = True
        write(unlock._known_hosts(h), "[192.168.1.23]:2222 ssh-ed25519 OLD\n")
        for password, setting in (("first", ""), ("second", "first"), ("third", "third"), ("", "")):
            h.cfg["debian"]["passphrase"] = password
            luks.install_key(h)
            h.cfg["debian"]["passphrase"] = setting
            sent = []

            def boot(argv, input, **kw):
                self.assertIn("StrictHostKeyChecking=yes", argv)
                sent.append(input)
                return subprocess.CompletedProcess(argv, int(input != b"first"), b"", b"rejected")
            with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"):
                self.assertTrue(unlock.type_key(h, runner=boot, ways=[("192.168.1.23", 2222, None)]))
            self.assertEqual(len(set(sent)), len(sent))

    def test_the_only_password_after_a_rebuild_is_shown_even_if_we_met(self):
        h = self.machine()
        h.cfg["debian"]["passphrase"] = OWN
        luks.install_key(h)
        write(h.fleet.resolve_path("secrets/known_hosts"), remote.addresses(h)[0] + " ssh-ed25519 OLD\n")
        h.cfg["debian"].pop("passphrase")
        once = luks.install_key(h)
        self.assertEqual(logins.disk(h)[0]["password"], once)

    def test_all_passwords_in_a_single_history_are_tried(self):
        h = self.machine()
        for i in range(13):
            luks.keep_earlier(h, str(i))
        luks.forget_earlier(h)
        self.assertEqual(luks.aside_keys(h), [str(i) for i in range(12, -1, -1)])

    def test_debian_passphrase_set_after_the_install_media_were_made(self):
        h = self.machine()
        once = luks.install_key(h)
        h.cfg["debian"]["passphrase"] = OWN
        disk = Disk(once)

        def keep():
            self.assertIn(disk.key, [util.read_text(os.path.join(os.path.dirname(luks.key_file(h)), f)) for f in self.left(h)])
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig", keep=keep)
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))

    def test_debian_keeps_the_installers_password_until_that_disk_answers(self):
        h, old, supplied = self.machine(key="old disk"), Disk("old disk"), " new disk "
        h.cfg["debian"].update(passphrase=supplied, reencrypt=True)
        self.assertIn("passphrase password " + supplied + "\n", debian.preseed(h, "test"))
        self.assertEqual(luks.shown_key(h), old.key)
        self.assertIn("secrets/luks/fig.install", dict(backup.fleet_files(h.fleet)).values())
        self.assertFalse(luks.one_time_key(h))        # the supplied password stays on the new disk
        h.cfg["debian"]["passphrase"] = "changed after making the installer"
        with mock.patch.object(remote, "run", old.run):
            luks.swap(h, "core@fig")
        self.assertEqual((old.key, luks.shown_key(h)), ("old disk", "old disk"))
        new = Disk(supplied)
        with mock.patch.object(remote, "run", wraps=new.run) as ran:
            luks.swap(h, "core@fig")
        self.assertEqual((new.key, luks.shown_key(h)), (supplied, supplied))
        self.assertNotIn(luks.REENCRYPT_SCRIPT, [call.args[1] for call in ran.call_args_list])
        self.assertIn(old.key, luks.earlier_keys(h))
        with mock.patch.object(remote, "run") as ran:
            luks.swap(h, "core@fig")
        ran.assert_not_called()

    def test_apply_warns_and_keeps_the_supplied_password_when_neither_password_opens_the_disk(self):
        h = self.machine(key="old disk")
        h.cfg["debian"]["passphrase"] = "install media"
        debian.preseed(h, "test")
        luks.choose(h, OWN)
        write(luks.install_boot_file(h), "boot key")
        folder = os.path.dirname(luks.key_file(h))
        write(folder + "/fig.seen", "another card")

        def records():
            return {f: util.read_bytes(os.path.join(folder, f)) for f in os.listdir(folder)}
        before = records()
        self.assertEqual(before["fig.install"], b"install media")
        for password in ("changed by hand", None):       # own_disk also says none where there is no encrypted disk
            disk = Disk(password)
            with self.subTest(password=password), mock.patch.object(remote, "run", wraps=disk.run) as ran, mock.patch.object(util, "warn") as warned:
                luks.swap(h, "core@fig")
                ran.assert_called_once_with("core@fig", luks.SWAP_SCRIPT, b"\ninstall media\nold disk\n")
                self.assertEqual((disk.key, records()), (password, before))
                warned.assert_called_once()
                self.assertIn("fig", warned.call_args.args[0])
                self.assertIn("Kiwi does not know", warned.call_args.args[0])
                self.assertIn("LUKS password", warned.call_args.args[0])

    def test_apply_still_refuses_an_unknown_disk_with_a_one_time_password(self):
        h = self.machine(once="one-time", key="old disk")
        with mock.patch.object(remote, "run", Disk("changed by hand").run), self.assertRaisesRegex(KiwiError, "no disk"):
            luks.swap(h, "core@fig")
        self.assertEqual((luks.current_key(h), luks.one_time_key(h)), ("old disk", "one-time"))

    def test_debian_sends_a_supplied_password_only_to_the_boot_key_accepted_for_the_install(self):
        h = self.machine(key="old disk")
        h.cfg["debian"]["passphrase"] = OWN
        debian.preseed(h, "test")
        self.check_accepted_boot(h, OWN)

    def test_accepting_the_new_cards_boot_key_does_not_give_it_the_old_password(self):
        h = self.machine(key="old disk")
        h.target = "armbian"
        h.cfg["armbian"].update(board="rockpi-e", builder="lime", encrypt=True)
        self.check_accepted_boot(h, luks.install_key(h))

    def check_accepted_boot(self, h, password):
        addr = "192.168.1.23"
        known = unlock._known_hosts(h)
        write(known, "[%s]:2222 ssh-ed25519 OLD\n" % addr)
        seen = {"address": addr, "port": 2222, "key": "ssh-ed25519 NEW", "fingerprint": "new"}
        self.enterContext(mock.patch.object(remote, "_answers", return_value=True))
        self.enterContext(mock.patch.object(remote, "addresses", return_value=[addr]))
        self.enterContext(mock.patch.object(unlock, "_unlock_key", return_value="id"))
        received = []

        def boot(key):
            def ssh(argv, input, **kwargs):
                pins = next(a.split("=", 1)[1] for a in argv if a.startswith("UserKnownHostsFile="))
                self.assertIn("StrictHostKeyChecking=yes", argv)
                if key not in util.read_text(pins):
                    return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed")
                received.append(input.decode())
                return subprocess.CompletedProcess(argv, 0)
            unlock.type_key(h, ways=[(addr, 2222, None)], runner=ssh, sleep=lambda s: None)
        boot("OLD")
        if h.target == "debian":
            with self.assertRaises(KiwiError):
                boot("NEW")
        self.assertEqual(received, ["old disk"])
        with mock.patch.object(unlock, "boot_key_seen", return_value=seen):
            unlock.accept_boot_key(h, "new")
        boot("NEW")
        boot("OLD")
        self.assertEqual(received, ["old disk", password, "old disk"])
        scan = mock.Mock(return_value=subprocess.CompletedProcess([], 0, b"here ssh-ed25519 NEW\n", b""))
        self.assertEqual(unlock.waiting_at(h, runner=scan, tunnels=False), addr)
        self.assertEqual(logins.disk(h)[0]["password"], "old disk")   # the disk itself has not been checked yet
        disk = Disk(password)
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertEqual(logins.disk(h)[0]["password"], disk.key)
        self.assertIn("old disk", luks.earlier_keys(h))
        # A later step of Apply can fail before Boot SSH is set up again.
        boot("NEW")
        with self.assertRaises(KiwiError):
            boot("OLD")
        self.assertEqual(received, ["old disk", password, "old disk", disk.key])

    def test_media_made_after_the_password_left_the_settings_count_for_unlock_too(self):
        """Apply took the one-time password, Unlock the older one of the settings: it cost a try and opened nothing."""
        h = self.machine(key="old disk")
        h.cfg["debian"]["passphrase"] = OWN
        debian.preseed(h, "test")
        write(luks.install_boot_file(h), "the boot key accepted for that install")
        h.cfg["debian"].pop("passphrase")
        once = luks.install_key(h)
        self.assertEqual(luks.on_media(h), (once, ""))
        self.assertEqual((luks.supplied_key(h), os.path.exists(luks.install_boot_file(h))), ("", False))
        self.assertIn(OWN, luks.earlier_keys(h))            # an installer of before may have been used
        sent = []

        def ssh(argv, input, **kwargs):
            sent.append(input.decode())
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        with mock.patch.object(unlock, "_unlock_key", return_value="id"):
            r, key, installed = unlock._as_new_installation(h, "192.168.1.23", 2222, ssh)
        self.assertEqual((sent, key, r.returncode), ([once], once, 0))

    def test_an_accepted_boot_key_of_the_installed_disk_opens_it_while_an_image_waits(self):
        """Its SSH key was made anew, a person accepted it, and an image for later was on the shelf: every try sent the image's password."""
        h = self.machine(key="old disk")
        once = luks.install_key(h)
        pinned = "[192.168.1.23]:2222 ssh-ed25519 NEW\n"
        self.enterContext(mock.patch.object(unlock, "_unlock_key", return_value="id"))
        for opens, lost in (("old disk", False), (once, False), ("by hand", False), ("old disk", True)):
            with self.subTest(opens=opens, lost=lost):
                write(luks.install_boot_file(h), pinned)
                write(unlock._known_hosts(h), "[192.168.1.23]:2222 ssh-ed25519 OLD\n")
                sent = []

                def ssh(argv, input, **kwargs):
                    self.assertIn("StrictHostKeyChecking=yes", argv)        # the disk's own password only to the key a person accepted
                    sent.append(input.decode())
                    if lost:
                        return subprocess.CompletedProcess(argv, 255, b"", b"Connection closed")
                    return subprocess.CompletedProcess(argv, 0 if input.decode() == opens else 1, b"", b"" if input.decode() == opens else b"cryptsetup failed")
                r, key, installed = unlock._as_new_installation(h, "192.168.1.23", 2222, ssh)
                if lost:                                    # no session: nothing is known of its disk, the caller goes on trying
                    self.assertEqual((sent, r.returncode), ([once], 255))
                elif opens == once:
                    self.assertEqual((sent, key, r.returncode), ([once], once, 0))
                else:
                    self.assertEqual((sent, key), ([once, "old disk"], "old disk"))
                    self.assertEqual(r.returncode, 0 if opens == "old disk" else 1)
                self.assertEqual(installed, opens == "old disk" and not lost)
                self.assertNotIn("NEW", util.read_text(unlock._known_hosts(h)))     # (it counts once the disk is open: type_key)

    def test_the_accepted_boot_key_counts_only_once_the_disk_is_open(self):
        """Debian's boot system says "Timeout reached" of a disk that opened, and of one that did not."""
        h = self.machine(key="old disk")
        once = luks.install_key(h)
        pinned = luks.install_boot_file(h)
        self.enterContext(mock.patch.object(unlock, "_unlock_key", return_value="id"))
        self.enterContext(mock.patch.object(remote, "_answers", lambda a, p: True))
        for still_there in ("its boot system answers still", ""):
            with self.subTest(still_there=still_there):
                write(pinned, "[192.168.1.23]:2222 ssh-ed25519 NEW\n")
                write(unlock._known_hosts(h), "[192.168.1.23]:2222 ssh-ed25519 OLD\n")
                sent = []

                def ssh(argv, input, **kwargs):
                    if not any(pinned in x for x in argv):
                        return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed.")
                    sent.append(input.decode())
                    return subprocess.CompletedProcess(argv, 1, b"", b"cryptsetup failed" if input.decode() == once else b"Timeout reached while waiting for PID 7")

                def unlocked():
                    return unlock.type_key(h, runner=ssh, ways=[("192.168.1.23", 2222, None)], timeout=2, sleep=lambda s: None)
                with mock.patch.object(unlock, "_over", return_value=still_there):
                    if still_there:
                        self.assertRaisesRegex(KiwiError, "did not take the LUKS password", unlocked)
                    else:
                        self.assertTrue(unlocked())
                self.assertEqual(sent, [once, "old disk"])
                known = "NEW" in util.read_text(unlock._known_hosts(h))
                self.assertEqual((known, os.path.exists(pinned)), (False, True) if still_there else (True, False))

    def test_an_empty_note_of_a_boot_key_stops_no_apply(self):
        h = self.machine(key="old disk")
        for entries in ([], [""], ["half"]):
            unlock.record_boot_key(h, entries)
        self.assertFalse(os.path.exists(unlock._known_hosts(h)))

    def test_a_new_installations_boot_ssh_session_ends_too(self):
        h = self.machine(once="image password", key="old disk")
        for accepted in (False, True):
            if accepted:
                write(luks.install_boot_file(h), "[192.168.1.23]:2222 ssh-ed25519 NEW\n")
            replies = [subprocess.CompletedProcess([], 255, b"", b"Host key verification failed")]
            if accepted:
                replies.append(subprocess.CompletedProcess([], 1, b"", b"cryptsetup failed"))
            ssh = mock.Mock(side_effect=replies + [subprocess.TimeoutExpired("ssh", unlock.TYPED_TAKES)])
            with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"), \
                    self.assertRaisesRegex(KiwiError, "within %d s" % unlock.TYPED_TAKES):
                unlock.type_key(h, ways=[("192.168.1.23", 2222, None)], runner=ssh)
            self.assertEqual([call.kwargs["timeout"] for call in ssh.call_args_list], [unlock.TYPED_TAKES] * (len(replies) + 1))
            self.assertEqual(os.path.isfile(luks.install_boot_file(h)), accepted)

    def test_a_later_image_than_the_one_whose_boot_key_was_accepted(self):
        h = self.machine(key="old disk")
        once = luks.install_key(h)
        write(luks.install_boot_file(h), "[192.168.1.23]:2222 ssh-ed25519 FIRST\n")
        sent = []

        def ssh(argv, input, **kwargs):
            if "StrictHostKeyChecking=yes" in argv:
                return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed.")
            sent.append(input.decode())
            return subprocess.CompletedProcess(argv, 1, b"", b"cryptsetup failed")
        with mock.patch.object(unlock, "_unlock_key", return_value="id"):
            r, key, installed = unlock._as_new_installation(h, "192.168.1.23", 2222, ssh)
        self.assertEqual((sent, key, r.returncode), ([once], once, 1))      # nobody vouched for it: never the installed disk's password

    def test_a_board_with_a_password_in_its_settings_still_applies(self):
        """The released version did not ask such a disk at all: one with a password changed by hand, or a system on two encrypted
        disks, is said and the apply goes on."""
        for said in (b"none", b"several /dev/mmcblk0p2 /dev/sda1"):
            with self.subTest(said=said):
                h = self.machine(once="image password")
                h.target = "armbian"
                h.cfg["armbian"].update(board="rockpi-e", builder="lime", encrypt=True, passphrase="of the settings")
                with mock.patch.object(remote, "run", return_value=said), mock.patch.object(util, "warn") as warned:
                    luks.swap(h, "core@fig")
                warned.assert_called_once()
                self.assertEqual((luks.one_time_key(h), luks.current_key(h)), ("image password", "of the settings"))
                self.assertEqual(self.left(h), ["fig.once"])

    def test_a_chosen_password_changes_the_installed_card_while_the_image_waits(self):
        h = self.machine(once="image password")
        h.target = "armbian"
        h.cfg["armbian"].update(board="rockpi-e", builder="lime", encrypt=True, passphrase="by hand")
        old = Disk("by hand")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", old.run):
            luks.swap(h, "core@fig")
        self.assertEqual((old.key, luks.shown_key(h), luks.chosen(h)), (OWN, OWN, ""))
        self.assertEqual(luks.one_time_key(h), "image password")

    def test_a_run_cut_off_after_the_disk_took_the_new_one_shows_both(self):
        """The network does not know which of the two the disk has: with one alone a person at the console could be locked out."""
        def cut(disk):
            def run(*args):
                disk.run(*args)
                raise KiwiError("the connection was lost")
            return run
        for make, disk, change in ((lambda: self.board(once="image password"), Disk("image password"), luks.swap),
                                   (lambda: self.machine(key="old"), Disk("old"), luks.renew)):
            h = make()
            before = luks.shown_key(h)
            self.assertEqual(luks.pending_key(h), "")
            with mock.patch.object(remote, "run", cut(disk)), self.assertRaises(KiwiError):
                change(h, "core@fig")
            rows = logins.disk(h)
            self.assertEqual([r["password"] for r in rows], [before, disk.key])
            self.assertNotEqual(rows[0]["label"], rows[1]["label"])
            with mock.patch.object(remote, "run", disk.run):
                change(h, "core@fig")
            self.assertEqual([r["password"] for r in logins.disk(h)], [disk.key])
            for f in self.left(h):
                os.remove(os.path.join(os.path.dirname(luks.key_file(h)), f))
        write(luks._path(h.fleet, h.name, "next"), "left over")     # (with none before it, nobody can say which disk has it)
        self.assertEqual((luks.pending_key(h), logins.disk(h)), ("", []))

    def board(self, once="", key="", passphrase=OWN):
        h = self.machine(once=once, key=key)
        h.target = "armbian"
        h.cfg["armbian"].update(board="rockpi-e", builder="lime", encrypt=True, passphrase=passphrase)
        return h

    def test_the_first_apply_gives_a_built_board_the_password_of_its_settings(self):
        """The owner, 28 Dec 2026: who set armbian.passphrase relies on it. A builder's image had a generated one for good."""
        for passphrase, now in ((OWN, OWN), ("short one", "short one"), (12345678901234, "12345678901234")):
            with self.subTest(passphrase=passphrase):
                h, disk = self.board(once="image password", passphrase=passphrase), Disk("image password")
                with mock.patch.object(remote, "run", disk.run):
                    luks.swap(h, "core@fig")
                self.assertEqual((disk.key, luks.current_key(h), luks.shown_key(h), self.left(h)), (now, now, now, ["fig.key"]))
                h.cfg["armbian"]["passphrase"] = "changed in the settings since"
                with mock.patch.object(remote, "run", disk.run):
                    luks.swap(h, "core@fig")
                self.assertEqual((disk.key, luks.current_key(h)), (now, now))       # the disk's own stays on record

    def test_a_built_board_keeps_a_generated_password_where_the_one_set_cannot_be_typed(self):
        for passphrase in ("a pässword of mine", " a space before", "two\nlines of it"):
            with self.subTest(passphrase=passphrase):
                h, disk = self.board(once="image password", passphrase=passphrase), Disk("image password")
                with mock.patch.object(remote, "run", disk.run), mock.patch.object(util, "warn") as warned:
                    luks.swap(h, "core@fig")
                self.assertIn("armbian.passphrase is not used", warned.call_args[0][0])
                self.assertNotIn(passphrase, warned.call_args[0][0])
                self.assertEqual((disk.key, self.left(h)), (util.read_text(luks.key_file(h)), ["fig.key"]))
                self.assertNotIn(disk.key, (passphrase, "image password"))

    def test_a_password_typed_since_beats_the_one_of_a_boards_settings(self):
        h, disk = self.board(once="image password"), Disk("image password")
        luks.choose(h, "typed in the menu since")
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertEqual((disk.key, self.left(h)), ("typed in the menu since", ["fig.key"]))

    def test_an_installed_card_with_the_password_of_the_settings_is_not_taken_for_the_new_one(self):
        # a new image waits: the card's password stays, and so does the image's
        h, old = self.board(once="image password"), Disk(OWN)
        with mock.patch.object(remote, "run", old.run):
            luks.swap(h, "core@fig")
        self.assertEqual((old.key, luks.current_key(h), luks.one_time_key(h), self.left(h)), (OWN, OWN, "image password", ["fig.once"]))
        # then the new card goes in: it takes the same one
        new = Disk("image password")
        with mock.patch.object(remote, "run", lambda tgt, script, data=None, **kw: b"uuid-2 " if script == luks.DISKS_SCRIPT else new.run(tgt, script, data)):
            luks.swap(h, "core@fig")
        self.assertEqual((new.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))

    def test_a_change_cut_off_on_the_card_before_is_not_lost_with_the_new_card(self):
        """The old card took the waiting one, and the run was cut off before it was on record. Then a new card went in."""
        h = self.board(once="image password", key="old-old-old-1")
        write(luks.key_file(h)[:-3] + "renew", "the old card has this")
        new = Disk("image password")
        with mock.patch.object(remote, "run", new.run):
            luks.swap(h, "core@fig")
        self.assertEqual((new.key, luks.current_key(h)), (OWN, OWN))
        self.assertLessEqual({"old-old-old-1", "the old card has this"}, set(luks.earlier_keys(h)))

    def test_the_card_in_the_board_is_not_taken_for_the_new_one_when_its_own_password_is_chosen_again(self):
        h, old = self.board(once="image password", key="old-old-old-1"), Disk("old-old-old-1")
        write(luks.key_file(h)[:-3] + "renew", "never reached the card")
        luks.choose(h, "old-old-old-1")
        with mock.patch.object(remote, "run", old.run):
            luks.swap(h, "core@fig")
        self.assertEqual((old.key, luks.current_key(h), luks.one_time_key(h)), ("old-old-old-1", "old-old-old-1", "image password"))

    def test_a_card_put_back_after_a_cut_off_first_apply_keeps_its_password(self):
        h = self.board(once="image password", key="old-old-old-1")
        h.cfg["armbian"]["reencrypt"] = True
        new, old = Disk("image password"), Disk("old-old-old-1")

        def cut(tgt, script, data=None, **kw):
            if script == luks.REENCRYPT_SCRIPT:
                raise KiwiError("fig: the connection broke")
            return new.run(tgt, script, data)
        with mock.patch.object(remote, "run", cut), self.assertRaises(KiwiError):
            luks.swap(h, "core@fig")
        with mock.patch.object(remote, "run", old.run):
            luks.swap(h, "core@fig")
        self.assertEqual((old.key, luks.chosen(h)), ("old-old-old-1", ""))
        with mock.patch.object(remote, "run", lambda tgt, script, data=None, **kw: b"uuid-2 " if script == luks.DISKS_SCRIPT else new.run(tgt, script, data)):
            luks.swap(h, "core@fig")
        self.assertEqual((new.key, luks.current_key(h)), (OWN, OWN))

    def test_a_debian_reinstall_with_a_one_time_password_keeps_the_previous_password(self):
        h = self.machine(key="old disk")
        debian.preseed(h, "test")
        disk = Disk(luks.one_time_key(h))
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertIn("old disk", luks.earlier_keys(h))
        self.assertEqual(disk.key, luks.shown_key(h))

    def test_one_that_waits_goes_in_with_the_next_apply_and_never_stops_it(self):
        h, disk = self.machine(key="old-old-old-1"), Disk("old-old-old-1")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", mock.Mock(side_effect=KiwiError("fig: the connection broke"))), \
                mock.patch.object(util, "warn") as warned:
            luks.swap(h, "core@fig")                                # the apply goes on
        self.assertIn("waits", warned.call_args[0][0])
        self.assertEqual(luks.chosen(h), OWN)
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))
        # a disk with a key nobody has on record: said, and what is on record stays
        luks.choose(h, "another one of mine")
        with mock.patch.object(remote, "run", Disk("changed by hand").run), mock.patch.object(util, "warn"):
            luks.swap(h, "core@fig")
        self.assertEqual((luks.current_key(h), luks.chosen(h)), (OWN, "another one of mine"))

    def test_after_somebody_left_one_that_waited_is_not_used(self):
        h, disk = self.machine(key="old-old-old-1"), Disk("old-old-old-1")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", disk.run):
            luks.renew(h, "core@fig", anew=True)
        self.assertNotEqual(disk.key, OWN)
        self.assertEqual((disk.key, self.left(h)), (luks.current_key(h), ["fig.key"]))

    def test_cut_off_anywhere_the_disks_key_is_in_the_store_and_the_next_run_ends_it(self):
        """The power goes at every step, before or after it: what the store's file held last is all there is then."""
        class Off(BaseException):
            pass
        for start in ({"key": "old-old-old-1"}, {"once": "one-time-14ch"}, {"key": "old-old-old-1", "waits": "a-run-cut-off-1"},
                      {"key": "old-old-old-1", "waits": "a-run-cut-off-1", "has": "a-run-cut-off-1"},
                      {"once": "one-time-14ch", "board": True}):            # (OWN is the one of its settings, nobody typed one)
            step, cuts = 0, 0
            while True:
                step += 1
                h = (self.board if start.get("board") else self.machine)(once=start.get("once", ""), key=start.get("key", ""))
                folder = os.path.dirname(luks.key_file(h))
                if start.get("waits"):
                    write(luks.key_file(h)[:-3] + "renew", start["waits"])
                if not start.get("board"):
                    luks.choose(h, OWN)
                saved = os.path.join(tempfile.mkdtemp(dir=self.tmp), "saved")
                shutil.copytree(folder, saved)
                disk, count = Disk(start.get("has") or start.get("once") or start["key"]), [0]

                def tick():
                    count[0] += 1
                    if count[0] == step:
                        raise Off()

                def keep():
                    tick()
                    shutil.rmtree(saved)
                    shutil.copytree(folder, saved)
                    tick()

                def run(tgt, script, data=None, **kw):
                    tick()
                    out = disk.run(tgt, script, data)
                    tick()
                    return out
                go = luks.swap if start.get("once") else luks.renew
                try:
                    with mock.patch.object(remote, "run", run):
                        go(h, "core@fig", keep)
                    cut = False
                except Off:
                    cut = True
                    cuts += 1
                    shutil.rmtree(folder)
                    shutil.copytree(saved, folder)
                    kept = {util.read_text(os.path.join(folder, n)).strip() for n in os.listdir(folder)}
                    self.assertIn(disk.key, kept, (start, step))
                    with mock.patch.object(remote, "run", disk.run):
                        (luks.swap if luks._read(luks.once_file(h)) else luks.renew)(h, "core@fig")
                        if disk.key != OWN:                         # (the first run ended the one before: the next takes it)
                            luks.swap(h, "core@fig")
                self.assertEqual(disk.key, luks.current_key(h), (start, step))
                self.assertFalse(os.path.exists(luks.key_file(h)[:-3] + "renew"), (start, step))
                if not cut:
                    self.assertEqual(disk.key, OWN, (start, step))
                    break
                for n in os.listdir(folder):
                    os.remove(os.path.join(folder, n))
            self.assertGreaterEqual(cuts, 6)

    def test_the_form_and_the_menu(self):
        m = {"name": "fig", "new": False, "luks_waits": False}
        form = ui.luks_new_place(m)["parts"][0]
        self.assertEqual(([f["name"] for f in form["fields"]], form["submit"]["label"]), (["new", "again"], "New LUKS password"))
        self.assertFalse(any(f.get("required") for f in form["fields"]))        # empty: generated
        self.assertIn('placeholder="empty: generated"', str(uihtml.draw([form], SheetCtx())))      # (in sight on the page)
        self.assertEqual(ui.luks_new_place(dict(m, new=True))["title"], "LUKS password")
        self.assertIn(ui.LUKS_WAITS, [p.get("text") for p in ui.luks_new_place(dict(m, luks_waits=True))["parts"]])


@unittest.skipUnless(have("age") and _have_web(), "age, fastapi or uvicorn not installed")
class TestOwnLuksPage(WebBase):
    def test_typed_on_the_page_it_is_kept_in_the_store_only(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: started.append((action, list(hosts))) or "job-1"), \
                mock.patch("kiwiserver.unlock._way", lambda h: "Tang"), mock.patch.object(luks, "at_first_boot", lambda h: False), \
                mock.patch.object(luks, "current_key", lambda h: "old-old-old-1"):
            name = sorted(self.c._fleet().hosts)[0] if hasattr(self.c, "_fleet") else self.first()
            self.assertEqual(self.c.luks_new(name, OWN, "admin", "10.0.0.5"), "job-1")
            self.assertEqual(started, [("rotate-luks", [name])])
            with self.assertRaisesRegex(KiwiError, "12 characters"):
                self.c.luks_new(name, "short", "admin")
            with self.assertRaisesRegex(KiwiError, "has this LUKS password already"):
                self.c.luks_new(name, "old-old-old-1", "admin")
            self.assertEqual(len(started), 1)
        said = self.c.audit_tail(1)[0]
        self.assertEqual((said["what"], said["hosts"]), ("own LUKS password set", [name]))
        for root, _d, files in os.walk(self.tmp):
            for f in files:
                path = os.path.join(root, f)
                if not f.endswith(".own") and os.path.isfile(path):
                    with open(path, "rb") as fh:
                        self.assertNotIn(OWN.encode(), fh.read(), path)

    def first(self):
        from kiwiserver import config
        return sorted(config.Fleet.load(self.c.fleet_path).hosts)[0]


if __name__ == "__main__":
    unittest.main()
