"""A board's build on its builder: run the shell on both sides of docker exec, with a compile.sh that says what Armbian said."""
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import config, form, logins, luks, remote, unlock, util  # noqa: E402
from kiwiserver.targets.armbian import build as armbian_build  # noqa: E402

MISS = ("Artifact is not available in remote cache [ ghcr.io/armbian/os/kernel-rockchip64-current:"
        "7.3.11-S5e35-D5c86-P6e54-C5da1-H3dcb-HK01ba-Vc222-Bfbba-R448a ]")


class TestBoardBuild(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        opi = {"target": "armbian", "admin": {"password": "pw"}, "armbian": {"board": "rockpi-e", "encrypt": True, "builder": "lime"}}
        self.host = config.Fleet(self.d + "/fleet.yaml", {"hosts": {"opi": opi}}).hosts["opi"]
        self.cfg = self.host.cfg["armbian"]

    def test_new_root_header(self):
        args = shlex.split(armbian_build.compile_args(self.cfg))
        self.assertIn("CRYPTROOT_PARAMETERS=--pbkdf pbkdf2 --luks2-metadata-size 64k --luks2-keyslots-size 16646144", args)

    def test_build_settings(self):
        self.assertEqual(self.cfg["build_ref"], "release")
        self.assertIs(self.cfg.get("kernel_build"), False)
        for ref in ("release", "main", "release/26.11", "v26.11.1-rc1", "ab01" * 10):
            self.cfg["build_ref"] = ref
            self.assertEqual(self.host.validate(None), [], ref)
        for ref in ("", "a b", "-f", "main:other", "x;id", "HEAD~2", "main..next", "x/.git", "a//b", "abc1234", 123, True):
            self.cfg["build_ref"] = ref
            self.assertIn("armbian.build_ref", " ".join(self.host.validate(None)), ref)
        self.cfg.update(build_ref="main", kernel_build="false")
        self.assertIn("armbian.kernel_build", " ".join(self.host.validate(None)))

    def test_build_folder(self):
        for folder, reason in (("/", "root"), ("///", "root"), ("/tmp/..", "root"), ("build", "absolute"), ("/tmp/a:b", ":")):
            with self.subTest(folder=folder), mock.patch.object(subprocess, "Popen") as run:
                self.cfg["builder_dir"] = folder
                self.assertEqual(self.host.validate(None), [])
                warning, = [w for w in self.host.warnings if "armbian.builder_dir" in w]
                self.assertIn(reason, warning)
                with self.assertRaises(util.KiwiError) as caught:
                    armbian_build.image(self.host, self.d + "/opi.img.xz")
                self.assertIn(warning, str(caught.exception))
                run.assert_not_called()
        self.cfg["builder_dir"] = "/var/tmp/my builds/"
        self.assertEqual(self.host.validate(None), [])
        self.assertFalse(any("armbian.builder_dir" in w for w in self.host.warnings))

    def test_a_bad_build_folder_leaves_the_previous_media(self):
        from kiwiserver import cli
        self.cfg["builder_dir"] = "/tmp/.."
        out = mock.Mock(media=self.d, iso=self.d + "/opi.img.xz")
        for end in (".img", ".img.xz", ".img.sha256", ".img.xz.sha256"):
            util.write_text(self.d + "/opi" + end, "previous")
        renderer = mock.Mock()
        renderer.render.return_value = out, []
        with mock.patch.object(cli.isomod, "room_for"), self.assertRaisesRegex(util.KiwiError, "builder_dir"):
            cli.Renderer._build(renderer, self.host, self.d)
        for end in (".img", ".img.xz", ".img.sha256", ".img.xz.sha256"):
            self.assertEqual(util.read_text(self.d + "/opi" + end), "previous")

    def test_a_missing_board_or_busy_builder_leaves_both_media_and_checksums(self):
        from kiwiserver import cli
        out = mock.Mock(media=self.d, iso=self.d + "/opi.img.xz")
        renderer = mock.Mock()
        renderer.render.return_value = out, []
        for board in ("", "rockpi-e"):
            self.cfg["board"] = board
            files = [self.d + "/opi" + end for end in (".img", ".img.xz", ".img.sha256", ".img.xz.sha256")]
            for path in files:
                util.write_text(path, "previous")
            with mock.patch.object(cli.isomod, "room_for"), mock.patch.object(armbian_build, "Builder") as builder, \
                    mock.patch.object(subprocess, "Popen") as run, self.assertRaisesRegex(util.KiwiError, "running" if board else "armbian.board"):
                builder.return_value.name = "lime"
                run.return_value.__enter__.return_value.wait.return_value = 75
                cli.Renderer._build(renderer, self.host, self.d)
            self.assertEqual([util.read_text(path) for path in files], ["previous"] * 4)

    def met(self):
        """The board was set up: its SSH host key is on record."""
        util.write_text(self.host.fleet.resolve_path("secrets/known_hosts"), "10.0.0.9 ssh-ed25519 AAAA\n%s ssh-ed25519 AAAA\n"
                        % remote.addresses(self.host)[0])

    def test_the_builder_uses_the_one_time_password_even_with_a_passphrase(self):
        typed = "a made-up password"
        h = self.host
        self.cfg["passphrase"] = typed
        for _ in range(2):
            self.assertEqual(h.validate(None), [])
            warned = [w for w in h.warnings if "armbian.passphrase" in w]
            self.assertEqual(len(warned), 1, h.warnings)
            self.assertIn("secrets/luks/opi.once", warned[0])
            self.assertNotIn(typed, warned[0])
        self.assertFalse(luks.at_first_boot(h))                  # no build yet, possibly installed by hand
        self.assertEqual(luks.current_key(h), typed)
        with mock.patch.object(remote, "run") as ran:
            luks.swap(h, "root@opi")
        ran.assert_not_called()
        once = luks.install_key(h)
        self.assertNotEqual(once, typed)
        self.assertFalse(luks.at_first_boot(h))
        # never set up: the new card opens with the one-time password. Set up before: the card in the board has the other
        self.assertEqual((luks.shown_key(h), logins.disk(h)[0]["password"]), (once, once))
        self.met()
        self.assertEqual(luks.shown_key(h), typed)
        self.assertEqual(logins.disk(h)[0]["password"], typed)
        self.assertTrue(unlock.password_over_ssh(h))
        sent = mock.Mock(side_effect=[subprocess.CompletedProcess([], 255, b"", b"Host key verification failed"),
                                      subprocess.CompletedProcess([], 0)])
        with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"):
            unlock.type_key(h, runner=sent, ways=[("192.168.1.2", 2222, None)])
        self.assertIn("StrictHostKeyChecking=yes", sent.call_args_list[0].args[0])
        self.assertEqual(sent.call_args.kwargs["input"], once.encode())
        self.assertIn("StrictHostKeyChecking=accept-new", sent.call_args.args[0])
        util.write_text(luks.key_file(h), "already-on-the-disk")    # an image built for a later install
        self.assertFalse(luks.at_first_boot(h))
        self.assertEqual(luks.shown_key(h), "already-on-the-disk")
        with mock.patch.object(remote, "run", side_effect=[b"current /dev/mmcblk0p2", b"uuid"]) as ran:
            luks.swap(h, "root@opi")
        self.assertEqual(ran.call_count, 2)
        self.assertEqual((luks.current_key(h), luks.one_time_key(h)), ("already-on-the-disk", once))

    def test_unlock_disk_tries_the_new_one_of_a_change_that_was_cut_off(self):
        h = self.host
        util.make_folder(os.path.dirname(luks.key_file(h)))
        util.write_text(luks.key_file(h), "one-before")
        util.write_text(luks._path(h.fleet, h.name, "renew"), "new-one")
        pinned = unlock._known_hosts(h)
        util.make_folder(os.path.dirname(pinned))
        util.write_text(pinned, "192.168.1.2 ssh-ed25519 AAAA\n")
        for target in ("armbian", "ucore", "debian"):
            h.target = target
            sent = mock.Mock(side_effect=[subprocess.CompletedProcess([], 1, b"", b"No key available with this passphrase."),
                                          subprocess.CompletedProcess([], 0)])
            with self.subTest(target=target), mock.patch.object(remote, "_answers", return_value=True), \
                    mock.patch.object(unlock, "_unlock_key", return_value="id"), mock.patch.object(unlock, "takes_password", return_value=True):
                unlock.type_key(h, runner=sent, ways=[("192.168.1.2", 2222, None)])
            self.assertEqual([c.kwargs["input"].strip() for c in sent.call_args_list], [b"one-before", b"new-one"])
            for c in sent.call_args_list:       # (ssh itself refuses a boot key that is not on record)
                self.assertEqual(next(x for x in c.args[0] if x.startswith("StrictHostKeyChecking=")), "StrictHostKeyChecking=yes")

    def test_a_finished_or_failed_build_changes_nothing_for_the_card_in_the_board(self):
        h, old = self.host, " by hand "
        self.cfg["passphrase"] = old
        self.met()
        for status in (1, 0):
            with mock.patch.object(unlock, "authorized_line", return_value="pub"), mock.patch.object(subprocess, "Popen") as ssh:
                session = ssh.return_value.__enter__.return_value
                session.stdout.readline.side_effect = [b"ready\n", b"" if status else b"new.img.xz\n",
                                                      hashlib.sha256(b"image").hexdigest().encode() + b"\n", b"5\n", b"sent\n"]
                session.stdout.read.side_effect = [b"image", b""]
                session.wait.return_value = status
                dest = self.d + "/opi.img.xz"
                if status:
                    with self.assertRaisesRegex(util.KiwiError, "build failed"):
                        armbian_build.image(h, dest)
                else:
                    self.assertEqual(armbian_build.image(h, dest), dest)
            once = luks.one_time_key(h)
            self.assertEqual(session.stdin.write.call_args_list[0].args[0].split(b"\0")[-2], once.encode())
            self.assertNotEqual(once, old)
            self.assertEqual((luks.shown_key(h), logins.disk(h)[0]["password"]), (old, old))
            self.assertTrue(unlock.password_over_ssh(h))
            sent = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
            with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"):
                unlock.type_key(h, runner=sent, ways=[("192.168.1.2", 2222, None)])
            self.assertEqual(sent.call_args.kwargs["input"], old.encode())
            self.assertIn("StrictHostKeyChecking=yes", sent.call_args.args[0])

            def running(tgt, script, data=None):
                if script == luks.DISKS_SCRIPT:
                    return b"old"
                return b"current /dev/sda" if data.decode().splitlines()[2] == old else b"none"
            with mock.patch.object(remote, "run", running):
                luks.swap(h, "root@opi")
            self.assertEqual((luks.current_key(h), luks.one_time_key(h)), (old, once))
        with mock.patch.object(remote, "run", side_effect=[b"new", b"swapped /dev/sda"]):
            luks.swap(h, "root@opi")
        self.assertIn(old, luks.earlier_keys(h))
        self.assertEqual(luks.shown_key(h), util.read_text(luks.key_file(h)))
        self.assertFalse(luks.one_time_key(h))

    def test_a_password_of_an_image_made_by_hand_stays(self):
        self.cfg.update(builder=None, passphrase="by hand", reencrypt=True)
        self.assertEqual(self.host.validate(None), [])
        self.assertIn("armbian.passphrase", " ".join(self.host.warnings))
        self.assertNotIn("by hand", " ".join(self.host.warnings))
        self.assertEqual(luks.current_key(self.host), "by hand")
        with mock.patch.object(remote, "run") as ran:
            luks.swap(self.host, "root@opi")
        ran.assert_not_called()

    def test_boot_ssh_does_not_repeat_the_password_in_an_error(self):
        ways = [("192.168.1.2", 2222, None)]
        once = luks.install_key(self.host)
        refused = subprocess.CompletedProcess([], 1, b"", ("disk refused " + once).encode())
        with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"):
            for replies in ([refused], [subprocess.CompletedProcess([], 255, b"", b"Host key verification failed"), refused]):
                if len(replies) == 2:
                    util.write_text(luks.key_file(self.host), "old-card")
                sent = mock.Mock(side_effect=replies)
                with self.assertRaisesRegex(util.KiwiError, "disk refused") as error:
                    unlock.type_key(self.host, runner=sent, ways=ways)
                self.assertEqual(sent.call_args.kwargs["input"], once.encode())
                self.assertNotIn(once, str(error.exception))

    def test_boot_ssh_masks_the_raw_reply_before_taking_its_last_line(self):
        for target in ("debian", "armbian"):
            self.host.target = target
            password = " trailing space "
            self.host.cfg[target]["passphrase"] = password
            for status in (1, 255):
                for echo in (password, password.replace("space", "sp\033[0mace")):
                    with self.subTest(target=target, status=status, echo=echo):
                        reply = subprocess.CompletedProcess([], status, b"", ("boot\ndisk refused" + echo + "\n").encode())
                        sent = mock.Mock(return_value=reply)
                        ticks = iter(range(50))
                        with mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(unlock, "_unlock_key", return_value="id"), \
                                self.assertRaisesRegex(util.KiwiError, "disk refused") as error:
                            unlock.type_key(self.host, runner=sent, ways=[("192.168.1.2", 2222, None)], timeout=2,
                                            clock=lambda: next(ticks), sleep=lambda s: None)
                        self.assertEqual(sent.call_args.kwargs["input"], password.encode())
                        self.assertNotIn("trailing", str(error.exception))
                        self.assertIn("********", str(error.exception))

    def test_booting_the_old_card_keeps_the_new_cards_password_after_a_cut(self):
        h = self.host
        self.cfg["reencrypt"] = True
        util.write_text(luks.key_file(h), "old-card")
        once = luks.install_key(h)
        with mock.patch.object(remote, "run", side_effect=[b"swapped /dev/mmcblk0p2", util.KiwiError("cut off")]) as ran:
            with self.assertRaisesRegex(util.KiwiError, "cut off"):
                luks.swap(h, "root@opi")
        new = ran.call_args_list[0].args[2].decode().splitlines()[1]
        # The old card answers on the next apply. Only the new card can say whether it took the new password.
        with mock.patch.object(remote, "run", side_effect=[b"current /dev/mmcblk0p2", b"old-uuid"]):
            luks.swap(h, "root@opi")
        self.assertEqual((luks.current_key(h), luks.one_time_key(h)), ("old-card", once))
        self.assertEqual(util.read_text(self.d + "/secrets/luks/opi.next"), new)
        with mock.patch.object(remote, "run", side_effect=[b"new-uuid", b"already /dev/mmcblk0p2", b""]) as ran:
            luks.swap(h, "root@opi")
        self.assertEqual(ran.call_args_list[1].args[2].decode().splitlines()[1], new)
        self.assertEqual(luks.current_key(h), new)
        self.assertIn("old-card", luks.earlier_keys(h) + luks.aside_keys(h))

    def test_a_new_card_does_not_cost_the_old_one_its_password(self):
        h = self.host
        util.write_text(luks.key_file(h), "old-card")
        luks.install_key(h)
        with mock.patch.object(remote, "run", return_value=b"swapped /dev/mmcblk0p2"):
            luks.swap(h, "root@opi")
        self.assertNotEqual(luks.current_key(h), "old-card")
        self.assertIn("old-card", luks.earlier_keys(h) + luks.aside_keys(h))

    def test_reencrypt_says_when_a_number_stands_for_a_switch(self):
        for target in ("armbian", "debian"):
            for value in (0, 1, 0.0, 1.0):
                self.host.cfg[target]["reencrypt"] = value
                self.assertEqual(self.host.validate(None), [])
                self.assertIn(target + ".reencrypt", " ".join(self.host.warnings))
            self.host.cfg[target]["reencrypt"] = None
        self.host.target = "debian"
        self.cfg["reencrypt"] = "no"
        self.assertEqual(self.host.validate(None), [])
        self.assertIn("armbian.reencrypt", " ".join(self.host.warnings))

    def test_a_new_volume_key_can_be_asked_for_as_on_debian(self):
        for role, value, wanted in (("bare", None, False), ("bare", False, False), ("bare", True, True),
                                    ("master", None, True), ("master", False, False)):
            fleet = config.Fleet(self.d + "/fleet.yaml", {"hosts": {"opi": {
                "target": "armbian", "role": role, "admin": {"password": "pw"},
                "armbian": {"board": "rockpi-e", "encrypt": True, "builder": "lime", "reencrypt": value}}}})
            host = fleet.hosts["opi"]
            self.assertEqual(host.validate(None), [], value)
            util.write_text(luks.once_file(host), "one-time")
            ran = []

            def run(_tgt, script, data=None, **_kw):
                ran.append(script)
                return b"swapped /dev/mmcblk0p2\n" if script == luks.SWAP_SCRIPT else b""
            with mock.patch.object(remote, "run", run):
                luks.swap(host, "root@opi")
            self.assertEqual(luks.REENCRYPT_SCRIPT in ran, wanted, value)
        self.cfg["reencrypt"] = "yes"
        self.assertIn("armbian.reencrypt must be true or false", " ".join(self.host.validate(None)))

    def test_the_board_guide_names_both_settings_as_on_the_page(self):
        guide = util.read_text(os.path.join(os.path.dirname(__file__), "..", "docs", "boards.md"))
        section = guide.partition("### When Armbian has no kernel ready")[2].split("\n#", 1)[0]
        self.assertIn("same release branch", section)
        fields = {f["path"][1]: f["label"] for f in dict(form.BASE_GROUPS)["Armbian"]}
        for key in ("build_ref", "kernel_build"):
            self.assertIn(fields[key], section)
            self.assertIn("`armbian.%s`" % key, guide)

    def builder(self):
        # Both controllers reach the same builder. Its docker keeps the mount and tmpfs of each running container.
        self.cfg["builder_dir"] = self.d + "/build"
        self.other = config.Fleet(self.d + "/other/fleet.yaml", {"hosts": {"pear": {"target": "armbian", "armbian": self.cfg}}}).hosts["pear"]
        util.write_text(self.d + "/ssh", """#!/bin/bash
if [[ -f "$HOME/cut" ]]; then
    head -c 10 | bash -c "${!#}"
    exit 255
fi
bash -c "${!#}"
exit $?
""", 0o755)
        util.write_text(self.d + "/docker", """#!/bin/bash
set -eu
case "$1" in
    info) ;;
    run)
        for arg; do
            [[ $arg == *:/armbian ]] && w=${arg%:/armbian}
            if [[ $arg == --name ]]; then name=yes; elif [[ ${name:-} == yes ]]; then c=$arg; name=no; fi
        done
        [[ ! -e "$HOME/$c.dir" ]]
        echo "$w" >> "$HOME/mounts"
        echo "$w" > "$HOME/$c.dir"
        mkdir -p "$w/userpatches" "$w/output/images" ;;
    inspect) cat "$HOME/$4.dir" ;;
    exec)
        shift
        if [[ $1 == -i ]]; then
            if [[ $2 == -e ]]; then cat >/dev/null; else cat > "$HOME/$2.pass"; fi
        elif [[ $2 == bash ]]; then
            w=$(cat "$HOME/$1.dir")
            if [[ -e "$HOME/pause" && ! -e "$HOME/running" ]]; then
                touch "$HOME/running"
                for i in {1..500}; do [[ -e "$HOME/pause" ]] || break; sleep .02; done
            fi
            echo "build done"
            [[ ! -e "$HOME/no-image" ]] || exit 0
            image="$w/output/images/x_rockpi-e_trixie-crypt_min.img.xz"
            cat "$HOME/$1.pass" > "$image"
            case ${SUM:-good} in
                missing) ;;
                empty) echo " " > "$image.sha" ;;
                wrong) echo wrong > "$image.sha" ;;
                *) sha256sum "$image" > "$image.sha" ;;
            esac
        elif [[ $2 == cat ]]; then if [[ -n ${IMAGE_KEY:-} ]]; then echo "$IMAGE_KEY"; fi
        elif [[ $2 == rm ]]; then rm -f "$HOME/$1.pass"; fi ;;
    stop) rm -f "$HOME/$2.pass" "$HOME/$2.dir" ;;
esac
""", 0o755)
        util.write_text(self.d + "/kiwi-armbian-build.dir", self.cfg["builder_dir"])     # sleep infinity from an earlier release
        env = mock.patch.dict(os.environ, HOME=self.d, PATH=self.d + ":" + os.environ["PATH"], KIWI_DEV=self.d)
        env.start()
        self.addCleanup(env.stop)
        keys = mock.patch.object(unlock, "authorized_line", return_value="key")
        keys.start()
        self.addCleanup(keys.stop)

    def test_a_fetch_that_breaks_off_leaves_no_half_image(self):
        """Each half one is as large as an image, and nothing removed them (a review, 28 Dec 2026)."""
        dest = self.d + "/opi.img.xz"
        old, young = dest + ".aa.part", dest + ".bb.part"
        util.write_text(old, "of a computer that stopped")
        util.write_text(young, "another build fetches now")
        os.utime(old, (1, 1))
        with mock.patch.object(unlock, "authorized_line", return_value="pub"), mock.patch.object(subprocess, "Popen") as ssh:
            session = ssh.return_value.__enter__.return_value
            session.stdout.readline.side_effect = [b"ready\n", b"new.img.xz\n", b"0" * 64 + b"\n", b"100\n"]
            session.stdout.read.side_effect = [b"half", OSError("No space left on device")]
            with self.assertRaises(OSError):
                armbian_build.image(self.host, dest)
        self.assertEqual([f for f in os.listdir(self.d) if ".img.xz" in f], ["opi.img.xz.bb.part"])

    def test_no_matching_sum_keeps_the_builders_copy(self):
        self.builder()
        path = self.cfg["builder_dir"] + "/output/images/x_rockpi-e_trixie-crypt_min.img.xz"
        dest = self.d + "/opi.img.xz"
        for case in ("missing", "empty", "wrong"):
            with self.subTest(case=case), mock.patch.dict(os.environ, SUM=case):
                util.write_text(dest, "previous")
                with self.assertRaisesRegex(util.KiwiError, "nothing to compare" if case != "wrong" else "SHA-256"):
                    armbian_build.image(self.host, dest)
                self.assertEqual(util.read_text(dest), "previous")
                self.assertEqual(util.read_text(path), luks.one_time_key(self.host))
                self.assertEqual(os.path.exists(path + ".sha"), case != "missing")

    def test_a_fresh_board_has_a_key_to_prove_before_adoption(self):
        from kiwiserver import cli
        self.builder()
        key = "ecdsa-sha2-nistp256 " + "A" * 140
        with mock.patch.dict(os.environ, IMAGE_KEY=key), mock.patch.object(util, "say") as say:
            armbian_build.image(self.host, self.d + "/opi.img.xz")
        say.assert_any_call("opi: building its encrypted disk image on lime (minutes)")
        self.assertIn(key, cli._running_keys(self.host))
        self.assertFalse(luks._met(self.host))
        self.assertIn("HostKey /etc/kiwi-server/", armbian_build.customize(self.host))
        with mock.patch.dict(os.environ, IMAGE_KEY=key.replace("A", "B"), SUM="wrong"), self.assertRaises(util.KiwiError):
            armbian_build.image(self.host, self.d + "/opi.img.xz")
        self.assertIn(key, cli._running_keys(self.host))

    def test_a_board_whose_sshd_does_not_yet_read_drop_ins(self):
        overlay = self.d + "/tmp/overlay"
        os.makedirs(overlay + "/kiwi-setup")
        keygen = next(s for s in armbian_build.PREPARE.splitlines() if s.startswith("ssh-keygen "))
        subprocess.run(shlex.split(keygen.replace("userpatches/overlay", overlay)), check=True)
        config = self.d + "/etc/ssh/sshd_config"
        util.write_text(config, "# Armbian\nPort 22\n")
        custom = armbian_build.customize(self.host)
        put = custom[custom.index("install -d /etc/kiwi-server"):custom.index("\nKEYS\n") + 6]
        subprocess.run(["bash", "-ec", put.replace("/etc/", self.d + "/etc/").replace("/tmp/overlay", overlay)], check=True)
        key = self.d + "/etc/kiwi-server/setup_host_key"
        self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
        self.assertEqual(util.read_bytes(key), util.read_bytes(overlay + "/kiwi-setup/host"))
        self.assertIn("Include ", util.read_text(config))
        if shutil.which("sshd"):
            out = subprocess.check_output(["sshd", "-T", "-f", config], text=True, stderr=subprocess.PIPE)
            self.assertIn("hostkey " + key, out)

    def test_nothing_on_the_builder_is_deleted(self):
        """Its folder can hold images of other people, and names and times do not tell whose one is (a review, 28 Dec 2026)."""
        self.builder()
        folder = self.cfg["builder_dir"] + "/output/images"
        other = folder + "/older_rockpi-e_trixie-crypt_min.img.xz"
        for path in (other, other + ".sha"):
            util.write_text(path, "keep")
        armbian_build.image(self.host, self.d + "/opi.img.xz")
        self.assertEqual(util.read_text(self.d + "/opi.img.xz"), luks.one_time_key(self.host))
        self.assertEqual(os.stat(self.d + "/opi.img.xz").st_mode & 0o777, 0o600)
        self.assertEqual([util.read_text(p) for p in (other, other + ".sha")], ["keep"] * 2)
        self.assertEqual(len(os.listdir(folder)), 4)

    def test_builds_reuse_the_folder_but_each_gets_its_own_password_and_image(self):
        self.builder()
        w = self.cfg["builder_dir"]
        self.cfg["builder_dir"] += "/"        # docker inspect gives the folder without it
        os.makedirs(w + "/cache")
        util.write_text(w + "/cache/kernel", "kept")
        dest = self.d + "/board.img.xz"
        with mock.patch.object(os, "replace", wraps=os.replace) as replace:
            for h in (self.host, self.other):
                armbian_build.image(h, dest)
                self.assertEqual(util.read_text(dest), luks.one_time_key(h))
                self.assertEqual([f for f in os.listdir(self.d) if f.endswith((".dir", ".pass"))], ["kiwi-armbian-build.dir"])
        parts = [call.args[0] for call in replace.call_args_list if call.args[1] == dest]
        self.assertEqual(len(set(parts)), 2)
        self.assertEqual(util.read_text(self.d + "/mounts").splitlines(), [w, w])
        self.assertEqual(util.read_text(w + "/cache/kernel"), "kept")

    def test_a_cut_during_upload_and_a_build_with_no_image_leave_the_old_image_alone(self):
        self.builder()
        dest = self.d + "/board.img.xz"
        armbian_build.image(self.host, dest)
        first = util.read_bytes(dest)
        for flag in ("cut", "no-image"):
            util.write_text(self.d + "/" + flag, "")
            with self.subTest(flag=flag), self.assertRaises(util.KiwiError):
                armbian_build.image(self.other, dest)
            os.unlink(self.d + "/" + flag)
            self.assertEqual(util.read_bytes(dest), first)
            self.assertEqual([f for f in os.listdir(self.d) if f.endswith((".dir", ".pass"))], ["kiwi-armbian-build.dir"])
        armbian_build.image(self.other, dest)
        self.assertEqual(util.read_text(dest), luks.one_time_key(self.other))

    def test_a_build_still_running_after_a_cut_refuses_a_second_controller(self):
        self.builder()
        pause = self.d + "/pause"
        util.write_text(pause, "")
        # Cut the controller off without giving its finally a chance. The builder is still compiling.
        controller = """
import os, sys
sys.path.insert(0, os.path.abspath('../lib'))
from kiwiserver import config, unlock
from kiwiserver.targets.armbian import build as armbian_build
unlock.authorized_line = lambda h: 'key'
d = os.environ['HOME']
h = config.Fleet(d + '/fleet.yaml', {'hosts': {'opi': {'target': 'armbian', 'armbian': %r}}}).hosts['opi']
armbian_build.image(h, d + '/opi.img.xz')
""" % self.cfg

        def wait_for(done):
            for _ in range(250):
                if done():
                    return
                time.sleep(.02)
            self.fail("the builder did not reach the next step")
        p = subprocess.Popen([sys.executable, "-c", controller], stderr=subprocess.PIPE)
        try:
            wait_for(lambda: os.path.exists(self.d + "/running"))
            dest = self.d + "/pear.img.xz"
            for cut in (False, True):
                if cut:
                    p.kill()
                    p.wait()
                with self.assertRaisesRegex(util.KiwiError, "build .*already running on lime"):
                    armbian_build.image(self.other, dest)
            self.assertEqual(len(util.read_text(self.d + "/mounts").splitlines()), 1)
            self.assertFalse(luks.one_time_key(self.other))
            self.assertIn("for opi", util.read_text(self.d + "/build/userpatches/customize-image.sh"))
        finally:
            p.stderr.close()      # the builder cannot write its log back either
            os.unlink(pause)
            if p.poll() is None:
                p.kill()
                p.wait()
        wait_for(lambda: not any(f.endswith((".dir", ".pass")) and f != "kiwi-armbian-build.dir" for f in os.listdir(self.d)))
        armbian_build.image(self.other, dest)
        self.assertEqual(util.read_text(dest), luks.one_time_key(self.other))

    def build(self, line, rc=0, channel=2, shown=None):
        # A device whose permissions changed, and the builder's docker: only the build runs, in the test folder.
        util.write_text(self.d + "/node", "", 0o600)
        util.write_text(self.d + "/cleanup", "")
        util.write_text(self.d + "/find", '#!/bin/sh\n[ ! -f pass ] || echo "0 0 660 $PWD/node"\n', 0o755)
        util.write_text(self.d + "/mountpoint", "#!/bin/sh\nexit 0\n", 0o755)
        util.write_text(self.d + "/docker", """#!/bin/bash
case $1 in
    run) mkdir -p userpatches ;;
    inspect) pwd ;;
    exec)
        shift 2
        if [[ $1 == bash ]]; then exec "$@"; fi
        if [[ $1 == -e ]]; then cat >/dev/null
        elif [[ $2 == sh ]]; then cat > pass
        else echo "$*" >> cleanup; fi ;;
esac
""", 0o755)
        self.cfg["builder_dir"] = self.d
        util.write_text(self.d + "/compile.sh", """#!/bin/bash
[[ $CRYPTROOT_PASSPHRASE == once && $1 == build && $2 == BOARD=rockpi-e ]] || exit 2
trap 'echo stopped >> cleanup; exit 1' TERM
echo starting
# A child of compile.sh: stopping only the parent would leave it running.
(
    trap 'echo child stopped >> cleanup; exit 1' TERM
    echo "$MESSAGE" >&"$CHANNEL"
    sleep 2
    echo continued >> cleanup
    echo continued
)
exit "$RESULT"
""", 0o755)

        def ssh(builder, command):
            script = self.prepare = shlex.split(command)[-1]
            script = script.replace("/tmp/dev", self.d + "/dev").replace("cd /armbian", "cd " + self.d).replace("/secret/pass", self.d + "/pass")
            return ["bash", "-c", 'cd "$HOME"; bash -c "$1" 2>log; echo $? > status; exit "$(cat status)"', "ssh", script]

        with mock.patch.object(armbian_build.Builder, "run", ssh), mock.patch.dict(os.environ, HOME=self.d,
                PATH=self.d + ":" + os.environ["PATH"], MESSAGE=line, RESULT=str(rc), CHANNEL=str(channel)), \
                mock.patch("kiwiserver.unlock.authorized_line", return_value="key"), mock.patch("kiwiserver.luks.install_key", return_value="once"), \
                self.assertRaises(util.KiwiError) as err:
            armbian_build.image(self.host, self.d + "/opi.img.xz")
        self.fetch = "no encrypted disk image" in str(err.exception)
        log = util.read_text(self.d + "/log")
        self.assertIn("starting", log)
        self.assertIn(shown or line.replace("once", "********"), log)
        self.assertNotIn("once", log)
        self.assertFalse(os.path.exists(self.d + "/pass"))
        return str(err.exception), log

    def test_build_messages_keep_the_warning_without_the_one_time_password(self):
        error, log = self.build("warning: CRYPTROOT_PASSPHRASE=once (once)", rc=1)
        self.assertIn("Armbian's build failed", error)
        self.assertIn("warning: CRYPTROOT_PASSPHRASE=******** (********)", log)

    def test_build_masks_a_password_even_with_a_colour_change_in_it(self):
        self.build("warning: on\033[0mce (once)", rc=1, shown="warning: ******** (********)")

    def test_a_kernel_miss_stops_the_build_and_gives_the_devices_back(self):
        coloured = "[ warn ] " + MISS.replace("kernel-", "\033[33mkernel-").replace(" ]", "\033[0m ]")
        for channel, line in ((1, MISS), (2, coloured)):
            with self.subTest(line=line):
                error, log = self.build(line, channel=channel)
                self.assertNotIn("continued", log)
                self.assertFalse(self.fetch)
                cleanup = util.read_text(self.d + "/cleanup")
                self.assertNotIn("continued", cleanup)
                before, restored, after = cleanup.partition("chown")
                self.assertTrue(restored)
                self.assertIn("stopped", before.splitlines())
                self.assertIn("child stopped", before.splitlines())
                self.assertIn("rm -f", after)
                for word in ("Armbian", "Build version", "older", "Build kernel", "hours"):
                    self.assertIn(word, error)
                self.assertTrue(error.startswith("opi: Armbian has no kernel ready"), error)
                self.assertTrue(error.endswith("."), error)
                self.assertNotIn(". ", error)            # one sentence

    def test_only_a_kernel_miss_stops_it(self):
        for line in (MISS.replace("/kernel-", "/u-boot-"), MISS.replace("is not available", "is available")):
            error, log = self.build(line)
            self.assertIn("continued", log)
            self.assertTrue(self.fetch, error)

    def test_the_chosen_commit_and_permission_to_build_the_kernel(self):
        self.cfg.update(build_ref="ab" * 20, kernel_build=True)
        error, log = self.build(MISS)
        self.assertIn("ref=" + self.cfg["build_ref"], self.prepare)
        self.assertIn('fetch -q --depth 1 origin "$KIWI_REF"', self.prepare)
        # (the builder's device nodes keep their groups: no package of the container may run its own rules for them first)
        self.assertLess(self.prepare.index("ln -sf /dev/null /etc/tmpfiles.d/static-nodes-permissions.conf"), self.prepare.index("apt-get install"))
        self.assertIn("checkout -q FETCH_HEAD", self.prepare)
        self.assertIn("continued", log)
        self.assertTrue(self.fetch, error)

    def test_release_tries_only_its_first_parents_and_says_which_worked(self):
        env = dict(os.environ, HOME=self.d, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
                   GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org",
                   PATH=self.d + ":" + os.environ["PATH"], KIWI_DEV=self.d, MISS=MISS)
        up = self.d + "/up"
        os.mkdir(up)

        def git(*args):
            return subprocess.check_output(["git", "-C", up, *args], env=env, text=True).strip()

        git("init", "-q", "-b", "v26.11")
        git("config", "uploadpack.allowReachableSHA1InWant", "true")
        commits = []
        for n in range(4):
            util.write_text(up + "/compile.sh", """#!/bin/bash
[[ $CRYPTROOT_PASSPHRASE == password ]] || exit 3
echo @N@ >> tries
if (( @N@ > READY )); then echo "$MISS"; sleep 3; exit 2; fi
exit "$RESULT"
""".replace("@N@", str(n)), 0o755)
            git("add", "compile.sh")
            git("commit", "-qm", str(n))
            commits.append(git("rev-parse", "HEAD"))
        git("branch", "main", commits[0])
        git("branch", "v26.08", commits[0])
        util.write_text(self.d + "/mountpoint", "#!/bin/sh\nexit 0\n", 0o755)
        util.write_text(self.d + "/setpriv", '#!/bin/sh\nshift 4\nexec "$@"\n', 0o755)
        util.write_text(self.d + "/docker", '#!/bin/sh\nshift 2\nexec "$@"\n', 0o755)

        def build(ref, ready, result=0, kernel="no"):
            d = tempfile.mkdtemp(dir=self.d)
            os.mkdir(d + "/secret")
            util.write_text(d + "/secret/pass", "password")
            prepare = armbian_build.PREPARE % {"dir": d, "ref": ref, "c": "c", "image": "i"}
            checkout = prepare[prepare.index("[ -d .git ]"):prepare.index("# The new board")]
            checkout = checkout.replace("https://github.com/armbian/build", "file://" + up)
            build = armbian_build.BUILD % {"c": "c", "args": "BOARD=x", "kernel_build": kernel}
            script = 'set -eu\nas() { "$@"; }\n' + checkout + build
            script = script.replace("/secret/", d + "/secret/").replace("cd /armbian", "cd " + d).replace("/tmp/dev", d + "/dev")
            r = subprocess.run(["bash", "-c", script], cwd=d, capture_output=True, timeout=20, text=True,
                               env=dict(env, KIWI_REF=ref, READY=str(ready), RESULT=str(result)))
            self.assertFalse(os.path.exists(d + "/secret/pass"), r.stderr)
            self.assertNotIn("password", r.stdout + r.stderr)
            return r.returncode, util.read_text(d + "/tries").splitlines(), r.stdout + r.stderr

        status, tries, log = build("release", 1)
        self.assertEqual((status, tries), (0, ["3", "2", "1"]), log)
        self.assertIn(commits[1], log)
        self.assertIn("v26.11", log)
        self.assertEqual(build("release", -1)[:2], (42, ["3", "2", "1", "0"]))
        self.assertEqual(build("release", 2, result=9)[:2], (9, ["3", "2"]))
        self.assertEqual(build(commits[3], 1)[:2], (42, ["3"]))
        self.assertEqual(build("v26.11", 1)[:2], (42, ["3"]))
        self.assertEqual(build("release", 3, kernel="yes")[:2], (0, ["3"]))
        git("tag", "v26.11", commits[0])    # A tag with the same name must not win over the release branch.
        self.assertEqual(build("release", 1)[:2], (0, ["3", "2", "1"]))

    def test_a_full_commit_id_is_checked_out(self):
        """PREPARE's own git lines, run against a repository of three commits: a full commit id that no branch or tag names
        is fetched shallow and checked out, in a new folder and in one that has main already (github.com answers a fetch by
        a full id, as uploadpack.allowReachableSHA1InWant does here)."""
        env = dict(os.environ, HOME=self.d, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
                   GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org")

        def git(*args, cwd=None):
            return subprocess.run(["git", "-C", cwd or up, *args], env=env, check=True, capture_output=True, text=True).stdout.strip()
        up = self.d + "/build.git"
        os.makedirs(up)
        git("init", "-q", "-b", "main")
        for n in (1, 2, 3):
            util.write_text(up + "/compile.sh", "echo %d\n" % n)
            git("add", "compile.sh")
            git("commit", "-q", "-m", str(n))
        git("config", "uploadpack.allowReachableSHA1InWant", "true")
        older = git("rev-parse", "HEAD~1")
        for name, commit in (("v25.11", "HEAD~2"), ("v26.08", "HEAD"), ("v26.11", "HEAD~1"), ("v26.11-next", "HEAD"), ("v3", "HEAD")):
            git("branch", name, commit)
        script = armbian_build.PREPARE % {"dir": "w", "ref": "x", "c": "c", "image": "i"}
        lines = script.split("\n[ -d .git ]", 1)[1].split("\nas mkdir", 1)[0]
        run = "set -eu\nas() { \"$@\"; }\n[ -d .git ]" + lines.replace("https://github.com/armbian/build", "file://" + up) + "\n"
        for folder, ref in (("new", older), ("had-main", "main"), ("had-main", older), ("had-main", "release"), ("newest", "release")):
            os.makedirs(self.d + "/" + folder, exist_ok=True)
            r = subprocess.run(["bash", "-c", run], cwd=self.d + "/" + folder, env=dict(env, KIWI_REF=ref), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            built = "v26.11" if ref == "release" else ref       # (the newest release branch, no other name)
            self.assertIn("builds from %s of" % built, r.stdout)
            self.assertEqual(git("rev-parse", "HEAD", cwd=self.d + "/" + folder), git("rev-parse", built), (folder, ref))
            self.assertEqual(git("rev-list", "--count", "HEAD", cwd=self.d + "/" + folder), "1")        # (shallow: one commit)
        self.assertEqual(util.read_text(self.d + "/had-main/compile.sh"), "echo 2\n")

    def test_another_failure_keeps_its_status_and_log(self):
        for rc in (17, armbian_build.KERNEL_MISSING):       # even the code the wrapper uses for a missing kernel
            error, _log = self.build("some other error", rc)
            if rc == 17:
                self.assertEqual(int(util.read_text(self.d + "/status")), rc)
            self.assertIn("Armbian's build failed", error)
            self.assertFalse(self.fetch)
