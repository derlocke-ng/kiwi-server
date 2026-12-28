"""A board's build on its builder: run the shell on both sides of docker exec, with a compile.sh that says what Armbian said."""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import config, form, logins, luks, remote, unlock, util  # noqa: E402
from kiwiserver.targets import armbian_build  # noqa: E402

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

    def test_build_settings(self):
        self.assertEqual(self.cfg["build_ref"], "main")
        self.assertIs(self.cfg.get("kernel_build"), False)
        for ref in ("main", "release/26.11", "v26.11.1-rc1", "ab01" * 10):
            self.cfg["build_ref"] = ref
            self.assertEqual(self.host.validate(None), [], ref)
        for ref in ("", "a b", "-f", "main:other", "x;id", "HEAD~2", "main..next", "x/.git", "a//b", "abc1234", 123, True):
            self.cfg["build_ref"] = ref
            self.assertIn("armbian.build_ref", " ".join(self.host.validate(None)), ref)
        self.cfg.update(build_ref="main", kernel_build="false")
        self.assertIn("armbian.kernel_build", " ".join(self.host.validate(None)))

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

    def test_a_finished_or_failed_build_changes_nothing_for_the_card_in_the_board(self):
        h, old = self.host, " by hand "
        self.cfg["passphrase"] = old
        uploaded = []

        def ssh(builder, script, stream=False):
            if stream:
                return status, ""
            if "ls -t" in script:
                return 0, "new.img.xz"
            return 0, ""

        def put(argv, input, **kw):
            uploaded.append(input)
            return subprocess.CompletedProcess(argv, 0)
        for status in (1, 0):
            with mock.patch.object(armbian_build, "_ssh", ssh), mock.patch.object(subprocess, "run", put), \
                    mock.patch.object(unlock, "authorized_line", return_value="pub"), mock.patch.object(subprocess, "Popen") as fetch:
                fetch.return_value.stdout.read.side_effect = [b"image", b""]
                fetch.return_value.wait.return_value = 0
                dest = self.d + "/opi.img.xz"
                if status:
                    with self.assertRaisesRegex(util.KiwiError, "build failed"):
                        armbian_build.image(h, dest)
                else:
                    self.assertEqual(armbian_build.image(h, dest), dest)
            once = luks.one_time_key(h)
            self.assertEqual(uploaded[-1], once.encode())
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
        fields = {f["path"][1]: f["label"] for f in dict(form.BASE_GROUPS)["Armbian"]}
        for key in ("build_ref", "kernel_build"):
            self.assertIn(fields[key], section)
            self.assertIn("`armbian.%s`" % key, guide)

    def test_two_builds_on_one_builder_each_get_their_own_password_and_image(self):
        # A local builder. Its docker remembers the mount and the password per container. compile.sh stands for an image
        # by putting the password in it. A second build runs between the first one's upload and its compile.sh.
        self.cfg["builder_dir"] = self.d + "/build"
        other = config.Fleet(self.d + "/fleet.yaml", {"hosts": {"pear": {"target": "armbian", "armbian": self.cfg}}}).hosts["pear"]
        util.write_text(self.d + "/docker", """#!/bin/bash
set -eu
case "$1" in
    info|stop) ;;
    run)
        for arg; do
            [[ $arg == *:/armbian ]] && w=${arg%:/armbian}
            if [[ $arg == --name ]]; then name=yes; elif [[ ${name:-} == yes ]]; then c=$arg; name=no; fi
        done
        echo "$w" > "$HOME/$c.dir"
        mkdir -p "$w/userpatches" "$w/output/images" ;;
    inspect)
        if [[ $2 != -f ]]; then test -f "$HOME/$2.dir"
        elif [[ $3 == *Source* ]]; then cat "$HOME/$4.dir"; else echo true; fi ;;
    exec)
        shift
        if [[ $1 == -i ]]; then
            [[ $2 == -e ]] || cat > "$HOME/$2.pass"
        elif [[ $2 == bash ]]; then
            w=$(cat "$HOME/$1.dir")
            cat "$HOME/$1.pass" > "$w/output/images/x_rockpi-e_trixie-crypt_min.img.xz"
        fi ;;
esac
""", 0o755)
        real = armbian_build._ssh
        work = []

        def ssh(builder, script, stream=False):
            if stream and not work:
                work.append("pear")
                armbian_build.image(other, self.d + "/pear.img.xz")
            return real(builder, script, stream=stream)
        with mock.patch.dict(os.environ, HOME=self.d, PATH=self.d + ":" + os.environ["PATH"], KIWI_DEV=self.d), \
                mock.patch.object(armbian_build.Builder, "run", lambda b, cmd: ["bash", "-c", cmd]), \
                mock.patch.object(armbian_build, "_ssh", ssh), mock.patch.object(unlock, "authorized_line", return_value="key"):
            armbian_build.image(self.host, self.d + "/opi.img.xz")
        for h in (self.host, other):
            self.assertEqual(util.read_text(self.d + "/" + h.name + ".img.xz"), luks.one_time_key(h))
        self.assertEqual(len({util.read_text(self.d + "/" + n) for n in os.listdir(self.d) if n.endswith(".dir")}), 2)

    def build(self, line, rc=0, channel=2, shown=None):
        # A device whose permissions changed, and the builder's docker: only the build runs, in the test folder.
        util.write_text(self.d + "/node", "", 0o600)
        util.write_text(self.d + "/cleanup", "")
        util.write_text(self.d + "/find", '#!/bin/sh\necho "0 0 660 $PWD/node"\n', 0o755)
        util.write_text(self.d + "/mountpoint", "#!/bin/sh\nexit 0\n", 0o755)
        util.write_text(self.d + "/docker", """#!/bin/bash
shift 2
if [[ $1 == bash ]]; then exec "$@"; fi
echo "$*" >> cleanup
""", 0o755)
        util.write_text(self.d + "/pass", "once", 0o600)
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
        run = subprocess.run
        self.fetch = False

        def ssh(builder, script, stream=False):
            if not stream:
                if "ls -t" in script:
                    self.fetch = True
                elif not script.startswith("docker stop"):
                    self.prepare = script
                return 0, ""
            script = script.replace("/tmp/dev", self.d + "/dev").replace("cd /armbian", "cd " + self.d).replace("/secret/pass", self.d + "/pass")
            env = dict(os.environ, PATH=self.d + ":" + os.environ["PATH"], MESSAGE=line, RESULT=str(rc), CHANNEL=str(channel))
            self.result = run(["bash", "-s"], input=script, cwd=self.d, env=env, text=True, capture_output=True, timeout=10)
            return self.result.returncode, ""

        with mock.patch.object(armbian_build, "_ssh", ssh), mock.patch.object(subprocess, "run", return_value=mock.Mock(returncode=0)), \
                mock.patch("kiwiserver.unlock.authorized_line", return_value="key"), mock.patch("kiwiserver.luks.install_key", return_value="once"), \
                self.assertRaises(util.KiwiError) as err:
            armbian_build.image(self.host, self.d + "/opi.img.xz")
        log = self.result.stdout + self.result.stderr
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
        self.assertIn("checkout -q FETCH_HEAD", self.prepare)
        self.assertIn("continued", log)
        self.assertTrue(self.fetch, error)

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
        script = armbian_build.PREPARE % {"dir": "w", "ref": "x", "c": "c", "image": "i"}
        lines = [x for x in script.split("cd /armbian\n", 1)[1].splitlines() if x.startswith(("[ -d .git ]", "as git"))]
        self.assertEqual(len(lines), 3, lines)
        run = "set -eu\nas() { \"$@\"; }\n" + "\n".join(lines).replace("https://github.com/armbian/build", "file://" + up) + "\n"
        for folder, ref in (("new", older), ("had-main", "main"), ("had-main", older)):
            os.makedirs(self.d + "/" + folder, exist_ok=True)
            r = subprocess.run(["bash", "-c", run], cwd=self.d + "/" + folder, env=dict(env, KIWI_REF=ref), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(git("rev-parse", "HEAD", cwd=self.d + "/" + folder), git("rev-parse", ref), (folder, ref))
            self.assertEqual(git("rev-list", "--count", "HEAD", cwd=self.d + "/" + folder), "1")        # (shallow: one commit)
        self.assertEqual(util.read_text(self.d + "/had-main/compile.sh"), "echo 2\n")

    def test_another_failure_keeps_its_status_and_log(self):
        for rc in (17, armbian_build.KERNEL_MISSING):       # even the code the wrapper uses for a missing kernel
            error, _log = self.build("some other error", rc)
            if rc == 17:
                self.assertEqual(self.result.returncode, rc)
            self.assertIn("Armbian's build failed", error)
            self.assertFalse(self.fetch)
