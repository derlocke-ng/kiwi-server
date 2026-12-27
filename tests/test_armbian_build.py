"""A board's build on its builder: run the shell on both sides of docker exec, with a compile.sh that says what Armbian said."""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import config, form, luks, remote, util  # noqa: E402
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

    def test_a_password_in_the_settings_of_a_built_board_is_said_to_open_nothing(self):
        """armbian.passphrase beside a builder (backlog 579): the image is made with the one-time LUKS password all the same,
        and the first apply does not replace it. It is said; what opens the disk is not changed by it."""
        def said(**armbian):
            self.cfg.update(dict({"builder": "lime", "passphrase": None}, **armbian))
            self.host.warnings.clear()
            self.assertEqual(self.host.validate(None), [])
            return [w for w in self.host.warnings if "armbian.passphrase" in w]
        typed = "a made-up password"
        warned = said(passphrase=typed)
        self.assertEqual(len(warned), 1, self.host.warnings)
        self.assertIn("secrets/luks/opi.once", warned[0])
        self.assertNotIn(typed, warned[0])
        self.assertFalse(luks.uses_one_time_key(self.host))
        self.assertEqual(said(), [])
        self.assertEqual(said(builder=None, passphrase=typed), [])          # an image made by hand: it is the disk's
        self.assertEqual(luks.current_key(self.host), typed)

    def test_a_new_volume_key_can_be_asked_for_as_on_debian(self):
        for value, wanted in ((None, False), (False, False), (True, True)):
            fleet = config.Fleet(self.d + "/fleet.yaml", {"hosts": {"opi": {
                "target": "armbian", "admin": {"password": "pw"},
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

    def build(self, line, rc=0, channel=2):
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
                else:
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
        self.assertIn(line, log)
        self.assertNotIn("once", log)
        self.assertFalse(os.path.exists(self.d + "/pass"))
        return str(err.exception), log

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
