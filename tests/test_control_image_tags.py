"""Which tags the control image gets (tools/control-image-tags.sh): a release's two names, :VERSION (which a control node's
unit names) and :MAJOR, hold a release's code only (the outside review of 20 Dec 2026, R1: every merge pushed them again),
and are always one image: the weekly build pushed :MAJOR alone, a second image of the release (22 Dec 2026)."""
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "tools", "control-image-tags.sh")


@unittest.skipUnless(shutil.which("git"), "git not installed")
class TestTags(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t)
        self.git("init", "-q", "-b", "main")
        self.commit("VERSION=2.413.0\n", "one")

    def git(self, *a):
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@t")
        return subprocess.run(["git", "-C", self.t] + list(a), check=True, capture_output=True, text=True, env=env).stdout

    def commit(self, manifest, what):
        for name, text in (("kiwi.manifest", manifest), ("code", what)):
            with open(os.path.join(self.t, name), "w") as f:
                f.write(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", what)

    def tags(self, event="push"):
        r = subprocess.run(["bash", SCRIPT], cwd=self.t, capture_output=True, text=True, env=dict(os.environ, EVENT=event, IMAGE="i"))
        self.assertEqual(r.returncode, 0, r.stderr)
        got = dict(x.split("=", 1) for x in r.stdout.splitlines())
        self.assertEqual(got["revision"], self.git("rev-parse", "HEAD").strip())
        return got["tags"]

    def test_a_merge_that_is_no_release_leaves_the_release_alone(self):
        self.commit("VERSION=2.413.0\n", "a fix")
        self.assertEqual(self.tags(), "i:main")

    def test_a_release_as_it_is_merged(self):
        self.git("checkout", "-q", "-b", "release")
        self.commit("VERSION=2.414.0\n", "2.414.0")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "release")
        self.assertEqual(self.tags(), "i:2.414.0,i:2,i:main")
        self.commit("VERSION=2.414.0\n", "the next fix")
        self.assertEqual(self.tags(), "i:main")

    def test_the_weekly_run_and_by_hand(self):
        self.assertEqual(self.tags("schedule"), "i:2.413.0,i:2")               # the release anew: both of its names, one image
        self.assertEqual(self.tags("workflow_dispatch"), "i:main")
        self.assertEqual(self.tags("pull_request"), "i:main")                   # (built, not pushed)

    def test_the_first_commit_there_is(self):
        self.assertEqual(self.tags(), "i:main")


if __name__ == "__main__":
    unittest.main()
