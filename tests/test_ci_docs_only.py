"""A pull request that changes only documentation runs the documentation's tests and no more (ci.yml): which pull
request that is (tools/ci-docs-only.sh), and which tests those are (tests/run-parallel.py: DOCS_TESTS, --docs)."""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "tools", "ci-docs-only.sh")


def runner():
    spec = importlib.util.spec_from_file_location("run_parallel", os.path.join(HERE, "run-parallel.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(shutil.which("bash") and shutil.which("awk"), "bash and awk needed")
class WhichPullRequest(unittest.TestCase):
    def says(self, *paths):
        r = subprocess.run(["bash", SCRIPT, "--paths"], input="".join(p + "\n" for p in paths), capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout.strip()

    def test_documentation_is_docs_and_the_top_levels_markdown(self):
        self.assertEqual(self.says("docs/using.md"), "true")
        self.assertEqual(self.says("docs/design/names.md", "docs/images/network.svg", "docs/kiwi-docs.yml", "README.md", "CHANGELOG.md"), "true")
        self.assertEqual(self.says("docs/a page.md"), "true")

    def test_anything_else_beside_it_runs_everything(self):
        for other in ("lib/kiwiserver/web.py", "tests/test_docs_commands.py", ".github/workflows/ci.yml", "kiwi.manifest",
                      "modules/cloud/README.md",          # a module's own page is the module: vendor.sh --check reads it
                      "docsx/using.md", "docs", "gui/kiwi-server-gui", "tools/apps-page.py"):
            self.assertEqual(self.says("docs/using.md", other), "false", other)
            self.assertEqual(self.says(other), "false", other)

    def test_nothing_known_runs_everything(self):
        self.assertEqual(self.says(), "false")                      # no file at all: not what was asked
        # GitHub does not answer (no such repository, and no network in the tests): everything, never "only documentation"
        env = dict(os.environ, PR="1", GITHUB_REPOSITORY="example/none", GH_TOKEN="x", GH_HOST="127.0.0.1:9",
                   https_proxy="http://127.0.0.1:9", http_proxy="http://127.0.0.1:9")
        r = subprocess.run(["bash", SCRIPT], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "false"), r.stderr)


class WhichTests(unittest.TestCase):
    def test_every_name_in_the_list_is_a_test_that_exists(self):
        """A test that was renamed would leave a name here that chooses nothing, and the test itself unnamed."""
        for name in runner().DOCS_TESTS:
            module, _, rest = name.partition(".")
            files = [f for f in os.listdir(HERE) if f.startswith(module) and f.endswith(".py")]
            self.assertTrue(files, name)
            if rest:
                with open(os.path.join(HERE, module + ".py"), encoding="utf-8") as fh:
                    src = fh.read()
                for part, kind in zip(rest.rstrip(".").split("."), ("class", "def")):
                    self.assertRegex(src, r"(?m)^\s*%s %s\b" % (kind, re.escape(part)), name)

    def test_every_test_is_in_exactly_one_part(self):
        """What CI runs in parts, each on a computer of its own, is the whole suite: no test twice, none left out, and about the
        same work in each."""
        run = runner()
        names = ["test_%03d" % i for i in range(300)]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(run, "TIMES", os.path.join(tmp, "times.json")):
            for known in (None, {"test_007": 500, "test_100": 170, "test_101": 90, "gone": 900}):
                if known:
                    with open(run.TIMES, "w") as fh:
                        json.dump(known, fh)
                hands = run.dealt(names, 12)
                self.assertEqual(sorted(sum(hands, [])), names)
                parts = [sum(hands[run.part("%d/3" % k)[0]::3], []) for k in (1, 2, 3)]
                self.assertEqual(sorted(sum(parts, [])), names)
                if not known:
                    self.assertEqual({len(p) for p in parts}, {100})
            alone = next(h for h in hands if "test_007" in h)
            self.assertEqual(alone, ["test_007"])               # (the longest one gets a process of its own)

    def test_a_part_that_does_not_exist_is_refused(self):
        run = runner()
        self.assertEqual((run.part(""), run.part(None), run.part("3/3")), ((0, 1), (0, 1), (2, 3)))
        for wrong in ("0/3", "4/3"):
            with self.assertRaises(SystemExit):
                run.part(wrong)

    def test_dash_k_chooses_as_unittest_does(self):
        rp = runner()
        found = ["test_a.T.test_look_here", "test_a.T.test_other", "test_b.U.test_looks"]
        self.assertEqual(rp.chosen(["-v", "-k", "look"], found), (["-v"], [found[0], found[2]]))
        self.assertEqual(rp.chosen(["-klook_here", "-k", "U.*"], found), ([], [found[0]]))       # (a pattern with * is the whole id)
        self.assertEqual(rp.chosen(["-k", "*U.*", "-f"], found), (["-f"], [found[2]]))
        self.assertEqual(rp.chosen(["-v"], found), (["-v"], found))


if __name__ == "__main__":
    unittest.main()
