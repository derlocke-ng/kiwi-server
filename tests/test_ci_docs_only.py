"""A pull request that changes only documentation, or the version's number on tested code, runs the documentation's tests and
no more (ci.yml): which pull request that is (tools/ci-docs-only.sh), and which tests those are (tests/run-parallel.py: DOCS_TESTS, --docs)."""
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


RELEASE = ("CHANGELOG.md", "kiwi.manifest", "lib/kiwiserver/__init__.py")
NUMBER = ("-VERSION=2.0.9", "+VERSION=2.1.0", '-VERSION = "2.0.9"', '+VERSION = "2.1.0"')


def runner():
    spec = importlib.util.spec_from_file_location("run_parallel", os.path.join(HERE, "run-parallel.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(shutil.which("bash") and shutil.which("awk"), "bash and awk needed")
class WhichPullRequest(unittest.TestCase):
    def says(self, *paths, patch=()):
        lines = ["F " + p for p in paths] + ["P " + p for p in patch]
        r = subprocess.run(["bash", SCRIPT, "--files"], input="".join(x + "\n" for x in lines), capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout.strip()

    def test_documentation_is_docs_and_the_top_levels_markdown(self):
        self.assertEqual(self.says("docs/using.md"), "docs")
        self.assertEqual(self.says("docs/design/names.md", "docs/images/network.svg", "docs/kiwi-docs.yml", "README.md", "CHANGELOG.md"), "docs")
        self.assertEqual(self.says("docs/a page.md"), "docs")

    def test_anything_else_beside_it_runs_everything(self):
        for other in ("lib/kiwiserver/web.py", "tests/test_docs_commands.py", ".github/workflows/ci.yml",
                      "modules/cloud/README.md",          # a module's own page is the module: vendor.sh --check reads it
                      "docsx/using.md", "docs", "gui/kiwi-server-gui", "tools/apps-page.py", "lib/kiwimodules/__init__.py"):
            self.assertEqual(self.says("docs/using.md", other), "code", other)
            self.assertEqual(self.says(other), "code", other)
            self.assertEqual(self.says(*RELEASE, other, patch=NUMBER), "code", other)

    def test_a_release_changes_the_versions_number_and_nothing_else(self):
        self.assertEqual(self.says(*RELEASE, patch=NUMBER), "version")
        for more in ("+import os", "-", '+VERSION = "2.1.0"; import os', "+VERSION=$(id)", "+  VERSION=2.1.0", "-?"):
            self.assertEqual(self.says(*RELEASE, patch=NUMBER + (more,)), "code", more)

    def test_nothing_known_runs_everything(self):
        self.assertEqual(self.says(), "code")                       # no file at all: not what was asked
        # GitHub does not answer (no such repository, and no network in the tests): everything, never "only documentation"
        env = dict(os.environ, PR="1", GITHUB_REPOSITORY="example/none", GITHUB_SHA="0" * 40, GH_TOKEN="x", GH_HOST="127.0.0.1:9",
                   https_proxy="http://127.0.0.1:9", http_proxy="http://127.0.0.1:9")
        r = subprocess.run(["bash", SCRIPT], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "false"), r.stderr)


# gh, answering from $ANSWERS: {part of the address: its answer, as the -q of the call would leave it}
GH = """#!/usr/bin/env python3
import json, os, sys
asked = next(a for a in sys.argv[2:] if a.startswith("repos/"))
for part, answer in json.loads(os.environ["ANSWERS"]).items():
    if asked.endswith(part):
        print(answer)
        sys.exit(0)
sys.exit(1)
"""


@unittest.skipUnless(shutil.which("bash") and shutil.which("awk"), "bash and awk needed")
class ARelease(unittest.TestCase):
    """A pull request that changes the version's number: the short round only on code that had every test."""
    def says(self, **more):
        answers = {"/pulls/7": "2.1.0", "/pulls/7/files": "\n".join(["F " + p for p in RELEASE] + ["P " + p for p in NUMBER]),
                   "/commits/merge": "main", "/commits/main": "before last", "/compare/before...last": "0",
                   "head_sha=last&status=success": "11", "/runs/11/jobs?per_page=100": "true"}
        answers.update(more.pop("answers", {}))
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "gh"), "w") as fh:
                fh.write(GH)
            os.chmod(os.path.join(tmp, "gh"), 0o755)
            env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"], PR="7", GITHUB_REPOSITORY="o/r", GITHUB_SHA="merge", GH_TOKEN="x",
                       ANSWERS=json.dumps({k: v for k, v in answers.items() if v is not None}))
            r = subprocess.run(["bash", SCRIPT], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout.strip()

    def test_the_change_before_it_had_every_test(self):
        self.assertEqual(self.says(), "true")

    def test_main_itself_had_every_test(self):
        self.assertEqual(self.says(answers={"head_sha=main&status=success": "12", "/runs/12/jobs?per_page=100": "true",
                                            "head_sha=last&status=success": ""}), "true")

    def test_two_changes_that_met_on_main_get_every_test(self):
        self.assertEqual(self.says(answers={"/compare/before...last": "3"}), "false")

    def test_a_short_round_before_it_is_no_test(self):
        self.assertEqual(self.says(answers={"/runs/11/jobs?per_page=100": "false"}), "false")
        self.assertEqual(self.says(answers={"/runs/11/jobs?per_page=100": "false", "head_sha=last&status=success": "11\n13",
                                            "/runs/13/jobs?per_page=100": "true"}), "true")

    def test_no_answer_or_the_label_runs_everything(self):
        for gone in ("/pulls/7", "/pulls/7/files", "/commits/merge", "/commits/main", "/compare/before...last",
                     "head_sha=last&status=success", "/runs/11/jobs?per_page=100"):
            self.assertEqual(self.says(answers={gone: None}), "false", gone)
        self.assertEqual(self.says(answers={"/pulls/7": "2.1.0\nfull-ci"}), "false")
        self.assertEqual(self.says(answers={"/pulls/7": "2.1.0 [full ci]"}), "false")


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


class ActionsOfOthers(unittest.TestCase):
    def test_each_is_one_commit(self):
        """A tag can be moved to other code by whoever owns it; these programs see what publishes our releases."""
        folder = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                for used in re.findall(r"(?m)^\s*(?:- )?uses: *([^\s#]+)", f.read()):
                    with self.subTest(workflow=name, uses=used):
                        self.assertTrue(used.startswith("./") or re.search(r"@[0-9a-f]{40}$", used), "not a commit: tools of others stand as a commit, "
                                        "with the version beside it")


if __name__ == "__main__":
    unittest.main()
