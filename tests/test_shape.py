"""The shape of the control node's folder (shape.py): a mark the release that changes the folder raises, so that the own
update's guard never starts a release on a folder it cannot read (the review of 22 Dec 2026)."""
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import VERSION, control, shape  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class TestShape(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.d, ignore_errors=True))

    def test_the_folder_carries_the_shape_of_the_release_that_wrote_it(self):
        self.assertEqual(shape.read(self.d), 0)                             # written before there was a mark
        self.assertEqual(shape.keep(self.d), (0, shape.SHAPE))
        self.assertEqual(shape.read(self.d), shape.SHAPE)
        ino = os.stat(os.path.join(self.d, shape.MARK)).st_ino
        self.assertEqual(shape.keep(self.d), (shape.SHAPE, shape.SHAPE))    # as it is: not written again
        self.assertEqual(os.stat(os.path.join(self.d, shape.MARK)).st_ino, ino)
        self.assertEqual(shape.parse("%d %s\n" % (shape.SHAPE, VERSION)), (shape.SHAPE, VERSION))
        with open(os.path.join(self.d, shape.MARK)) as f:                   # and which release that was
            self.assertEqual(shape.parse(f.read()), (shape.SHAPE, VERSION))
        with open(os.path.join(self.d, shape.MARK), "w") as f:              # a newer release was here
            f.write("%d 99.1.0\n" % (shape.SHAPE + 1))
        self.assertEqual(shape.keep(self.d), (shape.SHAPE + 1, shape.SHAPE + 1))    # never lowered
        self.assertEqual(shape.read(self.d), shape.SHAPE + 1)
        with open(os.path.join(self.d, shape.MARK), "w") as f:
            f.write("not a number\n")
        self.assertEqual(shape.read(self.d), 0)
        for text, got in (("", (0, "")), ("3", (3, "")), ("3 2.500.0\n", (3, "2.500.0")), ("3 x; rm\n", (3, "")), ("-1 2.5.0", (0, ""))):
            self.assertEqual(shape.parse(text), got, text)

    def test_what_the_guard_did_is_said_once(self):
        """Each of its lines with its own word: the Audit log and the machine's chip said "went back" also when
        nothing went back (the review of 22 Dec 2026)."""
        from test_kiwiserver import web_module
        self.assertEqual(shape.said(self.d), ("", ""))
        for word, result in (("back", "went back"), ("unread", "cannot go back"), ("gone", "no earlier image")):
            with open(os.path.join(self.d, shape.SAID), "w") as f:
                f.write("%s the control page does not answer:\n and more (x:2.1.0)\n" % word)
            node = types.SimpleNamespace(dir=self.d, audit=mock.Mock())
            with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "mango"}):
                control.Control._say_guard(node)
                control.Control._say_guard(node)
            node.audit.assert_called_once_with("control", "update", hosts=["mango"], result=result,
                                               error="the control page does not answer: and more (x:2.1.0)")
            with self.subTest(result):
                chip = web_module().machine_chips({"phase": "applied"}, [{"what": "update", "result": result}])
                self.assertEqual([(c["text"], c["level"]) for c in chip], [("last apply: " + result, "bad")])

    def test_the_control_node_and_its_guard_use_it(self):
        with open(os.path.join(ROOT, "lib", "kiwiserver", "control.py")) as f:
            text = f.read()
        self.assertIn("shapemod.keep(self.dir)", text)
        self.assertIn("self._say_guard()", text)
        from kiwiserver import cli
        self.assertIn("'%s'" % cli.OWN_READS, cli.OWN_NOTED)      # asked of the image before
        self.assertEqual(subprocess.run([sys.executable, "-c", cli.OWN_READS], capture_output=True, text=True,
                                        env=dict(os.environ, PYTHONPATH=os.path.join(ROOT, "lib"))).stdout, "%d\n" % shape.SHAPE)
        self.assertEqual({w for w in shape.GUARD}, set(re.findall(r"^ +say (\w+) \"", cli.OWN_GUARD, re.M)))
        self.assertIn("control/%s" % shape.MARK, cli.OWN_GUARD)
        self.assertIn("control/%s" % shape.SAID, cli.OWN_GUARD)


if __name__ == "__main__":
    unittest.main()
