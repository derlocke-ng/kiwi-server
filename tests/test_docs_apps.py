"""Pages and pictures that a tool writes are what it writes: docs/apps.md (every module, with the words the app picker uses; tools/apps-page.py)
and the pictures of docs/examples.md (tools/example-pictures.py)."""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AppsPage(unittest.TestCase):
    def test_up_to_date(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "apps-page.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_example_pictures(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "example-pictures.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
