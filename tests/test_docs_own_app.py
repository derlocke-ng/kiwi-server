"""docs/own-apps.md: its example is an app that renders as it is written there."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class OwnApp(unittest.TestCase):
    def test_the_guides_example_passes_the_check_of_a_new_source(self):
        with open(os.path.join(ROOT, "docs", "own-apps.md"), encoding="utf-8") as f:
            page = f.read()
        compose, module = re.findall(r"```yaml\n(.*?)```", page, re.S)
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, HOME=tmp, TMPDIR=tmp, KIWI_SERVER_HOME=ROOT, KIWI_MODULES=ROOT, PYTHONPATH=os.path.join(ROOT, "lib"))
            subprocess.run([sys.executable, "-m", "kiwiserver", "sources", "new", "my-modules"], cwd=tmp, env=env, check=True, capture_output=True)
            mine = os.path.join(tmp, "my-modules", "modules", "intranet")
            os.mkdir(mine)
            for name, text in (("docker-compose.yml.j2", compose), ("module.yaml", module)):
                with open(os.path.join(mine, name), "w", encoding="utf-8") as f:
                    f.write(text)
            r = subprocess.run([sys.executable, "tools/check-modules.py"], cwd=os.path.join(tmp, "my-modules"), env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("Intranet", yaml.safe_load(module)["module"]["title"])
            self.assertIn("ok    intranet", r.stdout)
            # rendered by hand too: its name, its folder and its backup are in what a machine gets
            out = subprocess.run([sys.executable, "-c", RENDER], cwd=os.path.join(tmp, "my-modules"), env=env, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            for part in ("server_name intranet.papaya.home", "kn-intranet/pages:/usr/share/nginx/html:ro,z"):
                self.assertIn(part, out.stdout)


# the check throws its bundle away: the same machine, kept and read
RENDER = r'''
import glob, os, runpy, shutil, sys
sys.argv = ["tools/check-modules.py", "intranet"]
shutil.rmtree = lambda p, **k: print(*(open(f, errors="replace").read() for f in glob.glob(os.path.join(p, "*.bundle", "**", "*"), recursive=True)
                                       if os.path.isfile(f)), sep="\n")
try:
    runpy.run_path("tools/check-modules.py", run_name="__main__")
except SystemExit as e:
    sys.exit(e.code)
'''

if __name__ == "__main__":
    unittest.main()
