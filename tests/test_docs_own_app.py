"""The examples of docs/own-apps.md (an app that renders as it is written there) and docs/fleet.md (a network that holds)."""
import json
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


class FleetPage(unittest.TestCase):
    def test_the_example_is_a_network_without_mistakes(self):
        with open(os.path.join(ROOT, "docs", "fleet.md"), encoding="utf-8") as f:
            text = re.search(r"```yaml\n(.*?)```", f.read(), re.S).group(1)
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, ".ssh"))
            with open(os.path.join(tmp, ".ssh", "id_ed25519.pub"), "w", encoding="utf-8") as f:
                f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBgWIKNJ11c5GiqQNDFfmeEqlz0z4L5KtnKkTpjbAguB me\n")
            with open(os.path.join(tmp, "fleet.yaml"), "w", encoding="utf-8") as f:
                f.write(text)
            # (no way out: the example's exit is Riseup, whose server a test never asks)
            env = dict(os.environ, HOME=tmp, KIWI_SERVER_HOME=ROOT, PYTHONPATH=os.path.join(ROOT, "lib"), https_proxy="http://127.0.0.1:9", no_proxy="")
            r = subprocess.run([sys.executable, "-m", "kiwiserver", "validate", "fleet.yaml", "--porcelain"], cwd=tmp, env=env, capture_output=True, text=True)
            self.assertTrue(r.stdout.strip(), r.stderr)
            said = json.loads(r.stdout)
            # papaya joins the VPN later
            self.assertEqual([e for e in said["errors"] if not e.startswith("riseup: ")], [])
            self.assertEqual([s.split(":")[0] for s in said["steps"]], ["papaya"], said)
            os.makedirs(os.path.join(tmp, "secrets"), exist_ok=True)          # it joined: its config is found by its name, and nothing is left to do
            with open(os.path.join(tmp, "secrets", "papaya.home.conf"), "w", encoding="utf-8") as f:
                f.write("[Interface]\nPrivateKey = Y2hlY2stcHJpdmF0ZS1rZXktbm90LXJlYWwtMDAwMDAwMDAwMDA=\nAddress = 10.8.0.25/24\nDNS = 10.8.0.1\n\n[Peer]\n"
                        "PublicKey = Y2hlY2stc2VydmVyLXB1YmxpYy1rZXktbm90LXJlYWwtMDAwMDA=\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n")
            r = subprocess.run([sys.executable, "-m", "kiwiserver", "validate", "fleet.yaml", "papaya", "--porcelain"], cwd=tmp, env=env, capture_output=True, text=True)
            said = json.loads(r.stdout)
            self.assertEqual((said["steps"], [e for e in said["errors"] if not e.startswith("riseup: ")]), ([], []))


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
