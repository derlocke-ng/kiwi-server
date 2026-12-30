"""Run the image's Ethernet helper with sysfs and ip standing in for the board."""
import os
import sys
import shutil
import subprocess
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import config, util  # noqa: E402
from kiwiserver.targets.armbian import build, image  # noqa: E402


class BoardMac(unittest.TestCase):
    rule = "/etc/udev/rules.d/70-kiwi-mac.rules"
    program = "/etc/kiwi-server/wired-mac"
    hook = "/etc/initramfs-tools/hooks/kiwi-mac"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        board = {"target": "armbian", "admin": {"password": "pw"}, "armbian": {"board": "orangepi4-lts"}}
        self.f = config.Fleet(self.d + "/fleet.yaml", {"hosts": {"fig": board, "pear": board}})
        self.seed = b"one-network-secret-for-this-test"
        util.write_bytes(self.f.resolve_path("secrets/seed"), self.seed)
        util.write_text(self.d + "/ip", '#!/bin/sh\necho "$@"\n', 0o755)

    def mac(self, host="fig", card="ethernet0", dev="eth0", port=0, kind=1, wireless=False, physical=True, link=1):
        tree = image.files(self.f.hosts[host], "")
        script, mode = tree[self.program]
        self.assertEqual(mode, 0o755)
        self.assertNotIn(self.seed.decode(), script)
        path = "/devices/" + card + "/net/" + dev
        root = self.d + "/sys" + path
        if physical:
            os.makedirs(root + "/device", exist_ok=True)
        if wireless:
            os.makedirs(root + "/wireless", exist_ok=True)
        for name, value in (("dev_port", port), ("type", link), ("addr_assign_type", kind)):
            util.write_text(root + "/" + name, str(value) + "\n")
        env = dict(os.environ, DEVPATH=path, PATH=self.d + ":" + os.environ["PATH"])
        r = subprocess.run(["sh", "-c", script.replace("/sys", self.d + "/sys"), "mac", dev],
                           env=env, capture_output=True, text=True)
        if not r.stdout:
            return ""
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split()[:-1], ["link", "set", "dev", dev, "address"])
        mac = r.stdout.split()[-1]
        self.assertRegex(mac, r"^[0-9a-f][26ae](:[0-9a-f]{2}){5}$")
        return mac

    def test_stable_per_machine_and_physical_port_before_or_after_rename(self):
        first = self.mac()
        self.assertTrue(first)
        self.assertEqual(first, self.mac(dev="end0"))
        self.assertEqual(first, self.mac())
        others = [self.mac("pear"), self.mac(card="ethernet1"), self.mac(port=1)]
        util.write_bytes(self.f.resolve_path("secrets/seed"), b"another-network-secret-for-the-test")
        self.assertEqual(len(set([first, self.mac()] + others)), 5)

    def test_only_random_wired_hardware(self):
        for kind in (0, 2, 3, "unknown"):
            self.assertEqual(self.mac(kind=kind), "")
        self.assertEqual(self.mac(dev="wlan0", wireless=True), "")
        self.assertEqual(self.mac(dev="eth3", wireless=True), "")
        self.assertEqual(self.mac(dev="eth4", physical=False), "")
        self.assertEqual(self.mac(dev="eth5", link=32), "")
        self.assertEqual(self.mac(dev="usb0"), "")

    def test_same_rule_and_program_in_both_stages(self):
        h = self.f.hosts["fig"]
        tree = image.files(h, "")
        h.cfg["armbian"].update(builder="lime", encrypt=True)
        custom = build.customize(h)
        for path in (self.program, self.rule, self.hook):
            self.assertIn(tree[path][0], custom)
            self.assertIn(path, custom)
        rule = tree[self.rule][0]
        self.assertIn("DHCP", rule)
        self.assertIn(self.program, rule)
        self.assertIn('ACTION=="add"', rule)
        if shutil.which("udevadm") and int(subprocess.check_output(["udevadm", "--version"])) >= 254:
            util.write_text(self.d + self.rule, rule)
            subprocess.run(["udevadm", "verify", self.d + self.rule], check=True)
        hook = tree[self.hook][0]
        copy = """copy_file() { echo "$2"; }
copy_exec() { basename "$1"; }"""
        # (a board has ip; the container the tests run in at GitHub has none: setUp's)
        r = subprocess.run(["sh", "-c", hook.replace(". /usr/share/initramfs-tools/hook-functions", copy)],
                           capture_output=True, check=True, text=True, env=dict(os.environ, PATH=os.environ["PATH"] + ":" + self.d))
        self.assertCountEqual(r.stdout.splitlines(), [self.program, self.rule, "sha256sum", "ip"])
        self.assertLess(custom.index(self.hook), custom.index("update-initramfs -u -k all"))
        self.assertEqual(tree[self.hook][1], 0o755)
        subprocess.run(["bash", "-n"], input=custom, text=True, check=True)
