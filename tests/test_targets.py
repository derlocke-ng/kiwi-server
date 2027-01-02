"""The operating systems are folders (lib/kiwiserver/targets/NAME, backlog 667): each says what it can do, all in the same
words, and nobody else in kiwi-server compares their names. What they produce is frozen in tests/test_target_golden.py.
Run: python3 -m unittest tests.test_targets
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest

from kiwi_test import checkout as setUpModule  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import addflow, config, form, luks, setup, targets, util  # noqa: E402

FOLDER = os.path.join(ROOT, "lib", "kiwiserver", "targets")
# what a fact may say, where it is one of a few words (targets/__init__.py explains them)
WORDS = {"MEDIA": ("ignition", "preseed", "board", "live"), "ADOPT": ("ssh", "starter", ""), "BOOT": ("initramfs-tools", "dracut", ""),
         "UPDATES": ("apt", "zincati", "rpm-ostree", "image"), "FIREWALL": ("nftables", "firewalld"), "RUNTIME": ("packages", "image")}
NAMES = "debian|coreos|ucore|armbian|coreos-ram"
# a name compared or looked up in a list: target == "debian", target in ("coreos", …), .get("target") != "armbian"
COMPARED = re.compile(r"""(==|!=)\s*["'](%s)["']|["'](%s)["']\s*(==|!=)|\bin\s*\(\s*["'](%s)["']""" % (NAMES, NAMES, NAMES))
# the same words with another meaning
OTHER = {("addflow.py", 'if form == "debian":'),           # Add's form for a machine that runs Debian (its key, not a system)
         ("web.py", 'elif form == "debian":'),
         ("web.py", 'if w["form"] == "debian":'),
         ("kiwi-server-gui", 'v["name"] = name = v["name"].strip().lower() or ("" if form == "debian" else self.free_name(form))'),
         ("kiwi-server-gui", 'if form == "debian":'),
         ("kiwi-server-gui", 'after.asks = "host-key-new" if form == "debian" else ""'),
         ("kiwi-server-gui", 'on_name=names.append if form == "debian" else None):'),
         ("form.py", 'TARGETS = {s.NAME: s.LABEL for s in sorted(systems.every(), key=lambda s: s.NAME != "ucore")}')}      # which one is listed first


class TestTheFolders(unittest.TestCase):
    def test_every_folder_is_a_system_with_every_fact(self):
        folders = sorted(n for n in os.listdir(FOLDER) if os.path.isfile(os.path.join(FOLDER, n, "__init__.py")))
        self.assertEqual(folders, sorted(s.NAME.replace("-", "_") for s in targets.every()))
        for s in targets.every():
            self.assertEqual(s.__name__.rsplit(".", 1)[1], s.NAME.replace("-", "_"))
            for fact, none in vars(targets.NONE).items():
                self.assertTrue(hasattr(s, fact), "%s does not say %s" % (s.NAME, fact))
                got = getattr(s, fact)
                self.assertEqual(callable(got), callable(none), "%s: %s" % (s.NAME, fact))
                if not callable(none):
                    self.assertIs(type(got), type(none), "%s: %s" % (s.NAME, fact))
                self.assertIn(fact.replace("_files", "_files(").replace("os_updates", "os_updates("), targets.__doc__.replace("(cfg)", "()") + "(")
            for fact, words in WORDS.items():
                self.assertIn(getattr(s, fact), words, "%s: %s" % (s.NAME, fact))
            self.assertIn(s.LIKE, [""] + [x.NAME for x in targets.every()])
            self.assertIn(s.BLOCK, config.DEFAULTS)
        orders = [s.ORDER for s in targets.every()]
        self.assertEqual(orders, sorted(set(orders)))

    def test_a_folder_loads_nothing_of_kiwi_server(self):
        """The settings (config.py) read the systems first: one that loaded unlock.py from its __init__.py would close a circle."""
        code = ("import sys; sys.path.insert(0, %r); import kiwiserver; had = set(sys.modules); from kiwiserver import targets; targets.every(); "
                "print(sorted(m for m in set(sys.modules) - had if m.startswith('kiwiserver.') and not m.startswith('kiwiserver.targets')))"
                % os.path.join(ROOT, "lib"))
        self.assertEqual(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.strip(), "[]")

    def test_an_unknown_name_can_do_nothing(self):
        for name in ("", None, "windows", 7):
            s = targets.get(name)
            self.assertIs(s, targets.NONE)
            self.assertFalse(s.MEDIA or s.INSTALLS or s.BOOT or s.UPDATES or s.IN_RAM or s.encrypted({}) or s.one_time_password({}))
            self.assertEqual((targets.window_files(types.SimpleNamespace(target=name)), targets.os_updates(types.SimpleNamespace(target=name))),
                             ([], ("", [])))

    def test_the_lists_come_from_the_folders(self):
        self.assertEqual(list(config.TARGETS), ["coreos", "ucore", "debian", "armbian", "coreos-ram"])
        self.assertEqual(list(form.TARGETS), ["ucore", "coreos", "debian", "armbian", "coreos-ram"])
        for name, _label in addflow.OS_CHOICES:
            self.assertTrue(targets.get(name).INSTALLS, name)

    def test_the_installer_ships_the_folders(self):
        """install.sh (an install, the Flatpak) and the control image copy lib/kiwiserver whole, folders included."""
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r'cp -r "\$SRC/lib/kiwiserver"')
        with open(os.path.join(ROOT, "container", "Containerfile.control"), encoding="utf-8") as f:
            self.assertIn("COPY lib /opt/kiwi-server/lib\n", f.read())


class TestWhatTheSettingsSayOfADisk(unittest.TestCase):
    """Faults found while the systems became folders (backlog 709, 29 Dec 2026)."""

    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory())

    def host(self, **block):
        path = os.path.join(self.dir, "fleet.yaml")
        util.write_text(path, json.dumps({"defaults": {"role": "bare", "domain": "home", "disk": "/dev/sda", "debian": {"passphrase": "of the Debian ones"},
                                                       "admin": {"user": "core", "password": "x"}}, "hosts": {"quince": block}}))
        return config.Fleet.load(path).hosts["quince"]

    def test_boot_ssh_is_on_for_an_encrypted_disk_alone(self):
        for system in ("coreos", "ucore"):
            self.assertIs(self.host(target=system).cfg["unlock"]["ssh"], True, system)
            plain = self.host(target=system, encryption=False)
            self.assertIs(plain.cfg["unlock"]["ssh"], False, system)
            self.assertIs(self.host(target=system, encryption=False, unlock={"ssh": True, "rings": ["tang"]}).cfg["unlock"]["ssh"], True, system)
            self.assertIs(self.host(target=system, encryption=False, unlock={"ssh": True}).cfg["unlock"]["ssh"], True, system)
            # encryption turned off in the settings, the disk in the machine still opens with its LUKS password: its way in stays
            util.write_text(luks.key_file(plain), "k", 0o600)
            self.assertIs(self.host(target=system, encryption=False).cfg["unlock"]["ssh"], True, system)
            os.remove(luks.key_file(plain))

    def test_debians_luks_password_is_no_other_systems(self):
        for system in ("coreos", "ucore", "coreos-ram"):
            self.assertEqual(luks.current_key(self.host(target=system)), "", system)
        self.assertEqual(luks.current_key(self.host(target="debian", debian={"encrypt": True})), "of the Debian ones")
        self.assertEqual(luks.current_key(self.host(target="armbian", armbian={"board": "odroidm1", "passphrase": "the board's"})), "the board's")

    def test_the_first_machine_gets_the_second_tang_server_where_its_disk_is_encrypted(self):
        def rings(first, **defaults):
            node = {"role": "node", "network": {"address": "192.0.2.10/24"}, "node": {"tang": {"rings": {"home": "x"}}}}
            out = dict(setup.second_tang({"defaults": defaults, "hosts": {"quince": dict(node, **first), "fig": {}}}, "fig"))
            return out.get("quince", {}).get("rings")
        for first in ({"target": "debian", "debian": {"encrypt": True}}, {"target": "debian", "debian": {"partitioning": "crypto"}},
                      {"target": "ucore"}, {"target": "armbian", "armbian": {"encrypt": True}}):
            self.assertEqual(rings(first), ["house"], first)
        for first in ({"target": "debian"}, {"target": "debian", "debian": {"partitioning": "lvm"}}, {"target": "ucore", "encryption": False},
                      {"target": "armbian"}):
            self.assertIsNone(rings(first), first)
        self.assertEqual(rings({}, target="debian", debian={"encrypt": True}), ["house"])       # (said once for all machines)
        self.assertIsNone(rings({}, target="debian"))


class TestNobodyComparesNames(unittest.TestCase):
    def test_the_rest_asks_the_system(self):
        found = []
        lib = os.path.join(ROOT, "lib", "kiwiserver")
        for path in [os.path.join(lib, n) for n in sorted(os.listdir(lib)) if n.endswith(".py")] + [os.path.join(ROOT, "gui", "kiwi-server-gui")]:
            with open(path, encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    code = line.split("  #")[0]
                    if COMPARED.search(code) and (os.path.basename(path), code.strip()) not in OTHER:
                        found.append("%s:%d: %s" % (os.path.relpath(path, ROOT), i, code.strip()[:120]))
        self.assertEqual(found, [], "ask targets.get(...) what the system can do, or give its folder a new fact")


if __name__ == "__main__":
    unittest.main()
