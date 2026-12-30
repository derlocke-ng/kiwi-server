"""Whether the disk's key opens a disk, asked of the slow key derivation only when the key or the
disk's LUKS header changed (luks.HEADSUM, known_opens, keep_opens; unlock.LIST_SCRIPT and
ADD_KEY_SCRIPT). The scripts run for real against stand-ins of cryptsetup, findmnt, lsblk and clevis."""
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import luks, unlock  # noqa: E402


class TestOpens(unittest.TestCase):
    def setUp(self):
        self.d = self.enterContext(tempfile.TemporaryDirectory())
        os.makedirs(self.d + "/bin")
        os.makedirs(self.d + "/dev")
        os.makedirs(self.d + "/fleet/secrets/luks")
        for dev in ("a", "b"):
            open(self.d + "/dev/" + dev, "w").close()
        with open(self.d + "/header-b", "w") as f:
            f.write("LUKS header information\nVersion: 2\nEpoch: 7\n")
        stubs = {
            # the key derivation: each question counted; the key "right" opens b only
            "cryptsetup": 'case "$1" in\n  luksDump) [ "$2" = %(d)s/dev/b ] && cat %(d)s/header-b || echo "header of $2" ;;\n'
                          '  open) echo x >> %(d)s/asked; k=; for a; do case $a in --key-file=*) k=${a#--key-file=} ;; esac; done\n'
                          '        [ "$(cat "$k")" = right ] && [ "${*: -1}" = %(d)s/dev/b ] ;;\n  *) exit 1 ;;\nesac\n',
            # (its system is on b; a is somebody else's, and nobody asks it: test_own_disk.py)
            "findmnt": '[ "${*: -1}" = / ] && echo /dev/mapper/root\n',
            "lsblk": 'printf "/dev/mapper/root crypt\\n%(d)s/dev/b part\\n"\n',
            "clevis": 'echo "1: sss \'{\\"t\\":1,\\"pins\\":{\\"tang\\":[{\\"url\\":\\"http://ring:7500\\"}]}}\'"\n',
        }
        for name, body in stubs.items():
            with open(self.d + "/bin/" + name, "w") as f:
                f.write("#!/bin/bash\n" + body % {"d": self.d})
            os.chmod(self.d + "/bin/" + name, 0o755)
        fleet = types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.d, "fleet", p))
        self.host = types.SimpleNamespace(name="quince", fleet=fleet)

    def run_script(self, script, key):
        script = script.replace("/run/kiwi-luks", self.d + "/kiwi-luks")
        data = "%s\n%s\n" % (key, luks.known_opens(self.host, key))
        r = subprocess.run(["bash", "-c", script], input=data, text=True, capture_output=True,
                           env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"]))
        luks.keep_opens(self.host, key, r.stdout)
        return r.stdout

    def asked(self):
        p = self.d + "/asked"
        if not os.path.exists(p):
            return 0
        with open(p) as f:
            n = len(f.readlines())
        os.remove(p)
        return n

    def test_the_key_is_asked_again_only_when_key_or_header_changed(self):
        out = self.run_script(unlock.LIST_SCRIPT, "right")
        self.assertTrue(out.startswith("device %s/dev/b\nheader " % self.d), out)
        self.assertIn("1: sss", out)
        self.assertEqual(self.asked(), 1)                           # b, and never a
        out = self.run_script(unlock.LIST_SCRIPT, "right")
        self.assertTrue(out.startswith("device %s/dev/b\n" % self.d), out)
        self.assertEqual(self.asked(), 0)                           # the same key, the same header: not asked
        self.assertIn("1: sss", out)                                # and what is bound still read
        out = self.run_script(unlock.ADD_KEY_SCRIPT, "right")       # on CoreOS before the listing: the same answer
        self.assertTrue(out.startswith("already %s/dev/b" % self.d), out)
        self.assertEqual(self.asked(), 0)
        with open(self.d + "/header-b", "a") as f:                  # a binding or a key changed: the header too
            f.write("Epoch: 8\n")
        self.run_script(unlock.LIST_SCRIPT, "right")
        self.assertEqual(self.asked(), 1)
        self.run_script(unlock.LIST_SCRIPT, "right")
        self.assertEqual(self.asked(), 0)
        out = self.run_script(unlock.LIST_SCRIPT, "wrong")          # another key: asked, and it opens nothing
        self.assertEqual((out.strip(), self.asked()), ("none", 1))
        self.assertEqual(luks.known_opens(self.host, "wrong"), "")
        self.assertTrue(luks.known_opens(self.host, "right").startswith(self.d + "/dev/b "))   # the right one's answer stays
        with open(luks.opens_path(self.host)) as f:
            self.assertNotIn("right", f.read())                     # a sum of the key, never the key


# what cryptsetup 2.7 says on stdout when a key slot needs more memory than the machine has free (backlog 464, 25 Dec 2026)
WARNING = "Warning: keyslot operation could fail as it requires more than available memory."


class TestLowMemory(unittest.TestCase):
    """A machine low on memory: cryptsetup's warning comes on stdout, inside `clevis luks pass` (Clevis checks the key with
    `cryptsetup open --test-passphrase` and lets its stdout through) and from luksAddKey. The binding's key is "share";
    the disk takes a new key only when it is given that one."""
    def setUp(self):
        self.d = self.enterContext(tempfile.TemporaryDirectory())
        os.makedirs(self.d + "/bin")
        open(self.d + "/disk", "w").close()
        with open(self.d + "/keys", "w") as f:
            f.write("share\n")
        stubs = {
            "cryptsetup": 'k=; for a; do case $a in --key-file=*) k=${a#--key-file=} ;; esac; done\n'
                          'is() { [ "$(wc -l < "$k")" = 0 ] && grep -qxF -- "$(cat "$k")" %(d)s/keys; }      # (the whole file is the key)\n'
                          'case "$1" in\n  luksDump) cat %(d)s/keys ;;\n'
                          '  open) is && [ "$FAIL" != open ] ;;\n'
                          '  luksAddKey) echo "%(w)s"; is || { echo "No key available with this passphrase." >&2; exit 2; }\n'
                          '              cat "${*: -1}" >> %(d)s/keys; echo >> %(d)s/keys; [ "$FAIL" != add ] ;;\n  *) exit 1 ;;\nesac\n',
            "findmnt": '[ "${*: -1}" = / ] && echo /dev/mapper/root\n',
            "lsblk": 'printf "/dev/mapper/root crypt\\n%(d)s/disk part\\n"\n',
            "clevis": 'case "$2" in\n  list) echo "1: sss \'{\\"t\\":1,\\"pins\\":{\\"tang\\":[{\\"url\\":\\"http://ring:7500\\"}]}}\'" ;;\n'
                      '  pass) echo "%(w)s"; printf share ;;\nesac\n',
        }
        for name, body in stubs.items():
            with open(self.d + "/bin/" + name, "w") as f:
                f.write("#!/bin/bash\n" + body % {"d": self.d, "w": WARNING})
            os.chmod(self.d + "/bin/" + name, 0o755)

    def add(self, fail=""):
        return subprocess.run(["bash", "-c", unlock.ADD_KEY_SCRIPT.replace("/run/kiwi-luks", self.d + "/kiwi-luks")], input="console\n\n",
                              text=True, capture_output=True, env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"], FAIL=fail))

    def test_no_console_key_is_promised_until_both_add_and_open_succeed(self):
        for fail in ("add", "open"):
            with self.subTest(fail=fail):
                with open(self.d + "/keys", "w") as f:
                    f.write("share\n")
                r = self.add(fail)
                self.assertEqual((r.returncode, r.stdout), (1, ""), r.stderr)
                with open(self.d + "/keys") as f:
                    self.assertEqual(f.read(), "share\nconsole\n")  # the write was reached in both cases

    def test_the_warning_is_no_part_of_the_key_and_no_answer(self):
        r = self.add()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.split()[:2], ["added", self.d + "/disk"], r.stdout)     # what unlock.py reads first
        with open(self.d + "/keys") as f:
            self.assertEqual(f.read().split(), ["share", "console"])                    # the one typed at its console opens it now

    def test_every_script_that_keeps_the_bindings_key_drops_the_warning(self):
        lib = os.path.dirname(os.path.abspath(unlock.__file__))
        for name in ("unlock.py", "targets/coreos/slots.py", "machineagent.py", "clientagent.py", "selfunlock.py"):
            with open(os.path.join(lib, name)) as f:
                lines = f.read().splitlines()
            for n, ln in enumerate(lines):
                if "clevis luks pass" not in ln or ln.lstrip().startswith("#") or re.search(r"(^|[^0-9])>/dev/null", ln.split("clevis luks pass", 1)[1].split("|")[0]):
                    continue                    # (only whether it opens: the key is thrown away)
                self.assertTrue(any("tail -n 1" in x or "##*$'\\n'" in x for x in lines[n:n + 2]),
                                "%s:%d keeps cryptsetup's warning in the key: %s" % (name, n + 1, ln.strip()))


if __name__ == "__main__":
    unittest.main()
