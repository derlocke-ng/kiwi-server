"""The script that moves sshd's port (sshport._SCRIPT), run with stand-ins for what it calls: an apply that changes nothing
neither builds the SELinux policy anew nor reloads sshd (found on a master of the test network, 22 Dec 2026: 16 s of
`semodule -i` at every apply, and what the master forwards stalled at its end)."""
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))
from kiwiserver import sshport  # noqa: E402

STAND_INS = {
    "sshd": 'echo "sshd $*" >> "$LOG"',
    "getenforce": "echo Enforcing",
    "nft": 'echo "nft $*" >> "$LOG"; [ "$1" != list ]',
    "systemctl": 'echo "systemctl $*" >> "$LOG"; [ "$1" != is-active ] || [ "$3" = sshd.service ]',
    "semodule": 'echo "semodule $*" >> "$LOG"; case $1 in -l) cat "$D/mods" 2>/dev/null;; -i) echo kiwi-ssh-port >> "$D/mods";; '
                '-r) : > "$D/mods";; esac',
    "ss": '[ ! -f "$D/listening" ] || echo "LISTEN 0 128 0.0.0.0:41022"',
}


class ScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        for sub in ("bin", "etc/selinux", "etc/ssh/sshd_config.d"):
            os.makedirs(os.path.join(self.d, sub))
        for name, body in STAND_INS.items():
            path = os.path.join(self.d, "bin", name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(path, 0o755)
        self.conf = os.path.join(self.d, "etc/ssh/sshd_config.d/30-kiwi-port.conf")
        self.cil = os.path.join(self.d, "etc/selinux/kiwi-ssh-port.cil")

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def read(path):
        with open(path) as f:
            return f.read()

    def run_it(self, port=41022, keep22=False):
        """(installs of the policy module, reloads of sshd) of one run."""
        script = (sshport._SCRIPT % {"port": port, "keep22": 1 if keep22 else 0, "conf": self.conf}).replace(
            "/etc/selinux/", self.d + "/etc/selinux/")
        log = os.path.join(self.d, "log")
        with open(log, "w"):
            pass
        env = dict(os.environ, PATH="%s/bin:%s" % (self.d, os.environ["PATH"]), LOG=log, D=self.d)
        r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        said = self.read(log).splitlines()
        return sum(x.startswith("semodule -i") for x in said), sum(x.startswith("systemctl reload") for x in said)

    def listening(self, yes=True):
        path = os.path.join(self.d, "listening")
        if yes:
            with open(path, "w"):
                pass
        else:
            os.remove(path)

    def back(self, came):
        """What the look before going back to 22 says, for a login sshd sees on port `came`; and the reloads."""
        proc = os.path.join(self.d, "proc")
        os.makedirs(proc, exist_ok=True)
        # (its shell is a process this test does not know before: every one leads to the login's)
        script = (sshport._BACK % {"conf": self.conf, "proc": proc}).replace("p=$$", "p=40")
        for pid, up, env in (("40", "39", b"PATH=/bin\0"), ("39", "38", b"HOME=/root\0"),
                             ("38", "1", b"A=b\0SSH_CONNECTION=10.8.0.9 40022 10.8.0.5 %d\0C=d\0" % came)):
            os.makedirs(os.path.join(proc, pid), exist_ok=True)
            with open(os.path.join(proc, pid, "environ"), "wb") as f:
                f.write(env)
            with open(os.path.join(proc, pid, "status"), "w") as f:
                f.write("Name:\tsh\nPid:\t%s\nPPid:\t%s\n" % (pid, up))
        log = os.path.join(self.d, "log")
        with open(log, "w"):
            pass
        env = dict(os.environ, PATH="%s/bin:%s" % (self.d, os.environ["PATH"]), LOG=log, D=self.d)
        r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip(), sum(x.startswith("systemctl reload") for x in self.read(log).splitlines())

    def test_back_to_22_over_a_redirect_keeps_both_until_sshd_is_reached_itself(self):
        """Over the VPN 22 answers while sshd is on another port: closed there first, nobody would come in any more."""
        self.assertEqual(self.back(22), ("", 0))            # never moved: nothing to do
        self.run_it()
        self.assertEqual(self.back(41022), ("both", 1))
        self.assertEqual(self.read(self.conf), "Port 22\nPort 41022\n")
        self.assertEqual(self.back(41022), ("both", 0))     # the redirect is still there: as it is
        self.assertEqual(self.back(22), ("alone", 0))
        self.run_it(port=22)
        self.assertFalse(os.path.exists(self.conf))

    def test_the_first_apply_tells_selinux_and_reloads_sshd(self):
        self.assertEqual(self.run_it(), (1, 1))
        self.assertEqual(self.read(self.conf), "Port 41022\n")
        self.assertIn("(portcon tcp 41022 ", self.read(self.cil))

    def test_an_apply_that_changes_nothing_touches_neither(self):
        self.run_it()
        self.listening()
        self.assertEqual(self.run_it(), (0, 0))
        self.assertEqual(self.run_it(), (0, 0))

    def test_sshd_is_reloaded_while_it_does_not_listen_there(self):
        self.run_it()                                   # (a reload that failed, or sshd started without the file)
        self.assertEqual(self.run_it(), (0, 1))

    def test_the_module_comes_back_when_it_is_gone_or_names_another_port(self):
        self.run_it()
        self.listening()
        with open(os.path.join(self.d, "mods"), "w"):
            pass
        self.assertEqual(self.run_it(), (1, 0))
        with open(self.cil, "w") as f:
            f.write("(portcon tcp 2222 (system_u object_r ssh_port_t ((s0)(s0))))\n")
        self.assertEqual(self.run_it(), (1, 0))

    def test_both_ports_and_then_the_new_one_alone_reload_each_time(self):
        self.assertEqual(self.run_it(keep22=True), (1, 1))
        self.listening()
        self.assertEqual(self.read(self.conf), "Port 22\nPort 41022\n")
        self.assertEqual(self.run_it(), (0, 1))         # 22 is dropped: the file changed
        self.assertEqual(self.run_it(), (0, 0))

    def test_back_to_22_takes_the_module_out_and_reloads(self):
        self.run_it()
        self.assertEqual(self.run_it(port=22), (0, 1))
        self.assertFalse(os.path.exists(self.conf))
        self.assertEqual(self.read(os.path.join(self.d, "mods")), "")


if __name__ == "__main__":
    unittest.main()
