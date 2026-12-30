"""The role script of an apply on the machine (cli.run_role): two applies of one machine, one after the other."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from kiwiserver import cli, machineagent


class TestTwoApplies(unittest.TestCase):
    """The spare lab, 25 Dec 2026: an apply waited for the lock while the control node before still applied itself. That one's
    end removed /var/lib/kiwi-server/role.sh, which was the second apply's script by then: the second ended with 127."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "role.sh")
        self.run_it = cli.run_role().replace("/var/lib/kiwi-server/role.sh", self.path).replace(
            machineagent.APPLY_LOCK, os.path.join(self.dir, "lock")).replace(machineagent.ENGINE, self.dir + "/engine") + "; exit $rc"
        # flock as on a busy machine: a moment passes between taking the lock and the role script being opened (the one
        # before ends in between). Its arguments are the ones run_role gives it: -w N -E N LOCK COMMAND...
        real = shutil.which("flock")
        if not real:
            self.skipTest("no flock here")
        os.makedirs(os.path.join(self.dir, "bin"))
        with open(os.path.join(self.dir, "bin", "flock"), "w") as f:
            f.write("#!/bin/sh\nw=$2 e=$4 l=$5; shift 5\nexec %s -w \"$w\" -E \"$e\" \"$l\" sh -c 'sleep 0.3; exec \"$@\"' sh \"$@\"\n" % real)
        os.chmod(os.path.join(self.dir, "bin", "flock"), 0o755)
        self.env = dict(os.environ, PATH=os.path.join(self.dir, "bin") + os.pathsep + os.environ.get("PATH", ""))

    def put(self, body):
        """As remote.put writes it: a file of its own, moved into its place."""
        with open(self.path + ".tmp", "w") as f:
            f.write(body)
        os.replace(self.path + ".tmp", self.path)

    def start(self):
        return subprocess.Popen(["bash", "-c", self.run_it], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=self.env)

    def said(self):
        try:
            with open(os.path.join(self.dir, "out")) as f:
                return f.read().split()
        except FileNotFoundError:
            return []

    def until(self, check):
        end = time.monotonic() + 20
        while not check():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.05)

    def test_first_boot_can_install_the_agent_while_an_image_waits(self):
        import configparser
        from types import SimpleNamespace
        from kiwiserver import targets
        unit = configparser.RawConfigParser()
        unit.read_string(targets.role_unit(SimpleNamespace(role="node", hostname="lime")))
        service = unit["Service"]
        ok = {0} | {int(n) for n in service.get("SuccessExitStatus", "").split()}
        for status in (0, 1, 75, 76):
            self.put("exit %d" % status)
            rc = subprocess.run(service["ExecStart"].replace(targets.ROLE_SCRIPT, self.path).split()).returncode
            self.assertEqual(rc in ok and bool(service.get("ExecStartPost")), status in (0, 76))

    def test_the_second_one_runs_its_own_script_once_the_first_has_ended(self):
        out, go = os.path.join(self.dir, "out"), os.path.join(self.dir, "go")
        self.put("echo first >> %s; while [ ! -e %s ]; do sleep 0.05; done\n" % (out, go))
        first = self.start()
        self.until(lambda: self.said() == ["first"])
        self.put("echo second >> %s\n" % out)
        second = self.start()                   # (it waits for the lock)
        time.sleep(0.5)                         # (it holds no lock yet: the first one does)
        open(go, "w").close()
        self.assertEqual((first.wait(20), second.wait(20)), (0, 0))
        self.assertEqual(self.said(), ["first", "second"])
        self.assertFalse(os.path.exists(self.path))     # (it holds the machine's secrets: gone once the last one has run)

    def role(self, body):
        """A role script's own end as lib.sh has it (ks_drop_script), with `body` before it: its folder the test's."""
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "..", "roles", "common", "lib.sh")) as f:
            lib = f.read().replace("KS_STATE_DIR=/var/lib/kiwi-server", "KS_STATE_DIR=" + self.dir)
        return lib + "\n" + body + "\nks_drop_script\n"

    def test_the_first_ones_own_end_leaves_the_second_ones_script(self):
        """The simulated network, 25 Dec 2026: `apply` of three machines at once ended with 'role.sh: No such file' for one.
        The role script removes itself at its end (lib.sh): by its path, which held the next apply's script by then."""
        out, go = os.path.join(self.dir, "out"), os.path.join(self.dir, "go")
        self.put(self.role("echo first >> %s; while [ ! -e %s ]; do sleep 0.05; done" % (out, go)))
        first = self.start()
        self.until(lambda: self.said() == ["first"])
        self.put(self.role("echo second >> %s" % out))
        second = self.start()
        time.sleep(0.5)
        open(go, "w").close()
        self.assertEqual((first.wait(20), second.wait(20)), (0, 0))
        self.assertEqual(self.said(), ["first", "second"])
        self.assertFalse(os.path.exists(self.path))
        # one that is not the copy an apply put there (install media, a copy by hand) stays, for its owner's eyes only
        other = os.path.join(self.dir, "copy.sh")
        with open(other, "w") as f:
            f.write(self.role("true"))
        os.chmod(other, 0o644)
        self.assertEqual(subprocess.run(["bash", other], env=self.env).returncode, 0)
        self.assertEqual(os.stat(other).st_mode & 0o777, 0o600)

    def test_one_alone_takes_its_script_away(self):
        self.put("true\n")
        self.assertEqual(self.start().wait(20), 0)
        self.assertFalse(os.path.exists(self.path))
        self.put("exit 3\n")
        self.assertEqual(self.start().wait(20), 3)
        self.assertFalse(os.path.exists(self.path))


if __name__ == "__main__":
    unittest.main()
