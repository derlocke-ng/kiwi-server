"""An apply that changes nothing leaves the units kiwi-server itself puts on a machine as they run (the unchanged
Update network of 22 Dec 2026: kiwi-agent.timer stopped and started on every machine at every apply; a standby's fetch
units were written anew, read again by systemd, the timer restarted and a fetch started). A timer is started anew only
when its unit is another one, systemd reads its units again only then, and a file is written only when it differs."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from kiwiserver import machineagent as agent, partstandby  # noqa: E402

SYSTEMCTL = '''#!/bin/bash
echo "systemctl $*" >> %(t)s/did
case "$1" in
    is-enabled) [ -e "%(t)s/enabled-${!#}" ] ;;
    is-active) [ -e "%(t)s/active-${!#}" ] ;;
    enable) touch "%(t)s/enabled-${!#}" ;;
    start|restart) touch "%(t)s/active-${!#}" ;;
esac
'''


class TestUnitsQuiet(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        for d in ("bin", "units", "agent", "standby"):
            os.makedirs(os.path.join(self.t, d))
        for name, body in (("systemctl", SYSTEMCTL % {"t": self.t}), ("rsync", "#!/bin/bash\nexit 0\n")):
            with open(os.path.join(self.t, "bin", name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(self.t, "bin", name), 0o755)
        self.env = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])

    def run_it(self, script, given="k"):
        did = os.path.join(self.t, "did")
        if os.path.exists(did):
            os.unlink(did)
        r = subprocess.run(["bash", "-c", script.replace("/etc/systemd/system", self.t + "/units")], input=given, env=self.env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(did) as f:
            return [x[len("systemctl "):] for x in f.read().splitlines() if not x.startswith(("systemctl is-enabled", "systemctl is-active"))]

    def inodes(self, *paths):
        return [os.stat(p).st_ino for p in paths]

    def test_the_machine_agent(self):
        t = self.t

        def script(timer=agent.TIMER):
            return agent.INSTALL % {"dir": t + "/agent", "url": "https://control.test", "name": "a", "ca": "CA\n", "at": "", "admin": "core", "salt": "s",
                                    "facts": "echo kernel=test", "path": t + "/bin/kiwi-agent", "script": agent.SCRIPT, "unit": agent.UNIT,
                                    "service": agent.SERVICE, "timer": timer, "last": agent.LAST_SERVICE}
        first = self.run_it(script())
        self.assertIn("daemon-reload", first)
        self.assertIn("restart kiwi-agent.timer", first)
        files = [t + "/units/kiwi-agent.timer", t + "/units/kiwi-agent.service", t + "/bin/kiwi-agent", t + "/agent/conf", t + "/agent/key"]
        was = self.inodes(*files)
        again = self.run_it(script())
        # nothing differs: systemd reads nothing again, the timer runs on, no file is written; the report at once stays
        self.assertEqual(again, ["start kiwi-agent-last.service", "start --no-block kiwi-agent.service"])
        self.assertEqual(self.inodes(*files), was)
        os.unlink(t + "/active-kiwi-agent.timer")                                # it was stopped: started, not started anew
        self.assertIn("start kiwi-agent.timer", self.run_it(script()))
        other = self.run_it(script(agent.TIMER.replace("OnUnitActiveSec=1min", "OnUnitActiveSec=2min")))
        self.assertIn("daemon-reload", other)                                    # another timer: read, and started anew
        self.assertIn("restart kiwi-agent.timer", other)
        self.assertNotEqual(self.inodes(files[0]), was[:1])
        self.assertEqual(self.inodes(*files[1:]), was[1:])

    def test_a_standbys_fetch(self):
        t = self.t

        def script(conf="cloud papaya /srv/cloud /srv/cloud live\n", pull=partstandby.PULL):
            return (partstandby.INSTALL_PULL % {"dir": t + "/standby", "known": "papaya ssh-ed25519 AAAA\n", "conf": conf, "runtime": "podman",
                                               "pull": t + "/bin/kiwi-standby-pull", "script": pull, "unit": partstandby.UNIT,
                                               "service": partstandby.SERVICE, "timer": partstandby.TIMER}).replace("/run/kiwi-standby.lock", t + "/lock")
        first = self.run_it(script())
        self.assertEqual(first, ["daemon-reload", "enable -q kiwi-standby.timer", "restart kiwi-standby.timer", "start --no-block kiwi-standby.service"])
        files = [t + "/units/kiwi-standby.timer", t + "/units/kiwi-standby.service", t + "/bin/kiwi-standby-pull", t + "/standby/pull.conf",
                 t + "/standby/known_hosts", t + "/standby/key"]
        was = self.inodes(*files)
        self.assertEqual(self.run_it(script()), [])                              # nothing differs: nothing asked of systemd
        self.assertEqual(self.inodes(*files), was)
        # another part to fetch, or another script: a fetch at once; the timer, whose unit is the same, runs on
        for changed in (script(conf="cloud papaya /srv/cloud /srv/cloud live\nphotos papaya /srv/photos /srv/photos live\n"),
                        script(conf="cloud papaya /srv/cloud /srv/cloud live\nphotos papaya /srv/photos /srv/photos live\n",
                               pull=partstandby.PULL + "# another release's\n")):
            self.assertEqual(self.run_it(changed), ["start --no-block kiwi-standby.service"])
        self.assertEqual(self.inodes(*files[:2]), was[:2])


if __name__ == "__main__":
    unittest.main()
