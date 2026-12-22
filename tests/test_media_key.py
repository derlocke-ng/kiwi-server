"""Bare install media carry a key of their own, not the machine's (the security scan of 20 Dec 2026: an install file or a
stick in a drawer held the key that opens the machine's secrets on the control node, for good). The media's key gets the
machine's own key once, at its first contact; a second use of the same media is refused and said."""
import os
import subprocess
import sys
import tempfile
import time
import unittest

from kiwiserver import config, control as controlmod, machineagent as agent, pieces
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")
OPENSSL = have("openssl")
BOOT = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"


@unittest.skipUnless(AGE and OPENSSL, "age or openssl not installed")
class TestFirstKey(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.fleet = config.Fleet.load(self.f.path)
        self.host = self.fleet.hosts["a"]

    def ask(self, media, boot=BOOT, key=None, address="192.168.2.50"):
        now = str(int(time.time()))
        k = key or agent.media_key(self.fleet, self.host, media)
        return self.c.first_key("a", now, boot, media, agent.first_key_signature(k, "a", now, boot, media), address)

    def own_of(self, line, media):
        _w, at, sign, sealed = line.split()
        mk = agent.media_key(self.fleet, self.host, media)
        import base64
        import hashlib
        import hmac
        self.assertEqual(sign, hmac.new(mk.encode(), ("kiwi-key\na\n%s\n%s" % (at, sealed)).encode(), hashlib.sha256).hexdigest())
        return pieces.unseal(mk, base64.b64decode(sealed)).decode()

    def report(self):
        now, body = str(int(time.time())), b"facts of a"
        own = agent.key(self.fleet, self.host)
        return self.c.report("a", now, BOOT, agent.signature(own, "a", now, BOOT, body), body)

    def test_the_media_key_is_not_the_machines_and_gets_it_once(self):
        media = "0123456789abcdef"
        own = agent.key(self.fleet, self.host)
        self.assertNotEqual(agent.media_key(self.fleet, self.host, media), own)
        self.assertNotEqual(agent.media_key(self.fleet, self.host, media), agent.media_key(self.fleet, self.host, "fedcba9876543210"))
        line, why = self.ask(media)
        self.assertIsNone(why)
        self.assertEqual(self.own_of(line, media), own)
        # its answer went missing: the same start of the same machine gets it again
        line, why = self.ask(media)
        self.assertEqual(self.own_of(line, media), own)
        self.assertEqual([x["text"] for x in self.c.odd("laptop")], [])
        # it reported with its own key: the media are used up, and a second use is said
        self.assertIsNone(self.report())
        line, why = self.ask(media)
        self.assertIsNone(line)
        self.assertIn("used already", why)
        self.assertEqual([x["text"] for x in self.c.odd("laptop")], ["Somebody used a's install media again after it was set up"])
        self.assertEqual(self.c.audit_tail(1)[0].get("address"), "192.168.2.50")

    def test_another_start_with_the_same_media_is_refused_at_once(self):
        media = "1111111111111111"
        self.assertIsNone(self.ask(media)[1])
        line, why = self.ask(media, boot="ffffffff-4e5f-6071-8293-a4b5c6d7e8f9", address="192.168.2.66")
        self.assertIsNone(line)
        self.assertIn("used already", why)
        self.assertEqual(len(self.c.odd("laptop")), 1)
        # (and it stays refused after the control node restarted)
        c2 = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.assertIn("a", c2._media_open)
        self.c = c2
        self.assertIsNone(self.ask(media, boot="ffffffff-4e5f-6071-8293-a4b5c6d7e8f9")[0])

    def test_what_is_refused_without_a_word(self):
        media = "2222222222222222"
        self.assertIn("not signed", self.ask(media, key="not-the-media-key")[1])
        self.assertEqual(self.c.first_key("a", str(int(time.time())), BOOT, "../etc", "x")[1], "no such machine")
        self.assertEqual(self.c.first_key("zz", str(int(time.time())), BOOT, media, "x")[1], "no such machine")
        old = str(int(time.time()) - 3600)
        mk = agent.media_key(self.fleet, self.host, media)
        self.assertIn("clock", self.c.first_key("a", old, BOOT, media, agent.first_key_signature(mk, "a", old, BOOT, media))[1])
        self.assertEqual(self.c.odd("laptop"), [])
        self.assertEqual(self.c._media_now(), {})                    # nothing of them kept


@unittest.skipUnless(OPENSSL, "openssl not installed")
class TestAgentFirstKey(unittest.TestCase):
    """The agent's script, for real, against a stand-in of curl that answers as the control node."""
    def setUp(self):
        self.t = tempfile.mkdtemp()
        for d in ("agent", "state", "bin", "run"):
            os.makedirs(os.path.join(self.t, d))
        self.w("agent/conf", "URL=https://control.test\nNAME=quince\n")
        self.w("agent/media-id", "0123456789abcdef", 0o600)
        self.w("agent/media-key", "the-media-key", 0o600)
        self.w("agent/ca.pem", "")
        self.w("agent/facts.sh", "echo facts of quince\n")
        # curl: the first contact gets `first`, a report `answer`; each request is kept with its headers
        self.w("bin/curl", "#!/bin/bash\no=; b=; u=; hs=\nwhile [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; "
               "--data-binary) b=${2#@}; shift ;; -H) hs=\"$hs$2;\"; shift ;; https://*) u=$1 ;; esac; shift; done\n"
               "n=$(ls %(t)s/run | grep -c sent); echo \"$u $hs\" > %(t)s/run/sent.$n\n"
               "case $u in */first-key) cp %(t)s/first \"$o\" 2>/dev/null || : > \"$o\" ;; *) : > \"$o\" ;; esac\nprintf 200\n"
               % {"t": self.t}, 0o755)
        self.w("bin/logger", "#!/bin/bash\necho \"logger $*\" >> %s/logged\n" % self.t, 0o755)
        self.w("bin/flock", "#!/bin/bash\nexit 0\n", 0o755)
        self.script = (agent.SCRIPT.replace("/etc/kiwi-server/agent", self.t + "/agent")
                       .replace("/var/lib/kiwi-server/agent", self.t + "/state")
                       .replace("/run/kiwi-agent", self.t + "/run/kiwi-agent"))

    def w(self, p, text, mode=0o644):
        with open(os.path.join(self.t, p), "w") as f:
            f.write(text)
        os.chmod(os.path.join(self.t, p), mode)

    def run_agent(self):
        path = os.path.join(self.t, "bin", "kiwi-agent")
        self.w("bin/kiwi-agent", self.script, 0o755)
        r = subprocess.run([path], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], KIWI_AGENT_RUN=self.t + "/run",
                                            KIWI_ENGINE_DIR=self.t + "/engine", KIWI_STACK_BIN=self.t + "/no-kiwi-stack"),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def sent(self):
        out = []
        for n in range(10):
            p = os.path.join(self.t, "run", "sent.%d" % n)
            if os.path.exists(p):
                with open(p) as f:
                    out.append(f.read())
        return out

    def test_it_takes_its_own_key_once_and_reports_with_it(self):
        self.w("first", agent.key_line("the-media-key", "quince", int(time.time()), "the-machines-own-key") + "\n")
        self.run_agent()
        with open(os.path.join(self.t, "agent", "key")) as f:
            self.assertEqual(f.read(), "the-machines-own-key")
        self.assertEqual(oct(os.stat(os.path.join(self.t, "agent", "key")).st_mode & 0o777), "0o600")
        self.assertFalse(os.path.exists(os.path.join(self.t, "agent", "media-key")))
        self.assertFalse(os.path.exists(os.path.join(self.t, "agent", "media-id")))
        sent = self.sent()
        self.assertTrue(sent[0].startswith("https://control.test/api/agent/first-key "), sent)
        self.assertIn("X-Kiwi-Media: 0123456789abcdef;", sent[0])
        self.assertTrue(sent[1].startswith("https://control.test/api/report "), sent)     # and reports, with its own key
        self.run_agent()                                                                 # from now on: reports only
        self.assertEqual(len([x for x in self.sent() if "first-key" in x]), 1)

    def test_an_answer_not_signed_with_the_media_key_is_not_taken(self):
        self.w("first", agent.key_line("another-key", "quince", int(time.time()), "somebody-elses-key") + "\n")
        self.run_agent()
        self.assertFalse(os.path.exists(os.path.join(self.t, "agent", "key")))
        self.assertTrue(os.path.exists(os.path.join(self.t, "agent", "media-key")))
        self.assertEqual(len(self.sent()), 1)                                           # no report without its key
        with open(os.path.join(self.t, "logged")) as f:
            self.assertIn("not signed by the control node", f.read())

    def test_the_install_script_keeps_the_media_key_apart(self):
        install = agent.INSTALL
        self.assertIn('"kiwi-media "*)', install)
        self.assertIn("media-key", install)
        self.assertIn("rm -f %(dir)s/media-key %(dir)s/media-id", install)


if __name__ == "__main__":
    unittest.main()
