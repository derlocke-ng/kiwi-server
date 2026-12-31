"""Bare install media carry a key of their own, not the machine's (the security scan of 20 Dec 2026: an install file or a
stick in a drawer held the key that opens the machine's secrets on the control node, for good). The media's key gets the
machine's own key once, at its first contact; a second use of the same media is refused and said."""
import os
import subprocess
import sys
import tempfile
import time
import unittest

from kiwiserver import config, control as controlmod, machineagent as agent, pieces, unlock
from test_orders import REPLY  # noqa: E402
from test_kiwiserver import StoreBase, _have_web, have, serve_app

AGE = have("age") and have("age-keygen")
OPENSSL = have("openssl")
BOOT = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"


def mid(tail="abcd1234", ago=0):
    """A media id as media_install_key makes it: when (8 hex digits), then 8 random ones."""
    return "%08x%s" % (int(time.time() - ago), tail)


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
        _w, at, sign, sealed = line.split()[:4]          # what the previous agent reads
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
        media = mid()
        own = agent.key(self.fleet, self.host)
        unlock._boot_ssh_is(self.host, "gone")
        unlock._keep_json(self.fleet, unlock.CONTROLLER_KEYS_IN, {"a": ["x"], "b": ["y"]})
        self.assertNotEqual(agent.media_key(self.fleet, self.host, media), own)
        self.assertNotEqual(agent.media_key(self.fleet, self.host, media), agent.media_key(self.fleet, self.host, mid("00000001")))
        line, why = self.ask(media)
        self.assertIsNone(why)
        self.assertEqual(self.own_of(line, media), own)
        # (another system than the one before: what was seen of that one's boot system is forgotten. Not when its media were made)
        self.assertEqual((unlock.boot_ssh_word(self.fleet, "a")[0], unlock._json_at(self.fleet, unlock.CONTROLLER_KEYS_IN)), ("", {"b": ["y"]}))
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
        # said once: its agent asks every minute
        for _ in range(3):
            self.assertIsNone(self.ask(media)[0])
        self.assertEqual(len(self.c.odd("laptop")), 1)
        # media made before the ones it was installed with: refused and said, also when never used
        older = mid("0000aaaa", ago=3600)
        self.assertIn("older than", self.ask(older)[1])
        self.assertEqual(self.ask(older)[0], None)
        self.assertEqual(sorted(x["text"] for x in self.c.odd("laptop")), ["Somebody used a's install media again after it was set up",
                                                                           "Somebody used old install media of a"])
        # newer media (a reinstall) are let through once the machine has stopped
        os.utime(os.path.join(self.c.reports_dir, "a.txt"), (0, 0))
        self.assertIsNone(self.ask(mid("0000bbbb", ago=-2), boot="11111111-4e5f-6071-8293-a4b5c6d7e8f9")[1])

    def test_media_of_more_than_400_days_are_refused(self):
        media = mid("0000cccc", ago=401 * 86400)
        self.assertIn("older than", self.ask(media)[1])
        self.assertEqual([x["text"] for x in self.c.odd("laptop")], ["Somebody used old install media of a"])

    def test_media_used_while_the_machine_runs_are_said(self):
        os.makedirs(self.c.reports_dir, exist_ok=True)
        with open(os.path.join(self.c.reports_dir, "a.txt"), "w") as f:
            f.write("facts of a\n")
        media = mid()
        for _ in range(2):
            self.assertIsNone(self.ask(media)[0])
        self.assertIsNone(self.report())                  # the old machine cannot spend the waiting media
        self.assertIsNone(self.ask(media)[0])
        os.utime(os.path.join(self.c.reports_dir, "a.txt"), (0, 0))
        self.assertIsNone(self.ask(media, boot="11111111-4e5f-6071-8293-a4b5c6d7e8f9")[1])
        self.assertEqual([x["text"] for x in self.c.odd("laptop")], ["Install media of a were used while it was running"])

    def test_a_reinstall_that_said_goodbye_is_quiet(self):
        os.makedirs(self.c.reports_dir, exist_ok=True)
        for f in ("a.txt", "a.last"):
            with open(os.path.join(self.c.reports_dir, f), "w") as fh:
                fh.write("x\n")
        self.assertIsNone(self.ask(mid())[1])
        self.assertEqual(self.c.odd("laptop"), [])

    def test_first_contacts_count_under_the_lock(self):
        class Tries(dict):
            def get(tries, *args):
                self.assertTrue(self.c._media_lock.locked())
                return super().get(*args)
        self.c._media_tries = Tries()
        self.assertIsNone(self.ask(mid())[1])

    def test_many_tries_from_one_address_wait(self):
        for _ in range(self.c.MEDIA_TRIES):
            self.ask(mid(), key="wrong", address="192.168.2.77")
        self.assertIn("too many", self.ask(mid(), address="192.168.2.77")[1])
        self.assertIsNone(self.ask(mid(), address="192.168.2.78")[1])

    def test_another_start_with_the_same_media_is_refused_at_once(self):
        media = mid("11111111")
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
        media = mid("22222222")
        self.assertIn("not signed", self.ask(media, key="not-the-media-key")[1])
        self.assertEqual(self.c.first_key("a", str(int(time.time())), BOOT, "../etc", "x")[1], "no such machine")
        self.assertEqual(self.c.first_key("zz", str(int(time.time())), BOOT, media, "x")[1], "not signed with its install media's key")
        old = str(int(time.time()) - 3600)
        mk = agent.media_key(self.fleet, self.host, media)
        self.assertIn("clock", self.c.first_key("a", old, BOOT, media, agent.first_key_signature(mk, "a", old, BOOT, media))[1])
        self.assertEqual(self.c.odd("laptop"), [])
        self.assertEqual(self.c._media_now(), ({}, {}))              # nothing of them kept


@unittest.skipUnless(OPENSSL, "openssl not installed")
class TestAgentFirstKey(unittest.TestCase):
    """The agent's script, for real, against a stand-in of curl that answers as the control node."""
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("agent", "state", "bin", "run"):
            os.makedirs(os.path.join(self.t, d))
        self.w("agent/conf", "URL=https://control.test\nNAME=quince\n")
        self.w("agent/media-id", "0123456789abcdef", 0o600)
        self.w("agent/media-key", "the-media-key", 0o600)
        self.w("agent/ca.pem", "")
        self.w("boot", BOOT)
        self.w("bin/date", "#!/bin/sh\necho 1800000000\n", 0o755)
        self.w("agent/facts.sh", "echo facts of quince\n")
        # curl: the first contact gets `first`, a report `answer`; each request is kept with its headers
        self.w("bin/curl", "#!/bin/bash\n" + REPLY + "o=; b=; u=; hs=\nwhile [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; "
               "--data-binary) b=${2#@}; shift ;; -H) hs=\"$hs$2;\"; shift ;; https://*) u=$1 ;; esac; shift; done\n"
               "n=$(ls %(t)s/run | grep -c sent); echo \"$u $hs\" > %(t)s/run/sent.$n\n"
               "case $u in */first-key) cp %(t)s/first \"$o\" 2>/dev/null || : > \"$o\" ;; *) : > \"$o\" ;; esac\nprintf 200\n"
               % {"t": self.t}, 0o755)
        self.w("bin/logger", "#!/bin/bash\necho \"logger $*\" >> %s/logged\n" % self.t, 0o755)
        self.w("bin/flock", "#!/bin/bash\nexit 0\n", 0o755)
        self.script = (agent.SCRIPT.replace("/proc/sys/kernel/random/boot_id", self.t + "/boot").replace("/etc/kiwi-server/agent", self.t + "/agent")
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

    def line(self, at, own, boot=BOOT, key="the-media-key"):
        nonce = agent.first_key_signature(key, "quince", 1800000000, boot, "0123456789abcdef")
        return agent.key_line(key, "quince", at, own, boot, nonce)

    def test_an_answer_to_an_earlier_request_in_this_boot_is_left(self):
        self.w("first", self.line(1800000000, "wrong") + "\n")
        self.w("bin/date", "#!/bin/sh\necho 1800000060\n", 0o755)
        self.run_agent()
        self.assertFalse(os.path.exists(self.t + "/agent/key"))
        self.assertTrue(os.path.exists(self.t + "/agent/media-key"))

    def test_only_this_boot_and_a_recent_answer_count(self):
        for at, boot in ((1800000000, "11111111-4e5f-6071-8293-a4b5c6d7e8f9"), (1799999000, BOOT), (1800001000, BOOT)):
            with self.subTest(at=at):
                self.w("first", self.line(at, "wrong", boot) + "\n")
                self.run_agent()
                self.assertFalse(os.path.exists(self.t + "/agent/key"))
                self.assertTrue(os.path.exists(self.t + "/agent/media-key"))

    def test_it_takes_its_own_key_once_and_reports_with_it(self):
        self.w("first", self.line(1800000240, "the-machines-own-key") + "\n")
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

    def test_it_takes_the_lan_way_when_the_name_gives_no_connection(self):
        """As a report does (machineagent.addresses): a control node whose name gives no connection yet is asked at its LAN address."""
        with open(os.path.join(self.t, "agent", "conf"), "a") as f:
            f.write("AT=192.168.2.71\n")
        self.w("first", self.line(1800000240, "the-machines-own-key") + "\n")
        with open(os.path.join(self.t, "bin", "curl")) as f:
            curl = f.read()
        self.w("bin/curl", curl.replace("#!/bin/bash\n", "#!/bin/bash\ncase \" $* \" in *\" --resolve \"*) ;; *) printf 000; exit 7 ;; esac\n", 1), 0o755)
        self.run_agent()
        with open(os.path.join(self.t, "agent", "key")) as f:
            self.assertEqual(f.read(), "the-machines-own-key")
        with open(os.path.join(self.t, "state", "at")) as f:
            self.assertEqual(f.read(), "192.168.2.71\n")

    def test_an_answer_not_signed_with_the_media_key_is_not_taken(self):
        self.w("first", self.line(1800000000, "somebody-elses-key", key="another-key") + "\n")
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


@unittest.skipUnless(AGE and OPENSSL and have("curl") and _have_web(), "age, openssl, curl or the web parts not installed")
class TestInstalledFromMedia(StoreBase):
    """The whole way, nothing stood in for but systemd: what the media carry goes through the agent's install script, the
    agent asks a real control node over TLS (its name gives no connection: the LAN way), gets the machine's key, reports."""
    def setUp(self):
        super().setUp()
        from kiwiserver import web
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.fleet = config.Fleet.load(self.f.path)
        self.crt, key = os.path.join(self.tmp, "tls.crt"), os.path.join(self.tmp, "tls.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=control.test",
                        "-addext", "subjectAltName=DNS:control.test", "-keyout", key, "-out", self.crt], check=True, capture_output=True)
        _s, self.port = serve_app(self, web.make_app(self.c), log_level="error", ssl_certfile=self.crt, ssl_keyfile=key)

    def machine(self, name, given):
        """A machine of its own folder: the agent installed with `given` (what the media carry), then run once."""
        t = os.path.join(self.tmp, name)
        for d in ("bin", "state", "run", "units"):
            os.makedirs(os.path.join(t, d))
        for stub, body in {"systemctl": "exit 0", "logger": 'echo "$*" >> %s/logged' % t}.items():
            with open(os.path.join(t, "bin", stub), "w") as f:
                f.write("#!/bin/bash\n%s\n" % body)
            os.chmod(os.path.join(t, "bin", stub), 0o755)
        with open(self.crt) as f:
            ca = f.read()
        script = agent.INSTALL % {"dir": t + "/agent", "url": "https://control.test:%d" % self.port, "name": "a", "ca": ca,
                                  "at": "127.0.0.1", "admin": "core", "salt": "s", "facts": "echo kernel=test",
                                  "path": t + "/bin/kiwi-agent", "script": agent.SCRIPT, "unit": agent.UNIT, "service": agent.SERVICE,
                                  "timer": agent.TIMER, "last": agent.LAST_SERVICE}
        env = dict(os.environ, PATH=t + "/bin:" + os.environ["PATH"], KIWI_AGENT_DIR=t + "/agent", KIWI_AGENT_STATE=t + "/state",
                   KIWI_AGENT_RUN=t + "/run", KIWI_ENGINE_DIR=t + "/engine", KIWI_STACK_BIN=t + "/no-kiwi-stack")
        r = subprocess.run(["bash", "-c", script.replace("/etc/systemd/system", t + "/units")], input=given, env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(t + "/agent/key"))                       # the media bring none
        self.assertEqual(oct(os.stat(t + "/agent/media-key").st_mode & 0o777), "0o600")
        r = subprocess.run([t + "/bin/kiwi-agent"], env=env, capture_output=True, text=True, timeout=90)
        self.assertEqual(r.returncode, 0, r.stderr)
        logged = ""
        if os.path.exists(t + "/logged"):
            with open(t + "/logged") as f:
                logged = f.read()
        return t, logged

    def test_a_new_machine_gets_its_key_and_reports_and_the_same_media_never_again(self):
        given = agent.media_install_key(self.fleet, self.fleet.hosts["a"])
        t, logged = self.machine("first", given)
        self.assertIn("its own key came", logged)
        with open(t + "/agent/key") as f:
            self.assertEqual(f.read(), agent.key(self.fleet, self.fleet.hosts["a"]))
        self.assertFalse(os.path.exists(t + "/agent/media-key"))
        with open(os.path.join(self.c.reports_dir, "a.txt")) as f:               # and its report was taken, signed with it
            self.assertIn("kernel=test", f.read())
        self.assertEqual(self.c._media_open, set())
        self.assertEqual(self.c.odd("laptop"), [])
        # the stick in the drawer, months later: nothing for whoever has it, and it is said
        t, logged = self.machine("second", given)
        self.assertFalse(os.path.exists(t + "/agent/key"))
        self.assertIn("used already", logged)
        self.assertEqual([x["text"] for x in self.c.odd("laptop")], ["Somebody used a's install media again after it was set up"])


if __name__ == "__main__":
    unittest.main()
