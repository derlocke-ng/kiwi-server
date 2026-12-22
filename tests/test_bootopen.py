"""Who opened a machine's disk at its start (bootopen.py, backlog 255): the boot system keeps its SSH logins, a Tang server says
when it opened a disk, and the control node puts the two together. The owner, 20 Dec 2026, about a machine that came back on
its own: was that a TPM, or a Tang server he does not know?"""
import os
import shutil
import subprocess
import sys
import time
import unittest

from kiwiserver import bootopen, config, control as controlmod, facts, machineagent as agent, timeline, ui, unlock, util
from test_kiwiserver import Base, StoreBase, have

AGE = have("age") and have("age-keygen")
PHONE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJyVnXCXSyBnQ7c0k9xOvJ9Yl0G1mYxgM3m3c8o1Qh5T"
PRINT = "SHA256:" + "a" * 43
OTHER = "SHA256:" + "b" * 43
START = 1797927600                      # 22 Dec 2026, 08:20:00 UTC: when the log began, 4 s after the machine's start


def login(at, pid=413, key=PRINT, address="192.0.2.7"):
    return "[%d] %s Pubkey auth succeeded for 'root' with ssh-ed25519 key %s from %s:39552" % (
        pid, time.strftime("%b %d %H:%M:%S", time.gmtime(at)), key, address)


def bye(at, pid=413):
    return "[%d] %s Exit (root) from <192.0.2.7:39552>: Disconnect received" % (pid, time.strftime("%b %d %H:%M:%S", time.gmtime(at)))


def boot(lines=(), log="dropbear 900 start 4.02 %d" % START, took=60, uptime=100, local=5000):
    return bootopen.boot_of(str(took), log, list(lines), uptime, local)


class TestTheBootSystemsLog(unittest.TestCase):
    def test_a_login_that_was_open_at_the_end_opened_it(self):
        b = boot([login(START + 40), bye(START + 55)])
        self.assertEqual((b["at"], b["took"], b["kept"], b["clevis"]), (4900, 60, True, False))
        self.assertEqual((b["opened"], b["key"], b["from"]), (4900 + 44, PRINT, "192.0.2.7"))       # 44 s after its start

    def test_one_that_ended_long_before_did_not(self):
        b = boot([login(START + 40), bye(START + 50)], took=3600, uptime=3700)
        self.assertEqual((b["opened"], b["key"]), (None, ""))
        b = boot([login(START + 40), bye(START + 50), login(START + 3500, 500, OTHER)], took=3600, uptime=3700)
        self.assertEqual(b["key"], OTHER)
        b = boot([login(START + 40, 1), login(START + 41, 2, OTHER), bye(START + 42, 2)], took=3600, uptime=3700)
        self.assertEqual(b["key"], PRINT)                       # still there when its system took over

    def test_over_new_year_and_with_a_clock_that_is_wrong(self):
        new_year = 1798761599                                   # 31 Dec 2026, 23:59:59 UTC
        b = boot([login(new_year + 30)], log="dropbear 900 start 5.00 %d" % new_year)
        self.assertEqual(b["opened"], 4900 + 35)
        b = boot([login(1000 + 30)], log="dropbear 900 start 5.00 1000")        # (a board without a clock: 1970)
        self.assertEqual(b["opened"], 4900 + 35)

    def test_what_was_not_kept_is_not_guessed(self):
        self.assertFalse(boot(log="")["kept"])                  # a boot system from before this
        self.assertFalse(boot(log="dropbear 12 start")["kept"])
        self.assertFalse(boot(log="dropbear %d start 4.02 %d" % (bootopen.FULL, START))["kept"])       # filled by someone
        self.assertIsNone(bootopen.boot_of("", "", [], 100, 5000))
        self.assertIsNone(bootopen.boot_of("60", "", [], None, 5000))

    def test_an_address_of_its_own_tunnel_is_none(self):
        self.assertEqual(boot([login(START + 40, address="127.0.0.1")])["from"], "")
        self.assertEqual(boot([login(START + 40, address="::ffff:192.0.2.9")])["from"], "192.0.2.9")
        self.assertEqual(boot([login(START + 40, address="2001:db8::7")])["from"], "2001:db8::7")

    def test_a_journal(self):
        lines = ["[   21.123456] damson sshd-session[612]: Accepted publickey for root from 192.0.2.7 port 40022 ssh2: ED25519 " + PRINT,
                 "[   24.000001] damson sshd-session[612]: Disconnected from user root 192.0.2.7 port 40022"]
        b = boot(lines, log="journal")
        self.assertEqual((b["opened"], b["key"], b["from"], b["clevis"]), (4921, PRINT, "192.0.2.7", False))
        b = boot(["[   12.500000] damson clevis-luks-askpass[700]: Unlocked /dev/vda4 (UUID=0-1) successfully"], log="journal")
        self.assertEqual((b["opened"], b["key"], b["clevis"]), (4912, "", True))

    def test_it_is_read_from_the_machines_report(self):
        said = facts.parse("\n".join(["now=2000", "uptime=100", "luks=1", "luks_tang=http://192.0.2.61:7500 ", "boot_took=60",
                                      "boot_log=dropbear 900 start 4.02 %d" % START, "boot_line=" + login(START + 40),
                                      "tang_opened=infra 1990", "tang_opened=infra x"]), local_now=5000)
        self.assertEqual((said["boot"]["key"], said["boot"]["opened"]), (PRINT, 4944))
        self.assertEqual(said["tang_opened"], [{"ring": "infra", "at": 4990}])                # by this computer's clock
        self.assertNotIn("boot", facts.parse("now=2000\nuptime=100\nluks=none", local_now=5000))


class TestDropbearStartsAnyway(Base):
    """The log must never keep the boot system's SSH from starting: it is the way in."""
    def test_without_its_ram_disk_the_options_stay(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {"target": "debian"}}})
        conf = unlock.dropbear_conf(f.hosts["a"])
        self.assertNotIn("'", conf)                             # (PREPARE_DROPBEAR writes it as '…')
        self.assertTrue(conf.startswith('DROPBEAR_OPTIONS="-p '))
        fake = os.path.join(self.tmp, "fake")
        os.makedirs(fake)
        for tool in ("mkdir", "mount"):
            with open(os.path.join(fake, tool), "w") as fh:
                fh.write("#!/bin/sh\nexit 1\n")
            os.chmod(os.path.join(fake, tool), 0o755)
        for shell in [s for s in ("sh", "dash", "busybox") if shutil.which(s)]:
            r = subprocess.run([shell] + (["sh"] if shell == "busybox" else []) + ["-c", conf + '\necho "started $DROPBEAR_OPTIONS"; echo err >&2'],
                               capture_output=True, text=True, env=dict(os.environ, PATH=fake + os.pathsep + os.environ["PATH"]))
            self.assertTrue(r.stdout.startswith("started -p "), (shell, r))
            self.assertNotIn(" -E", r.stdout)
            self.assertEqual(r.stderr, "err\n")


KNOWN = {PRINT: ("controller", "pixel"), "SHA256:n": ("network", ""), "SHA256:t": ("tang", "lychee")}


class TestWhoItWas(unittest.TestCase):
    def who(self, answers=(), bound=("infra",), clevis=False, key="", kept=True, opened=None, **kw):
        b = {"at": 1000, "took": 60, "kept": kept, "clevis": clevis, "opened": opened, "key": key, "from": "192.0.2.7" if key else ""}
        got = bootopen.resolve(b, KNOWN, bound=bound, answers=answers, **kw)
        return got and (got["how"], got["by"], got["at"])

    def test_the_tang_server_that_answered_while_it_started(self):
        self.assertEqual(self.who([("crumble", "infra", 1030), ("crumble", "infra", 300)]), ("tang", ["crumble"], 1030))
        self.assertIsNone(self.who([("crumble", "infra", 300)]))                # another machine's start: wait for its report
        self.assertIsNone(self.who([("crumble", "other", 1030)]))                # not one it is bound to
        self.assertEqual(self.who([("crumble", "infra", 300)], waited=True), ("unknown", [], 1060))
        self.assertIsNone(self.who([("crumble", "infra", 1030)], bound=("infra", "house"), threshold=2))
        self.assertEqual(self.who([("crumble", "infra", 1030), ("lychee", "house", 1031)], bound=("infra", "house"), threshold=2),
                         ("tang", ["crumble", "lychee"], 1031))

    def test_clevis_says_so_itself(self):
        self.assertIsNone(self.who(clevis=True, opened=1020))
        self.assertEqual(self.who(clevis=True, opened=1020, waited=True), ("tang", [], 1020))
        self.assertEqual(self.who([("crumble", "infra", 1019)], clevis=True, opened=1020), ("tang", ["crumble"], 1020))
        self.assertEqual(self.who(clevis=True, opened=1020, bound=(), tpm=True), ("tpm", [], 1020))

    def test_a_login(self):
        self.assertEqual(self.who(key=PRINT, opened=1050), ("password", ["pixel"], 1050))
        # a Tang server answered and the disk stayed shut (another one was missing): the person who came later opened it
        self.assertEqual(self.who([("crumble", "infra", 1005)], key=PRINT, opened=1050), ("password", ["pixel"], 1050))
        self.assertEqual(self.who([("crumble", "infra", 1048)], key=PRINT, opened=1050), ("tang", ["crumble"], 1050))
        self.assertEqual(self.who(key="SHA256:t", opened=1050), ("tang", ["lychee"], 1050))        # it brought its Tang server
        self.assertEqual(self.who(key="SHA256:n", opened=1050, machines={"192.0.2.7": "damson"}), ("password", ["damson"], 1050))
        self.assertEqual(self.who(key="SHA256:n", opened=1050, bound=(), told=(1055, "alex")), ("password", ["alex"], 1055))
        # Unlock disk on the page may have forwarded a Tang server, whose report says so in a moment
        self.assertIsNone(self.who(key="SHA256:n", opened=1050, told=(1055, "alex")))
        self.assertEqual(self.who([("crumble", "infra", 1048)], key="SHA256:n", opened=1040, told=(1055, "alex")), ("tang", ["crumble"], 1040))
        self.assertEqual(self.who(key="SHA256:n", opened=1050, told=(1055, "alex"), waited=True), ("password", ["alex"], 1055))
        self.assertEqual(self.who(key="SHA256:n", opened=1050, told=(5, "alex")), ("password", [], 1050))

    def test_a_key_nobody_knows_and_a_console(self):
        b = {"at": 1000, "took": 60, "kept": True, "clevis": False, "opened": 1050, "key": OTHER, "from": "192.0.2.9"}
        self.assertEqual(bootopen.resolve(b, KNOWN), {"at": 1050, "how": "password", "by": [], "key": OTHER, "from": "192.0.2.9", "stranger": True})
        self.assertEqual(self.who(bound=()), ("console", [], 1060))
        self.assertIsNone(self.who(bound=(), kept=False))
        self.assertEqual(self.who(bound=(), kept=False, waited=True), ("", [], 1060))        # a boot system from before this: nothing is said

    def test_words(self):
        self.assertEqual(bootopen.words({"how": "tang", "by": ["crumble"]}), ("Unlocked by crumble", "Tang server"))
        self.assertEqual(bootopen.words({"how": "tang", "by": ["crumble", "lychee"]}), ("Unlocked by crumble and lychee", "Tang servers"))
        self.assertEqual(bootopen.words({"how": "password", "by": ["alex"]}), ("Unlocked by alex", "LUKS password"))
        for o in ({"how": "tpm"}, {"how": "console"}, {"how": "unknown"}, {"how": "tang", "by": []}, {"how": "password", "stranger": True}):
            r = ui.opened_row({"opened": dict(o, at=time.time() - 7200, key=OTHER)})
            self.assertTrue(r["title"].startswith("Unlocked") and r["sub"].endswith("2 h ago"), r)
        self.assertIsNone(ui.opened_row({"opened": None}))


@unittest.skipUnless(AGE, "age not installed")
class TestTheControlNodeSaysIt(StoreBase):
    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"crumble": {}, "damson": {"unlock": {"rings": ["infra"], "threshold": 1}}}})
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.c._back = lambda name: None
        self.c.publish = lambda *a, **k: None
        self.fl = config.Fleet.load(self.f.path)

    def report(self, name, boot_id, *lines, ago=0):
        body = ("\n".join(("now=%d" % time.time(),) + lines) + "\n").encode()
        now = str(int(time.time()))
        self.c._reported_at.pop(name, None)
        self.assertIsNone(self.c.report(name, now, boot_id, agent.signature(agent.key(self.fl, self.fl.hosts[name]), name, now, boot_id, body), body))

    def damson(self, boot_id="one", *lines, bound=1):
        began = int(time.time()) - 100
        self.report("damson", boot_id, "uptime=100", "luks=%d" % bound, *(["luks_tang=http://192.0.2.61:7500"] if bound else []),
                    "boot_took=60", "boot_log=dropbear 900 start 4.00 %d" % (began + 4), *lines)
        return began

    def log(self):
        return [e for e in self.c.audit_tail(50) if e["what"] == "disk unlocked"]

    def test_a_tang_server_is_named_once_its_report_is_here(self):
        self.damson()
        self.assertNotIn("damson", self.c.opened())
        self.report("crumble", "x", "uptime=9000", "luks=none", "tang_opened=infra %d" % (time.time() - 70))
        o = self.c.opened()["damson"]
        self.assertEqual((o["how"], o["by"]), ("tang", ["crumble"]))
        self.damson()                                           # its next report of the same start: said once
        e, = self.log()
        self.assertEqual((e["user"], e["by"], e["how"], e["hosts"]), ("control", "crumble", "tang", ["damson"]))
        item, = [i for i in timeline.merge(log=self.log())]
        self.assertEqual((item["what"], item["who"]), ("Unlocked the disk · Tang server", "crumble"))
        # after a restart of the control node too
        again = controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=self.c.run)
        self.assertEqual(again.opened()["damson"]["by"], ["crumble"])

    def test_it_waits_for_no_report_for_good(self):
        self.damson()
        self.c._opened_ask["damson"] = 0
        self.damson()
        self.assertEqual(self.c.opened()["damson"]["how"], "unknown")
        self.assertEqual((self.log(), self.c._opened_ask), ([], {}))
        self.c._unlocked("damson", int(time.time()) - 50, "pixel")             # (told of only now)
        self.damson()
        self.assertEqual((self.c.opened()["damson"]["how"], self.c.opened()["damson"]["by"]), ("password", ["pixel"]))

    def test_the_control_node_itself(self):
        self.c._unlocked("damson", int(time.time()) - 50, "control")
        self.damson(bound=0)
        self.assertEqual(self.c.opened()["damson"]["by"], ["the control node"])
        self.assertEqual(self.log(), [])                        # (its Unlock disk is a job, in the log already)

    def test_whose_ssh_key_it_was(self):
        unlock.set_controller_key(self.fl, "pixel", PHONE)
        at = int(time.time()) - 60
        self.damson("one", "boot_line=" + login(at, key=unlock.ssh_fingerprint(PHONE)), bound=0)
        e, = self.log()
        self.assertEqual((e["user"], e["how"], e["address"], e["key"]), ("pixel", "password", "192.0.2.7", unlock.ssh_fingerprint(PHONE)))
        self.assertAlmostEqual(timeline._ts(e["when"]), at, delta=2)
        # the phone tells it too, by its own clock: one line in the log
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": "damson"}]}
        self.assertEqual(self.c.unlocks_told("pixel", [{"machine": "damson", "at": at + 4, "how": "opened"}]), (1, 0))
        self.assertEqual(len(self.log()), 1)
        self.damson("two", "boot_line=" + login(at, key=OTHER, address="192.0.2.9"), bound=0)
        item = timeline.merge(log=self.log()[:1])[0]
        self.assertEqual((item["what"], item["who"]), ("Unlocked the disk · SSH key not on record", "192.0.2.9"))

    def test_the_job_that_restarted_it_says_it_and_the_machines_row(self):
        self.report("damson", "zero", "uptime=9000", "luks=0")
        now = time.time()
        job = {"id": "20261222-090000-faf086", "action": "reboot", "hosts": ["damson"], "user": "admin", "state": "ok", "started": now - 130, "ended": now - 120, "rc": 0}
        self.c._write(job)
        self.c._keep(job)
        self.c._goes_down("damson", "reboot", boot="zero", job=job["id"])
        self.report("crumble", "x", "uptime=9000", "luks=none", "tang_opened=infra %d" % (now - 70))
        self.damson("one")
        j = self.c.job(job["id"])
        self.assertEqual((j["unlocked"]["by"], j["unlocked"]["how"]), ("crumble", "tang"))
        self.assertTrue(j["back"])
        self.c._put(os.path.join(self.c.run, "status.json"), '{"hosts": [{"host": "damson", "ok": true, "state": "ok"}, {"host": "crumble"}]}')
        h = {x["host"]: x for x in self.c.status()["hosts"]}
        self.assertEqual((h["damson"]["opened"]["by"], "boot" in h["damson"]["opened"], "opened" in h["crumble"]), (["crumble"], False, False))
        parts = ui.machine_overview(ui.machine("damson", {"phase": "applied", "applied": 5}, h["damson"]))
        rows = [r for p in parts for r in p.get("rows") or []]
        said = next(r["sub"] for r in rows if r["title"] == "Unlocked by crumble")
        self.assertRegex(said, r"^Tang server · \d+ s ago$")

    def test_the_keys_it_knows_and_none_is_made(self):
        self.assertEqual(bootopen.keys(self.fl), {})
        self.assertFalse(os.path.exists(self.fl.resolve_path("secrets/unlock_ed25519")))
        path = self.fl.resolve_path("secrets/openers/crumble_ed25519.pub")
        os.makedirs(os.path.dirname(path))
        util.write_text(path, PHONE + " kiwi-opener-crumble\n")
        self.assertEqual(bootopen.keys(self.fl), {unlock.ssh_fingerprint(PHONE): ("tang", "crumble")})


if __name__ == "__main__":
    unittest.main()
