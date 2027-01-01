"""Who opened a machine's disk at its start (bootopen.py, backlog 255): the boot system keeps its SSH logins, a Tang server says
when it opened a disk, and the control node puts the two together. The owner, 20 Dec 2026, about a machine that came back on
its own: was that a TPM, or a Tang server he does not know?"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from kiwiserver import bootopen, config, control as controlmod, facts, health, machineagent as agent, timeline, ui, unlock, util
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


def entry(at, message, by="sshd-session", pid=612, unit="sshd.service", **more):
    """One entry of a boot system's journal, as journalctl -o json writes it."""
    return json.dumps(dict({"_PID": str(pid), "__CURSOR": "s=1;i=2", "MESSAGE": message, "SYSLOG_IDENTIFIER": by,
                            "__MONOTONIC_TIMESTAMP": str(int(at * 1e6)), "_SYSTEMD_UNIT": unit}, **more), separators=(",", ":"))


def accepted(at, pid=612, address="192.0.2.7", key=PRINT):
    return entry(at, "Accepted publickey for root from %s port 40022 ssh2: ED25519 %s" % (address, key), pid=pid)


def clevis(at, message="Unlocked /dev/disk/by-uuid/0-1 (UUID=0-1) successfully"):
    return entry(at, message, by="clevis-luks-askpass", pid=700, unit="clevis-luks-askpass.service")


FORGED = "Accepted publickey for root from 192.0.2.66 port 1 ssh2: ED25519 " + PRINT      # what a stranger may choose as his user name


def boot(lines=(), log="dropbear 900 start 4.02 %d" % START, took=60, uptime=100, local=5000, said="kept"):
    return bootopen.boot_of(str(took), log, list(lines), said, uptime, local)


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
        self.assertIsNone(bootopen.boot_of("", "", [], "", 100, 5000))
        self.assertIsNone(bootopen.boot_of("60", "", [], "", None, 5000))

    def test_a_log_that_someone_filled_is_said(self):
        """Without a key: each refused connection writes two lines. A login after that is not in it."""
        filled = "dropbear %d start 4.02 %d" % (bootopen.FULL, START)
        self.assertEqual([boot(log=x)["full"] for x in ("dropbear 900 start 4.02 %d" % START, filled, "journal", "journal full")],
                         [False, True, False, True])
        o = bootopen.resolve(boot(log=filled), KNOWN)
        self.assertEqual((o["how"], o["full"], bootopen.words(o)), ("full", True, ("Unlocked at boot", "SSH log was full")))
        self.assertEqual(ui.opened_row({"opened": o})["dot"], "warn")
        o = bootopen.resolve(boot([login(START + 40)], log=filled), KNOWN)          # one before that; another may have followed
        self.assertEqual((o["by"], o["full"], bootopen.words(o)[1]), (["pixel"], True, "LUKS password · SSH log was full"))
        self.assertEqual(ui.opened_row({"opened": o})["dot"], "warn")
        # what Clevis said is not in that log: known all the same, and that a login may be missing is said with it
        o = bootopen.resolve(boot(log=filled, said="kept 20.51"), KNOWN, bound=("infra",), answers=[("crumble", "infra", 4919)])
        self.assertEqual((o["how"], o["by"], bootopen.words(o)[1]), ("tang", ["crumble"], "Tang server · SSH log was full"))
        self.assertEqual(ui.opened_row({"opened": o})["dot"], "warn")

    def test_an_address_of_its_own_tunnel_is_none(self):
        self.assertEqual(boot([login(START + 40, address="127.0.0.1")])["from"], "")
        self.assertEqual(boot([login(START + 40, address="::ffff:192.0.2.9")])["from"], "192.0.2.9")
        self.assertEqual(boot([login(START + 40, address="2001:db8::7")])["from"], "2001:db8::7")

    def test_a_journal(self):
        lines = [accepted(21.123456), entry(24, "Disconnected from user root 192.0.2.7 port 40022")]
        b = boot(lines, log="journal", said="")
        self.assertEqual((b["opened"], b["key"], b["from"], b["clevis"], b["sure"]), (4921, PRINT, "192.0.2.7", False, True))
        b = boot([clevis(12.5)], log="journal", said="")
        self.assertEqual((b["opened"], b["key"], b["clevis"]), (4912, "", True))
        # another login's end is not this one's, whatever port it had
        b = boot([accepted(21), entry(22, "Disconnected from user root 192.0.2.7 port 40022", pid=613)], log="journal", took=3600, uptime=3700, said="")
        self.assertEqual(b["key"], PRINT)

    def test_a_refused_logins_name_is_no_login(self):
        """sshd writes the name a stranger gave into its messages (up to 100 characters), so his text is in the journal."""
        for by in ("sshd", "sshd-session"):
            for message in ("Invalid user %s from 192.0.2.66 port 4711" % FORGED, "Failed password for invalid user %s from 192.0.2.66 port 1" % FORGED,
                            "Connection closed by invalid user %s 192.0.2.66 port 1 [preauth]" % FORGED, "Invalid user \n%s from 192.0.2.66" % FORGED,
                            "Invalid user Unlocked /dev/vda4 (UUID=0-1) successfully from 192.0.2.66 port 4711",
                            "Unlocked /dev/vda4 (UUID=0-1) successfully"):
                b = boot([entry(20, message, by=by)], log="journal", said="")
                self.assertEqual((b["key"], b["clevis"], b["opened"]), ("", False, None), message)
        b = boot([entry(20, "bad: " + FORGED, by="kiwi-relay", unit="kiwi-relay.service"), clevis(21, "x Unlocked /dev/vda4 y successfully"), "no json", "[1]"],
                 log="journal", said="")
        self.assertEqual((b["key"], b["clevis"]), ("", False))
        b = boot(["[414] %s Exit before auth from <192.0.2.66:1>: Incompatible remote version '%s'" % (
            time.strftime("%b %d %H:%M:%S", time.gmtime(START + 30)), login(START + 20)[:200])])
        self.assertEqual(b["key"], "")

    def test_the_word_of_clevis_on_debian(self):
        self.assertEqual([(b["sure"], b["clevis"], b["opened"]) for b in (boot(said=x) for x in ("", "kept", "kept 20.51", "kept 20.51 31.00", "20.51", "kept x"))],
                         [(False, False, None), (True, False, None), (True, True, 4920), (True, True, 4931), (False, False, None), (True, False, None)])

    def test_it_is_read_from_the_machines_report(self):
        said = facts.parse("\n".join(["now=2000", "uptime=100", "luks=1", "luks_tang=http://192.0.2.61:7500 ", "boot_took=60",
                                      "boot_log=dropbear 900 start 4.02 %d" % START, "boot_line=" + login(START + 40), "boot_clevis=kept ",
                                      "tang_opened=infra 1990", "tang_opened=infra x"]), local_now=5000)
        self.assertEqual((said["boot"]["key"], said["boot"]["opened"], said["boot"]["sure"]), (PRINT, 4944, True))
        self.assertEqual(said["tang_opened"], [{"ring": "infra", "at": 4990}])                # by this computer's clock
        self.assertNotIn("boot", facts.parse("now=2000\nuptime=100\nluks=none", local_now=5000))


class TestTheProbe(unittest.TestCase):
    """What the machine reads out of its boot system's log and journal: run as it is, with a journalctl that answers `lines`."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def report(self, journal=None, dropbear=None, opened=None):
        root = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(root, "bin"))
        for path, lines in (("journal", journal), ("kiwi-boot/ssh", dropbear), ("kiwi-opened", opened)):
            if lines is not None:
                os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
                util.write_text(os.path.join(root, path), "".join(ln + "\n" for ln in lines))
        for tool, text in (("systemctl", "echo 60000000"), ("journalctl", 'echo "$@" >> %s/asked; cat %s/journal 2>/dev/null' % (root, root))):
            util.write_text(os.path.join(root, "bin", tool), "#!/bin/sh\n%s\n" % text)
            os.chmod(os.path.join(root, "bin", tool), 0o755)
        probe = "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\nkiwi_disk=1\n" + bootopen.PROBE.replace("/run/", root + "/")
        r = subprocess.run(["bash", "-c", "set -u\n" + probe], capture_output=True, text=True, env=dict(os.environ, PATH=root + "/bin:" + os.environ["PATH"]))
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.root = root
        raw = [ln.partition("=")[::2] for ln in r.stdout.splitlines()]
        one = dict(raw)
        return bootopen.boot_of(one.get("boot_took"), one.get("boot_log"), [v for k, v in raw if k == "boot_line"], one.get("boot_clevis"), 100, 5000), raw

    def test_a_journal_and_strangers_in_it(self):
        noise = [entry(5 + n / 100, "Invalid user %s from 192.0.2.66 port 1" % FORGED) for n in range(300)]
        noise += [entry(9, 'Invalid user ","MESSAGE":"%s from 192.0.2.66 port 1' % FORGED), entry(9, "Connection closed by 192.0.2.66 port 40022 [preauth]", pid=9)]
        b, raw = self.report([accepted(8)] + noise + [entry(40, "Connection closed by 192.0.2.7 port 40022"), clevis(41)] + noise)
        self.assertEqual((b["key"], b["from"], b["clevis"], b["opened"], b["full"]), (PRINT, "192.0.2.7", True, 4941, False))
        self.assertEqual(len([1 for k, _v in raw if k == "boot_line"]), 3)
        self.assertLess(sum(len(v) for _k, v in raw), 1200)             # (each report has it, once a minute)
        with open(os.path.join(self.root, "asked")) as fh:
            asked = fh.read()
        self.assertIn("_UID=0 SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session + ", asked)
        b, raw = self.report([ln.replace('":"', '" : "').replace('","', '", "') for ln in [accepted(8), clevis(41)]])     # an older journalctl
        self.assertEqual((b["key"], b["clevis"]), (PRINT, True))

    def test_a_journal_that_left_messages_out(self):
        gone = entry(30, "Suppressed 4711 messages from sshd.service", by="systemd-journald", pid=99, unit="systemd-journald.service")
        b, raw = self.report([gone] * 50 + [accepted(8)] + [gone] * 50)
        self.assertEqual((b["key"], b["full"], b["kept"]), (PRINT, True, True))
        self.assertFalse(self.report([entry(9, "Suppressed 1 messages from sshd.service")])[0]["full"])
        self.assertEqual(self.report()[1], [("boot_took", "60")])       # no boot system's journal: nothing is claimed

    def test_dropbears_log_and_strangers_in_it(self):
        noise = ["[%d] Dec 22 08:21:00 Exit before auth from <192.0.2.66:1>: Incompatible remote version 'SSH-1-Pubkey auth succeeded for'" % n for n in range(500, 560)]
        b, _raw = self.report(dropbear=["start 4.02 %d" % START, login(START + 40)] + noise, opened=["kept"])
        self.assertEqual((b["key"], b["kept"], b["sure"], b["clevis"]), (PRINT, True, True, False))
        b, _raw = self.report(dropbear=["start 4.02 %d" % START], opened=["kept", "20.51"])
        self.assertEqual((b["key"], b["clevis"], b["opened"]), ("", True, 4920))


@unittest.skipUnless(have("bash"), "bash not installed")
class TestClevisWord(unittest.TestCase):
    """The hook that keeps when Clevis gave the disk its key in Debian's boot system, on Clevis's script as Debian 12 and 13 have it
    (clevis 19, 20) and as the next Debian does (25). In the older one luks2_decrypt always ends with 1, whether it opened the disk
    or not: `return 0` leaves the pipe's subshell only. So "Unlocked … with clevis" is never said there."""
    OLD = """#!/bin/bash
luks2_decrypt() {
    local CRYPTTAB_SOURCE=$1
    local PASSFIFO=$2
    cryptsetup luksDump "$CRYPTTAB_SOURCE" | sed -rn 's|^\\s+([0-9]+): clevis|\\1|p' | while read -r id; do
        decrypted=$(clevis decrypt "$id" 2>/dev/null)
        [ $? -eq 0 ] || continue

        # Fail safe
        [ "$decrypted" != "" ] || continue

        echo -n "${decrypted}" >"$PASSFIFO"
        return 0
    done

    return 1
}
"""
    NEW = """#!/bin/bash
luks2_decrypt() {
    local CRYPTTAB_SOURCE=$1
    local PASSFIFO=$2
    local pt

    if pt=$(clevis decrypt "${CRYPTTAB_SOURCE}"); then
        echo -n "${pt}" >"${PASSFIFO}"
        return 0
    else
        return 1
    fi
}
"""
    LOOP = """cryptsetup() { printf '  0: clevis\\n'; }
clevis() { [ -n "$OPENS" ] && echo key; }
clevisloop() {
            if luks2_decrypt "${CRYPTTAB_SOURCE}" "${PASSFIFO}"; then
                echo "Unlocked ${CRYPTTAB_SOURCE} with clevis"
            else
                OLD_CRYPTTAB_SOURCE=""
            fi
}
CRYPTTAB_SOURCE=/dev/vda3 PASSFIFO=$FIFO

clevisloop &
echo $! >/run/clevis.pid
"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "image/scripts/local-top/clevis")
        os.makedirs(os.path.dirname(self.path))

    def hook(self, script):
        util.write_text(self.path, script)
        r = subprocess.run(["sh", "-c", bootopen.CLEVIS_HOOK], capture_output=True, text=True, env=dict(os.environ, DESTDIR=os.path.join(self.tmp, "image")))
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
        return util.read_text(self.path)

    def run_script(self, text, opens, kept="kept", asks=True):
        """What the disk got. `asks`: askpass still waits at its FIFO; else the disk was opened meanwhile."""
        where = os.path.join(self.tmp, kept)
        text = text.replace("/run/", where + "/").replace("echo $! >%s/clevis.pid\n" % where, "")
        fifo = os.path.join(self.tmp, "passfifo")
        if os.path.exists(fifo):
            os.remove(fifo)
        if asks:
            os.mkfifo(fifo)
        askpass = subprocess.Popen(["timeout", "5", "cat", fifo], stdout=subprocess.PIPE, text=True) if asks and opens else None
        r = subprocess.run(["bash", "-c", text + "wait\n"], capture_output=True, text=True, timeout=20, env=dict(os.environ, OPENS=opens, FIFO=fifo))
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return askpass.communicate(timeout=20)[0] if askpass else ""

    def test_when_it_gave_the_key_is_kept(self):
        path = os.path.join(self.tmp, "kept", "kiwi-opened")
        os.makedirs(os.path.dirname(path))
        for script in (self.OLD, self.NEW):
            text = self.hook(script + self.LOOP)
            self.assertEqual(self.run_script(text, ""), "")
            self.assertEqual(util.read_text(path), "kept\n")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertEqual(self.run_script(text, "1"), "key")
            self.assertRegex(util.read_text(path), r"^kept\n\d+\.\d+\n$")
            self.assertEqual(self.run_script(text, "1", kept="nowhere"), "key")     # nowhere to keep it: the disk opens all the same

    def test_a_key_that_came_too_late_is_no_word(self):
        """Someone typed the LUKS password while Clevis still asked a Tang server: askpass is gone, and its FIFO with it."""
        path = os.path.join(self.tmp, "kept", "kiwi-opened")
        os.makedirs(os.path.dirname(path))
        for script in (self.OLD, self.NEW):
            self.run_script(self.hook(script + self.LOOP), "1", asks=False)
            self.assertEqual(util.read_text(path), "kept\n")

    def test_another_script_stays_as_it_is(self):
        script = self.OLD + self.LOOP
        for other in (script.replace("echo -n", "printf %s"), script.replace("clevisloop &", "run clevisloop &")):
            self.assertEqual(self.hook(other), other)
        os.remove(self.path)
        r = subprocess.run(["sh", "-c", bootopen.CLEVIS_HOOK], capture_output=True, text=True, env=dict(os.environ, DESTDIR=os.path.join(self.tmp, "image")))
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_the_machine_gets_the_hook(self):
        self.assertIn(bootopen.CLEVIS_HOOK, unlock.PREPARE_DEBIAN)
        self.assertNotIn("KIWI_EOF", bootopen.CLEVIS_HOOK)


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
    def who(self, answers=(), bound=("infra",), clevis=False, key="", kept=True, opened=None, sure=True, **kw):
        b = {"at": 1000, "took": 60, "kept": kept, "full": False, "sure": sure, "clevis": clevis, "opened": opened, "key": key,
             "from": "192.0.2.7" if key else ""}
        got = bootopen.resolve(b, KNOWN, bound=bound, answers=answers, **kw)
        return got and (got["how"], got["by"], got["at"])

    def test_the_tang_server_that_answered_when_clevis_opened_it(self):
        def who(*answers, **kw):
            return self.who(answers, clevis=True, opened=1030, **kw)
        self.assertEqual(who(("crumble", "infra", 1029), ("crumble", "infra", 300)), ("tang", ["crumble"], 1030))
        self.assertIsNone(who(("crumble", "infra", 300)))                       # another machine's start: wait for its report
        self.assertIsNone(who(("crumble", "other", 1029)))                      # not one it is bound to
        self.assertIsNone(who(("crumble", "infra", 990), ("crumble", "infra", 1050)))       # not when its disk opened
        self.assertEqual(who(("crumble", "infra", 300), waited=True), ("tang", [], 1030))
        both = {"bound": ("infra", "house"), "threshold": 2}
        self.assertIsNone(who(("crumble", "infra", 1029), **both))
        self.assertEqual(who(("crumble", "infra", 1029), ("lychee", "house", 1031), **both), ("tang", ["crumble", "lychee"], 1030))
        self.assertEqual(who(("crumble", "infra", 1029), waited=True, **both), ("tang", ["crumble"], 1030))
        self.assertEqual(who(bound=(), tpm=True), ("tpm", [], 1030))
        self.assertEqual(who(key="SHA256:t"), ("tang", ["lychee"], 1030))       # it logged in to bring its Tang server along

    def test_a_tang_servers_log_alone_says_nothing(self):
        """Anyone who reaches a Tang server can ask it, while any machine starts: the machine itself says that Clevis opened it."""
        asked = [("crumble", "infra", 1030), ("crumble", "infra", 1059)]
        self.assertEqual(self.who(asked), ("console", [], 1060))
        self.assertEqual(self.who(asked, sure=False), ("unknown", [], 1060))
        self.assertEqual(self.who(asked, kept=False, sure=False), ("", [], 1060))
        self.assertEqual(self.who(asked, key=PRINT, opened=1050), ("password", ["pixel"], 1050))
        self.assertEqual(self.who(asked, key="SHA256:n", opened=1050, told=(1055, "alex")), ("password", ["alex"], 1055))

    def test_a_login(self):
        self.assertEqual(self.who(key=PRINT, opened=1050), ("password", ["pixel"], 1050))
        self.assertEqual(self.who(key="SHA256:n", opened=1050, machines={"192.0.2.7": "damson"}), ("password", ["damson"], 1050))
        self.assertEqual(self.who(key="SHA256:n", opened=1050, told=(1055, "alex")), ("password", ["alex"], 1055))
        self.assertEqual(self.who(key="SHA256:n", opened=1050, told=(5, "alex")), ("password", [], 1050))
        # Unlock disk on the page brought it a Tang server: Clevis says so
        self.assertEqual(self.who([("crumble", "infra", 1048)], clevis=True, key="SHA256:n", opened=1049, told=(1055, "alex")), ("tang", ["crumble"], 1049))

    def test_a_key_nobody_knows_and_a_console(self):
        b = {"at": 1000, "took": 60, "kept": True, "full": False, "sure": True, "clevis": False, "opened": 1050, "key": OTHER, "from": "192.0.2.9"}
        self.assertEqual(bootopen.resolve(b, KNOWN), {"at": 1050, "how": "password", "by": [], "key": OTHER, "from": "192.0.2.9", "stranger": True})
        # said whoever opened the disk: a Tang server, a TPM, a person, and with logins missing
        clevis, seen = dict(b, clevis=True, opened=1030), [("crumble", "infra", 1029)]
        for got, title, sub in ((bootopen.resolve(clevis, KNOWN, bound=("infra",), answers=seen), "Unlocked by crumble", "Tang server · SSH key not on record"),
                                (bootopen.resolve(clevis, KNOWN, tpm=True), "Unlocked itself (TPM)", "SSH key not on record"),
                                (bootopen.resolve(b, KNOWN, told=(1055, "alex")), "Unlocked by alex", "LUKS password · SSH key not on record"),
                                (bootopen.resolve(dict(b, full=True), KNOWN, told=(1055, "alex")), "Unlocked by alex",
                                 "LUKS password · SSH key not on record · SSH log was full"),
                                (bootopen.resolve(b, KNOWN), "Unlocked over SSH", "LUKS password · SSH key not on record")):
            self.assertEqual((got["stranger"], got["key"], bootopen.words(got)), (True, OTHER, (title, sub)))
            self.assertEqual(ui.opened_row({"opened": got})["dot"], "warn")
        for key in (PRINT, "SHA256:n", "SHA256:t", ""):
            self.assertNotIn("stranger", bootopen.resolve(dict(clevis, key=key), KNOWN, bound=("infra",), answers=seen))
        self.assertEqual(self.who(bound=()), ("console", [], 1060))
        self.assertEqual(self.who(), ("console", [], 1060))                     # bound, and Clevis said nothing
        self.assertEqual(self.who(bound=(), sure=False), ("console", [], 1060))
        self.assertEqual(self.who(bound=(), kept=False), ("", [], 1060))        # no SSH in its boot system: nothing is said

    def test_words(self):
        self.assertEqual(bootopen.words({"how": "tang", "by": ["crumble"]}), ("Unlocked by crumble", "Tang server"))
        self.assertEqual(bootopen.words({"how": "tang", "by": ["crumble", "lychee"]}), ("Unlocked by crumble and lychee", "Tang servers"))
        self.assertEqual(bootopen.words({"how": "password", "by": ["alex"]}), ("Unlocked by alex", "LUKS password"))
        self.assertEqual([bootopen.words({"how": x})[1] for x in ("unknown", "")], ["By a Tang server or at its console", ""])
        now = START + 6 * 3600                                  # 22 Dec 2026, 14:20 UTC
        self.addCleanup(util.network_zone, util._network["path"])
        util.network_zone(self.zoned("Europe/Berlin"))
        for o in ({"how": "tpm"}, {"how": "console"}, {"how": "unknown"}, {"how": "tang", "by": []}, {"how": "password", "stranger": True}):
            r = ui.opened_row({"opened": dict(o, at=START + 540, key=OTHER)}, now)
            self.assertTrue(r["title"].startswith("Unlocked") and r["title"].endswith(" at 09:29"), r)      # (the network's clock)
        self.assertIsNone(ui.opened_row({"opened": None}))
        r = ui.opened_row({"opened": {"how": "tang", "by": ["crumble"], "at": START + 540}}, now)
        self.assertEqual((r["title"], r["sub"]), ("Unlocked by crumble at 09:29", "Tang server"))
        r = ui.opened_row({"opened": {"how": "tang", "by": ["crumble"], "at": START + 540}}, now + 86400)     # another day: its date
        self.assertEqual((r["title"], r["sub"]), ("Unlocked by crumble", "Tang server · 22 Dec 09:29"))
        r = ui.opened_row({"opened": {"how": "tang", "by": ["crumble-in-the-cellar"], "at": START + 540}}, now)
        self.assertEqual((r["title"], r["sub"]), ("Unlocked by crumble-in-the-cellar", "Tang server · 09:29"))
        r = ui.opened_row({"opened": {"how": "tang", "by": ["crumble-in-the-cellar", "lychee-in-the-office"], "at": START + 540}}, now)
        self.assertEqual((r["title"], r["info"]), ("Unlocked at boot at 09:29", "Unlocked by crumble-in-the-cellar and lychee-in-the-office."))

    def zoned(self, name):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        util.write_text(os.path.join(d, "fleet.yaml"), "defaults: {timezone: %s}\n" % name)
        return os.path.join(d, "fleet.yaml")

    def test_the_message_that_it_is_reachable_again_says_it(self):
        """Backlog 255: a machine was away for twenty minutes, and the message said only that it is back."""
        self.addCleanup(util.network_zone, util._network["path"])
        util.network_zone(self.zoned("Europe/Berlin"))
        gone, back = START, START + 1200

        def said(o):
            state = {}
            health.update(state, [{"name": "damson", "ok": False}], None, [], gone)
            health.update(state, [{"name": "damson", "ok": False}], None, [], gone + 700)
            e, = health.update(state, [{"name": "damson", "ok": True, "problems": []}], None, [], back, opened={"damson": o} if o else None)
            return e["text"]
        start = "damson is reachable again, after 20 minutes"
        self.assertEqual(said({"how": "tang", "by": ["crumble"], "at": back - 60}), start + ". Unlocked by crumble at 09:39")
        self.assertEqual(said({"how": "console", "by": [], "at": back - 60}), start + ". Unlocked at its console at 09:39")
        self.assertEqual(said({"how": "password", "by": [], "at": back - 60, "stranger": True}),
                         start + ". Unlocked over SSH at 09:39 (SSH key not on record)")
        for nothing in (None, {}, {"how": "unknown", "by": [], "at": back - 60}, {"how": "tang", "by": ["crumble"], "at": gone - 3600}):
            self.assertEqual(said(nothing), start)              # not known, or it only had no network: it did not start anew

    def test_a_rented_tang_server_says_who_else_could(self):
        serves = {"ring": "infra", "on": True, "unlocks": ["damson"], "alone": ["damson"], "rented": True}
        got = lambda **kw: ui.tang_rows([{"name": "crumble", "serves": [dict(serves, **kw)]}])[0]       # noqa: E731
        # (the row says whom it unlocks, its ⓘ that the provider could too: docs/design/unlock.md, 25 Dec 2026)
        self.assertEqual((got()["sub"], got()["info"]), ("Unlocks damson", "Rented server: its provider reads its disk, and with it these Tang keys."))
        self.assertNotIn("info", got(rented=False))
        self.assertEqual(got(on=False)["sub"], "Off: damson waits for you")


@unittest.skipUnless(AGE, "age not installed")
class TestTheControlNodeSaysIt(StoreBase):
    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"crumble": {}, "damson": {"unlock": {"rings": ["infra"], "threshold": 1}}}})
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.c._back = lambda name, *a, **k: None
        self.c.publish = lambda *a, **k: None
        self.fl = config.Fleet.load(self.f.path)

    def report(self, name, boot_id, *lines, ago=0):
        body = ("\n".join(("now=%d" % time.time(),) + lines) + "\n").encode()
        self.sent = max(int(time.time()), getattr(self, "sent", 0) + 1)         # (one a second: the same one twice is a repeat)
        now = str(self.sent)
        self.c._reported_at.pop(name, None)
        self.assertIsNone(self.c.report(name, now, boot_id, agent.signature(agent.key(self.fl, self.fl.hosts[name]), name, now, boot_id, body), body))

    def damson(self, boot_id="one", *lines, bound=1, said=None):
        began, said = int(time.time()) - 100, ("kept 28.20" if bound else "kept") if said is None else said
        self.report("damson", boot_id, "uptime=100", "luks=%d" % bound, *(["luks_tang=http://192.0.2.61:7500"] if bound else []),
                    "boot_took=60", "boot_log=dropbear 900 start 4.00 %d" % (began + 4), *(["boot_clevis=" + said] if said else []), *lines)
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
        self.assertEqual((self.c.opened()["damson"]["how"], self.c.opened()["damson"]["by"], self.c._opened_ask), ("tang", [], {}))
        self.assertEqual(len(self.log()), 1)
        self.damson("two", said="")                             # its boot system does not keep what Clevis says
        self.assertEqual((self.c.opened()["damson"]["how"], len(self.log())), ("unknown", 1))
        self.c._unlocked("damson", int(time.time()) - 50, "pixel")             # (told of only now)
        self.damson("two", said="")
        self.assertEqual((self.c.opened()["damson"]["how"], self.c.opened()["damson"]["by"]), ("password", ["pixel"]))

    def test_strangers_leave_a_mark_and_no_name(self):
        """What somebody without a key can do: ask a bound Tang server while the machine starts, and fill its SSH log."""
        self.report("crumble", "x", "uptime=9000", "luks=none", "tang_opened=infra %d" % (time.time() - 70))
        self.damson(said="kept")
        self.assertEqual((self.c.opened()["damson"]["how"], self.c.opened()["damson"]["by"]), ("console", []))
        self.damson("two", "boot_log=dropbear %d start 4.00 %d" % (bootopen.FULL, time.time() - 96), said="kept")
        self.assertTrue(self.c.opened()["damson"]["full"])
        e = self.log()[0]
        self.assertEqual((e["user"], e["how"], e["full"]), ("control", "full", True))
        item = timeline.merge(log=self.log()[:1])[0]
        self.assertEqual((item["what"], item["who"]), ("Unlocked the disk · its SSH log was full", ""))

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

    def test_a_key_nobody_knows_is_in_the_log_whoever_unlocked_it(self):
        at = int(time.time()) - 60
        line = "boot_line=" + login(at, key=OTHER, address="192.0.2.9")
        self.report("crumble", "x", "uptime=9000", "luks=none", "tang_opened=infra %d" % (time.time() - 70))
        self.damson("one", line)
        item = timeline.merge(log=self.log()[:1])[0]
        self.assertEqual((item["what"], item["who"]), ("Unlocked the disk · Tang server · SSH key not on record", "crumble"))
        self.c._unlocked("damson", at + 5, "pixel")             # run here or told: in the log already, without what the machine kept
        self.damson("two", line, bound=0)
        e = self.log()[0]
        self.assertEqual((len(self.log()), e["how"], e["by"], e["stranger"], e["key"], e["address"]), (2, "password", "pixel", True, OTHER, "192.0.2.9"))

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
        said = next(r for r in rows if r["title"].startswith("Unlocked by crumble"))
        self.assertRegex(said["title"] + "|" + said["sub"], r"^Unlocked by crumble( at \d\d:\d\d\|Tang server|\|Tang server · \d\d \w+ \d\d:\d\d)$")

    def test_a_restart_of_several_says_it_for_each_machine(self):
        """While the job runs (damson, opened by crumble's Tang server), and after it has ended (quince, unlocked by a person)."""
        import sys
        import threading
        lines = [":: one after the other, each asked before the next: damson, quince", ":: damson: rebooting"]
        more = [":: damson: back from its reboot, its services and containers well", ":: quince: rebooting",
                ":: quince: not waited for: its disk opens only when someone unlocks it"]
        go = os.path.join(self.tmp, "go")
        self.c.kiwi = [sys.executable, "-c", "import os, sys, time\n'restart' in sys.argv or sys.exit(print('{}'))\n"
                                             "for x in %r: print(x, flush=True)\nwhile not os.path.exists(%r): time.sleep(0.05)\n"
                                             "for x in %r: print(x, flush=True)\ntime.sleep(0.3)" % (lines, go, more)]
        self.c.TOLD_TICK = 0.1
        self.report("damson", "zero", "uptime=9000", "luks=0")
        jid = self.c.job_id()
        t = threading.Thread(target=lambda: self.c.start("reboot", ["damson", "quince"], user="admin", wait=True, job=jid))
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(util.write_text, go, "")
        for _ in range(100):
            if (self.c._several.get(jid) or {}).get("went"):
                break
            time.sleep(0.05)
        self.c._several[jid]["went"]["damson"] -= 200                       # (it takes a machine some time)
        self.report("crumble", "x", "uptime=9000", "luks=none", "tang_opened=infra %d" % (time.time() - 70))
        self.damson("one")

        def steps():
            return {s["name"]: (s["state"], (s.get("unlocked") or {}).get("by"), (s.get("unlocked") or {}).get("how")) for s in self.c.job(jid)["summary"]["steps"]}
        self.assertEqual(steps()["damson"], ("running", "crumble", "tang"))
        util.write_text(go, "")
        t.join()
        at = int(time.time()) + 90
        self.c._unlocked("quince", at, "pixel")
        self.c._unlocked("quince", at + 5, "tablet")                        # (the first word stays)
        self.assertEqual(steps(), {"damson": ("ok", "crumble", "tang"), "quince": ("ok", "pixel", None)})
        self.assertRegex(self.c.log(jid)[0], r"\d  quince: unlocked by pixel\n$")
        self.c._several.clear()                                             # after a restart of the control node: from the disk
        os.remove(os.path.join(self.c.jobs_dir, jid + ".json"))
        self.assertEqual(self.c._sent_down("quince", at), jid)
        self.assertEqual(steps(), {"damson": ("ok", "crumble", "tang"), "quince": ("ok", "pixel", None)})
        self.c._unlocked("mango", at, "pixel")                              # (no job sent that one down)
        self.assertIsNone(self.c._sent_down("damson", at))                  # back from it since: another start (a power cut)
        kept = os.path.join(self.c.dir, "jobs", "%s.json")                  # restarted once more, by a job of its own
        util.write_text(kept % (time.strftime("%Y%m%d-%H%M%S-", time.localtime(at + 30)) + "0a1b2c"), json.dumps({"action": "reboot", "hosts": ["quince"], "state": "ok", "ended": at + 60}), 0o600)
        self.assertEqual(self.c._sent_down("quince", at), jid)
        self.assertIsNone(self.c._sent_down("quince", at + 120))

    def test_the_keys_it_knows_and_none_is_made(self):
        self.assertEqual(bootopen.keys(self.fl), {})
        self.assertFalse(os.path.exists(self.fl.resolve_path("secrets/unlock_ed25519")))
        path = self.fl.resolve_path("secrets/openers/crumble_ed25519.pub")
        os.makedirs(os.path.dirname(path))
        util.write_text(path, PHONE + " kiwi-opener-crumble\n")
        self.assertEqual(bootopen.keys(self.fl), {unlock.ssh_fingerprint(PHONE): ("tang", "crumble")})


if __name__ == "__main__":
    unittest.main()
