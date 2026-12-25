"""A standby for a part (lib/kiwiserver/partstandby.py): what the sender lets a key do, what the
fetcher does, what an apply installs. The scripts run here, with stand-ins for rsync and podman."""
import contextlib
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import partstandby as ps  # noqa: E402

BACKUP_SH = '''restic() { podman run --rm --network host --env-file x; }
FREEZE[vault]="kn-vault"
FROZEN[vault]="/home/user/docker/kn-vault:/source/home/user/docker/kn-vault"
BULK[vault]=""
FREEZE[cloud]="kn-db"
FROZEN[cloud]="/srv/db:/source/srv/db"
BULK[cloud]="/srv/files:/source/srv/files"
FREEZE[paste]=""
FROZEN[paste]=""
BULK[paste]="privatebin_data:/volume/privatebin_data"
'''


def bundle(text=BACKUP_SH):
    return types.SimpleNamespace(files={"kiwi/backup.sh": (text, 0o755)})


def sender(conf):
    """The sender script with its settings, its note and its list of folders that could not be cloned in the test's own folder."""
    return ps.SEND.replace("/etc/kiwi-server/standby/send.conf", conf).replace("/run/kiwi-standby-read.", conf + ".read.") \
        .replace("/run/kiwi-standby-clones-not", conf + ".cannot").replace("/run/kiwi-standby-clone", conf + ".clone")


class TestPause(unittest.TestCase):
    """The app is let go on every way out of the read (25 Dec 2026: the standby lost its power in the middle of one, and the app
    stood still for more than a quarter of an hour)."""
    ASK = "rsync --server --sender -logDtpre.iLsfxCIvu --timeout=120 --numeric-ids . /srv/db/"
    PODMAN = """#!/bin/bash
f=%(tmp)s/is.$2
case $1 in
pause) [ "$(cat "$f")" = running ] || exit 1; echo paused > "$f"; date +%%s%%N >> "$f.log" ;;
unpause) [ "$(cat "$f")" = paused ] || exit 1; echo running > "$f"; date +%%s%%N >> "$f.log" ;;
inspect) cat "%(tmp)s/is.${@: -1}" ;;
esac
"""
    # how the read goes: `hangs`, its other side gone: it writes the few bytes for the connection alone; `waits`: the other side is slow
    # and alive, nothing but its signs of life comes in; `moves`: some of the data every moment
    RSYNC = """#!%(python)s
import os, sys, time
open("%(tmp)s/reads.new", "w").write(str(os.getpid())); os.rename("%(tmp)s/reads.new", "%(tmp)s/reads")
how, end = os.environ["HOW"], time.time() + float(os.environ.get("FOR") or 40)
if how == "fails":
    sys.exit(12)
while time.time() < end:
    if how == "waits":
        os.read(0, 4)
    else:
        os.write(1, b"1234" if how == "hangs" else bytes(4096))
        time.sleep(0.1)
open("%(tmp)s/done", "w").close()
"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", self.tmp])
        conf = os.path.join(self.tmp, "send.conf")
        with open(conf, "w") as fh:
            fh.write("runtime podman\n/srv/db frozen kn-db kn-web\n")
        os.makedirs(os.path.join(self.tmp, "bin"))
        for n, text in (("podman", self.PODMAN), ("rsync", self.RSYNC), ("logger", '#!/bin/bash\necho "$*" >> %(tmp)s/logged\n')):
            p = os.path.join(self.tmp, "bin", n)
            with open(p, "w") as fh:
                fh.write(text % {"tmp": self.tmp, "python": sys.executable})
            os.chmod(p, 0o755)
        self.script = sender(conf).replace("still=120", "still=2")
        for x in ("kn-db", "kn-web"):
            self.put(x, "running")

    def put(self, name, state):
        with open(os.path.join(self.tmp, "is." + name), "w") as fh:
            fh.write(state + "\n")

    def states(self):
        return [open(os.path.join(self.tmp, "is." + x)).read().strip() for x in ("kn-db", "kn-web")]

    def read(self, how, script=None, **env):
        """A read that goes like `how`, under way: every container of the app paused."""
        p = subprocess.Popen(["bash", "-c", script or self.script], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                             env=dict({"PATH": self.tmp + "/bin:/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": self.ASK, "HOW": how}, **env))
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def until(self, what, seconds, why):
        end = time.time() + seconds
        while not what():
            self.assertLess(time.time(), end, why)
            time.sleep(0.02)

    def stood(self):
        """Seconds that the app stood still."""
        a, b = [int(x) for x in open(os.path.join(self.tmp, "is.kn-db.log")).read().split()][:2]       # (let go twice, at the end: once is enough)
        return (b - a) / 1e9

    def logged(self, line):
        """The guard says it once it has let the app go, a moment after the sender has ended."""
        p = os.path.join(self.tmp, "logged")
        self.until(lambda: os.path.exists(p) and "\n" in open(p).read(), 6, "nothing in the journal")
        self.assertIn(line, open(p).read())

    def nothing_is_left(self):
        self.until(lambda: not [x for x in os.listdir(self.tmp) if ".read." in x], 6, "the note of the read is still there")
        self.assertEqual(self.states(), ["running", "running"])

    def test_the_other_side_is_gone(self):
        p = self.read("hangs")
        _out, err = p.communicate(timeout=20)
        self.assertEqual((p.returncode, self.states()), (1, ["running", "running"]))
        self.assertLess(self.stood(), 7)
        self.assertIn("the copy was ended, the app goes on: nothing moved for 2 seconds", err)
        self.logged("the copy of kn-db kn-web for the warm standby was ended, the app goes on: nothing moved for 2 seconds")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "done")))
        self.nothing_is_left()

    def test_a_long_read_that_moves_comes_to_its_end(self):
        p = self.read("moves", FOR="5")
        _out, err = p.communicate(timeout=30)
        self.assertEqual((p.returncode, err), (0, ""))
        self.assertGreater(self.stood(), 4.5)
        self.nothing_is_left()

    def test_a_slow_standby_is_waited_for(self):
        """It builds a file of a gigabyte on its own disk, and nothing comes from it but its signs of life."""
        p = self.read("waits", FOR="6")
        while p.poll() is None:
            with contextlib.suppress(BrokenPipeError):
                p.stdin.write("1234")
                p.stdin.flush()
            time.sleep(0.5)
        self.assertEqual((p.returncode, p.stderr.read()), (0, ""))
        self.assertGreater(self.stood(), 5.5)
        self.nothing_is_left()

    def test_there_is_a_limit_however_it_moves(self):
        script = self.script.replace("$(( 120 + size / 2048 ))", "3")
        self.assertNotEqual(script, self.script)
        p = self.read("moves", script)
        p.communicate(timeout=20)
        self.assertEqual((p.returncode, self.states()), (1, ["running", "running"]))
        self.assertLess(self.stood(), 8)
        self.logged("the copy of kn-db kn-web for the warm standby was ended, the app goes on: it took longer than 3 seconds")
        self.nothing_is_left()

    def test_the_limit_leaves_room_for_a_big_database(self):
        """5.9 GB took 59 seconds at 400 Mbit/s: it has most of an hour."""
        line = next(x for x in ps.SEND.splitlines() if "size=$(timeout 60 du" in x)
        for kb, limit in (("6186598", 3140), ("1024", 120), ("x", 3704)):
            r = subprocess.run(["bash", "-c", "du() { echo '%s\t/srv/db'; }; timeout() { shift; \"$@\"; }; path=/srv/db\n%s\necho $(( 120 + size / 2048 ))" % (kb, line)],
                               capture_output=True, text=True)
            self.assertEqual(int(r.stdout), limit)

    def ended_by(self, sig):
        """The read ends with the sender: what came after that would be of no one moment."""
        p = self.read("moves")
        self.until(lambda: os.path.exists(os.path.join(self.tmp, "reads")), 10, "it did not begin")
        self.assertEqual(self.states(), ["paused", "paused"])
        pid = int(open(os.path.join(self.tmp, "reads")).read())
        time.sleep(0.2)
        p.send_signal(sig)
        self.until(lambda: self.states() == ["running", "running"], 6, "the app still stands still")
        self.until(lambda: not self.runs(pid), 6, "the read goes on")
        p.wait(10)
        self.nothing_is_left()

    # (each by itself: what one leaves behind is not the next one's)
    def test_sigkill_ends_the_sender(self):
        self.ended_by(signal.SIGKILL)

    def test_sigterm_ends_the_sender(self):
        self.ended_by(signal.SIGTERM)

    def test_sighup_ends_the_sender(self):
        self.ended_by(signal.SIGHUP)

    def test_sigint_ends_the_sender(self):
        self.ended_by(signal.SIGINT)

    def test_sshd_asks_whether_the_standby_is_there(self):
        """For root alone, in less than rsync's own keepalives, which kept it from asking. What follows in other files is for everybody."""
        self.assertEqual(ps.SSHD_CONF.splitlines()[-4:], ["Match User root", "    ClientAliveInterval 15", "    ClientAliveCountMax 3", "Match all"])
        text = ps.INSTALL_SEND % {"dir": self.tmp, "conf": "", "send": self.tmp + "/send", "script": "", "mark": ps.MARK, "sshd": self.tmp + "/sshd.conf",
                                  "sshd_conf": ps.SSHD_CONF, "gate_set": ""}
        line = next(x for x in text.splitlines() if x.strip().startswith("printf") and "sshd.conf" not in x)
        rest = text[text.index(line):text.index("sshd.conf")] + "sshd.conf"
        subprocess.run(["bash", "-c", rest], check=True)
        self.assertEqual(open(self.tmp + "/sshd.conf").read(), ps.SSHD_CONF)

    @staticmethod
    def runs(pid):
        try:
            return open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0] != "Z"
        except OSError:
            return False

    def test_a_read_that_fails_and_one_beside_the_backup(self):
        p = self.read("fails")
        p.communicate(timeout=20)
        self.assertEqual(p.returncode, 12)
        self.nothing_is_left()
        self.put("kn-web", "paused")            # (the backup's pause: not this script's to end)
        p = self.read("moves", FOR="0.3")
        _out, err = p.communicate(timeout=20)
        self.assertEqual((p.returncode, self.states()), (1, ["running", "paused"]))
        self.assertIn("kn-web could not be paused now", err)


class TestStandby(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_a_parts_folders_come_from_the_backup_script(self):
        self.assertEqual(ps.folders(bundle(), "vault"), {"frozen": ["/home/user/docker/kn-vault"], "bulk": [], "volumes": [],
                                                         "frozen_volumes": [], "bulk_volumes": [],
                                                         "containers": ["kn-vault"], "runtime": "podman"})
        cloud = ps.folders(bundle(), "cloud")
        self.assertEqual((cloud["frozen"], cloud["bulk"], cloud["containers"]), (["/srv/db"], ["/srv/files"], ["kn-db"]))
        paste = ps.folders(bundle(), "paste")
        self.assertEqual((paste["volumes"], paste["bulk_volumes"], paste["bulk"]), (["privatebin_data"], ["privatebin_data"], []))
        self.assertEqual(ps.send_conf({"paste": paste}), "runtime podman\nvol:privatebin_data bulk\n")      # a volume: looked up on the machine
        self.assertIsNone(ps.folders(bundle(), "nothing"))
        self.assertIsNone(ps.folders(types.SimpleNamespace(files={}), "vault"))              # no backup part
        conf = ps.send_conf({"vault": ps.folders(bundle(), "vault"), "cloud": cloud})
        self.assertEqual(conf, "runtime podman\n/srv/db frozen kn-db\n/srv/files bulk\n/home/user/docker/kn-vault frozen kn-vault\n")

    def test_the_key_can_only_read_the_folders_kept_ready(self):
        line = ps.authorized_line("ssh-ed25519 AAAAkey kiwi-standby-medlar", "medlar")
        self.assertEqual(line, 'command="/usr/local/sbin/kiwi-standby-send medlar",restrict ssh-ed25519 AAAAkey kiwi-standby')
        conf = os.path.join(self.tmp, "send.conf")
        with open(conf, "w") as fh:
            fh.write("runtime podman\n/srv/db frozen kn-db kn-db2\n/srv/files bulk\n")
        log = os.path.join(self.tmp, "log")
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        for name in ("rsync", "podman"):
            with open(os.path.join(bindir, name), "w") as fh:
                # (podman says of each that it is paused, as it asked for)
                fh.write("#!/bin/bash\n[ \"$1\" != inspect ] || { echo paused; exit 0; }\necho \"%s $*\" >> %s\n" % (name, log))
            os.chmod(os.path.join(bindir, name), 0o755)
        with open(os.path.join(bindir, "logger"), "w") as fh:        # (what it refuses goes to the journal)
            fh.write("#!/bin/bash\nexit 0\n")
        os.chmod(os.path.join(bindir, "logger"), 0o755)
        script = sender(conf)

        def run(cmd):
            if os.path.exists(log):
                os.remove(log)
            r = subprocess.run(["bash", "-c", script], env={"PATH": bindir + ":/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd},
                               capture_output=True, text=True)
            said = open(log).read().splitlines() if os.path.exists(log) else []
            return r.returncode, said, r.stderr
        ok = "rsync --server --sender -vlogDtpre.iLsfxCIvu --numeric-ids . /srv/db/"
        rc, said, _err = run(ok)
        self.assertEqual(rc, 0)
        self.assertEqual(said, ["podman pause kn-db", "podman pause kn-db2", ok, "podman unpause kn-db", "podman unpause kn-db2"])
        timed = "rsync --server --sender -logDtpre.iLsfxCIvu --timeout=120 --numeric-ids . /srv/db/"     # as rsync 3.5 asks
        self.assertEqual(run(timed)[:2], (0, ["podman pause kn-db", "podman pause kn-db2", timed, "podman unpause kn-db", "podman unpause kn-db2"]))
        first = "rsync --server --sender -vlogDtpre.iLsfxCIvu --numeric-ids . /srv/db/./"       # the first of two reads: while it runs
        self.assertEqual(run(first)[:2], (0, [first]))
        rc, said, _err = run("rsync --server --sender -vlogDtpre.iLsfxCIvu . /srv/files/")
        self.assertEqual((rc, said), (0, ["rsync --server --sender -vlogDtpre.iLsfxCIvu . /srv/files/"]))      # no database: nothing paused
        for bad in ("rsync --server -vlogDtpre.iLsfxCIvu . /srv/db/",                         # writing here
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu --remove-source-files . /srv/db/",
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu . /etc/",                    # another folder
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu . /srv/db/../../etc/",
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu . /etc/./",
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu --timeout=1 --files-from=/etc/shadow . /srv/db/",
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu --timeout=x . /srv/db/",
                    "rsync --server --sender -vlogDtpre.iLsfxCIvu . /srv/db/ /etc/",
                    "cat /etc/shadow", "", "rsync --server --sender -e.x . /srv/db/; id"):
            rc, said, err = run(bad)
            self.assertEqual((rc != 0, said), (True, []), bad)
            self.assertIn("kiwi-standby:", err)

    def sender(self, cp, state="paused", most="60000000000"):
        """(run, the folder kept ready): SEND over a real folder, with a made-up podman and rsync; `cp`: what it does; the file system
        that stat names: $FS, xfs if not set."""
        db, log = os.path.join(self.tmp, "db"), os.path.join(self.tmp, "log")
        os.makedirs(db)
        with open(os.path.join(db, "one"), "w") as fh:
            fh.write("1")
        with open(os.path.join(self.tmp, "send.conf"), "w") as fh:
            fh.write("runtime podman\n%s frozen kn-db\n/srv/files bulk\n" % db)
        os.makedirs(os.path.join(self.tmp, "bin"))
        for n, text in {"podman": '[ "$1" != inspect ] || { echo %s; exit 0; }\necho "podman $*" >> %s' % (state, log), "logger": "exit 0", "cp": cp,
                        "rsync": 'echo "rsync ${@: -1} $(cat "${@: -1}/one")" >> %s; exit ${RC:-0}' % log,
                        "stat": '[[ $1 != -f ]] || { echo "${FS:-xfs}"; exit 0; }; exec /usr/bin/stat "$@"'}.items():
            with open(os.path.join(self.tmp, "bin", n), "w") as fh:
                fh.write("#!/bin/bash\n" + text + "\n")
            os.chmod(os.path.join(self.tmp, "bin", n), 0o755)
        script = sender(self.tmp + "/send.conf").replace("> 60000000000 ))", "> %s ))" % most).replace('clones "${path%/}" 90', 'clones "${path%/}" 1')

        def run(cmd="rsync --server --sender -logDtpre.iLsfxCIvu --timeout=30 --numeric-ids . %s/" % db, **env):
            if os.path.exists(log):
                os.remove(log)
            r = subprocess.run(["bash", "-c", script], env=dict({"PATH": self.tmp + "/bin:/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd}, **env),
                               capture_output=True, text=True)
            return r.returncode, open(log).read().splitlines() if os.path.exists(log) else [], r.stderr
        return run, db

    CLONES = 'a=(); for x in "$@"; do [ "$x" = --reflink=always ] || a+=("$x"); done; exec /usr/bin/cp "${a[@]}"'

    def test_it_is_paused_for_a_clone_only_where_the_disk_can_make_one(self):
        """A database of 6 GB stood still for a minute at each copy, for as long as it was read (the drill, 25 Dec 2026)."""
        run, db = self.sender(self.CLONES)
        rc, said, err = run()
        self.assertEqual((rc, said), (0, ["podman pause kn-db", "podman unpause kn-db", "rsync %s.kiwi-read/ 1" % db]))
        self.assertRegex(err, r"^kiwi-paused \d+\n$")
        self.assertFalse(os.path.exists(db + ".kiwi-read"))
        self.assertEqual(run(RC="12")[0], 12)                               # the read breaks off: the clone goes all the same
        self.assertFalse(os.path.exists(db + ".kiwi-read"))
        # one that a power cut left is not read for a new one
        os.makedirs(db + ".kiwi-read/old")
        self.assertEqual(run()[1][-1], "rsync %s.kiwi-read/ 1" % db)
        self.assertFalse(os.path.exists(db + ".kiwi-read"))
        # asked for: does its disk do it? Of a folder kept ready only, and one with a database
        self.assertEqual([run("clones %s/" % x)[0] for x in (db, "/srv/files", "/etc", db + "/.." + db)], [0, 1, 1, 1])
        # XFS and btrfs alone, also where another file system could clone the trial's file
        self.assertEqual([run("clones %s/" % db, FS=x)[0] for x in ("btrfs", "ext2/ext3", "zfs", "bcachefs", "tmpfs")], [0, 1, 1, 1, 1])
        self.assertEqual(run(FS="zfs")[1], ["podman pause kn-db", "rsync %s/ 1" % db, "podman unpause kn-db"])

    def test_a_disk_that_cannot_clone_is_read_while_the_app_is_paused(self):
        run, db = self.sender('[[ "$*" != *--reflink=always* ]] || exit 1; exec /usr/bin/cp "$@"')
        self.assertEqual(run(), (0, ["podman pause kn-db", "rsync %s/ 1" % db, "podman unpause kn-db"], ""))
        self.assertEqual(run("clones %s/" % db)[0], 1)
        self.assertEqual(os.listdir(self.tmp).count("db.kiwi-read"), 0)

    def test_a_clone_that_breaks_off_is_not_read(self):
        """The trial went well, and the clone of all of it did not (a file of the folder that cannot be cloned): this copy is given up,
        read with the app paused it would stand still for all of it with no first read before. The next ones are read as on a disk that
        cannot, until a boot."""
        run, db = self.sender('[[ $1 != -a ]] || { mkdir "${@: -1}"; exit 1; }\n' + self.CLONES)
        rc, said, err = run()
        self.assertEqual((rc, said), (1, ["podman pause kn-db", "podman unpause kn-db"]))
        self.assertIn("could not be cloned; the next copy reads it with its app paused", err)
        self.assertFalse(os.path.exists(db + ".kiwi-read"))
        self.assertEqual(run("clones %s/" % db)[0], 1)                         # (the standby reads it twice from now on)
        self.assertEqual(run()[:2], (0, ["podman pause kn-db", "rsync %s/ 1" % db, "podman unpause kn-db"]))
        os.remove(self.tmp + "/send.conf.cannot")                               # (/run: after a boot it is tried again)
        self.assertEqual(run("clones %s/" % db)[0], 0)

    def test_a_clone_is_held_by_one_read_at_a_time(self):
        """The standby lost its power while it read the clone, and came back before sshd had ended that read: the next copy's question
        took the clone away under it, and that read, ending, took the next one's (the drill, 25 Dec 2026)."""
        import fcntl
        run, db = self.sender(self.CLONES)
        os.makedirs(db + ".kiwi-read/base")
        with open(self.tmp + "/send.conf.clone" + db.replace("/", "_"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(run("clones %s/" % db)[0], 1)                     # (not now: the standby reads it twice this time)
            self.assertTrue(os.path.isdir(db + ".kiwi-read/base"))
            # the read waits for it (90 s, here 1), then reads with the app paused, and leaves the other read's clone alone
            self.assertEqual(run()[:2], (0, ["podman pause kn-db", "rsync %s/ 1" % db, "podman unpause kn-db"]))
            self.assertTrue(os.path.isdir(db + ".kiwi-read/base"))
        self.assertEqual(run()[:2], (0, ["podman pause kn-db", "podman unpause kn-db", "rsync %s.kiwi-read/ 1" % db]))
        self.assertFalse(os.path.exists(db + ".kiwi-read"))

    def test_a_clone_that_takes_long_is_not_read(self):
        """A clone of files in very many pieces can take minutes, all of them with the app paused."""
        run, db = self.sender(self.CLONES, most="0")
        rc, said, err = run()
        self.assertEqual((rc, said), (1, ["podman pause kn-db", "podman unpause kn-db"]))
        self.assertIn("could not be cloned", err)
        self.assertEqual(run("clones %s/" % db)[0], 1)
        self.assertFalse(os.path.exists(db + ".kiwi-read"))

    def test_a_clone_of_an_app_that_ran_on_is_not_read(self):
        run, db = self.sender(self.CLONES, state="running")
        rc, said, err = run()
        self.assertEqual((rc, [x for x in said if x.startswith("rsync")]), (1, []))
        self.assertIn("kn-db did not stay paused", err)
        self.assertFalse(os.path.exists(db + ".kiwi-read"))

    def test_the_fetch_goes_by_what_the_sender_says(self):
        log = self.tmp + "/log"
        run, state = self.fetcher("cloud quince.home /srv/db %s/db frozen\n" % self.tmp,
                                  'echo "${@: -2:1} $*" >> %s; echo one > "${@: -1}/one"; sleep ${SLOW:-0}; [ -z "$PAUSED" ] || echo "kiwi-paused $PAUSED" >&2' % log,
                                  ssh='[[ "$*" != *" clones /srv/db/" ]] || exit ${CLONES:-1}')
        self.assertEqual(run(CLONES="0", PAUSED="40", SLOW="1.3").returncode, 0)
        said = open(log).read().splitlines()
        self.assertEqual([x.split()[0] for x in said], ["root@quince.home:/srv/db/"])        # one read is enough
        self.assertIn("--timeout=120", said[0])             # (a power cut in the middle: partstandby.ALIVE and the sender's guard)
        mark = lambda n: int(open(os.path.join(state, "cloud." + n)).read())                 # noqa: E731
        self.assertEqual((mark("pause"), mark("every")), (40, 6))           # five times what it took
        self.assertLessEqual(mark("ok"), time.time() - 1)                   # the replica is from when it was read, not from the end
        os.remove(log)
        run()
        self.assertEqual([x.split()[0] for x in open(log).read().splitlines()], ["root@quince.home:/srv/db/./", "root@quince.home:/srv/db/"])

    def test_a_clone_goes_with_the_standby(self):
        """The power went while it was read, and the folder is not kept ready any more: nobody would look there again."""
        for n in ("db", "db.kiwi-read", "bulk.kiwi-read"):
            os.makedirs(os.path.join(self.tmp, n))
        d = os.path.join(self.tmp, "standby")
        os.makedirs(d)
        for n, text in (("send.conf", "runtime podman\n%s/db frozen kn-db\n%s/bulk bulk\n" % (self.tmp, self.tmp)), ("send", "")):
            with open(os.path.join(d, n), "w") as fh:
                fh.write(text)
        subprocess.run(["bash", "-c", ps.REMOVE_SEND.replace(ps.SEND_PATH, d + "/send").replace(ps.DIR, d).replace("/root/", self.tmp + "/root/")
                        .replace("systemctl", "true")], check=True)
        self.assertEqual(sorted(x for x in os.listdir(self.tmp) if x != "standby"), ["bulk.kiwi-read", "db"])

    def test_a_standby_that_ends_leaves_no_failed_service(self):
        subprocess.run(["bash", "-n", "-c", ps.REMOVE_PULL], check=True)
        stop, gone, reset = (ps.REMOVE_PULL.index(x) for x in ("stop kiwi-standby.service", "rm -rf ", "reset-failed kiwi-standby.service"))
        self.assertTrue(stop < gone < reset)

    def test_the_fetcher_marks_a_part_only_when_all_of_it_came(self):
        d = os.path.join(self.tmp, "standby")
        os.makedirs(d)
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write("vault quince.home %s/a\ncloud papaya.home %s/b\ncloud papaya.home %s/c\n" % (self.tmp, self.tmp, self.tmp))
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        with open(os.path.join(bindir, "rsync"), "w") as fh:        # the folder .../c does not come
            fh.write("#!/bin/bash\necho \"$*\" >> %s/rsync.log\ncase \"$*\" in */c/) echo 'rsync: connection refused' >&2; exit 12;; esac\n" % self.tmp)
        with open(os.path.join(bindir, "logger"), "w") as fh:
            fh.write("#!/bin/bash\necho \"$*\" >> %s/logger.log\n" % self.tmp)
        with open(os.path.join(bindir, "flock"), "w") as fh:
            fh.write("#!/bin/bash\nexit 0\n")
        for n in ("rsync", "logger", "flock"):
            os.chmod(os.path.join(bindir, n), 0o755)
        script = ps.PULL.replace("d=/etc/kiwi-server/standby", "d=" + d).replace("exec 9>/run/kiwi-standby.lock", "exec 9>%s/lock" % self.tmp)
        for _ in range(2):
            subprocess.run(["bash", "-c", script], env={"PATH": bindir + ":/usr/bin:/bin"}, check=True)
        self.assertTrue(os.path.isfile(os.path.join(d, "state", "vault.ok")))
        self.assertFalse(os.path.exists(os.path.join(d, "state", "cloud.ok")))                 # one of its folders did not come
        calls = open(os.path.join(self.tmp, "rsync.log")).read()
        self.assertIn("root@quince.home:%s/a/ %s/a/" % (self.tmp, self.tmp), calls)
        self.assertIn("--delete --numeric-ids", calls)
        self.assertIn("-o ServerAliveInterval=15 -o ServerAliveCountMax=3", calls)              # (a machine that went without a word)
        said = open(os.path.join(self.tmp, "logger.log")).read().splitlines()
        self.assertEqual(len(said), 1)                                                         # the same reason is said once
        self.assertIn("cloud from papaya.home: rsync: connection refused", said[0])
        # a folder that holds data at the first fetch (the machine ran the part before a switch): kept beside it first
        e = os.path.join(self.tmp, "e")
        os.makedirs(e)
        with open(os.path.join(e, "db.sqlite3"), "w") as fh:
            fh.write("written after the copy\n")
        os.utime(e, (time.time() - 40 * 86400,) * 2)                                         # a folder made long ago
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write("paste lychee.home %s\n" % e)
        for _ in range(2):
            subprocess.run(["bash", "-c", script], env={"PATH": bindir + ":/usr/bin:/bin"}, check=True)
        kept = [x for x in os.listdir(self.tmp) if x.startswith("e.kept-")]
        self.assertEqual(len(kept), 1)                                                         # once, not at every fetch
        self.assertEqual(open(os.path.join(self.tmp, kept[0], "db.sqlite3")).read(), "written after the copy\n")
        self.assertIn("paste: what %s held is kept in" % e, open(os.path.join(self.tmp, "logger.log")).read())
        self.assertFalse(os.path.exists(os.path.join(d, "state", "paste.keeping")))           # gone with the whole fetch
        # a later first fetch (a switch cleared the mark): kept again beside the first, which stays
        os.remove(os.path.join(d, "state", "paste.ok"))
        time.sleep(1.1)
        subprocess.run(["bash", "-c", script], env={"PATH": bindir + ":/usr/bin:/bin"}, check=True)
        self.assertEqual(len([x for x in os.listdir(self.tmp) if x.startswith("e.kept-")]), 2)
        # a folder that cannot be kept beside itself is not fetched over
        os.remove(os.path.join(d, "state", "paste.ok"))
        with open(os.path.join(bindir, "cp"), "w") as fh:
            fh.write("#!/bin/bash\nexit 1\n")
        os.chmod(os.path.join(bindir, "cp"), 0o755)
        before = open(os.path.join(self.tmp, "rsync.log")).read().count(" %s/" % e)
        subprocess.run(["bash", "-c", script], env={"PATH": bindir + ":/usr/bin:/bin"}, check=True)
        self.assertEqual(open(os.path.join(self.tmp, "rsync.log")).read().count(" %s/" % e), before)
        self.assertFalse(os.path.exists(os.path.join(d, "state", "paste.ok")))
        self.assertIn("could not be kept beside it", open(os.path.join(self.tmp, "logger.log")).read())

    def test_a_database_is_read_twice_and_stands_still_for_the_second_only(self):
        """Backlog 238: with 1.8 GB of database Nextcloud stood still for 26 seconds of every minute."""
        d, bindir = os.path.join(self.tmp, "standby"), os.path.join(self.tmp, "bin")
        os.makedirs(d)
        os.makedirs(bindir)
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write("cloud quince.home /srv/db %s/db frozen\ncloud quince.home /srv/files %s/files bulk\n" % (self.tmp, self.tmp))
        for n, text in (("logger", "exit 0"), ("rsync", 'echo "${@: -2:1}" >> %s/log; case "${@: -2:1}" in */srv/db/) sleep "${STILL:-0}" ;; esac' % self.tmp)):
            with open(os.path.join(bindir, n), "w") as fh:
                fh.write("#!/bin/bash\n" + text + "\n")
            os.chmod(os.path.join(bindir, n), 0o755)
        script = ps.PULL.replace("d=/etc/kiwi-server/standby", "d=" + d).replace("/run/kiwi-standby.lock", self.tmp + "/lock")

        def run(*argv, still="0"):
            if os.path.exists(self.tmp + "/log"):
                os.remove(self.tmp + "/log")
            r = subprocess.run(["bash", "-c", script, "pull", *argv], env={"PATH": bindir + ":/usr/bin:/bin", "STILL": still}, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return open(self.tmp + "/log").read().split() if os.path.exists(self.tmp + "/log") else []
        twice = ["root@quince.home:/srv/db/./", "root@quince.home:/srv/db/", "root@quince.home:/srv/files/"]
        self.assertEqual(run(), twice)
        self.assertEqual(run(), twice)                                              # a short pause: again the next minute
        self.assertEqual(run(still="1.6"), twice)
        self.assertGreaterEqual(int(open(os.path.join(d, "state", "cloud.pause")).read()), 1600)
        self.assertEqual(run(), [])                                                 # a long one: not before it is 2 % of the time
        self.assertEqual(run("--last", "cloud"), twice[1:])                         # the last copy of a switchover waits for nothing
        with open(os.path.join(d, "state", "cloud.next"), "w") as fh:
            fh.write("%d\n" % (time.time() - 1))
        self.assertEqual(run(), twice)
        self.assertFalse(os.path.exists(os.path.join(d, "state", "cloud.next")))

    def test_what_is_here_is_of_one_moment_at_any_time(self):
        """A copy that broke off in the middle left half an old and half a new database in the replica, while its mark still
        said when the last whole one came (found 20 Dec 2026, with a database that took minutes)."""
        d, bindir, there = (os.path.join(self.tmp, n) for n in ("standby", "bin", "there"))
        for x in (d, bindir, there):
            os.makedirs(x)
        here = os.path.join(self.tmp, "db")
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write("cloud quince.home /srv/db %s frozen\n" % here)

        def put(name, text):
            with open(os.path.join(bindir, name), "w") as fh:
                fh.write("#!/bin/bash\n" + text)
            os.chmod(os.path.join(bindir, name), 0o755)

        def written(**files):
            for n, text in files.items():
                with open(os.path.join(there, n), "w") as fh:
                    fh.write(text)
        # a copy of it all; with BREAK the second file does not come (of the read with the app paused)
        put("rsync", 'to=${@: -1}; from=${@: -2:1}\ncp --remove-destination %s/one "$to"\n[[ $from == */./ ]] && exit 0\n%s\n'
            'cp --remove-destination %s/two "$to"\n' % (there, '[ -z "$BREAK" ] || { echo "rsync: connection lost" >&2; exit 12; }', there))
        put("logger", "exit 0\n")
        script = ps.PULL.replace("d=/etc/kiwi-server/standby", "d=" + d).replace("/run/kiwi-standby.lock", self.tmp + "/lock")

        def run(**env):
            subprocess.run(["bash", "-c", script], env=dict({"PATH": bindir + ":/usr/bin:/bin"}, **env), check=True, capture_output=True)

        def have():
            return {n: open(os.path.join(here, n)).read() for n in sorted(os.listdir(here))}
        written(one="1", two="1")
        run()
        self.assertEqual(have(), {"one": "1", "two": "1"})
        first = open(os.path.join(d, "state", "cloud.ok")).read()
        written(one="2", two="2")
        run(BREAK="1")
        self.assertEqual(have(), {"one": "1", "two": "1"})                               # not one of each
        self.assertEqual(open(os.path.join(d, "state", "cloud.ok")).read(), first)
        self.assertTrue(os.path.isdir(here + ".kiwi-next"))                             # what came is not asked for again
        run()
        self.assertEqual(have(), {"one": "2", "two": "2"})
        self.assertEqual([x for x in os.listdir(self.tmp) if x.startswith("db")], ["db"])
        # an mv that cannot exchange (before coreutils 9.5): two steps
        put("mv", '[ "$1" != --exchange ] || exit 1\nexec /usr/bin/mv "$@"\n')
        written(one="3", two="3")
        run()
        self.assertEqual(have(), {"one": "3", "two": "3"})
        self.assertEqual([x for x in os.listdir(self.tmp) if x.startswith("db")], ["db"])
        # the power went between the two: the one that was whole is put back first
        os.rename(here, here + ".kiwi-old")
        run(BREAK="1")
        self.assertEqual(have(), {"one": "3", "two": "3"})
        # taken over here while the copy ran: the app runs on this folder now, nothing takes its place
        written(one="4", two="4")
        put("rsync", "to=${@: -1}; cp --remove-destination %s/* \"$to\"; touch %s/state/cloud.taken\n" % (there, d))
        run()
        self.assertEqual(have(), {"one": "3", "two": "3"})
        run()                                                                            # ...and the next time its half is gone
        self.assertEqual([x for x in os.listdir(self.tmp) if x.startswith("db")], ["db"])

    def fetcher(self, conf, rsync, **more):
        """(run, folder of the marks): PULL with a made-up rsync; `more`: other commands of its own."""
        d, bindir = os.path.join(self.tmp, "standby"), os.path.join(self.tmp, "bin")
        for x in (d, bindir):
            os.makedirs(x, exist_ok=True)
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write(conf)
        for n, text in dict({"logger": "exit 0", "ssh": '[[ "$*" != *" clones "* ]]', "rsync": rsync}, **more).items():
            # (ssh: the machine takes its word, and its disk cannot clone)
            with open(os.path.join(bindir, n), "w") as fh:
                fh.write("#!/bin/bash\n" + text + "\n")
            os.chmod(os.path.join(bindir, n), 0o755)
        script = ps.PULL.replace("d=/etc/kiwi-server/standby", "d=" + d).replace("/run/kiwi-standby.lock", self.tmp + "/lock")

        def run(*argv, **env):
            return subprocess.run(["bash", "-c", script, "pull", *argv], env=dict({"PATH": bindir + ":/usr/bin:/bin"}, **env), capture_output=True, text=True)
        return run, os.path.join(d, "state")

    def test_what_is_written_within_one_second_is_not_missed(self):
        """The second read went by whole seconds and by size: a file written again at once, as a database does, stayed as it
        was first read, in a replica marked as whole (an independent review, 20 Dec 2026)."""
        log = self.tmp + "/log"
        run, _state = self.fetcher("cloud quince.home /srv/db %s/db frozen\n" % self.tmp,
                                   'to=${@: -1}; echo "$*" >> %s; [[ ${@: -2:1} == */./ ]] && { echo new > "$to/hot"; echo old > "$to/cold"; '
                                   'touch -d "2 days ago" "$to/cold"; } || stat -c "%%n %%Y" "$to"/* >> %s; exit 0' % (log, log))
        self.assertEqual(run().returncode, 0)
        said = open(log).read()
        self.assertEqual(said.count("--modify-window=-1"), 2)
        self.assertRegex(said, r"hot 1\n")                                  # looked at again, whatever its time says
        self.assertNotRegex(said, r"cold 1\n")                              # (not the whole database)

    def test_a_disk_without_room_for_a_second_copy_gets_one_in_place(self):
        log = self.tmp + "/log"
        os.makedirs(self.tmp + "/db")
        run, state = self.fetcher("cloud quince.home /srv/db %s/db frozen\n" % self.tmp, 'echo "${@: -2:1} ${@: -1}" >> %s\n%s' % (
            log, '[ -z "$FULL" ] || { echo "rsync: write failed: No space left on device (28)" >&2; exit 11; }'),
            df='echo Avail; echo "${ROOM:-1000}"')
        self.assertEqual(run().returncode, 0)
        self.assertEqual(open(log).read().splitlines(), ["root@quince.home:/srv/db/ %s/db/" % self.tmp])      # paused, and never a live one
        os.remove(log)
        run(ROOM="9000000")
        self.assertEqual([x.split("/")[-2] for x in open(log).read().splitlines()], ["db.kiwi-next"] * 2)
        os.remove(log)
        run(ROOM="9000000", FULL="1")
        self.assertIn("no room for another copy", open(os.path.join(state, "cloud.said")).read())
        self.assertFalse(os.path.exists(self.tmp + "/db.kiwi-next"))
        self.assertGreater(int(open(os.path.join(state, "cloud.next")).read()), time.time() + 3000)     # not again every minute
        os.remove(log)
        run()
        self.assertFalse(os.path.exists(log))

    def test_what_a_copy_that_broke_off_left_is_room_for_the_next_one(self):
        """A copy that broke off left FOLDER.kiwi-next, and its room counted as used: on a tight disk the next copy went in place, with
        no whole replica while it ran. What is linked to the replica in it frees nothing."""
        log, db, left = self.tmp + "/log", self.tmp + "/db", self.tmp + "/db.kiwi-next"
        for x in (db, left):
            os.makedirs(x)
        with open(db + "/base", "wb") as fh:
            fh.write(os.urandom(400 * 1024))
        os.link(db + "/base", left + "/base")
        # (1 GB beside it, for the disk's other apps; 100 kB less here)
        run, _state = self.fetcher("cloud quince.home /srv/db %s frozen\n" % db, 'echo "${@: -1}" >> %s' % log,
                                   df='echo Avail; echo $(( 1048576 + $(du -sk %s | cut -f1) - 100 ))' % db)
        self.assertEqual(run().returncode, 0)
        self.assertEqual(open(log).read().splitlines(), ["%s/" % db])                       # linked only: in place
        os.remove(log)
        os.makedirs(left)
        os.link(db + "/base", left + "/base")
        with open(left + "/new", "wb") as fh:
            fh.write(os.urandom(300 * 1024))
        self.assertEqual(run().returncode, 0)
        self.assertEqual(open(log).read().splitlines(), ["%s/" % left] * 2)                 # beside it, and the live read first

    def test_a_file_that_went_is_a_fault_in_a_database_only_and_an_absent_machine_paused_nothing(self):
        run, state = self.fetcher("cloud quince.home /srv/files %s/files bulk\ncloud quince.home /srv/db %s/db frozen\n" % (self.tmp, self.tmp),
                                  'case "${@: -2:1}" in */files/) exit ${BULK:-0} ;; */./) exit 0 ;; *) sleep ${SLOW:-0}; exit ${DB:-0} ;; esac')
        ok, pause = os.path.join(state, "cloud.ok"), os.path.join(state, "cloud.next")
        run(BULK="24")
        self.assertTrue(os.path.exists(ok))
        os.remove(ok)
        run(DB="24")
        self.assertFalse(os.path.exists(ok))
        run(DB="255", SLOW="1.6")                                            # not reached: nothing was paused for it
        self.assertFalse(os.path.exists(pause))
        run(SLOW="1.6")
        self.assertTrue(os.path.exists(pause))

    def test_a_database_that_is_not_paused_is_not_read(self):
        """The backup holds it paused and lets it go in the middle of the read, or the pause fails: not this minute."""
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        conf = os.path.join(self.tmp, "send.conf")
        with open(conf, "w") as fh:
            fh.write("runtime podman\n/srv/db frozen kn-db kn-web\n")
        for n, text in (("logger", "exit 0"), ("rsync", "echo read"),
                        ("podman", 'case "$1 ${*: -1}" in "pause kn-web") exit ${WEB:-0} ;; "inspect kn-web") echo ${STATE:-paused} ;; '
                                   '"inspect kn-db") echo ${DB:-paused} ;; unpause*) echo "$1 $2" >&2 ;; esac')):
            with open(os.path.join(bindir, n), "w") as fh:
                fh.write("#!/bin/bash\n" + text + "\n")
            os.chmod(os.path.join(bindir, n), 0o755)

        def ask(**env):
            r = subprocess.run(["bash", "-c", sender(conf)], capture_output=True, text=True, env=dict(
                {"PATH": bindir + ":/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": "rsync --server --sender -logDtpre.iLsfxCIvu --numeric-ids . /srv/db/"}, **env))
            return r.returncode, r.stdout.strip()
        self.assertEqual(ask(), (0, "read"))
        for state in ("running", "paused"):                                  # it cannot be paused and runs, or someone else holds it
            self.assertEqual(ask(WEB="1", STATE=state), (1, ""))
        self.assertEqual(ask(WEB="1", STATE="exited"), (0, "read"))            # one that does not run lies still anyway
        self.assertEqual(ask(DB="running"), (1, "read"))                       # let go by someone else before the read was over

    def test_a_disk_that_is_not_mounted_is_neither_copied_nor_copied_to(self):
        """nofail starts a machine without its data disk: the empty folder, copied with --delete, emptied the standby's copy
        (backlog 251)."""
        there, here, log = (os.path.join(self.tmp, x) for x in ("there", "here", "log"))
        os.makedirs(there)
        os.makedirs(here)
        with open(os.path.join(here, "photo"), "w") as fh:
            fh.write("the copy")
        conf = os.path.join(self.tmp, "send.conf")
        with open(conf, "w") as fh:
            fh.write("runtime podman\n%s bulk\n" % there)
        send = sender(conf)
        gone = "[[ $2 != ${GONE:-none}* ]] || { echo \"kiwi-stack: the disk of $GONE (LABEL=data) is not mounted\" >&2; exit 1; }"
        # (the sender for real: what it lets through is a copy with --delete)
        run, state = self.fetcher("cloud quince.home %s %s bulk\n" % (there, here),
                                  'echo asked >> %s; SSH_ORIGINAL_COMMAND="rsync --server --sender -logDtpr . %s/" bash -c %s >&2 || exit 1\n'
                                  '[[ $1 == --server ]] || rm -f %s/*' % (log, there, shlex.quote(send.replace('"${cmd[@]}" <&0 &\n', "true &\n", 1)), here),
                                  **{"kiwi-stack": gone, "logger": "echo \"$*\" >> %s.logged" % log})
        for _ in range(2):
            self.assertEqual(run(GONE=there).returncode, 0)
            self.assertEqual(os.listdir(here), ["photo"])
            self.assertIn("the disk of %s (LABEL=data) is not mounted" % there, open(os.path.join(state, "cloud.said")).read())
        self.assertFalse(os.path.exists(os.path.join(state, "cloud.ok")))
        os.remove(log)
        for _ in range(2):                                                      # here: nothing is asked for
            run(GONE=here)
        self.assertFalse(os.path.exists(log))
        self.assertEqual(open(log + ".logged").read().count("the disk of %s " % here), 1)                # and said once
        r = run("--last", "cloud", GONE=here)                                    # a switchover ends there
        self.assertEqual((r.returncode, r.stderr), (1, "the disk of %s (LABEL=data) is not mounted\n" % here))
        self.assertEqual(run().returncode, 0)
        self.assertEqual((os.listdir(here), os.path.exists(os.path.join(state, "cloud.ok"))), ([], True))

    def test_a_folder_that_is_a_disk_of_its_own_keeps_what_it_held_inside(self):
        """Backlog 239: nothing can be linked to another disk, so it was never fetched over again after a switchover."""
        d, bindir, here = (os.path.join(self.tmp, n) for n in ("standby", "bin", "disk"))
        for x in (d, bindir, here, os.path.join(here, "lost+found"), os.path.join(here, "sub")):
            os.makedirs(x)
        with open(os.path.join(here, "sub", "photo"), "w") as fh:
            fh.write("only here\n")
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write("cloud quince.home /srv/files %s bulk\n" % here)
        for n, text in (("logger", "exit 0"), ("mountpoint", "exit 0"), ("rsync", 'echo "$*" >> %s/log' % self.tmp)):
            with open(os.path.join(bindir, n), "w") as fh:
                fh.write("#!/bin/bash\n" + text + "\n")
            os.chmod(os.path.join(bindir, n), 0o755)
        script = ps.PULL.replace("d=/etc/kiwi-server/standby", "d=" + d).replace("/run/kiwi-standby.lock", self.tmp + "/lock")
        for _ in range(2):
            subprocess.run(["bash", "-c", script], env={"PATH": bindir + ":/usr/bin:/bin"}, check=True)
        kept = [x for x in os.listdir(here) if x.startswith(".kiwi-kept-")]
        self.assertEqual((len(kept), sorted(os.listdir(os.path.join(here, kept[0])))), (1, ["sub"]))
        self.assertEqual(open(os.path.join(here, kept[0], "sub", "photo")).read(), "only here\n")
        self.assertTrue(os.path.exists(os.path.join(d, "state", "cloud.ok")))
        said = open(self.tmp + "/log").read()
        self.assertIn("--exclude=/.kiwi-kept-* --exclude=/lost+found", said)        # --delete leaves both alone

    def test_an_apply_sets_up_both_sides_with_a_volume(self):
        """The machine that runs the part says where its volume lies; the standby asks for that folder
        and puts it into its own volume of the same name."""
        import json
        fleet = types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.tmp, p))
        os.makedirs(os.path.join(self.tmp, "secrets", "standby"))
        for n in ("lychee",):                           # the standby's key, made before (ssh-keygen need not be here)
            with open(os.path.join(self.tmp, "secrets", "standby", n + "_ed25519"), "w") as fh:
                fh.write("PRIVATE\n")
            with open(os.path.join(self.tmp, "secrets", "standby", n + "_ed25519.pub"), "w") as fh:
                fh.write("ssh-ed25519 AAAApub kiwi-standby-%s\n" % n)
        medlar = types.SimpleNamespace(name="medlar", hostname="medlar.home", cfg={"keep_ready": {"paste": "lychee"}},
                                       role_settings_raw={"modules": ["paste", "git"]})
        lychee = types.SimpleNamespace(name="lychee", hostname="lychee.home", cfg={}, role_settings_raw={"modules": []})
        fleet.hosts = {"medlar": medlar, "lychee": lychee}
        ran = []

        def runner(tgt, script, data=None):
            ran.append((tgt, script, data))
            if "send.conf" in script and "authorized_keys" in script:
                return b"kiwi-volume privatebin_data /var/lib/containers/storage/volumes/privatebin_data/_data\nssh-ed25519 AAAAhost root@medlar\n"
            return b""
        render = lambda h: ("", bundle())
        ps.after_apply(fleet, medlar, "core@medlar", {}, None, render, runner=runner)
        send = next(x for x in ran if "send.conf" in x[1] and "authorized_keys" in x[1])
        self.assertIn("vol:privatebin_data bulk", send[1])                       # looked up on the machine itself
        self.assertIn('command="/usr/local/sbin/kiwi-standby-send lychee",restrict ssh-ed25519 AAAApub kiwi-standby', send[2].decode())
        self.assertEqual(json.load(open(os.path.join(self.tmp, "secrets", "standby", "medlar.volumes"))),
                         {"privatebin_data": "/var/lib/containers/storage/volumes/privatebin_data/_data"})
        del ran[:]
        ps.after_apply(fleet, lychee, "core@lychee", {}, None, render, runner=runner)
        pull = next(x for x in ran if "pull.conf" in x[1] and "kiwi-standby.timer" in x[1])
        self.assertIn("paste medlar.home /var/lib/containers/storage/volumes/privatebin_data/_data vol:privatebin_data", pull[1])
        self.assertIn("medlar.home ssh-ed25519 AAAAhost", pull[1])               # whom it trusts
        self.assertEqual(pull[2].decode(), "PRIVATE\n")                          # its key on standard input, not in the script
        self.assertNotIn("PRIVATE", pull[1])

    def test_a_switch_leaves_the_two_a_pair(self):
        """After a switch the machine the part left keeps it ready: a failover back is possible as soon
        as that machine is back. A move (not a switch) ends the standby."""
        from kiwiserver import partmove
        raw = {"hosts": {"quince": {"role": "node", "keep_ready": {"vault": "medlar"}, "node": {"modules": ["vault"]}},
                         "medlar": {"role": "node", "node": {"modules": ["git"]}}}}
        q = types.SimpleNamespace(name="quince", role="node", role_settings_raw={"modules": ["vault"]})
        m = types.SimpleNamespace(name="medlar", role="node", role_settings_raw={"modules": ["git"]})
        after = partmove.changed_data(raw, "vault", q, m, swap_ready=True)
        self.assertNotIn("keep_ready", after["hosts"]["quince"])
        self.assertEqual(after["hosts"]["medlar"]["keep_ready"], {"vault": "quince"})
        self.assertEqual(after["hosts"]["medlar"]["node"]["modules"], ["git", "vault"])
        moved = partmove.changed_data(raw, "vault", q, m)
        self.assertNotIn("keep_ready", moved["hosts"]["medlar"])

    def test_ages(self):
        self.assertEqual(ps.ages("vault 12\ncloud 4000\nnoise\n"), {"vault": 12, "cloud": 4000})


if __name__ == "__main__":
    unittest.main()
