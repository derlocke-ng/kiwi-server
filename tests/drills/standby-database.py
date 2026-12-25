#!/usr/bin/env python3
"""A warm standby with a big database that is written to while it is copied (partstandby.py: SEND, PULL). ONLY in a throwaway VM,
as root: it runs containers of its own and adds one key with a forced command to root's authorized_keys (and takes it out again).

    this VM          runs PostgreSQL in a container (kn-db), with pgbench and a client that keeps a book of what was committed
    lychee           the warm standby: a container with a systemd of its own, whose link is as slow as asked

The two scripts are the real ones, and so is the pause (podman pause). Each replica is then started, as a standby would, and
checked: everything committed before the pause is in it, the sums of pgbench agree, pg_amcheck and the checksums find nothing.

    python3 tests/drills/standby-database.py IMAGE [CASE ...] [--scale N] [--rate 400mbit] [--tps N] [--disk xfs|btrfs]
        cases: first, again, idle, cutlive, cutpause, left, plain

IMAGE: as for standby-dead.py, with postgresql in --include as well. --scale: 15 MB each (330: 5 GB). Checkpoints come every 30 seconds.
--disk: the folders lie on a disk of their own with that file system, a file here (xfsprogs or btrfs-progs): it can clone files, so
the app is paused for the clone only. Without it they lie on this VM's disk. `left`: the sender is killed while it reads the clone.
`plain` is the counter-proof: a copy made without the pause, which must be found broken. One PASS or FAIL line for each check.
"""
import argparse
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "lib"))
from kiwiserver import partstandby as ps  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("image")
p.add_argument("case", nargs="*")
p.add_argument("--scale", type=int, default=330)
p.add_argument("--rate", default="400mbit")
p.add_argument("--tps", type=int, default=150)
p.add_argument("--disk", choices=("xfs", "btrfs"))
A = p.parse_args()
if os.geteuid() or subprocess.run(["systemd-detect-virt", "-q", "--vm"]).returncode:
    sys.exit("standby-database: as root in a throwaway VM")
NET, HOST, BRIDGE = "standby-db", "10.89.77.1", "br-stbydb"
TOP, DISK = "/srv/kiwi-drill", "/srv/kiwi-drill.disk"
DATA, THERE = "/srv/kiwi-drill/db", "/srv/kiwi-drill/lychee"     # (on lychee the same folder: /srv/kiwi-drill/db)
BIN = "/usr/lib/postgresql/17/bin"
CONF = "checkpoint_timeout=30s max_wal_size=1GB shared_buffers=128MB log_checkpoints=on listen_addresses= unix_socket_directories=/tmp"
AUTH, MARK = "/root/.ssh/authorized_keys", "kiwi-standby-database-drill"
fails, T0 = 0, time.time()


def say(text):
    print("%5.0f s  %s" % (time.time() - T0, text), flush=True)


def check(ok, what, more=""):
    global fails
    fails += 0 if ok else 1
    say("%s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok or not more else "\n" + str(more)))


def sh(*argv, data=None, ok=True):
    r = subprocess.run(argv, input=data, capture_output=True, text=True)
    if ok and r.returncode:
        raise RuntimeError("%s: %s" % (" ".join(argv)[:160], (r.stdout + r.stderr)[-1200:]))
    return r.stdout.strip()


def on(name, script, data=None, ok=True):
    return sh("podman", "exec", "-i", name, "sh", "-c", script, data=data, ok=ok)


def sql(name, text, ok=True):
    return on(name, "psql -h /tmp -U postgres -qAtX -v ON_ERROR_STOP=1 bench", text, ok)


def serve(name):
    """PostgreSQL in the container, as its own user, started as after a power cut. When it answers: True."""
    opts = " ".join("-c %s" % x for x in CONF.split())
    on(name, "chown postgres /srv/kiwi-drill/db; runuser -u postgres -- %s/pg_ctl -D %s -l /tmp/pg.log -w -t 600 -o '%s' start >/dev/null 2>&1" % (BIN, DATA, opts), ok=False)
    return on(name, "%s/pg_isready -h /tmp -q && echo yes" % BIN, ok=False) == "yes"


class Writer(threading.Thread):
    """A client that commits a numbered line after the other and keeps a book: (when it asked, when it was told that it is in)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.book, self.stop = [], False

    def run(self):
        n = int(sql("kn-db", "select coalesce(max(n), 0) from marks;"))
        c = subprocess.Popen(["podman", "exec", "-i", "kn-db", "psql", "-h", "/tmp", "-U", "postgres", "-qAtX", "bench"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        while not self.stop:
            n, asked = n + 1, time.time()
            c.stdin.write("insert into marks values (%d, clock_timestamp()) returning n;\n" % n)
            if c.stdout.readline().strip() != str(n):
                break
            self.book.append((asked, time.time(), n))
            time.sleep(0.02)
        c.stdin.close()
        c.wait()


class Pauses(threading.Thread):
    """When the container was paused, by its cgroup: [(from, to)]."""

    def __init__(self):
        super().__init__(daemon=True)
        self.seen, self.stop = [], False
        self.path = "/sys/fs/cgroup%s/container/cgroup.events" % sh("podman", "inspect", "-f", "{{.State.CgroupPath}}", "kn-db")

    def run(self):
        since = None
        while not self.stop or since:
            frozen = "frozen 1" in open(self.path).read()
            if frozen and since is None:
                since = time.time()
            if not frozen and since is not None:
                self.seen.append((since, time.time()))
                since = None
            time.sleep(0.02)


def make():
    say("the machines, and a database of about %.1f GB" % (A.scale * 15 / 1024))
    down()
    sh("podman", "network", "create", "--disable-dns", "--subnet", "10.89.77.0/24", "--interface-name", BRIDGE, NET)
    if A.disk:
        os.makedirs(TOP, exist_ok=True)
        sh("truncate", "-s", "%dG" % (A.scale * 15 * 4 // 1024 + 6), DISK)
        sh("mkfs." + A.disk, "-q", DISK)
        sh("mount", "-o", "loop", DISK, TOP)
    os.makedirs(DATA)
    os.makedirs(THERE)
    sh("podman", "run", "-d", "--name", "kn-db", "--network", "none", "-v", DATA + ":" + DATA, A.image, "sleep", "infinity")
    lychee()
    on("kn-db", "chown postgres %s; chmod 700 %s; runuser -u postgres -- %s/initdb -D %s -k -A trust >/dev/null" % (DATA, DATA, BIN, DATA))
    if not serve("kn-db"):
        raise SystemExit(on("kn-db", "tail /tmp/pg.log"))
    on("kn-db", "createdb -h /tmp -U postgres bench; %s/pgbench -h /tmp -U postgres -i -q -s %d bench 2>&1 | tail -1" % (BIN, A.scale))
    sql("kn-db", "create table marks (n bigint primary key, at timestamptz); create extension if not exists amcheck;")
    os.makedirs(ps.DIR, exist_ok=True)
    for path, text in ((ps.DIR + "/send.conf", "runtime podman\n%s frozen kn-db\n" % DATA), (ps.SEND_PATH, ps.SEND)):
        with open(path, "w") as fh:
            fh.write(text)
        os.chmod(path, 0o755)
    say("it is there: %s" % sh("du", "-sh", DATA).split()[0])


def lychee():
    """The standby, as it is after an apply: its key here with the forced command, the real fetch, no timer (the drill calls it)."""
    sh("podman", "run", "-d", "--name", "lychee", "--hostname", "lychee", "--systemd=always", "--network", NET, "-v", THERE + ":/srv/kiwi-drill", A.image, "/sbin/init")
    on("lychee", "mkdir -p %s/state /srv/kiwi-drill/db; chmod 700 %s; systemctl mask --now postgresql >/dev/null 2>&1; ssh-keygen -q -t ed25519 -N '' -f %s/key" % ((ps.DIR,) * 3))
    keep = [x for x in (open(AUTH).read().splitlines() if os.path.exists(AUTH) else []) if MARK not in x]
    with open(AUTH, "w") as fh:
        fh.write("\n".join(keep + ['command="%s lychee",restrict %s %s' % (ps.SEND_PATH, " ".join(on("lychee", "cat %s/key.pub" % ps.DIR).split()[:2]), MARK)]) + "\n")
    on("lychee", "cat > %s/known_hosts" % ps.DIR, "%s %s\n" % (HOST, " ".join(open("/etc/ssh/ssh_host_ed25519_key.pub").read().split()[:2])))
    on("lychee", "cat > %s/pull.conf" % ps.DIR, "db %s %s %s frozen\n" % (HOST, DATA, DATA))
    on("lychee", "cat > %s; chmod 755 %s" % (ps.PULL_PATH, ps.PULL_PATH), ps.PULL)
    sh("tc", "qdisc", "replace", "dev", BRIDGE, "root", "tbf", "rate", A.rate, "burst", "1mb", "latency", "50ms", ok=False)


def down():
    sh("podman", "rm", "-f", "-i", "kn-db", "lychee", "plain", ok=False)
    sh("podman", "network", "rm", "-f", NET, ok=False)
    for path in (DATA, THERE):
        if os.path.isdir(path):
            subprocess.run(["rm", "-rf", "--", path])
    if os.path.exists(DISK):
        sh("umount", TOP, ok=False)
        os.remove(DISK)
    if os.path.exists(AUTH):
        keep = [x for x in open(AUTH).read().splitlines() if MARK not in x]
        with open(AUTH, "w") as fh:
            fh.write("\n".join(keep) + "\n")


class Load:
    """pgbench and the client with the book, for as long as a copy takes."""

    def __enter__(self):
        self.lsn = sql("kn-db", "select pg_current_wal_lsn();")
        self.points = self.checkpoints()
        self.bench = subprocess.Popen(["podman", "exec", "kn-db", BIN + "/pgbench", "-h", "/tmp", "-U", "postgres", "-n", "-c", "4", "-j", "2", "-R", str(A.tps),
                                       "-T", "100000", "bench"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.writer, self.pauses = Writer(), Pauses()
        self.writer.start()
        self.pauses.start()
        time.sleep(3)
        self.began = time.time()
        return self

    def checkpoints(self):
        return int(sql("kn-db", "select num_timed + num_requested from pg_stat_checkpointer;"))

    def __exit__(self, *exc):
        self.took = time.time() - self.began
        time.sleep(2)
        self.writer.stop = True
        self.writer.join(30)
        on("kn-db", "pkill pgbench", ok=False)
        self.bench.wait()
        self.pauses.stop = True
        self.pauses.join(200)
        self.wrote = int(sql("kn-db", "select pg_wal_lsn_diff(pg_current_wal_lsn(), '%s')::bigint;" % self.lsn))
        self.points = self.checkpoints() - self.points

    def said(self):
        longest = max([b - a for a, b in self.pauses.seen] or [0])
        gap = max([y[1] - x[1] for x, y in zip(self.writer.book, self.writer.book[1:])] or [0])
        return "%.0f s with %d checkpoints, %.1f GB of WAL written meanwhile; paused %s; the longest a client waited: %.1f s" % (
            self.took, self.points, self.wrote / 1e9, " + ".join("%.1f s" % (b - a) for a, b in self.pauses.seen) or "never", max(gap, longest))


def fetch(ok=True):
    return on("lychee", "rm -f %s/state/db.next; KIWI_STANDBY_WORDS=5 bash %s; echo rc $?; tail -n 2 %s/state/db.err" % (ps.DIR, ps.PULL_PATH, ps.DIR), ok=ok)


def good(what, load, name="lychee", expect=True):
    """The replica is started as it lies there, and looked through. `expect`: False for the counter-proof."""
    wrong = []
    began = time.time()
    if not serve(name):
        wrong.append("PostgreSQL does not start: %s" % on(name, "grep -E 'PANIC|FATAL|ERROR' /tmp/pg.log | tail -3", ok=False))
    else:
        redo = on(name, "grep -c 'redo done' /tmp/pg.log", ok=False)
        up_in = time.time() - began
        n, most = [int(x) for x in sql(name, "select count(*), coalesce(max(n), 0) from marks;").split("|")]
        if n != most:
            wrong.append("%d lines, the last one is %d" % (n, most))
        if load and load.pauses.seen:
            a, b = load.pauses.seen[-1]
            before = max([k for _asked, told, k in load.writer.book if told < a] or [0])
            after = min([k for asked, _told, k in load.writer.book if asked > b] or [1 << 60])
            if not before <= most < after:
                wrong.append("committed before the pause: %d, in the replica: %d, after it: %d" % (before, most, after))
        sums = sql(name, "select (select sum(abalance) from pgbench_accounts), (select sum(tbalance) from pgbench_tellers), "
                         "(select sum(bbalance) from pgbench_branches), (select coalesce(sum(delta), 0) from pgbench_history);", ok=False).split("|")
        if len(set(sums)) != 1 or len(sums) != 4:
            wrong.append("the sums differ: %s" % (sums,))
        said = on(name, "%s/pg_amcheck -h /tmp -U postgres --heapallindexed -d bench 2>&1 | tail -3" % BIN, ok=False)
        if said:
            wrong.append("pg_amcheck: %s" % said)
    on(name, "runuser -u postgres -- %s/pg_ctl -D %s -m fast -w -t 300 stop >/dev/null 2>&1; pkill -9 postgres" % (BIN, DATA), ok=False)
    sums = on(name, "runuser -u postgres -- %s/pg_checksums --check -D %s 2>&1 | tail -4" % (BIN, DATA), ok=False)
    if not re.search(r"Bad checksums:\s+0", sums):
        wrong.append("pg_checksums: %s" % sums)
    if expect:
        check(not wrong, "%s: the replica starts (in %.0f s, redo %s) and is whole" % (what, up_in if not wrong else 0, "done" if not wrong and redo != "0" else "not needed"), "\n".join(wrong))
    else:
        check(bool(wrong), "%s: found broken: %s" % (what, " / ".join(wrong)[:300]))
    return not wrong


def stamps():
    """What the standby says of its replica, against when the database stood still."""
    return int(on("lychee", "cat %s/state/db.ok" % ps.DIR, ok=False) or 0)


def case_first():
    with Load() as load:
        said = fetch()
    check("rc 0" in said and stamps(), "first: the first copy, while it is written to: " + load.said(), said)
    check(load.points >= 2 and load.took > 60, "first: it took longer than two checkpoints")
    if load.pauses.seen:
        off = stamps() - load.pauses.seen[-1][0]
        check(off < 2, "first: the replica says %.0f s more than it has: its time against the moment the database stood still" % off)
    good("first", load)


def case_again():
    for i in range(2):
        with Load() as load:
            time.sleep(60)
            load.began = time.time()
            said = fetch()
        check("rc 0" in said, "again: a copy a minute later, while it is written to: " + load.said(), said)
        good("again", load)


def case_idle():
    began = time.time()
    said = fetch()
    with Load() as load:
        pass
    check("rc 0" in said, "idle: a copy with nothing written since: %.0f s" % (time.time() - began - load.took - 5), said)


def case_cutlive():
    """The standby's power goes while the copy comes, with the database running; and again during the pause."""
    cut("cutlive", lambda load: time.sleep(20))


def case_cutpause():
    def at(load):
        end = time.time() + 900
        while time.time() < end and "frozen 1" not in open(load.pauses.path).read():
            time.sleep(0.02)
        if time.time() >= end:          # (its first run looked at the wrong place, saw no pause, and cut the power long after the copy)
            raise SystemExit("cutpause: no pause was seen in 15 minutes: nothing was tried")
        time.sleep(0.3)
    cut("cutpause", at)


def cut(what, wait):
    if not stamps():
        fetch()
    ok = stamps()
    with Load() as load:
        time.sleep(40)
        t = threading.Thread(target=lambda: fetch(ok=False), daemon=True)
        t.start()
        wait(load)
        # a power cut says nothing to the other side: the link goes first
        check(t.is_alive(), "%s: the power goes in the middle of a copy" % what)
        link = sh("sh", "-c", "ls /sys/class/net/%s/brif" % BRIDGE).split()
        for x in link:
            sh("ip", "link", "set", x, "down")
        when = time.time()
        sh("podman", "kill", "lychee")
        t.join(60)
        end = time.time() + 200
        while time.time() < end and "frozen 1" in open(load.pauses.path).read():
            time.sleep(0.1)
        time.sleep(1)
    stood = max([b - when for _a, b in load.pauses.seen] or [0])
    check(stood < 40, "%s: the standby's power goes: the app stood still for %.0f s more" % (what, max(0, stood)))
    sh("podman", "start", "lychee")
    time.sleep(3)
    sh("tc", "qdisc", "replace", "dev", BRIDGE, "root", "tbf", "rate", A.rate, "burst", "1mb", "latency", "50ms", ok=False)
    check(stamps() == ok, "%s: what lies there is still the replica from before" % what)
    good(what, None)
    said = fetch()
    check("rc 0" in said and stamps() > ok, "%s: the next copy comes through" % what, said)
    good(what + ", the next copy", None)


def case_left():
    """The sender is killed while the clone is read, as by a power cut of this machine: its clone goes with the next copy."""
    with Load() as load:
        time.sleep(30)
        t = threading.Thread(target=lambda: fetch(ok=False), daemon=True)
        t.start()
        end = time.time() + 600
        while time.time() < end and not load.pauses.seen:
            time.sleep(0.1)
        time.sleep(3)
        sh("pkill", "-9", "-f", ps.SEND_PATH, ok=False)
        sh("pkill", "-9", "-f", "rsync --server --sender", ok=False)
        t.join(200)
    check(os.path.isdir(DATA + ".kiwi-read") == bool(A.disk), "left: killed while it read: the clone lies there")
    said = fetch()
    check("rc 0" in said and not os.path.exists(DATA + ".kiwi-read"), "left: the next copy comes through, and nothing is left of it", said)
    good("left", None)


def case_plain():
    """The counter-proof: the same copy without the pause."""
    os.makedirs(THERE + "/plain/db", exist_ok=True)
    with Load() as load:
        on("lychee", "rsync -a --delete --numeric-ids -e 'ssh -i %s/key -o UserKnownHostsFile=%s/known_hosts -o BatchMode=yes' root@%s:%s/./ /srv/kiwi-drill/plain/db/" % (ps.DIR, ps.DIR, HOST, DATA), ok=False)
    say("plain: a copy without a pause: " + load.said())
    sh("podman", "run", "-d", "--name", "plain", "--network", "none", "-v", THERE + "/plain/db:" + DATA, A.image, "sleep", "infinity")
    good("plain", None, "plain", expect=False)
    sh("podman", "rm", "-f", "plain")
    subprocess.run(["rm", "-rf", "--", THERE + "/plain"])


ALL = {"first": case_first, "again": case_again, "idle": case_idle, "cutlive": case_cutlive, "cutpause": case_cutpause, "left": case_left, "plain": case_plain}
try:
    make()
    for c in A.case or ALL:
        say("---- %s" % c)
        ALL[c]()
finally:
    down()
say("%d wrong" % fails)
sys.exit(1 if fails else 0)
