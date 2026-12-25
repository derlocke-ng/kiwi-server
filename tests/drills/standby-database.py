#!/usr/bin/env python3
"""A warm standby with a big database that is written to while it is copied (partstandby.py: SEND, PULL). ONLY in a throwaway VM,
as root: it runs containers of its own and adds one key with a forced command to root's authorized_keys (and takes it out again).

    this VM          runs PostgreSQL in a container (kn-db), with pgbench and a client that keeps a book of what was committed
    lychee           the warm standby: a container with a systemd of its own, whose link is as slow as asked

The two scripts are the real ones, and so is the pause (podman pause). Each replica is then started, as a standby would, and
checked: everything committed before the pause is in it, the sums of pgbench agree, pg_amcheck and the checksums find nothing.

    python3 tests/drills/standby-database.py IMAGE [CASE ...] [--scale N] [--rate 400mbit] [--tps N] [--disk xfs|btrfs] [--copies 2]
        cases: first, again, idle, cutlive, cutpause, cutlink, cutguard, killed, left, stopped, slow, plain

IMAGE: as for standby-dead.py, with postgresql in --include as well. --scale: 15 MB each (330: 5 GB). Checkpoints come every 30 seconds.
cutlive, cutpause: the standby loses its power while the copy comes, and while the database is paused for it; cutlink: the line between
them goes during the pause: sshd ends the copy within about a minute; cutguard: the power, without Kiwi's setting for sshd: the sender's guard
ends it after two; killed: the sender is killed. What lies on the standby is the replica from before then, whole. stopped: the
receiving rsync stands still for a minute; slow: the standby's disk writes 15 MB a second: the copy goes through, however long it takes. `plain` is the counter-proof: a copy
made without the pause, which must be found broken. One PASS or FAIL line for each check.
--disk: both folders lie on a disk of their own with that file system, a sparse file here (xfsprogs or btrfs-progs): it can clone files, so
the app is paused for the clone only, and the clone is read. Without it they lie on this VM's disk. left: this machine's power goes while
the clone is read (the sender, its guard and its link go at once): the clone lies there until the next copy. slow needs this VM's disk.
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
p.add_argument("--copies", type=int, default=2, help="how many copies `again` makes")
A = p.parse_args()
if os.geteuid() or subprocess.run(["systemd-detect-virt", "-q", "--vm"]).returncode:
    sys.exit("standby-database: as root in a throwaway VM")
NET, HOST, BRIDGE = "standby-db", "10.89.77.1", "br-stbydb"
TOP, DISK = "/srv/kiwi-drill", "/srv/kiwi-drill.disk"
DATA, THERE = "/srv/kiwi-drill/db", "/srv/kiwi-drill/lychee"     # (on lychee the same folder: /srv/kiwi-drill/db)
CLONE = DATA + ".kiwi-read"
BIN = "/usr/lib/postgresql/17/bin"
CONF = "checkpoint_timeout=30s max_wal_size=1GB shared_buffers=128MB log_checkpoints=on listen_addresses= unix_socket_directories=/tmp"
AUTH, MARK = "/root/.ssh/authorized_keys", "kiwi-standby-database-drill"
GATE_RUN = "/run/kiwi-server"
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
        # (sparse, and what is deleted inside goes from the file too: the VM's own disk holds the database three times at most)
        os.makedirs(TOP, exist_ok=True)
        sh("truncate", "-s", "%dG" % (A.scale * 15 * 4 // 1024 + 6), DISK)
        sh("mkfs." + A.disk, "-q", DISK)
        sh("mount", "-o", "loop,discard", DISK, TOP)
        say("%s on %s: %s" % (A.disk, TOP, sh("findmnt", "-no", "FSTYPE,OPTIONS", TOP)))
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
    # (its gate as an apply sets it up: the standby's word "may" counts only for an app in gate.conf. The app runs here already)
    os.makedirs(GATE_RUN + "/may", exist_ok=True)
    for path, text in ((ps.DIR + "/send.conf", "runtime podman\n%s frozen kn-db\n" % DATA), (ps.SEND_PATH, ps.SEND),
                       (ps.DIR + "/gate.conf", "runtime podman\ndb lychee kn-db\n"), (ps.GATE_PATH, ps.GATE), (GATE_RUN + "/may/db", "1 the drill\n")):
        with open(path, "w") as fh:
            fh.write(text)
        os.chmod(path, 0o755)
    asks(True)
    say("it is there: %s" % sh("du", "-sh", DATA).split()[0])


def asks(on_):
    """Kiwi's setting for sshd, without the line that lets root in by forced commands alone: this VM's own login is root's."""
    if on_:
        with open(ps.SSHD, "w") as fh:
            fh.write(ps.ALIVE)
    elif os.path.exists(ps.SSHD):
        os.remove(ps.SSHD)
    sh("sshd", "-t")
    sh("systemctl", "reload", "ssh")
    say("sshd asks: %s" % ", ".join("%s: %s" % (u, " ".join(x.split()[1] for x in sh("sshd", "-T", "-C", "user=%s,host=x,addr=10.89.77.2" % u).splitlines()
                                                         if x.startswith("clientalive"))) for u in ("root", "nobody")))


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
    asks(False)
    sh("podman", "rm", "-f", "-i", "kn-db", "lychee", "plain", ok=False)
    sh("podman", "network", "rm", "-f", NET, ok=False)
    for path in (DATA, THERE, CLONE):
        if os.path.isdir(path):
            subprocess.run(["rm", "-rf", "--", path])
    for path in (ps.DIR + "/gate.conf", ps.GATE_PATH, GATE_RUN + "/may/db", GATE_RUN + "/heard-standby/db", "/run/kiwi-standby-clones-not",
                 "/run/kiwi-standby-clone" + DATA.replace("/", "_")):
        if os.path.exists(path):
            os.remove(path)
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
        while self.bench.poll() is None:        # (a container that stands still takes no command)
            on("kn-db", "pkill pgbench", ok=False)
            time.sleep(1)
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
    return on("lychee", "rm -f %s/state/db.next; bash %s; echo rc $?; tail -n 2 %s/state/db.err" % (ps.DIR, ps.PULL_PATH, ps.DIR), ok=ok)


def cloned(what, load, said):
    """With --disk: the app stood still for the clone only, and nothing of the clone is left. Without: it was read with the app paused."""
    longest = max([b - a for a, b in load.pauses.seen] or [0])
    if A.disk:
        # (how long is said, not judged: it grows with the pieces below)
        ms = int((re.findall(r"kiwi-paused (\d+)", said) or ["-1"])[-1])
        check(0 <= ms and longest <= ms / 1000 + 1, "%s: paused for a clone of it only: %.2f s (the sender says %d ms)" % (what, longest, ms), said)
    else:
        check("kiwi-paused" not in said, "%s: read with the app paused, as ext4 cannot clone" % what, said)
    check(not os.path.exists(CLONE), "%s: no clone is left" % what)
    # (each clone and what is written after it cut the database's files into more pieces, and a clone takes longer the more there are)
    say("%s: the database's files over 1 MB are in %s pieces" % (what, sh("sh", "-c", "find %s -type f -size +1M -exec filefrag {} + | awk '{n += $(NF-2)} END {print n}'" % DATA)))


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
    """When the standby had its last whole replica."""
    return int(on("lychee", "cat %s/state/db.ok" % ps.DIR, ok=False) or 0)


def case_first():
    with Load() as load:
        said = fetch()
    check("rc 0" in said and stamps(), "first: the first copy, while it is written to: " + load.said(), said)
    check(load.points >= 2 and load.took > 60, "first: it took longer than two checkpoints")
    cloned("first", load, said)
    if load.pauses.seen:
        off = stamps() - load.pauses.seen[-1][0]
        check(off < 2, "first: the replica says %.0f s more than it has: its time against the moment the database stood still" % off)
    good("first", load)


def case_again():
    for i in range(A.copies):
        with Load() as load:
            time.sleep(60)
            load.began = time.time()
            said = fetch()
        check("rc 0" in said, "again: a copy a minute later, while it is written to: " + load.said(), said)
        cloned("again", load, said)
        good("again", load)


def case_idle():
    began = time.time()
    said = fetch()
    with Load() as load:
        pass
    check("rc 0" in said, "idle: a copy with nothing written since: %.0f s" % (time.time() - began - load.took - 5), said)


SSHD_SAYS = "Timeout, client not responding from user root"


def case_cutlive():
    cut("cutlive", "the standby's power goes", lambda load: time.sleep(20))


def case_cutpause():
    # (with a clone the pause ends when the clone is made, whatever happens to the standby)
    cut("cutpause", "the standby's power goes", paused, by="" if A.disk else SSHD_SAYS)


def case_cutlink():
    cut("cutlink", "the line is cut", paused, power=False, by=SSHD_SAYS)


def case_cutguard():
    asks(False)
    cut("cutguard", "the standby's power goes, and sshd does not ask", paused, by="nothing moved for 120 seconds", most=135)
    asks(True)


def case_killed():
    cut("killed", "the sender is killed", paused, link=False, by="its sender was killed", most=5)


def case_stopped():
    """The receiver stands still for a minute: nothing moves, and the standby's ssh answers."""
    late("stopped", 60, lambda pid: (on("lychee", "kill -STOP %s" % pid), time.sleep(60), on("lychee", "kill -CONT %s" % pid)))


def case_slow():
    """The standby builds the files anew on a disk that writes 15 MB a second: for minutes nothing but its signs of life comes from it."""
    if A.disk:
        say("slow: not with --disk (it limits this VM's disk)")
        return
    unit = os.path.basename(sh("podman", "inspect", "-f", "{{.State.CgroupPath}}", "lychee"))
    disk = "/dev/" + sh("lsblk", "-ndo", "PKNAME", sh("findmnt", "-no", "SOURCE", "--target", THERE))

    def limit(rate):
        sh("systemctl", "set-property", "--runtime", unit, "IOWriteBandwidthMax=" + rate)
    try:
        late("slow", 0, lambda _pid: limit("%s 15M" % disk))
    finally:
        limit("")


def late(what, for_, do):
    ok = stamps()
    with Load() as load:
        time.sleep(40)
        got = []
        t = threading.Thread(target=lambda: got.append(fetch(ok=False)), daemon=True)
        t.start()
        paused(load)
        # (the receiver: the rsync that another rsync started)
        pid = on("lychee", "for p in $(pgrep -x rsync); do [ \"$(ps -o comm= -p $(ps -o ppid= -p $p))\" != rsync ] || echo $p; done").split()
        check(len(pid) == 1 and t.is_alive(), "%s: the receiver is found: %s" % (what, pid))
        since = time.time()
        do(pid[0])
        t.join(1500)
        say("%s: %.0f s after the receiver was let go the copy is over" % (what, time.time() - since - for_))
    stood = max([b - a for a, b in load.pauses.seen] or [0])
    check(not t.is_alive() and "rc 0" in got[0] and stamps() > ok, "%s: the copy goes through; the app stood still for %.0f s" % (what, stood), got)
    if what == "slow":
        check(stood > 125, "slow: longer than the guard waits for one that is gone")
    say("%s: said: %s" % (what, " / ".join(ended(since)) or "nothing"))
    good(what, load)


def ended(since):
    """What this machine's journal says of a copy that was ended: sshd's words, and the sender's own."""
    said = sh("journalctl", "--no-pager", "-o", "cat", "--since", "@%d" % since, "-t", "kiwi-standby", "-t", "sshd", "-t", "sshd-session").splitlines()
    return [x for x in said if SSHD_SAYS in x or "for the warm standby" in x]


def paused(load):
    end = time.time() + 900
    while time.time() < end and "frozen 1" not in open(load.pauses.path).read():
        time.sleep(0.02)
    if time.time() >= end:
        raise SystemExit("no pause was seen in 15 minutes: nothing was tried")
    time.sleep(0.3)


def cut(what, how, wait, link=True, power=True, by="", most=90):
    """A copy that breaks off when `wait` is over: the link goes, and the standby's power with it. Without `link`: the sender is killed."""
    if not stamps():
        fetch()
    ok = stamps()
    with Load() as load:
        time.sleep(40)
        t = threading.Thread(target=lambda: fetch(ok=False), daemon=True)
        t.start()
        wait(load)
        check(t.is_alive(), "%s: %s in the middle of a copy" % (what, how))
        ends = sh("sh", "-c", "ls /sys/class/net/%s/brif" % BRIDGE).split() if link else []
        for x in ends:          # (a power cut says nothing to the other side: the link goes first)
            sh("ip", "link", "set", x, "down")
        when = time.time()
        if not link:
            sh("pkill", "-9", "-f", ps.SEND_PATH, ok=False)
        elif power:
            sh("podman", "kill", "lychee")
        end = time.time() + 1500
        while time.time() < end and "frozen 1" in open(load.pauses.path).read():
            time.sleep(0.1)
        time.sleep(1)
        t.join(900)
        over = time.time() - when
    stood = max([b - when for _a, b in load.pauses.seen] or [0])
    check(stood < most, "%s: %s: the app stood still for %.1f s more" % (what, how, max(0, stood)))
    if by:
        said = ended(when)
        check(any(by in x for x in said), "%s: what ended it: %s" % (what, " / ".join(said) or "nothing"))
    if link and power:
        sh("podman", "start", "lychee")
        time.sleep(3)
    for x in [] if power else ends:
        sh("ip", "link", "set", x, "up")
    sh("tc", "qdisc", "replace", "dev", BRIDGE, "root", "tbf", "rate", A.rate, "burst", "1mb", "latency", "50ms", ok=False)
    if link and not power:
        check(over < 90, "%s: the standby gives its copy up after %.0f s" % (what, over))
    check(stamps() == ok, "%s: what lies there is still the replica from before" % what)
    good(what, None)
    said = fetch()
    check("rc 0" in said and stamps() > ok, "%s: the next copy comes through" % what, said)
    good(what + ", the next copy", None)


def case_left():
    """This machine's power goes while the clone is read: the sender, its guard and the rsync that reads go at once, and the link.
    The app is started again, as after the boot. The replica on the standby is the one from before; the clone goes with the next copy."""
    ok = stamps() or (fetch() and stamps())
    with Load() as load:
        time.sleep(30)
        t = threading.Thread(target=lambda: fetch(ok=False), daemon=True)
        t.start()
        end = time.time() + 900
        while time.time() < end and not load.pauses.seen:
            time.sleep(0.05)
        time.sleep(5)
        ends = sh("sh", "-c", "ls /sys/class/net/%s/brif" % BRIDGE).split()
        for x in ends:
            sh("ip", "link", "set", x, "down")
        for x in ("^kiwi-guard ", ps.SEND_PATH, "^rsync --server --sender "):
            sh("pkill", "-9", "-f", x, ok=False)
        # (the boot: /run is empty, and the app runs again)
        sh("sh", "-c", "rm -f /run/kiwi-standby-read.* /run/kiwi-standby-clone*")
        if sh("podman", "inspect", "-f", "{{.State.Status}}", "kn-db") == "paused":
            sh("podman", "unpause", "kn-db")
        for x in ends:
            sh("ip", "link", "set", x, "up")
        t.join(900)
    sh("tc", "qdisc", "replace", "dev", BRIDGE, "root", "tbf", "rate", A.rate, "burst", "1mb", "latency", "50ms", ok=False)
    check(os.path.isdir(CLONE) == bool(A.disk), "left: the power went while it read: %s" % ("the clone lies there" if A.disk else "there is no clone"))
    check(stamps() == ok, "left: what lies on the standby is still the replica from before")
    good("left", None)
    with Load() as load:
        said = fetch()
    check("rc 0" in said and stamps() > ok, "left: the next copy comes through", said)
    cloned("left, the next copy", load, said)
    good("left, the next copy", load)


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


ALL = {"first": case_first, "again": case_again, "idle": case_idle, "cutlive": case_cutlive, "cutpause": case_cutpause,
       "cutlink": case_cutlink, "cutguard": case_cutguard, "killed": case_killed, "left": case_left, "stopped": case_stopped, "slow": case_slow,
       "plain": case_plain}
try:
    make()
    for c in A.case or ALL:
        say("---- %s" % c)
        ALL[c]()
finally:
    down()
say("%d wrong" % fails)
sys.exit(1 if fails else 0)
