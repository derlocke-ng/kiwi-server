#!/usr/bin/env python3
"""An app started on its warm standby while its machine does not answer (`kiwi-server switchover --gone`, partstandby.py): never two
running copies, whatever is cut off where. ONLY in a throwaway VM, as root: it starts and kills containers of its own.

    papaya (home)    runs the app vault, here a service that writes a numbered line ten times a second
    lychee (office)  its warm standby
    quince (home)    a machine beside papaya

Three containers with a systemd of their own, sshd and rsync (podman, a network without a way out). What kiwi-server installs on a
machine is installed by its own code, and the command is the real one; stand-ins are: SSH from the control node (podman exec), the
rest of an apply (the service enabled or not), podman and kiwi-stack inside the machines, and the control node's answer to a
report (partstandby.may_run, asked every few seconds). A power cut is `podman kill`: the machine's /run is gone, its files stay.

    python3 tests/drills/standby-dead.py IMAGE [CASE ...]
        cases: boot, early, dead, beside, cutoff, slow, twice, apart, older, seal, control, ordinary, elsewhere

IMAGE: Debian with systemd, dbus, openssh-server, rsync, iproute2, iputils-ping, bsdutils, procps, e.g.
    debootstrap --variant=minbase --include=systemd,systemd-sysv,dbus,openssh-server,rsync,iproute2,iputils-ping,bsdutils,procps trixie rootfs
    tar -C rootfs -c . | podman import - localhost/standby-drill
The host needs python3-yaml, python3-jinja2, openssl. For speed the copies come every 5 seconds instead of every minute, and a machine counts
as silent after 20 seconds instead of 180. One PASS or FAIL line for each check.
"""
import contextlib
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "lib"), os.path.join(HERE, "..")]
os.environ.setdefault("KIWI_SERVER_HOME", os.path.abspath(os.path.join(HERE, "..", "..")))
import test_kiwiserver as t  # noqa: E402
from kiwiserver import cli, config, partstandby as ps, remote  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

if os.geteuid() or len(sys.argv) < 2 or subprocess.run(["systemd-detect-virt", "-q", "--vm"]).returncode:
    sys.exit("standby-dead: as root in a throwaway VM: standby-dead.py IMAGE [CASE ...]")
IMAGE, CASES = sys.argv[1], sys.argv[2:]
AT = {"papaya": "192.168.2.30", "lychee": "192.168.2.61", "quince": "192.168.2.45"}
ps.QUIET = 20
ps.TIMER = ps.TIMER.replace("OnBootSec=1min", "OnBootSec=3s").replace("OnUnitActiveSec=1min", "OnUnitActiveSec=5s").replace("AccuracySec=5s", "AccuracySec=1s")
ps.PULL = ps.PULL.replace("ConnectTimeout=10", "ConnectTimeout=3")
# (a container's /proc/uptime is the whole VM's: since its own start here, and 20 seconds instead of 90)
ps.PULL = ps.PULL.replace("$(cut -d. -f1 /proc/uptime) -ge ${KIWI_STANDBY_EARLY:-90}", "$(ps -o etimes= -p 1) -ge 20")
assert "etimes= -p 1" in ps.PULL
fails, T0 = 0, time.time()


class Cut(BaseException):
    """The control node went away here."""


def say(text):
    print("%5.0f s  %s" % (time.time() - T0, text), flush=True)


def check(ok, what, more=""):
    global fails
    fails += 0 if ok else 1
    say("%s  %s%s" % ("PASS" if ok else "FAIL", what, "" if ok or not more else "\n" + str(more)))


def sh(*argv, data=None, ok=True):
    r = subprocess.run(argv, input=data, capture_output=True)
    if ok and r.returncode:
        raise SystemExit("%s: %s" % (" ".join(argv)[:200], (r.stdout + r.stderr).decode(errors="replace")[-800:]))
    return r


def up(name):
    return sh("podman", "inspect", "-f", "{{.State.Running}}", name, ok=False).stdout.strip() == b"true"


def on(name, script, data=None, ok=False):
    r = sh("podman", "exec", "-i", name, "sh", "-c", script, data=data, ok=ok)
    return r.stdout.decode(errors="replace").strip()


WRITER = r'''#!/bin/bash
# the app: a numbered line ten times a second, into its data and into this machine's own book (which nobody copies)
n=$(tail -n 1 %(data)s/log 2>/dev/null | cut -d' ' -f3)
while :; do
    n=$((n + 1)); line="$EPOCHREALTIME $HOSTNAME $n"
    echo "$line" >> %(data)s/log; echo "$line" >> /var/lib/book; sleep 0.1
done
'''
PODMAN = r'''#!/bin/bash
# this machine's containers are services here: paused is stopped with SIGSTOP
for x in "$@"; do last=$x; done
case $1 in
pause) systemctl is-active -q "$2" && systemctl kill -s STOP "$2" && : > "/run/paused.$2" ;;
unpause) rm -f "/run/paused.$2"; systemctl kill -s CONT "$2" ;;
inspect) if [ -e "/run/paused.$last" ]; then echo paused; elif systemctl is-active -q "$last"; then echo running; else echo exited; fi ;;
esac
'''
STACK = r'''#!/bin/bash
case "$1 $2" in "ready start") shift 2; systemctl start "$@"; echo "the proxy answers for them now" ;; esac
'''


class Net(t.TestRecovery):
    def runTest(self):
        pass


class Lab:
    def __init__(self):
        self.net = Net()
        self.net.setUp()
        raw = self.net.network().raw["hosts"]
        self.f = self.net.network(papaya=dict(raw["papaya"], keep_ready={"vault": "lychee"}),
                                  lychee=dict(raw["lychee"], network=dict(raw["lychee"]["network"], site="office"),
                                              node=dict(raw["lychee"]["node"], modules=raw["lychee"]["node"]["modules"] + ["backup"],
                                                        backup={"servers": ["https://backup.papaya.kiwi"]})))
        self.path, self.first = self.f.path, open(self.f.path).read()
        # (and as it is when vault may go to quince, which is no warm standby of it)
        there = dict(raw["quince"], network={"address": AT["quince"] + "/24"},
                     node=dict(raw["quince"]["node"], modules=["vpn-client", "reverse-proxy", "backup"], backup={"servers": ["https://backup.lychee.kiwi"]}))
        self.wide = open(self.net.network(**dict(self.f.raw["hosts"], quince=there)).path).read()
        with open(self.path, "w") as fh:
            fh.write(self.first)
        self.roles, self.ms = self.net.roles, self.net.ms
        self.hides, self.hook, self.calls, self.control = set(), None, 0, True
        bundle = self.render(self.f, "papaya")
        self.units, found = ps.units_of(bundle, "vault"), ps.folders(bundle, "vault")
        self.data = (found["frozen"] + found["bulk"])[0]
        self.unit = self.units[0]
        say("the app: %s, its data %s" % (", ".join(self.units), ", ".join(found["frozen"] + found["bulk"])))
        self.folders = found["frozen"] + found["bulk"]
        threading.Thread(target=self.answers, daemon=True).start()

    def render(self, f, name):
        return self.script(f, f.hosts[name])[1]

    def script(self, f, host):
        return cli.Renderer(f, self.roles, os.path.join(self.net.tmp, "out"), None, self.ms).script(host)

    # ---- the machines
    def make(self):
        sh("podman", "rm", "-f", "-i", *AT)
        sh("podman", "network", "exists", "standby-drill", ok=False).returncode and sh(
            "podman", "network", "create", "--internal", "--disable-dns", "--subnet", "192.168.2.0/24", "standby-drill")
        for name, ip in AT.items():
            sh("podman", "run", "-d", "--name", name, "--hostname", name, "--systemd=always", "--network", "standby-drill", "--ip", ip,
               "--cap-add", "NET_ADMIN,NET_RAW,AUDIT_WRITE", *[x for n, a in AT.items() for x in ("--add-host", "%s.kiwi:%s" % (n, a))], IMAGE, "/sbin/init")
        for name in AT:
            for _ in range(60):
                if on(name, "systemctl is-active ssh") == "active":
                    break
                time.sleep(0.5)
            on(name, "mkdir -p %s; cat > /usr/local/bin/writer; chmod 755 /usr/local/bin/writer" % " ".join(self.folders),
               (WRITER % {"data": self.data}).encode())
            on(name, "cat > /usr/local/bin/podman; chmod 755 /usr/local/bin/podman; ln -sf /usr/local/bin/podman /usr/bin/podman", PODMAN.encode())
            on(name, "cat > /usr/local/bin/kiwi-stack; chmod 755 /usr/local/bin/kiwi-stack", STACK.encode())
            for i, u in enumerate(self.units):
                on(name, "cat > /etc/systemd/system/%s.service; systemctl daemon-reload" % u, (
                    "[Service]\nExecStart=%s\n[Install]\nWantedBy=multi-user.target\n" % ("/usr/local/bin/writer" if not i else "sleep infinity")).encode())

    def fresh(self, text=None):
        """The network as it is on a good day: papaya runs the app, lychee has a replica that is seconds old."""
        self.hook, self.hides, self.control = None, set(), True
        for name in AT:
            if not up(name):
                sh("podman", "start", name)
        on("lychee", "ip route del 192.168.2.30/32 2>/dev/null")
        sh("podman", "network", "connect", "--ip", AT["papaya"], "standby-drill", "papaya", ok=False)
        with open(self.path, "w") as fh:
            fh.write(text or self.first)
        self.f = config.Fleet.load(self.path)
        cli.change_state(self.f, lambda s: [s.pop(k, None) for k in (ps.TAKEN, ps.GATED, ps.KNOWN, ps.LEFT, ps.STALE)])
        for name in AT:
            on(name, "systemctl stop %s %s.timer %s.service; systemctl disable %s; rm -rf /etc/kiwi-server/standby /run/kiwi-server/may /run/kiwi-server/heard /var/lib/book %s.kept-* %s/* "
               "/etc/systemd/system/*.service.d/50-kiwi-standby.conf; systemctl daemon-reload"
               % (" ".join(self.units), ps.UNIT, ps.UNIT, " ".join(self.units), self.data, self.data))
        self.apply("papaya")
        self.apply("lychee")
        self.apply("papaya")            # (the standby's key came with its own)
        end = time.time() + 60
        while time.time() < end and not on("lychee", "cat /etc/kiwi-server/standby/state/vault.ok"):
            time.sleep(1)
        cli.change_state(self.f, lambda s: s.update(seen_ok={"papaya": time.time()}))
        if not (self.runs("papaya") and on("lychee", "cat /etc/kiwi-server/standby/state/vault.ok")):
            raise SystemExit("the network did not come up as it should:\n%s\n%s" % (
                on("papaya", "systemctl status %s; cat /etc/kiwi-server/standby/gate.conf" % self.unit), on("lychee", "journalctl -n 20 --no-pager")))

    def runs(self, name):
        return up(name) and on(name, "systemctl is-active %s" % self.unit) == "active"

    def kill(self, *names):
        for n in names:
            sh("podman", "kill", n, ok=False)

    def boot(self, *names):
        for n in names:
            sh("podman", "start", n)
        for n in names:
            for _ in range(80):
                if on(n, "systemctl is-system-running") in ("running", "degraded"):
                    break
                time.sleep(0.25)
            # (a container has another network card after each start, which a machine has not: the others are told)
            on(n, "for a in %s; do ping -c 1 -W 1 $a; done" % " ".join(a for m, a in AT.items() if m != n and up(m)))

    # ---- what the control node does
    def run(self, tgt, script, data=None, **kw):
        name = tgt.split("@")[-1]
        self.calls += 1
        if self.hook:
            script = self.hook(name, script) or script
        if name in self.hides or name not in AT or not up(name):
            raise KiwiError("ssh: connect to host %s port 22: No route to host" % name)
        r = subprocess.run(["podman", "exec", "-i", name, "sh", "-c", script], input=data, capture_output=True)
        if r.returncode:
            raise KiwiError("%s: %s" % (name, (r.stderr or r.stdout).decode(errors="replace").strip()[-300:] or "it broke off (%d)" % r.returncode))
        return r.stdout

    def answering(self, h):
        return "core@" + h.name if h.name in AT and h.name not in self.hides and up(h.name) else None

    def apply(self, name):
        """What an apply does to the app and its warm standby."""
        f = config.Fleet.load(self.path)
        if name not in AT or not up(name) or name in self.hides:
            return 1
        try:                                # (the real one's first question)
            with mock.patch.object(remote, "run", self.run):
                cli.refuse_older_copy(f, f.hosts[name], "core@" + name)
        except KiwiError as e:
            self.refused = str(e)
            return 1
        mine = "vault" in cli_listed(f.hosts[name])
        on(name, ("systemctl enable %s; systemctl start %s" if mine else "systemctl disable --now %s; :  %s") % ((" ".join(self.units),) * 2))
        gated = ps.after_apply(f, f.hosts[name], "core@" + name, self.roles, self.ms, lambda h: self.script(f, h), runner=self.run)

        def note(state):
            (state.get(ps.LEFT) or {}).pop(name, None)
            ps.told(state, name)
            state.setdefault(ps.GATED, {})[name] = gated or []
            for machine, part, _rec in ps.takes(state):
                if machine == name and gated is not None and not mine:
                    ps.mark(state, machine, part, "settled")
        cli.change_state(f, note)
        return 0

    def command(self, *more, gone=True, argv=None):
        """`kiwi-server switchover NETWORK vault --gone ...`, or `argv`: (how it ended, what it said)."""
        def inner(argv):
            return max([0] + [self.apply(n) for n in argv[2:] if not n.startswith("-") and not (gone and n == "papaya")]) if argv[0] == "apply" else 0
        out = io.StringIO()
        self.calls = 0
        args = cli.build_parser().parse_args(argv or ["switchover", self.path, "vault"] + ["--gone"] * gone + list(more))
        with mock.patch.object(remote, "run", self.run), mock.patch.object(remote, "reach", lambda h, ssh=None: "core@" + h.name), \
                mock.patch.object(remote, "answering", self.answering), mock.patch.object(cli, "main", inner), \
                mock.patch.object(cli, "changed_since_apply", lambda *a, **k: ["lychee"] + ["papaya"] * (not gone)), \
                mock.patch.object(cli, "restore_from", lambda *a, **k: ""), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                args.fn(args)
                rc = 0
            except SystemExit as e:
                rc = e.code
            except KiwiError as e:
                rc = str(e)
            except Cut:
                rc = "cut"
        return rc, out.getvalue()

    def answers(self):
        """The control node's answer to each machine's report: may the app run there (Control.standby_answer)? Not while its
        standby's last report says that it took the app from this machine (Control._standby_has)."""
        has = ""
        while True:
            time.sleep(4)
            if not self.control:
                continue
            with contextlib.suppress(Exception):
                f = config.Fleet.load(self.path)
                state = cli.fleet_state(f)
                if up("lychee") and "lychee" not in self.hides:
                    has = on("lychee", "cut -d' ' -f1 /etc/kiwi-server/standby/state/vault.taken 2>/dev/null")
                for name in ("papaya", "lychee"):
                    if up(name) and name not in self.hides:
                        for line in on(name, "/usr/local/sbin/kiwi-standby lines").splitlines():
                            rec = ps.taken(state, name, line.split()[0])
                            if rec and not ps.there(rec):
                                continue
                            part, how, standby = line.split()[:3]
                            may = ps.may_run(f.raw, state, name, part) and has != f.hosts[name].hostname
                            where = (rec or {}).get("to") or next((n for n in f.hosts if n != name and part in ps._listed(f.hosts[n])), "")
                            if may and how == "closed":
                                on(name, "/usr/local/sbin/kiwi-standby open vault 'the control node'")
                            elif not may and (how == "open" or where not in ("", standby)):
                                on(name, "/usr/local/sbin/kiwi-standby close vault 'the control node' '%s' '%s'" % ((rec or {}).get("when") or "", where))
                        for part, was in ((state.get(ps.STALE) or {}).get(name) or {}).items():
                            on(name, "/usr/local/sbin/kiwi-standby-pull --leave %s %s" % (part, was))
                        on(name, "mkdir -p /run/kiwi-server; : > /run/kiwi-server/heard")

    def state(self):
        return cli.fleet_state(config.Fleet.load(self.path))

    # ---- what came of it
    def book(self, name):
        text = on(name, "cat /var/lib/book") if up(name) else sh("podman", "cp", "%s:/var/lib/book" % name, "-", ok=False).stdout.decode(errors="replace")
        return [(float(x[0]), int(x[2])) for x in (ln.replace("\0", "").split() for ln in text.splitlines()) if len(x) == 3 and re.match(r"^\d+\.\d+$", x[0])]

    def together(self, since=0, names=("papaya", "lychee")):
        """Seconds in which both machines wrote (their clocks are one: the same kernel)."""
        a, b = [[x for x, _n in self.book(n) if x >= since] for n in names]
        both = {int(x * 2) for x in a} & {int(x * 2) for x in b}
        return len(both) / 2

    def settle(self, seconds=45):
        """Until exactly one machine runs the app, for ten seconds on end. Its name, or what is so."""
        end, since, last = time.time() + seconds, 0, None
        while time.time() < end:
            now = tuple(n for n in ("papaya", "lychee") if self.runs(n))
            if now != last:
                last, since = now, time.time()
            if len(now) == 1 and time.time() - since > 10:
                return now[0]
            time.sleep(0.5)
        return "nobody" if not last else " and ".join(last)


def cli_listed(host):
    return ps._listed(host)


def silent():
    time.sleep(ps.QUIET + 4)


def case_boot(lab):
    """The machine reboots: the app waits for a word, and starts."""
    lab.fresh()
    lab.control = False
    lab.kill("papaya")
    lab.boot("papaya")
    began = time.time()
    check(not lab.runs("papaya"), "boot: after a reboot the app waits first")
    check(lab.settle(60) == "papaya", "boot: and starts with its warm standby's word, %.0f s after the boot, without a control node" % (time.time() - began - 10),
          on("lychee", "systemctl status %s.service; ps -eo pid,etimes,args | grep -E 'rsync|ssh |standby'; cat /etc/kiwi-server/standby/state/vault.word" % ps.UNIT))
    lab.kill("papaya", "lychee")
    lab.boot("papaya")
    time.sleep(20)
    check(not lab.runs("papaya"), "boot: nobody to ask: it waits: %s" % on("papaya", "kiwi-standby"))
    said = on("papaya", "kiwi-standby start vault; echo rc $?")
    check("rc 1" in said and "Sure that it does not run on" in said, "boot: a person is told what to know first", said)
    on("papaya", "kiwi-standby start vault --anyway")
    check(lab.settle(20) == "papaya", "boot: and starts it all the same with --anyway")
    lab.kill("papaya")
    lab.control = True
    lab.boot("papaya")
    check(lab.settle(30) == "papaya", "boot: the control node's word alone starts it too")


def case_early(lab):
    lab.fresh()
    rc, said = lab.command("--yes")
    check(rc == 1 and "papaya answers" in said, "early: it answers: refused", said)
    lab.kill("papaya")
    ps.QUIET = 120                  # (the questions alone take twenty seconds when nobody answers)
    rc, said = lab.command("--yes")
    ps.QUIET = 20
    check(rc == 1 and "papaya answered" in said and not lab.state().get(ps.TAKEN), "early: heard seconds ago: refused: %s" % next((x.strip() for x in said.splitlines() if "answered" in x), ""), said)
    lab.boot("papaya")
    check(lab.settle() == "papaya" and lab.together() == 0, "early: it goes on where it was")


def case_dead(lab):
    lab.fresh()
    time.sleep(8)
    lab.kill("papaya")
    silent()
    rc, said = lab.command()
    check(rc == 0 and "lychee's replica is from" in said and "lost: what was written on papaya" in said and not lab.runs("lychee"), "dead: the plan says what is lost, and nothing is done", said)
    began = time.time()
    rc, said = lab.command("--yes")
    check(rc == 0 and lab.runs("lychee"), "dead: started on the warm standby in %.0f s" % (time.time() - began), said)
    first = lab.book("lychee")[0]
    wrote = lab.book("papaya")
    check(0 < first[1] <= wrote[-1][1] + 1, "dead: it goes on from the replica: %d of %d lines lost, %.1f s of writing" % (
        wrote[-1][1] - first[1] + 1, wrote[-1][1], wrote[-1][0] - next((x for x, n in wrote if n >= first[1]), wrote[-1][0])))
    lab.boot("papaya")
    time.sleep(25)
    check(not lab.runs("papaya") and lab.runs("lychee"), "dead: papaya is back and does not start it")
    lab.kill("papaya")
    lab.boot("papaya")
    time.sleep(15)
    check(not lab.runs("papaya"), "dead: nor at its next reboot")
    last = wrote[-1][1]
    lab.apply("papaya")
    lab.apply("lychee")
    end = time.time() + 60
    while time.time() < end and not on("papaya", "cat /etc/kiwi-server/standby/state/vault.ok"):
        time.sleep(1)
    kept = on("papaya", "tail -qn 1 %s.kept-*/log" % lab.data)
    check(kept.endswith(" %d" % last), "dead: after its apply it is the warm standby, and its own data is kept beside it", kept)
    check(on("papaya", "head -c 100 /etc/kiwi-server/standby/pull.conf").startswith("vault lychee.kiwi"), "dead: it fetches from lychee now")
    lab.kill("lychee")
    lab.boot("lychee")
    check(lab.settle() == "lychee", "dead: lychee reboots: papaya's word starts the app there again")
    check(lab.together() == 0, "dead: at no moment did both run")
    check(not lab.state().get(ps.TAKEN), "dead: nothing is left to remember", lab.state().get(ps.TAKEN))


def case_beside(lab):
    """Only its way to the control node and to its warm standby is cut: the machine beside it still sees it."""
    lab.fresh()
    lab.hides = {"papaya"}
    on("lychee", "ip route add blackhole 192.168.2.30/32")
    silent()
    rc, said = lab.command("--yes")
    check(rc == 1 and "quince still reaches papaya" in said and not lab.state().get(ps.TAKEN), "beside: refused: %s" % next((x.strip() for x in said.splitlines() if "quince" in x), said))
    check(lab.settle(15) == "papaya", "beside: it runs on where it was")


def case_cutoff(lab):
    """Cut off from everything, and it runs on: nobody can know. It stops when it is reached again, and what it wrote is kept."""
    lab.fresh()
    sh("podman", "network", "disconnect", "standby-drill", "papaya")
    lab.hides = {"papaya"}
    silent()
    rc, said = lab.command("--yes")
    check(rc == 0 and "vault may still run on papaya" in said and lab.runs("lychee"), "cutoff: started on lychee; the plan says that it may still run on papaya", said)
    check(lab.runs("papaya"), "cutoff: and it does")
    time.sleep(5)
    sh("podman", "network", "connect", "--ip", AT["papaya"], "standby-drill", "papaya")
    back, end = time.time(), time.time() + 60
    lab.hides = set()
    while time.time() < end and lab.runs("papaya"):
        time.sleep(0.2)
    check(not lab.runs("papaya"), "cutoff: it stops %.0f s after its connection is back" % (time.time() - back))
    last = lab.book("papaya")[-1][1]
    lab.apply("papaya")
    end = time.time() + 60
    while time.time() < end and not on("papaya", "cat /etc/kiwi-server/standby/state/vault.ok"):
        time.sleep(1)
    check(on("papaya", "tail -qn 1 %s.kept-*/log" % lab.data).endswith(" %d" % last), "cutoff: everything it wrote meanwhile is kept there (to line %d)" % last)


def case_slow(lab):
    """As cutoff, and the app takes half a minute to stop: lychee says it until nothing of it runs any more."""
    lab.fresh()
    lab.control = False
    on("papaya", "mkdir -p /etc/systemd/system/%s.service.d; printf '[Service]\\nExecStop=/bin/sleep 35\\n' > /etc/systemd/system/%s.service.d/slow.conf; "
                 "systemctl daemon-reload" % (lab.unit, lab.unit))
    sh("podman", "network", "disconnect", "standby-drill", "papaya")
    lab.hides = {"papaya"}
    silent()
    rc, said = lab.command("--yes")
    check(rc == 0 and lab.runs("lychee") and lab.runs("papaya"), "slow: it runs on both, and nobody can see it", said)
    sh("podman", "network", "connect", "--ip", AT["papaya"], "standby-drill", "papaya")
    lab.hides = set()
    told = lambda: bool(on("lychee", "cat /etc/kiwi-server/standby/state/vault.tell 2>/dev/null"))        # noqa: E731
    back, end = time.time(), time.time() + 120
    while time.time() < end and told():
        time.sleep(0.5)
    took, left = time.time() - back, lab.book("papaya")[-1][0]
    time.sleep(3)
    check(not told() and took > 30 and lab.book("papaya")[-1][0] == left, "slow: lychee is done with it when papaya has stopped it, after %.0f s, not before" % took)
    on("papaya", "rm -rf /etc/systemd/system/%s.service.d/slow.conf; systemctl daemon-reload" % lab.unit)


def copy_of(lab):
    """Another copy of the network, on another computer: (its folder, its fleet file)."""
    there = tempfile.mkdtemp(prefix="kiwi-copy-")
    shutil.copytree(os.path.dirname(lab.path), there, dirs_exist_ok=True, symlinks=True)
    return there, os.path.join(there, os.path.basename(lab.path))


def case_apart(lab):
    """The same start from two copies of the network at once: no lock on a computer holds both, only the one on lychee."""
    for n in range(3):
        lab.fresh()
        lab.kill("papaya")
        silent()
        other, got = copy_of(lab), {}
        ts = [threading.Thread(target=lambda i=i, p=p: got.__setitem__(i, subprocess.run(
            [sys.executable, __file__, IMAGE, "--again", lab.net.tmp, p], capture_output=True, text=True))) for i, p in enumerate((lab.path, other[1]))]
        for x in ts:
            x.start()
            time.sleep(n * 1.5)
        [x.join() for x in ts]
        book = lab.book("lychee")
        check(lab.runs("lychee") and [x for _t, x in book] == list(range(book[0][1], book[0][1] + len(book))),
              "apart: from two computers at once: it runs on lychee, started once, its data in one piece", [g.stdout + g.stderr for g in got.values()])
        lab.boot("papaya")
        time.sleep(12)
        check(not lab.runs("papaya") and lab.runs("lychee") and lab.together() == 0, "apart: papaya does not start it")
        shutil.rmtree(other[0])


def case_older(lab):
    """A copy of the network from before the start, on another computer, is applied to both machines."""
    lab.fresh()
    old, path = copy_of(lab), lab.path
    lab.kill("papaya")
    silent()
    rc, said = lab.command("--yes")
    lab.boot("papaya")
    time.sleep(12)
    for turned in (False, True):
        if turned:                      # (papaya has its role as the standby: its gate for the app is gone)
            check(lab.apply("papaya") == 0 and lab.apply("lychee") == 0, "older: with the newer copy: papaya is the standby", getattr(lab, "refused", ""))
        lab.path = old[1]
        for name in ("lychee", "papaya"):
            lab.refused = ""
            check(lab.apply(name) == 1 and "vault runs on lychee since" in lab.refused, "older: applied to %s: refused: %s" % (name, lab.refused[:150]))
            # (and what an apply does there after its role, without that question)
            f = config.Fleet.load(lab.path)
            ps.after_apply(f, f.hosts[name], "core@" + name, lab.roles, lab.ms, lambda h: lab.script(f, h), runner=lab.run)
            on(name, "systemctl restart %s.timer" % ps.UNIT)
        lab.path = path
        time.sleep(15)
        book = lab.book("lychee")
        check(lab.runs("lychee") and not lab.runs("papaya") and lab.together() == 0 and [x for _t, x in book] == list(range(book[0][1], book[0][1] + len(book))),
              "older: the app goes on on lychee, with its data, and not on papaya")
    lab.path = old[1]
    rc, said = lab.command("--yes")
    check(rc == 0 and "learns it" in said and lab.settle() == "lychee", "older: the command it is told brings that copy up to date", "%s\n%s" % (said, rc))
    lab.path = path
    shutil.rmtree(old[0])


def case_ordinary(lab):
    """An ordinary switchover, its control node gone before each of its calls. Papaya restarts, a person starts the app there again,
    and papaya is cut off: given again, the switchover waits for it. Then it is reached, and the switchover comes to its end. Where the
    app had started on lychee, a second time: lychee restarts too, and does not run it when the switchover is given again."""
    n, down = 0, False
    while True:
        n += not down
        lab.fresh()

        def hook(name, script):
            if lab.calls == n:
                raise Cut()
        lab.hook = hook
        rc, said = lab.command("--yes", gone=False)
        lab.hook = None
        if rc != "cut":
            check(rc == 0 and lab.settle() == "lychee" and lab.together() == 0, "ordinary: it ended before call %d" % n, said)
            return
        rec = ps.taken(lab.state(), "papaya", "vault") or {}
        started = lab.runs("lychee")
        at = "ordinary, cut off before call %d%s" % (n, ", lychee's app down too" if down else "")
        was, down = down, started and not down          # (`down`: the next round is this call again)
        if rec.get("done") or (not rec and "vault" in cli_listed(config.Fleet.load(lab.path).hosts["lychee"])):
            check(lab.settle() == "lychee" and lab.together() == 0, "%s: it had come to its end" % at)
            down = False
            continue
        lab.kill("papaya")
        lab.boot("papaya")
        if was:
            on("lychee", "systemctl stop " + " ".join(lab.units))
        elif not started:
            on("papaya", "/usr/local/sbin/kiwi-standby start vault --anyway")
            time.sleep(3)
        mine = lab.book("papaya")[-1][1]
        lab.hides = {"papaya"}
        rc, said = lab.command("--yes", gone=False)
        check(rc == 1 and "papaya is unreachable" in said and lab.runs("lychee") == (started and not was), "%s: papaya does not answer: nothing goes on" % at, said)
        lab.hides = set()
        for _ in range(3):              # (the last copy can fail right after papaya's boot: then nothing runs it, and it says so)
            rc, said = lab.command("--yes", gone=False)
            if "nothing runs vault until this switchover is done: try it again" not in str(rc) + said:
                break
            check(not lab.runs("papaya") and not lab.runs("lychee"), "%s: the last copy did not come: nothing runs it, and it says so" % at)
        where, first = lab.settle(), (lab.book("lychee") or [(0, 0)])[0][1]
        check(rc == 0 and where == "lychee" and lab.together() == 0 and (started or first > mine), "%s: it answers: the app is on %s, with all that papaya wrote meanwhile "
              "(line %d after %d), never twice" % (at, where, first, mine), "%s\n%s" % (said, rc))


def case_twice(lab):
    lab.fresh()
    lab.kill("papaya")
    silent()
    got = {}
    ts = [threading.Thread(target=lambda i=i: got.__setitem__(i, subprocess.run([sys.executable, __file__, IMAGE, "--again", lab.net.tmp, lab.path], capture_output=True, text=True)))
          for i in range(2)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    said = [(g.returncode, (g.stdout + g.stderr).strip().splitlines()[-1:]) for g in got.values()]
    check(lab.runs("lychee"), "twice: the same command two times at once: the app runs on lychee: %s" % said, [g.stdout + g.stderr for g in got.values()])
    book = lab.book("lychee")
    check([n for _x, n in book] == list(range(book[0][1], book[0][1] + len(book))), "twice: started once, its data in one piece")
    rc, more = lab.command("--yes")
    check(rc == 1 and "lychee answers" in more, "twice: given again later: refused, it runs there now", more)
    lab.boot("papaya")
    time.sleep(12)
    check(not lab.runs("papaya") and lab.together() == 0, "twice: papaya does not start it")


def case_seal(lab):
    """The power goes at every step of the take, on the warm standby and on the machine at once; then both come back."""
    stop = "touch /run/here; sleep 600; "
    steps = [("exec 9>/run", stop)] + [(x, "{ %s} && " % stop) for x in (
        'mkdir -p "$d/state" &&', '{ grep "^$p " "$d/pull.conf" 2>/dev/null || true; }', '{ [ ! -e "$d/state/$p.ok" ] || mv', '{ if [ -n "$gone" ]; then echo "$from" >',
        'echo "$run" > "$d/state/$p.run" &&', 'echo "$from $at', 'sync "$d/state/$p.taken.new"', 'mv -f "$d/state/$p.taken.new"', 'sync "$d/state"; } || no')] + [
        ('[ ! -e "$d/pull.conf" ] || sed', stop), ('end "kiwi-taken $at"', stop)]
    for step, before in steps:
        lab.fresh()
        lab.kill("papaya")
        silent()

        def hook(name, script, step=step, before=before):
            if name == "lychee" and ".taken.new" in script:
                assert script.count(step) == 1, step
                return script.replace(step, before + step)
        lab.hook = hook

        def cut():
            end = time.time() + 60
            while time.time() < end and not on("lychee", "ls /run/here 2>/dev/null"):
                time.sleep(0.2)
            lab.kill("lychee")
        th = threading.Thread(target=cut)
        th.start()
        rc, said = lab.command("--yes")
        th.join()
        lab.hook = None
        lab.boot("lychee", "papaya")
        there = bool(on("lychee", "cat /etc/kiwi-server/standby/state/vault.taken"))
        where = lab.settle(60)
        # (taken, and the control node could not take it back: the app waits on both until lychee's apply, which the control node keeps)
        check(where == ("nobody" if there else "papaya") and lab.together() == 0 and ("Apply lychee when it answers" in str(rc)) >= there,
              "seal, cut before %r: taken on the disk: %s; the app runs on %s, never twice" % (
                  step[:60], "yes" if there else "no", where), "%s\n%s" % (said, rc))
        lab.apply("lychee")
        check(lab.settle(40) == "papaya" and lab.together() == 0, "seal: after lychee's apply papaya runs it")
        old = on("lychee", "cat /etc/kiwi-server/standby/state/vault.ok") or "0"
        time.sleep(12)
        check(int(on("lychee", "cat /etc/kiwi-server/standby/state/vault.ok") or 0) > int(old), "seal: after an apply its replica follows again")


def case_control(lab):
    """The control node goes away before each of its calls to a machine; papaya comes back; the command is given again."""
    n = 0
    while True:
        n += 1
        lab.fresh()
        lab.kill("papaya")
        silent()

        def hook(name, script):
            if lab.calls == n:
                raise Cut()
        lab.hook = hook
        rc, said = lab.command("--yes")
        lab.hook = None
        if rc != "cut":
            check(rc == 0, "control: it ended before call %d" % n, said)
            return
        begun = ps.taken(lab.state(), "papaya", "vault")
        lab.boot("papaya")
        time.sleep(14)
        if not begun and "vault" in cli_listed(config.Fleet.load(lab.path).hosts["papaya"]):
            where = lab.settle()
            check(where == "papaya" and lab.together() == 0, "control, gone before call %d: nothing was begun, papaya runs it (%s)" % (n, where))
            continue
        if begun and not begun.get("sealed"):       # (noted, and lychee took nothing: papaya is back, and the start is called off)
            check(lab.settle() == "papaya", "control, gone before call %d: lychee had not taken it: papaya runs it" % n)
            rc, said = lab.command("--yes")
            check("papaya.kiwi answers again: nothing was started on lychee" in str(rc) and not lab.state().get(ps.TAKEN)
                  and lab.settle() == "papaya" and lab.together() == 0, "control, gone before call %d: the same command calls it off, never twice" % n, "%s\n%s" % (said, rc))
            continue
        check(not lab.runs("papaya"), "control, gone before call %d: it was begun: papaya does not start it" % n)
        rc, said = lab.command("--yes") if not (begun or {}).get("done") else (0, "")
        where = lab.settle()
        check(rc == 0 and where == "lychee" and lab.together() == 0, "control, gone before call %d: it goes on: the app runs on %s, never twice" % (n, where), said)


if "--again" in CASES:              # (case_twice: this process is one of the two)
    class Same(Lab):
        def __init__(self, tmp, path):
            self.net = Net()
            self.net.setUp()
            self.net.tmp, self.path = tmp, path
            self.f, self.roles, self.ms = config.Fleet.load(path), self.net.roles, self.net.ms
            self.hides, self.hook, self.calls = set(), None, 0
            bundle = self.render(self.f, "papaya") if "vault" in cli_listed(self.f.hosts["papaya"]) else self.render(self.f, "lychee")
            self.units = ps.units_of(bundle, "vault")
            self.unit = self.units[0]
    rc, said = Same(*CASES[1:3]).command("--yes")
    print("%s\n%s" % (said, rc))
    sys.exit(0 if rc == 0 else 1)
def case_elsewhere(lab):
    """papaya is dead, and the app goes to quince from its backup, not to its warm standby lychee (`move --gone`)."""
    argv = ["move", lab.path, "vault", "papaya", "quince", "--gone", "--yes"]
    ours = ("papaya", "quince")

    def fetches():
        return "vault" in on("lychee", "cat /etc/kiwi-server/standby/pull.conf 2>/dev/null")
    lab.fresh(lab.wide)
    lab.kill("papaya")
    silent()
    rc, said = lab.command(argv=argv)
    check(rc == 0 and lab.runs("quince"), "elsewhere: moved to quince", said)
    check(not fetches(), "elsewhere: lychee keeps no copy of it any more")
    lab.control = False                 # (nobody but lychee could say anything to papaya)
    lab.boot("papaya")
    time.sleep(25)
    check(not lab.runs("papaya") and lab.together(names=ours) == 0, "elsewhere: papaya is back, and lychee's word does not start it there")

    # lychee is away as well: it cannot be told, and comes back together with papaya
    for control in (True, False):
        what = "elsewhere, the control node %s: " % ("there" if control else "away")
        lab.fresh(lab.wide)
        lab.kill("papaya", "lychee")
        silent()
        rc, said = lab.command(argv=argv)
        check("vault runs on quince, but an apply after it failed" in str(rc) and lab.runs("quince") and lab.state().get(ps.STALE) == {
            "lychee": {"vault": "papaya.kiwi"}}, what + "moved while lychee is away too, and that is remembered", "%s\n%s" % (rc, said))
        lab.control = control
        lab.boot("lychee", "papaya")
        time.sleep(30)
        if control:
            check(not lab.runs("papaya") and lab.together(names=ours) == 0 and not fetches(), what + "lychee hears it first, and says nothing to papaya",
                  on("papaya", "journalctl -n 20 --no-pager -t kiwi-standby"))
            continue
        say(what + "both ran for %.1f s so far (nobody can tell lychee, and its word counts)" % lab.together(names=ours))
        lab.control = True
        end = time.time() + 40
        while time.time() < end and (lab.runs("papaya") or fetches()):
            time.sleep(0.5)
        since = time.time() + 1
        time.sleep(30)
        check(not lab.runs("papaya") and lab.together(since, ours) == 0, what + "back, its word stops the app on papaya, and nothing starts it again",
              on("papaya", "journalctl -n 20 --no-pager -t kiwi-standby"))
    lab.apply("lychee")
    check(not lab.state().get(ps.STALE) and not fetches(), "elsewhere: nothing is left to remember after lychee's apply")
    lab.kill("papaya")
    lab.boot("papaya")
    time.sleep(20)
    check(not lab.runs("papaya") and lab.runs("quince"), "elsewhere: nor does it start at papaya's next boot")


lab = Lab()
lab.make()
ALL = {"boot": case_boot, "early": case_early, "dead": case_dead, "beside": case_beside, "cutoff": case_cutoff, "slow": case_slow,
       "twice": case_twice, "apart": case_apart, "older": case_older, "ordinary": case_ordinary, "seal": case_seal, "control": case_control, "elsewhere": case_elsewhere}
try:
    for c in CASES or ALL:
        say("---- %s" % c)
        ALL[c](lab)
finally:
    sh("podman", "rm", "-f", "-i", *AT, ok=False)
    sh("podman", "network", "rm", "-f", "standby-drill", ok=False)
say("%d wrong" % fails)
os._exit(1 if fails else 0)
