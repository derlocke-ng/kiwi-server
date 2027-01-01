"""A careful apply: `kiwi-server apply FLEET [MACHINES | --changed] --careful`.

A plain apply of several machines is made to be quick: the masters first, then everything that
answers for names at once, then the rest at once, and a machine that failed does not stop the
others. That is right after a change that is known to be good. A careful apply is for a change
that is not: a new release, a setting nobody tried yet.

- One machine after the other, the least important first: the machines nothing else leans on, then
  the ones that answer for names or open disks, then the masters, and the control node that runs
  this last. Of two machines that share a moving address, the one that waits goes before the one
  that holds it, so the address has a machine with its services up at every moment.
- After each machine its own sites are asked, from the machine itself, until they answer or two
  minutes have passed; and its services with a health check, until none reports unhealthy. After a
  master also every site of the network, from its Pi-hole as `check` asks them: its VPN server
  restarted, and the tunnels take a moment to come back (28 Nov 2026: the check after an apply
  found nine sites gone for that moment).
- The first machine that fails, whose sites do not answer or that has an unhealthy service stops the
  apply: the machines after it are not touched, and it says which.
- A machine that does not answer at all is left out and said at the end: nothing was changed there.
- Two masters in use (docs/design/two-masters.md): the second one's turn comes only when the first is back: its VPN server
  up, its Pi-hole answering and no longer saying that it stops, the peers it had before shaking hands with it again, and
  its own report at the control node. While the other master is away or not well, a master is left alone: it carries
  everyone. Never both away at once.
"""
import contextlib
import re
import shlex
import signal
import threading
import time
import uuid

from . import targets as systems
from . import remote, turns, util
from .util import KiwiError

WAIT = 120          # seconds a machine's sites get to answer after its apply
BUSY = 1800         # ...and as long as its own services say they are still starting, or a restore runs on it (the longest
                    # start an app may take: Nextcloud's and Immich's first one)

# the runtime a machine's stack runs under, as kiwi-stack knows it. A machine can have both programs (uCore), so which one is
# installed says nothing (a review, 22 Dec 2026)
RUNTIME = r"""
rt=$(sed -n 's/^STACK_RUNTIME=//p' "${KIWI_STACK_ENV:-/etc/kiwi-server/stack.env}" 2>/dev/null)
[ "$rt" = docker ] || rt=podman
"""

# stdin: nothing. NAMES: the machine's own sites. Asked on the machine, where its names lead to its own
# reverse proxy. A redirect, a login or a refusal is an answer; 5xx and no answer are not. The
# certificate is not judged here (kiwi-server check does that from where people are).
VERIFY_SCRIPT = RUNTIME + r'''
bad=
for n in $NAMES; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 "https://$n/" 2>/dev/null)
    case ${code:-000} in 2??|3??|4??) ;; *) bad="$bad $n:${code:-000}" ;; esac
done
# and its services that have a health check: one that says it is not well (one still starting is not)
for c in $($rt ps --filter health=unhealthy --format '{{.Names}}' 2>/dev/null); do bad="$bad $c:unhealthy"; done
# a machine answers SSH before kiwi-stack.service has its turn at boot (its job waits, then it is activating): no container is
# there that could be unwell, and a master was taken for up without its VPN server (a review, 22 Dec 2026)
stack=
case $(systemctl show -p ActiveState -p Job kiwi-stack.service 2>/dev/null) in
    *Job=[1-9]*|*ActiveState=activating*) stack=kiwi-stack ;;
    *ActiveState=failed*) bad="$bad kiwi-stack:failed" ;;
esac
echo "bad$bad"
# what is not settled yet, and no fault: waited for (an update went on to the next machine while this one restored an
# app from its backup, and gave up on one that had every right to start for ten minutes: a review, 20 Dec 2026)
busy=$($rt ps --filter health=starting --format '{{.Names}}' 2>/dev/null | tr '\n' ' ')
pid=$(cat /run/kiwi-stack/restoring 2>/dev/null); case $pid in ''|*[!0-9]*) ;; *) kill -0 "$pid" 2>/dev/null && busy="restore $busy" ;; esac
busy="${stack:+$stack }$busy"
echo "busy ${busy:--}"
'''

# stdin: nothing. NAMES: every site of the network. Asked on a master through its Pi-hole, which
# sits in the VPN server's network (the master's own system is not on the mesh): as `check` does. Without a Pi-hole that
# runs nothing was asked, and it says so
MESH_SCRIPT = RUNTIME + r'''
p=$("$rt" ps --format '{{.Names}}' 2>/dev/null | grep -E '^k[mn]-pihole$' | head -1)
[ -n "$p" ] || { echo "bad dns:down"; exit 0; }
bad=
for n in $NAMES; do
    code=$("$rt" exec "$p" curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "https://$n/" 2>/dev/null)
    case ${code:-000} in 2??|3??|4??) ;; *) bad="$bad $n:${code:-000}" ;; esac
done
echo "bad$bad"
'''

HOLDS_SCRIPT = "ip -4 -o addr show 2>/dev/null | grep -q ' %s/' && echo holds || echo waits"

# --reboot (the owner, 7 Dec 2026: "upgrades in steps, so that we wait until unlock nodes and needed services
# are up"): a machine whose system waits for a restart gets it, and the next one waits until it is back
NEEDS_SCRIPT = ("{ [ -e /run/reboot-required ] || [ -e /run/ostree/staged-deployment ]; } && echo needs || echo fine; "
                "cat /proc/sys/kernel/random/boot_id")
# A cut-off answer and the whole one a moment later would look like two boots of the same machine.
BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
# Queue the reboot while still holding the lock. A detached timer would leave a gap.
REBOOT_SCRIPT = systems.restart_now(None) + "systemctl reboot --no-block"
BACK = 900          # seconds a machine gets to come back from a restart: its firmware, its disk opened by the rings
DOWN = 300          # seconds a machine gets to go down, until its Tang servers answer no more
# stdin: nothing. URLS: Tang servers of machines that go down. Prints the ones that still answer this machine
STILL_SCRIPT = r'''
for u in $URLS; do curl -sf -o /dev/null --max-time 3 "$u/adv" && echo "$u"; done
true
'''


# ---- two masters in use: one after the other, never both away (docs/design/two-masters.md) ------------------------------
GRACE = 150         # seconds until one peer of a master at least shook hands with it again (WireGuard renews a session after 120)
HOLD = 120          # ...and until the rest of them did: two minutes at most for the ones that do not move
LATE = 240          # seconds after a master's VPN server started by which everybody who can reach it is on it again. WireGuard keeps a
                    # session for 180 s after its handshake, whatever became of the master, and a machine's packets went where they went
                    # before for as long (lab, 30 Dec 2026: 57 to 171 s, with the second master's turn at 120)
# stdin: nothing. PORTS: the rings it serves. Each answers with its advertisement before the next machine goes:
# the others' disks open by them at their own restart. A master's lie in its VPN server's container, behind a gate that lets in
# the addresses of enrolled machines only, never the master's own: asked inside, where there is no gate (kiwi2, 23 Dec 2026: a
# new OS image that worked was taken for one that did not)
RINGS_SCRIPT = RUNTIME + r'''
bad=
for p in $PORTS; do
    "$rt" exec km-vpn-server wget -q -T 5 -O /dev/null "http://127.0.0.1:$p/adv" </dev/null >/dev/null 2>&1 ||
        curl -sf -o /dev/null --max-time 5 "http://127.0.0.1:$p/adv" || bad="$bad ring:$p"
done
echo "bad$bad"
'''
# stdin: nothing. Asked on a master before its apply: when its VPN server was started, and the public keys that shook hands
# with it in the last three minutes (as kiwi-stack's ks_leave_heard counts who is connected)
HEARD_SCRIPT = RUNTIME + r"""
containers=$($rt ps --format '{{.Names}}' 2>/dev/null) || exit 0
v=$(echo "$containers" | grep -E '^k[mn]-vpn-server$' | head -1)
[ -n "$v" ] || { echo "started -"; echo "heard"; exit 0; }
echo "started $($rt inspect -f '{{.State.StartedAt}}' "$v" 2>/dev/null | tr -d ' \n')"
list=$($rt exec "$v" wg show all latest-handshakes 2>/dev/null) || exit 0
echo "heard $(printf '%s\n' "$list" | awk -v now="$(date +%s)" 'NF == 3 && $NF > now - 180 {print $2}' | tr '\n' ' ')"
"""
HEARD_FOR = 180     # seconds after a handshake in which a peer's session holds: it is connected
# stdin: nothing. "up": the seconds since a master's VPN server began to listen (its container's start, or wg0's: masters.sh
# notes that), "-" without one; "peer KEY SECONDS": since each peer's last handshake there, "-" for none since then
SHOOK_SCRIPT = RUNTIME + r"""
v=$($rt ps --format '{{.Names}}' 2>/dev/null | grep -E '^k[mn]-vpn-server$' | head -1)
[ -n "$v" ] || { echo "up -"; exit 0; }
$rt exec -i "$v" bash <<'IN'
read -r now _ < /proc/uptime; now=${now%.*}
read -r s < /proc/1/stat; set -- ${s##*) }; up=$(( now - ${20} / 100 ))
if read -r _ at _ 2>/dev/null < /dev/shm/kiwi-masters/loop && [ "$(( now - ${at%.*} ))" -lt "$up" ]; then up=$(( now - ${at%.*} )); fi
list=$(wg show wg0 latest-handshakes) || { echo "up -"; exit 0; }
echo "up $up"
printf '%s\n' "$list" | awk -v now="$(date +%s)" 'NF == 2 {print "peer", $1, ($2 ? now - $2 : "-")}'
IN
"""
# stdin: nothing. DOMAIN: the network's, HEARD: who shook hands before. Asked on the master: "bad …" what is not back (its
# VPN server's interface, its Pi-hole's answer, asked as its health check asks, and that it no longer says that it stops:
# kiwi-stack's ks_leave answers _kiwi-leaving.DOMAIN while it does), "started": its VPN server's start, "shook N": how
# many of HEARD shook hands in the last three minutes
BACK_SCRIPT = RUNTIME + r"""
v=$($rt ps --format '{{.Names}}' 2>/dev/null | grep -E '^k[mn]-vpn-server$' | head -1)
p=$($rt ps --format '{{.Names}}' 2>/dev/null | grep -E '^k[mn]-pihole$' | head -1)
bad=; n=0
if [ -z "$v" ] || ! $rt exec "$v" wg show interfaces 2>/dev/null | grep -q .; then
    bad="$bad vpn-server:down"
else
    list=$($rt exec "$v" wg show all latest-handshakes 2>/dev/null) || list=
    now=" $(printf '%s\n' "$list" | awk -v now="$(date +%s)" 'NF == 3 && $NF > now - 180 {print $2}' | tr '\n' ' ')"
    if [ "$HEARD" = any ]; then         # (a machine or a device: the link to the other master is another interface)
        printf '%s\n' "$list" | awk -v now="$(date +%s)" 'NF == 3 && $1 == "wg0" && $NF > now - 180 { x = 1 } END { exit !x }' && n=1
    else
        for k in $HEARD; do case $now in *" $k "*) n=$((n + 1)) ;; esac; done
    fi
fi
if [ -z "$p" ]; then
    bad="$bad dns:down"
else
    [ -n "$($rt exec "$p" dig +short +norecurse +time=2 +tries=1 pi.hole @127.0.0.1 2>/dev/null | grep -E '^[0-9.]+$')" ] || bad="$bad dns:silent"
    [ -z "$($rt exec "$p" dig +short +time=2 +tries=1 "_kiwi-leaving.$DOMAIN" @127.0.0.1 2>/dev/null)" ] || bad="$bad dns:leaving"
fi
echo "bad$bad"
echo "started $([ -z "$v" ] || $rt inspect -f '{{.State.StartedAt}}' "$v" 2>/dev/null | tr -d ' \n')"
echo "shook $n"
"""
NO_DNS = "dns:down"
BACK_WORDS = {"vpn-server:down": "its VPN server is not up", NO_DNS: "its Pi-hole does not run",
              "dns:silent": "its Pi-hole does not answer", "dns:leaving": "it still says that it stops",
              "vpn-server:nobody": "nobody shook hands with its VPN server again"}


def _said(out, word):
    """What a script's line that begins with `word` says after it; "" without one."""
    return next((ln[len(word):].strip() for ln in out.splitlines() if ln.startswith(word)), "")


def _record(out, word):
    """The fields after `word`, None for a missing or repeated line."""
    rows = [line.split()[1:] for line in out.splitlines() if line.split()[:1] == [word]]
    return rows[0] if len(rows) == 1 else None


def heard(host, tgt, run=remote.run):
    """(when a master's VPN server was started, the public keys that shook hands with it in the last three minutes):
    who is connected to it now. None in place of the keys when it does not say."""
    try:
        out = run(tgt, HEARD_SCRIPT).decode(errors="replace")
    except (KiwiError, OSError):
        return "", None
    row = _record(out, "heard")
    if row is None:
        return "", None
    return _said(out, "started"), [k for k in row if all(c.isalnum() or c in "+/=" for c in k)]


def shook(host, tgt, run=remote.run):
    """(the seconds since a master's VPN server began to listen, {public key: the seconds since its last handshake there, None
    without one}). None when it does not say, or its VPN server does not run."""
    try:
        out = run(tgt, SHOOK_SCRIPT).decode(errors="replace")
    except (KiwiError, OSError):
        return None
    up = _said(out, "up")
    peers = [ln.split() for ln in out.splitlines() if ln.startswith("peer ")]
    if not up.isdigit():
        return None
    return int(up), {p[1]: int(p[2]) if p[2].isdigit() else None for p in peers if len(p) == 3}


def _health(out):
    # A missing or repeated line cannot tell us that everything is back.
    bad = _record(out, "bad")
    return bad if bad is not None else ["?"]


def master_back(host, tgt, before, run=remote.run, wait=WAIT, grace=GRACE, sleep=time.sleep, clock=time.monotonic, say=util.say):
    """What is not back on a master after its apply or its restart, in words; [] when it is: its VPN server up, its Pi-hole
    answering and no longer saying that it stops, and, when its VPN server started anew since `before` (heard), the
    peers it had then shaking hands with it again. Asked every few seconds: `wait` seconds for its services, HOLD
    for the peers. One that has not shaken hands by then has left (a phone that sleeps) and holds nothing up; when none
    of them has by `grace`, the VPN server carries nobody and that is what is not back. `wait` 0: one look, as it is."""
    started, keys = before
    if keys is None:                    # Without a first look, wait for any peer, unless no machine connects.
        from . import masters
        fleet = getattr(host, "fleet", None)
        keys = ["any"] if fleet is None or any(masters.on_vpn(h) for h in fleet.hosts.values()) else []
    if turns.other(host):
        grace = max(grace, LATE)            # (every session may be a new one: nobody is on it again before)
    script = "DOMAIN=%s\nHEARD=%s\n%s" % (shlex.quote(str(host.domain or "home")), shlex.quote(" ".join(keys)), BACK_SCRIPT)
    begun, told = clock(), False
    while True:
        try:
            out = run(tgt, script).decode(errors="replace")
        except (KiwiError, OSError) as e:
            bad, shook, need = ["%s does not answer (%s)" % (host.name, str(e).splitlines()[-1][:80])], 0, len(keys)
        else:
            bad = [BACK_WORDS.get(b, b) for b in _health(out)
                   if not (b.startswith("dns:") and getattr(host, "modules", None) and "dns" not in host.modules)]     # (one without a Pi-hole)
            starts = re.findall(r"^started[ \t]+(\S+)[ \t]*$", out, re.M)
            counts = re.findall(r"^shook[ \t]+([0-9]{1,10})[ \t]*$", out, re.M)
            said = [line.split()[0] for line in out.splitlines() if line.split()]
            if not bad and (said.count("started") != 1 or said.count("shook") != 1 or len(starts) != 1 or len(counts) != 1 or starts == ["-"]):
                bad = ["?"]
            shook = int(counts[0]) if counts else 0
            # its VPN server was not started anew: every session is the one from before
            need = 0 if started and started != "-" and starts == [started] else len(keys)
        waited = clock() - begun
        if not bad and (shook >= need or not wait):
            return [] if shook or not need else [BACK_WORDS["vpn-server:nobody"]]
        if bad and (not wait or waited >= wait):
            return bad
        if not bad and waited >= (min(HOLD, grace) if shook else grace):        # its services are back, and the time is over
            if shook:
                say("%s: %d of the %d peers it had shook hands with it again%s" % (
                    host.name, shook, need, "" if turns.other(host) else "; the others have left"))     # (else heard_again says who)
                return []
            return [BACK_WORDS["vpn-server:nobody"]]
        if not bad and not told and waited >= 15:
            told = True
            say("%s: waiting for its peers to shake hands with it again (%d of %d), %d seconds at most" % (host.name, shook, need, min(HOLD, grace)))
        sleep(5)


# stdin: nothing. DOMAIN: the network's. Does this master say that it reboots or updates in its own maintenance window now (turns.py)?
TURN_SCRIPT = RUNTIME + r"""
if [ -f %s.owner ]; then /bin/bash %s expire >/dev/null 2>&1 || true; fi
prefix=$(sed -n 's/^STACK_PREFIX=//p' "${KIWI_STACK_ENV:-/etc/kiwi-server/stack.env}" 2>/dev/null)
if $rt exec "${prefix:-km}-vpn-server" cat /dev/shm/kiwi-masters/heard 2>/dev/null </dev/null | %s | grep -q '^turn 127\.'; then
    echo turn
    exit 0
fi
if $rt exec "${prefix:-km}-pihole" dig +short +norecurse +time=2 +tries=1 "%s.$DOMAIN" @127.0.0.1 2>/dev/null | grep -Fxq 192.0.2.1; then
    echo turn
fi
""" % (turns.SINCE, turns.PATH, turns.HEARD, turns.NAME)
# a job works on a master in use: the other one's own maintenance window waits until it is done, for so many minutes at most
CLAIM_FOR = 90
# Upgrade the existing helper before the first turn. Its old "done" had no owner, so even
# installing the new role after claiming with the old helper would leave a race.
CLAIM = r"""if [ -f %(path)s ]; then
    if ! grep -qF '# kiwi-master-turn 3' %(path)s; then
        new=$(mktemp %(path)s.XXXXXX) || exit 1
        cat > "$new" <<'KIWI_TURN' || exit 1
%(script)sKIWI_TURN
        chmod 755 "$new" && mv -f "$new" %(path)s || exit 1
    fi
    /bin/bash %(path)s claim %(minutes)d %(owner)s
fi"""
UNCLAIM = "[ ! -f %s ] || /bin/bash %s done %%s" % (turns.PATH, turns.PATH)


def claim(host, run, reach, owner):
    """Announce this job before asking whether the other master can carry the network."""
    try:
        said = run(reach(host), CLAIM % {"path": turns.PATH, "minutes": CLAIM_FOR, "owner": shlex.quote(owner),
                                         "script": turns.script(host)})
        if isinstance(said, bytes) and b"without its word" in said:
            util.warn("%s: %s" % (host.name, said.decode(errors="replace").strip().splitlines()[-1]))
    except (KiwiError, OSError) as e:
        why = (str(e).splitlines() or ["no answer"])[-1][:160]
        raise KiwiError("%s could not claim its turn: %s" % (host.name, why)) from e


def unclaim(host, run, reach, owner):
    """A lost connection leaves the timer in charge. A late reply cannot release a newer turn."""
    with contextlib.suppress(KiwiError, OSError):
        run(reach(host), UNCLAIM % shlex.quote(owner))


class _Turn:
    """Keep the timer in charge from the first disruptive command until we have checked the master."""

    def __init__(self, host, run, reach, alone):
        self.host, self.run, self.reach, self.alone = host, run, reach, alone
        self.owner = None
        self.pending = False

    def __call__(self):
        if self.host is None:
            return
        self.owner = self.owner or "job-" + uuid.uuid4().hex
        try:
            claim(self.host, self.run, self.reach, self.owner)
        except KiwiError as e:
            if not self.alone:
                raise
            util.warn("%s. The job will continue because this master was asked for by itself." % str(e).rstrip("."))


@contextlib.contextmanager
def master_turn(host, run, reach, alone=False):
    """One owner for all renewals, including cleanup when the claim reply itself was lost."""
    take = _Turn(host, run, reach, alone)

    def stop(signum, frame):
        raise KeyboardInterrupt

    # The control node stops a job with SIGTERM. Give its finally blocks the
    # same chance as Ctrl+C. A hard cut still has the machine's timer.
    with contextlib.ExitStack() as stack:
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGHUP):
                if signal.getsignal(sig) == signal.SIG_DFL:
                    stack.callback(signal.signal, sig, signal.signal(sig, stop))
        try:
            yield take
        finally:
            if take.owner and not take.pending:
                unclaim(host, run, reach, take.owner)


def unheard(host, here, run=remote.run, reach=remote.reach, keys=None):
    """The machines and devices that only the other master in use hears now, by name: without that one they are cut off. `here`: what
    `host` said (shook). `keys`: only who was connected to it before (heard); one that is not on `host` at all counts never."""
    from . import masters
    other = turns.other(host)
    if other is None or here is None:
        return []
    try:
        there = shook(other, reach(other), run)
    except KiwiError:
        there = None
    if there is None:
        return []

    def on(said, key):
        return said[1].get(key) is not None and said[1][key] < HEARD_FOR
    mine, theirs = [{c.get("name"): c.get("publicKey") for c in masters._peers(host.fleet, m.name) or []} for m in (host, other)]
    names = {h.hostname: h.name for h in host.fleet.hosts.values()}
    return sorted(names.get(n, n) for n, key in theirs.items() if mine.get(n) and (keys is None or mine[n] in keys)
                  and on(there, key) and not on(here, mine[n]))


def still_unheard(host, names, run=remote.run, reach=remote.reach):
    """The ones of `names` (heard_again) that `host` does not hear now either."""
    try:
        return [n for n in unheard(host, shook(host, reach(host), run), run, reach) if n in names]
    except KiwiError:
        return []                           # (it does not answer: said where that is asked)


def heard_again(host, before, run=remote.run, reach=remote.reach, sleep=time.sleep):
    """After a master's restart, before the other one goes down: waits until everybody who was connected to it before (heard) and whom
    the other one hears is heard here too, LATE seconds after its VPN server's start at most, and a minute more than that by this
    job's own count: one whose VPN server starts over and over would be young for good. The names of those who then still are not; [] when nobody is missing, its VPN server was not started anew or there is no second master in use."""
    if turns.other(host) is None:
        return []
    started, keys = before
    told, waited = False, 0
    while True:
        try:
            tgt = reach(host)
        except KiwiError:
            return []                       # (whoever goes next asks whether it answers)
        if started and started != "-" and heard(host, tgt, run)[0] == started:
            return []
        here = shook(host, tgt, run)
        names = unheard(host, here, run, reach, keys)
        if not names:
            return []
        if waited >= LATE + 60:
            return names
        if here[0] >= LATE:                 # (nobody could tell who was connected: whoever is not here may never have been)
            return names if keys is not None else []
        if not told:
            told = True
            util.say("%s: waiting for %s: only %s hears %s now. %d seconds at most" % (
                host.name, ", ".join(names), turns.other(host).name, "it" if len(names) == 1 else "them", LATE - here[0]))
        sleep(5)
        waited += 5


def look(host, run=remote.run, reach=remote.reach, wait=0, allow_away=False, keys=None):
    """Why a master in use does not carry the network now, "" when it does: asked before the other one's turn. `wait`: seconds its
    services get, after its apply. One that started a moment ago does not yet carry the machines that only the other one hears
    (`keys`: of those who were connected to it before, where this job knows)."""
    try:
        tgt = reach(host)
        said = run(tgt, "DOMAIN=%s\n%s" % (shlex.quote(str(host.domain or "home")), TURN_SCRIPT)).decode(errors="replace").split()
    except KiwiError:
        return "" if allow_away else "is unreachable"
    if said == ["turn"]:
        return "has a turn to restart or update and has not yet been confirmed back"
    bad = master_back(host, tgt, ("", []), run=run, wait=wait)
    if bad:
        return "is not well (%s)" % ", ".join(bad)
    here = shook(host, tgt, run) if turns.other(host) else None
    names = unheard(host, here, run, reach, keys) if here and here[0] < LATE else []
    return "started %d seconds ago and does not hear %s yet" % (here[0], ", ".join(names)) if names else ""


def reported_since(folder, name, since, wait=WAIT, sleep=time.sleep, clock=time.time):
    """Did this machine's agent report to the control node after `since` (the control node's clock)? Waited for, `wait`
    seconds: it reports at the end of its apply and after its start. True where nothing can tell: no control node runs
    this (`folder`: its KIWI_AGENT_REPORTS), or the machine never reported."""
    import os
    path = os.path.join(folder or "", name + ".txt")
    if not folder or not os.path.isfile(path):
        return True
    end = clock() + wait
    while True:
        try:
            if os.path.getmtime(path) >= since:
                return True
        except OSError:
            return True
        if clock() >= end:
            return False
        sleep(5)


def other_masters_gone(host, masters, known, look):
    """{name: why} of the other masters in use that are away or not well while `host`, a master in use, has its turn: it
    carries everyone then, and is left alone. `known`: {name: why} of the ones this apply found away or left not well;
    `look(master)`: asked of one this apply does not take, "" when it is well; one that was well before is asked again (it
    may have gone since: a review, 27 Dec 2026). {} for any other machine."""
    if host.name not in [m.name for m in masters]:
        return {}
    gone = {}
    for m in masters:
        if m.name == host.name:
            continue
        why = known.get(m.name) or look(m)
        if why:
            gone[m.name] = why
    return gone


def needs_restart(host, tgt, run=remote.run):
    """(whether its system waits for a restart, its boot id now)."""
    out = run(tgt, NEEDS_SCRIPT).decode(errors="replace").split()
    if len(out) != 2 or out[0] not in ("needs", "fine") or not BOOT_ID.fullmatch(out[1]):
        raise KiwiError("%s did not give its reboot status and boot ID" % host.name)
    return out[0] == "needs", out[1]


def _rings(host):
    """{ring: port} of the rings this machine serves (the tang part's rings)."""
    if "tang" not in (host.modules or []):
        return {}
    rings = (((host.role_settings_raw or {}).get("tang") or {}).get("rings")) or {"infra": "7500"}
    return {str(r): str(p) for r, p in rings.items()} if isinstance(rings, dict) else {}


def ring_ports(host):
    """The ports of the rings this machine serves."""
    return list(_rings(host).values())


PERSON = "its disk opens only when someone unlocks it"
FORWARDED = "it waits at boot for a Tang server forwarded to it"


def reboot_yourself(names):
    """What is left of an update where only a person opens the disk (PERSON, FORWARDED): the job's last words, command, page and app."""
    from . import facts
    return "Updated. Reboot %s when somebody can unlock %s." % (facts.listed(sorted(set(names))), "its disk" if len(names) == 1 else "their disks")


GUARDS_SCRIPT = ("[ -x %(key)s ] && ! %(key)s >/dev/null && echo key-only; "
                 "if [ -x %(rings)s ]; then %(rings)s >/dev/null 2>&1 || echo rings-silent; fi; echo asked")


def unlocks_itself(host, tgt, run=remote.run):
    """Is Self-unlock on there now (selfunlock.py): its TPM opens its disk at this reboot, whoever else would not? False when it
    does not say."""
    from . import selfunlock
    try:
        return "self-unlock" in run(tgt, "if %s >/dev/null; then echo self-unlock; fi; true" % selfunlock.READY).decode(errors="replace").split()
    except (KiwiError, OSError):
        return False


def kept_from_restart(host, tgt=None, run=remote.run, opened=False):
    """Why an update must not restart this machine now, or "": its disk opens only when someone unlocks it (its At boot says
    so, or it has its LUKS password only), it waits at boot for a Tang server forwarded to it, or the Tang servers that open it
    do not answer now. Its own maintenance window does not restart it then either (unlock's key-only and rings-answer guards);
    the update restarted it past them (kiwi2, 13 Dec 2026: Update network rebooted crumble-b, which waited at boot for its
    LUKS password). `opened`: a person's "Unlock it too", or the control node before a planned restart, let its Tang servers
    answer for it for this restart (unlock_disks), and the control node sends its LUKS password where it has no Tang."""
    from . import unlock
    # (forwarded() counts rings against the threshold, so a machine without any ring "waits for one": only where it has
    # rings. 2.347.1 asked it of every machine, and no machine without a Tang server was rebooted, unencrypted ones too)
    why = ""
    if unlock.wanted(host) and unlock.forwarded(host) and not unlock.opened_unasked(host):
        why = FORWARDED
    elif unlock.wanted(host) and unlock.waits_for_a_person(host) and not opened:
        why = PERSON
    elif unlock._way(host).startswith("by a person") and not (unlock.ssh_only(host) and (opened or unlock.opened_unasked(host))):
        why = PERSON
    if why and (tgt is None or not unlocks_itself(host, tgt, run)):     # (Self-unlock opens the system's disk; its others below)
        return why
    if tgt is None:
        return ""
    # and the machine itself: the guards its own maintenance window obeys (unlock.INSTALL_KEY_ONLY: a disk with its
    # LUKS password only, also a CoreOS one the fleet file cannot tell; INSTALL_RINGS_ANSWER: its Tang servers answer)
    try:
        said = run(tgt, GUARDS_SCRIPT % {"key": unlock.KEY_ONLY_PATH, "rings": unlock.RINGS_ANSWER_PATH}).decode(errors="replace").split()
    except (KiwiError, OSError):
        said = []
    if "key-only" in said:
        return PERSON
    if "rings-silent" in said:
        return "the Tang servers that open its disk do not answer now"
    if said != ["asked"]:              # a cut-off answer may have lost the reason to stay up
        return "it did not say whether it can unlock by itself"
    return ""


class RestartHeld(KiwiError):
    """The machine stayed up deliberately."""


def restart_refused(error):
    """A local hold, a connection that never opened or an explicit failure of the command."""
    return (isinstance(error, (RestartHeld, remote.Unreachable)) or remote.never_opened(error)
            or 0 < (getattr(error, "status", None) or 0) < 255)


def check_restart(out):
    for line in (out or b"").decode(errors="replace").splitlines():
        if line.startswith("held "):
            raise RestartHeld(line[5:])


def send_restart(run, target, script):
    """A reboot can cut an open SSH connection before the command answers."""
    try:
        out = run(target, script)
    except KiwiError as e:
        if getattr(e, "status", None) != 255 or remote.never_opened(e):
            raise
    else:
        check_restart(out)


def restart_and_wait(host, reach, boot, run=remote.run, wait=BACK, sleep=time.sleep, clock=time.monotonic, script=None, tgt=None):
    """Restart the machine and wait until it answers with another boot id: its disk opened (by its rings, or
    its LUKS password typed). KiwiError when it is not back within `wait` seconds."""
    if not BOOT_ID.fullmatch(boot or ""):
        raise KiwiError("%s gave no boot ID before its reboot" % host.name)
    target = tgt or reach()
    send_restart(run, target, script or systems.restart_now(host) + "systemctl reboot --no-block")
    end = clock() + wait
    sleep(20)
    while True:
        if _back(host, boot, run, lambda h: reach()):
            return
        if clock() >= end:
            raise KiwiError("%s is not back %d minutes after its reboot: it may be waiting for unlock (no Tang server "
                            "answered: %s), or it did not start"
                            % (host.name, wait // 60, "Unlock disk on its page" if util.from_an_app() else "kiwi-server unlock"))
        sleep(10)


def names_of(renderer, host):
    """The machine's own sites under the fleet's domain, as its reverse proxy answers them."""
    renderer.scan()
    domain = "." + str(host.domain or "home")
    return sorted(n for n in (renderer._names.get(host.hostname) or [])
                  if n.endswith(domain) and n != host.hostname and "*" not in n and n not in renderer.aliases)


def to_ask(renderer, roles, host):
    """(its sites to ask after its apply, whether the network's sites are asked through it). A standby master stands by:
    its names are its master's and answered there, and its VPN carries nobody until it takes over, so only its
    containers' health counts (kiwi2, 13 Dec 2026: an update stopped at crumble-b on crumble's Pi-hole site)."""
    if getattr(host, "standby_of", None):
        return [], False
    master = host.role in roles and roles[host.role].node_type == "master"
    if master:
        # a master's own sites are among the network's, asked through its Pi-hole (MESH_SCRIPT): on its own system
        # its names lead to 127.0.0.1, where its reverse proxy is not (it lives in the VPN server's network), so
        # they never answered there and every careful update stopped at the master (kiwi2, 13 Dec 2026: crumble,
        # "pihole.crumble.internal:000" while it answered through its Pi-hole)
        return [], True
    return names_of(renderer, host), False


def holds(host, address, run=remote.run, reach=remote.reach):
    """Does this machine hold the site's moving address now? None when it does not say."""
    try:
        out = run(reach(host), HOLDS_SCRIPT % address).decode(errors="replace").strip()
    except (KiwiError, OSError):
        return None
    return out == "holds" if out in ("holds", "waits") else None


def order(fleet, roles, hosts, renderer, holds=holds, me=None):
    """The machines one after the other, the least important first: leaves, then the ones that answer
    for names or open disks (of a pair with a moving address the one that waits first), then standby
    masters, the masters, and the machine this runs on (`me`, the control node) last. A standby master that was a master in use until
    lately comes after its first one: this apply takes its own keys from it (masters.changing). While Tang servers move, in the turns
    of rings.in_turn."""
    from . import masters as mastersmod, rings

    def master(h):
        return h.role in roles and roles[h.role].node_type == "master"
    mine = [h for h in hosts if h.name == me]
    rest = [h for h in hosts if h.name != me]
    masters = [h for h in rest if master(h) and not h.standby_of]
    standbys = [h for h in rest if h.standby_of]
    late = mastersmod.changing(fleet) if standbys and fleet is not None else []
    nodes = [h for h in rest if h not in masters and h not in standbys]
    core = [h for h in nodes if {"dns", "tang", "vip", "gateway"} & set(h.modules or [])]
    leaves = [h for h in nodes if h not in core]
    # of the machines that share a moving address: the one that holds it now after the others
    holding = {}
    for h in core:
        pair = renderer.vip_pair(h) if "vip" in (h.modules or []) else []
        if len(pair) > 1:
            address = str(((h.role_settings_raw or {}).get("vip") or {}).get("address") or "").split("/")[0]
            holding[h.name] = bool(holds(h, address)) if address else False
    core.sort(key=lambda h: (1 if holding.get(h.name) else 0, h.name))
    out = sorted(leaves, key=lambda h: h.name) + core + [h for h in standbys if h not in late] + masters + [h for h in standbys if h in late]
    return [h for group in rings.in_turn(fleet, out) for h in group] + mine


def network_names(renderer):
    """Every site of the network under its own domain, as the DNS machines know them."""
    return sorted({n for _ip, n in renderer.dns_records() if n.count(".") >= 2})


def names_through(renderer, fleet, host):
    """The network's sites that can be asked through this master (MESH_SCRIPT): with two masters in use, without the ones that
    are at the other one's own address: those are asked there. Here they come over the link between the masters, which may be
    down for a reason that is no fault of this apply (its port is closed; a new seed, until the other master has it too)."""
    from . import cli
    every, masters = network_names(renderer), fleet.masters()
    away = {cli.master_address(fleet, m) for m in masters if m.name != host.name} - {""}
    if len(masters) < 2 or not away:
        return every
    at = {}
    for ip, n in renderer.dns_records():
        at.setdefault(n, set()).add(ip)
    return [n for n in every if not at.get(n) or not at[n] <= away]


def silent(host, tgt, every, run=remote.run):
    """The network's sites that do not answer through a master now, asked once: before its apply,
    so that a machine that is off (lemonaide, 28 Nov 2026) does not stop the apply after it. All of them while no
    Pi-hole runs there: nothing answers through it."""
    bad = answers(host, tgt, every, run=run, wait=0, script=MESH_SCRIPT)
    return list(every) if NO_DNS in bad else [b.rsplit(":", 1)[0] for b in bad]


def answers(host, tgt, names, run=remote.run, wait=WAIT, sleep=time.sleep, clock=time.monotonic, script=None):
    """What is not well on the machine after its apply: its sites that do not answer ("name:502")
    and its services that report unhealthy ("kn-vault:unhealthy"); [] when nothing. Asked on the
    machine every few seconds until all is well or `wait` seconds have passed (a container that
    restarted takes a moment). As long as the machine says that a service still starts or a restore runs, it is waited
    for, BUSY seconds at most; then that is what is not well ("kn-vault:starting"). `wait` 0: one look, as it is."""
    verify = not script or script == VERIFY_SCRIPT       # only the machine's own check reports what is still starting
    script = "NAMES=%s\n%s" % (shlex.quote(" ".join(names)), script or VERIFY_SCRIPT)
    begun = clock()
    end, bad, busy, told = begun + wait, [], [], False
    while True:
        try:
            out = run(tgt, script).decode(errors="replace")
        except (KiwiError, OSError) as e:
            bad = ["%s (%s)" % (host.name, str(e).splitlines()[-1][:80])]
        else:
            bad = _health(out)
            if verify:
                busy = _record(out, "busy") or []
                if not busy and not bad:
                    bad = ["?"]
                if busy == ["-"]:
                    busy = []
        now = clock()
        if not wait or not (bad or busy):
            return bad
        if busy and now < begun + BUSY:
            if now - begun >= wait and not told:
                told = True
                util.say("%s: waiting for %s, %d minutes at most" % (
                    host.name, ", ".join("a restore to end" if b == "restore" else "%s to start" % b for b in busy), BUSY // 60))
            end = max(end, now + 30)            # (its site answers a moment after it has started)
        elif now >= end:
            return bad + ["%s:%s" % (b, "running" if b == "restore" else "starting") for b in busy]
        sleep(5)


def unwell(host, tgt, asked, every=(), peers=("", ()), wait=WAIT, check_master=False, **how):
    """What is not well on a machine that is back from its reboot: its sites (`asked`) and containers, the Tang servers it
    runs, and on a master its VPN server and its Pi-hole (master_back; `peers`: heard before its reboot) and the network's
    sites (`every`), its own among them, through its Pi-hole. [] when nothing. `how`: answers' run, sleep and clock."""
    ports = ring_ports(host)
    master = check_master or ("vpn-server" in (host.modules or []) and not getattr(host, "standby_of", None))
    every = [] if host.modules and "dns" not in host.modules else list(every)      # (no Pi-hole to ask through)
    return list(dict.fromkeys(
        answers(host, tgt, asked, wait=wait, **how)
        + (answers(host, tgt, [], wait=wait, script="PORTS=%s\n%s" % (shlex.quote(" ".join(ports)), RINGS_SCRIPT), **how) if ports else [])
        + (master_back(host, tgt, peers, wait=wait, **how) if master else [])
        + ([BACK_WORDS.get(b, b) for b in answers(host, tgt, every, wait=wait, script=MESH_SCRIPT, **how)] if every else [])))


# Several machines rebooted by hand (`power NETWORK MACHINES restart`; the owner, 20 Dec 2026: "would be nice to restart multiple
# machines"), one after the other as an update takes them, the next when the one before is back and well. The ones nobody can
# wait for come at the end: a disk that needs a person, and a master in RAM, which the control node sets up again.
IN_RAM = "it starts empty, and the control node sets it up again"
OWN = "the control page is back with it"
TOLD = 8            # seconds between saying that the control node itself goes and its reboot (Control.TOLD_BEFORE)


def which(bad):
    """The site, container or Tang server of an entry of `unwell` ("vault.quince.home:502", "kn-vault:unhealthy", "ring:7500")."""
    return bad if bad.startswith("ring:") else bad.rsplit(":", 1)[0]


def one_part(bad):
    """Is this entry of `unwell` about one site, container or Tang server? Otherwise the master itself is not well (its VPN
    server, its Pi-hole), or nobody could ask it."""
    return ":" in bad and not any(c.isspace() for c in bad)


def _not_waited(host, run, reach, opened=False):
    """Why nobody waits until this machine is back from its reboot, or ""."""
    if systems.get(host.target).IN_RAM:
        return IN_RAM
    try:
        why = kept_from_restart(host, reach(host), run=run, opened=opened)
    except KiwiError:
        return ""                       # (unreachable: its turn says so)
    return why if why in (PERSON, FORWARDED) else ""


def _back(host, boot, run, reach):
    """Is the machine there again, with another boot id than before its reboot?"""
    try:
        now = run(reach(host), "cat /proc/sys/kernel/random/boot_id").decode(errors="replace").split()
    except (KiwiError, OSError):
        return False
    return bool(BOOT_ID.fullmatch(boot or "") and len(now) == 1 and BOOT_ID.fullmatch(now[0]) and now[0] != boot)


def _opener_gone(host, tgt, gone, run=remote.run, reach=remote.reach, sleep=time.sleep, clock=time.monotonic):
    """Why this machine must stay up after the ones before it that nobody waited for (`gone`: {name: (host, its boot id)}), or
    "": without their Tang servers its disk would not open. Else it returns when those answer no more: such a machine serves
    them for some seconds after its reboot began, and the guards asked next would count on them (a review, 22 Dec 2026: the
    control node went down after the machine that opens it, which waited for its LUKS password)."""
    from . import unlock
    serve, end, told = {n: x for n, x in gone.items() if _rings(x[0])}, clock() + DOWN, False
    while True:
        serve = {n: x for n, x in serve.items() if not _back(*x, run, reach)}       # (unlocked meanwhile: there again)
        if not serve:
            return ""
        opens = [str(r) for r in host.cfg["unlock"]["rings"]] if unlock.wanted(host) else []
        lost = {r: n for n, (h, _boot) in serve.items() for r in _rings(h) if r in opens}
        if lost and len([r for r in opens if r not in lost]) < int(host.cfg["unlock"].get("threshold") or 1):
            who = sorted(set(lost.values()))
            return "its disk opens with the Tang server of %s, which %s" % (
                " and ".join(who), "is not back from its reboot" if len(who) == 1 else "are not back from their reboot")
        urls = {}
        for n, (h, _boot) in serve.items():
            for ring, port in _rings(h).items():
                try:
                    at = unlock.url(host, ring, h, int(port))
                except KiwiError:
                    continue                    # (it does not reach that one at boot: it opens nothing of it)
                if not at.startswith("http://127.0.0.1:"):      # (forwarded at boot: here that is the machine itself)
                    urls[at] = n
        try:
            still = run(tgt, "URLS=%s\n%s" % (shlex.quote(" ".join(urls)), STILL_SCRIPT)).decode(errors="replace").split() if urls else []
        except (KiwiError, OSError):
            return ""                           # (its guards say so)
        if not still:
            return ""
        who = " and ".join(sorted({urls.get(u, u) for u in still}))
        if clock() >= end:
            return "the Tang server of %s still answers %d minutes after its reboot began: did it go down?" % (who, DOWN // 60)
        if not told:
            told = True
            util.say("%s: waiting until the Tang server of %s is off" % (host.name, who))
        sleep(5)


def reboot(fleet, roles, hosts, renderer, me=None, run=None, reach=None, sleep=time.sleep, holds=holds,
           clock=time.monotonic, opened=(), before_restart=None):
    """The machines rebooted one after the other. Of two masters in use one goes only while the other is well (look), as in a
    careful apply. KiwiError at the first that is not back or not well (the ones after it are not touched), and at the end
    for those left out."""
    import os
    from . import asleep, power
    run, reach = run or remote.run, reach or remote.reach
    reason = power.GOING_DOWN % "'restarted by kiwi-server power'"
    how = {"run": run, "sleep": sleep, "clock": clock}
    todo = [(h, OWN if h.name == me else _not_waited(h, run, reach, h.name in opened))
            for h in order(fleet, roles, hosts, renderer, holds=holds, me=me)]
    todo.sort(key=lambda x: 2 if x[0].name == me else 1 if x[1] else 0)         # (stable: each group stays in its order)
    util.say("one after the other, each asked before the next: %s" % ", ".join(h.name for h, _why in todo))
    masters, gone, away, kept, was = fleet.masters(), {}, [], [], {}

    def other(m):                       # (one that was just sent down answers for some seconds more)
        return "is not back from its reboot" if m.name in gone and not _back(*gone[m.name], run, reach) else look(m, run, reach, keys=was.get(m.name))

    def alone(h):
        others = other_masters_gone(h, masters, {}, other)
        return "%s, and %s carries the network alone" % (", ".join("%s %s" % x for x in sorted(others.items())), h.name) if others else ""

    for i, (h, why) in enumerate(todo):
        left = ", ".join(x.name for x, _why in todo[i + 1:]) or "none"
        try:
            tgt = reach(h)
            run(tgt, "true")
        except KiwiError as e:
            if asleep.now_asleep(h) or h.cfg.get("on_demand"):
                util.say("%s is asleep: skipped, nothing changed there" % h.name)
                continue
            away.append(h.name)
            util.warn("%s is unreachable: skipped, nothing changed there (%s)" % (h.name, str(e).splitlines()[-1][:120]))
            continue
        mine = len(masters) > 1 and h.name in [m.name for m in masters]
        with master_turn(h if mine else None, run, reach) as take:
            try:
                take()
            except KiwiError as e:
                raise KiwiError("%s failed: %s. Stopped here. Not touched: %s" % (h.name, str(e).rstrip("."), left))
            no = alone(h)
            if not no and (not why or h.name == me):
                mine_ = h.name in opened
                no = kept_from_restart(h, tgt, run=run, opened=mine_) if unlocks_itself(h, tgt, run) else (
                    kept_from_restart(h, opened=mine_) or _opener_gone(h, tgt, gone, reach=reach, **how) or kept_from_restart(h, tgt, run=run, opened=mine_))
                no = "" if h.name == me and no in (PERSON, FORWARDED) else no
            if no:
                kept.append(h.name)
                util.warn("%s: not rebooted: %s" % (h.name, no))
                continue
            if not why:
                # what was not well before it does not stop the ones after it
                asked, master = to_ask(renderer, roles, h)
                every = names_through(renderer, fleet, h) if master else []
                before = {which(b) for b in unwell(h, tgt, asked, every, wait=0, **how)}
                asked, every = [n for n in asked if n not in before], [n for n in every if n not in before]
                in_use = h.name in [m.name for m in masters]
                peers, began = heard(h, tgt, run) if in_use else ("", ()), time.time()
                was[h.name] = peers[1]
            try:
                if mine or h.name == me:
                    needs_restart(h, tgt, run=run)      # before announcing a reboot or taking the last look at the other master
                if h.name == me:
                    util.say("%s: rebooting" % h.name)
                    sleep(TOLD)
                if mine:                    # the other master may have gone while we asked about disks and services
                    take()
                    no = alone(h)
                    if no:
                        raise KiwiError(no)
                # It may have restarted during any of those checks. Only a change since this answer counts.
                boot = needs_restart(h, tgt, run=run)[1]
            except KiwiError as e:
                raise KiwiError("%s failed: %s. Stopped here. Not touched: %s" % (h.name, e, left))
            if h.name != me:
                util.say("%s: rebooting" % h.name)
            script = systems.restart_now(h, manual=bool(why)) + reason + power.DO["restart"] + power.RESULT
            take.pending = False
            try:
                with before_restart(h) if before_restart else contextlib.nullcontext():
                    take.pending = mine
                    if why:
                        send_restart(run, tgt, script)
                        util.say("%s: not waited for: %s" % (h.name, why))
                        gone[h.name] = (h, boot)
                        continue
                    restart_and_wait(h, lambda h=h: reach(h), boot, script=script, tgt=tgt, **how)
            except KiwiError as e:
                if restart_refused(e):
                    take.pending = False
                raise KiwiError("%s failed: %s. Stopped here. Not touched: %s" % (h.name, e, left))
            after = unwell(h, reach(h), asked, every, peers, check_master=mine, **how)
            bad = [b for b in after if which(b) not in before]
            if in_use and not bad and not reported_since(os.environ.get("KIWI_AGENT_REPORTS"), h.name, began, sleep=sleep):
                bad = ["it has not reported to the control node since"]
            if bad:
                raise KiwiError("%s is back from its reboot, and not well: %s. Stopped here. Not touched: %s" % (h.name, ", ".join(bad), left))
            if mine and any(not one_part(b) for b in after):
                util.warn("%s: back from its reboot, but still not well. The other master must wait." % h.name)
                continue
            take.pending = False
            names = heard_again(h, peers, run, reach, sleep) if mine and any(x.name in [m.name for m in masters] for x, _why in todo[i + 1:]) else []
            if names:
                util.warn("%s does not hear %s any more. They are off the VPN while the other master restarts." % (h.name, ", ".join(names)))
            util.say("%s: back from its reboot, its services and containers well%s"
                     % (h.name, " (not well before it either, not asked: %s)" % ", ".join(sorted(before)) if before else ""))
    if away or kept:
        raise KiwiError("; ".join((["were unreachable and skipped: %s" % ", ".join(away)] if away else [])
                                  + (["not rebooted: %s" % ", ".join(kept)] if kept else [])))
