"""A key for each machine on each Tang server (docs/design/unlock.md): every machine and every PC is bound to an exchange key
of its own there, never to the Tang server's general one. tangd answers only for the keys in its folder and reads that at every
request, so whether it answers for one machine is whether that machine's key is there.

    /db/machines/NAME.jwk, .thp, .adv   the key, its thumbprint, its advertisement signed by the Tang server
    /db/machines/NAME.now.*             the emergency key: a second binding where more than one Tang server is required
    /db/machines/NAME.old.*             the key before, while a rotation is under way
    /db/machines/may                    whom it may always answer for, as the control node said last; its time: when it confirmed it
    /db/.THUMBPRINT.jwk                 -> /dev/shm/kiwi/NAME.jwk, in the container's memory: there, it answers

Nothing answers from the disk: after a start the memory is empty, and `fill` puts the keys of `may` there once the control node
has said what holds now, or when it does not answer (HOST_SCRIPT's timer). Everything here takes a set of machines: Pause, At
boot, a Tang server's own switch and Unlock disk are different sets."""
import json
import re
import shlex
import threading
import time

from . import remote, unitsh, util
from .util import KiwiError

NOW, OLD = ".now", ".old"
MODES = ("automatic", "planned", "on-demand")
ADVS = "secrets/tang_adv.json"          # {"SERVER/TANG SERVER": {NAME: advertisement}}: public, the last ones heard
ALONE = 90                              # seconds without a word of the control node after a start: then it goes by its list
FRESH = 24 * 60                         # minutes: ...if the control node confirmed that so lately
PATH = "/usr/local/sbin/kiwi-tang-keys"
HEARD = "/run/kiwi-server/tang-heard"   # the control node confirmed this machine's lists (machineagent.py, tang_take)

# in the Tang server's container (sh -s -- COMMAND NAME...). Never set -x: it handles private keys. The folder in memory is
# written out everywhere: nothing here deletes by a name that could be empty
SCRIPT = r'''set -eu
umask 077; cd /db; own=$(stat -c %u:%g .)
mkdir -p machines /dev/shm/kiwi; chown "$own" machines /dev/shm/kiwi 2>/dev/null || true
cmd=$1; shift
thp() { cat "machines/$1.thp" 2>/dev/null || true; }
mine() { for x in "$1" "$1.old" "$1.now" "$1.now.old"; do [ ! -s "machines/$x.adv" ] || echo "$x"; done; }
always() { grep -qsx "${1%.old}" /dev/shm/kiwi/may; }
answers() { [ -e "/dev/shm/kiwi/$1.jwk" ]; }
into() {        # it answers for this key
    cp "machines/$1.jwk" "/dev/shm/kiwi/$1.new"; chown "$own" "/dev/shm/kiwi/$1.new"; mv -f "/dev/shm/kiwi/$1.new" "/dev/shm/kiwi/$1.jwk"
}
out() { rm -f "/dev/shm/kiwi/$1.jwk"; }
make() {        # a key that has no advertisement yet was never given to anyone: made again
    [ ! -s "machines/$1.adv" ] || return 0
    sig=; for k in *.jwk; do case $(cat "$k") in *'"sign"'*) sig=$k; break ;; esac; done
    [ -n "$sig" ] || { echo "it has no signing key" >&2; exit 1; }
    m=machines/$1
    jose jwk gen -i '{"alg":"ECMR"}' -o "$m.jwk.new"; jose jwk thp -i "$m.jwk.new" -o "$m.thp"; mv -f "$m.jwk.new" "$m.jwk"
    jose jwk pub -i "$sig" -o /dev/shm/kiwi/make.s; jose jwk pub -i "$m.jwk" -o /dev/shm/kiwi/make.e
    printf '{"keys":[%s,%s]}' "$(cat /dev/shm/kiwi/make.s)" "$(cat /dev/shm/kiwi/make.e)" > /dev/shm/kiwi/make.p
    jose jws sig -I /dev/shm/kiwi/make.p -s '{"protected":{"alg":"ES512","cty":"jwk-set+json"}}' -k "$sig" -o "$m.adv.new"
    rm -f /dev/shm/kiwi/make.s /dev/shm/kiwi/make.e /dev/shm/kiwi/make.p
    ln -sfn "/dev/shm/kiwi/$1.jwk" ".$(thp "$1").jwk"
    chown "$own" "$m.jwk" "$m.thp" "$m.adv.new"; sync; mv -f "$m.adv.new" "$m.adv"; sync
}
forget() { out "$1"; t=$(thp "$1"); [ -z "$t" ] || rm -f "./.$t.jwk"; rm -f "machines/$1.adv" "machines/$1.jwk" "machines/$1.thp"; }
fill() {        # the keys of the list in the memory, and no other but those open for some minutes
    if [ -e /dev/shm/kiwi/may ]; then cp /dev/shm/kiwi/may /dev/shm/kiwi/was; fi
    cp machines/may /dev/shm/kiwi/may.new; mv -f /dev/shm/kiwi/may.new /dev/shm/kiwi/may
    for f in machines/*.adv; do
        [ -e "$f" ] || continue
        n=${f#machines/}; n=${n%.adv}
        case $n in *.now|*.now.old) continue ;; esac
        if always "$n"; then into "$n"; elif grep -qsx "${n%.old}" /dev/shm/kiwi/was; then out "$n"; fi
    done
    rm -f /dev/shm/kiwi/was
}
case $cmd in
keys)
    for n in "$@"; do
        make "$n"; if always "$n"; then into "$n"; fi
        printf 'key %s %s %s\n' "$n" "$(thp "$n")" "$(tr -d '\n' < "machines/$n.adv")"
    done ;;
may)
    for n in "$@"; do echo "$n"; done > machines/may.new
    chown "$own" machines/may.new; sync; mv -f machines/may.new machines/may; sync; fill ;;
fill)   # every minute. "yes": the control node confirmed the list just now
    if [ "$1" = yes ] && [ -e machines/may ]; then touch machines/may; fi
    if [ -e /dev/shm/kiwi/may ] || [ ! -e machines/may ]; then exit 0; fi
    up=$(cut -d. -f1 /proc/uptime); [ -e /dev/shm/kiwi/since ] || echo "$up" > /dev/shm/kiwi/since
    if [ "$1" != yes ]; then
        [ $((up - $(cat /dev/shm/kiwi/since))) -ge ALONE_S ] || exit 0
        [ -n "$(find machines/may -mmin -FRESH_M)" ] || { echo "silent: the control node has not confirmed its list for a day"; exit 0; }
    fi
    fill; echo "answers for: $(tr '\n' ' ' < machines/may)" ;;
open)
    for n in "$@"; do for x in $(mine "$n"); do
        if always "$x"; then echo "always $x"; else into "$x"; echo "open $x"; fi
    done; done ;;
close)
    for n in "$@"; do for x in $(mine "$n"); do if ! always "$x"; then out "$x"; fi; done; done ;;
new)    # a new key; the one before answers as it did until `done`
    for n in "$@"; do
        [ ! -s "machines/$n.old.adv" ] || continue
        if [ -s "machines/$n.adv" ]; then
            was=; if answers "$n"; then was=1; fi
            for e in jwk thp adv; do cp -p "machines/$n.$e" "machines/$n.old.$e"; done; sync
            if [ -n "$was" ]; then into "$n.old"; fi
            t=$(thp "$n"); ln -sfn "/dev/shm/kiwi/$n.old.jwk" ".$t.to"; mv -f ".$t.to" ".$t.jwk"; out "$n"
            rm -f "machines/$n.adv"; make "$n"; if [ -n "$was" ]; then into "$n"; fi
        else make "$n"; if always "$n"; then into "$n"; fi; fi
    done; sync ;;
done) for n in "$@"; do forget "$n.old"; done; sync ;;
gone) for n in "$@"; do for x in "$n" "$n.old" "$n.now" "$n.now.old"; do forget "$x"; done; done; sync ;;
said)   # for its machine's report: whom it answers for always, and whom now
    now=; for f in /dev/shm/kiwi/*.jwk; do if [ -e "$f" ]; then f=${f##*/}; now="$now${f%.jwk},"; fi; done
    if [ -e /dev/shm/kiwi/may ]; then echo "always:$(tr '\n' ',' < /dev/shm/kiwi/may) now:$now"; else echo "silent now:$now"; fi ;;
*) echo "keys, may, fill, open, close, new, done, gone or said" >&2; exit 2 ;;
esac
'''.replace("ALONE_S", str(ALONE)).replace("FRESH_M", str(FRESH))

# on the Tang server's machine: PATH RUNTIME CONTAINER MINUTES COMMAND NAME..., or PATH timer RUNTIME CONTAINER...
HOST_SCRIPT = r'''#!/bin/sh
# kiwi-server: which machines this machine's Tang servers answer for (docs/design/unlock.md; tangkeys.py)
set -eu
keys() {    # RUNTIME CONTAINER COMMAND NAME...
    rt=$1 c=$2; shift 2
    "$rt" exec -i "$c" sh -s -- "$@" <<'KIWI_TANG_KEYS'
KIWI_SCRIPT_HERE
KIWI_TANG_KEYS
}
if [ "$1" = timer ]; then       # every minute: after a start of the machine or a container its memory is empty
    run=$2; shift 2; heard=no; [ -z "$(find HEARD_FILE -mmin -3 2>/dev/null)" ] || heard=yes
    for name in "$@"; do keys "$run" "$name" fill "$heard" 2>&1 | sed "s/^/$name: /" || true; done
    exit 0
fi
run=$1 name=$2 min=$3 cmd=$4; shift 4
keys "$run" "$name" "$cmd" "$@"
[ "$min" != 0 ] || exit 0
for n in "$@"; do       # each with a timer of its own here, so that its minutes end also when nobody is left to end them
    u="kiwi-tang-$name-$n"; systemctl stop "$u.timer" 2>/dev/null || true
    systemd-run --quiet --collect --on-active="${min}m" --unit="$u" SELF_PATH "$run" "$name" 0 close "$n"
done
'''.replace("KIWI_SCRIPT_HERE", SCRIPT.rstrip("\n")).replace("HEARD_FILE", HEARD).replace("SELF_PATH", PATH)

# stdin: HOST_SCRIPT. $1: the runtime, then its Tang servers' containers
INSTALL = "set -eu\n" + unitsh.PRELUDE + r'''
install -d /usr/local/sbin; kiwi_put SELF_PATH 0755
printf '[Unit]\nDescription=kiwi-server: whom the Tang servers here answer for, after a start\n\n[Service]\nType=oneshot\nExecStart=%s\n' "SELF_PATH timer $*" | kiwi_unit kiwi-tang-keys.service
printf '[Unit]\nDescription=kiwi-server: whom the Tang servers here answer for, looked at every minute\n\n[Timer]\nOnBootSec=20s\nOnUnitActiveSec=60s\nAccuracySec=5s\n\n[Install]\nWantedBy=timers.target\n' | kiwi_unit kiwi-tang-keys.timer
wrote=$kiwi_wrote; kiwi_reload; kiwi_enable --now kiwi-tang-keys.timer; kiwi_timer kiwi-tang-keys.timer "$wrote"
'''.replace("SELF_PATH", PATH)

_LOCK, _HEARD, _TTL = threading.Lock(), {}, 120
_NAME = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.now)?\Z")


def _runtime(server):
    return server.role_settings.get("runtime") or "podman"


def install(server, tgt, run=remote.run):
    """The script and its timer on a machine that runs Tang servers (with its apply)."""
    from . import rings
    names = [rings.container(server, r) for r in ((server.module_settings.get("tang") or {}).get("rings") or {})]
    if names:
        run(tgt, "set -- %s\n%s" % (" ".join(shlex.quote(a) for a in [_runtime(server)] + names), INSTALL), HOST_SCRIPT.encode())


def ask(server, ring, command, names, minutes=0):
    """SCRIPT's answer on one Tang server; KiwiError when it cannot be asked."""
    from . import rings
    names = sorted(names)
    bad = [n for n in names if not _NAME.match(n)]
    if bad:
        raise KiwiError("%r is not a machine's name" % bad[0])
    argv = [_runtime(server), rings.container(server, ring), str(int(minutes)), command] + names
    # (the script of now, not the one that lies there from its last apply; that one ends the minutes)
    script = "[ -x %s ] || { echo 'its Tang servers are not set up yet: Apply' >&2; exit 1; }; exec sh -s -- %s" % (
        PATH, " ".join(shlex.quote(a) for a in argv))
    return remote.run(remote.reach(server), script, HOST_SCRIPT.encode()).decode(errors="replace")


# ---- the advertisements -----------------------------------------------------------------------
def _known(fleet):
    from . import unlock
    return unlock._json_at(fleet, ADVS)


def advs(fleet, server, ring, names):
    """{name: its advertisement} from that Tang server, which makes the keys that are not there yet. Heard before and the Tang
    server away now: as heard. An advertisement is public."""
    where, now, out = "%s/%s" % (server.name, ring), time.monotonic(), {}
    with _LOCK:
        for n in names:
            at, adv = _HEARD.get((where, n)) or (None, "")
            if at is not None and now - at < _TTL:
                out[n] = adv
    left = [n for n in names if n not in out]
    if not left:
        return out
    try:
        said = ask(server, ring, "keys", left)
    except KiwiError:
        kept = _known(fleet).get(where) or {}
        if all(kept.get(n) for n in left):
            return dict(out, **{n: kept[n] for n in left})
        raise
    got = {}
    for line in said.splitlines():
        p = line.split(None, 3)
        if len(p) == 4 and p[0] == "key" and p[1] in left:
            try:
                json.loads(p[3])
            except ValueError:
                continue
            got[p[1]] = p[3]
    if set(left) - set(got):
        raise KiwiError("%s: its Tang server gave no key for %s" % (server.name, ", ".join(sorted(set(left) - set(got)))))
    with _LOCK:
        for n, adv in got.items():
            _HEARD[(where, n)] = (now, adv)
        known = _known(fleet)
        if any((known.get(where) or {}).get(n) != adv for n, adv in got.items()):
            known[where] = dict(known.get(where) or {}, **got)
            util.write_text(fleet.resolve_path(ADVS), json.dumps(known, indent=1, sort_keys=True) + "\n", 0o600)
    return dict(out, **got)


def forget_heard(server=None):
    with _LOCK:
        for k in [k for k in _HEARD if server is None or k[0].startswith(server.name + "/")]:
            del _HEARD[k]


# ---- who may be answered -----------------------------------------------------------------------
def mode(unlock, defaults=None):
    """At boot as it is set: a machine's (or PC's) own `unlock` block, then the network's. (A group's goes between them.)"""
    for block in (unlock, (defaults or {}).get("unlock")):
        got = (block or {}).get("at_boot") if isinstance(block, dict) else None
        if got in MODES:
            return got
    return MODES[0]


def paused(fleet):
    return bool(((getattr(fleet, "defaults", None) or {}).get("unlock") or {}).get("paused"))


def acts(fleet, unlock):
    """At boot as it holds now: Pause automatic unlock makes Automatic act as Planned restarts."""
    got = mode(unlock, getattr(fleet, "defaults", None))
    return "planned" if got == "automatic" and paused(fleet) else got


def blocks(fleet):
    """{name: its `unlock` settings} of every machine and every PC whose disk is bound to Tang servers."""
    out = {h.name: h.cfg.get("unlock") or {} for h in fleet.hosts.values()}
    for n, b in ((getattr(fleet, "raw", None) or {}).get("clients") or {}).items():
        if isinstance(b, dict) and isinstance(b.get("unlock"), dict):
            out.setdefault(str(n), b["unlock"])
    return {n: u for n, u in out.items() if u.get("rings")}


def bound(fleet, ring):
    """The machines and PCs bound to this Tang server."""
    return sorted(n for n, u in blocks(fleet).items() if ring in [str(r) for r in u["rings"]])


def allowed(fleet, ring, stopped=False):
    """Those it may always answer for. `stopped`: a person switched this Tang server off: nobody."""
    if stopped:
        return []
    return [n for n, u in sorted(blocks(fleet).items()) if ring in [str(r) for r in u["rings"]] and acts(fleet, u) == "automatic"]


def servers_of(servers, only=None):
    """[(ring, its machine)] of the network's Tang servers, without the controller's own. `only`: these rings."""
    from . import unlock
    return [(r, s) for r, (s, _p) in sorted(servers.items()) if not isinstance(s, unlock.OperatorRing) and (only is None or r in only)]


def _each(work, call):
    """call(ring, its machine) for each, together: one that is away holds no other one up. {(ring, machine): why it failed}."""
    from concurrent.futures import ThreadPoolExecutor
    failed = {}

    def one(x):
        try:
            call(*x)
        except (KiwiError, OSError) as e:
            failed[(x[0], x[1].name)] = str(e).splitlines()[-1][:200]
    if work:
        with ThreadPoolExecutor(max_workers=min(8, len(work))) as pool:
            list(pool.map(one, work))
    return failed


def settle(fleet, servers, only=None):
    """Every Tang server answers always for whom it may now, and for nobody else. {(Tang server, its machine): why it was not
    reached}: such a one keeps the old list, and is told when it is back (Control.tang_tick)."""
    from . import rings
    return _each(servers_of(servers, only), lambda r, s: ask(s, r, "may", allowed(fleet, r, r in rings.stopped(s))))


def _theirs(fleet, servers, names):
    return [(r, s, sorted(set(names) & set(bound(fleet, r)))) for r, s in servers_of(servers) if set(names) & set(bound(fleet, r))]


def let(fleet, servers, names, minutes):
    """These machines are answered for some minutes, by every Tang server of theirs that can be reached now:
    {name: [the machines whose Tang servers answer for it]}."""
    done = {n: set() for n in names}

    def call(r, s, who):
        ask(s, r, "open", who, max(1, min(int(minutes), 1440)))
        for n in who:
            done[n].add(s.name)
    _each(_theirs(fleet, servers, names), call)
    return {n: sorted(v) for n, v in done.items()}


def shut(fleet, servers, names):
    """...and no longer, before the minutes are over. {(Tang server, its machine): why it was not reached}."""
    return _each(_theirs(fleet, servers, names), lambda r, s, who: ask(s, r, "close", who))
