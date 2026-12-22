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
import shlex
import time

from . import remote, util
from .util import KiwiError

WAIT = 120          # seconds a machine's sites get to answer after its apply
BUSY = 1800         # ...and as long as its own services say they are still starting, or a restore runs on it (the longest
                    # start an app may take: Nextcloud's and Immich's first one)

# stdin: nothing. NAMES: the machine's own sites. Asked on the machine, where its names lead to its own
# reverse proxy. A redirect, a login or a refusal is an answer; 5xx and no answer are not. The
# certificate is not judged here (kiwi-server check does that from where people are).
VERIFY_SCRIPT = r'''
bad=
for n in $NAMES; do
    code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 "https://$n/" 2>/dev/null)
    case ${code:-000} in 2??|3??|4??) ;; *) bad="$bad $n:${code:-000}" ;; esac
done
# and its services that have a health check: one that says it is not well (one still starting is not)
rt=podman; command -v podman >/dev/null 2>&1 || rt=docker
for c in $($rt ps --filter health=unhealthy --format '{{.Names}}' 2>/dev/null); do bad="$bad $c:unhealthy"; done
echo "bad$bad"
# what is not settled yet, and no fault: waited for (an update went on to the next machine while this one restored an
# app from its backup, and gave up on one that had every right to start for ten minutes: a review, 20 Dec 2026)
busy=$($rt ps --filter health=starting --format '{{.Names}}' 2>/dev/null | tr '\n' ' ')
pid=$(cat /run/kiwi-stack/restoring 2>/dev/null); case $pid in ''|*[!0-9]*) ;; *) kill -0 "$pid" 2>/dev/null && busy="restore $busy" ;; esac
echo "busy $busy"
'''

# stdin: nothing. NAMES: every site of the network. Asked on a master through its Pi-hole, which
# sits in the VPN server's network (the master's own system is not on the mesh): as `check` does
MESH_SCRIPT = r'''
p=$(podman ps --format '{{.Names}}' | grep -E '^k[mn]-pihole$' | head -1)
[ -n "$p" ] || { echo "bad"; exit 0; }
bad=
for n in $NAMES; do
    code=$(podman exec "$p" curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "https://$n/" 2>/dev/null)
    case ${code:-000} in 2??|3??|4??) ;; *) bad="$bad $n:${code:-000}" ;; esac
done
echo "bad$bad"
'''

HOLDS_SCRIPT = "ip -4 -o addr show 2>/dev/null | grep -q ' %s/' && echo holds || echo waits"

# --reboot (the owner, 7 Dec 2026: "upgrades in steps, so that we wait until unlock nodes and needed services
# are up"): a machine whose system waits for a restart gets it, and the next one waits until it is back
NEEDS_SCRIPT = ("{ [ -e /run/reboot-required ] || [ -e /run/ostree/staged-deployment ]; } && echo needs || echo fine; "
                "cat /proc/sys/kernel/random/boot_id")
# detached: the session that asks for it goes with it
REBOOT_SCRIPT = "systemd-run --quiet --collect --on-active=3 --unit=kiwi-careful-reboot systemctl reboot"
BACK = 900          # seconds a machine gets to come back from a restart: its firmware, its disk opened by the rings
# stdin: nothing. PORTS: the rings it serves. Each answers with its advertisement before the next machine goes:
# the others' disks open by them at their own restart
RINGS_SCRIPT = r'''
bad=
for p in $PORTS; do curl -sf -o /dev/null --max-time 5 "http://127.0.0.1:$p/adv" || bad="$bad ring:$p"; done
echo "bad$bad"
'''


# ---- two masters in use: one after the other, never both away (docs/design/two-masters.md) ------------------------------
GRACE = 150         # seconds the peers of a master get to shake hands with it again (WireGuard renews a session after 120)
# the runtime its stack runs under (its role's `runtime`: podman or docker): the one that lists its VPN server or its
# Pi-hole. A machine can have both programs (uCore), so which one is installed says nothing (a review, 22 Dec 2026)
RUNTIME = r"""
rt=podman
for r in podman docker; do
    command -v "$r" >/dev/null 2>&1 || continue
    if "$r" ps --format '{{.Names}}' 2>/dev/null | grep -qE '^k[mn]-(vpn-server|pihole)$'; then rt=$r; break; fi
done
"""
# stdin: nothing. Asked on a master before its apply: when its VPN server was started, and the public keys that shook hands
# with it in the last three minutes (as kiwi-stack's ks_leave_heard counts who is connected)
HEARD_SCRIPT = RUNTIME + r"""
v=$($rt ps --format '{{.Names}}' 2>/dev/null | grep -E '^k[mn]-vpn-server$' | head -1)
[ -n "$v" ] || { echo "started -"; echo "heard"; exit 0; }
echo "started $($rt inspect -f '{{.State.StartedAt}}' "$v" 2>/dev/null | tr -d ' \n')"
echo "heard $($rt exec "$v" wg show all latest-handshakes 2>/dev/null | awk -v now="$(date +%s)" '$NF > now - 180 {print $(NF - 1)}' | tr '\n' ' ')"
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
    now=" $($rt exec "$v" wg show all latest-handshakes 2>/dev/null | awk -v now="$(date +%s)" '$NF > now - 180 {print $(NF - 1)}' | tr '\n' ' ')"
    for k in $HEARD; do case $now in *" $k "*) n=$((n + 1)) ;; esac; done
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
BACK_WORDS = {"vpn-server:down": "its VPN server is not up", "dns:down": "its Pi-hole does not run",
              "dns:silent": "its Pi-hole does not answer", "dns:leaving": "it still says that it stops",
              "vpn-server:nobody": "nobody shook hands with its VPN server again"}


def _said(out, word):
    """What a script's line that begins with `word` says after it; "" without one."""
    return next((ln[len(word):].strip() for ln in out.splitlines() if ln.startswith(word)), "")


def heard(host, tgt, run=remote.run):
    """(when a master's VPN server was started, the public keys that shook hands with it in the last three minutes):
    who is connected to it now. ("", []) when it does not say."""
    try:
        out = run(tgt, HEARD_SCRIPT).decode(errors="replace")
    except (KiwiError, OSError):
        return "", []
    return _said(out, "started"), [k for k in _said(out, "heard").split() if all(c.isalnum() or c in "+/=" for c in k)]


def master_back(host, tgt, before, run=remote.run, wait=WAIT, grace=GRACE, sleep=time.sleep, clock=time.monotonic, say=util.say):
    """What is not back on a master after its apply or its restart, in words; [] when it is: its VPN server up, its Pi-hole
    answering and no longer saying that it stops, and, when its VPN server started anew since `before` (heard), the
    peers it had then shaking hands with it again. Asked every few seconds: `wait` seconds for its services, `grace`
    for the peers. One that has not shaken hands by then has left (a phone that sleeps) and holds nothing up; when none
    of them has, the VPN server carries nobody and that is what is not back. `wait` 0: one look, as it is."""
    started, keys = before
    script = "DOMAIN=%s\nHEARD=%s\n%s" % (shlex.quote(str(host.domain or "home")), shlex.quote(" ".join(keys)), BACK_SCRIPT)
    begun, told = clock(), False
    while True:
        try:
            out = run(tgt, script).decode(errors="replace")
        except (KiwiError, OSError) as e:
            bad, shook, need = ["%s does not answer (%s)" % (host.name, str(e).splitlines()[-1][:80])], 0, len(keys)
        else:
            bad = [BACK_WORDS.get(b, b) for b in (_said(out, "bad") or ("?" if "bad" not in out else "")).split()]
            shook = int(_said(out, "shook")) if _said(out, "shook").isdigit() else 0
            # its VPN server was not started anew: every session is the one from before
            need = 0 if started and started != "-" and _said(out, "started") == started else len(keys)
        waited = clock() - begun
        if not bad and (shook >= need or not wait):
            return [] if shook or not need else [BACK_WORDS["vpn-server:nobody"]]
        if bad and (not wait or waited >= wait):
            return bad
        if not bad and waited >= grace:         # its services are back, and the grace time is over
            if shook:
                say("%s: %d of the %d peers it had shook hands with it again; the others have left" % (host.name, shook, need))
                return []
            return [BACK_WORDS["vpn-server:nobody"]]
        if not bad and not told and waited >= 15:
            told = True
            say("%s: waiting for its peers to shake hands with it again (%d of %d), %d seconds at most" % (host.name, shook, need, grace))
        sleep(5)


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
    `look(master)`: asked of one this apply does not take, "" when it is well. {} for any other machine."""
    if host.name not in [m.name for m in masters]:
        return {}
    gone = {}
    for m in masters:
        if m.name == host.name:
            continue
        why = known.get(m.name) if m.name in known else look(m)
        if why:
            gone[m.name] = why
    return gone


def needs_restart(host, tgt, run=remote.run):
    """(whether its system waits for a restart, its boot id now)."""
    out = run(tgt, NEEDS_SCRIPT).decode(errors="replace").split()
    return (bool(out) and out[0] == "needs"), (out[1] if len(out) > 1 else "")


def ring_ports(host):
    """The ports of the rings this machine serves (the tang part's rings)."""
    if "tang" not in (host.modules or []):
        return []
    rings = (((host.role_settings_raw or {}).get("tang") or {}).get("rings")) or {"infra": "7500"}
    return [str(p) for p in rings.values()] if isinstance(rings, dict) else []


GUARDS_SCRIPT = ("[ -x %(key)s ] && ! %(key)s >/dev/null && echo key-only; "
                 "if [ -x %(rings)s ]; then %(rings)s >/dev/null 2>&1 || echo rings-silent; fi; echo asked")


def kept_from_restart(host, tgt=None, run=remote.run):
    """Why an update must not restart this machine now, or "": its disk opens only when someone unlocks it, it waits
    at boot for a Tang server forwarded to it, or the Tang servers that open it do not answer now. Its own maintenance
    window does not restart it then either (unlock's key-only and rings-answer guards); the update restarted it past
    them (kiwi2, 13 Dec 2026: Update network rebooted crumble-b, which waited at boot for its LUKS password)."""
    from . import unlock
    person = "its disk opens only when someone unlocks it"
    # (forwarded() counts rings against the threshold, so a machine without any ring "waits for one": only where it has
    # rings. 2.347.1 asked it of every machine, and no machine without a Tang server was rebooted, unencrypted ones too)
    if unlock.wanted(host) and unlock.forwarded(host) and not unlock.opened_unasked(host):
        return "it waits at boot for a Tang server forwarded to it"
    if unlock._way(host).startswith("by a person") and not (unlock.ssh_only(host) and unlock.opened_unasked(host)):
        return person
    if tgt is None:
        return ""
    # and the machine itself: the guards its own maintenance window obeys (unlock.INSTALL_KEY_ONLY: a disk with its
    # LUKS password only, also a CoreOS one the fleet file cannot tell; INSTALL_RINGS_ANSWER: its Tang servers answer)
    try:
        said = run(tgt, GUARDS_SCRIPT % {"key": unlock.KEY_ONLY_PATH, "rings": unlock.RINGS_ANSWER_PATH}).decode(errors="replace").split()
    except (KiwiError, OSError):
        return "it did not say whether it can unlock by itself"
    if "key-only" in said:
        return person
    if "rings-silent" in said:
        return "the Tang servers that open its disk do not answer now"
    return ""


def restart_and_wait(host, reach, boot, run=remote.run, wait=BACK, sleep=time.sleep, clock=time.monotonic):
    """Restart the machine and wait until it answers with another boot id: its disk opened (by its rings, or
    its LUKS password typed). KiwiError when it is not back within `wait` seconds."""
    run(reach(), REBOOT_SCRIPT)
    end = clock() + wait
    sleep(20)
    while True:
        try:
            now = run(reach(), "cat /proc/sys/kernel/random/boot_id").decode(errors="replace").strip()
            if now and now != boot:
                return
        except (KiwiError, OSError):
            pass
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
    containers' health counts (kiwi2, 13 Dec 2026: an update stopped at crumble-b on crumble's pihole and wg sites)."""
    if getattr(host, "standby_of", None):
        return [], False
    master = host.role in roles and roles[host.role].node_type == "master"
    if master:
        # a master's own sites are among the network's, asked through its Pi-hole (MESH_SCRIPT): on its own system
        # its names lead to 127.0.0.1, where its reverse proxy is not (it lives in the VPN server's network), so
        # they never answered there and every careful update stopped at the master (kiwi2, 13 Dec 2026: crumble,
        # "pihole.crumble.internal:000, wg.crumble.internal:000" while both answered through its Pi-hole)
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
    masters, the masters, and the machine this runs on (`me`, the control node) last."""
    def master(h):
        return h.role in roles and roles[h.role].node_type == "master"
    mine = [h for h in hosts if h.name == me]
    rest = [h for h in hosts if h.name != me]
    masters = [h for h in rest if master(h) and not h.standby_of]
    standbys = [h for h in rest if h.standby_of]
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
    return sorted(leaves, key=lambda h: h.name) + core + standbys + masters + mine


def network_names(renderer):
    """Every site of the network under its own domain, as the DNS machines know them."""
    return sorted({n for _ip, n in renderer.dns_records() if n.count(".") >= 2})


def silent(host, tgt, every, run=remote.run):
    """The network's sites that do not answer through a master now, asked once: before its apply,
    so that a machine that is off (lemonaide, 28 Nov 2026) does not stop the apply after it."""
    return [b.rsplit(":", 1)[0] for b in answers(host, tgt, every, run=run, wait=0, script=MESH_SCRIPT)]


def answers(host, tgt, names, run=remote.run, wait=WAIT, sleep=time.sleep, clock=time.monotonic, script=None):
    """What is not well on the machine after its apply: its sites that do not answer ("name:502")
    and its services that report unhealthy ("kn-vault:unhealthy"); [] when nothing. Asked on the
    machine every few seconds until all is well or `wait` seconds have passed (a container that
    restarted takes a moment). As long as the machine says that a service still starts or a restore runs, it is waited
    for, BUSY seconds at most; then that is what is not well ("kn-vault:starting"). `wait` 0: one look, as it is."""
    script = "NAMES=%s\n%s" % (shlex.quote(" ".join(names)), script or VERIFY_SCRIPT)
    begun = clock()
    end, bad, busy, told = begun + wait, [], [], False
    while True:
        try:
            out = run(tgt, script).decode(errors="replace")
        except (KiwiError, OSError) as e:
            bad = ["%s (%s)" % (host.name, str(e).splitlines()[-1][:80])]
        else:
            line = next((ln for ln in out.splitlines() if ln.startswith("bad")), "bad ?")
            bad = line[3:].split()
            busy = next((ln for ln in out.splitlines() if ln.startswith("busy")), "busy")[4:].split()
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
