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
# a machine answers SSH before kiwi-stack.service has its turn at boot (its job waits, then it is activating): no container is
# there that could be unwell, and a master was taken for up without its VPN server (a review, 22 Dec 2026)
stack=
case $(systemctl show -p ActiveState -p Job kiwi-stack.service 2>/dev/null) in
    *Job=[1-9]*|*ActiveState=activating*) stack=kiwi-stack ;;
    *ActiveState=failed*) bad="$bad kiwi-stack:failed" ;;
esac
# MUST: containers without which the machine is not up (a master's VPN server and its Pi-hole)
for c in $MUST; do $rt ps --format '{{.Names}}' 2>/dev/null | grep -q -- "-$c\$" || bad="$bad $c:missing"; done
echo "bad$bad"
# what is not settled yet, and no fault: waited for (an update went on to the next machine while this one restored an
# app from its backup, and gave up on one that had every right to start for ten minutes: a review, 20 Dec 2026)
busy=$($rt ps --filter health=starting --format '{{.Names}}' 2>/dev/null | tr '\n' ' ')
pid=$(cat /run/kiwi-stack/restoring 2>/dev/null); case $pid in ''|*[!0-9]*) ;; *) kill -0 "$pid" 2>/dev/null && busy="restore $busy" ;; esac
echo "busy ${stack:+$stack }$busy"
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
DOWN = 300          # seconds a machine gets to go down, until its Tang servers answer no more
# stdin: nothing. URLS: Tang servers of machines that go down. Prints the ones that still answer this machine
STILL_SCRIPT = r'''
for u in $URLS; do curl -sf -o /dev/null --max-time 3 "$u/adv" && echo "$u"; done
true
'''


def needs_restart(host, tgt, run=remote.run):
    """(whether its system waits for a restart, its boot id now)."""
    out = run(tgt, NEEDS_SCRIPT).decode(errors="replace").split()
    return (bool(out) and out[0] == "needs"), (out[1] if len(out) > 1 else "")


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
GUARDS_SCRIPT = ("[ -x %(key)s ] && ! %(key)s >/dev/null && echo key-only; "
                 "if [ -x %(rings)s ]; then %(rings)s >/dev/null 2>&1 || echo rings-silent; fi; echo asked")


def kept_from_restart(host, tgt=None, run=remote.run):
    """Why an update must not restart this machine now, or "": its disk opens only when someone unlocks it, it waits
    at boot for a Tang server forwarded to it, or the Tang servers that open it do not answer now. Its own maintenance
    window does not restart it then either (unlock's key-only and rings-answer guards); the update restarted it past
    them (kiwi2, 13 Dec 2026: Update network rebooted crumble-b, which waited at boot for its LUKS password)."""
    from . import unlock
    # (forwarded() counts rings against the threshold, so a machine without any ring "waits for one": only where it has
    # rings. 2.347.1 asked it of every machine, and no machine without a Tang server was rebooted, unencrypted ones too)
    if unlock.wanted(host) and unlock.forwarded(host) and not unlock.opened_unasked(host):
        return FORWARDED
    if unlock._way(host).startswith("by a person") and not (unlock.ssh_only(host) and unlock.opened_unasked(host)):
        return PERSON
    if tgt is None:
        return ""
    # and the machine itself: the guards its own maintenance window obeys (unlock.INSTALL_KEY_ONLY: a disk with its
    # LUKS password only, also a CoreOS one the fleet file cannot tell; INSTALL_RINGS_ANSWER: its Tang servers answer)
    try:
        said = run(tgt, GUARDS_SCRIPT % {"key": unlock.KEY_ONLY_PATH, "rings": unlock.RINGS_ANSWER_PATH}).decode(errors="replace").split()
    except (KiwiError, OSError):
        return "it did not say whether it can unlock by itself"
    if "key-only" in said:
        return PERSON
    if "rings-silent" in said:
        return "the Tang servers that open its disk do not answer now"
    return ""


def restart_and_wait(host, reach, boot, run=remote.run, wait=BACK, sleep=time.sleep, clock=time.monotonic, script=REBOOT_SCRIPT):
    """Restart the machine and wait until it answers with another boot id: its disk opened (by its rings, or
    its LUKS password typed). KiwiError when it is not back within `wait` seconds."""
    run(reach(), script)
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


def _verify(host):
    """VERIFY_SCRIPT for a machine as it is after a reboot: a master in use is not up without its VPN server and its Pi-hole."""
    mods = host.modules or []
    must = [c for m, c in (("vpn-server", "vpn-server"), ("dns", "pihole")) if m in mods] \
        if "vpn-server" in mods and not getattr(host, "standby_of", None) else []
    return "MUST=%s\n%s" % (shlex.quote(" ".join(must)), VERIFY_SCRIPT)


def unwell(host, tgt, asked, every=(), wait=WAIT, **how):
    """What is not well on a machine that is back from its reboot: its sites (`asked`) and containers, the Tang servers it
    runs, and on a master the network's sites (`every`), its own among them, through its Pi-hole. [] when nothing.
    `how`: answers' run, sleep and clock."""
    ports = ring_ports(host)
    return list(dict.fromkeys(
        answers(host, tgt, asked, wait=wait, script=_verify(host), **how)
        + (answers(host, tgt, [], wait=wait, script="PORTS=%s\n%s" % (" ".join(ports), RINGS_SCRIPT), **how) if ports else [])
        + (answers(host, tgt, list(every), wait=wait, script=MESH_SCRIPT, **how) if every else [])))


# Several machines rebooted by hand (`power NETWORK MACHINES restart`; the owner, 20 Dec 2026: "would be nice to restart multiple
# machines"), one after the other as an update takes them, the next when the one before is back and well. The ones nobody can
# wait for come at the end: a disk that needs a person, and a master in RAM, which the control node sets up again.
IN_RAM = "it starts empty, and the control node sets it up again"
OWN = "the control page is back with it"
TOLD = 8            # seconds between saying that the control node itself goes and its reboot (Control.TOLD_BEFORE)


def _which(bad):
    """The site, container or Tang server of an entry of `unwell` ("vault.quince.home:502", "kn-vault:unhealthy", "ring:7500")."""
    return bad if bad.startswith("ring:") else bad.rsplit(":", 1)[0]


def _not_waited(host, run, reach):
    """Why nobody waits until this machine is back from its reboot, or ""."""
    if host.target == "coreos-ram":
        return IN_RAM
    try:
        why = kept_from_restart(host, reach(host), run=run)
    except KiwiError:
        return ""                       # (unreachable: its turn says so)
    return why if why in (PERSON, FORWARDED) else ""


def _carries(host, run, reach):
    """Is this master up: reached, its containers started, and its VPN server running and not unhealthy?"""
    try:
        said = run(reach(host), "NAMES=\n" + _verify(host)).decode(errors="replace")
    except (KiwiError, OSError):
        return False
    return not any(w.split(":", 1)[0] == "kiwi-stack" or w.split(":", 1)[0].endswith("vpn-server") for w in said.split())


def _opener_gone(host, tgt, gone, run=remote.run, reach=remote.reach, sleep=time.sleep, clock=time.monotonic):
    """Why this machine must stay up after the ones before it that nobody waited for (`gone`: {name: (host, its boot id)}), or
    "": without their Tang servers its disk would not open. Else it returns when those answer no more: such a machine serves
    them for some seconds after its reboot began, and the guards asked next would count on them (a review, 22 Dec 2026: the
    control node went down after the machine that opens it, which waited for its LUKS password)."""
    from . import unlock
    serve, end, told = {n: x for n, x in gone.items() if _rings(x[0])}, clock() + DOWN, False

    def back(h, boot):
        try:
            now = run(reach(h), "cat /proc/sys/kernel/random/boot_id").decode(errors="replace").strip()
        except (KiwiError, OSError):
            return False
        return bool(now) and now != boot
    while True:
        serve = {n: x for n, x in serve.items() if not back(*x)}       # (unlocked meanwhile: there again)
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


def reboot(fleet, roles, hosts, renderer, me=None, run=remote.run, reach=remote.reach, sleep=time.sleep, holds=holds,
           clock=time.monotonic):
    """The machines rebooted one after the other. A master in use goes only while another one is up. KiwiError at the first
    that is not back or not well (the ones after it are not touched), and at the end for those left out."""
    from . import asleep, power
    reason = power.GOING_DOWN % "'restarted by kiwi-server power'"
    how = {"run": run, "sleep": sleep, "clock": clock}
    todo = [(h, OWN if h.name == me else _not_waited(h, run, reach)) for h in order(fleet, roles, hosts, renderer, holds=holds, me=me)]
    todo.sort(key=lambda x: 2 if x[0].name == me else 1 if x[1] else 0)         # (stable: each group stays in its order)
    util.say("one after the other, each asked before the next: %s" % ", ".join(h.name for h, _why in todo))
    masters, gone, away, kept = [m.name for m in fleet.masters()], {}, [], []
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
        others = [m for m in masters if m != h.name] if h.name in masters else []
        if others and not any(m not in gone and _carries(fleet.hosts[m], run, reach) for m in others):
            no = "%s not up, and the network has no other master" % (" and ".join(others) + (" is" if len(others) == 1 else " are"))
        elif why and h.name != me:
            no = ""                     # (known: it waits, and the question before said so)
        else:
            no = kept_from_restart(h) or _opener_gone(h, tgt, gone, reach=reach, **how) or kept_from_restart(h, tgt, run=run)
            no = "" if h.name == me and no in (PERSON, FORWARDED) else no
        if no:
            kept.append(h.name)
            util.warn("%s: not rebooted: %s" % (h.name, no))
            continue
        if why:
            util.say("%s: rebooting" % h.name)
            util.say("%s: not waited for: %s" % (h.name, why))
            gone[h.name] = (h, needs_restart(h, tgt, run=run)[1])
            if h.name == me:
                sleep(TOLD)
            run(tgt, reason + REBOOT_SCRIPT)
            continue
        # what was not well before it does not stop the ones after it
        asked, master = to_ask(renderer, roles, h)
        every = network_names(renderer) if master else []
        before = {_which(b) for b in unwell(h, tgt, asked, every, wait=0, **how)}
        asked, every = [n for n in asked if n not in before], [n for n in every if n not in before]
        boot = needs_restart(h, tgt, run=run)[1]
        util.say("%s: rebooting" % h.name)
        try:
            restart_and_wait(h, lambda h=h: reach(h), boot, script=reason + REBOOT_SCRIPT, **how)
        except KiwiError as e:
            raise KiwiError("%s failed: %s. Stopped here. Not touched: %s" % (h.name, e, left))
        bad = [b for b in unwell(h, reach(h), asked, every, **how) if _which(b) not in before]
        if bad:
            raise KiwiError("%s is back from its reboot, and not well: %s. Stopped here. Not touched: %s" % (h.name, ", ".join(bad), left))
        util.say("%s: back from its reboot, its services and containers well%s"
                 % (h.name, " (not well before it either, not asked: %s)" % ", ".join(sorted(before)) if before else ""))
    if away or kept:
        raise KiwiError("; ".join((["were unreachable and skipped: %s" % ", ".join(away)] if away else [])
                                  + (["not rebooted: %s" % ", ".join(kept)] if kept else [])))
