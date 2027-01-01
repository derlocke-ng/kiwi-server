"""The control node looks after machines that are gone (design/recovery.md, step 2).

`recovery:` in the fleet file's defaults says, per kind of machine, how long it must be
unreachable and what may then be done without a person:

    recovery:
      master: { after: 15, do: restart }     # minutes; tell | restart | reinstall
      node:   { after: 60, do: tell }

A machine that is there but waits at boot with its disk locked gets its unlock ring forwarded
(`recovery: { unlock: false }` switches that off): the ring lives at home, and the control
node is what stays in the house. That is how a rented master comes back after a restart.

`tell` reports the outage without a reboot. Devices can still go to a standby master.
`restart` asks the hosting provider for a power cycle. `reinstall` is not built yet and is read as `restart`.

A part is never moved by itself to another machine: what a machine held when it went silent is
not on any other (a copy kept ready is a minute behind, and the machine, back, would hold a second
version). Such a part comes back from its backups when its machine is installed anew (the owner,
22 Nov 2026), and is moved while its machine runs (`switch`, `move`).
Guards no policy switches off: the same machine is not acted on twice within an hour (unless
it answered in between: then the act worked, and a new outage is a new one) nor more than
three times a day, and nothing is done when the provider cannot be asked, since then this
computer is the one that is cut off.
"""
import math
import os

from . import util
from .util import KiwiError

DO = ("tell", "restart", "reinstall")
DEFAULT = {"master": {"after": 15, "do": "tell"}, "node": {"after": 60, "do": "tell"}}
AGAIN_AFTER = 3600          # seconds between two acts on one machine
A_DAY = 3                   # acts on one machine in 24 hours
OPEN_AGAIN = 300            # seconds between two tries to open one disk


class Later(KiwiError):
    """unlock(name) has nothing to do yet: its Tang servers get a minute first. Nothing is said."""


def _waits_for_a_person(host):
    """It waits for Unlock disk after a restart nobody planned: its At boot or the pause says so (unlock.waits_for_a_person), or
    Tang servers a person switched off keep it so. The control node does not open it behind their back then (20 Dec 2026)."""
    from . import rings, unlock
    u = (getattr(host, "cfg", None) or {}).get("unlock") or {}
    return unlock.waits_for_a_person(host) or (bool(u.get("rings")) and rings.held_off(host))


def kind(host, roles):
    """Which of `recovery:` is for it: "master", or "node" (a standby master too)."""
    r = roles.get(host.role)
    return "master" if r is not None and r.node_type == "master" and not host.standby_of else "node"


def at_provider(host):
    """Can it be power-cycled at its hosting provider: it has a server there (vps.server, or its public address), one that
    kiwi-server knows (providers.py), and stands not at home. Whether the login is there: rebootable."""
    from . import providers, remote
    where = host.provider()
    if not providers.supports(where or providers.DEFAULT, "servers", "power") or (host.role_settings_raw or {}).get("at_home"):
        return False
    return bool((host.cfg.get("vps") or {}).get("server") or remote.public_address(host))


def rebootable(host):
    """Its server or public address when a reboot can be tried, else None. The listing, recovery plan and cmd_recover
    look for the same login file. Only a request to the hosting provider says whether the login still works."""
    from . import providers, remote
    if not at_provider(host):
        return None
    if not os.path.isfile(host.fleet.resolve_path(providers.get(host.provider() or providers.DEFAULT).token_file())):
        return None             # nobody signed in to the provider from here
    return (host.cfg.get("vps") or {}).get("server") or remote.public_address(host)


def policy(fleet, kind, host=None):
    """(minutes, what to do) for a master or a node; for `host`, its runbook's line for a machine that
    does not answer wins (runbook.py, docs/design/runbook.md), `recovery:` is what is left."""
    rule = (fleet.defaults.get("recovery") or {}).get(kind) or {}
    if not isinstance(rule, dict):
        raise KiwiError("recovery.%s needs a map with after and do" % kind)
    cfg = {**DEFAULT[kind], **rule}
    if host is not None and getattr(host, "overrides", None) is not None:
        from . import runbook
        line = runbook.for_machine(host).get("machine-gone")
        if line:
            cfg = dict(cfg, do=line["do"], **({"after": line["after"]} if line.get("after") else {}))
    try:
        after = float(cfg.get("after"))
    except (TypeError, ValueError, OverflowError):
        raise KiwiError("recovery.%s.after is a number of minutes" % kind)
    if not math.isfinite(after):
        raise KiwiError("recovery.%s.after must be a finite number of minutes" % kind)
    if cfg.get("do") not in DO or after < 1:
        raise KiwiError("recovery.%s: do is one of %s (reinstall only reboots: not built yet), after at least 1 (minutes)"
                        % (kind, ", ".join(DO)))
    return after, cfg["do"]


REPORT_EVERY = 60          # seconds between two reports of a machine's agent
PLANNED_WAIT = 600         # seconds a machine that said it restarts may be away before anything is done or told
WORDS = {"reboot": "reboots", "poweroff": "powers off", "halt": "stops", "stop": "stops"}


def _ago(seconds):
    return util.count(max(1, int(seconds // 60)), "minute")


def step(fleet, kinds, said, state, now, restart, where=None, locked=None, unlock=None, point=None, last=None,
         words=None, site=None, reached=None, provider=None, unlocking=()):
    """One look. `kinds`: {machine: "master"|"node"} for the machines that have their role;
    `said`: {machine: bool} whether it answered just now; `state`: the fleet's state, changed
    in place (`gone`: since when, `acted`: when); `restart(name)` does a power cycle and may
    raise KiwiError; `where(name)` says what the machine is at its provider, or None (rebootable; without `where`, none
    is rebooted). `locked`: {machine: bool}
    whether it waits at boot with its disk locked; `unlock(name)` forwards its ring and may raise
    KiwiError. More kinds of events then: unlocked, locked. `point(address)` points the master's
    name (wg_host) at an address and returns the one it had, or raises KiwiError: with it, a master
    gone for its `after` sends the devices to its standby, and back when it answers (moved).
    Returns the events: [{host, kind: waiting|tell|restarted|held|moved, text}].

    Before anything is done, a machine that is gone is looked at in a fixed order, and what was
    found is kept as one record per case (`state["cases"]`, docs/design/authority.md step 3):
    did it say it goes down (`words`: {machine: its last report, {at, reason, why}})? Does no
    machine of its site answer either (`site`: {machine: its site})? Do the machines that give it
    its permissions, or its standby, still reach it (`reached(name)`: (True|False|None, what was
    found))? What does its provider say (`provider(name)`: RUNNING, SHUTOFF or None)? Only what none
    of these explains is acted on by the policy. An event of a machine
    that went down as it said carries `planned`; one that answers again closes its case (closed)."""
    gone, acted, events = state.setdefault("gone", {}), state.setdefault("acted", {}), []
    pointed, back = state.setdefault("pointed", {}), state.setdefault("back", {})
    seen_ok, off = state.setdefault("seen_ok", {}), state.setdefault("off", {})
    cases = state.setdefault("cases", {})
    for name in list(cases):            # a case ends when the machine answers again: one line for all of it
        if said.get(name) or name not in kinds:
            c = cases.pop(name)
            if said.get(name):
                found = c.get("found") or ""
                if c.get("conclusion") == "not known yet":     # back before its policy's time: nothing to look into
                    found = "It was back before anything was to be done."
                events.append({"host": name, "kind": "closed", "planned": c.get("conclusion") in ("planned", "switched off"),
                               "text": "%s is reachable again, after %s away. %s%s" % (
                                   name, _ago(now - c.get("opened", now)), found,
                                   (" Done: %s." % ", ".join(c["did"])) if c.get("did") else "")})
    for name in kinds:
        if said.get(name):
            seen_ok[name] = now                 # the last look that saw it answer
            off.pop(name, None)                 # switched off on purpose, and on again: as any other
    for name in list(gone):
        if said.get(name) or name not in kinds:
            del gone[name]                      # back, or no longer a machine of the network
    for name in acted:
        if said.get(name):
            back[name] = now                    # it answered after an act: the act worked
    for name, there in list(pointed.items()):   # its devices went to the standby: back once it answers
        if said.get(name) and point:
            try:
                point(there["before"])
            except KiwiError as e:
                events.append({"host": name, "kind": "held", "text": "%s is reachable again, but its name could not be pointed "
                               "back at it (%s): its devices stay at %s" % (name, str(e).splitlines()[0][:120], there["standby"])})
                continue
            del pointed[name]
            events.append({"host": name, "kind": "moved", "text": "%s is reachable again: its devices are sent back to it" % name})
    opened, since_wait = state.setdefault("opened", {}), state.setdefault("waiting_since", {})
    for name in list(since_wait):
        if not (locked or {}).get(name):
            del since_wait[name]
    for name, kind in kinds.items():
        if name in unlocking:
            continue
        if (locked or {}).get(name):            # there, but its disk waits: not gone
            gone.pop(name, None)
            since_wait.setdefault(name, now)
            what = "%s is waiting for unlock at boot" % name
            times = [t for t in opened.get(name, []) if now - t < 86400]
            opened[name] = times
            h = fleet.hosts.get(name)
            window = max((state.get(k) or {}).get(name) or 0 for k in ("unlock_windows", "unlock_planned"))    # (unlock.minutes_until)
            if h is not None and _waits_for_a_person(h) and window < now:
                events.append({"host": name, "kind": "locked", "text": what + ": it waits for Unlock disk"})
                continue
            if unlock is None or (fleet.defaults.get("recovery") or {}).get("unlock", True) is False:   # (switched off: as before)
                events.append({"host": name, "kind": "locked", "text": what})
            elif len(times) >= 2 * A_DAY:
                events.append({"host": name, "kind": "locked",
                               "text": what + ". It was unlocked %d times today and it waits again: look at it" % len(times)})
            elif times and now - times[-1] < OPEN_AGAIN and seen_ok.get(name, 0) <= times[-1]:
                # (one that was up in between restarted again: a new wait, opened at once)
                events.append({"host": name, "kind": "unlocked", "text": what + ": it was unlocked a moment ago"})
            else:
                try:
                    unlock(name)
                except Later:
                    continue
                except KiwiError as e:
                    events.append({"host": name, "kind": "locked", "text": what + ". It could not be unlocked from here (%s)"
                                   % str(e).splitlines()[0][:160]})
                    continue
                times.append(now)
                events.append({"host": name, "kind": "unlocked", "text": what + ": the control node unlocked it, it starts now"})
            continue
        if said.get(name, True):
            continue
        if name in off:                         # switched off on purpose (power off): not gone, nothing done
            gone.pop(name, None)
            events.append({"host": name, "kind": "off", "text": "%s is powered off on purpose" % name})
            continue
        # gone since the report that did not come after its last one (the agent reports every minute), not
        # since this look: a look comes minutes after a machine fell silent
        heard = (last or {}).get(name)
        since = min(now, heard + REPORT_EVERY) if heard and now - heard < 3600 else now
        # not before the last look that saw it answer (an agent that stopped reporting while the machine ran on)
        since = gone.setdefault(name, min(now, max(since, seen_ok.get(name, 0))))
        minutes = int((now - since) / 60)
        what = "%s%s has been unreachable for %d minute%s" % (name, " (the master)" if kind == "master" else "", minutes,
                                                        "" if minutes == 1 else "s")
        try:
            after, do = policy(fleet, kind, fleet.hosts.get(name))
        except KiwiError as e:          # a bad line must not lose what was already done for another machine
            events.append({"host": name, "kind": "held", "text": "%s. Its runbook cannot be read (%s)" % (what, e)})
            continue
        case = cases.setdefault(name, {"opened": since, "did": []})
        checks = []

        def found(conclusion):
            case.update(conclusion=conclusion, found=("%s: %s." % (conclusion[0].upper() + conclusion[1:], "; ".join(checks)))
                        if checks else conclusion[0].upper() + conclusion[1:] + ".")
        # 1. did it say it goes down? (its last report, after the last look that saw it answer)
        word = (words or {}).get(name)
        if word and word.get("at", 0) >= seen_ok.get(name, 0) - REPORT_EVERY and now - word.get("at", 0) < 86400:
            checks.append("it said %s ago that it %s%s" % (_ago(now - word["at"]), WORDS.get(word.get("reason"), "stops"),
                                                          " (%s)" % word["why"] if word.get("why") else ""))
            if word.get("reason") in ("poweroff", "halt") and word.get("why"):
                # switched off by kiwi-server (power off): left alone. One without a reason (the provider's
                # maintenance, the button) is looked at like any other silence
                gone.pop(name, None)
                found("switched off")
                events.append({"host": name, "kind": "off", "planned": True, "text": "%s is powered off: %s" % (name, checks[0])})
                continue
            if word.get("reason") == "reboot":
                if now - word["at"] < max(PLANNED_WAIT, after * 60):
                    found("planned")
                    events.append({"host": name, "kind": "waiting", "planned": True, "text": "%s reboots: %s" % (name, checks[0])})
                    continue
                checks.append("it is not back %s later" % _ago(now - word["at"]))
        if minutes < after:
            found("not known yet")
            events.append({"host": name, "kind": "waiting", "text": what})
            continue
        def send_devices(what=what):
            """A master gone for its `after`: its devices go to its standby (moved), also when its whole site is away."""
            standbys = [s for s in fleet.standbys(name) if s.standby_endpoint] if point and kind == "master" else []
            if point and standbys and name not in pointed:
                sb = standbys[0]
                try:
                    before = point(sb.standby_endpoint)
                except KiwiError as e:
                    events.append({"host": name, "kind": "held", "text": what + ". Its devices could not be sent to its "
                                   "standby master %s (%s)" % (sb.name, str(e).splitlines()[0][:120])})
                else:
                    pointed[name] = {"standby": sb.name, "before": before, "since": now}
                    events.append({"host": name, "kind": "moved", "text": what + ": its devices are sent to its standby master %s" % sb.name})
        # 2. does any other machine of its site answer? None: the whole site is away, restarting one helps nothing
        if site and site.get(name):
            mates = sorted(n for n in kinds if n != name and site.get(n) == site[name] and n not in off)
            if mates and not any(said.get(n, True) for n in mates):
                checks.append("no other machine at %s is reachable either (%s)" % (site[name], ", ".join(mates)))
                found("its whole site is unreachable")
                send_devices(what)          # the devices still go to a standby master elsewhere
                events.append({"host": name, "kind": "tell", "text": "%s. %s Nothing is rebooted." % (what, case["found"])})
                continue
        # 3. do the machines that give it its permissions, or its standby, still reach it?
        if reached:
            try:
                r = reached(name)
            except KiwiError as e:
                r = (None, "its voters could not be asked (%s)" % str(e).splitlines()[0][:80])
            if r and r[1]:
                checks.append(r[1])
            if r and r[0]:
                found("only the way from the control node is cut")
                events.append({"host": name, "kind": "held", "text": "%s. %s Nothing is done." % (what, case["found"])})
                continue
        # 4. what does its provider say? Switched off there: the restart below starts it. Running and silent: it hangs
        ps = None
        ref = where(name) if where else None
        if provider and ref:
            try:
                ps = provider(name)
            except KiwiError:
                ps = None
            if ps:
                checks.append({"SHUTOFF": "its hosting provider says it is powered off",
                               "RUNNING": "its hosting provider says it runs: it hangs"}.get(ps, "its hosting provider says %s" % ps.lower()))
        found({"SHUTOFF": "powered off at its hosting provider", "RUNNING": "it hangs"}.get(ps, "not known"))
        if checks:
            what = "%s (%s)" % (what, "; ".join(checks))
        send_devices(what)
        if do == "tell":
            events.append({"host": name, "kind": "tell", "text": what})
            continue
        if not ref:
            events.append({"host": name, "kind": "tell",
                           "text": what + ". It is not known at a hosting provider, so it cannot be rebooted from here"})
            continue
        times = [t for t in acted.get(name, []) if now - t < 86400]
        acted[name] = times
        if len(times) >= A_DAY:
            events.append({"host": name, "kind": "held",
                           "text": what + ". It was rebooted %d times today and is still unreachable: look at it" % len(times)})
            continue
        if times and now - times[-1] < AGAIN_AFTER and back.get(name, 0) <= times[-1]:
            events.append({"host": name, "kind": "held", "text": what + ". It was rebooted %s ago: waiting for it"
                           % util.count((now - times[-1]) / 60, "minute")})
            continue
        try:
            restart(name)
        except KiwiError as e:
            # the provider does not answer: this computer may be the one that is cut off
            events.append({"host": name, "kind": "held",
                           "text": what + ". The reboot at its hosting provider did not work (%s): nothing was done"
                           % str(e).splitlines()[0][:120]})
            continue
        times.append(now)
        case["did"].append("rebooted at its hosting provider")
        events.append({"host": name, "kind": "restarted", "text": what + ": rebooted at its hosting provider"
                       + (" (its recovery setting says reinstall, which is not built yet)" if do == "reinstall" else "")})
    for e in events:        # since when it is silent: the messages count from then (health.update)
        if e.get("host") in gone:
            e.setdefault("since", gone[e["host"]])
    return events
