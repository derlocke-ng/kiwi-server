"""Erase a machine that leaves the network (`remove --erase`): the LUKS key slots of its disks go, so that nothing opens
them any more, and it powers off. A rented server through its hosting provider as well: its server snapshots, which hold
the disk with the key slots it had, and its disks.

What is erased is gone for good, so:
- the person types the machine's name, and names the data that is nowhere else (`only_here`);
- the machine is asked first (LOOK, which changes nothing). Only the disks that Kiwi set up go: its system's and its data
  disks. Another LUKS disk, a person's own at its USB port, is named and stays;
- the system's disk goes first. When that fails, nothing else is touched and the machine works on;
- what was sent and what was answered is on record (the network's state, `erase`) before the next step: a run that is cut
  off leaves a machine that works, or one that says "Erased" or "Erase not confirmed", and the same command goes on.
"""
import ipaddress
import re
import time

from . import atrest, config, facts, netcup, recovery, remote, util
from .util import KiwiError

SENT, ERASED = "sent", "erased"         # the record's steps: told to erase and no answer yet; it said that it is done
OFF_SECONDS = 120                       # how long a rented server gets to power off, before its provider does it

# The disks: stdin, one line a data disk: WHERE<tab>DEVICE as the fleet file names it. Changes nothing.
#   ram | tool | system DEV UUID SLOTS | data DEV UUID SLOTS WHERE | plain DEV WHERE | missing WHERE | other DEV UUID
# (a LUKS device by asking cryptsetup, not lsblk's FSTYPE, which is empty where udev does not run)
_DISKS = atrest.HOLDS + r'''
slots() { cryptsetup luksDump "$1" 2>/dev/null | awk '/^Keyslots:/{k=1;next} /^[^ \t]/{k=0} k&&/^ +[0-9]+: /{n++} /^Key Slot [0-9]+: ENABLED/{n++} END{print n+0}'; }
under() { [ -n "$1" ] || return 0; for u in $(lsblk -n -s -p -r -o NAME "$1" 2>/dev/null | awk '!s[$0]++'); do cryptsetup isLuks "$u" 2>/dev/null && echo "$u"; done; }
from() { findmnt -n -o SOURCE "$@" 2>/dev/null | sed 's/\[.*//' | head -n 1; }
uuid() { cryptsetup luksUUID "$1" 2>/dev/null; }
'''
LOOK = _DISKS + r'''
command -v cryptsetup >/dev/null 2>&1 && echo tool
[ "$kiwi_disk" = ram ] && echo ram
seen=" "
for at in /var/lib / /sysroot /var /home /var/home /var/lib/containers; do
    src=$(from --target "$at")
    case $src in /dev/*) ;; *) continue ;; esac
    luks=$(under "$src")
    for d in $luks; do case $seen in *" $d "*) ;; *) seen="$seen$d "; echo "system $d $(uuid "$d") $(slots "$d")" ;; esac; done
    [ -n "$luks" ] || case $seen in *" $src "*) ;; *) seen="$seen$src "; echo "plain $src $at" ;; esac
done
for src in $(awk 'NR > 1 && $2 == "partition" && $1 !~ "zram" { print $1 }' /proc/swaps 2>/dev/null); do
    for d in $(under "$src"); do case $seen in *" $d "*) ;; *) seen="$seen$d "; echo "system $d $(uuid "$d") $(slots "$d")" ;; esac; done
done
case $kiwi_swap in plain*) echo "plain ${kiwi_swap#plain } swap" ;; esac
while IFS='	' read -r at spec; do
    [ -n "$at" ] || continue
    src=$(from --mountpoint "$at")
    [ -n "$src" ] || src=$(findfs "$spec" 2>/dev/null) || src=
    [ -n "$src" ] && [ -b "$src" ] || { echo "missing $at"; continue; }
    luks=$(under "$src")
    for d in $luks; do case $seen in *" $d "*) ;; *) seen="$seen$d "; echo "data $d $(uuid "$d") $(slots "$d") $at" ;; esac; done
    [ -n "$luks" ] || case $seen in *" $src "*) ;; *) seen="$seen$src "; echo "plain $src $at" ;; esac
done
for d in $(blkid -c /dev/null -t TYPE=crypto_LUKS -o device 2>/dev/null); do
    case $seen in *" $d "*) ;; *) echo "other $d $(uuid "$d")" ;; esac
done
echo looked
'''

# The end: stdin, one line a disk, the system's first: KIND<tab>UUID<tab>DEV, as the look gave them. Every disk is found
# before the first one goes. A closed connection does not stop it (the signals are left out), and it answers before the
# machine powers off.
#   gone UUID | left UUID | absent UUID | off
ERASE = _DISKS + r'''
trap '' HUP INT TERM PIPE
list=$(cat)
while read -r _kind u d; do
    [ -n "$d" ] || continue
    [ "$(uuid "$d")" = "$u" ] || { echo "absent $u"; exit 0; }
done <<EOF
$list
EOF
while read -r kind u d; do
    [ -n "$d" ] || continue
    if [ "$(slots "$d")" != 0 ]; then
        cryptsetup luksErase --batch-mode "$d" </dev/null >/dev/null 2>&1
        sync
    fi
    if cryptsetup isLuks "$d" 2>/dev/null && [ "$(slots "$d")" = 0 ]; then echo "gone $u"
    else
        echo "left $u"
        [ "$kind" = system ] && exit 0
    fi
done <<EOF
$list
EOF
''' + "mkdir -p /run/kiwi-server && echo 'erased by kiwi-server remove' > /run/kiwi-server/going-down\n" + r'''
systemd-run --quiet --collect --on-active=5 --timer-property=AccuracySec=1s systemctl poweroff >/dev/null 2>&1 \
    || { ( sleep 5; systemctl poweroff ) </dev/null >/dev/null 2>&1 & }
echo off
'''


# ---- what a person reads before -------------------------------------------------------------------------------
def asked(fleet, names, ssh=None):
    """{machine: its answer now, as `status` gives it}: what only_here judges the backups by. One that does not answer is
    in it as not ok."""
    out = {}
    for n in names:
        h = fleet.hosts.get(n)
        if h is None:
            continue
        try:
            tgt = ssh.get(n) if ssh and ssh.get(n) else remote.answering(h)
            if not tgt:
                raise KiwiError("%s does not answer" % n)
            _human, data = facts.split(remote.run(tgt, facts.SCRIPT, timeout=60).decode(errors="replace"))
            out[n] = {"host": n, "ok": True, "facts": facts.parse(data)}
        except KiwiError:
            out[n] = {"host": n, "ok": False, "facts": {}}
    return out


def only_here(fleet, roles, ms, name, said=None, looked=None, now=None, state=None):
    """[{"what", "why"}]: what this machine keeps that no other place is known to have. Its apps' data, its data disks, the
    backups of others that only it holds, the network's backup. [] when all of it is elsewhere, seen by the last look. What nobody could say
    is in it too: the machine is about to lose it."""
    now = time.time() if now is None else now
    hosts = recovery._resolved(fleet, roles, ms)
    h = hosts.get(name)
    if h is None:
        raise KiwiError("what %s keeps cannot be worked out: its settings are not valid" % name)
    out = []
    said = said if said is not None else {}
    if not h.standby_of:            # (a standby holds copies)
        apps = [m for m in h.modules if recovery.keeps_data(ms.get(m))]
        for c in recovery.data_checks(fleet, ms, {n: x for n, x in hosts.items() if n == name}, said, looked, fleet.path, now):
            # `ok` True without an answer of the machine's: only that a backup is set, not that there is one
            seen = ((said.get(name) or {}).get("facts") or {}).get("backup") if (said.get(name) or {}).get("ok") else None
            why = "" if c["ok"] is True and seen else c["line"] if c["ok"] is not True else "Not known when it last backed up"
            if not why:             # a backup on another machine: this one's own store does not count, nor a copy never made
                there = [a for to, a in recovery.copies_seen(fleet, h, hosts, said, looked, now) if to != name]
                if there and not any(a is not None and 0 <= a <= recovery.DATA_LATE for a in there):
                    why = "No fresh copy seen on another machine"
            if why:
                out += [{"what": m, "why": why} for m in apps]
    for _dev, at, _fmt, _enc in config.mounts_of(h.cfg):        # (a person's own files there: no app backs them up)
        out.append({"what": "disk" + re.sub(r"[^a-z0-9]+", "-", at.lower()), "why": "%s: files no app keeps are in no backup" % at})
    if "backup-server" in h.modules:
        for x in hosts.values():
            if x.name == name or "backup" not in x.modules:
                continue
            to = [recovery._server_host(fleet, u) for u in recovery._servers(x)]
            if name in to and not [s for s in to if s != name]:
                off = recovery._offsite(h)
                out.append({"what": "backups-of-" + x.name, "why": "Only here, and in its offsite copy" if off else "Kept only here"})
    kept = ((fleet_state(fleet) if state is None else state).get("copy") or {})
    if name in (kept.get("hosts") or {}) and not [n for n in kept["hosts"] if n != name and n in fleet.hosts] \
            and not (kept.get("local") or {}).get("time"):
        out.append({"what": "network-backup", "why": "Its only stored copy is here"})
    return out


def fleet_state(fleet):
    from . import cli
    return cli.fleet_state(fleet)


def refuse_unnamed(name, lost, named):
    """The person named what is lost for good, or nothing is erased."""
    left = "; ".join("%s (%s)" % (x["what"], x["why"]) for x in lost if x["what"] not in named)
    every = ",".join(x["what"] for x in lost)
    if left:
        raise util.Worded("%s keeps what is nowhere else: %s. Nothing was erased. Back it up first, or name it: --lose %s" % (name, left, every),
                          "%s keeps what is nowhere else: %s. Nothing was erased. Back it up first, or tick it" % (name, left))


def never(host):
    """Why this machine is never erased this way, or ""."""
    import os
    if "control" in (host.modules or []) or "control" in ((host.role_settings_raw or {}).get("modules") or []) \
            or os.environ.get("KIWI_CONTROL_HOST") == host.name:
        return "%s is the control node: it is not erased this way" % host.name
    return ""


def opens(host):
    """How its disk opens at boot (unlock._way). "Not encrypted" only where the network writes it so: a disk in LUKS whose
    password is not on record is no plain one, and the machine itself is asked before anything (look)."""
    from . import unlock
    way = unlock._way(host)
    return "by a person" if way == "not encrypted" and atrest.written(host) else way


def question(fleet, roles, ms, name, said, looked=None):
    """What a person is asked before, on every surface: {"host", "can": why it cannot be erased, or "", "lost": only_here,
    "rented": its provider formats its disks, "answers": None where nobody looked, "apps", "opens": what stays on its disk
    if it is not erased, and how that disk opens}."""
    lost = only_here(fleet, roles, ms, name, said, looked)      # (it resolves the machine's settings)
    h = fleet.hosts[name]
    client, _why = client_of(fleet, h)
    can = never(h) or ("Its disk is not encrypted: there are no LUKS keys to drop." if client is None and opens(h) == "not encrypted" else "")
    row = (said or {}).get(name)
    return {"host": name, "can": can, "lost": lost, "rented": client is not None, "answers": bool(row.get("ok")) if row else None,
            "apps": [m for m in h.modules if recovery.keeps_data(ms.get(m))], "opens": opens(h)}


# ---- the machine ----------------------------------------------------------------------------------------------
def look(host, tgt):
    """Its disks, as the machine says them; nothing is changed: {"ram", "system", "data", "plain", "missing", "other"}."""
    lines = "".join("%s\t%s\n" % (at, dev) for dev, at, _f, _e in config.mounts_of(host.cfg))
    said = remote.run(tgt, LOOK, lines.encode(), timeout=120).decode(errors="replace").splitlines()
    if "looked" not in said:
        raise KiwiError("%s did not say which disks it has: nothing was erased" % host.name)
    out = {"tool": "tool" in said, "ram": "ram" in said, "system": [], "data": [], "plain": [], "missing": [], "other": []}
    for line in said:
        w = line.split()
        if w[:1] in (["system"], ["data"]):
            if len(w) < 4 or not re.fullmatch(r"[0-9a-fA-F-]{8,64}", w[2]) or not w[3].isdigit():
                raise KiwiError("%s: %s says no LUKS id: nothing was erased" % (host.name, w[1] if len(w) > 1 else "a disk"))
            out[w[0]].append({"dev": w[1], "uuid": w[2], "slots": int(w[3]), "at": w[4] if len(w) > 4 else ""})
        elif w[:1] == ["plain"] and len(w) == 3:
            out["plain"].append({"dev": w[1], "at": w[2]})
        elif w[:1] == ["missing"] and len(w) == 2:
            out["missing"].append(w[1])
        elif w[:1] == ["other"] and len(w) > 1:
            out["other"].append(w[1])
    return out


def cannot(host, found, provider=False):
    """Why the machine cannot erase its own disk, or "". A hosting provider formats a disk that is not encrypted too."""
    if found["ram"] or provider:
        return ""
    if not found["system"]:
        return "its disk is not encrypted, so there are no LUKS keys to drop. Remove it, then erase the disk yourself: %s" % BY_HAND
    if not found["tool"]:
        return "cryptsetup is not there"
    return ""


def erase(host, tgt, found):
    """The LUKS key slots of its disks, the system's first, then it powers off: {"gone": [uuid], "left": [uuid]}. A
    KiwiError when nothing was erased for sure."""
    disks = [("system", d) for d in found["system"]] + [("data", d) for d in found["data"]]
    said = remote.run(tgt, ERASE, "".join("%s\t%s\t%s\n" % (k, d["uuid"], d["dev"]) for k, d in disks).encode()).decode(errors="replace")
    rows = [line.split() for line in said.splitlines() if line.strip()]
    gone, left = [w[1] for w in rows if w[0] == "gone"], [w[1] for w in rows if w[0] == "left"]
    absent = [w[1] for w in rows if w[0] == "absent"]
    if absent or (left and not gone):
        raise Nothing("%s: %s. Nothing was erased, it works as before" % (
            host.name, "a disk it named is not there any more" if absent else "cryptsetup did not drop the LUKS keys of its system disk"))
    if ["off"] not in rows and left:            # (more than one disk holds the system: the first is gone, this one is not)
        raise KiwiError("%s: one of its system disks still has its LUKS keys" % host.name)
    if ["off"] not in rows:
        raise KiwiError("%s: the connection ended before it said that it is done" % host.name)
    return {"gone": gone, "left": left}


class Nothing(KiwiError):
    """The machine said it itself: nothing was erased."""


BY_HAND = "start it from a Linux live system and run cryptsetup erase on its partition, or install over it"


def stays(host, ms):
    """What is on the disk of a machine that was not erased, and what the person can do: [sentences]."""
    apps = [m for m in host.modules or [] if recovery.keeps_data(ms.get(m))]
    way = opens(host)
    out = ["On its disk stay: %s, its secrets (its apps' passwords, its WireGuard key) and its logs."
           % ("the data of " + recovery.names(apps) if apps else "its system")]
    out.append("Nothing: it runs in RAM and is empty once it is off." if way == "in RAM"
               else "The disk is not encrypted: whoever has it reads all of that." if way == "not encrypted"
               else "The disk is encrypted: it opens with its LUKS password%s." % (
                   ", and by itself where it reaches its Tang servers" if way == "by itself" else ""))
    if way == "in RAM":
        return out[1:]
    out.append("Power it on and erase it again. Or remove it without erasing, then %s." % (
        "reinstall or cancel the server at its hosting provider" if host.provider() else BY_HAND))
    return out


# ---- the record -----------------------------------------------------------------------------------------------
def record(state, name):
    """What an erase that was cut off left of this machine. One from before its last apply is none: it was installed anew
    since, and has data again."""
    r = (state.get("erase") or {}).get(name)
    if not isinstance(r, dict) or float((state.get("applied") or {}).get(name) or 0) > float(r.get("at") or 0):
        return {}
    return r


def note(fleet, name, step, **more):
    """What was sent, or what the machine said, before the next step."""
    from . import cli

    def do(state):
        state.setdefault("erase", {})[name] = dict({"step": step, "at": int(time.time())}, **more)
    cli.change_state(fleet, do)


def forget(fleet, name):
    """It said that nothing was erased: it is a machine as any other."""
    from . import cli

    def do(state):
        (state.get("erase") or {}).pop(name, None)
        if not state.get("erase"):
            state.pop("erase", None)
    cli.change_state(fleet, do)


def shown(row, rec):
    """A machine's row of `status`, with what an erase that was cut off left: it stands first, and says why it is silent."""
    if rec.get("step") not in (SENT, ERASED):
        return row
    done = rec["step"] == ERASED
    ago = recovery.age(time.time() - int(rec.get("at") or 0))
    p = facts.problem("bad", ("its disks were erased %s ago, and it is still in the network" if done else
                              "it was told to erase its disks %s ago and did not confirm it") % ago, "erased" if done else "erase-sent")
    return dict(row, state=row["state"] if not row["ok"] else "bad",
                problems=[p] + [x for x in row.get("problems") or [] if x.get("key") != "unreachable"])


def client_of(fleet, host):
    """(its provider's client, "") where Kiwi is logged in there; else (None, why not, "" for a machine that is not rented)."""
    import os
    from . import providers
    name = host.provider()
    if not name:
        return None, ""
    if name != "netcup":            # (the disks of another provider: a method of its class in providers.py)
        return None, "Kiwi cannot erase a server at %s" % name
    token = fleet.resolve_path(providers.get(name).token_file())
    if not os.path.isfile(token):
        return None, "Kiwi is not logged in to %s" % name
    return netcup.Netcup(token, os.environ.get("KIWI_NETCUP_API") or netcup.BASE), ""


def run(fleet, ms, host, ssh=None, say=util.say):
    """Erase it: [what is left somewhere, in sentences] when it is erased. A KiwiError says what stands instead: nothing was
    erased and it works on, or it was told to and did not confirm it, or its provider's part is still to do. The same
    command goes on from there."""
    from . import cli
    name, rec = host.name, record(fleet_state(fleet), host.name)
    client, why_not = client_of(fleet, host)
    server = None
    if client is not None:
        try:
            server = rented(fleet, host, client)
        except KiwiError as e:
            why_not = str(e)
    rest = ["Its server snapshots at the provider, if it has any, stay: %s. Delete them there." % why_not] if why_not else []
    tgt = ssh or remote.answering(host)
    if tgt:                     # it runs: whatever the record says, its disks are looked at (it may be installed anew)
        rec = {}
    done = rec.get("step") == ERASED
    if tgt:
        found = look(host, tgt)
        why = cannot(host, found, server is not None)
        if why:
            raise KiwiError("%s: %s. Nothing was erased, it is still in the network" % (name, why))
        rest += ["Not attached, so not erased: the data disk at %s." % x for x in found["missing"]]
        rest += ["Not set up by Kiwi, so not touched: the LUKS disk %s." % x for x in found["other"]] if server is None else []
        if found["system"] or found["ram"]:
            note(fleet, name, SENT)
            cli.mark_off(fleet, name, True)         # (its silence is asked for: the watchdog restarts nothing and moves nothing)
            try:
                got = erase(host, tgt, found)
            except Nothing:
                forget(fleet, name)
                cli.mark_off(fleet, name, False)
                raise
            except KiwiError as e:
                if server is None:
                    raise KiwiError("%s was told to erase its disks and did not confirm it (%s). It is still in the network: "
                                    "Remove and erase it again" % (name, str(e).splitlines()[-1][:120]))
                say("%s did not confirm that its disks are erased: its provider formats them" % name)
            else:
                more = [d["at"] or d["dev"] for d in found["data"] if d["uuid"] in got["left"]]
                rest += ["Still opens with its LUKS key: the data disk at %s. Erase it yourself." % x for x in more]
                if server is None:
                    rest += ["Not encrypted, so still readable: %s (%s). Erase it yourself." % (d["at"], d["dev"]) for d in found["plain"]]
                note(fleet, name, ERASED, rest=rest)
                done = True
                say("%s: the LUKS keys of %s are gone, it powers off" % (name, util.count(len(got["gone"]), "disk"))
                    if got["gone"] else "%s runs in RAM: it powers off" % name)
    elif not done and server is None:
        if rec.get("step") == SENT:
            raise KiwiError("%s was told to erase its disks %s ago and has not answered since: not confirmed. If it is erased, its "
                            "disk refuses its LUKS password at the next start. Remove takes it out of the network"
                            % (name, recovery.age(time.time() - int(rec.get("at") or 0))))
        raise KiwiError("%s does not answer: nothing was erased, it is still in the network. %s" % (
            name, " ".join((["Its provider was not asked: %s." % why_not] if why_not else []) + stays(host, ms))))
    elif done:
        rest = list(rec.get("rest") or rest)
    if server is not None and not rec.get("provider"):
        if not done:
            note(fleet, name, SENT)
            cli.mark_off(fleet, name, True)
        try:
            at_provider(host, client, server, say, wait=done)
        except KiwiError as e:
            raise KiwiError("%s. %s, and it is still in the network: Remove and erase it again" % (
                e, "%s itself is erased, its server at the provider is not" % name if done else "%s is not confirmed as erased" % name))
        note(fleet, name, ERASED, provider=True, rest=rest)
    return rest


# ---- a rented server, at its hosting provider --------------------------------------------------------------------
_INSIDE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8")]


def _public(text):
    try:
        ip = ipaddress.ip_address(str(text or "").split("/")[0])
    except ValueError:
        return False
    return ip.version == 4 and not any(ip in n for n in _INSIDE)


def rented(fleet, host, client):
    """The machine's server at its provider: one of its public addresses is the server's, or, where its settings have no
    public address, they name the server (vps.server); and no other machine of the network is on it. A KiwiError when that
    is not so: the wrong server would lose its disks."""
    from . import cli
    server = cli.vps_server(client, fleet, host.name, None)
    label = server.get("nickname") or server.get("name") or server["id"]
    if netcup.untouchable(server):
        raise KiwiError("%s is listed in %s: nothing is changed there" % (label, netcup.NEVER))
    theirs = {a.get("ip") for a in server.get("ipv4Addresses") or []}

    def mine(h):
        written = [(h.cfg.get("network") or {}).get("address"), (h.role_settings_raw.get("vpn-server") or {}).get("wg_host"),
                   (h.admin or {}).get("address")]
        return {str(a).split("/")[0] for a in written if _public(a)}
    if mine(host) and not mine(host) & theirs:
        raise KiwiError("the server %s at the provider has none of the addresses of %s" % (label, host.name))
    if not mine(host) and not (host.cfg.get("vps") or {}).get("server"):
        raise KiwiError("which server %s is at the provider is not in its settings (vps.server)" % host.name)
    ref = str((host.cfg.get("vps") or {}).get("server") or "")
    for o in fleet.hosts.values():
        if o.name != host.name and (mine(o) & theirs or ref and str((o.cfg.get("vps") or {}).get("server") or "") == ref):
            raise KiwiError("the server %s at the provider is %s's too" % (label, o.name))
    return server


def at_provider(host, client, server, say=util.say, wait=True):
    """Off, its server snapshots away, its disks formatted: [what was formatted]. The provider formats a disk only without
    snapshots and while the server is off. Said step by step: each one stands when the next is cut off. `wait`: it powers
    off itself, it said so."""
    sid, until = server["id"], time.time() + OFF_SECONDS
    while wait and client.state(sid) != "SHUTOFF" and time.time() < until:
        time.sleep(netcup.TASK_SECONDS)
    if client.state(sid) != "SHUTOFF":
        client.power(sid, False)
    for s in client.snapshots(sid):
        client.delete_snapshot(sid, s["name"])
        say("%s: server snapshot %s deleted" % (host.name, s["name"]))
    done = []
    for d in client.disks(sid):
        client.format_disk(sid, d["name"])
        done.append(d["name"])
        say("%s: disk %s formatted at the provider" % (host.name, d["name"]))
    if not done:
        raise KiwiError("the provider names no disk of %s" % host.name)
    return done
