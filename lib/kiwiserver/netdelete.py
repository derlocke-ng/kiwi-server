"""Delete a network (`delete-network`): every machine of it erased (wipe.py), the control node last. It runs on a
controller, which is what is left at the end.

It works on what the network is now: this copy is synced with the control node (or the synced folder) first, and its machines are
compared with the control node's; without that nothing is erased. Then everything is looked at, and nothing is touched while a machine
would be left with its data: one that does not answer, whose disk is not encrypted, or whose server at the provider is not
surely it, stops it, unless the person names it (--leave). What was shown of each machine, and what of it is nowhere outside the
network, is written down with the typed name. Each run asks what stays of the network: a network backup, which is written and read
back before the first machine goes, or none. Then, one after the other, each as `remove --erase` does it: cut off anywhere, what is
left is a smaller network that works, and the same command goes on. Before its turn each machine is compared with what was shown: one
that is another one by then is left alone and named, and the others go on. The last master and the control node are erased at the end,
in that order, and stay in the fleet file as erased; while a machine nobody gave up is still there, they stay with it."""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

from . import backup, clientagent, federation, remote, util, wipe
from .util import KiwiError


def wait(seconds):
    """A pause before a machine or the control node is asked again (its own name: tests replace it, never time.sleep)."""
    time.sleep(seconds)


def order(fleet, roles):
    """([the machines that are removed one by one], [the ones the network stands on, erased last]): the nodes first, those that keep
    the others' backups after them, then the masters but one, a standby master before the one that has it in its block; at the end the last
    master, then the control node."""
    def is_master(h):
        return h.role in roles and roles[h.role].node_type == "master"

    def keeps_backups(h):
        return "backup-server" in (h.modules or []) or "backup-server" in ((h.role_settings_raw or {}).get("modules") or [])
    hosts = list(fleet.hosts.values())
    control = [h for h in hosts if wipe.never(h)]
    masters = [h for h in hosts if is_master(h) and h not in control and not h.standby_of]
    end = masters[:1] + control if not any(is_master(h) for h in control) else control
    rest = [h for h in hosts if h not in end]
    if not end:                 # (`remove` takes no last machine out: it is erased in its place)
        end = [rest.pop()]
    return sorted([h for h in rest if not is_master(h)], key=keeps_backups) + sorted([h for h in rest if is_master(h)], key=lambda h: not h.standby_of), end


# ---- the network as it is now -----------------------------------------------------------------------------------
def _controls(fleet_dir):
    """The names of the control node's machines, asked now; None where this copy belongs to none."""
    from . import controlsync
    if not controlsync.remote_of(fleet_dir):
        return None
    status, out = controlsync.api_for(fleet_dir)[0].call("GET", "/api/machines")
    if status != 200 or not isinstance((out or {}).get("hosts"), list):
        raise KiwiError("the control node did not say which machines the network has")
    return {str(h.get("name")) for h in out["hosts"]}


def sync(path, stays="nothing was erased"):
    """This copy as the network is now. A KiwiError where that is not sure: a machine that was added elsewhere would stay with its
    data, and the network backup would lack it. `stays`: what that means at this point."""
    from . import controlsync
    folder, name = os.path.dirname(os.path.abspath(path)), os.path.basename(path)
    try:
        if controlsync.remote_of(folder):
            if controlsync.pull_api(folder, name) is None:          # (this copy is the newer one)
                controlsync.push_api(folder, name)
        elif controlsync.folder_of(folder):
            if controlsync.pull_dir(folder, name, controlsync.folder_of(folder)) is None:
                controlsync.push_dir(folder, name, controlsync.folder_of(folder))
    except (KiwiError, OSError) as e:
        raise KiwiError("This copy of the network could not be synced, so %s: %s" % (stays, str(e).splitlines()[0]))


def same(fleet, expected=None):
    """The control node has the machines that this copy has (`expected`: these, and this copy none besides), or nothing goes on."""
    here = set(fleet.hosts if expected is None else expected)
    more = sorted(set(fleet.hosts) - here)
    if more:
        raise KiwiError("Added while this ran, so the rest of the network stays: %s. The same command goes on, with it" % ", ".join(more))
    for n in range(4):          # (its list is kept and made anew after a job: right after a removal it can still have that one. The lab, 25 Dec 2026)
        there = _controls(fleet.dir)
        if there is None or there == here:
            return
        if n < 3:
            wait(5)
    if there is not None and there != here:
        raise KiwiError("The control node has other machines than this copy (%s): sync, then the same command goes on" % ", ".join(sorted(there ^ here)))


# ---- the machines -----------------------------------------------------------------------------------------------
_LANS = "ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(wg|kn-|km-|podman|docker|br-|veth|cni|tun|tailscale)/ { sub(/\\/.*/, \"\", $4); print $4 }'"


def _direct(address):
    """Does this controller reach that address without the VPN: on its own LAN, or over the Internet by an interface that is none?"""
    try:
        said = subprocess.run(["ip", "-4", "-o", "route", "get", address], capture_output=True, text=True, timeout=10).stdout.split()
    except (OSError, subprocess.TimeoutExpired):
        return False
    if "dev" not in said[:-1]:
        return False
    dev = "/sys/class/net/" + said[said.index("dev") + 1]
    try:
        tunnel = os.path.exists(dev + "/tun_flags") or "DEVTYPE=wireguard" in util.read_text(dev + "/uevent")
    except OSError:
        return False
    return not tunnel and ("via" not in said or wipe._public(address))


def near(host, tgt):
    """(where this machine is reached when the VPN is gone, ssh's options for it), or None. Its LAN address may be a DHCP server's:
    the machine says which ones it has now. Its host key is the one on record for the address that answers now."""
    return reach(host, tgt)[0]


def reach(host, tgt, tries=3):
    """(near's answer, and where it is None: why). A machine that started a few minutes ago may be away from its LAN for some seconds
    while its pieces are applied (the lab, 25 Dec 2026: "No route to host" between two questions): asked again then."""
    for n in range(tries):
        way, why = _reach(host, tgt)
        if way is not None or why == NO_KEY or n == tries - 1:
            return way, why
        wait(10)


NO_KEY = "no host key of it is on record"


def _reach(host, tgt):
    port, said, asked = remote.ssh_port(host), [], ""
    try:
        said = remote.run(tgt, _LANS, timeout=30).decode(errors="replace").split()
    except KiwiError as e:
        asked = "it did not say its addresses (%s)" % str(e).splitlines()[0][:120]
    raw = host.role_settings_raw or {}
    said = [str((host.cfg.get("network") or {}).get("address") or "").split("/")[0], (raw.get("vpn-server") or {}).get("wg_host")] + said
    mesh = [ipaddress.ip_network(host.fleet.mesh_of(m), strict=False) for m in host.fleet.masters()]
    known = next((a for a in remote.addresses(host) if remote._on_record(a, port)), "")
    if not known:
        return None, NO_KEY
    tried = []
    for a in dict.fromkeys(ip for w in said if w for ip in wipe._ips(w)):
        if any(ipaddress.ip_address(a) in n for n in mesh):
            continue
        if not _direct(a):
            tried.append("%s only through a gateway or a tunnel" % a)
        elif not remote.speaks_ssh(a, port):
            tried.append("%s has no SSH answer" % a)
        else:
            alias = known if port == 22 else "[%s]:%d" % (known, port)
            return (remote.with_port("%s@%s" % (host.admin["user"], a), port), ("-o", "HostKeyAlias=" + alias)), ""
    return None, "; ".join(([asked] if asked else []) + tried) or "it has no address outside the VPN"


def _asked(fleet, roles, ms, h, end, say=None):
    """The question of one machine, asked now (wipe.question), as it is in a network that goes as a whole."""
    from . import cli
    if h not in end:
        q = cli.erase_question(argparse.Namespace(master=None, ssh=None, api=None), fleet, roles, ms, h.name, say)
        if "offsite" not in q or "seen" not in q:       # (it does not say all that has to be known before)
            raise KiwiError("the control node runs another release of Kiwi Server than this controller: update the network first")
        return q
    seen = wipe.ask(fleet, roles, ms, h.name, say=say)          # (from here: who is asked for the others goes itself)
    q = wipe.question(fleet, roles, ms, h.name, seen, last=True)
    way, why = reach(h, seen["tgt"]) if not q["can"] and h in end[1:] and not q["rented"] else (True, "")
    if way is None:
        q["can"] = "%s answers only over the VPN, and the last master goes before it. Be in its LAN (%s)" % (h.name, why)
    return q


# what these keep is this network's alone: the keys that open its machines' disks, and its own settings (the network backup has them)
ITS_OWN = ("tang", "control")


def nowhere(h, q, offsite):
    """[{"what", "why"}]: what of this machine is nowhere outside the network. That its copies on the network's own machines go is said
    once, for all (ui.DELETE_OWN). `offsite`: {host name: the backup server whose offsite copy has its backups}."""
    apps = [] if h.standby_of else [m for m in q["apps"] if m not in q["outside"] and m not in ITS_OWN]      # (a standby holds copies)
    why = "In the offsite copy of %s, age not known" % offsite[h.hostname] if h.hostname in offsite else "No backup outside the network"
    return [{"what": m, "why": why} for m in apps] + [x for x in q["lost"] if x["what"] == "server" or x["what"].startswith("disk-")]


def _row(h, q, end, offsite):
    return {"host": h.name, "why": q["can"], "disks": q["disks"], "provider": q["provider"] if not q["can"] else [], "lost": nowhere(h, q, offsite), "end": h in end, "erased": False,
            "unsure": bool(q["can"] and q.get("unsure")),
            "rented": q["rented"], "server": q["server"], "answers": q["answers"], "seen": q["seen"]}


def look(fleet, roles, ms, say=None):
    """{"rows": [{"host", "why": what stops it, or "", "disks", "lost": nowhere, "seen": wipe.shown_as, "end", "erased"}], "desktops": the
    ones whose disks open with this network's Tang servers, "outside": a backup outside the network has some of it, "name"}: nothing is
    changed."""
    first, end = order(fleet, roles)
    state, asked = wipe.fleet_state(fleet), {}
    for h in first + end:
        if wipe.record(state, h).get("step") != wipe.ERASED or remote.answering(h):
            asked[h.name] = _asked(fleet, roles, ms, h, end, say)
    offsite = {x: n for n, q in asked.items() for x in q["offsite"]}
    rows = [_row(h, asked[h.name], end, offsite) if h.name in asked else
            {"host": h.name, "why": "", "disks": [], "lost": [], "end": h in end, "erased": True} for h in first + end]
    desktops = sorted(n for n, b in clientagent.names(fleet).items() if (b.get("unlock") or {}).get("rings"))
    return {"name": federation.network_name(fleet.dir, fleet.defaults.get("domain")) or os.path.basename(fleet.dir), "rows": rows,
            "desktops": desktops, "outside": bool(offsite) or any(q["outside"] for q in asked.values()), "offsite": offsite,
            "began": state.get("delete") or None, "shown": write_shown(shown_of(rows)),
            "folder": fleet.dir, "synced": _synced(fleet.dir), "rented": sorted(h.name for h in fleet.hosts.values() if h.provider())}


def _synced(fleet_dir):
    """The synced folder that has a copy of this network (encrypted, its secret store too), or ""."""
    from . import controlsync
    return controlsync.folder_of(fleet_dir) or ""


# ---- what the person was shown ----------------------------------------------------------------------------------
def shown_of(rows):
    """{machine: {"seen": its mark, "lost": [what is nowhere else]}}: what the typed name stands for."""
    return {r["host"]: {"seen": r["seen"], "lost": [x["what"] for x in r["lost"]]} for r in rows if not r["erased"]}


def write_shown(shown):
    return ",".join("+".join(["%s=%s" % (n, x["seen"])] + x["lost"]) for n, x in shown.items())


def read_shown(text):
    """The same from the command line, as Kiwi Server gives what it showed: MACHINE=MARK or MACHINE=MARK+WHAT+WHAT, with commas."""
    out = {}
    for x in str(text or "").split(","):
        name, _s, rest = x.partition("=")
        mark, *lost = rest.split("+")
        if not name or not re.fullmatch(r"[0-9a-f]{16}", mark):
            raise KiwiError("--shown takes MACHINE=MARK, as delete-network --porcelain says them")
        out[name] = {"seen": mark, "lost": lost}
    return out


def differs(row, shown):
    """Why this machine is not what was shown when the name was typed, or ""."""
    if shown is None:
        return "nobody was shown it"
    if row["why"]:
        return row["why"].rstrip(".")
    if row["seen"] != shown["seen"]:
        return "another machine or other disks than shown, or it answers by now, or not any more"
    more = [x["what"] for x in row["lost"] if x["what"] not in shown["lost"]]
    return "it has what was not shown: %s" % ", ".join(more) if more else ""


def keep_backup(fleet, folder):
    """The network backup into `folder` on this controller, read back from there and opened: its path."""
    if not backup.has_store(fleet):
        raise util.Worded("this network has no secret store: make its network backup with its passphrase first (kiwi-server "
                          "backup --local), then --no-backup",
                          "this network has no secret store: make its network backup with its backup passphrase first")
    folder = os.path.realpath(os.path.expanduser(folder))
    if folder == os.path.realpath(fleet.dir) or folder.startswith(os.path.realpath(fleet.dir) + os.sep):
        raise KiwiError("not into the network's own folder: it is the one that goes")
    if not os.path.isdir(folder):
        raise KiwiError("%s is no folder" % folder)
    data = backup.create_copy(fleet)
    short = backup.shortfalls(fleet, data)
    if short:
        raise KiwiError("the network backup is not complete: %s. Nothing was erased" % "; ".join(str(x) for x in short))
    path = backup.store_local(data, folder, backup.archive_name(fleet))
    with open(path, "rb") as fh:
        os.fsync(fh.fileno())
        kept = fh.read()
    if kept != data:
        raise KiwiError("%s does not hold what was written: nothing was erased" % path)
    backup.read_copy(kept)
    return path


def run(args):
    from . import cli, ui
    if os.environ.get("KIWI_CONTROL_HOST"):
        raise KiwiError("a network is deleted from a controller: this control node goes with it")
    fleet, roles, ms = cli.load(args)
    if args.keep_rest:
        began = wipe.fleet_state(fleet).get("delete")
        if not began or began.get("done"):
            raise KiwiError("no deletion of this network is under way")
        cli.change_state(fleet, lambda state: state.pop("delete", None) and None)
        return util.say("the rest of the network stays: %s" % ", ".join(fleet.hosts))
    say = None if args.porcelain else util.say
    state = wipe.fleet_state(fleet)
    # (a control node that was told to erase its disks and is silent since: nothing is added through it any more. The lab, 25 Dec 2026)
    if not any(wipe.never(h) and (wipe.record(state, h).get("step") == wipe.ERASED or wipe.record(state, h).get("step") in (wipe.SENT, wipe.PART)
                                  and not remote.answering(h)) for h in fleet.hosts.values()):
        if say:
            say("syncing this copy of the network")
        sync(args.fleet)
        fleet, roles, ms = cli.load(args)
        same(fleet)
    leave = [x for x in str(args.leave or "").split(",") if x]
    unknown = [x for x in leave if x not in fleet.hosts]
    if unknown:
        raise KiwiError("no such machine: %s" % ", ".join(unknown))
    seen = look(fleet, roles, ms, say)
    name, rows = seen["name"], seen["rows"]
    if args.porcelain:
        print(json.dumps(seen))
        return
    told = {n for n in leave if wipe.record(state, fleet.hosts[n]).get("step") in (wipe.SENT, wipe.PART)}
    for r in rows:
        say("%s: %s" % (r["host"], "erased already" if r["erased"] else "left, its erase not confirmed" if r["host"] in told else
                        "left as it is, with its data" if r["host"] in leave else r["why"] or "to be erased"))
        if r["host"] not in leave and not r["erased"]:
            for title, sub in ui.disk_rows(r):
                say("   %s: %s" % (title, sub))
            for x in r["lost"]:
                say("   lost for good: %s (%s)" % (ui.lost_label(x["what"], r), x["why"]))
    say(ui.DELETE_OWN)
    if seen["outside"] and not args.backup:
        util.warn("the backups outside it open only with this network's secrets: keep a network backup (--backup FOLDER)")
    if seen["desktops"]:
        util.warn("these desktops open their disks with this network's Tang servers, then with their LUKS password alone: %s. Note each one first: "
                  "the network keeps them" % ", ".join(seen["desktops"]))
    stops = [r for r in rows if r["why"] and r["host"] not in leave]
    if stops:
        raise KiwiError("Nothing was erased. %s. Bring them back, or leave them out with their data: --leave %s"
                        % ("; ".join("%s: %s" % (r["host"], r["why"].rstrip(".")) for r in stops), ",".join(leave + [r["host"] for r in stops])))
    if args.dry_run:
        say("Nothing done")
        return
    if bool(args.backup) == bool(args.no_backup):       # (each run: what an earlier one kept can be gone, or older than the network)
        raise KiwiError("say what stays of the network: --backup FOLDER keeps a network backup there, --no-backup keeps none")
    typed = args.name
    if typed is None and sys.stdin.isatty():
        typed = input("These machines are erased for good, with their data and backups. Type the network's name, %s, to go ahead: " % name)
    if (typed or "").strip() != name:
        raise KiwiError("not confirmed, nothing touched: --name takes the network's name, %s" % name)
    shown = read_shown(args.shown) if args.shown else shown_of(rows)
    kept = keep_backup(fleet, args.backup) if args.backup else ""
    if kept:
        say("the network backup is in %s: only the recovery key opens it" % kept)
    cli.change_state(fleet, lambda state: state.__setitem__("delete", {"at": int(time.time()), "shown": shown, "leave": leave, "backup": kept}))
    own = ["backups-of-" + x for x in fleet.hosts] + ["backups-before-move", "network-backup", *ITS_OWN]          # (ui.DELETE_OWN)
    alone = {}
    for r in [r for r in rows if not r["end"] and r["host"] not in leave]:
        n = r["host"]
        util.tell("erase-begins:" + n)
        if r["erased"]:                         # (cut off after it said its keys are gone, before it was out of the fleet file)
            if cli.main(["remove", args.fleet, n, "--yes"]):
                raise KiwiError("%s is erased, and could not be taken out of the network: the same command goes on from here" % n)
            util.tell("erase-done:" + n)
            continue
        why = differs(r, shown.get(n))          # (Kiwi Server's: between what it showed and this look)
        if not why and cli.main(["remove", args.fleet, n, "--erase", n, "--seen", shown[n]["seen"], "--lose", ",".join(shown[n]["lost"] + own)]):
            fleet, roles, ms = cli.load(args)
            if n in fleet.hosts and wipe.record(wipe.fleet_state(fleet), fleet.hosts[n]).get("step") not in (wipe.SENT, wipe.PART, wipe.ERASED):
                first, end = order(fleet, roles)
                why = differs(_row(fleet.hosts[n], _asked(fleet, roles, ms, fleet.hosts[n], end), end, seen["offsite"]), shown[n])
            if not why:
                raise KiwiError("%s is not erased, so the rest of the network stays. The same command goes on from here" % n)
        if why:
            alone[n] = why
            util.tell("erase-left:" + n)
            util.warn("%s is left as it is: %s" % (n, why))
        else:
            util.tell("erase-done:" + n)
    if alone:
        raise KiwiError("Not erased: %s. The last master and the control node stay with %s: look again with the same command, or leave %s out with "
                        "the data: --leave %s" % ("; ".join("%s (%s)" % x for x in alone.items()), "it" if len(alone) == 1 else "them",
                                                  "it" if len(alone) == 1 else "them", ",".join(leave + list(alone))))
    if any(r["end"] and not r["erased"] and r["host"] not in leave for r in rows):
        sync(args.fleet, "the rest of the network stays")       # (one added meanwhile would lose its master)
    fleet, roles, ms = cli.load(args)           # (without the ones that are gone)
    last = [r["host"] for r in rows if r["end"] and r["host"] not in leave and r["host"] in fleet.hosts and not r["erased"]]
    if last:
        same(fleet, leave + [r["host"] for r in rows if r["end"]])
    end = order(fleet, roles)[1]
    for n in last:                              # (all of them, before the first of them goes: afterwards nobody can be asked for copies)
        why = differs(_row(fleet.hosts[n], _asked(fleet, roles, ms, fleet.hosts[n], end), end, seen["offsite"]), shown.get(n))
        if why:
            raise KiwiError("Not erased: %s (%s), so %s. Look again with the same command" % (n, why, "the last master and the control node stay"
                                                                                               if len(last) > 1 else "it stays"))
    ways = {n: near(fleet.hosts[n], remote.answering(fleet.hosts[n])) for n in last[1:]}      # (while the VPN is there to ask)
    for n in last:
        util.tell("erase-begins:" + n)
        tgt, options = ways.get(n) or (None, ())
        for t in range(3):          # (right after the last master went, the control node's LAN address timed out once. The lab, 25 Dec 2026)
            before = wipe.record(wipe.fleet_state(fleet), fleet.hosts[n]).get("step")
            try:
                rest = wipe.run(fleet, ms, fleet.hosts[n], ssh=tgt, options=options, last=True, asked=shown[n]["seen"])
                break
            except wipe.Nothing:            # (it answered: it erased nothing)
                raise
            except KiwiError as e:          # (asked again only while nothing was sent to it)
                if t == 2 or wipe.record(wipe.fleet_state(fleet), fleet.hosts[n]).get("step") != before:
                    raise
                util.warn("%s: %s. Asked again in 20 s" % (n, str(e).splitlines()[0]))
                wait(20)
        for x in rest:
            util.warn("%s: %s" % (n, x))
        util.tell("erase-done:" + n)
        say("%s is erased" % n)
    state = wipe.fleet_state(fleet)
    told = [n for n in fleet.hosts if n in leave and wipe.record(state, fleet.hosts[n]).get("step") in (wipe.SENT, wipe.PART)]
    left = [n for n in fleet.hosts if n in leave and n not in told]
    cli.change_state(fleet, lambda state: state.setdefault("delete", {}).__setitem__("done", int(time.time())))
    synced = _synced(fleet.dir)
    say("the network %s is deleted%s.%s Its folder on this controller stays: %s%s. Delete it there and on your other controllers"
        % (name, ", without %s" % ", ".join(left) if left else "", " The erase of %s is not confirmed: told to erase, %s not answered since."
                                                                      % (", ".join(told), "it has" if len(told) == 1 else "they have") if told else "",
           cli.shown_path(fleet.dir), ", and its copy in the synced folder %s" % synced if synced else ""))
    if any(h.provider() for h in fleet.hosts.values()):
        say("rented servers still cost money: cancel them at their hosting provider")


def options(s):
    s.add_argument("--name", metavar="NAME", help="the network's name, typed")
    s.add_argument("--backup", metavar="FOLDER", help="keep a network backup in this folder first; asked on every run")
    s.add_argument("--no-backup", action="store_true", help="keep none")
    s.add_argument("--leave", metavar="A,B", help="these machines stay as they are, with their data")
    s.add_argument("--keep-rest", action="store_true", help="after a deletion that was cut off: the machines that are left stay a network")
    s.add_argument("--shown", help=argparse.SUPPRESS)       # (what Kiwi Server showed: read_shown)
    s.add_argument("--dry-run", action="store_true", help="say what would be done, and do nothing")
    s.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)        # (it does not stand for the typed name)
