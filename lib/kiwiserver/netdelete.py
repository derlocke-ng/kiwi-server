"""Delete a network (`delete-network`): every machine of it erased (wipe.py), the control node last. It runs on a
controller, which is what is left at the end.

It works on what the network is now: this copy is synced with the control node (or the synced folder) first, and its machines are
compared with the control node's; without that nothing is erased. Then everything is looked at, and nothing is touched while a machine
would be left with its data: one that does not answer, whose disk is not encrypted, or whose server at the provider is not
surely it, stops it, unless the person names it (--leave). Each run asks what stays of the network: a network backup, which is
written and read back before the first machine goes, or none. Then, one after the other, each as `remove --erase` does it: cut
off anywhere, what is left is a smaller network that works, and the same command goes on. The last master and the control node
are erased at the end, in that order, and stay in the fleet file as erased."""
import argparse
import ipaddress
import json
import os
import subprocess
import sys

from . import backup, clientagent, config, federation, recovery, remote, util, wipe
from .util import KiwiError


def order(fleet, roles):
    """([the machines that are removed one by one], [the ones the network stands on, erased last]): the nodes first, those that keep
    the others' backups after them, then the masters but one; at the end the last master, then the control node."""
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
    return sorted([h for h in rest if not is_master(h)], key=keeps_backups) + [h for h in rest if is_master(h)], end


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
    there = _controls(fleet.dir)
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
    port, said = remote.ssh_port(host), []
    try:
        said = remote.run(tgt, _LANS, timeout=30).decode(errors="replace").split()
    except KiwiError:
        pass
    raw = host.role_settings_raw or {}
    said = [str((host.cfg.get("network") or {}).get("address") or "").split("/")[0], (raw.get("vpn-server") or {}).get("wg_host")] + said
    mesh = [ipaddress.ip_network(host.fleet.mesh_of(m), strict=False) for m in host.fleet.masters()]
    known = next((a for a in remote.addresses(host) if remote._on_record(a, port)), "")
    for a in dict.fromkeys(ip for w in said if w for ip in wipe._ips(w)):
        if known and not any(ipaddress.ip_address(a) in n for n in mesh) and _direct(a) and remote.speaks_ssh(a, port):
            alias = known if port == 22 else "[%s]:%d" % (known, port)
            return remote.with_port("%s@%s" % (host.admin["user"], a), port), ("-o", "HostKeyAlias=" + alias)
    return None


def everything(fleet, roles, ms, name):
    """Every name `remove --erase` could ask about for this machine: in a network that goes as a whole, all of it is given up."""
    hosts = recovery._resolved(fleet, roles, ms)
    h = hosts.get(name) or fleet.hosts[name]
    return ([m for m in h.modules or [] if recovery.keeps_data(ms.get(m))] + [wipe.disk_name(at) for _d, at, _f, _e in config.mounts_of(h.cfg)] +
            ["backups-of-" + x for x in fleet.hosts if x != name] + ["network-backup"])


def look(fleet, roles, ms, say=None):
    """{"rows": [{"host", "why": what stops it, or "", "disks", "lost", "end", "erased"}], "desktops": the ones whose disks open with
    this network's Tang servers, "name"}: nothing is changed."""
    from . import cli
    first, end = order(fleet, roles)
    state, rows = wipe.fleet_state(fleet), []
    plain = argparse.Namespace(master=None, ssh=None, api=None)
    for h in first + end:
        if wipe.record(state, h.name).get("step") == wipe.ERASED and not remote.answering(h):
            rows.append({"host": h.name, "why": "", "disks": [], "lost": [], "end": h in end, "erased": True})
            continue
        if h in end:            # (from here: who is asked for the others goes itself)
            seen = wipe.ask(fleet, roles, ms, h.name, say=say)
            q = wipe.question(fleet, roles, ms, h.name, seen, last=True)
            if not q["can"] and h in end[1:] and not q["rented"] and near(h, seen["tgt"]) is None:
                q["can"] = "%s answers only over the VPN, and the last master goes before it. Be in its LAN" % h.name
        else:
            q = cli.erase_question(plain, fleet, roles, ms, h.name, say)
        rows.append({"host": h.name, "why": q["can"], "disks": q["disks"], "lost": q["lost"], "end": h in end, "erased": False, "rented": q["rented"]})
    desktops = sorted(n for n, b in clientagent.names(fleet).items() if (b.get("unlock") or {}).get("rings"))
    return {"name": federation.network_name(fleet.dir, fleet.defaults.get("domain")) or os.path.basename(fleet.dir), "rows": rows, "desktops": desktops}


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
    say = None if args.porcelain else util.say
    state = wipe.fleet_state(fleet)
    if not any(wipe.never(h) and wipe.record(state, h.name).get("step") == wipe.ERASED for h in fleet.hosts.values()):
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
    for r in rows:
        say("%s: %s" % (r["host"], "erased already" if r["erased"] else "left as it is, with its data" if r["host"] in leave else r["why"] or "is erased"))
        if r["host"] not in leave and not r["erased"]:
            for title, sub in ui.disk_rows(r):
                say("   %s: %s" % (title, sub))
            for x in r["lost"]:
                say("   only there: %s (%s)" % (x["what"], x["why"]))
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
        typed = input("All apps, all data and all backups on these machines go. Type the network's name, %s, to go ahead: " % name)
    if (typed or "").strip() != name:
        raise KiwiError("not confirmed, nothing touched: --name takes the network's name, %s" % name)
    if args.backup:
        say("the network backup is in %s: only the recovery key opens it" % keep_backup(fleet, args.backup))
    for r in [r for r in rows if not r["end"] and r["host"] not in leave]:
        lose = everything(fleet, roles, ms, r["host"])
        if cli.main(["remove", args.fleet, r["host"], "--erase", r["host"], "--lose", ",".join(lose)]):
            raise KiwiError("%s is not erased, so the rest of the network stays. The same command goes on from here" % r["host"])
    if any(r["end"] and not r["erased"] and r["host"] not in leave for r in rows):
        sync(args.fleet, "the rest of the network stays")       # (one added meanwhile would lose its master)
    fleet, roles, ms = cli.load(args)           # (without the ones that are gone)
    last = [r["host"] for r in rows if r["end"] and r["host"] not in leave and r["host"] in fleet.hosts and not r["erased"]]
    if last:
        same(fleet, leave + [r["host"] for r in rows if r["end"]])
    ways = {n: near(fleet.hosts[n], remote.answering(fleet.hosts[n])) for n in last[1:]}      # (while the VPN is there to ask)
    for n in last:
        tgt, options = ways.get(n) or (None, ())
        for x in wipe.run(fleet, ms, fleet.hosts[n], ssh=tgt, options=options, last=True):
            util.warn("%s: %s" % (n, x))
        say("%s is erased" % n)
    left = [n for n in fleet.hosts if n in leave]
    say("the network %s is deleted%s. Its folder on this controller stays: %s. Delete it there and on your other controllers"
        % (name, ", without %s" % ", ".join(left) if left else "", cli.shown_path(fleet.dir)))
    if any(h.provider() for h in fleet.hosts.values()):
        say("rented servers still cost money: cancel them at their hosting provider")


def options(s):
    s.add_argument("--name", metavar="NAME", help="the network's name, typed")
    s.add_argument("--backup", metavar="FOLDER", help="keep a network backup in this folder first; asked on every run")
    s.add_argument("--no-backup", action="store_true", help="keep none")
    s.add_argument("--leave", metavar="A,B", help="these machines stay as they are, with their data")
    s.add_argument("--dry-run", action="store_true", help="say what would be done, and do nothing")
    s.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)        # (it does not stand for the typed name)
