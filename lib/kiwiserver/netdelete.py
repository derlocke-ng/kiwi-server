"""Delete a network (`delete-network`): every machine of it erased (wipe.py), the control node last. It runs on a
controller, which is what is left at the end.

First everything is looked at, and nothing is touched while a machine would be left with its data: one that does not
answer, or whose disk is not encrypted, stops it, unless the person names it (--leave). A network backup is written and read
back before the first machine goes, or the person says that none is wanted. Then, one after the other, each as
`remove --erase` does it: cut off anywhere, what is left is a smaller network that works, and the same command goes on.
The last master and the control node are erased at the end, in that order, and stay in the fleet file as erased."""
import argparse
import json
import os
import sys
import time

from . import backup, federation, remote, util, wipe
from .util import KiwiError

STATE = "deleting"          # in the network's state: {at, backup: the file, or "" for none}


def order(fleet, roles):
    """([the machines that are removed one by one], [the ones the network stands on, erased last]): the nodes first, then the
    masters but one; at the end the last master, then the control node."""
    def is_master(h):
        return h.role in roles and roles[h.role].node_type == "master"
    hosts = list(fleet.hosts.values())
    control = [h for h in hosts if wipe.never(h)]
    masters = [h for h in hosts if is_master(h) and h not in control and not h.standby_of]
    end = masters[:1] + control if not any(is_master(h) for h in control) else control
    rest = [h for h in hosts if h not in end]
    if not end:                 # (`remove` takes no last machine out: it is erased in its place)
        end = [rest.pop()]
    return [h for h in rest if not is_master(h)] + [h for h in rest if is_master(h)], end


def _near(host):
    """Is this machine reachable without the VPN: by its LAN or its public address?"""
    net = host.cfg.get("network") or {}
    ways = [str(net.get("address") or "").split("/")[0], (host.role_settings_raw.get("vpn-server") or {}).get("wg_host")]
    return any(a and remote.speaks_ssh(a, remote.ssh_port(host)) for a in ways)


def look(fleet, roles, ms):
    """{"rows": [{"host", "why": what stops it, or "", "lost", "end"}], "name"}: nothing is changed."""
    first, end = order(fleet, roles)
    state = wipe.fleet_state(fleet)
    seen = wipe.asked(fleet, [h.name for h in first + end if wipe.record(state, h.name).get("step") != wipe.ERASED])
    rows = []
    for h in first + end:
        if wipe.record(state, h.name).get("step") == wipe.ERASED:
            rows.append({"host": h.name, "why": "", "lost": [], "end": h in end, "erased": True})
            continue
        q = wipe.question(fleet, roles, ms, h.name, seen)
        why = "" if h in end and wipe.never(h) else q["can"]
        if not why and not q["rented"]:
            if not q["answers"]:
                why = "It does not answer."
            elif h in end[1:] and not _near(h):
                why = "It answers only over the VPN, and its master goes before it. Be in its LAN."
            else:
                why = wipe.cannot(h, wipe.look(h, remote.answering(h)))
        rows.append({"host": h.name, "why": why, "lost": q["lost"], "end": h in end, "erased": False})
    return {"name": federation.network_name(fleet.dir, fleet.defaults.get("domain")) or os.path.basename(fleet.dir), "rows": rows}


def keep_backup(fleet, folder):
    """The network backup into `folder` on this controller, read back and checked: its path."""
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
        if fh.read() != data:
            raise KiwiError("%s does not hold what was written: nothing was erased" % path)
    backup.read_copy(data)
    return path


def run(args):
    from . import cli
    if os.environ.get("KIWI_CONTROL_HOST"):
        raise KiwiError("a network is deleted from a controller: this control node goes with it")
    fleet, roles, ms = cli.load(args)
    leave = [x for x in str(args.leave or "").split(",") if x]
    unknown = [x for x in leave if x not in fleet.hosts]
    if unknown:
        raise KiwiError("no such machine: %s" % ", ".join(unknown))
    seen = look(fleet, roles, ms)
    name, rows = seen["name"], seen["rows"]
    if args.porcelain:
        print(json.dumps(seen))
        return
    for r in rows:
        util.say("%s: %s" % (r["host"], "erased already" if r["erased"] else "left as it is, with its data" if r["host"] in leave else
                             r["why"] or "is erased"))
        for x in r["lost"]:
            util.say("   only there: %s (%s)" % (x["what"], x["why"]))
    stops = [r for r in rows if r["why"] and r["host"] not in leave]
    if stops:
        raise KiwiError("%s: nothing was erased. Bring them back, or leave them out with their data: --leave %s"
                        % ("; ".join("%s: %s" % (r["host"], r["why"].rstrip(".")) for r in stops), ",".join(leave + [r["host"] for r in stops])))
    begun = wipe.fleet_state(fleet).get(STATE) or {}
    if args.dry_run:
        util.say("Nothing done")
        return
    if not begun and bool(args.backup) == bool(args.no_backup):
        raise KiwiError("say what stays of the network: --backup FOLDER keeps a network backup there, --no-backup keeps none")
    typed = args.name
    if typed is None and sys.stdin.isatty():
        typed = input("All apps, all data and all backups on these machines go. Type the network's name, %s, to go ahead: " % name)
    if (typed or "").strip() != name:
        raise KiwiError("not confirmed, nothing touched: --name takes the network's name, %s" % name)
    kept = begun.get("backup") or ""
    if not begun:
        kept = keep_backup(fleet, args.backup) if args.backup else ""
        cli.change_state(fleet, lambda s: s.__setitem__(STATE, {"at": int(time.time()), "backup": kept}))
        if kept:
            util.say("the network backup is in %s: only the recovery key opens it" % kept)
    for r in [r for r in rows if not r["end"] and r["host"] not in leave]:
        lose = ",".join(x["what"] for x in r["lost"])
        if cli.main(["remove", args.fleet, r["host"], "--erase", r["host"]] + (["--lose", lose] if lose else [])):
            raise KiwiError("%s is not erased, so the rest of the network stays. The same command goes on from here" % r["host"])
    fleet, roles, ms = cli.load(args)           # (without the ones that are gone)
    for r in [r for r in rows if r["end"] and r["host"] not in leave and r["host"] in fleet.hosts]:
        for x in wipe.run(fleet, ms, fleet.hosts[r["host"]]):
            util.warn("%s: %s" % (r["host"], x))
        util.say("%s is erased" % r["host"])
    left = [n for n in fleet.hosts if n in leave]
    util.say("the network %s is deleted%s. Its folder on this controller stays: %s. Delete it there and on your other controllers"
             % (name, ", without %s" % ", ".join(left) if left else "", cli.shown_path(fleet.dir)))
    if any(h.provider() for h in fleet.hosts.values()):
        util.say("rented servers still cost money: cancel them at their hosting provider")


def options(s):
    s.add_argument("--name", metavar="NAME", help="the network's name, typed")
    s.add_argument("--backup", metavar="FOLDER", help="keep a network backup in this folder first")
    s.add_argument("--no-backup", action="store_true", help="keep none")
    s.add_argument("--leave", metavar="A,B", help="these machines stay as they are, with their data")
    s.add_argument("--dry-run", action="store_true", help="say what would be done, and do nothing")
    s.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)        # (it does not stand for the typed name)
