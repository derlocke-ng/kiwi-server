"""Delete a network (`delete-network`): every machine of it erased (wipe.py), the control node last. It runs on a
controller, which is what is left at the end.

It works on what the network is now: this copy is synced with the control node (or the synced folder) first, and its machines are
compared with the control node's; without that nothing is erased. Then everything is looked at, and nothing is touched while a machine
would be left with its data: one that does not answer, whose disk is not encrypted, or whose server at the provider is not
surely it, stops it, unless the person names it (--leave). What was shown of each machine, and what of it is nowhere outside the
network, is written down with the typed name. Each run asks what stays of the network: a network backup, which is written, read
back and checked with the recovery key (unless the person skips that) before the first machine goes, or none. The key is read and
compared first of all, before anything is started. Then, one after the
other, each as `remove --erase` does it: cut off anywhere, what is left is a smaller network that works, and the same command goes on. Before its turn each machine is compared with what was shown: one
that is another one by then is left alone and named, and the others go on. The last master and the control node are erased at the end,
in that order, and stay in the fleet file as erased; while a machine nobody gave up is still there, they stay with it."""
import argparse
import contextlib
import getpass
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


def near(host, tgt, options=()):
    """(where this machine is reached when the VPN is gone, ssh's options for it), or None. Its LAN address may be a DHCP server's:
    the machine says which ones it has now. Its host key is the one on record for the address that answers now."""
    return reach(host, tgt, options=options)[0]


def reach(host, tgt, tries=3, options=()):
    """(near's answer, and where it is None: why). A machine that started a few minutes ago may be away from its LAN for some seconds
    while its pieces are applied (the lab, 25 Dec 2026: "No route to host" between two questions): asked again then."""
    for n in range(tries):
        way, why = _reach(host, tgt, options)
        if way is not None or why == NO_KEY or n == tries - 1:
            return way, why
        wait(10)


NO_KEY = "no host key of it is on record"


def _reach(host, tgt, options=()):
    """One try: the machine is asked for its addresses over a connection to its host key on record, and the way is proven by a login
    as the erase makes it (ssh's HostKeyAlias takes the name as it is on record)."""
    port, said, asked = remote.ssh_port(host), [], ""
    try:
        if not tgt:
            raise KiwiError("it does not answer")
        said = remote.run(tgt, _LANS, timeout=30, options=options, strict=True).decode(errors="replace").split()
    except KiwiError as e:
        asked = "it did not say its addresses (%s)" % str(e).splitlines()[0][:120]
    raw = host.role_settings_raw or {}
    said = [str((host.cfg.get("network") or {}).get("address") or "").split("/")[0], (raw.get("vpn-server") or {}).get("wg_host")] + said
    mesh = [ipaddress.ip_network(host.fleet.mesh_of(m), strict=False) for m in host.fleet.masters()]
    alias = next((x for x in (remote.recorded_as(a, port) for a in remote.addresses(host)) if x), "")
    if not alias:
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
            way = (remote.with_port("%s@%s" % (host.admin["user"], a), port), ("-o", "HostKeyAlias=" + alias))
            try:
                remote.run(way[0], "true", timeout=30, options=way[1], strict=True)
            except KiwiError as e:
                tried.append("%s: %s" % (a, str(e).splitlines()[0][:120]))
                continue
            return way, ""
    return None, "; ".join(([asked] if asked else []) + tried) or "it has no address outside the VPN"


def _asked(fleet, roles, ms, h, end, say=None, near_kept=None):
    """The question of one machine, asked now (wipe.question), as it is in a network that goes as a whole. For the ones after the last
    master, "way": where it is reached without the VPN (near), found now. `near_kept`: {machine: (target, options)} found before the last
    master went, for the ones that are silent on their other addresses."""
    from . import cli
    if h not in end:
        q = cli.erase_question(argparse.Namespace(master=None, ssh=None), fleet, roles, ms, h.name, say)
        if "offsite" not in q or "seen" not in q:       # (it does not say all that has to be known before)
            raise KiwiError("the control node runs another release of Kiwi Server than this controller: update the network first")
        return q
    kept = (near_kept or {}).get(h.name)
    # (only where it answers: one that is silent there too is what it is, told to erase or not. The lab, 25 Dec 2026)
    there = bool(kept) and not remote.answering(h) and remote.speaks_ssh(remote.address_of(kept[0]), remote.port_of(kept[0]))
    tgt, opts = (kept[0], tuple(kept[1])) if there else (None, ())
    seen = wipe.ask(fleet, roles, ms, h.name, ssh={h.name: tgt} if tgt else None, options={h.name: opts} if tgt else None, say=say)
    q = wipe.question(fleet, roles, ms, h.name, seen, last=True)
    q["way"] = None
    if not q["can"] and h in end[1:] and not q["rented"]:
        q["way"], why = reach(h, seen["tgt"], options=opts if seen["tgt"] == tgt else ())
        if q["way"] is None:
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
            "kept": q.get("kept") or [],
            "unsure": bool(q["can"] and q.get("unsure")),
            "rented": q["rented"], "server": q["server"], "answers": q["answers"], "seen": q["seen"]}


def look(fleet, roles, ms, say=None, near_kept=None):
    """{"rows": [{"host", "why": what stops it, or "", "disks", "lost": nowhere, "seen": wipe.shown_as, "end", "erased", "kept"}], "desktops": the
    ones whose disks open with this network's Tang servers, "outside": a backup outside the network has some of it, "name"}: nothing is
    changed."""
    first, end = order(fleet, roles)
    state, asked = wipe.fleet_state(fleet), {}
    for h in first + end:
        if wipe.record(state, h).get("step") != wipe.ERASED or remote.answering(h):
            asked[h.name] = _asked(fleet, roles, ms, h, end, say, near_kept)
    offsite = {x: n for n, q in asked.items() for x in q["offsite"]}
    # (one erased already says again what its erase did not take: wipe.kept)
    rows = [_row(h, asked[h.name], end, offsite) if h.name in asked else
            {"host": h.name, "why": "", "disks": [], "lost": [], "end": h in end, "erased": True, "kept": list(wipe.record(state, h).get("kept") or []),
             "copy": str(wipe.record(state, h).get("copy") or ""), "isos": list(wipe.record(state, h).get("isos") or [])}
            for h in first + end]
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


# what is checked of the network backup before the first machine goes, and what is not
KEPT_CHECKED = "signed, encrypted for the recovery key, read back and compared"
KEPT_NOT = "not checked with the recovery key: this computer does not have it"
KEPT_OPENED = "checked with the recovery key"
NOT_THE_KEY = "that is not this network's recovery key"
NOT_THE_KEY_APP = "Not this network's recovery key. Nothing was erased."
_NET_FS = ("nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "sshfs", "davfs", "fuse.davfs2", "fuse.rclone", "9p", "ceph", "glusterfs",
           "fuse.glusterfs")


def _mount_of(path):
    """(file system type, source) of the mount that `path` is on, from /proc/self/mountinfo; ("", "") where it does not say."""
    best = ("", "", "")
    try:
        lines = util.read_text("/proc/self/mountinfo").splitlines()
    except OSError:
        return "", ""
    for line in lines:
        head, _s, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) < 5 or len(t) < 2:
            continue
        at = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4])
        if (path == at or path.startswith(at.rstrip("/") + "/")) and len(at) >= len(best[0]):
            best = (at, t[0], t[1])
    return best[1], best[2]


def _goes_with(fleet, kind, source):
    """The machine of this network that a network file system's source names, or ""."""
    if kind not in _NET_FS:
        return ""
    words = {w.lower() for w in re.split(r"[/:@\\\s\[\]]+", source) if w}
    domain = str(fleet.defaults.get("domain") or "").lower()
    for h in fleet.hosts.values():
        if words & {str(x).lower() for x in [h.name, h.hostname] + remote.addresses(h) if x}:
            return h.name
    return next((w for w in words if domain and w.endswith("." + domain)), "")


def place_for_backup(fleet, folder):
    """Where the network backup may go: on this controller, nowhere that goes with the network. Its real path, or a KiwiError."""
    folder = os.path.realpath(os.path.expanduser(folder))
    inside = lambda d: bool(d) and (folder == os.path.realpath(d) or folder.startswith(os.path.realpath(d) + os.sep))   # noqa: E731
    if inside(fleet.dir):
        raise KiwiError("not into the network's own folder: it is the one that goes")
    if inside(_synced(fleet.dir)):
        raise KiwiError("not into the synced folder: it goes with the network")
    if not os.path.isdir(folder):
        raise KiwiError("%s is no folder" % folder)
    kind, source = _mount_of(folder)
    if kind in ("tmpfs", "ramfs"):
        raise KiwiError("%s is in memory (%s): it is gone at the next start. Keep the network backup on a disk" % (folder, kind))
    there = _goes_with(fleet, kind, source)
    if there:
        raise KiwiError("%s is on %s (%s), which goes with the network: keep the network backup somewhere else" % (folder, there, source))
    return folder


def _sealed(fleet):
    """The secret store ready for the network backup: a recovery key on its list, a copy key to sign with, and encrypted anew for
    the keys on its list now (secrets.age as it was last saved can be older than the list). The copy key."""
    from . import store as storemod
    st = storemod.Store.for_fleet(fleet.path)
    if not storemod.recovery_public(util.read_text(st.recipients)):
        raise KiwiError("the secret store names no recovery key: nothing would open the network backup once the network is gone. Nothing was erased")
    try:
        key = util.read_text(fleet.resolve_path("secrets/" + storemod.COPY_KEY)).strip()
    except FileNotFoundError:
        key = ""
    if not key:
        raise util.Worded("the secret store has no signing key for its network backup (kiwi-server secrets copy-key NETWORK --identity "
                          "RECOVERY-KEY-FILE): nothing was erased",
                          "the secret store has no signing key for its network backup: nothing was erased")
    st.seal()
    return key


def _for_recovery(fleet, path, manifest, files, key):
    """The network backup as read back: signed with the network's copy key, for the recovery key on the store's list."""
    from . import store as storemod
    if not backup.signed_with(manifest, key):
        raise KiwiError("the network backup in %s is not signed with this network's copy key: nothing was erased" % path)
    ours = storemod.recovery_public(util.read_text(storemod.Store.for_fleet(fleet.path).recipients))
    if storemod.recovery_public(files.get(storemod.RECIPIENTS, b"").decode(errors="replace")) != ours:
        raise KiwiError("the network backup in %s is not encrypted for this network's recovery key: nothing was erased" % path)


def _no_store():
    return util.Worded("this network has no secret store: make its network backup with its passphrase first (kiwi-server "
                       "backup --local), then --no-backup",
                       "this network has no secret store: make its network backup with its backup passphrase first")


def keep_backup(fleet, folder, recovery=""):
    """The network backup into `folder` on this controller, checked as KEPT_CHECKED says, and with the recovery key, where it is given,
    opened as a restore opens it (open_kept): its path. A file that does not pass all of it, or whose check was stopped (Ctrl+C, a
    SIGTERM: Stop in Kiwi Server), is removed: it is no network backup, and nothing was erased."""
    if not backup.has_store(fleet):
        raise _no_store()
    folder = place_for_backup(fleet, folder)
    key = _sealed(fleet)
    data = backup.create_copy(fleet)
    short = backup.shortfalls(fleet, data)
    if short:
        raise KiwiError("the network backup is not complete: %s. Nothing was erased" % "; ".join(str(x) for x in short))
    path = None
    try:
        with backup.stopped_as_interrupt():
            path = backup.store_local(data, folder, backup.archive_name(fleet))
            with open(path, "rb") as fh:
                os.fsync(fh.fileno())
                kept = fh.read()
            if kept != data:
                raise KiwiError("%s does not hold what was written: nothing was erased" % path)
            _for_recovery(fleet, path, *backup.read_copy(kept), key)
            if recovery:
                open_kept(path, recovery)
    except BaseException:
        if path is not None:
            with contextlib.suppress(OSError):
                os.unlink(path)
        raise
    return path


class NotTheKey(util.NamedError):
    """Not this network's recovery key (open_kept), named as `recovery --try` names it."""
    def __init__(self, message=NOT_THE_KEY, page=None):
        super().__init__("not-the-recovery-key", message, page)


def _not_the_key():
    return NotTheKey("%s: nothing was erased. Give it again, or --skip-key" % NOT_THE_KEY, NOT_THE_KEY_APP)


def recovery_key(args):
    """The recovery key that the network backup is checked with before the first machine goes (the owner, 25 Dec 2026: a key nobody
    holds any more would show only once everything is erased), or "" where it is left out (--skip-key, Enter alone at the terminal).
    Read and compared with the store's list first of all, before anything is started (the outside review, 25 Dec 2026: the network's
    loading starts ssh-keygen, git and systemd-run, the sync and the look ssh, and each of them had stdin with the key still in it; a
    wrong key was found only after the sync had sent this copy and every machine was asked). From stdin with --key-stdin (Kiwi
    Server, a script), at the terminal without echo. It is kept in memory only: no file, no log, no argument."""
    if not args.backup:
        if args.key_stdin or args.skip_key:
            raise KiwiError("--key-stdin and --skip-key go with --backup: nothing was erased")
        return ""
    if args.key_stdin and args.skip_key:
        raise KiwiError("either --key-stdin or --skip-key: nothing was erased")
    if args.skip_key:
        return ""
    if args.key_stdin:
        key = _clean(sys.stdin.readline())
        if not key:
            raise KiwiError("no recovery key on stdin (--key-stdin): nothing was erased. --skip-key leaves it out")
        if not is_the_key(args.fleet, key):
            raise _not_the_key()
        return key
    if not sys.stdin.isatty():
        raise KiwiError("the network backup is checked with the recovery key before the first machine goes: --key-stdin gives it on stdin, "
                        "--skip-key leaves that out. Nothing was erased")
    is_the_key(args.fleet, "")              # (no secret store, no recovery key on its list: said before it is asked for)
    while True:
        try:
            typed = getpass.getpass("Recovery key, to check that it opens the network backup (Enter alone skips this): ")
        except EOFError:
            raise KiwiError("no recovery key given: nothing was erased") from None
        if typed == "":                     # (Enter alone; spaces pasted by mistake are no key, and unseen without echo)
            return ""
        key = _clean(typed)
        if is_the_key(args.fleet, key):
            return key
        util.say("%s. Type it again, or press Enter alone to go on without it" % NOT_THE_KEY)


def _clean(typed):
    """The recovery key as it was typed or pasted, in one piece (store.is_recovery reads it so)."""
    return "".join(str(typed or "").split()).upper()


def _public(key):
    """The public half of a typed key, or "" where it is none (a typo: age-keygen does not take it). Its age being too old, or missing,
    still says so."""
    from . import store as storemod
    if not storemod.is_identity(key):
        return ""
    try:
        return storemod.public_of(key)
    except storemod.NotAKey:
        return ""


def is_the_key(fleet_path, key):
    """Whether `key` is the recovery key on the secret store's list, compared as the Recovery plan's Try… does it (store.is_recovery):
    nothing is opened, and nothing but age-keygen is started. A network without a secret store, or whose list names no recovery key, is
    refused in words."""
    from . import store as storemod
    st = storemod.Store.for_fleet(fleet_path)
    if not st.exists() or not os.path.isfile(st.recipients):
        raise _no_store()
    ours = storemod.recovery_public(util.read_text(st.recipients))
    if not ours:
        raise KiwiError("the secret store names no recovery key: nothing would open the network backup once the network is gone. Nothing was erased")
    return bool(key) and _public(key) == ours


def open_kept(path, key):
    """The network backup in `path`, opened with the recovery key the way a restore opens it (backup.open_copy: the key goes to age on
    its stdin, what it reads is staged in memory, nothing of it reaches a disk). NotTheKey: not its recovery key;
    another KiwiError: it does not open."""
    from . import store as storemod
    with open(path, "rb") as fh:
        data = fh.read()
    _manifest, files = backup.read_copy(data)
    ours = storemod.recovery_public(files.get(storemod.RECIPIENTS, b"").decode(errors="replace"))
    if not ours or _public(key) != ours:
        raise _not_the_key()
    try:
        backup.open_copy(data, key)
    except NotTheKey:
        raise
    except KiwiError as e:
        raise KiwiError("the network backup in %s does not open with the recovery key (%s): it was removed, nothing was erased"
                        % (path, str(e).rstrip(".")))


def _command(argv):
    """A command of kiwi-server, as its exit status: one that the control node did and that failed there ends with sys.exit
    (cli.forward_to_control), which would end this one too, before the others go on."""
    from . import cli
    try:
        return cli.main(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 0 if e.code is None else 1


def _kept(fleet, name, disks, copy=None, isos=None):
    """What the erase of this machine did not take (wipe.kept), kept with the deletion: said at its end, also by a run after a cut.
    None: all of it went, also what an earlier run had said of it. `copy`: what stays of its network backup on the boot partition
    (wipe.copy_left), where that is known; `isos`: its ISOs that its hosting provider still has, likewise."""
    from . import cli

    def put(state):
        _put(state.setdefault("delete", {}), name, disks, copy, isos)
    cli.change_state(fleet, put)


def _put(d, name, disks, copy=None, isos=None):
    if disks:
        d.setdefault("kept", {})[name] = list(disks)
    else:
        (d.get("kept") or {}).pop(name, None)
    if copy:
        d.setdefault("copies", {})[name] = copy
    elif copy is not None:
        (d.get("copies") or {}).pop(name, None)
    if isos:
        d.setdefault("isos", {})[name] = list(isos)
    elif isos is not None:
        (d.get("isos") or {}).pop(name, None)


def copies_said(began):
    """The deletion's record of the network backups that stay on boot partitions, and of the ISOs that stay at a hosting provider, in
    sentences: [" quince: Not deleted: …"]."""
    return [" %s: %s" % (n, wipe.COPY_STAYS if c == "stays" else wipe.COPY_UNKNOWN) for n, c in sorted((began.get("copies") or {}).items())] + \
        [" %s: %s" % (n, wipe.ISO_STAYS % k) for n, ks in sorted((began.get("isos") or {}).items()) for k in ks]


def _removing(fleet, name, erase=False):
    """Right before its removal (`remove`, here or as the control node's job): what the network's state had of it then (wipe.KEPT), with
    the deletion. What is there once it is out of the fleet file, and was not before, is this removal's: no clock is compared, the
    control node's can differ from this one's, and each note has an id of its own. `erase`: the removal erases it (wherever it runs,
    the erase's record is there)."""
    from . import cli
    before = (wipe.fleet_state(fleet).get(wipe.KEPT) or {}).get(name)
    cli.change_state(fleet, lambda state: state.setdefault("delete", {}).setdefault("removing", {}).__setitem__(
        name, {"before": before, "erase": bool(erase)}))


def _not_removing(fleet, name):
    """Its removal failed: nothing of it is to come back (unheard_of). One that is out of the fleet file all the same keeps its record
    of the removal: _removed takes what it noted."""
    from . import cli, config
    if name in config.Fleet.load(fleet.path).hosts:
        cli.change_state(fleet, lambda state: ((state.get("delete") or {}).get("removing") or {}).pop(name, None))


def _removed(fleet):
    """The machines being removed that are out of this copy's fleet file now (a removal by the control node comes back with the next
    sync): what their erase did not take goes into the deletion's record, a clean one takes out what an earlier run had there.
    {name: [disks]} of those; one still in the file waits, also for a run after a cut."""
    from . import cli, config
    if not (wipe.fleet_state(fleet).get("delete") or {}).get("removing"):
        return {}
    there, out = set(config.Fleet.load(fleet.path).hosts), {}

    def take(state):
        out.clear()
        d = state.setdefault("delete", {})
        for n, was in list((d.get("removing") or {}).items()):
            if n in there:
                continue
            got = (state.get(wipe.KEPT) or {}).get(n)
            new = isinstance(got, dict) and got != (was or {}).get("before")
            out[n] = list(got.get("disks") or []) if new else []
            _put(d, n, out[n], str(got.get("copy") or "") if new else "", list(got.get("isos") or []) if new else [])
            d["removing"].pop(n)
    cli.change_state(fleet, take)
    return out


def unheard_of(fleet, state, leave=()):
    """The machines whose removal by the control node did not come back to this copy by the end (the last master is gone, so no sync
    brings it): [names]. Its job ended well, so it was erased there; what of its data disks it did not take is on record at the control node
    only, unless it was erased here before (its removal alone went there). So those are kept with the deletion as not known (wipe.UNKNOWN):
    the ones of its settings by their place, and the ones its LUKS password opened (NAME.data) by their LUKS UUID, but for those the erase
    here has a place for. And so is a network backup on its boot partition. A removal that failed is none (_not_removing), nor one that was
    left after it."""
    from . import cli, config, luks
    names = sorted(n for n in (state.get("delete") or {}).get("removing") or {} if n in fleet.hosts and n not in leave)
    for n in names:
        h, was = fleet.hosts[n], (state["delete"]["removing"][n] or {})
        rec = wipe.record(state, h)
        if rec.get("step") == wipe.ERASED and not was.get("erase"):     # (what its erase here left stands)
            _kept(fleet, n, list(rec.get("kept") or []), str(rec.get("copy") or ""), list(rec.get("isos") or []))
            continue
        placed = set((rec.get("data") or {}).values())
        disks = [{"disk": at, "why": wipe.UNKNOWN} for _d, at, _f, _e in config.mounts_of(h.cfg)]
        disks += [d for d in wipe.kept(None, had=luks.data_ids(h)) if d["disk"][len("LUKS UUID "):] not in placed]
        _kept(fleet, n, disks, "unknown" if cli.boot_copy_of(state, n) else "")
    return names


def vpn_gone(fleet, roles, state):
    """Is the last master erased? Then nothing joins the network any more, and nothing reaches its control node over the VPN."""
    end = order(fleet, roles)[1]
    return any(not wipe.never(h) and wipe.record(state, h).get("step") == wipe.ERASED for h in end)


HOLDER = {"window": "Kiwi Server's window", "line": "the command line", "rest": "Keep the rest"}


@contextlib.contextmanager
def one_run(args):
    """One Delete network of a network at a time on this controller, from the command line and from Kiwi Server's window alike: a
    second one is refused before it asks anything, and says which one runs. Two at once would each erase the machines, and each write
    the deletion's record (`delete`) as its own. A look (--porcelain, --dry-run) changes nothing and waits for none."""
    import fcntl
    network = os.path.dirname(os.path.realpath(args.fleet))
    if args.porcelain or args.dry_run or not os.path.isfile(args.fleet):
        yield                           # (no such network: load says it, and no folder is made for it)
        return
    folder = os.path.join(network, "output", ".changes", "delete-network")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(folder, ".kiwi-lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise KiwiError("Delete network of this network runs already on this controller%s: nothing was done. Wait for its end, "
                            "or stop that one" % _holder(fd)) from None
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps({"pid": os.getpid(), "since": int(time.time()),
                                  "from": "rest" if args.keep_rest else "window" if args.shown else "line"}).encode(), 0)
        try:
            yield
        finally:            # (still held: who comes next reads no run that is over)
            with contextlib.suppress(OSError):
                os.ftruncate(fd, 0)
    finally:
        os.close(fd)


def _holder(fd):
    """Which run holds the lock (one_run), as words: " (Kiwi Server's window, process 4242, since 12:05)", or "". What it wrote is read
    as it is: a run that took the lock this moment has not written yet, and one that ended in a crash left its own."""
    try:
        w = json.loads(os.pread(fd, 4096, 0).decode())
        return " (%s, process %d, since %s)" % (HOLDER[w["from"]], int(w["pid"]), util.at(int(w["since"])))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError):
        return ""


def run(args):
    if os.environ.get("KIWI_CONTROL_HOST"):
        raise KiwiError("a network is deleted from a controller: this control node goes with it")
    with one_run(args):
        return _run(args)


def _run(args):
    from . import cli, ui
    # (first of all, before the network is loaded: recovery_key says why)
    key = "" if args.dry_run or args.porcelain or args.keep_rest else recovery_key(args)
    fleet, roles, ms = cli.load(args)
    if args.keep_rest:
        began = wipe.fleet_state(fleet).get("delete")
        if not began or began.get("done"):
            raise KiwiError("no deletion of this network is under way")
        for n, disks in sorted((began.get("kept") or {}).items()):     # (said once more: the record of them goes with the deletion's)
            util.warn("%s: %s" % (n, wipe.not_erased(disks)))
        for x in copies_said(began):
            util.warn(x.strip())
        if args.dry_run or args.porcelain:          # (a look: no lock is taken for it, one_run)
            util.say("the rest of the network would stay: %s. Nothing done" % ", ".join(fleet.hosts))
            return None
        cli.change_state(fleet, lambda state: state.pop("delete", None) and None)
        cli.state_told(fleet)                   # (the control node and the other controllers hear of it now, not at the next sync)
        state = wipe.fleet_state(fleet)
        told = [n for n, h in fleet.hosts.items() if wipe.record(state, h).get("step") in (wipe.SENT, wipe.PART)]
        util.say("the rest of the network stays: %s" % ", ".join(fleet.hosts))
        if told:            # (what stands of them is true: status says it until they answer)
            one = len(told) == 1
            util.warn("%s %s told to erase %s disks and did not confirm it: Remove and erase %s again" % (
                ", ".join(told), "was" if one else "were", "its" if one else "their", "it" if one else "them"))
        return None
    say = None if args.porcelain else util.say
    state = wipe.fleet_state(fleet)
    gone = vpn_gone(fleet, roles, state)
    # (a control node that was told to erase its disks and is silent since: nothing is added through it any more. The lab, 25 Dec 2026)
    if not gone and not any(wipe.never(h) and (wipe.record(state, h).get("step") == wipe.ERASED or wipe.record(state, h).get("step") in (wipe.SENT, wipe.PART)
                                               and not remote.answering(h)) for h in fleet.hosts.values()):
        if say:
            say("syncing this copy of the network")
        sync(args.fleet, "nothing more was erased" if state.get("delete") else "nothing was erased")
        fleet, roles, ms = cli.load(args)
        same(fleet)
    elif gone and say:
        say("the last master is erased: nothing joins the network any more, so this copy is not synced")
    leave = [x for x in str(args.leave or "").split(",") if x]
    unknown = [x for x in leave if x not in fleet.hosts]
    if unknown:
        raise KiwiError("no such machine: %s" % ", ".join(unknown))
    kept_ways = ((state.get("delete") or {}).get("near") or {}) if gone else {}
    seen = look(fleet, roles, ms, say, kept_ways)
    name, rows = seen["name"], seen["rows"]
    if args.porcelain:
        print(json.dumps(seen))
        return
    told = {n for n in leave if wipe.record(state, fleet.hosts[n]).get("step") in (wipe.SENT, wipe.PART)}
    for r in rows:
        say("%s: %s" % (r["host"], "erased already" if r["erased"] else "left, its erase not confirmed" if r["host"] in told else
                        "left as it is, with its data" if r["host"] in leave else r["why"] or "to be erased"))
        for d in r.get("kept") or []:
            say("   not erased: data disk %s (%s)" % (d["disk"], d["why"]))
        if not r["erased"] and not r["answers"] and (r["host"] in leave or not r["why"]):
            say("   %s does not answer." % r["host"])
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
    if key and not is_the_key(fleet.path, key):     # (the list as the sync brought it, before the file is written)
        raise _not_the_key()
    typed = args.name
    if typed is None and sys.stdin.isatty():
        typed = input("These machines are erased for good, with their data and backups. Type the network's name, %s, to go ahead: " % name)
    if (typed or "").strip() != name:
        raise KiwiError("not confirmed, nothing touched: --name takes the network's name, %s" % name)
    shown = read_shown(args.shown) if args.shown else shown_of(rows)
    kept = keep_backup(fleet, args.backup, key) if args.backup else ""
    opened = bool(kept and key)
    if kept:
        say("the network backup is in %s: %s. It was %s" % (kept, KEPT_CHECKED, KEPT_OPENED if opened else KEPT_NOT))
    # (what an earlier run that was cut off found stays: the way to the control node without the VPN, the data disks not erased, and
    # the machines whose removal had not come back here; read under the state's lock, as it is written)
    def begin(state):
        old = state.get("delete") or {}
        state["delete"] = dict({k: old[k] for k in ("near", "kept", "copies", "isos", "removing") if k in old and not old.get("done")},
                               **{"at": int(time.time()), "shown": shown, "leave": leave, "backup": kept, "opened": opened})
    cli.change_state(fleet, begin)

    def removed():          # (each one whose removal is back here: told as it is)
        for x, disks in _removed(fleet).items():
            util.tell(("erase-kept:" if disks else "erase-done:") + x)
    removed()
    for r in rows:                              # (the erase's record of one erased before a cut: its disks, and its network backup)
        isos = wipe.record(wipe.fleet_state(fleet), fleet.hosts[r["host"]]).get("isos")
        if r.get("kept") or r.get("copy") or isos:
            _kept(fleet, r["host"], r.get("kept") or [], r.get("copy") or None, isos or None)
    own = ["backups-of-" + x for x in fleet.hosts] + ["backups-before-move", "network-backup", *ITS_OWN]          # (ui.DELETE_OWN)
    alone = {}
    for r in [r for r in rows if not r["end"] and r["host"] not in leave]:
        n = r["host"]
        util.tell("erase-begins:" + n)
        if r["erased"] and remote.answering(fleet.hosts[n]):        # (silent at the look: a removal now would not erase it)
            alone[n] = "it answers again since the look"
            util.tell("erase-left:" + n)
            util.warn("%s is left as it is: %s" % (n, alone[n]))
            continue
        if r["erased"]:                         # (cut off after it said its keys are gone, before it was out of the fleet file)
            _removing(fleet, n)
            if _command(["remove", args.fleet, n, "--yes"]):
                _not_removing(fleet, n)
                removed()                       # (one that went out of the file before it failed is taken)
                raise KiwiError("%s is erased, and could not be taken out of the network: the same command goes on from here" % n)
            removed()
            continue
        why = differs(r, shown.get(n))          # (Kiwi Server's: between what it showed and this look)
        if not why:
            _removing(fleet, n, erase=True)
        if not why and _command(["remove", args.fleet, n, "--erase", n, "--seen", shown[n]["seen"], "--lose", ",".join(shown[n]["lost"] + own)]):
            fleet, roles, ms = cli.load(args)
            step = wipe.record(wipe.fleet_state(fleet), fleet.hosts[n]).get("step") if n in fleet.hosts else None
            _not_removing(fleet, n)
            if n in fleet.hosts and step not in (wipe.SENT, wipe.PART, wipe.ERASED):
                first, end = order(fleet, roles)
                why = differs(_row(fleet.hosts[n], _asked(fleet, roles, ms, fleet.hosts[n], end), end, seen["offsite"]), shown[n])
            if not why:
                removed()
                raise KiwiError(("%s is erased, and could not be taken out of the network: the same command goes on from here" if step == wipe.ERASED
                                 else "%s is not erased, so the rest of the network stays. The same command goes on from here") % n)
        if why:
            alone[n] = why
            util.tell("erase-left:" + n)
            util.warn("%s is left as it is: %s" % (n, why))
        else:
            removed()
    if alone:
        raise KiwiError("Not erased: %s. The last master and the control node stay with %s: look again with the same command, or leave %s out with "
                        "the data: --leave %s" % ("; ".join("%s (%s)" % x for x in alone.items()), "it" if len(alone) == 1 else "them",
                                                  "it" if len(alone) == 1 else "them", ",".join(leave + list(alone))))
    # (one added meanwhile would lose its master; a removal by the control node whose changes did not come back yet comes now)
    if not gone and (any(r["end"] and not r["erased"] and r["host"] not in leave for r in rows) or
                     (wipe.fleet_state(fleet).get("delete") or {}).get("removing")):
        sync(args.fleet, "the rest of the network stays")
    fleet, roles, ms = cli.load(args)           # (without the ones that are gone)
    removed()
    last = [r["host"] for r in rows if r["end"] and r["host"] not in leave and r["host"] in fleet.hosts and not r["erased"]]
    if last and not gone:
        same(fleet, leave + [r["host"] for r in rows if r["end"]])
    end, ways = order(fleet, roles)[1], {}
    for n in last:                              # (all of them, before the first of them goes: afterwards nobody can be asked for copies)
        q = _asked(fleet, roles, ms, fleet.hosts[n], end, near_kept=kept_ways)
        why = differs(_row(fleet.hosts[n], q, end, seen["offsite"]), shown.get(n))
        if why:
            raise KiwiError("Not erased: %s (%s), so %s. Look again with the same command" % (n, why, "the last master and the control node stay"
                                                                                               if len(last) > 1 else "it stays"))
        if q.get("way"):            # (the way it was found by just now, while the VPN is there to ask; kept for a run after a cut)
            ways[n] = q["way"]
    if ways:
        cli.change_state(fleet, lambda state: state.setdefault("delete", {}).__setitem__("near", {n: [w[0], list(w[1])] for n, w in ways.items()}))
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
        rec = wipe.record(wipe.fleet_state(fleet), fleet.hosts[n])
        left = list(rec.get("kept") or [])
        _kept(fleet, n, left, str(rec.get("copy") or ""), list(rec.get("isos") or []))
        util.tell(("erase-kept:" if left else "erase-done:") + n)
        say("%s: %s" % (n, wipe.not_erased(left)) if left else "%s is erased" % n)
    state = wipe.fleet_state(fleet)
    told = [n for n in fleet.hosts if n in leave and wipe.record(state, fleet.hosts[n]).get("step") in (wipe.SENT, wipe.PART)]
    left = [n for n in fleet.hosts if n in leave and n not in told]
    unheard = unheard_of(fleet, state, leave)
    cli.change_state(fleet, lambda state: state.setdefault("delete", {}).__setitem__("done", int(time.time())))
    synced = _synced(fleet.dir)
    stayed = (wipe.fleet_state(fleet).get("delete") or {}).get("kept") or {}
    copies = wipe.fleet_state(fleet).get("delete") or {}
    for n in unheard:
        util.tell(("erase-kept:" if stayed.get(n) else "erase-done:") + n)
    say("the network %s is deleted%s.%s%s%s%s Its folder on this controller stays: %s%s. Delete it there and on your other controllers"
        % (name, ", without %s" % ", ".join(left) if left else "", " The erase of %s is not confirmed: told to erase, %s not answered since."
                                                                      % (", ".join(told), "it has" if len(told) == 1 else "they have") if told else "",
           " The removal of %s by the control node did not come back here: %s still in this copy's fleet file." % (
               ", ".join(unheard), "it is" if len(unheard) == 1 else "they are") if unheard else "",
           "".join(" %s: %s." % (n, wipe.not_erased(d)) for n, d in sorted(stayed.items())), "".join(copies_said(copies)),
           cli.shown_path(fleet.dir), ", and its copy in the synced folder %s" % synced if synced else ""))
    began = wipe.fleet_state(fleet).get("delete") or {}
    if began.get("backup"):
        say("the network backup is in %s: %s" % (began["backup"], KEPT_OPENED if began.get("opened") else KEPT_NOT))
    if any(h.provider() for h in fleet.hosts.values()):
        say("rented servers still cost money: cancel them at their hosting provider")


def options(s):
    s.add_argument("--name", metavar="NAME", help="the network's name, typed")
    s.add_argument("--backup", metavar="FOLDER", help="keep a network backup in this folder first; asked on every run")
    s.add_argument("--no-backup", action="store_true", help="keep none")
    s.add_argument("--key-stdin", action="store_true", help="with --backup: the recovery key on stdin, to check the network backup with before the first machine goes")
    s.add_argument("--skip-key", action="store_true", help="with --backup: do not check the network backup with the recovery key")
    s.add_argument("--leave", metavar="A,B", help="these machines stay as they are, with their data")
    s.add_argument("--keep-rest", action="store_true", help="after a deletion that was cut off: the machines that are left stay a network")
    s.add_argument("--shown", help=argparse.SUPPRESS)       # (what Kiwi Server showed: read_shown)
    s.add_argument("--dry-run", action="store_true", help="say what would be done, and do nothing")
    s.add_argument("--yes", action="store_true", help=argparse.SUPPRESS)        # (it does not stand for the typed name)
