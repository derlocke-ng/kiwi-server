"""Recovery (docs/recovery.md): could this network be brought back, and what to do
when a part of it is lost. `kiwi-server recovery <fleet>`; the control page's "If something
breaks" and the app's dialog of that name show the same report.

It reads what is on this computer: the fleet file, the fleet's state file (.kiwi-state.json,
where `backup` notes where and when it stored the network's copy) and, when given, the last
`status --porcelain`. It contacts no machine, so it answers at once, with every machine off.

Two parts:
- checks: [{id, ok, title, line, info, text, fix, do, why where there is one}], ok true, false (a gap) or None (it cannot tell from here);
  do: [{label, do}]. `title` and `line` are a row's two texts, `info` what its ⓘ adds; `text` is the whole of it as
  one sentence, for the command line;
- cases: [{id, title, auto, more, by_itself, you, how: [{label, line, info, command, page, app}]}], a fixed list
  filled with this network's names. `auto`: what happens automatically, as a row's line (`more`: its ⓘ); `how`: the
  steps in their order, one without a way is a person's own. `command` is one or more command lines (one per line),
  `page` a path of the control page, `app` what the app does for it (RecoveryDialog in
  gui/kiwi-server-gui): snapshots:<host>, rebuild:<host>, unlock:<host>, copy, restore-copy,
  rotate or device.
"""
import contextlib
import getpass
import hashlib
import json
import math
import os
import sys
import textwrap
import time
import urllib.parse

from . import targets as systems
from . import backup as backupmod, facts as factsmod, providers, store as storemod, unlock as unlockmod, util, wgplain
from .install import REPLACEMENT
from .targets.coreos_ram import live as ram_t
from .util import KiwiError

COPY_LATE = 14 * 86400          # the network's copy: older than this is a gap
DATA_LATE = 36 * 3600           # a machine's nightly backup that missed a night (facts.BACKUP_LATE)
TEST_LATE = 14 * 86400          # a machine's restore test (backup.restore_test, weekly): older than this is a gap
ORDER = {False: 0, None: 1, True: 2}    # gaps first


# ---- where the network's copy went ------------------------------------------------------
def record_copy(fleet, hosts=(), local=None, fetched=False, now=None, data=None):
    """Note where the network's copy was just stored: on these machines, in a folder
    (`backup --local`), or handed to a browser ("Fetch a copy"). Names and times only, and for each place which recovery key
    opens that copy: read from the copy itself (`data`), else from the store now. A note that cannot be written costs the copy nothing."""
    from . import cli
    now = int(now if now is not None else time.time())
    try:
        key = _recovery_in(data) if data is not None else recovery_public(fleet)
    except (KiwiError, OSError):
        key = None

    def note(state):
        rec = state.setdefault("copy", {})
        places = ["host " + n for n in hosts] + (["local"] if local else []) + (["fetched"] if fetched else [])
        for place in places:            # (unknown: no word for it, rather than the word of another copy)
            rec.setdefault("keys", {})[place] = key or "?"
        for name in hosts:
            rec.setdefault("hosts", {})[name] = now
        if local:
            rec["local"] = {"time": now, "dir": os.path.abspath(local)}
        if fetched:
            rec["fetched"] = now
    try:
        cli.change_state(fleet, note)
    except OSError as e:
        util.warn("where the network backup went is not noted (%s): kiwi-server recovery will not know it" % e)


def _sum(public):
    return hashlib.sha256(public.encode()).hexdigest()[:16]


def _recovery_in(data):
    """Which recovery key opens a network backup (a sum of its public half), by its own list of keys; None for the passphrase kind."""
    try:
        files = backupmod.read_copy(data)[1]
    except KiwiError:
        return None
    key = dict(storemod.list_ways(files[storemod.RECIPIENTS].decode(errors="replace"))).get("recovery")
    return _sum(key) if key else None


def recovery_public(fleet):
    """Which recovery key opens the store now (a sum of its public half), or None. OSError: it cannot be told."""
    st = storemod.Store.for_fleet(fleet.path)
    key = dict(st.ways()).get("recovery") if st.exists() else None
    return _sum(key) if key else None


def age(seconds):
    s = max(0, int(seconds or 0))
    return (util.count(s // 60, "minute") if s < 5400 else util.count(s // 3600, "hour") if s < 172800
            else util.count(s // 86400, "day"))


def names(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""


# ---- what a machine is ------------------------------------------------------------------
REMADE = ("tor",)       # modules whose saved state is made anew without loss (tor: its guards and cache)


def keeps_data(mod):
    """Does this module keep something worth a backup? Its `backup:` block names paths or
    volumes. Not one whose snapshots are not brought back (vpn-server: the fleet keeps that),
    nor a path a template gives only with some settings (reverse-proxy's certificates), nor one with
    `aside: true` (dns: what was typed into Pi-hole goes along where there is a backup; no machine needs one for it)."""
    b = getattr(mod, "backup", None) or {}
    if not b or b.get("no_restore") or b.get("aside") or getattr(mod, "name", "") in REMADE:
        return False
    frozen = b.get("frozen") or {}
    items = [x for key in ("paths", "volumes") for x in list(b.get(key) or []) + list(frozen.get(key) or [])]
    return any(isinstance(x, dict) or not str(x).lstrip().startswith("{%") for x in items)


def _resolved(fleet, roles, ms):
    """{name: host with its modules and settings}. A machine whose settings do not resolve yet
    (not on the VPN yet: its WireGuard file is missing) gets its modules and their settings
    as written, over the modules' defaults: enough to say what it keeps and where it sends it."""
    from . import roles as rolesmod
    from kiwimodules.resolver import vpn_app
    from .config import deep_merge
    out = {}
    for h in fleet.hosts.values():
        if h.role not in roles:
            continue
        role = roles[h.role]
        try:
            rolesmod.resolve_settings(role, h, ms)
        except (KiwiError, KeyError, TypeError, ValueError, OSError):
            raw = h.role_settings_raw or {}
            if not role.stack or not isinstance(raw, dict):
                continue
            plain = {k: v for k, v in raw.items() if not isinstance(v, (dict, list))}
            try:
                wanted = raw.get("modules")
                wanted = role.default_modules(plain) if wanted is None else str(wanted).split() if isinstance(wanted, str) else wanted
                # a machine off the VPN (vpn: false): its presets' VPN app is left out, as at an apply
                if plain.get("vpn") is False and role.node_type != "master":
                    wanted = [m for m in wanted if m != "mesh"]
                else:
                    wanted, h.vpn_client_for, raw = vpn_app(ms, [str(m) for m in wanted], raw, role.node_type, h.hostname)
                without = ("vpn-client",) if plain.get("vpn") is False and role.node_type != "master" else ()
                h.modules = ms.resolve([str(m) for m in wanted], role.node_type, without)
                h.module_settings = {m: deep_merge(deep_merge({x.key: x.default for x in ms.get(m).settings},
                                                              role.defaults_for(m, plain)), raw.get(m) or {})
                                     for m in h.modules}
            except (KiwiError, KeyError, TypeError, ValueError, AttributeError):
                continue
        out[h.name] = h
    return out


def _is_master(h, roles):
    return h.role in roles and roles[h.role].node_type == "master"


def _servers(h):
    """The backup servers of a machine, as its backup settings name them."""
    s = h.module_settings.get("backup") or {}
    return [str(u) for u in list(s.get("servers") or []) + ([s["server"]] if s.get("server") else [])]


def _server_host(fleet, url):
    """The machine of a backup server's address (https://backup.lychee.home), or that address."""
    at = urllib.parse.urlsplit(url).hostname or url
    at = at[len("backup."):] if at.startswith("backup.") else at
    return next((h.name for h in fleet.hosts.values() if h.hostname == at), None) or next(
        (h.name for h in fleet.hosts.values() if h.name == at.split(".")[0]), at)


def _lan_ip(h):
    net = h.cfg.get("network") or {}
    if net.get("dhcp", True) or not net.get("address"):
        return ""
    return str(net["address"]).split("/")[0]




def rebuild_commands(h, fleet_arg):
    """What installs a machine anew from a terminal: one command per line. A machine its
    router gives an address is set up at the address it has right now."""
    f = fleet_arg
    if providers.installs(h.provider()):
        return "kiwi-server next %s %s --install-again" % (f, h.name)     # makes the media and installs it there
    if _lan_ip(h) or h.role == "master":
        last = "kiwi-server next %s %s" % (f, h.name)
    else:
        last = "kiwi-server apply %s %s --ssh %s@<its address> --new-host-key" % (f, h.name, h.admin["user"])
    return "kiwi-server build %s %s\n%s" % (f, h.name, last)


# ---- the checks -------------------------------------------------------------------------
def _check(cid, ok, say, text, fix="", do=(), info="", why=""):
    """A readiness check: `say` its row's (title, line), `info` what the row's ⓘ adds; `fix` says what to do in words; `do` the buttons that do it ([(label, do)], kiwiserver.ui's
    words: Kiwi Server and the control page draw them; the UX review of 8 Dec 2026, a gap names no place to walk to).
    `why`: the gap in two or three words, for Compliance, which names several machines in one line."""
    return dict({"id": cid, "ok": ok, "title": say[0], "line": say[1], "info": info, "text": text, "fix": fix,
                 "do": [{"label": label, "do": d} for label, d in do]}, **({"why": why} if why else {}))


# a machine's Disk unlock section in its Settings, and the button that leads there
UNLOCK_SETTINGS, UNLOCK_SECTION = "Disk unlock settings", "base:Disk+unlock"


def _settings(name, section):
    return "/hosts/%s?tab=settings&section=%s" % (name, section)


def _offsite(h):
    """Does this machine's backup server keep an offsite copy (backup-server.offsite_url)?"""
    return "backup-server" in h.modules and bool((h.module_settings.get("backup-server") or {}).get("offsite_url"))


def copy_check(fleet, state, applied, fleet_arg, now):
    rec = state.get("copy") or {}
    places = [(t, "on " + n) for n, t in sorted((rec.get("hosts") or {}).items()) if n in fleet.hosts]
    if (rec.get("local") or {}).get("time"):
        places.append((rec["local"]["time"], "in " + str(rec["local"].get("dir") or "a folder")))
    if rec.get("fetched"):
        places.append((rec["fetched"], "downloaded from the control page"))
    fix = "A network backup in a file can go on a USB stick, somewhere else than your machines."
    do = (("Back up now", "backup-now"), ("Backup to file…", "backup-file"))
    if not places:
        if applied or (fleet.defaults.get("backup") or {}).get("hosts"):
            return _check("copy", None, ("Network backup", "None noted on this controller"), "No network backup is noted here. One made by an older version, or on "
                                        "another controller, is not counted.", fix, do)
        return _check("copy", False, ("Network backup", "None made yet"), "No network backup has been made yet.", fix, do)
    newest = max(t for t, _w in places)
    where = names(w for t, w in places if t == newest)
    ago = ("Network backup", "%s ago, %s" % (age(now - newest), factsmod.listed(["in a folder" if w.startswith("in ") else w for t, w in places if t == newest], 34)))
    own = not any(not w.startswith("on ") for _t, w in places)
    if own:
        where += ". Every network backup is on your own machines: keep one somewhere else too"
    if now - newest > COPY_LATE:
        return _check("copy", False, ago, "The newest network backup is %s old (%s)." % (age(now - newest), where), fix, do)
    # which recovery key opens the newest one, place by place (a review, 25 Dec 2026)
    keys = rec.get("keys") or {}
    newest_at = ["host " + n for n, t in (rec.get("hosts") or {}).items() if t == newest and n in fleet.hosts]
    newest_at += [p for p, t in (("local", (rec.get("local") or {}).get("time")), ("fetched", rec.get("fetched"))) if t == newest]
    try:
        now_key = recovery_public(fleet)
    except OSError:
        now_key = "?"
    said = [keys[p] for p in newest_at if p in keys]
    if now_key and said and any(k != now_key for k in said):
        return _check("copy", False, ("Network backup", "For the old recovery key"), "The newest network backup opens with the old "
                      "recovery key only, or that cannot be told. Back up now, and keep the old one until then.", fix, do)
    gone = backupmod.missing(fleet)
    if gone:
        return _check("copy", False, ("Network backup", "Incomplete: %s missing" % factsmod.listed(gone, 30)),
                      "The network backup is without %s: named in backup.extra, and not there." % names(gone),
                      "Put it back, or take it out of backup.extra in the fleet file.", do)
    fetch = fetch_from(fleet, state)
    from . import copylogin
    alone = any("control" in (h.modules or []) for h in fleet.hosts.values()) and not copylogin.read(fleet.resolve_path("secrets"))
    more = ["Every one is on your own machines: keep one elsewhere too."] if own else []
    more += ["A new machine can fetch it from %s (%s)." % fetch] if fetch else \
        ["Log in to the control page once: a new machine can fetch it from then on."] if alone else []
    return _check("copy", True, ago, "The network backup was stored %s ago, %s.%s" % (
        age(now - newest), where, " A new machine can fetch it from %s (%s)." % fetch if fetch else
        " Log in to the control page once with its password: from then on a new machine can fetch it itself." if alone else ""), fix, info=" ".join(more))


def fetch_from(fleet, state):
    """(machine, address) a new machine can fetch the network backup from when the control node is lost (copylogin.py): a
    master first, which answers from everywhere. None: no machine lets it in yet."""
    from . import copylogin, remote
    kept = ((state.get("copy") or {}).get("hosts") or {})
    found = []
    for n in copylogin.ready(copylogin.read(fleet.resolve_path("secrets")), state, kept):
        h = fleet.hosts.get(n)
        if h is None or "control" in (h.modules or []):
            continue
        public = str(remote.public_address(h) or "")
        address = public or _lan_ip(h)
        if address:
            port = int((h.admin or {}).get("ssh_port") or 22)
            found.append((not public, n, address + ("" if port == 22 else ":%d" % port)))
    return min(found)[1:] if found else None


def new_check(new):
    """The machines that were never installed, in one line: no gap, and nothing of them is judged below."""
    return [_check("new", None, ("Not installed yet", names(new) if len(names(new)) <= 40 else factsmod.listed(new, 40)), "%s %s not installed yet: checked once %s." % (
        names(new), "is" if len(new) == 1 else "are", "it is" if len(new) == 1 else "they are"), "",
        (("Open", "/hosts/%s" % new[0]) if len(new) == 1 else ("Machines", "/machines?q=state:new"),))] if new else []


def plan_check(fleet, ms, hosts, fleet_arg, now, new):
    """What the settings of the machines never installed leave open for their data, in one line: no gap (nothing of them can
    be lost yet), and better known before their first apply than after it."""
    bare = [c for c in data_checks(fleet, ms, hosts, None, None, fleet_arg, now) if c["ok"] is False and c["id"].partition(":")[2] in new]
    if not bare:
        return []
    who = [c["id"].partition(":")[2] for c in bare]
    one = len(who) == 1
    return [_check("plan", None, ("Backup not planned", factsmod.listed(who, 40)), "%s will keep data, and no other machine is set to back it up." % names(who),
                   "Give %s the backup app and a backup server before the first apply." % ("it" if one else "them"),
                   [(d["label"], d["do"]) for d in bare[0]["do"]] if one else (("Machines", "/machines?q=state:new"),))]


def data_checks(fleet, ms, hosts, said, looked, fleet_arg, now):
    out = []
    for h in hosts.values():
        mods = [m for m in h.modules if keeps_data(ms.get(m))]
        if not mods:
            continue
        cid, n = "data:" + h.name, h.name
        title = "Backup of %s" % n
        if "backup" not in h.modules:
            out.append(_check(cid, False, (title, "Not backed up: %s" % factsmod.listed(mods, 34)), "%s keeps data (%s) and has no backup. If it is lost, that data is gone."
                              % (n, ", ".join(mods)),
                              "Give %s the backup app, with a machine that has the backup-server app as its backup "
                              "server, then apply it." % n, (("Apps…", _settings(n, "parts")),)))
            continue
        servers = [_server_host(fleet, u) for u in _servers(h)]
        others = [s for s in servers if s != n]
        if not servers:
            out.append(_check(cid, False, (title, "No backup server set"), "%s has the backup app but no backup server." % n,
                              "Name a machine with the backup-server app as its backup server.",
                              (("Backup settings", _settings(n, "mod:backup")),)))
            continue
        if not others and not _offsite(h):
            out.append(_check(cid, False, (title, "Only on %s itself" % n), "%s keeps its backups only on itself. If it is lost, they are gone too." % n,
                              "Add another machine with the backup-server app to its backup servers, or an offsite copy "
                              "to its own, then apply it.",
                              (("Backup settings", _settings(n, "mod:backup")),), why="Only on itself"))
            continue
        from . import cli           # (a backup server takes every machine that names it, its list or not)
        refusing = [s for s in others if s in hosts and "backup-server" in hosts[s].modules
                    and h.hostname not in cli.backup_clients_of(hosts[s])]
        if refusing:
            out.append(_check(cid, False, (title, "Refused by %s" % names(refusing)), "%s does not take the backups of %s." % (names(refusing), n),
                              "Add %s to the backup clients of %s, then apply %s."
                              % (h.hostname, names(refusing), names(refusing)),
                              (("Backup server settings", _settings(refusing[0], "mod:backup-server")),), why="Refused by its server"))
            continue
        to = names(others) if others else "itself, with an offsite copy"
        o = said.get(n) if said is not None else None
        b = ((o or {}).get("facts") or {}).get("backup") if o and o.get("ok") else None
        late, now_ = "Is %s on?" % to, (("Back up now", "backup-now:" + n),)
        if said is None:
            out.append(_check(cid, True, (title, "Every night, to %s" % factsmod.listed(others, 30) if others else "Every night, with an offsite copy"),
                              "%s backs up every night, to %s." % (n, to)))
        elif o and not o.get("ok"):
            out.append(_check(cid, None, (title, "Not known: it was unreachable"), "%s was unreachable at the last status check: when it last backed up is not known."
                              % n, "Check that it is on.", (("Check now", "check:" + n),)))
        elif not b:
            out.append(_check(cid, None, (title, "Not known: it reported none"), "The last status check said nothing about the backups of %s." % n, "",
                              (("Check now", "check:" + n), ("Apply", "apply:" + n))))
        elif b.get("held"):
            out.append(_check(cid, False, (title, "On hold until you choose"), "%s holds its backups: %s" % (n, b["held"]),
                              "Restore all, or back up without restoring: with its backups.", (("Its backups", "/hosts/%s?tab=backups" % n),), why="On hold"))
        elif not b.get("last") or b.get("age") is None:
            out.append(_check(cid, False, (title, "None yet"), "%s has no backup yet." % n, late, now_))
        else:
            ago = b["age"] + max(0, now - looked) if looked else b["age"]
            if ago > DATA_LATE:
                out.append(_check(cid, False, (title, "%s old" % age(ago)), "The last backup of %s is %s old." % (n, age(ago)), late, now_))
            else:
                out.append(_check(cid, True, (title, "%s ago, to %s" % (age(ago), factsmod.listed(others, 30)) if others else
                                               "%s ago, with an offsite copy" % age(ago)), "%s last backed up %s ago, to %s." % (n, age(ago), to)))
    return out


def restore_checks(fleet, ms, hosts, applied, said, looked, now, alone=False):
    """Does each machine with backups test that they can be restored (backup.restore_test), and what
    did its last test find? GDPR Art. 32(1)(d), "regularly testing" (docs/design/compliance.md,
    proposal 4). One line a machine; its parts take turns, a test a week. `alone`: also of a machine that keeps its backups
    only on itself (Compliance asks whether a restore was tested; here the gap is where the backups are, data_checks)."""
    out = []
    for h in hosts.values():
        if "backup" not in h.modules or not any(keeps_data(ms.get(m)) for m in h.modules):
            continue
        n, cid = h.name, "restore:" + h.name
        title = "Restore test, %s" % n
        servers = [_server_host(fleet, u) for u in _servers(h)]
        if not servers or not alone and not [s for s in servers if s != n] and not _offsite(h):
            continue        # no backup server but itself: the data check says so
        if str((h.module_settings.get("backup") or {}).get("restore_test") or "off") != "weekly":
            out.append(_check(cid, None, (title, "Off"), "%s does not test whether its backups can be restored." % n,
                              "Set Restore test to weekly, then apply it.", (("Backup settings", _settings(n, "mod:backup")),)))
            continue
        o = said.get(n) if said is not None else None
        b = ((o or {}).get("facts") or {}).get("backup") if o and o.get("ok") else None
        if not b:
            out.append(_check(cid, None, (title, "Weekly, last result unknown"), "%s tests a restore of its backups every week. What its last test found is %s."
                              % (n, "known after a status check" if o is None else "not known: it was unreachable"),
                              "", (("Check now", "check:" + n),)))
            continue
        if b.get("test_on") is False:
            out.append(_check(cid, None, (title, "Starts with the next apply"), "%s is set to test a restore of its backups every week, and does not yet." % n,
                              "Its restore test comes with an apply.", (("Apply", "apply:" + n),)))
            continue
        # each part's last test, of the parts it still has
        tests = [t for t in b.get("tests") or [] if isinstance(t, dict) and t.get("part") in h.modules]
        later = max(0, now - looked) if looked else 0

        def ago(t):
            return t["age"] + later if t.get("age") is not None else None

        def when(seconds):
            return "%s ago" % age(seconds) if seconds is not None else "at a time not known"
        missed = b.get("test_missed") or {}
        newest = min(tests, key=lambda t: ago(t) if ago(t) is not None else float("inf")) if tests else None
        # a test that kept giving way to a backup or a restore (it waits six hours, and one that starts stops it)
        gave_way = (missed.get("age") is not None and (newest is None or ago(newest) is None or missed["age"] + later < ago(newest)))
        why_late = (" Its test kept giving way to a backup or a restore that ran at the same time (last %s)."
                    % when(missed["age"] + later) if gave_way else "")
        fix_late = ("A test waits six hours for a backup; a backup that starts stops a test. When the backups of %s run "
                    "and how long they take: with its backups." % n if gave_way else
                    "Is %s on? Its test runs once a week, after its nightly backup." % n)
        do_late = (("Its backups", "/hosts/%s?tab=backups" % n),) if gave_way else (("Check now", "check:" + n),)
        if not tests:
            since = applied.get(n)
            if isinstance(since, (int, float)) and now - since > TEST_LATE:
                out.append(_check(cid, False, (title, "None yet"), "%s has not tested a restore of its backups yet.%s" % (n, why_late),
                                  fix_late if gave_way else "Its restore test comes with an apply. A test needs a first backup.",
                                  do_late if gave_way else (("Apply", "apply:" + n),)))
            else:
                out.append(_check(cid, None, (title, "First one within a day of its first backup"), "%s has not tested a restore of its backups yet. The first test runs "
                                             "within a day of its first backup.%s" % (n, why_late)))
            continue
        failed = sorted((t for t in tests if not t.get("ok") and not t.get("untested")),
                        key=lambda t: ago(t) if ago(t) is not None else float("inf"))
        if failed:
            f = failed[0]
            more = [t["part"] for t in failed[1:]]
            out.append(_check(cid, False, (title, "%s failed, %s" % (f["part"], when(ago(f)))), "%s: restore of %s last tested %s, failed: %s.%s" % (
                n, f["part"], when(ago(f)), f.get("why") or "no reason given",
                " The last test of %s failed too." % names(more) if more else ""),
                "An app that failed once is tested again the next day.",
                (("Back up now", "backup-now:" + n), ("Its backups", "/hosts/%s?tab=backups" % n)), info="%s failed too." % names(more) if more else ""))
            continue
        if ago(newest) is None or ago(newest) > TEST_LATE:
            out.append(_check(cid, False, (title, "Last one %s" % when(ago(newest))), "%s: restore last tested %s.%s" % (n, when(ago(newest)), why_late), fix_late, do_late))
            continue
        # parts it could not test (no room for their database part): not a fault of the backups, not known either
        untested = [t for t in tests if t.get("untested")]
        passed = [t for t in tests if t.get("ok")]
        if passed:
            last = min(passed, key=lambda t: ago(t) if ago(t) is not None else float("inf"))
            what = ["%s files" % last.get("files", 0), factsmod.human(int(last.get("bytes") or 0) // 1024)]
            if last.get("read"):
                what.append("read without writing them: too big for the scratch folder")
            if last.get("dump"):
                what.append("its database dump whole")
            frm = " from %s" % _server_host(fleet, "https://" + last["server"]) if last.get("server") else ""
            line, found = "%s passed, %s" % (last["part"], when(ago(last))), "%s: %s." % (last["part"], ", ".join(what))
            text = "%s: restore last tested %s, ok (%s%s: %s)." % (n, when(ago(last)), last["part"], frm, ", ".join(what))
        else:
            line, found = "", ""
            text = "%s has not been able to test a restore of its backups." % n
        if untested:
            u = untested[0]
            out.append(_check(cid, None, (title, "%s could not be tested" % u["part"]), text + " %s could not be tested: %s." % (u["part"], u.get("why") or "no reason given"),
                              "Free room on the disk of %s for that app's database: the test needs it once a week, "
                              "besides a twentieth of the disk." % n))
            continue
        out.append(_check(cid, True, (title, line), text, info=found))
    return out


def _place(h, roles):
    """Where a machine stands, for "elsewhere": a rented one (a master that is not at home, any machine at a hosting provider:
    Host.provider) is "hoster", not at home; else the site it reports from, or its network.site (home by default;
    cli.site_of)."""
    role = roles.get(h.role)
    if not (h.role_settings or {}).get("at_home") and (h.provider() or role is not None and role.node_type == "master"):
        return "hoster"
    return unlockmod._site(h)


def _apart(a, b, roles):
    """Do two machines stand at different places, so that a copy on one is left when the other's place is lost? Two rented
    ones do at two providers, or where a person named two sites for them; else nobody can tell, and it is one place."""
    if _place(a, roles) != _place(b, roles):
        return True
    if _place(a, roles) != "hoster":
        return False
    sites = {unlockmod._site(a), unlockmod._site(b)}
    return bool(a.provider() and b.provider() and a.provider() != b.provider()) or len(sites) > 1 and "home" not in sites


def copies_seen(fleet, h, hosts, said, looked, now):
    """The copies of a machine's data the last look saw: [(to, age in seconds, -1 where there is none yet, None where
    nobody said)], to each backup server, and "" for the offsite copy of one."""
    later = max(0, now - looked) if looked else 0

    def facts(name):
        o = (said or {}).get(name) or {}
        return (o.get("facts") or {}) if o.get("ok") else None

    def age_of(it):
        return None if it is None else it["age"] + later if it.get("last") and it.get("age") is not None else -1
    mine = (facts(h.name) or {}).get("backup")
    by = {_server_host(fleet, "https://" + str(c.get("server"))): c for c in (mine or {}).get("copies") or []}
    out = []
    for s in dict.fromkeys(_server_host(fleet, u) for u in _servers(h)):
        there = age_of(by.get(s) or {}) if mine else None
        out.append((s, there))
        if s in hosts and _offsite(hosts[s]):       # (no newer there than what this machine brought to its server)
            both = (there, age_of(((facts(s) or {}).get("backup_store") or {}).get("offsite")))
            out.append(("", None if None in both else -1 if -1 in both else max(both)))
    return out


def survives(fleet, roles, hosts, h, site=False):
    """Are there backups of this machine left when it is lost, or, with `site`, its whole site? On another machine (at
    another site), or in the offsite copy of a backup server."""
    m = hosts.get(h.name)
    servers = [_server_host(fleet, u) for u in _servers(m)] if m is not None and "backup" in m.modules else []
    if any(_offsite(hosts[x]) for x in servers if x in hosts):
        return True
    return any(x != h.name and (not site or x not in fleet.hosts or _apart(fleet.hosts[x], h, roles)) for x in servers)


def copies_check(fleet, roles, ms, hosts, said=None, looked=None, now=None):
    """3-2-1 (the owner, 19 Nov): the data, two copies of it, one of them elsewhere. One line for
    the network; a machine with no backup at all is a gap of its own (data_checks), and as long as there is
    one, or none keeps data, nothing here says that all is well. A backup server's offsite copy is a copy, and elsewhere.
    Well only where the last look saw every one of them: an address in the settings is no copy (backlog 249)."""
    few, home_only, without, kept, late, unseen = [], [], 0, 0, [], []
    for h in sorted(hosts.values(), key=lambda x: x.name):
        if not any(keeps_data(ms.get(m)) for m in h.modules):
            continue
        servers = list(dict.fromkeys(_server_host(fleet, u) for u in _servers(h))) if "backup" in h.modules else []
        others = [x for x in servers if x != h.name]
        offsite = any(_offsite(hosts[x]) for x in servers if x in hosts)
        if not others and not offsite:
            without += 1
            continue
        kept += 1
        if len(servers if offsite else others) + (1 if offsite else 0) < 2:
            few.append(h.name)
        if not offsite and all(o in fleet.hosts and not _apart(fleet.hosts[o], h, roles) for o in others):
            home_only.append(h.name)
        seen = [(to or "offsite", ago) for to, ago in copies_seen(fleet, h, hosts, said, looked, now or time.time())]
        late += [(h.name, to) for to, ago in seen if ago is not None and not 0 <= ago <= DATA_LATE]
        unseen += [h.name] if any(ago is None for _to, ago in seen) else []
    if not few and not home_only:
        if not kept:
            return []
        if late:
            n, to = late[0]
            return [_check("copies", False, ("3-2-1 backups", "No fresh copy of %s %s" % (n, "offsite" if to == "offsite" else "on %s" % to)),
                           "3-2-1 (two copies, one elsewhere): no copy from the last 36 hours: %s." % names(
                               "%s %s" % (a, "offsite" if b == "offsite" else "on %s" % b) for a, b in late),
                           "Is the backup server on, and the place of its offsite copy reachable?")]
        if unseen:
            return [_check("copies", None, ("3-2-1 backups", "Set up, not seen yet: %s" % factsmod.listed(unseen, 28)),
                           "3-2-1 (two copies, one elsewhere) is set up. The last status check did not say that every copy is there: %s."
                           % names(unseen), "", (("Check now", "check:" + unseen[0]),))]
        return [_check("copies", True, ("3-2-1 backups", "Two copies, one of them elsewhere"), "%s keeps two copies of it, one of them elsewhere (3-2-1)."
                       % ("Every machine that backs up its data" if without else "Every machine with data"))]
    bits = []
    if few:
        bits.append("%s keep%s one copy only" % (names(few), "s" if len(few) == 1 else ""))
    if home_only:
        bits.append("%s keep%s every copy in the same place as the machine" % (names(home_only), "s" if len(home_only) == 1 else ""))
    return [_check("copies", None, ("3-2-1 backups", "One copy only: %s" % factsmod.listed(few, 32) if few else
                                    "No copy elsewhere: %s" % factsmod.listed(home_only, 28)), "3-2-1 (two copies, one elsewhere): %s." % "; ".join(bits),
                   "An offsite copy at an outside provider, or a second backup server at another site (a machine "
                   "at a branch office, for one), keeps a copy when one site burns.")]


def unlock_checks(fleet, hosts, fleet_arg, new=()):
    want = [h for h in fleet.hosts.values() if ((h.cfg.get("unlock") or {}).get("rings")) and h.name not in new]
    if not want:
        return []

    def resolve(x):
        if x.name not in hosts:
            raise KiwiError("not resolved")
    try:
        servers = unlockmod.ring_servers(fleet, resolve)
    except KiwiError as e:
        return [_check("unlock:" + h.name, None, ("Unlock of %s" % h.name, "Its Tang servers are not known"), "Which Tang servers unlock the disk of %s is not clear: %s." % (h.name, e))
                for h in want]
    out = []
    for h in want:
        cfg = h.cfg.get("unlock") or {}
        rings = [str(r) for r in cfg.get("rings") or []]
        need = int(cfg.get("threshold") or 1)
        missing = [r for r in rings if r not in servers]
        where = {r: servers[r][0].name for r in rings if r in servers and not isinstance(servers[r][0], unlockmod.OperatorRing)}
        machines = sorted(set(where.values()))
        weak = [m for m in machines if sum(1 for r in rings if r not in missing and where.get(r) != m) < need]
        cid, title = "unlock:" + h.name, "Unlock of %s" % h.name
        alone = "If %s is lost, it waits for its LUKS password." % " or ".join(weak)
        if machines and not missing and all(m in new for m in machines):
            out.append(_check(cid, None, (title, "Automatic once %s is installed" % names(machines)), "%s waits for its LUKS password at a start until %s, "
                              "which runs its Tang server, is installed." % (h.name, names(machines)), "",
                              (("Unlock disk", "run:unlock:" + h.name),) if unlockmod.takes_password(h) else ()))
        elif missing:
            out.append(_check(cid, False, (title, "Tang server %s runs nowhere" % factsmod.listed(missing, 24)), "No machine runs the Tang server %s of %s: its disk does not unlock automatically."
                              % (names(missing), h.name),
                              "Give a machine the tang app with that Tang server, or take the Tang server out of its Disk unlock settings.",
                              ((UNLOCK_SETTINGS, _settings(h.name, UNLOCK_SECTION)),)))
        elif weak and not [x for x in fleet.hosts.values() if x.role == "node" and unlockmod._lan(x) and x is not h and x.name not in machines
                           and unlockmod._site(x) in {unlockmod._site(fleet.hosts[m]) for m in machines}]:
            # (nothing a person could set up now: no gap; the first-use walk said "2 gaps" to everyone with one machine on site)
            out.append(_check(cid, None, (title, "Depends on %s alone" % " or ".join(weak)), "If %s is lost, %s waits for its LUKS password at its next start."
                              % (" or ".join(weak), h.name),
                              "One more encrypted machine on site with a static IP address unlocks it too.",
                              (("Unlock disk", "run:unlock:" + h.name),) if unlockmod.takes_password(h) else (), info=alone))
        elif weak:
            out.append(_check(cid, False, (title, "Depends on %s alone" % " or ".join(weak)), "If %s is lost, %s waits for unlock at its next start until someone types its LUKS password."
                              % (" or ".join(weak), h.name),
                              "Give %s a Tang server on one more machine, then apply it. Until then Unlock disk opens it." % h.name,
                              ((UNLOCK_SETTINGS, _settings(h.name, UNLOCK_SECTION)), ("Unlock disk", "run:unlock:" + h.name)), info=alone))
        elif machines:
            out.append(_check(cid, True, (title, "Automatic, also with one Tang server lost"), "The disk of %s still unlocks automatically when one of %s is lost."
                              % (h.name, names(machines))))
        else:
            out.append(_check(cid, True, (title, "With Unlock disk, from this controller"), "The disk of %s unlocks with the help of this controller (Unlock disk)." % h.name))
    return out


def start_alone(fleet, hosts, servers, off=(), on=()):
    """Which machines come up by themselves when every machine of the fleet starts at once,
    as after a power cut: (the ones that do, the ones that stay locked). A machine starts
    alone when its disk needs no ring, or when enough of its rings are on machines that
    start alone. A ring that has to be forwarded needs the control node up and open. An encrypted
    one without a ring waits for its password: from the control node where that sends it, else from a
    person. `off`: machines that stay off; `on`: ones a person unlocked."""
    control = next((h for h in hosts.values() if "control" in (h.modules or [])), None)
    opens_control = set()       # the machines whose rings open the control node's keys after a restart (any one)
    if control is not None:
        for ring in unlockmod.control_rings(control):
            if ring in servers and not isinstance(servers[ring][0], unlockmod.OperatorRing):
                opens_control.add(servers[ring][0].name)
    needs = {}
    for h in fleet.hosts.values():
        cfg = h.cfg.get("unlock") or {}
        rings = [str(r) for r in cfg.get("rings") or []] if not unlockmod.waits_for_a_person(h) else []      # (At boot: it waits)
        if h.name in on:
            continue
        if not rings:
            if unlockmod._encrypted(h):
                sends = control is not None and control is not h and unlockmod.takes_password(h) and unlockmod.opened_unasked(h)
                needs[h.name] = (1, [({control.name}, set(opens_control))] if sends else [])
            continue
        via, givers = cfg.get("via") or {}, []
        for r in rings:
            if r not in servers or isinstance(servers[r][0], unlockmod.OperatorRing):
                continue                        # nobody serves it, or a person's computer does
            who, any_of = {servers[r][0].name}, set()
            if str(via.get(r) or "").startswith("http://127.0.0.1:"):
                if any(op is servers[r][0] and ring == r for op, ring, _v, _p in unlockmod.openers(h, servers)):
                    givers.append((who, set()))     # the ring's own machine opens the way: it needs nothing else
                    continue
                if control is None or not opens_control:
                    continue                    # forwarded by hand: not by itself
                who |= {control.name}
                any_of = set(opens_control)     # and one machine whose ring opens the control node
            givers.append((who, any_of))
        if unlockmod.control_sends(h, control):     # Tang silent: the control node sends its LUKS password
            givers.append(({control.name}, set(opens_control)))
        needs[h.name] = (int(cfg.get("threshold") or 1), givers)
    up = {h.name for h in fleet.hosts.values() if h.name not in needs and h.name not in off}
    grew = True
    while grew:
        grew = False
        for name, (need, givers) in needs.items():
            if name not in up and name not in off and \
                    sum(1 for g, a in givers if g <= up and (not a or a & up)) >= need:
                up.add(name)
                grew = True
    return up, sorted(n for n in needs if n not in up and n not in off)


def passwords(fleet, hosts, servers, stuck, off=()):
    """The machines a person unlocks after a power cut, so that all of `stuck` come up one after the other: those that no Tang
    server unlocks, and one of those that unlock each other (two machines on site; the control node of them)."""
    control = next((h.name for h in hosts.values() if "control" in (h.modules or [])), "")
    # (one that the control node sends its password follows the control node)
    first = [n for n in stuck if not unlockmod.wanted(fleet.hosts[n]) and not (
        control and n != control and unlockmod.takes_password(fleet.hosts[n]) and unlockmod.opened_unasked(fleet.hosts[n]))]
    left = start_alone(fleet, hosts, servers, off=off, on=first)[1]
    while left:
        # (the one that brings up the most; of equals the control node)
        one = min(left, key=lambda n: (len(start_alone(fleet, hosts, servers, off=off, on=first + [n])[1]), n != control, n))
        first.append(one)
        left = start_alone(fleet, hosts, servers, off=off, on=first)[1]
    return sorted(first, key=lambda n: (n != control, n))


def power_cut_checks(fleet, hosts, fleet_arg, new=()):
    """After a power cut every machine of a home starts at once. Do they all come back?"""
    if not any((h.cfg.get("unlock") or {}).get("rings") for h in fleet.hosts.values() if h.name not in new):
        return []

    def resolve(x):
        if x.name not in hosts:
            raise KiwiError("not resolved")
    try:
        servers = unlockmod.ring_servers(fleet, resolve)
    except KiwiError:
        return []                   # the unlock checks say what is unclear
    up, stuck = start_alone(fleet, hosts, servers, off=new)
    fix = ("Give one of them a Tang server on a machine whose own disk needs none: a small board without disk "
           "encryption that is always on does.")
    if stuck:
        first = passwords(fleet, hosts, servers, stuck, off=new)
        rest, one = [n for n in stuck if n not in first], len(first) == 1
        return [_check("power-cut", None, ("Power cut", "%s wait%s for %s" % (
            factsmod.listed(first, 22), "s" if one else "", "its LUKS password" if one else "LUKS passwords")), "After a power cut that stops every machine, %s wait%s for %s%s." % (
            names(first), "s" if one else "", "its LUKS password" if one else "their LUKS passwords",
            "; then %s unlock%s automatically" % (names(rest), "s" if len(rest) == 1 else "") if rest else ""),
            fix, tuple(("Unlock disk" if one else "Unlock %s" % n, "run:unlock:" + n) for n in first if unlockmod.takes_password(fleet.hosts[n]))
            or ((UNLOCK_SETTINGS, _settings(first[0], UNLOCK_SECTION)),),
            info="Then %s unlock%s automatically." % (names(rest), "s" if len(rest) == 1 else "") if rest else "")]
    # the machines that hold it together: with one of them off, others stay locked
    ringed = {s[0].name for s in servers.values() if not isinstance(s[0], unlockmod.OperatorRing)}
    weak = {}
    for m in sorted(ringed):
        lost = start_alone(fleet, hosts, servers, off=(m, *new))[1]
        if lost:
            weak[m] = lost
    if weak:
        m, lost = sorted(weak.items(), key=lambda x: -len(x[1]))[0]
        return [_check("power-cut", False, ("Power cut", "Without %s, %s stay%s locked" % (
            m, factsmod.listed(lost, 22), "s" if len(lost) == 1 else "")), "After a power cut every machine comes back automatically, as long as %s starts too. "
                       "If it is off or broken then, %s wait%s for unlock." % (m, names(lost), "s" if len(lost) == 1 else ""),
                       "Give %s a Tang server on one more machine that starts without one itself." % names(lost),
                       ((UNLOCK_SETTINGS, _settings(sorted(lost)[0], UNLOCK_SECTION)),))]
    return [_check("power-cut", True, ("Power cut", "Every machine comes back automatically"), "After a power cut every machine comes back automatically, also with one of the "
                   "machines that run a Tang server off.")]


def endpoint_check(fleet, roles, master):
    """What the network's machines and devices call the master on the Internet (vpn-server.wg_host): behind an IP address
    nobody finds it at another one. Said while the network hangs on this master alone, or a machine stands somewhere else
    than the others: that one is reached through the VPN only. Nothing with a second master and every machine at one place."""
    from . import ddns
    at = str(((master.role_settings_raw or {}).get("vpn-server") or {}).get("wg_host") or "")
    if not at or master.name not in [m.name for m in fleet.masters()]:      # (a standby has its master's)
        return []
    n, title = master.name, "Public endpoint of %s" % master.name
    if len(at.split()) > 1:
        return [_check("master-endpoint:" + n, False, (title, "An address is missing"),
                       "The VPN server on %s needs an address." % n, "Set wg_host to its IP address or name.",
                       (("VPN server settings", _settings(n, "mod:vpn-server")),))]
    if ddns.is_name(at):
        return [_check("master-endpoint:" + n, True, (title, "A name: it can move to another IP address"),
                       "%s is reached by the name %s: pointed at another IP address, everyone finds it there." % (n, at))]
    machines = [h for h in fleet.hosts.values() if not _is_master(h, roles)]
    places = {_place(h, roles) for h in machines}
    if len(fleet.masters()) > 1 and len(places) < 2:
        return []
    return [_check("master-endpoint:" + n, False, (title, "An IP address: nobody finds it at another one"),
                   "The network connects to %s at the IP address %s. When it gets another one, no machine and no device finds it, and "
                   "one at another site cannot be reached to tell it." % (n, at),
                   "Point a DNS name at it, set that as its public endpoint and apply every machine while it still answers.",
                   (("VPN server settings", _settings(n, "mod:vpn-server")),))]


def master_checks(fleet, roles, hosts, applied, fleet_arg, new=()):
    out = []
    control = any("control" in h.modules for h in hosts.values())
    for h in fleet.hosts.values():
        if not _is_master(h, roles) or h.name in new:
            continue
        n, m = h.name, hosts.get(h.name)
        if m is not None and "vpn-server" in (m.modules or []):
            if os.path.isfile(wgplain.state_path(fleet, wgplain.owner(m))):
                out.append(_check("master-vpn:" + n, True, ("VPN of %s" % n, "The network keeps a copy of its keys"), "The network keeps a copy of the VPN state of %s: set up again, "
                                                           "it knows every device and machine." % n))
            elif wgplain.gone(fleet, wgplain.owner(m)):         # (its Apply is refused: wgplain.there)
                out.append(_check("master-vpn:" + n, False, ("VPN of %s" % n, "Its keys are missing here"),
                                  "The VPN keys of %s are missing in the network's data. The VPN runs on, but %s cannot be updated and no "
                                  "device can be added or removed." % (n, n), "Restore the network backup that has them."))
            else:
                out.append(_check("master-vpn:" + n, False, ("VPN of %s" % n, "No copy of its keys"),
                                  "The network has no copy of the VPN state of %s. Set up again, it would not know your "
                                  "devices: each would need its WireGuard config again." % n,
                                  "Apply it once: it keeps a copy.", (("Apply", "apply:" + n),)))
        out += endpoint_check(fleet, roles, h)
        if systems.get(h.target).IN_RAM:
            timer = os.path.isfile(os.path.join(backupmod._user_units(), ram_t._unit(fleet.path) + ".timer"))
            if control or timer:
                out.append(_check("master-watch:" + n, True, ("%s in memory" % n, "Applied after each reboot"), "%s runs in memory. After a reboot %s applies it "
                                  "automatically." % (n, "the control node" if control else "this controller's timer")))
            else:
                out.append(_check("master-watch:" + n, False, ("%s in memory" % n, "Empty after a reboot until applied"),
                                  "%s runs in memory. After a reboot it waits empty until it is applied, and "
                                  "nothing does that automatically." % n,
                                  "A control node does it automatically: give one of your machines the control app."))
        # a master that stops answering: told about, or restarted at its provider (watchdog.py)
        from . import watchdog
        try:
            after, do = watchdog.policy(fleet, watchdog.kind(h, roles), h)       # its own runbook line first, as the control node reads it
            delay = util.count(math.ceil(after), "minute")      # the look counts whole minutes
            checked = "Checked after %s, not rebooted" % delay
            detail = "After %s the control node checks why %s is unreachable. Outage alerts have their own delay." % (delay, n)
            if any(s.standby_endpoint for s in fleet.standbys(n)):
                detail += " Devices may use the standby master even without a reboot."
        except KiwiError as e:
            do, error = None, str(e)
        if n in applied and not control:
            out.append(_check("master-gone:" + n, False, ("Outage of %s" % n, "Nobody is told: no control node"), "Nothing checks whether %s is reachable: this network has no "
                              "control node." % n, "A control node runs a status check every ten minutes and "
                              "says so on its page.", (("Set up control node…", "control-setup"),)))
        elif n in applied and do is None:
            out.append(_check("master-gone:" + n, False, ("Outage of %s" % n, "Runbook cannot be read"),
                              "The control node cannot read the runbook for %s (%s)." % (n, error), "Check the runbook in the fleet file."))
        elif n in applied and not watchdog.at_provider(h):
            out.append(_check("master-gone:" + n, None, ("Outage of %s" % n, checked),
                              detail + " It cannot reboot it through a hosting provider.",
                              "Reboot it yourself where it stands or in its hosting provider's panel."))
        elif n in applied and do == "tell":
            out.append(_check("master-gone:" + n, None, ("Outage of %s" % n, checked), detail + " It does not reboot it.",
                              "To allow a reboot, choose Restart in the runbook and log in at the hosting provider.",
                              (("Runbook", "/settings?section=base:Runbook"), ("Its settings", _settings(n, "base:Machine")))))
        elif n in applied:
            known = watchdog.rebootable(h)
            line = "Reboot attempted after %s" % delay if known else "No login at its hosting provider"
            out.append(_check("master-gone:" + n, bool(known), ("Outage of %s" % n, line),
                              detail + (" It tries to reboot it at its hosting provider, at most three times a day. The login must still work."
                                        if known else " It cannot reboot it without a login at its hosting provider."),
                              "" if known else "Log in once, in the master's settings.",
                              () if known else (("Its settings", _settings(n, "base:Machine")),)))
        where = h.provider()
        if providers.installs(where):
            out.append(_check("master-install:" + n, True, ("Reinstall of %s" % n, "From here, at %s" % providers.get(where).name), "%s can be installed again at %s from here, with one button."
                              % (n, providers.get(where).name)))
        else:
            out.append(_check("master-install:" + n, True, ("Reinstall of %s" % n, "By hand, from its install media"), "%s is installed again from its install media by hand: at "
                                                           "your hosting provider, or from a USB stick." % n))
    return out


def control_checks(fleet, hosts):
    """Two masters in use (docs/design/two-masters.md): the control node has a place on each, or the control page
    goes with the one master it is on (config.Fleet.control_on_one)."""
    every = fleet.masters()
    if len(every) < 2:
        return []
    from .config import control_on_one_words
    out = []
    for h in hosts.values():
        mods = h.modules or []
        if "control" not in mods:
            continue
        x = fleet.control_on_one(h)
        if x is not None:
            what, fix = control_on_one_words(x[0].name, [m.name for m in x[1]], h.name, h)
            out.append(_check("control-places:" + h.name, False, ("Control page", "Only on the VPN of %s" % x[0].name), what + ".", fix[:1].upper() + fix[1:] + "."))
        elif "mesh" in mods:
            out.append(_check("control-places:" + h.name, True, ("Control page", "On the VPN of %s and %s" % (every[0].name, every[1].name)), "%s, the control node, is on the VPN of %s and of %s: with "
                              "one of them unreachable, the control page still answers." % (h.name, every[0].name, every[1].name)))
    return out


WAYS_MOST = 4       # whose keys open the secret store, named in its check; Controllers has all of them
WAY_WORDS = {"control": "the control node", "desktop": "the controller the network was set up with"}


def ways_check(fleet, fleet_arg):
    st = storemod.Store.for_fleet(fleet.path)
    if not st.exists():
        return _check("keys", False, ("Secret store", "None: secrets are plain files"), "The network's secrets are plain files in its folder: there is no secret store and no recovery key.",
                      "Protect puts them in a secret store, one encrypted file, and gives you a recovery key.", (("Protect", "protect"),))
    others = [n for n, _k in st.ways() if n not in ("recovery", storemod.EMERGENCY)]
    fix = "Add a second controller, or set up a control node: it opens it too."
    do = (("Add controller…", "add-controller"), ("Set up control node…", "control-setup"))
    if not others:
        return _check("keys", False, ("Secret store", "Only the recovery key opens it"), "Only the recovery key opens the secret store.", fix, do)
    # a count; whose keys they are stands once, behind the ⓘ (backlog 306: every controller stood there twice), the first few
    said = [WAY_WORDS.get(n, n) for n in others]
    whose = "It is opened by %s." % names(said if len(said) <= WAYS_MOST else said[:WAYS_MOST - 1] + ["%d more" % (len(said) - WAYS_MOST + 1)])
    if len(others) == 1:
        return _check("keys", False, ("Secret store", "One key besides the recovery key"), "One key opens the secret store besides the recovery key. If it is lost, the "
                                     "network comes back only from a network backup and the recovery key.", fix, do, info=whose)
    said = "%d keys besides the recovery key" % len(others)
    return _check("keys", True, ("Secret store", said), "%s open the secret store." % said, fix, info=whose)


TRIED_FOR = 365 * 86400         # after a year the recovery key is asked for again: paper gets lost, managers change


def key_tried(fleet, state):
    """When this recovery key was last typed in to try it (try_key), 0 = never: a new one has not been tried yet."""
    t = state.get("recovery_tried")
    st = storemod.Store.for_fleet(fleet.path)
    if not isinstance(t, dict) or not isinstance(t.get("at"), int) or not st.exists():
        return 0
    return t["at"] if t.get("key") and t["key"] == dict(st.ways()).get("recovery") else 0


def try_key(fleet_dir, store, typed, now=None):
    """The recovery key typed in to try it: True and the day is kept (its public half with it, nothing secret), or
    False. Nothing is opened and nothing else changes (docs/design/ways-in.md)."""
    from . import fleetstate
    if not store.is_recovery(typed):
        return False
    public = dict(store.ways())["recovery"]
    fleetstate.change(fleet_dir, lambda state: state.update(recovery_tried={"key": public, "at": int(now or time.time())}))
    return True


def key_check(fleet, state, now):
    if not storemod.Store.for_fleet(fleet.path).exists():      # (ways_check says it: no secret store, no recovery key)
        return []
    at = key_tried(fleet, state)
    day = util.at(at, "%d %b %Y").lstrip("0") if at else ""
    if at and now - at < TRIED_FOR:
        return [_check("recovery-key", True, ("Recovery key", "Tried on %s" % day), "The recovery key was tried on %s." % day)]
    return [_check("recovery-key", None, ("Recovery key", "Last tried on %s" % day if at else "Never tried"),
                   "The recovery key was last tried on %s." % day if at else "The recovery key was never tried.",
                   "Find it on paper or in your password manager and type it in once. That changes nothing.", (("Try…", "recovery-try"),))]


def by_accounts(st):
    """Do the admins of this network log in with accounts? No network password then."""
    from . import controlsync
    with contextlib.suppress(KiwiError, OSError, ValueError):       # (a damaged list of keys: said where it is read)
        return controlsync.by_accounts(st.dir)
    return False


def ways_in(fleet, roles, hosts, state=None, checks=None):
    """Every key and password that opens something, what it opens and where it is looked up: [{id, title, line, info}].
    No secret in it, only names and counts (docs/design/ways-in.md)."""
    from . import luks
    st = storemod.Store.for_fleet(fleet.path)
    out = []
    if st.exists():
        password = any(n == "control" for n, _k in st.ways()) and not by_accounts(st)
        out.append({"id": "recovery", "title": "Recovery key", "line": "The network data and the network backups made with it",
                    "info": "Keep it on paper or in a password manager that does not run on this network. "
                            + ("Lost: the network password sets a new one." if password else
                               "Lost: an admin makes a new one on the control page, under Controllers." if by_accounts(st) else
                               "Lost: a controller sets a new one.")})
        names_ = [n for n, _k in st.ways() if n not in storemod.OWN_WAYS]
        if password:
            out.append({"id": "password", "title": "Network password", "line": "The control page and its secret store",
                        "info": "Forgotten: the recovery key sets a new one."})
            if names_:
                out.append({"id": "reset", "title": "Credential reset", "line": "When the password and recovery key are both lost",
                            "info": "An admin controller asks for new ones (Controllers). It waits 24 hours, and any controller can stop it."})
        if names_:
            out.append({"id": "controllers", "title": "Controllers", "line": "The network data, each with its own key",
                        "info": "%s." % names(names_)})
    here = [h for h in hosts.values() if unlockmod._way(h) not in ("not encrypted", "in RAM")]
    kept = [h.name for h in here if luks.shown_key(h)]
    gone = [h.name for h in here if h.name not in kept]
    if here:
        out.append({"id": "luks", "title": "LUKS passwords", "line": "The disks of %s" % util.count(len(here), "machine"),
                    "info": ("In each machine's ⋮: Show LUKS password." if kept else "")
                    + ((" Not on record: %s." % names(gone)) if gone else "")})
    if kept and state is None:
        from . import fleetstate
        state = fleetstate.read(fleet.dir)
    for name in kept:
        check = luks.tried(hosts[name], state)
        title = "LUKS password for %s" % name
        line = luks.tried_line(name, check) if check else "The agent has not checked this password yet."
        out.append({"id": "luks:" + name, "title": title, "line": line, "info": ""})
        if check and check["rejected"] and checks is not None:
            checks.append(_check("luks:" + name, False, (title, luks.REJECTED), line, luks.ADVICE))
    out.append({"id": "logins", "title": "Logins", "line": "On each machine's Services tab",
                "info": "The machines' admin user and the first admin of each app."})
    return out


# ---- the cases --------------------------------------------------------------------------
def _how(label, command="", page=None, app=None, line="", info=""):
    return {"label": label, "line": line, "info": info, "command": command, "page": page, "app": app}


def rebuild_order(fleet, roles, hosts):
    """The order machines come back in after a whole home is gone: the master, then the
    machines that keep the backups, then the ones that open disks, then the others."""
    def rank(h):
        m = hosts.get(h.name)
        mods = m.modules if m is not None else []
        return (0 if _is_master(h, roles) else 1 if "backup-server" in mods else 2 if "tang" in mods else 3)
    return sorted(fleet.hosts.values(), key=rank)


def _site_step(h, roles, several, backs_up, left):
    """What a machine's row says when a whole site is lost: (line, info). A rented one keeps running, and so does one at
    another site: installed anew, it would lose what it has for nothing, a backup server the backups of the others."""
    data = "data from its backups" if left else "starts empty: its backups were there too" if backs_up else "starts empty: no backups"
    place = _place(h, roles)
    if place == "hoster":
        return "Only if it is lost too: it stands elsewhere", "Installed anew, it loses what it has now."
    if several:
        return "Only if it was at the lost site", "It is at %s. Installed anew: %s." % (place, data)
    return "New install media, %s" % data, "The disk it is installed on is erased."


def restore_command(fleet, state, kept):
    """What fetches the newest network backup (`kept`: [(when, machine)], the newest first) from a terminal."""
    first, fetch = fleet.hosts.get(kept[0][1]) if kept else None, fetch_from(fleet, state)
    if fetch:
        return "kiwi-server restore --fetch %s --into ~/kiwi" % fetch[1]
    if first is not None and _lan_ip(first):
        return "kiwi-server restore --ssh %s@%s --into ~/kiwi" % (first.admin["user"], _lan_ip(first))
    return "kiwi-server restore <network backup>.tar --into ~/kiwi"


def _backup_at(fleet, state, kept):
    """Where the newest network backup is, as a step's ⓘ."""
    fetch = fetch_from(fleet, state)
    return ("Its starter stick asks for the address of %s (%s)." % fetch if fetch else
            "The newest network backup noted here is on %s." % kept[0][1] if kept else "")


def cases(fleet, roles, ms, hosts, state, fleet_arg, new=()):
    f = fleet_arg
    there = [h for h in fleet.hosts.values() if h.name not in new]         # (one never installed is not lost, and has no data)
    masters = [h for h in there if _is_master(h, roles)]
    others = [h for h in there if not _is_master(h, roles)]
    backed = [h for h in hosts.values() if "backup" in h.modules and h.name not in new]
    planned = any("backup" in h.modules for h in hosts.values())
    backs_up = {h.name for h in backed}
    left = {h.name for h in there if survives(fleet, roles, hosts, h)}                 # (its own loss)
    left_site = {h.name for h in there if survives(fleet, roles, hosts, h, site=True)}  # (its whole site's)
    sites = {_place(h, roles) for h in there} - {"hoster"}
    ring_hosts = [h.name for h in there if (h.cfg.get("unlock") or {}).get("rings")]
    st = storemod.Store.for_fleet(fleet.path)
    ways = [n for n, _k in st.ways()] if st.exists() else []
    computers = [n for n in ways if n not in storemod.OWN_WAYS]
    rec = state.get("copy") or {}
    kept = sorted(((t, n) for n, t in (rec.get("hosts") or {}).items() if n in fleet.hosts), reverse=True)
    out = []

    # a service's data
    out.append({"id": "data", "title": "App data lost", "more": "",
                "auto": "Backed up every night; you restore it" if backed else "Backed up once installed" if planned else
                        "No machine here has the backup app",
                "by_itself": "Every machine with the backup app backs up every night, to its backup servers. "
                             "Nothing is restored automatically." + ("" if backed or planned else
                             " No machine of this network has the backup app yet."),
                "you": "For one file, look in the app first: Nextcloud, Immich and the others keep their own trash "
                       "and file versions. For a whole app as it was on an earlier day, restore it from its "
                       "backup of that day. What it has now is replaced.",
                "how": [_how("One file", line="Look in the app's own trash first")]
                + [_how("Restore on %s" % h.name,
                             "kiwi-server backups %s %s <app> --restore --time '<time>'" % (f, h.name),
                             "/backups/%s" % h.name, "snapshots:%s" % h.name,
                             "An app as it was on an earlier day", "What it has now is replaced.") for h in backed]})

    def rebuild(h, label, line, info):
        # The terminal prints the line above the command. A changed public address alone still selects the old server.
        if providers.installs(h.provider()):
            line = "%s. %s" % (line, REPLACEMENT) if line else REPLACEMENT      # (first whether this machine is lost at all)
        return _how(label, rebuild_commands(h, fleet_arg), "/hosts/%s#rebuild" % h.name, "rebuild:%s" % h.name, line, info)

    # a machine
    from . import partstandby
    ready = [(a, part, m) for a, part, m in partstandby.links(fleet)]      # (runs it, the part, keeps it ready)
    out.append({"id": "machine", "title": "Machine lost", "auto": "The other machines keep running",
                "more": ("Warm standby, to start there: %s." % names(["%s of %s on %s" % x for x in [(p, a, m) for a, p, m in ready]])) if ready else "",
                "by_itself": "Nothing installs it again automatically; the other machines keep running. Once it is "
                             "installed anew and set up, a machine with backups on another machine or offsite "
                             "restores its data automatically unless its Restore after rebuild is hold, then backs up as before. "
                             "Every other machine starts "
                             "empty." + ("" if not ready else " Warm standby on a second machine: %s. You start the app "
                             "there; what was written after its last replica, a minute old normally, is lost."
                             % names(["%s of %s on %s" % (part, a, m) for a, part, m in ready])),
                "you": "Install it anew under the same name: make its install media, start the machine from them (its "
                       "disk is erased), then Set up. An app needed before that: " + ("start it on its warm standby, else " if ready else "") +
                       "move it from the machine's newest "
                       "backup onto another machine of its kind (what came after that backup is lost). A machine that only waits for unlock at start is not "
                       "lost: Unlock disk on its page." + (" Encrypted here: %s." % names(ring_hosts) if ring_hosts else ""),
                "how": [_how("Unlock %s" % n, "kiwi-server unlock %s %s" % (f, n), "/hosts/%s" % n, "unlock:%s" % n,
                             "Not lost if it only waits for unlock") for n in ring_hosts]
                + [rebuild(h, "Rebuild %s" % h.name,
                        "New install media, data from its backups" if h.name in left else
                        "New install media, starts empty: %s" % ("its backups were on it" if h.name in backs_up else "no backups"), "The disk it is installed on is erased.") for h in others]
                + [_how("Start %s on %s" % (part, m), "kiwi-server switchover %s %s %s --gone" % (f, part, a), "/hosts/%s" % a, None,
                        "Its warm standby, with the last replica", "What came after that replica is lost.") for a, part, m in ready]
                + [_how("Move %s's apps" % h.name, "kiwi-server move %s <app> %s <other machine> --gone" % (f, h.name),
                        "/hosts/%s?tab=services#move" % h.name, "move:%s" % h.name, "From its newest backup to another machine",
                        "What came after that backup is lost.") for h in backed if h.name in left]})

    # the master
    ram = [h.name for h in masters if systems.get(h.target).IN_RAM]
    kept_vpn = [h.name for h in masters if h.name in hosts and "vpn-server" in (hosts[h.name].modules or [])
                and os.path.isfile(wgplain.state_path(fleet, wgplain.owner(hosts[h.name])))]
    at = [(h, h.provider()) for h in masters]
    by_provider = [h.name for h, p in at if providers.installs(p) and h.name not in ram]
    rented = any(providers.installs(p) for h, p in at)
    you = [REPLACEMENT] if rented else []
    if by_provider:
        you.append("%s: install it again at its hosting provider, with one button. Everything on that server is erased; then it "
                   "is set up as the first time." % names(by_provider))
    for h, p in at:
        if h.name in ram and providers.installs(p):
            you.append("Choose Install at %s for %s. %s" % (providers.get(p).name, h.name, providers.ram_boot(ram_t.settings(h)["scratch_disk"])))
    for name in sorted({p for h, p in at if providers.iso_words(p)}):
        you.append(providers.iso_words(name))
    if [h for h, p in at if not providers.installs(p) and not providers.takes_no_iso(p)]:
        you.append("Make its install media, start the server from them (at a hosting provider: upload them as an ISO), then Set up.")
    you.append("A new server with another public IP address: change the master's address in its settings first. Your "
               "devices find it again automatically only when that address is a name you point to the new server.")
    out.append({"id": "master", "title": "Master lost", "auto": "Machines keep running, devices may lose the VPN",
                "more": ("%s: devices connect as before once it is back." % names(kept_vpn)) if kept_vpn else "",
                "by_itself": "The machines on site keep running and keep their data. Devices lose the VPN unless they can use another "
                             "master. The control node can send them to a standby master even when the runbook says only to tell you. "
                             "When the runbook allows a reboot, it tries to reboot the server at its hosting provider."
                + (" %s runs in memory: after a reboot it is applied again automatically when a control node or a timer "
                   "watches it." % names(ram) if ram else "")
                + (" The network keeps a copy of the VPN state of %s: set up again, your devices and machines connect as "
                   "before, with no new codes." % names(kept_vpn) if kept_vpn else ""),
                "you": " ".join(you),
                "how": [_how("New IP address", line=(REPLACEMENT + " " if rented else "") + "Change the address in the master's settings.",
                             info="Devices find the master again only by a name that points to the new server.")]
                + [_how("Rebuild %s" % h.name, rebuild_commands(h, fleet_arg), "/hosts/%s#rebuild" % h.name, "rebuild:%s" % h.name,
                        "At %s, with one button" % providers.get(p).name if providers.installs(p) else "From its install media",
                        providers.ram_boot(ram_t.settings(h)["scratch_disk"]) if h.name in ram else "Everything on that server is erased.") for h, p in at]})

    # the control node: its spare takes over when a person says so, else the network comes back from a network backup
    from . import spare as sparemod
    control = next((h for h in there if sparemod._has(h, "control")), None)
    back, accounts, fetch = restore_command(fleet, state, kept), by_accounts(storemod.Store.for_fleet(fleet.path)), fetch_from(fleet, state)
    also = " and the network password" if fetch and not accounts else ""        # (what fetches it from a machine: copylogin.pair)
    if control is not None:
        n, spare = control.name, sparemod.machine(fleet)
        spare = spare if spare is not None and spare.name not in new else None
        rebuilt = "data from its backups" if n in left else "starts empty: %s" % ("its backups were on it" if n in backs_up else "no backups")
        if spare is not None:
            page = sparemod.url(fleet, ms)
            way = "recovery key" if accounts else "network password"
            you = ("Open %s on the VPN, enter the %s and press Take over. Kiwi Server has it under Controllers while "
                   "the control node does not answer. Then rebuild %s: it is the spare from then on. If the spare is lost too, "
                   "restore the network from a network backup." % (page or "its page", way, n))
            how = [_how("Take over", "kiwi-server control take-over %s" % f, "/controllers", None,
                        "By %s, the spare, with the %s" % (spare.name, way), "On the VPN: %s. In Kiwi Server: Controllers." % page if page
                        else "In Kiwi Server: Controllers."),
                   rebuild(control, "Rebuild %s" % n,
                        "Then it is the spare, %s" % rebuilt, "The disk it is installed on is erased."),
                   _how("Restore network", back, None, "restore-copy", "Only if the spare is lost too")]
        else:
            you = ("Start a new machine from the starter stick and choose Restore network… on its page, with the recovery key%s. "
                   "Look whether all machines are there, press Publish network, then Set up on the card that says it takes the place "
                   "of %s. Never switch the lost machine on again after that. For the next time: a spare control node, a second "
                   "machine that has the network data and can take over." % (also, n))
            how = [_how("Restore network", back, None, "restore-copy", "On a new machine, with the recovery key%s" % also, _backup_at(fleet, state, kept)),
                   _how("Publish network", line="On its Overview, once all machines are there"),
                   _how("Set up %s" % n, line="On the card that says it takes its place", info="Never switch the lost machine on again after that.")]
            if sparemod.machine(fleet) is None and [x for x in sparemod.candidates(fleet, roles) if x not in new]:
                how.append(_how("Spare control node", "kiwi-server control spare %s <machine>" % f, "/controllers", None,
                                "For the next time, on a second machine"))
        out.append({"id": "control", "title": "Control node lost", "auto": "Machines keep running, changes wait",
                    "more": "%s has its data and waits for you." % spare.name if spare is not None else "",
                    "by_itself": "The machines keep running and keep backing up. Until there is a control node again nobody can change the "
                                 "network from its page, and nothing renews certificates, updates machines or notifies you."
                                 + (" %s, the spare control node, has the network data: it takes over only when you say so." % spare.name
                                    if spare is not None else ""),
                    "you": you, "how": how})

    # a device (without a master there is no VPN, and none has a place on it: a phone is a controller, the case after this one)
    if masters:
        out.append({"id": "device", "title": "Device lost", "auto": "Nothing: it stays on your VPN", "more": "",
                    "by_itself": "Nothing. It stays on your VPN until you remove it.",
                    "you": "Remove it under Devices. From that moment its WireGuard key no longer works, even with its WireGuard "
                           "config still in the Kiwi app or the WireGuard app on it. If it was also a controller, do what the next "
                           "case says too.",
                    "how": [_how("Remove it", "kiwi-server device remove %s <device>" % f, "/devices", "device",
                                 "Its WireGuard key stops working at once"),
                            _how("Also a controller", line="Then do Controller lost too")]})

    # a machine of the network taken (recovery audit, 9 Dec 2026: no case said what to do)
    out.append({"id": "stolen", "title": "Machine stolen", "auto": "Its disk stays locked outside your site", "more": "",
                "by_itself": "Its disk stays closed: it opens only with its Tang servers, which answer on site and, through "
                             "the master, only the address it last connected from. Away from your network it waits for its "
                             "LUKS password.",
                "you": "Remove it at once: its keys go from every Tang server, and its disk no longer opens by them. Count "
                       "what it held while it ran as known: the passwords of its apps, a warm standby's way to another "
                       "machine's data, on a backup server the key of the copy at another place. So rotate the SSH keys and "
                       "the service secrets too. Then install a new machine under its name: it brings its data back from "
                       "its backups.",
                "how": [_how("Remove it", "kiwi-server remove %s %s" % (f, "<machine>"), "/machines", None, "Its Tang keys go at once"),
                        _how("Rotate keys", "kiwi-server rotate %s ring all\nkiwi-server rotate %s ssh\nkiwi-server rotate %s seed"
                             % (f, f, f), "/controllers", "rotate", "Tang keys, SSH keys and service secrets",
                             "Count what it held while it ran as known, app passwords too."),
                        _how("New machine", line="Same name, data from backups kept elsewhere")]})

    # a computer that manages the network. What it knew of the backups (the recovery audit, 9 Dec 2026, G9): rotated, the
    # service secrets give the backup servers new passwords, so it fetches nothing from them; the keys inside a backup stay
    # (restic's never change), so whoever reaches the data can read it. The backup servers are reached only with those
    # passwords; an offsite copy with its account's login, which it knew and which only its provider changes.
    offsite = sorted(h.name for h in hosts.values() if "backup-server" in h.modules
                     and str((h.module_settings.get("backup-server") or {}).get("offsite_url") or ""))
    out.append({"id": "computer", "title": "Controller lost", "auto": "Nothing: it still opens the secret store", "more": "",
                "by_itself": "Nothing. It can still open the secret store, and it knows what it saw.",
                "you": "Remove it under Controllers, so it can no longer open the secret store or get anything new. "
                       "Then rotate the SSH keys and the service secrets: the backup servers get new passwords too."
                + ("" if accounts else " If it knew the network password, change that too.")
                + (" It also knew the login of the offsite copy of %s: change that password at the offsite host, then in "
                   "the backup server's settings (Offsite password). Until then it can still fetch that copy and read it."
                   % names(offsite) if offsite else "")
                + (" The controllers that can open the secret store now: %s." % names(computers) if computers else ""),
                "how": [_how("Remove it", "kiwi-server secrets remove %s %s" % (f, computers[0] if len(computers) == 1
                                                                                else "<controller>"), "/controllers", None,
                             "It no longer opens the secret store", "Now: %s." % names(computers) if computers else ""),
                        _how("Rotate keys", "kiwi-server rotate %s ssh\nkiwi-server rotate %s seed" % (f, f),
                             "/controllers", "rotate", "SSH keys and service secrets"),
                        ] + ([] if accounts else [_how("Network password", line="Change it if it was known there")])
                + [_how("Offsite password, %s" % n, "", _settings(n, "mod:backup-server"), None, "Change it at the offsite host first",
                        "Until then the lost one can still fetch that copy and read it.") for n in offsite]})

    # the network itself
    holders = [WAY_WORDS.get(n, n) for n in ways if n not in ("recovery", storemod.EMERGENCY)]
    out.append({"id": "network", "title": "Network data lost", "auto": "Machines keep running and backing up",
                "more": "%s can open it too." % names(holders) if len(holders) > 1 else "",
                "by_itself": "The machines keep running and keep backing up; nothing on them changes. Nobody can "
                             "change the network until it is back."
                + (" %s can open it too: there it goes on as before." % names(holders) if len(holders) > 1 else ""),
                "you": ("Start a new machine from the starter stick, and choose Restore network… on its page: the address of %s (%s) "
                        "and the recovery key%s. " % (*fetch, also) if fetch else
                        "Restore the network from a network backup, with the recovery key: on a new machine from the starter stick, "
                        "on its page (Restore network…). ")
                + "A computer with Kiwi Server can do it too (Restore network…). "
                  "Then remove the lost one under Controllers and rotate the keys."
                + (" The newest network backup noted here is on %s." % kept[0][1] if kept else ""),
                "how": [_how("Restore network", back, None, "restore-copy", "On a new machine, with the recovery key",
                             _backup_at(fleet, state, kept)),
                        _how("Remove controller", "", "/controllers", None, "Then rotate the keys"),
                        _how("Backup to file", "kiwi-server backup %s --local <folder>" % f, "/backups/network.tar", "copy",
                             "For the next time, kept elsewhere")]})

    # a whole home
    order = [h for h in rebuild_order(fleet, roles, hosts) if h.name not in new]
    out.append({"id": "home", "title": "Site lost", "auto": "Only what stands elsewhere keeps running",
                "more": "Backups kept only at that site are lost with it.",
                "by_itself": "Nothing at that site runs any more. Rented machines keep running. Backups and network "
                             "backups kept on machines at that site are lost with them; the ones kept elsewhere are not.",
                "you": "Go in this order. First the network itself: from a network backup kept elsewhere, with the "
                       "recovery key, on a new controller or control node. With a new connection, change the machines' "
                       "static IP addresses in their settings before you make their install media. Then the machines "
                       "of that site, one after the other, in the order below: each one whose backups are left restores its data "
                       "automatically.",
                "how": [_how("Restore network", back, None, "restore-copy", "From a network backup kept elsewhere"),
                        _how("New connection", line="Change static IP addresses first")]
                + [rebuild(h, "%d. %s" % (i + 1, h.name),
                        *_site_step(h, roles, len(sites) > 1, h.name in backs_up, h.name in left_site)) for i, h in enumerate(order)]})
    return out


# ---- the report -------------------------------------------------------------------------
def proof(fleet, roles, ms, hosts, status=None, now=None, new=()):
    """What the last look proves of the backups, for Compliance (conformity.py), judged as Recovery judges it:
    {"looked": when, "said": {machine: its answer}, "data"/"tests": {machine: True, False or None}, "copies": {machine: the same,
    of a copy at another site or offsite}, "away": [the machines one is set up for], "why": {machine: why its backups are a
    gap, where it is not their age}}. None where nobody said."""
    from . import cli
    now = now if now is not None else time.time()
    said = None if status is None else {o.get("host"): o for o in status.get("hosts") or [] if isinstance(o, dict)}
    looked = (status or {}).get("time")
    there = {n: h for n, h in hosts.items() if n not in new}
    applied = cli.fleet_state(fleet).get("applied") or {}
    found = {c["id"].partition(":")[2]: c for c in data_checks(fleet, ms, there, said, looked, fleet.path, now)}
    data = {n: c["ok"] if c["ok"] is not True or said is not None else None for n, c in found.items()}
    tests = {c["id"].partition(":")[2]: c["ok"] for c in restore_checks(fleet, ms, there, applied, said, looked, now, alone=True)}
    copies, elsewhere = {}, []
    for n in data:
        away = [ago for to, ago in copies_seen(fleet, there[n], there, said, looked, now)
                if not to or to != n and (to not in fleet.hosts or _apart(fleet.hosts[to], there[n], roles))]
        elsewhere += [n] if away else []
        copies[n] = (True if any(a is not None and 0 <= a <= DATA_LATE for a in away) else None if None in away else False) if away else False
    return {"looked": looked, "said": said or {}, "data": data, "tests": tests, "copies": copies, "away": elsewhere,
            "why": {n: c["why"] for n, c in found.items() if c.get("why")}}


def report(fleet, roles, ms, status=None, fleet_arg=None, now=None, new=()):
    """`new`: the machines never installed (cli.not_installed): one line says so, one more what their settings leave open
    for their data, and nothing else judges them."""
    from . import cli
    now = now if now is not None else time.time()
    fleet_arg = cli.typed_path(fleet_arg or fleet.path)      # as a person types it: ~/kiwi/fleet.yaml
    state = cli.fleet_state(fleet)
    applied = state.get("applied") or {}
    hosts = _resolved(fleet, roles, ms)
    said = None if status is None else {o.get("host"): o for o in status.get("hosts") or [] if isinstance(o, dict)}
    looked = (status or {}).get("time")
    there = {n: h for n, h in hosts.items() if n not in new}
    checks = ([copy_check(fleet, state, applied, fleet_arg, now)]
              + new_check(list(new))
              + plan_check(fleet, ms, hosts, fleet_arg, now, new)
              + data_checks(fleet, ms, there, said, looked, fleet_arg, now)
              + restore_checks(fleet, ms, there, applied, said, looked, now)
              + copies_check(fleet, roles, ms, there, said, looked, now)
              + unlock_checks(fleet, hosts, fleet_arg, new)
              + power_cut_checks(fleet, hosts, fleet_arg, new)
              + master_checks(fleet, roles, hosts, applied, fleet_arg, new)
              + control_checks(fleet, there)
              + [ways_check(fleet, fleet_arg)] + key_check(fleet, state, now))
    ways = ways_in(fleet, roles, there, state, checks)
    checks.sort(key=lambda c: ORDER[c["ok"]])
    return {"fleet": fleet.path, "looked": looked, "checks": checks, "ways": ways,
            "cases": cases(fleet, roles, ms, hosts, state, fleet_arg, new)}


MARK = {False: "gap", None: "?", True: "ok"}


def human(rep, width=96):
    def wrap(text, first, rest):
        return textwrap.fill(text, width, initial_indent=first, subsequent_indent=rest)
    lines = ["Readiness"]
    for c in rep["checks"]:
        lines.append(wrap(c["text"], "  %-4s " % MARK[c["ok"]], " " * 7))
        if (c["fix"] or c.get("do")) and c["ok"] is not True:      # (its buttons, as Kiwi Server and the control page name them)
            said = " ".join(x for x in (c["fix"], ("Buttons: %s." % ", ".join(d["label"] for d in c["do"])) if c.get("do") else "") if x)
            lines.append(wrap(said, " " * 7 + "→ ", " " * 9))
    gaps = sum(1 for c in rep["checks"] if c["ok"] is False)
    lines.append("  %s" % ("%d gap%s: the lines marked gap say what to do." % (gaps, "" if gaps == 1 else "s")
                           if gaps else "No gaps."))
    lines += ["", "Scenarios: what happens automatically in each case is on the control page (Recovery plan), in Kiwi Server, or --porcelain."]
    for k in rep["cases"]:
        lines += ["", "  " + k["title"]]
        for h in k["how"]:
            if h["command"]:
                cmds = h["command"].splitlines()
                label = h["label"] + (": %s%s" % (h["line"][0].lower(), h["line"][1:]) if h["line"] else "")
                if len(label) > 28:                 # a long label on a line of its own: the commands stay in their column
                    lines.append("    %s" % label)
                    lines += ["    %-28s %s" % ("", c) for c in cmds]
                else:
                    lines.append("    %-28s %s" % (label, cmds[0]))
                    lines += ["    %-28s %s" % ("", c) for c in cmds[1:]]
    disks = [w for w in rep.get("ways", []) if w["id"].startswith("luks:")]
    if disks:
        lines += ["", "Ways in"]
        for w in disks:
            lines.append(wrap(w["line"], "  " + w["title"] + "  ", "    "))
    return "\n".join(lines)


def read_status(path):
    """What `status --porcelain` said, from the file of --status."""
    try:
        status = json.loads(util.read_text(path))
    except (OSError, ValueError) as e:
        raise KiwiError("%s is not what status --porcelain gives: %s" % (path, e))
    if not isinstance(status, dict):
        raise KiwiError("%s is not what status --porcelain gives" % path)
    return status


def cmd(args):
    """`kiwi-server recovery <fleet> [--status FILE] [--porcelain] [--try]`."""
    from . import cli
    if args.try_key:
        # (read before the network is loaded: that starts ssh-keygen, git and systemd-run, which would get stdin with the key in it)
        typed = getpass.getpass("recovery key: ") if sys.stdin.isatty() else sys.stdin.readline()
        fleet = cli.load(args)[0]
        st = storemod.Store.for_fleet(fleet.path)
        if not st.exists():
            raise KiwiError("this network has no secret store, so it has no recovery key")
        if not try_key(fleet.dir, st, typed):
            raise util.NamedError("not-the-recovery-key", "that is not this network's recovery key")
        util.say("this is the network's recovery key: nothing was changed")
        return
    fleet, roles, ms = cli.load(args)
    status = read_status(args.status) if args.status else None
    rep = report(fleet, roles, ms, status, args.fleet, new=cli.not_installed(fleet, status))
    if args.porcelain:
        print(json.dumps(rep, indent=1))
    else:
        print(human(rep))
