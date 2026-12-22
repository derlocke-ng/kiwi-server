"""Recovery (docs/recovery.md): could this network be brought back, and what to do
when a part of it is lost. `kiwi-server recovery <fleet>`; the control page's "If something
breaks" and the app's dialog of that name show the same report.

It reads what is on this computer: the fleet file, the fleet's state file (.kiwi-state.json,
where `backup` notes where and when it stored the network's copy) and, when given, the last
`status --porcelain`. It contacts no machine, so it answers at once, with every machine off.

Two parts:
- checks: [{id, ok, text, fix, do}], ok true, false (a gap) or None (it cannot tell from here); do: [{label, do}];
- cases: [{id, title, by_itself, you, how: [{label, command, page, app}]}], a fixed list
  filled with this network's names. `command` is one or more command lines (one per line),
  `page` a path of the control page, `app` what the app does for it (RecoveryDialog in
  gui/kiwi-server-gui): snapshots:<host>, rebuild:<host>, unlock:<host>, copy, restore-copy,
  rotate or device.
"""
import json
import os
import textwrap
import time
import urllib.parse

from . import backup as backupmod, facts as factsmod, providers, store as storemod, unlock as unlockmod, util
from .targets import ram as ram_t
from .util import KiwiError

COPY_LATE = 14 * 86400          # the network's copy: older than this is a gap
DATA_LATE = 36 * 3600           # a machine's nightly backup that missed a night (facts.BACKUP_LATE)
TEST_LATE = 14 * 86400          # a machine's restore test (backup.restore_test, weekly): older than this is a gap
ORDER = {False: 0, None: 1, True: 2}    # gaps first


# ---- where the network's copy went ------------------------------------------------------
def record_copy(fleet, hosts=(), local=None, fetched=False, now=None):
    """Note where the network's copy was just stored: on these machines, in a folder
    (`backup --local`), or handed to a browser ("Fetch a copy"). Names and times only.
    A note that cannot be written costs the copy nothing."""
    from . import cli
    now = int(now if now is not None else time.time())
    def note(state):
        rec = state.setdefault("copy", {})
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
    nor a path a template gives only with some settings (reverse-proxy's certificates)."""
    b = getattr(mod, "backup", None) or {}
    if not b or b.get("no_restore") or getattr(mod, "name", "") in REMADE:
        return False
    frozen = b.get("frozen") or {}
    items = [x for key in ("paths", "volumes") for x in list(b.get(key) or []) + list(frozen.get(key) or [])]
    return any(isinstance(x, dict) or not str(x).lstrip().startswith("{%") for x in items)


def _resolved(fleet, roles, ms):
    """{name: host with its modules and settings}. A machine whose settings do not resolve yet
    (not on the VPN yet: its WireGuard file is missing) gets its modules and their settings
    as written, over the modules' defaults: enough to say what it keeps and where it sends it."""
    from . import roles as rolesmod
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
                # a machine off the VPN (vpn: false): its presets' VPN client is left out, as at an apply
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
    if (h.cfg.get("vps") or {}).get("provider") in providers.PROVIDERS:
        return "kiwi-server next %s %s --yes" % (f, h.name)        # makes the media and installs it there
    if _lan_ip(h) or h.role == "master":
        last = "kiwi-server next %s %s --yes" % (f, h.name)
    else:
        last = "kiwi-server apply %s %s --ssh %s@<its address> --new-host-key" % (f, h.name, h.admin["user"])
    return "kiwi-server build %s %s\n%s" % (f, h.name, last)


# ---- the checks -------------------------------------------------------------------------
def _check(cid, ok, text, fix="", do=()):
    """A readiness check: `fix` says what to do in words; `do` the buttons that do it ([(label, do)], kiwiserver.ui's
    words: Kiwi Server and the control page draw them; the UX review of 8 Dec 2026, a gap names no place to walk to)."""
    return {"id": cid, "ok": ok, "text": text, "fix": fix, "do": [{"label": label, "do": d} for label, d in do]}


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
            return _check("copy", None, "No network backup is noted here. One made by an older version, or on "
                                        "another controller, is not counted.", fix, do)
        return _check("copy", False, "No network backup has been made yet.", fix, do)
    newest = max(t for t, _w in places)
    where = names(w for t, w in places if t == newest)
    if not any(not w.startswith("on ") for _t, w in places):
        where += ". Every network backup is on your own machines: keep one somewhere else too"
    if now - newest > COPY_LATE:
        return _check("copy", False, "The newest network backup is %s old (%s)." % (age(now - newest), where), fix, do)
    gone = backupmod.missing(fleet)
    if gone:
        return _check("copy", False, "The network backup is without %s: named in backup.extra, and not there." % names(gone),
                      "Put it back, or take it out of backup.extra in the fleet file.", do)
    fetch = fetch_from(fleet, state)
    from . import copylogin
    alone = any("control" in (h.modules or []) for h in fleet.hosts.values()) and not copylogin.read(fleet.resolve_path("secrets"))
    return _check("copy", True, "The network backup was stored %s ago, %s.%s" % (
        age(now - newest), where, " A new machine can fetch it from %s (%s)." % fetch if fetch else
        " Log in to the control page once with its password: from then on a new machine can fetch it itself." if alone else ""), fix)


def fetch_from(fleet, state):
    """(machine, address) a new machine can fetch the network backup from when the control node is lost (copylogin.py): a
    master first, which answers from everywhere. None: no machine lets it in yet."""
    from . import copylogin
    kept = ((state.get("copy") or {}).get("hosts") or {})
    found = []
    for n in copylogin.ready(copylogin.read(fleet.resolve_path("secrets")), state, kept):
        h = fleet.hosts.get(n)
        if h is None or "control" in (h.modules or []):
            continue
        public = str((h.role_settings_raw.get("vpn-server") or {}).get("wg_host") or "")
        address = public or _lan_ip(h)
        if address:
            port = int((h.admin or {}).get("ssh_port") or 22)
            found.append((not public, n, address + ("" if port == 22 else ":%d" % port)))
    return min(found)[1:] if found else None


def data_checks(fleet, ms, hosts, applied, said, looked, fleet_arg, now):
    out = []
    for h in hosts.values():
        mods = [m for m in h.modules if keeps_data(ms.get(m))]
        if not mods:
            continue
        cid, n = "data:" + h.name, h.name
        if "backup" not in h.modules:
            out.append(_check(cid, False, "%s keeps data (%s) and has no backup. If it is lost, that data is gone."
                              % (n, ", ".join(mods)),
                              "Give %s the backup app, with a machine that has the backup-server app as its backup "
                              "server, then apply it." % n, (("Apps…", _settings(n, "parts")),)))
            continue
        servers = [_server_host(fleet, u) for u in _servers(h)]
        others = [s for s in servers if s != n]
        if not servers:
            out.append(_check(cid, False, "%s has the backup app but no backup server." % n,
                              "Name a machine with the backup-server app as its backup server.",
                              (("Backup settings", _settings(n, "mod:backup")),)))
            continue
        if not others and not _offsite(h):
            out.append(_check(cid, False, "%s keeps its backups only on itself. If it is lost, they are gone too." % n,
                              "Add another machine with the backup-server app to its backup servers, or an offsite copy "
                              "to its own, then apply it.",
                              (("Backup settings", _settings(n, "mod:backup")),)))
            continue
        from . import cli           # (a backup server takes every machine that names it, its list or not)
        refusing = [s for s in others if s in hosts and "backup-server" in hosts[s].modules
                    and h.hostname not in cli.backup_clients_of(hosts[s])]
        if refusing:
            out.append(_check(cid, False, "%s does not take the backups of %s." % (names(refusing), n),
                              "Add %s to the backup clients of %s, then apply %s."
                              % (h.hostname, names(refusing), names(refusing)),
                              (("Backup server settings", _settings(refusing[0], "mod:backup-server")),)))
            continue
        to = names(others) if others else "itself, with an offsite copy"
        o = said.get(n) if said is not None else None
        b = ((o or {}).get("facts") or {}).get("backup") if o and o.get("ok") else None
        late, now_ = "Is %s on?" % to, (("Back up now", "backup-now:" + n),)
        if n not in applied and not b:
            out.append(_check(cid, None, "%s is not set up yet. It backs up to %s once it is." % (n, to)))
        elif said is None:
            out.append(_check(cid, True, "%s backs up every night, to %s." % (n, to)))
        elif o and not o.get("ok"):
            out.append(_check(cid, None, "%s was unreachable at the last status check: when it last backed up is not known."
                              % n, "Check that it is on.", (("Check now", "check:" + n),)))
        elif not b:
            out.append(_check(cid, None, "The last status check said nothing about the backups of %s." % n, "",
                              (("Check now", "check:" + n), ("Apply", "apply:" + n))))
        elif b.get("held"):
            out.append(_check(cid, False, "%s holds its backups: %s" % (n, b["held"]),
                              "Restore all, or back up without restoring: with its backups.", (("Its backups", "/hosts/%s?tab=backups" % n),)))
        elif not b.get("last") or b.get("age") is None:
            out.append(_check(cid, False, "%s has no backup yet." % n, late, now_))
        else:
            ago = b["age"] + max(0, now - looked) if looked else b["age"]
            if ago > DATA_LATE:
                out.append(_check(cid, False, "The last backup of %s is %s old." % (n, age(ago)), late, now_))
            else:
                out.append(_check(cid, True, "%s last backed up %s ago, to %s." % (n, age(ago), to)))
    return out


def restore_checks(fleet, ms, hosts, applied, said, looked, now):
    """Does each machine with backups test that they can be restored (backup.restore_test), and what
    did its last test find? GDPR Art. 32(1)(d), "regularly testing" (docs/design/compliance.md,
    proposal 4). One line a machine; its parts take turns, a test a week."""
    out = []
    for h in hosts.values():
        if "backup" not in h.modules or not any(keeps_data(ms.get(m)) for m in h.modules):
            continue
        n, cid = h.name, "restore:" + h.name
        if not [s for s in (_server_host(fleet, u) for u in _servers(h)) if s != n] and not _offsite(h):
            continue        # no backup server but itself: the data check says so
        if str((h.module_settings.get("backup") or {}).get("restore_test") or "off") != "weekly":
            out.append(_check(cid, None, "%s does not test whether its backups can be restored." % n,
                              "Set Restore test to weekly, then apply it.", (("Backup settings", _settings(n, "mod:backup")),)))
            continue
        o = said.get(n) if said is not None else None
        b = ((o or {}).get("facts") or {}).get("backup") if o and o.get("ok") else None
        if not b:
            out.append(_check(cid, None, "%s tests a restore of its backups every week. What its last test found is %s."
                              % (n, "known after a status check" if o is None else "not known: it was unreachable"),
                              "", (("Check now", "check:" + n),)))
            continue
        if b.get("test_on") is False:
            out.append(_check(cid, None, "%s is set to test a restore of its backups every week, and does not yet." % n,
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
                out.append(_check(cid, False, "%s has not tested a restore of its backups yet.%s" % (n, why_late),
                                  fix_late if gave_way else "Its restore test comes with an apply. A test needs a first backup.",
                                  do_late if gave_way else (("Apply", "apply:" + n),)))
            else:
                out.append(_check(cid, None, "%s has not tested a restore of its backups yet. The first test runs "
                                             "within a day of its first backup.%s" % (n, why_late)))
            continue
        failed = sorted((t for t in tests if not t.get("ok") and not t.get("untested")),
                        key=lambda t: ago(t) if ago(t) is not None else float("inf"))
        if failed:
            f = failed[0]
            more = [t["part"] for t in failed[1:]]
            out.append(_check(cid, False, "%s: restore of %s last tested %s, failed: %s.%s" % (
                n, f["part"], when(ago(f)), f.get("why") or "no reason given",
                " The last test of %s failed too." % names(more) if more else ""),
                "An app that failed once is tested again the next day.",
                (("Back up now", "backup-now:" + n), ("Its backups", "/hosts/%s?tab=backups" % n))))
            continue
        if ago(newest) is None or ago(newest) > TEST_LATE:
            out.append(_check(cid, False, "%s: restore last tested %s.%s" % (n, when(ago(newest)), why_late), fix_late, do_late))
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
            text = "%s: restore last tested %s, ok (%s%s: %s)." % (n, when(ago(last)), last["part"], frm, ", ".join(what))
        else:
            text = "%s has not been able to test a restore of its backups." % n
        if untested:
            u = untested[0]
            out.append(_check(cid, None, text + " %s could not be tested: %s." % (u["part"], u.get("why") or "no reason given"),
                              "Free room on the disk of %s for that app's database: the test needs it once a week, "
                              "besides a twentieth of the disk." % n))
            continue
        out.append(_check(cid, True, text))
    return out


def _place(h, roles):
    """Where a machine stands, for "elsewhere": a master at a hoster is not at home; else the site it
    reports from, or its network.site (home by default; cli.site_of)."""
    role = roles.get(h.role)
    if role is not None and role.node_type == "master" and not (h.role_settings or {}).get("at_home"):
        return "hoster"
    return unlockmod._site(h)


def copies_check(fleet, roles, ms, hosts):
    """3-2-1 (the owner, 19 Nov): the data, two copies of it, one of them elsewhere. One line for
    the network; a machine with no backup at all is a gap of its own (data_checks), and as long as there is
    one, or none keeps data, nothing here says that all is well. A backup server's offsite copy is a copy, and elsewhere."""
    few, home_only, without, kept = [], [], 0, 0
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
        mine = _place(h, roles)
        if not offsite and all(o in fleet.hosts and _place(fleet.hosts[o], roles) == mine for o in others):
            home_only.append(h.name)
    if not few and not home_only:
        if not kept:
            return []
        return [_check("copies", True, "%s keeps two copies of it, one of them elsewhere (3-2-1)."
                       % ("Every machine that backs up its data" if without else "Every machine with data"))]
    bits = []
    if few:
        bits.append("%s keep%s one copy only" % (names(few), "s" if len(few) == 1 else ""))
    if home_only:
        bits.append("%s keep%s every copy in the same place as the machine" % (names(home_only), "s" if len(home_only) == 1 else ""))
    return [_check("copies", None, "3-2-1 (two copies, one elsewhere): %s." % "; ".join(bits),
                   "An offsite copy at an outside provider, or a second backup server at another site (a machine "
                   "at a branch office, for one), keeps a copy when one site burns.")]


def unlock_checks(fleet, hosts, fleet_arg):
    want = [h for h in fleet.hosts.values() if ((h.cfg.get("unlock") or {}).get("rings"))]
    if not want:
        return []

    def resolve(x):
        if x.name not in hosts:
            raise KiwiError("not resolved")
    try:
        servers = unlockmod.ring_servers(fleet, resolve)
    except KiwiError as e:
        return [_check("unlock:" + h.name, None, "Which Tang servers unlock the disk of %s is not clear: %s." % (h.name, e))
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
        cid = "unlock:" + h.name
        if missing:
            out.append(_check(cid, False, "No machine runs the Tang server %s of %s: its disk does not unlock automatically."
                              % (names(missing), h.name),
                              "Give a machine the tang app with that Tang server, or take the Tang server out of its NBDE settings.",
                              (("NBDE settings", _settings(h.name, "base:NBDE")),)))
        elif weak and not [x for x in fleet.hosts.values() if x.role == "node" and unlockmod._lan(x) and x is not h and x.name not in machines
                           and unlockmod._site(x) in {unlockmod._site(fleet.hosts[m]) for m in machines}]:
            # (nothing a person could set up now: no gap; the first-use walk said "2 gaps" to everyone with one machine on site)
            out.append(_check(cid, None, "If %s is lost, %s waits for its LUKS password at its next start."
                              % (" or ".join(weak), h.name),
                              "One more machine on site with an encrypted disk and a static IP address gets a Tang server and unlocks it too.",
                              (("Unlock disk", "run:unlock:" + h.name),) if unlockmod.takes_password(h) else ()))
        elif weak:
            out.append(_check(cid, False, "If %s is lost, %s waits for unlock at its next start until someone types its LUKS password."
                              % (" or ".join(weak), h.name),
                              "Give %s a Tang server on one more machine, then apply it. Until then Unlock disk opens it." % h.name,
                              (("NBDE settings", _settings(h.name, "base:NBDE")), ("Unlock disk", "run:unlock:" + h.name))))
        elif machines:
            out.append(_check(cid, True, "The disk of %s still unlocks automatically when one of %s is lost."
                              % (h.name, names(machines))))
        else:
            out.append(_check(cid, True, "The disk of %s unlocks with the help of this controller (Unlock disk)." % h.name))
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
        rings = [str(r) for r in cfg.get("rings") or []] if not unlockmod.waits_for_a_person(h) else []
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


def passwords(fleet, hosts, servers, stuck):
    """The machines a person unlocks after a power cut, so that all of `stuck` come up one after the other: those that no Tang
    server unlocks, and one of those that unlock each other (two machines on site; the control node of them)."""
    control = next((h.name for h in hosts.values() if "control" in (h.modules or [])), "")
    # (one that the control node sends its password follows the control node)
    first = [n for n in stuck if not unlockmod.wanted(fleet.hosts[n]) and not (
        control and n != control and unlockmod.takes_password(fleet.hosts[n]) and unlockmod.opened_unasked(fleet.hosts[n]))]
    left = start_alone(fleet, hosts, servers, on=first)[1]
    while left:
        # (the one that brings up the most; of equals the control node)
        one = min(left, key=lambda n: (len(start_alone(fleet, hosts, servers, on=first + [n])[1]), n != control, n))
        first.append(one)
        left = start_alone(fleet, hosts, servers, on=first)[1]
    return sorted(first, key=lambda n: (n != control, n))


def power_cut_checks(fleet, hosts, fleet_arg):
    """After a power cut every machine of a home starts at once. Do they all come back?"""
    if not any((h.cfg.get("unlock") or {}).get("rings") for h in fleet.hosts.values()):
        return []

    def resolve(x):
        if x.name not in hosts:
            raise KiwiError("not resolved")
    try:
        servers = unlockmod.ring_servers(fleet, resolve)
    except KiwiError:
        return []                   # the unlock checks say what is unclear
    up, stuck = start_alone(fleet, hosts, servers)
    fix = ("Give one of them a Tang server on a machine whose own disk needs none: a small board without disk "
           "encryption that is always on does.")
    if stuck:
        first = passwords(fleet, hosts, servers, stuck)
        rest, one = [n for n in stuck if n not in first], len(first) == 1
        return [_check("power-cut", None, "After a power cut that stops every machine, %s wait%s for %s%s." % (
            names(first), "s" if one else "", "its LUKS password" if one else "their LUKS passwords",
            "; then %s auto-unlock%s" % (names(rest), "s" if len(rest) == 1 else "") if rest else ""),
            fix, tuple(("Unlock disk" if one else "Unlock %s" % n, "run:unlock:" + n) for n in first if unlockmod.takes_password(fleet.hosts[n]))
            or (("NBDE settings", _settings(first[0], "base:NBDE")),))]
    # the machines that hold it together: with one of them off, others stay locked
    ringed = {s[0].name for s in servers.values() if not isinstance(s[0], unlockmod.OperatorRing)}
    weak = {}
    for m in sorted(ringed):
        lost = start_alone(fleet, hosts, servers, off=(m,))[1]
        if lost:
            weak[m] = lost
    if weak:
        m, lost = sorted(weak.items(), key=lambda x: -len(x[1]))[0]
        return [_check("power-cut", False, "After a power cut every machine comes back automatically, as long as %s starts too. "
                       "If it is off or broken then, %s wait%s for unlock." % (m, names(lost), "s" if len(lost) == 1 else ""),
                       "Give %s a Tang server on one more machine that starts without one itself." % names(lost),
                       (("NBDE settings", _settings(sorted(lost)[0], "base:NBDE")),))]
    return [_check("power-cut", True, "After a power cut every machine comes back automatically, also with one of the "
                   "machines that run a Tang server off.")]


def master_checks(fleet, roles, hosts, applied, fleet_arg):
    out = []
    control = any("control" in h.modules for h in hosts.values())
    for h in fleet.hosts.values():
        if not _is_master(h, roles):
            continue
        n, m = h.name, hosts.get(h.name)
        if m is not None and backupmod.carries_wireguard(m):
            if os.path.isfile(backupmod._wireguard_copy(m)):
                out.append(_check("master-vpn:" + n, True, "The network keeps a copy of the VPN state of %s: set up again, "
                                                           "it knows every device and machine." % n))
            elif n not in applied:
                out.append(_check("master-vpn:" + n, None, "%s is not set up yet. The network keeps its VPN state from its "
                                                           "first set-up on." % n))
            else:
                out.append(_check("master-vpn:" + n, False,
                                  "The network has no copy of the VPN state of %s. Set up again, it would not know your "
                                  "devices: each would need its WireGuard config again." % n,
                                  "Apply it once: it keeps a copy.", (("Apply", "apply:" + n),)))
        if h.target == "coreos-ram":
            timer = os.path.isfile(os.path.join(backupmod._user_units(), ram_t._unit(fleet.path) + ".timer"))
            if control or timer:
                out.append(_check("master-watch:" + n, True, "%s runs in memory. After a reboot %s applies it "
                                  "automatically." % (n, "the control node" if control else "this controller's timer")))
            else:
                out.append(_check("master-watch:" + n, False,
                                  "%s runs in memory. After a reboot it waits empty until it is applied, and "
                                  "nothing does that automatically." % n,
                                  "A control node does it automatically: give one of your machines the control app."))
        # a master that stops answering: told about, or restarted at its provider (watchdog.py)
        from . import watchdog
        try:
            after, do = watchdog.policy(fleet, "master")
        except KiwiError:
            after, do = 15, "tell"
        if n in applied and not control:
            out.append(_check("master-gone:" + n, False, "Nothing checks whether %s is reachable: this network has no "
                              "control node." % n, "A control node runs a status check every ten minutes and "
                              "says so on its page.", (("Set up control node…", "control-setup"),)))
        elif n in applied and do == "tell":
            out.append(_check("master-gone:" + n, None, "When %s is unreachable, the control node says so on its page "
                              "after %d minutes. It does nothing else automatically." % (n, after),
                              "It can reboot the server at its hosting provider: the runbook's unreachable master, restart. "
                              "It has to be logged in there, in the master's settings.",
                              (("Runbook", "/settings?section=base:When+a+machine+is+gone"), ("Its settings", _settings(n, "base:Machine")))))
        elif n in applied:
            known = os.path.isfile(fleet.resolve_path("secrets/netcup.token"))
            out.append(_check("master-gone:" + n, True if known else False,
                              ("When %s is unreachable for %d minutes, the control node reboots it at its hosting provider, "
                               "at most three times a day." % (n, after)) if known else
                              ("The control node may reboot %s when it is unreachable, but nobody is logged in at its "
                               "hosting provider from here." % n),
                              "" if known else "Log in once, in the master's settings.",
                              () if known else (("Its settings", _settings(n, "base:Machine")),)))
        where = (h.cfg.get("vps") or {}).get("provider")
        if where in providers.PROVIDERS:
            out.append(_check("master-install:" + n, True, "%s can be installed again at %s from here, with one button."
                              % (n, providers.get(where).name)))
        else:
            out.append(_check("master-install:" + n, True, "%s is installed again from its install media by hand: at "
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
            what, fix = control_on_one_words(x[0].name, [m.name for m in x[1]], h.name)
            out.append(_check("control-places:" + h.name, False, what + ".", fix[:1].upper() + fix[1:] + "."))
        elif "mesh" in mods:
            out.append(_check("control-places:" + h.name, True, "%s, the control node, is on the VPN of %s and of %s: with "
                              "one of them unreachable, the control page still answers." % (h.name, every[0].name, every[1].name)))
    return out


WAY_WORDS = {"control": "the control node", "desktop": "the controller the network was set up with"}


def ways_check(fleet, fleet_arg):
    st = storemod.Store.for_fleet(fleet.path)
    if not st.exists():
        return _check("keys", False, "The network's secrets are plain files in its folder: there is no secret store and no recovery key.",
                      "Protect puts them in a secret store, one encrypted file, and gives you a recovery key.", (("Protect", "protect"),))
    others = [n for n, _k in st.ways() if n != "recovery"]
    fix = "Add a second controller, or set up a control node: it opens it too."
    do = (("Add controller…", "add-controller"), ("Set up control node…", "control-setup"))
    if not others:
        return _check("keys", False, "Only the recovery key opens the secret store.", fix, do)
    said = names(WAY_WORDS.get(n, n) for n in others)
    if len(others) == 1:
        return _check("keys", False, "Only %s opens the secret store, besides the recovery key. If it is lost, the "
                                     "network comes back only from a network backup and the recovery key." % said, fix, do)
    return _check("keys", True, "Besides the recovery key, %s open the secret store." % said, fix)


def key_check():
    return _check("recovery-key", None, "Recovery key unverified: required to open network backups.",
                  "Make sure you can find it: on paper or in a password manager, not on your machines. It starts "
                  "with AGE-SECRET-KEY-.")


# ---- the cases --------------------------------------------------------------------------
def _how(label, command="", page=None, app=None):
    return {"label": label, "command": command, "page": page, "app": app}


def rebuild_order(fleet, roles, hosts):
    """The order machines come back in after a whole home is gone: the master, then the
    machines that keep the backups, then the ones that open disks, then the others."""
    def rank(h):
        m = hosts.get(h.name)
        mods = m.modules if m is not None else []
        return (0 if _is_master(h, roles) else 1 if "backup-server" in mods else 2 if "tang" in mods else 3)
    return sorted(fleet.hosts.values(), key=rank)


def cases(fleet, roles, ms, hosts, state, fleet_arg):
    f = fleet_arg
    masters = [h for h in fleet.hosts.values() if _is_master(h, roles)]
    others = [h for h in fleet.hosts.values() if not _is_master(h, roles)]
    backed = [h for h in hosts.values() if "backup" in h.modules]
    ring_hosts = [h.name for h in fleet.hosts.values() if (h.cfg.get("unlock") or {}).get("rings")]
    st = storemod.Store.for_fleet(fleet.path)
    ways = [n for n, _k in st.ways()] if st.exists() else []
    computers = [n for n in ways if n not in ("recovery", "control")]
    rec = state.get("copy") or {}
    kept = sorted(((t, n) for n, t in (rec.get("hosts") or {}).items() if n in fleet.hosts), reverse=True)
    out = []

    # a service's data
    out.append({"id": "data", "title": "An app's data is wrong or was deleted",
                "by_itself": "Every machine with the backup app backs up every night, to its backup servers. "
                             "Nothing is restored automatically." + ("" if backed else
                             " No machine of this network has the backup app yet."),
                "you": "For one file, look in the app first: Nextcloud, Immich and the others keep their own trash "
                       "and file versions. For a whole app as it was on an earlier day, restore it from its "
                       "backup of that day. What it has now is replaced.",
                "how": [_how("Restore on %s" % h.name,
                             "kiwi-server backups %s %s <app> --restore --time '<time>'" % (f, h.name),
                             "/backups/%s" % h.name, "snapshots:%s" % h.name) for h in backed]})

    # a machine
    from . import partstandby
    ready = [(a, part, m) for a, part, m in partstandby.links(fleet)]      # (runs it, the part, keeps it ready)
    out.append({"id": "machine", "title": "Machine lost",
                "by_itself": "Nothing installs it again automatically; the other machines keep running. Once it is "
                             "installed anew and set up, a machine with the backup app finds itself in its backups and "
                             "restores its data automatically, then backs up as before. A machine without backups starts "
                             "empty." + ("" if not ready else " Warm standby on a second machine: %s. That replica is for "
                             "a switchover while its machine runs; a lost machine gets its data back from its backups "
                             "once it is installed anew."
                             % names(["%s of %s on %s" % (part, a, m) for a, part, m in ready])),
                "you": "Install it anew under the same name: make its install media, start the machine from them (its "
                       "disk is erased), then Set it up. An app needed before that comes from the machine's newest "
                       "backup onto another machine of its kind (what came after that backup is lost). A machine that only waits for unlock at start is not "
                       "lost: Unlock disk on its page." + (" Encrypted here: %s." % names(ring_hosts) if ring_hosts else ""),
                "how": [_how("%s's app onto another machine, from its newest backup" % h.name,
                             "kiwi-server move %s <app> %s <other machine> --gone" % (f, h.name),
                             "/hosts/%s?tab=services#move" % h.name, "move:%s" % h.name) for h in backed]
                + [_how("Rebuild %s" % h.name, rebuild_commands(h, fleet_arg), "/hosts/%s#rebuild" % h.name,
                        "rebuild:%s" % h.name) for h in others]
                + [_how("Unlock %s" % n, "kiwi-server unlock %s %s" % (f, n), "/hosts/%s" % n, "unlock:%s" % n) for n in ring_hosts]})

    # the master
    ram = [h.name for h in masters if h.target == "coreos-ram"]
    kept_vpn = [h.name for h in masters if h.name in hosts and backupmod.carries_wireguard(hosts[h.name])
                and os.path.isfile(backupmod._wireguard_copy(hosts[h.name]))]
    at = [(h, (h.cfg.get("vps") or {}).get("provider")) for h in masters]
    by_provider = [h.name for h, p in at if p in providers.PROVIDERS]
    you = []
    if by_provider:
        you.append("%s: install it again at its hosting provider, with one button. Everything on that server is erased; then it "
                   "is set up as the first time." % names(by_provider))
    if [h for h, p in at if p not in providers.PROVIDERS]:
        you.append("Make its install media, start the server from them (at a hosting provider: upload them as an ISO), then Set "
                   "it up.")
    you.append("A new server with another public IP address: change the master's address in its settings first. Your "
               "devices find it again automatically only when that address is a name you point to the new server.")
    out.append({"id": "master", "title": "The master is lost",
                "by_itself": "The machines on site keep running and keep their data. Until the master is back, nothing "
                             "reaches them from outside, and your devices have no VPN. A control node says so on "
                             "its page, and reboots the server at its hosting provider when its runbook allows it (Runbook: "
                             "unreachable master)."
                + (" %s runs in memory: after a reboot it is applied again automatically when a control node or a timer "
                   "watches it." % names(ram) if ram else "")
                + (" The network keeps a copy of the VPN state of %s: set up again, your devices and machines connect as "
                   "before, with no new codes." % names(kept_vpn) if kept_vpn else ""),
                "you": " ".join(you),
                "how": [_how(("Install %s again at %s" % (h.name, providers.get(p).name)) if p in providers.PROVIDERS
                             else "Rebuild %s" % h.name, rebuild_commands(h, fleet_arg),
                             "/hosts/%s#rebuild" % h.name, "rebuild:%s" % h.name) for h, p in at]})

    # a device
    out.append({"id": "device", "title": "A device was lost or stolen",
                "by_itself": "Nothing. It stays on your VPN until you remove it.",
                "you": "Remove it under Devices. From that moment its WireGuard key no longer works, even with its WireGuard "
                       "config still in the Kiwi app or the WireGuard app on it. If it was also a controller, do what the next "
                       "case says too.",
                "how": [_how("Devices", "kiwi-server device remove %s <device>" % f, "/devices", "device")]})

    # a machine of the network taken (recovery audit, 9 Dec 2026: no case said what to do)
    out.append({"id": "stolen", "title": "A machine was stolen",
                "by_itself": "Its disk stays closed: it opens only with its Tang servers, which answer on site and, through "
                             "the master, only the address it last connected from. Away from your network it waits for its "
                             "LUKS password.",
                "you": "Switch off automated unlocking for it under NBDE at once, then rotate its Tang servers' keys. Count "
                       "what it held while it ran as known: the passwords of its apps, a warm standby's way to another "
                       "machine's data, on a backup server the key of the copy at another place. So rotate the SSH keys and "
                       "the service secrets too. Then install a new machine under its name: it brings its data back from "
                       "its backups.",
                "how": [_how("NBDE", "", "/unlock"),
                        _how("Rotate keys", "kiwi-server rotate %s ring all\nkiwi-server rotate %s ssh\nkiwi-server rotate %s seed"
                             % (f, f, f), "/controllers", "rotate")]})

    # a computer that manages the network. What it knew of the backups (the recovery audit, 9 Dec 2026, G9): rotated, the
    # service secrets give the backup servers new passwords, so it fetches nothing from them; the keys inside a backup stay
    # (restic's never change), so whoever reaches the data can read it. The backup servers are reached only with those
    # passwords; an offsite copy with its account's login, which it knew and which only its provider changes.
    offsite = sorted(h.name for h in hosts.values() if "backup-server" in h.modules
                     and str((h.module_settings.get("backup-server") or {}).get("offsite_url") or ""))
    out.append({"id": "computer", "title": "A controller was lost or stolen",
                "by_itself": "Nothing. It can still open the secret store, and it knows what it saw.",
                "you": "Remove it under Controllers, so it can no longer open the secret store or get anything new. "
                       "Then rotate the SSH keys and the service secrets: the backup servers get new passwords too. If it "
                       "knew the password of the control page, change that too."
                + (" It also knew the login of the offsite copy of %s: change that password at the offsite host, then in "
                   "the backup server's settings (Offsite password). Until then it can still fetch that copy and read it."
                   % names(offsite) if offsite else "")
                + (" The controllers that can open the secret store now: %s." % names(computers) if computers else ""),
                "how": [_how("Controllers", "kiwi-server secrets remove %s %s" % (f, computers[0] if len(computers) == 1
                                                                                 else "<controller>"), "/controllers"),
                        _how("Rotate keys", "kiwi-server rotate %s ssh\nkiwi-server rotate %s seed" % (f, f),
                             "/controllers", "rotate")]
                + [_how("Offsite password of %s" % n, "", _settings(n, "mod:backup-server")) for n in offsite]})

    # the network itself
    holders = [WAY_WORDS.get(n, n) for n in ways if n != "recovery"]
    first = fleet.hosts.get(kept[0][1]) if kept else None
    fetch = fetch_from(fleet, state)
    if fetch:
        back = "kiwi-server restore --fetch %s --into ~/kiwi" % fetch[1]
    elif first is not None and _lan_ip(first):
        back = "kiwi-server restore --ssh %s@%s --into ~/kiwi" % (first.admin["user"], _lan_ip(first))
    else:
        back = "kiwi-server restore <network backup>.tar --into ~/kiwi"
    out.append({"id": "network", "title": "Network data lost: controller or control node gone",
                "by_itself": "The machines keep running and keep backing up; nothing on them changes. Nobody can "
                             "change the network until it is back."
                + (" %s can open it too: there it goes on as before." % names(holders) if len(holders) > 1 else ""),
                "you": ("Start a new machine from the starter stick, and choose Restore network… on its page: the address of %s (%s), "
                        "the recovery key and the control page's password. " % fetch if fetch else
                        "Restore the network from a network backup, with the recovery key: on a new machine from the starter stick, "
                        "on its page (Restore network…). ")
                + "A computer with Kiwi Server can do it too (Restore network…). "
                  "Then remove the lost one under Controllers and rotate the keys."
                + (" The newest network backup noted here is on %s." % kept[0][1] if kept else ""),
                "how": [_how("Restore network", back, None, "restore-copy"),
                        _how("Download network backup", "kiwi-server backup %s --local <folder>" % f, "/backups/network.tar", "copy")]})

    # a whole home
    order = rebuild_order(fleet, roles, hosts)
    out.append({"id": "home", "title": "A whole site is lost: new hardware, a new connection",
                "by_itself": "Nothing at that site runs any more. A rented master keeps running. Backups and network "
                             "backups kept on machines at that site are lost with them; the ones kept elsewhere are not.",
                "you": "Go in this order. First the network itself: from a network backup kept elsewhere, with the "
                       "recovery key, on a new controller or control node. With a new connection, change the machines' "
                       "static IP addresses in their settings before you make their install media. Then the machines, "
                       "one after the other, in the order below: each one whose backups are left restores its data "
                       "automatically.",
                "how": [_how("Restore network", back, None, "restore-copy")]
                + [_how("%d. %s" % (i + 1, h.name), rebuild_commands(h, fleet_arg), "/hosts/%s#rebuild" % h.name,
                        "rebuild:%s" % h.name) for i, h in enumerate(order)]})
    return out


# ---- the report -------------------------------------------------------------------------
def report(fleet, roles, ms, status=None, fleet_arg=None, now=None):
    from . import cli
    now = now if now is not None else time.time()
    fleet_arg = cli.typed_path(fleet_arg or fleet.path)      # as a person types it: ~/kiwi/fleet.yaml
    state = cli.fleet_state(fleet)
    applied = state.get("applied") or {}
    hosts = _resolved(fleet, roles, ms)
    said = None if status is None else {o.get("host"): o for o in status.get("hosts") or [] if isinstance(o, dict)}
    looked = (status or {}).get("time")
    checks = ([copy_check(fleet, state, applied, fleet_arg, now)]
              + data_checks(fleet, ms, hosts, applied, said, looked, fleet_arg, now)
              + restore_checks(fleet, ms, hosts, applied, said, looked, now)
              + copies_check(fleet, roles, ms, hosts)
              + unlock_checks(fleet, hosts, fleet_arg)
              + power_cut_checks(fleet, hosts, fleet_arg)
              + master_checks(fleet, roles, hosts, applied, fleet_arg)
              + control_checks(fleet, hosts)
              + [ways_check(fleet, fleet_arg), key_check()])
    checks.sort(key=lambda c: ORDER[c["ok"]])
    return {"fleet": fleet.path, "looked": looked, "checks": checks,
            "cases": cases(fleet, roles, ms, hosts, state, fleet_arg)}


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
    lines += ["", "Scenarios: what happens automatically in each case is on the control page (Recovery), in Kiwi Server, or --porcelain."]
    for k in rep["cases"]:
        lines += ["", "  " + k["title"]]
        for h in k["how"]:
            if h["command"]:
                cmds = h["command"].splitlines()
                if len(h["label"]) > 28:            # a long label on a line of its own: the commands stay in their column
                    lines.append("    %s" % h["label"])
                    lines += ["    %-28s %s" % ("", c) for c in cmds]
                else:
                    lines.append("    %-28s %s" % (h["label"], cmds[0]))
                    lines += ["    %-28s %s" % ("", c) for c in cmds[1:]]
    return "\n".join(lines)


def cmd(args):
    """`kiwi-server recovery <fleet> [--status FILE] [--porcelain]`."""
    from . import cli
    fleet, roles, ms = cli.load(args)
    status = None
    if args.status:
        try:
            status = json.loads(util.read_text(args.status))
        except (OSError, ValueError) as e:
            raise KiwiError("%s is not what status --porcelain gives: %s" % (args.status, e))
        if not isinstance(status, dict):
            raise KiwiError("%s is not what status --porcelain gives" % args.status)
    rep = report(fleet, roles, ms, status, args.fleet)
    if args.porcelain:
        print(json.dumps(rep, indent=1))
    else:
        print(human(rep))
