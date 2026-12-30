"""Move a part to another machine (docs/design/scale.md): its data, its secrets, its name.

    kiwi-server move FLEET PART FROM TO          the plan: what would happen, and what stands in the way
    kiwi-server move FLEET PART FROM TO --yes    do it

What it does, in this order:

1. The part stops on the machine it leaves, and that machine makes one last backup: the copy
   the part is restored from holds everything.
2. The part's generated secrets are pinned to the new machine (secrets/pins.json): a database
   password stays what the data was made with.
3. The fleet file: the part and its settings move to the new machine, and it keeps its name
   (`cloud.papaya.home` stays `cloud.papaya.home`, unless names are by service already).
4. The new machine is applied, and gets the part's data from the old machine's backups
   (`kiwi-stack restore --from`, kiwi-modules 0.104): the old machine's way into them goes
   over for that one run.
5. The old machine is applied (the part is gone there; its data stays on its disk for a while), then
   every machine the change reaches (the ones that answer for names).
6. The new machine starts a backup: from then on the part is in the new machine's own store.

The data the part left behind goes later (the owner, 18 Dec 2026: "30 days is fine (make that a setable
option nonetheless)"): the move, as a job of the control node, ends with a line that names it (MOVED);
the control node keeps it as a record, says three days before that it goes, and then removes it on
that machine with `kiwi-server old-data` (REMOVE), only what the record names and only once the part
runs there no more. recovery.old_data_days in the defaults, 30 unless set; 0 keeps it. The backup
server's store does not move with it (it keeps no backup of itself): it is left behind and goes the
same way.
"""
import copy
import json
import os
import re
import time

import yaml

from . import config, names as namesmod, partstandby, util
from .util import KiwiError

PINS = "secrets/pins.json"
ACCOUNTS = "secrets/accounts/%s-%s.json"     # a part's sign-in with the network's accounts (cli.accounts_file)
SIGN_IN = "sign-in"                          # in kept_of's list: that file


def _listed(host):
    return [str(x) for x in (host.role_settings_raw or {}).get("modules") or []]


def _docker_dir(host):
    return str((host.role_settings_raw or {}).get("docker_dir") or "")


PROXY = "reverse-proxy"
LAST_PUBLIC = "no site has a name outside the fleet's domain"     # the proxy's own check, when `public` has nothing left
OPEN_KEYS = ("public", "acme_email", "acme_staging")       # what makes a public name answer: carried to the new machine


def is_public(name, host):
    """A name outside the fleet's domain: the Internet's, answered through the master with a
    certificate from Let's Encrypt (reverse-proxy.public)."""
    domain = str(host.cfg.get("domain") or "")
    return bool(name) and not (name == host.hostname or (domain and name.endswith("." + domain)))


def changed_data(raw, part, src, dst, name_setting=None, name_value=None, open_too=False, swap_ready=False):
    """The fleet file's data with the part moved: off `src`'s list and settings, onto `dst`'s. A
    standby the part had (keep_ready) ends with the move: the part is elsewhere now. `swap_ready`
    (a switch to the standby): the machine it leaves keeps it ready from now on, so the two stay
    a pair; it fetches the part's data once it is back."""
    data = copy.deepcopy(raw)
    hosts = data["hosts"]
    ready = hosts[src.name].get("keep_ready")
    if isinstance(ready, dict) and part in ready:
        ready.pop(part)
        if not ready:
            hosts[src.name].pop("keep_ready")
    if swap_ready:
        back = hosts[dst.name].get("keep_ready")
        back = dict(back) if isinstance(back, dict) else {}
        back[part] = src.name
        hosts[dst.name]["keep_ready"] = back
    s_role, d_role = src.role, dst.role
    s_block = hosts[src.name].setdefault(s_role, {})
    d_block = hosts[dst.name].setdefault(d_role, {})
    s_mods = list(s_block.get("modules") or _listed(src))
    d_mods = list(d_block.get("modules") or _listed(dst))
    s_block["modules"] = [m for m in s_mods if m != part]
    d_block["modules"] = d_mods + ([part] if part not in d_mods else [])
    settings = s_block.pop(part, None)
    if not isinstance(settings, dict):
        settings = {}
    settings = dict(settings)
    if name_setting and name_value:
        settings[name_setting] = name_value
    if settings:
        d_block[part] = settings
    if open_too:                        # a public name: the new machine's proxy opens to the Internet as the old one's is
        was = s_block.get(PROXY) if isinstance(s_block.get(PROXY), dict) else {}
        was = dict((src.role_settings_raw or {}).get(PROXY) or {}, **was)
        now = d_block.setdefault(PROXY, {})
        if isinstance(now, dict):
            for k in OPEN_KEYS:
                if k in was and k not in now:
                    now[k] = was[k]
            now["public"] = True
    return data


def plan(fleet, roles, ms, part, src_name, dst_name, applied=None, render=None, standby=False, gone=False, old_days=None):
    """{part, from, to, name, carry, pins, steps, stops, notes, data}: what a move would do.
    `gone`: the machine it leaves is dead; the part comes from its newest backup. `old_days`: the
    control node removes the data it leaves after that many days (0: kept); None: nobody does.
    `stops` non-empty: it cannot be done as things are. `data`: the fleet file's data after it.
    `render(fleet, host)`: renders a machine as an apply would and raises KiwiError on what an
    apply would refuse; with it the plan tries both machines as they would be after the move
    (20 Nov 2026: a hidden service on the old machine still named the part that left, and the
    move found out half way)."""
    stops, notes = [], []
    out = {"part": part, "from": src_name, "to": dst_name, "name": "", "carry": False, "pins": [], "kept": [], "steps": [],
           "stops": stops, "notes": notes, "data": None, "name_setting": None, "name_value": None}
    src, dst = fleet.hosts.get(src_name), fleet.hosts.get(dst_name)
    for n, h in ((src_name, src), (dst_name, dst)):
        if h is None:
            stops.append("there is no machine %s" % n)
    m = ms.modules.get(part)
    if m is None:
        stops.append("there is no app %s" % part)
    if stops:
        return out
    if src is dst:
        stops.append("%s is on %s already" % (part, src_name))
        return out
    if part not in _listed(src):
        stops.append("%s is not among %s's apps (%s)" % (part, src_name, ", ".join(_listed(src)) or "none"))
    if part in _listed(dst):
        stops.append("%s has %s already" % (dst_name, part))
    for h in (src, dst):
        if h.role not in roles:
            stops.append("%s has no role an app runs under" % h.name)
    if stops:
        return out
    if roles[src.role].node_type != roles[dst.role].node_type:
        stops.append("%s is a %s and %s a %s: their apps keep their data under different names, the data "
                     "would not land where the app looks for it" % (src_name, roles[src.role].node_type,
                                                                     dst_name, roles[dst.role].node_type))
    if _docker_dir(src) != _docker_dir(dst):
        stops.append("the two machines keep their Compose projects in different folders (docker_dir): the data would not "
                     "land where the app looks for it")
    backup = getattr(m, "backup", None)
    if backup and backup.get("aside"):
        backup = None           # (every machine's Pi-hole keeps the lists typed into it: a move takes none along, and needs no backup app)
    out["carry"] = bool(backup)
    if backup and backup.get("no_restore"):
        stops.append("%s is not restored from a backup: %s" % (part, backup.get("no_restore")))
    if backup and "backup" not in _listed(src) and not standby:
        stops.append("%s keeps no backups (the backup app): there is nothing to carry %s's data with" % (src_name, part))
    if backup and "backup" not in _listed(dst) and not standby:
        stops.append("%s has no backup app: %s's data comes over through it, and is backed up there afterwards"
                     % (dst_name, part))
    if applied is not None:
        for h in (src, dst):
            if h.name not in applied:
                stops.append("%s is not set up yet" % h.name)
    # its name stays
    nb = getattr(m, "named_by", None)
    if nb:
        name = namesmod.name_of(fleet, src, part, ms, namesmod.plan(fleet, ms))
        out["name"] = name
        by_service = namesmod.kind(dst) == "service" and name == "%s.%s" % (nb["word"], dst.cfg.get("domain") or "")
        hand = ((src.role_settings_raw or {}).get(part) or {}).get(nb["setting"])
        if not by_service or hand:
            out["name_setting"] = nb["setting"]
            out["name_value"] = str(hand) if hand else (("https://" + name) if nb["url"] else name)
    elif part == "accounts":            # named after its machine unless a person named it, and people's passkeys belong to the name
        hand = ((src.role_settings_raw or {}).get(part) or {}).get("accounts_hostname")
        out["name"] = str(hand or "id." + src.hostname)
        out["name_setting"], out["name_value"] = "accounts_hostname", out["name"]
    out["pins"] = [s.key for s in m.settings if getattr(s, "generate", False)]
    out["kept"] = kept_of(fleet, part, src, m)
    # a public name answers only where the proxy is open to the Internet (20 Nov 2026: the pastebin
    # moved, that setting stayed behind, and its public name was dead)
    opened = lambda h: bool(((h.role_settings_raw or {}).get(PROXY) or {}).get("public"))
    open_too = bool(nb) and is_public(out["name"], src) and opened(src) and not opened(dst)
    out["open"] = open_too
    data = changed_data(fleet.as_file, part, src, dst, out["name_setting"], out["name_value"], open_too, swap_ready=standby)
    out["data"] = data
    def tried(data):
        """What is in the way with the fleet as `data` has it: does the new machine take the part,
        and does the old one stand without it?"""
        found = []
        try:
            after = config.Fleet.of(fleet.path, copy.deepcopy(data))
            for e in after.hosts[dst_name].validate(roles) + after.hosts[src_name].validate(roles):
                found.append(e)
            namesmod.assign(after, ms)
            if render is not None and not found:
                for n in (dst_name, src_name):
                    try:
                        render(after, after.hosts[n])
                    except KiwiError as e:
                        more = (" (something else on %s still refers to %s: take it out there first)" % (src_name, part)
                                if n == src_name else "")
                        found.append("after the move %s%s" % (e, more))
        except KiwiError as e:
            found.append(str(e))
        return found

    found = tried(data)
    closes = False
    if found and nb and is_public(out["name"], src) and opened(src) and any(LAST_PUBLIC in e for e in found):
        # the part was the last public name there: the old machine's proxy closes to the Internet,
        # it would refuse to be open with nothing to show
        closed = copy.deepcopy(data)
        closed["hosts"][src_name].setdefault(src.role, {}).setdefault(PROXY, {})["public"] = False
        again = tried(closed)
        if not again:
            data, found, closes = closed, again, True
            out["data"] = data
    stops.extend(found)
    out["closes"] = closes
    if part == STORE and not standby:
        # (its own folder is the store: nothing backs it up, so nothing carries it)
        notes.append("%s's store does not move: %s starts an empty one" % (part, dst_name))
    elif not backup:
        notes.append("%s keeps no data of its own to carry: only its settings and secrets move" % part)
    elif standby and "backup" not in _listed(dst):
        # a switchover needs no backup app to carry the data (the replica does), but afterwards nothing backs the app
        # up on a machine without one (the recovery audit, 9 Dec 2026, G10)
        notes.append("%s has no backup app: after the switch nothing backs %s up until %s gets one"
                     % (dst_name, part, dst_name))
    if gone and backup:
        notes.append("%s's data is as %s's newest backup has it: what came after that backup is lost%s" % (
            part, src_name, util.do("", " (kiwi-server backups %s %s lists them)" % (fleet.path, src_name))))
    if gone:
        notes.append("should %s be reachable again, it still runs its old copy of %s until it is applied: apply it, or "
                     "install it anew" % (src_name, part))
    elif standby:
        pass                    # (the two stay a pair: it keeps the part ready there, over that data)
    elif old_days is None or not (backup or part == STORE):
        notes.append("%s's data stays on %s's disk after the move, unused: delete it there when the app runs well on %s"
                     % (part, src_name, dst_name))
    else:
        notes.append(old_note(part, src_name, old_days))
    if nb and is_public(out["name"], src):
        notes.append("%s is a public name: it answers from %s once the master is applied too (the move does that) and "
                     "%s has its certificate from Let's Encrypt, a minute or two" % (out["name"], dst_name, dst_name))
    out["steps"] = [
        ("%s is unreachable: %s comes from its newest backup" % (src_name, part)) if gone else
        "%s stops on %s%s" % (part, src_name, ", and %s makes one last backup" % src_name if backup else ""),
        (("its %d generated secret%s %s, pinned to %s" % (
            len(out["pins"]), "" if len(out["pins"]) == 1 else "s",
            "stays what it is" if len(out["pins"]) == 1 else "stay what they are", dst_name))
        if out["pins"] else "it has no generated secrets") + (
        "; %s %s with it" % (kept_words(out["kept"]), "go" if len(out["kept"]) > 1 else "goes") if out["kept"] else ""),
        "the fleet file: %s and its settings move from %s to %s%s%s" % (
            part, src_name, dst_name, "; it stays %s" % out["name"] if out["name"] else "",
            "; %s's proxy opens to the Internet for that name, as %s's is" % (dst_name, src_name) if open_too else ""),
        "%s is applied%s" % (dst_name, ", and gets %s's data from %s's backups" % (part, src_name) if backup else ""),
        ("every machine the change reaches; not %s, which is unreachable" % src_name) if gone else
        "%s is applied (the app is gone there%s), then every machine the change reaches" % (
            src_name, "; its proxy closes to the Internet, no public name is left there" if closes else ""),
    ] + (["%s starts a backup: from then on %s is in its own repository" % (dst_name, part)] if backup else [])
    return out


def say(p, out=print):
    out("Move %s from %s to %s%s" % (p["part"], p["from"], p["to"], ": it stays %s" % p["name"] if p["name"] else ""))
    if p["stops"]:
        out("")
        out("Move blocked:")
        for s in p["stops"]:
            out("  - %s" % s)
        return
    out("")
    for i, s in enumerate(p["steps"], 1):
        out("  %d. %s" % (i, s))
    for n in p["notes"]:
        out("  note: %s" % n)


def _pins(fleet):
    try:
        with open(fleet.resolve_path(PINS)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _of(pins, host, part):
    """{pin: value}: what the pins hold for the part on this machine, what it was given and what it had there before a move too."""
    own = "%s/%s/" % (host.hostname, part)
    return {k: v for k, v in pins.items() if k.startswith((own, ".given/" + own, ".tried/" + own, ".theirs/" + own, config.MOVED + own))}


def pin_secrets(fleet, part, src, dst, keys):
    """The part's generated secrets as `src` has them, pinned under `dst`'s name, and the ones it had there before, set aside under
    that name: its older backups have them (Fleet.older_secrets). What `dst` had for the part itself (an older copy of it) is set
    aside too, and given back by put_back. Returns (how many, what put_back needs)."""
    new, was = {"%s/%s/%s" % (dst.hostname, part, key): fleet.derive_secret(src.hostname, part, key) for key in keys}, {}
    before = {"%s/%s/%s" % (dst.hostname, part, key): fleet.older_secrets(src.hostname, part, key) for key in keys}

    def pin(pins):
        was.update(_of(pins, dst, part))
        for k, v in was.items():
            at = k[k.index(dst.hostname + "/"):]
            if at in new:
                if v != new[at] and not k.startswith((".tried/", ".theirs/")):
                    config.pin_aside(pins, at, v)
                del pins[k]
        there = set(pins)
        for at, values in before.items():
            for v in reversed(values):
                config.pin_aside(pins, at, v)
        was.update({k: None for k in set(pins) - there})        # (put_back takes these away again)
        pins.update(new)
        for key in keys:            # (a value that was set and never confirmed goes along: rotate.in_place)
            tried = pins.get(".tried/%s/%s/%s" % (src.hostname, part, key))
            if tried:
                pins[".tried/%s/%s/%s" % (dst.hostname, part, key)] = tried
    fleet.change_pins(pin)
    return len(keys), was


def put_back(fleet, part, src, dst, was):
    """The move was undone: `dst` has the secrets it had before. Ones it had not stay noted as a moved app's (config.MOVED):
    what is left there of the copy opens with them. The copy of `src`'s sign-in under its name goes (carry_kept)."""
    for part_ in (part, part + "-public"):
        there, copy = (fleet.resolve_path(ACCOUNTS % (h.name, part_)) for h in (src, dst))
        if os.path.isfile(there) and os.path.isfile(copy) and util.read_text(there) == util.read_text(copy):
            os.remove(copy)
    came, was = [k for k, v in was.items() if v is None], {k: v for k, v in was.items() if v is not None}

    def back(pins):
        for k in came:
            pins.pop(k, None)
        now = _of(pins, dst, part)
        for k in now:
            del pins[k]
        have = {k[k.index(dst.hostname + "/"):] for k in was}
        pins.update({config.MOVED + k: v for k, v in now.items() if k.startswith(dst.hostname + "/") and k not in have})
        pins.update(was)
    fleet.change_pins(back)


def leave_secrets(fleet, part, src, keys):
    """The part runs elsewhere now: its generated secrets on `src` are a moved app's (config.MOVED). No rotation waits for
    them; should the part come back there on its old data, they open it, and count as from before (rotate.stuck)."""
    own = "%s/%s/" % (src.hostname, part)
    has = {key: fleet.derive_secret(src.hostname, part, key) for key in keys}

    def leave(pins):
        for key, v in has.items():
            for before in ("", ".given/", ".tried/", ".theirs/"):
                pins.pop(before + own + key, None)
            pins[config.MOVED + own + key] = v
    fleet.change_pins(leave)


def kept_of(fleet, part, src, mod):
    """What the secret store keeps for the part on `src` besides its generated secrets: passwords
    set by hand and kept there (`secrets keep`, the page's and the app's fields: Vaultwarden's
    admin token, a provider's key) and its sign-in with the network's accounts (`accounts
    connect`). Both are kept under the machine's name, so a move carries them: without them the
    part would come up on the new machine without its admin page, or without the accounts' sign-in.
    [a setting's key, or SIGN_IN]"""
    pins = _pins(fleet)
    out = [s.key for s in getattr(mod, "settings", None) or []
           if getattr(s, "type", "") == "secret" and not getattr(s, "generate", False)
           and pins.get("%s/%s/%s" % (src.hostname, part, s.key)) not in (None, "")]
    if any(os.path.isfile(fleet.resolve_path(ACCOUNTS % (src.name, part + x))) for x in ("", "-public")):
        out.append(SIGN_IN)
    return out


def kept_words(kept):
    """kept_of's list, said: "the password kept in the store (admin_token) and its sign-in with
    the network's accounts"."""
    keys = [k for k in kept if k != SIGN_IN]
    words = (["the password%s kept in the secret store (%s)" % ("" if len(keys) == 1 else "s", ", ".join(keys))] if keys else [])
    return " and ".join(words + (["its single sign-on with the network's accounts"] if SIGN_IN in kept else []))


def carry_kept(fleet, part, src, dst, kept):
    """What kept_of found for the part on `src`, under `dst`'s name now. Returns how many."""
    pins = _pins(fleet)
    found = {"%s/%s/%s" % (dst.hostname, part, key): pins.get("%s/%s/%s" % (src.hostname, part, key)) for key in kept if key != SIGN_IN}
    found = {k: v for k, v in found.items() if v not in (None, "")}
    n = len(found)
    if n:
        fleet.change_pins(lambda pins: pins.update(found))
    for part_ in (part, part + "-public"):      # (the network's accounts, and the public ones: cli.accounts_file)
        was = fleet.resolve_path(ACCOUNTS % (src.name, part_))
        if SIGN_IN in kept and os.path.isfile(was):
            util.write_text(fleet.resolve_path(ACCOUNTS % (dst.name, part_)), util.read_text(was), 0o600)
            n += 1
    return n


def left_sign_in(fleet, ms, part, name):
    """The new machine runs it now. The old one may be gone, so its Apply may never come."""
    from . import fleetstate, oauth
    ended = oauth.left(fleet, ms, name, part=part)
    if ended:
        fleetstate.change(fleet.dir, lambda state: oauth.applied(state, name, ended))
        if not os.environ.get(util.PARENT_SAVES):
            oauth.settle(fleet)


def way_in(backup_settings, src):
    """What `kiwi-stack restore --from` reads on standard input: the old machine's way into its
    backups, from its backup part's settings as they resolve (the secrets from the seed)."""
    b = backup_settings or {}
    servers = list(dict.fromkeys(([b["server"]] if b.get("server") else []) + list(b.get("servers") or [])))
    if not servers or not b.get("repo_password") or not b.get("server_password"):
        raise KiwiError("%s's backup app does not say where its backups go" % src.name)
    return ("RESTIC_PASSWORD=%s\nRESTIC_REST_USERNAME=%s\nRESTIC_REST_PASSWORD=%s\nKIWI_TARGETS=%s\n"
            % (b["repo_password"], src.hostname, b["server_password"], " ".join(str(s) for s in servers)))


def write_fleet(fleet, data):
    text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)
    head = ""
    try:
        with open(fleet.path) as fh:
            first = fh.readline()
        if first.startswith("#"):
            head = first
            with open(fleet.path) as fh:
                for line in fh.readlines()[1:]:
                    if not line.startswith("#"):
                        break
                    head += line
    except OSError:
        pass
    # through util: on a control node the fleet file is a link into RAM, and a file put in the link's place (or a
    # .new beside it) would rest on its disk in plain text (found 13 Dec 2026)
    util.write_text(fleet.path, head + text, 0o600)


# ---- the old data a move leaves behind (the owner, 18 Dec 2026) -----------------------------------------------

OLD_DAYS = 30               # recovery.old_data_days when the fleet file does not say
LEAD = 3 * 86400            # the timeline says this long before that it goes
JOB_ENV = "KIWI_CONTROL_JOB"    # set for the control node's jobs: it keeps the record of what a move left behind
MOVED = '{"moved": '        # how the move's line about it begins (the control node reads it from the job's log)
SAID = '{"old-data": '      # ...and the removal's line about what it did
STORE = "backup-server"     # its folder is the store: nothing backs it up, so a move leaves it behind
STACK_ENV = "/etc/kiwi-server/stack.env"
HOMES = ("/home", "/var/home", "/root", "/var/roothome")
_PATH = re.compile(r"^/[A-Za-z0-9._@+/-]*$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
WHY = {"outside": "outside the stack folder", "link": "a symbolic link", "home": "a home folder",
       "stack": "the stack's own folder", "busy": "a container uses it", "plain": "not a plain name"}


def old_data_days(fleet):
    """recovery.old_data_days: the days the old data of a moved part stays on the machine it left; 0 keeps it."""
    v = (fleet.defaults.get("recovery") or {}).get("old_data_days")
    return OLD_DAYS if v is None else int(v)


def note_move(state, part, src, dst, at):
    """An app changed its machine, in what the network remembers (`moved`): the retention counts its old backups together with
    the new ones (left_behind, cli.cmd_prune), so they go as they would had it stayed."""
    state.setdefault("moved", {}).setdefault(part, {})[str(int(at))] = {"from": src, "to": dst}


def forget_moves(state, name):
    """A machine is out of the network: the moves from it and to it with it. The next one of that name is another machine."""
    for part, moves in list((state.get("moved") or {}).items()):
        for at in [at for at, m in moves.items() if name in (m.get("from"), m.get("to"))]:
            del moves[at]
        if not moves:
            del state["moved"][part]
    if not state.get("moved"):
        state.pop("moved", None)


def left_behind(state, name):
    """The apps that left the machine `name`: [{part, begin, end, since: [(machine, begin, end)]}]: the time each was there
    (seconds), and where it was from then on. One that came back has a time for each stay; one added there anew, without a
    move, is another app from then on, and none of its backups is in these times."""
    out = []
    for part, moves in sorted((state.get("moved") or {}).items()):
        try:
            row = sorted((float(at), m["from"], m["to"]) for at, m in moves.items())
        except (TypeError, ValueError, KeyError):
            continue
        for i, (end, src, dst) in enumerate(row):
            if src != name:
                continue
            begin = max([at for at, _f, to in row[:i] if to == name] or [0.0])
            here, since, at = dst, [], end
            for later, frm, to in row[i + 1:]:
                if frm == here:
                    since.append((here, at, later))
                    here, at = to, later
            out.append({"part": part, "begin": begin, "end": end, "since": since + [(here, at, float("inf"))]})
    return out


def setting_words():
    return "Moved app data in Network settings" if util.from_an_app() else "recovery.old_data_days"


def _when(days, now=None):
    t = util.local((time.time() if now is None else now) + days * 86400)
    return "%d %s" % (t.day, t.strftime("%b %Y"))


def old_note(part, src_name, days, now=None):
    """The move's note on what it leaves on `src_name`: when it goes, and what changes that."""
    what = "%s's old %s" % (part, "store, with the backups from before the move," if part == STORE else "data")
    if not days:
        return "%s stays on %s's disk (%s: 0)" % (what, src_name, setting_words())
    return "%s on %s goes in %s, on %s; %s changes that" % (what, src_name, util.count(days, "day"), _when(days, now),
                                                            setting_words())


def plain_name(name):
    """A container's or a volume's name as the stack gives them: nothing a shell or a path reads otherwise."""
    return isinstance(name, str) and bool(_NAME.match(name))


def unsafe(path, docker_dir):
    """Why `path` is no place to remove a moved part's data from, or "": it lies under the stack's folder (never
    the folder itself, nor / or a home), written plainly, and of the stack's own kiwi/ folder only a database's
    dumps. REMOVE asks the same again on the machine, with the links there resolved."""
    base = os.path.normpath(str(docker_dir or "/"))
    if base == "/" or base in HOMES or re.match(r"^(/var)?/home/[^/]+$", base) or not base.startswith("/"):
        return "the stack folder %s is no place for it" % (docker_dir or "/")
    if not isinstance(path, str) or not _PATH.match(path) or os.path.normpath(path) != path:
        return WHY["plain"]
    if not path.startswith(base + "/"):
        return WHY["outside"]
    own = base + "/kiwi"
    if (path == own or path.startswith(own + "/")) and not re.match(re.escape(own) + r"/backup/dumps/[^/]+(/|$)", path):
        return WHY["stack"]
    return ""


def store_of(host, bundle, docker_dir):
    """The backup server's store on `host`: its data_dir, else its folder in the stack (the module's data_path)."""
    s = (getattr(host, "module_settings", None) or {}).get(STORE) or {}
    return str(s.get("data_dir") or "%s/%s-backup-server/data" % (str(docker_dir).rstrip("/"), bundle.prefix))


def old_data(bundle, part, docker_dir, store=""):
    """What a move of `part` leaves on the machine it leaves: what that machine's backup script names as the part's
    data (what the move carries over, partstandby.folders), its database's dumps, and `store` (the backup server's
    store, which no move carries). {"paths", "volumes", "outside": [[path, why]]}: unsafe() keeps a path out, said."""
    found = [store] if store else []
    f = partstandby.folders(bundle, part) or {}
    found += list(f.get("frozen") or []) + list(f.get("bulk") or [])
    entry = (getattr(bundle, "files", None) or {}).get("kiwi/backup.sh")
    text = entry[0] if isinstance(entry, (tuple, list)) else entry or ""
    text = text.decode(errors="replace") if isinstance(text, bytes) else text
    found += [x.split(":", 1)[0].rstrip("/") for x in partstandby.backup_list(text, "FROZEN", part) or [] if "/kiwi/backup/dumps/" in x]
    paths, outside = [], []
    for p in dict.fromkeys(found):
        why = unsafe(p, docker_dir)
        (outside.append([p, why]) if why else paths.append(p))
    return {"paths": paths, "volumes": [v for v in f.get("volumes") or [] if plain_name(v)], "outside": outside}


def last_line(text, start):
    """The last line of `text` that begins with `start`, as the JSON it is; None without one."""
    for line in reversed((text or "").splitlines()):
        if line.startswith(start):
            try:
                got = json.loads(line)
            except ValueError:
                return None
            return got if isinstance(got, dict) else None
    return None


def old_data_step(rec, days, now):
    """What the control node's sweep does with a record of old data now: ("keep", None) with 0 days or before its
    time; ("tell", goes) to say on the timeline when it goes (LEAD before, at once when the setting is shorter or
    the node was away: it never goes sooner than it said); ("remove", goes) when it goes."""
    if not days:
        return "keep", None
    due = float(rec.get("at") or 0) + days * 86400
    lead = min(LEAD, days * 86400)
    told = rec.get("told")
    if told is not None and due - lead > float(told) + 3600:     # the setting was raised since: said again then
        told = None
    if told is None:
        return ("keep", None) if now < due - lead else ("tell", max(due, now + lead))
    goes = max(due, float(told) + lead)
    return ("remove" if now >= goes else "keep"), goes


def removal_input(paths, volumes, containers):
    """What REMOVE reads on standard input: one thing a line."""
    return "".join("%s %s\n" % (kind, x) for kind, xs in (("path", paths), ("volume", volumes), ("container", containers))
                   for x in xs).encode()


def read_removal(text, out):
    """REMOVE's lines into `out` (removed, absent, kept [[what, why]], runs, stop)."""
    done = False
    for line in (text or "").splitlines():
        w = line.split()
        if not w:
            continue
        if w[0] == "kiwi-done":
            done = True
        elif w[0] == "kiwi-stop":
            out["stop"] = " ".join(w[1:])[:200] or "it stopped"
        elif w[0] == "kiwi-runs" and len(w) > 1:
            out["runs"].append(w[1])
        elif w[0] in ("kiwi-removed", "kiwi-absent") and len(w) > 2:
            out["removed" if w[0] == "kiwi-removed" else "absent"].append(w[2])
        elif w[0] in ("kiwi-kept", "kiwi-failed") and len(w) > 2:
            out["kept"].append([w[2], "it could not be removed" if w[0] == "kiwi-failed" else WHY.get(w[3] if len(w) > 3 else "", "kept")])
    if not done and not out["stop"] and not out["runs"]:
        out["stop"] = "it stopped before its end"
    return out


def removal_script(env=STACK_ENV):
    return REMOVE.replace("@ENV@", "'%s'" % env.replace("'", ""))


# Runs as root through `sh -c` (remote.run): POSIX sh, no bash.
MOUNTS = r'''ids=$("$rt" ps -aq 2>/dev/null) || { echo "kiwi-stop $rt does not answer"; exit 0; }
used=''
if [ -n "$ids" ]; then
    used=$("$rt" inspect --format '{{range .Mounts}}{{println .Source}}{{end}}' $ids 2>/dev/null) || {
        echo "kiwi-stop $rt does not answer"; exit 0; }
fi
busy() {    # a container uses $1, something in it, or a folder around it (but /, the stack folder, its kiwi/)
    printf '%s\n' "$used" | while IFS= read -r s; do
        [ -n "$s" ] || continue
        s=$(realpath -m -- "$s")
        case $s/ in "$1"/*) echo y; break ;; esac
        if [ "$s" = / ] || [ "$s" = "$base" ] || [ "$s" = "$base/kiwi" ]; then continue; fi
        case $1/ in "$s"/*) echo y; break ;; esac
    done
}
'''

REMOVE = r'''# kiwi-server: the old data of an app that moved away, off this machine (partmove.py). Only what the control
# node's record names (standard input: "path P", "volume V", "container C", one a line), only while none of the app's
# containers is here any more, and only what lies under the stack's folder and no container uses: never /, a home,
# or the stack's own kiwi/ folder (a database's dumps in it are the app's). One line a thing.
set -f
paths='' vols='' cons=''
while IFS= read -r line; do
    case $line in
        "path "*) paths="$paths ${line#path }" ;;
        "volume "*) vols="$vols ${line#volume }" ;;
        "container "*) cons="$cons ${line#container }" ;;
    esac
done
env=@ENV@
[ -r "$env" ] || { echo "kiwi-stop this machine has no stack"; exit 0; }
. "$env"
rt=${STACK_RUNTIME:-podman}
case $rt in podman|docker) ;; *) echo "kiwi-stop its container runtime is unknown"; exit 0 ;; esac
command -v "$rt" >/dev/null 2>&1 || { echo "kiwi-stop $rt is not on this machine"; exit 0; }
base=$(realpath -e -- "${STACK_DIR:-/nonexistent}" 2>/dev/null) || { echo "kiwi-stop its stack folder is not there"; exit 0; }
case $base in
    /|/home|/var/home|/root|/var/roothome|/usr|/usr/*|/etc|/etc/*|/boot|/boot/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*)
        echo "kiwi-stop its stack folder $base is no place for it"; exit 0 ;;
esac
homes=$(getent passwd 2>/dev/null | cut -d: -f6 | while IFS= read -r h; do [ -n "$h" ] && realpath -m -- "$h"; done)
[ -n "$homes" ] || { echo "kiwi-stop its users' home folders could not be read"; exit 0; }
if printf '%s\n' "$homes" | grep -Fxq -- "$base"; then echo "kiwi-stop its stack folder $base is a home folder"; exit 0; fi
ran=''
for c in $cons; do
    case $c in *[!A-Za-z0-9_.-]*|-*) continue ;; esac
    if "$rt" container inspect "$c" >/dev/null 2>&1 || systemctl cat "$c.service" >/dev/null 2>&1; then
        echo "kiwi-runs $c"; ran=1
    fi
done
[ -z "$ran" ] || exit 0
''' + MOUNTS + r'''for p in $paths; do
    case $p in /*) ;; *) echo "kiwi-kept path $p plain"; continue ;; esac
    case $p in *[!A-Za-z0-9._@+/-]*|*/../*|*/..|*/./*|*/.|*//*) echo "kiwi-kept path $p plain"; continue ;; esac
    if [ -L "$p" ]; then echo "kiwi-kept path $p link"; continue; fi
    r=$(realpath -m -- "$p")
    case $r in "$base"/?*) ;; *) echo "kiwi-kept path $p outside"; continue ;; esac
    case $r in "$base"/kiwi|"$base"/kiwi/*)
        case $r in "$base"/kiwi/backup/dumps/?*) ;; *) echo "kiwi-kept path $p stack"; continue ;; esac ;;
    esac
    if [ -n "$(printf '%s\n' "$homes" | while IFS= read -r h; do case $h/ in "$r"/*) echo y ;; esac; done)" ]; then
        echo "kiwi-kept path $p home"; continue
    fi
    if [ -n "$(busy "$r")" ]; then echo "kiwi-kept path $p busy"; continue; fi
    if [ ! -e "$r" ]; then echo "kiwi-absent path $p"; continue; fi
    if rm -rf --one-file-system -- "$r"; then echo "kiwi-removed path $p"; else echo "kiwi-failed path $p"; fi
done
for v in $vols; do
    case $v in *[!A-Za-z0-9_.-]*|-*) echo "kiwi-kept volume $v plain"; continue ;; esac
    if ! "$rt" volume inspect "$v" >/dev/null 2>&1; then echo "kiwi-absent volume $v"; continue; fi
    if [ -n "$("$rt" ps -aq --filter "volume=$v" 2>/dev/null)" ]; then echo "kiwi-kept volume $v busy"; continue; fi
    if "$rt" volume rm "$v" >/dev/null 2>&1; then echo "kiwi-removed volume $v"; else echo "kiwi-failed volume $v"; fi
done
echo kiwi-done
'''
