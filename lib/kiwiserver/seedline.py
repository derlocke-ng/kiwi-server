"""A network that is an older state of itself, and machines whose service secrets are newer (docs/design/rotate-seed.md).

A network backup made between two rotations of the service secrets, restored; or a spare control node that takes over in the
middle of one: the machines have secrets of a seed that this network never saw. Every machine keeps what it takes to go on
from there, in GIVEN_FILE of its stack (root's alone): the id of the seed its files are of, the ids of the ones that led to it,
and the secrets of its own that a new seed does not change by itself (rotate._kept_of): its databases' passwords, what
encrypts its data, its data disks' keys.

The proof that such a seed is a later one of this very network: the seed this network has now, or one that led to it, is among
those that led to the machine's. The network keeps that line itself (FROM, a link for each new seed). A seed file that was lost
and made anew has no link, so nothing is taken from a machine then: its seed file has to come back from a backup.

Taken in (take) for that machine alone: its seed is known from then on (HAD: KS_SEED_FROM of its applies), and the network has
its secrets as they are in its databases and on its disks, so the rotation can change them and nothing is locked out. Only the
ones that a machine gets in that file count (_told): everything else follows the network's own seed, whatever the machine says."""
import re

from kiwimodules.schema import coerce

from . import config, remote, util

GIVEN_FILE = "kiwi/env/given"       # (kiwi/env: a change of it restarts nothing, kiwi-stack's ks_host_changes)
FROM = ".seed-from/"                # in the pins: + a seed's id: the id of the one it replaced
HAD = ".seed-had/"                  # in the pins: + a host name/a seed's id: that machine has it, taken in from there
_ID = re.compile(r"[0-9a-f]{6,64}")
_WORD = re.compile(r"[!-~]{1,512}")
_LOOK = ("d=$(sed -n 's/^STACK_DIR=//p' /etc/kiwi-server/stack.env 2>/dev/null); "
         "echo \"$(sed -n 's/^STACK_SEED_ID=//p' /etc/kiwi-server/stack.env 2>/dev/null)\"; "
         "head -c 262144 \"$d/%s\" 2>/dev/null || true" % GIVEN_FILE)


LOST = "The usual reason: the network's secrets/seed was lost. Restore that file from the network backup"


class Older(Exception):
    """This machine had the network's seed of now and has a later one: the network is an older state, and its seed is one that
    was replaced."""


def line(fleet):
    """The ids of the network's seed and of those that led to it, the newest first."""
    pins, out = fleet.pins(), [fleet.seed_id()]
    while pins.get(FROM + out[-1]) and pins[FROM + out[-1]] not in out:
        out.append(pins[FROM + out[-1]])
    return out


def link(pins, new, old):
    """A new seed replaces `old`. One that a cut-off start had noted and never wrote is forgotten."""
    for k in [k for k, v in pins.items() if k.startswith(FROM) and v == old]:
        del pins[k]
    pins[FROM + new] = old


def _own(host):
    return host.hostname + "/", "onion/%s/" % host.name


def _told(ms, host, key, value):
    """Is this one of the secrets that this machine gets in GIVEN_FILE, with a value it can have? Its data disks' keys, its onion
    services' keys, and its modules' generated secrets (rotate._kept_of), also where a person's own is kept in its place. Not what
    a restart alone changes, and nothing else of the machine's: that derives from the network's seed."""
    machine, onions = _own(host)
    if not (_WORD.fullmatch(key) and _WORD.fullmatch(str(value))):
        return False
    if key.startswith(onions):
        return re.fullmatch("[0-9a-f]{64}", value) is not None
    if not key.startswith(machine):
        return False
    if key.startswith(machine + "disk//"):
        return re.fullmatch("[A-Za-z0-9]{32}", value) is not None
    module, _sl, rest = key[len(machine):].partition("/")
    for s in ms.get(module).settings if module in ms.modules else []:
        if s.key == rest and s.generate and getattr(s, "rotate", "") != "restart":
            try:
                return coerce(s, value, module) == value
            except util.KiwiError:
                return False
        if getattr(s, "generate_each", "") and not s.generate_hash_of and re.fullmatch(re.escape(s.key) + "/[^/]+", rest):
            return True
    return False


def given(fleet, ms, host):
    """{key: value}, as in the pins: the secrets of its own that this machine gets and that a new seed does not change by itself,
    also of an app that is switched off or was moved away."""
    from . import rotate
    own, pins, have = _own(host), fleet.pins(), {}
    for mark in (config.MOVED, rotate.GIVEN, ""):
        have.update({k[len(mark):]: v for k, v in pins.items() if k.startswith(tuple(mark + o for o in own))})
    have.update({k: v for k, v in rotate._kept_of(fleet, ms, [host]).items() if k.startswith(own)})
    return {k: v for k, v in have.items() if _told(ms, host, k, v)}


def given_text(fleet, ms, host):
    """GIVEN_FILE for this machine: "seed ID OLDER...", then a line "VALUE KEY" for each of them."""
    return "seed %s\n%s" % (" ".join(line(fleet)), "".join("%s %s\n" % (v, k) for k, v in sorted(given(fleet, ms, host).items())))


def parse(text):
    """([the seed's id, then those that led to it], {key: value}) of a GIVEN_FILE; ([], {}) for anything else."""
    first, _nl, rest = text.partition("\n")
    ids = first.split()[1:] if first.startswith("seed ") else []
    if not ids or not all(_ID.fullmatch(x) for x in ids):
        return [], {}
    return ids, {k: v for v, _sp, k in (x.partition(" ") for x in rest.splitlines()) if _WORD.fullmatch(k) and _WORD.fullmatch(v)}


def later(fleet, ids):
    """Is the first of these seeds a later one of this network than its own? ids: a machine's, the newest first."""
    known = [fleet.seed_id()] + fleet.seed_from().split()
    return bool(ids) and ids[0] not in known and bool(set(ids[1:]) & set(line(fleet)))


def had(fleet, hostname):
    """The seeds taken in from this machine, which its next apply names as known (roles.seed_lines)."""
    at = HAD + hostname + "/"
    return sorted(k[len(at):] for k in fleet.pins() if k.startswith(at))


def look(fleet, tgt, run=None):
    """(the id of the seed this machine runs with, the ids and the secrets it keeps itself: parse). An apply that was cut off can
    leave the second one newer: its databases were changed before it."""
    out = ((run or remote.run)(tgt, _LOOK) or b"").decode(errors="replace")
    has, _nl, rest = out.partition("\n")
    return has.strip(), *parse(rest)


def older(fleet, tgt, run=None):
    """Did this machine have the network's seed of now, and has a later one?"""
    _has, ids, _values = look(fleet, tgt, run)
    return later(fleet, ids) and fleet.seed_id() in ids


def _known(fleet, host):
    """The seeds that this machine takes an apply of this network from."""
    return [fleet.seed_id()] + fleet.seed_from().split() + had(fleet, host.hostname)


def take(fleet, ms, host, tgt, run=None, keep=lambda: None):
    """Asked before anything is changed on a machine: "" when it takes an apply of this network. One with a later seed of the
    same network is taken in first. Else why not. Older: the network needs a new seed before."""
    has, ids, values = look(fleet, tgt, run)
    known, new = _known(fleet, host), later(fleet, ids) and ids[0] not in had(fleet, host.hostname)
    if not has or (has in known and not new):
        return ""
    if not new or has not in known + ids[:1]:
        return "its service secrets are of a seed this network does not know (%s): nothing changed on it" % has[:20]
    if fleet.seed_id() in ids:
        raise Older(host.name)
    onions = _own(host)[1]

    def note(pins):
        for k, v in values.items():
            if not _told(ms, host, k, v):
                continue
            parts = k.split("/", 2) if k.startswith(host.hostname + "/disk/") else k.split("/")
            now = pins.get(k) or pins.get(config.MOVED + k) or ("" if k.startswith(onions) else fleet.derive_secret(*parts))
            if now != v:
                if pins.get(k):
                    config.pin_aside(pins, k, pins[k])
                pins[k] = v
        pins[HAD + host.hostname + "/" + ids[0]] = "1"  # (last and with them in one step: they are read back once)
    fleet.change_pins(note)
    keep()
    return ""


def refuse(fleet, host, tgt):
    """A plain apply to a machine whose service secrets are not this network's, or newer ones: refused before anything is sent,
    with the way out. The machine's own check (lib.sh, ks_seed_ours) would end it too, for a role that gets there another way."""
    if not fleet.has_seed():
        return
    has, ids, _values = look(fleet, tgt)
    if later(fleet, ids) and ids[0] not in had(fleet, host.hostname):
        raise util.Worded("%s has newer service secrets than this network, which was restored from an older backup. Nothing "
                          "changed on it. Rotate the service secrets, which brings every machine onto one set: kiwi-server "
                          "rotate %s seed" % (host.name, fleet.path),
                          "%s has newer service secrets than this network, which was restored from an older backup. Nothing "
                          "changed on it. Rotate the service secrets (Controllers, Rotate keys): that brings every machine "
                          "onto one set" % host.name)
    if _ID.fullmatch(has) and has not in _known(fleet, host):       # (not what a login shell prints before it)
        raise util.KiwiError("%s: its service secrets are of a seed this network does not know (%s): nothing changed on it. %s"
                             % (host.name, has[:20], LOST))


def refuse_lost(fleet):
    """Before a new seed is made: no machine that answers has a seed of this network, so the network's own is not theirs (its file
    was lost and made anew). A new one would keep what the wrong one gives as the databases' passwords and the disks' keys."""
    strange = ""
    for h in fleet.hosts.values() if fleet.has_seed() else ():
        try:
            has, ids, _values = look(fleet, remote.reach(h))
        except util.KiwiError:
            continue                        # (it does not answer: the others say it)
        if has in _known(fleet, h) or later(fleet, ids):
            return
        strange = strange or (_ID.fullmatch(has) and has)
    if strange:
        raise util.KiwiError("the machines' service secrets are of a seed this network does not know (%s): nothing changed. %s"
                             % (strange[:20], LOST))


def newer(fleet, host, measured):
    """A machine's facts (facts.parse), measured against this network: with `newer_secrets` when its service secrets are of a
    later seed (later), which its row then says; without the secrets of a restored app that a rotation looked at since and that
    a person set there (rotate.THEIRS). Nothing while the secret store is closed."""
    from . import rotate
    try:
        backup = measured.get("backup") or {}
        if backup.get("not_set"):
            pins = fleet.pins()
            backup["not_set"] = [x for x in backup["not_set"] if rotate.THEIRS + "%s/%s/%s" % (host.hostname, x[0], x[1]) not in pins]
        ids = measured.pop("seeds", None) or []
        if fleet.has_seed() and later(fleet, ids) and ids[0] not in had(fleet, host.hostname):
            measured["newer_secrets"] = True
    except (util.KiwiError, OSError):
        pass
