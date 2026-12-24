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
its secrets as they are in its databases and on its disks, so the rotation can change them and nothing is locked out. The network
signs what it gives (_sign), with a key that no machine has: a file that it did not write for this very machine counts for nothing."""
import hashlib
import hmac
import re

from . import config, remote, util

GIVEN_FILE = "kiwi/env/given"       # (kiwi/env: a change of it restarts nothing, kiwi-stack's ks_host_changes)
FROM = ".seed-from/"                # in the pins: + a seed's id: the id of the one it replaced
HAD = ".seed-had/"                  # in the pins: + a host name/a seed's id: that machine has it, taken in from there
NOTED = ".seed-given/"              # in the pins: + a host name: the id of the seed whose secrets it was given last (note)
_ID = re.compile(r"[0-9a-f]{6,64}")
_WORD = re.compile(r"[!-~]{1,512}")
_LOOK = ("d=$(sed -n 's/^STACK_DIR=//p' /etc/kiwi-server/stack.env 2>/dev/null); "      # (the word: a login shell may print before it)
         "echo \"kiwi-seed $(sed -n 's/^STACK_SEED_ID=//p' /etc/kiwi-server/stack.env 2>/dev/null)\"; "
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


def _told(ms, host, key):
    """Is this one of the secrets that this machine gets in GIVEN_FILE? Its data disks' keys, its onion services' keys, and its
    modules' generated secrets (rotate._kept_of), also where a person's own is kept in its place. Not what a restart alone
    changes, and nothing else of the machine's: that derives from the network's seed."""
    machine, onions = _own(host)
    if key.startswith((onions, machine + "disk//")):
        return True
    if not key.startswith(machine):
        return False
    module, _sl, rest = key[len(machine):].partition("/")
    return any(s.key == rest and s.generate and getattr(s, "rotate", "") != "restart"
               or getattr(s, "generate_each", "") and not s.generate_hash_of and re.fullmatch(re.escape(s.key) + "/[^/]+", rest)
               for s in (ms.get(module).settings if module in ms.modules else ()))


def given(fleet, ms, host):
    """{key: value}, as in the pins: the secrets of its own that this machine gets and that a new seed does not change by itself,
    also of an app that is switched off or was moved away."""
    from . import rotate
    own, pins, have = _own(host), fleet.pins(), {}
    for mark in (config.MOVED, rotate.GIVEN, ""):
        have.update({k[len(mark):]: v for k, v in pins.items() if k.startswith(tuple(mark + o for o in own))})
    have.update({k: v for k, v in rotate._kept_of(fleet, ms, [host]).items() if k.startswith(own)})
    return {k: v for k, v in have.items() if _told(ms, host, k) and _WORD.fullmatch(k) and _WORD.fullmatch(str(v))}


def _sign(fleet, host, text):
    """The network wrote this text for this machine. The key is in the secret store and the network backups alone, on no machine; it
    stays the same through a rotation (rotate._kept), so an older state of the network has it too."""
    return hmac.new(fleet.derive_secret("box", "salt").encode(), ("given:%s:%s" % (host.hostname, text)).encode(), hashlib.sha256).hexdigest()


def given_text(fleet, ms, host):
    """GIVEN_FILE for this machine: "seed ID OLDER...", then a line "VALUE KEY" for each of them, then the network's signature."""
    text = "seed %s\n%s" % (" ".join(line(fleet)), "".join("%s %s\n" % (v, k) for k, v in sorted(given(fleet, ms, host).items())))
    return "%ssigned %s\n" % (text, _sign(fleet, host, text))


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


def look(fleet, host, tgt, run=None):
    """(the id of the seed this machine runs with, the ids and the secrets it keeps itself: parse; none when this network did not
    write them for it). An apply that was cut off can leave the second one newer: its databases were changed before it."""
    out = ((run or remote.run)(tgt, _LOOK) or b"").decode(errors="replace")
    said = re.search(r"^kiwi-seed (.*)$\n?((?s:.*))", out, re.M)
    if not said:
        return "", [], {}
    text, _at, signed = said[2].rpartition("signed ")
    ours = hmac.compare_digest(signed.strip().encode(), _sign(fleet, host, text).encode()) if text else False
    return said[1].strip(), *parse(text if ours else "")


def older(fleet, host, tgt, run=None):
    """Did this machine have the network's seed of now, and has a later one?"""
    _has, ids, _values = look(fleet, host, tgt, run)
    return later(fleet, ids) and fleet.seed_id() in ids


def _known(fleet, host):
    """The seeds that this machine takes an apply of this network from."""
    return [fleet.seed_id()] + fleet.seed_from().split() + had(fleet, host.hostname)


def note(pins, fleet, hosts):
    """These machines are about to get secrets of the network's seed (rotate.note_given). While that one was made anew, what was
    noted before stays: it shows that (refuse_lost), until the machine itself shows that it takes this one (refuse)."""
    for h in hosts if not _unlinked(fleet) else ():
        if not _given_another(fleet, h):
            pins[NOTED + h.hostname] = fleet.seed_id()


def take(fleet, host, tgt, run=None, keep=lambda: None):
    """Asked before anything is changed on a machine: "" when it takes an apply of this network. One with a later seed of the
    same network is taken in first. Else why not. Older: the network needs a new seed before."""
    has, ids, values = look(fleet, host, tgt, run)
    known, new = _known(fleet, host), later(fleet, ids) and ids[0] not in had(fleet, host.hostname)
    if not has or (has in known and not new):
        return ""
    if not new or has not in known + ids[:1]:
        return "its service secrets are of a seed this network does not know (%s): nothing changed on it" % has[:20]
    if fleet.seed_id() in ids:
        raise Older(host.name)
    onions = _own(host)[1]

    def take_in(pins):
        for k, v in values.items():
            parts = k.split("/", 2) if k.startswith(host.hostname + "/disk/") else k.split("/")
            now = pins.get(k) or pins.get(config.MOVED + k) or ("" if k.startswith(onions) else fleet.derive_secret(*parts))
            if now != v:
                if pins.get(k):
                    config.pin_aside(pins, k, pins[k])
                pins[k] = v
        pins[HAD + host.hostname + "/" + ids[0]] = "1"  # (last and with them in one step: they are read back once)
    fleet.change_pins(take_in)
    keep()
    return ""


def refuse(fleet, host, tgt):
    """A plain apply to a machine whose service secrets are not this network's, or newer ones: refused before anything is sent,
    with the way out. The machine's own check (lib.sh, ks_seed_ours) would end it too, for a role that gets there another way."""
    if not fleet.has_seed():
        return
    has, ids, _values = look(fleet, host, tgt)
    if later(fleet, ids) and ids[0] not in had(fleet, host.hostname):
        raise util.Worded("%s has newer service secrets than this network, which was restored from an older backup. Nothing "
                          "changed on it. Rotate the service secrets, which brings every machine onto one set: kiwi-server "
                          "rotate %s seed" % (host.name, fleet.path),
                          "%s has newer service secrets than this network, which was restored from an older backup. Nothing "
                          "changed on it. Rotate the service secrets (Controllers, Rotate keys): that brings every machine "
                          "onto one set" % host.name)
    strange = has if has not in _known(fleet, host) else ""
    if has not in ("", fleet.seed_id()):        # (an older one, of a machine that was off: it says nothing about the one of now)
        strange = strange or _unlinked(fleet)
    if strange:
        raise util.KiwiError("%s: its service secrets are of a seed this network does not know (%s): nothing changed on it. %s"
                             % (host.name, strange[:20], LOST))
    # installed anew, or it has the network's own: from now on that is what it was given (one without apps cannot say either)
    if (has or host.modules) and fleet.pins().get(NOTED + host.hostname) != fleet.seed_id():
        fleet.change_pins(lambda pins: pins.update({NOTED + host.hostname: fleet.seed_id()}))


def _unlinked(fleet):
    """The network's seed was not made by a rotation, and there were some (link): the id of the one that the last made, or ""."""
    of = {k[len(FROM):]: v for k, v in fleet.pins().items() if k.startswith(FROM)}
    return "" if not of or fleet.seed_id() in {*of, *of.values()} else min(set(of) - set(of.values()), default=min(of))


def _given_another(fleet, host):
    """The id of the seed whose secrets this machine was given last (note), when that did not lead to the network's own; or ""."""
    was = fleet.pins().get(NOTED + host.hostname, "")
    return was if was not in _known(fleet, host) else ""


def refuse_lost(fleet):
    """Before a rotation: the network's own seed is not its machines' (its file was lost and made anew). A new one would keep what
    the wrong one gives as the databases' passwords and the disks' keys. The network's own notes say it, also while no machine
    answers; what a machine says only counts for that machine, or when nothing is noted."""
    if not fleet.has_seed():
        return
    hosts, unlinked = list(fleet.hosts.values()), _unlinked(fleet)
    others = {h.name: x for h in hosts for x in [_given_another(fleet, h)] if x}
    if not others and not unlinked and any(k.startswith((FROM, NOTED)) for k in fleet.pins()):
        return
    proof, strange = False, unlinked
    for h in hosts:
        try:
            has, ids, _values = look(fleet, h, remote.reach(h))
        except util.KiwiError:
            continue                        # (it does not answer: the others say it)
        if has == fleet.seed_id() or later(fleet, ids):
            proof = True
            others.pop(h.name, None)
        elif has not in _known(fleet, h):
            strange = strange or has
    strange = next(iter(others.values()), "" if proof else strange)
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
            backup["not_set"] = [x for x in backup["not_set"]
                                 if x[2] != "unknown" or rotate.THEIRS + "%s/%s/%s" % (host.hostname, x[0], x[1]) not in pins]
        ids = measured.pop("seeds", None) or []
        if fleet.has_seed() and later(fleet, ids) and ids[0] not in had(fleet, host.hostname):
            measured["newer_secrets"] = True
    except (util.KiwiError, OSError):
        pass
