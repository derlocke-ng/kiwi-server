"""What a removed controller knew, made new (docs/design/controllers.md, Rotation).

The SSH keys: the fleet's own admin key and its SSH CA are made anew, and each machine
takes the new ones while the old still open it; the old ones go when every machine has
changed. A run that could not reach a machine is finished by the next run.

The seed: a new one, so every generated secret that its containers read at every start
(`rotate: restart` in the module) changes at the machine's next apply. The others live in
a database or an account: they are pinned to the value they have (secrets/pins.json) until
their module has a step that changes them there.

The network's CA and a master's WireGuard key (docs/design/rotate-ca-vpn.md): the CA with an
overlap (a new CA, cross-signed by the old one, both trusted until finish); the WireGuard key in
three steps (announced to every machine and desktop, switched on the master, finished), so that
the machines follow by themselves even when the control node is reachable only through the VPN.
"""
import contextlib
import copy
import datetime
import hashlib
import json
import math
import os
import re
import shlex
import subprocess
import time

from . import certs, config, providers, remote, seedline, sshca, timeline, util
from .util import KiwiError

STATE = "secrets/rotation.json"
OLD = ".old"
# generated secrets that encrypt something: a new value makes it unreadable, so these keep theirs
ENCRYPTS = ("authenticator.app_key", "backup-server.offsite_key", "backup.repo_password", "git.secret_key")
NEW = ".new"


def _state_path(fleet):
    return fleet.resolve_path(STATE)


class _Notes(dict):
    """secrets/rotation.json as one run has it; `was`: as it was when that run read or saved it last."""
    was = {}


def load(fleet):
    p = _state_path(fleet)
    state = _Notes(json.loads(util.read_text(p)) if util.there(p) else {})
    state.was = copy.deepcopy(dict(state))
    return state


def _lock(fleet):
    return util.dir_lock(os.path.dirname(_state_path(fleet)))


def _save(fleet, state):
    """What this run changed since it read or saved `state` last goes into the file as it is now, one writer at a time: another
    rotation that runs at the same moment keeps its notes. `state` stays as this run has it (load says what is there)."""
    with _lock(fleet):
        util.write_text(_state_path(fleet), json.dumps(_onto(state.was, dict(state), dict(load(fleet))), indent=1) + "\n", 0o600)
    state.was = copy.deepcopy(dict(state))


_NONE = object()


def _onto(was, mine, there):
    """`mine`, changed by one run since `was`, put onto what is `there` by now: key by key, a list entry by entry. A rotation
    that another run has ended stays ended, also when the next one has begun."""
    if mine == was or mine == there:
        return there
    if there == was:
        return mine
    if _began(was) and _began(there) != _began(was):
        return there
    if isinstance(mine, dict) and isinstance(there, dict):
        was = was if isinstance(was, dict) else {}
        out = {k: _onto(was.get(k, _NONE), mine.get(k, _NONE), there.get(k, _NONE)) for k in list(there) + [k for k in mine if k not in there]}
        return {k: v for k, v in out.items() if v is not _NONE}
    if isinstance(mine, list) and isinstance(there, list):
        was = was if isinstance(was, list) else []
        return [x for x in there if x in mine or x not in was] + [x for x in mine if x not in there and x not in was]
    return mine


def _began(entry):
    """When a rotation began, as its own note says it, or ""."""
    return str(entry.get("started") or entry.get("begun") or "") if isinstance(entry, dict) else ""


def _one(fleet, key):
    """One run at a time for a step of `key` (as in marks) that is on its machine and in the notes: they fit together."""
    return util.dir_lock(fleet.resolve_path("secrets/rotation.d/" + key.replace(":", "-")))


def _finished(state, key, began):
    """A rotation is over: when (`last`), and when it had begun (`began`): what it made new is as old as that, and
    whoever could read the network's data then knows it (offboard.py)."""
    state.setdefault("last", {})[key] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    state.setdefault("began", {})[key] = began or ""


def marks(state, key, ca_under_way=False):
    """(open, done) for `key` (ssh, seed, ca, ring:NAME, wireguard:MASTER): what tells the rotation that is under way from
    any other (when it began, as it is written), and the same of the last finished one ([when it began, when it ended]);
    None where there is none. For telling rotations apart, never for comparing times: this file is network data that any
    controller writes (offboard.py). `ca_under_way`: the CA's files say so
    (certs.under_way), whatever the state says."""
    kind, _c, name = key.partition(":")
    now = {"ssh": state.get("ssh"), "seed": state.get("seed"), "ca": state.get("ca"),
           "ring": (state.get("rings") or {}).get(name), "wireguard": (state.get("wireguard") or {}).get(name)}.get(kind)
    under = done = None
    if now or (kind == "ca" and ca_under_way):
        under = _began(now) or "?"
    if (state.get("last") or {}).get(key):
        done = [str((state.get("began") or {}).get(key) or ""), str(state["last"][key])]
    return under, done


def fleet_keys(fleet):
    """The private admin keys the fleet itself holds, as admin.ssh_keys names them without
    the .pub (entries that are a .pub with the private key next to it)."""
    out = []
    for a in [fleet.defaults.get("admin") or {}] + [h.admin for h in fleet.hosts.values()]:
        for k in a.get("ssh_keys") or []:
            k = str(k)
            if config.is_ssh_key(k) or not k.endswith(".pub"):
                continue
            if os.path.isfile(fleet.resolve_path(k[:-4])) and k[:-4] not in out:
                out.append(k[:-4])
    return out


def other_keys(fleet):
    """admin.ssh_keys that are somebody's own key: not the fleet's to replace."""
    out = []
    for a in [fleet.defaults.get("admin") or {}] + [h.admin for h in fleet.hosts.values()]:
        for k in a.get("ssh_keys") or []:
            k = str(k)
            mine = not config.is_ssh_key(k) and k.endswith(".pub") and os.path.isfile(fleet.resolve_path(k[:-4]))
            if not mine and k not in out:
                out.append(k)
    return out


def _keygen(*argv):
    r = subprocess.run(["ssh-keygen"] + list(argv), capture_output=True, text=True)
    if r.returncode != 0:
        raise KiwiError("ssh-keygen: %s" % (r.stderr.strip() or r.stdout.strip())[:300])


def _blob(pub_path):
    return util.read_text(pub_path).split()[1]


def pending(fleet, state=None):
    """The machines that still take the old keys, or [] when no rotation is under way."""
    ssh = (state if state is not None else load(fleet)).get("ssh")
    if not ssh:
        return []
    return [n for n in fleet.hosts if n not in ssh["done"]]


def _put_back(path):
    """A start that was cut off before its state was saved: the old file takes its place again. No machine had the new one,
    and the next start moved it over the old one, the only one that opens the machines (found 18 Dec 2026)."""
    for old, p in ((path + OLD, path), (path + OLD + ".pub", path + ".pub")):
        if os.path.isfile(old):
            os.replace(old, p)


def begin(fleet, why=""):
    """New keys beside the old ones (.old). Nothing when a rotation is under way already."""
    with _lock(fleet):              # (two at the same time: the second one goes on with the first one's)
        return _begin(fleet, why)


def _begin(fleet, why):
    state = load(fleet)
    if state.get("ssh"):
        return state
    for a in [fleet.defaults.get("admin") or {}] + [h.admin for h in fleet.hosts.values()]:
        for k in map(str, a.get("ssh_keys") or []):
            if k.endswith(".pub") and not config.is_ssh_key(k):
                _put_back(fleet.resolve_path(k[:-4]))
    _put_back(sshca.path(fleet))
    keys = fleet_keys(fleet)
    if not keys and not sshca.exists(fleet):
        raise KiwiError("this network holds no SSH key of its own (admin.ssh_keys are SSH keys of yours): "
                        "rotate those by hand, then apply")
    for priv in map(fleet.resolve_path, keys):     # all made before the first old one moves: a full disk stops it here
        for p in (priv + NEW, priv + NEW + ".pub"):
            if os.path.exists(p):
                os.remove(p)
        comment = (util.read_text(priv + ".pub").split(None, 2) + [""] * 3)[2].strip() or "kiwi admin"
        _keygen("-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", priv + NEW)
        os.chmod(priv + NEW, 0o600)
    for priv in map(fleet.resolve_path, keys):
        os.replace(priv, priv + OLD)
        os.replace(priv + ".pub", priv + OLD + ".pub")
        os.replace(priv + NEW, priv)
        os.replace(priv + NEW + ".pub", priv + ".pub")
    had_ca = sshca.exists(fleet)
    if had_ca:
        ca = sshca.path(fleet)
        os.replace(ca, ca + OLD)
        os.replace(ca + ".pub", ca + OLD + ".pub")
        sshca.init(fleet)               # the new one is trusted beside the old from here on
    state["ssh"] = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "why": why, "done": [],
                    "keys": keys, "ca": had_ca}
    _save(fleet, state)
    return state


# as root on the machine; $1 the admin user, $2 the old key's blob, $3 the new key's line
_ADD = r'''
set -eu
U=$1; old=$2; new=$3
H=$(getent passwd "$U" | cut -d: -f6)
[ -n "$H" ] || { echo "no user $U here" >&2; exit 1; }
blob=$(printf '%s' "$new" | cut -d' ' -f2)
add() {
    [ ! -s "$1" ] || [ -z "$(tail -c1 "$1")" ] || echo >> "$1"
    printf '%s\n' "$new" >> "$1"
}
found=
for f in "$H/.ssh/authorized_keys" "$H"/.ssh/authorized_keys.d/*; do
    [ -f "$f" ] || continue
    grep -qF -- "$old" "$f" || continue
    found=1
    grep -qF -- "$blob" "$f" || add "$f"
done
if [ -z "$found" ] && ! cat "$H/.ssh/authorized_keys" "$H"/.ssh/authorized_keys.d/* 2>/dev/null | grep -qF -- "$blob"; then
    f="$H/.ssh/authorized_keys"
    [ -d "$H/.ssh" ] || { mkdir -m 0700 "$H/.ssh"; chown "$U:" "$H/.ssh"; }
    fresh=; [ -e "$f" ] || fresh=1
    add "$f"
    [ -z "$fresh" ] || { chown "$U:" "$f"; chmod 0600 "$f"; }
fi
'''

_DROP = r'''
set -eu
U=$1; old=$2
H=$(getent passwd "$U" | cut -d: -f6)
blob=$(printf '%s' "$3" | cut -d' ' -f2)
[ -n "$H" ] && [ -n "$blob" ] || exit 1
for f in "$H/.ssh/authorized_keys" "$H"/.ssh/authorized_keys.d/*; do
    [ -f "$f" ] || continue
    grep -qF -- "$old" "$f" || continue
    # The login probe was a separate connection. Check what will remain before replacing the file.
    f=$(readlink -f -- "$f")            # (a link stays one)
    t=$(mktemp "${f%/*}/.kiwi.XXXXXX")
    grep -vF -- "$old" "$f" > "$t" && grep -qF -- "$blob" "$t" &&
        cp --attributes-only --preserve=mode,ownership "$f" "$t" && mv -fT "$t" "$f" || { rm -f "$t"; exit 1; }
done
'''


def _script(body, *args):
    return "set -- %s\n%s" % (" ".join(shlex.quote(a) for a in args), body)


def _opens(tgt, priv, runner=subprocess.run):
    """Does this key alone get in?"""
    argv = ["ssh"] + remote.ssh_opts(identities=False) + ["-o", "IdentitiesOnly=yes", "-i", priv, tgt, "true"]
    return runner(argv, capture_output=True, stdin=subprocess.DEVNULL).returncode == 0


def host(fleet, h, tgt, state, runner=subprocess.run):
    """One machine: the new key in, proven, the old key out, the new CA on."""
    user = str((h.admin or {}).get("user") or "core")
    mine = [str(k)[:-4] for k in (h.admin or {}).get("ssh_keys") or []]
    for name in state["ssh"]["keys"]:
        priv = fleet.resolve_path(name)
        if name not in mine or not os.path.isfile(priv + OLD + ".pub"):
            continue
        old, new = _blob(priv + OLD + ".pub"), " ".join(util.read_text(priv + ".pub").split())
        remote.run(tgt, _script(_ADD, user, old, new), runner=runner)
        if not _opens(tgt, priv, runner):
            raise KiwiError("%s: the new SSH key does not open it: the old one stays" % h.name)
        remote.run(tgt, _script(_DROP, user, old, new), runner=runner)
    if state["ssh"].get("ca") and sshca.exists(fleet):
        sshca.install(fleet, h, tgt)


def finish(fleet, state):
    """Every machine changed: the old keys go. Not when another run has ended this rotation: those that are there now are the
    next one's, and open its machines."""
    with _lock(fleet):
        if _began(load(fleet).get("ssh")) == _began(state["ssh"]):
            _finish(fleet, state)


def _finish(fleet, state):
    for name in state["ssh"]["keys"]:
        for p in (fleet.resolve_path(name) + OLD, fleet.resolve_path(name) + OLD + ".pub"):
            if os.path.isfile(p):
                os.remove(p)
    ca = sshca.path(fleet)
    if os.path.isfile(ca + OLD + ".pub"):
        gone = _blob(ca + OLD + ".pub")
        known = fleet.resolve_path("secrets/known_hosts")
        if os.path.isfile(known):
            lines = util.read_text(known).splitlines()
            keep = [x for x in lines if not (x.startswith("@cert-authority ") and gone in x)]
            if keep != lines:
                util.write_text(known, "\n".join(keep) + "\n", 0o600)
        for p in (ca + OLD, ca + OLD + ".pub"):
            if os.path.isfile(p):
                os.remove(p)
    _finished(state, "ssh", state["ssh"].get("started"))
    state["ssh"] = None
    _save(fleet, state)


def ssh(fleet, names=(), waive=(), why="", reach=None, say=util.say, runner=subprocess.run):
    """New SSH keys on the named machines (all that still have the old ones). Returns the
    machines that still wait."""
    state = begin(fleet, why)
    for n in waive:
        if n not in fleet.hosts:
            raise KiwiError("no such machine: %s" % n)
        if n not in state["ssh"]["done"]:
            state["ssh"]["done"].append(n)
            say("%s: skipped (it keeps the old SSH key until it is installed anew)" % n)
    _save(fleet, state)
    for n in (names or pending(fleet, state)):
        if n not in fleet.hosts:
            raise KiwiError("no such machine: %s" % n)
        if n in state["ssh"]["done"]:
            continue
        h = fleet.hosts[n]
        try:
            tgt = reach(h) if reach else remote.reach(h)
            host(fleet, h, tgt, state, runner)
        except KiwiError as e:
            say("%s: not changed: %s" % (n, e))
            continue
        state["ssh"]["done"].append(n)
        _save(fleet, state)
        say("%s: takes the new SSH key%s" % (n, " and the new SSH CA" if state["ssh"].get("ca") else ""))
    mine, state = _began(state["ssh"]), load(fleet)
    if _began(state.get("ssh")) != mine:
        return []                       # (another run brought it to its end)
    left = pending(fleet, state)
    if left:
        say("still on the old SSH keys: %s. Run this again when they are reachable; the old SSH keys work until then. "
            "A machine that is lost or will be installed anew: Skip on the page, or --skip NAME" % ", ".join(left))
    else:
        keys = state["ssh"]["keys"]
        finish(fleet, state)
        say("the old SSH keys are gone")
        if keys:                # (found: a desktop VM that had the fleet's key by hand was locked out)
            say("anything outside the network that you gave the network's SSH key by hand (a PC, a NAS) needs the new "
                "one in its authorized_keys: %s" % ", ".join(k + ".pub" for k in keys))
    return left


PINS = "secrets/pins.json"
GIVEN = ".given/"       # in the pins: what a machine was given (note_given)
TRIED = ".tried/"        # + pin: the values in_place was about to set there and never heard that they were
THEIRS = ".theirs/"      # + pin: an app has another one than any the network had (its admin another password, name or address, or password logins off)


def generated(fleet, ms):
    """[(hostname, module, setting)]: every generated secret of the fleet's machines."""
    out = []
    for h in fleet.hosts.values():
        for m in h.modules:
            out += [(h.hostname, m, s) for s in ms.get(m).settings if s.generate]
    return out


def kept(fleet, ms):
    """The generated secrets that no rotation changes: ([the apps whose own admin password stays], [the other kinds,
    module.setting]). An admin password is changed in the app itself; the others have no step yet."""
    if not fleet.has_seed():
        return [], []
    stay = sorted({"%s.%s" % (m, x.key) for _h, m, x in generated(fleet, ms) if not getattr(x, "rotate", "")}
                  | {"%s.%s" % (m, x.key) for _h, m, x, _e in generated_each(fleet, ms)})
    admin = [x for x in stay if x.endswith((".admin_password", ".studio_password"))]
    return [x.split(".")[0] for x in admin], [x for x in stay if x not in admin]


def generated_each(fleet, ms):
    """[(hostname, module, setting, entry)]: the generated secrets that are one for each entry of another setting (a game
    server's password). The people who use them have them: they keep their value at a new seed."""
    return [(h.hostname, m, s, entry) for h in fleet.hosts.values() for m in h.modules for s in ms.get(m).settings
            if s.generate_each and not s.generate_hash_of for entry in ((h.role_settings_raw or {}).get(m) or {}).get(s.generate_each) or []]


def seed_pending(fleet, state=None):
    seed = (state if state is not None else load(fleet)).get("seed")
    return [n for n in fleet.hosts if n not in seed["done"]] if seed else []


def _change(fleet, change):
    """secrets/rotation.json changed by `change(state)`, one writer at a time."""
    with _lock(fleet):
        state = load(fleet)
        change(state)
        _save(fleet, state)
    return state


def seed_asked(fleet):
    """What a rotation asked for now is to replace: this seed, or the one that the rotation under way is replacing. One that
    waited behind another (Rotate pressed twice) finds it replaced and begins none after it (seed_begin)."""
    if not fleet.has_seed():
        return ""
    return str((load(fleet).get("seed") or {}).get("from") or fleet.seed_id())


def seed_desktops(pins, desktops):
    """The desktops for which a LUKS password from before a new seed, or the pair whose public half they had before, is still
    kept (secrets/pins.json). Disk pins stay until the agent confirms removal."""
    from . import clientagent
    keys = {k.split("/")[2] for k in pins if k.startswith(".old-key/desktop/")}
    disks = {k.split("/")[0] for k in pins if k.split("/")[1:2] == ["client-disk"]}
    return [n for n, block in desktops.items() if n in keys or (n in disks and clientagent.disk_by_network(block))]


def _kept_of(fleet, ms, hosts):
    """{pin: value} of _kept, what these machines have."""
    from . import onion
    out, names = {}, {h.hostname for h in hosts}
    for hostname, module, s in generated(fleet, ms):
        if hostname not in names:
            continue
        # all but the ones a restart alone changes: one that is changed where it lives keeps its value until that has
        # worked on its machine (in_place)
        if getattr(s, "rotate", "") != "restart":
            out["%s/%s/%s" % (hostname, module, s.key)] = fleet.derive_secret(hostname, module, s.key)
    for hostname, module, s, entry in generated_each(fleet, ms):
        if hostname in names:
            out["%s/%s/%s/%s" % (hostname, module, s.key, entry)] = fleet.derive_secret(hostname, module, s.key, entry)
    for h in hosts:
        for _dev, at, _fmt, _enc in config.mounts_of(h.cfg):        # what opens the LUKS of its data disks
            out["%s/disk/%s" % (h.hostname, at)] = fleet.derive_secret(h.hostname, "disk", at)
        vip = str(((h.role_settings_raw or {}).get("vip") or {}).get("address") or "").split("/")[0]
        if vip:             # two machines share it: with two passwords both would hold the virtual IP
            out["%s/vip/password" % vip] = fleet.derive_secret(vip, "vip", "password")
        out.update(onion.kept(fleet, h))
    return out


def _desks(fleet, pins):
    """The desktops, also one whose block was taken out of the fleet file by hand: *Remove…* takes its signing key too."""
    from . import clientagent
    at = clientagent.SIGNING % ""
    return sorted(set(clientagent.names(fleet)) | {k[len(at):] for k in pins if k.startswith(at)})


def _moved_back(fleet, hosts):
    """An app is on a machine again that it was moved from (config.MOVED): its old data there opens with what it had, which
    counts as from before (stuck)."""
    on = {"%s/%s" % (h.hostname, m) for h in hosts for m in h.modules}
    back = [k for k in fleet.pins() if k.startswith(config.MOVED) and "/".join(k.split("/")[1:3]) in on]

    def pin(pins):
        for k in [k for k in back if k in pins]:
            pins.setdefault(k[len(config.MOVED):], pins.pop(k))
    if back:
        fleet.change_pins(pin)


def note_given(fleet, ms, hosts):
    """What these machines are about to get and keep when their files change (_kept_of), noted in the pins: an app that is
    switched off or a data disk that is taken out of the fleet file still has it, and a new seed pins it all the same."""
    if hosts and fleet.has_seed():
        _moved_back(fleet, hosts)
        have = {GIVEN + k: v for k, v in _kept_of(fleet, ms, hosts).items()}
        fleet.change_pins(lambda pins: (pins.update(have), seedline.note(pins, fleet, hosts)))


def aside_of(fleet, ms, host):
    """A machine leaves the network: what `aside` needs to know of it once it is out of the fleet file, {} where nothing is kept."""
    if not fleet.has_seed() and not fleet.pins():
        return {}
    own = [host.hostname + "/", "onion/%s/" % host.name]        # (its onion services' addresses and client keys: by its name)
    kept = _kept_of(fleet, ms, [host]) if fleet.has_seed() else {}
    return {"host": host.hostname, "own": own, "have": {k: v for k, v in kept.items() if k.startswith(tuple(own))}}


def aside(pins, what):
    """Its databases' passwords, its data disks' keys and its onion services' keys (`what`: aside_of), the ones it had and the ones
    noted before, go under removed/ with the date. How many. Done again after a cut, it changes nothing more."""
    of = lambda mark="": [k for k in pins if k.startswith(tuple(mark + o for o in what["own"]))]     # noqa: E731
    have = dict(what["have"])
    for k in of(GIVEN):
        have.setdefault(k[len(GIVEN):], pins.pop(k))
    for k in of() + of(TRIED):
        have[k] = pins.pop(k)
    for k in of(THEIRS) + of(seedline.HAD) + [seedline.NOTED + what["host"]]:
        pins.pop(k, None)
    for k in of(config.MOVED):
        have.setdefault(k[len(config.MOVED):], pins.pop(k))
    for k, v in have.items():
        config.pin_aside(pins, k, v)
    return len(have)


def _kept(fleet, ms):
    """{pin: value}: what derives from the seed and lives where a machine's new files do not change it, or with somebody
    who is not here now (docs/design/rotate-seed.md lists each with what happens to it)."""
    from . import clientagent, machineagent
    out = _kept_of(fleet, ms, list(fleet.hosts.values()))
    was = fleet.seed_id()
    for h in fleet.hosts.values():
        out[".old-key/machine/%s/%s" % (h.hostname, was)] = machineagent.key(fleet, h)
    out["box/salt"] = fleet.derive_secret("box", "salt")
    for name in _desks(fleet, fleet.pins()):
        out.update(clientagent.disk_kept(fleet, name))      # (also one whose person keeps it now: its disk may have the network's)
    return out


def seed_begin(fleet, ms, why="", asked=""):
    """A new seed. Before: what does not follow it is pinned to the value it has (_kept). The old seed stays beside it (.old)
    until every machine has changed, as a way back. Cut off anywhere, the next call goes on: with the pins alone and with
    the rotation noted nothing has changed yet; the seed changes in one step; the desktops' next LUKS passwords after it. The old seed also stays in the secret store for
    good, set aside with its date: what nobody thought of opens with it. `asked`: seed_asked, when the rotation was asked for."""
    with util.dir_lock(fleet.resolve_path("secrets")):      # (two at the same time: the second one goes on with the first one's)
        return _seed_begin(fleet, ms, why, asked)


def _seed_begin(fleet, ms, why, asked):
    from . import auditchain, clientagent
    from kiwimodules.machine import seed_id
    state = load(fleet)
    begun = state.get("seed")
    if not fleet.has_seed():
        raise KiwiError("this network has no seed: no secret of it is generated")
    path = fleet.resolve_path("secrets/seed")
    if not begun and asked and fleet.seed_id() != asked:
        return state            # replaced since it was asked for
    if not begun or fleet.seed_id() == begun["from"]:
        old, new = util.read_bytes(path), os.urandom(32)
        _moved_back(fleet, list(fleet.hosts.values()))
        kept, signed = _kept(fleet, ms), auditchain.key_of(old).hex()
        follow = ["%s/%s/%s" % (h, m, s.key) for h, m, s in generated(fleet, ms) if getattr(s, "rotate", "") == "restart"]

        def keep(pins):
            for k in [k for k in pins if k.startswith(THEIRS)]:         # (looked at once more at each new seed)
                del pins[k]
            for k in follow:
                pins.pop(k, None)           # pinned by an older release that could not change it yet
            for k in [k for k in pins if k.startswith(config.MOVED)]:       # (a restart is enough for these: the new one counts there too)
                m, key = k.split("/")[2:4]
                if m in ms.modules and any(s.key == key and getattr(s, "rotate", "") == "restart" for s in ms.get(m).settings):
                    del pins[k]
            for k in [k for k in pins if k.startswith(GIVEN)]:      # given out once, and not in the fleet file now
                kept.setdefault(k[len(GIVEN):], pins[k])
            for k, v in kept.items():
                pins.setdefault(k, v)
            if not any(k.endswith("/" + seed_id(old)) for k in config.old_seeds(pins)):
                config.pin_aside(pins, "seed/" + seed_id(old), old.hex())
            seedline.link(pins, seed_id(new), seed_id(old))
            log = [k for k in pins if k.startswith(".audit/")]
            if signed not in [pins[k] for k in log]:
                pins[".audit/%03d" % len(log)] = signed     # what the audit log's lines until now are signed with
        fleet.change_pins(keep)
        if not begun:
            was = seed_id(old)
            state["seed"] = {"started": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "why": why, "from": was, "done": []}
            _save(fleet, state)
        util.write_bytes(path + OLD, old, 0o600)
        util.write_bytes(path, new, 0o600)                  # at no moment none: the next command would make one
    now = fleet.seed_id()

    def desktops(pins):             # each its next LUKS password, from the new seed: the step and the seed it is of in one
        if pins.get(".luks/seed") != now:
            for k in [k for k in pins if k.startswith(".enrol/")]:      # an enrolment that is not through yet starts anew
                del pins[k]
            for name in _desks(fleet, pins):
                clientagent.disk_advance(pins, name, clientagent.disk_step(fleet, name) + 1)
            pins[".luks/seed"] = now
    fleet.change_pins(desktops)
    return state


def _half(fleet, state, name, ms):
    """This machine's secrets that one part of an app has new and another part has not (in_place), still to be finished."""
    left = [x for n, x in stuck(fleet, ms) if n == name]        # (not of an app that is off, or whose value is typed now)
    return [k for k in (((state.get("seed") or {}).get("half") or {}).get(name) or []) if ".".join(k.split("/")[1:]) in left]


def _theirs(e):
    """An app's command ended with 77: the app has neither the old nor the new value (kiwi-modules' docs/development.md)."""
    return getattr(e, "status", None) == 77


def in_place(fleet, h, tgt, roles, ms, say=util.say, run=None, keep=lambda: None):
    """This machine's pinned secrets whose module says how they are changed where they live
    (`rotate: {in, run}`): the new value ($NEW; the one before is in $OLD) is set there, then the pin goes and the next apply
    brings the files. The command ends with 0 only when the new value works in the app. One that does not work runs a second
    time (it sets the same value; the connection may have broken off after the change), then keeps its pin, so nothing
    breaks; the next run tries again, also with the values that were set and never confirmed (TRIED). One that ends with 77
    for every value the app may have (the older seeds' too) stays (_theirs), and only the next new seed looks again. One whose first step worked and a later one did not is noted (_half): the machine is
    not done then. `keep` writes the open secret store to the disk: a power cut after it
    brings no old value back beside the new one in the database."""
    from kiwimodules import modules as modmod
    from kiwimodules.machine import derive_secret
    run = run or remote.run
    pins = fleet.pins()
    prefix = modmod.PREFIX[roles[h.role].node_type]

    def step_run(container, command, olds, new):
        """One step with each value the app may have, the newest first; what the last one ends with counts."""
        script = "IFS= read -r NEW; IFS= read -r OLD; export NEW OLD; exec %s exec -e NEW -e OLD %s sh -c %s" % (
            shlex.quote(runtime), shlex.quote(container), shlex.quote(command))
        for old in olds:
            values = ("%s\n%s\n" % (new, old)).encode()     # on stdin: never on a command line or in sudo's log
            try:
                try:
                    run(tgt, script, values)
                except KiwiError as e:
                    if _theirs(e):
                        raise
                    run(tgt, script, values)
            except KiwiError as e:
                if old == olds[-1] or not _theirs(e):
                    raise
    runtime = str((h.role_settings or {}).get("runtime") or "podman")
    changed = []
    for hostname, module, s in generated(fleet, ms):
        key = "%s/%s/%s" % (hostname, module, s.key)
        if hostname != h.hostname or getattr(s, "rotate", "") != "exec" or key not in pins:
            continue
        if (h.role_settings_raw.get(module) or {}).get(s.key):
            continue                    # written in the fleet file: not ours to change
        new = derive_secret(fleet.seed(), hostname, module, s.key)
        steps = getattr(s, "rotate_steps", None) or [{"in": s.rotate_in, "name": "", "run": s.rotate_run}]
        # noted before it is set: one that was set and whose answer never came is known at the next new seed too
        tried = (pins.get(TRIED + key) or "").split()
        if new not in tried:
            fleet.change_pins(lambda p, key=key, was=tried: p.update({TRIED + key: " ".join(was + [new])}))
            keep()
        olds = [x for x in reversed(tried) if x not in (new, pins[key])] + [pins[key]]
        # and the ones of the seeds before: an app restored from an older backup has one of them (tried only after a 77)
        olds += [x for x in fleet.older_secrets(hostname, module, s.key) if x != new and x not in olds]
        worked = 0
        try:
            for step in steps:          # in order; each sets the same value, so a second run is harmless
                container = step.get("name") or "%s-%s" % (prefix, step["in"])
                step_run(container, step["run"], olds, new)
                worked += 1
        except KiwiError as e:
            if _theirs(e) and not worked:       # no value signs in: only a person can change it, in the app
                fleet.change_pins(lambda p, key=key: (p.update({THEIRS + key: "1"}), p.pop(TRIED + key, None)))
                keep()
                say("%s: %s.%s stays: the app has another one than any the network had. Look in the app" % (h.name, module, s.key))
                continue
            if worked:
                _change(fleet, lambda s, key=key: s.get("seed") and key not in s["seed"].setdefault("half", {}).setdefault(h.name, [])
                        and s["seed"]["half"][h.name].append(key))
                keep()
                say("%s: %s.%s is changed in one part of the app and not in another (%s): rotate again" % (h.name, module, s.key, str(e)[-160:]))
                continue
            say("%s: %s.%s keeps its value (not changed: %s)" % (h.name, module, s.key, str(e)[-160:]))
            continue
        # its database has it now, applied or not. The one before stays known when no seed gives it (seedline.take, a typed one)
        given = pins[key] in [derive_secret(bytes.fromhex(pins[k]), hostname, module, s.key) for k in config.old_seeds(pins)]
        fleet.change_pins(lambda p, key=key, given=given: (given or config.pin_aside(p, key, pins[key]),
                                                           [p.pop(x + key, None) for x in ("", TRIED, THEIRS, config.MOVED)],
                                                           p.update({GIVEN + key: new})))
        keep()
        changed.append("%s.%s" % (module, s.key))
        say("%s: %s.%s is changed where it lives" % (h.name, module, s.key))
    return changed


def media_outdated(state, name, made):
    """Were install media made (`made`: the file's time) before a key they carry was replaced? The machine's WireGuard key
    (machinekey.py notes when the network's data named another one), or the seed: the one-time key they report with, a
    desktop's LUKS password."""
    seed, last = state.get("seed") or {}, state.get("last") or {}
    for at in (((state.get("machine_key") or {}).get("named") or {}).get(name), seed.get("started"),
               (state.get("began") or {}).get("seed") or last.get("seed")):
        try:
            if at and made < datetime.datetime.fromisoformat(at).timestamp():       # (with its time zone; without one: this computer's)
                return True
        except (ValueError, OverflowError):
            pass
    return False


def _from_before(fleet, pins):
    """is_old(module, key, value): is this pin from before a new seed? Not when it is what the seed of now gives one of the
    machines: an app that was moved keeps the value of the machine it came from. Each secret is derived once for all pins."""
    from kiwimodules.machine import derive_secret
    names = {h.hostname for h in fleet.hosts.values()} | {k.split("/")[1] for k in pins if k.startswith(config.MOVED)}
    seed, now = fleet.seed() if fleet.has_seed() else None, {}

    def is_old(module, key, value):
        if seed is None:
            return True
        if (module, key) not in now:
            now[module, key] = {derive_secret(seed, n, module, key) for n in names}
        return value not in now[module, key]
    return is_old


def stuck(fleet, ms):
    """[(machine, module.setting)]: the secrets that are changed where they live and still have their value from before a new
    seed (in_place did not work, or the machine was left out). While a rotation is under way: the ones to come too."""
    pins = fleet.pins()
    by_host, is_old = {h.hostname: h for h in fleet.hosts.values()}, _from_before(fleet, pins)
    return [(by_host[n].name, "%s.%s" % (m, s.key)) for n, m, s in generated(fleet, ms)
            if getattr(s, "rotate", "") == "exec" and "%s/%s/%s" % (n, m, s.key) in pins
            and THEIRS + "%s/%s/%s" % (n, m, s.key) not in pins         # (only a person can: in_place)
            and is_old(m, s.key, pins["%s/%s/%s" % (n, m, s.key)])
            and not ((by_host[n].role_settings_raw or {}).get(m) or {}).get(s.key)]     # (written in the fleet file: not ours)


def left_behind(fleet, ms, unknown=(), disks=True):
    """[name (why)]: switched-off apps with old passwords and, for offboarding, personal disks waiting for the agent to
    confirm removal of the network's old password. Leave out machines whose settings could not be resolved."""
    from . import clientagent
    pins, out = fleet.pins(), []
    is_old = _from_before(fleet, pins)
    for h in [h for h in fleet.hosts.values() if h.role_settings and h.name not in unknown]:
        for host, module, key in [k.split("/") for k in sorted(pins) if k.count("/") == 2 and k.startswith(h.hostname + "/")]:
            if module in ms.modules and module not in h.modules \
                    and any(s.key == key and getattr(s, "rotate", "") == "exec" for s in ms.get(module).settings) \
                    and is_old(module, key, pins["%s/%s/%s" % (host, module, key)]):
                out.append("%s %s (switched off)" % (h.name, module))
    if not disks:
        return list(dict.fromkeys(out))
    out += ["%s (LUKS password)" % n for n, block in clientagent.names(fleet).items()
            if not clientagent.disk_by_network(block) and clientagent.HAD_DISK % n in pins
            and any(k.startswith(n + "/client-disk/") for k in pins)]
    return list(dict.fromkeys(out))


def behind(fleet, state=None):
    """The machines whose secrets seed_again went to change and that have not taken their files since: an app there may have its
    new value in its database and the old one in its settings."""
    names = (load(fleet) if state is None else state).get("seed_again") or []
    return [n for n in fleet.hosts if n in names]


def resolve(fleet, roles, ms):
    """Each machine's apps worked out (roles.resolve_settings): without them no generated secret is found on it. The names of
    the machines whose settings do not resolve; the others are."""
    from . import roles as rolesmod
    unknown = []
    for h in fleet.hosts.values():
        try:
            rolesmod.resolve_settings(roles[h.role], h, ms)
        except (KiwiError, KeyError):
            unknown.append(h.name)
    return unknown


def lacking(fleet, ms, unknown=()):
    """[(machine, app)]: what has not followed the last new seed: an app whose secret still has its value from before (stuck),
    and a machine without the files of a changed one (behind; the app is ""). Of a machine whose settings do not resolve
    (`unknown`, see resolve): the apps that something is still kept for. Nothing while a rotation is under way: that one has
    its own list (seed_pending)."""
    state, pins = load(fleet), fleet.pins()
    if state.get("seed"):
        return []
    is_old = _from_before(fleet, pins)
    out = [(n, s.partition(".")[0]) for n, s in stuck(fleet, ms) if n not in unknown]
    for h in [fleet.hosts[n] for n in unknown]:
        for host, module, key in [k.split("/") for k in sorted(pins) if k.count("/") == 2]:
            if host == h.hostname and module in ms.modules and THEIRS + "%s/%s/%s" % (host, module, key) not in pins \
                    and any(s.key == key and getattr(s, "rotate", "") == "exec" for s in ms.get(module).settings) \
                    and is_old(module, key, pins["%s/%s/%s" % (host, module, key)]):
                out.append((h.name, module))
    return list(dict.fromkeys(out + [(n, "") for n in behind(fleet, state)]))


def lacking_words(left):
    """lacking's answer as names in a list: "fig immich", "fig (not applied)"."""
    return ["%s %s" % (n, app) if app else "%s (not applied)" % n for n, app in left]


def seed_again(fleet, ms, apply, before, names=(), say=util.say, keep=lambda: None):
    """The secrets that kept their value at the last new seed (stuck), tried again on their machines: `before(name)` changes
    them where they live, `apply(name)` brings the files. No new seed. Which machine it is at is kept first (`keep` writes
    the open secret store to the disk): cut off between the two, or with an apply that failed, the next run applies it.
    The machines that are not through: with a secret that still has its old value, or without the files of a new one."""
    state = load(fleet)
    if state.get("seed"):
        raise KiwiError("a rotation of the service secrets is under way: run it to its end first (rotate seed)")

    def note(n, on):
        _change(fleet, lambda s: s.update(seed_again=[x for x in behind(fleet, s) if x != n] + [n] * on))
        keep()
    had = behind(fleet, state)
    todo = [n for n in fleet.hosts if n in had or n in [m for m, _s in stuck(fleet, ms)]]
    if not todo:
        say("every service secret follows the seed: nothing to try again")
    for n in [n for n in todo if not names or n in names]:
        was = [s for m, s in stuck(fleet, ms) if m == n]
        note(n, True)
        before(n)
        if ([s for m, s in stuck(fleet, ms) if m == n] != was or n in had) and apply(n) != 0:
            say("%s: its service secrets are changed, its files are not: apply it" % n)
            continue
        note(n, False)
    left = stuck(fleet, ms)
    if left:
        say("still the old value: %s. Run this again when their apps run" % ", ".join("%s %s" % x for x in left))
    return [n for n in fleet.hosts if n in [m for m, _s in left] + behind(fleet)]


def theirs(fleet):
    """[(machine, app, setting)] whose password is another one than any the network had: somebody set it in the app (THEIRS)."""
    names = {h.hostname: h.name for h in fleet.hosts.values()}
    return sorted((names[k[1]], k[2], k[3]) for k in (x.split("/") for x in fleet.pins() if x.startswith(THEIRS)) if len(k) == 4 and k[1] in names)


def seed_kept_words(fleet, ms):
    """What is left when every machine runs with a new seed, said once at the end: [line]."""
    from . import clientagent, onion
    out = []
    desks = seed_desktops(fleet.pins(), clientagent.names(fleet))
    if desks:
        out.append("the desktops take their new LUKS passwords while they are on: %s" % ", ".join(desks))
    own = ["%s %s.%s" % x for x in theirs(fleet)]
    if own:
        out.append("another one than any the network had, look in the app: %s" % ", ".join(own))
    old = left_behind(fleet, ms, disks=False)
    if old:
        out.append("still opens with the password from before: %s. Switch the app on and run rotate seed --again." % ", ".join(old))
    for name, why in clientagent.disk_waits(fleet, os.environ.get("KIWI_AGENT_REPORTS")).items():
        out.append("%s (LUKS password)  %s" % (name, why))
    if any(onion.services_raw(h) for h in fleet.hosts.values()):
        out.append("onion services keep their addresses and client keys; a new one: kiwi-server onion <network> SERVICE.MACHINE "
                   "--new-address")
    if any(config.mounts_of(h.cfg) for h in fleet.hosts.values()):
        out.append("the LUKS keys of the machines' data disks stay as they are")
    out.append("install media and network backups made before this have the secrets from before: make new ones")
    return out


def seed(fleet, ms, apply, names=(), waive=(), why="", say=util.say, before=None, keep=lambda: None, asked="", ask=None):
    """The machines take the new seed: `apply(name)` is an apply of that machine, 0 when it
    worked; `before(name)` runs ahead of it, False when there is to be none; `keep` writes the open secret store to the disk, first of all before
    a machine or desktop hears of the new seed. Returns the machines that still wait. A rotation that came with an older network
    backup, or with a spare control node: its new seed may be one the machines had and left since (seedline.Older, from
    `before` or, for a machine that is done, from `ask(name)`). It ends there, and one with another new seed begins: that one no
    machine has had."""
    try:
        return _seed(fleet, ms, apply, names, waive, why, say, before, keep, asked, ask)
    except seedline.Older as e:
        say("%s has newer service secrets than this network: another rotation begins, for every machine" % e)
        _change(fleet, lambda s: s.update(seed=None))
        seed_begin(fleet, ms, why)
        return _seed(fleet, ms, apply, names, waive, why, say, before, keep, "", None)


def _seed(fleet, ms, apply, names, waive, why, say, before, keep, asked, ask):
    state = seed_begin(fleet, ms, why, asked)
    if not state.get("seed"):
        say("the service secrets were rotated since this was asked for: no second new seed")
        return []
    for n in list(names) + list(waive):
        if n not in fleet.hosts:
            raise KiwiError("no such machine: %s" % n)

    def done(n, applied=True):
        def change(s):
            if s.get("seed") and n not in s["seed"]["done"]:
                s["seed"]["done"].append(n)
                if not applied:
                    s["seed"].setdefault("skipped", []).append(n)
            if applied:
                s["seed_again"] = [x for x in s.get("seed_again") or [] if x != n]
        return _change(fleet, change)
    for n in waive:
        if n not in state["seed"]["done"]:
            state = done(n, applied=False)
            say("%s: skipped (its next apply brings the new service secrets)" % n)
    keep()
    for n in [n for n in state["seed"]["done"] if ask and n in fleet.hosts and n not in (state["seed"].get("skipped") or [])]:
        if ask(n):
            raise seedline.Older(n)
    todo = [n for n in (names or seed_pending(fleet, state)) if n not in state["seed"]["done"]]
    me = os.environ.get("KIWI_CONTROL_HOST")        # this node last: its apply may restart what runs this
    for n in [x for x in todo if x != me] + [x for x in todo if x == me]:
        # (before: what is changed where it lives, before the files follow)
        if (before and before(n) is False) or apply(n) != 0:
            say("%s: not changed" % n)
            continue
        half = _half(fleet, load(fleet), n, ms)
        if half:
            say("%s: waits: %s" % (n, ", ".join(".".join(k.split("/")[1:]) for k in half)))
            continue
        state = done(n)             # (its files are there now)
        if not state.get("seed"):
            return []                   # (another run brought it to its end)
        keep()
        say("%s: runs with the new service secrets" % n)
    state = load(fleet)
    if not state.get("seed"):
        return []
    left = seed_pending(fleet, state)
    if left:
        say("still on the old service secrets: %s. Run this again when they are reachable. "
            "A machine that is lost or will be installed anew: Skip on the page, or --skip NAME" % ", ".join(left))
    else:
        old = fleet.resolve_path("secrets/seed") + OLD
        if os.path.isfile(old):
            os.remove(old)
        def end(s):
            if s.get("seed"):
                _finished(s, "seed", s["seed"].get("started"))
                s["last"]["seed_from"] = s["seed"]["from"]
                s["seed"] = None
        skipped = [n for n in fleet.hosts if n in (state["seed"].get("skipped") or [])]
        state = _change(fleet, end)
        keep()
        say("%s with the new service secrets; nothing takes the old seed any more, and the secret store keeps it" % (
            "every machine runs" if not skipped else "every other machine runs" if len(skipped) < len(fleet.hosts) else "no machine runs yet"))
        if skipped:
            say("skipped, with their service secrets from before until their next apply: %s" % ", ".join(skipped))
        for line in seed_kept_words(fleet, ms):
            say(line)
    return left


# ---- the keys of an unlock ring (docs/design/control-plane.md: rotation) --------------------------
def ring_hosts(fleet, ring):
    """The machines whose disks a ring opens (unlock.rings), and the control node it opens."""
    from . import unlock as unlockmod
    disks = sorted(h.name for h in fleet.hosts.values() if ring in [str(r) for r in (h.cfg.get("unlock") or {}).get("rings") or []])
    control = sorted(h.name for h in fleet.hosts.values() if ring in unlockmod.control_rings(h))
    return disks, control


def ring_keys(fleet, ring, names=None):
    """The keys of their own that the machines of a ring have there (tangkeys.py): NAME, and NAME.now where the disk has an
    emergency key. PCs keep theirs in a rotation: Kiwi Agent binds a PC anew only while its key answers."""
    from . import unlock as unlockmod
    out = []
    for n in (ring_hosts(fleet, ring)[0] if names is None else names):
        h = fleet.hosts.get(n)
        if h is not None and (h.cfg.get("unlock") or {}).get("rings"):
            out += [n] + (["%s.now" % n] if unlockmod.emergency(h) else [])
    return out


def machine_tang(fleet, host, servers, rebind, say=util.say):
    """A new key for this machine alone on each of its Tang servers (its disk was copied): the new keys made (tangkeys `new`;
    the keys before answer as they did), its disks bound to them (`rebind`, with its LUKS password), then the keys before gone
    (`done`). Cut off before the end, the same again goes on from where it was."""
    from . import unlock as unlockmod
    rings = [str(r) for r in (host.cfg.get("unlock") or {}).get("rings") or []
             if str(r) in servers and not isinstance(servers[str(r)][0], unlockmod.OperatorRing)]
    if not rings:
        raise KiwiError("%s is bound to no Tang server of this network" % host.name)
    keys = ring_keys(fleet, None, [host.name])
    for r in rings:
        unlockmod.renew(servers[r][0], r, keys)
    rebind(host)
    _retire([(r, servers[r][0], keys) for r in rings])
    say("%s: a new Tang key of its own on %s; the key before is gone" % (host.name, ", ".join(sorted({servers[r][0].name for r in rings}))))


def _retire(targets):
    """The keys before, gone from each of these Tang servers ([(Tang server, its machine, keys)]) that answers: one that is off keeps them on
    itself alone, until the same is asked again."""
    from . import unlock as unlockmod
    late = []
    for r, s, names in targets:
        try:
            unlockmod.retire(s, r, names)
        except (KiwiError, OSError) as e:
            late.append("the key before is still on %s (%s)" % (s.name, str(e).splitlines()[-1][:100]))
    if late:
        raise KiwiError("; ".join(late))


PC_LEND = 10        # minutes that a PC's Tang servers answer for it while Kiwi Agent binds its disk anew (it tries every five)


def pc_keys(name, unlock):
    """The keys that a PC's disk is bound to on each of its Tang servers, as clientagent.unlock_tree names them."""
    unlock = config.disk_unlock(unlock)
    rings = unlock.get("rings") or []
    return [name] + ([name + ".now"] if len(rings) > 1 and int(unlock.get("threshold") or len(rings)) > 1 else [])


def _pc_rings(name, unlock, servers):
    from . import unlock as unlockmod
    rings = [str(r) for r in config.disk_unlock(unlock).get("rings") or [] if str(r) in servers and not isinstance(servers[str(r)][0], unlockmod.OperatorRing)]
    if not rings:
        raise KiwiError("%s is bound to no Tang server of this network" % name)
    return rings


def _pc_away(name, unlock, servers):
    """[(the public part that unlocks it away from home, its machine)], or []."""
    from . import away
    block = {"unlock": unlock}
    r = away.part_for(servers, block) if away.setting(block) != "off" and not away.cannot(servers, block) else None
    return [(r, away.parts(servers)[r][0])] if r else []


def _pc_binding(fleet, name, unlock, servers, advertisements):
    from . import away, clientagent

    def adv(server, ring, key):
        try:
            return advertisements["%s/%s" % (server.name, ring)][key]
        except KeyError:
            raise KiwiError("A Tang server has yet to supply its new key.")

    block = {"unlock": unlock}
    home = clientagent.unlock_tree(name, block, servers, adv)
    other = away.policy(fleet, servers, name, block, adv)
    if not home or not other and _pc_away(name, unlock, servers):
        raise KiwiError("The laptop has no policy for one of its new keys.")
    return [hashlib.sha256(clientagent.policy_bytes(p)).hexdigest()[:12] if p else "" for p in (home, other)]


def pc_tang(fleet, name, unlock, servers, say=util.say):
    """machine_tang for a PC or laptop, whose disk only Kiwi Agent on it can bind: a new key on each of its Tang servers, which its next
    profile names; the one before opens it until its agent says that the disk is bound to the new one (pc_tang_done, by the control
    node). Nothing answers for an On demand PC by this: that begins with the report of the PC itself, running and unlocked
    (Control.pc_bind_tick), never for one that is off and in somebody else's hands. The same again goes on."""
    from . import tangkeys, unlock as unlockmod
    rings, keys = _pc_rings(name, unlock, servers), pc_keys(name, unlock)
    with _one(fleet, "pc:" + name):
        tangkeys.note_renewed(fleet, name)          # (under way: the control node goes on with it when this is cut off, Control.pc_bind_tick)
        fresh = {}
        targets = [(r, servers[r][0], keys) for r in rings] + [(r, s, [name]) for r, s in _pc_away(name, unlock, servers)]
        for r, s, names in targets:
            unlockmod.renew(s, r, names)
            fresh["%s/%s" % (s.name, r)] = tangkeys.advs(fleet, s, r, names, fresh=True)
        tangkeys.note_renewed(fleet, name, _pc_binding(fleet, name, unlock, servers, fresh))
    say("%s: a new Tang key of its own on %s. Its disk takes it when it reports next; the key before opens it until then"
        % (name, ", ".join(sorted({servers[r][0].name for r in rings}))))


def pc_tang_done(fleet, name, unlock, servers, say=util.say):
    """Its disk is bound to its new keys: the ones before are gone."""
    from . import clientagent, tangkeys
    with _one(fleet, "pc:" + name):
        noted = tangkeys.unlock_json(fleet, tangkeys.RENEWED).get(name, [])
        if not isinstance(noted, list):
            raise KiwiError("Not every Tang server of %s has its new key yet." % name)
        reports = os.environ.get("KIWI_AGENT_REPORTS")
        row = clientagent.rows(reports, [name])[0] if reports else {}
        facts = row.get("facts") or {}
        targets = [(r, servers[r][0], pc_keys(name, unlock)) for r in _pc_rings(name, unlock, servers)] + [(r, s, [name]) for r, s in _pc_away(name, unlock, servers)]
        # Its policies by what was heard last, when they are the ones noted with the new keys: then no Tang server that is off now holds up the
        # others. Else by what each has for it now: a profile made while one was away names the key before
        try:
            home, other = _pc_binding(fleet, name, unlock, servers, tangkeys.unlock_json(fleet, tangkeys.ADVS))
        except KiwiError:
            home = other = ""
        if home and noted and home == noted[0] and other in ("", noted[1]):
            other = noted[1]        # (Off by now, and its slot is still there, on the new key)
        else:
            home, other = _pc_binding(fleet, name, unlock, servers, {"%s/%s" % (s.name, r): tangkeys.advs(fleet, s, r, names, fresh=True) for r, s, names in targets})
        # (no second slot: Away from home is new or Off, its LUKS header has no room, or it runs an OS image. One for the key before stays in the way)
        if row.get("state") != "on" or not home or facts.get("bound_to") != home or facts.get("away_to", "") not in ("", other):
            raise KiwiError("The laptop has yet to confirm its new disk binding.")
        u = config.disk_unlock(unlock)
        bound = tangkeys.named_on(fleet, dict(u, threshold=u.get("threshold") or len(u["rings"])))
        _retire(targets)
        tangkeys.note_renewed(fleet, name, False, bound=bound)
        tangkeys.unlend(fleet, servers, [name])
    say("%s: its disk is bound to its new Tang key; the key before is gone" % name)


def ring_pcs(fleet, ring):
    """The PCs bound to a ring: they keep their keys in its rotation (ring_keys)."""
    from . import tangkeys
    return [n for n in tangkeys.bound(fleet, ring) if n not in fleet.hosts]


def ring_pending(fleet, ring, state=None):
    state = load(fleet) if state is None else state
    return list(((state.get("rings") or {}).get(ring) or {}).get("pending") or [])


def ring(fleet, name, servers, rebind, names=(), waive=(), why="", say=util.say):
    """New keys for the ring `name`, then each machine it opens bound again to them; the old keys stay
    (hidden) until the last machine has changed, then they go. A machine that cannot be reached now
    waits, and opens with the old keys meanwhile: `rotate ring NAME` again takes it. `rebind(host)`
    binds one machine's disk again (unlock.bind, forced). The names left."""
    from . import unlock as unlockmod
    if name not in servers or isinstance(servers[name][0], unlockmod.OperatorRing):
        raise KiwiError("no machine of the network runs the Tang server %s" % name)
    server = servers[name][0]
    disks, control = ring_hosts(fleet, name)
    with _one(fleet, "ring:" + name):
        state = load(fleet)
        rings = state.setdefault("rings", {})
        if not rings.get(name):
            unlockmod.rotate_ring(server, name, ring_keys(fleet, name, disks))
            rings[name] = {"pending": disks, "begun": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "why": why}
            _save(fleet, state)
            say("the Tang server %s on %s has new Tang keys; the old ones unlock what was bound to them until every machine has changed"
                % (name, server.name))
    entry = rings[name]
    for n in waive:
        if n in entry["pending"]:
            entry["pending"].remove(n)
            say("%s skipped: it unlocks with the old Tang keys until they go, then by its LUKS password at the console" % n)
    for n in [x for x in entry["pending"] if not names or x in names]:
        try:
            rebind(fleet.hosts[n])
        except (KiwiError, OSError) as e:
            say("%s waits: %s" % (n, str(e).splitlines()[0][:160]))
            continue
        entry["pending"].remove(n)
        _save(fleet, state)
        try:            # its key before goes now: its disk (and its data disks, rebind) is bound to the new one
            unlockmod.retire(server, name, ring_keys(fleet, name, [n]))
        except (KiwiError, OSError) as e:
            say("%s: its key before stays on %s until the rotation ends: %s" % (n, server.name, str(e).splitlines()[0][:160]))
        say("%s: bound to the new Tang keys of %s" % (n, name))
    _save(fleet, state)
    with _one(fleet, "ring:" + name):
        state = load(fleet)
        now = (state.get("rings") or {}).get(name)
        if _began(now) != _began(entry):
            return []                   # (another run brought it to its end)
        if now["pending"]:
            say("still on the old Tang keys: %s. kiwi-server rotate <network> ring %s again when they are reachable"
                % (", ".join(now["pending"]), name))
            return list(now["pending"])
        unlockmod.finish_ring(server, name, ring_keys(fleet, name, disks))
        _finished(state, "ring:" + name, now.get("begun"))
        state["rings"][name] = None
        _save(fleet, state)
    say("every machine of %s is on the new Tang keys: the old ones are gone" % name)
    pcs = ring_pcs(fleet, name)
    if pcs:
        say("PCs keep their Tang keys in this rotation: %s" % ", ".join(pcs))
    if control:
        say("the control node (%s) binds its secret store to the new Tang keys with the next login on its page; until then "
            "it waits for a login after a reboot" % ", ".join(control))
    return []


# ---- the network's CA (docs/design/rotate-ca-vpn.md) ---------------------------------------------
def ca_dir(fleet):
    tls = fleet.defaults.get("tls") or {}
    return fleet.resolve_path(tls.get("ca_dir") or "secrets/ca")


def _partners(fleet):
    try:
        from . import federation as fedmod
        return sorted(fedmod.partners(os.path.dirname(fleet.path)))
    except (KiwiError, OSError, ValueError, AttributeError):
        return []


def ca_state(fleet, state=None):
    """{under_way, begun, kind, last, now}: the CA's rotation as the page and the list show it."""
    state = load(fleet) if state is None else state
    d = ca_dir(fleet)
    pem = os.path.join(d, "kiwiCA.pem")
    now = ""
    if os.path.isfile(pem):
        try:
            now = certs.CA_KEYS.get(certs.key_kind(util.read_text(pem)), (None, None, "RSA"))[2]
        except KiwiError:
            now = ""
    st = state.get("ca") or {}
    return {"under_way": certs.under_way(d), "begun": st.get("begun"), "kind": now,
            "last": (state.get("last") or {}).get("ca"), "partners": _partners(fleet)}


def ca_skip(fleet, names, say=util.say):
    """Linked networks the finish of the CA's rotation under way does not wait for: gone for good, or their admin takes
    a new link file. They stay linked."""
    state = load(fleet)
    if not certs.under_way(ca_dir(fleet)):
        raise KiwiError("no rotation of the CA is under way")
    linked = _partners(fleet)
    for n in names:
        if n not in linked:
            raise KiwiError("%s is no linked network (%s)" % (n, ", ".join(linked) or "there is none"))
    entry = state["ca"] = dict(state.get("ca") or {})
    entry["skip"] = sorted(set(entry.get("skip") or []) | set(names))
    _save(fleet, state)
    say("the finish does not wait for %s: it needs a new link file to know the new CA" % ", ".join(names))


def ca_forget_skipped(fleet, linked):
    """Left out of the wait (ca_skip) is only who is still `linked`."""
    if not util.there(_state_path(fleet)):
        return
    state = load(fleet)
    skip = (state.get("ca") or {}).get("skip") or []
    if any(n not in linked for n in skip):
        state["ca"] = dict(state["ca"], skip=[n for n in skip if n in linked])
        _save(fleet, state)


def ca_finishing(fleet, state):
    """Finish was cut off: the old CA is gone, or only the record still needs to be saved."""
    ca, d = state.get("ca") or {}, ca_dir(fleet)
    try:
        return bool(isinstance(ca, dict) and isinstance(ca.get("begun"), str) and ca["begun"] and not ca.get("undo")
                    and (certs.finished_rotation(d) or certs.finish_begun(d)))
    except (KiwiError, OSError, ValueError):        # (a file of the CA is missing or does not read: the finish says it)
        return False


def ca_undoes(fleet, state):
    """Since when the way back of the CA's rotation is under way (0: begun before it was noted), or None."""
    began = (state.get("ca") or {}).get("undo")
    if began:
        return began
    try:
        return 0 if certs.undo_begun(ca_dir(fleet)) else None
    except (KiwiError, OSError):        # (the CA's key is not here, or does not read: the finish says it)
        return None


def ca(fleet, key_type=None, finish=False, undo=False, why="", say=util.say, waits=()):
    """The network's CA rotated: begun (a new CA beside the old one, every machine's certificate issued
    again by it), finished (the old one goes), or undone (the old one signs again). What a machine,
    desktop or controller trusts follows with its next pieces, profile or sync. `waits`: who does not trust
    the new CA yet (ca_waits): a finish is refused while there is one."""
    with util.dir_lock(ca_dir(fleet)):      # (the CA's files and the note fit together)
        return _ca(fleet, key_type, finish, undo, why, say, waits)


def _ca(fleet, key_type, finish, undo, why, say, waits):
    tls = fleet.defaults.get("tls") or {}
    d = ca_dir(fleet)
    state = load(fleet)
    # A Finish that was cut off has let the old CA go: whoever waits now cannot be spared by leaving it half done.
    half = certs.finish_begun(d)
    if finish and waits and certs.under_way(d) and not half:
        raise KiwiError("not finished: it waits for %s. Finishing now would cut them off" % waits_words(waits))
    if undo:
        there, begun = certs.under_way(d), (state.get("ca") or {}).get("undo")
        # Only record an Undo that is starting or resuming. A stale request must leave Finish intact.
        if half:
            raise KiwiError("Finish was interrupted. Run Finish again.")
        if there or begun:
            state["ca"] = dict(state.get("ca") or {}, undo=int(time.time())) if there else None
            _save(fleet, state)
        labels = certs.undo_rotation(d) if there or not begun else []       # (else only its note was left)
        if there:
            state["ca"] = None
            _save(fleet, state)
        say("the old CA signs again and is the only one trusted; %d certificates of the machines issued again by it" % len(labels))
        return labels
    if finish:
        if (state.get("ca") or {}).get("undo"):
            raise KiwiError("Undo was interrupted. Run Undo again.")
        if half or not ca_finishing(fleet, state):
            certs.finish_rotation(d)
        _finished(state, "ca", (state.get("ca") or {}).get("begun"))
        state["ca"] = None
        _save(fleet, state)
        say("the old CA is gone: only the new one is trusted from the next pieces, profiles and syncs on. A phone or a "
            "computer where kiwiCA.pem was imported by hand needs the new one")
        return []
    if half:
        raise KiwiError("Finish was interrupted. Run Finish again.")
    if certs.under_way(d):
        say("a rotation of the CA is under way since %s: both CAs are trusted. Finish it (--finish) once every machine, "
            "desktop and linked network has the new one; --undo goes back" % timeline.said_at((state.get("ca") or {}).get("begun") or "?"))
        return []
    if ca_finishing(fleet, state):
        raise KiwiError("Finish was interrupted. Run Finish again.")
    kind = certs.ca_key_kind(key_type or tls.get("ca_key"))
    labels = certs.begin_rotation(d, kind, int(tls.get("days") or certs.DAYS), tls.get("name_constraints"))
    state["ca"] = {"begun": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "why": why, "kind": kind}
    _save(fleet, state)
    say("a new CA (%s) beside the old one, which signed a cross certificate for it; %d certificates of the machines "
        "issued again by the new one" % (certs.CA_KEYS[kind][2], len(labels)))
    say("every machine, desktop and controller trusts both with its next pieces, profile or sync; a client that has only "
        "the old CA still reaches every machine through the cross certificate")
    if _partners(fleet):
        from . import machineagent
        node = machineagent.control_host(fleet) is not None
        say(("linked networks (%s) learn it over the link; the finish waits for them" if node else
             "linked networks (%s) know the old CA: give them a new link file before you finish") % ", ".join(_partners(fleet)))
    return labels


# ---- a master's WireGuard key (docs/design/rotate-ca-vpn.md) ----------------------------------------
NEXT_FILE = "kiwi/wireguard-next"       # in a machine's pieces: "ADDRESS OLD NEW" a line, per master under way


def _wg_key(fleet, master, which):
    return fleet.resolve_path("secrets/wg-easy/%s.%s.key" % (master, which))


def new_private_key():
    """A WireGuard private key (base64), clamped as `wg genkey` makes it."""
    import base64
    k = bytearray(os.urandom(32))
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return base64.b64encode(bytes(k)).decode()


def wireguard_under_way(fleet, state=None):
    """{master: its entry}: the masters whose WireGuard key is being rotated."""
    state = load(fleet) if state is None else state
    return {m: e for m, e in (state.get("wireguard") or {}).items() if e}


def overview(fleet, ms=None, unknown=()):
    """What Rotate keys shows without a control node, from the network's folder (the control node's own, with who each
    step waits for: Control.rotation): the machines still on old keys, when each was last done, the CA and the masters
    whose VPN server the network keeps (secrets/wg-easy/MASTER.json). `ms`, `unknown`: the modules, and whose settings do not
    resolve (resolve), for the service secrets that kept their value."""
    from . import clientagent
    state = load(fleet)
    last = state.get("last") or {}
    named = sorted({str(r) for h in fleet.hosts.values() for r in (h.cfg.get("unlock") or {}).get("rings") or []} - {"operator"})
    d = ca_dir(fleet)
    ca = None
    if os.path.isfile(os.path.join(d, "kiwiCA.pem")):
        ca = {"under_way": certs.under_way(d), "finishing": ca_finishing(fleet, state), "begun": (state.get("ca") or {}).get("begun"),
              "kind": (state.get("ca") or {}).get("kind"), "last": last.get("ca")}
    wg_dir = fleet.resolve_path("secrets/wg-easy")
    masters = []
    for f in sorted(os.listdir(wg_dir)) if os.path.isdir(wg_dir) else []:
        if f.endswith(".json") and not f.startswith("."):
            m = f[:-len(".json")]
            e = (state.get("wireguard") or {}).get(m) or {}
            waits = switch_waits(fleet, m, None, "", "") if e and not e.get("switched") else []
            masters.append({"name": m, "begun": e.get("begun"), "switched": e.get("switched"), "last": last.get("wireguard:" + m),
                            "cut_off": bool(e.get("put")), "switch_waits": [{"name": n, "why": why} for n, why in waits]})
    from . import machinekey, unlock
    return {"pending": pending(fleet, state), "boot_pcs": unlock.pc_keys_left(fleet), "last": last.get("ssh"), "seed_pending": seed_pending(fleet, state),
            "machine_pending": machinekey.pending(fleet, state), "machine_last": last.get("machine-key"),
            "seed_last": last.get("seed"), "seed_desktops": seed_desktops(fleet.pins(), clientagent.names(fleet)),
            "seed_left": lacking_words(lacking(fleet, ms, unknown)) if ms is not None else [],
            "seed_off": left_behind(fleet, ms, unknown, disks=False) if ms is not None else [],
            "disk_waits": clientagent.disk_waits(fleet, os.environ.get("KIWI_AGENT_REPORTS")),
            "rings": [{"name": r, "pending": ring_pending(fleet, r, state), "under_way": bool((state.get("rings") or {}).get(r)),
                       "last": last.get("ring:" + r)} for r in named],
            "ca": ca, "wireguard": masters}


def under_way_words(fleet_dir):
    """What a rotation of the CA or of a master's WireGuard key has under way, in words, from the network's folder
    (Controllers' Rotate keys row, both sides: shown only then)."""
    try:
        state = json.loads(util.read_text(os.path.join(fleet_dir, STATE)))
    except (OSError, ValueError):
        state = {}
    out = ["CA certificate"] if certs.under_way(os.path.join(fleet_dir, "secrets", "ca")) else []
    return out + ["WireGuard key of %s" % m for m, e in sorted((state.get("wireguard") or {}).items()) if e]


def next_lines(fleet, state=None):
    """The lines of kiwi/wireguard-next (ADDRESS OLD NEW), or '' when no master's key is being rotated."""
    rows = sorted(wireguard_under_way(fleet, state).values(), key=lambda e: e["address"])
    return "".join("%s %s %s\n" % (e["address"], e["old"], e["new"]) for e in rows)


def _configs(fleet):
    """Every WireGuard config the network keeps: its machines' (secrets/*.conf) and its devices' and
    desktops' (secrets/devices/*.conf)."""
    out = []
    for d in ("secrets", "secrets/devices"):
        p = fleet.resolve_path(d)
        for f in sorted(os.listdir(p)) if os.path.isdir(p) else []:
            if f.endswith(".conf") and not f.startswith("."):
                out.append(os.path.join(p, f))
    return out


def _peer_key(text, old, new):
    """The config with the [Peer] PublicKey `old` as `new`, or None when it has no such peer."""
    import re
    pat = re.compile(r"(?m)^([ \t]*PublicKey[ \t]*=[ \t]*)%s[ \t]*$" % re.escape(old))
    return pat.sub(lambda m: m.group(1) + new, text) if pat.search(text) else None


def _rekey_configs(fleet, old, new):
    """Every config the network keeps that names `old` as its master's key names `new`. Their names."""
    done = []
    for path in _configs(fleet):
        got = _peer_key(util.read_text(path), old, new)
        if got is not None:
            util.write_text(path, got, os.stat(path).st_mode & 0o777)
            done.append(os.path.basename(path)[:-len(".conf")])
    return done


def plain_devices(fleet, key, kiwi=()):
    """The devices with a plain WireGuard config naming this master's key: no agent follows for them, each needs
    its new WireGuard config. Machines and desktops are left out: their agents follow, and the phones Kiwi carries
    (`kiwi`: carried_by_kiwi): Kiwi takes the new key itself."""
    from . import clientagent
    try:
        desktops = set(clientagent.names(fleet))
    except KiwiError:
        desktops = set()
    out = []
    p = fleet.resolve_path("secrets/devices")
    for f in sorted(os.listdir(p)) if os.path.isdir(p) else []:
        if not f.endswith(".conf") or f.startswith("."):
            continue
        name = f[:-len(".conf")].split("@")[0]
        if name in desktops or name in out or name in kiwi:
            continue
        if _peer_key(util.read_text(os.path.join(p, f)), key, key) is not None:
            out.append(name)
    return out


def carried_by_kiwi(path, fleet, now=None):
    """The devices that Kiwi is known to carry (kiwi-phones.json at `path`, the control node's), not those it only may carry."""
    now, kept = time.time() if now is None else now, {}
    with contextlib.suppress(KiwiError):        # (an unreadable list of desktops: every device counts as plain, as before)
        kept = phones_kept(path, fleet, now) if path else {}
    return [n for n in kiwi_phones(kept, now) if "unsure" not in kept[n]]


def new_key_words(fleet, master, only=None):
    """What a switch of this master's key, done by the control node, takes from whoever starts it: a computer with a plain WireGuard app
    loses its VPN at that moment, and with it every answer of the control node. So its new key is said before (it is a public one).
    "" when nobody here has such an app, or nothing is announced. `only`: the devices the control node lists for it; a phone whose Kiwi
    has the key is not among them. None: it did not say."""
    entry = (load(fleet).get("wireguard") or {}).get(master) or {}
    devices = plain_devices(fleet, entry["old"]) if entry.get("new") and entry.get("old") and not entry.get("switched") else []
    devices = [d for d in devices if only is None or d in only]
    return "" if not devices else (
        "%s %s a plain WireGuard app and no VPN after the switch until the config there has %s's new key: PublicKey = %s"
        % (", ".join(devices), "has" if len(devices) == 1 else "have", master, entry["new"]))


TAKES = 20              # seconds for a running VPN server to load the wg0.conf it got
AWAY = 300              # seconds a master that says nothing is asked again: the way there can be the tunnel that its new key ended


def _stamp():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def not_fetched(master, waits):
    """The refusal of a switch by hand while somebody has not fetched the master's new WireGuard key (switch_waits). `waits` stays on it:
    the page and the API name them."""
    from . import ui
    who, page = waits_words(waits), ui.not_fetched_words([n for n, _why in waits])
    e = util.Worded("%s is not switched. Not fetched yet: %s. They are cut off from the VPN until they have its new WireGuard key: "
                    "--anyway switches all the same" % (master, who), "%s" % page, name="switch-waits")
    e.waits = list(waits)
    return e


def _private(fleet, master, entry, which):
    """The private half of the rotation's key `which` ("old", "new"), or "". The network's data have the one they name, a file of the
    rotation the other; only one that fits the public key counts: no machine was told of another."""
    from . import wgconf, wgplain
    at = _wg_key(fleet, master, "next" if which == "new" else "old")
    for private in (wgplain.Peers(fleet, fleet.hosts[master]).state["server"].get("privateKey"),
                    util.read_text(at).strip() if util.there(at) else ""):
        try:
            if isinstance(private, str) and private and wgconf.public_key(private) == entry[which]:
                return private
        except (KiwiError, ValueError):
            continue
    return ""


class _Another(KiwiError):
    """The master answers, and after the time a switch takes it still has not the key it was given: asking longer changes nothing."""


def _confirmed(h, tgt, reach, want, number, off=False, away=None):
    """Asks until the VPN server of h runs with the key `want` and its wg0.conf has it too, with this number. A KiwiError with what it
    says instead, or that it says nothing for `away` seconds (AWAY). `off`: a standby master, whose VPN server may not run."""
    from . import wgplain
    now = time.monotonic
    clear, end = now() + TAKES, now() + (AWAY if away is None else away)
    while True:
        try:
            running, saved, has = wgplain.ask(h, tgt)
            if (saved, has) == (want, number) and (running == want or off and not running):
                return
            why = ("its VPN server does not run" if not running else "its VPN server runs with another WireGuard key" if running != want
                   else "its wg0.conf has another WireGuard key")
            if now() >= clear:
                raise _Another(why)
            time.sleep(1)
        except KiwiError as e:
            if isinstance(e, _Another) or now() >= end:
                raise
            time.sleep(min(5, max(0.1, end - now())))
            clear = now() + TAKES
            with contextlib.suppress(KiwiError):
                tgt = reach(h)              # (to where it answers now)


def _runs_new(h, entry, reach):
    """After a switch that was cut off: does the master run with the new key, and has it saved? Ending it cuts nobody more off then. Only
    the master's own answer now says so, never a report."""
    from . import wgplain
    if (entry.get("put") or {}).get("to") != "new":
        return False
    try:
        running, saved, _number = wgplain.ask(h, reach(h))
    except KiwiError:
        return False
    return running == saved == entry["new"]


def _change_key(fleet, state, entry, h, to, reach, runner, say, keep):
    """The master, and all that follows it, onto one of its rotation's two keys: `to` "new" (the switch) or "old" (the way back).
    entry["put"] = {to, number, at} is on the disk before the master is touched, and stands until the network's data name the same key:
    while it does, the master may have either one, so nothing is forgotten or finished. The data change only once the master says that
    it runs with that key. Nothing is put back here: a change that did not end is made again, in either direction, whatever the VPN
    server says of itself by then. How many configs name the key now."""
    from . import wgplain
    name, want, frm, was = h.name, entry[to], "old" if to == "new" else "new", entry.get("put") or {}
    private, before = _private(fleet, name, entry, to), _private(fleet, name, entry, frm)
    if not private or to == "new" and not before and not was:
        raise KiwiError("%s: its %s WireGuard key is not in the network's data. Nothing changed" % (name, to if not private else frm))
    tgt = reach(h)
    try:
        running, saved, number = wgplain.ask(h, tgt)
        if not was and not running:
            raise KiwiError("its VPN server does not run")
        if not was and running not in (entry["old"], entry["new"]):
            raise KiwiError("it runs with a WireGuard key that the network's data do not know. Apply it first")
    except KiwiError as e:
        if not was:
            raise KiwiError("%s keeps its WireGuard key: %s" % (name, e))
        running, saved, number = "", "", 0
    if to == "new" and before:              # (for the way back: the network's data have it only until the switch)
        util.write_text(_wg_key(fleet, name, "old"), before + "\n", 0o600)
    # It has it: only its answer was lost, or what follows here was cut off. Its number may be lower than the record's (a second try cut
    # off before its push): the data take the record's then, so that a push on its way is no newer key. Not on the way back, where a push
    # of the new key can still be on its way: that one goes out again.
    lost, put = None, int(was.get("number") or 0)
    has = running == saved == want and was.get("to") == to and (number == put or to == "new" and number < put)
    if has:
        number = put
    else:
        number = max(number, int(wgplain.Peers(fleet, h).state["server"].get("number") or 0), int(was.get("number") or 0)) + 1
        hand = entry.get("switch")
        entry["put"] = {"to": to, "number": number, "at": _stamp()}
        if to == "old":
            entry["switch"] = "hand"        # (the control node does not switch again by itself: a person went back)

        def keep_put():
            _save(fleet, state)
            try:
                if keep:
                    keep()
            except BaseException:
                # We have not touched the master, but somebody may have put the new key there by hand.
                if was or to != "new" or entry["new"] not in (running, saved):
                    entry.update({"switch": hand}, put=was or None)
                    _save(fleet, state)
                raise

        keep_put()
        with wgplain.vpn_lock(fleet):       # (nobody's peer is added or taken out between the look at them and the push)
            now = wgplain.Peers(fleet, h).state
            # Saving to the spare can take a minute. Keep the updated time in the store too, before sending the key.
            at = _stamp()
            if at != entry["put"]["at"]:
                entry["put"]["at"] = at
                keep_put()
                # The spare may be slow every time. Record the send time locally without another network round trip.
                entry["put"]["at"] = _stamp()
                _save(fleet, state)
            try:
                wgplain.push(h, tgt, runner, state=dict(now, server=dict(now["server"], **wgplain.server_key(private, number))))
            except KiwiError as e:
                lost = e                    # (it can have it all the same: the master says)
    try:
        if not has:
            _confirmed(h, tgt, reach, want, number)
    except KiwiError as e:
        says = "%s did not confirm its %s WireGuard key: %s%s. It may have either one" % (
            name, to, e, " (%s)" % lost if lost and str(lost) != str(e) else "")
        raise util.Worded("%s: switch it again (--switch), or put the old one back (--back)" % says,
                          "%s: Switch now again, or Use old key" % says)
    # a standby master's pieces carry the key from the moment the network's data name it: it is in the record before
    entry["standbys"] = _standbys(fleet, name)
    _save(fleet, state)
    wgplain.Peers(fleet, h).set_server_key(private, number)
    with wgplain.vpn_lock(fleet):           # (a device given a new config meanwhile keeps that one)
        changed = len(_rekey_configs(fleet, entry[frm], want))
    entry["switched"], entry["put"] = _stamp() if to == "new" else None, None
    _save(fleet, state)
    try:
        wgplain.push(h, reach(h), runner)   # (with the peers that came or went since)
    except KiwiError as e:
        say("%s gets the peers changed meanwhile with its next update: %s" % (name, e))
    _standbys_take(fleet, state, entry, h, reach, runner, say)
    return changed


def _standbys(fleet, master):
    return sorted(x.name for x in fleet.hosts.values() if getattr(x, "standby_of", None) == master)


def _standbys_take(fleet, state, entry, h, reach, runner, say, skip=()):
    """The master's key onto the standby masters of which it is not known yet (entry["standbys"]). The names that are left: they may
    have the rotation's other key, and a switch goes on without them."""
    from . import wgplain
    server = wgplain.Peers(fleet, h).state["server"]
    for n in list(entry.get("standbys") or []):
        x = fleet.hosts.get(n)
        if x is not None and getattr(x, "standby_of", None) == h.name and n not in skip:
            try:
                tgt = reach(x)
                wgplain.push(x, tgt, runner)
                _confirmed(x, tgt, reach, server["publicKey"], int(server.get("number") or 0), off=True, away=0)
                say("%s (its standby master) has the same WireGuard key" % n)
            except KiwiError as e:
                say("%s (its standby master) may have another WireGuard key until its next update: %s" % (n, e))
                continue
        entry["standbys"] = [o for o in entry["standbys"] if o != n]
    _save(fleet, state)
    return list(entry.get("standbys") or [])


def wireguard(fleet, master, reach=None, switch=False, finish=False, back=False, cancel=False, why="",
              say=util.say, runner=subprocess.run, waits=(), window="", keep=None, behind=None, named=(), anyway=False, skip=(),
              kiwi=()):
    """A master's WireGuard key rotated in three steps: begun (the new key made and announced: every machine's
    pieces and every desktop's profile name it beside the old one), switch (the master's VPN server and its
    standby masters take it; every config the network keeps names it; machines and desktops whose tunnel to it
    stays silent take it themselves), finish (the announcement goes). `back`: after the switch, the old key on the
    master again; `cancel`: before it, the new key forgotten. Returns the devices that need a new WireGuard config.
    Announced, the control node switches it in the master's maintenance window (`window`, as a person reads it)
    once every machine and desktop with a tunnel to it has the new key; the switch is at once with `switch`.
    `waits`: who a finish waits for (wireguard_waits): refused while there is one. `keep()`: the secret store onto the disk, and to
    the control node, before the master is touched. `behind()`: who a switch would cut off now (switch_waits); it goes on only when
    each of them is in `named`, those a person confirmed, or with `anyway`. `skip`: machines a finish or cancel does not ask. `kiwi`: carried_by_kiwi."""
    if master not in fleet.hosts:
        raise KiwiError("%s is not a master of this network with a VPN server" % master)
    with _one(fleet, "wireguard:" + master):
        return _wireguard(fleet, master, reach, switch, finish, back, cancel, why, say, runner, waits, window, keep, behind, named, anyway,
                          skip, kiwi)


def _wireguard(fleet, master, reach, switch, finish, back, cancel, why, say, runner, waits, window, keep, behind, named, anyway, skip, kiwi):
    from . import wgconf, wgplain
    h = fleet.hosts.get(master)
    if h is None or getattr(h, "standby_of", None) or "vpn-server" not in (h.modules or []):
        raise KiwiError("%s is not a master of this network with a VPN server" % master)
    state = load(fleet)
    rot = state.setdefault("wireguard", {})
    entry = rot.get(master)
    reach = reach or remote.reach

    if cancel:
        if not entry:
            raise KiwiError("no rotation of %s's WireGuard key is under way" % master)
        if entry.get("put") or not entry.get("switched") and wgplain.Peers(fleet, h).state["server"].get("publicKey") == entry["new"]:
            says = "the last change of %s's WireGuard key did not end, and it may have the new one" % master
            raise util.Worded("%s: put the old one back first (--back)" % says, "%s: Use old key first" % says)
        if entry.get("switched"):
            raise KiwiError("%s has its new WireGuard key already: --back puts the old one on it again" % master)
        if master not in skip:
            try:
                running, saved, number = wgplain.ask(h, reach(h))
            except KiwiError as e:
                raise KiwiError("Cannot cancel. %s did not say which WireGuard key it has (%s)" % (master, e))
            if entry["new"] in (running, saved):
                entry["put"] = {"to": "new", "number": number, "at": _stamp(), "found": True}       # (no switch of ours: not ended by itself)
                entry["switch"] = "hand"
                _save(fleet, state)
                raise util.Worded("%s has its new WireGuard key. Put the old one back first (--back)" % master,
                                  "%s has its new WireGuard key. Use old key first" % master)
            if not saved:
                raise KiwiError("Cannot cancel. Check the WireGuard config on %s first" % master)
        left = _standbys_take(fleet, state, entry, h, reach, runner, say, skip) if entry.get("standbys") else []
        if left:
            raise KiwiError("the new WireGuard key of %s is not forgotten: %s may still have it" % (master, ", ".join(left)))
        rot[master] = None
        _save(fleet, state)
        for p in (_wg_key(fleet, master, "next"), _wg_key(fleet, master, "old")):
            if os.path.isfile(p):
                os.remove(p)
        say("the new WireGuard key of %s is forgotten: the machines and desktops drop it with their next pieces and profile" % master)
        return []
    if back:
        ours = bool(entry) and wgplain.Peers(fleet, h).state["server"].get("publicKey")
        if not entry or not (entry.get("switched") or entry.get("put") or entry.get("standbys") or ours == entry["new"]):
            raise KiwiError("%s has not taken a new WireGuard key: nothing to go back from" % master)
        if not entry.get("switched") and not entry.get("put") and ours == entry["old"]:     # (cut off before its standby masters)
            left = _standbys_take(fleet, state, entry, h, reach, runner, say)
            if left:
                raise KiwiError("%s has its old WireGuard key; %s may still have the new one" % (master, ", ".join(left)))
            return plain_devices(fleet, entry["old"], kiwi)
        changed = _change_key(fleet, state, entry, h, "old", reach, runner, say, keep)
        say("%s has its old WireGuard key again; %d configs name it again. Machines and desktops that took the new one "
            "go back by themselves the same way" % (master, changed))
        return plain_devices(fleet, entry["old"], kiwi)
    if finish:
        if entry and entry.get("put"):
            raise KiwiError("the last change of %s's WireGuard key did not end: switch it again or put the old one back" % master)
        if not entry or not entry.get("switched"):
            raise KiwiError("%s has not taken its new WireGuard key yet: switch first (--switch)" % master)
        if waits:
            raise KiwiError("not finished: it waits for %s. Finishing now would cut them off" % waits_words(waits))
        if master not in skip:          # (its report can be older than this)
            try:
                wgplain.push(h, reach(h), runner)       # (with a peer added while the switch waited for its answer)
                running, saved, _n = wgplain.ask(h, reach(h))
            except KiwiError as e:
                raise KiwiError("not finished: %s does not say which WireGuard key it has (%s)" % (master, e))
            if not running == saved == entry["new"]:
                raise KiwiError("not finished: %s does not run with its new WireGuard key" % master)
        entry["standbys"] = _standbys(fleet, master)    # (each says it now: older pieces can have put the old key back)
        left = _standbys_take(fleet, state, entry, h, reach, runner, say, skip) if entry.get("standbys") else []
        if left:
            raise KiwiError("not finished: %s may still have the old WireGuard key" % ", ".join(left))
        rot[master] = None
        _finished(state, "wireguard:" + master, entry.get("begun"))
        _save(fleet, state)
        for which in ("next", "old"):
            if os.path.isfile(_wg_key(fleet, master, which)):
                os.remove(_wg_key(fleet, master, which))
        say("the rotation of %s's WireGuard key is finished: the machines and desktops drop the announcement with their "
            "next pieces and profile" % master)
        return []
    if switch:
        if not entry:
            raise util.Worded("announce the new WireGuard key first: kiwi-server rotate <network> wireguard %s" % master,
                              "announce the new WireGuard key of %s first" % master)
        if entry.get("switched") and not entry.get("put"):
            say("%s has its new WireGuard key since %s" % (master, timeline.said_at(entry["switched"])))
            try:
                wgplain.push(h, reach(h), runner)
            except KiwiError as e:
                say("%s gets its VPN peers with its next update: %s" % (master, e))
            entry["standbys"] = _standbys(fleet, master)
            _standbys_take(fleet, state, entry, h, reach, runner, say)
            return plain_devices(fleet, entry["new"], kiwi)
        waiting = behind() if behind and not anyway else []
        # (one that was cut off on the new key is ended whoever is away; before anything is sent they are asked about again: kept)
        if any(n not in named for n, _why in waiting) and not _runs_new(h, entry, reach):
            raise not_fetched(master, waiting)

        def kept():
            if keep:
                keep()
            now = behind() if behind and not anyway else []         # (somebody new since the question: the master is left alone)
            if any(n not in named for n, _why in now):
                raise not_fetched(master, now)
        changed = _change_key(fleet, state, entry, h, "new", reach, runner, say, kept)
        devices = plain_devices(fleet, entry["new"], kiwi)
        say("%s answers with its new WireGuard key; %d configs the network keeps name it. Machines and desktops follow by "
            "themselves: with their next pieces or profile, or after 150 s without an answer" % (master, changed))
        if devices:
            say("devices with a plain WireGuard app need their new WireGuard config (Devices, its QR code): %s" % ", ".join(devices))
        return devices
    if entry:
        say("the new WireGuard key of %s is announced since %s%s" % (
            master, timeline.said_at(entry["begun"]), "; switched %s: the control node finishes it by itself a day after every machine "
            "and desktop answers through it (--finish: now)" % timeline.said_at(entry["switched"]) if entry.get("switched") else
            ": %s (--switch: now)" % (
                "the control node switches it in its maintenance window (%s) once every machine and desktop has it" % window
                if window and entry.get("switch") == "window" else
                "the control node switches it once every machine and desktop has it" if entry.get("switch") == "window" else
                "it switches when a person says so")))
        return plain_devices(fleet, entry["new"] if entry.get("switched") else entry["old"], kiwi)
    from . import machinekey
    both = machinekey.on_master(state, master)
    if both:
        raise KiwiError("%s get%s a new WireGuard key on %s: finish that first"
                        % (", ".join(both), "s" if len(both) == 1 else "", master))
    copy = wgplain.state_path(fleet, master)
    if not os.path.isfile(copy):
        raise KiwiError("%s: its VPN server's state is not in the network data yet (secrets/wg-easy/%s.json): apply it once"
                        % (master, master))
    old = json.loads(util.read_text(copy))["server"]["publicKey"]
    address = str((h.module_settings.get("vpn-server") or {}).get("server_ip") or "")
    if not address:
        raise KiwiError("%s: its VPN address (vpn-server.server_ip) is not known" % master)
    private = new_private_key()
    util.write_text(_wg_key(fleet, master, "next"), private + "\n", 0o600)
    rot[master] = {"address": address, "old": old, "new": wgconf.public_key(private), "begun": _stamp(), "switched": None,
                   "why": why, "switch": "window"}
    _save(fleet, state)
    devices = plain_devices(fleet, old, kiwi)
    say("%s has a new WireGuard key, announced to every machine (with its next pieces) and desktop (with its next profile); "
        "nothing changes yet. The control node switches it %s once they all have it; --switch does it now" % (
            master, "in its maintenance window (%s)" % window if window else "(it has no maintenance window)"))
    if devices:
        say("after the switch, devices with a plain WireGuard app need their new WireGuard config: %s" % ", ".join(devices))
    return devices


# ---- who a rotation waits for (docs/design/rotate-ca-vpn.md, "Finish") ---------------------------
# Finishing cuts off whatever has not got the new CA or the master's new WireGuard key: an agent that checks the
# control node with the old CA alone, a tunnel that names the old key while the announcement leaves the pieces. So a
# finish is refused while one of them is behind, and the control node finishes by itself once nothing has been
# behind for FINISH_AFTER. The agents say what they have in their reports (machineagent.SCRIPT, clientagent.FACTS).
SAYS = 3                # the machine agent that says which CA it trusts and which WireGuard keys its tunnels name
DESK_SAYS = 20          # the same on a desktop (Kiwi Agent's agent)
FINISH_AFTER = 24 * 3600    # seconds after which the control node finishes a rotation that waits for nobody


def pem_prints(text):
    """The SHA-256 fingerprints (hex, lower case) of the certificates in PEM text, as `openssl x509 -fingerprint
    -sha256` gives them without the colons."""
    import base64
    import hashlib
    out = []
    for c in certs.certificates(text):
        body = "".join(line.strip() for line in c.splitlines() if line.strip() and not line.startswith("-----"))
        try:
            out.append(hashlib.sha256(base64.b64decode(body)).hexdigest())
        except ValueError:
            continue
    return out


def new_ca_print(fleet):
    """The fingerprint of the CA that signs now (the new one while a rotation is under way), or None."""
    pem = os.path.join(ca_dir(fleet), "kiwiCA.pem")
    try:
        got = pem_prints(certs.first_cert(util.read_text(pem)))
    except (OSError, KiwiError):
        return None
    return got[0] if got else None


def told(text):
    """What a machine's report says for a rotation: {agent, ca: [fingerprints] or None, wg: [keys its tunnels name] or
    None, next: [new keys announced to it] or None, server: the key in its VPN server's file or None, runs: the one it runs with, "off", or
    None}. None: not said."""
    out = {"agent": 0, "ca": None, "wg": None, "next": None, "server": None, "runs": None, "held": []}
    for line in str(text or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "kiwi-engine":
            continue
        if parts[1] == "held":          # what waits to restart in its maintenance window
            out["held"] = parts[2:22]
        if parts[1] == "agent" and len(parts) > 2 and parts[2].isdigit():
            out["agent"] = int(parts[2])
        elif parts[1] in ("ca", "wg", "next"):
            out[parts[1]] = parts[2:22]
        elif parts[1] == "server":
            out["server"], out["runs"] = parts[2] if len(parts) > 2 else "", parts[3] if len(parts) > 3 else None
    return out


def desk_told(text):
    """The same for a desktop's report (clientagent.FACTS: agent, ca, wg, next)."""
    out = {"agent": 0, "ca": None, "wg": None, "next": None, "server": None, "held": []}
    for line in str(text or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "agent" and len(parts) > 1 and parts[1].isdigit():
            out["agent"] = int(parts[1])
        elif parts[0] in ("ca", "wg", "next"):
            out[parts[0]] = parts[1:21]
    return out


def agent_reports(fleet, reports_dir, seen=(), sure=False):
    """({machine: its last report or None}, {desktop: its last report or None}): those whose agents must have what a
    rotation brings. A machine that was applied once, or that reported; a desktop that reported (now, or once:
    `seen`, the names the control node keeps on its disk; the reports themselves are in its memory)."""
    from . import clientagent, fleetstate

    def read(path):
        try:
            return clientagent.read_report(path)
        except OSError:
            return None
    try:
        applied = fleetstate.read(os.path.dirname(os.path.abspath(fleet.path)), strict=sure).get("applied") or {}
    except (OSError, ValueError, AttributeError) as e:
        if sure:
            raise KiwiError("Cannot read the network's state (%s)" % e)
        applied = {}
    machines = {}
    for n in sorted(fleet.hosts):
        text = read(os.path.join(reports_dir, n + ".txt")) if reports_dir else None
        if text is not None or (isinstance(applied, dict) and n in applied) or n in seen:
            machines[n] = text
    desktops = {}
    try:
        names = sorted(clientagent.names(fleet))
    except KiwiError:
        if sure:
            raise
        names = []
    for n in names:
        text = read(clientagent.report_path(reports_dir, n)) if reports_dir else None
        if text is not None or n in seen:
            desktops[n] = text
    return machines, desktops


# ---- the control node's two lists of who has to hear of a new key: agents-seen.json, the machines and desktops whose agents reported
# once ({name: null}), and kiwi-phones.json, the devices Kiwi carries (Control.note_phone). A list that is missing or cannot be read
# names nobody and says nothing: everybody it may have named counts ({name: when it was lost}), for UNSURE_DAYS
UNSURE_DAYS = 30        # and a phone not seen for longer no longer holds a switch back (Kiwi gone from it)


def _said(path, agents=True):
    """The names a list has, or None when it is not known."""
    try:
        got = json.loads(util.read_text(path))
    except (OSError, ValueError):
        return None
    # Only agents-seen.json used to be a list of names. Even [] means a lost phone record.
    if agents and isinstance(got, list) and all(isinstance(n, str) and n for n in got):
        return dict.fromkeys(got)
    return got if isinstance(got, dict) else None


def _time(t):
    return type(t) in (int, float) and math.isfinite(t)


def _desktops(fleet):
    from . import clientagent
    return set(clientagent.names(fleet))


def reported(path):
    """The machines and desktops that agents-seen.json is sure about."""
    return [n for n, since in (_said(path) or {}).items() if since is None]


def seen_agents(path, fleet, now):
    """What agents-seen.json says, as {name: None, or since when it is only a guess}."""
    got = _said(path)
    return got if got is not None and all(t is None or _time(t) for t in got.values()) else dict.fromkeys(sorted(set(fleet.hosts) | _desktops(fleet)), now)


def agents_seen(path, fleet, now):
    """The machines and desktops that a rotation has to count, whether they report now or not."""
    return [n for n, since in seen_agents(path, fleet, now).items() if since is None or now - since < UNSURE_DAYS * 86400]


def phones_kept(path, fleet, now):
    """What kiwi-phones.json says: {name: {seen, told, near, ...}}, {"unsure": when it was lost} for a device it may have named. `fleet`: or
    what loads it, asked only then."""
    got = _said(path, agents=False)
    good = {n: e for n, e in (got or {}).items() if isinstance(e, dict) and (e.get("told") is None or isinstance(e["told"], list))
            and all(e.get(k) is None or _time(e[k]) for k in ("seen", "near", "unsure")) and any(e.get(k) for k in ("seen", "near", "unsure"))}
    if got is not None and good == got:
        return got
    fleet = fleet() if callable(fleet) else fleet
    p = fleet.resolve_path("secrets/devices")
    names = {f[:-len(".conf")].split("@")[0] for f in (os.listdir(p) if os.path.isdir(p) else []) if f.endswith(".conf")}
    names = {n for n in names if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", n)}        # (a file somebody put there: no device Kiwi made)
    return dict({n: {"unsure": now} for n in sorted(names - _desktops(fleet)) if not n.endswith("-join")}, **good)


def kiwi_phones(kept, now):
    """{name: [the new keys it was told]}: the devices of phones_kept that count now. One that only asked for the gateway nodes is
    there too, and was told nothing."""
    return {n: list(e.get("told") or []) for n, e in kept.items()
            if now - max(e.get(k) or 0 for k in ("seen", "near", "unsure")) < UNSURE_DAYS * 86400}


def phone_waits(fleet, kept, old, new, now):
    """[(name, why)]: the Kiwi phones with a tunnel to the master whose key goes from `old` to `new` that have not been told the new
    one: a switch now would cut them off (docs/design/phone-vpn.md)."""
    out, p = [], fleet.resolve_path("secrets/devices")
    confs = [f for f in (os.listdir(p) if os.path.isdir(p) else []) if f.endswith(".conf")]
    for n, told in sorted(kiwi_phones(kept, now).items()):
        keys = set()
        for f in confs:
            if f[:-len(".conf")].split("@")[0] == n:
                keys.update(re.findall(r"(?m)^\s*PublicKey\s*=\s*(\S+)\s*$", util.read_text(os.path.join(p, f))))
        if (old in keys or new in keys) and new not in told:
            out.append((n, "it is not known whether Kiwi on it has the new WireGuard key" if "unsure" in kept[n] else
                        "Kiwi on it has not fetched the new WireGuard key yet: it does when Kiwi is opened"))
    return out


def switch_waits(fleet, master, reports_dir, seen, phones, now=None):
    """[(name, why)]: whom a switch of the master's WireGuard key now would cut off from the VPN, those nobody is sure about
    included. The one place that says it, for the page, the API, the app and the command. `reports_dir`: the control node's reports,
    `seen`, `phones`: its two lists; without a control node (None) everybody with a tunnel to the master."""
    e = wireguard_under_way(fleet).get(master)
    if not e:
        return []
    now = time.time() if now is None else now
    if reports_dir is None:
        names = {os.path.basename(p)[:-len(".conf")].split("@")[0] for p in _configs(fleet)
                 if any(_peer_key(util.read_text(p), k, k) for k in (e["old"], e["new"]))}
        hosts = {h.hostname: n for n, h in fleet.hosts.items()}
        return [(n, "no control node tells it the new WireGuard key") for n in sorted(hosts.get(n, n) for n in names)]
    machines, desktops = agent_reports(fleet, reports_dir, agents_seen(seen, fleet, now), sure=True)
    return wireguard_waits(fleet, master, machines, desktops, step="switch") + phone_waits(
        fleet, phones_kept(phones, fleet, now), e["old"], e["new"], now)


def says_new(entry, report):
    """Does the master's last report say that it runs with the new key, after a switch that was cut off? Then the control node plans its
    end whoever is away. The job asks the master itself before it believes it (_runs_new)."""
    t = told(report)
    return (entry.get("put") or {}).get("to") == "new" and t["server"] == t["runs"] == entry["new"]


HAND_WAITS = 900        # seconds after which a switch by hand that was cut off is ended by the control node


def put_at(entry):
    """When the last change of this master's key was sent to it, in seconds; 0 when that is not known."""
    try:
        return datetime.datetime.fromisoformat((entry.get("put") or {}).get("at") or "").timestamp()
    except ValueError:
        return 0


def switch_unsure(entry, report, came):
    """Was a switch cut off on the new key, and has the master not said since which key it runs with (`report`: its last one, `came`: when)?
    A switch by hand asks the master itself then, and is refused by its answer (_runs_new). Once a report names another key, whoever
    would be cut off is asked about before the job, as at any other switch."""
    return (entry.get("put") or {}).get("to") == "new" and (not came or came < put_at(entry) or told(report)["runs"] is None)


def keeps_its_key(entry, report, came):
    """Did a change of this master's key not end, and may the master have the key it was sent (`report`: its last one, `came`: when)?
    The network's data and so its pieces name the other one: they would put that back on the master. Its pieces wait until the change
    ended, or until the master says that the key never arrived. Not a report that was on its way while the key was sent, nor one that
    does not say which key it has (its VPN server was just starting)."""
    from . import facts
    put, t = entry.get("put") or {}, told(report)
    # The probe begins before the report is signed. A slow probe or delivery must not age its evidence.
    made = re.search(r"^now=([0-9]{1,12})\r?$", facts.directives(report or ""), re.M)
    if made and came:
        came = min(came, int(made[1]))
    return bool(put) and (not came or came < put_at(entry) + TAKES or None in (t["runs"], t["server"])
                          or entry.get(put.get("to")) in (t["runs"], t["server"]))


def _agent_why(t, desktop):
    """Why an agent cannot say yet, or ''."""
    if desktop:
        return "" if t["agent"] >= DESK_SAYS else "its Kiwi Agent does not say yet what it has: it updates itself with its next profile"
    if t["agent"] < 2:
        return "its machine agent is older than agent 2 and cannot take its pieces: apply it once"
    if t["agent"] < SAYS:
        return "its machine agent does not say yet what it has: it gets a newer one with its next pieces"
    return ""


def ca_waits(fleet, machines, desktops, skip=(), parts=None):
    """[(name, why)]: the machines and desktops that do not trust the new CA yet, and the machines whose apps still
    wait to restart (held for the maintenance window): an app that reads the CA or the proxy's certificate only when it
    starts (Vault, Paperless, Immich, the backup client, Kanidm) has the old one until then. `parts`: {machine:
    {container: its app}} (the pieces' sums), to name them as every list does. Empty when no rotation is under way."""
    if not certs.under_way(ca_dir(fleet)):
        return []
    new = new_ca_print(fleet)
    out = []
    for kind, got in (("machine", machines), ("desktop", desktops)):
        for n in sorted(got):
            if n in skip:
                continue
            text = got[n]
            if text is None:
                out.append((n, "has not reported to the control node since it started"))
                continue
            t = desk_told(text) if kind == "desktop" else told(text)
            why = _agent_why(t, kind == "desktop")
            if why:
                out.append((n, why))
            elif new not in (t["ca"] or []):
                out.append((n, "does not trust the new CA yet"))
            elif kind == "machine" and t["held"]:
                out.append((n, _held_why(fleet, n, t["held"], (parts or {}).get(n) or {})))
    return out


def _held_why(fleet, name, held, parts):
    """"accounts restarts in its maintenance window, Sunday from 03:30": what still waits on a machine."""
    from . import pieces
    names = list(dict.fromkeys(str(parts.get(c) or re.sub(r"^k[mn]-", "", c)) for c in held))
    h = fleet.hosts.get(name)
    when = pieces.window_words(pieces.window_of(h.updates())) if h is not None else ""
    return "%s restart%s in its maintenance window%s" % (", ".join(names), "s" if len(names) == 1 else "",
                                                         ", " + when if when else "")


def wireguard_waits(fleet, master, machines, desktops, skip=(), step="finish"):
    """[(name, why)]: who the rotation of the master's WireGuard key waits for. step "switch": the machines and
    desktops with a tunnel to it that have not got the announcement (the new key). step "finish": the master and its
    standby masters that do not answer with the new key, and the machines and desktops whose tunnels still name the
    old one. Empty when the master's key is not being rotated."""
    e = wireguard_under_way(fleet).get(master)
    if not e:
        return []
    old, new = e["old"], e["new"]
    out = []
    if step == "finish":
        for n in [master] + sorted(x.name for x in fleet.hosts.values() if getattr(x, "standby_of", None) == master):
            if n in skip:
                continue
            text = machines.get(n)
            t = told(text) if text is not None else None
            what = "the master" if n == master else "its standby master"
            if n == master and e.get("put"):
                out.append((n, "the last change of its WireGuard key did not end"))
            elif t is None:
                out.append((n, "%s has not reported to the control node since it started" % what))
            elif _agent_why(t, False):
                out.append((n, _agent_why(t, False)))
            elif t["server"] == new and t["runs"] is None:
                out.append((n, "it does not say which WireGuard key its VPN server runs with"))
            elif t["server"] != new or t["runs"] != new and not (n != master and t["runs"] == "off"):     # (a standby master's does not run)
                out.append((n, "its VPN server does not answer with the new WireGuard key yet" if n == master else
                            "its VPN server (standby master of %s) does not answer with the new WireGuard key yet" % master))
    for kind, got in (("machine", machines), ("desktop", desktops)):
        for n in sorted(got):
            if n in skip or n == master or (kind == "machine" and getattr(fleet.hosts.get(n), "standby_of", None) == master):
                continue
            text = got[n]
            if text is None:
                out.append((n, "has not reported to the control node since it started"))
                continue
            t = desk_told(text) if kind == "desktop" else told(text)
            why = _agent_why(t, kind == "desktop")
            if why:
                out.append((n, why))
                continue
            keys = t["wg"] or []
            if old not in keys and new not in keys:
                continue                # no tunnel to this master
            if step == "switch" and new not in (t["next"] or []) and new not in keys:
                out.append((n, "has not got the new WireGuard key of %s yet" % master))
            elif step == "finish" and old in keys:
                out.append((n, "its tunnel to %s still names the old WireGuard key" % master))
    return out


def finish_waits(row):
    """Only an empty list says that Finish waits for nobody. A missing answer tells us nothing."""
    waits = row.get("waits") if isinstance(row, dict) else None
    if not isinstance(waits, list) or not all(isinstance(w, dict) and all(isinstance(w.get(k), str) and w[k] for k in ("name", "why"))
                                             for w in waits):
        raise KiwiError("Cannot finish. The control node could not tell who the rotation waits for.")
    return [(w["name"], w["why"]) for w in waits]


def waits_words(waits):
    """"ctl (why), desk1 (why)": who a step waits for, in a line."""
    return ", ".join("%s (%s)" % (n, why) for n, why in waits)


def plan(fleet, control_ways=(), ms=None, unknown=(), disk_waits=None):
    """[(what, state, how)]: what a computer that managed this network could read, and how
    each is replaced. `unknown`: the machines whose settings do not resolve (resolve)."""
    from . import clientagent, onion, unlock
    state = load(fleet)
    last = state.get("last") or {}
    rows = []
    pcs = unlock.pc_keys_left(fleet)
    if pcs:                 # (the servers' rotation never waits for a PC that is off: its old key is kept for it alone)
        rows.append(("Boot SSH of PCs", "the key from before: %s" % ", ".join(pcs), "the PC takes the new one by itself"))
    left = pending(fleet, state)
    if left:
        rows.append(("SSH keys of the machines", "under way: %s still on the old ones" % ", ".join(left), "rotate ssh"))
    elif fleet_keys(fleet) or sshca.exists(fleet):
        rows.append(("SSH keys of the machines", "rotated %s" % timeline.said_at(last["ssh"], "%Y-%m-%d") if last.get("ssh")
                     else "never rotated", "rotate ssh"))
    if fleet_keys(fleet):
        rows.append(("The network's SSH key on machines outside the network", "not reached by rotate ssh",
                     "by hand: the new %s into their authorized_keys" % ", ".join(k + ".pub" for k in fleet_keys(fleet))))
    for k in other_keys(fleet):
        rows.append(("SSH key %s" % (k if not config.is_ssh_key(k) else " ".join(k.split()[2:]) or k.split()[1][-12:]),
                     "an SSH key of yours", "by hand: change admin.ssh_keys, then apply"))
    from . import controlsync
    if "control" in control_ways and not controlsync.by_accounts(os.path.dirname(os.path.abspath(fleet.path))):
        rows.append(("The network password", "", "on the page: Controllers, Change password"))
    if ms is not None and fleet.has_seed():
        gen = generated(fleet, ms)
        waits = seed_pending(fleet, state)
        follow = sorted({"%s.%s" % (m, x.key) for _h, m, x in gen if getattr(x, "rotate", "")})
        when = ("under way: %s still on the old ones" % ", ".join(waits) if waits
                else "rotated %s" % timeline.said_at(last["seed"], "%Y-%m-%d") if last.get("seed") else "never rotated")
        if follow:
            rows.append(("Service secrets (%d kinds)" % len(follow), when, "rotate seed"))
        left = lacking_words(lacking(fleet, ms, unknown))
        if left:
            rows.append(("Service secrets from before the rotation", ", ".join(left), "rotate seed --again"))
        off = left_behind(fleet, ms, unknown, disks=False)
        if off:
            rows.append(("Passwords that no rotation reaches", ", ".join(off),
                         "Switch the app on and run rotate seed --again."))
        desks = seed_desktops(fleet.pins(), clientagent.names(fleet))
        if desks:
            rows.append(("LUKS passwords of the desktops", "from before the rotation: %s" % ", ".join(desks),
                         ""))
        if disk_waits is None:
            disk_waits = clientagent.disk_waits(fleet, os.environ.get("KIWI_AGENT_REPORTS"))
        rows.extend(("%s (LUKS password)" % name, why, "") for name, why in disk_waits.items())
        folder = os.environ.get("KIWI_AGENT_REPORTS")
        rows.extend(("%s (Tang key)" % name, why, "") for name, why in clientagent.tang_waits(
            fleet, clientagent.rows(folder, clientagent.names(fleet)) if folder else []).items())
        if any(config.mounts_of(h.cfg) for h in fleet.hosts.values()):
            rows.append(("LUKS keys of the machines' data disks", "kept as they are", "not built yet"))
        if any(onion.services_raw(h) for h in fleet.hosts.values()):
            rows.append(("Onion addresses and client keys", "kept as they are", "onion <network> SERVICE.MACHINE --new-address"))
        admin, rest = kept(fleet, ms)
        data = [x for x in rest if x in ENCRYPTS]
        rest = [x for x in rest if x not in data]
        if admin:
            rows.append(("Admin logins of the apps (%d)" % len(admin), "kept as they are",
                         "yours: change the password in the app itself (%s)" % ", ".join(admin)))
        if data:
            rows.append(("Keys that encrypt an app's data or backups (%d)" % len(data), "kept as they are",
                         "a new one could not read what is there: %s" % ", ".join(data)))
        if rest:
            rows.append(("Other generated secrets (%d kinds)" % len(rest), "kept as they are",
                         "not built yet: %s" % ", ".join(rest)))
    else:
        rows.append(("Generated passwords (databases, admin logins)", "", "rotate seed"))
    rows.append(("LUKS passwords of the machines and desktops", "", "rotate luks <name>, or New LUKS password on its page"))
    from . import machinekey
    waits = machinekey.pending(fleet, state)
    if waits or any(machinekey.tunnels(fleet, h) for h in fleet.hosts.values()):
        rows.append(("WireGuard keys of the machines", "under way: %s still on the old ones" % ", ".join(waits) if waits else
                     "rotated %s" % timeline.said_at(last["machine-key"], "%Y-%m-%d") if last.get("machine-key") else "never rotated", "rotate machine-key"))
    wg = wireguard_under_way(fleet, state)
    for m in sorted(x.name for x in fleet.hosts.values()
                    if "vpn-server" in (x.modules or []) and not getattr(x, "standby_of", None)):
        e = wg.get(m)
        when = ("switched %s, still announced" % timeline.said_at(e["switched"]) if e and e.get("switched") else
                "announced %s, not switched" % timeline.said_at(e["begun"]) if e else
                "rotated %s" % timeline.said_at(last["wireguard:" + m], "%Y-%m-%d") if last.get("wireguard:" + m) else "never rotated")
        rows.append(("The WireGuard key of the master %s" % m, when, "rotate wireguard %s" % m))
    from . import unlock as unlockmod

    def resolved(h):            # (done before; a machine whose settings do not resolve yet serves nothing)
        if "tang" in (h.modules or []) and "tang" not in (h.module_settings or {}):
            raise KiwiError("%s: its settings do not resolve yet" % h.name)
    try:
        served = sorted(r for r, (srv, _p) in unlockmod.ring_servers(fleet, resolved).items()
                        if not isinstance(srv, unlockmod.OperatorRing))
    except KiwiError:
        served = []
    named = {str(r) for h in fleet.hosts.values() for r in (h.cfg.get("unlock") or {}).get("rings") or []}
    for r in sorted(set(served) | (named - {"operator"})):
        waits = ring_pending(fleet, r, state)
        when = ("under way: %s still on the old keys" % ", ".join(waits) if waits or (state.get("rings") or {}).get(r)
                else "rotated %s" % timeline.said_at(last["ring:" + r], "%Y-%m-%d") if last.get("ring:" + r) else "never rotated")
        rows.append(("The Tang keys of the Tang server %s" % r, when, "rotate ring %s" % r))
    c = ca_state(fleet, state)
    rows.append(("The network's CA certificate%s" % (" (%s)" % c["kind"] if c["kind"] else ""),
                 "under way since %s: both trusted" % timeline.said_at(c["begun"] or "?") if c["under_way"] else
                 "rotated %s" % timeline.said_at(c["last"], "%Y-%m-%d") if c["last"] else "never rotated",
                 "rotate ca --finish" if c["under_way"] else "rotate ca"))
    for p in providers.PROVIDERS.values():
        if os.path.isfile(fleet.resolve_path(p.token_file())):
            rows.append(("The hosting provider's API token", "kept outside", "by hand, at the hosting provider"))
    return rows
