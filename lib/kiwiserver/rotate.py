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
import copy
import datetime
import json
import os
import re
import shlex
import subprocess
import time

from . import certs, config, remote, seedline, sshca, timeline, util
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
for f in "$H/.ssh/authorized_keys" "$H"/.ssh/authorized_keys.d/*; do
    [ -f "$f" ] || continue
    grep -qF -- "$old" "$f" || continue
    grep -vF -- "$old" "$f" > "$f.kiwi" || true
    cat "$f.kiwi" > "$f"
    rm -f "$f.kiwi"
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
        remote.run(tgt, _script(_DROP, user, old), runner=runner)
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
    kept (secrets/pins.json): each takes the new ones while it is on, nobody has to do anything (docs/design/rotate-seed.md)."""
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


def set_aside(fleet, ms, host):
    """A machine leaves the network: its databases' passwords, its data disks' keys and its onion services' keys, the ones it
    has now and the ones noted before, under removed/ with the date. How many."""
    if not fleet.has_seed() and not fleet.pins():
        return 0
    own = (host.hostname + "/", "onion/%s/" % host.name)        # (its onion services' addresses and client keys: by its name)
    of = lambda pins, mark="": [k for k in pins if k.startswith(tuple(mark + o for o in own))]     # noqa: E731
    have = {k: v for k, v in (_kept_of(fleet, ms, [host]) if fleet.has_seed() else {}).items() if k.startswith(own)}

    def aside(pins):
        for k in of(pins, GIVEN):
            have.setdefault(k[len(GIVEN):], pins.pop(k))
        for k in of(pins) + of(pins, TRIED):
            have[k] = pins.pop(k)
        for k in of(pins, THEIRS) + of(pins, seedline.HAD) + [seedline.NOTED + host.hostname]:
            pins.pop(k, None)
        for k in of(pins, config.MOVED):
            have.setdefault(k[len(config.MOVED):], pins.pop(k))
        for k, v in have.items():
            config.pin_aside(pins, k, v)
    fleet.change_pins(aside)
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
                pins[".luks/desktop/%s" % name] = str(clientagent.disk_step(fleet, name) + 1)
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


def left_behind(fleet, ms, unknown=()):
    """[name (why)]: what still opens with a value from before a new seed and that no rotation reaches now: the database of an
    app that is switched off (its password is changed while it runs), and the disk of a desktop whose person keeps the LUKS
    password, when it had the network's. A machine whose settings are not worked out is left out (`unknown`, see resolve)."""
    from . import clientagent
    pins, out = fleet.pins(), []
    is_old = _from_before(fleet, pins)
    for h in [h for h in fleet.hosts.values() if h.role_settings and h.name not in unknown]:
        for host, module, key in [k.split("/") for k in sorted(pins) if k.count("/") == 2 and k.startswith(h.hostname + "/")]:
            if module in ms.modules and module not in h.modules \
                    and any(s.key == key and getattr(s, "rotate", "") == "exec" for s in ms.get(module).settings) \
                    and is_old(module, key, pins["%s/%s/%s" % (host, module, key)]):
                out.append("%s %s (switched off)" % (h.name, module))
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


def seed_kept_words(fleet, ms):
    """What is left when every machine runs with a new seed, said once at the end: [line]."""
    from . import clientagent, onion
    out = []
    desks = seed_desktops(fleet.pins(), clientagent.names(fleet))
    if desks:
        out.append("the desktops take their new LUKS passwords while they are on: %s" % ", ".join(desks))
    own = {h.hostname: h.name for h in fleet.hosts.values()}
    own = ["%s %s.%s" % (own[k[1]], k[2], k[3]) for k in (x.split("/") for x in sorted(fleet.pins()) if x.startswith(THEIRS)) if k[1] in own]
    if own:
        out.append("another one than any the network had, look in the app: %s" % ", ".join(own))
    old = left_behind(fleet, ms)
    if old:
        out.append("still opens with the password from before: %s. An app: switch it on, then rotate seed --again. A desktop: its "
                   "person keeps the LUKS password now, and the network's old one may still open its disk" % ", ".join(old))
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
    for r in rings:
        unlockmod.retire(servers[r][0], r, keys)
    say("%s: a new Tang key of its own on %s; the key before is gone" % (host.name, ", ".join(sorted({servers[r][0].name for r in rings}))))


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
    if finish and waits and certs.under_way(d):
        raise KiwiError("not finished: it waits for %s. Finishing now would cut them off" % waits_words(waits))
    if undo:
        state["ca"] = None              # (first: the CA's files alone say that one is under way)
        _save(fleet, state)
        labels = certs.undo_rotation(d)
        say("the old CA signs again and is the only one trusted; %d certificates of the machines issued again by it" % len(labels))
        return labels
    if finish:
        if certs.under_way(d) or not state.get("ca"):       # (else a finish was cut off before its note)
            certs.finish_rotation(d)
        _finished(state, "ca", (state.get("ca") or {}).get("begun"))
        state["ca"] = None
        _save(fleet, state)
        say("the old CA is gone: only the new one is trusted from the next pieces, profiles and syncs on. A phone or a "
            "computer where kiwiCA.pem was imported by hand needs the new one")
        return []
    if certs.under_way(d):
        say("a rotation of the CA is under way since %s: both CAs are trusted. Finish it (--finish) once every machine, "
            "desktop and linked network has the new one; --undo goes back" % timeline.said_at((state.get("ca") or {}).get("begun") or "?"))
        return []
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


def _wg_copy(fleet, master):
    return fleet.resolve_path("secrets/wg-easy/%s.json" % master)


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
        ca = {"under_way": certs.under_way(d), "begun": (state.get("ca") or {}).get("begun"),
              "kind": (state.get("ca") or {}).get("kind"), "last": last.get("ca")}
    wg_dir = fleet.resolve_path("secrets/wg-easy")
    masters = []
    for f in sorted(os.listdir(wg_dir)) if os.path.isdir(wg_dir) else []:
        if f.endswith(".json") and not f.startswith("."):
            m = f[:-len(".json")]
            e = (state.get("wireguard") or {}).get(m) or {}
            masters.append({"name": m, "begun": e.get("begun"), "switched": e.get("switched"), "last": last.get("wireguard:" + m),
                            "cut_off": bool(e.get("put"))})
    from . import machinekey
    return {"pending": pending(fleet, state), "last": last.get("ssh"), "seed_pending": seed_pending(fleet, state),
            "machine_pending": machinekey.pending(fleet, state), "machine_last": last.get("machine-key"),
            "seed_last": last.get("seed"), "seed_desktops": seed_desktops(fleet.pins(), clientagent.names(fleet)),
            "seed_left": lacking_words(lacking(fleet, ms, unknown)) if ms is not None else [],
            "seed_off": left_behind(fleet, ms, unknown) if ms is not None else [],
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


def plain_devices(fleet, key):
    """The devices with a plain WireGuard config naming this master's key: no agent follows for them, each needs
    its new WireGuard config. Machines and desktops are left out: their agents follow."""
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
        if name in desktops or name in out:
            continue
        if _peer_key(util.read_text(os.path.join(p, f)), key, key) is not None:
            out.append(name)
    return out


ASK_EVERY = 5           # seconds between two tries of a master that does not answer
UNREAD_FOR = 300        # seconds a master is asked for its key again: a computer that reaches it through the VPN is out until its tunnel follows

# the key the master's running VPN server has, and whether the file it starts from (@FILE@) names @WANT@ too: either can have the
# other key (a file that was put there and not loaded, one that could not be written). "off" only when the container is known not to run
# (the file whole: its private key is in it too, and wg-easy's ends as it should. One that was cut off starts no VPN server)
_KEY_SH = """w=@WANT@
f=@FILE@
[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
rt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server n=0
while :; do
  got=$("$rt" exec "$c" wg show wg0 public-key 2>&1) || got="- $got"
  n=$((n + 1))
  [ "$got" != "$w" ] && [ "$n" -lt @TRIES@ ] || break
  sleep 2
done
case "$got" in "- "*) names=$("$rt" ps --format '{{.Names}}' 2>/dev/null) || names=$c
  printf '%s\\n' "$names" | grep -qxF "$c" || got=off;; esac
saved() {
  case "$f" in
    *.conf) grep -qxF -- "# PublicKey = $w" "$f" && grep -qxE 'PrivateKey = [A-Za-z0-9+/]{43}=' "$f" ;;
    *) all=$(tr -d ' \\t\\r\\n' < "$f") && case "$all" in *'}') ;; *) false ;; esac &&
       printf '%s' "$all" | grep -qF -- '"publicKey":"'"$w"'"' && printf '%s' "$all" | grep -qE '"privateKey":"[A-Za-z0-9+/]{43}="' ;;
  esac
}
if saved 2>/dev/null; then echo "saved yes"; else echo "saved no"; fi
echo "key $got"
"""


class Answer:
    """What a master says of its WireGuard key: `key`, the public key its running VPN server has or ""; `saved`, whether the file it
    starts from names the key it was asked for; `off`, its VPN server is known not to run; `why`, why there is no `key`; `there`:
    the machine itself answered."""

    def __init__(self, key="", saved=False, off=False, why="", there=True):
        self.key, self.saved, self.off, self.why, self.there = key, saved, off, why, there

    def has(self, public):
        """It runs with this key (the one it was asked for), and starts with it again."""
        return self.key == public and self.saved


def _key_of(h, tgt, want, runner, tries=20, reach=None):
    """The Answer of h, asked every two seconds until its running VPN server has the key `want`, `tries` times. `reach`: a
    connection that ends is made again, for UNREAD_FOR (a key that changes cuts one through the VPN)."""
    from . import backup as backupmod, wgplain
    f = wgplain._conf_on(h) if wgplain.plain(h) else backupmod._wireguard_file(h)
    script = _KEY_SH.replace("@WANT@", shlex.quote(want)).replace("@TRIES@", str(tries)).replace("@FILE@", shlex.quote(f))
    end, again, most = time.monotonic() + UNREAD_FOR, False, 2 * tries + 60
    while True:
        try:
            out = (remote.run(tgt, script, runner=runner, timeout=most, strict=again) or b"").decode(errors="replace")
            got = re.search(r"(?m)^key (.*)$", out)
            text, saved = got.group(1).strip() if got else "", bool(re.search(r"(?m)^saved yes$", out))
            if re.fullmatch(r"[A-Za-z0-9+/]{43}=", text):
                return Answer(text, saved)
            if text == "off":
                return Answer(saved=saved, off=True, why="its VPN server does not run")
            return Answer(saved=saved, why="its VPN server gave no key: %s" % (text.removeprefix("-").strip()[:160] or "no answer"))
        except KiwiError as e:
            why = str(e)
        while True:                     # (to where it is reached now; no way there is asked for again too, until the time is over)
            if reach is None or time.monotonic() >= end:
                return Answer(why=why, there=False)
            time.sleep(ASK_EVERY)
            try:
                tgt, again = reach(h), True
                break
            except KiwiError as e:
                why = str(e)
        most = max(10, min(most, int(end - time.monotonic())))


def _master_takes(h, tgt, reach, new, was, runner):
    """The master's VPN server from the key `was` to `new` (each its private and public half), and asked whether it runs with it
    and starts with it again: its state (_master_put). When not, or when it cannot be asked, `was` is put back and asked for the
    same way, and a NotTaken says what it answered with. Nothing in the network's data changes here."""
    def also(why):                      # what ended the connection while the key was put there, where `why` does not say it already
        return "; %s" % lost[0] if lost and str(lost[0]) not in why else ""
    lost = []
    st = _master_put(h, tgt, new[0], new[1], runner, lost)
    got = _key_of(h, tgt, new[1], runner, reach=reach)
    if got.has(new[1]):
        return st
    says = ("runs with it, but the file it starts from does not name it" if got.key == new[1] else
            "still answers with the one it had" if got.key == was[1] else "answers with another one, %s" % got.key if got.key else
            "does not say which WireGuard key it has (%s)" % got.why) + also(got.why)
    if not was[0]:
        raise NotTaken(says, "the key it had is not in the network data")
    st, lost = None, []
    try:
        tgt = reach(h)
        st = _master_put(h, tgt, was[0], was[1], runner, lost)
        got = _key_of(h, tgt, was[1], runner, reach=reach)
    except KiwiError as e:
        got = Answer(why=str(e), there=False)
    why = got.why or ("the file it starts from does not name it" if got.key == was[1] else "it answers with %s" % got.key)
    raise NotTaken(says, "" if st and got.has(was[1]) else why + also(why), st)


class NotTaken(KiwiError):
    """A master whose VPN server did not take a WireGuard key: `says`, what it answers with; `unsure`, why the key it had
    is not known to be on it again ("": it is, running and in its file); `state`: its VPN server's state with that key."""

    def __init__(self, says, unsure="", state=None):
        super().__init__(says)
        self.says, self.unsure, self.state = says, unsure, state


def _standby_answers(x, tgt, public, runner):
    """A KiwiError when the standby master's VPN server does not have its master's key, or cannot be asked. One that is known not
    to run takes the key from its file at its start."""
    got = _key_of(x, tgt, public, runner, tries=5)
    if got.key and got.key != public:
        raise KiwiError("its VPN server answers with another WireGuard key")
    if not got.key and not got.off:
        raise KiwiError("it does not say which WireGuard key it has (%s)" % got.why)
    if not got.saved:
        raise KiwiError("the file its VPN server starts from does not name the WireGuard key")


def _move_key(fleet, state, entry, h, to, reach, say, runner, keep):
    """The master from one of its rotation's two keys to the other (`to` "new": the switch, "old": the way back, or a cancel of a
    switch that was cut off), then all that
    follows it. entry["put"] stands, on the disk too (`keep`), from before the master is touched until everything names one key:
    while it does, it is not known which key the master has, and nothing is forgotten or finished. The master is asked first, so
    that nothing changes on one that cannot say its key; but one that was cut off in the middle (`put` stands already) is given the
    key whatever its VPN server says, and started with it: it can be stopped, or have neither key, and there is no other way out.
    How many configs name the key now."""
    from . import wgeasy
    frm, copy = "old" if to == "new" else "new", _wg_copy(fleet, h.name)
    server = json.loads(util.read_text(copy))["server"] if os.path.isfile(copy) else {}
    files = {"new": _wg_key(fleet, h.name, "next"), "old": _wg_key(fleet, h.name, "old")}

    def private(which):                 # its private half: the network data's, else the rotation's own copy of it
        got = server.get("privateKey") if server.get("publicKey") == entry[which] else \
            util.read_text(files[which]).strip() if os.path.isfile(files[which]) else ""
        return got if got and wgeasy.public_key(got) == entry[which] else ""
    no = "%s %s, nothing changed: " % (h.name, "is not switched" if to == "new" else "does not go back")
    if not private(to):
        raise KiwiError(no + "its %s WireGuard key is not in the network data" % to)
    tgt = reach(h)
    got = _key_of(h, tgt, entry[frm], runner, tries=1)
    again = entry.get("put")            # one that was cut off: the master, and what follows it, may have either key
    left = again and got.there
    if not got.key and not left:        # (one that cannot say its key cannot say later that it took the other)
        raise KiwiError(no + "it does not say which WireGuard key it has (%s)" % got.why)
    if got.key not in (entry["old"], entry["new"]) and not left:
        raise KiwiError(no + "it answers with a WireGuard key the network does not know, %s" % got.key)
    if not private(frm) and got.key != entry[to] and not left:
        raise KiwiError(no + "the WireGuard key it has is not in the network data, so it could not be put back")
    keys = {which: (private(which), entry[which]) for which in ("old", "new")}
    if to == "new" and keys["old"][0]:  # for the way back (--back)
        util.write_text(files["old"], keys["old"][0] + "\n", 0o600)
    entry["put"] = again or time.strftime("%Y-%m-%dT%H:%M:%S%z")
    _save(fleet, state)
    try:
        if keep:
            keep()                      # (the control node and its spare have the mark now, and this copy what they had)
            now = wireguard_under_way(fleet).get(h.name) or {}
            if (_began(now), now.get("switched")) != (_began(entry), entry.get("switched")):
                raise KiwiError(no + "another controller went on with the rotation of its WireGuard key meanwhile")
        st = _master_takes(h, tgt, reach, keys[to], keys[frm], runner)
    except KiwiError as e:
        # (the key it is known to have again is the one the notes say: no mark. A cancel that failed leaves the new one there, which no
        # note says: the mark stays, and Switch now or Cancel goes on)
        back = isinstance(e, NotTaken) and not e.unsure and frm == ("new" if entry.get("switched") else "old")
        if back and again:
            _follow_key(fleet, h, e.state, entry[to], keys[frm], reach, say, runner)
        if back or not again and not isinstance(e, NotTaken):       # (any other error came before the master was touched)
            entry.pop("put")
            _save(fleet, state)
        if not isinstance(e, NotTaken):
            raise
        e.configs = "" if again else "No WireGuard config changed, and "
        raise
    return _follow_key(fleet, h, st, entry[frm], keys[to], reach, say, runner)


def _follow_key(fleet, h, st, frm, key, reach, say, runner):
    """What follows a master that has the WireGuard key `key` (its private and public half) instead of `frm`: the network data's
    copy of its VPN server (`st`: its state), its standby masters, and every config the network keeps. The same again changes
    nothing. How many configs changed."""
    from . import backup as backupmod, wgplain
    standbys = [x for x in fleet.hosts.values() if getattr(x, "standby_of", None) == h.name]
    if wgplain.plain(h):
        peers = wgplain.Peers(fleet, h)         # (as they are now: a device can have been added while the master was asked)
        peers.set_server_key(key[0])
        if peers.state["clients"] != st["clients"]:
            try:
                wgplain.push(h, reach(h), runner)
            except KiwiError as e:
                say("%s gets the devices added meanwhile with its next update: %s" % (h.name, e))
    else:
        util.write_text(_wg_copy(fleet, h.name), json.dumps(st, indent=2) + "\n", 0o600)      # (a RAM master gets it back from here)
        if any(wgplain.plain(x) for x in standbys):
            wgplain.write_confs(fleet, h, st)
    for x in standbys:                          # the same key answers on each standby master
        try:
            there = reach(x)
            if wgplain.plain(x):
                wgplain.push(x, there, runner)
            else:
                backupmod.put_back_wireguard(x, there, runner)
            _standby_answers(x, there, key[1], runner)
            say("%s (its standby master) has the same WireGuard key" % x.name)
        except KiwiError as e:
            say("%s (its standby master) waits: %s. Apply it when it is reachable" % (x.name, e))
    return len(_rekey_configs(fleet, frm, key[1]))


def not_fetched(master, waits, app=False):
    """The refusal of a switch by hand while somebody has not got the master's new WireGuard key (wireguard_waits, step "switch",
    and the phones: switch_waits): NamedError "switch-waits", `waits` its [(name, why)]. `app`: the page says it."""
    from . import facts
    who, names, have = waits_words(waits), facts.listed([n for n, _w in waits], 120), "has" if len(waits) == 1 else "have"
    page = ("%s is not switched: %s %s not fetched its new WireGuard key yet. Switching now cuts them off from the VPN until they have it"
            % (master, names, have))
    e = util.NamedError("switch-waits", "%s" % page) if app else util.Worded(
        "%s is not switched: the switch waits for %s. Switching now cuts them off from the VPN until they have the new WireGuard key: "
        "--anyway does it all the same" % (master, who), "%s" % page, name="switch-waits")
    e.waits = list(waits)
    return e


def mark_of(begun):
    """When a rotation was begun as digits: which one a person was asked about (anyway_of)."""
    return re.sub(r"[^0-9]", "", str(begun or ""))


def anyway_of(names, begun=""):
    """What `--anyway=` and `switch-anyway:` carry: whom the question named (None: it said that this is not known), and of which
    rotation: "NAME,NAME@BEGUN", "*@BEGUN"."""
    return ("*" if names is None else ",".join(names)) + ("@" + mark_of(begun) if mark_of(begun) else "")


def _may_cut_off(master, entry, behind, anyway):
    """A switch cuts off nobody that a person has not confirmed, by who is behind now: `behind(begun)` says who (switch_waits of the
    rotation that began then), or that this is not known. `anyway`: None, nothing was confirmed; else as anyway_of, "" and "*":
    whoever it is."""
    names, _at, mark = (anyway or "").partition("@")
    if mark and mark != mark_of(entry.get("begun")):
        raise KiwiError("%s is not switched: another new WireGuard key of it was announced since it was asked about" % master)
    if anyway is not None and names in ("", "*"):
        return
    waits = behind(entry.get("begun"))
    if any(n not in names.split(",") for n, _why in waits):
        raise not_fetched(master, waits)


def not_known(master, why):
    """The refusal of a switch by hand when it cannot be said who has fetched the master's new WireGuard key."""
    page = "%s is not switched: it is not known who has fetched its new WireGuard key (%s). Whoever has not is cut off from the VPN " \
           "until they have it" % (master, why)
    return util.Worded("%s: --anyway switches all the same" % page, "%s" % page)


# the master's VPN server started (@HOW@ start: nothing where it runs) or started again (restart), also one that does not run
_START_SH = """[ -f /etc/kiwi-server/stack.env ] && . /etc/kiwi-server/stack.env
rt=${STACK_RUNTIME:-podman} c=${STACK_PREFIX:-km}-vpn-server
systemctl reset-failed "$c.service" 2>/dev/null
systemctl @HOW@ "$c.service" 2>/dev/null || "$rt" @HOW@ "$c" >/dev/null 2>&1 || true
"""


def _master_put(h, tgt, private, public, runner, lost=None):
    """The master's VPN server with this server key; wg-easy starts again with it (its tunnels stop for a few seconds), and one that
    does not run is started. Its state
    with that key is returned; the network's data stays as it is until the master is known to have it (_follow_key). `lost`: a list that gets the error of a
    connection that ended meanwhile (one through the VPN does, with the key): the master has to be asked then."""
    import json
    from . import backup as backupmod, wgplain
    if wgplain.plain(h):            # plain WireGuard: the peers of the network's data, loaded there without a restart (wg syncconf)
        st = wgplain.Peers(h.fleet, h).state
        st["server"]["privateKey"], st["server"]["publicKey"] = private, public
        try:
            wgplain.push(h, tgt, runner, state=st)
            remote.run(tgt, _START_SH.replace("@HOW@", "start"), runner=runner)
        except KiwiError as e:
            if lost is None:
                raise
            lost.append(e)
        return st
    st = backupmod.wireguard_state(h, tgt, runner)
    st["server"]["privateKey"], st["server"]["publicKey"] = private, public
    f = shlex.quote(backupmod._wireguard_file(h))
    data = (json.dumps(st, indent=2) + "\n").encode()
    script = ('umask 077\ncat > %s.new && [ "$(wc -c < %s.new)" -eq %d ] && { chmod --reference=%s %s.new 2>/dev/null || chmod 600 %s.new; } && mv %s.new %s || exit 1\n'
              % (f, f, len(data), f, f, f, f, f) + _START_SH.replace("@HOW@", "restart") + "echo given")
    try:
        out = remote.run(tgt, script, data, runner=runner)
        if b"given" not in out:
            raise KiwiError("%s: its VPN server did not take the new WireGuard key" % h.name)
    except KiwiError as e:
        if lost is None:
            raise
        lost.append(e)
    return st


def wireguard(fleet, master, reach=None, switch=False, finish=False, back=False, cancel=False, why="",
              say=util.say, runner=subprocess.run, waits=(), window="", keep=None, behind=None, anyway=None):
    """A master's WireGuard key rotated in three steps: begun (the new key made and announced: every machine's
    pieces and every desktop's profile name it beside the old one), switch (the master's VPN server and its
    standby masters take it; every config the network keeps names it; machines and desktops whose tunnel to it
    stays silent take it themselves), finish (the announcement goes). `back`: after the switch, the old key on the
    master again; `cancel`: before it, the new key forgotten. Returns the devices that need a new WireGuard config.
    Announced, the control node switches it in the master's maintenance window (`window`, as a person reads it)
    once every machine and desktop with a tunnel to it has the new key; the switch is at once with `switch`.
    `waits`: who a finish waits for (wireguard_waits): refused while there is one. `keep()`: the secret store onto the disk, and to
    the control node, before the master is touched: a power cut leaves what a cancel and a finish need to know, there too.
    `behind(begun)`: who a switch would cut off now, asked under this rotation's lock; `anyway`: whom a person confirmed
    (_may_cut_off). Without `behind` nobody is asked: a network without a control node."""
    if master not in fleet.hosts:
        raise KiwiError("%s is not a master of this network with a VPN server" % master)
    with _one(fleet, "wireguard:" + master):
        return _wireguard(fleet, master, reach, switch, finish, back, cancel, why, say, runner, waits, window, keep, behind, anyway)


def _wireguard(fleet, master, reach, switch, finish, back, cancel, why, say, runner, waits, window, keep, behind, anyway):
    from . import wgeasy
    h = fleet.hosts.get(master)
    if h is None or getattr(h, "standby_of", None) or "vpn-server" not in (h.modules or []):
        raise KiwiError("%s is not a master of this network with a VPN server" % master)
    state = load(fleet)
    rot = state.setdefault("wireguard", {})
    entry = rot.get(master)
    reach = reach or remote.reach

    def stamp():
        return time.strftime("%Y-%m-%dT%H:%M:%S%z")

    if cancel:
        if not entry:
            raise KiwiError("no rotation of %s's WireGuard key is under way" % master)
        if entry.get("switched"):
            raise KiwiError("%s has its new WireGuard key already: --back puts the old one on it again" % master)
        if entry.get("put"):            # a switch that did not end: the master may have the new key, so it gets the old one first
            try:
                _move_key(fleet, state, entry, h, "old", reach, say, runner, keep)
            except NotTaken as e:
                says = "the new WireGuard key of %s is not forgotten: it did not take its old one again, it %s. %s" % (master, e.says, (
                    "its new one could not be put back on it (%s)" % e.unsure) if e.unsure else "its new one is on it")
                raise util.Worded("%s: cancel again (--cancel) or switch it (--switch)" % says, "%s: Cancel tries again, Switch now keeps the new one" % says)
            say("%s answers with its old WireGuard key" % master)
        rot[master] = None
        _save(fleet, state)
        for p in (_wg_key(fleet, master, "next"), _wg_key(fleet, master, "old")):
            if os.path.isfile(p):
                os.remove(p)
        say("the new WireGuard key of %s is forgotten: the machines and desktops drop it with their next pieces and profile" % master)
        return []
    if back:
        if not entry or not entry.get("switched"):
            raise KiwiError("%s has not taken a new WireGuard key: nothing to go back from" % master)
        try:
            changed = _move_key(fleet, state, entry, h, "old", reach, say, runner, keep)
        except NotTaken as e:
            says = "%s did not take its old WireGuard key: it %s. %s" % (master, e.says, e.configs)
            says += ("its new one could not be put back on it (%s)" % e.unsure) if e.unsure else "its new one stays in use"
            raise util.Worded("%s: go back again (--back)" % says, "%s: Use old key tries again" % says)
        entry["switched"] = None
        entry.pop("put")
        entry["switch"] = "hand"        # (the control node does not switch again by itself: a person went back)
        _save(fleet, state)
        say("%s has its old WireGuard key again; %d configs name it again. Machines and desktops that took the new one "
            "go back by themselves the same way" % (master, changed))
        return plain_devices(fleet, entry["old"])
    if (finish or switch) and entry and entry.get("switched") and entry.get("put"):
        raise util.Worded("putting the old WireGuard key back on %s did not end, and it may have either key: go back again first (--back)" % master,
                          "putting the old WireGuard key back on %s did not end, and it may have either key: Use old key again first" % master)
    if finish:
        if not entry or not entry.get("switched"):
            raise KiwiError("%s has not taken its new WireGuard key yet: switch first (--switch)" % master)
        if waits:
            raise KiwiError("not finished: it waits for %s. Finishing now would cut them off" % waits_words(waits))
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
        if entry.get("switched"):
            say("%s has its new WireGuard key since %s" % (master, timeline.said_at(entry["switched"])))
            return plain_devices(fleet, entry["new"])
        if behind is not None:
            _may_cut_off(master, entry, behind, anyway)
        try:
            changed = _move_key(fleet, state, entry, h, "new", reach, say, runner, keep)
        except NotTaken as e:
            says = "%s did not take its new WireGuard key: it %s. %s" % (master, e.says, e.configs)
            if e.unsure:
                says += "its old one could not be put back on it (%s)" % e.unsure
                raise util.Worded("%s: switch it again once it answers (--switch), or cancel (--cancel)" % says,
                                  "%s: Switch now again once it answers, or Cancel" % says)
            says += "its old one stays in use"
            raise util.Worded("%s: switch it again (--switch) or forget the new one (--cancel)" % says,
                              "%s: Switch now tries again, Cancel forgets the new one" % says)
        devices = plain_devices(fleet, entry["new"])
        entry["switched"] = stamp()
        entry.pop("put")
        _save(fleet, state)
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
        return plain_devices(fleet, entry["new"] if entry.get("switched") else entry["old"])
    from . import machinekey
    both = machinekey.on_master(state, master)
    if both:
        raise KiwiError("%s get%s a new WireGuard key on %s: finish that first"
                        % (", ".join(both), "s" if len(both) == 1 else "", master))
    copy = _wg_copy(fleet, master)
    if not os.path.isfile(copy):
        raise KiwiError("%s: its VPN server's state is not in the network data yet (secrets/wg-easy/%s.json): apply it once"
                        % (master, master))
    old = json.loads(util.read_text(copy))["server"]["publicKey"]
    address = str((h.module_settings.get("vpn-server") or {}).get("server_ip") or "")
    if not address:
        raise KiwiError("%s: its VPN address (vpn-server.server_ip) is not known" % master)
    private = new_private_key()
    util.write_text(_wg_key(fleet, master, "next"), private + "\n", 0o600)
    rot[master] = {"address": address, "old": old, "new": wgeasy.public_key(private), "begun": stamp(), "switched": None,
                   "why": why, "switch": "window"}
    _save(fleet, state)
    devices = plain_devices(fleet, old)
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
    None, next: [new keys announced to it] or None, server: its VPN server's key or None}. None: not said."""
    out = {"agent": 0, "ca": None, "wg": None, "next": None, "server": None, "held": []}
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
            out["server"] = parts[2] if len(parts) > 2 else ""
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


def _known(path, kind, what):
    """The JSON file `path` of the control node ("" or a missing one: an empty `kind`, nothing was kept yet). One that cannot be
    read is a KiwiError: what it says is not known, not nothing."""
    try:
        got = json.loads(util.read_text(path)) if path else kind()
    except FileNotFoundError:
        return kind()
    except (OSError, ValueError):
        got = None
    if not isinstance(got, kind):
        raise KiwiError("the list of %s cannot be read" % what)
    return got


def switch_waits(fleet, master, reports_dir, seen, phones, now=None):
    """[(name, why)]: who has not fetched the master's announced WireGuard key: the machines, desktops and Kiwi phones a switch now
    would cut off. The one place that decides it, for the control page, its API and the command line. `reports_dir`: the control
    node's reports; `seen`, `phones`: its files of who reported once and of the phones Kiwi carries. A KiwiError when that cannot
    be known: never an empty list then."""
    e = wireguard_under_way(fleet).get(master)
    if not e or e.get("switched"):
        return []
    machines, desktops = agent_reports(fleet, reports_dir, _known(seen, list, "the machines that have reported"), sure=True)
    told = kiwi_phones(_known(phones, dict, "the phones Kiwi carries"), time.time() if now is None else now)
    return wireguard_waits(fleet, master, machines, desktops, step="switch") + phone_waits(fleet, told, e["old"], e["new"])


PHONE_DAYS = 30         # a phone not seen for longer no longer holds a switch back (Kiwi gone from it)


def kiwi_phones(kept, now):
    """{name: [the new keys it was told]}: the phones of the control node's file (Control.note_phone) seen within PHONE_DAYS."""
    return {n: list(e.get("told") or []) for n, e in kept.items()
            if isinstance(e, dict) and now - (e.get("seen") or 0) < PHONE_DAYS * 86400}


def phone_waits(fleet, phones, old, new):
    """[(name, why)]: the Kiwi phones (kiwi_phones) with a tunnel to the master whose key goes from `old` to `new` that have not
    been told the new one: a switch now would cut them off (docs/design/phone-vpn.md)."""
    out = []
    for n, told in sorted(phones.items()):
        try:
            text = util.read_text(fleet.resolve_path("secrets/devices/%s.conf" % os.path.basename(n)))
        except FileNotFoundError:
            continue                    # (no longer on the VPN)
        except (OSError, ValueError):
            raise KiwiError("the WireGuard config of %s cannot be read" % n)
        keys = set(re.findall(r"(?m)^\s*PublicKey\s*=\s*(\S+)\s*$", text))
        if (old in keys or new in keys) and new not in told:
            out.append((n, "Kiwi on it has not fetched the new WireGuard key yet: it does when Kiwi is opened"))
    return out


def agent_reports(fleet, reports_dir, seen=(), sure=False):
    """({machine: its last report or None}, {desktop: its last report or None}): those whose agents must have what a
    rotation brings. A machine that was applied once, or that reported; a desktop that reported (now, or once:
    `seen`, the names the control node keeps on its disk; the reports themselves are in its memory). `sure`: a KiwiError when the
    network's own lists cannot be read, instead of the ones that can be."""
    from . import clientagent, fleetstate
    if sure:
        clientagent.names(fleet)
        _known(fleetstate.path(os.path.dirname(os.path.abspath(fleet.path))), dict, "the machines that were applied")

    def read(path):
        try:
            return util.read_text(path)
        except OSError:
            return None
    try:
        applied = fleetstate.read(os.path.dirname(os.path.abspath(fleet.path))).get("applied") or {}
    except (OSError, ValueError, AttributeError):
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
        names = []
    for n in names:
        text = read(clientagent.report_path(reports_dir, n)) if reports_dir else None
        if text is not None or n in seen:
            desktops[n] = text
    return machines, desktops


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
                out.append((n, "putting its old WireGuard key back did not end: Use old key again first"))
            elif t is None:
                out.append((n, "%s has not reported to the control node since it started" % what))
            elif _agent_why(t, False):
                out.append((n, _agent_why(t, False)))
            elif t["server"] != new:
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


def waits_words(waits):
    """"ctl (why), desk1 (why)": who a step waits for, in a line."""
    return ", ".join("%s (%s)" % (n, why) for n, why in waits)


def plan(fleet, control_ways=(), ms=None, unknown=()):
    """[(what, state, how)]: what a computer that managed this network could read, and how
    each is replaced. `unknown`: the machines whose settings do not resolve (resolve)."""
    from . import clientagent, onion
    state = load(fleet)
    last = state.get("last") or {}
    rows = []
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
    if "control" in control_ways:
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
        off = left_behind(fleet, ms, unknown)
        if off:
            rows.append(("Passwords that no rotation reaches", ", ".join(off),
                         "an app: switch it on, then rotate seed --again; a desktop: its person changes it"))
        desks = seed_desktops(fleet.pins(), clientagent.names(fleet))
        if desks:
            rows.append(("LUKS passwords of the desktops", "from before the rotation: %s" % ", ".join(desks),
                         "each desktop takes the new ones while it is on"))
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
    outside = [(n, w) for n, w in (("secrets/netcup.token", "the hosting provider's API token"),)
               if os.path.isfile(fleet.resolve_path(n))]
    for _n, what in outside:
        rows.append((what[0].upper() + what[1:], "kept outside", "by hand, at the hosting provider"))
    return rows
