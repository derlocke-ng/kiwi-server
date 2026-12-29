"""A spare control node (docs/design/control-twice.md): a second machine that a person can make the control node.

It runs the control node's container (the module control-spare), which waits. The control node sends it what changed as it
lies on its own disk: the secret store, fleet.yaml and federation.yaml encrypted, and the small files of its control
folder (all but STAYS) encrypted for the same keys. The spare cannot open a copy on its own.

On the spare, in <docker_dir>/kn-control:

    spare/<digest>/     the network data as it was once: its files, and SUMS, their checksums
    spare/now           the digest that counts, written when its folder is whole on the disk
    spare/about.json    whose spare it is, and when that control node last said that this is its newest
"""
import copy
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import tarfile
import time

from . import VERSION, controlsync, remote, selfupdate, shape as shapemod, store as storemod, storeopen, util
from .util import KiwiError

MODULE = "control-spare"
FOLDER = "spare"
ABOUT = "about.json"
SUMS = "SUMS"
STATE_FILE = "state.age"
TAKE = "take.json"
DATA = "take.age"
# What the control node knows besides the network's settings (who did what, what waits, who is refused) goes along: these two and
# every file in its folder control/ and the folders there, also one that only a later release writes. But not these, because:
KNOWN = (".kiwi-state.json", ".kiwi-state-times.json", storemod.CHANGING)
STAYS = {
    "open.json": "It travels with the store itself. A second copy in state.age could be out of date.",
    "auto.key": "opens the store at boot, on this machine alone", "auto.jwe": "opens the store at boot, on this machine alone",
    "auto.jwe.json": "opens the store at boot, on this machine alone",
    "charge": "each machine's own role", "spares.json": "who has this machine's data", "spare-has": "what this machine's spare has",
    "health.json": "the history of status checks", "jobs": "jobs end with the machine that ran them",
    "handed-over.json": "an update that waits for this machine's own restart", "own-update.said": "what happened to this machine's own update",
    "exports": "personal data for one download", "netboot": "install media, made again when asked for",
    "netboot-said.json": "about the install media here",
    "synced": "a controller's", "synced-folder": "a controller's", "folder": "a controller's", "remote": "a controller's",
    "base.age": "a controller's", "base-folder.age": "a controller's", "folder-revisions": "a controller's", "folder-saving": "a controller's",
    "folder-came.age": "a controller's",
    "synced.unfinished": "a controller's", "synced-folder.unfinished": "a controller's", "state-out.json": "a controller's", "state-handed": "a controller's",
    "move-pending.json": "a controller's", "move-push.json": "a controller's",
}
SLOW = ("control/audit.jsonl", "control/kiwi-phones.json")      # they change all the time: every STATE_EVERY seconds, or with the rest
STATE_EVERY = 600
OLD = 300               # seconds without a word from the control node after which the spare says so
NEEDED = ("secrets.age", "secrets.recipients", "fleet.yaml.age", "control/salt")
DIGEST = re.compile(r"[0-9a-f]{64}")
PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def travels(name):
    """Does the file `name` (its path in the network folder) go along beside the network data?"""
    folder, *path = name.split("/")
    return name in KNOWN or (folder == "control" and bool(path) and all(PLAIN_NAME.fullmatch(x) for x in path)
                             and not name.endswith((".tmp", ".new")) and path[0] not in STAYS and name not in controlsync.ON_NODE)


def _along(folder, get):
    """{name: get(path)} of the files in the network folder `folder` that go along beside the network data: every one, also while
    others put files in their place there (util.whole)."""
    def read(control):
        out = {}
        for base, dirs, files in util.walk(control):
            at = os.path.relpath(base, folder)
            dirs[:] = [d for d in dirs if at != "control" or d not in STAYS]
            for name, path in [(os.path.join(at, n), os.path.join(base, n)) for n in files]:
                if travels(name) and stat.S_ISREG(os.lstat(path).st_mode):
                    out[name] = get(path)
        return out
    control = os.path.join(folder, "control")
    out = util.whole(control, read) if os.path.isdir(control) else {}
    for name, path in [(n, os.path.join(folder, n)) for n in KNOWN]:
        if os.path.isfile(path) and not os.path.islink(path):
            out[name] = get(path)
    return out


def state_names(folder):
    """The names of the files that go along beside the network data."""
    return sorted(_along(folder, lambda _path: None))


def state_files(folder):
    """{name: bytes} of them."""
    return _along(folder, util.read_bytes)


def _has(host, module):
    return module in (host.modules or []) or module in [str(x) for x in (host.role_settings_raw or {}).get("modules") or []]


def machine(fleet):
    """The spare control node's machine, or None."""
    return next((h for h in fleet.hosts.values() if _has(h, MODULE)), None)


def url(fleet, ms):
    """The address of its page, "" without a spare."""
    from . import names
    h = machine(fleet)
    return "https://" + names.name_of(fleet, h, MODULE, ms) if h is not None and MODULE in ms.modules else ""


def errors(fleet):
    """What is wrong with the spare: two of them, or no control node it is the spare of."""
    spares = [h.name for h in fleet.hosts.values() if _has(h, MODULE)]
    if len(spares) > 1:
        return ["%s are spare control nodes: a network has one at most" % " and ".join(spares)]
    if spares and not any(_has(h, "control") for h in fleet.hosts.values()):
        return ["%s is a spare control node, but no machine is the control node" % spares[0]]
    return []


def candidates(fleet, roles):
    """The machines that can be the spare: nodes with containers, not the control node's own; none without a control node."""
    if not any(_has(h, "control") for h in fleet.hosts.values()):
        return []
    return [h.name for h in fleet.hosts.values() if h.role in roles and roles[h.role].stack
            and roles[h.role].node_type == "node" and not _has(h, "control")]


def chosen(raw, fleet, name):
    """The fleet file's data with `name` as the spare ("": none). The machines' modules are resolved (roles.resolve_settings):
    a machine without a list of its own keeps what its preset gives it."""
    data = copy.deepcopy(raw)
    for h in fleet.hosts.values():
        want = h.name == name
        if _has(h, MODULE) == want:
            continue
        block = data["hosts"][h.name].setdefault(h.role, {})
        mods = [str(x) for x in block.get("modules") or h.modules or []]
        block["modules"] = mods + [MODULE] if want else [m for m in mods if m != MODULE]
        if not want:
            block.pop(MODULE, None)
    return data


# ---- the control node's side ---------------------------------------------------------------
def _tar(files):
    """{name: bytes} as a tar, the same bytes for the same files."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(files[name]), 0o600
            tar.addfile(info, io.BytesIO(files[name]))
    return buf.getvalue()


def _read(folder, names):
    out = {}
    for name in names:
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            out[name] = storeopen.read(folder, raw=True) if name == storeopen.FILE else util.read_bytes(path)
    return out


def state_blob(fleet_dir, recipients, work, fresh=False, now=None):
    """The files of state_files as one encrypted file, kept in `work` (RAM): made again when they changed; for the SLOW ones
    alone at most every STATE_EVERY seconds unless `fresh`."""
    kept, note = os.path.join(work, STATE_FILE), os.path.join(work, "state.json")
    now = time.time() if now is None else now
    try:
        was = json.loads(util.read_text(note)) if os.path.isfile(kept) else {}
    except (OSError, ValueError):
        was = {}
    keys = hashlib.sha256(util.read_bytes(recipients)).hexdigest()
    files = state_files(fleet_dir)
    quick = hashlib.sha256(_tar({n: v for n, v in files.items() if n not in SLOW})).hexdigest()
    if was.get("keys") == keys and was.get("quick") == quick and not fresh and 0 <= now - float(was.get("at") or 0) < STATE_EVERY:
        return util.read_bytes(kept)
    plain = _tar(files)
    is_now = hashlib.sha256(plain).hexdigest()
    if was.get("keys") == keys and was.get("sha256") == is_now:
        return util.read_bytes(kept)
    os.makedirs(work, mode=0o700, exist_ok=True)
    blob = storemod.encrypt_bytes(recipients, plain)
    util.write_bytes(kept, blob, 0o600)
    util.write_text(note, json.dumps({"keys": keys, "sha256": is_now, "quick": quick, "at": now}) + "\n", 0o600)
    return blob


def net_files(folder):
    """{name: bytes} of the network data in `folder`, encrypted as it lies there."""
    return _read(folder, controlsync.ON_NODE)


def needed(files):
    return NEEDED if storeopen.FILE not in files else NEEDED[:-1] + (storeopen.FILE,)


def bundle(fleet_dir, work, now=None, files=None):
    """({name: bytes} as the spare keeps them, their digest) of the network data on this control node's disk. `files`: its
    net_files, read before."""
    files = dict(net_files(fleet_dir) if files is None else files)
    if storeopen.FILE in files:
        storeopen.checked(files[storeopen.FILE])
        if "control/salt" in files:
            raise KiwiError("The network data has both a salt and an opening file.")
    lacking = [n for n in needed(files) if not files.get(n)]
    if lacking:
        raise KiwiError("the network data here is not whole: %s" % ", ".join(lacking))
    net = hashlib.sha256(_sums(files)).hexdigest()
    mark = os.path.join(work, "sent")
    changed = not os.path.isfile(mark) or util.read_text(mark).strip() != net
    files[STATE_FILE] = state_blob(fleet_dir, os.path.join(fleet_dir, storemod.RECIPIENTS), work, changed, now)
    os.makedirs(work, mode=0o700, exist_ok=True)
    util.write_text(mark, net + "\n", 0o600)
    files[SUMS] = _sums(files)
    return files, hashlib.sha256(files[SUMS]).hexdigest()


def _sums(files):
    return "".join("%s  %s\n" % (hashlib.sha256(files[n]).hexdigest(), n) for n in sorted(files) if n != SUMS).encode()


# On the spare's machine, as root. Asked each minute: does it have this state, whole? Then the control node's word that it is
# the newest goes in (stdin); else "want", and PUT brings it
TICK = r'''cd %(dir)s 2>/dev/null || { echo none; exit 0; }
if grep -qs '"role": "acting"' control/charge; then cat > /dev/null; echo acting; exit 0; fi
umask 077
n=$(cat spare/now 2>/dev/null)
if [ "$n" = %(digest)s ] && (cd "spare/$n" && sha256sum -c --status SUMS) 2>/dev/null; then
    cat > spare/about.new && sync spare/about.new && mv -f spare/about.new spare/about.json && echo kept
else
    cat > /dev/null; echo want
fi'''
PUT = r'''set -e; umask 077; cd %(dir)s; ! grep -qs '"role": "acting"' control/charge; install -d -m 0700 spare; rm -rf spare/.in; mkdir spare/.in
tar -xz --no-same-owner -C spare/.in; mv spare/.in/about.json spare/about.new
(cd spare/.in && sha256sum -c --status SUMS)
[ "$(sha256sum < spare/.in/SUMS | cut -d' ' -f1)" = %(digest)s ]
find spare/.in -type f -exec sync {} +; sync spare/about.new
was=$(cat spare/now 2>/dev/null || true); rm -rf spare/%(digest)s; mv spare/.in spare/%(digest)s; sync -f spare
echo %(digest)s > spare/now.new; sync spare/now.new; mv -f spare/now.new spare/now; mv -f spare/about.new spare/about.json; sync -f spare
r=$(sha256sum < spare/%(digest)s/secrets.recipients); { [ "$(sha256sum < "spare/$was/secrets.recipients")" = "$r" ]; } 2>/dev/null || was=          # (a key that opens it no more opened the one before)
for d in spare/*/; do d=${d%%/}; case ${d#spare/} in %(digest)s|"$was") ;; *) rm -rf "$d" ;; esac; done
echo kept'''


def stage(fleet_dir, work, identity=None, now=None, files=None, devices=None):
    """The network data as it goes to the spare, laid out in `work` (RAM): its digest. `identity`, the control page's key,
    has to open every encrypted file of it: a state caught in the middle of a change of the store's keys, or saved for other
    keys, would be a spare nobody can use, and the one before stays."""
    out = os.path.join(work, "out")
    files, digest = bundle(fleet_dir, work, now, files)
    devices = devices if "control/salt" in files else None
    if os.path.isfile(os.path.join(out, SUMS)):
        was = util.read_bytes(os.path.join(out, SUMS))
        if not devices and hashlib.sha256(was).hexdigest() == digest:
            return digest
        if devices and os.path.isfile(os.path.join(out, TAKE)):
            previous = _read(out, (TAKE, DATA))
            if _sums({**files, **previous}) == was and set(storeopen.checked(previous[TAKE])["for"]) == set(devices):
                return hashlib.sha256(was).hexdigest()
    fresh = out + ".new"
    shutil.rmtree(fresh, ignore_errors=True)
    plain = {}
    for name, data in files.items():
        os.makedirs(os.path.dirname(os.path.join(fresh, name)), mode=0o700, exist_ok=True)
        util.write_bytes(os.path.join(fresh, name), data, 0o600)
        if identity and name.endswith(".age"):
            data = storemod.decrypt_file(identity, os.path.join(fresh, name))
            if devices:
                plain[name] = data
    if devices and identity:
        # Never give a device the password's identity. This key opens only this spare copy.
        listed = files[storemod.RECIPIENTS].decode()
        secret, public = storemod.keygen(storemod.is_pq(identity))
        plain[SUMS] = files[SUMS]
        files[TAKE] = storeopen.make(storemod.list_id(listed), secret, devices)
        files[DATA] = storemod.encrypt_to(public, _tar(plain))
        files[SUMS] = _sums(files)
        digest = hashlib.sha256(files[SUMS]).hexdigest()
        for name in (TAKE, DATA, SUMS):
            util.write_bytes(os.path.join(fresh, name), files[name], 0o600)
    shutil.rmtree(out, ignore_errors=True)
    os.rename(fresh, out)
    return digest


def net_digest(folder):
    """What the network data in `folder` is, without the audit log and what else changes all the time: to tell whether the
    spare has the last change."""
    return hashlib.sha256(_sums(_read(folder, controlsync.ON_NODE))).hexdigest()


def send(host, tgt, work, url="", me="", now=None, run=remote.run, number=0, page="", mark=""):
    """What `stage` laid out to the spare `host`, when it does not have it. `url`: the control page's address; `page`: the
    spare's own; `mark`: the shape of its folder (shape.py), readable without a key. "kept" (it had it), "sent", "none": its
    container is not there yet, or "acting": it is a control node by its own file (charge.py)."""
    out = os.path.join(work, "out")
    files = {os.path.relpath(os.path.join(base, f), out): util.read_bytes(os.path.join(base, f)) for base, _d, fs in os.walk(out) for f in fs}
    digest = hashlib.sha256(files[SUMS]).hexdigest()
    about = json.dumps({"control": me, "spare": host.name, "url": url, "page": page, "digest": digest, "number": int(number), "shape": mark, "release": VERSION,
                        "timezone": str(util.zone() or ""),
                        "at": int(time.time() if now is None else now)}).encode() + b"\n"
    names = {"dir": shlex.quote(controlsync.remote_dir(host)), "digest": digest}
    said = run(tgt, TICK % names, about, timeout=60).decode().split()
    if said[:1] in (["none"], ["kept"], ["acting"]):
        return said[0]
    if run(tgt, PUT % names, controlsync.pack(dict(files, **{ABOUT: about})), timeout=300).decode().split()[-1:] != ["kept"]:
        raise KiwiError("%s did not take the network data" % host.name)
    return "sent"


# ---- the spare's side ----------------------------------------------------------------------
def about(fleet_dir):
    """The control node's last word (ABOUT), {} without one."""
    try:
        got = json.loads(util.read_text(os.path.join(fleet_dir, FOLDER, ABOUT)))
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def received(fleet_dir):
    """What the control node sent: {control, url, timezone, release, at, digest, dir, wrong, newer}. `at`: when it last said that this is its newest;
    `wrong`: why nobody can take over with it, "" when it is whole; `newer`: because a newer release wrote it. None: nothing
    came yet."""
    folder = os.path.join(fleet_dir, FOLDER)
    try:
        digest = util.read_text(os.path.join(folder, "now")).strip()
    except OSError:
        return None
    word = about(fleet_dir)
    out = {"control": str(word.get("control") or ""), "url": str(word.get("url") or ""), "digest": digest, "number": int(word.get("number") or 0),
           "timezone": str(word.get("timezone") or ""), "release": str(word.get("release") or "")[:20],
           "at": int(word.get("at") or 0) if word.get("digest") == digest else 0, "dir": os.path.join(folder, digest)}
    # (a mark sent later than the folder is no way around this: takeover.readable looks at the one in the folder too)
    newer = shapemod.unread(str(word.get("shape") or ""), str(word.get("spare") or ""))
    return dict(out, newer=bool(newer), wrong=newer or wrong(out["dir"], digest))


def wrong(folder, digest):
    """Why the network data in `folder` cannot be used, or "": a file missing or changed, no way in for a password."""
    if not DIGEST.fullmatch(digest):
        return "it is not whole"
    try:
        sums = util.read_bytes(os.path.join(folder, SUMS))
        if hashlib.sha256(sums).hexdigest() != digest:
            return "its list of files was changed"
        listed = dict(reversed(line.split("  ", 1)) for line in sums.decode().splitlines())
        for name, sha in listed.items():
            if util.sha256_file(os.path.join(folder, name)) != sha:
                return "%s is damaged" % name
        if storeopen.FILE in listed:
            if "control/salt" in listed:
                return "The network data has both a salt and an opening file."
            storeopen.read(folder)
        lacking = [n for n in needed(listed) if n not in listed]
        if lacking:
            return "%s is missing" % lacking[0]
        if not re.search(r"^# control\b", util.read_text(os.path.join(folder, storemod.RECIPIENTS)), re.M):
            return "the network password does not open it"
    except (OSError, ValueError, KiwiError) as e:
        return "it is not whole (%s)" % (getattr(e, "strerror", None) or e)
    return ""


def heard(at, now=None):
    """How long ago `at` was, in words: "40 s ago", "3 h ago"; "never"."""
    if not at:
        return "never"
    s = max(0, int((time.time() if now is None else now) - at))
    for size, unit in ((86400 * 2, "days"), (3600 * 2, "h"), (120, "min")):
        if s >= size:
            return "%d %s ago" % (s // {"days": 86400, "h": 3600, "min": 60}[unit], unit)
    return "%d s ago" % s


# The spare's data goes from a machine that is the spare no more; a control node keeps its own
FORGET = r'''cd %(dir)s 2>/dev/null || { echo gone; exit 0; }
if grep -qs '"role": "acting"' control/charge; then echo acting; exit 0; fi
rm -rf spare && sync -f . && echo gone'''


def swapped(raw, fleet, old, new):
    """The fleet file's data once `new` is the control node: it has the app with its settings, and `old` is the spare
    ("" or a machine that is gone: there is none)."""
    data = copy.deepcopy(raw)
    was, now = fleet.hosts.get(old), fleet.hosts[new]
    there = data["hosts"][new].setdefault(now.role, {})
    mods = [str(x) for x in there.get("modules") or now.modules or []]
    settings = None
    if was is not None and old != new:
        block = data["hosts"][old].setdefault(was.role, {})
        theirs = [str(x) for x in block.get("modules") or was.modules or []]
        block["modules"] = [m for m in theirs if m not in ("control", MODULE)] + [MODULE]
        settings = block.pop("control", None)
        block.pop(MODULE, None)
    there["modules"] = [m for m in mods if m not in ("control", MODULE)] + ["control"]
    there.pop(MODULE, None)
    if settings is not None:
        there["control"] = settings

    def named(x):           # a rule that names the page by its machine (access.py)
        if isinstance(x, dict):
            return {k: named(v) for k, v in x.items()}
        if isinstance(x, list):
            return [named(v) for v in x]
        return "control." + new if x == "control." + old else x
    return named(data)


def behind(runs, control):
    """The words for a spare on the release `runs` while the control node runs the newer `control`; "" when it does not. It takes
    over all the same: one that could not read the network data says that (received, newer)."""
    return "%s, the control node %s" % (runs, control) if selfupdate.newer(runs, control) else ""


def said(state, now=None):
    """What the control node says of its spare, ("", "warn" or "bad", words). `state`: Control.spare_state()."""
    sent = "network data sent %s" % heard(state.get("sent"), now) if state.get("sent") else "no network data sent yet"
    if state.get("unsent"):
        sent += "; it keeps changes of %s that never came here" % ", ".join(
            util.at(t, "%d %b %H:%M") for t in state["unsent"][:3])
    if state.get("why"):
        return "bad" if not state.get("sent") else "warn", "%s: %s" % (state["why"], sent)
    if state.get("none"):
        return "warn", "not set up yet"
    if state.get("acting"):
        return "warn", "it still acts as the control node: %s" % sent
    if state.get("behind"):
        return "warn", "Kiwi Server %s: %s" % (state["behind"], sent)
    return "", sent
