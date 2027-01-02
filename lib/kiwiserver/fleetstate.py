"""What the network remembers about its machines, nothing secret (`.kiwi-state.json`): when each
was applied and with what, which backups a server was told to take, what a machine holds back,
which is switched off on purpose, which copies of the network were made.

It has one keeper (docs/design/authority.md, step 1, "one truth"). Where the network has a control
node, that is the control node: a computer keeps a copy it reads from, sends each change it makes
(not the file), and takes the control node's copy with every sync. A computer remembered its own
before, and the control node's applies never reached it: the app showed machines as "changes not
applied yet" that had them (the owner, 21 Nov 2026: "that's the stuff i don't wanna see").
Without a control node the computer is the keeper, as before.

A change is a list of steps, ["set", [key, ...], value] or ["del", [key, ...]], worked out from the
state before and after: two computers that change different machines' lines never meet."""
import copy
import json
import os
import tempfile
import threading
import time

from . import providers, util

# Only the keeper sets VPN group times and records zone and disk checks from signed reports.
HERE_ONLY = ("unlock_groups", "zones_held", "luks_tried", "unlock_restarts", "coming")
NOT_RESTORED = HERE_ONLY + ("boot_ssh",)

FILE = ".kiwi-state.json"
OUTBOX = os.path.join("control", "state-out.json")     # changes made here, not taken by the control node yet
HANDED = os.path.join("control", "state-handed")       # this copy's own notes went to the control node once
TIMES = ".kiwi-state-times.json"    # on the keeper: when each line was last changed, so an older change gives way
KEEP_TIMES = 30 * 86400
REMOTE = os.path.join("control", "remote")             # controlsync.REMOTE: this copy has a control node


def path(fleet_dir):
    return os.path.join(fleet_dir, FILE)


def lock(fleet_dir):
    """One at a time, across processes, for reading, changing and writing it: two applies at once
    (two jobs on the control node) must not write over each other's lines."""
    return util.dir_lock(os.path.join(fleet_dir, "output"))


def read(fleet_dir, strict=False):
    try:
        state = json.loads(util.read_text(path(fleet_dir)))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        state = None
    if _readable(state):
        _normalize(state)
        return state
    if strict:          # an unreadable record is no reason to install a server a second time
        raise util.KiwiError("Cannot read the network's state in %s. Put it back from a network backup." % path(fleet_dir))
    if isinstance(state, dict):
        # A look at the network still needs the other notes, in particular who takes whose backups.
        for key in ("installed_media", "applied", "server_installs", "boot_ssh", "boot_left"):
            if key in state and not _readable({key: state[key]}):
                del state[key]
        return state
    return {}


def _drop_restart_windows(state):
    """A copy must not turn a single restart into a general unlock window."""
    from . import unlock
    for name in list(state.get("unlock_restarts") or {}):
        unlock.end_restart(state, name)


def restored(data, without=NOT_RESTORED):
    """A network backup's record (bytes), for the network made again from it: without the hours that a VPN group was Automatic for (Disk
    unlock). Somebody may have stopped them since that backup. And without what was seen of the machines' boot systems (unlock.BOOT_SSH):
    a Boot SSH that has gone since would count as a way in. `without`: what goes (a spare control node that takes over with its own copy
    loses only that)."""
    try:
        state = json.loads(data)
    except ValueError:
        return data
    if isinstance(state, dict) and "unlock_restarts" in without:
        _drop_restart_windows(state)
    if not isinstance(state, dict) or not [1 for k in without if state.pop(k, None) is not None]:
        return data
    return (json.dumps(state, indent=1, sort_keys=True) + "\n").encode()


def _readable(state):
    # A broken map used to count as no installs. Even an apply of another machine could then erase the evidence.
    return (isinstance(state, dict) and all(isinstance(state.get(k, {}), dict) for k in ("installed_media", "applied", "server_installs", "boot_ssh", "boot_left"))
            and all(isinstance(mid, str) and mid for mid in state.get("installed_media", {}).values())
            and all(isinstance(at, (int, float)) and not isinstance(at, bool) for at in state.get("applied", {}).values())
            and all(providers.valid_key(server) and isinstance(r, dict)
                    and all(isinstance(r.get(k), str) and r[k] for k in ("name", "key", "media", "target"))
                    and ("finished" not in r or isinstance(r["finished"], dict)
                         and all(isinstance(r["finished"].get(k), str) and r["finished"][k] for k in ("media", "key")))
                    and isinstance(r.get("tried", []), list) and all(isinstance(m, str) and m for m in r.get("tried", []))
                    and isinstance(r.get("pending"), bool) for server, r in state.get("server_installs", {}).items()))


def _normalize(state):
    records = state.get("server_installs", {})
    if not isinstance(records, dict):
        return
    for key in list(records):
        plain = providers.canonical_key(key)
        if key != plain:
            if plain in records and records[plain] != records[key]:
                raise util.KiwiError("Two install records disagree about %s. Check them before continuing." % plain)
            records[plain] = records.pop(key)


def _write(fleet_dir, state):
    if not _readable(state):
        raise util.KiwiError("Cannot save the network's state. Check its install and apply records.")
    _normalize(state)
    util.write_text(path(fleet_dir), json.dumps(state, indent=1, sort_keys=True) + "\n", 0o644)


def kept_elsewhere(fleet_dir):
    """The control node keeps it, not this copy: a computer joined to one. Never on the control
    node itself (KIWI_CONTROL_HOST), whose folder has no `control/remote`."""
    return not os.environ.get("KIWI_CONTROL_HOST") and os.path.isfile(os.path.join(fleet_dir, REMOTE))


def diff(before, after, at=()):
    """The steps that make `before` into `after`, down to single lines: a map that is new or gone
    here is new or gone line by line, so the keeper's other lines in it stay (a computer that
    knew no `applied` yet must not empty the keeper's)."""
    steps = []
    for k in sorted(set(before) | set(after), key=str):
        where = list(at) + [k]
        b, a = before.get(k), after.get(k)
        # An install's key and whether it ended have one time. A late "finished" belongs to its own key.
        if at != ["server_installs"] and (isinstance(b, dict) or isinstance(a, dict)):
            if isinstance(b, dict) and isinstance(a, dict):
                steps += diff(b, a, where)
                continue
            if isinstance(b, dict) and k not in after:
                steps += diff(b, {}, where)
                continue
            if isinstance(a, dict) and k not in before:
                steps += diff({}, a, where)
                continue
        if isinstance(b, list) and isinstance(a, list) and all(isinstance(x, (str, int)) for x in a + b):
            # a list of names (standby_links, lease_hosts): item by item, so two sides that change one list at
            # once keep both their changes (the review of 22 Nov 2026)
            steps += [["remove", where, x] for x in b if x not in a] + [["add", where, x] for x in a if x not in b]
            continue
        if k not in after:
            steps.append(["del", where])
        elif k not in before or b != a:
            steps.append(["set", where, a])
    return steps


def _record_step(op, where, value):
    return len(where) == 2 and (op == "del" or op == "set" and _readable({where[0]: {str(where[1]): value}}))


def apply(state, steps, stamps=None, now=None):
    """`state` with the steps done (in place, and returned). A step that does not fit (a path
    through something that is no map) is left out: the keeper's state stays whole."""
    _normalize(state)
    for step in steps or []:
        try:
            op, where = step[0], [str(k) for k in step[1]]
        except (TypeError, IndexError, KeyError):
            continue
        if not where or op not in ("set", "del", "add", "remove"):
            continue
        # A finish can arrive on either side of a sync, even in the same second as the next start.
        # Compare with the record left by the preceding step, including a start in this very outbox.
        old = None
        if where[0] == "server_installs":
            # Only a whole record can say which install a change belongs to. A deletion names no key.
            records = state.get("server_installs", {})
            if not isinstance(records, dict) or not _record_step(op, where, step[2] if len(step) > 2 else None):
                continue
            where[1] = providers.canonical_key(where[1])
            old = records.get(where[1])
            if old and op == "del" and old["pending"]:
                continue
        follows = False
        if old and op == "set":
            new = step[2]
            if new.get("pending") and not old["pending"] and new.get("key") == old["key"]:
                continue                # (its own start, come late: every start has a key of its own)
            if new.get("pending") is False:
                if new.get("key") != old["key"]:
                    continue
                follows = True
            elif old["pending"] and new.get("key") != old["key"]:
                # Even a start and finish can arrive together. Only the job that checked that this
                # installer was detached may replace it.
                if new.get("replaces") != old["key"]:
                    continue
                follows = True
            elif new.get("key") != old["key"] and new.get("finished") == {"key": old["key"], "media": old["media"]}:
                follows = True          # (it names the finished install it came after: the clock of its computer may be slow)
        if stamps is not None:
            if op in ("add", "remove") and len(step) < 3:
                continue
            when, line = (step[3] if len(step) > 3 else None), _line([op, where, *step[2:]])
            if isinstance(when, (int, float)) and stamps.get(line, 0) > when:
                if not follows:
                    continue
                when = stamps[line]
            stamps[line] = when if isinstance(when, (int, float)) else now
        node, chain = state, []
        for k in where[:-1]:
            if not isinstance(node, dict):
                break
            if op == "del" and k not in node:
                node = None
                break
            chain.append((node, k))
            node = node.setdefault(k, {})
        if not isinstance(node, dict):
            continue
        if op in ("add", "remove") and len(step) > 2:
            items = node.get(where[-1])
            items = list(items) if isinstance(items, list) else []
            if op == "add" and step[2] not in items:
                items.append(step[2])
            elif op == "remove" and step[2] in items:
                items.remove(step[2])
            node[where[-1]] = sorted(items, key=str)
        elif op == "set" and len(step) > 2:
            node[where[-1]] = step[2]
        elif op == "del":
            node.pop(where[-1], None)
            for parent, k in reversed(chain):       # a map left empty goes too
                if parent.get(k) == {}:
                    parent.pop(k)
    return state


def outbox(fleet_dir):
    def readable(s):
        if not isinstance(s, list) or len(s) != 4:
            return False
        op, where, value, when = s
        if not isinstance(where, list) or not where or not all(type(k) in (str, int) for k in where) or type(when) not in (int, float):
            return False
        if where[0] in ("server_installs", "installed_media", "applied"):
            return _record_step(op, where, value)
        return op in ("set", "del", "add", "remove")

    # A sync looks here outside change(). Never put aside a new file an apply wrote after our read.
    p = os.path.join(fleet_dir, OUTBOX)
    with lock(fleet_dir):
        try:
            steps = json.loads(util.read_text(p))
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            steps = None
        good = [s for s in steps if readable(s)] if isinstance(steps, list) else []
        if isinstance(steps, list) and len(good) == len(steps):
            return steps
        # One bad line takes no other with it: an install that was started here has to reach the control node.
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(p), prefix=os.path.basename(p) + ".unreadable-", delete=False) as saved:
            saved.write(util.read_bytes(p))
        _set_outbox(fleet_dir, good)
        util.warn("Cannot read %s in %s. Kept them in %s." % ("some of the changes" if good else "the changes", p, saved.name))
        return good


def _set_outbox(fleet_dir, steps):
    p = os.path.join(fleet_dir, OUTBOX)
    if steps:
        os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
        util.write_text(p, json.dumps(steps) + "\n", 0o600)
    elif os.path.exists(p):
        os.remove(p)


def _line(step):
    """The line a step is about: its path, and for a list the item."""
    return json.dumps(list(step[1]) + ([step[2]] if step[0] in ("add", "remove") else []))


def _timed(steps, when):
    """Steps with the time they were made, as their fourth element (an older one gives way, receive)."""
    return [[s[0], s[1], s[2] if len(s) > 2 else None, when] for s in steps]


def _times(fleet_dir):
    try:
        t = json.loads(util.read_text(os.path.join(fleet_dir, TIMES)))
    except (OSError, ValueError):
        return {}
    return t if isinstance(t, dict) else {}


def _set_times(fleet_dir, stamps, now):
    stamps = {k: v for k, v in stamps.items() if isinstance(v, (int, float)) and now - v < KEEP_TIMES}
    util.write_text(os.path.join(fleet_dir, TIMES), json.dumps(stamps, sort_keys=True) + "\n", 0o644)


_PLANNED = threading.local()       # .state: planned() asks this thread's changes for their steps


def planned(fleet_dir, notes):
    """The steps that `notes()` would write with change(), and nothing written: for what may end before it can write them."""
    before = read(fleet_dir)
    _PLANNED.state = copy.deepcopy(before)
    try:
        notes()
        return _timed(diff(before, _PLANNED.state), int(time.time()))
    finally:
        _PLANNED.state = None


def change(fleet_dir, mutate, strict=False):
    """Change what is remembered: `mutate(state)` changes the map it is given (and may return
    something, which is returned). Written here at once; on a computer with a control node the
    steps also wait in the outbox for the next sync, which sends them, each with its time."""
    if getattr(_PLANNED, "state", None) is not None:
        return mutate(_PLANNED.state)
    with lock(fleet_dir):
        before = read(fleet_dir, strict=True)
        after = copy.deepcopy(before)
        result = mutate(after)
        steps = diff(before, after)
        if steps:
            waiting = outbox(fleet_dir) if kept_elsewhere(fleet_dir) else None
            _write(fleet_dir, after)
            try:
                now = int(time.time())
                if waiting is not None:
                    _set_outbox(fleet_dir, waiting + _timed(steps, now))
                else:                           # the keeper's own change: its lines are this new
                    stamps = _times(fleet_dir)
                    stamps.update({_line(s): now for s in steps})
                    _set_times(fleet_dir, stamps, now)
            except OSError:
                if strict:          # a failed change stops the install before it starts
                    _write(fleet_dir, before)
                raise
    return result


def note_renewed(fleet_dir, name, at):
    """A certificate a render renewed for machine `name` (a Riseup certificate, one of the network's CA),
    and when. Any look renders; the machine has it only from an apply or its pieces, and the control node
    applies one whose certificate was renewed after its last apply (Control.riseup_due, certificates_due)."""
    change(fleet_dir, lambda state: state.setdefault("renewed", {}).__setitem__(name, int(at)))


def renewed_since_apply(state, name):
    """True when a certificate of `name` was renewed after its last apply (note_renewed)."""
    at, applied = (state.get("renewed") or {}).get(name), (state.get("applied") or {}).get(name)
    return isinstance(at, (int, float)) and isinstance(applied, (int, float)) and at > applied


def take(fleet_dir, theirs, sent=0):
    """The keeper's state came (a sync): it becomes this copy's, with the changes made here since
    that it has not had yet. `sent`: how many of the outbox's steps it took with this answer."""
    with lock(fleet_dir):
        read(fleet_dir, strict=True)
        if not _readable(theirs):
            raise util.KiwiError("Cannot read the control node's install and apply records.")
        left = outbox(fleet_dir)[sent:]
        state = copy.deepcopy(theirs)
        _drop_restart_windows(state)
        state.pop("unlock_restarts", None)
        _write(fleet_dir, apply(state, left))
        _set_outbox(fleet_dir, left)


def receive(fleet_dir, steps):
    """On the keeper: a computer's changes. Returns the state after them. A step older than the last
    change of its line here gives way (the review of 22 Nov 2026: an outbox sent hours later wrote
    over newer values); one without a time is taken, as before. Never one of HERE_ONLY: an older copy would start again what a
    person stopped."""
    steps = [s for s in steps or [] if not (isinstance(s, (list, tuple)) and len(s) > 1 and isinstance(s[1], (list, tuple)) and s[1] and str(s[1][0]) in HERE_ONLY)]
    with lock(fleet_dir):
        stamps, now = _times(fleet_dir), int(time.time())
        state = apply(read(fleet_dir, strict=True), steps, stamps, now)
        if steps:
            _write(fleet_dir, state)
            _set_times(fleet_dir, stamps, now)
        return state


def handed(fleet_dir):
    return os.path.isfile(os.path.join(fleet_dir, HANDED))


def hand_over(fleet_dir, theirs):
    """The first exchange of a copy that kept its own notes until now: the steps that give the
    keeper what is newer here (a machine this computer applied after the control node did, a
    copy of the network made here, install media used from here). The rest is the keeper's."""
    mine, theirs, steps = read(fleet_dir, strict=True), theirs or {}, []
    _normalize(theirs)
    for name, t in (mine.get("applied") or {}).items():
        if isinstance(t, (int, float)) and t > ((theirs.get("applied") or {}).get(name) or 0):
            steps.append(["set", ["applied", name], t])
            for key in ("rendered", "rendered_system", "rendered_data", "backup_clients", "boot_ssh", "boot_left"):
                if name in (mine.get(key) or {}):
                    steps.append(["set", [key, name], mine[key][name]])
    for name, mid in (mine.get("installed_media") or {}).items():
        if name not in (theirs.get("installed_media") or {}):
            steps.append(["set", ["installed_media", name], mid])
    # a machine switched off from here, a part held back from here: the keeper had no word of them
    for key in ("server_installs", "off", "hold", "hold_parts", "renewed", "os_image", "os_image_failed"):
        for name, v in (mine.get(key) or {}).items():
            if name not in (theirs.get(key) or {}):
                steps.append(["set", [key, name], v])
    copy_here, copy_there = mine.get("copy") or {}, theirs.get("copy") or {}
    for name, t in (copy_here.get("hosts") or {}).items():
        if t > ((copy_there.get("hosts") or {}).get(name) or 0):
            steps.append(["set", ["copy", "hosts", name], t])
    for name, rec in (copy_here.get("boot") or {}).items():          # (the network backup on a machine's boot partition)
        there = (copy_there.get("boot") or {}).get(name)
        if isinstance(rec, dict) and (rec.get("at") or 0) > ((there.get("at") or 0) if isinstance(there, dict) else 0):
            steps.append(["set", ["copy", "boot", name], rec])
    for key in ("local", "fetched"):
        here, there = copy_here.get(key), copy_there.get(key)
        when = (lambda x: (x or {}).get("time", 0) if isinstance(x, dict) else (x or 0))
        if here is not None and when(here) > when(there):
            steps.append(["set", ["copy", key], here])
    return steps


def mark_handed(fleet_dir):
    p = os.path.join(fleet_dir, HANDED)
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    util.write_text(p, "", 0o600)
