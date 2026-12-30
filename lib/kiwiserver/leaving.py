"""What a machine or a desktop that leaves the network has by its name: its kept secrets, the mark its keys are made with, its
certificates, what the network remembers of it. The next one of that name would get them. They go once the fleet file is written
without it; a note in the secret store, written before that file and gone with the last step, has the next command, or the control
node when it saves, finish a removal that was cut off between the two (backlog 722, 29 Dec 2026).

A linked network whose link ends here (backlog 698) goes the same way, with one difference: its entry in federation.yaml and its name
in the groups' rules are two files. So the note is what decides: once it is in the store, the link ends, however often it is cut."""
import json
import os
import shutil

import yaml

from . import config, federation, fleettext, store, util

NOTE = os.path.join("secrets", "leaving.json")      # {"machine/quince": what finish needs of it, "network/kiwi2": {}}


def waits(fleet_dir):
    return os.path.isfile(os.path.join(fleet_dir, NOTE))


def by_page():
    """Is it the control node that saves the fleet file, once this command is done? What goes by the name goes after that."""
    return bool(os.environ.get("KIWI_CONTROL_HOST") or os.environ.get(util.PARENT_SAVES))


def take_out(fleet, key, what, text):
    """The fleet file becomes `text`, without `key` ("machine/quince", "desktop/anna-pc"); then what is left by its name goes. `what`:
    for a machine {hostname, standby, aside (rotate.aside_of), files (masters.files_of), formatted}, for a desktop {kept}."""
    st, path = store.Store.for_fleet(fleet.path), fleet.resolve_path(NOTE)
    with util.dir_lock(os.path.dirname(path)):
        util.write_text(path, json.dumps(dict(_read(path), **{key: what})), 0o600)
        st.sync()
        util.write_text(fleet.path, text, 0o600)
        if not by_page():
            finish(fleet.path)
            st.sync()
    if not by_page():           # (after the lock: it asks the accounts; the control node does it once its files are saved)
        from . import oauth
        oauth.settle(config.Fleet.load(fleet.path))


def end_link(fleet, name, sync=None):
    """The link with the network `name` ends on this side: out of federation.yaml and of the groups' rules, then what this network kept
    of it. The machines let go of it with their next apply. `sync`: how the caller writes its store, when it is the control node: that one
    saves both files after this and finishes then (its _save_fleet), so the note is on the disk until both are."""
    if name not in federation.partners(fleet.dir):
        raise util.KiwiError("no linked network called %s" % name)
    path, own = fleet.resolve_path(NOTE), store.Store.for_fleet(fleet.path)
    with util.dir_lock(os.path.dirname(path)):
        before = _read(path)
        util.write_text(path, json.dumps(dict(before, **{"network/" + name: {}})), 0o600)
        try:
            (sync or own.sync)()
        except (util.KiwiError, OSError):       # (who is told that it failed finds the link as it was, not ended by the next save)
            if before:
                util.write_text(path, json.dumps(before), 0o600)
            else:
                os.remove(path)
            raise
        links(fleet.path)
        if sync is None and not by_page():
            finish(fleet.path)
            own.sync()


def links(path):
    """The two files without each linked network that `end_link` noted. May be done twice: what is out already stays out. False: not
    now, the control node is still opening them (the entry would come back with the encrypted file, and nobody would know of it)."""
    note = os.path.join(os.path.dirname(os.path.abspath(path)), NOTE)
    linked = os.path.join(os.path.dirname(os.path.abspath(path)), federation.FILE)
    if not os.path.isfile(linked) and (os.path.islink(linked) or os.path.exists(linked + ".age")):
        return False
    for name in [key.split("/", 1)[1] for key in _read(note) if key.startswith("network/")]:
        fleet = config.Fleet.load(path)
        rules = before = util.read_text(path)
        for at, value in federation.named_in(rules, name):
            rules = fleettext.put(rules, at, value) or _anew(rules, at, value)
        if rules != before:
            util.write_text(path, rules, 0o600)
        text = federation.without(fleet, name)
        if text is not None:
            util.write_text(os.path.join(fleet.dir, federation.FILE), text, 0o644)
    return True


def _anew(text, at, value):
    """The fleet file written anew with one value changed: for a layout fleettext.put does not follow (its comments go)."""
    data = block = yaml.safe_load(text)
    for k in at[:-1]:
        block = block[k]
    block[at[-1]] = value
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)


def finish(path):
    """What `take_out` noted and did not do yet, for the fleet file as it is now. One still in it: cut off before that file was
    written, so it is a machine as before. Each step may be done twice. The caller syncs the store."""
    from . import clientagent, linkinfo
    fleet = config.Fleet.load(path)
    note = fleet.resolve_path(NOTE)
    with util.dir_lock(os.path.dirname(note), timeout=0):
        opened, later = links(path), {}
        for key, what in _read(note).items():
            kind, name = key.split("/", 1)
            if kind == "network":
                if opened:
                    linkinfo.forget(fleet)
                else:
                    later[key] = what
                continue
            if name in (fleet.hosts if kind == "machine" else clientagent.names(fleet)):
                continue
            if kind == "machine":
                _machine(fleet, name, what)
            else:
                fleet.name_is_free("desktop", name, what["kept"])
        if later:
            util.write_text(note, json.dumps(later), 0o600)
        elif os.path.exists(note):
            os.remove(note)


def _read(path):
    return json.loads(util.read_text(path)) if util.there(path) else {}


def _machine(fleet, name, what):
    from . import cli, masters, rotate
    host = what["hostname"]
    if what["aside"]:
        fleet.change_pins(lambda pins: rotate.aside(pins, what["aside"]))
    # Its kept secrets, its report key and its onion services' keys: the machine removed may still run, and a new one of its name gets
    # others (17 Dec 2026). Only now: still in the file after a cut, it would get another onion address itself and could not report any more.
    if not what["standby"]:
        fleet.name_is_free("machine", host)
    fleet.name_is_free("onion", name)
    if what["files"]:       # (only now: a master in the file without its key is refused everywhere, wgplain.there)
        masters.taken_out(fleet, [fleet.resolve_path(p) for p in what["files"]])
    # Only now is its name free. A standby uses its master's certificates, and a longer name may be another machine's.
    if not what["standby"] and host not in ("", ".", "..") and os.path.basename(host) == host:
        ca = fleet.resolve_path("secrets/ca")
        if os.path.isdir(os.path.join(ca, "hosts")):
            suffixes = ("", ".onion-services", ".netboot")
            used = {x.hostname + s for x in fleet.hosts.values() for s in suffixes}
            with util.dir_lock(ca):
                for suffix in suffixes:
                    folder = os.path.join(ca, "hosts", host + suffix)
                    if host + suffix not in used and os.path.isdir(folder) and not os.path.islink(folder):
                        shutil.rmtree(folder)
    # (after it is out of the file: a report of its that came in between noted it as applied again, and the next machine
    # of that name counted as set up)
    try:
        cli.change_state(fleet, lambda state: cli.forget_machine(state, name, what["formatted"], what.get("oauth", ())))
    except OSError as e:
        util.warn("what the network remembers of %s could not be cleared (%s): status may still name it" % (name, e))
