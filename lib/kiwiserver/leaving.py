"""What a machine or a desktop that leaves the network has by its name: its kept secrets, the mark its keys are made with, its
certificates, what the network remembers of it. The next one of that name would get them. They go once the fleet file is written
without it; a note in the secret store, written before that file and gone with the last step, has the next command, or the control
node when it saves, finish a removal that was cut off between the two (backlog 722, 29 Dec 2026)."""
import json
import os
import shutil

from . import config, store, util

NOTE = os.path.join("secrets", "leaving.json")      # {"machine/quince": what finish needs of it}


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


def finish(path):
    """What `take_out` noted and did not do yet, for the fleet file as it is now. One still in it: cut off before that file was
    written, so it is a machine as before. Each step may be done twice. The caller syncs the store."""
    from . import clientagent
    fleet = config.Fleet.load(path)
    note = fleet.resolve_path(NOTE)
    with util.dir_lock(os.path.dirname(note), timeout=0):
        for key, what in _read(note).items():
            kind, name = key.split("/", 1)
            if name in (fleet.hosts if kind == "machine" else clientagent.names(fleet)):
                continue
            if kind == "machine":
                _machine(fleet, name, what)
            else:
                fleet.name_is_free("desktop", name, what["kept"])
        if os.path.exists(note):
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
        cli.change_state(fleet, lambda state: cli.forget_machine(state, name, what["formatted"]))
    except OSError as e:
        util.warn("what the network remembers of %s could not be cleared (%s): status may still name it" % (name, e))
