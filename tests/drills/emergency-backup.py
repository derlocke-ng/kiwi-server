#!/usr/bin/env python3
"""The emergency key opens a network backup, and its second signature is checked at the restore (backlog 365,
docs/design/emergency-recovery.md, "A second signature").

A made-up network in a folder in RAM: its secret store (hybrid keys where age makes them), an emergency key of its own put
on the store's list, split into 3 parts. Two of them give the key back; a network backup made afterwards is restored with
it into an empty folder, its second signature checked; the recovery key still restores it. A network backup made before the
key existed does not open with the parts at all, and one whose second signature was taken away is said as such and opens
only on purpose. One with a forged second signature is refused. Prints facts, never a key or a part.

Needs age (1.3 or later for hybrid keys, or the control image's). No network, no keyring: the store is opened with its
recovery key. Run from a checkout, best in the control image:

    podman run --rm --network none -v "$PWD":/src:ro,z -w /src --entrypoint python3 -e PYTHONDONTWRITEBYTECODE=1 \\
        -e KIWI_SERVER_HOME=/src ghcr.io/derlocke-ng/kiwi-server-control:2 tests/drills/emergency-backup.py

Exit 1 when one of them is not so.
"""
import os
import shutil
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib"))
from kiwiserver import backup, config, emergency, store, util     # noqa: E402

failed = []


def check(what, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", what))
    if not ok:
        failed.append(what)


def named(fn, *args, **kw):
    """The name of the NamedError fn raises and its text, ("", "") when it raises none, (None, text) for another error."""
    try:
        fn(*args, **kw)
    except util.NamedError as e:
        return e.name, str(e)
    except util.KiwiError as e:
        return None, str(e)
    return "", ""


run = tempfile.mkdtemp(prefix="kiwi-emergency-drill-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
os.environ["XDG_RUNTIME_DIR"] = run
try:
    net = os.path.join(run, "net")
    os.makedirs(os.path.join(net, "secrets"), mode=0o700)
    util.write_text(os.path.join(net, "secrets", "seed"), "S" * 32 + "\n", 0o600)
    util.write_text(os.path.join(net, "example.yaml"), "defaults:\n  target: ucore\n  role: bare\n  domain: example\n"
                                                       "  admin: {user: core}\nhosts:\n  alpha: {}\n")
    fleet_path = os.path.join(net, "example.yaml")
    st = store.Store(net)
    with mock.patch.object(store, "keyring_put", lambda *_a: False):
        recovery, _saved = st.init(combined=store.pq_possible())
    if not st.is_open():
        st.unlock(recovery)
    print("age %s, the store's keys: %s" % (store.age_version(), store.kind(st.pq())))
    fleet = config.Fleet.load(fleet_path)

    before = backup.create_copy(fleet)                  # a network backup from before the emergency key

    made = emergency.make(st.pq())
    st.take_emergency(made.public, made.copy_key)
    check("the emergency key is on the store's list, of the store's kind",
          dict(st.ways()).get("emergency") == made.public and store.is_pq(made.public) == st.pq())
    check("3 parts of 33 words, any 2 needed", [len(p.split()) for p in made.parts] == [33] * 3 and made.needed == 2)

    data = backup.create_copy(fleet)
    manifest, _files = backup.read_copy(data)
    check("the network backup has both signatures", "signature" in manifest and backup.SECOND in manifest)

    for two in ((0, 1), (1, 2), (2, 0)):
        identity = emergency.from_parts([made.parts[i] for i in two], made.pq)
        into = os.path.join(run, "restored-%d%d" % (two[0] + 1, two[1] + 1))
        with mock.patch.object(util, "warn") as warned:
            name, written = backup.restore_copy(data, identity, into, emergency=True)
        check("parts %d and %d restore it, second signature checked, nothing to warn of" % (two[0] + 1, two[1] + 1),
              name == "example.yaml" and "example.yaml" in written and not warned.called
              and util.read_text(os.path.join(into, "example.yaml")) == util.read_text(fleet_path))
    with mock.patch.object(util, "warn") as warned:
        backup.restore_copy(data, recovery, os.path.join(run, "restored-recovery"))
    check("the recovery key restores it too", not warned.called)

    identity = emergency.from_parts(made.parts[:2], made.pq)
    got = named(backup.open_copy, before, identity, emergency=True)
    check("a network backup from before the emergency key does not open with the parts (%s)" % got[0], got[0] == "copy-key-wrong")

    del manifest[backup.SECOND]
    _m, files = backup.read_copy(data)
    stripped = backup.pack(manifest["fleet"], files, key=store.copy_key_from(recovery))
    got = named(backup.restore_copy, stripped, identity, os.path.join(run, "stripped"), emergency=True)
    check("one without the second signature is said as that: %s" % got[1][:90],
          got[0] == "unsigned-copy" and "no signature for the emergency key" in got[1] and not os.path.exists(os.path.join(run, "stripped")))
    with mock.patch.object(util, "warn") as warned:
        backup.restore_copy(stripped, identity, os.path.join(run, "stripped"), unsigned_ok=True, emergency=True)
    check("...and opens on purpose, with a warning", warned.called and "emergency key" in warned.call_args[0][0])

    forged = backup.pack(manifest["fleet"], files, key=store.copy_key_from(recovery), second="cd" * 32)
    got = named(backup.restore_copy, forged, identity, os.path.join(run, "forged"), unsigned_ok=True, emergency=True)
    check("a forged second signature is refused, also on purpose", got[0] is None and "does not match your emergency key" in got[1])
    alone = backup.pack(manifest["fleet"], files, second="cd" * 32)
    got = named(backup.restore_copy, alone, identity, os.path.join(run, "alone"), unsigned_ok=True, emergency=True)
    check("...also without the first one", got[0] is None and "does not match your emergency key" in got[1])

    other = emergency.make(st.pq())
    got = named(emergency.check, made, other.parts[:2])
    check("two parts of another set are refused (%s)" % got[0], got[0] == "parts-other")
    st.lock()
finally:
    shutil.rmtree(run, ignore_errors=True)

print("FAILED: %d" % len(failed) if failed else "PASS")
sys.exit(1 if failed else 0)
