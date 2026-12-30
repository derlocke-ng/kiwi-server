"""A console password for the disk Ignition bound, before removing a temporary TPM slot."""
from ... import atrest, luks, remote, selfunlock, util
from ...util import KiwiError

# On CoreOS Ignition binds the disk at the first boot and nobody ever had a key for it.
# This adds one a person can type, opened with the ring's own share. stdin: the new key, what it
# opened the last time (may be empty). stdout: already|added DEV, header SUM; or none, or several DEV... (as LIST_SCRIPT).
ADD_KEY_SCRIPT = luks._PRELUDE + atrest.OWN_DISKS + r'''
IFS= read -r key; IFS= read -r known
printf %s "$key" > "$d/new"
''' + luks.HEADSUM + r'''
own_disk
if still; then echo "already $dev"; echo "header $ksum"; exit 0; fi
if cryptsetup open --test-passphrase --key-file="$d/new" "$dev" >/dev/null 2>&1; then
    echo "already $dev"; echo "header $(headsum "$dev")"; exit 0
fi
slot=$(clevis luks list -d "$dev" 2>/dev/null | sed -n 's/^\([0-9]*\):.*/\1/p' | head -1)
[ -n "$slot" ] || { echo none; exit 0; }
# (Clevis checks the key with `cryptsetup open --test-passphrase` and lets its stdout through: on a machine low on memory
# cryptsetup 2.7 says there, before the key, that the key slot may need more than is free. The key Clevis made is one line,
# the last. luksAddKey says the same, and stdout is this script's answer: backlog 464, 25 Dec 2026)
clevis luks pass -d "$dev" -s "$slot" > "$d/said" || exit 1
tail -n 1 "$d/said" > "$d/old"
cryptsetup luksAddKey --batch-mode --key-file="$d/old" "$dev" "$d/new" >&2 || exit 1
cryptsetup open --test-passphrase --key-file="$d/new" "$dev" >/dev/null 2>&1 || exit 1
echo "added $dev"; echo "header $(headsum "$dev")"
'''


# stdin: nothing. The slots the machine's TPM opens (the starter's stand-in) are removed; the
# key for the console must be in another slot before (ADD_KEY_SCRIPT)
DROP_TPM_SCRIPT = luks._PRELUDE + atrest.OWN_DISKS + selfunlock.BINDINGS + r'''
for dev in $(own_disks); do
    for slot in $(bindings "$dev" | sed -n 's/^\([0-9]*\): \(sss\|tpm2\) .*tpm2.*/\1/p'); do
        clevis luks unbind -f -d "$dev" -s "$slot" </dev/null || exit 1
        echo "dropped $dev $slot"
    done
done
'''


def _coreos_key(host, tgt, servers):
    """A CoreOS disk was bound at install; what it lacks is a key for the console. It is
    written here before the machine changes, so a run that is cut off can be repeated.
    Reading the binding takes the ring, so a ring only we can reach is forwarded in."""
    from ... import unlock
    key = luks.current_key(host) or luks.make_key(host)
    options = ["-R", unlock._forward(host, servers)[1]] if unlock._forwarded_rings(host) else []
    said = remote.run(tgt, ADD_KEY_SCRIPT, ("%s\n%s\n" % (key, luks.known_opens(host, key))).encode(),
                      options=options).decode(errors="replace")
    luks.keep_opens(host, key, said)
    luks.several(host, said)
    out = said.split()
    state = out[0] if out else "none"
    if state == "added":
        util.say("%s: the disk has a LUKS password for the console now, in %s" % (host.name, luks.key_file(host)))
    elif state != "already":
        raise KiwiError("%s: no disk with a Clevis binding here — installed without unlock:? It cannot be added to a running CoreOS" % host.name)
    return state == "added"


def drop_standin(host, tgt, servers=None):
    """A CoreOS disk the starter stick bound to the machine's TPM, on a machine with no rings:
    the key for the console goes in (shown nowhere, kept in secrets/luks), then the TPM's slot
    goes, once Boot SSH is in the boot system that runs (where it is to be): until then the TPM is the way in. From then on the disk
    opens with that key only, so the machine no longer restarts by itself for updates. True when something changed."""
    from ... import unlock
    listing = remote.run(tgt, atrest.OWN_DISKS + selfunlock.BINDINGS + "for d in $(own_disks); do echo \"dev $d\"; bindings \"$d\"; done; true"
                         ).decode(errors="replace")
    if "dev /" not in listing:
        return False
    changed = False
    if [b for b in unlock._bound(listing) if b[2] == ["tpm2"]]:
        unlock._coreos_key(host, tgt, servers or {})
        if unlock.install_ssh(host) and not unlock.boot_ssh_there(host):
            if not host.boot_ssh_failed:
                unlock._boot_ssh_next(host, "tpm")
                util.say("%s: %s" % (host.name, unlock.WAITS % "TPM binding"))
            return False
        out = remote.run(tgt, DROP_TPM_SCRIPT).decode(errors="replace")
        if "dropped" in out:
            changed = True
            util.say("%s: the disk no longer unlocks by its TPM; it unlocks with the LUKS password in %s (typed at its console)"
                     % (host.name, luks.key_file(host)))
    if b"guarded" in remote.run(tgt, unlock.INSTALL_KEY_ONLY):
        changed = True
        util.say("%s: it fetches its updates and starts them at the next reboot, which it no longer does by itself: "
                 "after a reboot its disk waits for its LUKS password at the console" % host.name)
    return changed
