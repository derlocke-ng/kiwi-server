"""CoreOS and uCore can start through a temporary TPM binding before they have a console key."""
import os

from .._disk import can_unbind_existing as can_unbind, password_announced, window_disk  # noqa: F401

COREOS_LUKS_MIB = 3500


def check_install_memory(host, memory):
    from ... import unlock
    from ...util import KiwiError
    if unlock.wanted(host) and memory and memory < COREOS_LUKS_MIB:
        raise KiwiError("%s has %d MiB of memory, and encrypting a CoreOS root copies the whole root into memory at the first boot: "
                        "it runs out and stops in emergency mode, with nothing to see from here. Give it about 4 GiB, or target: debian"
                        % (host.name, memory))


def saved_key(host):
    # Switching encryption off for the next install does not remove access to the existing disk.
    from ... import luks
    return os.path.isfile(luks.key_file(host))


def password_at_boot(host):
    from ... import unlock
    return unlock._password_on_record(host)


def pending_install(host):
    from ... import atrest
    return atrest.written(host)


def plain_without_password(host):
    # Before first apply an encrypted root has no password on record. Data keys can still go there,
    # unless the operator accepted an unencrypted installation.
    from ... import atrest
    return not atrest.written(host) or atrest.accepted(host)


def opens_itself_once(host):
    """A provider without a media drive or TPM, unless the fleet supplies the storage layout."""
    from ... import providers
    co = host.cfg.get("coreos") or {}
    return providers.reinstalls(host.provider()) and bool(host.cfg.get("encryption", True)) and not co.get("luks") and not co.get("boot_device")


def without_rings(host, tgt, *, control=False, failed=False):
    from ... import unlock
    unlock.drop_standin(host, tgt)


def console_key(host, tgt, servers):
    from ... import unlock
    unlock._coreos_key(host, tgt, servers)


BOOT_KEY = "kiwi-install.key"       # on the boot partition of such a CoreOS machine, until its first apply

# After the first apply of a machine that a provider's stock system installed (reinstall.py): nothing opens its disk from the boot
# partition any more, and what the first login needed goes. Every line can run again after a run that was cut off, and "clean" is said
# only when all of it was looked at. A kernel argument that is still in /proc/cmdline names a file that is gone.
FORGET_BOOT_KEY = r'''
key=/boot/@KEY@
stays() { echo "$1" >&2; exit 5; }
if [ -e $key ]; then
    own_disk
    if cryptsetup open --test-passphrase --key-file=$key "$dev" >/dev/null 2>&1; then
        stays "$dev still opens with the one-time LUKS password on its boot partition"
    fi
    unshare -m sh -c "mount -o remount,rw /boot && { shred -u $key 2>/dev/null || rm -f $key; } && sync && [ ! -e $key ]" ||
        stays "$key could not be removed"
fi
if [ -f /etc/crypttab ]; then sed -i '/^root[[:space:]].*[[:space:]]\/etc\/luks\/root\([[:space:]]\|$\)/d' /etc/crypttab || stays "/etc/crypttab could not be changed"; fi
systemctl disable --quiet @UNIT@ 2>/dev/null || true
rm -f /etc/luks/root /etc/systemd/system/@UNIT@ @NUMBER@ /etc/kiwi-server/first-login.sh || stays "the files of the first login could not be removed"
gone=
for i in 1 2 3 4 5 6 7; do
    if args=$(rpm-ostree kargs 2>/dev/null); then
        k=$(printf '%s\n' "$args" | tr ' ' '\n' | grep -m1 '^rd[.]luks[.]key=[^=]*=/@KEY@:LABEL=boot$' || true)
        if [ -z "$k" ]; then gone=yes; break; fi
        rpm-ostree kargs --delete-if-present="$k" >/dev/null 2>&1 && continue
    fi
    sleep @PAUSE@
done
[ -n "$gone" ] || stays "the kernel argument for the one-time LUKS password could not be removed"
echo clean
'''.replace("@KEY@", BOOT_KEY).replace("@UNIT@", "kiwi-first-login.service").replace("@NUMBER@", "/etc/kiwi-server/first-login")
