"""The kernel images, network, Clevis and Dropbear hooks of initramfs-tools."""
import os

from ... import bootopen, util
from .relay import DEBIAN_PRIVATE

DEBIAN_PACKAGES = "clevis clevis-luks clevis-initramfs"

# Debian and Armbian: every kernel the boot menu offers starts with a boot system made from what is on the disk now (backlog
# 535; a test machine, 26 Dec 2026: `update-initramfs -u` makes the newest kernel's only, and after Boot SSH off and on again the older
# kernel's had none: started with that one, the machine waited at its screen). Each image is looked at, never what a run
# changed: SUM_HOOK marks it with the fingerprint of what kiwi-server puts into boot systems, and one without the mark of now is
# made again, so a machine an older release left so is put right by its next apply. One that is not made (a full /boot:
# update-initramfs keeps the old image) is said with why, and the others are made all the same. An image read once is kept in
# BOOT_SEEN by its inode, size and time with its mark: an apply that changes nothing reads none.
SUM_HOOK_PATH = "/etc/initramfs-tools/hooks/kiwi-boot-sum"
BOOT_SEEN = "/var/lib/kiwi-server/boot-images"
BOOT_LOCK = "/var/lib/kiwi-server/boot-images.lock"
SUM_HOOK = r'''#!/bin/sh
# kiwi-server: this boot system's mark, the fingerprint of what kiwi-server puts into it (backlog 535). With `sum`: the one of now
[ "$1" = prereqs ] && exit 0
export LC_ALL=C
sum() {
    for f in /etc/initramfs-tools/hooks/kiwi-* /etc/initramfs-tools/scripts/*/kiwi-* /etc/initramfs-tools/conf.d/kiwi-* \
             /etc/dropbear/initramfs/authorized_keys /etc/dropbear/initramfs/dropbear.conf /etc/dropbear-initramfs/authorized_keys \
             /etc/dropbear-initramfs/config /etc/kiwi-server/boot-relay/targets /etc/kiwi-server/boot-relay/hosts/*; do
        if [ -f "$f" ]; then echo "$f"; cat "$f"; fi
    done
    # (keys by their public half: nothing private goes into a fingerprint; one dropbearkey cannot read by its size and time)
    for k in /etc/dropbear/initramfs/dropbear_*_host_key /etc/dropbear-initramfs/dropbear_*_host_key /etc/kiwi-server/boot-relay/key; do
        if [ -f "$k" ]; then echo "$k"; dropbearkey -y -f "$k" 2>/dev/null | grep '^ssh-' || stat -c 'unread %s %Y' "$k"; fi
    done
    # the hooks there are, by name: a package that came or went (dropbear-initramfs, clevis's), not its version, which makes
    # its own boot system; and the TPM's part of Clevis (Self-unlock), which clevis's hook takes when it is there
    ls -1 /usr/share/initramfs-tools/hooks /etc/initramfs-tools/hooks 2>/dev/null || true
    if [ -e /usr/bin/clevis-decrypt-tpm2 ]; then echo tpm2; fi
}
mark=$(sum | sha256sum | cut -c1-32)
if [ "${1:-}" = sum ]; then echo "$mark"; exit 0; fi
mkdir -p "$DESTDIR/etc/kiwi-boot"
: > "$DESTDIR/etc/kiwi-boot/$mark"
'''
# One boot system made at a time on the machine: kiwi-server's scripts take BOOT_LOCK before they change what goes into one
# (boot_lock) and hold it to their end; every other mkinitramfs, apt's and unattended-upgrades' (a new kernel, a package's
# trigger) too, takes it by this file, which mkinitramfs reads at its start (initramfs.conf(5)), and holds it while it makes
# its image. Ours are told by KIWI_BOOT_LOCKED. At boot, where the file is read again, there is no such folder. Not covered:
# what runs after mkinitramfs in an update-initramfs of apt's (its post-update hooks: Armbian's uInitrd), which the check of
# each image finds at the next apply.
LOCK_CONF_PATH = "/etc/initramfs-tools/conf.d/kiwi-boot-lock"
LOCK_CONF = r'''# kiwi-server: one boot system made at a time (backlog 535), kiwi-server's and apt's alike. Not at boot: no such folder there
if [ -z "${KIWI_BOOT_LOCKED:-}" ] && [ -w @DIR@ ] && [ -w @LOCK@ ] && command -v flock >/dev/null 2>&1; then
    exec 8>>@LOCK@
    flock -w 900 8 || true
    # (got or waited out: what runs below, a hook that sources conf.d again, never waits for the lock its parent holds)
    KIWI_BOOT_LOCKED=1
    export KIWI_BOOT_LOCKED
fi
'''.replace("@DIR@", os.path.dirname(BOOT_LOCK)).replace("@LOCK@", BOOT_LOCK)
# The shell functions boot_lock (see above; in a script before its first file for the boot system) and boot_images: stdout
# "image VERSION ok|made" or "image VERSION failed FREE-KB SSH WHY" for each kernel, then "image-boots VERSION", the one it
# starts by default; it fails when one was not made. SSH: "ssh" when the image it has (the one before) holds Boot SSH's server, else "-". WHY: full
# (the boot partition), said TEXT (update-initramfs's last line), unread (lsinitramfs failed on it), unmarked, uinitrd (the
# board's copy is not that image), modules (gone: nothing to make it from), link (/boot/uInitrd); for "-": none, busy, sum;
# for "?": name. A failed boot_lock (15 minutes) fails the script. Armbian's kernel package links /boot/Image to the kernel installed last, its post-update hook (99-uboot)
# links /boot/uInitrd to the uInitrd made last: that kernel's is made last, and the link set back to it after another kernel's
# (the board's own hook, read on an Orange Pi 4 LTS, 26 Dec 2026). GRUB starts the newest.
BOOT_IMAGES = r'''
boot_lock() {
    [ -z "${KIWI_BOOT_LOCKED:-}" ] || return 0
    mkdir -p @DIR@
    exec 9>>@LOCK@
    if ! flock -w 900 9; then echo "another apply makes its boot systems now (15 minutes waited): the next apply tries again" >&2; return 1; fi
    KIWI_BOOT_LOCKED=1; export KIWI_BOOT_LOCKED
}
pkg_state() { dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true; }
pkg_in() {      # PACKAGE...: each in, not only known (a purge that stopped halfway leaves "config-files"); its triggers may wait
    for p; do case $(pkg_state "$p") in installed|triggers-awaited|triggers-pending) ;; *) return 1 ;; esac; done
}
dpkg_left() {   # before boot_lock: what a full /boot left half done (the lab, 26 Dec 2026: initramfs-tools "half-configured"
    # after its trigger failed; apt's next run ends it, an apply with nothing to install ran none)
    case $(pkg_state initramfs-tools) in half-configured|triggers-pending|triggers-awaited)
        DEBIAN_FRONTEND=noninteractive dpkg --configure --pending >/dev/null 2>&1 </dev/null || true ;;
    esac
}
boot_images() {
    boot_lock || return 1
    mkdir -p /etc/initramfs-tools/hooks /etc/initramfs-tools/conf.d
    put() {     # FILE MODE, its text on stdin
        cat > "$1.new"
        if cmp -s "$1.new" "$1" && [ "$(stat -c %a "$1")" = "$2" ]; then rm -f "$1.new"; else chmod "$2" "$1.new"; mv -f "$1.new" "$1"; fi
    }
    put @HOOK@ 755 <<'KIWI_SUM_EOF'
@SUM_HOOK@KIWI_SUM_EOF
    put @LOCKCONF@ 644 <<'KIWI_SUM_EOF'
@LOCK_CONF@KIWI_SUM_EOF
    now=$(sh @HOOK@ sum) || now=
    [ -n "$now" ] || { echo "image - failed 0 - sum"; return 1; }
    touch @SEEN@
    rm -f /boot/initrd.img-*.new        # (an update-initramfs cut halfway: its image beside the old one, never the one started)
    boots=
    if [ -L /boot/Image ]; then boots=$(readlink /boot/Image); boots=${boots##*/}; boots=${boots#vmlinuz-}; fi
    uboot=
    if [ -e /etc/initramfs/post-update.d/99-uboot ] || [ -L /boot/uInitrd ]; then uboot=1; fi
    t=$(mktemp -d)
    kernels() {
        for f in /boot/vmlinuz-* /boot/initrd.img-*; do
            [ -e "$f" ] || continue
            v=${f#/boot/vmlinuz-}; v=${v#/boot/initrd.img-}
            case $v in *.bak|*.new|*.dpkg-bak|*.dpkg-*|*.old-dkms) continue ;; esac
            printf '%s\n' "$v"
        done | sort -uV > "$t/all"
        { grep -vxF -e "$boots" "$t/all" || true; grep -xF -e "$boots" "$t/all" || true; } > "$t/order"
    }
    room() { stat -f -c '%f %S' /boot/ | awk '{ print int($1 * $2 / 1024) }'; }
    look() { { stat -c '%i.%s.%Y' "$i" || echo -; if [ -n "$uboot" ]; then stat -c '%i.%s.%Y' "$u" || echo -; fi; } 2>/dev/null | tr '\n' /; }
    has() {     # 0: read whole, with the mark of now, and the board's copy is that image; 1 no mark, 2 unread, 3 the copy
        lsinitramfs "$i" > "$t/list" 2>/dev/null </dev/null || return 2
        grep -qxF "etc/kiwi-boot/$now" "$t/list" || return 1
        [ -z "$uboot" ] || { [ -f "$u" ] && [ "$(stat -c %s "$u")" = "$(( $(stat -c %s "$i") + 64 ))" ] && [ "$(tail -c +65 "$u" | sha256sum)" = "$(sha256sum < "$i")" ]; } || return 3
    }
    note() { awk -v v="$1" '$1 != v' @SEEN@ > @SEEN@.new; echo "$1 $2" >> @SEEN@.new; mv -f @SEEN@.new @SEEN@; }
    back() {    # Armbian: /boot/uInitrd to the image of the kernel it starts, after another one's was made
        if [ -n "$boots" ] && [ -L /boot/uInitrd ] && [ -f "/boot/uInitrd-$boots" ]; then
            l=$(readlink /boot/uInitrd); [ "${l##*/}" = "uInitrd-$boots" ] || ln -sfn "uInitrd-$boots" /boot/uInitrd
        fi
    }
    one() {
        v=$1 i=/boot/initrd.img-$1 u=/boot/uInitrd-$1 k=/boot/.kiwi-uInitrd-$1 state='' why=''
        case $v in -*|*[!A-Za-z0-9._+~-]*) grep -q '^image ? ' "$t/res" || echo "image ? failed $(room) - name" >> "$t/res"; return ;; esac
        if [ ! -d "/lib/modules/$v" ]; then echo "image $v failed $(room) - modules" >> "$t/res"; return; fi
        [ -z "$uboot" ] || [ ! -f "$k" ] || mv -f "$k" "$u"          # (cut off in the middle of the write below)
        st=$(look)
        if awk -v v="$v" -v s="$st $now" '$1 == v && substr($0, length(v) + 2) == s { f = 1 } END { exit !f }' @SEEN@; then state=ok
        elif ! awk -v v="$v" '$1 == v && $2 == "due" { f = 1 } END { exit !f }' @SEEN@ && has; then state=ok
        elif [ -n "$uboot" ] && [ -f "$u" ] && ! { cp -p "$u" "$k.new" && mv -f "$k.new" "$k"; } 2>/dev/null; then
            # (the board's hook writes over the file the board starts from: without room for a copy of it, it stays as it is)
            rm -f "$k.new"; why=full
        else
            if update-initramfs -u -k "$v" > "$t/out" 2>&1 </dev/null; then
                has; r=$?
                # (on the disk before anything counts on it: the old Tang binding goes next, and a power cut may follow)
                case $r in 0) if sync; then state=made; else why=sync; fi ;; 1) why=unmarked ;; 2) why=unread ;; *) why=uinitrd ;; esac
            elif grep -q 'No space left on device' "$t/out"; then why=full
            else why="said $(grep -v '^update-initramfs: Generating\|^I: \|^W: ' "$t/out" | tail -n 1 | tr -cd '[:print:]' | cut -c1-120)"
            fi
            # a write that broke off: the one that worked comes back
            if [ -f "$k" ]; then if [ -n "$state" ] || [ "$why" = unmarked ]; then rm -f "$k"; else mv -f "$k" "$u"; fi; fi
            [ "$v" = "$boots" ] || back
        fi
        if [ -z "$state" ]; then
            note "$v" due
            ssh=-; if lsinitramfs "$i" 2>/dev/null </dev/null | grep -qx 'usr/sbin/dropbear'; then ssh=ssh; fi
            echo "image $v failed $(room) $ssh $why" >> "$t/res"; return
        fi
        note "$v" "$(look) $now"
        echo "image $v $state" >> "$t/res"
    }
    : > "$t/res"
    kernels
    while IFS= read -r v; do one "$v"; done < "$t/order"
    # (apt, waiting for this to end, may have put in or taken out a kernel meanwhile: one that came is looked at too, one that
    # went altogether is not said)
    kernels
    while IFS= read -r v; do grep -qF "image $v " "$t/res" || one "$v"; done < "$t/order"
    awk 'NR == FNR { here[$1]; next } $3 != "failed" || $6 != "modules" || ($2 in here)' "$t/all" "$t/res" > "$t/said"
    back
    if [ -n "$boots" ] && [ -L /boot/uInitrd ] && [ "$(readlink /boot/uInitrd | sed 's#.*/##')" != "uInitrd-$boots" ]; then
        echo "image $boots failed $(room) - link" >> "$t/said"
    fi
    [ -s "$t/said" ] || echo "image - failed $(room) - none" > "$t/said"
    cat "$t/said"
    echo "image-boots ${boots:-$(tail -n 1 "$t/all")}"
    bad=$(grep -c ' failed ' "$t/said" || true)
    rm -rf "$t"
    [ "$bad" = 0 ]
}
'''.replace("@SUM_HOOK@", SUM_HOOK).replace("@LOCK_CONF@", LOCK_CONF).replace("@HOOK@", SUM_HOOK_PATH).replace("@SEEN@", BOOT_SEEN) \
    .replace("@LOCKCONF@", LOCK_CONF_PATH).replace("@LOCK@", BOOT_LOCK).replace("@DIR@", os.path.dirname(BOOT_LOCK))

# Debian's initramfs has no network unless told. stdin: the IP= value, with IFACE for the
# interface that holds the default route.
PREPARE_DEBIAN = r'''
set -eu
IFS= read -r ip
IFS= read -r want_dev || true      # network.interface, or nothing
# (before its packages: what they put in or take out goes into the mark, the lab of 26 Dec 2026)
boot_lock || exit 1
dpkg_left
# (its install makes the running kernel's boot system at once, which fails on a full /boot once the packages are in: every
# kernel's is looked at below. apt may run already: it is waited for)
if ! pkg_in %s; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o DPkg::Lock::Timeout=300 %s >/dev/null </dev/null || pkg_in %s
fi
dev=$want_dev
[ -n "$dev" ] || dev=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
[ -n "$dev" ] || { echo "no default route to take the interface from" >&2; exit 1; }
want="IP=$(printf %%s "$ip" | sed "s/IFACE/$dev/")"
f=/etc/initramfs-tools/conf.d/kiwi-unlock
changed=
if [ "$(cat "$f" 2>/dev/null)" != "$want" ]; then
    printf '%%s\n' "$want" > "$f"
    changed=1
fi
# a ring that does not answer is given up on after seconds: without a limit one request
# that is swallowed holds the unlock up for minutes, one that is never answered for ever
h=/etc/initramfs-tools/hooks/kiwi-ring-timeouts
hook='#!/bin/sh
[ "$1" = prereqs ] && exit 0
mkdir -p "$DESTDIR/root"
printf "connect-timeout = 5\\nmax-time = 20\\n" > "$DESTDIR/.curlrc"
cp "$DESTDIR/.curlrc" "$DESTDIR/root/.curlrc"
'
# both without their last newline ($(…) drops it from the file): equal when nothing changed
if [ "$(cat "$h" 2>/dev/null)" != "$(printf '%%s' "$hook")" ]; then
    printf '%%s\n' "$hook" > "$h"
    chmod 0755 "$h"
    changed=1
fi
# what Clevis says at boot, kept (bootopen.CLEVIS_HOOK)
w=/etc/initramfs-tools/hooks/kiwi-clevis-word
cat > "$w.new" <<'KIWI_EOF'
CLEVIS_HOOK_HEREKIWI_EOF
if [ "$(cat "$w.new")" = "$(cat "$w" 2>/dev/null)" ]; then rm -f "$w.new"; else chmod 0755 "$w.new"; mv -f "$w.new" "$w"; changed=1; fi
boot_images || true
if [ -n "$changed" ]; then echo updated; fi
''' % ((DEBIAN_PACKAGES,) * 3)
PREPARE_DEBIAN = BOOT_IMAGES + PREPARE_DEBIAN.replace("CLEVIS_HOOK_HERE", bootopen.CLEVIS_HOOK)

# a forwarded ring listens on 127.0.0.1, and Debian's initramfs leaves the loopback down
LOOPBACK_HOOK = '#!/bin/sh\n[ "$1" = prereqs ] && exit 0\nip link set lo up'
LOOPBACK_PATH = "/etc/initramfs-tools/scripts/init-premount/kiwi-loopback"

# An SSH server in Debian's initramfs, for a machine nothing can reach at boot but a person.
# stdin: the keys that may log in.
PREPARE_DROPBEAR = r'''
set -eu
keys=$(cat)
# (before its package: what it puts in goes into the mark, the lab of 26 Dec 2026)
boot_lock || exit 1
changed=
''' + DEBIAN_PRIVATE.replace("%", "%%") + r'''
dpkg_left
# (in, not only known: a purge that stopped halfway leaves it "config-files". Its install makes the running kernel's boot
# system at once, which fails on a full /boot once the package is in: every kernel's is looked at below and said by its name)
if ! pkg_in dropbear-initramfs; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q -o DPkg::Lock::Timeout=300 dropbear-initramfs >/dev/null </dev/null \
        || pkg_in dropbear-initramfs
fi
d=/etc/dropbear/initramfs
# the files below first, then every kernel's boot system made with them where it lacks them (boot_images: a failed
# update-initramfs, /boot full, or a cut is found by the image, not by what this run changed; the review of 24 Dec 2026)
if [ "$(cat $d/authorized_keys 2>/dev/null)" != "$keys" ]; then
    printf '%%s\n' "$keys" > $d/authorized_keys; chmod 0600 $d/authorized_keys; changed=1
fi
want='%s'
if [ "$(cat $d/dropbear.conf 2>/dev/null)" != "$want" ]; then
    printf '%%s\n' "$want" > $d/dropbear.conf; changed=1
fi
h=%s
hook='%s'
if [ "$(cat $h 2>/dev/null)" != "$hook" ]; then
    printf '%%s\n' "$hook" > $h; chmod 0755 $h; changed=1
fi
%s
[ -z "$changed" ] || echo "its files for the boot system changed" >&2
boot_images || true
dropbearkey -y -f $d/dropbear_ed25519_host_key | grep '^ssh-ed25519' | cut -d' ' -f1,2
v=$(dropbear -V 2>&1 | grep -o 'v[0-9][0-9.]*' | head -1); echo "dropbear ${v#v}"
'''

# Boot SSH turned off (unlock.ssh: false; backlog 535, the owner of 26 Dec 2026: "completely removed or just disabled?"): out of
# the boot system with the next apply. What PREPARE_DROPBEAR and the tunnel (bootrelay.DEBIAN_PART) put there goes, and every
# kernel's boot system is made again without it: its SSH server, the keys that may log in, its host key, the tunnel's key and
# its dial scripts. Each image is looked at every time (boot_images: one an older release made, or one a run cut off left, is
# found by itself), and "removed" is said once, when every kernel's image was read without Boot SSH's server, the copies
# update-initramfs keeps of an image before (backup_initramfs=yes: initrd.img-VERSION.bak) that still hold it are gone, and
# the package is purged. Until then the mark stays and the next apply tries again. stdout: "removed", "purge failed WHY",
# and boot_images's lines.
REMOVE_DROPBEAR = BOOT_IMAGES + r'''
set -eu
it=/etc/initramfs-tools
due=/var/lib/kiwi-server/boot-ssh-off.due
files="@LOOPBACK@ $it/hooks/kiwi-relay $it/scripts/init-premount/kiwi-relay $it/scripts/init-bottom/kiwi-relay $it/conf.d/kiwi-relay @POST_UPDATE@"
# (all of it under the lock: a second apply waits and finds it gone, its package's purge changes what goes into the mark)
boot_lock || exit 1
dpkg_left
there=
case $(pkg_state dropbear-initramfs) in ''|not-installed) ;; *) there=1 ;; esac
for f in $files /etc/dropbear/initramfs /etc/dropbear-initramfs @ON_MACHINE@ $due; do if [ -e "$f" ]; then there=1; fi; done
if [ -n "$there" ]; then
    : > $due
    # The mark for a boot without SSH must be made without its UMASK file. Until every image is clear, keep the protection.
    still_private() {
        [ -e "$due" ] || return 0
''' + DEBIAN_PRIVATE + r'''
    }
    trap still_private EXIT
fi
# (its purge makes the running kernel's boot system at once: on a full /boot that fails once its hook is gone, the package left
# "config-files" for the next apply. Every kernel's is looked at below and said by its name)
purged=yes e=$(mktemp)
case $(pkg_state dropbear-initramfs) in ''|not-installed) ;; *)
    if ! DEBIAN_FRONTEND=noninteractive apt-get purge -y -q -o DPkg::Lock::Timeout=300 dropbear-initramfs >/dev/null 2>"$e" </dev/null; then
        purged="$(grep -v '^W: ' "$e" | tail -n 1 | tr -cd '[:print:]' | cut -c1-120)"
        [ -n "$purged" ] || purged="apt-get failed"
        # its hook still there: every boot system made now would have it again
        if [ -e /usr/share/initramfs-tools/hooks/dropbear ]; then rm -f "$e"; echo "purge failed $purged"; exit 0; fi
    fi ;;
esac
# (Debian 12 and later keep its files in /etc/dropbear/initramfs, older ones and Armbian's in /etc/dropbear-initramfs)
rm -rf /etc/dropbear/initramfs /etc/dropbear-initramfs @ON_MACHINE@
for f in $files; do rm -f "$f"; done
whole=1
boot_images || whole=
[ -n "$whole" ] || { rm -f "$e"; exit 0; }
# when it had it: what each image holds, read: no SSH server in any (the mark says what went in); a copy of one before that
# has it goes
for f in /boot/initrd.img-*; do
    [ -n "$there" ] && [ -f "$f" ] || continue
    case $f in *.new) continue ;; esac
    why=
    if ! lsinitramfs "$f" 2>/dev/null </dev/null > "$e"; then why=unread
    elif grep -qx 'usr/sbin/dropbear' "$e"; then why=left
    fi
    [ -n "$why" ] || continue
    case $f in
        *.bak|*.dpkg-bak) rm -f "$f" ;;
        *) v=${f#/boot/initrd.img-}; note "$v" due; echo "image $v failed 0 ssh $why"; whole= ;;
    esac
done
rm -f "$e"
[ -n "$whole" ] || exit 0
if [ "$purged" != yes ]; then echo "purge failed $purged"; exit 0; fi
rm -f $due
if [ -n "$there" ]; then echo removed; fi
'''

# Debian's and Armbian's boot system asks the TPM only with clevis-tpm2 in it: every kernel's is looked at and made where it lacks
# that (unlock.BOOT_IMAGES), and the one it starts by default must have it, or Self-unlock is not turned on
PREPARE_TPM = r'''
boot_lock || { echo "no initramfs"; exit 0; }
dpkg_left
need=""
for p in clevis clevis-luks clevis-initramfs clevis-tpm2; do pkg_in "$p" || need="$need $p"; done
w=/etc/initramfs-tools/hooks/kiwi-clevis-word
if [ -n "$need" ]; then
    get() { DEBIAN_FRONTEND=noninteractive apt-get -q -o DPkg::Lock::Timeout=120 "$@" >/dev/null </dev/null; }     # (its updates may run)
    # shellcheck disable=SC2086
    get install -y $need 2>/dev/null || { get update && get install -y $need; } || { echo "no packages"; exit 0; }
fi
cat > "$w.new" <<'KIWI_EOF'
CLEVIS_HOOK_HEREKIWI_EOF
if [ "$(cat "$w.new")" = "$(cat "$w" 2>/dev/null)" ]; then rm -f "$w.new"; else chmod 0755 "$w.new"; mv -f "$w.new" "$w"; fi
said=$(boot_images 2>/dev/null) || true
boots=$(printf '%s\n' "$said" | sed -n 's/^image-boots //p')
# (a board's link to its boot image that stayed on another kernel is said beside the image itself: unlock.BOOT_IMAGES)
if [ -z "$boots" ] || printf '%s\n' "$said" | grep -q "^image $boots failed " \
        || ! printf '%s\n' "$said" | grep -qxF -e "image $boots ok" -e "image $boots made"; then echo "no initramfs"; exit 0; fi
'''.replace("CLEVIS_HOOK_HERE", bootopen.CLEVIS_HOOK)

# why boot_images did not make a kernel's boot system, as a person reads it
IMAGE_WHY = {"full": "the boot partition is full", "unread": "lsinitramfs could not read it", "unmarked": "kiwi-server's part "
             "did not go into it", "uinitrd": "its uInitrd is not that image", "modules": "its kernel's modules are gone",
             "link": "/boot/uInitrd points at another kernel's image", "sync": "it could not be written to the disk", "left": "it still has Boot SSH's server"}
NOT_LOOKED = {"none": "no kernel in /boot with its modules", "sum": "kiwi-server's mark for them could not be worked out",
              "name": "a kernel in /boot has a name kiwi-server does not take"}



def images_said(host, out, said=None):
    """What boot_images said of a Debian or Armbian machine's boot systems (stdout of a script with BOOT_IMAGES): each one that
    was not made is said by its kernel and why, once an apply (`said`: the kernels said already). The kernels whose boot system
    is not as set ("-": not looked at), and whether the one it starts by default is one of them; kept for the apply's end
    (images_left)."""
    text = out.decode(errors="replace").splitlines()
    lines = [ln.split() for ln in text if ln.startswith("image ")]
    boots = next((ln.split()[1] for ln in text if ln.startswith("image-boots ") and len(ln.split()) > 1), "")
    left = [w[1] for w in lines if w[2:3] == ["failed"]]
    said = set() if said is None else said
    on = host.cfg["unlock"].get("ssh")
    for w in lines:
        if w[2:3] != ["failed"] or w[1] in said:
            continue
        said.add(w[1])
        why = w[5:] or [""]
        if w[1] in ("-", "?"):
            util.warn("%s: %s: its boot systems were not looked at. The next apply tries again"
                      % (host.name, NOT_LOOKED.get(why[0], "they were not read")))
            continue
        room = (int(w[3]) >> 10) if len(w) > 3 and w[3].isdigit() else None
        if why[0] == "said":
            what = "update-initramfs failed%s" % (": " + " ".join(why[1:]) if why[1:] else "")
        else:
            what = IMAGE_WHY.get(why[0], "it was not read")
        if why[0] == "full" and room is not None:
            what += " (%d MB free)" % room
        after = (" Started with that kernel, Unlock disk may not reach it." if on
                 else " Started with that kernel, it still has Boot SSH." if w[4:5] == ["ssh"] else "")
        util.warn("%s: its boot system for kernel %s was not made anew: %s.%s The next apply tries again"
                  % (host.name, w[1], what, after))
    host._boot_left = (left, bool(left) and (left == ["-"] or boots in left or "-" in left or "?" in left))
    return host._boot_left
