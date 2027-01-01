"""Shell fragments for boot images. Paths, globs and commands here come from the image builder."""
import os
import shlex

MARKS = "/etc/kiwi-boot"


def sum_hook(files, keys, extra="", *, marks=MARKS, public='dropbearkey -y -f "$k"'):
    """Fingerprint the inputs, using only the public half of each host key."""
    return r'''#!/bin/sh
# kiwi-server: this boot system's mark, the fingerprint of what kiwi-server puts into it (backlog 535). With `sum`: the one of now
[ "$1" = prereqs ] && exit 0
export LC_ALL=C
sum() {
    for f in @FILES@; do
        if [ -f "$f" ]; then echo "$f"; cat "$f"; fi
    done
    # (keys by their public half: nothing private goes into a fingerprint; one dropbearkey cannot read by its size and time)
    for k in @KEYS@; do
        if [ -f "$k" ]; then echo "$k"; @PUBLIC@ 2>/dev/null | grep '^ssh-' || stat -c 'unread %s %Y' "$k"; fi
    done
@EXTRA@}
mark=$(sum | sha256sum | cut -c1-32)
if [ "${1:-}" = sum ]; then echo "$mark"; exit 0; fi
mkdir -p "$DESTDIR@MARKS@"
: > "$DESTDIR@MARKS@/$mark"
'''.replace("@FILES@", files).replace("@KEYS@", keys).replace("@EXTRA@", extra).replace("@PUBLIC@", public).replace("@MARKS@", marks)


def lock_conf(lock, *, strict=True):
    """The package builder inherits the lock when Kiwi started it."""
    if strict:
        return r"""if [ -z "${KIWI_BOOT_LOCKED:-}" ] && [ -d @DIR@ ]; then
    exec 8>>@LOCK@ || exit 1
    flock -w 900 8 || exit 1
    KIWI_BOOT_LOCKED=1
    export KIWI_BOOT_LOCKED
fi
""".replace("@DIR@", shlex.quote(os.path.dirname(lock))).replace("@LOCK@", shlex.quote(lock))
    return r'''# kiwi-server: one boot system made at a time (backlog 535), kiwi-server's and apt's alike. Not at boot: no such folder there
if [ -z "${KIWI_BOOT_LOCKED:-}" ] && [ -w @DIR@ ] && [ -w @LOCK@ ] && command -v flock >/dev/null 2>&1; then
    exec 8>>@LOCK@
    flock -w 900 8 || true
    # (got or waited out: what runs below, a hook that sources conf.d again, never waits for the lock its parent holds)
    KIWI_BOOT_LOCKED=1
    export KIWI_BOOT_LOCKED
fi
'''.replace("@DIR@", os.path.dirname(lock)).replace("@LOCK@", lock)


def boot_lock(lock, *, busy="Another process is building a boot image."):
    return r"""boot_lock() {
    [ -z "${KIWI_BOOT_LOCKED:-}" ] || return 0
    mkdir -p @DIR@
    exec 9>>@LOCK@
    if ! flock -w 900 9; then echo "@BUSY@" >&2; return 1; fi
    KIWI_BOOT_LOCKED=1; export KIWI_BOOT_LOCKED
}
""".replace("@DIR@", os.path.dirname(lock)).replace("@LOCK@", lock).replace("@BUSY@", busy)


def kernels(boot, prefix, suffix=""):
    """List kernels and images once each. Put the default kernel last."""
    return r"""    kernels() {
        for f in @BOOT@/vmlinuz-* @BOOT@/@PREFIX@*@SUFFIX@; do
            [ -e "$f" ] || continue
            v=${f#@BOOT@/vmlinuz-}; v=${v#@BOOT@/@PREFIX@}@STRIP@
            case $v in *.bak|*.new|*.dpkg-bak|*.dpkg-*|*.old-dkms@EXTRA@) continue ;; esac
            printf '%s\n' "$v"
        done | sort -uV > "$t/all"
        { grep -vxF -e "$boots" "$t/all" || true; grep -xF -e "$boots" "$t/all" || true; } > "$t/order"
    }
""".replace("@BOOT@", boot).replace("@PREFIX@", prefix).replace("@SUFFIX@", suffix).replace(
        "@STRIP@", "; v=${v%" + suffix + "}" if suffix else "").replace("@EXTRA@", "|0-rescue-*|*kdump" if suffix == ".img" else "")


def room(boot, *, reserved=False):
    """Free KiB. Only count reserved blocks for the existing server report."""
    return """    room() { stat -f -c '@BLOCKS@ %S' @BOOT@/ | awk '{ print int($1 * $2 / 1024) }'; }
""".replace("@BOOT@", boot).replace("@BLOCKS@", "%f" if reserved else "%a")


def look(extra=""):
    """Identify an image and any additional copy by inode, length and modification time."""
    return r"""    look() { { stat -c '%i.%s.%Y' "$i" || echo -;@EXTRA@ } 2>/dev/null | tr '\n' /; }""".replace("@EXTRA@", extra)


def _listed(reader, path, *, mark=False):
    if os.path.basename(reader) == "lsinitrd":
        return """awk -v m="%s" '/^-/ && $NF == m { found=1 } END { exit !found }'""" % path
    return 'grep -qxF "%s"' % path if mark else "grep -qx '%s'" % path


def inspect_image(reader, *, marks=MARKS, check_copy="", listing="list"):
    """Read the entire archive before checking the mark. A partial listing can contain the mark."""
    check = _listed(reader, marks.lstrip("/") + "/$now", mark=True)
    return r"""    has() {     # 0: read whole, with the mark of now, and the board's copy is that image; 1 no mark, 2 unread, 3 the copy
        @READER@ "$i" > "$t/@LIST@" 2>/dev/null </dev/null || return 2
        @CHECK@ "$t/@LIST@" || return 1
@COPY@    }
""".replace("@READER@", reader).replace("@CHECK@", check).replace("@COPY@", check_copy).replace("@LIST@", listing)


def note(seen):
    return r"""    note() { awk -v v="$1" '$1 != v' @SEEN@ > @SEEN@.new; echo "$1 $2" >> @SEEN@.new; mv -f @SEEN@.new @SEEN@; }
""".replace("@SEEN@", seen)


def copy_beside(old, backup):
    return f'cp -p "{old}" "{backup}.new" && mv -f "{backup}.new" "{backup}"'


def build(command):
    return r"""            if @BUILD@ > "$t/out" 2>&1 </dev/null; then
                has; r=$?
                # (on the disk before anything counts on it: the old Tang binding goes next, and a power cut may follow)
                case $r in 0) if sync; then state=made; else why=sync; fi ;; 1) why=unmarked ;; 2) why=unread ;; *) why=uinitrd ;; esac
            elif grep -q 'No space left on device' "$t/out"; then why=full
            else why="said $(grep -v '^update-initramfs: Generating\|^I: \|^W: ' "$t/out" | tail -n 1 | tr -cd '[:print:]' | cut -c1-120)"
            fi
""".replace("@BUILD@", command)


def result(reader, server):
    return r"""        if [ -z "$state" ]; then
            note "$v" due
            ssh=-; if @READER@ "$i" 2>/dev/null </dev/null | @CHECK@; then ssh=ssh; fi
            echo "image $v failed $(room) $ssh $why" >> "$t/res"; return
        fi
        note "$v" "$(look) $now"
        echo "image $v $state" >> "$t/res"
""".replace("@READER@", reader).replace("@CHECK@", _listed(reader, server))


SCAN = r"""    : > "$t/res"
    kernels
    while IFS= read -r v; do one "$v"; done < "$t/order"
    # (apt, waiting for this to end, may have put in or taken out a kernel meanwhile: one that came is looked at too, one that
    # went altogether is not said)
    kernels
    while IFS= read -r v; do grep -qF "image $v " "$t/res" || one "$v"; done < "$t/order"
    awk 'NR == FNR { here[$1]; next } $3 != "failed" || $6 != "modules" || ($2 in here)' "$t/all" "$t/res" > "$t/said"
"""


def check_backups(pattern, reader, server, prefix, *, backup):
    """Inspect backups as well as current images. The caller decides what to do with a stale backup."""
    return r"""for f in @PATTERN@; do
    [ -n "$there" ] && [ -f "$f" ] || continue
    case $f in *.new) continue ;; esac
    why=
    if ! @READER@ "$f" 2>/dev/null </dev/null > "$e"; then why=unread
    elif @CHECK@ "$e"; then why=left
    fi
    [ -n "$why" ] || continue
    case $f in
        *.bak|*.dpkg-bak) @BACKUP@ ;;
        *) v=${f#@PREFIX@}; note "$v" due; echo "image $v failed 0 ssh $why"; whole= ;;
    esac
done
""".replace("@PATTERN@", pattern).replace("@READER@", reader).replace("@CHECK@", _listed(reader, server)).replace(
        "@PREFIX@", prefix).replace("@BACKUP@", backup)


def private_build(boot, command, reader, *, marks=MARKS):
    """Build just the selected kernel. The caller holds boot_lock and chooses the space budget.

    The builder writes $i for kernel $v. The reader lists paths, one per line.
    """
    helpers = room(boot) + inspect_image(reader, marks=marks, listing=".list")
    return r'''
build_image() (     # VERSION NAME REQUIRED-KiB MARK
@HELPERS@
    umask 077
    export LC_ALL=C
    v=$1 name=$2 need=$3 now=$4
    case $v in ''|.|..|-*|*[!A-Za-z0-9._+~-]*) exit 1 ;; esac
    case $name in ''|[!A-Za-z0-9]*|*[!A-Za-z0-9._+~-]*) exit 1 ;; esac
    case $need in ''|*[!0-9]*) exit 1 ;; esac
    case $now in ''|*[!0-9a-fA-F]*) exit 1 ;; esac
    [ "$need" -gt 0 ] || exit 1
    [ ! -L "@BOOT@/$name" ] || exit 1
    # The caller holds the lock, so any previous build was interrupted.
    rm -rf -- "@BOOT@"/.kiwi-boot.* || exit 1
    free=$(room)
    [ "$free" -ge "$need" ] || exit 1
    [ "$(stat -f -c %c @BOOT@/)" = 0 ] || [ "$(stat -f -c %d @BOOT@/)" -ge 3 ] || exit 1
    t=
    trap '[ -z "$t" ] || rm -rf -- "$t"' EXIT
    trap 'exit 1' INT TERM HUP
    t=$(mktemp -d @BOOT@/.kiwi-boot.XXXXXXXX) || exit 1
    i=$t/$name
    @COMMAND@ </dev/null || exit 1
    [ -s "$i" ] && [ ! -L "$i" ] && chmod 0600 "$i" && has || exit 1
    sync -f "$i" && mv -fT "$i" "@BOOT@/$name" && sync -f @BOOT@/
)
'''.replace("@HELPERS@\n", helpers).replace("@BOOT@", boot).replace("@COMMAND@", command)


# the boot system holds a private key now: its image unreadable for the machine's users (initramfs.conf(5))
DEBIAN_CONF = "UMASK=0077\n"


# UMASK covers initramfs-tools' own image; Armbian's post-update hook (99-uboot) and flash-kernel make a u-boot copy
# (uInitrd) with the default mode: after every rebuild, by whatever made it, all of them for root only. run-parts takes
# them by name: zz-kiwi-relay after 99-uboot and zz-flash-kernel. A boot partition on FAT (/boot/firmware) has no modes.
def post_update(patterns):
    return r'''#!/bin/sh
# kiwi-server: Boot SSH's host key is in the boot system: its images for root only (backlog 209, 18 Dec 2026)
for f in @IMAGES@; do
    if [ -e "$f" ]; then chmod 0600 "$f"; fi
done
exit 0
'''.replace("@IMAGES@", patterns)
