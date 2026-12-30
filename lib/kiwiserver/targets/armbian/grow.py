"""Grow the encrypted root on first start after the board has grown its partition."""
import re

from ... import luks, remote, util

# An encrypted board (armbian.encrypt): at its first start Armbian grows the partition to the
# disk's size, but not the encrypted volume inside it, so a 64 GB card held an 8 GB root until
# someone ran two commands by hand. stdin: the disk's key (cryptsetup asks for it to resize).
# stdout: `grown MIB`, or why nothing was done.
GROW_SCRIPT = luks._PRELUDE + r'''
IFS= read -r key
printf %s "$key" > "$d/key"
root=$(findmnt -no SOURCE /)
case "$root" in /dev/mapper/*) ;; *) echo "the root is not an encrypted volume"; exit 0 ;; esac
name=${root#/dev/mapper/}
part=$(cryptsetup status "$name" 2>/dev/null | sed -n 's/^ *device: *//p')
[ -b "$part" ] || { echo "the root is not directly on an encrypted volume"; exit 0; }
have=$(blockdev --getsize64 "$root"); room=$(blockdev --getsize64 "$part")
# the volume's header takes 16 MiB; with more than 64 MiB unused the volume was never grown
if [ $((room - have)) -le 67108864 ]; then echo "full size"; exit 0; fi
cryptsetup resize --key-file="$d/key" "$name" || exit 1
resize2fs "$root" >/dev/null 2>&1 || exit 1
echo "grown $(( (room - have) / 1048576 ))"
'''


def grow(host, tgt, key=None):
    """An encrypted board's volume to the size of its disk, once (Armbian's first start grows the
    partition only). Before its role too: the image's root is about 2 GB, and the role's images
    did not fit (a Rock Pi E, 23 Nov 2026)."""
    key = key or luks.current_key(host) or luks.one_time_key(host)
    if not key:
        return False
    grown = re.search(r"^grown (\d+)", remote.run(tgt, GROW_SCRIPT, (key + "\n").encode()).decode(errors="replace"), re.M)
    if grown:
        util.say("%s: its encrypted volume now fills its disk (%d GiB more)" % (host.name, round(int(grown.group(1)) / 1024)))
    return bool(grown)
