#!/bin/bash
# reflink-pieces.sh xfs|btrfs: ONLY in a throwaway VM, as root (xfsprogs or btrfs-progs, python3, filefrag). How long a reflink clone
# of a 1 GB file takes against the pieces (extents) it is in, and that the pages written while an earlier clone existed are what make
# it slow: what a clone for the warm standby would cost a database (tried, not taken: docs/design/scale.md). A file system of its own
# on a loop file, gone at the end
set -eu
[ "$(id -u)" = 0 ] && systemd-detect-virt -q --vm || { echo "reflink-pieces: as root in a throwaway VM" >&2; exit 1; }
fs=$1 top=/srv/kiwi-reflink-pieces img=/srv/kiwi-reflink-pieces.img
mkdir -p $top; truncate -s 6G $img; mkfs.$fs -q $img; mount -o loop,discard $img $top
trap 'umount $top; rm -f $img; rmdir $top' EXIT
dd if=/dev/urandom of=$top/f bs=1M count=1024 status=none; sync
t() { local a; a=$(date +%s%N); cp --reflink=always $top/f $top/c; sync -f $top; echo "$1: $(( ($(date +%s%N) - a) / 1000000 )) ms, $(filefrag $top/f | awk '{print $(NF-2)}') pieces"; }
w() { python3 - "$top/f" "$1" <<'P'
import os, random, sys
fd = os.open(sys.argv[1], os.O_WRONLY); n = int(sys.argv[2]); b = os.urandom(8192)
for _ in range(n):
    os.pwrite(fd, b, random.randrange(131072) * 8192)
os.fsync(fd); os.close(fd)
P
}
t "fresh file"; rm $top/c; sync -f $top
t "again, nothing written"; 
for round in 1 2 3 4 5 6; do
    w 20000; rm $top/c; sync -f $top          # (20000 pages written while the clone was there)
    t "round $round, 20000 pages written while a clone was there"
done
rm $top/c; sync -f $top; w 20000; t "20000 pages written with no clone there"
