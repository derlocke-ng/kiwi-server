"""The network backup on each machine's boot partition (backlog 365, piece 3; docs/design/emergency-recovery.md): the same
file as the offsite host gets, one copy, only where /boot is a partition of its own and keeps room for the system's updates,
a read-only /boot written in a mount namespace of its own. The machine side runs here against a folder that stands in for
/boot, with findmnt, unshare and mount stood in for (df, find and sync where a test says so); tests/drills/boot-copy-vm.py
proves it on Fedora CoreOS and Debian."""
import os
import shutil
import subprocess
import time
import unittest
from unittest import mock

import yaml

from kiwiserver import backup, cli, config, emergency, fleetstate, remote, store as storemod
from test_kiwiserver import StoreBase, have, write

AGE = have("age") and have("age-keygen")
NAME = "20261226T030000Z.age"
COPY = b"age-encryption.org/v1\n" + b"x" * 1002          # (1 KB, as an age file begins)
# findmnt: the mounts at /boot (FSTYPE VFS-OPTIONS FS-OPTIONS FSROOT MAJ:MIN, bottom mount first) from the file FAKE_STATE (FAKE_MNT
# at the start), in the columns -o asks for; FAKE_ALL's for a list of every mount (MAJ:MIN VFS-OPTIONS), without -r its first column
# padded as findmnt pads it
STUBS = {
    "findmnt": '#!/bin/sh\no=; mp=; prev=\nfor a in "$@"; do [ "$prev" != -o ] || o=$a; [ "$a" != --mountpoint ] || mp=1; prev=$a; done\n'
               'if [ -n "$mp" ]; then t=$(cat "$FAKE_STATE" 2>/dev/null); [ -n "$t" ] || exit 1\n'
               '    printf \'%s\\n\' "$t" | awk -v o="$o" \'BEGIN { c["FSTYPE"] = 1; c["VFS-OPTIONS"] = 2; c["FS-OPTIONS"] = 3; c["FSROOT"] = 4;'
               ' c["MAJ:MIN"] = 5; n = split(o, w, ",") } { split($0, a, " "); s = ""; for (i = 1; i <= n; i++) s = s (i > 1 ? " " : "") a[c[w[i]]];'
               ' print s }\'; exit 0; fi\n'
               't=${FAKE_ALL:-}\n[ -n "$t" ] || exit 1\n'
               'case " $* " in *" -r "*) printf \'%s\\n\' "$t" ;; *) printf \'%s\\n\' "$t" | awk \'{ l[NR] = $0; if (length($1) > w) w = length($1) }'
               ' END { for (i = 1; i <= NR; i++) { split(l[i], a, " "); printf "%-" w "s %s\\n", a[1], substr(l[i], length(a[1]) + 2) } }\' ;; esac\n',
    "unshare": '#!/bin/sh\necho "unshare $1 $2 $3" >> "$FAKE_LOG"\nshift 3\nexec "$@"\n',
    # FAKE_RO: no mount works; FAKE_NO_BACK: remount,ro does not (a file open for writing there, EBUSY). What the host sees of the mount
    # on top changes as the kernel changes it: remount,rw (in the namespace) lifts the file system's flag, remount,ro sets both, a bind
    # remount in the namespace changes nothing outside it
    "mount": '#!/bin/sh\necho "mount $*" >> "$FAKE_LOG"\ncase "$*" in *remount,ro*) [ -z "${FAKE_NO_BACK:-}" ] || exit 32 ;; esac\n'
             '[ -z "${FAKE_RO:-}" ] || exit 32\n'
             'case "$*" in *remount,bind,rw*) exit 0 ;; *remount,rw*) k=rw ;; *remount,ro*) k=ro ;; *) exit 0 ;; esac\n'
             'awk -v k="$k" \'function fl(o, v,   n, p, i, s) { n = split(o, p, ","); s = ""; for (i = 1; i <= n; i++) { if (p[i] == "ro" || p[i] == "rw") p[i] = v;'
             ' s = s (i > 1 ? "," : "") p[i] }; return s } { l[NR] = $0 } END { for (i = 1; i <= NR; i++) { if (i == NR) { split(l[i], a, " ");'
             ' if (k == "ro") a[2] = fl(a[2], "ro"); a[3] = fl(a[3], k); l[i] = a[1] " " a[2] " " a[3] " " a[4] " " a[5] } print l[i] } }\' "$FAKE_STATE" > "$FAKE_STATE.n"\n'
             'mv "$FAKE_STATE.n" "$FAKE_STATE"\n',
    # FAKE_MOUNTED: the one folder that is a mount point
    "mountpoint": '#!/bin/sh\neval p=\\${$#}\n[ "$p" != "${FAKE_MOUNTED:-/nowhere}" ] || exit 0\n[ -d "$p" ] && exit 32\nexit 1\n',
    # FAKE_DF_K: KB free without our folder's files (FAKE_TAKEN_K fewer once FAKE_TAKEN_ON is there: the system took it); FAKE_DF_FAIL_ON:
    # df fails once that file of ours is there
    "df": '#!/bin/sh\ncase " ${FAKE_FAIL:-} " in *" df "*) exit 1 ;; esac\neval b=\\${$#}\n'
          '[ -z "${FAKE_DF_FAIL_ON:-}" ] || [ ! -f "$b/kiwi-network-backup/$FAKE_DF_FAIL_ON" ] || exit 1\n[ -n "${FAKE_DF_K:-}" ] || exec "$REAL_DF" "$@"\n'
          'u=$("$REAL_FIND" "$b/kiwi-network-backup" -type f -printf \'%s\\n\' 2>/dev/null | awk \'{ s += $1 } END { print int(s / 1024) }\')\n'
          '[ -n "${FAKE_TAKEN_ON:-}" ] && [ -f "$b/kiwi-network-backup/$FAKE_TAKEN_ON" ] && u=$(( u + FAKE_TAKEN_K ))\n'
          'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\necho "fake 1000000 $u $(( FAKE_DF_K - u )) 1% $b"\n',
    "find": '#!/bin/sh\ncase " ${FAKE_FAIL:-} " in *" find "*) exit 1 ;; esac\nexec "$REAL_FIND" "$@"\n',
    # FAKE_SUM_BAD_AT: the Nth sum of a run is wrong (3: the copy in its place, read back; after the one that came and the incoming file)
    "sha256sum": '#!/bin/sh\nif [ -n "${FAKE_SUM_BAD_AT:-}" ]; then n=$(( $(cat "$FAKE_STATE.sums" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$FAKE_STATE.sums"\n'
                 '    if [ "$n" = "$FAKE_SUM_BAD_AT" ]; then cat > /dev/null; printf "%064d  -\\n" 0; exit 0; fi\nfi\nexec "$REAL_SHA256SUM" "$@"\n',
    "sync": '#!/bin/sh\nif [ "${1:-}" != -f ]; then case " ${FAKE_FAIL:-} " in *" sync "*) exit 1 ;; esac; [ -z "${FAKE_SLOW:-}" ] || sleep "$FAKE_SLOW"; fi\n'
            'exec "$REAL_SYNC" "$@"\n',
    # (an I/O error: a copy that does not read, one that does not go)
    "head": '#!/bin/sh\ncase " ${FAKE_FAIL:-} " in *" head "*) exit 1 ;; esac\nexec "$REAL_HEAD" "$@"\n',
    "rm": '#!/bin/sh\ncase " ${FAKE_FAIL:-} " in *" rm "*) exit 1 ;; esac\nexec "$REAL_RM" "$@"\n',
    # the file system's block size (FAKE_BS bytes; df here counts bytes)
    "stat": '#!/bin/sh\n[ "$1 $2 $3" != "-f -c %S" ] || { echo "$FAKE_BS"; exit 0; }\nexec "$REAL_STAT" "$@"\n',
}


class Machine:
    """A machine as backup.store_boot meets it: the script with sh, here, against a folder in place of /boot."""
    def __init__(self, tmp, mnt="ext4 rw,relatime rw,seclabel / 8:1", ro=False, sent=None, ostree=False, **env):
        self.boot, self.work, self.bin, self.log = (os.path.join(tmp, d) for d in ("boot", "work", "stubs", "log"))
        self.mark = os.path.join(tmp, "ostree-booted")
        for d in (self.boot, self.work, self.bin):
            os.makedirs(d, exist_ok=True)
        if ostree:
            write(self.mark, "")
        for name, text in STUBS.items():
            write(os.path.join(self.bin, name), text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.state = os.path.join(tmp, "mounts")
        write(self.state, mnt + "\n" if mnt else "")
        self.env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], FAKE_STATE=self.state, FAKE_LOG=self.log,
                        FAKE_RO="1" if ro else "", FAKE_BS="1", **{"REAL_" + x.upper(): shutil.which(x) for x in ("df", "find", "sync", "head", "rm", "stat", "sha256sum")})
        self.env.update(env)
        self.env.setdefault("FAKE_ALL", " ".join(mnt.splitlines()[-1].split()[4:5] + mnt.splitlines()[-1].split()[1:2]) if mnt else "")
        self.sent, self.scripts, self.cwd = sent, [], None

    def __call__(self, tgt, script, data, runner, timeout=None):
        self.scripts.append((tgt, timeout, data))
        r = subprocess.run(["sh", "-c", script], input=self.sent if self.sent is not None else data, env=self.env,
                           capture_output=True, timeout=60, cwd=self.cwd)
        self.err = r.stderr.decode(errors="replace")
        if r.returncode:
            raise backup.KiwiError("exit %d: %s" % (r.returncode, self.err))
        return r.stdout

    def store(self, data, name=NAME, **over):
        with mock.patch.object(backup, "BOOT", self.boot), mock.patch.object(backup, "BOOT_WORK", self.work), \
                mock.patch.object(backup, "BOOT_OSTREE_MARK", self.mark, create=True), \
                mock.patch.object(remote, "run", self), mock.patch.multiple(backup, create=True, **over) if over else _nothing():
            return backup.store_boot(data, "core@192.0.2.5", name)

    def folder(self):
        d = os.path.join(self.boot, backup.BOOT_FOLDER)
        return sorted(os.listdir(d)) if os.path.isdir(d) else None

    def said(self):
        return open(self.log).read() if os.path.exists(self.log) else ""

    def mounted(self):
        """What the host sees of the mount on top at /boot now: (VFS-OPTIONS, FS-OPTIONS)."""
        return tuple(open(self.state).read().splitlines()[-1].split()[1:3])


class _nothing:
    def __enter__(self):
        return None

    def __exit__(self, *_a):
        return False


class TestOnTheMachine(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="kiwi-boot-copy-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_a_full_partition_never_prunes_through_a_link_to_another_folder(self):
        m = Machine(self.tmp, FAKE_DF_K="1000")
        other = os.path.join(self.tmp, "other")
        write(os.path.join(other, NAME), "not ours")
        os.symlink(other, os.path.join(m.boot, backup.BOOT_FOLDER))
        self.assertEqual(m.store(COPY, BOOT_ROOM=1000 << 10), ("failed", ""))
        self.assertEqual(os.listdir(other), [NAME])

    def test_a_later_name_needs_a_whole_age_file_to_win(self):
        for i, contents in enumerate((b"", b"not age", COPY + b"x")):
            m = Machine(os.path.join(self.tmp, str(i)))
            d = os.path.join(m.boot, backup.BOOT_FOLDER)
            os.makedirs(d)
            with open(os.path.join(d, NAME), "wb") as f:
                f.write(contents)
            older = "20261224T030000Z.age"
            self.assertEqual(m.store(COPY, older, BOOT_MOST=len(COPY)), ("kept", older))
            self.assertEqual(m.folder(), [older])

    def test_a_small_copy_costs_a_whole_block_even_when_the_block_size_is_unknown(self):
        for size in ("4096", "0"):
            m = Machine(os.path.join(self.tmp, size), FAKE_DF_K="1002", FAKE_BS=size)
            self.assertEqual(m.store(COPY, BOOT_ROOM=1000 << 10), ("full", ""))
            self.assertIsNone(m.folder())

    def command(self, m, name, body):
        """A command that fails at one step of the machine's script."""
        real = shutil.which(name)
        if not real:
            self.skipTest("%s not installed" % name)
        path = os.path.join(m.bin, name)
        m.env["ORIGINAL"] = real
        write(path, "#!/bin/sh\n" + body + "\n")
        os.chmod(path, 0o755)

    def test_an_older_arrival_still_gives_the_system_its_room_back(self):
        m = Machine(self.tmp, FAKE_DF_K="1000")
        self.assertEqual(m.store(COPY, BOOT_ROOM=1), ("kept", NAME))
        self.assertEqual(m.store(COPY, "20261224T030000Z.age", BOOT_ROOM=1000 << 10), ("full", ""))
        self.assertIsNone(m.folder())

    def test_a_failed_date_or_directory_setup_leaves_the_previous_copy(self):
        older = "20261224T030000Z.age"
        for tool in ("date", "install"):
            m = Machine(os.path.join(self.tmp, tool))
            self.assertEqual(m.store(COPY, older), ("kept", older))
            self.command(m, tool, "exit 1")
            self.assertEqual(m.store(COPY), ("failed", ""), tool)
            self.assertEqual(m.folder(), [older])

    def test_the_folder_is_checked_again_after_it_is_made(self):
        m = Machine(self.tmp)
        m.env["FAKE_MOUNTED"] = os.path.join(m.boot, backup.BOOT_FOLDER)
        self.assertEqual(m.store(COPY), ("failed", ""))
        self.assertEqual(m.folder(), [])

    def test_a_failed_mktemp_never_treats_an_existing_file_as_the_new_one(self):
        m = Machine(self.tmp)
        write(os.path.join(m.boot, backup.BOOT_FOLDER, NAME), "already here")
        self.command(m, "mktemp", '[ "$1" = -d ] || exit 1\nexec "$ORIGINAL" "$@"')
        self.assertEqual(m.store(COPY), ("failed", ""))
        self.assertEqual(m.folder(), [NAME])

    def test_a_failed_directory_sync_keeps_the_old_copy_and_never_removes_a_link(self):
        older = "20261224T030000Z.age"
        for swap in ("", "yes"):
            m = Machine(os.path.join(self.tmp, swap or "plain"), SWAP=swap)
            self.assertEqual(m.store(COPY, older), ("kept", older))
            self.command(m, "sync", 'if [ "$1" != -f ]; then exec "$ORIGINAL" "$@"; fi\n'
                                    'if [ -n "$SWAP" ]; then ln -sf elsewhere "$2/%s"; fi\nexit 1' % NAME)
            self.assertEqual(m.store(COPY), ("failed", ""))
            self.assertEqual(m.folder(), [older, NAME] if swap else [older])
            if swap:
                self.assertTrue(os.path.islink(os.path.join(m.boot, backup.BOOT_FOLDER, NAME)))

    def test_without_flock_nothing_is_staged_or_locked(self):
        m = Machine(self.tmp)
        for tool in ("sh", "cat", "mktemp", "timeout"):
            os.symlink(shutil.which(tool), os.path.join(m.bin, tool))
        m.env["PATH"] = m.bin
        self.assertEqual(m.store(COPY), ("failed", ""))
        self.assertEqual(os.listdir(m.work), [])
        self.assertIsNone(m.folder())

    def test_a_missing_marker_is_not_read_and_a_bad_device_number_never_remounted(self):
        m = Machine(self.tmp, self.LIFTED.replace("8:1", "unknown"))
        self.command(m, "head", 'echo "$3" >> "$FAKE_LOG"\nexec "$ORIGINAL" "$@"')
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertNotIn("kiwi-boot-copy-lifted", m.said())
        self.mark(m, "unknown\n")
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertNotIn("remount,ro", m.said())
        self.assertFalse(self.lifted(m))

    def test_a_failed_marker_read_does_not_authorize_a_remount(self):
        m = Machine(self.tmp, self.LIFTED)
        self.mark(m)
        self.command(m, "head", '"$ORIGINAL" "$@"\n[ "$2" != 32 ]')
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertNotIn("remount,ro", m.said())
        self.assertEqual(m.mounted(), ("ro,relatime", "rw"))
        self.assertFalse(self.lifted(m))

    def test_a_failed_work_folder_or_input_copy_stops_before_locking(self):
        for tool, body in (("mktemp", '"$ORIGINAL" "$@"\nexit 1'),
                           ("timeout", 'if [ "$1" = 30 ]; then cat; exit 124; fi\nexec "$ORIGINAL" "$@"')):
            m = Machine(os.path.join(self.tmp, tool))
            self.command(m, tool, body)
            self.assertEqual(m.store(COPY), ("failed", ""), tool)
            self.assertFalse(os.path.exists(os.path.join(m.work, "kiwi-boot-copy.lock")))
            self.assertIsNone(m.folder())

    def test_a_busy_boot_lock_leaves_the_previous_copy_and_the_work_of_others(self):
        import fcntl
        m = Machine(self.tmp)
        older = "20261224T030000Z.age"
        self.assertEqual(m.store(COPY, older), ("kept", older))
        self.command(m, "flock", 'exec "$ORIGINAL" -n 9')     # do not wait the whole minute
        with open(os.path.join(m.work, "kiwi-boot-copy.lock"), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual(m.store(COPY), ("busy", ""))
        self.assertEqual(m.folder(), [older])
        self.assertEqual(os.listdir(m.work), ["kiwi-boot-copy.lock"])

    def test_no_remount_without_the_writer_and_a_saved_device_number(self):
        for case in ("writer", "device", "marker"):
            m = Machine(os.path.join(self.tmp, case), self.RO if case != "device" else "ext4 ro ro / unknown")
            if case == "writer":
                self.command(m, "mktemp", 'd=$("$ORIGINAL" "$@") || exit 1\nmkdir "$d/put.sh"\necho "$d"')
            elif case == "marker":
                os.mkdir(os.path.join(m.work, "kiwi-boot-copy-lifted.new"))
            self.assertEqual(m.store(COPY), ("failed", ""), case)
            self.assertEqual(m.said(), "", case)
            self.assertFalse(self.lifted(m))
            self.assertIsNone(m.folder())

    def test_a_writer_that_says_kept_and_then_fails_is_a_failure(self):
        for flag in ("rw", "ro"):
            m = Machine(os.path.join(self.tmp, flag), "ext4 %s rw / 8:1" % flag)
            self.command(m, "timeout", 'if [ "$1" = -k ]; then echo "kept %s"; exit 1; fi\nexec "$ORIGINAL" "$@"' % NAME)
            self.assertEqual(m.store(COPY), ("failed", ""), flag)

    def test_one_copy_the_newest_root_only_and_nothing_half_written_left(self):
        m = Machine(self.tmp)
        self.assertEqual(m.store(COPY, "20261224T030000Z.age"), ("kept", "20261224T030000Z.age"))
        write(os.path.join(m.boot, backup.BOOT_FOLDER, ".incoming.Ab12Cd"), "cut off by a power cut")
        self.assertEqual(m.store(COPY + b"2"), ("kept", NAME))
        self.assertEqual(m.folder(), [NAME])
        d = os.path.join(m.boot, backup.BOOT_FOLDER)
        self.assertEqual(open(os.path.join(d, NAME), "rb").read(), COPY + b"2")
        self.assertEqual((oct(os.stat(d).st_mode & 0o777), oct(os.stat(os.path.join(d, NAME)).st_mode & 0o777)), ("0o700", "0o600"))
        self.assertEqual(m.scripts[-1][:2], ("core@192.0.2.5", backup.BOOT_TIMEOUT))
        self.assertEqual(os.listdir(m.work), ["kiwi-boot-copy.lock"])           # (what waited in /run is gone)
        # an older one that comes late does not replace the newer one
        self.assertEqual(m.store(COPY, "20261225T030000Z.age"), ("kept", NAME))
        self.assertEqual(m.folder(), [NAME])
        self.assertEqual(m.said(), "")                                          # (a writable /boot: no namespace, no remount)

    def test_no_boot_partition_of_its_own_nothing_is_written(self):
        for mnt in ("tmpfs rw,nosuid rw / 0:30", "overlay rw rw / 0:31", "btrfs rw rw,subvol=/root / 0:32",
                    "ext4 rw,relatime rw /boot 253:0"):                     # (a folder of / bound there: no partition)
            m = Machine(os.path.join(self.tmp, str(len(mnt))), mnt)
            self.assertEqual(m.store(COPY), ("none", ""), mnt)
            self.assertIsNone(m.folder())
        # nothing mounted at /boot: one that is not mounted now can hold one (said as "none" before, and its record went)
        m = Machine(os.path.join(self.tmp, "0"), "")
        self.assertEqual(m.store(COPY), ("unseen", ""))
        self.assertIsNone(m.folder())

    def test_the_mount_on_top_counts(self):
        # findmnt lists the mounts at /boot bottom first: an automount's autofs under the partition, a partition under a tmpfs
        m = Machine(self.tmp, "autofs rw,relatime rw / 0:40\next4 ro,relatime ro,seclabel / 8:1")
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertEqual(m.said().splitlines()[0], "unshare -m --propagation private")     # (and its ro seen: padded otherwise)
        m = Machine(os.path.join(self.tmp, "2"), "ext4 rw,relatime rw / 8:1\ntmpfs rw,relatime rw / 0:41")
        self.assertEqual(m.store(COPY), ("none", ""))

    def test_the_system_keeps_its_room_and_ours_goes_first(self):
        m = Machine(self.tmp, FAKE_DF_K="4000")
        m.store(COPY, "20261224T030000Z.age", BOOT_ROOM=1)
        self.assertEqual(m.store(COPY, BOOT_ROOM=4000 << 10), ("full", ""))
        self.assertIsNone(m.folder())                                           # the old one too: the room is the system's
        self.assertEqual(m.store(COPY, BOOT_ROOM=4000 << 10), ("full", ""))
        self.assertIsNone(m.folder())                                           # (no folder left behind either)
        m.store(COPY, "20261224T030000Z.age", BOOT_ROOM=1000 << 10)
        with open(os.path.join(m.boot, "initramfs.img"), "wb") as f:           # the biggest file of the system counts
            f.truncate(3500 << 10)
        self.assertEqual(m.store(COPY, BOOT_ROOM=1000 << 10), ("full", ""))
        self.assertIsNone(m.folder())
        m.env["FAKE_FAIL"] = "find"                                             # not known: none written
        self.assertEqual(m.store(COPY, BOOT_ROOM=1), ("failed", ""))
        self.assertIsNone(m.folder())

    def test_a_free_space_not_known_keeps_what_is_there(self):
        m = Machine(self.tmp, FAKE_DF_K="4000")
        self.assertEqual(m.store(COPY, "20261224T030000Z.age", BOOT_ROOM=1), ("kept", "20261224T030000Z.age"))
        m.env["FAKE_FAIL"] = "df"
        self.assertEqual(m.store(COPY, BOOT_ROOM=1), ("failed", ""))
        self.assertEqual(m.folder(), ["20261224T030000Z.age"])

    def test_with_little_room_the_newer_one_stays_and_one_is_always_there(self):
        # 1001 KB of room: the copy (1 KB) fits beside the room, two do not
        m = Machine(self.tmp, FAKE_DF_K="1002")
        self.assertEqual(m.store(COPY, BOOT_ROOM=1001 << 10), ("kept", NAME))
        self.assertEqual(m.store(COPY, "20261225T030000Z.age", BOOT_ROOM=1001 << 10), ("kept", NAME))   # an older one came late
        self.assertEqual(m.folder(), [NAME])
        m.env["FAKE_FAIL"] = "sync"                                             # the next one cut off while it is written
        self.assertEqual(m.store(COPY, "20261227T030000Z.age", BOOT_ROOM=1001 << 10), ("failed", ""))
        self.assertEqual(m.folder(), [NAME])                                    # (the one before it is still there)
        del m.env["FAKE_FAIL"]
        self.assertEqual(m.store(COPY, "20261227T030000Z.age", BOOT_ROOM=1001 << 10), ("kept", "20261227T030000Z.age"))
        self.assertEqual(m.folder(), ["20261227T030000Z.age"])
        # a bigger one that does not fit: the one there stays while it leaves the system its room
        self.assertEqual(m.store(COPY + b"y" * 2048, "20261228T030000Z.age", BOOT_ROOM=1001 << 10), ("full", "20261227T030000Z.age"))
        self.assertEqual(m.folder(), ["20261227T030000Z.age"])

    def test_what_the_system_takes_meanwhile_is_its_own_from_the_next_run_on(self):
        """Review of #1275: the room looked at again after the write removed the only copy left. A new one that is whole there stays,
        the only one; the next run gives the system its room."""
        m = Machine(self.tmp, FAKE_DF_K="3000", FAKE_TAKEN_ON=NAME, FAKE_TAKEN_K="2500")
        self.assertEqual(m.store(COPY, BOOT_ROOM=1000 << 10), ("kept", NAME))
        self.assertEqual(m.folder(), [NAME])
        self.assertEqual(m.store(COPY, "20261227T030000Z.age", BOOT_ROOM=1000 << 10), ("full", ""))
        self.assertIsNone(m.folder())

    def test_a_free_space_not_known_after_the_write_keeps_the_new_one(self):
        """Review of #1275: df failing after the write removed the new copy too (the old one had gone): no copy at all."""
        m = Machine(self.tmp, FAKE_DF_K="4000", FAKE_DF_FAIL_ON="20261227T030000Z.age")
        self.assertEqual(m.store(COPY, BOOT_ROOM=1), ("kept", NAME))
        self.assertEqual(m.store(COPY, "20261227T030000Z.age", BOOT_ROOM=1), ("kept", "20261227T030000Z.age"))
        self.assertEqual(m.folder(), ["20261227T030000Z.age"])

    def test_one_that_does_not_read_now_stays_until_a_new_one_is_whole(self):
        """Review of #1275: a copy whose check failed once (an I/O error) was removed before the write; a write that failed then left none."""
        m = Machine(self.tmp)
        self.assertEqual(m.store(COPY, "20261224T030000Z.age"), ("kept", "20261224T030000Z.age"))
        m.env["FAKE_FAIL"] = "head sync"
        self.assertEqual(m.store(COPY), ("failed", ""))
        self.assertEqual(m.folder(), ["20261224T030000Z.age"])

    def test_a_new_one_that_does_not_read_back_the_same_goes_and_the_older_one_stays(self):
        """The manager's read of #1275: a new copy that read back wrong stayed beside the older one; the next run for the same name
        took it as the newest whole one (a machine can check a copy's head only) and removed the good one before it."""
        m = Machine(self.tmp)
        self.assertEqual(m.store(COPY, "20261224T030000Z.age"), ("kept", "20261224T030000Z.age"))
        m.env["FAKE_SUM_BAD_AT"] = "3"
        self.assertEqual(m.store(COPY + b"2"), ("failed", ""))
        self.assertEqual(m.folder(), ["20261224T030000Z.age"])
        del m.env["FAKE_SUM_BAD_AT"]
        self.assertEqual(m.store(COPY + b"2"), ("kept", NAME))                  # (the next run writes it anew)
        self.assertEqual(m.folder(), [NAME])

    def test_full_is_said_only_when_none_of_ours_is_left(self):
        """Review of #1275: a removal that failed still said full, and the network's record of the copy there went."""
        m = Machine(self.tmp, FAKE_DF_K="4000")
        self.assertEqual(m.store(COPY, "20261224T030000Z.age", BOOT_ROOM=1), ("kept", "20261224T030000Z.age"))
        m.env["FAKE_FAIL"] = "rm"
        self.assertEqual(m.store(COPY, BOOT_ROOM=4000 << 10), ("full", "20261224T030000Z.age"))
        self.assertEqual(m.folder(), ["20261224T030000Z.age"])

    def test_a_plain_file_with_such_a_name_gives_way_a_folder_or_a_link_does_not(self):
        m = Machine(self.tmp)
        d = os.path.join(m.boot, backup.BOOT_FOLDER)
        write(os.path.join(d, "20990101T000000Z.age"), "")                     # empty
        write(os.path.join(d, "20980101T000000Z.age"), "x")                    # no age file
        os.makedirs(os.path.join(d, "20970101T000000Z.age", "inside"))        # a folder
        write(os.path.join(self.tmp, "outside"), "not ours")
        os.symlink(os.path.join(self.tmp, "outside"), os.path.join(d, "20960101T000000Z.age"))
        with open(os.path.join(d, "20950101T000000Z.age"), "wb") as f:        # a whole one, but dated years ahead
            f.write(COPY)
        self.assertEqual(m.store(COPY), ("kept", NAME))
        # (backlog 516: only its own plain files, by their names, as wipe.BOOT_COPY deletes them; a folder went with what was in it)
        self.assertEqual(m.folder(), sorted(["20960101T000000Z.age", "20970101T000000Z.age", NAME]))
        self.assertEqual(open(os.path.join(d, NAME), "rb").read(), COPY)
        self.assertTrue(os.path.isdir(os.path.join(d, "20970101T000000Z.age", "inside")))
        self.assertTrue(os.path.islink(os.path.join(d, "20960101T000000Z.age")))
        self.assertEqual(open(os.path.join(self.tmp, "outside")).read(), "not ours")     # (what a link pointed at is left alone)

    def test_what_else_is_in_its_folder_stays_also_when_none_fits(self):
        """Backlog 516: the writer removed with rm -rf what had its names, and with a full boot partition all of them."""
        for room, said in ((1, ("kept", NAME)), (4000 << 10, ("full", ""))):
            m = Machine(os.path.join(self.tmp, str(room)), FAKE_DF_K="4000")
            d = os.path.join(m.boot, backup.BOOT_FOLDER)
            write(os.path.join(d, "notes.txt"), "mine")
            write(os.path.join(d, "20970101T000000Z.age", "inside"), "mine")          # a folder with such a name
            write(os.path.join(d, ".incoming.Ab12Cd", "inside"), "mine")
            write(os.path.join(self.tmp, "outside-%d" % room), "not ours")
            os.symlink(os.path.join(self.tmp, "outside-%d" % room), os.path.join(d, ".incoming.Zz99Yy"))
            write(os.path.join(d, ".incoming.Qq11Ww"), "cut off by a power cut")       # (ours: it goes)
            self.assertEqual(m.store(COPY, BOOT_ROOM=room), said)
            self.assertEqual([x for x in m.folder() if x != NAME], [".incoming.Ab12Cd", ".incoming.Zz99Yy", "20970101T000000Z.age", "notes.txt"])
            for x in ("notes.txt", "20970101T000000Z.age/inside", ".incoming.Ab12Cd/inside"):
                self.assertEqual(open(os.path.join(d, x)).read(), "mine", x)
            self.assertEqual(open(os.path.join(self.tmp, "outside-%d" % room)).read(), "not ours")

    def test_a_name_with_a_newline_reaches_nothing_outside_its_folder(self):
        """Review of #1275: the names went through a pipe, one a line: ".incoming.<newline>victm" removed "victm" where the script ran."""
        for room, said in ((1, ("kept", NAME)), (4000 << 10, ("full", ""))):
            m = Machine(os.path.join(self.tmp, str(room)), FAKE_DF_K="4000")
            m.cwd = os.path.join(self.tmp, "cwd-%d" % room)
            write(os.path.join(m.cwd, "victm"), "not ours")
            write(os.path.join(m.boot, backup.BOOT_FOLDER, ".incoming.\nvictm"), "cut off")
            self.assertEqual(m.store(COPY, BOOT_ROOM=room), said)
            self.assertEqual(open(os.path.join(m.cwd, "victm")).read(), "not ours", room)

    def test_the_move_into_place_replaces_nothing(self):
        """Review of #1275: mv -fT replaced a link, a pipe or a folder with the copy's name; mv -n leaves what is there, and nothing is
        written then."""
        write(os.path.join(self.tmp, "outside"), "not ours")
        for kind in ("link", "fifo", "folder"):
            m = Machine(os.path.join(self.tmp, kind))
            there = os.path.join(m.boot, backup.BOOT_FOLDER, NAME)
            os.makedirs(os.path.dirname(there))
            {"link": lambda: os.symlink(os.path.join(self.tmp, "outside"), there), "fifo": lambda: os.mkfifo(there),
             "folder": lambda: os.makedirs(there)}[kind]()
            self.assertEqual(m.store(COPY), ("failed", ""), kind)
            self.assertEqual(m.folder(), [NAME], kind)                         # (no .incoming. one left either)
            self.assertEqual((os.path.islink(there), os.path.isdir(there) and not os.path.islink(there)), (kind == "link", kind == "folder"), kind)
        self.assertEqual(open(os.path.join(self.tmp, "outside")).read(), "not ours")

    def test_a_mount_point_at_its_folder_or_no_mountpoint_tool_is_not_written(self):
        """Review of #1275: without the mountpoint tool the check was skipped, and a file system mounted at the folder was written."""
        m = Machine(self.tmp)
        d = os.path.join(m.boot, backup.BOOT_FOLDER)
        os.makedirs(d)
        m.env["FAKE_MOUNTED"] = d
        self.assertEqual((m.store(COPY), m.folder()), (("failed", ""), []))
        del m.env["FAKE_MOUNTED"]
        os.remove(os.path.join(m.bin, "mountpoint"))
        tools = os.path.join(self.tmp, "tools")                                 # (every tool there is but mountpoint)
        os.makedirs(tools)
        for at in os.environ["PATH"].split(os.pathsep):
            for x in os.listdir(at) if os.path.isdir(at) else []:
                if x != "mountpoint" and not os.path.lexists(os.path.join(tools, x)):      # (a dangling link is there too)
                    os.symlink(os.path.join(at, x), os.path.join(tools, x))
        m.env["PATH"] = m.bin + os.pathsep + tools
        self.assertEqual((m.store(COPY), m.folder()), (("failed", ""), []))

    def test_on_ostrees_boot_partition_its_rollback_is_its_room(self):
        m = Machine(self.tmp, ostree=True, FAKE_DF_K="3000")
        os.makedirs(os.path.join(m.boot, "ostree", "fedora-coreos-0a1b"))
        os.makedirs(os.path.join(m.boot, "loader.1", "entries"))
        os.symlink("loader.1", os.path.join(m.boot, "loader"))
        with open(os.path.join(m.boot, "ostree", "fedora-coreos-0a1b", "initramfs.img"), "wb") as f:
            f.truncate(5000 << 10)                                              # (not counted: ostree drops its rollback's)
        self.assertEqual(m.store(COPY, BOOT_ROOM_OSTREE=2000 << 10), ("kept", NAME))
        self.assertEqual(m.store(COPY, BOOT_ROOM_OSTREE=3000 << 10), ("full", ""))
        self.assertIsNone(m.folder())
        os.remove(m.mark)                                                       # left from ostree, the system is not: apt's rule
        self.assertEqual(m.store(COPY, BOOT_ROOM_OSTREE=1, BOOT_ROOM=1), ("full", ""))

    def test_a_read_only_boot_partition_is_written_in_a_namespace_of_its_own(self):
        """Its mount's own flag is lifted there alone (a bind remount, as wipe.BOOT_COPY's deletion does it): a plain remount,rw made
        the file system writable for every mount of it (backlog 516; the lab, 26 Dec 2026, on Fedora CoreOS 45 and Debian 13)."""
        m = Machine(self.tmp, "ext4 ro,relatime rw,seclabel / 8:1")             # (Fedora CoreOS: read-only for its mount)
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertEqual(m.said().splitlines(), ["unshare -m --propagation private", "mount -o remount,bind,rw " + m.boot])
        self.assertEqual(m.mounted(), ("ro,relatime", "rw,seclabel"))
        m = Machine(os.path.join(self.tmp, "2"), "ext4 ro,relatime rw / 8:1", ro=True)   # it cannot be lifted: nothing is written
        self.assertEqual(m.store(COPY), ("read-only", ""))
        self.assertIsNone(m.folder())

    RO = "ext4 ro,relatime ro / 8:1"            # (mounted ro, as fstab's ro does it on Debian: the file system's own flag too)

    def lifted(self, m):
        return os.path.exists(os.path.join(m.work, "kiwi-boot-copy-lifted"))

    def test_a_file_system_read_only_itself_is_written_and_read_only_again(self):
        """A machine that got its copy keeps getting it (backlog 516): its file system's flag is lifted for the write, as before, and
        put back after it. Before, it stayed writable (the lab, 26 Dec 2026: "ro,relatime ro" -> "ro,relatime rw" on Debian 13)."""
        for opts in (self.RO, "vfat ro,relatime ro,fmask=0022 / 8:1"):
            m = Machine(os.path.join(self.tmp, opts.split()[0]), opts)
            self.assertEqual(m.store(COPY), ("kept", NAME), opts)
            self.assertEqual(m.said().splitlines(), ["unshare -m --propagation private", "mount -o remount,rw " + m.boot,
                                                     "mount -o remount,ro " + m.boot], opts)
            self.assertFalse(self.lifted(m))
            self.assertEqual(m.mounted()[1].split(",")[0], "ro", opts)

    def test_a_copy_that_does_not_fit_or_fails_puts_it_back_too(self):
        m = Machine(self.tmp, self.RO, FAKE_DF_K="4000")
        self.assertEqual(m.store(COPY, BOOT_ROOM=4000 << 10), ("full", ""))
        self.assertEqual(m.said().splitlines()[-1], "mount -o remount,ro " + m.boot)
        m = Machine(os.path.join(self.tmp, "2"), self.RO, FAKE_FAIL="sync")
        self.assertEqual(m.store(COPY), ("failed", ""))
        self.assertEqual(m.said().splitlines()[-1], "mount -o remount,ro " + m.boot)
        self.assertFalse(self.lifted(m))

    def test_a_signal_half_way_ends_the_write_and_puts_it_back(self):
        """Review of #1275: timeout puts the write in a process group of its own, the shell's trap waited for it, and the test's signal
        reached neither: the write went on to its end. Now the write is ended at once, to the process group, and the flag is put back."""
        for to in ("group", "shell"):
            m = Machine(os.path.join(self.tmp, to), self.RO, FAKE_SLOW="30")
            with mock.patch.object(backup, "BOOT", m.boot), mock.patch.object(backup, "BOOT_WORK", m.work):
                script = backup.boot_script(COPY, NAME)
            p = subprocess.Popen(["sh", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=m.env, start_new_session=True)
            p.stdin.write(COPY)
            p.stdin.close()
            for _i in range(100):
                if "remount,rw" in m.said():
                    break
                time.sleep(0.1)
            time.sleep(0.5)
            began = time.time()
            (os.killpg if to == "group" else os.kill)(p.pid, 15)     # (TERM to all of it, as a stopped service gets it; or the shell alone)
            p.wait(timeout=30)
            p.stdout.close()
            self.assertLess(time.time() - began, 10, to)
            self.assertEqual(m.said().splitlines()[-1], "mount -o remount,ro " + m.boot, to)
            self.assertEqual(m.mounted(), ("ro,relatime", "ro"), to)
            self.assertFalse(self.lifted(m), to)
            self.assertNotIn(NAME, m.folder() or [], to)                            # (it did not go on to its end)

    LIFTED = "ext4 ro,relatime rw / 8:1"        # (what a run killed outright leaves: the file system writable beneath a read-only mount)

    def mark(self, m, text="8:1\n"):
        write(os.path.join(m.work, "kiwi-boot-copy-lifted"), text)

    def test_a_run_killed_outright_is_put_back_by_the_next_one_first(self):
        m = Machine(self.tmp, self.LIFTED)
        self.mark(m)
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertEqual(m.said().splitlines()[0], "mount -o remount,ro " + m.boot)
        self.assertEqual(m.mounted(), ("ro,relatime", "ro"))
        self.assertFalse(self.lifted(m))
        m = Machine(os.path.join(self.tmp, "2"), self.LIFTED, FAKE_NO_BACK="1")
        self.mark(m)
        self.assertEqual((m.store(COPY), m.folder()), (("writable", ""), None))     # (not put back: nothing is written, the mark stays)
        self.assertTrue(self.lifted(m))

    def test_only_what_it_lifted_is_put_back(self):
        """Review of #1275: the mark's text was remounted read-only, whatever it named: an empty one, another path, a /boot that someone
        made writable since, another file system at /boot now."""
        for case, mnt, text, said in (
                ("empty", self.RO, "", ["unshare -m --propagation private", "mount -o remount,rw BOOT", "mount -o remount,ro BOOT"]),
                ("a path", self.RO, "/etc\n", ["unshare -m --propagation private", "mount -o remount,rw BOOT", "mount -o remount,ro BOOT"]),
                ("writable since", "ext4 rw,relatime rw / 8:1", "8:1\n", []),
                ("another one there", "ext4 ro,relatime rw / 8:9", "8:1\n", ["unshare -m --propagation private", "mount -o remount,bind,rw BOOT"])):
            m = Machine(os.path.join(self.tmp, case.replace(" ", "-")), mnt)
            self.mark(m, text)
            self.assertEqual(m.store(COPY), ("kept", NAME), case)
            self.assertEqual(m.said().replace(m.boot, "BOOT").splitlines(), said, case)
            self.assertFalse(self.lifted(m), case)
        self.assertEqual(m.mounted(), ("ro,relatime", "rw"))                    # (8:9's flag is not ours: it stays as it was)

    def test_a_flag_that_could_not_be_lifted_leaves_no_mark(self):
        """Review of #1275: a remount,rw that failed left the mark, and was said as failed after two rounds of put back."""
        m = Machine(self.tmp, self.RO, ro=True)
        began = time.time()
        self.assertEqual((m.store(COPY), m.folder()), (("read-only", ""), None))
        self.assertFalse(self.lifted(m))
        self.assertLess(time.time() - began, 4)
        self.assertNotIn("remount,ro", m.said())

    def test_one_that_cannot_be_put_back_keeps_its_copy_and_says_so(self):
        """Review of #1275: the copy was there, and the answer "failed" kept it off the network's record."""
        m = Machine(self.tmp, self.RO, FAKE_NO_BACK="1")
        self.assertEqual(m.store(COPY), ("writable", NAME))
        self.assertEqual(m.folder(), [NAME])
        self.assertTrue(self.lifted(m))                 # (the next run tries again first)
        self.assertEqual(m.said().count("remount,ro"), 5)                       # (tried once, not again on the way out)

    def test_one_too_large_is_not_sent_and_a_lifted_flag_is_put_back_all_the_same(self):
        """Review of #1275: one too large went nowhere, and a flag that a killed run left lifted stayed so."""
        m = Machine(self.tmp, self.LIFTED)
        self.mark(m)
        self.assertEqual(m.store(b"x" * 9, BOOT_MOST=8), ("too-large", ""))
        self.assertEqual([d for _t, _s, d in m.scripts], [b""])
        self.assertEqual((m.mounted(), self.lifted(m), m.folder()), (("ro,relatime", "ro"), False, None))

    def test_read_only_beneath_a_writable_mount_is_left_so(self):
        # the file system read-only under a mount that is not (ext4 after an error, errors=remount-ro): lifting that is for everybody
        m = Machine(self.tmp, "ext4 rw,relatime ro,seclabel / 8:1")
        self.assertEqual((m.store(COPY), m.said(), m.folder()), (("read-only", ""), "", None))
        # mounted once more elsewhere without ro of its own: left as it is
        m = Machine(os.path.join(self.tmp, "2"), "ext4 ro,relatime rw / 8:1", FAKE_ALL="8:1 ro,relatime\n8:1 rw,relatime")
        self.assertEqual((m.store(COPY), m.said(), m.folder()), (("read-only", ""), "", None))

    def test_the_lock_is_not_held_while_the_copy_comes_in(self):
        """Review of #1275: the lock was taken before the copy was read from the network: a stalled link held it, and an erase gave up."""
        import fcntl
        m = Machine(self.tmp)
        with mock.patch.object(backup, "BOOT", m.boot), mock.patch.object(backup, "BOOT_WORK", m.work):
            script = backup.boot_script(COPY, NAME)
        p = subprocess.Popen(["sh", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=m.env)
        try:
            for _i in range(50):
                if [x for x in os.listdir(m.work) if x.startswith("kiwi-boot-copy.")]:
                    break
                time.sleep(0.1)
            time.sleep(0.5)                 # (its copy half there: the link stalls)
            p.stdin.write(COPY[:100])
            p.stdin.flush()
            with open(os.path.join(m.work, "kiwi-boot-copy.lock"), "a") as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)          # (free: BlockingIOError when it is held)
                fcntl.flock(f, fcntl.LOCK_UN)
            p.stdin.write(COPY[100:])
            p.stdin.close()
            self.assertEqual(p.stdout.read().split(), [b"kept", NAME.encode()])
        finally:
            p.kill() if p.poll() is None else None
            p.wait(timeout=30)
            p.stdout.close()

    def test_what_a_run_cut_off_left_in_run_goes(self):
        m = Machine(self.tmp)
        write(os.path.join(m.work, "kiwi-boot-copy.Ab12Cd", "in"), "killed")
        write(os.path.join(m.work, "kiwi-boot-copy.Cd34Ef", "in"), "another one's, waiting for the lock")
        os.utime(os.path.join(m.work, "kiwi-boot-copy.Ab12Cd"), (time.time() - 900, time.time() - 900))
        self.assertEqual(m.store(COPY), ("kept", NAME))
        self.assertEqual(sorted(os.listdir(m.work)), ["kiwi-boot-copy.Cd34Ef", "kiwi-boot-copy.lock"])

    def test_a_write_that_hangs_is_ended(self):
        m = Machine(self.tmp, FAKE_SLOW="20")
        began = time.time()
        self.assertEqual(m.store(COPY, BOOT_PUT_TIMEOUT=2), ("failed", ""))
        self.assertLess(time.time() - began, 15)
        self.assertEqual([x for x in m.folder() if not x.startswith(".incoming.")], [])

    def test_only_a_name_is_an_answer(self):
        for said in (b"kept \n", b"kept\n", b"kept ../x\n", b"", b"kept %s failed\n" % NAME.encode()):
            with mock.patch.object(remote, "run", lambda *_a, **_k: said):
                self.assertEqual(backup.store_boot(COPY, "core@192.0.2.5", NAME), ("failed", ""), said)
        with mock.patch.object(remote, "run", lambda *_a, **_k: b"full 20261225T030000Z.age\n"):
            self.assertEqual(backup.store_boot(COPY, "core@192.0.2.5", NAME), ("full", "20261225T030000Z.age"))

    def test_what_came_cut_short_or_changed_is_not_written(self):
        m = Machine(self.tmp, sent=b"y")
        self.assertEqual(m.store(b"x"), ("changed", ""))
        self.assertIsNone(m.folder())

    def test_too_large_goes_nowhere_and_a_name_is_a_time(self):
        m = Machine(self.tmp)
        self.assertEqual(m.store(b"x" * 9, BOOT_MOST=8), ("too-large", ""))
        self.assertEqual(([d for _t, _s, d in m.scripts], m.folder()), ([b""], None))           # (asked, not sent)
        with self.assertRaises(backup.KiwiError):
            m.store(b"x", "../../etc/passwd")
        self.assertEqual(len(m.scripts), 1)

    def test_too_large_is_known_even_when_the_machine_is_busy_or_does_not_answer(self):
        with mock.patch.object(backup, "BOOT_MOST", 1), mock.patch.object(remote, "run") as run:
            run.side_effect = [b"busy", backup.KiwiError("no answer")]
            for _ in range(2):
                self.assertEqual(backup.store_boot(COPY, "core@192.0.2.5", NAME), ("too-large", ""))
                self.assertEqual(run.call_args.args[2], b"")

    def test_the_stick_skips_a_linked_folder_and_an_age_file_with_no_date(self):
        d = os.path.join(self.tmp, backup.BOOT_FOLDER)
        other = os.path.join(self.tmp, "other")
        os.mkdir(other)
        with open(os.path.join(other, NAME), "wb") as f:
            f.write(COPY)
        os.symlink(other, d)
        self.assertIsNone(backup.boot_newest(self.tmp))
        os.unlink(d)
        os.rename(other, d)
        os.rename(os.path.join(d, NAME), os.path.join(d, "spare.age"))
        self.assertIsNone(backup.boot_newest(self.tmp))

    def test_the_stick_passes_over_a_copy_it_cannot_read(self):
        d = os.path.join(self.tmp, backup.BOOT_FOLDER)
        os.mkdir(d)
        for day in ("24", "25"):
            with open(os.path.join(d, "202612%sT030000Z.age" % day), "wb") as f:
                f.write(COPY)
        with mock.patch.object(os, "read", side_effect=[OSError("read failed"), backup.AGE_HEAD]):
            self.assertEqual(backup.boot_newest(self.tmp), os.path.join(d, "20261224T030000Z.age"))

    def test_the_stick_finds_the_newest(self):
        d = os.path.join(self.tmp, "mnt", backup.BOOT_FOLDER)
        self.assertIsNone(backup.boot_newest(os.path.join(self.tmp, "mnt")))
        for n in ("20261224T030000Z.age", "20261225T030000Z.age"):
            with open(os.path.join(d, n) if os.path.isdir(d) else (os.makedirs(d) or os.path.join(d, n)), "wb") as f:
                f.write(COPY)
        for n in ("notes.txt", ".incoming.Ab12Cd"):
            write(os.path.join(d, n), "x")
        write(os.path.join(d, "20261226T030000Z.age"), "")                     # (empty: a write cut off)
        write(os.path.join(d, "20261228T030000Z.age"), "y")                    # (no age file)
        self.assertEqual(backup.boot_newest(os.path.join(self.tmp, "mnt")), os.path.join(d, "20261225T030000Z.age"))
        os.symlink(os.path.join(d, "20261224T030000Z.age"), os.path.join(d, "20261227T030000Z.age"))
        self.assertEqual(backup.boot_newest(os.path.join(self.tmp, "mnt")), os.path.join(d, "20261225T030000Z.age"))
        os.mkfifo(os.path.join(d, "20261229T030000Z.age"))                    # (never waited on)
        self.assertEqual(backup.boot_newest(os.path.join(self.tmp, "mnt")), os.path.join(d, "20261225T030000Z.age"))

    def test_the_stick_passes_over_what_goes_while_it_looks(self):
        d = os.path.join(self.tmp, "mnt", backup.BOOT_FOLDER)
        os.makedirs(d)
        with open(os.path.join(d, "20261224T030000Z.age"), "wb") as f:
            f.write(COPY)
        listed = os.listdir
        gone = mock.patch.object(os, "listdir", lambda p: listed(p) + ["20261230T030000Z.age"])    # listed, then gone
        with gone, mock.patch.object(os.path, "isfile", lambda p: True), mock.patch.object(os.path, "islink", lambda p: False):
            self.assertEqual(backup.boot_newest(os.path.join(self.tmp, "mnt")), os.path.join(d, "20261224T030000Z.age"))


@unittest.skipUnless(AGE, "age not installed")
class TestFromTheController(StoreBase):
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        raw = yaml.safe_load(open(self.f.path))
        raw["hosts"] = {"a": {}, "b": {}, "c": {}}
        with open(self.f.path, "w") as f:
            yaml.safe_dump(raw, f)
        self.fleet = config.Fleet.load(self.f.path)

    def backup_to(self, *hosts, reach=None, boot=None):
        stored, booted = [], []

        def store_remote(data, tgt, name, keep=10):
            if reach and tgt not in reach:
                raise backup.KiwiError("ssh: connect to host %s: No route to host" % tgt)
            stored.append(tgt)
            return [name]

        def store_boot(data, tgt, name):
            booted.append((tgt, name, data))
            return (boot or {}).get(tgt, ("kept", name))
        with mock.patch.object(backup, "store_remote", store_remote), mock.patch.object(backup, "store_boot", store_boot), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name), \
                mock.patch.object(cli, "copy_login", lambda *_a: None), mock.patch.object(cli, "offsite_copies", lambda *_a: []):
            rc, out, err = self.run_cli("backup", self.f.path, *hosts)
        return rc, out, err, stored, booted

    def test_every_machine_that_got_it_gets_it_on_its_boot_partition_encrypted_whole(self):
        rc, out, err, stored, booted = self.backup_to("a", "b", "c", reach={"a", "c"})
        self.assertEqual(rc, 1, out + err)                                     # (b was not reached: that one fails as before)
        self.assertEqual(sorted(stored), ["a", "c"])                           # (up to eight at once: in no order)
        self.assertEqual(sorted(t for t, _n, _d in booted), ["a", "c"])        # never one that did not get the network backup
        self.assertEqual(len({d for _t, _n, d in booted}), 1)                  # (encrypted once, the same file for each)
        tgt, name, wrapped = booted[0]
        self.assertTrue(backup.OFFSITE_NAME.fullmatch(name))
        for seen in (b"MANIFEST", b"secrets.recipients", b"kiwi-server", b"fleet.yaml"):
            self.assertNotIn(seen, wrapped)
        inner = backup.from_offsite(wrapped, self.recovery)
        self.assertEqual(backup.read_copy(inner)[0]["fleet"], "fleet.yaml")
        self.assertIn("a: the network backup on its boot partition too (%s)" % name, out)
        state = cli.fleet_state(self.fleet)
        self.assertEqual([cli.boot_copy_of(state, n) for n in "abc"], [name, "", name])     # (noted: a machine that leaves keeps it)

    def test_what_did_not_work_there_is_a_warning_and_no_boot_partition_says_nothing(self):
        first = self.backup_to("a", "b", "c")[4][0][1]
        rc, out, err, stored, booted = self.backup_to("a", "b", "c", boot={"a": ("full", ""), "b": ("none", ""), "c": ("failed", "")})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(sorted(stored), ["a", "b", "c"])
        self.assertIn("a: the network backup is not on its boot partition: its boot partition has too little room left", err)
        self.assertIn("c: the network backup is not on its boot partition: it could not be written there", err)
        self.assertNotIn("b: the network backup on its boot", out + err)
        # full: none kept there now; none: no boot partition (any more); failed: what it held before, as far as anyone knows
        self.assertEqual([cli.boot_copy_of(cli.fleet_state(self.fleet), n) for n in "abc"], ["", "", first])
        self.assertNotIn("b: the network backup is not on its boot", out + err)
        with mock.patch.object(backup, "store_boot", side_effect=backup.KiwiError("core@b did not answer within 120 s")), \
                mock.patch.object(backup, "store_remote", lambda *_a, **_k: ["x"]), mock.patch.object(cli, "copy_login", lambda *_a: None), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name), mock.patch.object(cli, "offsite_copies", lambda *_a: []):
            rc, out, err = self.run_cli("backup", self.f.path, "a")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("a: the network backup is not on its boot partition: it could not be written there: core@b did not answer", err)

    def test_a_boot_partition_not_mounted_keeps_its_record_and_one_left_writable_is_noted_and_said(self):
        """Review of #1275: a boot partition not mounted for a moment ("none") took the copy off the network's record, and a copy
        written whose read-only flag could not be put back ("failed") was not noted."""
        first = self.backup_to("a", "b")[4][0][1]
        rc, out, err, _stored, booted = self.backup_to("a", "b", boot={"a": ("unseen", ""), "b": ("writable", "20261227T030000Z.age")})
        self.assertEqual(rc, 0, out + err)
        state = cli.fleet_state(self.fleet)
        self.assertEqual([cli.boot_copy_of(state, n) for n in "ab"], [first, "20261227T030000Z.age"])
        self.assertIn("a: the network backup is not on its boot partition: no boot partition is mounted at /boot", err)
        self.assertIn("b: the network backup is on it (20261227T030000Z.age), but its boot partition stays writable", err)
        rc, out, err, _stored, _booted = self.backup_to("c", boot={"c": ("unseen", "")})
        self.assertNotIn("c: the network backup is not on its boot", out + err)        # (none on record: nothing to say, as for none)

    def test_the_two_parts_open_it(self):
        st = storemod.Store.for_fleet(self.f.path)
        made = emergency.make(st.pq())
        st.take_emergency(made.public, made.copy_key)
        _rc, _out, _err, _stored, booted = self.backup_to("a")
        identity = emergency.from_parts(made.parts[1:], made.pq)
        inner = backup.from_offsite(booted[0][2], identity)
        backup.open_copy(inner, identity, emergency=True)                      # (its second signature checked)

    def test_after_a_render_too_where_backup_hosts_names_them(self):
        raw = yaml.safe_load(open(self.f.path))
        raw["defaults"]["backup"] = {"hosts": ["a", "b"]}
        with open(self.f.path, "w") as f:
            yaml.safe_dump(raw, f)
        booted = []
        with mock.patch.object(backup, "store_remote", lambda *_a, **_k: ["x"]), \
                mock.patch.object(backup, "store_boot", lambda data, tgt, name: booted.append(tgt) or ("kept", name)), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name), \
                mock.patch.object(cli, "copy_login", lambda *_a: None), mock.patch.object(cli, "offsite_copies", lambda *_a: []):
            cli.auto_backup(config.Fleet.load(self.f.path))
        self.assertEqual(booted, ["a", "b"])


    def test_a_machine_not_reached_for_it_keeps_nobody_else_from_theirs(self):
        asked, last = [], 2

        def ssh_target(h, over=None):
            asked.append(h.name)
            if h.name == "a" and asked.count("a") == last:  # (its network backup and its copy login went through)
                raise backup.KiwiError("a: its name does not resolve")
            return h.name
        offsite, booted = [], []
        with mock.patch.object(backup, "store_remote", lambda *_a, **_k: ["x"]), mock.patch.object(backup, "ssh_target", ssh_target), \
                mock.patch.object(backup, "store_boot", lambda data, tgt, name: booted.append(tgt) or ("kept", name)), \
                mock.patch.object(cli, "copy_login", lambda fleet, h, tgt: None), \
                mock.patch.object(cli, "offsite_copies", lambda *_a: offsite.append(1) or []):
            rc, out, err = self.run_cli("backup", self.f.path, "a", "b")
            self.assertEqual((rc, booted, offsite), (0, ["b"], [1]), out + err)
            self.assertIn("a: the network backup is not on its boot partition: it could not be written there: a: its name does not resolve", err)
            asked.clear()
            last = 3                                        # (the daily one asks for the copy login's too)
            del booted[:], offsite[:]
            raw = yaml.safe_load(open(self.f.path))
            raw["defaults"]["backup"] = {"hosts": ["a", "b"]}
            with open(self.f.path, "w") as f:
                yaml.safe_dump(raw, f)
            cli.auto_backup(config.Fleet.load(self.f.path))
            self.assertEqual((booted, offsite), (["b"], [1]))

    def test_a_new_recovery_key_meanwhile_still_opens_all_of_it(self):
        data = backup.create_copy(self.fleet)
        st = storemod.Store.for_fleet(self.f.path)
        st.new_recovery()                                   # (between the network backup and its boot partitions)
        wrapped = []
        with mock.patch.object(backup, "store_boot", lambda data, tgt, name: wrapped.append(data) or ("kept", name)), \
                mock.patch.object(backup, "ssh_target", lambda h, over=None: h.name):
            cli.BootCopies(self.fleet, data, time.time()).put(self.fleet.hosts["a"], None)
        self.assertEqual(backup.from_offsite(wrapped[0], self.recovery), data)      # the key it was made for opens the whole

    def test_a_partition_that_became_full_is_noted_from_any_controller(self):
        self.backup_to("a", boot={"a": ("full", "")})
        self.assertIn("a", cli.fleet_state(self.fleet)["copy"]["boot"])             # (handed over: it clears another's note)
        steps = fleetstate.hand_over(cli._state_dir(self.fleet), {"copy": {"boot": {"a": {"at": None, "name": "x"}}}})
        self.assertEqual([s[1] for s in steps if s[1][:2] == ["copy", "boot"]], [["copy", "boot", "a"]])
        with mock.patch.object(fleetstate, "read", lambda _d, strict=False: {"copy": {"boot": {"a": {"at": None, "name": "x"}}}}):
            self.assertEqual(fleetstate.hand_over(cli._state_dir(self.fleet), {}), [])


if __name__ == "__main__":
    unittest.main()
