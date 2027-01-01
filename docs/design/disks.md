# Data disks: picked, not typed

Status: decided by the owner on 12 Dec 2026. Built: a machine reports its disks (2.343.0), its
Overview shows them (2.344.0), and **Use for data…** on a disk it reported: an empty one, one with
data kept as it is, one with data erased after its name was typed; a second data disk at
`/mnt/data2` (`lib/kiwiserver/datadisk.py`; the command, the API, the page and Kiwi Server); a data
disk bound to the machine's Tang servers, with no key in a role script (see "How a data disk is
keyed"); an empty disk of a new machine used at its first apply, with the apps' folders on it ("New
machines"); a missing data disk as a problem with its model and size. Tried on virtual machines with
real disks: `tests/drills/data-disk-vm.py`, `data-disk-apps.py` and `first-disk-vm.py`. Not built yet:
the apps' data of a machine that runs moved onto its first data disk. It replaces the data-partition
proposal of 17 Nov.

## Why

A machine's settings asked for its data disks as lines to type (`LABEL=data /mnt/data`). Nobody
knows those lines, an empty new disk could not be set up from the page, and the apps did not move
their data onto the disk by themselves. The owner: "we need to magically know what lines we should
enter there? … make it good and useful."

## Decided

1. **No RAID.** One disk is one data disk. Two disks are not combined: a failed disk takes no
   other's data with it, and recovery is through the backups, as for everything else.
2. **The apps keep their data on the data disk** whenever a machine has one. Built for a new machine:
   their folders (`docker_dir`). Container volumes stay on the system disk (decided on 1 January 2027: to
   move the runtime's storage is a piece of work of its own, and a database loses nothing on the faster
   disk): Nextcloud's program files, settings and database, the databases of Immich and Paperless,
   PrivateBin's pastes, Portainer's data, Unsloth Studio's folder. The backup holds them as before, without caches.
3. **Nothing is typed.** The disks come from the machine's own report.

## New machines

*Add machine* has one switch, on by default: **Use empty disk** (`auto_data_disk`). At the machine's
first apply, before its apps start, the control node asks it for its disks (`cli.auto_data_disk`) and
takes the largest internal one that is not the system disk, not USB, not in a card reader, and
**empty** (no partition table, no filesystem, nothing in samples of the whole disk). It writes the
ordinary settings: the disk's line in `mounts`, and `docker_dir` at `/mnt/data/docker`. The disk
becomes a data disk: encrypted like the system disk and opened at boot the same way, mounted at
`/mnt/data`, and the apps' folders are there from the start. For a machine set up from its install media the
control node does the same at its first report. The machine gets its role only after that look: fetched
before, it would start the apps on the system disk. When the control node cannot log in, the role comes
once that job has failed, at the latest after 15 minutes. Where the media bring the role themselves, the
look counts only as long as the apps' folders hold no files. The switch is used up by that one look, whatever it found.
A disk that holds data is never touched by itself, and nothing is taken on a machine whose apps may
hold data: adopted, restored, applied before, with an app moved to it, with Data disks or a
`docker_dir` of a person's own.

## A machine's Disks section

Each disk the machine reported: its model, size and what is on it (system, data disk, empty, has
data). USB sticks are not offered.

- **Use for data…** on an empty disk: it becomes a data disk.
- **Use for data…** on a disk that has data: keep it as it is (mounted, not erased), or erase it.
  Erasing names what is lost.
- A second data disk goes to `/mnt/data2`, and so on.
- Adding the first data disk to a machine that runs already moves its apps' data there in one step
  (the apps stop, their data is copied, they start), after a confirm.
- A data disk that is missing at boot is a problem with its model and size, and the apps that
  keep data there do not start empty.

The `mounts:` setting stays as it is, under Advanced, for what this does not cover.

## How a disk with data is erased

Built with *Use for data…* (`tests/test_datadisk.py`, `tests/test_datadisk_surfaces.py`):

1. The disk is named by its `/dev/disk/by-id/…` name (by-path for a virtual disk without a serial
   number), never by `/dev/sdX`. A disk without such a name is not offered. Its model, size and
   serial number stand beside the name wherever a person confirms.
2. What is on it is said before anything happens: its partitions and filesystems with their
   labels and sizes. A partition table alone is not empty. Empty is what the role takes for
   empty: no filesystem, nothing that `wipefs` finds, and nothing but zeros (or ones, a flash
   disk after a discard) in what is read of it (below, "An empty disk"). A VeraCrypt volume,
   plain dm-crypt and a disk whose signatures were wiped show no filesystem and are full of data:
   such a disk is listed as "data without a filesystem known here" and is only erased by its name.
3. Erasing is one act. The person types the disk's name for what they were shown, and every
   surface sends the mark of that (from the UUIDs of its partition table and filesystems, or a
   sum of what is read of it when it has none). The disk is erased at once, on the
   machine, by a script that works the mark out again and erases only when it is the same; never
   while something of the disk is mounted or in use, by a btrfs of several disks or a ZFS pool too:
   the kernel says so before anything is written. Its signatures go and the megabytes that are
   read of it are zeroed, so the disk is an empty one and gets an empty disk's line. No word of the
   erase is in the fleet file, so no apply erases, whatever the disk holds later.
4. An erase cut off in its middle leaves no line and blocks no apply. The disk is shown as what
   it holds then and is erased again by its name.
5. A formatting cut off in its middle is finished by the next apply. It leaves a LUKS header
   without a key slot, or a filesystem that does not mount, and both look like data. The role
   gives what it makes a UUID and notes it on the system disk before it begins (`NAME.making`).
   It formats again only what has that UUID and is not finished: no key slot, or no mount. Cut
   off before the UUID is on the disk, the disk holds noise and no signature: the note names the
   disk (by-id name and size) that was empty when it was written. An encryption that was cut off
   wrote nothing behind the first 32 MB: with something there the disk is left alone. A
   disk is used only after the note is gone, and a disk that leaves the settings leaves no note.

## How a data disk is keyed

Decided on 22 December 2026 (the security finding of the review of #1003): no key file on a disk
that is not encrypted, and no key in a role script. Built (`unlock.data_way`, `unlock.data_disks`,
`roles.mount_lines`; `tests/test_datadisk_keys.py`):

| The machine | Its data disk |
|---|---|
| opens with Tang servers that it reaches by itself (`unlock.rings`, none of them needed through a forwarded port) | LUKS, bound to the same Tang servers with the same Clevis tree, and the machine's LUKS password in a second key slot. No key file. |
| has an encrypted system disk and no such Tang servers | LUKS, a key from the network's seed in a file on the system disk (0600, root), and the machine's LUKS password in a second key slot. |
| has a system disk that is not encrypted | not encrypted. No key reaches the machine. The text says so before the person confirms. A disk found in LUKS there ends the apply with that reason. |

**How a key reaches a machine that keeps a key file:** over SSH on stdin before its role runs
(`unlock.put_data_keys`, after the check that its system disk is encrypted), or as a file of its
secrets bundle (`kiwi/disks/NAME.key`, mode 0600), which is encrypted for that machine. A key file
that is there gives way to another key only when it does not open the disk and that one does. A new
seed gives a new key: `unlock.data_disks` adds it to the disk before it replaces the file, and
removes the old key once the new file is on the disk for good.

A CoreOS or uCore machine counts as encrypted from its settings (`encryption`), also before its first
apply has put a LUKS password on record; one whose plain disk a person accepted (`quiet: [disk-plain]`)
does not. When a machine answers that its system disk is not encrypted although its settings say so,
an apply that has an encrypted data disk stops (`atrest.check`): no key goes onto that disk.

**A machine with Tang servers.** The role cannot be given the machine's LUKS password (none
travels in a bundle), and it must be able to set a disk up alone, at a first start too. So:

1. The role encrypts the empty disk with a key it makes on the machine, in a file on the system
   disk, which is encrypted. The key goes nowhere else. It belongs to the disk, not to its place: it is
   written under the LUKS UUID the disk gets (`disks/UUID.key`) before the disk is encrypted, and
   `disks/NAME.key` is a copy of the key of the disk that is at the place now.
2. `unlock.data_disks` runs over SSH with the binding of the system disk (`unlock.bind`: every
   apply, and the control node's `bind_tick` when the machine reports a data disk as `tang-file`).
   It adds the machine's LUKS password, opened with the key file, and binds the disk to the Clevis
   tree the system disk is bound to.
3. Only when the Tang servers gave the disk's key from the machine in that same run (`clevis luks
   pass`), and the LUKS password opens the disk, the key file's key slot and the key file go.
   Clevis binds without asking a Tang server, so a binding alone proves nothing. For the same
   reason a binding to other Tang servers goes only after the new ones gave the key.

While the Tang servers do not answer, an apply adds the LUKS password alone.

Until 2 the key file is the disk's only key. When another disk takes its place at that
moment, the first one's key stays (`disks/UUID.key`) and opens it when it is back. A machine that is installed anew before step 2 has lost it: what the apps wrote since the
first start is lost with it. The first apply closes that gap.

A data disk is bound to the machine's own key on each Tang server, as its system disk ([Disk unlock](unlock.md)).
A Tang server is silent for that key while the machine's At boot says so (On demand, Planned restarts, the pause), so a
binding that gives no key proves nothing either. Whether a disk is bound to the keys wanted is what its Clevis token says
(the advertisements it was made with, `DATA_TOKENS`). Where a binding is made anew, the Tang servers answer for the
machine for two minutes while that runs (`tangkeys.let`, without its emergency key), as for its system disk, and are
silent again after it.

**New Tang keys** (`rotate … ring`, `rotate … tang`): each machine's data disks are bound to them with its system disk,
before the old ones go. One that cannot be bound leaves the machine on the list of those that wait, and
the old Tang keys stay. A data disk that was not plugged in while the Tang keys were rotated is bound to keys that are gone,
under the same URL: its token says so, and the next apply binds it anew.

Each step is made with something that opens the disk at that moment, and a new way in is tried
before an old one goes. A run that is cut off leaves a disk that opens, and the next run goes on.

**At boot.** A disk with a key file has a line in `/etc/crypttab`, as before. A disk bound to Tang
servers has none: `kiwi-data-disks.service` opens it after `network-online.target` (`clevis luks
unlock`, or the key file while there still is one) and mounts it. It asks every 10 seconds for 5
minutes and then fails; systemd starts it again each minute. While a disk is locked or missing
nothing is mounted at its place. A person opens it meanwhile with `kiwi-server unlock NETWORK
MACHINE --data` (`unlock.open_data`): the machine's LUKS password goes over SSH on stdin, and no
key slot and no file on the machine changes. The role writes the data disks into a table
(`/etc/kiwi-server/disks/table`: name, LUKS UUID, place, way), which the service, the machine's
report (`data_disks`: place, state, way) and the scripts below read.

**The system disk's scripts.** A data disk in LUKS opens with the machine's LUKS password too. The
scripts that bind the system disk or change its password look at the disk the system runs on and at
no other (`atrest.OWN_DISKS`), and so does the machine agent's own binding; the agent then binds
each bound data disk of the table to the same tree. An old binding goes only after the new one gave the
disk's key. At boot changes no disk: an On demand machine's data disks stay bound, and its Tang servers are silent
for them as for its system disk.

**`rotate luks`** replaces the password on the system disk, then on each data disk
(`luksChangeKey`). The old password stays on record (`secrets/luks/NAME.before`) while a data disk
that was not there may still have it; every later run of `unlock.data_disks` replaces it, and the
file goes when no disk is left. Which data disks the LUKS password opened is on record too, by their LUKS
UUIDs (`secrets/luks/NAME.data`): a disk that was taken out of the machine and out of its settings still
counts, so no earlier password is given up while there is one. An erase by Use for data takes it off.

**Not covered:** a machine whose Tang servers are forwarded to its boot system keeps the key
file.

**Installed anew.** The password of the installation before stays on record (`NAME.before`) until the
data disks have the new one; a disk the role has not set up yet does not count as one that has it. The
role installs Clevis where a bound disk needs it: on a new Debian it comes with the binding of the
system disk, which is after the role.

**The install media** know the data disks (`datadisk.media_sh`): `auto` leaves them out; the installer
stops when the disk it would take is one of them, or when one is not found or is known by its port only
(by-path) and the system disk is not named by its by-id name. `auto` takes the one disk that is left:
with none, or with several beside data disks, the installer stops. `build` refuses when `disk:` is a data disk's own name.

**An empty disk** has no signature and nothing in the megabytes that are read (`datadisk.LOOK_SH`): its
first 8 and last 4, 63 spread evenly over it, and those where btrfs and ext4 keep a copy of their
superblock. A disk whose beginning and end were wiped holds its data in the middle, and is not empty.

**A disk that cannot be read** is not an empty one either. blkid and wipefs print nothing for both, so the
role reads those megabytes past the cache first; on an error it stops and changes nothing.
The list says `unreadable`, and such a disk is not offered.

**Apps while the disk is away.** The disk's line in `/etc/fstab` is `nofail` and never `noauto`: kiwi-stack
and the backup look for the disks that file names. An app whose folder is on a missing one does not
start, its backup is not made of the empty folder, and kiwi-stack starts the app when the disk is
mounted. The folder below the mount is immutable (`ks_place`) as well, since docker starts what ran
before kiwi-stack is asked, and makes the folders its containers miss.

**Another disk at the same place.** The volume and the key file are named by the place. So an apply looks
which LUKS volume is open there and what is mounted: another disk's is closed when nothing uses it, else
the apply stops and writes to neither. Two places that give one name (`/mnt/a-b`, `/mnt/a/b`) are refused.

**A disk without a serial number** is named by its port (by-path). The role notes what was on it
(`disks/ports`): an apply that finds something else in that port stops, and at boot such a disk is mounted
by its filesystem's UUID.

**A disk leaves only by the settings.** Its lines in `/etc/fstab`, `/etc/crypttab` and the role's table
change at the end of an apply that found every disk and opened it. When a machine's new pieces do not
apply, its agent runs the ones before again. Those can be older than the disk, so that run takes no disk
out (`KS_WAY_BACK`).

**Remove and erase** erases the key slots of the data disks too, by the LUKS UUIDs in the role's table. A
data disk that was not there keeps its keys, also one that was taken out of the settings before
(`NAME.data`), and so does a LUKS disk that no settings name. The machine's LUKS passwords are set aside then, not deleted.
A data disk that keeps its keys is named wherever the erase is said: the machine is not called erased then, and Delete network
names it at its end and again after a cut. A rented server is different: its hosting provider formats every disk the server has
there, a LUKS disk that no settings name and a disk in the clear too; until that is done, a data disk that kept its keys is named. When a machine cannot read its list of mounts or of
block devices, nothing is erased: an unread list is no empty one. The same for LVM's lists (`lvs`, `pvs`, with `--foreign`, so that a
group with another host's system ID is listed too): they exit 0 with no volume group, with one whose volume is missing, with a copy of
one, with a foreign one and with another disk's damaged metadata (Debian 13, lvm2 2.03.31, and Fedora CoreOS 45, 2.03.43, on lab VMs,
26 Dec 2026), so another exit stops the look. Two devices with a data disk's LUKS UUID, none of them open, are a copy of it or one disk on two paths
(multipath): the look does not tell which, so neither is erased, and the words name both cases. One device alone can be a copy too, with the original in a drawer, and the machine opens
it at its start: so an apply writes a sum of each encrypted data disk's WWN, else its serial number, its partition's id and its LVM volume's name into `/etc/kiwi-server/disks/devices`, and the look calls a disk
with that LUKS UUID and another number a copy, mounted or not. It stays (decided 30 Dec 2026). The erase script gets that sum along and takes no other disk that stands at the same name by then. A disk that cannot be asked keeps its keys, and the system disk with it. No line there, for a disk that says neither: as before. A data disk known only from `NAME.data` is shown before
the erase too: attached, as a former data disk; away, by its LUKS UUID; on a machine that does not answer, by its LUKS UUID,
"Not known: NAME does not answer".

**The network backup on the boot partition** (`/boot/kiwi-network-backup`) is deleted before the first key slot goes (`wipe.BOOT_COPY`):
only where backup.py writes it (`/boot` a boot partition of its own, of a kind it writes), and only its files there, by their names
(`YYYYMMDDTHHMMSSZ.age`, `.incoming.XXXXXX`), each a plain file and no link; the folder goes when it is empty then. A folder that is a
link, a mount point or not a folder is not looked into. A read-only `/boot` is written in a mount namespace of its own, with that
mount's own flag lifted there alone (`mount -o remount,bind,rw`); a file system that is read-only itself is not written. backup.py's
lock is held from there until the machine is off. Gone is said only when every delete and the file system's sync worked and none of
its files is left. One that could not be deleted is named; so is one that may be there (a failed sync, the lock held for a minute, or
a copy on record while no boot partition was mounted), and the record keeps it. Delete network names them at its end. Tried on lab
VMs, 26 Dec 2026: Fedora CoreOS 45 (`/boot` ext4, read-only for its mount) and Debian 13 (`/boot` in `/`; ext4 and vfat mounted there,
writable and read-only): what else was in the folder, a file system mounted at it, a folder of `/boot` bound onto it and a link in its
place stayed, and `/boot` was not writable from outside at any moment. Remove alone leaves it there and names it, on every surface.
Delete network's end has a row for each machine whose network backup stays there or may stay ("Network backup stays on its boot
partition", "Network backup: not known whether deleted"); the machine itself reads Erased, its disks were. backup.py's writer of that
copy lifts a read-only `/boot` the same way, under the same lock. One mounted `ro` (the file system's own flag too: fstab's `ro` on
Debian and Armbian) still gets its copy, as before: that flag is lifted for the write and put back on every way out (the end, a copy
that does not fit, a failure, a signal; a run killed outright leaves a mark in `/run`, and the next run puts it back first). Before,
it stayed lifted after the write. A signal ends the write at once (it runs in the background, the shell waits for it and its trap
ends it). The mark names the file system (its device number): only that one is put back, and only while `/boot` is still
read-only for its mount and writable in itself; a `/boot` someone made writable meanwhile stays so. A flag that cannot be put back
(a file open for writing there) is said as such, and a copy written is noted all the same. The writer removes only its own plain
files there, by the same names as the deletion, each found by the shell's pattern and removed there (no list of names); a folder,
a link or another file with such a name stays, and a folder that is a link or a mount point (or where `mountpoint` is missing) is
not written. The new copy is moved into place with `mv -n` (`RENAME_NOREPLACE`): a link, a folder or on vfat a name that differs
in case only is not replaced, and nothing is written then. The old copy goes only once the new one is there, read back and
compared; room is looked at before the write, so a new copy that is whole stays, also when the system took room meanwhile, and the
next run gives the room back. Nothing mounted at `/boot` keeps the network's record of the copy there (it can be on that
partition). A holder of the lock that is stuck: a writer says busy after a minute, the deletion goes on and names the copy as not
known whether deleted; it takes the lock before it looks at the folder, so a first copy being written is waited for. The deletion leaves the copy on such a file system and names it. Lab VMs, 26 Dec 2026, Fedora CoreOS
45 and Debian 13: two writers, and a writer and the deletion, wait for each other; too little room for a new one leaves the old one
whole; `/boot` was never writable from outside.

## Open while building

- Where each app's data goes on the data disk (`/mnt/data/<app>`), and the apps that have a
  setting of their own for it (backup-server's `data_dir`).
