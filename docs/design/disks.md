# Data disks: picked, not typed

Status: decided by the owner on 12 Dec 2026. Built: a machine reports its disks (2.343.0), its
Overview shows them (2.344.0), and **Use for data…** on a disk it reported: an empty one, one with
data kept as it is, one with data erased after its name was typed; a second data disk at
`/mnt/data2` (`lib/kiwiserver/datadisk.py`; the command, the API, the page and Kiwi Server). Not
built yet: the switch in *Add machine* with the empty disk used at the first start, the apps' data
moved onto the first data disk, the apps' data on the data disk from the start, and a missing data
disk as a problem with its model and size. It replaces the data-partition proposal of 17 Nov.

## Why

A machine's settings asked for its data disks as lines to type (`LABEL=data /mnt/data`). Nobody
knows those lines, an empty new disk could not be set up from the page, and the apps did not move
their data onto the disk by themselves. The owner: "we need to magically know what lines we should
enter there? … make it good and useful."

## Decided

1. **No RAID.** One disk is one data disk. Two disks are not combined: a failed disk takes no
   other's data with it, and recovery is through the backups, as for everything else.
2. **The apps keep their data on the data disk** whenever a machine has one.
3. **Nothing is typed.** The disks come from the machine's own report.

## New machines

*Add machine* has one switch, on by default: **A second disk for data: used when it is empty.**
At the machine's first start, before its apps start, its role looks for an internal disk that is
not the system disk, not USB, and **empty** (no partition table, no filesystem). That disk
becomes the data disk: encrypted like the system disk and opened at boot the same way, mounted
at `/mnt/data`, and the apps keep their data there from the start. A disk that holds data is
never touched by itself.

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

Built with *Use for data…*. Three things hold on every surface (`tests/test_datadisk.py`,
`tests/test_datadisk_surfaces.py`):

1. The disk is named by its `/dev/disk/by-id/…` name (by-path for a virtual disk without a serial
   number), never by `/dev/sdX`. A disk without such a name is not offered.
2. What is on it is said before anything is written: its partitions and filesystems with their
   labels and sizes.
3. Erasing needs the disk's name typed. The line written into `mounts` carries a mark of what was
   on the disk then (`erase=…`, from the UUIDs of its partition table and filesystems). The
   machine erases the disk only while it still holds exactly that, never while something of it is
   mounted or in use, and never a second time: once it is the data disk, the mark fits no more.
   No other way of saving *Data disks* on the control node takes a new `erase=` word.

## Open while building

- How the role tells an empty disk on every system (CoreOS, Debian, Armbian) without a mistake.
- Where each app's data goes on the data disk (`/mnt/data/<app>`), and the apps that have a
  setting of their own for it (backup-server's `data_dir`).
