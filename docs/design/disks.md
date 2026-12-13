# Data disks: picked, not typed

Status: decided by the owner on 12 Dec 2026. Built: a machine reports its disks (2.343.0) and
its Overview shows them (2.344.0). Not built yet: **Use for data…** and what follows from it. It
replaces the data-partition proposal of 17 Nov.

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

## Open while building

- How the role tells an empty disk on every system (CoreOS, Debian, Armbian) without a mistake.
- Where each app's data goes on the data disk (`/mnt/data/<app>`), and the apps that have a
  setting of their own for it (backup-server's `data_dir`).
