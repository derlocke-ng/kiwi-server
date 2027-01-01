# Machines

A machine is a computer that your network runs on: the rented server, a server or PC at one of your sites, a small board. The network
installs it, gives it its apps, and keeps it updated.

![The Machines page: every machine in a table by site, with its state, its apps, its load and its last backup](images/machines.png)

## Add a machine

On the [control page](control.md), press **+** beside the network's name and choose what it is:

| | |
|---|---|
| **Node** | a server or a PC at one of your sites |
| **Board** | an Odroid, a Rock Pi or another [small board](boards.md) |
| **Master** | a rented server, the one machine that the Internet can reach |
| **Router** | an [OpenWrt router](routers.md) that joins the VPN |

The page then asks how the machine gets its system. Two ways suit most people:

- **Starter stick.** Start the PC from the [starter stick](getting-started.md#without-a-linux-computer-the-starter-stick). Its
  screen shows an address and a code. Type both in, choose what the machine should do, and press *Adopt*.
- **Install media.** The page makes a USB stick's content for exactly this machine.

Either way the PC's disk is erased. If the machine runs Debian already, choose *Debian*, and nothing is erased.
If Kiwi shows an SSH host key, compare its fingerprint with the one on the machine before you press **Continue**.

Last, choose a *preset* and tick the [apps](apps.md) it should run. Overview then lists each step that is left as a button.

## What the states mean

| State | What to do |
|---|---|
| *OK* | nothing |
| *Warning* | look at it soon: its page says what it is |
| *Critical* | something does not work now |
| *Unreachable* | check that it is switched on and has a network |
| *Waiting for unlock* | it restarted, and its disk waits: press **Unlock disk** on its page |
| *Suspended* | it sleeps until its time, as you set it |

A machine that waits for its unlock is also announced: as a notification of Kiwi on a controller phone, of Kiwi Server on
a controller computer, and of the browser with the control page open (allowed once, at your first click there). The
control node cannot announce its own wait.

## Change what it does

Open the machine's **Settings**, make your changes and press **Save and apply**.
After **Save**, a running machine fetches the changes within a minute or the page offers **Apply**.
A new machine gets the settings at setup. An app may restart.

## Updates

The system and the apps update automatically. Automatic updates restart a machine only in its *maintenance window*, Sunday at 03:30 unless you
change it under **Network settings** or in the machine's settings. **Update network** and **Update…** restart a machine at once when its update needs it. A machine whose disk is unlocked by another one restarts only while that one answers.

If an app does not run well on its new version, its page says so and offers to go back.

With several machines at one place, add *Package and image cache* to one of them. Container images and Debian packages are then fetched from the
Internet once, and the other nodes there take them from that machine. While it is off, they fetch directly.

Some PCs also offer new firmware (BIOS). Then the machine's page has **Install firmware updates…**. It installs nothing without asking.

## More disks

The installation takes one disk, the system disk. A second disk can be a data disk. It holds files and no part of the system.

1. Open the machine's page. **Disks** lists each disk with its model, its size and what is on it.
2. Press **Use for data…** on a disk other than a USB drive. You can keep one XFS, ext4 or Btrfs filesystem with a UUID.
   An empty disk or one you erase by typing its name gets XFS by default.
3. Press **Apply**. The first data disk is mounted at `/mnt/data`, the next at `/mnt/data2` and so on.

The page says before you confirm whether the disk will be encrypted. The apps do not move their data to a data disk yet.

**Disks** checks health at most once a day without waking a sleeping disk.
For health readings, install `smartmontools` or, for NVMe, `nvme-cli` on the machine.
Plan a replacement at **Wears out** (90 % worn) and back up the disk right away at **Replace it**.

When you install the machine anew, only the system disk is erased. Make the install media again first: they name the data disks, and the
installer stops when the disk it would take is one of them. The first apply mounts the data disk again with everything on it. A data
disk is not a backup: when the disk fails, what was on it is lost. [Data disks in detail](machines-reference.md#a-second-disk-for-the-data)

## Restart, rebuild, remove

These are behind the ⋮ on the machine's page, except **Power on**. Each asks first.

| | |
|---|---|
| **Reboot…**, **Power off…** | as the names say |
| **Power on** (on its page) | starts a machine at your site that is off, if you allowed that in its settings and the PC can do it |
| **Rebuild…** | installs it anew under the same name. Press *Back up now* first: it gets its data back from the last backup |
| **Remove…** | **Remove** leaves the data and secrets on disk. **Remove and erase** deletes the LUKS keys on the listed disks or, at netcup, formats the disks and deletes the server snapshots |

A rented server has two more, which work without a login on it:

| | |
|---|---|
| **Restart at provider…** | off and on at its hosting provider, for a server that does not answer any more |
| **Server snapshots…** | a copy of its disk at the provider: *Take* one before a risky change, and *Go back…* to it. What the server wrote since is gone then. They go with the server, so they are no backup. The same page starts the provider's *rescue system*, for a server that does not boot |

The commands: [a server at netcup](getting-started-reference.md#a-server-at-netcup).

## More

All settings, commands and special cases: [Machines in detail](machines-reference.md).
