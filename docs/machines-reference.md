# Machines in detail

Everything, with the commands and settings. The short page for everyday use: [Machines](machines.md).

## Operating systems

- `coreos`: Fedora CoreOS stable.
- `ucore`: CoreOS that rebases itself onto a `ghcr.io/ublue-os/ucore*` image,
  like the uCore project's own autorebase example.
- `debian`: trixie netinst, preseeded; `debian.arch: arm64` for arm64. A board
  that runs its own Debian or Armbian: [Boards](boards.md).
- `armbian`: a board's own Armbian disk image, ready to flash ([Boards](boards.md)).
- `coreos-ram`: a master that lives in RAM (see below).

## What you get

`kiwi-server render` and `build` write `output/<host>/`. While the secret
store is open it lives in the secret store's tmpfs: the rendered files hold the
network's secrets and are made again by every command, so they never touch the
disk. Only the ISO, and beside a bare one a `.bare` mark, stays on disk in
`output/<host>/`. A render removes the plain copies an older release left
there.

| file | what |
|---|---|
| `<host>.role.sh` | the role as one script: settings, embedded files (the rendered apps among them), the common library, the role body. Mode 0600 — it holds secrets |
| `<host>.stack/` | module roles: the rendered `docker-compose.yml`, the module configs (nginx.conf, post-rules.txt, gw.sh, start.sh, torrc, Pi-hole's records) and the machine's systemd units — for review; the script carries a copy |
| `<host>.bu`, `<host>.ign` | CoreOS/uCore: Butane (fcos 1.6.0) and Ignition. Local admin user, hostname, static network, time zone, update policy, `kiwi-role.service` with the script, uCore autorebase units |
| `<host>.preseed.cfg`, `<host>.kiwi-server/` | Debian: the preseed, and the files its late command copies in from `/cdrom/kiwi-server` — role script, `kiwi-role.service`, SSH keys, sudoers, sshd and update policy |
| `<host>.iso` | the unattended installer |
| `README.txt` | the same, for that machine |

## Install media

- **CoreOS/uCore** media is the stock live ISO after `coreos-installer iso
  customize --dest-device <disk> --dest-ignition <host>.ign`. No network is
  needed for the install; Ignition is embedded for the installed system.
  The disk is encrypted. When the machine's Tang servers answer at build time,
  Clevis binds the disk to them (network unlock, NBDE: Tang
  servers on other machines unlock the disk at boot, see
  [Security](security-reference.md#disk-unlock)). Otherwise its TPM stands in until the first reboot after
  the first apply. Then the Tang servers unlock it (or only its LUKS password). The install checks for a TPM 2.0
  and 4 GB of memory first and stops with what to do when one is missing;
  *Disk encryption* off (its settings, Next install; `encryption: false` in the
  network file) installs it plain, by choice, and every
  page says so afterwards (docs/design/encryption.md).
- **Debian** media is the stock netinst with the preseed appended to the
  installer's initrd, so it answers from the first question on. The boot
  menus are rewritten to start the unattended entry after a second, and the
  machine's files are under `/kiwi-server`. `xorriso -boot_image any replay`
  keeps the original BIOS/UEFI boot setup.

## First boot

`kiwi-role.service` is a oneshot that runs `/var/lib/kiwi-server/role.sh` as
root after the network is up, and never again once
`/var/lib/kiwi-server/role.done` exists.

- A failed run is retried on the next boot and shown on the console; the log
  is `/var/log/kiwi-server-role.log`.
- On uCore the unit also waits for `/etc/ucore-autorebase/signed`, so the
  role always runs on the final image.
- The script can contain secrets, so it removes itself once it has
  run without a fault. After an `apply` it is removed however the run ended: the next
  apply sends it anew. Only the script install media put there stays after a failed
  first boot, for the next boot's try. To run the role again, apply the machine from a
  controller (a computer that manages the network; `kiwi-server apply`): that sends a fresh copy.

## Firewall

A Debian, Armbian or Fedora CoreOS machine has a firewall of its own (nftables, the table
`inet kiwi`); uCore brings firewalld, which kiwi-server sets up. Only SSH and the ports its apps need are open to its networks.
Its containers, and what comes to it over the VPN, reach it as before. New SSH
connections from one address are limited by the nftables rules to 20 a minute. A machine with the
`fail2ban` app uses that app's limit instead.

- Every apply writes the rules again from the machine's apps and loads them only
  when they changed. `kiwi-firewall.service` loads them at every boot.
- SSH is never closed: the rules always open the ports sshd listens on. Rules
  that do not load leave the rules the machine had, with a warning.
- Only what reaches the machine itself is filtered. What it forwards (the apps'
  published ports, the gateway's LAN) stays with podman, docker and the apps.
- `firewall: false` in the machine's settings switches it off. When firewalld or
  ufw runs on the machine, that firewall stays in charge.
- A service of your own that already listened when the firewall came on (on a
  board you adopted, say) stays open. The machine keeps the list in
  `/etc/kiwi-server/firewall.own`.
- A service you add later is closed. When the rules change, the apply names every
  port that listens and stays closed. Name it under *Open ports* in the machine's
  settings, for example `8123/tcp`, or `open_ports: [8123/tcp, 5000-5010/udp]` in the
  fleet file. On uCore the same setting opens the port in firewalld. A port you take
  off the list is closed again.

## Kernel settings

Every server (Debian, Armbian, Fedora CoreOS on disk or in RAM, and uCore) gets
the same settings in `/etc/sysctl.d/60-kiwi-baseline.conf`. They keep the reverse
path filter loose, turn on SYN cookies, refuse ICMP redirects and ignore broadcast
pings. They also restrict access to kernel addresses and the kernel log. Managed
desktops get no such file. The
[design](design/debian-baseline.md) lists every value and why, and what is still
to be tested on real hardware.

## A second disk for the data

The install media take one disk, the system disk (`disk`), and erase it. On
CoreOS and uCore the install stops, with nothing written, when another disk in
the machine has a partition named `boot` or `root` or a file system with that
label: CoreOS finds its own partitions by these names. Take such a disk out for
the install, or erase it if nothing on it is needed. A
machine with a second disk for the data says so in its settings ("Data disks"
in Kiwi Server, the desktop app for controllers, and on the control page), or in
the fleet file. *Disks it has*, next to Data disks, lists
the disks the machine sees; a filesystem that is not mounted gets *Add data disk*,
which adds its line (Apply mounts it):

```yaml
hosts:
  papaya:
    disk: /dev/nvme0n1                  # the system: erased by the install media
    mounts: ["LABEL=data /mnt/data"]    # the data: mounted, never erased
```

### Use for data

A data disk is a second disk of a machine that holds files and no part of the
system. The system stays on the system disk, so the machine can be installed
anew without touching what is on the data disk.

*Disks it has* and the **Disks** list on a machine's Overview show each whole
disk with its model, its size, its serial number and what is on it. *Use for
data…* makes one a data disk, with no line to type:

- An **empty** disk gets a filesystem (xfs) at the next apply and is mounted at
  `/mnt/data`. A second data disk goes to `/mnt/data2`.
- A disk that **has data** and holds exactly one xfs, ext4 or btrfs filesystem
  can be kept. It is mounted as it is, and nothing is erased.
- A disk that has data can be **erased**. You are shown what is on it, and you
  type the disk's name to confirm. The name is the disk's entry under
  `/dev/disk/by-id/`, which for many disks is a number such as `wwn-0x5000c5…`;
  its model and serial number stand beside it. The disk is erased at once, on
  the machine, and only what you were shown: when it holds something else by
  then, or something on it is mounted or in use, nothing is erased. Nothing of
  the erase stays in the fleet file, so no later apply erases anything.

Whether the new filesystem is encrypted, and what opens it, is said before you
confirm. [How a data disk is encrypted](#how-a-data-disk-is-encrypted) has the
three cases.

The system disk, USB drives and disks that are data disks already are not
offered. A disk with a partition table and nothing else counts as one that has
data. So does a disk without a filesystem known here that is not empty at its
beginning or its end, such as a VeraCrypt volume. A disk that gives read errors
is shown as *cannot be read* and is not offered; an apply that comes upon one
leaves it as it is, stops and says so.

Apply the machine afterwards: the apply makes the filesystem and mounts the
disk.

```bash
kiwi-server disks ~/kiwi/fleet.yaml papaya                         # its disks, each with its name
kiwi-server disks ~/kiwi/fleet.yaml papaya ata-WDC_WD20_WX12 --use # an empty disk
kiwi-server disks ~/kiwi/fleet.yaml papaya ata-ST4000_ZDH1 --use --keep
kiwi-server disks ~/kiwi/fleet.yaml papaya wwn-0x5000c5 --use --erase wwn-0x5000c5 --mark 0da67a461f7d003c
kiwi-server apply ~/kiwi/fleet.yaml papaya
```

`--keep` mounts a disk with data as it is. `--erase` takes the disk's name once
more and, with `--mark`, the mark that the listing printed for what is on the
disk. At a terminal you can leave both out: the command shows what is on the
disk and asks for the name. `--dry-run` says what would become of the disk and
changes nothing.

If an erase is cut off in its middle, by a power cut for example, look at the
machine's disks again. The disk is shown as what it holds now, and you erase it
again the same way. An apply that is cut off while it formats an empty disk
needs nothing from you: the next apply formats that disk again. It recognises
the disk by a UUID that it noted before it began, and never formats another one.

An app does not move its data to a new data disk yet. Where an app has a
setting for the folder its data lives in, such as Nextcloud's, set it to a
folder on the disk before the app's first start.

### A new machine with an empty second disk

*Add machine* has the switch **Use empty disk**. It is on for a new machine, and
`kiwi-server add` takes `--no-auto-data-disk` to turn it off. At the machine's
first apply, before its apps start, Kiwi looks for empty internal disks and
takes the largest one. The disk becomes a data disk at `/mnt/data`, and the
apps' folders are made in `/mnt/data/docker`. Both are ordinary settings then
(`mounts` and `docker_dir`).

Kiwi takes no disk when:

- none of them is empty. A disk with a filesystem, a LUKS header, a partition
  table or LVM has data, and so has one where Kiwi reads anything else in its
  samples of the whole disk
- the empty disk is a USB drive or in a card reader
- the machine was adopted, restored or applied before, or an app was moved to it
- the settings name data disks (`mounts`) or a folder for the apps (`docker_dir`)
  already
- the folders for the apps hold files

Not everything an app keeps is in its folder. Some apps keep a part in container
volumes, and these stay on the system disk, as the container images do:

| App | In container volumes, on the system disk |
|---|---|
| Nextcloud | its program files and settings, its database and the database's dump, its caches; not the files of its users |
| Immich | its database, its caches; not the photos |
| Paperless | its database and its queue; not the documents |
| PrivateBin | the pastes |
| Portainer | its settings and users |
| Local AI with Unsloth Studio | the folder of Unsloth Studio; not the models |

The backup holds these volumes too, without the caches and the queue.

### The line in the fleet file

An entry is the disk and where it goes. Name the disk by its label
(`LABEL=data`), its `UUID=…` or a `/dev/disk/by-id/…` path: `/dev/sda` can be
another disk after the next boot. This lists what a machine has, with the line
for a disk that holds data and is not mounted:

```bash
kiwi-server disks ~/kiwi/fleet.yaml papaya
```

The disk is mounted at every apply, before the apps start (an app is a program
that runs on a machine, such as Nextcloud or Pi-hole), and at every boot. A machine
installed anew finds its data disk again this way, with nobody mounting it by
hand. When the disk is not there, the apply stops and says so: apps writing into
an empty folder on the system disk would look like lost data later.

When the disk is missing at a boot, the apps with data on it stay down, and
nothing of them is backed up or restored. The other apps run, and `kiwi-stack
status` on the machine names the disk. A disk that comes later is mounted then,
and the apps start. A disk that you unmounted stays unmounted until you mount it
again. After a power cut, Docker can start such an app for some seconds before it
is stopped; Podman does not.

A new, empty disk needs a filesystem once: `"LABEL=…"` cannot name it yet, so
give its by-id path and a third word, `xfs` or `ext4`. That is only ever done on
a disk with nothing on it, and it is encrypted first, as the system disk is:

```yaml
    mounts: ["/dev/disk/by-id/ata-Samsung_SSD_870_S5Y1 /mnt/data xfs"]
```

A fourth word `plain` (or a machine with `encryption: false`) leaves it
unencrypted. A disk that already holds data is mounted as it is;
`kiwi-server status` says when a data disk is not encrypted. To encrypt one that
holds data, copy the data off, empty the disk (`wipefs -a`) and give its entry
the format word.

### How a data disk is encrypted

A new data disk is put in LUKS when the machine's system disk is encrypted. What
opens it depends on how the machine's own disk opens:

| The machine | The data disk |
|---|---|
| opens with Tang servers that it reaches without help | is bound to the same Tang servers (Clevis), and the machine's LUKS password is in a second key slot. No key file. |
| has an encrypted system disk and no such Tang servers | has a key from the network's seed. The key is a file on the system disk, readable by root only. The machine's LUKS password opens it too. |
| has a system disk that is not encrypted | is not encrypted. No key reaches the machine. A disk found in LUKS there ends the apply with that reason. |

A Tang server that somebody forwards to a machine's boot system (`unlock.via`
with `127.0.0.1`) does not answer once the machine runs. Such a machine keeps
the key file.

No key is in a role script. A key file's key reaches the machine over SSH
before its role runs, or in its secrets bundle, which is encrypted for that
machine.

On a machine with Tang servers the steps are these:

1. The role encrypts the empty disk with a key it makes on the machine. The key
   is a file on the encrypted system disk and goes nowhere else.
2. kiwi-server adds the machine's LUKS password and binds the disk to the Tang
   servers. It does this over SSH, with the binding of the system disk: at an
   apply, and from the control node when the machine reports a disk that still
   has its key file.
3. When the Tang servers gave the disk's key from the machine, the key file and
   its key slot are removed. Until then the key file opens the disk.

At boot, a disk with a key file is opened by systemd (`/etc/crypttab`). A disk
bound to Tang servers is opened by `kiwi-data-disks.service` after the network
is up. The service asks every 10 seconds for 5 minutes, then once a minute, so
a Tang server that answers late still opens the disk. While a data disk is
locked or missing, nothing is mounted at its place, and the machine's report
says which disk it is.

An app whose folder is on that disk does not start then, and nothing can write
into the empty folder below the disk: it is made immutable (`chattr +i`). When
the disk opens later, by its Tang servers or by you, the apps start.

While the Tang servers are away, you can open the disk yourself. This opens the
locked data disks of a running machine with its LUKS password from the
network's secrets, and mounts them:

```bash
kiwi-server unlock ~/kiwi/fleet.yaml papaya --data
```

The password goes over SSH and is not kept on the machine. After the next
restart the disk waits for its Tang servers again.

`kiwi-server rotate <network> luks <machine>` gives the machine's data disks the
new LUKS password as well, and the old one opens none of them afterwards. A data
disk that is not plugged in keeps the old password; the command says so, and the
disk takes the new one at the next apply that finds it.

`rotate seed` leaves the key of a key file as it is. If the network's seed was
lost and made anew, the network has another key for the disk: the next apply adds
that one to the disk before it replaces the file, then removes the old key.

### When the machine is installed anew

The installation erases the system disk. The data disk is not touched, and its
line stays in the fleet file. The first apply finds the disk, opens it and
mounts it with everything on it; it formats only a disk with nothing on it.

Make the install media anew before you install: `kiwi-server build` puts the
names of the machine's data disks on them. The installer looks at the disks
before it erases one:

- With `disk: auto` it leaves the data disks out and takes the one disk that is
  left.
- When the disk named in `disk:` is a data disk, it stops and says so. `/dev/sda`
  can be another disk today, so name the system disk by its `/dev/disk/by-id/…`
  path.
- When a data disk is not found and the system disk has a name that can change,
  or is `auto`, it stops as well: it cannot tell which disk is which.

- With Tang servers, they open the disk at that apply. They have to answer from
  the machine. The new installation has a new LUKS password, which replaces the
  old one on the disk then. When they do not answer, the apply stops. The LUKS
  password of the installation before is kept until the disk has the new one, so
  `kiwi-server unlock <network> <machine> --data` opens the disk; then apply
  again.
- With a key file, the apply brings the same key again. It comes from the
  network's seed, so the network's secrets have to be the same ones.
- A data disk that is not encrypted is mounted as it is.

A data disk is not a backup. What is on it is lost with the disk, so back up
the apps that keep data there.

Two drills try this on a virtual machine: `tests/drills/data-disk-vm.py` for a
running machine, `tests/drills/data-disk-anew.py` for an installation from its
own install media.

## Updates

The machine fetches updates throughout the week. It reboots for them
in its maintenance window.

**Not this time** beside *Next update* under *System* leaves out one
maintenance window on this machine. A window that is still open counts.
Press it again for one more window. The button goes away if the next
update would then be more than 14 days from the first press.
**Undo** takes back all the windows you left out.

The machine takes the change with its next report, even if it is off now.
Once it reports the change back, its page says *Update skipped*. Until the
start of the next window shown, it installs no automatic OS update, stages
none for a reboot, leaves its apps’ images alone and restarts neither the
machine nor services waiting for that window. The control node leaves it
out of automatic updates too. A new OS image for a master in RAM and a
switch to a new VPN key in its window wait as well.

**Update**, **Update network**, **Restart** and **Apply** still work when
you ask for them. The window comes back on its own. There is nothing to
apply. An operator or admin can do this on the control page, in Kiwi Server
or from a computer joined to the control node.

```sh
kiwi-server updates fleet.yaml lime --skip
kiwi-server updates fleet.yaml lime --undo
```

| operating system | installs updates | reboots |
|---|---|---|
| coreos | Zincati, continuously | only inside the maintenance window (`strategy = "periodic"`, local time) |
| coreos whose disk opens through Tang servers, with Self-unlock for updates, one of two masters, or with an app that has a warm standby | `rpm-ostreed-automatic.timer` stages them; Zincati is off | as ucore: in the maintenance window, and only while its Tang servers, the other master, or its warm standby or the control node answer |
| ucore | `rpm-ostreed-automatic.timer` stages them (the OS image's default) | `kiwi-staged-reboot.timer` reboots into a staged deployment in the maintenance window |
| debian | unattended-upgrades, daily | `kiwi-reboot-if-required.timer` reboots in the maintenance window when `/var/run/reboot-required` exists |
| coreos-ram | the control node makes a new OS image and puts it into the hosting provider's storage ([below](#a-newer-os-image)) | the same job restarts the master from it in the maintenance window and applies its role again; **Update network** does it at once |

`updates.days: []` means any day; `updates.enabled: false` turns all of it
off. Every apply brings a changed window to the machine: its reboot timer (or
Zincati's settings) and the script that reboots it are written anew, and the
timer is off while updates are. A window moved to an earlier day of the week
does not reboot the machine when the change arrives: its next reboot is in the
next window. An older machine gets the current reboot rules
below on its next apply.

**The apps' images** are updated once a week by a timer of their own
(`kiwi-stack update`: pull, restart what changed, prune). Its usual time is Sunday
00:00, each machine at its own fixed time within the two hours after.

- Where the network file sets a maintenance window (`updates.days` or
  `updates.time`, in `defaults` or for the machine), the image update runs inside
  that window: on its first day, from its start, and so that 30 minutes are left
  when it starts last. A window for every day gives Sunday.
- Where nobody set a window, the time stays Sunday 00:00.
- `weekly_update` in the role's settings (**Weekly image update**) is kept
  exactly: another time, or empty for never.
- Two masters in use do not start their image updates at the same time. When
  their times meet, the first master has the first half and the second master the
  second half: 00:00 and 01:00 on Sunday where nobody set a window. A master also
  asks the other one before it starts, as it does before a reboot (below), and
  tries again six hours later when it is not its turn.
- A machine whose time changes does not catch up on a run it "missed" under the
  new time: its next image update is the next time in the window.

Every apply also brings `updates.enabled` itself, as an install would have
set it. On Debian and Armbian, updates switched on after an install with them
off install unattended-upgrades and write its settings
(`/etc/apt/apt.conf.d/20auto-upgrades` and `52kiwi-updates`). Switched off,
unattended-upgrades stays installed, and `20auto-upgrades` tells it not to
run. On uCore, `rpm-ostreed-automatic.timer` is switched on or off with them.

What keeps a reboot from taking a machine away:

- **No reboot while the disk could not be unlocked again.** A machine whose disk
  is unlocked by Tang servers asks them before it reboots for updates, every 30
  seconds for up to 30 minutes. When too few answer, it does not reboot, says so
  in its journal, and tries again in the next maintenance window. Without this a
  machine reboots into a locked disk on the night the machine with its Tang
  server is off.
- **A master that the control node unlocks**, with its LUKS password over SSH or
  by bringing it a Tang server from home, cannot check that itself. The control
  node says with every report of
  the master that it is there for it, and the master reboots only while the last
  word is at most five minutes old. In a network without a control node, or with
  `recovery: {unlock: false}`, such a machine does not reboot automatically.
- **Not in the same hour as its Tang servers.** A machine whose disk is unlocked
  by Tang servers starts its maintenance window 30 minutes after the windows of
  the machines that run them end, where the windows overlap. With the usual
  Sunday from 03:30 for 90 minutes, the machine with the Tang server reboots from
  03:30 and the machines it unlocks from 05:30. Only as many need to be up as its
  Clevis binding asks for (`unlock.threshold`). Past midnight the window moves
  into the next day. A machine that runs a Tang server and whose own disk other
  Tang servers unlock is placed after those first. The machine's page and Kiwi
  Server show the window it keeps, and its ⓘ names the machine it waits for.
  The machines on the way to a Tang server count the same. One is the master
  whose Tang port forward passes the Tang port on to a Tang server at home, for
  a machine at another site ([security](security.md)). The other is the control
  node, where it opens the tunnel to a Tang server for a machine and the Tang
  server's own machine does not (`unlock.openers`).
  An `updates.time` set on the machine itself is kept as it is. When that window
  overlaps, `kiwi-server validate`, the machine's Settings and Kiwi Server warn.
  Two machines that unlock each other's disks keep their times, with the same
  warning; an `updates.time` of its own for one of them settles it. To keep a
  machine at the time Network settings have (03:30, say) when its window would move,
  type that time in its Settings: it is saved on the machine, and the field
  says "Kept at 03:30 on purpose".
- **Not in the same hour as its warm standbys and the control node.** After a
  restart, an app with a warm standby (`keep_ready`) waits until its warm
  standby or the control node says that it still runs there. So a machine that
  runs such an app starts its maintenance window 30 minutes after the windows of
  its warm standbys' machines and of the control node end, where they overlap,
  and none of them restarts in its window. All of them count, not a number of
  them as with Tang servers. With the usual Sunday from 03:30, the machine with
  the warm standby and the control node reboot from 03:30 and the machine with
  the app from 05:30; the length stays the same. The control node moves only for
  its own reasons. An `updates.time` of its own is kept, with the same warning:
  the machine's page and Kiwi Server show it beside its maintenance window as
  "Maintenance windows overlap" and who restarts then too. Where the machine
  with the app keeps its window, the machine with its warm standby starts when
  that window ends, unless it has an `updates.time` of its own or is the control
  node: then it has the warning. Two machines that keep
  each other's apps' warm standbys: the one named first in the fleet file keeps
  its time, the other starts after it. Where that meets a Tang server's order,
  the Tang server's order wins.
  Before such a machine reboots in its window, it asks whether its warm
  standby's machine or the control node was heard in the last three minutes,
  and waits for that until the window's last minute, before anything else of
  the window (one of two masters taking its turn, Self-unlock); right before the
  reboot it asks once more. The control node itself counts only its apps' warm
  standbys. A machine whose apps run in Docker does not ask: Docker starts them
  at boot without a word. When neither answers, or the check fails, it leaves the
  window out. Its page then says "Reboot postponed" with "Warm standby and
  control node silent" or "Warm standby check failed"; from the second window
  in a row that line says how many windows and for how long instead ("2 windows
  left out, for 7 days"), and the sentence says both. The line goes away when
  they answer, with its next reboot, and Reboot under its ⋮ does it now.
- **Not in the middle of a backup.** While the machine's nightly backup, its
  restore test or a backup server's offsite copy runs, the reboot waits, until
  the window's end at the latest. Then the machine's page says which job held
  it, and the next window reboots it without waiting for backups: an offsite
  copy goes on where it stopped, a backup and a restore test try again later.
- **Two masters in use never reboot at the same time.** Before a master reboots in
  its maintenance window, it asks the other one over the link between the two:
  whether it is up, whether its Pi-hole answers, whether the machines and devices
  have reached it, and whether it is about to reboot or update itself. The
  control node is not needed for this. While the answer is no, the master waits.
  - Both want to at the same moment: the network's first master goes, and the
    second one when the first is back.
  - The other one is away, or its VPN server or Pi-hole does not answer: the
    master waits until its window ends and then for the next window. Its page
    says so (*Reboot postponed*).
  - The other one has been away for two days or longer: the master reboots at the
    end of its window all the same, and the network is without a master for that
    reboot.
  - The link between the two is broken and both run: neither can ask. After two
    days each reboots at the end of its window, the second master 20 minutes
    before the first.
  - A standby master carries nobody. It is not asked, and reboots in its own
    window without asking.
- **A power cut.** When the power comes back every machine starts at once, and a
  machine whose disk is unlocked by a Tang server may start before the machine that
  runs the Tang server. It waits and asks again every few seconds, for as long as it
  takes; a Tang server that is silent is given up on after seconds and asked again.
  At least one machine with a Tang server must come up without needing a Tang server
  itself (a small board with no disk encryption does), or the site waits for someone
  to type a LUKS password. `tests/drills/power-cut.py` does this to a site: every
  machine off at once and on again. Tried on 15 November 2026 together with the
  master's server powered off at its hosting provider (`master-gone.py`): the site
  recovered automatically after 7 minutes, and the control node, once it was up, started
  the master again and unlocked its disk: 12 minutes.
- **A hang is reset.** Where the machine has a hardware watchdog (most boards,
  mini PCs and virtual machines do), systemd feeds it. A machine that hangs is
  reset after a minute, one that hangs in the middle of a reboot after ten.
  `watchdog: false` in the machine's settings switches it off.

### Firmware updates

fwupd is the firmware updater of most Linux systems. It updates a machine's
BIOS, its Secure Boot key databases and some other components, from the Linux Vendor
Firmware Service (LVFS). When a machine has fwupd, it says which updates fwupd
offers. It asks fwupd at most every six hours. A machine without fwupd says
nothing about firmware.

fwupd decides from a list of updates that it fetches from LVFS. Where fwupd's
own timer (`fwupd-refresh.timer`) is on, that timer fetches it. Where it is
off, as Fedora's settings leave it on uCore, the machine fetches the list
itself once a day, with fwupd's own command, before it asks. Only the list is
fetched. Firmware is downloaded only when you install it.

While fwupd offers an update, the machine's page and Kiwi Server show it under
*Actions*:

- **Install firmware updates…** names the updates and asks first. The job asks
  fwupd again and installs exactly the updates you were shown, one component after
  the other. If fwupd offers something else by then (a newer BIOS release, say),
  it installs nothing and says so; look at the machine's page again.
- **Install and reboot now…** does the same and then reboots the machine at
  once, as *Reboot* does. It is there only when an update needs a reboot.

fwupd says for each component whether its update needs a reboot. Only then does
the machine reboot, in its maintenance window, as it does for an OS update. The
question says what will happen on that machine:

- Debian, Armbian and uCore reboot in their maintenance window. A machine whose
  disk is unlocked by its Tang servers reboots only when they answer, else in a
  later maintenance window.
- A machine whose disk unlocks only with its LUKS password does not reboot
  automatically, because its disk would then wait for the LUKS password. The update is
  finished at its next reboot. With [Self-unlock for updates](security-reference.md#self-unlock) its TPM
  unlocks the disk, and it reboots in its maintenance window; for a firmware update it does not.
- Fedora CoreOS (`target: coreos`) reboots in its maintenance window for a new OS
  image only, so the firmware is finished at its next reboot.

While fwupd writes a firmware update, it holds a lock that blocks a shutdown.
The reboot in the maintenance window waits for that lock, and only for fwupd's,
until the window's end at the latest. If fwupd still holds it then, the
reboot moves to the next maintenance window, and the machine's page names fwupd
as the cause. The reboot never happens after the window's end, and a machine
whose disk is unlocked by its Tang servers asks them again right before it
reboots.

The Secure Boot warning about Microsoft's 2023 certificate carries the same
button while fwupd offers the update of the Secure Boot Signature Database.
Some firmware takes changes signed by its maker only. fwupd's write is then
refused with "Permission denied", and the job says so and what to do in the
firmware's setup. In a terminal, `kiwi-server firmware <fleet> <host>` lists
the updates; `--yes` installs what fwupd offers then, and `--now` reboots at
once.

## A master in RAM

`target: coreos-ram` ([design](design/ram-master.md)) is the CoreOS live ISO
with the master's live Ignition, booted every time; it touches no disk. The
ISO carries no role, only the machine's SSH host key.

After every boot the master waits, and `kiwi-server ram-watch <fleet>` on a
controller at home applies the role and puts back the WireGuard identity and
certificates the network keeps of it. `ram-watch --timer on` checks every minute
while this controller is on. `ram.copy_to_ram` is off by default (the OS image
is read from the medium); on, it is copied into RAM, which needs 3 GiB or more.

The master starts from the same OS image every time. Its page, Kiwi Server and
`kiwi-server status` say which one and how old it is. Once a day the machine
fetches Fedora's stream file (`builds.coreos.fedoraproject.org`) and says when a
newer release is out. After 14 days that is the warning *Update overdue*, as
*Reboot overdue* is for a machine whose update waits for its reboot.
Compliance counts both under *Update windows*.

### A newer OS image

The control node brings it one in the master's maintenance window, when a newer
release is out (`updates.enabled`, on by default). It does so only where its
secret store [opens without a login](control-reference.md#secrets) after a
restart: a control node that restarts in the same window has to be able to
finish the change. Outside of the window, **Update network** or **Update** on
the master's page does it at once. The master gets its role first, then the OS
image:

1. The control node downloads Fedora's live ISO, checks its signature and adds
   the master's live Ignition. Its disk needs 2.4 GB free for that; with less,
   the job says so and the master stays as it is. The files are deleted
   afterwards.
2. The new image goes into the hosting provider's storage, beside the one the
   master runs from. The master runs meanwhile.
3. The master reboots into the new image and gets its role and what the network
   keeps of it. It is away for a few minutes. Its address and its SSH host key
   stay the same.
4. When it runs the new release, its containers are healthy, and its VPN server
   and its Pi-hole answer, the image before is deleted at the provider.

If the master does not answer within 15 minutes, or its containers, its VPN
server or its Pi-hole do not come up on the new image, it reboots from the
image before and gets its role, the new one is deleted, and the job ends there.
Its page then says *OS update failed*. The control node leaves that release
alone for 8 days; an update that you start tries it at once. When the image
before cannot be started any more (somebody deleted it at the provider), the
master starts from the new one again and stays on it. Without an image before
at the provider, only an update that you start goes ahead.

Of two masters the second has its turn when the first is back. While the other
one is away, a master does not go down. When the maintenance window ends before
the new image is ready, the master stays up until the next window: on a slow
line, make the window longer (`updates.length_minutes`) or start the update
yourself.

If the job breaks off (the control node restarts, a power cut), the control
node goes on with it within a minute or two. Without a control node, `ram-watch`
or the next `kiwi-server update` does.

One case needs you: the control node restarts while the only master is off for
the change, and its secret store opens through a Tang server that it reaches
over that master's VPN. Log in to the control page, and the change goes on.

The provider has to be netcup, and its API token has to be in the network
(`kiwi-server vps login`). For any other provider, or for a machine that boots
from a USB stick, make its install media again and boot it from them.

## Running machines

Once a machine runs, the fleet file stays the source. Change a setting, add
an app, renew a certificate, then:

```bash
kiwi-server apply fleet.yaml papaya            # re-render, send the role script over SSH, run it
kiwi-server apply fleet.yaml papaya --no-run   # upload it to /var/lib/kiwi-server/role.sh, and do not run it
kiwi-server status fleet.yaml               # when each role was applied, uptime, kiwi-stack status
```

SSH goes to the local admin user at the machine's name. It uses the network's
own SSH key when there is one (an `admin.ssh_keys` entry like `secrets/admin_ed25519.pub`
whose private key lies next to it) and your SSH agent otherwise. Nothing asks for
a password; the install gave the local admin user passwordless sudo.
`--ssh core@192.168.1.7` reaches a machine whose name does not resolve yet.

The role script holds the machine's passwords and private keys. `--no-run` uploads it whole: it is there so that you
can read it on the machine or run it yourself. Only root can read it, and it stays until the next `apply`, which
deletes it after its run. `kiwi-server render` writes the same script into `output/` on this computer and sends nothing.

The script runs with `--force`, so the apps' files are rewritten and their
containers restarted with whatever changed; the disk and the OS are not touched.

**Only the apps changed.** When the role script differs from the one the last apply sent only
in its apps' files, its containers' definitions or the network's names (an app's setting, a
new name the machine must know), only the apps' steps run: the names in `/etc/hosts`, the
files, a restart of the containers whose files changed, and the check that every container
runs. The machine's own steps (packages, users, firewall, its units, new container images) are
left out, and the apply says "only its stack changed". `KIWI_FULL_APPLY=1` runs the whole role anyway.

**What starts again.** After an apply a container restarts when its definition or a file it
reads changed. An app's own script on the machine (a gateway node's routes, the shared folders
of a Nextcloud, a single sign-on set-up) runs again when a file of its own changed, and when it
is not running as it should. A setting of another app leaves it as it runs, so a gateway node
keeps its routes and no backup starts.

**A new name restarts nothing.** A new service (a web address of an app) on a machine gives each
of its containers one more name, so that they reach the service through the machine's reverse
proxy. The containers take the name while they run. Only the reverse proxy restarts, because its
configuration changed. The preview (`kiwi-server preview`) says how many containers take new names
(on Podman; with Docker a container whose names changed is still created anew).

**Nor in DNS.** The network's names reach Pi-hole as a file it reloads automatically within a
second of the apply. A new or removed service restarts no Pi-hole, on no machine of the network.
The preview (`kiwi-server preview`) marks such a file "read again while running". The first apply
with 2.328.0 restarts Pi-hole once, because its settings change. Pi-hole's admin page no longer
lists these names under "Local DNS records".

**One login per machine.** An apply makes some twenty calls to a machine after its role; they share
one SSH connection, kept two minutes (a login is most of a call's second). A check whether a
machine answers, its initramfs and a test of a new SSH key log in on their own.
`KIWI_SSH_REUSE=0` logs in for every call. `KIWI_APPLY_TIMES=1` prints each call with its time,
and each step of the role on the machine that took half a second or more, with the names of the
files that changed. This is how to see where an apply's time goes; a trace of the role script
(`bash -x`) is switched off by the script itself, because it carries the machine's secrets.

**A change can reach other machines.** A new service on a node is a new name that the
machines that answer for names (the master, a gateway node) must learn; a public
name is one the master passes on by TLS passthrough; a new backup client is one its backup
server must take. kiwi-server remembers what each apply sent and names every machine
whose role script is another now in what the network says for it. A newer kiwi-server
alone (its library, kiwi-stack, the role's steps) is not such a change: a network update
(*Update network*) brings it to every machine, and `list --porcelain` names those machines
under `newer_release`. To find them it renders only the machines a change can
reach: a machine's fingerprint holds its own settings, what every machine shares (names,
addresses, apps, the masters) and what its last render read of the other machines' apps. An
app's setting on one machine renders that machine alone; a comment in the fleet file renders
nothing:

```bash
kiwi-server apply fleet.yaml --changed          # every machine with changes not applied yet
kiwi-server apply fleet.yaml medlar --changed   # medlar, and every other one the change reached
```

**Several machines at once.** An apply of several machines goes in turns: the masters
first, one after the other; then the machines that answer for names or unlock disks
(`dns`, `tang`), together; then all the others together; the control node last when it
applies itself. `--at-once N` (or `KIWI_AT_ONCE`) limits how many run together. Each line of a machine's output starts with its name.

**A careful apply.** `--careful` is for a change that nobody tried yet, such as a new release
or a setting that reaches many machines:

```bash
kiwi-server apply fleet.yaml --changed --careful
```

It applies one machine after the other, the least important first: the machines nothing else
depends on, then the ones that answer for names or unlock disks, then the masters, and the
control node last when it runs the apply itself. Of two machines that share a virtual IP (one
address that the machines of a site pass between them, VRRP), the one that waits goes before
the one that holds it. After each machine its own services are asked on the machine until they
answer, for up to two minutes, and its containers until none reports unhealthy. After a master,
every service of the network is asked through it as well: its VPN server may have restarted,
and the tunnels take a moment to come back. The first machine that fails, whose services do not
answer or that has an unhealthy container stops the apply, and the message names the machines
that were not touched. A machine that is unreachable is left out and named at the end.

With `--reboot` as well, a machine whose OS update waits for a reboot (Debian's
`/run/reboot-required`, an rpm-ostree deployment that is staged) is rebooted, and the next
machine waits until it is back: answering with a new boot, its disk unlocked by its Tang
servers, the Tang servers it runs answering, its services and containers healthy. A machine not
back within 15 minutes stops it; it may wait for its LUKS password (`kiwi-server unlock`).
**Update network** first updates the control node if a newer release of the same major version is available.
It then runs `apply --network-update --update --careful --reboot` on the machines that are set up, the control node last.

With two masters in use, a careful apply never takes both away at once. The second master's turn
comes only when the first is back: its VPN server is up, its Pi-hole answers and no longer says
that it stops, the peers connected before have shaken hands with it again (they get two minutes;
one that has left by then is not waited for), and it has reported to the control node. If it is
not back, the apply stops there. An apply of both masters without `--careful` waits for the first
one's peers as well. A master is skipped while the other master is unreachable or
not back: it carries the network alone. The control node updates it once both answer again and
the other one has nothing wrong. A master that you name alone in an apply is applied in any case.

Kiwi Server's **Apply** offers them along; the control page has **Save and apply** in the
settings and **Apply** beside each machine on Overview under *Not applied yet*. Kiwi Server has the same
two actions on the machine's page. Machines that a newer kiwi-server release has steps for, and
nothing else, get one quiet line on Overview, on the page and in Kiwi Server, with **Update network**.

**The reverse proxy is asked first.** Before an apply writes anything of a machine's apps,
nginx tests the config it would get, in a throwaway container on the machine. If nginx refuses
it, the apply stops there with nginx's own words: "kn-nginx would not start with its new
settings". The machine's files and containers are the ones from before, and its services go on
answering. Without this an nginx that refuses its config does not start again, and every service
of the machine is gone until the next good apply. The accounts (Kanidm) are asked the same
way.

**A machine whose settings cannot be read stops every apply** once it has been applied. Every
machine's role carries the names of the others (the DNS servers, the master), and a machine
whose settings this kiwi-server cannot read would be left out of them: its services would be
gone from the network. Most often its settings come from a newer kiwi-server (on another
controller, or on the control node); the message then says to update kiwi-server here. A
machine that was never applied has no names yet and does not stop the others.

**A failed role says so**: `/var/lib/kiwi-server/role.failed` names the step
and the command, and `kiwi-server status` shows it. The marker that means
"applied" is only written once every container of its apps runs.

### One container

One container of a machine can be restarted, stopped, started, or
show its last lines of log, without an apply:

```bash
kiwi-server container ~/kiwi/fleet.yaml papaya kn-nginx restart
kiwi-server container ~/kiwi/fleet.yaml papaya kn-vault logs --lines 50
```

The name is the container's, as `status` lists it: `kn-…` on a node, `km-…` on
the master. A stopped one stays stopped until you start it or the machine
reboots. The control page has the same buttons on the machine's page,
*Services* tab, **Containers**; Kiwi Server has them in the menu at each row of
**Containers**. A restart from there is in the machine's audit log.

kiwi-server's own systemd units on the machine take the same commands: the weekly update
(`kiwi-stack-update`), the runbook (`kiwi-runbook`, the rules for when a machine is
unreachable), the role (`kiwi-role`). `start` runs one that has finished once more, `logs`
shows what it said:

```bash
kiwi-server container ~/kiwi/fleet.yaml papaya kiwi-stack-update logs
kiwi-server container ~/kiwi/fleet.yaml papaya kiwi-stack-update start
```

The control page lists them under **kiwi-server units**, Kiwi Server under **Containers**,
folded away unless one has failed.

### Failing new version

When a machine updates its apps, it watches each container that got a new
version (a new container image) until the container is well. A container that
does not get well (unhealthy, stopped, still starting after its time, or never
started on the new version) is noted on the machine. The machine's page names the app and offers a button on its row.
The row's ⋮ menu lists other actions. For example, for `vault`:

- **vault rolled back**. The container runs the version it had
  before the update. It rolls back automatically when it never started on the new
  version, or when its app allows it. The machine's next update takes a newer
  version when one comes out. **Try again…** lets the next update take the
  newest version anyway, after the fault is fixed.
- **vault update failed**. Every other
  container stays on the new version: an app that keeps data may still be
  converting it, and going back could break that data. The earlier version
  stays on the machine. **Go back…** restarts the container on it. **Keep new
  version…** discards the earlier version. It is offered only while the
  container runs, because without the earlier version there is no way back.
- **vault rolls back**. Another container of the same version went
  back, and this one follows at its next start. **Restart** does it now.

A container that is also stopped or reports unhealthy has one row, not two: the
row says how the container is now, with **Restart** and **Log** under its ⋮.
The ID of the image is in the row's ⓘ.

The same from the command line:

```bash
kiwi-server container ~/kiwi/fleet.yaml papaya kn-vault go-back
kiwi-server container ~/kiwi/fleet.yaml papaya kn-vault forget
```

`go-back` and `forget` run `kiwi-stack update --go-back` and `--forget` on the
machine. When an apply is running there, they wait up to 15 minutes, then stop
and change nothing. A machine whose kiwi-stack is older than 0.9.63 does not know
them: they stop without running it and say to update the network first. Done
from the control page, they are in the machine's audit log.

### Known noise in the log

Two programs fill a machine's log with lines that mean nothing for the network:
systemd-ssh-generator on Debian 13 in a virtual machine (`Failed to query local AF_VSOCK CID`,
at every reload of systemd), and setroubleshoot on uCore (an analysis of each SELinux denial).
kiwi-stack (0.9.74 and later) silences each of them only while the program still writes that line. Every apply
tests the program again and undoes the change once the line is gone. The SELinux denials
themselves stay in the audit log. A machine's Details list what is silenced, for example
**Silenced: systemd-ssh-generator**, with the message behind the ⓘ. kiwi-stack's
[What apply does](https://github.com/derlocke-ng/kiwi-stack/blob/main/docs/apply.md#known-noise-in-the-log)
says how each is silenced.

### What a machine remembers

```bash
kiwi-server history ~/kiwi/fleet.yaml papaya --days 30
```

The machine's own journal: every apply (which kiwi-server, from which controller),
the weekly updates, what its runbook did, its backups and its boots. A failed
update or backup comes with its reason, the last error it wrote (a backup server
that refused it, for example). Applies made in a terminal are in it too, which
the control node does not see.

A machine's audit log in Kiwi Server and its *Audit log* tab on the control page show one list:
what the machine remembers and what was done through the control node (by whom), each
thing once, by day, newest first. **Changes**, **Backups** and **Problems**
narrow it down. The network's **Activity** is the same list for all machines.

### A shell on a machine

kiwi-server reaches its machines with an SSH key and a list of SSH host keys of its own
(`secrets/admin_ed25519`, `secrets/known_hosts`). For a shell of your own on one:

```bash
kiwi-server ssh-config ~/kiwi/fleet.yaml --write
```

That writes `~/.ssh/config.d/kiwi-<folder>.conf` with every machine: its local admin user, its
port, the network's SSH key and host keys. ssh reads the file once the first line of your
`~/.ssh/config` is `Include config.d/*` (kiwi-server says so and does not change that
file). Then `ssh papaya` works by the machine's name, and by an address when names do not
resolve: `papaya-lan` (its static IP address on site), `papaya-vpn` (its VPN address),
`sorbet-public` (a master's public IP address). A master's own name leads to that
address too: on the VPN its name is its VPN server, where no ssh answers. Without `--write` the text is
printed. It works while the network's secret store is open, and is made again after
machines or addresses change.

`kiwi-server ssh ~/kiwi/fleet.yaml papaya` opens a shell on one machine directly, and
`kiwi-server ssh ~/kiwi/fleet.yaml papaya uptime` runs one command there. It logs in with
a certificate that names your controller, so the control node's audit log says who
logged in
([SSH logins in the audit log](security-reference.md#ssh-logins-in-the-audit-log)).

## Wake a machine that is off

A machine on site that is powered off can be started over the LAN
(Wake-on-LAN), when its network interface and its firmware allow it:

```yaml
hosts:
  fig:
    network: { dhcp: false, address: 192.168.1.40/24, gateway: 192.168.1.1, wol: true }
```

- The machine takes the setting itself within a minute, as any other one (without a control
  node: with the next apply). It switches waking on at its wired network interfaces with
  `ethtool` where that is there, and for every boot with `WakeOnLan=magic` for systemd's
  network interfaces. Some machines also need it switched on in their firmware (BIOS/UEFI).
- Every apply learns the machine's network interface, its MAC address and its IP address
  on the LAN, so nothing has to be typed. Before the first apply: `network.mac`.
- `kiwi-server wake fleet.yaml fig` (several machines too, at once) has another machine of its LAN send the signal:
  one at the same site with an address in the same subnet, or the one named with
  `--via`. The site is the one the machine reports from, once the control node has seen
  it there. On the control page and in Kiwi Server, a machine that is unreachable or
  suspended has **Power on** where it can be woken.
- Several machines can send it: first the ones it came up by before, then machines on the same
  subnet, physical ones before virtual ones (told by the MAC address), the site's gateway early.
  Without an answer the next one sends the signal after a minute, and one packet goes out as an
  Ethernet broadcast. The job's log names each one.
- Each report of a machine says what its network interface wakes on (`ethtool`'s
  `Wake-on`). Power on sends nothing where the machine said it cannot be woken:
  Wake-on-LAN off (in its settings or at its network interface), a network interface
  without it, or Wi-Fi. Its row says why, and leads to its settings (LAN). A machine
  that never said is tried, and its row says that it is not known.
- Where the network interface of the default route cannot wake the machine, another wired one of
  it that can is used: one with a cable, on the same subnet or without an address. Without an
  address the machine cannot tell which LAN the cable leads to; Power on then says if it did not
  come up. The machine's row names the interface that wakes it, or the one that has no cable.
- After the packet, Power on waits up to 5 minutes for the machine to answer. It ends
  with *is on*, with *is on and waits for unlock* (then **Unlock disk**), or with *did
  not come up* and the likely reason. A machine that answers already is sent nothing.
- How the last Power on ended is kept for each machine. The question before **Power off** says
  that Power on starts it again only where that has worked; otherwise that someone may have to
  switch it on by hand. After a Power on that failed, the machine's row names the day.

The signal goes to the machine's IP address through a neighbour entry that names its MAC
address for that moment (the broadcast: every network interface of the LAN).
`tests/drills/wake-netns.py` checks that the packet reaches the network interface; that the
network interface then starts its machine is up to the hardware, and virtual machines cannot be
woken this way.

Tried on 20 November 2026: an ODROID-N2+ with Armbian (kernel 6.18) takes the setting
(`Wake-on: g`, also after a reboot) and gets the packet on its network interface, and stays
off. Its kernel says why at boot (`eth_wake_irq not found`): on this board the boot loader has
to arm the wake-up, and Armbian's does not. Such a machine needs its power button. An Orange
Pi 4 LTS with Armbian (27 December 2026) took the setting as well and did not wake, two of two.

## Reinstall over the network

A machine on site can install itself again from the network (PXE, the network boot of PCs), with nobody
carrying install media to it. One node of its site runs the `netboot` app. It answers the network boot of a
machine only while that machine waits for a reinstall, and it hands out no addresses: the router keeps doing
that. Every other device on the LAN never hears from it. Where Pi-hole hands out the addresses on that node
(the `dns` app's DHCP server), Pi-hole answers the network boot instead.

```bash
kiwi-server netboot fleet.yaml papaya --yes --restart
```

- kiwi-server makes the machine's installer as its install media get it: Fedora CoreOS's live system with its
  Ignition config, or Debian's netboot installer with its preseed. Its MAC address comes from `network.mac`, or
  from what an apply learned (see above).
- With a control node, the control node makes it and keeps it in memory; the netboot node's machine agent
  fetches it within a minute, and the control node lets it go once the netboot node holds it. Without one,
  kiwi-server hands it to the netboot node over SSH.
- **The netboot node needs an encrypted disk bound to Tang servers.** It holds other machines' passwords and keys
  for up to a day. A machine with a plain disk, also one accepted as it is for itself, gets no installer, and
  `validate` says so when it runs the `netboot` app. They wait in its RAM, so its swap must be encrypted too (or
  zram, or none): a swap partition or file on a plain disk gets it no installer either.
- Fedora CoreOS's files are checked against Fedora's signatures (as for the install media), Debian's against its
  checksums. The installer uses the network card the machine started from.
- **Secure Boot can stay on.** A UEFI machine starts through its operating system's signed loaders, shim and
  GRUB (signed by Microsoft and by Fedora or Debian), which check the kernel. A BIOS machine starts through iPXE.
- **Its own file goes over HTTPS only.** The loaders fetch only public files over HTTP: the kernel, the initrd and
  the network's CA certificate. The installer itself then fetches the machine's own file (its password hash, SSH
  keys and the LUKS password of its first start) over HTTPS from the netboot node, and checks the node's
  certificate against the network's CA. The file stays in the netboot node's memory, goes only to the address
  whose MAC address it is, only once, for 24 hours at most (`--hours`).
- At its next network boot the machine installs itself: its disk is wiped. A running UEFI machine gets a one-time
  boot from the network (BootNext), so its disk stays first in its boot order; `--restart` restarts it at once.
  Afterwards it starts from its disk, and the first apply brings its role, as after install media.
- `kiwi-server netboot fleet.yaml` lists what waits on each netboot node and what happened lately;
  `--cancel` takes a machine off again. In Kiwi Server and on the control page it is *Netboot reinstall…*
  in the machine's ⋮, and a line on top of the machine while it waits, with *Cancel*. With a control node, Kiwi and
  the control page ask the same of it through `/api/machines/NAME/netboot` ([control.md](control.md)): whether a
  reinstall can be asked for and why not, where it is at, and the job that starts or cancels it. The control node's
  audit log says when the netboot node holds an installer, when the machine fetched it, and when one was lost (a
  restart of the control node before the netboot node fetched it): then start it again.

Status: *to try out*. Tested on virtual machines (`tests/drills/netboot-vm.sh`, `tests/drills/netboot-pull.sh`):
CoreOS and an encrypted Debian with UEFI and Secure Boot on, CoreOS with BIOS. Not tested on real hardware. A
BIOS machine whose boot order has its disk first needs the network boot chosen once in its boot menu.

## Suspended by day, awake for the backups

A machine that is only needed at night, a backup server for instance, can be suspended the
rest of the day:

```yaml
hosts:
  lychee:
    asleep: { from: "06:00", until: "02:30" }
```

- From `from` it suspends to RAM (little power, its memory kept) and its own clock wakes it
  at `until`. The time span may cross midnight; the times are the machine's own (`timezone`).
- It is not suspended while it is being set up, while its own backup runs or while a
  backup comes in to it; it tries again a quarter of an hour later, inside the time span.
- `kiwi-server status`, the control page and Kiwi Server show it as Suspended until 02:30
  then, instead of Unreachable, and no notification goes out.
- Wake-on-LAN (above) wakes it earlier. In the settings: *Suspend from* and *Suspend until*.
- Set the *Backup time* of its backup clients (the machines whose backups it keeps) after
  `until`.

## Log in to a service

A service such as Nextcloud, Pi-hole or Portainer asks for a user name and a
password. `kiwi-server logins` lists them, machine by machine:

```bash
kiwi-server logins fleet.yaml               # every machine
kiwi-server logins fleet.yaml papaya           # one machine
kiwi-server logins fleet.yaml --porcelain   # the same as JSON
kiwi-server logins fleet.yaml papaya --only files-nextcloud.cloud   # one login
```

`--only` takes the login's `key`, as `--porcelain` lists it. The audit log of the control node then says
which login was shown at this controller.

For each service the list has the address, the user name, the password and,
where one is needed, a note. A machine is listed with the apps it has in
the fleet file. A node that is not on the VPN yet is left out, and the command
says so.

The passwords come from the network data on this controller: the ones written in
the fleet file and the ones generated from the seed. The machine is not asked. A
password that somebody changed inside a service is therefore not known here.
Nextcloud, OpenCloud, Paperless, Portainer and Immich take their admin password only
when they start for the first time, and their note says so.

For some services the network keeps no password: in Vaultwarden everyone
makes their own account. The note says how a person gets in.

The command prints the passwords on the screen. The control page and
Kiwi Server show the same list and keep a password hidden until you ask for
it: see [The control node](control-reference.md#logins) and
[Kiwi Server](gui-reference.md#a-machine).

<a id="peoples-computers"></a>
## Desktops

A desktop is a person's computer that the network looks after: a desktop PC, a laptop, a
pentest system on a portable SSD. The machine agent on it, a background service, tells the
control node once a minute how the desktop is, puts the network's CA certificate and VPN on it,
and updates it when you ask. A desktop is the installed system, not the hardware: the same SSD
booted in two PCs is one desktop on two PCs. The [design](design/clients.md) says what comes
next.

**Add one on the control page or in Kiwi Server:** *Add device*, *PC or laptop*,
*Desktop* (or *Managed desktop*). Give it a name, and leave *On the VPN* ticked for a desktop that
goes out of the house. A pentest system belongs in a VPN group of its own, which reaches the
Internet and nothing at home. The control page shows its enrolment code, like
`control.home/7K2QX-M0PD9-RTA4H-PCW3N-B5E8G`: type or paste it into Kiwi Agent, the
app on the desktop (*Enrol…*; any case, with or without the dashes). The control page proves
itself with the code: it sends the network's CA certificate with a sum that only the control
page and the holder of the code can make, and only then Kiwi Agent fetches the machine agent
with that CA certificate; polkit asks for the password of the desktop's user. A code works
once, within a day. kiwi-server need not be on the desktop. A new code: the desktop's page, its
menu, *Enrolment code*.

**Or from a controller** that is joined to the control node (`install` and `invite` get the enrolment there;
elsewhere they say that it has to join first):

```bash
kiwi-server desktop add fleet.yaml desk --vpn
kiwi-server control push fleet.yaml
kiwi-server desktop install fleet.yaml desk --here
```

`--vpn` puts it on the VPN (`--group` its group; `--tunnel full` or `--tunnel split`: everything
through the VPN, or only the network). See [The tunnel](#the-tunnel). With a control node, `desktop add` adds it there and
prints its enrolment code once (as JSON with `--porcelain`). `desktop install --here` enrols the computer you run it on and puts the machine
agent on it (`sudo` asks for your password); `--ssh USER@ADDRESS` does it on another one.
`desktop invite fleet.yaml NAME` prints the one-time enrolment command. With `--code`, it prints the
enrolment code for Kiwi Agent. `desktop list` shows the desktops with their last report.
`desktop remove` takes a desktop out of the fleet file and off the VPN.
With `--ssh USER@ADDRESS`, it first asks the desktop about its logins and starts `kiwi-client-agent leave` there.
If another computer answers, nothing changes.

`desktop set` changes what the desktop's *Settings* tab changes, with the same checks:

```bash
kiwi-server desktop set fleet.yaml office-1 managed=yes tunnel=split tunnel_choice=yes rings=home
kiwi-server desktop set fleet.yaml office-1 boot_ssh=yes
kiwi-server unlock fleet.yaml office-1 --boot-ssh on
kiwi-server unlock fleet.yaml office-1
kiwi-server desktop set fleet.yaml office-1 keymap=de network=192.168.1.40/24,192.168.1.1 wifi=Office
```

The settings are `managed` (`yes` or `no`), `tunnel` (`full`, `split` or `off`) and
`tunnel_choice` (`yes` or `no`: its person may change the tunnel and Auto-connect), both on a managed desktop only (`--tunnel full|split` and
`--tunnel-choice on|off` are the same), `rings` (its Tang servers, separated by commas; empty for none), `apps`
(a managed desktop's apps from Flathub by their ids, `org.mozilla.firefox,org.gimp.GIMP`) and
`auto_connect` (`yes` or `no`, see [Auto-connect](#auto-connect) below). How
it is installed: `system`, `keymap`, `timezone`, `lang`, `disk`, `disk_key` (`network` or
`own`), `network` (`dhcp`, or its address, its gateway and its DNS servers, separated by
commas), `wifi`, `admin_key` and `over_vpn` (`yes`: for a place where no machine of the network stands; its
install media carry a one-time VPN key in the desktop's own VPN group, deleted once it has enrolled or after 14 days). An empty value puts a setting back to its default. `wifi=NAME`
reads the Wi-Fi's password from standard input, or asks for it in a terminal, so that it never
stands on a command line. With a control node, the change is saved there and your computer's
copy takes it from there.

**A desktop's LUKS password** (`disk_key: network`, the default) comes from the network's seed,
the desktop's name and a mark for each desktop of that name, so a desktop added under the name of
a removed one gets a password of its own. Somebody was told it, or typed it at the desktop:
*New LUKS password…* in its ⋮ menu (`kiwi-server rotate <fleet> luks <desktop>`). Its machine
agent (27 or newer) adds the new one with the one its disk has, checks it, and takes the old one
off; the Clevis binding keeps its own key. Until its report says so, the desktop's page shows the
password that still opens it. An older machine agent keeps the password it has until it renews
itself.

**Unenrol a desktop**

Run `sudo kiwi-client-agent leave` on the desktop.
On a managed desktop, first try signing in as a local administrator and using `sudo`.
The agent can check the settings, but only you can confirm that you know the password.

Before anything changes, the agent asks whether to remove network logins and admin rights.
It names the network accounts whose home folders it finds.
All home folders and files stay.
If you choose **Yes**, a network account can no longer sign in here.
Your current session stays open.
Choose **No** to keep network logins and admin rights.

The agent needs a local administrator with a working password, a login shell and permission to use `sudo`.
The root account can also qualify with a password and a working console login.
If the agent cannot verify one of these accounts, it leaves the logins and admin rights in place without asking.
Give a local administrator a password, then run `sudo kiwi-client-agent leave` again.
The command still works after the reporting service and its keys are gone.

The agent restores the previous authselect profile and checks local access after each change.
If a check fails, it tries to restore the network settings and tells you what happened.
Stay signed in until you have tested local access.
If someone changed the settings or an older agent did not record the previous profile, the agent leaves the login setup alone.

The control page and Kiwi Server remove the registration and VPN access only.
Use Kiwi Agent on the desktop or run the command there to choose what happens to logins.
For scripts, use `--logins keep` or `--logins remove`.
If the agent needs an answer and cannot ask, it stops without making changes.
Even with `--logins remove`, the agent checks local access.

```bash
sudo kiwi-client-agent leave --logins keep
kiwi-server desktop remove fleet.yaml desk --ssh sam@desk --logins remove
```

Leaving removes the agent, its VPN connections, its network CA and its policy for kiwi-killswitch.
It removes the disk binding to the Tang servers when the disk has another way to open.
It lifts the mask on Tailscale and the limits on software, roles and GNOME settings.
The kill switch and kiwi-updater stay installed.
The agent turns off a kill switch that the network switched on.
If you set a mode or connection yourself, the switch stays on until your connection is up or you turn it off.

**Kiwi Agent on the desktop:** Kiwi Agent ([kiwi-agent](https://github.com/derlocke-ng/kiwi-agent),
installed with kiwi-updater: `kiwi add https://github.com/derlocke-ng/kiwi-agent.git`, then
`kiwi install kiwi-agent`) shows what the machine agent says: whether the desktop is Reporting,
its VPN connection (with a switch), its disk, its updates. Its buttons do what the commands
above do, as root through polkit: *Enrol…* (the enrolment code from the control page), *Bind…*
(the LUKS password), *Update OS*, *Unenrol…*. The machine agent writes what Kiwi Agent shows
into `/run/kiwi-client/status`, without a secret in it. The machine agent needs no Kiwi Agent:
on a system without a graphical session it works the same.

The machine agent keeps itself current: when the control node has a newer one, it says so in
the desktop's profile, and the machine agent fetches it, checks its signature and installs it. A
machine agent of 2.330 cannot do that yet: enrol it once more with a new *Enrolment code* (its
page, its menu).

**A managed desktop** (one whose settings the network locks, such as a company's):
`desktop add NAME --managed` (or `kind: managed` in its block). Its people log in with their
accounts of the network (the accounts app, Kanidm), and have no admin rights there; the network's admins get sudo. In the Accounts area, the *Desktop
login* column lists the groups allowed to log in there (the Kanidm group `computers`; `login_groups` in
the block names others), and *Admin* gives sudo (`admin_groups`). The machine agent sets the
desktop up from its profile: Kanidm's own client (`kanidm-unixd`, layered on Bluefin and
Silverblue, which counts from the next boot: the machine agent reboots the desktop then, only
while nobody is logged in), Kanidm's authselect profile, and the sudo rule. A login is kept for
when the desktop is away from the network. Install media for a managed desktop create no local
user. For Fedora-based systems.

**Roles on a managed desktop** (with *lock software*, the default):

| | People (`computers`) | Tech (`tech`) | Admin (`admins`, `wheel`) |
|---|---|---|---|
| sudo | no | no | yes |
| Install software | no | no | yes |
| Terminal | no | yes | yes |
| Own programs and scripts | no | scripts | yes |
| KVM (`qemu:///system`) | no | yes | yes |

The machine agent (29) writes fapolicyd's rules by group (`/etc/fapolicyd/rules.d/05-kiwi-roles.rules`), lets fapolicyd
watch the read-only image (an overlay), and gives KVM by polkit. Trusted by place: `/usr`, `/usr/local`, `/opt` and the
system's Flatpaks, which only root writes; a program or script in a home folder, `/tmp` or `/var/tmp`, or a Flatpak
installed with `--user`, does not run for people. Without fapolicyd on the desktop (the phoenix images bring it) only the
KVM rule holds. Tech is a switch on each account (Accounts).

Its software: `apps` in its block lists the Flatpaks it has for everyone (from Flathub, like
`[org.mozilla.firefox, org.libreoffice.LibreOffice]`), and only the network's admins install or
remove software for the whole desktop (`lock_software`, on unless set to `false`; a polkit
rule). People can install a Flatpak in their home folder. On desktops with these fapolicyd
rules, regular users cannot run it.

Its GNOME settings: `desktop_settings` sets GNOME's settings for everyone (dconf paths with
their keys and values as dconf writes them), and `desktop_locks` names the ones its people may
not change:

```yaml
clients:
  office-1:
    kind: managed
    apps: [org.mozilla.firefox, org.libreoffice.LibreOffice]
    desktop_settings:
      org/gnome/desktop/screensaver: {lock-enabled: true, lock-delay: "uint32 0"}
    desktop_locks: [/org/gnome/desktop/screensaver/lock-enabled]
```

**A new desktop from install media.** Open *Settings → Installation*. By default *Install disk*
is `all`, which erases every disk. To erase only one, enter its name, for example `/dev/nvme0n1`.
Choose the operating system, keyboard layout, time zone, language and LUKS password setting.
Set the LAN address (DHCP or static), Wi-Fi and *Admin SSH key* as needed.
Press *Save*, then choose *Make install media…* in the desktop's ⋮ menu.
On the control page, open *Overview*, press *Download* and write the file to a USB stick.

**Its LUKS password.** By default the network generates four groups of five lowercase letters
and digits, such as `h7kqd.m3xwp.4rtnc.bv9ue`. Type the dots too. The keys are the same on German
and US keyboards. An existing desktop keeps its password until you change it or rotate the seed.
On the control page, open the desktop's *Overview → LUKS password → Show*.
The installer uses it without asking. Phoenix Desktop can unlock at first boot if the installer
bound the disk to Tang servers and they answer. On Bluefin Classic, Bluefin Classic DX and
Fedora Silverblue, type the password until the machine agent binds the disk to the Tang servers.
Installing Clevis may take another restart. Keep the password for when the servers do not answer.
With *Network-managed LUKS password* off, the user sets the password at installation
and binds the disk later in Kiwi Agent (*Bind…*). On a controller, `kiwi-server desktop iso` makes the same media, which install
Silverblue, Bluefin Classic, Bluefin Classic DX or Phoenix Desktop (Bluefin with Clevis in its
initramfs, [phoenix-desktop](https://github.com/derlocke-ng/phoenix-desktop): `phoenix`,
`phoenix-dx`, each also with `-nvidia` or `-t14amd`) and enrol the desktop at its first boot:

```bash
kiwi-server desktop add fleet.yaml laptop-anna --vpn
kiwi-server control push fleet.yaml
kiwi-server desktop iso fleet.yaml laptop-anna --system bluefin
```

They are made from Fedora's network installer, which kiwi-server fetches once into its cache
(about 1.3 GB, checked against the checksum on Fedora's own server); `--base FILE` takes an
installer you have already. The install media install the OS image straight from its registry,
so the desktop needs Internet access during installation. When the desktop powers off,
remove the stick before restarting. Delete the ISO and wipe the stick after installation.
By default both contain the LUKS password. At first boot GNOME asks for a user account.
On a managed desktop, people log in with their network accounts.
Universal Blue's OS images (Bluefin) are switched to their signed origin after the install, so
their updates are checked against the signature. The install media carry a one-time enrolment
code that works for 14 days (`--days`), once: whoever has the USB stick within that time can
enrol as that desktop. `--keymap` sets the keyboard of the install and of the LUKS prompt;
`--container` installs another bootc OS image (`ghcr.io/ublue-os/aurora:stable`).
`--luks-password-file` puts the LUKS password on the install media: for test desktops only.

**What the machine agent does:**

- It reports which hardware it runs on (a sum of the board's id, salted for this network), its
  operating system, its VPN links, whether its disk is encrypted and bound to Tang servers, and
  its pending updates. The Devices area lists them under *Desktops*, with their VM host: the
  machine of the network whose hardware a desktop runs on. If the control node refuses reports
  because the clock is wrong, set the desktop's date and time to automatic.
- It applies its profile when the network changes it: the network's CA certificate in the
  system's trust store, and its VPN as a NetworkManager VPN connection named after the network
  (`kiwi-home` for `home`) that comes up automatically. Only the network goes through it (split
  tunnel), unless the desktop was added as a full tunnel, with everything through the VPN; every
  name is asked at the network's DNS server, so its blocklist works on the desktop wherever it is.
  The VPN carries IPv4 only: with a full tunnel and without kiwi-killswitch, the VPN connection
  refuses IPv6 to the Internet while it is up, so none leaves the desktop beside the tunnel and
  programs use IPv4 at once. The local network's own IPv6 (a printer, a NAS) stays reachable.
  When the connection goes down, IPv6 is back.
- With [kiwi-killswitch](https://github.com/derlocke-ng/kiwi-killswitch) on the desktop (0.7.0
  or later), the kill switch decides what goes through the VPN:
  full tunnel (`full`: everything, at home through the site's gateway node, inside the VPN
  there too), split tunnel (`network`:
  only the network; the Internet the desktop's own way), or off (`off`). In both tunnel modes
  (`full` and `network`) every name is asked at the network's DNS server, with its blocklist;
  `off` is the desktop as it was. The machine agent writes `/etc/kiwi-killswitch/network.json`
  from the profile. Who sets the mode: see [The tunnel](#the-tunnel).
- On a managed desktop it installs kiwi-killswitch, and updates one that is older than it needs. It
  installs [kiwi-updater](https://github.com/derlocke-ng/kiwi-updater) for root first, from the
  copy in the OS image (`/usr/share/kiwi-updater`) or from its repository, and runs nothing of it
  before the release's signature is checked. Then kiwi-updater installs the kill switch from its
  signed release, and root's timer keeps both up to date. When a step fails, the agent tries again
  (10 minutes later when it could not fetch kiwi-updater, else after an hour), and the desktop's
  page gives the reason. An install that a restart or a power cut ended is run again after it. Until the kill switch runs, nothing keeps the desktop's Internet traffic in the
  VPN. Machine agent 45 or later. On a person's own desktop,
  they install it: `kiwi install kiwi-killswitch`.
- On a managed desktop the kill switch's settings app and its switch in GNOME's Quick Settings are
  installed once for everybody, under `/usr/local`, and stay at the version of its service. The
  agent asks for that with the file `/etc/kiwi-killswitch/gui-for-all`. The switch is on for everybody, except for a person who has turned GNOME extensions
  on or off before: they turn it on themselves. Machine agent 45 or later.
- *Auto-connect* is on unless you turn it off: see below.
- On a managed desktop it stops and masks Tailscale's service (`tailscaled.service`), which
  Bluefin brings along. The service sends traffic of its own beside the VPN whenever the firewall
  allows it. When the desktop is no longer managed, the agent takes the mask off and does not
  start the service. Machine agent 44 or later.
- It takes four jobs: *Update OS* (rpm-ostree or apt), *Restart* (a managed desktop's; a person who is logged in
  is told and has five minutes), *Apply profile* and *Enforce again* (a managed desktop's, when its kill switch was
  set aside or is stopped: see [Auto-connect](#auto-connect)). They are buttons in the Devices area and on the desktop's page, or
  `kiwi-server control order fleet.yaml NAME update` (`restart`, `profile`, `enforce`). *Enforce again* takes an admin; the
  others an operator. Nothing else, never a
  shell command.

**Its disk.** In the desktop's *Settings → Disk*, switch each *Tang server* on or off.
The desktop gets its Clevis policy (`unlock.rings`, `threshold`, `switch`) in its profile.
For a user-set LUKS password, run `sudo kiwi-client-agent bind` on the desktop and enter
the password. The machine agent then updates the binding when the Tang servers or their
keys change and removes it when you turn network unlock off. The LUKS password still works.

The agent signs its reports and checks the signature on each profile.

**Boot SSH** is off by default. An admin can switch it on under *Settings → Disk* for an encrypted PC with Kiwi Agent 79 or later.
Use `desktop set` with `boot_ssh=yes` or `boot_ssh=no`. The switch sets `clients.NAME.unlock.ssh` to `true` or removes it.
The command `unlock FLEET NAME --boot-ssh on` or `--boot-ssh off` also works for a server.
The PC uses the new boot image at its next restart.

At home, connect the PC by cable. Press **Unlock disk** when the PC asks for its LUKS password.
The control node lets Tang answer first. If the PC still waits after 20 seconds, it tries SSH once.
Without a Tang server it tries SSH at once. Only the boot system listens for the password.
The control node needs the PC's LUKS password and checks its SSH host key.
The PC's next report confirms that its disk is open. The field `pcs[].boot_ssh` in `unlock --porcelain` gives the state.

### The tunnel

On a managed desktop an admin sets what goes through the VPN, in its *Settings* (*Tunnel*), on the
control page and in Kiwi Server, or with `desktop set`:

```yaml
clients:
  office-1:
    kind: managed
    tunnel: split          # full (the default), split or off
    tunnel_choice: true    # its person may choose full or split, and Auto-connect (default: false)
```

- **Full tunnel**: its Internet leaves through one of the network's masters, with that master's
  address. At home it goes to the site's gateway node inside the VPN, and from there as the node
  sends its LAN's Internet: through a master. The LAN itself is closed (`lan_allow`, below).
- **Split tunnel**: only the network goes through the VPN. The Internet goes through the LAN's own router,
  at home too: when DHCP names the gateway node, the machine agent puts that node's own gateway
  (`network.gateway`) in its place. Every name is asked at the network's DNS servers through the VPN.
- **Off**: no VPN and no kill switch. An admin can set it in *Settings* only, and nobody can choose
  it on the desktop.
- **User choice**: the person picks full or split tunnel in the kill switch, and nothing else there.
  This needs kiwi-killswitch 0.5.0 or later. An older one stays locked to the tunnel the admin
  set.

The person's pick belongs to the person, and the kill switch keeps it. While they may choose, it stays
also when the admin sets another tunnel. When the admin takes the choice back, the desktop goes to the
admin's tunnel as soon as it has the new profile, and the pick is kept but not used. When the choice is
allowed again, the desktop returns to that pick at once, so a desktop on a full tunnel can go to split.
The kill switch forgets the pick when the desktop no longer gets the network's file.

The desktop's page shows the tunnel in force and whether its person may change it, from its last
report (machine agent 46 or later). It also says when the tunnel in force is not the one set here:
after `kiwi-killswitch panic` on the desktop, or before a changed setting got there. A changed setting reaches the desktop with *Apply profile*.

On a person's own desktop the kill switch is theirs: full tunnel, split tunnel or off. Full or split
is the initial setting. Use `desktop add --vpn --tunnel full` for a full tunnel. The default is split.

### Auto-connect

A desktop on the VPN has one VPN connection to each master in use: `kiwi-home`, and with a
second master `kiwi-home-b`. Its machine agent keeps these connections. It brings them up and
down, and it decides which one is the default route, the connection that carries the Internet.
kiwi-killswitch changes none of them: it only blocks what must not leave the desktop.

*Auto-connect* decides whether the VPN is moved: to the other master when the one in use does not
answer, and at home to the site's gateway node. It is on unless you turn it
off: `auto_connect: false` in the desktop's block, the *Auto-connect* switch in its *Settings*,
or `kiwi-server desktop set fleet.yaml office-1 auto_connect=no`. When it is off, the desktop's
first master carries the Internet and answers every name on every LAN: no node takes over at home,
and there is no automatic change of master.
Everything else below stays the same. Machine agent 39 or later does it with one master as with
two.

**At home** the site's gateway node is the other end of the desktop's VPN (machine agent 55 or later): the same VPN
connection, the same address, encrypted on the LAN too, without the way over the Internet to a master and back. The agent
tries the network's gateway nodes on every LAN with a site's addresses. Home is where such a node completes a WireGuard
handshake, which only its key can. No LAN is trusted, and it does not matter which machine is the LAN's gateway. The other
nodes there are reached directly, when the desktop's VPN group is given all of them. When the node does not answer, or the
desktop leaves, the masters are the other end again within seconds, and open connections go on. The desktop needs
`wireguard-tools`. See [A PC at home](design/pc-at-home.md).

With full tunnel a managed desktop reaches nothing on the LAN beside the VPN. `lan_allow` in its block names the exceptions,
a printer for example: an address or a network of a private range, at home only unless `anywhere: true` says so:

```yaml
clients:
  office-1:
    kind: managed
    lan_allow:
      - {name: Printer, address: 192.168.1.50}
```

The admin sets Auto-connect for each desktop. On a managed desktop its person's own choice counts only
with `tunnel_choice`, the same permission as for full and split tunnel; it is off unless you turn it on. On any other
desktop the person's own choice always counts. The choice is made in kiwi-killswitch, in a version that offers
it (its status then has the key `network_auto_connect`); without one the admin's setting counts.

The machine agent runs a second service, `kiwi-client-watch`, as root, with Auto-connect on or
off. It looks at once when NetworkManager reports a change (another Wi-Fi, a cable, a resume from
sleep) and when the kill switch reports one (another mode). Every 15 seconds it compares the kernel's routes and link
counters and its own files with the last look, and looks again when one of them changed. It also
looks every 5 minutes, and every 15 seconds while it does not get these reports. With two masters
and Auto-connect on it also sends, every 2 seconds, an ICMP echo to the master in use, and at home
one to the gateway node and one to a master through it. While
nothing changes this takes less than 0.5 % of one CPU core (machine agent 51 or later). Before
machine agent 44 this service did not run with Auto-connect off.

- **The kill switch's mode.** In `full` and `network` the agent keeps the masters' connections
  up, and in `network` none of them is the default route. When the kill switch is set to `own`
  or `off`, the agent takes them down once, and NetworkManager no longer brings them up
  automatically. After that they are the person's: one they bring up by hand stays up. The
  connection they protect in `own` is never touched; in `off` every master's connection goes
  down. Without kiwi-killswitch, the desktop stays
  as it was added: everything through the VPN, or only the network.
- **The exit.** The exit is the master that the desktop's Internet traffic leaves through: the
  one its VPN groups name (the first of them that names one), else the network's first master. With two masters, the agent sends an
  ICMP echo to that master's own VPN address, through its VPN connection, every 2 seconds. After
  three echoes in a row without an answer, the other master gets the default route if it answers
  one. The first one gets it back when it answers again; the agent asks it every 30 seconds. Only
  these echoes count, not the age of WireGuard's last handshake: a session lasts up to 3 minutes
  after a master is gone. When neither master answers (the desktop has no link), nothing moves,
  and the count starts again.
- **The DNS server for every name.** With split tunnel no master
  carries the Internet, and every name is asked at one master's DNS server (`prefer` in the kill
  switch's file). With two masters, when that master does not answer, the agent moves the names
  to the other one in the same way. At home the gateway node's own DNS server comes first, once it answers
  there, then the master's; both through the node.
- **The kill switch's file.** The agent writes `/etc/kiwi-killswitch/network.json` in version 2
  (kiwi-killswitch's
  [A network with several masters](https://github.com/derlocke-ng/kiwi-killswitch/blob/main/docs/network-masters.md)),
  which names every master, and which only root can read. Machine agent 55 or later needs kiwi-killswitch 0.7.0 or later, and reads the version from the kill switch's status (`version`). With an older one the agent
  writes the same file, says so in its journal and on the desktop's page (*Kill switch*: too
  old). The kill switch keeps the mode a person picked
  for as long as the file exists, so the agent replaces the file and never removes it while the
  desktop has a place on the VPN. With every report and every look, the agent compares the file
  itself with what it should be, and writes it again when it differs, when others may write it,
  or when a symbolic link is in its place.
- **A VPN connection that is gone or changed.** The agent keeps what makes its VPN connections
  from its last profile in `/var/lib/kiwi-client/vpn.profile`, readable by root only. When
  NetworkManager no longer has one of them, the agent makes it again at its next look, without
  the control node. Machine agent 44 or later does the same with a connection whose file in
  NetworkManager names another server, other WireGuard keys, other ranges or another firewall
  mark than the agent wrote. It also turns NetworkManager's `autoconnect` back on.
- **A kill switch that does not run.** When `kiwi-killswitchd.service` is stopped, its firewall
  rules stay loaded, and systemd does not start it again. The agent's report says so, and on a
  managed desktop the agent starts the service with its next report, a minute later. When the
  firewall rules are gone too, it does not: that is what `kiwi-killswitch panic` leaves when it
  cannot save its settings. On a person's own desktop it only reports it. Machine agent 44 or
  later.
- **A kill switch that is set aside.** `kiwi-killswitch panic`, as root, is the way out of a
  network file that locks a desktop out. It removes the protection until the network's file
  changes. The agent reports it and does not undo it: it leaves the file as it is until the
  network sends changed kill switch settings. Machine agent 44 or later. On a managed desktop, *Enforce
  again* in the desktop's *Kill switch* row on the control page and in Kiwi Server, or `kiwi-server control order
  fleet.yaml NAME enforce`, applies the network's settings again (machine agent 47 or later). It also starts a kill switch that is stopped. When those settings
  are what locked the desktop out, change them first. The desktop gets the job only while it reaches the control node
  without its VPN, for example on the control node's LAN: after a panic its VPN connections are down.
- **The LAN beside the kill switch.** In `full`, only WireGuard's own packets leave on the LAN: to the masters and to the
  network's nodes, known by the mark of the VPN connection, and what `lan_allow` names.
- **What the desktop's page says.** The agent's report names what is wrong with the kill
  switch, and the Devices area and the desktop's page show it: *Kill switch missing* on a managed
  desktop without kiwi-killswitch, with the reason when the agent could not install it,
  *Kill switch refused the network's file* with the kill switch's reason (the rules of the last good
  file count then; *Kill switch off, it refused the network's file* when there never was one and
  nothing is protected), *Kill switch too old*,
  *Kill switch not running* and *Kill switch set aside*. Machine agent 40 or later reports the
  first two, 44 or later the last two.
- **The kill switch's limits.** kiwi-killswitch takes 8 masters in the file, 64 ranges and 8 DNS servers for one master, 256
  nodes, 64 devices in `lan_allow`, and a file of up to 256 KiB. It refuses a file with more, and the file never has more.
  *Overview* on the control page and in Kiwi Server (*Kill switch limits*) and `kiwi-server validate` say when the network
  has more masters, or more subnets and DNS servers in a desktop's WireGuard config.
- **The kill switch's status.** The agent reads it when the kill switch sends its D-Bus signal
  `Changed`, when the kill switch starts or stops, and every 5 minutes. It follows the signals
  with `busctl`; while that does not work, it reads the status with every look.

`sudo kiwi-client-agent look` runs one look and prints what it found. The same state is in
`/run/kiwi-client/connect`, readable by every user, for Kiwi Agent:

```text
auto on
mode full
exit master crumble
prefer crumble
master a kiwi-home up crumble
master b kiwi-home-b up crumble-b
```

`auto` is `on` or `off`. `exit` is `master NAME`, `node NAME` (at home) or `none`, and `prefer` names the
master whose DNS server gets every name while none carries the Internet. `home NAME`
names the gateway node that is the other end of the VPN now, and `silent_since TIME` while the master in use does not answer. With
one master there is one `master` line. kiwi-killswitch also says in its own status, over D-Bus,
how each master's connection is (`network_master_states`: down, with or without a WireGuard
session) and whether WireGuard's packets may go to the nodes on a LAN (`network_nodes`).

## Remove a machine

```bash
kiwi-server remove fleet.yaml lime
```

The machine leaves the network permanently. It is taken off the VPN, so its WireGuard key stops
working; its keys and rendered files on this controller are removed; its block is taken out of
the fleet file, and the comments of the other machines stay. In Kiwi Server or on the control
page, choose **Remove…** in the machine's ⋮ menu, then press **Remove**.

The command first names who still counts on the machine: a backup server that lists
it, a machine that sends its backups to it, a disk it helps unlock. Those settings are
yours to change. Its own line in `backup.hosts` and its name in the others' `unlock.openers` go with it, and its Tang servers go out of the
`unlock` blocks of the others. It refuses the last master in use while there are other machines, and
the last machine of a network. A standby master does not count as a master in use: make it a second
master first. Removing a standby master leaves its master as it is; a master with a standby master of
its own waits until that one is removed. The fleet file without the machine is made and checked
before anything changes.

It is taken off the VPN server of every master in use. For a master that does not answer the command
says that the key is accepted there until the master's next update, which takes it out.

### Remove and erase

`remove` alone leaves the disk of the machine as it is. With `--erase` the disk is made unreadable first:

```bash
kiwi-server remove fleet.yaml lime --erase
```

First it asks the machine for its disks, and the backup servers for their copies. Then it lists what follows, and asks for
the name of the machine. `--erase lime` gives the name on the command line; `--yes` does not replace it. On the page and in
Kiwi Server it is "Remove and erase", under "Remove…" in the machine's menu. `--erase --dry-run` lists it and changes
nothing.

- **Every disk and what becomes of it.** The data disks from the machine's settings lose all their key slots, each by the
  LUKS id that Kiwi wrote for it, then the LUKS disks under `/`, also under LVM, RAID or btrfs. When the power goes in
  between, the machine still starts, and the same command goes on. No key opens an erased disk any more. Its LUKS header
  stays, without a key: the LUKS id, the cipher and, with *Disk unlock*, the addresses and public keys of its Tang servers.
  Then the machine is told to power off; until it is off, its open disks stay open, so look whether it is. Another LUKS disk
  is named and stays. A disk that is not encrypted is named and stays readable. When the system disk is not encrypted,
  nothing is erased: the command says what is possible instead. When two devices have the LUKS id of a data disk (a copy of
  it, or one disk on two paths with multipath), the mounted one is erased; when none of them is mounted, they stay and are named.
  A copy of a data disk is never erased, also when the original is not attached. Each full apply notes which disk a data disk is, by
  its WWN or serial number and the partition's own id. Another disk with the same LUKS id stays and is named. When you replaced a
  data disk with a copy of it yourself, apply once: from then on the new disk is the data disk. A disk that has neither number, or
  that no apply has noted yet, cannot be told from its copy. When a data disk does not say which one it is (the machine's `lsblk`
  fails), nothing on the machine is erased, and you can try again. A hosting provider formats every disk of a rented server, copies too:
  the list says so before you confirm.
- **What no other place has:** apps without a fresh copy on another machine, files on data disks and on other volumes of the
  system's LUKS disk (also LVM volumes that are not active), the backups of other machines, backups that stayed when the
  backup server moved to another machine, the network backup. Each place that is supposed to hold a copy is asked at that
  moment. One that does not answer counts as none. Which apps a backup server has a copy of only the machine itself can
  list: when it does not answer, they count as not backed up. A network backup counts when it is whole and not older than 14
  days. Without a terminal, name what may go: `--lose cloud,photos`.
- **Who counts on it:** the machines and desktops whose disks its Tang servers open, a site whose only gateway or DNS server
  it is, everybody when it is the last master in use.
- **Which machine it is:** the machine has to say itself that it is this one, of this network, and its SSH host key has to
  be on record. Every apply writes that mark (`/var/lib/kiwi-server/whose`). A machine without it has to be applied once
  first. When it is another machine, or has other disks, than the ones that were shown when the name was typed, nothing is
  erased and it is asked again.
- **A rented server** whose provider Kiwi is logged in to is also powered off there, its server snapshots are deleted and
  its disks are formatted. The ISO that Kiwi put there for it goes too: a RAM master starts from it every time. An ISO that is
  not in the network's record of that install stays. This works for a server that does not answer, too: what is on it then is not known, so that is
  one more thing to give up (`--lose server`), with the time of its last report. The disks and server snapshots that the
  provider has are listed before the name is typed. When it has others by the time it is their turn, none is touched. Set
  `vps.server` to the server's ID or its name at the provider. A nickname is refused.
  The public address must match and no other machine may share the server or its addresses.
  To end the rental, cancel the server at the provider.
- **A machine that does not answer** is not erased, and stays in the network. The command says what is on its disk and the
  next steps.
- **An erase that was cut off** is shown at the machine: "Erase not confirmed" when it did not say afterwards that its LUKS
  keys are gone, "Erase not finished" when only the hosting provider's part is missing, "Erased" when only the removal is
  left, "Disk not erased" when a data disk kept its LUKS keys. The same command goes on from there.
- **A data disk that was not erased**, because it kept its LUKS keys, its header did not read afterwards, or it was not
  attached: the machine still leaves the network, and the command names that disk ("Not erased: data disk /mnt/data") instead
  of calling the machine erased. Erase that disk yourself. Delete network names it at its end, also after a cut.
- **A list that could not be read:** when the machine cannot list its mounts or its block devices, nothing is erased.

The boot partition stays readable: it has the kernel, and with *Disk unlock* the boot system's SSH host key and the key of
its unlock tunnel. That key opens no disk. When a machine is removed, erased or not, the masters stop accepting it. The network
backup there (`/boot/kiwi-network-backup/`) is deleted before the first key slot goes: its own files alone, by their names, and
only where `/boot` is a boot partition of its own; anything else in that folder, a link in its place or a file system mounted
there is left as it is. A `/boot` mounted `ro` is made writable for the deletion and read-only again after it, as for the write.
One that could not be deleted is named, and so is one that is on record while its boot partition was not mounted. `remove` alone leaves it there, and names it.

The machine's LUKS passwords are deleted with it. While a LUKS disk on it was not erased, or a data disk it has or had was not
attached, they are set aside in the secret store instead (`secrets/luks/removed/<machine>/`): that disk may still open with them.

The control node is not erased this way, only with the whole network (below). A copy of the disk made earlier, by you or by a provider Kiwi is not logged in
to, still opens with the old LUKS password.

`remove` alone does not touch the machine. It still has what it had: wipe it, or power it off.
What the network kept for it is set aside in the secret store, not deleted: the passwords of its
apps (`secrets/pins.json`, under `removed/<day>/`) and its disk's LUKS passwords
(`secrets/luks/removed/<machine>/`). The disk still unlocks with that LUKS password until it is
wiped. A machine added later under the same name makes its own.

### Delete a network

In Kiwi Server: *Delete network…*, the last entry of the menu. The window lists what goes, which machines do not answer and
what no other place has. Then you choose whether to keep a network backup and type the network's name. With a network
backup comes *Check recovery key*: the network backup is the only way back once the network is deleted, and only the
recovery key opens it, not this computer. The key is compared first, and the file is opened with it once it is written,
before the first machine goes. A wrong key is said, and nothing is erased; *Skip* goes on and leaves the file unchecked. At
the end the window says *Recovery key: Checked* or *Not checked*. It shows each
machine as it is erased, and at the end what is left. It can be closed: until the deletion is finished, Kiwi Server says so
at the top of its window, and *Go on…* continues with the machines that are left. *Keep the rest* ends it there, and those
machines stay a network. The control page has no such entry, because the control node goes with the network.

The same on the command line:

```bash
kiwi-server delete-network fleet.yaml --backup ~/Documents --dry-run
kiwi-server delete-network fleet.yaml --backup ~/Documents
```

Every machine is erased as with `remove --erase`: the nodes first, those that keep the backups of others after them, then
the masters, the control node last. Run it on a controller, in the LAN of the control node: without its master the
control node is not reachable over the VPN. Its address there can come from a DHCP server.

First it syncs this copy of the network, with the control node or the synced folder, and compares its machines with the
control node's. When that is not possible, nothing is erased. It does the same once more before the last master goes: a
machine added meanwhile keeps its master. After the first sync it looks at every machine and at the providers of
rented servers, and lists the disks and the data that go. The backups that the network keeps on its own machines go with
it, so an app counts as lost unless it has a copy outside. It names the desktops whose disks open with the network's Tang
servers: note their LUKS passwords first.

It asks for the name of the network (`--name NAME` gives it on the command line), and on every run for one of two:
`--backup FOLDER` keeps a network backup on the controller before the first machine is erased: its secret store is encrypted
anew for the recovery key, the file is signed, written, read back and compared, and checked with the recovery key: opened
as a restore opens it. The controller does not have that key, so it asks for it first of all, before it syncs or looks at a
machine: a key nobody holds any more shows now, not once everything is erased. A wrong key is asked again, and nothing has
happened yet; Enter alone goes on and leaves the file unchecked (only spaces are no key). A script gives the key on stdin
with `--key-stdin`, where a wrong one stops it, or leaves the check out with `--skip-key`. The key is kept nowhere. A file
that does not open with it, or whose check was stopped, is removed: it is no network backup, and nothing is erased. What
age reads while it opens the file is staged encrypted in memory (`XDG_RUNTIME_DIR`, or `/dev/shm`) and removed on every way
out, Stop in Kiwi Server too; after a SIGKILL it stays there until you log out (in `/dev/shm`: until the next start). The folder may not be the network's own,
the synced folder, a folder in memory (tmpfs), or a share of a machine of the network. `--no-backup` keeps none. A network backup holds the settings and secrets, not the data of the apps.

A machine that does not answer or whose disk is not encrypted stops it before anything is erased. `--leave quince`
leaves that machine as it is, with its data. What was listed is written down with the name you type, and each machine is
compared with it right before its turn: one that is another machine by then, has other disks or has data that was not
listed is left alone and named, and the others go on. The last master and the control node stay then, so that the machine
can still be reached.

When it was cut off, the same command goes on with the machines that are left. `--keep-rest` ends it there instead: they
stay a network. A machine that was told to erase its disks and has not answered since stops it too: start it, or name it with
`--leave`. The end then says that its erase is not confirmed. If it was erased, its disk refuses its LUKS password at the next start. The folder of the network on your controllers stays; delete it there.
