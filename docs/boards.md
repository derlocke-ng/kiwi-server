# Boards

arm64 boards (Orange Pi 4 LTS, Odroid M1 and N2+, Rock Pi, a Pi) run as nodes. Two ways:

| | When |
|---|---|
| [A disk image](#a-disk-image) | the board starts from an SD card or eMMC you write |
| [Adopt](#adopt-a-running-board) | it already runs Debian or Armbian and should keep it |

Every app's container image has arm64 builds.

## A disk image

A board's disk is encrypted with LUKS, as every machine's: its disk image is
built with Armbian's build framework on a machine of your network, the
builder. You download the image and write it with any image writer, or
let Kiwi Server or a machine of your network write the card
([Write an SD card](write-card.md)). Nothing writes a card unasked.

On the control page or in Kiwi Server:

1. **+ → Board → Disk image**. Fill in the board's name in
   Armbian (`orangepi4-lts`, `odroidm1`, …), its apps, its static IP address, its
   default gateway and DNS server (filled in with your network's router and the
   site's gateway machine), and its name.
2. **Built on**: choose a machine with Docker or Podman. The form lists machines
   that are set up, are not a master and have 4 GB RAM and 30 GB free, as
   they last reported; the control node's machine last. *No machine can* says
   that none has the room yet. The line under **Accept unencrypted SD** says
   whether the disk is encrypted and who unlocks it. Tang normally unlocks it.
   With Boot SSH on, the control node or you can send the LUKS password from Kiwi.
3. **Add machine**. On its page: **Connect to VPN**, then **Build image**. The
   default build looks for [a ready kernel](#when-armbian-has-no-kernel-ready)
   on the newest release branch and reports the commit it uses.
4. **Image ready** shows the file (`NAME.img.xz`), its size and its SHA-256, and
   **Download** (on the page and in Kiwi for Android) or **Save…** (Kiwi Server).
   Write it to the SD card with any image writer: balenaEtcher, Raspberry Pi
   Imager or GNOME Disks on a computer, an image writer app on a phone.
5. Put the card into the board, then its network cable and power. Its first
   start waits for its LUKS password: **Set up** on its page gives it the
   one-time LUKS password over Boot SSH, adopts it and applies its role.

The image carries an SSH host key for the first login. After the setup, each
Apply makes the board's own key the only one that the network trusts.

The first apply replaces the one-time LUKS password and grows the encrypted
volume to the card's size. If the board has Tang servers, it also binds the
disk to them with Clevis. The board keeps Boot SSH through setup. Where Tang on
its LAN unlocks every start, the first Apply after a start that Tang unlocked turns
Boot SSH off. To keep it on, use the switch in **Disk unlock**.
The board's settings under **Armbian** include *LUKS encryption*,
*Built on*, *Build version* and *Build kernel*.

**Write card…** on **Image ready**: [Write an SD card](write-card.md).

**Accept unencrypted SD** on the form takes Armbian's own image from
dl.armbian.com instead, with the first start written in: not encrypted, so
whoever has the card can read its passwords and keys.

### When Armbian has no kernel ready

The builder takes the kernel from Armbian's cache, where Armbian's CI puts
the kernels it builds. For some hours after a change to Armbian's kernel
patches, the cache can have none for the newest state of the build framework.
With **Build version** set to `release`, the builder tries earlier commits
on the same release branch, newest first. The log shows the commit it uses.
If none has a kernel ready, the build stops. A branch, tag or commit you
choose explicitly stays fixed.

You can change these settings under **Armbian** on the board's page.

- **Build version**: an older tag, or the full ID (40 hex digits) of an earlier
  commit of [Armbian's build framework](https://github.com/armbian/build/commits/main/).
  A commit from some hours before often finds its kernel in the cache.
- **Build kernel**: on, the builder compiles the missing kernel. This takes
  hours.

Then **Save**, and **Build image** again.

### The same from the command line

```bash
kiwi-server add ~/kiwi/fleet.yaml node opi --lan-address --os armbian --board orangepi4-lts \
    --builder lime --address 192.168.1.67/24 --default-gateway 192.168.1.1 --dns 192.168.1.20
kiwi-server next ~/kiwi/fleet.yaml opi     # its VPN, then its image: output/opi/opi.img.xz
kiwi-server card ~/kiwi/fleet.yaml opi     # the SD cards in this computer, and what becomes of each
kiwi-server card ~/kiwi/fleet.yaml opi /dev/disk/by-id/usb-Generic_SD_MMC_0001-0:0     # asks, writes, reads back
kiwi-server card ~/kiwi/fleet.yaml opi --on lime     # the card reader of the machine lime
kiwi-server next ~/kiwi/fleet.yaml opi     # at its first start: unlock, adopt, apply
```

It writes this block; the fleet file can say the same by hand:

```yaml
opi:
  role: node
  target: armbian
  armbian: { board: orangepi4-lts, encrypt: true, builder: lime }
  network: { dhcp: false, address: 192.168.1.67/24, gateway: 192.168.1.1, dns: [192.168.1.20] }
```

`--accept-plain-disk` in place of `--builder` writes `armbian: { board: … }`
alone: Armbian's own image, `output/opi/opi.img`. `kiwi-server card` writes
either one, `kiwi-server stick output/opi/opi.img /dev/sdX` the plain `.img`
as before. You can also use any image writer.

| Setting | Default | |
|---|---|---|
| `armbian.board` | — | required |
| `armbian.encrypt` | `false` | The board's disk is encrypted. Add machine sets this for a build. |
| `armbian.builder` | — | `control`, a machine of the network, or an SSH name |
| `armbian.builder_dir` | `/var/tmp/kiwi-armbian-build` | The folder on the builder where Armbian keeps its framework, cache and disk images |
| `armbian.build_ref` | `release` | **Build version** of Armbian's build framework: its newest release (`release`), its development version (`main`), or a branch, a tag or a full commit ID (40 hex digits) |
| `armbian.kernel_build` | `false` | **Build kernel** on the builder if Armbian has none ready |
| `armbian.release` | `trixie` | |
| `armbian.branch` | `current` | |
| `armbian.variant` | `minimal` | or `server` |
| `armbian.reencrypt` | on for a master | Ask for a new [volume key](#the-disks-volume-key) when replacing the builder's one-time LUKS password |
| `armbian.passphrase` | — | Your own LUKS password for the board, in plain text in the fleet file. An image from a builder gets it at the first apply |
| `armbian.image_url` | — | another `.img.xz`. Kiwi checks Armbian's signature on its default download only. |
| `armbian.image_sha256` | — | the SHA-256 to check for `image_url`. Without it Kiwi warns, checks a `.sha` file beside the image if there is one (that finds a broken download, not a forged one), and uses the image. |

Kiwi sets a static IP address (`network.address`, `dhcp: false`) at first
start or, with `adopt`, at the next reboot. It uses systemd-networkd or
NetworkManager. On an encrypted image, the initramfs uses that address
too, so **Set up** can reach the board to unlock its disk.

The disk image does not give this address to a phone on a USB cable that uses
the driver `rndis_host` or `ipheth`. Some phones use `cdc_ether` or `cdc_ncm`,
as real network cards do. If such a phone can be plugged in, name the board's
LAN card in `network.interface`.

Odroid N2/N2+: the boot switch must be on MMC, not SPI.

### The disk's volume key

The builder uses a one-time LUKS password in `secrets/luks/NAME.once`, even
when `armbian.passphrase` is set. The board's first apply replaces it with
`armbian.passphrase`, or with a generated password if none is set. Until then
the new card opens only with the one-time password. A failed build can leave
that file too.
Before the first apply of a new board, Kiwi Server shows the one-time password.
While a board that is already set up still runs on its old card, it shows and
uses the password from `NAME.key` or `armbian.passphrase`. Changing the setting
after the first apply does not change the password on the disk.

**New LUKS password…** in the machine's ⋮ menu changes the password of the
installed disk while Kiwi Server has its password on record. This leaves
the image alone. On the new card, the first Apply replaces the one-time password
as described above. If there is no installed password on record, you
can choose that new password yourself before the first Apply. The boot
screen may use a US keyboard layout.

The disk image includes a copy of the LUKS header. Changing the password
alone leaves the volume key in use. Anyone with the image and its one-time
password could still read later copies of the disk.

With `armbian.reencrypt: true` (the default on a master), the first `apply`
that replaces the builder's one-time password asks `cryptsetup` to encrypt
the system disk again. The disk gets a new volume key when that finishes.
This needs a LUKS2 header that supports the change while the disk is in use.
Armbian's build framework chooses the header. If the change fails, `apply`
stops before sending the role. A board encrypted by hand skips this step.
After success, another `apply` skips it too. Turning it on after the password
was replaced has no effect on that install.

If interrupted, keep both `NAME.once` and `NAME.next` in `secrets/luks/`.
Kiwi Server saves the new password in `NAME.next` before changing the disk.
You may already need it at the console even while Kiwi Server shows the old
password. Once the board is running, repeat `apply` with the same settings.
The new volume key goes on in the machine when the connection breaks or
Kiwi Server stops: the next `apply` waits for it and takes its result. After
a power cut, `cryptsetup` resumes from the LUKS2 header with the next
`apply`. On success Kiwi Server keeps the new
password in `NAME.key` and removes `NAME.once`.
If you changed cards, the previous card's password stays in
`NAME.before` or with the passwords set aside under `secrets/luks/removed/`.

## Adopt a running board

The machine is `target: debian` with `debian: { arch: arm64 }` (or
`target: armbian`).

```bash
kiwi-server device add ~/kiwi/fleet.yaml n2plus
kiwi-server adopt ~/kiwi/fleet.yaml n2plus --as root@192.168.2.40   # the board's own login
```

`adopt` checks the fleet file, puts on the local admin user, the admin SSH
keys, the sshd and update settings, then applies the role. The disk stays as it
is. A static IP address takes effect at the next reboot. A password login works.
The board may ask for the password again for sudo.

Before you answer **Continue?**, compare the fingerprint with the one from
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the board.
Without a terminal, pass the fingerprint you checked with `--fingerprint SHA256:…`.

- **Stock Armbian:** log in once by hand first; it asks for a new root password.
- **Flashed again?** New SSH host key: add `--new-host-key`.

## How the encrypted image is built

Armbian's build framework (`CRYPTROOT_ENABLE=yes`) makes the separate `/boot` and the
initramfs (the early-boot system) a locked root needs. kiwi-server runs it on the builder:
`control` is the machine of your control node, or name any machine of the network. A computer
of your own with Docker works too, by its SSH name (in the fleet file or the settings only).

- `builder`: `control`, a machine's name of the network (reached as every apply reaches it, the
  build runs as root there, with Docker or Podman), or an SSH name as your controller's `ssh` knows
  it.
- Each build uses the same folder (`armbian.builder_dir`) and Armbian's
  cache there. The folder takes several GB. Disk images stay in `output/images`.
  The builder locks the folder until the download ends. It refuses a second
  build there, even from another controller. If SSH breaks, a build still
  running keeps the lock until it ends.
- Each build gets a temporary privileged container. It checks out Armbian's
  framework at `build_ref` (default `release`, its newest release branch).
  The builder needs no git.
  Armbian's own Docker mode would prune the machine's container images.
- The builder gets the board's one-time LUKS password on a tmpfs in the container.
  The builder removes the container and the password when the build ends, even if the
  controller went away. It also gets the admin's public SSH key and the public key for Boot SSH
  on port 2222 for the first boot. With a static
  IP address, the initramfs takes it, so the disk is first unlocked at that address. Nothing else
  of the network goes there.
- On an x86 builder the framework runs ARM programs through QEMU: their handlers are registered
  with the builder's kernel until its next reboot.
- A build takes about five minutes when Armbian's cache has the board's kernel (the Rock Pi E,
  22 November 2026).
- [Write card…](write-card.md) can write the image over SSH to a card in a machine of the network.
  You can also download the image and write it yourself.
- The image comes as `NAME.img.xz` with the SHA-256 the framework wrote beside it; the
  fetch checks it.
- At its first start **Set up** (`kiwi-server next`) gives the one-time LUKS password (in
  `secrets/luks/NAME.once`) over Boot SSH, as `kiwi-server unlock <fleet> NAME --manual`
  does, then adopts the board as root with the network's SSH key, which the image has for
  root, and applies. With Tang servers set up, the disk then unlocks at boot when
  enough of them answer (NBDE, Network-bound disk encryption). Boot SSH stays until
  Tang has unlocked the disk at a start. The next Apply then takes it out.

For a board encrypted by hand, set `encrypt: true` and leave out the builder.
Kiwi Server uses the LUKS password in `secrets/luks/NAME.key`. If that file
has no password, it uses `armbian.passphrase` from the fleet file.

```yaml
lime:
  target: armbian
  armbian: { board: odroidn2, encrypt: true }
  unlock: { rings: [infra, house] }
```

- `apply` binds the disk to the Tang servers, writes the board's static IP address into its
  initramfs and kiwi-server's SSH keys for it (`kiwi-server unlock`, the openers: the helpers
  that open an SSH tunnel to a waiting initramfs).
- Proven on an Odroid N2+ (19 November 2026): flashed anew, its first start brought its
  apps and its Tang server's keys back from the backup automatically; bound to three Tang servers,
  its disk unlocks automatically 48 seconds after a reboot, and it acts as an opener for the master.
- The first `apply` grows the encrypted volume to the disk's size (Armbian's first start
  grows the partition only), with the disk's LUKS password and once: a volume of full size is
  left alone.
