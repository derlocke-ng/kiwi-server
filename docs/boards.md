# Boards

arm64 boards (Odroid M1 and N2+, Banana Pi, a Pi) run as nodes. Two ways:

| | When |
|---|---|
| [A ready disk image](#a-ready-disk-image) | the board can be flashed (SD card, eMMC) |
| [Adopt](#adopt-a-running-board) | it already runs Debian or Armbian and should keep it |

Every app's container image has arm64 builds.

## A ready disk image

```yaml
n2plus:
  role: node
  target: armbian
  armbian: { board: odroidn2 }    # its name at dl.armbian.com: odroidm1, odroidn2, ...
  network: { dhcp: true }
  node:
    modules: [vpn-client, reverse-proxy]
```

```bash
kiwi-server enroll ~/kiwi/fleet.yaml n2plus      # puts it on the VPN
kiwi-server build ~/kiwi/fleet.yaml n2plus       # output/n2plus/n2plus.img
sudo dd if=output/n2plus/n2plus.img of=/dev/sdX bs=4M status=progress oflag=sync
```

`build` takes the board's Armbian disk image (checksum checked) and writes the
first boot into it; no root needed. On first boot the board makes the local
admin user with the admin SSH keys from the fleet file, locks root, turns off
Armbian's console autologin and runs the base role. Then:

```bash
kiwi-server apply ~/kiwi/fleet.yaml n2plus --ssh core@<its address>
```

| Setting | Default | |
|---|---|---|
| `armbian.board` | — | required |
| `armbian.release` | `trixie` | |
| `armbian.branch` | `current` | |
| `armbian.variant` | `minimal` | or `server` |
| `armbian.image_url` | — | another `.img.xz`, its `.sha` beside it |

Odroid N2/N2+: the boot switch must be on MMC, not SPI.

## Adopt a running board

The machine is `target: debian` with `debian: { arch: arm64 }` (or
`target: armbian`).

```bash
kiwi-server enroll ~/kiwi/fleet.yaml n2plus
kiwi-server adopt ~/kiwi/fleet.yaml n2plus --as root@192.168.2.40   # the board's own login
```

`adopt` checks the fleet file, puts on the local admin user, the admin SSH
keys, the sshd and update settings, then applies the role. Disk and network stay as they
are. A password login works; sudo may ask for it.

- **Stock Armbian:** log in once by hand first; it asks for a new root password.
- **Flashed again?** New SSH host key: add `--new-host-key`.

## Not yet

A board with a static IP address in the fleet file (`network.address`, `dhcp: false`) gets that
address written at its first start, or with `adopt` for its next reboot: a file of
systemd-networkd's that comes before netplan's, or the network interface's connection in
NetworkManager.

## An encrypted board

A board's disk is encrypted when its disk image was built that way: with Armbian's build
framework (`CRYPTROOT_ENABLE=yes`), which makes the separate `/boot` and the initramfs (the
early-boot system) a locked root needs. kiwi-server builds that disk image on a machine of your
network, the builder: `control` is the machine of your control node, or name any machine of the
network. A computer of your own with Docker works too, by its SSH name:

```yaml
rockpi:
  target: armbian
  armbian: { board: rockpi-e, encrypt: true, builder: control }
  network: { dhcp: false, address: 192.168.2.67/16, gateway: 192.168.2.1 }
  unlock: { ssh: true }
```

```bash
kiwi-server build ~/kiwi/fleet.yaml rockpi
```

- `builder`: `control`, a machine's name of the network (reached as every apply reaches it, the
  build runs as root there, with Docker or Podman), or an SSH name as your controller's `ssh` knows
  it.
  There kiwi-server keeps a checkout of Armbian's framework (`builder_dir`, default
  `/var/tmp/kiwi-armbian-build`, at `build_ref`, default `main`; made inside the container, so the
  machine needs no git) and one privileged container of its own, `kiwi-armbian-build`. The build takes
  some GB of disk there.
  Armbian's own Docker mode is not used: it prunes the machine's container images. Nothing on the
  builder is removed; the disk images stay in `output/images` there.
- The builder gets the board's one-time LUKS password on a tmpfs in the container, removed after
  the build, and public SSH keys: the admin's, for Boot SSH (SSH in the initramfs) on port 2222. With a static
  IP address, the initramfs takes it, so the disk is first unlocked at that address. Nothing else
  of the network goes there.
- On an x86 builder the framework runs ARM programs through QEMU: their handlers are registered
  with the builder's kernel until its next reboot.
- A build takes about five minutes when Armbian's cache has the board's kernel (the Rock Pi E,
  22 November 2026).
- Flash the disk image. At its first start: `kiwi-server unlock <fleet> rockpi --manual` (the
  one-time LUKS password is in `secrets/luks/rockpi.once`), then `kiwi-server adopt` with the
  board's own login, then `apply`. The first `apply` replaces the one-time LUKS password with one
  of its own, binds the disk with Clevis to the Tang servers and grows the encrypted volume to the
  disk's size. This is network unlock (NBDE, Network-bound disk encryption): the disk unlocks at boot when its
  Tang servers answer.

A board whose disk image was made by hand is told so with `encrypt: true` and no builder; its
LUKS password is in `secrets/luks/<name>.key`:

```yaml
lime:
  target: armbian
  armbian: { board: odroidn2, encrypt: true }
  unlock: { rings: [infra, house], ssh: true }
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
