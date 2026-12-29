# A master that lives in RAM

Status: built in 2.53.0 (`target: coreos-ram`; designed and prototyped 11 November 2026),
tried in a local VM and on a rented server at netcup. The master boots from its live
image (a Fedora CoreOS live ISO made for it) every time, keeps everything in RAM and touches
no disk. Home sends it what makes it
*this* master after every boot.

## The base: CoreOS live

The Fedora CoreOS live ISO is already that: Ignition runs at every boot, the root is a
read-only image, everything written goes to RAM. It has systemd, podman and quadlets, so
kiwi-stack and the role script run unchanged, and it is phoenix-server's lineage. Alpine
diskless is smaller but OpenRC, and every quadlet and every other unit kiwi-stack puts on a
machine is a systemd unit.

## The live image

`kiwi-server build`: the stock live ISO with the machine's live Ignition (`coreos-installer
iso customize --live-ignition`): local admin user and its SSH keys, hostname, network, and the
machine's **SSH host key**, signed by the network's SSH CA when there is one. No role. On netcup the ISO
stays attached and the machine boots from CD-ROM every time.

The SSH host key lets home know it is talking to this master. Kiwi makes it once per machine
in `secrets/ram/<host>/` and pins it in the network's `known_hosts`. Replacing the key revokes
every older live image.

Each image carries the hash of its own random console password. Open the machine's Logins
and match the image number on the screen. The secret store keeps each password with its
image number and CoreOS version. The audit records who looked. During an update the old
password stays available until the provider removes that image. Copies you make yourself
can still boot, so Kiwi keeps their passwords.

## Every boot: home pushes

The roadmap's objection was that the state needs encryption on the hosting provider's
storage, or someone at boot. The master keeps nothing, and "someone" is a machine at home:

1. The master boots blank: SSH only, no WireGuard, nodes waiting.
2. `kiwi-server watch <fleet>` at home checks on it every minute (`watch --timer on`: a user
   timer; since 2.60.0 the control node does the same by itself). It reaches the master at its public IP address, checks the
   SSH host key, finds no role and runs `apply`. That goes out from home, so NAT is no matter.
3. `apply` puts back what the network data keeps of the master: the WireGuard identity (as
   since 2.38) and the Let's Encrypt certificates and ACME account, so a boot never asks for
   new ones. Then it applies the master's role and the stack starts.
4. The `backup` app restores the rest over the VPN (`restore: auto`).

The network keeps the peers as they join. While the master runs, `watch` saves its
certificates every hour. Both survive a reboot. A token on the medium does not work here: it is used up
at the first boot, and a blank master could only pull from something public.

**Security.** At the hosting provider there is the live image and nothing else. A stolen live
image alone gets nothing: home pushes only to the master's own address. Only someone with the
live image *and* that address could take the push, which is the hosting provider, who can read
RAM anyway.

**Costs.** After an unplanned reboot the master is down until home checks on it: a minute
with the timer on, longer when the controller running it is off. Container images are pulled into RAM at
every boot (about 430 MB).

## Measured

In a VM with the master stack (WireGuard, Pi-hole, nginx) and 2 GiB: about 950 MB used, the
container images in RAM included, and the stack up 60 to 80 seconds after boot with the live
image read from the medium. `coreos.liveiso.fromram` would copy the live image into RAM too,
about 900 MB more,
and needs 3 GiB: with 2 GiB the initramfs runs out of space and stops in emergency mode. So it
is `ram.copy_to_ram`, off by default.

## Settings

| Setting | Default | |
|---|---|---|
| `ram.copy_to_ram` | `false` | on: the live image into RAM too, 3 GiB at least, the medium may go |

`updates:` is the maintenance window as everywhere, for the containers and for a newer OS
image (`renew.py`, below). Backups are the `backup` app's settings. `coreos.stream`, `kernel_arguments` and
`console` apply. `disk:` and `unlock:` do not.

## Built since the prototype

- **The control node** runs `watch` every minute for its RAM masters (2.60.0), so the push
  does not depend on a controller being on.
- **netcup**: `kiwi-server vps install` uploads a RAM master's live image, attaches it and
  starts the server from it (2.53.0). The live image attached before is removed from netcup's
  image storage.

- **A scratch disk** (`ram.scratch_disk`, 13 December 2026, after crumble's RAM had no room for
  a newer Tor image): the rented server's own disk, named, is erased at every boot and opened
  with a key from `/dev/urandom` that only RAM holds (dm-crypt plain, XFS). The container images
  (`/var/lib/containers`) and podman's downloads (`/var/tmp`) go there; secrets and the stack's
  files stay in RAM. After a reboot, or for whoever takes the disk, it is noise, as RAM is.
  Off unless a disk is named.

- **The OS image's age** (`osimage.py`, 23 December 2026): Zincati leaves live systems alone and
  nothing is ever staged, so a master stood three weeks on an image with a known kernel hole and
  every surface called it up to date. The machine asks Fedora's stream file itself, once a day.

- **A newer OS image** (`renew.py`, 23 December 2026): Update network makes it, uploads it and
  restarts the master from it. The image is made and uploaded while the master runs, so a full
  disk, a broken download or a provider that does not answer changes nothing. What follows is a
  row of steps (`switch`, `boot`, then `clean`, or `back` and `return`), each noted in the
  network's state before it is done, so that any process can go on with it: the control node's
  look every minute, or the next update. The provider keeps the image before until the new one
  has proven itself, which is the way back. Whether the provider still has it is asked before the
  upload: an image can be attached and no longer in the storage (seen on 23 December 2026), and
  then the control node does not start the change in a maintenance window. A site, a container
  or a Tang server that was not well before is not counted against the new image; a master whose
  VPN server or Pi-hole is not well gets no new image. Every image carries the SSH host key, so there are
  two of them only in between: no new one is uploaded while an old one cannot be deleted.
  The master restarts itself first (its goodbye to the control node and, of two masters, to its
  peers) and is powered off at the provider while it starts; nothing of it is on a disk.

## Later

- **The phoenix spin**: an OS image like it with the master's container images inside, so nothing
  is pulled into RAM at boot, and `bootc`'s updates with a rollback for machines that boot it
  from a disk (`[root] transient = true`, `[etc] transient = true` in ostree's
  `prepare-root.conf`; untried).

Considered: a partition with the state on the master's disk (no one needed at an unplanned
reboot, but state at rest; the owner chose RAM only); a blob sealed to a Tang server (the
hosting provider has the blob and reaches the Tang server from the master's address); NixOS (a
third OS); Debian live (a live image we would build and sign ourselves).

## Tried

A local QEMU VM with no disk, 11 November 2026, `tests/drills/ram-master-vm.sh`: build,
boot, `watch` applies the role, reboot, `watch` applies it again; the same SSH host key,
certificate and WireGuard key, `/etc` fresh.

A rented server at netcup (crumble), `tests/drills/ram-master-power.py`: the server is
powered off and on through netcup's API, and `watch` runs until the master has its role
again. 11 November 2026: the role was back 134 seconds after power on, with the same
WireGuard key. 17 November 2026: 219 seconds, the same keys. crumble is the master of the
second test network, with a node and a standby master (`tests/drills/standby.py`, 17 November
2026).

Not tried: a public service's certificates put back after a boot.
