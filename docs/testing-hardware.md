# Testing on real hardware

What the suite cannot prove: a machine that boots, installs and runs a stack.
This checklist is for a session or a person with SSH to the test machines (a
VPS and a machine or VM on a LAN). Every step says what "good" looks like; a
step that fails is a finding for docs/ROADMAP.md, not something to work around.

## Machines

- **VPS** (the master): Debian 13 or Ubuntu 24.04 with podman ≥ 4.4, root over
  SSH. For an encrypted disk, check [Disk unlock](security-reference.md#disk-unlock)
  and keep the LUKS password at hand before restarting.
- **A machine on a LAN or a bridged VM** (a gateway node or a cloud node),
  reachable from the VPS through a reverse tunnel
  (`ssh -N -R 2222:localhost:22 user@vps` on that machine; then
  `ssh -p 2222 user@localhost` on the VPS).

## 1. The controller

The controller is the computer that manages the network. Install kiwi-server
there:

```bash
git clone https://github.com/derlocke-ng/kiwi-server.git && cd kiwi-server
./install.sh install && kiwi-server doctor
mkdir ~/kiwi && cd ~/kiwi && kiwi-server init fleet.yaml --domain home
```

Fill in the master (the VPS: `target: debian`, `role: master`, `wg_host` the
VPS's public IP address, a WireGuard key from Mullvad or another VPN provider
for the exit, `pihole_password`, `wg_password`) and one node.
`kiwi-server validate fleet.yaml` must pass.

## 2. Apply the master onto the installed VPS

```bash
kiwi-server apply fleet.yaml gate --ssh root@<vps>
```

Good: every container image pulled with its name on the console; "checking
that every container is running"; `kiwi-server status fleet.yaml gate` shows
`applied:` with a date and `all km-vpn-client, km-vpn-server, … running`.
On the VPS: `sudo kiwi-stack verify`, `podman ps` with every container Up,
`ls -l /etc/containers/systemd` all 0600, `grep -c PASSWORD
/etc/containers/systemd/*.container` = 0, `/home/user/docker/kiwi/env/`
root-only. Pi-hole answers on 10.8.0.1 from a device on the VPN;
`https://pihole.gate.home` and `https://wg.gate.home` open from the VPN
with the network's CA certificate imported.

Bad, and what it means: "cannot pull" = the machine has no Internet or the
container image's name is wrong; "not running: km-nginx (failed)" = read
`kiwi-stack logs km-nginx`; `role.failed` present = the step named in it.

## 3. Put a node on the VPN and apply it

```bash
kiwi-server enroll fleet.yaml lime            # writes secrets/lime.home.conf
kiwi-server apply fleet.yaml lime --ssh core@<node>
```

Good: the node's WireGuard comes up (`sudo wg show kiwi-mesh-a`),
`ping 10.8.0.1` from the node, `dig @127.0.0.1 cloud.papaya.home` on a gateway
node answers the VPN address, a container on the node resolves through
Pi-hole (`podman exec kn-portainer cat /etc/resolv.conf` shows the Pi-hole
address first), `https://portainer.lime.home` from a device on the VPN shows the
device's own 10.8.x address in the nginx access log, not the machine's.

## 4. A fresh install from install media

Install media is a machine's own installer: an ISO file that kiwi-server builds
for it. Only where the hosting provider or the VM can boot a custom ISO file.

```bash
kiwi-server build fleet.yaml lime && ls -l output/lime/lime.iso
sudo dd if=output/lime/lime.iso of=/dev/sdX bs=4M status=progress oflag=sync   # a raw copy, nothing else
```

The install media carries the base system only. Once the machine is up, `kiwi-server
apply fleet.yaml lime --ssh core@<address>` brings the role and its stack;
`build --offline` puts them on the install media instead.

Write the ISO file to the USB stick **raw** (`dd`, GNOME's Disk Image Writer,
Fedora Media Writer). Ventoy, Rufus in ISO mode and similar tools rewrite the
ISO file, and the Fedora CoreOS live system then cannot find its root: the
console ends in `Failed to isolate default target` before anything is installed (found on
the first mini PC, 30 October 2026; the same ISO file installed cleanly in a
QEMU VM). Before blaming the USB stick, boot the ISO file in a VM:

```bash
qemu-img create -f qcow2 disk.qcow2 20G
qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 -machine q35 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/ovmf/OVMF_CODE.fd \
  -drive file=disk.qcow2,if=none,id=d0 -device nvme,drive=d0,serial=test \
  -cdrom output/lime/lime.iso -netdev user,id=n0 -device virtio-net-pci,netdev=n0
```

(an `nvme` device when the machine's `disk:` is `/dev/nvme0n1`, `virtio-blk`
for `/dev/vda`). A good run installs and powers off within a minute.

Boot it, walk away, come back: the machine has installed and **powered
off** (`install.on_done: poweroff`, the default). Remove the USB stick or
detach the ISO file, power it on: `kiwi-role.service` runs (`journalctl -u kiwi-role
-f`), and step 3's checks pass. If the same install media start again, the installer
looks for their ID on the boot partition before it erases anything. With a matching ID
it skips the install. On Fedora CoreOS it tries to boot from disk with UEFI, otherwise
it powers off. **New install media have a new ID and can erase the disk.**
The kernel option `kiwi.reinstall` skips this check.

## 5. Re-apply, remove, change the runtime

- Change a setting, `apply` again: the container with the changed file
  restarts, the others do not; `kiwi-stack verify` passes.
- Remove a module from the machine's block, `apply`: its container is stopped
  and gone from `podman ps`, its ports free.
- Set `runtime: docker` (or back), `apply`: the old stack stops before the new
  one starts; no port conflict.
- Change `wg_mtu` on a running master, `apply`: wg-easy is recreated (its
  `WG_MTU` changed), and Pi-hole, Tor and nginx, which live in its network
  namespace, must follow — a re-apply restarts the whole stack (problem 55),
  and so does `kiwi-stack restart`; by hand,
  never `docker compose up --no-deps` them (compose 2.21 gave them the literal
  network mode `service:kmvpn-server` and docker refused to start them: the
  v1 master's Pi-hole, the DNS server of every device on the VPN, was down ten
  minutes); `docker rm` them and `docker compose up -d`. WireGuard configs
  already issued keep their old `MTU =` until they are downloaded again from wg-easy (or the
  line edited); apply the nodes too, their tunnels take `wg_mtu` from their
  own stack, and re-run `kiwi-server openwrt` for a router.
- Fragmentation check, per network namespace, around a 50 MB download and a
  15 MB upload through the whole chain: `FragOKs`, `FragCreates`, `ReasmOKs`
  and `ReasmFails` from the `Ip:` lines of `/proc/net/snmp` on the machine and
  inside each VPN container (`nsenter -t <pid> -n cat /proc/net/snmp`,
  `podman`/`docker exec <c> cat /proc/net/snmp`), before and after. Every
  difference is zero when the MTUs are right.

## 6. The lost-node drill

Destroy the node (reinstall or delete the VM). Time from "gone" to "back":
it need not be put on the VPN again (its WireGuard config is in `secrets/`), a fresh
install plus `apply` brings the stack back; what is lost is the data the backup
app will cover. Record the time and every manual step in docs/ROADMAP.md.

## The guide *Your first network*: what was tried

On 15 and 16 December 2026, on virtual machines, with the starter stick and the program as of 2.373.0:

- **The first network** from empty disks, answered the way Kiwi answers, in 17 minutes: every service opens from the phone, and the
  backup at the outside provider is up to date.
- **The second machine at home** from a starter stick: it unlocks the first one at boot, the first one unlocks it, and either of them the
  master. The first one and the master restarted without a person, the master also while the first machine was off.
- **The machine at another place**, adopted as it ran Debian, with the first machine's backups on it.
- **The first machine lost** and replaced by another one: the network and a file in Nextcloud came back from the copies.

Not tried: this guide on real hardware, and a power cut that stops both machines at home.
