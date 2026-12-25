# Local first (proposal, 12 November 2026)

Asked for by the owner: use local disk instead of the WAN, install home machines from the
network, and let someone start a whole network from a Raspberry Pi, without a Linux desktop.
Three pieces, each useful alone, in this order.

## 1. The cache (the `cache` module)

One node per home keeps what every machine there would fetch again:

- **Container images**: a pull-through mirror per registry (docker.io, ghcr.io, quay.io,
  lscr.io). podman on the other nodes asks it first and the registry itself when it does not
  answer.
- **Debian packages**: a caching proxy for deb.debian.org and security.debian.org. apt on the
  other nodes finds it with a small detect script and goes direct when it is away; the Debian
  installer takes it as its proxy.
- **Installer images** (Fedora CoreOS, Debian netinst): what `kiwi-server build` downloads, and
  what netboot serves. Built (kiwi-modules 0.119.1, kiwi-server 2.299.0): the cache's `files`; a server that sends an ISO on
  to a mirror (Debian's cdimage) is followed by the cache, and the installer image kept.
- **Updates** (the owner, 22 November 2026: "our local repos and registries are for updates
  too … less traffic usage, faster updates/installs since 1-10gbit/s possible here"): a uCore
  machine's OS image comes through the registry mirror (seen: rpm-ostree's pulls of
  ublue-os/ucore from the cache), podman's container image updates and apt's packages too.
  Plain-HTTP package servers could also be pointed at the cache by the LAN's DNS for everything
  on the LAN; a
  cache that is down would then take them away for all, so that is a choice, not yet built.

Only machines on the cache's own LAN use it: over the VPN every byte would cross the master.
Nothing is set per machine, and no fixed address is needed (since 25 December 2026; before, both sides
needed one, and on a network with DHCP nobody used the cache). kiwi-server names the cache to every node of
its site. The cache says its machine's LAN address at `https://cache.<hostname>/lan`; it is looked at every
minute. `kiwi-stack cache-near` asks for it right before images are fetched, and before the system's own
updates. It uses the address only when the way there is the node's own LAN card and the certificate for the
cache's name is valid there. The name then leads to that address in the hosts file, and the cache is podman's
first mirror and apt's proxy. Whether two machines have the same router does not decide it: VMs behind their
host's NAT reach the LAN and stand behind another router.

Nothing breaks when the cache is off: it is left out before the fetch, which costs a few seconds once. When it
disappears in the middle of a pull, podman alone waits about 16 minutes on the dead connection;
`kiwi-stack cache-watch` closes it after about 30 seconds, and the image comes from its registry. rpm-ostree has no
such watch: its download then waits for the kernel's time limit, in the background.

Measured on the test network with python:3.14 (416 MB packed, 1150 MB unpacked): 46 to 61 s from the
internet, 17 to 20 s from the cache, 123 s when the cache is switched off three seconds into the pull.

Images of our own (the phoenix uCore OS image, later a control node image) are built locally into
a registry on the same node and installed from it; the upstream registries are only the source
of the base. That is the one idea worth taking from ublue-os/forge (a local registry that
images are built into and machines install from). The rest of forge duplicates what the network
has: its own CA, a reverse proxy, Ansible. Its PXE support is a plan, not code.

## 2. Netboot (the `netboot` module)

The roadmap's entry stands: proxy DHCP that answers PXE requests only (no test node serves
DHCP), iPXE over HTTP, each machine's installer chosen by its MAC address (`mac:` on the
machine), a one-shot "reinstall" flag the netboot node clears, Wake-on-LAN from the same node.
It boots the kernel and initrd of the same installers the install media carry (CoreOS live PXE
images with the machine's Ignition, Debian's netboot installer with its preseed), fetched once
into the cache. A machine whose disk failed reinstalls itself, unlocks its disk, applies and
restores, with nobody carrying install media to it.

Built as a first slice (8 December 2026, tried on virtual machines only): kiwi-modules' `netboot` (dnsmasq
in proxy mode with TFTP, HTTP and HTTPS servers on the LAN address; what waits is in RAM, the machine's own
file goes once and only to the address of its MAC), `kiwi-server netboot` (the installer made by the functions
of the install media: `coreos-installer pxe customize` with the ISO's options, Debian's preseed and files). The
flag is no key in the fleet file: a machine waits for its reinstall while the netboot node holds its installer,
at most a day. Decided the same evening (the owner's rules: secrets at rest, machines pull, encryption for all):

- Secure Boot stays possible: UEFI machines start through their distribution's signed chain, shim and GRUB
  (Fedora's out of Fedora CoreOS's root file system, Debian's from its netboot installer); iPXE only for BIOS.
- The machine's own file never travels over plain HTTP: the loaders fetch public files only, the installer
  fetches its own file over HTTPS with the network's CA (Ignition's `config.merge` with the CA and the file's
  checksum in a public initrd; Debian's installer with `url=` and the CA among its certificates). No iPXE of
  our own build per network.
- Pi-hole as the LAN's DHCP server on the netboot node answers the network boot itself (its dnsmasq reads the
  waiting machines from a file of the netboot app); else proxy DHCP.
- With a control node, the control node makes the installer and the netboot node's machine agent fetches it
  (signed like the pieces); without one, kiwi-server pushes it over SSH.
- A running UEFI machine gets a one-time BootNext to its network boot, so its disk stays first.
- A netboot node holds other machines' installers (their passwords and keys) for up to a day: its disk must be
  encrypted and bound to Tang servers. A plain disk accepted for the machine itself is not enough (8 December
  2026, after a review: secrets enforced, encryption for all). Its swap too: zram, encrypted or none; its RAM for
  the installers is `noswap` where the system takes it (after a re-review, same day).

Released in 2.339.0. Since 2.340.0 a machine's ⋮ has *Reinstall over the network…* on the control
page and in Kiwi Server, and Kiwi has it too (kiwi-app 0.1.204). Not built: the files through the
LAN's cache, ARM machines.

Raspberry Pis do not PXE boot like PCs (their firmware netboots from TFTP on its own terms);
a Pi starts from a disk image on an SD card.

## 3. The control node

design/control-plane.md already decides it: kiwi-server's core as a module with an API and a
web UI, on a home node, never on the rented master. What this adds:

- **A starter disk image for a Raspberry Pi** (arm64, Debian): flash it, plug it in, open
  `http://kiwi.local`. The first page is the first-run setup the terminal and Kiwi Server
  already have (`init --questions` / `--answers`), then it builds the master's install media,
  rents nothing by itself but walks through the hosting provider (`vps install`), puts the
  machines and devices on the VPN, and from there is the control node: fleet file, secrets, CA,
  network backups, `watch`, the prune timer, the Tang servers, the cache and netboot for its LAN.
- **arm64 everywhere it matters**: every operating system's install media are built for x86-64
  only today. The Pi is a
  Debian arm64 node first (role script and stack are architecture-neutral; the container
  images are multi-arch except our own, which need arm64 builds); CoreOS aarch64 for nodes
  later.
- Kiwi Server and the CLI stay and talk to the same API.

Order inside: the API and web UI as a container on an existing node (papaya) first, since it
needs no new hardware; the Pi image once that works.

## What is not decided

- Whether the cache also mirrors Fedora/uCore OS updates (ostree/bootc content is large and
  signed upstream; a registry mirror for ghcr.io already covers bootc images).
- ~~Where the control node's secrets live at rest on a Pi~~: its secret store opens with Tang
  servers on other machines (`unlock.control`, unlock.md), as on any control node.
