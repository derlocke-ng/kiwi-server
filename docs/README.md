# kiwi-server documentation

kiwi-server builds the machines of a [Kiwi Network](https://kiwi-network.eu).
The first-run setup asks which machines there are and what each one does; the
answers are the network data (the fleet file, `fleet.yaml`). kiwi-server makes
unattended install media for each machine and then sets up and maintains it
over SSH. Its command is `kiwi-server`; its desktop app is **Kiwi Server**
(`kiwi-server-gui`). Each thing has one name: [Words](words.md) lists them.

## Pages

| Page | For | What it covers |
|---|---|---|
| [Install](install.md) | everyone | kiwi or the checkout, what it needs, the build tools |
| [Your first network](first-network.md) | newcomers | a guide: what you need, the questions, the first machines, the first backup, then a second machine and one at another place |
| [Getting started](getting-started.md) | everyone | a new network, the first install media, apply, offline media, netcup servers |
| [Using your network](using.md) | everyone whose machines run | your devices onto the VPN, opening a service, logins, keeping it well |
| [Example setups](examples.md) | everyone | pictures of possible networks, what each machine does, the access rules |
| [Kiwi Server](gui.md) | everyone | the desktop app: Home, a machine's pages |
| [The control node](control.md) | everyone | kiwi-server on a node, the control page, `control push` |
| [The fleet file](fleet.md) | everyone | the settings, the role block, names and the domain, `kiwi-stack` on the machine |
| [Roles and modules](roles.md) | everyone | master and node, presets, a public hub, the LAN cache, writing a role |
| [The network](network.md) | everyone | joining the VPN, DNS, the MTU, linked networks |
| [Machines](machines.md) | everyone | operating systems, the output, first boot, updates, a master in RAM, running machines |
| [Boards](boards.md) | everyone | an Odroid or other arm64 board with its own Debian or Armbian, `adopt` |
| [Backups](backups.md) | everyone | the network backup, each machine's data, restore, prune |
| [Recovery](recovery.md) | everyone | the readiness report, and what to do when data, a machine, the master, a device, a controller or a whole home is lost |
| [Security](security.md) | everyone | the secret store, the seed, encrypted disks and NBDE, SSH, reporting a vulnerability, the SBOM |
| [Routers](routers.md) | everyone | a whole LAN on the VPN through its router |
| [Words](words.md) | everyone | one name per thing, with its standard source |
| [Modules](modules.md) | module authors | the module reference: `module.yaml`, templates, adding one |
| [Development](development.md) | contributors | tests, kiwi-modules and kiwi-stack, releases |
| [Testing on real hardware](testing-hardware.md) | contributors | the drill for real machines |

## Design and plans

| Page | What it covers |
|---|---|
| [Roadmap](ROADMAP.md) | what is done, what is wrong, in which order |
| [The control plane](design/control-plane.md) | where kiwi-server is going |
| [A master in RAM](design/ram-master.md) | `target: coreos-ram` |
| [Linked networks](design/federation.md) | two networks sharing services |
| [Two masters, both in use](design/two-masters.md) | two masters with their own VPN subnets and exits; the network stays up when one is down. Built (2.336.0), tried in the lab |
| [The phone's VPN in Kiwi](design/phone-vpn.md) | Kiwi, the Android app, switches the VPN by network, takes what goes through it from the page, moves the Internet to the other master |
| [GDPR, GoBD and security rules](design/compliance.md) | what companies and public bodies need, what is there, what to build (proposal) |
| [LAN groups and VLANs](design/lans.md) | a subnet or VLAN at a site given what it may reach |
| [Autonomy and recovery](design/recovery.md) | what runs by itself when something breaks, and what is planned |
| [Desktops and Kiwi Agent](design/clients.md) | desktops, laptops and pentest systems known and kept by the network. Built (2.329.0 to 2.336.0) |
| [Onion services](design/onion.md) | services for strangers over Tor, never through a home connection |
| [The starter stick](design/starter.md) | a network from a phone: one image, the rest in a browser |
| [Standing decisions](design/decisions.md) | what is decided, and where each is explained |
| [Machines that keep themselves current](design/engine.md) | how a change reaches a machine without a person applying it. Steps 1 and 2 built (2.335.0 to 2.342.0) |
| [Rotating the CA and the WireGuard keys](design/rotate-ca-vpn.md) | the network's CA and a master's WireGuard key replaced without cutting anyone off. Built (2.340.0), tried in the lab |
| [Names are asked, not copied](design/names.md) | one zone of the network's names, made on the control node and answered by the masters and each site's gateway (designed, not built) |
| [A network without a master](design/no-master.md) | one machine at home first, a master later |
| [Data disks](design/disks.md) | data disks picked from what a machine reports, no RAID, the apps' data on them. Decided; a machine shows its disks since 2.344.0, the rest not built |
| [Controllers](design/controllers.md) | several controllers managing one network: join, sync, rotation |
| [Local first](design/local-first.md) | the LAN cache, network installs |
| [A standby master](design/standby.md) | the same master on a second machine, which takes over when the first is gone |
| [A local AI](design/ai.md) | the `ai` module: Unsloth Studio on a machine with a graphics card, or llama.cpp alone on one without |
| [Encrypted disks by default](design/encryption.md) | every operating system encrypted, and how each disk unlocks at boot |
| [NBDE](design/unlock.md) | the ways a disk unlocks at boot, Tang servers and openers, one picture for the page and the apps |
| [Unlock from Kiwi](design/unlock-kit.md) | the unlock kit: how a phone sends a waiting machine its LUKS password when the control node is the one that waits |
| [The control page, Kiwi Server and Kiwi as server management](design/ui.md) | the Machines table by site, a machine's story and states, one name per thing, speed, Kiwi Server on the shared kit |
| [Many machines, and apps that move](design/scale.md) | why not Ansible or one cluster, what 2.259 built, machines that report in, names by service, moving an app, warm standby and failover, site controllers |
| [One truth, permissions and policy](design/authority.md) | what was wrong with how kiwi-server decided things by itself, and the rebuild: one writer of the network data, permissions that run out (unused since 2.294.0), one policy table per app, a diagnosis before a decision; no app with data moves by itself |
| [The basics twice](design/basics-twice.md) | DNS, DHCP and the default gateway on two machines of a site, with a virtual IP. Built (2.296.0, 2.301.0) |
| [The network back from a copy a machine keeps](design/restore-from-a-machine.md) | the control node is lost: a new machine fetches the network backup itself, with an address, the recovery key and the control page's password |
| [A runbook](design/runbook.md) | admins decide beforehand what happens in which case; each machine agent acts on its own cases. Built: the lines checked and shown, an app that is down acted on by the machine |
| [Services for the public](design/public-services.md) | accounts, sign-up, landing page, status |
| [A public website](design/website.md) | the front page from a pinned repository of pages |
| [The master's VPN server without wg-easy](design/wireguard-plain.md) | plain WireGuard as an option per master. Built |
| [One look](design/look.md) | one look for Kiwi Server, the control page and Kiwi. Decided, brought to it place by place |
| [The security baseline of a Debian machine](design/debian-baseline.md) | a firewall, an SSH guard and kernel settings on Debian and Armbian machines, what each opens and why. Built, not yet tested on real hardware |

The source of these pages is the `docs/` folder of
[derlocke-ng/kiwi-server](https://github.com/derlocke-ng/kiwi-server).
The pages link to each other with relative links, so the folder can be built
on its own or copied into a larger site.
