# Design papers

Notes for developers: what was decided, why, and what was tried. Many describe plans or an older state. What kiwi-server does
today is in the [documentation](../README.md).

| Page | What it covers |
|---|---|
| [Roadmap](../ROADMAP.md) | earlier plans, known issues and fixes |
| [The control plane](control-plane.md) | where kiwi-server is going |
| [A master in RAM](ram-master.md) | `target: coreos-ram` |
| [Linked networks](federation.md) | two networks sharing services |
| [An offsite copy at a linked network](backup-at-a-partner.md) | one network keeps the other's backups without being able to read them, and gives them back after a fire (proposal) |
| [Two masters, both in use](two-masters.md) | two masters, each with its own exit, one VPN address on both; the network stays up when one is down. Built (2.336.0), tried in the lab |
| [One address per machine](one-address.md) | every machine and device has one VPN address, on both masters and directly at a site; `NAME-boot` while a machine waits for its LUKS password. Built, proven in network namespaces |
| [A PC at home](pc-at-home.md) | Auto-connect through the site's gateway node on a desktop, and what the control node sends a phone |
| [A master at home](master-at-home.md) | a master behind a home router with one forwarded port: a public and a LAN endpoint, a changed address followed (step 1 built) |
| [The phone's VPN in Kiwi](phone-vpn.md) | Kiwi, the Android app, switches the VPN by network, takes what goes through it from the page, moves the Internet to the other master |
| [GDPR, GoBD and security rules](compliance.md) | what companies and public bodies need, what to check on a network and the original proposal |
| [A firewall of our own](firewall.md) | what each group, device and app may reach, inside and on the Internet, as one list of rules at the masters, the gateways and the machines (proposal) |
| [Several VPN groups per device](vpn-groups.md) | what a device's groups allow is added up, a block wins, a new device without a group reaches nothing. Built, proven in network namespaces |
| [LAN groups and VLANs](lans.md) | a subnet or VLAN at a site given what it may reach |
| [Autonomy and recovery](recovery.md) | what runs by itself when something breaks, and what is planned |
| [Emergency recovery by other people](emergency-recovery.md) | the emergency key and network backups, and the proposed sheets and recovery stick |
| [Open a backup](open-a-backup.md) | get a file or a folder from a backup server or its offsite copy after a machine is lost (proposal) |
| [Tor, Nostr and answers from the road](emergency-channel.md) | a way to the machines when the VPN is down, messages over Nostr, who may answer a question of the control node (proposal) |
| [Desktops and Kiwi Agent](clients.md) | desktops, laptops and pentest systems known and kept by the network. Built (2.329.0 to 2.336.0) |
| [Onion services](onion.md) | services over Tor, through a VPN by default on a node |
| [Install at other hosting providers](provider-install.md) | a server without a drive for the ISO: a start configuration, a proven SSH host key, the installer in RAM |
| [The starter stick](starter.md) | a network from a phone: one image, the rest in a browser |
| [Standing decisions](decisions.md) | what is decided, and where each is explained |
| [Machines that keep themselves current](engine.md) | how a change reaches a machine without a person applying it. Steps 1 and 2 built (2.335.0 to 2.342.0) |
| [Another VPN subnet or domain](renumber.md) | the new values written into the fleet file and the network set up anew, no live move (a proposal; the preview exists) |
| [Read commands in one grammar](read-commands.md) | `kiwi-server get <kind>` and `describe`, as kubectl has them, drawn from the commands that exist (a proposal, not built) |
| [Rotating the CA and the WireGuard keys](rotate-ca-vpn.md) | the network's CA and a master's WireGuard key replaced without cutting anyone off. Built (2.340.0), tried in the lab |
| [Rotating the machines' WireGuard keys](rotate-machine-keys.md) | each machine makes its own new key, and the old one works until the master heard the new one. Built, not tried on real machines yet |
| [Rotating the service secrets](rotate-seed.md) | a new seed: what follows it, what keeps its value, how desktops take their new keys |
| [Names are asked, not copied](names.md) | one zone made on the control node, with the masters and gateway nodes answering for the network |
| [A network without a master](no-master.md) | one machine at home first, a master later |
| [Data disks](disks.md) | data disks picked from what a machine reports, no RAID, how their keys are kept, the apps' data on them. Built, but for the apps' data |
| [Controllers](controllers.md) | several controllers managing one network: join, sync, rotation |
| [The synced folder is signed](signed-folder.md) | a network without a control node: what a controller takes from the synced folder, and who signed it. Built |
| [Local first](local-first.md) | the LAN cache, network installs |
| [A spare control node](control-twice.md) | a second machine with the control node's data, which a person makes the control node when the first one is lost. Built |
| [A standby master](standby.md) | the same master on a second machine, which takes over when the first is gone |
| [A local AI](ai.md) | the `ai` module: Unsloth Studio on a machine with a graphics card, or llama.cpp alone on one without |
| [Encrypted disks by default](encryption.md) | every operating system encrypted, and how each disk unlocks at boot |
| [Disk unlock](unlock.md) | network unlock (NBDE) and the other ways a disk unlocks at boot, Tang servers and openers, one picture for the page and the apps |
| [A security key opens the secret store](security-key.md) | a FIDO2 security key beside the network password (proposal) |
| [Unlock from Kiwi](unlock-kit.md) | the unlock kit: how a phone sends a waiting machine its LUKS password when the control node is the one that waits |
| [Self-unlock](self-unlock.md) | one restart without anyone: a machine's TPM unlocks its own disk once (built for servers) |
| [Ways in](ways-in.md) | every key and password a person may need, what it opens, and trying the recovery key before the day it is needed |
| [The control page, Kiwi Server and Kiwi as server management](ui.md) | the Machines table by site, a machine's story and states, one name per thing, speed, Kiwi Server on the shared kit |
| [Many machines, and apps that move](scale.md) | why not Ansible or one cluster, what 2.259 built, machines that report in, names by service, moving an app, warm standby and failover, site controllers |
| [Jobs on the control node: a queue](jobs.md) | jobs wait in an order with a priority and holds, what a restart of the control node does with them, Preview's own place. Decided, built in steps |
| [One truth, permissions and policy](authority.md) | what was wrong with how kiwi-server decided things by itself, and the rebuild: one writer of the network data, permissions that run out (unused since 2.294.0), one policy table per app, a diagnosis before a decision; no app with data moves by itself |
| [The basics twice](basics-twice.md) | DNS, DHCP and the default gateway on two machines of a site, with a virtual IP. Built (2.296.0, 2.301.0) |
| [The network back from a copy a machine keeps](restore-from-a-machine.md) | the control node is lost: a new machine fetches the network backup with an address and the recovery key |
| [A runbook](runbook.md) | admins decide beforehand what happens in which case; each machine agent acts on its own cases. Built: the lines checked and shown, an app that is down acted on by the machine |
| [Services for the public](public-services.md) | accounts, sign-up, landing page, status |
| [Two accounts apps](two-accounts.md) | staff on the VPN only, strangers in a second app of their own. Decided, being built |
| [A public website](website.md) | the front page from a pinned repository of pages |
| [The master's VPN server](wireguard-plain.md) | WireGuard peers in the network data. Built |
| [AmneziaWG as an option](amneziawg.md) | WireGuard that a network cannot recognise and block: what it takes on the master, phones, desktops (proposal) |
| [One look](look.md) | one look for Kiwi Server, the control page and Kiwi. Decided, brought to it place by place |
| [The security baseline of a server](debian-baseline.md) | kernel settings on every server, and the firewall and SSH guard on Debian, Armbian and Fedora CoreOS |
| [IPv6 in the network](ipv6.md) | one ULA prefix per network, an IPv4 and an IPv6 address per machine, masters reached over both, IPv6 to the Internet through the master. Proposal, not built |
| [Moving to another PC](handover.md) | one mechanism per kind of data, and a handover the control node knows of: leaving waits until everything is sent, arriving says who has not finished (proposal, not built) |
