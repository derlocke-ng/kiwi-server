# Building blocks

Components, automation and access control.
[Example setups](examples.md) shows how the parts come together.

## The parts

| Building block | What it is | Built on | When it is gone |
|---|---|---|---|
| master | the only machine reachable from the Internet, usually a rented server; everything connects to it | the VPN server (plain WireGuard, or wg-easy where `wg_easy` is on), Pi-hole, optionally a VPN client to a VPN provider (gluetun), Tor | devices have no VPN and nothing reaches the nodes from outside; the nodes keep running and keep their data; the network keeps its VPN state, so a master installed anew knows every device |
| node | a machine that runs apps and keeps their data, in an office, a data centre or at home | WireGuard to the master (the `mesh` app), nginx with a certificate from the network's own CA, one container stack per machine (`kiwi-stack`) | its apps stop; installed anew, it restores its data from its backups |
| control node | a node that runs kiwi-server and serves the control page | the `control` app; the network data kept encrypted with age | the machines keep running, but nobody can change the network until it is restored from a network backup and the recovery key, or a controller (a computer that manages the network) takes over |
| gateway node | a node that is the DNS server (which also blocks ads) and the default gateway of its LAN | the `gateway` preset: Pi-hole, routing through the VPN | everything on the site's LAN that uses it as DNS server and default gateway loses names and the Internet until it is back |
| backup server | a node with a big disk that keeps the other machines' backups | the `backup-server` app; restic over HTTPS; the `backup` app on each other machine | backups stop and `kiwi-server status` says they are late; the data on the machines is untouched |
| Tang server | a Tang instance on a node that unlocks other machines' encrypted disks at boot (network unlock, NBDE) | Tang (the `tang` app), Clevis, LUKS | a disk bound only to it waits at its next start until someone types its LUKS password, which the network keeps |
| device | a phone, tablet, laptop or router on the VPN | a WireGuard config: carried by Kiwi on a phone, as a QR code for the WireGuard app, or through `kiwi-server connect` | a lost device stays on the VPN until you remove it; then its WireGuard key no longer works |
| group | a VPN subnet on the master, and what devices in it may reach (its access rules) | `vpn-server.groups`; the master's firewall; the node's nginx | a device outside every group reaches everything |
| linked network | another Kiwi network that shares chosen services with yours | a WireGuard tunnel between the masters on UDP 51822, DNS forwarded between the Pi-holes | its shared services cannot be reached; a network that uses it as its exit has no Internet |
| onion service | one service with a `.onion` address for people outside the VPN | Tor (the `onion` app) in the VPN client's network namespace | the onion address does not answer; a machine installed anew keeps the same address |

## Automation

| What | How | When |
|---|---|---|
| OS updates | Zincati on CoreOS, staged deployments on uCore, unattended-upgrades on Debian ([Machines](machines.md#updates)) | fetched all the time; the reboot happens in the machine's maintenance window |
| App updates | `kiwi-stack update` by a timer; on a machine with the `backup` app a backup first (when it fails, nothing is updated) | every week |
| Backups | each machine with the `backup` app sends its data to its backup servers, encrypted with restic | every night; a failed run is tried again an hour later, then at most every eight hours |
| Network backup | the fleet file and the secret store, encrypted, as one file, sent to the machines in `backup.hosts`; each keeps the newest ten | after every render or build, when `backup.hosts` names machines |
| Network unlock (NBDE): disks at boot | a disk asks its Tang servers at boot and unlocks when enough of them answer (*Required responses*); for a rented master the control node brings its Tang server | at every boot |
| Reboot of a master | the control node powers it off and on at its hosting provider, when the runbook in `recovery` allows it | after the minutes the fleet file sets; not twice in an hour unless it answered in between, at most three times a day |
| Warm standby: an app kept ready on a second machine | its data is copied there as its replica; a person makes the switchover to it while its machine runs, nothing lost, or starts it there from the replica when its machine is dead ([Backups](backups-reference.md#warm-standby-for-an-app)) | every minute |
| A master in RAM | `kiwi-server watch` applies its role and its VPN state again | after every boot, while a control node or a timer on your controller watches |
| A machine installed anew | it finds itself in its backups at its first set-up and restores every app | once, before it backs up again |
| A gateway node's routing | checked and put back | twice a minute |

## Access control

| Who | Reaches | Enforced by |
|---|---|---|
| a device outside every group | everything on the VPN | nothing stops it |
| `devices` | everything, other devices, the admin services | the master's firewall |
| `family` | every app: the services of every node; no SSH, no admin services | the master's firewall, and each node's nginx for the admin services |
| `routers` | everything and other devices, no admin services | the master's firewall, and each node's nginx for the admin services |
| `guests`, as a new network has it | every node; no other devices, no admin services | the master's firewall, and each node's nginx for the admin services |
| `guests` given one service | that service's web address only | the master's firewall, and the node's nginx for its other names |
| `pentest` | nothing but the master, which answers the names | the master's firewall |
| a group given one port, such as `lychee:22` | that port | the master's firewall |
| a linked network | only what you share: a machine, a service or a port, never `all`; `from` (its Allowed IPs) limits which of its addresses may come | your master's firewall and the node's nginx |
| a stranger over Tor | one service through its `.onion` address; with `--client`, only people with a client authorization key | Tor's client authorization, and the node's nginx answering as that one service |
| anyone on the Internet | the master's open ports: WireGuard on UDP 51820 and SSH, plus what you add, such as a public hub on 80 and 443, the ports of a Tang port forward, a linked network's tunnel on UDP 51822 or the link between two masters on UDP 51823; nothing at home | the master's firewall; fail2ban for SSH and the public services |

Admin services are the network's controls: the control page, Portainer,
Pi-hole, the VPN server's admin page (wg-easy, where it runs), the backup server, the package
and image cache. A group opens them only with its admin switch, or when one is
named for it; a linked network only when one is named.
