# Example setups

This page shows what a Kiwi network can look like, from the smallest one to
two networks that share services. Each picture shows one idea, with the
machines in it and what each of them does. At the end, three tables list the
building blocks of a network, what runs by itself, and who can reach what.

The names are examples. Masters are named after fruit dishes (`sorbet`,
`crumble`), nodes after fruits (`papaya`, `lychee`, `lime`), and the names of
the network end in `.home`.

## How to read the pictures

The same shape means the same thing in every picture.

![Legend: a green box is a master, a white box a node, a rounded box a device; a grey area is a home LAN, a white area a hosting provider, a dashed outline the Internet, a dashed green outline a linked network; a green tube is a WireGuard tunnel, and the other line styles stand for the home LAN, traffic outside the VPN, a backup, a Tang request at boot, Tor and a request](images/setup-legend.svg)

## The smallest network

One rented server is the master: the only machine reachable from the
Internet. One machine at home is a node: it runs the apps (Nextcloud,
Vaultwarden …) and keeps your data. Every machine and every device opens a
WireGuard tunnel to the master, so together they form one private network, a
VPN. Nothing at home needs an open port. `kiwi-server init` makes this network:
it asks where the master runs, its public IP address, and what the machine at
home does ([Getting started](getting-started.md)).

![The smallest network: a phone and a laptop anywhere and the node papaya at home each open a WireGuard tunnel to the master sorbet at a hosting provider; papaya serves cloud.papaya.home and vault.papaya.home](images/setup-smallest.svg)

| Machine | Runs | For |
|---|---|---|
| `sorbet`, the master | the VPN server (wg-easy), Pi-hole as the DNS server, optionally a VPN client to a VPN provider such as Mullvad | connecting everything, answering every name under `.home`, the way out to the Internet |
| `papaya`, a node | the VPN client to the master, nginx as the reverse proxy, Nextcloud and Vaultwarden | your files and passwords, at `cloud.papaya.home` and `vault.papaya.home` |
| a phone | Kiwi, the Android app, which carries the phone's VPN (or the WireGuard app with a QR code), in the group `devices` | full tunnel: everything it sends goes through the VPN |
| a laptop | the VPN connection that `kiwi-server connect` sets up | split tunnel: only the network's names go through the VPN, the rest stays as it was |

By default the master runs only what passes traffic on: the VPN, the names,
the Tor proxy, and TLS passthrough (it passes an encrypted connection on to a
node by its name, without reading it). Then it keeps none of your data. It
holds what it needs to run: its WireGuard keys and the list of what is on its VPN, its
own passwords and its certificate. An app can run on the master too if you
want it there, such as the hub or XMPP. A network can have two masters, and a
standby master that takes over when the master is gone. A lost master is
installed anew from the fleet file. Multihop means that the master itself
sends its Internet traffic out through a VPN provider, so websites see the
provider's address and not the master's.

## A home with a gateway node

A small board in the home is the gateway node: the DNS server, which also
blocks ads, and the default gateway to the Internet for the whole LAN. A TV or
a guest's phone is on the network without installing anything, because the
router's DHCP hands out the board as their DNS server and default gateway
([Using your network](using.md)). A second node is the backup server: it keeps
the backups.

![A home with a gateway node: lime is the gateway node of the home LAN, papaya runs the apps, lychee keeps papaya's backups; each node has its own tunnel to the master sorbet](images/setup-home-gateway.svg)

| Machine | Runs | For |
|---|---|---|
| `sorbet`, the master | as above | as above |
| `lime`, a node with the `gateway` preset | Pi-hole, routing through its VPN client | ad blocking and names for the LAN, the LAN's traffic through the VPN |
| `papaya`, a node | Nextcloud, Immich, Paperless, Vaultwarden, the `backup` app | the apps and their data |
| `lychee`, a node | the `backup-server` app on a big disk | papaya's backups, every night, encrypted with restic |
| TV, phones, laptops at home | nothing extra | they use `lime` as DNS server and default gateway |

`lime` can be an Odroid or another arm64 board ([Boards](boards.md)). Its
Pi-hole asks the master's Pi-hole first and a public resolver only while the master
cannot be reached ([The network](network-reference.md#dns)). `papaya` can add to its
backups on `lychee` but not delete them, so a machine that is broken into
cannot destroy them ([Backups](backups-reference.md#pruning)).

## Two homes

Two houses share one master. Each house keeps the other's backups, so a house
that burns down loses its machines but not their data. Each house also runs
the Tang server for the other's encrypted disk. This is NBDE (Network-Bound
Disk Encryption): a machine whose disk is bound with Clevis to a Tang server
unlocks it at boot when the Tang server answers, with nobody at the keyboard.

![Two homes: papaya in the flat and lychee in the parents' house keep each other's backups; at boot each disk asks a public port of the master, which passes the request through the VPN to the Tang server in the other house](images/setup-two-homes.svg)

| Machine | Runs | For |
|---|---|---|
| `sorbet`, the master | the VPN server, and the Tang port forward (`vpn-server.unlock_relay`) for ports 7500 and 7501 | connecting both houses; passing a Tang request from a disk at boot into the VPN |
| `papaya`, a node in the flat | its apps, `backup-server`, `tang` with the Tang server `flat` | its data; lychee's backups; the Tang server for lychee's disk |
| `lychee`, a node in the parents' house | its apps, `backup-server`, `tang` with the Tang server `house` | its data; papaya's backups; the Tang server for papaya's disk |

At boot a disk has no VPN yet, so it asks the master's public IP address. The
master lets such a request through only from an address that a machine
last connected to the VPN from. The network keeps the disk's LUKS
password, so a Tang server that is gone means typing that password at the
console, not losing the disk ([Security](security-reference.md#nbde)). A
disk whose Tang servers are all on one other machine is a gap under
*Readiness* in *Recovery*: a second Tang server on another machine closes it.

## Access rules

Every device on the VPN belongs to a group, a VPN subnet on the master. The
access rules say what each group may reach, and a group reaches what it is
given and nothing else ([The network](network-reference.md#access-rules)). Two
places enforce it. The master's firewall drops what is not given. A node's
nginx refuses the names of services that a group was not given, because all
services of a node share one address and port.

![Access rules: the devices group reaches everything; the guests group reaches cloud.papaya.home only, papaya's nginx refuses vault.papaya.home and the master drops traffic to lychee; the contractor group reaches port 22 of lychee only](images/setup-access.svg)

| Group | Given | What happens |
|---|---|---|
| `devices`, the family's phones and laptops | `all` | they reach every machine, every service, other devices and the admin services |
| `guests`, a visitor's phone | `cloud.papaya` | the master lets port 443 of papaya through; papaya's nginx answers only `cloud.papaya.home` |
| `contractor`, a group of its own | `lychee:22` | the master lets port 22 of lychee through and drops everything else |

```bash
kiwi-server access ~/kiwi/fleet.yaml guests cloud.papaya
```

```bash
kiwi-server access ~/kiwi/fleet.yaml contractor --new lychee:22
```

On the control page this is "Access rules", with a tick per machine and
service.

## Two networks linked

Two networks can share chosen services. Each keeps its own fleet file, its
own secret store, its own certificate authority (CA), its own master and its
own VPN subnet. The two masters are joined by a WireGuard tunnel of their own.
One network can also use the other as its exit, its way out to the Internet:
its devices' Internet traffic then leaves at the other network's master
([The network](network-reference.md#linked-networks)).

![Two networks linked: the masters sorbet and crumble are joined by a WireGuard tunnel on UDP 51822; a friend's laptop in kiwi2 reaches cloud.papaya.home in kiwi; kiwi's phone uses crumble as its exit to the Internet](images/setup-federation.svg)

| Machine | Network | For |
|---|---|---|
| `sorbet`, a master | `kiwi`, names `.home` | lets `kiwi2` reach `cloud.papaya` and nothing else; sends its devices' Internet traffic to the linked network |
| `crumble`, a master | `kiwi2`, names `.internal` | is the exit of `kiwi`: lets it out to the Internet, never to a private address of `kiwi2` |
| `papaya`, a node | `kiwi` | `cloud.papaya.home` is shared, `vault.papaya.home` is not |
| `quince`, a node | `kiwi2` | not shared: `kiwi` does not reach it |

Each master's Pi-hole asks the other for the other network's names. `crumble`
sees `sorbet`'s address, not which device of `kiwi` asks. While the tunnel
between the masters is down, `kiwi`'s devices have no Internet: they do not
fall back to `sorbet`'s own connection.

```bash
kiwi-server federate ~/kiwi/fleet.yaml ~/kiwi2/fleet.yaml --exit
```

```bash
kiwi-server access ~/kiwi/fleet.yaml kiwi2 cloud.papaya
```

## A service for strangers

**From 2.96.0.** An onion service gives one service a Tor address that anyone
opens with Tor Browser. It is for people who are not on your VPN, strangers
included. It needs no public name and no open port at home. Tor traffic never
leaves through the Internet connection at home: the node's Tor shares its VPN
client's network namespace, so it goes through the tunnel and leaves at the
master.

![A service for strangers: papaya's Tor runs inside its WireGuard tunnel to sorbet and leaves there, through Mullvad or from sorbet's own address; a stranger's Tor Browser and papaya's Tor meet at a relay; Tor hands the connection to nginx on port 8043, which answers as cloud.papaya only](images/setup-hidden-service.svg)

| Machine | Runs | For |
|---|---|---|
| `papaya`, a node | the `onion` app (Tor) in its VPN client's network namespace, and one more nginx server on port 8043 that is not published | the service `cloud.papaya` under a `.onion` address |
| `sorbet`, the master | its exit, through Mullvad or its own public IP address | the place where papaya's Tor traffic reaches the Internet |
| a stranger | Tor Browser | opening the `.onion` address, and meeting the service's own login |

Your Internet provider at home sees WireGuard to the master and nothing else.
The onion address and its keys come from the network's seed, so a machine
installed anew keeps its address. With `--client` (client authorization), only
people who hold a client authorization key can even find the service.

```bash
kiwi-server onion ~/kiwi/fleet.yaml cloud.papaya --client anna
```

A service open to everyone is open to everyone: keep the app's own
registration off unless strangers should have accounts. Some apps put their
usual web address into the links they make, and such a link does not open for
a stranger.

## When something breaks

The control node is a node, here at home, that runs kiwi-server itself and
serves the control page ([The control node](control.md)). It runs a status
check of every machine every ten minutes and does what the runbook allows: the
rules in the fleet file for a machine that is unreachable. A rented master
that becomes unreachable is powered off and on at its hosting provider, and
its encrypted disk is unlocked through the Tang server at home. A machine
that is lost is installed anew by a person, and then restores its data from
its backups by itself.

![When something breaks: the control node papaya has the hosting provider reboot the master sorbet and brings it its Tang server; lychee is installed anew from a USB stick and restores its data from papaya's backups](images/setup-recovery.svg)

| Machine | Runs | For |
|---|---|---|
| `papaya`, the control node | the `control` app, `tang`, `backup-server` | status checks of every machine, rebooting the master, bringing it its Tang server, keeping lychee's backups |
| `sorbet`, the master | an encrypted disk with SSH in its initramfs | it waits at boot until the control node brings the Tang server |
| `lychee`, a node | its apps and the `backup` app | installed anew under the same name, it restores every app by itself |

```yaml
defaults:
  recovery:
    master: { after: 15, do: restart }   # minutes; tell or restart
```

The control node holds back after a reboot less than an hour ago, after
three reboots in a day, and when it cannot reach the hosting provider. Every
reboot is written to the audit log. What a person still does: start a machine
at home from its install media, restore an app to an earlier day, decide to
install a master anew, and keep the recovery key and a network backup away
from the machines. `kiwi-server recovery` says whether your network could be
restored today ([When something breaks](recovery.md)).

## Building blocks

| Building block | What it is | Built on | When it is gone |
|---|---|---|---|
| master | the only machine reachable from the Internet, usually a rented server; everything connects to it | the VPN server (wg-easy), Pi-hole, optionally a VPN client to a VPN provider (gluetun), Tor | devices have no VPN and nothing reaches the nodes from outside; the nodes keep running and keep their data; the network keeps its VPN state, so a master installed anew knows every device |
| node | a machine that runs apps and keeps their data, at home, at a friend's or in an office | the VPN client to the master, nginx with a certificate from the network's own CA, one container stack per machine (`kiwi-stack`) | its apps stop; installed anew, it restores its data from its backups |
| control node | a node that runs kiwi-server and serves the control page | the `control` app; the network data kept encrypted with age | the machines keep running, but nobody can change the network until it is restored from a network backup and the recovery key, or a controller (a computer that manages the network) takes over |
| gateway node | a node that is the DNS server (which also blocks ads) and the default gateway of its LAN | the `gateway` preset: Pi-hole, routing through the VPN client | everything on the LAN that uses it as DNS server and default gateway loses names and the Internet until it is back |
| backup server | a node with a big disk that keeps the other machines' backups | the `backup-server` app; restic over HTTPS; the `backup` app on each other machine | backups stop and `kiwi-server status` says they are late; the data on the machines is untouched |
| Tang server | a Tang instance on a node that unlocks other machines' encrypted disks at boot (NBDE) | Tang (the `tang` app), Clevis, LUKS | a disk bound only to it waits at its next start until someone types its LUKS password, which the network keeps |
| device | a phone, tablet, laptop or router on the VPN | a WireGuard config: carried by Kiwi on a phone, as a QR code for the WireGuard app, or through `kiwi-server connect` | a lost device stays on the VPN until you remove it; then its WireGuard key no longer works |
| group | a VPN subnet on the master, and what devices in it may reach (its access rules) | `vpn-server.groups`; the master's firewall; the node's nginx | a device outside every group reaches everything |
| linked network | another Kiwi network that shares chosen services with yours | a WireGuard tunnel between the masters on UDP 51822, DNS forwarded between the Pi-holes | its shared services cannot be reached; a network that uses it as its exit has no Internet |
| onion service, from 2.96.0 | one service with a `.onion` address for people outside the VPN | Tor (the `onion` app) in the VPN client's network namespace | the onion address does not answer; a machine installed anew keeps the same address |

## What runs by itself

| What | How | When |
|---|---|---|
| OS updates | Zincati on CoreOS, staged deployments on uCore, unattended-upgrades on Debian ([Machines](machines.md#updates)) | fetched all the time; the reboot happens in the machine's maintenance window |
| App updates | `kiwi-stack update` by a timer; on a machine with the `backup` app a backup first (when it fails, nothing is updated) | every week |
| Backups | each machine with the `backup` app sends its data to its backup servers, encrypted with restic | every night; a failed run is tried again an hour later, three more times |
| Network backup | the fleet file and the secret store, encrypted, as one file, sent to the machines in `backup.hosts`; each keeps the newest ten | after every render or build, when `backup.hosts` names machines |
| Unlocking disks at boot (NBDE) | a disk asks its Tang servers at boot and unlocks when one answers; for a rented master the control node brings its Tang server | at every boot |
| Reboot of a master | the control node powers it off and on at its hosting provider, when the runbook in `recovery` allows it | after the minutes the fleet file sets; not twice in an hour unless it answered in between, at most three times a day |
| Warm standby: an app kept ready on a second machine | its data is copied there as its replica; a person makes the switchover to it while its machine runs, nothing lost ([Backups](backups-reference.md#warm-standby-for-an-app)) | every minute |
| A master in RAM | `kiwi-server watch` applies its role and its VPN state again | after every boot, while a control node or a timer on your controller watches |
| A machine installed anew | it finds itself in its backups at its first set-up and restores every app | once, before it backs up again |
| A gateway node's routing | checked and put back | twice a minute |

## Who can reach what

| Who | Reaches | Enforced by |
|---|---|---|
| a device outside every group | everything on the VPN | nothing stops it |
| `devices` | everything, other devices, the admin services | the master's firewall |
| `family` (from 2.98.0) | every app: the services of every node; no SSH, no admin services | the master's firewall, and each node's nginx for the admin services |
| `routers` | everything and other devices, no admin services | the master's firewall, and each node's nginx for the admin services |
| `guests`, as a new network has it | every node; no other devices, no admin services | the master's firewall, and each node's nginx for the admin services |
| `guests` given one service | that service's web address only | the master's firewall, and the node's nginx for its other names |
| `pentest` | nothing but the master, which answers the names | the master's firewall |
| a group given one port, such as `lychee:22` | that port | the master's firewall |
| a linked network | only what you share: a machine, a service or a port, never `all`; `from` (its Allowed IPs) limits which of its addresses may come | your master's firewall and the node's nginx |
| a stranger over Tor, from 2.96.0 | one service through its `.onion` address; with `--client`, only people with a client authorization key | Tor's client authorization, and the node's nginx answering as that one service |
| anyone on the Internet | the master's open ports: WireGuard on UDP 51820 and SSH, plus what you add, such as a public hub on 80 and 443, the ports of a Tang port forward or a linked network's tunnel on UDP 51822; nothing at home | the master's firewall; fail2ban for SSH and the public services |

Admin services are the network's controls: the control page, Portainer,
Pi-hole, the VPN server's admin page (wg-easy), the backup server, the package
and image cache. A group opens them only with its admin switch, or when one is
named for it; a linked network only when one is named (from 2.98.0).
