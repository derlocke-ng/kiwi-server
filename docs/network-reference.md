# The network in detail

Everything, with the commands and settings. The short page for everyday use: [The network](network.md).

The machines and your devices share one VPN. It runs on WireGuard: every machine and every
device connects to the master, and the master passes the traffic on between them
(hub-and-spoke, not a mesh). A **device** is a phone, tablet, laptop or router that is on
the VPN with a WireGuard config only. Each machine and device is on the VPN once, with its
own WireGuard key and a **VPN address** in the network's **VPN subnet** (WireGuard calls each
of them a peer). The words are explained in [words.md](words.md).

## Joining the VPN

Run one command per machine or device.

```bash
kiwi-server device add fleet.yaml papaya                     # a fleet host: secrets/papaya.home.conf, picked up at the next render
kiwi-server device add fleet.yaml phone --group devices --qr   # a device: secrets/devices/phone.conf, and the QR code
kiwi-server device add fleet.yaml laptop --group devices --split   # only the mesh through the tunnel, its own internet otherwise
kiwi-server device add fleet.yaml fritzbox --group routers        # for a router — see routers.md
kiwi-server device add fleet.yaml papaya --reuse-peer          # the config of a client that exists, again
kiwi-server device groups fleet.yaml phone family staff   # its VPN groups; none: it reaches nothing
kiwi-server device list fleet.yaml                       # the devices: VPN groups, VPN address, split or full tunnel
```

- `--group` puts it into that group's VPN subnet (`vpn-server.groups`). `--group family,staff` puts it into
  both, with an address in the first one's subnet; `--group none` into none: it reaches nothing. Without `--group`,
  `device add` uses `family` or the first group without admin services, and refuses when there is none.
  The control page and Kiwi Server suggest an admin group such as `devices`
  until a device is in an admin group or outside all groups.
  By default, in your VPN subnet 10.X.0.0/16: 10.X.1.0/24 guests, 10.X.2.0/24 pentest,
  10.X.3.0/24 devices, 10.X.4.0/24 routers, 10.X.5.0/24 family. The master's
  firewall rules go by these.
- `--address` sets the VPN address by hand. Outside every group's subnet it needs `--group` (or `--group none`).
- A machine's name on the VPN is its host name in the fleet file.
- Nodes send everything through the VPN (full tunnel); `--split` is for devices that should
  reach the network but keep their own Internet connection (split tunnel). Such a config carries
  this network's VPN subnet and those of the linked networks, nothing else.
- A split-tunnel config still names the master as its DNS server. Imported as it is into
  NetworkManager, every name the laptop looks up goes there, its own LAN names included.
  `device add --split` prints the line that changes this:
  `nmcli connection modify laptop ipv4.dns-search ~home,~internal ipv4.never-default yes`
  (your domain and the linked networks' domains). After it, only those names go through the
  tunnel. `kiwi-server connect` does the same for the controller it runs on.
- The VPN carries IPv4 only. A full-tunnel config imported into NetworkManager by hand leaves IPv6
  on the line of the place the laptop is at, beside the VPN. This line refuses IPv6 to the Internet
  while the connection is up, and programs use IPv4 at once:
  `nmcli connection modify laptop ipv6.never-default yes ipv6.routing-rules "priority 32700 from ::/0 table 254 suppress_prefixlength 6, priority 32701 from ::/0 type unreachable"`
  A desktop of the network has the same from its machine agent. With `wg-quick`, IPv6 goes into the
  tunnel and is dropped there.
- `--public-key KEY` is for a device that made its own WireGuard key, such as a phone with Kiwi,
  the Android app. The master keeps only the public key, and the config has an empty
  `PrivateKey =` line that the device fills in. The running VPN server takes the key without a
  restart ([The phone's VPN](design/phone-vpn.md)). The control page and Kiwi Server show no QR
  code for such a device.

Routers connect to the VPN with `kiwi-server openwrt` or the steps in
[Routers](routers.md).

## The way to the Internet

Devices and nodes reach the Internet through the master.
From there they leave one of three ways:

- **The master's own connection** (the first-run setup's default): they come out at the
  master's public IP address. This is the simplest; there is nothing to sign up for.
- **Riseup**, a second VPN behind the master: they come out at a Riseup server.
  It is free and needs no account; Riseup is run by volunteers, so it is slower than a
  paid VPN provider. See [Riseup](#riseup).
- **A VPN provider**: they come out at the provider's servers, and the master's own
  address stays out of what they do. Every provider gluetun runs with WireGuard
  works: Mullvad, Proton VPN, NordVPN, Surfshark, AirVPN, Windscribe, IVPN and
  FastestVPN. Any other provider works through its WireGuard config.

The first-run setup (in Kiwi Server, on the control page or in the terminal) asks for it. Each
provider is asked only for the lines it needs from a WireGuard config made in your
account there:

| Provider | From its WireGuard config |
|---|---|
| Mullvad, Surfshark, IVPN, FastestVPN | PrivateKey, Address (only its IPv4 address) |
| Proton VPN, NordVPN | PrivateKey |
| AirVPN, Windscribe | PrivateKey, Address, PresharedKey |
| Another provider | PrivateKey, Address, the PublicKey and Endpoint (IP address and port, such as `185.65.135.1:51820`) of its [Peer] section, PresharedKey when it has one |

In the fleet file it is the master's `vpn-client` block:

```yaml
    master:
      vpn-client: { vpn_provider: protonvpn, wireguard_private_key: …, server_countries: Switzerland }
```

`server_countries`, `server_regions`, `server_cities` and `server_hostnames`
choose the provider's servers.

### Riseup

```yaml
    master:
      vpn-client: { vpn_provider: riseup }            # or: { vpn_provider: riseup, server_cities: amsterdam }
```

Riseup gives anyone a client certificate for its OpenVPN servers, with no account
and nothing to type. Whoever applies (a controller or the control node) fetches one
from riseup.net into the secret store (`secrets/riseup/<machine>.ovpn`, sealed with the
other secrets) and renews it when fewer than ten days are left of its five weeks (one that
lives shorter: in the last third of its life); the control node checks at startup and every six hours and
applies the machine whose certificate runs out, or was renewed after its last apply.
The runbook's `certificate-due` rule does not cover Riseup.
It picks the first of Riseup's servers that answers, in the city of `server_cities` when
one is given. A node without a master can use it as
its exit too (`vpn: false`). Without a `vpn-client` block the master is its
own exit. A linked network can be the exit too
([Exit through a linked network](#exit-through-a-linked-network)).

## DNS

DNS is one chain for the whole network:

- The machines and devices on the VPN ask the master's Pi-hole.
- A gateway node's Pi-hole serves its LAN and asks the master's Pi-hole. While
  the master does not answer (its tunnel or the master down), a small resolver in
  front of the node's Pi-hole (CoreDNS) asks Cloudflare instead, over TLS, so the
  Internet provider of the node's line does not read the names: the first lookup takes
  about two seconds, the ones after it are as fast as before. When the master answers
  again, it is asked again. `dns.fallback_dns` and `dns.fallback_tls_name` say
  which resolvers and which certificate name; an empty name asks them in plain
  text.
- By default the master's Pi-hole uses CoreDNS to ask the fallback resolvers
  over TLS. With a VPN client, Pi-hole asks its resolver first. The fallback
  queries also go through the exit, so lookups wait while the exit is down.
- Names under the network's domain go to the master and never leave it.
- Every machine carries the network's names in its hosts file plus a route into
  the VPN.

Every name of the network has one address: the machine's VPN address. Each
master and each site's gateway answer it, at home, at another site and on the
VPN ([design](design/one-address.md)). No name server answers a LAN address.
Machines with the `mesh` app at one site still talk across the switch: each is
the other's WireGuard peer at the LAN address it has now, with a static IP
address or with DHCP, and a machine's notes say whom it reaches directly. A
device at home without the VPN reaches `cloud.papaya.home` through its site's
gateway. A device with its tunnel on at home goes through a master.

A machine that waits at boot for its LUKS password has a name of its own:
`lime-boot.home`. While it waits, SSH at that name (port 22) reaches its boot
system through whichever master the VPN goes through, for the control node and
the admin groups only. `kiwi-server unlock` tries the machine's own LAN first and
then this name.

A public name (`status.example.org`, `cloud.example.org`) is never one of the
network's own: the Pi-holes and hosts files do not know it, so it resolves to
the master's public IP address at home and on the VPN as on the Internet. What is
public is reached the way strangers reach it, through the master; what the
network keeps for itself has a name under the network's domain. A service you
want both ways is better run as two: a public one and an internal one.

With a VPN client, the master uses Cloudflare over TLS by default
(`vpn-client.dot_providers`, with `google` as another option). What is blocked is what the Pi-hole's blocklist says. Until
2.269.0 the default was Quad9, which leaves out names it holds to be malicious: a
website was blocked that no blocklist of the network named.

Nothing about who asks is passed on: Cloudflare sends the websites' name servers no
client subnet (ECS). Google does, and through a VPN exit that is the exit's subnet,
which shows a VPN to a website you visit over your home line. A subnet of your own
choosing cannot be sent instead: the VPN client's forwarder drops it (tried on 20
November 2026). One leak test still shows the exit's subnet with Cloudflare: Akamai's
`whoami.ds.akahelp.net`, the one name Cloudflare makes an exception for.

Signed names (DNSSEC) are checked where the chain ends, by that resolver. A badly
signed name gets no address there, and so nowhere in the network.
Pi-hole's own check stays off: that resolver hands out answers, not the keys a
second check needs, and with the check on every public name failed (tried on a
node and on a master, 20 November 2026). A master with `upstream_dns` of its
own gets whatever those resolvers do.

### The time

Every Pi-hole of the network answers time questions (NTP, port 123) from its
machine's clock, which the machine's own time service keeps right; Pi-hole
never sets the clock itself. The machines at a site ask the Pi-hole on their
LAN first (two at most), the others on the VPN ask the master's, and the
public pool stays behind them, so a machine keeps its time when one of them
is unreachable. Anything else on the LAN can ask it too, and gets it with DHCP where
Pi-hole is the DHCP server. `dns.ntp: false` switches a Pi-hole's time server off.

The masters, and every other machine whose Pi-hole serves the time, are where the network's time comes from.
With chrony (Fedora CoreOS, uCore, a Debian that has it), they ask two public servers first that prove who they
are with NTS: PTB, Germany's national metrology institute, and Netnod. Where their port 4460 is closed, the
public pool keeps the clock. A Debian or Armbian machine there gets chrony in place of systemd-timesyncd,
which cannot do NTS.

A machine without a time service gets one with its first apply (systemd-timesyncd on Debian and Armbian). A managed
computer's is switched on when it is off; a computer of your own only says on *Devices* when its clock is not
synchronised, or so far off that its reports are refused.

### Certificates of the network's own CA

Every machine's services carry a certificate from the network's CA (`secrets/ca`,
`kiwiCA.pem` on your devices), good for 825 days. An apply issues a new one when
30 days or fewer are left. The control node checks at startup and every six hours.
It starts an apply for that certificate unless the runbook says `certificate-due`
with `do: tell` or the runbook cannot be read.

### App naming

An **app** is what runs on a machine: Nextcloud, Pi-hole, the VPN server, the pastebin.
By default an app's web address is named after its machine: the pastebin on quince is
`paste.quince.home`. With `names: service` an app that runs on one machine only is named
for itself:

```yaml
defaults:
  names: service        # paste.home, cloud.home, git.home (default: machine)
```

- The name stays when the app moves to another machine: links, bookmarks and the server
  address set in a program that connects to it do not change.
- `names:` can also stand on one machine, to try it there first.
- A name you set by hand in the app's own settings always counts.
- An app that runs on two machines keeps its machines' names on both.
- Two apps can never have one name: kiwi-server names both and stops.
- The backup server keeps its machine's name: the backups point at it. The control page is
  `control.home` at either setting.
- An access rule names an app with its machine at either setting: `paste.quince`.
- After changing it, apply the machine and the machines that answer for names
  (`kiwi-server apply … --changed`). The old name keeps opening for Nextcloud, Forgejo,
  Vaultwarden, the pastebin and Firefox Sync (it sends the browser on); for the other apps
  only the new name answers.

### Mullvad's SOCKS5 proxies

Every Mullvad server runs a SOCKS5 proxy, reachable through the master's
Mullvad exit. The master's Pi-hole answers for them as
`de-fra-wg-socks5-001.relays.mullvad.net` and `de-fra-001.mullvad.home`
(`dns.mullvad_socks`, on in the master preset). gluetun refuses these
private-range answers, so without the records the names would not resolve
reliably on the VPN. A timer on the machine refreshes them every 6 hours from the
[mullvad-socks5](https://github.com/derlocke-ng/mullvad-socks5) list, which
also has FoxyProxy imports that use these names.

## This controller on the VPN

```bash
kiwi-server connect ~/kiwi/fleet.yaml
```

puts the controller you sit at on your network's VPN. A **controller** is a computer that
may manage the network, with its own controller key. It is on the VPN as a device of its
own, named after the controller, and where NetworkManager runs it gets a VPN connection called
`kiwi-<name ending>` that:

- carries only your network: its machines and services, nothing else;
- asks your network's DNS only for names with your ending (`.home`), so the controller's
  other names and its Internet stay as they are;
- comes up automatically after a reboot.

Your browsers learn to trust the network's certificates (Chromium and its kin, each
Firefox profile, Flatpak browsers), without administrator rights. For every other program
the command prints one line to run with `sudo`. Kiwi Server has the same under
*Devices → This controller → Connect…*. *Disconnect* undoes it, as
`kiwi-server connect <fleet> --remove` does.

Run it on the controller itself, in its own graphical session: over SSH NetworkManager
refuses to add a connection.

Two controllers must not share one device: each would cut the other off. When a device of
this controller's name exists and the controller has no VPN connection yet, the command
stops and asks: `--reuse-peer` when it is this controller, `--name` for another one of the
same name.

## A machine's static IP address

A machine installed from install media gets its static IP address from the installer. A
board (Armbian) starts from a disk image and asks the router. `network.address` in the
fleet file, or *Static IP address* in the settings, reaches such a machine with the
next apply: the machine changes its own address, checks that the router is there and
that nobody else has the address, and takes back what it had when that fails. Where
the address cannot be changed after the install (CoreOS, uCore, Debian), the apply
says what the machine has and what the fleet file wants.

## Mesh app and VPN client

A node is on the VPN by its `mesh` app: the kernel's WireGuard, with a connection to
each master in use and direct ones to the machines at its site. Every preset has it.

By default `onion`, `tor`, `xmpp`, `downloader` and `btcpay` use the network of the
`vpn-client` app (gluetun), and an app with `through_vpn` leaves through it. A machine
with one of them runs `vpn-client` instead: one WireGuard key can have one end only. It
connects to one master at a time and has no direct tunnels to other nodes.
With `without_vpn: true`, `onion` and `tor` do not require the VPN client. The machine's
page says which app that is for, at *VPN address*.

To keep a machine on `vpn-client`, name it in the machine's `modules:` instead of `mesh`.
A `vpn-client` with a VPN provider's settings runs beside `mesh`: the exit of those apps.

## A machine at another site

A node need not stand at home: in an office or behind a third-party
router. It connects to the VPN like any node, through the master, and the others reach it
over the VPN. Machines with the `mesh` app that report from the same site reach each
other directly, through WireGuard at their LAN addresses; one at another site is never
taken for a neighbour.

A **site** is where machines stand. The control node works out a machine's site from where
it reports from: the router it sees. A site is called what most machines reporting from
there have as their site in the fleet file, and a machine carried to another site is listed
there, marked *moved here* ([decisions](design/decisions.md)). Give a machine at another
site that site's name in the fleet file, or *Site* in its settings:

```yaml
hosts:
  medlar:
    network: { dhcp: false, address: 192.168.178.20/24, gateway: 192.168.178.1, site: friend }
```

Without `site` every machine is at `home`. It matters when the other site's LAN has
the same numbers as the home's (two routers of one make give out the same addresses):
without it, home would send the machine's name to an address in its own LAN.

When a machine reports from another site than its fleet file says, the control node keeps
that site in the network's state (`.kiwi-state.json`, `reported`). Four things then go by
the site the machine reports from: Wake-on-LAN (a machine at that site sends the signal),
unlocking its disk over the LAN, the runbook's `site:` lines with the check whether a whole
site is unreachable, and the backup checks (a copy elsewhere, a backup over the LAN). The
machines' bundles are made again then: the resolver and the LAN addresses a machine uses, and its
disk's binding to a Tang server, take the new site within minutes. Where its old Tang servers no longer
answer, the binding takes it at the machine's next apply; until then the master
also forwards the Tang port its old binding names. The moving address, the cache and the
time servers keep going by the site in the fleet file. After a day, the machine's page
shows *Reports from office*, and *Take office* writes that site into its settings.

Nothing at home reaches a machine there before it is on the VPN, so its first setup
cannot come over SSH from home. Either a controller at its site does it (`apply … --ssh`),
or the machine joins the VPN automatically first (*Install over VPN* in its settings):

```yaml
hosts:
  medlar:
    install: { over_vpn: true }      # or "Install over VPN" in its settings
```

`kiwi-server build` then puts a one-time VPN key on each master in use (a WireGuard key and VPN
address of its own, not the machine's, the same on both) and puts its WireGuard config on the
install media. The machine dials the first master; with the key on both, the link between the
masters carries it to a control node behind the second.
The key is in a group that reaches nothing and has no Internet through the VPN, or else in
`kiwi-join`; with a control node and neither group, the control node makes `kiwi-join` first,
as for the first phone code. The install media wait until the masters have the rules of the
key's group, also of one changed a moment ago: they take them
within minutes without an apply, and the job says what it waits for. A computer that joined the
control node has the media made there, where the key gets an address that is free on the
masters. Made on a computer instead (one the control node does not know, or with
`--self-contained`), the media are made as before and it says so: its copy of the network may be
older than the control node's, so an address in use there may be given again, and where the
master has no group for it the key is in none and reaches everything on the VPN until the
machine is set up; the control page's Install media makes it there. The installed machine comes
onto the VPN with it at first boot; `kiwi-server next` (or the control node) finds it there and
sets it up over the VPN, by SSH: on the machine the tunnel lets in SSH and nothing else. As soon
as it answers at its own VPN address, the one-time tunnel is switched off on the machine, also
for its next start, and the one-time key is removed from every master. A master that does not
answer then keeps the key until its next apply or update, which takes it out; the setup says so.
Until then the install media carry that WireGuard key: keep them safe. Nothing more is opened on
the master than the VPN it has anyway.

An encrypted machine there is unlocked at boot by network unlock (NBDE, Network-bound disk encryption):
Clevis on the machine has bound its disk to Tang servers, and the disk opens when they
answer. The Tang server can stand at the machine's own site, or at home and be reached
through the master: the master only forwards the Tang port over the VPN (a Tang port
forward) and keeps no Tang keys, and it lets in only the addresses the network's machines
last connected from. kiwi-server sets that up automatically (`vpn-server.unlock_relay` and the
machine's `unlock.via`); apply the master once after the machine is on the VPN. A Tang
server at home is no help to it directly: its initramfs has no VPN yet. With two masters the
machine reaches its Tang server through either of them, as long as one response is enough
(*Required responses* 1). When several responses are required, machines with enough
space in their LUKS2 header can also use either master. Machines with the default
16 KiB header continue to use the first master. Each Tang server counts only once.

When a home gets a new address from its provider in a power cut, its machines wait at boot
without the VPN, and none of them is an address the master knows yet. Give the master the
home's dynamic DNS name (the one the router keeps up to date, such as a MyFRITZ address):
the VPN server's setting `relay_names` lets that name's current address through as well,
looked up every 30 seconds.

Without such a name, an admin allows the new address by hand. A machine whose boot system dials a master from
an address the master does not know is shown as **Waits for unlock: new address**, with that address beside the
one it had before. Compare it with the public IPv4 address of that site: open a page that shows your IP address
there, or ask somebody who is there. The router shows the same one, except behind a carrier NAT or DS-Lite. The
other machines of that site wait at the same address. Open **New address…**. In the **Allow once** row, press
**Allow…** and confirm **Allow once**. This opens only the unlock tunnel for up to 30 minutes. Then press
**Unlock disk**. The page lists up to three addresses. You can enter another if the machine is connecting from it now.

A stolen machine dials from a new address too. **Several addresses** means that its key is used in several places at
once: its disk may have been copied, so allow none that you cannot place. **Unknown address** means that a machine
of the same place is on the VPN from another address, and nothing can be allowed. That machine is named. If it
stands somewhere else, at a relative's for example, give it a site of its own (`network.site`); a rented machine never counts.
In the first three minutes after a power cut it is said from when on the address can be allowed. Only admins see
the addresses.

On the command line the control node does it where it answers. While it is one of the machines that wait, the
computer asks the masters itself:

```bash
kiwi-server unlock --addresses
kiwi-server unlock lime --allow-address 198.51.100.20
```

A Tang server on the master itself (`tang` on the master) works too, but then its Tang keys
lie on a rented server: whoever copies them there and also gets hold of the machine can
unlock its disk. kiwi-server does not suggest it; the Tang port forward is the way.

## Devices: an MTU of 1280

A device such as a phone or a laptop is on a different Internet connection every day:
mobile data, a hotel, another VPN around it. Many of those carry smaller packets than a
home line, and a packet that is too big vanishes without a word: pages open, uploads and
photo syncs hang. So the config `kiwi-server device add` (and *Add device* on the
control page) makes for a device says `MTU = 1280`, which fits everywhere. A machine of the
network keeps the master's `wg_mtu`: its path is fixed and measured.

```bash
kiwi-server device add fleet.yaml laptop --mtu 1340      # another size for this one
```

```bash
kiwi-server device add fleet.yaml phone --reuse-peer --qr  # a device made before 2.84.0: its config anew, with 1280
```

## Measuring the MTU

To find out what a path really carries, connect the node or device and
measure:

```bash
kiwi-server mtu fleet.yaml lime --ssh core@<address>          # a node
kiwi-server mtu fleet.yaml phone --ssh core@<master>        # a device from secrets/devices/
```

It sends don't-fragment pings through the tunnel and reports the largest size
that arrives whole. For a node it then measures the path outside the tunnel, to
the master's public IP address, and says how large the tunnel's MTU could be (the
path less 60 bytes over IPv4, 80 over IPv6). A larger MTU on the master reaches
every node, so measure each before raising it. In Kiwi Server or on the control
page, open the node's ⋮ menu and choose **Measure the MTU**.

- A device's path is small: change that device's own config and leave
  everyone else alone.
- A node's path is small: `wg_mtu` has to come down on it and its master;
  `--write` puts that in the fleet file.

A packet split on the way out and put together by the far end cannot be seen
from here.

## Access rules

The access rules set each group's access. A device on the VPN belongs to one group or several:
you choose the first when you add the device (`device add --group`, or *Group* on the control page), and
change them later under *VPN groups…* at the device.
A group is a VPN subnet on the master. Each group reaches what it is given, and nothing
else. A new network has five:

| Group | For | Reaches | Reach other devices | Admin services |
|---|---|---|---|---|
| `devices` | your own devices | everything | yes | yes |
| `family` | app users | every app | yes | no |
| `routers` | a router that brings a whole LAN | everything | yes | no |
| `guests` | visitors | every node | no | no |
| `pentest` | someone testing the network | Internet, DNS, ping and the master's Tor SOCKS proxy if enabled | no | no |

**Admin services** are the network's controls, and *every app* leaves them out: the
control page, Portainer, Pi-hole, the backup server,
the cache. Use *Admin services* for the group. On a node you can also
grant access to one admin service by name.
"Everything" without the switch is everything but those. A linked network opens an admin
service only when it is named. `kiwi-server access` lists the admin services of your
network.

### Several groups for a device

What a device's groups allow is added up. What one of them blocks stays blocked, whatever another one gives:

```bash
kiwi-server device groups ~/kiwi/fleet.yaml phone family staff       # in both
kiwi-server device groups ~/kiwi/fleet.yaml phone careful --add      # one more
kiwi-server device groups ~/kiwi/fleet.yaml phone none               # in none: it reaches nothing
kiwi-server access ~/kiwi/fleet.yaml careful --block papaya internet # what a group blocks
kiwi-server access ~/kiwi/fleet.yaml careful --block nothing         # no block
```

- `--block` takes the words a group can be given (below), and `internet`, `peers` and `admin`. `--internet no`,
  `--peers no` and `--admin no` are no blocks: another group of the device may give it.
- The names (DNS), a ping of the master and the answers to the control node stay open, whatever is blocked.
- The device's VPN address and config stay as they are. The groups are in the fleet file as
  `vpn-server.member_of: {phone: [family, staff]}`. A device without an entry is in the group whose subnet its
  address is in.
- Until all affected masters and nodes have applied the change, **Waits for Apply** on the page, in Kiwi Server and
  in `device list` tells you what access the old rules may still give or block. Apply on the machines listed at the device.
- Keep at least one group and one device that can open the admin services and the control page.
- Two groups that name different exits: the first one in the device's list counts.
- A linked network's rules for one of your groups (`from`) go by the group's subnet, not by `member_of`.

A new device in no group reaches nothing: the names and a ping of the master, no more. Its address is in a closed
subnet: 10.X.239.0/24, or the next free one below it. A VPN subnet of /20 or smaller has no room for it, so a new
device there needs a group. A device from before, in no group and without an entry, reaches everything, as it
did. *VPN groups…* shows which of the two it is. With `vpn-server.admin_from_mesh: false`,
the master blocks its admin pages for the devices that reach everything so.

### What a group is given

The master itself: a group with `all`, the master's name or its VPN address
needs *Admin services* for its web pages. You can also allow Pi-hole on its
own port, for example `gate:8081`. Every other group reaches only

- the names (DNS) and ping,
- Tor's SOCKS port (9050), when it may use the Internet through the VPN,
- XMPP (5222, 5223), when the master runs it and the group has `apps` or `nodes`,
- the admin services, with its admin switch,
- a port named for it, such as `gate:22` for a master called gate.

SSH on the master, too, is closed to a group that is not given it.

A phone's one-time VPN key is in a group of its own, `kiwi-join`, made when the first
phone code needs it ([phone-vpn.md](design/phone-vpn.md#the-one-time-vpn-key)), or the
install media of a machine installed over the VPN.

```bash
kiwi-server access ~/kiwi/fleet.yaml
```

That lists every group and every linked network with its access. To change
one, name it and what it gets:

```bash
kiwi-server access ~/kiwi/fleet.yaml guests cloud.papaya paperless.papaya
```

What a group or a linked network can be given:

- `all`: everything on the VPN, and what the linked networks open to this one
  (a group only).
- `nodes`: every node.
- `apps`: every app: the services (web addresses) of every node, and nothing else of
  them. No SSH, no other port, no admin services (a group only).
- `papaya`: one machine, all of it.
- `cloud.papaya`: one service, its web address only.
- `papaya:22`: one port of a machine.
- `kiwi2`: a linked network by its name: what it opens to this one (a group
  only). A group without `all` reaches nothing of a linked network otherwise.
- `nothing`.

`--add` and `--remove` change the list by single entries. `--new` makes a group
with the next free VPN subnet. For an existing group, `--new` changes its rules.
`--internet no` keeps a group off the Internet through
the VPN, `--peers no` away from other devices, `--admin yes` lets it open the
admin services.

A group's Internet is the Internet alone. It never includes the master's own containers and its host,
except for a group that reaches everything and has the admin services. On a master without an exit it does
not include private addresses either (its LAN, a hosting provider's internal services), except for a group
that reaches everything. With an exit, private addresses leave through its tunnel: Mullvad's proxies have such addresses.

```bash
kiwi-server access ~/kiwi/fleet.yaml editors --new papaya lychee:22
```

The change is in the fleet file (`vpn-server.groups`); the lines around it and
their comments stay. It reaches the machines with the next apply: the master
always, and a node when single services of it are named. The command says which.

When the network has a control node, `access` on your computer makes the change
there, as *Access rules* on its control page does. This also holds for a new group
and for the LAN groups below. Your computer's copy of the network data then takes the
change from the control node. When the control node does not answer, nothing is
changed and the command says why.

Two places enforce it. The master's firewall lets through what is given and
drops the rest. All services of a node share one address and port, so the node's
reverse proxy does the rest: it refuses a group the services it was not given,
and the admin services when it has not the switch.

Open **Access rules** on the control page or in Kiwi Server. Expand a machine to choose **Allowed**,
**Not allowed** or **Blocked** for each app. The same choices apply to **Reach other devices**,
**Internet egress** and **Admin services**. The default **Not allowed** leaves other groups free to allow it.
**Blocked** overrides every grant, including **Every app** and **All VPN**.

In **Ports, linked networks**, type `papaya:22 kiwi2` to allow both or `!papaya:22 !kiwi2` to block both.
You can mix the two forms. On the command line put the entries to block after `--block` without the exclamation marks.

To see that the rules hold, with one real device per group:

```bash
python3 tests/drills/access.py ~/kiwi/fleet.yaml sorbet
```

### A standby master as a second master in use

A standby master is the same master on a second machine: the same name on the
VPN, the same VPN server keys and the same VPN subnet. A second master in use is
a master of its own beside the first, with its own name and its own VPN server
keys, in the network's one VPN subnet: every machine and device has the same VPN
address on both ([design](design/two-masters.md), [one address](design/one-address.md)).
This lists the masters
in use and the standby masters, and then makes the standby master `crumble-b` a
second master in use:

```bash
kiwi-server masters ~/kiwi/fleet.yaml
kiwi-server masters ~/kiwi/fleet.yaml crumble-b --in-use
```

The second command moves `crumble-b` out of the `standby:` block of its master
into a machine of its own in the fleet file. It keeps the settings it ran with
as a standby master. Its own VPN address is the next free one after the first
master's (`vpn-server.server_ip`). It also gets a range of its own
(`master.mesh_subnet`): the next free /16 after the VPN subnet, or the one you give
with `--vpn-subnet 10.11.0.0/16`. Nothing has an address there. A phone with the
plain WireGuard app can tell two masters apart by range only, so through the second
master it reaches each machine at its place in that range, which the second master
translates. Its VPN server listens at its standby address (`vpn-server.wg_host`).
The VPN groups and each device's groups are the same on both masters; those in the first master's own block
move to the defaults, so both have them. It also starts with the first master's
key at a commercial VPN provider. Give it one of its own (`vpn-client`,
*WireGuard private key*): Mullvad, for one, asks for a separate key for each device
and names connectivity issues otherwise. `validate` and the preview say so until it
has one. An OpenVPN login has no such key.

`--dry-run` says all of that and what comes next, and changes nothing. On the control
page it is *Use as master…* in the ⋮ of the standby master, in Kiwi Server in the ⋮ of its
first master: the same preview, then one question. Not while the first master is away: the
standby master carries the VPN with that one's keys then, and in use it would make its own.

It refuses a machine that is no standby master, a standby master without an
address of its own, and a third master in use. The command then says what comes
next:

1. Apply the second master. Its VPN server makes keys of its own at the first
   start; the first master's keys are taken off it.
2. Apply the first master: now it knows the second one's key, for the link between the two.
3. Give every machine, desktop and device a place on its VPN, with the VPN address it has:
   `kiwi-server masters ~/kiwi/fleet.yaml crumble-b --places`. A machine gets a key of its
   own for the second master; a phone keeps its one key. In the apps: *Give addresses* on
   the second master's *Overview*, once it is applied.
4. Apply the nodes. Their `mesh` app connects them to both masters. A node with `vpn-client`
   reaches the first master only: see [Mesh app and VPN client](#mesh-app-and-vpn-client).
5. Scan each phone's QR code again: its config names both masters.

A machine that gets no answer from one of the two masters for five minutes, while that master
answers elsewhere, has the warning *NAME unreachable*, and Overview says so beside that master.
Its VPN goes through the other one meanwhile. The cause is often the router at that machine.

A second master whose `vpn-server.wg_host` is a LAN address (its standby address at home)
can be reached only from that LAN. A machine at another site has the warning *Only through
NAME* at once. It reaches that master through the other master, and is cut off while that
one is down. `validate` names the master. The fix is an address the Internet reaches, with
the UDP port forwarded to the master.

The two masters have a WireGuard link to each other. A machine or device that only one of them
hears is reached through the other one as well, over that link and by the same VPN groups:
nothing has to be set. The link uses UDP 51823 (`vpn-server.masters_port`), which has to be open at
one of the two at least. When a provider's firewall has it closed at both, the masters have the
warning *Master link down*; the VPN works as before, but a machine that reaches one master only
is then unreachable for everyone who goes through the other one.

The control node does the same with `POST /api/masters` (`{name, in_use: true}`, then `{name, places: true}`).
This is to try out: it has not run on real machines yet.

### Back to a standby master

The second master in use becomes the first one's standby master again:

```bash
kiwi-server masters ~/kiwi/fleet.yaml crumble-b --standby --dry-run
kiwi-server masters ~/kiwi/fleet.yaml crumble-b --standby
```

`--dry-run` says what the next step changes and what it waits for, and changes nothing. On the control page and in
Kiwi Server it is *Use as standby…* in the ⋮ of the second master, with the same preview. What goes with it in the end:

- **Its places.** The WireGuard configs it issued for machines, desktops and devices go, and its VPN server's
  own keys and range for phones. Every VPN address stays.
- **Phones.** A config that names both masters names the first one alone. The phone goes on through the
  first master with the config it has; its QR code can be scanned again when it suits.
- **Exits.** A VPN group with this master as its exit leaves through the first master.
- **Its settings.** What it has beside the first master's settings stays its own, for example its key at a
  commercial VPN provider, and the command names it. Its VPN server's settings are the first master's again.

The first master carries every machine and device the whole time, so this goes in steps. The second master stays
in use, with its own keys, until the last one. Each step is the same command again. With a control node the
first is yours, and it does the others itself as soon as nothing waits:

1. **New configs**, only for phones whose Internet goes, or went, through the second master: their config names
   the first master alone from now on. Scan their QR codes. A phone knows only the config it scanned, so
   the next step waits until each one shows that it uses the new one: for ten minutes the first master
   hears it and the second one does not. A phone that is off longer is named as waiting.
2. **The first master alone.** The link between the two masters goes from the first one. Apply it:
   `kiwi-server apply ~/kiwi/fleet.yaml crumble`. Both masters stay in use meanwhile.
3. **The change itself**, once the first master was applied and carries the network: the second one is its standby
   master in the network's data. Apply both and the nodes: `crumble-b` runs with its own keys until its
   apply gives it those of the first master, and is the nodes' way when `crumble` is gone. A device that is cut
   off or removed before that is taken off `crumble-b` too, or the command says that it was not.
4. **Its old keys** go out of the network's data after its apply.

Every step asks both masters who is connected, and waits while

- the first master does not answer,
- a machine or device is connected to the second master only,
- a phone may still use the config from before, or
- the second master does not answer, so nobody knows who still uses it.

`--anyway` passes the last three, for a second master that is lost. Nothing passes the first one, and before the
change itself the first master has to run its newest settings with its VPN server and its Pi-hole up. The page of the second
master says what is waited for.

Cut off at any point, the same command goes on from there. `--in-use` takes it back: the second master keeps the keys it
runs with until its apply gave it others. Then `--places` gives the phones their configs with both masters, and
the groups' exits are set again (`kiwi-server access`).

It refuses the first master, a master with a standby master of its own, one whose Tang server unlocks a
machine or a desktop (a standby master runs none: move it first), and a rotation of the masters' WireGuard keys that is
under way. The control node does the same with `POST /api/masters` (`{name, standby: true}`). It has not run on
real machines yet.

### Exit through one of two masters

A network can have two masters in use
([design](design/two-masters.md)). Then each group also says
which master is its devices' exit, the master they leave through to the Internet:

```bash
kiwi-server access ~/kiwi/fleet.yaml family --exit crumble
```

This writes `exit: crumble` into the group. Without it, a group leaves through
the network's first master, the one whose VPN subnet is the network's own
(`defaults.master.mesh_subnet`). Naming that master takes `exit` away again. A
name that is not a master in use is refused.

- A phone or another device of the group gets one config with that master
  first: its Internet goes through it. When you change the exit, kiwi-server
  rewrites the configs of the group's devices at once, without asking a master.
  Scan the device's QR code again. A phone does not move to the other master
  automatically.
- A desktop of the group (a person's computer with Kiwi Agent) makes its first
  connection to that master. When that master does not answer, its machine agent moves
  the desktop's Internet to the other master, and back when it answers again.
- Nodes keep their own way to the Internet.

With two masters, the groups belong in the fleet file's defaults, so both masters
have them. `kiwi-server access` writes them there, and
moves them there from the first master's own block. `kiwi-server validate` warns
when only one master has groups of its own. On the
control page and in Kiwi Server the choice is *Exit through* under each group in
Access rules; it is shown only when two masters are in use. This is to try out:
it has not run on real machines yet.

### LAN groups

At home, the network trusts the whole LAN: anything on it reaches every node
across the switch. A piece of the local network can be a group too, a **LAN group**: a guest
Wi-Fi, a camera network, a VLAN, anything with a subnet of its own. It is given things
in the same words as a VPN group:

```bash
kiwi-server access ~/kiwi/fleet.yaml iot --new --lan 192.168.20.0/24 cloud.papaya
```

It lands in the fleet file as `lan.groups` in the defaults. The master never
sees that traffic, so each node keeps the rules itself: its reverse proxy refuses
the names the group was not given, and its firewall (the nftables table
`kiwi_lan`, which `kiwi-stack` writes) the ports. A gateway node does the same for
what it routes from the local network into the VPN. DNS, DHCP and ping stay open
to everyone. A LAN group has the admin switch, but not the VPN group's
*Reach other devices* or "the Internet": the site's router decides those. Apply the
nodes after a change.

A LAN group's subnet is a piece of a site's LAN, or all of it. It may not overlap any
other range the network uses: a VPN group, the VPN subnet of each master and its range
for devices in no group, a linked network's VPN subnet and groups, a machine's Docker
subnet, Docker's default bridge (172.17.0.0/16) or podman's default network
(10.88.0.0/16). `access`, the control page and Kiwi
refuse such a subnet and say what it collides with ("172.17.5.0/24 overlaps Docker's
default bridge (172.17.0.0/16)"); `validate` warns about one that was there before. On the control page and in Kiwi Server, a new group that is given
a subnet is a LAN group. Plans for VLANs on the machines
themselves: [design/lans.md](design/lans.md).

## Onion services

An onion service gives one service of a machine an onion address that anyone opens
with Tor Browser, and it is reached only over Tor: no public name, no open port at
home, no address of yours in anyone's log. It is for people who are not on your VPN,
strangers included ([design](design/onion.md)).

```bash
kiwi-server onion ~/kiwi/fleet.yaml git.papaya
```

That makes `git.papaya` an onion service and prints its onion address
(`http://….onion`). Apply the machine, and the address works. Anyone who has it
gets in and meets the service's own login.

For named people only (client authorization: only an authorized client finds the
service):

```bash
kiwi-server onion ~/kiwi/fleet.yaml cloud.papaya --client anna
```

It prints a client authorization key. Anna opens the address in Tor Browser and types
the key when it asks. Without such a key the service cannot even be found.

- `kiwi-server onion <fleet>` lists the onion services with their addresses.
- `--show anna` prints anna's client authorization key again.
- `--remove --client anna` takes anna's key away; `--remove` alone takes the
  onion service away.

**A new address.** An address was given out too widely, or should change for another reason:

```bash
kiwi-server onion ~/kiwi/fleet.yaml git.medlar --new-address
```

or **New address** next to it on the control page and in Kiwi Server. The old address
stops answering with the machine's next apply; who should keep reaching the service
needs the new one. Its authorized clients and their keys stay.

### Which services

Not every service works at a `.onion` address: some send a visitor on to their
name on the VPN, which a stranger cannot reach, or refuse a login that comes
from another address than their own. So a module marks the services that were
tried through Tor, and `kiwi-server onion`, the control page and Kiwi Server offer
those:

| Works, tried through Tor | What was tried |
|---|---|
| Git (Forgejo) | the pages, their files, the login form, and a login by its API |
| BTCPay Server | the pages, their files, the login form, a payment |
| XMPP (ejabberd) | the page for new accounts, logins on port 5222 |
| Pastebin, the hub, the Nostr relay, the status page | the page and its files |
| Files (Nextcloud) | the page, its files, what Nextcloud's own apps are told, and the files opened with a login (WebDAV) |
| Photos (Immich) | the page, its files, what Immich's own app is told; its login answers there (no account was at hand to log in with) |
| Documents (Paperless) | the page, the login form and a login by its API (it is told its `.onion` address, or it would refuse a login sent from there) |

Not marked: the admin services (they are not for strangers); OpenCloud (its own app is
sent to the name on the VPN to log in); Passwords (Vaultwarden: the server tells
its own apps the name on the VPN, and it was not seen to work without it); Firefox
Sync (no page for people); Downloads (Transmission, JDownloader); and what was not
tried yet. `kiwi-server onion
<service>.<machine> --force` makes an onion service of one of those all the
same; an onion service that existed before stays, with a warning at each
render. `tests/drills/onion-sites.py` is the check: every onion service of a
network opened through Tor.

### https at the address

Tor encrypts the connection to your machine end to end, so `http://….onion` is not
plain text on the way. With `onion: { tls: true }` each onion service answers
`https://….onion` as well. The certificate is your network's CA's when the CA
may vouch for such a name; a CA limited to your network's names
(`tls.name_constraints`) may not, and then the certificate is the machine's
own. A stranger's browser warns in both cases: it knows neither. This is for
programs that insist on https.

By default Tor never leaves through your connection at home. The Tor process of
a node shares its VPN client's network namespace (the machine runs `vpn-client` instead of
`mesh` for it): what it sends goes to the master and
leaves there, through the master's VPN exit or, when it has none, from the
master's own public IP address. Your Internet provider at home sees the VPN to your master
and nothing else. Without a master, a commercial VPN (Mullvad, Proton, …) can be
the machine's exit instead.

A machine without any VPN can still run onion services when you choose it:
`onion: { without_vpn: true }`. Tor then leaves through the machine's own
connection, and your Internet provider can see that you use Tor; kiwi-server
says so whenever it sets one up.

The onion addresses and their keys come from the network's seed. They are known before
the machine is set up, and a machine installed anew keeps its addresses.

Mind: a service open to anyone is open to anyone. Keep its own registration off
unless strangers should have accounts.

## Linked networks

Each network keeps its own master, seed, CA, fleet file and VPN. You decide which services to share.
See the [link design](design/federation.md) for how the two masters connect.

Setup asks for **Network name** first. Leave **Name ending** blank to use a short form of the name followed by `.internal`.
For example, *Blue Hill* gives `blue-hill.internal`. With no name, you get `home`. A domain you enter always wins.
`.internal` is reserved for private networks. `.home`, `.corp` and `.mail` are not given out today.

Kiwi gives your network a permanent outside name when you first link it or save a link file.
Kiwi uses up to 20 letters, digits and hyphens from the name, then a hyphen and four random characters.
For example, a network called Berg might get `berg-k7mq`.
Kiwi spells accents and umlauts in ASCII. Without a name, it uses the first part of the domain.
Your control node saves this name in `defaults.outside_name`. Without a control node, your computer saves it.
Your controllers and network backup keep it. Changing the network name, domain or folder leaves it alone.
An already linked network keeps its `our_name` in `federation.yaml` for further links too.

### Link two networks

If you manage both networks, run these commands. Replace `berg-k7mq` with the name the first command shows.

```bash
kiwi-server link ~/kiwi/fleet.yaml ~/kiwi2/fleet.yaml
kiwi-server access ~/kiwi/fleet.yaml berg-k7mq cloud.papaya
kiwi-server preview ~/kiwi/fleet.yaml && kiwi-server apply ~/kiwi/fleet.yaml
```

With two admins, exchange link files instead. Each admin saves a file and accepts the other admin's file.
On the control page, open **Linked networks** and choose **Save…** beside *Link file*.
The command line gets the same file from the control node.

```bash
kiwi-server link ~/kiwi/fleet.yaml --invite mine.card.yaml
kiwi-server link ~/kiwi/fleet.yaml --accept theirs.card.yaml
```

The file contains the master's address, public link key, VPN subnet, domain, groups, CA certificate and certificate requests.
It contains no secrets. Kiwi checks the link key to tell your own file from the other network's.
A restored backup has the same key, so you cannot link the copy to the original.
Kiwi also refuses to link two networks with different keys and the same outside name. This happens when one network's fleet file
was copied from the other's. On a controller of the network that has no links yet, delete the line `outside_name:` under `defaults:`
in `fleet.yaml` and run `kiwi-server control push FLEET`. Its next link file has a new name.
When you accept a link file, the command writes your reply beside it unless your link file is already there.

The masters connect over WireGuard on UDP port 51822. A new link shares nothing.
Use [Access rules](#access-rules) or edit `federation.yaml` beside the fleet file.
In this example, the other network's devices and one address can reach a service, a machine and an SSH port.

```yaml
berg-k7mq:
  share: [cloud.papaya, lychee, papaya:22]
  from: [devices, 10.10.0.3]
```

An empty `from` allows the entire linked network. Apply the changes on both sides.

### Matching names

Two networks can have the same name, folder, domain and VPN subnet.
Setup picks a random VPN subnet of the form `10.X.0.0/16`, with X from 10 to 250.
It avoids the home LAN and the VPN subnets on this controller. The advanced **VPN subnet** question shows the choice.
Each master translates a matching subnet to a free /16 and records it in `seen_as.mesh`.
Two partners of yours still need different VPN subnets from each other.
Only the VPN subnets cross the link, so the LANs behind them can overlap.

If the domains match, a new link uses the partner's outside name under your own domain.
If both use `home`, your `papaya.home` stays yours. You reach the other network's machine as `papaya.berg-k7mq.home`.
Kiwi records `berg-k7mq.home` in `seen_as.domain`. Existing links keep their names.
Your master's Pi-hole sends these queries to its DNS proxy (`<prefix>-fed-dns`).
The proxy asks the other network for `papaya.home` and gives you the translated address.
The partner's web server answers under the name you use. Keep the original names in `share` and `from`.
Several linked networks can have your domain. All of them call your machine by the same name, and each one's devices get the certificate
that their own CA signed. The machine's web server picks it by the address that network's connections come from.
An app named by service (`names: service`) is `cloud.berg-k7mq.home` there. The other network's CA signs that name too
when your network shares something on that machine with it. This needs 2.458.0 on both sides and a control node in each network:
the files of a new link carry only the names of the machines.

### A linked network's certificates on your devices

**Matching domains.** Your own CA signs the names your devices use for the partner's machines.
For example, it can sign `papaya.berg-k7mq.home` even if it can sign only names under `home`.
Your devices have nothing to import. Kiwi withholds the partner's CA because it could sign your own names.

Since 2.226.0, linking both fleets on one computer signs these certificates in both directions.
If a machine has no certificate yet, apply it first and run the link command again.
Apply the machines after signing so their web servers show the new certificates.

Since 2.227.0, admins can exchange certificate requests in their link files.
When you accept a file, **Return to** shows the reply once. Choose **Download** or **Copy** and send it back.
On the command line, `--accept` writes `<you>.signed-for-<partner>.yaml` beside the link file.
The other admin accepts that file with `kiwi-server link THEIR-FLEET --accept FILE` and applies the machines.
If a machine had no certificate, exchange fresh files after its first apply.

When both networks have a control node, the masters also exchange requests and certificates over the link.
You can skip sending the signed file back. The nodes renew certificates before expiry and follow a [CA rotation](design/rotate-ca-vpn.md).

**Different domains.** Each machine keeps its usual name. Each device that visits the other network imports its CA once.
Without it, the browser warns. Since 2.222.0, Kiwi saves the partner's CA in `federation.yaml` under `ca`.
Kiwi offers it only when its rules limit it to the partner's private domain or names below it.
It must exclude your domains and names above or below them. The control page explains why a CA is unavailable.

- On the control page, open **Linked networks** to check the fingerprint and download the CA certificate.
- In Kiwi Server, open **Linked networks** and choose **Save…** beside **CA certificate**.
- Run `kiwi-server connect` to import the offered certificates into this controller's browsers alongside your own CA.
- To save the certificate from the command line, run the following command.

```bash
kiwi-server link ~/kiwi/fleet.yaml --ca berg-k7mq > berg.pem
```

Links from before 2.222.0 may lack the CA. **CA certificate** tells you if the old file brought none.
Choose **Their link file…** and accept a new file under **Link a network**.

### End a link

On the control page or in Kiwi Server, open **Linked networks** and choose **End link…** from the network's **⋮** menu.
Kiwi tells you what will stop and asks for confirmation.
The command line asks the same question. Use `--dry-run` to preview the changes or `--yes` to skip the question.

```bash
kiwi-server link ~/kiwi/fleet.yaml --end berg-k7mq
```

It works for a link the other network never joined, too. The linked network leaves `federation.yaml` and the rules of the VPN groups, and
its certificates leave the secret store. **Apply** then takes it off the machines: the WireGuard peer, the firewall rules and the DNS
forwarding off the master, its CA and its route off the nodes. Other linked networks keep their addresses.

Before the master lets go of the peer, it tells the other network's master, which takes about a minute. The other network's *Linked
networks* then says that the link ended and offers **End link…**: nothing is removed there until its admin does that. A network that is
offline at that moment is not told; tell its admin. Networks without a control node do not show it.

Devices that imported the other network's CA certificate keep it until it is removed there. To link the two networks again, exchange link
files as before.

### Share files between two Nextclouds

When each network opens its Nextcloud to the other (`access NETWORK PARTNER cloud.NODE`, on both sides), a person of one
can share a file or folder with a person of the other: *Share*, then the person's federated cloud ID,
`NAME@cloud.NODE.DOMAIN`. The other person accepts it in their own Nextcloud and finds it in the folder *Shared*.

- The file stays on the owner's Nextcloud. Both sides change the same file, by the rights the owner gave.
- Nobody needs an account on the other Nextcloud, and neither side sees the other's people, address books or other files.
- The two servers talk to each other directly: apply both nodes after linking, so that each has the route to the other
  network and its CA certificate, and a site's gateway machine too, so that its DNS server knows the other network's names. Both networks need a control node, whose apply sets the nodes up to ask the masters for names.
- When both networks have the same domain, use the other network's outside name in the ID: `NAME@cloud.NODE.berg-k7mq.home`.
  Your own people give theirs with your outside name in the same way. Nextcloud's own settings page shows the ID without it.
- After an interruption of the link, Nextcloud looks after a share that did not answer once in ten minutes.
- End the shares before you end the link. After *End link* a shared folder stays in both people's lists: the owner keeps the files,
  the other person can no longer open them. Linking the two networks again brings the folder back within ten minutes.
- A Nextcloud keeps what it learned about another server for a day. When both networks have the same domain, update and apply
  both nodes before the first share.
- Nextcloud takes five new shares in 20 minutes from another server; the next one fails with *Failed to create share*.

### Another exit every day

A master whose VPN client uses a VPN provider such as Mullvad can reconnect every day; with
a list of countries or cities, the provider gives a random server of those each time:

```yaml
sorbet:
  master:
    vpn-client: { vpn_provider: mullvad, server_cities: "Zurich,Amsterdam,Vienna", reconnect: "07:00" }
```

At that time the VPN client restarts (`kiwi-stack vpn-restart`); what runs in its network
namespace follows it, and the tunnel is away for a few seconds.

### Exit through a linked network

One network can use a linked network as its exit to the Internet: a device of the first
comes out at the second's master. This is multihop: the traffic passes two masters before
it reaches the Internet.

```bash
kiwi-server link ~/kiwi/fleet.yaml ~/kiwi2/fleet.yaml --exit
```

The first network leaves through the second. The command writes `exit: true` for the
linked network into the first network's `federation.yaml` and `internet: true` into the
second's, which is what lets the first one out. Apply the second network's master, then
the first's.

- It rides the link that is there. The first master is not on the second network's VPN,
  and needs no VPN client and no second tunnel for it.
- The second network sees the first one's master, not which of its devices asks.
- The first network gets out to the Internet only: never to a private address of the
  second network. Its access there is still set by `share`.
- With the link down, the first network's devices have no Internet. They do not fall
  back to their master's own connection.
- A network has one such exit, and two networks cannot be each other's exit.

Only some groups of the VPN can use that exit, the others their own master:

```bash
kiwi-server link ~/kiwi/fleet.yaml ~/kiwi2/fleet.yaml --exit family,phones
```

This writes `exit: [family, phones]`. A device's exit follows its group: put it into one of
those groups to leave through the linked network, into another to leave through its own
master. The kill switch is per group: with the link down, those groups have no Internet, the
others are not touched. A group the VPN does not have stops the render of the master. The
control page and Kiwi Server have the same as a field beside the switch.
- The names a device asks for are still answered by its own master's Pi-hole, which
  asks its resolvers from the first master, not through the linked network.

`kiwi-server link … --no-exit` puts it back. `kiwi-server validate` says which exit
a network's devices use.
