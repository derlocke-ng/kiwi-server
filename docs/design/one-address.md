# One address per machine, and a name while it waits at boot (built December 2026)

![Two masters, a site with two machines that talk directly, and a laptop elsewhere: each machine has one address](../images/one-address.svg)

The owner, 19 December 2026: "all have the same IP if we want to, or lime is lime and limei is the
initramfs", and on 22 December: "every device has one IP ... that has to work". Backlog 240 and 237.
It keeps the network's own WireGuard, its masters and its keys.

Built in kiwi-modules (mesh 0.4.0, vpn-server 1.13.0, dns 1.5.0), kiwi-stack and kiwi-server, and
proven with the kernel's WireGuard in network namespaces ("Tried" below). Not tried on machines yet:
`tests/drills/one-address.py` is the drill for a test network. A network is set up anew for it; there
is no changeover from the addresses of before.

## What a machine and a device have

- **One VPN address**, in the network's one VPN subnet (10.8.0.0/16), on every master.
- **One name, one answer.** Every name server of the network answers a name with that address: each
  master and each site's gateway.

| Who asks for `lime` | Answer |
|---|---|
| A machine, a desktop or a phone, at the first master | 10.8.0.5 |
| A machine at the second master (10.8.0.2) | 10.8.0.5 |
| Anything at its site's gateway | 10.8.0.5 |
| A phone with the plain WireGuard app at the second master (10.9.0.2) | 10.9.0.5, which that master translates to 10.8.0.5 |

No name server answers a LAN address any more, and a machine has no second address on a second
master.

## Direct connections at one site

Machines that report from the same site are each other's WireGuard peers, at the LAN address each has
now, DHCP included (`lib/kiwiserver/near.py`; the mesh app's `kiwi-mesh-site`).

- **Who.** Both see the same router, or one is the other's router. Both run the mesh app and reported
  in the last 150 seconds. Never a master. Never a pair one of whose groups, VPN or LAN, is given less
  than the whole of the other machine, or may not reach other peers: the masters' rules would not see
  a direct connection.
- **How they learn it.** The control node's answer to a machine's report carries `near SUM AT
  SIGNATURE`, signed with the machine's key as the zone's line is. The machine fetches the piece,
  sealed with its key as its secrets are: each line holds the neighbour's WireGuard public key, the
  pair's pre-shared key (from the seed), its VPN address and its LAN address and port. A wrong LAN
  address does no harm: WireGuard answers nobody without the key.
- **The check.** A machine asks each neighbour every second at an address that exists on the direct
  connection only (`fe80::a08:5` for 10.8.0.5), with a packet as big as the tunnel carries. While it
  answers, its VPN address is routed directly. After two misses it goes through a master again, and
  back when it answers. Asked at its VPN address, a neighbour would answer through a master once both
  sides gave the direct connection up, and it never came back.
- **The rules.** A neighbour is a peer for its one address and nothing else, and comes from that
  address, its containers and the LAN behind a gateway too: a node's own rules (its proxy's, its
  firewall's) see what they saw through a master. Nothing with a source of the VPN is taken from
  another card; a machine without nftables, which cannot say that, gets no direct connections.
- When the mesh app's watch ends, however it ends, `kiwi-mesh-site` goes with it: there is never a
  direct route that nobody checks.

## One address through both masters

- Both masters' interfaces on a machine carry its one address. The VPN subnet is routed through the
  first master and, behind it, through the second. Each master itself is always reached through its
  own tunnel.
- **The route moves.** The watch asks each master every second. One that did not answer twice loses
  the route while the other answers, and has it back after three answers. With neither answering both
  routes stay. A master that stops on purpose stops answering first, so the machines have moved before
  it is gone.
- **A question is answered through the master it came through.** The other master has never seen the
  connection, and may not reach who asked. Each packet that comes in through a master marks its
  connection; what the machine and its containers send on it goes through that master while it
  answers. So a connection follows its peer to the other master with the first packet from there.
- **The masters keep no state for the VPN's own traffic.** What a group may reach is decided by the
  packet's source and destination. The one rule that asked for a known connection, a group's answers
  to the control node, also passes TCP without SYN: a transfer that was open through the other master
  goes on. Nothing can be opened by it.

## The second master's range for phones

WireGuard gives a range to one peer. A phone with the plain WireGuard app, a desktop's NetworkManager
and the kill switch's network file can tell two masters apart by range only. So a second master in use
keeps a range of its own (10.9.0.0/16), for them alone:

- It translates that range to the VPN subnet, each address at the same place (10.9.0.5 is 10.8.0.5).
- The device has its one address. To the machine it reaches through the second master it appears at
  its own place in that range (10.9.5.4), so that the answer comes back through that master. A
  machine's rules count that address as the device's group (the proxy's allow and deny lines name both
  ranges).
- The second master answers there itself (10.9.0.2), and its DNS gives a name the address of the range
  a question came in on. Its group rules are the first master's: they see the device's one address.
- A desktop has a WireGuard connection per master, each with its one address alone (`/32`): with the
  `/24` its master writes, both connections would have a route to its own group's range, and what goes
  there could leave through the second one, which does not carry it. A connection's master is where it
  asks for names (its first DNS server); the machine agent and its report go by that.
- Kiwi, which follows the masters itself, needs none of it: it gives the VPN subnet to the master in
  use, which takes the phone at its one address.

A device's WireGuard config with two masters has one address and two peers:

```ini
[Interface]
PrivateKey = (the device's own)
Address = 10.8.5.4/16
DNS = 10.8.0.1, 10.9.0.2
MTU = 1280

[Peer]
# gate, the first master: the VPN subnet (and the Internet, for a device that sends everything)
PublicKey = (gate's)
PresharedKey = (the device's on gate)
AllowedIPs = 10.8.0.0/16
PersistentKeepalive = 25
Endpoint = vpn.example.org:51820

[Peer]
# gate-b, the second master: its range for phones, which it translates to the VPN subnet
PublicKey = (gate-b's)
PresharedKey = (the device's on gate-b)
AllowedIPs = 10.9.0.0/16
PersistentKeepalive = 25
Endpoint = vpn-b.example.org:51820
```

`GET /api/devices/NAME` says the same in plain fields beside the config: `address`, `vpn_subnet`, `vpn_dns`
(below), and `masters`, the peers in the config's order, each with `name`, `public_key`, `endpoint`, `address` (the
master's own), `dns` (where the device asks it), `range` (what the config sends to it) and `translated`.

## One address for the DNS server

Every master answers names at 10.8.254.53 too, the same address on each: whoever asks there is answered by
the master its VPN goes through. Android ends every connection of a VPN when anything of it changes, the
name servers included (tried by the Kiwi app's session, Android 16, December 2026), so with one VPN address
the name server has to stay the same as well.

- The address lies in the last /20 of the VPN subnet, after the last boot name and before the linked networks'
  /24: no machine, device or group has a place there (`validate`).
- Each master has it on its own WireGuard interface; no master sends it on. It answers names and ping, for every
  group; the master's other ports are refused there.
- It has the records the master's own address answers with, also before the master's agent holds the zone.
- A site's gateway answers its LAN itself and has nothing to do with it. A machine reaches it as it reaches the
  VPN subnet.
- The plain WireGuard app's config keeps a DNS server per master: its peer for the second one carries another
  range. Desktops too.
- When a master's DNS server fails while its VPN goes on, nothing answers there until it is started again (its
  health check does that within minutes). With two name servers the other master's was asked meanwhile.

An app that carries the phone's VPN itself moves the VPN subnet to the other master's peer when its own
does not answer, and may move it back when the first one is there again. A machine answers through the
master it last heard the phone through. A phone that only receives says nothing there: WireGuard on it
drops what comes from the master it left, so it sends no ACK. So what a TCP connection sends while nothing
came back for a second or two goes through both masters (the mesh app, from 0.5.0), and the phone's ACK
sets the way. A UDP stream on which the phone never sends anything waits until it does.

## A name while it waits: NAME-boot

A machine that waits at boot for its LUKS password has a name: `lime-boot`.

- Its address is its own, on every master: the place in the last /20 of the VPN subnet that its tunnel's
  port has after 61000 (10.8.0.5 has port 61005 and `lime-boot` at 10.8.240.5). It is in the zone.
- No VPN group and no range of devices may lie in that /20 (`kiwi-server validate` refuses it, and a new
  group is given none there). The linked networks' addresses, the last /24, lie in it and stay: their
  connections come from there, and nothing is asked there.
- A master passes port 22 of that address to the tunnel the boot system dials already
  ([unlock-kit.md](unlock-kit.md)). Nothing changes on the machines or in their boot systems.
- It is refused while the machine does not wait, and for everyone but the control node and the admin
  groups. The gate stays: a master takes the tunnel only from the machine's own place. Only a person
  unlocks through it.
- SSH knows the boot system's host key under that name, so the boot system and the running machine
  are two hosts with two keys.
- No WireGuard in the boot system: its key would lie on the unencrypted boot partition, and it would
  be the machine's identity on the VPN.
- The page, the command line and Kiwi say the name, never a port.

In the unlock kit a machine has `boot` instead of `tunnels`:

```json
{"name": "lime", "addresses": ["lime.home", "192.168.1.20"], "port": 2222,
 "host_key": "ssh-ed25519 AAAA...", "password": "...", "ready": true, "dropbear": "2022.83", "pq": false,
 "boot": {"name": "lime-boot.home", "address": "10.8.240.5", "port": 22}}
```

`boot` is null for a machine no master carries a tunnel for. `addresses` and `port` stay: they are its
boot system on its own LAN, which needs no master and no VPN, and is tried first. `tunnels` is gone:
the boot address is the same through every master.

## A PC at home

The owner, 23 December 2026: "even on LAN they use the mesh address, but they connect over LAN directly", and that
this "should go over LAN, like the PC desktop version does with the kill switch or without it". Backlog 389, the PC's
half. A phone with the plain WireGuard app stays as it is.

**At home the site's gateway node is the other end of the PC's VPN** ([A PC at home](pc-at-home.md)), and each other node
there is one more WireGuard peer of the PC, at the node's LAN address and for its one VPN address, in the VPN connection the
PC has already. WireGuard gives a packet to the peer with the narrowest range: the node's `/32` goes to the node, the rest
to the gateway node, away from home to the masters. No address changes on the PC, so an open connection goes on.

- **The check of a node.** A peer first gets no address. Once it completed a WireGuard handshake, which only the node's
  key can, it gets the node's address, and a packet as big as the tunnel carries has to come back. While packets go to
  it and none comes back, the agent sends it three pings within half a second; without an answer to any its peer goes.
  It is tried again after 10 seconds, later after a pause that grows to 15 minutes.
- **The return path.** WireGuard on the PC drops what a node sends another way than the PC's. So a node answers a PC where
  it last heard it: a packet from the PC on `kiwi-mesh-site` sets the way, a packet through a master takes it back, and so
  does a minute in which nothing of the PC came to `kiwi-mesh-site`. The PC sends a ping through the master when it stops
  using a node's direct way.
- **Nothing behind it.** Such a node takes a PC for the PC's own `/32` alone, and what comes in on `kiwi-mesh-site` may go to
  the node's own VPN address alone. Without the firewall rule that says so the node has no direct connection at all.
- **Who, and the access rules.** The control node names a PC to a node, and the node to the PC, only when the masters'
  rules give the PC's VPN group all of that node, and the node's groups everything: the rule machines at one site have.
  The groups are those each master is set up with: the module's own where the network's file names none.
  A PC whose group is given one port, one web address or nothing gets no direct connection to that node and stays with
  the master, which enforces it. So does a rule nobody can read. The node decides, not the PC: a key it was not given
  gets no handshake.
- **The end.** Both are named only while the PC's last report names this site's gateway node as the other end of its VPN, and
  for 12 hours at most after it. A node asks the control node every minute. So when a group's rule narrows, a PC is removed or waits
  for its removal, or its Auto-connect is turned off, the node drops the peer with its
  next report, whatever the PC does: 65 seconds and the time that report takes, before its orders and its apply. While an
  apply of that node runs already, once it ended. A node that cannot reach the control node drops every PC after an hour.
  That is no worse than through a master: a master gets a cut key from the control node too, and one that cannot be
  reached keeps the key with no limit. `kiwi-server device cut` alone takes the key off the masters only, and says so.
- **Keys.** The pair's pre-shared key comes from the seed. The agent sets the peers, NetworkManager does not know them:
  the connection up again drops them, and everything goes through the master until the agent has set them again, about a
  second later. When the agent's watch ends, systemd takes the peers away.
- **The second master's range.** Names asked at the second master have addresses in it (10.9.0.5). While `lime` is
  direct, the PC translates a new connection to 10.9.0.5 to 10.8.0.5, so that it goes over the LAN too. It keeps the
  translation of an open one when it leaves; one opened elsewhere stays with the second master.
- **The kill switch** lets WireGuard's own packets out to the nodes in its file, on any LAN ([A PC at home](pc-at-home.md)).
- **Who may change it.** It belongs to Auto-connect; there is no second switch. On a managed PC the admin sets it, on
  unless turned off, and its person's own choice counts only with `tunnel_choice`, one permission with the tunnel. On any
  other PC the person's choice counts. kiwi-killswitch keeps it, as the tunnel's; the agent reads it from its status
  (`network_auto_connect`).
- **Packages.** The PC needs `wg` (wireguard-tools). Without it the masters stay the other end, and the agent says so
  once.

`tests/drills/pc-at-home.py` is the proof.

## Tried

`tests/netns/one-address.sh` and `one-address-master.sh` in kiwi-modules (22 December 2026): the
kernel's WireGuard in network namespaces. Every machine runs the mesh app's own script, each master
the VPN server's own start script and group rules. Two masters, three machines and a stranger at one
site behind a router, a machine elsewhere, phones with the plain app, 20 ms on each line to the
Internet.

| | Result |
|---|---|
| Two machines at one site | 0.4 to 0.7 ms directly, over 30 ms through a master; the masters forward nothing |
| A machine gets another LAN address during a transfer | the same connection, longest silence 0.1 s |
| The LAN stops passing the direct connection | the route is through a master after 1.8 to 2.0 s (at most 2.7 s); an open TCP connection goes on with its next retransmission, 3.4 s |
| It passes again | directly after 0.6 s, an open transfer too |
| A node's rule by VPN address, on the direct connection | refuses the one it names |
| A pair the control node names no more | through a master within 5 s |
| A stranger on the LAN with a neighbour's addresses and pre-shared key, another key | no handshake |
| A packet with a neighbour's VPN address as source, over the LAN without WireGuard | dropped |
| The first master goes away during a transfer | the route moves after 2.0 s, the connection goes on after 4.0 s |
| It comes back; the second goes away | the same connection, 0.1 s |
| A machine that reaches the second master only asks one that prefers the first | answered through the second |
| The open connection of a container and of a LAN client behind a gateway, while the direct connection or the first master goes away and comes back | the same connection, longest silence 3.4 s and 4.0 s |
| Both masters away | machines at one site still talk |
| The watch killed; the machine restarted; a torn neighbours file | through a master; direct again from the file; the whole lines count |
| A phone with the plain app | reaches a machine at 10.8.0.5 through the first master and at 10.9.0.5 through the second, also with the first gone |
| A group that reaches one machine, one port, nothing | the same through either master and at either range |
| `lime` asked at the second master | at 10.8.0.2: 10.8.0.5; at 10.9.0.2: 10.9.0.5 |
| `x-boot`, port 22 | the control node and an admin phone through either master; refused for another group, another machine, a machine that does not wait, another port |
| The control node reads from a machine in a group that reaches nothing while the first master goes away | the same connection, 0.3 s; without the TCP rule it stops |

`tests/drills/one-address-netns.py` (22 December 2026) is the same kernel with kiwi-server's side
real too: a made-up network whose machines and phone kiwi-server puts on both masters, whose files it
renders and whose neighbours it names from their reports.

| | Result |
|---|---|
| The first master goes away and comes back, four connections open | every address stays; through the second after 2.6 s; the connections go on, longest silence 3.9 s |
| A machine moves to another site, connections open to both sites | the same address and connections; 3.4 s of silence to the site it left, 0.3 s to the one it came to; direct there 1.2 s after its report |
| It moves back while the first master is away | the same connection, 3.4 s |
| A machine and a phone ask 10.8.254.53 all the while the first master goes away and comes back, the phone moved to the second master as Kiwi does it | the same answer at the same address, at most 3.0 s without one; the phone's open connection goes on, 3.5 s |
| The phone goes back to the first master while the second still answers | a connection on which it only receives goes on, 1.8 s of silence |
| A phone with the plain app moves from the Internet to a site | the same address and connection, once it sent its next packet (at the latest its keepalive after 25 s) |

A PC at home: `tests/drills/pc-at-home.py`, its results in [A PC at home](pc-at-home.md).

The first version of the check asked a neighbour at its normal address. Once both sides had given the
direct connection up, each answered through a master, and it never came back. The second had no IPv4
address on `kiwi-mesh-site`: what a container or a LAN client behind a gateway sent to a neighbour left
from the LAN card's address, which the neighbour's WireGuard refuses (found in review). And its check
was a small packet, which a LAN stretch that carries less than the tunnel needs still passes.
The third left the source address of a container and of a LAN client behind a gateway to the masquerade
rules of podman and the gateway app: the kernel drops a masqueraded connection when its way out becomes
another interface, so an open one stood still for good. The mesh app sets that address itself now, in a
rule before theirs.

## What gets worse

- **Encryption on the LAN.** Machines with fixed addresses talked without WireGuard at one site. A
  small board may be slower with it. Not measured on one yet.
- **A phone at home with its VPN on** got the LAN address of a machine with a fixed one. Now it goes
  through a master. A PC with the agent goes over the LAN (see A PC at home). A device without the VPN
  reaches a machine through its site's gateway, which reaches a neighbour directly.
- **A machine on the VPN client (gluetun) instead of the mesh app** has no direct connections. At one
  site it goes through the master, also with a fixed address. The presets have the mesh app; the client
  is there for the apps that need it (see Not built).
- **More peers and packets.** Ten machines at one site are nine more peers on each, and each machine
  sends one full-size packet a second to every neighbour and a small one to every master.
- **A machine that reaches only one of two masters** is answered there. A connection another machine
  opens to it through the other master goes over the link between the two ([two masters](two-masters.md)),
  one hop more. Without that link (UDP 51823 closed at both) it waits.
- **An open TCP connection** goes on with its next retransmission after the route moved: 3 to 4
  seconds, not at once.
- **The last /20 of the VPN subnet** is the boot names' range: no group and no device has a place there.
- **A second master before its agent holds the zone** answers every name with its one address, also to a
  phone that asks it in its own range.
- **A desktop** reaches the network through the second master at that master's range, as a phone with
  the plain app does. The kill switch's network file names a range per master.

## Not built

- The mesh app for the five apps that run in the VPN client's network (`onion`, `tor`, `xmpp`, `downloader`,
  `btcpay`) or leave through it (`through_vpn`). Beside the mesh app that client has the same WireGuard key, and the
  master's peer moves back and forth between the two. Their machine stays on the VPN client, and its page says so. Every
  other node has the mesh app from its preset, also in a network with one master.
- Kiwi's own move of the VPN subnet between the masters (kiwi-app), and a kill switch file in which
  two masters share a range (kiwi-killswitch).
- A phone at home over the LAN. The Kiwi app has to set the nodes as peers itself, as the PC's agent does; the plain
  WireGuard app cannot.
