# IPv6 in the network (proposal, 22 December 2026)

![Two masters reached over IPv4 or IPv6, a site and two devices elsewhere: each machine has one IPv4 and one IPv6 address](../images/ipv6.svg)

The owner, 22 December 2026: "we have surely to think about proper IPv6 implementation". Backlog 271.
Kiwi Server can write an IPv6 WireGuard endpoint for a master, for example `[2001:db8::1]:51820`.
Inside the VPN each peer still has an IPv4 address. The second address for each peer and IPv6
routing inside the VPN are proposals. The design builds on [one address per machine](one-address.md).

## Starting point on 22 December 2026

- **A peer has one IPv4 address.** The master's `wg0.conf` and every config it issues hold one
  (`lib/kiwiserver/wgplain.py:118,180`). The master's rules are `iptables` only
  (`modules/vpn-server/start.sh.j2`, `groups.rules.j2`).
- **What IPv6 does with "everything through the VPN" depends on the client:**

  | Client | IPv6 to the Internet |
  |---|---|
  | A desktop, the connection kiwi-server makes (`ipv6.method disabled`) | left on the place's own line, beside the tunnel, up to machine agent 41 (measured). Refused at once since, with kiwi-killswitch too (read) |
  | The same config brought up with `wg-quick` (`AllowedIPs` has `::/0`, no IPv6 address) | goes into the tunnel and the master drops it: a program waited 3.0 s before it took IPv4 (measured) |
  | A phone with Kiwi | does not leave beside a full tunnel (`Engine.kt:200-208`; read, not tried) |
  | A device at a site, without a VPN | follows the site's router, beside the VPN, while its IPv4 goes through the master (measured) |

- **A master does not answer over IPv6.** Its stack network has IPv6 off (`modules/networks.yml.j2:7`),
  and podman then hands a published port on for IPv4 only (measured). Machines and desktops ask for the
  master's IPv4 address only (`getent ahostsv4`).
- **Gates by address know IPv4 only**: the Tang port forward, the unlock tunnel, fail2ban's list of the
  network's own addresses.
- **A LAN group's rules are IPv4 rules.** A group that may open nothing on a machine reaches every port
  the machine listens on over IPv6 (measured, `roles/common/lib.sh:513-521`).

## The proposal

### 1. One prefix, one pair of addresses

- **The prefix.** A ULA /48, `fd` and 40 bits from the network's seed
  (HMAC-SHA256 of `kiwi ipv6 prefix`), written into the network's data when it is made, so a new seed
  does not renumber. Two networks get the same one with a chance of 1 in 2^40.
- **The pair.** A machine or device has `10.8.GROUP.NUMBER` and `PREFIX:GROUP::NUMBER`, the same digits:
  `10.8.3.14` and `fd44:30a0:dba7:3::14`. The network's data keeps group and number once. A group is
  `10.8.3.0/24` and `PREFIX:3::/64`. `lime-boot` ([one-address.md](one-address.md)) is `10.8.250.5`
  and `PREFIX:250::5`.
- **Both masters carry the pair**, as one-address.md says for IPv4: the same two addresses on both of
  a machine's WireGuard interfaces, each master's peer allows both.
- **Other /64s of the prefix:** `PREFIX:1001::/64` and on for the sites' LANs (5), and
  `PREFIX:ffff::/64` for the stack network on every machine, never routed, as `172.128.0.0/24` is.
- **Rules.** Every place that writes a rule takes the pair: the masters' rules, a machine's nginx
  `allow` and `deny` lines, the LAN table, fail2ban, the kill switch's file. A test fails when a rule
  names one family only, and the access drill runs once per family.

### 2. Names

Every name of the network answers A and AAAA, the same from both masters. A program takes the family it
has: on glibc the IPv6 one (measured); Android and Windows rank a ULA below IPv4 (RFC 6724's table,
from memory; not tried). Both lead to the same machine under the same rules. An app in a container
sees both records and has both families, because the stack network has both. A public name gets an
AAAA record with the master's public IPv6 address, once its ports answer there.

### 3. The Internet through the VPN

- **NAT66 at the exit.** IPv6 leaves from one address, as IPv4 does: the VPN provider's, or the
  master's own where it has no provider. Measured: an IPv6-only site sees the master's address, a
  laptop on a line with IPv4 only reaches it, and nothing leaves beside the tunnel, name lookups included.
- **An exit without IPv6 says so.** The master answers "no route": a program took IPv4 after 0.0 s
  (measured). It never leaves another way.
- **Devices.** A config holds both addresses and `AllowedIPs = 0.0.0.0/0, ::/0`. The connection
  kiwi-server makes on a desktop carries IPv6. kiwi-killswitch 0.4.4 filters both families already and
  takes IPv6 ranges in its file. It refuses a file in which two masters have the same range
  (`daemon/kiwi-killswitchd:838-842`), which one address per machine needs in either family.
- **Which family a program takes.** With a ULA as its source, glibc takes IPv4 for a site that has both
  (measured) and IPv6 where there is no IPv4. Other systems: not tried.

**An address of its own, as a choice** (decided 30 December 2026, not built). A device or a machine can
leave with a public IPv6 address of its own in place of the shared one. The shared address stays the default.

- **Where.** At a master that is the exit itself and whose hosting provider gives it a /64. Not at a
  commercial VPN provider's exit: there every customer leaves from the provider's addresses. The choice is
  shown only where it works.
- **How.** The address is `PUBLIC::GROUP:NUMBER`, from the /64 of the master the device goes out by, with
  the digits of its pair. It stands in the device's WireGuard config as a third address, and nothing translates
  it. A public address as the source also makes programs take IPv6 for a site that has both families, which
  a ULA does not (above). A translation at the exit would leave the device with the ULA.
- **Inside the network nothing changes.** Names answer the pair. Rules name the pair, and the master takes
  the public address only from the peer it belongs to.
- **From the Internet nothing gets in** until a rule opens a port of that device. Answers to what the
  device asked for come back.
- **Two masters.** The address changes with the exit, as the shared one does. Kiwi, a managed computer and a
  machine have both in their data. A plain WireGuard app has the one of its master.
- **The hosting provider.** Where the /64 is routed to the server, nothing more is needed. Where the
  provider's router asks for each address on the wire, the master answers for the addresses that are given
  out, one entry each (`ip -6 neigh add proxy`). Which of the two a provider does shows only at a real server.
- **The setting.** *Internet address*: *Shared* or *Own*, for a VPN group and for a single device. The ⓘ says
  that every site can then recognise the device.

### 4. Outside: the masters over both families

- A master has one public IPv6 address beside its IPv4 one, and its name (`wg_host`) has A and AAAA.
  A master whose hosting provider gives no IPv6 has no AAAA; everything inside stays as above.
- The stack network has IPv6, so podman hands the published ports on for both (measured). The machine's
  own firewall opens a port for both families already (`lib/kiwiserver/baseline.py:212`, firewalld
  in `roles/common/lib.sh:437-438`).
- Machines, desktops and Kiwi resolve the master's name themselves today. They take IPv6 where the
  place has it, and IPv4 when no handshake comes within 5 s. The plain WireGuard app takes what its
  system resolves.
- Gates by address take an IPv6 /64: a boot system has another address than the running machine, in
  the same /64 (measured).

| The place | Today | With the proposal |
|---|---|---|
| IPv4 only | works | works, and reaches IPv6 sites through the master (measured) |
| IPv4 and IPv6 | over IPv4 | over IPv6, IPv4 when no handshake comes |
| DS-Lite or CGNAT | over IPv4 through the carrier's NAT. The master sees the carrier's address, and a neighbour behind the same NAT gets through the Tang gate (measured) | over IPv6 from the site's own prefix; the neighbour is refused (measured) |
| IPv6 only with NAT64 (mobile lines) | a phone through the carrier's NAT64 (not tried); a server not at all (`roles/common/kiwi-stack:925`; read) | over IPv6 |
| IPv6 only without NAT64 | no connection (measured) | works, with IPv4 inside the tunnel (measured) |

### 5. Gateways and their LANs

- **The gateway advertises a /64 of the network's prefix** (SLAAC, its Pi-hole as the name server, a
  high router preference) and routes it through the masters without NAT. A device without a VPN has an
  address of the network: a laptop elsewhere reached it there (measured, with no rule in the way). The
  prefix never changes when the provider renumbers the line. From the VPN into a LAN nothing passes
  until an access rule names it.
- **The site's router.** A person switches its router advertisement off, as its DHCP server today. Until
  then the gateway's high preference takes the devices' IPv6, and what arrives from the router's
  prefix leaves from the gateway's address (both measured). The gateway reports every other router it
  hears.
- **A hostile advertisement.** Nobody signs one. A third machine that withdrew the gateway in the
  gateway's name took all of a device's IPv6, 10 of 10 (measured). Machines and managed desktops take
  advertisements from the MAC addresses of the site's gateways only: 10 of 10 through the gateway again,
  and the two other routers are listed (measured). Devices we do not manage need RA guard on the switch
  (RFC 6105).
- **LAN groups.** Devices on one wire hear the same advertisement, so IPv6 cannot tell two groups on it
  apart. A VLAN gets a /64 of its own. On a wire that groups share, the gateway advertises nothing and
  the LAN table refuses IPv6.
- No delegated prefix from the provider and no DHCPv6 (Android takes no address by it).

### 6. Linked networks, access rules and the rest

- **Linked networks.** The link carries each network's /48, never translated; a link between two equal
  prefixes is refused. The alias ranges (`seen_as`), NETMAP and the link's DNS (`fed-dns.py`) exist for
  two networks with the same 10.x range and go. A linked network's names answer AAAA only. An exit
  through a linked network carries both families from one address per side.
- **Access rules** are per group and per machine as now, in both families (1).
- **Hidden services** do not change: Tor hands a visitor on to the proxy inside the machine
  (`modules/onion/torrc.j2:11`), and Tor leaves through the VPN.
- **Game servers.** A public one answers at the master's addresses of both families, so a player on a
  DS-Lite line reaches it without the carrier's NAT. The wake rule has its `ip6tables` half already
  (`modules/games/sleep.sh.j2:34-47`).
- **TURN** runs in the master's own network and answers on its IPv6 address too. It refuses to relay
  into `fc00::/7` already (`modules/turn/turnserver.conf.j2:49`).
- **Unlock.** The boot system takes the family its place has; the Tang address and the tunnel use the
  master's name, never an IPv4 address.
- **MTU.** 1376 stays: 1376 + 80 = 1456 fits a PPPoE line over IPv6 (1492), 1376 + 60 = 1436 a DS-Lite
  line over IPv4 (1452). A device's 1280 is the least IPv6 works with. The MSS for IPv6 is the MTU less
  60 (computed, not measured).
- **Reports.** A machine reports whether its place has IPv6, its /64 there and the routers it hears.

## How it meets one address

- **Where IPv6 is the easier way.** Between linked networks: no clash, so no translation. At a place
  whose own LAN uses 10.8.x (not tried). For devices at a site without a VPN: with IPv4 they stand
  behind the gateway's address and nobody reaches them; with the site's /64 each has an address of the
  network.
- **Where it is not.** With two masters: WireGuard routes an address to one peer, whatever the family.
  The trial repeated one-address.md's results for two masters with `fd44:30a0:dba7::5`, and found one
  thing that holds for IPv4 too: a machine has to answer through the master a question came through. A phone that stayed
  on master B while the machine preferred A got no answer (measured), with the rule it did.
- **The plain WireGuard app.** Its config carries the network's ranges on the first master. With that
  master gone it reached nothing (measured) until its ranges moved to the second, which Kiwi does and
  the plain app cannot. The same in both families; one-address.md decides it.
- **What IPv4 stays for.** The IPv4 Internet, programs and devices without IPv6 (game clients, old
  devices), and places with IPv4 only. A machine keeps one IPv4 address, the twin of its IPv6 one.

## Tried

`tests/netns/ipv6.sh` (22 December 2026): the kernel's WireGuard in network namespaces, in a container
without a network. Two masters, a web server with an IPv4-only, an IPv6-only and a dual name, a laptop,
a phone on a line with IPv6 only, a site behind a carrier's NAT with a gateway, a device and a third
machine. The final script ran twice, with the same results. `tests/netns/ipv6-publish.sh`: podman 6.2.1
with netavark 2.1.0.

| | Result |
|---|---|
| The same pair on both masters' interfaces of a machine | works; `lime.home` has the same two answers at both masters |
| Today, IPv4 only in the tunnel, IPv6 left alone | `dual.test` and `v6.test` see the laptop's own address; 10 packets beside the tunnel |
| Today, `::/0` routed into a tunnel without IPv6 | `dual.test` over IPv4 after 3.0 s, `v6.test` no answer; curl 0.2 s |
| Both families in the tunnel | `v4.test`, `v6.test` and `dual.test` see the master; 0 packets beside the tunnel |
| An exit without IPv6 | `v6.test` refused after 0.0 s, `dual.test` over IPv4 after 0.0 s |
| A phone on a line with IPv6 only | the master by its IPv4 address: no connection; by its IPv6 address: connected, `v4.test` answers |
| Master A goes away, the phone's ranges stay on A | no answer |
| Its ranges moved to B | `lime.home` answers at the same addresses, IPv6 and IPv4 |
| A download from the IPv6 address while A goes away | the same connection goes on after 6.7 s |
| A is back, the machine prefers it, the phone stays on B | no answer; with answers through the master a question came through: answers |
| A site behind a carrier's NAT, the master over IPv4 | the master sees the carrier's address; a neighbour gets through the gate |
| The same over IPv6 | the master sees the site's prefix; the boot system gets through, the neighbour is refused |
| A device at a site today | IPv4 seen as the master, IPv6 as the site's own prefix |
| The gateway advertises with a high preference, the router still advertises | IPv6 seen as the master; the device sent from the router's prefix, the gateway passed it on from its own address |
| A third machine advertises with a high preference | 10 of 10 still through the gateway |
| It also withdraws the gateway in the gateway's name | 10 of 10 around the VPN, through the third machine |
| The device takes advertisements from the gateway's MAC address only | 10 of 10 through the gateway |
| Today, a LAN group that may open nothing on a machine | IPv4 closed, IPv6 open |
| A published port, stack network with IPv4 only | answers over IPv4, no answer over IPv6 |
| A published port, stack network with both | answers over both |

Not tried: real machines, a real DS-Lite line, Android, Windows, Apple systems, the VPN client
(gluetun) with IPv6, a VPN provider's IPv6, Pi-hole sending the advertisement (the trial used dnsmasq
2.93 directly), a home router's switch for its advertisement.

## What gets worse

- **Every rule exists twice.** A rule missing in one family is a hole, as the LAN table shows today.
  One source for both families, a test and a drill per family guard against it.
- **IPv6 to the Internet is second choice.** Behind NAT66 most programs take IPv4 where a site has
  both. IPv6-only sites work.
- **The gateway is the LAN's IPv6 router.** While it is down the LAN has no IPv6, as it has no IPv4.
- **A hostile advertisement** takes the IPv6 of every device we do not manage, unless the switch has RA
  guard. Today their IPv6 goes around the VPN in any case.
- **No tunnel MTU below 1280**, where IPv4 alone could go lower.
- **Up to twice the lines** in Pi-hole's query log.

## Not proposed

- **IPv6 only inside, NAT64 on the masters.** One address in the strict sense, but programs that use
  IPv4 addresses break, and Android runs no CLAT on a VPN (from memory, not checked).
- **A public IPv6 address for every device by default**: every site could tell the devices apart, and not
  every provider routes a prefix. It is a choice (3).
- **Services at home over the home's public prefix** (ROADMAP, "IPv6, end to end"): public services go
  through the master.
- **A second range for the plain app through master B**: a second address per device.
- **Direct connections between sites over IPv6.** Later, after one-address.md's step 2.

## Until it is built: IPv6 at a site with a gateway

A site's router that has IPv6 advertises itself on the LAN. The gateway carries IPv4 only, so IPv6
goes by the router, beside the VPN (measured, "A device at a site today"). Device by device:

| At the site | Its IPv6 today | Closed |
|---|---|---|
| A machine of the network, the gateway too | takes anybody's router advertisement: its own IPv6 leaves by that router, and any device on the LAN can be that router | kiwi-stack#130: a machine takes none |
| A desktop with kiwi-killswitch, `full` | 0.4.4 lets IPv6 out only through a router with the gateway's MAC address and refuses the rest at once (`daemon/kiwi-killswitchd:2355-2376`; read). Up to 0.4.3 everything on that card was let out (its changelog) | kiwi-killswitch 0.4.4 |
| A desktop with kiwi-killswitch, `network` | by the site's router; its IPv4 goes through the gateway. In this mode the Internet is the place's own line | no: the mode says so |
| A desktop with the network's connection and no kill switch, everything through the VPN | beside the tunnel, at every place that has IPv6, up to machine agent 41 (measured on NetworkManager) | the machine agent: two policy rules in the connection's own profile, the LAN's routes first, then no way. Refused after 0.00 s, gone with the connection, also after NetworkManager was restarted (`tests/drills/desktop-ipv6.py`) |
| A computer with a full-tunnel config imported into NetworkManager by hand | beside the tunnel, though the config names `::/0` (measured). With an IPv6 address in the file, as in step 1, it goes into the tunnel | by hand: the line in [Joining the VPN](../network-reference.md#joining-the-vpn) |
| A phone with everything through the VPN | routed into the tunnel, which carries none: nothing leaves beside it (read, not tried) | nothing to close |
| A phone or computer with only the network through the VPN | by the site's router; its IPv4 goes through the gateway | no |
| A device without a VPN | by the site's router, with the site's own prefix, while its IPv4 goes through the master (measured). The router's name server answers it too, past Pi-hole (not tried) | no: step 4 |

Until step 4 the site's router has to stop advertising IPv6, or the line has to have none. The
gateway's page says so while the gateway hears a router advertise: while it has a default route learnt from
an advertisement (`ipv6_beside` in `lib/kiwiserver/facts.py`). A gateway that takes none (the rule of
kiwi-stack#130, which nothing sets yet) has no such route, and the rule has to count who sends then:

| | Text |
|---|---|
| Title | IPv6 bypasses VPN |
| Line | The site's router advertises IPv6 |
| ⓘ | Devices without the VPN send IPv6 by the site's router, not through the gateway: switch off IPv6 router advertisement on that router. |

## Order

| Step | What is built | Size |
|---|---|---|
| 1. The pair | the prefix in the network's data, both addresses in every WireGuard config, both families routed and filtered on the masters, names with AAAA | L |
| 2. The Internet | NAT66 at the exit, "no route" where it has no IPv6, the stack network with IPv6, the desktop's connection, the devices' configs | M |
| 3. Outside | the masters' ports and names in both families, clients take the family that answers, gates by /64 | M |
| 3b. An address of its own | the third address in the configs, the master's answers for it, the setting, ports opened to it | M |
| 4. Gateways | the site's /64, the advertisement, the report of other routers, the filter on managed machines, the LAN table | M |
| 5. Linked networks | the link over IPv6, the translation deleted | M |

Each step is proven in namespaces first, then on the test network. There is no switch: a master without
a public IPv6 address has no AAAA record, an exit without IPv6 answers "no route", and a place without
IPv6 reaches the masters over IPv4.

## To decide

1. IPv4 stays inside, beside IPv6? Recommended: yes. Game clients, old devices and programs that use
   IPv4 addresses keep working.
2. Names answer A and AAAA? Recommended: both. Every program finds a family it has, and both lead to
   the same machine under the same rules.
3. IPv6 leaves from one address (NAT66)? Decided: yes as the default, an address of its own as a choice.
4. A gateway advertises a /64 of the network's prefix? Recommended: yes. It never changes with the
   provider's line, and devices without a VPN get an address of the network.
5. Linked networks over IPv6 only, the translation deleted? Recommended: yes. Two prefixes from two
   seeds do not clash, so the translation has nothing left to do.
6. Outside, IPv6 first where a place has it? Recommended: yes, IPv4 after 5 s. A DS-Lite site then comes
   from its own prefix, not from the carrier's shared address.
7. The site's router: the gateway reports it and a person switches its advertisement off? Recommended:
   yes. Nothing of ours changes a router's settings.

## Appendix: where IPv4 is assumed today

kiwi-server at `e79113e8`. `modules/` is kiwi-modules 0.219.0, `roles/common/` is kiwi-stack 0.9.86.
kiwi-killswitch at 0.4.4, Kiwi (the Android app, files by their package folder) at `5d3ad3c`.

| Where | What |
|---|---|
| **The VPN server** | |
| `modules/networks.yml.j2:7` | the stack network has IPv6 off; a published port is then handed on for IPv4 only |
| `modules/vpn-server/docker-compose.yml.j2:24,34,70` | the container's IPv4 address; `net.ipv4.ip_forward` only |
| `lib/kiwiserver/wgplain.py:27,118,166,180` | `AllowedIPs = 0.0.0.0/0, ::/0` in every config, with one IPv4 address in it and in `wg0.conf` |
| `lib/kiwiserver/wgplain.py:143-151` | the next free address is the next `10.8.0.x` |
| `modules/vpn-server/module.yaml:131-139,198-202` | the server's address, the VPN subnet and every group are IPv4 |
| `modules/vpn-server/start.sh.j2:14-340` | every rule is `iptables`; IPv4 routes (158, 163, 168); MSS less 40 (26) |
| `modules/vpn-server/groups.rules.j2:46-136` | the groups' rules by IPv4 subnet, loaded with `iptables-restore` |
| **Machines and devices** | |
| `modules/mesh/mesh.sh.j2:88,97,122,148,177` | a config's first address only; `ip -4`; a gateway's `AllowedIPs` adds `0.0.0.0/0` |
| `modules/mesh/mesh.sh.j2:67-71` | a master's DNS moved to the other one: an `ip` table |
| `modules/vpn-client/docker-compose.yml.j2:71,80`, `post-rules.txt.j2:8-53` | the VPN client: an IPv4 address, IPv4 forwarding, `iptables` only |
| `roles/common/kiwi-stack:915,925` | a master's name resolved with `getent ahostsv4` |
| `lib/kiwiserver/connect.py:66`, `join.py:184`, `clientagent.py:1153,1195,1209` | `ipv6.method disabled` on every connection kiwi-server makes |
| `lib/kiwiserver/clientagent.py:1114,1120,1123,1178,1180,1449` | `AllowedIPs = 0.0.0.0/0` under the kill switch; an endpoint cut at its first colon; `ahostsv4` |
| `lib/kiwiserver/router.py:84` | a router's full tunnel allows `0.0.0.0/0` only |
| `lib/kiwiserver/control.py:7625`, `machtable.py:586,709` | a split tunnel is known by a missing `0.0.0.0/0` |
| **kiwi-killswitch** | |
| `daemon/kiwi-killswitchd:2745,2799-2800,2953,3028-3029` | both families filtered already: `full` drops, refuses IPv6 its exit does not carry at once; `network` leaves the Internet open; DNS forced in both |
| `daemon/kiwi-killswitchd:2682-2700` | at a gateway, IPv6 only through a router with the gateway's MAC address |
| `daemon/kiwi-killswitchd:3466-3476`, `docs/network.md:221` | no IPv6 route while the connection has IPv6 off, "which is how kiwi-server makes it" |
| `daemon/kiwi-killswitchd:838-842` | two masters with the same range: the whole file is refused |
| `docs/limits.md:97` | IPv6 on a real network: not tested |
| **Kiwi, the Android app** | |
| `vpn/Engine.kt:164,205-209` | a master's name: IPv4 first; a family without an address is left alone unless everything goes through one master; MTU 1280 |
| `core/Lookup.kt:139,227` | its own questions ask for A only; it knows `fc00::/7` as inside |
| `core/Registry.kt:323`, `SessionViewModel.kt:3767` | the search of a LAN, and the phone's own address there, are IPv4 |
| **Names** | |
| `modules/dns/fleet.hosts.j2:5-10`, `lib/kiwiserver/zone.py:14` | one address per name; the zone has `A` rows only |
| `modules/dns/docker-compose.yml.j2:24,161-167,182` | IPv4 fallback resolvers; DHCP for IPv4, no router advertisement; an IPv4 address |
| `modules/reverse-proxy/nginx.conf.j2:279`, `modules/cache/apt-nginx.conf.j2:7`, `files-nginx.conf.j2:8` | `resolver … ipv6=off` |
| **The reverse proxy and certificates** | |
| `modules/reverse-proxy/nginx.conf.j2:98,119,284,385` | `listen 80` and `listen 443`: IPv4 only |
| `modules/reverse-proxy/nginx.conf.j2:292,436,503` | `allow` by the VPN's IPv4 subnets; the access rules' `allow` and `deny` lines likewise |
| `lib/kiwiserver/certs.py:169-173` | certificates name names, and take an address of either family: no change |
| `modules/reverse-proxy/acme.sh.j2:52` | Let's Encrypt over port 80: with an AAAA record it asks over IPv6 first (from memory) |
| **Tang and unlock** | |
| `modules/vpn-server/start.sh.j2:125,135`, `module.yaml:146` | the Tang gate: `ahostsv4`, IPv4 endpoints only; a port forward's target is an IPv4 address |
| `lib/kiwiserver/bootrelay.py:345,373,375` | the unlock tunnel's `from=` takes IPv4 only: a machine whose VPN comes over IPv6 is refused |
| `lib/kiwiserver/unlock.py:577,582` | the Tang URL has no brackets for an IPv6 address |
| `lib/kiwiserver/targets/coreos/install.py:72-76,200` | a fixed address is IPv4 (`ip=`, `[ipv4] method=manual`); IPv6 is `auto` |
| **fail2ban** | |
| `modules/fail2ban/own.sh.j2:9` | the network's own addresses: an endpoint cut at its first colon |
| `modules/fail2ban/ratelimit.sh.j2:5-7`, `kiwi.local.j2:13` | the SSH rate limit is `iptables` only; `ignoreip` has the VPN's IPv4 subnet |
| **Access rules, LAN groups, linked networks** | |
| `lib/kiwiserver/access.py:377,446` | a VLAN and a LAN group are private IPv4 |
| `roles/common/lib.sh:513-521` | the LAN table matches `ip saddr` only: IPv6 passes |
| `modules/gateway/gw.sh.j2:278-300` | what a LAN group reaches through the gateway: `iptables` |
| `lib/kiwiserver/federation.py:138,278`, `config.py:939` | a linked network's VPN subnet and its alias are IPv4; the ranges in use keep IPv4 only |
| `modules/vpn-server/start.sh.j2:218,223-294` | the link: a colon in an endpoint is taken for its port; rules and NETMAP are `iptables` |
| **Gateways** | |
| `modules/gateway/module.yaml:46`, `gw.sh.j2:43,58,254-343` | IPv4 forwarding only; the LAN card by the route to 8.8.8.8; endpoints by an IPv4 pattern; every rule `iptables` |
| `modules/gateway/gw.sh.j2:312` | the rule that keeps LAN devices inside the VPN is IPv4: their IPv6 follows the site's router |
| `modules/vip/module.yaml:33` | the virtual IP of two gateways is IPv4 |
| `roles/common/kiwi-stack:58,77`, `lib/kiwiserver/baseline.py:158-159,192` | a fixed address is IPv4; a machine takes router advertisements from anyone |
| **MTU** | |
| `roles/common/stack.yaml:22`, `lib/kiwimodules/modules.py:534`, `lib/kiwiserver/mtu.py:20,72` | 1376 and its sums for both families; at least 1280: no change |
| `modules/vpn-server/start.sh.j2:26`, `modules/vpn-client/post-rules.txt.j2:8` | MSS is the MTU less 40, IPv4's sum |
| **Reports, the control node, the hosting provider** | |
| `lib/kiwiserver/facts.py:51,57` | a machine's card and its site's router by IPv4 routes |
| `lib/kiwiserver/cli.py:11364,11373`, `starter.py:152,566,764` | the control page listens on `0.0.0.0`; the starter's own address is IPv4 |
| `lib/kiwiserver/netcup.py:283,298`, `ddns.py:11,56` | the hosting provider's API is read for IPv4 addresses; a dynamic name gets an IPv4 record |
| **Game servers, TURN, hidden services** | |
| `modules/games/sleep.sh.j2:34-47` | the wake rule has an `ip6tables` half; "the VPN is IPv4" |
| `modules/turn/turnserver.conf.j2:7,36-50`, `module.yaml:65` | `external_ip` is IPv4; `fc00::/7` is refused as a relay target already |
| `modules/onion/torrc.j2:11-21` | Tor to the proxy inside the machine: no change |
