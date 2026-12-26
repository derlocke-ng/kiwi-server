# A master at home behind a router (December 2026)

A master does not have to be rented. It can stand at home, or at an office, behind the line's router, which forwards one UDP
port to it. This page says how such a master is reached, from outside and from its own LAN, and what follows its address when
the line gets a new one. Backlog 476, 478, 479. Steps 1 and 2 are built (names are followed; two endpoints); step 3 is not built yet.

For the person it stays one thing to do: forward the WireGuard port (UDP 51820) on the router to the master. Everything else
is Kiwi's.

## The case

- Machines elsewhere (other sites, a phone on mobile data, a laptop on the road) dial the home's public address, or better a
  dynamic DNS name, and the forwarded port.
- Machines on the master's own LAN dial its LAN address. Many home routers do not send a packet for their own public address
  back into the LAN (no "hairpin NAT", also called NAT loopback): from inside, the public address leads nowhere.

This holds for any master: the second one in use (two-masters.md), the first one, or the only one.

Today a master has one endpoint, `vpn-server.wg_host`. A master at home whose endpoint is its LAN address is reached from its
own LAN only. Everyone else goes through the other master and the masters' link, and is cut off while that one is down. The
machine's row on the page says so ("Only through NAME") since 2.433.0.

## Two endpoints for a master at home

- `wg_host`: what the world dials. The home's public address, or a dynamic DNS name.
- `wg_port`: the port forwarded on the router (default 51820).
- New: the LAN endpoint, the master's own LAN address and port (fixed, or a DHCP reservation). Nothing to set for it: the
  control node takes the address from the master's own report (its `lan` fact) and the port from `wg_port`.

A master at a hosting provider has only the first two, as today. Nothing changes for it.

**Which one a machine takes.** Every issued config (machines, desktops, phones) names the public endpoint, as today. The control
node signs a site file for every machine (`engine/site/peers`, one-address.md). For the machines of the master's own site it
names the master's LAN endpoint too, as the line `@master VPN-ADDRESS LAN-ADDRESS:PORT` (near.py `masters_here`). "The master's site" is what the control node works out from where a machine reports
(sites, `machtable.stands`); a LAN is never trusted by its address.

- A node with the mesh app dials the LAN endpoint while the master answers there, also with direct connections off. After two
  misses it takes the public endpoint, and tries the LAN endpoint again after a minute, twice as long each time, up to a quarter
  of an hour. A try never costs the tunnel that works: the address it went to before is kept, also across a restart of the
  watch and while the master's name cannot be looked up, and taken again after two misses; meanwhile the VPN goes through
  the other master. A try without an answer is no miss of the master. A tunnel that works at the LAN endpoint stays while
  the master answers there, also once the site file names it no more. An apply leaves the tunnel at the LAN endpoint
  (kiwi-modules `modules/mesh/mesh.sh.j2`, `lan_ends`, `lan_switch`, `lan_back`).
- The line goes when the machine or the master is at another site: the control node says `-` (no line) to a machine with
  direct connections off too, and a line it has not said for an hour counts no more.
- A desktop at home needs nothing of its own: every site has its gateway node, and at home a PC's VPN goes through it
  (pc-at-home.md), which dials the master at its LAN endpoint. A phone with Kiwi: in its own session (kiwi-app).
- The plain WireGuard app on a phone has no such switch. At home it needs a router that sends the public address back into
  the LAN, or the phone stays on the other master there.
- A guest network at home has the home's public address and no way into the LAN. It takes the public endpoint, so it works
  only where the router sends that address back in; otherwise it has the other master only.

## When the home's public address changes

Many home lines get a new address with every reconnect, on some lines every night.

**Who updates the name**, in this order:
1. The router. Most home routers have a dynamic DNS client.
2. The provider's own client on a machine at home, where the router has none.
3. A fixed public address, where the line has one: nothing has to follow.

The control node points a name only for the failover to a standby master (`ddns.py`, `secrets/ddns.url`, standby.md). For
a master at home it does not follow the line's address: not built, see below.

**What follows a name whose address changed** (step 1, read in the code; the fixes tested):

| Who | What it does | Where |
|---|---|---|
| Node, mesh app | looks the name up every minute, every 5 s while the master is silent, and moves its tunnel there | kiwi-modules `modules/mesh/mesh.sh.j2`, `follow` (lines 257-283) and its call (753-756) |
| Node, the stack's VPN client (`vpn-client`) | a timer looks the name up again; with another address the VPN client connects there | `roles/common/kiwi-stack`, `vpn_endpoint` and `vpn_endpoint_watch` (lines 1684-1719) |
| Desktop, machine agent | with every report: the name as the VPN gives it, for both masters. A master silent for a minute: its name is asked through the other master's connection, else at the DNS servers of the cards outside the VPN (not while the kill switch is armed). Its connection is made anew from the last profile, without the control node; the master that carries the Internet stays. An address it left is not taken again for ten minutes, unless the master never answered at the one it moved to: one wrong answer (a captive portal's) is undone with the next report | `lib/kiwiserver/clientagent.py`, `follow` (built: agent 59, 60) |
| The masters' link | sets the other master's endpoint by name when it starts, and looks it up again every 30 s while the link is down. While it is up, WireGuard follows a peer that sends from a new address (both keep the link alive every 25 s) | kiwi-modules `modules/vpn-server/masters.sh.j2`, `dial` (105-108) and the loop (211) |
| Linked networks (`wg-fed`) | the partner's endpoint is set once, when the VPN server starts. WireGuard follows a partner that sends from a new address, so one side may change; if both change, the link waits for the next start | kiwi-modules `modules/vpn-server/start.sh.j2`, line 357 |
| Phone, Kiwi | asks a master's name only when its tunnel starts from nothing; while the tunnel is up, the address of before | kiwi-app `vpn/Engine.kt`, `known` and `resolved` (63-64, 79, 228-238) |
| Phone, plain WireGuard app | resolves the name when the tunnel is switched on, and not again while it is up | wireguard-android `GoBackend.java`, `setStateInternal` |

**While the address is unknown** (the name's time to live plus up to a minute of lookup): with a second master at a hosting
provider, everything goes on through it. With the only master at home, everything outside is off the VPN for that time;
machines at the home site go on over the LAN endpoint.

**A desktop with the kill switch armed** sends every name into the VPN and shuts other resolvers out; the agent asks none outside
it then. With two masters the other one answers the name. With the only master moved, the kill switch looks the name up itself
(kiwi-killswitch 0.8.0): its network file names each master's `server`, the DNS name it is dialled by. Once no master has had a
session for 20 s, the kill switch asks for exactly that name by DNS over HTTPS, past the VPN, and opens the address it found for
WireGuard's own packets only. Its status says `network_master_found` ("NAME ADDRESS"), and the agent makes that master's
connection anew at that address, at once in the watch and with the next report. An answer that still has the address in use
finds nothing (the master is only down), and an address left is not taken again for ten minutes. Worst case about 3 minutes
(WireGuard gives a silent session up after that) plus the lookup.

## Unlock from outside and Allow once

- Unlock from outside works through a master outside the home, which accepts the boot system's tunnel (unlock-kit.md). With
  every master at home there is none: after a power cut the masters wait for their own LUKS password. What is left: a Tang
  server at home on the LAN (the control node or the gateway, the default), a person at the console, or a TPM.
- Allow once by phone lets an admin's phone allow the home's new address at a master. With the master behind that same new
  address, the phone reaches it only after the name points there, so this helps only with a master outside the home.

## What the first run and Add ask (step 3)

For a master: **Where does it stand?** At a hosting provider (as today), or at home behind a router. For "at home":
1. Its LAN address, fixed or a DHCP reservation.
2. How the world reaches the home: a dynamic DNS name (updated by the router or the provider's client; Kiwi does not, see "Not built"), or
   a fixed public address.
3. The forwarded UDP port (default 51820). The masters' link (51823) needs a forward only where neither master is reachable;
   linked networks need 51822.
4. A check of the forward from outside, by the other master or once by the control node. The result is shown; nothing is
   refused. A master behind a missing forward is named as today ("Only through NAME").

On a router that Kiwi manages (OpenWrt) the router's setup sets the forward.

## What does not work

- **No public IPv4 of the home's own** (CGNAT, DS-Lite): no forward is possible. IPv6 with a pinhole on the router can work for
  devices with IPv6 (ipv6.md). Otherwise the master belongs at a hosting provider.
- **Routers that do not send the public address back into the LAN:** machines inside take the LAN endpoint. The plain WireGuard
  app and a guest network cannot.
- **The only master at home:** while the line is down or its address changes, everything outside is cut off. After a power cut,
  unlock from outside and Allow once have no master to go through.
- **Public services** on a master at home need more forwards (80, 443) and show the home's address.
- **Daily reconnects** cost a short outage outside, unless a master outside carries the traffic meanwhile.

## Steps

1. Names are followed (backlog 478, 479): the machine agent, as above. The masters' link needed no change.
2. Two endpoints (built): the signed site file names the LAN endpoint for the master's own site, from the master's own report;
   the mesh app's two-miss switch and way back; validate's warning for a `wg_host` that is a LAN address says to set the public
   address or name and forward the port. A desktop needs nothing of its own: every site
   has its gateway node, and a PC at home goes through it (pc-at-home.md). The drill `tests/drills/master-at-home-netns.py`:
   outside dials the name, inside the LAN endpoint, the other master off, a silent LAN endpoint falls back to the public one, the
   home's address changes during the run, a machine with direct connections off drops the line when the master leaves its site; kiwi-modules `tests/netns/lan-endpoint.sh` for the switch alone.
3. What a person sees: the first run's and Add's questions, the check of the forward, the rows on Settings and on the
   machine's page.

## Not built: the control node updates the name of a master at home

Built with step 2 and taken out again before its release (26 Dec 2026), because a wrong public record is worse than a
stale one, and it was not proven end to end. The router or the provider's own client keeps the name, as above. What it did:
the other master's report named the address the home master's link came from (`masters_from`, from `wg show wg-masters`),
and once a minute the control node pointed the master's `wg_host` there when the name gave another address
(`ddns.learnt`, `Control.home_name_tick`). Why that is not enough, for a step of its own with a design:

- The address a link comes from is the line's outgoing address. Where the forward answers can be another one: a second
  line, an outgoing VPN, a carrier's NAT. A new record has to be checked at the forwarded port before it is set.
- WireGuard shows the endpoint of now beside the time of the last handshake; the two need not belong together. Only an
  endpoint that a handshake came from counts.
- `secrets/ddns.url` is one update address for the whole network, and many providers' addresses name one record. Each master
  needs its own, and the one for the failover must never change another master's record.
- A failed update, the times between two, and a restart of the control node need their rules.

