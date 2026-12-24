# A PC at home: the site's node is the other end of its VPN (proposal, December 2026)

![Away: the PC talks to the masters](../images/pc-away.svg)
![At home: the PC talks to the site's node over the LAN](../images/pc-home.svg)
![The PC leaves, or the node fails: the masters are the other end again](../images/pc-fails.svg)

The owner, 24 December 2026: "the VPN stays on all the time", "the laptop talks to the node over WireGuard", "the IP would stay
the same and no translation would be needed". Backlog 389. Not built; tried with WireGuard in network namespaces.

## Today, with Auto-connect on a checked LAN

| Kill switch | The Internet | Nodes at home, other sites |
|---|---|---|
| full | through the node, unencrypted up to it | through a master, over the Internet and back |
| network | the LAN's way, through the node | the same |
| off | the same | through the node, which puts its own address in place of the PC's |

So only the Internet goes through the node. Where the node does carry the network, everybody sees the node, and a service that is
open to the PC's VPN group refuses it.

## The way

The PC's WireGuard interface and VPN address never change, only the peer behind them. At home the gateway node, at its LAN
address, is the peer for the whole VPN range, and with full tunnel for the Internet. The masters' peers carry nothing then. Nodes
that the PC's group is given whole are reached directly (#1146). The PC changes over once the node completed a handshake, which
only its key can, and answered a full-size ping. A Wi-Fi with the same name gets nothing.

**Home is where the node answers**, whichever machine is the LAN's router (the owner, 24 December 2026: "if you set the router
without the VPN tunneling ... does it connect to the node too?"). Today the agent takes a LAN for home only when its default
gateway is one of the network's gateways (`home_check` reads the default route), so with the router in charge a PC is never at
home. Instead: the control node names the site's nodes with their LAN addresses, and on a LAN with the site's subnet the agent
tries their handshake. **No LAN is trusted any more** (the owner, 24 December: "we are always using WireGuard ... so we don't
really need that trust for the LAN"): the node's key is the proof. The check of the default gateway (address, MAC address,
certificate) and the kill switch's trusted gateway have no part in it; with full tunnel nothing goes to the LAN but
WireGuard's packets, with split tunnel the Internet goes the LAN's way whoever its router is.

**1. The masters.** WireGuard takes an address from one peer only, so each master moves the PC's address to the node's peer.
- Just before it changes over, the PC hands each master a ticket through its own tunnel. The control node signed it: this PC, this
  site's gateway nodes, valid for one hour. The master checks it, answers and moves the address.
- A newer ticket for an address that is there already also counts through the node; the PC gets one with each report. So a node
  that was taken over cannot pull an address to itself, and keeps one that was there for an hour at most.
- At home the PC sends the masters nothing: their peers keep their endpoints and lose their ranges and their keepalive. A handshake of its own key means that it is elsewhere, and the master takes the
  address back within a second. A key rotation moves addresses the same way today.
- A master that restarted, one in RAM or a standby master knows no ticket: the PC's echo through the node fails, it goes back to
  its own tunnel and comes home again, in about 10 seconds. A master the node does not reach uses the link to the other one.

**2. The gateway node** has every PC of the network as a peer. It passes their packets on unchanged; today's translation has to
leave them out (in the trial it broke open Internet connections). It applies the PC's group with the masters' rules to all that
goes through it. The other nodes at home take the PC's address from the node's peer and answer on the LAN.

**3. A narrower group**, web pages only for example, goes through the node for everything: the node keeps to the ports, and each
node's web server to the names, by the PC's address.

**The rule** (the owner, 24 December 2026: "why not force everything through WireGuard?"):

| | The network | The Internet | Other devices on the LAN (a printer) |
|---|---|---|---|
| Full tunnel | WireGuard, at home to the nodes | WireGuard | closed, unless allowed one by one or as a whole |
| Split tunnel | WireGuard, at home to the nodes | the LAN's real router | open |
| A device without WireGuard | the node as its gateway, translated | the node as its gateway | open |

**DNS: every name is asked at the network's DNS through WireGuard, in full and in split tunnel** (blocklist, nothing for the
provider to read). Split tunnel is about traffic, never about names. The kill switch enforces it; in `full` nothing leaves past
WireGuard, at home either.

**4. Internet and names.** Full tunnel: to the node inside WireGuard, then out as the node sends the home; a group without
Internet has none here either. Split tunnel: the LAN's real router. Names: the site's DNS node first, then the masters.

**5. The node is silent.** The agent notices within 7 seconds (#1146), and the masters are the peers again. The node is usually the
LAN's router too, so the agent keeps a route to each master's public address through the real router at all times, not
only once the node is silent. The control node knows that router: it is the gateway node's own `network.gateway`. The kill
switch in `full` lets exactly these addresses out past the node. So a dead node costs the PC seconds, never the Internet;
devices without a VPN behind a dead gateway node have none until a second gateway node holds its address (the `vip` app).

**The LAN's own gateway** stays the one DHCP gave with full tunnel: it carries WireGuard's packets only. **With split tunnel the
Internet goes through the LAN's real router, also where DHCP names the node** (the owner, 24 December: "split tunnel should
usually use the router's gateway, the normal LAN ... if it uses the node's internet, it uses its DNS too. And then it's kind of
a full tunnel, not secured"). A gateway node sends its LAN out through the master, so a PC on split tunnel behind it would leave
at the master's exit, unencrypted up to the node, which is neither of the two. So the agent puts the router the control node
knows (the node's own `network.gateway`) in the
node's place on that card, for traffic alone. A dead node then costs a PC on split tunnel no Internet. Where the node is the
only way out (no router behind it), it stays the gateway, and the status says so.

**6. The kill switch** has to change this (its branch `nodes-as-peers` leaves out only peers with a single address):
- The masters' peers are those in the connection's profile, whatever they carry now. At home they carry nothing, and the branch
  would drop the rule for their servers: leaving in `full` would block.
- Every other peer is a node, also one with the whole range: no rule by its address, only WireGuard's own packets (below).
- The session that counts is the one of the peer with the range. The status names the node as the exit then.
- Home is found by the node's handshake, so in `full` on a LAN nobody checked exactly one thing has to get out: WireGuard's
  own packets to the site's nodes at their LAN addresses. By the interface's mark, not by address and port alone, so that no
  other program can send there (0.5.0 had such a rule by address; 0.6.0 took it away).
- The same mark lets WireGuard reach the masters' public addresses through the real router, at home too.

**The kill switch's file** (agreed with kiwi-killswitch 0.7.0, which releases it after the drill ran with its branch; older ones
ignore the fields). The agent writes in the version 2 network file, beside what is there:

| Field | What it says | What the kill switch does |
|---|---|---|
| `nodes`: `[{"name": "mango", "key": "WIREGUARD-PUBLIC-KEY", "endpoint": "10.79.0.30:51821"}]`, up to 256, private addresses only | the nodes of every site whose handshake the agent may try | in `full`, on any LAN, WireGuard's packets get out to exactly these addresses and ports, and only with the mark of a master's connection |
| `lan_allow`: `[{"name": "Printer", "address": "192.168.1.50"}]`, an address or a network, private only, up to 64; `"anywhere": true` lifts the limit to home | what a managed PC may reach on the LAN in `full` | opens it at home, or anywhere |

- The masters are the peers in the connection's profile, by key. The session that counts is that of the peer with the range; when
  its key is in `nodes`, the status names that node as the exit ("at home through mango").
- No LAN is trusted: the file has `"gateways": []` (the kill switch requires the field, also at bedb5be) and no `verified`.
- `wireguard.fwmark` is in the profile of every master's connection in every mode, never-default too. Without a mark there is no
  rule for the nodes, and the kill switch's status says so.
- The agent writes the file again after every change of peers: the kill switch looks every 15 seconds only.
- Every DNS query goes to the network's DNS inside WireGuard, in full and in split tunnel; the LAN's real router carries traffic
  only. So in split tunnel too the agent never takes a master's connection down, not for a moment either: systemd-resolved would
  ask the LAN's DNS.

**7. Other devices.**
- **A PC that is not managed**: the same, with Kiwi Agent, a signing key and reports. Its person switches Auto-connect in the kill
  switch's GNOME extension (`auto_connect` in the network file, `network_auto_connect` and `network_auto_default` in the status).
  It lacks only the lock. The node goes by its VPN group. Without Kiwi Agent: the masters everywhere, as today.
- **A phone with Kiwi**: the same change of peers in its one tunnel, and Android's *Block connections without VPN* works at home
  too. It needs a ticket and a place among the node's peers: "A phone at home" below.
- **TVs, printers, small computers**: translated by the node as today, with LAN groups for less. The node is their kill switch: what
  they send leaves through a master or not at all.

## The ticket

Built on the branches `pc-at-home-masters` (control node, masters, gateway node) and `pc-at-home-agent` (the PC's agent). This section is
what the two have in common. Example: PC 10.8.3.4, gateway nodes 10.8.0.5 and 10.8.0.6, masters 10.8.0.1 and 10.8.0.2 (its range
for phones: 10.9.0.0/16).

**1. The control node gives it.** The answer to a PC's report (once a minute, signed with the key of its answers as every line there)
has a line for each master in use and each site with a gateway node:

    home ASK PC UNTIL NODES SIGNATURE
    home 10.8.0.1 10.8.3.4 1766620800 10.8.0.5,10.8.0.6 5f0c...
    home 10.9.0.2 10.8.3.4 1766620800 10.8.0.5,10.8.0.6 91be...

- `ASK`: where this PC asks that master through its own tunnel to it (the second master: in its range for phones). Through a node it asks each
  master at its own VPN address (10.8.0.2), which the profile's `master` line has last, and finds the ticket by `ASK` all the same.
- `PC`: the PC's VPN address. `UNTIL`: Unix time, one hour from now. `NODES`: the VPN addresses of that site's gateway nodes.
- `SIGNATURE`: HMAC-SHA256 as 64 hex digits, over `kiwi-home`, the master's own VPN address (10.8.0.2, not `ASK`), `PC`, `UNTIL`
  and `NODES`, joined by newlines, none at the end. The key is that master's own, from the network's seed: the control node and that
  master have it (its standby master too), no node, no PC, no other master.
- Only for a PC with Auto-connect on whose report says `near on`, that is on the VPN and not being removed.

**2. The PC hands it over.** TCP to `ASK`, port 51826, from its VPN address, through its own tunnel to that master: one line, the VPN
address of the node it goes to, then the ticket. One line comes back, and the master closes:

    10.8.0.5 10.8.3.4 1766620800 10.8.0.5,10.8.0.6 5f0c...
    ok 3580

| Answer | Meaning |
|---|---|
| `ok SECONDS` | the address goes to that node within a second, for so long |
| `no form` | the line is none |
| `no signature` | not signed for this master, or changed |
| `no old` | its hour is over (or a clock is wrong) |
| `no address` | it did not come from the PC's own address on the VPN |
| `no node` | the node is not in the ticket, or not on this master's VPN |
| `no elsewhere` | the address is at another node: only the PC's own tunnel moves it |

The PC closes and changes over once each master that answers its echo said `ok`: nodes' peer with the ranges; the masters' peers
**removed and added again** with their endpoint, without ranges and keepalive. The master does the same with its peer for the PC. So
neither has a session of before, and any handshake after it means one thing: the PC is elsewhere.

**3. A newer one** goes through the node, to the same port at the master's own VPN address. It counts when the address is at that node and
`UNTIL` is later. Every ten minutes is enough. Without one the address goes back to the PC's own peer at `UNTIL`.

**The way over the link.** A gateway node without a tunnel of its own to one master reaches it through the other one, at its own VPN address
(the range for phones does not lead there): both masters let a ticket and a ping pass for every group, and the group's rules decide the
rest. The address a ticket comes from is as good there as on `wg0`: the other master's WireGuard took it from the peer that has it, so a
node cannot send as anybody it does not carry. That master may not know yet that the PC has left, so a ticket over the link never moves
the address of a PC that has its own tunnel to this one.

**4. Leaving.** The PC removes the masters' peers and adds them again as its profile has them, with ranges and keepalive. Its first
packet is a handshake, and each master takes the address back within a second. No word is needed, no ticket.

**5. A master that knows no ticket** (restarted, in RAM, a standby master) drops what the PC sends through the node: its echo to that
master (at its own VPN address) through the node gets no answer, and port 51826 does not connect. The PC then uses its own tunnel (4), and comes home
again with the ticket it has (2). With two masters and one of them silent it can stay at home: it gives that master's peer `ASK/32` alone,
hands the ticket over, and makes the peer anew without ranges.

**6. What the PC is told of the nodes** (`near SUM` in the answer, `GET /api/client/near`, signed as today) has no `at` line any more:

    NAME PUBLIC-KEY PRE-SHARED-KEY VPN-ADDRESS[,ADDRESS-IN-THE-SECOND-RANGE] LAN-ADDRESS:PORT [ROUTER]

- With a sixth field: a gateway node, which carries the PC. Every one of the network, wherever the PC is: it tries those whose LAN address
  is in the subnet of its card. `ROUTER` is that node's own `network.gateway`, or `-` when nobody knows it.
- With five: a node at the site where the PC is that its group is given whole, reached directly (#1146). They come once a report said
  `home NAME`, the gateway node that carries the PC now.
- The report's lines: `near on` (Auto-connect is on; no LAN is checked for it any more) and `home NAME`, left out while none carries it.

## A phone at home

A phone sends no reports and has no signing key. It has its WireGuard config, and every peer in it (a master) has a pre-shared key that
the network keeps too. That key signs, and it is never sent.

**1. It asks** `GET /api/device/near`, without a login:

- `P`: the 32 bytes of the `PresharedKey` of one of its peers, any of them. `K` = HMAC-SHA256(key `P`, `kiwi-near`).
- `X-Kiwi-Key`: its WireGuard public key. `X-Kiwi-Time`: Unix time, 300 s either way. `X-Kiwi-Nonce`: 32 hex digits.
  `X-Kiwi-Sign`: HMAC-SHA256(key `K`) as hex digits over `kiwi-near-ask`, key, time and nonce, joined by newlines.
- The answer is plain text: the gateway nodes' lines and the `home` lines from "The ticket", nothing else. Empty: nothing for this phone.
  Its `X-Kiwi-Sign`: HMAC-SHA256(key `K`) over `kiwi-near-answer`, the nonce and the body's SHA-256 as hex digits, joined by newlines.
- Whatever is wrong: 403, always with the same text. The secret store is closed: 503. More than 30 questions a minute from one address: 429.

**2. The pair's key** is not in the answer (`-` in its place). Both sides work it out: base64(HMAC-SHA256(key `P`, `kiwi-near-psk`, a newline
and the node's public key)), with the `P` that signed the latest question. The gateway node gets it with its own piece, as for a PC.

**3. Whom a gateway node carries:** a device that is no desktop, has one address on every master and asked within the last twelve hours. The control node
keeps when it asked, its public key and the name of the master whose key signed, no secret. A phone that is removed, or whose person is being offboarded, is refused and is
out of the nodes' pieces at once. Full or split tunnel as in its config; full where its person may change it, as for a PC.

**4. No direct peers.** The phone's tunnel has the gateway node as its one peer. Every node at the site takes its address from there, also one
that its group is given whole.

**5. Names.** A phone has one name server, `vpn_dns` (10.8.254.53), and Android ends every connection of a VPN whose name servers
change. So the gateway node answers there itself, with its own DNS server, for all it carries and in every group. While it has none, or that one
does not answer, the question goes on to a master in use.

**6. The way to the control page** is the one of a PC's report: the control node's web server lets the question in from every VPN group. A group
whose rules give it no web page of the control node's machine cannot send it there: neither a PC nor a phone in such a group comes through the
gateway node.

**7. A fresh tunnel each time.** Android starts a new tunnel for new peers. Coming home, the phone hands each master its ticket through its own
tunnel, the one it uses last, then starts one with the gateway node alone. Leaving, it starts one with the masters:
their first handshake takes the address back.

| Real scripts of masters and nodes in network namespaces (kiwi-modules' `tests/netns/pc-at-home.sh`), a phone in a group with one port of two nodes and the Internet | Result |
|---|---|
| Coming home with a fresh tunnel that has the gateway node as its one peer, then leaving with a fresh one to the masters; connections open to a node elsewhere, one at home and the Internet | all go on, longest pause 0.3 to 1.0 s, 3.4 s to the node at home |
| What its group is not given | refused through the node too |
| Its name server at home, by UDP and TCP, in a narrow and a wide group | the node's DNS server; through a node without one the first master, and the second one 2.5 to 3.5 s after the first went away |
| The node's DNS server stops, and comes back | a master answers within 10 s, and the node again within 10 s |

The 3.4 s: a node at home answers over the LAN for three seconds after the last packet from there.

## The network's half as built (24 December 2026)

kiwi-modules: vpn-server 1.16.0 (`home.sh`), mesh 0.8.0, gateway 1.4.0. kiwi-server: `near.py`, `masters.home`. What the design left open:

- **Where a master keeps it:** in memory. `wg0.conf` loaded anew, or a new key of the node or the PC, moves nothing: the address follows the
  node's. A PC that is cut off or removed loses it at once, at the node too.
- **A PC that leaves for a place where it reaches one master only:** that master tells the other one over their link, and it gives the
  address back as well.
- **What the gateway node passes on** has no state there (`notrack`), so nothing translates it and an open connection goes on. It has the rules
  of the first master's `groups.rules`, sent with the PCs in the node's own signed piece. Without them the node carries nobody. It passes
  a PC's packets to the masters, to the nodes at home and nowhere else: not into the LAN, not to a container.
- **Internet:** for a PC on full tunnel only, or one whose person may switch to it. On split tunnel the node drops it.
- **The nodes at home** take a PC from one gateway node, the first by name: WireGuard takes an address from one peer. What the second
  gateway node carries goes to them through a master. A node that the PC's group is given whole has the PC as its own peer (#1146).
- **A node answers over the LAN for three seconds** after a packet of the PC came from there, else through a master. So nobody has to tell it
  that the PC left.
- **Names:** a gateway node with a DNS server answers the PCs it carries, in every group, as a master does.

| Real scripts of masters and nodes in network namespaces, 20 ms to a master | Result |
|---|---|
| Coming home, connections open to a node elsewhere, one at home and the Internet; then leaving without a word | all go on, longest pause 0.5 s |
| The address back at the PC's own peer after it left | 0.3 s |
| The gateway node goes off, the PC changes back after 6 s | connections go on, pause 6.7 to 7.9 s |
| A ticket that is changed, over, for another master or another node, or not from the PC's own address | refused, the address stays |
| The PC's address after it left | stays at its own peer |
| A group given one port of two nodes | that port through the node, no other, at home and elsewhere; another site's node reaches a PC there |
| With the real agent and control page (`tests/drills/pc-at-home.py` with both branches): at home, an address by DHCP among it | 1.4 to 1.6 s |
| The same: a node that is off | the masters after 3.6 s |
| A master that started again | does not answer through the node until the PC hands it a ticket, which it can without leaving the node |

## Tried

Three runs, 24 December 2026, without NetworkManager, DHCP and the kill switch (#1146 measured up to 3.7 s with the first two).

| | Result |
|---|---|
| Coming home and leaving, connections open to home, another site and the Internet | all go on, longest pause 1.7 s |
| What the others see | the PC's own address; the other site reaches the PC there |
| From the PC to the master at home | 0 bytes |
| A port the group is not given | refused by the gateway node |
| The gateway node goes off, the PC changes back after 6 s | connections go on, pause 6.6 s |

**With the agent and kiwi-killswitch 0.7.0** (`tests/drills/pc-at-home.py`, 24 December 2026): names asked, connections opened and a DNS
server asked directly all the time, every frame of the PC's cable captured and sorted.

| | Full tunnel | Split tunnel |
|---|---|---|
| Home after the cable, an address by DHCP among it | 1.6 s | 1.0 to 1.8 s |
| The node dead: the masters after | 3.8 s | 2.3 to 3.4 s |
| DNS past WireGuard: at the office, coming home, at home, node dead, one master or both silent, leaving, a LAN with home's addresses, asleep and awake elsewhere, the agent killed, NetworkManager and systemd-resolved restarted | 0 | 0 |
| Anything else past it (split tunnel: Internet through the node) | 0 | 0 |

Found by it, each with its test:

- **The seconds before home is proven.** DHCP names the node as the gateway, and 20 to 33 packets of the Internet went to it on each arrival with
  split tunnel. What has a node as its next hop is dropped now until the LAN's router has its place (`ways_shut`). It is lifted on a LAN
  with the same addresses where no node shakes hands.
- **The site's DNS server** was never asked with the kill switch on: it lets questions out to the servers in its file alone. The site's is
  in it behind the master's first, and before it once it answers.
- **A refused first file closes the computer.** Only WireGuard gets out, by the marks of the connections there are. So the first file is
  written once both connections are made, and while the kill switch is closed the agent brings them up. A real boot showed it: they had been
  down since the last "off", and nothing but them could have brought a better file.
- **A gateway node that is silent stays named.** Left out, a PC found it again only with its next report: 65 s, not 4 to 9.

## Dropped

| Way | Why |
|---|---|
| VPN down, the node gives the PC its address one to one | connections opened at home break on leaving (tried) |
| VPN down, the PC keeps its VPN address on the LAN | nothing is encrypted there; a device that copies IP and MAC address is the PC until its proof ends (tried) |
| VPN down, the node applies the group, shows its own address | other sites still refuse |
| #1146 alone | other sites and narrower groups still go over the Internet to a master |
| The master's name resolves to the node at home, which answers as the master (the owner's idea, 24 December) | WireGuard goes by keys: the node would need the master's private key, so every home could act as the master and one stolen node gives that key away; and a client looks a name up only when it connects. The node as a second peer with its own key gives the same |

**What gets worse:** the node decrypts and encrypts the PC's traffic to the Internet and other sites, which a small board may limit
(not measured). It can read what no app encrypts (names, plain HTTP), as a master can today.

## Work

#1146 and kiwi-modules#444 are step 1 as they are: the check of a node, the fall back, leaving at once, the PC as a node's peer,
*The person may change it*, the drill's network. Then: agent (M), control node and masters (M), gateway node (M), kill switch (S),
Kiwi on Android last (M). The drill gets cases for other sites, the Internet and a restarted master, waits for the kill
switch's service, and counts a case that did not run as a failure.

**Recommendation:** build it this way. The address, the rules and the encryption are the same at home and away, and open connections
go on. Step 1 first, then the masters and the node, then the phone.

**Answered, 24 December 2026:** every gateway node carries PCs ("since it acts like a router, it can do that"). Somebody who takes
over a gateway node could read what no app encrypts and act as a PC that is there, as with any router.
