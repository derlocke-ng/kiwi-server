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
  too. It needs a ticket and a place among the node's peers.
- **TVs, printers, small computers**: translated by the node as today, with LAN groups for less. The node is their kill switch: what
  they send leaves through a master or not at all.

## What the drill's stand-in for the gateway node needed

`tests/drills/pc-at-home.py` runs the rendered mesh app with a stand-in for the parts that let a PC through. Without each of these a
PC's packets, or an open connection of it, stopped at the node:

- `kiwi_vpn_ports`: what comes from a PC and is not for the node itself, what goes to a PC, and UDP port 53 of the node for a PC.
- `kiwi_mesh`: the rule that keeps a peer to the node's own address leaves PCs out.
- `kiwi_mesh_src`: leaves out a PC as the source **and as the destination**. A connection that was open before has its first packet
  here from either side: one from another site to the PC got the node's address, and the connection ended.
- Routes: an answer that comes in from a master goes to the PC (the mark for it is set only for what comes from elsewhere), and
  table 128, by which a PC's packets go on, needs the second master's range.
- Only while the PC is heard on `kiwi-mesh-site`: at other times its address belongs to a master.
- A master may get a ticket through the PC's own tunnel in the moment its handshake is being noticed: the handshake counts first.
- A machine is a gateway node by its preset alone too (`clientagent.gateway_hosts`).
- The control node goes on naming a gateway node that is silent, at the LAN address it had. When it left it out, a PC forgot the node
  and found it again only with the report after the node was back: 65 seconds instead of 4 to 9.

## Tried

Three runs, 24 December 2026, without NetworkManager, DHCP and the kill switch (#1146 measured up to 3.7 s with the first two).

| | Result |
|---|---|
| Coming home and leaving, connections open to home, another site and the Internet | all go on, longest pause 1.7 s |
| What the others see | the PC's own address; the other site reaches the PC there |
| From the PC to the master at home | 0 bytes |
| A port the group is not given | refused by the gateway node |
| The gateway node goes off, the PC changes back after 6 s | connections go on, pause 6.6 s |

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
