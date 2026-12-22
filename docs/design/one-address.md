# One address per machine, and a name while it waits at boot (proposal, 22 December 2026)

![Two masters, a site with two machines that talk directly, and a laptop elsewhere: each machine has one address](../images/one-address.svg)

The owner, 19 December 2026: "all have the same IP if we want to, or lime is lime and limei is the
initramfs". Backlog 240 and 237. **Nothing of this is built; it waits for his yes.** It keeps the
network's own WireGuard, its masters and its keys.

## Today

A machine has up to three addresses, and a name answers another one depending on who is asked:

| Who asks for `lime` | Answer |
|---|---|
| Master A's Pi-hole | 10.8.0.5 |
| Master B's Pi-hole | 10.9.0.5 |
| Its site's gateway, `lime` has a fixed LAN address | 192.168.1.20 |
| Its site's gateway, `lime` is on DHCP | 10.8.0.5 |

Two machines at one site that are on DHCP therefore talk through the rented master. On the test
network a backup between two machines in one room ran at 2 to 4 MB/s, 34 ms away instead of 0.3 ms.
A machine that waits at boot has no name: it is a port number on a master (`61005`).

## The proposal

1. **A name while it waits.** `lime-boot` has an address of its own, `10.8.250.5`, on both masters. They
   pass its port 22 to the tunnel the boot system dials already ([unlock-kit.md](unlock-kit.md)).
   Nothing changes on the machines or in their boot systems.
   - It is refused when the machine does not wait.
   - SSH knows its host key under its own name, so the boot system and the running machine no longer
     look like one machine whose key changed.
   - The rules stay: only the control node and the admin groups reach it, only from the machine's own
     place does a master accept the tunnel, and only a person unlocks through it.
   - No WireGuard in the boot system: its key would lie on the unencrypted boot partition, and it
     would be the machine's identity on the VPN.
2. **Direct connections at one site.** Machines that report from the same site become each other's
   WireGuard peers, at the LAN address each one has now, DHCP included.
   - The control node knows the public keys and the LAN addresses from the reports. It sends each
     machine its neighbours the way the zone travels, signed; the pair's pre-shared key goes with the
     secrets. A wrong LAN address does no harm: WireGuard checks the key.
   - Every machine asks its neighbours each second, at an address that exists on the direct connection
     only. After two misses the traffic goes through a master, and back when the neighbour answers.
   - A machine whose group may not reach the other one gets no direct connection: the masters' rules
     would not see it.
3. **One address.** Every name answers the machine's one VPN address, at every site and from both
   masters.
   - Both masters' WireGuard interfaces on a machine carry the same address; the route moves to the
     other master when one is gone.
   - The masters let the answers of a service pass without a connection they know. Without this a
     download stops when a master goes away (measured below).
   - Master B keeps its range for phones only: the plain WireGuard app can tell two masters apart by
     range and by nothing else. B translates 10.9.0.5 to 10.8.0.5; the machines do not know of it.

## Tried

`tests/netns/one-address.sh` (22 December 2026): the kernel's WireGuard in network namespaces, two
masters, a site behind a router, a computer and a phone elsewhere, 10 ms of delay at each line to the
Internet. Real machines have not been tried.

| | Result |
|---|---|
| Two machines at one site | 0.2 ms directly, 40 ms through the master; the master sends nothing |
| Master A goes away during a download, the masters' firewall as today | the download stops |
| The same, answers let through | the same connection goes on after 4 s |
| A machine gets another LAN address during a transfer | the same connection goes on, no gap |
| The LAN stops passing the direct connection | through a master after 7 s, directly again 2 s after it passes |
| A device without a VPN, over the site's gateway | reaches 10.8.0.5; the answer comes directly |
| `lime` asked at master B | a machine gets 10.8.0.5, a phone 10.9.0.5 |
| A phone with the plain WireGuard app | reaches the machine over A, over B, and over B with A gone |

The first version of the check asked a neighbour at its normal address. Once both sides had given the
direct connection up, each answered through a master, and it never came back.

## What gets worse

- **Encryption on the LAN.** Machines with fixed addresses talk without WireGuard at one site today.
  A small board may be slower with it. To be measured on one before step 2 goes to every machine.
- **A phone at home with its VPN on** gets the LAN address today. With one address it would go through
  a master. So devices keep the LAN answer until Kiwi connects to a neighbour directly.
- **More peers.** Ten machines at one site are nine more peers on each.

## Order

| Step | What people get | Size |
|---|---|---|
| 1. `NAME-boot` | `ssh lime-boot`, and Kiwi shows a name instead of a port | S |
| 2. Direct connections at one site | backups and moves at LAN speed without fixed addresses (237) | M |
| 3. One address | one answer for every name; a transfer survives the loss of a master | L |

Each step is of use without the next one. Step 3 changes every machine and both masters, so it comes
after the first two have run on the test network for a while.

## To decide

1. Steps 1 and 2 now, step 3 later? (Recommended.)
2. `lime-boot`, or `limei` as in his message? (Recommended: `lime-boot`, which says what it is.)
