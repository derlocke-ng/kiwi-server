# Federation (proposal, 11 November 2026)

Two networks give each other access to some of their services, nodes or people. Not a
merger: each keeps its fleet, seed, CA, master and mesh; each decides alone what it shares.
Multi-hop (one network leaving the internet through another) rides the same link since
2.91.0 (The exit, below).

## The link

One WireGuard tunnel between the two masters, its own interface beside wg-easy (wg-easy routes
only a client's own address to it; the link carries the other mesh's /16). A small
`federation` module: per partner a key pair, the partner's master as endpoint, `AllowedIPs` its
mesh. Meshes never overlap: every network has its own /16 (10.9, 10.10, 10.11 …), and its own
domain, since each side's DNS sends the other's domain to the other (`federate` refuses both).

## What is shared

In the sharing network's fleet, per partner:

```yaml
federation:
  kiwi2:                         # the partner, by any name
    endpoint: 188.68.38.110      # its master's wg_host
    mesh: 10.10.0.0/16
    domain: internal
    share: [cloud.papaya, lychee]   # a service (its name on a node) or a whole node
    from: [devices]              # their groups or addresses that may use it; empty: their whole mesh
    groups: {devices: 10.10.3.0/24}   # their groups, as federate or their card says
```

The sharing master's firewall lets the partner's `from` reach only the shared nodes, and only
on 443 for a service; the node's nginx admits the partner only to the shared names. Nothing is
shared that is not listed.

## What each side sees of the other

A network's `federation.yaml` says what it opens to a partner, not what the partner opens to it:
that is in the partner's file. So each master's DNS says it over the link. It answers a TXT record
`<the partner's mesh>._kiwi-share.<its domain>` (for example `10-9-0-0-16._kiwi-share.internal`)
with the names from that partner's `share` (`-` when it opens nothing), and
`_kiwi-master.<its domain>` with its own name. The partner's status asks both from its master
(the master forwards the partner's domain to the partner's DNS already), and the picture of the
network draws what the partner opens under the partner's box. These are names, not secrets: anyone
on the partner's mesh who asks gets them.

## Names and certificates

Each Pi-hole forwards the partner's domain to the partner's DNS over the link. Services keep
their own fleet's CA; a partner's CA is trusted only with `tls.name_constraints` limiting it to
the partner's domain, and enrol bundles carry the partners' CAs.

## User to user

`from` takes a single address, so one person's device can be let in to one service. Real
identities (a person, not a device) come with the control plane's users, later.

## Setting it up

`kiwi-server federate A/fleet.yaml B/fleet.yaml` when one operator holds both (the test case:
sorbet and crumble): the pair's keys into both stores, the blocks into both fleets, nothing
shared yet. Between operators: `federate A/fleet.yaml --invite CARD` writes a card for the
other side (built in 2.164.0), `--accept CARD` takes theirs and writes this side's card beside
it. A group name in `from` becomes its range through `groups`, which `federate` and the cards
fill in.

## Tests

A drill like `tests/drills/multihop.py`: a client of A reaches the service B shares, not the
one B does not share, not B's other nodes; B's names resolve through A's Pi-hole; the link
comes back after a reboot of either master (crumble is a RAM master).

## The link's pre-shared key, exchanged by the masters (design, 8 December 2026)

A pre-shared key on the link keeps a recorded link safe against a future quantum computer
(step 6 of [engine.md](engine.md)). PR #529 lets the operators carry it on their cards. The
reviews of that PR showed that keeping the two masters' keys equal by hand has too many states
in which the link ends up down with no true message. Instead, the two masters exchange the key
over the link themselves:

1. The link comes up as it does today: classical WireGuard, no pre-shared key.
2. Each master offers its ML-KEM-768 public key to the other over the link. A KEM ciphertext is
   safe on a classical channel, so nothing secret crosses the link.
3. The master whose link public key sorts first encapsulates a secret to the other's key. Both
   derive the key and a check value with HKDF, as in #529.
4. Each side sends its check value. Only a key whose check both sides have seen goes into
   wg-fed, on both sides within the same WireGuard session, so the link stays up.
5. A timer repeats the exchange: it retries what failed, renews the key now and then, and
   notices when one side no longer has it (a master rebuilt, a RAM master started anew). The
   link then goes without a key for a moment, and a new one is made, with nobody doing anything.
6. When either master has no ML-KEM (OpenSSL older than 3.5), the link stays without a key, and
   that master's status says so once.

What it needs: a small part on each master, in the VPN server's network namespace (as fed-dns),
with `wg` and OpenSSL 3.5. It answers only on its address on wg-fed, at one port. start.sh lets
in only the partner master's address over wg-fed. WireGuard delivers a packet from that address
only from the peer with the link's key, so that peer identity is the part's authentication.
It keeps the confirmed key in `fed.psk` on the master's encrypted disk.

What it removes from #529: the cards' `kem`, `psk`, `for` and `written` fields, the cards for one
partner, the two phases that people drive with cards, and the messages about them. Also the
`offer` and `psk` files in the store, the page's card for a partner, and the app's offer to
save it. The cards stay as they were before #529.

What stays from #529: the list of every tunnel and its key (engine.md), the HKDF labels, the
ML-KEM key derived from the fleet's seed (handed to the part in the secrets piece), start.sh in
the secrets piece, and `fed.psk` as start.sh reads it (kiwi-modules #238). The part writes
`fed.psk`; the render no longer does.

Open for the owner: how often the key is renewed (daily, or every few minutes as Rosenpass
does); whether the short time without a key after a lost one is acceptable; Rosenpass itself
instead of our part (it also authenticates the exchange with post-quantum keys, which ours does not).

## The exit

Decided on 14 November 2026, after the owner called the first plan weird: it had the entry
master's VPN client log in to the exit master's VPN server as one of its clients (a group
with no reach, `vpn_provider: custom`). That needed a second tunnel, a VPN client container
on the entry master, and an enrolment across networks.

The link is there already, so the exit rides it. Per partner, two keys:

```yaml
kiwi2:
  exit: true         # in the first network's file: we leave through that partner
```

```yaml
kiwi:
  internet: true     # in the second network's file: that partner may leave through us
```

Entry master: the partner's peer on `wg-fed` also takes `0.0.0.0/0`; what comes in on `wg0`
looks in a table of its own (default over `wg-fed`, the meshes and the machine itself thrown
back to the main table); it is sent on as the master's own address, so the exit sees one
address; a rule drops what the clients send towards the master's own uplink, which is the
kill switch. Exit master: what arrives from the partner's master may go on to any address
that is not private, masqueraded like its own clients. Both keys have to be set for a
packet to pass: `exit` alone leaves the first network without internet, `internet` alone
does nothing.

One exit per network; two networks cannot leave through each other. Since 2.302.0 the exit can be
the way out of some groups only (`exit: [family, phones]`): a rule per group's subnet instead of
one for all of `wg0`, and a kill switch per group; the other clients leave by the master's own way. The older way stays
for an exit that is not a Kiwi network (any WireGuard provider, `vpn_provider: custom`).
Not done: the entry network's DNS lookups still leave from its own master.

## The same mesh or the same domain: translated at the link

Decided on 18 November 2026 (the owner: "translate is the best idea"), built in 2.216.0
(kiwi-modules 0.95.0). Two networks made with the same defaults (both `home`, both 10.8 before
2.215.0 gave each its own /16 at random) can still link, and neither renumbers or renames
anything.

**How each side sees the other.** A partner whose mesh or domain is this network's own gets an
alias here, chosen by this side and written in its `federation.yaml`:

```yaml
kiwi2:
  mesh: 10.9.0.0/16          # theirs, as it is
  domain: home
  seen_as:
    mesh: 10.209.0.0/16      # a free /16 here (not ours, not another partner's, not the LAN)
    domain: kiwi2.home       # <their name>.<their domain>: inside their CA's name constraint
```

`federate` picks the alias (a free /16 at random, the partner's name under the shared domain)
and puts it on the card, so the partner learns how it is seen. Without a collision there is no
`seen_as`, and everything stays as it is today.

**Addresses.** A master translates only the connections it starts towards a partner, into the
partner's real space: the wire carries the partner's real address as destination and the alias
the partner gave this network as source. On A, for a client of A that opens `10.209.0.5`:
PREROUTING maps `10.209.0.0/16` 1:1 onto `10.9.0.0/16` (iptables `NETMAP`) and marks the
packet; the mark routes it into `wg-fed` (a table of its own: A's own 10.9 stays on `wg0`);
POSTROUTING on `wg-fed` maps A's source onto the /16 B sees A as. B receives a packet from an
address of its alias for A, to its own real address: nothing to do there but its rules (`from`
is in that space). The answer goes back untouched; A's conntrack undoes both mappings. The
partner's peer on `wg-fed` allows its real mesh and its alias here.

**Names.** A's Pi-hole forwards `kiwi2.home` to a small DNS proxy on A's master (part of the
link, one container): it asks B's DNS for `x.home` and gives back `x.kiwi2.home` with the
address moved into `10.209`. Pi-hole's own address rewriting (`alias=`) cannot do it: it would
change A's own names too.

**Certificates.** B adds the alias names to the certificates of what it shares with A
(`cloud.papaya.kiwi2.home` beside `cloud.papaya.home`), built in 2.216.0. `federate` refuses an
alias that is one of A's own host names.

How A's devices come to trust B's certificates, two cases, decided on 19 November 2026:

- *B has a domain of its own* (`internal`), built in 2.222.0: B's card carries its CA's
  certificate, and `federate` keeps it in A's `federation.yaml` (`ca:`). A's devices may import
  it as it is when its name constraint permits only B's domain or names below it, and nothing
  of A's domain, above or below. Then A's control page offers it under *Linked networks* (with its
  mark), the app's *Federation…* saves it, `kiwi-server federate FLEET --ca B` prints it, and
  `kiwi-server connect` puts it into this computer's browsers beside A's own. A CA without a
  name constraint, or one that permits other names, is not offered, and the page says why. The
  CA stays out of the machines' settings.
- *B has A's domain* (translated): B's CA is constrained to `home` too, so importing it would let
  B sign A's own names. Instead A's CA signs B's alias names for B's key, built in 2.226.0 for one
  operator: `federate A B` has A's CA sign `papaya.kiwi2.home` and `*.papaya.kiwi2.home` for
  the key of each of B's machines that has a certificate, into B's
  `secrets/ca/hosts/<host>/alias-<A>.pem`. B's nginx (kiwi-modules 0.99.0) gives the alias names
  a server of their own with it (SNI), same rules and locations. A's devices trust it through
  A's own CA; nothing of B's is imported. It is used only while it fits the machine's key: a
  certificate of B's own issued again brings a new key, and nginx would not start with the old
  one, so the render leaves it out and says to link again. A machine without a certificate yet
  gets one after its first apply and a second `federate`. Since 2.227.0 a machine keeps its key
  when its own certificate is issued again, so what a partner signed still fits. Between two
  operators (2.227.0): each card carries a certificate request per machine (public: the key's
  public half); the side that sees the other translated signs them on `--accept` into
  `<it>.signed-for-<partner>.yaml`, which goes back and is taken with `--accept` too, only for
  this network, signed by the CA on the partner's card, for the machine's key and its names.

**What does not change.** `share` and `from` are written in the partner's own words, as now;
the TXT records, the picture and the access manager show the alias names.

**Tests.** `tests/drills/translate-netns.py` runs the federation part of each master's rendered
start.sh in throwaway network namespaces on this computer's kernel (no root), with a real
WireGuard link: a client of A reaches B's web at 10.209.0.5 while A's own node keeps 10.9.0.5,
web sees B's address for A, a port B does not share stays shut, and A's link DNS gives
`web.gate-b.home` at 10.209.0.5. Two details it found: B answers DNS from 10.9.0.1, which is
A's own address (`accept_local` on `wg-fed`), and A's own lookups need a route for the alias
before NETMAP turns it into the partner's.

## Moving a whole network to another mesh or domain

For just in case (the owner, 18 November): `kiwi-server move FLEET --mesh 10.X.0.0/16`
and/or `--domain D`, as a plan first and then an apply. The plan is built (2.237.0, move.py):
it lists each machine's new address and name, the groups' new ranges, the passwords and disk
keys that would be kept (pinned first), the devices that need a new config, the linked
networks that link again, whether the CA needs replacing (its name constraint), and refuses a
mesh that overlaps a network at home or a domain that cannot work. It changes nothing. The
apply is not built yet. What it has to carry:

- **Mesh:** every node's and device's address in it, the groups' ranges, the access rules
  written as addresses. While it moves, the master's VPN serves both meshes (each peer allowed
  its old and its new address), so a node is never cut off; devices need their new config
  (a new QR code) once.
- **Domain:** every host name changes, and with it everything derived from a host name: each
  generated password and each data disk's key (`derive_secret(hostname, …)`). Before anything
  else the move pins each of them under the new name with its old value, so no password and no
  disk key changes. Then the certificates (the CA's name constraint too), the SSH host
  certificates, the DNS records, `known_hosts`, the backup repositories named after a host,
  the pins already kept, the partners' cards.

## Later: multi-hop per client

Like Mullvad's multihop: a client picks its entry and its exit (its own master, a partner's,
or a provider location), instead of the master deciding for every client.
