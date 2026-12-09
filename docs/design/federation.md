# Linked networks (proposal, 11 November 2026)

Two networks give each other access to some of their services, nodes or people; each is then a
linked network of the other. In the code the feature keeps its first name, federation. Not a
merger: each keeps its fleet file, seed, CA, master and VPN; each decides alone what it shares.
Multihop (the Internet traffic of one network going out through another network's master, its
exit) rides the same link since 2.91.0 (The exit, below).

## The link

One WireGuard tunnel between the two masters, its own interface beside wg-easy (wg-easy routes
only the own address of each machine and device on the VPN to it; the link carries the other
network's VPN subnet, a /16). A small `federation` module: per linked network a WireGuard key
pair, the linked network's master as endpoint, `AllowedIPs` its VPN subnet. VPN subnets never overlap: every network has its own
/16 (10.9, 10.10, 10.11 …), and its own domain, since each side's DNS sends the other's domain
to the other (`federate` refuses both).

## What is shared

In the sharing network's fleet file, per linked network:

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

The sharing master's firewall lets the linked network's `from` reach only the shared nodes, and
only on 443 for a service; the node's nginx admits the linked network only to the shared names.
Nothing is shared that is not listed.

## What each side sees of the other

A network's `federation.yaml` says what it opens to a linked network, not what the linked
network opens to it: that is in the linked network's file. So each master's DNS says it over
the link. It answers a TXT record `<the partner's mesh>._kiwi-share.<its domain>` (for example
`10-9-0-0-16._kiwi-share.internal`) with the names from that linked network's `share` (`-` when
it opens nothing), and `_kiwi-master.<its domain>` with its own name. The linked network's
status check asks both from its master (the master forwards the linked network's domain to the
linked network's DNS already), and the Network map draws what the linked network opens beneath
it. The status page and the registry (`linked` in `/api/registry`) list its services under
*Shared by* its name, like this network's own. These are names, not secrets: anyone on the linked network's VPN who asks gets them.

## Names and certificates

Each Pi-hole forwards the linked network's domain to the linked network's DNS over the link.
Services keep their own network's CA; a linked network's CA is trusted only with
`tls.name_constraints` limiting it to that network's domain, and enrol bundles carry the linked
networks' CAs.

## User to user

`from` takes a single address, so one person's device can be let in to one service. Real
identities (a person, not a device) come with the control plane's accounts, later.

## Setting it up

`kiwi-server federate A/fleet.yaml B/fleet.yaml` when one admin holds both (the test case:
sorbet and crumble): the pair's WireGuard keys into both secret stores, the blocks into both
fleet files, nothing shared yet. Between admins: `federate A/fleet.yaml --invite CARD` writes a
link file (the file two networks exchange to link) for the other side (built in 2.164.0),
`--accept CARD` takes theirs and writes this side's link file beside it. A group name in `from`
becomes its VPN subnet through `groups`, which `federate` and the link files fill in.

## Tests

A drill like `tests/drills/multihop.py`: a device of A reaches the service B shares, not the
one B does not share, not B's other nodes; B's names resolve through A's Pi-hole; the link
comes back after a reboot of either master (crumble is a RAM master).

## The exit

Decided on 14 November 2026, after the owner called the first plan weird: it had the entry
master's VPN client log in to the exit master's VPN server like one of its devices (a group
with no reach, `vpn_provider: custom`). That needed a second tunnel, a VPN client container
on the entry master, and an enrolment across networks.

The link is there already, so the exit rides it. Per linked network, two settings:

```yaml
kiwi2:
  exit: true         # in the first network's file: we leave through that partner
```

```yaml
kiwi:
  internet: true     # in the second network's file: that partner may leave through us
```

Entry master: the linked network's peer on `wg-fed` also takes `0.0.0.0/0`; what comes in on
`wg0` looks in a table of its own (default over `wg-fed`, the VPN subnets and the machine itself
thrown back to the main table); it is sent on as the master's own address, so the exit sees one
address; a rule drops what the machines and devices on the VPN send towards the master's own
uplink, which is the kill switch. Exit master: what arrives from the linked network's master may go on to any address
that is not private, masqueraded like what its own VPN sends. Both settings have to be set for a
packet to pass: `exit` alone leaves the first network without Internet, `internet` alone
does nothing.

One exit per network; two networks cannot go out through each other. Since 2.302.0 the exit can
be the way out of some groups only (`exit: [family, phones]`): a rule per group's VPN subnet
instead of one for all of `wg0`, and a kill switch per group; the other machines and devices go out by
the master's own uplink. The older way stays for an exit that is not a Kiwi network (any WireGuard
VPN provider, `vpn_provider: custom`).
Not done: the entry network's DNS lookups still leave from its own master.

## The same VPN subnet or the same domain: translated at the link

Decided on 18 November 2026 (the owner: "translate is the best idea"), built in 2.216.0
(kiwi-modules 0.95.0). Two networks made with the same defaults (both `home`, both 10.8 before
2.215.0 gave each its own /16 at random) can still link, and neither renumbers or renames
anything.

**How each side sees the other.** A linked network whose VPN subnet or domain is this network's
own gets an alias here, chosen by this side and written in its `federation.yaml`:

```yaml
kiwi2:
  mesh: 10.9.0.0/16          # theirs, as it is
  domain: home
  seen_as:
    mesh: 10.209.0.0/16      # a free /16 here (not ours, not another partner's, not the LAN)
    domain: kiwi2.home       # <their name>.<their domain>: inside their CA's name constraint
```

`federate` picks the alias (a free /16 at random, the linked network's name under the shared
domain) and puts it in the link file, so the linked network learns how it is seen. Without a
collision there is no `seen_as`, and everything stays as it is today.

**Addresses.** A master translates only the connections it starts towards a linked network, into
that network's real addresses: the wire carries the linked network's real address as destination
and the alias the linked network gave this network as source. On A, for a device on its VPN
opening `10.209.0.5`:
PREROUTING maps `10.209.0.0/16` 1:1 onto `10.9.0.0/16` (iptables `NETMAP`) and marks the
packet; the mark routes it into `wg-fed` (a table of its own: A's own 10.9 stays on `wg0`);
POSTROUTING on `wg-fed` maps A's source onto the /16 B sees A as. B receives a packet from an
address of its alias for A, to its own real address: nothing to do there but its rules (`from`
is in that space). The answer goes back untouched; A's conntrack undoes both mappings. The
linked network's peer on `wg-fed` allows its real VPN subnet and its alias here.

**Names.** A's Pi-hole forwards `kiwi2.home` to a small DNS proxy on A's master (it belongs to
the link, one container): it asks B's DNS for `x.home` and gives back `x.kiwi2.home` with the
address moved into `10.209`. Pi-hole's own address rewriting (`alias=`) cannot do it: it would
change A's own names too.

**Certificates.** B adds the alias names to the certificates of what it shares with A
(`cloud.papaya.kiwi2.home` beside `cloud.papaya.home`), built in 2.216.0. `federate` refuses an
alias that is one of A's own host names.

How A's devices come to trust B's certificates, two cases, decided on 19 November 2026:

- *B has a domain of its own* (`internal`), built in 2.222.0: B's link file carries its CA
  certificate, and `federate` keeps it in A's `federation.yaml` (`ca:`). A's devices may import
  it as it is when its name constraint permits only B's domain or names below it, and nothing
  of A's domain, above or below. Then A's control page offers it under *Linked networks* (with
  its fingerprint), Kiwi Server's *Linked networks* saves it, `kiwi-server federate FLEET --ca B`
  prints it, and `kiwi-server connect` puts it into this controller's browsers beside A's own. A
  CA without a name constraint, or one that permits other names, is not offered, and the control
  page says why. The CA stays out of the machines' settings.
- *B has A's domain* (translated): B's CA is constrained to `home` too, so importing it would let
  B sign A's own names. Instead A's CA signs B's alias names for the TLS keys of B's machines,
  built in 2.226.0 for one admin: `federate A B` has A's CA sign `papaya.kiwi2.home` and
  `*.papaya.kiwi2.home` for the TLS key of each of B's machines that has a certificate, into B's
  `secrets/ca/hosts/<host>/alias-<A>.pem`. B's nginx (kiwi-modules 0.99.0) gives the alias names
  a server block of their own with it (SNI), same rules and locations. A's devices trust it
  through A's own CA; nothing of B's is imported. It is used only while it fits the machine's TLS
  key: a certificate of B's own issued again brings a new TLS key, and nginx would not start with
  the old one, so the render leaves it out and says to link again. A machine without a
  certificate yet gets one after its first apply and a second `federate`. Since 2.227.0 a machine
  keeps its TLS key when its own certificate is issued again, so what a linked network signed
  still fits. Between two admins (2.227.0): each link file carries a certificate request per
  machine (public: the TLS key's public half); the side that sees the other translated signs them
  on `--accept` into `<it>.signed-for-<partner>.yaml`, which goes back and is taken with
  `--accept` too, only for this network, signed by the CA in the linked network's link file, for
  the machine's TLS key and its names.

**What does not change.** `share` and `from` are written in the linked network's own words, as
now; the TXT records, the Network map and Access rules show the alias names.

**Tests.** `tests/drills/translate-netns.py` runs the linked-network rules of each master's
rendered start.sh in throwaway network namespaces on the kernel of the computer it runs on (no
root), with a real WireGuard link: a device on A's VPN reaches B's web service at 10.209.0.5 while
A's own node keeps 10.9.0.5, the web service sees B's address for A, a port B does not share
stays shut, and A's link DNS gives `web.gate-b.home` at 10.209.0.5. Two details it found: B
answers DNS from 10.9.0.1, which is A's own address (`accept_local` on `wg-fed`), and A's own
lookups need a route for the alias before NETMAP turns it into the linked network's.

## Moving a whole network to another VPN subnet or domain

For just in case (the owner, 18 November): `kiwi-server move FLEET --mesh 10.X.0.0/16`
and/or `--domain D`, as a preview first and then an apply. The preview is built (2.237.0,
move.py): it lists each machine's new VPN address and name, the groups' new VPN subnets, the
passwords and data disks' LUKS keys that would be kept (pinned first), the devices that need a
new WireGuard config, the linked networks that link again, whether the CA needs replacing (its
name constraint), and refuses a VPN subnet that overlaps a LAN at home or a domain that cannot
work. It changes nothing. The apply is not built yet. What it has to carry:

- **VPN subnet:** every node's and device's VPN address in it, the groups' VPN subnets, the
  access rules written as addresses. While it moves, the master's VPN server serves both VPN
  subnets (each machine and device allowed its old and its new address), so a node is never cut off;
  devices need their new WireGuard config (a new QR code) once.
- **Domain:** every host name changes, and with it everything derived from a host name: each
  generated password and each data disk's LUKS key (`derive_secret(hostname, …)`). Before
  anything else the move pins each of them under the new name with its old value, so no password
  and no LUKS key changes. Then the certificates (the CA's name constraint too), the SSH host
  certificates, the DNS records, `known_hosts`, the backup repositories named after a machine,
  the pins already kept, the linked networks' link files.

## Later: multihop per device

Like Mullvad's multihop: a device or desktop picks its entry and its exit (its own master, a
linked network's, or a VPN provider's location), instead of the master deciding for everything
on the VPN.
