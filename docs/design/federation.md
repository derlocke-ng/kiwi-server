# Linked networks (proposal, 11 November 2026)

Two networks give each other access to some of their services, nodes or people; each is then a
linked network of the other. In the code the feature keeps its first name, federation. Not a
merger: each keeps its fleet file, seed, CA, master and VPN; each decides alone what it shares.
Multihop (the Internet traffic of one network going out through another network's master, its
exit) rides the same link since 2.91.0 (The exit, below).

## The link

The masters communicate over a separate WireGuard interface.
The VPN server routes each machine or device through the tunnel.
Each partner has a key pair and a master endpoint. Its VPN subnet goes in `AllowedIPs`.
A master translates a matching VPN subnet or domain at the link.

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

## What the masters tell each other

Built in December 2026 (kiwi-modules' vpn-server 1.11.0, `lib/kiwiserver/linkinfo.py`), so that a
rotated CA needs no new link file. The master's VPN server answers `GET /link` on port 51824
(`fed-link`), on the link and nowhere else. Who asks is told by the address, which WireGuard ties to
the linked network's link key; each linked network gets its own part and no other. All of it is
public: certificates, certificate requests and fingerprints.

| It says | For |
|---|---|
| `ca`, `cross` | this network's CA, and its cross certificate while a rotation is under way |
| `trusts` | the fingerprint of the linked network's CA this network knows |
| `machines`, `requests` | one domain on both sides: the machines here, and a certificate request for each one that needs a certificate for the name the other side gives it |
| `signed`, `chain` | The local CA signs the requested names. The master sends the missing certificates and their chain. |
| `has`, `serves` | which of the other side's certificates are here, and which of them the machines' web servers show (`alias_cert` in each one's report, a line for each certificate; without a control node, whether the machine was applied since) |

A report holds about 35 requests and 25 certificates at a time (RSA-4096); the next ones follow as soon as those
are taken, so a rotation reaches 100 machines within minutes.

Each master asks the others with its report, once a minute (`link_info`, whole when it changed and every
ten minutes), and the control node takes what is proven:

- **Another CA** only when the CA it knows, or the one before it (`ca_was`: a rotation undone and begun
  again before the linked network heard of it), signed the cross certificate of the new one: a CA's
  certificate, for the new one's name and key, permitting no name that CA may not sign. Until
  the rotation ends it keeps the one before (`ca_was`), and goes back to it when the rotation is undone.
- **A CA nothing proves** changes nothing. *Linked networks* says *Its CA changed: take its link
  file again*, and the audit log has it.
- **A machine certificate** must match the key and names, and the web server must be able to load it.
  The signature must match the partner's CA, just as it must for a certificate in a link file.
- **Requests** are signed for the names this network gives the other one's machines, and no others.

**A rotation of the CA, step by step.** One network rotates, the other one is linked to it:

| Step | A power cut or restart after it |
|---|---|
| 1. The new CA beside the old one, cross-signed; the machines' certificates issued again | the linked network knows the old CA; every chain leads to both |
| 2. The master tells the new CA and the cross certificate | nothing is lost: it says so again with every question |
| 3. The linked network keeps the new CA and, as `ca_was`, the old one | the same: it hears it again within ten minutes |
| 4. It says which CA it knows; the rotating one signs its machines' names again | the old certificates stay in place until then: the rotating network's devices trust both CAs |
| 5. The linked network's machines take the new certificates, and their reports say that they show them | a machine that is off takes them when it is back; until then *Finish* waits for it |
| 6. *Finish* waits for every linked network (steps 3 and 5), then the old CA goes | finishing again takes the rest; the cross certificate goes last |
| 7. The linked network hears of no cross certificate: `ca_was` goes | it keeps both until it hears it |

A network without a control node answers what its last apply put on its master, and takes nothing over
the link: it takes a new link file, as before. Its admin then applies all its machines, and the master once more: only the last
apply tells the other side that they show the new certificates. A linked network that is gone for good, or whose admin takes
a link file, is left out: *Skip* beside *Undo* under *Rotate keys*, or
`kiwi-server rotate NETWORK ca --skip NAME`.

`tests/test_link_ca.py` makes two networks and cuts each step at every write; the drill
`tests/drills/translate-netns.py` asks over a real WireGuard link in network namespaces.

## Ending a link

Built in December 2026 (backlog 698; `leaving.end_link`, `linkinfo.GOODBYE`). Each network ends the link on its own side.

**On this side.** A note in the secret store (`secrets/leaving.json`, as for a removed machine) comes first and decides: from then on the
link ends, however often it is cut off. Then the entry leaves `federation.yaml`, the network's name leaves the groups' rules (`reach`,
`block`), and what is kept by its name goes: the certificates its CA signed for the machines here, the ones signed here for its
machines, *Skip* of a CA rotation. The link key stays: it is this network's own, for all its links.

The other links keep the address they come from (`as`). It is written into `federation.yaml` when a link is made or ended: by the
order of the names alone, the next network would get the address of the one that left, and a web server that was not applied yet
would take one for the other.

**On the machines.** One apply. The master loses the peer, its rules, its DNS forwarding; with the last link also `wg-fed`, its port,
`fed-link` and `fed-dns`. The nodes lose the CA, the route and the web server's rules.

**The other side.** Right before the stack without the peer goes on, the master puts `{"ended": true}` into what `fed-link` tells that
network, and waits 75 seconds: it asks every minute. It does not wait for one that has not shaken hands for three minutes. Both ways to
a machine do this, the role of an apply over SSH and the agent's own apply. The other control node keeps the day as `ended` in its
`federation.yaml`, says so on *Linked networks* and in the audit log, and a CA rotation there no longer waits for this network. Nothing
else changes there until its admin ends the link too. The word counts only over the link, which WireGuard ties to this network's key.
**Silence is never read as an end:** a network that was off meanwhile sees a link without an answer. When the network says anything else
again, or its link file is taken again, `ended` goes.

What a linked network says writes the secret store at most seven times an hour. After six changes the next one waits, except an end: the
end is said once, everything else again every ten minutes, so what was said last always counts, also after a restart of the control node.
The control node counts in its memory: the count starts anew with it.

`tests/test_link_end.py` cuts it at every write.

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

## Rosenpass on the link, as an option (design, 8 December 2026)

Today the link is plain WireGuard: its key exchange (X25519) would fall to a future quantum
computer, so traffic recorded today could be read then. Rosenpass closes that gap. It is an
option of each network, off by default; without it the link stays plain WireGuard, as today.
Designed, not built; it waits for the owner's word.

**What it is.** A post-quantum key exchange ([rosenpass.eu](https://rosenpass.eu/), in Rust)
beside WireGuard. A daemon at each end makes a new key with the other end about every two
minutes and sets it as that WireGuard peer's pre-shared key. Classic McEliece 460896 key pairs
authenticate the two ends; Kyber-512 (the third-round form of what became ML-KEM) makes a key
stolen later useless for what was recorded before. WireGuard's X25519 still runs underneath, so
the traffic stays secret while either holds ([whitepaper](https://rosenpass.eu/whitepaper.pdf),
sections 2.1 and 3.2).

**Why a new key does not interrupt the link.** WireGuard uses the pre-shared key only when it
starts a new session, about every two minutes; the running session is not touched. Rosenpass
sets the new key at both ends when its exchange is done, and the next session uses it. A
session started in the moment when only one end has it fails and is tried again five seconds
later, while the old session, valid for three minutes, still carries the traffic. The one gap
is at the start: start.sh gives wg-fed a random key first, as Rosenpass's design asks, so the
link carries nothing until the daemons' first exchange.

**When it stops.** With no new key for three minutes (a daemon stopped, its port blocked),
Rosenpass replaces the key with a random one: the link stops rather than go on without it. The
daemon runs in the VPN server's network namespace, as fed-dns does, and restarts with it. The
master's status says when the link waits for Rosenpass.

**What a master needs.**

- The daemon, from the project's image `ghcr.io/rosenpass/rosenpass`, pinned. The project builds
  for x86-64 only, offers no .deb (its Debian guide uses its binary or a source build) and names
  no Fedora package; an arm64 master needs our own build.
- Its own UDP port, 51823 beside the link's 51822, published like it. Rosenpass keeps no state
  for a sender it has not authenticated (its "biscuit" cookie), so the port can stay open.
- A key pair per master, made once by kiwi-server and kept in the secrets store (secret key
  13,568 bytes, public key 524,160 bytes). The secrets piece brings it, so a rebuilt or RAM
  master keeps it.
- The partner's public key, too big for a card. The masters send it over the link while it is
  still plain WireGuard, once both sides have the option on, and show its fingerprint. Every
  later exchange is authenticated with it. `federate A B` puts both keys in place itself.

**How it is turned on.** The `vpn-server` setting `rosenpass` on the network's masters, or the
switch under Linked networks on the page and in the app. A link uses it only when both networks
have it on; otherwise it is plain WireGuard, and the status says which side has it off.

**Where else it fits.** It needs a daemon at both ends.

- Nodes with the `mesh` part, and desktops (Linux at both ends): it fits. A master loads each
  peer's pre-shared key from its config. This would undo Rosenpass's key, which needs to be
  solved first. A node through gluetun (`vpn-client`)
  needs the daemon in gluetun's namespace.
- Phones: the WireGuard apps take no Rosenpass. They keep a fixed pre-shared key per
  device, as routers and exits to providers keep theirs.

**What stays of PR #529, and what goes.** It keeps the list of every tunnel and its key
([engine.md](engine.md)) and start.sh in the secrets piece (it holds the link's private key).
The card-carried exchange goes: the cards' `kem`, `psk`, `for` and `written` fields, its two
phases, the key `federate` writes into both stores, the ML-KEM key from the seed and its HKDF
labels. `fed.psk` goes too: the daemon sets the key on wg-fed itself. So does this section's first
version, an exchange part of our own.

**Maturity.** Version 0.2.3 (3 August 2026), before its first major release. Radically Open
Security tested it in early 2024: one moderate finding, fixed in 0.2.1. The protocol has a
symbolic analysis (ProVerif); a cryptographic proof is in the works.

**Lab trial.**

1. gate and gateb (Debian 13) get a wg-fed link with Rosenpass at both ends. `wg show wg-fed
   preshared-keys` changes about every two minutes; a ping every 100 ms for 30 minutes loses none.
2. gate's VPN server restarted: how long until the link carries again. One daemon stopped: the
   link stops after about three minutes and the status says so; started, it comes back.
3. The option off on gateb: plain WireGuard again, as today.
4. With deb2 on the mesh and Rosenpass to both gateb and gate, does deb2's link to gate
   hold when a device joins gate's VPN?

**Open for the owner.**

1. A stopped daemon stops the link after three minutes (it fails closed). Right, or fall back to
   plain WireGuard, which anyone who blocks Rosenpass's port could then force?
2. Once the link works: the same option for nodes on the mesh and desktops, or the link only?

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
berg-k7mq:
  mesh: 10.9.0.0/16
  domain: home
  seen_as:
    mesh: 10.209.0.0/16
    domain: berg-k7mq.home
```

Kiwi picks a free /16 at random for a matching VPN subnet. It avoids this network's VPN, its LANs and other partners' ranges.
When the domains match, each side adds the other network's outside name before its own domain.
Both sides can work out the name from the link files. Existing links keep their `seen_as` and `our_name`.
When neither the subnet nor the domain matches, Kiwi omits `seen_as`.

Kiwi assigns a permanent outside name such as `berg-k7mq` when you first link a network or save a link file.
The control node saves it in `defaults.outside_name` and controllers copy it during sync.
A network that is linked already keeps the name its links use. After a change of both networks' domain, the next link uses the new one.
Without a control node, the computer that makes the link saves it.
A matching link key identifies the network's own file, even after a restore.
If two networks have different keys but the same outside name, Kiwi refuses the link.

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

**Names.** In this example both networks use `home`. A's Pi-hole forwards queries for `berg-k7mq.home` to a DNS proxy on A's master.
For `papaya.berg-k7mq.home` the proxy asks B's DNS for `papaya.home` and returns the address in `10.209.0.0/16`.
Pi-hole's own `alias=` rule would change A's own addresses too.
Kiwi refuses an alias that matches a machine name on A.

**Certificates.** Since 2.216.0, B includes the alias in the certificate of each machine it shares with A.
For instance, `cloud.papaya.berg-k7mq.home` works alongside `cloud.papaya.home`.
The two networks' domains determine which CA the devices need to trust.

**Matching domains.** A's CA can sign `papaya.berg-k7mq.home` and `*.papaya.berg-k7mq.home` under its existing limit of `home`.
A's devices already trust A's CA and have nothing to import. Importing B's CA would let B sign A's own names.
Since 2.226.0, `kiwi-server federate A B` signs these names for the TLS key of each machine on B that has a certificate.
B keeps the result in `secrets/ca/hosts/<host>/alias-<A>.pem`.
Since kiwi-modules 0.99.0, nginx uses SNI to serve that certificate in a separate server block with the same rules and locations.

**Several partners with B's domain** all use one name for B's machine (B has one outside name), and each trusts only its own CA.
SNI cannot tell them apart. The node gets one file per partner, `alias-<address>.pem`, named after the address (`as`) that the partner's
connections come from (`reverse-proxy.alias_chains`). In nginx.conf, a map from `$remote_addr` to the file name chooses the certificate.
Any other visitor gets the first partner's. The render leaves out a certificate that does not fit, has run out or cannot be read, and warns.
`nginx -t` does not open files behind a variable. If one of them breaks on the machine, only that partner's connections fail.
A renewed certificate or a partner's CA rotation needs no restart.

With a variable, nginx's worker loads certificate and key at each connection, as nginx's own user. `privkey.pem` stays root's alone (0600).
`start.sh` writes a copy into the container's memory at each start (`/dev/shm/kiwi-alias/privkey.pem`, 0440).
Its group, ID 2000000000, belongs only to the workers, so the machine's user with nginx's ID cannot read it.
It is the machine's one TLS key, which the workers hold in memory anyway. A new key changes `start.sh`, and nginx restarts.
nginx's `data:` form for a key was ruled out: when key and certificate did not fit, it wrote the whole key into the error log.
With one such partner or none, there is no map, no copy and no `start.sh` for it.

**Nextcloud** tells another server its own address, and `cloud.papaya.home` means another machine there. On a node whose network is
linked to one of its own domain, `kiwi.config.php` chooses the address for each request: the outside name when it was asked by that name,
or when a person shares with somebody at such a network, else its own. It signs what it asks other servers under one name for all of them,
the outside name (`ocm_signed_request_identity_external`): with its own, a share stopped after an hour, when its token was renewed.
`cloud-linked.sh` sets it, and deletes it when the last such link ends.
A linked network of another domain looks for the key at that name too. Where both kinds are linked, this network's DNS answers the outside
names of a machine with Nextcloud, and the node shows that network a certificate of its own CA.
A name in `dns.extra_records` keeps the address written there.

If a machine has no certificate yet, apply it once and run `federate` again.
Since 2.227.0, renewing a machine's own certificate keeps its TLS key, so the partner's certificate still fits.
If the key changes, the render skips the old certificate and tells the admin to link again.
This keeps nginx running on the machine's own certificate.

Since 2.227.0, two admins can exchange requests in link files. Each request carries the public key of one machine.
On `--accept`, A signs the names it uses for B's machines and writes `<A>.signed-for-<B>.yaml` beside the link file.
B accepts this reply with `--accept` after checking the recipient, A's signature, each machine's TLS key and the names.
Apply the machines to serve the new certificates.
With two control nodes, the [masters exchange certificates](#what-the-masters-tell-each-other) over the link.
They renew them before expiry and during CA rotation. No reply file needs to go back.

**Different domains.** B's machines keep their usual names. Each device on A that visits B imports B's CA once.
Since 2.222.0, B's link file carries its CA certificate and A keeps it under `ca` in `federation.yaml`.
A offers the CA only if its rules limit it to B's private domain or names below it.
Its limits must also exclude A's domains and names above or below them.
The control page explains why it withholds an unrestricted CA or one that permits other names.

A's control page offers the CA with its fingerprint under **Linked networks**.
In Kiwi Server, choose **Save…** beside **CA certificate** there.
The command `kiwi-server federate FLEET --ca B` prints it.
The command `kiwi-server connect` imports it into this controller's browsers alongside A's CA.
See [Linked networks](../network-reference.md#linked-networks) for the file exchange.

**What does not change.** `share` and `from` are written in the linked network's own words, as
now; the TXT records, the Network map and Access rules show the alias names.

**Tests.** `tests/drills/translate-netns.py` runs each master's rendered start.sh in throwaway network namespaces on the
kernel of the computer it runs on (no root), with a real WireGuard link. The kernel has the settings of the rendered
compose file and a strict reverse-path check, and `/proc/sys` is read-only for the script, as in the container.
A device on A's VPN reaches B's web service at 10.209.0.5 while A's own node keeps 10.9.0.5.
The web service sees B's address for A, and a port B does not share stays shut.
A's link DNS gives `web.berg-k7mq.home` at 10.209.0.5.
B answers DNS from 10.9.0.1, which is A's own address too. The compose file lets that in (`accept_local`).
A's own lookups need a route for the alias before NETMAP turns it into the linked network's.

`tests/drills/two-names.sh` links two networks of virtual machines that have everything in common: the domain, the network
name, the folder, the VPN subnet and the machines' names. It checks the names, the certificates and what stays shut, and
how long the names need after a restart, with Podman and with Docker.

## Moving a whole network to another VPN subnet or domain

For just in case (the owner, 18 November): `kiwi-server move FLEET --mesh 10.X.0.0/16`
and/or `--domain D`, as a preview first and then an apply. The preview is built (2.237.0,
move.py): it lists each machine's new VPN address and name, the groups' new VPN subnets, the
passwords and data disks' LUKS keys that would be kept (pinned first), the devices that need a
new WireGuard config, the linked networks that link again, whether the CA needs replacing (its
name constraint), and refuses a VPN subnet that overlaps a LAN at home or a domain that cannot
work. It changes nothing. The apply is not built yet; how it would run is in
[renumber.md](renumber.md). What it has to carry:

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
