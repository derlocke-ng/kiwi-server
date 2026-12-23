# Names are asked, not copied (design, 8 December 2026)

Step 3 of [engine.md](engine.md). Today every machine carries a copy of every name of the
network, so one changed name or address means new pieces for nearly every machine. After this
step the names are one file, the **zone**: the network's DNS records, made on the control node
and fetched only by the machines that answer for names, the masters and each site's gateway.
Every other machine asks them. The owner's answers of 8 December 2026 are worked in; it waits for his
word. Built so far: the control node makes the zone (`lib/kiwiserver/zone.py`, which describes
its format) and offers it to every machine with a stack; their agents take it and keep it. Since
18 December (backlog 4) the servers have moved: once a server's agent says it holds a zone, its
render leaves the records out of its Pi-hole's names files and sets `STACK_NAMES_VIEW`, and
kiwi-stack writes its view (at the apply, before the files, and at every report of the agent). The
other machines move the same way: once a machine's agent holds a zone, its render sets
`STACK_NAMES_ASK`, kiwi-stack sets systemd-resolved up with it, and its hosts block keeps only
the control node's names and its own.

## Why it is copied today

- Every machine with a stack has every name in its `/etc/hosts` (kiwi-stack's `ks_stack_hosts`).
  The hosts file is read before DNS, so a stale copy there wins.
- Every Pi-hole has every name again in its names file (`fleet.hosts.j2`), with LAN addresses for
  the machines at its own site. A second master's Pi-hole gets the same list with the addresses
  moved into its range (`records_for_master`).
- The names of parts kept ready on another machine are a file of their own, which a switch
  rewrites on every Pi-hole over SSH (`point_moving_name`).
- The records are part of the look at the whole fleet that every machine's fingerprint counts as
  read ([scale.md](scale.md)). Since step 2 a change reaches the machines without an apply, but
  as new pieces for nearly all of them.

## What is served where

**The zone** holds every name under the network's domain: each machine, each part's name, the
names of parts that can move, `dns.extra_records`, and the TXT records federation asks for
(`_kiwi-master`, `_kiwi-share`). For each name it says the address on each master, the LAN
address and site when the machine has a fixed address there, and whether the name answers on the
mesh only. No secret is in it.

**Every site has a gateway, and the gateway answers the site's names.** The gateway is a node
with the `gateway` and `dns` parts (the `gateway` preset). It is how the devices at a site reach
the VPN over the LAN without an app: they use it as their DNS server and as their way into the
mesh ([routers.md](../routers.md), [using.md](../using.md)). Its Pi-hole is therefore the site's
name server. A site is where machines stand: their `network.site` (`home` when none is written),
or the place they report from (`machtable.where`). A master at a hoster is not a site.

Each master's Pi-hole and each gateway's Pi-hole get the same zone. Each one works out its own
view of it (which address it answers with) on its own machine, and writes that into the names
file dnsmasq reads already. dnsmasq reads the file again within a second; nothing restarts.

| Server | Answers a name with |
|---|---|
| Each master | the machine's one VPN address |
| The site's gateway | the same |
| A second master, asked in its range for phones | the name's place in that range, which it translates |

Since December 2026 a name has one address ([one-address.md](one-address.md)). Before that a master answered in a
range of its own and a gateway with the LAN address of a machine with a fixed one; what this page says of those
answers further down is how it was built first.

- Every server answers the network's domain itself (`local=/home/`) and never sends it on. A
  gateway's Pi-hole stops sending it to the master. Names of the Internet go as today.
- A `dns` part on a node that is not the gateway sends the network's domain to its site's gateway.
- Two gateways with the moving address ([basics-twice.md](basics-twice.md)) are one site's name
  server that survives one of them. The moving address is already the devices' DNS server.
- Answers carry a time to live (TTL) of 30 seconds: that is how long a resolver keeps one
  (decided on 8 December).
- With two masters, the gateway answers in the range of a master that answers now (decided on
  8 December).

## A site without a gateway

A site needs a gateway anyway, so a missing one is an error, not a warning. Recovery shows it in
red above its amber gaps (a level Recovery does not have yet), with **Add a gateway**: a new
machine with the `gateway` preset at that site, or the `gateway` and `dns` parts added to a
machine already there. It does not stop an apply. Until the gateway is there, the machines at
that site ask the masters and get mesh addresses: slower, still reachable.

## Where the zone comes from, and how it travels

- **It is made in one place, the control node.** Until step 4 the renderer makes it as it makes
  the records today (`Renderer.scan`); after step 4, from the control node's data.
- **It is a third piece** beside the bundle and the secrets bundle, the same for the whole
  network, with one checksum. The control node's answer to a server's report carries a line of
  its own, `names SUM AT SIGNATURE`, signed with that machine's key as the `want` line is. An
  older agent passes over a line it does not know.
- **Every machine with a stack fetches it.** The agent checks the checksum and keeps the zone on
  its disk beside the last one. On a server kiwi-stack writes the view; on every machine, holding
  a zone is the sign that it may move. Until 18 December only the servers fetched it.
- **A server's agent keeps one request open** for the zone (a long poll). The control node
  answers it when the zone changes, otherwise after a minute. A changed name is then answered
  everywhere within about a minute: seconds to the servers, then the 30 seconds of TTL. A switch
  of a part needs no SSH any more.
- Zone transfer (AXFR with NOTIFY) was looked at and set aside: dnsmasq cannot be a secondary
  server, and a transfer is not signed without TSIG keys on every server. The pull of step 2 is
  there and signed.

## What a machine and a part ask

- **A machine** asks through systemd-resolved, set up by kiwi-stack. Names under the network's
  domain (`Domains=~home`) go to its own Pi-hole when it has one, then its site's gateway (the
  moving address when there are two), then the masters. Other names go as today. On Debian and
  Armbian, which do not install systemd-resolved by default, kiwi-stack installs it (Debian 12
  packages it on its own; decided on 8 December).
  - Its render says whom (`STACK_NAMES_ASK`: the domain, its own Pi-hole, the gateway, the
    masters). A master asks its own Pi-hole only. The gateway is asked by a machine with a fixed
    LAN address in the gateway's LAN at the same site; a machine on DHCP asks the masters, as it
    takes the mesh addresses today.
  - Its own Pi-hole is asked only while the stack runs (`/run`, as before), first for every name,
    then the gateway and the masters, then the public resolvers. The file in `/etc` names the
    gateway, and the masters where the machine has no Pi-hole of its own.
  - Where kiwi-stack installs systemd-resolved and it learns no DNS server of the machine's own
    (Debian with a fixed address), the servers `/etc/resolv.conf` named before keep answering the
    other names, on the card of the default route.
  - The resolver is set up before the hosts block shrinks. Where it cannot be, the block stays as
    it was. A machine whose agent holds no zone, or an apply from a computer, renders as before.
- **A part** asks the stack's Pi-hole, as its containers do today, or the machine's resolver. On a
  machine that has moved, its containers ask the same servers as the machine, a public resolver
  last; they get no copy of the network's names any more. The containers in the VPN client's
  network (downloads, Tor) ask the VPN client's resolver and keep only what the hosts block keeps.
- **The master's door for a node open to the Internet** (`exposed`, a public name sent on to a
  node) names the node instead of its address. nginx asks the master's own Pi-hole for it, so a
  node's new address changes nothing on the master.
- **A desktop or phone at home** with its VPN on asks the site's gateway first and gets LAN
  addresses; elsewhere it asks the masters, as today (decided on 8 December). A desktop puts the
  gateway first while it reports from that site.

## When something is gone

| Gone | What happens |
|---|---|
| The control node | Every server answers from the zone on its disk. Nothing changes until the control node is back. |
| The master | The site's gateway answers the whole zone; the machines at the site reach each other at their LAN addresses. The voters of a part's permission find each other by name there too. |
| One of two masters | Peers ask the other one, as today; the gateway answers in the other one's range. |
| The site's gateway | Its pair takes the moving address within seconds. Without a pair, machines ask the masters and get mesh addresses; the devices that use it lose names and the Internet until it is back. |

Where a resolver can keep old answers when no server answers (systemd-resolved's
`StaleRetentionSec=`, dnsmasq's `use-stale-cache`), kiwi-stack turns that on.

## Linked networks and public names

- **Linked networks**: a partner's names are never in this zone. Each master sends the partner's
  domain to the partner's DNS over the link, translated where the partner is seen under another
  domain ([federation.md](federation.md)), as today. A gateway sends partner domains to the
  masters. A partner that renames something changes nothing here.
- **Public names** are not in the zone, as today: a public name resolves through the Internet's
  DNS to the master's public address, at home and on the VPN too. A part wanted both ways has two
  names, a public one and one under the network's domain.

## What stays written into the machine, and why

1. The master's address or public name in each tunnel config (WireGuard's `Endpoint`): the tunnel
   comes before any name of the network can be asked. A master given by name is resolved on the
   machine's own Internet line, as today.
2. The addresses of the DNS servers themselves: the masters' mesh addresses and the gateway's LAN
   address (the moving address when there are two). A DNS server cannot be found by name.
3. The control node's name and address, in each machine's hosts file: the agent's way to its
   pieces and to the zone must not depend on the zone. When that address does not answer, the
   agent asks DNS for the name.
4. A machine's own names, pointing at itself (the hosts file, the containers' `extra_hosts`).
5. The rings' addresses in a disk's binding: the initramfs has no VPN and no DNS of the network.
   Step 2 binds the disk again when one changes.
6. Addresses in firewall and access rules (nftables, nginx's `allow` and `set_real_ip_from`):
   rules take addresses, mostly ranges. They travel in the pieces.

## The move, one machine at a time

1. The control node makes the zone beside today's copies. No machine changes.
2. A server moves when its agent reports that it takes the zone. Its render then leaves the
   records out of its names file, and kiwi-stack writes the view instead. A server has one or the
   other, never both: during a change dnsmasq would give both addresses. An apply over SSH sends
   the zone before the role (a RAM master has none after a boot), a switch sends the zone made
   then, and a gateway with two masters answers in the range of the first one that answers a ping.
3. A machine moves its resolver (the systemd-resolved settings above), and its hosts block shrinks
   to points 3 and 4. A machine that has moved no longer counts the records as read, so a changed
   name makes no new pieces for it (`Renderer.names_print`; a master, a gateway and a machine with
   the `dns` part still read them all). Built on 18 December.
4. `apply` keeps working all along. It renders each machine as moved or not, from the same data.
5. When every machine has moved, the copies go: the record lines of `fleet.hosts.j2`,
   `records_for_master`, the SSH push of `point_moving_name`, the full hosts block.

## Open points for building

- `gateway` requires `vpn-client` today (its `module.yaml`). With two masters a machine may run
  the `mesh` part instead, and the gateway must work with that too.
- A phone's WireGuard app takes one fixed list of DNS servers. How it asks the gateway only while
  it is at home is still to be worked out.

## The lab proof

On the engine lab (`tests/drills/engine-lab.sh`), with a second master and a site with two
gateways and a moving address:

1. A part's name and a machine's address are changed on the control node. Within a minute every
   machine, a desktop and a phone's config answer with the new address. Only the zone changed: no
   machine's bundle got a new checksum, and nobody typed anything.
2. Both masters are stopped. The machines at the site resolve each other at their LAN addresses
   and reach each other's parts.
3. The control node is stopped and both gateways are restarted. Every name still answers.
4. Master A is stopped. A desktop and a node at the site get addresses in B's range and connect.
5. Both gateways are removed from the fleet file. Recovery shows the site's error with
   **Add a gateway**, and the machines there still reach each other through the masters.
