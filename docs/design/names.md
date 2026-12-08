# Names are asked, not copied (design, 8 December 2026)

Step 3 of [engine.md](engine.md). Today every machine carries a copy of every name of the
network, so one changed name or address means new pieces for nearly every machine. After this
step the names are one file, the **zone**: the network's DNS records, made on the control node
and fetched only by the machines that answer for names. Every other machine asks them for a name.
Designed, not built; it waits for the owner's word.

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

**Every `dns` part (Pi-hole) answers the zone**: each master's, and the **site's DNS server**,
which is the `dns` part of a node at that site. All of them get the same zone. Each one works
out its own view of it (which address it answers with) on its own machine, and writes that into
the names file dnsmasq reads already. dnsmasq reads the file again within a second; nothing
restarts.

| Server | Answers a name with |
|---|---|
| Master A | the address in A's range |
| Master B | the address in B's range |
| The site's DNS server | the LAN address for a machine with a fixed address at its own site (not for a name that answers on the mesh only); else the mesh address, in the range of a master that answers now |

- Every server answers the network's domain itself (`local=/home/`) and never sends it on. A
  node's Pi-hole stops sending it to the master. Names of the Internet go as today.
- Two nodes with the moving address ([basics-twice.md](basics-twice.md)) are one site's DNS
  server that survives one of them.
- A site with two or more machines and no `dns` part gets a warning in `validate` and on the
  page, with the offer to add it to one node. A machine alone at its site asks the masters.
- Answers carry a time to live (TTL) of 30 seconds: that is how long a resolver keeps one.

## Where the zone comes from, and how it travels

- **It is made in one place, the control node.** Until step 4 the renderer makes it as it makes
  the records today (`Renderer.scan`); after step 4, from the control node's data.
- **It is a third piece** beside the bundle and the secrets bundle, the same for the whole
  network, with one checksum. The control node's answer to a server's report carries a line of
  its own, `names SUM AT SIGNATURE`, signed with that machine's key as the `want` line is. An
  older agent passes over a line it does not know.
- **Only servers fetch it**: masters and machines with `dns`. The agent checks the checksum,
  keeps the zone on its disk beside the last one, and kiwi-stack writes the view.
- **A server's agent keeps one request open** for the zone (a long poll). The control node
  answers it when the zone changes, otherwise after a minute. A changed name is then answered
  everywhere within about a minute: seconds to the servers, then the 30 seconds of TTL. A switch
  of a part needs no SSH any more.
- Zone transfer (AXFR with NOTIFY) was looked at and set aside: dnsmasq cannot be a secondary
  server, and a transfer is not signed without TSIG keys on every server. The pull of step 2 is
  there and signed.

## What a machine and a part ask

- **A machine** asks through systemd-resolved, set up by kiwi-stack. Names under the network's
  domain (`Domains=~home`) go to its own Pi-hole when it has one, then its site's DNS server
  (the moving address, else the site's `dns` nodes), then the masters. Other names go as today.
  On Debian and Armbian, which do not install systemd-resolved by default, kiwi-stack installs it
  (Debian 12 packages it on its own).
- **A part** asks the stack's Pi-hole, as its containers do today, or the machine's resolver.
- **The master's door for a node open to the Internet** (`exposed`, a public name sent on to a
  node) names the node instead of its address. nginx asks the master's own Pi-hole for it, so a
  node's new address changes nothing on the master.
- **Desktops and phones** ask the masters over the VPN, as today.

## When something is gone

| Gone | What happens |
|---|---|
| The control node | Every server answers from the zone on its disk. Nothing changes until the control node is back. |
| The master | The site's DNS server answers the whole zone; the machines at the site reach each other at their LAN addresses. The voters of a part's permission find each other by name there too. |
| One of two masters | Peers ask the other one, as today; the site's DNS server answers in the other one's range. |
| The site's DNS server | Its pair takes the moving address within seconds. Without a pair, machines ask the masters and get mesh addresses: slower, still reachable. |

Where a resolver can keep old answers when no server answers (systemd-resolved's
`StaleRetentionSec=`, dnsmasq's `use-stale-cache`), kiwi-stack turns that on.

## Linked networks and public names

- **Linked networks**: a partner's names are never in this zone. Each master sends the partner's
  domain to the partner's DNS over the link, translated where the partner is seen under another
  domain ([federation.md](federation.md)), as today. A site's DNS server sends partner domains to
  the masters. A partner that renames something changes nothing here.
- **Public names** are not in the zone, as today: a public name resolves through the Internet's
  DNS to the master's public address, at home and on the VPN too. A part wanted both ways has two
  names, a public one and one under the network's domain.

## What stays written into the machine, and why

1. The master's address or public name in each tunnel config (WireGuard's `Endpoint`): the tunnel
   comes before any name of the network can be asked. A master given by name is resolved on the
   machine's own Internet line, as today.
2. The addresses of the DNS servers themselves: the masters' mesh addresses and the site's moving
   address. A DNS server cannot be found by name.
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
   other, never both: during a change dnsmasq would give both addresses.
3. A machine moves its resolver (the systemd-resolved settings above), and its hosts block shrinks
   to points 3 and 4. A machine that has moved no longer counts the records as read, so a changed
   name makes no new pieces for it.
4. `apply` keeps working all along. It renders each machine as moved or not, from the same data.
5. When every machine has moved, the copies go: the record lines of `fleet.hosts.j2`,
   `records_for_master`, the SSH push of `point_moving_name`, the full hosts block.

## The lab proof

On the engine lab (`tests/drills/engine-lab.sh`), with a second master and a site of two nodes
with `dns` and a moving address:

1. A part's name and a machine's address are changed on the control node. Within a minute every
   machine, a desktop and a phone's config answer with the new address. Only the zone changed: no
   machine's bundle got a new checksum, and nobody typed anything.
2. Both masters are stopped. The machines at the site resolve each other at their LAN addresses
   and reach each other's parts.
3. The control node is stopped and the site's DNS servers are restarted. Every name still answers.
4. Master A is stopped. A desktop and a node at the site get addresses in B's range and connect.

## Open questions for the owner

1. A site with two or more machines and no `dns` part: a warning and an offer, or `dns` added by itself?
2. systemd-resolved installed on Debian and Armbian machines, which lack it by default: yes?
3. A TTL of 30 seconds for the network's names: right, or longer for fewer questions?
4. With two masters, the site's DNS server answers in the range of a master that answers now: yes?
5. A desktop or phone at home with its VPN on asks the site's DNS server first (LAN addresses): yes?
