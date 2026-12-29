# Several VPN groups per device

29 December 2026. Decided by the owner: a device may be in several VPN groups; what they allow is added up; blocked always wins;
a new device without a group reaches nothing; the ones that exist keep what they reach.

## The model
1. **A device keeps its address.** A new device gets it from the range of its first group, as today. More groups, fewer groups or other
   groups do not change it. Its groups stand in the network file beside the groups, only where they differ from the range's group:
   `vpn-server: { groups: {…}, member_of: { annas-phone: [family, staff] } }`. A file without `member_of` means what it means today.
2. **How the masters and nodes know it: by the device's own address.** kiwi-server works out one more entry per such device, with the
   subnet 10.8.5.7/32, and puts it before the ranges; the first entry that has the address decides everything about it. The rules stay
   "one source, one set of rules, one checksum", so the closed start, the spare file and the repair work for it as for a group.
   Not by its key: iptables does not see keys. Not by a range per combination: that would change the address.
3. **Whose groups count:** the device's entry in `member_of`; else the group of its range; else, in the range for devices without a
   group, nothing; else (the plain VPN range, devices from before) everything, as today.

## Allowed and blocked
- Today nothing says "blocked": a group only leaves things out. New per group: `block: [...]` in the words of `reach` (all, nodes, apps, a
  machine, cloud.papaya, papaya:22, an address, a linked network) and `internet`, `peers`, `admin`. A switch that is off (`internet: no`)
  is "not given here", not a block: another group may give it.
- A block counts for one group as well: everything except papaya.
- **At the master:** the blocks of all its groups stand first, before every ACCEPT. Always open stay: names (DNS), ping to the master, and
  answers to the control node.
- **At a node:** a service is a name in the node's own web server, so `node_rules` refuses it there by the device's address. Admin
  services count per group: a group with admin on papaya and one with every app give admin on papaya only, not everywhere.
- **A direct connection** at a site passes no master: a device with any block, or whose groups do not give the whole machine, has none.
  A PC or phone behind a gateway node gets the same lines as at the master (`carried_rules`).
- DNS answers do not depend on the group today; nothing to do. LAN groups are by place, one per device, and take `block` later ([firewall.md](firewall.md)).

## No group
- **A new device without a group** gets `member_of: {x: []}` and an address in a range that is closed already: the /24 below the boot names
  (10.8.239.0/24), with no VPN and no Internet, only names and a ping. The entry is the mark; the range closes the time before the next apply.
  Page and `device list` say *No group: nothing*, and *No group: everything* for a device from before.
  - Another VPN subnet: the same place in it (10.20.0.0/16: 10.20.239.0/24).
  - The /24 is taken by a group a person made: the next free one below it. A group made there later gives such a device nothing: its entry counts.
  - A VPN subnet of /20 or smaller (a /24) has no such place: "No group" is refused for a new device, with the reason. For one that is there, the
    entry works in every network.
  - Two masters: the second one's range for phones is translated 1:1 before the rules, so 10.9.239.0/24 is closed as 10.8.239.0/24 is, and so
    are single devices; a node's web server refuses both addresses.
- An existing one whose last tick goes gets `member_of: {x: []}`: nothing.
- **Nobody is locked out:** without a choice a device still gets the suggested group: the first device of a network `devices` (admin), later
  ones `family`. So do the wizard's own device, a phone joining by login, and a managed desktop. "No group" is chosen, never the
  result of a forgotten field. Taking the admin services from the last device that has them is refused.
- One-time keys (NAME-join) and machines are as before; `member_of` is for devices and desktops.

## Applies
- A change of a device's groups is a change of rules: the masters and the nodes whose web server refuses something else need an apply; the page
  offers it at the device. Until then the device's row says *Waits for Apply*, and Overview names the device and what was taken away. (Moving a device to another group had no apply, but a new address and a new config.)
- A removed device's address is not given again: the masters would treat its next owner as the old one until their apply.
- **A broken rules file:** as decided: the sources whose rules are missing or damaged stay closed, each on its own. A device with an entry
  of its own whose rules are refused is closed; it never falls back to its range's group. Names, the way to the control node and SSH for
  admins stay.

## The Internet's way out
Two groups name different exits (a master or a linked network): the first one in the device's list that names one decides; one that names
none does not count. The list's order is the owner's. The device's row on the page says which exit counts and from which group.

## Limits
- A linked network's `from` (which of our groups it serves) goes by our ranges: a device counts there for its range's group.
- About 30 rules per device with several groups, in one list: fine for tens of devices. For hundreds: sets, with the firewall ([firewall.md](firewall.md)).
