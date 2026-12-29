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
- A VPN group stores `block` beside `reach`. It accepts the same targets plus `internet`, `peers` and `admin`.
  Even a device in one group can have everything except papaya.
- On the page and in the app, each app on a machine, **Reach other devices**, **Internet egress** and **Admin services**
  have the same choices. **Allowed** grants access. **Not allowed** is the default and leaves the decision to other grants.
  **Blocked** overrides every grant. The group’s ⓘ says “Blocked wins over what another group of the device allows.”
- The text field for ports and linked networks accepts `papaya:22 !kiwi2`. It also keeps blocks with no choice of their own.
  The command keeps `--block`. A controller sends the list to the control node, including an empty list to clear it,
  and checks that the reply acknowledges it. The API saves group and device edits together or rolls them back on refusal.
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
- Check each device name before looking up its config. An override needs a readable VPN address from the config
  or, if absent, the first master's peer record. Stop on an error so the device cannot inherit a broader range.
- Refuse a change that would close the last admin group's or last admin device's way to the admin services or the control page.
- Changing memberships, editing a group's rules or enrolling outside the intended range can change what a device reaches.
  The page, app and command show **Waits for Apply** and name the access or blocks that can still count.
  Apply on every master and each node whose web rules changed.
- `secrets/devices/groups-wait.json` records the previous rules and last applied fingerprint separately for each affected
  machine. A missing or failed Apply leaves the warning in place. If a change is reversed halfway through, machines that
  applied it still need the reversal. Machines already using the desired rules need no further change.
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
