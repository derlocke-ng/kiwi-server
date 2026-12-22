# Another VPN subnet or domain for a network (design, 22 December 2026)

Status: a proposal, not built. Built is the preview (`kiwi-server renumber`, `move.py`), which
changes nothing. This page says what should follow it. It is less than the live move that
[federation.md](federation.md) sketches under "Moving a whole network".

## Proposed: set the network up anew, no live move

A network that needs another VPN subnet or another domain gets the new values written into its
fleet file, and is then set up again from that file, as a new network is. Nothing tries to keep
every tunnel and every name alive while the values change.

Why not a live move, with old and new valid side by side:

- **It cannot be done without drops with the parts of today.** A node's tunnel is gluetun, and its
  address is a value of that container: a second address recreates the container, and every
  container that shares its network starts again. A master with wg-easy gives a device one
  address.
- **The addressing is being rebuilt** ([one-address.md](one-address.md): one address per machine
  and device). A live move designed on today's addresses would be designed twice.
- **A domain is more than names.** Accounts binds passkeys to its web address, an XMPP address
  contains the domain, and people's own apps, calendars, shared links and git remotes carry the
  old names. Those do not follow a switch; they are set up again whichever way it is done.
- **It is rare,** and no network is in productive use that would have to stay up through it.

## What is to be built

1. **The preview stays** as the check before anything: each machine's new address and name, the
   groups' new subnets, what collides (a LAN, a LAN group, a linked network with the same
   subnet), whether the CA may sign the new domain.
2. **`renumber … --yes` writes the fleet file, and nothing else.** In one step, with a network
   backup before it:
   - the VPN subnet: `defaults.master.mesh_subnet`, each machine's `vpn_ip`, the VPN groups'
     subnets, and addresses written in access rules;
   - the domain: `domain`, after every generated password and every data disk's LUKS key that
     derives from a host name was pinned under the new name with the value it has, so that no
     secret changes with the name. The backups' repository names are pinned the same way.
   The file is replaced as a whole, so a power cut leaves the old one or the new one.
3. **Then the network is set up again,** in the order of a new one: the master, then each
   machine. A machine that is reached on site is applied over its address there and keeps its
   disk and its data. A machine that is installed anew gets its data back from its backups, as
   after any rebuild. The command says which of the two each machine needs.
4. **What people do afterwards,** listed by the preview already and by the command once more:
   - every device gets its new WireGuard config (its QR code on Devices);
   - every desktop and every controller joins again: a controller keeps the control node's
     address, which is another one now;
   - each linked network links again;
   - with a new domain and a CA that may sign the old one only: a new CA, imported once more.
5. **It says what it costs before it starts:** the network is down from the first machine to the
   last, and with a new domain every person's apps and links need the new names.

Tang bindings name an address on site or the master's public address, so no disk is bound
again, unless `unlock.via` names something inside the VPN.

## What is left of a live move

Nothing of it is built, and this page proposes not to build it. If it is wanted later, on the new
addressing, it has to solve what the review of the first draft of this page found:

- adding an address to a running tunnel on a node, or doing the announcement in each machine's
  maintenance window;
- a master with wg-easy, which has one address per device;
- timers that count machines and desktops only, never devices that stay on the old address;
- controllers that were off over the move and keep the old address of the control node;
- old names that keep answering, and redirect, until the owner ends it, not for a day;
- single sign-on: the accounts app taking both callback names before the first app switches;
- every place an address stands in the fleet file, and a way back that writes them back;
- a control node restored from a backup in the middle of a move it does not know of.

## Open, for the owner

1. Is setting the network up anew enough, as this page proposes, or is a live move wanted once
   the addressing is rebuilt?
2. A new domain is a new identity for Accounts (passkeys) and XMPP (addresses). Should the
   command refuse a new domain while one of them runs, or say so and go on?
