# Renumbering a network: another VPN subnet, another domain (design, 22 December 2026)

Status: designed, not built. Built is the preview (`kiwi-server renumber`, `move.py`, 2.237.0), which
changes nothing. This page says how the change itself would run. It follows the way a master's
WireGuard key is rotated ([rotate-ca-vpn.md](rotate-ca-vpn.md)): announce, switch, finish, with a
way back until the finish. It works out the list under "Moving a whole network" in
[federation.md](federation.md).

## Why, and when

A network gets a VPN subnet and a domain at its first run (10.8.0.0/16 and `home` unless chosen).
Both can turn out wrong later: a linked network or an office LAN has the same subnet, or `home`
was the wrong name for a company. Rare, and for the whole network at once, so it must not cut
anyone off and it must be possible to go back.

## What the preview covers today

`kiwi-server renumber <network> --vpn-subnet 10.42.0.0/16 --domain internal` lists, and refuses
what cannot work:

- each machine's new VPN address and host name, and each VPN group's new subnet;
- the generated passwords and the data disks' LUKS keys that derive from a host name (they would
  be pinned first, so none changes);
- the devices that need a new WireGuard config, and the linked networks that have to link again;
- whether the CA has to be replaced (a CA that may sign names under the old domain only);
- refused: a VPN subnet that is no private IPv4 /16, that is the present one, or that overlaps a
  LAN or a LAN group of the network; a domain that cannot work.

It does not look at: a second master in use (it has a VPN subnet of its own), access rules written
as addresses, apps that keep their own name inside their data, and the backups' repository names.
The change has to.

## Two moves, one after the other

The VPN subnet and the domain can be asked for together. They run as two moves, the VPN subnet
first: it needs nothing from people until its finish, and it leaves names alone. The domain
second: it touches certificates and apps. Each has its own switch, finish and way back. A move
is refused while the other one, or a key rotation, is under way.

The control node runs both, as it runs a rotation. The machines take every step with their
pieces ([engine.md](engine.md)): nobody applies anything by hand. Without a control node it is
not offered.

## The VPN subnet

Unlike a WireGuard key, an address can be had twice. So old and new are both valid from the
announcement to the finish, and no tunnel drops.

1. **Check and keep.** The preview's checks; any problem ends it here. A network backup is made.
2. **Announce.** The master's VPN server gets the new subnet beside the old one: its own second
   address, and for each machine, desktop and device the new address beside the old one in what
   it accepts. Each machine's pieces and each desktop's profile name both addresses. Names still
   answer with the old addresses. Nothing restarts.
3. **Switch,** once every machine and desktop that was set up has reported both addresses, in the
   master's maintenance window (*Switch now*: at once, and waiting for nobody). The network's
   names answer with the new addresses, and the access rules name the new subnets beside the old
   ones. `defaults.master.mesh_subnet` in the fleet file is the new one from here on; the old one
   stands in the move's own record.
4. **Finish,** a day after nothing answers on an old address any more (*Finish now*: at once).
   The old subnet leaves the master, the pieces, the profiles and the rules. Refused while one of
   those under [Who a finish waits for](#who-a-finish-waits-for) is behind.

**Two masters in use.** Each has its own VPN subnet ([two-masters.md](two-masters.md)).
`--master NAME` says whose subnet moves; without it, the first master's. The other master's
tunnels stay as they are, so a machine with a tunnel to each keeps one untouched way throughout.

## The domain

Every host name changes, and with it what derives from a name.

1. **Check and keep.** As above. Then every generated password and every data disk's LUKS key
   that derives from a host name is pinned under the new name with the value it has. From here
   on no secret depends on which name is in use. The backups' repositories keep their names: the
   name is pinned too, nothing is copied.
2. **The CA.** When the CA may sign names under the old domain only, a CA that may sign both is
   rotated in first, with the rotation that exists, and finished. Devices import it once. A CA
   without that limit stays.
3. **Announce.** The network's names are served under both domains. Each machine's certificate
   names both, and so does its SSH host certificate. The apps still call themselves by the old
   name.
4. **Switch.** Each app takes its new name, machine by machine in its maintenance window: its
   proxy, its own settings, single sign-on between the apps. The fleet file's `domain` is the new
   one. The old names keep answering and lead to the same apps.
5. **Finish,** a day after every machine runs under the new name. The old names leave the zone
   and the certificates.

## A machine that is off

It misses nothing while it is off: the pieces wait on the control node, and a machine asks when
it is back.

- **Back before the finish:** its tunnel still works with its old address and its old name. It
  fetches its pieces and follows within a minute.
- **Still off at the finish:** the finish is refused and names it. That is the point of waiting:
  a machine that comes back to a master that no longer accepts its address is cut off.
- **Gone for good, or to be installed anew:** `--skip NAME` leaves it out, as in a rotation. If
  it does come back, it has no tunnel. It is applied once over its LAN address, or rebuilt.

A desktop is treated as a machine. A machine that was never set up waits for nobody: its install
media are made anew.

## Devices

- **A phone with Kiwi** fetches its config from the control node, which gives it a checksum to
  notice a change by (`sum` in `GET /api/devices/NAME`). It is meant to follow without a person;
  that Kiwi takes a config with another address without a person is to be tried before this is built.
- **A device with only a WireGuard app, and a router,** needs its new config once: the QR code
  on Devices, or the router's script run again. Until the finish its old address works. The
  move's row lists these devices from the announcement on.
- **A device whose key was made on the device** has no config the network can hand over whole:
  the page shows the two lines to change.

The finish does not wait for devices without Kiwi. It names them, and each one left behind has
no VPN until it takes its new config. Nothing else is lost.

## Linked networks

A linked network knows this network's VPN subnet, groups, domain, DNS address and CA from the
link file. After a move those are wrong on its side.

- At the announcement a new link file is made for each linked network, with old and new values.
  Networks of the same person (both fleet files on one controller) are linked again by the move
  itself. A network run by someone else gets the file as it got the first one.
- The finish waits for each linked network: a request from a new address has to pass the link.
  `--skip NAME` leaves one out; its sharing stops until it links again.
- A linked network that has the new VPN subnet itself is translated at the link, as two networks
  with the same subnet are today. The preview says so.

The link's own key does not change, so the link itself stays up throughout.

## Who a finish waits for

As in a rotation, refused with a list that says why:

- a machine or desktop that has not reported the new address (or the new name), or has not
  reported since the control node started;
- a master or standby master whose VPN server does not answer on the new subnet;
- the domain: a machine whose apps still wait for their maintenance window;
- a linked network that does not answer through the link from a new address.

## How to go back

| When | Back |
|---|---|
| before the switch | **Cancel**: the announcement leaves. Nothing else was changed; the pins stay and harm nothing |
| after the switch, before the finish | **Back**: names answer with the old addresses again (the apps take their old names again), and a day later the new side leaves. Nothing waits for devices, which never left the old side |
| after the finish | there is no back. It is a new move to the old values, with all its steps |

The network backup from step 1 is no way back once machines have followed: the network restored
from it would disagree with its machines.

## What a person sees

*Defaults*, under ⋮: **Renumber…**. It asks for the VPN subnet and the domain and shows the
preview. While a move is under way, Home has one row for it, as for a rotation: the step, who it
waits for, and **Switch now**, **Finish now**, **Back** or **Cancel**.

The commands, as proposed (only the first exists):

```text
kiwi-server renumber <network> --vpn-subnet 10.42.0.0/16            the preview, as today
kiwi-server renumber <network> --vpn-subnet 10.42.0.0/16 --yes      check, keep, announce
kiwi-server renumber <network> --switch | --finish | --back | --cancel
```

## Open, for the owner

1. **Apps that keep their name in their data.** Accounts (Kanidm) binds passkeys to its web
   address, and an XMPP address contains the domain. For these a new domain is a new identity.
   Either the move is refused while such an app runs, or these apps keep their old names for
   good. Each module would say which it is.
2. **Should a finish wait for devices without Kiwi?** This page says no.
3. **Subnets that are no /16.** The preview takes a /16 only.

## To build, in this order

The VPN subnet first, and tried on the lab network with a machine switched off across the finish
and one linked network. The domain after it.
