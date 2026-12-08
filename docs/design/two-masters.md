# Two masters, both in use (design, 7 December 2026)

The owner, 7 December 2026: two masters with two exits at once. Master A has one mesh range
(10.8.0.0/16), master B another (10.9.0.0/16). When one fails or restarts, every machine and
device still reaches the others. Both exit through Mullvad, each through a different server.
They are not two networks with a federation link: a link breaks when one end is down. "Self
sufficient, autonomous where it can, uptime as high as possible, dynamic and modular."

![Two masters](../images/two-masters.svg)

## What it is

- **Two hubs, one network.** A and B are two masters of the same fleet, each with its own
  WireGuard server, its own mesh range, its own Pi-hole, its own Tor and its own Mullvad exit.
  Neither is a standby of the other.
- **Every peer is on both.** A node, a desktop or a phone has one WireGuard key and two mesh
  addresses, one in each range (10.8.0.5 and 10.9.0.5). Each master knows the peer under its own
  address. A device added on the control page is enrolled on both.
- **Names answer by the master asked.** A's Pi-hole answers a name with the address in A's range,
  and B's Pi-hole with B's. A peer has both as DNS servers. When A fails, its resolver asks B, and
  the answers lead through B. No record is rewritten.
- **Exits.** A peer's exit is one master: per group (`exit: A` for one group, `B` for another), or
  the nearest. When its master is gone, a node or a desktop moves its exit to the other one by
  itself. A phone follows when the Kiwi app does it; the plain WireGuard app cannot.

## What has to change

| Part | Today | Two masters |
|---|---|---|
| Node's mesh tunnel | gluetun, which takes one WireGuard peer | the machine's own WireGuard (kernel): one interface, two peers, two addresses; gluetun stays for a part that exits through Mullvad itself |
| Parts behind the tunnel | the reverse proxy, Tor, the download station sit in gluetun's network | the reverse proxy listens on both mesh addresses; parts that need the exit keep their gluetun |
| Enroll | one wg-easy | both; the same key, an address in each range |
| DNS | one Pi-hole on the master knows every name | each master's Pi-hole answers in its range; the site's Pi-holes forward to both |
| Desktop agent | one NetworkManager connection | one connection with two peers; the agent moves the exit (as it follows a named master) |
| Phone | one config | two peers in one config; the exit on one; the Kiwi app moves it |
| Updates | masters one after the other | the same, and the network stays up: the other master carries it |
| Standby | a second machine with the same identity | still possible for each master; not needed for uptime any more |

## Order

1. **Lab proof (sh3):** one node with kernel WireGuard and two peers. Masters gate and gate-b,
   each with its own Mullvad server. A service on the node reached from a desktop through A, then
   through B while A is off, by name.
2. **The fleet's model:** `masters: [A, B]` with their ranges; enroll on both; the node's mesh
   tunnel; DNS per master.
3. **Desktops and the exit move;** the access rules (groups) per range.
4. **Phones:** the config with two peers; the Kiwi app's exit move.
5. **Move the test network over,** then the live one.

## Lab proof (7 December 2026)

`tests/drills/two-masters-lab.sh` on the lab: A is gate (wg-easy, 10.59.0.0/16), B is gateb (the
machine's own WireGuard by systemd-networkd, 10.60.0.0/16, dnsmasq answering in B's range). The node
deb2 got a kernel WireGuard interface with a peer on each master; the desktop desk1 a second
connection, to B. From the desktop, `https://pastebin.lab` (a site on deb2) by name:

| | answer | HTTP |
|---|---|---|
| A and B on | 10.60.0.21 | 200 |
| A's VPN server stopped | 10.60.0.21 | 200 |
| B's WireGuard down | 10.59.0.3 | 200 |

What it showed:

- Each route of the node needs its own source address (`PreferredSource`): a master drops what
  comes from the other master's range.
- On the desktop both connections need the same DNS priority. The agent gives the network's
  connection −50 so that every name goes to the network's DNS; a negative priority makes it the
  only one, and B's DNS server was left out until it had −50 too.
- The node's kernel interface and its gluetun ran side by side (the route through gluetun first).

## Built (7 December 2026)

Step 2, the model, on the lab network with both masters set up by kiwi-server:

```yaml
defaults:
  master: { mesh_subnet: 10.59.0.0/16 }
hosts:
  gate:  { role: master, ... }
  gateb: { role: master, master: { mesh_subnet: 10.60.0.0/16, ... } }
  deb2:  { role: node, node: { modules: [mesh, reverse-proxy, ...] } }
```

- The fleet knows its masters in use; their ranges may not overlap. A second master's VPN server
  settings (its address, the clients' and the groups' ranges) are put at the same places in its own
  range.
- `enroll` gives a machine or a device a place on each master: `NAME.conf` and `NAME@MASTER.conf`.
- The `mesh` part (kiwi-modules 0.150.0): the node's kernel WireGuard interface per master; kiwi-stack
  0.9.49 drops the route into a VPN client that is gone.
- Each master's Pi-hole answers in its own range.
- A desktop's profile carries the second config; its agent (14) makes a second connection with the
  same DNS priority.

The lab check (`tests/drills/two-masters-lab.sh check`): A's VPN server stopped, the site answered
through B at once; B's stopped, through A after 8 s.

### Phones (7 December 2026)

A phone has one WireGuard interface, so it has one key on both masters: `enroll` gives the second
master's wg-easy the key the first one made. wg-easy has no call for it, so its state file is changed
and the running VPN server takes the key the way wg-easy changes it itself (`wg syncconf`), with no
restart (8 December 2026, see [The phone's VPN](phone-vpn.md)). The phone's one config (`secrets/devices/NAME.conf`, the page's
QR code):

```ini
[Interface]
Address = 10.59.5.4/16, 10.60.5.3/16     # each at its range's size: what goes to B's range leaves from B's address
DNS = 10.59.0.1, 10.60.0.1
[Peer]                                   # A: its range, the linked networks, the Internet when it goes through the VPN
AllowedIPs = 10.59.0.0/16
[Peer]                                   # B: its range
AllowedIPs = 10.60.0.0/16
```

Lab (`two-masters-lab.sh phone phone1`, then `phone-check`: the config in an empty network namespace,
the phone's resolver asking the next DNS server when the first does not answer):

| | answer | HTTP | leaves from |
|---|---|---|---|
| A and B on | 10.59.0.3 | 200 | 10.59.5.4 |
| A's VPN server stopped | 10.60.0.2 | 200, 23 s | 10.60.5.3 |
| B's VPN server stopped | 10.59.0.3 | 200 | 10.59.5.4 |

Found: after A's VPN server started again, its range answered only after more than a minute. A node
behind a NAT sends keepalives only, and those do not make WireGuard shake hands anew: the master,
which lost the session, waits for the node's next key renewal (2 minutes).

On the phone: WG Tunnel (MIT, F-Droid and Play) takes the config, switches it on by itself on mobile
data and off on Wi-Fi names marked as trusted, and lets another app start or stop a tunnel by name
with a key it shows. Android's own VPN settings have no WireGuard. What WG Tunnel cannot do: move the
Internet to the other master when the first is gone, and follow a changed config without a new scan.

### A desktop's Internet (8 December 2026)

A desktop that sends everything through the VPN has a connection per master. The first carries the
Internet; the second could (its peer takes 0.0.0.0/0) but has no default route (never-default). The
agent (16) asks each master every minute through its own connection; when the first does not answer
and the second does, the second gets the default route, and back when the first answers again.

Found in the lab on the way:

- With the Internet through A, B's own WireGuard packets went into A's tunnel (B saw desk1 come from
  A's address) and died with A. Both connections carry one fwmark now.
- A connection that sends everything has no route to its own range once the other has the Internet:
  each config names its master's range as well.
- `nmcli device reapply` drops a peer's preshared key: the agent brings a connection up again instead.
- A master whose VPN server was stopped kept tracking a peer's tries without the forward to the
  container: the peer was never heard again. kiwi-modules 0.152.1 forgets unanswered UDP after 3 s.

### The exit per group (8 December 2026)

A group names the master its Internet goes through; without it, the network's first master:

```yaml
defaults:
  master:
    vpn-server:
      groups:
        family: { subnet: 10.59.5.0/24, reach: [apps], exit: gateb }
```

- `kiwi-server access FLEET family --exit gateb` writes it; naming the first master takes it away. The
  groups are the first master's, by a peer's address there; with two masters `access` writes them into the
  defaults (from the first master's own block too), so both have them, and `validate` warns about groups on
  one master alone. An exit that is no master in use is refused.
- A phone: its one config lists the exit's peer first, with the Internet, and its address there first (what
  leaves for the Internet leaves from it). When the exit changes, the configs of the group's phones are
  re-ordered at once, without asking a master; the phone needs its config again.
- A desktop: its profile's first connection (`vpn`) is to the exit, the second (`vpn_b`) to the other
  master. The agent works as before: when the exit does not answer, the Internet goes to the other one.
  Agent 18 reports that master's address (`exit_via`): `a` and `b` say only which connection. When the
  order changes, the new first connection takes the Internet at once.
- Nodes keep their own way to the Internet.
- The page and the app: *Internet through* per group in Access rules, only with two masters in use.

Not tried on machines yet.

### The control page's view (8 December 2026)

The page and the app show both masters where it matters ([control.md](../control.md#two-masters)): Home
with each master's range and whether it answers, the Machines table with the ranges, a machine's address
on each master, a device's addresses and the master of its first peer, and a desktop's Internet as its
agent reports it (agent 18: `exit_via`, the master's address; agent 17: `exit a|b`). Nothing is asked for
it: the page reads the listing (`masters`, a machine's `places`, the groups' `exits`), the device configs
and the agents' reports. With one master nothing of it shows.

A control node with a place on one master only (vpn-client without the mesh part) gets a warning in
`validate`, on its Settings in the app and on Recovery: when that master is gone, desktops, phones and
people's browsers lose the control page (lab, 8 December 2026: a desktop could not fetch a corrected profile).

Not built yet: the Kiwi app's tunnel (another session).

## Decided

- The owner, 7 December 2026: the node's mesh in the machine's own kernel WireGuard (written by
  kiwi-stack as systemd-networkd files), gluetun for the Mullvad exits, wg-easy on the masters.

## To decide

- A peer behind a master's group rules: groups apply on both masters, so their ranges are kept in
  step (10.8.5.0/24 and 10.9.5.0/24 for `family`).
