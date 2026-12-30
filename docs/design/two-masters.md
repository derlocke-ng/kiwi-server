# Two masters, both in use (design, 7 December 2026)

The owner, 7 December 2026: two masters with two exits at once. Master A has one VPN subnet
(10.8.0.0/16), master B another (10.9.0.0/16). When one fails or restarts, every machine and
device still reaches the others. Both exit through Mullvad, each through a different server.
They are not two linked networks: the link between two networks breaks when one end is down. "Self
sufficient, autonomous where it can, uptime as high as possible, dynamic and modular."

![Two masters](../images/two-masters.svg)

## What it is

- **Two masters, one network.** A and B are two masters of the same network, each with its own
  VPN server and keys, a range of its own for phones, its own Pi-hole, its own Tor and its own Mullvad exit.
  Neither is a standby master of the other.
- **Everything on the VPN is on both.** A node, a desktop or a phone has one WireGuard key and, since
  December 2026, one VPN address, the same on both masters ([one-address.md](one-address.md)). A device
  added on the control page is added on both masters.
- **A name has one address.** Both masters' Pi-holes answer it. A machine or device on the VPN has both
  as DNS servers. When A fails, its resolver asks B, and a machine's route to the VPN subnet moves to B.
  The second master keeps a range of its own (10.9.0.0/16) for phones with the plain WireGuard app, which
  it translates. What this page says further down of an address in each master's VPN subnet is how it was
  built first.
- **Exits.** The exit of a machine or device (the master its Internet traffic leaves through) is one master: per
  group (`exit: A` for one group, `B` for another), or the nearest. When its master is gone, a node
  or a desktop moves its exit to the other one by itself. A phone follows when Kiwi, the Android
  app, does it; the plain WireGuard app cannot.

## What has to change

| What | Today | Two masters |
|---|---|---|
| Node's VPN tunnel | gluetun, which takes one WireGuard peer | the machine's own WireGuard (kernel): one interface, two peers, two addresses; gluetun stays for an app that exits through Mullvad itself |
| Apps behind the tunnel | the reverse proxy, Tor, the download client sit in gluetun's network | the reverse proxy listens on both VPN addresses; apps that need the exit keep their gluetun |
| Putting a machine or device on the VPN | one master | both; the same WireGuard key, an address in each VPN subnet |
| DNS | one Pi-hole on the master knows every name | each master's Pi-hole answers in its VPN subnet; the site's Pi-holes forward to both |
| A desktop's machine agent (the background service that reports and runs jobs) | one NetworkManager VPN connection | one VPN connection with two peers; the machine agent moves the exit (as it follows a named master) |
| Phone | one WireGuard config | two peers in one WireGuard config; the exit on one; Kiwi moves it |
| Updates | masters one after the other | the same, and the network stays up: the other master carries it |
| Standby master | a second machine with the same identity | still possible for each master; not needed for uptime any more |

## Order

1. **Lab proof (sh3):** one node with kernel WireGuard and two peers. Masters gate and gate-b,
   each with its own Mullvad server. A service on the node reached from a desktop through A, then
   through B while A is off, by name.
2. **The fleet file's model:** `masters: [A, B]` with their VPN subnets; each machine and device on both; the
   node's VPN tunnel; DNS per master.
3. **Desktops and the exit move;** the access rules (groups) per VPN subnet.
4. **Phones:** the WireGuard config with two peers; Kiwi's exit move.
5. **Move the test network over,** then the live one.

## Lab proof (7 December 2026)

`tests/drills/two-masters-lab.sh` on the lab: A is gate (WireGuard, 10.59.0.0/16), B is gateb (the
machine's own WireGuard by systemd-networkd, 10.60.0.0/16, dnsmasq answering in B's VPN subnet).
The node deb2 got a kernel WireGuard interface with a peer on each master; the desktop desk1 a
second VPN connection, to B. From the desktop, `https://pastebin.lab` (a service on deb2) by name:

| | answer | HTTP |
|---|---|---|
| A and B on | 10.60.0.21 | 200 |
| A's VPN server stopped | 10.60.0.21 | 200 |
| B's WireGuard down | 10.59.0.3 | 200 |

What it showed:

- Each route of the node needs its own source address (`PreferredSource`): a master drops what
  comes from the other master's VPN subnet.
- On the desktop both VPN connections need the same DNS priority. The machine agent gives the
  network's VPN connection −50 so that every name goes to the network's DNS; a negative priority
  makes it the only one, and B's DNS server was left out until it had −50 too.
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

- The network knows its masters in use; their VPN subnets may not overlap. A second master's VPN
  server settings (its address, the VPN subnets of its devices and of the groups) are put at the same
  places in its own VPN subnet.
- `enroll` puts a machine or a device on the VPN of each master: `NAME.conf` and `NAME@MASTER.conf`.
- The `mesh` app (kiwi-modules 0.150.0): the node's kernel WireGuard interface per master;
  kiwi-stack 0.9.49 drops the route into a VPN client that is gone.
- Each master's Pi-hole answers in its own VPN subnet.
- A desktop's profile carries the second WireGuard config; its machine agent (version 14) makes a
  second VPN connection with the same DNS priority.

The lab check (`tests/drills/two-masters-lab.sh check`): A's VPN server stopped, the service
answered through B at once; B's stopped, through A after 8 s.

### Phones (7 December 2026)

A phone has one WireGuard interface and one key on both masters. Each master loads the
public key with `wg syncconf` (see [The phone's VPN](phone-vpn.md)).
The phone's one WireGuard config (`secrets/devices/NAME.conf`, the control page's QR code):

```ini
[Interface]
Address = 10.59.5.4/16, 10.60.5.3/16     # each at its range's size: what goes to B's range leaves from B's address
DNS = 10.59.0.1, 10.60.0.1
[Peer]                                   # A: its range, the linked networks, the Internet when it goes through the VPN
AllowedIPs = 10.59.0.0/16
[Peer]                                   # B: its range
AllowedIPs = 10.60.0.0/16
```

Lab (`two-masters-lab.sh phone phone1`, then `phone-check`: the WireGuard config in an empty
network namespace, the phone's resolver asking the next DNS server when the first does not answer):

| | answer | HTTP | leaves from |
|---|---|---|---|
| A and B on | 10.59.0.3 | 200 | 10.59.5.4 |
| A's VPN server stopped | 10.60.0.2 | 200, 23 s | 10.60.5.3 |
| B's VPN server stopped | 10.59.0.3 | 200 | 10.59.5.4 |

Found: after A's VPN server started again, its VPN subnet answered only after more than a minute.
A node behind a NAT sends keepalives only, and those do not make WireGuard shake hands anew: the
master, which lost the session, waits for the node's next session key renewal (2 minutes).

On the phone: WG Tunnel (MIT, F-Droid and Play) takes the WireGuard config, switches it on by
itself on mobile data and off on Wi-Fi names marked as trusted, and lets another Android app start
or stop a tunnel by name with a key it shows. Android's own VPN settings have no WireGuard. What WG
Tunnel cannot do: move the Internet to the other master when the first is gone, and follow a
changed WireGuard config without a new scan of its QR code.

### A desktop's Internet (8 December 2026)

A desktop in full tunnel (all its traffic through the VPN) has a VPN connection per master. The
first carries the Internet; the second could (its peer takes 0.0.0.0/0) but has no default route
(never-default). The machine agent (version 16) asks each master every minute through its own VPN
connection; when the first does not answer and the second does, the second gets the default
route, and back when the first answers again.

Found in the lab on the way:

- With the Internet through A, B's own WireGuard packets went into A's tunnel (B saw desk1 come from
  A's address) and were lost with A. Both VPN connections carry one fwmark now.
- A VPN connection in full tunnel has no route to its own VPN subnet once the other has the
  Internet: each WireGuard config names its master's VPN subnet as well.
- `nmcli device reapply` drops a peer's pre-shared key: the machine agent brings a VPN connection up
  again instead.
- A master whose VPN server was stopped kept tracking a peer's tries without the forward to the
  container: no packet of the peer arrived again. kiwi-modules 0.152.1 forgets unanswered UDP
  after 3 s.

### Auto-connect (18 December 2026)

Until machine agent 32, a desktop with kiwi-killswitch never moved its exit: the kill switch's
network file (version 1) named one VPN connection and let out only that master, and the machine
agent's move ran only without the kill switch. The owner, 18 December 2026: "a proper change
mechanism … if it is enabled, probably enabled by default, so that if we change location it can
properly enable the VPN and change the kill switch properly". Backlog 196.

- **Who does what.** The machine agent decides; the kill switch only protects. kiwi-killswitch
  0.4.0 reads a network file version 2 (its docs/network-masters.md) with every master's
  connection, VPN subnets and DNS servers. It accepts any of them as the exit, so a switch of
  master needs no new firewall rules, and it changes none of the masters' connections.
- **The profile** carries version 1 as before (`killswitch`), and beside it, with two masters,
  version 2 (`killswitch2`), the masters (`master a|b NAME DNS`) and the network's gateways with
  their check address (`gateway IP MACS CHECKS NAME`). The agent writes version 2 where the kill
  switch's status names `network_version`, else version 1. With one master the profile is as
  before, apart from the agent's version.
- **No master has domains of its own** in version 2: each master's DNS answers every name of the
  network in its own VPN subnet (above), so a domain tied to one master would fail with it.
- **The watch** (`kiwi-client-watch.service`, `kiwi-client-agent watch`) follows
  `nmcli monitor`, looks whole every 15 seconds and reads the byte counters every 3 seconds (since agent
  51 it looks whole only when something changed, and sends an echo every 2 seconds: `same` and `still`). It
  reads the kill switch's mode (`kiwi-killswitch status`) and keeps both connections up in `full`
  and `network`. When the mode becomes `own` or `off` it takes them down once (autoconnect off
  too, so a resume does not bring them back); then they are the person's, and the one the person
  protects in `own` (the status's `vpn`) is never touched. It moves the default route, asking
  NetworkManager each whole look which connection has it, so that one lost by both is put right.
  A dead master is found as Kiwi on a phone finds it (kiwi-app's `Answers.kt`): traffic out of
  its connection and nothing back, its DNS server asked through that connection, and after 15
  seconds the other master takes over if it answers within 2 seconds. With split tunnel and on
  the gateway's LAN the same moves `prefer`, the master that gets every name.
- **Version 1 again** when the kill switch is removed, or refuses version 2 (0.3.x has no
  `network_version` and then no policy at all; 0.4 says why in `network_error`): at once, from the
  version 1 kept beside it, and the profile once more. A refused file version 2 is not tried
  again until the network changes it. The watch and the profile's apply take turns (one lock).
- **Home by more than an address.** On a LAN whose router is a gateway with one of its MAC
  addresses, the agent connects as root, out of that card, to the control page at the control
  node's static LAN address, and checks its certificate against the network's CA. Only then it
  writes `verified` (gateway, card, the card's NetworkManager activation and NetworkManager's run,
  `nm_invocation`, which kiwi-killswitch 0.4.1 requires), and the gateway carries the Internet. The
  kill switch opens exactly that address and port for root until the LAN is checked; a new
  activation ends the record on both sides. NetworkManager numbers its activations from 1 again
  after a start, so the record lives in RAM with the boot and NetworkManager's run, and leaves the
  kill switch's file when the watch starts and stops (`ExecStopPost`) and with the next minute's
  report after a boot. kiwi-killswitch 0.4.1's status adds `network_master_states` and
  `network_gateway` for Kiwi Agent.
- **The setting.** `auto_connect: false` in the desktop's block turns it off: version 1 and the
  move once a minute, as before. On the desktop's *Settings* in Kiwi Server and on the control
  page, and with `desktop set … auto_connect=no`.

Tested against stand-ins (`tests/test_auto_connect.py`); not tried on machines yet.

### Version 2 only, with one master too (22 December 2026)

Version 1 of the kill switch's file let a gateway stand in for the VPN by its address and MAC
address, which any LAN can copy (the security scan's K1 and K3). Machine agent 39 writes version
2 for every desktop on the VPN, with one master as with two, and no version 1. What the points
above say about version 1, about a kill switch that refuses version 2, and about a profile that
differs with one master no longer holds:

- **The profile** carries `killswitch` (the file version 2), `master a|b NAME DNS DOMAIN ADDRESS OWN`
  (where its connection reaches the master, and the master's own VPN address, asked at home: [pc-at-home.md](pc-at-home.md)),
  `gateway IP MACS CHECKS NAME`, and `auto_connect off` when the desktop's block says so.
- **The masters' connections are the agent's** in every case, also without kiwi-killswitch:
  each routes its master's VPN subnet and may carry the Internet, and `never-default` decides
  whether it does.
- **kiwi-killswitch 0.4.4 is needed.** The agent tells an older one by its status (no
  `network_gateway`) or by the version kiwi installed, says so in its journal and its report
  (`killswitch old`), and writes no `verified` for it.
- **Auto-connect off** stops the watch. The minute's report looks instead: the mode, the exit,
  the LAN.
- **The kill switch's status** is read when the kill switch signals (`Changed` on the system
  bus, or its bus name with a new owner), every 5 minutes, and with every look while `busctl
  monitor` does not run.
- **The gateway carries the Internet** only after the kill switch's status says `trusted`. The
  master keeps the default route until then, so there is no moment without either.
- **A second place to check:** the gateway's own page, `ADDRESS:443=NAME` in the profile's
  `gateway` line, where NAME is the name its certificate carries.
- **`leave`** removes the kill switch's file.

### kiwi-killswitch 0.4.5 (22 December 2026)

Machine agent 41. What the section above says about 0.4.4 and about how the agent tells the kill
switch's version no longer holds:

- **kiwi-killswitch 0.4.5 is needed.** Its status names its version (`version`, in every status,
  also before the kill switch has read the network's file). The agent reads that key and nothing
  else; a status without it is an older kill switch's.
- **The limits of the file** are 0.4.5's: 8 masters, 64 ranges and 8 DNS servers for one master,
  256 gateways, 16 MAC addresses and 4 check addresses at one gateway, 256 KiB. They are constants
  in one place (`KS_…` in `clientagent.py`).
- **`link_losses` in the agent's record.** `verified` carries the sum of `carrier_down_count` of
  the network card and of the cards directly under it (`lower_*`), a JSON number. The agent reads
  it before it checks the certificate and writes that value. It is part of what the agent keeps
  of its check, so a lost link makes the agent check again. Why: NetworkManager keeps an
  activation when a cable is out for a few seconds, so a check of one LAN still counted after
  the desktop was plugged into another (kiwi-killswitch 0.4.5's changelog).
- **The check is repeated** while the record stands (every 60 seconds in agent 41, every 20
  seconds since agent 43, below). Why: a LAN swapped behind a switch leaves the card's link up,
  and the other router can have the gateway's address and MAC address. Only the certificate
  tells the two apart.

### The kill switch's drills (22 December 2026)

Machine agent 43, after kiwi-killswitch's own drills against agent 39:

- **The kill switch's file is compared itself.** The agent compared what it wanted with a
  checksum it kept of its last write, and only looked whether the file was empty. Another valid
  file in its place, and a symbolic link, stayed. Now `ks_put` compares the file (content, owner,
  mode) with every report and every whole look, removes a link, and writes the file by a rename.
- **A VPN connection that NetworkManager lost** was made again only with a profile, which the
  agent fetches through the VPN. The agent keeps the profile's lines that make the connections
  (`vpn.profile` in its state folder, mode 0600: the same WireGuard keys NetworkManager keeps in
  its connection files) and makes a missing connection again at the next look (`conns_again`).
  A master that is named is made again at the address it last had when its name has none.
- **A master that is gone without a word.** The tunnels' byte counters took 30 seconds and more.
  Now `pick` sends an ICMP echo to the master where its connection reaches it (`master … ADDRESS` in the
  profile, the fifth field) through that connection with every look, 2 seconds apart, counted
  from when the look before began. Three in a row without an answer, and the other master takes
  over if it answers one. Only an echo counts: a check that falls back to TCP takes a refusal
  for an answer. A master that answers no echo is asked at a whole look whether it stops in a
  moment (`_kiwi-leaving`), and then left at once.
- **The check of a LAN is repeated every 20 seconds** while its record stands, and the watch's
  whole look comes every 20 seconds then. `gw_answers` tells three results apart: the network's
  certificate, no answer at all (the record ends the second time in a row), and an answer
  without the network's certificate (the record ends at once).

### The full test on a managed desktop (22 December 2026)

Machine agent 44, after every way to break the kill switch was tried on a managed desktop with two
masters. What the sections above say about Auto-connect off no longer holds:

- **The watch always runs.** Auto-connect only decides whether the VPN is moved, to the other
  master or to the network's gateway. Off, the first master carries the Internet on every LAN and
  no LAN is checked. The kill switch's mode is followed at once in both cases.
- **A connection that is not as its profile made it** is made again at the next whole look. The
  agent keeps a checksum of what makes the connection the profile's (`vpn.made`, `vpn-b.made`:
  the keys, the master's server, the ranges, the pre-shared key, the kill switch's mark) and
  compares NetworkManager's file with it. Why: with the server set to another address, WireGuard
  packets went there, and the kill switch, which reads the server from the connection, said
  `protected`. `autoconnect` is read from the file as well, not from what the agent set last.
- **In `off` every master's connection goes down.** The kill switch's status names the first
  master's connection as `vpn` in `off` too, and the agent took it for the one its person protects.
- **A panic is root's way out and stays.** `kiwi-killswitch panic` sets the network's file aside by
  the SHA-256 of its bytes (`network_aside` in the status), so any write ends it, also one that
  changes only the agent's own part (`prefer`, `verified`). While it is set aside, the agent keeps
  the file byte for byte until the network's part of it changes, and reports `killswitch aside
  SINCE`. A file that somebody else changed is still put back.
- **A stopped `kiwi-killswitchd`** is reported (`killswitch stopped`) and, on a managed desktop,
  started with the report after that, while its table `inet kiwi_ks` is loaded. A plain stop leaves
  the table, `panic` removes it: a panic that cannot be saved on a full or read-only disk leaves
  the service stopped, and it stays so. Not at once, because `panic` stops the service before it
  removes the table.
- **Neither master answers:** the count of missed echoes starts again. It ran on while the network
  card was off, and the first master was left 1.4 s after the link was back.
- **Tailscale** is stopped and masked on a managed desktop. `tailscaled` was what sent traffic
  from the LAN address whenever the firewall was open.

### A managed desktop's kill switch is installed by its agent (22 December 2026)

Machine agent 45. A freshly installed managed desktop had the network's locked file and no
kiwi-killswitch, so nothing enforced it.

- **`kiwi-client-agent ks-install`**, as root, on a managed desktop only. The minute's report
  starts it through `systemd-run` while the kill switch is missing or older than the agent needs
  (`ks_job`), so a download holds up neither the report nor the VPN.
- **kiwi-updater comes first**, for root and in its timer mode: nothing that a user's process
  starts makes root run it. The agent takes the copy in the OS image, or clones the repository and
  checks the newest release's tag against the release key that the agent carries.
- **The kill switch's release key is pinned** in `/etc/kiwi-updater/signers/` before the first
  install, and kiwi-updater runs with `--signed-only`. A key that root pinned already stays.
- **It arms itself** from the network's file, which is there before it.
- **Its app and Quick Settings switch are for the whole computer.** The people on a managed desktop
  run no scripts from their own folders (the roles' fapolicyd rules), so a copy in each home does not
  work. The agent makes `/etc/kiwi-killswitch/gui-for-all` before it installs, and kiwi-killswitch
  (0.5.0 or later) then keeps one copy under `/usr/local`. The agent adds the extension to GNOME's
  default list in dconf's system database.
- **`leave` removes neither**: the kill switch may be in use with the person's own connection.

### The tunnel on a managed desktop (22 December 2026)

Machine agent 46. An admin sets full or split tunnel for each managed desktop, and whether its person
may change it (`tunnel`, `tunnel_choice` in its block; before, `killswitch_mode`). The reason for a
forced full tunnel: everybody leaves through the company's exit.

| `tunnel`, `tunnel_choice` | `modes` | `default` | `choice` |
|---|---|---|---|
| `full`, false | `["full"]` | `full` | not there |
| `split`, false | `["network"]` | `network` | not there |
| `full` or `split`, true | `["full", "network"]` | the tunnel | `true` |
| `off` | `["off"]` | `off` | not there |

- **Always `locked: true`.** `choice` opens the pick between the file's modes and nothing else
  (kiwi-killswitch 0.5.0). It is written whatever the version: an older kill switch takes no notice
  of it and stays locked to `default`.
- **`gateways` stay in every case**, also for a forced full tunnel: in the office the trusted gateway
  carries the Internet, without the way through a master.
- **The person's pick is the kill switch's**, not in the file. The agent follows `network_mode`, as on
  any desktop, and reports it with `network_choice`.
- **Its WireGuard config** names the network's ranges in either tunnel, so changing the tunnel needs
  no new one.

### Enforce again (22 December 2026)

Machine agent 47. A panic is ended from the control page: the order `enforce`, signed as every order is, for a managed
desktop only (on a person's own, the kill switch is theirs). The agent starts the service when it is stopped, also
without its firewall table: the report alone starts it only while the table is loaded, because a panic can leave it
stopped on purpose. When the kill switch is set aside, the agent writes the network's file afresh, the same settings with one
more line end: a set-aside is of the file's exact bytes, so it ends. The agent never picks a mode (`kiwi-killswitch mode`), which
would keep the network's default as the person's own pick, and a default an admin changes later would not reach the desktop. What
a person who may choose had picked stays. The agent reads the status again and reports a failure when the kill switch is still set aside. The desktop needs a way to the control node for it. After a
panic it has one only where the control page is reachable without the masters' connections.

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
  groups are the first master's, by the VPN address of a machine or device there; with two masters `access` writes them
  into the defaults (from the first master's own block too), so both have them, and `validate` warns
  about groups on one master alone. An exit that is no master in use is refused.
- A phone: its one WireGuard config lists the exit's peer first, with the Internet, and its address
  there first (what leaves for the Internet leaves from it). When the exit changes, the WireGuard
  configs of the group's phones are re-ordered at once, without asking a master; the phone needs its
  WireGuard config again.
- A desktop: its profile's first VPN connection (`vpn`) is to the exit, the second (`vpn_b`) to the
  other master. The machine agent works as before: when the exit does not answer, the Internet goes
  to the other one. Machine agent 18 reports that master's address (`exit_via`): `a` and `b` say only
  which VPN connection. When the order changes, the new first VPN connection takes the Internet at
  once.
- Nodes keep their own way to the Internet.
- The control page and Kiwi Server: *Exit through* per group in Access rules, only with two masters
  in use.

Not tried on machines yet.

### The control page's view (8 December 2026)

The control page and Kiwi Server show both masters where it matters
([control.md](../control-reference.md#two-masters)): Home with each master's VPN subnet and whether it
answers, the Machines table with the VPN subnets, a machine's VPN address on each master, a
device's VPN addresses and the master its WireGuard config names first, and a desktop's Internet as its machine
agent reports it (machine agent 18: `exit_via`, the master's address; machine agent 17: `exit a|b`).
Nothing is asked for it: the control page reads the listing (`masters`, a machine's `places`, the
groups' `exits`), the devices' WireGuard configs and the machine agents' reports. With one master
nothing of it shows.

A control node that is on the VPN of one master only (vpn-client without the mesh app) gets a warning
in `validate`, on its Settings in Kiwi Server and on Recovery: when that master is gone, desktops,
phones and people's browsers lose the control page (lab, 8 December 2026: a desktop could not
fetch a corrected profile).

Not built yet: Kiwi's tunnel (another session).

### A master that stops on purpose (22 December 2026)

The owner, 19 December 2026: "it works seamlessly in the background without the user getting wind of it". A master that
fails is noticed after 15 seconds of silence; one that stops for an update need not be noticed at all.

- **It says so first.** Before its VPN server or its DNS stops (a restart of the machine, an update, an apply that restarts
  one of them, `kiwi-stack stop`), its Pi-hole answers every name with the address in the other master's VPN subnet, for 35
  seconds. An answer is kept for 30 (`local-ttl`), so whoever asks for names is on the other master by then: machines,
  desktops, and a phone with any WireGuard app. kiwi-stack does it (`ks_leave`), before a restart of the machine from
  `kiwi-leave.service`, which systemd stops first and waits for.
- **A node asks the other master for names.** An address in the other subnet is of no use while the question itself goes to
  the master that is down: systemd-resolved waited 5 seconds before it asked the other one, and podman's DNS, which answers
  the containers, 3.4 seconds for every name. `kn-mesh-watch` (kiwi-modules 0.218.0) asks both masters every 10 seconds
  whether they stop, and redirects what the machine and its containers ask of the one that does to the other one's DNS
  server until it is back. The same for a master that did not answer twice.
- **A desktop moves its Internet too.** Meanwhile the master's DNS answers `_kiwi-leaving.DOMAIN`. The machine agent (version
  35) asks each master with every whole look of its watch (15 seconds) and takes the other one, if that one answers and does
  not say the same. It goes back when the master answers again and no longer says it.
- **Kiwi** can ask the same name while it is in use; not built.
- **Not** with one master, not while nobody is connected, and never longer than half an hour (a mark that something cut off
  left behind).
- **Never both.** An apply takes one master after the other, and leaves the second one alone while the first is away or not
  well: it carries everyone then. Applied by itself, it is applied.
- **Update network** (`apply --careful`, 22 December 2026, `careful.py`). Before a master's turn the other one is asked:
  unreachable or not well, and this one is skipped as the only master left. After a master's apply and its restart, the
  next machine waits until it is back: its VPN server's interface is up, its Pi-hole answers, `_kiwi-leaving.DOMAIN` is no
  longer answered, the peers that shook hands with it before do so again when its VPN server was started anew (two
  minutes), and its machine agent reported to the control node. Then nobody may be left who was connected to it before its
  restart and whom only the other master hears now (`careful.heard_again`): WireGuard keeps a session for 180 seconds whatever
  became of the other end, so a machine can need three minutes. Four minutes after its VPN server's start the other master is left
  as it is, a line names the machines ("plum is needed by sloe"), and a person starts the update again. Another job in that time asks
  the same (`careful.look`). A person's *Reboot* waits as long and is never refused for it. When nobody at all is on it again, the
  update stops. A master skipped waits in the control node's book of applies (`waiting.json`, on its disk); the control
  node starts its update when the other master answers with nothing wrong in its look, as one job that takes them in
  turn. "Asked for by itself" is a person's word: the control node's own job (`KIWI_CONTROL_OWN`) looks at the other
  master also when it names one machine, and a master it leaves alone then has no failed try counted. The checks ask
  the runtime the master's stack runs under, podman or docker.
- **A restart** (22 December 2026, the job queue). A restart or a power-off of a master in use waits in the control
  node's queue while the other master is down on purpose and coming back (a restart somebody asked for, its own word
  before it went): "until crumble is back". With a control node, Kiwi Server's *Restart* and *Power off* and
  `kiwi-server power` hand a master's restart to it, so it is the same job from every place. It starts when the other
  one has reported from another boot; its command then asks that master's VPN server and Pi-hole
  (`careful.master_back`), because the report can come before them. When the other one has not reported after the 10
  minutes a planned restart may take, or is not back then, the job fails and nothing is done; asked again, it is done,
  because by then the other one's restart is a fault and a person decides. A restart that did not happen (its job
  failed or was stopped) ends the hold. A master switched off on purpose is not waited for. The control node knows
  what a job took down across its own restart (the job kept on its disk).
- **Measured** (kiwi2, a node that opens a page by its name twice a second, each master down for 60 seconds): 2 failed tries
  and 5.7 seconds without the page before, 0 of 280 and 0 of 249 after. With the first master's DNS server silent without a
  word, a container's names took 3.5 seconds each for 20 seconds, then 0.2 seconds.
- What still breaks: a connection that is open through the master that stops (a download, a call). Ending that needs one
  address per machine ([one-address.md](one-address.md), step 3).

### Their own maintenance windows (25 December 2026)

An update of the network took the masters in turn, their own windows did not: both reboot into an OS update on Sunday at
03:30 unless somebody chose another time, within five minutes of each other, and nothing asked the other one. The weekly
image update only started at different times. Now each master asks the other one itself (`turns.py`, `master-turn.sh`), before
the reboot of its window and before its image update. No control node is needed.

- **The question** goes over the link between the masters: the list of whom the other one hears (`masters.sh`), and its
  Pi-hole, for `pi.hole`, `_kiwi-leaving.DOMAIN` and `_kiwi-turn.DOMAIN`. It is this master's turn when the other one answers,
  its Pi-hole answers, neither of the two names does, and whoever this master hears is heard there too. After 120 looks
  (four minutes) one is enough: the others have left.
- **Never both.** A master that wants its turn writes `_kiwi-turn.DOMAIN` into the folder its Pi-hole reads names from, waits until
  its own Pi-hole answers it, and only then looks at the other one. So of two that want it at once at least one sees the
  other's word, whatever the timing. The network's first master keeps its word, the second takes it back and asks again after 15
  seconds. The word ends with the image update, or with the next start of the machine (its boot id is in the file).
- **The other one is away or not well.** The master waits until its window ends, then for the next one. When the other one has been
  like that for two days, it goes at the end of the window. `masters.sh` notes since when the link is down. For
  a trouble other than that, the same trouble must have been there at every look since an earlier window, and the link not
  down in between. So a master never follows the other one into an update that broke it in the same night.
- **A lost turn timer.** Each renewal changes the address of `_kiwi-turn-id.DOMAIN`. If the other master keeps
  announcing the same turn for two days and the link has stayed up, this master may go at its own last moment in
  the window. It announces its turn and checks again first. A new turn or a recent change of the link makes it wait.
  A controller check or a new window on the machine itself clears a two-day-old turn if its timer is gone and no
  apply or image update is running.
- **Blind.** With the link broken for two days, both go without asking. The first master goes 2 minutes before its window ends, the second
  22, or at another moment that is 20 minutes away from the first one's when their windows differ.
- **The control node's jobs.** Update network and *Reboot* for several machines say the same word for the master they work on
  (`master-turn.sh claim`, with a 90-minute timer), and count the other one's word as "not well". A person restarting a
  single master gets a warning if it cannot claim its turn or its peer is unwell. A successful claim stays until boot or expiry.
- **A standby master** has no link and carries nobody: it neither asks nor is asked. While it stands in for a master that is gone,
  the other master finds that one away and waits as above. The standby reboots at the beginning of its window.
- **Fedora CoreOS.** Zincati reboots a machine without asking anybody, so one of two masters takes the way of a machine with Tang
  servers: rpm-ostree stages the update, and the window's own timer reboots it.
- **A postponed image update** tries again after six hours by default. Where `kiwi-stack-update.service` is installed,
  kiwi-stack starts it again. Its `ExecCondition` asks the other master for a turn, just as on the weekly run.
  Without the service, kiwi-stack retries the update directly.
- **Tried** in network namespaces with the rendered scripts and a real link (`tests/drills/master-windows-netns.py`).

### A LAN gateway (14 December 2026)

A gateway node sends what its LAN sends into the VPN. With `vpn-client` it reaches the network's first
master only. With the `mesh` app (kiwi-modules 0.176.0) it sends each master's VPN subnet through that
master's interface, and its LAN's Internet through the second master while the first does not answer.

- The groups of the home network ([lans.md](lans.md)) are given at each machine's address on both
  masters, so a group reaches the same machines through either master. A master is given at its own
  address.
- `validate` warns about a gateway with `vpn-client` while two masters are in use, and Kiwi Server
  shows the warning on the machine's Settings. Nothing is refused.
- For the [virtual IP](basics-twice.md), a gateway node with `mesh` checks both masters in use.
  With their usual addresses the vip app gets `check_ping: [10.8.0.1, 10.8.0.2]`. One reply passes the check.
  With `vpn-client` it checks the first master only. A non-empty list you set in `vip.check_ping` takes precedence.

Not tried on machines yet.

### A standby master made a second master in use (18 December 2026)

`kiwi-server masters NETWORK NAME --in-use` (`masters.py`, backlog 60; the control node's `POST /api/masters`) turns
a standby master into the second master in use, in the fleet file:

- Its block moves out of the first master's `standby:` to a machine of its own (role master), with the settings it
  ran with as a standby master (no ring of its own; no Tor at home), but its own name, its own public endpoint
  (`vpn-server.wg_host`: its standby address) and a range of its own for phones (`master.mesh_subnet`: the next free
  /16 after the first master's, or `--vpn-subnet`; [one-address.md](one-address.md)). A /16 is free when none of the network's ranges, its LANs and VLANs, its
  LAN groups, the linked networks and the other networks on this computer overlap it.
- The first master's settings of the VPN subnet stay as they are, for both: the range of the devices in no group, the
  VPN groups, the legacy isolated subnet and Tor's allow list. Its own VPN address is written into its block, the first
  one nobody has (`vpn-server.server_ip`). VPN groups in the first master's own block go to the defaults.
- The second master gets its own WireGuard key and address. Its first update carries its
  own `wg0.conf`. The first master keeps its key and all its peers.
- Refused: no such machine, not a standby master, two masters in use already, no address of its own.

Not tried on machines yet.

### And back to a standby master (24 December 2026)

`kiwi-server masters NETWORK NAME --standby` (`masters.stand_by`, backlog 204). The network's data changes, nothing is applied.

- **One gate.** A bundle, an apply, a careful apply, a push of new peers and a cut all follow the fleet file. So the
  fleet file is where it is decided: the second master stays a master in use there, with its own keys and peers, until
  the first one was seen to carry the network without it. The first run marks it (`becomes_standby`), and that takes
  the link away from the first master only (`masters.link`). `masters.waits` is the gate: the first master runs its newest settings (its last
  apply, or its agent's report of its bundle), its VPN server and Pi-hole are up (`careful.look`), and nobody is
  connected through the second one alone. Then the block goes back under the first master's `standby:`. By that
  change nothing of the first master's VPN server restarts: only the groups' rules lose the second master's own pages, and
  those load while it runs.
- **Phones.** A plain WireGuard app knows only the config it scanned, not the one kept here. So the file
  `secrets/devices/NAME@MASTER.exit` remembers that a config with that master's peer first was issued, whenever such a config is
  written over (`access --exit`, a new config, this command). It goes when the phone shows another config: a device shakes hands with every
  peer of its config every two minutes, so one whose last handshake with the first master is ten minutes newer
  than with the second has no peer for that one. Traffic would say less: an idle phone sends keepalives only. A second
  master that was started a short time before does not count. What is not known waits, by name.
- **A phone at home** signs its question for the gateway nodes with the pre-shared key of its first peer. While that
  file is there, the control node takes the key of the config from before too (`masters.issued_before`).
- **After the change, until its apply,** the second master still runs with its own keys and peers. They stay in the network's data
  until then (`secrets/wg-easy/NAME.json`, the configs it issued): a cut or a removal goes there with the key the
  device has there, and `--in-use` gives it back the keys it runs with. An apply of both takes the first master
  first, the careful one too, and leaves the second alone while that one is not well (a person who asks for
  the second alone gets it). When its apply is known, they go.
- **The steps.** `devices`, `first`, `standby`, `rest`: which one is next is read from the data, so a run that was cut off
  goes on. The secret store is saved before the network's file: a cut between the two leaves the step to be
  done again, and no key is lost by it.
- **The control node** goes on alone after the first run (`Control.standby_tick`, every two minutes), except that it
  changes no phone's config unasked. It asks the masters without holding its lock, and does the step only when
  the data is still what the answers were about.
- **Its settings.** `--in-use` copied the first master's settings into its block. What still equals them goes, what
  differs stays and is named: nobody can tell a wish from a leftover. Of the VPN server's settings only its own
  `public_ip` stays, because a standby master is its first master there.
- `--anyway` passes devices that may lose the VPN and a second master that is lost, never the first master's state.
- Refused: the first master, a master with a standby master of its own, one whose Tang server unlocks a machine or a desktop, a
  rotation of the masters' WireGuard keys under way, somebody who has a place on the second master only.

Not tried on machines yet.

### The link between the masters (23 December 2026)

Both masters carry everything, but neither reached the other. A machine whose line reaches one master only was
unreachable for everybody who goes through the other one, and a device whose tunnel ends at A could not open what B
serves itself (its Pi-hole). So the two masters have a WireGuard interface to each other, `wg-masters`, in the
VPN server's container beside `wg0` and `wg-fed` (kiwi-modules' `masters.sh`, vpn-server 1.15.0).

- **The interface.** One peer, the other master; AllowedIPs is its own address and the address of each peer of this
  master's own `wg0`: a device that is cut off here does not come in through the other master, which may not know it yet. It is no peer on `wg0`: there an
  address belongs to one peer, and a packet that comes through the other master keeps its real source. UDP 51823
  (`masters_port`), open in the master's own firewall; where a provider's firewall keeps it closed, one of the two
  masters reachable there is enough, because both dial and keep the session up. The Internet is not in AllowedIPs,
  so neither master can be the other's exit by it. A standby master has no link: it has its master's key, and the
  two would take the session from each other.
- **The keys.** The master's own VPN server key (read from the running `wg0`, written nowhere else), as
  `kiwi-mesh-site` uses the machine's key, and a pre-shared key for the pair from the seed (`near.psk`). So
  `rotate NETWORK wireguard MASTER` rotates it too: while a rotation is under way the other master knows both
  public keys and takes the one that shook hands last. A new seed changes the pre-shared key: the link is down
  between the applies of the two masters. A master that is removed leaves the other one's file, and the interface goes.
- **What goes over it.** The other master's own `/32`, always. A machine or device (`/32` peers of this master's
  own `wg0` only, never a range) while this master does not hear it and the other one does. Not the boot names,
  not linked networks, not the Tang relay.
- **Who is heard.** Every 2 seconds each master reads from `wg0` when each peer last sent something, with a
  handshake in the last 3 minutes, and asks the other one for its list, over the link only (TCP 51825): `ADDRESS SECONDS`
  a line, nothing secret. What the other one says of an address that this master hears, or does not know, is not used.
  A master does not name whom it reaches over the link itself, so the two never send one address to each other.
- **When a route comes and goes.** It comes when nothing came from the peer here for 6 seconds and the other master
  hears it at three looks in a row (a machine with the mesh app sends every second), or for 60 seconds and the
  other one heard it in the last 30 (a phone sends every 25). It goes when the peer is heard here at three looks in
  a row, or at once when the other one has heard nothing for 6 seconds; when the other one does not hear it any
  more; and when the other one did not answer twice. A machine that both hear keeps its direct way. A phone that
  both hear is reached through the one it uses.
- **The rules.** The sources stay real, so both masters' group rules decide: the first one's on the way in, the
  other one's before the packet leaves for the machine or reaches the master itself. Whatever `start.sh` says about
  `wg0` for the master's own ports (the groups, `admin_from_mesh`, the names' address) it says about `wg-masters` too.
  One chain before everything else (`KIWI_MASTERS`): from the link only to `wg0`, into the link only from `wg0` and the
  master's own containers, both ends in the VPN subnet, everything else dropped. The answer to what the other master
  itself asked passes, also from a machine whose group does not reach that master.
- **The reverse-path check** (`rp_filter`) of the container is loose (2): a machine is heard on `wg0` or over the link.
  It is not worse than the strict one: on both interfaces WireGuard takes a source from the peer it belongs to and
  drops every other, and on the stack network (`eth0`) `start.sh` drops every source of the VPN itself.
- **The answer goes back the way the question came**, over the link or on `wg0`, by a mark of the connection and a
  table for each: a phone with the plain WireGuard app takes the answer from the master it asked. Each question marks
  anew, so an open connection follows its peer to the other master. `start.sh` lists all marks in one place.
- **New trust.** A master that somebody has taken over can reach the other master's own ports with any address of
  the VPN as its source, an admin group's included. To the machines it could before. A source that this master hears
  itself is not refused there: a phone that both masters hear asks B's own address through A.
  It can also say that it hears somebody: then it gets what the other master sends to a machine that one does not hear, and
  to a phone that has been quiet for some seconds, and can answer in their place. TLS and SSH host keys still show it.
- **Nothing waits for it.** `start.sh` starts it last and in the background, and again when it was killed (its routes go first);
  every look has a time limit. Without the
  link (the port is closed at both, the other master is away or restarts) the masters are as they were before it.
  Without its firewall chain the link does not start. A master whose link is down for five minutes while the other master
  answers says so in its row, with the port. With one master there is no interface, no rule and no open port of it.
- **A machine that reaches A only** opens B's own address too: the mesh app (0.6.3) sends a master's address through
  that master's tunnel, and through the other one's while it does not answer there.
- **What it does not do.** A connection that a machine opens to a phone with the plain app through the second master
  itself is dropped by the phone, as before (its peer for that master carries the range for phones only). Through the
  first master it arrives.

## Decided

- The owner, 7 December 2026: the node's VPN connection in the machine's own kernel WireGuard
  (written by kiwi-stack as systemd-networkd files), gluetun for the Mullvad exits, WireGuard on the
  masters.

## To decide

- A machine or device behind a master's group rules: groups apply on both masters, so their VPN subnets are
  kept parallel (10.8.5.0/24 and 10.9.5.0/24 for `family`).
