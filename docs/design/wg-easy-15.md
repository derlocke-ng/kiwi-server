# The VPN server on wg-easy 15 (design, 9 December 2026)

The master's VPN server is wg-easy: a WireGuard server with an admin page. The network
runs `docker.io/weejewel/wg-easy:7`, a line that gets no more updates. wg-easy 15
(`ghcr.io/wg-easy/wg-easy:15`) is the line its authors maintain. It also carries
AmneziaWG, which the owner wants as an option where WireGuard is blocked
([engine.md](engine.md), step 6). This page says what changes with the move, how a
running master moves without any device needing a new WireGuard config, and the way back.

**Status:** *experimental*. Built behind a setting, `vpn-server.wg_easy: 15`; the
default stays 7. Tried on the lab's second master (gateb) on 9 December 2026, then put
back to 7 (below).

## What changes

| | wg-easy 7 | wg-easy 15 (15.5.0) |
|---|---|---|
| Where it keeps its devices | `wg0.json`, read once when it starts, then held in memory | an SQLite database, `wg-easy.db`, read on every change |
| Its settings | environment variables (`WG_HOST`, `PASSWORD`, `WG_POST_UP` …) | in the database; environment variables (`INIT_*`) only on its very first start. It refuses to start when `PASSWORD` is set |
| The admin page | the password only | the user name `admin` and the password (at least 12 characters) |
| Its API | a session cookie, `/api/wireguard/client`, ids like `3f1c…` | Basic authentication, `/api/client`, ids 1, 2, 3 …; a change sends every field of the device back |
| Addresses | `10.x.0.2` to `10.x.0.254`, then moved into a group's range | one range, the whole VPN subnet (`10.x.0.0/16`); it takes the first address itself; a group's addresses lie in it |
| A device's config | `Address = 10.x.y.z/24` | `Address = 10.x.y.z/32`; the rest the same, preshared key included |
| IPv6 for devices | none | off (`DISABLE_IPV6=true`), as before |
| The master's own rules (`start.sh`) | `WG_POST_UP` | its PostUp hook in the database; its own default rules use legacy iptables and fail on hosts with nf_tables |

What makes it work on a master: the vpn-server module renders two small files beside
`start.sh`. `kiwi-wg15.sh` is the container's command. On the first start it lets
wg-easy make its database from the `INIT_*` values and stops it again. Before every
start it runs `kiwi-wg15.mjs`, which writes this network's values into the database
with Node's own SQLite: the endpoint, the port, the DNS server, the MTU, the
keepalive, the range, the PostUp hook and the admin password. Then wg-easy starts.
`start.sh` stays as it is.

## What breaks, and what kiwi-server does instead

- **`enroll`, the control page, joining and removing a machine** speak wg-easy 15's
  API (`WgEasy15` in `lib/kiwiserver/wgeasy.py`). The setting picks the API.
- **A key that wg-easy did not make** (a phone's own key, the key a device has on
  the network's first master, [two-masters.md](two-masters.md)). wg-easy 15.5.0 has
  no API call for it either. `kiwi-wg15.mjs keys` writes it into the database and
  into `wg0.conf`, then `wg syncconf` puts it on the running interface. Nothing else
  on the VPN notices, as before.
- **Keys written over.** wg-easy 7 wrote its file anew from memory after every
  change, and kiwi-server gave such keys back after each change
  ([phone-vpn.md](phone-vpn.md)). wg-easy 15 writes its WireGuard config from the
  database, where the key stays. That step is not needed any more, and a change on
  wg-easy's own admin page no longer loses a phone's key.
- **A one-time VPN key's end.** wg-easy 15 switches a device off by itself at its
  end time (`expiresAt`, checked every minute). kiwi-server sets that time instead
  of a systemd timer and a script on the master. The time is kept in the database
  and in the network data, so a standby master and a RAM master started anew end
  it too. The control node still removes the device afterwards.
- **The network's copy of the VPN server** (`secrets/wg-easy/NAME.json`) keeps
  wg-easy 7's form. kiwi-server exports it from the database after each apply and
  each `enroll`.
- **A restore** (a RAM master, a rebuilt master): the copy goes back as
  `wg0.json`, and `kiwi-wg15.sh` moves it into a new database on the first start.
- **A standby master** gets a new database whenever the master's devices change:
  the start script keeps a checksum of the `wg0.json` it took in.

## Does wg-easy 15 make the live key swaps simpler?

Partly. wg-easy 15.5.0 does not take a device's public key without its private key
through its API. The write into its database is still needed. It is simpler because
nothing writes the key over afterwards.

wg-easy's main branch takes such keys since 23 November 2026 (pull request 2948,
"device-held WireGuard keys"): a device made with a public key only, and a call that
replaces it. No release has it yet. When one does, the phone's own key and the second
master's copy of a key become plain API calls. The second master then needs the public
key only.

## Moving a running master

wg-easy 15 has an official import: in its setup page, "I have a configuration file",
upload `wg0.json` (`/api/setup/migrate`). It keeps the server's keys and each device's
keys, preshared key and address. kiwi-server does not use it, for two reasons. It
sets the range to the server's `/24`, and the groups' devices lie outside it. Changing
the range afterwards gives every device a new address.

kiwi-server moves the devices itself, the same fields the official import takes:

1. Set `vpn-server.wg_easy: 15` for the master and apply it.
2. The master's `wg0.json` stays where it is. The new container starts, makes its
   database with the whole VPN subnet as its range, and stops.
3. `kiwi-wg15.mjs` puts the server's keys and every device into the database: name,
   address, private key, public key, preshared key, on or off, end time.
4. `wg0.json` is deleted; its checksum stays. wg-easy starts with the same server
   key and the same devices.

The VPN is down for the restart: about six seconds on gateb, from the old container's stop
to the new interface. No device needs a new config.

On gateb (9 December 2026), twice: five devices came over with their keys and
addresses, and deb2, desk1 and ctl were back on the VPN within seconds.
`two-masters-lab.sh check` passed with B on wg-easy 15. In its first run desk1 took
146 seconds to reach the site through A after B stopped; in the second run, and
before and after the test with B on wg-easy 7, it took one second or less. A device
was added in the group `family`: it reached an app and the master's DNS, and not a
node's ping or SSH or the admin page. A phone stand-in put itself on the VPN with a
WireGuard key made on it, with no restart, and kept it through the next change. A
one-time VPN key ended by itself 16 seconds after its end time. The drill is
`tests/drills/wg-easy-15-lab.sh`; the first start once failed at wg-easy's own
rules and is fixed in `kiwi-wg15.sh`.

## The way back

Set `vpn-server.wg_easy: 7` and apply. Before the role runs, kiwi-server reads the
devices from the running wg-easy 15, refreshes the network's copy, writes it to the
master as `wg0.json` and deletes the database. wg-easy 7 starts with the same server
key and the same devices; only their ids change. If wg-easy 15 does not answer, the
network's copy is taken, and devices added on wg-easy's admin page since the last
apply are lost. Tried twice on gateb: afterwards its `wg0.json` had the same server
keys and the same devices, with the same keys, preshared keys and addresses, as
before the test.

## Known gaps

- `:15` updates itself (`AutoUpdate=registry`). It should be pinned by digest
  (15.5.0 is `sha256:709d053b…`) with the other images ([engine.md](engine.md), step 5).
- A new device gets the lowest free address in the whole range. After `10.x.0.254`
  that is a group's range. wg-easy 7 stopped at 254 instead.
- With two-factor login on the admin user, wg-easy's API refuses Basic
  authentication, and `enroll` stops working.
- *Traffic statistics* (`ui_traffic_stats`) does nothing with wg-easy 15.
- Not tried: a standby master, a RAM master, a master on Fedora CoreOS, the
  live network.

## Open questions for the owner

1. When should 15 become the default for new networks, and when should the existing
   masters move?
2. IPv6 for devices on the VPN: wg-easy 15 can give each device an IPv6 address.
   It stays off unless you want it.
3. The admin page's user name is `admin`. Is that right, or should it be a setting?
4. wg-easy 15 brings features of its own: two-factor login, OAuth sign-in, its own
   per-device firewall, one-time download links, Prometheus metrics. Today they stay
   as wg-easy ships them, off, and the groups keep doing the firewall. Should any be
   switched on or hidden?
5. Its "one-time link" (a config to download once) is not our one-time VPN key. Two
   things with one name: should the docs and pages avoid the term?
6. AmneziaWG is next: the image carries `amneziawg-go` and the AmneziaWG tools, and
   `EXPERIMENTAL_AWG=true` switches it on. Devices then need an AmneziaWG app. One
   setting per network, as planned?
