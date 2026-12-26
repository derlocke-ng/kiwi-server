# The master's VPN server without wg-easy

Status: decided by the owner on 12 Dec 2026 (both questions: yes). It is the default from
vpn-server 1.10.0; a master runs wg-easy only when vpn-server's `wg_easy` is on.

## Why

The owner asked whether we need wg-easy at all. Its web page is not needed: Kiwi Server, the control page
and Kiwi add and remove every device and machine. What it costs us:

- **Two truths.** wg-easy keeps its own list of peers (`wg0.json`); the fleet keeps the devices
  (`secrets/devices/`). A peer added on wg-easy's page works but shows in none of our apps; rotation and
  the access rules do not know it.
- **Work-arounds.** wg-easy writes its state file anew from what it holds in memory, so every change through
  its API is followed by giving keys back (`backup.keys_pending`, `give_back`, `_put_keys`: Node.js run
  inside its container). Keys a phone made itself go in the same way.
- **A second API to follow.** wg-easy 15 has another API and another setup (#590, kiwi-modules#253).
- **Restarts.** A change goes through its API or a restart; the machines' own updates (pieces) cannot carry it.

## What instead

The master runs plain WireGuard (the kernel's, `wg-quick`-style config in the stack, or the small
`linuxserver/wireguard`-like container where the host has no module), and its `wg0.conf` is **rendered from
the fleet** like every other file:

- `[Interface]`: the master's key (in the store, as now), its address, the port, the rules that are now in
  `start.sh.j2` (NAT, the access manager's chains, the gate for Tang ports).
- one `[Peer]` per machine and per device: its public key, its address, its preshared key. The fleet
  already has all of them (`secrets/devices/*.conf`, the machines' WireGuard keys).

Adding a device is then a change of the fleet: the master's pieces change and its agent loads the new peer
list without dropping anyone (`wg syncconf`). The device's config is made where it is made now. No API, no
password, no state file to read or repair, one list of peers.

## What changes for whom

| | now | then |
|---|---|---|
| Add a phone, a PC, a router | an API call to wg-easy on the master | a fleet change; the master follows in a minute |
| A phone's own key | given into wg-easy's state file by hand | a peer like any other |
| Rotation of a master's key | works around wg-easy's memory | a new `[Interface]` key, the same steps as now |
| wg-easy's page (`wg.MASTER`) | there, admin groups | **gone** (needs the owner's yes: nothing is removed without it) |
| Traffic statistics | wg-easy's page | the control page can show each peer's last handshake and traffic (`wg show`) |
| wg-easy 15 (#590) | open | not needed |

## Migration

On the first apply with the new server, the master's `wg0.json` is read once (as `keys_pending` does now):
every client that the fleet does not know yet is listed for the owner, to keep (it becomes a device of the
fleet) or to drop. Then the container is replaced; every peer keeps its key and address, so no device needs a
new config. Tried first on the lab master (gateb), then on crumble.

## Decided

The owner, 12 Dec 2026: replace wg-easy with plain WireGuard rendered from the fleet, and its web
page goes with it. #590 (wg-easy 15) is not needed.

## How it is built

- **The peers** stay where the fleet kept wg-easy's copy, `secrets/wg-easy/<master>.json`, in the same shape, so a
  master that switches has nothing to convert (`wgplain.Peers`, with the calls of wg-easy's API: enrolling a machine,
  a device or a phone reads the same on both).
- **The master's wg0.conf** is rendered from them into `secrets/wg-easy/<name>.conf` for the master and each standby;
  vpn-server ships it (`server_config`) and its `run.sh` brings it up with wg-quick. A changed file is loaded with
  `wg syncconf` within ten seconds. A new peer is pushed onto the master at once: kiwi-server puts the file there and sends
  `run.sh` USR1, which loads it now and writes the file's SHA-256 to `/run/kiwi-wg0.loaded`. `enroll` waits up to five
  seconds for that on each master that answers, and `--porcelain` says which master has the key; a master that does not
  answer is not logged in to (backlog 543: before, a phone's own key worked 5 to 15 s after the join's answer, and a join with
  a master off took 15 s more). What `cut-keys` beside it names is left out ([controllers.md](controllers.md), *A VPN device*).
- **No longer needed** for such a master: the tunnel to port 51821, wg-easy's password, keeping a copy from the master,
  giving keys back after each change, the Node.js in the one-time place's timer (it removes the peer with `wg set`).
- **Rotation** changes the key in the data and loads it without a restart. The machine agent reports the server's key
  from the `# PublicKey` line of the conf.
- **The image** stays wg-easy 7's for now, for its wg-quick, iptables-nft and bash: no new download. An image of its
  own can follow.

## Switching a master

1. Apply it once with wg-easy, so that the network's copy has every peer (also one added on wg-easy's page).
2. Take vpn-server's `wg_easy` out (or set it to `false`) and apply it: its peers keep their keys and addresses, no device needs a new config.

