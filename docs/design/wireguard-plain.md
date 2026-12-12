# The master's VPN server without wg-easy

Status: decided by the owner on 12 Dec 2026 (both questions: yes). Not built yet.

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
