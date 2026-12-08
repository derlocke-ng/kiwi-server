# A standby master (17 November 2026)

A second machine that takes over from the master when the master is gone. Step 6 of
[recovery.md](recovery.md); the ROADMAP's "standby master".

## What it is

The same master on a second machine: the same role, stack, settings and WireGuard identity
(the server's WireGuard key and everything on its VPN, as the network data keeps them in
`secrets/wg-easy/`). Its disk, its address and its NBDE settings (which Tang servers unlock its
disk) are its own. In the fleet file it is a block of the master:

```yaml
  crumble:
    role: master
    standby:
      crumble-b:
        target: debian
        network: { dhcp: false, address: 192.168.2.70/16, gateway: 192.168.2.1 }
        # endpoint: 203.0.113.8    # where the nodes reach it, when not its network.address
```

`crumble-b` is a machine of the network like any other for `build`, `next`, `apply`, `unlock` and
`status`, but not a second master: it renders as `crumble` (same name on the VPN, same VPN
address 10.10.0.1, same secrets). An apply of the master applies its standby masters too.

## How the network moves over

Both run. A machine or device talks to the one it is pointed at; the same WireGuard key answers on both.

- **Nodes** know both addresses. A node whose tunnel stays down for three minutes moves to the
  next address, and back to the first once that answers again for ten (`kiwi-master-switch`,
  a timer on the node).
- **Devices** (phones and laptops with a WireGuard config) have one address in their config.
  They follow when `wg_host` is a name the admin points at the standby master (a dynamic DNS
  name). Without one they wait for the master.

## Not load balancing

Two masters with the same identity split the VPN: a device on one cannot reach a device on
the other. So a standby master is for when the master is gone, not to share the load. Two
masters that share the load are two linked networks.

## Limits

- The standby master is only as new as the last apply or the last device added or removed: a
  device added on wg-easy's own admin page reaches it with the next apply of the master.
- When the master comes back after the nodes moved, the devices still on the master do not
  reach the nodes until the nodes move back (ten minutes).
- A standby master at home has no Tor: Tor does not leave from a home connection.

## Steps

1. The `standby` block, the render as the master, the identity, apply; adding and removing a
   device passes it on. Nodes move over (kiwi-modules 0.71.0), a failed return waits longer
   (0.72.0).
   Built in 2.164.0.
2. A drill: master off, nodes on the standby master; master back, nodes back
   (`tests/drills/standby.py`; first run on kiwi2: crumble, crumble-b on sh3, damson).
3. The control node and the control page: the standby master in the machine list, its state.
   Built in 2.166.0 (list, the control page, Kiwi Server's Network rows say "standby master").
4. Devices: a dynamic DNS name the control node points at the standby master. Built in
   2.166.0 (`ddns.py`, `secrets/ddns.url`): proven by tests; a live test waits for a dynamic DNS
   provider account.
