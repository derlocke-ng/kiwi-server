# AmneziaWG as an option (design, 22 December 2026)

Status: a proposal. Nothing of it is built.

AmneziaWG is a fork of WireGuard whose packets do not look like WireGuard's: random headers, sizes and
timing, and extra packets before the handshake. The cryptography is WireGuard's. It is for a device in a
network that recognises WireGuard and blocks it, for example in a hotel, at a customer or in some countries.

It does not make the VPN more secure, and it does not help where all UDP is blocked.

## What it means for each part

| Part | Today | With AmneziaWG |
|---|---|---|
| The master | the kernel's WireGuard, `wg-quick` in vpn-server's container | `amneziawg-go` in the same container. The kernel module has to be built for each kernel, which an image-based OS does not do. It runs in user space, so it is slower and uses more CPU |
| A phone in Kiwi | WireGuard's Android library | Amnezia's fork of that library (Apache 2.0) |
| A phone with another app | the WireGuard app, by QR code | the AmneziaWG app |
| A desktop | a WireGuard connection in NetworkManager | NetworkManager has no such type: a service of its own with `amneziawg-go`, and the kill switch must know its interface |
| A machine at a site | gluetun | in gluetun's development branch, in no release yet (3.41.3) |
| Routers | WireGuard | some have it in their firmware (GL.iNet) |
| Linked networks | WireGuard | stays |

## How it would work

- **A second interface on the master**, `awg0`, on a UDP port of its own. The settings count for a whole
  interface, so a device with AmneziaWG and one without cannot share it. `wg0` stays as it is.
- **The same device, the same key, the same address.** A device keeps its address on both. The master
  gives the address to the interface that heard the device last, as it does today between a machine's two
  WireGuard keys ([Rotating the CA and the WireGuard keys](rotate-ca-vpn.md)).
- **The same rules.** The access rules, the ports of the Tang servers and NAT are bound to `wg0` now. Each of
  them has to count for `awg0` too, with a test that compares both.
- **The settings** (`S1` to `S4`, `H1` to `H4`, the header protection key) are made once per network, kept in the
  secret store and part of a device's config. They must be the same on both ends, so new ones need a new
  config on each device: they change only together with the master's key.
- **The preshared key** stays, and with it the protection against quantum computers where it is used.
- **On the page**: a switch on the master, *AmneziaWG*, off by default, and one on each device.

## Steps

1. vpn-server: `awg0`, its rules, the switch. Test in network namespaces: a device moves between
   `wg0` and `awg0` and keeps its connections; the rules are the same on both. M.
2. Proof that it does its job: nDPI (an open DPI library) names the traffic WireGuard before and not after.
   Without this step the option promises something nobody checked. S.
3. Kiwi: the other library, the switch, and a change to AmneziaWG when WireGuard gets no handshake. M.
4. Desktops. L, because NetworkManager cannot do it.
5. Machines at a site, once a release of gluetun has it. S.

## What to watch

- It changes quickly: 3.0 and 3.1 came within a few weeks in the summer of 2026, both with new settings.
  Each update of it needs the test of step 2.
- It is another VPN program with root rights that listens on the Internet. It runs only where the switch is on.
- Its option to leave out cookie replies also takes away the limit on handshakes under load: it stays off.

## To decide

| Question | Proposal |
|---|---|
| Which devices? | phones first (steps 1 to 3), desktops when somebody needs it |
| Which port? | 443/UDP where it is free on the master: more networks let it through |
| When? | after [one address](one-address.md), which changes the same rules |

Sources: [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go),
[the kernel module](https://github.com/amnezia-vpn/amneziawg-linux-kernel-module),
[Amnezia's documentation](https://docs.amnezia.org/documentation/amnezia-wg),
[gluetun](https://github.com/qdm12/gluetun).
