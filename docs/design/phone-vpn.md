# The phone's VPN in the Kiwi app (design, 7 December 2026)

The owner, 7 December 2026: on mobile data his phone tunnels the network's ranges and DNS, not the
Internet; on Wi-Fi at home the VPN is off and the phone reaches the machines directly. Today WG
Tunnel does that. "Since this is really needed, the kiwi-app could manage it, since the option to
tunnel WAN or not is a kiwi one usually."

![The phone's VPN](../images/phone-vpn.svg)

## What there is

- **Android's own VPN settings** know IKEv2/IPsec only: no WireGuard, no switching by network.
- **WG Tunnel** (MIT) takes the config `enroll` makes (both masters in one file since 7 December),
  switches on by itself on mobile data and off on Wi-Fi names marked as trusted, and lets another
  app start or stop a tunnel by name with a key it shows. It cannot move the Internet to the other
  master when the first is gone, and a changed config needs a new scan.

## The Kiwi app carries the tunnel

| | WG Tunnel | Kiwi app |
|---|---|---|
| Config | scanned once | fetched from the control node, follows changes by itself |
| Internet through the VPN or not | in the scanned file | the device's setting on the page |
| On by itself | mobile data; Wi-Fi names marked untrusted | mobile data; any Wi-Fi that is not one of the network's sites (its router answers as the network's) |
| A master down | its range gone, the Internet too if it went through it | the Internet moves to the other master |
| AmneziaWG | yes | with the same library, as a setting of the network |

- **Built on** Android's `VpnService` with the WireGuard library for Android (userspace, as WG
  Tunnel). Android has one VPN at a time: on a phone either the Kiwi app's or WG Tunnel's.
- **The phone is already known**: it joined as a controller with its own key. Its WireGuard key is
  made on the phone and only the public key goes to the masters (built, see below).
- **Off by default:** the Kiwi app asks once whether it should carry the phone's VPN; the QR code for
  WG Tunnel and the WireGuard app stays.
- **Kill switch:** Android's "Always-on VPN" and "Block connections without VPN" are the phone's
  settings; the app opens that page and says what each does.

## Decided

- The owner, 7 December 2026: the Kiwi app carries the phone's VPN; it is built in kiwi-app.

## The control node's part (built)

- `GET /api/devices/{name}`: the device's config, whether only the network goes through it, and a
  sum that changes with the config.
- `PUT /api/devices/{name}` `{split}`: what goes through it, the other way; the same as *Change* on
  the Devices page.
- `POST /api/devices` `{name, public_key, group, split}` (8 December 2026): the device with the key
  the phone made. The phone sends the public key only (44 letters and digits ending in `=`). wg-easy 7
  has no call for a public key alone, so the master makes the client, then the public key goes into
  its wg-easy state file the way the second master's copy of a key does (`give_key`), with no private
  key beside it, and the VPN server starts again: every peer of that master is gone for a few seconds.
  With two masters in use, each gets the same public key. The answer is `{name, config, qr,
  dns_search}`. The config's `PrivateKey =` line is empty and the phone fills in its own key. `qr` is
  empty, because a config without its key is no use to scan. A key that another client has is refused
  before anything is made. When the key cannot be written, the client made for it is taken off again.
  `kiwi-server enroll FLEET NAME --public-key KEY` does the same.

## Open

- The restart for each phone that brings its key: wg-easy 7 keeps its state in memory, so a changed
  state file needs it. After the move to wg-easy 15, check whether its API takes a public key.
