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
  the phone made. The phone sends the public key only (44 letters and digits ending in `=`). The
  answer is `{name, config, qr, dns_search}`: the config's `PrivateKey =` line is empty and the phone
  fills in its own key; `qr` is empty. With two masters in use, each gets the same public key.
  `kiwi-server enroll FLEET NAME --public-key KEY` does the same. A key that another client has is
  refused before anything is made; when the key cannot be written, the client made for it is taken
  off again.
- **No restart** (the owner, 8 December 2026: downtime always sucks). wg-easy 7 has no call for a
  public key alone. The master makes the client, then the public key goes into wg-easy's state file
  (`wg0.json`) with no private key beside it, and onto the running VPN server the way wg-easy changes
  it itself after every change: its `wg0.conf`, then `wg syncconf` in its container. No other peer
  notices. Only when that fails is the VPN server started again, and `enroll` says so. The key the
  first master made, given to the second one, goes the same way.
- wg-easy 7 reads its state file only when it starts; until then it holds the key it made in memory.
  A change through its API (a device added or removed) writes the file and the VPN server's peers
  anew from memory, and the phone's key is gone. So `enroll` reads the file before such a change,
  and gives every key wg-easy does not hold yet back right after it. A change on wg-easy's own page
  is not covered: the phone then loses its VPN until its VPN server starts again.
- The page and the app show no QR code and no file for such a device: "NAME made its own key; its
  config is on the phone." The API's answer stays as above: the Kiwi app needs it.

## Open

- Between a key given and wg-easy's next start, a change on wg-easy's own page writes the old key
  back. After the move to wg-easy 15, check whether its API takes a public key.
