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

## One QR code

The owner, 8 December 2026: adding a phone took two places (*Add a phone or laptop* for its
VPN, then *Add a computer* for the invite). Now *Add a phone or computer*, *Smartphone*,
*Controller* makes one QR code that does both. A controller is a device that may manage
the network.

The problem it solves: before the phone has the VPN, it cannot reach the control node.
The control page answers on the VPN, and at home on the LAN only. So the code carries
a one-time VPN config besides the invite:

```text
https://control.HOST/#join=CODE&as=NAME&group=GROUP&vpn=CONFIG
```

- `join`: the invite, as *Add controller* makes it. It works once, for fifteen
  minutes; its last part names the network's CA.
- `as`: the name the phone joins as, and the name of its own place on the VPN.
- `group`: the group its own place on the VPN goes into.
- `vpn`: a WireGuard config for a one-time place on the VPN, `NAME-join`, made by
  the masters: only the network goes through it. It is compressed with zlib and
  written in base64url without padding. A network without a master has no VPN: then
  `vpn` is left out, and the phone joins on the home Wi-Fi.

Everything after the `#` stays on the phone: a browser never sends it. The whole code
fits one QR code (about 650 characters with two masters). The page shows the same text
with the scheme `kiwi://` as a link, *Open in Kiwi app*, for the phone itself: the Kiwi
app registers `kiwi://` and takes it straight into joining.

### The one-time place

- **Its group.** It is in the group `kiwi-join`, which reaches the control page and
  nothing else: no other device, no Internet, no other admin page (the page is named in
  its reach, the admin switch is off). The first phone code makes the group, then the
  masters and the control node's machine have to take it (an apply): the page starts
  that apply when nothing else waits on those machines, and otherwise asks you to apply
  them first. No code is made until every master and that machine are known to have
  its rules: that apply ended well for each, or each was applied since the group was
  made. The group is never offered as a choice. Known gap: on the master itself the
  group, like every group, reaches every port the master's VPN address listens on
  (SSH, Tor's SOCKS port), not only DNS ([network.md](../network.md#who-may-reach-what)).
- **Its name.** A device name ending in `-join` is a one-time place's: no device or
  computer of its own may have one.
- **Its time.** It is noted before it is made, so that a place made only in part is
  found and taken off, or used again by the next try. Its time is the invite's: it goes
  when the invite runs out unused or is withdrawn, two minutes after the phone made its
  own place (`POST /api/devices` from that phone), and an hour after the join at the
  latest.
- **The master ends it by itself.** When the place is made, each master and its standbys
  get a systemd timer (`kiwi-join-end-NAME`, persistent: a machine that was off does it
  when it starts) for the end of the invite plus an hour. Its service waits for the VPN
  server, gives the place a WireGuard key that nobody holds at once (state file and
  running interface, no restart), then deletes it through wg-easy's own API, so that
  wg-easy's memory agrees, and gives the keys given since wg-easy started (a phone's own
  key) again right after, as kiwi-server does around every change. A try that fails is
  tried again. So the place ends also while the control node is locked or gone. The
  timer and its script hold a name and a public key, no secret; wg-easy's password stays
  in its container. The end is kept in the fleet beside the place's config
  (`secrets/devices/NAME-join.ends`): an apply of a master or a standby sets the timer
  again (a RAM master started anew), or ends the place at once when its end has passed.
- **Every master confirms.** The control node takes the place off every master
  (`enroll --remove`, which goes on past a master that has it no longer). Its note stays
  until no master has it; a master that does not answer is tried again later and later,
  up to an hour apart, and the place is shown as a problem on Home and Devices meanwhile.
  This runs beside the control node's timer, never inside it.

What the Kiwi app does with the code (to be built in kiwi-app; until then the code is
refused there and the earlier ways stay):

1. Start its VPN with the one-time config.
2. Join over it: `GET /api/ca`, check the CA against the invite, `POST /api/join`
   with `{code, name, key}`. An empty name takes `as`.
3. Log in (`POST /api/controller/hello`), make its own WireGuard key and its own place:
   `POST /api/devices` with `{name, group, public_key}`, everything through the VPN.
4. Switch its VPN to its own config. The one-time place goes two minutes later by itself;
   `DELETE /api/devices/NAME-join` takes it off at once.

Several invites can be out at once: a phone's code does not void a laptop's invite.
Controllers, *Invites out* lists them and withdraws one (`GET`, `DELETE /api/invites`). A
wrong code costs its sender a wait before its next try is looked at (2, 4, 8 … seconds,
up to fifteen minutes); it voids nobody's invite.

A phone that is no controller gets the device's QR code as before: in Kiwi, *More*, *VPN*,
*Scan a device's QR code*, or in the WireGuard app.

## Open

- Between a key given and wg-easy's next start, a change on wg-easy's own page writes the old key
  back. After the move to wg-easy 15, check whether its API takes a public key.
