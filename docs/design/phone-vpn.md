# The phone's VPN in Kiwi, the Android app (design, 7 December 2026)

The owner, 7 December 2026: on mobile data his phone tunnels the network's VPN subnets and DNS, not
the Internet (split tunnel); on Wi-Fi at home the VPN is off and the phone reaches the machines
directly. Today WG Tunnel does that. "Since this is really needed, the kiwi-app could manage it, since the option to
tunnel WAN or not is a kiwi one usually."

![The phone's VPN](../images/phone-vpn.svg)

## What there is

- **Android's own VPN settings** know IKEv2/IPsec only: no WireGuard, no switching by network.
- **WG Tunnel** (MIT) takes the WireGuard config `enroll` makes (both masters in one file since 7
  December), switches on by itself on mobile data and off on Wi-Fi names marked as trusted, and lets
  another app start or stop a tunnel by name with a secret it shows. It cannot move the Internet to the other
  master when the first is gone, and a changed config needs a new scan.

## Kiwi carries the tunnel

| | WG Tunnel | Kiwi |
|---|---|---|
| Config | scanned once | fetched from the control node, follows changes by itself |
| Full tunnel or split tunnel | in the scanned file | the device's setting on the control page |
| Auto-connect | mobile data; Wi-Fi names marked untrusted | mobile data; any Wi-Fi that is not one of the network's sites (its router answers as the network's) |
| A master down | its VPN subnet gone, the Internet too if it went through it | the Internet moves to the other master |
| AmneziaWG | yes | with the same library, as a setting of the network |

- **Built on** Android's `VpnService` with the WireGuard library for Android (userspace, as WG
  Tunnel). Android has one VPN at a time: on a phone either Kiwi's or WG Tunnel's.
- **The phone is already known**: it joined as a controller with its own controller key. Its
  WireGuard key is made on the phone and only the public key goes to the masters (built, see below).
- **Off by default:** Kiwi asks once whether it should carry the phone's VPN; the QR code for
  WG Tunnel and the WireGuard app stays.
- **Kill switch:** Android's "Always-on VPN" and "Block connections without VPN" are the phone's
  settings; Kiwi opens that settings page and says what each does.

## Decided

- The owner, 7 December 2026: Kiwi carries the phone's VPN; it is built into Kiwi.

## The control node's side (built)

- `GET /api/devices/{name}`: the device's WireGuard config, whether it is split tunnel (only the
  network through the VPN), and a checksum that changes with the config.
- `PUT /api/devices/{name}` `{split}`: sets full tunnel or split tunnel; the same as *Change* on
  the Devices page.
- `POST /api/devices` `{name, public_key, group, split}` (8 December 2026): the device with the
  WireGuard key the phone made. The phone sends the public key only (44 letters and digits ending in `=`). The
  answer is `{name, config, qr, dns_search, masters}`: the config's `PrivateKey =` line is empty and the phone
  fills in its own private key; `qr` is empty. With two masters in use, each gets the same public key. The answer comes
  once each master that answers has the key on its running VPN server; `masters` is `[{name, ready}]` in the config's
  order, and Kiwi keeps its one-time place for a master whose `ready` is false (off, or slow to load it).
  `kiwi-server enroll FLEET NAME --public-key KEY` does the same. A public key that is on the VPN
  already is refused before anything is made; when the key cannot be written, the device made for
  it is removed again.
- **For who is no admin** (22 December 2026): the code an admin made is the yes to one place on the VPN. It names the
  device, its group, its tunnel and whether the person may change that. At the join's yes this goes into the record of
  whose the controllers are (`device` of the controller: `name`, `group`, `tunnel` `full` or `split`, `tunnel_choice`,
  `until`, and `key`, the phone's public key once it made the place). The phone of an operator, of a viewer, or of a
  person nobody has set yet may then, with its own controller key:
  - `POST /api/devices` with that name and its own public key, within the hour after the yes. `group` is the code's or
    left out. `split` counts only with `tunnel_choice`, else the code's tunnel is made; the answer's `split` says which.
    Asked again with the same key it gives the same answer; with another key 409.
  - `GET /api/devices/NAME` of that device. `may_split` says whether it may change the
    tunnel.
  - `PUT /api/devices/NAME` `{split}` where an admin allowed it, and nothing else.
  - `DELETE /api/devices/NAME-join`: its one-time VPN key, 200 also when that is gone.

  Everything else of the devices is refused as any route its role does not have. A device an admin removes is not made
  again by the phone.
- **The person may change it** (the owner, 22 December 2026: the admin decides): off unless the admin turns it on
  where the phone is added; later under the device's ⋮ (*Allow tunnel change*, *Lock tunnel*), with
  `kiwi-server control device NETWORK NAME --tunnel-choice on|off` or `PUT /api/devices/NAME {"tunnel_choice": true|false}`.
  In the audit log. An admin's own phone always chooses.
- **A split tunnel and Android's lock**: with *Block connections without VPN* on, a phone with a split tunnel has no
  Internet. The ⓘ beside the choice says so.
- **No restart** (the owner, 8 December 2026: downtime always sucks). wg-easy 7 has no call for a
  public key alone. The master adds the device, then the public key goes into wg-easy's state file
  (`wg0.json`) with no private key beside it, and onto the running VPN server the way wg-easy changes
  it itself after every change: its `wg0.conf`, then `wg syncconf` in its container. Nothing else on
  the VPN notices. Only when that fails is the VPN server started again, and `enroll` says so. The
  WireGuard key the first master made for a device, given to the second one, goes the same way.
- wg-easy 7 reads its state file only when it starts; until then it holds in memory the WireGuard
  key it made. A change through its API (a device added or removed) writes the file and the VPN
  server's WireGuard config anew from memory, and the phone's public key is gone. So `enroll` reads the file
  before such a change, and gives back every public key wg-easy does not hold yet right after it. A
  change on wg-easy's own admin page is not covered: the phone then loses its VPN until its VPN
  server starts again.
- The control page and Kiwi Server show no QR code and no WireGuard config file for such a device:
  "NAME made its own key; its config is on the phone." The API's answer stays as above: Kiwi needs
  it.

## One QR code

The owner, 8 December 2026: adding a phone took two places (*Add a phone or laptop* for its
VPN, then *Add a computer* for the invite). Now *Add a phone or computer*, *Smartphone*,
*Controller* makes one QR code that does both. A controller may manage the network.

The problem it solves: before the phone has the VPN, it cannot reach the control node.
The control page answers on the VPN, and at home on the LAN only. So the code carries
a one-time WireGuard config besides the controller invite:

```text
https://control.HOST/#join=CODE&as=NAME&group=GROUP&vpn=CONFIG
```

- `join`: the controller invite, as *Add controller* makes it. It works once, for fifteen
  minutes; its last part names the network's CA: the first 32 hex digits of its SHA-256.
- `as`: the name the phone joins as, and its device name on the VPN.
- `group`: the group the phone goes into on the VPN.
- `vpn`: a WireGuard config with a one-time VPN key, `NAME-join`, made by
  the masters: a split tunnel, only the network goes through it. It is compressed with zlib and
  written in base64url without padding. A network without a master has no VPN: then
  `vpn` is left out, and the phone joins on the home Wi-Fi.

Everything after the `#` stays on the phone: a browser never sends it. The whole code
fits one QR code (about 650 characters with two masters). The page shows the same text
with the scheme `kiwi://` as a link, *Open in Kiwi*, for the phone itself: Kiwi
registers `kiwi://` and takes it straight into joining. Any app can register that
scheme, so a browser on Android gets
`intent://HOST/?f=…#Intent;scheme=kiwi;package=io.github.derlocke_ng.kiwi;end`: Android gives
it to Kiwi and to no other app. `f` is the part after the `#`, encoded; Kiwi reads it since
0.1.344. With an older Kiwi, scan the QR code or copy the link.

### The one-time VPN key

- **Its group.** It is in the group `kiwi-join`, which reaches the control page and
  nothing else: no other device, no Internet, no other admin service (the control page is
  named in its reach, the admin switch is off). The first phone code makes the group, then the
  masters and the control node's machine have to take it (an apply): the page starts
  that apply when nothing else waits on those machines, and otherwise asks you to apply
  them first. No code is made until every master and that machine are known to have
  its rules: that apply ended well for each, or each was applied since the group was
  made. A machine's one-time VPN key (Install over VPN) goes into a group that reaches
  nothing and has no Internet through the VPN (`internet: false`), else into `kiwi-join`:
  its install media make that group where the network has neither, and wait without an apply
  until every master and that machine run its rules, which they take within minutes
  without an apply (26 December 2026); the key is on every master in use, as a phone's is. A group
  that reaches nothing but the Internet does not count: the key could use the master as
  its exit. The group is never offered as a choice. Of the master itself it reaches only
  the names (DNS) and ping ([network.md](../network-reference.md#access-rules)).
- **Its name.** A device name ending in `-join` is a one-time VPN key's: no device or
  desktop may have one.
- **Its time.** It is noted before it is made, so that a one-time VPN key made only in part is
  found and taken off, or used again by the next try. Its time is the invite's: it goes
  when the invite runs out unused or is revoked, two minutes after the phone put itself
  on the VPN with its own WireGuard key (`POST /api/devices` from that phone), and an hour
  after the join at the latest.
- **The master ends it by itself.** When the one-time key is made, each master and its standby masters
  get a systemd timer (`kiwi-join-end-NAME`, persistent: a machine that was off does it
  when it starts) for the end of the invite plus an hour. Its service waits for the VPN
  server, swaps the one-time key at once for a WireGuard key that nobody holds (state file
  and running interface, no restart), then deletes `NAME-join` through wg-easy's own API, so that
  wg-easy's memory agrees, and gives the keys given since wg-easy started (a phone's own
  key) again right after, as kiwi-server does around every change. A try that fails is
  tried again. So the one-time key ends also while the control node's secret store is closed or the control
  node is gone. The
  timer and its script hold a name and a public key, no secret; wg-easy's password stays
  in its container. The end is kept in the network data beside its WireGuard config
  (`secrets/devices/NAME-join.ends`): an apply of a master or a standby sets the timer
  again (a RAM master started anew), or ends it at once when its end has passed.
- **Every master confirms.** The control node takes the one-time key off every master
  (`enroll --remove`, which goes on past a master that has it no longer). Its note stays
  until no master has it; a master that does not answer is tried again later and later,
  up to an hour apart, and the one-time key is listed under *Problems* on Home and on Devices meanwhile.
  This runs beside the control node's timer, never inside it.

What Kiwi does with the code (to be built in kiwi-app; until then Kiwi refuses the code
and the earlier ways stay):

1. Start its VPN with the one-time config.
2. Join over it: `GET /api/ca`, check the CA against all of the invite's 32 hex digits
   (refuse fewer: an older kiwi-server's invite has 8, which a forged CA can match), `POST /api/join`
   with `{code, name, key}`. An empty name takes `as`.
3. Log in (`POST /api/controller/hello`), make its own WireGuard key and put the phone on the VPN with it:
   `POST /api/devices` with `{name, group, public_key}`, a full tunnel.
4. Switch its VPN to its own WireGuard config. The one-time VPN key goes two minutes later
   by itself;
   `DELETE /api/devices/NAME-join` takes it off at once.

Several invites can be out at once: a phone's code does not void a laptop's invite.
Controllers, *Invites out* lists them and revokes one (`GET`, `DELETE /api/invites`). A
wrong code costs its sender a wait before its next try is looked at (2, 4, 8 … seconds,
up to fifteen minutes); it voids nobody's invite.

A phone that is no controller gets the device's QR code as before: in Kiwi, *More*, *VPN*,
*Scan a device's QR code*, or in the WireGuard app.

## How Kiwi knows a site, and its limit

Auto-connect turns the VPN off on a Wi-Fi only when a machine of the network answers there, on
port 443 at an address inside that Wi-Fi, with a certificate of the network's CA for one of the
network's names. A Wi-Fi's router or name server can say anything, but cannot make such a
certificate.

**Limit:** it can forward the connection to a machine that has one. A hostile router that relays
TCP port 443 at an inside address to any endpoint of the network it can reach (a master's public
name, a service shared over a linked network) gets a real machine to answer, with its real
certificate. Kiwi then takes that Wi-Fi for a
site and turns the VPN off. So "no Wi-Fi can talk the VPN off" holds only against a Wi-Fi whose
owner reaches no endpoint of the network, and anyone reaches a master's public name.

**Possible fix (not built):** the control node tells the phone over the VPN which site it is at,
and Kiwi turns the VPN off only on that word, not on a certificate seen on the Wi-Fi.

## A master's new WireGuard key

While a master's WireGuard key is being rotated ([rotate-ca-vpn.md](rotate-ca-vpn.md)),
`GET /api/devices/NAME` carries `vpn_next`: the master's VPN address with its old and new public key.
Kiwi keeps it with the config and takes the other key when that master stays silent through the
tunnel, as the agents do (kiwi-app #100). The control node notes each device whose config Kiwi
fetches, and the keys it was told. The switch in the maintenance window waits for every such phone
with a tunnel to the master until it was told the new key. A phone Kiwi has not fetched from for 30
days no longer counts. A phone told the new key is not listed as a device to update.

**Limit:** Kiwi learns the new key only while it is open and logged in. *Switch now* waits for
nobody. A phone that was not opened before then loses that master's tunnel until Kiwi fetches its
config again: on the LAN, or with the VPN off when it is a full tunnel through that master.

## Open

- Between a public key given and wg-easy's next start, a change on wg-easy's own admin page writes
  back the WireGuard key it made itself. After the move to wg-easy 15, check whether its API takes a
  public key.
