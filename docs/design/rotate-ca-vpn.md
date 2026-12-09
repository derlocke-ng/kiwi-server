# Rotating the CA and the masters' WireGuard keys (design, 9 December 2026)

Step 6 of [engine.md](engine.md) says that every key can be rotated from the control node and
that no key type is wired in. The SSH keys, the service secrets and the Tang keys could be
rotated before (`kiwi-server rotate`). This page adds the two that could not: the network's CA,
and each master's WireGuard key. Both matter when a controller is lost, and when an algorithm
has to be swapped for another one.

Status: designed, a first version built and tried on a made-up network of virtual machines
(see [Tried](#tried) at the end). Not released.

## The CA

Every machine, desktop and controller trusts the network's CA, and some devices trust it because
a person imported `kiwiCA.pem` by hand. A new CA can therefore not replace the old one in one
step: whatever has not learned the new one yet would stop reaching the machines. The rotation
keeps both for a while (an overlap):

1. **A new CA beside the old one.** It has its own key and its own name (`kiwiCA` and the time it
   was made) and the same name constraints. The old CA signs a second certificate for the new
   CA's key, a *cross certificate*.
2. **Every machine's certificate is issued again by the new CA**, with the same key and the same
   names. A machine's chain is its certificate and the cross certificate. A client that trusts
   only the old CA follows the cross certificate to it; a client that trusts the new CA stops at
   the new one. Checked with curl, Python and Node (OpenSSL 4.0) on 9 December 2026.
3. **Everything learns both CAs** with what it fetches anyway (table below).
4. **Finish.** A person finishes the rotation once everything has the new CA: the old CA is no
   longer trusted, and the chains end with the new CA. A device that still has only the old CA
   certificate fails from then on, and needs the new one.

**The way back:** while the rotation is under way, *Undo* makes the old CA sign again and be
the only one trusted. Every machine's certificate is issued again by it, with the same key.
Nothing had stopped trusting the old CA, so nothing breaks. After *Finish*, the way back is
another rotation.

A machine takes its new certificate with its next pieces, but kiwi-stack restarts nginx for it,
and a restart that is the effect of a change elsewhere waits for the machine's maintenance window
([engine.md](engine.md)). Until then nginx shows the old certificate, which every client still
trusts. *Now* on a machine's page restarts it at once. *Finish* only after every machine has
restarted (the control page names what waits on each machine).

| Who | Gets both CAs with | Known gap |
|---|---|---|
| Machines | their next pieces: the system's trust and the machine agent's own copy | apps that read the CA once when they start (Vault, Paperless, Immich, the backup client) take it at their next restart; the cross certificate covers them until then |
| Desktops | their next profile: the system's trust, and the CA the agent checks the control node with (agent 19) | none |
| Controllers (Kiwi Server, `kiwi-server`) | every pull: the CA they check the control node with (`control/ca.pem`) | a controller that does not sync before *Finish* has to join again |
| The control page | `/api/ca` shows both | none |
| Kiwi app (Android) | not built: it keeps the CA of its join and checks a page's certificate by its first certificate only | pages inside the Kiwi app fail from step 2 on, until the Kiwi app fetches `/api/ca` again (a change in kiwi-app) |
| Devices where a person imported `kiwiCA.pem` | by hand | they work through the cross certificate until *Finish* |
| Linked networks | not built: their copy of this network's CA, and the certificates this network signed for their machines | a new link file before *Finish* |

### The CA's kind of key

`tls.ca_key` in the fleet file says which kind of key a new CA gets: at the first render of a
new network, and at a rotation (`rotate ca --key-type` chooses another one for this rotation).
The machines' own certificate keys stay RSA-4096.

| `tls.ca_key` | Browsers (Chrome, Firefox, Safari) | curl, Python, Node, Go |
|---|---|---|
| `rsa4096` (the default) | yes | yes |
| `ecdsa-p384`, `ecdsa-p256` | yes | yes |
| `ed25519` | no ([mkcert discussion 477](https://github.com/FiloSottile/mkcert/discussions/477)) | yes (curl, Python and Node tried) |

Android was not tried. No hybrid or post-quantum signature is offered: no browser accepts one
yet. The setting is where one would go.

## A master's WireGuard key

A WireGuard interface has one key, and every machine, desktop and device on the VPN names the
master's public key in its config. There is no overlap: the moment the master takes a new key,
every config that names the old one stops working. The control node may be reachable only
through that VPN. So the new key is announced first, and every machine and desktop that an agent
looks after takes it by itself:

1. **Announce.** A new key pair for the master is made on the controller and kept in the secret
   store. Every machine's pieces (`kiwi/wireguard-next`) and every desktop's profile (`vpn_next`)
   name the master's VPN address, the old public key and the new one. Nothing changes yet.
2. **Switch,** once the control page shows that every machine and desktop has its pieces and
   profile of now. The master's VPN server (wg-easy) takes the new key and starts again; its
   tunnels stop for a few seconds. Its standby masters take the same key. The network data's
   copy of the master's VPN server and every WireGuard config the network keeps name the new key.
3. **Follow.** A machine or desktop whose tunnel to that master stays silent for 150 seconds takes
   the other of the two keys and starts the tunnel again (the machine agent; on a desktop the
   agent that Kiwi Agent installed). One that reaches the control node gets new pieces or a new
   profile with the new key anyway. A device with only a WireGuard app needs its new WireGuard
   config: its QR code on Devices. The control page lists those devices before the switch.
4. **Finish.** The announcement leaves the pieces and profiles.

**The way back:** before the switch, *Cancel* forgets the new key. After it, *Back to the old
key* puts the old key on the master again, and the machines and desktops that took the new one
go back the same way: silent for 150 seconds, the other key.

- **Two masters:** each master's key is rotated by itself. A machine or desktop with a tunnel to
  each keeps the other master while one of them switches.
- **A standby master** answers with the master's key, so it takes the new key with the master.
- **A RAM master** gets its VPN server back from the network data at every start, and the network
  data has the new key from the switch on.
- **Linked networks** use the link's own key (`federation_secret`), so the switch does not touch them.
- **The machines' own WireGuard keys** (each device's and machine's key) are not rotated yet.

## What a person sees

The control page, Controllers, Lost controller: two rows beside SSH keys, service secrets and
Tang keys.

- **CA certificate:** never rotated, last rotated, or under way. *Rotate CA* (with the kind of
  key), then *Finish* or *Undo*.
- **WireGuard keys of the masters:** one line per master: never rotated, announced, switched.
  *Announce new key*, then *Switch now* or *Cancel*, then *Finish* or *Back to the old key*. The
  devices that need their new WireGuard config are named.

The command line: `kiwi-server rotate NETWORK ca [--key-type KIND] [--finish | --undo]` and
`kiwi-server rotate NETWORK wireguard MASTER [--switch | --finish | --back | --cancel]`.

## Open

- The control node does not yet finish by itself when every machine and desktop has the new CA
  or answers through the new key: a person presses *Finish*. Nor does *Finish* refuse while a
  machine still holds its nginx restart, or runs a machine agent from before agent 2, which never
  updates itself through its pieces (the lab's `ctl` did; one apply fixed it). Such an agent
  would be cut off by *Finish*.
- A certificate that changes restarts nginx (kiwi-stack), and the restart waits for the
  maintenance window. [engine.md](engine.md) says a certificate applies at once.
- Kiwi Server (the desktop app) has no rows for these yet; the control page has.
- The Kiwi app and linked networks, as in the table above.

## Tried

On 9 December 2026, on the made-up network of `tests/drills/engine-lab.sh` (masters `gate` and
`gateb`, control node `ctl`, nodes `deb2`, `core1` and `arm1`, desktop `desk1`), with
`tests/drills/rotate-lab.sh`:

- **The CA**, from RSA-4096 to ECDSA P-384. While under way, every machine's web address
  verified with only the new CA trusted and with only the old one (through the cross
  certificate); every machine and `desk1` trusted both, and every agent kept reporting. After
  *Finish*, only the new CA verified, the old one alone failed everywhere, and every agent still
  reported. Each machine showed its new certificate only after *Now* (see above). Linked networks:
  not tried, the lab has none.
- **`gate`'s WireGuard key**, switched while the machines and `desk1` had only the announcement:
  `ctl` and `deb2` (kernel WireGuard), `core1` and `arm1` (the vpn-client container) and `desk1`
  (NetworkManager) took the new key themselves; their tunnels to `gate` answered again after
  202 to 212 seconds. *Back to the old key* brought them back the same way (240 seconds), a second
  switch forward again (227 seconds). Devices with only a WireGuard app: not tried with a device.
