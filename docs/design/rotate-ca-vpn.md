# Rotating the CA and the masters' WireGuard keys (design, 9 December 2026)

Step 6 of [engine.md](engine.md) says that every key can be rotated from the control node and
that no key type is wired in. The SSH keys, the service secrets and the Tang keys could be
rotated before (`kiwi-server rotate`). This page adds the two that could not: the network's CA,
and each master's WireGuard key. Both matter when a controller is lost, and when an algorithm
has to be swapped for another one.

Status: built in 2.340.0, tried on a made-up network of virtual machines (see [Tried](#tried) at
the end).

## The CA

Every machine, desktop and controller trusts the network's CA, and some devices trust it because
a person imported `kiwiCA.pem` by hand. A new CA can therefore not replace the old one in one
step: whatever has not learned the new one yet would stop reaching the machines. The rotation
keeps both for a while (an overlap):

1. **A new CA beside the old one.** It has its own key and its own name (`kiwiCA` and the time it
   was made). The old CA signs a second certificate for the new CA's key, a *cross certificate*.
   Both carry the domains `tls.name_constraints` names now, see [The name constraint](#the-name-constraint).
2. **Every machine's certificate is issued again by the new CA**, with the same key and the same
   names. A machine's chain is its certificate and the cross certificate. A client that trusts
   only the old CA follows the cross certificate to it; a client that trusts the new CA stops at
   the new one. Checked with curl, Python and Node (OpenSSL 4.0) on 9 December 2026.
3. **Everything learns both CAs** with what it fetches anyway (table below).
4. **Finish.** The control node finishes the rotation a day after every machine and desktop
   trusts the new CA and the apps that read it at their start have restarted; *Finish now* does
   it at once. The old CA is no longer trusted, and the
   chains end with the new CA. A device that still has only the old CA certificate fails from
   then on, and needs the new one. Finishing is refused while a machine or desktop is behind
   (see [Who a finish waits for](#who-a-finish-waits-for)).

**The way back:** while the rotation is under way, *Undo* makes the old CA sign again and be
the only one trusted. Every machine's certificate is issued again by it, with the same key.
Nothing had stopped trusting the old CA, so nothing breaks. After *Finish*, the way back is
another rotation.

A machine takes its new certificate with its next pieces, and nginx serves it at once: kiwi-stack
(0.9.51) writes the proxy's certificate files in place and nginx reloads, without a restart and
without waiting for the maintenance window. Another container that mounts the proxy's certificate
(Kanidm serves its sign-in with it) reads it at its start, so it restarts as before, in the
window; the cross certificate covers it until then, and the finish waits for it.

| Who | Gets both CAs with | Known gap |
|---|---|---|
| Machines | their next pieces: the system's trust and the machine agent's own copy | apps that read the CA once when they start (Vault, Paperless, Immich, the backup client) take it at their next restart; the cross certificate covers them until then |
| Desktops | their next profile: the system's trust, and the CA the agent checks the control node with (agent 19) | none |
| Controllers (Kiwi Server, `kiwi-server`) | every pull: the CA they check the control node with (`control/ca.pem`) | a controller that does not sync before *Finish* has to join again |
| The control page | `/api/ca` shows both | none |
| Kiwi (the Android app) | `/api/ca` after each login, every half hour and when the registry names another CA; it takes a new CA only when the CA it trusts signed its cross certificate (kiwi-app 0.1.209) | a phone not opened during the whole overlap joins again |
| Devices where a person imported `kiwiCA.pem` | by hand | they work through the cross certificate until *Finish* |
| Linked networks | over the link, from control node to control node: the new CA, and the certificates this network signed for their machines ([what the masters tell each other](federation.md#what-the-masters-tell-each-other)) | a linked network without a control node takes a new link file before *Finish* |

### The name constraint

`tls.name_constraints` limits the names a CA may sign. Since 27 December 2026 a new CA and its
cross certificate carry those domains without a leading dot (`home`, not `.home`). That permits
the domain itself and every name below it; `.home` permitted only the names below. A CA made
before is not rewritten: until *Finish*, a client that trusts only that one and checks its
constraint (OpenSSL and Go do) still refuses a certificate for the domain itself; Java does not
check a trusted CA's own constraint and takes it through the new cross certificate at once.
A cross certificate made before keeps its dot too: undo that
rotation and begin another one.

With the dot, a client that trusts only the old CA could be locked out by the cross certificate
from the start of a rotation. Measured on 27 December 2026:

| Client | Cross certificate with `.home` | With `home` |
|---|---|---|
| OpenSSL 3.5, Go 1.25, Java 21.0.13 | accepted | accepted |
| Java 21.0.1 and 17.0.9 | refused | accepted |
| Kiwi before its own repair, on Android 16 (emulator) | refused | accepted |

Names outside the domain are refused in both forms at a cross certificate
(`tests/drills/ca-constraint.py`). Java does not check the constraint of a CA it trusts directly.
Not tried: Android before 16, browsers, Java 8 and 11.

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
2. **Switch,** in the master's maintenance window, once every machine and desktop with a tunnel
   to it has the announcement, and every phone Kiwi carries with a tunnel to it has fetched it
   (`vpn_next` in `GET /api/devices/NAME`; a phone Kiwi has not fetched its config from for 30
   days no longer counts); at once when the master has no window. *Switch now* does it at once;
   while somebody has not fetched the new key, it names them and asks (command line: refused without `--anyway`),
   because they are cut off from the VPN until they have it. One function decides who that is, for the control
   page, its API and the command line (`rotate.switch_waits`). When it cannot know (a list that cannot be read, a
   control node that does not say it), the switch is refused and says what is not known, and `--anyway` or the
   question's answer does it; the control node does not switch by itself then either. The step that changes the master
   asks once more itself, under the rotation's lock, and refuses when somebody is behind whom nobody confirmed:
   `--anyway=NAME,NAME@BEGUN` (the page's and Kiwi Server's *Switch now…*, `at: switch-anyway:NAME,NAME@BEGUN` over the
   API) carries whom the question named and when that rotation began (its digits), `*` in place of the names that this
   was not known. `at: switch-anyway` alone (an older Kiwi) means those who are behind when it is asked for; `--anyway`
   alone, typed by a person, whoever it is. The master is asked which key its running VPN server has
   (`wg show wg0 public-key`) and whether the file it starts from names the same one: before the switch, where a
   master that cannot say its key, or has one the network does not know, is left as it is; and after it, for up to
   five minutes where the connection ended with the old key. The master's VPN server takes the new key (wg-easy
   starts again for it). With any other answer, or none, the old key is put back on the master and asked for the
   same way; no config changes, and the switch fails and says what the master answered with. Only when the master
   is known to have the new key do the network data's copy of its VPN server, its standby masters (asked too) and
   every WireGuard config the network keeps get it. From before the master is touched until then a mark is on the
   disk (`put` in `secrets/rotation.json`), with the control node and its spare too where they answer: a switch that was
   cut off is switched again or cancelled, a way back that was cut off is gone back again, and until then *Finish* is
   not possible. While the mark stands, the master gets the key whatever its VPN server says, and a stopped one is
   started with it: only the machine itself has to answer. The machines'
   tunnels to it are gone until they follow (step 3): about 3 to 4 minutes, which is why it waits for the window.
3. **Follow.** A machine or desktop whose tunnel to that master stays silent for 150 seconds takes
   the other of the two keys and starts the tunnel again (the machine agent; on a desktop the
   agent that Kiwi Agent installed). One that reaches the control node gets new pieces or a new
   profile with the new key anyway. Kiwi does the same for its phone after 3 minutes without a
   handshake (kiwi-app 0.1.211). A device with only a WireGuard app needs its new WireGuard
   config: its QR code on Devices. The control page lists those devices before the switch.
4. **Finish,** a day after every machine and desktop answers through the new key, and the master
   and its standby masters with it (*Finish now*: at once). The announcement leaves the pieces
   and profiles. Refused while one of them is behind.

**The way back:** before the switch, *Cancel* forgets the new key. After a switch that was cut off it puts the
old key on the master first, checked the same way, and forgets the new one only once the master has the old one. After it, *Back to the old
key* puts the old key on the master again (checked the same way), and the machines and desktops that took the new one
go back the same way: silent for 150 seconds, the other key. The control node does not switch
again by itself after that: *Switch now* does.

## Who a finish waits for

Finishing cuts off whatever has not got the new CA or key: an agent that checks the control node
with the old CA alone, a tunnel that names the old key when the announcement leaves the pieces.
So a finish is refused, on the page, through the API and on the command line, while one of these
is behind, and the message names each with why:

- a machine whose machine agent is older than agent 2 (it cannot take its pieces);
- a machine or desktop that has not reported the new CA (the CA) or whose tunnel to the master
  still names the old key (a WireGuard key), or whose agent does not say yet (machine agent 3,
  Kiwi Agent's agent 20 say it);
- a machine that was applied, or a desktop that reported once, and has not reported since the
  control node started;
- the master or one of its standby masters whose VPN server does not answer with the new key;
- the CA: a linked network that has not answered over the link since the control node started, does not
  know the new CA yet, or whose machines still have certificates the old one signed;
- the CA: a machine whose apps wait to restart in its maintenance window. An app that reads the
  CA or the proxy's certificate only when it starts (Vault, Paperless, Immich, the backup
  client, Kanidm) has the old one until then; the row names them ("deb2: accounts restarts in its
  maintenance window, Sunday from 03:30"). So the finish by itself comes after that window;
  *Now* on the machine's page restarts them at once. A restart held for another reason waits too:
  it lands in the same window.

The agents say it in their reports: the SHA-256 fingerprints of the CA certificates they check the
control node with, the master keys their tunnels name, the new keys announced to them, and on a
master its VPN server's key. Nothing secret. `kiwi-server rotate … --finish --skip NAME` leaves a
machine out (one that is gone for good). A switch has no `--skip`: `--switch --anyway`.

Once nothing waits, the control node finishes by itself a day later, with an audit line and a
notification; the row says when. Someone falling behind in between starts the day again.

| Step | By itself | At once |
|---|---|---|
| CA: finish | a day after every machine and desktop trusts the new CA and their apps restarted (in the maintenance window) | *Finish now* (refused while one is behind) |
| WireGuard: switch | in the master's maintenance window, once every machine and desktop with a tunnel to it has the new key | *Switch now* |
| WireGuard: finish | a day after every machine, desktop and standby master answers with the new key | *Finish now* (refused while one is behind) |

- **Two masters:** each master's key is rotated by itself. A machine or desktop with a tunnel to
  each keeps the other master while one of them switches.
- **A standby master** answers with the master's key, so it takes the new key with the master.
- **A RAM master** gets its VPN server back from the network data at every start, and the network
  data has the new key from the switch on.
- **Linked networks** use the link's own key (`federation_secret`), so the switch does not touch them.
- **The machines' own WireGuard keys** (each device's and machine's key) are not rotated yet.

## What a person sees

*Rotate keys* (Kiwi Server's dialog, the control page's /controllers/lost; a controller's ⋮ *Lost or
stolen…*, Recovery and Find lead there), two groups beside SSH keys, service secrets and Tang keys. Controllers
shows a *Rotate keys* row only while something is under way (the owner, 9 December 2026: nothing of it standing
on Controllers).

- **CA certificate:** its kind of key and when it was last rotated, or under way. *Rotate…* (the same kind; the
  row's ⋮ for the others), then *Finish now…* (greyed with who it waits for) or ⋮ *Undo…*.
- **WireGuard keys of the masters:** one row per master: *Announce new key…*, then *Switch now…* (⋮ *Cancel…*),
  then *Finish now…* (⋮ *Back to the old key…*). The devices that need their new WireGuard config are a row of
  their own.

The command line: `kiwi-server rotate NETWORK ca [--key-type KIND] [--finish | --undo]` and
`kiwi-server rotate NETWORK wireguard MASTER [--switch [--anyway[=NAME,…]] | --finish | --back | --cancel]`.

## Open

- Linked networks, as in the table above.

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

The same day, later, with the steps the control node takes by itself (kiwi-stack 0.9.51, machine
agent 3, Kiwi Agent's agent 20; `tests/drills/rotate-lab.sh reports|pids|job|steps`):

- **The CA**, from ECDSA P-384 back to RSA-4096, begun on the control page. Within two minutes every
  machine and `desk1` reported the new CA, and every machine served its certificate from the new
  CA without *Now*: nginx reloaded (its main process the same on all six machines before and after,
  nothing of it held). `deb2`'s Kanidm, which mounts the proxy's certificate, waited for the
  window, as before.
- **Finish refused**: `ctl`'s agent made to report agent 1; the row said "Finish waits for: ctl
  (its machine agent is older than agent 2 …)" beside a Finish now that cannot be pressed, and the
  page's step was refused with the same words.
- **Finished by itself**: with the day shortened to 10 minutes (`KIWI_ROTATE_FINISH_AFTER`, a
  test's setting), the control node finished 10 minutes after nothing waited (audit lines from
  the user `control`); every machine and `desk1` followed within a minute; only the new CA
  verified, nginx again reloaded, not restarted. The lab has no notification channel: the
  notification is tried in the tests only.
- **Held restarts**: in a third rotation (RSA-4096 to a new RSA-4096), `deb2`'s Kanidm waited for
  its window; the row said "Finish waits for: deb2 (accounts restarts in its maintenance window,
  Sunday from 03:30)" and the page's step was refused. *Now* on deb2's page restarted it; within a
  minute nothing waited, and Finish now went through.
- The WireGuard switch in the maintenance window and its finish by itself: tried in the tests,
  not in the lab (its window is on Sunday).
