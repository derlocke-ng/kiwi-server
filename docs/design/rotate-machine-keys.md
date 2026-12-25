# Rotating the machines' WireGuard keys (design, 22 December 2026)

Each machine has a WireGuard key for its tunnel to each master. The network made these keys when the machine was
added, so whoever saw the network's secrets knows them. `kiwi-server rotate <network> machine-key` replaces them,
and from then on the private half exists on the machine only.

The masters' own keys are rotated another way ([rotate-ca-vpn.md](rotate-ca-vpn.md)).

Status: built; tried with stand-ins and with WireGuard in network namespaces, not on real machines yet.

## The steps

For each machine, one master after the other, so that its tunnel to the other master stays as it is:

1. **The machine makes the key.** `kiwi-stack wg-key make` writes the private half to `/etc/kiwi-server/wireguard/`
   (root only) and prints the public half.
2. **The master takes the new key beside the old one**, and each of its standby masters. WireGuard gives an address
   to one peer only, so the VPN server gives the machine's address to the key that sent something last. The unlock
   tunnels' gate knows both keys. When one of these machines cannot be reached, it stops here: nothing has changed
   for the machine.
3. **The network's data names the new key** in the machine's VPN config: the public half and an empty `PrivateKey`
   line. The secret store is written to the disk now, and the spare control node gets it: a takeover in the middle
   of the rotation finds both keys. The job waits for the spare a minute at most, goes on without it and says so.
4. **The machine gets the config** with an update. It fills its private key in, keeps the config it had, and starts
   the tunnel again, in its maintenance window if it has one. When the master stays silent for 150 seconds the
   machine takes the other config, and so on.
5. **The master heard the new key:** the old one goes from the master, its standby masters and the network's data.

A master accepts both keys from step 2 to step 5. The control node goes on with step 5 when the machine's agent
says that its new key works.

## A power cut in between

`tests/test_machine_key.py` cuts the run before and after every call to a machine and every write of the secret
store, once with the unwritten changes lost and once with them there. After each cut the machine must be on the
VPN of both masters and of the standby master, also once every master has its data from the network again, and the
next run must finish. The same holds when the spare control node takes over at any of these moments.

| Cut after | What is there | What the next run does |
|---|---|---|
| 1, the key is made | a key file on the machine that nobody uses | makes another one, or uses it; the unused one goes at the end |
| 2, on some of the masters | the old key works everywhere | puts the pair on the others |
| 3, before the store is on the disk | the old key works; the new one may be on the masters | from step 2 |
| 3, after it | the machine's next update brings the new key; both work | step 4 |
| 4, while the machine writes its config | the old config, or the new one with the old one kept beside it | the machine goes on: see kiwi-stack's usage page |
| 4, the master starts again | it reads both keys again and gives the address to the one that sends | waits until it heard the new key |
| 5, before the masters have it | both keys work | takes the old one out |
| 5, on some of the masters | a standby master still accepts the old key | it goes with its next update |

## What else needs care

- **A machine installed anew** holds none of the keys it made. An apply sees that and gives it one made here, the same
  way. Install media bring such a key from the start; the running machine keeps working until it is wiped. Rotate
  again after the install to have the private half on the machine only. When the master says that the machine's tunnel
  still runs with the key it no longer holds, that key stays until the other one is heard; when the master does not
  say, nothing changes.
- **A network backup from before the rotation** names the old keys. A network restored from it does not let the
  machine onto the VPN: reach it over the LAN and apply. Make a network backup after a rotation.
- **Install media made before the rotation** carry the old key: a machine installed from them does not get onto the VPN.
  Make them again before you use them. The control page shows them as *Outdated*. When one was installed from old media
  all the same, reach it over the LAN and apply.
- **Skip** leaves a machine as it is. When it was told of its new key already, its masters keep both.
- **Not covered:** a machine in RAM (its boot medium brings its key), a master that still runs wg-easy, and the
  WireGuard keys of desktops and devices (a phone with Kiwi makes its own).
