# Onion services

Some services are for people who are not on the VPN and whom you do not know: a git
server, a Nostr relay, a website. An onion service (a service reachable only over Tor) gives
such a service an onion address anyone can open with Tor Browser, without a public name, an
open port at home or your IP address in anyone's log.

## Rules

- **Tor never leaves through a home connection.** The Tor process of a node shares its VPN
  client's network: everything it sends goes through the VPN to the master and leaves
  there. A master with a VPN client to a commercial VPN sends it through that VPN; a master
  without one sends it from its own public IP address at the hosting provider. Either way
  your Internet provider at home sees WireGuard to your master, never Tor. In a network
  without a master a machine can still run onion services when its traffic leaves through a
  commercial VPN (a `vpn-client` with `vpn_provider: mullvad`, `protonvpn`, … among its
  apps): Tor leaves there, and your Internet provider sees WireGuard to that VPN. A machine
  with no VPN client runs no onion service, unless its owner chooses Tor without a VPN
  (`onion: { without_vpn: true }`): then Tor leaves through the machine's own connection,
  and the Internet provider can see that it is Tor.
  Behind a VPN is the default; without one is the owner's choice, said with a warning.
- **An onion service is one service of the machine's reverse proxy**, named as everywhere
  else: `git.papaya`. Tor hands the connection to the reverse proxy on a port that only the
  stack reaches; the reverse proxy answers as that one service and nothing else of the
  machine.
- **The onion address comes from the network's seed**, not from the machine: `kiwi-server` knows it
  before the machine is set up, and a machine installed anew keeps it.
- **Open to everyone, or with client authorization.** With no authorized clients, anyone
  who has the onion address gets in (and meets the service's own login). With client
  authorization, each person named (an authorized client) gets a client authorization key:
  without it the service cannot even be found. These keys come from the seed too, so an
  authorized client can be shown its key again and taken away again.

## In the fleet file

```yaml
hosts:
  papaya:
    node:
      modules: [..., onion]
      onion:
        services:
          git: {}                       # everyone with the address
          cloud: { clients: [anna] }    # only who has anna's key
```

`kiwi-server onion <fleet>` lists them with their onion addresses, `kiwi-server onion <fleet>
git.papaya` makes one, `--client anna` makes anna an authorized client and prints what anna
types into Tor Browser, `--remove` takes an authorized client or the service away. The
*Access rules* show them beside the groups and the linked networks.

## How it is built

- kiwi-modules, `onion`: a Tor container with `SocksPort 0`, one `HiddenServiceDir` per
  onion service, its onion service key and `authorized_clients` written at start from what
  kiwi-server rendered. `network_mode: service:<vpn-client>` on a node and on a master that has one.
- kiwi-modules, `reverse-proxy`: for a service with an onion address in `onion`, one more
  nginx server on port 8043 (not published) under the `.onion` name, proxying as the service
  does and telling the app behind it its usual name, so it does not redirect a stranger to a
  name only the VPN knows.
- kiwi-server, `onion.py`: the keys. Onion service key: Ed25519 from
  `HMAC-SHA256(seed, "onion/<host>/<service>")`; onion address: base32 of the public key, a
  checksum and the version. Client authorization key: X25519 from `…/<service>/<client>`.

## Later, same mechanism

- **An app through the VPN**, as the download client already is: a switch on an app that
  puts its container into the VPN client's network, so what it fetches leaves at the master
  (through its commercial VPN, or from its own address when it has none). Onion services are
  the first app after the download client to rely on it; the switch for others is one line in
  their Compose file and a setting.
- The emergency channel of [recovery.md](recovery.md): SSH and the control page as onion
  services with client authorization only.

## Mind

- A service open to everyone is open to everyone: keep its own registration off unless you
  want strangers to have accounts (`git: { registration: false }` is the default).
- Some apps insist on their usual web address in links they generate. Pages work; a
  link that names `https://git.papaya.home` does not open for a stranger.
