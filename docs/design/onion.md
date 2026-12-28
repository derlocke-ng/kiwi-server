# Onion services

Some services are for people who are not on the VPN and whom you do not know: a git
server, a Nostr relay, a website. An onion service (a service reachable only over Tor) gives
such a service an onion address anyone can open with Tor Browser, without a public name, an
open port at home or your IP address in anyone's log.

## Rules

- **Tor on a node uses the VPN by default.** It shares the VPN client's network and leaves
  through the master or a commercial VPN. A rented master without a VPN client sends Tor
  traffic from its public IP address. On a node or a master at home without a VPN client,
  Tor needs the owner's explicit choice (`onion: { without_vpn: true }`). Kiwi Server warns
  that the Internet provider can then see Tor traffic.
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

## Other apps through the VPN

With **Through the VPN** on an app that offers it (`paste: { through_vpn: true }` in the node's block),
the app reaches the Internet only through the machine's VPN client. How people reach the app stays the same.
The onion app has its own setting, `without_vpn`, as above.

## Still proposed

- The emergency channel of [recovery.md](recovery.md): SSH and the control page as onion
  services with client authorization only.

## Mind

- A service open to everyone is open to everyone: keep its own registration off unless you
  want strangers to have accounts (`git: { registration: false }` is the default).
- Some apps insist on their usual web address in links they generate. Pages work; a
  link that names `https://git.papaya.home` does not open for a stranger.
