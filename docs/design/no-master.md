# A network without a master

For a home that starts with one machine and no rented server: a phone user with the
starter stick, or someone trying Kiwi Network out. The starter design leaves this open
([starter.md](starter.md), "No master yet").

## What happens today

Tried on 16 November 2026 with a network of one node (`cloud` preset) and no master:

1. `validate` passes, but says the node waits for `enroll`, "once its master runs".
2. `script` stops: the `vpn-client` app needs the WireGuard config that the master's
   VPN server issues.
3. Without `vpn-client` it stops again: "the stack setting vpn_ip (this host's mesh
   address) is required — cloud, vault are reachable at the mesh address".
4. Without a backup server, `backup` stops too. That is right: it needs somewhere to go.

So a node is built around its VPN address. Its names (`cloud.mango.home`) point at that
address, and the master's Pi-hole answers for them.

## What is built (kiwi-server 2.149.0, kiwi-modules 0.61.1)

- The stack setting `vpn: false` on a node: no VPN client (left out of the presets and of
  what apps require), and its static IP address at home stands in for its VPN address.
- The first-run setup (control page, Kiwi Server, `kiwi-server init`): "No master yet". The
  network then has no master; every machine at home gets `vpn: false` and needs a static IP
  address; the first one runs `dns` (Pi-hole) and answers for every machine's names with home
  addresses. A gateway node is refused: it leads into the VPN.
- The control page and Kiwi Server say what it means: no "master first", and no VPN for a
  phone (the Devices page says how a phone finds the names at home).
- Tried: the first-run setup on a local control page, the node's stack rendered (nginx on
  80/443 at home, Pi-hole's records). Not yet tried on a real machine.

- The home subnet stands in for the VPN subnet too, so what is only for the network
  itself (the control page) lets the home network in.
- `kiwi-server add FLEET node` in such a network writes `vpn: false` and asks for the
  static IP address. `kiwi-server add FLEET master --address A` puts every machine at home
  back onto the VPN (`vpn: true`, its VPN client back, first in its list of apps), comments
  kept; then: build and install the master, add each machine as a VPN peer and apply it.
- A drill: `tests/drills/starter-vm.sh alone` (the starter stick in a local VM, "No master
  yet", "Set it up", the names and the control page from the home network, a hard reset).
  Run on 16 November 2026 with the released 2.150.0: the machine became the node in 45 s with
  Pi-hole, nginx and the app that serves the control page, and no VPN client; its Pi-hole
  answers its names with the home address; the control page opens from the home network; all
  of it again after a hard reset.

- "Add a master" on the control page (Machines) and in Kiwi Server's "Add a host" (2.150.0); since 2.335.0 *Add machine*, *A rented server*, in both.

## Proposal

**The home address stands in for the VPN address.** A network with no master gives each
node `vpn_ip` = its static IP address at home. Every app that listens at the VPN address
then listens on the home network. Nothing else in the modules changes.

- `vpn-client` is left out of the presets while there is no master. `enroll` is not a
  step, and the first-run setup does not ask "where does the master run".
- **Names:** the first node runs `dns` (Pi-hole) and answers `*.home` with home
  addresses. The router hands it out as the DNS server; the control page says how, as it
  does for the gateway node today. Anything at home that does not get it keeps working by
  address.
- **Certificates:** the network's CA, as now. A phone trusts it the same way.
- **From outside:** nothing. That is the trade-off, and the control page says it plainly:
  "Your services open at home only. A master makes them open from anywhere."
- **Backups:** to a second machine at home, or a USB disk (`backup-server` on a node),
  as now. With one machine only, the control page warns that nothing is kept elsewhere.

**When a master comes** ("Add a master" on the control page):

1. The master is added and installed as today (the hosting provider's login, or install
   media).
2. Each node gets its VPN peer; `vpn-client` comes back into its apps; `vpn_ip` becomes its
   VPN address.
3. The names move to the master's Pi-hole. The node's own `dns` stays for the home
   network, and now forwards `.home` to the master as other nodes do.
4. Apply everything once, the master first. Bookmarks keep working: the names stay
   the same, only their addresses change.

## Open questions

- Should a node keep answering on its home address after the master comes? That is
  handy at home and is what a gateway node does already, but it is one more endpoint.
- Onion services without a master: built (2.155.0, kiwi-modules 0.63.0). Tor must never
  leave on the home line, so the machine needs a commercial VPN for its Tor traffic: a
  `vpn-client` with `vpn_provider: mullvad`, `protonvpn`, … among its apps. The home network
  is not routed into it; the VPN client to the network's own VPN stays refused while `vpn`
  is false ([onion.md](onion.md)). It gives access from outside without renting a server.
- The first-run setup gets a third answer under "Where it runs": "No master yet".

## What to build, in order

| Piece | Where |
|---|---|
| `vpn: false`: the home address as the VPN address, no VPN client | built: kiwi-modules 0.61.0 |
| "No master yet" in the first-run setup; what it means on the control page and in Kiwi Server | built: 2.149.0 |
| The warning when one machine keeps everything and nothing is backed up elsewhere | the control page's Recovery says it already |
| "Add a master" for a network that has none | built: `kiwi-server add`, the control page's Machines, Kiwi Server (2.150.0) |
| A drill: one node, no master | built: `starter-vm.sh alone` |
