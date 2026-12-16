# Routers: reaching the VPN from a whole LAN

A device on the VPN (a phone, laptop or router with a WireGuard config) resolves every
name of the network and reaches every node. A LAN behind a router can do the same
without WireGuard on each of its computers and phones, in one of two ways:

- **The router is a device on the VPN.** It runs WireGuard with a config the master
  issued, and routes the VPN subnet (`10.X.0.0/16`, your network's own: `mesh_subnet` in
  the fleet file) into the tunnel. This is the *split tunnel*: only the VPN's traffic goes
  through. The *full tunnel* sends everything, so the whole LAN reaches the Internet
  through the master's exit.
- **A static route to a gateway node.** The router has no tunnel; it sends the
  VPN subnet to a node on the LAN that runs the `gateway` app, which
  forwards it through its VPN client.

Either way, one DNS rule replaces the per-machine overrides you would otherwise
keep by hand: the network's domain (`*.home`) is forwarded to the master's
Pi-hole, which knows every machine and service name. Nothing else about the
router's DNS changes.

What the LAN cannot do: reach anything *behind* another router by its LAN
address. Only VPN addresses work. That is by design.

## OpenWrt

kiwi-server writes the whole configuration as a uci script:

```sh
# the router as a mesh client: its config from the master's wg-easy, in the routers group
kiwi-server enroll fleet.yaml router --group routers                            # -> secrets/devices/router.conf
kiwi-server openwrt fleet.yaml --wireguard secrets/devices/router.conf          # split: only the mesh
kiwi-server openwrt fleet.yaml --wireguard secrets/devices/router.conf --full   # full: everything

# no tunnel on the router: a static route to the gateway node lime (needs its static LAN address)
kiwi-server openwrt fleet.yaml --via lime
kiwi-server openwrt fleet.yaml --via 192.168.1.5
```

Copy the output to the router and run it:

```sh
kiwi-server openwrt fleet.yaml --wireguard secrets/devices/router.conf > kiwi.sh
scp kiwi.sh root@192.168.1.1:/tmp/ && ssh root@192.168.1.1 sh /tmp/kiwi.sh
```

The script installs the WireGuard package if it is missing, creates an
interface `kiwi` with the router's WireGuard key and VPN address, one peer for the master
with `route_allowed_ips` so that the VPN subnet (or everything) is routed, a firewall zone
`kiwi` that the LAN may forward into with masquerading and MSS clamping, and the
dnsmasq forward for the network's domain. With `--full`, dnsmasq sends every
lookup to the master's Pi-hole instead. Every section is named, so running the
script again replaces what it wrote before.

The same by hand, for reference: `network.kiwi` is an interface with
`proto='wireguard'`, `private_key`, `addresses` and `mtu` (the network's `wg_mtu`,
1376 by default, the MTU of the master's `wg0`; the config's own `MTU` only
when the network has no master); `network.kiwi_peer`
is a `wireguard_kiwi` section with `public_key`, `endpoint_host`,
`endpoint_port`, `persistent_keepalive='25'`, `route_allowed_ips='1'` and
`allowed_ips`; `firewall.kiwi` is a zone with `masq='1'` and `mtu_fix='1'`,
plus a forwarding from `lan`; and in `dhcp`, `server='/home/10.X.0.1'` on the
dnsmasq section.

## FritzBox

Fritz!OS can import a WireGuard config and has static routes, but no per-domain DNS
forwarding, so the DNS rule moves to a node:

1. **Tunnel**: Internet → Permit Access → VPN (WireGuard) → Add Connection →
   connect to another WireGuard service → import the config file the master
   issued. The imported `AllowedIPs` decides split tunnel or full tunnel.
2. **Or a static route**: Home Network → Network → Network Settings → IPv4
   Routes: destination `10.X.0.0` (your VPN subnet), subnet mask `255.255.0.0`, gateway
   the gateway node's LAN address.
3. **DNS**: point the LAN at a Pi-hole. Either set the gateway node as the
   local DNS server under Home Network → Network → Network Settings → IPv4
   Settings, or let the node's own DHCP server hand itself out with the
   `dns.dhcp_*` settings and the dhcp-relay app. The node's Pi-hole carries
   the network's names and forwards the rest to the master.

Static routes and the tunnel can coexist; the tunnel wins for the VPN subnet.

## Any other router

The same three facts: a WireGuard config for the router, or a static
route for your VPN subnet (`10.X.0.0/16`) to the gateway node's LAN address; and DNS for
the LAN pointed at a Pi-hole that knows the network's names, which is any node running the
`dns` app. Routers with dnsmasq underneath (DD-WRT, Tomato, pfSense's forwarder)
take the one-line forward `server=/home/10.X.0.1` as well.
