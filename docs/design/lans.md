# LAN groups and VLANs (19 November 2026)

The owner, 18 November: "many companies use those, so we should keep that in mind to
integrate/support that (kinda like the subnet-group filter)". Step 1 is built in 2.217.0
(kiwi-modules 0.96.0, kiwi-stack 0.9.17), step 2's tagged interfaces in 2.223.0 (kiwi-modules
0.98.0, kiwi-stack 0.9.18); an app on one VLAN only and step 3 are proposals.

## What there is now

The access rules (what each group may reach) know two kinds of "who": a VPN group (a VPN subnet
of addresses on the master's VPN) and a linked network. The home network itself is trusted as
a whole: any computer or phone at home reaches every node's services across the switch, by the
node's LAN address (docs/network.md, DNS), and only the master's firewall and the nodes' nginx
filter, both on VPN addresses.

## Step 1: a LAN group

A LAN group, a subnet or VLAN of the home network with its own access rules, is a third kind of
"who", in the same words as the other two:

```yaml
defaults:
  lan:
    groups:
      iot:    { subnet: 192.168.20.0/24, reach: [cloud.papaya] }
      office: { subnet: 192.168.10.0/24, reach: [apps], admin: false }
```

- What is not in a LAN group stays as today: the home network reaches everything. A network
  without `lan.groups` changes nothing.
- No VLAN hardware needed: any subnet the home routes can be a LAN group, a guest Wi-Fi with its
  own subnet as much as a VLAN.
- Enforced where the packets are: each node's nginx (the same allow and deny lines as for a VPN
  group, `reverse-proxy.access`), and each node's nftables table `kiwi_lan` (kiwi-stack) for the
  ports, checked before a published container port's DNAT; and since 2.218.0 the gateway node,
  for what it routes from the home network into the VPN (machines at another site, nodes by their
  VPN address): its chain `KIWI_GW_LAN` lets a LAN group through to what it was given only. While
  the chain is missing (at boot, or after a reload of firewalld), the VPN is closed for the LAN.
- Proven on a kernel by `tests/drills/lan-netns.py`: rootless namespaces, a node with the table
  kiwi-stack writes, a namespace in a LAN group and one in none, and a published port. The
  gateway node's part: `tests/netns/lan-groups.sh` in kiwi-modules.
- A LAN group's subnet keeps out of every other range the network uses
  (`config.Fleet.ranges_in_use`, each named in the refusal): the VPN groups, each master's VPN
  subnet, range of devices in no group and isolated subnet, the linked networks' VPN subnets
  and groups as they are seen here, each machine's Docker subnet, Docker's default bridge and
  podman's default network (10.88.0.0/16, 14 Dec 2026).
  A site's LAN and a machine's VLANs are not in that list: a LAN group may be the whole LAN.
  `access` refuses a new or changed one (the control page and Kiwi run it); one in the fleet
  file from before is a warning, so the network goes on applying (backlog 98, 14 Dec 2026).
- `kiwi-server access FLEET iot cloud.papaya`, the control page's and Kiwi Server's *Access
  rules*: one more row per LAN group, as for the VPN groups. `tests/drills/access.py` gets a test
  address in a LAN group's subnet.

## Step 2: a machine on several VLANs

```yaml
network:
  address: 192.168.1.30/24          # untagged, as now
  vlans:
    - { id: 20, address: 192.168.20.5/24, name: iot }
```

Built in 2.223.0, the same on every operating system: `kiwi-stack apply` makes the tagged
interface (`eth0.20`, or `vlan20` where the name would be longer than 15 characters) on the parent
network interface named (`interface:` of the VLAN, else the machine's `network.interface`, else
the network interface of the default route), gives it its address and no default route, and
writes `/etc/kiwi-server/vlans`. `kiwi-vlans.service` makes them again at boot, after their parent
network interface and before the network and the containers. A VLAN that is gone or changed
loses its interface first. One set of `ip` commands instead of NetworkManager keyfiles and
networkd files: the machines run either, and an interface made this way is left alone by both.

`validate` checks each VLAN: a number from 1 to 4094, once; a private IPv4 address with its
network (`/24`), not in the machine's own network, the VPN subnet or another VLAN; a name made
of lowercase letters, digits and `-`. A VLAN named as a LAN group must have its address in that
group's subnet: the LAN group's access rules (step 1) are then what anything on the VLAN may open
on the machine.

Proven without a switch in `tests/drills/vlan-netns.py`: a Linux bridge with VLAN filtering, the
node on a trunk port (untagged 1, tagged 20), a namespace on an access port of VLAN 20 reaches
the node there, an untagged one with an address of VLAN 20 does not, the LAN group's ports hold.

An app answers at one VLAN only since 2.239.0 (kiwi-modules 0.101.0): every app that publishes
ports has the setting `listen` (*Listen address*, Advanced), and its ports are bound to that
address. Left: a second Pi-hole for an IoT network that knows no other names (an app runs once
per machine). On the control page and in Kiwi Server a machine's VLANs are a setting (LAN,
*Tagged VLANs*) since 2.224.0.

## Step 3: the gateway per VLAN

The gateway app routes between VLANs only where the *Access rules* allow it, and serves DHCP
and DNS per VLAN when the home's router does not.

## Tests without a managed switch

As `tests/drills/translate-netns.py` does for linked networks: rootless network namespaces on this
computer, a Linux bridge with `vlan_filtering`, VMs or namespaces on tagged and untagged ports,
the node's rendered firewall and nginx lines.
