# The network

All your machines and devices share one private network, a VPN. Wherever a phone or laptop is, it reaches your services as if it were in the office,
and nobody else does.

Everything connects to the *master*, your rented server. It is the only machine that the Internet can see. The machines at your sites open the
connection themselves, so no site's router needs open ports.

## Which way you reach the Internet

A device can send its whole traffic through the VPN. Its Internet then comes out at one of these, chosen when you made the network:

| | |
|---|---|
| **The master's own connection** | the default and the simplest. Websites see your rented server's address |
| **Riseup** | a second VPN behind the master: websites see Riseup's address. Free and without an account. Run by volunteers, so it is slower |
| **A VPN provider** | Mullvad, Proton VPN, NordVPN, Surfshark, AirVPN, Windscribe, IVPN, FastestVPN or another one with WireGuard. You need an account there |

To change it, open the master's *Settings*, then the VPN client. If a device should only reach your network and keep its own Internet, give it a
*split tunnel*: [Change a device](add-devices.md#change-or-remove-a-device).

## Names

Every service has a name such as `cloud.papaya.home`: the app, the machine, and your network's ending. Your network answers these names
itself and blocks advertising and tracking on the way. The connection is encrypted, with a certificate from your network's own authority.

## Access control

A device belongs to a *group*; one in no group reaches everything. A new network has five:

| Group | For | May open |
|---|---|---|
| `devices` | your own devices | everything |
| `family` | everyone who uses the apps: staff, or a family | every app, but not what controls the network |
| `guests` | visitors | the machines at your sites, but no other devices and no controls |
| `routers` | a router that brings a whole site | everything except the controls |
| `pentest` | someone who tests the network | nothing |

**Access rules** on the [control page](control.md) shows each group's current access. Open a group, tick machines or single services,
and press *Save*. The machines that need the change then offer **Apply**.

The *controls* are the control page, Pi-hole, Portainer and the backup server. A group opens them only with its own
switch, *Admin services*, or one of them named for it at its machine.

## A machine at another site

A machine can stand at a branch office, in a data centre or in a home office. Add it like any other: it connects to the master automatically,
whatever router it is behind. Machines at two sites can keep each other's backups, so each has an offsite copy.

## Link another network

Two Kiwi networks, yours and a partner's, can open single services to each other. Each keeps its own master, keys and administrators.

1. Under **Linked networks**, download your link file and send it to the other network's administrator. Nothing in it is secret.
2. They do the same. Each of you adds the other's file and presses **Link network**.
3. Each ticks what the other may open. Nothing is open before that.

4. Each device that opens a service of the other network imports that network's CA certificate once: **Linked networks**, **CA certificate**.
   It can sign that network's names only. Without it, the browser warns.

Your phone then opens a service of the other network by its name. You can even use the other network's way to the Internet.

Two Nextclouds, each opened to the other network, can [share files](network-reference.md#share-files-between-two-nextclouds) between their people.

## Let strangers in without a VPN

- **By a public name**, such as `cloud.example.org`. The Internet can then reach that service, so use it only where you need it:
  [Open a service to the Internet](public-services.md).
- **Over Tor.** The service gets an address that anyone opens with Tor Browser. Your own address stays hidden:
  [Onion services](network-reference.md#onion-services).

## When something is slow or hangs

If pages open but uploads hang, the connection probably carries smaller packets than usual. New devices are set up for that. For a machine, its
page has **Measure the MTU** behind the ⋮.

## More

Commands, VLANs, two masters and all settings: [The network in detail](network-reference.md).
