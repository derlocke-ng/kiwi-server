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

To change it, open the master's *Settings*, change the VPN client and press **Save and apply**.
While the VPN client restarts, Internet access through it stops. To keep the device's own Internet connection, use a
*split tunnel*: [Change a device](add-devices.md#change-or-remove-a-device).

## Names

Setup asks for **Network name** first. Leave the advanced **Name ending** blank to use the name under `.internal`.
For example, *Blue Hill* gives `blue-hill.internal`. With no name you get `home`. You can always type your own domain.
`.internal` is reserved for private networks. `.home`, `.corp` and `.mail` are not given out today.

Every service has a name such as `cloud.papaya.home`: the app, the machine, and your network's ending. Your network answers these names
itself and blocks advertising and tracking on the way. The connection is encrypted, with a certificate from your network's own authority.

## Access control

A device outside all groups reaches everything by default. A new network has five *groups*:

| Group | For | May open |
|---|---|---|
| `devices` | your own devices | everything |
| `family` | everyone who uses the apps: staff, or a family | every app except admin services |
| `guests` | visitors | every node except its admin services, no other devices |
| `routers` | a router that brings a whole site | everything except admin services |
| `pentest` | someone who tests the network | Internet, DNS, ping and the master's Tor SOCKS proxy if enabled. No nodes or devices |

Open **Access rules** on the [control page](control.md) or in Kiwi Server and choose a VPN group.
For each app, **Reach other devices**, **Internet egress** and **Admin services**, choose one of three settings.

- **Allowed** gives the device access.
- **Not allowed** gives no access through this group. Another group may still allow it.
- **Blocked** wins over what another group of the device allows.

Under **Ports, linked networks**, enter `lychee:22` to allow a port or `!lychee:22` to block it.
The same applies to a linked network such as `kiwi2` or `!kiwi2`. Press **Save**.
The machines fetch the change within a minute or the page offers **Update network**.

**Admin services** include the control page, Pi-hole, Portainer, the backup server and the cache.
You can also allow individual admin services on nodes. On the master, choose **Allowed** for **Admin services**.

Choose the device's groups under **Devices**, ⋮, **VPN groups…**.
A new device without a group reaches nothing. [Read how several groups work together](network-reference.md#several-groups-for-a-device).

## A machine at another site

A machine can stand at a branch office, in a data centre or in a home office. Add it like any other: it connects to the master automatically,
whatever router it is behind. Machines at two sites can keep each other's backups, so each has an offsite copy.

## Link another network

Two Kiwi networks, yours and a partner's, can open single services to each other. Each keeps its own master, keys and administrators.

The first link file gives your network a permanent outside name such as `berg-k7mq`.
It includes a short form of your network name and four random characters.
Two networks can share the same name, domain, folder and VPN subnet.
If both use `home`, your `papaya.home` stays yours. You reach the other one as `papaya.berg-k7mq.home`.
Your own certificate authority (CA) signs that name. Your devices have nothing to import.
Existing links keep their names.

1. Open **Linked networks → Link a network**. Press **Save…** beside *Link file*. Exchange files with the other admin.
2. Open the other file under *Their link file* and press **Link network**.
   If *Return to* appears, download that file and send it back. The other admin imports it the same way.
3. Choose services under **Shared here** or **Access rules**. Save and apply the changes on both sides.
4. With different domains, the names stay the same. Each device imports the other network's CA certificate once.
   See [certificate settings](network-reference.md#a-linked-networks-certificates-on-your-devices) for where to find it.

Your phone then opens a service of the other network by its name. You can even use the other network's way to the Internet.

Two Nextclouds, each opened to the other network, can [share files](network-reference.md#share-files-between-two-nextclouds) between their people.

## Let strangers in without a VPN

- **By a public name**, such as `cloud.example.org`. The Internet can then reach that service, so use it only where you need it:
  [Open a service to the Internet](public-services.md).
- **Over Tor.** The service gets an address that anyone opens with Tor Browser. Your own address stays hidden:
  [Onion services](network-reference.md#onion-services).

## When something is slow or hangs

If pages open but uploads hang, the connection probably carries smaller packets than usual. New devices are set up for that. On a node's page,
choose **Measure the MTU** in the ⋮ menu.

## More

Commands, VLANs, two masters and all settings: [The network in detail](network-reference.md).
