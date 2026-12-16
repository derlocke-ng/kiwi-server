# Using your network

Your machines run. This page is about the days after: getting your own devices
onto the network, opening its services, and keeping it well.

## Get a device onto the network

The services of your network open by their web address (`cloud.papaya.home`)
and only from a device that is on the network. There are three ways onto it.

**Your controller, the computer you run Kiwi Server on.** A controller is a
computer or phone that may manage the network: with Kiwi Server, the desktop
app, or with Kiwi, the Android app. In Kiwi Server: the Devices area,
*Connect…* (Home offers *Connect* when the controller is not on the network).
In a terminal:

```bash
kiwi-server connect ~/kiwi/fleet.yaml
```

The controller is put on the VPN as a device of its own, with a connection
that carries only your network. Everything else on it stays as it is.
[This controller on the VPN](network.md#this-controller-on-the-vpn) says
what it changes.

**A phone, a tablet, another laptop.** On the VPN these are devices: each has a
WireGuard config only. On an Android phone, Kiwi carries the phone's VPN: it
makes the phone's WireGuard key and fetches its config from the control node.
In Kiwi Server and on the control page: *Add smartphone or PC*
([control.md](control-reference.md#add-smartphone-or-pc)). In a terminal:

```bash
kiwi-server enroll ~/kiwi/fleet.yaml phone --qr
```

Scan the QR code in Kiwi on the phone (*More*, *VPN*, *Scan a device's QR code*), or
with the WireGuard app on a device without Kiwi. To show the QR code again later, or
to save it as an image, while the secret store is open
(`kiwi-server secrets unlock`, see [Security](security.md#the-secret-store)):

```bash
kiwi-server qr ~/kiwi/secrets/devices/phone.conf
kiwi-server qr ~/kiwi/secrets/devices/phone.conf --png > phone.png
```

**Everything at home at once.** A gateway node (a node with the gateway preset)
is your home's DNS server (Pi-hole, which also blocks ads) and VPN gateway.
Anything at home that uses that node's address as its DNS server and as its
default gateway is on the network without any app, and reaches the Internet
through the VPN. Set the two addresses on each of them, or in your router's DHCP
settings for the whole home.

## Open a service and log in

Kiwi Server shows "Open a service" at the top of a machine's page, the control
page in its *Services* area. A click opens the service in your browser.

The first time, a service asks for a user name and a password. They were made
when its app was set up:

- Kiwi Server: *Logins…* on the machine's page;
- the control page: the "Logins" card on the machine's page, "Show password";
- a terminal:

```bash
kiwi-server logins ~/kiwi/fleet.yaml
```

Some services have no login to show: Immich lets the first person who opens it
make the admin account, and in Vaultwarden everyone makes their own.

## Keep it well

| What | Where |
|---|---|
| Is everything running? | Home in Kiwi Server and on the control page, `kiwi-server status` |
| Changed a setting | *Apply* on the machine (Kiwi Server, control page), `kiwi-server apply <machine>` |
| Newer versions of the apps | *Update network* on the control page, `kiwi-server update [machine...]` |
| Does every name answer after an update? | The name check, `kiwi-server check`: every name of the network from the master (the services of a machine without the VPN on that machine itself), and every public name from your controller as a stranger reaches it, its certificate checked |
| A network backup (the network's settings and keys in one encrypted file) | *Download network backup* in the Backups area, `kiwi-server network backup`; keep it away from your machines, with the recovery key |
| Restore data | *Restore…* in Kiwi Server, *Restore* on the control page; [Backups](backups.md) |

The commands take the network on this computer by themselves; with several,
name its fleet file ([Commands without the fleet file](getting-started.md#commands-without-the-fleet-file)).

The recovery key you wrote down at the start and a network backup are what
restore everything when the controller or the control node is lost.

What happens when something breaks, and whether you could restore it today:
[Recovery](recovery.md).
