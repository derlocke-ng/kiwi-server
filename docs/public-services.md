# Open a service to the Internet

Everything on your machines is for your VPN only, until you decide otherwise. Sometimes strangers should get in: a shared folder for a club, a
chat server, a website.

Think first whether a [device on the VPN](add-devices.md) would do. What is open to the Internet is tried by strangers every day.

## With a name of your own

You need a domain, such as `example.org`.

1. At your domain's provider, let a name, for example `cloud.example.org`, point at your rented server's address.
2. On the [control page](control.md), open the machine, then **Settings**. On a node, enter the name under the app's *Exposure*.
   On a master, set the app's public name and turn on *Public* for the reverse proxy.
3. Save and apply the master. If the app runs on a node, apply that node next.

TCP ports 80 and 443 must reach the master for the certificate and the service.
The master forwards encrypted connections to the node over the VPN. You need no port forwarding on the node's router.

Admin pages, such as Pi-hole's, cannot be opened this way.

## Over Tor, without a domain

On a node, turn on the service's Tor switch under *Exposure*. You can also set up onion services under **Access rules → Onion services**.
After you apply the machine, its page shows the `.onion` address. Anyone with the address can open it in Tor Browser unless you set up client authorization under **Onion services**.

Not every service works that way: [which ones do](network-reference.md#which-services).

## See what is open

**Services** on the control page marks each service that is open to the Internet or over Tor: *Internet*, *Tor*.
