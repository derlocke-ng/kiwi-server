# Open a service to the Internet

Everything on your machines is for your VPN only, until you decide otherwise. Sometimes strangers should get in: a shared folder for a club, a
chat server, a website.

Think first whether a [device on the VPN](add-devices.md) would do. What is open to the Internet is tried by strangers every day.

## With a name of your own

You need a domain, such as `example.org`.

1. At your domain's provider, let a name, for example `cloud.example.org`, point at your rented server's address.
2. On the [control page](control.md), open the machine, then **Settings**. At the app, under *Exposure*, enter that name.
3. Save. Apply the rented server first, then the machine.

A certificate for the name is fetched automatically. Nothing is opened at your sites: visitors reach the rented server, and it passes them on,
still encrypted, so it cannot read along.

Admin pages, such as Pi-hole's, cannot be opened this way.

## Over Tor, without a domain

Turn on the switch for Tor under *Exposure* instead. The service then has an address ending in `.onion` that anyone opens with Tor Browser. Nobody
learns where it runs. You can also limit it to people who have a key from you.

Not every service works that way: [which ones do](network-reference.md#which-services).

## See what is open

**Services** on the control page marks each service that is open to the Internet or over Tor: *Internet*, *Tor*.
