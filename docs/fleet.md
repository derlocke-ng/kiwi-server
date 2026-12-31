# The fleet file

The fleet file is your network in writing: one text file, `fleet.yaml`, with every machine, its apps and their settings.
The control page and Kiwi Server read and write it for you, so you never have to open it.

It is useful when you want to read your whole network at once, keep its history in Git, or change many machines in one go.

## An example

One rented server and one machine in the office, with Nextcloud and Paperless:

```yaml
defaults:                        # for every machine that says nothing else
  target: ucore                  # the operating system: ucore, coreos, debian or armbian
  domain: home                   # papaya becomes papaya.home
  timezone: Europe/Berlin
  disk: /dev/nvme0n1             # booting the install media erases this disk without asking
  admin:
    user: core                   # the administrator on every machine
    ssh_keys: [~/.ssh/id_ed25519.pub]
  updates: { days: [Sun], time: "03:30" }

hosts:
  sorbet:                        # the master, a rented server
    role: master
    target: debian
    disk: /dev/vda
    master:
      vpn-client: { vpn_provider: riseup }        # how devices reach the Internet
      vpn-server: { wg_host: vpn.example.org }    # the name or address devices connect to

  papaya:                        # a machine in the office
    role: node
    node:
      modules: [mesh, reverse-proxy, cloud, paperless]
      cloud: { nextcloud_datadir: /mnt/data/nextcloud }
```

A longer one, with a comment on every line, comes with `kiwi-server init fleet.yaml --example`.

## How to read it

- **`defaults`** apply to every machine. A machine's own value wins.
- **`hosts`** has one block per machine. Its name is the machine's name.
- **`role`** is `master`, `node`, or `bare` for a machine with nothing but the operating system.
- **The block named like the role** holds the apps. `modules` lists them by the name in [the list of apps](apps.md), and each
  app's settings stand under its name.
- **Files**, such as `secrets/papaya.home.conf`, are named as seen from the folder of the fleet file.

A setting that is missing has its default. `kiwi-server roles -v` lists every setting with its default, and the app's page
on the control page explains each one.

## Change it by hand

You edit the file on the computer you manage the network with, in `~/kiwi` unless you chose another folder.

1. With a control node, fetch its newest version first: `kiwi-server control pull ~/kiwi/fleet.yaml`.
2. Edit the file, then look for mistakes: `kiwi-server validate ~/kiwi/fleet.yaml`. It names the machine and the setting,
   and what is still to do, such as a machine that has not joined the VPN yet.
3. See what a machine ends up with: `kiwi-server show ~/kiwi/fleet.yaml papaya`. Secrets are hidden.
4. See what would restart: `kiwi-server preview ~/kiwi/fleet.yaml papaya`.
5. With a control node, send it there with `kiwi-server control push ~/kiwi/fleet.yaml` and press **Apply** on the control
   page. Without one: `kiwi-server apply ~/kiwi/fleet.yaml --changed`.

## No passwords in it

A password has no place in the fleet file. What you leave out is generated, and what you type on the control page goes into
the encrypted *secret store*. `kiwi-server logins ~/kiwi/fleet.yaml` shows the passwords of every app.

An older file may still have passwords in it. This moves them into the store, unchanged:

```bash
kiwi-server secrets keep ~/kiwi/fleet.yaml
```

## Good to know

- **The network's ending** is yours to choose. `.internal` is reserved for private networks.
  `.home`, `.corp` and `.mail` are not given out today.
  Avoid `.local`, which Apple devices treat differently, and `.lan`, which many routers keep for themselves.
- **Addresses**: a machine takes the address your router gives it. To give it one yourself, write
  `network: { dhcp: false, address: 192.168.1.20/24, gateway: 192.168.1.1 }`.

Everything else the file can say, from VLANs to ranges of addresses, is in [The fleet file in detail](fleet-reference.md).
