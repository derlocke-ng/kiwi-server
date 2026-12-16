# kiwi-server

kiwi-server sets up and looks after your own private network: a few machines
of your own with your files, photos and passwords on them, reachable from
anywhere over your own VPN. It covers the network in
[Kiwi Network](https://kiwi-network.eu), for people who want to run this
themselves and know what an IP address is, or will look it up.

You describe the network once, by answering a few questions (the first-run
setup): which machines there are and what each one does. kiwi-server keeps the
answers as the network data, and a *fleet file* holds them as a plain file.
Once you have a control node, it keeps the network data and every change goes
through it. kiwi-server then makes install media for every machine that
install it without asking, sets it up over SSH, and keeps it going: updates in
a maintenance window you choose, a backup every night, an encrypted disk that
unlocks at boot, and a way back when a machine is lost.

- **A master and nodes**: the *master* is the only machine reachable from the
  Internet, usually a small rented server. By default it only passes traffic
  on and keeps none of your data. The *nodes* run your apps, at home, at a
  friend's or in an office; you reach them over your VPN.
- **What a node can run**: Nextcloud, Immich, Paperless, Vaultwarden, Forgejo,
  a DNS server that blocks ads (Pi-hole), a gateway for your home network,
  XMPP, game servers and more, each as an *app* built from a *module*
  ([Roles and modules](docs/roles.md)).
- **Operating systems**: Fedora CoreOS, uCore or Debian stable on a PC or a
  rented server; Armbian on a board such as an Odroid ([Boards](docs/boards.md)).
- **One interface**: the control page on your control node
  ([The control node](docs/control.md)). **Kiwi Server**, the desktop app, and
  **Kiwi**, the Android app, offer the same, and the command line
  (`kiwi-server`) does everything too.
- **No root on your computer**: installed into `~/.local`; the build tools that
  make install media run in a container when they are missing.
- **The words**: each thing has one name, listed in [Words](docs/words.md).

## Install

With [kiwi](https://github.com/derlocke-ng/kiwi-updater):

```bash
kiwi catalog add https://github.com/derlocke-ng/kiwi-catalog.git   # once per machine
kiwi install kiwi-server
```

Or from the checkout: `./install.sh install`. What it needs, and the build
tools: [docs/install.md](docs/install.md).

## Quick start

New here? [Your first network](docs/first-network.md) is the guide.
Take the way that fits what you have. All three ask the same questions (the
first-run setup) and lead through the same steps: the master first, then one
machine after the other.

| You have | Start with |
|---|---|
| a Linux desktop | **Kiwi Server** in the app grid (`kiwi-server-gui`): *Start a new network* |
| a terminal | `kiwi-server init`, then `kiwi-server next` until it says that every machine is set up |
| only a phone or a Windows PC | the [starter stick](docs/getting-started.md#without-a-linux-computer-the-starter-stick): a machine started from it shows a page that asks the same questions |

```bash
kiwi-server init           # a new network: a few questions, into ~/kiwi
kiwi-server next           # does the next step; run it again until all runs
kiwi-server status         # how every machine is doing
kiwi-server logins         # the address, user name and password of every service
kiwi-server update         # Update network: every machine, one after the other
```

`kiwi-server` alone lists the everyday commands, `kiwi-server help all` every
one. With one network on your computer you can leave out its fleet file
([how the network is chosen](docs/getting-started.md#commands-without-the-fleet-file)).
What the machines need, and each step: [docs/getting-started.md](docs/getting-started.md).

## Documentation

| | |
|---|---|
| [Install](docs/install.md) | kiwi or the checkout, what it needs, the build tools |
| [Your first network](docs/first-network.md) | a guide: one rented server and one machine at home, then a second one, then one at another place |
| [Getting started](docs/getting-started.md) | a new network, the first install media, apply, offline media, netcup servers |
| [Example setups](docs/examples.md) | pictures of possible networks and what each machine and app does |
| [The fleet file](docs/fleet.md) | the settings, the role block, names and the domain |
| [Roles and modules](docs/roles.md) | master and node, presets, a public hub, XMPP, [accounts](docs/roles.md#accounts), the LAN cache, writing a role |
| [The network](docs/network.md) | joining the VPN, DNS, app naming, the MTU, machines at another site, linked networks, [routers](docs/routers.md) |
| [Machines](docs/machines.md) | operating systems, the output, first boot, updates, a master in RAM, Wake-on-LAN, suspended by day |
| [The control node](docs/control.md) | kiwi-server on a node, with the control page; the machine agent on every machine; the start page, the status page and the front page for strangers |
| [Boards](docs/boards.md) | Odroid and other arm64 boards: `kiwi-server adopt` |
| [Backups](docs/backups.md) | the network backup, each machine's data, restore, moving an app, a warm standby for an app |
| [Security](docs/security.md) | the secret store, encrypted disks, NBDE (unlocking at boot), SSH |
| [Kiwi Server](docs/gui.md) | the desktop app |
| [Words](docs/words.md) | one name per thing, with its standard source |
| [Development](docs/development.md) | tests, kiwi-modules and kiwi-stack, [the module reference](docs/modules.md) |

Plans and design: [docs/ROADMAP.md](docs/ROADMAP.md) and
[the other pages in docs/](docs/README.md). Release notes:
[CHANGELOG.md](CHANGELOG.md).

## Made with AI

Kiwi Server is developed with the help of AI: Anthropic's Claude and GitHub Copilot. Releases are tested and checked before
they go out. Mistakes can still happen. If you find one, please [open an issue](https://github.com/derlocke-ng/kiwi-server/issues);
for a security problem, see [SECURITY.md](SECURITY.md).

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

The icon is kiwi-server from [kiwi-icons](https://github.com/derlocke-ng/kiwi-icons).
