# kiwi-server

kiwi-server sets up and looks after your own private network: a few machines
of your own with your files, photos and passwords on them, reachable from
anywhere over your own VPN. It is the network part of
[Kiwi Network](https://kiwi-network.eu), for people who want to run this
themselves and know what an IP address is, or will look it up.

You describe the network once, in one file (the *fleet file*): which machines
there are and what each one does. kiwi-server then makes install media for
every machine that install it without asking, sets it up over SSH, and keeps
it going: updates in a window you choose, a backup every night, an encrypted
disk that opens at boot, and a way back when a machine is lost.

- **A master and nodes**: the *master* is the one machine reachable from the
  Internet, usually a small rented server. It only passes traffic on and keeps
  none of your data. The *nodes* at home run your services; you reach them
  over your VPN.
- **What a node can run**: Nextcloud, Immich, Paperless, Vaultwarden, Forgejo,
  an ad blocker, a gateway for your home network, Jabber, game servers and
  more, each as a *module* ([Roles and modules](docs/roles.md)).
- **Systems**: Fedora CoreOS, uCore or Debian stable on a PC or a rented
  server; Armbian on a board such as an Odroid ([Boards](docs/boards.md)).
- **Three ways to work**: the desktop app (**Kiwi Server**), the command line
  (`kiwi-server`), and a page on one of your machines for the phone
  ([The control node](docs/control.md)).
- **No root on your computer**: installed into `~/.local`; the tools that make
  install media run in a container when they are missing.

## Install

With [kiwi](https://github.com/derlocke-ng/kiwi-updater):

```bash
kiwi catalog add https://github.com/derlocke-ng/kiwi-catalog.git   # once per machine
kiwi install kiwi-server
```

Or from the checkout: `./install.sh install`. What it needs, and the ISO
tools: [docs/install.md](docs/install.md).

## Quick start

Take the way that fits what you have. All three ask the same questions and lead
through the same steps: the master first, then one machine after the other.

| You have | Start with |
|---|---|
| a Linux desktop | **Kiwi Server** in the app grid (`kiwi-server-gui`): *Start a new network* |
| a terminal | `kiwi-server init`, then `kiwi-server next` until it says that every machine is set up |
| only a phone or a Windows PC | the [starter stick](docs/getting-started.md#without-a-linux-computer-the-starter-stick): a machine started from it shows a page that asks the questions |

```bash
kiwi-server init                             # a new network: a few questions, into ~/kiwi
kiwi-server next ~/kiwi/fleet.yaml           # does the next step; run it again until all runs
kiwi-server status ~/kiwi/fleet.yaml         # how every machine is doing
kiwi-server logins ~/kiwi/fleet.yaml         # the address, user name and password of every service
```

What the machines need, and each step: [docs/getting-started.md](docs/getting-started.md).

## Documentation

| | |
|---|---|
| [Install](docs/install.md) | kiwi or the checkout, what it needs, the ISO toolchain |
| [Getting started](docs/getting-started.md) | a new fleet, the first ISO, apply, offline media, netcup servers |
| [Example setups](docs/examples.md) | pictures of possible networks and what each part does |
| [The fleet file](docs/fleet.md) | the settings, the role block, names and the domain |
| [Roles and modules](docs/roles.md) | master and node, presets, a public hub, Jabber, [accounts](docs/roles.md#accounts), the LAN cache, writing a role |
| [The network](docs/network.md) | joining the mesh, DNS, names by service, the MTU, machines at another site, federation, [routers](docs/routers.md) |
| [Machines](docs/machines.md) | targets, the output, first boot, updates, a master in RAM, Wake-on-LAN, asleep by day |
| [The control node](docs/control.md) | kiwi-server on a home node, with a page for the phone; the agent on every machine; the start page, the status page and the front page for strangers |
| [Boards](docs/boards.md) | Odroid and other arm64 boards: `kiwi-server adopt` |
| [Backups](docs/backups.md) | the fleet directory, each machine's data, restore, moving a part, a standby for a part |
| [Security](docs/security.md) | the secret store, encrypted disks, unlock at boot, SSH |
| [The desktop app](docs/gui.md) | Kiwi Server |
| [Development](docs/development.md) | tests, kiwi-modules and kiwi-stack, [the module reference](docs/modules.md) |

Plans and design: [docs/ROADMAP.md](docs/ROADMAP.md) and
[the other pages in docs/](docs/README.md). Release notes:
[CHANGELOG.md](CHANGELOG.md).

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).

The icon is kiwi-server from [kiwi-icons](https://github.com/derlocke-ng/kiwi-icons).
