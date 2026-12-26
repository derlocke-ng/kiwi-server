# kiwi-server documentation

kiwi-server builds the machines of a [Kiwi Network](https://kiwi-network.eu).
The first-run setup asks which machines there are and what each one does; the
answers are the network data (the fleet file, `fleet.yaml`). kiwi-server makes
unattended install media for each machine and then sets up and maintains it
over SSH. Its command is `kiwi-server`; its desktop app is **Kiwi Server**
(`kiwi-server-gui`). Each thing has one name: [Words](words.md) lists them.

## Start

| Page | What it covers |
|---|---|
| [Your first network](first-network.md) | a guide from what to buy to the first backup, then a second machine and one at another place |
| [Other ways to start](getting-started.md) | from a Linux computer, the terminal, a phone or a server at netcup; what the machines need |
| [Install](install.md) | kiwi-server on your computer |
| [Example setups](examples.md) | four networks with pictures, from one office to two organisations |

## Every day

| Page | What it covers |
|---|---|
| [Using your network](using.md) | opening a service, logins, keeping it well |
| [Add a phone or PC](add-devices.md) | your devices onto the VPN, a lost one off it |
| [Managed desktops](managed-desktops.md) | an office PC or company laptop: installed by the network, its people log in with their account |
| [Accounts for people](accounts.md) | one login for every service, inviting people, when someone leaves |
| [Apps](apps.md) | every app a machine can run |
| [Status page and notifications](status-page.md) | whether everything works, and who is told when it does not |
| [The control page](control.md) | look after your network in the browser |
| [Controllers](controllers.md) | add, remove or replace a computer or phone that manages the network |
| [Kiwi Server](gui.md) | the desktop app |

## Guides for single apps

| Page | What it covers |
|---|---|
| [Open a service to the Internet](public-services.md) | with a name of your own, or over Tor |
| [Your own messenger](messenger.md) | XMPP for your people |
| [Game servers](game-servers.md) | Minecraft and others, asleep while nobody plays |
| [Your own AI](local-ai.md) | on your own machine |
| [An app of your own](own-apps.md) | an app that is not in the list: somebody else's, or yours |

## Machines and network

| Page | What it covers |
|---|---|
| [Machines](machines.md) | operating systems, install media, first boot, updates |
| [Boards](boards.md) | an Odroid or another arm64 board |
| [Write an SD card](write-card.md) | a board's disk image onto its SD card, here or in a machine |
| [The network](network.md) | the VPN, the way to the Internet, DNS, access rules, linked networks |
| [Routers](routers.md) | a whole LAN on the VPN through its router |

## Backups and security

| Page | What it covers |
|---|---|
| [Backups](backups.md) | the network backup, each machine's data, restoring |
| [Recovery](recovery.md) | what to do when data, a machine, the master, a device or a whole site is lost |
| [Security](security.md) | the secret store, encrypted disks, SSH, reporting a vulnerability |
| [For companies](companies.md) | what the GDPR, NIS2, DIN SPEC 27076 and others ask for, and what the network answers |

## Look it up

| Page | What it covers |
|---|---|
| [Words](words.md) | one name per thing |
| [Building blocks](building-blocks.md) | components, automation, access control |
| [The fleet file](fleet.md) | the settings behind the pages |
| [Roles and modules](roles.md) | what a master and a node are made of |
| [Module reference](modules.md) | every key of a module |

## In detail

Everything the short pages leave out, with the commands and settings: [starting](getting-started-reference.md), [machines](machines-reference.md), [the network](network-reference.md),
[backups](backups-reference.md), [recovery](recovery-reference.md), [security](security-reference.md), [Kiwi Server](gui-reference.md),
[roles and modules](roles-reference.md), [the fleet file](fleet-reference.md).

## For developers

[The control node in detail](control-reference.md) with its API, [development](development.md), [testing on real hardware](testing-hardware.md), the [roadmap](ROADMAP.md) and the
[design papers](design/README.md). You need none of them to use kiwi-server, and kiwi-network.eu does not show them.

The source of these pages is the `docs/` folder of
[derlocke-ng/kiwi-server](https://github.com/derlocke-ng/kiwi-server).
The pages link to each other with relative links, so the folder can be built
on its own or copied into a larger site.
