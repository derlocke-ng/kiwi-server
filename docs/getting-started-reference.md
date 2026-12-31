# Starting in detail

What the starter stick, `init`, `next`, the install media and netcup's servers do, step by step. The short version is
[Other ways to start](getting-started.md); the guide is [Your first network](first-network.md).

## The starter stick

A network can also start from one USB stick and a phone or a Windows PC: the
starter stick, the same for everyone, which boots a machine and waits until a
network adopts it. The starter stick carries no secret; every copy is the
same. Download it from the newest release, with the file that checks it:

- https://github.com/derlocke-ng/kiwi-server/releases/latest/download/kiwi-starter.iso
- https://github.com/derlocke-ng/kiwi-server/releases/latest/download/SHA256SUMS

```bash
sha256sum -c SHA256SUMS     # "kiwi-starter.iso: OK"
```

On Windows: `certutil -hashfile kiwi-starter.iso SHA256`, and compare with the
line in `SHA256SUMS`. The release also has a signature made by the project's
build (`kiwi-starter.iso.sigstore.json`), for
`cosign verify-blob --bundle kiwi-starter.iso.sigstore.json --certificate-identity-regexp 'github.com/derlocke-ng/kiwi-server/' --certificate-oidc-issuer https://token.actions.githubusercontent.com kiwi-starter.iso`.
With kiwi-server installed, `kiwi-server build --starter` makes the same file
yourself.

Written to a USB stick (balenaEtcher, Rufus, or `dd`) and started on a machine
with a network cable, it checks the disks. To confirm a choice at
`http://kiwi.local`, enter the code on the machine's screen. After five
wrong codes, restart from the stick to try again.

- A blank disk, and only one in the machine: it installs there.
- A disk that holds something (Windows, another Linux): it asks first, on the
  screen ("type ERASE") and on a small page at `http://kiwi.local`, with one
  button. Nothing is erased without that yes.
- Several disks: the page at `http://kiwi.local` shows them, one button each;
  the one you press is erased and installed on, the others stay as they are.
  (Or unplug the others and start again.)
- One disk that is too small (under 16 GB): it installs nothing and says so.
- The disk is encrypted. Until a network adopts the machine and it was rebooted once after that, its TPM unlocks
  it; then the network's Tang servers do (network unlock: NBDE, Network-bound disk encryption),
  or a LUKS password you type at its screen. A machine
  without a TPM 2.0 (look for TPM, fTPM or PTT in its firmware settings) or with
  less than 4 GB of memory is installed without encryption only when you type
  `PLAIN` or confirm on the page. By default Kiwi refuses to send secrets
  to an unencrypted disk, so setup can stop.
- Without a Tang server, the machine needs its LUKS password after a reboot.
  Choose *Show LUKS password…* in its ⋮ menu to write it down. Type it at the
  machine's screen or use *Unlock disk* in Kiwi on the same network if *Boot SSH*
  is on. Updates on a machine that needs its password take effect when you reboot it.
- Kiwi keeps *Boot SSH* on for the control node and for machines that need it
  to unlock, *On demand* and *Planned restarts* among them. Where Tang on the
  same LAN unlocks every start, the first Apply after a start that Tang unlocked
  turns Boot SSH off. To keep it on, use the switch in
  *Disk unlock*.
- When an install stops, the page says why, with what the installer said.
- A machine that is installed already: it starts that system and says to take
  the starter stick out.

The installed machine shows where to open its page: `https://kiwi.local`, its
address, a setup code and a QR code, on its screen. The page runs the first-run
setup and makes the network. After five wrong setup codes from one IP
address, wait ten minutes.

The machine from the starter stick is the network's first machine on site: the
first-run setup lists it as "This machine", it keeps the IP address the router
gave it, and nothing is installed again. When the master runs, put your phone or computer
on the VPN in the group `devices`. On the node's card press *Connect to VPN*, then *Set up*.
The page moves to `https://control.<domain>` on the VPN.

Tried on 15 November 2026 in a virtual machine with a rented server as the
master (`tests/drills/starter-vm.sh first-node`): from the starter stick to a running
first node in a quarter of an hour, most of it the master's install; a hard
reset afterwards brought the node back as it was. Not tried yet: real hardware,
and logging in at the page's new address from a phone on the VPN. A rented master
can be picked on the page after a login at the hosting provider (*Log in, pick*;
[design](design/starter.md)).

## Make a network

```bash
kiwi-server init                # a few questions; the network goes into ~/kiwi/fleet.yaml
kiwi-server next                # does the next step and says what it did; run it again
```

`init` first lists the requirements: a master (the one machine reachable from
the Internet, usually a small rented server), a machine on site for your
files, a USB stick. It asks for the network name first.
Leave the advanced domain blank to use a name like `blue-hill.internal` for *Blue Hill*, or `home` without a name.
Next it asks where the master runs, its public IP address and how devices reach the Internet.
Then you choose what the machine on site does and where backups go. "No master yet"
is an answer too: the machines on site then answer at their own addresses,
on site only, and the first one answers for their names. A master can come
later ([A network without a master](design/no-master.md)). Everything else
it finds on your controller (the computer you run it on) or decides for you:

- the time zone, the keyboard and the language come from your controller;
- the static IP address of a machine on site is one that does not answer right
  now, so it looks free;
- the install disk is `auto`: the installer takes the machine's one disk;
- devices reach the Internet through the master's own connection (Riseup, free
  and without an account, and a VPN provider of yours are the other
  answers: [The way to the Internet](network-reference.md#the-way-to-the-internet));
- every machine's disk is encrypted;
- the secret store is made (the encrypted file with the network's keys and
  passwords), and the recovery key is shown once.

A wrong answer is asked again with a sentence that says what is wrong.
`init --all` also asks what has an answer that works (names, the operating
system, the disk, the name ending). Kiwi Server's **New network** runs the same first-run setup.
`init --example` and `init --domain` write an example instead. They give you no recovery key.
Neither does `init --no-store` or an answers file with `store: false`. Those leave the keys in plain files, and write
the passwords and keys you gave (a VPN provider's, the offsite login) into `fleet.yaml` as they are.

When the master runs at a hosting provider kiwi-server knows (netcup so far),
`init` offers to log in there and lists your servers: you pick one, and its
address is not typed.

`next` is the guide: it takes the first machine that is not set up, the
master first, and does its next step: putting it on the VPN, its install
media (the machine's own installer), or the setup once the machine
answers. Where a person has to act, such
as writing a USB stick, it says exactly what to do. `next fleet.yaml papaya`
takes that machine even when it was set up before: for one you installed
anew. A machine on site that gets its IP address from the router (by DHCP)
answers where only you can look it up (the router's page lists it):
`next fleet.yaml papaya --address 192.168.1.50`. With `--set-up` it only gives the
machine its LUKS password and sets it up, and never makes install media or
installs anything. If you uploaded the ISO yourself, use `--set-up` until the
first set-up succeeds. Until then `next --yes` can take a server that does
not answer for a new one and erase it.

For an install on disk, once kiwi-server has started the installer at the hosting
provider or set the machine up, `next` only sets it up or says it does not answer
yet. `--install-again` erases the disk and installs it again. A master in RAM
starts from its OS image. Only a configured scratch disk is erased.

A machine installed encrypted waits at its first start for the one-time LUKS password of its
install media; `next` gives it that password first, and its next run sets the
machine up. Kiwi Server's *Setup steps* do the same steps, and follow up
automatically a minute after the LUKS password. By hand, the steps are:

```bash
kiwi-server list fleet.yaml     # every host, where it stands and what comes next
kiwi-server validate fleet.yaml
kiwi-server build fleet.yaml    # the ISOs (base images cached in ~/.cache/kiwi-server)
kiwi-server stick output/papaya/papaya.iso /dev/sdX
```

New machines are named after fruits, masters after fruit dishes:

- `kiwi-server add fleet.yaml node` adds the next free fruit
- `kiwi-server add fleet.yaml master` adds a master; `--address` gives its
  public IP address. In a network without a master this also puts the machines
  on site onto its VPN
- `kiwi-server add fleet.yaml node mybox --preset gateway` uses a name of
  your own. The choices for `--preset` are `gateway`, `cloud` and `minimal` (the default)
- `kiwi-server names` prints the suggestions

What goes into the file: [The fleet file](fleet.md).

## Commands without the fleet file

```bash
kiwi-server                     # the everyday commands, one line each
kiwi-server help all            # every command
kiwi-server secrets --help      # the actions of a command, one line each
kiwi-server secrets open --help # one action: its arguments and its options
```

Most commands act on a network, and the network is its fleet file. You can
leave it out. A command then takes, in this order:

1. the fleet file (or its folder) in the variable `KIWI_FLEET`, for one shell;
2. the one you set with `kiwi-server network use ~/kiwi-2/fleet.yaml`;
3. the one network this computer knows: `~/kiwi/fleet.yaml` or a folder
   beside it such as `~/kiwi-2`, and the networks Kiwi Server opened lately.

When this computer knows two networks and you set none, the command does not
pick one. It stops, lists them and asks you to name one.
`kiwi-server network list` shows the networks it knows and which one it takes.
A fleet file named in the command always wins, so every command on these pages
also works with it: `kiwi-server status ~/kiwi/fleet.yaml papaya`. The folder
that holds it works too: `kiwi-server status ~/kiwi-2`.

A command that takes the default network says so first, on a line of its own:
`network: ~/kiwi/fleet.yaml (the only one here)`. Only commands that read,
such as `status`, `list`, `logins`, `preview` or `history`, then run straight
away. Every other command, such as `apply`, `update`, `remove` or a restore,
asks first and names the network's path. It also refuses `--yes`, so a script
has to name its network. When the folder you are in holds the
`fleet.yaml` of another network, the command stops and asks you to name one.

The commands also have names by what they act on. `kiwi-server machine`
lists what can be done to a machine, and the same works for `data` (a
machine's backups), `network`, `app` and `disk`. Each one runs a command of
the full list, which keeps its old name:

| New name | The same as |
|---|---|
| `kiwi-server machine restart papaya` | `kiwi-server power <fleet> papaya restart` |
| `kiwi-server data backup papaya` | `kiwi-server backups <fleet> papaya --now` |
| `kiwi-server data restore papaya nextcloud` | `kiwi-server backups <fleet> papaya nextcloud --restore` |
| `kiwi-server network backup` | `kiwi-server backup <fleet>` |
| `kiwi-server app move vault papaya lychee` | `kiwi-server move <fleet> vault papaya lychee` |
| `kiwi-server device add --this-computer` | `kiwi-server connect <fleet>` |

`kiwi-server update` does what *Update network* does on the control page. When
the network has a control node, join it as a controller first. The control
node updates itself if a newer release of the same major version is available.
It then updates the machines that are set up, its own machine last.
To run the update locally, set `KIWI_NO_FORWARD=1`. Without a control node,
`kiwi-server update` runs `apply --network-update --update --careful --reboot`
locally. `kiwi-server update papaya` updates only the machine you name.

## Look before a change

`--dry-run` makes a command say what it would do. Nothing is changed on a machine,
in the fleet file or at a hosting provider, also when `--yes` stands beside it.
`--yes` skips the confirmation prompt. It does not replace a name you must
type to erase data.

| Command | With `--dry-run` it says |
|---|---|
| `apply`, `update` | what would change on each machine, as `preview` does |
| `next` | the next step |
| `remove` | which machine would leave the network and, with `--erase`, what would be erased |
| `move`, `switchover` | the plan for the app |
| `power` | what a power-off or a reboot means for the machine |
| `firmware` | which firmware updates fwupd offers |
| `netboot` | which machine would install it again |
| `prune` | which old backups would go |
| `runbook` | what the runbooks of unreachable machines allow |
| `vps` | what would be done to the server at netcup |
| `accounts` | what would be done to the account; lists run as they are |

```bash
kiwi-server apply ~/kiwi/fleet.yaml papaya --dry-run
kiwi-server remove ~/kiwi/fleet.yaml fig --dry-run
```

`apply --dry-run` and `update --dry-run` create missing certificates on this
controller, including the network's CA if it has none.

With the fleet file left out, a command with `--dry-run` runs straight away,
as the commands that read do.

## Install a machine

Boot the machine from its install media (an ISO file). **The installer erases
the selected disk without further confirmation.** `disk: auto` skips USB and
configured data disks. CoreOS and uCore also skip disks under 8 GB. If several
eligible disks remain, CoreOS and uCore stop. Debian asks at the console
unless data disks are configured, in which case it also stops. To choose a
specific disk, set `disk: /dev/nvme0n1`, for example, before building.

CoreOS and Debian install and then **power off** (`install.on_done:
poweroff`, the default), so that you can take the USB stick or the hosting
provider's ISO out. `install: { on_done: reboot }` goes straight into the
installed system instead.

Install media that stay in the machine do not install it a second time. Each
build of install media has an id of its own, the installer leaves it on the
installed system (`/boot/kiwi-installed`), and before anything is erased it
looks for it there. When it finds it, nothing is installed and the screen says
so. A uCore machine with UEFI then puts its disk first and reboots into it; any
other machine powers itself off after a minute, and starts from its disk once
the media are out. To install a machine again on purpose, build its install
media again: the new build has a new id. (Or add `kiwi.reinstall` to the
kernel line at the boot menu of the install media.)

Powered on again, the machine sets up its base system on first boot
(hostname, LAN, the local admin user, the update policy). uCore reboots twice
more first (unsigned rebase, then signed). Watch it with
`journalctl -u kiwi-role -f`; `/var/lib/kiwi-server/role.done` appears when
it is finished. More: [Machines](machines.md).

## Apply the role

By default, the install media carry none of the role's secrets. The role and its apps come
afterwards, over SSH:

```bash
kiwi-server apply fleet.yaml papaya --ssh core@<address>
```

A node's install media can be built before `device add` writes its WireGuard
config. `apply` checks the role's settings.

## Offline media

For a machine that cannot be reached over SSH:

- `kiwi-server build fleet.yaml papaya --self-contained` puts the whole role and its
  secrets on the install media.
- `kiwi-server script fleet.yaml papaya --self-contained > papaya.sh` writes the same thing
  as a script to `sudo bash` on any installed Debian / CoreOS / uCore machine.

Whoever holds one holds those secrets: keep it off a hosting provider's ISO
store and delete it once the machine is installed.

## A server at netcup

No trip to the web panel: `kiwi-server vps` drives netcup's API.
`vps install` asks first (`--yes` for a script). An install on disk erases everything on that server.
A master in RAM starts from its OS image and only erases a configured scratch disk.

```bash
kiwi-server vps login fleet.yaml             # prints a page to sign in on; once
kiwi-server vps list fleet.yaml              # your servers
kiwi-server vps probe fleet.yaml crumble     # state, addresses, what disk: has to say
kiwi-server build fleet.yaml crumble
kiwi-server vps install fleet.yaml crumble   # upload, boot it, wait, detach, boot the disk
```

Set `vps: { server: <id, name or nickname> }` to select the server. Without it,
Kiwi uses the machine's public address or, if none is set, its name.
`vps install` refuses an ISO that contains the role's secrets or was built
for the wrong disk. It
removes the ISO from netcup's store when it is done, and forgets the
machine's old SSH host keys. It does not send an ISO that installed the
server once (that ISO's guard would install nothing): build it again first.
The question names the server, the system, the disks and the install media.
If any change, check the question again. This also applies to a job waiting
its turn. If the media no longer match, `next` offers to make new ones.

The network records the start before the upload. If the command stops, check
the server and the named ISO at netcup. Let the installer finish. If it is
still attached, remove it before starting the server from its disk. Once the
machine answers, run `kiwi-server next fleet.yaml crumble --set-up`. To erase
it and install again, use `kiwi-server next fleet.yaml crumble --install-again`.

The control node and its host share a lock in the network folder. A second
install of the same server says which process holds the lock. The lock ends
with that process, even if it is killed. Leave the file there. Separate
folders also share a lock within one Linux network namespace. A controller
on another computer sees the record when the network data syncs. Run the
install from one controller and sync before switching to another.

Server snapshots are netcup's images of the server's disk, kept with the
server (not a backup: they go when the server goes). One is taken while the
server runs, in seconds; going back to one reboots the server with its disk as
it was:

```bash
kiwi-server vps snapshot fleet.yaml sorbet                 # named kiwi-YYYYmmdd-HHMM, or --name
kiwi-server vps snapshots fleet.yaml sorbet                # list them (--delete NAME removes one)
kiwi-server vps revert fleet.yaml sorbet --name NAME --yes
```

A server that no longer starts can be started into netcup's rescue system
(`vps rescue fleet.yaml sorbet --name on --yes`, then `--name off`). Its
disk stays as it is; root logs in with a password netcup makes, which goes
into the network's secret store (`secrets/rescue/`), not onto the screen.

## A server at another provider

Kiwi can also log in at five other providers, on the control page, in Kiwi
Server and with `kiwi-server vps`. **All five are untested**: they were written
from the public descriptions of the providers' APIs and tested against
stand-ins. Nobody has tried them with an account yet. The word *untested*
stands beside their names until somebody has.

| `--provider` | Log in with | What Kiwi can do there | What an install needs there |
|---|---|---|---|
| `hetzner` (Hetzner Cloud) | a project token | install, list servers, restart, server snapshots, rescue system | no rebuild protection and no attached ISO |
| `contabo` (Contabo) | client ID, client secret, API user, API password | install, list servers, restart, server snapshots, rescue system | nothing more: its fixed address goes into the machine's settings |
| `ionos` (IONOS Cloud) | an API token, or user and password | install, list servers, restart | a vCPU or Dedicated Core server with one volume, a public IP address and no CD-ROM as its boot device, not a Cube |
| `aws` (Amazon EC2) | an access key, its secret, a region | install, list servers, restart, server snapshots | an Elastic IP address and the shutdown behavior *Stop* |
| `digitalocean` (DigitalOcean) | an access token | list servers, restart, server snapshots | no install yet: the start configuration of a Droplet that exists cannot be changed |

```bash
kiwi-server vps login fleet.yaml --provider hetzner    # asks for the token
kiwi-server vps list fleet.yaml --provider hetzner
kiwi-server vps offers fleet.yaml --provider hetzner   # what it rents, as its API names it
```

Rent the server at the provider, with an x86-64 processor, a public IP address and
4 GB of memory or more. Kiwi does not order one. Then pick it in the list and choose *Install*, as at netcup. **Everything on
that server is erased.** Kiwi installs CoreOS or uCore there, with an encrypted disk.
A new master gets CoreOS. Debian and a master in RAM are not possible there yet.

These providers have no drive for Kiwi's install media. So the provider first puts
one of its own Linux systems on the server, Kiwi copies the install media there over
SSH, and they start in RAM. If an install stops in the middle, Kiwi names the server.
It costs money until you delete it at the provider. *Install* again starts from the
beginning. The server has to accept SSH (port 22) in the provider's firewall. At IONOS
the install makes a new volume and then deletes the old one, and for some minutes both
cost money.

Until the installed server has proven its SSH host key, Kiwi sends nothing there.
*Set up* asks for the proof again.

You can also install by hand where the provider takes an ISO of your own. Make the
install media, bring the ISO there and start the server from it. This is what the
providers' own documentation said on 29 December 2026:

- **Hetzner Cloud**: send its support a direct link, and they add the ISO to your project.
- **Contabo**: an ISO from a web address. It needs the add-on Custom Image Storage, which costs extra every month.
- **IONOS Cloud**: upload it by FTP over TLS to the server of your data center's location.
- **DigitalOcean and Amazon EC2** take no ISO of a Linux system.

An ISO that Kiwi makes holds secrets of that machine. For Hetzner and Contabo it has
to lie at a web address for a while: use an address that nobody can guess, and take
the file away as soon as the provider has it.

[How it works and what it protects against](design/provider-install.md).

- The key is kept in the secret store of the network, as netcup's login is. A
  script gives it to `vps login` as JSON on standard input, for example
  `{"token": "…"}`.
- `vps offers` says *price not named* or *RAM not named* where the API has no
  such value. Look at the price at the provider before you order.
- If a provider refuses a request, the error shows its own reason.
- Contabo's login user is `admin`, not `root`. `vps probe` shows it.
- A new Cube at IONOS has no network card, so it has no IP address. The list
  says so. Add the card in the IONOS Cloud Console.
- Hetzner names the root password of its rescue system only once. Kiwi puts it
  into the secret store at once. Contabo's rescue system takes the SSH key of
  the instance.

The programs that talk to these providers are the
[kiwi-providers](https://github.com/derlocke-ng/kiwi-providers) repository.
Each release of kiwi-server contains a copy of one reviewed commit. Kiwi never
downloads one while it runs, and there is no setting for programs from another
place.
