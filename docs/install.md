# Install

kiwi-server is a [kiwi-updater](https://github.com/derlocke-ng/kiwi-updater)
app: a command-line tool (`kiwi-server`) and a GTK4 desktop app
(**Kiwi Server**, `kiwi-server-gui`), installed into `~/.local`, no root.

## With kiwi

Register the Kiwi Network catalog once, then install:

```bash
kiwi catalog add https://github.com/derlocke-ng/kiwi-catalog.git   # once per machine
kiwi install kiwi-server
```

kiwi follows the latest version tag, updates it in the background and shows
Kiwi Server with its icon in `kiwi-gui`. `kiwi info kiwi-server` and
`kiwi diff kiwi-server` show what an install or update would run.

## From the checkout

It is the same installer kiwi runs:

```bash
git clone https://github.com/derlocke-ng/kiwi-server.git && cd kiwi-server
./install.sh install            # ~/.local/bin/kiwi-server, kiwi-server-gui, the library
kiwi-server doctor              # python, pyyaml, build tools, container runtime
```

## As a Flatpak

**Status: built and checked for every change, not in a Flatpak repository yet.** Every release has it as a file,
`kiwi-server-VERSION-x86_64.flatpak` with its `.sha256`. `packaging/flatpak/` holds the manifest. To build and install it yourself,
you need `flatpak-builder`, the Flathub remote and about 3 GB for GNOME's SDK:

```bash
flatpak-builder --user --install --install-deps-from=flathub --force-clean build packaging/flatpak/eu.kiwinetwork.KiwiServer.yml
```

It holds the app and the command with everything both need, the build tools of install media too (butane,
coreos-installer, xorriso, cpio, e2fsprogs and sfdisk, built from their sources). It does everything Kiwi Server
installed on the computer does:

| on this computer | in the Flatpak |
|---|---|
| Connect this controller (the VPN) | the computer's `nmcli`, as installed |
| Kiwi Agent and its kill switch (`desktop install --here`) | the same script, as root through `pkexec`: the computer's password dialog |
| install media | its own build tools |
| a USB stick written (`kiwi-server stick`) | UDisks2 opens the stick, polkit asks, as in image writers |
| browsers trust the network's certificates | the computer's `certutil`, or the toolchain image |
| the operator's Tang server | the computer's `podman`, as installed |
| closing the secret store when the screen locks or after a time | the computer's `systemctl --user`; the timers start the Flatpak |

**What its permissions mean.** The Flatpak may read and write your home folder, where your networks lie, use your
SSH agent and the keyring, and open USB sticks through UDisks2. It also has `org.freedesktop.Flatpak`: it runs
commands on this computer as you (`flatpak-spawn --host`), with the computer's own programs, and asks for the
administrator password where a step needs root. That is what an administration tool does, and it is why the
Flatpak can do what the installed app does. It does not keep the app apart from your computer. A build for Flathub
would leave these out and so do less: there is none yet.

The open secret store lies in memory, in the app's folder under `$XDG_RUNTIME_DIR/app/`, which the app, its
timers and the computer share; it goes when the store closes, or at logout.

## Requirements

- `python3` with PyYAML and Jinja2 (`pip install --user jinja2` if the OS
  image lacks it)
- `openssl`
- `ssh`: `apply`, `status`, `enroll` and the network backup reach the
  machines over it
- Kiwi Server, the desktop app: python3-gobject, GTK 4 and libadwaita 1.6 or
  newer
- building install media (each machine's own installer): `butane`,
  `coreos-installer` and `xorriso` (see below)

## The build tools

| tool | used for |
|---|---|
| `butane` | Butane → Ignition (`--strict`) |
| `coreos-installer` | downloading and verifying the Fedora CoreOS ISO, `iso customize` |
| `xorriso`, `cpio`, `gzip`, `curl` | the Debian netinst rebuild and download |
| `xz`, `sfdisk`, `debugfs`, `e2fsck` | Armbian disk images for boards |

The build tools run natively when installed, otherwise in a small podman or
docker container image, so nothing has to be layered onto the system of your
controller (the computer you manage the network from). On a controller that
does not have them:

```bash
kiwi-server toolchain build     # one image with all of them, used automatically
```

`kiwi-server toolchain` shows which run natively and which would use the
container image; `--toolchain native` or `container` forces one. Inside the
container a tool sees the output and cache directories at the same paths, so
nothing else changes. On Fedora the three are `dnf install butane
coreos-installer xorriso`; on Bluefin/Silverblue the container image is the
way.
