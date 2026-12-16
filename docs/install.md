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

**Status: built and checked for every change, not published yet.** `packaging/flatpak/` holds the manifest. To build and install it yourself,
you need `flatpak-builder`, the Flathub remote and about 3 GB for GNOME's SDK:

```bash
flatpak-builder --user --install --install-deps-from=flathub --force-clean build packaging/flatpak/eu.kiwinetwork.KiwiServer.yml
```

It holds the app and the command, with everything both need but the programs that make install media (butane, coreos-installer, xorriso, or
podman with the build tools). Your network's control node makes install media instead, and the app fetches them. The Flatpak may read and write your home folder, where
your networks lie, and use your SSH agent and the keyring. The open secret store stays in the sandbox's memory and is gone when the app ends.

## What it needs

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
