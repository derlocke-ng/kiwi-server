# A network from a phone: the starter stick

Today a network starts on a Linux computer: `kiwi-server init`, or Kiwi Server, the desktop
app. Someone with a phone, or a Windows PC, and a mini PC bought for the purpose has neither.
The starter stick is for them: one download, written to a USB stick, and the rest happens in
a browser on the phone.

## What the person does

1. Downloads the starter stick's ISO file and writes it to a USB stick (on Windows with
   Rufus or balenaEtcher; from an Android phone with the USB stick on its USB port and
   EtchDroid).
2. Plugs the starter stick and a network cable into the machine and powers it on. Nothing
   to type, no screen needed.
3. Waits until the machine has installed itself and started again, then opens
   `http://kiwi.local` on the phone, which is on the same Wi-Fi. The machine's screen, if
   it has one, shows that address, its IP address, a setup code and a QR code of the
   page. Kiwi, the Android app, scans that QR code and asks the questions itself
   ([From Kiwi](#from-kiwi)).
4. Goes through the first-run setup on the page (the same questions as
   `kiwi-server init`), types the setup code, chooses a password, writes the recovery key
   down.
5. Presses the buttons the page shows next: set this machine up, add the phone to the
   VPN, later add more machines.

## What is on the starter stick

The stock Fedora CoreOS live ISO with one Ignition config for the live system and one for
the installed system, made by `kiwi-server build --starter` and published by CI as a release
file. It carries no secret and no network data: every starter stick is the same.

**The live system (the starter stick)** installs, and is careful about where:

- It leaves out the starter stick and every removable or USB disk. With no suitable disk,
  it waits. With just one empty disk it installs automatically. Empty means: no partition
  table, and only zeros at both ends and at 4096 places between them, which takes up to a
  minute or two. With several disks, choose one on the page.
- Use a trusted local network. The stick serves `http://kiwi.local` on port 80. To erase a
  disk, pick a disk or install without encryption, enter the six characters on the computer's
  screen. The QR code holds the address and code. After five wrong answers, restart from
  the stick. At the keyboard, type ERASE or PLAIN when asked. No code is needed there.
  A stopped install shows the installer's last lines on the page.
- A disk that already holds a Kiwi system is not installed over. The live system says
  "this machine is installed already: take the stick out", and waits. A starter stick left
  in a machine whose firmware starts from USB first does not reinstall it every boot.
- A failure stops and says what failed. It does not reboot into the same failure.
- When it is done it reboots into the installed system by itself, without the firmware's
  boot order (kexec), and says to take the starter stick out.

**The installed system** is a control node that waits to be set up:

- uCore, an IP address from the router (DHCP), the name `kiwi` announced on the home
  LAN (mDNS, `kiwi.local`).
- The control container (`serve --wait`) on port 80 and 8740: the first-run setup page. Its
  setup code is on the machine's screen and nowhere else; five wrong codes and the page
  waits.
- An SSH key pair (the starter key) made at the first boot, private half readable by the
  control container only, public half authorized for the local admin user: the control
  node's way to set up the machine it runs on. The role replaces it with the network's own
  SSH key.
- The disk is encrypted (since 2.159.0, design/encryption.md): the Tang servers (the
  network's servers that let disks unlock at boot) do not exist before there is a network, so the machine's TPM unlocks it until the network adopts it and
  binds it to its Tang servers or to the LUKS password. A machine without a TPM 2.0 (or with
  less than 4 GB) installs only after PLAIN at its screen or confirmation with the code on the page, and then
  says on every page that its disk is not encrypted.

## What the page does after the first-run setup

The network the first-run setup makes has this machine in it as its first node and control
node, under the name the person gave it. "Set it up" applies its role to the machine the
control container runs on, through the starter key, as `kiwi-server adopt` does for a
machine someone else installed.

The master is the one step that needs something outside the house:

- **A rented server**: the page logs in at the hosting provider (a link and a code, done on
  the phone), lists the servers, and installs the master there. The control image carries
  the build tools that make its install media.
- **Not yet**: the network starts at home only. The services open on the home Wi-Fi by
  their names; the VPN, access from outside and the onion services come when a master is
  added. A person can see what they are getting before they rent anything.

## How the starter stick's machine becomes the first node

The installed starter is plain Fedora CoreOS with one container. The network it makes
has this machine in it, and the same control container goes on running as that node's
control app. The handover has to be exact, since the control node sets up the machine
it runs on:

- The starter keeps the network data where a node's control app keeps it
  (`/home/user/docker/kn-control`, the default `<docker dir>/kn-control`), and runs its
  container under the name and unit the role uses (`kn-control`). The role writes its
  own `kn-control.container` over the starter's; the network data on disk stays the
  same. The container that runs keeps the starter's definition until it is
  restarted, which the last step does.
- The first-run setup on a starter knows "this machine": it is the first node, operating
  system `coreos`, its disk is not asked for, and its IP address is the one the router gave
  it, which it keeps from then on as its static IP address. The person names it.
- "Set it up" for this machine needs no install media (`kiwi-server next`, with
  `KIWI_STARTER=1` in the starter's container: the network's machine with the control app
  is this one). Three steps:
  1. What Ignition would have written at an install is put in place over SSH to
     127.0.0.1 with the starter key (`adopt.run_coreos`): the files, the systemd units, the
     network's SSH keys for the local admin user. A disk the starter stick encrypted is kept;
     `apply` then binds it to the network's Tang servers or the LUKS password and removes the
     TPM's binding. Encrypting a plain disk, or kernel arguments of its own, are refused: they
     need an install.
  2. The role runs as a systemd unit of the machine itself (`kiwi-self-apply`), since it
     replaces the container the command runs in.
  3. When the role is in, `/usr/local/bin/kiwi-starter-done` (it comes with the starter
     stick) takes away what the starter needed: its starter key, port 80, the message on the
     screen, the mDNS name. It does nothing unless the role has taken over the control app, so
     a role that failed leaves the starter's page reachable. Then it restarts
     `kn-control`: the control page is now at `https://control.<name>.<domain>`, on the VPN,
     its secret store closed until someone logs in there.
- The mark on the boot partition stays: the starter stick never installs over this machine.
- Its disk is encrypted as above. Until a second machine at home runs a Tang server for it,
  it unlocks with its LUKS password after a power cut (`secrets/luks/<name>.key`).
- A node needs the master before it can be set up (the master puts it on the VPN).
  The page says so, as it does for every node: the master's step comes first.

## The master from the page

- **Log in at the hosting provider.** The page shows a link and a code (the hosting
  provider's device login); the person opens it on the phone, the page waits and then lists
  the servers of the account. Choosing one makes it the master and installs it: the control
  image makes the install media in memory, uploads them, installs, and applies the master
  role. This is `vps login`, `vps list` and `vps install`, with buttons.
- **A server the person set up elsewhere**: its public IP address is typed, its install media
  are downloaded from the page and started in the hosting provider's panel, as today.
- **No master yet** stays a later phase. A node's apps assume the VPN today (each runs in
  the VPN client's network); a home-only start means deciding what a node is without one,
  and how it moves when a master comes.

## From Kiwi

Kiwi, the Android app, can start a network from the phone with no browser in between. Its
path:

1. **Scan the QR code on the machine's screen.** It holds
   `https://<address>/#fp=<43 characters>`: the SHA-256 fingerprint of the page's own
   certificate, all 32 bytes of it, in base64url without padding (RFC 4648, section 5). The
   part after `#` never leaves the phone. Kiwi connects to the address and accepts exactly
   that certificate and no other, so nobody else on the LAN can pose as the machine.
   The screen shows the first 8 pairs of the same fingerprint for a person who compares it in
   a browser. Both come from the line `Its page's certificate:` that `serve --https` writes
   when it makes the certificate at each start, from the certificate file the page then
   serves. Base64url keeps the QR code at version 4 (19 lines), so on a console of 80 x 24
   the QR code, the address, the fingerprint and the setup code are the last lines above the
   login prompt; only the title and the disk's encryption scroll away.
2. **Ask the questions natively.** `GET /api/setup` gives the first-run setup's questions, with
   their defaults, conditions (`when`) and help, and whether the setup code is accepted right
   now.
3. **A rented master at netcup**: `POST /api/setup/hoster` with the setup code gives a login
   link and code at the hosting provider; Kiwi opens the link in the browser, then lists the
   account's servers from `GET /api/setup/hoster/{handle}`.
4. **Make the network.** Kiwi makes its own controller key first (an age key pair, classic,
   or hybrid when the person chose hybrid keys) and sends the public half with the
   answers, the setup code and the network password to `POST /api/setup`. The machine
   makes the network as the page does, with the phone's controller key as the secret store's
   first, and the network's CA certificate made at once. The answer gives the recovery key
   to write down, a token for the phone's next requests, and the network's domain, its
   control page address and its CA certificate.

The routes and their answers are in [control.md](../control-reference.md#from-kiwi). Restoring a
network from a network backup has `/setup/restore` for the page and `/api/setup/restore` for
Kiwi, which makes the phone a controller. The network backup that one of the machines keeps, or
the one at the offsite host, needs no file: `/setup/fetch` and `/setup/offsite` for the page,
`/api/setup/fetch` and `/api/setup/offsite` for Kiwi.

## Adopting machines, and a lost site

More machines are adopted with the same starter stick: started on the home LAN, a second
machine with the starter stick shows its IP address and setup code, as the first one did. On
the network's control page, Machines, "A machine with the starter stick is waiting" takes
both: the control node sends the setup code to the waiting machine with the network's public
SSH key, the waiting machine checks the setup code (once; five wrong ones and it waits), puts
the SSH key in through its starter key and answers with its SSH host keys, which the control
node keeps for its address. Then `kiwi-server adopt` gives it its role, and
`kiwi-starter-done joined` takes the starter's page, starter key and control container away.
The setup code shows that the person is at the machine; the SSH host keys tie the rest to that
machine. Plain HTTP on the home LAN, as the first-run setup page is.

A site that is gone is rebuilt the same way: the starter stick on new hardware, then
*Restore network…* on its first-run setup page with the recovery key
([recovery.md](recovery.md)).

## What exists, and what is to build

| Piece | State |
|---|---|
| The first-run setup page with its questions and its setup code | exists (2.81.0) |
| The machine steps on the page, install media in memory | exists |
| Restore a network from its network backup on the first-run setup page | exists |
| `adopt`: a machine someone else installed | exists, from a terminal |
| The starter stick: build, disk choice, console message, mDNS, the starter key | built: `kiwi-server build --starter`, tried in a VM; published with every release since 2.154.0 (`.github/workflows/starter.yml`: SHA256SUMS and a Sigstore signature) |
| A yes before a disk that holds something is erased (keyboard, or a page) | built (2.104.0), tried in a VM |
| "This machine" as the first node in the page's first-run setup, and its "Set it up" | built (2.107.0), tried in a VM with a rented master and a hard reset after (2.107.1, `starter-vm.sh first-node`) |
| The hosting provider's login on the page | built (2.146.0): "Log in and pick it" in the first-run setup; the login is sealed with the network, so the master's step installs it |
| A network without a master | built (2.149.0, 2.150.0): "No master yet" in the first-run setup, and adding a master later ([no-master.md](no-master.md)) |
| A waiting machine, adopted from the control page (its IP address and setup code) | built (2.123.0) |
| The first-run setup from Kiwi, the Android app | built: `GET`/`POST /api/setup`, the hosting provider's login under `/api/setup/hoster`, the certificate's fingerprint in the QR code; restoring a network from a network backup: `/api/setup/restore` (a file), `/api/setup/fetch` (another machine's) and `/api/setup/offsite`, Kiwi's own screens for the last two are planned |

Ideas taken from KIWI NG's self-install images (another project, an OS image builder):
the disk filter, never reinstalling over itself, stopping on failure, and starting the
installed system without the firmware's boot order.
