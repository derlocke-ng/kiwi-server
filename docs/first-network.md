# Your first network

This guide is for your first Kiwi network. It starts with one rented server and one machine at home that keeps your
files, leads your home into the VPN and backs up to an outside provider every night. From there it grows: a second
machine at home, then a machine at another place. Each part ends with a network that works, so you can stop after any
of them.

A *master* is the one machine reachable from the Internet. A *node* is a machine that runs your apps. Every machine
and every device opens a WireGuard tunnel to the master, and together they are your VPN.

## What you need

| | For the first network | Good to know |
|---|---|---|
| A rented server, the master | 1–2 cores, 2 GB of memory, 20 GB of disk, a public IPv4 address, Debian-capable | at netcup kiwi-server installs it by itself; anywhere else you upload an ISO file |
| A machine at home, the node | 4 cores, 8 GB of memory, 256 GB of disk or more, a network cable | it stays on; everything on its disk is erased |
| A USB stick | 4 GB or more | one is enough, one machine after the other |
| A place for backups | any SFTP account (a storage box, a friend's server) or WebDAV folder (a Nextcloud) | it only ever sees encrypted files |
| Your router's page | its address, and your home network, like `192.168.1.1` and `192.168.1.0/24` | it is often printed on the router |
| Paper or a password manager | for the recovery key | it is shown once |

Sizes for other uses: [What the machines need](getting-started.md#what-the-machines-need).

## Choose where you start

All three ways ask the same questions and make the same network.

| You have | Start |
|---|---|
| a phone with Android | Kiwi, version 0.1.285 or later: *Start a network* |
| any computer with a browser, Windows too | the page of the first machine, `https://kiwi.local` |
| a computer with Linux | Kiwi Server: *Start a new network*, or `kiwi-server init` in a terminal |

**Phone or browser: the first machine comes first.** Write the
[starter stick](getting-started.md#without-a-linux-computer-the-starter-stick), start your machine at home from it and
wait until its screen shows an address, a setup code and a QR code. The machine is then installed and waits for its
network. On the phone, *Scan its QR code* finds it. In a browser, open the address on its screen. The phone or the
computer has to be in the same home network as the machine.

**Linux: the questions come first.** kiwi-server makes install media for every machine afterwards.

## Answer the questions

Take these answers for the first network. Everything else has an answer that works.

| Question | Answer |
|---|---|
| Where it runs (the master) | *A rented server at netcup*, or *A rented server somewhere else* |
| Public IP address | the IPv4 address your hosting provider shows. With a login at netcup you pick the server from a list |
| How your devices reach the Internet on the VPN | *Through the master's own connection* is the fastest. Riseup hides the master's address and is slower |
| Preset of the machine at home, or *What this machine does* | *Files, passwords and gateway (one machine does both)*. Take *Files and passwords* when your router should stay in charge of your home |
| Apps | the preset's are ticked. Tick what else the machine runs: `immich` for photos, `paperless` for documents, `git`, `games` and more ([what each one does](roles.md)). You can add and remove apps later too |
| Static IP address | take the suggestion. A machine from the starter stick keeps the address it has |
| Where backups go | *An outside provider* |
| Offsite URL, user name, password | for a Hetzner Storage Box `sftp://u12345.your-storagebox.de:23/kiwi`, `u12345` and its password. Other providers: [An offsite copy](backups.md#an-offsite-copy) |

A *gateway* answers for names in your home, blocks ads and leads the devices at home into the VPN. Nothing at home uses
it until you tell your router so, at the end of this guide.

At the end the **recovery key** is shown once. Write it down. It is the only way back when every device that manages
the network is lost.

## Build the machines

Now the network is described, and the steps lead through it, the master first. You find them as *Setup steps* in Kiwi
Server and in Kiwi, on *Home* of the control page, and as `kiwi-server next` in a terminal: run it again until it says
that every machine is set up.

1. **The master at netcup**: *Install it at netcup*. Log in on the page it opens. The server is erased and installed
   without you.
   **The master somewhere else**: *Make its install media*, then upload the file as an ISO at your hosting provider and
   start the server from it. It installs itself and switches itself off. Take the ISO out and start it again.
2. **Set it up**: the step for the master, once it is on again. It takes a few minutes.
3. **This phone or computer onto the VPN.** Do it before the next step: that one moves the control page onto the VPN, and
   the step waits until a device that may open the page has connected.
   In Kiwi: the kiwi at the top left, *This phone*, *VPN*, *Add this phone*. In a browser: *Devices*, *Add smartphone or
   PC*, then open the file or the QR code it shows in the WireGuard app. In a terminal on Linux: `kiwi-server connect`.
   Leave the group at `devices` for your own one. The group `family` opens the apps, and not the control page.
   More: [Get a device onto the network](using.md#get-a-device-onto-the-network).
4. **The machine at home.** From the starter stick it is installed already: *Set it up*. The control page then moves to
   `https://control.papaya.home` (with your machine's name). Otherwise *Make its install media*, write the file to the USB stick, start
   the machine from it, take the stick out when the machine has switched itself off, start it again, then *Set it up*.

A step that says a machine does not answer yet is no fault: wait a minute and press it again.

On virtual machines with a fast connection it took about 20 minutes:

| | |
|---|---|
| The starter stick, until the screen shows its setup code | 3 minutes |
| The master's install media | 1–2 minutes |
| The master installs itself | 4 minutes |
| *Set it up* for the master | 5 minutes |
| *Set it up* for the machine at home | 5 minutes |
| Nextcloud, until it opens for the first time | 1 minute more |

## Look at what you have

1. *Logins* (`kiwi-server logins`) lists the address, user name and password of every service.
2. Open `https://cloud.papaya.home` and log in to Nextcloud. Put a file there.
3. On *Backups*, press *Back up now* for the machine. Later it happens every night, and once a week a restore is
   tested by itself.
4. Open *Recovery* (`kiwi-server recovery`). It lists what is still missing. After this guide one gap is left:
   *No network backup has been made yet*. *Back up to a file* writes one; keep it on a USB stick, away from your
   machines.

## Let your home use the gateway

Only with a gateway, and only when the steps before work. Your router tells every device at home which DNS server and
which default gateway to use (by DHCP). Change that in one of two ways:

- **Your router can name another one**: in its DHCP settings, enter the static IP address of your machine as the DNS
  server and as the default gateway. Its DHCP server stays on.
- **Your router cannot**: let the machine do it. In its settings, under the app `dns`, switch *DHCP server* on, give the
  first and the last address it may hand out (`192.168.1.100` and `192.168.1.250`, say) and the machine's own address as
  *Default gateway*, then *Apply*. **Only then** switch the DHCP server of your router off. Two at once hand out different
  answers, and none at all leaves every device without a network.

Switch the Wi-Fi of your phone off and on, then open `https://cloud.papaya.home` with Kiwi's VPN off: it opens, because
your whole home is on the VPN now. When the machine is off one day, undo the change on your router, and everything at
home works as before.

## Add a second machine at home

For more room, or to split the work: one machine as gateway and backup server, the other with your files.

When you know that from the start, add both machines in the questions, the first with the preset *Gateway*, the second
with *Files and passwords*, and answer *Another machine at home* for the backups. Each then keeps the backups of the
other.

Later, add it from the network you have:

1. **+**, *Machine* in Kiwi Server, in Kiwi and on the control page, or `kiwi-server add ~/kiwi/fleet.yaml node --home`
   in a terminal. A machine that runs Debian already is adopted as it is, with the password of its login. Any other one
   is installed from a USB stick. Give it a static IP address beside the first one's.
2. Tick the apps *Backup* and *Backup server* with its other apps. Its own backups go to the backup server your network
   has.
3. Follow its setup steps, as for the first machine. An adopted one sets itself up at once, in a few minutes.
4. On *Backups*, open the ⋮ of the first machine and choose *Back up to lychee too*. It keeps the backup server it has:
   two are better than one. In a terminal: `kiwi-server backups ~/kiwi/fleet.yaml papaya --to lychee`.

Both machines stand in the same home. A fire or a burglar takes both, so keep the outside provider, or go on with the
next part.

## Add a machine at another place

A machine at a friend's or in an office keeps your backups away from home, and can be the gateway there too.

1. Add a machine as above, with the preset *Gateway*, or *VPN only* when it only keeps backups. Give it a static IP
   address **of the other home** and that home's router as its default gateway, or leave the address empty for a machine with
   *VPN only*.
2. In its settings, set *Site* to a name for that place, such as `friend`. kiwi-server then knows that it stands elsewhere.
3. Install it at your home or at the other place. It needs nothing from the other router but a connection to the
   Internet: it opens the tunnel to the master itself.
4. On *Backups*, open the ⋮ of the machine with your files and choose *Back up to*, with the new machine's name.
5. Look at *Recovery*: *Every machine with data keeps two copies of it, one of them elsewhere*.

## When something does not work

| You see | What to do |
|---|---|
| `kiwi.local` does not open | type the address from the machine's screen, with `https://` in front |
| A machine *does not answer yet* | it may still start. Wait a minute, then press the step again |
| *Try again in a while*, with the name of a VPN provider | the provider is away at the moment. Nothing is wrong in your network |
| *This page opens on the VPN only* | switch the VPN on this device on. When it is on, the device is in a group that may not open the page: *Devices* changes that |
| A service does not open | is this device on the VPN? *Devices* shows when it was last connected |
| A machine at home waits after a power cut | type its LUKS password (the key of its encrypted disk) at its screen. It is among the machine's logins. The other machines unlock by themselves then; *NBDE* says which one needs it |

More: [Using your network](using.md), [Recovery](recovery.md), [Example setups](examples.md) with pictures.

## What was tried

On 15 and 16 December 2026, on virtual machines, with the starter stick and the program as of 2.373.0:

- **The first network** from empty disks, answered the way Kiwi answers, in 17 minutes: every service opens from the phone, and the
  backup at the outside provider is up to date.
- **The second machine at home** from a starter stick: it unlocks the first one at boot, the first one unlocks it, and either of them the
  master. The first one and the master restarted without a person, the master also while the first machine was off.
- **The machine at another place**, adopted as it ran Debian, with the first machine's backups on it.
- **The first machine lost** and replaced by another one: the network and a file in Nextcloud came back from the copies.

Not tried: this guide on real hardware, and a power cut that stops both machines at home.
