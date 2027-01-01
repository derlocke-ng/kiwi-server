# Your first network

This guide starts with one rented server and one machine on site, in your office or at home. It keeps your files,
leads the local network into the VPN and backs up to an outside provider. Later you can add a second machine, then
a machine at another site.

A *master* is the one machine reachable from the Internet. A *node* is a machine that runs your apps. Every machine
and every device opens a WireGuard tunnel to the master, and together they are your VPN.

## Requirements

| | For the first network | Good to know |
|---|---|---|
| A rented server, the master | 1–2 cores, 2 GB of memory, 20 GB of disk, a public IPv4 address, Debian | allow TCP 22 (SSH), TCP 2222 (Boot SSH while the disk waits) and UDP 51820 (WireGuard) from the Internet at the provider |
| A machine on site, the node | 4 cores, 8 GB of memory, 256 GB of disk or more, TPM 2.0 switched on, a network cable | it stays on; everything on its disk is erased |
| A USB stick | 4 GB or more | one is enough, one machine after the other |
| A place for backups | a writable SFTP account or WebDAV folder over HTTPS, with enough space | it only sees encrypted files |
| Your router's page | its address and your local network, like `192.168.1.1` and `192.168.1.0/24` | often printed on the router |
| Paper or a password manager away from these machines | for the recovery key, the network password, the offsite login and each machine's LUKS password | you need them when the machines are off |

[What the machines need](getting-started.md#what-the-machines-need) lists other sizes. To encrypt its disk, a uCore or
CoreOS node needs TPM 2.0 and about 4 GB of memory at first boot, a small gateway too.

## Choose where you start

**Phone or browser.** The starter stick installs the first node, which then runs the control page (it is the
*control node*). Use a phone or computer on the same local network.

1. [Get `kiwi-starter.iso`](getting-started.md#without-a-linux-computer-the-starter-stick),
   [check the file](getting-started-reference.md#the-starter-stick) and write it to the USB stick.
2. Start the machine from the stick. **One blank disk is erased at once.** For one disk with data, type `ERASE` at
   the machine or enter the code from its screen at `http://kiwi.local` and press *Erase this disk and install*.
   With several disks, enter the code on that page beside the right disk and check its name on the button before pressing it.
3. If it cannot encrypt the disk, switch TPM 2.0 on in the firmware or give it more memory, and start again.
   Avoid `PLAIN`. By default Kiwi refuses to send secrets to an unencrypted disk, so setup can stop.
4. Take the stick out when asked. The machine downloads the control page, which takes a few minutes. Open
   `https://kiwi.local`. In your browser, view the certificate details. Check that the SHA-256 fingerprint starts
   with the characters on the machine's screen. The screen also shows the setup code. On Android with Kiwi 0.1.285 or later: *Start a network*, *Scan its QR code*.

**Linux.** You answer the questions first, then install the machines; the control node comes at the end.

1. [Install Kiwi Server](install.md) with OpenSSH and `age`. Under *Help → Build tools*, press *Check tools* (`kiwi-server doctor`).
2. On the welcome page press *New network* (in the menu: *Start a new network…*), or run `kiwi-server init` in a
   terminal (`init --all` shows the advanced settings too).
3. *New network* puts it into `~/kiwi`, or `~/kiwi-2` and so on when that folder holds a network.
   `kiwi-server init` writes `~/kiwi/fleet.yaml` and stops when it exists: name another one, like
   `kiwi-server init ~/kiwi-2/fleet.yaml`. If creation failed, start again in an empty folder.

Use your own fleet file and machine names in the commands below.

## Answer the questions

| Question | Answer |
|---|---|
| Your local network, Default gateway | check both against your router: the page may have guessed `/24` and a router ending in `.1` |
| Where it runs | *A rented server at netcup*, or *A rented server somewhere else* |
| Your server there | at netcup *Log in, pick…* (on the page: the setup code, then *Log in, pick*), and pick the server |
| Public IP address | the provider's IPv4 address, like `203.0.113.7`, or a DNS name of yours that points at it, like `vpn.example.org`. Not a local address |
| How your devices reach the Internet on the VPN | *Through the master's own connection (simplest)*. Riseup hides the master's address and is slower |
| On site | add the machine: *Add machine* in Kiwi Server, yes at `Add machine? [Y/n]` in a terminal. On the starter page *This machine* must be listed with its address |
| Preset | *Files, passwords and gateway (one machine does both)*. Keep *Files and passwords* when your router stays in charge |
| Apps | Accounts stays ticked on the machine with your files. Tick any [other apps](apps.md); in a terminal type `?` at *More apps, by name*. For `games`, [add a server](game-servers.md) afterwards |
| Static IP address | a free one; the starter keeps the address it has. Reserve it on your router or keep it out of its DHCP range |
| Where backups go | *An outside provider (a storage box, a WebDAV folder)*. **Later, the default, makes no backup** |
| Offsite URL, Offsite user name, Offsite password | for a Hetzner Storage Box `sftp://u12345.your-storagebox.de:23/kiwi`, `u12345` and its password; [WebDAV](backups-reference.md#an-offsite-copy) with `https://`. Nextcloud with a second factor needs an app password. The login is tested later, not here |
| Admin account | under *More settings* on the page, *Advanced* in Kiwi Server. The page cannot see your user name: give one, like `anna`, or add an admin later |
| On the page | the *Setup code* from the machine's screen, and a *Network password* of at least 12 characters, twice |

A *gateway* answers for names on the local network, blocks ads and leads the devices there into the VPN once you
change your router's settings (below).

**The recovery key.** Press *Create my network* in Kiwi Server or *Start network* on the page, and write down the
whole **recovery key** before you close anything. It opens the secret store when every controller is lost; keep it
away from your machines. Type its last 8 characters when asked (*First step* in Kiwi Server, *Continue* on the page).
On the phone, save the key even if the login fails: starting again does not show it again.

**A network backup file.** Making the network gives you none: *Backups → Backup to file → Back up…* makes one
(`kiwi-server backup ~/kiwi/fleet.yaml --local /run/media/you/stick`). Keep it away from the machines.

## Build the machines

Follow *Setup steps* on *Overview*, or run `kiwi-server next ~/kiwi/fleet.yaml` for each step. *Open settings*
means a setting is missing.

Install media erase the system disk and can contain a one-time LUKS password. Delete downloaded copies afterwards.
With more than one disk, choose *Its disk* under *Advanced* before building.

1. **The master at netcup.** *Install at netcup* erases and installs the server. Log in if asked.
   **The master somewhere else.** *Make install media* (on the page *Fetch install media*; on Linux the file is
   `~/kiwi/output/sorbet/sorbet.iso` for a master called `sorbet`). Upload it as an ISO at your provider and start the
   server from it. When it switches off, take the ISO out and start it again.
2. **Set up the master.** Answer yes when asked to give it the one-time LUKS password of its media.
   **Never install again to retry: that erases the server again.** Give it a minute and press *Set up*
   (`kiwi-server next ~/kiwi/fleet.yaml sorbet --set-up`). After an install at netcup, or a LUKS password at its
   start, Kiwi Server tries *Set up* again automatically, three times at most.
3. **Put this phone or computer on the VPN, in the group `devices`.** It is suggested for the first device; `family`
   opens the apps and not the control page.
   - In Kiwi: the kiwi at the top left, *This phone*, *VPN*, *Add this phone*.
   - On the page: **+**, *Smartphone* with *Controller* unticked, or *PC or laptop → VPN only*. Scan the QR code or
     import the file; it stays valid until the device is removed. With *Controller* ticked the phone gets an
     invitation for Kiwi instead, which works once, within 15 minutes.
   - In Kiwi Server: *Devices → Connect…*. Without NetworkManager, import the file into WireGuard yourself.

   A device with WireGuard alone needs the CA certificate too: *Devices → CA certificate → Download*, then trust
   `kiwiCA.pem`. Turn the VPN on and check that the master answers before you go on, even where *Set up anyway* is offered.
4. **The machine on site.** First *Connect to VPN* on its card, also for the machine from the starter stick. Then:
   - **Starter stick:** *Set up*. The page moves to `https://control.home` (your domain) on the VPN: log in there
     again. *Its set-up stopped*: fix the cause and press *Try again*.
   - **Linux:** *Make install media*, then *Write stick…* (the whole stick is erased; Fedora Media Writer does it
     too). Start the machine from the stick; when it switches off, take the stick out, start it again and press
     *Set up*. *Where does it answer?* asks for its DHCP address, from your router's page.
5. **Finish.** Apply what is left on the master and the backup server (*Apply them now?*, *Tell it now?*) until
   every machine is set up.
6. **On Linux, the control node.** In Kiwi Server, *Next steps → Set up control node → Set up…*: pick the node on
   site and choose a network password. Check that `https://control.home` opens on the VPN.

**Write down each machine's LUKS password** after setup. Open the machine's ⋮ menu and choose *Show LUKS password…*.
After a power cut the first node may need that password at its screen, which may use a US keyboard layout.
The control page may run on that node.

On virtual machines with a fast connection it took about 20 minutes:

| | |
|---|---|
| The starter stick, until the screen shows its setup code | 3 minutes |
| The master's install media | 1–2 minutes |
| The master installs itself | 4 minutes |
| *Set up* for the master | 5 minutes |
| *Set up* for the machine on site | 5 minutes |
| Nextcloud, until it opens for the first time | 1 minute more |

## Look at what you have

1. **The admin account.** Once Accounts is applied, *Controllers → Admins* lists it: *Set password* within a day,
   set up the second factor and log in with it. *No admins yet*: *Add admin…*. The network password stays for
   *Daily login* unless you switch it to *Emergency only*.
2. **Nextcloud.** Under *Accounts*, *Enable single sign-on* for Nextcloud and apply `papaya`. Open
   `https://cloud.papaya.home` and log in with your own account: your files belong to it.
   *Services → Logins…* (`kiwi-server logins ~/kiwi/fleet.yaml`) lists the logins Kiwi made; *Show password* shows
   one. Nextcloud's `admin` is for managing, not for your files. Without accounts, log in as `admin` and add a
   user for yourself. Passwords you change in an app, and Vaultwarden accounts, are not in that list.
3. **A machine backup.** On *Backups*, press *Back up now* for `papaya`, then check that the job succeeded and that
   *Restore…* lists the new backup. It runs every night around 03:00; a weekly test restores one app.
4. **A network backup.** The network's settings and keys, not your files: *Network backup → Back up now*
   (`kiwi-server backup ~/kiwi/fleet.yaml`; the classic page's button is *Network backup* itself). The control node makes one every day; the backup server takes it
   into its offsite copy.
5. **The offsite copy, the next day.** It starts at 05:30, starts no new file after 07:00, and the first one can take several nights.
   *Backups* says when it is complete and holds the network backup. Until then your files and their backup sit on
   one disk.
6. **The recovery key, in full:** *Recovery plan → Try…* (the 8 characters did not test it). After five wrong tries on the
   page, wait ten minutes. Then read *Recovery plan*
   (`kiwi-server recovery ~/kiwi/fleet.yaml`): a gap needs work, *None noted on this controller* means Kiwi cannot tell.

## Let the local network use the gateway

Only with a working gateway. Your router names the DNS server and default gateway for every device (by DHCP):

- **Your router can name another one:** enter the gateway machine's static IP address as DNS server and as default
  gateway in its DHCP settings. Its DHCP server stays on.
- **Your router cannot:** in the machine's settings under `dns`, switch *DHCP server* on, set *First address* and
  *Last address* (`192.168.1.100` and `192.168.1.250`, say, outside your static addresses) and the machine's own
  address as *Default gateway*, then *Save and apply*. **Only when that job succeeded** switch your router's DHCP
  server off. Two at once hand out different answers, and none leaves every device without a network.

If your router advertises IPv6, switch that off too: the gateway carries IPv4 only, and devices without the VPN send
IPv6 past it. The gateway's page says *IPv6 bypasses VPN* for as long as it hears such a router. Without such a
switch, use the VPN on the device itself.

Reconnect your phone to Wi-Fi, then open `https://cloud.papaya.home` with Kiwi's VPN off (the phone needs the CA
certificate). If the gateway is ever down, undo the change on your router.

## Add a second machine on site

Knowing that from the start: on the page or in Kiwi Server add both machines in the questions, the first with
*Gateway*, the second with *Files and passwords*, and answer *Another machine on site*. Each then keeps the other's
backups. Both stand in one building, so keep an [offsite copy](backups.md#a-copy-at-another-place) as well.

Later, from the network you have:

1. **+ → Node**, then the *Install method*: *Install media*, *Starter stick*, *Debian* (adopted as it runs) or *Bare*.
   Give it a free static address. Debian needs SSH with *User name* and *Password* (sudo unless root), a plain disk
   *Accept unencrypted disk*.
   If Kiwi asks about the SSH host key, press **Continue** only if the fingerprint matches the one on the machine.
2. Tick *Backup client (restic)* and *Backup server (restic)*.
3. Follow its *Setup steps*. If adoption failed, fix the cause. On the machine's page press
   *Adopt machine* for Debian or *Adopt again* for the starter stick.
   In a terminal: `kiwi-server add ~/kiwi/fleet.yaml node lychee --lan-address --address 192.168.1.31 --modules reverse-proxy,backup,backup-server`.
4. On *Backups*, open the ⋮ of the machine with your files and choose *Back up to lychee too*
   (`kiwi-server backups ~/kiwi/fleet.yaml papaya --to lychee`). The first destination stays.

## Add a machine at another site

1. Add a node with *Install media* and the preset *LAN gateway*, or *Minimal* when it only keeps backups.
2. Give it a static address on the other site's network and, in its settings, that site's router as *Default
   gateway* (the form may have kept your home router), or DHCP for *Minimal*. Set *Site* to a name like `branch`.
3. Switch *Install over VPN* on before *Make install media*, unless you reach the new machine over SSH: its media
   then bring it onto the VPN from there.
4. When its setup is done: on *Backups*, open the ⋮ of the machine with your files and choose *Back up to* with the
   new machine's name. That adds *Backup server* there.
   *Recovery plan* then says whether every machine with data has two fresh copies, one of them elsewhere.

## When something does not work

| You see | What to do |
|---|---|
| `kiwi.local` does not open | type the address from the machine's screen, with `http://` while it asks for a disk, `https://` after |
| The starter finds no disk | it needs one of at least 16 GB that is not USB, removable or read-only |
| The install stopped: another disk has a boot or root partition | take that disk out, or erase it if it is not needed |
| Installed, but the system does not start | take the starter stick out and start it again |
| *That is not the setup code* | after five wrong codes from one address, wait ten minutes |
| Making install media failed | check free space and the download. Missing tools: Kiwi Server offers to build them |
| A machine *does not answer yet* | wait a minute, then *Set up* again. Check its screen: it may wait for its LUKS password |
| The switch to uCore takes long | it restarts twice and can take 30 minutes; its page shows the role's log |
| *try again in a while*, with a VPN provider's name | the provider is away; nothing is wrong in your network |
| *This page opens on the VPN only*, or a service does not open | turn the VPN on. *Devices* lists the device's address and group; after a new group, import its new config |
| *Last copy failed*, *Offsite host full: copy stopped* | check the login, write access and space at the provider |
| *Network backup not copied* | make a network backup, and check the next offsite copy |
| A machine waits after a power cut | type its LUKS password at its screen. *Disk unlock* says which other machines wait |

More in [Using your network](using.md), [Recovery](recovery.md) and [Example setups](examples.md) with pictures.
