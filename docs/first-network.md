# Your first network

This guide starts with one rented server and one machine on site, in your office or at home. It keeps your files
and leads the local network into the VPN. Choose an outside provider for backups and check the first copy there.
Later you can add a second machine, then a machine at another site.

A *master* is the one machine reachable from the Internet. A *node* is a machine that runs your apps. Every machine
and every device opens a WireGuard tunnel to the master, and together they are your VPN.

## Requirements

| | For the first network | Good to know |
|---|---|---|
| A rented server, the master | 1–2 cores, 2 GB of memory, 20 GB of disk, a public IPv4 address, Debian | Let TCP 22 through for SSH, TCP 2222 for Boot SSH to unlock the disk and UDP 51820 for WireGuard |
| A machine on site, the node | 4 cores, 8 GB of memory, 256 GB of disk or more, TPM 2.0 switched on, a network cable | uCore, or CoreOS from the starter stick. It stays on. Everything on its disk is erased |
| A USB stick | 4 GB or more | one is enough, one machine after the other |
| A place for backups | a writable SFTP account or WebDAV folder over HTTPS, with enough space | it only sees encrypted files |
| Your router's page | its address and your local network, like `192.168.1.1` and `192.168.1.0/24` | often printed on the router |
| Paper or a password manager away from these machines | for the recovery key, network password, offsite login and each machine's LUKS password | you need them when the machines are off |

[What the machines need](getting-started.md#what-the-machines-need) lists other sizes. Even a small gateway needs
about 4 GB of memory at first boot to encrypt its disk.

## Choose where you start

**Phone or browser.** The starter stick installs the first node. It becomes the control node, the machine that
runs the control page. Use a phone or computer on the same local network.

1. [Get `kiwi-starter.iso`](getting-started.md#without-a-linux-computer-the-starter-stick),
   [check the file](getting-started-reference.md#the-starter-stick) and write it to the USB stick.
2. Start the machine from the stick. **One blank disk is erased at once.** With several disks, choose one at
   `http://kiwi.local`. For a disk that holds something, check which one it is before you type `ERASE` at the
   machine or press *Erase this disk and install*.
3. If it cannot encrypt the disk, switch TPM 2.0 on in the firmware or give it enough memory and start again.
   **Do not choose PLAIN for this network.** Anyone with the disk could read it. Setup can stop later because
   Kiwi refuses to send secrets to an unencrypted disk.
4. Take the stick out when asked. *The page is starting* can last a few minutes. The machine downloads the
   control page over the Internet. In a browser open `https://kiwi.local`. Compare the start of the certificate's
   SHA-256 fingerprint with the screen before you go on. The screen also shows the setup code.
   On Android with Kiwi 0.1.285 or later, choose *Start a network*, *Scan its QR code*.

**Linux.** You answer the questions first. You install the machines afterwards and set up the control node separately.

1. [Install Kiwi Server](install.md). Run `kiwi-server doctor`. For the keys you need `ssh-keygen` from OpenSSH
   and `age` and `age-keygen` from your distribution's age package.
2. On the welcome page press *New network*, or in the menu *Start a new network…*. In a terminal run `kiwi-server init`.
   Use `kiwi-server init --all` to choose the admin name and see the other advanced settings.
3. The network goes into `~/kiwi/fleet.yaml`. Kiwi Server tries `~/kiwi-2` and so on if the folder already holds something.
   A terminal leaves an existing file alone. To go on with a network you made, open its fleet file or run
   `kiwi-server next ~/kiwi/fleet.yaml`. If creation failed, read *What went wrong*. Files can be left behind.
   Keep them private and start in a fresh folder, for example `kiwi-server init ~/kiwi-2/fleet.yaml`.

Use your own fleet file and machine names in the commands below.

## Answer the questions

| Question | Answer |
|---|---|
| Your local network, Default gateway | Check both against your router. The page may have guessed `/24` and a router ending in `.1` |
| Where it runs | A rented server at netcup by default. Otherwise choose *A rented server somewhere else* |
| Your server there | At netcup use *Log in, pick…*. On the page enter the setup code and press *Log in, pick*. Pick the server first so Kiwi knows which one to install |
| Public IP address | Keep the address it fills in or give the provider's IPv4 address, like `203.0.113.7`. A local address cannot be reached from the Internet. A DNS name like `vpn.example.org` works too. Update it if the address changes. At netcup pick the server first, then set the DNS name for WireGuard |
| How your devices reach the Internet on the VPN | *Through the master's own connection (simplest)* is the default. Riseup hides the master's address and can be slower |
| On site | In Kiwi Server press *Add machine*. In a terminal answer yes to `Add machine? [Y/n]`. Otherwise you can end up with only a master. On the starter page check that *This machine* is listed with its address before going on |
| Preset | Change *Files and passwords* to *Files, passwords and gateway (one machine does both)*. Keep the first choice if your router stays in charge and you want no gateway |
| Apps | Leave Accounts ticked on the machine with your files. Only one machine gets it. Tick any [other apps](apps.md). In a terminal, at *More apps, by name*, type `?` for the list, or `immich paperless` for photos and documents. For `games`, [add a server](game-servers.md) afterwards |
| Static IP address | Check that the suggestion is free. The starter keeps its DHCP address as a static one. In either case reserve the address on your router or leave it out of its DHCP range |
| Where backups go | **Later is the default. It leaves you with no backup.** Choose *An outside provider (a storage box, a WebDAV folder)*. Backups need a master. *Another machine on site* needs two machines there |
| Offsite URL, Offsite user name, Offsite password | For a Hetzner Storage Box use `sftp://u12345.your-storagebox.de:23/kiwi`, `u12345` and its password. For [WebDAV](backups-reference.md#an-offsite-copy) use `https://`. With a second factor on Nextcloud use an app password. Kiwi checks the fields but does not test the login here |
| Keys → Admin account | Check the name under *More settings* on the page or *Advanced* in Kiwi Server, or use `init --all` in a terminal. A suggestion comes from the machine running Kiwi. The page cannot see your computer's user name. If empty, give a name like `anna` or add an admin later |
| On the page | Enter the *Setup code* from the machine's screen. Choose a *Network password* of at least 12 characters. Enter it under *The password again*. Keep it away from the machines |

A *gateway* answers for names on the local network, blocks ads and leads the devices there into the VPN.
They use it once you change your router's settings.

**Keep the keys.** Press *Create my network* in Kiwi Server or *Start network* on the page. Write down the full
**recovery key** before closing anything. Keep it away from your machines. It opens the secret store if you lose
every controller.

- In Kiwi Server you can *Copy key*. Type its last 8 characters, then press *First step*. Interactive setup in a
  terminal asks too. If the keyring could not keep the controller key, you need the recovery key to open the store.
- On the page type the last 8 characters when asked and press *Continue*. For up to 15 minutes a wrong answer
  shows the key again in that session. If it has expired and you lost it, make a new recovery key when offered.
- On the phone save the key even if login fails. Starting again will not show it again. Log in on the page instead.

**Keep a network backup too.** Making the network does not give you a backup file. Use *Backups → Backup to file →
Back up…* now, or `kiwi-server backup ~/kiwi/fleet.yaml --local /run/media/you/stick`. Use the folder where your
USB stick is mounted. Keep the file away from the machines. Until a machine is set up there is nowhere on the network to send it.

## Build the machines

Open *Setup steps* on *Overview* or run `kiwi-server next ~/kiwi/fleet.yaml` for each step. If you see
*Open settings*, fill in the missing settings first.

**Each machine's install media are private.** They hold secrets for that machine. Starting from them erases
its disk. Check the name, label the stick and delete downloaded copies afterwards. The apps come later.
With more than one disk choose *Its disk* under *Advanced* before building. With `auto` the installer expects one disk.

1. **The master at netcup.** The server is erased. Check it before you confirm *Install at netcup* (*Install at netcup…* then
   *Install* in Kiwi Server). Log in if asked. If login times out, log in again. If the installer did not power off,
   check the provider's console and the attached ISO before doing anything else.

   **The master somewhere else.** Press *Make install media*. On the page press *Fetch install media*.
   On Linux the file is usually `~/kiwi/output/sorbet/sorbet.iso` for a master called `sorbet`. At your provider
   upload the ISO and start the server from it. When it switches off, take the ISO out and start it again.

2. **Set up the master.** Answer yes if asked to give it the one-time LUKS password. Use its latest media and
   the same controller data. The first apply replaces that password.

   **Do not install again to retry setup. That can erase the server again.** Give it a minute, then press *Set up*.
   Kiwi Server retries setup automatically. In a terminal use `kiwi-server next ~/kiwi/fleet.yaml sorbet --set-up`.

3. **Put this phone or computer on the VPN.** Check the group is `devices`. It is suggested for the first device.
   Later devices and a plain `enroll` usually get `family`, which opens the apps but leaves the control page closed.

   - In Kiwi use the kiwi at the top left, *This phone*, *VPN*, *Add this phone*.
   - On the page press **+**. For WireGuard choose *Smartphone* and untick *Controller*, or *PC or laptop → VPN only*.
     Scan the QR code or import the file. With *Controller* ticked a phone gets an invitation for Kiwi instead.
     If asked, wait for the apply and make the code again. It works once, for 15 minutes.
   - On Linux use *Devices → Connect…* or `kiwi-server connect ~/kiwi/fleet.yaml --group devices`.
     Without NetworkManager import the file into WireGuard yourself.

   For a device with WireGuard alone, get your network's CA certificate on the page under
   *Devices → CA certificate → Download*. Trust `kiwiCA.pem` on the device. Restart the browser if needed.

   Turn the VPN on and check that the master answers. The starter checks for a handshake. An old one still counts.
   If you see *Set up anyway*, get the connection working first. [Add a phone or PC](add-devices.md) has the details.

4. **On the node's card press Connect to VPN.** In a terminal let `next` give the machine its VPN.
   This is a separate step, even for the machine from the starter stick.

   - **Starter stick.** Press *Set up*. The page may disappear. Open `https://control.home` on the VPN
     (use your own domain) and log in again. If you see *Its set-up stopped*, fix the cause and press *Try again*.
   - **Linux.** Press *Make install media*, then *Write stick…*. Choose the whole stick. Everything on it is erased.
     If UDisks or GObject is missing, use Fedora Media Writer. Allow writing when asked. Start the machine from the stick. When it switches off,
     take the stick out, start it again and press *Set up*. For *Where does it answer?* look up its DHCP address
     on the router, for example `kiwi-server next ~/kiwi/fleet.yaml papaya --at 192.168.1.50`.

5. **Finish the changes.** Run `next` again or check Overview. Apply any changes left on the master and backup
   servers (*Apply them now?*, *Tell it now?*). Check that each machine is set up.
6. **On Linux, set up the control page.** Open your fleet file in Kiwi Server. Under *Next steps* choose
   *Set up control node → Set up…*. Pick the node on site, choose a network password of at least 12 characters
   and keep it. Wait for the network data to reach it. Check that you can open `https://control.home` on the VPN.

**As soon as each machine is set up**, open its *Services → Logins…* and write down its permanent
*LUKS password*. Keep it away from the machines. The first node's TPM no longer opens its disk on its own.
If the control page runs there, you may need that password to get to the page.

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

1. **Try the admin account.** Once Accounts is applied and the control node's secret store is open, look under
   *Controllers → Admins*. For the name you gave, use *Set password* before the first login and within one day.
   Set up the second factor and try logging in. *No admins yet*? Use *Add admin…*. The network password stays
   on *Daily login* unless you switch it to *Emergency only*.
2. **Put a file in Nextcloud.** *Services → Logins…* (`kiwi-server logins`) lists the setup logins Kiwi knows.
   Press *Show password* on the page or the eye (*Show the password*) in Kiwi Server. Check errors for missing machines. Open the address under Services, usually
   `https://cloud.papaya.home`. Nextcloud starts with its own `admin`. Kiwi does not know a password changed in
   Nextcloud. In Vaultwarden you make your own account.
3. **Back up the machine.** With one node and an outside provider the first backup is on the same disk as your files.
   *Back up now* on the machine does not start the offsite copy.
   On *Backups*, at `papaya`, press *Back up now* (`kiwi-server backups ~/kiwi/fleet.yaml papaya --now`).
   Check that the job was successful and that *Restore…* lists a new backup for the app. A failed run can still
   have stored some files. The nightly backup starts around 03:00. With backups set up here, a weekly test
   restores the newest backup of one app at a time.
4. **Back up the network.** This saves the network's settings and keys. Your files and photos need step 3.
   On *Backups* use *Network backup → Back up now* (`kiwi-server backup ~/kiwi/fleet.yaml`).
   Check that the machines received it. The control node tries every day while its secret store is open.
   This also gives the backup server the network backup for its offsite copy.
5. **Keep a file elsewhere.** Use *Backup to file → Back up…* again after setup. Look for an encrypted file like
   `fleet-fleet-20261227T120000Z.tar` on your USB stick. Keep it away from your machines. A download or local
   export alone sends nothing to the provider.
6. **Check the offsite copy the next day.** The backup server starts around 05:30 and stops starting new files at
   07:00. A first copy can take several nights. Use *Check now* on the server. On *Backups* check that the offsite
   copy finished and included the network backup. Until then a broken disk can still take your files and their backup.
7. **Try the full recovery key** under *Recovery plan → Try…*. The last eight characters alone do not test it.
   After replacing it make a fresh network backup. Keep the old recovery key as long as you need the earlier files.
   Read *Recovery plan* (`kiwi-server recovery ~/kiwi/fleet.yaml`). A gap needs work. An unknown result like
   *None noted on this controller* means Kiwi cannot tell. Check the copy yourself. Look for *Never tried*,
   a single controller key or a master known only by its IP address too.

## Let the local network use the gateway

Only with a working gateway. Your router tells each device which DNS server and default gateway to use by DHCP.

- **Your router can name another one.** In its DHCP settings enter the gateway machine's static IP address
  for both. The router's DHCP server stays on.
- **Your router cannot.** In the machine's settings under `dns` switch *DHCP server* on. Set *First address*
  and *Last address*, for example `192.168.1.100` and `192.168.1.250`. Leave all static addresses outside that
  range. Set *Default gateway* to the machine's own address. Press *Save and apply*. Check that the job succeeded
  and DHCP is running on the machine. **Only then** switch the router's DHCP server off. Two at once can hand
  out different answers. None leaves devices without a lease.

If your router also advertises IPv6, switch that off too. The gateway carries IPv4 only. Devices without the VPN
send IPv6 traffic past it. Look for *IPv6 bypasses VPN* on the gateway's page or *IPv6 bypasses the VPN at its site*
in `kiwi-server status`. If the router has no such switch, use the VPN on the device itself.

Reconnect your phone to Wi-Fi. Check that the new lease names the machine for DNS and as default gateway.
With Kiwi's VPN off, try the Nextcloud address under Services. Trust your network's
CA certificate on the phone too. If the gateway goes down, undo the change on the router.

## Add a second machine on site

From the start, use the browser or Linux to add both machines. The phone asks about one. Choose *Gateway* for
the first, *Files and passwords* for the second and *Another machine on site* for backups. Each keeps the other's
backups. Add an [offsite copy](backups.md#a-copy-at-another-place) separately. A fire or break-in can take both machines.

To add a machine later, keep the outside provider.

1. Choose **+ → Node**. Under *Install method* choose *Install media* for its own USB stick, *Starter stick* for
   one with a setup code, *Debian* to adopt a running machine or *Bare* for the system alone. Give it a free static
   address. For Debian use its current IP address, *User name* and *Password*. SSH must work, and sudo too unless
   you log in as root. A plain disk needs *Accept unencrypted disk*. Anyone who takes it can read it.
2. Tick *Backup client (restic)* and *Backup server (restic)*. Check the destination. Kiwi prefers a backup server
   with an offsite copy. If there is none it can use the new machine itself. A backup client needs a backup server
   before adoption or setup.
3. Follow *Setup steps*. Adoption starts at once. If login, copying or the script fails, fix the cause and use
   *Adopt again* on the existing card. In a terminal, for a new backup machine with its own install media, use
   `kiwi-server add ~/kiwi/fleet.yaml node lychee --home --address 192.168.1.31 --modules reverse-proxy,backup,backup-server`
   then `kiwi-server next ~/kiwi/fleet.yaml` for each step.
4. On *Backups* open the ⋮ of the machine with your files (`papaya` if you started with one, usually `lychee`
   if you started with two). A new node appears once set up, unless it already takes those backups. For example,
   choose *Back up to lychee too* and confirm with *Back up*, or run `kiwi-server backups ~/kiwi/fleet.yaml papaya --to lychee`.
   Check that the apply succeeded on both machines. The first destination stays.

## Add a machine at another site

1. Add a node with *Install media*. The presets here are *LAN gateway*, *Cloud*, *Cloud and gateway* and
   *Minimal*. Use *LAN gateway* for a gateway or *Minimal* for backups alone.
2. Give it a static address on the other site's network, or use DHCP for *Minimal*. For a static address check
   *Default gateway* in the machine's settings. The form may have left it out and used your home router.
   Enter the other site's router. Change *Site* from `home` to a name like `branch`.
3. **For installation there, switch on Install over VPN** unless you can already reach the new machine over SSH.
   It is off by default. Save the settings before *Make install media*. The stick gives the machine a one-time VPN key
   for setup. If it stays, check that the machine answers on its own VPN address, then apply again and check that
   the key is gone.
4. On *Backups* open the ⋮ of the machine with your files and choose *Back up to* with the new machine's name.
   The new machine gets the backup server app if needed. Wait for successful backups and a new status check. Look at
   *Recovery plan*. For 3-2-1 each machine with data needs two fresh copies, one elsewhere.

## When something does not work

| You see | What to do |
|---|---|
| `kiwi.local` does not open | Use the IP address on the screen with `http://` for disk choice or `https://` after installation. Check the fingerprint |
| No disk found or the install stopped | The starter needs a disk of at least 16 GB. It skips USB and removable disks. Disconnect other disks with Linux boot or root partitions |
| Installed, but the system did not start | Take the starter stick out and reboot |
| Wrong setup code or passwords | After five wrong codes from your address wait ten minutes. Enter the same network password twice, at least 12 characters |
| Making install media failed | Check free space and the download. Stop on a bad checksum. For missing build tools use the prompt or `kiwi-server toolchain build` with Podman or Docker |
| A machine does not answer yet | Wait a minute. Check the install finished, the actual IP address, SSH and whether the disk waits for unlock. Verify a changed SSH key before trusting it. Check the admin user can use sudo without a password |
| The switch to uCore stopped | It restarts twice and can take 30 minutes. Look at its screen. For a failed role see the kiwi-role log on its page or `journalctl -u kiwi-role` on the machine |
| A VPN peer exists already | Check that it belongs to this machine. If the master was unreachable, apply its changes and check the connection |
| A VPN provider does not answer | Check your connection and try again later. For other errors check the credentials, the provider's reply and whether a gateway answers |
| *This page opens on the VPN only* or a service does not open | Turn on the VPN. Check the device's address and group under *Devices*. After changing groups scan the new QR code or import the new WireGuard config |
| *Not backed up* or no button yet | Run *Check now*. Check that *Backup client (restic)* is applied. If a backup or restore still runs, wait for it to finish |
| *Last copy failed* or *Offsite host full: copy stopped* | Check the login, write access and space at the provider. For *rest next night* check again after the next run |
| *Network backup not copied* | Back up the network to the machines, check the job and check the next offsite copy |
| A machine waits after a power cut | At its screen type the LUKS password you kept. Check *Disk unlock* for the others. Automatic unlock depends on *At boot* and which Tang servers answer |

More in [Using your network](using.md), [Recovery](recovery.md) and [Example setups](examples.md) with pictures.
