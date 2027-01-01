# Security in detail

Everything, with the commands and settings. The short page for everyday use: [Security](security.md).

## Mind

- **Install media wipe the disk they are told to**, on boot, without a question.
  Label them. `disk:` is required for `build` for that reason.
- **The output holds secrets**: password hashes, WireGuard keys, TLS keys, the
  LUKS password. Files are written 0600 and `output/` is in `.gitignore`;
  treat the ISO files the same way.
- **A role script runs as root** and does what the role says. Read
  `kiwi-server script fleet.yaml <host> --self-contained` before trusting a role you
  did not write, as with any installer.

## The secret store

The secret store keeps `secrets/` encrypted when you are not using it.

- `kiwi-server secrets init fleet.yaml` turns it into `secrets.age`, puts your
  controller key in the GNOME Keyring and shows you a recovery key once: save
  that one somewhere safe. (A controller is a computer that manages the network;
  its controller key is its own key to the secret store.)
- `secrets open` opens it into memory (`--identity FILE` for the recovery
  key; `--identity -` reads the key from stdin, as Kiwi Server's *Open with
  recovery key…* does); `secrets close` closes it.
- A command run while it is closed refuses and says so.
- It needs `age` (`brew install age`); `age` and `tar` alone can open it by
  hand.
- The first-run setup makes hybrid keys (classical and post-quantum combined):
  each key that opens the secret store is one key of ML-KEM-768 and X25519
  together, so the secret store stays protected as long as one of the two
  algorithms is not broken. Every controller that opens it needs age 1.3 or
  later; where there is none when the network is made, and when you choose it in
  the advanced settings, the keys are classic (X25519). Networks made before
  2.344.0 have classic keys. `secrets init` in a terminal does the same;
  `--classic-keys` makes classic ones.
- A secret store keeps its kind: a key added later is of the same kind, because
  age encrypts for one kind at a time.
- A controller whose own age is older than 1.3 (Ubuntu 26.04 ships 1.2.1) still
  works with a secret store with hybrid keys: kiwi-server then runs age from its
  toolchain image, or from the control node's container image, if podman or
  docker has one of them. That container has no network and keeps no log, and
  the keys pass only through its input and output. Without either image it says
  so: `kiwi-server toolchain build` makes the toolchain image (in Kiwi Server:
  Help, *Check tools*).
- Before you make a secret store with hybrid keys, update kiwi-server on every
  controller and the control node's container image: an older kiwi-server makes
  classic keys and cannot add them to it.
- A secret store with classic keys can be rekeyed to hybrid keys if you want
  that. It is your choice per network, and nothing asks you to. See
  [Rekey the secret store to hybrid keys](#rekey-the-secret-store-to-hybrid-keys).
- While it is open, anything running as you can read it.

### Rekey the secret store to hybrid keys

A secret store made with classic keys stays classic and keeps working. If you
want hybrid keys (classic X25519 together with post-quantum ML-KEM-768), you
can rekey it once:

- on the control page: **Controllers**, then **Rekey to hybrid…**
- in Kiwi Server: **Controllers**, *Secret store*, then **Rekey to hybrid…**
- in a terminal:

  ```bash
  kiwi-server secrets rekey fleet.yaml --hybrid
  ```

What happens:

- You get a new recovery key, shown before anything changes. The rekey starts
  only after you have typed its last 8 characters back. The old recovery key
  then opens only the network backups made before the rekey.
- The key that signs the network backups comes from the new recovery key, so
  it changes too.
- The controller you rekey from keeps its controller key, now a hybrid key, in
  its keyring (and the same extra password, if its controller key has one). A
  controller that keeps its controller key in a file (`--identity FILE`) gets
  the new key in that file. The new key is added, and the line with the old key
  stays, because the file may serve other tools too; remove that line by hand
  once nothing else needs it. A link to the file stays a link. The control node
  keeps its password; the password makes a new hybrid key with a new salt.
- Every other controller can no longer open the secret store. Each one joins
  again as controller with a controller invite and gets a hybrid key then. Kiwi,
  the Android app, does the same: it makes a key of the secret store's kind
  (`pq` in `GET /api/ca`), a hybrid one included.
- Everything is made and checked before a file is replaced. If something fails
  on the way, the old files are put back and nothing has changed. A rekey cut
  off by a crash or a power cut is finished the next time the secret store
  opens if its files were already being replaced, and undone otherwise. The file
  `secrets.move.json` says how far it got; it holds no secret.
- Closing the secret store (by hand, by the idle timeout, or with the screen
  lock) waits until the rekey has ended.
- The secret store as it was stays beside the new one (`secrets.age.classic`
  and the other files that end in `.classic`) until you delete it. It opens with
  the old keys.

Where the rekey runs depends on how the controller stays in sync with the
others:

- **Joined as controller to a control node** (with a controller invite): the
  control node does the rekey. Your controller sends its new public key, the
  network password and the public half of the new recovery key. The recovery
  key itself never leaves your controller. The secret store as it was stays on
  the control node. You delete it there with **Delete…** at *Pre-rekey store* on Controllers, or
  from Kiwi Server: **Controllers**, *Secret store*, **Delete old store…**.
- **A synced folder, or the control node over SSH**: the rekey runs on your
  controller. It first takes what is newer in the folder or on the control
  node. If that fails, nothing changes. As its last step it sends the new
  secret store there. The control node's secret store then closes, and opens
  again when you log in on the control page with the same password. Until the
  folder or the control node has the new secret store, your controller keeps
  its old controller key as well, and opens their secret store with it; if
  sending fails, it says so, and the next sync sends it. The secret store as it
  was stays on your controller: **Controllers**, *Secret store*, **Delete old
  store…**, or
  `kiwi-server secrets rekey fleet.yaml --hybrid --delete-old`.

If the control node does not answer whether it rekeyed (a timeout, or an error
on its side), your controller keeps its old controller key and its new one, and
asks the control node again until it says. Keep the new recovery key until
then. The next sync asks automatically; if this controller's key has a password of
its own, the next open asks, because only then is the new key at hand. In
Kiwi Server, *Secret store* also shows **Retry**; in a
terminal, run `kiwi-server secrets rekey fleet.yaml --hybrid` again. Only your
controller can ask about its rekey, with its own controller key. The control
node does not start a rekey while a job runs there: after 15 seconds it says it
is busy, and nothing changes. If anything fails on the control node after the
rekey happened, the rekey still counts as done.

The rekey needs age 1.3 or later, on this controller or in one of the container
images described above. Without one it refuses and changes nothing.

### Idle timeout

So that a controller left unlocked gives away as little as possible:

- **After a while unused**: 5 minutes after your last command or action in
  Kiwi Server (Kiwi Server's automatic actions do not count).
- **With the screen**: when your screen locks, every open secret store closes
  too, what changed in it saved first. Nothing reopens automatically.
- **With a password, if you want one**: the keyring opens with your login,
  so anyone at your unlocked session could open the secret store. With a
  password this controller's controller key opens it only together with that
  password, asked each time the secret store opens (Kiwi Server asks too).

```bash
kiwi-server secrets autolock ~/kiwi/fleet.yaml --idle 15m      # or 1h, 8h, 0 for never
kiwi-server secrets autolock ~/kiwi/fleet.yaml --screen off
kiwi-server secrets password ~/kiwi/fleet.yaml                 # set or change; --off removes it
```

In Kiwi Server: **Controllers**, *Secret store*, *Idle timeout* (the same three). The first
two are this controller's choice for every network on it. A forgotten
password: the recovery key still opens the secret store, or remove this
controller and join as controller again. None of it helps against something
already running as you when you open the secret store next.

### The same network on another controller

1. Copy or sync the network's folder (`fleet.yaml`, `secrets.age`,
   `secrets.recipients`; `output/` is made again).
2. Run `kiwi-server secrets join fleet.yaml laptop` there.
3. Run the line it prints on a controller that can open the secret store. That
   one encrypts the secret store for both.
4. With the new `secrets.age` back on the laptop, `secrets open` works there
   too.

`secrets remove fleet.yaml laptop` takes a controller out again. It refuses the recovery
key, and the network password's key while there is a control node: a new recovery key or a
new password replaces those. A copy of the
secret store it kept still opens with its controller key: after removing a [lost controller](controllers.md#a-controller-is-lost-or-stolen),
rotate the keys it knew. A controller never saves over a `secrets.age`
another one saved since it opened it; it says so and keeps its changes in
memory until you take the other one's.

## Generated passwords and the seed

- **Service secrets you leave out are generated** from `secrets/seed`, the
  same at every render, so the fleet file need not hold them.
  `kiwi-server secrets show fleet.yaml <host> [setting]` prints one.
  `kiwi-server logins fleet.yaml [host]` lists the ones a person types, with
  the address and the user name: see
  [Log in to a service](machines-reference.md#log-in-to-a-service).
  `validate` warns about those still written in the file, and
  `kiwi-server secrets keep fleet.yaml` moves them into the secret store,
  unchanged (see [Fleet file](fleet.md)).
- Taking one out on a running machine changes that password; Nextcloud's and
  Portainer's are only read at their first start.
- The seed is made on first use and backed up in the network backup. A machine
  refuses an apply with a different seed: its databases keep the passwords
  they were created with.
- `kiwi-server rotate fleet.yaml seed` invalidates unused desktop enrolment codes. It keeps the LUKS keys
  for data disks and the onion services' addresses and client keys.

## Encrypted disks

**No password or private key goes to a machine whose disk is not encrypted.** A machine's
passwords and private keys rest in files on its disk; on an encrypted disk nobody reads them
while the machine is off, on a plain one whoever takes the disk does. So before `apply` sends a
machine its role script, it asks the machine what its disk is, and a plain disk is refused. The
same holds when a running machine is adopted, and for install media that carry the whole role
(`--self-contained`): there kiwi-server goes by how the machine is set in the fleet file. A bare
machine gets no password or private key, so its disk is not asked about.

A plain disk can be accepted for one machine, by a person: mute its warning *The disk
is not encrypted* (its setting `quiet: [disk-plain]`; on the control page and in Kiwi Server
where the warning is shown, or the tick in *Add machine*). The machine then gets its passwords
and private keys. An encrypted data disk still needs an encrypted system disk to store its key.

First-run setup and **Add machine** turn on disk encryption for Debian. In a fleet file you write yourself,
`debian.encrypt` defaults to `false`. **Encrypted Debian disks** install with a one-time LUKS password unless
you supply `debian.passphrase`. With a one-time password, type the one in
`secrets/luks/<host>.once` at the first boot, and the first `apply` replaces
it before anything secret reaches the machine. From then on the disk asks for the LUKS
password in `secrets/luks/<host>.key`; losing that file locks the disk, so keep a network
backup. When replacing the one-time password, `apply` also asks for a new volume key
if `debian.reencrypt` is on (the default on a master). This can take some minutes.

**`apply --no-run` uploads the role script with its secrets and leaves the
one-time LUKS password in place.** This applies to Debian and to a board
installed from an encrypted disk image. Kiwi Server warns before the upload.
Run `apply` without `--no-run` to replace the password.

Making install media leaves the installed disk's password in use. If you
supply `debian.passphrase`, Kiwi Server keeps the installer's password in
`secrets/luks/<host>.install`. Apply checks that it opens the system disk
before putting it in `<host>.key`. The previous disk's password stays in
`<host>.before` or under `secrets/luks/removed/`.

**Other encrypted disks in a machine**, like another system on a laptop's inner disk, are left alone. Kiwi Server looks only at
the disk the machine's own system runs from. It tries no password on the others and changes nothing on them. A machine whose
system is spread over more than one encrypted disk is refused with their names, and nothing is changed. Its own data
disks (`mounts`) are known by their LUKS UUIDs: [how they are encrypted](machines-reference.md#how-a-data-disk-is-encrypted).

Encrypting a CoreOS root takes about 4 GiB of memory at the first boot: on
less, use `target: debian`.

**The starter stick** encrypts too, before there is any Tang server (a service on another
machine that lets the disk unlock at boot, see [Disk unlock](#disk-unlock)): the machine's TPM 2.0 unlocks
the disk until the network adopts it. Then `apply` adds the LUKS password for the console and Boot SSH, which needs a reboot.
After that reboot the control node binds the disk to the network's Tang servers (or leaves the LUKS password alone, when there is
no Tang server yet) and removes the TPM: from then on the TPM unlocks nothing. Until then the machine's page shows **TPM binding:
Stays until its next reboot**, and whoever has the whole machine can start it. A machine
without a TPM is installed plain only after PLAIN at its console. A disk that unlocks only with
its LUKS password (no Tang server) means the machine no longer reboots automatically for updates:
they are fetched and take effect with the next reboot, which someone does, with the LUKS
password at the console or sent by Kiwi if Boot SSH is on. A disk that is not encrypted is a Warning on the control page's Overview
(under *Problems*), on the machine's page and in `status`.

**kiwi-server's own install media** do the same for CoreOS and uCore machines: Tang servers
when they answer at build time, else the TPM at first, as with the starter stick. First-run setup picks the
Tang servers: the first machine on site with a static IP address runs the Tang server `home`,
and the others are unlocked by it at boot; that first machine is unlocked with its LUKS
password (a Tang server cannot unlock the machine it runs on). After a power cut someone types
that one LUKS password; the rest follow. A machine added later with a static IP address is
bound to `home` too. `encryption: false` on a machine keeps it plain, by choice.

**A Debian master installed by first-run setup** waits at its first boot for the
one-time LUKS password of its install media, which `kiwi-server next` gives it over SSH in its
initramfs. After a reboot the control node gives it its LUKS password the same way,
automatically.

**A Debian machine on site** is set up the same way (`debian.encrypt` and SSH
in its initramfs): `kiwi-server next` gives it the one-time LUKS password at its first
boot. With a static IP address its first apply binds it to the Tang server at home; without
one it is unlocked with its LUKS password, as the first machine on site is.

**A master runs no Tang server for the machines on site** unless you ask for one. A master is
usually a rented server. First-run setup can give it a Tang server (`away`) that unlocks the
first machine on site after a power cut, answering only to the home's own address: with
`master_ring: true` in the answers (`kiwi-server init --answers`). First-run setup does not
offer it otherwise. Until 2.332.0 every new network with a machine on site got that Tang server.

<a id="nbde"></a>
### Disk unlock

A disk can unlock itself at boot with network unlock (NBDE, Network-bound disk encryption): Clevis binds the
disk to one or more Tang servers, and at boot the disk unlocks when they answer. *Disk unlock* on the control
page and in Kiwi Server shows it for every machine; a machine's own settings are in its *Settings*, *Disk unlock*
(*At boot*, *Tang servers* and *Required responses*, Clevis's threshold).
For *At boot* choose *Automatic* (`at_boot: automatic`), *Planned restarts* (`at_boot: planned`)
or *On demand* (`at_boot: on-demand`) under `unlock:`.
The `tang` app on one node runs a *Tang server*. Another machine's `unlock:` block binds its disk to it.

```yaml
    papaya: { node: { modules: [mesh, tang] } }                # serves the ring infra on port 7500
    lychee: { debian: { encrypt: true }, unlock: { rings: [infra] } }
```

- On a Debian machine `apply` does the binding. A CoreOS machine is bound by
  Ignition, so build its install media with the Tang server running.
- Its LUKS password stays in another keyslot, in `secrets/luks/<host>.key`, so a
  Tang server that is gone costs a trip to the console and not the disk.
- Somebody was told a machine's LUKS password, or typed it on site: *New LUKS password* in the
  machine's ⋮ menu (`kiwi-server rotate <fleet> luks <host>`) replaces it while the machine runs. The new
  one is in the secret store before the disk changes, and a run that was cut off goes on with it.
  It is generated, or your own: typed in the dialog, or with `--own` at a prompt or on the input. Your own
  one has 12 to 512 characters: letters without accents, digits, spaces and the usual symbols, since a boot
  screen cannot type others. Its keyboard may be a US one, where y, z and symbols are elsewhere. Until the
  disk has it, it waits in `secrets/luks/<host>.own`, and the machine's next apply puts it in; the install media never hold it.
  A desktop's is the same in its ⋮ menu (`rotate <fleet> luks <desktop>`); its machine agent changes
  its disk with its next report.
- A machine that cannot reach the Tang server at boot, such as a master on the
  internet, is bound through `via: { infra: "http://127.0.0.1:7500" }` and
  unlocked with `kiwi-server unlock <fleet> <host>`. That forwards the Tang
  server in over SSH in its initramfs (`--manual` sends the LUKS password
  instead).
- `kiwi-server status` says when a machine is Waiting for unlock like this,
  which it knows by the SSH host key its initramfs shows.
- A reinstalled machine shows a new Boot SSH key. On a direct connection
  `unlock --manual` can give it the one-time password from its install media.
  If you supplied `debian.passphrase`, check the new fingerprint and accept
  the key first, or type the password at the console. The old disk keeps
  its own Boot SSH key until Apply checks the new disk. No Tang server is
  forwarded to the new installation before its first Apply.
- **Rotate a Tang server's keys**: `kiwi-server rotate fleet.yaml ring house`
  (in Kiwi Server and on the control page: a controller's ⋮, **Lost or stolen…**,
  then **Rotate…** at the Tang server under **Tang keys**). The Tang server makes new Tang keys and keeps the old ones
  hidden, every disk it unlocks is bound again to the new ones, and the old keys
  go only when the last machine has changed. A machine that is off meanwhile is
  unlocked with the old keys; the same command again takes it (`--skip NAME`
  skips one that is permanently lost). A control node whose secret store the Tang
  server opens binds it to the new keys with the next login on its control page.
  `kiwi-server rotate fleet.yaml` lists each Tang server and when its keys were
  last rotated.
- **Reboot on Tang loss** (the leash; `unlock: { leash: 10 }`, or `true` for ten minutes): a
  machine that saw the Tang servers of its own site since it booted, and then has not
  reached them for that long, reboots into its locked state. A machine carried off
  while running locks itself on the way. Unlocked by hand without its Tang servers, it
  never saw them and stays up. It needs a Tang server on its own LAN; a Tang server on the
  master far away does not count. A site without its network for that long
  reboots these machines too, so it is for the ones that hold something
  worth it.
- **Boot SSH** lets Kiwi send the LUKS password at boot. Tang normally unlocks the disk on its own.
  Kiwi keeps Boot SSH on for the control node, for machines without Tang servers and for machines
  that are not *Automatic* at boot. It also keeps it on if a Tang server is not on the machine's own LAN
  or if the machines that would unlock it have to wait for it to start.
  Use the switch in **Disk unlock** or set `unlock.ssh: true` or `unlock.ssh: false` for a machine.
  A choice under `defaults:` applies to every machine that has no choice of its own.
  Unless you switch it off yourself, Boot SSH stays until Tang has unlocked the disk at a start with
  the binding it has now. The next apply then tries that binding once more and takes Boot SSH out.
  A start that the emergency key may have opened does not count.
  Until then each apply keeps it up to date. The key `secrets/unlock_ed25519` works only at boot.
  On CoreOS, *Allowed networks* (`unlock.ssh_from`) limits where connections can come from.
  With Boot SSH and *Automatic* on, the control node can send the LUKS password over the LAN if Tang is silent.
  Without Tang it can also send the password over the Internet. **Disk unlock** shows which machines use this method.
- When a machine cannot reach its Tang server on the LAN at boot, Kiwi sets up a Tang port forward on the master
  (`vpn-server.unlock_relay`). The machine contacts the master's public address (`unlock.via`) on a port from 7600 to
  7799 chosen by the Tang server's name. The master forwards the connection over the VPN and keeps no Tang key.
  Apply the master after adding the machine. Kiwi keeps any `unlock.via` you set yourself.
  A Tang server on the master itself (`tang` on the master) is possible, but puts its Tang
  keys on a rented server.
- **Openers**. A rented master can reach Tang servers through SSH tunnels at boot (`unlock.via` set to `127.0.0.1`).
  Each encrypted machine hosting one of those servers checks once a minute whether the master is waiting for unlock.
  It can open the tunnel even when the control node is down. Its SSH key can only forward its own Tang port.
  `unlock.openers` names them, if not all should be; `kiwi-server unlock <fleet>`
  shows the Clevis policy of every machine and its openers. Apply the master first, then the openers.
- A Tang server taken out of a machine's `unlock.rings` is unbound from its disk with the
  next apply too, once its LUKS password on record is checked to unlock that disk (since
  2.234.0; before, the Clevis binding stayed and the Tang server still unlocked the disk).
  When you remove the last Tang server, Apply sets up Boot SSH first unless you switched it off.
  If setup fails, the disk keeps its Tang binding. Fedora CoreOS and uCore start with the new Boot SSH only after a
  reboot. Until then the old Tang binding stays, also when a machine without Boot SSH moves to other Tang servers.
  Its page says what waits. Reboot it. The control node finishes it then. Without a control node, apply again.
- **Network unlock on and off for one machine**: its *At boot* (`unlock.at_boot`): *Automatic* (after every restart),
  *Planned restarts* (the restarts Kiwi makes; after a power cut it waits) or *On demand* (it always waits). Each machine
  has a Tang key of its own on each Tang server, and that key is in the Tang server's memory only while its At boot lets it
  answer. So the setting holds at once, also while the machine is off or stolen, and nothing on its disk changes.
  *Unlock disk* (`kiwi-server unlock FLEET MACHINE`) lets its Tang servers answer for its minutes (`unlock.minutes`,
  5 by default), or sends its LUKS password if Boot SSH is on. *Pause automatic unlock* (`unlock.paused` under `defaults:`)
  makes every Automatic machine act as Planned restarts (drilled on the lab of 25 Dec 2026, tests/drills/disk-unlock-lab.sh).
- **Boot SSH for a PC** is off by default. An admin turns it on in the PC's *Settings → Disk*.
  The PC needs an encrypted disk and Kiwi Agent 79 or later.
  Set `clients.NAME.unlock.ssh` to `true` to turn it on. Remove the setting to turn it off.
  Use `kiwi-server unlock FLEET NAME --boot-ssh on` or `--boot-ssh off` for a PC or a server.
  Only an admin or operator who presses *Unlock disk* sends the PC its password.
  The PC needs a cable at home and a LUKS password that the network keeps.
  The control node checks the host key from the PC's signed report before it sends the password.
  A controller's unlock kit holds no key for a PC.
  Automatic unlock and planned restarts use no Boot SSH for PCs.
- **The PCs and laptops of a VPN group** can be Automatic for some hours: **Automatic for 8 h** in *Disk unlock*, or 1, 4 or 24
  hours, or until you switch it off (`kiwi-server unlock FLEET --group NAME --for 8h`, `--for on`, `--stop`). Each Tang server ends the time
  itself, also while the control node is off, and does not need the right time for it. After a restart it answers for them again
  with the control node's next word (drilled on 29 Dec 2026, the step `groups` of the same drill). After an update of Kiwi, a Tang server on a machine without its next apply yet does not open them.
  A restored network backup brings no time back. Servers are never part of it. The time counts before each computer's own At boot and
  before the pause. `defaults.unlock.groups: {NAME: on-demand}` (`--group NAME --at-boot on-demand`) is At boot of the group's
  computers that have none of their own.
- **A Tang server's own switch** (`kiwi-server ring FLEET NAME off|on`, the switch in *Disk unlock*, `tang.stopped`): off,
  it answers nobody, also across reboots and applies, and the machines it unlocks wait for Unlock disk.
- **A laptop away from home** (not with an OS image such as Bluefin yet) can unlock by a Tang server at home: switch *Publicly available* on at the Tang server in *Disk unlock*
  (`kiwi-server ring FLEET NAME public`), then choose *Away from home* for the laptop: *On demand*, *Automatic*, or *Automatic* for 1 to 24 hours
  (`kiwi-server unlock FLEET LAPTOP --away on-demand|automatic|8|off`). A master forwards a public port and holds no key. Behind the port are
  only the keys of the laptops you chose, never a machine's. On demand, *Unlock disk* opens a laptop's key for five minutes at most, and it goes 20
  seconds after its first answer. The Tang server's machine needs an encrypted disk, and one master a public address. *Off*, or removing
  the laptop, takes its key out at once.
- A Tang server cannot unlock the machine it runs on. The controller Tang server, named
  `operator`, is served from the controller running kiwi-server while it is needed, for what
  no other machine can unlock.
- After a restart a Tang server waits at least 90 seconds for the control node or another Tang server before using its
  saved list of machines. It ignores that list if the last confirmation is at least 24 hours old or ahead of its clock.
  So a Tang server that you switch off while its machine is off can still answer by its older list after that machine starts, when the
  control node cannot be reached then. If a Tang server's machine is lost, rotate its keys (**Recovery plan → Machine stolen → Rotate…**).
- Back up the Tang keys: the `backup` app keeps them.

<a id="self-unlock"></a>
### Self-unlock

On a machine with a TPM 2.0, choose **⋮ → Reboot with self-unlock…** to restart now.
For a later reboot, open **Disk unlock**, expand **Self-unlock** for that machine and turn on **Self-unlock once**.

```
kiwi-server unlock fleet.yaml lychee --self                       # for its next reboot, 8 hours at most
kiwi-server unlock fleet.yaml lychee --self --hours 2             # ...2 hours at most (1 to 168)
kiwi-server unlock fleet.yaml lychee --self off                   # taken back
kiwi-server power fleet.yaml lychee restart --self-unlock --yes   # turned on, then rebooted now
```

- **Anyone with the machine while Self-unlock is on can read its disk**, even after a shutdown.
  They can copy the disk key and keep using it after Self-unlock ends.
- The TPM checks PCR 7: whether Secure Boot is on, the firmware's keys, and who signed the boot loader. It does not check which
  system starts: a USB stick of the same distribution gets the key too, and with Secure Boot off any system does.
- A copy of the disk made while it is on (a snapshot, an image) opens later too, for whoever also has the machine's TPM.
- It ends with that reboot, whoever unlocked the disk, or when its hours are over (`unlock.self_hours`, 8 by default). The hours
  count while the machine runs: one that is switched off unlocks itself once when it is started, however late.
- Only the disk its own system runs from is bound. Other encrypted disks in it are left alone.
- Its Tang servers and its LUKS password stay as they are. An apply leaves it on until the reboot.
- **For updates** (*Self-unlock for updates*, `unlock: { self: updates }`): on from right before the reboot an update needs, in its
  maintenance window or by **Update**, until right after it. Off by default, for the control node's machine too. If it cannot be
  turned on, the update reboots the machine as without it. Under `defaults:` it is the network's default, and
  `self: off` leaves one machine out.
- It is for admins, and the audit log has it: who turned it on or off, that its TPM unlocked the disk, that its hours ended.
- After an update of the firmware or the Secure Boot keys (db, dbx) it is not turned on until the machine has rebooted once without
  it: the TPM may refuse at that reboot. Kiwi Server knows of the updates it installed itself. After others the machine may wait
  for its Tang servers or its LUKS password.
- *Its TPM is locked after power cuts*: a TPM counts them and gives no key for a while. Try again later.
- Debian with DHCP that finds no network at boot takes up to 6 minutes until its disk opens.

The machine needs its LUKS password on record (it has one after its first apply) and LUKS2. How it works and what was measured:
[Self-unlock](design/self-unlock.md).

## How long logs are kept

Some logs name people: the addresses of devices and visitors, the names a device asked
for, who logged in to the control page. The data protection rules of the EU (the GDPR)
ask that such data is kept only as long as it is needed. The `privacy:` setting says how
many days the network keeps these logs. You find it on the control page and in Kiwi Server
under **Network settings → Privacy**. In the fleet file it looks like this:

```yaml
defaults:
  privacy:
    logs_days: 7        # each machine: its journal, nginx's log files, fail2ban's banned addresses
    dns_days: 7         # Pi-hole's query log: which device asked for which name
    audit_days: 365     # the control page's audit log: who did what, and from which address
```

| Key | What is kept that many days | Not set |
|---|---|---|
| `logs_days` | The system journal of each machine. With podman the apps' output is in it too, nginx's requests among them; a machine with docker keeps that output in files limited by size, not by days. nginx's log files on a machine with public services. What fail2ban remembers of the addresses it banned, and its own log. | The journal has no limit of its own; nginx keeps today's file and yesterday's; fail2ban remembers a day and keeps its log up to eight weeks. |
| `dns_days` | Pi-hole's query log, and its list of devices: address, MAC address and host name. Under 6 days, Pi-hole also stops writing its text log, neither the queries nor, when it is the DHCP server, the leases, because its own log rotation keeps that file about six days. | 91 days, Pi-hole's own default. |
| `audit_days` | The control node's audit log, which the control page shows under *Activity*. Older lines are dropped when a new one is written, at most once an hour. | Kept indefinitely. |

fail2ban keeps an address it banned longer than `logs_days` when its ban was long: its database
keeps an address for these days plus three times the address's last ban. An address that comes
back again and again therefore stays up to three times the longest ban (**Max ban time**, one week
unless set) plus these days. A permanently banned address (a ban of `-1`) stays indefinitely.

`logs_days` and `dns_days` can be set for one machine as well, in its own settings; a
machine's value replaces the network's. `audit_days` is for the whole network only. When you
take the days away again, the copies of the log files they kept are deleted, so nothing stays
longer than before: fail2ban's when it starts after the next apply, nginx's at its next daily
turn.

A network that `kiwi-server init` or first-run setup on the control page makes gets 7, 7 and
365. A network made before keeps every log as it was until you set these. The days reach a
machine with its next apply: the journal's limit with the role, the apps' limits with its apps.
The apps' limits need kiwi-modules with these settings (`dns.query_days`,
`reverse-proxy.logs_days`, `fail2ban.logs_days`); with an older one only the journal and the
audit log follow the setting.

This is one part of what the GDPR asks. Which retention fits your organisation, and what else
it needs, is for your data protection officer to decide.

## The machine agents' reports

Build your install media again after this update.
An updated agent waits for the control node to be updated before it accepts replies.

The machine agent on each machine (the background service that reports to the control node)
signs its report with a key of its own,
`derive(seed, machine, "agent", "key")`, kept on the machine in `/etc/kiwi-server/agent/key`
(root only, on its encrypted disk). The key does two things: it says how that machine is, and
it opens the settings and secrets made for that machine. A machine that was broken into can
lie about itself and about nothing else. When a machine or desktop is removed, its key counts
no longer, and one that you add later under the same name gets another key. A desktop's reports are
signed with a key pair that the desktop makes when it is enrolled: the control node keeps the public
half only ([its signing key](design/clients.md#its-signing-key)). What the control node answers a
desktop is signed with a key pair of the control node's, whose private half only its password and the
recovery key open ([the design](design/clients.md#what-the-control-nodes-answers-are-signed-with)). The report is the
output of the same script the control node runs over SSH for its status check; it holds no
password and no private key. It travels over HTTPS with the network's CA certificate, on the
VPN or the LAN. The agent checks the signature on the reply and runs orders it contains. These can restart services,
install updates, apply settings and change Tang bindings.

## A warm standby's key

A machine that keeps another machine's app ready as a warm standby
([backups](backups-reference.md#warm-standby-for-an-app)) fetches its folders with an SSH key of its own
(`secrets/standby/<machine>_ed25519`, on the machine with the warm standby in
`/etc/kiwi-server/standby/key`). On the machine that runs that app the key is in
root's `authorized_keys` with `restrict` and a forced command, `/usr/local/sbin/kiwi-standby-send`.
The key lets the standby read the app's folders with rsync, check whether the machine answers
and tell it whether the app may run there. It grants no shell or file uploads.
For root to log in with such a key and no other way, that machine's sshd
gets `PermitRootLogin forced-commands-only`. The machine with the warm standby trusts the
machine by its SSH host key, which an apply puts on record.

A machine with a warm standby that was broken into can read the apps it keeps ready, and stop them
on the machine that runs them. It cannot change them there.

## The link between two masters

Two masters in use pass each other's VPN traffic over a WireGuard link of their own, by the VPN groups of
both. A compromised master can contact the other master's ports using the VPN address of any of that master's peers,
including an admin device. It can answer for a peer while the other master cannot reach that peer. Treat both masters
as equally trusted. TLS and SSH host keys still show
who answers. A device that is cut off at one master does not get in there through the other one.

## SSH

- **The machines' SSH host keys** are kept in `secrets/known_hosts`. The first
  contact accepts a new machine's host key; a changed host key (a reinstall) is refused
  until you drop the old line (`ssh-keygen -R <host> -f secrets/known_hosts`).
- **SSH off port 22**: `admin: { ssh_port: 41022 }` moves sshd at the next
  apply without a lockout (both ports until the new one is proven). Back to 22 the same way: over the
  VPN both ports stay open until SSH on 22 is reached without the redirect.
- **SSH connection limits**. On Debian, Armbian and Fedora CoreOS the default nftables firewall limits new
  SSH connections from one address outside the VPN and container networks to 20 a minute, with a burst of 20. uCore uses firewalld and has no such
  built-in limit. Where `fail2ban` runs, its own SSH limit applies ([Machines](machines-reference.md#firewall)).
- **fail2ban** bans an address after five failed logins in ten minutes by default.
  The master role includes it, but first-run setup omits it for a master with `exit: direct`.
  Nodes with a public reverse proxy get it automatically.
  - **A first ban is 10 minutes**; each time the same address comes back it
    grows, up to a week. Five bans in a day: out for a week, on every port.
  - **Never banned**: the VPN, the network's own machines (the master sees
    them at the VPN tunnels and tells its nodes), and, on machines on site, private addresses
    (`fail2ban: { ignore_home: false }` turns that last one off).
  - **SSH**: failed logins only (logins are by SSH key), not every connection
    that closes early.
  - **At public services** it reads each app's own log for failed logins: Forgejo
    (ten tries), Vaultwarden, Nextcloud, Immich, Paperless (XMPP counts its own). It also bans
    scanners, an address refused forty times outside the apps' own paths, and
    a flood (600 refused requests in five minutes). A bad request alone (a
    400) is never a reason: programs that work as they should send them too.
  - **On a node behind the master** the ban is nginx's (it closes the connection), since only nginx
    knows the visitor's address there.
- **Rate limits**. By default a public site allows 20 requests per second per address, with a burst of 80
  and up to 60 concurrent connections. Static files and bulk requests such as WebDAV and thumbnails have
  a separate limit of 200 requests per second with a burst of 800. The master's TCP proxy allows 80 concurrent
  connections per address. An onion service shares one limit of 60 requests per second among all visitors.
  Requests over the HTTP limit get 429 Too Many Requests.
  `reverse-proxy: { rate_limit: 50 }` changes it, `0` switches it off. Services on
  the VPN are not limited.
- **An SSH CA** (made with the network, kept as `secrets/ssh_ca`): every apply
  gives the machine a host certificate for its names and addresses, so it is known
  at a new address without trusting the first host key shown there, and its sshd
  takes user certificates.
  - `sshca fleet.yaml sign ~/.ssh/id_ed25519.pub --days 30` signs an SSH key,
    which then logs in on every machine for that long.
  - `sshca fleet.yaml trust` puts the CA in your `~/.ssh/known_hosts`.
  - On the control page: **Controllers**, **SSH CA**: **Sign SSH key** signs a
    pasted public key; the certificate is shown once, to save next to the key.
    In Kiwi Server: **Controllers**, **SSH CA**.
  - `admin.ssh_keys` keep working beside it; unlocking a disk at boot over SSH keeps its
    own SSH key.

### SSH logins in the audit log

Every controller holds the network's SSH key, so a machine's own log says only that this
key logged in. The network therefore records SSH logins centrally:

- Each machine's agent reads its journal once a minute and tells the control node who
  logged in by SSH since its last report, and which programs they ran with `sudo` at a
  terminal. A login counts only when a process of `root` wrote it (sshd, logind), and
  only for the machine's admin user and `root`. A `sudo` run counts by the session of
  the login it belongs to. Logins with a forced command (backups, standbys) are left
  out.
- The control node writes them into its audit log as *Logged in by SSH* and *Ran with
  sudo*, with the machine, the address the login came from, and who it was. The same
  login is one entry per hour, by the time of the login: a machine that could not report
  for a while brings what happened meanwhile. One machine writes at most 60 entries per
  hour; then one entry says that more came (*SSH logins left out*). The same entry says
  when a machine's agent lost its place in the journal and logins may be missing.
- The *Activity* page shows one row per person, address, machine and hour: *Logged in by
  SSH · 4 times*, and the programs of that hour in one *Ran with sudo* row. A login by an
  unknown key has its own row per key, with the key's fingerprint behind the ⓘ. These rows
  take no place from other entries. The page shows the newest 60 entries of each machine
  and at most 240 in all; one row says where a machine's older ones are left out. The log
  itself keeps every entry.
- **Who it was.** Every network has an SSH CA from its first run. kiwi-server logs in with
  a certificate that is valid for one day and names the controller and the account logged
  in at that computer. The audit log then shows the controller's person (Controllers,
  *Person…*), with the controller behind the ⓘ. Without a certificate it names the SSH
  key from `admin.ssh_keys` by its name (the last words of its line), unless that is the
  name of a controller, a device or an account: then it is *SSH key*. For the network's
  own key it names the device with that address on the VPN, else *network SSH key*. Any
  other login is *SSH key* or *password*.
- `kiwi-server ssh <fleet> <machine>` opens a shell with that certificate, so your own
  logins are named too. Plain `ssh` with the network's key is named by the VPN device it
  comes from, when the machine sees that address.
- Left out: the control node's own logins (its jobs and checks), and logins of other
  users than the machine's admin user and `root`, such as the accounts of an SFTP app.

**Limits.** An entry is the machine's word: nobody else saw the login, and a machine that
somebody is `root` on reports what they make it report, or nothing. The certificate is
signed with the network's SSH CA, and every controller holds that CA: it tells people
apart who use kiwi-server as it is, and it is no proof against an admin who wants to
hide, because they can sign any name, also the control node's. On a machine that runs
`vpn-client` instead of the `mesh` app, SSH to its VPN address is forwarded inside that container, so sshd
sees the container's address for every login that comes through the VPN: there the
address in the entry says nothing, and a login without a certificate is named by its key
only.

## TLS

Every service of a machine goes through its reverse proxy (nginx). The proxy holds the
certificate and decides how browsers and other programs may connect. The setting
`reverse-proxy.tls_profile` chooses these rules:

- **`standard`** (the default): TLS 1.2 and 1.3 with OpenSSL's own choice of ciphers and key
  exchange. A browser that supports it gets X25519 combined with ML-KEM, which also protects
  against decryption by a later quantum computer.
- **`bsi`**: what the BSI's technical guideline TR-02102-2 (version 2026-01) recommends. Public
  bodies in Germany follow it; others may have it in a contract.
  - TLS 1.2 and 1.3 with AES-GCM only. ChaCha20, CBC and RSA key exchange are refused.
  - Key exchange on the curves the guideline lists: P-256, P-384, P-521, Brainpool, and
    ffdhe3072 and ffdhe4096. P-256 and P-384 combined with ML-KEM come first; the BSI intends
    to recommend these two.
  - Signatures with RSA-PSS or ECDSA, not with PKCS#1 v1.5.
  - The server's order of ciphers and curves decides, not the client's.

The guideline does not list X25519. A browser that combines ML-KEM only with X25519 therefore
uses a classical curve alone under `bsi`, usually P-256. The guideline accepts that until the end of 2031. A client
without AES-GCM or one of these curves cannot connect at all.

For one machine:

```yaml
hosts:
  papaya:
    node:
      reverse-proxy: { tls_profile: bsi }
```

For every machine of the network, in the defaults of both roles:

```yaml
defaults:
  master: { reverse-proxy: { tls_profile: bsi } }
  node: { reverse-proxy: { tls_profile: bsi } }
```

The control page and Kiwi Server show it among the reverse proxy's settings as *TLS profile*.

**Known gaps.** These TLS servers keep their own settings and do not follow the profile:

- XMPP (the `xmpp` app, ejabberd) on ports 5222, 5223 and 5269.
- Kanidm (the `accounts` app): its own TLS behind the proxy, and LDAPS on the stack network
  when `accounts.ldap` is on. People reach Kanidm through the proxy.
- Portainer's own port, `127.0.0.1:9443` on the machine.
- The starter's page (`kiwi-server serve --https`), which runs before the network exists.

The default CA key (`tls.ca_key: rsa4096`) signs certificates with RSA and PKCS#1 v1.5. TR-02102-2 lists that
for TLS certificates only until 2025. Other key types are `ecdsa-p384`, `ecdsa-p256` and `ed25519`.

## Documents for audits

An audit asks for documents that describe the network: how data is protected (the technical
and organisational measures of GDPR Art. 32), which personal data is processed where (the
record of processing activities of Art. 30), which algorithms are used, and how the backups
work. kiwi-server writes drafts of them from the fleet file, in German or in English:

| Document | What it holds |
|---|---|
| Technical and organisational measures | The encryption of each machine's disk and of what travels between machines; access control (VPN groups, accounts, the control page, SSH); backups, offsite copies, warm standbys; restore; updates and their maintenance windows; the logs. Blanks for the organisational part. |
| Record of processing activities | One activity per app with personal data (Nextcloud, Paperless, Immich, the accounts, XMPP, the VPN, the control page and others): the data, the people concerned, the machine and site, how long it is kept where a setting says so. The hosting provider from `vps.provider`, the exit provider, the DNS resolver and the place of the offsite copy. |
| Crypto concept | The algorithms in use, each with a note on BSI TR-02102. |
| Backup concept | What each machine backs up, when, to which machines, for how long (`keep_daily`, `keep_weekly`, `keep_monthly`), the offsite copy, and how each kind of loss is restored with the control page's buttons. |
| Verfahrensdokumentation | An outline after GoBD Rz. 151 ff. for the apps where tax-relevant documents commonly are (Paperless, Nextcloud). |
| Machines and apps | Every machine with its kind, operating system, site and whether its disk is encrypted, and the apps of each. |
| CyberRisikoCheck | A sheet for the conversation after DIN SPEC 27076 ([For companies](companies.md)): the twelve points the network answers, the fifteen a person has to. |

Open **Network settings → Documents for audits**. On the control page choose the language and press **Download…**.
In Kiwi Server press **Save the documents…**. Both give one zip file. From a terminal, run

```bash
kiwi-server compliance ~/kiwi/fleet.yaml --lang en --out ~/audit-documents
kiwi-server compliance ~/kiwi/fleet.yaml --lang de --zip ~/pruefunterlagen.zip
```

- **They are drafts.** Every file says so. Your data protection officer, tax advisor or
  security officer checks them and fills in what the network cannot know: who is
  responsible, the purpose and legal basis of each activity, contracts, rooms and people.
  Each blank is marked `_[to be filled in]_` (in German `_[auszufüllen]_`). Nothing in them is
  legal advice.
- **They are written from the fleet file.** A machine whose settings changed and that was not
  applied since is described as the file says. Writing them opens no connection and changes
  nothing: no machine, hosting provider or VPN provider is asked, a Riseup certificate is not
  renewed, and a module source that this controller has not fetched yet stops them.
- **Check the drafts before sharing them.** Kiwi blocks documents containing an IP address or a secret
  it finds in the network settings or secret store. The check skips secret values shorter than eight characters.
- **They leave no machine out.** A machine whose apps cannot be worked out from its
  settings stops them, with the reason, so that no document says it holds nothing.
- **Check the gaps for your network.** Compare the drafts with [how long logs are kept](#how-long-logs-are-kept).
  The backup concept lists machines without a restore test. If you choose backups during first-run
  setup, you get `restore_test: weekly`. Each machine restores and checks one app a week in a separate folder.
  Without that setting the backup app uses `restore_test: "off"`. A backup alone does not give you
  an archive that cannot be changed.

## Vulnerabilities, fixes and the SBOM

This section is about kiwi-server itself: how to report a security problem in it,
which versions get fixes, and what each release tells you about its components.

### Report a vulnerability

Report it privately, never in a public issue. The
[security policy](https://github.com/derlocke-ng/kiwi-server/blob/main/SECURITY.md)
says how, and how fast you get an answer.

### Which versions get security fixes

Only the newest release. A fix comes as a new release, so update to it. The
control image of the newest release is built anew every Saturday, so it also
has the newest security fixes of its Fedora packages. It is pushed under the
release's own name, for example
`ghcr.io/derlocke-ng/kiwi-server-control:2.415.0`, and under
`ghcr.io/derlocke-ng/kiwi-server-control:2`; the two names are always the same
image. A control node's unit names the release, and the control node's machine
takes the image built anew with its weekly image update.

So the name of a release's image stands for the release's source code, which
never changes under that name. The image itself changes: while a release is
the newest one, its image is replaced every Saturday by one with the same code
on newer Fedora packages, and its digest (the checksum that names one exact
image) is another one then. The image of an older release is not built again.
If you need one exact build, name the image by its digest
(`…/kiwi-server-control@sha256:…`); an update never changes such an image.

### The SBOM of a release

An SBOM (software bill of materials) lists every component a piece of software
is made of, with its version. You need it to see whether a newly published
vulnerability affects you. Each release has two SBOMs attached, as CycloneDX
JSON files that Syft makes:

| File | What it lists |
|---|---|
| `kiwi-server-<version>.cdx.json` | the source tree at the release tag, with the kiwi-modules, kiwi-stack and kiwi-template releases it carries |
| `kiwi-server-control-<version>.cdx.json` | the control image of that version: its Fedora packages and Python packages |

They are made by the workflow `.github/workflows/sbom.yml`, after the release's
control image is pushed. The file of the control image follows the week's
build: after every Saturday's build of the newest release's image, the workflow
makes it anew and replaces the one on the release. So it lists what the image
under the release's name holds now, not what it held when the release came
out. The file of the source tree never changes.

### Scans of the control image

Trivy, a vulnerability scanner, checks the control image for known
vulnerabilities once a week and after each release. It only reports: a finding
does not stop a release. The findings with a medium, high or critical severity
are in the repository's **Security** tab, under code scanning. The run's
summary lists the high and critical ones. The workflow is
`.github/workflows/image-scan.yml`.
