# Security

## Mind

- **The ISOs wipe the disk they are told to**, on boot, without a question.
  Label them. `disk:` is required for `build` for that reason.
- **The output holds secrets**: password hashes, WireGuard keys, TLS keys, the
  LUKS passphrase. Files are written 0600 and `output/` is in `.gitignore`;
  treat the ISOs the same way.
- **A role script runs as root** and does what the role says. Read
  `kiwi-server script fleet.yaml <host> --offline` before trusting a role you
  did not write, the same way you would read an installer.

## The secret store

The store keeps `secrets/` encrypted when you are not using it.

- `kiwi-server secrets init fleet.yaml` turns it into `secrets.age`, puts one
  key in the GNOME Keyring and shows you a recovery key once: save that one
  somewhere safe.
- `secrets unlock` opens it into memory (`--identity FILE` for the recovery
  key); `secrets lock` closes it.
- A command run while it is locked refuses and says so.
- It needs `age` (`brew install age`); `age` and `tar` alone can open it by
  hand.
- A store's keys are classic (X25519), as age has always made them. Combined
  keys are an option when the store is made (the first run's advanced
  settings, or `secrets init --combined-keys`): each way to open it is then
  one key of ML-KEM-768 and X25519 together, so the store stays protected as
  long as one of the two algorithms is not broken. Every computer that opens
  such a store needs age 1.3 or later.
- A store keeps its kind: a key added later is of the same kind, because age
  encrypts for one kind at a time.
- A computer whose own age is older than 1.3 (Ubuntu 26.04 ships 1.2.1) still
  works with a store of combined keys: kiwi-server then runs age from its
  toolchain image, or from the control node's image, if podman or docker has
  one of them. That container has no network and keeps no log, and the keys
  pass only through its input and output. Without either image it says so:
  `kiwi-server toolchain build` makes the toolchain image (in the app: Help,
  the check for the build tools).
- Before you make a store of combined keys, update every computer and the
  control node's image: an older kiwi-server makes classic keys and cannot
  add them to it.
- A store with classic keys can be moved to combined keys if you want that.
  It is your choice per network, and nothing asks you to. See
  [Move a store to combined keys](#move-a-store-to-combined-keys).
- While it is open, anything running as you can read it.

### Move a store to combined keys

A store made with classic keys stays classic and keeps working. If you want
its keys combined (classic X25519 together with post-quantum ML-KEM-768), you
can move it once:

- on the control page: **Controllers**, then **Move to combined keys…**
- in the app: **Locking**, then **Move to combined keys…**
- in a terminal:

  ```bash
  kiwi-server secrets move-pq fleet.yaml
  ```

What happens:

- You get a new recovery key, shown before anything changes. The move starts
  only after you have typed its last 8 characters back. The old recovery key
  then opens only the copies made before the move.
- The key that signs the network's copies comes from the new recovery key, so
  it changes too.
- The computer you move it from keeps its way in, with a new combined key in
  its keyring (and the same extra password, if its key has one). A computer
  that keeps its key in a file (`--identity FILE`) gets the new key in that
  file. The new key is added, and the line with the old key stays, because the
  file may serve other tools too; remove that line by hand once nothing else
  needs it. A link to the file stays a link. The control node keeps its password; the password makes a new combined
  key with a new salt.
- Every other computer can no longer open the store. Each one joins again
  with an invite and gets a combined key then. The Kiwi app on a phone makes
  classic keys only and cannot join a store with combined keys yet.
- Everything is made and checked before a file is replaced. If something fails
  on the way, the old files are put back and nothing has changed. A move cut
  off by a crash or a power cut is finished the next time the store opens if
  its files were already being replaced, and undone otherwise. The file
  `secrets.move.json` says how far it got; it holds no secret.
- Locking the store (by hand, after a while unused, or with the screen) waits
  until the move has ended.
- The store as it was stays beside the new one (`secrets.age.classic` and the
  other files that end in `.classic`) until you delete it. It opens with the
  old keys.

Where the move runs depends on how the computer keeps in step with the others:

- **Joined to a control node** (with an invite): the control node does the
  move. Your computer sends its new public key, the control password and the
  public half of the new recovery key. The recovery key itself never leaves
  your computer. The store as it was stays on the control node. You delete it
  there with **Delete it** on Controllers, or from the app: **Locking**,
  **Delete the store from before the move…**.
- **A synced folder, or the control node over SSH**: the move runs on your
  computer. It first takes what is newer in the folder or on the control node.
  If that fails, nothing changes. As its last step it sends the new store
  there. The control node then locks, and opens again when you log in on its
  page with the same password. Until the folder or the control node has the
  new store, your computer keeps its key of before as well, and opens their
  copy with it; if sending fails, it says so, and the next sync sends it. The store as it was stays on your
  computer: **Locking**, **Delete the store from before the move…**, or
  `kiwi-server secrets move-pq fleet.yaml --delete-old`.

If the control node does not answer whether it moved the keys (a timeout, or
an error on its side), your computer keeps its old key and its new one, and
asks the control node again until it says. Keep the new recovery key until
then. The next sync asks by itself; if this computer's key has a password of
its own, the next unlock asks, because only then is the new key at hand. In
the app, **Locking** also shows **Ask the control node again**; in a terminal,
run `kiwi-server secrets move-pq fleet.yaml` again. Only your computer can ask about its move, with its own
key. The control node does not start a move while a task runs there: after 15
seconds it says it is busy, and nothing changes. If anything fails on the
control node after the move happened, the move still counts as done.

The move needs age 1.3 or later, on this computer or in one of the container
images described above. Without one it refuses and changes nothing.

### It locks by itself

So that a computer left unlocked gives away as little as possible:

- **After a while unused**: 30 minutes after your last command or action in
  the app (the app's own looks do not count).
- **With the screen**: when your screen locks, every open store locks too,
  what changed in it saved first. Nothing opens again by itself.
- **With a password, if you want one**: the keyring opens with your login,
  so anyone at your unlocked session could open the store. With a password
  this computer's key opens it only together with that password, asked once
  per unlock (the app asks too).

```bash
kiwi-server secrets autolock ~/kiwi/fleet.yaml --idle 15m      # or 1h, 8h, 0 for never
kiwi-server secrets autolock ~/kiwi/fleet.yaml --screen off
kiwi-server secrets password ~/kiwi/fleet.yaml                 # set or change; --off removes it
```

In the app: the menu, **Locking…** (the same three). The first two are this
computer's choice for every network on it. A
forgotten password: the recovery key still opens the store, or remove this
computer and join again. None of it helps against something already running
as you when you unlock next.

### The same fleet on another computer

1. Copy or sync the fleet folder (`fleet.yaml`, `secrets.age`,
   `secrets.recipients`; `output/` is made again).
2. Run `kiwi-server secrets join fleet.yaml laptop` there.
3. Run the line it prints on a computer that can open the store. That one
   encrypts the store for both.
4. With the new `secrets.age` back on the laptop, `secrets unlock` works there
   too.

`secrets remove fleet.yaml laptop` takes a computer out again. A copy it kept
still opens with its key: treat a lost computer's secrets as known. A
computer never saves over a `secrets.age` another one saved since it opened
it; it says so and keeps its changes in memory until you take the other copy.

## Generated passwords and the seed

- **Service passwords you leave out are generated** from `secrets/seed`, the
  same at every render, so the fleet file need not hold them.
  `kiwi-server secrets show fleet.yaml <host> [setting]` prints one.
  `kiwi-server logins fleet.yaml [host]` lists the ones a person types, with
  the address and the user name: see
  [Sign in to a service](machines.md#sign-in-to-a-service).
  `validate` warns about those still written in the file, and
  `kiwi-server secrets keep fleet.yaml` moves them into the secret store,
  unchanged (see [Fleet file](fleet.md)).
- Taking one out on a running machine changes that password; Nextcloud's and
  Portainer's are only read at their first start.
- The seed is made on first use and backed up with the fleet. A machine
  refuses an apply with a different seed: its databases keep the passwords
  they were created with.

## Encrypted disks

**No password or key goes to a machine whose disk is not encrypted.** A machine's passwords
and keys rest in files on its disk; on an encrypted disk nobody reads them while the machine
is off, on a plain one whoever takes the disk does. So before `apply` sends a machine its
role script, it asks the machine what its disk is, and a plain disk is refused. The same holds
when a running machine is taken over, and for install media that carry the whole role
(`--offline`): there kiwi-server goes by how the machine is written. A bare machine gets
no password or key, so its disk is not asked about.

A plain disk can be accepted for one machine, by a person: leave out its warning *The disk
is not encrypted* (its setting `quiet: [disk-plain]`; on the page and in the app where the
warning is shown, or the tick in *Add a machine*). The machine then gets its passwords and
keys as before, and its page keeps the note.

A Debian machine at home is always written with an encrypted disk (`debian.encrypt`), as the
master is. **Encrypted Debian disks** install with a one-time key. Type the one in
`secrets/luks/<host>.once` at the first boot, and the first `apply` replaces
it before anything secret reaches the machine. From then on the disk asks for
`secrets/luks/<host>.key`; losing that file locks the disk, so keep the fleet
backed up. A master also gets a new volume key at that apply, which takes
some minutes (`debian.reencrypt`).

Encrypting a CoreOS root takes about 4 GiB of memory at the first boot: on
less, use `target: debian`.

**The starter stick** encrypts too, before there is any ring: the machine's
TPM 2.0 opens the disk until the network takes it in. Then `apply` adds the key
for the console, binds the network's rings (or leaves the LUKS password alone,
when there is no ring yet) and removes the TPM: from then on the TPM opens
nothing. A machine without a TPM is installed plain only after PLAIN at its
screen. A disk that opens only with its key (no ring) means the machine no
longer restarts by itself for updates: they are fetched and start with the
next restart, which someone does, with the key at the screen. A disk that is not encrypted is a warning on the control page's
overview ("Needs a look"), on the machine's page and in `status`.

**kiwi-server's own media** do the same for CoreOS and uCore machines: rings
when they answer at build time, else the TPM until the first apply. The first
run picks the rings: the first machine at home with a fixed address serves the
ring `home`, the others open with it at boot by themselves; that first machine
opens with its LUKS password (a ring cannot open the machine it runs on).
After a power cut someone types that one key; the rest follow. A machine added
later with a fixed address binds `home` too. `encryption: false` on a machine
keeps it plain, by choice.

**The master** is encrypted as well (Debian): its first start waits for the
one-time key of its media, which `kiwi-server next` gives it over SSH in its
initramfs. After a restart the control node gives it its key the same way, by
itself.

**A Debian machine at home** is written the same way (`debian.encrypt` and SSH
in its initramfs): `kiwi-server next` gives it the one-time key at its first
start. With a fixed address its first apply binds the ring at home; without
one it opens with its key, as the first machine at home does.

**A master holds no key to the home** unless you ask for one. A master is
usually a rented server. The first run can give it a ring (`away`) that opens
the first machine at home after a power cut, answering only to the home's own
address: with `master_ring: true` in the answers (`kiwi-server init --answers`).
The questions do not offer it. Until 2.332.0 every new network with a machine
at home got that ring.

### Unlocking at boot

A disk can open itself at boot. The `tang` module on one node serves a
*ring*, and another machine's `unlock:` block binds its disk to it:

```yaml
    papaya: { node: { modules: [vpn-client, tang] } }          # serves the ring infra on port 7500
    lychee: { debian: { encrypt: true }, unlock: { rings: [infra], ssh: true } }
```

- On a Debian machine `apply` does the binding. A CoreOS machine is bound by
  Ignition, so build its ISO with the ring running.
- Its key stays in another keyslot, in `secrets/luks/<host>.key`, so a ring
  that is gone costs a console and not the disk.
- A machine that cannot reach the ring at boot, such as a master on the
  internet, is bound through `via: { infra: "http://127.0.0.1:7500" }` and
  opened with `kiwi-server unlock <fleet> <host>`. That forwards the ring in
  over SSH in its initramfs (`--manual` hands over the key instead, on
  Debian).
- `kiwi-server status` says when a machine is waiting like this, which it
  knows by the host key its initramfs shows.
- A reinstalled machine shows a new host key there: `unlock --manual` gives it
  the one-time key of its new ISO and nothing else, and no ring goes to it
  before its first apply.
- **New keys for a ring**: `kiwi-server rotate fleet.yaml ring house`. The
  ring makes new keys and keeps the old ones hidden, every disk it opens is
  bound again to the new ones, and the old keys go only when the last machine
  has changed. A machine that is off meanwhile opens with the old keys; the
  same command again takes it (`--waive NAME` leaves out one that is gone for
  good). A control node that the ring opens binds its key again with the next
  login on its page. `kiwi-server rotate fleet.yaml` lists each ring and when
  its keys were last replaced.
- **The leash** (`unlock: { leash: 10 }`, or `true` for ten minutes): a
  machine that saw the rings of its own site since it started, and then has not
  reached them for that long, restarts into its locked state. A box carried off
  while running locks itself on the way. Opened by hand without its rings, it
  never saw them and stays up. It needs a ring on its own LAN; a ring on the
  master far away does not count. A house without its network for that long
  restarts its leashed machines too, so it is for the ones that hold something
  worth it.
- The login key for all this, `secrets/unlock_ed25519`, opens no running
  machine and can only run the unlock; on CoreOS `unlock.ssh_from` also says
  where from.
- A machine at another site, which reaches no ring at boot on its own LAN, asks
  its master instead, and kiwi-server sets that up by itself (since 2.236.0): the
  master gets `vpn-server.unlock_relay` for the ring (a port fixed by the ring's
  name, 7600 to 7799, passed on over the mesh to the ring's machine), and the
  machine `unlock.via` to the master's public address on that port. The master
  only passes the port on; it keeps no key. Apply the master once after such a
  machine joins, so that it relays. Written by hand, `unlock.via` stays as it is. A ring on the master itself
  (`tang` on the master) is possible, but puts the ring's keys on a rented server.
- **Openers** (since 2.248.0): a master at a hoster, which reaches its rings only
  through a tunnel into its boot system (`unlock.via` to `127.0.0.1`), is opened
  not only by the control node: each ring's own machine opens the way for its own
  ring, once a minute it looks whether the master waits. Its key there allows
  nothing but offering that port: no shell, no password prompt. Only a machine
  whose own disk is encrypted is an opener, since that key lies on its disk.
  `unlock.openers` names them, if not all should be; `kiwi-server unlock <fleet>`
  shows who opens whom. Apply the master first, then the openers.
- A ring taken out of a machine's `unlock.rings` comes off its disk with the next
  apply too, once its key on record is checked to open that disk (since 2.234.0;
  before, the binding stayed and the disk still opened by the ring).
- **Auto-unlock on and off for one machine**: give it a ring of its own (`unlock.switch: RING`,
  a ring of the tang module on another machine). Its disk is then unlocked by its rings **and**
  its own ring. The switch on the control page's and the app's Disk unlock, or `kiwi-server
  ring FLEET RING off|on`, stops or starts that ring at once, also while the machine is off;
  `tang.stopped` keeps it so across restarts and applies. **For N minutes** (`ring … window`,
  `unlock.window`, 5 by default) runs it that long: a machine waiting at boot unlocks within
  seconds, and the ring stops again by itself (drilled on quince, 23 Nov 2026: waited 4 minutes,
  unlocked 21 s after the window opened). A stopped ring answers nobody, so this also holds for a
  machine that is off or stolen; a running one answers anyone who reaches it.
- `unlock.opens: by-a-person` unbinds a machine's rings at its next apply instead (no ring of
  its own needed); the watchdog then leaves it waiting.
- A machine cannot serve its own ring. The ring named `operator` is served
  from the machine running kiwi-server while it is needed, for what no other
  machine can open.
- Back up the rings' keys: the `backup` module keeps them.

## How long logs are kept

Some logs name people: the addresses of devices and visitors, the names a device asked
for, who logged in to the control page. The data protection rules of the EU (the GDPR)
ask that such data is kept only as long as it is needed. The `privacy:` setting says how
many days the network keeps these logs. You find it on the page and in the app under
**Settings → Privacy**. In the fleet file it looks like this:

```yaml
defaults:
  privacy:
    logs_days: 7        # each machine: its journal, nginx's log files, fail2ban's banned addresses
    dns_days: 7         # Pi-hole's query log: which device asked for which name
    audit_days: 365     # the control page's audit log: who did what, and from which address
```

| Key | What is kept that many days | Not set |
|---|---|---|
| `logs_days` | The system journal of each machine. With podman the parts' output is in it too, nginx's requests among them; a machine with docker keeps that output in files limited by size, not by days. nginx's log files on a machine with public sites. What fail2ban remembers of the addresses it banned, and its own log. | The journal has no limit of its own; nginx keeps today's file and yesterday's; fail2ban remembers a day and keeps its log up to eight weeks. |
| `dns_days` | Pi-hole's query log, and its list of devices: address, MAC address and host name. Under 6 days, Pi-hole also stops writing its text log, neither the queries nor, when it is the DHCP server, the leases, because it keeps that file about six days by itself. | 91 days, Pi-hole's own default. |
| `audit_days` | The control node's audit log, which the page shows under *Activity*. Older lines are dropped when a new one is written, at most once an hour. | Kept for good. |

fail2ban keeps an address it banned longer than `logs_days` when its ban was long: its database
keeps an address for these days plus three times the address's last ban. An address that comes
back again and again therefore stays up to three times the longest ban (*Longest ban*, one week
unless set) plus these days. An address banned for good (a ban of `-1`) stays for good.

`logs_days` and `dns_days` can be set for one machine as well, in its own settings; a
machine's value replaces the network's. `audit_days` is for the whole network only. When you
take the days away again, the copies of the log files they kept are deleted, so nothing stays
longer than before: fail2ban's when it starts after the next apply, nginx's at its next daily
turn.

A network that `kiwi-server init` or the first run on the page makes gets 7, 7 and 365. A
network made before keeps every log as it was until you set these. The days reach a machine
with its next apply: the journal's limit with the role, the parts' limits with its parts.
The parts' limits need kiwi-modules with these settings (`dns.query_days`,
`reverse-proxy.logs_days`, `fail2ban.logs_days`); with an older one only the journal and the
audit log follow the setting.

This is one part of what the GDPR asks. Which retention fits your organisation, and what else
it needs, is for your data protection officer to decide.

## The agents' reports

Each machine's agent signs its report to the control node with a key of its own,
`derive(seed, machine, "agent", "key")`, kept on the machine in `/etc/kiwi-server/agent/key`
(root only, on its encrypted disk). The key can do one thing: say how that machine is. A
machine that was broken into can lie about itself and about nothing else. The report is the
output of the same script the control node runs over SSH for its look; it holds no password
and no key. It travels over HTTPS with the fleet's CA, on the VPN or the home network. The
agent takes no orders from the answer: it changes nothing on the machine.

## A standby's key

A machine that keeps another machine's part ready ([backups](backups.md#a-standby-for-a-part))
fetches its folders with a key of its own (`secrets/standby/<machine>_ed25519`, on the
standby in `/etc/kiwi-server/standby/key`). On the machine that runs the part the key is in
root's `authorized_keys` with a forced command and `restrict`: whatever the standby asks, the
sender (`/usr/local/sbin/kiwi-standby-send`) runs, and it accepts one request only: rsync
reading one of the folders kept ready. Not writing, not another folder, not a shell. For
root to sign in with such a key and no other way, that machine's sshd gets
`PermitRootLogin forced-commands-only`. The standby trusts the machine by its SSH host key,
which an apply puts on record.

A standby machine that was broken into can read the parts it keeps ready. It cannot change
them on the machine that runs them.

## SSH

- **The machines' SSH host keys** are kept in `secrets/known_hosts`. The first
  contact accepts a new machine's key; a changed key (a reinstall) is refused
  until you drop the old line (`ssh-keygen -R <host> -f secrets/known_hosts`).
- **SSH off port 22**: `admin: { ssh_port: 41022 }` moves sshd at the next
  apply without a lockout (both ports until the new one is proven).
- **fail2ban**: the `fail2ban` module (on every master, and by itself on a
  node whose sites strangers reach) bans an address after five failed logins
  in ten minutes, and drops an address opening more than 20 SSH connections a
  minute. Its rules follow what fail2ban itself, Debian, YunoHost and mailcow
  ship, so that using a service never gets anyone banned:
  - **A first ban is 10 minutes**; each time the same address comes back it
    grows, up to a week. Five bans in a day: out for a week, on every port.
  - **Never banned**: the mesh, the network's own machines (the master sees
    them at the VPN tunnels and tells its nodes), and, on machines at home, private addresses
    (`fail2ban: { ignore_home: false }` turns that last one off).
  - **SSH**: failed logins only (logins are by key), not every connection
    that closes early.
  - **At public sites** it reads each app's own log for wrong logins: Forgejo
    (ten tries), Vaultwarden, Nextcloud, Immich, Paperless (Jabber counts its own). It also bans
    scanners, an address refused forty times outside the apps' own paths, and
    a flood (600 refused requests in five minutes). A bad request alone (a
    400) is never a reason: real apps make them.
  - **On a node behind the master** the ban is nginx's (it closes the connection), since only nginx
    knows the visitor's address there.
  - `tests/drills/fail2ban.py` proves all of this from a stranger's address.
- **Rate limits**: a site that strangers reach (a public name, a hidden
  service) answers one address 20 times a second, with 80 at once; more gets
  "429 Too Many Requests". A page's own files (scripts, styles, pictures,
  fonts) are not counted, nor what sync clients and photo apps fetch in bulk
  (WebDAV, previews, thumbnails). A hidden service's visitors all look like one
  address, so there the limit is the site's, three times as high.
  `reverse-proxy: { rate_limit: 50 }` changes it, `0` switches it off. Sites of
  the VPN are not limited.
- **An SSH CA** (`kiwi-server sshca fleet.yaml init`, kept as
  `secrets/ssh_ca`): every apply then gives the machine a host certificate
  for its names and addresses, so it is known at a new address without
  trusting the first key shown there, and its sshd takes user certificates.
  - `sshca fleet.yaml sign ~/.ssh/id_ed25519.pub --days 30` lets a key in on
    every machine for that long.
  - `sshca fleet.yaml trust` puts the CA in your `~/.ssh/known_hosts`.
  - On the control page: Computers, "Let a key in for a while" makes the CA
    and signs a pasted public key; the certificate is shown once, to save next
    to the key. In the app: SSH certificates… in the menu.
  - `admin.ssh_keys` keep working beside it; the unlock at boot keeps its own
    key.

## TLS

Every site of a machine goes through its reverse proxy (nginx). The proxy holds the
certificate and decides how browsers and apps may connect. The setting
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

The control page and the app show it among the reverse proxy's settings as *TLS profile*.

**Known gaps.** These TLS servers keep their own settings and do not follow the profile:

- Jabber (the `xmpp` module, ejabberd) on ports 5222, 5223 and 5269.
- Kanidm (the `accounts` module): its own TLS behind the proxy, and LDAPS on the stack network
  when `accounts.ldap` is on. People reach Kanidm through the proxy.
- Portainer's own port, `127.0.0.1:9443` on the machine.
- The starter's page (`kiwi-server serve --https`), which runs before the network exists.

The network's CA also signs its certificates with RSA and PKCS#1 v1.5. TR-02102-2 lists that
for certificates in TLS only until 2025.

## Documents for audits

An audit asks for documents that describe the network: how data is protected (the technical
and organisational measures of GDPR Art. 32), which personal data is processed where (the
record of processing of Art. 30), which algorithms are used, and how the backups work.
kiwi-server writes drafts of them from the fleet file, in German or in English:

| Document | What it holds |
|---|---|
| Technical and organisational measures | The encryption of each machine's disk and of what travels between machines; who reaches what (VPN groups, accounts, the control page, SSH); backups, copies at another place, standbys; restore; updates and their windows; the logs. Blanks for the organisational part. |
| Record of processing | One activity per part with personal data (Nextcloud, Paperless, Immich, the accounts, Jabber, the VPN, the control page and others): the data, the people concerned, the machine and site, how long it is kept where a setting says so. The hoster from `vps.provider`, the exit provider, the DNS resolver and the place of the offsite copy. |
| Crypto concept | The algorithms in use, each with a note on BSI TR-02102. |
| Backup concept | What each machine saves, when, to which machines, for how long (`keep_daily`, `keep_weekly`, `keep_monthly`), the copy at another place, and how each kind of loss is restored with the page's buttons. |
| Verfahrensdokumentation | An outline after GoBD Rz. 151 ff. for the parts where tax-relevant documents commonly are (Paperless, Nextcloud). |
| Machines and parts | Every machine with its kind, system, site and whether its disk is encrypted, and the parts of each. |

On the control page they are under *Settings for every machine*, *Documents for audits*:
choose the language, then *Download*. In the app they are in the same place, with *Save the
documents…*. Both give one zip file. From a terminal:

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
  nothing: no machine, hoster or VPN provider is asked, a Riseup certificate is not renewed,
  and a module source that this computer has not fetched yet stops them.
- **They hold no secret:** no password, key, token, e-mail address or IP address. Of a place
  at another provider they name the company or its domain only, since some services put a
  token in the host name. Before anything is written, each document is compared with every
  secret value of the network: the generated ones, what the secret store keeps, and the key
  material in its files. A document that would show one of them, or any IP address, is not
  written at all.
- **They leave no machine out.** A machine whose parts cannot be worked out from its
  settings stops them, with the reason, so that no document says it holds nothing.
- **They name the known gaps:** what kiwi-server does not do yet, such as a retention time
  for its logs, a test of a restore by itself, or an archive that cannot be changed.

## Vulnerabilities, fixes and the SBOM

This part is about kiwi-server itself: how to report a security problem in it,
which versions get fixes, and what each release tells you about its parts.

### Report a vulnerability

Report it privately, never in a public issue. The
[security policy](https://github.com/derlocke-ng/kiwi-server/blob/main/SECURITY.md)
says how, and how fast you get an answer.

### Which versions get security fixes

Only the newest release. A fix comes as a new release, so update to it. The
control image `ghcr.io/derlocke-ng/kiwi-server-control:2` is rebuilt with every
change to kiwi-server's code on `main`, so it has the newest fixes of
kiwi-server.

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
control image is pushed.

### Scans of the control image

Trivy, a vulnerability scanner, checks the control image for known
vulnerabilities once a week and after each release. It only reports: a finding
does not stop a release. The findings with a medium, high or critical severity
are in the repository's **Security** tab, under code scanning. The run's
summary lists the high and critical ones. The workflow is
`.github/workflows/image-scan.yml`.
