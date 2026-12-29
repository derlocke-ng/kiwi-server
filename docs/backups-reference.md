# Backups in detail

Everything, with the commands and settings. The short page for everyday use: [Backups](backups.md).

In Kiwi Server and on the control page, open **Backups**. Choose **Back up now** at *Network backup*
to save a copy on the machines, or **Back up…** at *Backup to file* to save it yourself.
In Kiwi Server, choose **Restore…** at *Restore network* or **☰ → Restore network…** to bring it back.

Two things need a backup: the network data on your controller (the computer
you manage the network from), and each machine's own data. What to do when
something is lost, and a report that says whether your backups would restore
it: [Recovery](recovery.md).

## The network data

The network data is the one thing the nodes cannot rebuild: the fleet file,
`secrets/`, the CA, in one directory on your controller. A backup of it is
called a network backup.

```bash
kiwi-server backup ~/kiwi/fleet.yaml --local /run/media/you/stick
```

This writes one file, `fleet-<name>-<time>.tar`, into that directory. Name
machines and the network backup goes to them, into
`/var/lib/kiwi-server/backups`, where the newest ten are kept (`backup.keep`):

```bash
kiwi-server backup ~/kiwi/fleet.yaml sorbet papaya
```

With this in the fleet file's `defaults`, every successful render or build
sends a network backup to those machines:

```yaml
backup: { hosts: [sorbet, papaya] }
```

**Back up now** saves the file on every machine that is set up, or only on the machines in `backup.hosts` if you set it.

**The newest one is on the boot partition too.** A machine's own disk is
encrypted, and the network backups on it open only once the disk does. So each
machine that gets a network backup, a rented master too, also keeps the newest
one in `/boot/kiwi-network-backup/` (`20261226T030000Z.age`), where the boot
partition is not encrypted. It is the same file an offsite host gets: whole,
encrypted with `age` for the secret store's keys. The recovery key and the controller keys in use at the time can each decrypt it.
If the secret store included an emergency key, two of its three parts can recover that key.
The boot partition holds none of these keys. It keeps only the newest backup, up to 4 MB. A new copy is written before the old one is removed. None where
`/boot` is no partition of its own, and none where the system would have too
little room left for its next update: 64 MB beside its largest file there on
Debian, 16 MB on Fedora CoreOS, whose updates make room by dropping the older
deployment. A read-only `/boot`, as on Fedora CoreOS, stays read-only: it is
written in a mount namespace of its own, where only that mount's flag is lifted.
A `/boot` mounted `ro` (fstab's `ro` on Debian or Armbian) is read-only in its
file system too. For the moment of the write that file system is made writable,
as before, for every mount of it that has no read-only flag of its own; `/boot`
keeps its own. It is read-only again afterwards, also when the copy does not fit
or the write fails or is stopped; one stopped outright is put back by the next
backup or a restart. Where it cannot be made read-only again (a file open for
writing there), the backup's output says so. A file system read-only after an
error is not written. What does not work there is a warning in the
backup's output, never a failed backup. A machine that leaves the network keeps
its last one, encrypted, but as old as that day: `remove` names it. *Remove and
erase* deletes it before the disks lose their keys.

### What a network backup holds

A network made by `kiwi-server init`, Kiwi Server or the control page keeps its
secrets in the secret store, `secrets.age` ([Security](security.md)). Its
network backup is a plain tar of these files:

| File | What it is |
|---|---|
| `MANIFEST.json` | the kind of network backup, when and by which version it was made, and the sha256 of every file |
| `secrets.age` | the secret store as it rests in the network data on the controller |
| `secrets.recipients` | the public keys the secret store is encrypted for |
| `fleet.yaml.age` | the fleet file |
| `federation.yaml.age` | the linked networks, when there are any |
| `<path>.age` | each file that `backup.extra` names. One that does not exist is reported when the backup is made and under **Recovery plan**, and listed as `without` in the manifest. So is what is not a file: a link that leads nowhere or to a folder, a socket. The control node's own keys to its secret store (`control/open.json`, `control/auto.key`) never go along either |

Every `.age` file is encrypted with `age` for the secret store's keys. So the
recovery key opens a network backup, as it opens the secret store. No backup
passphrase is set or asked for.

A network backup and the recovery key are the whole network. Keep a network
backup somewhere else than on your machines, and keep the recovery key apart
from it.

`tar` and `age` open a network backup without kiwi-server. `recovery.key` is a file
that holds the recovery key:

```bash
tar xf fleet-fleet-20261114T101500Z.tar
```

```bash
age -d -i recovery.key fleet.yaml.age
```

**A network backup is signed.** `MANIFEST.json` finds a damaged one, and its
signature a forged one: write access to the file on a machine would be enough to
put another network in its place, encrypted for the same public keys, and your
recovery key would open it. The signature's key comes from the recovery key, so
`restore` checks it with the recovery key you give, and refuses a network
backup that is not your network's. A network made before 2.170.0 signs its
network backups once you give its recovery key one time:

```bash
kiwi-server secrets copy-key ~/kiwi/fleet.yaml --identity recovery.key
```

An older network backup of yours has no signature; `restore … --unsigned`
opens it (anyone could make a network backup without one, so only for one you
know is yours). Kiwi Server says so when it meets one and has
*Open anyway*; the control node's first page has the tick
*Open it without a signature*. A network backup with a wrong signature is never
opened.

**The recovery key is lost, or someone saw it.** It was shown once, when the
secret store was made, and no command shows it again. While a controller still
opens the secret store, make a new one:

```bash
kiwi-server secrets recovery ~/kiwi/fleet.yaml
```

It shows the new recovery key once and asks you to type its last 8
characters: only then does it replace the old one (anything else, and nothing
changes). With `--out
FILE` the recovery key goes into a new file only you can read, never onto the
screen. Network backups are signed with it from then on; the old recovery key
still opens the network backups made before, and nothing after.

On a controller of a network with a control node it also asks for the network password, and
the control node puts the new key in place. It gets the key's public half, never the recovery
key itself.

### Restore a network backup

On your controller, from a file:

```bash
kiwi-server restore fleet-fleet-20261114T101500Z.tar --into ~/kiwi
```

Or from a machine that keeps network backups, over plain SSH, before there is
any VPN:

```bash
kiwi-server restore --ssh core@192.168.1.5 --into ~/kiwi
```

Without an SSH key, use the recovery key, together with the network password where the network has one, to fetch the newest copy from a machine that keeps one.

```bash
kiwi-server restore --fetch 192.168.1.5 --into ~/kiwi
```

Or from a backup server's offsite copy, when every machine is gone: its
address (the backup server's Offsite URL), its user name, and the recovery key:

```bash
kiwi-server restore --offsite https://sd2dav.1und1.de/kiwi --offsite-user me@example.org --into ~/kiwi
```

It asks for the offsite host's password (or `KIWI_OFFSITE_PASSWORD`). For an
`sftp://` address it first shows the SFTP server's host key fingerprint and
asks whether it is the one its provider shows; `--offsite-host-key SHA256:…`
gives it without asking. The password goes to that server only, and the
restored network keeps that host key (`offsite_host_key`). `--offsite-ca FILE`
takes the CA certificate of a WebDAV server with a CA of its own. Kiwi Server's
**Restore network** has *Offsite copy*, and so has the control node's first page
(*From offsite copy…*).

The command asks for the recovery key. `--recovery-file FILE` or the
variable `KIWI_RECOVERY_KEY` give it without a prompt. `--list` shows what
the machine (or the offsite host) keeps, and `--name` picks one.

- A recovery key that does not open the network backup writes nothing.
- `--into` has to be a directory without a network in it.
- Afterwards the directory holds the secret store as it was and the fleet file
  as a plain file. The secret store is open.
- The controller gets a controller key of its own for the secret store, in its
  keyring, so the next `secrets open` needs no recovery key. Where no keyring
  takes a key the command says so, and opening the secret store asks for the
  recovery key.

- A network backup from before the control page got another name brings the former name back. A desktop that moved to
  the new one asks at the former one when the new one is silent, every ten minutes, and stays with it. To keep the new
  name, set it again (`control_hostname`).

Then look at what was restored:

```bash
kiwi-server list ~/kiwi/fleet.yaml
```

The controller that was lost still has a controller key that opens the secret
store, and so does everyone who was removed since the network backup was made.
The restore says the network backup's date and names them all;
`kiwi-server secrets status` names them again, and `kiwi-server secrets remove`
takes one out.

After [restoring on a new control node](control-reference.md#restore-a-network-from-a-network-backup), check the machines and controllers
and press **Publish network** before sending changes to the machines. If **Controller roles** is on and the backup had no assignments,
use the control page to assign people under **Controllers** before those controllers can connect.

For a network with a secret store, Kiwi Server's dialogs ask for no backup passphrase
when a network backup is saved, and the field takes the recovery key when a network
backup is restored.

### A network without a secret store

A network whose `secrets/` is a plain directory gets a network backup of the
older kind, `fleet-<name>-<time>.tar.enc`: openssl AES-256 with a key derived
from a backup passphrase. The backup passphrase comes from `backup.passphrase_file`, from the
variable `KIWI_BACKUP_PASS`, from `--backup-passphrase-file` or from a prompt.
Without one of the first two, a render or build warns and sends nothing.

`kiwi-server restore` opens both kinds and tells them apart automatically. So does
the first page of a new control node: it makes a secret store from the network
backup's `secrets/` and shows the new recovery key once
([Restore a network from a network backup](control-reference.md#restore-a-network-from-a-network-backup)).
This opens the older kind without kiwi-server:

```bash
openssl enc -d -aes-256-cbc -md sha256 -pbkdf2 -iter 600000 -in FILE | tar xz
```

`kiwi-server secrets init` moves such a network to the secret store. Its next
network backup is of the kind above.

## A machine's data

Two apps do it. `backup-server` on a node with a big disk stores it (that
node is the backup server); `backup` on a machine (a backup client) sends it
there with restic, encrypted, every night and on `sudo kiwi-stack backup`:

```yaml
    lychee: { node: { modules: [mesh, reverse-proxy, backup-server],
                      backup-server: { clients: [papaya.home], data_dir: /mnt/backups } } }
    papaya: { node: { modules: [mesh, cloud, backup],
                      backup: { servers: [https://backup.lychee.home] } } }
```

With two backup servers each backs up to the other, and every other machine
to both: `servers: [https://backup.lychee.home, https://backup.papaya.home]`
gives each backup server a full repository of its own, and a restore takes the
freshest. So both have to answer: while one does not, a machine restores none of
the apps asked for from its own backups, as that server may hold the newer
backup. The restore after a rebuild tries again at the next run; one by hand
is started again once that server answers.

A rebuilt machine finds itself in the backups at its first apply and restores
every app automatically before it backs up again (restore after rebuild).
Set **Restore after rebuild** to **hold** (`backup.restore: hold`) to make it wait for `kiwi-stack restore` instead.

### How some apps are backed up

- A database is read with its app's containers paused, so its files are
  what they were at one moment.
- A game server is paused while its worlds are read, so a world is never
  copied half saved. Its players wait for those seconds. A game server that is
  idle is stopped and is read as it is.
- An app with a PostgreSQL database (Nextcloud, Immich, Paperless, Firefox
  Sync, BTCPay) is dumped with `pg_dumpall` too, right before each backup. The
  dump is `kiwi/backup/dumps/<part>/pg_dumpall.sql` in the stack folder,
  readable by root alone, and is kept with the database's files (see
  [A newer PostgreSQL](#a-newer-postgresql)). A dump that fails makes the
  run fail, and the app's files are stored all the same.
- Nextcloud's external storage directory (`nextcloud_mount`) is not in its
  backup. Back up what lies there in another way.
- The download client keeps the settings of Transmission and JDownloader,
  with their torrents and lists. The downloads themselves are kept only with
  `downloader: { backup_downloads: true }`, as they can be a lot of data.
  What is still being downloaded stays out.

### An offsite copy

For the 3-2-1 rule (three copies, two kinds of storage, one elsewhere), a
backup server can keep an offsite copy of everything it holds: a copy at
another place. `offsite_url` says where:

| Where | `offsite_url` | `offsite_user` |
|---|---|---|
| 1&1 SmartDrive (WebDAV) | `https://sd2dav.1und1.de/kiwi` | the e-mail address or customer number |
| A Nextcloud (WebDAV) | `https://HOST/remote.php/dav/files/USER/kiwi` | the Nextcloud user (with a second login factor: an app password as the password) |
| Any other WebDAV folder | `https://HOST/PATH` | the account there |
| A Hetzner Storage Box (SFTP) | `sftp://uNNNNN.your-storagebox.de:23/kiwi` | `uNNNNN` |
| Any SFTP account (an external server) | `sftp://HOST:PORT/FOLDER` | the account there |

An SFTP folder is in the account's home; without a folder the copy and its
network backups are in the home itself. The offsite server's SSH host key is
taken at the first offsite copy and kept in `offsite-known_hosts` beside the
repositories, as ssh does: a different host key later stops the offsite copy.
Delete that file only when the offsite server really changed its host key.
Set `offsite_host_key` (a `known_hosts` line, as the provider shows it) and
that key is the only one: nothing is taken at the first copy, and the copy
stops where the file is lost. A restore from the offsite host sets it.
No password in the address: it goes in `offsite_password`.

```yaml
hosts:
  lychee:
    node:
      backup-server:
        offsite_url: https://sd2dav.1und1.de/kiwi
        offsite_user: me@example.org
        offsite_password: ...          # kiwi-server secrets keep moves it into the store
```

Every night from `offsite_time` (05:30) until `offsite_until` (07:00) rclone brings the offsite copy up to date:
what is new goes there, what was pruned goes there too and is kept there for another
30 days, in `.gone`. Kiwi's clean-up notes each file it takes from this store, and only those go
there. When any other file of a machine's backups is missing here, or this store has less than half
of what the offsite copy has of a machine, nothing is deleted there and the copy counts as failed
until somebody looked: something may have been lost here. `kiwi/backup-offsite.sh fewer lime.home`
says that it was on purpose, also after a `restic forget` or `prune` by hand. Before anything leaves,
it is encrypted once more with a key from the network's seed, names included,
on top of each machine's own encryption: the offsite server sees files with
names it cannot read, not which machines they are of. `offsite_bwlimit` (the
bandwidth limit, say `5M`) keeps the home line usable meanwhile; `offsite_ca`
takes the CA certificate of a server with a certificate of its own.

**A window each night.** At `offsite_until` no new file starts, and the one under
way is finished: nothing at the offsite host is left half-written. What is left goes
on the next night, so a first offsite copy larger than one night is staged over
several. Each night takes the store as it was when the run began, in three steps, each
only after the one before ended whole: the data (restic's packs), then the indexes, then
the backups (snapshots). What a clean-up took here since the last complete copy (never a
repository's config or keys) then goes into `.gone` there. After a clean-up that was cut off, by a
power cut say, nothing goes there until the next one has gone through. A copy that stopped anywhere
holds only backups whose data is there: the offsite host alone restores each. A backup that ends while the copy runs
waits for the next night. The control node's prune and the copy do not meet: the prune
waits up to ten minutes for a copy under way and else leaves its turn to the next try,
and a copy waits up to twenty minutes for a prune and else leaves the night out, each
with a line and no failure. A prune by another hand while the copy runs keeps that
machine's last whole state there until the next night, and the run fails with a line. A run that
ended by the clock is no failure: the backup server's row on **Backups** says
*Copied 34.0 of 61.2 GiB · rest next night*. Where the last complete copy is older
than last night, the row says when (*Last complete: 3 days ago*); after 7 days without
one (a store that grows faster than its window) it turns to a warning and sends one
notification. An empty `offsite_until` copies until it is done. With the line at 40 Mbit/s, 50 GB take about three hours; with
`offsite_bwlimit` 2M a night of 90 minutes moves about 10 GB.

**How full the offsite host is.** A WebDAV server tells its quota, and the copy
counts it. `offsite_size` (say `50G`, in GB or TB as providers count them) is the most the copy may take there; set it
where the offsite host tells nothing (most SFTP accounts) or where the copy may
take only part of the account. Before each step the copy takes the smaller room of
the two, keeps a fiftieth of it free (half a GB at least), and stops before it is
full: no file is started that would not fit, and nothing is deleted to make room.
An offsite host that answers "full" on the way (WebDAV's 507) stops it too. The row
says *Offsite host: 41.0 of 50.0 GiB used*; at 90 % it turns to a warning and
sends one notification, and a copy that stopped for it is *Offsite host full: copy
stopped* and sends one. More space there, or a larger `offsite_size`, and the next
night goes on. When the offsite storage is full, a local prune frees no space there immediately.
Only after a complete upload do pruned files move to `.gone`, where they stay for 30 days.

**The network backups go there too.** Each network backup (`kiwi-server backup`,
the control node's daily one) also goes to every backup server with an offsite
copy, whatever `backup.hosts` says, into `/var/lib/kiwi-server/backups/offsite`.
One made only into a folder (`--local DIR`, no machines) and one saved with **Back up…** at *Backup to file* stay local.
The offsite copy is encrypted once more, whole, with `age` for the recovery key and the
controllers' keys, and named by its time only (`20261225T030000Z.age`): its list
of files names the network, its controllers and its version, and the offsite host
sees none of it. The backup server needs no secret for that. Each night the newest
three go to the folder `network` in the offsite folder first, before the store's
copy, outside its encryption, whose key is in them. After the copy each is compared
with the offsite host byte by byte. A name there is never written over: one that is not
equal is put aside there (`NAME.TIME.differs`) and sent again. Older ones there are
deleted only once all three that stay are equal there. Where the newest one did not
get there, the row says *Network backup not copied* and sends one notification: the
offsite host alone does not bring the network back then. So the offsite host's address, its login and the
recovery key alone bring the network back: two separate things, and one alone opens
nothing ([Restore a network backup](#restore-a-network-backup)). By hand:

```bash
age -d -i recovery.key 20261225T030000Z.age > fleet.tar
```

On the backup server, `kiwi/backup-offsite.sh list` shows what the offsite copy
holds and `kiwi/backup-offsite.sh restore lime.home DIR` restores one machine's
repository into a folder, as restic left it. The key comes from the seed, so a
network restored from its network backup can read the offsite copy.

When the backup server itself was lost: install it anew under its name and set it
up. While it has no repository yet, it asks its offsite copy once and gets back every
repository it holds; then the machine's own apps are restored from them. When the
offsite server does not answer, it is asked again every ten minutes. A backup server
that has a repository already is not asked. By hand, from your controller or the
control node:

```bash
kiwi-server backups ~/kiwi/fleet.yaml lychee --from-offsite             # every repository the copy holds
kiwi-server backups ~/kiwi/fleet.yaml lychee --from-offsite lime.home   # only lime's
```

A repository the backup server has already is left as it is. Each one comes
back into a hidden folder and takes its name only when it is whole. Then each
machine restores from the backup server as before.

The nightly copy never removes a repository from the offsite copy. While the offsite copy holds one the
backup server has not (a server installed anew, its repositories not back
yet), the nightly copy adds what is new and deletes nothing there, and its log
names them. A repository on the server that is another one than the copy's of
that name (a machine installed anew that began an empty one) is left out both
ways: the copy keeps its history, and `backup-offsite.sh restore NAME DIR`
fetches it. One removed on purpose: `kiwi/backup-offsite.sh forget NAME`.
Bring a lost site back in this order: the network, the backup server and its
repositories, then the other machines.

## Restoring

- `sudo kiwi-stack snapshots [vault]` lists what is stored.
- `sudo kiwi-stack restore vault cloud` puts the newest backup back,
  stopping only those apps.
- `restore --at "yesterday 18:00" vault` takes the newest from that time or
  before, for a mistake found late. The time is the machine's own unless it
  says otherwise, and the list shows UTC.
- A machine that was rebuilt never backs up its empty self over its old
  backups. It waits until every app that has a backup is back, also when some
  are restored by hand and when the backup server does not have them yet.
  `sudo kiwi-stack backup --new` backs it up without restoring
  instead, and its backups start anew.
- An app with a database and files gets both from the same run. A run that
  stored only one of them is passed over.
- When a restore breaks off, the app stays down: only a part of its data is there, and
  it is not backed up. Its machine's page and Overview say "vault stays down" with two buttons.
  **Restore again** takes its newest backup; an app that was moving here comes from the
  backups of the machine it came from. **Start anyway** starts it on what is there. From a
  terminal: `kiwi-server backups ~/kiwi/fleet.yaml papaya vault --restore`, or
  `--start-anyway` in its place.
- A folder that is gone or empty while its last backup has something in it is
  not stored: its disk is probably not there. The backup says so and fails for
  that app until the folder is back. When you emptied it on purpose, run
  `sudo kiwi/backup.sh emptied vault` once.
- A restore puts back only the folders the backup holds. A folder the
  app has had only since that backup was made, such as a shared folder
  you added later, is left as it is. A backup that holds none of the
  app's folders as they are now puts nothing back, and the restore says so.

The repository passwords derive from the seed, so with the seed the backups
can be restored.

A backup made before a rotation can restore old database and admin passwords. The machine uses the secrets from
the last apply to identify those passwords and tries to set the current ones.

- **An app that does not take them yet** runs with its data. Its machine's row says *older secrets*, and
  the next backup or start of the stack tries again.
- **An admin password that the network never had** stays, and the row says *unknown password*. Set the one
  shown in Kiwi Server in the app, then back it up: the backup checks it.
- **Until they are set**, the app takes the admin password of its backup. That is seconds as a rule, and up
  to 15 minutes for an app that starts slowly.

From your controller, `kiwi-server backups <fleet> <host>` lists what the
backup servers keep for a machine. Use `--now` to back it up, `APP... --restore [--time TIME]` to restore apps,
or `--new` to back up a rebuilt machine without restoring.

In Kiwi Server and on the control page, **Backups** and the machine's *Backups* tab have **Back up now** and **Restore…**.
For a rebuilt machine that is waiting, choose **Restore all** or **Back up without restoring**.

`--restore` without an app name restores every app the machine runs. It leaves out the backups of an app that moved to another
machine, and those of `vpn-server`, which is not restored from a backup, and
it names them.

A restore that failed is run again with *Retry* on its job. It restores what was
asked for: the same app, from the same backup. One to the newest backup takes the
newest from before you asked, not one made since. On the command line that is
`--before TIME`.

### Restore tests

A backup helps only if it can be restored. A machine can run an automated restore test
once a week. First-run setup and **Back up to** set **Restore test** to `weekly` for new backup clients.
If you add **Backup client (restic)** by hand, the default is `off`.

```yaml
    papaya: { node: { modules: [mesh, cloud, backup],
                      backup: { servers: [https://backup.lychee.home], restore_test: weekly } } }
```

Each test takes one app of the machine and restores the app's newest backup
into a scratch folder under `/var/tmp`. Then it checks what came back and
deletes the folder. The app's own data is not touched, and no app stops.
The test checks that:

- restic read every file of the backup back. restic checks each piece of data
  against its hash while it reads it.
- as many bytes came back as the backup holds.
- the backup holds at least one file.
- an app with a database has its dump (`pg_dumpall.sql`), and the dump is
  complete: its last lines say so.

The test does not start the database from the restored files.

The apps take turns: each week, the app tested longest ago goes first. An app
whose test fails is tested again the next day. If it fails a second time, the
test goes on with the other apps, and the failure stays in the report until
that app's next turn.

The machine's own work needs room on its disk. An app fits into `/var/tmp` when
a twentieth of the disk stays free after the restore, at least 1 GiB and at
most 10 GiB. An app that does not fit is read through and not written
(`restic dump`), with the same checks; only its database is written. When
even that does not fit, the app is not tested, and the report says so with a
question mark: that is no fault of the backup. A test that takes longer than 20
hours fails.

`kn-backup-test.timer` asks every day, two hours after the nightly backup,
whether a test is due. The first test runs only after the machine's first
backup of its own, so a rebuilt machine restores its data first. A test and a
backup or a restore never run at the same time:

- A test waits for a backup or a restore that is running, for six hours at
  most. Then it tries again the next day.
- A backup or a restore that starts while the timer's test runs stops the test.
  A test you started by hand is not stopped; the backup waits for its next try.
- A prune from your controller waits for a test, as it waits for a backup.

The scratch folder of a test that was stopped is deleted at once. One left
behind by a power cut is deleted at the start of the next test. When tests keep
giving way to backups, the report says so.

Each app's last result is a line in `kiwi/backup/restore-test` in the stack
folder: the time, the app, its backup and backup server, counts, and why it
failed. It never holds a file's name. The machine reports it when it is asked:

- The area **Recovery plan** ([Recovery](recovery.md)) has a line for each machine
  with backups: when it last tested a restore, and what the test found.
- An app whose last test failed is a Warning in the machine's state.

To test an app at once, run this in the stack folder on the machine. Without an
app it takes the one whose turn it is:

```bash
sudo kiwi/backup.sh restore-test cloud
```

This is the regular test of backups that GDPR Art. 32(1)(d) and the BSI's
IT-Grundschutz module CON.3 ask for.

### A newer PostgreSQL

A restore puts a database's own files back. Only the PostgreSQL major version
that wrote them can read them. When the app's container image has a newer one by
then, the database does not start, and its log says *database files are incompatible
with server*. The dump from the same backup restores the data. These steps
have not been tried on a real machine yet. For Nextcloud on a uCore node:

```bash
sudo systemctl stop nextcloud-aio-nextcloud nextcloud-aio-database
sudo podman volume rm nextcloud_aio_database        # the old files: the backups keep them
sudo systemctl start nextcloud-aio-database         # an empty database of the new version
sudo cat ~/docker/kiwi/backup/dumps/cloud/pg_dumpall.sql | sudo podman exec -i nextcloud-aio-database \
    sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -U "${POSTGRES_USER:-postgres}" -d postgres'
sudo kiwi-stack start
```

psql says that the user `nextcloud` exists and cannot be dropped. That is
expected, because the new database has it already. For another app, take its
database container, its database's volume or folder (the app's `backup:`
block names it), and its folder under `dumps`.

## Moving an app to another machine

```bash
kiwi-server move ~/kiwi/fleet.yaml git medlar lychee          # the plan, and what stands in the way
kiwi-server move ~/kiwi/fleet.yaml git medlar lychee --yes    # do it
```

An app (a module running on a machine) moves with its data, its secrets and its web
address:

1. It stops on the machine it leaves, and that machine makes one last backup. When a backup
   or a restore runs on one of the two machines, the move waits for it before anything stops,
   up to 15 minutes.
2. Its generated secrets are kept for the new machine (`secrets/pins.json`): a database
   password stays what the data was made with. A password you keep in the secret store
   yourself (`kiwi-server secrets keep <fleet>`, such as Vaultwarden's admin token) and the app's
   single sign-on with the network's accounts (`kiwi-server accounts <fleet> connect`) go with
   it too.
3. The fleet file: the app and its settings move to the new machine. It keeps its web address
   (`git.medlar.home` stays, and now leads to the new machine; with apps named for
   themselves ([App naming](network-reference.md#app-naming)) it is `git.home` before and after).
4. The new machine is applied and gets the app's data from the old machine's backups. The old
   machine's access to its repository goes over for that one run and is not kept there.
5. The old machine is applied, then every machine the change reaches (the ones that answer for
   names).
6. The new machine starts a backup: from then on the app is in the new machine's own
   repository. Its backups from before the move stay in the old machine's, and age out as if
   the app had stayed ([Pruning](#pruning)).

An app with a public name (`paste.example.org`: a name outside the network's domain, reached
from the Internet through the master) keeps answering after the move. The new machine's reverse
proxy is opened to the Internet as the old one's is (`reverse-proxy: public: true`); the old
one's is closed when the app was its last public name. Once the master passes the name on (TLS
passthrough), the new machine asks Let's Encrypt for the certificate: allow a minute or two. A machine that gets no
certificate for a public name asks again three times, ten minutes apart, then once a day.

The preview that the move shows first says what stands in the way: a machine without the
backup app (the data travels through the backups), a master and a node (they keep their apps'
data under different names), two machines with different stack folders, an app the target
cannot run.

The app's old data stays on the old machine's disk, unused, for 30 days. Then the control
node removes it there. That is the folders and volumes that the app's backup covers, and its
database dumps. The audit log says three days before when it goes. The control node removes a
folder only when none of the app's containers is left on that machine, no container uses the
folder, and the folder lies inside the machine's stack folder. A folder outside the stack folder
stays, and the audit log names it, so that you can delete it by hand. A machine that does not
answer is tried again later, first after an hour and then at most once a day. Moving the backup
server (the backup-server app) leaves its store behind, with the backups from before the move.
That store is removed in the same way. You set the number of days with `recovery.old_data_days`
in the defaults of the fleet file, or on the page under *Network settings*, *Runbook*, *Moved app
data*. With 0 the data stays. Without a control node nothing is removed, and you delete the data
by hand when the app runs well in its new place.

If the move stops half way, it says how to go on by hand; the step that restores the data is

```bash
kiwi-server backups ~/kiwi/fleet.yaml lychee git --restore --from-machine medlar
```

### From a lost machine

A move needs the machine it leaves, for step 1. When that machine is lost and an app of it is
needed before it is installed anew, `--gone` takes the app from that machine's newest backup:

```bash
kiwi-server move ~/kiwi/fleet.yaml git medlar lychee --gone          # the plan
kiwi-server move ~/kiwi/fleet.yaml git medlar lychee --gone --yes    # do it
```

On the control page and in Kiwi Server: the lost machine's page, **Backups**, *Move app*. While the
machine does not answer, *Use last backup* is on. The Recovery plan's case *Machine lost* leads there.

What came after that backup is lost: a person decides that. Steps 1 and 5 leave the lost
machine out. A move refuses `--gone` while the machine answers, or when its backups were only on
that machine, and refuses a plain move while it does not answer. Should the machine answer again, it still runs the app as before until it
is applied: apply it (`kiwi-server apply ~/kiwi/fleet.yaml medlar`), or install it
anew.

An app with a [warm standby](#warm-standby-for-an-app) can go to a third machine this way too. The warm standby then lets go of its
replica before the app starts there. If the warm standby is unreachable as well, the control node tells it as soon as it is back, before
it says anything to the old machine. Without a control node, apply the warm standby before the old machine is back.

## Warm standby for an app

A second machine can keep an app's data current and take the app over. This is
called a warm standby:

```yaml
hosts:
  quince:
    keep_ready:
      vault: medlar          # medlar keeps quince's vault ready
```

After an apply of both machines, medlar fetches the app's folders from quince every minute
(rsync over SSH). The app does not run on medlar, but it is made there: its container images
are pulled and its containers prepared with quince's settings and secrets, without a service,
port or timer of their own. `kiwi-stack ready list` on medlar shows them. Its data, the
replica, waits where the app looks for it.

```bash
kiwi-server warm-standby ~/kiwi/fleet.yaml               # which part is kept ready where, and how old each copy is
kiwi-server switchover ~/kiwi/fleet.yaml vault          # the plan
kiwi-server switchover ~/kiwi/fleet.yaml vault --yes    # medlar takes the app over
kiwi-server switchover ~/kiwi/fleet.yaml vault --gone   # quince does not answer: what starting it on medlar would lose
```

A switchover needs quince to answer: the app stops there and medlar fetches once more, so
nothing is lost. If that last fetch does not work, the app starts on quince again and
nothing is switched over. A switchover that is cut off begins again from its stop: given again, or
started by the control node as soon as quince reports. Then, within seconds:

1. the containers kept ready start on medlar (`kiwi-stack ready start`), and medlar's reverse
   proxy answers for the app's web address (its certificate carries that name already);
2. every machine that answers for names points the name at medlar: they serve the names of
   apps kept ready from a file of their own, which the switchover rewrites and Pi-hole reads
   at once.

The applies that follow make the app medlar's own. The app keeps its web address and its
secrets, as in a move. quince no longer runs the app; from then on quince keeps it ready (the
switchover writes `keep_ready: { vault: quince }` on medlar), so the two stay a pair and the
app can go back the same way. A machine that answers for names and was not applied since the
warm standby was set up learns the new address with its apply.

No switchover is automatic. When quince is Unreachable, a person decides.

### When its machine does not answer

*Start on medlar*, on quince's page, in Problems on Overview and in Kiwi Server, or
`kiwi-server switchover ~/kiwi/fleet.yaml vault --gone --yes`, starts the app on medlar with the
replica that is there. It says first how old the replica is and what is lost: everything written
on quince after the replica was made. The command also names quince's newest backup, to compare;
quince's page has it in the row below. A replica counts from the moment its copying began. When quince
went away while the app's files were copied, the replica still counts, and the row and the question say
from when those files are: they are newer than the database.

It is refused, with the reason and the way out, while

- quince answers in any way: over SSH, by its machine agent in the last three minutes, to
  medlar, to any other machine at its site, or to a master's VPN server in the last three
  minutes. A machine whose VPN alone is broken still runs the app for the people beside it;
- quince said that it reboots, and is not back yet;
- medlar has no whole replica, or a replica older than quince's newest backup. Then
  `kiwi-server move ... --gone` starts the app from that backup, and less is lost;
- medlar's clock was set back since its last copy, so nobody can say how old the replica is;
- quince would start the app again at its next boot: its containers run under Docker, it was
  not applied since it has the warm standby, or that apply could not change the app's services
  (the apply says so);
- quince is the control node too, and the network has a spare control node: take over there first.

**The app never starts on both.** After a reboot, an app with a warm standby waits on its own machine
until its warm standby or the control node says that it still runs there. That takes less than
a minute normally. Once the app was started on medlar, neither says so again: quince comes back
without it, gets its new role with the next apply, and becomes the warm standby. What it had
written after the replica is kept beside the app's folders as `<folder>.kept-<date>` for 14
days; quince's page says where.

- When neither can be asked (medlar and the control node are off too), the app waits, and
  quince's page and the login on quince say so. *Start anyway…*, or on the machine
  `sudo kiwi-standby start vault --anyway`, starts it. Do that only when it does not run on
  medlar: two versions of its data cannot be brought together again.
- **A machine that only lost its connection is a different case.** When nothing can reach quince,
  nobody can tell whether it is off or cut off, for example when the Internet line of its site
  is down. Then the app still runs there for the people beside it, until quince is reached
  again. Medlar tells it to stop every minute, until nothing of the app runs there. What was
  written there meanwhile is lost for the app on medlar, and kept beside its folders for 14 days.
  Switch quince off first if you can. When nothing else at its site answers, the plan says so.
- **Both machines know it themselves**, on their own disks: medlar that it has the app, quince that
  the app went to medlar. An older copy of the network, on another computer for example, still has the
  app on quince. Its apply is refused on both machines before it changes anything: *vault runs on
  medlar since ..., and this copy of the network does not know it*. The same holds after an ordinary
  switchover. If the newer copy is lost, `kiwi-server switchover ~/kiwi/fleet.yaml vault --gone --yes`
  brings the older one up to date.
- A start that a restart of the control node cuts off is tried again automatically, three times.
  After that its row on the page offers it again.
- An ordinary switchover that was cut off waits for quince, which has to stop the app first: a
  machine that does not answer is not one that has stopped. While it is unreachable, *Start on
  medlar* starts the app there all the same, with the questions above.
- When medlar goes away in the middle of it, nothing is started. Medlar may hold the app as its own
  by then, so quince does not start it either until medlar has its next apply. The control node
  does that when medlar answers again; without one, apply medlar. The same start can be given
  again as soon as medlar answers.
- An app changes machines once at a time: the same command given twice at once is refused the
  second time.
- A medlar without the backup app can start the app too, but nothing backs it up there and
  quince does not become its warm standby: the plan says so. What was written on quince after the
  replica then stays in the app's folders on quince.
- A permanently lost quince is installed anew under its name ([Recovery](recovery.md), "A
  machine is lost or was replaced"). Its other apps restore their data from its backups.

What to know:

- A folder a database lives in is read with the app's containers paused, so that the replica is of
  one moment (the same care the backup takes). The app stands still for as long as that read takes,
  at every copy: in a lab, with a PostgreSQL of 5.9 GB written to all the time and a line of
  400 Mbit/s to the warm standby, 45 to 59 seconds each time (ext4, 2 CPUs). The next copy then comes
  after fifty times the pause, in an hour at the latest; the warm standby's page says how often and
  how long the app stands still.
- Three things keep that pause from lasting when the copy is cut off. The SSH server asks the warm
  standby every 15 seconds whether it is there, and ends the copy of one that lost its power or its line
  within about a minute. When that does not happen, the copy ends once nothing has moved for two minutes.
  And no pause is longer than two minutes plus one minute for every 120 MB of the folder. The app
  goes on, the replica stays the one from before, and the next copy tries again. A warm standby that
  is only slow is waited for, unless its rsync does not get to run at all for two minutes: then it
  gives that copy up itself.
- Folders and named volumes are followed.
- Both machines must be of one kind (two nodes) with the same stack folder.
- The warm standby's SSH key can do two things on the machine that runs the app: read the
  folders kept ready, and say whether the app may run there (see
  [security](security-reference.md#a-warm-standbys-key)).
- A warm standby is not a backup: what is deleted on the first machine is deleted on the
  second a minute later.
- When a machine starts to keep an app ready over a folder that holds data already (it ran
  the app before a switchover, and may have written after the replica it now fetches), that data
  is kept beside the folder as `<folder>.kept-<date>` first, for 14 days (hard links: little
  room), and the journal says so (`journalctl -t kiwi-standby`).
- A replica that is more than ten minutes old is a Warning on the warm standby (the control
  page, `status`, the notifications), with what its last fetch said.

## Pruning

A machine can add to its backups but not delete them, so an attacker who
controls one cannot destroy them.

- The control node prunes each backup server automatically once a week. It keeps
  what the server's retention policy (`keep_daily`, `keep_weekly`,
  `keep_monthly` and `keep_yearly`) says: seven days, four weeks and six months
  unless set. The backup server's setting `prune_every` makes that `day`, or
  `off`.
- An app that moved to another machine has backups in two repositories. The retention
  policy counts them together: the old machine's go as the new machine's take their place,
  and none is left there once the policy is full (after six months unless set). When the
  new machine's backups cannot be read, the old ones stay.
- `kiwi-server prune <fleet>` does the same from your controller, where the
  secret store is. Without a control node, `kiwi-server prune <fleet> --every
  week` sets up a timer on that controller that does it.
- In Kiwi Server and on the control page, choose **Prune now** under **Backups → Backup servers**
  or on the backup server's *Backups* tab.
- `kiwi-server status` says on each backup server when it was last pruned and
  how long its free space lasts.

## When a run fails

A database is paused while restic reads it, for ten minutes at most. A run
that fails is tried again an hour later, then less often, at most every eight hours, until one
goes through. When the backup
server is Unreachable or full the run stops rather than pause each app in turn.
`kiwi-server status` says when the last backup is late.
