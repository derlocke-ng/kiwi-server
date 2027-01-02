# Backups

Two things are backed up, and you need both to get everything back:

| | What it is | When |
|---|---|---|
| **Your data** | files, documents, passwords and databases on each machine | every night |
| **The network backup** | the network's own settings and keys, in one small encrypted file | every day while the control node's secret store is open, and whenever you press the button |

## Set it up

1. One machine with a big disk becomes the *backup server*: in its settings, tick **Backup server (restic)**.
2. Every machine with your data gets **Backup client (restic)** and the name of that server.
3. Apply both. Networks made with the first-run setup can have this from the start.

Backups are encrypted before they leave a machine. A machine can add to its backups but cannot delete them, so whoever breaks into it cannot
destroy them.

### Three copies, one far away

The usual rule for data that matters is 3-2-1: three copies, on two kinds of storage, one of them at another place.

| Copy | Where |
|---|---|
| 1 | the data itself, on its machine |
| 2 | the backup server at your site |
| 3 | the offsite copy (below), or a second backup server at another site |

The network backup file on a USB stick (further below) keeps the network's own settings and keys apart from all three.

### A copy at another place

Fire, water and burglars take the onsite backup server too. In its settings, enter an *offsite copy*: a Nextcloud or another WebDAV folder, a
Hetzner Storage Box, or any other SFTP server. It gets a second encrypted copy every night and cannot read it.
Keep its address, user name and password with your recovery key, outside your home: after a fire they are the way back to this copy.

If you have a machine at another site, make it a second backup server instead. The two can keep each other's backups.

### The file you keep yourself

On the control page, open **Backups** and press **Back up…** at *Backup to file*. Put the file on a USB stick away from your machines. Keep your
**recovery key** on paper: it opens the file, and so does the controller key of each controller the network had then.

## Bring something back

| You lost | Do this |
|---|---|
| one file | open the app first: Nextcloud, Immich and others have a trash and older versions |
| an app's data | **Backups**, **Restore…** at the machine, then choose the app and the day. What the app has now is replaced |
| files, and their machine is off or gone | see what each backup holds: **Backups**, **Open…** at the machine, then **Open files…** at Nextcloud. A click on a file downloads it. Tick several files or folders to get them as one ZIP. Every person's files, read on the backup server. Admins only, and each folder opened and each download is a line in **Activity**. Files that Nextcloud itself encrypts cannot be read there |
| a whole machine | install it again under the same name. It restores its data automatically unless its *Restore after rebuild* is *hold*: [Recovery](recovery.md#a-machine-is-lost-or-was-replaced) |
| the backup server | install it again under the same name. With an offsite copy, its backups come back from there automatically |
| the network itself | [Recovery](recovery.md#the-controller-or-control-node-with-the-network-data-is-lost) |

An upload to Nextcloud that is cut off can damage the file it was to replace ([a fault in Nextcloud](https://github.com/nextcloud/server/issues/62853)).
Its older version in Nextcloud and the backups of earlier days still have it whole: take the version, or restore the app from a day before.

## Know that it works

**Restore test** restores one app a week to an empty folder, checks it and deletes the copy.
First-run setup and **Back up to** turn it on for new backup clients. If you add **Backup client (restic)** by hand, it starts off.

Overview tells you when a backup is late or a test failed.

## How long backups are kept

Seven days, four weeks and six months, unless you change it at the backup server. The control node removes older backups weekly by default.
Without a control node, run `kiwi-server prune FLEET --every week` on your controller to schedule this.

## More

[Backups in detail](backups-reference.md) has the commands, and also:

- [moving an app to another machine](backups-reference.md#moving-an-app-to-another-machine) with its data
- [a warm standby](backups-reference.md#warm-standby-for-an-app): a second machine keeps an app's data current and can take over
