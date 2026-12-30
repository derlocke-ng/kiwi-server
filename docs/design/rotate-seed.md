# Rotating the service secrets (design, 22 December 2026)

Every secret kiwi-server generates derives from one file, the network's seed. *Rotate keys*,
**Service secrets** (`kiwi-server rotate NETWORK seed`) replaces it. What a machine's containers
read at each start follows with that machine's next apply. Everything else that derives from the
seed is somewhere an apply does not reach: on a desktop, in a disk's LUKS header, with a person
who uses an onion address. This page lists each of them with what happens to it.

## What derives from the seed

| What | Where it lives | At a new seed |
|---|---|---|
| Service secrets with `rotate: restart` | in the machine's files | new with the machine's apply |
| Service secrets with a command (`rotate: {in, run}`) | in the app's database too | changed there first, then in the files. The command ends well only when the new value works in the app. One that does not work runs a second time, then keeps its value until [`--again`](#the-ones-that-kept-their-value). One that has several steps, of which only the first ones worked, keeps the machine waiting: the next call tries it again |
| The generated password of an app's admin, with such a command | in the app | changed there while the admin still has it. The passwords from before are tried too: an app restored from an older backup has one of them. When none signs in (another password, name or address, or password logins off) nothing changes, the rotation says so and is done; the next new seed looks again |
| Service secrets without either | in the app | keep their value; `kiwi-server rotate NETWORK` lists them |
| Keys that encrypt an app's data or the backups | in the app's settings | keep their value: a new one could not read what is there |
| A machine's report key | on the machine | new with its apply. Until then its reports are refused and say why. SSH does not depend on it, so the apply always gets there |
| The key pair that signs the control node's answers to the desktops ([it does not derive from the seed](clients.md#what-the-control-nodes-answers-are-signed-with), and is renewed with it) | the public half on each desktop | the control node makes a new pair; a desktop's next profile brings the new public half ([below](#a-desktop)), and its answers are signed with the pair it knows until then |
| A desktop's LUKS password, when the network keeps it | in the disk's LUKS header | its agent gives the disk a new one with the one it has |
| A desktop's LUKS password its person keeps | with the person | does not derive from the seed: unchanged |
| The LUKS keys of a machine's data disks | in the disk's LUKS header and the machine's files | keep their value |
| A game server's password | with the people who play there | keeps its value; another one is set in the server's settings |
| Onion addresses and their client keys | with everybody who uses the address | keep their value; `kiwi-server onion NETWORK SERVICE.MACHINE --new-address` makes a new address |
| The virtual IP's password (VRRP) | on both machines of the pair | keeps its value: with two passwords both machines would hold the virtual IP |
| The salt of the hardware and site checksums in the reports | on every machine and desktop | keeps its value: it is no key, and checksums made with two salts do not match |
| The audit log's signatures | in the log | new lines are signed with the new key; the keys from before are kept to check the older lines, and none counts after a line signed with a later one |
| Install media of a machine | on the media | their one-time key is refused: make new media |
| Enrolment codes of desktops, by hand and on install media | with the person, on the media | refused, as each was made with the seed from before: make a new one, or new media |
| Network backups made before | where they are kept | hold the secrets from before: make a new one |

Not from the seed, so unchanged: a desktop's signing key ([made on the desktop](clients.md#its-signing-key)),
the machines' LUKS passwords and the unlock kit, the WireGuard configs of phones and other
devices, API tokens, the SSH keys, the CA.

What keeps its value is written to `secrets/pins.json` in the secret store before the seed
changes. So is what machines still have from before, and which desktops still know the pair from before.
The old seed itself stays there too, under `removed/` with the date, and is never deleted: what nobody
thought of still opens with it. An enrolment code that a desktop
has used but not finished with starts anew: make another one.

## What is not in the fleet file on that day

An app can be switched off, a data disk's `mounts` entry can be out while the disk is away, a
desktop's form can say that its person keeps the LUKS password while the disk still has the
network's. Their database and their disks still have the old values.

Each time a machine is given its files (an apply, its pieces, install media), kiwi-server notes in
`secrets/pins.json`, under `.given/`, what the machine keeps when its files change. A new seed pins
all of it, in the fleet file or not. So the app comes back to its database and the disk to its key.
*Remove…* of a machine or desktop sets its passwords aside under `removed/` with the date.
What an app had on the machine it was moved from stays under `.moved/`: its old data there opens with
it should the app come back, and no rotation waits for it.

A machine that was off or skipped has an older seed. It takes an apply from any seed that the
network had before (`KS_SEED_FROM`). A machine whose seed the network does not know refuses the
apply; kiwi-server asks for the seed first and changes nothing in its databases then, unless the
seed is a later one of the same network:

## A network that is older than its machines

A network backup made between two rotations was restored, or a spare control node took over in the
middle of one. The machines have secrets of a seed that this network never had.

Each machine keeps what it takes to go on from there, in `kiwi/env/given` of its stack (root's
alone, on its encrypted disk): the id of its seed, the ids of the seeds that led to it, and those of
its own secrets that a new seed does not change by itself, such as its database passwords, admin
passwords, encryption keys and the LUKS keys of its data disks. The network keeps the same line of
ids (`.seed-from/` in `secrets/pins.json`: which seed each new one replaced).

The network signs that file for the one machine (HMAC-SHA256). The key is in the secret store and the
network backups, on no machine, and stays the same through a rotation, so an older state of the network
has it too. A file without the right signature counts as none.

- **An apply** is refused before anything is sent, and says that the service secrets have to be
  rotated. The machine's row says the same: *Newer service secrets*, with **Rotate keys**.
- **Rotate service secrets** looks at each machine first. Its seed is a later one of this network when
  the network's own line and the machine's have a seed in common. Then the network takes over that
  machine's secrets as its databases and disks have them, and notes the
  seed as known for it (`.seed-had/`). From there the rotation goes on as always: every machine ends
  with secrets of the new seed. A machine that is off or skipped is taken in by its next apply.
- **The network's own seed is one that the machine had and left since** (a rotation that was under way
  came with the network backup): that rotation ends, and another new seed is made for every machine.
  `--again` changes nothing then and says to rotate.
- **No seed in common**: an apply is refused before anything is sent, and a rotation before a new seed is
  made, when no machine that answers knows the network's own. The usual reason is that `secrets/seed` was
  lost and made anew. Restore that file from a network backup: nothing else of the network changed.
  The role script asks once more before its first step.
- **No machine answers, or only ones with an older seed**: the network notes which seed each machine was
  given last (`.seed-given/`). When that is one it does not know, or its own seed stands in none of its
  links, the rotation is refused in the same way. Otherwise it begins, and each machine takes the new
  seed when it is back.
- **A machine without apps** keeps no such file. The key of a data disk is replaced there, as on every
  machine, only by one that opens the disk. The apply says when it keeps the old one.

What a person has to do after it:

| What | Where it is named | What to do |
|---|---|---|
| A desktop enrolled before that network backup, with keys from a later rotation | its row and page, in Kiwi Server and `kiwi-server desktop list`: *Enrol it again* | make an enrolment code. Until then the LUKS password shown may not open its disk; the disk keeps the one it has |
| An app added since that network backup | *Not reached*, as switched off | add it again: its database, admin and data disk open with what they had |
| An app that did not take the secrets after a restore of its data | its machine's row: *older secrets* | nothing, or **Back up now**: each backup and each start of the stack tries again |
| A restored app whose admin password the network never had | its machine's row: *unknown password* | set the one shown in Kiwi Server in the app, then **Back up now**. Or keep it: the next rotation notes it as a person's own |
| An app admin's password that was changed right before the control node was lost, in the middle of a rotation: only the lost control node knew it | the rotation's last lines | reset the admin's password in the app, to the one shown in Kiwi Server. Databases and disks are not affected |
| An onion service added since that network backup | - | add it again under the same name: it keeps its address |
| An app admin's password, or a Talk server's secret, that a person set in the app | the rotation's last lines | it stays: look in the app |
| Install media and network backups made before | *Outdated* at the media | make new ones |

## An app that is restored from an older backup

Each apply gives a machine, for its own apps, the values in force of the secrets that live in an app's
data, and what they were before: from the older seeds, and from values that were set aside, among them
passwords a person once typed for such a setting. They are in `kiwi/backup/secrets` (root's alone, in no
backup). A move takes what the app had along to its new machine. No other machine gets it. After a restore
the backup module sets the ones in force
([backups](../backups-reference.md#restoring)); a rotation does the same with the same values.

## The order of steps, and a power cut between them

| Step | Cut after it |
|---|---|
| 1. The pins: what keeps its value, and what machines and desktops have now | nothing has changed; the next call starts again |
| 2. The rotation is noted (`secrets/rotation.json`) with the old seed's id | the seed is still that one: the next call goes on with step 1 |
| 3. The old seed is kept as `seed.old`, the new one takes its place in one step | the next call goes on with step 4. The control node makes the new pair for its answers when it next hears a desktop |
| 4. Every desktop's next LUKS password, all in one step with the new seed's id | the next call goes on with step 5 |
| 5. The secret store is written to the disk, then the other controllers get it | the machines are applied by the next call |
| 6. Per machine: passwords changed where they live, the store written, the apply, the store written | the next call goes on with the machines that are left. Cut between a changed password and the store: the app has the new password and its files the old one, so a database refuses its app, and the page shows the admin's old password, until the next call sets the same value again and applies |
| 7. After the last machine `seed.old` is deleted | done |

Steps 1 to 4 happen in the open store, in memory. A power cut before step 5 brings back the store
as it was before the rotation. No desktop has anything of the new seed then: the control node writes
the store to the disk before it gives out a profile.

The control page shows install media made before the rotation as *Outdated*.

"The next call" is *Rotate* again, on the page, in Kiwi Server or on the command line. *Rotate
keys* names the machines that wait until then.

Two calls at the same time make one new seed: the second one goes on with the first one's. A call
says which seed it is to replace (`--asked`, set by the page when the button is pressed). One that
waited behind another finds that seed replaced and ends, so *Rotate* pressed twice rotates once.

## The ones that kept their value

A database password is changed in the database, so its app has to run. Where it did not, the
password keeps its value and the rotation ends without it. `kiwi-server rotate NETWORK seed --again`
changes only these, without another new seed: per machine, the machine is noted (`seed_again` in
`secrets/rotation.json`), the passwords are changed where they live, the machine is applied, and the
note goes. After a power cut between the change and the apply, or an apply that failed, the next
`--again` applies that machine. On a controller the control node has each of these steps before the
next one begins. When it does not answer, `--again` changes nothing.

*Rotate keys* lists what is left as *Old secrets* with **Retry**, and `kiwi-server rotate NETWORK`
names it too. Offboarding does not count the service secrets as done before no
machine is left ([controllers.md](controllers.md)); its **Retry** is this command.

## A desktop

Its agent reports every minute, signed with its own key, which has nothing to do with the seed.

In `secrets/pins.json`, `.luks/dots/NAME` records the first step whose password has dots.
Adding a desktop sets it to zero. For an existing desktop, **New LUKS password** or a new seed
records the next step there once. Earlier steps keep their original derivation, as do all steps
when the pin is absent. Rebuilding install media leaves the step and the format alone.
The new derivation ends in `dots0`, `dots1` and so on. The key of a kept pin therefore tells
the network how to write the password exactly as typed when it sets the password aside.

1. The report says, by its sum, which public key it checks the answers with: the one from before.
   The control node sees that the seed is new and makes a new pair. It keeps the one from before,
   notes every enrolled desktop with it, and signs the answer with it.
2. The answer names a new profile, which the control node gives out once its store is written to the
   disk. The profile brings the new public key and the new LUKS
   password. The agent adds the password to the disk with the one it has, checks that it opens the
   disk, and reports again at once.
3. That report names the new key and the new password. The control node takes the desktop's note
   away, sets the old password aside, writes the store to the disk and answers. The pair from before
   goes with the last note.
4. The agent takes the old password off the disk.

| Power cut on the desktop after step | What happens at its next start |
|---|---|
| 1 | it reports as before |
| 2, the key only | the next report names the new key, the old password; the profile comes again |
| 2 | both passwords open the disk; the page shows the old one until a report names the new one |
| 3 | the new password opens the disk, and the page shows it. The old one goes with the next report |

The password the control page shows opens the disk at every moment, also when the control node
starts again and has no report yet. For a desktop that was off through several rotations it is the
one the desktop last reported. A report that names a password takes only the ones older than that
one out of what is kept, and they stay in `secrets/pins.json` under `removed/` with the date.

A desktop that is off keeps what it has until it is on again, however long that takes and however
many rotations it misses. *Rotate keys* and `kiwi-server rotate NETWORK` name the desktops that
have not taken the new ones. A desktop that will not come back is removed: nothing it has counts
from then on.

## Tried

`tests/test_restored_seed.py` runs the real `rotate` and `apply` against stand-in machines that ask
the real `lib.sh` whether they take the seed, after the role's own steps in their order: a network backup from between two rotations and from
the middle of one, a spare that takes over, a machine that was off, an app and a data disk added
since, a power cut at every third step, a seed that was lost and made anew, no machine that answers, a
file that the network did not write. `tests/drills/disk-key-vm.sh` has a data disk in LUKS in a VM, with
restarts and power cuts.

`tests/test_new_seed.py` runs the agent's real script against the control page over HTTP: a
desktop that is on, one that is off for a week and through two rotations, the rotation killed at
each step, the control node's power cut at each step, the desktop's power cut at each step, a second
new password before the desktop had said that it took the first, a report in the middle of the
rotation, an enrolment cut at each step, the pair of the answers with another password, another
recovery key and hybrid keys for the store, and the control node's power cut at each step of a new
password for it. The disk is a stand-in that holds its passwords in a file. Nothing of this has run on a real desktop
yet.
