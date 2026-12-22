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
| Service secrets with a command (`rotate: {in, run}`) | in the app's database too | changed there first, then in the files. One that does not work keeps its value |
| The generated password of an app's admin, with such a command | in the app | changed there while the admin still has it. A password a person gave the admin stays theirs |
| Service secrets without either | in the app | keep their value; `kiwi-server rotate NETWORK` lists them |
| Keys that encrypt an app's data or the backups | in the app's settings | keep their value: a new one could not read what is there |
| A machine's report key | on the machine | new with its apply. Until then its reports are refused and say why. SSH does not depend on it, so the apply always gets there |
| A desktop's report key | on the desktop | its agent gets the new one in the answer to its next report ([below](#a-desktop)) |
| A desktop's LUKS password, when the network keeps it | in the disk's LUKS header | its agent gives the disk a new one with the one it has |
| A desktop's LUKS password its person keeps | with the person | does not derive from the seed: unchanged |
| The LUKS keys of a machine's data disks | in the disk's LUKS header and the machine's files | keep their value |
| Onion addresses and their client keys | with everybody who uses the address | keep their value; `kiwi-server onion NETWORK SERVICE.MACHINE --new-address` makes a new address |
| The virtual IP's password (VRRP) | on both machines of the pair | keeps its value: with two passwords both machines would hold the virtual IP |
| The salt of the hardware and site checksums in the reports | on every machine and desktop | keeps its value: it is no key, and checksums made with two salts do not match |
| The audit log's signatures | in the log | new lines are signed with the new key; the keys from before are kept to check the older lines, and none counts after a line signed with a later one |
| Install media of a machine | on the media | their one-time key is refused: make new media |
| Install media of a desktop | on the media | the enrolment code works until it ends (14 days at most), but the disk gets the LUKS password from before: make new media |
| Network backups made before | where they are kept | hold the secrets from before: make a new one |

Not from the seed, so unchanged: the machines' LUKS passwords and the unlock kit, the WireGuard
configs of phones and other devices, API tokens, the SSH keys, the CA.

What keeps its value is written to `secrets/pins.json` in the secret store before the seed
changes. So are the report keys and LUKS passwords that desktops and machines still have.

## The order of steps, and a power cut between them

| Step | Cut after it |
|---|---|
| 1. The pins: what keeps its value, and what machines and desktops have now | nothing has changed; the next call starts again |
| 2. The rotation is noted (`secrets/rotation.json`) with the old seed's id | the seed is still that one: the next call goes on with step 1 |
| 3. The old seed is kept as `seed.old`, the new one takes its place in one step | the next call goes on with step 4. Desktops get their new report key already |
| 4. Every desktop's next LUKS password, all in one step with the new seed's id | the next call goes on with step 5 |
| 5. The secret store is written to the disk, then the other controllers get it | the machines are applied by the next call |
| 6. Per machine: passwords changed where they live, the store written, the apply, the store written | the next call goes on with the machines that are left. Cut between a changed password and the store: the app has the new password and its files the old one, so a database refuses its app, and the page shows the admin's old password, until the next call sets the same value again and applies |
| 7. After the last machine the old seed is deleted | done |

Steps 1 to 4 happen in the open store, in memory. A power cut before step 5 brings back the store
as it was before the rotation, and no machine or desktop has heard of the new seed: the control
node writes the store to the disk before it gives a desktop its new report key.

"The next call" is *Rotate* again, on the page, in Kiwi Server or on the command line. *Rotate
keys* names the machines that wait until then.

## A desktop

Its agent (version 37) reports every minute, signed with its report key.

1. The report is signed with a key from before. The control node takes nothing of it and answers
   with the new key, sealed and signed with the old one. Every other request signed with the old
   key is refused.
2. The agent checks the signature and writes the new key beside the old one (`key.next`).
3. It sends the report again, signed with the new key. The control node takes it and forgets the
   old key.
4. The agent puts the new key in the old one's place.
5. The report's answer names a new profile, with the new LUKS password. The agent adds it to the
   disk with the one it has, checks that it opens the disk, and reports again.
6. The control node forgets the old password, writes the store to the disk and answers. Then the
   agent takes the old password off the disk.

| Power cut on the desktop after step | What happens at its next start |
|---|---|
| 1 | it reports with the old key and gets the new one again |
| 2, 3 | it reports with the new key; if that is refused, with the old one |
| 4 | nothing is left to do for the key |
| 5 | both passwords open the disk; the page shows the old one until a report names the new one |
| 6 | the new password opens the disk, and the page shows it. The old one goes with the next report |

The password the control page shows opens the disk at every moment, also when the control node
starts again and has no report yet. For a desktop that was off through several rotations it is the
one the desktop last reported.

A desktop that is off keeps both until it is on again, however long that takes and however many
rotations it misses. *Rotate keys* and `kiwi-server rotate NETWORK` name the desktops that have
not taken the new ones.

**What this leaves open:** whoever has the old seed, or a desktop's old report key, and reaches the
control node before the desktop does, gets the desktop's new key and with it the profile. The
desktop itself is refused then and shows as away, and *Enrolment code…* puts it right. A desktop
that will not come back is removed: that ends its old key at once.

## Tried

`tests/test_new_seed.py` runs the agent's real script against the control page over HTTP: a
desktop that is on, one that is off for a week and through two rotations, the rotation killed at
each step, the control node's power cut at each step, the desktop's power cut at each step. The
disk is a stand-in that holds its passwords in a file. Nothing of this has run on a real desktop
yet.
