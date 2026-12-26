# Self-unlock: one reboot without anyone (design, 24 December 2026)

**Built for servers and the control node** (`selfunlock.py`: the command, the API, the audit log, *for updates*). The buttons on
the control page and in the apps are next, then desktops. A machine with a TPM 2.0 unlocks its own disk at its next reboot, once. For the reboot that has to happen
while nobody is there and no Tang server answers: an update at night, a restart from far away, the control node itself.

The owner, 24 December 2026: "If the device has TPM, we can temporarily allow a self-unlock with TPM ... just for like one
restart, like if we really need it because nobody's there and can unlock it"; and to the first draft: the limit is a setting,
"usually I would prefer only some hours", and people can turn it on for updates, the control node's too, "but it's not the
general default". The usual ways stay a Tang server, a second control node, or **Unlock disk** in an app. It changes "no TPM" in
[Disk unlock](unlock.md) and [Encrypted disks](encryption.md) for these cases alone.

## What a person sees

- A machine's ⋮ menu has **Reboot with self-unlock**: it reboots now and comes back by itself.
- *Disk unlock* has **Self-unlock once**: for a reboot that comes later. The line under it says *On for the next reboot, until
  06:00* meanwhile, and the same switch takes it back. How long it waits for that reboot is a setting (`unlock.self_hours`, 8 by
  default, 1 to 168).
- Both ask first, with one sentence: "Whoever steals the machine while this is on gets an open disk, also if it was switched off
  meanwhile."
- **Self-unlock for updates** (`unlock.self: updates`, a switch per machine, off by default): the reboot an update needs, in its
  window or by **Update**. It is on only from right before that reboot until right after it.
  It wins over At boot *On demand* for that reboot (the owner, 25 December 2026); every other restart of such a machine
  waits for Unlock disk.
- The info beside them: "Its TPM checks the Secure Boot keys, not which system starts. Whoever has the machine for minutes while
  this is on can keep the disk's key."
- After the restart its status says *Unlocked itself (TPM)*, and the switch is off again.
- For admins. It is in the audit log: who, which machine, when it was used or taken back.
- The same on the control page, in Kiwi Server, in the API (Kiwi for Android) and as `kiwi-server unlock FLEET HOST --self`
  (`--self off` takes it back, `--hours N` for another limit).
- A machine without a TPM 2.0 has neither, and its info says why.

It has to be on **before** the restart. A power cut nobody expected is not covered, also with *Self-unlock for updates*: then its
Tang servers or **Unlock disk** open it, as today.

## How it works

1. The machine takes the disk its own system runs from, and no other. It marks a free key slot in that disk's LUKS header as
   Self-unlock's: a LUKS2 token of its own (`kiwi-self-unlock`) that names the slot. The header is the only record on the disk,
   so files put back from a backup or a snapshot do not lose track of it. That it is on stands in `/run`, which ends with the
   restart.
2. It binds that slot to its TPM: Clevis's `tpm2` pin with PCR 7 (see below), and tries it. Only then it says *on*. Not after an
   update of its firmware or its Secure Boot keys that waits for a reboot: the TPM may refuse then.
   Its Tang servers and its LUKS password stay as they are. The LUKS password this needs comes from the secret store over SSH, as
   for a Tang binding; a desktop has it already. Debian and Armbian get `clevis-tpm2` into their boot system at the first use.
3. At the restart Clevis goes through the slots, and the first one that opens unlocks the disk: its TPM or its Tang servers.
4. A service early in that start, and in every other one, removes the slot its header names, whoever unlocked the disk, then the
   token. What counts is that token. Something else in that slot (another tool's token, a password) stays, and the token with it.
   That and a header it cannot read count as not removed: it tries again every minute, and the machine reports it as a problem.
5. An apply leaves it on until the restart. Other TPM bindings go as today: when Tang servers are bound, and on CoreOS without them.

**What PCR 7 says**: whether Secure Boot is on, which keys the firmware has (PK, KEK, db, dbx), and which certificate signed the boot
loader. It does not say which system starts. Another kernel command line, a changed initramfs, or a USB stick of the same
distribution gives the same value, and with Secure Boot off any system does. So it keeps the disk alone, or the disk in another
machine, from opening. It does not keep out somebody who has the machine.

**It ends by itself** when its hours are over without a restart: the machine removes the slot with a timer of its own, whether the
control node answers or not.

**For updates** the machine asks: right before the restart in its window its report says so, and the control node turns it on over
SSH, for one hour at most; for its own machine it does the same. **Update** turns it on itself. The machine restarts only once the
slot is there and tried. Its question is a new one each time, and it is turned on only while the window still waits for the answer
to that one. The control node takes one question for each window and turns it on in one job at a time. No answer in ten minutes, or by its window's last minute (no TPM, no room, the control node is away): then it is
the update of today, it restarts when its Tang servers answer, or waits for the next window. One of two masters waits for
its turn first ([Two masters](two-masters.md)), then it asks. When something holds the restart back to the next window, the
slot goes at once. The LUKS password never lies on the machine for this. Fedora CoreOS with this switch restarts in its window by
Kiwi Server's timer, not by Zincati, which asks nobody.

The machine's guards before a restart by itself (its Tang servers answer, somebody sends its LUKS password) leave out the disk its
TPM opens, tried at that moment. Any other disk its boot waits for is asked as before. A reboot that is refused takes it back.
*Reboot on Tang loss* takes it back before it locks the machine.

## What can go wrong

| What | Then |
|---|---|
| Somebody has the machine in their hands while it is on, stolen or for a few minutes | They can start it with its disk unlocked, past any login, and read out the disk's own key. That key opens the disk from then on, also after the slot is gone and the machine is given back |
| Somebody has a copy of its disk or its header from while it was on (a snapshot, an image) | With the machine's TPM it opens later too: removing the slot does not reach the copy, and nothing in the TPM is revoked |
| It is switched off while it is on | The hours count on a running machine only. It unlocks its disk once when it is started, however late, then the slot goes |
| Its disk alone is stolen | Nothing: without this TPM the slot opens nothing |
| It is stolen later | Nothing, when nobody had the machine or a copy of its disk while it was on: the slot is gone since its last start |
| The power goes while it is turned on or taken back | LUKS2 keeps two copies of its header. The token that names the slot is written first and removed last, so the next start removes whatever is there |
| The power goes after the unlock, before the slot is removed | The next start unlocks itself once more, then the slot goes |
| The firmware or the Secure Boot keys change with that restart | PCR 7 is another, the TPM gives nothing, and the machine waits as it does today. After an update by Kiwi Server of its firmware or its Secure Boot keys (db, dbx) it is not turned on until the next reboot, and says so. One installed by other means, or a boot loader signed with another certificate, is not noticed |
| Its files are put back from before | The header still names the slot: the next start removes it. Without the script on the disk the machine reports it, and *Off* brings the script and removes it |
| Other encrypted disks are in it | Only the disk its own system runs from is bound. On two of them at once (RAID or LVM over two LUKS disks) it is not turned on |
| Secure Boot is off | Any system started on that machine gets the key from its TPM while it is on, not only one of the same distribution |
| The connection ends while it is turned on | The machine goes on without it. The job asks it afterwards, and says whether it is on. The LUKS password is in no file there, at no time |
| No room in the LUKS header | It is not turned on, and says so. An apply that needs the room for Tang servers turns it off and says so |
| The TPM is locked | A TPM counts power cuts while a key was in use and gives nothing for a while after some. It is not turned on: "Its TPM is locked after power cuts. Try again later." |
| The disk is an SSD | It may keep an old copy of a removed slot where only a laboratory reads it. Without this machine's TPM that opens nothing |

## Measured

On virtual machines, 24 and 25 December 2026: CoreOS 45 and Debian 13, an emulated TPM 2.0 (swtpm), UEFI, with
`tests/drills/self-unlock.py`.

| What | CoreOS | Debian 13 |
|---|---|---|
| Its binding in the header (12288 bytes in all) | 1271 bytes | 1300 bytes |
| Its own token there | 92 bytes | 92 bytes |
| Turned on, the slot tried | 12 s | 9 s, the first time 16 s |
| Disk open, the Tang server off | 4.2 s after the kernel started, 8.4 s with its whole machine off | 2.4 s |

- It takes the topmost free key slot; Clevis and cryptsetup take the lowest.
- Room: beside five Tang servers, or three and a dedicated one, it fits. Beside more it does not.
- The TPM answers before the network is up, so it mostly wins against a Tang server that answers too.
- A new kernel with Secure Boot on (rpm-ostree, and Debian's) leaves PCR 7 as it was: the disk opened.
- Early in the start the slot goes without the LUKS password, before anyone can log in, and its key area is overwritten.
- The power cut at each step (turned on, removed at the start, taken back): the next start left the header as it was before.
  Cut between the unlock and the removal, the machine unlocks itself once more.
- **Debian without any network** takes 5 minutes 44 seconds until its disk opens: its boot system waits for DHCP first. With a
  static address it takes 5 seconds, and about a minute when it is bound to no Tang server.
- In a maintenance window: the machine asked, was turned on and restarted, with its Tang server off.

Not proven: a real TPM (how many power cuts lock it, and for how long), Debian 12, Armbian, a control node that turns it on for
its own machine or for another one's window (the machine's side of the window was walked, its answer given by hand).

## The control node

It is the machine this helps most: when it waits, nothing unlocks the others. Its secret store opens at boot by itself while its
disk is encrypted, so after a self-unlock it goes on and unlocks the rest.

## Not chosen

- **On all the time.** Then a stolen machine always unlocks its disk, and the encryption protects a disk alone. *For updates*
  is not that: between two updates there is no slot.
- **More PCRs** (boot loader, command line). They change with every update, so it would fail in the very restart it is for.
- **A limit in the TPM itself** (its restart counter). Clevis's `tpm2` pin has none, and CoreOS's initramfs takes no other.

## Order

1. A CoreOS and a Debian VM with a TPM on the lab: room in the header, the restart, a power cut at each step. Done.
2. Servers and the control node: command, API, audit log; then *for updates*. Done.
3. The control page and Kiwi Server.
4. Desktops through their agent. Their initramfs needs the `tpm2` pin; Kiwi Server's own setup brings only the ones for Tang.
5. Kiwi for Android.
