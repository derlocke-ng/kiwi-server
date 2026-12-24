# Self-unlock: one restart without anyone (design, 24 December 2026)

**Being built.** A machine with a TPM 2.0 unlocks its own disk at its next restart, once. For the restart that has to happen
while nobody is there and no Tang server answers: an update at night, a restart from far away, the control node itself.

The owner, 24 December 2026: "If the device has TPM, we can temporarily allow a self-unlock with TPM ... just for like one
restart, like if we really need it because nobody's there and can unlock it"; and to the first draft: the limit is a setting,
"usually I would prefer only some hours", and people can turn it on for updates, the control node's too, "but it's not the
general default". The usual ways stay a Tang server, a second control node, or **Unlock disk** in an app. It changes "no TPM" in
[Disk unlock](unlock.md) and [Encrypted disks](encryption.md) for these cases alone.

## What a person sees

- A machine's ⋮ menu has **Restart with self-unlock**: it restarts now and comes back by itself.
- *Disk unlock* has **Self-unlock at next restart**: for a restart that comes later. The machine's row says *Self-unlock: until
  06:00* meanwhile, and the same switch takes it back. How long it waits for that restart is a setting (`unlock.self_hours`, 8 by
  default, 1 to 168).
- **Self-unlock for updates** (`unlock.self: updates`, a switch per machine, off by default): the restart an update needs, in its
  window or by **Update**. It is on only from right before that restart until right after it.
- The info beside both: "Through the TPM. Not secure if the machine is stolen: it unlocks its own disk."
- After the restart its status says *Unlocked itself (TPM)*, and the switch is off again.
- For admins. It is in the audit log: who, which machine, when it was used or taken back.
- The same on the control page, in Kiwi Server, in the API (Kiwi for Android) and as `kiwi-server unlock FLEET HOST --self`
  (`--self off` takes it back, `--hours N` for another limit).
- A machine without a TPM 2.0 has neither, and its info says why.

It has to be on **before** the restart. A power cut nobody expected is not covered, also with *Self-unlock for updates*: then its
Tang servers or **Unlock disk** open it, as today.

## How it works

1. The machine binds its disk to its TPM: Clevis's `tpm2` pin with PCR 7 (the Secure Boot state), in a key slot of its own. Its
   Tang servers and its LUKS password stay as they are. The LUKS password this needs comes from the secret store over SSH, as
   for a Tang binding; a desktop has it already.
2. It notes the slot and the time on its encrypted disk, and tries the slot once (`clevis luks pass`). Only then it says *on*.
3. At the restart Clevis goes through the slots, and the first one that opens unlocks the disk: its TPM or its Tang servers.
4. A service early in that start removes the slot, whoever unlocked the disk. If it cannot, the machine reports it as a problem.
5. An apply removes every other TPM binding, as today, and leaves this one until its restart.

**It ends by itself** when its hours are over without a restart: the machine removes the slot with a timer of its own, whether the
control node answers or not.

**For updates** the control node turns it on when a machine with that switch has an update waiting and its window begins; for
itself it does the same. The machine restarts only once the slot is there and tried. Without it (no TPM, no room, the control
node is away) it is the update of today: it restarts and waits, or waits for the next window, as its settings say. The LUKS
password never lies on the machine for this.

## What can go wrong

| What | Then |
|---|---|
| The machine is stolen while it is on | Whoever has it can start it with its disk unlocked. PCR 7 does not notice a changed kernel command line, so a login does not protect the data either |
| Its disk alone is stolen | Nothing: without this TPM the slot opens nothing |
| It is stolen later | Nothing: the slot is gone since its last start |
| The power goes while it is turned on or taken back | LUKS2 keeps two copies of its header. The note is written first, so the next start removes whatever is there |
| The power goes after the unlock, before the slot is removed | The next start unlocks itself once more, then the slot goes |
| The firmware or the Secure Boot keys change with that restart | PCR 7 is another, the TPM gives nothing, and the machine waits as it does today. A waiting firmware update is said before |
| No room in the LUKS header | It is not turned on, and says so. CoreOS's header may be too full for a second binding (`unlock.py`); measured first |

## The control node

It is the machine this helps most: when it waits, nothing unlocks the others. Its secret store opens at boot by itself while its
disk is encrypted, so after a self-unlock it goes on and unlocks the rest.

## Not chosen

- **On all the time.** Then a stolen machine always unlocks its disk, and the encryption protects a disk alone. *For updates*
  is not that: between two updates there is no slot.
- **More PCRs** (boot loader, command line). They change with every update, so it would fail in the very restart it is for.
- **A limit in the TPM itself** (its restart counter). Clevis's `tpm2` pin has none, and CoreOS's initramfs takes no other.

## Order

1. A CoreOS and a Debian VM with a TPM on the lab: room in the header, the restart, a power cut at each step.
2. Servers and the control node: command, API, audit log; then *for updates*.
3. The control page and Kiwi Server; the pictures go to the owner first.
4. Desktops through their agent. Their initramfs needs the `tpm2` pin; Kiwi Server's own setup brings only the ones for Tang.
5. Kiwi for Android.
