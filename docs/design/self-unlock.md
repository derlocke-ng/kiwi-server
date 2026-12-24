# Self-unlock: one restart without anyone (design, 24 December 2026)

**Not built yet.** A machine with a TPM 2.0 unlocks its own disk at its next restart, once. For the restart that has to happen
while nobody is there and no Tang server answers: an update at night, a restart from far away, the control node itself.

The owner, 24 December 2026: "If the device has TPM, we can temporarily allow a self-unlock with TPM ... just for like one
restart, like if we really need it because nobody's there and can unlock it." It is off by default, nothing turns it on by
itself, and it changes "no TPM" in [Disk unlock](unlock.md) and [Encrypted disks](encryption.md) for this one case.

## What a person sees

- A machine's ⋮ menu has **Restart with self-unlock**: it restarts now and comes back by itself.
- *Disk unlock* has **Self-unlock at next restart**: for a restart that comes later, such as its update window. The machine's row
  says *Self-unlock: next restart* until then, and the same switch takes it back.
- The info beside both: "Through the TPM. Not secure if the machine is stolen: it unlocks its own disk."
- After the restart its status says *Unlocked itself (TPM)*, and the switch is off again.
- For admins. It is in the audit log: who, which machine, when it was used or taken back.
- The same on the control page, in Kiwi Server, in the API (Kiwi for Android) and as `kiwi-server unlock FLEET HOST --self`
  (`--self off` takes it back).
- A machine without a TPM 2.0 has neither, and its info says why.

It has to be turned on **before** the restart. A power cut nobody expected is not covered: then its Tang servers or
**Unlock disk** open it, as today.

## How it works

1. The machine binds its disk to its TPM: Clevis's `tpm2` pin with PCR 7 (the Secure Boot state), in a key slot of its own. Its
   Tang servers and its LUKS password stay as they are. The LUKS password this needs comes from the secret store over SSH, as
   for a Tang binding; a desktop has it already.
2. It notes the slot and the time on its encrypted disk, and tries the slot once (`clevis luks pass`). Only then it says *on*.
3. At the restart Clevis goes through the slots, and the first one that opens unlocks the disk: its TPM or its Tang servers.
4. A service early in that start removes the slot, whoever unlocked the disk. If it cannot, the machine reports it as a problem.
5. An apply removes every other TPM binding, as today, and leaves this one until its restart.

**It ends by itself after 7 days** without a restart: the machine's agent removes the slot. That covers one weekly update window
and leaves no machine open that was forgotten.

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

- **Always on.** Then a stolen machine always unlocks its disk, and the encryption protects a disk alone.
- **More PCRs** (boot loader, command line). They change with every update, so it would fail in the very restart it is for.
- **A limit in the TPM itself** (its restart counter). Clevis's `tpm2` pin has none, and CoreOS's initramfs takes no other.

## Order

1. A CoreOS and a Debian VM with a TPM on the lab: room in the header, the restart, a power cut at each step.
2. Servers and the control node: command, API, audit log.
3. The control page and Kiwi Server; the pictures go to the owner first.
4. Desktops through their agent. Their initramfs needs the `tpm2` pin; Kiwi Server's own setup brings only the ones for Tang.
5. Kiwi for Android.
