# Unlock from Kiwi when the control node waits

Status: designed 13 December 2026. The control node's side is built with this page; Kiwi's side
is built in kiwi-app. Nothing here changes how a disk is encrypted.

## The problem

A machine whose disk opens with its LUKS password waits at boot until someone sends the password.
The control page and Kiwi send it through the control node (*Unlock disk* is a job there). When
the machine that waits is the control node's own, there is no page and nothing for Kiwi to talk
to. On 13 December 2026 the owner rebooted the one machine he has at home, which is also his
control node: only a computer with a copy of the network data could open it.

A network with one machine at home and a phone is a normal network. The phone has to be able to
open that machine.

## What an unlock is

From a computer, `kiwi-server unlock` does this for a Debian or Armbian machine with
`unlock.ssh` (`unlock.type_key`):

1. It connects to the machine's boot system: SSH on port 2222, at the machine's address on its LAN.
2. It checks the boot system's SSH host key against the one on record
   (`secrets/known_hosts.initramfs`). Another key: it stops. The LUKS password is never sent to a
   machine that cannot prove which it is.
3. It logs in with the network's unlock key (`secrets/unlock_ed25519`). The boot system lets that
   key do one thing: the command `unlock`.
4. It sends the LUKS password (`secrets/luks/NAME.key`) on standard input, without a line end.
5. The boot system closes; the machine goes on booting.

This works only from the machine's own LAN: a boot system has no VPN.

## The unlock kit

Kiwi does the same five steps itself. What it needs it fetches while the control node is up, so
that it has it when the control node is not.

- **`GET /api/unlock/kit`**, with a controller's token. The answer is one age file, encrypted to
  the asking controller's key (as the login challenge is, `store.encrypt_to`). Inside, as JSON:
  the time it was made, and for each machine that takes its LUKS password over SSH: its name, its
  LAN addresses, the port, the boot system's SSH host key, the LUKS password, and whether this
  controller's SSH key is in that boot system yet (`ready`).
- **`GET /api/unlock`** also says the kit's `sum` (of what is inside, not of the encrypted file),
  so that Kiwi fetches a new kit only when something changed.
- Every fetch is written to the audit log with the controller's name and the machines' names.

A controller can read every secret of the network already: its key opens the secret store. The
kit gives it nothing it could not read. It is the small part of the store an unlock needs.

## The phone's own SSH key

Kiwi does not get the network's unlock key. It makes an Ed25519 key pair of its own and sends the
public half: **`POST /api/unlock/key`**. The control node keeps it with the controller
(`control/unlock-keys.json`) and adds one line per controller key to each such machine's boot
system (`unlock.authorized_lines`), with the same restrictions as the network's own key: the
command `unlock` and nothing else, no forwarding, no terminal.

A boot system is rebuilt when its machine is applied. So the control node applies those machines
by itself when a key comes or goes, and the kit says `ready` for a machine once its boot system
has the key. Removing a controller takes its line out the same way.

## At rest on the phone

- The kit stays the encrypted file it came as. Kiwi opens it in memory when *Unlock disk* is
  pressed, and forgets what was inside afterwards.
- The controller key, which opens the kit, rests as today: wrapped by the Android Keystore,
  behind Kiwi's lock.
- The SSH private key rests in the Android Keystore where the phone can hold an Ed25519 key
  there, else wrapped by a Keystore key.

Nothing of it is on the phone's storage in plain text.

## What Kiwi does

- **Kiwi opens without the control node.** Its lock opens the controller key on the phone. When
  the control node then does not answer, Kiwi shows *The control node does not answer* with the
  kit's machines under it, instead of its lock screen.
- **It looks whether a machine waits.** For each machine of the kit: does its LAN address answer
  on port 2222 with the SSH host key on record? Then it says *Waits for unlock* and offers
  *Unlock disk*.
- **Unlock disk** does steps 1 to 5 above. Another host key than the one on record: Kiwi stops
  and says so, as a computer does.
- **Only at home.** Kiwi's SSH connection goes over the Wi-Fi, not over the VPN: with the machine
  down, the VPN leads nowhere. Away from home Kiwi says that the machine can only be opened from
  its own LAN.

## Limits

- **Not from away.** Opening a machine from outside its LAN needs the machine to dial out from
  its boot system, with a key on its unencrypted boot partition. That is a different design and
  waits for the owner's word.
- **Debian and Armbian only.** A Fedora CoreOS or uCore machine with a LUKS password takes it at
  its screen only, for a computer too (`unlock.type_key`).
- **A lost phone.** Removing the controller takes its SSH line out of every boot system with the
  next apply, which the control node starts by itself. The phone knew the LUKS passwords of the
  kit's machines, as it knew every secret of the store. Nothing changes a LUKS password today;
  *Rotate keys* gets that step, and Recovery's *A controller was lost* says it until then.

## Later: the phone as a Tang server

A computer can already be a Tang server for an unlock (`unlock.OperatorRing`): the disk is bound
to it with Clevis, and the computer forwards its Tang server into the boot system. A phone that
did the same would hold a Tang key instead of LUKS passwords, and taking the phone away would be
taking its binding off the disks. It needs a Tang server inside Kiwi and port forwarding for the
phone's key in the boot system. Not built; the kit comes first because it is what a computer
does today.

## Set aside

- **A copy of the network's unlock key on every phone.** One key for all of them: a lost phone
  would mean a new key in every boot system.
- **The whole secret store on the phone.** Kiwi could fetch and open it, but far more would rest
  on the phone than an unlock needs.
- **No person needed at all.** That is not a phone's job: a second machine at home with a Tang
  server opens the first by itself (`docs/design/unlock.md`). Setup should offer it when a
  network gets its second machine at home.
