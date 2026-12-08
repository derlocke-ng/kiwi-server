# Machines that keep themselves current (design, 7 December 2026)

This page says how a change reaches a machine without a person applying it. It replaces the
way kiwi-server has worked so far: one finished script per machine, made on the control node
and pushed over SSH. Built in 2.335.0: step 1, and of step 2 the pieces, the agent that fetches
and applies them, restarts that wait for the update window, and the page's view of each machine.
Built in 2.336.0: the machine's own system (users, firewall, update policy) through the pieces,
with kiwi-stack and the agent itself. Not built yet: the three steps that needed SSH and a
machine's first contact from its install media. The steps at the end say the order.

The owner, 7 December: the network is static in many places and needs steps by hand all the
time, and a machine's role script is a wall of long lines with its secrets in them.

## Why it is static today

1. **Each machine gets a finished copy, and only a push changes it.** The role script holds
   every file of the machine. A machine cannot bring itself up to date; its agent reports and
   takes four orders, nothing else. "Changed" means "the script would be different now",
   never "the machine is different".
2. **What a machine needs to know about the others is copied into it.** Every name of the
   network is in every machine's files; so are addresses, the master's address, the rings'
   addresses and the backup clients. One changed fact is many machines to apply.
3. **The steps after the script need the control node's SSH session**: binding the disk to
   its rings, signing the SSH host certificate, telling the backup servers.

No other software does this for us. Looked at on 7 December and set aside: NixOS (a rewrite
of every machine), Headscale and NetBird (a server on the Internet that decides who joins),
Nebula, Uncloud, Komodo, Flight Control, OpenBao. The modules, the rings, the install media,
federation and the control page stay as they are.

## How it works

![The control node keeps what each machine should run; the machine asks every minute, fetches what is new and applies it](../images/engine.svg)

**The control node keeps, for each machine, what it should run**, in two pieces:

- the **bundle**: the files of its stack, its units, kiwi-stack and its settings. No secret
  is in it. It is signed.
- the **secrets bundle**: the files and values that are secret. It is encrypted with a key
  that only the control node and that machine have. The key derives from the seed, as the
  agent's key does, so a machine installed anew has it again. OpenSSL does it on both
  sides: it is on every machine already.

Each piece has a checksum. A change to the network makes new pieces for the machines it
concerns. That is all the control node does with a change.

**The machine asks.** Its agent reports every minute, as today. The answer now names the
checksums the machine should run. When they differ from what it runs, the agent fetches the
pieces over the VPN, checks them, unpacks them beside the ones it has and runs kiwi-stack
on the folder (kiwi-stack reads a folder already: `kiwi-stack apply DIR`).

**What happens at once, and what waits:**

| A change that | Happens |
|---|---|
| needs no part to restart (a name, an address, a certificate, a ring's address, a file a service reads again while it runs) | at once |
| a person made to that machine's own settings | at once, restarts too: they asked for it there |
| restarts a part as an effect of something else (another machine's change, a module's new version, a rotated key) | in the machine's update window (Sunday 03:30 unless set otherwise), or at once when a person presses *Now* for it on the page |
| is the machine's first run | at once, all of it |

kiwi-stack tells these apart already (what changed, what a service reads again, what must
restart, what still waits). New is only that the restarts can wait.

**The machine says what it runs**: the checksums, what waits for its window, or the step that
failed. A run that fails leaves the machine on the pieces it had. The page shows this per
machine; *Changes not applied yet* and its button go away.

**A machine that is off or cut off** misses nothing: it asks when it is back. A machine
starts its parts from what is on its disk, so it starts without the control node.

## The steps that needed SSH

- **SSH host certificate:** the agent sends the machine's host key with its report; the
  control node signs it and puts the certificate into the bundle.
- **Rings:** the bundle names the rings, their addresses and how many are needed. The
  machine binds its own disk. When a ring's address changes, the machines that use it bind
  again at once, before any restart.
- **Backup servers:** a server's bundle changes when it gets a client, and it follows like
  any machine.

## A new machine

Install media stay as they are: the system, the machine's place on the VPN, the agent with
the control node's name and the network's CA, no secret of a part. At its first start the
machine reports, the control node knows it by its name and key, and the machine fetches
its pieces and sets itself up. No address on the Internet takes part in this.

A person still does: put the stick in or start the hoster's install; type the one-time disk
key when no ring can be reached; move a part that holds data; anything that cannot be undone.

## Secrets

- No secret goes to a machine whose disk is not encrypted and bound to a ring. The control
  node does not hand out the secrets bundle otherwise. A machine taken over as it runs,
  without an encrypted disk, gets it only when a person marked that machine as "not
  encrypted, accepted"; the page then shows a warning on it.
- The role script with every file in it is no longer sent to machines that ask for their
  pieces. Install media that carry everything (`--offline`) stay a choice a person makes.
- Inside the machine, secrets become files and container secrets where the images allow it,
  instead of values in environment lines (step 5).

## The order

Machines move one at a time; `apply` keeps working for those that have not moved.

| Step | What | Shown by |
|---|---|---|
| 1 | The gates: secrets only onto encrypted disks; the role script removed after a failed run too; every image pinned | tests |
| 2 | The pieces, the asking agent, the three steps that needed SSH; CoreOS, Debian and Armbian together | the four checks below, in the lab |
| 3 | Names are asked, not copied: one zone on the master, a second server at each site | the lab |
| 4 | The control node's data is the truth ([authority.md](authority.md), 1b); the apps show the page | the lab |
| 5 | Secrets as files; modules apart from releases; a testing and a stable line | tests |
| 6 | Cryptography, combined: a classical and a post-quantum algorithm together wherever both exist (below); rotation of the CA and the VPN keys; AmneziaWG as an option | the lab |

The four checks of step 2, on a made-up network of virtual machines:

1. A name and a part's setting are changed on the control node. All three machines follow,
   and nobody types anything.
2. The control node is stopped and the machines are restarted. Their parts start.
3. A machine is switched off and its disk is searched for a secret that is known. It is
   found nowhere outside the encrypted part.
4. The master gets a new address. Everything connects again by itself.

No new feature is built before step 2 passes.

On 7 December 2026 the four checks passed on a made-up network of virtual machines: a master, a
control node and a node on Debian, a Fedora CoreOS machine with its root in LUKS, and an Armbian
machine, driven by `tests/drills/engine-lab.sh`. A restart held for the update window ran when
the window opened and on *Now*. What that run did not cover: a machine's first contact from its
install media (each machine was applied once by a push); a ring's address inside a disk; devices
and linked networks when the master's address changes; a named master together with a standby.

## Cryptography: two algorithms together

The owner, 7 December: encryption and key exchange combine an algorithm that works today with
one meant to resist quantum computers, so that when one fails the other still holds. Step 6
does that wherever a combined form exists. The owner, 8 December: as an option, never forced;
classic stays the default wherever a combined form is a choice:

| Where | Today | Combined |
|---|---|---|
| The VPN | WireGuard: Curve25519, with a pre-shared key per device | a pre-shared key on every tunnel, and Rosenpass on top: its post-quantum exchange renews that key every few minutes |
| HTTPS inside the network | whatever OpenSSL offers by default | as it is: OpenSSL 3.5's default puts `X25519MLKEM768` first and still takes classic X25519 (deb2's nginx, 8 Dec 2026); nothing forced |
| SSH | OpenSSH's default | as it is: OpenSSH 9.9 and later offer `mlkem768x25519-sha256` first and still take classic ones (the lab's Debian 13 and CoreOS machines, 8 Dec 2026); nothing forced |
| The secrets store | age keys of one kind: classical since 2.335, because age does not encrypt for both kinds at once and the control node's password made a classical key | built, as an option (2.337.2): a store made with combined keys (first run, advanced; `secrets init --combined-keys`) uses age's combined keys (ML-KEM-768 with X25519) for every way to open it; classic stays the default. The control node's password makes a combined key from the same 32 bytes. A key added later is of the store's kind. With an older age a new store stays classical, and `secrets init` says so. A computer whose age is older uses the age in kiwi-server's toolchain image or the control image |
| The secrets bundle | AES-256 with a key from the seed, inside HTTPS | as it is: a 256-bit key is not what a quantum computer breaks |

A store that is classical today stays classical and keeps working. Moving it to combined
keys is built (8 Dec 2026) as a choice per network, never asked for: `secrets move-pq`, the
control page's Controllers, the app's Locking (docs/security.md). The open store is encrypted
anew for combined keys only: the computer that moves it makes a new key for itself, the
control node's password makes one with a new salt (the old salt's scrypt output belongs to the
old classical key, and must not seed the new one), and the person gets a new recovery key,
shown and typed back before anything changes. Every other computer joins again with an
invite; a key of the other kind left in its keyring is replaced then. The key that signs the
copies comes from the recovery key, so it changes too. Copies made before the move keep their
old keys and their old signature: they open and are checked only with the old recovery key, as
after a new recovery key today. A computer joined to a control node asks the node to move
(`POST /api/store/move`) with its new public key and the recovery key's public half and copy
key; the node never sees the recovery key. The files as they were stay beside the new ones
(`<name>.classic`) until the person deletes them. A journal (`secrets.move.json`) makes a move
cut off by a crash finish or undo at the next open; a computer whose request went unanswered
keeps both keys and asks by the request's id until the node says (an unknown id is cancelled,
so a late request changes nothing).

Not combined, and said here so nobody assumes otherwise: certificates and their signatures (no
browser accepts a combined certificate yet; the CA's key type becomes a setting that can be
changed), and the rings (Tang's exchange is classical; opening a disk with it needs the disk
itself as well).

## Open, to be settled while building step 2

- What exactly counts as "restarts a part" for each module.
- How many times a machine tries pieces that fail before it waits for new ones.
