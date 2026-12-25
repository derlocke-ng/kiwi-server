# Disk unlock: network unlock, NBDE (design, 19 November 2026)

Network unlock, NBDE (Network-bound disk encryption), unlocks a machine's encrypted disk at boot without a typed
password: the disk is bound with Clevis to Tang servers on the network (its Clevis binding), and
Clevis asks them at boot. A machine with an encrypted disk is unlocked at boot automatically, by the
Tang servers it names, by the control node, or by a person. This design is the one place for who may
unlock what, when, and how.

The area and a machine's settings section are *Disk unlock*; network unlock (NBDE) is the automatic method; Clevis's
threshold is *Required responses*; SSH in the initramfs is *Boot SSH*; the leash is *Reboot on Tang loss*.
[Words](../words.md) has the list.

## What it is for (the owner, 25 December 2026)

- "It just depends on what you want for your own network." Servers that reboot for updates: "if it's for updates, yeah, do it."
  After a power cut: "I would know that and maybe do it by myself", at home perhaps automatically, "but when I'm not at home, I want
  to disable it so I can check the logs". Others "probably just want full automatic".
- One tap in place of a password: "the box is waiting or my PC is waiting. Click unlock." Starting a machine from Kiwi and
  unlocking it are one act.
- One setting, not two mechanisms, and settable from the start: in the wizard and wherever a machine is added.
- Off means that the Tang server stays silent, not that the disk is changed: "just block its access to the tang servers itself"
  (23 November).
- Groups of devices with one switch each come later. Everything that turns, pauses or unlocks takes a set of machines.

## What there is

- **Tang servers** (the `tang` module): a Tang server holds only its own key pairs, never part of a disk's key. A machine's
  `unlock.rings` names the Tang servers its disk is bound to, `unlock.threshold` how many of them must answer. Clevis binds
  the disk's LUKS key with each Tang server's public key; at boot Clevis asks the Tang server and gets the key back by the
  McCallum-Relyea exchange, and the Tang server never learns it ([Tang](https://github.com/latchset/tang)). The first two
  machines on site run one each.
- **Boot SSH**: SSH in the initramfs, which takes the machine's LUKS password and nothing else. On for every encrypted
  machine; `unlock.ssh: false` turns it off.
- **Self-unlock**: its TPM, for one reboot ([Self-unlock](self-unlock.md)).
- **The LUKS password** at its console, always. It is in `secrets/luks/<host>.key`.
- A master at a hosting provider reaches no Tang server at boot: a tunnel into its initramfs brings one (`unlock.via`,
  openers below). Machines at another site ask through the master, which passes the Tang port on.

## When it may unlock: one setting

`unlock.at_boot`, *At boot*, for each machine and each PC; under `defaults:` for the whole network (a machine's own
setting, then the network's; a group's will go between the two).

| At boot | Unlocks without a person | Waits for *Unlock disk* |
|---|---|---|
| **Automatic** (`automatic`, the default) | after every restart | |
| **Planned restarts** (`planned`) | after a restart that Kiwi made: an update, Reboot, Power on | after a power cut, or a restart at the machine |
| **On demand** (`on-demand`) | | after every restart |

- **Pause automatic unlock** (`unlock.paused` under `defaults:`), one switch for the network: every *Automatic* machine acts
  as *Planned restarts* while it is on. It changes no machine's setting.
- **Unlock disk** unlocks any of them, whatever is set: a machine that waits now, or one that runs at its next restart,
  for `unlock.minutes` minutes (5). For one machine or for several; several are unlocked in the order they need each other.
- **Reboot** and **Power on** by a person unlock too, unless he says otherwise (`--no-unlock`). An update that the control
  node starts by itself is no person: a machine set to *On demand* does not reboot for it.
- A **Tang server's own switch** (`tang.stopped`) makes it silent for every machine it unlocks. Unlock disk still works.

Nothing of this touches a disk, so it holds for a machine that is off or stolen as well.

## How a Tang server is silent for one machine: a key for each

Every machine and every PC is bound to an exchange key of its own on each of its Tang servers, not to the Tang server's
general one. `tangd` answers `/rec` only for keys in its folder and reads that folder at every request. In the folder is a
link to the machine's key in the container's **memory**, under a hidden name: a hidden key answers and is not advertised.

```
/db/machines/quince.jwk        quince's key, quince.adv its advertisement (signed by the Tang server's signing key)
/db/machines/may               whom it may always answer for, as the control node said last
/db/.THUMBPRINT.jwk            -> /dev/shm/kiwi/quince.jwk: there, it answers; not there, it is silent for quince
```

- **Silent**: the machine asks again every few seconds and goes on as soon as its key is there.
- **For some minutes**: the key is put there, and a timer on the Tang server's machine takes it away. A power cut takes it too.
- **Always**: after a start of the Tang server's machine the keys of `may` are put there, and only those: machines whose At
  boot acts as Automatic. What is paused, On demand or open for minutes is never on that list.
- **A Tang server that was off when a setting changed** does not answer by an old list: after its start it is silent until the
  control node says what holds now, seconds after its machine's first report. Only when the control node does not answer
  for 90 seconds (a power cut took both) does it go by its list, and only if the control node confirmed that within a day.
  Until a Tang server has heard a change, the page says so.
- **Emergency key**: where more than one Tang server is required, the disk has a second binding, to a second key of its own on
  each of them, any one enough. It is silent except in the minutes after Unlock disk: opens = (N of its Tang servers) or its
  emergency key on any of them. Where one Tang server is enough, the first key does it.
- A machine stolen: a new key for that machine alone, on each of its Tang servers. `clevis luks regen` is not used: it binds
  to the general key.
- The general key stays for the control node's secret store (`unlock.control`).

Tried on 25 December 2026 with our Tang image and Clevis: a key out answers nothing at once, without a restart; back in, the
disk opens after 0.2 s; at boot Debian 13 and CoreOS 45 went on by themselves after minutes of silence. The LUKS header has
12288 bytes: one of two Tang servers takes 4959 (everything in it counted), both required with the emergency binding 9187,
Self-unlock 1363 more. The dedicated Tang server of 23 November (its Tang servers *and* one of its own, stopped or running)
took 8299 and hung on one machine; it is gone.

## Automatic without Tang: the control node sends the LUKS password

A machine that may unlock now and waits is sent its LUKS password over Boot SSH by the control node when no Tang server
unlocks it: it has none, or they are silent. Only on the control node's own LAN, never through a tunnel. Tang servers that
answer the control node get a minute first. **Not** sent when

- more than one Tang server is required: that was set on purpose;
- a person switched its Tang server off;
- it has a leash (`unlock.leash`): it rebooted to be locked;
- its At boot, or the pause, says that it waits.

Its row says afterwards which way opened it.

## Planned restarts

The control node does before the restart what Unlock disk does, and takes it back when the machine is up or the time is over.

- **A restart the control node makes** (Reboot, an update): it opens first, then restarts the machine.
- **The machine's own maintenance window**: before its reboot it asks with its report; the control node opens for it; the machine
  reboots once `clevis luks pass` really gives its key (`kiwi-rings-answer`), and otherwise stays up until the next window.
- **The control node itself**: the same, by the second Tang server. Without one nobody can: it waits, or
  uses Self-unlock for updates. Its row says so.
- A machine without Tang servers: the control node says `opens` as below and sends the LUKS password.

An unexpected restart sends a message in every case, also when the machine unlocked by itself; a planned one is quiet.

## Openers: who opens the way for a machine away from home

- A machine that reaches its Tang servers only through a tunnel (`unlock.via`, a master at a hosting
  provider) has **openers**: the control node, and each Tang server's own machine for its own Tang
  server. `unlock.openers` names them; by default the machines of its Tang servers.
- An opener brings its Tang server whatever *At boot* says: the key decides whether it answers. It checks once a minute whether the machine waits in its initramfs (Debian: port 2222
  answers with the host key on record; it is closed while the system runs). Then it opens the
  tunnel for its Tang server itself.
- The machine restarts for its updates while the control node is there (16 December 2026). Its Tang server's address is
  its own loopback, so it can prove nothing by asking; the control node asks the Tang server once a minute and, while it
  answers, ends the answer to the machine's report with `opens TIME SIGNATURE`, signed with that machine's own key. The
  machine agent keeps the time in `/run/kiwi-server/opener`, and `kiwi-rings-answer` takes it for five minutes. The same goes for a machine without Tang servers that gets its LUKS
  password from the control node over SSH (the master of every first network; its guard is `kiwi-key-only`): there the
  control node needs the password and the boot system's SSH key on record. What it
  does not prove: that the Tang server still has the keys the disk is bound to. Then the machine waits at boot, and its
  LUKS password over SSH opens it.
- Each opener has its own SSH key, `secrets/openers/<opener>_ed25519`. Its line in the waiting
  machine's initramfs allows nothing but offering a port: `no-pty`, no agent forwarding, no X11, a
  forced command that only waits (dropbear 2025.89 has no rule for one remote port; local
  forwarding is off for every SSH key, `-j`). No shell, no password prompt.
- The private key lies on the opener's disk, so **only a machine with an encrypted disk is an
  opener**; kiwi-server refuses one without.

## One picture, in three places

The same table, from one function (`unlock.picture`), for the CLI, the control page, Kiwi Server and
Kiwi, the Android app:

```
kiwi-server unlock fleet.yaml          # no machine: who opens whom
```

| Machine | Way | Bound to | Openers | Without one of them |
|---|---|---|---|---|
| sorbet | automated | 1 of infra (papaya), home (lime) | papaya, lime | unlocks |

- Control page: a **Disk unlock** area with that table, per machine its way (changeable), **Unlock disk**
  for one that waits, and **Rotate** for a Tang server (on *Controllers*, under *Lost controller…*).
  API: `GET /api/unlock`, used by Kiwi as well.
- Recovery keeps its readiness checks; they read the same table.

## PCs

A PC is bound like a machine: its Tang servers (`unlock.rings`, any number required), a key of its own on each, the emergency
key where more than one is required, the same *At boot* and the same Unlock disk. Its LUKS password always works.

```
opens = (N of its Tang servers, while they may answer for it)  or  its emergency key
```

- Several required Tang servers on machines that must be up for the PC to boot say "everything runs": a missing one makes it wait,
  and Unlock disk opens it anyway.
- Kiwi Agent binds the disk and keeps the binding right (`clientagent.unlock_tree`). It takes no part in when the PC may unlock:
  that is the Tang servers' folder.
- Away from home a laptop reaches no Tang server and asks for its LUKS password. No way out of its boot system to the masters: its
  boot partition is not encrypted, and it is the machine that is stolen most easily (decided 25 December 2026).
- Proven in VMs first (19 November 2026): a Debian desktop (GNOME) and Fedora Silverblue
  (`tests/drills/desktop-clevis-vm.sh`, `desktop-silverblue-vm.sh`).
- No TPM, except for one restart when an admin turns it on: [Self-unlock](self-unlock.md).

## lime: an encrypted Armbian disk image

Armbian's build framework can build a disk image with an encrypted root (`CRYPTROOT_ENABLE`,
dropbear in the initramfs). kiwi-server would build the disk image per board instead of
downloading it, in a VM (it needs root for loop devices), and write the first boot in as now.
The option has had bugs on some boards: it needs a try on lime first. Until then lime is not
encrypted and is no opener.
