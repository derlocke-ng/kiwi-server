# Disk unlock: network unlock, NBDE (design, 19 November 2026)

Network unlock, NBDE (Network-bound disk encryption), unlocks a machine's encrypted disk at boot without a typed
password: the disk is bound with Clevis to Tang servers on the network (its Clevis binding), and
Clevis asks them at boot. A machine with an encrypted disk is unlocked at boot automatically, by the
Tang servers it names, or by a person who types its LUKS password. The fleet file says this per
machine today, but nothing shows the whole picture, network unlock cannot be turned off without
editing the fleet file, and a master at a hosting provider has one opener only: the control node.
Desktops come later and need more than network unlock at every boot. This design is the one
place for all of it.

The names since 22 December 2026: the area and a machine's settings section are *Disk unlock*; network unlock (NBDE)
is the automatic method; a machine's *At boot* is *Automatic* (`unlock.opens: by-itself`) or *Manual* (`by-a-person`);
a Tang server for one machine alone (`unlock.switch`) is its *dedicated Tang server*; Clevis's threshold is *Required
responses*; SSH in the initramfs is *Boot SSH*; the leash is *Reboot on Tang loss*. [Words](../words.md) has the list.

## What there is

- **Tang servers** (the `tang` module): a Tang server holds only its own key pair, never part of a
  disk's key, and answers anyone who reaches it. A machine's `unlock.rings` names the Tang servers
  its disk is bound to, `unlock.threshold` how many of them must answer. Clevis binds the disk's
  LUKS key with each Tang server's public key; at boot Clevis asks the Tang server and gets the key
  back by the McCallum-Relyea exchange, and the Tang server never learns it
  ([Tang](https://github.com/latchset/tang)). The machine's LUKS password is in
  `secrets/luks/<host>.key`.
- A master at a hosting provider reaches no Tang server at boot: the control node opens a tunnel
  into its initramfs (`unlock.via`, the runbook). Machines at another site ask through the master
  (a Tang port forward: the master passes the Tang port on to the Tang server).
- The control node's secret store opens with its control Tang servers (`unlock.control`,
  `control_threshold`).
- `rotate ring NAME`, `unlock --manual` (remote unlock), the leash (a machine whose Tang servers
  are gone for some minutes restarts into its locked state), the power-cut check in Recovery.

## How a disk is unlocked: one setting, three ways

`unlock.opens` per machine, *At boot* in the Disk unlock section of its settings:

| Way | What happens at boot | For |
|---|---|---|
| `by-itself` (built) | its Tang servers unlock it, N of them | machines |
| `by-a-person` | it waits: its LUKS password at its console, `unlock --manual`, or **Unlock disk** on the control page or in Kiwi Server | a machine that should never be unlocked without a person |
| `at-home` | its Tang servers on its own LAN unlock it; anywhere else it asks for its LUKS password | desktops, laptops among them (below: their Clevis policy) |

- Switching the way is an apply: it binds or unbinds the Tang servers (unbinding exists since 2.234).
  `by-a-person` is "network unlock off". **Built (2.307.0)**: `by-itself` and `by-a-person`,
  switched in the control page's Disk unlock area and in Kiwi Server's (a switch per machine, then an apply
  of it), or in the machine's settings. **The unlock window (2.307.1)**: with network unlock
  off, **Unlock window** (`unlock.window`, 5 minutes by default;
  `kiwi-server unlock FLEET HOST --window`, the action `window`) lets the control node's runbook
  type its LUKS password if it waits at boot within those minutes; outside them the runbook leaves
  it alone (before, `recovery.unlock` unlocked any waiting machine). Needs `unlock.ssh` (SSH in the
  initramfs). Next: `at-home`, then the desktops below.
- A Tang server answers anyone who reaches it, so a machine that is **off or stolen** cannot be held
  by a switch: the answer there is `rotate ring NAME` (Rotate), after which its old Clevis binding
  unlocks nothing. The control page says so beside the switch.
- `at-home` never uses a Tang port forward or an opener, and suits the leash.

## Dedicated Tang servers (the owner, 23 Nov 2026: "just stop the tang servers")

Network unlock on and off, and "for 5 minutes", by starting and stopping a Tang server, not by
binding and unbinding a disk (2.307.0-2.307.2 unbound the Tang servers at an apply of the machine
itself: it had to run, could not be switched while off, and the unlock window needed the control
node to type its LUKS password).

- A machine that is switched has a dedicated Tang server (`unlock.switch: RING`), or shares
  one with a group (the owner's "dev" Tang server for his dev machines). Its disk is bound to
  `its rings AND its switch ring` (Clevis `sss`, t=2: the usual `sss` of its Tang servers, and the
  dedicated Tang server's `tang`).
- The dedicated Tang server runs on a machine like any Tang server (the tang module); `tang.stopped`
  lists the Tang servers that do not run. **Off**: the control node stops the Tang server's
  container at once and writes it into `tang.stopped` (an apply of that machine later keeps it
  stopped). **On**: the reverse.
- **Unlock window (N minutes)**: the control node starts the dedicated Tang server, and the machine it
  runs on stops it again by itself after `unlock.window` minutes (a transient systemd timer there,
  so it stops even when the control node is gone). A machine waiting at boot asks its Tang servers
  again every few seconds: it is unlocked within seconds, with no SSH and no LUKS password typed.
- A shared Tang server is not stopped for one machine: that would stop everyone's. Such a machine's
  switch (since 16 December 2026, `kiwi-server unlock FLEET MACHINE --automated off|on`) takes its own
  Clevis binding off its disk and puts it back (`unlock.opens`). Its limit, and why machines with a
  Tang server of their own do not work this way: the machine has to run while it is switched.
- **A machine whose only Tang server serves no other machine has its switch already** (the owner, 16 December
  2026: damson, unlocked by crumble's Tang server alone, showed no switch): that Tang server is
  stopped and started, nothing else has to be set. While it is stopped, an apply of the machine leaves
  its Clevis binding as it is, and the apply of the machine the Tang server runs on does not count it
  as down.
- A Tang server answers anyone who reaches it while it runs; stopped, nobody. For a machine that is
  off or stolen, **off** now protects (its dedicated Tang server stays stopped), unlike unbinding.

## Openers: who opens the way for a machine away from home

- A machine that reaches its Tang servers only through a tunnel (`unlock.via`, a master at a hosting
  provider) has **openers**: the control node, and each Tang server's own machine for its own Tang
  server. `unlock.openers` names them; by default the machines of its Tang servers.
- An opener checks once a minute whether the machine waits in its initramfs (Debian: port 2222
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

## Desktops (the owner, 19 November 2026)

A desktop's disk is unlocked by a Clevis policy of Tang servers (Clevis `sss`), and its own LUKS
password always works:

```
opens = (every health ring  and  its auto-unlock ring)  or  its emergency ring
```

- **Health Tang servers**: Tang servers on the machines that must be up for the desktop to boot
  ("everything runs"). A missing one means something at home is wrong: the desktop waits.
- **Dedicated Tang server** (the policy's auto-unlock ring): one per desktop, on the control node,
  running only while network unlock is on for it. Off: the desktop waits for its LUKS password
  (or the button below).
- **Emergency Tang server**: one per desktop, on the control node, running only for a few minutes
  after **Unlock disk** on the control page or in Kiwi Server. A waiting desktop asks its Tang
  servers again every few seconds, so the button unlocks it within seconds, whatever else is down.
- A Tang server answers anyone who reaches it, so the switch and the button are Tang servers that
  run or do not. The control node holds their Tang keys on its encrypted disk.
- Away from home, a desktop (a laptop) reaches no Tang server and asks for its LUKS password, as
  before.
- Proven in VMs first: a Debian desktop (GNOME) and Fedora Silverblue, each bound with that Clevis
  policy to four test Tang servers (`tests/drills/desktop-clevis-vm.sh`, `desktop-silverblue-vm.sh`):
  everything up unlocks it; network unlock off or a health Tang server down makes it wait;
  **Unlock disk** unlocks it then; with no Tang server the LUKS password does.
- No TPM (decided earlier; for one restart only, when an admin turns it on: [Self-unlock](self-unlock.md)). A lost desktop: **Rotate** for its Tang servers (on *Controllers*,
  under *Lost controller…*).

## lime: an encrypted Armbian disk image

Armbian's build framework can build a disk image with an encrypted root (`CRYPTROOT_ENABLE`,
dropbear in the initramfs). kiwi-server would build the disk image per board instead of
downloading it, in a VM (it needs root for loop devices), and write the first boot in as now.
The option has had bugs on some boards: it needs a try on lime first. Until then lime is not
encrypted and is no opener.

## Order

1. The picture: CLI, API, control page, Kiwi Server and Kiwi. Read only.
2. `unlock.opens`, with **Unlock disk**.
3. Openers.
4. The encrypted Armbian disk image, tried on lime.
