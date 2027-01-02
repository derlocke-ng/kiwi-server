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
- Groups of devices with one switch each: a VPN group's PCs and laptops (29 December 2026, below). Everything that turns, pauses or
  unlocks takes a set of machines.

## What there is

- **Tang servers** (the `tang` module): a Tang server holds only its own key pairs, never part of a disk's key. A machine's
  `unlock.rings` names the Tang servers its disk is bound to, `unlock.threshold` how many of them must answer. Clevis binds
  the disk's LUKS key with each Tang server's public key; at boot Clevis asks the Tang server and gets the key back by the
  McCallum-Relyea exchange, and the Tang server never learns it ([Tang](https://github.com/latchset/tang)). The first two
  machines on site run one each.
- **Boot SSH** runs in the initramfs and takes only the machine's LUKS password. Tang normally opens the disk.
  The switch sets `unlock.ssh: true` or `unlock.ssh: false`. A machine's choice takes precedence over one under
  `defaults:`. Without either choice, an encrypted server has no Boot SSH only where Tang opens every start of it without a
  person: *At boot* is *Automatic*, it is not the control node, and each of its Tang servers is on its own LAN. *On demand* and
  *Planned restarts* keep it: a person opens those starts, and with a dead control node only the phone's unlock kit does, over
  Boot SSH. A Tang server that it reaches through an SSH tunnel or a master's port forward keeps it too, also when that one is
  only the spare way. A master's gate knows only the WireGuard endpoints of now and forgets them with its container, and a
  machine at its boot prompt has no WireGuard (`config._opens_after`). The same goes for a Tang server on a master.
  To find machines that would wait for one another, Kiwi starts with machines that have Boot SSH, machines without
  an encrypted disk and masters that run in RAM. It adds any machine that can get enough replies from that set to
  meet `unlock.threshold`. A ring outside the fleet counts as a reply too. Kiwi repeats this until the set stops growing. It turns on Boot SSH for the encrypted
  servers still waiting unless you turned it off.
  A new machine keeps Boot SSH through its first boots. An apply takes it out by itself after Tang has unlocked the
  disk at a start, with the binding that is still there. The boot system says so (`bootopen.py`); a check on the
  running system alone would not do, as that one may reach over the VPN what the boot system cannot. The apply then
  also uses Clevis to get the key from Tang and tests it against that same LUKS slot. One Tang server that is off
  does not stop this as long as enough others answer. Where more than one has to answer, the emergency key may have
  opened that start, and Clevis does not say which part of the binding it was. So each of its Tang servers says for how
  long its emergency key has surely not answered (`quiet` in `tangkeys.SCRIPT`); all of them have to cover the time since
  that start. One that cannot be asked, or that started since, cannot say it, and Boot SSH stays. Neither can one that opened
  its emergency key and did not see it closed: that counts from the first look that finds it closed.
  Until then each apply keeps Boot SSH up to date, with the controllers' keys of now, and counts as done. A start
  with Self-unlock on, or a new binding, waits for the next start.
  As long as the new way into a disk has opened no start, the old ways stay: Boot SSH, each old Tang binding, and the TPM's
  slot of a machine from the starter stick. When a machine comes to need Boot SSH, whether you switched it on or not, Apply
  installs it before any of them goes. So it does for a machine whose Boot SSH is out already when its Tang servers get another
  address, route or threshold: no start has shown that its boot system reaches them there. That does not wait for the new
  Tang servers to answer (`unlock.another_way`). If the installation fails, the old
  binding stays, the apply fails, no update restarts the machine, and the next apply tries again. New Tang keys at the same
  address bring nothing back. On CoreOS and uCore the installation is only staged: the deployment that runs has no Boot SSH, and
  a power cut can lose the staged one. An OS update that is staged beside it says nothing: the deployment that runs is asked too
  (`boot-running`, `boot-clean`). There the old ways stay until a start had Boot SSH, also those of a machine that has no
  Tang server any more. The apply is done all the same. The machine's page and `kiwi-server status` say what waits, and after
  that start the control node finishes it by itself (`Control.bind_tick`). Without one the machine counts as changed until an
  apply has finished it.
  Whether Boot SSH is in the boot system that a machine starts now is one word for each machine in what the network remembers
  (`unlock.BOOT_SSH`). It is there only when the running boot system was looked at and had it, and out only when it was seen out.
  Everything else means "not sure": being installed or taken out, staged, failed, cut off, no word, a file that cannot be read.
  Then nothing that opens the disk goes. The word for "not sure" is written before an attempt begins, and only a look that
  confirms it changes that. On CoreOS and uCore the deployment itself names what went into its boot system, as its files in
  `/etc` outlive a power cut that loses it. A restored network backup brings none of these words back, and a machine that was
  installed anew loses its word when it reports.
  **A Tang server moves or leaves.** Jobs for several machines and the control node's own round take turns (`rings.in_turn`):
  first the machines that get a Tang server, then those whose disk is bound anew, last the one that gives it up. If a disk is still
  bound to it then (`secrets/tang_bound.json`, `on`), the one that gives it up is left out, and the job names whom it still opens.
  Applied alone it goes through with a warning: a machine that is gone for good must not hold it up. That apply, *Remove* and
  *Erase and remove* first put Boot SSH back on the machines that only this one unlocks, before its Tang keys go. Those that do
  not answer are named: they wait at their screens until an apply.
  **A Tang server that was installed anew without its keys** makes new ones and says so (`made` in `tangkeys.SCRIPT`). The disks
  bound to it are noted (`lost`). Their agents cannot open them for a new binding and report that, and the control node then
  puts Boot SSH back and binds them with their LUKS passwords (`Control.bind_tick`). One that lost its keys without an apply is
  seen in its report: it is to answer for a machine always and has no key for it, or the list of the keys it has lacks that
  machine's (`said keys` in `tangkeys.SCRIPT`; On demand it is silent with the key and without it). Each key is named there by the
  first 16 characters of its thumbprint. A list that was cut off says nothing, nor does one from less than two minutes after the
  control node heard a key, nor a Tang server that does not answer; in a rotation the key before is still on the list. The
  emergency key counts only while the disk is bound with one: nobody asks for one from before again, so it would be missed for ever
  (`Control._keyless`, `tangkeys.missing`). A PC's key is asked for with its profile, every five minutes, and made then.
  An apply notes on the machine which keys it bound each disk to, and the sum of the token that it saw there afterwards
  (`unlock.bound_note`, `rings.bound`). The machine's agent leaves such a binding alone and asks no Tang server about it, which may
  be silent for that machine: before, it bound the same keys once more, and On demand it said that a restart needs the LUKS password.
  With another token on the disk, or without that note, it binds anew.
  The machine's own agent, which binds its disk to other Tang servers by itself, does not unless Boot SSH is there
  (`unlock.agent_may_move`): the control node does it then, Boot SSH first. It still binds new Tang keys, for exactly the way the
  disk is bound now: servers, addresses, threshold and emergency key. What the control node remembers, and the files that it gave
  the agent, can be older than the removal. So the removal leaves a mark on the machine before anything goes
  (`unlock.BOOT_SSH_OUT`), and with it the agent binds new keys only. The mark goes when Boot SSH was seen in the boot system
  that runs. The agent notes a new binding before it makes one and looks for the mark after that, and a removal that finds such a
  note stops. A spare control node that takes over with its own copy starts without these words, as a restored network does.
  An app's runbook on CoreOS does not go back to an OS image without Boot SSH while the disk's binding has opened no start.
  The control node also puts Boot SSH back where a machine needs it from now on, with or without a phone in the network
  (`unlock.boot_keys_left`): a spare that became the control node, *At boot* set to *On demand*, its last Tang server gone.
  On Debian and Armbian a new boot image is on the disk
  (`sync`) before an apply goes on.
  A machine without Boot SSH that does not answer is shown as unreachable with "it may wait for its Tang servers, or its
  LUKS password at its screen". Switching Boot SSH off yourself needs no Tang check. Add and the first questions never write
  `unlock.ssh`: it is a person's word alone. The one exception is a rented master in a network whose `defaults:` switch Boot SSH
  off: it gets `ssh: true`, as nobody is at its screen.
  `secrets/unlock_controllers.installed.json` has the controllers' keys in each boot system.
  `unlock.boot_ssh_off` removes the SSH server, its login keys, its host key and the tunnel key from the boot system.
  On CoreOS and uCore this takes effect at the next boot. The previous deployment keeps it until the next OS update. Every
  apply looks again, so a deployment of before that is back (a rollback, a power cut before the change was written) is cleaned.
  On Debian and Armbian every kernel's boot system is made as set, on or off, not only the newest one's: each image carries
  a mark of what went into it, and an apply makes again the ones without the mark of now (`unlock.BOOT_IMAGES`). An image is
  right only when update-initramfs said so and lsinitramfs read it whole; on an Armbian board its uInitrd is that image too,
  and `/boot/uInitrd` is the one of the kernel `/boot/Image` names (made last). A kernel's that could not be made, a full
  `/boot`, is named with why; the apply ends failed and the machine counts as changed, so the next apply, `--changed` too,
  tries again, and an update does not restart it while the kernel it starts is one of them (`unlock.images_left`). One boot
  system is made at a time: kiwi-server's scripts hold a lock from their first step, and every other mkinitramfs, apt's too,
  takes it (`unlock.LOCK_CONF`). Turned off, no image and no `.bak` copy of one keeps its SSH server.
- **Self-unlock**: its TPM, *Self-unlock once* or *Self-unlock for updates*, for hours ([Self-unlock](self-unlock.md)).
- **The LUKS password** at its console, always. It is in `secrets/luks/<host>.key`.
- A master at a hosting provider reaches no Tang server at boot: a tunnel into its initramfs brings one (`unlock.via`,
  openers below). Machines at another site ask through the master, which passes the Tang port on.

## When it may unlock: one setting

`unlock.at_boot`, *At boot*, for each machine and each PC; under `defaults:` for the whole network. A machine's own setting counts,
then the network's. For a PC or laptop its VPN groups' (`defaults.unlock.groups`) comes between the two.

| At boot | Unlocks without a person | Waits for *Unlock disk* |
|---|---|---|
| **Automatic** (`automatic`, the default) | after every restart | |
| **Planned restarts** (`planned`) | after a restart that Kiwi made: an update, Reboot, Power on | after a power cut, or a restart at the machine |
| **On demand** (`on-demand`) | | after every restart |

- **Pause automatic unlock** (`unlock.paused` under `defaults:`), one switch for the network: every *Automatic* machine acts
  as *Planned restarts* while it is on. It changes no machine's setting.
- **Unlock disk** unlocks any of them, whatever is set: a machine that waits now, or one that runs at its next restart,
  for `unlock.minutes` minutes (5). For one machine or for several; several are unlocked in the order they need each other,
  the machine with the Tang server first (**Unlock all**).
- **Reboot** and **Power on** by a person unlock too: the tick *Unlock it too*, on by default, also for *On demand*
  (`--no-unlock` without it). It is Unlock disk pressed before the start.
- An update that the control node starts by itself is no person: a machine set to *On demand* is not rebooted for it. Its
  update waits and says so where waiting things show (Overview, the machine: *Reboot needed*, with Reboot and *Unlock it
  too*). The control node's own jobs never count as a person's tap. The update itself is done: the job ends well, the machine's
  line is *Reboot pending*, and its last words are "Updated. Reboot NAME when somebody can unlock its disk." A reboot held for
  another reason (its backup, silent Tang servers) ends the job as failed.
- **On demand with Self-unlock for updates** (the owner, 25 December 2026: "self-unlock should win in that case"): an update's
  restart goes ahead and its TPM opens the disk; every other restart waits for Unlock disk. Its line says both:
  *On demand, updates by TPM · via lime*. Self-unlock stays a setting of its own, off by default, "a rare case".
- A **Tang server's own switch** (`tang.stopped`) makes it silent for every machine it unlocks. Unlock disk still works.

Nothing of this touches a disk, so it holds for a machine that is off or stolen as well.

### A VPN group for some hours

The owner (25 and 29 December 2026) has computers for secure development in one VPN group, On demand. While he works on them he starts
a time: *Automatic for 8 h*, or 1, 4 or 24 hours, or until he switches it off. Until then they unlock after every restart. *Stop* ends it.

- It is for the PCs and laptops of the group (`clients:`), at the group's members of now. **Never for a machine**, also when
  a machine has an address of the group.
- A running time counts above At boot and above the pause: a person started it for these computers. Of several groups the time that
  ends last counts. It gives the Tang servers' keys only, never the emergency key.
- `defaults.unlock.groups: {secure-dev: on-demand}` is At boot of the group's computers. A computer's own At boot counts before it, and
  setting the group's never changes it: the row then says *2 of 3 On demand*. In several groups with a setting the strictest
  counts (On demand, Planned restarts, Automatic).
- The groups are the ones the VPN server has: a fleet file that names none has the app's own (`tangkeys.vpn_groups`). If they cannot be
  read, no list is sent and the Tang servers keep theirs. A computer whose VPN address cannot be read gets no time, and the strictest
  At boot it could have.
- The button is there while Tang would open at least one computer of the group: its disk is bound, enough of its Tang servers are on, and it is
  not Automatic already.
- **The Tang server ends the time itself.** Its list names such a computer `NAME@UNTIL`, and the signed line has the control node's time
  now. The Tang server counts the rest by its machine's uptime. So its clock does not matter, and the time ends without the
  control node. It ends with the look of every minute before the end, at most 65 seconds early and never late.
- The same end told again never makes a time longer, and none is longer than a day.
- **Two lines for one list.** The control node's answer to a machine's report always has the line of every release, `tang`, with the names
  that have no end. While a time runs, a second one follows, `tang-until`, with all names, the ends and the time now, signed
  too. A Tang server's machine takes the second where both are there. After an update the control node is newer than its machines
  until their next apply: their script reads the first line, so Automatic goes on, and the group waits there until the apply.
  A newer script takes the first line alone as a list without times.
- **Only the control node's word begins one.** After a restart of its machine a Tang server answers for these computers
  with the control node's next answer, about a minute later. It never does so by its own list or another Tang host's: somebody may
  have pressed Stop meanwhile. Another Tang host's newer list can end one.
- Start and Stop are no job, because a job waits for the ones before it. The time is in what the network remembers
  (`.kiwi-state.json`, `unlock_groups`), beside the minutes of Unlock disk. A network backup does not bring it back (on the control node
  or with `kiwi-server restore`), another computer's copy cannot send one, and a restored network starts none before it is published.
- A computer that comes into a group or leaves it: the Tang servers are told at once if the group has an At boot or a time runs.
- Who may: as Unlock disk, an operator. The group's At boot: an admin. Activity has who, which group and until when, and who pressed Stop.
- What stays: a Tang server that is cut off from the control node hears a Stop late, as every change (*Not heard yet*). While
  the control node does not answer, nobody can press Stop; the end holds. If the control node's own clock is set back by less than two
  minutes and the Tang server's machine restarts then, the time is that much longer. Set back by more, the control node takes the time as over.
  A Tang server in a virtual machine that its host pauses does not count the pause: without the control node the time ends that much
  later. With it, the first answer after the pause ends it.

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
- **A machine's disk is bound to its old Tang servers until it is bound anew.** Save changes its settings, not its disk:
  the control node keeps the binding last applied to each machine (`secrets/tang_bound.json`, noted before a Save of Disk
  unlock settings) and a Tang server's list keeps the machine while its settings or that binding name it. The record changes
  when a bind worked: an apply's bind, or the machine's report that its agent bound the disk to the Tang URLs its settings
  name. PCs bind with the LUKS password the network keeps and are not on that record yet.
- **The list is numbered and signed.** The control node numbers each Tang server's list and signs it with the key of that
  Tang server's machine, the one it signs the machine's pieces with. A Tang server never takes a list with a lower number
  than the one it has. The lists come with every answer to its machine's report, and at once over SSH after a change.
- **A Tang server that was off when a setting changed** does not answer by an old list: after its start it is silent until it
  has the newest one, from the control node's answer or from another Tang host of its site. Only when it reaches none of
  them for 90 seconds (a power cut took them all) does it go by its own list, and only if that was confirmed within a day.
  Until a Tang server has heard a change, its row in Disk unlock says so: *Not heard yet: a restart goes by its old list*
  (the number in its machine's report is below the newest one the control node gave it: `control.heard_of`).
- **Another Tang host** serves the signed lists it has, read-only: it takes nothing in but the request, only the site's
  Tang hosts reach it, and its answer has a size limit. The reader checks the signature and the number before it uses
  anything, so the way there needs no trust. Built so: the control node's answer to a Tang host's report carries the lists of
  the other Tang hosts of its site and LAN too, each signed with that host's key; the host keeps them on its disk and
  `kiwi-tang-lists.socket` gives them out on port 7591 (systemd: only those hosts' addresses, 64 KB, nothing read; the
  host's firewall opens it to its LAN; uCore's firewalld opens it, and the socket answers only those hosts). A Tang
  host that starts and is silent asks them once a minute until it has its list or its 90 seconds are over.
- **Emergency key**: where more than one Tang server is required, the disk has a second binding, to a second key of its own on
  each of them, any one enough. It answers only after a person's Unlock disk or *Unlock it too*: opens = (N of its Tang
  servers) or its emergency key on any of them. A planned restart does not open it: every required Tang server must give
  its key before the reboot, else there is no reboot. Where one Tang server is enough, the first key does it.
- A machine stolen: removed, its keys are gone from every Tang server (`gone`; one that is away loses them before it makes a
  key for that name again), and a new machine of its name gets keys of its own. A machine whose disk was copied: a new key
  for that machine alone, on each of its Tang servers (`rotate tang MACHINE`). `clevis luks regen` is not used: it binds to
  the general key.
- **Rotate keys** of a Tang server (`rotate ring`): every machine bound to it gets a new key of its own there (`new`), and its
  disks, data disks too, are bound to it with the LUKS password. A binding made anew is proven while the Tang servers answer
  for the machine for two minutes, also where its At boot keeps them silent ([Data disks](disks.md)). Bound is what the
  disk's Clevis tokens say. With an emergency key Clevis opens the disk by either part of its policy and does not say by which: so
  the part with the required Tang servers is asked alone, on the machine itself (`required_open` in `luks.TANG_ROOM`), and the old
  binding goes only when that part opens. The control node's scripts, the machine agent and Kiwi Agent do the same. The key
  before goes when that machine is bound anew (`done`); the old general keys go at the end, never a machine's link. A machine that is away waits and opens with its key before meanwhile. PCs keep their keys in a
  rotation: Kiwi Agent binds a PC anew only while its key answers.
- **A PC or laptop whose disk was copied** (`rotate tang NAME`, 30 December 2026): a new key on each of its Tang servers (`new`), which
  its next profile names. Kiwi Agent binds the disk to it by the binding it has and says which policy the disk is bound to
  (`bound_to`, agent 76). Only then does the control node take the key before out (`done`). A rotation that was cut off
  before every Tang server had its new key goes on with the next report of that PC. The key before goes with the first report of the
  new binding, usually within two minutes, also when *Away from home* went off meanwhile or the disk gets no second slot. A Tang server
  that is off then keeps it on itself alone and is asked again every ten minutes. When its policy is another one by now, the control node
  compares the disk with the keys that the Tang servers have now, every ten minutes. Until then both answer as one, so a PC that is away
  keeps opening. Its page says what it waits for.
- A power cut in the middle of a new binding leaves two of them on the disk. The next apply keeps one that opens the disk and removes
  the others before it makes a new one: a header of 16 KB has no room for a third. Where the bindings cannot be
  listed after that, no other one is made.
- A data disk's Tang servers are asked first, with a value sealed by the new policy (`tang_answers`): while a required one is away, no
  binding is made and the header is not written, however often the control node tries again. They answer for the machine for these two
  minutes, also beside a Tang server that reaches it by a forwarded port alone. A first binding that is not proven after all is removed.
  Without a proven one the disk keeps its key file until the next apply. (The machine agent and Kiwi Agent do not ask first.)
- A LUKS1 disk without a binding makes `clevis luks list` fail: it counts as one without a binding (`unlock.BINDS`); any other disk that
  cannot be read is left as it is. The header of a LUKS1 system disk has no tokens, so its apply cannot note the keys of its binding:
  the machine agent takes a binding with the right Tang servers for right at its first look, and notes the keys then.
- A Tang server that stands twice in `unlock.rings` counts once (`config.disk_unlock`); a number of required servers that was right
  only with the repeat becomes the number of servers there are. The file is left as it is; a changed list with a repeat is refused.
- The general key stays for the control node's secret store (`unlock.control`).

Tried on 25 December 2026 with our Tang image and Clevis: a key out answers nothing at once, without a restart; back in, the
disk opens after 0.2 s; at boot Debian 13 and CoreOS 45 went on by themselves after minutes of silence. The LUKS header has
12288 bytes: one of two Tang servers takes 4959 (everything in it counted), both required with the emergency binding 9187,
Self-unlock 1363 more. The dedicated Tang server of 23 November (its Tang servers *and* one of its own, stopped or running)
took 8299 and hung on one machine; it is gone.

## Automatic without Tang: the control node sends the LUKS password

If Boot SSH is on and the machine may unlock now, the control node can send it the LUKS password when Tang
does not unlock it. Where it can do this depends on whether the machine has Tang servers.

- **It has Tang servers, and they are silent**: only on the control node's own LAN (an address at home that is not its VPN
  one; where the control node's LAN is not known, an address at home), never through a tunnel, never to a public address.
  Tang servers that answer the control node get a minute first.
- **It has none** (the master of a first network, at a hosting provider): the control node sends it over the Internet, only
  to its boot system's SSH host key on record (`kiwi-key-only` guards it, Openers below). Its row says so: *papaya sends it
  over the Internet*. A Tang server for it keeps the LUKS password off the Internet.

**Not** sent when

- more than one Tang server is required: that was set on purpose;
- a person switched its Tang server off;
- it has a leash (`unlock.leash`): it rebooted to be locked;
- its At boot, or the pause, says that it waits.

Its row says afterwards which way opened it.

## Planned restarts

The control node does before the restart what Unlock disk does, without the emergency key, for the machine's minutes but at
least 15 (a big server takes minutes to start), and takes it back when the time is over. *Automatic* while the pause is on
is the same.

- **A restart the control node makes** (Reboot, an update): it opens first, then restarts the machine.
- **The machine's own maintenance window**: before its reboot it asks with its report; the control node opens for it; the machine
  reboots once `clevis luks pass` really gives its key (`kiwi-rings-answer`), and otherwise stays up until the next window.
- **The control node itself**: the same, by the second Tang server. Without one nobody can: it waits, or
  uses Self-unlock for updates. Its row says so.
- A machine without Tang servers: the control node says `opens` as below and sends the LUKS password.

An unexpected restart sends a message in every case, a planned one is quiet:
*quince waits for unlock* / *Restarted 04:12. Tap to unlock.* (the tap opens its page with Unlock disk), or *quince restarted* /
*04:12, not planned. Unlocked by Tang.* (the Tang host is not named: its log cannot say whose request it answered). Machines
that restart in the same look come in one message: *3 machines restarted* / *04:12. Waiting: lime. Unlocked: quince, lychee.*
A machine told as waiting is not told again when it comes back from that restart, and one opened through Kiwi (Unlock disk,
the control node's LUKS password) was told then (health.restarts, Control._restarts_due). The time and, where known, the reason of the restart stand on the machine's page
beside its log, so that a person can look before he unlocks.

## A machine that waits

- It says **Waiting for unlock**, never Suspended or unreachable, with the button **Unlock disk** on Overview, in Machines,
  on its page and in Disk unlock; the Recovery plan leads there. The same in the page, Kiwi Server, Kiwi and the CLI.
- The state is there within seconds of the control node knowing it: no test of 90 seconds first.
- After the click one line, once: *Unlocking quince…*, then *quince is unlocked. It boots.*, *quince unlocks at its next
  start, until 04:25*, or *quince did not answer. Try again, or its screen.*
- The CLI never ends with "type the LUKS password at its console" while Boot SSH can take it.
- A message on the phone when a person is needed: *quince waits for unlock* / *Restarted 04:12. Tap to unlock.*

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

The same rows, from one function (`unlock.picture`), for the CLI (`kiwi-server unlock NETWORK` without a machine), the
control page, Kiwi Server and Kiwi for Android (`GET /api/unlock`). Words as the owner gave them (25 December 2026): who
and how in one line, real terms, *restart* and never *power cut*, no colour for what a person chose, no internal Tang
names, at most four rows inside a machine, every line under a title 50 characters or less.

```
quince waits for unlock                     [Unlock disk]      (top, only while one waits; Unlock all for several)
Restarted 04:12. On demand.

After a restart                                                (top, otherwise)
Tang unlocks 4. quince waits for you.

Pause automatic unlock                              (off)      (the network's switch)

VPN groups
secure-dev  2 PCs, 1 laptop · On demand               [Automatic for 8 h] ⋮
office      2 PCs · Automatic until 17:12 · mira      [Stop]

Machines
papaya      via lychee or lime                        Tang
lychee      via lime and medlar                       Tang
quince      On demand · via lychee or lime            Tang        [Unlock disk]
medlar      via papaya                                Boot SSH
sorbet      via papaya or lime, by tunnel             Tang
damson      Manual                                    Boot SSH
```

- A VPN group with PCs or laptops is a row (`unlock.group_rows`, `ui.unlock_group`). Inside, each computer by name and one chip: *Tang*,
  *Tang off*, *LUKS password* or *Not encrypted*. Where its computers are not all On demand the line counts them (*2 of 3 On demand*), and
  ⋮ has *On demand* for the group. A network without such a group shows nothing of this.

- While a machine waits its chip is *Waiting for unlock*, with the button.
- *Planned restarts*: the line begins with it; while the pause is on, Automatic machines say so too.
- Inside a machine, the ways in the order they are tried: *At boot* (the three values, one line each); 1 *Tang*
  (`lychee or lime, 1 needed`); 2 *Boot SSH* (`Off: Tang unlocks it`, `If Tang is silent: LUKS password from papaya`, or `Not used: both Tang servers are
  required`); 3 *Self-unlock* (`Off. TPM: once, or for updates`, opening to *Self-unlock once* and *Self-unlock for
  updates*, `TPM. Not safe if the machine is stolen.` and the hours); 4 *LUKS password* (`Always works at its screen`, Show).
- **A row that says how a thing is set is where it is set** (the owner, 25 December 2026: "where do I set it?"). Its
  controls are the Settings tab's fields, the same keys and the same checks (`unlockset.py`; the page's `/unlock/set`, Kiwi
  Server's `unlock_set`, both through the machine's Settings form and `validate`); both places show one value. *Tang* opens to
  each of the network's Tang servers with a switch (`unlock.rings`; its own is no choice: *This machine: it cannot unlock
  itself*), *Required responses* (`unlock.threshold`, 1 to the number picked) and *Reboot on Tang loss* (`unlock.leash`: Off,
  5 to 60 minutes; it needs a Tang server on its LAN). *Boot SSH* has its switch (`unlock.ssh`); turning it off says first
  what stops working. On CoreOS and uCore it opens to *Allowed networks* (`unlock.ssh_from`): the VPN and its LAN with a
  switch each; any other is typed on its Settings tab, one click away. A choice that cannot work (more required than picked,
  turning off one of two required Tang servers) is refused in words, and nothing is saved. Like every setting it waits for
  Apply, which binds the disk anew: the machine's row says *Not applied*, with Apply. Tang URLs and the minutes of Unlock
  disk stay on the Settings tab.
- **Tang servers**, one row per machine that runs one, with its switch: `lime  Unlocks papaya, lychee and sorbet`, and
  when off `Off: papaya, lychee and sorbet wait for you`. One on a disk that is not encrypted says *Not encrypted: its Tang
  keys are readable*. One that has not heard a change says so.
- Last line: *Machine stolen? Rotate the Tang keys.* with **Rotate keys**.

## The first-run wizard and every Add

One field, *At boot*, with the three values and one line each, in the first-run wizard (the network's default) and in every
Add (new machine, adopted Debian, rented server, install media, PC), in the page, Kiwi Server, the CLI and the API that Kiwi
for Android uses.

- The first machine of a site has nobody there to unlock it. It is never called Automatic: *First machine here: you unlock
  it in Kiwi*, and *A second machine here adds Tang for this one*. The second machine gets the second Tang server without
  being asked (`rings.plan`).
- Another site with two encrypted machines: the same rule, a Tang server on its second machine.

## PCs

A PC is bound like a machine: its Tang servers (`unlock.rings`, any number required), a key of its own on each, the emergency
key where more than one is required, the same *At boot* and the same Unlock disk. Its LUKS password always works.

```
opens = (N of its Tang servers, while they may answer for it)  or  its emergency key
```

- Several required Tang servers on machines that must be up for the PC to boot say "everything runs": a missing one makes it wait,
  and Unlock disk opens it anyway.
- Kiwi Agent binds the disk and keeps the binding right (`clientagent.unlock_tree`). It takes no part in when the PC may unlock:
  that is the Tang servers' folder. Where its Tang servers lost their keys, the old binding opens the disk no more: it binds with
  the LUKS password that the network keeps for a managed PC, once the new keys answer. Another PC's person binds it once more
  (`kiwi-client-agent bind`).
- Kiwi Agent removes a PC's binding only when its profile says so (`unbind yes`: no Tang servers in its settings). A profile without a
  policy means that the control node could not work it out: the binding stays, and no new one is made before the next profile with a
  policy (`unlock.hold`). An agent older than 75 still takes a missing policy for no Tang servers. It gets its profile all the same, and
  with it the newer agent: held back, it would get no VPN change either until the policy is known, which can take until a person corrects
  the settings (a Tang server that no machine runs, more required than named, no static address and no `unlock.via`). The binding for
  away from home goes the same way: only `unbind_away yes` removes it.
- Before a new binding Kiwi Agent notes the disk's key slots, the policy and the binding to be replaced (`unlock.before`). The note goes
  only when one binding is left, also after a Clevis call that failed. After a power cut in the middle it keeps the
  new binding when the old one is gone, or when its Tang servers open the disk now; else the old one, when that opens it. When neither
  does, both stay, and it asks again after five minutes. Where the disk was unbound and only the notes are left, they go. While a profile
  is applied, none counts as applied: one that was interrupted is applied again.
- The slot for away from home is noted for itself (`away.slot`, and `away.rollback` before it is made). It never counts as something a new
  binding left, as another way to open the disk, or as proof that the network's old LUKS password may go: On demand nothing answers for
  it, and it goes with its switch.
- Not solved: a PC's Tang server that its settings no longer name stops answering for it at once, before the PC has its new binding; and
  with a LUKS header of 16 KB two required servers with the emergency key leave no room for a new binding, so the old one stays
  (seen together in the lab, 31 December 2026: the PC then asks for its LUKS password). Installs since 30 December have a larger header.
- To bind the disk anew Kiwi Agent needs the binding it has, also On demand: while a reporting PC is bound to an older policy than its
  profile has, the control node lets its Tang servers answer for it for ten minutes, three times at most for one policy in one network, and no longer than until it is bound (`Control.pc_bind_tick`).
  One that a person bound by hand counts as bound once its Tang servers opened the disk (`unlock.unproved` until then): the key before goes on that report. Only a report of the PC itself begins that, signed with its key
  and not older than a minute: it runs and is unlocked. A rotation alone opens nothing for a laptop that is off.
- A PC waits when its key was asked for in vain and it has not reported since (`clientagent.waits_for_unlock`). It says so where a
  machine does: Overview, its row, its page and Disk unlock, each with **Unlock disk**. *Unlock all* never opens a PC or laptop, since
  it may be a stolen one.
- Away from home a laptop asks for its LUKS password unless you choose a public Tang server for it.
- **Boot SSH** is off by default. An admin can turn it on for one encrypted PC under *Settings → Disk*.
  The signed profile supplies only the network's public unlock key.
  The PC reports its SSH host key under its own signature.
  The control node keeps the key in `secrets/pins.json` and sends its fingerprint as `boot_ssh_pin` in the profile.
  A new key in a signed report replaces it. The audit log records the change.
  The network keeps the old unlock key until every PC that needs it confirms the new key in all its boot images.
  When the switch is off, the profile asks for removal until the PC confirms it.
- At home, connect the PC by cable. An operator or admin presses **Unlock disk**.
  The control node lets Tang answer first. If the PC still waits after 20 seconds, it tries SSH once.
  A PC without a Tang server gets the SSH attempt at once.
  The control node uses the private LAN address of the last signed report and checks the host key.
  It sends the LUKS password on standard input to `unlock`. The next report confirms that the disk is open.
  A planned restart or a VPN group's *Automatic* setting never sends the password.
- Proven in VMs first (19 November 2026): a Debian desktop (GNOME) and Fedora Silverblue
  (`tests/drills/desktop-clevis-vm.sh`, `desktop-silverblue-vm.sh`).
- No TPM, except for one restart when an admin turns it on: [Self-unlock](self-unlock.md).

## Away from home

A laptop in a hotel unlocks by the Tang server at home (backlog 461, 30 December 2026). The master forwards a public port and holds no key.

```
Tang servers
papaya      Unlocks lychee, quince and laptop                    [on] ⌄
  Publicly available   For laptops away from home, through sorbet       [on]
  laptop                                             [On demand          ▾]
  desk-2                                             [Off                ▾]
```

- **One switch at the Tang server**, off by default (`tang.public`, `kiwi-server ring FLEET NAME public|private`). It starts a second container
  beside it, `kn-tang-NAME-public`, with a folder of its own and the same key script. **It has the keys of the chosen laptops and no
  other**: never a machine's, never a general exchange key (`away.py` takes `clients:` only). A stolen Tang server opens nothing through it.
- **Away from home** of each laptop (`unlock.away`, `kiwi-server unlock FLEET LAPTOP --away …`): Off, On demand, Automatic, or Automatic for 1,
  4, 8 or 24 hours and then On demand. On its page and under the switch. Nobody is chosen when the switch goes on.
- **On demand opens only by Unlock disk**, for five minutes at most: a planned restart, a proof of a binding and a VPN group's hours count
  at home only. The key goes 20 seconds after its first answer (`public.sh`; Clevis asks twice, through two masters): whoever has a copy of the
  LUKS header has that time and no more.
- Its Tang key names the laptop that waits, wherever it is: it asks for `/rec/THUMBPRINT`, and the Tang server's machine reports the name. Asks
  only the public part: *Away from home*.
- **The masters** (`vpn-server.unlock_public`) forward one port for all laptops, from any address, with a limit for each address by itself. Each
  master with a tunnel of its own to that machine does. The forward of the machines (`KIWI_RELAY`) stays as it is.
- **Off, removed, stolen:** the key is gone from the public part at once, and the minutes of an Unlock disk with it. If that machine cannot be told, the masters close the port
  within 5 seconds (`public.ports`, over SSH, no restart) until it has confirmed. An apply does not open it before. The control node tries again
  every five minutes (`Control.away_tick`).
- After a restart the public part answers nobody until the control node has told it whom. The home's part may go by its own list
  after 90 seconds, this one never.
- The switch cannot be on: on a master, on a machine whose disk is not encrypted, and without a master that has a public address and
  reaches it. A PC that requires several Tang servers has no room for the binding in its LUKS header (11,674 of 12,288 bytes are taken).
- **On the laptop** Kiwi Agent binds a second LUKS slot, the highest free one (31 with LUKS2, 7 with LUKS1): the home's is tried first and never
  touched. A LUKS header without room keeps the home's slot; the row says *LUKS header full: LUKS password away from home*.
  A new binding for home may take the room of the one for away, once a key of the disk is proven and only when that is enough.
- **A power cut while the binding for away is replaced:** Kiwi Agent notes the new slot and its Tang servers before it binds. At its next run it removes the
  new one, or keeps it when the old one is gone already. It removes no binding that names other Tang servers.
- **The boot system's part comes first, the slot after it.** With the slot alone, a start at home would ask for both in turn. A computer whose boot
  system gets no such part (neither initramfs-tools nor dracut with NetworkManager) gets no slot: *Not with its boot system*.
- **Its token has the number of its slot** (LUKS2). Debian's boot system asks in the order of the tokens, and after a new key for home the one for
  away from home was asked first (lab, Debian 13, 1 January 2027).
- **Automatic: a new binding opens the disk before the one before it goes**, when the master's address answers from where the laptop is. When it does
  not answer, and On demand, the first start away from home proves it.
- **In a LUKS header without room** the one before goes first, but only after the new Tang server answered: with the key itself when it is Automatic, On
  demand with the signature of the policy's keys. Else both stay as they are, and it is tried again.
- **The agent removes the binding it made, not a slot number**: it keeps the sum of its token (`away.token`). A binding that a person put into that slot stays.
- **The binding goes only when somebody switched it off.** An empty policy file is no such word. When the settings of a machine cannot be read, the control node does not know whether
  a Tang server is publicly available, and the disk stays as it is.
- **In its boot system** (`awayboot.py`) a loop runs beside Clevis's own while the password is asked for. It tries only the slot for away, and nothing while a
  Tang server at home answers. A typed LUKS password never waits for it. Debian: by the cable, and by a phone's USB tethering in a network
  namespace of its own (`cdc_ether`, `cdc_ncm`, `rndis_host`). Fedora: both by NetworkManager, which the loop starts.
- **An OS image** (Bluefin, Silverblue, phoenix-desktop) keeps the boot system it came with. Clevis there asks for both slots in turn, the first
  time before there is a network: in the lab the public port opened the disk at home in some starts, and away from home a start could take more than two
  minutes. So its disk gets no slot for away, and *Away from home* says *Not with its OS image*. The slot is bound by itself after the first start with an image that brings
  Kiwi Agent's part of the boot system.
- **At home nothing depends on a master or the Internet.** The slot for away is left alone while the LAN may still come: 6 s for a card without a
  link, 15 s for a cable without an address (Debian 20 s). After that a phone's turn comes, so a dock or a cable to a NAS ends there too.
  Clevis starts without waiting for Kiwi Agent. If a master is slow, Kiwi Agent also tries the home slot.
  Clevis's own loop asks for both slots in turn. So with a phone connected, or when the LAN gets its address between the two, the public port may
  open the disk at home too. That start is no slower, and the port answers only as *Away from home* says (lab, Fedora 45, 31 December 2026).
  On Debian it gives Clevis 15 seconds on the cable. A local Tang server needs no default route on either IPv4 or IPv6.
- **The running system gets its cards back without our addresses.** systemd ends Fedora's NetworkManager together with the loop. A card that kept its
  address counted there as set up by somebody else: no DNS servers, and the person's own profile was not used (lab, Fedora 45, 2 January 2027).
  A system whose root is on the network keeps its cards as they are.
- **Every PC bound to a Tang server gets that part**, away from home or not: Fedora's boot system has no network of its own, so such a PC never
  opened by itself at home. It goes with the binding.
- **Which computers are offered** under the switch: those whose SMBIOS chassis type is portable. Any other has *Away from home* on its own
  page, and is in the list once it is chosen.
- **The boot system knows the slot for away by its address**, `http://away@MASTER:PORT` in the disk's binding. Tang takes no notice of the `away@`. So a
  Tang server at home may have any name and port.
- **Two Tang servers can have the same public port**, as it comes from the name. The switch refuses the second one and names both.
- **The switch goes off** while a laptop is away for weeks: the masters close the port at once and the public part answers nobody. Its folder keeps the keys, so
  after the switch is on again the laptop's slot counts as before; if the laptop reported meanwhile, its slot is gone and is made anew. A
  laptop that is removed, or set to Off, while the switch is off loses its key there before the part answers anybody again.
- **A removed laptop** keeps its slots: nobody answers for them, only its LUKS password opens its disk. `sudo kiwi-client-agent leave` on it takes them out.
- A laptop that waits On demand at home asks the public port too (Clevis tries every slot) and gets nothing there.
- Whole starts of a laptop: `tests/drills/away-boot.py`; its slots with the real Clevis: `tests/drills/away-slot.sh`.
- A stranger can get only the signed public keys of the laptops chosen for this server.
  Someone sharing a laptop's public address at a hotel can slow it down.
  Someone with many addresses can keep it out. The laptop then asks for its LUKS password.
  A listener can learn the thumbprint and make the laptop appear to be waiting.

## lime: an encrypted Armbian disk image

Armbian's build framework can build a disk image with an encrypted root (`CRYPTROOT_ENABLE`,
dropbear in the initramfs). kiwi-server would build the disk image per board instead of
downloading it, in a VM (it needs root for loop devices), and write the first boot in as now.
The option has had bugs on some boards: it needs a try on lime first. Until then lime is not
encrypted and is no opener.
