# Encrypted disks by default (design, 16 November 2026)

The rule: every machine's disk is encrypted. A machine without encryption only when its owner
chooses it, and then every place that shows the machine says so.

## What there is

- NBDE (Network-Bound Disk Encryption: Clevis binds each disk to Tang servers, which unlock it at
  boot): Tang servers (the `tang` module), `unlock:` per machine, the LUKS password for the console
  in `secrets/luks/<host>.key`, `kiwi-server unlock`, the controller Tang server `operator` on the
  controller (the computer with kiwi-server), the master's Tang port forward for machines behind
  NAT (docs/security.md, control-plane.md).
- The control node unlocks a machine that waits at boot without a person: it forwards a Tang server
  to it, at most twice a day (the runbook).
- The test network: every machine encrypted, written into the fleet file by hand. Two power cuts:
  all back by themselves in about two minutes.

## What is missing

1. First-run setup, `add`, the control page and Kiwi Server write no `unlock:`. A new network is
   not encrypted unless someone edits the fleet file.
2. The starter stick installs CoreOS without LUKS, and a running CoreOS cannot be encrypted
   afterwards: adopting such a machine refuses `unlock:`.
3. Nothing says when a machine is not encrypted.

## Proposal

**Which Tang servers, chosen by first-run setup and `add`:**

- The control node serves the Tang server `home` (the `tang` module goes on it). Every other
  machine at home binds `home`. Its Boot SSH is on by itself until Tang has unlocked it at a start ([Disk unlock](unlock.md)).
- The control node cannot unlock itself. It binds, as far as they exist:
  - `house` on a second machine at home (added when there is one);
  - `away` on the master, which answers only to the home's own address (the master's Tang port
    forward, `vpn-server.unlock_relay`, already does this for Tang servers at home). A stolen
    machine elsewhere gets no answer;
  - `operator`, the controller Tang server on the controller (the computer with kiwi-server),
    while it is on.
  One of them is enough. A network with one machine at home and no master has none of them:
  after a power cut that machine waits for its LUKS password, and first-run setup says so.
- A master at a hosting provider binds `home` through a forwarded port, as sorbet does: the control
  node unlocks it after a reboot without a person. This replaces the decision of 10 November ("a
  master without LUKS"): its reason was that every reboot needed someone, and the control node now
  does it. A RAM master keeps nothing on its disk and stays as it is. CoreOS needs 4 GiB to encrypt
  its root, so a smaller VPS gets Debian.
- Debian machines get `debian.encrypt: true` as well.
- The order: a disk is bound when its Tang servers answer. A machine whose Tang servers do not exist
  yet (the master, installed before the control node) is unlocked with its own LUKS password until
  the next apply after they do, and `kiwi-server next` does that apply.

**The starter stick installs encrypted.** CoreOS unlocks its root at boot only through Clevis,
and there is no Tang server yet when the starter stick installs. So the starter stick binds a
stand-in. Adopting the machine (or "Set it up" for the first one) adds the LUKS password and Boot SSH. After
the next restart, which is the first one with Boot SSH, the control node binds the network's Tang servers and
removes the stand-in. (Until 30 December 2026 the first apply removed it at once. Boot SSH was only staged then:
after a power cut the disk opened with neither.) Debian's one-time LUKS password works the same way today.

Tried in a local VM, 16–17 November (`tests/drills/standin-vm.sh`):

- Clevis's `null` pin: not possible. CoreOS's initramfs has only the `tang`, `tpm2` and `sss`
  pins; Ignition fails.
- **The machine's TPM as the stand-in: works.** Installed with the root bound to the TPM, it
  came up by itself. Then, as a first apply does it (`unlock.bind`): the LUKS password added from
  the TPM's slot, a Tang server bound, the TPM's slot removed, `rd.neednet=1`. After that it was
  unlocked by the Tang server in 25 s, and with the LUKS password when the Tang server was off. The
  TPM unlocks nothing once that is done, so the decision "no TPM" stands, but for
  one restart at a time that an admin turns on ([Self-unlock](self-unlock.md)).
- A Tang server whose Tang keys are thrown away, for a machine without a TPM: not possible.
  Ignition asks the Tang server at the first start even when it is given the Tang server's
  advertisement, and waits for it forever.
- **So a machine without a TPM 2.0** (most PCs since about 2016 have one, often switched off in
  the firmware as "fTPM" or "PTT") is not encrypted by the starter stick. The starter stick says so
  on its screen and page: switch the TPM on in the firmware and start again, or type PLAIN (as ERASE
  today) to install without encryption. Such a machine can be installed encrypted later with its
  own install media from kiwi-server, which binds the network's Tang servers directly.
- CoreOS needs 4 GiB of memory to encrypt its root at the first start. With less, the same
  question as without a TPM.

**Without encryption only by choice:** PLAIN at the starter stick's screen (or its page's button).
`status` and the control page say for every such machine that its disk is not encrypted.

**Machines that run today without encryption** get the same warning. They become encrypted
only with a reinstall, which restores everything from the backups once.

## In two steps

**First (2.159.0):** the starter stick encrypts with the TPM or asks for PLAIN; adopting a machine
and "Set it up" swap the TPM for the network's Tang servers, or for the LUKS password alone when the
network has no Tang server yet; every machine whose disk is not encrypted shows a warning (status,
the control page's Home and the machine's page). The starter stick is the way getting-started.md
gives new people, so a new network from it is encrypted.

**Second (2.161.0):** kiwi-server's own install media for CoreOS and uCore encrypt too (Tang servers
when they answer at build time, else the TPM until the first apply; the install checks for a TPM
and 4 GB first); first-run setup and `add` choose Tang servers (the first machine at home with a
static IP address serves `home`, the others bind it); `encryption: false` keeps a machine plain by
choice. Tried in a local VM (`tests/drills/iso-encrypt-vm.sh`).

**Third (2.162.0):** the master is encrypted (Debian, as before on sorbet): first-run setup and
"Add a master" write `debian.encrypt` with SSH in its initramfs; its first start waits for the
one-time LUKS password of its install media, and `kiwi-server next` sees that (its initramfs
answers, its system not) and gives it; the first apply puts its own LUKS password in place. After a
reboot the control node types that LUKS password (the runbook), as it forwards a Tang server to a
machine that has one. Tang servers that do not answer yet at an apply are bound at a later one;
until then the disk is unlocked with its LUKS password.
Tried in a local VM (`tests/drills/master-encrypt-vm.sh`).

**The master binds `home` (16 December 2026).** Until then a new network's master had no Tang server, and the control node
typed its LUKS password at every reboot. First-run setup and "Add a master" give a rented one `rings: [home]` with
`via: {home: http://127.0.0.1:7500}` now: the control node brings the Tang server at home to it, and so does that Tang server's
own machine (openers, [unlock.md](unlock.md)) while the control node is away. The master is set up before that Tang server runs; as soon as it
answers, the control node binds the master's disk (`Control.bind_tick`, `unlock --automated on`); nothing else is applied. The LUKS
password stays, for a person and for the case that no Tang server opens the disk.

**A second Tang server at home (16 December 2026).** The second machine at home with a static IP address and an encrypted disk runs
the Tang server `house` (port 7502). The first machine binds it, so it restarts for its updates without a person; the master binds
`home` and `house`, and one of them is enough. Both machines at home off at once (a power cut) wait for each other: one LUKS
password, typed at a screen or sent by Unlock disk, opens one, and that one opens the other. Two Tang servers in one home do not
change what a thief of both machines gets; one machine carried away alone stays locked, which the first one did before too.
Networks that exist get both with *Set up* in NBDE (`rings.plan`, `kiwi-server unlock FLEET --tang`), which is there while a machine
waits for its LUKS password and a Tang server at home could unlock it, or with the next machine that is added.

**Then:** a Tang server for the first machine too (the master's, answering only the home's
address), and Debian machines at home. Both built: the Tang server `away` below; a Debian machine
at home binds Tang servers as a CoreOS one does (damson on kiwi2, 17 November 2026).

**The Tang server `away` (2.169.0).** First-run setup gives the master the tang module with the
Tang server `away` (port 7501) when there is a first machine at home; that machine binds it. (Since
2.333.0 only when the first-run answers say `master_ring: true`, and first-run setup does not offer
it: a master is usually rented and holds nothing that unlocks the home's disks unless its owner
wants that. Without it the first machine at home is unlocked with its LUKS password.) On the master
the Tang server runs in the VPN server's namespace, which publishes its port behind the gate of the
Tang port forward: only the addresses the machines last connected to the VPN from get through, so
the home's own address does and a machine carried elsewhere does not. A RAM master keeps the Tang
server's Tang keys with the network data (`targets/coreos_ram/live.py`, KEPT). A standby master serves no Tang
server. Tried on kiwi2: crumble serves it, damson (a Debian VM at home) is unlocked by it after a
reboot.

## How it is tried

1. In a local VM: CoreOS with its root bound to the `null` pin boots, then a Tang server is bound
   and the stand-in removed; it reboots and is unlocked by the Tang server, and with the LUKS
   password when the Tang server is off. (This decides whether the stand-in works on CoreOS at all.)
2. `starter-vm.sh`: the starter stick installs encrypted; `alone` and the adoption leave it bound
   to the network's Tang servers only.
3. A new test network from first-run setup: every machine encrypted, a power cut, all back by
   themselves.

## Data disks (2.167.0)

A new data disk (`mounts:` with a format word) goes into LUKS before its filesystem. On a machine that
opens with Tang servers it is bound to the same ones, with the machine's LUKS password in a second key
slot ([How a data disk is keyed](disks.md#how-a-data-disk-is-keyed)). Elsewhere its LUKS key is
derived from the seed (`disk/<where>` of the machine), so a machine installed anew unlocks it
again, and is kept in `/etc/kiwi-server/disks/` on the system disk, which is encrypted itself:
`/etc/crypttab` unlocks the data disk after the system's. A disk with data on it is left as it is
and reported by `status`.
