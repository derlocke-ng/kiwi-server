# Machines that keep themselves current (design, 7 December 2026)

This page says how a change reaches a machine without a person applying it. It replaces the
way kiwi-server has worked so far: one finished script per machine, made on the control node
and pushed over SSH. Built in 2.335.0: step 1, and of step 2 the bundles, the machine agent
that fetches and applies them, restarts that wait for the maintenance window, and the control
page's view of each machine. Built in 2.336.0: the machine's own OS settings (users, firewall,
update policy) through the bundles, with kiwi-stack and the machine agent itself. Built in
2.341.0: the three steps that needed SSH (the machine can replace an existing Clevis binding itself,
its SSH host certificate travels in its bundle, the backup servers learn their clients from it).
Built in 2.342.0: a machine's first contact from its install media. The steps at the end say the
order.

The owner, 7 December: the network is static in many places and needs steps by hand all the
time, and a machine's role script is a wall of long lines with its secrets in them.

## Before machines fetched their bundles

1. **Each machine gets a finished copy, and only a push changes it.** The role script holds
   every file of the machine. A machine cannot bring itself up to date; its machine agent
   reports and runs four kinds of job, nothing else. "Changed" means "the script would be
   different now", never "the machine is different".
2. **What a machine needs to know about the others is copied into it.** Every name of the
   network is in every machine's files; so are addresses, the master's public IP address, the
   addresses of the Tang servers (the servers that let the disks unlock at boot) and the backup
   clients. One changed fact is many machines to apply.
3. **The steps after the script need the control node's SSH session**: binding the disk to
   its Tang servers with Clevis, signing the SSH host certificate, telling the backup servers.

No other software does this for us. Looked at on 7 December and set aside: NixOS (a rewrite
of every machine), Headscale and NetBird (a server on the Internet that decides who joins),
Nebula, Uncloud, Komodo, Flight Control, OpenBao. The modules, the Tang servers, the install
media, linked networks and the control page stay as they are.

## How it works

![The control node keeps what each machine should run; the machine asks every minute, fetches what is new and applies it](../images/engine.svg)

**The control node keeps, for each machine, what it should run**, in two bundles:

- the **bundle**: the files of its apps, its systemd units, kiwi-stack and its settings. No
  secret is in it. It is signed.
- the **secrets bundle**: the files and values that are secret. It is encrypted with a bundle
  key that only the control node and that machine have. The bundle key derives from the seed,
  as the machine agent's key does, so a machine installed anew has it again. OpenSSL does it on
  both sides: it is on every machine already.

Each bundle has a checksum. A change to the network makes new bundles for the machines it
concerns. That is all the control node does with a change.

**The machine asks.** Its machine agent reports every minute, as today. The answer now names
the checksums the machine should run. When they differ from what it runs, the machine agent
fetches the bundles over the VPN, checks them, unpacks them beside the ones it has and runs
kiwi-stack on the folder (kiwi-stack reads a folder already: `kiwi-stack apply DIR`).

**What happens at once, and what waits:**

| A change that | Happens |
|---|---|
| needs no app to restart (a name, an address, a certificate, a Tang server's address, a file an app reads again while it runs) | at once |
| a person made to that machine's own settings | at once, restarts too: they asked for it there |
| restarts an app as an effect of something else (another machine's change, a module's new version, a rotated key) | in the machine's maintenance window (Sunday 03:30 unless set otherwise), or at once when a person presses *Now* for it on the control page |
| is the machine's first set-up | at once, all of it |

kiwi-stack tells these apart already (what changed, what an app reads again, what must
restart, what still waits). New is only that the restarts can wait.

**The machine says what it runs**: the checksums, what waits for its maintenance window, or the
step that failed. A run that fails leaves the machine on the bundles it had. The control page
shows this per machine; *Changes not applied yet* and its button go away.

**A machine that is off or cut off** misses nothing: it asks when it is back. A machine
starts its apps from what is on its disk, so it starts without the control node.

## The steps that needed SSH

- **SSH host certificate** (built, 2.341): the machine agent sends the machine's SSH host key with its
  report; the control node signs it and puts the certificate and the network's user CA into its pieces,
  the same certificate each time until 60 days before it ends or the key or the machine's names change;
  the agent puts them into sshd (checked against its own key, then `sshd -t`). The control node's own
  machine gets one this way too. `apply` still signs one over SSH as before.
- **Tang servers** (built, 2.341; lab-proven on CoreOS, 12 Dec 2026): a machine with the `tang` app reports the thumbprints of each
  Tang server's signing keys with its facts. The bundle of a machine whose disk opens with Tang
  servers names them in `kiwi/unlock/tree.json`: how many must answer, and each Tang URL with the
  thumbprint its key must have. When the URLs or the threshold differ from what its disk is bound
  to, the machine agent binds the disk again by itself: it opens with its present binding (`clevis
  luks pass`, so the old Tang servers must still answer), binds the new one (Clevis fetches each
  advertisement and checks it against the thumbprint), then removes the old one. No LUKS
  password travels in a bundle. When the old Tang servers no longer answer, or the header has no
  room for a second binding, its report says so, and an apply from the control node binds it with
  the LUKS password on record, as before. While the machine's Boot SSH is not known to be there, the bundle names them in
  `kiwi/unlock/keys.json` instead: its agent then binds new keys, and only when the disk is bound the same way
  (`kiwi/unlock/way`: servers, addresses, threshold, emergency key). A mark on the machine itself says the same when Boot SSH was
  taken out there. Everything else the control node does, which puts Boot SSH
  back first ([Disk unlock](unlock.md)). A machine that gives up a Tang server gets no new bundle while a disk still opens only
  with that one (`rings.unlocks_yet`): its other changes wait with it, until those disks are bound anew or it is applied alone. Not covered: forwarded Tang servers, SSH in the
  initramfs, the first binding (there is nothing to open with yet), and new keys of a Tang server
  at the same URL (`rotate ring`).
- **Backup servers:** a backup server's bundle changes when it gets a backup client, and it
  follows like any machine.

## A question

Built 29 December 2026 (backlog 724). An apply can stop with a question only a person can answer
(a backup that failed before a new version, data in both container runtimes). `applyask.py`
reads it and says what an answer is.

- The machine says the question in its report: `backup_waits=` from kiwi-stack's own list, `apply_ask=` from the newest apply in the role's log. When the agent's own
  apply asked, it keeps the question (`engine/asks`) before it goes back to the bundles it ran before.
- The answer goes by SSH, as two variables for the role script, or as the order `answer`. The order's target is the
  answer, so its signature covers it. An older agent refuses the order's name: an answer in a field beside `again` would have made it apply without it.
- The agent ties the answer to the two checksums that failed, deletes it before the apply begins and drops it after 15 minutes. Other bundles never get it.
- With an answer nothing is held for the maintenance window: `kiwi-stack held` would want the backup again.
- When an apply stops with a question, the agent waits after the first try. It uses the answer as soon as it arrives with a report.
  If that apply asks another question, the next answer brings the earlier one along, and the question says so.

## A new machine

Install media stay as they are: the OS, the machine's WireGuard config for the VPN, the
machine agent with the control node's name and the network's CA, no secret of an app. (Built, 2.342:
the media carry what puts the agent in place and its key; the first role's unit runs it once, after a
role that worked, and removes both.) At its
first start the machine reports, the control node knows it by its name and its machine agent's
key, and the machine fetches its bundles and sets itself up. No address on the Internet is
involved in this.

Bare install media do not carry the machine's own key (the security scan of 20 Dec 2026: a
stick in a drawer, or an install file somebody else took from the netboot node, held the key
that opens the machine's secrets on the control node, for good). They carry a key of their own,
made from the seed with the media's id: when they were made, and random digits. At its first
start the agent sends the id and signs with that key (`POST /api/agent/first-key`, by the LAN
address too, as a report); the control node answers with the machine's own key, sealed and
signed with the media's. Each media id counts once: the same start may ask again until the
machine reports with its own key (its answer went missing), never another start and never after
that. Media made before the newest ones the machine took its key with, or more than 400 days
ago, are refused too. Each refused media are said once ("install media used again", "old install
media used", in the audit log and to a closed Kiwi), and so are media used while the machine
reported with its own key a moment before and did not say it goes down. The control node keeps
this in `media-keys.json` (no secret); it does not travel with a move of the control node, so
after one, old media count until the machine's next install. An apply over SSH puts the own key
in place and removes the media's. Media with everything in them (`--offline`) carry the role's
secrets anyway and stay as they are.

A person still does: put the install media in or start the hosting provider's install; type the
one-time LUKS password when no Tang server can be reached; move an app that holds data;
anything that cannot be undone.

## Secrets

- No secret goes to a machine whose disk is not encrypted and bound to a Tang server. The
  control node does not hand out the secrets bundle otherwise. A machine adopted as it runs,
  without an encrypted disk, gets it only when a person marked that machine as "not
  encrypted, accepted"; the control page then shows a warning on it.
- The role script with every file in it is no longer sent to machines that ask for their
  bundles. Install media that carry everything (`--offline`) stay a choice a person makes.
- Inside the machine, secrets become files and container secrets where the container images
  allow it, instead of values in environment lines (step 5).

## The order

Machines move one at a time; `apply` keeps working for those that have not moved.

| Step | What | Shown by |
|---|---|---|
| 1 | The gates: secrets only onto encrypted disks; the role script removed after a failed run too; every container image pinned | tests |
| 2 | The bundles, the asking machine agent, the three steps that needed SSH; CoreOS, Debian and Armbian together | the four checks below, in the lab |
| 3 | Names are asked, not copied: one zone, answered by the masters and each site's gateway ([names.md](names.md)) | the lab |
| 4 | The control node's data is the truth ([authority.md](authority.md), 1b); Kiwi Server and Kiwi, the Android app, show the control page | the lab |
| 5 | Secrets as files; modules apart from releases; a testing and a stable line | tests |
| 6 | Cryptography, hybrid: a classical and a post-quantum algorithm together wherever both exist (below); rotation of the CA and the WireGuard keys; AmneziaWG as an option | the lab |

The four checks of step 2, on a made-up network of virtual machines:

1. A name and an app's setting are changed on the control node. All three machines follow,
   and nobody types anything.
2. The control node is stopped and the machines are rebooted. Their apps start.
3. A machine is powered off and its disk is searched for a secret that is known. It is
   found nowhere outside the encrypted partition.
4. The master gets a new public IP address. Everything connects again by itself.

No new feature is built before step 2 passes.

On 7 December 2026 the four checks passed on a made-up network of virtual machines: a master, a
control node and a node on Debian, a Fedora CoreOS machine with its root in LUKS, and an Armbian
machine, driven by `tests/drills/engine-lab.sh`. A restart held for the maintenance window ran
when the window opened and on *Now*. What that run did not cover: a machine's first contact from
its install media (each machine was applied once by a push); a Tang URL inside a disk's Clevis
binding; devices and linked networks when the master's public IP address changes; a named master
together with a standby master.

## Cryptography: two algorithms together

The owner, 7 December: encryption and key exchange combine an algorithm that works today with
one meant to resist quantum computers, so that when one fails the other still holds. Step 6
does that wherever a hybrid form (classical and post-quantum combined) exists. The owner,
8 December: as an option, never forced; classic stays the default wherever a hybrid form is a
choice:

| Where | Today | Hybrid |
|---|---|---|
| The VPN | WireGuard: Curve25519, with a pre-shared key per device (none on the federation link) | an option per network, off by default: Rosenpass, whose post-quantum exchange renews the link's pre-shared key every two minutes ([federation.md](federation.md)); phones keep their fixed key |
| HTTPS inside the network | whatever OpenSSL offers by default | as it is: OpenSSL 3.5's default puts `X25519MLKEM768` first and still takes classic X25519 (deb2's nginx, 8 Dec 2026); nothing forced |
| SSH | OpenSSH's default | as it is: OpenSSH 9.9 and later offer `mlkem768x25519-sha256` first and still take classic ones (the lab's Debian 13 and CoreOS machines, 8 Dec 2026); nothing forced |
| The secret store | Each store has one kind of key. Existing classic keys keep working. | Since 2.344.0 new stores use hybrid keys by default where age 1.3 or later is available. See [The secret store](../security-reference.md#the-secret-store). |
| The secrets bundle | AES-256 with a bundle key from the seed, inside HTTPS | as it is: a 256-bit key is not what a quantum computer breaks |

A secret store that is classical today stays classical and keeps working. Rekeying it to hybrid
keys is built (8 Dec 2026) as a choice per network, never asked for: `secrets move-pq`, the
control page's Controllers, the Controllers area of Kiwi Server (docs/security.md). The open
secret store is encrypted anew for hybrid keys only: the controller that rekeys it makes a new
controller key for itself, the network password makes one with a new salt (the old
salt's scrypt output belongs to the old classical key, and must not seed the new one), and the
person gets a new recovery key, shown and typed back before anything changes. Every other
controller joins again with a controller invite; a key of the other kind left in its keyring is
replaced then. The key that signs the network backups comes from the recovery key, so it changes
too. Network backups made before the rekey keep their old keys and their old signature: they
open and are checked only with the old recovery key, as after a new recovery key today. A
controller joined to a control node asks the control node to rekey (`POST /api/store/move`) with
its new public key, the recovery key's public half and the key that signs network backups; the
control node never sees the recovery key. The files as they were stay beside the new ones
(`<name>.classic`) until the person deletes them. A journal (`secrets.move.json`) makes a rekey
cut off by a crash finish or undo at the next open; a controller whose request went unanswered
keeps both controller keys and asks by the request's id until the control node answers (an
unknown id is cancelled, so a late request changes nothing).

Not hybrid, and said here so nobody assumes otherwise: certificates and their signatures (no
browser accepts a hybrid certificate yet; the CA's key type becomes a setting that can be
changed), and the Tang servers (Tang's exchange is classical; opening a disk with it needs the
disk itself as well).

## Settled while building step 2

- **What restarts an app** is what kiwi-stack's apply would restart for the new bundle: a container whose
  Compose service, unit or files changed. Files and new parts are written and started at once. Whether the
  restart waits depends on where the change came from: a change to the machine's own settings (a person asked
  for it there) restarts at once; any other one (another machine's change, a module's new version, a rotated
  key) holds its restarts for the machine's update window (`KS_HOLD_RESTARTS`, `kiwi-stack held`), which the
  agent runs then or at once when a person says so. A machine's first bundle is never held. (`pieces.keep`:
  `how` now or hold; `ks_stack_hold` in kiwi-stack.)
- **Failing bundles:** unless the apply stopped with a question, a bundle whose apply failed is tried three times, once per report, then the
  machine waits for other bundles; *Try again* (the order `again`) clears the count. A bundle that could not be
  fetched (the control node locked or away) does not count and is asked for again with the next report. After a
  failed apply the machine goes back to the folder it ran before. An apply over SSH that goes through ends all of this:
  the count and the question of the bundle that failed are gone, and the machine runs what the control node has for it
  once more, also when that is the bundle it ran before (`machineagent.OVER_SSH`). (machineagent.SCRIPT: `engine`.)
