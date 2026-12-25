# Many machines, and apps that move (design, 20 November 2026)

The owner, 20 November: the network grows, and managing it machine by machine does not
grow with it. He asked whether Ansible or Kubernetes should carry it, whether an app (what
runs on a machine) can move to another machine with its key and its backups, and answered
seven questions. This design holds his answers and the order to build in. Built since: the
machine agent, move, warm standby (the app kept ready on a second machine) and switchover
(handing the app to its warm standby) of an app. The automatic switchover was built and taken
out again (step 4). The steps below say what is open.

The size to design for is in [ui.md](ui.md): about 70 machines and 350 devices at five
sites, three masters, linked networks beside it.

## Not Ansible, not one cluster over everything

- **Ansible** is the same kind of tool as kiwi-server: it pushes settings over SSH. It
  sends one task at a time where kiwi-server sends one finished script per machine, it
  needs everything in the fleet file written a second time as playbooks, and it does not
  retry a machine that was off, move an app or fail over either. (Python on uCore is
  not the reason: it can be added.)
- **Kubernetes or k3s over all sites** does not fit: its control servers must stand in one
  place with fast links between them, each wants about 2 GB of memory, and an app with
  data does not move by itself there either without replicated storage. Where one site has
  three real machines and wants what a cluster gives, k3s can be a module for that site.

## Built in 2.259: what held it back at 70 machines

- Jobs on different machines run side by side on the control node.
- An apply works on all its machines at once.
- An apply that did not reach a machine waits for it, and the control node applies it when
  the machine is reachable again.
- A role script is rendered once per change.

Still as before: one change to the fleet file renders every machine once (0.15 to 0.2 s
each), because a change on one machine can reach others (a new name the DNS machines must
know). Rendering only the machines a change reaches needs the renderer to record what each
script reads; that is its own step.

**The plan for that step (22 November 2026).** What one machine's script reads from the others
was looked up: every machine that runs apps carries every DNS record, the master's facts, its
site's neighbours, the warm standbys it holds and the network's own CA. So a change of a name,
an address or a machine's apps reaches nearly every machine, and that stays a full render. The
common change is another: a setting of one app on one machine (a cloud's quota, a game's
map). For that:

1. While a machine is rendered, the other machines' data it reads is written down: which
   machine, and which top-level key of its settings (`cfg`, its role block, an app's settings).
   The network-wide data the renderer reads once (records, masters, neighbours, Tang port
   forwards) counts as read by every machine.
2. A machine's fingerprint is its own resolved settings, the release, roles, modules, the
   defaults, the secrets' tree, and the values of exactly what it read from the others.
3. A machine whose fingerprint is the same as at its last render is not rendered again. What
   it did not read cannot change its script, since a script is made only from what it reads.

Anything read in a way that is not written down (the fleet file's raw text, say) makes that
machine count as reading everything. Each step is checked against the full render: both must
give the same scripts for every change in the test suite's fleet files.

Built (2.295.0): reach.py writes the reads down, the network-wide data the renderer reads is
fingerprinted by what it found, and a render that made something new (a certificate) has every
machine judged once more.
On the way to the machine the same idea holds (the owner, 22 November: "we don't need to update
the whole machine"): a role script that differs from the last applied one only in kiwi-stack's
lines runs with `--stack-only`, kiwi-stack's steps alone.

## Decided (the owner, 20 November 2026)

| Question | Answer |
|---|---|
| Must an app survive a failed machine with nobody there? | Wanted. |
| May a failover lose data? | Live replication where possible. |
| Service names without the machine in them (`cloud.home`)? | Yes, as a feature: the network can be run by service as well as by machine. |
| May machines fetch their own settings? | Yes. (Plan, 1: they report in, and the control node applies; why is said there.) |
| One control node, or one per site? | Both. |
| Load balancing? | Not now; later, for size. |
| One admin or a team? | Both, by the network's size. |

## The plan

**1. Machines report in.** Today the control node asks: it logs in to every machine every
ten minutes for a status check, and to a machine whose apply waits every minute. New: each
machine tells the control node on a timer that it is up, signed with a key of its own that
derives from the seed, over the VPN only. The control node answers by applying it at once
when an apply waits for it. Later the same message carries the machine's state (what the
status check asks over SSH today), so 70 machines cost the control node 70 small messages
instead of 70 logins.

(Changed on 7 December 2026: machines apply themselves, see [engine.md](engine.md). What
follows is why they did not.) The machine does not apply itself. An apply is more than the role script: the control node
also binds the disk to its Tang servers, signs the SSH host certificate and tells the backup
servers, and those need keys only the control node holds. So the machine says "I am up",
and the control node applies.

Built so far (2.259, 2.260): an apply that did not reach a machine waits for it; the
control node asks that machine alone every minute and applies it when it is reachable.

**2. Names by service.** An app can have a web address of its own beside the one with its
machine's name: `cloud.home` beside `cloud.papaya.home`. DNS, the reverse proxies and the
certificates follow the service (what people open at that address). Links people keep do
not change when the app moves.

**3. Move an app.** `kiwi-server move` for one app, with a preview first:

1. Check the target machine: space, architecture, ports, the apps it needs.
2. The app's secrets are kept for the target machine (they derive from machine, app and key
   today; `secrets/pins.json` holds what must stay).
3. Stop it at the source, one last backup, restore at the target from the source's
   backups (direct, when both stand on one LAN).
4. The app's web address points at the target.
5. The target backs up into a repository of its own, with its own key. The source's
   repository is kept with its snapshots for a time, then pruned.

**4. A second machine for an app, and failover.** In three levels, each a step on the one
before:

| Level | What the second machine has | Lost at a failover | Needs |
|---|---|---|---|
| Cold | nothing; step 3 run from the last backup | up to a day | one click |
| Warm | the data, copied every few minutes | minutes | a second machine |
| Live | every write, as it happens | nothing | one site, LAN, a third voter |

- Warm works for every app the same way (a filesystem snapshot, a copy, a database dump with
  it), over the VPN and between sites.
- Live is per app: a database's own replication where it has one (PostgreSQL, MariaDB),
  a replicated disk between two machines at one site (DRBD) for the rest. Over home
  uplinks between sites it would make every write wait for the far side, so it is for
  machines that stand together.
- Automatic failover needs three voters that agree the first machine is unreachable: the two
  machines and a third voter (the control node or a master; voting needs no keys). The
  machine that was replaced must not come back as the first: when it is reachable again it
  is told to stand by.

**5. A control node per site**, beside the main one:
[controllers.md](controllers.md), step 4 (scopes). It applies its site's machines with
its site's keys only, and keeps its site going while the VPN is cut.

**6. Teams.** Admins as accounts (the `admins` account group exists), each change in the audit
log under its name (it is), rights per site, and changes to the fleet file merged on the
control node.

**7. Load balancing**, when an app needs it: the same app on several machines behind
the reverse proxy. Only for apps that keep no data of their own.

## Staying up: what others do, and what fits here

Researched 20 November 2026 (the owner: "how do others handle 24/7 … it goes down, 5 seconds
later another container somewhere is up"). The sources are the projects' own documents.

**How an app stays up through updates and failures elsewhere:**

| Building block | What it needs |
|---|---|
| The same app twice behind a load balancer; update one, then the other | an app that keeps no data of its own, or shares it |
| A virtual IP that moves to a second machine (VRRP, keepalived) | two machines on one LAN; takes 3 to 4 seconds |
| A database that replicates itself and fails over (Patroni, Galera) | three voters; a failover takes 25 to 35 seconds |
| A disk that is written on two machines at once (DRBD) | two machines and a third voter, a LAN between them |
| Three voters | so that a machine that only lost its network connection stops writing, instead of two machines both believing they are the one |

**Five seconds** is real only when a second instance is already running: a virtual IP, a
proxy that sends to the other one. That fits DNS, DHCP, the gateway and the reverse proxy.
An app with one writer (files and a database, as Nextcloud is by default) must be started
elsewhere with its data already there: tens of seconds with a replicated disk, under a
minute as an honest promise. Systems that restart a failed app elsewhere wait longer by
default (Proxmox about two minutes, Kubernetes five).

**Between sites, latency is the limit, not bandwidth.** On fibre two homes are 5 to 30 ms
apart. Writing on both sides at once makes every write wait that long (DRBD lost more than
half its write speed at 20 ms added). So between sites: replicas that are seconds behind, for
files and disks; writing at once only for a small database. A gigabit line makes those
replicas and a full restore fast, which is what counts there.

**What this becomes here**, per app, the owner choosing the level:

| Level | How | Down for | Lost |
|---|---|---|---|
| Backup (every app) | a repository per app, restore tried on another machine | a restore | up to a day |
| Warm standby | the app is set up on a second machine, its container image there, stopped; its data copied every minute (the owner's idea, 20 November). A switchover starts it and moves the web address. Also between sites. | about a minute | up to a minute |
| High availability, one site | a virtual IP, the data on two machines at once (a replicated disk, or the database's own replication), three voters | under a minute | nothing |
| Twice at once | the network's basics: DNS, DHCP, the gateway, the reverse proxy; later apps that can share their data | seconds | nothing |

- **The network's basics twice.** Two DNS servers are handed out to everything on the LAN
  already where two exist; one virtual IP makes the change from one to the other invisible.
  Two DHCP servers share the address pool. The default gateway is a virtual IP between two
  gateway nodes: everything on the LAN keeps the one default gateway it knows, with nothing
  installed on it. Kiwi Agent, the app on a person's computer (a desktop), is for what the
  LAN cannot do: choosing the master to reach from outside.
- **Updates without an outage** follow from a warm standby: update the warm standby's
  machine, switch over, update the first.
- **A repository per app**, not per machine (the owner's question). The app's snapshots
  move with it, a restore of one app is clean, a leaked key opens the backups of one app.
  The cost: nothing is shared between the apps' repositories, and there are more keys and
  more repositories to tidy; the keys derive from the seed and the control node tidies. The
  backup server stays append-only: a machine that was broken into cannot delete snapshots.
- **A fast rebuild** is what the design has: the system is an OS image, the fleet file says
  what runs, only data is backed up. Disk images of whole machines are for machines nobody
  can describe.
- **Not used:** Ceph (4 GB of memory per disk, built for more machines), GlusterFS (fading),
  MinIO (no longer maintained), Longhorn (needs Kubernetes). For files across sites, Garage
  is the one made for home lines; for SQLite (Vaultwarden), Litestream copies every second.

## Order

1. Names by service (built, 2.263).
2. A machine agent on every machine (the owner, 20 November: "shouldn't all nodes run small
   services that are our healthcheck, up/down, update and so on system"). See below.
3. A repository per app.
4. Move an app (built, 2.266 and 2.267: tried on the test machines).
5. Warm standby: the app's data copied every minute to a second machine, a switchover by
   hand (built, 2.267). Then the app prepared on the warm standby's machine and its web
   address on both machines, so that a switchover takes seconds; then the automatic
   switchover, with three voters (the machine agents vote).
6. The network's basics twice: DNS, DHCP, the gateway, with a virtual IP.
7. A control node per site (controllers.md, step 4).
8. High availability at one site, app by app, each with its own drill.
9. Teams; load balancing.

## The machine agent

A small background service on every machine, installed by every role. It replaces the
control node's logins for status checks, and it is what failover needs on the machines
themselves.

- **Reports.** Every minute it sends the control node how the machine is: what `status` reads
  over SSH today (containers, disks, load, updates waiting, backups), signed with a key of the
  machine's own that derives from the seed. The control node stops logging in for status
  checks.
- **Says "I am up"** when the machine starts, so an apply that waited runs at once.
- **Runs jobs** the control node signs: restart a container, start or stop an app (a
  warm standby), run the OS update now. An apply stays the control node's (it needs keys the
  machine does not have).
- **Watches its neighbours.** Each machine agent asks two or three others whether they are
  reachable. Three that agree a machine is unreachable is the vote a failover needs; one
  machine that lost its own network connection sees that it is the one cut off, and stops
  the writers of its apps that have a warm standby.
- **Speaks on the network's own ways only**: at one site over the LAN (the network's names
  resolve to LAN addresses there, from each machine's own hosts file, so neither the master
  nor a DNS machine is needed), between sites over the VPN. Always HTTPS with the network's
  CA, and signed with the machine's key: what it sends is encrypted and cannot be forged. It
  holds no secret of another machine.
- **When the master is unreachable** (the owner, 20 November): a site goes on by itself, its
  machine agents and its control node see each other on the LAN. Between sites the standby
  master (standby.md) is the way, and a control node per site keeps each site managed while
  the VPN is cut.

Built in steps: reports and "I am up" first (the status check without logins), then jobs,
then the neighbours' vote with the warm standby.

## Built and tried on real machines (2.267, 20 November 2026)

- **Move an app** (`kiwi-server move`): between a uCore and a Debian machine, both ways, with
  its data, secrets, web address and a valid certificate (`tests/drills/part-move.sh`).
- **Warm standby** (`keep_ready`, `kiwi-server standby`, `kiwi-server switchover`): the replica
  was seconds old, a change arrived within a minute, the warm standby's SSH key could only
  read. A switchover lost nothing with the old machine up, and worked with it down; the control
  node then took the app off the old machine when it came back (`tests/drills/part-standby.sh`).
- A switchover takes six to eight minutes today, nearly all of it applying machines. That is
  a warm standby, not yet a failover in seconds.

## Next: a switchover in seconds, then by itself

Measured on 20 November 2026 (Vaultwarden from a uCore machine to a Debian one, 2.269): the
app is away for 55 seconds, the time its warm standby's machine takes to be applied. Its web
address follows as the DNS machines are applied, the master first and those at home after
it: that is the rest of the six to eight minutes the command takes.

What makes a switchover slow is that the warm standby's machine learns about the app only at
the switchover: its containers are made, its reverse proxy gets the web address, the DNS
machines are told. All of that can be there before:

1. **The app is prepared on the warm standby's machine**: its containers made and stopped, its
   container image there, its settings and secrets in place (rendered as a warm standby, a
   module mode kiwi-modules gets).
2. **Its web address answers on both machines.** The warm standby's reverse proxy has the web
   address and its certificate already, and passes requests on to the machine that runs the
   app while that one is up. The DNS machines give out both addresses, so whatever cannot
   reach the first tries the second by itself, with no change to DNS at the moment of the
   switchover.
3. **A switchover is then two steps on the warm standby's machine**: start the app's
   containers, and tell its reverse proxy to answer itself. Seconds, and nothing else in the
   network changes at that moment. The fleet file follows afterwards.
Built (2.274.0 and after): 1 as `profiles: [kiwi-ready]` (quadlets without `[Install]`,
`kiwi-stack ready`); 2 differently from the plan above: the warm standby's reverse proxy has
the app's service in a second config (`nginx-ready.conf`) that the switchover puts in place,
and the DNS machines keep the web addresses of warm standbys in a hosts file of their own
that the switchover rewrites (no second address in normal times, and no request passed
between machines, whose access rules would see the wrong address); 3 as
`kiwi-stack ready start` plus that file.
Measured: Vaultwarden ran on its warm standby 6 s after the switchover began, its web address
answered there after 29 s (the container's own start).

4. **By itself**: dropped. Built from 2.276.0 (the control node switched an app over when its
   machine had been silent five minutes) and rebuilt on permissions that run out
   ([authority.md](authority.md)), then taken out again in 2.294.0. The owner, 22 November
   2026: an app with data is not taken over with an older replica, because the machine, back,
   holds a second version of the same database. What stays: the warm standby and the
   switchover while the machine runs (step 3, nothing lost), `move` (from the machine's last
   backup), and a machine installed anew bringing its data back from its backups. The
   permissions stay in the code, unused, for automation that needs one actor at a time.

### A person starts it while its machine is away (25 December 2026)

The one way such an app starts with an older replica: a person says so, and knows what is lost (`kiwi-server switchover --gone`,
*Start on NAME*, `partstandby.py`). Nothing here starts by itself.

- **Never twice.** An app's units are enabled, so a machine that comes back started them at its boot whatever had happened
  meanwhile. The units of an app with a warm standby have a condition now: a file in `/run`, gone after every boot. It is there
  again when the warm standby (with its minute's call) or the control node (in its signed answer to the machine's report) says that
  the app is still this machine's. Both write down that it is not before the app starts anywhere else: `state/APP.taken` on the
  standby, `standby_taken` in the network's state. An app without a warm standby has no such condition.
- **Who is asked first.** The machine over SSH and its agent's last report; its warm standby, which tries every address it had; every
  master in use, for a handshake in the last three minutes; every other machine at its site. One that sees it is enough to refuse.
- **One step decides**, on the warm standby, under the lock of its copies: a word that reached the machine in the last three minutes means that it
  is back, and nothing is taken. Else `APP.taken` is written to the disk. A power cut before that file leaves everything as it was;
  after it, the start goes on (three times by the control node, then by a person).
- **Both machines keep a record of their own**, on their disks: `state/APP.taken` on the one that has the app now, `state/APP.went` on the
  one it left, each with the time of the change. An apply reads them before it changes anything: a copy of the network that does not
  know of that change (`standby_known` in its state) is an older one, and is refused. Only a copy that knows of it ends a record. An
  ordinary switchover writes the same two. Without them, an apply from an old copy on another computer started the app a second time.
- **"Stopped" is what the machine says**, not that it was told: the warm standby says no every minute until nothing of the app runs there.
  An ordinary switchover that was cut off therefore begins again from its stop, and waits for a machine that does not answer.
- **An app that went to a third machine** (a move while its machine is dead) has no warm standby any more. The standby drops the app before
  it starts elsewhere; one that is away is remembered (`standby_stale`), counts as changed until an apply over SSH, and hears it in the
  answer to its first report. After its own boot a standby says nothing until its agent has heard the control node, or for 90 seconds
  without it: the rule of the Tang hosts. The old machine's record names where the app went, and only that machine's word ends it.
- **A permission is short.** The control node's word counts for 60 seconds after the machine asked, by that machine's uptime; a take waits
  for 180 seconds of silence.
- **What is refused**: Docker (it starts its containers at a boot before anybody is asked), a machine not applied since it has the
  warm standby, a replica cut off while a database was written in place, a replica older than the machine's newest backup.
- **What cannot be known.** A machine that is cut off with everything around it still runs the app. It is said before, and the machine stops
  the app when it is reached again. What it wrote is kept for 14 days beside the folders, as after any first copy over data.
- **Backups.** Each machine backs up under its own name, so a machine that comes back does not write over the backups of the other one.
  The new machine's first backup starts right after the start.

### A big database: the pause at every copy (backlog 245, 25 December 2026)

A replica of a database is of one moment only when the app is paused while it is taken (`partstandby.SEND`, `frozen`). Measured in a lab
VM on sh3 (2 CPUs of a Ryzen 7 PRO 5750G, Debian 13), `tests/drills/standby-database.py`: PostgreSQL 17 with 5.9 GB on disk, pgbench at
150 transactions a second all the time, a line of 400 Mbit/s to the warm standby, both folders on one disk (for XFS and btrfs a
file on the VM's disk; sh3 was shared, its load between 2 and 12). Every replica was started and found whole (all that was
committed before the pause, pgbench's sums, pg_amcheck, the checksums). "Pieces": the extents of the database's files over 1 MB.

| | first copy | the copies after it, a minute apart | the last copy, after the power cuts below |
|---|---|---|---|
| ext4 (paused for the read, after one or more reads while it runs) | 336 s, paused 58.6 s | 2nd and 3rd: 258 and 269 s, paused 45.2 and 50.9 s | |
| XFS (paused for a clone) | 134 s, paused 0.16 s, 46,000 pieces | 2nd to 9th: 62 to 153 s, paused 2.9 to 13.2 s, 75,000 to 251,000 pieces | 16th: paused 16.2 s, 303,000 pieces |
| btrfs (paused for a clone) | 145 s, paused 0.25 s, 39,000 pieces | 2nd to 7th: 64 to 125 s, paused 0.85 to 2.8 s, 80,000 to 247,000 pieces | 14th: paused 3.9 s, 307,000 pieces |

- Without the pause PostgreSQL does not start from the copy ("could not locate a valid checkpoint record"): the pause is needed.
- On btrfs a client waited up to 3.4 s twice while the app was paused for 0.25 and 2.0 s: not looked into.
- ext4: the read during the pause is what it costs, 5.9 GB in about 50 s, far below what the disk reads and above what the line carries.
  The likely reason, not measured: rsync reads and sums every file that changed since the first read, and PostgreSQL's files are 1 GB each.
- XFS and btrfs: a reflink clone takes no room and, of a file in one piece, no time (22 ms for 1 GB). But every page the database writes
  while a clone exists lands elsewhere, and the file is in one more piece; the next clone takes longer. Measured with one file of 1 GB and
  20,000 pages written at random while a clone existed, six times, two runs: XFS 3.3 s to 6.9 s for 32,000 to 87,000 pieces, btrfs 0.4 s
  to 2.1 s for 34,000 to 110,000 pieces (`tests/drills/reflink-pieces.sh`). What it would level off at was not measured; at one piece per
  page, 5.9 GB would be about 720,000 pieces. The pieces stay, and reading the files got slower with them: the copies took 62 s at the
  second and 153 s at the ninth on XFS, 64 s and 125 s at the second and seventh on btrfs. The database reads the same files.
- So the clone is used only where the trial on that machine works (XFS, btrfs, nothing else), with room for all of the folder to
  change, one read at a time, and is given up until a restart when it takes more than a minute. ext4 stays as it is.
- Power cuts in the middle (the same drill): the standby during the read and during the clone, and the machine itself while its clone
  is read. The app went on, the replica on the standby stayed the one from before and whole, the next copy came through, and nothing of
  the clone was left after it. A standby that loses its power is noticed by sshd within about a minute; its read held the clone until
  then, and the next copy waits for it (a lock in /run).

## Not decided

- Which apps get live replication first. Proposed: the ones with a database of their own
  (accounts, git), then files.
- ~~Whether a master may be the third voter~~: decided in authority.md (21 Nov): the witness
  is another machine at the site, the master only where there is none.
