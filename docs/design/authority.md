# One truth, permissions and policy (design, 21 November 2026)

This design replaces the way kiwi-server decides things by itself. On 20 and
21 November ten releases added a switchover of an app (what runs on a machine)
to its warm standby (the same app kept ready on a second machine) that happens
by itself. A review found ten ways for it to go wrong, a sync asked the owner
to choose between copies that differed in nothing he had decided, and each fix
was another special case. The owner, 21 November: "the whole system is kinda
flawed … we are patching small things, but the main problem lies elsewhere."
Steps 1 to 3 are built: one truth (2.286.0), permissions (2.287.0), the
diagnosis, the last report and the record of each case (2.288.0), and the table
per app with its sentence (2.289.0), incidents and notifications by how much an
app is needed (2.290.0), reminders after 1, 6 and 24 hours (2.291.3). Not
built: "act after a time" for a question nobody answers (off unless the owner
turns it on per app, so nothing acts by it yet), and step 4 (its plan waits
for the owner).

**The owner, 22 November 2026: no app with data moves by itself.** Fast
recovery with a warm standby uses older data, and the machine, back, holds a
second version of the same database. The focus of the network is easy setup
and use of many machines, desktops and devices, not uptime of data-heavy apps.
So 2.294.0 takes out the warm standby's taking over, the control node's
automatic switchover, the holds and `lost:`. What stays: one truth (step 1),
the diagnosis and the record of each case, incidents and notifications (step
3), the warm standby with its switchover while the machine runs, `move`,
backups before updates and every night.
The permissions (step 2) stay in the code, unused, as a building block for
automation that needs one actor at a time. Later: a runbook in which admins
decide beforehand what happens in which case with which machine, and each
node's machine agent acts on it by itself when it has to, asking for a
permission where only one machine may act (the open list in the notes).

## What is wrong

kiwi-server began as a tool a person runs: it renders a role and applies it.
That works. Acting by itself was added one case at a time, and a system
that acts by itself needs three things the tool never had.

**One truth.** Today the network data is a set of files that exists on every
controller (a computer that manages the network) and on the control node (the
node at home that keeps the network when no controller is on). The copies are
merged file by file.
What a person decided and what a machine observed are in the same files:

| Kind | Examples today | Where |
|---|---|---|
| Decided by a person | `fleet.yaml`, `federation.yaml`, passwords kept in the secret store | every copy, merged |
| Made once | the seed, the CA, SSH and WireGuard keys | every copy, merged |
| Observed | SSH host keys, `macs.json` (with when each was last seen), a hosting provider's login token that changes when used | every copy, merged, and so in conflict all the time |
| Remembered | `.kiwi-state.json`: when a machine was applied, which is lost, held back, powered off, switched over | each copy has its own, not synced |
| Looked up | the control node's last status check, its list of the network, its waiting applies | the control node's RAM |

Two copies that both observe something differ at once, and a sync has to ask
which counts. A command run on a controller remembers what it did in that
controller's own file, where the control node never sees it.

**Authority.** An app (a module running on a machine) starts because its
machine started. When it should not run there any more, something has to tell
the machine to stop it. Until that arrives the app runs on two machines. The
rules added on 20 and 21 November (held back, powered off on purpose,
suspended, another site, the replica's age) each close one way into that state.

**Policy.** What happens when a machine is unreachable is a chain of
conditions in `watchdog.py`. Every new case is another condition, and nothing
says for one app, in one place, what will happen to it.

## The design

### 1. One truth: the control node writes, everyone else sends changes

- The control node is the only writer of the network data. A controller does
  not change its copy and send files. It sends the change itself ("this
  setting of this machine is now this"), through the API the control page
  already uses, and gets the new network data back.
- What is observed or remembered leaves the fleet files. It lives on the
  control node, comes from the machines' reports and the jobs it runs, and
  controllers read it through the API. No copy of it is merged anywhere.
- Every controller still holds a whole encrypted copy of what was decided and
  made, fetched after each change: the network must survive the loss of the
  control node, and [recovery](recovery.md) brings it back from such a copy.
- A controller that cannot reach the control node keeps its changes as a list
  and sends them when it can. Two changes to the same setting are the only
  conflict left, and the question shows both values.
- A network without a control node is one controller that is the writer. The
  code is the same; the writer is local.

What goes: the file-by-file merge (`merge.py`), "changed on both sides" for
anything but one setting, and each controller's own `.kiwi-state.json`.

**As built (2.286.0).** What is remembered has one keeper (`fleetstate.py`).
A change is worked out as steps down to single lines ("applied, lime: this
time"); on a controller that works with a control node the steps wait in
`control/state-out.json`, every sync sends them (`POST /api/v1/state`) and
takes the control node's whole state back. The first exchange of a copy that
kept its own until then hands over what is newer there. Only one sync of a
folder runs at a time. The observed files stay in the secret store but merge
by themselves since 2.284.0: SSH host keys line by line, the MAC list by when
each entry was seen, a hosting provider's login by its time. The fleet files
merge setting by setting on the controller, and the control node takes a push
only when it builds on its newest copy: that is the one writer in practice, so
the only question left is one setting changed on both sides. Sending single
settings instead of the file is not needed for that and is not built.

### 1b. The fleet file becomes import and export (decided 2 December 2026)

The owner, 2 December: the system outgrew one file. More and more of it is worked out
(a machine's site, its addresses, its desktops), and about a dozen commands still
change the file as text: `add`, `remove`, `client`, `access`, `mtu`, `federate`,
`secrets keep`, `sources`, the control page's settings. The bugs of 1 and 2 December
(#462 to #471) all came from that. So:

- **The truth is the control node's data**, in its encrypted secret store: what a person
  decided for each machine, the defaults, the desktops, the linked networks. Every change
  goes through one API and is checked setting by setting; the control page, the command
  line, Kiwi Server and Kiwi, the Android app, send the same changes. kiwi-server without a
  control node is its own writer, with the same code (the control node is preferred; Kiwi
  Server and Kiwi are its front ends).
- **Nothing observed goes in**: a machine's site, its addresses and MAC addresses, who
  reports from where. That is the control node's own knowledge, from the reports.
- **The YAML stays as a format, not as the truth**: `init --from FILE` starts a network
  from one (for people who prefer the command line and files), `export` writes the whole
  in readable form (git, review, backup), `import` shows a preview of what would change
  and then applies it as changes. Recovery keeps working from the encrypted copy every
  controller holds.
- **Comments written by hand are lost**: an export is generated (the owner's yes, 2
  December).
- **The loose files go into the same secret store**: `federation.yaml`, the MAC list, the
  state files, the pieces under `secrets/`.

The renderer does not change: it works on the data already, not on the text. The order:

1. Every change through one function that changes the data and checks it; no command
   edits the file's text any more. The file is still written, from the data.
2. The data moves into the control node's secret store; the file is written only by
   `export`.
3. `init --from`, `export` and `import`; the commands that take a file path take the
   network instead.
4. The loose files into the secret store.

### 2. Permissions: an app runs only while its machine may run it

- For an app that can run on more than one machine (it has a warm standby),
  the machine needs a permission that runs out. kiwi-stack starts the app only
  with a permission that is still good, and stops it when it runs out.
- A permission is given by a majority of three voters: the machine that runs
  the app, its warm standby, and a witness. The machine keeps the app while it
  reaches one other voter. The warm standby takes the app over when it and the
  witness agree that the machine is unreachable, and not before the machine's
  permission has run out. So a machine that comes back, or that lost its
  network connection, has stopped the app by itself, and nobody has to tell it.
- The witness is another node at the same site: it sees the same network and
  cannot be reached from the Internet (the owner, 21 November: "why don't use
  other nodes?"). The master is the witness only for a site with fewer than
  three machines, or a pair at two sites. A vote says "I reach this machine" or
  "I do not", signed with the machine's own key. It carries no data and needs
  no key of the network, so the master still holds none. A witness that lies
  can cause a switchover only when the warm standby does not reach the machine
  either, and can hold a switchover up. It reads nothing.
- A permission lasts three minutes and is renewed every minute, with the
  machine agent's report (the owner, 21 November). Its length is how long an
  app is away after a power cut: the warm standby may take it over only when
  it has run out, so about four minutes, where the automatic switchover took
  six. One renewal that is lost stops nothing.
- An app with no warm standby needs no permission: no other machine could run
  it.
- The same rule decides which control node acts when there are two (step 5).

What goes: the hold in the machine agent's answer, the marks for powered off,
seen and switched over, and the warm standby's check whether it reaches the
machine.

**How it is built** (planned after 2.286.0). The voters give the permission;
the machine never asks. That fits what exists: the warm standby already logs
in to the machine every minute with an SSH key that can do one thing there
(fetch the app's folders).

- *Given.* The warm standby's minute run, and the witness's own timer, write a
  permission to the machine over that kind of SSH key: "PART runs here until
  T", T three minutes on. A second forced command beside the fetch takes it and
  keeps the latest T in `/etc/kiwi-server/lease/PART`. Each voter writes down
  the last T it gave.
- *Kept.* On the machine, `kiwi-stack` starts an app with a warm standby only
  with a permission that has not run out, and a timer stops it within a minute
  after it ran out. An app without a warm standby is not touched.
- *Taken.* The warm standby takes the app over when four things hold: the
  automatic switchover is set for it, the warm standby has not reached the
  machine since the last permission it gave ran out, the witness says the same
  of its own (asked over an SSH key of the same kind), and its replica is
  current. The witness then gives the machine no permission for that app any
  more. The warm standby starts the app and says so with its next report.
- *Written down.* The control node takes that report as the switchover (the
  fleet file, the pins, the names that follow the app), as `switch` does
  today. When the control node is unreachable, the app runs on the warm
  standby anyway, and the control node catches up when it is back.
- *Back.* A machine that comes back has stopped the app by itself, and gets no
  permission for it while the other runs it. The hold in the machine agent's
  answer and the runbook's switchover go.
- *Drills.* A power cut of the machine (the warm standby has the app after
  about four minutes); the same with the control node unreachable; the
  machine's network connection cut while it runs (it stops the app, nothing
  runs twice); a witness that is unreachable (nothing changes while the warm
  standby reaches the machine).

### 3. Policy: one table per app

Each app says six things. Modules bring the defaults (a site's DNS and the
gateway must be up, game servers can wait), the fleet file changes them per
app, and one engine reads them.

| Question | Answers |
|---|---|
| Where may it run? | on its machine only (a gateway, a site's DNS, a Tang server), or it can move |
| How many instances? | one; one with a warm standby; two at once (an app that keeps no data) |
| Its machine is lost | wait; switch over to the warm standby; ask a person |
| Its machine reaches no other voter | keep running (two instances are possible) or stop (none is possible) |
| How much is it needed? | must be up; normal; can wait |
| A question about it gets no answer | remind (after 1, 6 and 24 hours), or act anyway after a time the row names |

The last question has no answer that is right for every app: software cannot
tell a stopped machine from a cut cable. The owner's default, 21 November: keep
running, except for an app with a warm standby that switches over by itself.
The control page shows for every app one sentence made from its row: what
happens when its machine stops. A drill per kind of row proves it.

For machines the runbook that exists stays (`recovery:`): send a notification,
or reboot at the hosting provider, after so many minutes.

**What is done by itself** follows from two things: how much the app or
machine is needed, and whether the action can be undone. A restart can be
undone, a switchover to a current replica can, a reinstall or a switchover to
an old replica cannot. Needed and undoable: it is done. Not undoable: a person
is asked, and how much it is needed decides whether the question is repeated
or, after the time its row names, acted on. Nothing that cannot be undone is
ever done without a person.

### 4. A diagnosis before a decision

The owner, 21 November, on an unreachable master: "check what's up, do
we need the standby master, is the second master running, is it just a normal
reboot (proper logging of what happens), did it maybe crash, status netcup
check maybe, send alert." The checks exist today in separate places. They
become one procedure that runs in a fixed order and ends in one conclusion:

| Check, in this order | Conclusion | What follows |
|---|---|---|
| Was it told to reboot, update or power off? | planned | wait, no notification |
| Does its initramfs answer? | it is waiting for unlock (its LUKS password) | its Tang server is forwarded to it |
| What does its hosting provider say? | powered off; or running and silent | powered on; or rebooted |
| Are other machines at its site reachable? | the whole site is unreachable | nothing to reboot: said so |
| Does its warm standby or a witness reach it? | only the way from here is cut | nothing is done |
| None of these | not known | nothing is touched: a notification with what was found, and the actions as buttons |

Meanwhile a standby master takes over the devices, as today.

- **A machine says when it goes down.** Its machine agent sends a last report
  with the reason (a reboot for an update, `power off`, a shutdown at its
  console). A reboot and a crash are then no longer the same silence.
- **One record per case**: what was found, the conclusion, what was done and
  how it ended, in the audit log and in the notification. For example: "sorbet
  is unreachable. netcup says it runs, it was not told to reboot, papaya is
  reachable: it hangs. Rebooted, the first of three tries."
- **A fixed list, no rule language**: about ten events (a machine silent, an
  app down on a machine that runs, a disk filling, a backup overdue, a
  certificate running out, a warm standby whose replica is old, a site silent,
  the control node silent, an update that failed, an apply that failed), about
  seven conclusions and six actions. What fits none of them is "not known".
  That is the answer to what cannot be foreseen: nothing is touched, and a
  person is told with everything that was found.
- **The lists come from building and testing** (the owner, 21 November), not
  from this page. Every event gets a drill that causes it for real on the test
  machines, and the checks, the conclusion and the action are written from
  what the drill shows. A case that ends as "not known" on a real network is
  looked at afterwards: it becomes a new conclusion with its drill, or stays
  what it is.

### Incident notifications

An *incident* is an app that must be up and does not answer. How long a
question waits depends on how bad the case is and on what can be done about it
(the owner, 21 November). So there is no one time after which kiwi-server
acts, but steps:

| The case | What is done by itself | The notification |
|---|---|---|
| Something that can be undone helps (a restart, a switchover to a current replica) | it is done | afterwards, as today |
| Only something that cannot be undone helps, and the app can wait | nothing | a question, repeated after 1, 6 and 24 hours |
| Only something that cannot be undone helps, and the app must be up | nothing | an incident notification |

An **incident notification** goes to every admin of the network at once, on
every way that is set (mail, ntfy at its highest priority, the webhook, Kiwi),
and is repeated until one of them presses *Acknowledge* on the control page,
in Kiwi Server or Kiwi, or by the link in the notification. It names the case,
what was found, and the actions as buttons. The admins are the people in the
account group of admins where the network has accounts, and the addresses in
`notify:` otherwise. Beside them a network can name a team for incidents:
other members of the network, or people of the company that runs it (the
owner, 21 November). They get the same notification and can press
*Acknowledge*; the actions stay with the admins, so a team member who is no
admin sees what happened and whom to reach. Whether an action that cannot be
undone may ever follow an incident notification nobody answered is a setting
per app, off unless the owner turns it on.

### 5. A second control node

(22 December 2026: a simpler plan for a control node at home, a spare that a person starts, is proposed in
[control-twice.md](control-twice.md).)

A controller runs the same control node, in the same container, while it is
on. It has the secret store already. With one writer and a permission for
"the control node that acts" this is safe: the voters are the control node at
home, the controller, and a witness as in step 2. The control node's own
machine then reboots or hands over as its row says, or waits for the OK of the
second control node, of the kiwi-server CLI, of Kiwi Server or of Kiwi (the
owner, 21 November).

**How it would be built** (a plan, 22 November; not started: it runs a
container on the owner's controller, and he decides that first).

- *Two control nodes, one that acts.* The second one is the same container
  image, started by Kiwi Server as a user container while Kiwi Server runs
  (podman, no root, no port open to the network). Both run status checks on the
  machines and keep the pages; only the one that holds the permission "acts":
  it restarts, switches over, runs a waiting apply, writes the network data
  and sends notifications. The other shows what it sees.
- *The permission* is the same as for an app: three minutes, renewed every
  minute, voters the control node at home, the controller and a witness (a
  node at home). The control node at home holds it while it reaches one voter.
  The controller takes it when the control node at home is unreachable, the
  witness agrees, and its last permission has run out.
- *One writer.* The acting control node keeps the network data and what the
  network remembers; the other syncs with it as a controller does now. When
  the controller acts, the control node at home, once back, gets no
  permission and syncs.
- *A person's forced action.* Kiwi Server can act on machines it reaches while
  the control node is unreachable ("Act anyway"). That raises a counter in the
  network data; at the next sync the copy with the higher counter wins its
  conflicts, so the control node takes over what the person did.
- *Drills.* The control node at home loses its power: the controller acts
  within about four minutes (a notification is sent, a waiting apply runs). It
  comes back: it acts again only after the controller's permission ran out,
  and nothing is done twice.

**A person outranks the automation** (the owner, 21 November: "in an emergency
it should have the higher power").

- The control node is unreachable: the controller becomes the control node
  that acts, by the vote above.
- The control node runs and the controller does not reach it: the controller
  keeps its changes as a list. A person can still force an action on the
  machines the controller does reach. That is said in so many words before it
  is done, it is written down, and it raises a counter that every copy of the
  network data carries. When the two meet again the lower counter gives way:
  the control node takes over what the person did.

A person who can open the secret store always can act. The system records it
and follows.

## Order

1. One truth. The observed and remembered data move first (they cause the
   conflicts), then controllers send changes instead of files.
2. Permissions, for the apps that have a warm standby. The automatic
   switchover is rebuilt on them and loses its special cases.
3. The table and the sentence on the control page; the diagnosis, the last
   report of a machine that goes down, and the record of each case.
4. The second control node, and the forced action of a person.

Each step ends with its drills on real machines, and is released as one piece.

## Decided (the owner, 21 November 2026)

- New features that act by themselves wait for steps 1 and 2.
- Witnesses are other nodes of the site; the master only where there is none.
- A machine that reaches no other voter keeps its apps running, except an app
  with a warm standby that switches over by itself.
- A permission lasts three minutes.
- Modules bring how much an app is needed; the fleet file changes it per app.
- A person's forced action counts, and the control node takes it over.
- `power off` holds a switchover (built in 2.284.0).

## Not decided

Nothing that blocks steps 1 and 2. The lists of step 4 are written as its
drills are built.
