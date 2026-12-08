# The desktop app


New here? Start the app and choose **Start a new network**: it says what you
need, asks where the master runs and what your machine at home does, and
checks each answer before it goes on. What has an answer that works sits
under **More settings**. Then **Getting started** lists your machines, the master first, with one sentence
and one button each. When they run, **What next** offers the phone, backups
and a control node that looks after everything. **Join one with an invite
link** takes a link from a network's control page ([control.md](control.md)).

**Kiwi Server** in the app grid opens the network you had last. The sidebar on
the left names the network's areas, the same fifteen in the same order as the
menu of the control page ([control.md](control.md)): *Home*, *Machines* and
*Services*; under *Access* the *Devices*, *Accounts*, *Access rules* and
*Linked networks*; under *Safety* the *Backups*, *Recovery*, *Disk unlock* and
*Controllers*; under *More* the *Activity*, *Settings*, *Module sources* and
*Help*. Each is a page of the window. At the sidebar's foot the machines are
counted by their state (a click on a count shows those machines), and the
secret store has its lock.

**Changes** stand in a bar at the window's foot, from any place: what is
changed and not saved yet, with *Save* and *Discard*, and which
machines have changes that are saved and not applied yet, with *Apply*.
Settings, Access rules and Linked networks all save there, each on its own
line; Ctrl+S saves all of them at once. After *Discard* of changed settings,
*Undo* in the message brings them back for a few seconds. *Save* and *Discard* also work while
a job runs; *Apply* waits for it. Disk unlock's switches, Locking and the
app's Preferences take effect at once.

One job runs at a time. A button pressed while one runs says which job is
still running; press it again when that one is done.

**Find** (the field on top of the sidebar, Ctrl+K) takes a word and lists what
has it: a machine or one of its tabs, an area, a part on a machine, a service
to open, a setting (it leads to the section that holds it), or something to do
("update everything", "restart papaya", "back up lime", "add a phone"). Enter
takes the first; a click any of them.

## A new network

**Start a new network…**, on the welcome page and in the menu, asks in four
steps: *Before you start* (what you need), *The master* (where it runs, its
address, how your devices reach the Internet), *At home* (your machines and
what each does) and *Your keys*. Each step is checked before the next one
opens. `kiwi-server init` asks the same questions in a terminal.

## Home

It counts machines, services and what needs a look, and says how old the oldest
last backup is. A click on a number goes where it comes from: the Machines table
with the machines that are not reachable or want a look, Services, Backups.
*How they are linked* is a picture of the network as a family tree. The masters
stand on top: this network's master, its standby beside it (dashed) and every
network linked to it (dotted, named with its master). Under them the machines
stand in a zone per site: at home, and every other place one stands (its *Site*
setting), with a line down from the master to each machine, green when the
machine answers and grey and broken when it does not; dashed to another site,
over the Internet. A linked network's violet dots go the way its traffic goes,
over the link into the master and beside the master's own line, to each machine
it may reach here (`share` in `federation.yaml`). What a linked network opens to
this one stands under it in a violet zone: its master's DNS says so over the
link, and the status asks it. Pointing at a machine or a linked network shows
its lines and dims the rest; a click on a machine opens it, on a linked network
*Linked networks*. The control page draws the same picture. Home also lists what
comes next for every machine not installed yet: enroll, build, install, apply.

With two masters in use, *Masters* lists both, each with its range and whether
it answers now, and says which one carries the network while the other does
not answer. A click on one opens it. In the Machines table each master's range
stands beside its name; a machine's *Network* shows its address on each master
(*Mesh addresses*); *Devices* shows each device's address on each master and
the master that carries its Internet, and a desktop the master its agent says
carries its Internet now. The control page shows the same
([Two masters](control.md#two-masters)). With one master none of this shows.

*Needs attention* says, under each thing, what to do about it, with a button
where an area helps: *Recovery*, *Disk unlock*, *Backups*. A warning that is
so on purpose (a disk left unencrypted, say) has *Leave it out*: the machine's
setting `quiet` keeps it as a note from then on, and its settings bring it back.
Something broken never goes quiet.

**Messages.** The bell at the top right keeps everything the app said, with its
time and network, also after the app is closed: its short messages at the bottom
vanish after a few seconds. New and gone warnings of the machines go there too.
A number on the bell counts what came since it was last opened.

## How it talks to kiwi-server

The app runs `kiwi-server` for everything it does. What only reads (the list of machines,
a machine's logins, the store's state) goes to one `kiwi-server agent` that the app starts
and that ends with it: no new process for each click, and the list of machines is kept until
the network's folder changes. Everything that changes something runs as a command of its own.

## Machines

The machines as a table, the one the control page has. The masters are a group
of their own on top; under them one group per site, each with a line that says
how its machines are. A row shows the machine's name, what it is for the others
(gateway, control node, keeps backups) and what kind of machine it is, its
state, its parts, how full it is (processor, memory and the fullest disk), its
last backup and when it last got its role. The parts are named by their
modules there (git, cloud, reverse-proxy), as on the control page and in
`part:`; pointing at them shows each one's title. A smaller window shows
fewer columns. A click on a row opens the machine.

A site is where a machine reports from: what sees the same router stands at
the same place, and a place is called what most of its machines have as their
site in their settings. A machine carried elsewhere is listed there, marked
*moved here*; one that reports nothing yet is listed where its settings say.
Under each site's machines are the people's computers that stand there, each
as *Desktop* or *Managed desktop* (a company's computer), on, away or not
joined yet, with its system; one at a place no machine stands at is under
*elsewhere*. A desktop is ticked like a machine: the ticked ones get *Update*
and *Apply profile*. A click opens its own page: *Overview* (state, where it
is, system, the hardware it runs on, VPN, disk, updates, its agent),
*Settings* (*A managed desktop*), *History* (its updates and profiles), and
its menu: *Install media…* (Bluefin, Bluefin-DX, Silverblue or Phoenix, made
from Fedora's installer), *Join code…*, *Remove…*. *Add a machine*, *A
desktop*, adds a new one. `role:desktop` shows the desktops alone; a filter by
state or part is about the machines.

Above the table:

- **The counts** (*8 machines*, *1 not reachable*, *2 want a look*): a click
  shows only those, a second click all again.
- **The filter**: words like `state:down`, `site:home`, `part:dns`, `role:node`,
  or a part of a machine's name. Different words must all fit; the same kind
  twice is either-or.
- **Update everything…**, **Add a machine** (what it is, how it gets its system,
  what it does with every part to tick, and its name: the control page's steps,
  in its words, each way run by the app) and, behind the dots, *Render every
  machine* and *Make install media for every machine…*. The **+** on top of the
  sidebar opens *Add a machine* from any place.

Ticking machines shows *Check*, *Preview* and *Apply* for the ticked ones.

## A machine

A machine opens from the table; the arrow at the top left leads back. On top
stands who it is and how it is: its state in a word, what kind of machine it is
and what it is for the others, and a line that tells its story (when it was
last applied, its last backup, how many of its services run). *Apply* is in the
header; the dots beside it hold *Install media* (make it, open the output
folder), *Look inside* (the role script, the compose file, the full status,
render), *This machine was lost or replaced…* and *Remove…*. Under that, five
tabs, the same as on the control page:

- **Overview**: what needs attention and what comes next; four numbers (how
  long it has been on, processor, memory, the fullest disk); *What you can do*,
  each with a sentence that says what it does: *Check now*, *Preview* (shows
  what Apply would change in the output at the window's foot, changes
  nothing), *Apply*, *Install firmware updates* while fwupd offers one
  ([Firmware updates](machines.md#firmware-updates)), *Restart*, *Switch off*;
  and, folded, the details: its system, its addresses, what is installed, what
  happens to its parts when it stops.
- **Services**: every service to open with a click, hidden-service addresses,
  and *Logins…* with the address, the user name and the password of each
  service (a password shows as dots until you reveal it; see
  [Sign in to a service](machines.md#sign-in-to-a-service)); under them the
  containers with *Restart*, *Stop* and their log.
- **Settings** has two lists. *This machine*: Machine, Role (what kind of
  machine it is, and that role's own settings), Network, Updates, Disk unlock
  and Advanced. *Its parts*: first *Add or remove…*, then one entry for each
  part that is on, by its short name. *Add or remove…* lists every part the machine's role can
  run, by what it is for (for people, files and backups, network, safety,
  games, the network's own), each with its whole description, what it needs and
  a switch; a field finds one by a word. A setting the machine does not set
  itself shows what it takes from *Settings for every machine* ("every
  machine: UTC"); *Only what papaya sets itself*, at the foot of the list,
  hides those. A field's "?" says what it is for.
- **Backups**: its last backup, *Save now*, *Snapshots* with *Restore*, and
  its parts on other machines (*Move…*, *Switch*).
- **History**: what was done to it and what it did itself, newest first:
  applies, backups, updates, starts.

## The other areas

| Area | What it holds |
|---|---|
| Services | every machine's services, each opened with a click; hidden-service addresses; *Logins…* |
| Devices | *Add a phone or computer…*; the phones and laptops on your VPN, each with its code again, *Change* and *Remove*; *People's computers*: how each is, and in its row *Update now*, *Apply its profile*, *Join code* and *Remove*; *Add a computer…*; *This computer* |
| Accounts | the people of the network's services |
| Access rules | which group of devices and which linked network may reach what: each with what it reaches now, opening to its switches |
| Linked networks | other networks linked to this one, and what each side opens |
| Backups | *The network itself* (save it now, save a copy, bring one back from a copy), then each machine's last backup with *Save now* and *Snapshots* |
| Recovery | what would be lost if something broke today, and what to do about each gap |
| Disk unlock | which machine opens whose disk, and what happens after a power cut |
| Controllers | the computers that manage the network: add one, a synced folder, the control node; *Sync now* and *Compare with the other copy*; this computer's *Locking*; a lost or stolen computer; SSH certificates |
| Activity | what was done, by whom |
| Settings | what every machine takes unless it sets its own; *Documents for audits* (see [Security](security.md#documents-for-audits)) |
| Module sources | where modules come from besides kiwi-server's own |
| Help | the documentation, and whether this computer has the tools to make install media |

An area that asks kiwi-server itself (Accounts, Access rules, Recovery and the
like) is made when you go there. The window's *Refresh* asks the machines again
and, on such an area, the area too.

## Preferences

The gear at the top of the sidebar, or *Preferences* in the menu (Ctrl+,): the
app's icon, the kiwi in any of kiwi-icons' colourways and styles (as in Kiwi
Apps); light or dark; the messages kept under the bell; *Applying*: when this
copy belongs to a control node, the machines are applied there and the log
shows here (on by default).

The menu holds what is about a network as a whole and about the app: opening,
starting, joining and restoring a network, the recent ones, *Sync now*,
*Preferences*, *Help* and *About*.

## How it talks to the machines

Once a minute while the window has the focus the app asks
`kiwi-server status --porcelain`, which is also where it is decided what counts
as a problem. On a computer joined to a control node that is the control
node's own look: it watches the machines all the time, and they report to it
by themselves, so nothing is asked of the machines from here. The app also
follows the control node's changes (`kiwi-server control watch`): when a look,
a job or an apply there changes something, it asks within ten seconds instead
of at the next minute. Without a
control node, or when its word on a machine is older than 15 minutes, the
machines are asked from here, over SSH and read-only. A machine is reached at
its name, or at another address of it that an apply has met before, so `.home`
names need not resolve on this computer; `apply --ssh` once introduces a new
one.

A locked secret store shows a banner with *Unlock*, and the corner of the
sidebar locks it again.

The app tells one failure of a command from another by its name, not by its
sentence, so a message can be reworded without breaking a button. It starts
kiwi-server with `KIWI_NAMES=1`; kiwi-server then adds a line
`kiwi-error: NAME` after an error that has a name (`kiwi-note: NAME` before a
line the app acts on), which the app does not show. In a terminal nothing
changes.

## Actions

*Apply*, *Make install media* and *Render* run the CLI and stream its output.
*Make install media* lists every machine with the disk it will wipe before it
starts.

*People's computers* (on *Devices*) lists the computers of people that are clients of the
network ([machines.md](machines.md#peoples-computers)), each with what the control node
last heard of it: on or away, its system, its VPN, its disk, its updates. A computer's row
opens to what one can do with it: *Update now* and *Apply its profile* (orders its agent
takes within a minute), *Join code* (a new one-time code for *Kiwi Agent* on it, which
puts the network's agent there) and *Remove*. *Add a computer…* opens *Add a phone or
computer* at *PC or laptop*. The code, the orders and the reports go through the control
node: without one, the computers are listed by name.

*Add a phone or computer…* (on *Devices*, and in the menu's search) asks what the new thing
is, then only what that kind needs, as the control page does
([control.md](control.md#add-a-phone-or-computer)):

- *Smartphone*: a name, a *Group* (each with what it may reach) and *Controller* (it may
  manage the network). With it, the control node makes the phone's one QR code (`kiwi-server control
  add <fleet> phone <name> --manage`): in Kiwi on the phone, *Run a network*, scan it.
  Without it, *Traffic through the VPN* and then the device's QR code and its file.
- *PC or laptop*: *Desktop* and *Managed desktop* ask for a name, a place on the VPN, a
  group and *Traffic through the VPN* (*Only the network* first, as before), then show its
  join code; *Only its VPN* asks the
  same as a phone and shows its QR code and file. As a *Controller* it is made by the
  control node (`kiwi-server control add`), which checks its group, and the app shows its
  invite link for Kiwi Server too.

The group offered first is the one a new device should get: one without the admin pages.
*Traffic through the VPN*, *Only the network* makes a split config, as `enroll --split`
does (see [Joining the mesh](network.md#joining-the-mesh)).

The app writes plain YAML: comments in a hand-written fleet file are not kept
when it saves.
