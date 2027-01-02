# Kiwi Server in detail

Everything, with the commands and settings. The short page for everyday use: [Kiwi Server](gui.md).

Kiwi Server is the desktop app for controllers: the computers that manage your
network.

New here? Start Kiwi Server and choose **New network**: this first-run
setup lists the requirements, asks where the master runs and what your machine at
home does, and checks each answer before it goes on. What has an answer that
works sits under **Advanced**. Then **Setup steps** lists your machines, the
master first, with one sentence and one button each. When they run,
**Next steps** offers the phone and a control node (the node that
serves the control page and looks after everything). **Join as controller**
takes a controller invite, a link from a network's control page
([control.md](control.md)).

**Kiwi Server** in the app grid opens the network you had last. The sidebar on
the left lists sixteen areas. The [control page](control.md) puts *Help* in ☰ and lists the other fifteen in the same order. Kiwi Server lists *Overview*, *Machines*,
*Services* and *Activity* (the audit log); under *Network* the *Devices*, *Accounts*,
*Access rules* and *Linked networks*; under *Recovery* the *Backups*, the
*Recovery plan* and *Disk unlock* (how each machine's disk is unlocked at boot:
by Tang servers, which is network unlock or NBDE, or by its LUKS password);
under *Administration* the *Controllers*, *Network settings*, *Module sources*,
*Compliance* and *Help*. Each is a page of the window. At the sidebar's
foot the machines are counted by their state (a click on a count shows those
machines), and a padlock opens and closes the secret store (the encrypted file
that holds the network's secrets).

**The +** beside the network's name opens one menu of what to add, the same as
the control page's: *Smartphone* and *PC or laptop* (*Add device*), *Node*, *Board*,
*Master* and *Router* (*Add machine* at that kind), *App* (which machine, then the apps in its
Settings), *Account*, *Linked network* and *Controller* (*Add controller*). Each opens the flow its
area has.

**Changes** stand in a bar at the window's foot, from any place: what is
changed and not saved yet, with *Save* and *Discard*, and which
machines have changes that are saved and not applied yet, with *Apply*.
Settings, Access rules and Linked networks all save there, each on its own
line; Ctrl+S saves all of them at once. After *Discard* of changed settings,
*Undo* in the message brings them back for a few seconds. *Save* and *Discard* also work while
a job runs; *Apply* waits for it. Disk unlock's At boot, Pause and Tang server switches, the idle timeout and Kiwi
Server's Preferences take effect at once.

When the network has a control node, *Save* sends the settings you changed to
the control node, which checks and saves them as its own *Settings* page does.
Then Kiwi Server takes the network data from the control node again. When the
control node refuses a setting, Kiwi Server opens that setting and shows why
beside it. A desktop's settings and how it is installed go there the same way,
as the desktop's *Settings* on the control page save them. Some changes are still
saved on this computer and sent with the next sync: changes the control node's
*Settings* do not cover (a desktop's apps and GNOME settings, a machine removed
before saving, a list emptied on a machine that would otherwise take the list
from *Network settings*), a desktop's settings while the control node runs an older
kiwi-server, and every save while the control node does not answer. If the control node saved your change but Kiwi Server could
not fetch the network data afterwards, the file on this computer stays as it
was and Kiwi Server says so; *Save* again or *Sync now* fetches it later.

One job runs at a time. A button pressed while one runs says which job is
still running; press it again when that one is done.

**Find** (the field on top of the sidebar, Ctrl+K) takes a word and lists what
has it: a machine or one of its tabs, an area, an app on a machine, a service
to open, a setting (it leads to the section that holds it), or something to do
("update network", "reboot papaya", "back up lime", "add device"). Enter
takes the first; a click any of them.

## One definition of each place

Kiwi Server is the reference: the control page draws each place from the same definition
(`kiwiserver.ui`), with the same groups, rows, buttons, words and icons (Papirus). What is
added to a place appears in both. Settings, Access rules and Linked networks are forms
saved with one *Save*. `KIWI_UI=classic` draws the places with Kiwi Server's former code
for a while, to compare.

## A new network

**New network** on the welcome page, or **Start a new network…** in the menu, runs the
first-run setup in five steps: *Requirements*, *The master*
(where it runs, its address, how your devices reach the Internet), *On site*
(your machines and what each does), *Backups* and *Keys*. Each step is checked before the
next one opens. `kiwi-server init` runs the same first-run setup in a
terminal.

## Overview

Its first line says how the network is; a click on it opens the Machines table with the machines it counts
(critical, unreachable, waiting for unlock, with a warning). Under it stand the machines that wait for unlock and
*Problems*, then the counts as chips: machines reachable, containers running, how old the oldest last backup is,
devices. A click on a chip goes where it comes from: the Machines table, Services, Backups. Under *Network* the
domain, the VPN subnet and the masters each lead to where they are set.

While a job of this window runs, a bar under the header bar says what it does and how far it is (*Applying ·
6 of 9 · 1 failed*); **Open job** shows its output. A failed job stays red until opened, for at most a day. After a Save,
while the machines fetch the change, the bar shows how many have it.
A list with more than eight rows has a search above it, and what needs somebody stands on top. It shows 50 rows;
**Show 50 more** adds the next. The control page does the same. The search looks in a row's name, its line and its state.

The *Network map* draws the network as a family tree. With more than 30 machines it shows a box per site instead: how many
machines stand there and how many of them have a problem. A click on a box shows that site's machines beside the others, a
second click closes them; a site with more than 30 machines opens in Machines. The masters stand on
top: this network's master, its standby master beside it (dashed) and every
network linked to it (dotted, named with its master). Under them the machines
stand in a zone per site: at home, and every other site (a site is where a
machine reports from), with a line down from the master to each machine, green
when the machine answers and grey and broken when it is Unreachable; dashed to
another site, over the Internet. A linked network's violet dots go the way its
traffic goes, over the link into the master and beside the master's own line, to each machine
it may reach here (`share` in `federation.yaml`). What a linked network opens to
this one stands under it in a violet zone: its master's DNS says so over the
link, and the status check asks it. Pointing at a machine or a linked network
shows its lines and dims the rest; a click on a machine opens it, on a linked
network *Linked networks*. The control page draws the same map. Overview also lists
the Setup steps of every machine not installed yet: putting it on the VPN,
building its install media, installing, applying.

With two masters in use, *Masters* lists both, each with its VPN address and
whether it answers now, and says which one carries the network while the other
is Unreachable. A click on one opens it. In the Machines table the second
master's range for phones stands beside its name; a machine's *Address* shows its
VPN address and the masters it is on; *Devices* shows each device's VPN address,
the masters it is on and the master that carries its Internet, and for a desktop (a
person's computer with Kiwi Agent) the master that its machine agent says
carries its Internet now. The control page
shows the same ([Two masters](control-reference.md#two-masters)). With one master none of
this shows.

*Problems* says, under each thing, what to do about it, with a button where an
area helps: *Recovery plan*, *Disk unlock*, *Backups*. A warning that is so on purpose (a
disk left unencrypted, say) has *Mute*: the machine's setting `quiet` keeps it
as a note from then on, and its settings bring it back. Something broken can
never be muted.

**App log.** The bell at the top right keeps everything Kiwi Server said, with
its time and network, also after Kiwi Server is closed: its short messages at
the bottom vanish after a few seconds. New and gone warnings of the machines go
there too. A number on the bell counts what came since it was last opened.

## How it talks to kiwi-server

Kiwi Server runs `kiwi-server` for everything it does. What only reads (the list of machines,
a machine's logins, the secret store's state) goes to one read helper, `kiwi-server agent`,
that Kiwi Server starts and that ends with it: no new process for each click, and the list of
machines is kept until the network's folder changes. Everything that changes something runs
as a command of its own.

## Machines

The machines as a table, the one the control page has. The masters are a group
of their own on top; under them one group per site, each with a line that says
how its machines are. A row shows the machine's name, what it does for the
others (gateway node, control node, backup server) and what kind of machine it
is, its state, its apps (what runs on it, such as Nextcloud or Pi-hole), how
full it is (CPU, RAM and SSD, the fullest disk), its last backup and its
last apply. The apps are named by their modules there (git, cloud,
reverse-proxy), as on the control page and in `part:`; pointing at them shows
each one's title. A smaller window shows fewer columns. A click on a row opens
the machine.

A site is where a machine reports from: what sees the same router stands at
the same place, and a place is called what most of its machines have as their
site in their settings. A machine carried elsewhere is listed there, marked
*moved here*; one that reports nothing yet is listed where its settings say. After a day
at another site, its page shows *Reports from office*, and *Take office* saves that site in
its settings.
Under each site's machines are the desktops that stand there, each as
*Desktop* or *Managed desktop* (a desktop whose settings the network locks),
Reporting, Away or Not enrolled, with its operating system; one at a place no
machine stands at is under *elsewhere*. Desktops have tick boxes, as machines do: the
ticked ones get *Update OS*, *Restart* (managed desktops only) and *Apply profile*. A click opens its own page:
*Overview* (state, site, operating system, the hardware it runs on, VPN, disk,
updates, machine agent), *Settings* (*VPN groups*, *Managed desktop*), *Jobs* (updates and profiles).
The ⋮ menu offers *Enrolment code…*, *Make install media…*, *Install settings*, *New LUKS password…* where available and *Remove…*.
Install media support Bluefin Classic, Bluefin Classic DX, Fedora Silverblue and Phoenix Desktop.
*Add desktop…* adds a new one. `role:desktop` shows the desktops
alone; a filter by state or app is about the machines.

Above the table:

- **The counts** (*8 machines*, *1 unreachable*, *2 warnings*): a click
  shows only those, a second click all again.
- **The filter**: words like `state:down`, `site:home`, `part:dns`, `role:node`,
  or a piece of a machine's name. Different words must all fit; the same kind
  twice is either-or.
- **Update network…**, **Add machine** (its steps *Kind*, *Install method*
  and *Preset and name*, with every app to tick: the control page's steps, in
  its words, each way run by Kiwi Server) and, behind the dots, *Render every
  machine* and *Make all media…* (install media for every machine). The **+** on top of the
  sidebar opens the menu of what to add from any place.

Ticking machines shows one button for the ticked ones, *Apply*, or *Power on* where all of them are away and one can be
woken. The ⋮ beside it has the others: *Check now*, *Preview*, *Update*, *Reboot* and so on.
*Reboot* restarts them one after the other, the control node last
([in which order](control-reference.md#the-machines-table)).

## A machine

A machine opens from the table; the arrow at the top left leads back. On top
stands who it is and how it is: its state in a word, what kind of machine it is
and what it does for the others, and a line that tells its story (when it was
last applied, its last backup, how many of its containers run). The ⋮ in the
header includes *Reboot…*, *Power off…*, *Measure the MTU*, *Apply again…*,
*Install media*, *Inspect*, *Rebuild…* and *Remove…*. **Remove and erase** permanently destroys
the LUKS keys on the system disk and configured data disks. Check which disks and snapshots at the hosting provider
are also listed for erasure.

The same five tabs appear on the control page.

- **Overview**: its problems and its Setup steps; four numbers (how long it has
  been on, processor, memory, the fullest disk); *Actions*, each with a
  sentence that says what it does: *Check now*, *Preview* (shows what Apply
  would change in the output at the window's foot, changes nothing), *Apply*
  only while something waits to be applied, and *Install firmware
  updates* while fwupd offers one
  ([Firmware updates](machines-reference.md#firmware-updates)). A machine whose name does
  not resolve on this controller gets *Apply over IP address…* (`apply --ssh`):
  Kiwi Server remembers an address once an apply has reached the machine there.
  Folded, *System*: its operating system, its addresses, what is
  installed, and its *Runbook* (what happens to its apps when it is
  Unreachable).
- **Services**: every service to open with a click, onion addresses (for
  services reachable only over Tor), and *Logins…* with each service's user name, whose login it is and
  *Show password* (see [Log in to a service](machines-reference.md#log-in-to-a-service));
  under them the containers with *Restart*, *Stop* and their log.
- **Settings** groups the machine's own settings under *This machine*, including LAN, Disk unlock and, on boards, Armbian.
  *Apps* lists *Add or remove*, then one entry for each app
  that is on, by its short name. *Add or remove* lists every app the machine's
  role can run, by category (Productivity, Storage, Network, Security, Gaming,
  Core, System), each with its whole description, its requirements and a switch; a field
  finds one by a word. A setting the machine does not set itself shows what it
  takes from *Network settings* ("every machine: UTC");
  *Overrides only*, at the foot of the list, hides the others. The ⓘ explains the field.
- **Backups**: its last backup, *Back up now* and *Restore…* (every backup that
  is kept); on a backup server *Stored on …*, the machines whose backups it keeps
  (*Prune now*) and its *Offsite copy* (*Set up…* opens its settings); *Move app*;
  and its *Warm standby*: its apps kept ready on other machines (*Switch over*, or
  *Start on NAME* while the machine is unreachable).
- **Audit log**: what was done to it and what it did itself, newest first:
  applies, backups, updates, starts.

## The other areas

| Area | What it holds |
|---|---|
| Services | every machine's services, each opened with a click; onion addresses; *Logins…* |
| Devices | *Add device…*; the devices (phones and laptops) on your VPN, each with a ⋮: *Show QR code*, *Split tunnel…* or *Full tunnel…*, *VPN groups…* (a page with a tick for each group and *Save*), *Remove…*; *Desktops*: the state of each, and in its ⋮ *Update OS*, *Apply profile*, *Enrolment code…* and *Remove…*; *Add desktop…*; *This controller* |
| Accounts | the accounts of the people who use the network's services |
| Access rules | access per group of devices and per linked network: each with its current access, opening to its switches |
| Linked networks | other networks linked to this one, and what each side opens |
| Backups | the network backup (the network's settings and keys in one encrypted file: *Back up now*, *Back up…* at *Backup to file*, *Restore…* at *Restore network*), then each machine's last backup with *Back up now* and *Restore…*, then the backup servers with *Prune now* and their *Offsite copy* |
| Recovery plan | what would be lost if something broke today, and what to do about each gap |
| Disk unlock | which machine's Tang servers unlock whose disk (network unlock, NBDE), their switches, and what happens after a power cut |
| Controllers | as the control page has it: *Controllers*, each with what it is (Kiwi Server on a computer, the Kiwi app on a phone, the control node, your recovery key), *this controller* marked, a ⋮ with *Remove…* (not this controller, the control node's own key, the recovery key or *Emergency key (parts)*), *Add controller…* in its header and *Controller keys* (*Rekey to hybrid…*); *Controller invites* not used yet, each with ⋮ *Revoke…*; *Network data*: *Kept on* (the control node, a synced folder or only here; *Change…*) and *Sync* (*Sync now*, ⋮ *Compare…*); this controller's *Secret store*, and *Network password* (forgotten: a new one with the recovery key); *Rotate keys* only while a rotation is under way (a controller's ⋮ *Lost or stolen…* opens it); *SSH CA* (short-lived SSH certificates) |
| Activity | the audit log: what was done, by whom |
| Network settings | what every machine takes unless it sets its own; *Documents for audits* (see [Security](security-reference.md#documents-for-audits)) |
| Module sources | additional sources for apps. Their scripts run as root on machines that use them |
| Help | the documentation, and whether this controller has the build tools to make install media |

An area that asks kiwi-server itself (Accounts, Access rules, Recovery and the
like) is made when you go there. The window's *Check now* asks the machines for
their state again (a status check) and, on such an area, asks for the area
again.

## Preferences

Open *Preferences* in the ☰ menu (Ctrl+,) to change these settings:
Kiwi Server's icon, the kiwi in any of kiwi-icons' colourways and styles (as in
Kiwi Apps); light or dark; the App log kept under the bell; *Applying*: when
this controller's network data belongs to a control node, the machines are
applied there and the log shows here (on by default).

The name of the open network at the top of the sidebar is a menu: it lists the
networks this computer knows by their *Network name* (without one, by their
domain), each with its domain and whether its secret store is open here. A click
opens that network; changes that are not saved are asked about first. The
commands in a terminal keep the network set with `kiwi-server network use`.
Below the networks the menu has *Open fleet file…*, *Start a new network…*,
*Join as controller…* and *Restore network…*.

The ☰ menu holds what is about a network as a whole and about Kiwi Server:
*Open fleet file…*, *Start a new network…*, *Join as controller…*,
*Restore network…*, *Sync now*, *Status page*, *Preferences*, *Help*,
*About Kiwi Server* and, in a section of its own at the end, *Delete network…*
([Delete a network](machines-reference.md#delete-a-network)). This destroys the LUKS keys on every machine, the control node last.

## How it talks to the machines

Once a minute while the window has the focus Kiwi Server runs
`kiwi-server status --porcelain`, which is also where it is decided what counts
as a problem. On a controller joined to a control node that is the control
node's own status check: it watches the machines all the time, and they report
to it automatically, so nothing is asked of the machines from here. Kiwi Server
also follows the control node's changes (`kiwi-server control watch`): when a
status check, a job or an apply there changes something, it asks within ten
seconds instead of at the next minute. A machine that somebody restarts or switches
off is *Restarting* or *Switched off* there, not *Unreachable*; while the control node
itself restarts, a line above every page says who planned it and since when. Without a
control node, or when its word on a machine is older than 15 minutes, the
machines are asked from here, over SSH and read-only. Kiwi Server tries the machine's name and other addresses with a known SSH host key or a host certificate signed by the network's CA.
Use `apply --ssh` to specify another address.

A closed secret store shows a banner with *Open*, and the corner of the
sidebar closes it again. When it does not open with this controller's key,
*Open with recovery key…* opens it with the recovery key (`secrets open
--identity -`: the key goes to kiwi-server on stdin and is never written to a
file).

Kiwi Server tells one failure of a command from another by its name, not by
its sentence, so a message can be reworded without breaking a button. It starts
kiwi-server with `KIWI_NAMES=1`; kiwi-server then adds a line
`kiwi-error: NAME` after an error that has a name (`kiwi-note: NAME` before a
line Kiwi Server acts on), which Kiwi Server does not show. In a terminal
nothing changes.

## Actions

*Apply*, *Make install media* and *Render* run the CLI and stream its output.
*Make install media* lists every machine with the disk it will wipe before it
starts.

*Desktops* (on *Devices*) lists the desktops, the people's computers with Kiwi Agent that
the network looks after ([machines.md](machines-reference.md#desktops)), each with what the
control node last heard of it: Reporting or Away, its operating system, its VPN, its disk,
its updates. A desktop's ⋮ holds what one can do with it: *Update OS* and
*Apply profile* (jobs its machine agent takes within a minute), *Enrolment code…* (a new
one-time code that Kiwi Agent on it takes to enrol) and *Remove…*. *Add desktop…* opens
*Add device* at *PC or laptop*. The code, the jobs and the reports go through
the control node: without one, the desktops are listed by name.

*Add device…* (on *Devices*, and in the menu's search) asks what the new thing
is, then only what that kind needs, as the control page does
([control.md](add-devices.md)):

- *Smartphone*: a name, *Controller* (it may manage the network), a *Group* (each with its
  access; a controller's list has only those that open the admin services) and *VPN traffic*. As a *Controller* it also has *User choice* (the
  person may change the tunnel), and the control node makes the phone's one QR code
  (`kiwi-server control add <fleet> phone <name> --manage`): in Kiwi on the phone,
  *Join as controller*, scan it. Otherwise the device's QR code and its WireGuard config
  are shown.
- *PC or laptop*: *Desktop* and *Managed desktop* ask for a name, *On the VPN*, a group and
  *VPN traffic* (a desktop: *Split tunnel* first, a managed one: *Full tunnel*), then show its
  enrolment code; *VPN only* asks the same as a phone and shows its QR code and WireGuard config.
  As a *Controller* it is made by the control node (`kiwi-server control add`), which checks
  its group, and Kiwi Server shows its controller invite too.

The group offered first is the one a new device should get: one without the admin services.
*VPN traffic*, *Split tunnel* (only the network through the VPN) makes a split
config, as `enroll --split` does (see [Joining the VPN](network-reference.md#joining-the-vpn)).

Kiwi Server writes plain YAML: comments in a hand-written fleet file are not
kept when it saves.
