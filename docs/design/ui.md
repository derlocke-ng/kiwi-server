# The control page, Kiwi Server and Kiwi as server management (design, 19 November 2026)

The owner, 19 November: the control page, Kiwi Server (the desktop app for controllers) and Kiwi,
the Android app, should work like server management software does (Foreman was named), stay
fast with many machines, and say what is going on with a machine instead of "unreachable". This
design comes from a study of ten such tools and of our own code. The order at the end is the
plan; each step there says what of it is built.

The size to design for (the owner, 20 November): one company with three masters (one network:
a main one, a fallback, load shared between them, for reaching one headquarters from another),
and per site its machines and its people's devices: a main building with 30 nodes and 200
devices, an IT department with 10 and 20, a second building with 10 and 30, a third with 2
and 4, a headquarters abroad with 20 and 100. About 70 machines and 350 devices at five sites,
and linked networks of other companies beside it. The Devices area needs the same table,
search, groups and sites as Machines.

## What was found in our code

- A machine installed anew waits at boot for its LUKS password, and `status` calls it
  "unreachable": it knows "disk locked" only for an initramfs whose SSH host key is on record,
  which a fresh install's is not. `kiwi-server next` does know this case.
- Hints are plain text in two tables; "If something breaks." (the area now called Recovery)
  has no link, on the control page or in Kiwi Server.
- One thing has several names: the module `dns` is "Ad blocker (Pi-hole)" by its title, "dns"
  under Parts, `km-pihole` as a container. Problems name containers ("nextcloud-aio-apache is
  not running"). The control page says "Linked networks", Kiwi Server "Federation".
- Slow: several pages start `kiwi-server … --porcelain` at every view (0.3 to 0.6 s each);
  the status check of the machines runs every 10 minutes and is written only when the last
  machine answered or timed out, behind the one job lock; Kiwi Server probes by itself as well.
- Kiwi Server: its window forgets its size; its 25 dialogs cannot be resized (libadwaita's
  dialogs never can); text is cut at fixed lengths.

## What others do, and what to take

| From | Take |
|---|---|
| Foreman | one status from sub-statuses; install states by name; filters as text that can be bookmarked |
| Proxmox | the task log always in view; filters `status: node: tag:` |
| Portainer | a health bar above the list; a click on one of its segments filters |
| Rancher Fleet | the worst state wins and rolls up; "ready of total" |
| NetBox | what we did and what was seen are two things; a change log per object |
| Checkmk | unreachable behind something that failed is not "down"; a problem someone acknowledged leaves the overview |
| Tailscale | every filter has a text form |
| AWX, Semaphore | a job's output with a result per machine; run again, filled in |

To avoid: a state without its cause; actions that hit "all shown" unless ticked; several words
for one kind of group.

## The design

**Machines: a table, grouped by site** (`network.site`, in the fleet file already).

```
Machines  [This network v]   25 · 22 fine · 1 waits for unlock · 2 want a look
[search]  state:[all] site:[all] part:[all]      3 ticked: [Check][Preview][Apply]
v Main building (12)   11 fine · 1 waits for unlock
[ ] lime    waits for unlock  node    Files, Git +2    reinstalled 21:40
> Second building (3)  all fine      > CEO (3)  1 asleep      > IT (4)  all fine
```

- Columns: state, name, site, role, apps, the fullest disk, last apply, last backup, last
  report.
- The filter is in the address (`site:ceo state:down`), so it can be bookmarked. The counts
  above the list filter on a click.
- The worst state of a site is its state, but "Waiting for unlock", "Suspended" and
  "installing" are their own, never "Unreachable".
- Linked networks are a choice at the top. A linked network shows what it opened to us; more
  only if both sides agree to exchange it.

**A machine's page.**

```
lime  [waits for unlock]        Main building · Node
Reinstalled 21:40 from lime-encrypted.img (admin). First start: waits for its LUKS password.
[Unlock it]   Disk unlock   Recovery
Overview | Services | History | Backups | Settings
```

- A line that tells its story: what was done to it last, and what the last status check saw.
- Every hint is text with its actions, from one table; the control page, Kiwi Server and Kiwi
  show the actions as buttons or links.
- Its audit log (the History tab above): applies, rebuilds, status checks that changed its
  state, with who did it.

**A machine's states**, from two sources: what we did, and what the status check saw.

| State | How it is known | Missing today |
|---|---|---|
| described | the fleet file | nothing |
| install media built | the install media exist; the audit log | nothing |
| installing | the hosting provider, for a rented server | a mark when an install starts |
| waiting for unlock | its initramfs answers | the first-boot case that `next` knows |
| setting up | a running set-up or apply | nothing |
| running, suspended | the status check | nothing |
| unreachable | no answer, and none of the above | the time of its last report |
| removed | the audit log | its row kept in the audit log |

**One name per thing.** In a list of a machine's apps (the Machines table, a machine's
*Details*) an app is a chip with its module's name, what runs: `dns`; its title shows when you
point at it. Titles ("DNS server (Pi-hole)") are for Settings, where there is room (2 Dec 2026).
A container is named under its app: "Files (Nextcloud): nextcloud-aio-apache is not running".
An app is what runs on a machine (the word "part" until 8 December 2026); "module" stays for
the package, in kiwi-modules and in Module sources. Our own three apps are always named:
Kiwi Server, Kiwi and Kiwi Agent, never "the app". "Linked networks" in Kiwi Server too. The
whole list of words is in [words](../words.md).

**Fast.** One store of the machines' state (the state store) in the control page's process.
Each machine is asked on its own timer (a minute when running, 15 seconds while it changes) and
written as it answers, outside the job lock. Pages only read the state store. What a command
works out, such as access, NBDE (Network-Bound Disk Encryption) and recovery, is kept until the
network changes. The control page gets changes pushed instead of loading itself anew every
6 seconds.

**The control page and Kiwi Server offer the same.** What one can do, the other can too; a gap
in either is a bug (15 November 2026). Two are Kiwi Server's alone: *Render every machine* and
*Make all media…* work on the controller's own computer with the network's files. The control node
writes no machine's rendered secrets to its disk and makes install media for one machine at a time.
The page leaves them out, and its place as JSON does not send them to Kiwi (26 December 2026).

**One API under all of it.** `/api/v1/machines`, `/machines/{name}`, `/events`, `/jobs`: the
control page renders the same data Kiwi and a later Windows app read. Kiwi Server reads the
control node's state store instead of asking the machines itself.

## Kiwi Server on kiwi-template's kit

[kiwi-template](https://github.com/derlocke-ng/kiwi-template) holds the kit every Kiwi app
shares, and the UI rules. Kiwi Server moves onto it (the owner, 19 November).

- **How:** the kit as a copy pinned in `VENDORED`, like kiwi-modules and kiwi-stack
  (`kiwi-template=vX.Y.Z`, copied by `tools/vendor.sh`, guarded in CI). The kit is never edited
  in kiwi-server. The one file `gui/kiwi-server-gui` becomes a package with the kit inside.
- **What it gives at once:** a window that remembers its size (rule 7), the job strip with its
  output in place of the small log pane (rule 10), the shared header, menu, About and
  Preferences (rules 2, 3, 5).
- **Cannot resize:** the rules keep dialogs as dialogs, in three widths. What needs room (logs,
  Accounts, Access rules, Audit log) becomes a page in the main window, which resizes.
- **Cut-off text:** a new line for rule 9: text a person must read wraps; only a name in a
  one-line row may be cut, with the whole in its tooltip.
- **What the kit gets, for every Kiwi app:** status pills, filter chips, the help button, a
  list with search, sort, groups and ticks, a page for one item (pill, status line, actions,
  tabs), a timeline. Kiwi Server keeps what is its own: the columns, the states, the settings
  form, the Network map.

## Desktops

A desktop is a person's computer with Kiwi Agent (a Debian desktop, Fedora Silverblue or
Bluefin). It is neither a device nor a machine: desktops are a list of their own, a device has
only a WireGuard config, and a machine is a server of the network. The network knows a desktop's
WireGuard key, the network's CA, its disk's Clevis policy (which Tang servers unlock it; see
docs/design/unlock.md) and its OS updates.
It is managed where everything is: the control node, through the same API. Kiwi Agent, the app
on that desktop (control-plane.md names it), uses that API as Kiwi does: it enrols the desktop,
shows its state and its services. Not a second management tool with a network of its own.

## Modules of one's own, on one's own git

A network can keep its own modules on its own Forgejo (the `git` app): fork
kiwi-modules-community or start a repository, and add it as a module source by its link
(`kiwi-server sources`, pinned to a commit). That is the way for software a company needs and
nobody else packages, Windows server software included:

- Windows containers do not run on Linux: a container shares the kernel of the machine it runs
  on.
- A Windows program in a Linux container with Wine or Proton: works for many, not for what
  needs Windows services, drivers or a domain.
- A real Windows in a container as a virtual machine (QEMU with `/dev/kvm`, as the project
  dockur/windows does): runs everything, costs a Windows licence, 4 GB of memory and a large
  disk per instance.

A module for either is a module like any other. Not built or tried yet.

## Windows

WSL first, for the command line. Later a Windows app like Kiwi: it needs a control node to do
everything, and can start a new network with the install media.

## Order

1. `status` knows a first start that waits for its LUKS password; the story line; hints with
   actions.
2. One name per thing.
3. The state store, a timer per machine, the kept answers. Built so far: the kept answers and
   the status check that writes each machine as it answers (2.253); the status check beside a
   running job (2.258).
4. The Machines table on the control page, with sites; no cap at 50. Built in 2.256 (the column
   last apply comes with step 3's state store).
5. `/api/v1` and pushed changes; Kiwi Server reads the state store. Built: `/api/v1/events` and
   the pages that follow it, `/api/v1/status`, `machines`, `activity`. Kiwi Server follows them
   (`control watch`).
6. Kiwi Server as a package on the kit: remembered size, job strip (built in 2.254),
   Preferences. No new screens.
7. A kit release with pills, chips, list, item page and timeline; Kiwi Server uses them; linked
   networks as a choice.

Steps 6 and 7 said where the machines go in Kiwi Server and not where the network's other areas
go; step 6 even said "no new screens", and step 7 waited for a kit release. The review of
1 December 2026 found the result: the Kiwi Server window had places for machines only, and
everything else sat in two submenus and in Preferences. Decided that day (the owner's answers to
the review's ten questions): Kiwi Server takes the control page's structure, built in
kiwi-server itself and moved to the kit when a second app wants those pieces. Built on branches,
each step shown as pictures before the next: the fifteen areas in the sidebar from one list
(`lib/kiwiserver/areas.py`), the Machines table (`machtable`), a machine's five tabs, its
settings in two lists with one place to add an app, Find (Ctrl+K), and one bar for what is not
saved and not applied. An audit then looked up every action of the old Kiwi Server in the new
one (240; none is gone) and traced the review's 22 everyday tasks again (14 are one or two
clicks, 8 before). What it found is fixed on the last branch, which also brings desktops to the
Devices area, the control page's *Only what it sets itself* to a machine's settings, and Access
rules as a list of groups that open.

## Decided (the owner, 19 November 2026)

- **A site is where machines stand** (`network.site`): a building, a part of one, a remote
  building, a home, a friend's home (since 2.334.0 worked out from the machines' reports:
  [decisions](decisions.md)).
- **A linked network shows only what it allowed us**: as a rule the services we may reach, no
  summary of its machines. One Kiwi network is one organisation (a main master, perhaps
  standby masters, many nodes); a linked one is another: a sister company that shares more, a
  competitor sharing resources for a project, a friend's network to play together over the VPN.
- **What is ugly in Kiwi Server** is the machine's page itself: the size of its Overview, and
  Settings with its module and system tabs under "Machine kiwi-node / master". That page is
  what step 6 and 7 rebuild, not only the dialogs.
- **Who it is for:** people interested in IT, who know what an IP address is or can look it up.
  The control page, Kiwi Server and Kiwi use the proper words where a thing has one; the docs
  explain each word where it first appears. Not a tool for people who want nothing explained, and not one that hides its terms.
- **Automated to the end:** a network runs without its admin doing anything. Things break; then
  the admin changes the disk or replaces the machine, and the software does the rest. Every
  place where a person still has to act is a gap to close, and until then the control page says
  exactly what to do, with the button.
