# The control node

One node at home runs kiwi-server by itself, so the fleet needs no desktop
that is always on. It has a page for the phone: `https://control.<host>`,
open to the mesh only.

It checks every machine every ten minutes and sends the role to RAM masters
that booted. The page:

| | |
|---|---|
| **Home** | how the network is, in one line and four numbers (machines on, services running, the oldest last backup, devices); what wants a look and what that means; a picture of the network: who is linked to the master, its standby, the networks linked to this one, and a zone per site |
| **Machines** | every machine in a table by site, with a filter; add a machine; update everything |
| **Services** | every service in one table: whether it works and its last 90 days, how fast it answers, where it is open (VPN, Internet, Tor: the badge copies the address), and under its name **Settings** (what kiwi-server sets for it) and **Admin page** (the app's own, for what is inside it) |
| **A machine** | what it is, how busy and how full it is, what runs on it; Check now, Preview, Apply, each with what it does |
| **Devices** | the phones, tablets and laptops on the VPN, with *Change* (*Traffic through the VPN*: *Everything* or *Only the network*, a split config, see [Joining the mesh](network.md#joining-the-mesh)) and *Remove*; the people's computers that report; *Add a phone or computer* (below) |
| **Accounts** | with the accounts module: requests to accept or deny, invite codes, the accounts and their password links, which services sign people in with them; Jabber's sign-up page too; [erase a person everywhere](#erase-a-person-everywhere) |
| **Linked networks** | from Home: what other networks may reach here, and whether this network leaves to the Internet through one of them |
| **Backups** | when each machine was last saved and where; bring a part of a machine back from a snapshot; fetch a copy of the network itself, or save one on the machines |
| **Controllers** | the computers that may manage the network; add one with a link |
| **Activity**, **Help** | what was done by whom; how do I…, and what the words mean |
| **The status page** | for everyone on the network, without a login, at `https://status.<host>`: every service with what it is for and whether it works, the game servers, how to get an account |
| **The status page for strangers** | under a public name (`control: { public_status_hostname: … }`): the services open to the Internet, whether they work, how to get an account |

The menu is in groups: Home, Machines and Services; *Access* (Devices, Accounts,
Access rules, Linked networks); *Safety* (Backups, Recovery, Disk unlock, Controllers); *More*.
On a computer the menu is at the side, with how the machines are below it; on a phone
it is a bar at the bottom, with the rest under "More". The page follows the device's
light or dark setting, and the moon button switches it (kept in a cookie of that
browser). Styles, drawings and the picture come from the node itself: nothing is
fetched from anywhere else, so the page works when the Internet is down.

Settings are changed on the page too: "Settings" in the menu or on a machine's page, and "Settings
for every machine" on Home for what all of them inherit. They are the fields the app
shows, from one shared list. A change is checked before it is kept; "Apply" then
brings it to the machine. The app does the same from a computer and sends its changes
here by itself.
Below the settings for every machine, *Documents for audits* gives drafts of the documents an
audit asks for, as one zip file: see [Documents for audits](security.md#documents-for-audits).

## Set it up

In the app: menu, **A home server that looks after it…**. Pick the home
server, type a password twice. Done.

By hand, the same steps:

```yaml
hosts:
  papaya:
    node:
      modules: [vpn-client, reverse-proxy, control]
```

```bash
kiwi-server secrets init ~/kiwi/fleet.yaml            # once: the secrets become the encrypted store
kiwi-server serve ~/kiwi/fleet.yaml --set-password    # the password that opens it on the node
kiwi-server apply ~/kiwi/fleet.yaml papaya            # the module
kiwi-server control push ~/kiwi/fleet.yaml            # the fleet, encrypted, to the node
```

Then, from a device on the VPN: `https://control.papaya.<domain>`. The first
login opens the fleet.

## Start a network from the page

A machine with nothing on it yet can ask the questions itself, the same ones as
`kiwi-server init` and the app. On any Linux machine at home with podman:

```bash
mkdir -p ~/kiwi-control
```

```bash
podman run -d --name kn-control --network host -v ~/kiwi-control:/fleet:Z --tmpfs /run/kiwi:size=2g,mode=0700 -e XDG_RUNTIME_DIR=/run/kiwi ghcr.io/derlocke-ng/kiwi-server-control:2 serve /fleet/fleet.yaml --listen 0.0.0.0:8740 --https 0.0.0.0:8743 --wait
```

```bash
podman logs kn-control
```

The last command shows a setup code and the fingerprint of the page's own certificate. Open
`https://<the machine's address>:8743` (the browser warns once: compare the fingerprint) from a
computer in the same home network, answer the questions, type the code and choose a
password for the page. The page then shows the recovery key once: write it down.

- The code proves that the person at the page is the one who started it. Five wrong
  tries from one address and the page waits ten minutes.
- A master at netcup: *Sign in and pick it*, with the setup code, opens netcup's sign-in
  in a new tab. Once you confirm it there, the page lists the account's servers and the
  one you pick fills in the address. The login is kept with the network's sealed secrets,
  so the master can later be installed from the page without signing in again. Without
  it, type the address.
- The new network is made in memory. On the disk are only the encrypted files
  (`fleet.yaml.age`, `secrets.age`); after a restart the password opens them.
- Until the machine has its role, the page has a certificate of its own (made at each start, so the
  browser warns once; the screen shows its fingerprint to compare), and plain HTTP only sends the
  browser to it. The setup code, the password and the hoster's sign-in never travel unencrypted.
  Still, do the first run at home, not over a network you do not own.
- A control node that waits for `kiwi-server control push` shows the same page; a push
  from the computer the network was made on takes its place.

### From the Kiwi app

The Kiwi app runs the same first-run setup without a browser: it asks the page's questions
itself and sends the answers as JSON. The page and the app share one code path, so the
checks, the setup code and its count of wrong tries are the same. The phone's own
controller key becomes the secret store's first controller (a controller is a computer or
phone with its own key that may manage the network), so the phone manages the network at
once, with no invite. These routes answer only while the machine waits for its first run:
after it, and while another network's control node adopts the machine, they give 409 with
`error`. None of them needs a login.

| Route | What it does |
|---|---|
| `GET /api/setup` | the questions as the page asks them: `steps` (each question with `id`, `label`, `help`, `type`, `options`, `default`, `when`, `advanced`, and `fields` for the machines), `found` (what this machine found: home network, router, time zone …), `free` (`addresses` that look free, `names` for machines), `starter`, `this_machine` (`{address, name}` on a starter, else `null`) and `code_state`: `"waiting"`, or `{"locked_until": T}` (seconds since 1970) after five wrong setup codes. Nothing secret is in it |
| `POST /api/setup` | `{code, answers, password, controller: {name, key}, hoster}` gives `{recovery_key, token, network: {domain, control_url, ca}, error}`. `answers` holds `{question id: answer}` and `nodes: [{preset, address, name, target, disk}]`; without `nodes`, the machines the page starts with. `controller.key` is the phone's age public key. The secret store gets classic keys unless `answers.store_keys` is `combined` (hybrid keys: classical and post-quantum combined), and a controller key of the other kind is refused before anything is made. `recovery_key` is shown this once (`Cache-Control: no-store`, never logged); `token` is a bearer token for that controller, like the one `POST /api/controller/hello` gives, good for ten minutes; `ca` is the network's CA certificate. Once the network is made, the answer is always 200 with `recovery_key`: if the token or the network's details could not be made, that one is `null` and `error` says what to do (log in on the control page with the password); else `error` is empty |
| `POST /api/setup/hoster` | `{code, hoster}` (`netcup`) gives `{handle, url, user_code, state, error}`: the page's *Sign in and pick it*. The app opens `url` in a browser |
| `GET /api/setup/hoster/{handle}` | how the sign-in goes: `state` (starting, signing-in, listed, failed), `url`, `user_code`, `error` and `servers: [{id, name, address}]` once listed; 404 for a handle it does not know. To use one, send `answers.provider_server` (its `id`), `answers.master_address` (its address) and `hoster` (the handle) with `POST /api/setup` |

A wrong answer gives 400 with `{error, wrong: {field: why}}`, as `POST /api/settings` does:
a question's `id`, `nodes.0.address`, `password`, `controller.name`, `controller.key` or `code`.
A wrong setup code counts with the page's: the fifth from one address gives 429 with
`locked_until` and `Retry-After`, and so does every try until the first of those five is ten
minutes old. The app trusts the page's own certificate by its fingerprint: see
[design/starter.md](design/starter.md#from-the-kiwi-app).

### Then the machines

Home lists the machines that are still to set up, the master first, each with its next
step as a button:

| Step | What the button does |
|---|---|
| Make its install media | builds the machine's ISO (about 1 GB, a few minutes) |
| Fetch the install media | downloads it to your computer, for a USB stick or your hoster's ISO upload |
| Install it at netcup | for a master at a provider: makes the media, signs in (the task shows the page to open) and installs it there; everything on that server is erased |
| Give it its place on the VPN | a machine at home, once the master runs |
| Set it up | when the machine is installed and on: gives it its role |

A machine's page has tabs: Overview, Services (with the logins), History (what was done to it
and how it ended), Backups and Settings. Overview's *What you can do* has *Install firmware
updates* while fwupd, the firmware updater, offers one on the machine
([Firmware updates](machines.md#firmware-updates)).

A job that restarts the control page itself (an apply to the machine the page runs on) does
not get lost: the page's view of the job and `kiwi-server control run` wait for the page to
come back. If the job ended with the page, an apply is run once more by `control run`; on the
page, start it again. An apply that has nothing left to do ends at once.

### The Machines table

Machines is a table with a row per machine. The masters and their standbys come first, as a
group of their own; the other machines are grouped by site (where they stand: `network.site`
in the fleet file). Each row has the machine's state, its role, its parts,
three small meters (CPU, memory, the fullest disk; point at one for the numbers), its last
backup and when it was last seen. A site's line says how its
machines are ("11 fine · 1 waits for unlock").

A site is where a machine reports from (the router it sees), called what most of the
machines there have as `network.site`; a machine carried elsewhere is listed there,
marked *moved here*. Each site's people's computers are under its machines, as *Desktop*
or *Managed desktop*, with whether they are on and their system; one at a place no
machine stands at is under *elsewhere*. Ticked desktops get *Update* and *Apply profile*.
A desktop's name leads to its own page: Overview, Settings (*A managed desktop*), History
(its updates and profiles), and in its menu *Join code*, *Install media* (its system and
keyboard; the control node makes them, then *Fetch the install media*) and *Remove*.

A machine has one state: fine, wants a look, has a problem, not reachable, waits for unlock
(its disk waits for its key), being installed, not set up yet, asleep, or not checked yet.

The counts above the table filter on a click. The filter is text, and it is part of the
page's address, so a view can be bookmarked:

| Filter | Shows |
|---|---|
| `state:down` | machines in that state: `bad`, `down`, `unlock`, `warn`, `installing`, `new`, `asleep`, `ok`, or a word of the state ("fine") |
| `site:main` | machines at a site whose name contains it (spaces as `-`) |
| `part:dns` | machines with that part, by its name or its title |
| `role:master` | machines with that role |
| `lime` | machines whose name contains it |

Several filters narrow the list; the same kind twice is either-or (`state:down state:bad`).

Tick machines (the box in a site's heading ticks the whole site) and a bar appears: Check,
Preview or Apply the ticked ones, one after the other.

### Two masters

A network can have two masters in use, each with a range of its own (see
[the design](design/two-masters.md)). Then the page shows both where it matters. With one
master none of this shows.

- **Home**: a card *Masters*, each master with its range and whether it answers now, as the
  last look saw it. When one does not answer, the card says who carries the network:
  "gate-b does not answer: gate carries the network until it is back."
- **Machines**: each master's range beside its name.
- **A machine's page**: under Details, its address on each master (*VPN addresses*); a
  master's page shows its range.
- **Devices**: each device's address on each master, and, beside *Everything*, the master
  that carries its Internet: the first master in its config.
- **A desktop**: on its Overview and under *Computers that report*, the master that carries
  its Internet now, as its agent says. The agent (version 17 and later) moves the Internet to
  the second master while the first does not answer.

The app shows the same.

### The Devices table

Devices lists every phone and laptop on the VPN in a table: its name, its group, its address
on the VPN, and whether everything or only the network goes through the VPN. With more than
one group, the counts above the table filter by group on a click. The filter is text in the
page's address, as on Machines: `group:staff`, a part of a name, or the start of an address
(`10.9.8`). Each row has *QR code* (shows the device's code and file again) and *Remove*.
*Change*, next to what goes through the VPN, turns it the other way: the masters give the
device's config again and the page shows its new QR code. The device sends as before until it
has the new one.

**Add a machine**, at the top of Machines, asks three things in turn: what it is (a machine
at home, a rented server, a board, a desktop, a router), how it gets its system, and what
it does with its name. *What it does* lists every part the network has, grouped as in
Settings: start from one of the presets (cloud, gateway, nothing yet), then tick what else
it runs. Every way is a form the control node carries out itself:

- *It runs the starter stick*: its address and setup code (below).
- *Install media made here*: the machine is added, and its page shows each next step as a
  button: its place on the VPN, its install media, *Set it up* once it runs.
- *It runs Debian already* (or Armbian, on a board): its address, its login and its password.
  The password is used once, to put the network's key on it and for `sudo`, and kept nowhere;
  then the machine is taken over and set up as it is, at the address it has. A machine whose
  disk is not encrypted is taken over only with the tick *Its disk is not encrypted, and I
  accept that* ([why](security.md#encrypted-disks)).
- *Only its system, a role later*: a bare machine; its role later, in its settings.
- *A rented server*: the master while the network has none (below); once it has one, a second
  rented server that stands by for it.
- *A board*, *An image made for it*: Armbian for the board (its name at dl.armbian.com),
  made here as an image for its card. That image is not encrypted, so the board is set up
  only with the tick *Its card is not encrypted, and I accept that*.
- *A router*: its address and root password. The control node gives it its place on the VPN
  and runs the router's script on it; the password is used once and kept nowhere.
- *A desktop*: its form, then its page with the command that joins it.

The app's *Add a machine* asks the same, in the same words, and runs the same.

A machine without a fixed address is set up at the address your router gave it; the page
asks for it. A fixed address needs your router's address too: it is taken from the machines
the network has, and while none of them names it the form asks for it ("Your router's address").

**A network without a master** ("No master yet" in the first questions): its machines
are off the VPN and answer at their fixed addresses at home; the first one answers for
the names. Away from home nothing opens. *Add a machine*, *A rented server*, takes its address
on the Internet, or signs in at netcup and lets you pick the server; the machines at home
then go onto its VPN, and Home lists the steps:
the master first, then each machine's place on the VPN and its setup.

**A machine started from the starter stick** needs no install media: start it on the
home network, and its screen shows its address and a setup code. *Add a machine*, *A machine at home*, *It runs the starter stick*: type both, say what it does, and "Take it in". The
code shows that you are at that machine; the control page hands it the network's key
and sets it up, and the starter's own page goes away. It keeps the address it has, as a
fixed one, and its disk is not encrypted (the starter installed it already). While no
machine of the network names the router, the form asks for the router's address as well;
what is missing is said before the machine is told anything. The app
does the same (*Add a machine*), and so does a terminal:

```bash
kiwi-server take-in ~/kiwi/fleet.yaml 192.168.1.40 --code abcd-1234 --preset cloud
```

`--gateway 192.168.1.1` gives the router's address there. From a computer in the same
home network it is not needed: its own router is taken.

Install media hold the machine's keys, so they are made in memory and never on this
machine's disk: they are gone after a restart and after the machine is set up, and
"Make the install media again" brings them back. Two fit at a time with the control
module's default (`ram_mb: 2048`).

### Logins

The *Services* tab of a machine's page has a card *Logins* with one row for each service: its
name as a link to it, and its user name. *Show password* fetches the password
and *Copy* copies it. The password is not part of the page before you ask for
it. *Activity* then records that the logins of that machine were shown. It
does not record the passwords.

On the *Services* page, the link *login* beside a service leads to that card. What the list holds and where the passwords come from:
[Sign in to a service](machines.md#sign-in-to-a-service).

### A warning on purpose

Two reports are about the network under the VPN. *Its clock was set back*: WireGuard
takes no connection dated before the last one it took, so after a clock is set back the
VPN's other ends may refuse the machine until the time has caught up; the warning names
that time and goes by itself ten minutes after it. *Packets were cut into pieces here*
(a note, for an hour): a tunnel's MTU is larger than its path carries;
`kiwi-server mtu` measures it ([measuring the MTU](network.md#measuring-the-mtu)).

Every problem a machine reports says what to do about it. A warning that is so on
purpose (an unencrypted disk on a machine that must start by itself, say) has
*Leave it out*: from then on it is a note on the machine's page, not a warning,
and no message is sent about it. For an unencrypted disk it is also the acceptance
without which the machine gets no password or key ([Encrypted disks](security.md#encrypted-disks)). It is the machine's setting `quiet` (*Warnings
left out*), which takes `disk-plain`, `data-disk-plain`, `clock`, `memory`,
`failed-units`, `unhealthy` and `not-applied`. Something broken never goes quiet.

### The role script

Below a machine's details, the button *The role script* opens what *Apply*
sends to that machine and runs there, as plain text. It is made when you open
the link, in the memory of the unlocked store, and is written nowhere. It
holds the machine's secrets, so keep it to yourself. *Activity* records that
it was shown. In the app: *Role script* in the machine's menu; in a terminal:
`kiwi-server script FLEET HOST`.

### The password is forgotten

"I forgot the password" on the login page takes the recovery key and a new password.

### Bring a network back from a copy

The same first page has a second way in, for a network that exists already and whose
computer or control node is gone: **I already have a network: bring it back from a
copy**, above the questions. It asks for five things:

| Field | What to give |
|---|---|
| The copy | a file named `fleet-….tar`: from "Fetch a copy" on the Backups page, from `kiwi-server backup --local`, or from one of your machines (`/var/lib/kiwi-server/backups`) |
| Recovery key | the one shown when the network was made; it starts with `AGE-SECRET-KEY-` |
| Setup code | from `podman logs kn-control`, as for a new network |
| A new password, twice | 12 characters at least |

The page then opens on Home, logged in, with the machines of the network.

A login ends 30 minutes after you last did something on the page (its own
refreshes do not count), and 12 hours after you logged in whatever you do: a
browser left open at a computer nobody watches does not stay in.

- The copy is opened in memory. On the disk are only the encrypted files, as after a
  first run.
- The password of the page you had before stops working. So does the key of a
  computer's keyring that the store listed as `desktop`: a node has no keyring.
- A recovery key that does not open the copy, or a wrong setup code, brings nothing
  back. Five wrong tries from one address and the page waits ten minutes.
- A copy larger than 64 MB is refused.
- A copy of the older kind, `fleet-….tar.enc` with a passphrase, is not taken here.
  `kiwi-server restore` on a computer opens it.
- Files that `backup.extra` added to the copy are left out, because a control node
  keeps the store and the fleet file only. Activity says how many.

**A copy is not signed.** Someone who can replace the file where it is kept can put
another network in its place, and your recovery key would still open it. Look at the
machines' names on Home after a restore: they should be yours. [Backups](backups.md#what-a-copy-holds)
says what a copy holds.

## Secrets

Nothing rests on the node in the clear. Its disk holds `secrets.age` and
`fleet.yaml.age`, encrypted for the store's keys, and a salt.

| | |
|---|---|
| The password | makes an age key (scrypt, with the salt); that key is one of the store's keys, combined (classic and post-quantum) for a store whose keys are. No hash of it and no key file is stored. |
| Logging in | opens the store and the fleet file into RAM inside the container. Job logs and rendered stacks stay in RAM too. |
| A restart, a power cut, **Lock** | locked again: the node does nothing by itself until the next login. |
| A stolen disk | holds encrypted files; each guess at the password costs scrypt (64 MiB). Use a long one: 12 characters at least. |

A store with classic keys can be moved to combined keys (classic and
post-quantum together) on **Controllers**, **Move to combined keys…**. The page
shows a new recovery key first and moves the store only after you have typed its
last 8 characters back together with the page's password. The password stays the
same. The other computers join again with an invite. The store as it was stays
beside the new one until you press **Delete it** on Controllers (or, in the app,
**Locking**, **Delete the store from before the move…**). While a task runs on
the node, a move waits 15 seconds at most, then it is refused and nothing
changes.
[Move a store to combined keys](security.md#move-a-store-to-combined-keys) says
what changes.

So after a power cut someone logs in once, from the phone. Or the node unlocks
by itself, with the help of another machine:

```yaml
papaya:
  unlock: { control: house }    # a Tang ring that another machine serves
```

After the next login the node keeps its key encrypted for that ring. After a
restart it asks the ring and opens with nobody there (seconds). If the ring's
machine is off it stays locked and the page says which machine it waits for.

With one ring the control node hangs on one machine. Name more, and any one of
them opens it:

```yaml
papaya:
  unlock: { control: [house, attic] }   # lychee's ring or medlar's: either opens it
```

Or ask for more than one at once, as a disk's `unlock.threshold` does
(clevis sss): with `control_threshold: 2` two of them have to answer together.

```yaml
papaya:
  unlock: { control: [house, attic, home], control_threshold: 2 }
```

Both are also settings of the machine on the page and in the app (*Disk unlock*).
A ring that does not answer when the key is made is left out with a note, as long
as enough others answer; the next login tries again. `kiwi-server recovery` counts each of them when it says
which machines come back by themselves after a power cut.
A stolen disk alone opens nothing; a thief would also need to reach the ring
on your network, the same trade your encrypted disks make. The app's control
dialog offers this as "After a power cut".

## Add a phone or computer

One button on Home and on Devices, **Add a phone or computer**, asks first what the
new thing is, and then only what that kind needs. The desktop app has the same steps
(Devices, *Add a phone or computer…*), and so has the API (`/api/add`, below).

- **Smartphone.** Its name, its *Group* and *Controller*. A controller is a device that may
  manage the network. Each group says what it may reach, in the words of *Access rules*.
  *Controller* is ticked by itself for a group that opens the admin pages (the control page
  is one of them), and only such a group may have it: a phone in another group could not
  reach the control page over the VPN. When the page cannot read what a group reaches,
  it makes no controller.
  - Ticked: the page shows one QR code, and the same as a link, *Open in Kiwi app*
    (`kiwi://…`, for the phone itself). In Kiwi on the phone, *Run a network*, scan it.
    It puts the phone on the VPN and joins it as a controller, in one go and from
    anywhere. *Traffic through the VPN* is not asked: the Kiwi app changes it itself. The
    first code needs a group of its own on the masters and the control node's machine
    (`kiwi-join`, it reaches only the control page): the page makes it, applies them when
    nothing else waits there, and asks you to make the code again when that is done. How
    the one code works: [phone-vpn.md](design/phone-vpn.md#one-qr-code).
  - Not ticked: *Traffic through the VPN* (*Everything*, or *Only the network*: for a
    laptop at home that keeps its own Internet), then the device's QR code. In Kiwi on the
    phone: *More*, *VPN* (or *VPN* on its start screen), *Scan a device's QR code*. A phone
    or computer without Kiwi (an iPhone, a laptop) uses the WireGuard app or the file.
- **PC or laptop**, then how it is looked after:
  - *Desktop*: the network's agent on it keeps its VPN, the network's CA, its disk and its
    updates; its person is its admin. Then its join code for *Kiwi Agent*, as under
    [People's computers](machines.md#peoples-computers). *Traffic through the VPN* starts
    at *Only the network*, as for every desktop.
  - *Managed desktop*: the same, as a company's computer whose people log in with the
    network's accounts.
  - *Only its VPN*: its config to import, and nothing else.
  - A desktop and a computer with only its VPN can also be a *Controller*: its page then
    shows an invite link for Kiwi Server on it, as below.

The earlier ways stay: the device and computer forms are the steps of this flow, and
**Controllers**, **Add controller** still makes an invite for a computer that is on the
VPN already. Several invites can be out at once. **Controllers**, *Invites out* lists them
(for whom, made by whom, until when; never a code) with *Withdraw*; a withdrawn phone code
takes its one-time place on the VPN with it. A wrong code costs its sender a wait before
the next try is looked at; it voids nobody's invite.

## More computers

1. On the page: **Controllers**, **Add controller**. Copy the link (it works once, for
   fifteen minutes). Or in Kiwi Server on a computer that has the network: menu,
   **Use another computer…**, **Add controller** (`kiwi-server control invite <fleet>`).
   Both show the link as a QR code too.
2. On the new computer, in Kiwi Server: **Join a network**, paste the link. A link
   copied a moment ago is filled in already.

That is all: the computer makes its own key (in its keyring), checks that the
link is from this fleet, fetches the fleet and opens it. Without the app:
`kiwi-server control join ~/kiwi/fleet.yaml <link>`.

A computer at home that is not on the VPN stays in step too: when the control
page's name does not open there, the machine is reached at its fixed address at
home, which the fleet file knows.

**Remove** on the page takes its key out again: it reads nothing newer. What
it read before, it knows: see the next section.

**What a computer asks the control node.** A computer that joined logs in with its
key (`POST /api/controller/hello`: the control node sends a challenge only that key
opens, and the answer is a token) and then sends `Authorization: Bearer <token>`:

| Route | What it gives |
|---|---|
| `GET /api/fleet`, `PUT /api/fleet`, `GET /api/fleet/revision` | the encrypted fleet, to fetch, to replace, its revision (in the activity log) |
| `GET /api/status` | the last look at the machines: `time`, `error`, and per machine `host`, `state` (ok, warn, bad, down), `problems` (each with `text`, `hint`), `notes` |
| `GET /api/machines` | what the fleet file says of the machines (`kiwi-server list --porcelain`), without the paths on the control node; `{}` while it is locked. Beside its written `site`, each machine has `where`, the site the Machines page shows it at, and `moved`, which is `true` when it reports from another site than its settings say. A master's `where` is its written site; the page lists the masters in a group of their own |
| `GET /api/machine-table?q=TEXT` | the Machines table as the page shows it, filtered by `q` as the page's filter is (`state:down`, `site:NAME`, `part:NAME`, `role:node`, a part of a name): `all`, `shown`, `filtered`, `q`, `counts` (each with `key`, `words`, `level`, `n`), `sites`, and `groups`. A group has `site`, `masters`, `level`, `fine`, `counts`, `machines` (each with `name`, `st`, `role`, `kind`, `standby_of`, `site`, `moved`) and `desktops` (each with `name`, `state`, `site`) |
| `GET /api/steps` | Home's *Still to set up*: `steps`, one per card, in Home's order. Each has `machine`, `role`, `standby_of`, `phase` (invalid, bare, enroll, build, install), `here`, `title` and `text` (the card's sentences, one line per paragraph) and `actions`. An action has a `label` and either a `job`, which `POST /api/jobs` takes as it is, or an `href`, a page of the control page to open (*Remove them from here* opens the machine's page, where its button is). `confirm` is the page's question before the job; `needs: ["at"]` with `ask` asks for the machine's address right now, which goes into the job as `at`. `provider` names a rented server's hoster, `media_mb` is the size of the install media, `moves_to` is where the page goes when the machine it runs on is set up. `?machine=NAME`: that machine's card; on a machine that is set up, the steps of its first install again (`rebuild: true`), as *This machine is lost or was replaced* on its page has them |
| `GET /api/clients` | people's computers (desktops) with their last report: `name`, `kind`, `state` (on, away, never), `seen`, `facts`, `box_of`, and `where`, the site the Machines page lists it under, or `elsewhere` when it reports from a place where no machine of the network stands |
| `GET /api/controllers` | the computers that manage the network, as the Computers page lists them: `name`, `words` (the page's note: this machine, your recovery key, the computer the network was set up with), `me` (the computer asking), `removable`; and `rotation`, the replacement of the keys and the secrets as the page shows it: `pending`, `last`, `seed_pending`, `seed_last`, `rings` (each with `name`, `pending`, `under_way`, `last`). No keys |
| `DELETE /api/controllers/{name}` | removes a computer as the page's *Remove* does, written in the audit log under the computer asking. Refused: the computer asking (409), this machine's own key and the recovery key (400), a name that is none (404) |
| `GET /api/hosts/{name}/firmware` | the firmware updates fwupd offers on the machine, as its page shows them: `firmware` is null when none is offered, else `list`, `count`, `only`, `restart`, `needs_restart`, `window`, `now`, `ask` and `ask_now` (the page's two questions). To install: `POST /api/jobs` with `action` `firmware` or `firmware-now`, `hosts: [name]` and `at` set to `only` |
| `GET /api/activity` | the newest tasks and who did what |
| `GET /api/v1/events` | changes as they happen (server-sent events): `change` with `{"mark": …}` at once and whenever the last look, a job, the activity log, the fleet or a waiting apply changed; then ask for what you show. A comment every 20 seconds keeps the stream open through proxies; `gone` when the login ended |
| `POST /api/jobs` | starts an action as a job, as the page's buttons do: `{action, hosts}` (apply, update, status, plan, check, backup …) gives `{job}`; the History names the computer |
| `GET /api/jobs/{job}/log?offset=N` | the job's log from `offset` on: `text`, `offset`, `state` (waiting, running, ok, failed) |
| `POST /api/orders` | an order for a machine's agent: `{host, what, target}` with `what` one of restart, start, stop (`target`: one of the machine's services, like `kn-vault`) or update; gives the order with its `id` |
| `GET /api/orders?host=NAME` | the orders of the last hours: `state` (waiting, sent, ok, failed, gone), `rc` and `said` when the agent answered |
| `GET /api/devices` | the phones and laptops on the VPN by name (`devices`), the groups, the group a new one goes into, and `rows`: what the Devices page shows of each device (`name`, `address`, `group`, `master`, the master's `site`, `split`, `places`, `internet`, `own_key`). `rows` never holds a key or a config |
| `POST /api/devices` | a new device, as the Devices page adds one: `{name, group, split}` gives `{name, config, qr, dns_search}`. `config` holds the device's private key and is shown this once; `dns_search` is the NetworkManager line's domains for a split config |
| `POST /api/devices` with `public_key` | a new device with the key the phone made (`{name, public_key, group, split}`, the public key only, 44 letters and digits ending in `=`): every master in use takes that key and keeps no private key of it. `config` has an empty `PrivateKey =` line for the phone to fill in, `qr` is empty. The masters take the key on their running VPN servers, with no restart (docs/design/phone-vpn.md) |
| `GET /api/devices/{name}` | a device's config: `{name, config, split, sum}`. `config` holds its private key; `sum` changes with the config, so the Kiwi app sees when to take it again |
| `PUT /api/devices/{name}` | `{split}`: only the network through the device's VPN, or everything, as *Change* on the Devices page; gives the same as `GET` |
| `DELETE /api/devices/{name}` | takes a device off the VPN (a lost phone); the master forgets its key at once |
| `GET /api/invites` | the invites that are out: `{invites: [{id, for, by, made, expires, phone}]}`, never a code; `phone`: a phone's QR code with its one-time place |
| `DELETE /api/invites/{id}` | withdraws one, as *Withdraw* on Controllers |
| `GET /api/add` | what *Add a phone or computer* offers: `kinds` (phone, pc), `pc_ways` (desktop, managed, vpn), `groups` (`name`, `says`: what the group may reach in the words of *Access rules*, `admin`: it opens the admin pages, `default`), `default_group`, and `vpn` (the network has a master) |
| `POST /api/add` | adds a phone or computer, as the page's flow: `{kind, name, group, manage, traffic, vpn}` with `kind` one of `phone`, `vpn` (a PC with only its VPN), `desktop`, `managed`; `manage: true` makes it a controller; `traffic` is `everything` or `network`, and left out each kind's own (a desktop only the network, the others everything). A phone with `manage: true` gives `{link, app_link, qr, until, vpn}`: its one QR code, and the same as a `kiwi://` link ([phone-vpn.md](design/phone-vpn.md#one-qr-code)). The first one can answer 400 with the reason that the masters take the group `kiwi-join` first. `phone` and `vpn` give `{config, qr, dns_search}` (the private key inside, shown this once); `desktop` and `managed` give `{join_code}`; `manage: true` on `vpn` or `desktop` adds `{invite, invite_qr}`. `manage` needs a group that opens the admin pages (400 with the reason); a name that is taken gives 409 |
| `GET /api/settings?host=NAME` | the settings form of a machine, or without `host` of the defaults: its groups and fields as the page shows them (`name`, `type`, `label`, `value`, `inherited`, `set`, `options`, `help`); a secret field says only whether it is set |
| `POST /api/settings` | `{host, values: {field: value}, clear: [secret fields], apply}` gives `{saved, job}`: the same checks as the page, only what changed is written, `""` puts a field back to the defaults, a module list is a list of names; with `apply: true` the machines the change reaches are applied as a job. A wrong value gives 400 with `wrong: {field: why}` |
| `GET /api/access` | who may reach what, as the page shows it: `master`, `who` (each group and linked network with `kind`, `reach`, `peers`, `internet`, `admin`), `machines` |
| `POST /api/access` | `{who: {name: {reach, peers, internet, admin}}, new, new_as}` gives `{saved}`. What a name leaves out stays as it is; `reach` lists machines, services like `cloud.papaya`, ports like `papaya:22`, `apps` or `all`; `new` makes a group that starts with `new_as` (nothing, apps, all) |
| `GET /api/federation` | the linked networks: per name `domain`, `mesh`, `share`, `from`, `exit`, `internet` |
| `POST /api/federation` | `{name: {share, from, exit, internet}}`: what this network opens to a linked one, which of its people this network lets in, whether it leaves to the Internet through it. Linking a network needs both fleets and stays with `kiwi-server federate` |
| `GET /api/modules?check=1` | the module sources (`name`, `url`, `tag`, `commit`, `modules`); with `check`, `news`: each repository's newest version tag |
| `POST /api/modules` | `{op: add, update or remove, url, name, ref}` gives `{said}`: a module source, as on the Module sources page |
| `GET /api/accounts` | with the accounts module: `people` (name, display name, admin, Jabber), `invites` (never a code: a code is shown once when made), `waiting` (requests to accept or deny), `jabber`, and `error` when the accounts machine did not answer |
| `POST /api/accounts` | the Accounts page's buttons: `{op, name, hint, note, uses, days}` with `op` one of invite, accept, deny, revoke, create, link, delete, admins, games, connect (and `jabber-invite`, `jabber-accept`, `jabber-deny`, `jabber-revoke`) gives `{done, shown}`; `shown` is a new invite code or password link, given this once |
| `POST /api/accounts/where` | `{name}`: what each part keeps of an account, as *Erase everywhere* lists it: `rows` (each with `part`, `label`, `machine`, `key`, `found`, `what`, `tick`, `why`, `error`, `blocks`), `backups` (`text`, `days`), `failing`, `error`. Posted, so the name is in no address |
| `POST /api/accounts` with `{op: erase, name, parts}` | *Erase everywhere*'s button: the parts by their `key` (`cloud@papaya`), then the account; gives `{done, job}` |
| `GET /api/hosts/{name}/logins` | a machine's logins with their passwords (`label`, `module`, `address`, `user`, `password`, `note`), never cached; the activity log says which computer was shown them |
| `GET /api/hosts/{name}/snapshots` | what a machine's backups hold, as *Bring something back* shows it: `{host, parts, missed}`, with `parts` as `{part: [[time, [backup machines]]]}`, newest first, and `missed` the backup machines that did not answer. It asks the backup machines, so it takes a moment. A part is brought back to one of these times by `POST /api/jobs` `{action: restore, hosts: [name], module, at}` |
| `GET /api/hosts/{name}/move` | *Move a part, or keep it ready* on a machine's Services tab: `{parts, targets, standby}`. `parts`: the machine's parts; `targets`: the machines a part can go to (set up, of its kind; none while the machine itself is not set up); `standby`: its parts another machine keeps ready, each with `part`, `ready_on` and `age` (seconds since its copy, `null` while there is none). Only these rows are in the answer: `/api/machines` stays small |
| `GET /api/hosts/{name}/move?part=P&to=M` | the plan of a move, as the Move page shows it, with nothing done: `{part, name, steps, notes, stops, targets, standby}`; `name` is the name the part keeps. `stops` not empty: it cannot be done as things are, and says why. `&gone=1`: the machine is dead, the part comes from its newest backup. The move itself: `POST /api/jobs` `{action: move or move-gone, hosts: [name, to], module: part}`; the switch to the machine that keeps it ready: `{action: switch, hosts: [name], module: part}` |
| `POST /api/hosts/{name}/keep-ready` | `{part, to}` gives `{job}`, as the Move page's *Keep it ready*: `to` keeps the part ready (`keep_ready` in the fleet file), then both machines are applied; the activity log names the computer. 400: not one of the machine's parts, or `to` not a machine of its kind |

`/api/status`, `/api/machines`, `/api/machine-table`, `/api/steps`, `GET /api/hosts/{name}/move` and
`/api/v1/events` also answer the page's login, only read: they leave no line in the activity log, and
they do not keep a login alive. The Android app (kiwi-app) reads its Home,
Machines and Services from them.
`/api/v1/status`, `/api/v1/machines` and `/api/v1/activity` are the same answers
under the API's first version number; the routes without it stay.

The page's own Home, Machines, Services, Activity, Backups and a machine's page
follow `/api/v1/events`: when something changes they take the new state without
loading themselves again. A page on which you ticked, typed or clicked something
keeps it and says "Something changed meanwhile" with a link instead.

**The registry, for everyone on the network.** A person who does not run the
network still wants to know what is in it for them. `https://status.<host>/api/registry`
gives, without a login, what the status page shows, as data for an app:

| Field | What it is |
|---|---|
| `kind`, `version` | `kiwi-registry`, 1 |
| `network`, `domain` | the network's name, its private domain (`home`) |
| `services` | each with `label`, `about`, `url`, `ok`, `uptime`, `onion`, and `android`: the package of its Android app, where there is one |
| `games` | each game server with `name`, `title`, `address`, `state` |
| `join`, `play`, `status` | the sign-up page, the game page, the status page |
| `ca`, `ca_mark` | the network's CA (`/api/ca`), from which the `.home` names' certificates come, and its mark: the first eight hex digits of its SHA-256, as an invite link ends with; the status page shows it too |
| `machine` | with `?machine=NAME`: that machine and whether it answers |

Every machine with a proxy leads there from `https://<its name>/.well-known/kiwi`
and from its LAN address (`https://192.168.2.61/.well-known/kiwi`): an app finds the
network from a name typed in, or by asking the addresses of the LAN. Under the
public name (`public_status_hostname`) the registry holds only what is open to the
Internet. kiwi-app's user side reads it.

## A computer was lost or stolen

Remove it (above), then replace what it knew. On the page, under
**Controllers**; in the app, the menu's **A computer was lost or stolen…**

1. **The keys that open your machines.** Every machine gets a new admin SSH
   key and a new SSH CA. The old key keeps working until the last machine has
   changed, so a machine that is off does not lock you out: switch it on and
   do it again. Nothing restarts. A machine that is gone for good:
   **Leave it out** on the page, or `--waive NAME`. Something outside the
   fleet that you gave the fleet's key by hand (a desktop, a NAS) is not
   reached: put the new `secrets/admin_ed25519.pub` into its
   `authorized_keys` yourself.
2. **The secrets inside your services.** The fleet gets a new seed, and
   every machine is applied: the secrets its containers read at every start
   change (what Nextcloud's parts use among themselves, the ad blocker's and
   the VPN server's admin password, Paperless's session key, sftp and
   downloader passwords). Those containers restart; some ask you to sign in
   again. A password that lives in the service itself is changed there first
   when its module knows how (the databases of Immich, Paperless and Nextcloud so far);
   the others keep their value (`secrets/pins.json`) until their module can.
3. **The page's password.** Current password, new password, done. The old
   one opens nothing any more.

```bash
kiwi-server rotate ~/kiwi/fleet.yaml          # what can be replaced, and when it last was
kiwi-server rotate ~/kiwi/fleet.yaml ssh      # new SSH keys on every machine
kiwi-server rotate ~/kiwi/fleet.yaml seed     # a new seed, every machine applied
```

Not built yet: new database and admin passwords for the services, new VPN
keys for the machines, the key that unlocks disks at boot, a new
certificate authority. A key of your own in `admin.ssh_keys` is yours to
replace ([design/controllers.md](design/controllers.md)).

## Without a control node: a synced folder

Two computers can share a network through a folder that Nextcloud, Syncthing
or the like keeps the same on both. The network lies there encrypted: whoever
runs the syncing can delete it or put back an older copy, not read it.

1. On the computer that has the network: menu, **Keep it in a synced
   folder…** (`kiwi-server control push <fleet> --dir FOLDER`).
2. On the other computer: **Join**, name the folder. It asks to join
   (`kiwi-server control join <fleet> --dir FOLDER`).
3. The first computer shows the request the next time it syncs: **Accept** or
   **Deny** (`kiwi-server control requests|accept|deny <fleet> [name]`).
4. On the other computer, **Join** again: the network opens.

From then on both sync with that folder by themselves, like with a control
node. A folder caught in the middle of syncing is refused, not half taken.

## Staying in step

The app does it by itself: it fetches when a fleet is opened and sends after
a save. When two sides changed different things since they last agreed (you
added a device here, the control node learned a host key there), the two
become one copy by themselves. Only when both changed the same thing, the
settings file say, the app asks which one counts.

Before you say which, the app shows what differs (*This copy and the other*), and
`kiwi-server control diff ~/kiwi/fleet.yaml` prints the same. A row opens:

- the settings file: its lines, with every secret value hidden;
- the known host keys: which hosts each side has more (the keys are public);
- any other secret file: how big it is on each side and, where it is a list of names with
  values, which names were added, removed or have another value. Never a value.

By hand:

```bash
kiwi-server control pull ~/kiwi/fleet.yaml    # before working here
kiwi-server control push ~/kiwi/fleet.yaml    # after changing the fleet here
```

Both merge the same way, also over `--ssh`: the settings key by key, the known hosts line by
line, the store's JSON maps (MACs, pins) key by key with the later entry winning, a login token
by its time. When a file is left that both sides changed, they name it and stop; then
`push --keep here` keeps this computer's version of that file, `--keep there` the other's, and
every other change of both sides is kept either way (in the app: Compare with the other copy).
`pull --force` or `push --force` still takes one whole copy. The node
takes a push while it is open. A new password
(`--set-password`, then push) locks it until that password logs in.

What the network remembers about its machines is kept by the control node alone: when
each machine was applied and with what, what a machine holds back, which is switched off
on purpose, where copies of the network went (`.kiwi-state.json` in the fleet's folder).
A computer reads the control node's with every sync and sends what it did itself (an apply
from this computer, `power off`) with the next one. So the app shows a machine as *Changes
not applied yet* only when it really is behind, whoever applied it last. Only one sync of a
fleet folder runs at a time; a second one waits for it.

## Erase a person everywhere

*Delete* on the Accounts page takes the account only. The person's files in
Nextcloud, documents in Paperless, photos in Immich and repositories in Forgejo
stay. *Erase everywhere…* at an account takes those too. It is for a person who
asks to be erased (GDPR Art. 17).

1. The page asks each part on each machine what it keeps of the account's name,
   and lists it:

   | Part | What it looks for | What erasing does |
   |---|---|---|
   | Accounts | the account | deletes it; always, and last |
   | Sign-up page | the person's request, with the words they gave | deletes the request |
   | Nextcloud | the user, with how much it stores | deletes the user with their files, calendars and contacts |
   | Paperless | the user, with how many documents they own | deletes their documents, out of the trash too, and the user |
   | Immich | the user, with how many photos and videos | marks the user deleted; Immich's nightly run removes it with the photos |
   | Forgejo | the user, and the organisations they own alone | deletes the user with their repositories, and those organisations with theirs |
   | Jabber | an address of that name, one row for each Jabber name | deletes the address with its contacts and stored messages |
   | Jabber's sign-up page | a request of that name | deletes the request |
   | Vaultwarden | not asked | its admin page lists and deletes users |

2. What the accounts made is ticked. Two kinds are not:
   - **kept: retention duty**: Paperless always, and Nextcloud when its company
     settings are on. A legal duty to keep documents, tax law for example, comes
     before erasing (GDPR Art. 17(3)(b)). Tick it to erase them anyway.
   - **kept: its own user**: a Jabber address or request, or a Nextcloud, Forgejo
     or Immich user that the accounts did not make. It has the same name, but it
     may be someone else. Tick it if it is them.
   - **kept: owns organisations**: a Forgejo user who is the only owner of
     organisations. Erasing the user deletes those organisations with all their
     repositories. The row names them. Hand them over to someone else in Forgejo
     first, or tick it to delete them too. When the organisations change after
     the list, the tick no longer counts and the user is kept.
3. Below the list the page says what goes, that it cannot be undone, and how long
   the backups keep it: as long as the backup servers keep snapshots (*Months to
   keep*, six by default). Old snapshots go when [`kiwi-server prune`](backups.md#pruning)
   runs.
4. *Erase* runs a task. Each ticked part deletes what it keeps, then the account
   goes. When a part fails or does not answer, the account stays and the task says
   where. Erase again when the part answers. A Jabber service that does not
   answer does not hold the account back, because its addresses are its own.
   Two users that both fit the person (in Paperless or Immich) are not guessed
   between: the list says so, and you settle it in that part first.

*Activity* keeps one line: who erased, the account's name, and which parts erased,
kept or failed. Nothing more of the person.

For someone deleted before, *Erase someone deleted before* under the accounts
takes the account's name and finds what the parts still keep. The app has the same
under Accounts. From a terminal:

```bash
kiwi-server accounts ~/kiwi/fleet.yaml where alice
kiwi-server accounts ~/kiwi/fleet.yaml erase alice --yes
```

`--only cloud@papaya,paperless@papaya` names the parts to erase, as `where` lists
them; without it, the ticked ones. The account is always erased.

Status: to try out. The tests run it against stand-ins of the parts; it has not
run on a real machine yet. Known gaps:

- Kanidm keeps a deleted account in its recycle bin for a while before it is gone
  for good.
- What the person shared with others in Nextcloud is gone with them; what others
  shared with them stays with the others.
- *Download their data* (GDPR Art. 15 and 20) is not built. Each part's own
  download (Nextcloud, Immich, Paperless) is the way for now.

## What the control node did

The page's *Activity* lists the newest tasks and who did what. A computer that
joined sees the same list in the app (menu, *Activity…*) or in a terminal:

```bash
kiwi-server control activity ~/kiwi/fleet.yaml
```

It holds names and times, no output and no secret. A login also notes the address it came
from. `privacy: { audit_days: N }` drops the lines older than N days
([How long logs are kept](security.md#how-long-logs-are-kept)); without it they are kept for good.

`kiwi-server control watch ~/kiwi/fleet.yaml` prints a line whenever something
there changes (a look, a job, the activity), until the stream ends. The app
follows it: it asks again at once instead of once a minute.

## Orders for a machine's agent

Every machine's agent reports to the control node once a minute. The control node's answer can
carry an order for it: restart, start or stop one of the machine's own services, run its
update now, or restart now what waits for its update window (`held`, the page's *Now*). Nothing
else: no command, and no service outside the machine's stack. The order is signed with the machine's own key,
which only the machine and the control node have; the agent runs an order once, refuses one
older than fifteen minutes, and says what came of it with its next report. So a machine is
told without a login, also where no SSH reaches it.

```bash
kiwi-server control order ~/kiwi/fleet.yaml quince restart kn-vault
kiwi-server control order ~/kiwi/fleet.yaml quince update
kiwi-server control orders ~/kiwi/fleet.yaml
```

`order` waits for the answer (up to three minutes); every order and its answer is in the
*Activity*.

## One admin: applies run on the control node

A computer that joined lets the control node apply the machines: the app does so by
itself (*Preferences*, *General*, *Applying*), and in a terminal:

```bash
kiwi-server control run ~/kiwi/fleet.yaml apply papaya lychee
```

This copy goes to the control node first, the job runs there with the node's own
access to the machines, its log comes here as it is written, and what the job
changed comes back. Without a control node, or for a first apply over SSH, the
computer applies itself as before.

### The control node's own release

The control page is part of kiwi-server, as an image. An apply from a computer brings the page
of that computer's kiwi-server. From the page, **Update everything** also updates the page
itself: the control node pulls the newest release of its image when it updates its own machine
(its own machine comes last, and the page is away for a moment). `/healthz` on the control
page says which release it runs.

### Many machines

- **Jobs on different machines run side by side.** Two applies, checks, previews or restarts
  that name different machines do not wait for each other. A job on the same machine waits
  for the one before it. A job that changes more than its machines (Update everything, a
  removal, a rotation, a restore, a backup of the network) runs alone, and so does an apply
  to the machine the control page runs on, because it restarts the page.
- **An apply works on all its machines at once.** The masters still go one after the other,
  then the machines that answer for names or open disks, then the rest. For a small control
  node or a thin uplink, `kiwi-server apply … --at-once 8` (or `KIWI_AT_ONCE=8` in its
  environment) works on at most eight at a time.
- **An apply that did not reach a machine waits for it.** A machine that was off, asleep or
  cut off keeps its apply: the control node asks it every minute and applies it as soon
  as it answers, as a job by `control`, with nobody asking. Machines shows "apply waits" beside its name until then. A
  machine that answers and still fails is tried three times, then left to you: its History
  has each try.
- **A role script is rendered once per change.** After an apply, kiwi-server says which other
  machines the change reaches. It keeps each machine's fingerprint beside the output while
  nothing a script is made from has changed (an hour at most), instead of rendering every
  machine again each time.

## Machines keep themselves current

A change no longer waits for someone to apply it. The control node keeps, for each machine,
what it should run, in two pieces: a bundle without secrets, and a secrets bundle sealed with
that machine's own key. The answer to the agent's report names their checksums. When they
differ from what the machine runs, its agent fetches the pieces over the VPN, checks them
and applies them with kiwi-stack. A machine that was off asks when it is back.

| A change that | Happens |
|---|---|
| needs no part to restart: a name, an address, a certificate | at once |
| a person made to that machine's own settings | at once, restarts too |
| restarts a part as an effect of something else: another machine's change, a certificate issued anew | in the machine's update window, or at once with *Now* |
| is the machine's first | at once |

The machine's page says how it stands: it runs what the network says for it, it is fetching
what changed, what restarts in its update window (with *Now*), or what did not apply and why.
The pieces carry the machine's whole role, not only its parts: a change to the machine's own
system (its time zone, its users, its firewall, its update policy) runs its role from the
pieces, and kiwi-stack and the agent itself come along with every release. A change to a part
alone runs only its stack.

An apply that fails leaves the machine on what it ran before, and after three tries it waits
for other pieces; *Try again* on its page has it try once more. Such a machine is not listed
under *Changes not applied yet*.

What this needs: a control node that is logged in (a locked one hands out nothing), and
machines applied once with kiwi-server 2.336.0 or later, which brings their agent up to it. A
machine whose agent is older applies its parts only, and stays under *Changes not applied yet*
for the rest. Not through this way yet: its disk's rings and its SSH certificate, which still
come with an apply. The design, and what is still to build, is
in [design/engine.md](design/engine.md).

The secrets bundle goes only to a machine whose disk is encrypted, or accepted as it is
([Encrypted disks](security.md#encrypted-disks)).

## The agent: machines report by themselves

Every machine of a network with a control node runs a small agent (`kiwi-agent`, a timer; an
apply installs it). Once a minute it tells the control node how the machine is: the same
facts the control node otherwise logs in for (services, disks, load, updates waiting,
backups). So:

- the pages are at most a minute behind, without a login to every machine;
- a machine that starts is seen at once, and an apply that waited for it runs at once;
- a machine whose agent is silent for a few minutes is asked over SSH, as before.

A report is signed with a key of the machine's own (it derives from the seed, by the
machine's name) and sent over the network's own HTTPS to `/api/report` on the control page.
The control node takes a report only with that machine's signature and a time within five
minutes of its own. The agent changes one thing on its machine, when the answer to its report
asks for it: it stops the containers of a part that went to its standby while the machine was
gone (see below). It holds no secret of another machine. On the machine: `systemctl status kiwi-agent.timer`, `journalctl -t kiwi-agent`.

## When a machine does not answer

The control node looks at every machine every ten minutes, and every minute at the machines
that reported. One that does not
answer is named on Home, with how long it has been gone. By default nothing
more happens. The fleet file can allow more:

```yaml
defaults:
  recovery:
    master: { after: 15, do: restart }   # minutes; tell or restart
    node:   { after: 60, do: tell }
```

On the page this is "Settings for every machine", "When a machine is gone".

`restart` switches the machine off and on at its provider, and touches nothing
on it. It needs a machine at a provider and a control node that is signed in
there (`kiwi-server vps login`, see [getting-started.md](getting-started.md)). A machine at
home can only be told about.

The control node holds back in three cases, whatever the fleet file says:

- It restarted the same machine less than an hour ago, and the machine has
  not answered since.
- It restarted it three times in the last 24 hours. Then a person has to look.
- The provider does not answer. Then the control node itself may be the one
  without a connection, and it does nothing.

Every restart is in Activity.

Before the fleet file's `recovery:` is applied, the control node looks at a machine that does
not answer in a fixed order, and keeps what it found as one record for the whole case:

1. **Did it say it goes down?** Every machine sends a last report when it shuts down: a
   restart or switched off, and why when kiwi-server asked for it (an update in its update
   window, `kiwi-server power`, the leash). A machine that said it restarts is waited for
   10 minutes (or the policy's `after`, if longer), without a message and without a restart.
   One that `kiwi-server power off` switched off is left alone; one that switched off without
   a reason (its provider's maintenance, the button) is looked at like any other silence. Activity has the last report ("sorbet goes
   down: it restarts (an update (its update window))").
2. **Is its disk waiting for its key?** Then its ring is forwarded, as below.
3. **Does any other machine of its site answer?** When none does, the whole site is away
   (its line, or the house's power). Restarting one machine helps nothing: that is said, and
   nothing is restarted.
4. **Does a machine that keeps one of its parts ready still reach it?** Then only the way
   from the control node is cut. That is said, and nothing is done.

What none of these explains is what `recovery:` is for, and the message says what was looked
at ("… has not answered for 16 minutes (it said 25 minutes ago that it restarts; it is not
back 25 minutes later)"). When the machine answers again, Activity gets one line for the
case: how long it was away, what was found, and what was done.

### What happens to each part

Every part has a row in one table: whether it can move, whether a copy of it is kept ready on
another machine, and how much the network needs it. No part goes to another machine by itself:
what a machine held when it went silent is on no other one, and the machine, back, would hold a
second version of the same data. The machine's page (*Services*, *When it stops*) and the app
show the table as one sentence, and each part's below it:

```bash
kiwi-server parts ~/kiwi/fleet.yaml           # one sentence per machine
kiwi-server parts ~/kiwi/fleet.yaml medlar    # and each of its parts
```

```text
When medlar stops: tang (the network needs it) and 11 more are away until it is back.
```

The kinds of parts bring their rows (a gateway, a site's DNS or an unlock ring runs on its
machine only, and the network needs it; game servers can wait). The fleet file changes `need`
per part:

```yaml
defaults:
  parts:
    vault: { need: must }    # must | normal | wait
```

`need` decides the message about a machine that does not answer: one that runs a part the
network needs is told after two minutes (or `notify: after`, if shorter), one whose parts can
all wait is not told at all and only its page says it, and the others after `notify: after`
(10 minutes). A `lost:` left from an older release does nothing.

### The runbook

What happens in which case is written beforehand, as lines in the fleet file
([design](design/runbook.md)). A machine's own lines (`hosts.NAME.runbook`) come before the
defaults'; the first line that fits wins. `kiwi-server parts FLEET MACHINE`, the machine's page
and the app say what each case does there.

So far two cases act on the machine itself. `part-down`: a machine with such a line gets a small timer from its apply
(`kiwi-runbook`, every minute) and restarts a container of the part itself, without the control
node, when it has failed, exited with an error or is unhealthy for `after` minutes, at most
`tries` times a day (3 if not set); then it leaves it to a person. A container that a person
stopped (`kiwi-server service … stop`, the page's Stop) or that stopped cleanly (a game server
asleep) is not down. What it did is in the machine's journal (`journalctl -t kiwi-runbook`) and,
for an hour, in its notes on the page and in `status`. `disk-full` with `do: prune-images, at: 90`:
when the disk of its images is 90 % full or more, images that no container uses and that are a day
old are removed, once an hour at most; still full after that, it is left to a person. Old backup
snapshots are not: a machine cannot delete its backups (`kiwi-server prune` does, from where the
keys are).

Three cases act on the control node. `machine-gone` with `do: restart, after: 15` takes the place
of `recovery:` for the machines it fits (the diagnosis comes first, as always); `recovery:` is what
is left for the others. `backup-overdue` with `do: backup-now` starts a backup of a machine whose
last one is older than its `after` minutes (36 hours if not set). `certificate-due` with `do: tell`
leaves a certificate of the network's own CA to a person instead of the apply that renews it.
Every other case: you are told, and nothing is done.

```yaml
defaults:
  runbook:
    - { case: part-down, for: "role:node", do: restart, after: 2, tries: 3 }
    - { case: disk-full, for: all, do: prune-images, at: 90 }
```

Cases: `part-down`, `disk-full`, `update-failed`, `cut-off`, `machine-gone`, `backup-overdue`,
`certificate-due`. `for`: `all`, a machine's name, `role:NAME`, `site:NAME` or `part:NAME`.

A machine whose disk waits to be unlocked at boot counts as there, not as gone.
The control node forwards its unlock ring by itself, so a rented master with an
encrypted disk comes back after a restart with nobody there. The ring stays at
home; the control node only carries it to the machine's own address.
`recovery: { unlock: false }` switches that off, and "Unlock it" on the
machine's page does it by hand. A machine whose rings are all at home opens
when one of the machines that serve them is back.

A part kept ready on a second machine (`keep_ready`, see
[backups.md](backups.md#a-standby-for-a-part)) stays where it is while its machine is gone.
The copy is for moving the part while its machine runs (`kiwi-server switch`, nothing lost); a
machine that is lost for good is installed anew and brings its data back from its backups
([recovery.md](recovery.md#a-machine-is-dead-or-was-replaced)).

One look by hand, without doing anything:

```bash
kiwi-server gone ~/kiwi/fleet.yaml --dry-run
```

What is planned beyond a restart: [design/recovery.md](design/recovery.md).

## The status page, and messages

After every look the control node also asks every service for a page, the way a
device on the network does. A machine can say that all its containers run while
a service answers nobody (a database that lost its settings in a power cut does
that); the question finds it. What is wrong is kept with its time.

**The status page** is what everyone on the network opens first, without a login:
`https://status.<host>`. One page:
- every service people use by the name they know, what it is for and its address;
- "works" or "does not answer" and for how long, its last 90 days, how fast it answers;
- how many machines answer, when machines restart for updates, and what was wrong in the
  last seven days;
- its hidden services as Tor last found them;
- the game servers: up, asleep (the first player wakes it) or stopped, and where to connect,
  with a button to [the game page](#the-game-page);
- "Get an account", to the sign-up page when the network has the
  [accounts module](roles.md#accounts).

Each machine's own name leads to its part of the page: `https://lychee.home` shows
lychee's services, whether they work, and whether lychee answers, with a link to
the whole network. It shows no admin page and no setting, and says Kiwi: `brand_name` names the page for
the Internet only. Who may open it is set like for any service
([Who may reach what](network.md#who-may-reach-what)); `status_page: false` in the node's
`control:` block switches it off. Home shows the same to the people
who run the network, with the machine to open.

**Over Tor**, at the end of the status page: each hidden service with its Tor
address, and whether it answered when its machine last asked it through Tor
(every ten minutes, the way Tor Browser finds it). The status page can be a
hidden service itself: give the control node's machine the `onion` part with
`services: {status: {}}` and apply it; the page then shows its own Tor address.
A hidden service only for named keys is not asked (it needs one of them).

**For strangers**, `control: { public_status_hostname: status.example.org }` puts the
same page under a public name, with only the services that are open to the
Internet, whether they work, what was wrong with them, and how to get an
account. Nothing about the machines, the game servers or the VPN appears.

The network's own name and a few words about it go on the page for strangers;
its colour and how to reach its people on both (the page on the VPN says Kiwi, as
the control page does). The accounts module's `brand` names its sign-up page and
Kanidm's own pages, which show the kiwi too:

```yaml
    control: { brand_name: dlhost, brand_accent: "#2f7d4a", about: "Services for our club and friends.", contact: admin@xmpp.example.org }
```

**Messages** go out when something has been wrong for ten minutes, and once more
when it is fine again: a machine or a service that does not answer, a problem a
machine reports (a full disk, a backup that is too old), and what the control
node did by itself (a master restarted, a disk opened, a part switched to its standby). "Settings for every
machine" has the fields, under "Messages when something is wrong":

```yaml
defaults:
  notify:
    mail: { to: [me@example.org], host: smtp.example.org, user: me, password: "...", from: kiwi@example.org }
    ntfy: { url: https://ntfy.sh/a-name-only-you-know }     # a push message on the phone
    webhook: { url: https://example.org/hook }              # JSON: an SMS gateway, a chat room
    heartbeat: https://hc-ping.com/your-check               # asked after every look
    after: 10                                               # minutes
```

One, two or all three; a place that fails says why in Activity and does not stop
the others. What the control node did by itself, or could not do and leaves to you (a part a
person switches, a machine restarted three times today), is told at once and, while it lasts,
again after 1, 6 and 24 hours, then once a day. "Send a test message" on the settings page tries them (in the app:
Defaults, under the messages, beside "Open the status page"), as does:

```bash
kiwi-server notify ~/kiwi/fleet.yaml --test
```

When the control node itself is off, it cannot say so. That is what `heartbeat`
is for: a service outside (healthchecks.io, or your own) that is asked after
every look and tells you when the asking stops.

**An emergency** is a machine that runs a part the network needs (a gateway, a site's DNS, an
unlock ring, the control node; see [What happens to each part](#what-happens-to-each-part))
and does not answer. It is told after two minutes on every way that is set, at ntfy's highest
priority, with "emergency" in the title, and told again every 15 minutes until someone says
"I have it": the button on Home, in the app, or the link in the message, or

```bash
kiwi-server control ack ~/kiwi/fleet.yaml machine:sorbet
```

Activity says who has it. A team beside you (other members of the network, or the people of
the company that runs it) gets the emergencies too, not the other messages:

```yaml
defaults:
  notify:
    team: { mail: [oncall@example.org], ntfy: https://ntfy.sh/our-team-topic }
```

## A website for strangers

The control node can serve the network's website: a few pages of your own text, and what only
the network knows (the services open to the Internet and whether they work, the sign-up page,
the status page). The text lives in a git repository, pinned to one commit; start from the
template [dlhost-eu](https://github.com/derlocke-ng/dlhost-eu). In the fleet file, on the
machine with the `control` module:

```yaml
control:
  website_hostname: example.org
  website_repo: https://github.com/you/your-site
  website_commit: <40 hexadecimal digits>
```

The website, like the status page for the Internet, runs in a container of its own beside the
control part, with no fleet and no key in it (`<prefix>-control-public`).

Point `example.org` and `www.example.org` at the master in DNS, set `reverse-proxy: public:
true` on that machine, and apply the master and the machine. A change to the site is a commit, a
new `website_commit` and an apply. The pages are Markdown in a small, safe subset: HTML in them
is shown as text.

Images in a page are the site's own files: `![Our logo](assets/logo.png)`. An image from
elsewhere stays a link, so that no other server learns who reads the page. To serve the
files through a content delivery network (Cloudflare's proxy, say), point a name at the
master through it and set `website_cdn_hostname: cdn.example.org`: the pages then load their
images from there, only `/assets/` answers at that name, and each file's address carries the
pinned commit, so the CDN may keep it for good. The site says that the CDN sees the address
of whoever loads those files. With Cloudflare, its SSL mode *Full* takes the master's
certificate as it is.

To look at a site while writing it, run the page with `KIWI_SITE_HOST=localhost` and
`KIWI_SITE_DIR=<the folder>` in its environment and open `http://localhost:8740/`.

## The game page

People who are not admins can start and stop the game servers and read their
logs at `https://play.<control node>`, so a server runs only while someone plays.
They sign in with their account of the network ([accounts](roles.md#accounts));
only the members of one group get in, `games` unless you name another.

1. In the control node's settings (`control:` block): `play_page: true`. Apply it.
2. Connect the page to the accounts, once: on the Accounts page, **Game page
   (play)**, **Connect**; or

   ```bash
   kiwi-server accounts ~/kiwi/fleet.yaml connect papaya control
   ```

3. Let people in: the Accounts page has **Let in** at each account, the app a
   switch; or `kiwi-server accounts ~/kiwi/fleet.yaml member games alice`
   (`off` at the end takes them out).

The page lists every game server of the network with where players connect and
whether it runs, sleeps ([`sleep`](roles.md#game-servers)) or is stopped, with
**Start**, **Stop**, **Restart** and **Log**. `play_extra` adds other containers,
as `machine/container` (`papaya/kn-jellyfin`). Each click is a task of the control
node, in the machine's History with the person's name; one server takes a click
every 15 seconds.

It is on the VPN only, like every page here. Who of the VPN may reach it is set
as for any service ([Who may reach what](network.md#who-may-reach-what)). A public
name (`play_hostname: play.example.org` with `reverse-proxy: public: true`) opens
it to the Internet; the sign-in still decides who gets in. After the control
node restarts, the page waits until an admin opens the store.

## Mind

- Never put the module on a rented master: while it is unlocked, the machine
  holds every secret of the fleet in its memory.
- Nodes take SSH on their mesh address (`vpn-client: { mesh_ssh: false }`
  turns it off), keys only: that is how the control node reaches them from
  anywhere.
- `control: { allow_from: 192.168.0.0/16 }` opens the page to one more
  network, e.g. the home LAN.

Design: [design/control-plane.md](design/control-plane.md).
