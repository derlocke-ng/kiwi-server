# The control node in detail

For developers, and for programs that use its API. How to use the control page: [The control page](control.md).

The control node is one node at home that runs kiwi-server unattended, so the network
needs no always-on controller. (A controller is a computer with Kiwi Server, the
desktop app, or a phone with Kiwi, the Android app, that has its own controller key and may
manage the network.) The control node serves the control page, `https://control.<domain>`,
open to the VPN only. The name says nothing about the machine: it stays when another machine is
the control node. In an access rule the page is named with its machine, `control.papaya`, as every
service is. Machines and desktops that cannot resolve the name ask the control node at its LAN
address and at its VPN address.

It runs a status check of every machine every ten minutes and applies each RAM master
that booted. An app is what runs on a machine (Nextcloud, Immich, Pi-hole, the VPN server, a
Tang server …); a service is one web address of an app. The control page has these areas:

| | |
|---|---|
| **Overview** | how the network is, in one line that leads to the machines it counts (critical, unreachable, waiting for unlock, with warnings); the machines that wait for unlock and *Problems*, the list of everything that is not OK, and what each problem means; then the counts as chips (machines reachable, containers running, the oldest last backup, devices, the secret store); the *Network map*: who is linked to the master, its standby master, the linked networks, and a zone per site; under *Network* the domain, the VPN subnet and the masters, each leading to where it is set |
| **Machines** | every machine in a table by site, with a filter; *Add machine*; *Update network* |
| **Services** | every service, by machine: its state and its availability over the last 90 days, its response time, a badge where it is open to the *Internet* or over *Tor*. Use **Copy the address** on the onion service row. The ⋮ menu offers **Logins…**, **Settings** (what kiwi-server sets for it) and **Admin page** (the app's own admin page, for what is inside it) |
| **A machine** | what it is, how busy and how full it is, what runs on it; Check now, Preview, Apply, each with what it does |
| **Devices** | the devices on the VPN (phones, tablets, laptops and routers with a WireGuard config only), with *Full tunnel…* or *Split tunnel…* (*VPN traffic*: everything, or only the network, see [Joining the VPN](network-reference.md#joining-the-vpn)) and *Remove…*; the desktops that report; *Add device* ([below](#add-device)). A phone with Kiwi gets its VPN through Kiwi: Kiwi makes the phone's WireGuard key and fetches its config from the control node. A device without Kiwi gets a QR code for the WireGuard app and the config to download |
| **Accounts** | with the accounts app: sign-up requests to accept or deny, invite codes, the accounts and their reset links, which services use them for single sign-on; XMPP's sign-up page too; [offboard a person](#offboard-a-person); [erase a person everywhere](#erase-a-person-everywhere) |
| **Access rules** | each VPN group, LAN group and linked network with its current access, with [three choices per VPN app](network.md) and `!` before a blocked port or linked network; onion services (leave *authorized clients* empty to allow anyone on Tor); a new group; one *Save* for all of it |
| **Linked networks** | how to link one (this network's link file, theirs pasted or opened from its file; *Link network* then says what happened, with the master's *Apply* when it waits for one), then each linked network (another Kiwi network linked to this one): its access here, its Allowed IPs, exit both ways and its CA certificate; one *Save*, which then names the machines that take the change with their next apply, each with its *Apply* (the master, and the machines something is shared of, when they wait for one). A linked network whose link file brought no CA says so beside *CA certificate*, with *Their link file…*: taking their link file again brings it. Linking another network of yours from its fleet file is Kiwi Server's: that file holds the other network's secrets, which have no place on this control node |
| **Backups** | when each machine was last backed up and to which repository; *Restore…* replaces the app's current data with the backup. For a network backup, choose *Back up…* at *Backup to file* or *Back up now* to save it on the machines. The backup servers: whose backups each keeps, *Prune now*, and its *Offsite copy* (*Set up…*). A machine's *Backups* tab has its own backups, what a backup server stores for the others, *Move app* and *Warm standby* |
| **Controllers** | the controllers; *Add controller…* makes a controller invite, a link for a new one |
| **Recovery plan** | whether the network would come back, gap by gap, and what to do in each case |
| **Disk unlock** | how each machine's disk is unlocked at boot: its Tang servers and their switches (network unlock, NBDE), or its LUKS password |
| **Network settings** | what every machine takes unless it sets its own; *Documents for audits* |
| **Activity**, **Help** | the audit log: the record of what was done by whom; how do I…, and the glossary |
| **The status page** | for everyone on the network, without a login, at `https://status.<machine>.<domain>`: every service with what it is for and its state, the game servers, how to get an account |
| **Public status page** | under a public name (`control: { public_status_hostname: … }`): the services open to the Internet, their state, how to get an account |

The menu is in groups: Overview, Machines, Services and Activity; *Network* (Devices, Accounts,
Access rules, Linked networks); *Recovery* (Backups, Recovery plan, Disk unlock); *Administration*
(Controllers, Network settings, Module sources, Compliance). Help is in the ☰ menu.
Network unlock (NBDE, Network-bound disk encryption) means that each machine's disk is bound with Clevis
to Tang servers on other machines, which unlock it at boot.
On a computer the menu is at the side, with how the machines are below it. On a phone
(under 760 px, as Kiwi Server's narrowest window) the header bar's first button opens that
side over the page, with Find and ☰; a bar at the bottom keeps Overview, Machines and Services,
and its "More" opens the side as well. The page follows the browser's
light or dark setting, and Style under ⚙ switches it (the moon button in the former look;
kept in a cookie of that browser). Styles, drawings and the network map come from the node itself: nothing is
fetched from anywhere else, so the page works when the Internet is down.

While a job runs, a bar under the header bar of every page says what it does and how far it is (*Applying · 6 of 9 ·
1 failed*), with **Open job**; when it ended well the bar goes and a short note says so. One that failed stays red until
its job is opened (for a day at most). After a Save the machines fetch the change themselves; the bar shows them
taking it (*Applying · 6 of 9*, **Show**). Disk unlock, Tang servers, Warm standby, Runbook and the SSH port require **Apply**.
The bar at the bottom of **Settings** counts unsaved changes and highlights **Save and apply** when a change needs it.

Each place is drawn from the same definition as Kiwi Server's (see [Kiwi Server](gui-reference.md#one-definition-of-each-place)):
the same groups, rows, buttons and words. The page's former look stays for a while: `?look=classic` on an
address shows that page in it.

Every page has a bar at the top, the same as Kiwi Server's header bar. On its left is the
back button, which leads to the place above: from a machine to Machines, from a machine's
settings to the machine. Beside it is *Check now*, which starts a status check of every
machine and shows the same page again. In the middle are the place's name and one line
about it, such as when the machines were last checked or a machine's full name
(`quince.home`). On the right is the place's ⋮ menu. Alt+Left goes back as well, and
Escape closes an open menu.

The **+** beside the network's name opens one menu of what to add, the same as Kiwi
Server's: *Smartphone* and *PC or laptop* (*Add device*), *Node*, *Board*, *Master* and *Router*
(*Add machine* at that kind), *App* (which machine, then the apps in its settings), *Account*,
*Linked network* and *Controller* (*Add controller*). Each opens the page that has that flow.

Settings are changed on the page too: *Settings* on a machine's page, and *Network settings*
in the menu for what all of them inherit. They are the fields Kiwi Server
shows, from one shared list. A change is checked before it is saved; *Apply* then
brings it to the machine. Kiwi Server does the same on a controller and sends its changes
here automatically.
Under *Network settings*, *Documents for audits* gives drafts of the documents an
audit asks for, as one zip file: see [Documents for audits](security-reference.md#documents-for-audits).

## Set it up

In Kiwi Server: *Controllers*, *Kept on*, **Change…**, **Control node…** (while the network has no control
node, Overview offers it as **Set up control node**). Pick the node and type a password twice.
That is all.

By hand, the same steps:

```yaml
hosts:
  papaya:
    node:
      modules: [mesh, reverse-proxy, control]
```

```bash
kiwi-server secrets init ~/kiwi/fleet.yaml            # once: the secrets become the encrypted store
kiwi-server serve ~/kiwi/fleet.yaml --set-password    # once: the password that opens it on the node
kiwi-server apply ~/kiwi/fleet.yaml papaya            # the module
kiwi-server control push ~/kiwi/fleet.yaml            # the fleet, encrypted, to the node
```

Then, from a device on the VPN: `https://control.<domain>`. The first
login opens the secret store (the network's secrets, encrypted) and the fleet file.

## Start a network from the page

A machine with nothing on it yet can run the first-run setup itself, with the same
questions as `kiwi-server init` and Kiwi Server. On any Linux machine on site with podman:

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
computer in the same local network, answer the first-run setup's questions, type the code and
choose the network password. Write down the recovery key when it appears.
If you have a master, add this phone or PC under **Devices** in the `devices` group and connect it to the VPN
before you set up the control node. The page then moves to `https://control.<domain>` on the VPN.

- The code proves that the person at the page is the one who started it. Five wrong
  tries from one address and the page waits ten minutes.
- A master at netcup: *Log in, pick*, with the setup code, opens netcup's login
  in a new tab. Once you confirm it there, the page lists the account's servers and the
  one you pick fills in its public IP address. The login is kept in the network's secret
  store, so the master can later be installed from the page without logging in again.
  Without it, type the public IP address.
- A master at [another provider](getting-started-reference.md#a-server-at-another-provider) in the list:
  type its API key instead of logging in in the browser.
- The new network is made in memory. On the disk are only the encrypted files
  (`fleet.yaml.age`, `secrets.age`); after a restart the password opens them.
- Until the machine has its role, the page has a certificate of its own (made at each start, so the
  browser warns once; the screen shows its fingerprint to compare), and plain HTTP only sends the
  browser to it. The setup code, the password and the login at the hosting provider never travel
  unencrypted. Still, do the first-run setup at home, not over a network you do not own.
- A control node that waits for `kiwi-server control push` shows the same page; a push
  from the controller the network was made on takes its place.

### From Kiwi

Kiwi, the Android app, runs the same first-run setup without a browser: it asks the page's
questions itself and sends the answers as JSON. The page and Kiwi share one code path, so the
checks, the setup code and its count of wrong tries are the same. The phone's own
controller key becomes the secret store's first controller key, so the phone is a controller
and manages the network at once, with no controller invite. These routes answer only while the machine waits for its first run:
after it, and while another network's control node adopts the machine, they give 409 with
`error`. None of them needs a login.

| Route | What it does |
|---|---|
| `GET /api/setup` | the questions as the page asks them: `steps` (each question with `id`, `label`, `help`, `type`, `options`, `default`, `when`, `advanced`, and `fields` for the machines), `found` (what this machine found: its LAN, its default gateway, the time zone …), `free` (`addresses` that look free, `names` for machines), `starter`, `this_machine` (`{address, name}` on a machine started from the starter stick, else `null`) and `code_state`: `"waiting"`, or `{"locked_until": T}` (seconds since 1970) after five wrong setup codes. Nothing secret is in it |
| `POST /api/setup` | `{code, answers, password, controller: {name, key}, hoster}` gives `{recovery_key, token, network: {domain, control_url, ca}, error}`. `answers` holds `{question id: answer}` and `nodes: [{preset, address, name, target, disk}]`; without `nodes`, the machines the page starts with. `controller.key` is the phone's age public key. If you omit `answers.store_keys`, the secret store uses `classic` or `combined` to match `controller.key`. A different key type is refused. `recovery_key` is shown this once (`Cache-Control: no-store`, never logged); `token` is a bearer token for that controller, like the one `POST /api/controller/hello` gives, good for ten minutes; `ca` is the network's CA certificate. Once the network is made, the answer is always 200 with `recovery_key`: if the token or the network's details could not be made, that one is `null` and `error` says what to do (log in on the control page with the password); else `error` is empty |
| `POST /api/setup/restore` | the network back from a network backup, on a machine with nothing on it. The form of the page's *Restore network* (`multipart/form-data`): `code`, `copy` (the file), `recovery` (the recovery key, or an older network backup's backup passphrase), `password`, `again` and `unsigned` (`1`: open one without a signature), and `controller_name` and `controller_key` of the phone, which becomes a controller. With `controller_key_pq`, its key of the other kind, the one that fits the network's keys is taken. Gives `{recovery_key, token, network, controller, controller_key, role, controllers, error}`, the rest as `POST /api/setup` does. `controllers` are the other controllers in the network backup: one that was removed after it was made is among them. `recovery_key` is `null` unless this machine made a new one. `controller` is the name the phone has: a phone whose key the network knows keeps its old one. `role` is `""` where roles count and nobody is set as the phone's person: an admin sets that with the network password. Refused: `{error, reason}`, and nothing is brought back. `reason` is `code`, `copy`, `password`, `not-a-recovery-key`, `unsigned-copy`, `copy-key-wrong`, `passphrase-wrong`, `copy-needs-passphrase`, `controller-name` (taken), `controller-key` (of the other kind than the network's keys), `controller-refused` (its name or key is not one), `large`, `slow`, `broken` or `busy`, else `""` |
| `POST /api/setup/fetch` | the network back from the network backup one of its machines keeps: the page's *Restore network* without a file. JSON: `{code, machine, recovery, password, controller_name, controller_key, controller_key_pq}`, each a text, the last one optional. `machine` is the address of one of its machines (`203.0.113.40`, or `203.0.113.40:2222` where its SSH has another port), `recovery` the recovery key. Send `new_password` in place of `password` to set the restored page's password. If the machine refuses the recovery key alone, retry with `password`, the last network password, which the page then keeps. Gives what `POST /api/setup/restore` gives, with `recovery_key` always `null`. The answer comes once the network is back: fetching takes 2 minutes at most. After a lost connection, `GET /api/setup` answers 409 when the network is back, and the phone logs in with its controller key. Refused: `{error, reason}`, and nothing is brought back. `reason` is `code` (429 with `locked_until` after five wrong tries), `broken` (no JSON object), `password` (shorter than 12 characters), `not-a-recovery-key`, `copy-address`, `copy-unreachable`, `copy-none` (that machine keeps no network backup), `copy-login-refused` (the machine refused the recovery key alone or with the password, which counts as a wrong try), `copy` (what it sent is no network backup), `copy-key-wrong`, `copy-needs-passphrase`, `unsigned-copy`, `controller-name`, `controller-key`, `controller-refused` or `setup-busy` (three such requests wait already), else `""` |
| `POST /api/setup/offsite` | the network back from the newest network backup at a backup server's offsite host: the page's *From offsite copy*. JSON: `{code, url, user, offsite_password, recovery, password, again, fingerprint, controller_name, controller_key, controller_key_pq}`, each a text, the last one optional. `url` is the offsite URL (`https://…` or `sftp://…`), `password` and `again` the new network password. An `sftp://` address without `fingerprint` is refused with the reason `offsite-confirm` and `fingerprints`, the server's host keys (`SHA256:… (ED25519)`): `code` and `url` are enough for that request, and no password goes to the server. Once a person has compared it with the one the provider shows, send that one as `fingerprint` with all the fields. Answers as `POST /api/setup/fetch` does; an SFTP server may take several minutes. `reason` is `code`, `broken`, `password` (shorter than 12 characters, or the two differ), `not-a-recovery-key`, `offsite-address`, `offsite-confirm`, `offsite-host-key` (the server's host key is not the one confirmed: nothing was sent there), `offsite-user`, `offsite-login`, `offsite-none` (no network backup there), `offsite-unreachable`, `offsite-answer` (not what a WebDAV server answers), `copy`, `copy-key-wrong`, `unsigned-copy`, `controller-name`, `controller-key`, `controller-refused` or `setup-busy` (three such requests wait already), else `""` |
| `POST /api/setup/hoster` | `{code, hoster, keys}` (`hoster`: `netcup` or another of the question's list; `keys`: what the question's `keys` ask for there) gives `{handle, url, user_code, state, error}`: the page's *Log in, pick*. Kiwi opens `url` in a browser |
| `GET /api/setup/hoster/{handle}` | how the login at the hosting provider goes: `state` (starting, signing-in, listed, failed), `url`, `user_code`, `error` and `servers: [{id, name, address}]` once listed; 404 for a handle it does not know. To use one, send `answers.provider_server` (its `id`), `answers.master_address` (its address) and `hoster` (the handle) with `POST /api/setup` |

A wrong answer gives 400 with `{error, wrong: {field: why}}`, as `POST /api/settings` does:
a question's `id`, `nodes.0.address`, `password`, `controller.name`, `controller.key` or `code`.
A wrong setup code counts with the page's: the fifth from one address gives 429 with
`locked_until` and `Retry-After`, and so does every try until the first of those five is ten
minutes old. Kiwi trusts the page's own certificate by its fingerprint: see
[design/starter.md](design/starter.md#from-kiwi).

### Then the machines

Overview lists, under *Setup steps*, the machines that are still to be set up, the master first,
each with its next step as a button:

| Step | What the button does |
|---|---|
| Make install media | builds the machine's install media, an ISO file. Booting from it erases the selected disk without asking |
| Fetch install media | downloads it to your computer, for a USB stick or your hosting provider's ISO upload |
| Install at netcup | for a master at a hosting provider: makes the install media, logs in (the job shows the page to open) and installs it there; everything on that server is erased |
| Connect to VPN | puts a node on the VPN, once the master runs |
| Set up | when the machine is installed and on: applies it |

A machine's page has tabs, as Kiwi Server's: Overview, Services (with the logins), Settings,
Backups and Audit log (what was done to it and how it ended). Overview's *Actions* has *Check now*, *Preview*,
*Apply* only while something waits to be applied, and *Install firmware
updates* while fwupd, the firmware updater, offers one on the machine
([Firmware updates](machines-reference.md#firmware-updates)). The ⋮ at the top right holds
actions such as *Reboot…*, *Power off…*, *Measure the MTU*
(a node), *Apply again…*, *Use as master…* (a standby master:
[a second master in use](network-reference.md#a-standby-master-as-a-second-master-in-use)), *Use as standby…* (the second
master in use: [back to a standby master](network-reference.md#back-to-a-standby-master)), *Rebuild…* and *Remove…*.
Under *Remove…*, **Remove and erase** permanently destroys the LUKS keys on the system disk and configured data disks.
If the page also lists disks and snapshots at the hosting provider for erasure, Kiwi formats those disks and deletes those snapshots.
Above *Rebuild…*, as in Kiwi Server's menu,
*Install media* and *Inspect* open a place of their own each:

| Entry | What it has |
|---|---|
| Install media | *Make install media…* (a job on the control node; asks first, the media wipe the disk they are told to), then the file to *Fetch* and *Remove* from here. *Outdated*: made before the machine's WireGuard key or the service secrets were rotated, so make them again. Kept in the control node's memory, gone after its restart |
| Inspect | *Full status*: the machine's last answer as the control node knows it, as `kiwi-server status` prints it, and its facts. *Compose file* and *Role script*: rendered now from its settings, every secret shown as `••••` and the name of its setting |

A machine whose name does not
resolve on the control node gets a field for its IP address and *Apply over IP address*
(`apply --ssh`).

A job that restarts the control page itself (an apply to the machine the page runs on) does
not get lost: the page's view of the job and `kiwi-server control run` wait for the page to
come back. If the job ended with the page, an apply is run once more by `control run`; on the
page, start it again. An apply that has nothing left to do ends at once.

### The Machines table

Machines is a table with a row per machine. The masters and their standby masters come first,
as a group of their own; the other machines are grouped by site (see below). Each row has the
machine's state, its role, its apps, its load as three small meters (*CPU*, *RAM* and *SSD*, the fullest
disk; point at one for the numbers), its last backup and *Applied* (the time since its last apply). A site's line says
how its machines are ("11 OK · 1 Waiting for unlock").

A site is where a machine reports from (the router it sees), called what most of the
machines there have as `network.site`; a machine carried elsewhere is listed there,
marked *moved here*. The control node keeps that site after every status check, and
Wake-on-LAN, unlocking over the LAN, the runbook's `site:` lines and the backup checks go by
it. A machine that has reported from another site for more than a day has one row on its
page, *Reports from office*, with *Take office*: it writes `network.site` through the
settings form. Each site's desktops (people's computers with Kiwi Agent, which the
network looks after) are under its machines, as *Desktop* or *Managed desktop*, with their
state (*Reporting*, *Away* or *Not enrolled*) and their operating system; one that reports
from a place where no machine stands is under *elsewhere*. Ticked desktops get *Update OS*, *Restart* (managed desktops only) and
*Apply profile*. A desktop's name leads to its own page: Overview, Settings (*VPN groups*, *Managed desktop*),
Jobs (its updates and profiles), and in its ⋮ menu at the top right *Enrolment code…*,
*Make install media…* (the control node makes them, then *Download*), *Install
settings* (its operating system and keyboard layout for the install media) and *Remove…*.

A machine has one state: *OK*, *Warning*, *Critical*, *Unreachable*, *Waiting for unlock* (its
disk waits at boot to be unlocked), *Being installed*, *Not installed*, *Suspended*,
*Restarting*, *Switched off* or *Checking…* (*Pending* in the table).

The counts above the table filter on a click. The filter is text, and it is in the
page's address, so a view can be bookmarked:

| Filter | Shows |
|---|---|
| `state:down` | machines in that state: `bad`, `down`, `unlock`, `warn`, `installing`, `new`, `asleep`, `restarting`, `off`, `unknown`, `ok`, or a word of the state ("Warning") |
| `site:main` | machines at a site whose name contains it (spaces as `-`) |
| `part:dns` or `app:dns` | machines with that app, by its name or its title |
| `role:master` | machines with that role |
| `lime` | machines whose name contains it |

Several filters narrow the list; the same kind twice is either-or (`state:down state:bad`).

Tick machines (the checkbox in a site's heading ticks the whole site) and a bar appears
with one button: *Power on* where all of them are away and one can be woken, else *Apply*. The ⋮ beside it has the others:
*Check now*, *Preview*, *Apply*, *Update*, *Reboot* and *Power on*. For desktops only: *Update OS*, with *Restart* and *Apply profile* in the ⋮.

*Power on* asks first: which machines are woken, and which are not and why. *Power on* and *Reboot* ask with the switch *Unlock it too* where a
disk would wait without it. It is on; turned off, the disk waits for *Unlock disk* or its LUKS password. *Power on* wakes the machines at once, and its
job has a row for each: *is on*, *waits for unlock* with *Unlock disk*, *not woken* with the reason, or why it did not come up.

*Reboot* goes to the next machine when the one before is back, its containers have started and its services answer;
a master's VPN server and Pi-hole run then, and its peers have shaken hands with it again. It stops at a machine that is not back within 15 minutes, or whose
services do not answer; *Retry* on the job goes on with the rest. The order:

1. The machines that unlock automatically, those that others need (DNS, Tang servers, gateways) after the rest,
   the masters after them. With two masters, one reboots only while the VPN server and the Pi-hole of the other one
   answer; otherwise it is left out and the job says so. So is a machine whose Tang servers do not answer.
2. The machines whose disk waits for its LUKS password, and masters in RAM. The job does not wait for them. The
   question before it names the ones that need a password.
3. The control node. It is left out when its disk opens with a Tang server on a machine of step 2 that is not back:
   unlock that one first, then *Retry*.

The same on the command line: `kiwi-server machine restart <network> <machine> <machine> …`. A network with a
control node runs it there as a job.

### Two masters

A network can have two masters in use. Every machine and device has the same VPN address on both
(see [the design](design/one-address.md)). Then the page shows both where it matters. With one
master none of this shows.

- **Overview**: a card *Masters*, each master with its VPN address and whether it is reachable now,
  as the last status check saw it. When one is unreachable, the card says who carries the
  network: "gate-b is unreachable: gate carries the network until it is back."
- **Machines**: beside the second master's name, its range for phones: the range it translates to
  the VPN subnet for devices with the plain WireGuard app.
- **A machine's page**: under *System*, its VPN address and the masters it is on; the second
  master's page shows its *Range for phones*.
- **Devices**: each device's VPN address, the masters it is on, and, beside *Full tunnel*, the master
  that carries its Internet traffic: the first master in its WireGuard config.
- **A desktop**: on its Overview and under *Desktops*, the master that carries its Internet
  traffic now, as its machine agent (the background service that reports to the control node)
  says. The machine agent moves the Internet traffic to the second
  master while the first is unreachable.

Kiwi Server shows the same.

### The Devices table

Devices lists every device on the VPN in a table: its name, its groups, its VPN address, and
whether it uses a full tunnel (everything goes through the VPN) or a split tunnel (only the
network goes through the VPN). With more than one group, the counts above the table filter by
group on a click. The filter is text in the page's address, as on Machines: `group:staff`,
some letters of a name, or the start of an address (`10.9.8`). Each row has a ⋮ with *Show QR
code* (the device's QR code and WireGuard config again), *Split tunnel…* or *Full
tunnel…*, *VPN groups…* and *Remove…*. A change of tunnel makes the device's WireGuard config again
at the masters, and the page shows its new QR code. The device sends as before until it has
the new config. *VPN groups…* opens a page with a tick for each of the network's VPN groups and
*Save*. The device keeps its VPN address and its config. Until the masters and nodes concerned were
applied, its row says *Waits for Apply*, its page offers *Apply*, and Overview names the device and
what the old rules still allow or block. When two of its groups name different exits, the page says
which one counts, and *Exit through* chooses another. A desktop with a place on the VPN
has the same list at the top of its Settings. With two masters, a master that does not answer keeps the device: the page names
it, with *Remove again* beside it. A desktop's row has a ⋮ too: *Update OS*, *Apply profile*,
*Enrolment code…* and *Remove…*. To remove the VPN profile and the network's CA certificate from the desktop too, use **Unenrol** in Kiwi Agent on it.

**Add machine**, at the top of Machines, has three steps: *Kind* (*Node*, *Master*, *Board*,
*Desktop*, *Router*), *Install method* (how it gets its operating
system), and *Preset and name*. *Preset and name* lists every app the network has, by
category as in Settings: start from one of the presets (*Cloud*, *Cloud and gateway*, *LAN gateway*,
*Minimal*), then tick what else it runs. Every install method is a form the control node
carries out itself:

- *Starter stick*: its address and setup code (below).
- *Install media*: the machine is added, and its page shows each next step as a
  button: *Connect to VPN*, its install media, *Set up* once it runs.
- *Debian* (*Armbian or Debian* for a board): its address, its login and its password.
  If Kiwi shows an SSH host key, compare its fingerprint with the one on the machine or in the hosting provider's console.
  Press **Continue** only if they match.
  The password is used once, to put the network's SSH key on it and for `sudo`, and kept
  nowhere; then the machine is adopted and set up as it is, at the IP address it has. A
  machine whose disk is not encrypted is adopted only with *Accept unencrypted disk*
  ([why](security-reference.md#encrypted-disks)).
- *Bare*: a bare machine; its role later, in its settings.
- *Master*: *netcup*, one of five providers marked *untested*
  ([what Kiwi does there](getting-started-reference.md#a-server-at-another-provider)) or *Other provider*
  while the network has no master (below); once it has one,
  *Standby master*.
- *Board*, *Disk image*: under *Built on*, choose the machine that builds the encrypted Armbian image for the SD card or eMMC.
  *Accept unencrypted SD* uses Armbian's unencrypted image instead.
- *A router*: its address and root password. The control node puts it on the VPN and runs
  the router's script on it; the password is used once and kept nowhere.
- *A desktop*: *Add device* at its desktop step (below).

*Add machine* in Kiwi Server has the same steps, fields and words, and runs the same.

A machine without a static IP address is set up at the IP address it has from DHCP; the page
asks for it. A static IP address needs the default gateway (your router's address) too: it is
taken from the machines the network has, and while none of them names it the form asks for it
(*Default gateway*).

**A network without a master** ("No master yet" in the first-run setup): its machines
are off the VPN and answer at their static IP addresses at home; the first one answers DNS
queries for the names. Away from home nothing opens. *Add machine*, *Master*, takes
its public IP address, or logs in at netcup and lets you pick the server; the nodes then go
onto its VPN, and Overview lists the *Setup steps*: the master first, then for each machine *Connect to
VPN* and its setup.

**A machine started from the starter stick** needs no install media: start it on the
local network, and its screen shows its address and a setup code. *Add machine*, *Node*,
*Starter stick*: type both, pick its preset, and *Adopt*. The code proves that you
are at that machine; the control page gives it the network's SSH key and sets it up, and the
starter stick's own page goes away. It keeps the IP address it has, as its static IP address,
and its disk is not encrypted (the starter stick installed it already). While no machine of
the network names the default gateway, the form asks for it as well; what is missing is said
before the machine is told anything. Kiwi Server does the same (*Add machine*), and so does a
terminal:

```bash
kiwi-server adopt ~/kiwi/fleet.yaml 192.168.1.40 --code abcd-efgh-2345 --preset cloud
```

`--default-gateway 192.168.1.1` gives the default gateway there. From a controller in the same
local network it is not needed: its own default gateway is taken.

Install media hold the machine's secrets, so they are made in memory and never on the
control node's disk: they are gone after it restarts and after the machine is set up, and
"Make install media" brings them back. Media of Fedora CoreOS and uCore take
next to no memory: only what is the machine's own is kept there, about 200 KB, and the rest is read
from Fedora's public image on the disk while you download. Debian's and a desktop's are whole files of
about 1 GB each. Two of those fit at a time with the control node's default memory (`ram_mb: 2048`).

### Logins

**Logins…** on the *Services* tab of a machine's page, or in a service's ⋮ menu under **Services**,
opens the logins of that machine: a row for each service with its user name, then the machine's
console and LUKS password. *Show password* shows one password, with *Copy* and *Hide*. No password is in the
page before you ask for it. The audit log records which login of which service was shown, to whom and
from which address. It does not record the password. The logins are for admins: other roles do not see
**Logins…**.

Where people have [accounts](accounts.md), each row says whose the login is:

| Chip | Whose it is |
|---|---|
| Yours | Each person's own account. It ends with the account |
| Shared | The admins'. *Offboard…* rotates it when it was shown to the person who leaves |
| Program | A script's or a device's. At File transfer (SFTP), the setting *Used by* names it |
| Emergency | The admins', for when an account does not work. A row with single sign-on opens to it |

*Changed in the app* means that somebody set another password in the app itself. The last rotation of the
service secrets found that. The password kept here works again once you set it in the app.
Where the passwords come from: [Log in to a service](machines-reference.md#log-in-to-a-service).

### A warning on purpose

Two reports are about the network under the VPN. *Clock set back*: WireGuard
takes no connection dated before the last one it took, so after a clock is set back the
other ends of the machine's VPN tunnels may refuse it until the time has caught up; the warning names
that time and clears automatically ten minutes after it. *Fragmented packets (MTU)*
(a note, for an hour): a tunnel's MTU is larger than its path carries;
`kiwi-server mtu` measures it ([measuring the MTU](network-reference.md#measuring-the-mtu)).

Every problem a machine reports says what to do about it. A warning that is so on
purpose (an unencrypted disk on a machine that must boot unattended, say) has
*Mute*: from then on it is a note on the machine's page, not a warning,
and no notification is sent about it. For an unencrypted disk it is also the acceptance
without which the machine gets none of its secrets ([Encrypted disks](security-reference.md#encrypted-disks)).
It is the machine's setting `quiet` (*Muted warnings*), which takes `disk-plain`,
`data-disk-plain`, `swap-plain`, `clock`, `memory`, `failed-units`, `unhealthy`, `not-applied`, `master-away`,
`update-missed`, `crash-loop`, `reboot-waits`, `image-waits`, `image-failed`, `master-link`, `one-admin-device` and `no-backup`.
Something broken can never be muted.

A machine that keeps data and has no backup app is a row on Overview, *Not backed up*: *Set up…* leads to *Backups*. *Not needed* in
its ⋮ takes the machine out of that row (`no-backup` in the same setting). The Recovery plan goes on naming it.

What the page and Kiwi say when something fails is in words, never a command to type: where
Kiwi Server's command line names one, they name the button that does it (*Make its install
media…*, *Apply over IP address*, *Remove again*) or say what is missing. The full log of a job
keeps what the command said.

### The role script

The full script with its secrets: *Role script* in the machine's menu in Kiwi Server, or
`kiwi-server script FLEET HOST` in a terminal; it is made in memory and written nowhere.

On the control page, *Inspect*, *Role script* in the machine's ⋮ shows it without its secrets: every secret is
`••••` with the name of its setting, and a file the script carries, and its post script, show only
their size. *Compose file* there does the same for its Compose file. Every value of role variables,
of an app's extra environment and of a game server's env counts as a secret; a password is masked
from 3 characters, as a word of its own. Inspect makes nothing: what a render would make
(the seed, the CA, a machine's certificate) is made in a copy that is thrown away, and its first line
names what is not made yet. With the secret store closed it shows nothing. The audit log records each
as shown with its secrets masked. In a terminal:

```bash
kiwi-server script ~/kiwi/fleet.yaml papaya --masked
kiwi-server script ~/kiwi/fleet.yaml papaya --masked --compose
```

### Log in with an account

On an accounts network each admin signs in with their own account and second factor. **Lock** locks the page.

An account that has only a password can still log in after *Require 2FA* was switched on. It then sees one page, *Add a
second factor*, and nothing else: **My account** opens its own page at the accounts, **Done** looks again and lets it in.
The setting names these accounts before you save it, and Accounts marks them *No second factor*. A program with such a login
gets 403 with `"name": "second-factor-required"`. When the accounts do not answer, the login works as without the rule.

**Close store** closes the store for everyone. If it stays closed, use **Open secret store** on an admin's own phone or computer,
or **Use recovery key**. The waiting tab returns to its page.

**Can't log in?** lists the ways back in, also on a password network that offers account login. Another admin or your own
device can make a reset link. On an accounts network, `/login/recovery` asks for the key and then your name. Activity records
the name, address and reason. The other admins are notified. This emergency login can make a reset link in **Accounts**.
After five wrong keys from one address in ten minutes, wait until the oldest try expires.

### The password is forgotten

On the login page, **Can't log in?** lists every way back in. On a password network its **Recovery key** sets a new password.
When admins use accounts, its **Recovery key** gives one emergency login.
In Kiwi Server you can set a new password under *Controllers*, *This controller*, *Network password*, **New…**.
On a controller you can also run this command.

```bash
kiwi-server control new-password ~/kiwi/fleet.yaml      # asks for the recovery key and the new password
```

It works with the secret store open or closed, and opens it. The old password's logins end. After five wrong recovery keys in ten
minutes the control node takes no more for ten minutes.

### The password and the recovery key are both lost

A controller that is an admin can ask for a credential reset: *Controllers*, *This controller*, *Credential reset*, **Ask…** in
Kiwi Server; *More*, *Controllers*, *Credential reset*, **Ask…** in Kiwi on a phone. In a terminal, on that controller:

```bash
kiwi-server control credential-reset ~/kiwi/fleet.yaml ask       # every controller and admin is told
kiwi-server control credential-reset ~/kiwi/fleet.yaml           # how long it still waits
kiwi-server control credential-reset ~/kiwi/fleet.yaml finish    # after 24 hours: shows a new recovery key, asks for a new password
```

- It waits 24 hours. The time counts while the control node runs, also with the secret store closed.
- Notifications go out at once, after 6 and 21 hours and when the reset is ready. A channel that fails is tried again.
- `confirm` on a second admin controller ends the wait. It must have been an admin's controller for 7 days. It shows who asked first.
- `stop` on any controller ends the request, and so does **Stop** on Overview. Use the request ID shown by `kiwi-server control credential-reset ~/kiwi/fleet.yaml`.
- Only the controller that asked can finish it, within 7 days.
- Until then the control node refuses changes to settings, accounts and controllers, and a restore. Jobs and updates go on.
- All logins of the control page end when it is finished. The old recovery key opens only older network backups.
- After a spare control node took over, ask again there: it does not have the request.

Somebody asked and it was not one of you: stop it, remove that controller, then rotate the keys
([controllers](design/controllers.md)). With the secret store closed, a controller that asked or stopped a request can be removed,
too: it is refused at once, and its key leaves the store when that opens.

### Restore a network from a network backup

A network backup is the network's settings and keys as one encrypted file. The same first
page has a second way in, for a network that exists already and whose controller or control
node is gone: **Restore network…**, above the questions. It fetches the newest network backup
from one of the network's other machines, and asks for four things:

| Field | What to give |
|---|---|
| Address of one of its machines | the rented server's, for example; `203.0.113.40:2222` where its SSH has another port than 22 |
| Recovery key | the one the network had when that backup was made; it starts with `AGE-SECRET-KEY-` |
| Network password | as it was last; it stays the same. Leave it empty if admins log in with accounts. |
| Setup code | from `podman logs kn-control`, as for a new network |

See [Recovery](recovery.md). If no machine answers or you lack that password, choose
**From a file…** and enter a new password.

| Field | What to give |
|---|---|
| Network backup | a file named `fleet-….tar`: from **Back up…** at *Backup to file* in the Backups area, from `kiwi-server backup FLEET --local DIR`, or from one of your machines (`/var/lib/kiwi-server/backups`). An older `fleet-….tar.enc` is taken too |
| Recovery key | the one the network had when that backup was made; it starts with `AGE-SECRET-KEY-`. For a `fleet-….tar.enc`, the field asks for its backup passphrase instead |
| Setup code | from `podman logs kn-control`, as for a new network |
| A new password, twice | 12 characters at least |

When every machine is gone, **From offsite copy…** fetches the newest network backup from a
backup server's offsite copy ([An offsite copy](backups-reference.md#an-offsite-copy)):

| Field | What to give |
|---|---|
| Offsite URL | as in the backup server's settings: `https://…` (WebDAV) or `sftp://HOST:PORT/FOLDER` |
| Offsite user name, Offsite password | the account at the offsite host |
| Recovery key | the one shown when the network was made |
| Setup code | from `podman logs kn-control` |
| A new password, twice | 12 characters at least |

For an `sftp://` address the page first shows the SFTP server's host key fingerprint. Compare it with
what the provider shows, then send the form again: the password goes to that server only, and the
restored network keeps that host key. The login and the recovery key are two separate things: one
alone opens nothing.

The page then opens on Overview, logged in, with the machines of the network. Nothing of the
restored network reaches the machines yet: they keep running what they run. A network backup can
be older than they are, and an app moved since would start again on its old machine, on the data
left there. Overview says so in a banner; once you have checked what changed since that network
backup, **Publish network** lets the machines follow it, as after any change.

The network backup also brings back every controller that could open the secret store that day. The
banner gives the network backup's date and names each of them with a tick: untick the ones removed
since, and **Publish network** removes them first. Kiwi Server's Overview has the same
button and names the controllers; remove them under *Controllers*. On the command line:

```bash
kiwi-server control publish ~/kiwi/fleet.yaml                          # shows the date and the controllers
kiwi-server control publish ~/kiwi/fleet.yaml --yes --remove old-pc    # removes old-pc, then publishes
```

A controller that synced after that network backup was made still has the newer network data. Its
next sync puts both together and names what only one side had, so nothing of it is lost.

A network backup from before the control page got another name brings the former name back. A desktop that moved to the new
one asks at the former one when the new one is silent, every ten minutes, and stays with it. To keep the new name, set it
again (the control app's `control_hostname`) and apply the control node.

The control node makes a network backup automatically once a day (to `backup.hosts`, or to every
machine that is set up), beside the one each Apply makes and **Back up now**.

The page locks 5 minutes after the last click, key or navigation. Polls and automatic
reloads do not count. `security.lock_after` under `defaults` in the network file, or
**Network settings**, *Security*, **Lock after**, sets it for everybody: `5`, `15`, `30`,
`60` minutes or `never`.

- A locked login gets `423` for protected requests and for `POST /page-used`.
  After unlocking, all tabs share the new cookie. The old cookie no longer works.
- The network password unlocks the login *admin*. **Unlock with account** asks for the account and second factor again.
  On an accounts network, unlocking after an emergency starts a new account session.
- Wrong tries count as wrong logins do: five from one address, then ten minutes.
- What is on the page underneath is kept in the browser's memory, not shown. Against
  somebody with the browser's developer tools only the computer's own screen lock helps.
- Jobs go on. Kiwi, Kiwi Server and the machines have tokens of their own and are not locked by this.
- 12 hours after the login it ends, locked or not. With `never` it also ends after 30
  minutes without use.

- The network backup is opened in memory. On the disk are only the encrypted files, as
  after a first-run setup.
- The network password from before stops working. So does the controller key in a
  computer's keyring that the secret store listed as `desktop`: a node has no keyring.
- A recovery key that does not open the network backup, or a wrong setup code, restores
  nothing. Five wrong tries from one address and the page waits ten minutes.
- A network backup larger than 64 MB is refused, and so is one of the older kind that
  unpacks to more than 32 MB. The page takes one network backup at a time: one sent while
  another is still arriving is refused. An upload that takes longer than three minutes, or
  breaks off after a while, counts as five wrong tries: that address waits ten minutes.
- A restore that stops half way, on a full disk for example, removes what it wrote. After
  a power cut in the middle of it, the control node does so when it starts again. The
  machine then waits for a restore or a new network again.
- A network backup of the older kind, `fleet-….tar.enc`, opens with its backup passphrase.
  Such a network had no secret store. The control node makes one from the network
  backup's `secrets/`, in memory, and shows its new recovery key once. Write it down: from
  then on it opens the secret store and the network backups, and the backup passphrase
  is no longer used. A wrong backup passphrase counts as a wrong try, as a wrong recovery
  key does.
- Files that `backup.extra` added to the network backup are left out, because a control
  node keeps the secret store and the fleet file only. The audit log says how many.

**A network backup is signed** (since 2.170.0). The signature's key comes from the recovery
key, so the page checks the signature with the recovery key you give and refuses a network
backup that is not your network's: write access to where the file is kept is not enough to
put another network in its place. One made before 2.170.0 has no signature; it opens only
with the tick *Open it without a signature*, so use that only for one you know is yours. A
network backup with a wrong signature is never opened. After a restore, look at the
machines' names on Overview: they should be yours. [Backups](backups-reference.md#what-a-network-backup-holds)
says what a network backup holds.

## Secrets

Nothing rests on the node in the clear. Its disk holds `secrets.age` and
`fleet.yaml.age`, encrypted for the secret store's age keys. A password network also stores a salt.
The following password details apply to those networks.

| | |
|---|---|
| The password | makes an age key (scrypt, with the salt); that age key is one of the secret store's keys, hybrid for a secret store whose keys are hybrid (classical and post-quantum combined). No hash of it and no key file is stored. |
| Logging in | opens the secret store and the fleet file into RAM inside the container. Job logs and rendered Compose projects stay in RAM too. A job's log is kept when the control service restarts (the end of every update): all of it up to 2 MiB, of a longer one its start, its end and each machine's result. It is gone when the machine restarts. |
| A reboot, a power cut, **Close store** | closed again: the node takes no automatic action until the next login, unless it opens its secret store automatically after a reboot (below). |
| A stolen disk | holds encrypted files; each guess at the password costs scrypt (64 MiB). Use a long one: 12 characters at least. |

A secret store with classic keys can be rekeyed to hybrid keys (classical and
post-quantum combined) on **Controllers**, **Rekey to hybrid…**. The page
shows a new recovery key first and rekeys the secret store only after you have typed its
last 8 characters back. A password network asks for the current network password.
On an accounts network, rekeying or replacing the recovery key requires a fresh login for that action.
Kiwi Server opens the control page for both. `kiwi-server secrets recovery` and `secrets rekey` name the page and make no key there.
The page keeps the entry on the server for up to five minutes and uses it once. The login must be at most a minute old.
After rekeying, the other controllers join again with a controller invite. The secret store as it was
stays beside the new one until you press **Delete…** at *Pre-rekey store* on Controllers (or, in Kiwi Server,
*Controllers*, *Secret store*, **Delete old store…**). While a job
runs on the node, a rekey waits 15 seconds at most, then it is refused and nothing
changes.
[Rekey the secret store to hybrid keys](security-reference.md#rekey-the-secret-store-to-hybrid-keys) says
what changes.

An update or a restart of the control node's container keeps its secret store open; a reboot of
its machine closes it. Then it opens automatically when the control node's own disk is encrypted:
after a login its key stays on that disk (`control/auto.key`), checked to be on an encrypted
disk each time, and never written to one that is not. **Close store** on the page holds until the next
login or restart. Otherwise someone logs in once, from the phone (Kiwi asks for the password),
or the node opens its secret store with the help of a Tang server on another machine.

While the secret store is open, its key lies beside it in memory, so the node can open what a
controller syncs after an update too. It goes when the secret store closes, and it is not kept on
a machine whose swap lies on a disk that is not encrypted. Without the key the node refuses what a
controller syncs, and every change while such a sync waits: *log in on the control page with the
network password first*. *Unlock disk* works all the same. A change that is not saved on the node's
disk is never shown as done: the node saves it again every minute, and *Overview* says so until then.

A Tang server on another machine:

```yaml
papaya:
  unlock: { control: house }    # a Tang ring that another machine serves
```

After the next login the node keeps the age key of its secret store encrypted for that Tang
server. After a restart it asks the Tang server and opens the secret store with nobody there
(seconds). If the Tang server's machine is off, the secret store stays closed and the page
says which machine it waits for.

With one Tang server the control node depends on one machine. Name more, and any one of
them opens it:

```yaml
papaya:
  unlock: { control: [house, attic] }   # lychee's ring or medlar's: either opens it
```

Or set a threshold, as a disk's `unlock.threshold` does (Clevis sss): with
`control_threshold: 2` two of them have to answer together.

```yaml
papaya:
  unlock: { control: [house, attic, home], control_threshold: 2 }
```

Both are also settings of the machine on the page and in Kiwi Server (*Disk unlock*, under *Secret store*:
*Tang servers* and *Required responses*).
A Tang server that does not answer while the age key is encrypted for the Tang servers is
left out with a note, as long as enough others answer; the next login tries again.
`kiwi-server recovery` counts each of them when it says which machines come back
automatically after a power cut.
A stolen disk alone opens nothing; a thief would also need to reach the Tang server
on your network, the same trade network unlock (NBDE) makes for your encrypted disks. The control node
dialog in Kiwi Server calls this *After a restart*.

## Add device

One button on Overview and on Devices, **Add device**, asks first what the
new thing is, and then only what that kind needs. Kiwi Server has the same steps
(Devices, *Add device…*), and so has the API (`/api/add`, below).

- **Smartphone.** Its name, *Controller* and its *Group*. A controller may manage the
  network. Each group shows its access, in the words of *Access rules*.
  A controller needs a group that reaches the admin services (the control page is one of them): a phone in
  another group could not reach the control page over the VPN. So the switch picks such a group, and *Group* offers only
  those while it is on. Switched off, the group from before is back. It is on from the start when the usual group for new
  devices reaches the admin services. When no group does, it cannot be switched on. When the page cannot read what a group
  reaches, it makes no controller.
  - On: the page shows one QR code, and the same as a link, *Open in Kiwi*
    (`kiwi://…`, for the phone itself; in a browser on Android a link that only the Kiwi app
    can open, from Kiwi 0.1.344 on). In Kiwi on the phone, *Join as controller*, scan
    it. It puts the phone on the VPN and joins it as a controller, in one go and from
    anywhere. *VPN traffic* is asked as for any device; *User choice* says whether its person may change it in Kiwi. The first
    code needs a group of its own on the masters and the control node's machine
    (`kiwi-join`, it reaches only the control page): the page makes it, applies them when
    nothing else waits there, and asks you to make the code again when that is done. How
    the one code works: [phone-vpn.md](design/phone-vpn.md#one-qr-code).
  - Off: *VPN traffic* (*Full tunnel*, or *Split tunnel* for only the
    network: for a laptop at home that keeps its own Internet), then the device's QR code.
    In Kiwi on the phone: *More*, *VPN* (or *VPN* on its start screen), *Scan a device's
    QR code*. A device without Kiwi (an iPhone, a laptop) uses the WireGuard app or the
    WireGuard config file.
- **PC or laptop**, then how it is looked after:
  - *Desktop*: the machine agent on it keeps its VPN, the network's CA certificate, its
    disk and its OS updates; its person is its admin. Then its enrolment code for *Kiwi
    Agent*, as under [Desktops](machines-reference.md#desktops). *VPN traffic* starts at
    *Split tunnel*.
  - *Managed desktop*: the same, but the network sets its settings, and its people log in
    with the network's accounts.
  - *VPN only*: its WireGuard config to import, and nothing else (a device).
  - A desktop and a computer with only its VPN can also be a *Controller*: its page then
    shows a controller invite for Kiwi Server on it, as below.

The earlier ways stay: the device and desktop forms are the steps of this flow, and
**Controllers**, **Add controller** still makes a controller invite for a computer that is
on the VPN already. Several invites can be out at once. **Controllers**, *Controller invites*
lists them (for whom, made by whom, until when; never a code) with *Revoke*; a revoked
phone code takes its one-time VPN key with it. A wrong code costs its sender a wait
before the next try is looked at; it voids nobody's invite.

## More controllers

1. On the page: **Controllers**, **Add controller**. Copy the controller invite, a link
   that works once, for fifteen minutes. Or in Kiwi Server on a controller: *Controllers*,
   **Add controller** (`kiwi-server control invite <fleet>`). Both show the link as a QR
   code too.
2. On the new computer, in Kiwi Server: menu, **Join as controller…**, paste the link. A
   link copied a moment ago is filled in already.

That is all: the new controller makes its own controller key (in its keyring), checks that
the controller invite is from this network, fetches the network data and opens it. The check:
the invite ends with the first 32 hex digits of the SHA-256 of the network's CA certificate,
and the CA the control node shows must match all of them. An invite made by an older
kiwi-server ends with 8 and is refused: make a new one. Without
Kiwi Server: `kiwi-server control join ~/kiwi/fleet.yaml <link>`. Where roles count for the controllers
([roles](design/controllers.md)), it fetches the network data only once an admin has set its
person to an admin's account: then `kiwi-server control pull ~/kiwi/fleet.yaml`.

A controller at home that is not on the VPN stays in sync too: when the control
page's name does not open there, the machine is reached at its static IP address at
home, which the fleet file knows.

**Remove…**, under a controller's ⋮ on the page and in Kiwi Server's *Controllers*
(`kiwi-server control controllers <fleet> --remove NAME`), takes its controller key out again:
it reads nothing newer. What it read before, it knows: see the next section. Neither removes
the controller asking, the control node's own key, *Recovery key (paper)* or *Emergency key (parts)*.

**Roles.** An admin's controller can do all of this. An operator's or a viewer's gets 403
`{"error": "role", "needs": "operator"}` (or `"admin"`) for what takes another role ([what each role may
do](security.md#what-each-role-may-do)); a place it reads has null in `acts` for such a button, and a job null in `retry`.

**Closed secret store.** A request that needs the open store gets 403 with `closed: true`.

**Whose a controller is.** With the accounts app, each controller has a person: ⋮,
**Person…**, or **Set person…** in its row until it is set. Choose an account, *Shared*
(a computer several people use: it names the account that is logged in there) or *Nobody*.
Without the accounts app you type a name.
Nobody sets whose their own controller is: another admin does it, from another controller
or from the control page. The network's only controller may name itself once.
A first person set from a controller is recorded and leaves *Controller roles* off; set on the control page, it turns them on.
*Add controller…* asks for the person, and the new controller then has that account's role.
The audit log, jobs and planned restarts then name the person, and the controller is
behind the ⓘ. Entries from before keep the controller's name. On the command line:
`kiwi-server control controllers <fleet> --person NAME=ACCOUNT` (or `shared`, `nobody`), `control invite <fleet> --person ACCOUNT`.

**Whose a device is.** The same for a device on the VPN and a desktop: **Person…** in its ⋮, or *Person* at *Add device*. A name
there gives no rights; [Offboard](#offboard-a-person) goes by it. `kiwi-server control device <fleet> NAME --person WHO` (or
`nobody`), `control add … --person WHO`; `control persons <fleet>` lists who has what.

**Waiting devices.** A device can also join by the login of its person, without a code
([how it goes](design/controllers.md#joining-is-logging-in-29-december-2026-the-control-nodes-half-is-built-kiwis-is-not)).
With *Require 2FA* and a second factor on the account it is in after the login.
With *Require 2FA* off, the login alone can count if every login needs a passkey or a password with a second factor.
The control node must have seen the same ways to sign in for at least 24 hours.
Otherwise the device waits up to 15 minutes under **Waiting devices** on *Controllers* and the Overview.
On another device of that person or as another admin, press **Allow** only if both screens show the same fingerprint.
You can press **Refuse** without comparing them.
After *Log in on another device* in Kiwi it stands
on *Controllers* before anybody logged in to it, for every admin: **Allow** makes it your device, with your role. If you
allow it on the control page with a password alone, it then waits for a second yes. A device whose name is taken gets
the next free one, `pixel-2`, and the other one stays, unless its person chose to replace it. **New devices** lists
what joined by a login in the last seven days. **Not me…** puts one out, ends that account's logins to the control page and
stops joins and logins on shared computers by that account until the password is changed or another admin allows them. Until then the
account makes no controller invite and sets no controller's person either. It works during a
credential reset too, but not from the controller that asked for the reset. On the command line: `kiwi-server control joins <fleet>` lists them, then
`allow NAME`, `refuse NAME`, `not-me NAME` or `again ACCOUNT` after it.

**SSH logins.** The audit log also records who logged in to a machine by SSH and which
programs they ran there with `sudo` (*Logged in by SSH*, *Ran with sudo*), named the same
way: see [SSH logins in the audit log](security-reference.md#ssh-logins-in-the-audit-log).

**What a controller asks the control node.** A controller logs in with its controller
key (`POST /api/controller/hello`: the control node sends a challenge only that key
opens, and the answer is a token) and then sends `Authorization: Bearer <token>`. The answer
to `hello` also has `page`, the control page's address by the network's settings: a controller
that knows another one goes there once `GET /api/charge` answers there as `acting`, with a
certificate of the network's CA.

404 `{"error": "unknown"}`: no controller of the network has this name. 503 `{"error": "store-closed",
"closed": true}`: the control node cannot say it yet, because its secret store is closed, for example
right after a restart. Ask again after a moment.

A controller that can open the store sends `{"name":"pixel","can":["store-open"]}`
to `POST /api/controller/hello`. The optional list holds up to eight distinct words
matching `[a-z][a-z0-9-]{0,31}`. Other values are ignored. The first request with the returned
token proves possession of the controller key. Only then does the node record the challenge
time and capabilities. Reusing the token does not refresh them. An older client sends no list
and its next proved login clears any earlier capabilities.

| Route | What it gives |
|---|---|
| `GET /api/fleet`, `PUT /api/fleet`, `GET /api/fleet/revision` | the encrypted network data, to fetch, to replace, its revision (in the audit log). With Controller roles on, a changed secret store needs the store on the control node open. On 423 with `closed: true`, keep the changes and send them again after it opens. `PUT` with `spare: true` answers once the spare control node has it too, two minutes later at most: `spare` `{machine, why}`, `why` it has it not (empty when it has it), `{}` without a spare. `revision?since=REVISION` also gives `known`: whether this network data comes after that revision (`false` after a restore from an older network backup) |
| `GET /api/status` | the last status check of the machines: `time`, `error`, `unsaved` (`{title, text}` while changes are not on the control node's disk yet, and for a day after a controller's network data replaced such changes; else `null`), and per machine `host`, `state` (ok, warn, bad, down), `problems` (each with `text`, `hint`), `notes`, and `opened`, who unlocked its disk at its last start: `at`, `how` (tang, tpm, password, console, full, unknown, or empty when its boot system keeps no logins), `by` (a list of names), with an SSH login `key` and `from`, `stranger: true` for a key not on record, and `full: true` when its SSH log was full; and `engine`, how a machine that keeps itself current stands to its network's settings: `state` (current, follows, held, failed), `held` (the services whose restart waits) and `window` |
| `GET /api/machines` | what the fleet file says of the machines (`kiwi-server list --porcelain`), without the paths on the control node; `{}` while the secret store is closed. Beside the `site` in its settings, each machine has `where`, the site the Machines area shows it at, and `moved`, which is `true` when it reports from another site than its settings say. `reported` (`site`, `since`) is the site the control node has kept for it since that time, `null` when it stands where its settings say. `media` holds `state` and `size` of its install media; `netboot` (`state`, `until`, `node`, `why`, `job`) is there while a reinstall over the network is under way or ended a short while ago, as `GET /api/machines/{name}/netboot` says it. A master's `where` is the site in its settings; the page lists the masters in a group of their own. `waiting` names the machines with changes to apply (`changed`), those to update (`newer_release`) and those that have not reported since the control node started (`asking`): of these nothing is known to be open yet |
| `GET /api/machine-table?q=TEXT` | the Machines table as the page shows it, filtered by `q` as the page's filter is (`state:down`, `site:NAME`, `part:NAME`, `role:node`, some letters of a name): `all`, `shown`, `filtered`, `q`, `counts` (each with `key`, `words`, `level`, `n`), `sites`, and `groups`. A group has `site`, `masters`, `level`, `fine`, `counts`, `machines` (each with `name`, `st`, `role`, `kind`, `standby_of`, `site`, `moved`) and `desktops` (each with `name`, `state`, `site`). Beside them, what the page's rows show: a machine's `tags` (its second line: gateway node, backup server, control node, moved here …) and `backup` (`text`, `level`), a desktop's `kind`, `words` (its state as the page says it) and `level`; `add` is `true`: the page offers *Add machine* (the action `add:machine`) |
| `POST /api/check` | the header bar's *Check now*: every machine checked in the background, as the page's; `{checking}` (`false` while the secret store is closed). Then read `/api/status` or `/api/home` again |
| `GET /api/home` | Overview as the page shows it, in its words: `banner` (`text`, `level`, `to`: the machines it counts, or `null`), `waiting` (the machines that wait for unlock, as the page's group of that name: each with `machine`, `text` and its `buttons`), `waiting_all` (`label`, `do`: Unlock all, for several; else `null`), `tiles` (each with `value`, `words`, `level` ok/warn/bad/plain, `to` and `tip`; `to` is a page path, filters included, or `null`), `masters` and `carries` (two masters in use), `down` (each with `title`, `text`, `machine`, `url`), `problems` (each with `machine`, `level`, `key`, `text`, `hint`, `target`, `actions` as `/api/status` has them, and the page's `buttons`), `limits` (what the network has more of than the kill switch on its desktops takes, each with `title`, `text`, `hint`), `facts` (the Network card: `label`, `value`, `to`: where it is set, or `null`), `shortcuts` (`to`, `title`, `text`; `to` is a page path or an action such as `add:device`). A button's `ask` is `null` or the page's question before it runs, `[question, detail, button label]` and `map`, the network map at phone width (`w`, `h`, `boxes`, `lines`, `zones`; each box with `to`), or `null`. The restored banner, the setup steps and incidents are in `/api/machines`, `/api/steps` and `/api/status` With `lists=1` the map has a box per site where there are more than 30 machines (kind `site`), and with `map=SITE` that site's machines too |
| `GET /api/services` | Services as the page shows them: `tiles`, `groups` (each with `machine`, `kind`, `hostname`, `logins`, true only for admins, and `services`), `foot` (`text`, `links` with `label`, `to`) and `empty` while there is none. A service has `title`, `address`, `url`, `since`, `up` (`null` while the control node does not watch it yet), `asked`, `uptime`, `ms`, `public`, `tor`, `onion` (`text`, `address`, `answers`), `bars` (its 90 days, each with `day`, `pct`, `ms` and `level`: none, up, dip, part, down) and `menu` (`label`, `line`, `to`, as its ⋮) |
| `GET /api/steps` | Overview's *Setup steps*: `steps`, one per card, in Overview's order. Each has `machine`, `role`, `standby_of`, `phase` (invalid, bare, enroll, build, install), `here`, `title` and `text` (the card's sentences, one line per paragraph) and `actions`. An action has a `label` and either a `job`, which `POST /api/jobs` takes as it is, or an `href`, a page of the control page to open (*Remove install media* opens the machine's page, where its button is). `confirm` is the page's question before the job; `needs: ["at"]` with `ask` asks for the machine's address right now, which goes into the job as `at`. `provider` names a rented server's hoster, `media_mb` is the size of the install media, `moves_to` is where the page goes when the machine it runs on is set up. `reach` comes with it, `{ok, waiting}`: whether a device that may open the page there has connected to the VPN, and those that may and have not yet. While `ok` is false the card puts that first. `media` is the machine's install media as `GET /api/machines/{name}/media?info=1` gives them, with `url` for Kiwi to fetch them with its token (`sha256` is `null` until the build that made them has taken it). `?machine=NAME`: that machine's card; on a machine that is set up, the steps of its first install again (`rebuild: true`), as *This machine is lost or was replaced* on its page has them |
| `GET /api/machines/add` | what *Add machine* offers, as its page asks it: `steps` (the words of its three steps), `kinds` (each with `kind`, `title`, `text` and `ways`; a way has `way`, `title`, `text`, `form` and the `fields` of its form), `apps` (the picker's categories, each app by its module name), `presets`, `boards`, `targets`, `providers` (`login_kept`: the network keeps a login at that hosting provider, `untested`: nobody has tried it with an account yet), `sites`, `groups`, `default_group`, `default_gateway`, `master` and `fingerprint` (true: the job of a takeover can end with `host-key-new`, see `GET /api/jobs/{job}`). A field has `name`, `label`, `type`, `help`, `required` and `default`, and `choices`, `placeholder`, `info`, `suggestions` or `advanced` where the page's form has them. Its `type` is text, password, choice, check (true or false), apps (a list of module names), sign-in or server (the login at a hosting provider and the server picked from its list) |
| `POST /api/machines/add` | `{kind, way, field: value…}` does what the page's form of that way does, with the same checks and the same functions, and the audit log names the controller. A machine gives `{kind: machine, name, machine, job, next}`: `job` is the job that adopts it (starter stick, Debian), `next` its card as `GET /api/steps` gives it. A desktop gives `{kind: desktop, name, join_code}` (the enrolment code), a router `{kind: device, name, job}`. A field left out takes its default. 400 gives `{error, wrong: {field: why}}`; 409: the name is taken, or the network has a master already, or none yet. For Debian, send the checked `fingerprint` as in `POST /api/machines/adopt`. |
| `POST /api/machines/take-in` | `{address, code, preset, modules, name, gateway}`: a machine that runs the starter stick, adopted with the setup code on its screen; the same as the way `stick` of *Add machine* |
| `POST /api/machines/adopt` | Send `{kind, address, login, password, preset, modules, name, gateway, plain, fingerprint}` for a running machine. Use `home` or `board` for `kind` and `plain: true` to accept an unencrypted disk. The job reads the password once from its input. After `host-key-new`, repeat the request with the checked `fingerprint` (`SHA256:…` without the key type). For an OpenWrt router, use `kind: router` as in `POST /api/routers`. |
| `POST /api/routers` | `{name, address, password, full}`: an OpenWrt router onto the VPN, its script run on it by a job with its root password, as the page's Router does; `full: true` is a full tunnel |
| `POST /api/hosters/{provider}/login` | `{keys}`, only where the sign-in field has `keys`: starts a login at the hosting provider on the control node, as the page's *Log in at netcup and pick it*: `{handle, url, user_code, state, error}`. Kiwi opens `url` |
| `GET /api/hosters/{provider}/login/{handle}` | how the login goes: `state` (starting, signing-in, listed, failed), `url`, `user_code`, `error` and `servers: [{id, name, address, note, login}]` once listed (`note`: why it has no address yet; `login`: its user name where it is not root). To use a server: `POST /api/machines/add` with `kind: rented`, `way: netcup`, `hoster` (the handle) and `provider_server` (its `id`). The new master's `next` holds *Install at netcup*: a `setup` job, and a `confirm` that says everything on that server is erased |
| `GET /api/machines/{name}/media` | the machine's install media (an ISO, or a board's disk image), for a controller only: `Content-Length`, `X-Content-SHA256` (the file's SHA-256), `Cache-Control: no-store`, and `Range` to go on with a download that broke off. Each download is written in the audit log. `?info=1`, also for the page's login: `{state, size, kind, file, sha256, url}`, with `state` none, building (a job makes them) or ready and `kind` iso, img or img.xz. An ISO with a matching build record also gives `media_id` and `install`. Keep them with the download only after checking its SHA-256. 404 without install media, 409 while a job makes them |
| `POST /api/machines/{name}/media` | `{what: make}` makes its install media by a `build` job, `{what: drop}` removes them from the control node; gives `{job, media}`. `outdated` in `media`: made before keys they carry were rotated |
| `GET /api/machines/{name}/netboot` | the machine's reinstall over the network ([machines.md](machines-reference.md#reinstall-over-the-network)): `state` is `none`, `waiting` (a job makes its installer, `job`, or it waits on the control node for the netboot node), `held` (the netboot node holds it: the machine's disk is wiped at its next network boot), `fetched` (the machine fetched it and installs itself; for an hour) or `failed` (`why`: the netboot node could not take it or no longer holds it, a restart of the control node lost it, or the job failed, `job`). `node` is the netboot node, `mac` the machine's MAC address, `until` how long it waits and `at` since when (seconds since 1970). `can` says whether a reinstall can be asked for as things are; when not, `cant_why` gives `kiwi-server netboot`'s reason: no netboot node at its site, a netboot node whose disk is not encrypted and bound to Tang servers (as its last report says), no MAC address known, the machine is the netboot node itself or runs the control node. Only reads |
| `POST /api/machines/{name}/netboot` | `{restart, hours}` reinstalls it over the network as `kiwi-server netboot NETWORK NAME --yes` does with a control node: gives `{job}`, the job that makes its installer here. `restart: true` restarts the machine once the netboot node holds the installer; `hours`, more than 0 and at most 24 (24 when left out), is how long it waits. For a controller's token only; the audit log names the controller. 400: a wrong value; 409 with the reason when it cannot be done (`cant_why`), or while its installer is being made already; 503 while the secret store is closed |
| `DELETE /api/machines/{name}/netboot` | it waits for no reinstall any more (`--cancel`): gives `{job}`, the job that tells the netboot node to drop the installer and takes a one-time network boot back. 409 when nothing waits. `/api/hosts/{name}/netboot` is the same |
| `GET /api/desktops/{name}/media`, `POST /api/desktops/{name}/media` | the same for a desktop's install media (an ISO). `make` starts the job with an enrolment code that works once within 14 days |
| `GET /api/desktops/{name}/install` | how the desktop's next install media install it, as its Settings show it: `install` (`system`, `keymap`, `timezone`, `lang`, `disk`, `disk_key`, `network`, `wifi`, `admin_key`, `over_vpn`) and `systems`. Of the Wi-Fi only `ssid` and `password_set` |
| `PUT /api/desktops/{name}/install` | saves them as its Settings do. A key left out stays as it is, `""` puts it back to its default; `network` is `dhcp` or `{address, gateway, dns}`; `wifi` is `{ssid, password}` (an empty password keeps the one it has) or `null` |
| `GET /api/desktops/{name}/settings` | the desktop's settings as its Settings show them: `settings` (`managed`; `tunnel`, which is `full`, `split` or `off` on a managed desktop and empty on any other, where its person picks it; `tunnel_choice`, whether a managed desktop's person may change it between full and split, and Auto-connect; `rings`, the Tang servers it is bound to; `apps`, the Flatpak ids of a managed one; `auto_connect`, true unless it is turned off) and `rings`, the network's Tang servers it can be bound to |
| `settings.boot_ssh` | The switch appears for an encrypted PC with Kiwi Agent 79 or later and for any PC that has it on. Only an admin can set it. It takes `true` or `false`. |
| `PUT /api/desktops/{name}/settings` | Send `{managed, tunnel, tunnel_choice, rings, apps, auto_connect, boot_ssh}`. A key left out stays as it is. Only a managed desktop takes a tunnel and apps. The control node checks the settings and logs who saves them. The reply matches `GET`. A 400 reply gives `{error, wrong: {key: why}}`. Kiwi Server and `kiwi-server desktop set` use this request. |
| `GET /api/clients` | the desktops with their last report: `name`, `kind`, `state` (on, away, never: *Reporting*, *Away*, *Not enrolled*), `seen`, `facts`, `waits` (true: *Waiting for unlock*), `tang_wait` (what its new Tang key waits for), `box_of` (its VM host), and `where`, the site the Machines area lists it under, or `elsewhere` when it reports from a place where no machine of the network stands |
| `DELETE /api/desktops/{name}` | removes a desktop as *Remove…* in its ⋮ does: its reports are refused from now on and it goes off the VPN; written in the audit log under the controller asking. Gives `{removed, desktops}`, `desktops` as `GET /api/clients` lists them, and `still`, a sentence, when a master did not answer and has it on the VPN still. 404: no desktop of that name; 400: what the page says when it cannot |
| `POST /api/join` with `{name, key, client, "login": true}` | a device joins by its person's login: `{name, waits: true, fingerprint, login}`. `login` is the page to open, `/join/ID`. 429: three requests from that address wait already. With `"session": true` it is a shared computer: a login for five minutes' asking, no controller. With `"replace": true` the person's device of that name, one that joined by a login, goes out once the new one was used. How it goes: [Joining is logging in](design/controllers.md) |
| `POST /api/join/{ID}/recovery` with `{recovery}` | the recovery key as the yes to this request: `{good: true}`. 400: a wrong key, or five wrong ones in ten minutes. 404: no such request |
| `POST /api/join/{ID}/elsewhere` | its person logs in on another device: `{state: "elsewhere"}`, and the request stands under *Controllers* there. `/join/ID` goes on working, and the first of the two counts. 404: no such request, or a shared computer's |
| `POST /api/join/{ID}/cancel` | the device takes its request back. 404: no such request, or the device is in already |
| `GET /api/controllers/waiting` | `{waiting, joined, stopped}`: the devices that wait for a yes (`[{name, fingerprint, person, kind, from, since, can, elsewhere}]`; with `elsewhere` nobody logged in to it yet, and *Allow* makes it a device of who allows it), those that joined by a login in the last seven days, and the accounts whose logins add no device after *Not me* (`[{name, at, ends, can}]`; `ends`: `password`, a new one ends it, `again`, one more change, or `admin`, another admin). An admin sees all, anybody else their own |
| `POST /api/controllers/waiting/{name}` with `{allow, fingerprint}` | **Allow** requires the fingerprint shown on the device. A missing fingerprint returns 400 with `reason` set to `fingerprint-missing`. A different fingerprint returns 400 too. **Refuse** needs no fingerprint. The reply is `{name, allowed}`. For `elsewhere`, a password alone leaves `allowed` false until a second approval. A login that can only refuse gets 403 for Allow. |
| `POST /api/controllers/joined/{name}` with `{"mine": false}` | *Not me*: the device goes out, that account's logins to the control page end, and it adds no other device, makes no controller invite, sets no controller's person and logs in on no shared computer until its password changed or another admin allows it. It holds from the answer on, also while a job runs or the disk is full |
| `POST /api/controllers/stopped/{account}` with `{"allow": true}` | another admin allows them again |
| `GET /api/emergency-logins` | the logins with the network password in an emergency that nobody confirmed yet, newest first: `{logins: [{id, name, known, why, text, at, address, controller, state, can}]}`. `name`: whose it is said to be, `known` records whether the page offers that name at login; `why`: `store-closed`, `accounts-down`, `no-admin`, `recovery-key`, `new-device` (it let a device in) or `own-device` (an admin's own device, while the accounts app has not answered for 7 days), `text`: the same in words; `at`: seconds since 1970; `state`: `open` or `not-me`; `can`: what who asks may answer. An admin gets all of them, anybody else the ones in their name |
| `POST /api/emergency-logins/{id}/{answer}` | The named person can answer `not-mine` with their own account or controller. Only a named admin can answer `mine`. `dismiss`: another admin, once it was denied or when no admin has that name. Answers with the list (`GET`). 409 `{error, reason}`: `login-confirmed` (it is gone already), `not-yours` |
| `GET /api/me` | the role of who asks: `{role, may, name, person, login, account_login, password, lock_after}`, and `csrf` for a login of the page. `role`: `admin`, `operator`, `viewer`, or null while a controller waits for its person; `may`: the words of the table in [Controllers](design/controllers.md) that role has, empty with null; `why`: `store-closed` when null means that the secret store is closed and nothing else says whose the controllers are (`POST /api/store/open` first). The other four are for an app's own login and lock screens, see [For an app](#for-an-apps-login-and-lock-screens). 200 for whoever is logged in, whatever the role; any other call the role does not allow gives 403 `{"error": "role", "needs": "operator"}` or `"admin"` |
| `GET /api/controllers` | the controllers, as the Controllers area lists them: `name`, `words` (what it is: Kiwi Server, Kiwi app, network password, recovery key), `kind` (`computer`, `phone`, or empty for a controller that joined before it was noted), `me` (the controller asking), `removable`, `person` (whose it is, as `POST /api/controllers/{name}/person` sets it), `admin_here` (a shared one only), `at` (last proved hello in Unix seconds) and `can` (capabilities, both omitted before the first login); and `rotation`, the rotation of the SSH keys, the service secrets and the Tang keys as the page shows it: `pending`, `last`, `seed_pending`, `seed_last`, `seed_desktops` (the desktops that still have a LUKS password from before), `seed_left` (what kept its value at the last rotation: `fig immich`, or `fig (not applied)`; `POST /api/jobs` `{action: rotate-seed, at: again}` tries it again), `seed_off` (what no rotation reaches now: an app that is switched off, a desktop whose person keeps the LUKS password), `rings` (the Tang servers, each with `name`, `pending`, `under_way`, `last`), `wireguard` (each master's WireGuard key; after its switch `phones` names the devices that have no VPN until Kiwi is opened there: ask with their names before *Finish*); and `admins`: `mode` (`password` or `accounts`, defaults to `password`), `state` (`on`, `off`: account login not set up, `none`: no accounts app, `locked`, `down`), `people` (`name`, `display`, `last` login), `all` (every account), `emergency_only`, `control_host`. No key is in it. For admins, `unlock_keys_left` lists each removed controller and the machines whose boot systems still have its unlock key, in the order shown in Activity. An example is `[{"controller":"pixel","machines":["lime","quince"]}]`. The list is empty when no such key remains. Anybody who is no admin gets `{controllers, own: true}` for a controller of their own: the one that asks and their devices that joined by a login, no `admins`, `rotation` or `unlock_keys_left`. A shared one gets 403 |
| `GET /api/controllers/accounts` | Read [the admin login checks](#admin-login-checks). |
| `POST /api/controllers/accounts` | Check the recovery key or choose how admins log in. See [Admin login checks](#admin-login-checks). |
| `POST /api/controllers/password` | `{emergency_only: true\|false}`: switches between daily login and emergencies. An emergency means the store is closed, the accounts are down or no previous admin can log in by account. Audited |
| `POST /api/controllers/{name}/person` | `{person}`: whose a controller is: an account's name, `*` (shared: the account logged in there, which it sends with each request as `X-Kiwi-Person`), `-` (nobody) or empty (not set). Answers the controllers as `GET /api/controllers` does. Audited |
| `POST /api/controllers/{name}/admin-here` | `{on: true\|false}`: *Admin here* of a shared controller. On: the account it names has its own role in full; off, as it starts: operator at most. Answers the controllers; a shared one has `admin_here`. Refused: the controller it is for (409), a controller that is not shared (400), a name that is none (404). Audited |
| `POST /api/controllers/roles` | `{on: true\|false}`: do roles count for the controllers (*Controller roles* under Admins)? Off: every controller is an admin. Gives `{on}`. 400: the network has no accounts app; 409: the controller asking would be no admin after it. Audited |
| `DELETE /api/controllers/{name}` | removes a controller as the page's *Remove* does, written in the audit log under the controller asking. With the secret store closed: only one that asked for a credential reset or stopped one; it is refused from then on, and its key leaves the store when that opens. Refused: the controller asking (409), this machine's own controller key and the recovery key (400), a name that is none (404). An admin removes any; anybody else only another device of their own that joined by a login, and `controllers` then lists theirs only. Else 403 |
| `GET /api/store` | the secret store's keys as *Controller keys* shows them: `keys` (classic or combined), `old` (the files from before a rekey that this machine still keeps), and what *Rekey to hybrid* would do: `can`, `why` (when it cannot), `join_again` (the controllers that join again after it; the controller asking is not among them, it keeps its access with its new key through `POST /api/store/move`) |
| `POST /api/store/recovery` | `{password, recovery, copy_key}`: a new recovery key in place of the old one, made and kept at the controller: the control node gets its public half (`recovery`), the key that signs the network backups (`copy_key`) and the network password, never the recovery key. `{changed: true}`; 400 for a wrong password. The only way for a controller: `PUT /api/fleet` refuses a list of keys (`secrets.recipients`) with another recovery key or another key of the control node, or with a name twice |
| `GET /api/credential-reset` | the credential reset as who asks sees it: `{state: none, waiting or ready, can: [ask, confirm, stop, finish], closed, hours, last}`, under way also `by`, `person`, `at`, `left` (seconds), `confirmed`, `mine`, `begun` (both are new, and the disk failed in the last step). For every controller and login; `GET /api/status` has it as `reset` |
| `POST /api/credential-reset` | `{key?}`: an admin controller asks for a new network password and recovery key: 24 hours. `POST /api/credential-reset/confirm` `{by, at}`: a second admin controller ends the wait; `/stop` `{by, at}`: any controller, or an admin's login. `by` and `at` are those of the request that was shown: 409 when it is another by now. The answer is the state; 409 says why not. `GET` gives it with `can`, what this caller may do, and `why: "no-password"` where the admins log in with accounts: there is no network password to reset |
| `POST /api/credential-reset/finish` | `{password, recovery, copy_key, key?}` by the controller that asked: `recovery` is the public half of the recovery key it made, `copy_key` its copy key. 409 with `closed: true`: the secret store is closed, send the controller's own secret key as `key`. 409 with `begun: true`: keep both, they count from now on. No answer, or one that is not the control node's own (502): `last` of the state says whether it was done. While a reset is under way, a change of settings, accounts or controllers gets 423 `{error, reset: true}` |
| `POST /api/store/lock` | *Close store*, as the *Activity* page's button: `{closed: true}`, after the running job, written in the audit log under the controller asking. No automatic check or job runs until the next login. `POST /api/store/close` is the same |
| `POST /api/control/password` | `{old, new, again}` changes the network password as *Change password* on *Rotate keys*, with its checks and words: `again`, when given, must be `new`, the new one has 12 characters at least, `old` must be right (400 with the reason), 409 while the secret store is closed. `{changed: true}`; the audit log names the controller, and neither password goes into a log or an answer |
| `POST /api/recover` | `{recovery, new, again}`: a forgotten network password, as *Recovery key* under the login page's *Can't log in?* does it, asked by a controller, whatever its role: the recovery key counts. The key opens a closed store. With **Emergency only** on this also records the controller's emergency login. `{changed: true}`, then with `emergency` as in `POST /api/store/open`; 400 for a wrong recovery key, a short password or an `again` that is not `new`. After five wrong recovery keys no more is taken for ten minutes. Neither goes into a log or an answer |
| `POST /api/recovery/try` | `{recovery}`: is it this network's recovery key? It is compared, nothing is opened; the day is kept for the Recovery plan. `{good: true}`; 400 for another key, and after five wrong ones within ten minutes for any. Admins, when controllers have roles |
| `GET /api/sshca` | the network's SSH CA as Controllers shows it: `{made, fingerprint}`; `made` is false while the secret store is closed |
| `POST /api/sshca/sign` | *Sign SSH key*: `{public_key, days}` (one line of a `.pub` file; `days` from 1 to 365, 30 when left out) gives `{certificate, days}`, the certificate that lets that SSH key in on every machine as the network's admin user, to be saved beside the key with `-cert.pub` at the end of its name. 400: not a public SSH key, or `days` out of range; 409: the secret store is closed |
| `GET /api/hosts/{name}/firmware` | the firmware updates fwupd offers on the machine, as its page shows them: `firmware` is null when none is offered, else `list`, `count`, `only`, `restart`, `needs_restart`, `window`, `now`, `ask` and `ask_now` (the page's two questions). To install: `POST /api/jobs` with `action` `firmware` or `firmware-now`, `hosts: [name]` and `at` set to `only` |
| `GET /api/activity` | the newest jobs and who did what (the audit log; SSH logins of one person from one address at one machine in one hour are one entry with `count` and `parts`). A job has `id`, `action`, `hosts`, `user`, `state`, `started`, `ended`, `rc` and `module`: what the job is about where its action needs one (a reinstall over the network: `cancel` when it cancels one), else `null`. One that failed has `error`: why, in one line. If a job added a machine to the VPN but could not tell a master, `said` names that master and says why. A job that restarted a machine gets `unlocked` (`{at, by, how}`, who unlocked its disk) and `back` (when it reported again); `unlocked` can follow up to five minutes after `back`. A restart of several machines has `unlocked` in each machine's step of its `summary` instead. `goes_on` is true for a running job after the control node restarted, while the control node's own machine still applies itself; such a job cannot be stopped. `GET /api/jobs` and `GET /api/jobs/{job}` give the same fields |
| `GET /api/timeline?show=KEY` | the *Activity* page (the audit log) as it shows it: `show` (the filter used), `filters` (`[key, label]` pairs: all, changes, backups, problems; another key shows all), and `days`, newest first, each with `day` (Today, Yesterday, then the weekday and the date) and `items`, at most 150 a day. An item has `what`, `detail`, `job` (the job's id, or empty), `state` (ok, failed, running, waiting, or empty), `badge` (the page's word for how it ended, empty when it went well), `clock` (HH:MM on the control node), `who`, `hosts` and `time` |
| `GET /api/machines/{name}/history?show=KEY` | a machine's *Audit log* tab: the same as `/api/timeline`, for that machine, with what the machine remembers itself of the last 30 days, and `own_answered`: `false` when the machine did not answer and that part is missing (the page says so). It asks the machine, so it takes a moment; 409 while the secret store is closed. `/api/hosts/{name}/history` is the same |
| `GET /api/v1/events` | changes as they happen (server-sent events): `change` with `{"mark": …}` at once and whenever the last status check, a job, the audit log, the network data or a waiting apply changed; then ask for what you show. `applying` with `{"bar": …}`: the bar of a job on the control node as `GET /api/applying` gives it, or `null`, whenever it changed. `waiting` lists machines waiting for unlock. `down` reports planned shutdowns and restarts. A comment every 20 seconds keeps the stream open through proxies; `gone` when the login ended |
| `POST /api/jobs` | starts an action as a job, as the page's buttons do: `{action, hosts}` (apply, update, status, plan, check, backup …) gives `{job}`; the audit log names the controller. `reboot` with several `hosts` reboots them one after the other, in the order of [the table's *Reboot*](#the-machines-table), with a `summary` as an update has it. `desk-build` is made as the desktop's page makes it, with its enrolment code. `adopt-debian` and `router` need a password: they answer 400 and name the route that takes one. `setup` takes `only` (set up, never install) or `again`: a rented server is installed again although it was installed before, as *Install at …* asks for it; without `again` it is never installed a second time. For a job that can install a rented server, show `confirm` from `GET /api/steps?machine=NAME` and send its `job` with `confirmed` unchanged. The answer covers that server, system, disks and install media. If they change before the job starts, fetch the step and ask again. Both `only` and `again` take `true` or `false`. Leaving one out means `false`. Other values give 400. `true` goes with neither `only` nor `at`. A job starts as it was asked for or not at all: more than 1000 `hosts`, or a machine, `at` or `module` that the action does not take, is answered with 400 and the reason `rotate-wireguard` with `at: switch` while somebody has not fetched the master's new WireGuard key: status 400 with `{error, reason: "switch-waits", waits: [{name, why}]}`; `at: switch-anyway` switches for those who are behind at that moment, `at: switch-anyway:NAME,NAME` for these only |
| `POST /api/answer` | what the last apply of a machine [asked](#when-an-apply-asks-a-question), answered for one more apply of it: `{host, without_backup: [APP], data_from: {APP: "docker"}}` gives `{job}`, or `{order}` where its machine agent's own apply asked. 400 when the machine does not ask it any more. It takes an admin |
| `POST /api/jobs/{job}/again` | *Retry* of a job that did not end well: `{}` gives `{job}`, the new job. It asks for the same: the app, the backup's time. A retry never installs a server: of a `setup` it only sets the machine up, also after *Install at …*, and `ask` says so where the first job could install; on the machines that failed or were not reached, or with `{"skip": true}` only on the ones not reached. `retry` of `GET /api/jobs/{job}` says beforehand what it would do: `{hosts, skip, ask}`, with the question to ask first in `ask`; null where a job cannot be run again. A restore to the newest backup means the newest one there was when it was asked for |
| `GET /api/applying?job=ID` | the bar of a running job as the page draws it: `bar` (`level` run or bad, `title`, `count`, `failed`, `fraction`, `go`, `button`, `job`) or `null`, `html`, and `toast`: what to say once the job `ID` ended well (or, without `ID`, once every machine took a saved change: ask without it only while a bar without a job is shown, for the sentence comes whenever there is none) |
| `GET /api/jobs/{job}` | A job that needs an SSH host key returns 200 with `state` set to `failed` and `reason` set to `host-key-new`. Show `error` and the choices in `fingerprints`, each with its key type, Ed25519 first. Repeat the original request with the `fingerprint` the person checked. |
| `GET /api/jobs/{job}/log?offset=N` | the job's log from `offset` on: `text`, `offset`, `state` (waiting, running, ok, failed), and `waits` while it waits ("2 jobs before it") |
| `GET /api/jobs` | the newest jobs, and `queue`: the jobs that wait, in their order, each with `id`, `action`, `hosts`, `user`, `person`, `priority` (person or control), `asked`, `position` and `waits`. A person's job goes before the control node's own; a job passes jobs on other machines. `POST /api/jobs/{job}/stop` takes a waiting job out |
| `POST /api/updates/skip` | Send `{"machine":"lime","on":true}` for [*Not this time*](machines-reference.md#updates) or `false` for *Undo*. The answer gives `machine` and `until` in Unix seconds, zero for *Undo*. In `GET /api/status`, `updates_pending` means the machine has yet to confirm the change. Only its report sets `updates_skipped`. |
| `POST /api/orders` | a job for a machine agent: `{host, what, target}` with `what` one of restart, start, stop (`target`: one of the machine's containers, like `kn-vault`) or update; gives the job with its `id` |
| `GET /api/orders?host=NAME` | the machine agent's jobs of the last hours: `state` (waiting, sent, ok, failed, gone), `rc` and `said` when the machine agent answered |
| `GET /api/devices` | the devices on the VPN by name (`devices`), the groups, the group a new one goes into, and `rows`: what the Devices area shows of each device (`name`, `address`, `group`, `master`, the master's `site`, `split`, `places`, `internet`, `own_key`, `tunnel_choice`: may the person of a phone that is a controller change its tunnel, null for every other device). `rows` never holds a key or a config |
| `POST /api/devices` | a new device, as the Devices area adds one: `{name, group, split}` gives `{name, config, qr, dns_search}`. If a master could not be told, `said` names it and says why. The device is added and the master gets the change with its next update. `config` holds the device's private key and is shown this once; `dns_search` is the NetworkManager line's domains for a split tunnel |
| `POST /api/devices` with `public_key` | a new device with the WireGuard key the phone made (`{name, public_key, group, split}`, the public key only, 44 letters and digits ending in `=`): every master in use takes that public key and keeps no private key of it. `config` has an empty `PrivateKey =` line for the phone to fill in, `qr` is empty. Without `group` it goes into one that opens the admin pages (`devices`). The masters take the public key on their running VPN servers, with no restart (docs/design/phone-vpn.md). The answer has `split` and `may_split` too, and `masters`: `[{name, ready}]` in the config's order. It comes once every master that answers has the key on its running VPN server (`ready` true); a master that is off or did not load it within five seconds says false and gets it later (within ten seconds, or with its next update when it was not reached), so the phone keeps its one-time place until each master it uses is ready; null: not known (asked again after the control node started anew). A phone whose person is no admin makes the one place its QR code named this way, within an hour of being let in; again with the same key it gets the same answer |
| `GET /api/store/open`, `POST /api/store/open` | On an accounts network an admin's own device gets its sealed opening key and sends `{gen, key}` to open the store: `{open: true}`. Also `emergency: {id, name, known}` where the accounts app has not answered for 7 days: it is an admin's again until they answer, and an emergency login. Password requests are unavailable. 409 with `error` when the store does not open for another reason than the key: that counts as no wrong key. |
| `POST /api/store/open` | On a password network a controller sends `{password, person?}` to open the closed secret store with the network password (after the control node restarted), with the login's checks: five wrong ones from one address in ten minutes wait. `{open: true}`, with **Network password · Emergency only** also `emergency` ([For an app](#for-an-apps-login-and-lock-screens)); 403 for a wrong password or while it waits. The audit log names the controller. `/api/status` and `/api/home` say `locked`. A controller needs no role for it: the network password is an admin's login. 409 with `error` when the store does not open for another reason: that counts as no wrong password. |
| `POST /api/restored/publish` | a network restored from a network backup reaches the machines (Overview's banner's **Publish network**): `{remove: [names]}` gives `{published}`, false when nothing waited. `remove`: controllers of that network backup that were removed since; they go first. `GET /api/machines` carries `restored` (`{at, made, controllers}`, or null) while it waits: when it was restored, when the network backup was made, and the controllers that can open the secret store again |
| `GET /api/devices/{name}` | a device's WireGuard config: `{name, config, split, sum, vpn_next, address, vpn_subnet, masters, vpn_dns, may_split}`. `may_split`: whoever asks may change its tunnel. `config` holds its private key; `sum` changes with the config, so Kiwi sees when to fetch it again. `address`: the device's one VPN address, the same on every master; `vpn_subnet`: the network's. `masters`: the config's peers in its order (the first carries the Internet when the device sends everything), each `{name, public_key, endpoint, address, dns, range, translated}`: the master's own VPN address, where the device asks it for names, and what the config sends to it. `range` is the VPN subnet for the first master; for a second one its own range, which it translates to the VPN subnet (`translated`). Every master takes the device at its one address, so an app may give the VPN subnet and the Internet to the peer that answers ([design](design/one-address.md)). `vpn_dns`: an address in the VPN subnet at which every master answers names itself (10.8.254.53), so an app that moves between the masters keeps its name server; null when a master has no DNS server on its VPN, or the VPN subnet is smaller than a /19. `vpn_next`: while a master's WireGuard key is being rotated and the config's peer names it, `[{address, old, new}]` (where the config reaches that master, as its `dns` in `masters`, and both public keys): when that master stays silent through the tunnel for 150 s, Kiwi takes the other key, as the agents do; `[]` otherwise |
| `GET /api/devices/{name}/seen` | when the device last shook hands with each master's VPN server: `{name, seen, masters, on}`, seconds since the epoch, `0` not yet (`null` for a master that did not answer); `on` lists the masters it is on now; asked again at most every 10 s. The last step of adding a smartphone shows it live |
| `GET /api/device/near` | for a phone at home, no login: the gateway nodes and the tickets with which its site's gateway node carries it (docs/design/pc-at-home.md, *A phone at home*). Signed with a pre-shared key of the phone's own WireGuard config: the headers `X-Kiwi-Key` (its WireGuard public key), `X-Kiwi-Time` (Unix time, five minutes either way), `X-Kiwi-Nonce` (32 hex digits) and `X-Kiwi-Sign`. Plain text, a line for each gateway node and each ticket, empty when there is nothing for this phone; the answer's `X-Kiwi-Sign` signs it. No key is in it. 403, always the same, for a key nobody knows, a wrong signature, a wrong time or a removed device; 503 while the secret store is closed; 429 after 30 questions in a minute from one address |
| `PUT /api/devices/{name}` | `{split}`: a split tunnel (only the network through the device's VPN) or a full tunnel (everything), as *Change* in the Devices area; `{groups}`: a list of its VPN groups, as *VPN groups…* (`[]`: none, it reaches nothing). Its address and config stay, and it counts after the next apply. Older clients may send `{group: "family"}` for one group. `{person}`: whose it is, a name or empty. Send only one of `group` and `groups`. With `split`, the groups change first. `{tunnel_choice: true\|false}`: the person of a phone that is a controller may change its tunnel. An admin's, but for `split` of one's own phone where `tunnel_choice` is on. Gives the same as `GET`; a device that is not there gives 404, anything else wrong 400 |
| `DELETE /api/devices/{name}` | takes a device off the VPN (a lost phone); the master forgets its public key at once. `{removed}`, and `warning` when a machine did not answer (a standby master, say) and takes the device until its next update. It also names the machines that are away and whose boot system still has its SSH key, once its controller is removed |
| `POST /api/invite` | makes a controller invite: `{link, id}`, `id` as `GET /api/invites` lists it. `{person}` in the request: whose the new controller is, an account with a role, `*` or `-`; without the accounts app a name |
| `GET /api/persons` | whose the controllers and devices are: `{persons: [{name, account, display, controllers, devices}], accounts, choices: {device, controller}}`; `choices` is whom *Add* offers, null where it does not ask |
| `GET /api/invites` | the controller invites that are out: `{invites: [{id, for, by, made, expires, phone}]}`, never a code; `phone`: a phone's QR code with its one-time VPN key |
| `DELETE /api/invites/{id}` | revokes one, as *Revoke* on Controllers |
| `GET /api/add` | what *Add device* offers: `kinds` (phone, pc), `pc_ways` (desktop, managed, vpn), `groups` (`name`, `says`: what the group may reach in the words of *Access rules*, `admin`: it reaches the admin services, `default`), `default_group`, `vpn` (the network has a master), and `person` (`device`, `controller`: the form field that asks whose it is, as a list; empty where nobody is asked) |
| `POST /api/add` | adds a phone or computer, as the page's flow: `{kind, name, group, manage, traffic, vpn, tunnel_choice, person}` with `kind` one of `phone`, `vpn` (a PC with only its VPN), `desktop`, `managed`; `manage: true` makes it a controller; `traffic` is `everything` (full tunnel) or `network` (split tunnel), and left out each kind's own (a desktop a split tunnel, the others a full tunnel); for `managed` it is the tunnel the network sets. `tunnel_choice: true`: the person of a `managed` desktop, or of a phone with `manage`, may change its tunnel; an admin always may on their own phone. A phone with `manage: true` gives `{link, app_link, qr, until, vpn}`: its one QR code, and the same as a `kiwi://` link ([phone-vpn.md](design/phone-vpn.md#one-qr-code)). The first one can answer 400 with the reason that the masters take the group `kiwi-join` first. `phone` and `vpn` give `{config, qr, dns_search}` (the private key inside, shown this once) and `said` if a master could not be told, as for `POST /api/devices`. `desktop` and `managed` give `{join_code}`, the enrolment code; `manage: true` on `vpn` or `desktop` adds `{invite, invite_qr}`, the controller invite. An answer with an invite has its `id`, as `GET /api/invites` lists it. `manage` needs a group that reaches the admin services (400 with the reason); a name that is taken gives 409 |
| `GET /api/settings?host=NAME` | the settings form of a machine, or without `host` of *Network settings*: its groups and fields as the page shows them (`name`, `type`, `label`, `value`, `inherited`, `set`, `options`, `help`); a secret field says only whether it is set. A setting of the kind `object` (*Tagged VLANs*, a proxy's sites …) also has `text` and `inherited_text`: its `value` and `inherited` as the YAML the page's form shows, which `POST /api/settings` takes as that field's value. A field with buttons of its own on the page has `buttons`, each `{label, do, style, ask, icon, act}` with `act` as a place's `acts` gives it (`{href, type}`, `{post, fields, type}` …): *mounts* has *Disks it has…*, its machine's Disks. A button the page has no way for is not in it; one the role may not use has a null `act` |
| `POST /api/settings` | `{host, values: {field: value}, clear: [secret fields], apply}` gives `{saved, job, error, said}` (`said`: the sentence the page shows after Save, such as *The machines take it within a minute*, or `null`): the same checks as the page, only what changed is written, `""` puts a field back to the defaults, a module list is a list of names; with `apply: true` the machines the change reaches are applied as a job. A wrong value gives 400 with `wrong: {field: why}` |
| `POST /api/watch` | a watch token for the controller asking (`{token}`, shown once): it reads `GET /api/watch` and nothing else, so an app can keep it outside its lock. One per controller; it ends when the controller is removed or its key changes, and with `DELETE /api/watch` |
| `GET /api/watch` | with a watch token: `{waiting: [{name, since}], waiting_pcs: [{name, since, away}], down, restarted, emergencies, odd, joining}`, the machines that wait for their unlock now and since when, the PCs and laptops that do (`waiting_pcs`; `away`: `true` for one away from home, else left out), those back from a restart nobody planned and unlocked without a person (`restarted`: `{host, at, how}` each, `at` when it started, `how` who opened its disk or `""`; for a day after the message that told it), and those down on purpose (`down`: `{name, why, by, at, control, unlock}` each; `why` is `reboot`, `poweroff` or `update`; also in `GET /api/status` and as the event `down` of `GET /api/v1/events`, sent before the control node itself restarts from its page or an app, there with `say`: `{title, line, back, quiet}`, what an open page shows while it is away, else `null`; `back`: it comes back without a person; `quiet`: a job that ends with its restart runs, so it is shown only once the node is away); `odd`: what a person should know of, `{key, text, at}` each, for a day. A removed controller is told to the other devices of its person, to the admins' when there is none, never to the one that did it; 401 once the token is no longer valid. `?device=NAME` adds that device's `vpn_next` (a master's next WireGuard key: addresses and public keys), so a phone follows a key rotation while its app is closed. A controller that waits for its person gets only a credential reset in `odd` and, with `?device=` and its own phone's name, `vpn_next`. From the VPN and from a controller LAN |
| `GET /api/access` | the access rules, as the Access rules area shows them: `master`, `who` (each group and linked network with `kind`, `reach`, `block`, `peers`, `internet`, `admin`), `machines`, `devices` |
| `POST /api/access` | `{who: {name: {reach, block, peers, internet, admin, exit, subnet}}, devices, new, new_as, new_lan}` gives `{saved}`. A refusal undoes earlier edits in the request. The reply acknowledges submitted block lists in `blocks` by group and includes `groups_wait` while changes await Apply. Send `block: []` to clear a list. Omit it to keep the list. `block` lists what a VPN group blocks: the words of `reach`, and `internet`, `peers`, `admin`. `devices` gives devices their groups: `{name: [groups]}`. What a name leaves out stays as it is; `reach` lists machines, services like `cloud.papaya`, ports like `papaya:22`, `apps` or `all`; `subnet` is a LAN group's subnet at home. `new` makes a group that starts with `new_as` (nothing, apps, all); when `who` names the new group too, it starts with what is given there instead, as `kiwi-server access … --new` makes it. With `new_lan` (a subnet at home) the new group is a LAN group. A switch that is not `true` or `false`, or a `subnet` for a VPN group, gives 400 with `wrong` (`{"kids.admin": why}`) |
| `POST /api/onion` | `{what, client, remove, anyway, new_address}` gives `{saved, address, clients, old}`: one onion service (`what` is `<service>.<machine>`) changed as `kiwi-server onion` changes it, from what the network has: made, or one more authorized `client`; `remove` takes it away, with `client` that client only; `new_address` gives it its next address (`old` stops answering with the next apply); `anyway` makes it although its pages were not seen to work through Tor. Its other clients stay as they are. 400 says why not |
| `POST /api/masters` | `{name, in_use: true, vpn_subnet}`: the standby master `name` becomes a second master in use, as `kiwi-server masters NETWORK NAME --in-use` makes it ([two masters](network-reference.md#a-standby-master-as-a-second-master-in-use)), written in the audit log under the controller. Its VPN subnet is `vpn_subnet`, else the next free /16. Gives `name`, `first` (its first master), `subnet`, `first_subnet`, `address` (its VPN address), `wg_host`, `places` (`machines`, `desktops` and `devices` with no place on it yet), `mesh` (the nodes without the `mesh` app) and `warnings` (`{machine, text}`, as validate says them). `{name, places: true}` assigns places on that master. Its apply and the nodes' are jobs (`POST /api/jobs`). A machine that is no standby master, one without an address of its own, or a third master in use gives 400. `409` while the first master is away: its standby master carries the VPN with that one's keys. `{name, standby: true}`: the second master in use `name` becomes a standby master again, as `kiwi-server masters NETWORK NAME --standby` makes it ([back to a standby master](network-reference.md#back-to-a-standby-master)). It goes in steps, one with each call, and the control node takes the later ones itself once nothing waits. Gives `stage`: `devices` (only the configs of `devices` changed: they scan theirs again), `first` (it is on its way: its first master is applied without the link between the two), `standby` (it is the standby master again) or `rest` (its old keys are gone); `groups` (whose exit moved), `places`, `configs` (devices whose config names one master in the end), `kept` and `goes` (names of settings). `409` while a machine or device would lose the VPN by it, or the first master does not carry the network yet |
| `GET /api/federation` | Each row gives the linked network's own `domain` and `mesh` before translation. It includes `share`, `from`, `exit` and `internet`. The page offers `ca` with its fingerprint `ca_mark` only when devices may import it. The field `ca_why` explains the decision. The field `ca_since` gives the reported date or `""`. If `ca_changed` is true, get a new link file to verify the new CA. |
| `POST /api/federation` | `{name: {share, from, exit, internet}}`: what this network opens to a linked one, which of the linked network's addresses this network lets in (its Allowed IPs), whether this network uses it as its exit to the Internet. Gives `{saved: true, apply}`: `apply` the machines whose *Apply* brings the change to them (the master, and the machines something is shared of, when they wait for one; start it with `POST /api/jobs` `{action: apply, hosts}`), else `[]` |
| `POST /api/federation/invite` | The first link file records the outside name. The reply contains `{card, qr, until}`. The other admin pastes the text in `card`. The field `qr` holds an SVG or stays empty if the file is too large. The file contains no secrets and never expires, so `until` is `null`. A closed secret store or missing master gives 409. |
| `POST /api/federation/accept` | `{card, again}`: the other network's link file taken, as *Link network* takes it, written in the audit log under the controller. Gives the linked network's row as `GET /api/federation` has it (nothing is shared with it yet) with `network` (its name here), `said` (the page's lines about it, in words: no file to edit, no command), `again` and `apply`: the machines whose *Apply* brings the link to them (the master, when it waits for one; start it with `POST /api/jobs` `{action: apply, hosts}`), else `[]`. The control node does not apply automatically after a link. A network linked already gives 409 with `network`; `again: true` takes its link file again, for its new address, link key or CA. 409 too when another linked network has its VPN subnet. 400 gives `{error, wrong: {card}}`: not a link file, or one that is not taken. The certificates a linked network sends back are taken the same way. `signed` is `{file, text}` when the other network has this network's domain: the certificates this network's CA signed for the names your devices give its machines, for the other network's admin to take as a link file; shown once, kept nowhere. Else `null` |
| `POST /api/federation/end` | `{name}`: the link with this linked network ends on this side, as **End link…** ends it, written in the audit log under the controller. Gives `{ended, apply}`: `apply` the machines whose *Apply* takes it off them, the master first. `404` for a network that is not linked. The words of the question before it are `end_ask` in `GET /api/federation` (heading, text, button); `ended` there is the day the other network said that it ended the link, else `""` |
| `GET /api/modules?check=1` | the module sources (`name`, `url`, `tag`, `commit`, `modules`); with `check`, `news`: each repository's newest version tag |
| `POST /api/modules` | `{op: add, update or remove, url, name, ref}` gives `{said}`: a module source, as in the Module sources area |
| `GET /api/accounts` | with the accounts app: `people` (name, display name, admin, XMPP), `invites` (never a code: an invite code is shown once when made), `waiting` (sign-up requests to accept or deny), `jabber`, `public` (the same of the [public accounts](accounts.md#public-accounts), or null), and `error` when the machine with the accounts app did not answer |
| `POST /api/accounts` | the Accounts area's buttons: `{op, name, hint, note, uses, days}` with `op` one of invite, accept, deny, revoke, create, link, delete, role (`note`: admin, operator, viewer or none), admins, games, connect (and `jabber-invite`, `jabber-accept`, `jabber-deny`, `jabber-revoke`, and for the public accounts `public-` before invite, accept, deny, revoke, create, link, delete or connect) gives `{done, shown}`; `shown` is a new invite code or reset link, given this once. When it would leave no admin, it gives 400 with `reason: last-admin` first; the same request again, or one with `last: true`, does it |
| `POST /api/accounts/where` | `{name}`: what each app keeps of an account, as *Erase everywhere* lists it: `rows` (each with `part`, `label`, `machine`, `key`, `found`, `what`, `tick`, `why`, `error`, `blocks`), `backups` (`text`, `days`), `failing`, `error`. Posted, so the name is in no address |
| `POST /api/accounts` with `{op: erase, name, parts}` | *Erase everywhere*'s button: the apps by their `key` (`cloud@papaya`), then the account; gives `{done, job}` |
| `GET /api/scim/token` | the SCIM API's tenant URL and its token's state: `{url, made}`, `made` being `{made, by}` or `null`. Never the token |
| `POST /api/scim/token` | a new SCIM token: `{token, url}`, shown once; only its hash is kept. It replaces the token before; it opens `/scim/v2` and nothing else. In the audit log. `DELETE /api/scim/token` withdraws it (`{dropped}`). [SCIM](accounts.md#from-entra-id-or-okta-scim) |
| `GET /api/spare` | on the control node: `{spare: false, machine, url, sent, words, level, why, behind, choices}`, `behind` naming both releases while the spare runs an older one, `sent` being when the spare last had the newest data and `choices` the machines that can be the spare. On the spare, without a login: `{spare: true, name, copy_at}` and no more: its machine, and when its copy of the network data is from (seconds since 1970; `null`: it has none that it could take over with); `accounts: true` where no password takes over |
| `POST /api/spare/take` | on the spare only, at `control-spare.<domain>`: `{password, anyway}` as `application/json`, the network password. Where admins have accounts `{recovery, anyway}`, or an admin's own device: `POST /api/spare/hello` `{name}` gives a challenge as `POST /api/controller/hello` does, `GET /api/spare/take` with its token what that device opens the store with, and `{gen, key, anyway}` takes over. 202 `{taking: true, url, ticket}` and it takes over: `url` is where to go on, and `GET /api/spare` there with the ticket (`Authorization: Bearer …`) also says `taking`, `step`, `error` and `busy`. 403 wrong password, 429 too many tries, 409 it cannot now, or a password came where admins have accounts. `anyway`: without the newest changes |
| `GET /api/charge` | no login: `{role, number, name, acts, unsent, url, version}`: `acting` or `spare`, whether automatic jobs run there, and its kiwi-server release. The spare also says `taking`: whether a takeover runs there. `url`: where the control node's page answers now. After a takeover that is the spare's address first, then `https://control.<domain>`, once every master that answers leads that name to the new control node. A control node that was replaced and whose last jobs still end answers as the spare already, with the new control node's `number` and `name`; `ending` `{role, number, name}` is what it still is, for the machine that took over: its automatic jobs wait until this one stopped |
| `POST /api/charge/again` | the other control node is off: automatic jobs start on this one. `{again: true}`, or `false` when they run already |
| `POST /api/spare` | `{machine}`: the spare control node from now on, `""` for none. Gives the state and `job`, the apply it takes |
| `GET /api/hosts/{name}/erase` | what a person reads before *Remove and erase*: `disks` with the `fate` of each (`goes`, `stays`, `readable`), `lost` (what no other place has now), `others` (who counts on the machine), and `can`, why it cannot be erased, or `""`. The machines are asked first, which can take a minute. Changes nothing |
| `GET /api/machines/{name}/logins` | for admins: a machine's logins without their passwords: `{host, accounts, logins: [{key, label, module, address, user, note, has_password, kind, sso, who, changed}]}`. `kind`: `own`, `shared`, `program`, `emergency` or empty (not a login); `accounts`: people have accounts here |
| `GET /api/machines/{name}/logins/{key}` | for admins: one login with its password, `{host, login: {key, module, label, user, password}, shown_once}`, never cached. The audit log says which login was shown, and to whom |
| `GET /api/hosts/{name}/snapshots` | a machine's backups, as *Restore…* shows them: `{host, parts, missed}`, with `parts` as `{part: [[time, [backup machines]]]}`, newest first, and `missed` the backup servers that did not answer. It asks the backup servers, so it takes a moment. An app is restored to one of these times by `POST /api/jobs` `{action: restore, hosts: [name], module, at}` |
| `POST /api/machines/{name}/backups/open` | what the backup servers keep of a machine, which is not asked: JSON `{}`, or `{source, app, cursor}` for less. `{backups: [{source, app, time, kind, id, roots}], apps, missed, next, place}`, newest first, 200 at a time (`next` goes back as `cursor`). Needs `secrets` (admins). Every request is in the audit log before anything is read; 507 where that cannot be written |
| `POST /api/machines/{name}/backups/ls` | a folder of a backup, for apps whose files open (Nextcloud): `{app}` for the newest one, or `{source, app, id, root, path: ["anna", "files"], sort, cursor}`. `{backup, entries: [{name, type, size, mtime, month, opens, download}], count, months, years, next, place}`. Errors as `{error}`: 400, 403 a folder that holds keys or settings, 404, 409 pruned at the moment, 413 more than 100,000 entries, 423 closed store, 429 busy, 502 to 504 the backup server |
| `POST /api/machines/{name}/backups/download` | files out of a backup: `{source, app, id, root, path, names, as}`. `names`: files and folders in `path`, 500 at most, or none for the folder itself. One file comes as it is, everything else as a ZIP (`as`: `file` or `zip`). An attachment with its `Content-Length`: fewer bytes mean that it broke off. No ranges. One download at a time on a backup server (429), 409 while the backups are being pruned, 413 above 100,000 files and folders. Needs `secrets`; in the audit log before anything is read |
| `GET /api/hosts/{name}/move` | *Move app* and *Warm standby* on a machine's Backups tab: `{parts, targets, standby}`. `parts`: the machine's apps; `targets`: the machines an app can move to (set up, of its kind; none while the machine itself is not set up); `standby`: its apps that have a warm standby on another machine, each with `part`, `ready_on` and `age` (the age of its replica in seconds, `null` while there is none). `starts`: while the machine does not answer, each of those apps with `part`, `to`, `copied`, `heard` and `backup` (times: the replica, the machine last heard, its newest backup), `can`, `why` (what is in the way), and `ask`, the question that comes first. Only these rows are in the answer: `/api/machines` stays small |
| `GET /api/hosts/{name}/move?part=P&to=M` | the preview of a move, as the Move page shows it, with nothing done: `{part, name, steps, notes, stops, targets, standby}`; `name` is the name the app keeps. `stops` not empty: it cannot be done as things are, and says why. `&gone=1`: the machine is lost, the app comes from its newest backup. The move itself: `POST /api/jobs` `{action: move or move-gone, hosts: [name, to], module: part}`; the switchover to its warm standby: `{action: switch, hosts: [name], module: part}`; the start there while the machine does not answer: `{action: switch-gone, hosts: [name], module: part}` |
| `GET` any place of the page, with `Accept: application/json` (or `?format=json`) | the place the page draws there, as data (`kiwiserver.ui`'s schema): `{place, said, here}`, with what is Kiwi Server's alone left out. Every area: `/`, `/machines`, `/services`, `/devices`, `/accounts`, `/access`, `/federation`, `/backups`, `/recovery`, `/unlock`, `/controllers`, `/controllers/lost`, `/activity`, `/settings`, `/hosts/{name}` (`?tab=`), `/hosts/{name}/settings`, `/hosts/{name}/disks` and its `/disks/use?disk=` (a form per way, with what it does as the form's `desc`), `/modules`, `/help`, with their queries. A button or menu entry the page has no way for is not in it; one the role may not use has a null act. A `slot` part names in `data` the API with what the page fills it from. 406 for a page that is no place, 401 without a login. A Kiwi says with `X-Kiwi-Own` what it has a screen of its own for, words separated by commas; `recover`: Controllers has the row for a forgotten network password; `reset`: the credential reset's Ask and Finish lead to `/credential-reset`, that screen. With `X-Kiwi-Can` (or `?can=`) it says what it knows how to draw; `files`: what a backup holds, and only then *Open…* on Backups has a way; `new-account`: the fields of an account made beside a device. A long list comes whole; with `lists=1` as the page shows it: 50 rows, its search (`q-LIST=words`), the button Show 50 more as a row (`n-LIST=100` in its `go`) |
| `POST /api/act` | `{do, here}`: what a button's `do` does, as the page does it: `{href}` (a place to get), `{post, fields, confirm}` (a form to post there with the token: its 303 `Location` is a job or the place to show next), `{copy}`, `{get}`, or a file to download, `{download, name, size, sha256}` (`download`: the path to fetch with the token; `href`: the same file for the page's login); 404 when the page has no way for it. The page's forms take a controller's token instead of a session |
| `GET /api/unlock` | each machine's unlock path after a restart (`machines`, as the Disk unlock area), with `self_unlock` (`can`, else `why` not; `until`, seconds since 1970, and `for`, restart or update, while Self-unlock is on; `stuck`: its key slot could not be removed; `updates` and `hours`, its settings; `firmware`: a warning to show before it is turned on); to turn it on or off, admins only: `POST /api/jobs` with `action` `self-unlock-on` (`at`: the hours) or `self-unlock-off`, or `reboot` with `at: self` for a reboot now; and for a controller `kit`: `{sum, key, ready, waits}`, how its unlock kit stands ([design](design/unlock-kit.md)) |
| `GET /api/unlock`: `groups` | the VPN groups that have PCs or laptops with Kiwi Agent, `[]` without one. Each: `name`; `until`: null while no time runs, seconds since 1970, or 0 (until it is stopped); `by`: who started it, `hours`; `can`: whether starting a time would change anything (else show no button); `at_boot`: the group's own setting or empty; `members`: `name`, `kind` (`PC`, `laptop`), `chip` (`Tang`, `Tang off`, `LUKS password`, `Not encrypted`) and `acts` (`automatic`, `planned`, `on-demand`, empty without a Tang server) |
| `GET /api/unlock`: `pcs` | the PCs and laptops with Kiwi Agent, `[]` without one. Each: `name`, `kind` (`PC`, `laptop`), `chip` (`Tang`, `LUKS password` or empty) and `line` (what unlocks it), in the words of the machines' rows; `until`: its VPN group's running time, as in `groups`; `waits`: *Waiting for unlock* (`waits_away`: away from home); `can`: show *Unlock disk* (`POST /api/jobs` with `action` `unlock` and its name in `hosts`); `away`: null while no Tang server is publicly available, else `set` (`off`, `on-demand`, `automatic`), `why` it cannot be set (or empty), `until` and `by` of running hours, `acts` as of now, `bound` once its disk has the binding for it, `start` while that counts only from its next start, `full` when its LUKS header has no room. To set it, admins only: `POST /api/jobs` with `action` `unlock-away`, its name in `hosts` and `at` `off`, `on-demand`, `automatic` or `1` to `24` hours. *Publicly available* of a Tang server: `action` `ring-public` or `ring-private`, `module` its name; in `machines`, `serves[].public` has `on`, `why` it cannot be on (or empty) and `masters` |
| `pcs[].boot_ssh` | The state is `off`, `waiting`, `installed`, `on`, `removing` or `failed`. The field `boot_ssh_why` gives the reason for a failure. The field `ssh` gives the switch position. |
| `POST /api/unlock/group` | `{group, hours}`: its PCs and laptops are Automatic for so many hours, 1 to 24, or 0 until it is stopped; `{group, stop: true}`: no longer. For operators and admins, at once and no job. The answer: `{group}`, as in `groups`. 400: not these fields; 409 with `error`: no such group, no computer it would open, or no time runs. At boot of the group, admins only: `POST /api/jobs` with `action` `at-boot`, `at` (`automatic`, `planned`, `on-demand`) and `module`: the group |
| `GET /api/unlock/kit` | the unlock kit for the controller that asks: `{kit, sum}`, `kit` an age file for its key (base64); inside, per machine that takes its LUKS password over SSH: `name`, `addresses`, `port`, `host_key`, `password`, `ready`, `dropbear`, `pq` and `boot`. `addresses` and `port` are its boot system on its own LAN, which needs no master. `boot` is `{name, address, port}`: its boot name (`lime-boot.home`), where the same boot system with the same host key answers through a master on the VPN while it waits, whichever master the VPN goes through; `null` for a machine no master carries a tunnel for. Beside `machines`, `allow`: the [masters' login for Allow once](design/unlock-kit.md#the-masters-login-for-allow-once), `null` for a controller that may not use it. Each fetch is in the audit log |
| `GET /api/unlock/{name}/tunnel` | for admins, asked by a controller right before it sends a machine's LUKS password to its boot name: `{safe, why}`. `safe` true: the masters say that the machine's unlock tunnel comes from its own place, or from an address allowed once. Else `why` says it in a sentence, and nothing may be sent there. `?master=NAME`: the master the controller's VPN goes through, asked alone; without it all of them have to answer. It asks them live, which takes up to a minute. 404: no such machine; 409: the masters cannot be asked now |
| `POST /api/unlock/key` | `{public}`: the controller's own SSH key (`ssh-ed25519 …`) for the boot systems, which let it run `unlock` only. Each one gets it as soon as its machine answers (`ready` in `GET /api/unlock`); `job` is empty. `{public: null}` takes it away |
| `POST /api/hosts/{name}/quiet` | `{key}`: the warning a problem's *Mute* leaves out on this machine from now on, as the page's *Mute* (`{key, on: false}`: *Unmute*, shown again from the next status check): written into its setting `quiet`, gone from the pages at once, kept as a note; the audit log names the controller. Gives `{quiet: [...]}`, the machine's list. 400: not a warning that can be left out (what is broken never goes quiet); 404: no such machine |
| `POST /api/hosts/{name}/keep-ready` | `{part, to}` gives `{job}`, as the Move page's button for a warm standby: `to` holds the app's warm standby (`keep_ready` in the fleet file), then both machines are applied; the audit log names the controller. 400: not one of the machine's apps, or `to` not a machine of its kind |

`/api/status`, `/api/machines`, `/api/machine-table`, `/api/home`, `/api/services`, `/api/steps`, `GET /api/hosts/{name}/move`, `GET /api/machines/add`,
`GET /api/hosters/{provider}/login/{handle}`, the install media's `?info=1`, `GET /api/desktops/{name}/install`,
`GET /api/desktops/{name}/settings`,
`GET /api/store`, `GET /api/sshca`, `/api/timeline`, a machine's `history` and
`/api/v1/events` also answer the page's login, only read: they leave no line in the audit log, and
they do not keep a login alive. Kiwi reads its Overview, Machines and Services from
them.
`/api/v1/status`, `/api/v1/machines` and `/api/v1/activity` are the same answers
under the API's first version number; the routes without it stay.

**A machine that is not in charge,** the spare or a control node that was replaced, answers every route that reads or changes the network
with 409 and `{error: "not-in-charge", charge, url}`: the control node's machine, and where its page answers (no `url` where the machine
does not know it). So does each page when JSON is asked for or a token is shown. Not `GET /api/charge`,
the spare's own `/api/spare`, and `POST /api/charge/again` with the `POST /api/controller/hello` for it, which then takes
`{name, again: true}`. The machine agents get 421 and ask at their next address. A control node with a spare first asks after its start whether it was
replaced: until it knows, 503 `{error: "starting"}`. While it runs it asks again every ten seconds.

The page's own Overview, Machines, Services, Activity, Backups and a machine's page
follow `/api/v1/events`: when something changes they take the new state without
loading themselves again. A page on which you ticked, typed or clicked something
keeps it and says "Something changed meanwhile" with a link instead.

**The service directory, for everyone on the network.** A person who does not run the
network still wants to know what is in it for them. `https://status.<machine>.<domain>/api/registry`
gives, without a login, what the status page shows, as data for a program to read:

| Field | What it is |
|---|---|
| `kind`, `version` | `kiwi-registry`, 1 |
| `network`, `domain` | the network's name, its private domain (`home`) |
| `services` | each with `label`, `about`, `url`, `ok`, `uptime`, `onion`, and `android`: the package of its Android app, where there is one |
| `games` | each game server with `name`, `title`, `address`, `state` |
| `linked` | each linked network and what it shares with this one: `network` (its name here), `domain`, `services` with the fields above (`ok` and `uptime` are `null` where this network does not check them), and `ca`: its CA's certificate when your devices may import it (it signs only its own names), else `null`. Empty without linked networks and with `?machine=` |
| `join`, `play`, `status` | the sign-up page, the game page, the status page |
| `control` | the control page's address (`https://control.home/`), empty while it is not known. Only inside the network: `/api/registry/public` and the website do not have the field |
| `ca`, `ca_mark` | the network's CA (`/api/ca`), from which the `.home` names' certificates come, and its fingerprint: the first 32 hex digits of its SHA-256, as a controller invite ends with (8 from an older control node); the status page shows it too |
| `machine` | with `?machine=NAME`: that machine and whether it is reachable |

Every machine with a reverse proxy leads there from `https://<its name>/.well-known/kiwi`
and from its IP address on the LAN (`https://192.168.2.61/.well-known/kiwi`): a program finds
the network from a name typed in, or by asking the addresses of the LAN. Under the
public name (`public_status_hostname`) the service directory holds only what is open to the
Internet. Kiwi's user side reads it.

### Admin login checks

An admin can read `GET /api/controllers/accounts`. It returns `mode` (the current
`password` or `accounts`), `checks` in display order, and `missing` (titles still needed).
Each check has `key`, `title`, `state` and `line`. For example,

```json
{"key":"factor","title":"Second factor","state":"ok","line":"Required for admins"}
```

On a password network the keys are `app`, `account`, `factor`, `store`, `recovery`, `backup`
and `devices`. Refresh while a check is `checking` or `missing`. Either state disables
**Use accounts**. Both `ok` and `warn` allow it. The factor row can include `reset`
(account names for **Reset link**), and the devices row can include `devices`
(names for **Set person…**). Only an admin's own device with a proved `store-open`
login less than ten minutes old counts. An accounts network checks the account for
the return to a password. A closed store gives one missing store row.

Send JSON to `POST /api/controllers/accounts` from the admin's own account session.
Include the session cookie and the `X-Kiwi-CSRF` header with the `csrf` value from GET.
A controller key or a name in `X-Kiwi-Person` alone cannot establish that session.
Responses include the checks and never echo a key or password.

- `{"mode":"check","recovery":"…"}` checks the typed key. It grants no later approval.
- `{"mode":"accounts","recovery":"…"}` requests account login. Send the key again.
- `{"mode":"password","password":"…","again":"…"}` requests password login.
  The two entries must match and have at least twelve characters.

A queued change returns 202 with `job`. Read `GET /api/jobs/{job}` for its `state`
and `stage` (`check`, `save`, `tell`, `done`). The job repeats the checks under the
store lock. A second submission for the same change returns the same job.
Invalid input gives 400, an absent login 401, and insufficient rights or a missing
session check 403.

## For an app's login and lock screens

An app shows what the control page shows, from the same answers. The page's own lock after some minutes does not touch a controller:
an app locks itself.

`GET /api/me`, besides `role`, `may`, `name` and `person`:

| Field | What it says |
|---|---|
| `login` | `{by, name, emergency}`. `by`: `controller`, `account`, `recovery` (an accounts network emergency login) or `password` (a password network login); `name`: the account behind it, else the controller or the page's login; `emergency`: this login is an emergency login |
| `account_login` | `true` when logging in with an account exists |
| `waits` | After a restore, only a controller whose key blocks it from using its person's saved role gets `"waits": "accounts"`. Its `role` is null. An admin can confirm the person, or the controller can wait for the accounts to answer. `"waits": "store"`: the same while the secret store is closed. The accounts are asked once it is open. |
| `password` | `{taken, why}`: whether the network password would log in now. `why`: `daily`, `store-closed`, `accounts-down`, `no-admin`, or empty when it would not. With **Emergency only** an answer counts for up to half a minute |
| `lock_after` | minutes without use after which the page locks (`security.lock_after`); 0: never |
| `opens` | only for a controller while the secret store is closed, or while its person's role is over since the accounts app has not answered for 7 days: whether its own key opens the store there (`POST /api/store/open`). In the second case that makes it an admin's until the accounts answer |
| `csrf` | what this login's forms send along (`csrf`, or the header `X-Kiwi-Csrf`). Only for a login of the page, never for a controller |

With **Emergency only** on, opening the closed store or resetting the password with the recovery key records an
emergency login immediately. Overview and the notification do not wait for a name. `POST /api/recover` records the
controller and its person, if set. Both answers return the entry as `emergency`.

| Request | Answer |
|---|---|
| `{password}` by a controller of a person | 200 `{open: true, emergency: {id, name, known}}`. A `person` sent along does not count |
| `{password, person}` by a controller of nobody, or a shared one | the same. `known: false` means the page does not offer that name at login |
| `{password}` by a controller of nobody, or a shared one | 200 `{open: true, emergency: {id, name: "", known: false, reason: "person-missing"}}`: the store is open, and the audit log says *no name* |
| `POST /api/emergency-logins/{id}/name` with `{person}` | the name afterwards, by the same controller, once: 200 with the list of `GET /api/emergency-logins`. 409 `{error, reason}`: `person-missing` (empty or `no name`) or `login-named` (it has one, or another controller made it) |

When the setting is off or the store is already open, `POST /api/store/open` omits `emergency`.
The `can` field in `GET /api/emergency-logins` lists the answers this controller may send.
`/api/status` has the same list as `emergency_logins`.

## Rotate keys

[Remove a lost controller](controllers.md#a-controller-is-lost-or-stolen) before rotating its keys.
Then open **Recovery plan** and choose **Rotate…**. You can also reach *Rotate keys* from a remaining
controller's **⋮ → Lost or stolen…**. Each step
is a row: what it does, when it was last done, or, while it is under way, which machines still wait (each
can be skipped in its ⋮) with **Continue…**. Controllers itself shows a *Rotate keys* row only while a
rotation is under way.

1. **SSH keys.** Every machine gets a new admin SSH key and a new SSH CA. The old
   SSH key keeps working until the last machine has changed, so a machine that is
   off does not lock you out: power it on and press *Rotate* again. Nothing
   restarts. A machine that is permanently lost: **Skip** on the page, or
   `--skip NAME`. Something outside the network that you gave the network's SSH
   key by hand (a computer, a NAS) is not reached: put the new
   `secrets/admin_ed25519.pub` into its `authorized_keys` yourself.
2. **Service secrets.** The network gets a new seed, and
   every machine is applied: the secrets its containers read at every start
   change (what Nextcloud's containers use among themselves, the admin password of
   the DNS server (Pi-hole) and of the VPN server, Paperless's session key, sftp and
   downloader passwords). Those containers restart; some ask you to log in
   again. A password that an app keeps itself is changed there first
   when its module knows how: the databases of Immich, Paperless, Nextcloud and Firefox
   Sync, and the admin's password in Nextcloud, Immich and Paperless, unless you
   gave that admin a password of your own in the app. The value from before goes only
   when the new one works in the app. The others keep their value
   (`secrets/pins.json`): change the admin passwords of BTCPay, OpenCloud, Portainer and
   Unsloth Studio in the app. So do the keys that encrypt an app's data or the backups.
   Desktops take a new LUKS password, where the network keeps it, while they
   are on; one that is off takes it when it is back, and the page names it until
   then. The LUKS keys of the machines' data disks, the game servers' passwords
   and the onion addresses keep their value
   ([each secret and what happens to it](design/rotate-seed.md)). Desktop enrolment
   codes that are out stop working. Afterwards make
   a network backup, and make install media you have not used yet again.
3. **The network password** on password networks. Give the current password and a new one. The old
   one opens nothing any more.

4. **The CA certificate** (to try out). A new CA beside the old one: every
   machine gets a certificate from it at once, and the machines, desktops and
   controllers trust both with their next update. A device that has only the old
   CA certificate still reaches every machine meanwhile. The control node
   finishes a day after every machine and desktop trusts the new CA and the
   apps that read it at their start have restarted, in their machine's
   maintenance window (the row says when; **Finish now** does it at once). Until then the row names who it
   waits for, and finishing is refused: it would cut them off. **Undo** goes
   back to the old one. **Rotate…** keeps the kind of key; the row's ⋮ offers the
   others (browsers take RSA and ECDSA, not Ed25519).
5. **The WireGuard keys of the masters** (to try out). Per master: **Announce
   new key** (every machine and desktop learns it, nothing changes). The
   control node switches in the master's maintenance window once every machine,
   desktop and phone Kiwi carries with a tunnel to it has the key (a phone counts
   while Kiwi fetched its config within 30 days). Its VPN server loads the new
   key, and machines and desktops follow automatically within a few minutes
   (their tunnel to it is gone for about 3 to 4 minutes). **Switch now** does it
   at once, and names who has not fetched the key yet: they are cut off from the
   VPN until they have it. The step is done once the master runs with the key. If
   it does not confirm that, the job fails: **Switch now** again, or **Use old
   key**. It finishes a day after they all answer through the new key, as the
   CA does. Devices with only a WireGuard app need their new WireGuard config;
   the page names them.
6. **The WireGuard keys of the machines** (to try out). Each machine makes a new
   key; its private half never leaves the machine. Its masters accept the old key
   and the new one until they heard the new one. The machine's VPN client restarts,
   in its maintenance window if it has one; the control node finishes after that.
   A machine that is off waits: **Continue…** when it is on. Make a network backup
   afterwards: one from before names the old keys.

```bash
kiwi-server rotate ~/kiwi/fleet.yaml          # what can be replaced, and when it last was
kiwi-server rotate ~/kiwi/fleet.yaml ssh      # new SSH keys on every machine
kiwi-server rotate ~/kiwi/fleet.yaml seed     # a new seed, every machine applied
kiwi-server rotate ~/kiwi/fleet.yaml ca --key-type ecdsa-p384   # a new CA beside the old one
kiwi-server rotate ~/kiwi/fleet.yaml ca --finish                # only the new one from now on
kiwi-server rotate ~/kiwi/fleet.yaml machine-key                # new WireGuard keys, made on each machine
kiwi-server rotate ~/kiwi/fleet.yaml machine-key papaya         # on this machine only
kiwi-server rotate ~/kiwi/fleet.yaml wireguard sorbet           # announce sorbet's new WireGuard key
kiwi-server rotate ~/kiwi/fleet.yaml wireguard sorbet --switch  # sorbet takes it now, not in its window
kiwi-server rotate ~/kiwi/fleet.yaml wireguard sorbet --switch --anyway   # also while somebody has not fetched it
kiwi-server rotate ~/kiwi/fleet.yaml ring lime-tang             # new Tang keys of a Tang server, every disk bound anew
kiwi-server rotate ~/kiwi/fleet.yaml tang quince                # a new Tang key for quince alone (its disk was copied)
kiwi-server rotate ~/kiwi/fleet.yaml tang laptop                # the same for a PC or laptop: Kiwi Agent binds its disk to it
```

A stolen machine: remove it. Its own keys are gone from every Tang server then, and a new machine of its name gets
keys of its own.

How the CA and the masters' WireGuard keys are rotated: [design/rotate-ca-vpn.md](design/rotate-ca-vpn.md);
the machines' own: [design/rotate-machine-keys.md](design/rotate-machine-keys.md).
Not built yet: new LUKS keys for the data disks, the passwords
of the machines' backups and the key of the copy at another place (a lost
controller or a stolen backup server can still read those backups). An SSH key
of your own in `admin.ssh_keys` is yours to rotate
([design/controllers.md](design/controllers.md)).

## Without a control node: a synced folder

Two controllers can share a network through a folder that Nextcloud, Syncthing
or the like keeps the same on both. The network lies there encrypted: whoever
runs the syncing can delete it or put back an older version, not read it. When you
remove a controller, take away its access to the folder too, where the folder is shared
(in Nextcloud, for example).

1. On the controller that has the network, in Kiwi Server: **Controllers → Network data → Kept on → Change… → Synced folder…** (`kiwi-server control push <fleet> --dir FOLDER`).
2. On the other computer: menu, **Join as controller…**, name the folder. It asks to join, and shows
   its key's fingerprint (`kiwi-server control join <fleet> --dir FOLDER`).
3. The first controller shows the request the next time it syncs, with the fingerprint. When both are the same: **Accept**, else
   **Deny** (`kiwi-server control requests|accept|deny <fleet> [name]`).
4. On the other computer, **Join as controller…** again: the network opens.

From then on both sync with that folder automatically, as with a control
node. A folder caught in the middle of syncing is refused, not half taken.

Each save is signed with the keys in the secret store, and a controller takes only what is signed. There is a new key
whenever somebody is removed. When another controller saved before it knew of a removal, the sync asks which side
counts: `--keep there` (or `pull --force`) merges what it saved, `--keep here` puts this controller's data there, and the other
one brings its changes with its next sync ([how it works](design/signed-folder.md)). Whom that controller accepted meanwhile is
left out. A controller that was off while somebody was removed is asked, by name, about what it had taken from the folder until then and the
others do not have: `--keep there` leaves it out. Another recovery key or network password needs a yes on each controller. A sync names everyone it lets in or takes
out. A controller that is out and should not be asks again with the key it has: step 2, in the copy it has.

A folder that nobody of the network signed is refused: sync the controller that saved it last, or put this controller's data
there with `kiwi-server control push <fleet> --force`. The same helps with a folder that never becomes complete, because
two controllers saved at the same moment. A new computer that has only the recovery key
fetches the network from the folder with `kiwi-server control pull <fleet> --dir FOLDER --identity FILE`.

## Staying in sync

Kiwi Server does it automatically: it fetches when a network is opened and sends after
a save. When two sides changed different things since they last agreed (you
added a device here, the control node learned an SSH host key there), the changes
are merged into one version automatically. Only when both changed the same thing, the
fleet file say, Kiwi Server asks which one counts.

Before you say which, Kiwi Server shows what differs (*Compare network data*), and
`kiwi-server control diff ~/kiwi/fleet.yaml` prints the same. A row opens:

- the fleet file: its lines, with every secret value hidden;
- the known host keys: which machines each side has more (the keys are public);
- any other secret file: how big it is on each side and, where it is a list of names with
  values, which names were added, removed or have another value. Never a value.

By hand:

```bash
kiwi-server control pull ~/kiwi/fleet.yaml    # before working here
kiwi-server control push ~/kiwi/fleet.yaml    # after changing the fleet here
```

Both merge the same way, also over `--ssh`: the fleet file key by key, the known hosts line by
line, the secret store's JSON maps (MACs, pins) key by key with the later entry winning, a
login token by its time, the secret store's list of keys name by name: who joined on either
side is in, who was removed on either side is out, unless they have a new key since: then the sync
names them. When both sides gave one name another key (two
new network passwords, say), or a setting two values, they name the file and stop; then
`push --keep here` takes this controller's value, `--keep there` the other's, and every other
change of both sides is kept either way (in Kiwi Server under **Controllers → Network data → Sync → ⋮ → Compare…**).
The control node refuses network data with another network password, recovery key or emergency key than its own.
`push --take-keys` puts the control node's keys in place of this controller's, sends its other changes, and still asks what
both sides changed (in Kiwi Server **Take its keys** after a refused sync).
A file that is no list of settings, and a network file with comments between its lines, is taken
whole from the side that counts; what that leaves out of the network file is named. `push --force`
can overwrite unmerged changes on the other side. `pull --force` can overwrite this controller's changes.
A forced pull from a folder saved by a controller unaware of a removal here still merges the changes.

A copy that never synced with this control node or folder (one restored from a network backup,
for example) does not know what was removed since. Its first `push` or `pull` keeps everything
of both sides and names what only one of them had: machines, devices, linked networks and
controllers by name, secret files by number. Remove again what was removed before.

The same happens when the other side is older than this controller's last sync (a control node
restored from a network backup, a folder put back to an older copy), and when the last sync was
cut off half-way.

The node takes a push while its secret store is open. A push never changes the network password: *Controllers* on the control page
does, or, when it is forgotten, [the recovery key](#the-password-is-forgotten).

What the network remembers about its machines is kept by the control node alone: when
each machine was applied and with what, what a machine holds back, which is powered off
on purpose, where network backups went (`.kiwi-state.json` in the fleet file's folder).
A controller reads the control node's with every sync and sends what it did itself (an apply
from this controller, `power off`) with the next one. So Kiwi Server shows a machine as
*Not applied yet* only when it really is behind, whoever applied it last. Only one
sync of a fleet folder runs at a time; a second one waits for it.

## Disable an account

In Accounts, at the person: ⋮, **Disable…**; **Enable** undoes it. `kiwi-server accounts NETWORK
disable NAME` does the same. Delete, SCIM and an offboarding end the access in the same way. No
step here deletes data.

An app keeps sessions, API keys and SSH keys of its own. Kiwi ends them in each app, by the
account's id:

| App | What ends | After Enable |
|---|---|---|
| Nextcloud | Sessions, app passwords, public links. What they shared stops for colleagues too | Files and shares are back; sync clients sign in again |
| Forgejo | Login, sessions, API keys, Git over HTTPS and SSH | The login, SSH keys and open sessions work again; API keys are made anew |
| Immich | Sessions, API keys, public links | They sign in again; their links open as they were |
| Paperless | Sessions, the API key, share links | They sign in again; their links open as they were |
| Vaultwarden | Every login and device. Needs a plain `vault.admin_token` | They sign in again |
| Control page, game page | Open logins | They sign in again |

What a person shared in Nextcloud stops for colleagues the moment the account is disabled. Hand it over
first: the person can do it in Nextcloud, under *Settings → Sharing*, *Transfer ownership*. For an account that is
disabled already, these commands on the Nextcloud machine move the files and a calendar to another person. `USER` is an ID in
Nextcloud, not the name of the account: the first command lists each ID with its person. `CALENDAR` is the calendar's name in
its address: `php occ dav:list-calendars USER` lists them.

```bash
sudo podman exec --user www-data nextcloud-aio-nextcloud php occ user:list
sudo podman exec --user www-data nextcloud-aio-nextcloud php occ files:transfer-ownership USER OTHER-USER
sudo podman exec --user www-data nextcloud-aio-nextcloud php occ dav:move-calendar CALENDAR USER OTHER-USER
```

When the other person has a calendar of that name already, `--force` moves it under a new name.

Whoever is taken out of the game page's group loses an open login there too, and keeps the one at
the control page.

Without a plain `vault.admin_token` (not set, or an `argon2` hash), the master password still logs
in to Vaultwarden although the account is disabled. Disable the user on Vaultwarden's admin page.

Accounts shows what is left under **App access**:

- *waiting*: the app has not been told yet, because its machine or the app does not answer, or its
  script is not there: apply the machine. The control node tries again when the app is back, about a minute
  after its start, and every five minutes.
  The accounts app itself stands there when it could not be asked who is disabled or deleted.
- *still open*: an app where a person has to end the access, or a user of an app that another
  account signs in as too. Also the share links of a user who was not active in Paperless before.
- *check*: the account is active again, but nobody enabled it. A restored older copy of the
  accounts app looks like that. The apps stay closed until somebody presses **Enable**.

Whoever is taken out of `admins` loses the admin rights in Nextcloud, Forgejo, Immich and Paperless at once,
in open sessions too. When the accounts app does not answer, or has no accounts, nobody's access
is changed. The control node looks at the accounts every hour, for accounts disabled or taken out
of `admins` in Kanidm itself. An account deleted in Kanidm itself is only missing there: the apps
keep its access. Delete it in Accounts instead. After the restore of an app from an older backup run
`kiwi-server accounts NETWORK access`: a person ended since then has access there for up to a day
otherwise.

`kiwi-server accounts NETWORK access` looks now and prints what is left. Without a control node,
an app that has not been told yet, or was last asked a day ago, is asked again by the next `status`
or `apply` that reaches its machine, at most every five minutes. Kiwi Server asks for the status
while it is open.

## Offboard a person

For somebody who managed the network and leaves. In Accounts, at the person: ⋮,
**Offboard…** (Kiwi Server has the same page). It lists what ends, what is rotated and
what is left to do by hand; nothing happens before the button at its end.

Somebody without an account is the name at their devices and controllers: open **Person…** there and choose **Offboard…**. The page is the
same without the account's lines. *Users in the apps* lists the apps where they may have a user, each with its address. While it is under way, *Controllers* has its row.

1. **Access** ends at once: the account's logins at the control page end and it cannot log
   in there again, and the control node refuses its controllers from that moment, also
   while a job runs and also at a shared controller where the person is still logged in.
   The controller invites the person made are void, and the VPN devices of their
   controllers are taken off the masters' VPN servers, which do not load their keys again.
   **Skip** at a VPN device puts it back: it stays on the VPN. Then the account is disabled, in
   the apps too ([Disable an account](#disable-an-account)), and no longer an admin, and the controllers and their VPN devices are removed from the
   network's data. That removal waits for the job that runs; until then the row says
   *waiting*. A controller or a device counts as theirs when its *Person…* says so.
   The page lists the controllers without a person, and the ones the audit log names the
   person at that are somebody else's now, so that you can set whose they are first. It
   also says when the person is the last admin while the network password is for
   emergencies only: then no login at the control page is left. The person's files stay:
   see [Erase a person everywhere](#erase-a-person-everywhere).
2. **Who takes over?** gives what they own in the apps to somebody else, before their access there ends:
   see [below](#who-takes-over).
3. **Rotate** renews what they could know, as jobs of the control node, one after the
   other. A restart of the control node does not stop them. What is switched on beforehand:
   - They had a controller, worked at a shared one, or downloaded a network backup:
     everything. That is the SSH keys, the service secrets, the Tang keys, the LUKS
     passwords, the CA certificate and the masters' WireGuard keys.
   - They had only a login at the control page: what the audit log says was shown to them,
     such as the LUKS password of one machine. For the login of a service it is *Service secrets*.

   *Not known yet* means that a controller has no person: say whose it is first, then this page
   knows what they held.

   A rotation counts when it is finished and the control node had not seen it in any
   form when the offboarding began. One that was under way then is finished first, and
   then done again: its keys were made while the person could still read them. What the
   network's data says about earlier rotations is not believed, because the person could
   write it. The same holds for a machine's new LUKS password that was waiting from an
   earlier run. The CA certificate and a master's
   WireGuard key take a day or longer, because every machine has to take the new one
   first. Their rows say *under way* until then, with **Rotate keys** for who they wait
   for.

   A desktop's disk takes its new LUKS password when its agent reports the next time, so
   *LUKS passwords* is *under way* until every desktop reported that its disk has the new
   one. Until then the old one still opens that disk. A desktop that does not report for
   7 days makes the step fail, with its name; **Retry** waits for it again.

   A desktop's LUKS password is made from the network's seed. For somebody who held the
   network's data, *Service secrets* (a new seed) therefore goes with *LUKS passwords*
   whenever a desktop is among them: it is switched on with them, cannot be switched off
   while they are on, and is rotated first. The command line and the API do the same and
   say so in their answer.

   Some service secrets live in an app's database and are changed there. Where that did not work,
   because the app did not run, *Service secrets* fails and names the machine and the app. **Retry**
   changes only these, without another new seed (`kiwi-server rotate <fleet> seed --again`).
   *Rotate keys* lists them too, under **Old secrets**. A machine that was skipped still has all of
   its secrets from before: the step is *under way* until each machine has reported with its new
   key. After an hour it fails with the names, and **Retry** applies those machines.
4. **By hand** lists what the control node cannot change: SSH keys added to the settings,
   the network password, the apps' own admin logins, VPN devices the person added (with
   **Remove…**), the VPN devices without a person, one of which may be theirs, their desktops, the machines' own WireGuard
   keys and the login of an offsite copy for who held the network's data, desktops they added, install media and a rescue password they fetched, a login that was shown
   to them, the hosting provider's API token, and shared controllers, which keep their
   data. **Done** ticks one off. No rotation changes these either:
   - API keys that somebody made in Forgejo, Immich or Paperless while logged in as the app's shared admin.
     They keep working. Log in as that admin and delete the ones nobody knows.
   - An admin password that somebody set in the app itself. A rotation that finds one adds a line for it.
   - Users that were made in an app itself, apart from the accounts. *Users in the apps* names those apps.

While it is under way, Accounts has a row for it with how much is done. A rotation that
failed, or whose job you stopped, has **Retry** and **Job**. The audit log records the
beginning, each step and the end, and names the person who began it for every step.
Nobody offboards themselves, and nobody changes a line of their own offboarding.

`kiwi-server control offboard <fleet> NAME` lists the same; `--yes` starts it, with
`--only ssh,luks` for some of the rotations, `--over cloud@papaya=anna,git@papaya=nobody` for who takes over and `--last` when it is the last
admin.

### Who takes over?

The control node asks Nextcloud, Forgejo, Paperless and Immich what the person has there. Choose somebody for each app. Only people who
have logged in to that app before can be chosen.

| App | What goes over | What stays |
|---|---|---|
| Nextcloud | All files, in a folder *Transferred from …*, with their shares and public links; calendars with their shares; address books as a copy | App settings, chats, what others shared with the person |
| Forgejo | All repositories. Their old address leads to the new one, and a repository whose name is taken gets the person's name after its own. An organisation that would have no owner left gets the new one | Issues and comments keep their author |
| Paperless | Documents with their share links, tags, correspondents, types and storage paths | Saved views, mail accounts. A tag of a name the new owner has too |
| Immich, Vaultwarden | Nothing: these apps have no such way | A line under *Who takes over?* leads there |

1. The person's access ends first, in every app: the user is disabled, and sessions, app passwords, API tokens and SSH keys stop working.
2. Then the hand-overs run one after the other, before any rotation. Public links and share links of these things do not open until then.
3. After each one the control node looks at what the new owner has: every file, calendar, repository and document that was on the list
   before has to be there.

If an app has not ended the access, nothing is handed over there, and the row says why. If a hand-over fails, **Retry** goes on with what is
left. Nothing is deleted. After a restart the control node goes on with the open steps. An app that does not answer when you begin has a row
of its own: choose **Retry** once it runs, then who takes over there. The same goes for an app that you did not name with `--over`: its
row stays until you choose somebody or *Nobody*.

*Nobody* leaves everything with the disabled user. Colleagues then lose what that person shared with them. You can hand it over later:
choose **Offboard…** again.

In a network without accounts the page goes by the name: the app's user who is called like the person. *Not theirs* leaves that user alone.
With every other choice the user is disabled first. The app's own admin, which the admins share, is never taken for a person.

For one app alone, without offboarding anybody:

```bash
kiwi-server accounts ~/kiwi/fleet.yaml handover carla                       # what is theirs, and who could take over
kiwi-server accounts ~/kiwi/fleet.yaml handover carla cloud@papaya anna     # done
```

An account that is enabled stays so: this command only moves the things. Two hand-overs in one app wait for each other. When somebody else
has the things already, the command names them and changes nothing.

When two accounts had the name one after the other, the command moves nothing and lists both with their IDs. Write `carla/ID` for the one
you mean. An offboarding always moves the things of the account it began with.

### What stays open

An app may keep somebody logged in until its own session ends. Remove their sessions in
the app if it has to be at once.

Changing the network password on the control page (**Rotate keys → Network password → Change password**) ends every login that
was made with the old one. Whoever changed it gets a new login with the answer.

## A spare control node

A second machine can keep the control node's data ready. It takes a node with containers, best one at another site. Choose it on the
control page or in Kiwi Server under *Controllers*, *Spare control node*, or with

```bash
kiwi-server control spare ~/kiwi/fleet.yaml quince    # quince is the spare; off: none
kiwi-server control spare ~/kiwi/fleet.yaml           # which machine, and how old its data is
```

Then the app *Spare control node* (`control-spare`) runs there. A network has one at most.

- **What it gets:** the secret store, the network file and the linked networks as they lie encrypted on the control node, a few
  seconds after a change. While a job runs it gets them as they were when the job began, and what the job changed once it ended. What
  else it knows (who did what, who is being offboarded, what waits, which phones know a new WireGuard key, the pause of a restored
  network) goes too, also during a job; the audit log alone every ten minutes. Each
  minute the control node confirms that the spare has the newest.
- **Whole or not at all:** the control node sends only what the network password opens. The spare checks each file's
  SHA-256 and keeps the data from before until the new data is whole. The last two are kept.
- **It waits:** it has no key and reads none of the data, starts no job, checks no machine and sends no notification.
- **Its page,** `control-spare.<domain>`, shows whose spare it is, when it last heard from the control node, and whether its data
  is damaged. *Controllers* shows the same, and why when it does not get the data.
- **The control node's release:** *Update network* brings a new kiwi-server release to the control node first, then to the spare. In
  between, a spare that cannot read what the newer release wrote (`control/data-shape`) does not take over: it names the release,
  and the control node goes on. While the spare runs an older release, *Controllers* and the spare's page show both, and **Apply**
  brings the control node's to it.
- **Before a rotation:** new SSH keys, a new seed, a new LUKS password, a new CA or WireGuard key are with the spare before a machine
  has only those, also when another controller runs `kiwi-server rotate`: it goes on once the control node says that the spare has
  them, two minutes later at most. When the spare does not answer the command says so and goes on; do not take over with that
  spare until *Controllers* shows that it has the newest data.

### Take over

When the control node is off or broken, open `https://control-spare.<domain>` on the VPN, enter the network password (the
recovery key where admins have accounts) and press **Take over**. Kiwi Server offers the same under *Controllers* while the control node does not answer. On the command line:

```bash
kiwi-server control take-over ~/kiwi/fleet.yaml            # asks for the network password or the recovery key
kiwi-server control take-over ~/kiwi/fleet.yaml --force    # without the newest changes, when it does not hand over
```

It takes the network password also where that is set to emergencies only, not a login with an account. Where admins have accounts,
the command and Kiwi Server take over with the key of an admin's own computer. Only another computer needs the recovery key.

1. If the control node still answers, it hands over its newest data and becomes the spare. This is also the way to change the
   control node on purpose. While a job runs there it does not hand over: wait, or go on without its newest changes.
2. The spare becomes the control node. Its page answers at the same address, `control-spare.<domain>`, a minute later.
3. The two names change places: `control.<domain>` leads to the new control node, `control-spare.<domain>` to the machine before. The
   masters take that over with their agents' next report once automatic jobs start on the new control node, within about two minutes.
   Machines and Kiwi Server find it without the name.
4. **Apply** what the page then still shows as changed. A master whose DNS server does not get its names from the control node
   yet leads there only after that.

If the old control node did not answer, automatic jobs (certificates, backups, repairs, updates) start six minutes later, when every master
answers: it may still run somewhere. *Other is off…* under *Controllers* skips the wait, or `kiwi-server control spare NETWORK --gone`. Only say so
when you know that the machine is off.

**When the old one comes back** it learns that it was replaced and runs as the spare. If it had changes that never reached the
spare, *Controllers* shows their date and

```bash
kiwi-server control diff ~/kiwi/fleet.yaml --unsent
```

lists them. They are not merged: make those you still need again.

**If the spare loses its power while it takes over,** one of the two goes on: before the deciding step the old control node,
as soon as the spare answers again and takes over no more, 15 minutes later at the latest; after it the spare, as soon as it
runs again. While it waits, the old control node asks the spare every 10 s at the spare's own addresses. Look at *Controllers* before you change anything:
if the spare stays off for longer than 15 minutes, the old one works on, and what you change there counts as never sent once the
spare is back.

The history of status checks, finished jobs, install media and exported personal data stay on the old machine. A disk that is unlocked by a Tang server on the old
control node waits for its LUKS password until that machine is back, unless it has a second Tang server.

### Who has the data

Whoever has the spare's disk can try passwords against the encrypted secret store, as with the control node's disk. Encrypt
that disk, and use a long network password.

## Erase a person everywhere

*Delete* in the Accounts area takes the account only. The person's files in
Nextcloud, documents in Paperless, photos in Immich and repositories in Forgejo
stay. *Erase everywhere…* at a network account lets you select app data too. It is for a person who
asks to be erased (GDPR Art. 17).

1. The page asks each app on each machine what it keeps of the account, and lists
   it. Nextcloud, Paperless, Immich and Forgejo know people by the id of their
   account, which never changes. What has only the name or the address is listed
   too, but never ticked:

   | App | What it looks for | What erasing does |
   |---|---|---|
   | Accounts | the account | deletes it last, with the exceptions below |
   | Sign-up page | the person's request, with the words they gave | deletes the request |
   | Nextcloud | the user, with how much it stores | deletes the user with their files, calendars and contacts |
   | Paperless | the user, with how many documents they own | deletes their documents, out of the trash too, and the user |
   | Immich | the user, with how many photos and videos | marks the user deleted; Immich's nightly run removes it with the photos |
   | Forgejo | the user, and the organisations they own alone | deletes the user with their repositories, and those organisations with theirs |
   | XMPP | an address of that name, one row for each XMPP name | deletes the address with its contacts and stored messages |
   | XMPP's sign-up page | a request of that name | deletes the request |
   | Vaultwarden | not asked: *by hand* | its admin page lists and deletes users |
   | OpenCloud, Firefox Sync, 2FAuth, PrivateBin, the Nostr relay, BTCPay | not asked: *by hand* | a person looks in the app itself |

2. What has the id of this account is ticked. For a name without an account it is
   the deleted account that had it, if there was only one. These kinds are not ticked:
   - **kept: retention duty**: Paperless always, and Nextcloud when its company
     settings are on. A legal duty to keep documents, tax law for example, comes
     before erasing (GDPR Art. 17(3)(b)). Tick it to erase them anyway.
   - **kept: earlier account**: a deleted account had the name. Tick only its rows to
     erase what it left and keep the account of today.
   - **kept: another account**: the user belongs to somebody else's account and has only
     the name or the address, for example a colleague who was renamed.
   - **kept: name used before**: a request at the sign-up page, when several accounts had
     the name. A request has no id.
   - **kept: denied**: a request at the sign-up page that was denied. A request that still
     waits is not erased here: accept or deny it on the Accounts page.
   - **kept: its own user**: an XMPP address or request, or a user that an app made
     itself. It has the same name, but no id of an account, so whose it is, is not known.
     Tick it if it is them. The app's name in such a row ends with "owner not known",
     also where a duty to keep comes first.
   - **kept: owns organisations**: a Forgejo user who is the only owner of
     organisations. Erasing the user deletes those organisations with all their
     repositories. The row names them. Hand them over to someone else in Forgejo
     first, or tick it to delete them too. When the organisations change after
     the list, the tick no longer counts and the user is kept.
3. Below the list the page says what goes, that it cannot be undone, and how long
   the backups keep it: the longest of the backup servers' days, weeks, months and
   years to keep (six months by default), and 30 days longer at an offsite place.
   Old backups go when [`kiwi-server prune`](backups-reference.md#pruning) runs. Where
   *Prune backups* is off, the page says that there is no end.
4. *Erase* runs a job. Each ticked app deletes what it keeps, then the account
   goes. When an app fails or does not answer, the account stays and the job says
   where. Erase again when that app answers. An XMPP app that does not
   answer does not hold the account back, because its addresses are its own.

The audit log keeps one line: who erased, the account's name, and which apps erased,
kept or failed. Nothing more of the person.

For an account deleted earlier, choose **Accounts → ⋮ → Erase deleted user…**
and enter its name to find the remaining data. From a terminal:

```bash
kiwi-server accounts ~/kiwi/fleet.yaml where alice
kiwi-server accounts ~/kiwi/fleet.yaml erase alice --yes
```

`--only cloud@papaya,paperless@papaya` names the apps to erase, as `where` lists
them; without it, the ticked ones. `cloud@papaya` is what has the id of this account there. Every
other row has a key of its own, for example `cloud:1a2b3c4d@papaya` for an earlier account. The
account is erased too, unless you name only what belongs to other accounts, or only a user of
the app's own (`cloud:own-1a2b3c4d@papaya`). The accounts keep the
name and the id of a deleted account noted, so that its data is found. The note goes when
Nextcloud, Paperless, Immich and Forgejo keep nothing under the name, and every app has ended the
account's logins.

Status: to try out. The Immich part ran against a real Immich 4 (a test machine,
22 December 2026): the person's albums and logins went at once, their photos with Immich's
nightly cleanup. The tests run the other parts against stand-ins. Known gaps:

- Kanidm keeps a deleted account in its recycle bin for a while before it is
  deleted permanently.
- What the person shared with others in Nextcloud is gone with them; what others
  shared with them stays with the others.
- *Download their data* (GDPR Art. 15 and 20) takes only part of it so far
  (see below). For the passwords app, their chat history and their
  issues and comments in Forgejo, each app's own download is the way for now.

## Download a person's data

A person may ask for the data the network keeps about them. On the control page,
go to *Accounts* and choose **Download their data** beside their network account.
Copy the password before you choose **Open job**. When the job ends, choose
**Download zip**. Only the admin who started the job can take the file, once.
If an app did not answer, the job reports a failure. A zip may still be there.
Check its README for what is missing.

An admin using a controller can post `{"action":"export","at":"alice"}` to
`/api/jobs`. The answer gives `job` and `password`. Only this answer gives the
password. When the zip is ready, `GET /api/jobs/{job}` gives its address in
`file.download`. For both `export` and `erase`, `at` is the account name and
`module` lists the chosen apps, for example `accounts@lychee,cloud@papaya`.
Leave out `hosts`. **Erase can delete the account** even when no app is chosen.

From a terminal, run

```bash
kiwi-server accounts ~/kiwi/fleet.yaml export alice --out export.zip
```

This writes one zip file, encrypted with AES-256, and prints its password once.
Type all four groups of five characters, including the dots. For older exports,
keep the dashes between the five groups of four characters.
The password is not kept anywhere, so hand it to the person apart from the file.
It opens in 7-Zip, WinRAR, Keka and The Unarchiver, but not in the tools built
into Windows and macOS. Inside is one folder, `kiwi-export-<date>`, with a folder
for each app (`accounts`, `signup`, `cloud`, `immich`, `paperless`, `git`, `xmpp`, `audit`) and a `README.txt`. The README says
whose data it is, which machine each folder came from, and what is not in the file
and why. A zip encrypts the content of its files, not their names. So the names
contain neither the account's name nor a machine's name: anyone without the
password sees only the app folders and the date.

It takes only what has the id of their account. What has only the name or the address stays out, and
the README says so. A request at the sign-up page and the lines of the audit log have no id: when an
earlier account had the name, the request stays out and the audit log starts after that account. A
request that still waits stays out too, and with `accounts.self_rename` on the whole audit log does,
because people may have given each other's names up. An
XMPP address is taken only when you choose it, with `--only xmpp@papaya`.

The export can include the account and its groups, the sign-up request, data from the apps below
and, on the control node, audit log entries that name the person. From Nextcloud come their details, each calendar as one
`.ics` file, each address book as one `.vcf` file, and their files with older
versions and the trash as one `files.tar`. From Immich come their details, a
record of each photo and video with its EXIF data (`assets.jsonl`), their albums,
people, faces, tags, shared links and partners, and the originals with their
sidecar files as one `photos.tar`. Immich's previews and thumbnails are not in
it; they are made again from the originals. From Paperless come their details, a
record of each document with its tags, notes, custom fields and text
(`documents.jsonl`), and the documents as they came and as archived as one
`documents.tar`. From Forgejo come their details and their repositories with their
wikis, and those of the organisations they own alone, as `repositories.tar`; their
issues and comments in other people's repositories are not in it. From XMPP come,
for each of their addresses, their contacts, their vCard, their rooms, when they
were last seen and how many messages wait for them; their chat history is not in
it, as ejabberd cannot hand out one person's. These tars are inside the encrypted
file, so the names of their files are encrypted too. Before it takes the files,
it checks that the disk where the file goes has room for them. On the control
node the file goes into `control/exports/`. The passwords app's data is not in it:
it is encrypted end to end, so only the person can export it (in the app: *Tools*,
*Export vault*). The README says so, and that its admin page shows their user. The audit log
notes who made the file and for which account, never its content.

Status: to try out. The tests run it against stand-ins of the apps. The Nextcloud,
Immich, Paperless, Forgejo and XMPP parts ran once each against a real Nextcloud
(AIO), Immich (v3 and v4), Paperless (3.6), Forgejo (17) and ejabberd (26.09) on a test
network.

## What the control node did

The page's *Activity* lists the newest jobs and who did what: the audit log. A controller sees the
same list in Kiwi Server (the *Activity* area) or in a terminal:

```bash
kiwi-server control activity ~/kiwi/fleet.yaml
```

It holds names and times, no output and no secret. A login also notes the address it came
from. `privacy: { audit_days: N }` drops the lines older than N days
([How long logs are kept](security-reference.md#how-long-logs-are-kept)); without it they are kept indefinitely.

`kiwi-server control watch ~/kiwi/fleet.yaml` prints a line whenever something
there changes (a status check, a job, the audit log): `change` and its mark. Before a
machine goes down on purpose it prints `down` and, as JSON, what `/api/v1/events` sends:
the machines, and in `say` the control node's own restart in words. It ends with the
stream. Kiwi Server follows it: it refreshes at once instead of once a minute.

## When the control page's name changes

A new `control_hostname` reaches each machine with its apply, and the control node is often applied last: until then its
web server does not serve the new name. The machine agent (version 9 and later) keeps the address that took its last report.
It asks at the new one first, every minute, and reports to the one before while the new one does not take a report. The CA and
the signatures are checked the same way at both. An apply says when the address changes. A machine that still reports to the
address before after 15 minutes says so on its page and in the audit log.

A desktop does the same (desktop agent version 49 and later). Its profile, which the control node signs, names the control
page's address. The desktop asks at a new one first and keeps the one before until the new one took a report.

A desktop can be off for months while the name changes. The control node therefore goes on serving its former names, with DNS
records, certificate and access rules, until every desktop has reported at another one, and every controller (Kiwi Server, a phone
with Kiwi) that logged in there has logged in at another one. A controller without a login on record counts as one that
still uses it. The former name goes with the next
apply of the whole network after that. *Controllers*, *Former address* names who still uses it, and *End* stops
serving it; the control node's next apply does that. A desktop that still used it then needs a new enrolment code, a controller
joins again. While somebody uses a former name, no machine and no app can take it.

Only names in the network's domain are kept. After a change of the domain itself the name before is not served any more: the
apply names the desktops, and one that was off until then needs a new enrolment code.

```bash
kiwi-server control former ~/kiwi/fleet.yaml                                  # the former names, and who uses them
kiwi-server control former ~/kiwi/fleet.yaml --remove control.old.example     # ends one; asks when somebody still uses it (--yes: no question)
```

A computer with Kiwi Server takes the new address without a person: the control node says it at each login, and the controller goes there
once the control page answers there with a certificate of the network's CA. Until then it stays with the one before, and asks at
the new one when that is silent, so a change of the domain reaches each controller that synced between the change and the apply
of the control node. One that was off for all of that time joins again. Kiwi on a phone does the same,
also while it is closed. When the address it has is gone, it looks for the page at `control.` and `control-spare.` of each domain above
the name it had, never directly under a public ending (Kiwi 0.1.769 and newer; older versions follow a new address at a login only).

## Jobs for the machine agent

The machine agent of every machine reports to the control node once a minute. The control
node can ask it to start, stop or restart a container, update container images
(`kiwi-stack update`), restart containers waiting for the maintenance window
(`held`, **Restart now**), retry failed changes (`again`) or apply them with
[an answer](#when-an-apply-asks-a-question) (`answer`).
The job is signed with the machine's own signing key, which only the machine and the control
node have; the machine agent runs a job once, refuses one older than fifteen minutes, and says
what came of it with its next report. So a machine is told without a login, also where no SSH
reaches it.

```bash
kiwi-server control order ~/kiwi/fleet.yaml quince restart kn-vault
kiwi-server control order ~/kiwi/fleet.yaml quince update
kiwi-server control order ~/kiwi/fleet.yaml quince held       # restart now what waits for its window
kiwi-server control order ~/kiwi/fleet.yaml quince again      # try a failed change again
kiwi-server control order ~/kiwi/fleet.yaml quince answer without-backup:immich
kiwi-server control orders ~/kiwi/fleet.yaml
```

`order` waits for the answer (up to three minutes); every such job and its answer is in the
audit log (*Activity*).

## When an apply asks a question

Two things need a person's decision. The machine's row on *Overview*, its page and the page of the
job show the question with a button, on the control page and in Kiwi Server:

| What happened | Button | Command |
| --- | --- | --- |
| The backup before the new version of an app failed. The app stays on its version. | **Update without backup…** | `kiwi-server apply NETWORK MACHINE --without-backup APP` |
| The container runtime changes, and Docker and Podman both have data of an app. The apply stops before it changes the stack. | **Choose data…** | `kiwi-server apply NETWORK MACHINE --data-from APP:docker` (or `:podman`) |

**Choose data…** shows the size of each side's data and when it was last written, the runtime
in use first. The data you do not choose is kept. With several apps you choose for each of them.

An answer counts for one apply of that one machine. The network's data does not keep it, *Retry*
does not repeat it, and other machines of the same apply run without it. When the next apply stops
for the same reason, the question is there again. If an apply with an answer stops at the other
question, its button gives both answers.

It takes an admin. *Activity* shows who answered and what. If the machine agent's own
apply asked, the answer goes to it as a signed job, and it applies the same bundle again.

## One admin: applies run on the control node

A controller lets the control node apply the machines: Kiwi Server does so
automatically (*Preferences*, *General*, *Applying*), and in a terminal:

```bash
kiwi-server control run ~/kiwi/fleet.yaml apply papaya lychee
```

This controller's network data goes to the control node first, the job runs there with the
node's own access to the machines, its log comes here as it is written, and what the job
changed comes back. Without a control node, or for a first apply over SSH, the
controller applies itself as before.

### The control node's own release

The control page comes with kiwi-server, as a container image. Its unit on the control node
always names the image of one exact release, for example
`ghcr.io/derlocke-ng/kiwi-server-control:2.415.0`. An apply from a controller brings the control
page of that controller's kiwi-server. From the page, **Update network** also updates the page
itself: when the control node updates its own machine, it asks which release is the newest and
names that one (its own machine comes last, and the page is away for a moment). When no newer
release is out, its unit stays as it is and the page is not restarted. `/healthz` on the control
page says which release it runs.

The control node asks the registry that holds its image (`ghcr.io`) which releases there are,
and GitHub when the registry gives no answer. It only takes a release of its own major version:
with 3.0.0 out, a control node on 2.x stays on 2.x, and Overview says that the new major release is
out. When nobody answers the question twice in a row, Overview says *Newest release unknown* and
since when; the control node stays on its release until someone answers again.

When the page does not answer within five minutes after its restart onto another image, the
control node's machine starts the image it ran before again, for the control page and the public
page, and their units name that image again. What the page ran is noted on the machine's disk
before the update, so a machine that lost power in between finishes this after its next start.
The Audit log says that it happened once a page answers again. It says so too when nothing could go
back, because the image before is gone from the machine.

One case is left as it is: a release can change what the control node keeps in its folder so
that the release before cannot read it. The folder carries a number for that (`control/data-shape`),
which such a release raises, with its own version beside it. The control node's own update never
goes back to a release that reads less than this number: the page stays on the newer release, and the
Audit log says why. The same release built anew reads the same folder, so the weekly build always goes
back. An apply from a controller whose kiwi-server reads less than this number is refused before it
changes anything, and it names the release you need. If you set an image of your own for the control
app (its setting `image`, with a tag that is no release version), nothing checks what it reads.

When a newer kiwi-server release is out, **Update network** first updates the control node
alone, because the network's update runs with the control node's own kiwi-server: a fix to the
update itself then helps the same update. The audit log shows *Updating the control node
first*; the page is away for a moment, and the control node that comes back on the newer
release starts the network's update automatically, in the name of whoever pressed the button. If
the control node does not restart (the newer release did not arrive), the network's update
starts twenty minutes after the control node's own update job ended, on the release it has. The
control node asks for the newest release as above; when neither answers, the update runs as before.

### Many machines

- **Jobs on different machines run side by side.** Two applies, status checks, previews or
  restarts that name different machines do not wait for each other. A job on the same machine
  waits for the one before it. A job that changes more than its machines (*Update network*, a
  removal, a rotation, a restore, a network backup) runs alone, and so does an apply
  to the machine the control page runs on, because it restarts the page.
- **Jobs that wait are in a queue.** They start in the order asked. A job you start goes before
  the control node's own jobs (a backup, a prune, a waiting apply). A job passes
  jobs on other machines, but never one that needs the same machine. Unlock, power on and a
  restart at the hosting provider never wait. A waiting job's page says how many jobs are
  before it, and **Stop** takes it out of the queue before it begins.
- **Two masters in use are never restarted at the same time.** *Restart* or *Power off* for one
  master waits while the other one is restarting: its job says "until crumble is back" and
  starts when that master has reported again and its VPN server and Pi-hole answer. If it is
  not back after 10 minutes, the job fails and nothing is done. Start it again to restart the
  master in any case. Kiwi Server and `kiwi-server power` send a master's restart to the
  control node, so the same holds there.
- **An apply works on all its machines at once.** The masters still go one after the other,
  then the machines that run a DNS server or a Tang server, then the rest. For a small control
  node or a thin uplink, `kiwi-server apply … --at-once 8` (or `KIWI_AT_ONCE=8` in its
  environment) works on at most eight at a time.
- **An apply that did not reach a machine waits for it.** A machine that was off, suspended or
  cut off keeps its apply: the control node asks it every minute and applies it as soon
  as it answers, as a job by `control`, with nobody asking. Machines shows "apply waits"
  beside its name until then. A machine that answers and still fails is tried three times,
  then left to you: its audit log has each try.
- **A role script is rendered once per change.** After an apply, kiwi-server says which other
  machines the change reaches. It keeps each machine's fingerprint beside the output while
  nothing a script is made from has changed (an hour at most), instead of rendering every
  machine again each time.

## Machines keep themselves current

A change no longer waits for someone to apply it. The control node keeps, for each machine,
what it should run, as two bundles: a bundle without secrets, and a secrets bundle sealed with
that machine's own signing key. The answer to the machine agent's report names their
checksums. When they differ from what the machine runs, its machine agent fetches the bundles
over the VPN, checks them and applies them with kiwi-stack. A machine that was off asks when
it is back.

| A change that | Happens |
|---|---|
| needs no app to restart: a name, an address, a certificate | at once |
| a person made to that machine's own settings | at once, restarts too |
| restarts an app as an effect of something else: another machine's change, a certificate issued anew | in the machine's maintenance window, or at once with *Restart now* |
| is the machine's first | at once |

The machine's page says how it stands: it runs what the network says for it, it is fetching
what changed, what restarts in its maintenance window (with *Restart now*), or what did not
apply and why. The bundles carry the machine's whole role, not only its apps: a change to the
machine's own operating system (its time zone, its users, its firewall, its update policy) runs
its role from the bundles, and kiwi-stack and the machine agent itself come along with every
release. A change to one app alone runs only its Compose project.

An apply that fails leaves the machine on what it ran before, and after three tries it waits
for new bundles; *Try again* on its page has it try once more. Such a machine is not listed
under *Not applied yet*.

What this needs: a control node that is logged in (its secret store open; a closed one hands
out nothing), and machines applied once with kiwi-server 2.336.0 or later, which brings their
machine agent up to it. A machine whose machine agent is older applies its apps only, and stays
under *Not applied yet* for the rest. Since 2.341.0 the machine agent also installs the SSH host certificate.
It can replace a Clevis binding when the Tang URLs or the required responses change, if the
old binding still opens the disk. It cannot make the first binding. For a disk with only a
LUKS password, the control node can bind it over SSH when the Tang servers answer
(`kiwi-server unlock FLEET MACHINE --bind`). An apply can also bind it. On Fedora CoreOS,
Ignition can make the first binding at install time. See
[The steps that needed SSH](design/engine.md#the-steps-that-needed-ssh).

The secrets bundle goes only to a machine whose disk is encrypted, or accepted as it is
([Encrypted disks](security-reference.md#encrypted-disks)).

## Machine agent

Every machine of a network with a control node runs the machine agent, a small background
service (`kiwi-agent`, a timer; an apply installs it). Once a minute it tells the control node
how the machine is: the same facts the control node otherwise logs in for (containers, disks,
load, OS updates waiting, backups). So:

- the pages are at most a minute behind, without a login to every machine;
- a machine that starts is seen at once, and an apply that waited for it runs at once;
- a machine whose machine agent is silent for a few minutes is asked over SSH, as before.

A report is signed with the machine's own signing key (it derives from the seed, by the
machine's name) and sent over the network's own HTTPS to `/api/report` on the control page.
The control node takes a report only with that machine's signature and a time within five
minutes of its own. The answer to a report also says whether an app with a warm standby may
run on that machine: the machine agent starts the app that waited for that after a reboot, or stops
one that was started on its warm standby while the machine was unreachable (see below). The
answer is signed for that machine. The agent holds no secret of another machine.
On the machine: `systemctl status kiwi-agent.timer`, `journalctl -t kiwi-agent`.

## When a machine is unreachable

The control node runs a status check of every machine every ten minutes, and every minute of
the machines that reported. One that is unreachable is named on Overview, with how long it has
been unreachable. By default the control node reports the outage without rebooting the machine. The fleet file can allow more:

```yaml
defaults:
  recovery:
    master: { after: 15, do: restart }   # minutes; tell or restart
    node:   { after: 60, do: tell }
```

`reinstall` is taken there too and does what `restart` does: installing a machine anew without a person is not built.

On the page this is *Network settings*, *Runbook* (the rules, set beforehand, for a
machine that is unreachable).

`restart` asks the hosting provider to power the machine off and on. The saved login
must still work (`kiwi-server vps login`, see [netcup in detail](getting-started-reference.md#a-server-at-netcup)).
The control node skips this step for a machine marked as standing at home.
Devices can still go to a standby master, even with `tell`.

The control node holds back in three cases, whatever the fleet file says:

- It restarted the same machine less than an hour ago, and the machine has
  not answered since.
- It restarted it three times in the last 24 hours. Then a person has to look.
- The hosting provider does not answer the reboot request. The control node reports
  the failure. It may have lost its own connection.

Every restart is in the audit log.

Before the fleet file's `recovery:` is applied, the control node checks an unreachable machine
in a fixed order, and keeps what it found as one record for the whole case:

1. **Is the disk waiting for unlock?** The control node follows the machine's disk unlock policy.
2. **Was the shutdown planned?** A machine powered off through Kiwi stays off.
   After a reported reboot, the control node waits at least ten minutes or the policy's `after` delay, whichever is longer.
   For other outages it waits for `after` before checking further.
3. **Does another machine at the site answer?** If the other machines there are also unreachable, the control node reports the outage without restarting the machine.
4. **Can a machine that grants permissions or holds a warm standby still reach it?** If so, the control node leaves it running.
5. **What does the hosting provider report?** Where available, the control node checks whether the server is running or powered off.

What none of these explains is what `recovery:` is for, and the notification says what was
checked ("… has not answered for 16 minutes (it said 25 minutes ago that it restarts; it is not
back 25 minutes later)"). When the machine answers again, the audit log gets one line for the
case: how long it was away, what was found, and what was done.

### What happens to each app

Every app has a row in one table: whether it can move, whether it has a warm standby (a
replica of it kept ready on another machine), and how much the network needs it. No app goes
to another machine automatically: what a machine held when it went silent is on no other one, and
the machine, back, would hold a second version of the same data. The machine's page
(*Services*, *Runbook*) and Kiwi Server show the table as one sentence, and each app's row
below it:

```bash
kiwi-server parts ~/kiwi/fleet.yaml           # one sentence per machine
kiwi-server parts ~/kiwi/fleet.yaml medlar    # and each of its parts
```

```text
When medlar stops: tang (the network needs it) and 11 more are away until it is back.
```

Each kind of app brings its row (a gateway, a site's DNS server or a Tang server runs on its
machine only, and the network needs it; game servers can wait). The fleet file changes `need`
per app:

```yaml
defaults:
  parts:
    vault: { need: must }    # must | normal | wait
```

`need` decides the notification about an unreachable machine: for one that runs an app the
network needs it goes out after two minutes (or `notify: after`, if shorter), for one whose
apps can all wait there is no outage alert, and for the others after
`notify: after` (10 minutes). A `lost:` left from an older release does nothing.

### The runbook

What happens in which case is written beforehand, as lines in the fleet file
([design](design/runbook.md)). A machine's own lines (`hosts.NAME.runbook`) come before the
defaults'. The first line that fits wins. The machine's page, Kiwi Server and
`kiwi-server parts FLEET MACHINE` show one rule per case. For `part-down` they show the
first rule that fits the machine. Each container follows the first rule that fits its own app,
so another app can have a different rule.

So far three cases act on the machine itself. `part-down`: a machine with such a line gets a
small timer from its apply (`kiwi-runbook`, every minute) and restarts a container of that app
automatically, without the control node, when it has failed, exited with an error or is unhealthy
for `after` minutes, at most `tries` times a day (3 if not set); then it leaves it to a person.
A container that a person stopped (`kiwi-server container … stop`, the page's Stop) or that
stopped cleanly (an idle game server) is not down. What it did is in the machine's journal (`journalctl -t kiwi-runbook`) and,
for an hour, in its notes on the page and in `status`. `disk-full` with `do: prune-images, at: 90`:
when the disk of its container images is 90 % full or more, the old images of its apps are
removed, once an hour at most ([which ones](https://github.com/derlocke-ng/kiwi-stack/blob/main/docs/usage.md#old-images));
an image of anything else on the machine is never touched. Still full after that, it is left
to a person. Old backups are not: a machine cannot delete its backups
(`kiwi-server prune` does, from where the secret store is).

`update-failed` with `do: roll-back` is for Fedora CoreOS and uCore, which keep the OS image they ran before. When
apps that ran before the reboot into a new image do not run `after` minutes into it (15 if not set), the machine goes
back to the image before with one more reboot, at most `tries` times for the same image (1 if not set). It takes no OS
updates for seven days then, and its page says so. An app that was down before the update, that a person stopped or
that was taken out does not count. A machine whose disk opens with its LUKS password only does not roll back automatically: it
would wait for that password after the reboot. Debian and Armbian keep no OS image to go back to: you get a notification there.

Three cases act on the control node.

- `machine-gone` sets what happens after the machine has been unreachable for `after` minutes.
  With no line, `recovery:` applies. With no `after` or with `after: 0`, the line uses the
  minutes from `recovery:` (15 for a master, 60 for a node or standby master by default).
  The control node checks the cause then and reports what it found. The
  [outage alert](#what-happens-to-each-app) has its own delay. Even with `do: tell`, the control
  node can send devices to a standby master if it can point the master's name there.
  With `do: restart` it tries to reboot the machine at its hosting provider, never one marked
  as standing at home. It looks for a saved login. Only the hosting provider can say whether it still works.
- `backup-overdue` with `do: backup-now` requests a backup when the last one is older than
  `after` minutes (36 hours by default, at least 6 hours even with `after: 0`). With no successful
  backup, the time starts when the control node first sees that. It checks at startup and every
  six hours. Restarting it can bring the next check forward. It tries at each check until a backup
  works, up to `tries` times in a week if set. A try counts when the backup command starts.
  A new backup starts a new count. The usual backup warnings still apply
  after 36 hours or when no backup has worked. If the last try fails, you get one notification
  for that overdue backup, even if the runbook tries again the next week.
  A machine that is unreachable, whose backups are held or under way, or that does not report its
  last backup time gets no extra job.
- `certificate-due` covers certificates from the network's own CA. The control node normally
  starts an apply when 30 days are left. With `do: tell` or an unreadable runbook it leaves that
  apply to a person. Riseup checks are separate. An apply for another reason can still renew the certificate.

`cut-off` is taken and nothing acts on it yet. A machine cut off from the network keeps its apps running,
even with `do: stop`. Without a control node nobody sends notifications.

```yaml
defaults:
  runbook:
    - { case: part-down, for: "role:node", do: restart, after: 2, tries: 3 }
    - { case: disk-full, for: all, do: prune-images, at: 90 }
    - { case: update-failed, for: all, do: roll-back }
```

Cases: `part-down`, `disk-full`, `update-failed`, `cut-off`, `machine-gone`, `backup-overdue`,
`certificate-due`. `for`: `all`, a machine's name, `role:NAME`, `site:NAME` or `part:NAME`.

A machine whose disk is waiting for unlock at boot counts as present, not as unreachable.
The control node forwards its Tang server to it automatically, so a rented master with an
encrypted disk comes back after a reboot with nobody there. The Tang server stays at
home; the control node only carries its connection to the machine's own address.
`recovery: { unlock: false }` turns that off, and *Unlock disk* on the
machine's page does it by hand. A machine whose Tang servers are all at home opens
when one of the machines that run them is back.

Under *Details*, a machine's page says who unlocked its disk at the last start, and when: the machine whose Tang server
answered, its TPM ([Self-unlock](security-reference.md#self-unlock)), the person who sent the LUKS password over SSH, or its console. The notification that a machine is
reachable again says the same. The audit log has a line for each start, with the address and the SSH key of a login. A login with a key that the network does not have on
record is marked as such. Debian's and Armbian's boot system keeps its logins, and that Clevis opened the disk, in
memory until the system has started, from the machine's next apply on; CoreOS and uCore have both in their journal.

What this record can prove:

- **It is the machine's own word.** The boot system and the system after it write it, so whoever is root on the
  machine can report anything. It answers who unlocked a machine that you trust; it is no evidence against one that
  someone has taken over.
- **That a Tang server opened the disk** is what Clevis said on the machine. Which one it was comes from the Tang
  servers' logs: the ones the disk is bound to that answered in the seconds before. Such a log does not say whose disk it
  was, so a request from elsewhere in the same seconds can add a name.
- **A full SSH log is said.** Refused connections fill the SSH log of Debian's and Armbian's boot system too
  (256 KiB in memory), and a login after that is not kept. The page and the audit log then say *SSH log was full*. On
  CoreOS and uCore they say it when the journal left messages out.

An app with a warm standby on a second machine (`keep_ready`, see
[backups.md](backups-reference.md#warm-standby-for-an-app)) stays where it is while its machine is
unreachable, until a person starts it on that machine with *Start on NAME*
([how](backups-reference.md#when-its-machine-does-not-answer)). A machine that is permanently lost
is installed anew and restores the data of its other apps from its backups
([recovery.md](recovery.md#a-machine-is-lost-or-was-replaced)).

One check by hand, without doing anything:

```bash
kiwi-server runbook ~/kiwi/fleet.yaml --dry-run
```

What is planned beyond a restart: [design/recovery.md](design/recovery.md).

## The status page, and notifications

After every status check the control node also requests a page from every service, the way a
device on the network does. A machine can say that all its containers run while
a service answers nobody (a database that lost its settings in a power cut does
that); the request finds it. What is wrong is kept with its time.

**The status page** is what everyone on the network opens first, without a login:
`https://status.<machine>.<domain>`. One page:
- every service people use by the name they know, what it is for and its web address;
- its state (*Up* or *Down*) and for how long, its availability over the last 90 days,
  its response time;
- how many machines are reachable, when machines reboot for updates (the maintenance window),
  and the incidents of the last seven days;
- its onion services (services reachable only over Tor) as Tor last found them;
- what each linked network shares with this one, under *Shared by* its name;
- the game servers: *Running*, *Idle* (it starts when the first player joins) or *Stopped*, and
  where to connect, with a button to [the game page](#the-game-page);
- "Get an account", to the sign-up page when the network has the
  [accounts app](roles-reference.md#accounts).

Each machine's own name leads to its own section of the page: `https://lychee.home` shows
lychee's services, their state, and whether lychee is reachable, with a link to
the whole network. It shows no admin page and no setting, and it is named Kiwi: `brand_name`
names the page for the Internet only. Access to it is set as for any service
([Access rules](network-reference.md#access-rules)); `status_page: false` in the node's
`control:` block turns it off. Overview shows the same to the admins of the network, with the
machine to open.

**Onion services**, at the end of the status page: each onion service with its onion
address, and whether it answered when its machine last asked it through Tor
(every ten minutes, the way Tor Browser finds it). The status page can be an
onion service itself: give the control node's machine the `onion` app with
`services: {status: {}}` and apply it; the page then shows its own onion address.
An onion service with client authorization is not asked (asking needs a client
authorization key).

**For strangers**, `control: { public_status_hostname: status.example.org }` puts the
same page under a public name, with only the services that are open to the
Internet, their state, their incidents, and how to get an
account. Nothing about the machines, the game servers or the VPN appears.

The network's own name and a few words about it go on the page for strangers;
its colour and how to reach its people on both (the page on the VPN is named Kiwi, as
the control page is). The accounts app's `brand` names its sign-up page and
Kanidm's own pages, which show the kiwi too:

```yaml
    control: { brand_name: dlhost, brand_accent: "#2f7d4a", about: "Services for our club and friends.", contact: admin@xmpp.example.org }
```

**Notifications** go out when something has been wrong for ten minutes, and once more
when it is OK again: an unreachable machine or service, a problem a
machine reports (a full disk, a backup that is too old), and what the control
node did automatically (a master restarted, a disk unlocked, an app switched over to its warm
standby). *Network settings* has the fields, under *Notifications*:

```yaml
defaults:
  notify:
    mail: { to: [me@example.org], host: smtp.example.org, user: me, password: "...", from: kiwi@example.org }
    ntfy: { url: https://ntfy.sh/a-name-only-you-know }     # a push message on the phone
    webhook: { url: https://example.org/hook }              # JSON: an SMS gateway, a chat room
    heartbeat: https://hc-ping.com/your-check               # asked after every look
    after: 10                                               # minutes
```

One, two or all three; one that fails says why in the audit log and does not stop
the others. What the control node did automatically, or could not do and leaves to you (an app a
person has to switch over, a machine restarted three times today), is notified at once and,
while it lasts, again after 1, 6 and 24 hours, then once a day. *Send test notification* on
the settings page tries them (in Kiwi Server: *Network settings*, under
*Notifications*, beside *Status page*), as does:

```bash
kiwi-server notify ~/kiwi/fleet.yaml --test
```

When the control node itself is off, it cannot say so. That is what `heartbeat`
is for: a service outside (healthchecks.io, or your own) that is asked after
every status check and tells you when the asking stops.

**An incident** is a machine that runs an app the network needs (a gateway, a site's DNS
server, a Tang server, the control node; see [What happens to each app](#what-happens-to-each-app))
and is unreachable: an outage that someone has to take on. Its notification goes out after two
minutes on every channel that is set, at ntfy's highest priority, marked as an incident in the
title, and again every 15 minutes until someone presses *Acknowledge*: the button on Overview, in
Kiwi Server, or the link in the notification, or

```bash
kiwi-server control ack ~/kiwi/fleet.yaml machine:sorbet
```

The audit log says who acknowledged it. A team beside you (other members of the network, or
the people of the company that runs it) gets the incidents too, not the other notifications:

```yaml
defaults:
  notify:
    team: { mail: [oncall@example.org], ntfy: https://ntfy.sh/our-team-topic }
```

When the control page has an address, a notification links to the first unreachable machine
the network needs. This includes the team's copy. Each such machine has its own *Acknowledge*
link in the message. With no such machine, a restart can supply the link. An ordinary outage alone has none.

## A website for strangers

The control node can serve the network's website: a few pages of your own text, and what only
the network knows (the services open to the Internet and their state, the sign-up page,
the status page). The text lives in a git repository, pinned to one commit; start from the
template [dlhost-eu](https://github.com/derlocke-ng/dlhost-eu). In the fleet file, on the
machine with the `control` app:

```yaml
control:
  website_hostname: example.org
  website_repo: https://github.com/you/your-site
  website_commit: <40 hexadecimal digits>
```

The website, like the status page for the Internet, runs in a container of its own beside the
control node's container, with no network data and no key in it (`<prefix>-control-public`).

Point `example.org` and `www.example.org` at the master in DNS, set `reverse-proxy: public:
true` on that machine, and apply the master and the machine. A change to the website is a
commit, a new `website_commit` and an apply. The pages are Markdown in a small, safe subset:
HTML in them is shown as text.

Images in a page are the website's own files: `![Our logo](assets/logo.png)`. An image from
elsewhere stays a link, so that no other server learns who reads the page. To serve the
files through a content delivery network (Cloudflare's proxy, say), point a name at the
master through it and set `website_cdn_hostname: cdn.example.org`: the pages then load their
images from there, only `/assets/` answers at that name, and each file's address carries the
pinned commit, so the CDN may cache it indefinitely. The website says that the CDN sees the address
of whoever loads those files. With Cloudflare, its SSL mode *Full* takes the master's
certificate as it is.

To look at a website while writing it, run the page with `KIWI_SITE_HOST=localhost` and
`KIWI_SITE_DIR=<the folder>` in its environment and open `http://localhost:8740/`.

## The game page

People who are not admins can start and stop the game servers and read their
logs at `https://play.<control node>`, so a server runs only while someone plays.
They log in with their account of the network ([accounts](roles-reference.md#accounts));
only the members of one account group get in, `games` unless you name another.

1. In the control node's settings (`control:` block): `play_page: true`. Apply it.
2. Turn on single sign-on for the page, once, so that people log in with their account: in
   the Accounts area, **Game page (play)**, **Enable single sign-on**; or

   ```bash
   kiwi-server accounts ~/kiwi/fleet.yaml connect papaya control
   ```

   Apply the control node again.

3. Under **Accounts**, expand the account and turn on **Game page**.
   For the default group, the command is `kiwi-server accounts ~/kiwi/fleet.yaml member games alice`
   (`off` at the end takes them out).

The page lists every game server of the network with where players connect and
whether it is *Running*, *Idle* ([`sleep`](roles-reference.md#game-servers)) or *Stopped*, with
**Start**, **Stop**, **Restart** and **Log**. `play_extra` adds other containers,
as `machine/container` (`papaya/kn-jellyfin`). Each click is a job of the control
node, in the machine's audit log with the person's name; one server takes a click
every 15 seconds.

By default the game page opens only on the VPN. Who of the VPN may reach it is set
as for any service ([Access rules](network-reference.md#access-rules)). A public
name (`play_hostname: play.example.org` with `reverse-proxy: public: true`) opens
it to the Internet; the login still decides who gets in. After the control
node restarts, the page waits until an admin opens the secret store.

## Mind

- Never put the control node on a rented master: while its secret store is open, the
  machine holds every secret of the network in its memory.
- Nodes accept SSH on their VPN address (`mesh: { mesh_ssh: false }`
  turns it off), with SSH keys only. Keep another SSH address reachable from the control node before turning this off.
- `control: { allow_from: 192.168.0.0/16 }` opens the page to one more
  subnet, e.g. the local network.

Design: [design/control-plane.md](design/control-plane.md).
