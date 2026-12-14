# The control page next to the app

Asked by the owner: what the app can do, the control node's page should do too, the first
run included. Compared command by command and setting by setting, first on 14 November 2026
at kiwi-server 2.80.2. The first section is the state today; the sections after it are the
review as it grew.

## One definition (9 December 2026, branch shared-ui)

Every place is said once in `lib/kiwiserver/ui.py` and drawn by both: Kiwi Server (`ui_draw`) and the page
(`uihtml.draw`); `tests/test_ui.py` checks that every button of a place has a way on each side. The page's
default is the shared look (`?look=classic` / `KIWI_UI=classic`: its former templates). Gaps closed on the way:
Kiwi Server gained the page's Desktop login and expired invite codes in Accounts, Initial access for a new group
and the devices in no group in Access rules; the page gained Kiwi Server's Shared here (editable) in Linked
networks and one Save for the access rules and the onion services together.

| Who lacks it | What | Where it is |
|---|---|---|
| The page, on purpose | Linking a network from its fleet file on this computer | Kiwi Server: that file holds the other network's secrets. The page takes their link file, pasted or opened from its file, and shows the certificates to send back once (14 Dec 2026) |
| ~~The page~~ | ~~A desktop's page from the model~~ | done: `ui.desktop_place`, drawn by both (2.340.0) |

## Header bar (8 December 2026, branch app-bar)

The page has the app's content header bar: back (the app's `go-previous`, to Machines from a machine or a desktop)
and Check now (`view-refresh`) on the left, the place's title and subtitle in the middle (the app's `update_header`:
*checked …* for Home and Machines, a machine's hostname, *desktop* / *managed desktop*, *what a machine does not set
itself*), the ⋮ on the right. Left as they are: the app's window buttons, output and log buttons (a browser has its
own); the page's sub-pages (a machine's settings, Disks, Move, Restore, a job) have a back button to where they were
reached from, where the app has tabs or dialogs.

## Popup menus (8 December 2026, branch popup-menus)

The + beside the network's name and a machine's ⋮ read one list each (`areas.ADD`, `areas.MACHINE_MENU`): the same
entries in the same order and words on the page and in the app. Device and desktop rows have one ⋮ on both.

| Who lacks it | What | Where it is |
|---|---|---|
| ~~The app~~ | ~~The list of controllers, each with *Remove…*~~ | done: Controllers lists them through the control node |
| The page | *Install media* and *Inspect* under a machine's ⋮ (the page has *The role script* and the install media on the machine's page) | the app |
| ~~The page~~ | ~~Apply over an IP address~~ | done: the card on a machine's page whose name does not resolve |

## State on 1 December 2026 (after 2.332.0; the app's restructure, built on branches, released in 2.333.0)

The review of 1 December 2026 found the app's window with places for machines only. The app takes the page's structure, step by step, each step
shown as pictures first (pull requests 448 to 453, drafts):

| What | The page | The app, with the drafts |
|---|---|---|
| The areas | a menu of fifteen | the same fifteen in the sidebar, from one list (`lib/kiwiserver/areas.py`) |
| Machines | a table by site, counts, a filter, ticks | the same table (`machtable`), drawn in GTK |
| A machine | five tabs | the same five; Logins and Snapshots still open as dialogs |
| Saving | *Save*, *Save & apply* per form | one bar at the window's foot (Settings, Access rules, Linked networks) |
| Finding | the menu | Find (Ctrl+K) over machines, areas, parts, services, settings, things to do |

| Who lacks it | What | Where it is |
|---|---|---|
| ~~The app~~ | ~~*Let log in* per account~~ | done: *Desktop login*, a switch per account in Accounts, from `ui.py` on both (2.340.0) |
| ~~The app~~ | ~~Take in a board that runs Debian (`adopt`)~~ | done: the Board kind's *Armbian or Debian* (adopted as it runs) on both, from `addflow.py` (2.335.0) |
| ~~The app~~ | ~~The chip *set here* on a setting (the app says "Every machine: …" where a machine sets nothing, and has *Only what it sets itself* since 2 Dec)~~ | done: *set here* on a machine's settings in Kiwi Server (2.340.0) |
| ~~The app~~ | ~~Devices as a table with filters~~ | done: `ui.devices`, drawn by both, with a filter and a count per group (2.340.0) |
| ~~The page~~ | ~~Find over everything~~ | done: Find (Ctrl+K) on the page, `/find` on the same index (2.340.0) |
| The page | Restoring a copy saved with a passphrase; a synced folder | the app (as on 20 November) |

## State on 20 November 2026 (2.267.0 and 2.268.0)

Checked by searching the page's code (`lib/kiwiserver/web.py`) and the app's
(`gui/kiwi-server-gui`). "Next release" means built on the branch, not released.

| Who lacks it | What | Where it is |
|---|---|---|
| The page | Restoring a copy saved with a passphrase (`.tar.enc`) | the app's *Restore a network from a copy*, `kiwi-server restore` |
| The page | A synced folder | the app, *Keep it in a synced folder* (a network without a control node) |
| The app | Settings saved through the control node's API | the page (`/api/settings`); the app changes its own copy and sends it with `control push` |
| The app | Machines as a table by site with filters and ticks; Devices as a table with filters | the page (2.256.0, 2.257.0); the app keeps its own overview and lists |
| ~~The app~~ | ~~Link a new network by card~~ | done (22 Nov): *This network's card…* and *Take another network's card…* in the app's linked networks, as the page's *Link a new network* |
| Both, on purpose | The plan for moving the whole network | `kiwi-server move FLEET --mesh … --domain …` |

Everything else compared below is in both, or is left out on one side on purpose, and its
row says why. Not clicked yet on the live control page: move, keep ready and switch
(`notes/TODO.md`, item 21).

## What the page lacks, most missed first (the review of 14 November 2026, 2.80.2)

| # | The app has | The page | State |
|---|---|---|---|
| 1 | The first run: the questionnaire, the recovery key | nothing; a node waits for `control push` | **built** in 2.81.0: a machine with nothing on it shows the questionnaire, guarded by a setup code; 2.82.0: a new password by recovery key |
| 2 | Every setting: machine, role, preset, modules and their settings, groups, exit, backup retention, defaults | reads only; Help says "use the app" | **built** in 2.83.0 from one shared list of fields (`form.py`). Left: the VPN groups are a text box and not the app's list editor, a file setting is a typed path. The disk unlock (rings, threshold, SSH, control rings, leash) and a machine's VLANs: in both since 2.224.0 |
| 3 | Add a machine, make its install media, set it up the first time ("Connect it", "Set it up") | shows the next step as text | **built** in 2.82.0: "Still to set up" with one button per step, media made in memory and fetched from the page, "Add a machine at home" |
| 4 | Restore: snapshots, one module, "Restore all", "Start new" | points to the app | **built** in 2.85.0: "Bring something back" per machine (a part to a snapshot, or everything to the newest). "Start new" for a rebuilt machine: 2.144.0, under Backups |
| 5 | Unlock a machine whose disk waits at boot | a hint to go to the computer | **built** in 2.85.0: "Unlock it" on the machine's page (forwards its ring; handing over the key by hand stays in the terminal) |
| 6 | A copy of the network (`backup --local`), restore a network from a copy, a synced folder | "Save it now" only | **built** in 2.86.0: "Fetch a copy" on Backups downloads the network's copy, which the recovery key opens; a machine with nothing on it takes a copy on its first page ("I already have a network"); "Save it now" needs no passphrase and goes to every machine that is set up. Copies are signed since 2.170.0. Left: the passphrase kind (`.tar.enc`) is restored with `kiwi-server restore` or the app only, a synced folder |
| 7 | Federation; SSH certificates | SSH certificates since 2.143.0 (Computers, "Let a key in for a while"); federation under Linked networks | **built** |
| 8 | Prune now, full status, role script, doctor | prune and doctor since 2.144.0 (Backups, Help); a machine's status is on its page | role script since 2.145.0 (a machine's page) |
| 9 | Sign in at the hoster and pick the server (wizard) | "Sign in and pick it" since 2.146.0 | **built** |

`check` and `watch` are allowed actions of the page without a button.

## What the app lacks

| The page has | State |
|---|---|
| "Send a test message" for the notifications (2.108.0); the status page's link | **built** in 2.140.0: a "Send a test message" row under the app's message settings (Defaults); the status page's link: 2.148.0, "Open the status page" there |
| The picture of the network, the processor's load and the oldest last backup on Home (2.105.0) | **built** in 2.106.0: "How they are linked" on the overview, a CPU line on every card, a tile for the oldest backup |
| Add a computer: the invite link (Computers) | **built** in 2.115.0: menu, Use another computer…, Add a computer (`control invite`); link, copy button and QR code in both |
| A Services page: every service under its machine, with login, answer and hidden-service address (2.117.0); the menu in groups | the app keeps its own layout (the owner prefers it); hidden-service addresses are on a machine's page since 2.118.0 |
| Hidden services: only sites marked usable over Tor are offered (2.120.0) | **built** in 2.120.0 in both: the page's list and the app's dialog show the same sites |
| Take in a waiting starter machine (its address and setup code) (2.123.0) | **built** in 2.141.0: the app's menu, "Take in a waiting machine…", and `kiwi-server take-in`; the handshake is one function for the page and the command |
| Preview (`plan`) | **built** in 2.92.0: a machine's menu, "Preview what Apply would change" |
| Update everything (`apply --update`) | **built** in 2.92.0: the main menu, "Update everything…" |
| Remove a phone or laptop (`enroll --remove`), show its QR code again | **built** in 2.92.0: "Add a phone or laptop…" lists them with "Show its code" and "Remove"; on the page the config downloads from the control node since 2.209.0 |
| "Leave NAME out" while keys are replaced (`rotate --waive`) | **built** in 2.142.0: "A computer was lost or stolen…" says which machines still wait and offers "Leave NAME out" for the keys and the secrets |
| Activity: tasks and who did what | **built** in 2.147.0: the app's menu, "Activity…", and `kiwi-server control activity` |

## Neither has

`adopt` for a board, `openwrt`, and `validate` and `secrets show/join/add/remove` as commands
by name. The sign-in at the hoster and the install at netcup, listed here at 2.80.2, are in
both since then (the app's wizard; the page since 2.146.0 and 2.152.0). `vps list` and
`vps probe` by name stay in the terminal.

## Since then (14 November 2026, 2.86.0 to 2.90.1)

| What | CLI | App | Page |
|---|---|---|---|
| The logins of a machine's services | `logins` | "Logins…" on the machine, under "Open a service" | "Logins" card, password on "Show password" |
| This computer on the network | `connect` | "Connect this computer…", offered on the overview when the services do not open | not needed: the page is opened from a device that is on the network |
| The network's own copy, opened by the recovery key | `backup`, `restore` | "Back up the network now" (its restore dialog: "Recovery key, or passphrase") | "Save it now", "Fetch a copy", "bring it back from a copy" on a fresh machine |
| A machine leaves for good | `remove` | "Remove" on a saved fleet | "Remove this machine" |
| A board's fixed address | reaches the board with an apply | the same, through Apply | the same, through Apply |

Since 2.91.2 the page has "Linked networks": what each partner may reach, who of it may come, and the two
switches for leaving to the Internet through a partner. Linking a new network stays on a computer that holds both.

Nothing is open on the page any more (prune, doctor and "start new": 2.144.0; the role script: 2.145.0;
the hoster's sign-in in the first run: 2.146.0). Activity in the app: built in 2.147.0
(the menu, *Activity…*). (Preview, "update everything" and removing a phone: built in 2.92.0.)

Since 2.93.0 and 2.94.0, in all three: what is done about a machine that does not answer (Settings, "When a
machine is gone"; `recover`), and who may reach what (`access`; "Who may reach what" on the page and in the app's
menu): the VPN's groups and the linked networks, a tick per machine and service.

Since 2.95.0, in all three: "If something breaks" (`recovery`): could the network come back, and what to do in
each case; and "This machine is lost or was replaced" on a set-up machine (the first install's steps again).

Since 2.96.0, in all three: hidden services (`onion`; on the page and in the app under "Who may reach what").
A person's key: "Show key" in the app's list (2.213.0), on the page, `onion … --show NAME` in a terminal.

Since 2.98.0, in all three: admin pages as a class of their own and the level "every app" (`access … apps`).


Since 2.127.0 to 2.133.0 (16 November 2026): **Accounts** (the accounts module and Jabber's sign-up page:
requests, invite codes, accounts and their password links) on the page, in the app (menu, "Accounts…") and
in the terminal (`kiwi-server accounts`). Connect a service to the accounts: page, app (Accounts…) and
`accounts connect`. Page only: the Settings / Admin page links under each service. The start pages and the
front page for strangers are for everyone, not for the people who run the network: neither app nor control page.

Since 2.170.0 to 2.174.0 (17 November 2026):
- **Signed copies**: the page refuses an unsigned copy and points to `kiwi-server restore FILE --unsigned`;
  the app's Restore runs the same CLI. Since 2.268.0 both open one on purpose (the app: *Open it anyway*; the page: a tick on the form).
- **A new recovery key** (`secrets recovery`): the terminal and the app (Locking…, *A new recovery key…*); the
  control node has its own control password and recovery-key path already.
- **Locking** (idle, screen, password of this computer's key): the app's Locking… and the terminal. Not on the
  page on purpose: it is about this computer's keyring. The page's own sessions end after 30 minutes unused.
- **Hidden services, New address**: in all three.

## Since then (17 November 2026, 2.176.0 to 2.179.2)

| What | CLI | App | Page |
|---|---|---|---|
| One container: restart, stop, start, its log | `service` | the menu at each row of a machine's Services | "Its containers" on a machine's Services tab |
| Who may use the game page | `accounts member games NAME` | a switch at each account | "Let in" at each account |
| Connect the game page to the accounts | `accounts connect HOST control` | "Game page (play)", Connect | "Game page (play)", Connect |
| The hidden services through Tor | (the status) | "answers" or "no answer" at each hidden service of a machine | "Over Tor" on the status page |
| A hidden service's new address | `onion --new-address` | "New address" | "New address" |

## Since then (18 November 2026, 2.180.0 to 2.189.0)

| What | CLI | App | Page |
|---|---|---|---|
| Module sources: list, add by link, newest version, update, remove | `sources` (`--check`) | "Module sources…" in the menu | "Module sources" under More |
| A module's parts as switches, with its source | `modules` | each machine's settings | each machine's settings |
| Open to: Tor and a public name per site | settings | "Open to" at each module | "Open to" at each module |
| Save & apply, and the other machines a change reaches | `apply --changed` | Apply offers them; overview card | "Save & apply"; Home card |
| Game servers on the status page | (the status) | not needed: the status page is for everyone | status.<host> |

Left: a module source that is a folder on this computer (`add --path`) is for the terminal only, on purpose.

## The Android app (kiwi-app, from 18 November 2026)

A controller like a second computer: it joins with the invite link and reads the control node's API.
The routes in the middle column are in the control node's code today. The right column is what the
kiwi-app session reported on 8 December 2026 for kiwi-app 0.1.75 to 0.1.140 ("built" there; 0.1.107 and later
not tried on a phone yet); kiwi-app is another repository and was not read for this.

| What | API | Android |
|---|---|---|
| Home, Machines, Services, read only | `/api/status`, `/api/machines` (2.190.0) | built; a machine's containers and units from the facts in `/api/status` (kiwi-app 0.1.75); `where`/`moved`, `places`, `vpn_ip`, the groups' `exits` (kiwi-app 0.1.107) |
| The Machines page's table: masters, sites, moved, desktops, counts that filter, the page's filter words; Home's card per site | `GET /api/machine-table?q=` (2.338.0) | built (kiwi-app 0.1.107) |
| Activity | `/api/activity` | built |
| Changes as they happen, and "someone has it" for an emergency | `/api/v1/events`, `POST /api/v1/ack` | built (kiwi-app 0.1.75) |
| A machine's logins and passwords | `/api/hosts/{name}/logins` (a controller too: 2.194.0) | built (kiwi-app 0.1.29) |
| The registry, for the people who use the network | `/api/registry`, `/.well-known/kiwi` (2.193.0) | built (kiwi-app 0.1.29): services, game servers, sign-up and status page, in a web view that checks certificates against the fleet's CA |
| The CA's mark and each service's Android app | `ca_mark`, `services[].android` in the registry (2.196.0); the mark on the status page | for the app to show and use |
| Devices: the list, a device's config, what goes through it | `GET /api/devices`, `GET` and `PUT /api/devices/{name}` | built (kiwi-app 0.1.75); by the master's site and group from `rows` (kiwi-app 0.1.107) |
| Devices: add (config, QR code, a split config's DNS line), remove | `POST /api/devices`, `DELETE /api/devices/{name}` (2.213.0) | for the app |
| The phone's own WireGuard key: the device added with the public key the phone made | `POST /api/devices` with `public_key` (2.338.0) | built (kiwi-app 0.1.107): the private half never leaves the phone; a lost answer keeps the key for a retry |
| Add a phone or computer: one flow (smartphone; PC: desktop, managed desktop, only its VPN), a phone's one QR code (invite + one-time VPN) | `GET`/`POST /api/add` (unreleased); the one QR code's link (docs/design/phone-vpn.md, One QR code) | for the app: reading the one QR code (start the one-time VPN, join, own place, take `NAME-join` off) and adding another phone from the app |
| Home's *Still to set up* after the app's own first run: a button per step (VPN place, install media, install at the hoster, Set it up with the address the router gave), and a lost machine's first install again | `GET /api/steps` (unreleased); the jobs by `POST /api/jobs` | for the app |
| Another computer: the invite link | `POST /api/invite` | built (kiwi-app 0.1.75) |
| Actions as jobs (apply, update, check, plan, backup …) and their logs | `POST /api/jobs`, `/api/jobs/{job}/log` | built (kiwi-app 0.1.75) |
| Accounts: the lists and every button of the Accounts page, Jabber too | `/api/accounts` (2.213.0) | built (kiwi-app 0.1.75) |
| Settings: every machine's and the defaults', Save and Save & apply | `/api/settings` (2.213.0) | built (kiwi-app 0.1.75) |
| Who may reach what, and what the linked networks may reach | `/api/access`, `/api/federation` (2.213.0) | built (kiwi-app 0.1.75) |
| People's computers: the list, *Update now*, *Apply its profile*, a join code | `/api/clients`, `POST /api/orders` (update, profile), `POST /api/client/invite` | built (kiwi-app 0.1.75); by site from `where` (kiwi-app 0.1.107) |
| A desktop's *Remove…* | `DELETE /api/desktops/{name}` (unreleased) | for the app |
| Erase a person everywhere | `POST /api/accounts/where`, then the erase job (2.337.0) | built (kiwi-app 0.1.107): from a person's dialog |
| Backups (save now, restore, prune, a new history) and a service's container (restart, stop, start, logs) | `POST /api/jobs` with `save`, `restore`, `prune`, `start-new`, `service` | jobs built (kiwi-app 0.1.75); *Prune now* on a machine with `backup_store`, *Save* and *Bring back* only with the backup part (kiwi-app 0.1.107) |
| A part back to a chosen time: what a machine's backups hold | `GET /api/hosts/{name}/snapshots` (2.338.0); then `POST /api/jobs` `{action: restore, hosts, module, at}` | built (kiwi-app 0.1.107): *Bring something back* on a machine with the backup part |
| Module sources | `/api/modules` (2.213.0) | built (kiwi-app 0.1.75) |
| Combined keys: the phone's key of the store's kind; Keys: classic/combined; delete the store as it was before a move | `pq` in `/api/ca`, `/api/store`, `/api/store/delete-old` (2.338.0) | built (kiwi-app 0.1.113); the move itself stays the page's and the desktop app's |
| Firmware updates on a machine | `GET /api/hosts/{name}/firmware`; `POST /api/jobs` `firmware`, `firmware-now` with `at` (2.338.1) | built (kiwi-app 0.1.115) |
| Computers that manage the network; a lost or stolen one: Remove, Replace the keys, Replace the secrets, Leave X out, a ring's Replace | `GET`, `DELETE /api/controllers` with `rotation`; `POST /api/jobs` `rotate`, `rotate-seed`, `rotate-ring` (2.338.1) | built (kiwi-app 0.1.115, 0.1.117) |
| Switch off; Measure the MTU on a node | `POST /api/jobs` | built (kiwi-app 0.1.117) |
| A problem's hint and its buttons (Apply, firmware, switch with its part, Disk unlock) | `/api/status` | built (kiwi-app 0.1.119); Recovery and Backups left to the page and the desktop app |
| Moving a machine's apps: warm standby rows with Switch, Move an app with its plan, Keep it ready | `GET /api/hosts/{name}/move`, `POST /api/hosts/{name}/keep-ready` (2.338.1); `POST /api/jobs` `move`, `move-gone`, `switch` | built (kiwi-app 0.1.120 to 0.1.140) |
| Add machine: every kind and install method with its form's fields (node with install media, starter stick, running Debian or board, bare, board's disk image, master at netcup or elsewhere, standby master, desktop, router) | `GET`/`POST /api/machines/add`, `POST /api/machines/take-in`, `POST /api/machines/adopt`, `POST /api/routers` (unreleased) | built (kiwi-app 0.1.120 to 0.1.140): every kind and way, adopting by setup code or password, routers |
| A login at the hosting provider for a running network, its servers listed, a master installed there | `POST /api/hosters/{provider}/login`, `GET …/login/{handle}`; then `POST /api/machines/add` and the `setup` job of its `next` (unreleased) | built (kiwi-app 0.1.120 to 0.1.140): the login and the server list |
| Install media onto the phone: a machine's ISO or a board's disk image, a desktop's ISO, with SHA-256 and resume; make and remove them; a desktop's install settings | `GET`/`POST /api/machines/{name}/media`, `/api/desktops/{name}/media`, `?info=1`, `GET`/`PUT /api/desktops/{name}/install`; `media` in `/api/steps` and `/api/machines` (unreleased) | built (kiwi-app 0.1.120 to 0.1.140): download with resume and SHA-256, a desktop's install settings; writing a USB stick or an SD card stays with a computer |
| The starter stick's ISO | not on the control node; the GitHub release has it | the app links the release |
| Link a new network by its link file | `POST /api/federation/invite`, `POST /api/federation/accept` (unreleased) | built (kiwi-app 0.1.120 to 0.1.140) |
| Remove a desktop | `DELETE /api/desktops/{name}` (unreleased) | built (kiwi-app 0.1.120 to 0.1.140) |
| Rekey to hybrid: what it would do (who joins again, why not), then the rekey with the phone's new key | `GET /api/store` with `can`, `why`, `join_again` (unreleased); `POST /api/store/move`, `GET /api/store/move/{id}` (2.338.0) | coming |
| A machine's History and the Audit log, with their filters | `GET /api/machines/{name}/history?show=`, `GET /api/timeline?show=` (unreleased); `/api/activity` stays | for the app |
| Controllers: the control page's password, the SSH CA (create, sign an SSH key), Close the secret store now | `POST /api/control/password`, `GET`/`POST /api/sshca`, `POST /api/sshca/sign`, `POST /api/store/lock` (unreleased) | for the app |
| Reinstall over the network: whether it can be (and why not), where it is at (waiting, held by the netboot node, fetched, failed), start it (with a restart, how many hours) and cancel it | `GET`, `POST`, `DELETE /api/machines/{name}/netboot`; `netboot` in `/api/machines` (unreleased) | for the app |
| The VPN as a Quick Settings tile; a WireGuard config, a controller invite or a link file shared into Kiwi from another app | Android only | coming |
| Documents for audits | page and desktop app | not in the app |
| Game servers | the play page is for the people who play; for an admin, a game server's container is a `service` job | nothing left |

## Since 2.216.0 (19 November 2026)

| What | CLI | App | Page |
|---|---|---|---|
| Groups of the home network | `access … --new --lan SUBNET` | Who may reach what, *At home* | Who may reach what, *At home* |
| New keys for an unlock ring | `rotate … ring NAME` / `ring all` | *Replace the disk keys* (all rings) | per ring, *Replace* and *Leave out* (2.221.0) |
| Several rings for the control node | `unlock.control: [house, attic]` | control setup: *any of … opens it*; settings, *Disk unlock* (2.224.0) | settings, *Disk unlock* (2.224.0) |
| The leash | `unlock.leash` | settings, *Disk unlock* (2.224.0) | settings, *Disk unlock* (2.224.0) |
| Forget a kept password | `secrets forget` | *Forget* on the field | the field's clear box |
| Wake-on-LAN | `wake`, `network.wol` | *Wake it* on a machine that is off; settings, Network | the same (2.228.0) |
| How many rings open the control node | `unlock.control_threshold` | settings, *Disk unlock* | the same (2.233.0) |
| A machine at another site joins over the VPN | `install.over_vpn`, `next` | settings, *It stands at another site*; Next step | the same (2.235.0) |
| Asleep by day | `asleep: {from, until}` | settings, *Asleep from*; "asleep until" in the list, Wake | the same; *Wake it now* (2.238.0) |
| A plan for moving the network | `move --mesh --domain` | terminal only, on purpose: just in case | terminal only (2.237.0) |
| Tagged interfaces (VLANs) | `network.vlans` | settings, Network, *Tagged VLANs* (2.224.0) | the same (2.224.0) |
| A linked network's CA for the devices | `federate … --ca NAME`, `connect` | Federation…, *Its certificates* | Linked networks, download (2.222.0) |

## Since 2.240.0 (20 November 2026, to 2.268.0)

| What | CLI | App | Page |
|---|---|---|---|
| Who opens whom, with the openers | `unlock FLEET` | *Disk unlock…* | Disk unlock (2.246.0, 2.248.0) |
| Switch off, restart | `power` | *Power* on a machine's page | *Restart*, *Switch off* (2.249.0) |
| A machine that is being installed or waits for its key | `status` | the same words | the same words; a state in the Machines table (2.250.0, 2.256.0) |
| Measure the MTU | `mtu` | *Measure* on a machine's page | *Measure the MTU* (2.205.0) |
| A running job | the terminal's output | a strip under the window (2.254.0) | the job's page |
| Machines by site, filters, ticks; Devices as a table | `list` | not built: its own overview | built (2.256.0, 2.257.0) |
| What differs between two copies, secret files too | `control diff` | *Compare…* (2.262.0) | not needed: the page is the control node's copy |
| Names by service | `names: service` | settings, *Names of its parts* | the same |
| Move a part | `move FLEET PART FROM TO` | *Move…* on a machine's page, through the control node | Services, *Move it* |
| A standby for a part | `keep_ready`, `standby`, `switch` | settings, *Parts kept ready on another machine*; *Switch* | Services, *Keep it ready*, the copy's age, *Switch* |
| The game page | `list --porcelain` names it | *Open the game page* | a button on the status page (2.188.0) |
| A machine's History | `control activity` | *History* on a machine's page | the History tab |
| A machine's status chips | none | under the machine's name (next release) | built |
| Link a new network by card | `federate --invite`, `--accept` | not built | *Link a new network* (next release) |
| Update the control node itself | none | *Update everything…* runs on the control node | *Update everything* (2.265.0) |
| The agent's reports | `status --reports DIR` | nothing to click | nothing to click (2.264.0) |
| People's computers that report (clients) | `client add`, `install`, `list`, `remove` | Devices, *People's computers*: the list, *Add a computer…*, *Update now*, *Apply its profile*, *Join command*, *Remove* | Devices, *Computers that report* |

## Kiwi, the Android app (12 December 2026, kiwi-app v0.1.224 and later)

From kiwi-server #632 on, Kiwi draws every place of the page from the same data (a place asked with
`Accept: application/json`, each button's action in `acts`, `POST /api/act` for the rest). Parity between the
page and Kiwi is no longer kept area by area: a place changed in `kiwiserver.ui` reaches both. Kiwi keeps
screens of its own for adding, Settings (until it draws `pages`), its VPN, the lock and the service directory.

Built in Kiwi besides (as the Kiwi session listed it):

- Devices: list, add with its QR code, change the tunnel, remove.
- One Add: smartphone or PC, desktop, controller; the phone's one QR code.
- Home's setup steps; a lost machine's first install again.
- Add machine: every kind and way (take-in, adopt, routers); netcup's login and its servers.
- Install media downloaded with resume and SHA-256; a desktop's install settings; remove a desktop.
- Link a network by its link file; the share sheet takes one.
- History tab and Audit log with filters.
- Controllers: list, Remove, Lost or stolen (Rotate keys, CA and WireGuard rotation), invites with Withdraw, the
  control page password, the SSH CA, close the secret store now; rekey to hybrid keys.
- Open a closed store with the page password; reinstall over the network; Mute; Check now.
- Moving apps: warm standby, Switch over, Move with its preview; firmware updates; NBDE after a restart.
- The VPN itself (wireguard-go), its Quick Settings tile, auto-connect, the share sheet for configs.

Not in Kiwi: documents for audits, writing a USB stick (EtchDroid does it), the plan for moving a network
(a terminal only).
