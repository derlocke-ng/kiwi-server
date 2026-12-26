# Moving to another PC (the handover)

Status: direction approved by the owner on 26 December 2026 ("build the handover in the direction"); drawn as pictures,
nothing built. The git remote is left open by him (any; none is fixed). App data by snapshots was talked through the same night;
open there are only the first apps of the list and where the snapshots are stored best. Measured on 26 December 2026 with `tests/drills/handover-pains.py` in a lab
network: two Debian 13 PCs on the VPN, a cloud node with the `cloud`, `opencloud` and `git` apps, small made-up data.
Clients: `nextcloudcmd` 3.16.7 and `opencloudcmd` 5.0.0, the command-line clients with the desktop apps' sync engine.
Firefox Sync is not measured: it needs a Mozilla account.

Asked for: stop on one PC and go on at another with the browser, the code, an AI coding session and the other apps.
Three pains of file sync, each a case of the drill:

- **A. Bloat.** A device gets data it does not need: build folders, virtual environments, disk images, caches.
- **B. Open twice.** The same thing is open on two PCs at once.
- **C. Left early.** A PC is left before its sync finished. The server is behind, the next PC works on top of that, and the
  first comes back later with its unfinished sync and older data.

## Measured

| Case | Nextcloud | OpenCloud |
|---|---|---|
| A: 2,242 files (66.7 MB), 40 of them needed (1.1 MB), no exclusion list | all arrive; up 111 s, down 43 s | all arrive; up 79 s, down 44 s |
| A: with an exclusion list | 41 files; up 3.4 s | 41 files; up 2.1 s |
| A: 0.2 MB appended to a 20 MB file | 20.3 MB sent: the whole file, every time | the same |
| B: a text file edited on both | the first PC to sync wins; the other edit only in a conflict copy on its own PC, not uploaded | the same |
| B: a SQLite database written on both while open | the second PC's rows lost: its `-wal` became a conflict copy that opens no database | the same |
| C: the first PC's sync killed after 4 s | the second PC started from 12 of its 314 files, told nothing | from 129 of 314, told nothing |
| C: after the first PC is back | new files, renames and deletions everywhere; its edit of a file the second PC also edited only in a conflict copy on the first PC | the same |
| What the client says | debug lines only, exit 0 | "Conflict: Server version downloaded, local copy renamed and not uploaded.", exit 0 |
| Files on demand on Linux | suffix and xattr plugins in the desktop app (a folder with `virtualFilesMode=suffix` was made; placeholders not seen headless) | none: the app ships `vfs_off` only |
| G: git, a late push | `! [rejected]`, then a rebase conflict to resolve; nothing lost | the same server |
| G: a repository in a synced folder, half synced | `fatal: not a git repository` on the second PC | the second PC had a partial history and committed on top |

- Nextcloud's `nextcloudcmd --exclude FILE` had no effect; the per-folder `.sync-exclude.lst` works, as ensconce places
  it. OpenCloud's `--exclude FILE` replaces the built-in list: with hidden files on, it then uploaded its own journal.
- `opencloudcmd` logs in with Basic auth only, which OpenCloud as the `opencloud` app runs it refuses; the lab turned
  `PROXY_ENABLE_BASIC_AUTH` on for the test. The desktop app logs in through a browser.
- A home PC reaches the cloud node at its VPN address, through the VPN, not over the LAN.
- The top folder's ETag changes when anything below it changes: Nextcloud at once, OpenCloud within a second.

So the two behave alike in B and C. Neither tells the next PC that the last one did not finish, and neither uploads a
conflict copy: the left PC's version never reaches the others. OpenCloud uploads many small files faster; Nextcloud has
files on demand on Linux and the exclusion lists ensconce writes.

## What the tools do today (read from their code and docs)

| Tool | A | B | C |
|---|---|---|---|
| kiwi-proxy, kiwi-fox, kiwi-custodia snapshots | only finished, encrypted files; caches left out (a 243 MB profile was a 9 MB snapshot) | an `inuse-<device>` file per item; the app asks before it starts | lineage decides, never clocks; a snapshot still arriving cannot be restored; changed on both sides asks |
| kiwi-sync | everything under `~/.var/app` but caches | a lock file on the server | see below |
| ensconce | writes the Nextcloud client's folders and exclusion lists, files on demand off | its browser list keeps `*.sqlite` and the session store out | none |
| Firefox Sync (`firefox-sync`) | per record: bookmarks, history, logins, tabs, add-ons, addresses, cards ([The browser](#the-browser-firefox-sync)) | the browsers merge per record; the server keeps them encrypted | an offline browser merges when it is back (Mozilla's design, not measured) |
| git (`git`, Forgejo) | only what is committed | a push that is behind is refused | the late push is refused, the person rebases or merges; nothing is lost (measured, G) |

Where this is read: kiwi-proxy `docs/snapshots.md` and `src/kiwi_proxy/snapshots/`, kiwi-fox and kiwi-custodia
`docs/snapshots.md`, kiwi-sync `client/ksync` and `server/ksyncd.sh`, ensconce `steps/09-nextcloud.sh` and
`config.example/nextcloud/`, the modules' `module.yaml`.

Two gaps in the snapshot apps, both from the code: the `inuse-` file has no expiry, so a PC that crashed stays "in use"
until it runs the item again; and the file travels by the same sync that is late in case C. A PC that never uploaded
its snapshot looks *up to date* to the next PC until the late snapshot arrives; then both lines are there and the app asks.
The apps say so: "The folder can tell only as fast as your sync client carries it."

kiwi-sync loses data in case C as written: the lock is tested, then written (two PCs can both get it); any PC can unlock;
`detach` releases the lock even when its `rsync` failed; after 300 s without a heartbeat the server snapshots the partial
copy and frees the lock; `attach` runs `rsync --delete` from the server over the local copy, so changes that never left
the first PC are deleted when it attaches again.

A browser profile folder through Nextcloud with ensconce's `browser` list carries `prefs.js`, extensions and bookmark
backups, but no bookmarks, history, cookies or open tabs: they are SQLite and session files, which the list keeps out.

## One mechanism per kind of data

| Data | Mechanism | Why |
|---|---|---|
| Code | git, with any remote: the network's `git` app (Forgejo) or an outside host (GitHub, GitLab, Codeberg); the design fixes none. Never a work tree through file sync | a push that is behind is refused, nothing is lost; a work tree through file sync arrived half (G) |
| Browser | Firefox Sync through the network's `firefox-sync` app ([below](#the-browser-firefox-sync)); kiwi-fox profiles by their snapshots | both merge or check lineage per item; a profile's SQLite through file sync lost rows (B) |
| Documents | the cloud (Nextcloud), with exclusion lists: the network's defaults and each PC's own | ensconce's lists plus build folders, environments, disk images: 41 files instead of 2,242 (A) |
| App data (Flatpak) | snapshots of a short list of apps the person chooses, taken by Kiwi Agent with Kiwi Proxy's snapshot code ([below](#app-data-snapshots)) | lineage instead of a lock that goes stale; a database through file sync lost rows (B) |
| Big data used rarely | mounted over the VPN (WebDAV or SMB), not synced | nothing to send, nothing to wait for |
| An AI coding session | stays on one machine that is on, reached from any device | see below |

The owner, 26 December 2026: "Git for local Git, and then we push it to GitHub or GitLab or ... Codeberg. No, I don't know.
Nextcloud, yeah, provide exclusions for files. Firefox sync for the browser ... Snapshots for app data. Yeah, we have to
talk about snapshotting." The talk followed that night ([App data](#app-data-snapshots)).

## The browser: Firefox Sync

Read from the `firefox-sync` app (kiwi-modules as vendored here: `modules/firefox-sync`, version 1.3.0), the syncstorage-rs
docs (how to run it with Docker; its settings page) and Firefox's source docs (Sync engines), 26 December 2026.

**In the network.** Mozilla's own sync server (syncstorage-rs, image `syncserver-postgres`) with its token server and a
PostgreSQL database, behind the reverse proxy at `ffsync.<machine>` or the name set. The browsers' records are stored there,
encrypted by the browser before they leave it. Backups take a dump of its database.

**At Mozilla.** More than the account, less than the data:

- the Mozilla account itself: the e-mail address, the login, the account's key material (accounts.firefox.com);
- every sign-in of a browser to the network's server: the token server checks the browser's token with Mozilla's OAuth
  server (`FXA_OAUTH_SERVER_URL=https://oauth.accounts.firefox.com` in the app; syncstorage-rs names these "OAuth
  verification requests to FxA"; the app sets no local key that would spare them);
- the list of a person's devices, *Send Tab* and the push that wakes other browsers: Mozilla's design, not checked here.

So the owner's "just the account goes to Firefox" holds for the data, not for the traffic: Mozilla learns when a browser signs
in to the network's server. The app exists ("I think we already do"); whether his own network runs it is not checked here.
Each Firefox must be pointed at the server before it signs in (`identity.sync.tokenserver.uri` in about:config, the app's
own help) and trust the network's CA.

**What it carries** (Firefox's Sync engines): bookmarks; history (an old profile uploads about its last 5,000 visits); saved
logins; open tabs, as each device's list (nothing is stored, no session); add-ons (not on mobile); addresses and payment cards;
extensions' `storage.sync`; and settings on Firefox's own list (the *Settings* choice; not on that page, not read today).

**What it does not carry** (not among the engines): cookies, so every site is signed in to again; site data (local storage,
IndexedDB: web apps' offline data); the open windows and tabs as a session that opens as it was; downloads; site permissions;
certificates; about:config beyond Firefox's list; an add-on's own data unless it uses `storage.sync`. That part of a profile
is what kiwi-fox's snapshots carry. "If it can sync everything": it cannot.

The handover does not wait for Firefox: the browser gives no state of its sync to other programs.

## App data: snapshots

Decided on 26 December 2026, from the owner's answers and what the kiwi-fox session tried on his PC (Kiwi Proxy 0.33.4,
Kiwi Fox 0.28.1, Kiwi Custodia 0.12.2):

- **Which apps: a short list the person chooses**, set where the folders and repositories are (picture f), as Flatpak app
  IDs. Probably few: the owner named a messenger's settings (Pidgin, "just a config file in the end") and no AI coding
  apps. Browsers do not need it: each browser's own sync, or a Kiwi Fox profile with its snapshots. For LibreWolf and Brave,
  whose folders his Nextcloud syncs today, his pick is their own sync and Kiwi Fox profiles, still to be tried by him. Office apps neither: the document is in the cloud.
- **Who takes them: Kiwi Agent, with Kiwi Proxy's snapshot code.** One finished, encrypted file per snapshot, written when
  the app is closed, with its lineage, as Kiwi Fox's profiles are; the next PC is offered the newer one, and when both
  changed it asks which one wins. Kiwi Proxy's code takes no Flatpak app today (tried): it needs that kind.
- **Where: a folder inside a Nextcloud folder**, as the snapshots of Kiwi Fox are now. The handover's check of the cloud
  folder covers it, so *Hand Over* waits for the snapshots too.
- **A mark "in use" that went stale** (a PC that crashed or was lost; a 60-day-old mark still counted, tried) shows its
  age, with a button **Not in Use Any More** (picture g). No clock clears it.
- **Open**: the list's first apps (the owner: "probably we don't need that much or any"; his Nextcloud sync list is where to
  start), and where snapshots are stored best: a measured comparison of Nextcloud, OpenCloud and Syncthing for snapshots
  and save games is still to come. Until then Nextcloud.

## The handover

The network knows when a PC leaves and whether it finished. Today the only marks are files in the synced folder, which
are as late as the sync itself. The record lives on the control node; the PC's machine agent reports every minute
already ([clients.md](clients.md)).

Its button is **Hand Over**, not *Leave*: Kiwi Agent's *Leave…* takes a computer out of the network since 0.1.0, and one
word never names two things.

**Handing over** (*Hand Over* in Kiwi Agent, and at power off with a limit of 60 s):

1. The PC asks each mechanism whether everything is sent: each cloud folder's client has nothing pending and the folder's
   ETag on the server is the one it last synced (one PROPFIND per folder); each listed repository has nothing uncommitted
   and no branch ahead of its upstream, whatever the remote is; each listed app is closed and its newest snapshot is in
   the cloud folder.
2. Branches ahead of their upstream are pushed (fast-forward only). Uncommitted changes are never committed for the person:
   they are named. A refused push is named.
3. It waits until all is sent, at power off at most the limit, and reports *handed over* with what was sent: each cloud
   folder's ETag, each repository's commit. What did not go is named: "312 files and 2 commits not sent".
4. It names the conflict copies on this PC: the clients never upload them (B, C), so no other PC sees them.

**Arriving** (at login or when the VPN comes up):

1. The PC asks the control node for its peers that changed data and have not handed over.
2. It says so as its first window: "laptop is still in use, last report 21:40" or "laptop left early: 312 files and 2
   commits not sent". Pain B and C are then known, not found later in a conflict copy.
3. With the handover's marks it can wait until each cloud folder has the leaving PC's ETag before it says *ready*.

**Peers** are worked out, not set: two PCs are peers when they report the same cloud folder (the same server, account and
folder) or a repository with the same remote. The report carries salted sums of these, as it does of the hardware, so the
control node compares without knowing paths or addresses. A PC that is not enrolled gets nothing.

### When each part shows (quiet by default)

The pictures a1 to g are drawn proposals with a made-up network, shown to the owner; they are not in the repository.

| Where | What | When it shows at all |
|---|---|---|
| Kiwi Agent, Handover group | *Hand Over*, then "Sending · 312 files left" with each folder and repository (a1) | once a handover is set up for the PC; the progress only after the person's own click |
| Kiwi Agent at power off | "Powering off when everything is sent · 48 s", *Power Off Now*, *Cancel Power Off* (a2) | only when something is not sent at power off; with all sent the PC powers off with no window |
| Kiwi Agent | "Everything Is Sent" and the toast "Everything is sent" (b) | after the person's own *Hand Over*; back to *Hand Over* at the next change |
| Kiwi Agent on the same PC | the banner "Left early at 21:40: 312 files and 2 commits not sent", *Push*, the conflict copies with *Show* (c) | at its next start, only after leaving early; conflict copies while they exist |
| Kiwi Agent on the next PC | "laptop Is Still in Use" or "laptop Left Early" with what is missing, *Go On* (d) | at login, only when a peer changed data and did not hand over; nothing otherwise, no notification later |
| The PC's page (control page, Kiwi Server) | the Status row *Handover*: "Left early 21:40 · 312 files, 2 commits not sent", or "Handed over 21:40 · everything sent" (e) | once a handover is set up; a yellow dot only while something is not sent. Never on Overview, in Machines' list or as a notification |
| The PC's Settings | section *Handover*: *At power off*, *User choice*, cloud folders, repositories, apps, the exclusion list; the network's defaults one click away in Network settings (f) | always; Kiwi Agent shows the same lists, changeable when *User choice* is on |
| Kiwi Agent | an app in use on another PC, with the mark's age and *Not in Use Any More* (g) | only while a listed app is marked in use elsewhere; the same line when the app is started here |

### Choices

| Choice | Options | Pick |
|---|---|---|
| Where the record lives | the control node; a file in the synced folder | the control node: the folder is late in case C |
| When handing over runs | *Hand Over* only; also at power off | both; power off waits at most 60 s, then names what is left |
| What arriving does | tells; holds the apps until synced | tells; holding is an option per app |
| The button's word | *Leave* (as proposed on 25 December); *Hand Over* | *Hand Over*: *Leave…* is taken in Kiwi Agent |
| Commits that are not pushed | named only; pushed by the handover | pushed, fast-forward only, to the repository's own upstream; uncommitted work only named |
| Which PCs warn each other | a person per desktop (a new key); worked out from what they sync | worked out: no new key in the fleet file |
| App data (Flatpak) | kiwi-sync's lock; per-app snapshots; plain cloud folders | snapshots of a short list, by Kiwi Agent with Kiwi Proxy's code (the owner, 26 December) |
| Where snapshots are stored | Nextcloud; OpenCloud; Syncthing | Nextcloud for now; a measured comparison is still to come |
| Nextcloud or OpenCloud | Nextcloud; OpenCloud | Nextcloud: alike in B and C, files on demand on Linux, ensconce's lists; OpenCloud's Linux app has neither, and is faster only with many small files |

## What stays the tools' job

kiwi-fox, kiwi-custodia and kiwi-proxy keep their snapshots, lineage and `inuse-` files; the agent only reads their
state. kiwi-sync stays its author's experiment; the gaps above are for him to decide. ensconce keeps writing the clients'
folders and exclusion lists.

## The AI coding session (Claude Code)

From Claude Code's docs (code.claude.com, sessions and Remote Control pages, read 25 December 2026):

- A session is a JSONL file under `~/.claude/projects/<path>/`, the path being the working folder with every other
  character a `-`. On another PC the same session needs the same path, the files under that folder and the git tree
  behind it.
- Resumed twice at once, "both write to one transcript", and messages of one can be missing later.
- **Remote Control**: the session runs on its machine, and claude.ai or the Claude app steer it from any device. Outbound
  HTTPS only, no open port; the machine must stay on; a subscription login, no API key; the transcript is stored at
  Anthropic while connected.
- `--teleport` moves a cloud session into a terminal, from a GitHub repository; nothing moves a local session to
  another PC.

A `~/.claude` synced as a folder carries the login (`.credentials.json`) and gigabytes of transcripts that grow while
the session runs; each sync sends a transcript whole again (case A: 20.3 MB for 0.2 MB appended), and two PCs that
append to it at once keep one side only (case B). Pick: the session stays on one machine that is on (a dev machine on the network), with its work tree
there; any PC reaches it by Remote Control or SSH with `tmux` over the VPN. Code reaches the other PCs by git.

## What is not solved

- Two people or two PCs working on one office document at the same moment: a conflict copy, no merge.
- A PC that never comes back: what it did not send is gone; the record only says what.
- Firefox Sync carries other devices' tabs as a list, not a session that opens as it was.
- Apps not listed for the handover keep their state where they keep it.
- Firefox's own sync is not waited for: the browser tells no other program how far it is.

## Build plan

Four pull requests in kiwi-server, in this order, then the drill; Kiwi Agent's part is its own repository's.

1. **Settings.** The desktop's block in the fleet file gets `handover:` with `power_off` (on unless said), `folders`,
   `repos` (a path; `DIR/*` is every repository in it), `apps` (Flatpak app IDs) and `exclude`, and `handover_choice` (off unless said), as `tunnel`
   and `tunnel_choice` are. `defaults: handover: exclude:` holds the network's patterns (Network settings). `validate`
   checks them; the profile carries them. The section *Handover* on a desktop's Settings is said once in `kiwiserver.ui`
   (`desktop_settings`, `desktop_changes`), so the control page and Kiwi Server draw the same; the defaults in Network
   settings; a `kiwi-server client` option for each, with its row in `actions.py`. With `handover_choice` on, a person's change
   in Kiwi Agent comes back with the next report, is written into the block and audited as the person's.
2. **The machine agent** (`clientagent.py`, after the change of backlog 476 to that file is merged). A user unit for every
   session, running as the person, since the cloud client, its login and the repositories are the person's: it writes
   `.sync-exclude.lst` into each cloud folder from the profile's lists (Nextcloud reads that file; its `--exclude` did not
   work, see Measured); `kiwi-client-handover now` checks, pushes, waits and writes the result; its live state goes to
   `$XDG_RUNTIME_DIR/kiwi-handover/status`, its result to `/run/kiwi-client/handover/UID` (a sticky folder, each user writes
   only their own file; the root agent takes a file only from the user who owns it). A path unit wakes the agent's report at
   once. The report gets `handover` lines: the state, its time, and per cloud folder and repository a salted sum, the files
   pending, the commits ahead, the conflict copies. `parse()` takes them. Proven first in the lab, on Bluefin and Debian:
   the client's state per folder (the Nextcloud client's socket that file managers ask), and how power off waits: a logout
   inhibitor in the session (GNOME's power-off dialog names it, and power off can be cancelled, as picture a2 shows) or a
   user unit's stop (no cancel, no window). The pictures assume the first.
3. **The control node.** The record of a desktop is its last report, kept on the disk as every report is, so a restart keeps
   it. `client_answer` adds a `peer` line for each peer that changed data and did not hand over; the agent writes these into
   `/run/kiwi-client/status`. The Status row *Handover* on the desktop's page (`desktop_overview`, both sides). No audit line
   (a person's own computer, no admin action) and no notification.
4. **The drill.** `tests/drills/handover-pains.py` gets case H: case C with the handover, where the second PC is told
   "left early" with the right numbers, and nothing after a clean handover; the 60 s at power off on a Bluefin VM.

**Kiwi Agent** shows the Handover group, its page *Folders, Repositories, Apps*, the power-off window, the arriving window
and an app in use elsewhere, from the keys above, and runs `kiwi-client-handover` as the person (no polkit). It takes the
listed apps' snapshots with Kiwi Proxy's snapshot code, which first needs a kind for Flatpak apps (Kiwi Proxy's repository).
Both are asked for in their own sessions.
