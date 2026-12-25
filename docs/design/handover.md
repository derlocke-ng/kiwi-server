# Moving to another PC (a proposal, 25 December 2026)

Status: a proposal. Nothing of it is built. The numbers come from `tests/drills/handover-pains.py`; where a row says
*to be measured*, the drill has not run against that tool yet.

Asked for: stop on one PC and go on at another with the browser, the code, an AI coding session and the other apps.
Three pains of file sync, each a case of the drill:

- **A. Bloat.** A device gets data it does not need: build folders, virtual environments, disk images, caches.
- **B. Open twice.** The same thing is open on two PCs at once.
- **C. Left early.** A PC is left before its sync finished. The server is behind, the next PC works on top of that, and the
  first comes back later with its unfinished sync and older data.

## What the tools do today (read from their code and docs)

| Tool | A | B | C |
|---|---|---|---|
| Nextcloud client (`cloud`) | selective sync per folder, exclusion lists; files on demand on Linux: *to be measured* | a conflict copy, the server's version keeps the name: *to be measured* | the client goes on from its journal; a conflict copy where both changed. Nobody is told before working on old data |
| OpenCloud client (`opencloud`) | *to be measured* | *to be measured* | *to be measured* |
| kiwi-proxy, kiwi-fox, kiwi-custodia snapshots | only finished, encrypted files; caches left out (a 243 MB profile was a 9 MB snapshot) | an `inuse-<device>` file per item; the app asks before it starts | lineage decides, never clocks; a snapshot still arriving cannot be restored; changed on both sides asks |
| kiwi-sync | everything under `~/.var/app` but caches | a lock file on the server | see below |
| ensconce | writes the Nextcloud client's folders and exclusion lists, files on demand off | its browser list keeps `*.sqlite` and the session store out | none |
| Firefox Sync (`firefox-sync`) | per record: bookmarks, history, passwords, tabs | the browsers merge per record; the server keeps them encrypted | an offline browser merges when it is back (Mozilla's design; *to be measured*) |
| git (`git`, Forgejo) | only what is committed | a push that is behind is refused | the late push is refused, the person rebases or merges; nothing is lost |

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
| Code | git against the network's `git` app; never a work tree through file sync | a push that is behind is refused, nothing is lost; a work tree through file sync can arrive half (case G, *to be measured*) |
| Browser | Firefox Sync through `firefox-sync`; kiwi-fox profiles by their snapshots | both merge or check lineage per item; a profile folder does not sync safely |
| Documents | the cloud, with exclusion lists | ensconce's lists plus build folders, environments, disk images |
| Flatpak app data | per-app snapshots, written when the app is closed, as kiwi-proxy's | lineage instead of a lock that goes stale |
| Big data used rarely | mounted over the VPN (WebDAV or SMB), not synced | nothing to send, nothing to wait for |
| An AI coding session | stays on one machine that is on, reached from any device | see below |

## The handover

The network knows when a PC leaves and whether it finished. Today the only marks are files in the synced folder, which
are as late as the sync itself. The record lives on the control node; the PC's machine agent reports every minute
already ([clients.md](clients.md)).

**Leaving** (*Leave* in Kiwi Agent, and at shutdown with a time limit):

1. The agent asks each mechanism whether everything is sent: the cloud client's folders are in sync, the listed
   repositories have no uncommitted changes or unpushed commits, `kiwi-proxy snapshot list` has no item changed since
   its snapshot.
2. It waits until they are, at most the limit, and reports *left* with what was sent: the cloud folder's ETag, each
   repository's commit, each snapshot's id. What did not go is named: "312 files, 2 commits not sent".

**Arriving** (at login or when the VPN comes up):

1. The agent asks the control node for PCs that changed data and have not left.
2. It says so before anything opens: "laptop is still in use, last report 21:40" or "laptop left early: 312 files
   and 2 commits not sent". Pain B and C are then known, not found later in a conflict copy.
3. With the handover's marks it can wait until the cloud folder has the leaving PC's ETag before it says *ready*.

What it needs: a sync state per mechanism in the machine agent's report, the control node's record per PC, one line
in Kiwi Agent and on the page. A PC that is not enrolled gets nothing.

### Choices

| Choice | Options | Pick |
|---|---|---|
| Where the record lives | the control node; a file in the synced folder | the control node: the folder is late in case C |
| When leaving runs | *Leave* only; also at shutdown | both; shutdown waits at most 60 s, then names what is left |
| What arriving does | tells; holds the apps until synced | tells; holding is an option per app |
| Flatpak app data | kiwi-sync's lock; per-app snapshots; plain cloud folders | per-app snapshots |
| Nextcloud or OpenCloud | by the numbers of cases A to C | open until measured |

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
the session runs. Pick: the session stays on one machine that is on (a dev machine on the network), with its work tree
there; any PC reaches it by Remote Control or SSH with `tmux` over the VPN. Code reaches the other PCs by git.

## What is not solved

- Two people or two PCs working on one office document at the same moment: a conflict copy, no merge.
- A PC that never comes back: what it did not send is gone; the record only says what.
- Firefox Sync carries other devices' tabs as a list, not a session that opens as it was.
- Apps not listed for the handover keep their state where they keep it.
