# Read commands in one grammar: `get` and `describe` (proposal, 22 December 2026)

Status: a proposal, not built. The idea is from the backlog: read commands as `kubectl` has them.
No code belongs to this page.

## Why

45 commands of `kiwi-server` have a form that only reads (`READS` in `front.py`). Each has its own
name, its own columns and its own JSON:

| You want | Today |
|---|---|
| the machines | `kiwi-server list` |
| how they are | `kiwi-server status` |
| what one machine is set to | `kiwi-server show papaya` |
| the desktops | `kiwi-server desktop list` |
| the accounts | `kiwi-server accounts <network> list` |
| the controllers | `kiwi-server control controllers` |
| what happens to each app when its machine stops | `kiwi-server parts` |
| the apps in warm standby | `kiwi-server warm-standby` |
| which Tang servers unlock which machine | `kiwi-server nbde` |
| which keys are due | `kiwi-server rotate` |
| the jobs and who did what | `kiwi-server control activity` |

Whoever runs servers knows one shape for this from `kubectl get pods`, `docker ps` and
`systemctl list-units`: a verb, a kind, a name. Learned once, it reads everything.

## What it would be

```text
kiwi-server get <kind> [name…] [-q FILTER] [-o wide|json|name] [--watch]
kiwi-server describe <kind> <name>
```

`get` prints a table, one row a thing. `describe` prints one thing in full, in sections, as its
page on the control page shows it.

| Kind | Its rows come from | Columns |
|---|---|---|
| `machines` | `list` and `status` | NAME, ROLE, SITE, STATE, APPS, APPLIED |
| `apps` | `parts`, `warm-standby` | APP, MACHINE, STATE, WARM STANDBY |
| `devices` | the devices' WireGuard configs, as the Devices table reads them | NAME, GROUP, ADDRESS, TUNNEL |
| `desktops` | `desktop list` | NAME, KIND, STATE, SEEN |
| `accounts` | `accounts list` | NAME, DISPLAY NAME, GROUPS |
| `controllers` | `control controllers` | NAME, KIND, PERSON |
| `invites` | `control invites` | NAME, UNTIL, MADE BY |
| `groups` | `access` | GROUP, SUBNET, REACHES, INTERNET, ADMIN |
| `links` | the linked networks | NETWORK, SHARED, EXIT |
| `disks` | `disks <machine>` | MACHINE, DISK, SIZE, ON IT |
| `backups` | `backups <machine>`, `recovery` | MACHINE, APP, LAST, WHERE |
| `tang` | `nbde` | TANG SERVER, ON, UNLOCKS |
| `keys` | `rotate` | KEY, LAST ROTATED, DUE |
| `jobs` | `control activity` | WHEN, JOB, MACHINES, BY, STATE |
| `problems` | `status` | MACHINE, LEVEL, PROBLEM |
| `sources` | `sources list` | NAME, VERSION, NEWEST |

The kinds are the words of the control page's areas, one word per thing. A kind also takes its
singular (`get machine papaya`).

## Rules

1. **It only reads.** Nothing under `get` or `describe` changes anything. So both run on the
   default network without a question, as `status` does.
2. **No new source of truth.** Each kind is an existing command's `--porcelain`, drawn as a table.
   The page, Kiwi Server and the command line keep reading the same rows. Every command of today
   stays and prints what it prints.
3. **One output contract.**
   - the table: a header, fixed columns, no colour, the same when piped;
   - `-o wide`: more columns;
   - `-o json`: `{"kind": "machines", "items": […]}`, the items as the source command gives them,
     with their keys unchanged;
   - `-o name`: the names, one a line, for a script.
4. **One filter, the one that exists.** `-q` takes the words the Machines and Devices tables take
   on the page (`state:down`, `site:office`, `part:nextcloud`, `role:node`, `group:family`, some
   letters of a name). No second grammar.
5. **Where it asks.** On a controller that has joined a control node, the control node's last
   status check, as `status --porcelain` reads it; `--direct` asks the machines from here.
6. **`--watch`** prints the table again when the control node says something changed
   (`control events`). Only with a control node.
7. **No secret through `get`.** Logins and passwords stay with `logins` and `secrets show`, so
   that no table and no `-o json` of a whole kind carries one.
8. **Not in it:** logs (`container … logs`), `preview`, `check` and everything else that asks a
   machine to do work. They read, but they are no lists.

## Examples

```text
kiwi-server get machines
kiwi-server get machines -q state:down -o name
kiwi-server get devices -q group:family
kiwi-server get problems
kiwi-server describe machine papaya
kiwi-server get jobs --watch
```

## What it costs

| Step | Size | What |
|---|---|---|
| 1 | S | the two words in the front (`front.py`), the table and the three outputs, `machines`, `devices`, `desktops`, `problems`; tests against the made-up network's answers |
| 2 | M | the other kinds, each a mapping from its command's rows to columns, with a test that every column is a key the command gives |
| 3 | S | `describe` for machine, app, device and desktop |
| 4 | S | `--watch`; bash completion of the kinds and the names |

Step 2 finds the commands whose `--porcelain` is no list of rows yet. They get rows first, which
the page gains from too.

## Open, for the owner

1. **The words.** `get` and `describe` are kubectl's. `list` and `show` exist and mean the
   machines and one machine's settings; they would stay as they are.
2. **`get all`:** one table per kind, or left out.
3. **The exit status of an empty answer:** 0 with nothing printed (this page), or 1 as `grep`.
