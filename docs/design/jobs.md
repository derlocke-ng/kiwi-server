# Jobs on the control node: a queue (design, 22 December 2026)

Backlog 15. The owner, 18 December 2026: jobs dynamic, a priority order, and holds ("update this, restart, let it unlock,
then the next; the masters one after the other"). This page decides how; the build follows in small steps (at the end).

## Today

A job is one `kiwi-server` command in a process group of its own (`control.py`, `start` and `_run`). Its entry
(`jobs/ID.json`) is in RAM, its log too, its end is kept on the disk (the last 200).

What stays as it is:

- **Which jobs run at the same time.** Jobs that name machines and touch nothing shared run beside jobs on other machines
  (`SIDE_BY_SIDE`, the lock per machine). Every other job has the control node alone. `unlock`, `wake` and `vps-restart`
  run beside everything (`FREE`).
- **What waits for a job, and what does not** (backlog 547, 26 December 2026). A change of the network's data waits for the
  jobs that run, a join and its yes too, as before. Nothing waits on the page's one event loop: a route whose work may wait
  for the lock, or runs a command, does that in one of the page's threads (`in_a_thread` in web.py; `tests/loopwalk.py`
  follows every route through the helpers it calls and finds any that would not). At most `Gate.WAITERS` (16) of the page's
  requests wait for the lock at once, of its 40 threads: one more is answered 503 at once ("A job is running: try again in
  a moment."), so that `/healthz` (on the loop, in no thread), the agents' reports and the reads always have threads. One
  machine's reports go one after the other. The watch token has a lock of its own. Before, one watch token asked while a job
  ran held every request until the job ended. A join or a controller's key beside a running job is a design of its own
  (branch `joins-beside-jobs`): it changes who writes the network's files and the secret store at the same time.
- Several machines in one job (`MANY`), Retry and Skip (`AGAIN`), Stop, the limit of an hour without a word.
- The applies that wait for a machine that is off (`waiting.json`), and the network's update that follows the control
  node's own (`selfupdate.py`).

What is missing: a job that cannot start is a thread that waits for the lock. Which one is next is not defined, nothing
says what it waits for, a timer's job can go before a person's, and a restart of the control node forgets every one of
them without a word.

## States

`waiting` → `running` → `ok`, `failed`, `stopped` or `restarted`. The names stay: Kiwi and Kiwi Server read them.
A waiting job gets three fields: `priority`, `position` (how many jobs are before it) and `waits` (why, in words).

An apply or an update of the control node's own machine restarts the control node, and goes on there as a unit of its own. The job stays
`running` over that restart, with `goes_on`, and ends as the unit did: the unit leaves how it ended in the control node's folder
(`ownapply.py`). Any other job that a restart cuts ends as `restarted`.

## Order

| Priority | Who | Examples |
|---|---|---|
| now | never queued, as today | `unlock`, `wake`, `vps-restart`; Stop is no job and acts at once |
| person | asked on the page, in an app or by a controller | Apply, Restart, Update network |
| control | the control node's own | the daily network backup, prune, a waiting apply, a rotation's next step |

Within a priority: the order asked. A job starts when all three hold:

1. no running job clashes with it (the lock per machine, as today);
2. no job before it in the queue clashes with it. It passes jobs on other machines and never one it would hold up;
3. none of its holds applies.

A running job is never interrupted for another one. A person's job asked while a timer's job waits goes first.

## Holds

A hold is a condition a waiting job has besides its turn. It is checked when a job ends, when a machine reports and every
few seconds, and `waits` says it.

| Hold | Applies to | Ends when | If it never ends |
|---|---|---|---|
| the secret store | every job, after a restart | the store is open | the job waits for the login |
| the other master | a job that takes a master in use down (`reboot`, `poweroff`, `firmware-now`) while the other one is down on purpose or about to go ([two-masters.md](two-masters.md)) | that master has reported again | after the time a planned restart may take (10 minutes) the job fails and nothing is done; asked again, it goes |
| after a job | a job that names the one it follows (`after`) | that job ended `ok`, and the machines it took down have reported again with their disks unlocked | when the job before fails or is stopped, this one and the ones after it end `stopped`: "not begun" |

"After a job" is the chain: one that does not end well stops it there.

Restart for several ticked machines is one job (`careful.reboot`), in the order an update takes them. It says of each
machine when it goes down, and stops at one that does not come back. While it runs with one of two masters in it, no other job
takes the other master: the queue counts both as its machines.

## A restart of the control node

- **Running jobs** end as `restarted` and say how far they came, as today. Retry goes on.
- **Waiting jobs** are on the disk: `control/queue.json`, written whole and renamed, with action, machines, what was
  asked, who asked, priority, when, and `after`. Never a secret. After the restart they are queued again in their order
  and hold until the secret store is open.
- **Not started again**, ended as `restarted` with the reason: a job with a password on its input (it is kept nowhere),
  and a job asked more than an hour before. The control node's own jobs are dropped: its timers ask again.

## What the page and the API show

- A waiting job's page says `waits`: "2 jobs before it", "until crumble is back", "the secret store is closed".
- Activity lists the queue above what ran: order, who asked, what each waits for, Stop.
- `GET /api/jobs` adds `queue`: the waiting jobs in order, `{id, action, hosts, user, person, priority, asked, position,
  waits}`. A job (`GET /api/jobs/ID`) has `priority`, `position` and `waits` while it waits. `POST /api/jobs` takes
  `after` (a job's id). Older apps see `waiting` as before.

## Taking a job out

Stop on a waiting job: the page, Kiwi Server, Kiwi (`POST /api/jobs/ID/stop`). It ends `stopped`, "stopped by NAME before
it began", and the jobs that follow it end with it. Nothing new to learn: Stop is on a waiting job today.

## Preview

Preview changes nothing and its answer is not an event, but it is listed as a job among the ones that changed machines.
It gets a place of its own:

- The answer is kept per machine, the last one: `GET /api/machines/NAME/preview` gives `{machine, at, by, state, text}`;
  the machine's page shows it under *Preview*, with *Apply*.
- It still runs as a job (its lock per machine, its log to follow, Stop), so `POST /api/jobs` with `plan` works as
  before. It is left out of Activity and of `GET /api/jobs`.
- A preview is gone with the machine's next apply: it no longer says what an apply would do.

## Build

1. The queue: order, priority, `position` and `waits`, Stop takes a job out; `GET /api/jobs` with `queue`.
2. The queue on the disk, and what a restart does with it.
3. Holds: the other master (the rest of backlog 211), then `after`.
4. Preview's place.

Each step with tests for a restart of the control node in its middle and for a machine that does not come back.
