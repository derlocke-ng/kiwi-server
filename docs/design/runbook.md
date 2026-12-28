# A runbook: what happens in which case (design, 22 November 2026)

The owner, 22 November: admins should decide "what happens in what case with what machine", and
"every node can handle autonomous if necessary on patterns and permission which are set before".
This page is the plan for that. Built: step 1 (the lines checked and shown), `part-down`, `disk-full` and `update-failed` of step 2, and step 3
(machine-gone, backup-overdue and certificate-due through the table on the control node). `cut-off` is taken, and
nothing acts on it yet: its words say that the apps keep running.

## What it is

A runbook is a short table in the fleet file. Each line names a case, the machines or apps it is
for, and what happens. The cases and the actions are fixed lists (authority.md §4: no rule
language); the admins choose among them. What no line covers sends a notification, and nothing is
done, with two exceptions: a certificate of the network's own CA is renewed by an apply, and `recovery:` is
what is left for a machine that is gone. The pages say so (`runbook.acting`), and where a line's action
cannot be done, its row says what happens instead and why: a restart where the control node cannot reboot the machine
(`watchdog.rebootable`, which the restart itself asks too), a backup of a machine without the backup app, and, without a
control node, every case that needs one: nobody is told then.

```yaml
defaults:
  runbook:
    - { case: part-down,   for: "role:node",  do: restart, after: 2,  tries: 3 }
    - { case: disk-full,   for: all,          do: prune-images, at: 90 }
    - { case: update-failed, for: all,        do: roll-back }
    - { case: machine-gone, for: sorbet,      do: restart, after: 15 }
    - { case: machine-gone, for: "part:git",  do: tell }
```

The control node checks for overdue backups at startup and every six hours. A restart can bring the next check forward
and use another try. Even with `after: 0` a backup must be more than six hours old. Without `tries` the control node
requests a backup at each check until one works. With `tries` it requests at most that many in a week.
The network keeps the count per machine in `saves`. A different time for the last backup starts a new count,
even an earlier time after a clock correction or a restore. A restart or a shorter job history does not reset
the count. After a week the control node can try again.

A machine that says that no backup has worked yet, or gives a time in the future for the last one, is overdue `after` minutes after
the control node first saw that. One that does not say is left alone. A try counts when the backup command starts.
If the control node stops while the job waits, the try is still available. A refused job does not count or stop the other machines getting theirs.

`for`: `all`, a machine's name, `role:…`, `site:…`, `part:…`, as the control page's filters.
The first line that fits wins, per container for `part-down`. For `machine-gone`, zero or no `after`
uses the minutes in `recovery:`. Backup warnings depend on the age of the last backup or the lack of one.
If the last backup try fails, the control node sends one notification for that overdue backup.

## Who acts

- **The machine itself**, for what it sees on itself: an app down, its disk filling, an update
  that failed, being cut off from the network. Its machine agent carries the lines that are for it
  (the apply writes them to the machine) and acts without the control node. This is the owner's
  "every node can handle autonomous".
- **The control node**, for what a machine cannot see on itself: a machine unreachable (the
  diagnosis first, as today), a site silent, a backup overdue elsewhere.

Every action is in the machine's journal and, at its next report, in the audit log, as one record
per case (what was seen, which line, what was done, how it ended).

## Permissions

An action that only one machine may take at a time, say an app started on a second machine,
asks for a permission first (lease.py, built in 2.287.0 and unused since 2.294.0): it acts only
while the voters named in its line give it. Lines that need none (a restart on the machine
itself, pruning its container images) act at once. Nothing irreversible is in the lists unless an admin
writes it per machine.

## The lists (first version)

| Case | Seen by | Actions |
|---|---|---|
| part-down | the machine | restart, tell |
| disk-full | the machine | prune-images, tell |
| update-failed | the machine | roll-back (the OS image before), tell |
| cut-off | the machine | keep-running, stop (an app with a permission), tell |
| machine-gone | the control node | restart (at its hosting provider), tell |
| backup-overdue | the control node | backup-now, tell |
| certificate-due | the control node | apply, tell (network's CA only) |

Each case gets a drill that causes it on the test machines before its line is offered
(authority.md §4: the lists come from building and testing).

## Order

1. The table in the fleet file, checked; the control page and Kiwi Server show it per machine
   (the *Runbook* section, once "When it stops", grows into "What happens").
2. The machine agent: part-down, disk-full, update-failed, each with its drill.
3. The control node's cases through the same table (machine-gone replaces `recovery:`, which
   stays as the default lines).
4. Permissions for the lines that name voters.
