# A spare control node (proposal, 22 December 2026)

The owner, 18 December 2026: "I hate it when I'm somewhere and something fails and I can't do anything, just sit there and
wait till I come home". Backlog 16. **Nothing of this is built; it waits for his yes.** It replaces the plan in
[authority.md](authority.md), section 5, for a control node at home: no vote, no takeover by itself.

## Today

The machines and their apps go on without the control node. What is missing until it is back: the control page, Kiwi's view
of the network, status checks and notifications, updates, and every repair that is a button on the page.

- **With Kiwi Server on a computer** a person can go on: it is a controller with its own copy of the network data.
- **With only a phone** nothing is left. The way back is a new machine with the starter stick and *Restore network*
  ([recovery.md](../recovery.md)), which needs somebody at the place, and the network backup is up to a day old.

## The proposal

One more node of the network keeps the control node's work ready. A person starts it there with one button.

1. **A spare.** *Keep a spare control node on…* on the control node's page names a node, best at another site. That node runs
   the same container. It takes no jobs, checks nothing and sends no notifications.
2. **Its data is current.** After each change the control node sends it the network data as it sends it to a controller
   (`controlsync.py`): the secret store encrypted as it is, the network file encrypted for the store's recipients. The spare
   cannot read either until somebody logs in with the control page's password.
3. **Its page** has one screen: which control node it is the spare of, when that one was last heard, how old the network data
   is, and *Take over*.
4. **Taking over** asks for the page's password. The spare then
   - tries to reach the control node. If it answers, the page says so and offers *Move the control node here*, which ends the
     work there first,
   - raises a number in the network data that every copy carries (`control_term`),
   - becomes the control node in the network data, and applies it to every machine it reaches: they report to it from then on.
5. **The old one comes back.** It asks the spare and the masters for the number before it does anything. A higher one means it
   was replaced: it runs as the spare then. Changes it had and did not send are shown, not merged by themselves.
6. **One name.** `control.DOMAIN` leads to the control node, wherever it is. The names of today (`control.damson.internal`) go
   on working. Kiwi, the desktops and the machines get the new name with the release that brings this; after a takeover
   nothing has to be set on a phone.

## What it does not do

- **Nothing takes over by itself.** Two control nodes that both think they are the one would both apply. A person looks first.
  The network runs without a control node for days, so the minutes do not matter.
- **It does not unlock disks by itself** where the control node does that (its Tang server). A machine that restarts meanwhile
  waits for its LUKS password, or asks the second Tang server ([encryption.md](encryption.md)).
- **It is no copy of the control node's memory.** The history of status checks, the audit log and finished jobs stay behind.
  The audit log is worth copying and comes with step 2.

## Security

The spare holds what a controller holds: encrypted data and nothing that opens it. Two machines now show a login to the control
page, on the VPN only, with the same limits on tries. Where the control node opens its store by itself at boot (its disk is
encrypted), the spare does **not** until it took over.

## Steps

1. The name `control.DOMAIN`, and machines, desktops and Kiwi that use it. Useful alone: a moved control node keeps its address.
2. The spare: the setting, the data after each change, its one screen.
3. Taking over, and the old one that comes back. Drill on the test network: the control node's machine off, everything done
   from a phone on mobile data, then the machine on again.

Each step is a release of its own. Step 1 needs a release of Kiwi.

## To decide

- **Is a button enough,** or should the spare take over by itself after a time? Proposed: the button.
- **Which machine** in the owner's own network: the backup server at the other site, or the cloud node at home? Proposed: the
  one at the other site, since a power cut or a dead line at home takes both machines there.
