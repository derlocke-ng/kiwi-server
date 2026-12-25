# A spare control node

The owner, 18 December 2026: "I hate it when I'm somewhere and something fails and I can't do anything, just sit there and
wait till I come home". Backlog 16. **Built.** It replaces the plan in [authority.md](authority.md), section 5, for a control
node at home: no vote, and only a person starts a takeover. How to use it: [Control reference](../control-reference.md#a-spare-control-node).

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
   cannot read either until somebody logs in with the network password. A job writes these files one after the other, so
   while one runs the spare gets them as they were when it began, and with them what the control node keeps beside them (who is
   being offboarded). A rotation tells the spare before it makes anything new, and again before a machine has only the new keys or passwords.
3. **Its page** has one screen: which control node it is the spare of, when that one was last heard, how old the network data
   is, and *Take over*.
4. **Taking over** asks for the network password. The spare then
   - asks the control node over SSH. If it answers it hands over: it stops, and its newest data comes along. While a job runs
     there it refuses, unless the person says to go on without its newest changes,
   - refuses what a newer release wrote in a form it cannot read (`control/data-shape`), and a network file that does not load.
     The control node, stopped for the handover, starts again. This also holds with *without its newest changes*,
   - writes the data beside its own, whole, and then one small file that decides (`control/charge`): it is the control node,
     with a higher number than any before,
   - puts the data in its place, tells the one before, and starts as the control node. The network file names it then, and the
     masters take the new names with their agents' next report (names.md) or an apply: `control.DOMAIN` leads there.
5. **The old one comes back.** It asks the other machine and the masters for the number before it does anything. A higher one
   means it was replaced: it runs as the spare then. Changes it had and did not send are kept and shown, never merged. Until it
   has asked it answers no program, and once it knows it says who is in charge (409 `not-in-charge`): a phone that still reaches
   it changes nothing there.
6. **One name.** `control.DOMAIN` leads to the control node, wherever it is, and is its only name: Kiwi, the desktops and the
   machines use it, so after a takeover nothing has to be set on a phone. The spare's own page is `control-spare.DOMAIN`. Its
   certificate has both names already, and the machine agents know its addresses. After a takeover the two names change places in
   the same moment, so whoever reaches the wrong machine at one of them finds the control node at the other.

## Never two, never none

Each of the two machines keeps `control/charge`: its role, a number, and whose number it is. The higher number counts.

| When | What holds |
|---|---|
| the spare loses its power before the file is written | it is the spare as before. The control node, stopped for the handover, starts again once the spare answers that no takeover runs there (it asks every 10 s), by its own timer after 15 minutes at the latest |
| it loses its power afterwards | its next start puts the data in its place and goes on as the control node, once somebody logged in where the store does not open at boot |
| and it stays off longer than those 15 minutes | the one before starts again and works on. When the spare is back, it is the control node, with the data of the handover. What was changed in between is kept as changes that never came, and shown |
| the one before was off, or its line was cut | it starts nothing until the other machine says that it is the spare, or every master says that it knows no higher number |
| neither can be reached | nothing starts by itself on either. A person's jobs run, and *Other is off…* is for a person who has looked |

- **A confirmation counts five minutes** (`charge.LEASE`). So a control node that is cut off stops its automatic jobs five
  minutes later. The one that took over waits six minutes from the moment a master, or for want of a master itself, has the new
  number. When the one before handed over, there is no wait.
- **The masters keep only the number.** They are rented machines: a number more than 1000 above the known one is not believed.
  A master that lies below that can stop automatic jobs, but only while the spare is silent too.
- **A higher number once heard stays.** A master in RAM forgets the number at its reboot, and the one that held it may not
  answer: the replaced control node still does not act again. The number goes when this one's own is higher, when a person says
  the other is off, or when the spare itself answers "spare", over the network's CA: a master that lies stops nobody for good.
- **The machines get no lock of their own.** One that refuses orders because it missed a number would be cut off from both. They
  ask the control node first, then the spare; the one that is not in charge answers 421 and they go on to the next.
- **With only two machines and no master** a cut between them cannot be told from a machine that is off. Then a person's word is
  the only one there is.

## What it does not do

- **Nothing takes over by itself.** Two control nodes that both think they are the one would both apply. A person looks first.
  The network runs without a control node for days, so the minutes do not matter.
- **It does not unlock disks by itself** where the control node does that (its Tang server). A machine that restarts meanwhile
  waits for its LUKS password, or asks the second Tang server ([encryption.md](encryption.md)).
- **It is no copy of the control node's memory.** The history of status checks, finished jobs, install media and
  exported personal data stay behind (`spare.STAYS`, each with its reason). Every other file of its folder goes along, the audit
  log among them, also one that a later release adds.

## Security

The spare holds what a controller holds: encrypted data and nothing that opens it. Two machines now show a login to the control
page, on the VPN only, with the same limits on tries. Taking over needs that password also where it is set to emergencies only:
a takeover is one, and the accounts may be down with the machine. Without a login the spare
says that it is one, its name and how old its copy is (`GET /api/spare`), and which machine is in charge (`GET /api/charge`: the
two machines ask each other that). How a takeover goes is for who started it. Where the control node opens its store by itself at boot (its disk is
encrypted), the spare does **not** until it took over.

## Steps

1. The name `control.DOMAIN`, and machines, desktops and Kiwi that use it. Useful alone: a moved control node keeps its address.
2. The spare: the setting, the data after each change, its one screen.
3. Taking over, and the old one that comes back. Drill on the test network: the control node's machine off, everything done
   from a phone on mobile data, then the machine on again.

The drill is `tests/drills/control-takeover.py`.

## To decide

- **Is a button enough,** or should the spare take over by itself after a time? Built: the button.
- **Which machine** in the owner's own network: the backup server at the other site, or the cloud node at home? Proposed: the
  one at the other site, since a power cut or a dead line at home takes both machines there.
