# Autonomy and recovery (design, 15 November 2026)

The owner's aim: a server infrastructure that nearly runs itself. Updates, backups, NBDE
(Network-Bound Disk Encryption: Clevis unlocks each disk at boot with Tang servers on the
network) and recovery happen without a person; people set the policy once and are asked only
where the decision is theirs. A home that burns down costs new hardware and a connection,
not the network.

## What runs by itself today

| What | How |
|---|---|
| OS updates | staged by the system, reboot in the machine's maintenance window |
| App updates | `kiwi-stack update` by timer (weekly) |
| Backups | every night, each machine to its backup servers; the network backup to the machines |
| NBDE | Tang servers; a machine's disk is unlocked when one Tang server answers. A rented master cannot reach a Tang server at home: the control node forwards it when it sees the master waiting (2.95.0) |
| A master that hangs | the control node powers it off and on at its hosting provider, when the fleet file allows it (2.93.0) |
| A RAM master after a power cut | `watch` applies its role again |
| A gateway node's routing | watched twice a minute and put back |
| A DNS server's blocklist (Pi-hole) | checked hourly, fetched again when empty |

## What does not, and the ladder

A master that is gone for good is not installed anew by itself, nothing reaches a node once
its master is gone, and a lost site is rebuilt by a person, step by step. Recovery is a
ladder; each rung is tried before the next, and each has an owner-set permission:

1. **An app**: systemd restarts it (today). Restoring its data from a snapshot: a person.
2. **A machine**: reboot it (a rented one through its hosting provider, built in step 2 below);
   install it anew and apply its role; its data is restored from its backup servers by
   itself (today, proven by `tests/drills/regenerate-vm.sh`).
3. **The master**: reboot at the hosting provider; install anew there; then a standby master or
   another hosting provider. The nodes follow (rung 4 of the steps).
4. **A site**: every machine of it anew, the first one first, data from the backup servers
   at another site.
5. **What holds the network** (the control node, the controllers): the network backup and the
   recovery key.

## Who decides: the runbook

The runbook (`recovery:` in the fleet file's defaults) says, per case, how long something must be
gone and what the control node may then do by itself:

```yaml
recovery:
  master: { after: 15, do: restart }     # minutes; tell | restart | reinstall
  node:   { after: 60, do: tell }
```

- `tell`: it is said on the control page (and by a notification, once there are any). The default.
- `restart`: a power cycle through the hosting provider. Destroys nothing.
- `reinstall`: install anew at the hosting provider and set up. Destroys the machine's disk, so it
  is a word of its own and never implied by `restart`.

The permission is the runbook itself: only someone who can open the secret store can change the
fleet file, and the control node can only act with what the secret store holds (the hosting
provider's API token). Guards that no runbook switches off: every act is written to the audit log;
the same machine is not acted on twice within an hour unless it answered in between (then the
act worked, and a new outage is a new one), nor more than three times a day; the
control node does nothing when it cannot reach the hosting provider or anything else outside,
since then it is the one that is cut off.

## The emergency channel: Tor

Today every machine finds the others through the master. With the master gone, the control
node cannot reach a node at another site, and a node cannot learn where a new master is.

Every machine and the control node get an onion service for SSH and the control API. The
onion keys are derived from the network's seed, so the control node knows every machine's
onion address without asking it, and client authorization lets only the network's controllers
connect at all. No port is opened anywhere; Tor is slow, so it carries control traffic
only, never data.

- The control node reaches a machine over Tor when the VPN path fails (the last resort of
  `remote.reach`).
- A node whose tunnel has been down for some minutes asks the control node's onion service where
  its master is now. The answer is signed with the network's key. A new master's public IP
  address and WireGuard key reach every node without a visit.
- Two sites that lose their master at once: each node still reaches the control node (at
  any site, or the owner's own controller); it installs a new master at the hosting provider and
  says so.

## A site is gone

Before: backups at another site, the network backup at another site or on a controller, the
recovery key on paper. `kiwi-server recovery` checks the first two. After: new hardware and
a connection; install media from the control page, set up, the data is restored. The order
(what holds the network first, then the master if it was there, then the machines with
data) is what the Recovery area lists.

## Steps

1. The Recovery area with its readiness check, rebuilding a lost machine from Kiwi Server and the
   control page. Built in 2.95.0 (`kiwi-server recovery`, [recovery.md](../recovery.md)).
2. The runbook, and the control node rebooting a master at its hosting provider by itself. Built
   in 2.93.0; 2.95.0 adds the Tang server forwarded to a master that waits at boot.
3. `reinstall` for a master; the same for a rented node.
4. The emergency channel: onion SSH on every machine, the control node's fallback.
5. Nodes ask the control node over Tor for their master and switch by themselves.
6. A standby master; a site rebuilt in one go from generic install media and a join token.

Notifications are built (2.108.0): mail, ntfy and a webhook, for a machine or app that is
unreachable, a problem a machine reports, and what the control node did by itself
(`notify.py`, `health.py`; [control.md](../control-reference.md#the-status-page-and-notifications)).
Open: a Nostr message as one more place; who may answer an `ask` from a phone. Both, and step 4,
are looked at in [Tor, Nostr and answers from the road](emergency-channel.md).
