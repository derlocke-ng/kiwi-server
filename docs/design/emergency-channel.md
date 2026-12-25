# Tor, Nostr and answers from the road (design, 22 December 2026)

Status: a proposal. Nothing of it is built.

Three ideas of [Autonomy and recovery](recovery.md) that are still open: a way to the machines when the
VPN is down, Nostr as one more place for messages, and who may answer when the control node asks
before it does something.

## What is there today

- The control node repairs what it reaches. A machine at another site is reached through a master.
- With [two masters](two-masters.md) the second one carries that traffic when the first is down.
- Messages go out by mail, ntfy and webhook (`notify.py`).
- The [runbook](runbook.md) knows `tell` and actions done at once. There is nothing in between.

## 1. The emergency channel over Tor

| What is down | Does Tor help? |
|---|---|
| The only master | yes: the control node reaches the machines at the other sites, and they learn the address of a new master |
| One of two masters | not needed |
| Both masters | yes |
| The Internet connection of a site | no |
| The control node | only a person with a controller, who reaches the machines without it |

What it takes:

- **SSH as an onion service on every machine**, with client authorization: only the control node and
  the controllers can connect. SSH still asks for its own key.
- **The rule about Tor at home.** Today Tor leaves only through the VPN ([onion.md](onion.md)). In this
  case the VPN is what is down. So Tor starts when the tunnel has been down for 10 minutes and stops
  when it is back. The Internet provider sees Tor for that time. This needs a switch per site, off by default.
- **A Tor client on the control node**, and one more path in `remote.reach`, tried last. The login is
  the same: SSH checks the machine's key as on every path.
- **"Where is my master?"** A machine without a tunnel asks the control node's onion service. The answer
  has the master's address and WireGuard key and is signed; the machine checks it with a public key it
  already has, and keeps the old address until a handshake with the new one.
- **The keys** come from the seed as those of the other onion services do, and keep their value at a new seed.

Tor carries SSH and this one question, no data of the apps. Effort: L. Test: two sites in the lab, the
master switched off, a new one installed at another address.

## 2. Nostr as a message channel

A private message (NIP-17) to the admins' public keys, sent to two or three relays.

| | ntfy | Nostr |
|---|---|---|
| Who can read the message | the ntfy server | only the receiver |
| What the server sees | topic, time, text | the receiver's public key |
| One server down | no message | the other relays have it |
| On the phone | the ntfy app | a Nostr app with notifications, or Kiwi |

What it takes: Schnorr signatures on secp256k1 and NIP-44 encryption in the control node. Python's own
library has neither, so this is a package more in its image. The network's own relay is not enough: it runs in the
network that is down, so at least one relay must be outside it. NIP-17 is still marked as a draft.
Effort: M.

## 3. Who may answer

A runbook line gets the action `ask`: the control node says what it would do and waits.

```yaml
- { case: machine-gone, for: "role:master", do: ask, then: restart, within: 60 }
```

- **Who**: the network's admins, with the login they have on the control page and in Kiwi. The audit log
  names who answered.
- **Where**: on the control page and in Kiwi. A mail or a message only says that a question waits:
  a link in it that acts would give the action to everyone who can read the mailbox.
- **No answer in time**: nothing is done, and the question stays on the page.
- **One answer counts**: the first. The control node looks again before it acts; a machine that is back needs nothing.
- **From the road without the VPN**: only with part 1, through the control page as an onion service.

`reinstall` stays out of it until its own drill exists. Effort: S to M.

## Order

1. `ask` in the runbook: useful alone, needs nothing of the other two.
2. The emergency channel, first for the control node's SSH, then the question for the master.
3. Nostr, if a person wants it instead of ntfy.

## To decide

| Question | Proposal |
|---|---|
| May Tor leave through a site's own connection while the tunnel is down? | a switch per site, off by default |
| Which relays outside the network? | the admin enters them; none is preset |
| May an admin's phone answer, or only the control page? | both: it is the same login |
