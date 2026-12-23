# Security

What protects your network, what you have to do yourself, and where the limits are.

## What you keep safe

- **The recovery key**, on paper. With a network backup it opens everything. Nobody can give you another one.
- **The control page's password.** Make it long: at least 12 characters.
- **Install media.** A machine's USB stick or ISO file holds that machine's passwords, and starting from it erases a disk. Label it, and
  delete it when the machine is installed.

## Built-in protection

- **One exposed machine.** The Internet reaches only the master, and there only the VPN and SSH with keys. No site's router needs an open port.
- **Encrypted disks.** A machine whose disk is not encrypted gets no passwords or keys, unless you accept that for this machine.
- **Encrypted backups.** They are encrypted before they leave a machine, and a machine cannot delete its old ones.
- **Encrypted keys.** The network's passwords and keys are one encrypted file, the *secret store*. It opens into memory only.
- **Updates**, every day, with a restart in the hours you allow.
- **A record.** The audit log, under *Activity*, says who changed what.

Connections between the machines and to your services can also withstand a future quantum computer, where both sides support it. New networks
encrypt their secret store that way too.

## How an encrypted disk unlocks

A machine that restarts at night needs its disk unlocked, and nobody is there to type. So machines do it for each other: at boot a machine asks
a small *Tang server* on another machine of yours. If that one answers, the disk unlocks. A stolen machine finds no Tang server and stays locked.
This is network unlock, known as NBDE (Network-bound disk encryption).

Open **Disk unlock** on the control page. It shows which machine unlocks which, and has:

- **Set up**, if machines of yours could unlock each other and do not yet
- a switch for each machine, to turn this off when it is stolen or when you want to type the password yourself

If no Tang server answers, the machine shows *Waiting for unlock*, and you press **Unlock disk** on its page.

After a power cut at a site all its machines are off at once. The page says which one then needs its password from you.

## Admins

Each admin logs in to the control page with their own account (the accounts' group `admins`, with its second factor); the
audit log names them. Controllers lists them with their last login; **Add admin…** makes one. The network password
stays as the emergency login: with **Network password · Emergency only** it works only while the secret store is closed
or the accounts are down, and each use is in the audit log.

The audit log also has who logged in to a machine by SSH, and which programs they ran there with `sudo`. It names the
controller and its person. The [security reference](security-reference.md#ssh-logins-in-the-audit-log) says
how, and names its limits.

## Keys that may be known

If a phone, a computer or a machine is lost or stolen, remove it first and then rotate the keys it knew: **Controllers**, the ⋮ at the lost one,
**Lost or stolen…**. [Recovery](recovery.md) has every case.

If you told somebody a machine's or a desktop's LUKS password, so that they could type it at the machine, give it a new one afterwards:
its ⋮ menu, **New LUKS password…**. It goes on running.

## If you run it for a company

[For companies](companies.md) says what the GDPR, NIS2, DIN SPEC 27076 and others ask for, what your network already covers, and which papers it
writes for you.

How long the network keeps logs with people's names in them is a setting under *Network settings*:
[How long logs are kept](security-reference.md#how-long-logs-are-kept).

## The limits

- Nobody independent has audited Kiwi yet. One developer makes it, with the help of AI.
- Whoever has your unlocked phone and can open Kiwi on it can manage the network.
- While the control node runs, its memory holds the network's keys. That is why it belongs at your own site and never on a rented server.
- Your hosting provider can see the rented server. It holds the VPN's keys but none of your files.

## Report a problem

Found a weakness in Kiwi itself? Report it privately: [how](https://github.com/derlocke-ng/kiwi-server/blob/main/SECURITY.md). Only the
newest release gets fixes.

## More

The secret store, SSH, TLS settings, and the list of components in each release: [Security in detail](security-reference.md).
