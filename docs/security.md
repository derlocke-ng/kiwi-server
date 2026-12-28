# Security

What protects your network, what you have to do yourself, and where the limits are.

## What you keep safe

- **The recovery key**, on paper. With a network backup it opens everything. A new one, made on a controller, opens none of the older network backups.
- **The network password.** Make it long: at least 12 characters.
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

- *At boot* for each machine: *Automatic*, *Planned restarts* or *On demand* (then it waits for you after a restart)
- *Pause automatic unlock* for the whole network, and a switch for each Tang server
- in each machine's row its Tang servers, *Required responses*, *Boot SSH* and *Reboot on Tang loss*

If no Tang server answers, the machine shows *Waiting for unlock*, and you press **Unlock disk** on its page.

For a reboot while nobody is there, a machine with a TPM 2.0 can unlock its own disk once: *Self-unlock*. You turn it on before that reboot,
for some hours at most, or for its updates (its *Settings*, *Disk unlock*, **Self-unlock for updates**). Whoever gets the machine while it is on
can read its disk and keep its key, so it is off by default. The [security reference](security-reference.md#self-unlock) has the details.

After a power cut at a site all its machines are off at once. The page says which one then needs its password from you.

## Admins

Each admin logs in to the control page with their own account (the accounts' group `admins`, with its second factor); the
audit log names them. Controllers lists them with their last login; **Add admin…** makes one. The network password
stays as the emergency login: with **Network password · Emergency only** it works only while the secret store is closed,
the accounts are down or no admin has logged in with an account yet.

An emergency login belongs to a person, too. After the password the page asks **Who are you?**, and everything done in that
login stands in the audit log as *emergency (mira)*. Any name is taken, so nobody is locked out; one that is no known admin is marked *unknown
name*. The other admins are told at once. The Overview shows the login until mira, logged in with her own account, says **That was me** or
**Not me**: until then the name is only what somebody typed.

The audit log also has who logged in to a machine by SSH, and which programs they ran there with `sudo`. It names the
controller and its person. The [security reference](security-reference.md#ssh-logins-in-the-audit-log) says
how, and names its limits.

## What each role may do

An account's group at the accounts gives its role. Set it under **Accounts**, the ⋮ of the person: **Make admin…**, **Make operator**,
**Make viewer** or **Take role away**. Each role can do all that the one before it can.

| | Viewer (`viewers`) | Operator (`operators`) | Admin (`admins`) |
|---|---|---|---|
| See machines, services, devices, access rules, backups, the audit log | yes | yes | yes |
| See how a job ended | yes | yes | yes |
| Start, stop and retry jobs: check, apply, restart, power off, wake, unlock, back up now | | yes | yes |
| Read a job's log | | yes | yes |
| Update machines, firmware and the control node | | yes | yes |
| Change settings, machines, devices, access rules, linked networks; restore a backup | | | yes |
| See and change accounts, groups and invites | | | yes |
| Manage controllers, the network password, the secret store; rotate keys | | | yes |
| See or download a secret: passwords, logins, install media, the network's data | | | yes |

Roles count for phones and computers from the first person you set there. Before that, every phone needs Kiwi v0.1.407 or newer.

The control page shows people only what their role may do. Each time a secret is shown or downloaded, the audit log names
the person. A phone or computer that manages the network has the role of the person set for it under **Controllers**.

What a role does not do:

- **It takes back nothing already read.** Whoever was an admin knows what they saw. If you do not trust them any more, rotate the keys:
  **Controllers**, the ⋮ at their phone or computer, **Lost or stolen…**.
- **A change needs a moment.** A role changed in the accounts app itself counts within ten minutes, or within an hour when that person
  was away. Changed on the control page it counts at once.
- **While the accounts are down,** viewers and operators keep their role for twelve hours, admins for seven
  days. After that, log in with the network password or the recovery key.
- **A log can hold a secret.** An app that writes a password into its log shows it to operators too.
- **A shared computer** counts as an operator's at most, unless an admin turns on **Admin here** for it.

## The control page locks

After 5 minutes without a click or a key the control page locks ([how](control-reference.md)). It does not replace the screen lock of your
computer: lock that too when you leave it.

## Keys that may be known

If a phone, a computer or a machine is lost or stolen, rotate the keys it knew and remove it: **Controllers**, the ⋮ at the lost one,
**Lost or stolen…** (*Rotate keys*), then **Remove…**. [Recovery](recovery.md) has every case.

If you told somebody a machine's or a desktop's LUKS password, so that they could type it at the machine, give it a new one afterwards:
its ⋮ menu, **New LUKS password…**. It goes on running.

A machine's LUKS password can be one of your own, 12 characters or more: type it there. Leave the fields empty and one is generated. For a
machine that is not installed yet the entry is **LUKS password…**, and its first apply puts yours on the disk.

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
