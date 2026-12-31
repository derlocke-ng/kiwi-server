# Desktops and Kiwi Agent (design, 28 Nov 2026)

Partly built: the machine agent on desktops reports (2.329.0; the machine agent is the background
service that reports and runs jobs, on a desktop as on a machine); the Devices area shows each
desktop with the machine whose hardware it runs on; the profile (CA, VPN, DNS mode) and the two
jobs (2.330.0), the one-time code on the install stick (2.332.0) and the join code (2.336.0). The
Clevis policy per desktop is built (2.331.0). What the owner asked for at the move (28 Nov): see which desktops run, and push what they
need. It builds on the machine agent of the machines, the Access rules, the NBDE design
([unlock.md](unlock.md), "Desktops"), and [ui.md](ui.md) ("Desktops": managed through the control
node's API, not by a second tool).

## What a desktop is

**The installed system, not the hardware.** This PC's Bluefin, the workstation's Bluefin-DX, a
pentest system on a portable SSD, a laptop's Debian. Each has a signing key of its own, made when it
enrols. A pentest SSD booted on the workstation shows as "pentest-1, on lemonaide's hardware";
booted on a laptop, the same desktop on other hardware.

**The hardware** is known by a sum of its board's id (`/sys/class/dmi/id/product_uuid`, read as
root), salted with the network's seed id, so the sum means nothing outside the network. The
machine agent on the machines reports the same sum. The control node puts the two together: which
system runs on which hardware now.

## What its machine agent does

A script and a systemd timer, as on the machines. Nothing listens on the desktop.

- **Enrols** with a link from the control page or Kiwi Server, at home or over the VPN: the same
  kind of link as a controller invite or a phone's. It gets its name, the control node's address and
  the network's CA, and makes its [signing key](#its-signing-key).
- **Reports** every minute, signed with its signing key: the hardware's sum, its system and
  version, how long it has run, whether its VPN is up and in which mode, whether its disk is bound
  to Tang servers, its pending updates. Offline (away, no VPN), it reports when it is back.
- **Pulls its profile** from the control node and applies what changed: the CA in the system's
  trust store, its VPN connection in NetworkManager, the DNS mode (DNS only, or all traffic
  through the VPN; trusted networks with a gateway node), its Clevis policy. A profile is signed for
  this desktop with a key of the control node's, as jobs are.
- **Takes jobs**, as the machine agent on the machines does: `update` (rpm-ostree on Bluefin and
  Silverblue, apt on Debian and Kali), `profile` (apply the profile now).

## Its signing key

A key pair (ECDSA, P-256) that the desktop makes itself. The private half never leaves it
(`/etc/kiwi-client/sign.pem`, root only); the control node keeps the public half in the secret store
and checks every report and every request for the profile or a new agent with it. Nothing of it
derives from the network's seed.

| Step | Cut after it |
|---|---|
| 1. The enrolment code is used: the control node makes a one-time key, good for a day, writes the store to the disk and gives it out with the install script | the code is used up: make another one. The desktop's pair from before, if it has one, still counts |
| 2. The desktop writes the one-time key (`first`) | its agent goes on with step 3 at its next start |
| 3. It makes a new pair (`sign.next`), on the disk before anything is sent | the same pair is used again |
| 4. It sends the public half, signed with the one-time key | it sends it again |
| 5. The control node keeps the public half in place of the one before, the one-time key goes, the store is written to the disk, then it answers | the desktop sends the same public half again: it counts already, and the answer says so |
| 6. The desktop drops `first`, and `sign.next` becomes `sign.pem` | without `first`, `sign.next` is the one that counts: its next start puts it in place |

So the pair from before counts until the control node has the new one, and at no moment are there
two. A one-time key that is used up, too old or from before a rotation of the service secrets is
refused; the desktop then keeps the pair it has, or says that it needs an enrolment code.

## What the control node's answers are signed with

A key pair of the control node's (ECDSA, P-256), one for all desktops. It signs a desktop's profile,
its jobs and a newer agent, each together with the desktop's name. The desktop keeps the public half
(`/etc/kiwi-client/answers.pub`): the install script brings it, and a new one comes with the profile.
Without it, or with a signature that does not match, the desktop takes nothing.

The private half is a file of its own, encrypted for the network password and the recovery key.
It is open in the control node's memory while the store is open. The file lies in two places:

- `control/answers.age`, the control node's own. It counts while it opens. The spare control node has it
  too.
- `secrets/answers.age`, a copy in the secret store, for a network backup. Every controller has it with
  the store, and none can open it.

A controller writes the store, so it could put another pair there. The control node does not take it:
which pair is the one of now says its own file. It puts its pair back into the store, the audit log
says **Signing key refused**, and no profile that names another pair is signed.

| What changes | Order | Cut in between |
|---|---|---|
| Nothing yet: the first desktop | the control node makes a pair; the store is written to the disk before a script or profile names it | the store is as before: the pair is noted in it again |
| A new seed | [Rotating the service secrets](rotate-seed.md#a-desktop) | there |
| The network password | both files for the old and the new password; the store's keys in one step; then both for the new one only | one of the two passwords opens the store, and the files with it |
| The network password, set on a controller with SSH | the controller sends the store; the control node writes its own file for the new password, then closes | the next login opens that one and puts it back into the store |
| The recovery key | both files for the old and the new one; the store's keys; then both for the new one only | one of them opens all |
| Hybrid keys for the store | the store's file for the new keys, in memory; the store moves in one step; then the control node's own | before the move its own opens, after it the store's |

A file that does not open at a login (the machine had no memory left for `age`) is kept as
`control/answers.age.before-…` and tried again at every login.

When no key that opens the file is there (a controller set another password while the control node was
off, and its disk is not encrypted), the control node makes a new pair, its log names the desktops, and
each needs an enrolment code. The same when a network backup from before the last rotation is restored on
another machine.
A desktop keeps working meanwhile: it only takes no profile and no job.

## Pentest systems

A pentest system is a desktop in a VPN group of its own (Access rules): out to the Internet, and
nothing at home except what is allowed for it. Its disk is never unlocked automatically: no switch
Tang server, its LUKS password only. A lost SSD: **Remove** on the control page takes it off the VPN
and takes its signing key away.

## On the control page and in Kiwi Server

The Devices area gets a table of the desktops: name, the hardware it runs on now, its system, last
report, VPN, updates. A desktop's page has **Update OS** and **Apply profile**, both jobs, and
**Remove**.

## Two kinds of desktop (the owner, 28 Nov 2026)

- **Personal**: its person is its admin (in `wheel` or `sudo`), as on the owner's desktops and
  pentest systems. The network keeps its VPN, CA, disk and updates; the person decides the rest.
- **Managed**: a company's desktop (a managed desktop). Its people log in with their own account
  and have no admin rights; the network decides what is installed (a browser, office, the
  company's tools) and how the desktop is set. `kind: managed` in the desktop's block.

Only a managed desktop is restricted. On a personal desktop the network takes nothing away: its
kill switch, for one, is its person's to set.

## Accounts, as a domain does (managed desktops)

What Windows does with its domain, and Fedora's world with FreeIPA: a person logs in to any of
the company's desktops with one account, and the network says who may log in where and who is
an admin there.

- The accounts are the network's own: Kanidm, which the `accounts` app runs already. On a
  managed desktop the machine agent sets up Kanidm's desktop component (`kanidm-unixd`: logins
  through PAM and NSS, kept for when the desktop is away from the network).
- Kanidm's account groups decide: members of the network's `admins` get sudo on its managed
  desktops, everyone else does not; an account group per desktop or site says who may log in there.
- FreeIPA was looked at: the standard on Fedora (SSSD, sudo rules held centrally, Fleet Commander
  for GNOME), but it brings its own directory, Kerberos and a second CA beside the network's.
  Kanidm is in the network already.

## Policy, as group policy does (managed desktops)

The profile carries the desktop's policy, and the machine agent applies it as root, as it does the
CA and the VPN:

- **Software**: the apps it has (Flatpak: a browser, LibreOffice, …) and that nothing else can be
  installed by its people (polkit: installing is for admins only); the network's own apps through
  kiwi-updater's catalogs.
- **The desktop**: GNOME's settings, and the ones its people may not change (dconf keys and locks:
  screen lock, updates, extensions).
- **The browser**: the network's CA, the start page, allowed extensions (Firefox's and Chromium's
  policy files).
- The machine agent reports what differs from the policy; the Devices area shows it.

## Install media

`kiwi-server client iso FLEET NAME --system silverblue|bluefin|bluefin-dx`: Fedora's installer
with a kickstart that installs the chosen OS image straight from its registry (`ostreecontainer`:
Silverblue from quay.io/fedora, Bluefin and Bluefin-DX from ghcr.io/ublue-os), on an encrypted
disk. When the network keeps the LUKS password, the installer and the agent's profile get the
same password. For a new desktop it has four groups of five characters separated by dots.
With `disk_key: own` the person types their own password at installation and the media carry no password.
The install media carry a one-time enrolment code, which the first start spends: the machine agent,
the profile, for a managed desktop the accounts. The Silverblue drill
(`tests/drills/desktop-silverblue-vm.sh`) installs the same way already. NixOS later: the machine
agent as a NixOS module.

## Where the code lives

- The machine agent (the script on the desktop): kiwi-server's `clientagent.py`, served by the
  control node. It moves to [kiwi-agent](https://github.com/derlocke-ng/kiwi-agent) and comes back
  into kiwi-server vendored, as kiwi-stack does.
- Kiwi Agent, the app on the desktop: [kiwi-agent](https://github.com/derlocke-ng/kiwi-agent),
  made from kiwi-template, installed and updated by kiwi-updater. It shows what the machine agent
  says and offers its admins Enrol, Bind, Update OS and Unenrol.

## Build order

1. ~~The machine agent and the enrolment on the VMs of the desktop drills.~~ (2.329.0-2.330.1)
2. ~~The desktops in the Devices area, with the hardware each one runs on.~~ (2.330.0)
3. ~~The profile: CA, VPN, DNS mode; the jobs.~~ (2.330.0)
4. This PC, Bluefin-DX on the workstation, one pentest SSD, the laptops.
5. ~~The Clevis policy per desktop~~ (2.331.0), proven on the Debian VM.
6. The install media for Silverblue, Bluefin and Bluefin-DX.
7. Managed desktops: ~~the accounts (kanidm-unixd), the apps and who installs~~ (2.332.0,
   tested against stand-ins), then on a Bluefin VM; then GNOME's settings and locks, a person's
   own installs (malcontent), the browser's policy.
8. The machine agent's script into kiwi-agent; the control page's switch for a desktop's automated
   unlocking.
