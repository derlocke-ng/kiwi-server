# Recovery in detail

Everything, with the commands and settings. The short page for everyday use: [Recovery](recovery.md).

This page is about disaster recovery, the day something is lost: an app's data,
a machine, the master, a phone, a controller (a computer that manages the
network), or a whole site. For each case it lists what happens automatically and
what you do: in Kiwi Server, on the control page and in a terminal.

Look before anything breaks. The **Recovery plan** area has a report, *Readiness*,
that says whether you could restore your network today, and what is missing:

- On the control page: **Recovery plan** in the menu, under Recovery.
- In Kiwi Server: **Recovery plan** in the sidebar, under Recovery.
- In a terminal:

```bash
kiwi-server recovery ~/kiwi/fleet.yaml
```

The report reads only what is on your controller or control node: the fleet
file, the network's state file and what the machines said at the last status
check. It contacts no machine. A green line is ready, an amber line is a gap and says
what to do, a grey line is something the report cannot tell from there.

## What the report checks

| Check | A gap when |
|---|---|
| The network backup | no network backup was made, or the newest is older than 14 days. `kiwi-server backup` notes where and when it stored one; so does **Backup to file** on the control page. |
| Each machine that keeps data | it has no backup app, no backup server, a backup server that is only itself, or a backup server that does not list it as a backup client. After a status check: its last backup is older than 36 hours. |
| Each machine's restore test | the last test of one of its apps failed, its newest test is older than 14 days, or it was applied more than 14 days ago and has not tested a restore yet. A question mark: `backup.restore_test` is off, the machine was not applied since it was turned on, or an app had no room to be tested ([Restore tests](backups-reference.md#restore-tests)). |
| An encrypted disk | all its Tang servers are on one other machine. If that machine is lost, the disk waits at its next boot until someone types its LUKS password. |
| The master | the network has no copy of its VPN state, or it runs in memory and nothing applies its role after a reboot. The report also says whether it can be installed again from here. |
| The master's public endpoint | it is an IP address, and the network has only this master or a machine at another site. With another IP address later, no machine and no device finds the master. Point a DNS name at it, set the name as the master's *Public endpoint* and apply every machine while the master still answers. |
| The control node | two masters are in use and it is on the VPN of one of them only (`vpn-client` instead of the `mesh` app). When that master is Unreachable, desktops, phones and people's browsers lose the control page. With the mesh app it is on the VPN of both. |
| The secret store | besides the recovery key, only one controller or control node can open it. |
| The recovery key | never a gap, a question mark until you tried it, and again a year later. **Try…** takes the key you kept and says whether it is this network's. |

**Try…** only compares: it opens nothing and changes nothing but the day it says from then on. A new recovery key counts as
not tried. In a terminal, the key is asked for:

```bash
kiwi-server recovery ~/kiwi/fleet.yaml --try
```

Under the scenarios, *Ways in* lists each key and password, what it opens and where to look it up: the recovery key, the
network password, the controllers, the LUKS passwords, and the logins of machines and apps. It shows none of them.

A machine keeps data when one of its apps declares something to back up:
Nextcloud, Vaultwarden, Immich, Paperless and the others. The VPN state of
the master is kept by the network itself, not by a backup.

## An app's data is wrong or was deleted

**Automatic.** Every machine with the backup app backs up its data every
night, to its backup servers. Nothing is restored automatically.

**What you do.** For one file, look in the app itself first: Nextcloud, Immich
and the others keep their own trash and versions. For a whole app as it
was on an earlier day, restore that app from its backup of that day. What it has now
is replaced.

- In Kiwi Server: the machine's page, **Restore…**, then **Restore** at a
  time.
- On the control page: **Backups**, then **Restore** at the machine.
- In a terminal:

```bash
kiwi-server backups ~/kiwi/fleet.yaml papaya vault --restore --at "2026-11-12 18:00"
```

More in [Backups](backups-reference.md#restoring).

## A machine is lost or was replaced

**Automatic.** Nothing reinstalls it, and the other machines
keep running. Once it is installed anew and set up, a machine with backups
on another machine or offsite restores its data automatically unless its *Restore after rebuild* is *hold*,
then backs up as before. Every other machine starts empty.

An app with a [warm standby](backups-reference.md#warm-standby-for-an-app) (kept ready on a second
machine) starts there when you say so: *Start on NAME* on the lost machine's page, or
`kiwi-server switchover fleet.yaml APP --gone`
([how](backups-reference.md#when-its-machine-does-not-answer)). What was written after its last
replica, a minute old normally, is lost. Any other app needed before the rebuild comes from the
machine's newest backup onto another machine of its kind: `kiwi-server move fleet.yaml APP DEAD
OTHER --gone` ([backups.md](backups-reference.md#from-a-lost-machine)). What came after that
backup is lost.

A lost backup server (the backup-server app) with an offsite copy gets its repositories back
from that copy automatically, once it is installed anew and set up, and then restores its own apps
([backups.md](backups-reference.md#an-offsite-copy)).

**What you do.** Install it anew under the same name: make its install
media, start the machine from them (its disk is erased), then set it up. The
new installation's SSH key is taken as the machine's.

A machine that still answers, and is installed anew on purpose, should back up
its data first: it gets back what its last backup holds, and backups are made
once a night. *Back up now* is the first thing its page offers; in a terminal:

```bash
kiwi-server backups ~/kiwi/fleet.yaml papaya --now
```

Do not take a machine down on the day and hour of the maintenance window
(`updates`, Sunday 03:30 unless you changed it): the others may reboot then,
and one whose Tang server is on the machine you took down would stay
Waiting for unlock.

- In Kiwi Server: the machine's menu, **Rebuild…**: **Make…**, start the
  machine, **Set up**.
- On the control page: the machine's page, **Rebuild…**, with the same steps
  as for its first install.
- In a terminal, first the install media:

```bash
kiwi-server build ~/kiwi/fleet.yaml papaya
```

Then, when the machine is installed and on again:

```bash
kiwi-server next ~/kiwi/fleet.yaml papaya
```

A machine that gets its IP address from its router (by DHCP) is set up at the
address it has now: `kiwi-server apply <fleet> papaya --ssh core@<its address> --new-host-key`.

A machine that only waits at boot with a locked disk (Waiting for unlock) is
not lost. **Unlock disk** on its page, or `kiwi-server unlock <fleet> <machine>`.
When the machines with its Tang servers are gone, `--manual` types its LUKS
password ([Security](security.md)).

## The master is lost

**Automatic.** The machines on site keep running and keep their data. Until
the master is back, nothing reaches them from outside, and your devices have
no VPN. A master that runs in memory gets its role back automatically after a
reboot, when a control node or a timer on your controller watches it
(`kiwi-server watch <fleet> --timer on`). The network keeps a copy of the
master's VPN state: a master that is set up again knows every device and
machine, so nobody needs a new WireGuard config.

**What you do.** For a replacement at netcup, first set `vps.server` in the
fleet file to the replacement server's number. Change the master's public IP
address too if it changed. Check both in the question before you confirm.

A master at a hosting provider that kiwi-server installs at
(netcup) is installed again with one button. An install on disk erases everything
on that server. A master in RAM starts from its OS image and only erases a configured
scratch disk (`ram.scratch_disk`).

- In Kiwi Server: the master's menu, **Rebuild…**, **Install…**
- On the control page: the master's page, **Rebuild…**,
  **Install at netcup**.
- In a terminal:

```bash
kiwi-server next ~/kiwi/fleet.yaml sorbet --install-again
```

Another master is installed from its install media, as a machine above: at a
hosting provider, upload them as an ISO file and start the server from it.

A new server with another public IP address: change the master's address in
its settings first. Your devices and your machines reconnect automatically only
when that address is a name (`vpn-server.wg_host`) that you point to the new
server: a machine looks every minute where the name points and connects there
(since 2.335.0; before, a machine's VPN client took no name at all). With an
address in place of a name, each device needs its WireGuard config again and
each machine its WireGuard config again (`enroll --existing`) and an apply.

**Before it happens: a standby master.** A second machine can take the master's
place while it is Unreachable: the same master, with its own disk and address.
Write it under the master in the fleet file, install it from its install media
like any machine, and apply the master (that applies the standby master too):

```yaml
  sorbet:
    role: master
    standby:
      sorbet-b:
        target: debian
        network: { dhcp: false, address: 192.168.2.70/24, gateway: 192.168.2.1 }
```

The master's machines fail over to the standby master automatically three
minutes after the master is Unreachable, and back when it returns. Devices
follow when the master's address (`vpn-server.wg_host`) is a name at a dynamic DNS provider and
the control node may change it: put the provider's update address in
`secrets/ddns.url`, with `{address}` where the new address goes, for example

```
https://www.duckdns.org/update?domains=mykiwi&token=TOKEN&ip={address}
```

Then, once the master is Unreachable for its `recovery.master.after` minutes,
the name points at the standby master, and back when the master answers again.
A device follows when its VPN app connects anew. A standby master at home runs
no Tor.
([design](design/standby.md))

## A device was lost or stolen

A device is a phone, tablet or laptop on your VPN by a WireGuard config only.

**Automatic.** Nothing. It stays on your VPN until you remove it.

**What you do.** Remove it. From that moment its WireGuard key no longer
works, even with its WireGuard config still in Kiwi or the WireGuard app on it.

- In Kiwi Server: **Devices**, then **Remove** at the device.
- On the control page: **Devices**, **Remove**.
- In a terminal:

```bash
kiwi-server enroll ~/kiwi/fleet.yaml annas-phone --remove
```

If the laptop or phone was also a controller, do what the case after the next
says too.

## A machine was stolen

**Automatic.** Its disk stays closed. It opens only with its Tang servers, which
answer at home and, through the master, only the address the machine last
connected from. Away from your network it waits for its LUKS password.

**What you do.**

1. Remove it at once (its page, **Remove**): its keys go from every Tang server.
2. Rotate its Tang servers' keys (**Rotate keys**, *Tang keys*).
3. Count what it held while it ran as known: the passwords of its apps, a warm
   standby's way to another machine's data, and on a backup server the key of the
   copy at another place. Rotate the SSH keys and the service secrets.
4. Install a new machine under its name: it brings its data back from its
   backups.

```bash
kiwi-server rotate ~/kiwi/fleet.yaml ring all
kiwi-server rotate ~/kiwi/fleet.yaml ssh
kiwi-server rotate ~/kiwi/fleet.yaml seed
```

The passwords of the machines' backups and the key of the copy at another place
are not rotated yet (see below).

## A controller was lost or stolen

**Automatic.** Nothing. It can still open the secret store, and it knows what
it saw.

**What you do.** Remove it, so it can no longer open the secret store or get
anything new. Then rotate the SSH keys that open your machines, and the
service secrets (the passwords inside your apps). If it knew the
network password, change that too.

- In Kiwi Server and on the control page: **Controllers**, the lost
  controller's ⋮, **Lost or stolen…**: *Rotate keys* opens with each step.
  **Remove…** in the same ⋮ takes it off.
- In a terminal:

```bash
kiwi-server secrets remove ~/kiwi/fleet.yaml laptop
```

If the network is shared through a synced folder, take away the controller's access to that
folder as well.

```bash
kiwi-server rotate ~/kiwi/fleet.yaml ssh
```

```bash
kiwi-server rotate ~/kiwi/fleet.yaml seed
```

With the service secrets, the backup servers get new passwords: the lost
controller can no longer fetch anything from them. An offsite copy is
different: the lost controller knew its account's login, and only the offsite
host changes that. Change the password there, then in the backup server's
settings (**Offsite password**). Until then it can still fetch that copy and
read it. Recovery names the backup servers with an offsite copy.

What is rotated and what is not yet:
[Rotate keys](control-reference.md#rotate-keys).

## The controller or control node with the network data is lost

The Recovery plan has this as two cases, *Control node lost* and *Network data lost*. When the control node is lost and there
is a [spare control node](control-reference.md#a-spare-control-node), the spare takes over with the network password
([Take over](control-reference.md#take-over)), and nothing below is needed.

**Automatic.** The machines keep running and keep backing up their data;
nothing on them changes. Nobody can change the network until it is back.
Another controller that can open the secret store goes on as before.

**What you do.** Start a new machine from the starter stick and choose
**Restore network…** on its page. It asks for four things and fetches the
newest network backup itself:

- the address of one of the network's other machines, for example the rented
  server's (with `:PORT` where its SSH has another port than 22),
- your recovery key,
- the network password, as it was last. It stays the password,
- the setup code, as for a new network.

Every machine that keeps a network backup lets in one more SSH key for this,
made from the recovery key and that password together. All it can do is hand over
the newest network backup, which stays encrypted. Whoever finds your recovery
key alone gets nothing with it. Machines learn the key with the first network
backup after a login to the control page (since 2.370.0), and a new one when the
password changes. The report names the machine and its address.

Without that password, or when no machine can be reached: **From a file…**, with
a network backup you downloaded before.

Then, on the new machine's page:

1. **Publish network** (Overview's banner): the machines follow it only
   then. First check whether an app was moved or a machine added since that
   network backup, and untick the controllers that were removed since.
2. **Set up**, on the card *This machine takes the place of …*: it gets the
   lost machine's name, its apps, and its data from the backups. The control page
   moves to its name on your VPN, as at the first set-up. The lost machine must
   stay switched off from then on.
3. If it was stolen: rotate the SSH keys and the service secrets, as in the case above.
4. If the service secrets were rotated after that network backup was made: rotate them once more
   (**Rotate keys**, *Service secrets*). The machines' rows say *Newer service secrets* until then, and
   no apply works. A desktop whose row says *Enrol it again* needs an enrolment code
   ([why](design/rotate-seed.md#a-network-that-is-older-than-its-machines)).

The control node makes a network backup automatically every day while its secret store
is open, so the newest is then at most a day old.

- On a new machine: its first page, **Restore network…**
  ([Restore a network from a network backup](control-reference.md#restore-a-network-from-a-network-backup)).
- In Kiwi Server on a computer: the menu, **Restore network…**
- In a terminal, the same way, or with `--ssh core@192.168.1.30` from a computer
  whose SSH key the machine lets in:

```bash
kiwi-server restore --fetch 203.0.113.40 --into ~/kiwi
```

The report says which machine has the newest network backup. Keep one network
backup away from your machines too: **Backup to file** on the control
page, or
`kiwi-server backup <fleet> --local <folder>` for a USB stick.

## A whole site is gone

This is the case of new hardware, and maybe a new Internet connection.

**Automatic.** Nothing at home runs any more. Rented machines keep running.
Backups and network backups kept on machines in that home are gone with them;
the ones kept elsewhere are not.

A machine counts as rented when its `vps` names a provider or a server. A master does without that,
unless it stands at home (`at_home`). Two rented machines count as one place, unless they are at two
providers or you gave each a site of its own (`network.site`).

**What you do.** Go in this order:

1. The network itself, from a network backup kept elsewhere, with the recovery
   key, on a new controller or control node (the case above).
2. With a new connection, change the machines' static IP addresses at home in
   their settings before you make their install media.
3. The master, if it was lost too.
4. The backup servers of that site, and its machines whose Tang servers unlock
   other disks. A machine at another site keeps running: do not install it anew.
5. The other machines of that site, one after the other. Each one whose backups are left
   restores its data automatically.

The report lists the machines in this order, each with its commands. A
network restored on a new controller does not know which machines were set
up, so the **Setup steps** in Kiwi Server and on the control page list the
steps for every machine. Where a machine is listed as set up, its
**Rebuild…** has them.
