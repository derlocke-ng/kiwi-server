# Unlock from Kiwi when the control node waits

Status: designed 13 December 2026. The control node's side is built with this page; Kiwi's side
is built in kiwi-app. Nothing here changes how a disk is encrypted. The unlock from outside the LAN
(below) is built since 18 December 2026 and not yet tested on real machines.

## The problem

A machine whose disk opens with its LUKS password waits at boot until someone sends the password.
The control page and Kiwi send it through the control node (*Unlock disk* is a job there). When
the machine that waits is the control node's own, there is no page and nothing for Kiwi to talk
to. On 13 December 2026 the owner rebooted the one machine he has at home, which is also his
control node: only a computer with a copy of the network data could open it.

A network with one machine at home and a phone is a normal network. The phone has to be able to
open that machine.

## What an unlock is

From a computer, `kiwi-server unlock` does this for a machine with `unlock.ssh` (`unlock.type_key`).
The *boot system* is the small system in the initramfs that waits for the LUKS password.

1. It connects to the machine's boot system: SSH on port 2222 (Debian, Armbian) or 22 (Fedora
   CoreOS, uCore), at the machine's address on its LAN. If nothing answers there, it tries the
   tunnels through the masters (below).
2. It checks the boot system's SSH host key against the one on record
   (`secrets/known_hosts.initramfs`). Another key: it stops. The LUKS password is never sent to a
   machine that cannot prove which it is.
3. It logs in with the network's unlock key (`secrets/unlock_ed25519`). The boot system lets that
   key do one thing: the command `unlock`.
4. It sends the LUKS password (`secrets/luks/NAME.key`) on standard input, without a line end.
5. The boot system closes; the machine goes on booting.

A boot system has no VPN: its WireGuard key is on the encrypted disk. Without the tunnel below,
this works only from the machine's own LAN.

## From outside the LAN

On 18 December 2026 the owner unlocked damson, his control node, from his phone on the home Wi-Fi;
on mobile data Kiwi found nothing to unlock. Now the boot system opens the connection to the
masters itself (`lib/kiwiserver/bootrelay.py`):

- **The boot system** logs in to each master over SSH as the user `kiwi-relay`, with a key made on
  the machine for this purpose only. It asks for one remote port forward: the master listens on
  its own address on its stack network (the bridge's gateway, 172.64.0.1 by default), at a port
  of the machine's own, and passes what comes there to the boot system's SSH. It tries again every
  20 seconds and stops when the disk is open. Debian and Armbian use dropbear's client `dbclient`
  (initramfs-tools scripts `kiwi-relay`); Fedora CoreOS and uCore use OpenSSH's client, started by
  the unit `kiwi-relay.service` in the initramfs.
- **The master** lets that key do nothing else: `restrict,port-forwarding,permitlisten=` in
  `/etc/ssh/kiwi-relay/authorized_keys`, and a `Match User kiwi-relay` block in sshd with remote
  forwarding only, no other forward, no session (`MaxSessions 0`) and no certificate of the
  network's SSH CA (`TrustedUserCAKeys none`). When a key goes or changes, the master ends the
  tunnels at once instead of waiting for the boot system to hang up.
- **The gate.** Every 30 seconds the master writes each key's own `from=`: the endpoint of that
  machine's WireGuard peer while its last handshake is less than a day old, the endpoint of its
  site's gateway, and at the home (the control node's site) the names in
  `vpn-server.relay_names`. A master that dials another master comes from its own public address.
  Never the network's other peers: no phone, no guest, no other site. A machine with no place
  known just now opens nothing. From any other address a machine's key opens nothing either: no
  port, no session.
- **A new address, allowed once.** After a power cut a home may come back with another public
  address, and nothing there is on the VPN to say so. Each key has a second line in
  `authorized_keys` without `from=` and without any right (`restrict`): the boot system logs in,
  its forward is refused, and it has proven that it holds the key. sshd writes *Accepted
  publickey* only then; the line it writes for a wrong address alone comes before any signature,
  so it is not used. The gate reads sshd's lines from the journal and notes machine, address and
  time (`/run/kiwi-relay.knocks`), each for 10 minutes after its last try. An unknown key leaves
  no note. A machine has three addresses at most, and a later one puts none out: one place is for
  an address other waiting machines of its site dial from, one for the range it had before, the
  rest for the oldest. How many more there are is said (`more`), and an admin can type one that is
  not listed. The login itself ends at once: `kiwi-relay-watch` follows sshd's lines.
- **Every look of the gate** ends each login that has no right by the lines of now: one that holds a
  port no line gives the address it dialed from, and one that holds none after 10 seconds. It looks
  again until none is left. The lines count as the gate made them, also on a master whose disk takes
  no file. Every program the gate calls has a time limit.
- **All masters are asked** (`bootrelay.dials`). Each master's agent reports what its gate knows
  (`kiwi-relay-gate list`), side by side, and the question comes from all of it. An address that one
  master lets the machine in from stays a question for the others it dials, because a phone reaches
  its boot name only through the master that its VPN goes to. A master that could not be asked is
  named beside the question, and when no master says anything, it says that it is not known. The
  machine is shown with *New address*. Its key at several addresses at the same time, or beside a
  tunnel that is open, is shown as *Several addresses*: its disk may have been copied. Several
  addresses of one range (the same /16) alone are shown as a changing address: a provider with a
  carrier NAT gives each connection another one.
  One machine that a master in its LAN sees at its LAN address and a master on the Internet at its router's
  is one machine; two addresses at the same master are two. When a router gets another address, the master
  still holds the dead tunnel from the one before for a minute: until then nothing is allowed and nothing is
  called a copy.
- **What to compare it with.** The public IPv4 address of the machine's site: any page that shows
  the visitor's address, opened there. The router shows it too, except behind a carrier NAT or
  DS-Lite, where it has none of its own. Whoever is away asks somebody there, or sees that other
  machines of the site wait at the same address.
- **Allow once.**
  An admin allows one address for one machine (`kiwi-relay-gate allow NAME ADDRESS KEYS`, as root
  over the master's SSH). The gate takes only an address that machine's key came from just now: one
  on its list, or a typed one that sshd's lines of the last 90 seconds have.
  It becomes a line of its own with `from=` and `expiry-time=`. It counts for the unlock tunnel and
  nothing else, for 30 minutes at most, by the master's clock and by how long it runs, whichever
  is first; it ends sooner once the machine or its site's gateway is on the VPN again over IPv4, and
  after a restart of the master with the gate's first look. When it ends, every login ends that does not hold its port by a
  right of its own: another machine that is being unlocked just then keeps its tunnel. The boot
  systems that may dial again do so within 20 seconds. This works while the VPN server is away too.
  One address at a time, on all masters together: allowing another one withdraws the first
  everywhere before, but only once a master has said that it would allow the new one
  (`kiwi-relay-gate check`). While a master that may still let the first one in does not answer, none is
  allowed until its time is over, because *Unlock disk* sends the LUKS password through the tunnel.
  An address has ended when its line is off `authorized_keys` and its tunnel is closed. Until then
  `kiwi-relay-gate end` fails, the master's list has the address as `ending`, and no other one is allowed.
- **One control node, one answer.** Where a control node answers, it allows the address, also when
  the app or the command line on a computer asks: one record, one after the other. While none
  answers, a computer with the network's data does it and says that it does not know what another
  one allowed meanwhile.
- **Who says where the machine stands** (`bootrelay.evidence`). While a machine of the same place is
  on the VPN from another address, the waiting one is shown as *Unknown address* and nothing is
  allowed: it was moved or taken away, or the other one is. Of the same place are the machines
  behind the same router, as each reported it last (the control node keeps it in the network's
  state, `stands`). Of a machine whose router is not known, or is another one since less than a day,
  its site counts: where it reports from, else its setting. A rented machine never counts, whatever
  its site says. The question names the machine and its address, and leads to its site: one that
  stands elsewhere gets a site of its own, and it counts at once. Handshakes since the machine began
  to dial count, on every master. One from before, but of the last three minutes, may be the last
  one before the power cut: then it is said from when on the address can be allowed.
- **Before Unlock disk.** The LUKS password, or a Tang server, goes through a master only when the
  masters say that the machine's port is held by a connection from its own place or from the allowed
  address (`bootrelay.tunnel_doubt`). Every master that passes the port on is asked, right before.
  When that cannot be told, nothing is sent and the reason is said; on the LAN it works as always. A
  master that says nothing is no hindrance when another one is seen to hand this very connection on.
  Kiwi asks the control node the same before it sends a password to a boot name:
  `GET /api/unlock/{name}/tunnel?master=NAME`, with the master its VPN goes through, gives
  `{safe, why}`; on the command line it is `unlock NAME --tunnel`. While the control node does not answer, a phone
  cannot ask: it says so, and a person decides. The boot system's host key is no answer to this
  question, it lies on the disk's part that is not encrypted.
- **After Unlock disk.** The end of a session with a boot system does not say that its disk is open:
  a cut tunnel ends it too. A disk counts as open when the boot system answers at none of its
  addresses, for 10 seconds on the LAN and for 40 through a master, and no master holds its tunnel or
  hears its key; or when a master sees the machine on the VPN. A master that says nothing is a doubt
  through a master, and none on the LAN, which works without the Internet. A Tang server is brought
  to a boot system that is back. The LUKS password is never sent a second time once the boot system
  has it, because CoreOS counts the tries. When it cannot be told until the end of the job, the job
  says that it is not known.
- **Who sees the address.** It is a home's public address: admins alone see it, on the *New address*
  page, in `GET /api/unlock` and beside *Allow once* in the audit log. The status, a job's log and
  the activity of others say that there is a new address, not which.
- **The VPN server** (`vpn-server.unlock_tunnels`, the ports given out and no others) passes port 22
  of the machine's boot address to its port at the master's stack address, for the control node,
  the groups with `admin: true`, and the plain VPN subnet while `admin_from_mesh` is on. The boot
  address is the machine's `NAME-boot` ([one-address.md](one-address.md)): the place in the last
  /20 of the VPN subnet that the port has after 61000, the same on every master. The
  master's own firewall (the nftables table `kiwi_relay`) lets nothing but the VPN server's
  container reach the ports on the stack address. Nothing of it is reachable from the Internet.
- **Ports.** A machine's port follows from its VPN address: 10.8.0.9 has 61009, and
  `NAME-boot` at 10.8.240.9. Masters get 63048 and on. The range 61001-63063 is above Linux's
  ephemeral ports.
- **Which masters.** Every master in use and every standby master, except the machine itself. A
  master that waits at boot opens its tunnel on the other master: this is the unlock of a master
  without a person at its site.

The master only passes bytes. The SSH session inside is between the phone or computer and the boot
system: the host key is checked against the one on record, the key exchange is the boot system's
own, and the LUKS password goes over it on standard input. The master never sees the password or
a key that opens anything.

What a tunnel does not prove: which disk answers. The boot system's SSH host key and its tunnel
key both lie on its unencrypted boot partition, so whoever has the disk can show the right host
key through a tunnel. The gate is what keeps such a copy out: it must dial from that machine's own
place. Because of this:

- **Only a person unlocks through a tunnel.** The watchdog's automatic unlock never uses one
  (`kiwi-server unlock --no-tunnel`). A machine seen waiting only through a tunnel stays waiting
  until someone presses *Unlock disk*.
- A tunnel never takes a new host key, and kiwi-server sends nothing through it, not even the
  one-time LUKS password of a new installation, when the key is not the one on record. It goes on
  with the other tunnels and the LAN.
- *Waiting for unlock* through a tunnel needs a real key exchange with the key on record, not
  only the public key shown.

What sits where:

| Place | What | Why it is acceptable |
|---|---|---|
| the machine's encrypted root (`/etc/kiwi-server/boot-relay`) | the tunnel key, the masters' addresses, and each master's SSH host key in a file of its own | as the boot system's own SSH host key |
| its initramfs on the unencrypted boot partition | the same | needed to dial before the disk is open; whoever takes it can only listen on that machine's port on a master, from that machine's own place. Debian's images are for root only (`UMASK=0077`, and a post-update hook for Armbian's `uInitrd`); a boot partition on FAT has no file modes. The mode of CoreOS's image is still to be checked on a VM |
| the master | the machines' public keys, ports and WireGuard public keys | nothing that opens a disk |
| the network data (`secrets/boot_relay.json`) | the public keys, ports, the masters' host keys | nothing secret |

The order: a machine's apply sets up a master that has no host key on record yet, writes its
boot system, and gives the masters its key when they do not have it. A master's own apply writes
its VPN server's rules; only after that does the kit name the tunnel. Parallel applies take turns
on the record and on each master.

## The unlock kit

Kiwi does the same five steps itself. What it needs it fetches while the control node is up, so
that it has it when the control node is not.

- **`GET /api/unlock/kit`**, with a controller's token. The answer is one age file, encrypted to
  the asking controller's key (as the login challenge is, `store.encrypt_to`). Inside, as JSON:
  the time it was made, and for each machine that takes its LUKS password over SSH: its name, its
  LAN addresses, the port, the boot system's SSH host key, the LUKS password, whether this
  controller's SSH key is in that boot system yet (`ready`), its dropbear version (`dropbear`), and
  whether it offers a hybrid post-quantum key exchange (`pq`; null: not known). And `boot`: `{name, address, port}`,
  its boot name, where the same boot system answers through a master on the VPN, with the same
  host key, whichever master the VPN goes through; null means no master carries its tunnel. Beside
  the machines, `allow`: [the masters' login](#the-masters-login-for-allow-once), as `{address, port, user,
  masters: [{name, host_key}]}`; null means this controller may not use it.
- **`GET /api/unlock`** has, for admins, `addresses`: the machines that wait and dial a master from an
  address no master knows (`machine`, `address`, `was`: the addresses before, `near`: `same`, `range` or
  empty, `site`: `machine` and `address` of those of the same place that are on the VPN from elsewhere,
  `wait`: `machine`, `address` and `until` of one that was until a moment ago, `here`: another machine of
  its place is on the VPN from this address or this LAN, `beside`: those that wait at it too, `others`: its other
  addresses at the same time, `more`: how many are not named, `copied`: they are of several ranges,
  `changes`: of one, `let`: the masters that let it in from there already, `masters`: those that do
  not, `first`, `last`), `allowed` (`machine`, `address`, `until`,
  `masters`) and `silent`, the masters that could not be asked, all as of the last look. `POST /api/jobs`
  with `{"action": "address-allow", "hosts": [machine], "at": address}` allows one, for admins.
  `GET /api/watch` names such a machine under `waiting` with `new_address`: `new-address`,
  `new-addresses` (several at once) or `elsewhere` (a machine of its place is on the VPN from another one).
- **`GET /api/unlock`** also says the kit's `sum` (of what is inside, not of the encrypted file),
  so that Kiwi fetches a new kit only when something changed, and `away`: the machines with a
  `boot`.
- Every fetch is written to the audit log with the controller's name and the machines' names.

A controller can read every secret of the network already: its key opens the secret store. The
kit gives it nothing it could not read. It is the small part of the store an unlock needs.

## The phone's own SSH key

Kiwi does not get the network's unlock key. It makes an Ed25519 key pair of its own and sends the
public half: **`POST /api/unlock/key`**. The control node keeps it with the controller
(`control/unlock-keys.json`) and adds one line per controller key to each such machine's boot
system (`unlock.authorized_lines`), with the same restrictions as the network's own key: the
command `unlock` and nothing else, no forwarding, no terminal.

A boot system is rebuilt when its machine is applied. When a key comes or goes, the control node
writes the boot systems itself, with a small job for one machine at a time (`Control.boot_keys_tick`),
and the kit says `ready` for a machine once its boot system has the key. Removing a controller takes
its line out the same way.

- **Behind the answer.** The jobs begin half a minute after the last change. Removing a phone is several
  requests, and each of them would wait for a job that runs.
- **A machine that is off, asleep or waits at boot** is left out. It is no failure. Its boot system is
  written as soon as the machine answers again.
- **What is due** is no list of its own. The network's data hold which keys each boot system has
  (`secrets/unlock_controllers.installed.json`, written with every set-up of a boot system). What differs from
  the keys of now is due. A restart of the control node forgets nothing, and a machine that was installed
  anew is judged by its new boot system.
- **A key that went** comes before one that is missing. While a machine that is away still has it, the answer
  to the removal and the audit log name the machine: "Its key is still in node1's boot system". One that goes
  away only after the removal, or whose job ended without writing its boot system, is named in the audit log
  then. The audit log also says when the key is out.

## The masters' login for Allow once

After a power cut the control node may wait at boot as well, behind the home's new address. Then an
admin's phone asks the master its VPN goes through. The login can do three things:

| Request | Answer, one line of JSON |
|---|---|
| `dials` | `{master, control, addresses, allowed, silent}`: `addresses` and `allowed` as in `GET /api/unlock`, each address with `words`, the sentences a person should read before allowing it. `control`: the control node's machine while it is on the VPN, else empty. `silent`: the masters whose state is not in this answer |
| `tunnel NAME` | `{master, safe, why}`: may the LUKS password go through this master now. Asked right before *Unlock disk* |
| `allow NAME ADDRESS` | `{master, allowed: {machine, address, until}, silent}`, for 30 minutes, for the unlock tunnel alone. At this master: when `allowed` of `dials` has the address, but not this master in its `masters`, it is asked for once more |

What is refused comes as `{error}`, with exit status 1. Kiwi shows the sentences as they are.

- **The way.** Port 22 of an address of the boot names' range that no machine can have (the place of
  port 63063). The VPN server passes it on under the boot names' rule: for the control node, the
  groups with `admin: true`, and the plain VPN subnet while `admin_from_mesh` is on. The master's firewall hands that port on to its own SSH server, from the
  VPN server's container alone. The phones' keys count only on connections that arrive at that server's
  stack address: from the Internet, or at any other address of the master, none of them is let in. The
  address has no DNS name. It leads to the master the VPN goes through.
- **The key.** The phone's own SSH key, the one it has for the boot systems. A second key would lie
  beside the first one on the same phone and protect nothing more. The master's line for it has
  another forced command, so neither line can do what the other one does.
- **The user** `kiwi-allow` has no password, no terminal, no forwarding and no command but the
  forced one. `sudo` lets it start one program, which takes the controller's name from the key's line
  and one request of at most 100 characters.
- **The master judges**, with the same program as kiwi-server (`bootrelay.JUDGE`). For that it has a
  list of which machines dial and which others tell where each one stands. It has no LUKS password
  and nothing that opens a disk.
- **Two masters.** The phone's master alone allows, since the phone's way to the boot system goes
  through it. It asks the other masters for their lists first and judges by all of them. One that let the
  machine in from another address has to end that before, once this one has checked that it would allow
  the new address. After it allowed the address, it looks once more: when somebody else allowed another
  one meanwhile, it takes its own back and says so. A master that does not answer is named (`silent`) and stops nobody, except when another address was allowed here
  in the last 30 minutes: that one may still count there. So one address at a time holds for masters that
  reach each other. The masters ask each other over their public
  SSH, each with a key of its own, from its own address, for two things: the list, and that a
  machine is let in from nowhere any more. A master cannot allow anything at another one.
- **The control node stays the one that allows.** The master sees it on the VPN, whatever the phone
  believes: with a handshake of the last three minutes at any master that answers, `allow` is refused and says where to do it.
- **Who.** The controllers whose person is an admin. A shared controller names no person by itself, so
  it is never one of them. When a controller goes, or its person's role ends here, the control node
  takes its line out at every master at once, without an apply. A key that goes, or is replaced, takes
  the connections it opened with it. A master that does not answer, or whose answer is lost, is named
  in the audit log and asked again every minute. A role that ends in the accounts app follows
  when the control node reads the roles: every ten minutes while somebody works with the network, else
  every hour. Without the control node, `kiwi-server secrets remove FLEET CONTROLLER` on a computer does it.
- **Host keys.** Each master's SSH host key is in the kit, and the phone accepts no other. A master
  that was installed anew, or a standby master that is newer than the kit, shows one the phone does not
  know. Then it sends nothing and says so: a new kit is needed, or a computer with the network's data.
- **The audit log.** A master writes down who allowed what on its disk before it allows it. The
  control node takes it into its audit log at its first look after a start and every hour, with the
  time it happened and the master. The address in it is for admins alone, as everywhere. On a master
  whose root is in RAM, what was not taken yet is lost with a restart.
- **Limits.** Four requests of phones at a time, one at a time for each connection, 20 seconds for a connection that asks nothing, 100
  entries for the audit log. After that a master refuses until the control node has taken them.

## At rest on the phone

- The kit stays the encrypted file it came as. Kiwi opens it in memory when *Unlock disk* is
  pressed, and forgets what was inside afterwards.
- The controller key, which opens the kit, rests as today: wrapped by the Android Keystore,
  behind Kiwi's lock.
- The SSH private key rests in the Android Keystore where the phone can hold an Ed25519 key
  there, else wrapped by a Keystore key.

Nothing of it is on the phone's storage in plain text.

## What Kiwi does

- **Kiwi opens without the control node.** Its lock opens the controller key on the phone. When
  the control node then does not answer, Kiwi shows *The control node does not answer* with the
  kit's machines under it, instead of its lock screen.
- **It looks whether a machine waits.** For each machine of the kit: does its LAN address answer
  on its port with the SSH host key on record, or else its `boot` address? Then it says *Waits
  for unlock* and offers *Unlock disk*.
- **Unlock disk** does steps 1 to 5 above. Another host key than the one on record: Kiwi stops
  and says so, as a computer does.
- **At home and away.** Kiwi tries the LAN first, then the boot name over the VPN, with the same
  host key. kiwi-server, Kiwi Server and the control page do the same (`unlock.ways_in`).

## Limits

- **From away, only through the gate.** A boot system's tunnel is taken only from that machine's
  own place. After a power cut that gave the home a new address, with no gateway there back on
  the VPN, it opens nothing until one is, until `vpn-server.relay_names` names the home's dynamic
  DNS name, or until an admin allows the new address once. A machine at another site has no names
  of its own yet. A machine whose own last handshake is more than a day old counts only through
  its site's gateway.
- **No limit on logins with a copied tunnel key.** Whoever copied one can log in to a master with it again and again. Each login
  ends at once, opens no port and no session, and takes one of the machine's three places in the gate's list at most. It costs
  the master what a stranger's connection without any key costs, and sshd's `MaxStartups` counts both until the login. A limit
  would keep a real machine out. By address: after a power cut a whole site dials every 20 s from one address, together with
  the admins there. By key: the machine and whoever copied its key are one to sshd, so filling the limit locks the machine out. By
  both: after a power cut the machine's own address is a new one, as unknown as the copy's.
- **The control node waits too.** Then there is no page and no API, and nobody is told. An admin's
  phone asks the master itself ([the masters' login](#the-masters-login-for-allow-once)), and so does a
  computer with the network's data: `kiwi-server unlock NAME --addresses` and
  `--allow-address ADDRESS`. After that Kiwi unlocks the disk through the tunnel, as from anywhere.
- **Over IPv4.** The boot systems dial the masters over IPv4, and `relay_names` counts with its
  IPv4 address only: a home whose name has IPv6 alone needs *Allow once*
  ([ipv6.md](ipv6.md)).
- **A master installed anew** shows another SSH host key: the boot systems refuse it until their
  machine's next apply.
- **A standby master** has its master's VPN address. A phone reaches the tunnel on the master its
  VPN connection goes to, so the kit names that address once.
- **`unlock.ssh_from`** on a CoreOS machine limits where the network's unlock key may come from.
  Through a tunnel it comes from the boot system itself (127.0.0.1), so that key is refused there.
- **A lost phone.** Removing the controller takes its SSH line out of every boot system, as soon as
  each machine answers. The phone knew the LUKS passwords of the
  kit's machines, as it knew every secret of the store. Nothing changes a LUKS password today;
  *Rotate keys* gets that step, and Recovery's *A controller was lost* says it until then.

## Later: the phone as a Tang server

A computer can already be a Tang server for an unlock (`unlock.OperatorRing`): the disk is bound
to it with Clevis, and the computer forwards its Tang server into the boot system. A phone that
did the same would hold a Tang key instead of LUKS passwords, and taking the phone away would be
taking its binding off the disks. It needs a Tang server inside Kiwi and port forwarding for the
phone's key in the boot system. Not built; the kit comes first because it is what a computer
does today.

## Set aside

- **A copy of the network's unlock key on every phone.** One key for all of them: a lost phone
  would mean a new key in every boot system.
- **The whole secret store on the phone.** Kiwi could fetch and open it, but far more would rest
  on the phone than an unlock needs.
- **No person needed at all.** That is not a phone's job: a second machine at home with a Tang
  server opens the first by itself (`docs/design/unlock.md`). Setup should offer it when a
  network gets its second machine at home.
