# An offsite copy at a linked network (proposal, 28 December 2026)

A and B are [linked networks](federation.md). A's backup server sends its offsite copy to a disk at B.
Each keeps its own seed, CA and secret store. B can give everything back without being able to read
a backup. The two admins can arrange the same the other way round, independently.

## Can the offsite copy go there today?

**On an ordinary node, entering B's address is not enough.** The copy can already use an SFTP account
or WebDAV folder there, once the node has a way to reach it. This is from reading the code.

*Offsite URL* takes either address, with a user name and password (`modules/backup-server/module.yaml:105-134`).
rclone runs with `--network host` (`modules/backup-server/offsite.sh.j2:88-121,151-152`). The route
that counts is the backup server's own.

- **The missing route.** A device's split tunnel includes linked VPN subnets (`lib/kiwiserver/cli.py:9388-9392`).
  A node's `mesh` app builds routes and WireGuard `AllowedIPs` anew from A's VPN subnet and, on the second
  master, the range for phones (`lib/kiwiserver/cli.py:8702-8721`). B is missing from both. Even on
  a gateway node the default route through the master is for the LAN, in table 128
  (`modules/mesh/mesh.sh.j2:23-29,962-989,1001-1022`).
  With the older VPN client the host likewise gets one VPN subnet (`roles/common/kiwi-stack:773-790`).
- **A's master** routes B's `mesh` over WireGuard to B's master on `wg-fed`. Linking requires one
  active master on each side (`lib/kiwiserver/cli.py:11828-11834`). Where VPN subnets coincide,
  A uses `seen_as.mesh` and its master translates the destination. A's *Access rules* can
  restrict which groups reach B (`modules/vpn-server/start.sh.j2:349-389`, `modules/vpn-server/groups.rules.j2:132-135`).
- **B's master** checks A's real source address against `from` in `federation.yaml` (a group, an address
  or a range, empty means all of A) for **every** entry in `share`. A service gets TCP 443, `store:2224`
  just TCP 2224, `store` the whole node. Other nodes stay closed. The master then replaces the source
  with the address it gives A in B's VPN (`as`), so replies go back through it. nginx uses `as` to check the
  shared names (`lib/kiwiserver/federation.py:219-239,408-452`, `modules/vpn-server/start.sh.j2:330-332,385-412,429`,
  `modules/reverse-proxy/nginx.conf.j2:421-436`).

**By name.** A's Pi-hole on a node asks A's master for B's domain. The master asks B's DNS over the link,
through `fed-dns` for translated names or addresses (`modules/dns/docker-compose.yml.j2:42-68`).
On a node without its own Pi-hole, the setting for systemd-resolved covers A's domain alone
(`roles/common/lib.sh:1011-1018,1033-1045`). There is no guarantee rclone asks that DNS server for B.

For WebDAV, share the web address of the service and check its name and certificate. B's CA certificate
is offered to devices only for B's own, separate names. It is left out of the machines' settings
(`lib/kiwiserver/federation.py:375-400,460-462`). With one domain nginx can show a certificate A signed
for the alias (`modules/reverse-proxy/nginx.conf.j2:388-419`). Give rclone the signing CA certificate
in `offsite_ca` where needed. SFTP takes a port and an SSH host key instead. Without `offsite_host_key`
the first one seen is kept (`modules/backup-server/offsite.sh.j2:133-152`).

With the route and `AllowedIPs` supplied by hand, B could share a Nextcloud with a WebDAV login
or an SFTP port. B's backup server itself speaks restic's REST protocol
(`modules/backup-server/module.yaml:8,73-82`). *File transfer (SFTP)* gives one user *Downloads*
and publishes the port on the machine (`modules/sftp/users.conf.j2:1`, `modules/sftp/docker-compose.yml.j2:13-18`).
Neither sets aside space for one linked network.

## One folder, one port

The control page and Kiwi Server get two additions to their existing rows (`lib/kiwiserver/ui.py:2234-2242,4453-4457`).

1. **At B**, under *Linked networks*, open A and switch on *Keep its offsite copy*. Pick a node,
   a place on a data disk and a limit in GB. Enter the VPN address A's admin reads off the backup
   server's page. *Save and apply* sets up the node and B's master.
   B makes a folder and an SFTP user for A alone, with a random password, no shell and no forwarding.
   The user sees only that folder and can write only inside `copy`. The filesystem enforces A's limit
   on the whole folder, including temporary files, network backups and what was put aside.
   A disk without quotas cannot be picked.
   The SFTP server keeps its own SSH host key across restarts.
2. **At A**, on the backup server's *Backups* tab, press *Set up…* beside *Offsite copy*, then
   *At a linked network* and choose B. Paste what B's admin gave A over a private channel between
   the two admins (VPN address, port, user name, password, limit and public SSH host key).
   Check the fingerprint and press *Save and apply*. This fills the existing settings, including
   *Offsite space* and *Offsite host key*. The password goes in A's secret store. Neither the link
   file, DNS nor `/link` carries it. Make a signed network backup now to include these settings.

For example, from `10.41.0.7/32` to `sftp://10.42.0.8:2225/copy`. Check the destination lies in B's VPN
subnet and use its address as seen by A. On A's backup server add just that /32 to the routes and WireGuard
`AllowedIPs` through the master with the link. Block any other way out, also when the route goes away.

On B's master give this pair its own rule in `KIWI_FED`, before ordinary shares. Allow only A's
backup server to that node on TCP 2225 and refuse everyone else that port. Adding the address to `from`
and the port to `share` would give every source every share. Also, `node_rules` counts even `store:2225`
as the whole node for nginx (`lib/kiwiserver/federation.py:426-428`). Leave both lists alone. On the node admit only
A's `as` on that port through the VPN (`modules/mesh/vpn-ports.sh.j2:19-42`). No LAN or Internet
listener, no admin SSH, web service or other machine opened. Nothing opens from B to A.

## What stays there

A's backup clients can only add to their repositories (`modules/backup-server/docker-compose.yml.j2:9`).
**The SFTP folder is not append only.** A's backup server must list, read, write, rename and delete.
It moves what was pruned into `.gone` for 30 days and removes older network backups after checking
the new ones (`modules/backup-server/offsite.sh.j2:153,406-426,588-608,619-626`). A stolen SFTP
login can erase the copy. B too can erase it, withhold it or give back an older one.

Each machine's backups are already encrypted by restic. rclone crypt encrypts the repositories again,
file and folder names included, with A's `offsite_key` from its seed (`modules/backup-server/module.yaml:190-194`,
`modules/backup-server/offsite.sh.j2:122-126`). B learns file counts, sizes, times and how much changes.
It sees the dated files in `network/`. It gets no recovery key, seed, repository password or copy encryption key.

**Full.** *Offsite space* (`offsite_size`) makes A stop early. B refuses a write over quota even if A
sets more. Give a file its final name only when whole. In each repository the data goes first, then the
indexes, then the backups that need them. Leave the last good backups in place, even after a prune at A
(`modules/backup-server/offsite.sh.j2:321-365,551-558,652-655`). B raises the limit, A updates
*Offsite space* and the next night goes on.

**On both sides.** A's *Offsite copy* and B's row under *Linked networks* show GB used and allowed,
the last complete copy, the newest network backup checked there, the last try and its error. A already
records the run (`lib/kiwiserver/facts.py:463-474`). When it can, A writes just the dates and a result
code in `network/status` over SFTP. B shows when it last heard from A, measures usage and records
refused writes itself. Both warn at 90%, on failure or if no network backup got there. At the limit
both show *Offsite host full*. A partial copy never advances the date of the last complete one.

**Away for days.** Local backups continue. Each side marks the other's last figures as old. Warn after
a week without a complete copy (`lib/kiwiserver/facts.py:459-460,1540-1554`). Each night A tries again,
copying only what is missing. A backup pruned before it ever crossed is lost to B.

**Link removed.** A stops sending and removes the login, route and extra `AllowedIPs`. B closes the port,
ends sessions and revokes the login. Each side acts when it removes the link. Silence alone proves nothing.
B keeps the encrypted folder under quota until its admin separately confirms deletion.

## All of A burned down

1. **Before the fire.** A's control node gives its backup server each signed network backup encrypted
   whole once more with age for the keys of A's secret store (`lib/kiwiserver/cli.py:10073-10096`,
   `lib/kiwiserver/backup.py:867-878`). The newest three go first and are read back and compared.
   They lie beside the repositories in `network/`, outside rclone crypt because the secret to open
   that copy is inside them (`modules/backup-server/offsite.sh.j2:367-374,385-413,471-472`).
2. **No master, no link.** *From offsite copy…* needs a reachable address and login
   (`lib/kiwiserver/offsite.py:180-223`). B's admin gives A the dated `.age` files on a USB stick.
   On a new machine started from the starter stick A chooses *Restore network…*, *From a file…*.
   Enter the setup code, the recovery key kept away from the site and a new network password on A alone.
   Today a file must already be the inner archive (`lib/kiwiserver/control.py:1053-1060,1123-1129`).
   Let *From a file…* use `backup.from_offsite` too. The recovery key opens the outer file and the
   network backup. Require a valid signature and show the signed date (`lib/kiwiserver/backup.py:626-655,900-917`).
   Try an older file if the newest is damaged.
3. **The apps.** A has its fleet file, secret store, seed and passwords again. Review the controllers,
   press *Publish network*, rebuild A's master and restore the link. B can issue a fresh login to the
   same folder. Rebuild the backup server under its old name and VPN address. On the empty server
   `first` brings back the repositories (`modules/backup-server/offsite.sh.j2:261-287`). Check them with
   restic before resuming the copy and [rebuilding the other machines](../recovery.md#a-whole-site-is-gone).

## To prove on real machines

Take two test networks with separate keys, a master and node each, and a backup client at A. Combine
`tests/drills/federation.py` and `tests/drills/offsite-alone.py`, this time sending from the actual node.

1. Follow the route through both masters. Try another source, port, node and user's folder. All must fail.
   Repeat with the same VPN subnet and domain. Change the SSH host key and see the copy stop.
2. Back up a known file. Look for its name, contents and the machine's name on B's disk. Find none.
   Cut the link mid-copy for days, then fill the quota and reboot. Check both pages and restore the
   previous backup. Make room and see the next copy finish.
3. Switch off **all** of A, controllers too. On empty machines with only the recovery key and B's help,
   do the restore above. First try a wrong recovery key and a damaged file. Neither may install anything.
   Check the restored file byte for byte. Remove the link during a copy and prove the login is dead
   and the files remain.
