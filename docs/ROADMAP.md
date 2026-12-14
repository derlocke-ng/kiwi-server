# Roadmap and known issues

This page says where kiwi-server stands and what comes next. Its first two
sections are the current picture (20 November 2026, kiwi-server 2.279.0; what
was built until 2.355.0 is marked with its release). The sections after them
are the roadmap as it grew from 2.4.0 on: the problems that were found and how
each one was fixed, and the items as they were raised. They
stay for their history. Where one of them has been built since, a note in
italics says so. [CHANGELOG.md](https://github.com/derlocke-ng/kiwi-server/blob/main/CHANGELOG.md) has every release.
The words this page uses are explained in [the glossary](words.md).

## Where it stands

- **Machines install themselves.** Fedora CoreOS, uCore and Debian from
  unattended install media; Armbian boards adopted as they are (`adopt`) or
  installed from an encrypted disk image that kiwi-server builds (2.303.0); a
  server at netcup installed through its API (`vps`); a master that runs in RAM
  only (`target: coreos-ram`); a waiting machine from the starter stick; a
  machine at another site that comes onto the VPN by itself and is set up over
  it (`install.over_vpn`). A machine at home can be installed again over the
  network: a node of its site gives it its installer at its next network boot
  (netboot, 2.339.0; *Reinstall over the network…* in its ⋮ since 2.340.0).
  Machines at home wake by Wake-on-LAN and can be
  suspended by day (`asleep`). A machine is powered off or rebooted with
  `power`, which says first what that means.
- **One private network.** The master is the only machine reachable from the
  Internet. It runs the WireGuard server that every other machine and device
  connects to (the VPN), leaves to the Internet through a commercial VPN
  (Mullvad, Riseup) and can have a standby master: the same master on a second
  machine that takes over when the first is gone (failover). Two masters can
  also be in use at once, each with its own VPN subnet and exit (2.336.0). A
  site's DNS, DHCP and default gateway can run on two machines that share a
  virtual IP, an address that moves to the other machine when one stops
  (2.296.0, 2.301.0). Linked networks reach each other's shared services and
  can be each other's exit to the Internet, also two with the same VPN subnet
  or domain (translated at the link), with their pages trusted on each other's
  devices.
  Access rules are set per group of devices and per machine, linked
  networks included. Services can be open to the Internet through the master or
  as Tor onion services; a public name leads through the master from
  everywhere, the network's own names stay inside. A node can stand at another
  site than home (`network.site`). Subnets at home (a guest Wi-Fi, a VLAN) are
  LAN groups of their own, machines take tagged VLANs, and a service can answer
  at one address only. An app (a module running on a machine) that runs on one
  machine only can be named for itself (App naming: `names: service` gives
  `paste.home` instead of `paste.quince.home`), and a machine's certificate
  holds every name its apps answer to.
- **Encrypted disks with NBDE.** NBDE (Network-Bound Disk Encryption) means:
  LUKS on every target, and at boot Clevis unlocks the disk with Tang servers
  on other machines, through the master for a machine away from home (a Tang
  port forward: the master passes the Tang port on and keeps no key), or a
  person types the LUKS password at the console. How many Tang servers must
  answer is a setting (the threshold), a Tang server's keys can be rotated in
  place, and a machine carried off locks itself (the leash). A master at a
  hosting provider is also unlocked by the machine that holds its Tang server
  (an opener). Data disks are encrypted too. The secrets of the network are
  an encrypted secret store that closes by itself.
- **Apps from modules** (kiwi-modules, 33 built in): files, photos, documents,
  passwords, git, chat, accounts for all of them (Kanidm, with an account group
  of admins), game servers that stay idle until someone plays, a status page,
  hubs and more. Modules can also come from git repositories of one's own or of
  the community (module sources). An app moves to another machine with its
  data, its secrets and its name (`move`). An app can have a warm standby: a
  second machine fetches its data every minute into a replica and has the
  app's containers made, not started (`keep_ready`, `standby`). A switchover
  (`switchover`) runs the app there within a minute, its name included, and
  the two stay a pair. A person starts it. The control node's switchover by
  itself, tried on real machines with power cuts (the app ran on its warm
  standby six and a half minutes after the cut), was taken out in 2.294.0: no
  app with data moves by itself ([design/authority.md](design/authority.md)).
- **Looking after itself.** Updates in a maintenance window, a backup every
  night with restic to other machines, network backups, restore, a preview of
  what changes before an update (`plan`) and a name check of whether everything
  answers after it (`check`), notifications when something is wrong, with what
  to do. Every machine runs a small machine agent that reports its state to the
  control node once a minute. `status`, the control page and Kiwi Server say
  when a machine is being installed or is waiting for unlock at boot.
- **Three ways to run it**: the command line, Kiwi Server (the desktop app for
  controllers), and the control page on a node at home, which keeps the network
  when no controller is on. Once there is a control node it is the one admin:
  Kiwi Server sends its applies there and shows their log, and the control node
  can update itself. Its control page is made for many machines: Machines is a
  table by site with filters, Devices is a table, jobs on different machines
  run side by side, and an apply works on all its machines at once and waits
  for one that is off. Kiwi Server shows a running job in a strip under its
  window. More controllers join; their network data is kept in sync and their
  differences shown. Kiwi, the Android app, works through the control node's
  API, which gives it every place of the control page as data since 2.343.0.
  Desktops and laptops are kept by the network through Kiwi Agent, the app
  and agent on a desktop (2.329.0 to 2.336.0). The control page follows
  changes as they happen
  (`/api/v1/events`), and so does Kiwi Server.
- **A face for strangers**: a website from a pinned repository of pages (the
  template dlhost-eu), the status page and the sign-up, all in the control
  page's look, with the website's files through a CDN if wanted.

- **Offsite copies**: a backup server keeps an encrypted offsite copy of
  everything it holds in a WebDAV folder (1&1 SmartDrive, a Nextcloud) or an
  SFTP account (a storage box), names encrypted too.

## Open, in order

What is open is kept in one place,
[the list of what is open](https://github.com/derlocke-ng/kiwi-server/blob/main/notes/TODO.md)
(`notes/TODO.md`, compiled on 20 November 2026, each item checked against the
code). It is worked from the top, and an item that is done is struck there.
This section only sums it up, so that no second list has to be kept in sync.
The designs and the order to build in are in
[Many machines, and services that move](design/scale.md) and
[The control page, Kiwi Server and Kiwi as server management](design/ui.md).

1. **Built, never tried on real machines.** Wake-on-LAN waking real hardware.
   The starter stick and a network without a master on a real machine. The
   guided session from the docs. Phones following the standby master by dynamic
   DNS. A real mail from the notifications. The authenticator, Firefox Sync
   from a browser, XMPP clients. Netboot (tried on virtual machines) and two
   masters in use (tried in the lab).
2. **Half-built.**
   - The machine agent reports, takes orders (2.326.0) and keeps its machine
     current (2.335.0). Open: what is left of the runbook (`notes/TODO.md`,
     item 5). A vote between the machine agents for when the control node
     itself is gone was dropped on 22 November 2026.
   - Moving an app to another machine is built (2.266.0, 2.267.0). Renumbering
     a network (another VPN subnet or domain) is a preview only: `kiwi-server move
     FLEET --mesh … --domain …` says what would change and changes nothing
     (2.237.0).
   - The control page, Kiwi Server and Kiwi (design/ui.md): `/api/v1/events`
     and pushed changes are built; one data store for all of it and Kiwi Server
     on kiwi-template's kit (the components the Kiwi desktop apps share) are
     not. The kit's job strip is.
   - netcup: user images are not used (the rescue system and server snapshots
     are, since 2.271.0).
   - VLANs: the gateway node's DHCP, DNS and routing per VLAN.
   - Data disks picked from what a machine reports, the apps' data on them
     (design/disks.md, decided 12 Dec 2026): a machine shows its disks since
     2.344.0; using one for data is not built.
3. **The control page and Kiwi Server lack what the command line has.** Kiwi
   Server's settings do not go through the control node's API. The control
   page does not take a synced folder.
4. **Asked for, not started.** A backup repository per app; site controllers;
   high availability at one site (the order is in design/scale.md). The join
   token for machines (generic install media that fetch their role), and the
   phoenix OS image with the container images inside; computers join with a
   join code since 2.336.0. More hosting providers (cloud-init,
   Hetzner first), IPv6 end to end, NFSv4 with kernel TLS. `probe`,
   `build --boot`, `images.lock`, `migrate`, `master.exit`.
   Backups of desktops and the phone, Windows. Mastodon, Matrix and email
   modules (the owner: not yet).

*Taken off this list on 13 December 2026, built since and described under
"Where it stands": netboot, DNS, DHCP and the default gateway twice, the
encrypted Armbian image, two masters in use, Kiwi Agent, and Kiwi's use of the
control node's API.*

Named in earlier roadmaps, not started and not on the list: the OpenWrt
package, rootless podman for the minimal preset, managed masters (the orchard).
Two known gaps: the SSH key for Debian's initramfs cannot be bound to an address
(`from=`; Dropbear has no such option), and a master in RAM has little room for
updates (crumble: 913 MB for its images, about 160 MB free at 2.230.0; since
2.347.0 its container images can go on a scratch disk, `ram.scratch_disk`).
Later, when the network is stable, the repositories move to the GitHub
organization kiwi-eco. The live v1 network moves only when its owner decides.

Decided against: two masters that share the load (it splits the network in
two); the standby master takes over instead (failover). *Replaced on
7 December 2026: two masters of one network, both in use, each with its own
VPN subnet ([design/two-masters.md](design/two-masters.md), built in 2.336.0).
A standby master stays possible for each.*

## Done by 2.4.0

- Targets: CoreOS/uCore (Butane 1.6.0, Ignition, Zincati maintenance windows,
  uCore autorebase, staged reboots), Debian (full preseed, late command,
  unattended upgrades), one first-boot unit that retries every boot until the
  marker exists, unattended install media for both (CoreOS signature-checked,
  Debian checksum-checked), the build tools natively or in a container.
- Roles and modules: bare, master, node with presets gateway/cloud/minimal
  (node-gw and node-cloud as aliases); twelve modules rendered from one
  compose fragment each into podman quadlets (default) or docker compose;
  settings schema with validation, generated secrets from the network's seed,
  file settings with a conventional fallback, module `validate:` rules, port
  collision check, static container addresses, DNAT through the VPN client,
  nginx per service name with certificates from the network's CA, one resolver
  chain (node Pi-hole → master Pi-hole → a public resolver), Mullvad SOCKS5
  records refreshed by a timer on the machine, VPN groups on the master.
- Management: apply, status, enroll (machines, phones, routers; groups, split
  tunnel, QR), network backup to the nodes and restore from one, CA, OpenWrt
  scripts, doctor, Kiwi Server (a GTK app) over the CLI, bash completion, the
  kiwi-updater integration with the kiwi-icons artwork, 84 unit tests and a CLI
  smoke test.
- Every decision about addressing, naming, DNS, podman and adding devices is
  implemented. 72 of the 75 findings of the 2.1.0 review are closed.

## Proven on hardware

The first hardware round (October and November 2026) booted Debian, uCore and
Fedora CoreOS end to end from this pipeline, on two VPSes, a mini PC and a VM.
The first-boot library is still only parsed and shellchecked by the tests; the
machines are what ran it. Problems found by booting say so.

**The dead-node drill, 9 November 2026.** A Debian VM with LUKS and the
minimal stack plus Portainer, destroyed and rebuilt from fresh base-system
install media with a one-time LUKS password. The install media were built
beforehand (6 seconds with the base image cached).

| From the destroy | |
|---|---|
| 6 min | the installer has powered the VM off |
| 8 min | one-time LUKS password typed, SSH answers, base system done |
| 14 min | `apply` finished: LUKS password replaced, new volume key on the 20 GB disk, stack running |

The manual steps were: attach the ISO and boot from it; after the power-off
detach it and restore the boot order; type the one-time LUKS password at the
console; remove the old SSH host key from `secrets/known_hosts`, as `apply`
asks after a reinstall; run `apply`. The node stayed on the VPN: its WireGuard
config was in `secrets/`. Lost: Portainer's data, which the backup app will
cover.

A reboot afterwards unlocked with the generated LUKS password, the clock wait
succeeded, the VPN client forwarded, and the exit was up 46 seconds after the
unlock, without a tunnel restart.

Not proven yet: a phone on 5G. Linked networks (two networks sharing chosen
services) are proven since 11 November 2026 between sorbet and crumble:
`tests/drills/federation.py`. Multihop (one network's master leaving through
another's) is proven since 11 November 2026: `tests/drills/multihop.py`.

**The whole test network, 9 November 2026**, from 2.17.0: all four machines
applied in 30 to 150 seconds with no failure, their OS updates taken, sorbet and
papaya rebooted, every app back and the exits up.

## Problems

Ordered by what breaks first. Each item names the file so it can be fixed
without re-reading the review.

The list stands as it was written from 2.4.0 on. Problems 1 to 13, 17, 18, 22,
25 and 26 were fixed in the bug round of 2.5.0. Later ones say in italics when
they were fixed. The others were not checked again when this page was brought
up to date on 20 November 2026, so a problem without a note may be fixed.

Stack and first boot:

1. The first boot cannot fail on the stack. `kiwi-stack start` returns 0
   whatever the container units do, so the role writes `role.done` and
   `status` says applied while nothing runs; cold image pulls under the 900 s
   unit timeout make the cloud preset the likely victim. Pre-pull the images
   with progress, check every container after the start, fail loudly, and set
   `StartLimitIntervalSec=0` or `Restart=on-failure` in the quadlets.
   (roles/common/lib.sh, lib/kiwiserver/quadlet.py)
2. Secrets world-readable under podman: every quadlet is installed 0644 with
   the environment inline, while the compose file is 0600. Write quadlets
   0600 and move secret-typed settings into a per-container `EnvironmentFile`
   (0600). (lib.sh, quadlet.py, modules.py)
3. The master's Pi-hole and nginx share the WireGuard server's network
   namespace and both bind 80/443. Add a dns `web_port` setting rendered as
   `FTLCONF_webserver_port` (8081 when a namespace is shared), point the
   proxy block and the localhost publish at it, and let the renderer refuse
   two containers in one namespace with the same listening port.
   (modules/dns, modules/reverse-proxy, modules/vpn-server, modules.py)
4. A node's own service names resolve to 127.0.0.1 inside its containers
   (podman copies the machine's /etc/hosts), so Nextcloud cannot reach
   Collabora, Talk or notify-push through its own URL. Emit `AddHost=` /
   `extra_hosts` with the proxy's container address; mount the network's CA
   certificate into the Nextcloud container (`TRUSTED_CACERTS_DIR`).
   (modules.py, quadlet.py, modules/cloud)
5. Port ranges are unsupported in DNAT rules, `open_ports`, the collision
   check and the firewall opener (firewalld wants `a-b`, ufw `a:b`). This is
   the first prerequisite of the game module.
6. A Debian node gets podman without `catatonit`, so every `init: true`
   container (all of Nextcloud) refuses to start; a bookworm machine gets a
   podman without quadlets. Install catatonit, assert podman ≥ 4.4.
7. A failed first boot leaves no diagnosis: no ERR trap, no failure marker,
   `status` says "never". Write `role.failed` with the step and the last log
   lines; show it in status and Kiwi Server.
8. Switching `runtime:` on a running machine rewrites stack.env before the
   old stack is stopped, so both stacks fight for the ports. Read the old
   runtime first and stop the old stack.
9. Under podman an app removed from the stack has its quadlet deleted but
   its container keeps running and its ports. Stop the old containers before
   rewriting stack.env (the docker path has `--remove-orphans`).
10. The DNAT masquerade makes every machine and device on the VPN appear as
    the VPN client's address, so Nextcloud's and Vaultwarden's rate limits act on one source.
    Drop the masquerade where the route to the VPN exists.
11. The Nextcloud data directory mount has no SELinux label.
12. On CoreOS/uCore the machine's resolv.conf points at the upstream
    resolvers, so the machine and (under podman) every container bypass the
    local Pi-hole and never see the network's split-horizon names.
13. Every container image floats on `latest` with `AutoUpdate=registry`: unattended
    major upgrades on every node weekly. Pin by major tag per module, make
    auto-update a stack setting, pin `weejewel/wg-easy:7` today.
14. The install media reinstalls the machine on every boot while it
    stays first in the boot order. *Since 2.7.0 the media power the machine
    off when the install is done (`install.on_done: poweroff`), so the install
    media are removed before the next boot. Since 2.269.0 media that stay in do
    not install a second time: each build of the install media has an id, the
    installer leaves it on the installed system's `/boot`, and its guard looks
    for it before anything is erased (a `--pre-install` script, the preseed's
    early command). Install media built again do install.* (iso.py,
    targets/debian.py)
15. The role script with every secret stays at /var/lib/kiwi-server/role.sh
    for the machine's lifetime; the Debian LUKS password also survives in
    d-i's saved debconf database. Shred after a successful run, clean
    /var/log/installer.
16. uCore's first boot runs Zincati beside the unsigned rebase, and
    `updates.enabled: false` is applied by an Ignition preset the uCore OS image
    probably overrides. Write the Zincati disable file too and handle the
    rpm-ostreed timer in the role.

Management and security:

17. SSH host keys are never provisioned: the first apply, status, backup or
    enroll to a fresh machine fails under BatchMode. Use
    `StrictHostKeyChecking=accept-new` with a known_hosts under secrets/,
    recognise the "changed" message after a reinstall. (remote.py)
18. The network's seed is created silently on first use, and generated secrets
    include the machine's entry and role name in their derivation, so a rename, a
    second checkout or an older backup rotates every database password and
    the next apply breaks a running cloud. Freeze the derivation to
    (hostname, module, key) with a compatibility path, make seed creation
    explicit, record a seed id in stack.env and refuse a mismatch. This must
    happen before the split. (config.py, roles.py)
19. The CA has no lifecycle: an expired CA is reused, old leaves are reused
    after a rotation, leaves renew only when someone happens to render in
    the last 30 of 825 days. Verify leaves against the CA, report days left
    in status, warn under 60 days, add `ca --rotate`. (certs.py)
20. `apply` has no lock, no record of what is on the machine, no diff or
    preview; a renamed machine targets a name that does not resolve. Add a
    state file, `apply --diff`, and a `rename` command.
21. The network backup is encrypted but not authenticated, and it is restored
    from the nodes it will later trust. Document the two bootstrap secrets
    now; move to `age` if the format is touched.
    Moved to `age` for a network with a secret store: its recovery key opens
    the network backup (backups.md). Signed since 2.170.0: the network
    backup's key comes from the recovery key, so a restore with it refuses
    another network's backup.
22. `enroll <name>` is unvalidated and used in a path and as the wg-easy
    client name; validate against a DNS label.
23. VPN address collisions: `enroll --address` is not checked, hand-set
    `vpn_ip` values are not compared.
24. The OpenWrt script is written with the router's private key to the
    working directory; warn or take an output path written 0600.

UX and ecosystem:

25. A misspelled top-level key of the fleet file is silently ignored, so `rol:` turns a
    master into a bare machine. Check keys against the defaults tree with
    "did you mean".
26. `kiwi-server <cmd> --help` prints the usage twice and exits 2; the
    per-option help strings are never shown. Give every subparser its own
    usage; document the exit codes.
27. The first `validate` after `init` fails without an ed25519 SSH key and
    without jinja2; the README's `pip install --user` refuses on Debian.
    Pick an existing SSH key in `init`, per-OS install lines.
28. Kiwi Server lags the CLI: no enroll, backup, restore, openwrt or ca, no
    tls or backup groups, validation only after save; its Compose file
    entry shows the compose file, not the quadlets the machine runs, and
    only after a render. All of this is porcelain plumbing. (Since 2.18.0
    it shows the machines' state and finds their addresses.)
29. Not every command has `--porcelain`; the exit-code contract is
    undocumented. The API in the control plane design replaces this.
30. notes/REVIEW-2.1.0.md (moved out of docs/ in 2.71.1) should be retired to its status table.
31. The kiwi-network website describes 2.2.0 (tracked in a separate report).
32. The VPN subnet is spread over six settings that do not follow each
    other: the stack's `mesh_subnet`, the vpn-server's `server_ip`,
    `wg_subnet`, `wg_default_address` and `groups` subnets, and tor's
    `socks_policy_accept`, all defaulting to 10.8.x. A network beside
    another one (the test network on 10.9.0.0/16 next to a live 10.8) has to
    set all six by hand, and one that is missed leaves some of the stack on
    10.8. Derive them from `mesh_subnet` (the server at .0.1, the groups at
    .1 to .4) unless set, and let `validate` refuse a setting outside it.
    (roles/common/stack.yaml, modules/vpn-server, modules/tor, resolver.py)
33. `init` writes `~/.ssh/id_ed25519.pub` into the fleet file whether or not
    it exists; an admin whose SSH keys live only in an SSH agent gets a file that
    fails its first `validate`. Pick an SSH key that exists (`ssh-add -L`, any
    `~/.ssh/*.pub`) or write a clear placeholder. (cli.py, the init
    template; part of problem 27)
34. `validate` accepts `wg_host: TODO-vps.invalid` and
    `wireguard_addresses: TODO/32`: strings are not checked for shape, so a
    passing `validate` does not mean the placeholders are filled in. Check
    addresses, subnets, hostnames and `x.x.x.x/nn` settings by type.
    (schema.py, modules.py)
35. `apply` runs `sudo sh -c` under `BatchMode=yes`: a local admin user whose
    sudo wants a password (an Ubuntu VPS set up by a hosting provider) fails with
    sudo's prompt in the error, not with what to do. Probe `sudo -n true`
    first and name the sudoers line. (remote.py)
36. No `disks:` setting: a node with a system disk and a data disk (the mini
    PC: NVMe plus a 1 TB SATA SSD) has to get the second disk formatted,
    mounted and in fstab by hand before the first apply, and the install media
    cannot do it at all. A per-machine list of {device, mount, fs, options},
    rendered into the preseed's late command, the Butane filesystems and
    the role script (mkfs only when the disk has no filesystem).
    (targets/debian.py, targets/coreos.py, roles/common/lib.sh)
38. *Found on hardware, fixed in 2.7.0.* A first boot on Debian ran apt
    before the resolver was ready: `network-online.target` was satisfied,
    `apt-get update` failed with "Temporary failure resolving" and the bare
    role went on without updates; a stack role would have hit the same wall
    at its first pull. `ks_wait_dns` in lib.sh now waits up to two minutes
    for a name to resolve before the first apt or pull. Open: the role unit
    could order itself after `systemd-resolved` / `dhcpcd` where they exist.
39. *Found on hardware, fixed in 2.7.0.* `apply` offered the admin's SSH
    agent keys to the machine, not the SSH key the network gave it: the first
    apply to the VPS failed with "Permission denied (publickey)" because the
    test network's own SSH key lived in `secrets/` and not in the SSH agent.
    `remote.configure` now takes the SSH private keys found next to the
    `admin.ssh_keys` `.pub` files and uses them exclusively. (remote.py,
    cli.py)
41. *Found on hardware, fixed in 2.7.0.* The first podman apply on a fresh
    machine failed in the quadlet cleanup: `grep -l … /etc/containers/systemd/*.container
    | xargs -r rm -f` ran over globs that matched nothing, grep exited 2 on
    the literal patterns, and `pipefail` made that a failed apply — reported
    as "fleet CA trusted", the last step announced, with `xargs` as the
    culprit. Now one file at a time, and `role.failed` names the function
    the command sat in. Open: a test that *executes* lib.sh's functions in
    a scratch root (the library is parsed and shellchecked, never run).
42. *Found on hardware, fixed in 2.7.0.* On the first master (Debian 13, a
    machine on nf_tables) wg-easy's `wg-quick up` failed: every `iptables` call of
    the master's `start.sh` is the image's *legacy* xtables, and inside the
    container those return "Permission denied (you must be root)" on every
    table, whatever kernel modules the machine has loaded, while `iptables-nft` in
    the same image works. `start.sh` now uses `iptables-nft` where the
    image has it, and `WG_POST_DOWN` is a no-op instead of wg-easy's
    legacy default. gluetun was never affected: it picks nft itself.
43. *Found on hardware, fixed in 2.7.0.* The LUKS prompt of an encrypted
    Debian read a German keyboard as US (y/z swapped, no dash): the
    initramfs does not load the console keymap unless
    `KEYMAP=y` in `initramfs.conf`. The late command sets it and rebuilds
    the initramfs when the disk is encrypted.
44. `kiwi-stack verify` ran right after the start and passed while wg-easy
    was still about to fail its `wg-quick up`; a minute later three
    containers were down and the role had said "applied". Verify should
    check twice, with a grace period (30 s) and `RestartCount` in between;
    and when the container that owns a shared namespace restarts, podman's
    `--replace` fails while the dependents still run ("has dependent
    containers which must be removed before it") until systemd has stopped
    them — `BindsTo=` on the dependents, or stopping them first, would make
    the restart clean. (roles/common/kiwi-stack, lib/kiwimodules/quadlet.py)
45. A Debian machine has no `iptables` command (trixie installs none); the
    gateway app's `gw.sh` runs on the machine itself and uses it. Install
    `iptables` (nft-backed) with the gateway app on Debian, or write
    `gw.sh` in nft. Not hit yet: the gateway node of the round is uCore.
46. `disk:` is a guess until the machine is seen: the third VPS had no
    `/dev/vda` (another virtualization than its sibling at the same
    hosting provider) and coreos-installer stopped in the live ISO with "getting
    absolute path of /dev/vda: No such file or directory". `kiwi-server
    probe` would have told; for install media that cannot be probed first, a
    `disk: auto` that lets the live ISO pick the only (or the largest
    non-removable) disk through a `--pre-install` script writing the
    installer config, and the preseed's `partman-auto/disk` from an early
    command the same way. (iso.py, targets/debian.py)
47. *Fixed in 2.7.0.* When the live ISO's install failed, its emergency
    shell was useless: the live system's root is locked and no user exists.
    The live environment now gets its own Ignition (`--live-ignition`): root
    and the local admin user with the network's console password and SSH
    keys, and a unit that prints `lsblk` to the console before the installer
    looks for `disk:`. Open: SSH into the live system over the hosting
    provider's network for
    a VPS whose console is slow. (iso.py)
48. *Found on hardware, fixed in 2.7.0.* On the first gateway+cloud node
    the VPN client, Pi-hole, Vaultwarden and Nextcloud's apache never
    started: "IPAM error: requested ip address 172.128.0.2 is already
    allocated". The Nextcloud AIO containers have no static address, so
    netavark gave them the first free ones, .2, .3, .4, .6, .7, .8 — the
    very addresses the modules reserve — and whichever started first won.
    The stack network now has an `IPRange` (the third quarter of the
    subnet, 172.128.0.128/26 of a /24) that containers without a static
    address draw from, the renderer refuses a static address inside it, and
    the compose file carries the same `ip_range`. (modules.py,
    quadlet.py, modules/networks.yml.j2)
49. *Found with 48, fixed in 2.7.0.* A changed `.network` quadlet changed
    nothing on the machine: its generated service only creates the network
    when it is missing. The apply now remembers the installed network
    units' checksums and, when one changes, stops the stack and removes the
    podman network; and because the quadlet's generated oneshot stays
    "active (exited)" after that and would not run again (every container
    then failed with "network not found"), it stops that unit too, so the
    start recreates the network first. (roles/common/lib.sh)
50. *Found on hardware, fixed in 2.7.0.* Pi-hole never started on the
    gateway+cloud node: "listen tcp4 :53: bind: address already in use".
    podman's own resolver (aardvark-dns) listens on the stack network's
    gateway address, port 53, and a container publishing 53 on every address
    collides with it. When the stack runs a resolver, the role writes
    `dns_bind_port = 5533` into `containers.conf.d`; podman moves aardvark
    and redirects the containers' lookups itself. (roles/common/lib.sh)
51. *Found on hardware, fixed in 2.7.0.* **Nothing behind a VPN client had
    NAT out of the tunnel.** In `post-rules.txt.j2` the comment above the
    masquerade ended in an inline `{% if %}…{% endif %}`, and Jinja's
    `trim_blocks` swallowed the newline after it, so the rendered line read
    `# NAT: … tunneliptables -t nat -A POSTROUTING -o tun0 -j MASQUERADE` —
    a comment. gluetun's own traffic worked (the healthcheck, DoT), every
    forwarded packet left with a private source and never came back: on
    the master, the nodes' and devices' internet; on a node, the LAN
    clients the gateway routes. The golden files carried the bug, which is
    what a golden test does; found by `wget` from inside the master's
    WireGuard server. (modules/vpn-client/post-rules.txt.j2, tests/golden)
52. *Found on hardware, fixed in 2.7.0.* On the gateway node the VPN client
    never got past its handshake: the master's replies arrived on the LAN
    NIC and were dropped by the gateway app's own rule on the machine, `-I FORWARD
    -i <LAN> -d <docker subnet> -j DROP`, which stands above the
    established-accept and so killed every reply to every connection a
    container started — and every connection netavark DNATs from the LAN
    to a published port (Pi-hole, nginx). The rule meant "LAN clients may
    not reach the containers' own addresses"; it now matches
    `--ctstate NEW ! --ctstatus DNAT` only. Review finding R28 had put the
    DROP on top on purpose; under podman that was the bug. Proven with the
    rule's packet counter and a capture inside the VPN client's namespace.
    (modules/gateway/gw.sh.j2, tests/golden/m1)
53. *Found on hardware, fixed in 2.7.0.* A gateway node's Pi-hole answered
    the node's own names (`cloud.papaya.home`, `papaya.home`) with the
    reverse proxy's *container* address, 172.128.0.5, to every LAN client:
    the `AddHost=` entries meant for the containers went into Pi-hole's
    container too, and dnsmasq serves its `/etc/hosts`. The master's Pi-hole
    answered the VPN address correctly. Pi-hole's container gets no
    `AddHost=` now and serves the network's records — and dnsmasq runs with
    `no-hosts`, because podman copies the *machine's* `/etc/hosts` into the
    container, where the node's own names point at 127.0.0.1 (the role
    writes them so), and Pi-hole served that too. (modules.py,
    modules/dns, tests/golden/m1 and gate)
54. *Found on hardware, fixed in 2.7.1.* With ControlMaster multiplexing in
    the admin's `~/.ssh/config`, the enroll tunnel (`ssh -N -L` to wg-easy)
    went through the existing mux master and ended at once with "Broken
    pipe", exit 0 — `enroll` said "the tunnel to port 51821 failed: ssh
    exited" although wg-easy answered on the master. kiwi-server's ssh now
    passes `ControlMaster=no ControlPath=none`. (remote.py)
55. *Fixed in kiwi-stack 0.6.0 (kiwi-server 2.46.0) for podman: only what changed restarts;
    docker still restarts everything.* A re-apply restarts every container of the stack (`systemctl restart
    kiwi-stack.service`), not only the one whose files changed; step 5 of
    [the hardware tests](testing-hardware.md) expected "the container with the
    changed file restarts, the others do not". Adding an app to a node
    restarted the VPN client, nginx and
    Portainer along with the new one. Restart only the units whose quadlet or
    files changed (daemon-reload, then `try-restart` of the changed ones;
    the dependents of a restarted namespace owner follow by `BindsTo=`).
    (roles/common/lib.sh, roles/common/kiwi-stack)
56. *Found on hardware, fixed in 2.7.1.* The first device added to a VPN
    group (`devices`, 10.9.3.0/24) handshook, and the master received
    its packets and Pi-hole logged its queries — but every answer left
    through the exit: inside the WireGuard server the only route into `wg0`
    is the interface's own /24, and wg-easy adds none for the peers it
    creates, so `ip route get 10.9.3.2` said "via the VPN client". Nodes in
    10.9.0.x never noticed. `start.sh` now routes the whole `mesh_subnet`
    into `wg0`; the peers' AllowedIPs still decide who gets what.
    (modules/vpn-server/start.sh.j2, tests/golden/gate)
57. *Found with the first device, fixed in 2.7.1 (the owner chose b).* A device's
    connection over the VPN to a node's reverse proxy (the DNAT in the VPN client) never
    completes on uCore: the SYN goes VPN client → nginx directly on the
    bridge, nginx's reply goes to its gateway, the machine, which routes the
    VPN subnet back through the VPN client — an asymmetric path, and the
    machine's conntrack sees only the reply, so firewalld's `ct state invalid drop`
    eats it (`SYN_SENT [UNREPLIED]` in the VPN client, nothing on the machine).
    Debian without a firewall passes it. Two fixes: (a) masquerade the
    DNAT'd flows again (symmetric, the machine not involved, but nginx logs the
    VPN client's address for every device on the VPN — what 2.5.0 removed on
    purpose); (b) keep the device's address and let the machine carry the
    reply: `net.bridge.bridge-nf-call-iptables=1` (br_netfilter) so both
    directions are tracked, plus the VPN subnet as a trusted source in
    firewalld — tested half way on papaya: bridge-nf alone turns the timeout
    into "admin prohibited", the trusted source is the second half and
    changes the machine's firewall, so it waited for the owner. Done as
    `ks_firewall_trust_mesh`: on every podman machine with the VPN routed
    through the stack, `br_netfilter` is loaded and `bridge-nf-call-iptables` set
    (persisted) — netavark's own forward chain has `ct state invalid drop`,
    so Debian without any firewall dropped the reply just the same (seen on
    lychee) — and where firewalld runs, the VPN subnet is added to the
    trusted zone, runtime and permanent. Machines with ufw are untouched for
    now. With bridged traffic tracked, the gateway app's `-o bridge
    MASQUERADE` for LAN clients caught the containers' and the VPN's traffic
    too (nginx logged every device on the VPN as 172.128.0.1); it now excludes the
    stack network and the VPN subnet. (roles/common/lib.sh, modules/gateway)
58. *Found with the first device, fixed in 2.7.1.* A node whose only web
    service was Portainer (the minimal preset plus `portainer`) had no VPN
    DNAT at all, because `enable_vpn_dnat` follows the modules'
    `needs_vpn_dnat` and Portainer said false. It is served by the reverse
    proxy, so it says true now. (modules/portainer/module.yaml)
59. *Found on hardware (9 November 2026), fixed in 2.9.1.* Tor's first start could fail
    when the WireGuard server's namespace is new, at a boot and at a re-apply
    that recreates the network: `Could not bind to <mesh address>:9050:
    Address not available`. `After=km-vpn-server.service` is met as soon as
    the container runs, before `start.sh` has brought `wg0` up. It is a race
    (the Mullvad master lost it twice, the direct-exit master won its one
    re-apply), and systemd's restart recovers it, so the trace is
    `NRestarts=1`, and an apply that prints `all … running` while `verify`
    seconds later says `km-tor (activating)`. The namespace now has
    `net.ipv4.ip_nonlocal_bind=1`, so Tor may bind the address before it
    exists: no failure in 11 starts on two masters. (modules/vpn-server)
60. *Found on hardware (9 November 2026), fixed in 2.9.1.* A machine that boots with
    its clock ahead shuts itself out of the VPN until real time catches up.
    WireGuard's responder ignores a handshake whose timestamp is not newer
    than the newest it has seen from that peer. A node VM's RTC was 23
    minutes fast; it shook hands with the master, timesyncd stepped the clock
    back, and from then on the master dropped every handshake in silence:
    gluetun restarted its tunnel every six seconds, the node's conntrack
    showed `[UNREPLIED]`, the master's peer no new handshake, and nothing
    logged why. It heals when the clock passes the poisoned timestamp or the
    master's WireGuard restarts. `kiwi-stack.service` now starts after
    `time-sync.target`, and a stack with a VPN client enables
    `systemd-time-wait-sync`, bounded at 90 seconds so a machine without NTP
    still comes up. Not tried: a boot with a deliberately fast clock. Still
    open: `kiwi-stack health` reporting a backwards clock step next to a
    stale handshake. (roles/common/lib.sh)
61. *Found on hardware (9 November 2026), fixed in 2.9.1.* After a reboot the
    machines and devices on a master's VPN reached the master and its DNS but
    not the internet. A new network namespace copies the machine's `ip_forward` when it
    is made, and at boot on podman the VPN client's is made before the
    machine's forwarding is on, so gluetun received the peers' packets and
    did not forward them (0 in the namespace, its FORWARD counters still). A
    restart or a re-apply hid it, the machine's value being 1 by then, so
    nothing showed until a device was connected after a reboot; the
    unattended reboot after an update would have caused it. `vpn-client`
    sets the sysctl itself now. (modules/vpn-client)
62. *Found on hardware (9 November 2026), fix in kiwi-stack 0.2.4.* The clock
    wait from problem 60 cost every uCore node 90 seconds at each boot and left
    a failed unit. `systemd-time-wait-sync` only wakes when the clock is stepped
    or timesyncd says so, and chrony trims a clock that is already close, so
    it sat out its whole timeout: the source was selected after 33 seconds and
    nothing told the waiter. Only a machine behind chrony shows it, and the
    first one to boot with the fix was papaya, which had not been applied
    since October. With chrony's own `chrony-wait.service` the same machine
    reaches userspace in 25 seconds instead of 94, the wait takes 18, and
    the stack still starts after it. (lib.sh ks_time_sync_at_boot)
63. *Found on hardware (9 November 2026), fixed in kiwi-modules 0.9.1.* The `gateway`
    app had never worked for a real LAN client. Two of its iptables rules were
    invalid and refused at every start, unseen in the journal (`--ctstatus DNAT`; two
    `-s` in one rule), so LAN clients were not masqueraded and the rule keeping them off
    the container network was missing. On top of that firewalld refuses forwarded LAN
    traffic without a policy. The policy takes a reload, and a reload forgets what
    netavark trusted at runtime, which cut the containers off from each other (the
    first attempt at the fix did that on a test node), so the stack's network is
    trusted permanently first. `verify` passed all along: nothing tests the path of a
    LAN client. (modules/gateway/gw.sh.j2)
64. *Found on hardware (9 November 2026), fixed in kiwi-modules 0.10.0.* A LAN client
    got every name at its VPN address, so traffic between machines on one switch
    went through the tunnel to the master and back: 176 ms for a page that takes 48 ms
    directly, and all of a local cloud's sync through the VPS. A node's Pi-hole and
    hosts file now answer with the LAN address of the nodes on its LAN, as the first
    kiwi network did. Still through the master: a device with its tunnel on at home.
    Two sites using the same subnet would be taken for one; that needs a per-site
    setting if it ever happens. (modules/dns, modules.py, cli.py lan_addresses)
65. *Found on hardware (9 November 2026), fixed in kiwi-modules 0.11.0.* Nextcloud in
    the `cloud` app recorded every request as coming from `127.0.0.1`, so brute-force
    protection counted nothing and its logs named nobody. AIO's Caddy replaces
    `X-Forwarded-For` unless the proxy is in private address space, which the stack network is not
    (problem 66). Nextcloud now reads `X-Real-IP`, which nginx sets on every request.
    Through `hub.caldav` every person still counts as the hub; the path is VPN-only.
    (modules/cloud/kiwi.config.php.j2)
66. **The stack networks are in public address space.** `172.128.0.0/24` on nodes and
    `172.64.0.0/24` on masters are outside RFC 1918 (`172.16.0.0/12`), and
    `172.64.0.0/13` belongs to Cloudflare. A container cannot reach real addresses inside
    its own /24, and software that trusts only private ranges, like AIO's Caddy in
    problem 65, does not trust the stack. Moving them means new defaults, new goldens and
    recreating the networks on every machine, the live v1 network's included when it
    moves. (roles/common/stack.yaml, modules.py)
40. **MTU.** *Found on hardware (the v1 network, 7 November 2026); the
    generator's half fixed in 2.8.0 (kiwi-modules 0.3.0).* Symptoms: TLS
    stalls and stuttering streams through the VPN. One `mtu` (1412) was the
    stack network's, gluetun's and wg-easy's at once, but the bridge carries
    the tunnels' *encrypted* packets, 60 bytes bigger over IPv4, so every
    full-size tunnel packet was split in two on it. The server's own `wg0`
    was never set (wg-quick made it bridge - 80, 1332, while the devices were
    told 1412), and m1's path to the master carries 1452 only (DS-Lite), too
    small for a 1412 tunnel whatever the bridge. Fixing it live (bridge 1412,
    m1's gluetun 1352, the master's wg0 1352, its exit tunnel 1344 with
    `--set-mss 1304`) found two more:
    - **WireGuard's padding**: a packet is padded to a multiple of 16 as far
      as the *sending* peer's MTU allows. Mullvad's MTU is bigger, so it
      padded the master's 1352-byte packets to 1360: 1420 bytes on the 1412
      bridge, about 40 000 split per 50 MB. At 1344 (84 x 16): none.
    - **`--clamp-mss-to-pmtu` works one way**: it clamps a SYN or SYN-ACK to
      the interface it leaves by. The way back to the devices (wg0, 1352) was
      wider than the exit (1344), devices got MSS 1312 against a 1344 tunnel,
      and every connection's first full-size upload segment bounced.
    - Recreating Pi-hole and Tor with `docker compose up -d --force-recreate
      --no-deps` (compose 2.21) gave them the literal network mode
      `service:kmvpn-server`; docker refused to start them and the master's
      Pi-hole, the DNS server of everything on the VPN, was down ten minutes.

    Measured with the `Ip:` counters of `/proc/net/snmp` on the machine and in
    each VPN container's namespace, before and after a 50 MB download and a
    15 MB upload through the whole chain. Before: m1's gluetun split 54 M
    packets; the master itself split 502 M and reassembled 449 M; wg-easy
    split 27 M, with 164 K failed reassemblies. After: zero everywhere.

    Now: `wg_mtu` (1376, a multiple of 16; gluetun, wg-easy's configs, `wg0`
    set in `start.sh`) and `bridge_mtu` (1500) are two stack settings;
    `validate` refuses a `wg_mtu` whose padded packet plus 80 bytes does not
    fit the bridge; the old `mtu` is read as `wg_mtu` with a warning, refused
    at 1412; the MSS is `--set-mss wg_mtu - 40` both ways in wg-easy and in
    the VPN client (`mss_clamp`, on for a master and by default for a node
    with the gateway app); `kiwi-server openwrt` writes `wg_mtu`; a test
    keeps `--no-deps` out of the machine side, and testing-hardware.md says how
    to recreate a namespace sharer by hand. Still open: on 5G and other mobile
    paths (often IPv6-only with 464XLAT, nested encapsulation) the owner sees
    it fail. `kiwi-server mtu` (2.14.0) measures a connected node or device
    from the right end. Since 2.84.0 `enroll` writes `MTU = 1280` into a device's config
    (`--mtu` for another size), found again on 14 November 2026 by the users drill
    through a path that carries 1344. Still to add: `kiwi-stack health` reporting
    fragmentation — the snmp
    counters above, per namespace (`nsenter -t <pid> -n`), sampled across a
    transfer; any growth of `FragCreates` or `ReasmOKs` is a warning.
    (kiwi-stack, modules/vpn-server, cli.py enroll, routers.md)

    On the test network (9 November 2026; two masters and a node re-applied
    from main, kiwi-modules 0.3.0): bridge 1500, `wg0` and gluetun 1376,
    `--set-mss 1336`, up on the first apply. A 50 MB download and a 15 MB
    upload from a real device, through the VPN and the commercial exit,
    split no packet on the device, the master itself or either VPN
    namespace, and the same transfer from inside the node's VPN client split
    none on the node or the master. The old values hardly split on this chain
    either (12 on the master itself, 4 in gluetun): `wg0` at 1332 kept TCP
    small enough to fit the 1412 bridge. So the test network shows the new
    values do no harm; the evidence that they cure anything is the v1
    network's numbers above. A device
    added before the change keeps `MTU = 1412` and still works: the MSS
    covers TCP, and a 1412-byte packet with DF set is refused with
    fragmentation-needed, after which the device's kernel uses 1376. Not
    measured: a device actually configured at 1376, a device through the
    direct-exit master (its network has no device yet), a phone on 5G.
37. A node publishes its services on the machine itself (80/443 of the
    reverse proxy, the sftp port, what `published_ports` lists) because a node
    lives on a LAN; on a public machine that is the internet. A master is safe
    there (its nginx and Pi-hole live in the WireGuard server's namespace), so
    today a VPS has to be a master. Add `reverse-proxy.network_mode: vpn-client`
    (the proxy inside the VPN client's namespace, reachable at the VPN
    address only, as on a master) or a stack setting `exposure: lan | mesh`
    that binds every published port to the VPN, and let `validate` warn
    when a node has a public address and publishes ports.
    (modules/reverse-proxy, modules.py, roles/common/stack.yaml)

## To do, in order

The six steps agreed with the owner, with the items above folded in.

1. **Bug round one** (problems 1 to 13, 17, 18, 22, 25, 26): the stack must
   be trustworthy before anything is built on it. Then a real first boot of
   each target and a dead-node drill, recorded in the README.
   *Status: the bug round was 2.5.0. The first boots and the dead-node drill
   are under "Proven on hardware" above.*
2. **The split.** Freeze the generated-secret derivation and the three
   silent contracts (stack.env keys, the quadlet marker, the
   kiwi-stack.service name). kiwi-modules takes modules/, the renderer trio
   (modules.py, quadlet.py, schema.py), a settings resolver that needs no
   fleet file and
   the stack profiles, plus `kiwi-modules render <one-machine.yaml>`;
   kiwi-stack takes lib.sh's machine side, the kiwi-stack CLI as a real
   file, the unit templates and `kiwi-stack apply DIR`. kiwi-server vendors
   both as subtrees pinned by tag (submodules and pip do not survive the
   ostree desktop kiwi-updater installs onto). A golden-output test of every
   preset comes first so no machine applied by 2.4.0 changes.
   *Status: done. The bundle and `kiwi-stack apply DIR`, the golden test,
   the `kiwimodules` package, the two repositories (kiwi-modules 0.2.3,
   kiwi-stack 0.2.2 after the first hardware round), and since 2.7.1 the
   flip: kiwi-server carries both as vendored copies pinned by tag in
   `VENDORED` (`tools/vendor.sh`), developed and released in their own
   repositories.*
3. **Port ranges, the `backup:` key and the game module contract.** Module
   `backup: {paths, volumes, exclude, hooks}`, the restic backup module on a
   backup server with per-node credentials from the seed, `kiwi-stack backup`
   and `restore`, restore on first boot for a rebuilt node; then the `game`
   module that reserves ports, addresses, names, data and the socket.
   *Status: the `backup:` key, the `backup` and `backup-server` modules and
   `kiwi-stack backup|snapshots|restore` are done (kiwi-modules 0.14.0,
   kiwi-stack 0.3.0), with a restore drill from papaya to lychee. A
   machine can add to its repository but not delete, so `kiwi-server prune`
   removes old snapshots from a controller (2.25.0). Port ranges came with
   2.5.0. A rebuilt machine restores every app by itself when its role first
   runs, since 2.43.0. The game servers are the `games` module since
   2.109.0, with a server open to the Internet through the master since
   2.122.0. Nothing of this step is open.*
4. **The control app.** `kiwi-server serve`: FastAPI over the existing
   core, Jinja pages with HTMX, packaged as a container module that runs on
   a node with the fleet file's directory as its data; two kinds of users
   (network admin, node admin bound to machines); Kiwi Server and the CLI
   use it. *Status: built in 2.60.0 (`kiwi-server serve`, the `control` module; see
   [control.md](control.md)). Since 2.200.0 the control node is the one admin,
   and Kiwi Server sends its applies there. Not built: an admin bound to some
   machines only (the site controller of design/controllers.md).*
5. **The OS image and the join token.** One bootc OS image in the
   phoenix-server repository (plain uCore plus kiwi-stack, kiwimodules and
   dracut-sshd, signed with cosign), installed from the stock Fedora CoreOS
   live ISO with an Ignition that writes the policy and switches once, from a
   bootc-image-builder disk image where a hosting provider imports one, or from
   a rescue system; a one-time token that lets a machine fetch its role at
   first boot, `curl … | sudo bash` (from cloud-init user-data on a VPS) for
   hand-installed machines; per-machine install media stay for offline
   installs. (design/control-plane.md, The image)
   *Status: not built. kiwi-server uses no phoenix OS image and has no join
   token. Machines are installed from per-machine install media, or from the
   starter stick (2.104.0), which is one image for any machine with no network
   in it. Since 2.342.0 a machine's install media carry its machine agent
   when the network has a control node, and it reports from the first start.
   Computers (desktops and laptops) join with a join code since 2.336.0.*
6. **Workloads.** Built in 2.176.0 to 2.178.0, without a remote API: one
   container of a machine started, stopped, restarted or its log read over SSH
   (`kiwi-server service`, the machine's page, Kiwi Server); game servers that
   go idle while nobody plays and start on the first packet (`sleep: N`); the
   game page, where people of one account group do the same for the game
   servers without being admins. Kiwi Server opens the game page in the next
   release (*Open the game page* in the network's settings).

After that, in the order the owner set: NBDE (design/control-plane.md,
Unlock: the `tang` module for Tang servers, `vpn-server.published_ports` and
`unlock_relay:` with the endpoint gate in `start.sh`, the house share
written by `kiwi-server openwrt`, the `unlock:` block rendered into Clevis
trees for Ignition and the Debian role script, `kiwi-server tang serve`,
`kiwi-server unlock --manual` over dracut-sshd and dropbear-initramfs, the
leash timer, Tang key rotation as a controller job); the standby master (needs
the wg-easy peer database in the backup module and `wg_host` as a name);
rootless podman for the minimal preset only; the OpenWrt package once the
endpoint is a name; linked networks; the orchard (design/control-plane.md,
Managed masters); the Bluefin desktop (first step: an enrolment bundle for the
desktop apps, which also binds a desktop's disk to its Tang servers).

*Status of that list: NBDE is built (2.26.0 to 2.32.0; the leash and Tang key
rotation in 2.220.0, on the control page and in Kiwi Server since 2.221.0).
The standby master is built (2.164.0; phones follow it by dynamic DNS since
2.166.0, which is untested with real phones). Linked networks are built
(2.54.0; between two admins by link files since 2.164.0). The Bluefin
desktop's first step, its enrolment with its disk bound to Tang servers, is
built (Kiwi Agent, 2.330.0 to 2.332.0). Not built: rootless podman, the OpenWrt
package, the orchard.*

## New items worth adding

Not on the agreed list, implied by "self-hosting for a family, run by a
non-expert":

- Network health and alerting: healthchecks in every fragment,
  `kiwi-stack health`, a push to the master (ntfy or Gotify as a module).
- Automatic certificate renewal and a visible expiry.
- Written steps to replace a node: SSH host keys, `enroll --renew`, restore.
- A fleet file version and a `migrate` command; today's renames are
  handled by aliases.
- Secrets rotation that knows the cloud database is initialised once.
- A security baseline per target: a firewall on each Debian machine by
  default, a brute-force guard on SSH, a sysctl baseline. *Built for Debian and
  Armbian, not yet released or tested on real hardware
  ([design](design/debian-baseline.md)).*
- An audit of what leaves the network: the machine's own traffic (updates,
  image pulls, the Mullvad list, backups) uses the raw ISP link; make that
  visible and optionally route it too.
- *Pi-hole DNSSEC as a one-line setting: tried and dropped on 20 November 2026. The exit's
  resolver checks already and hands out no keys; with Pi-hole's check on, every public name
  failed (network.md, DNS).*
- Container image digests recorded per render (`images.lock`) so a restore
  reproduces what it backs up.

*Status: built are the status page and the notifications (2.108.0), a new
seed for the service secrets (`rotate FLEET seed`, 2.74.0), and SSH off
port 22 with fail2ban (2.56.0). Not built: `kiwi-stack health`, `migrate`,
`images.lock`.*

Asked for by the owner in October 2026, for the test round and after:

- **NFSv4 with kernel TLS instead of the sftp container** for the file
  shares: a native mount on every Linux client, certificates from the
  network's CA for the transport (RFC 9289, `xprtsec=mtls`, `tlshd` from
  ktls-utils on both sides, kernel 6.5 or newer), far faster than SFTP and
  settable per export. nfsd lives in the kernel, so this is the first module
  that is a systemd unit on the machine and an exports file rather than a
  container (the gateway's
  `kn-gateway.service` is the pattern); the sftp module stays for
  non-Linux clients.
- **OpenCloud** as a second cloud module, beside or instead of Nextcloud: the
  owner's own configs and Flatpak data, code and Documents from the phone;
  one Go binary, little RAM, WebDAV. The `cloud` module's names are
  Nextcloud's; a `cloud:` kind or a module of its own.
- **Immich** for photos (its ML container wants RAM; a node setting to turn
  it off), **Paperless-ngx** for OCR, scans and documents, with a consume
  folder and the archive reachable from Nextcloud and OpenCloud (external
  storage or WebDAV) — the office and small-business side.
- **`kiwi-server ssh-config`**: an `Include`d file under `~/.ssh/config.d/`
  with a `Host` per machine (local admin user, port, `IdentityFile`, the network's
  `secrets/known_hosts` as `UserKnownHostsFile`) and tunnel aliases per
  service (`<host>-pihole`, `<host>-portainer`, `<host>-wg` with
  `LocalForward` to the service's localhost port), regenerated on every
  render — the fallback path when the VPN is down. The owner's own ssh
  config for the live master is the model: `<host>-portainer` and
  `<host>-wg-easy-ui` with a `LocalForward`, `<host>-restart-vpn` with
  `RemoteCommand kiwi-stack vpn-restart` and `RequestTTY force`.
- **IPv6, end to end.** Today everything is IPv4: the stack network has
  `enable_ipv6: false`, the VPN is 10.x, wg-easy 7 gives devices no IPv6,
  Pi-hole serves A records only. The owner has a public IPv6 prefix at home
  and wants to expose services over it. In order: a dual-stack stack
  network (netavark `IPv6=true`, a ULA per stack), the VPN with a ULA /48
  beside 10.x (a newer wg-easy, or wg-easy's successor, for v6 devices),
  Pi-hole AAAA records for the network's names, nginx listening on v6,
  gluetun's IPv6 through the VPN provider (Mullvad hands one out already), the
  masters' public v6 as a second `wg_host`; at home, pinholes on the
  router for the services to expose and AAAA records through dynamic DNS.
  Each step keeps v4 working; `validate` says which machines are dual-stack.
- **`kiwi-server probe <ssh target>`**: what a machine is, as JSON, before
  the first apply (OS, podman or docker, catatonit, `sudo -n`, disks,
  interfaces, listening ports, running containers, a DHCP server on its
  LAN); fills `disk`, `pub_iface` and `address`, warns about problems 35
  and 36 before they bite. `init` runs it locally for the LAN's subnet,
  default gateway and resolvers. A shell script, so it runs on CoreOS.
- **cloud-init user-data** for a VPS the hosting provider installs: today the SSH key,
  NOPASSWD sudo and podman ≥ 4.4 (the by-hand steps behind problem 35),
  later the join line. **`build --boot`**: boot the ISO it made in a local
  QEMU VM (UEFI, a disk device matching `disk:`) and report whether it
  installed and powered off — the test that told a broken USB stick from
  broken install media on the first mini PC; by hand today
  (docs/testing-hardware.md).
- **Random names** (design/control-plane.md, Names): fruit dishes for
  masters, fruits for nodes, from two lists of DNS-safe words, in `init`,
  the control plane and `enroll`; a name stays settable (part of problem 33).
  *Built in 2.47.0 (`kiwi-server add`, `kiwi-server names`).*
- **Exit modes for a master** (design/control-plane.md, Exits):
  `master.exit: provider | direct | master`. `direct` works today with
  `modules: [vpn-server, dns, tor, reverse-proxy]` (multihop is skipped,
  groups masquerade out of `eth0`, Pi-hole asks its fallbacks); the
  setting names it, turns `mullvad_socks` off when the VPN provider is not
  Mullvad, and `validate` says where the machines and devices on a master's VPN exit. `master` is
  multihop through another network's master and waits for linked networks
  that add each other's devices. Together with linked networks and the
  orchard: a VPN service of one's own.
  *Status: the setting `master.exit` is not built. A network leaving through
  another network's master is built another way, over the link between two
  linked networks (`federate A B --exit`, 2.91.0; multihop tried in 2.53.2).*
- **netcup as the first hosting provider API** (`kiwi-server vps …`, later the
  orchard's driver; `login`, `list`, `probe` and `install` done in 2.13.0;
  since 2.53.0 `vps install` uploads a RAM master's OS image, attaches it and
  boots the server from it; the netcup login is on the control page since
  2.146.0; the rescue system and server snapshots since 2.271.0; user images
  are not built). Read from the SCP REST API's OpenAPI spec
  (`https://www.servercontrolpanel.de/scp-core/api/v1/openapi`, OAS 3.1,
  Bearer tokens from Keycloak's device flow: `client_id=scp`,
  `scope=offline_access openid`, a refresh token that lives while it is used
  once in 30 days — kept in `secrets/netcup.token`, revocable). What the
  round did by hand is all there: **upload an ISO** (`POST
  /users/{id}/isos/{key}?multipart=true`, presigned S3 part URLs, `PUT …/{uploadId}`
  with the ETags), **attach it** (`POST /servers/{id}/iso` with
  `changeBootDeviceToCdrom`), **detach**, **power** (`PATCH /servers/{id}`
  with `state: ON|OFF`, `stateOption=POWEROFF|RESET`), **boot order**
  (`HDD|CDROM|NETWORK`), **UEFI**, and — what would have spared crumble two
  tries — **the disks** (`GET /servers/{id}/disks`: name, size,
  `storageDriver` VIRTIO→`/dev/vda`, VIRTIO_SCSI/SATA→`/dev/sda`), the
  **rescue system** on and off, **server snapshots** (create, revert, export),
  **user images** (`POST /users/{id}/images/{key}` upload, `POST
  /servers/{id}/user-image` installs one: the path for a
  bootc-image-builder disk image, no ISO at all), the hosting provider's
  **firewall policies** per interface, rDNS, and `GET /tasks/{uuid}` to
  wait for any of it. The API also serves an MCP endpoint
  (`POST /api/v1/openapi/mcp`). First commands: `kiwi-server vps login`
  (the device flow), `vps probe <server>` (disks → `disk:`, architecture,
  state), `vps install <host>` (upload the install media, attach, boot from CD-ROM,
  wait for the power-off, detach, power on), `vps rescue on|off`.
- **The phoenix-server repository** for the bootc OS image: Containerfile, CI build,
  cosign signing, published to ghcr.io; kiwi-server pins it by tag like
  kiwi-stack and kiwi-modules (step 5 of the list above).
- **Two-factor codes with a phone app and a web UI.** Vaultwarden already
  does it: the Bitwarden apps generate TOTP codes and sync them, the web
  vault shows them, and Bitwarden Authenticator imports an Aegis export.
  Beside it, a module for people who keep 2FA apart from passwords: Ente
  Auth (self-hostable server, Android, iOS and web, imports Aegis) or
  2FAuth (web only, imports Aegis); either way Aegis's own encrypted
  auto-backup goes into a folder the cloud app syncs, which is the
  backup. *The `authenticator` module is built (2.120.0); an account and a
  code in it are untested.* More server-and-app pairs worth a module when someone asks:
  Immich and Paperless-ngx (above), ntfy (alerting, already planned),
  Jellyfin, Navidrome, Audiobookshelf (media), Linkwarden (bookmarks),
  Memos or Joplin Server (notes), Miniflux (feeds), Vikunja (tasks),
  Syncthing (sync without a cloud), Home Assistant (home). Each is a
  compose fragment and a module.yaml; the catalog decides which are
  presets.

Asked for by the owner in November 2026:

- **Secrets off the install media and encrypted at rest** (design/control-plane.md,
  Secrets). First, with no controller: `build` and `script` bare by default,
  `--offline` and a warning for install media that carry secrets (done in
  2.10.0); a one-time LUKS password per install, replaced at first contact,
  `cryptsetup reencrypt` on a master (done in 2.11.0);
  the fleet file's literals gone to hashes and seed-generated values (done in 2.12.0, `validate` warning for now),
  `validate` refusing what is left unless the file is encrypted. Then the
  `age` secret store and `kiwi-server secrets unlock|lock|status|show`, with
  an identity in the GNOME Keyring (done in 2.17.0, with a recovery key;
  rendered files in the secret store's tmpfs since 2.44.0; more controllers,
  each with its controller key for the secret store, since 2.45.0,
  `secrets join|add|remove`; passwords out of the fleet file and into the
  secret store since 2.214.0, `secrets keep`; not built: a hardware key), one sealed to the
  control node's Tang servers and a recovery one; the network backup moves to
  it (problem 21). A join medium that carries only the token, the CA
  certificate, the one-time LUKS password and hashes comes with step 5.
- **Hubs live on masters**, not nodes: a hub may be public, and a master is
  the machine made to face the internet (problem 37). Done in 2.15.0: a
  master with `nostr-relay` and `hub` in its `modules:` works through the
  VPN, run on a test master, and a node is refused them. Done in 2.16.0, on
  a test master with real names: a public hub (`reverse-proxy.public`), with
  VPN-only rules in nginx on every other service, Let's Encrypt certificates
  (the owner's choice) renewed by a timer on the machine, and a Nostr relay
  that takes posts only from the VPN and listed keys. From outside only 22, 80
  and 443 are open, and the admin services answer 403. Not tried live: a
  listed key posting from outside, and a renewal that is really due. The Tang
  port forward has its own public port on the master since 2.29.0
  (`vpn-server.unlock_relay`).
- **An MTU probe people run themselves** (problem 40): measure a node's or a
  device's real path, then set the network's values from the result instead of
  guessing them. Done in 2.14.0: `kiwi-server mtu`.
- **Who may write to a public hub's Nostr relay** (answered with the framework,
  `handoffs/kiwi-modules-relay-members.md` there): authenticate the connection
  with NIP-42, because boards, groups and gift wraps are not signed by the
  person's key; `nostr-relay.members: registered | approved`, `write_pubkeys`
  stays for admins, bans as a list an admin keeps.
  **Blocked, found 9 November 2026 on the test hub:** strfry, master included,
  gives the write plugin the proven key only for a NIP-70 protected event by that
  same key, so a member's boards, groups and sealed notes are still refused. It
  also sends a challenge only for a protected event (1.1.3) or a restricted read
  (master). Everything else in the rules worked live: `auth-required:`, proof of
  work, gift wraps to members, admins' lists, the event store read back after a restart.
  The module is on the `relay-members` branch of kiwi-modules. It needs a strfry
  that passes the key on for every event (a small patch, untried, in an image of
  our own or upstream), or a gate in front of it.
  *No longer blocked: built in 2.19.0 with an image of our own, strfry 1.1.3
  with that patch. A listed key posting from outside is untested.*
- **Production test use needs NBDE**, raised 9 November 2026: Tang, and
  every running OS encrypted with LUKS with a proper way to unlock it (Unlock,
  in design/control-plane.md, comes forward; sorbet and crumble are not
  encrypted today). Since 2.26.0: the `tang` module, `unlock:` for Debian and for
  CoreOS at install, and `kiwi-server unlock` (remote unlock) through SSH in
  Debian's initramfs. Tried on lychee (Debian, its Tang server on uCore) and a
  CoreOS VM (its Tang server on Debian), each with the Tang server up, with the
  Tang server down and with the LUKS password at the console. Since 2.27.0
  also SSH in CoreOS's initramfs, with `dracut-sshd` layered until the phoenix
  OS image has it. Since 2.28.0 an SSH key for the initramfs alone; since
  2.29.0 the Tang port forward on the master for NATed nodes, tried from
  behind NAT on the home connection. sorbet was reinstalled encrypted that way
  on 9 November (no console, its WireGuard identity kept). Since 2.32.0 the
  controller Tang server, `operator`, on a controller. CoreOS needs about 4 GiB to
  encrypt its root, so a 2 GiB VPS stays on Debian.
  *Built since: an encrypted machine at another site, unlocked through the
  master (tried with the offsite drill, 2.215.0; the Tang port forward to a
  Tang server at home is filled in by itself since 2.236.0); several Tang
  servers for one machine (papaya has three since 19 November); the leash and
  Tang key rotation (2.220.0). Still a gap: `from=` on Debian (Dropbear has no
  such option).*
- **A node that is suspended, keeps the backups and can stand in**, raised
  9 November 2026. *Built since, in another shape than planned here. A machine
  is suspended by day and its own clock wakes it for the night's backups
  (`asleep`, 2.238.0, tried on a VM). Wake-on-LAN wakes it sooner (2.228.0;
  waking real hardware is untested). Standing in is the warm standby for an
  app (`keep_ready`, `kiwi-server switch`, 2.267.0, tried on real machines): a person decides,
  and the warm standby has the data it fetched in the last minute (its
  replica), not the last backup. An app's snapshots from another machine's
  backups are restored with `backups … --restore --from OTHER` (2.266.0). A
  switchover by itself was built in 2.276.0 and taken out in 2.294.0: no app
  with data moves by itself.*
  The plan as it was written: as a backup server it wakes for the night: by its own
  RTC alarm (nobody has to be awake to send anything) and by Wake-on-LAN when
  something wants it sooner, such as `prune`; WOL does not cross the VPN or NAT, so
  the sender is a machine on its LAN. It powers off when no backup has written for a
  while. Its disk needs automated unlocking when it wakes, so a Tang server must stand
  on its LAN (Unlock in design/control-plane.md) and this comes after that. As a fallback
  it restores one app from the snapshots it already holds (`kiwi-stack restore vault`)
  and takes over the name in DNS. It is then as old as the last backup; it has to hold
  that machine's repository key, which is a deliberate choice per app; and when
  the original returns the two have diverged, so a person decides first
  (`kiwi-server failover <module> <host>`) and automation comes later if at all.
  Overlaps with the standby master.
- **Local first** (design/local-first.md), asked for 12 November 2026: the LAN's cache
  (built, 2.57.0: container images and Debian packages; installer images since 2.299.0;
  locally built container images of our own still to come), netboot (below), and the control
  node with a web UI.
- **Controllers** (design/controllers.md), asked for 13 November 2026: controllers join
  the network through the control node and are accepted, denied or removed on its control
  page; sync through its API or a synced folder; rotation of what a removed one knew; later
  site controllers with their own scope. The control node itself is built (2.60:
  docs/control.md).
  *Built: joining as controller through the control node (2.61.0), the synced
  folder (2.72.0), key rotation after a controller was lost (2.73.0, 2.74.0).
  Not built: site controllers.*
- **Backups of the desktop and the phone**, asked for 13 November 2026 ("for later"); not
  built, not designed. The desktop's system and settings, more than what Nextcloud syncs
  (the owner names ensconce for some settings), and above all a GrapheneOS phone, so that
  getting a lost or new phone or desktop back is a short, known path. To look at when it is
  taken up: the network's restic backup server as the target for a desktop, GrapheneOS's
  own backup (Seedvault) to a place on a node, and a restore that is practised, not only a
  backup.
- **arm64 boards** (Odroid M1 and N2+, Banana Pi 4 LTS; HC2 is 32-bit and left out), asked
  for 13 November 2026. Built in 2.58.0: `kiwi-server adopt` adopts a board's own Debian or
  Armbian over SSH, `debian.arch: arm64`, tang and strfry container images for arm64;
  proven on an arm64 VM (Debian 13 cloud image under QEMU) as a node on the VPN. Next:
  **`target: armbian`**, a disk image per board from Armbian's build framework (the board
  name in the machine's entry; our files in its `userpatches/customize-image.sh`; its
  first-login questions answered by its autoconfig file, `/root/.not_logged_in_yet` with
  `PRESET_*` lines, which also works on a stock image; `CRYPTROOT_ENABLE` with dropbear in
  the initramfs for the same LUKS + Tang servers + SSH unlock the Debian target has), built
  in a container like the other images. Then a real board: N2+ first.
  *Built: `target: armbian` (2.59.0), from Armbian's own image and not from
  its build framework. An encrypted Odroid N2+ unlocks by its Tang servers (2.251.0,
  tried on the board). kiwi-server builds the encrypted disk image since 2.303.0
  (on the control node's machine since 2.336.0, a whole build there not tried yet).*
- **Netboot at home: PXE and Wake-on-LAN**, raised 10 November 2026. *Netboot: built in
  2.339.0 and tried on virtual machines with Secure Boot on (kiwi-modules' `netboot`, `kiwi-server
  netboot`, `tests/drills/netboot-vm.sh`); the button Reinstall over the network… in a machine's ⋮
  since 2.340.0; not tried on real hardware.
  Wake-on-LAN is built (2.228.0: `network.wol`, `kiwi-server wake`,
  each apply learns the machine's MAC address); waking real hardware is
  untested.* A rebuilt VPS needs nobody since 2.38 (`vps install`, the one-time LUKS
  password, apply, and the backup restoring itself since kiwi-modules 0.24); a home
  machine still needs a USB stick.
  One node serves netboot: proxy DHCP, which answers PXE requests only and hands out no
  addresses (no test node serves DHCP on the LAN), and iPXE over HTTP with each machine's
  installer chosen by its MAC address. A lost machine whose firmware tries the network
  after its disk reinstalls itself, unlocks, applies and restores. Wake-on-LAN from a node
  on the same LAN wakes the suspended backup server and a warm standby; WOL does not cross
  the VPN.
  Needs MAC addresses in the fleet file and a way to tell "reinstall" from "boot normally"
  (a one-shot flag the netboot node clears).
- **More hosting providers**, raised 10 November 2026. netcup works because it takes our
  ISO; most others (Hetzner Cloud, DigitalOcean, Vultr, Scaleway) do not, and all of them
  take cloud-init user-data on a stock Debian. So one generic path, user-data that installs
  the role and lets the backup restore itself, behind a small hosting provider interface;
  netcup stays the ISO path. Hetzner Cloud first: its API is small. Masters there go
  without LUKS.
- **A master without LUKS was the default**, decided 10 November 2026; replaced 17 November
  2026 by encryption by default (docs/design/encryption.md): the control node gives a waiting
  master its LUKS password by itself, so a reboot no longer needs someone. On a VPS disk
  encryption protects disk images and old disks only (the hosting provider can read
  RAM), and costs someone at every reboot and the unattended update reboots.
  `debian.encrypt` stays per machine; home nodes keep LUKS and their Tang servers.
- **A master that lives in RAM**, raised 10 November 2026, asked for again 11 November:
  a small system (Alpine's diskless mode, or another) that boots an OS image into RAM; an
  update is a new OS image and a reboot; its update and backup behaviour are settings like
  everyone else's. What follows is why it was parked first. Stateless sounds right
  for "just a VPN", but the master still needs its WireGuard keys, its peer list and its
  certificates at every boot: kept on the hosting provider's storage they need encryption
  again, and handed over at boot they need someone, as an unlock does. A master that is
  disposable instead (one unattended rebuild that restores its identity and certificates from the
  backups in about ten minutes) gets most of it sooner; RAM can come on top.
  *Designed and prototyped 11 November 2026* ([design/ram-master.md](design/ram-master.md)):
  the master keeps nothing, and the "someone" at boot is a machine at home: the OS image
  carries only its SSH host key, and `kiwi-server watch` applies a blank master's role and
  gives it the identity the network keeps of it. `target: coreos-ram` (2.53.0), tried first
  in a local VM. Since then: `vps install` uploads the OS image to netcup, attaches it and
  boots the server from it (2.53.0), the control node runs `watch` for its RAM masters
  (2.60.0), the Tang server `away` keeps its Tang keys in the network data, and
  `tests/drills/ram-master-power.py` passes on crumble, a server at netcup (17 November
  2026: role back 219 s after power on, same keys). Not built: the phoenix spin with the
  container images inside, a hosting provider without ISOs.
- **Testing updates before they reach live machines**, raised 10 November 2026:
  the preview, `kiwi-server plan` (render every machine with the installed release and the
  new one, and say per machine which files, units and containers change and which containers
  restart); the name check, `kiwi-server check` (probe after an update: DNS through each
  Pi-hole, the VPN, each exit, every service name over HTTPS, each backup client to its
  backup servers); the drills in
  `tests/drills/`, guarded to the machines in `drills.yaml` next to the fleet file; and an
  upgrade rehearsal on a throwaway VM (install the previous release, give it data, apply
  the new one, check). Moving the live v1 network is handled separately: an inventory of
  each v1 machine first, then a rehearsal on a clone.
  *Built: `plan` (2.52.0), `check` (2.55.0), the drills (since 2.43.0). Not built: the
  upgrade rehearsal.*
- **Nextcloud with end-to-end encryption on by default**, and **OpenCloud,
  Immich and Paperless-ngx as modules to try out** (the October list below), so
  the owner can judge them and work out how they should fit together.
  Done in kiwi-modules 0.12.0 and running on a test node. Nextcloud, Immich and
  Paperless share folders since kiwi-modules 0.13.0: `cloud.shared_folders`,
  `cloud.read_only_folders`, `immich.external_dirs`, `paperless.user_id`. Nextcloud
  holds the files, Immich reads photos from it, Paperless takes scans from it and
  hands its archive back read-only. Still open: OpenCloud, for which nobody documents
  such a setup, and only one of the two clouds should own the files.

The order the owner agreed in November 2026, ahead of the numbered steps
above: problems 59 and 60; the first part of the secrets work; the dead-node
drill on a VM; the netcup API client; the MTU probe; a hub on a master; the secret store;
then steps 3 to 6 and what follows them. Linked networks kept their place after
NBDE. They are built since 2.54.0, and multihop between two masters was tried
in 2.53.2. The live v1 network stays as it is until the owner decides
to move it.
