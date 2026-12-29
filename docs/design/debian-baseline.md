# The security baseline of a server (design, 14 December 2026)

Every server gets the same kernel settings (sysctl). Debian, Armbian and Fedora
CoreOS, also in RAM, get a firewall and a guard against SSH logins in bulk.
Without them every port that something listened on was open to the LAN, and a
master's to the Internet. uCore keeps firewalld and gets neither the nftables
table nor its SSH guard. Managed desktops get none of this.

The code is `lib/kiwiserver/baseline.py` and the role's step `ks_baseline`
(`roles.baseline_lines`).

## The firewall

The firewall is one nftables table, `inet kiwi`, with one chain for what reaches
the machine itself (the input chain). Its policy is drop. It accepts:

- loopback, and the answers to connections the machine opened itself;
- the ICMP and ICMPv6 messages that ping, path MTU discovery and IPv6 neighbour
  discovery need, IGMP, and the answers to its own DHCP and DHCPv6 requests;
- everything from its container networks: podman's bridges (`podman*`), docker's
  `docker0`, and under docker the stack's own bridge (`knet-node`,
  `knet-master`). Containers ask the machine for names there (aardvark-dns),
  and what comes over the VPN to a node or a master passes through the VPN
  client's or the WireGuard server's container, so over that bridge. With the `mesh` module, its WireGuard
  interfaces (`kiwi-mesh-*`) too. This is the trust firewalld's trusted zone
  gives the stack network and the VPN on uCore;
- SSH, at `admin.ssh_port` and at every port sshd listens on when the rules are
  written;
- the ports the machine's modules open, each rule named after its module, and
  VRRP (IP protocol 112) for the `vip` module's keepalived, from its own LAN where the machine has a fixed address.

The ports come from the render. Each module lists them in its `module.yaml`
(`network.open_ports`), and kiwi-stack already opens the same list in firewalld
on uCore. `baseline.open_ports` lists them with the module that needs them:

| Machine | Open besides SSH |
|---|---|
| master (the `master` role) | 51820/udp (vpn-server); 80 and 443 only with public names |
| LAN gateway (preset `gateway`, with `sftp`) | 53 tcp and udp, 123/udp (dns), 67/udp (dhcp-relay), 80 and 443 (reverse-proxy), 2224/tcp (sftp) |
| cloud node (preset `cloud`) | 80 and 443 (reverse-proxy), 3478 tcp and udp (cloud) |
| bare machine | nothing |

**Forwarding is not touched.** The table has no forward chain. A published
container port is translated (DNAT) to the container's address before the
input chain is reached, so it passes the forward chain only. That chain belongs
to podman (netavark), docker (whose `FORWARD` policy is drop), the gateway's
`gw.sh` and the fixes of problems 57 and 63 in the Roadmap. A second forward
policy could break each of them, and nothing could be proven about it without
the machines. The input chain cannot break them.

The table replaces itself in one transaction (`table inet kiwi`, `delete table
inet kiwi`, then the table), so a reload never leaves a gap. It sits beside
docker's, netavark's and kiwi-stack's own tables (`kiwi_lan`, the LAN groups),
and never touches them. Debian's own `/etc/nftables.conf` is not used: its
`flush ruleset` would empty every table, docker's too.

## The SSH guard

New SSH connections are limited to 20 a minute from one address, with a burst of
20, and the same for one IPv6 /64 network. More are dropped, so a client tries
again a moment later. These are the numbers of the `fail2ban` module's own rate
limit, which runs on every master beside kiwi-server's own logins. Where the
`fail2ban` module runs (every master), it keeps its own limit and its bans, and
the table has no second one. The container networks and the VPN are never
limited.

## The sysctl baseline

`/etc/sysctl.d/60-kiwi-baseline.conf`, one comment line per value in the file:

| Setting | Value | Why |
|---|---|---|
| `rp_filter` (all, default) | 2, loose | drops packets from an address no route leads back to. Strict (1) breaks the paths of the VPN client, the gateway and the mesh, which the gateway's own script already sets loose |
| `tcp_syncookies` | 1 | a flood of half-open connections does not fill the queue |
| `icmp_echo_ignore_broadcasts` (IPv4) | 1 | a ping to the whole LAN gets no reply from this machine |
| `accept_redirects` (IPv4, IPv6) | 0 | nobody on the LAN changes the machine's routes |
| `secure_redirects` (IPv4) | 0 | there is no need to check the list of known gateways when `accept_redirects` already refuses all redirects |
| `send_redirects` | 0 | see below |
| `accept_source_route` (IPv4, IPv6) | 0 | the sender does not choose the way through the machine |
| `kernel.kptr_restrict`, `kernel.dmesg_restrict` | 1 | kernel addresses and the kernel log for root only |
| `fs.protected_hardlinks`, `_symlinks`, `_fifos`, `_regular` | 1, 1, 1, 2 | as Debian's own `protect-links.conf` |

`net.ipv4.ip_forward` is not in it: podman, docker and the gateway module set it
as they need it. A file of your own later in `/etc/sysctl.d` overrides a value.

The role writes the file when it is missing or has changed and loads it at once
with `systemd-sysctl` or `sysctl -p`. At boot, `systemd-sysctl` reads it again.
On [CoreOS in RAM](ram-master.md), every boot starts with a fresh `/etc`.
Ignition puts the file there from the live image before the machine waits for
its role. On an older image the role writes and loads it when `ram-watch` or
`apply` sends the role after each boot.

`send_redirects` is 0 on gateways too. A gateway that sends ICMP redirects tells its LAN clients to send to the router
directly when its own route leads back out of the LAN card. That happens when
its VPN is down, and the LAN clients would then go around the gateway and the
VPN. The gateway's `FORWARD` rule that keeps them inside the VPN comes too late
to stop the redirect, which the kernel sends first.

## Never shut out

- SSH stays open in every ruleset: the network's port, and every port `sshd -T`
  reports when the rules are written (a port on the move, or one set by hand).
  When sshd reports nothing, 22 is added.
- `kiwi-server`'s port move adds the new port to the loaded table at once, as it
  does for firewalld and ufw.
- New rules are checked with `nft -c` and loaded in one transaction. Rules that
  do not load leave the rules the machine had, with a warning.
- At boot, `kiwi-firewall.service` loads the file before the network starts and
  after Debian's `nftables.service`. A file that does not load leaves the
  machine open, as it was before this baseline.
- Nothing in the step fails the role: an apply that worked stays one.

The same goes for what else runs on the machine. When the firewall comes on, the
step asks the machine what listens for the network and belongs to no module (a
Home Assistant on an adopted board, say), writes it to
`/etc/kiwi-server/firewall.own` and opens it. No apply shuts out a service that
worked before it. Left out are addresses of the machine itself (127.0.0.1), the
container runtimes' placeholders, WireGuard in the kernel, NFS's `rpcbind`,
systemd-resolved's port for names asked around the LAN, and UDP ports from 32768 on, which programs use for their own questions.

## When it runs, and how to switch it off

The step runs after every apply, the stack's steps alone too, and with the
machine agent's `--window`, as the maintenance window's step does. It writes and
loads only what differs. `firewall: false` in the machine's settings removes the
table, the file and the unit; the sysctl baseline stays. When firewalld or ufw
runs on the machine, the network's table is removed in the same way, since
another firewall manages the machine.

## Known gaps

- A service of your own added after the firewall came on (a port that no module
  opens) is closed. When the rules change, the apply names it, and *Open ports* in
  the machine's settings (`open_ports`) opens it, since 17 December 2026.
- A service that was stopped when the firewall came on is not on the list either.
- Containers on a docker network of your own (`br-…`) reach the machine's
  services only through published ports.

## What to prove on a Debian machine

On Fedora CoreOS the firewall held on 17 December 2026, on a machine installed over the VPN: only 22, 80 and 443 answered from
its LAN, its app answered over the VPN, SELinux had nothing to say, and after a restart the table was there before the stack.

Points 1, 2 and 7 held on 15 December 2026 on two Debian machines of the test network, a master at a hosting provider
and the control node at home; the apps answered from the LAN and over the VPN. A gateway, a reboot, a moved SSH port and
an Armbian board are still to be tried:

1. After an apply, `nft list table inet kiwi` shows the ports above, and
   `sysctl net.ipv4.conf.all.rp_filter` says 2.
2. SSH, an apply and the machine agent work; a second apply loads nothing.
3. Every app answers from the LAN and over the VPN; on a gateway, a LAN client
   reaches the Internet through the VPN and gets its DHCP lease and DNS answers.
4. After a reboot the table is there before the stack starts.
5. A move of `admin.ssh_port` works in one apply.
6. `firewall: false` removes the table, and `true` brings it back.
7. Twenty-one SSH connections within a few seconds from one LAN address: the
   last ones wait.
