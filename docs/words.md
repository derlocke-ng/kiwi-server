# Words

Each thing in a Kiwi network has one name, and different things never share a
name. This page lists the names, one line each, with the standard or upstream
source where there is one. The control page, Kiwi Server, Kiwi, Kiwi Agent, the
command line and these docs use the same words.

Some commands, fleet keys, API fields and addresses still carry older words. They
keep working, and the docs write them as the code has them:

| In the code | Its name for people |
|---|---|
| `kiwi-server take-in`, `/api/hosts` | adopt, machine |
| `defaults:` in the fleet file, `/settings` | Network settings |
| `/` on the control page, `/api/home` | Overview |
| `/activity`, `control activity` | Activity (the audit log) |
| `/recovery`, `kiwi-server recovery` | Recovery plan |
| `/unlock`, `kiwi-server nbde`, `kiwi-server unlock` without a machine | Disk unlock |
| `/federation`, `kiwi-server federate` | Linked networks |
| `unlock.at_boot: automatic`, `planned`, `on-demand` | At boot: Automatic, Planned restarts, On demand |
| `unlock.minutes` | Unlock disk (min) |
| `paused: true` under `defaults: unlock:` | Pause automatic unlock |
| `unlock.rings`, `unlock.via` | Tang servers, Tang URLs |
| `unlock.threshold`, `unlock.control_threshold` | Required responses |
| `tang.stopped`, `kiwi-server ring` | a Tang server's switch: off, it answers nobody |
| `unlock.ssh`, `clients.NAME.unlock.ssh`, `unlock.ssh_from` | Boot SSH, Allowed networks |
| `unlock.leash` | Reboot on Tang loss |
| `unlock.self: updates`, `unlock.self_hours` | Self-unlock for updates, Self-unlock limit |
| `unlock.control` | Secret store: Tang servers |
| `recovery:` in the fleet file | Runbook |

Find (Ctrl+K) on the control page and in Kiwi Server answers the older words too:
"nbde", "defaults", "home", "audit log", "threshold", "leash", and "hostname" written in one word.

## The network and its machines

| Name | What it is | Source |
|---|---|---|
| network | everything a controller manages: the machines, desktops, devices and their settings | |
| fleet file | the network as a plain file (`fleet.yaml`) | |
| network data | the network's settings and keys as the control node or a controller holds them | |
| machine | a server of the network: a master or a node | |
| master | the only machine reachable from the Internet, the hub of the VPN; usually a rented server | |
| standby master | a second master that takes over when the master is gone | [PostgreSQL standby](https://www.postgresql.org/docs/current/warm-standby.html) |
| node | a machine behind a master, at home, in an office or a data centre | |
| gateway node | a node with the preset Gateway: DNS and routing for its LAN | |
| control node | the node that runs `kiwi-server serve` and holds the network data | |
| control page | the web interface the control node serves | |
| controller | a computer with Kiwi Server, or a phone with Kiwi, that has its own controller key and may manage the network | |
| controller key | a controller's own key in the secret store | [age recipient](https://age-encryption.org/v1) |
| controller invite | the link and QR code with which a computer or phone joins as controller | |
| Join as controller | becoming a controller of an existing network | |
| desktop | a person's computer with Kiwi Agent that the network looks after | |
| managed desktop | a desktop whose settings the network sets and its people cannot change | [Intune managed device](https://learn.microsoft.com/intune/device-enrollment/guide) |
| device | a phone, tablet, laptop or router on the VPN with a WireGuard config only | |
| site | where machines stand, worked out from the router a machine reports from | |
| role | master, node or bare | |
| preset | a starting set of apps: Files and passwords · Files, passwords and gateway · Gateway · VPN only | |
| operating system (OS) | the system a machine gets: Fedora CoreOS, uCore, Debian, Armbian | |
| hosting provider | the company a server is rented from | |
| admin | the person who runs a network | |

## Our programs

| Name | What it is | Source |
|---|---|---|
| `kiwi-server` | the program and its command line | |
| Kiwi Server | the desktop app for controllers (GTK, `kiwi-server-gui`) | |
| Kiwi | the Android app: the network on a phone, and the phone's VPN | |
| Kiwi Agent | the app on a person's computer that joins the network and shows what the machine agent says | |
| machine agent | the background service Kiwi Server puts on each machine and managed desktop: it reports to the control node and runs jobs | [Zabbix agent](https://www.zabbix.com/documentation/current/en/manual/concepts/agent) |

"The app" alone is never one of these three: it is always named.

## Apps and services

| Name | What it is | Source |
|---|---|---|
| app | what runs on a machine: Nextcloud, Immich, Pi-hole, the VPN server, a Tang server … | [YunoHost apps](https://apps.yunohost.org/) |
| module | the package an app is made from, in kiwi-modules or another module source | |
| category | an app's group in the picker: Productivity, Storage, Network, Security, Gaming, Core, System | |
| service | one web address of an app: what a person opens | [Homepage services](https://gethomepage.dev/configs/services/) |
| web address | the address of a service, such as `cloud.papaya.home`; its setting is Host name | [RFC 1123](https://www.rfc-editor.org/rfc/rfc1123) |
| App naming | how the web addresses of a machine's apps are formed | |
| Exposure | a service's reachability: VPN, Internet, Tor | |
| admin page | a program's own admin interface, such as Nextcloud's | |
| admin service | a service for admins only: Pi-hole, the control page, Portainer | |
| container | one container of an app | [podman](https://docs.podman.io/en/latest/markdown/podman-container.1.html) |
| Compose file, Compose project | an app's Compose definition and the project it runs as | [Compose spec](https://docs.docker.com/reference/compose-file/) |
| systemd unit | a unit systemd starts, such as a container's | [systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) |
| Data directory | where an app keeps its data | |
| Listen address | the address an app listens on | [nginx listen](https://nginx.org/en/docs/http/ngx_http_core_module.html#listen) |
| warm standby | an app kept ready on a second machine | [PostgreSQL warm standby](https://www.postgresql.org/docs/current/warm-standby.html) |
| replica | the app's data on its warm standby | (same source) |
| switchover | handing an app to its warm standby | [PostgreSQL failover](https://www.postgresql.org/docs/current/warm-standby-failover.html) |
| failover | a standby master taking over | (same source) |
| website | the network's public website | |

## The VPN

| Name | What it is | Source |
|---|---|---|
| VPN | the network's WireGuard network: every machine, desktop and device connects to the master (hub and spoke) | [WireGuard topologies](https://www.procustodibus.com/blog/2020/10/wireguard-topologies/) |
| VPN peer | the entry of a machine, desktop or device on the VPN | [wg(8)](https://man7.org/linux/man-pages/man8/wg.8.html) |
| VPN address | an IP address on the VPN | |
| VPN subnet | an address block on the VPN: a master's, a group's, a linked network's | [RFC 4632](https://www.rfc-editor.org/rfc/rfc4632) |
| Group | a block of VPN addresses with its access rules; a device may be in several | |
| LAN group | a subnet or VLAN at a site with its own access | IEEE 802.1Q |
| Access rules | what each group may reach | |
| Every app | an access rule: every service, but no admin services | |
| All VPN | an access rule for all VPN addresses | |
| VPN traffic | a device's or a desktop's choice of what goes through the VPN: full tunnel or split tunnel | |
| full tunnel, split tunnel | everything through the VPN, or only the network | [NIST split tunneling](https://csrc.nist.gov/glossary/term/split_tunneling) |
| kill switch | a desktop's setting: full tunnel, split tunnel or off (values `full`, `split`, `off`) | |
| Reach other devices | whether a device may reach the other machines and devices on the VPN | |
| WireGuard config | a device's WireGuard file, also shown as a QR code | [wg-quick(8)](https://man7.org/linux/man-pages/man8/wg-quick.8.html) |
| QR code | the square barcode | [ISO/IEC 18004](https://www.iso.org/standard/62021.html) |
| latest handshake | when a machine, desktop or device last talked to the master over the VPN | [wg(8)](https://man7.org/linux/man-pages/man8/wg.8.html) |
| pre-shared key | WireGuard's extra symmetric key | [WireGuard protocol](https://www.wireguard.com/protocol/) |
| Auto-connect | on a phone: Kiwi turns the VPN on automatically away from a site; on a desktop: its VPN moves to the master that answers, and at home to the site's gateway node and the nodes there | |
| exit | going out to the Internet through another master or a linked network | [Tailscale exit nodes](https://tailscale.com/kb/1103/exit-nodes) |
| multihop | an exit through two hops | [Mullvad multihop](https://mullvad.net/en/help/multihop-wireguard) |
| VPN server | the master's WireGuard server | [WireGuard](https://www.wireguard.com/) |
| VPN client | the container (gluetun) that is a master's tunnel to a VPN provider, or a node's to its master where an app needs it | [gluetun](https://github.com/qdm12/gluetun) |
| VPN connection | a desktop's NetworkManager VPN profile | [NetworkManager](https://networkmanager.dev/docs/) |
| linked network | another Kiwi network linked to this one | |
| link file | the file two networks exchange to link | |
| Allowed IPs | the source addresses a linked network may use | [wg(8)](https://man7.org/linux/man-pages/man8/wg.8.html) |
| onion service | a service reachable only over Tor | [Tor onion services](https://community.torproject.org/onion-services/) |
| client authorization | access control for a private onion service (authorized client, client authorization key) | [Tor client auth](https://community.torproject.org/onion-services/advanced/client-auth/) |
| Tor SOCKS proxy | the `tor` app: Tor for the VPN | [tor(1)](https://manpages.debian.org/stable/tor/tor.1.en.html) |
| TLS passthrough | a master passing a TLS connection on by its name (SNI) without reading it | [nginx ssl_preread](https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html) |
| endpoint | where a service listens: VPN, Internet, Tor | [wg(8)](https://man7.org/linux/man-pages/man8/wg.8.html) |

## The LAN

| Name | What it is | Source |
|---|---|---|
| LAN | a machine's local network settings | |
| static IP address | a LAN address set by hand | [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) |
| IP address | the LAN address a machine has from DHCP now (its DHCP lease) | (same source) |
| static address pool | where static LAN addresses come from | (same source) |
| default gateway | the router's address | [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122) |
| DNS servers | the DNS servers a machine asks | [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034) |
| public IP address | a master's address on the Internet | [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) |
| network interface | a machine's network card, with its MAC address | [IEEE 802](https://standards.ieee.org/products-programs/regauth/) |
| virtual IP | an address two machines of a site share (VRRP) | [RFC 5798](https://www.rfc-editor.org/rfc/rfc5798) |
| DNS server | the `dns` app (Pi-hole), which also blocks ads | [Pi-hole](https://docs.pi-hole.net/) |
| reverse proxy | the `reverse-proxy` app (nginx) | [nginx](https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy/) |
| SD card, eMMC | a board's storage | |

## Adding and installing

| Name | What it is | Source |
|---|---|---|
| first-run setup | the first questions of a new network (*Start a new network*) | |
| Add machine | the one flow that adds a machine: Kind, Install method, Preset and name | |
| adopt | bringing a running machine in, from the starter stick or over SSH | [UniFi adoption](https://help.ui.com/hc/en-us/articles/360012622613) |
| starter stick | the one USB stick for everyone that boots and waits to be adopted | |
| setup code | the code a machine started from the starter stick shows | |
| install media | a machine's own installer (the ISO file, written to a USB stick) | |
| Install over VPN | a machine at another site installs over the VPN | |
| disk image | a board's Armbian image file | |
| OS image | the bootable system image (uCore, bootc) | [bootc](https://github.com/bootc-dev/bootc) |
| container image | the image an app's container runs | [OCI image spec](https://github.com/opencontainers/image-spec) |
| installer images | upstream installer ISOs the LAN cache keeps | |
| build tools | the tools that build install media | |
| enrolment | putting a desktop under the network with Kiwi Agent (enrol, enrolment code) | [Intune enrollment](https://learn.microsoft.com/intune/device-enrollment/guide) |
| Unenrol | taking a desktop out of the network | (same source) |
| Forget network | Kiwi dropping what it kept of a network | |

## Running the network

| Name | What it is | Source |
|---|---|---|
| Overview | the network's first area; a machine's first tab | |
| Activity | the area with the audit log | |
| Network settings | the area with what every machine takes unless it sets its own (the fleet file's `defaults:`) | |
| status check | the control node asking every machine for its state (*Check now*) | [Icinga checks](https://icinga.com/docs/icinga-2/latest/doc/03-monitoring-basics/) |
| Check interval | how often the control node runs a status check | |
| Refresh | fetching the view again from the control node, without a job | |
| OK, Warning, Critical, Unreachable, Checking… (Pending in the table) | the states of a machine or an app | (same source) |
| Not installed, Being installed, Restarting, Switched off, Suspended, Waiting for unlock | installation, power and disk states of a machine | |
| Reporting, Away, Not enrolled | the states of a desktop | |
| Running, Idle, Stopped | the states of a game server | |
| Problems | Overview's list of everything that is not OK | (same source) |
| incident | a needed app that does not answer; an outage on the status page | [PagerDuty incidents](https://support.pagerduty.com/docs/incidents) |
| Acknowledge | taking an incident on | (same source) |
| Mute | hiding a warning on purpose (*Muted warnings*) | [Alertmanager](https://prometheus.io/docs/alerting/latest/configuration/) |
| notifications | alerts by mail, ntfy or webhook | [Alertmanager](https://prometheus.io/docs/alerting/latest/overview/) |
| App log | Kiwi Server's own messages under the bell | |
| Setup steps | a machine's list of steps still to do | |
| Network map | the drawing of masters, nodes and links | |
| apply | pushing settings to a machine (*Save and apply*) | |
| Preview | what an apply would change | [Pulumi preview](https://www.pulumi.com/docs/iac/cli/commands/pulumi_preview/) |
| job | one run on the control node | [GitLab CI jobs](https://docs.gitlab.com/ci/jobs/) |
| audit log | the record of who did what | [NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final) |
| Inspect | a machine's generated files | |
| network update | the newest settings and versions on every machine (*Update network*) | |
| OS update | the operating system's packages on a machine or desktop | [rpm-ostree](https://coreos.github.io/rpm-ostree/) |
| maintenance window | when updates may reboot machines | [Zincati](https://coreos.github.io/zincati/usage/updates-strategy/) |
| Reboot, Power off, Power on | a machine's power | [systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) |
| Restart | restarting a container | [podman restart](https://docs.podman.io/en/latest/markdown/podman-restart.1.html) |
| suspend | a scheduled sleep of a machine | [systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) |
| idle | a game server stopped while nobody plays; it starts when someone joins | |
| VM host | the computer a VM desktop runs on | [libvirt](https://libvirt.org/) |
| runbook | rules set beforehand for an unreachable machine (*Runbook* in Network settings) | [AWS runbooks](https://docs.aws.amazon.com/wellarchitected/latest/operational-excellence-pillar/ops_ready_to_support_use_runbooks.html) |
| watchdog | the hardware watchdog | |
| Recovery plan | the area that checks that the network would come back (Readiness, Scenarios) | [NIST SP 800-34](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final) |
| Rebuild | rebuilding a machine that was lost or replaced | |
| move, renumber, rekey | moving an app; new network numbers; new secret store keys | |
| name check | `kiwi-server check`: every name answers, every certificate is valid | |

## Disks and keys

| Name | What it is | Source |
|---|---|---|
| Disk unlock | the area, and a machine's settings section, for how a disk is unlocked at boot | |
| Network unlock (NBDE) | the automatic method. Network-bound disk encryption: each disk is bound with Clevis to Tang servers and unlocks at boot while they answer | [Red Hat NBDE](https://access.redhat.com/articles/6987053) |
| At boot | a machine's setting: *Automatic* (unlocked without a person after every restart), *Planned restarts* (after restarts Kiwi made), *On demand* (it waits for Unlock disk) | [Red Hat](https://docs.redhat.com/en/documentation/Red_Hat_Enterprise_Linux/10/html/security_hardening/configuring-automated-unlocking-of-encrypted-volumes-by-using-policy-based-decryption) |
| Tang server | one Tang instance; each machine and PC has a key of its own on it, and it answers only for those it may | [Tang](https://github.com/latchset/tang) |
| Pause automatic unlock | the network's one switch: while it is on, every Automatic machine acts as Planned restarts | |
| Publicly available | a Tang server's switch: laptops away from home reach it through a master's public port. It has the keys of the laptops chosen for it, never a machine's | |
| Away from home | a laptop's setting there: *Off*, *On demand*, *Automatic*, or *Automatic* for some hours | |
| Unlock disk | Its Tang servers answer for a few minutes or Kiwi sends the LUKS password if Boot SSH is on. | |
| Emergency key | a machine's second disk key. After Unlock disk, one Tang server can answer for it even when the usual policy needs several | |
| Tang keys | a Tang server's own key pair; it never holds part of a disk's key | (same source) |
| Clevis binding | a disk's link to Tang servers | [clevis-luks-bind(1)](https://github.com/latchset/clevis/blob/master/src/luks/clevis-luks-bind.1.adoc) |
| Clevis policy | which Tang servers together unlock a disk | [clevis-encrypt-sss(1)](https://github.com/latchset/clevis/blob/master/src/pins/sss/clevis-encrypt-sss.1.adoc) |
| Required responses | how many Tang servers must answer (Clevis's threshold) | (same source) |
| Tang URL | where a Tang server is reached | [Clevis](https://github.com/latchset/clevis) |
| unlock window | network unlock for some minutes only | |
| Tang port forward | the master passing the Tang port on to a Tang server at home | [netfilter](https://www.netfilter.org/documentation/) |
| encryption | full-disk encryption with LUKS | [cryptsetup](https://man7.org/linux/man-pages/man8/cryptsetup.8.html) |
| LUKS password | the secret typed at a LUKS prompt | [clevis-luks-bind(1)](https://github.com/latchset/clevis/blob/master/src/luks/clevis-luks-bind.1.adoc) |
| Self-unlock | a machine's TPM unlocking its own disk at its next reboot, once; *for updates*: at the reboot an update needs | [clevis-encrypt-tpm2(1)](https://github.com/latchset/clevis/blob/master/src/pins/tpm2/clevis-encrypt-tpm2.1.adoc) |
| Control node unlock | the control node unlocking a waiting machine after a restart: it forwards a Tang server or types the LUKS password | [dropbear-initramfs](https://packages.debian.org/stable/dropbear-initramfs) |
| Boot SSH | This switch lets Kiwi send the LUKS password over SSH at boot. It is usually off when Tang on the same LAN unlocks every start. | (same source) |
| initramfs | the early-boot system | [kernel docs](https://docs.kernel.org/filesystems/ramfs-rootfs-initramfs.html) |
| Reboot on Tang loss | a machine restarting into the locked state when its Tang servers are gone for some minutes (the leash) | |
| opener | the helper that opens an SSH tunnel to a waiting initramfs | |
| Rotate | replacing keys | [NIST SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) |
| Skip | leaving a machine out of a rotation | |
| secret store | the encrypted secrets on the control node and on each controller (`secrets.age`); it is opened and closed, never "unlocked" | |
| idle timeout | Kiwi Server closing the secret store when unused | |
| App lock | Kiwi's own lock on the phone | |
| network password | logs in to the control page and opens the secret store there | not "control page password" |
| recovery key | the key you keep offline to recover the secret store | |
| Emergency key (parts) | a separate key for the secret store, split into parts | |
| hybrid keys | classical and post-quantum keys combined; the default for a new network where age 1.3 or later is there | [RFC 9794](https://datatracker.ietf.org/doc/draft-ietf-pquip-pqt-hybrid-terminology/), [age](https://pkg.go.dev/filippo.io/age@v1.3.0) |
| SSH keys | the keys that open machines over SSH (Admin SSH key) | [ssh-keygen](https://man.openbsd.org/ssh-keygen) |
| SSH CA | short-lived SSH certificates (*Sign SSH key*, *Trust SSH CA*) | (same source) |
| CA certificate, fingerprint | the network's CA certificate, and the hash that identifies it | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) |
| service secrets | the passwords inside apps | |
| console password | the password at a machine's console | |
| local admin user | a machine's local SSH user | |
| in sync, out of sync | whether a controller agrees with the control node (*Sync now*) | [Syncthing](https://docs.syncthing.net/) |
| Rotate keys | the place where what a lost or stolen controller knew is made new (a controller's ⋮, *Lost or stolen…*), and the CA and the masters' WireGuard keys | not "Lost controller" |

## Backups

| Name | What it is | Source |
|---|---|---|
| Back up | taking a backup (*Back up now*) | [restic backup](https://restic.readthedocs.io/en/stable/040_backup.html) |
| Save | storing settings, never a backup | |
| Restore | getting data back | [restic restore](https://restic.readthedocs.io/en/stable/050_restore.html) |
| backup | an app's data at one point in time (restic's snapshot; `kiwi-stack snapshots` lists them) | [restic forget](https://restic.readthedocs.io/en/stable/060_forget.html) |
| server snapshot | the hosting provider's image of a server's disk | |
| repository | where a machine's backups are stored | [restic repositories](https://restic.readthedocs.io/en/stable/045_working_with_repos.html) |
| retention policy | which backups are kept | [restic forget](https://restic.readthedocs.io/en/stable/060_forget.html) |
| backup server | the machine that stores the others' backups (restic rest-server) | [rest-server](https://github.com/restic/rest-server) |
| backup client | a machine whose backups a backup server holds | (same source) |
| offsite copy | the backup server's copy at another place | [3-2-1 rule](https://www.backblaze.com/blog/the-3-2-1-backup-strategy/) |
| network backup | the network data as one encrypted, signed file | |
| backup passphrase | the passphrase of a network backup of the older kind, or of a network without a secret store (`--passphrase-file`) | |
| Back up without restoring | going on after a rebuild without restoring | |
| Restore after rebuild | what a rebuilt machine does with its backups: auto or hold | |

## Accounts

| Name | What it is | Source |
|---|---|---|
| account | a person's login to the network's services | [Kanidm](https://kanidm.github.io/kanidm/stable/accounts/people_accounts.html) |
| account group | a Kanidm group such as admins, operators, viewers, games, computers or tech | (same source) |
| Admin | an account's admin right | |
| Desktop login | may log in to managed desktops | |
| invite code | a code that lets someone sign up | [ejabberd mod_invites](https://docs.ejabberd.im/admin/configuration/modules/#mod_invites) |
| sign up | a person asking for an account (*Sign-up requests*) | |
| Registration | an app's own registration switch | [Forgejo](https://forgejo.org/docs/latest/admin/config-cheat-sheet/) |
| New account | an account an admin makes | |
| reset link | a link that sets an account's password | [Kanidm credentials](https://kanidm.github.io/kanidm/stable/accounts/authentication_and_credentials.html) |
| Revoke | taking a right away | [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) |
| single sign-on | logging in to apps with network accounts (OpenID Connect) | [Kanidm OAuth2](https://kanidm.github.io/kanidm/stable/integrations/oauth2.html) |
| log in | logging in; "Sign in with …" stays only on OpenID Connect buttons | |
| CAPTCHA | a bot check | [Wikipedia](https://en.wikipedia.org/wiki/CAPTCHA) |
| Record of processing activities | the GDPR Art. 30 document | [GDPR Art. 30](https://gdpr-info.eu/art-30-gdpr/) |

## Words never used alone

| Word | Only as | |
|---|---|---|
| client | VPN client, backup client, OIDC client, authorized client (Tor) | |
| key | SSH key, LUKS password, controller key, Tang key, WireGuard key, client authorization key, recovery key | |
| the app | Kiwi, Kiwi Server or Kiwi Agent; "app" alone is what runs on a machine | |
