# The control plane

Agreed in October 2026, extended at the end of that month (the OS image, the
names, the NBDE design, managed masters). kiwi-server stops being only a tool
on the admin's own computer (a *controller*) and becomes a service that can run
on a node, so a Kiwi network can be created and managed without a Linux
computer, from a phone, and by more than one person. Nothing here replaces the
render-time model: machines stay reproducible from the fleet file; the control
plane is the thing that holds the fleet file and runs the renderer.

## Layers

1. **kiwi-modules**: the module definitions and the render contract for one
   machine. No knowledge of the network: DNS records, the master's VPN
   address, CA, VPN subnet are explicit inputs.
2. **kiwi-stack**: the machine side. Quadlets or compose, the `kiwi-stack`
   CLI (start, stop, update, status, logs, backup, restore, health), the unit
   templates, `kiwi-stack apply DIR`. Installable from a tarball on any
   CoreOS or Debian machine; no UI.
3. **kiwi-server core**: the Python library and CLI: the network, machines,
   operating systems, install media (a machine's own installer), CA, devices,
   apply. Headless, as today.
4. **The control module**: the core packaged as a container with an API and
   a web UI (the *control page*), run as an app on a node like any other app
   (an *app* is what runs on a machine, from a module). Its data directory is
   the network directory (fleet file, secrets, CA, output), which the network
   backup (the network's settings and keys as one encrypted file) already
   ships to the other nodes.
5. **Front ends**: the control page (primary), Kiwi Server (the desktop app
   for controllers; it stays and talks to the local CLI or, over the VPN, to
   the node that runs the control module), the CLI. All logic lives in the
   core behind the API; a front end never grows logic of its own.

## Where it runs

On the gateway node at home, reachable on the VPN for the admin group only,
on an encrypted disk once Tang lands. That node is the *control node*. Not on
the rented master: the control node holds the CA key, every secret and SSH
access to every node. The master stays the always-on machine that passes
traffic on. The control node renders itself like any other node; `apply` on
its own machine restarts every app on it, so that path restarts the control
container last and must survive its own restart (the role script runs outside
the container).

The first machine is bootstrapped without a control node: by the CLI or Kiwi
Server on a controller, or by the first-run setup page. Since 2.81.0
`serve --wait` on a machine with no secret store and no fleet file shows the
first-run setup of `init` (docs/control.md, Start a network from the page),
guarded by a setup code that `serve` prints; the generic install media will
show the same page at first boot.

The rented master is replaceable: it passes traffic on and holds what it
needs for that (the WireGuard server's key and peers, its own passwords, its
leaf certificate), and nothing that is the network (the seed, the CA key, the
fleet file, the nodes' configurations). Losing it costs a re-apply from the
control node; losing the control node costs a restore of the network backup.

## Users

A `users:` block in the fleet file with two kinds of user:

- **network admin**: everything.
- **node admin**: bound to a list of machines. Sees and manages those
  machines' status, logs, workloads, backups and the devices they add to the
  VPN groups the network admin allows; sees nothing of the master, the CA,
  other nodes or other VPN groups.

Authorization is checked in the API, so every front end obeys it. Login: a
password plus a client certificate from the network's CA, or WebAuthn. Every
change is written to an audit log in the network directory.

## Setting up machines

Two paths, both kept:

- **Install media per machine with embedded secrets** (today's path) for
  offline installs, asked for by name and warned about (Secrets, below).
- **Generic install media per operating system**, built once by CI and
  published as a release artifact, carrying no secrets. On first boot they
  fetch the machine's role from the control node with a one-time join token:
  `ignition.config.url` on CoreOS, `preseed/url` on Debian. A hand-installed
  machine or a remote VPS is adopted with
  `curl https://control.<host>.<tld>/join/<token> | sudo bash`.
  The control node renders on demand, so the token is the only thing a person
  types. The control node's container image is the build tools' image (butane,
  coreos-installer, xorriso), so it also builds and serves install media per
  machine.
  Decided on 19 November 2026 (the owner): no join endpoint on the Internet.
  The master opens the website, the services and the VPN, nothing more, and
  `control.<host>` answers on the VPN only. A machine at another site comes
  onto the VPN first instead: its install media carry a one-time VPN key, and
  its setup comes over the VPN (Install over VPN,
  `install.over_vpn`, built in 2.235.0; join.py).

With the OS image (next section) the generic install media are the stock
Fedora CoreOS live ISO plus a small Ignition config that switches the
installed system to that image and fetches its role with the token. A VPS the
hosting provider installed runs the join line from cloud-init user-data at
creation, or by hand; where a hosting provider offers neither an ISO nor
user-data, `coreos-installer` from its rescue system installs the same thing.
Before any apply to a machine someone else installed,
`kiwi-server probe <ssh target>` reports what it is (OS,
architecture, podman or docker and their versions, catatonit, whether sudo
asks for a password, disks, interfaces and routes, listening ports, running
containers, whether a DHCP server answers on its LAN) as JSON, and the fleet
file's `disk`, `pub_iface` and `address` are filled from it; `init` runs the
same probe locally for the LAN's subnet, default gateway and DNS servers. It
is a shell script, so it runs on CoreOS without Python. Where the hosting
provider has an API, the probe needs no SSH at all: netcup's SCP API names a
server's disks with their driver (VIRTIO is `/dev/vda`, VIRTIO_SCSI or SATA is
`/dev/sda`), uploads and attaches an ISO, sets the boot order, powers the
machine, and installs a disk image — everything the first hardware round
did by hand in a panel. `kiwi-server vps` wraps it for one machine; the
orchard's driver for hosting providers is the same API client used for many
(ROADMAP, the netcup item).

## The OS image

One bootable container image (bootc), the *OS image*, built and signed by CI
in the [phoenix-server](https://github.com/derlocke-ng/phoenix-server) repository, for every
machine kiwi-server sets up on the CoreOS lineage: plain uCore (or Fedora
CoreOS) plus `kiwi-stack`, `kiwimodules`, `dracut-sshd` for SSH in the
initramfs when unlocking falls back to a person, and the build tools the
control node needs. **One image, not one per
role**: the role is a bundle, it arrives at first boot (from the user-data,
the join token or the Ignition config made for the machine) and `kiwi-stack`
applies it, so a master and a node run the same image. Updates are
`bootc upgrade` in the machine's maintenance window (when updates may reboot
it); the containers keep `AutoUpdate`. kiwi-server pins the image by tag, as
it will pin kiwi-stack and kiwi-modules. Debian stays an operating system to
choose for machines that have to be Debian. The OS line is *phoenix*:
phoenix-server is this image, phoenix-desktop the Bluefin-based desktop
image that comes later (with Kiwi Agent, the app on a person's computer: the
roadmap's Bluefin item grown into managing several desktops through this
API), phoenix-docs their documentation.

The image gets onto a disk in three ways, all of them existing tools:

1. **The Fedora CoreOS live ISO with Ignition**, today's path. Ignition
   writes `/etc/containers/policy.json` and the cosign public key *before*
   the switch, so the installed system makes one signed `bootc switch` to
   the image and reboots once (uCore's autorebase needs the unsigned step
   only because the policy is not on disk yet). Ignition keeps everything
   it does today, the LUKS setup among it. `coreos-installer iso customize`
   does not touch the signed EFI binaries, so Secure Boot stays intact.
2. **bootc-image-builder** from the image itself: a raw or qcow2 disk image
   for hosting providers that import one (the cleanest way to create a
   master), or an Anaconda ISO where Ignition is not wanted. No switch at all.
3. **From a running system**: `bootc install to-existing-root` on a
   hosting provider's stock OS, or `coreos-installer` from a rescue system.

Two signatures, neither a burden: the *image* is signed with cosign in CI
and `policy.json` on every machine requires that signature; the signing key
is kept off every machine, on a hardware token or offline, because whoever can sign
controls every machine that pulls. *Secure Boot* uses Fedora's shim and
kernel signatures, which the image keeps as long as it ships no kernel
modules of its own: the `-zfs` and `-nvidia` uCore variants carry ublue's
akmods and need ublue's MOK enrolled once at a console, so the image is
built on plain uCore or Fedora CoreOS and a VPS nobody ever sees a screen of
boots with Secure Boot on.

Considered and not chosen (October 2026): Ansible (Python on every machine,
which CoreOS has not; a second source of truth beside the fleet file; heavy
to embed in the control module), Nix on Debian (packages, not the system),
NixOS (`nixos-anywhere` with `disko` is the one tool that installs a
declared system with LUKS onto a running machine over SSH, but it is a
third OS and a rewrite of the machine side; a `target: nixos` later at most).
pyinfra would fit the runtime half better than Ansible if an engine were
ever wanted; `kiwi-stack` is that engine.

## Workloads

Modules stay declarative and render-time. Dynamic workloads (game servers,
apps started from the control page) use the runtime path: podman's remote API
over SSH (`podman --remote --url ssh://user@node/run/podman/podman.sock`), docker's
`DOCKER_HOST=ssh://` likewise. The control node already has SSH to every node
for `apply`; no machine agent (a background service on each machine) is
needed. A small machine agent with mTLS from the network's CA can come later
for streaming logs and events.

Containers created at runtime must not carry kiwi-stack's quadlet marker
(a re-apply removes marked units) and, if they are quadlets, must be
`PartOf=kiwi-stack.target` so stop and restart reach them. They are labelled
(`io.kiwi.workload=<kind>/<name>`) so status, backups and cleanup find them.

## The game plugin

kiwi-game is a workload plugin of the control node, not a separate UI: it
reuses authentication, the connections to the nodes, port and name
reservations, DNS and backups. It may live in its own repository that the
control node loads. It owns the game catalog (image, ports, data layout per
game), idle shutdown of unused servers, wake on first packet (a listener on the
reserved ports that starts the container and hands over), and its UI pages.

On the node, one `game` app reserves at render time what the plugin
needs, as its settings:

- a port range for games (tcp and udp), published on the machine, opened in
  the machine's firewall and forwarded through the VPN client's DNAT so the
  VPN reaches them (the node's VPN address);
- an address range on the apps' container network that the renderer never
  gives to the containers of other apps, so DNAT can target game containers;
- the data directory and its backup paths;
- the web address `games.<host>.<tld>` for the UI behind the reverse proxy;
- the podman or docker socket with the SELinux label disabled, as
  Portainer does.

Game containers run on the apps' container network with an address from the
reserved range and `restart` policies set by the plugin; they do not
auto-update (the catalog pins images by tag or digest).

## Names

Masters are named after fruit dishes (`crumble`, `sorbet`, `compote`,
`chutney`, `strudel`, `cobbler`, `trifle`, `cider`), nodes after fruits
(`papaya`, `lychee`, `guava`, `quince`, `damson`). A name is settable; the
default is a random, unused pick from two lists of DNS-safe single words, in
`init`, in the control plane when a tenant creates a node, in `enroll` for
a device without a name. The kind of a machine is readable in every log line.

## Exits

A master is a WireGuard server with an exit, and the exit has three modes.
The third uses a linked network. The three names below are from the design.

- **`provider`**, today's master: the VPN client (gluetun) holds a
  commercial VPN provider's WireGuard config, and the server's default route
  goes through the VPN client: multihop (the traffic passes two VPN servers in
  a row). `dns.mullvad_socks` makes sense here only.
- **`direct`**: no VPN client; the machines and devices on the VPN go out
  through the master's own uplink. This renders today with `modules: [vpn-server, dns, tor,
  reverse-proxy]` in the master's block (the double-hop block of `start.sh`
  is skipped, the VPN groups are masqueraded out of `eth0`, the Pi-hole
  asks its fallback resolvers directly). A VPS that is only a VPN server.
- **`master`**: a device on the first master's VPN reaches the Internet at
  *another network's master*: **multihop**, and the second master sees only
  the first. Since 2.91.0 this rides the link to that *linked network* (another
  Kiwi network linked to this one; `exit: true` for it,
  `internet: true` on its side; design/federation.md, The exit): no
  VPN client, no second tunnel, no machine on another network's VPN. The first plan,
  the VPN client holding a WireGuard config that the other master issued,
  stays as the `custom` provider for an exit that is not a Kiwi network.

`master.exit: provider | direct | master` is the setting to add: it drops
or configures the VPN client, ties `mullvad_socks` to the VPN provider being
Mullvad, and lets `validate` say what the devices on a master's VPN will exit through.
Every master also carries Tor's SOCKS5 on the VPN (`tor.socks_policy_accept`)
and, with the records, a VPN provider's own SOCKS5 proxies by name.

A set of such masters run by one admin, linked, is a VPN provider of
one's own: entry masters in one country, exit masters in others, multihop
between them, Tor inside, the devices added through the control plane and
the masters themselves through the orchard. Nothing in it is a new component;
it is the three exit modes, linked networks and the orchard used together.

## NBDE

Full disk encryption everywhere, with Tang and Clevis and nested Shamir
(HANDOFF, decisions to keep). This section is the design of NBDE
(Network-Bound Disk Encryption: each machine's disk is bound with Clevis to
Tang servers and opens at boot when enough of them answer), agreed at the end
of October 2026; it replaces the reverse SSH tunnel of the earlier plan with a
Tang port forward that is netfilter only.

**Threat model.** A thief takes the whole machine, not the disk. FDE protects
a machine that is off: the thing to make fail is a stolen machine booting
somewhere else and unlocking by itself. A TPM alone cannot do that (the
machine boots, the TPM hands over the key), so the network's own machines bind
no TPM; `tpm2` is an added pin for people who want "this hardware *and* the
network agreed", never a pin that unlocks alone. What distinguishes a
legitimate reboot is *where* it happens and *who* is present: a share that
stays in the house, a gate on where the request comes from, a share that
exists only while the owner's controller is on. A machine the thief keeps
running is unlocked by definition, as every server is; the *leash* below locks
it again when it leaves its house.

**Tang servers.** Each Tang server is a policy with its own Tang keys (this
design first called one a *ring*, and the fleet file below still does). Tang
servers run as containers (the `tang` module, one instance per Tang server),
and a Tang server that does not serve is a stopped container: nothing
listens, nothing to firewall.

| Tang server | mode | binds it |
|---|---|---|
| `infra` | always serving, on the control node | nodes and masters: what must come back by itself |
| `desktops`, `desktops-2`, … | triggerable: stopped until the control node starts it for an unlock window (automated unlocking for some minutes only; a button on the control page, an API call, the owner's phone being on the VPN) | the owner's or a household's desktops |
| `operator` | the controller Tang server: served by the owner's controller through Kiwi Server (`kiwi-server tang serve --ring operator`, a podman container, the port opened in the controller's firewall); the controller being on is the trigger | the control node |
| `emergency` | offline: Tang keys generated once and exported to the owner (USB stick, printed, password manager); no machine serves them. In an emergency the owner starts `kiwi-server tang serve --ring emergency --keys /media/usb` anywhere, for an unlock window | only the machines and desktops marked for it |

A Tang server unlocks only the machines and desktops that bound it, so
starting `emergency` never touches one that was not marked for it, and a
`desktops` unlock window never touches a node.

**Per machine or desktop**, in the fleet file (and in the enrolment bundle for
a desktop):

```yaml
unlock:
  rings: [infra]          # the rings that may unlock it unattended
  local_tang: router      # the share at its site: the house test
  threshold: 2            # of the rings and local shares listed
  emergency: true         # also bound to the emergency ring
  tpm: false              # add a tpm2 pin (people who want one)
  leash: true             # reboot into the locked state when the local share is gone for 10 min
```

rendered into one Clevis policy (which Tang servers together unlock the disk,
as an SSS tree), for a node
`sss t=1 { sss t=2 {tang infra, tang router}, tang emergency, passphrase }`:
unattended unlocking needs two shares, the emergency Tang server alone works,
and a person with the LUKS password (the secret typed at the disk's prompt)
always can. For a desktop `sss t=1 { tang desktops, tang
emergency }`, with `tpm: true` as `sss t=2 {tpm2, tang desktops}`. The
**control node** cannot serve itself, so its shares are elsewhere:
`sss t=2 {tang router, tang operator, tang mirror}`, any two of the house's
router, the owner's controller and a *mirror* of the `infra` Tang server on
another node (Tang keys are files; two houses mirror each other's Tang
servers, which is also what lets each house reboot while the other is down).
Home with the controller on, or at night with the other house up: unattended.
The machine carried off: router on the wall, controller on the desk, mirror
behind the gate: locked.

**Where a request goes.** The initramfs of a rebooting machine has a network
connection and the stock `tang` pin, nothing else: no WireGuard, no SSH client, no
certificate, no key material on the unencrypted boot partition. Its Tang URLs
are the house router and the master's public IP address.

- *The house share* is Tang on the router (OpenWrt has the package;
  `kiwi-server openwrt` writes it), or a second node in the house. It must be
  another router or machine, one that stays behind when the machine leaves.
- *The control node's Tang servers* sit on its VPN address through the VPN
  client's DNAT (`extra_dnat_rules: ["7500/tcp:kn-tang-infra:7500"]`, the
  pattern of the rule for SSH over the VPN); the VPN reaches them, and nothing
  connects to the control node from outside.
- *The master forwards* its public Tang ports into the VPN (the *Tang port
  forward*) with netfilter rules in the WireGuard server's namespace, where
  its firewall already lives and `wg show` is visible:
  `vpn-server.published_ports` publishes the Tang ports, `unlock_relay:` (Tang
  server → port → VPN address) renders the DNAT over `wg0` with an SNAT to the
  master's VPN address, and the **endpoint gate** allows a Tang port only from
  the recent WireGuard endpoint addresses of the network's machines,
  rate-limited and logged: a node rebooting at home comes from the address it
  had a minute ago; a stolen machine elsewhere is dropped before Tang hears of
  it. Mirrors are more rules on more ports. No userspace process: the packet
  never leaves the kernel on the master, and the master learns nothing it can
  use (Tang's exchange is safe in the clear and the LUKS header holds the
  server's thumbprint, so a port forward can only make an unlock fail).
- *Not TLS.* Client certificates would authenticate the machine, which is
  what was stolen, and would sit on the boot partition; Clevis's `tang` pin
  speaks plain HTTP by design. The mTLS of the network's CA belongs to the
  hops inside the running system: the machine agent and the heartbeat, the
  API, NFS with kernel TLS.

**Binding.** CoreOS: Ignition `boot_device.luks` with `clevis.tang` and
`threshold` for the simple trees, `clevis.custom` for the nested ones.
Debian: the preseed installs with a LUKS password, the role script runs `clevis
luks bind … sss '<tree>'` and shreds the password (ROADMAP, problem 15).
Desktops: through the Bluefin enrolment bundle. Rotation is a job of the
control node: `tang` rotates a Tang server's keys, then every machine or
desktop bound to it gets `clevis luks
regen` over SSH when it is up, queued until then; rotating `emergency` means
exporting its Tang keys again.

**Fallback and tooling.** `dracut-sshd` in the image and `dropbear-initramfs`
on Debian keep an SSH server in the initramfs; `kiwi-server unlock <host>
--manual` connects (directly for a public master, on the LAN for a node at
home) to type the LUKS password or forward a Tang server by hand. For a
machine in another house the fallback is simpler: the person there types the
LUKS password at the console. The control node logs every unlock to the audit
log and sends a notification; the `leash` is a timer on the machine that
checks the local share's advertisement and reboots into the locked state when
it has been gone for ten minutes, optional per machine because a router
replacement must not take a node down. Nodes: the stock pin; master: rules in
`start.sh`; control node: `tang` containers; controller: `kiwi-server tang`.
Nothing new in the initramfs, which is the one stage that cannot be restarted
to try again.

## Secrets

The [secret store](../security-reference.md#the-secret-store) encrypts the network's secrets in `secrets.age`.
With a control node, bare install media carry a key of their own. At first contact the machine agent
uses it to get the machine's key and can then fetch its bundles. [A new machine](engine.md#a-new-machine)
describes the checks. **Offline media carry the role's secrets.** Keep them safe.

The rest of this section records the November 2026 design, including the proposed join token.

**What install media carry.** Install media with a join token, an ISO or a
script, hold only:

| On the medium | Why it may be lost |
|---|---|
| the one-time join token and the control node's address | works once, expires, belongs to one machine, can be revoked |
| the network's CA certificate | public, and how the machine knows it is talking to the control node |
| a one-time LUKS password, if the disk is encrypted | useless after first contact |
| the console password hash and the admin's SSH public keys | a hash and public keys |

Everything else comes from the control node over TLS once the token is
accepted. Never the seed: it derives every generated secret of the network,
so one lost install medium would give away all of them, and a seed cannot be
revoked.

**Offline media** keep today's path for a machine that cannot reach a
control node: the whole role with its secrets on the ISO or in the script.
They are asked for by name (`build --offline`, `script --offline`), say when
they are made that whoever holds them holds those secrets, and are deleted
or encrypted once written. Until the control node exists, `build` makes bare
media by default and `apply` does the control node's work, pushing the role
over SSH.

**The one-time LUKS password.** The network generates a random password for the install
and keeps it in the secret store until it is replaced. Like other generated LUKS passwords,
export passwords and generated Jabber passwords, it has four groups of five characters
separated by dots. The 20 choices from `abcdefghjkmnpqrstuvwx23456789` give about 97 bits
of entropy even when the pattern is known. The dot is on the same key on German and US
keyboards, which matters when the boot screen uses an unexpected layout.
At first contact it is replaced:
`clevis luks bind` with the machine's Clevis policy where a Tang server exists
(NBDE, Binding); a generated LUKS password, as easy to type, kept in the
secret store where none does. Then the old keyslot goes and the copies of the
password are shredded (ROADMAP, problem 15). Where Ignition binds Tang during
the install there is no password to carry.

A hash cannot stand in for it. A hash only checks a password; LUKS derives
the key to its keyslot from the password, so it needs the password to
create or open one, and a stored KDF output would itself open the disk.
Replacing a keyslot also keeps the volume key: anyone who copied the LUKS
header while the one-time LUKS password was valid can still decrypt the disk.
The Debian installer alone has no copy of that header. The hosting provider
can copy it during the install, and a [board's disk image](../boards.md#the-disks-volume-key)
already includes it. When replacing the one-time password, `apply` can also
run `cryptsetup reencrypt` for a new volume key before the role's secrets
reach the disk. This defaults on for a master.

**The fleet file** ends up with no secrets in it, so it stays readable and
diffable:

| Today a literal | Becomes |
|---|---|
| the admin's console `password` | `password_hash`, which exists |
| Vaultwarden's admin token | stays empty, which keeps the admin page off; when set, an Argon2 hash works |
| Pi-hole's, Portainer's, Nextcloud's and the other service secrets | generated from the seed (`generate: true`, as the secrets of the cloud app already are), printed on request by `kiwi-server secrets show <fleet> <host> <setting>` |
| the Debian LUKS password (`passphrase`) | the one-time LUKS password above |
| the commercial VPN provider's WireGuard key, `wireguard_config` files | the secret store: these are keys, nothing can replace them |

`validate` refuses a literal secret unless the fleet file is itself
encrypted (`fleet.yaml.age`, opened like the secret store), so the file needs
opening exactly when plaintext is in it.

**The secret store** (the file, the keyring and recovery identities, `secrets
unlock|lock|status` exist since 2.17.0) holds what cannot be hashed or generated: the seed, the
CA key, WireGuard configurations, any admin SSH key kept with the network, the
one-time LUKS passwords. One file per network, `secrets.age`, a tar of what is
`secrets/` today, which nothing but `age` and `tar` opens by hand, as `openssl` and
`tar` open the network backup. `age` encrypts to several recipients, so each
way of opening it has its own identity and losing one loses nothing:

| Where | The identity |
|---|---|
| a controller | in the GNOME Keyring (the Secret Service API), so logging in unlocks the keyring; a prompted passphrase where there is no keyring |
| the control node | sealed with Clevis to the Clevis policy its disk uses (NBDE), so it opens at service start with nobody there |
| recovery key | on paper or in a password manager, beside the `emergency` Tang server's keys |
| a hardware key | `age-plugin-yubikey`, one more recipient |

`kiwi-server secrets unlock` opens the secret store into a tmpfs
(`$XDG_RUNTIME_DIR` on a controller, a tmpfs mount in the control container);
`lock` or a timer closes it, and changes are encrypted back. (Not
`kiwi-server unlock`, which is the disk's.) `output/` renders into the same
tmpfs, since nothing in it is a source, and install media that have to reach
a disk or a USB stick are safe by construction or are the offline case above.
The network backup becomes the secret store plus the fleet file, which moves
it to `age` as ROADMAP problem 21 asks.

This protects copies of the store file, backups and a machine that is off.
While the secret store is open, anything running as the same user can read
it, and on a controller anything running as the user can ask the keyring for
the identity.

Considered and not chosen (November 2026): the keyring as the secret store
(built for small secrets, no way to scope an item to one program, absent on a
headless control node); an encrypted database such as SQLCipher for the
secrets (a dependency, and recovery would need that software rather than
`age`). The control node does want SQLite for state that changes: join
tokens (stored hashed; issued, used, expired) and the rotation queue.

**Order.** The first two steps need no control node: bare media by default
with `--offline`, the one-time LUKS password and the literals gone from the
fleet file; then the secret store and `kiwi-server secrets`. The join token
comes with the control module and the OS image.

## Managed masters: the orchard

The owner, and later others, will run many masters for people who manage
their own nodes. That is a different product, and it shares nothing with a
tenant's network but the OS image and a heartbeat:

- **A tenant's network** is the control plane above: the control node at
  the tenant's home holds the seed, the CA, the fleet file and every
  configuration; its master is the rented machine that passes traffic on.
  The hosting provider of the master cannot read the tenant's network, which
  is what makes hosting sellable and keeps the hosting provider out of the
  blast radius of a tenant's mistakes. Isolation is by VM, one master per
  tenant, no shared control plane across tenants.
- **The orchard** is a separate program or a kiwi-server plugin, an API
  client like Kiwi Server, written for anyone who runs several masters: it
  creates VPSes through the APIs of hosting providers, hands each one its
  install (install media, disk image import or rescue install) and a one-time
  registration token, receives a heartbeat from every master (version,
  health, disk, last update; mTLS with a certificate issued at provisioning),
  and controls rollouts by moving image tags per channel (`stable`, `canary`,
  a per-tenant pin). It cannot log in to a master, read a network or touch a
  node. A tenant may send their encrypted network backup to the hosting
  provider's storage; the hosting provider holds ciphertext.
- **Linked networks and the orchard are two uses of one API**: masters that
  trust each other's CA and delegate names are API clients of each other; the
  orchard is an API client of many. The API is designed once for both, so the
  orchard comes almost free when linked networks land, and it comes after
  them.

## API

FastAPI over the core, OpenAPI-described so Kiwi Server gets a generated
API client. Resources: network, machines, roles, modules, renders, install
media, devices, backups, workloads, users, audit log. Long operations (render,
build, apply, backup) are jobs with streamed logs. The web pages are Jinja
templates with HTMX for the interactive parts: no JavaScript build toolchain
on a node.

## Order

Bug round one, the split, port ranges and the backup key, then `serve` and
the control module, then the OS image and the join token, then workloads and
the game plugin; after that NBDE, the standby master, linked networks and the
orchard. See [../ROADMAP.md](../ROADMAP.md).
