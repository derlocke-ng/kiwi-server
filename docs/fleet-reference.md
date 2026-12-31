# The fleet file in detail

[The fleet file](fleet.md) is the short page. One `fleet.yaml` describes every machine. Every key with a comment is in
[examples/fleet.yaml](https://github.com/derlocke-ng/kiwi-server/blob/main/examples/fleet.yaml).

## An example

```yaml
defaults:                          # every host, unless it says otherwise
  target: ucore                    # coreos | ucore | debian | armbian | coreos-ram (a master in RAM)
  role: bare                       # bare | master | node
  domain: home                     # papaya becomes papaya.home
  names: machine                   # machine: paste.papaya.home | service: paste.home (network.md, Names by service)
  timezone: Europe/Berlin
  disk: /dev/sda                   # WIPED by the ISO. Required for build, not for render
  admin:
    user: core                     # passwordless sudo on every target
    password_hash: $6$…            # the console login, from: openssl passwd -6
    ssh_keys: [~/.ssh/id_ed25519.pub]   # keys, or files holding keys
  network: { dhcp: true }          # or dhcp: false + address/gateway/dns, or an iprange
  updates: { days: [Sun], time: "03:30", length_minutes: 90 }   # a machine without its own time starts
                                   # after its Tang servers' machines (machines.md, Updates)
  tls: { auto: true, ca_dir: secrets/ca }   # the fleet CA; import kiwiCA.pem on your devices
                                   # ca_key: rsa4096 (default), ecdsa-p384, ecdsa-p256 or ed25519 (no browser
                                   # takes it): the kind of key a new CA gets (design/rotate-ca-vpn.md)
  privacy: { logs_days: 7, dns_days: 7, audit_days: 365 }   # how long logs that name people are kept (security.md)
  security: { lock_after: 5 }      # the control page locks after so many minutes unused: 5, 15, 30, 60 or never (control-reference.md)
  ucore: { image: ghcr.io/ublue-os/ucore:stable }
  debian: { release: trixie, partitioning: lvm }

hosts:
  sorbet:                          # the master, on Debian
    role: master
    target: debian
    master:                        # the role's block: stack settings, then one block per module
      vpn-client: { vpn_provider: mullvad, wireguard_private_key: …, wireguard_addresses: 10.66.1.2/32 }
      vpn-server: { wg_host: vpn.example.org }
      dns: { pihole_password: … }
  lime:                            # a gateway node
    role: node
    node:
      preset: gateway                # mesh, dns, dhcp-relay, reverse-proxy, gateway, portainer
      vpn_ip: 10.8.0.6
      pub_iface: eth0
      mesh: { config_a: secrets/lime.home.conf }  # the WireGuard config its master issued (optional:
                                                 # secrets/<hostname>.conf is found by itself)
      dns: { pihole_password: … }
      downloader: { download_dir: /mnt/data/downloads, transmission_password: … }
      sftp: { sftp_password: … }
  papaya:                          # a node with the files
    role: node
    ucore: { image: ghcr.io/ublue-os/ucore-hci:stable }
    node:
      preset: cloud                  # mesh, reverse-proxy, cloud, vault, portainer
      vpn_ip: 10.8.0.25              # optional too: the config's Address is the mesh address
                                     # (no mesh line: `kiwi-server device add fleet.yaml papaya` wrote secrets/papaya.home.conf)
      cloud: { nextcloud_datadir: /mnt/data/nextcloud, memory_limit: 8192M }
```

The console password lives in the fleet file only as its hash. A password typed on the
control page or in Kiwi Server (the desktop app) is kept that way; an older fleet file with
`password:` in the clear moves it with

```bash
kiwi-server secrets admin-password ~/kiwi/fleet.yaml
```

which leaves `password_hash` in the fleet file and the password itself in the secret store,
where `kiwi-server logins` shows it as *Console password*.

The apps' passwords go the same way. A password written for one of a machine's apps
(Pi-hole's, Portainer's, a VPN provider's WireGuard key, a router's password)
moves into the secret store with

```bash
kiwi-server secrets keep ~/kiwi/fleet.yaml
```

It lands in `secrets/pins.json` under `hostname/module/key` and leaves the fleet file. Every
machine keeps the same password: an apply afterwards changes nothing on them.
`kiwi-server secrets show` and `logins` still show each one. A password typed on the
control page or in Kiwi Server goes there automatically when the settings are saved. A password
written in the defaults, for every machine of a role, is not moved: give each machine its
own, or leave it out to have one generated, which changes it.

To take a kept password out again, so that the machine gets a generated one with its next
apply: the control page's *Remove it* box, *Forget* in Kiwi Server, or

```bash
kiwi-server secrets forget ~/kiwi/fleet.yaml papaya portainer.admin_password
```

With a control node, the command clears it there, as the page does, and this computer's copy follows.
A password that a database or an account keeps no longer fits after that: change it there too.

## How settings combine

- Machines override defaults key by key.
- The lists `admin.ssh_keys`, `debian.packages`, `debian.kernel_arguments` and the `coreos.*` lists *add*
  to the defaults.
- File settings are paths relative to the fleet file. Their content is
  embedded into the machine's role script.
- `kiwi-server show fleet.yaml papaya` prints what a machine ends up with,
  secrets masked.
- `kiwi-server roles -v` lists every role and module setting with its
  default.

## The role block

A module role's block holds the **stack settings** at the top and **one block
per module**. The stack settings are `preset`, `vpn_ip`, `pub_iface`,
`docker_dir`, `service_user`, `docker_subnet`, `wg_mtu` and `bridge_mtu`, and
the daily VPN restart and weekly update times.

A node is any module set:

- `preset: gateway | cloud | cloud-gateway | minimal` sets the initial apps.
  Set `cloud-gateway` in the fleet file. `kiwi-server add --preset` accepts only the other three.
- `modules:` replaces the list outright. A cloud node that also downloads is
  `modules: [mesh, reverse-proxy, cloud, vault, downloader]` plus the
  downloader's settings.
- The renderer refuses two modules that publish the same port of the machine.
- `node-gw` and `node-cloud` remain as names for the first two presets.

The master runs nginx inside its VPN server's network namespace, so
`pihole.<hostname>` answers on the VPN address only, for
the groups that may see it. Roles and modules in detail:
[Roles and modules](roles.md).

## Containers

Containers run as **podman quadlets** by default: every container is a systemd
unit under `/etc/containers/systemd`, ordering and restarts come from
systemd, `podman auto-update` pulls new container images, and the compose file stays
next to them as the source and for review. `runtime: docker` in the role
block keeps docker compose.

The setting can be changed later. The next apply fetches the images, stops the
stack, copies the data in named volumes to the other runtime and compares
every file. The old copy stays, and the apply says where it is. If the change
does not go through, the old stack starts again with its data. An apply stops
before it touches anything when both runtimes have data for an app: see
[kiwi-stack's page on it](https://github.com/derlocke-ng/kiwi-stack/blob/main/docs/apply.md#a-change-of-the-container-runtime).

The cloud preset runs Nextcloud from the AIO project's own containers without
the AIO master container: no docker socket, podman-native. Collabora, Talk,
Imaginary, ClamAV, full-text search and the whiteboard are switches. Every
database and service secret is generated from `secrets/seed`, so a re-render
never rotates a password.

## Addresses

A machine on tagged VLANs (a managed switch, a trunk to the machine) gets an
interface per VLAN, with no default route on it (docs/design/lans.md):

```yaml
network:
  address: 192.168.1.30/24
  vlans:
    - { id: 20, address: 192.168.20.5/24, name: iot }     # name: a group of the local network
    - { id: 30, address: 192.168.30.5/24, interface: eth1 }
```

An app answers at one of them only with its `listen` setting: its ports are bound
to that address (`node: { paste: { listen: 192.168.20.5 } }`).

Where available, `through_vpn: true` sends the app's outgoing Internet traffic through
the VPN and blocks it when the VPN is down. Incoming connections stay the same.
On a node this can replace `mesh` with `vpn-client`, as can adding `downloader`, `tor`, `onion`, `xmpp` or `btcpay`.
With two masters in use, a gateway using only `vpn-client` reaches only the first.

Static IP addresses without typing them: `network: { dhcp: false, gateway: …,
iprange: 192.168.1.20-192.168.1.99 }` in the defaults hands each machine with a
static IP address the next free address in file order; a machine's own
`address:` is reserved first.

A node's `vpn_ip` is read from its WireGuard config's `Address` when it is
not set; when both are given and differ, `validate` warns.

## Names and the domain

Set `defaults.network_label` to a private name of up to 40 characters on one line, or leave it blank.
You can change it without running **Apply** or changing the name linked networks use.

Names are `service.hostname.domain`, and the domain is yours to choose:
`kiwi-server init` and Kiwi Server ask when they create a network, and `home`
is the fallback. `validate` says when a choice is a bad one:

- `.home`, `.corp` and `.mail` are strings ICANN will not delegate as public
  top-level domains, and `.internal` is reserved for private use. A name under
  them can never leak to a public registry or be registered by a stranger
  with a browser-trusted certificate.
- `.kiwi`, `.dev` and every two-letter domain are public, so they can.
- `.local` is mDNS and never reaches a DNS server on Apple devices.
- `.lan` is what OpenWrt and many routers call their own LAN, so a router
  then answers it itself instead of forwarding the network's names.

## On the machine

The stack's data directories belong to `service_user` (the local admin user unless
set: uid 1000 on a fresh install, matching the containers' PUID defaults);
the rendered files stay root's.

```bash
sudo kiwi-stack status
sudo kiwi-stack verify
```

Other commands include `start`, `stop`, `update`, `logs`, `backup`, `snapshots`, `restore` and `cache-near`.
`kiwi-stack vpn-restart` also restarts the containers that share the VPN client's
network namespace (Transmission, JDownloader).

For containers that share a network namespace, use `sudo kiwi-stack restart`.
With Docker Compose, recreate the containers together with `docker compose up -d`.

From the VPN a node answers on 80 and 443, on 22 for SSH, and on the ports its apps name.
More ports: `mesh: { vpn_ports: [8080/tcp, 27015-27020/udp] }`. No SSH over the VPN:
`mesh: { mesh_ssh: false }`. `vpn-client` has the same two settings.
The machine's page lists them at *Open on the VPN*.

## Migrating a v1 machine

To migrate a machine that ran a v1 stack in place:

- Set `docker_subnet` to what it used.
- Rename its data directories to the module names (`kmvpn-server` →
  `km-vpn-server`, `knvault` → `kn-vault`, …) before the first start, so
  the VPN server keeps its keys and the apps their data.
- The default runtime is podman now. A machine that still runs the v1 docker
  compose stack either keeps it with `runtime: docker` in the role block, or
  has the old stack stopped before the role runs. The role script does not
  stop docker containers.
