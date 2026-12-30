# Module reference

This page is for people who write modules: every key and what it does. New to it? Start with
[An app of your own](own-apps.md), which builds one from start to finish.

A module is the folder that describes one app: Nextcloud, Pi-hole, the VPN client. A machine's **role** and the apps you
choose decide which modules it gets. kiwi-server fills them in for that machine and makes one *stack* of them: a compose
file, the apps' configuration files and the machine's systemd units. The machine's role script unpacks the stack and
starts it. Its containers run as podman quadlets, or with docker compose where the setting `runtime` is `docker`.

The templates are filled in where kiwi-server runs, never on the machine.

## A module directory

```
modules/<name>/
├── module.yaml              what it is, what it needs, its settings
├── docker-compose.yml.j2    its services (merged into the host's compose file)
└── *.j2                     any config file it ships (nginx.conf, post-rules.txt, gw.sh, torrc …)
```

Templates are Jinja2. Every template sees the **machine context**:

| variable | meaning |
|---|---|
| `hostname`, `node_type` | the machine's name; `master` or `node` |
| `container_prefix`, `network_name` | `km` / `knet-master` on a master, `kn` / `knet-node` on a node |
| `container_ip`, `container_ips` | this app's address on the stack network, and every app's |
| `docker_subnet`, `docker_subnet_base`, `docker_gateway`, `bridge_mtu` | the stack network |
| `wg_mtu` | the tunnels' MTU: gluetun's, the master's `wg0` and the WireGuard configs |
| `docker_dir`, `service_user`, `timezone` | the stack directory and its owner |
| `master_ip`, `mesh_subnet`, `mesh_via`, `domain` | the master's VPN address, the VPN subnet, the container the machine routes it through, the network's domain |
| `runtime` | `podman` (quadlets) or `docker` (compose) — the compose fragment is the source either way |
| `vpn_ip`, `pub_iface` | the machine's VPN address and LAN interface |
| `proxy_ip`, `vpn_client_ip`, `dns_ip` | the reverse proxy's, VPN client's and Pi-hole's addresses (empty when absent) |
| `has_<module>` | `has_cloud`, `has_reverse_proxy` … for every enabled module |
| `module_config` | every enabled module's resolved settings, by module name |
| `dns_records`, `mesh_ips` | the network's `(address, name)` records and the VPN addresses in them |
| `enable_vpn_dnat`, `module_rules` | whether VPN traffic on 80/443 is forwarded to the reverse proxy, and the ways in from the VPN that other modules name |
| `upstreams`, `servers` | the reverse proxy's aggregated blocks |
| `<file setting>_present` | `wireguard_config_present` — whether that file setting was given |

plus the module's own settings by key, and the lowercased `env.optional`
defaults of its module.yaml.

Addresses follow the v1 plan so a migrated machine keeps them: vpn-client
`.2`, vpn-server `.3`, dns `.4`, reverse-proxy `.5`, cloud `.6`, vault `.7`,
tor `.8`, downloader `.9`, gateway `.10`, portainer `.250`, sftp `.251`; any
other module counts up from `.100`. A machine overrides one with
`container_ip:` in that module's block.

## module.yaml

```yaml
schema_version: "1.0"
module:
  name: vault                    # must equal the directory name
  title: Vaultwarden             # shown in the GUI
  description: One line.
  category: security             # core | network | productivity | security | storage | gaming | system
  node_types: [node]             # where it may run (default: both)

dependencies:
  required: [vpn-client, reverse-proxy]   # (the mesh app does for vpn-client) added automatically, rendered first
  optional: []

network:
  needs_vpn_dnat: true           # mesh traffic for the host's vpn_ip on 80/443 -> reverse proxy
  open_ports: ["{{ sftp_port }}/tcp"]     # what the HOST firewall must allow (templated)

firewall:
  scope: vpn-client              # vpn-client: ways in from the VPN, for the mesh app and gluetun alike.
  rules:                         # host / self: the module applies its own rules (gw.sh, start.sh);
    - "-t nat -A PREROUTING -d ${VPN_IP} -p tcp --dport {{ sftp_port }} -j DNAT --to-destination {{ container_ip }}:22"
                                 # rules: listed under those scopes are documentation, nothing reads them

templates:
  compose: docker-compose.yml.j2 # merged into the host's compose file
  torrc: torrc.j2                # any other key: rendered to outputs.<key>

outputs:                         # where rendered templates and file settings land
  torrc: { path: "{{ container_prefix }}-tor/etc/torrc", mode: 0644 }
  systemd_service: { kind: host_unit, name: kn-gateway.service }   # a unit on the host instead
  wireguard_config: { path: "{{ container_prefix }}-vpn-client/wg0.conf", mode: 0600 }
  refresh_timer: { kind: host_unit, name: "{{ container_prefix }}-x.timer", when: x_enabled }
                                 # when: only rendered while that context value is truthy
  names: { path: "{{ container_prefix }}-pihole/names/kiwi.hosts", live: true }
                                 # live: the running part reads the file again by itself, so a
                                 # change restarts nothing (dnsmasq's hostsdir, for example)
  server: { path: "{{ container_prefix }}-x/{{ item }}.conf", each: servers }
                                 # each: one file per key of a map setting or value of a list;
                                 # {{ item }} is that key, in the path (or a unit's name) and in the template

storage:
  volumes: [portainer_data]      # named volumes (the compose fragment may declare them too)
  bind_mounts:
    - { host: "${DOCKERDIR}/{{ container_prefix }}-vault", type: dir, required: true }
    - { host: "${DOCKERDIR}/{{ container_prefix }}-vault/x", type: dir, when: x_enabled }   # when: as above
    - { each: shared_folders, type: dir }   # one directory per value of a list or map setting
                                 # required: a folder outside the stack's directory whose disk is not
                                 # mounted keeps the containers with it down (so does one in `backup:`)

backup:                          # what the backup module keeps; a module without this block has nothing worth keeping
  frozen:                        # read with these containers paused: a database's files, a consistent copy without a dump
    containers: ["{{ container_prefix }}-db"]   # one item may name several, a space between them
    volumes: [app_db]
    paths: []
  before:                        # run before a backup reads anything, one command a line; a failure fails the run
    - "dump_postgres {{ container_prefix }}-db"   # pg_dumpall into kiwi/backup/dumps/<module>, kept with the frozen part
                                 # (dump NAME CONTAINER COMMAND... keeps what any command in a container writes)
  paths:                         # read with everything running, however long that takes
    - "{{ data_path }}"
    - { each: shared_folders }
  volumes: []
  exclude: ["{{ data_path }}/thumbs", "appdata_*/preview"]   # absolute: a path on the host; else a restic pattern
  # aside: true                  # only with before: and after_restore:, nothing else: the backup holds what before: exports from
                                 # the running module, after_restore: puts it back, and nothing of it ever stops (dns).
                                 # A machine that keeps nothing else needs no backup

host_integration:
  sysctl: { net.ipv4.ip_forward: 1 }
  kernel_modules: [wireguard]
  disable_resolved_stub: true    # the dns module: free port 53 from systemd-resolved

urls:                            # printed when the role finished
  - "Vaultwarden: {{ vault_domain or 'https://vault.' ~ hostname }}"

nginx:                           # server blocks for the reverse proxy (see below)
  ...

logins:                          # what a person signs in to (see below)
  ...

fail2ban:                        # what a wrong login looks like in its log (see below)
  ...

preflight:                       # asked on the machine before an apply writes the stack (see below)
  ...

settings:                        # the user-facing settings (see below)
  ...
```

`validate:` lists checks over the module's context — `- { when: "collabora and
onlyoffice", error: "..." }` — that fail the render with that message. A
`secret` setting with `generate: true` is derived from the network's
`secrets/seed` when the fleet file leaves it empty, the same at every render.

With `runtime: podman` the renderer translates the Compose fragment to Quadlet units.
The accepted service keys are `image`, `container_name`, `environment`, `volumes`, `networks`, `network_mode`,
`ports`, `expose`, `cap_add`, `cap_drop`, `sysctls`, `devices`, `restart`, `logging`, `security_opt`, `init`,
`read_only`, `tmpfs`, `user`, `shm_size`, `stop_grace_period`, `hostname`, `command`, `depends_on`, `healthcheck`,
`profiles`, `labels`, `extra_hosts`, `dns`, `entrypoint`, `ipc`, `ulimits`, `oom_score_adj`, `x-kiwi-health-on-failure`,
`x-kiwi-host-dirs`, `x-kiwi-after` and `x-kiwi-check`. An unknown key stops the render.
Use a full container image name with its registry, such as `docker.io/library/nginx:1-alpine`.

**A container says whether it works.** Give every container a `healthcheck` in its compose
fragment: a command inside the container that ends with 0 while the app does its job (its
page answers, its port takes connections, its own check tool passes). Podman does not take over
a health check the container image brings, so one that is not written here does not exist.
The status (`kiwi-server status`, the control page, the desktop app Kiwi Server) names a
container that reports unhealthy, the runbook's `part-down` acts on it, and a careful apply
stops at it. Try the command first with `podman
exec` in the running container, on every machine that runs it: a check that is wrong reports a
working app as broken.

`${VAR}` in module.yaml strings is the v2 convention and resolves against the
context (`${VPN_IP}` → `vpn_ip`, `${DOCKERDIR}` → `docker_dir`,
`${DOCKER_SUBNET2}` → `docker_subnet_base`); the string is Jinja-rendered
afterwards, so `{{ container_prefix }}` works too. An unset `${VAR}` is an
error, not an empty string.

### settings

The same schema roles use (`roles/<role>/role.yaml`). It validates the fleet
file and builds the settings form in Kiwi Server:

```yaml
settings:
  - key: vault_domain            # snake_case; becomes {{ vault_domain }} in templates
    type: string                 # string (default) | text | int | bool | enum | file | list | map | object | secret
    label: URL
    help: "The full URL clients use. Empty: https://vault.<hostname>."
    default: ""
    required: false
    options: [a, b]              # enum only
    group: Advanced              # GUI grouping within the module
    targets: [debian]            # only meaningful on these targets
    placeholder: secrets/papaya.conf
    pattern: '[a-z0-9.-]+'       # string values must match this regular expression in full (empty passes)
    fallback_file: "secrets/{hostname}.conf"   # file settings: taken when it exists and the setting is empty
    generate: true               # secret settings: derived from secrets/seed when empty (see above)
```

An `object` setting takes a YAML mapping or list. The template checks its structure.

`file` settings are paths relative to the fleet file; their content is
embedded into the role script and written to `outputs.<key>`. `secret`
settings are masked by `kiwi-server show`.

In the fleet file a machine sets them under the role, then the module:

```yaml
hosts:
  papaya:
    role: node
    node:
      preset: cloud
      vpn_ip: 10.8.0.25                 # a role (stack) setting
      vault: { vault_domain: https://pw.papaya.home }   # a module setting
      modules: [mesh, reverse-proxy, vault]    # replaces the preset's list
```

A role preset can seed module settings with `module_defaults:` in its
role.yaml (the master sets `dns.network_mode: vpn-server`).

### derived, listen_ports

```yaml
derived:                         # name -> Jinja expression, available to every template of the module
  web_port_effective: "{{ web_port or (8081 if shares_namespace else 80) }}"
network:
  listen_ports: ["53/tcp", "53/udp", "{{ web_port_effective }}/tcp"]   # what the container binds inside its
                                 # network namespace; two modules sharing one (network_mode: service:X)
                                 # must not bind the same port — the renderer refuses, the machine would not say
```

### nginx

A module that wants to be served by the reverse proxy announces its blocks;
the reverse-proxy module (`nginx: { aggregator: true }`) renders them all into
one nginx.conf:

```yaml
nginx:
  upstream: { name: vaultwarden, server: "{{ container_prefix }}-vault:80" }   # optional
  server_name: "vault.{{ hostname }}"          # one block …
  proxy_pass: "http://vaultwarden"
  websocket: true
  servers:                                     # … or several
    - server_name: "{{ nc_hostname or 'cloud.' ~ hostname }}"
      proxy_pass: "http://nextcloud-aio-apache:11000"
      hsts: true
      client_max_body_size: "0"
      proxy_read_timeout: 86400s
      proxy_ssl: true                          # upstream speaks https (no verification)
      when: has_reverse_proxy                  # only when that context value is truthy
      site: cloud                              # a name for this site, for a login to point at
      extra_directives: ["proxy_redirect off;"]
      extra_locations: [{ path: /api/, config: "proxy_pass http://x/api/;" }]
```

Every announced name goes into the network's DNS records at the machine's VPN
address, so a Pi-hole anywhere in the network resolves it.

### logins

A module whose app has something a person logs in to lists it here.
`kiwi-server logins`, the control page and Kiwi Server show the list with
each machine's own values
([Log in to a service](machines-reference.md#log-in-to-a-service)):

```yaml
logins:
  - label: Downloads (JDownloader)   # what it is, in plain words (required)
    site: jd                         # which of the module's sites: the site: name of an nginx server.
                                     # Without it: the module's first site
    path: /admin                     # appended to the site
    address: "sftp://{{ hostname }}:{{ sftp_port }}"    # in place of site and path, for a service
                                     # the reverse proxy does not serve
    user: "{{ jd_web_user or transmission_user }}"      # the user name; left out when there is none
    password: [jd_web_password, transmission_password]  # the secret setting that holds it, or a list:
                                     # the first that is set. Left out when the network keeps no password
    note: "One plain sentence."      # for example how a person gets in when there is no password here
    when: jdownloader                # a setting, a derived value or has_<module>: listed only while it is set
    kind: shared                     # whose it is: own (each person's own), shared (the admins'), program (a script's or a device's).
                                     # Without it: shared with a password, own without one
    used_by: "{{ used_by }}"         # with kind: program: the device or program
    sso: accounts_client             # the setting that is set while people sign in with their accounts: the shared login is
                                     # then for emergencies
```

`user`, `address`, `note` and `used_by` are Jinja over the module's settings. The web
address of a login is `https://<site><path>`. A machine without the reverse
proxy has no web addresses, so such a login has no address there.

The entries are checked when the modules are read. An unknown key, a
`password` that is not a secret setting of the module, a `site` that no nginx
server of the module has, a `when` or `sso` that names nothing and an unknown `kind` are errors.
`kiwi-server roles --porcelain` publishes the entries with each module, as
they are written.

### fail2ban

A module whose app has a login strangers may reach says what a wrong login looks
like in its log. On a machine with public services, fail2ban bans an address
that keeps getting it wrong. It never bans an address for loading a page, and
never the addresses the network's own machines come from. On a node behind the
master the ban is nginx's, as only nginx knows the visitor's address there:

```yaml
fail2ban:
  - name: git                                  # the jail is kiwi-git (lowercase, digits, dashes)
    container: "{{ container_prefix }}-git"    # whose log
    file: /data/app.log                        # a file inside the container; without it: the container's output
    match: "Failed authentication attempt"     # grep -E: the lines worth keeping
    failregex: 'Failed authentication attempt.* from <HOST>(?::\d+)?'   # fail2ban's pattern, <HOST> the address
    maxretry: 5                                # optional: fail2ban's setting otherwise
    when: some_setting                         # optional: only while it is set
```

The app must log the visitor's real address: nginx sends it as `X-Real-IP` and
`X-Forwarded-For`, and the app has to trust them from the stack network (for
Forgejo `REVERSE_PROXY_TRUSTED_PROXIES`). Prove a new entry with
`tests/drills/fail2ban.py … --app <name>`.

### preflight

A container that does not start with a wrong config says how to ask it before. On the machine,
before an apply writes anything of the stack, the command runs with `sh -c` in a throwaway
container made like the container's new one: its container image, its mounts and its names,
without a network. The files the apply brings are mounted from a copy, folders from the machine
with nothing written back. A command that fails stops the apply with its output, and every
container runs as before:

```yaml
preflight:
  - service: "{{ container_prefix }}-nginx"    # the container whose image and mounts are used
    run: "nginx -t"                            # exit 0: it takes the new files
```

Both values are templates; an entry that renders to nothing is left out. The command sees
`KIWI_CHECK=1`. For a container image without a shell write `run: "exec PROGRAM ARGS"`: the
program runs directly, its words split at spaces. The last lines the command prints go into the
apply's output and the machine's role log, so do not ask a program that prints a config with
secrets in it. It is not asked when the container image is not on the machine yet (a first
apply), or when neither the container's files nor its unit change. A question that fails
to run (podman, a timeout of 90 seconds, no `sh` in the container image) is a warning, not a
stop. Podman only. The reverse proxy and the accounts (Kanidm) use it;
`tests/drills/preflight.sh` proves both with a broken template.

## Rendering

`kiwi-server render` resolves the role's modules (dependencies first), builds
the context, renders every compose fragment, **parses it as YAML** and merges
the `services`, `volumes` and `networks` maps (a duplicate service name is an
error), then renders the other templates and file settings into the bundle.
The bundle also carries the directories to create (from `bind_mounts` and
every file's parent), the ports to open on the machine, the sysctls, kernel
modules and the machine's systemd units. `docker compose config` validates the
result when the plugin is installed.

By default, `output/<host>/<host>.stack/` is in the open secret store's runtime directory in RAM, or on disk without a store.
The role script carries the same files and, on first boot, `ks_stack_apply` from
`roles/common/lib.sh`:

1. creates the service user, sets up Podman by default or Docker with `runtime: docker`, loads kernel
   modules, applies sysctls, turns off systemd-resolved's stub listener when
   the dns module is present;
2. unpacks the bundle into the stack directory (owned by the service user,
   compose file 0600), installs the machine's systemd units;
3. installs `/usr/local/bin/kiwi-stack`
   and `/etc/kiwi-server/stack.env`;
4. opens the ports in firewalld or ufw;
5. enables `kiwi-stack.service` (compose up at boot), the daily VPN restart
   and weekly update timers the stack settings ask for, and the machine's
   systemd units.

## Rendering one machine without a fleet file: kiwi-modules

The renderer is its own package, `lib/kiwimodules` (kiwi-server imports it;
`kiwiserver.modules`, `.quadlet` and `.schema` are aliases of it). It renders
a bundle from a one-machine file, with no fleet file, no CA, no install media:

```sh
export PYTHONPATH=lib            # from the repository root
python3 -m kiwimodules render papaya.yaml -o papaya.bundle   # files, host-units/, quadlets/, stack.sh
python3 -m kiwimodules modules -v                      # the modules and their settings
python3 -m kiwimodules profiles                        # master, node and its presets
scp -r papaya.bundle papaya:/tmp/ && ssh papaya sudo kiwi-stack apply /tmp/papaya.bundle
```

```yaml
name: papaya                       # hostname: name.domain unless given
domain: home
target: ucore                   # coreos | ucore | debian — what the stack runs on
timezone: Europe/Berlin
admin: { user: core }           # the service user default
role: node                      # the profile: master, or node with a preset
node:
  preset: cloud
  vpn_ip: 10.8.0.25
  cloud: { admin_password: ... }
dns_records: [[10.8.0.1, sorbet.home], [10.8.0.25, papaya.home]]   # optional, the network's names
master_ip: 10.8.0.1             # optional: DNS upstream and mesh route
ca_cert: ca.pem                 # optional: the network's CA, trusted in the containers
seed: secrets/seed              # 32 random bytes; generated secrets derive from it
```

Paths are relative to the file; `secrets/<hostname>.conf` is the WireGuard
config fallback as in a fleet file. The seed and the hostname decide every
generated secret, so the same machine file and seed render the same bundle
kiwi-server renders for that machine (tests/test_golden.py checks this against
the golden sh3). Without a seed every secret-typed setting must be given.
`kiwi-stack apply DIR` on the machine (installed by any kiwi-server role
script, or from the kiwi-stack repository) does what the role script's
first boot does for the stack: directories, units, quadlets, ports, the
pull, the start and `kiwi-stack verify`.

The same package, modules and profiles are the
[kiwi-modules](https://github.com/derlocke-ng/kiwi-modules) repository, and
the machine side (`roles/common/lib.sh`, `roles/common/kiwi-stack`) the
[kiwi-stack](https://github.com/derlocke-ng/kiwi-stack) repository. Both are
developed there and released by tag; this tree carries them as vendored
copies pinned in `VENDORED`: `tools/vendor.sh` brings a release in,
`tools/vendor.sh --check` says whether the tree differs from its pins.

## What the renderer adds to every stack

- **Secrets stay out of the unit files.** A value of a `secret` setting never
  lands in a `.container` quadlet (readable through `systemctl show`): it goes
  into `kiwi/env/<service>.env`, root-only, referenced by `EnvironmentFile=`.
  The compose file keeps it inline and is 0600 itself.
- **The machine's own names inside the containers** (`extra_hosts`, `AddHost=`)
  point at the reverse proxy's address on the stack network, not at the
  machine's loopback (podman copies `/etc/hosts`) and not at the VPN address
  (a hairpin the VPN client rejects); Nextcloud reaches Collabora and Talk
  through its own URL this way.
- **The containers' resolver** (`dns`, `DNS=`) is this stack's Pi-hole when
  the machine has the dns module, a public resolver behind it, for every container on the
  stack network except Pi-hole and the VPN client. Without it podman would
  hand the containers a public resolver whenever the machine's own is a
  loopback address.
- **The network's CA certificate** is written to `kiwi/ca/kiwiCA.crt` when the
  network has a CA; a module mounts it where its software expects CA
  certificates (the cloud module does, `ca_cert_dir` in the context).
- **Container images** are listed for the role script (`KS_STACK_IMAGES`), which pulls
  them one by one with retries before the first start and then checks that
  every container runs (`kiwi-stack verify`); a stack that is not up fails
  the apply instead of being reported as applied.
- **Two MTUs, not one.** `wg_mtu` (1376) is the tunnels': gluetun's
  `WIREGUARD_MTU`, the devices' WireGuard configs, and the
  server's own `wg0`, which `start.sh` sets (left alone, wg-quick sizes it
  from the bridge). `bridge_mtu` (1500) is the stack network's, which carries
  the tunnels' *encrypted* packets — 60 bytes bigger over IPv4, 80 over IPv6.
  WireGuard also pads a packet to a multiple of 16, as far as the *sending*
  peer's MTU allows, so a peer with a bigger MTU (the commercial exit) grows
  a 1352-byte packet to 1360. `validate` refuses a `wg_mtu` whose padded
  packet plus 80 bytes does not fit `bridge_mtu` (at most 1408 under 1500).
  **Pick a multiple of 16 when the bridge or the uplink is tight**: it never
  grows. 1376 is one: 1436 bytes over IPv4 fits a 1452-byte DS-Lite path,
  1456 over IPv6 a 1460 one. The old single `mtu` setting is read as
  `wg_mtu`, with a warning, and refused when it does not fit (the usual 1412).
- **The MSS is set, not clamped to the path.** The WireGuard server's
  `start.sh`, and the VPN client's post-rules where `mss_clamp` is on (a
  master, and by default a node with the gateway module, where connections
  from the LAN advertise MSS 1460), set every forwarded SYN to `wg_mtu - 40` with
  `--set-mss`, which never raises a smaller MSS. This also limits the size of TCP segments on the return path when the two tunnels have different MTUs.
- **Port ranges** are accepted as `A-B/proto` in `extra_dnat_rules`,
  `open_ports` and `ports:` (the machine's firewall, DNAT and the collision check
  understand them; gluetun's own input port list takes single ports only).

## SELinux

Fedora CoreOS and uCore run podman (and docker under `runtime: docker`) with
SELinux enabled, so every bind mount of a config file or data directory in
the templates carries the `:z` label (`ro,z` for read-only ones): the runtime
relabels the path on the machine so the container may read it. The label is ignored on
Debian. A mount of the podman or docker socket or of `/lib/modules` must never
be labelled: under podman the quadlet converter emits
`SecurityLabelDisable=true` for those containers.

## Adding a module

[An app of your own](own-apps.md) shows the whole way. A module that should come with kiwi-server goes into the
[kiwi-modules](https://github.com/derlocke-ng/kiwi-modules) repository: a folder in `modules/`, and a test that renders it.
Review `<host>/<host>.stack/` in the render output before applying the machine.
`KIWI_SERVER_MODULES=/path/to/modules` points kiwi-server at another folder of modules.

## Modules from elsewhere

A module that is not built in comes from a **module source**: a git repository with a folder per
module in `modules/`, or, while you write one, a folder on your controller (the computer that
manages the network). [An app of your own](own-apps.md) has the steps; this is what happens behind them.

```bash
kiwi-server sources ~/kiwi/fleet.yaml add https://github.com/derlocke-ng/kiwi-modules-community
kiwi-server sources ~/kiwi/fleet.yaml                     # the sources and their modules
kiwi-server sources ~/kiwi/fleet.yaml update kiwi-modules-community
kiwi-server sources ~/kiwi/fleet.yaml remove kiwi-modules-community
kiwi-server sources ~/kiwi/fleet.yaml add --path ~/src/my-modules --name mine
kiwi-server sources ~/kiwi/fleet.yaml --check             # and each one's newest version
```

A folder on your controller is for the terminal only.

`add` pins the repository to its newest version tag (`v0.2.0`), or to the commit its default
branch is at when it has none; `--ref` takes a branch or tag instead. A source made with
`sources new` automatically tags every `VERSION` merged to its main branch, and its check asks a
changed module to bump its version and the source's:

```yaml
module_sources:
  - name: kiwi-modules-community
    url: https://github.com/derlocke-ng/kiwi-modules-community
    commit: 73b7c54…                # 40 hex digits
    tag: v0.1.0                     # what the commit is, for people
```

Whatever renders the network fetches that commit into its cache (`~/.cache/kiwi-server/module-sources`):
this controller, another one, the control node. Nothing of the source changes until `update`,
which says which modules changed their version. Then a module of the source goes into a
machine's modules as a built-in one does, in the fleet file, Kiwi Server or the control page;
`list`, Kiwi Server and the control page say which source it is from. A source's module
never takes the name of a built-in module or of another source's; `remove` refuses while a
machine uses one of its modules.

**Their templates and scripts run as root on your machines.** Add only sources you trust, and
read what `update` brings.

Two sources to start from:

- [kiwi-modules-community](https://github.com/derlocke-ng/kiwi-modules-community): modules
  people wrote for each other, added by pull request, each one rendered by its CI.
- [kiwi-modules-personal](https://github.com/derlocke-ng/kiwi-modules-personal): derlocke's own
  (smartfritz).

A source of your own: `kiwi-server sources new FOLDER` writes the layout, an example module and
the check that renders every module as on a machine (`tools/check-modules.py`, also as CI).
Put it into a git repository and add its link.
