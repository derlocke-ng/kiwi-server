# Roles and modules in detail

Everything, with the commands and settings. The short page for everyday use: [Roles and modules](roles.md).

A **role** says what a machine becomes. An **app** is what runs on a machine (Nextcloud,
Pi-hole, the VPN server…), and a **module** is the package an app comes from. A module role
is a set of modules, one app each, rendered on your controller into a Compose project
that the machine starts on first boot.

**By default the master routes and your data lives on the nodes.** The master is usually a
rented server you need not trust: by default it runs only what moves traffic (the VPN, the
names, the Tor proxy, and TLS passthrough: a proxy that passes public names on to nodes
without reading them). Every app that keeps data runs on a node and is reached over the
VPN, or from the Internet through the master
([A node's service, open to the Internet](#a-nodes-service-open-to-the-internet)). An app
can run on the master if you want it there; none does by default.

## Roles

| role | what the machine becomes | modules |
|---|---|---|
| `bare` | the base system: admin user, SSH, updates | — |
| `master` | the master: the VPN server (WireGuard), whose default route is the VPN client (gluetun to Mullvad or any VPN provider: multihop, two hops to the Internet), Pi-hole and Tor in the VPN server's network namespace, a subnet of isolated devices on the VPN; nginx for the admin services and for TLS passthrough of public names to the nodes. By default it keeps no data of yours | vpn-client, vpn-server, dns, tor |
| `node` | a node: any set of apps on the VPN. `preset: gateway` makes a gateway node (Pi-hole with DHCP, policy routing through the VPN, nginx, Portainer; downloads and SFTP are the apps `downloader` and `sftp`, added where wanted); `preset: cloud` is Nextcloud and Vaultwarden behind nginx; `preset: minimal` is the `mesh` app (WireGuard) and nginx to build on | per preset; `modules:` replaces the list |
| `node-gw`, `node-cloud` | the gateway and cloud presets as roles of their own, for fleet files that use them | as above |

## Modules

A module is the package an app is made from. [Apps](apps.md) lists all of them.

They are rendered on your control node or controller. The machine gets a Compose file and configuration files, and the command
`kiwi-stack` (`start|stop|restart|update|status|logs|vpn-restart`) with the timers for updates.

What spans machines comes from the network data:

- every Pi-hole answers for every machine and app of the network, with its VPN address
- every machine trusts the network's CA, and each reverse proxy gets its certificate from it (`kiwi-server ca fleet.yaml` shows it)
- a machine's WireGuard config comes from the master's VPN server: `kiwi-server enroll <host>` fetches one into
  `secrets/<hostname>.conf`, or point `mesh.config_a` at another file

[Modules](modules.md) is the module reference: the context a template sees,
every module.yaml key, how to add one. `kiwi-server modules -v` lists what is
there with every setting.

## A hub

A hub (a Nostr relay and a hub built on kiwi-framework) runs on a node, so its
messages stay on your own machine. As a private hub it needs only the two apps. To make
it public, give it public names, point their DNS records at the master (DNS
only, if your DNS provider proxies), and open the node's reverse proxy:

```yaml
hosts:
  medlar:
    node:
      modules: [mesh, reverse-proxy, nostr-relay, hub]
      reverse-proxy: { public: true }
      hub: { hub_domain: hub.example.org }
      nostr-relay: { relay_domain: relay.example.org, write_pubkeys: [<64 hex characters>] }
```

The master passes the names on to the node by TLS passthrough, as below; the node holds
their Let's Encrypt certificates. Every other service keeps answering on the VPN only.
Anyone may read the Nostr relay; everything on the VPN may post, and from the Internet only
the public keys in `write_pubkeys`. On a master the same two apps work too, with
`reverse-proxy: { public: true, acme_email: … }` on the master: then the hub's
data is on the rented server.

Calls in the hub's chat need a TURN server where two people's Internet connections allow
no direct path (two phones on mobile data). Add `turn` to the master's apps:
it only relays the browsers' encrypted media and keeps nothing. The hub on the node
gets its address and shared secret automatically, and makes a login for each call.
A login is valid for 12 hours (`hub.ice_hours`, 1 to 24); a call through the TURN
server may drop when it ends.

## A node's service, open to the Internet

A service need not live on the master to be reached from outside. Give it a
public name on a node, point the name's DNS record at the master, and open the
node's reverse proxy:

```yaml
hosts:
  medlar:
    node:
      modules: [vpn-client, reverse-proxy, xmpp]
      reverse-proxy: { public: true }
      xmpp: { xmpp_domain: chat.example.org }
```

Nothing is opened at home. The master passes the connection on to the node through the
VPN by its name, still encrypted (TLS passthrough): the node fetches and holds the Let's
Encrypt certificate, and the master cannot read what passes. The node learns each
visitor's address from the master, so its limits count the visitor, not the master. Apply
the master first, then the node: the node asks for its certificate when it is
applied, and the request has to find its way through the master. On the VPN the name leads
straight to the node, for the devices that may reach that machine
([Access rules](network-reference.md#access-rules)).

A service is public when its web address is outside the network's domain; every other
service of the node stays on the VPN.

**Exposure**, in Kiwi Server and on the control page, at each app of a node: per service a
switch for Tor (an onion service of the machine's onion app, which comes along)
and a public name. A public name sets the app's own web address setting and opens the
node's reverse proxy through the master; point the name's DNS record at the master and
apply the master, then the node. Admin services are offered neither. Ports that are not
web traffic are passed on when the module says so (XMPP's 5222, 5223 and 5269).

## A cache for the LAN

Add `cache` to one node's apps and the machines on its LAN automatically fetch container
images and Debian packages from it instead of the internet;
with the cache off they go to the source. That covers their updates too: a uCore
machine's new OS image comes through it, as podman's images and apt's packages
do. `cache: { data_dir: /mnt/data/cache }` puts it on a big disk.

The nodes of the cache's site look for it themselves, right before an update or an apply
fetches something, so a fixed address is not needed. The cache reports its LAN address, and a node uses
it only when it reaches that address on its own LAN and the cache's certificate is valid there. It
is never used over the VPN. `sudo kiwi-stack cache-near` on a node says whether the cache is there.

It also keeps installer images (`files`, on unless set false): `kiwi-server build` on a
controller on that LAN, or the control node, takes the Fedora CoreOS ISO and Debian's
netinst from `cache.<hostname>/files/` first. Each is checked as before, the CoreOS
image by Fedora's signature, the netinst by the checksum Debian's own server gives,
and a cache that does not answer within three seconds means the image's own server.
A Debian install at the cache's site (install media or netboot) fetches its packages through it
when the cache answers at the installer's start, and from the mirror otherwise. The installed
system keeps no fixed proxy: it asks the cache each time, as above.
Design: [Local first](design/local-first.md).

## Game servers

Add `games` to a node's apps and list the servers, each with a name of its
own and its game:

```yaml
hosts:
  medlar:
    node:
      modules: [mesh, reverse-proxy, games]
      games:
        eula: true                 # Minecraft's licence: https://aka.ms/MinecraftEULA
        servers:
          survival: { game: minecraft, memory: 4G, name: Our world }
          doom: { game: zandronum }
          lab: { game: abiotic-factor, port: 7800, password: "..." }
```

The games it knows: `minecraft`, `minecraft-bedrock`, `enshrouded`,
`abiotic-factor`, `zandronum`, `valheim`, `factorio`, `satisfactory`,
`palworld`, `terraria`. `catalog:` in the same block takes more: a container image, its
ports and where it keeps its worlds. Minecraft and Zandronum were run on a test
machine, set up from the fleet file (15 November 2026): Minecraft answered at the machine's
LAN address and at its VPN address. The others are set up as their container images
document it and are not tried.

- **Where players connect.** At home: the machine's LAN address and the game's port
  (`medlar.home:25565`). From the VPN: the same name; give the group the port in
  *Access rules* (`medlar:25565`,
  [network.md](network-reference.md#access-rules)). Unless you say so, nothing is
  opened to the Internet: a friend plays as a device on your VPN, in a group
  that reaches that one port and nothing else.
- **Open to the Internet**: `public: true` at a server
  (`survival: { game: minecraft, public: true }`). Players then join at the
  master's public IP address and the game's port; the master forwards the ports to the
  machine, TCP and UDP. Nothing is opened at home, and the game sees the
  master's address for everyone. Apply the master and the machine. Tried with
  Minecraft and Zandronum on a test node (`tests/drills/game-ports.py`).
- **Two servers of games that share a port**: `port:` moves one of them. Its
  other ports move with it.
- **What is kept.** A server's worlds are in `kn-games/<server>` on the machine
  and in its backup, read with the server paused. What a game downloads
  (Enshrouded, Abiotic Factor and Valheim fetch several GB at the first start)
  is in `kn-games-files/<server>` and is not backed up.
- **A modded Minecraft.** Put the server pack's archive into
  `kn-games-files/<server>/modpacks` on the machine and name the mod loader and
  the pack in `env:` (the settings of the container image, itzg/minecraft-server):
  `modded: { game: minecraft, memory: 8G, env: { TYPE: NEOFORGE, VERSION: "1.21.1",
  NEOFORGE_VERSION: "21.1.214", GENERIC_PACK: /modpacks/pack.zip } }`. The pack is
  unpacked into the world's folder at the first start. A server that ran this
  container image elsewhere moves here when you copy its `data` folder to
  `kn-games/<server>/data` and its pack to `kn-games-files/<server>/modpacks`
  before the first apply (rehearsed by `tests/drills/minecraft-takeover.sh`).
- **Zandronum** needs a game file: put `freedoom2.wad` (free, from
  freedoom.github.io) or your own `doom2.wad` into `kn-games/<server>/data`;
  `args:` is the server's command line.
- The big games need a machine for it: Enshrouded wants about 16 GB of memory,
  Abiotic Factor and Palworld about 8.
- **Abiotic Factor always has a password.** Without `password:` each server gets
  one of its own, made from the network's seed; the game page shows it to the
  people of its group. (Its container image would otherwise set the word
  `password`.) It also does not end when it
  is asked to: a stop waits its 90 seconds and then ends it, and its world is
  its last autosave (every five minutes).
- **A server that is idle while nobody plays**: `sleep: 30` stops it after 30
  minutes (5 or more) in which no player sent it anything, and frees the memory.
  The first player who tries to join wakes it; they get in a minute or two later
  (Minecraft: refresh the server list, then join). The machine's page and
  `kiwi-server status` say *Idle*, not *Stopped*. A server you stop by hand stays
  stopped. Leave `sleep` out for its first start, while a game downloads.
  The log on the machine says who woke it (`journalctl -u kn-games-sleep`): an
  address. Only people at home or on the VPN wake a sleeping server: what the
  master hands on from the Internet keeps a running one awake but does not
  wake it (the Internet's scanners knock on well-known ports all day). The log
  says once a sleep that such a knock came. Players from outside start it at
  the game page.
- **The people who play start and stop them** at the game page, without being
  admins: [control.md](control-reference.md#the-game-page).

## XMPP (ejabberd)

Add `xmpp` to a machine's apps and your people have an XMPP server (ejabberd; XMPP is
also known as Jabber): chats, group rooms, files, and message history that shows on a
newly added phone or computer. Any XMPP app works: Conversations (Android), Monal (iPhone,
Mac), Dino, Gajim.

```yaml
hosts:
  medlar:
    node:
      modules: [vpn-client, reverse-proxy, xmpp, onion]
      reverse-proxy: { public: true }              # for the Internet's door
      xmpp: { xmpp_domain: chat.example.org }      # the Internet's door
      onion: { services: { jabber: {} } }          # Tor's door
```

It runs on a node or on the master. On a node the public name comes in through
the master ([above](#a-nodes-service-open-to-the-internet)); the service, its
accounts and its certificate stay on the node.

It is one service with up to three endpoints, the places where it is reached:

- **The VPN** (always): `jabber.<machine>`, like `jabber.medlar.home`. Without a
  public name that is also what comes after the @ (`anna@jabber.sorbet.home`),
  and the certificate is the network's CA's.
- **The Internet**: `xmpp_domain`, a name that points at the master in DNS as a
  plain record (no proxy in front: XMPP is not web traffic), with
  `reverse-proxy: { public: true }`. That name then comes after the @
  (`anna@chat.example.org`), the certificate is Let's Encrypt's, people log in
  from anywhere on 5222 and write with people on other servers. An XMPP app on the
  VPN can keep `jabber.<machine>` as the server it connects to.
- **Tor**: `onion: { services: { jabber: {} } }`; `kiwi-server onion` shows the
  onion address. An XMPP app connects to `<address>.onion`, port 5222, and the web
  page is there too. Someone who cannot check a certificate can have an account
  `@<address>.onion`.

**Two separate servers.** `xmpp: { xmpp_domain: …, separate: true }` keeps the VPN's
service to itself (accounts `@jabber.<machine>`, nobody outside reaches it) and
runs a second one for the public name. Their accounts are separate and the two
exchange no messages. The public one's onion service is `xmpp`, not `jabber`.

**Accounts.** `kiwi-server logins` shows the admin's. Everyone else gets theirs
on one page, `https://<name>/join`, in the ways switched on (below). An address
that keeps typing wrong passwords is shut out for an hour. The admin manages
people and rooms in an XMPP app (its server commands) or on the admin page
`https://<name>/admin`, which answers the VPN only. Server settings changed
there are gone at the next start: kiwi-server writes ejabberd's configuration.

Rooms are at `rooms.<name>`; `room_creators: admins` lets only the admins make
them (`admins: [anna, …]` names more admins than the first one). A file may be
up to `upload_mb` (100) MB and is deleted after `file_days` (30) days.

Tried on a test node behind the master (15 November 2026, `tests/drills/jabber-doors.py`):
with one service, logins from the Internet (5222 and 5223), from the VPN and
through Tor; the page for new accounts with its CAPTCHA through all three; a
wrong password refused; the service sees the visitor's own address. With two
separate servers: the public one from the Internet and through Tor, the internal one
through Tor and its page. Not tried: an XMPP app, rooms, files, another server
writing in.

On a node XMPP answers at the machine's VPN address: a phone or computer at home reaches
it through the VPN or the home's gateway node. A public name is the Internet's
everywhere, the VPN and the home included: it leads to the master's public IP
address, so the public service answers it, and the internal one only its name on
the VPN.


**How people get an address** is chosen per network, any mix of three, all on `/join`:
- `invites: true` (the default): with an invite code, choosing name and password;
- `requests: true` (the default): by asking with a few words; accepted on the control page
  (Accounts, XMPP), the person gets a password, shown once with their request code;
- `registration: true` (off by default): anyone, after a CAPTCHA on the page, or in their
  XMPP app after ejabberd's own. One new address per Internet address in ten minutes (over
  Tor that is one for all of Tor).

Invite codes and requests are made and answered under Accounts on the control page, or with
`kiwi-server accounts <fleet> --jabber …`. The terms on the page: `terms`. These XMPP
addresses are not the network's accounts (the accounts app), and nothing links the two yet.

## Pastebin

Add `paste` to a machine's apps: a page to put a text or a file on and pass
its link along (PrivateBin). A paste is encrypted in the browser; the server
stores only ciphertext, and the link carries the key.

- **On the VPN**: `https://paste.<machine>`.
- **For the Internet**: `paste: { paste_domain: paste.example.org }` with
  `reverse-proxy: { public: true }` on the machine, and the name pointing at
  the master. On a node the master passes the name on (TLS passthrough,
  [above](#a-nodes-service-open-to-the-internet)); tried so on a test node.
- **For strangers without a public name**: `onion: { services: { paste: {} } }`,
  an onion service ([network.md](network-reference.md#onion-services)).

`title`, `default_expire` (a week), `size_mb` (10) and `file_upload` are its
settings. The pastes are in the machine's backup.

## Accounts

Add `accounts` to a machine's apps: one account for the network's services,
kept by [Kanidm](https://kanidm.github.io/kanidm/stable/) at `https://id.<machine>`
on the VPN. For strangers who should sign up from the Internet, add the app `accounts-public` with a public name
(`accounts-public: { accounts_hostname: id.example.org }`): [public accounts](accounts.md#public-accounts).

- **The sign-up page** is `https://<name>/join`. A person gets an account in one
  of two ways:
  - with an invite code: the account is made at once;
  - by asking, with a few words: the people who run the network accept or deny the request.

  The person keeps a request code and comes back with it. `accounts: { signup: false }` leaves only the people who run the network to
  make accounts.
- **No email.** A new account comes with a reset link, a link that sets its password or a
  passkey, good for a day. For a lost password the people who run the network make a new
  reset link. The page says so.
- **A password alone will do** unless `second_factor: true`: then every account
  needs a passkey, or a password and a code from an authenticator app.
- **XMPP** keeps its own accounts. `ldap: true` makes Kanidm answer LDAP on the
  network of its Compose project, but nothing uses it yet.
- **Forgejo logs people in with these accounts** (single sign-on) after `kiwi-server accounts
  <fleet> connect <host> git` (or *Enable single sign-on* under Accounts on the control
  page) and an apply of that machine: "Sign in with accounts", and a person's first login
  makes their Forgejo user. The same for Nextcloud with `connect <host> cloud`: "Log in with
  accounts", next to the admin's own password. Paperless: `connect <host> paperless`.
  Vaultwarden: `connect <host> vault`, then "Use single sign-on" (the email it asks
  first is only a hint: the account comes from single sign-on); the person still
  sets a master password, which unlocks the vault and never leaves their own phone or
  computer. A vault user made earlier with an email and password stays as it is. Immich:
  `connect <host> immich`; its admin page stays editable, kiwi-server sets only its login
  settings, and Immich's own app logs in the same way.
- **The network's admins**: *Admin* at an account on the control page (Kiwi Server:
  the *Admin* switch under Accounts; a terminal: `kiwi-server accounts <fleet>
  member admins NAME on`). From the person's next login, Forgejo and Nextcloud make
  them an admin and Immich too. When the right is revoked, all three follow at the next
  login; an open session keeps it until then. Paperless and Vaultwarden
  keep their own admins. Kanidm's own `admin` and `idm_admin` are not for logging in:
  kiwi-server takes control of them afresh for each change and keeps no password of theirs.
- **Over Tor** a person sets a password at the accounts' page; a passkey belongs to
  the usual name and does not work at the onion address. A service opened as an
  onion service sends "Sign in with accounts" to the accounts' usual name: that
  works over Tor only when the accounts have a public name.
- **On the control page, Accounts** shows the sign-up requests to accept or deny, makes
  invite codes, and makes accounts and reset links; `kiwi-server accounts
  <fleet> …` does the same from a terminal.
- **Delete takes the account only**: the person's data in Nextcloud, Paperless, Immich
  and Forgejo stays. *Erase everywhere* takes that too
  ([control.md](control-reference.md#erase-a-person-everywhere)).
- On the machine, `sudo sh ~/docker/kiwi/accounts.sh` makes accounts and their
  reset links (`create`, `reset`, `list`, `delete`, `forget`, `jabber NAME on|off`). The sign-up
  page does it with a token of its own, which may make people and nothing else.
- The terms on the sign-up page are `accounts: { terms: "…" }`, a paragraph a
  line.

Tried on a test node (16 November 2026):
- Kanidm behind the machine's reverse proxy.
- Accounts made, listed, switched on for XMPP, deleted.
- In a real browser: a person set a password with the reset link and logged in, and a wrong password was refused.

Tried too (16 November 2026): a stranger signed up with an invite code and by
asking, in a real browser. Logging in to Forgejo with an account
worked too, in a real browser, and so did Nextcloud (16 November).

## Authenticator

Add `authenticator` to a machine's apps: the six-digit codes of your
two-factor logins, in a page of your own at `https://auth.<machine>` instead of
an authenticator app on one phone. It is [2FAuth](https://docs.2fauth.app): scan a QR code or
type a secret, see the codes, sort them into groups, bring them in from Google
Authenticator, Aegis, 2FAS and others.

- **For the VPN only.** A public name is refused: the secrets of your logins do
  not belong on a page the Internet reaches.
- **The first account made on the page is the admin's.** Make it at once, then
  close registration (Admin, Auth) unless more people of your network should
  have their own.
- In its settings, switch on **Protect sensitive data**: the secrets are then
  encrypted in its database with an encryption key of the app that comes from the
  network's seed. The database is in the machine's backup.
- It may ask the Internet for an account's logo and for new versions; both are
  switches in its settings.

Do not keep the second factor of the password manager that holds your first
factors in the same place, and keep the recovery codes of your accounts on
paper: a machine can be off when you need a code.

Tried on a test node (15 November 2026): the page, its login and its sign-up
form open over the VPN's name. Not tried: an account, a code, an import.

## Firefox Sync

Add `firefox-sync` to a machine's apps and your Firefox browsers keep their
bookmarks, tabs, passwords and history on that machine, not at Mozilla. It is
Mozilla's own sync server with a database of its own.

In every Firefox that should use it, before logging in to sync: `about:config`,
then `identity.sync.tokenserver.uri` =
`https://ffsync.<machine>/1.0/sync/1.5`. A browser that syncs already is logged
out of sync first.

- **The login** still goes through a Mozilla account: the server asks Mozilla
  who someone is. What is synced is encrypted by the browser and stored here.
- **The certificate**: Firefox keeps its own list of authorities. The network's CA
  goes into it (Settings, Certificates, Import), or the computer's system trusts the CA
  and Firefox is told to follow (`security.enterprise_roots.enabled`).
- The computer or phone must be on the VPN to sync, as for every service.
- Mozilla's container image is for x86-64 machines only, not for the small boards.
- Tried on the test network (15 November 2026): the server says that it and its
  database are fine, and it asks for a login. A browser syncing was not tried:
  that needs a Mozilla account.

## BTCPay Server

Add `btcpay` to a node's apps and you take Bitcoin payments yourself: BTCPay
Server with its own Bitcoin node, invoices, and a point-of-sale page that works
as a small shop.

```yaml
hosts:
  papaya:
    node:
      modules: [vpn-client, reverse-proxy, btcpay, onion]
      btcpay: { data_dir: /mnt/data/btcpay }
      onion: { services: { pay: {} } }       # a hidden service, for strangers
```

- **The page** is `https://pay.<machine>` on the VPN; `kiwi-server logins` has the
  admin's login (a mail address and a password, made at the first start; nobody
  else can register). With `onion`, `kiwi-server onion` gives the onion address
  strangers open in Tor Browser ([network.md](network-reference.md#onion-services)).
- **The Bitcoin node** talks to the Bitcoin network through the VPN, not through
  your home's line, and accepts no connections. It checks the whole chain once,
  which takes days on a small machine, and keeps the newest `prune_mb` (5000 MB)
  of it; give it a disk with about 20 GB (`data_dir`). Until it is done BTCPay
  says that it is synchronizing.
- **Trying it first**: `btcpay: { network: regtest }` is a chain of one's own,
  ready in a minute, with coins worth nothing; `signet` and `testnet` are public
  test networks. Change `network` back and it starts on real Bitcoin, with a
  fresh database for that network.
- **The backup** holds the stores, invoices and wallet keys, not the chain.
- Tried on the test network in regtest (15 November 2026): the admin was made
  and logs in over the VPN, an invoice was paid and settled, a shop page opened
  without a login, and the onion service opened through Tor. A new onion
  service needs a few minutes before it is found. Not tried: mainnet's first
  sync. Lightning is not part of it.

## A local AI

The `ai` app runs Unsloth Studio on a machine with a graphics card: its page and its
OpenAI-compatible API (`/v1/...`) at `ai.<hostname>`, for front-ends such as opencode. It is
reached from the machine's LAN and through the VPN only, never from the Internet
([design](design/ai.md)).

```yaml
desk:
  on_demand: true          # off unless someone starts it: no problem when it is off
  node:
    modules: [mesh, reverse-proxy, ai]
    ai: { gpu: amd, listen: [lan, vpn] }
```

- `gpu`: `amd` (the ROCm container image; Radeon RX 6000 to 9000) or `nvidia` (the CUDA image).
- `listen`: `lan`, `vpn` or both. `lan` takes the LAN subnet from the machine's static IP address.
- `top_k`: Studio's Top-K fixed for every request, for example 20. Without it Studio lets a
  model it has no preset for choose among all its words, which is slower. 0 fixes nothing.
- Studio's login is `unsloth` with a password from the network's seed (`kiwi-server logins`). Its own tools
  (web search, running code) are off; `tools: true` lets each chat switch them on. Never a
  Cloudflare tunnel, and no JupyterLab.
- The API key is made on its page (Settings, API) and shown once:

```bash
kiwi-server ai key ~/kiwi/fleet.yaml desk          # the key, into the secret store
kiwi-server ai models ~/kiwi/fleet.yaml desk       # the models it has, and which one is loaded
kiwi-server ai load ~/kiwi/fleet.yaml desk tiel:UD-Q4_K_S --context 262144
kiwi-server ai connect ~/kiwi/fleet.yaml desk --apply     # OpenCode on this computer uses it
kiwi-server ai bench ~/kiwi/fleet.yaml desk        # each model: first token, tokens/s, known answers
```

**Load a model.** After a start Studio has no model loaded, and it answers no chat until one
is. `ai load` loads one. You name it by its id, by `id:QUANT` for one of its quants (a quant is
a compressed copy of the model: a higher number answers better and needs more memory), or by a
piece of the id that only one model has. `--context` says how many tokens it keeps in mind; more
needs more memory of the graphics card. Without a name, `ai load` loads the model you loaded
last, with the same context. A model that is loaded already stays loaded, because a load takes
about a minute and Studio forgets the chats it had in memory.

**Keep a model loaded after every start.** The setting `model` names the model that the
machine loads after each start of Studio, without a command, written as Studio lists it
(`user/model:QUANT`). `studio_context` (131072) is the context it gets.

```yaml
    ai: { gpu: amd, listen: [lan, vpn], model: "peculiar-ragdoll/Tiel-Coder-35B-A3B-GGUF-MTP:UD-Q4_K_S", studio_context: 262144 }
```

- The machine needs Studio's API key for this. After `ai key` the key is in the secret store,
  and the machine gets it with its next apply. You can also enter it in the machine's
  settings as *Studio's API key*.
- With the key, the unit `kn-ai-model.service` asks Studio every 30 seconds which models it
  has. The machine reports this list, so the control page can show it. After each start of
  Studio's container it loads `model`, once. If you load another model on Studio's own page
  afterwards, that model stays loaded until the next start.
- On the machine's page, the *Services* tab has a *Local AI* group: choose a *Model* and press
  *Load*. The control node loads it at once and saves it as `model`. Kiwi Server has the same
  group. On the command line, `ai load … --save` does the same.
- If the load after a start fails, for example because the model does not fit on the graphics
  card, the *Local AI* group says why.

This was tested against a stand-in for Studio, not yet on a real machine.

**Set up OpenCode.** `ai connect --apply` loads the model in the same way and then sets up
every OpenCode on the controller you run it on: the Flatpak and the `opencode` command. It adds
the AI to OpenCode's `opencode.json` and keeps everything else in that file; the file as it
was is kept beside it as `opencode.json.before-kiwi`. What it writes:

- The model's context, as Studio reports it. OpenCode needs this number to sum up a long chat
  before the model runs out of room.
- Timeouts of one hour. A full context takes minutes to read before the first word comes.
- `top_k` 20 with every request (`--top-k`). Without it Studio lets some models choose among
  all their words, which is a third slower.
- The network's CA, so that OpenCode trusts `https://ai.<hostname>`. The Flatpak gets it
  automatically; for the `opencode` command, the output names the variable to set.

OpenCode reads the API key from the file `~/.config/kiwi/<machine>-ai.key`. This is a copy
outside the secret store, because OpenCode needs the key also while the secret store is
closed. Whoever can read that file can use the AI from the machine's LAN or the VPN, and nothing
else.
`--local-only` hides OpenCode's own cloud models, so that no answer comes from outside your
network. At the end the command asks the model for one answer and one tool call. A model that
does not call tools cannot edit files in OpenCode. Close and reopen OpenCode afterwards; it
reads its settings when it starts. Without `--apply`, `ai connect` only prints the settings.

**Compare models.** `ai bench` loads each model in turn, at the context of the model that was
loaded, and loads that one again at the end. Name models to compare only these. It keeps its
results in `ai-bench/<machine>.jsonl` beside the fleet file, to compare models and machines
over time.

`on_demand: true` makes a machine that is off a normal state: no notification, no backup
overdue; Wake starts it.

### On a machine without a big graphics card

Unsloth Studio needs a graphics card, and its container image is about 40 GB. With
`engine: llama` the app runs llama.cpp's server alone instead. It offers the same API and a
small chat page, and its container image is under 1 GB. This suits a machine that has only
the graphics chip inside its processor, or none: a small model for short tasks, or one that
answers while the big machine is off.

```yaml
lychee:
  node:
    modules: [mesh, reverse-proxy, ai]
    ai:
      engine: llama
      gpu: vulkan
      models: ["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M", "unsloth/Qwen3-8B-GGUF:Q4_K_M"]
```

- `gpu`: `vulkan` uses any graphics chip that has a Vulkan driver (`/dev/dri` goes into the
  container); `amd` means the same with this engine. `none` uses the processor alone. `nvidia`
  takes the CUDA image.
- `models`: the models by their names on Hugging Face, `user/model:quant`, as GGUF files. The
  first one is loaded when the container starts, or the one that `model` names (it has to be
  one of `models`). Another is loaded by the request that names it, and one model is in memory
  at a time. A model is downloaded at its first use. *Load* on the machine's page sets `model`.
- `idle_minutes` (10): a model that nobody asked for this long leaves the memory. The next
  request loads it again, which takes a few seconds. `0` keeps it loaded.
- `card_free_mb` (1024): how much of the graphics card llama.cpp leaves to other programs.
  On a card another program holds most of (Studio beside it), a model goes to the processor;
  the log of `kn-ai` says where each model went ("offloaded 19/19 layers to GPU"). Less, like
  256, lets a small model onto such a card.
- `context` (8192) is the number of tokens a model keeps in view. `threads` limits the
  processor threads it uses, so that the machine's other apps keep their share.
- The API key is made by kiwi-server from the network's seed. `kiwi-server logins` shows it,
  `ai connect` and `ai bench` use it, and `ai key` is not needed. The chat page asks for the
  same key.
- The models and their context come from the fleet file, so `ai load` has nothing to choose. It
  loads a model ahead of its first request; without it, the request that names a model loads
  it. `ai connect --apply` and `ai bench` work as with Studio.
- llama.cpp's own tools, its agent mode, its MCP proxy and its tunnel are off.

Measured on 27 November 2026 on a Ryzen 7 PRO 5750G with 64 GB of memory: on its graphics chip
a 4B model writes 17 tokens per second and an 8B model 9.5; on the processor alone 15.7 and
8.1. Tested with `gpu: none` on a Debian node, and the Vulkan container image on a uCore
machine with a Radeon RX 9070 XT. `gpu: nvidia` is not tested yet.

## Writing a role

A role is `roles/<name>/` with `role.yaml` and `apply.sh`. A module role
lists its modules and inherits the stack settings; its `apply.sh` is one
call:

```yaml
name: node-media
title: kiwi-node (media)
targets: [coreos, ucore, debian]
node_type: node
modules: [vpn-client, reverse-proxy, downloader, portainer]
settings_include: [common/stack]
module_defaults:
  downloader: { jdownloader: false }
```

```bash
ks_role_apply() { ks_stack_apply; }
```

A role that runs on `debian` runs on `armbian` boards too, and so does a setting
marked `targets: [debian]`: Armbian is Debian on a board.

A role without modules does its own thing in `ks_role_apply()` with the
library in [roles/common/lib.sh](https://github.com/derlocke-ng/kiwi-server/blob/main/roles/common/lib.sh):
`ks_say/ks_warn/ks_die`, `ks_apt`, `ks_file`, `ks_write`, `ks_subst`,
`ks_ensure_user`, `ks_ensure_docker`, `ks_git_clone`, `ks_unit`,
`ks_firewall_open`.

Settings in `role.yaml` become `KS_ROLE_<KEY>`. The script runs as root with
`set -euo pipefail`, `KS_HOSTNAME`, `KS_ADMIN_USER`, `KS_TARGET` and `KS_OS`
(`debian` or `ostree`). The tests render and shellcheck every role in the
tree.
