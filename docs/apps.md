# Apps

<!-- written by tools/apps-page.py from modules/*/module.yaml: change it there -->

An app is what a machine in your network runs: Nextcloud, a password manager, the DNS server. You choose a machine's
apps when you add the machine, and later on the control page under **Machines**, or in Kiwi Server.

The last column is the app's name in the [fleet file](fleet.md) and in commands. Apps that run on the *master* are on your
rented server, the others on a machine on site (a *node*).

## For people

What you and the people on your network open every day.

| App | What it does | Runs on | Name |
|---|---|---|---|
| BTCPay Server | Take Bitcoin payments, with a shop page | node | `btcpay` |
| Documents (Paperless) | Scanned documents, searchable | node | `paperless` |
| Files (Nextcloud) | Files, calendar and contacts (Nextcloud) | node | `cloud` |
| Files (OpenCloud) | Files and sharing, smaller than Nextcloud | node | `opencloud` |
| Firefox Sync | Bookmarks, tabs and passwords between your Firefoxes | master, node | `firefox-sync` |
| Git (Forgejo) | A home for your code, like GitHub | node | `git` |
| Hub (kiwi-framework) | A marketplace, feed and chat for a community | master, node | `hub` |
| Local AI | Your own AI chat, running on site | node | `ai` |
| Pastebin (PrivateBin) | Pass on a text or a file by link, encrypted | master, node | `paste` |
| Photos (Immich) | Photos and videos from your phones | node | `immich` |
| XMPP (ejabberd) | Your own messenger, with groups and calls | master, node | `xmpp` |

## Games

| App | What it does | Runs on | Name |
|---|---|---|---|
| Game servers | Game servers for you and your friends | node | `games` |

## Files, downloads and backups

| App | What it does | Runs on | Name |
|---|---|---|---|
| Backup client (restic) | Backs this machine up every night | master, node | `backup` |
| Backup server (restic) | Keeps the backups of your machines | node | `backup-server` |
| Downloads (Transmission, JDownloader) | Torrents and downloads, through the VPN only | node | `downloader` |
| File transfer (SFTP) | Your files for other programs, over SFTP | node | `sftp` |
| Package and image cache | Keeps downloads on site, so updates are faster | node | `cache` |

## Security

| App | What it does | Runs on | Name |
|---|---|---|---|
| Accounts (Kanidm) | One login for all your apps | master, node | `accounts` |
| Authenticator (2FAuth) | The six-digit codes of your two-factor logins | master, node | `authenticator` |
| fail2ban | Locks out addresses that guess passwords | master, node | `fail2ban` |
| Onion services (Tor) | Opens your apps over Tor, for people without the VPN | master, node | `onion` |
| Passwords (Vaultwarden) | Passwords on all your devices | node | `vault` |
| Public accounts (Kanidm) | Accounts for people from the Internet, apart from your own | master, node | `accounts-public` |
| Tang server (NBDE) | Unlocks your other machines' disks at boot | master, node | `tang` |
| Tor SOCKS proxy | A way to the Internet through Tor | master, node | `tor` |

## Network

| App | What it does | Runs on | Name |
|---|---|---|---|
| DHCP relay | Lets the DNS server hand out IP addresses on site | node | `dhcp-relay` |
| Gateway (policy routing) | Leads the local network into the VPN | node | `gateway` |
| Nostr relay (strfry) | A relay for Nostr, the open social network | master, node | `nostr-relay` |
| TURN server (coturn) | Gets calls through where networks block them | master | `turn` |
| Virtual IP (VRRP) | One address that a second machine takes over | node | `vip` |
| WireGuard interfaces | One VPN address, through each master and directly at a site | node | `mesh` |

## The basics

A machine's role brings these. You rarely choose them yourself.

| App | What it does | Runs on | Name |
|---|---|---|---|
| DNS server (Pi-hole) | DNS server that blocks ads and trackers | master, node | `dns` |
| Reverse proxy (nginx) | Opens the apps by name, with https | master, node | `reverse-proxy` |
| VPN client (gluetun) | Connects the machine to your VPN | master, node | `vpn-client` |
| VPN server (WireGuard) | The VPN your devices connect to | master | `vpn-server` |

## Looking after the machines

| App | What it does | Runs on | Name |
|---|---|---|---|
| Control node (kiwi-server) | The control page of your network | node | `control` |
| Netboot (PXE) | Installs machines over the network, without a stick | node | `netboot` |
| Portainer | The machine's containers in your browser | master, node | `portainer` |
| Spare control node | Waits until a person takes over | node | `control-spare` |

## More

- Guides: [accounts](accounts.md), [messenger](messenger.md), [game servers](game-servers.md), [AI](local-ai.md), and
  [opening a service to the Internet](public-services.md).
- An app's settings, with their defaults: `kiwi-server modules -v`, or the app's page in Kiwi Server and on the control page.
- Apps that are not in this list: [from somebody else, or written by you](own-apps.md).
