# Roles and modules

What a machine is made of. You need this page only to understand the [fleet file](fleet.md) or to change more than the control page offers.

## Roles

| Role | What the machine is |
|---|---|
| `master` | the rented server: the VPN server, the names, Tor, and the way to the Internet. It keeps none of your files |
| `node` | a machine at one of your sites. A *preset* chooses its first apps: `gateway`, `cloud`, `cloud-gateway` or `minimal` |
| `bare` | only the system, with updates and SSH |

## Modules

A module is the package an app is made from. [Apps](apps.md) lists all of them, and the machine's *Settings* show what each one can do.

## Guides for single apps

| App | Guide |
|---|---|
| Accounts | [Accounts for people](accounts.md) |
| Game servers | [Game servers](game-servers.md) |
| XMPP | [Your own messenger](messenger.md) |
| Local AI | [Your own AI](local-ai.md) |
| Hub, pastebin, authenticator, Firefox Sync, BTCPay Server, the cache | [Roles and modules in detail](roles-reference.md) |

## More

Every role, preset and setting, and how to write a role of your own: [Roles and modules in detail](roles-reference.md). A module of your own:
[Module reference](modules.md).
