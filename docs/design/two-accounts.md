# Two accounts apps: internal and public

Decided by the owner on 18 December 2026: the network's own accounts are reachable on the VPN
only; strangers get accounts of a second, separate app. This says how it is built.

## Why

Today one Kanidm holds everybody. Without further settings it answers on the VPN only. With a
public `accounts_hostname` all of it is on the Internet: the sign-up page, the login page, the
password reset and Kanidm's API. The same database holds the admins, the logins of the managed
desktops and what SCIM manages. A public sign-up form and login page draw password guessing and
exploits, and a break-in there must not reach the admins.

## The two apps

| | `accounts` | `accounts-public` |
|---|---|---|
| For | staff, admins, guests, managed desktops, SCIM, SSH by person | strangers who sign up |
| Reachable | on the VPN | on the Internet, and on the VPN under the same name |
| Name | `id.<machine>`, or another one inside the network's domain | a public name, required |
| Signs people in to | every app that can | Forgejo and Nextcloud, as a second provider |
| Rights it can give | admin, tech, desktop login, game page | none |
| Data | `kn-accounts` | `kn-accounts-public`: a database, a sign-up page, invite codes and requests of its own |

- Both are the same module code (Kanidm, its script, the sign-up page) with other names. They can
  run on one machine or on two. Neither has a password, token or secret of the other.
- **Guests are accounts of the internal app**: people the network invites, in a group of their own.
  There is no third app.
- A network without public sign-ups runs `accounts` only, and nothing of it is on the Internet.

## Rules the code enforces

1. **`accounts` never gets a public name.** An `accounts_hostname` outside the network's domain is
   an error that names `accounts-public`. It has no onion service either.
2. **`accounts-public` gives no rights.** Its script has no `admins`, `tech` or `computers`, and tells an
   app no roles. The app does not read roles from this provider, so a role from there would change nothing.
3. **A stranger never becomes a colleague by choosing the same name.** Each app keeps the two
   providers' people apart:
   - Nextcloud: the internal provider's users have their account name as their user ID, as before. The
     public provider's users have an ID made of the provider and the person (`--unique-uid=1`), so
     `anna` from outside and `anna` from inside are two users.
   - Forgejo: each provider is a login source of its own. A name that is taken is not linked: Forgejo asks for
     the existing user's password (`ACCOUNT_LINKING=login`, as before).
   - Apps that take one provider only (Immich, Vaultwarden, Paperless, the game page, the control page) stay
     with the internal accounts. Connecting them to the public ones is refused.
4. **Deleting a public account ends nobody's session on the control page**, whatever its name is.

## How it is run

- `kiwi-server accounts NETWORK --public …` is the same command for the public app: `list`, `create`,
  `link`, `delete`, `disable`, `enable`, `invite`, `requests`, `accept`, `deny`, `connect`.
- What gives rights or belongs to staff has no `--public`: `member`, `desktop`, `jabber`, `group`, `import`, SCIM.
- The Accounts page and Kiwi Server show the public accounts in a section of their own when the
  network has the app. Sign-up requests of both are under "Waiting for you", and each says which it is.
- The status page's "sign up" link leads to the public sign-up page when there is one, otherwise to the
  internal one.

## Left out

- **Onion service for the public accounts.** Kanidm has one address per installation, and passkeys
  belong to it. Accounts over Tor would be a third installation.
- **Erase everywhere and export for a public account.** They look for a person by account name in every app,
  and would find the colleague of the same name. Until they know the provider, only the account is
  deleted, and Kiwi says so.
