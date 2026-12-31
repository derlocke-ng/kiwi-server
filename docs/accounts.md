# Accounts for people

With the app **Accounts** (Kanidm), each person has one login for the services of your network. You invite people, and they choose their own
password. No email is needed.

## Turn it on

1. On the control page, open the machine that should run it, then *Settings*, and tick **Accounts (Kanidm)**. Save, then apply.
2. In **Accounts**, press **Enable single sign-on** for each service you want to connect.
   Apply the machine for Nextcloud, Forgejo, Paperless, Vaultwarden, Immich or **Game page (play)**.
   **Control page** needs no apply.

If people use Nextcloud, Forgejo, Paperless or Immich already, the page first asks
[which account takes over which user](#people-who-use-an-app-already).

People then find a button for the network's accounts on the login page of each service. In Vaultwarden they still choose a master password,
which unlocks their passwords and never leaves their device.

### People who use an app already

A person who logs in with an account gets a new, empty user, also when the app has a user of the same name. So **Enable single
sign-on** lists the users who are there now, with what they have, and asks **Which account takes over?**

| App | What happens to the user you give to an account |
|---|---|
| Paperless | The account logs in to that user. Its documents stay where they are |
| Nextcloud | Files, calendars and address books go to the account's user, and the old user is disabled |
| Forgejo | Asks to link the user at the person's first login. The person needs the user's password once |
| Immich | Links the user whose email address is the account's, `name@id.<machine>.<domain>` |

It is done with the next apply of the machine. **Nobody** leaves a user as it is, with its own password. The app's own admin is in
the list of admins as *Emergency* and keeps its password.

For an app that has single sign-on already, open the ⋮ of its row under *Single sign-on* and choose **Own users…**. The same with commands:

```bash
kiwi-server accounts ~/kiwi/fleet.yaml users paperless@papaya
kiwi-server accounts ~/kiwi/fleet.yaml join paperless@papaya bert=bert office=anna
```

On a controller, `join` leaves it to the control node: a job there does it at once, or the next apply does. *Activity* shows it.

## Bring people in

| | |
|---|---|
| **Invite code…** | Give the code to a person. They open the sign-up page and have their account at once |
| **New account…** | You make the account and pass on a link. The person sets their password with it, within a day |
| **They ask** | Any visitor of the sign-up page can request an account. The request waits under *Waiting for you*. **Review** opens it: who they are, their words, when they asked; then **Accept** or **Deny** |

The sign-up page is at `https://id.<machine>.<domain>/join`. It opens on the VPN only. For people who are not on your VPN there is an app of
its own: [public accounts](#public-accounts).

Under **New account…**, leave **Display name** blank to use the account name.
An admin can change it later under **⋮ → Display name…** in the account's row.

### From a CSV file

In **Accounts**, choose **⋮ → Import CSV…**, or run

```bash
kiwi-server accounts ~/kiwi/fleet.yaml import people.csv
```

- **Columns:** `name`, optional `display name` and `groups` (split by spaces, commas or semicolons, for example `computers tech`). A CSV that Excel saved with semicolons works.
- **New people:** made, with a reset link each, printed once, valid for a day.
- **Existing people:** keep their account and get the groups.
- **Checks:** one wrong line and nothing is made. At most 150 people per file. Kanidm's own groups (`idm_*`, `system_*`, `domain_*`) are refused.
- **API:** `POST /api/accounts` with `{"op": "import", "csv": "…"}` on the control node.

From Active Directory, a CSV for this import (Windows PowerShell with the AD module; not tried on Windows here):

```powershell
Get-ADUser -Filter 'Enabled -eq $true' -Properties DisplayName |
  Select-Object @{n='name';e={$_.SamAccountName.ToLower().Replace('.','-')}}, @{n='display name';e={$_.DisplayName}}, @{n='groups';e={'computers'}} |
  Export-Csv people.csv -NoTypeInformation -Encoding UTF8
```

There is no live sync from Active Directory: Kanidm's LDAP sync needs RFC 4533 content sync (OpenLDAP, 389 Directory Server), which AD does not offer.
If your directory reaches Microsoft Entra ID, use SCIM instead, as the next section describes.

### From Entra ID or Okta (SCIM)

SCIM 2.0 is the standard protocol with which an identity provider keeps the accounts of other systems up to date. With it,
Microsoft Entra ID, Okta or an HR tool creates, changes, disables and deletes the accounts and sets the members of groups.
The control node answers SCIM only inside your network. Entra ID and Okta reach it through their on-premises provisioning
agent (the Microsoft Entra provisioning agent, the Okta On-Prem Provisioning agent), which you install on a computer in your
network. The control node gets no public address for this.

1. On the control page, open **Accounts**, then **⋮** → **SCIM token…**, and press **Make token**. The token is shown once:
   copy it. Kiwi Server has the same entry.
2. In Entra ID or Okta, set up provisioning to an on-premises SCIM app through the agent. As tenant URL, enter
   `https://control.<domain>/scim/v2` (the page shows it). As secret token, enter the token from step 1.
3. The agent's computer needs a way to the control page. Either it is on the VPN in a group with the admin pages, or its
   LAN is set in the control app's settings, under **Controllers from the LAN** or **Allowed network**. It must also trust
   your network's CA, because the control page's certificate comes from it.

| | |
|---|---|
| **Account names** | `userName` becomes the account's name and its id. It must be 2-32 lowercase letters, digits, `-` and `_`, starting with a letter; capital letters are made lowercase. Any other value, for example a UPN such as `anna.berg@corp.example`, is refused with an error that names the attribute mapping. Send a valid name there: in Entra ID `mailNickname` or an expression such as `Replace(ToLower([mailNickname]), ".", , , "-", , )`, in Okta the application username format. Keep `userName` as the matching attribute. |
| **What is kept** | `userName`, `displayName` (or `name` when no display name is sent), one email address (primary, otherwise work, otherwise the first in the list) and `active`. Other attributes are accepted and not kept. Remove them from the attribute mapping, so that the tool does not send them again and again. |
| **Disabling** | `active` set to false sets the account's expiry into the past. The person can then no longer log in anywhere. `active` set to true removes the expiry again. |
| **Groups** | A group's `displayName` is its name, with the same rule as account names. The groups `admins`, `operators` and `viewers` grant control page roles. SCIM can change their members and those of `computers`, `tech` and `jabber`. It cannot delete these six groups. Kanidm's own groups (`idm_*`, `system_*`, `domain_*`) are hidden. The last active admin is not deleted, disabled or taken out of `admins` over SCIM (error 400): make another admin first, or do it on the Accounts page, which asks. |
| **Not offered** | Renaming an account or a group, passwords, and bulk requests. A new person sets their first password with a **Reset link** from the Accounts page. |
| **The token** | There is one SCIM token at a time. **New token** replaces it, and **Withdraw…** ends it. Every change made through SCIM is in the audit log under the name `scim`. |

The API follows Microsoft's and Okta's published SCIM request examples, including Entra ID's older forms (`"op": "Replace"`,
`"value": "False"`).

## Public accounts

The app **Public accounts (Kanidm)** (`accounts-public`) holds accounts for people from outside: customers, members, guests. It is a second
Kanidm with people, passwords, invite codes and a sign-up page of its own. The network's own accounts stay on the VPN.

1. Tick **Public accounts (Kanidm)** in a machine's *Settings* and give it a public name, for example `id.example.org`, as
   [public services](public-services.md) describes. Save, then apply.
2. Open **Accounts** and press **Enable single sign-on** at Forgejo or Nextcloud in the row that says *public accounts*. Apply that machine.

With **Sign-up page** on (the default), anyone on the Internet can request an account at `https://id.example.org/join`. Their requests wait under *Waiting for you*, marked *public*. The sections *Public accounts*
and *Public invite codes* list the people and the codes.

| | |
|---|---|
| **No rights** | A public account is never an admin, gets no VPN access and logs in to no desktop. A group of any name at the public Kanidm changes nothing in the services |
| **Forgejo** | The login page shows a second button. Where a user of the same name exists already, Forgejo asks for that user's password instead of logging the person in |
| **Nextcloud** | A public account is a user of its own, also when someone of the network has the same name |
| **Other services** | Immich, Paperless, Vaultwarden and the control page take the network's own accounts only. They would mistake a public account for the network's account of that name |
| **Deleting** | **Delete…** removes the account. Their files stay in the services. **Erase everywhere…** and the copy of a person's data work for the network's accounts only |

**Disable…**, **Enable** and **Delete…** at a public account end and open its access in Forgejo and Nextcloud, as at the network's own.

On the command line, `--public` means these accounts: `kiwi-server accounts ~/kiwi/fleet.yaml requests --public`.

## Help someone who cannot log in

Press **Reset link** at their account and send them the link. It sets a new password or a passkey and works for a day.

## Make someone an admin

Under **Accounts**, turn on **Admin** at the person's account. This adds them to `admins` and gives them full access
to the control page, including all secrets, and `sudo` on managed desktops. **Desktop login** allows them to sign in there.
At their next login they are also an admin in Nextcloud, Forgejo, Immich and Paperless. Turning off **Admin** removes these rights
as soon as each app receives the change. The other apps have an admin login that the admins share: *Logins…*.

## When someone leaves

- To revoke access to the network and rotate keys, open the person's ⋮ and choose [**Offboard…**](control-reference.md#offboard-a-person).
  Somebody without an account has it too: under **Person…** of their device or controller. It also asks
  [who takes over](control-reference.md#who-takes-over) their files, repositories and documents.
- **Disable…** ends the login and what is open in the apps: sessions, API keys, SSH keys. **Enable** undoes it.
  [What ends in each app](control-reference.md#disable-an-account).
- **Delete…** removes the account, and ends the same. Their files, photos and documents stay in the services.
- **Erase everywhere…** can delete data from Nextcloud, Immich, Paperless, Forgejo and XMPP, and records from the sign-up page.
  Review the list before you delete anything. Some entries are not ticked, for example documents that the law may make you
  keep. Services marked *by hand*, Vaultwarden for one, are not asked: delete the person there yourself.
- **Erase deleted user…**, behind the ⋮ of the page, does the same for an account that is gone already: you type the name it had.
- **Backups** keep the data until old backups are pruned. The page says how long that can take with your settings.

The apps know people by the id of their account, which never changes. A new person with the name of a deleted account therefore starts
empty in Nextcloud and Paperless. Forgejo and Immich keep the user name and the email address for the earlier person, and may refuse
the new one. So the network notes the name of a deleted account:

- The sign-up page gives it to nobody.
- When you create or import an account with it, or a directory does over SCIM, Kiwi Server says until when the name was in use. If Forgejo
  or Immich refuse the new person, open **Erase everywhere…** and tick only the entries of the earlier account.
- **Erase everywhere…** takes the note out once Nextcloud, Paperless, Forgejo and Immich keep nothing of the person. It finds what a
  deleted account left by the id of that account.

An XMPP address is an account of its own: a new person can register an address that a deleted one had.

[What it looks for in each service](control-reference.md#erase-a-person-everywhere).

People cannot change their account name themselves, unless `self_rename` is on in the accounts app's settings.

On the control page, open **Accounts** and choose [**Download their data**](control-reference.md#download-a-persons-data).
Copy the password before leaving the page. Open the AES-256 zip with 7-Zip or Keka. Its README lists what the export omits.

## People change their display name

Everyone can change their own display name, the name that others see: at `https://<accounts name>/display-name`, or with **Display name** in
their list of apps on the accounts page. They sign in there with their account. Kanidm asks once whether that page may know who they are.
The apps show the new name after the next sign-in.

It is a page of its own because Kanidm has one permission for the display name and the account name together. Kanidm accepts a sign-in for
such a page only over HTTPS, so it does not work at the accounts' onion address.
