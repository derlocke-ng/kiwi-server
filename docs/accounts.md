# Accounts for people

With the app **Accounts** (Kanidm), each person has one login for the services of your network. You invite people, and they choose their own
password. No email is needed.

## Turn it on

1. On the control page, open the machine that should run it, then *Settings*, and tick **Accounts (Kanidm)**. Save, then apply.
2. Open **Accounts** and connect your services: at each one, press **Enable single sign-on**. This works for Nextcloud, Forgejo, Paperless,
   Vaultwarden and Immich. Apply the machine again.

People then find a button for the network's accounts on the login page of each service. In Vaultwarden they still choose a master password,
which unlocks their passwords and never leaves their device.

## Bring people in

| | |
|---|---|
| **Invite code…** | Give the code to a person. They open the sign-up page and have their account at once |
| **New account…** | You make the account and pass on a link. The person sets their password with it, within a day |
| **They ask** | Anyone who reaches the sign-up page can ask for an account. The request waits under *Waiting for you* until you press **Accept** or **Deny** |

The sign-up page is at `https://id.<machine>.<domain>/join`. It opens on the VPN only, unless you give the app a public name.

### From a CSV file

```bash
kiwi-server accounts ~/kiwi/fleet.yaml import people.csv
```

- **Columns:** `name`, optional `display name` and `groups` (split by spaces, commas or semicolons, for example `computers tech`). A CSV that Excel saved with semicolons works.
- **New people:** made, with a reset link each, printed once, valid for a day.
- **Existing people:** keep their account and get the groups.
- **Checks:** one wrong line and nothing is made. At most 150 people per file. Kanidm's own groups (`idm_*`, `system_*`, `domain_*`) are refused.
- **API:** `POST /api/accounts` with `{"op": "import", "csv": "…"}` on the control node.

## Help someone who cannot log in

Press **Reset link** at their account and send them the link. It sets a new password or a passkey and works for a day.

## Make someone an admin

Turn on **Admin** at their account. From their next login they are an admin in Nextcloud, Forgejo and Immich. Paperless and Vaultwarden keep
admins of their own. When you turn it off, Immich keeps the right until you remove it there.

## When someone leaves

- **Delete…** removes the account. Their files, photos and documents stay in the services.
- **Erase everywhere…** removes those too. The page first asks every service what it keeps of the person, and shows you the list before
  anything is deleted. Some entries are not ticked, for example documents that the law may make you keep. Backups keep the data until
  old backups are pruned.

Erasing everywhere is new: it has been tested against stand-ins of the services, not on a real network.
[What it looks for in each service](control-reference.md#erase-a-person-everywhere).

A person can also ask for a copy of what the network keeps about them. So far there is only a command for it, and the files in the services
are not in the copy yet: [Download a person's data](control-reference.md#download-a-persons-data).
