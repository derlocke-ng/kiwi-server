# Using your network

Your machines run. These are the things you do from then on.

## Put your devices on the network

Your services open only on devices that are on your VPN. [Add a phone or PC](add-devices.md) takes a few minutes for each.

## Open a service and log in

On the [control page](control.md), **Services** lists everything your network offers. Click a service to open it. In Kiwi on the phone and in
Kiwi Server it is the same.

The first time, a service asks for a name and a password:

| Service | Where the login comes from |
|---|---|
| most of them | made at setup. In the service's ⋮ menu, choose **Logins…**, then **Show password** (the eye in Kiwi Server) |
| Vaultwarden | everyone makes their own |
| all, if you use [accounts](accounts.md) | each person's own account |

## Let other people in

Give them a device on the VPN and, if you use accounts, an invite code: [Accounts for people](accounts.md). **Access rules** decides which
services they may open.

## Keep it well

| You want to | Do this |
|---|---|
| know whether everything runs | look at **Overview** on the control page, or let it [tell you](status-page.md#get-told-when-something-is-wrong) |
| open a disk after a restart | press **Unlock disk** on the machine's page at *Waiting for unlock* |
| have newer versions | press **Update network** when Overview offers it |
| be able to bring everything back | keep the recovery key on paper, and a copy of the network backup away from your machines: **Backups**, *Backup to file*, **Back up…** |
| bring back a file or an app's data | [Backups](backups.md) |
| know whether you could recover today | **Recovery plan** on the control page, and [Recovery](recovery.md) |

## With commands

On a computer with kiwi-server, the same things are:

```bash
kiwi-server status                   # is everything running?
kiwi-server logins                   # names and passwords of the services
kiwi-server device add phone --qr    # a QR code for a new device
kiwi-server update                   # newer versions
kiwi-server network backup           # a network backup
```

With several networks on one computer, name the fleet file as well:
[Commands without the fleet file](getting-started-reference.md#commands-without-the-fleet-file).
