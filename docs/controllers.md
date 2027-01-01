# Controllers

A controller is a computer or a phone that manages your network: Kiwi Server on a Linux computer, or Kiwi on a phone. Each
controller has a key of its own, the controller key. With it the controller opens the secret store, the encrypted file that
holds the network's keys and passwords. This page is for whoever runs the network: how to add a controller, how to take one
out, and what to do when one is lost.

## Add a controller

1. On the control page or in Kiwi Server, open **Controllers** and press **Add controller…**. You get a controller invite, a
   link that is also shown as a QR code. It works once, for 15 minutes.
2. On the new computer, open Kiwi Server, then the menu, **Join as controller…**, and paste the link.

The new controller makes its own controller key, checks that the invite comes from your network, and fetches the network
data. The key stays in that computer's keyring.

A phone becomes a controller when you add it: press **+**, choose **Smartphone**, and tick **Controller**. Kiwi on the phone
scans one QR code, which puts the phone on the VPN and joins it as a controller. With admin access the phone can
download the stored LUKS passwords for machines with **Boot SSH** on and use them offline.
If you want to unlock a server this way even when it uses Tang, turn on **Boot SSH** in **Disk unlock** and apply.

Without an invite, a computer joins by its person's login: in **Join as controller…**, type the control page's address and press
**Join**. The browser opens the login. The computer must trust the network's CA certificate already.
With *Require 2FA* off, you can still join without approval if every login needs a passkey or a password with a second factor.
The control node must have seen the same ways to sign in for at least 24 hours.

*Controller invites* lists the invites that are still valid. **Revoke…** makes one invalid before it is used.

## Say whose it is

**Add controller…** asks whose it is, once the network has accounts or you have named somebody. You can change it under
**⋮ → Person…**, for a device under **Devices** too. With the accounts app you choose an account, without it you type a name.
Another controller or the control page assigns your own controller; the network's only controller may name itself.

The page then lists what else is theirs, with **Offboard…** for when [they leave](control-reference.md#offboard-a-person).

With the accounts app, the first person you set on the control page turns on **Controller roles**. Controllers without a person lose access.
On a shared controller, even an admin has at most the operator role unless **Admin here** is on.

## Use a shared computer

A computer that several people use needs no copy of the network. In **Join as controller…**, type the control page's address and
turn on **Shared computer**. Kiwi Server then starts with the login, and everyone uses their own account and role.

The computer keeps the address, the CA certificate and the names last used there. It gets no controller key and no network data.
**Switch user** ends one person's login before the next one begins.

Does the computer hold a copy of a network? Remove it under **Controllers** and delete its folder first.

Some places open in the browser instead: the network settings, a machine's settings and the network map.

## Lock Kiwi Server

The foot of the sidebar shows whose window it is. Its menu has these entries:

| Entry | What it does |
|---|---|
| **Lock now** | hides the window until the same person logs in again. What runs goes on, and what it has to say waits. What Kiwi Server copied leaves the clipboard |
| **Switch user** | ends this login and shows the next one (networks with accounts) |
| **Log out** | on an own computer, locks the window and closes that computer's secret store; on a shared one, ends the login |

On a network with one password, that password ends the lock. The recovery key ends it too, also while the control node is off.
The lock covers the window only. Encrypt the computer's disk to protect the data on it.

## Use accounts for admins

Log in with your own admin account. Under **Controllers → Admins**, choose **Use accounts…**.
Accounts must answer and require a second factor for admins. Each admin needs a passkey or a
second factor. Use **Reset link** beside a name to help that person set one up.

Open Kiwi on an admin's own phone or Kiwi Server on their computer. The page checks for a
device that can open the store and has logged in in the last ten minutes. Type the recovery
key and choose **Check key**, then **Use accounts**. A missing backup elsewhere or a device
without a person only gives a warning.

The network password and logins made with it end. Controller roles apply. After a restart,
an admin's own device or the recovery key opens the store unless it opens automatically.
While only one device of the only admin is left, *Overview* shows *One admin device*: once that device is lost, only the
recovery key opens the closed secret store. Add a second phone or computer, or mute the warning.

When the Accounts app has not answered for 7 days, nobody's role counts any more. The recovery key still lets you in. So
does an admin's own phone or computer that opens the secret store: **Emergency login** in Kiwi Server. It is an admin's
until Accounts answers. *Activity* names it, and the other admins are told. A shared computer, and the device of somebody
who was offboarded, disabled or stopped, does not get it.

To go back, select **Admins log in with accounts → Use a password…** and enter a new
network password twice.

## Remove a controller

Under its ⋮, **Remove…** takes the controller's key out of the secret store. From then on it opens nothing new. The
controller you are working on, the control node's own key, *Recovery key (paper)* and *Emergency key (parts)* cannot be removed this way.

If you use a [synced folder](control-reference.md#without-a-control-node-a-synced-folder), revoke access to the folder too.
A removed controller still knows what it read before. If you do not trust it any more, rotate the keys.

## A controller is lost or stolen

1. Open **Controllers**, the ⋮ of the lost one, and **Remove…**. Its row is gone then.
2. Open *Rotate keys*: **Recovery plan** has **Rotate…** at the lost or stolen cases.
   Rotate each kind of key there. The rows say what each one does and when it was last done:

   | Row | What changes |
   |---|---|
   | SSH keys | every machine gets a new admin SSH key and a new SSH CA; nothing restarts |
   | Service secrets | the passwords the apps use among themselves; some apps restart |
   | Tang keys | each Tang server makes new keys, and every disk bound to it is bound again |
   | CA certificate | a new CA beside the old one; both are trusted until every machine has the new one |
   | Machine WireGuard keys | each machine makes a new key and restarts its VPN client |
   | Master WireGuard keys | per master: announced first, switched in its maintenance window, finished a day later |

3. Change the network password if the network has one and the controller knew it.

A machine that is off does not block a rotation: the old SSH key works until the last machine has changed. What is not
rotated yet is listed in [The control node in detail](control-reference.md#rotate-keys).

## With commands

```bash
kiwi-server control invite ~/kiwi/fleet.yaml                     # a controller invite
kiwi-server control join ~/kiwi/fleet.yaml <link>                # on the new computer
kiwi-server control join ~/kiwi/fleet.yaml --login https://control.example   # the same, by logging in there; the recovery key can be typed as the yes
kiwi-server control me ~/kiwi/fleet.yaml                         # whose this computer is, and its role
kiwi-server control open-store ~/kiwi/fleet.yaml                 # open the control node's closed secret store
kiwi-server control invites ~/kiwi/fleet.yaml                    # the invites that are still valid
kiwi-server control controllers ~/kiwi/fleet.yaml                # the controllers
kiwi-server control controllers ~/kiwi/fleet.yaml --remove office-laptop
kiwi-server rotate ~/kiwi/fleet.yaml                             # what can be rotated, and what is due
kiwi-server rotate ~/kiwi/fleet.yaml ssh
```

## More

- How a controller logs in to the control node, and every step of a rotation: [The control node in detail](control-reference.md#more-controllers).
- The control page's admins and the network password: [Security](security.md#admins).
- When the controller that holds the network data is lost: [Recovery](recovery.md#the-controller-or-control-node-with-the-network-data-is-lost).
