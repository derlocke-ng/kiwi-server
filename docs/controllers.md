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
download the stored LUKS passwords for machines with **Boot SSH** and use them offline.

*Controller invites* lists the invites that are still valid. **Revoke…** makes one invalid before it is used.

## Say whose it is

With the accounts app, use the control page to assign a person under **Controllers → ⋮ → Person…**. Another admin must assign your own controller.
By default the first assignment turns on **Controller roles**. Controllers without a person lose access.
On a shared controller, even an admin has at most the operator role unless **Admin here** is on.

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

3. Change the network password if the controller knew it.

A machine that is off does not block a rotation: the old SSH key works until the last machine has changed. What is not
rotated yet is listed in [The control node in detail](control-reference.md#rotate-keys).

## With commands

```bash
kiwi-server control invite ~/kiwi/fleet.yaml                     # a controller invite
kiwi-server control join ~/kiwi/fleet.yaml <link>                # on the new computer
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
