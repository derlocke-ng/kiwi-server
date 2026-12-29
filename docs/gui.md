# Kiwi Server, the Linux app

Kiwi Server does on a Linux computer what the [control page](control.md) does in a browser, with the same places and the same words. It can also
do a few things that a browser cannot: write install media to a local USB stick and put this computer on the VPN.

You do not need it. A network works with the control page and a phone alone.

## Install

With [kiwi-updater](https://kiwi-network.eu/docs/desktop/kiwi-updater/): `kiwi install kiwi-server`. Other ways: [Install](install.md).

## Start a network

Choose **New network** on the first page. It asks where the rented server is, what your first machine on site should do, and who should have
the keys. Each answer is checked before the next question. *Setup steps* then lists what is left, each with its button.

## Join a network that exists

1. On the control page, open **Controllers**, **Add controller…**, and copy the link. It works once, for 15 minutes.
2. In Kiwi Server, open the menu, **Join as controller…**, and paste it.

This computer can now manage the network. Remove it under **Controllers** when you give it away.

## Put this computer on the VPN

Under **Devices → This controller**, press **Connect…**. Only traffic for your network goes through the VPN. The rest of the computer's connections stay
as they are.

## Good to know

- **Where changes go.** If your network has a control node, changes are sent there, and the control node carries them out. You can close the app.
- **When it locks.** After 5 minutes without use, or when your screen locks, it closes the network's keys again. Change that under
  **Controllers → This controller → Secret store → Open…**.
- **The look.** Icon, colours, and light or dark are under *Preferences*.

## More

Every area and every action: [Kiwi Server in detail](gui-reference.md).
