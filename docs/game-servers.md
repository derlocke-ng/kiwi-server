# Game servers

Run a server for you and your friends on a machine at home. It can sleep while nobody plays, and friends need no account anywhere.

## Set one up

1. On the [control page](control.md), open the machine, then **Settings**, and tick **Game servers**.
2. Add a server under *Servers*: a name, and the game.
3. For Minecraft, tick *Accept EULA*. That is Minecraft's own licence.
4. Save, and press **Apply**. The first start downloads the game, which can take a while.

| Game | Memory it needs |
|---|---|
| Minecraft (Java and Bedrock), Zandronum, Terraria, Factorio | a few GB |
| Abiotic Factor, Palworld | about 8 GB |
| Enshrouded | about 16 GB |
| Valheim, Satisfactory | see the game's own requirements |

Minecraft and Zandronum have been tried on a real machine. The others are set up as their makers describe it.

## Where your friends connect

- **At home**: the machine's name and the game's port, for example `medlar.home:25565`.
- **From elsewhere, the safe way**: [give the friend a device on your VPN](add-devices.md) in a group that may reach only this game, under
  **Access rules**.
- **From anywhere, without the VPN**: set the server to *public*. Friends connect to your rented server's address, and your own address at home
  stays hidden. Anyone on the Internet can then knock there, so use a password.

## Let it sleep

A server can stop after some minutes without players, and free its memory. The first player who tries to join wakes it and gets in a minute or
two later. Turn this on only after the first start, when the download is done.

## Let the players start it

The *game page* shows every server with **Start**, **Stop**, **Restart** and **Log**. People log in with their [account](accounts.md) and
need no other rights: [Set up the game page](control-reference.md#the-game-page).

## Your worlds

Worlds are in the machine's nightly backup. The downloaded game files are not, because they can be fetched again.

## More

Mods, moving a world from another server, other games, and every setting: [Game servers in detail](roles-reference.md#game-servers).
