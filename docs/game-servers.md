# Game servers

Run a server for you and your friends on a machine at home. It can sleep while nobody plays, and friends can join over your VPN.

## Set one up

1. On the [control page](control.md), open the machine, then **Settings**, and tick **Game servers**.
2. Under *Servers*, enter one YAML entry per server, such as `survival: {game: minecraft}`. Use 1 to 31 lowercase letters, digits or hyphens. Start with a letter or digit.
3. For Minecraft, tick *Accept EULA*. That is Minecraft's own licence.
4. Save, and press **Apply**. The first start downloads the game, which can take a while.

| Game | Memory it needs |
|---|---|
| Minecraft (Java and Bedrock), Zandronum, Terraria, Factorio | a few GB |
| Abiotic Factor, Palworld | about 8 GB |
| Enshrouded | about 16 GB |
| Valheim, Satisfactory | see the game's own requirements |

## Where your friends connect

- **At home**: the machine's name and the game's port, for example `medlar.home:25565`.
- **Over the VPN**: [add your friend's device](add-devices.md). Under **Access rules**, give its group access to the game's TCP port for Minecraft Java or Terraria.
  For games that use UDP, the group needs access to the whole machine.
- **Over the Internet**: set `public: true` in the server's entry. Apply the master and the node.
  Anyone can then connect to the game's ports on the master. Use a password if the game supports one.
  For Abiotic Factor, the game page shows the generated password if you left it empty.

## Let it sleep

Set `sleep` to at least 5 minutes after the first download finishes. The server stops after that many minutes without players.
A connection from the LAN or VPN wakes a server on a node. On the master only a VPN connection wakes it.
For players on the Internet, start the server on the game page.

## Let the players start it

The *game page* shows every server with **Start**, **Stop**, **Restart** and **Log**. [Set up the game page](control-reference.md#the-game-page), then turn on **Game page** for each player under **Accounts**.

## Your worlds

The nightly backup keeps worlds and skips downloads stored separately under `files`. For Palworld it keeps the whole `/palworld` directory.

## More

Mods, moving a world from another server, other games, and every setting: [Game servers in detail](roles-reference.md#game-servers).
