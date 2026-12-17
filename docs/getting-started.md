# Other ways to start

[Your first network](first-network.md) starts with a USB stick and a phone. These are the other ways. All of them ask
the same questions and lead through the same steps: the master first, then one machine after the other.

| You have | Start with |
|---|---|
| a Linux computer | [Kiwi Server](gui.md#start-a-network): *Start a new network* |
| a terminal | [two commands](#make-a-network) |
| only a phone or a Windows PC | [the starter stick](#without-a-linux-computer-the-starter-stick) |
| a server at netcup | [no trip to its web panel](#a-server-at-netcup) |

## What the machines need

Measured on the test network, with a margin:

| Machine | Cores | Memory | Disk |
|---|---|---|---|
| Master (a rented server) | 1–2 | 2 GB | 20 GB |
| Files, photos and passwords (Nextcloud, Immich, Paperless, Vaultwarden) | 4 | 8 GB, or 16 GB with Immich's face search | 256 GB or more, or a second disk for the data |
| Smaller apps (XMPP, git, a paste service) | 2 | 4 GB | 64 GB |
| Gateway (DNS, the way into the VPN) | 2 | 2 GB | 32 GB |

## Without a Linux computer: the starter stick

The starter stick is one file, the same for everyone, and holds no secret. A machine started from it installs itself
and waits until your network takes it in.

1. Download [kiwi-starter.iso](https://github.com/derlocke-ng/kiwi-server/releases/latest/download/kiwi-starter.iso) and
   write it to a USB stick, with balenaEtcher or Rufus for example.
   [How to check the file](getting-started-reference.md#the-starter-stick)
2. Start the machine from it, with a network cable plugged in. A blank disk is used at once. If the disk holds
   something, or there are several, it asks first: on its screen and at `http://kiwi.local`.
3. Its screen then shows an address, a setup code and a QR code. Scan it with Kiwi, or open the address in a browser.

The disk is encrypted. Until the machine belongs to a network, its TPM unlocks it, later your network's Tang servers do.

## Make a network

```bash
kiwi-server init
```

```bash
kiwi-server next
```

`init` asks where the master runs, its public IP address, how your devices reach the Internet, what the first node does
and where backups go. Everything else it finds out or decides for you. At the end it shows the recovery key once: write
it down.

`next` does the next step and says what it did. Run it again until every machine is set up. Where you have to act, such
as writing a USB stick, it says exactly what to do.

You have no server yet? Answer *No master yet*. The machines then work on your local network only, and a master can come
later.

## A server at netcup

kiwi-server installs the master there automatically. `init` and Kiwi Server offer to log in and list your servers: you pick
one. The server is erased. In a terminal:

```bash
kiwi-server vps login
```

```bash
kiwi-server vps list
```

Snapshots and the rescue system work from here too: [netcup in detail](getting-started-reference.md#a-server-at-netcup).

## Any other server

Download the master's install media, upload the file as an ISO at your hosting provider, and start the server from it.
**It erases the server's disk without asking.** It switches itself off when it is done. Take the ISO out and start it
again.

For a machine that nobody can reach over SSH there are
[offline media](getting-started-reference.md#offline-media).
