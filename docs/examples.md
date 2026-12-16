# Example setups

Four networks, from one office to two organisations that share a service. Each
builds on the one before, and you can start with the first and grow.

The names are examples: masters are called after fruit dishes (`sorbet`,
`crumble`), nodes after fruits (`papaya`, `lime`). In the pictures a blue
outline is the master, a green dot a machine of the network and a grey dot a
device.

## One office

![One office: the master sorbet, a rented server, connects papaya and the workstations in the office with the laptops and phones on the road](images/example-one-office.svg)

| Machine | What it does |
|---|---|
| `sorbet`, the master | a small rented server: the VPN, the network's names, the way to the Internet. It keeps none of your files |
| `papaya`, a node | stands in the office and keeps the data: Nextcloud, Vaultwarden, the accounts, the control page |
| workstations, laptops, phones | on the VPN with Kiwi Agent, Kiwi or a WireGuard config |

No router needs an open port: `papaya` opens the connection to `sorbet` itself.
This is the network that [Your first network](first-network.md) sets up.

## An office with a gateway

![An office with a gateway: lime, papaya and lychee are on the VPN and on one local network, where workstations, printers and a guest Wi-Fi need no software](images/example-gateway.svg)

| Machine | What it does |
|---|---|
| `lime`, a node with the `gateway` preset | the DNS server and the way out for the whole office. A small board is enough ([Boards](boards.md)) |
| `papaya`, a node | the apps, which the office now reaches directly and not through the master |
| `lychee`, a node with a big disk | the backup server: `papaya` can add backups there, but not delete them |

Printers and workstations need no VPN software, because the office's router hands
them `lime` as DNS server and default gateway ([Routers](routers.md#any-other-router)). A guest
Wi-Fi with a subnet of its own becomes a
[LAN group](network-reference.md#lan-groups) and reaches only what you tick.

## Two sites

![Two sites: papaya at the head office and guava at the branch office are both on the master sorbet and keep each other's backups](images/example-two-sites.svg)

- **Offsite backups.** `papaya` and `guava` keep each other's backups. A fire or a
  theft at one site costs its machines, not its data ([Backups](backups.md)).
- **Encrypted disks that start by themselves.** Each runs a Tang server for the
  other's disk. A machine that is stolen does not start anywhere else; after a
  power cut it does so with nobody at the keyboard ([Security](security.md)).

While the master is away, the machines at both sites keep running and keep their
data ([Recovery](recovery.md#the-master-is-lost)).

## A partner organisation

![A partner organisation: the masters sorbet and crumble are linked, and the partner reaches one service on papaya](images/example-partner.svg)

Both networks keep their own master, keys and administrators. You tick what the
partner may open, here `cloud` on `papaya`, and everything else stays closed
([Link another network](network.md#link-another-network)).

## Also possible

| You want | Look at |
|---|---|
| different rights for staff, visitors and contractors | [Who may open what](network.md#who-may-open-what) |
| computers that staff log in to with their account | [Managed desktops](managed-desktops.md) |
| a service with a public address | [Open a service to the Internet](public-services.md) |
| a service for people who may not be traced | [Onion services](network-reference.md#onion-services) |
| a second master that takes over | [Standby master](recovery-reference.md#the-master-is-lost) |
| a machine or a master that is lost | [Recovery](recovery.md) |

What each part is built on, and what happens when it is gone:
[Building blocks](building-blocks.md).
