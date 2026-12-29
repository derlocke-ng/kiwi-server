# IONOS Cloud

**Untested.** Written from the official Cloud API v6 description, never run against a real account. Every call was compared with that description on 29 December 2026.

Use a Cloud API bearer token and leave `user` and `password` empty, or give both `user` and `password` and leave `token` empty. Kiwi keeps the chosen credentials. Both `sign_in` and `account` ask for one datacenter to verify access. With Basic authentication the account name is the supplied login. A token gets a generic label because the documented resources do not identify the caller.

## Using servers

Use `DATACENTER/SERVER` for every server ID. Both parts are UUIDs. Find by that ID, exact name, hostname or address. The addresses come from the server's network cards, with one question per server. Names must be unique across the datacenters you can see. The program reports RAM in MB and attached volumes in GB. The volume UUID identifies the disk. Unknown CPU families give a null architecture. Intermediate VM states keep their IONOS spelling.

Power uses `suspend` and `resume` for a Cube and `stop` and `start` for every other server. A suspended Cube still costs money. **A stopped server that is no Cube loses its public IPv4 address unless you reserved that address.** The program checks the request status from the 202 response and then the VM state. The whole operation has a 15-minute limit. For boot order, put `HDD` or `CDROM` first. The program selects the configured device of that kind or the only attached one. It refuses to guess between multiple devices.

## Renting and deleting

**Creation incurs charges.** Pick a template UUID from `offers` and an existing datacenter UUID as `place`. Check availability and price with IONOS first. Give a unique name. This requests a Cube together with its own disk, as IONOS demands. The optional `image` argument is the ID of the image for that disk. Without it the disk is empty. `ssh_key` (the public key itself) and `user_data` need the ID of a public Linux image. The new server has no network card, so it has no address until you add one at IONOS.

Kiwi announces the composite `DATACENTER/SERVER` ID before polling the queued request. For both a new order and a unique exact name match in that datacenter it checks for `AVAILABLE`, a `RUNNING` VM and an IP on a network card. A running Cube without an address gives an error. Add a network card with an IP in IONOS, then retry with the same name to recover the existing `id`. Duplicate names stop creation.

Keep the [latest private token](../README.md#methods) across retries. A definite refusal of the order or a successful `delete` frees the name. If the answer is uncertain, Kiwi remembers the name and will not order again. Check the IONOS Cloud Console for an existing order. If there is none, sign in again and order anew. Signing in clears the order history for all names.

Delete targets only the specified server with `deleteVolumes=false`. Kiwi names the volumes that stay. They cost money until you delete them. What happens to a Cube's own disk is not described.

## Not there yet

- The template list has no price or architecture, so those values are null. Templates with a graphics card are left out.
- Only one stop operation is described. There is no separate graceful or forced shutdown option. Boot settings identify the first device only.
- No disk formatting or rescue operation is described. Snapshots belong to volumes, and the snapshot list lacks the source volume or server ID needed to scope restore and removal safely.
- Own images arrive over FTPS. The description supplies no FTPS endpoint or tested certificate-checked upload flow. Upload and the rest of the media group are omitted.

## Install on an existing server

`reinstall` makes a new volume with the newest `debian:N` image alias, because user data only goes onto a new volume ([page](https://docs.ionos.com/cloud/compute-services/compute-engine/how-tos/boot-cloud-init), read 2026-12-29). Then it stops the server, makes that volume the boot volume, deletes the old one and starts the server. The server must have exactly one volume. A Cube cannot do this: its disk only comes together with the Cube. Reserve the IP address first, because one from DHCP can change when the server stops.
