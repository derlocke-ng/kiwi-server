# DigitalOcean

**Untested.** Written from the [official API description](https://docs.digitalocean.com/reference/api/), never run against a real account. Every call was compared with that description on 29 December 2026.

Pass an access `token` from Apps & API to `sign_in`. Give it Droplet read access plus scopes for the operations you need. Kiwi checks access by requesting one Droplet. `account` confirms access without naming a person or team. The API could name them (`GET /v2/account`), but a token for Droplets alone may not ask for that.

## Renting and deleting

`offers` gives available sizes with monthly prices in USD and region slugs in `places`. Pass the size slug as `offer` and the region slug as `place`. The default `image` is [Ubuntu 24.04](https://docs.digitalocean.com/products/droplets/details/images/) (`ubuntu-24-04-x64`). You can supply another image slug or ID. `ssh_key` takes an existing key ID or fingerprint. `user_data` is plain UTF-8 text up to 64 KiB.

**Creating a Droplet costs money.** Kiwi looks up the exact name on every page before sending one order. DigitalOcean accepts an order before there is a Droplet. Kiwi names the ID at once and waits for linked creation actions. Both new and uniquely matched Droplets must be active, unlocked and have an IP address. Kiwi returns the ID and name without comparing size or region.

Keep the [latest private token](../README.md#methods) across retries. A definite refusal of the order or a successful `delete` frees the name. If the answer is uncertain, Kiwi remembers the name and will not order again. Check the DigitalOcean Control Panel for an existing order. If there is none, sign in again and order anew. Signing in clears the order history for all names.

`delete` removes one Droplet by ID.

## Power and snapshots

Kiwi waits for the Droplet action and checks the live state. Power off asks for shutdown first. If the guest is still running 60 seconds after the action completes, Kiwi requests a hard power off. A locked Droplet is busy. An errored action stops the operation. The overall time limit is 15 minutes.

Use a unique snapshot name per Droplet. `snapshot_problems` checks the live state locally. Power off before requesting an offline snapshot. Reverting rebuilds the Droplet from a snapshot belonging to it and overwrites its disk.

## Not there yet

The references give no rescue mode, ISO operations, boot order or disk formatting. The `rescue`, `media` and `disks` groups are omitted. The primary disk size is reported, but its key cannot detect replacement by an identical disk. Architecture is unknown (`null`). The snapshot action accepts a name only, so Kiwi cannot store a separate description or request a dry run.

## Install on an existing server

There is no `reinstall`. A rebuild takes only an image, and [user data cannot be changed after a Droplet is created](https://docs.digitalocean.com/products/droplets/how-to/provide-user-data/) (read 2026-12-29). Without it Kiwi cannot check that it talks to the right server.
