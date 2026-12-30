# Hetzner Cloud

**Untested.** Written from the [official API description](https://docs.hetzner.cloud/), never run against a real account. Every call was compared with that description on 29 December 2026.

Sign in with the project's `token`. Kiwi checks it by asking for one server. This works even for an empty project. `account` can confirm access but cannot identify the project or its owner from that response. Use a read/write token for changes.

## Renting and deleting

`offers` lists server types by name, with the available locations in `places`. A location stays listed until its deprecation deadline, if any. Each entry in `price` is the gross monthly price for one location, with the IPv4 address that a new server gets. Hetzner bills that address separately. Choose a type and location with `offer` and `place`. The default `image` is `ubuntu-24.04`. You can supply a different image name or ID as a string. `ssh_key` is the name or ID of a key already in the project. Kiwi passes `user_data` as text.

**Creating a server costs money.** Kiwi checks every page for the exact name before placing one order. It announces the ID before waiting for any creation and follow-up actions. Both new and uniquely matched servers must be running, unlocked and have an IP address. Without an SSH key Hetzner sets a root password, which Kiwi does not pass on: give an SSH key. A unique match returns its ID and name even if the requested settings differ.

Keep the [latest private token](../README.md#methods) across retries. A definite refusal of the order or a successful `delete` frees the name. If the answer is uncertain, Kiwi remembers the name and will not order again. Check the Hetzner Cloud Console for an existing order. If there is none, sign in again and order anew. Signing in clears the order history for all names.

`delete` removes only the given server ID. Look at the project's Primary IPs afterwards: the API description does not say whether the address that came with the server goes with it, and an address that stays costs money.

## Power, snapshots and recovery

- Power off sends a graceful shutdown first. After the action succeeds, Kiwi allows 60 seconds for the guest to stop before cutting power if it is still running. A failed action stops the operation. The overall time limit is 15 minutes.
- Snapshot names go on the first line of the image description. Use unique names per server. `snapshot_problems` checks the current state locally. Power off first for an offline snapshot. Reverting rebuilds the server from the matching image and overwrites its disk.
- `rescue_on` enables Linux rescue for the next boot. It returns the generated password, when supplied, only in the successful answer. Keep it private. Reboot separately. `rescue` reports whether rescue is armed. Hetzner disarms it at the first boot into the rescue system, or after 60 minutes without one. The next reboot then starts the installed system.
- `stored` lists public ISOs by name, or by ID when unnamed. Use that key to attach an ISO. You can check the attachment and detach it.

## Not there yet

The record of a server holds its IPv6 network, a /64. Kiwi shows the first address of that network and cannot know which address the server really uses. You cannot upload your own images as install media or delete public ISOs. The media group covers the public catalogue only. There is no boot-order operation. Server details include primary disk capacity, but there is no disk format operation or reliable replacement identifier. The `disks` group is omitted. There is no snapshot dry run.

## Install on an existing server

`reinstall` rebuilds the server with `debian-13` and passes the start configuration as `user_data` ([API description](https://docs.hetzner.cloud/cloud.spec.json), read 2026-12-29). It refuses a server with rebuild protection or an attached ISO. It turns an armed rescue system off first, because that would start instead.
