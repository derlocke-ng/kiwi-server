# Contabo

**Untested.** Written from the [official API description](https://api.contabo.com/), never run against a real account. Every call was compared with that description on 29 December 2026.

Pass `client_id`, `client_secret`, `username` and `password` from the Customer Control Panel. Kiwi keeps these four values in the fleet's secret token. Each process requests an OAuth2 access token, used only in memory, and a new one shortly before it ends. Every HTTP request has its own `x-request-id`. Sign-in checks read access with one instance. `account` returns the API username and, when there is an instance, the customer ID and tenant from its record.

## Renting and cancelling

**Creating an instance costs money.** Kiwi requests an initial period of one month. Pass a product ID as `offer` and a region as `place`. The optional `image` argument supplies an image ID. Without it Kiwi omits `imageId`. Contabo then installs Ubuntu 22.04. Specify the image if you need a particular OS. The login user is `admin`, Contabo's default, not root. Use an existing SSH secret ID for `ssh_key`. Kiwi passes `user_data` as text.

`offers` lists the products and regions named in the API description. The description gives no price and no memory for them, so both are `null`. Contabo names them only for products that an existing instance could change to. Kiwi adds them where it finds them, as the full price without the discount for a change. A live product name and disk size replace the catalogue values. Kiwi omits a region if any instance there would have to move. Fees for a region or for the setup are not included. Check the price at Contabo before ordering.

Kiwi checks instance names and display names, skipping instances with a `cancelDate` even if that date is still to come. A unique current match is checked without comparing settings. Kiwi names the ID at once and requires the instance to be running with an IP address before returning its ID and name. Payment, verification and stopped states produce an error.

Keep the [latest private token](../README.md#methods) across retries. A definite refusal of the order or a successful `delete` frees the name. If the answer is uncertain, Kiwi remembers the name and will not order again. Check the Contabo Customer Control Panel for an existing order. If there is none, sign in again and order anew. Signing in clears the order history for all names.

**`delete` requests cancellation.** It reads the instance first and returns any existing cancellation date. Otherwise it sends one cancellation for that ID, leaving the date to Contabo. Cancellation takes effect on the `cancelDate` returned in the result. Do not assume service or billing stops when you submit the request.

## Power and recovery

The action receipt names the command and instance. Kiwi polls the instance status until the requested state, an error or the 15-minute limit. Power off asks the guest to shut down first. If still running after 60 seconds, Kiwi requests a hard stop.

`rescue_on` reboots into rescue, reusing the instance's SSH key IDs when available. `rescue_off` restarts an instance in rescue to boot its installed system. Snapshot names must be unique on the selected instance for rollback or deletion. A name has up to 30 letters, digits, spaces and dashes. Rollback overwrites the disk. **Contabo also deletes every newer snapshot with a rollback.** Kiwi requires a dated snapshot strictly newer than every other one on that instance. Ties and uncertain dates stop rollback. Avoid concurrent snapshot changes during rollback. Contabo deletes each snapshot at a date of its own (`autoDeleteDate`). Do not use them as a backup. `snapshot_problems` checks state locally. Power off first for an offline snapshot.

## Not there yet

The description gives no prices for new rentals, pollable action status, snapshot dry run, boot order or CPU architecture (`arch` is `null`). The primary disk capacity cannot identify a replacement or support formatting. Importing an image by URL cannot attach Kiwi install media. The `disks` and `media` groups are omitted.

## Install on an existing server

`reinstall` puts the newest image named `debian-N` on the instance and passes the start configuration as `userData` ([API description](https://api.contabo.com/), read 2026-12-29). No page names the image list, so the name is a guess from the panel's. Whether the instance gets its address over DHCP is not documented either. Kiwi looks before it goes on.
