# Open a backup

The node with Nextcloud burned up. You want your pictures today. You can decide where to run Nextcloud later.

**Proposal.** Choose **Backups → lime → Files (Nextcloud) → 26 December**. Pick a time and the copy on **pear**.
Open **Files → alex → files → Photos**. **Download** gives one picture or the folder as `Photos.zip`.
If pear is gone too, choose **Offsite copy of pear**. Check the date there. It may be older.
Nothing contacts lime, stops an app or restores data onto a machine. Files encrypted inside Nextcloud may still need decryption.

**Built so far (29 December 2026): steps 1 to 6 of the table at the end, for Nextcloud, on the control page.** Where the code differs from the text below:

* restic tags a backup that the backup app has renamed (`rewrite`) with `rewrite`. The check takes the app, the part and that tag, and no other.
* SSH runs the module's script by its path (`<docker_dir>/kiwi/backup-open.sh MODE`), as the prune runs `backup-offsite.sh`. `kiwi-stack` needs no new word.
* restic's record of the folder itself, of the type folder, shows that every step to it is a folder and none a link. No parent is listed for that.
* One look at a time and one download at a time on a backup server: a lock there, and 429 after 20 seconds.
* A folder has no count of its files: that would read everything below it.

Downloads (step 6):

* The request has `names`, what is wanted of the folder `path`: names, or the number of a shared folder at the top. None is the folder itself. One file comes as it is, everything else as a ZIP, or as `as` says. At most 500 names. A person's name at the top is their files.
* kiwi-server writes the ZIP (`zipstream.py`), not restic. It is stored, not packed, so its length is known before its first byte. A download that breaks is short of it, also through a proxy that speaks HTTP/1.0. The list at the end of the ZIP goes out only after restic, the script and SSH ended well.
* The script has the mode `data` instead of `file` and `zip`: the bytes of up to 1000 paths, one restic run after the other in one container, a folder as a tar, a line after each path that was read to its end. `tree` takes several paths too. Everything that comes is checked against what `tree` listed: names, order, sizes.
* With restic 0.20.0 in a VM, one file took 0.65 s in a shared container or 0.89 s in its own container. A 750 MB folder took 3.3 s. For six or more names in one folder, kiwi-server reads the folder in one run if it can skip at most 60 MiB per run saved and 256 MiB in total. `restic mount` would need SYS_ADMIN and is refused by AppArmor.
* The control node allows four downloads at once, including preparation. A fifth gets 429. A download starts only when the backup server sends data. Every 20 seconds the control node checks the original login, permission to read secrets and whether the secret store is open.
* A name is cleaned, not refused: `:`, `\`, control and direction characters become `_`, and of two that are the same on Windows or macOS the second gets a number. `:` is common in pictures named after a time. A path still has none of them.
* A link in a folder is not packed. The ZIP says so in `Not in this ZIP.txt`.
* A prune goes first. It holds `/run/kiwi-backup-want-MACHINE.lock`. Whoever reads that repository ends within seconds, and nothing new begins. A look says it. A download is cut off, and Activity says why.
* A reader watches the processes above it. sshd's ends with the connection, so restic ends too while it is silent.
* A browser that takes nothing for ten minutes loses its download.

## What works today

Python files are under `lib/kiwiserver/` unless stated.

| Step | What is there and what is missing |
|---|---|
| Find the copies | `cli.py:2963–2989` combines the backup server's `clients` and machines naming its URL in `backup.server` or `backup.servers`. It uses `backup_domain` if set. `modules/backup/backup.sh.j2:2–4,329–343` writes a separate copy to each. |
| Find the repository | `modules/backup-server/module.yaml:55–62`, `modules/backup-server/docker-compose.yml.j2:6–9,26–31` mount `data_dir` or `<docker_dir>/<prefix>-backup-server/data` at `/data`. rest-server uses `--private-repos --append-only`. Append the backup client's **full** name, e.g. `lime.home`. `facts.py:259–271` counts backups there without opening them. |
| Open it | `modules/backup/module.yaml:85–95`, `modules/backup/restic.env.j2:1–5`, `modules/backup/backup.sh.j2:139–146` use `rest:URL/lime.home/`. `backup.server_password` logs in to rest-server. `backup.repo_password` opens the repository on disk. Neither is the recovery key. |
| Get the password | `lib/kiwimodules/resolver.py:30–41` takes an explicit value first. For a generated one `config.py:1269–1276,1297–1304` checks `secrets/pins.json`, including moved values, before deriving from `secrets/seed` and the three parts `lime.home`, `backup`, `repo_password` (`lib/kiwimodules/machine.py:44–55`). Seed rotation preserves this password and the offsite encryption key (`rotate.py:31–32`). |
| Find the files | `lib/kiwimodules/modules.py:900–945` turns each module's `backup:` into mounts. A path becomes `/source` plus its absolute path. A named volume becomes `/volume/NAME`. `modules/backup/backup.sh.j2:199–229` reads them with exclusions and writes the machine's full name, time and two tags. |
| Tell runs apart | `modules/backup/backup.sh.j2:295–311,376–397` writes the app name and `frozen` (containers paused) or `bulk` (running). Both parts of a run share a UTC second on one server. Older pairs can have different times. `modules/backup/backup.sh.j2:231–242,333–338` shows why even a saved part can be incomplete. |
| List today | `web.py:6150–6170` serves `GET /api/machines/{name}/snapshots`. `control.py:7230–7250` groups by minute and keeps 30 times per app. `cli.py:10369–10372,10455–10458` asks **lime** for `kiwi-stack snapshots --json`. `cli.py:10230–10247` shortens IDs. `roles/common/kiwi-stack:337–339` calls `modules/backup/backup.sh.j2:1056–1068`. This route needs lime alive. Leave it for Restore. |
| Ask pear instead | Prune already resolves the runtime, repository, image and password (`cli.py:14144–14171,14181–14188`). `backup.py:1182–1200` runs restic there over SSH with the password on standard input. Adapt `snapshots_in`. It uses `--no-lock` and can mistake missing JSON for an empty list. |
| Send once | For `move --gone`, `partmove.py:389–397`, `cli.py:10271–10289,12380–12384` send the old machine's backup settings to `kiwi-stack restore --from` on standard input. `modules/backup/backup.sh.j2:953–978` removes the private file in RAM afterwards. Here pass just the repository password to restic. |
| Supply restic | `modules/backup/module.yaml:46–47,96–99` keeps restic 0.20.0 by default. `modules/backup-server/module.yaml:86–87,195–210` only promises rest-server and optional rclone. Add restic to the backup server's helper images (`lib/kiwimodules/modules.py:1556–1565`). A server need not be a backup client. |
| Reach the offsite copy | `modules/backup-server/offsite.sh.j2:79–154,238–253,551–558` uses rclone crypt over WebDAV or SFTP. It can fetch a **whole repository**. `cli.py:10350–10368` brings missing repositories back. `offsite.py:220–223` fetches a network backup from `network/` outside crypt (`modules/backup-server/offsite.sh.j2:367–374`). None opens one picture. |
| Send bytes | `remote.py:538–589` captures the whole answer in `run`. `run_into` streams to a file but has no input and saves all errors. `web.py:5498–5532` streams install media. `web.py:8761–8780` disables nginx buffering but already has the whole network backup in memory. Join these patterns with a new bounded SSH stream. |

## Who can look

Warn before opening. An admin can see other people's files, even deleted ones. Require **secrets** (admin) on every new route.
The old list takes `read`. Back up now takes `jobs`. Restore and prune take `settings` (`may.py:13–28,75–86,170–186,273–282`).
`Control.role_of` caps shared controllers at operator unless Admin here is on. With roles off every controller is an admin (`control.py:4810–4837`).
Hide Open unless `GET /api/me` lists `secrets` (`web.py:11054–11083`). Enforce `may.ROUTES` at the gate (`web.py:2971–2997,3048–3078`).
The handler must still check `posted` for a session plus CSRF token or a controller bearer token (`web.py:3550–3561`). The secret store must be open.

Call `Control.audit` before every open, folder page and download. Return 507 if it cannot append. Never merge repeats like `shown` (`control.py:4842–4875`).
Record time, login or controller, person if known, address, action, machine, source, app and full ID when selected. Link failures to the request ID.
Add wording in `auditwords.py:1–8` for Activity. Keep paths, file names, credentials, contents and raw errors out of logs.

## One description, three ways in

Add Open beside Restore (`ui.py:2108–2147,2189–2209`). Include configured machines even without status reports.
One function in `ui.py` describes rows, folder links, actions and errors in `place`. The control page draws it with `web.py:10220–10232`
and `uihtml.py:55–72,91–100`. Kiwi on the phone and the command line use it too. Group by day in the network's time zone (`ui.py:1314–1319`).
Show each time, server and part, even files without a database. Never merge by minute, mix servers or silently substitute another backup.

POST under `/api/machines/{name}/backups`. Send JSON for JSON replies. A page form sends `csrf` and JSON in `q` for HTML. Both get bytes for Download. `root` counts from zero in `paths`.

| Suffix and request | 200 answer |
|---|---|
| `/open` `{}` or `{"source":"offsite:pear"}` | `{place,backups:[{source,app,time,kind,id,roots:[{root,label}]}],missed:[{source,error}],next}` newest first. Default to the configured backup servers. List offsite choices in `place`. |
| `/ls` `{"source":"pear","app":"cloud","id":"ID","root":0,"path":["alex","files","Photos"]}` | `{place,entries:[{name,type,size,mtime,download}],next}`. Size in bytes or null. Time with offset. `download` is `file`, `zip` or null. `[]` opens the root. |
| `/download` with the same fields and `"as":"zip"`, or append `"sun.jpg"` to the path and use `"as":"file"` | Attachment, `application/zip` or `application/octet-stream`. Sanitised `Content-Disposition` filename and `nosniff`. No ranges. All answers use `Cache-Control: no-store`. |

Return up to 200 rows. Pass `next` back as `cursor` until null. Bind each cursor to the query. Keep failures beside good answers. Only a successful list can say “No backups”.

Proposed commands on a joined controller, using its chosen network (extend `front.py:50–55,89–92`).
```text
kiwi-server data open lime [--source pear|offsite:pear] [--json]
kiwi-server data ls lime cloud pear ID 0 -- alex/files/Photos
kiwi-server data download lime cloud pear ID 0 --output sun.jpg -- alex/files/Photos/sun.jpg
kiwi-server data download lime cloud pear ID 0 --zip --output Photos.zip -- alex/files/Photos
```

Open prints full IDs and roots. ls prints names, types, sizes and times. Both follow pages and take `--json`. Omit the path for the root.
Download writes a new file and reports bytes on stderr. Exit 0 on success, 1 on failure, 2 for bad arguments.
All three use the API. Adapt `controlsync.py:375–418,559–572` for login and streamed POST without resume. `Api.call` at 330–345 reads everything.

## What runs on pear

Check the fleet file on every call. Refuse unknown machine and server pairs, missing passwords or a missing seed. Disable seed creation
(`config.py:1233–1255`). For a removed machine use a network backup from its day. Use strict SSH (`remote.py:148–151,374–387`).
Add `kiwi/backup-open.sh` to the backup server. SSH runs only `sudo kiwi-stack backup-open MODE` without a terminal. Pass through restic's exit status and keep errors on stderr.

| MODE | restic arguments after global options | Standard output |
|---|---|---|
| `snapshots` | `snapshots --json --host H` | Array with full IDs, times, hostname, tags and paths |
| `ls` | `ls --json -- ID P` | One JSON record per line. Skip the snapshot header and the directory itself. Show direct children. |
| `tree` | `ls --json --recursive -- ID P` | Same records down to the last file. Check them before a ZIP. |
| `data` | `dump -- ID P` for a file, `dump --archive tar -- ID:P /` for a folder, one after the other | File bytes or a tar with names relative to the chosen folder, then the line `kiwi-part-end` |

Send H (full machine name), ID and P as three bounded NUL-terminated fields on standard input. Unused fields are empty.
Read just those fields. Pass the remaining input, one password line and EOF, straight to restic. No password in arguments, environment, logs or files.
Use the pinned image and configured runtime with `run --rm -i --pull=never --network none --log-driver none --security-opt label=disable` and `-r /repo --no-cache --retry-lock 15s`.
Check the backing mount. Require H to be one DNS name directly below the Data directory. Reject links and `.` or `..`. Mount the repository read-only at `/repo` with only its real `locks` directory writable.

* For each ls or Download match the full ID (64 lowercase hex digits) in that source's `snapshots`. Require H and exactly two tags, the app and a known part.
  Reject `latest`, short IDs, unknown roots and any caller-supplied repository, URL or mount. Validate H against the configured backup clients.
* Split the command line's relative path on `/` after `--`. Decode JSON once. Reject empty components, `.`, `..`, slashes,
  backslashes, colons, NUL, controls, invalid or lossy UTF-8 and paths over 4096 bytes. No second URL decoding or cleanup.
* Build absolute P from the checked root and those components. Check the root from `/` too. Check each component against the exact child in a parent listing.
  Only descend through directories. Never follow links or read special files. Require the final type requested.
  Pass each argument separately, quoted, after `--`. Only the script joins the checked ID and P for ZIP. Never use `eval` or put P in the SSH command.
* Run `tree` before ZIP. Check each relative member by the same rules. Reject links, absolute names, duplicates and names that collide on extraction.
  Reject the whole folder on any failure. Cap ZIPs at 100,000 entries or 32 MiB of names. Ask for a smaller folder.

Restic's shared locks let backups run beside reads. Prune needs an exclusive lock. If it wins between calls, report busy or a vanished ID.
Wait up to 15 seconds for a read lock. Prune waits up to ten minutes for the offsite copy and retries restic locks for five minutes (`backup.py:1182–1184,1211–1251`).
The backup client's `flock` (`modules/backup/backup.sh.j2:1374–1400`) does not protect pear. Never run `unlock` or fall back to `--no-lock` on a live repository.
If pear is lost, `offsite:pear` uses a new image with restic and rclone on the control node's machine. Install it before a loss.
Use the same modes with `-r rclone:kiwi:lime.home --no-cache --no-lock` only on a quiet copy with no writer.
Pass rclone settings in memory as in step 2b below. Allow network access only to that destination. Verify TLS or the pinned SSH host key. Read in place, never `bring-back`.

## Waiting and stopping

Show “Opening the backup on pear…”, elapsed time and Cancel. Allow 10 seconds to connect, three minutes for a list or the first byte including checks,
then 60 seconds without progress and 20 hours total (`modules/backup/backup.sh.j2:131–145`). Allow four minutes for headers on the phone and command line. The proxy allows five (`modules/control/module.yaml:60`).
Limit downloads to one per source (429 if busy). Bound container memory, including ZIP metadata. Parse JSON one record at a time.
Keep only one page. Stream SSH output through `StreamingResponse` in 64 KiB chunks. Await each write. Set `X-Accel-Buffering: no`.
Drain stderr separately with a fixed limit. No temporary archive or job log. Show bytes received and file size if known. Use the browser's download manager.
Check the first chunk before headers. Hold the last until exit 0 and check file length, including zero. On late failure abort the response.
Never append error text. Show “Download interrupted”. Kiwi and the command line discard partial files. On cancel, timeout or disconnect
stop the container, close pipes and reap SSH. A separate timer on pear stops the container even if SSH disappears.

Before headers return `{error}`. Use 400 for bad input, 401 for login, 403 for denied access (`{"error":"role","needs":"admin"}` for role),
404 for a missing repository, backup or file, 409 for busy, 413 for a folder over the limit and 423 for a closed store.
Report wrong password or damage (502), unreachable or missing image (503), silence (504) and no space for locks (507).
A full disk may still serve reads if locks work. Never prune. Offer Retry or another copy.

## What each backup holds

Lines refer to `modules/APP/module.yaml`. SQL means PostgreSQL files plus a plain dump with roles in the frozen part.
`/source<docker_dir>/kiwi/backup/dumps/APP/pg_dumpall.sql` can be old or absent (`modules/backup/backup.sh.j2:54–90,126–129`). Keep it and `holds/APP` checksums (`modules/backup/backup.sh.j2:592–600`) private.
Match roots and part tags to resolved settings. Refuse unknown or overlapping roots. For protected data show a reason, no names or Download.
Allow navigation to permitted folders. Block parent ZIPs and check every direct call. Personal files may themselves contain secrets.

| App and lines | What is stored | Download in this proposal |
|---|---|---|
| `cloud` 143–156 | Nextcloud data, writable shared folders, `nextcloud_aio_nextcloud` including config and secrets, SQL. No generated previews or extra read-only folders. | Only `files`, `files_versions` and `files_trashbin` under each user (`export.py:49–50,141–147`), plus shared folders |
| `immich` 48–54,90–99 | Photos and videos, SQL. No external libraries, thumbnails or encoded videos. | Originals under `library` and `upload` only |
| `paperless` 42–51,86–94 | Data except logs, media, SQL. No consume or export folder. | Documents under `media/documents` |
| `downloader` 39–50 | Settings, logins, torrents and lists. Optional downloads without incomplete files. JDownloader logs and tmp excluded. | Only `download_dir` with `backup_downloads` |
| `sftp` 46–49 | Its own folder. When it serves Downloads those depend on downloader. | Its own folder |
| `xmpp` 196–200 | Accounts, messages, uploads, private certificate keys and sign-up data (`modules/xmpp/start.sh.j2:16–51`) | Only `hosts/NAME/upload` |
| `accounts` 104–110 and `accounts-public` 113–119 | Each Kanidm database, sign-up requests, invite codes, access to Kanidm and names of deleted accounts | No |
| `ai` 103–105 | Studio accounts and chats in `unsloth_studio`. Nothing for llama.cpp. | No |
| `authenticator` 51–55 | 2FAuth database with login secrets | No |
| `btcpay` 82–89 | Stores, invoices, wallet keys, plugins, NBXplorer and SQL. No blockchain. | No |
| `control` 204–209 | Control node directory including network data and encrypted secret store | No |
| `firefox-sync` 54–60 | Sync database and SQL | No |
| `games` 67–72,106–109 | Saved worlds and settings that may carry passwords. Game downloads left out. | No |
| `git` 83–86 | Forgejo data including bare repositories, SQLite and account data | No |
| `nostr-relay` 68–71 | strfry event database | No |
| `opencloud` 70–73 | Config with secrets and internal file storage | No |
| `paste` 64–65 | PrivateBin volume with encrypted pastes | No |
| `portainer` 61–64 | Portainer volume with settings and credentials | No |
| `reverse-proxy` 96–98 | Public names only. Let's Encrypt certificates, private keys and ACME account | No |
| `tang` 35–37 | Tang keys for the rings | No |
| `tor` 41–42 | Tor's private state under `var` | No |
| `vault` 80–83 | Vaultwarden database, encrypted vaults, attachments and signing keys | No |
| `vpn-server` 98–103 | WireGuard data and private keys. Explicit `no_restore`. | No |

No `backup:` block or Download for `backup`, `backup-server`, `cache`, `control-spare`, `dhcp-relay`, `dns`, `fail2ban`, `gateway`, `hub`, `mesh`, `netboot`, `onion`, `turn`, `vip` or `vpn-client`.

## The last way, with no control node or master

Use a clean Linux live system without a desktop keyring. Have [kiwi-server](../install.md), age (1.3+ for hybrid keys), restic, cryptsetup and rclone for offsite.
Start Bash as root in an empty private output folder. Stop on any error. Keep your own record of each read. There is no Activity here.

**1. Open the network backup in RAM.** This restore only unpacks network data. Use the recovery key from when it was made.
`cli.py:14314–14338,14448–14465` uses `backup.py:562–596,626–680` to check the files, recovery key and signature. Never bypass a failed check.
Use your archive and the fleet file name printed by restore. An old `.tar.enc` needs its backup passphrase.
For a file from offsite `network/`, first run `age -d -i /media/key/recovery.key -o network.tar COPY.age` and use that `network.tar` below (`backup.py:900–917`).
```bash
umask 077
set -o pipefail -o noclobber
w=$(mktemp -d /dev/shm/kiwi.XXXXXXXX)
kiwi-server restore /media/usb/network.tar --into "$w" --recovery-file /media/key/recovery.key
f="$w/fleet.yaml"
test -s "$w/secrets/seed" || exit 1
kiwi-server list "$f"
kiwi-server show "$f" pear
```

**2a. Disk.** Check the device and Data directory first. Here pear used the root of an encrypted XFS disk for `/srv/backups`.
Use pear's LUKS password (`luks.py:112–113,175–182,213–216`, `unlock.py:2040–2050,2098`). For plain XFS mount the partition directly.
```bash
lsblk -f
cryptsetup open --readonly --key-file "$w/secrets/luks/pear.key" /dev/sdb1 kiwi-copy
mount -t xfs -o ro,norecovery,nosuid,nodev,noexec /dev/mapper/kiwi-copy /mnt
repo=/mnt/lime.home
```

With a system disk mounted at `/mnt` the default is `repo=/mnt/home/user/docker/kn-backup-server/data/lime.home` (`roles/common/stack.yaml:3–7`, `cli.py:14166–14171`).

**2b. Offsite instead.** Use pear's settings from `show` (`cli.py:3452–3489`). Use your own user name, address and folder. Wait until no writer remains. Follow `modules/backup-server/offsite.sh.j2:88–126,133–152`.
For `sftp://store.example.org:23/kiwi` start here. Check the SSH host key against pear's setting or the provider before sending the password.
```bash
ssh-keyscan -p 23 -t ed25519 store.example.org >"$w/known_hosts"
ssh-keygen -lf "$w/known_hosts"
export RCLONE_CONFIG=/dev/null RCLONE_CONFIG_DAV_TYPE=sftp RCLONE_CONFIG_DAV_SHELL_TYPE=none
export RCLONE_CONFIG_DAV_HOST=store.example.org RCLONE_CONFIG_DAV_PORT=23 RCLONE_CONFIG_DAV_KNOWN_HOSTS_FILE="$w/known_hosts"
export RCLONE_CONFIG_DAV_USER=me RCLONE_CONFIG_KIWI_REMOTE=dav:kiwi RCLONE_CONFIG_DAV_HOST_KEY_ALGORITHMS=ssh-ed25519
```
For `https://dav.example.org/kiwi` start here. For Nextcloud set vendor `nextcloud`. For a private CA set `export RCLONE_CA_CERT=/path/to/ca.pem`.
```bash
export RCLONE_CONFIG=/dev/null RCLONE_CONFIG_DAV_TYPE=webdav RCLONE_CONFIG_DAV_VENDOR=other
export RCLONE_CONFIG_DAV_URL=https://dav.example.org RCLONE_CONFIG_DAV_USER=me RCLONE_CONFIG_KIWI_REMOTE=dav:kiwi
```
Both use the account password and pear's generated encryption key (`modules/backup-server/module.yaml:117–122,190–194`, `modules/backup-server/offsite.env.j2:2–5`).
```bash
RCLONE_CONFIG_DAV_PASS=$(kiwi-server secrets show "$f" pear backup-server.offsite_password | rclone obscure -)
export RCLONE_CONFIG_DAV_PASS RCLONE_CONFIG_KIWI_TYPE=crypt
k=$(kiwi-server secrets show "$f" pear backup-server.offsite_key)
RCLONE_CONFIG_KIWI_PASSWORD=$(printf %s "$k" | rclone obscure -)
salt=$(printf '%s salt' "$k" | sha256sum | cut -c1-32)
RCLONE_CONFIG_KIWI_PASSWORD2=$(printf %s "$salt" | rclone obscure -)
unset k salt
export RCLONE_CONFIG_KIWI_PASSWORD RCLONE_CONFIG_KIWI_PASSWORD2
export RCLONE_CONFIG_KIWI_FILENAME_ENCRYPTION=standard RCLONE_CONFIG_KIWI_DIRECTORY_NAME_ENCRYPTION=true
rclone lsf --dirs-only kiwi:
repo=rclone:kiwi:lime.home
```

**3. Read the files.** Use lime's resolved password each time (`cli.py:5541–5568`). Paste the full `id` for the right day at the prompt.
Find the data directory in `paths`. Repeat `ls` one level deeper as needed (`modules/backup/backup.sh.j2:160–171,365–368`, `tests/drills/backup-under-load.sh:69–78`).
```bash
read_backup() { kiwi-server secrets show "$f" lime backup.repo_password | restic -r "$repo" --no-lock --no-cache "$@"; }
read_backup snapshots --host lime.home --tag cloud,bulk --json | python3 -m json.tool
read -r -p 'Backup ID? ' id
p=/source/home/user/docker/knnc-data
read_backup ls -- "$id" "$p"
p="$p/alex/files/Photos"
read_backup dump -- "$id" "$p/sun.jpg" >sun.jpg.part && mv -n sun.jpg.part sun.jpg
read_backup dump --archive zip -- "$id:$p" / >Photos.zip.part && mv -n Photos.zip.part Photos.zip
```

**4. Finish.** For the disk run `umount /mnt` and, if opened, `cryptsetup close kiwi-copy`. Run `kiwi-server secrets close "$f"` (`cli.py:5414–5416`). Exit Bash and shut down to clear RAM.

## Build and prove it

| Pull request, in order | Automated test | Drill on real machines |
|---|---|---|
| 1. Share prune's repository lookup | Explicit and generated passwords, pins, two servers, custom paths and domains | Turn off lime. Find its two copies without asking it. |
| 2. Ship the script and image | Check each mode against restic 0.20.0. No password in logs, files or arguments. | On pear alone, disconnect the registry. List during backup and prune. |
| 3. Check IDs, paths and allowed folders | Two runs in a minute, missing part, wrong tags, `..`, leading dash, quotes, Unicode, links and hidden ZIP members | Check a real folder with spaces and a sibling with secrets. |
| 4. Stream SSH output | Slow reader, noisy errors, timeout, failure after bytes and cancel all reap children | Stop SSH mid-file. Check the container and lock disappear. |
| 5. Describe Open in `ui.py`. Add open and ls with permissions and audit | Extend `tests/test_may.py` for cookie, CSRF, bearer, roles, closed store, repeated opens and failed audit | Compare Activity with two admins' requests. Try an operator. |
| 6. Stream downloads over HTTP | Check headers, zero bytes, interrupted ZIP and back pressure | Through nginx take a ZIP larger than the control node's free RAM and disk. Watch both stay steady. Repeat with pear silent and full. |
| 7. Add the commands | Compare JSON to API and discard partial output | Compare the SHA-256 of each file with the original. |
| 8. Draw the view on the control page | Test rows, escaping, navigation and disabled actions | With lime off, get the pictures in a browser. |
| 9. Connect Kiwi | Match the page's actions and errors. Cancel a download. | Get the same ZIP on a phone. |
| 10. Package restic with rclone | Try WebDAV and SFTP, wrong host key and incomplete copy | Compare one offsite file with the original. |
| 11. Offer the offsite copy | Keep sources apart. Test the Linux steps with a signed network backup and a wrong recovery key. | Turn off pear too. Repeat on all three. Power off the control node and master. Try both Linux routes. |

## Questions for the owner

Should Download include database dumps? I'd leave those for the last way only. A dump can hold password hashes and access tokens.
