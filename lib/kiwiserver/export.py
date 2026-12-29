"""A person's data from the parts that keep it, as one encrypted file (GDPR Art. 15 and 20;
docs/design/compliance.md, backlog 40). It mirrors erase.py: each part on its machine is asked by
a script of its own, which writes what the part keeps of the account's name to its output and
nothing to the machine's disk. Here, in memory, the answers become one zip encrypted with AES-256
(WinZip AES, pyzipper):

    kiwi-export-<date>/README.txt
    kiwi-export-<date>/<part>/<file>        accounts/account.json; a part from a second machine: accounts-2/

The zip encrypts what is in its files, not their names, so the names carry nothing of the person
and nothing of the network: the part's name, a number, and file names the code fixes (never an
app's own file names). Whose data it is and which machine each folder came from is said in the
README, which is encrypted. The password is five groups of four
characters that are on the same keys on German and US keyboards, made with `secrets`, given once
to whoever asked for the file and kept nowhere.

The export takes the account (Kanidm) with its groups, the sign-up request and the control
node's audit lines that name them. From Nextcloud it takes the user's details, each calendar and
address book as one file, and their files with older versions and the trash as one tar, streamed
into its encrypted entry (its file names are inside it, so encrypted too). It also asks Immich,
Paperless, Forgejo and ejabberd. The README says what each app supplied and what was left out."""
import contextlib
import json
import os
import re
import secrets
import shlex
import shutil
import time

from . import VERSION, emergencylogin, erase as erasemod, remote, util
from .util import KiwiError

# lowercase letters and digits on the same key on German and US keyboards, none taken for
# another: no y and z (swapped there), no 0/o, no 1/l/i
ALPHABET = "abcdefghjkmnpqrstuvwx23456789"
GROUPS, GROUP = 5, 4
PASSWORD = re.compile(r"^[%s]{%d}(-[%s]{%d}){%d}\Z" % (ALPHABET, GROUP, ALPHABET, GROUP, GROUPS - 1))

ASKED = ("accounts", "signup")          # asked on the machine with the accounts app
AUDIT = "audit"                         # the control node's own log, read where it is
APPS = ("cloud", "immich", "paperless", "git", "xmpp")    # asked on each machine that runs the app
LATER = ("vault",)                      # not taken here, and the README says what instead
BY_HAND = {"vault": "encrypted end to end, so only they can export it (in the app: Tools, Export vault); its admin page "
                    "shows their user and the devices they logged in with"}
# Nextcloud (the AIO's container): the user's id as occ knows it, then their calendars and address books read through Nextcloud's
# own code, then the size of each folder of theirs that the files tar takes
CLOUD = "nextcloud-aio-nextcloud"
CLOUD_UID = re.compile(r"^[A-Za-z0-9_.@-]{1,64}\Z")
CLOUD_DIRS = ("files", "files_versions", "files_trashbin")
CLOUD_DAV = r"""require "/var/www/html/lib/base.php";
$uid = getenv("KIWI_UID"); $p = "principals/users/" . $uid; $out = ["calendars" => [], "addressbooks" => []];
$cal = \OC::$server->get(\OCA\DAV\CalDAV\CalDavBackend::class);
foreach ($cal->getCalendarsForUser($p) as $c) {
    $o = [];
    foreach ($cal->getCalendarObjects($c["id"]) as $x) { $d = $cal->getCalendarObject($c["id"], $x["uri"]); if ($d) $o[] = $d["calendardata"]; }
    $out["calendars"][] = ["name" => (string)($c["{DAV:}displayname"] ?? $c["uri"]), "objects" => $o];
}
$cards = \OC::$server->get(\OCA\DAV\CardDAV\CardDavBackend::class);
foreach ($cards->getAddressBooksForUser($p) as $b) {
    $o = [];
    foreach ($cards->getCards($b["id"]) as $x) $o[] = $x["carddata"];
    $out["addressbooks"][] = ["name" => (string)($b["{DAV:}displayname"] ?? $b["uri"]), "cards" => $o];
}
echo "KIWI-DAV ", json_encode($out, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
"""


WHAT = {"xmpp": "for each of their XMPP addresses (account-1, ...): the address (account.json), their contacts (roster.json), "
                 "their vCard (vcard.json), their rooms (rooms.json), when they were last seen and how many messages wait for "
                 "them (status.json). Their chat history is not in it: ejabberd has no way to hand out one person's",
        "git": "their details (user.json) and their repositories with their wikis, and those of the organisations they own "
                "alone, as Forgejo keeps them (repositories.tar). Their issues and comments in other people's repositories are "
                "not in it: Forgejo keeps them in its database",
        "paperless": "their details (user.json), each document's record with its tags, notes, custom fields and text "
                      "(documents.jsonl), and the documents as they came and as archived (documents.tar)",
        "immich": "their details (user.json), each photo's and video's record with its EXIF data (assets.jsonl), their "
                   "albums, people, faces, tags, shared links and partners (*.json), and the originals with their sidecar files "
                   "(photos.tar)",
        "cloud": "their details (user.json), each calendar (calendar-1.ics, ...) and address book (contacts-1.vcf, ...), "
                  "and their files with older versions and the trash (files.tar)",
        "accounts": "their account (account.json) and its groups (groups.json)",
        "signup": "their request for an account, with the words they gave (requests.json)",
        "audit": "each line that names them (audit.jsonl)"}


def password():
    """A new password for one file: five groups of four characters (like 7kq2-...)."""
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(GROUP)) for _ in range(GROUPS))


def label(part):
    return "Audit log of the control node" if part == AUDIT else erasemod.label(part)


def pyzipper_module():
    """pyzipper, which writes the AES-256 zip; a KiwiError where it is missing, before any machine is asked."""
    try:
        import pyzipper
    except ImportError:
        if os.environ.get("KIWI_CONTROL_HOST"):
            raise KiwiError("this kiwi-server lacks pyzipper: update the control node's image")
        raise KiwiError("this kiwi-server lacks pyzipper, which makes the encrypted file: install it here "
                        "(the Python package pyzipper), or make the file on the control node")
    return pyzipper


# ---- each part: the script that asks it, the files its answer makes --------------------------------
def export_script(part, m, name):
    """The script that writes what `part` keeps of `name` to its output."""
    if part == "accounts":
        # the accounts as the accounts app lists them, asked as where() asks; their entry is picked here, in memory
        return erasemod.find_script("accounts", m, name)
    if part == "signup":
        # a sign-up page that is stopped keeps its requests: said, not taken for "none"
        return erasemod._head(m, name) + (
            'c="%s"\n'
            'if up "$c"; then $rt exec -e KIWI_NAME="$name" "$c" python3 -c %s show || exit 1\n'
            'elif $rt container inspect "$c" >/dev/null 2>&1; then echo KIWI-DOWN\n'
            'else echo KIWI-NONE; fi\n' % (erasemod.SIGNUP_OF[part], shlex.quote(erasemod.SIGNUP_PY)))
    if part == "cloud":
        # occ's own words for a name it does not know; any other failure is a failure (erase.find_script's)
        return erasemod.find_script("cloud", m, name)
    raise KiwiError("%s is not exported here" % part)


def cloud_script(m, uid):
    """Their calendars and address books (KIWI-DAV), and the size of each folder of theirs (KIWI-DIR)."""
    if not CLOUD_UID.match(uid or ""):
        raise KiwiError("not a Nextcloud user: %r" % uid)
    return erasemod._head(m, "-") + (
        'c=%s\nuid=%s\n'
        'up "$c" || { echo KIWI-DOWN; exit 0; }\n'
        '$rt exec --user 33 -e KIWI_UID="$uid" "$c" php -r %s || exit 1\n'
        'd=$($rt exec --user 33 "$c" php /var/www/html/occ config:system:get datadirectory) || exit 1\n'
        '$rt exec --user 33 "$c" sh -c \'cd "$1/$2" 2>/dev/null || exit 0; for x in %s; do '
        '[ -d "$x" ] && echo "KIWI-DIR $x $(du -sk "$x" | cut -f1)"; done\' sh "$d" "$uid"\n'
        'echo KIWI-END\n' % (shlex.quote(CLOUD), shlex.quote(uid), shlex.quote(CLOUD_DAV), " ".join(CLOUD_DIRS)))


def cloud_files_script(m, uid, dirs):
    """Their folders as one tar on stdout, from inside the container (its own user, as Nextcloud keeps them)."""
    if not CLOUD_UID.match(uid or "") or not dirs or any(d not in CLOUD_DIRS for d in dirs):
        raise KiwiError("not a Nextcloud user's folders: %r %r" % (uid, dirs))
    return erasemod._head(m, "-") + (
        'c=%s\nd=$($rt exec --user 33 "$c" php /var/www/html/occ config:system:get datadirectory) || exit 1\n'
        '$rt exec --user 33 "$c" tar -C "$d/"%s -cf - %s\n' % (shlex.quote(CLOUD), shlex.quote(uid), " ".join(dirs)))


def ics(name, objects):
    """One calendar as one .ics: every event, task and note of it, each time zone once (Nextcloud keeps each object as a
    calendar of its own)."""
    zones, items = {}, []
    for text in objects or []:
        lines = str(text).replace("\r\n", "\n").replace("\r", "\n").split("\n")
        depth, cur, kind = 0, [], ""
        for ln in lines:
            if not ln:
                continue
            up = ln.upper()
            if up.startswith("BEGIN:"):
                depth += 1
                if depth == 2:
                    cur, kind = [], up[6:].strip()
            if depth >= 2:
                cur.append(ln)
            if up.startswith("END:"):
                if depth == 2:
                    if kind == "VTIMEZONE":
                        tzid = next((x.split(":", 1)[1] for x in cur if x.upper().startswith("TZID")), "")
                        zones.setdefault(tzid, cur)
                    else:
                        items.append(cur)
                depth -= 1
    title = re.sub(r"[\r\n]+", " ", str(name or "")).replace("\\", "\\\\").replace(",", "\\,").replace(";", "\\;")
    out = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Kiwi Network//kiwi-server %s//EN" % VERSION, "X-WR-CALNAME:" + title]
    for block in list(zones.values()) + items:
        out += block
    return ("\r\n".join(out + ["END:VCALENDAR"]) + "\r\n").encode()


def vcf(cards):
    """One address book as one .vcf: its cards one after the other, as vCard files hold several."""
    return "".join(str(c).replace("\r\n", "\n").strip("\n").replace("\n", "\r\n") + "\r\n" for c in cards or []).encode()


def cloud_part(m, name, run, reach, ssh, room):
    """What Nextcloud keeps of the person: {found, files, what}; its files as one tar written later, straight into the zip
    (a file that is a function: write() calls it with the entry to write into). `room`: bytes free where the file goes."""
    tgt = reach(m["host"], ssh)
    first = run(tgt, export_script("cloud", m, name), timeout=240).decode(errors="replace")
    user, left = erasemod.theirs("cloud", first, name, m)
    if user is None:
        return {"found": False, "files": [], "what": "", "left": left}
    info, uid = user["info"], user["ref"]
    out = run(tgt, cloud_script(m, uid), timeout=600).decode(errors="replace")
    lines = out.splitlines()
    if "KIWI-DOWN" in lines:
        raise KiwiError("Nextcloud does not run there")
    dav = next((x[len("KIWI-DAV "):] for x in lines if x.startswith("KIWI-DAV ")), None)
    if dav is None or "KIWI-END" not in lines:
        raise KiwiError("Nextcloud did not say what it keeps")
    try:
        dav = json.loads(dav)
    except ValueError:
        raise KiwiError("Nextcloud's answer could not be read")
    sizes = {}
    for x in lines:
        parts = x.split()
        if len(parts) == 3 and parts[0] == "KIWI-DIR" and parts[1] in CLOUD_DIRS and parts[2].isdigit():
            sizes[parts[1]] = int(parts[2]) * 1024        # (du -sk: BusyBox's du has no -b)
    files = [("user.json", _json(info))]
    cals = [c for c in dav.get("calendars") or [] if c.get("objects")]
    books = [b for b in dav.get("addressbooks") or [] if b.get("cards")]
    files += [("calendar-%d.ics" % (i + 1), ics(c.get("name"), c["objects"])) for i, c in enumerate(cals)]
    files += [("contacts-%d.vcf" % (i + 1), vcf(b["cards"])) for i, b in enumerate(books)]
    total = sum(sizes.values())
    if total and room is not None and total + (64 << 20) > room:
        raise KiwiError("not enough room for their files where the export goes: %s needed, %s free"
                        % (erasemod._size(total), erasemod._size(room)))
    if total:
        dirs = [d for d in CLOUD_DIRS if d in sizes]
        script = cloud_files_script(m, uid, dirs)
        files.append(("files.tar", lambda fh: remote.run_into(tgt, script, fh)))
    what = [erasemod._plural(len(cals), "calendar"), erasemod._plural(len(books), "address book")]
    return {"found": True, "files": files, "what": "their details, %s, %s%s" % (
        what[0], what[1], ", their files (%s)" % erasemod._size(total) if total else ", no files")}


# Immich (v3): what the database keeps of the user, each as JSON read with to_jsonb (a column added later comes along), never
# their password's hash or PIN; the originals and sidecars, by the paths the database names, packed in the server's container
IMMICH_UID = re.compile(r"^[0-9a-f-]{36}\Z")
IMMICH_SMALL = (
    ("user.json", "select (to_jsonb(u) - 'password' - 'pinCode')::text from \"user\" u where u.id = :'uid'"),
    ("albums.json", "select coalesce(json_agg(to_jsonb(al) || jsonb_build_object('role', au.role, 'assets', (select "
                    "coalesce(json_agg(aa.\"assetId\"), '[]') from album_asset aa join asset a on a.id = aa.\"assetId\" "
                    "where aa.\"albumId\" = al.id and a.\"ownerId\" = :'uid'))), '[]')::text "
                    "from album al join album_user au on au.\"albumId\" = al.id where au.\"userId\" = :'uid'"),
    ("people.json", "select coalesce(json_agg(to_jsonb(p) - 'thumbnailPath'), '[]')::text from person p where p.\"ownerId\" = :'uid'"),
    ("faces.json", "select coalesce(json_agg(to_jsonb(f)), '[]')::text from asset_face f where f.\"ownerId\" = :'uid'"),
    ("tags.json", "select coalesce(json_agg(to_jsonb(t) || jsonb_build_object('assets', (select coalesce(json_agg(ta.\"assetId\"), "
                  "'[]') from tag_asset ta where ta.\"tagId\" = t.id))), '[]')::text from tag t where t.\"userId\" = :'uid'"),
    ("shared-links.json", "select coalesce(json_agg(to_jsonb(l) - 'key' - 'password'), '[]')::text from shared_link l "
                          "where l.\"userId\" = :'uid'"),
    ("partners.json", "select coalesce(json_agg(to_jsonb(x)), '[]')::text from partner x where x.\"sharedById\" = :'uid' "
                      "or x.\"sharedWithId\" = :'uid'"),
)
IMMICH_SIZE = ("select coalesce(sum(e.\"fileSizeInByte\"), 0) from asset a join asset_exif e on e.\"assetId\" = a.id "
               "where a.\"ownerId\" = :'uid'")
IMMICH_ASSETS = ("select (to_jsonb(a) - 'thumbhash' || jsonb_build_object('exif', to_jsonb(e) - 'assetId'))::text from asset a "
                 "left join asset_exif e on e.\"assetId\" = a.id where a.\"ownerId\" = :'uid' order by a.\"fileCreatedAt\", a.id")
# One path a line, \\ and \n in it for a backslash and a line break; TAR_LIST gives tar each with a zero byte behind it. A break as
# it is would begin the name of another file, whoever's it is (the review of 28 Dec 2026)
TAR_LIST = 'printf \'%s\\n\' "$paths" | while IFS= read -r f; do [ -z "$f" ] || printf \'%b\\000\' "$f"; done'
IMMICH_PATHS = ("select replace(replace(p, E'\\\\', E'\\\\\\\\'), E'\\n', E'\\\\n') from (select a.\"originalPath\" as p from asset a "
                "where a.\"ownerId\" = :'uid' union all select f.path from asset_file f join asset a on a.id = f.\"assetId\" "
                "where a.\"ownerId\" = :'uid' and f.type = 'sidecar') x")


IMMICH_STOP = 'echo "Immich does not run there" >&2; exit 1'    # a stream's answer to a database that does not run


def _immich_psql(m, uid, sql, down="echo KIWI-DOWN; exit 0"):
    """A script that asks Immich's database `sql` with the user's id as :'uid', each row on a line of its own. `down`: what it
    does when the database does not run (a stream fails instead, IMMICH_STOP: nothing of it may land in the file)."""
    if not IMMICH_UID.match(uid or ""):
        raise KiwiError("not an Immich user: %r" % uid)
    return erasemod._head(m, "-") + (
        'up "$p-immich-db" || { %s; }\n'
        '$rt exec -i "$p-immich-db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt -v uid=%s <<\'SQL\'\n%s;\nSQL\n'
        % (down, shlex.quote(uid), sql))


def immich_files_script(m, uid):
    """Their originals and sidecars as one tar on stdout: the paths from the database, packed in the server's container
    (where /data is). One that is not there (an external library's) is skipped, not the end of it. The list first, its end
    checked: dash has no pipefail, and a database that failed half-way made a tar of nothing."""
    if not IMMICH_UID.match(uid or ""):
        raise KiwiError("not an Immich user: %r" % uid)
    return erasemod._head(m, "-") + (
        'up "$p-immich-db" && up "$p-immich" || { %s; }\n'
        'paths=$($rt exec -i "$p-immich-db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt -v uid=%s <<\'SQL\'\n%s;\nSQL\n'
        ') || exit 1\n'
        '%s | $rt exec -i "$p-immich" tar -cf - --ignore-failed-read --null -T -\n'
        % (IMMICH_STOP, shlex.quote(uid), IMMICH_PATHS, TAR_LIST))


def immich_part(m, name, run, reach, ssh, room):
    """What Immich keeps of the person: {found, files, what}; their records and their photos written later, straight into the
    zip (see cloud_part). Whose it is goes by the rule in erase.py (`theirs`)."""
    tgt = reach(m["host"], ssh)
    first = run(tgt, erasemod.find_script("immich", m, name), timeout=240).decode(errors="replace")
    user, left = erasemod.theirs("immich", first, name, m)
    if user is None:
        return {"found": False, "files": [], "what": "", "left": left}
    uid = user["ref"]
    files = []
    for fname, sql in IMMICH_SMALL:
        out = run(tgt, _immich_psql(m, uid, sql), timeout=600).decode(errors="replace").strip()
        if out == "KIWI-DOWN":
            raise KiwiError("Immich's database does not run there")
        try:
            files.append((fname, _json(json.loads(out or "null"))))
        except ValueError:
            raise KiwiError("Immich's answer about %s could not be read" % fname[:-5])
    size = run(tgt, _immich_psql(m, uid, IMMICH_SIZE), timeout=240).decode(errors="replace").strip()
    size = int(size) if size.isdigit() else 0
    n = int(user.get("assets") or 0)
    if n and room is not None and size + (64 << 20) > room:
        raise KiwiError("not enough room for their photos where the export goes: %s needed, %s free"
                        % (erasemod._size(size), erasemod._size(room)))
    assets, photos = _immich_psql(m, uid, IMMICH_ASSETS, down=IMMICH_STOP), immich_files_script(m, uid)
    files.append(("assets.jsonl", lambda fh: remote.run_into(tgt, assets, fh)))
    if n:
        files.append(("photos.tar", lambda fh: remote.run_into(tgt, photos, fh)))
    albums = len(json.loads(dict(files)["albums.json"]))
    return {"found": True, "files": files, "what": "their details, %s and video%s (%s), %s" % (
        erasemod._plural(n, "photo"), "" if n == 1 else "s", erasemod._size(size), erasemod._plural(albums, "album"))}


# Paperless: Django set up directly (manage.py shell prints a line of its own, which would land in a streamed file); the user
# by the id erase found; their documents with what Paperless keeps about each, never a password
PAPERLESS_SETUP = ("import json, os, sys\nsys.path.insert(0, '/usr/src/paperless/src')\n"
                   "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'paperless.settings')\nimport django\ndjango.setup()\n"
                   "from django.contrib.auth.models import User\nfrom documents.models import Document\n"
                   "u = User.objects.get(id=int(os.environ['KIWI_UID']))\n"
                   "docs = getattr(Document, 'global_objects', Document.objects).filter(owner=u).order_by('id')\n")
PAPERLESS_USER = PAPERLESS_SETUP + (
    "total = 0\nfor d in docs:\n    for p in (d.source_path, d.archive_path if d.has_archive_version else None):\n"
    "        try:\n            total += os.path.getsize(p) if p else 0\n        except OSError:\n            pass\n"
    "print('KIWI-USER ' + json.dumps({'username': u.username, 'email': u.email, 'first_name': u.first_name, 'last_name': u.last_name,"
    " 'date_joined': str(u.date_joined), 'last_login': str(u.last_login) if u.last_login else None,"
    " 'groups': sorted(g.name for g in u.groups.all())}))\nprint('KIWI-SIZE %d %d' % (docs.count(), total))\n")
PAPERLESS_DOCS = PAPERLESS_SETUP + (
    "def s(x):\n    return str(x) if x is not None else None\n"
    "for d in docs.select_related('correspondent', 'document_type', 'storage_path').prefetch_related('tags'):\n"
    "    notes = [{'note': n.note, 'created': s(n.created)} for n in d.notes.all()] if hasattr(d, 'notes') else []\n"
    "    fields = [{'field': c.field.name, 'value': s(c.value)} for c in d.custom_fields.all()] if hasattr(d, 'custom_fields') else []\n"
    "    print(json.dumps({'id': d.id, 'title': d.title, 'created': s(d.created), 'added': s(d.added), 'modified': s(d.modified),"
    " 'correspondent': d.correspondent.name if d.correspondent else None, 'document_type': d.document_type.name if d.document_type"
    " else None, 'tags': sorted(t.name for t in d.tags.all()), 'archive_serial_number': d.archive_serial_number,"
    " 'original_filename': d.original_filename, 'mime_type': d.mime_type, 'notes': notes, 'custom_fields': fields,"
    " 'deleted_at': s(getattr(d, 'deleted_at', None)), 'files': [os.path.relpath(p, '/usr/src/paperless') for p in"
    " (d.source_path, d.archive_path if d.has_archive_version else None) if p], 'content': d.content}, ensure_ascii=False))\n")
PAPERLESS_PATHS = PAPERLESS_SETUP + (
    "line = lambda p: print(str(p).replace(chr(92), chr(92) * 2).replace(chr(10), chr(92) + 'n'))\n"      # (as IMMICH_PATHS)
    "for d in docs:\n    line(d.source_path)\n    if d.has_archive_version:\n        line(d.archive_path)\n")
PAPERLESS_STOP = 'echo "Paperless does not run there" >&2; exit 1'


def _paperless(m, uid, code, down="echo KIWI-DOWN; exit 0"):
    """A script that runs `code` in Paperless's container with the user's id as KIWI_UID."""
    if not re.match(r"^[0-9]{1,12}\Z", str(uid)):
        raise KiwiError("not a Paperless user: %r" % uid)
    return erasemod._head(m, "-") + (
        'up "$p-paperless" || { %s; }\n'
        '$rt exec -e KIWI_UID=%s --user paperless -w /usr/src/paperless/src "$p-paperless" python3 -c %s\n'
        % (down, shlex.quote(str(uid)), shlex.quote(code)))


def paperless_files_script(m, uid):
    """Their documents as they came and as archived, one tar on stdout (the list first, its end checked)."""
    if not re.match(r"^[0-9]{1,12}\Z", str(uid)):
        raise KiwiError("not a Paperless user: %r" % uid)
    return erasemod._head(m, "-") + (
        'up "$p-paperless" || { %s; }\n'
        'paths=$($rt exec -e KIWI_UID=%s --user paperless -w /usr/src/paperless/src "$p-paperless" python3 -c %s) || exit 1\n'
        '%s | $rt exec -i --user paperless "$p-paperless" tar -cf - --ignore-failed-read --null -T -\n'
        % (PAPERLESS_STOP, shlex.quote(str(uid)), shlex.quote(PAPERLESS_PATHS), TAR_LIST))


def paperless_part(m, name, run, reach, ssh, room):
    """What Paperless keeps of the person: {found, files, what} (see cloud_part). Whose it is goes by the rule in erase.py (`theirs`)."""
    tgt = reach(m["host"], ssh)
    first = run(tgt, erasemod.find_script("paperless", m, name), timeout=240).decode(errors="replace")
    user, left = erasemod.theirs("paperless", first, name, m)
    if user is None:
        return {"found": False, "files": [], "what": "", "left": left}
    uid = int(user["ref"])
    out = run(tgt, _paperless(m, uid, PAPERLESS_USER), timeout=600).decode(errors="replace")
    lines = out.splitlines()
    if "KIWI-DOWN" in lines:
        raise KiwiError("Paperless does not run there")
    user = next((x[len("KIWI-USER "):] for x in lines if x.startswith("KIWI-USER ")), None)
    size = next((x.split()[1:] for x in lines if x.startswith("KIWI-SIZE ")), None)
    if user is None or not size or len(size) != 2 or not all(v.isdigit() for v in size):
        raise KiwiError("Paperless did not say what it keeps")
    n, total = int(size[0]), int(size[1])
    if n and room is not None and total + (64 << 20) > room:
        raise KiwiError("not enough room for their documents where the export goes: %s needed, %s free"
                        % (erasemod._size(total), erasemod._size(room)))
    docs, tar = _paperless(m, uid, PAPERLESS_DOCS, down=PAPERLESS_STOP), paperless_files_script(m, uid)
    files = [("user.json", _json(json.loads(user)))]
    if n:
        files += [("documents.jsonl", lambda fh: remote.run_into(tgt, docs, fh)),
                  ("documents.tar", lambda fh: remote.run_into(tgt, tar, fh))]
    return {"found": True, "files": files, "what": "their details, %s (%s)" % (erasemod._plural(n, "document"), erasemod._size(total))}


# Forgejo: the user erase finds; their repositories (and their organisations' that they own alone) as Forgejo keeps them, bare,
# from its repository root, never another owner's folder
FORGEJO_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,40}\Z")
# (into Forgejo's repository root, from its app.ini where the image says it is; then each owner's folder, its name as Forgejo keeps it: lower case)
FORGEJO_ROOT = ('root=$(sed -n "/^\\[repository\\]/,/^\\[/s/^ROOT *= *//p" "${GITEA_APP_INI:-/etc/gitea/app.ini}" '
                '2>/dev/null | head -1); '
                'cd "${root:-/var/lib/gitea/git/repositories}" || exit 1; '
                'set -- $(for o in "$@"; do o=$(printf "%s" "$o" | tr "[:upper:]" "[:lower:]"); [ -d "$o" ] && echo "$o"; done); ')


def _forgejo_owners(user, orgs):
    owners = [user] + list(orgs)
    if not all(FORGEJO_NAME.match(x or "") for x in owners):
        raise KiwiError("not a Forgejo user: %r" % owners)
    return owners


def forgejo_size_script(m, user, orgs):
    """The size of the folder of each owner (them, their organisations) in kilobytes: KIWI-DIR OWNER KB, then KIWI-END."""
    owners = _forgejo_owners(user, orgs)
    return erasemod._head(m, "-") + (
        'up "$p-git" || { echo KIWI-DOWN; exit 0; }\n'
        '$rt exec "$p-git" sh -c %s kiwi %s || exit 1\necho KIWI-END\n'
        % (shlex.quote(FORGEJO_ROOT + 'for d in "$@"; do echo "KIWI-DIR $d $(du -sk "$d" | cut -f1)"; done'),
           " ".join(shlex.quote(o) for o in owners)))


def forgejo_files_script(m, user, orgs):
    """Their owners' folders of bare repositories as one tar on stdout, and nothing else on it."""
    owners = _forgejo_owners(user, orgs)
    return erasemod._head(m, "-") + (
        'up "$p-git" || { echo "Forgejo does not run there" >&2; exit 1; }\n'
        '$rt exec "$p-git" sh -c %s kiwi %s\n'
        % (shlex.quote(FORGEJO_ROOT + '[ $# -gt 0 ] || exit 0; tar -cf - "$@"'), " ".join(shlex.quote(o) for o in owners)))


def forgejo_part(m, name, run, reach, ssh, room):
    """What Forgejo keeps of the person: {found, files, what} (see cloud_part). Whose it is goes by the rule in erase.py (`theirs`)."""
    tgt = reach(m["host"], ssh)
    out = run(tgt, erasemod.find_script("git", m, name), timeout=240).decode(errors="replace")
    found, left = erasemod.theirs("git", out, name, m)
    if found is None:
        return {"found": False, "files": [], "what": "", "left": left}
    user, mail, orgs = found["ref"]["login"], found["email"], found["orgs"]
    said = run(tgt, forgejo_size_script(m, user, orgs), timeout=600).decode(errors="replace").splitlines()
    if "KIWI-DOWN" in said or "KIWI-END" not in said:
        raise KiwiError("Forgejo did not say what it keeps")
    sizes = {}
    for x in said:
        parts = x.split()
        if len(parts) == 3 and parts[0] == "KIWI-DIR" and parts[2].isdigit():
            sizes[parts[1]] = int(parts[2]) * 1024
    total = sum(sizes.values())
    if total and room is not None and total + (64 << 20) > room:
        raise KiwiError("not enough room for their repositories where the export goes: %s needed, %s free"
                        % (erasemod._size(total), erasemod._size(room)))
    files = [("user.json", _json({"username": user, "email": mail, "organisations_owned_alone": orgs}))]
    if total:
        script = forgejo_files_script(m, user, orgs)
        files.append(("repositories.tar", lambda fh: remote.run_into(tgt, script, fh)))
    return {"found": True, "files": files, "what": "their details and their repositories (%s)%s" % (
        erasemod._size(total), ", with those of %s" % ", ".join(orgs) if orgs else "")}


# XMPP (ejabberd): each service that knows them (erase finds them: the one in the VPN, the public one); its commands run as
# ejabberd with the account and the host as arguments. A vCard field without a value answers with an error's words: none
XMPP_INNER = r"""u=$0; vh=$1
echo KIWI-ROSTER; ejabberdctl get_roster "$u" "$vh" || exit 1; echo KIWI-END-ROSTER
for f in FN NICKNAME BDAY URL DESC TITLE ROLE; do printf 'KIWI-VCARD %s\t%s\n' "$f" "$(ejabberdctl get_vcard "$u" "$vh" "$f" 2>/dev/null | tr '\n' ' ')"; done
for f in "N FAMILY" "N GIVEN" "EMAIL USERID" "TEL NUMBER" "ORG ORGNAME" "ADR LOCALITY" "ADR CTRY"; do
    printf 'KIWI-VCARD %s\t%s\n' "$f" "$(ejabberdctl get_vcard2_multi "$u" "$vh" $f 2>/dev/null | tr '\n' ' ')"; done
echo KIWI-ROOMS; ejabberdctl get_user_rooms "$u" "$vh" 2>/dev/null; echo KIWI-END-ROOMS
printf 'KIWI-LAST %s\n' "$(ejabberdctl get_last "$u" "$vh" 2>/dev/null | head -1)"
printf 'KIWI-OFFLINE %s\n' "$(ejabberdctl get_offline_count "$u" "$vh" 2>/dev/null | head -1)"
echo KIWI-END
"""
XMPP_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}\Z")


def _xmpp_rows(lines, begin, end):
    got, on = [], False
    for x in lines:
        if x == begin:
            on = True
        elif x == end:
            on = False
        elif on and x.strip():
            got.append(x)
    return got


def xmpp_part(m, name, run, reach, ssh, chosen):
    """What the XMPP services keep of the person: {found, files, what}; all of it small, in memory. An address has no id of the
    account and may be somebody else's: taken only when somebody chose it (`chosen`: --only names the app)."""
    tgt = reach(m["host"], ssh)
    lines = run(tgt, erasemod.find_script("xmpp", m, name), timeout=240).decode(errors="replace").splitlines()
    if "KIWI-END" not in lines:
        raise KiwiError("XMPP did not answer")
    stopped = [x.split()[1] for x in lines if x.startswith("KIWI-STOPPED ") and len(x.split()) == 2]
    if stopped:
        raise KiwiError("%s %s stopped: whether it knows them is not known" % (", ".join(stopped), "is" if len(stopped) == 1 else "are"))
    found = [x.split()[1:] for x in lines if x.startswith("KIWI-AT ") and len(x.split()) == 3]
    if not found:
        return {"found": False, "files": [], "what": ""}
    if not chosen:
        return {"found": False, "files": [], "what": "", "left": "not taken: an XMPP address with this name, which may be somebody else's"}
    files, contacts = [], 0
    for n, (c, vh) in enumerate(found, 1):
        if c not in ("%s-xmpp" % m["prefix"], "%s-xmpp-public" % m["prefix"]) or not XMPP_HOST.match(vh):
            raise KiwiError("not an XMPP service of this network: %r %r" % (c, vh))
        script = erasemod._head(m, name) + ('$rt exec %s su ejabberd -s /bin/sh -c %s "$name" %s\n'
                                            % (shlex.quote(c), shlex.quote(XMPP_INNER), shlex.quote(vh)))
        out = run(tgt, script, timeout=240).decode(errors="replace").splitlines()
        if "KIWI-END" not in out:
            raise KiwiError("%s did not say what it keeps" % c)
        roster = []
        for x in _xmpp_rows(out, "KIWI-ROSTER", "KIWI-END-ROSTER"):
            f = (x.split("\t") + [""] * 5)[:5]
            roster.append({"address": f[0], "name": f[1], "subscription": f[2], "ask": f[3] if f[3] != "undefined" else "",
                           "groups": [g for g in f[4].split(";") if g]})
        vcard = {}
        for x in out:
            if x.startswith("KIWI-VCARD ") and "\t" in x:
                field, value = x[len("KIWI-VCARD "):].split("\t", 1)
                value = value.strip()
                if value and not value.startswith("error_") and "exception" not in value:
                    vcard[field] = value
        last = next((x[len("KIWI-LAST "):] for x in out if x.startswith("KIWI-LAST ")), "").split("\t")
        waiting = next((x[len("KIWI-OFFLINE "):].strip() for x in out if x.startswith("KIWI-OFFLINE ")), "")
        where = "account-%d/" % n
        files += [(where + "account.json", _json({"address": "%s@%s" % (name, vh),
                                                   "service": "public" if c.endswith("-public") else "in the VPN"})),
                  (where + "roster.json", _json(roster)), (where + "vcard.json", _json(vcard)),
                  (where + "rooms.json", _json(_xmpp_rows(out, "KIWI-ROOMS", "KIWI-END-ROOMS"))),
                  (where + "status.json", _json({"last_seen": last[0] if last else "", "last_status": last[1] if len(last) > 1 else "",
                                                 "waiting_messages": int(waiting) if waiting.isdigit() else None}))]
        contacts += len(roster)
    return {"found": True, "files": files, "what": "%d address%s, %s" % (len(found), "" if len(found) == 1 else "es",
                                                                    erasemod._plural(contacts, "contact"))}


def _json(data):
    return (json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def _attrs(entry):
    """An entry of the accounts' list as its attributes ({name: [..], memberof: [..]}), with or without Kanidm's "attrs"."""
    if isinstance(entry, dict) and isinstance(entry.get("attrs"), dict):
        return entry["attrs"]
    return entry if isinstance(entry, dict) else {}


def _values(v):
    return [v] if isinstance(v, str) else [str(x) for x in v or []]


def read_part(part, out, name, m):
    """What a part's answer to export_script holds: {found, files: [(file, bytes)], what}. `m`: the machine with the ids."""
    lines = out.splitlines()
    if "KIWI-DOWN" in lines:
        raise KiwiError("%s does not run there" % label(part))
    if part == "accounts":
        line = next((x[len("KIWI-LIST "):] for x in lines if x.startswith("KIWI-LIST ")), None)
        if line is None or "KIWI-END" not in lines:
            raise KiwiError("the accounts app did not answer")
        try:
            people = json.loads(line or "[]")
        except ValueError:
            raise KiwiError("the accounts' answer could not be read")
        if not people:
            raise KiwiError("the accounts listed nobody, so whether the account is there is not known")
        entry = next((a for a in map(_attrs, people) if erasemod.meant(m) in _values(a.get("uuid"))), None)
        if entry is None:
            return {"found": False, "files": [], "what": ""}
        groups = sorted(set(_values(entry.get("memberof"))))
        return {"found": True, "files": [("account.json", _json(entry)), ("groups.json", _json(groups))],
                "what": "their account, %s" % erasemod._plural(len(groups), "group")}
    if part == "signup":
        if "KIWI-NONE" in lines:
            return {"found": False, "files": [], "what": ""}
        line = next((x[len("KIWI-REQUESTS "):] for x in lines if x.startswith("KIWI-REQUESTS ")), None)
        if line is None:
            raise KiwiError("the sign-up page did not answer")
        try:
            asked = json.loads(line)
        except ValueError:
            raise KiwiError("the sign-up page's answer could not be read")
        if not asked or len(m["ids"]) != 1:     # (a request has no id: of a name that several accounts had, or none, it is nobody's)
            return {"found": False, "files": [], "what": "", "left": "not taken: %s" % erasemod.WHY["shared"] if asked else ""}
        return {"found": True, "files": [("requests.json", _json(asked))], "what": erasemod._plural(len(asked), "request")}
    raise KiwiError("%s is not exported here" % part)


def _names(entry, name):
    """Does an audit line name the account: theirs (account:<name> logged in, started a job), or one about them (an
    account made, a group, an erase, an export)?"""
    if str(entry.get("user") or "") in ("account:" + name, emergencylogin.user(name)):
        return True
    return name in re.split(r"[\s,:@/]+", str(entry.get("name") or ""))


def audit_lines(path, name, since=""):
    """The audit log's lines that name the account, without the chain's fields (prev, mac: they are about the log). A line has
    no id: only those after `since` (the last day an earlier account had the name), and from the account's making on, when
    the log has it."""
    try:
        fh = open(path, errors="replace")
    except FileNotFoundError:
        return []
    out = []
    with fh:
        for x in fh:
            try:
                e = json.loads(x)
            except ValueError:
                continue                # a line cut off by a power cut
            if isinstance(e, dict) and _names(e, name) and str(e.get("time") or "")[:10] > since:
                if e.get("what") == "accounts: create" and str(e.get("name") or "").split()[:1] == [name]:
                    out = []            # what came before was about somebody else, or about none
                out.append({k: v for k, v in e.items() if k not in ("prev", "mac")})
    return out


# ---- the network -------------------------------------------------------------------------------------
def collect(machines, accounts, name, only=None, audit=None, run=None, reach=None, ssh=None, say=util.say, room=None):
    """What the parts keep of the person with this account name, in memory. `machines`, `accounts`: erase.machine() of
    each, and the one with the accounts app (None: none). `audit`: (the control node's name, the path of its audit log,
    or None where this is not the control node), None in a network without one. `only`: the keys to take
    (accounts@lychee), None: all. {name, parts: [{key, part, label, machine, found, files, what, error, left}],
    later: [{part, label, machine}]}"""
    if not erasemod.NAME.match(name or ""):
        raise KiwiError("an account's name is 2-32 lowercase letters, digits, - and _")
    run, reach = run or remote.run, reach or remote.reach
    if accounts is not None:
        machines = erasemod.with_ids(machines, accounts, name, run, reach, ssh)
        accounts = next(m for m in machines if m["name"] == accounts["name"])
    todo = [(p, accounts) for p in ASKED] if accounts is not None else []
    todo += [(p, m) for m in machines for p in APPS if p in (m["host"].modules or [])]
    if audit is not None:
        todo.append((AUDIT, {"name": audit[0]}))
    keys = ["%s@%s" % (p, m["name"]) for p, m in todo]
    for k in only or ():
        if not erasemod.KEY.match(k):
            raise KiwiError("not an app on a machine: %r (like accounts@lychee)" % k)
        if k not in keys:
            raise KiwiError("%s is none of what this export takes: %s" % (k, ", ".join(keys)))
    parts = []
    for (part, m), key in zip(todo, keys):
        row = {"key": key, "part": part, "label": label(part), "machine": m["name"], "found": False, "files": [],
               "what": "", "error": "", "left": ""}
        parts.append(row)
        where = "%s on %s" % (row["label"], m["name"])
        if only is not None and key not in only:
            row["left"] = "not chosen"
            continue
        if part == AUDIT:
            if audit[1] is None:
                row["left"] = "it is on the control node %s; this file was made on another computer" % m["name"]
                say("%s: not here, it is on the control node" % where)
                continue
            who = accounts or {"ids": []}
            if who.get("ids_error") or who["ids"] and not erasemod.meant(who):
                row["left"] = "not taken: %s" % (who.get("ids_error") or erasemod.WHY["shared"])
                say("%s: %s" % (where, row["left"]))
                continue
            if accounts and ((getattr(accounts["host"], "module_settings", None) or {}).get("accounts") or {}).get("self_rename"):
                # (the log knows people by their name: who had this one before and gave it up leaves no note)
                row["left"] = "not taken: people may change their user name themselves, so its lines may be about somebody else"
                say("%s: %s" % (where, row["left"]))
                continue
            lines = audit_lines(audit[1], name, max([x["until"] for x in who["ids"]] if len(who["ids"]) > 1 else [""]))
            row.update(found=bool(lines), what=erasemod._plural(len(lines), "line"),
                       files=[("audit.jsonl", "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in lines).encode())] if lines else [])
        else:
            try:
                if part == "cloud":
                    row.update(cloud_part(m, name, run, reach, ssh, room))
                elif part == "immich":
                    row.update(immich_part(m, name, run, reach, ssh, room))
                elif part == "paperless":
                    row.update(paperless_part(m, name, run, reach, ssh, room))
                elif part == "git":
                    row.update(forgejo_part(m, name, run, reach, ssh, room))
                elif part == "xmpp":
                    row.update(xmpp_part(m, name, run, reach, ssh, only is not None))
                else:
                    if m.get("ids_error"):
                        raise KiwiError(m["ids_error"])
                    out = run(reach(m["host"], ssh), export_script(part, m, name), timeout=240).decode(errors="replace")
                    row.update(read_part(part, out, name, m))
            except KiwiError as e:
                row["error"] = str(e)[:300]
                say("%s: not taken: %s" % (where, row["error"]))
                continue
        say("%s: %s" % (where, row["what"] if row["found"] else row["left"] or "nothing of %s" % name))
    later = [{"part": p, "label": label(p), "machine": m["name"]} for m in machines for p in LATER
             if p in (m["host"].modules or [])]
    return {"name": name, "parts": parts, "later": later}


def folder(when):
    """The archive's one top folder: kiwi-export-<date>, nothing of the person (the names are not encrypted)."""
    return "kiwi-export-%s" % time.strftime("%Y-%m-%d", time.gmtime(when))


def folders(parts):
    """{key: its folder in the archive} of the parts with files: the part's name, numbered from its second machine
    on (accounts, accounts-2), never a machine's name."""
    out, seen = {}, {}
    for p in parts:
        if p["files"]:
            seen[p["part"]] = seen.get(p["part"], 0) + 1
            out[p["key"]] = p["part"] if seen[p["part"]] == 1 else "%s-%d" % (p["part"], seen[p["part"]])
    return out


def readme(got, when):
    """README.txt: whose data, what is in the file and from which machine, what is not and why, how to open it."""
    name, where = got["name"], folders(got["parts"])
    text = ["The data of the account %s, taken %s (kiwi-server %s)." % (
                name, time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(when)), VERSION), "",
            "In it, a folder for each app:"]
    text += ["- %s/: %s on %s: %s" % (where[p["key"]], p["label"], p["machine"], WHAT[p["part"]])
             for p in got["parts"] if p["files"]]
    text += ["", "Not in it:",
             "- Passwords and passkeys: the accounts app keeps them so that nobody can read them, and never hands them out."]
    for p in got["parts"]:
        if p["files"]:
            continue
        why = p["left"] or ("not taken: %s" % p["error"] if p["error"] else "it keeps nothing of %s" % name)
        text.append("- %s on %s: %s." % (p["label"], p["machine"], why))
    later = {}
    for x in got["later"]:
        if x["part"] in BY_HAND:
            text.append("- %s on %s: %s." % (x["label"], x["machine"], BY_HAND[x["part"]]))
            continue
        later.setdefault(x["machine"], []).append(x["label"])
    for machine, labels in sorted(later.items()):
        text.append("- %s on %s: this export does not take them yet." % (", ".join(labels), machine))
    text += ["", "How to open it: the file is a zip encrypted with AES-256. 7-Zip, WinRAR, Keka and The Unarchiver",
             "open it with the password that came with it. The tools built into Windows and macOS cannot.", ""]
    return "\n".join(text)


def write(path, got, password_, when=None):
    """The zip at `path`, mode 0600: README.txt and each part's files under kiwi-export-<date>/<part>/ (folders), every
    one AES-256. A file at `path` already is never replaced; a half-written one never stays."""
    pyzipper = pyzipper_module()
    if not PASSWORD.match(password_ or ""):
        raise KiwiError("not a password that kiwi-server makes")
    when = time.time() if when is None else when
    top, stamp, where = folder(when), time.gmtime(when)[:6], folders(got["parts"])
    files = [("README.txt", readme(got, when).encode())] + [
        ("%s/%s" % (where[p["key"]], f), data) for p in got["parts"] for f, data in p["files"]]
    if os.path.lexists(path):
        raise KiwiError("%s is there already" % path)
    tmp = util.tmp_name(path)
    fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w+b") as fh:
            with pyzipper.AESZipFile(fh, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
                z.setpassword(password_.encode())
                z.setencryption(pyzipper.WZ_AES, nbits=256)
                for arc, data in files:
                    info = z.zipinfo_cls("%s/%s" % (top, arc), date_time=stamp)
                    info.compress_type, info.external_attr = pyzipper.ZIP_DEFLATED, 0o600 << 16
                    if callable(data):          # a part's large file (cloud_part): written into its entry as it comes
                        with z.open(info, "w", force_zip64=True) as entry:
                            data(entry)
                    else:
                        z.writestr(info, data)
        if os.path.lexists(path):
            raise KiwiError("%s is there already" % path)
        util.settle(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def export(machines, accounts, name, path, password_, only=None, audit=None, run=None, reach=None, ssh=None,
           say=util.say, when=None):
    """The person's data from every part this export takes, into one AES-256 zip at `path` (collect, write).
    {export, exported, empty, failed, left, file}: the parts' keys, nothing of the person."""
    pyzipper_module()
    if not PASSWORD.match(password_ or ""):
        raise KiwiError("not a password that kiwi-server makes")
    folder_ = os.path.dirname(os.path.abspath(path))
    room = shutil.disk_usage(folder_).free if os.path.isdir(folder_) else None
    got = collect(machines, accounts, name, only=only, audit=audit, run=run, reach=reach, ssh=ssh, say=say, room=room)
    done = {"export": name, "exported": [p["key"] for p in got["parts"] if p["files"]],
            "empty": [p["key"] for p in got["parts"] if not p["files"] and not p["error"] and not p["left"]],
            "failed": [p["key"] for p in got["parts"] if p["error"]],
            "left": [p["key"] for p in got["parts"] if p["left"]], "file": path}
    if not done["exported"]:
        raise KiwiError("not taken from %s: nothing was made" % ", ".join(done["failed"]) if done["failed"]
                        else "nothing here keeps anything of %s: no file was made" % name)
    write(path, got, password_, when)
    return done
