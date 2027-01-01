"""Who takes over (backlog 742): what somebody who leaves owns in Nextcloud, Forgejo and Paperless, given to somebody else there
(offboard.py). Their access in the app ends first, all of it: each app hands over the things of a user that is off.

Whose a user in an app is goes by the account's id, the one rule of erase.py. In a network without the accounts app it goes by the name:
the user of an app that is called like the person at the devices and controllers. That is shown before anything is done, and "Not theirs"
leaves such a user alone.

The same for an app that gets single sign-on when people have users of its own there already (`join`): whoever logs in with an account
gets a new, empty user, unless their account takes over the old one. Paperless ties the account to the old user, Nextcloud's things go
to the account's user, Forgejo itself asks to link at the first login.

What moves, each with the app's own means:
- Nextcloud: the files (`occ files:transfer-ownership`: into a folder "Transferred from …", with their shares and public links), the
  calendars (moved, as `occ dav:move-calendar` does it), the address books (copied: Nextcloud moves none);
- Forgejo: the repositories (its API's transfer; the old address leads to the new one), and an organisation that would have no owner
  left gets the new one;
- Paperless: the documents, their share links, and the tags, correspondents, types and folders that only their owner sees.
Immich and Vaultwarden have no such way: a person does it there.

Nothing is deleted. A hand-over may be cut off anywhere and started again. The machine keeps what each one has to move, by the numbers the
app itself gives its things (HOLD, RECORD), before anything moves; it is done when all of that is found at the new owner and nothing at the
old one, whatever ran before. One at a time in an app: another one waits, and reads anew then what is still there."""
import contextlib
import hashlib
import json
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor

from . import erase, facts, remote, titles, util
from .util import KiwiError

GIVES = ("cloud", "git", "paperless")           # Kiwi hands over here
PARTS = GIVES + ("immich",)                     # ...and looks here whether they have something
BY_HAND = {"immich": "no transfer in Immich", "vault": "Give their organisations a new owner."}
APPS = {"cloud": "Nextcloud", "git": "Forgejo", "paperless": "Paperless", "immich": "Immich", "vault": "Vaultwarden"}
USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")          # an app's user name, as far as one is taken from an app's answer
PAIR = re.compile(r"(%s)=(%s|-)" % (USER.pattern, USER.pattern))      # USER=ACCOUNT: whose the app's own user is from now on
KEY = re.compile(r"([a-z][a-z0-9-]{0,40})@([a-z0-9][a-z0-9-]{0,62})")     # APP@MACHINE, as in `accounts erase --only`
MOST = 5000                     # users of one app that are listed at most; a row with more says so
WAIT = 6 * 3600                 # seconds one hand-over waits for another in the same app, and an app has for its files
KINDS = {"f": "files", "c": "calendars", "b": "books", "r": "repos", "o": "orgs", "d": "documents"}      # as the machine's record of it calls them

# The start of every step of a hand-over on the machine, as root. APP.now: whose turn it is ("LEAVER-NEW OWNER", as marks); another pair's
# turn comes when that one is over, or was silent for minutes (cut off). The files move in a unit of the machine's own, for which all wait
HOLD = r'''
umask 077; d=${KIWI_HAND_OVER:-/var/lib/kiwi-server/hand-over}; mkdir -p "$d" && find "$d" -type f -mtime +90 -delete || exit 1
app=%s who=%s whom=%s; pair=$who-$whom; rec=$d/$app-$pair; exec 8> "$d/$app.lock"
while :; do
    flock 8; now=$(cat "$d/$app.now" 2>/dev/null)
    systemctl is-active -q "kiwi-hand-over-$app" || { [ "${now:-$pair}" != "$pair" ] && [ -z "$(find "$d/$app.now" -mmin +2)" ]; } || break
    flock -u 8; sleep 2
done
echo "$pair" > "$d/$app.now"; trap 'touch "$d/$app.now"' EXIT
'''

# APP-LEAVER-NEW OWNER: a line "KIND NUMBER" for each thing that one has to move, until all of it was found there; then the lines are in
# APP-LEAVER-NEW OWNER.went and what came over in .done. Its lists end with a line "end": one that was cut off counts for nothing
RECORD = r'''
whole() { cat > "$rec.new"; [ "$(tail -n 1 "$rec.new")" = end ] || exit 1; sed -i '$d' "$rec.new"; }
listed() {      # what there is now; an earlier try's lines stay
    whole; echo "KIWI-FILES $(grep -c '^f ' "$rec.new")"
    [ ! -s "$rec.new" ] || { rm -f "$rec.done" "$rec.went"; [ ! -e "$rec" ] || cat "$rec" >> "$rec.new"; sort -u "$rec.new" > "$rec.all" && mv -f "$rec.all" "$rec"; }
    rm -f "$rec.new"
}
counted() { whole; cut -d' ' -f1,2 "$rec.new" | sort | uniq -c | sed 's/^ */KIWI-N /'; }
judged() {      # the same lines after "came", "left" or "gone", counted. What is gone is said once, and not looked for again
    counted; sed -n '/^gone /!s/^[a-z]* //p' "$rec.new" > "$rec.all" && mv -f "$rec.all" "$rec"; rm -f "$rec.new"
}
state() {
    [ ! -e "$rec" ] || echo KIWI-OPEN; [ ! -e "$rec.done" ] || [ ! -e "$rec.went" ] || echo "KIWI-DONE $(cat "$rec.done")"
    for x in "$d/$app-$who-"*.done; do [ ! -e "$x" ] || [ "$x" = "$rec.done" ] || echo "KIWI-OTHER $(cat "$x")"; done
}
'''

# In Nextcloud's container as www-data: `look` says every user and what the ones named (LEAVER ids, then a name) have, as one line of JSON after
# "KIWI "; `list FROM TO` and `judge FROM TO` are the lines of RECORD; `move FROM TO` moves and copies. Its own classes, so its own rules: the ones occ calls
CLOUD_PHP = r'''
require "/var/www/html/lib/base.php";
\OC_App::loadApps();
use OCP\Server;
[$op, $a, $b] = array_pad(explode("\n", getenv("KIWI_IN")), 3, "");
$people = Server::get(\OCP\IUserManager::class);
$db = Server::get(\OCP\IDBConnection::class);
$one = function ($sql, $with) use ($db) { $r = $db->executeQuery($sql, $with); $x = $r->fetchAll(); $r->closeCursor(); return $x; };
$P = "principals/users/";
$store = fn($uid) => array_map(fn($s) => strlen($s) > 64 ? md5($s) : $s, ["home::" . $uid, "object::user:" . $uid]);       // (as Nextcloud calls a home)
$theirs = "FROM *PREFIX*filecache f JOIN *PREFIX*storages s ON s.numeric_id = f.storage JOIN *PREFIX*mimetypes m ON m.id = f.mimetype"
    . " WHERE s.id IN (?, ?) AND f.path LIKE 'files/%' AND m.mimetype <> 'httpd/unix-directory'";
$copy = fn($uid, $uri) => "kiwi-" . substr(hash("sha256", $uid), 0, 8) . "-" . $uri;      // (what an address book's copy is called)
// (every card of it is in the copy, the same or a later one)
$whole = fn($id, $new) => (int)$one("SELECT count(*) AS n FROM *PREFIX*cards c WHERE c.addressbookid = ? AND NOT EXISTS (SELECT 1 FROM *PREFIX*cards x"
    . " WHERE x.addressbookid = ? AND x.uri = c.uri AND (x.etag = c.etag OR x.lastmodified >= c.lastmodified))", [(int)$id, (int)$new])[0]["n"] === 0;
$has = function ($uid) use ($one, $P, $store, $theirs, $copy, $whole) {
    $files = $one("SELECT count(*) AS n " . $theirs, $store($uid));
    $cals = $one("SELECT c.id, c.uri, c.displayname, (SELECT count(*) FROM *PREFIX*calendarobjects o WHERE o.calendarid = c.id AND o.calendartype = 0"
        . " AND o.deleted_at IS NULL) AS n FROM *PREFIX*calendars c WHERE c.principaluri = ? AND c.deleted_at IS NULL AND c.uri <> 'contact_birthdays' ORDER BY c.id", [$P . $uid]);
    $books = $one("SELECT b.id, b.uri, b.displayname, (SELECT count(*) FROM *PREFIX*cards c WHERE c.addressbookid = b.id) AS n"
        . " FROM *PREFIX*addressbooks b WHERE b.principaluri = ? ORDER BY b.id", [$P . $uid]);
    $full = fn($l) => array_values(array_filter($l, fn($x) => (int)$x["n"] > 0));
    // (an address book stays where it is when somebody gets its copy: one with a whole copy at anybody is handed over, as a file that is theirs)
    $given = fn($b) => count(array_filter($one("SELECT id FROM *PREFIX*addressbooks WHERE uri = ?", [$copy($uid, $b["uri"])]), fn($x) => $whole($b["id"], $x["id"]))) > 0;
    return ["files" => (int)$files[0]["n"], "calendars" => $full($cals), "books" => array_values(array_filter($full($books), fn($b) => !$given($b)))];
};
$signin = function () {                 // (the accounts as Nextcloud's sign-in knows them; null without single sign-on)
    if (!class_exists(\OCA\UserOIDC\Db\ProviderMapper::class)) return null;
    foreach (Server::get(\OCA\UserOIDC\Db\ProviderMapper::class)->getProviders() as $p) if ($p->getIdentifier() === "accounts") return $p;
    return null;
};
if ($op === "look") {
    $users = []; $mine = array_values(array_filter(explode(" ", $a))); $had = [];
    $people->callForAllUsers(function ($u) use (&$users, &$had, $has, $mine, $b) {
        $uid = $u->getUID(); $sso = $u->getBackendClassName() === "user_oidc";
        $users[] = ["user" => $uid, "id" => $sso ? $uid : "", "name" => $u->getDisplayName(), "on" => $u->isEnabled()];
        if (in_array($uid, $mine, true) || ($b === "own" && !$sso)) { $h = $has($uid); $had[$uid] = ["files" => $h["files"], "calendars" => count($h["calendars"]), "books" => count($h["books"])]; }
    });
    echo "KIWI ", json_encode(["users" => $users, "has" => (object)$had, "connected" => $signin() !== null]), "\n";
    exit(0);
}
if ($op === "make") {                   // an account's user before its first login there, as the sign-in itself makes it
    $p = $signin(); if ($p === null) { fwrite(STDERR, "Nextcloud has no single sign-on yet\n"); exit(1); }
    $all = Server::get(\OCA\UserOIDC\Db\UserMapper::class); $u = $all->getOrCreate($p->getId(), $a);
    if ($b !== "" && in_array((string)$u->getDisplayName(), ["", $u->getUserId()], true)) { $u->setDisplayName($b); $all->update($u); }     // (Nextcloud's own way sets none for them)
    $user = $people->get($u->getUserId()); if ($user === null) { fwrite(STDERR, "Nextcloud did not make the account's user\n"); exit(1); }
    echo "KIWI ", json_encode(["user" => $u->getUserId()]), "\n";
    exit(0);
}
$list = function () use ($db, $has, $store, $theirs, $a) {     // what is $a's still, a line each: a file, a calendar, an address book nobody has a copy of
    $r = $db->executeQuery("SELECT f.fileid AS id " . $theirs, $store($a));
    while ($x = $r->fetch()) yield "f " . $x["id"];
    $h = $has($a); foreach ($h["calendars"] as $c) yield "c " . $c["id"]; foreach ($h["books"] as $k) yield "b " . $k["id"];
};
if ($op === "list") { foreach ($list() as $x) echo $x, "\n"; echo "end\n"; exit(0); }
if ($op === "judge") {                  // where the things of the record (on the input) are now
    $left = []; foreach ($list() as $x) { $left[$x] = 1; echo "left ", $x, "\n"; }
    $ids = ["f" => [], "c" => [], "b" => []];
    while (($x = fgets(STDIN)) !== false) if (!isset($left[trim($x)]) && preg_match("/^([fcb]) (\\d+)$/", trim($x), $m)) $ids[$m[1]][] = (int)$m[2];
    foreach ($ids as $kind => $all) foreach (array_chunk($all, 1000) as $some) {
        $in = " IN (" . implode(",", $some) . ")"; $came = [];
        if ($kind === "f") $rows = $one("SELECT f.fileid AS id FROM *PREFIX*filecache f JOIN *PREFIX*storages s ON s.numeric_id = f.storage WHERE s.id IN (?, ?) AND f.fileid" . $in, $store($b));
        if ($kind === "c") $rows = $one("SELECT id FROM *PREFIX*calendars WHERE principaluri = ? AND id" . $in, [$P . $b]);
        if ($kind === "b") $rows = array_filter($one("SELECT id, uri FROM *PREFIX*addressbooks WHERE id" . $in, []), function ($k) use ($one, $whole, $copy, $P, $a, $b) {
            $n = $one("SELECT id FROM *PREFIX*addressbooks WHERE principaluri = ? AND uri = ?", [$P . $b, $copy($a, $k["uri"])]);
            return $n && $whole($k["id"], $n[0]["id"]);
        });
        foreach ($rows as $x) $came[(int)$x["id"]] = 1;
        foreach ($some as $id) echo isset($came[$id]) ? "came " : "gone ", $kind, " ", $id, "\n";
    }
    echo "end\n"; exit(0);
}
$from = $people->get($a); $to = $people->get($b);
if ($from === null || $to === null) { fwrite(STDERR, "Nextcloud has no such user any more\n"); exit(1); }
if ($op === "off") {                    // (a user of Nextcloud's own: off, its sessions and app passwords gone; as people/cloud.sh does it)
    $from->setEnabled(false);
    $tokens = Server::get(\OC\Authentication\Token\IProvider::class);
    foreach ($tokens->getTokenByUser($a) as $t) $tokens->invalidateTokenById($a, $t->getId());
    echo "KIWI ", json_encode(["on" => $people->get($a)->isEnabled()]), "\n";
    exit(0);
}
if ($op !== "move") exit(2);             // (the calendars and the address books; the files go with occ)
$cal = Server::get(\OCA\DAV\CalDAV\CalDavBackend::class); $card = Server::get(\OCA\DAV\CardDAV\CardDavBackend::class);
$who = $from->getDisplayName(); $mark = substr(hash("sha256", $a), 0, 8);
$free = function ($uri, $there) use ($mark) { return $there($uri) ? $uri . "-" . $mark : $uri; };
$mine = $has($a);
foreach ($mine["calendars"] as $c) {
    $uri = $free($c["uri"], fn($u) => $cal->getCalendarByUri($P . $b, $u) !== null);
    // (one of the same name from a run before, or the bin of the new owner: another number)
    for ($i = 2; $cal->getCalendarByUri($P . $b, $uri) !== null && $i < 50; $i++) $uri = $c["uri"] . "-" . $mark . "-" . $i;
    $cal->moveCalendar($c["uri"], $P . $a, $P . $b, $uri);
    if ($uri !== $c["uri"]) {
        $patch = new \Sabre\DAV\PropPatch(["{DAV:}displayname" => trim($c["displayname"] . " (" . $who . ")")]);
        $cal->updateCalendar((int)$c["id"], $patch); $patch->commit();
    }
    $now = $cal->getCalendarByUri($P . $b, $uri);
    if ($now === null || (int)$now["id"] !== (int)$c["id"]) continue;
    // (it was shared with who owns it now: they would see it twice)
    $db->executeStatement("DELETE FROM *PREFIX*dav_shares WHERE resourceid = ? AND type = 'calendar' AND principaluri = ?", [(int)$c["id"], $P . $b]);
}
foreach ($mine["books"] as $k) {
    $uri = $copy($a, $k["uri"]);
    if ($card->getAddressBooksByUri($P . $b, $uri) === null) $card->createAddressBook($P . $b, $uri, ["{DAV:}displayname" => trim($k["displayname"] . " (" . $who . ")")]);
    $new = (int)$card->getAddressBooksByUri($P . $b, $uri)["id"];
    $there = array_column($card->getCards($new), null, "uri");
    foreach ($card->getCards((int)$k["id"]) as $x) {
        $data = $x["carddata"]; if (is_resource($data)) $data = stream_get_contents($data);
        $y = $there[$x["uri"]] ?? null;
        if ($y === null) $card->createCard($new, $x["uri"], $data, false);
        // (changed since an earlier copy: the later one of the two stays)
        elseif ($y["etag"] !== $x["etag"] && (int)$y["lastmodified"] < (int)$x["lastmodified"]) $card->updateCard($new, $x["uri"], $data);
    }
}
echo "KIWI {}\n";
'''

# In Forgejo's container: calls of its API as its admin, one a line on the input: METHOD PATH BODY. Each answers "KIWI CODE JSON". The
# password stays inside the container and reaches curl on its input
FORGEJO_SH = r'''
[ -n "${KIWI_ADMIN_USER:-}" ] && [ -n "${KIWI_ADMIN_PASSWORD:-}" ] || { echo "Forgejo's admin has no password in its settings: it could not be asked" >&2; exit 1; }
pw=$(printf '%s' "$KIWI_ADMIN_PASSWORD" | sed 's/[\\"]/\\&/g'); echo "KIWI-ADMIN $KIWI_ADMIN_USER"
while read -r method path body; do
    out=$(printf 'user = "%s:%s"\n' "$KIWI_ADMIN_USER" "$pw" | curl -sS -m 120 -K - -H 'Content-Type: application/json' -X "$method" ${body:+--data-binary "$body"} \
        -w '\n%{http_code}' "http://127.0.0.1:3000/api/v1/$path") || exit 1
    printf 'KIWI %s %s\n' "$(printf '%s' "$out" | tail -n 1)" "$(printf '%s' "$out" | sed '$d' | tr -d '\n')"
done
'''

# In Paperless's container: the same three things
PAPERLESS_PY = r'''
import json, os, sys
from datetime import datetime, timezone
from django.contrib.auth.models import User
from django.db import transaction
from documents.models import Correspondent, Document, DocumentType, ShareLink, StoragePath, Tag
from guardian.shortcuts import get_objects_for_user     # noqa: F401 (Paperless without its permissions is none this knows)
try:
    from documents.models import ShareLinkBundle
    links = [ShareLink, ShareLinkBundle]
except ImportError:
    links = [ShareLink]
op, a, b = (os.environ["KIWI_IN"].split("\n") + ["", "", ""])[:3]
docs = getattr(Document, "global_objects", Document.objects)
def say(x):
    print("KIWI " + json.dumps(x))
def signin():
    try:
        from allauth.socialaccount.models import SocialAccount
        return {s.user_id: s.uid for s in SocialAccount.objects.filter(provider="accounts")}
    except ImportError:
        return {}
if op == "look":
    ids, mine = signin(), a.split()
    shown = User.objects.exclude(username__in=("consumer", "AnonymousUser")).order_by("id")
    users = [{"user": u.username, "id": ids.get(u.id, ""), "name": u.get_full_name() or u.username, "on": u.is_active} for u in shown]
    say({"admin": os.environ.get("PAPERLESS_ADMIN_USER") or "admin", "users": users, "has": {
        u["user"]: {"documents": docs.filter(owner__username=u["user"]).count()} for u in users if u["id"] in mine or u["user"] in mine or b == "own" and not u["id"]},
        "connected": '"accounts"' in os.environ.get("PAPERLESS_SOCIALACCOUNT_PROVIDERS", "")})
elif op == "tie":
    from allauth.socialaccount.models import SocialAccount
    u = User.objects.get(username=a)
    if not SocialAccount.objects.filter(provider="accounts", uid=b).exists():
        SocialAccount.objects.create(user=u, provider="accounts", uid=b, extra_data={})
        # (and what everybody gets who comes with an account: this user may have had no rights at all)
        from django.contrib.auth.models import Group
        u.groups.add(*Group.objects.filter(name__in=os.environ.get("PAPERLESS_SOCIAL_ACCOUNT_DEFAULT_GROUPS", "").split(",")))
    say({"user": SocialAccount.objects.get(provider="accounts", uid=b).user.username})
elif op == "off":
    from rest_framework.authtoken.models import Token
    u = User.objects.get(username=a)
    with transaction.atomic():
        u.is_active = False
        u.set_unusable_password()
        u.save()
        Token.objects.filter(user=u).delete()
        # (what is open without a login too, by the dates and states of paperless-people.sh; `give` opens it for who takes over)
        now, never, far = datetime.now(timezone.utc), datetime(1500, 1, 1, tzinfo=timezone.utc), datetime(2300, 1, 1, tzinfo=timezone.utc)
        for kind in links:
            for x in kind.objects.filter(owner=u):
                if x.expiration is not None and x.expiration <= now or getattr(x, "status", "") == "failed":
                    continue
                if kind is not ShareLink:
                    kind.objects.filter(pk=x.pk).update(status="failed", last_error={"kiwi": x.status, "was": x.last_error})
                    continue
                at = x.expiration.astimezone(timezone.utc) if x.expiration and x.expiration < far else None
                kind.objects.filter(pk=x.pk).update(expiration=at.replace(year=at.year - 400) if at else never)
    say({"on": User.objects.get(username=a).is_active})
elif op == "list":              # (the lines of RECORD, and where they are now)
    for i in docs.filter(owner__username=a).order_by("id").values_list("id", flat=True):
        print("d %d" % i)
    print("end")
elif op == "judge":
    owner = dict(docs.values_list("id", "owner__username"))
    left = {i for i, who in owner.items() if who == a}
    ids = {int(x[2:]) for x in sys.stdin.read().splitlines() if x.startswith("d ") and x[2:].isdigit()}
    for i in sorted(ids | left):
        print("left" if i in left else "came" if owner.get(i) == b else "gone", "d", i)
    print("end")
elif op == "give":
    old, new = User.objects.get(username=a), User.objects.get(username=b)
    # Whom they were shared with keeps them: only the owner changes (the shares are the new owner's to take back).
    with transaction.atomic():
        ids = list(docs.filter(owner=old).select_for_update().values_list("id", flat=True))
        moved = docs.filter(id__in=ids)
        for kind, field in ((Tag, "tags"), (Correspondent, "correspondent"), (DocumentType, "document_type"), (StoragePath, "storage_path")):
            mine = list(kind.objects.filter(owner=old).select_for_update())
            theirs = {x.name: x for x in kind.objects.filter(owner=new).select_for_update()}
            taken = set(theirs) | {x.name for x in mine}
            for x in mine:
                name = x.name
                if name in theirs:
                    target = theirs[name]
                    if kind is Tag:
                        # Change only the join rows of these documents. Some already have both tags.
                        tags = Document.tags.through.objects.filter(document_id__in=ids)
                        both = list(tags.filter(tag_id=target.pk).values_list("document_id", flat=True))
                        tags.filter(tag_id=x.pk, document_id__in=both).delete()
                        tags.filter(tag_id=x.pk).update(tag_id=target.pk)
                    else:
                        moved.filter(**{field: x}).update(**{field: target})
                    # Other documents or rules can still refer to the original. Keep it private under a free name.
                    limit = kind._meta.get_field("name").max_length
                    n = 2
                    while name in taken:
                        suffix = " (%d)" % n
                        name = x.name[:limit - len(suffix)] + suffix
                        n += 1
                    taken.add(name)
                kind.objects.filter(pk=x.pk).update(owner=new, name=name)
        moved.update(owner=new)
        transferred = set(ids)
        for kind in links:
            given = []
            for x in kind.objects.filter(owner=old).select_for_update():
                # A bundle can include somebody else's document, even one now in the trash.
                linked = {x.document_id} if kind is ShareLink else set(kind.documents.through.objects.filter(
                    sharelinkbundle_id=x.pk).values_list("document_id", flat=True))
                if not linked or not linked <= transferred:
                    continue
                given.append(x.pk)
                # (closed with its owner's access, paperless-people.sh: the same dates and states back)
                if getattr(x, "expiration", None) and x.expiration.year < 1900 and kind is ShareLink:
                    at = x.expiration.astimezone(timezone.utc)
                    kind.objects.filter(pk=x.pk).update(expiration=None if at.year == 1500 else at.replace(year=at.year + 400))
                if getattr(x, "status", "") == "failed" and isinstance(x.last_error, dict) and "kiwi" in x.last_error:
                    kind.objects.filter(pk=x.pk).update(status=x.last_error["kiwi"], last_error=x.last_error["was"])
            kind.objects.filter(pk__in=given).update(owner=new)
        if ids:                 # who may see a document is in the search index too: a queue that takes no order leaves all of it as it was
            from documents.tasks import bulk_update_documents
            bulk_update_documents.apply_async(kwargs={"document_ids": ids}, countdown=10)
    say({})
'''


def _in(*lines):
    return shlex.quote("\n".join(lines))


def _cloud(op, *args, io=""):
    """`io`: where its input comes from and its output goes to, for the lines of RECORD."""
    return ('up nextcloud-aio-nextcloud || { echo "Nextcloud does not run" >&2; exit 1; }\n'
            "php=$(cat <<'KIWIPHP'\n%sKIWIPHP\n)\n"
            '$rt exec -i --user 33 -e KIWI_IN=%s nextcloud-aio-nextcloud php -d memory_limit=-1 -r "$php" 8>&- %s\n' % (CLOUD_PHP, _in(op, *args), io or "</dev/null"))


def _paperless(op, *args, io=""):
    return ('up "$p-paperless" || { echo "Paperless does not run" >&2; exit 1; }\n'
            '$rt exec -i -e KIWI_IN=%s --user paperless -w /usr/src/paperless/src "$p-paperless" python3 manage.py shell -v 0 -c %s 8>&- %s\n'
            % (_in(op, *args), shlex.quote(PAPERLESS_PY), io or "</dev/null"))


def _forgejo(calls):
    lines = "".join("%s %s%s\n" % (m, path, " " + json.dumps(body[0]) if body else "") for m, path, *body in calls)
    return ('up "$p-git" || { echo "Forgejo does not run" >&2; exit 1; }\n'
            "$rt exec -i \"$p-git\" sh -c %s 8>&- <<'KIWIAPI'\n%sKIWIAPI\n" % (shlex.quote(FORGEJO_SH), lines))


def _mark(who):
    return hashlib.sha256(who.encode()).hexdigest()[:12]


class Asker:
    """The apps of one machine (`m`: erase.machine), asked over SSH. `pair`: who leaves and who takes over, for the machine's record of it: an
    account's id, else the name of the app's user."""

    def __init__(self, m, run=None, reach=None, pair=("", "")):
        self.m, self.run, self.reach, self.pair, self.at = m, run or remote.run, reach or remote.reach, pair, ""

    def said(self, script, timeout=300):
        # (where it answers is looked for once, and again after an error: every look is a new connection, a repository takes five questions, and the
        # machine's firewall takes 20 new ones a minute)
        self.at = self.at or self.reach(self.m["host"], None)
        try:
            return self.run(self.at, erase._head(self.m, "") + script, timeout=timeout).decode(errors="replace")
        except (KiwiError, OSError):
            self.at = ""
            raise

    def json(self, script, app, timeout=300):
        got = erase._payload(self.said(script, timeout))
        if not isinstance(got, dict):
            raise KiwiError("%s did not answer" % APPS[app])
        return got

    def api(self, *calls):
        """[(code, what it said)] of Forgejo's API, one for each call."""
        out = self.said(_forgejo(calls), 120 + 30 * len(calls)).splitlines()
        self.admin = next((x[len("KIWI-ADMIN "):] for x in out if x.startswith("KIWI-ADMIN ")), "")
        got = []
        for line in out:
            if line.startswith("KIWI ") and line[5:8].isdigit():
                try:
                    got.append((int(line[5:8]), json.loads(line[9:] or "null")))
                except ValueError:
                    got.append((int(line[5:8]), None))
        if len(got) != len(calls):
            raise KiwiError("Forgejo did not answer")
        return got

    def pages(self, path):
        """Every entry of one of its lists, however long: the first page alone, then ten at a time."""
        out, page, many = [], 1, 1
        while True:
            for code, got in self.api(*[("GET", "%s%slimit=50&page=%d" % (path, "&" if "?" in path else "?", n)) for n in range(page, page + many)]):
                if code != 200 or not isinstance(got, list):
                    raise KiwiError("Forgejo answered %d" % code)
                out += got
                if len(got) < 50:
                    return out
            page, many = page + many, 10

    # ---- what there is ----
    def look(self, app, ids, name, own=False):
        """{users: [{user, id, name, on}], admin, connected, has: {user: what they have}}: every user of the app, and of the leaver's (by the
        account's ids, else the user called `name`) what is theirs; with `own` of each user of the app's own. `connected`: it has single sign-on."""
        mine = " ".join(list(ids) + ([name] if name else []))
        if app == "cloud":
            return dict(self.json(_cloud("look", mine, *["own"] * own), app), admin="admin")
        if app == "paperless":
            return self.json(_paperless("look", mine, *["own"] * own), app)
        if app == "git":
            found = self.pages("admin/users")
            users = [{"user": str(u["login"]), "id": str(u.get("login_name") or "") if u.get("source_id") else "", "name": str(u.get("full_name") or u["login"]),
                      "on": not u.get("prohibit_login")} for u in found]
            return {"users": users, "admin": self.admin, "connected": any(u["id"] for u in users), "has": {
                u["user"]: self.git_has(u["user"]) for u in users if u["id"] in ids or u["user"].lower() == name or own and not u["id"] and u["user"] != self.admin}}
        got = self.json('up "$p-immich-db" || { echo "Immich does not run" >&2; exit 1; }\n'
                        '$rt exec -i "$p-immich-db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt <<\'SQL\'\n'
                        "select 'KIWI ' || json_build_object('rows', coalesce(json_agg(json_build_object('user', lower(u.email), 'id', u.\"oauthId\", 'name', u.name,\n"
                        "    'photos', (select count(*) from asset a where a.\"ownerId\" = u.id)) order by u.email), '[]'))::text from \"user\" u where u.\"deletedAt\" is null;\nSQL\n", app)
        rows = got.get("rows") or []
        return {"users": [dict(r, on=True) for r in rows], "admin": "", "connected": any(r["id"] for r in rows), "has": {
            r["user"]: {"photos": r["photos"]} for r in rows if r["id"] in ids or name and r["user"].split("@")[0] == name or own and not r["id"]}}

    def git_has(self, user):
        repos = self.pages("users/%s/repos" % user)
        return {"repos": [int(r["id"]) for r in repos if str((r.get("owner") or {}).get("login")).lower() == user.lower()], "orgs": self.alone(user)}

    def alone(self, user):
        """The owners' teams, by their numbers, of the organisations whose only owner this user is."""
        out = []
        for o in self.pages("users/%s/orgs" % user):
            team = next((t for t in self.pages("orgs/%s/teams" % str(o.get("name") or o.get("username"))) if t.get("name") == "Owners"), None)
            if team and self.members(team["id"]) == [user.lower()]:
                out.append(int(team["id"]))
        return out

    def members(self, team):
        return [str(x.get("login")).lower() for x in self.pages("teams/%d/members" % team)]

    # ---- done ----
    def turn(self, app, script="", timeout=300):
        """One step of the hand-over (HOLD, RECORD), as soon as it is this one's turn: what it printed."""
        return self.said(HOLD % ((app,) + tuple(_mark(x) for x in self.pair)) + RECORD + script, timeout)

    def give(self, app, old, new, to):
        """Everything of `old` to `new` (users of the app), looked at there afterwards: what came over, in words. KiwiError when something
        is left or did not arrive. `old` "": the app has no such user any more; then it is done when an earlier try did it."""
        try:
            return self._give(app, old, new, to)
        finally:                                # (the next one's turn; a machine that does not answer gives it on by itself)
            with contextlib.suppress(KiwiError, OSError):
                self.said('n=${KIWI_HAND_OVER:-/var/lib/kiwi-server/hand-over}/%s.now; [ "$(cat "$n" 2>/dev/null)" != %s-%s ] || rm -f "$n"\n'
                          % ((app,) + tuple(_mark(x) for x in self.pair)), 60)

    def _give(self, app, old, new, to):
        lines = {"cloud": _cloud, "paperless": _paperless}.get(app)
        if old and not lines:                   # (its turn first: what there is, is read after it)
            self.turn(app, "", WAIT)
        now = "" if not old else lines("list", old, new, io="</dev/null | listed || exit 1") if lines else self._lines(self.git_lines(old), "listed")
        out = self.turn(app, now + "state\n", WAIT).splitlines()
        done, other = ([json.loads(x.partition(" ")[2]) for x in out if x.startswith(w)] for w in ("KIWI-DONE ", "KIWI-OTHER "))
        if "KIWI-OPEN" not in out:              # nothing is there (any more) that this one has to move
            # (this command again, or its second half after a cut: said once more when all of it is there still. Else it went on since, to who is asked for now)
            if done and set(self._judge(app, old, new, "went", "counted")) <= {"came"}:
                return done[0]["came"]
            other = [x for x in sorted(other, key=lambda x: x["at"], reverse=True) if not done or x["at"] > done[0]["at"]]
            if other:                           # (who got something after this one did)
                raise KiwiError("nothing is left there: %s got it" % facts.listed([x["to"] for x in other], 60))
            if done:
                raise KiwiError("nothing is left there: %s got it on %s, and some of it is elsewhere now" % (to, util.at(done[0]["at"], "%d %b %H:%M")))
            if not old:
                raise KiwiError("%s has no such user any more, and nothing went to %s" % (APPS[app], to))
            return ""
        if old:
            getattr(self, "_move_" + app)(old, new, *["KIWI-FILES 0" not in out] * (app == "cloud"))
        n = self._judge(app, old, new, "", "judged")
        if n.get("left"):
            raise KiwiError("still there: %s" % words(app, n["left"]))
        if n.get("gone"):
            raise KiwiError("not there any more: %s. Look for them in %s" % (words(app, n["gone"]), APPS[app]))
        came = words(app, n.get("came") or {})
        self.turn(app, "printf '%%s\\n' %s > \"$rec.done\" && mv -f \"$rec\" \"$rec.went\"\n" % shlex.quote(json.dumps({"to": to, "came": came, "at": int(time.time())})))
        return came

    def _judge(self, app, old, new, which, then):
        """{"came", "left" or "gone": {kind: how many}} of the record's lines (`which`: its ending)."""
        rec, lines = '"$rec%s"' % ("." + which if which else ""), {"cloud": _cloud, "paperless": _paperless}.get(app)
        if not lines:
            script = self._lines(self.git_judge(old, new, rec), then)
        elif which and not old:                 # (the address books of a user who is gone went with them: nothing to compare their copies with)
            script = "sed '/^b /d' %s > \"$rec.seen\"\n" % rec + lines("judge", old, new, io='< "$rec.seen" | %s || exit 1' % then) + 'rm -f "$rec.seen"\n'
        else:
            script = lines("judge", old, new, io="< %s | %s || exit 1" % (rec, then))
        out = self.turn(app, script, 1800)
        n = {}
        for count, verdict, kind in re.findall(r"^KIWI-N (\d+) (came|left|gone) ([a-z])$", out, re.M):
            n.setdefault(verdict, {})[KINDS[kind]] = int(count)
        return n

    @staticmethod
    def _lines(lines, into):
        return "%s <<'KIWIREC' || exit 1\n%send\nKIWIREC\n" % (into, "".join(x + "\n" for x in lines))

    def _move_cloud(self, old, new, files):
        # (a unit of the machine's own: a cut connection, or a control node that restarts, does not stop it between the files and their shares)
        if files:
            self.turn("cloud", 'up nextcloud-aio-nextcloud || { echo "Nextcloud does not run" >&2; exit 1; }\n'
                      'u=kiwi-hand-over-cloud; c=$(command -v "$rt"); systemctl reset-failed "$u" 2>/dev/null || :\n'
                      'out=$(systemd-run -q --collect --wait --pipe --unit "$u" "$c" exec --user 33 nextcloud-aio-nextcloud php -d memory_limit=-1 /var/www/html/occ '
                      'files:transfer-ownership --no-interaction %s %s 2>&1 </dev/null) || { printf "%%s\n" "$out" | grep . | tail -n 1 >&2; exit 1; }\n'
                      % (shlex.quote(old), shlex.quote(new)), WAIT)
        self.turn("cloud", _cloud("move", old, new), 1800)

    def _move_paperless(self, old, new):
        self.turn("paperless", _paperless("give", old, new), 1800)

    # Forgejo's own numbers: a repository keeps its number under another name and with another owner
    def git_lines(self, user):
        has = self.git_has(user)
        return ["r %d" % i for i in has["repos"]] + ["o %d" % i for i in has["orgs"]]

    def git_repo(self, i):
        """(its owner, its name), or None when there is none any more."""
        (code, r), = self.api(("GET", "repositories/%d" % i))
        if code not in (200, 404):
            raise KiwiError("Forgejo answered %d" % code)
        return (str(r["owner"]["login"]).lower(), str(r["name"])) if code == 200 else None

    def git_judge(self, old, new, rec):
        kept = set(self.turn("git", "cat %s\n" % rec).splitlines())
        left = set(self.git_lines(old)) if old else set()
        for x in sorted(kept | left):
            i = int(x[2:])
            if x in left:
                yield "left " + x
            elif x.startswith("o "):
                yield ("came " if new.lower() in self.members(i) else "gone ") + x
            else:
                yield ("came " if (self.git_repo(i) or ("",))[0] == new.lower() else "gone ") + x

    def _move_git(self, old, new):
        has = self.git_has(old)
        for team in has["orgs"]:
            (code, said), = self.api(("PUT", "teams/%d/members/%s" % (team, new)))
            if code not in (200, 201, 204):
                raise KiwiError("an organisation did not take the new owner: %s" % _why(code, said))
        taken = lambda owner, name: self.api(("GET", "repos/%s/%s" % (owner, name)))[0][0] == 200       # noqa: E731
        for i in has["repos"]:
            _owner, name = self.git_repo(i) or ("", "")
            if not name:
                continue                        # (deleted just now: said afterwards)
            called = name
            if taken(new, name):                # (the new owner has one of that name: this one gets the old owner's after it)
                called = next((x for x in ["%s-%s" % (name, old)] + ["%s-%s-%d" % (name, old, n) for n in range(2, 20)] if not taken(new, x) and not taken(old, x)), "")
                (code, said), = self.api(("PATCH", "repos/%s/%s" % (old, name), {"name": called}))
                if code != 200 or self.git_repo(i) != (old.lower(), called):
                    raise KiwiError("%s has a repository %s already, and this one took no other name: %s" % (new, name, _why(code, said)))
            (code, said), = self.api(("POST", "repos/%s/%s/transfer" % (old, called), {"new_owner": new}))
            if (self.git_repo(i) or ("",))[0] != new.lower():
                if called != name:              # (as it was)
                    self.api(("PATCH", "repos/%s/%s" % (old, called), {"name": name}))
                raise KiwiError("%s did not move: %s" % (name, _why(code, said)))

    def off(self, app, user):
        """A user of the app's own (a network without accounts): no login any more. With accounts the app's own script does it (people.py)."""
        if app in ("cloud", "paperless"):
            on = self.json((_cloud if app == "cloud" else _paperless)("off", user, user), app)["on"]
        else:
            (code, u), = self.api(("GET", "users/%s" % user))
            if code != 200:
                raise KiwiError("Forgejo has no such user any more")
            self.api(("PATCH", "admin/users/%s" % user, {"login_name": u.get("login_name") or user, "source_id": u.get("source_id") or 0, "prohibit_login": True}))
            while True:
                tokens = self.pages("users/%s/tokens" % user)[:50]
                if not tokens or any(c not in (204, 404) for c, _x in self.api(*[("DELETE", "users/%s/tokens/%d" % (user, t["id"])) for t in tokens])):
                    break
            (_code, u), = self.api(("GET", "users/%s" % user))
            on = not u.get("prohibit_login") or bool(tokens)
        if on:
            raise KiwiError("%s still lets them in" % APPS[app])


def _why(code, said):
    return str((said or {}).get("message") or code)[:120] if isinstance(said, dict) else str(code)


def said(e):
    """An error's first line without the login it came over (remote.run: "core@192.168.1.30: Forgejo does not run")."""
    return re.sub(r"^(?:error: )?\S+@[\w.:\[\]-]+: ", "", (str(e).strip().splitlines() or ["no answer"])[0])[:200] or "no answer"


def words(app, had):
    """"212 files, 1 calendar", "" for nothing."""
    n = {"cloud": (("files", "file"), ("calendars", "calendar"), ("books", "address book")), "git": (("repos", "repository"), ("orgs", "organisation")),
         "paperless": (("documents", "document"),), "immich": (("photos", "photo"),)}[app]
    counts = [(len(had[k]) if isinstance(had.get(k), (list, tuple)) else int(had.get(k) or 0), w) for k, w in n]
    return ", ".join("%d %s" % (c, w if c == 1 else "repositories" if w == "repository" else w + "s") for c, w in counts if c)


def whose(got, ids, name, names=None):
    """(the leaver's user, one of the app's own that only has the name) in an app's answer (Asker.look). With `ids` the first is the account's;
    without, the user of that name is theirs, also one that an account had: but none that an account of `names` ({id: name}, who has one now)
    signs in to. The app's own admin, which the admins share, is nobody's."""
    mine = next((u for u in got["users"] if ids and u["id"] in ids), None)
    same = next((u for u in got["users"] if u["id"] not in (ids or names or ()) and u["user"].split("@")[0].lower() == name and u["user"] != got.get("admin")
                 and not (ids and u["id"]) and (u["on"] or not ids)), None)
    return (mine, same) if ids else (same, None)


def look(machines, name, ids=(), names=None, run=None, reach=None):
    """What `name` has in each app: [{key "APP@MACHINE", machine, app, title, user, has (words), own, people [(value, label)], more, error}], only the
    apps where they have a user, or that did not answer. `ids`: their account's, () without one; `names`: {account id: name} of who has an account, for
    who may take over; None (a network without accounts): every other user of the app. `more`: how many of those are not listed. `own`: a user of
    the app's own that has their name beside the account's."""
    todo = [(m, app) for m in machines for app in PARTS if app in (m["host"].modules or [])]

    def one(x):
        m, app = x
        out = {"key": "%s@%s" % (app, m["name"]), "machine": m["name"], "app": app, "title": titles.title(app), "user": "", "has": "", "own": "", "people": [], "more": 0, "error": ""}
        try:
            got = Asker(m, run, reach).look(app, ids, name)
        except (KiwiError, OSError, ValueError, KeyError, TypeError) as e:
            return dict(out, error=said(e))
        mine, own = whose(got, ids, name, names)
        if app not in GIVES and not (mine and got["has"].get(mine["user"], {}).get("photos")):
            return None
        if mine is None and own is None:
            return None
        people = [(names[u["id"]], names[u["id"]]) for u in got["users"] if u["id"] in names and u["on"]] if names is not None else [
            (u["user"], u["user"]) for u in got["users"] if u["on"] and u["user"] != got.get("admin") and USER.fullmatch(u["user"])]
        people = sorted(p for p in people if p[0] not in (name, (mine or {}).get("user"))) if app in GIVES else []
        return dict(out, user=(mine or {}).get("user", ""), has=words(app, got["has"].get(mine["user"]) or {}) if mine else "", own=(own or {}).get("user", ""),
                    people=people[:MOST], more=max(0, len(people) - MOST))
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(todo)))) as pool:
        return [x for x in pool.map(one, todo) if x]


def hand_over(m, app, name, to, ids=(), to_ids=(), off=False, names=None, run=None, reach=None, say=util.say):
    """What `name` has in this app of this machine, to `to`. With `off` (a user of the app's own) their user there is off first; without `to` that is
    all. What came over, in words: also when an earlier try did it."""
    if app not in GIVES:
        raise KiwiError("%s has no way to hand over" % titles.title(app))
    a = Asker(m, run, reach, (ids[0] if ids else name, to_ids[0] if to_ids else to))
    got = a.look(app, tuple(ids) + tuple(to_ids), "")
    old, _own = whose(got, ids, name, names)
    new = next((u for u in got["users"] if (u["id"] in to_ids if to_ids else u["user"] == to)), None)
    if to and (new is None or not new["on"]):
        raise KiwiError("%s has no user in %s: they log in there once first" % (to, APPS[app]))
    if to and old and new["user"] == old["user"]:
        raise KiwiError("%s cannot take over from themselves" % to)
    if off and old:
        a.off(app, old["user"])
        say("%s on %s: %s has no login there any more" % (APPS[app], m["name"], name))
    if not to:
        return ""
    came = a.give(app, old["user"] if old else "", new["user"], to)
    say("%s on %s: %s" % (APPS[app], m["name"], "%s to %s" % (came, to) if came else "nothing was left to hand over"))
    return came


def users(m, app, accounts, run=None, reach=None):
    """The users of the app's own, for the question at Enable single sign-on: {connected, admin, more, users: [{user, name, has (words), how, account}]}.
    `accounts`: {id: name}. `how`: "join" (Kiwi lets an account take it over), "asks" (the app asks at the first login), "email" (it joins
    who has the same address), and `account` the one of the same name. `more`: how many are not listed. The app's own admin is no one of them: it
    stays for emergencies."""
    got = Asker(m, run, reach).look(app, (), "", own=True)
    here, out = {u["id"]: u["user"] for u in got["users"] if u["id"]}, []
    names = {n: i for i, n in accounts.items()}
    for u in got["users"]:
        if u["id"] or not u["on"] or u["user"] == got.get("admin") or u["user"] not in got["has"]:
            continue
        name = u["user"].split("@")[0].lower()
        # (Forgejo links by itself, but not any more once the account has a user of its own there)
        how = "email" if app == "immich" else "join" if app != "git" or names.get(name) in here else "asks"
        out.append({"user": u["user"], "name": u["name"], "has": words(app, got["has"][u["user"]]), "how": how, "account": name if name in names else ""})
    return {"connected": bool(got.get("connected")), "admin": got.get("admin") or "", "users": out[:MOST], "more": max(0, len(out) - MOST)}


def join(m, app, old, account, pid, run=None, reach=None, say=util.say, wait=0, sleep=time.sleep):
    """`old`, a user of the app's own, is the account's (`pid`: its id) from now on. Paperless ties them where the account has no user there yet;
    else everything goes to the account's user and the old one is off. False: the app has no single sign-on yet, so nothing was done.
    `wait`: so many seconds for it, right after the apply that brings it (the app sets it up a while after its start)."""
    if app not in GIVES:
        raise KiwiError("%s has no way to do that" % titles.title(app))
    a = Asker(m, run, reach, (old, pid))
    while True:
        try:
            got = a.look(app, (pid,), "")
        except KiwiError:                   # (it starts again just now)
            if wait <= 0:
                raise
            got = {}
        if got.get("connected") or got and app == "git" or wait <= 0:
            break
        wait -= 10
        sleep(10)
    had = next((u for u in got["users"] if u["user"] == old and not u["id"]), None)
    new = next((u for u in got["users"] if u["id"] == pid), None)
    recipient = had if app == "paperless" and new is None else new
    if recipient is not None and not recipient["on"]:
        raise KiwiError("The recipient cannot log in to %s." % APPS[app])
    if new and new["user"] == old:          # (an earlier try tied them, and was cut off before it said so)
        return True
    if had is None or old == got.get("admin"):
        raise KiwiError("%s has no user %s of its own%s" % (APPS[app], old, " but its admin, which stays for emergencies" if had else ""))
    if app != "git" and not got.get("connected"):
        return False
    if new is None and app == "git":
        raise KiwiError("%s has no user in Forgejo yet: Forgejo asks to link %s at the first login" % (account, old))
    if new is None and app == "paperless":
        if a.json(_paperless("tie", old, pid), app)["user"] != old:
            raise KiwiError("Paperless did not take the account")
        say("%s on %s: the user %s is %s's account now" % (APPS[app], m["name"], old, account))
        return True
    to = new["user"] if new else a.json(_cloud("make", pid, had["name"] if had["name"] != old else account), app)["user"]
    came = a.give(app, old, to, account)
    a.off(app, old)
    say("%s on %s: %s to %s. The user %s is off" % (APPS[app], m["name"], came or "nothing", account, old))
    return True
