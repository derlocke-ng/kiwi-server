"""Who takes over (backlog 742): what somebody who leaves owns in Nextcloud, Forgejo and Paperless, given to somebody else there,
before their access ends (offboard.py).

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

Nothing is deleted. A hand-over may be cut off anywhere and started again: it goes on with what is left, two at a time wait for each
other on the machine, and it is done only when a look afterwards finds nothing left that should have moved, and finds it at the other one."""
import json
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor

from . import erase, remote, titles, util
from .util import KiwiError

GIVES = ("cloud", "git", "paperless")           # Kiwi hands over here
PARTS = GIVES + ("immich",)                     # ...and looks here whether they have something
BY_HAND = {"immich": "no transfer in Immich", "vault": "Give their organisations a new owner"}
APPS = {"cloud": "Nextcloud", "git": "Forgejo", "paperless": "Paperless", "immich": "Immich", "vault": "Vaultwarden"}
USER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")          # an app's user name, as far as one is taken from an app's answer
PAIR = re.compile(r"(%s)=(%s|-)" % (USER.pattern, USER.pattern))      # USER=ACCOUNT: whose the app's own user is from now on
KEY = re.compile(r"([a-z][a-z0-9-]{0,40})@([a-z0-9][a-z0-9-]{0,62})")     # APP@MACHINE, as in `accounts erase --only`
MOST = 5000                     # users of one app that are read at most

# In Nextcloud's container as www-data: `look` says every user and what the ones named (LEAVER ids, then a name) have; `calendars FROM TO`
# moves and copies; both answer with one line of JSON after "KIWI ". Its own classes, so its own rules: the ones occ calls
CLOUD_PHP = r'''<?php
require "/var/www/html/lib/base.php";
\OC_App::loadApps();
use OCP\Server;
[$op, $a, $b] = array_pad(explode("\n", getenv("KIWI_IN")), 3, "");
$people = Server::get(\OCP\IUserManager::class);
$db = Server::get(\OCP\IDBConnection::class);
$one = function ($sql, $with) use ($db) { $r = $db->executeQuery($sql, $with); $x = $r->fetchAll(); $r->closeCursor(); return $x; };
$P = "principals/users/";
$has = function ($uid) use ($one, $P) {
    $files = $one("SELECT count(*) AS n FROM *PREFIX*filecache f JOIN *PREFIX*storages s ON s.numeric_id = f.storage JOIN *PREFIX*mimetypes m ON m.id = f.mimetype"
        . " WHERE s.id IN (?, ?) AND f.path LIKE 'files/%' AND m.mimetype <> 'httpd/unix-directory'", ["home::" . $uid, "object::user:" . $uid]);
    $cals = $one("SELECT c.id, c.uri, c.displayname, (SELECT count(*) FROM *PREFIX*calendarobjects o WHERE o.calendarid = c.id AND o.calendartype = 0"
        . " AND o.deleted_at IS NULL) AS n FROM *PREFIX*calendars c WHERE c.principaluri = ? AND c.deleted_at IS NULL AND c.uri <> 'contact_birthdays' ORDER BY c.id", [$P . $uid]);
    $books = $one("SELECT b.id, b.uri, b.displayname, (SELECT count(*) FROM *PREFIX*cards c WHERE c.addressbookid = b.id) AS n"
        . " FROM *PREFIX*addressbooks b WHERE b.principaluri = ? ORDER BY b.id", [$P . $uid]);
    $full = fn($l) => array_values(array_filter($l, fn($x) => (int)$x["n"] > 0));
    // (an address book stays where it is when somebody gets its copy: one with a whole copy is handed over)
    $given = function ($b) use ($one, $uid) {
        $copies = $one("SELECT (SELECT count(*) FROM *PREFIX*cards c WHERE c.addressbookid = b.id) AS n FROM *PREFIX*addressbooks b WHERE b.uri = ?",
            ["kiwi-" . substr(hash("sha256", $uid), 0, 8) . "-" . $b["uri"]]);
        return count(array_filter($copies, fn($x) => (int)$x["n"] >= (int)$b["n"])) > 0;
    };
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
        if (count($users) < 5000) $users[] = ["user" => $uid, "id" => $sso ? $uid : "", "name" => $u->getDisplayName(), "on" => $u->isEnabled()];
        if (in_array($uid, $mine, true) || ($b === "own" && !$sso && count($had) < 200)) { $h = $has($uid); $had[$uid] = ["files" => $h["files"], "calendars" => count($h["calendars"]), "books" => count($h["books"])]; }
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
$from = $people->get($a); $to = $people->get($b);
if ($from === null || $to === null) { fwrite(STDERR, "Nextcloud has no such user any more\n"); exit(1); }
if ($op === "off") {                    // (a user of Nextcloud's own: off, its sessions and app passwords gone; as people/cloud.sh does it)
    $from->setEnabled(false);
    $tokens = Server::get(\OC\Authentication\Token\IProvider::class);
    foreach ($tokens->getTokenByUser($a) as $t) $tokens->invalidateTokenById($a, $t->getId());
    echo "KIWI ", json_encode(["on" => $people->get($a)->isEnabled()]), "\n";
    exit(0);
}
if ($op !== "calendars") exit(2);
$cal = Server::get(\OCA\DAV\CalDAV\CalDavBackend::class); $card = Server::get(\OCA\DAV\CardDAV\CardDavBackend::class);
$who = $from->getDisplayName(); $mark = substr(hash("sha256", $a), 0, 8);
$free = function ($uri, $there) use ($mark) { return $there($uri) ? $uri . "-" . $mark : $uri; };
$left = [];
foreach ($has($a)["calendars"] as $c) {
    $uri = $free($c["uri"], fn($u) => $cal->getCalendarByUri($P . $b, $u) !== null);
    // (one of the same name from a run before, or the bin of the new owner: another number)
    for ($i = 2; $cal->getCalendarByUri($P . $b, $uri) !== null && $i < 50; $i++) $uri = $c["uri"] . "-" . $mark . "-" . $i;
    $cal->moveCalendar($c["uri"], $P . $a, $P . $b, $uri);
    if ($uri !== $c["uri"]) {
        $patch = new \Sabre\DAV\PropPatch(["{DAV:}displayname" => trim($c["displayname"] . " (" . $who . ")")]);
        $cal->updateCalendar((int)$c["id"], $patch); $patch->commit();
    }
    $now = $cal->getCalendarByUri($P . $b, $uri);
    if ($now === null || (int)$now["id"] !== (int)$c["id"]) { $left[] = $c["uri"]; continue; }
    // (it was shared with who owns it now: they would see it twice)
    $db->executeStatement("DELETE FROM *PREFIX*dav_shares WHERE resourceid = ? AND type = 'calendar' AND principaluri = ?", [(int)$c["id"], $P . $b]);
}
foreach ($has($a)["books"] as $k) {
    $uri = "kiwi-" . $mark . "-" . $k["uri"];
    $new = $card->getAddressBooksByUri($P . $b, $uri);
    if ($new === null) {
        $card->createAddressBook($P . $b, $uri, ["{DAV:}displayname" => trim($k["displayname"] . " (" . $who . ")")]);
        $new = $card->getAddressBooksByUri($P . $b, $uri);
    }
    if ($new === null) { $left[] = $k["uri"]; continue; }
    $there = array_column($card->getCards((int)$new["id"]), "uri", "uri");
    foreach ($card->getCards((int)$k["id"]) as $x) {
        if (isset($there[$x["uri"]])) continue;
        $data = $x["carddata"]; if (is_resource($data)) $data = stream_get_contents($data);
        $card->createCard((int)$new["id"], $x["uri"], $data);
    }
    $n = count($card->getCards((int)$new["id"]));
    if ($n < (int)$k["n"]) $left[] = $k["uri"];
}
$h = $has($a);
echo "KIWI ", json_encode(["left" => $left, "files" => $h["files"], "calendars" => count($h["calendars"])]), "\n";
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
import json, os
from django.contrib.auth.models import User
from django.db import transaction
from documents.models import Correspondent, Document, DocumentType, ShareLink, StoragePath, Tag
from guardian.shortcuts import get_objects_for_user     # noqa: F401 (Paperless without its permissions is none this knows)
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
    shown = User.objects.exclude(username__in=("consumer", "AnonymousUser")).order_by("id")[:5000]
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
    u.is_active = False
    u.set_unusable_password()
    u.save()
    Token.objects.filter(user=u).delete()
    say({"on": User.objects.get(username=a).is_active})
elif op == "give":
    old, new = User.objects.get(username=a), User.objects.get(username=b)
    ids = list(docs.filter(owner=old).values_list("id", flat=True))
    kinds = [ShareLink, Tag, Correspondent, DocumentType, StoragePath]
    try:
        from documents.models import ShareLinkBundle
        kinds.append(ShareLinkBundle)
    except ImportError:
        pass
    with transaction.atomic():
        docs.filter(id__in=ids).update(owner=new)
        for kind in kinds:
            # (a tag of that name may be the new owner's already: that one stays the old owner's, the documents keep it)
            names = set(kind.objects.filter(owner=new).values_list("name", flat=True)) if hasattr(kind, "name") else set()
            for x in kind.objects.filter(owner=old):
                if not names or x.name not in names:
                    kind.objects.filter(pk=x.pk).update(owner=new)
    if ids:                     # (who may see a document is in the search index too)
        from documents.tasks import bulk_update_documents
        bulk_update_documents.delay(document_ids=ids)
    say({"left": docs.filter(owner=old).count(), "came": docs.filter(id__in=ids, owner=new).count(), "moved": len(ids)})
'''


def _in(*lines):
    return shlex.quote("\n".join(lines))


def _cloud(op, *args):
    return ('up nextcloud-aio-nextcloud || { echo "Nextcloud does not run" >&2; exit 1; }\n'
            "$rt exec -i --user 33 -e KIWI_IN=%s nextcloud-aio-nextcloud php <<'KIWIPHP'\n%sKIWIPHP\n" % (_in(op, *args), CLOUD_PHP))


def _paperless(op, *args):
    return ('up "$p-paperless" || { echo "Paperless does not run" >&2; exit 1; }\n'
            '$rt exec -e KIWI_IN=%s --user paperless -w /usr/src/paperless/src "$p-paperless" python3 manage.py shell -v 0 -c %s\n'
            % (_in(op, *args), shlex.quote(PAPERLESS_PY)))


def _forgejo(calls):
    lines = "".join("%s %s%s\n" % (m, path, " " + json.dumps(body[0]) if body else "") for m, path, *body in calls)
    return ('up "$p-git" || { echo "Forgejo does not run" >&2; exit 1; }\n'
            "$rt exec -i \"$p-git\" sh -c %s <<'KIWIAPI'\n%sKIWIAPI\n" % (shlex.quote(FORGEJO_SH), lines))


class Asker:
    """The apps of one machine (`m`: erase.machine), asked over SSH."""

    def __init__(self, m, run=None, reach=None):
        self.m, self.run, self.reach = m, run or remote.run, reach or remote.reach

    def said(self, script, timeout=300):
        return self.run(self.reach(self.m["host"], None), erase._head(self.m, "") + script, timeout=timeout).decode(errors="replace")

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
        """Every entry of one of its lists."""
        out, page = [], 1
        while page <= MOST // 50:
            (code, got), = self.api(("GET", "%s%slimit=50&page=%d" % (path, "&" if "?" in path else "?", page)))
            if code != 200 or not isinstance(got, list):
                raise KiwiError("Forgejo answered %d" % code)
            out += got
            if len(got) < 50:
                break
            page += 1
        return out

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
        return {"repos": [str(r["name"]) for r in repos if str((r.get("owner") or {}).get("login")).lower() == user.lower()], "orgs": self.alone(user)}

    def alone(self, user):
        """[(organisation, its owners' team)] whose only owner this user is."""
        out = []
        for o in self.pages("users/%s/orgs" % user):
            org = str(o.get("name") or o.get("username"))
            team = next((t for t in self.pages("orgs/%s/teams" % org) if t.get("name") == "Owners"), None)
            if team and [str(x.get("login")).lower() for x in self.pages("teams/%d/members" % team["id"])] == [user.lower()]:
                out.append((org, int(team["id"])))
        return out

    # ---- done ----
    def give(self, app, old, new):
        """Everything of `old` to `new`, looked at afterwards. What came over, in words; KiwiError when something is left."""
        if app == "cloud":
            return self.cloud_give(old, new)
        if app == "git":
            return self.git_give(old, new)
        got = self.json(_paperless("give", old, new), app, 1800)
        if got["left"] or got["came"] != got["moved"]:
            raise KiwiError("%d of %d documents did not change their owner" % (got["left"] + got["moved"] - got["came"], got["moved"]))
        return words("paperless", {"documents": got["moved"]})

    def cloud_give(self, old, new):
        had = self.json(_cloud("look", old), "cloud")["has"].get(old)
        if had is None:
            raise KiwiError("Nextcloud has no such user any more")
        if had["files"]:
            # (a unit of the machine's own: a cut connection, or a control node that restarts, does not stop it between the files and their
            # shares; whoever comes again waits for it)
            self.said('up nextcloud-aio-nextcloud || { echo "Nextcloud does not run" >&2; exit 1; }\n'
                      "u=kiwi-hand-over-cloud; c=$(command -v \"$rt\")\n"
                      'if systemctl is-active -q "$u"; then while systemctl is-active -q "$u"; do sleep 2; done; exit 0; fi\n'
                      'systemctl reset-failed "$u" 2>/dev/null || :\n'
                      'out=$(systemd-run -q --collect --wait --pipe --unit "$u" "$c" exec --user 33 nextcloud-aio-nextcloud php -d memory_limit=-1 /var/www/html/occ '
                      'files:transfer-ownership --no-interaction %s %s 2>&1 </dev/null) || { printf "%%s\\n" "$out" | grep . | tail -n 1 >&2; exit 1; }\n'
                      % (shlex.quote(old), shlex.quote(new)), 6 * 3600)
        got = self.json(_cloud("calendars", old, new), "cloud", 1800)
        if got["files"]:
            raise KiwiError("%s of theirs %s still there" % (erase._plural(got["files"], "file"), "is" if got["files"] == 1 else "are"))
        if got["left"] or got["calendars"]:
            raise KiwiError("not handed over: %s" % ", ".join(str(x)[:40] for x in got["left"][:3] or ["a calendar"]))
        return words("cloud", had)

    def git_give(self, old, new):
        had = self.git_has(old)
        for org, team in had["orgs"]:
            (code, _said), = self.api(("PUT", "teams/%d/members/%s" % (team, new)))
            if code not in (200, 201, 204):
                raise KiwiError("the organisation %s did not take the new owner (%d)" % (org, code))
        for repo in had["repos"]:
            (code, said), = self.api(("POST", "repos/%s/%s/transfer" % (old, repo), {"new_owner": new}))
            if code in (409, 422):              # (the new owner has one of that name: this one gets the old owner's after it)
                other = "%s-%s" % (repo, old)
                self.api(("PATCH", "repos/%s/%s" % (old, repo), {"name": other}))
                repo = other
                (code, said), = self.api(("POST", "repos/%s/%s/transfer" % (old, repo), {"new_owner": new}))
            (there, now), = self.api(("GET", "repos/%s/%s" % (new, repo)))
            if there != 200 or str(((now or {}).get("owner") or {}).get("login")).lower() != new.lower():
                raise KiwiError("%s did not move: %s" % (repo, str((said or {}).get("message") or code)[:120]))
        left = self.git_has(old)
        if left["repos"] or left["orgs"]:
            raise KiwiError("%s of theirs left" % words("git", left))
        return words("git", had)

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


def said(e):
    """An error's first line without the login it came over (remote.run: "core@192.168.1.30: Forgejo does not run")."""
    return re.sub(r"^(?:error: )?\S+@[\w.:\[\]-]+: ", "", (str(e).strip().splitlines() or ["no answer"])[0])[:200] or "no answer"


def words(app, had):
    """"212 files, 1 calendar", "" for nothing."""
    n = {"cloud": (("files", "file"), ("calendars", "calendar"), ("books", "address book")), "git": (("repos", "repository"), ("orgs", "organisation")),
         "paperless": (("documents", "document"),), "immich": (("photos", "photo"),)}[app]
    counts = [(len(had[k]) if isinstance(had.get(k), (list, tuple)) else int(had.get(k) or 0), w) for k, w in n]
    return ", ".join("%d %s" % (c, w if c == 1 else "repositories" if w == "repository" else w + "s") for c, w in counts if c)


def whose(got, ids, name, admin=""):
    """(the leaver's user, one of the app's own that only has the name) in an app's answer (Asker.look). With `ids` the first is the account's;
    without (a network without accounts) the user of that name is theirs, also one that an account had. The app's own admin, which the admins
    share, is nobody's."""
    mine = next((u for u in got["users"] if ids and u["id"] in ids), None)
    same = next((u for u in got["users"] if not (ids and u["id"]) and u["user"].split("@")[0].lower() == name and u["user"] != (got.get("admin") or admin)
                 and (u["on"] or not ids)), None)
    return (mine, same) if ids else (same, None)


def look(machines, name, ids=(), names=None, run=None, reach=None):
    """What `name` has in each app: [{key "APP@MACHINE", machine, app, title, user, has (words), own, people [(value, label)], error}], only the apps where
    they have a user, or that did not answer. `ids`: their account's, () without accounts; `names`: {account id: name} of who may take over,
    None: every other user of the app. `own`: a user of the app's own that has their name beside the account's."""
    todo = [(m, app) for m in machines for app in PARTS if app in (m["host"].modules or [])]

    def one(x):
        m, app = x
        out = {"key": "%s@%s" % (app, m["name"]), "machine": m["name"], "app": app, "title": titles.title(app), "user": "", "has": "", "own": "", "people": [], "error": ""}
        try:
            got = Asker(m, run, reach).look(app, ids, name)
        except (KiwiError, OSError, ValueError, KeyError, TypeError) as e:
            return dict(out, error=said(e))
        mine, own = whose(got, ids, name)
        if app not in GIVES and not (mine and got["has"].get(mine["user"], {}).get("photos")):
            return None
        if mine is None and own is None:
            return None
        people = [(names[u["id"]], names[u["id"]]) for u in got["users"] if u["id"] in names and u["on"]] if names is not None else [
            (u["user"], u["user"]) for u in got["users"] if u["on"] and USER.fullmatch(u["user"])]
        return dict(out, user=(mine or {}).get("user", ""), has=words(app, got["has"].get(mine["user"]) or {}) if mine else "", own=(own or {}).get("user", ""),
                    people=sorted(p for p in people if p[0] not in (name, (mine or {}).get("user"))) if app in GIVES else [])
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(todo)))) as pool:
        return [x for x in pool.map(one, todo) if x]


def hand_over(m, app, name, to, ids=(), to_ids=(), off=False, run=None, reach=None, say=util.say):
    """What `name` has in this app of this machine, to `to`; then, with `off`, their user there is off (a network without accounts). Without `to`:
    only the second. What came over, in words."""
    if app not in GIVES:
        raise KiwiError("%s has no way to hand over" % titles.title(app))
    a = Asker(m, run, reach)
    got = a.look(app, tuple(ids) + tuple(to_ids), "")
    old, _own = whose(got, ids, name)
    came = ""
    if old is None:
        say("%s on %s: no user of %s there" % (APPS[app], m["name"], name))
        return came
    if to:
        new = next((u for u in got["users"] if (u["id"] in to_ids if to_ids else u["user"] == to)), None)
        if new is None or not new["on"]:
            raise KiwiError("%s has no user in %s: they log in there once first" % (to, APPS[app]))
        if new["user"] == old["user"]:
            raise KiwiError("%s cannot take over from themselves" % to)
        came = a.give(app, old["user"], new["user"])
        say("%s on %s: %s" % (APPS[app], m["name"], "%s to %s" % (came, to) if came else "nothing was left to hand over"))
    if off:
        a.off(app, old["user"])
        say("%s on %s: %s has no login there any more" % (APPS[app], m["name"], name))
    return came


def users(m, app, accounts, run=None, reach=None):
    """The users of the app's own, for the question at Enable single sign-on: {connected, admin, users: [{user, name, has (words), how, account}]}.
    `accounts`: {id: name}. `how`: "join" (Kiwi lets an account take it over), "asks" (the app asks at the first login), "email" (it joins
    who has the same address), and `account` the one of the same name. The app's own admin is no one of them: it stays for emergencies."""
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
    return {"connected": bool(got.get("connected")), "admin": got.get("admin") or "", "users": out}


def join(m, app, old, account, pid, run=None, reach=None, say=util.say, wait=0, sleep=time.sleep):
    """`old`, a user of the app's own, is the account's (`pid`: its id) from now on. Paperless ties them where the account has no user there yet;
    else everything goes to the account's user and the old one is off. False: the app has no single sign-on yet, so nothing was done.
    `wait`: so many seconds for it, right after the apply that brings it (the app sets it up a while after its start)."""
    if app not in GIVES:
        raise KiwiError("%s has no way to do that" % titles.title(app))
    a = Asker(m, run, reach)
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
    came = a.give(app, old, to)
    a.off(app, old)
    say("%s on %s: %s to %s. The user %s is off" % (APPS[app], m["name"], came or "nothing", account, old))
    return True
