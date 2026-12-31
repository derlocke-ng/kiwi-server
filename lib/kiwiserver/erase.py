"""A person erased in every part that knows them (GDPR Art. 17; docs/design/compliance.md,
proposal 8).

First the list (`where`): each part on each machine is asked whether it knows the account's
name, and what it keeps of them. Then `erase`: the chosen parts delete what they keep, and
the accounts part deletes the account. The account goes last, and only when no part failed:
an erase that stopped half way is run again for the same name.

Whose data it is goes by the account's id, never by a name or an address (`whose`, the one rule, which export.py
reads too). The accounts are asked for the ids first. They note the name and the id of a deleted account, so its
data is found afterwards too. The note goes when none of the apps that know people by it keeps anything.

Not chosen by themselves:
- a part with documents under a legal duty to keep them (Art. 17(3)(b)): Paperless always,
  Nextcloud when its company settings are on. The list says "kept: retention duty";
- what has no id of the account: a Jabber address, a request at Jabber's sign-up page, an app's own user, and a
  user of another account that has the name or the address still. It may be someone else;
- a Forgejo user who owns organisations alone: erasing them purges those organisations with all
  their repositories. The row names them, and its key carries a mark of them, so a tick given to
  other organisations (or to none) never purges these.

Each part is asked in its own containers, the way its own scripts do (kiwi-modules'
cloud-accounts.sh, paperless-accounts.sh, immich-accounts.sh, git's start.sh). Nothing of the
person is written here beyond the account's name."""
import concurrent.futures
import hashlib
import json
import re
import shlex
import time

from . import people as peoplemod, remote, titles, util
from .util import KiwiError

NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")                          # accounts.sh's rule for a name
# a part on a machine, with what of it when a part has several rows: cloud@papaya, xmpp:jabber.papaya.home@papaya
KEY = re.compile(r"^[a-z][a-z0-9-]{0,40}(:[a-z0-9][a-z0-9.-]{0,252})?@[a-z0-9][a-z0-9-]{0,62}$")
# a part is named by its module's title (module.yaml, titles.py); these two are a part's sign-up pages
PAGES = {"signup": "Sign-up page", "xmpp-join": "XMPP's sign-up page"}
PARTS = ("cloud", "paperless", "immich", "git", "xmpp", "vault")       # the parts that keep a person's data
# the apps that may keep something of a person and are not asked here: what a person does there (docs/companies.md: nothing says
# "everywhere" that is not). Vaultwarden's users only its admin page lists, with its admin token
BY_HAND = {"vault": "its admin page shows their user and deletes it",
           "opencloud": "not asked: its admin settings show their user and delete it"}
BY_HAND.update({p: "not asked: look in the app whether it keeps something of them" for p in (
    "firefox-sync", "authenticator", "paste", "nostr-relay", "btcpay")})
ASKED = tuple(p for p in PARTS if p not in BY_HAND)
OWN = ("xmpp", "xmpp-join")             # kept apart from the accounts: one not asked keeps no account back
KEEP = {"daily": 7, "weekly": 4, "monthly": 6, "yearly": 0}            # backup-server's defaults (backup.KEEP)
IDS = ("cloud", "git", "immich", "paperless")       # the apps that know people by the account's id
BY_ID = IDS + ("signup",)       # and with the sign-up page, whose requests wait while the ids are not known
UID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
WHY = {"retention": "retention duty", "own": "a user of its own with the same name", "earlier": "an earlier account of that name",
       "other": "another account's", "shared": "several accounts had that name", "denied": "denied, so no account came of it",
       "orgs": "owns organisations alone: hand them over in Forgejo, or tick it to purge them too"}

# the sign-up pages (kiwi-server signup) keep each request with its name and the person's words:
# found, and with "forget STATE" those of that state taken out. The page reads its file at every step, so it keeps no old copy.
# "show": those an account came of as JSON for their data (export.py), without the link that sets their password
# and the digest of their code. One that waits is nobody's: whoever asked has only written a name
SIGNUP_PY = r'''
import json, os, sys, time
p, name = "/state/signup.json", os.environ["KIWI_NAME"]
try:
    st = json.load(open(p))
except (OSError, ValueError):
    st = {}
mine = [r for r in st.get("requests") or [] if r.get("name") == name]
came = [r for r in mine if r.get("state") == "accepted"]
if sys.argv[1:] == ["show"]:
    shown = [dict({k: r[k] for k in ("name", "why", "state", "page") if r.get(k) not in (None, "")},
                  **{k: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(r[k])) for k in ("at", "answered")
                     if isinstance(r.get(k), (int, float)) and r[k]}) for r in came]
    print("KIWI-REQUESTS " + json.dumps(shown))
if mine and sys.argv[1:2] == ["forget"] and sys.argv[2:] in (["accepted"], ["denied"]):
    st["requests"] = [r for r in st["requests"] if r.get("name") != name or r.get("state") != sys.argv[2]]
    tmp = p + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(st, fh, indent=1)
        fh.flush()
        os.fsync(fh.fileno())           # on the disk before it takes the list's place (a power cut)
    os.replace(tmp, p)
for state in ("accepted", "denied", "waiting"):
    print("KIWI-SIGNUP %s %d" % (state, len([r for r in mine if r.get("state") == state])))
'''

# Paperless: the users whose sign-in (django-allauth's social account) has one of the ids, and those with the name or the
# address: [{id, uids, documents}], with how many documents they own, the trash's too
PAPERLESS_FIND = r'''
import json, os
from django.contrib.auth.models import User
from django.db.models import Q
from documents.models import Document
name, mail, ids = os.environ["KIWI_NAME"], os.environ["KIWI_MAIL"], os.environ["KIWI_IDS"].split()
docs = getattr(Document, "global_objects", Document.objects)
fit = Q(username=name) | Q(email__iexact=mail)
try:
    from allauth.socialaccount.models import SocialAccount
    signins = SocialAccount.objects.filter(provider="accounts")
    fit |= Q(id__in=list(signins.filter(uid__in=ids).values_list("user_id", flat=True)))
except ImportError:
    signins = None
print("KIWI " + json.dumps([{"id": u.id, "documents": docs.filter(owner=u).count(),
                             "uids": list(signins.filter(user=u).values_list("uid", flat=True)) if signins is not None else []}
                            for u in User.objects.filter(fit).order_by("id")]))
'''
# ...and erased: their documents to the trash and out of it with the ones there already (files and
# all), then the user
PAPERLESS_ERASE = r'''
import json, os
from django.contrib.auth.models import User
from documents.models import Document
u = User.objects.get(id=int(os.environ["KIWI_REF"]))
ids = list(getattr(Document, "global_objects", Document.objects).filter(owner=u).values_list("id", flat=True))
Document.objects.filter(owner=u).delete()
try:
    from documents.tasks import empty_trash
except ImportError:             # a Paperless without a trash: delete() was the end already
    empty_trash = None
if empty_trash and ids:
    empty_trash(ids)
u.delete()
print("KIWI " + json.dumps({"documents": len(ids)}))
'''

# Forgejo, in its container: the users with this name or one of the ids (KIWI-GIT and its API's JSON), and of each the
# organisations whose owners they are alone (KIWI-ORG USER ORGANISATION). `--purge` deletes
# those with all their repositories (services/user: DeleteOrganization). Asked of its API as its
# admin; the password stays inside the container and reaches curl on its input, as start.sh does it
FORGEJO_USERS = r'''
[ -n "${KIWI_ADMIN_USER:-}" ] && [ -n "${KIWI_ADMIN_PASSWORD:-}" ] ||
    { echo "Forgejo's admin has no password in its settings: its users could not be asked" >&2; exit 1; }
pw=$(printf '%s' "$KIWI_ADMIN_PASSWORD" | sed 's/[\\"]/\\&/g')
api() { printf 'user = "%s:%s"\n' "$KIWI_ADMIN_USER" "$pw" | curl -fsS -K - "http://127.0.0.1:3000/api/v1/$1"; }
said=$(printf 'user = "%s:%s"\n' "$KIWI_ADMIN_USER" "$pw" | curl -sS -w '\n%{http_code}' -K - "http://127.0.0.1:3000/api/v1/users/$1") || exit 1
case $said in           # (a name that is somebody's old one: a redirect to who has it now)
*200) users=$(printf '%s' "$said" | sed '$d') ;;
*404|*301|*307) users= ;;
*) echo "Forgejo answered $(printf '%s' "$said" | tail -n 1)" >&2; exit 1 ;;
esac
[ -z "$users" ] || printf 'KIWI-GIT %s\n' "$users"
shift
for id; do
    got=$(api "admin/users?login_name=$id") || exit 1
    printf 'KIWI-GIT %s\n' "$got"
    users="$users $got"
done
for user in $(printf '%s' "$users" | grep -o '"login":"[^"]*"' | cut -d'"' -f4 | sort -u); do
page=1
while [ "$page" -le 20 ]; do
    got=$(api "users/$user/orgs?limit=50&page=$page") || exit 1
    orgs=$(printf '%s' "$got" | grep -o '"name":"[^"]*"' | cut -d'"' -f4)
    [ -n "$orgs" ] || break
    for o in $orgs; do
        t=$(api "orgs/$o/teams?limit=50") || exit 1
        # one team a line; the owners' team is the one named Owners (its organisation's own name comes later)
        id=$(printf '%s' "$t" | awk '{ gsub(/[}],[{]"id":/, "}\n{\"id\":"); k = split($0, l, "\n")
            for (i = 1; i <= k; i++) if (match(l[i], /^\[?[{]"id":[0-9]+,"name":"Owners"[,}]/)) {
                s = substr(l[i], 1, RLENGTH); gsub(/[^0-9]/, "", s); print s; exit } }')
        [ -n "$id" ] || continue
        m=$(api "teams/$id/members?limit=50") || exit 1
        printf '%s' "$m" | grep -o '"login":"[^"]*"' | cut -d'"' -f4 | grep -qvix "$user" || echo "KIWI-ORG $user $o"
    done
    page=$((page + 1))
done
done
'''


def _head(m, name):
    """The start of every script: the container tool, the person's name, the stack's prefix."""
    return ("rt=%s\nname=%s\np=%s\n"
            'up() { [ "$($rt container inspect -f "{{.State.Running}}" "$1" 2>/dev/null)" = true ]; }\n'
            % (shlex.quote(m["runtime"]), shlex.quote(name), shlex.quote(m["prefix"])))


def _size(n):
    n = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%d %s" % (n, unit) if unit == "bytes" else "%.1f %s" % (n, unit)
        n /= 1024


def _payload(out, tag="KIWI "):
    """The JSON after the last line that starts with `tag`; None without one."""
    lines = [x[len(tag):] for x in out.splitlines() if x.startswith(tag)]
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except ValueError:
        raise KiwiError("its answer could not be read")


def _mail(name, m):
    """The address the accounts give a person (accounts.sh create): what Immich, Paperless and Forgejo got."""
    return "%s@%s" % (name, m.get("id_host") or "")


def ids_script(m, name):
    return find_script("accounts", m, name) + 'e=$(sh "$S" earlier "$name") || exit 1\nprintf "KIWI-EARLIER %s\\n" "$e"\n'


def ids(accounts, name, run, reach, ssh=None, off=None, emails=None):
    """The ids of the accounts that have or had this name: [{id, until}], the one that is there now first (until ""), and
    who has an account now: {id: name}. An id that an account has now is no deleted one's, whatever is noted: a deletion
    that was refused or cut off leaves its note. `off`: a set, which gets the ids of the disabled accounts.
    `emails`: the primary email address of each account by name, from the same answer."""
    out = run(reach(accounts["host"], ssh), ids_script(accounts, name), timeout=240).decode(errors="replace")
    people, before = _payload(out, "KIWI-LIST "), _payload(out, "KIWI-EARLIER ")
    if people == []:                            # (accounts.sh says so when Kanidm's list fails too)
        raise KiwiError("the accounts listed nobody, so whether the account is there is not known")
    if people is None or before is None:
        raise KiwiError("the accounts did not say the person's id")
    now = {}
    for p in people:
        p = p.get("attrs") if isinstance(p.get("attrs"), dict) else p
        now.update({str(x): str((p.get("name") or [""])[0]) for x in p.get("uuid") or []})
        if emails is not None and p.get("name"):
            user = p["name"][0]
            mail = p.get("mail") or [_mail(user, accounts)]
            emails[user] = mail if isinstance(mail, str) else mail[0]
        if off is not None and peoplemod.expired(p, time.time()):
            off.update(str(x) for x in p.get("uuid") or [])
        if name in (p.get("name") or []) and not p.get("uuid"):
            raise KiwiError("the accounts did not say the person's id")
    got = [{"id": i, "until": ""} for i, n in now.items() if n == name]
    got += [{"id": str(x.get("id")), "until": str(x.get("until") or "")} for x in reversed(before.get("earlier") or [])
            if str(x.get("id")) not in now]
    if any(not UID.match(x["id"]) for x in got):
        raise KiwiError("the accounts gave an id that is none")
    return got, now


def with_ids(machines, accounts, name, run, reach, ssh=None):
    """The machines, each with the person's ids and who has an account now (`ids`), or why they are not known (`ids_error`)."""
    if all("ids" in m for m in machines):
        return machines             # (asked before)
    try:
        if accounts is None:
            raise KiwiError("no accounts app to ask for the person's id")
        got, now = ids(accounts, name, run, reach, ssh)
        more = {"ids": got, "names": now}
    except KiwiError as e:
        more = {"ids": [], "names": {}, "ids_error": str(e)}
    return [dict(m, **more) for m in machines]


# ---- whose data it is: the one rule ----------------------------------------------------------------
# Erase and export act on an account's id, never on a name or an address: a name goes to somebody else, and an address
# stays with who had it. What an app keeps is
#   theirs    its id is the one that is meant: the account with this name now; without one, the only deleted account that had
#             it (two deleted ones: nobody can say which is meant, so none is)
#   earlier   a deleted account's that had this name, and is not meant
#   other     another account's, which has only the name or the address: a colleague who was renamed, say
#   own       without an id, so whose it is, is not known: an app's own user, an XMPP address. Its label says so, whatever
#             else the row says (a duty to keep it, say)
# Theirs alone is ticked by itself (but for a duty to keep it) and exported. The rest is shown, and erased only when
# somebody ticks that very row: its key names the user, never "the one with that name".
# A request at a sign-up page has no id either. One that waits is nobody's, and is answered on the page and not erased by a
# name; one that was accepted is theirs while only one account ever had the name.
def meant(m):
    """The id of the account that is meant, "" when none is or nobody can say which."""
    now = [x["id"] for x in m["ids"] if not x["until"]]
    return now[0] if now else m["ids"][0]["id"] if len(m["ids"]) == 1 else ""


def whose(part, user, m):
    """One user an app keeps ({ref, id}: `id` of their sign-in, "" for a user of the app's own) by the rule above: {kind,
    theirs, why, sub, label}. `sub` tells the rows of an app apart, and is made of the id."""
    x = next((x for x in m["ids"] if x["id"] == user["id"]), None)
    if not user["id"]:
        return {"kind": "own", "theirs": False, "why": "own", "sub": "own-" + _mark(user["ref"]), "label": unknown(part)}
    # (Forgejo's user of another login source has an id of another kind there, an LDAP name: as it is it makes no key)
    got = {"theirs": user["id"] == meant(m), "why": "", "sub": user["id"][:8] if UID.match(user["id"]) else "id-" + _mark(user["id"]),
           "label": label(part)}
    if x is None:
        who = m.get("names", {}).get(user["id"])
        got.update(why="other", label="%s, %s" % (label(part), "account " + who if who else "another account"))
    elif x["until"]:
        got.update(why="" if got["theirs"] else "earlier", label="%s, account until %s" % (label(part), x["until"]))
    if user.get("several"):         # (two sign-ins: this one user is also somebody else's)
        got["sub"] += "-" + _mark(user["ref"])
    return dict(got, kind="theirs" if got["theirs"] else got["why"])


def _paperless_ref(ref):
    try:
        return str(int(ref))
    except (TypeError, ValueError, OverflowError):
        raise KiwiError("%r is not a Paperless user ID." % (ref,)) from None


def users(part, out, name, m):
    """The users an app of IDS keeps for the ids, the name and the address, from its answer to find_script: [{ref, id, ...}]."""
    lines = out.splitlines()
    if "KIWI-DOWN" in lines:
        raise KiwiError("%s does not run there" % label(part))
    mine = {x["id"] for x in m["ids"]}
    if part == "cloud":
        if "KIWI-END" not in lines:
            raise KiwiError("Nextcloud did not answer")
        got = [x[len("KIWI-USER "):].split(" ", 1) for x in lines if x.startswith("KIWI-USER ")]
        return [{"ref": uid, "id": uid if uid in mine else "", "info": _payload("KIWI " + info) or {}} for uid, info in got]
    if part == "git":
        if "KIWI-END" not in lines:
            raise KiwiError("Forgejo did not answer")
        found = {}
        for x in lines:
            if x.startswith("KIWI-GIT "):
                u = _payload(x, "KIWI-GIT ")
                found.update({y["id"]: y for y in (u if isinstance(u, list) else [u])})
        orgs = [x.split()[1:] for x in lines if x.startswith("KIWI-ORG ") and len(x.split()) == 3]
        return [{"ref": {"id": int(n), "login": str(u["login"])}, "id": str(u.get("login_name") or "") if u.get("source_id") else "",
                 "email": str(u.get("email") or ""), "orgs": sorted({o for who, o in orgs if who == u["login"]})}
                for n, u in sorted(found.items())]
    got = _payload(out)
    if got is None:
        raise KiwiError("%s did not answer" % label(part))
    if part == "paperless":
        # (one user may have several sign-ins, connected by hand in the profile: theirs only when all of them are)
        return [{"ref": _paperless_ref(u["id"]), "id": next((x for x in u["uids"] if x != meant(m)), (u["uids"] or [""])[0]),
                 "several": len(set(u["uids"])) > 1, "documents": int(u.get("documents") or 0)} for u in got]
    return [{"ref": str(u["id"]), "id": str(u.get("oauth") or ""), "assets": int(u.get("assets") or 0), "gone": bool(u.get("gone"))} for u in got]


def theirs(part, out, name, m):
    """The one user that is theirs, for what goes by the id alone (export.py), and what else is there, in words: (user or None,
    "" or why the rest is not taken)."""
    got = [(u, whose(part, u, m)) for u in users(part, out, name, m)]
    mine = [u for u, w in got if w["theirs"]]
    if len(mine) > 1:
        raise KiwiError("%d users there have the id of %s" % (len(mine), name))
    left = sorted({WHY[w["why"]] for _u, w in got if not w["theirs"]})
    return (mine[0] if mine else None), "not taken: %s" % ", ".join(left) if left else ""


def _mark(what):
    """Eight characters that stand for `what` in a row's key."""
    return hashlib.sha256(str(what).encode()).hexdigest()[:8]


def _kind(key, who):
    """What a row's key alone says of whose it is (`who`: the id that is meant), None for a key that names no user."""
    part, _, sub = key.split("@")[0].partition(":")
    if part not in IDS or not sub:
        return None
    return "own" if sub.startswith("own-") else "theirs" if who and re.match(re.escape(who[:8]) + r"(\.|\Z)", sub) else "other"


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


SIGNUP_OF = {"signup": "$p-signup", "xmpp-join": "$p-xmpp-join"}


# ---- each part: the script that asks it, what its answer says, the script that erases ------------
def find_script(part, m, name):
    h = _head(m, name)
    if part in BY_ID and m.get("ids_error"):
        raise KiwiError(m["ids_error"])
    every = " ".join(x["id"] for x in m.get("ids") or [])
    if part == "accounts":
        return h + (
            'S=$(ls /home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh 2>/dev/null | head -1)\n'
            '[ -n "$S" ] || { echo "the accounts app is not set up here" >&2; exit 1; }\n'
            'l=$(sh "$S" list) || exit 1\n'         # Kanidm down is no "no account"
            'printf "KIWI-LIST %s\\n" "$(printf "%s" "$l" | tr -d "\\n")"\necho KIWI-END\n')
    if part in SIGNUP_OF:
        # a sign-up page that is stopped keeps its requests: said, not taken for "none"
        return h + (
            'c="%s"\n'
            'if up "$c"; then $rt exec -e KIWI_NAME="$name" "$c" python3 -c %s || exit 1\n'
            'elif $rt container inspect "$c" >/dev/null 2>&1; then echo KIWI-DOWN\n'
            'else echo KIWI-NONE; fi\n' % (SIGNUP_OF[part], shlex.quote(SIGNUP_PY)))
    if part == "cloud":
        # each by the account's id, then one of Nextcloud's own by the name. occ's own words for one it does not know; any
        # other failure is a failure
        return h + (
            'up nextcloud-aio-nextcloud || { echo KIWI-DOWN; exit 0; }\n'
            'for u in %s "$name"; do\n'
            '    if out=$($rt exec --user 33 nextcloud-aio-nextcloud php /var/www/html/occ user:info --output=json "$u" 2>&1); then\n'
            '        printf "KIWI-USER %%s %%s\\n" "$u" "$(printf "%%s" "$out" | tr -d "\\n")"\n'
            '    elif printf "%%s\\n" "$out" | grep -qx "user not found"; then :\n'
            '    else printf "%%s\\n" "$out" | tail -1 >&2; exit 1; fi\n'
            'done\necho KIWI-END\n' % every)
    if part == "paperless":
        return h + (
            'up "$p-paperless" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec -e KIWI_NAME="$name" -e KIWI_MAIL=%s -e KIWI_IDS=%s --user paperless -w /usr/src/paperless/src "$p-paperless" '
            'python3 manage.py shell -c %s\n' % (shlex.quote(_mail(name, m)), shlex.quote(every), shlex.quote(PAPERLESS_FIND)))
    if part == "immich":
        return h + (
            'up "$p-immich-db" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec -i "$p-immich-db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt -v mail=%s -v ids=%s <<\'SQL\'\n'
            "select 'KIWI ' || coalesce(json_agg(json_build_object('id', u.id, 'oauth', u.\"oauthId\",\n"
            "    'assets', (select count(*) from asset a where a.\"ownerId\" = u.id), 'gone', u.\"deletedAt\" is not null) order by u.id), '[]')::text\n"
            "  from \"user\" u where lower(u.email) = lower(:'mail') or u.\"oauthId\" <> '' and u.\"oauthId\" = any(string_to_array(:'ids', ' '));\n"
            "SQL\n" % (shlex.quote(_mail(name, m)), shlex.quote(every)))
    if part == "git":
        return h + (
            'up "$p-git" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec "$p-git" sh -c %s kiwi "$name" %s || exit 1\n'
            'echo KIWI-END\n' % (shlex.quote(FORGEJO_USERS), every))
    if part == "xmpp":
        # each Jabber service on its own: the one in the VPN and the public one may hold the same name
        # for two people. One that is stopped is said
        return h + (
            'for c in "$p-xmpp" "$p-xmpp-public"; do\n'
            '    if ! up "$c"; then $rt container inspect "$c" >/dev/null 2>&1 && echo "KIWI-STOPPED $c"; continue; fi\n'
            '    vhs=$($rt exec "$c" su ejabberd -s /bin/sh -c "ejabberdctl registered_vhosts") || exit 1\n'
            '    for vh in $vhs; do\n'
            '        $rt exec "$c" su ejabberd -s /bin/sh -c \'ejabberdctl check_account "$0" "$1"\' "$name" "$vh" >/dev/null 2>&1 &&\n'
            '            echo "KIWI-AT $c $vh"\n'
            '    done\n'
            'done\n'
            'echo KIWI-END\n')
    raise KiwiError("%s is not asked" % part)


def label(part):
    """What a row of the list calls a part: "Files (Nextcloud)" for cloud."""
    return PAGES.get(part) or titles.title(part)


def unknown(part, what=""):
    """...and what has no id of an account there: a name alone does not say whose it is."""
    return "%s, owner not known" % (what or label(part))


def read_answer(part, out, name, m):
    """The rows a part's answer to find_script makes: [{sub, label, found, what, ref, theirs, why,
    error, blocks}]; `sub` tells apart the rows of one part (a Jabber name), none: one row."""
    lines = out.splitlines()
    if "KIWI-DOWN" in lines:
        raise KiwiError("%s does not run there" % label(part))
    if "KIWI-NONE" in lines:
        return []
    if part == "accounts":
        line = next((x[len("KIWI-LIST "):] for x in lines if x.startswith("KIWI-LIST ")), None)
        if line is None or "KIWI-END" not in lines:
            raise KiwiError("the accounts app did not answer")
        try:
            people = json.loads(line or "[]")
        except ValueError:
            raise KiwiError("the accounts' answer could not be read")
        if not people:
            # accounts.sh says [] when Kanidm's list fails too: a network that erases someone has people
            raise KiwiError("the accounts listed nobody, so whether the account is there is not known")
        has = any(name in (p.get("name") or []) for p in people if isinstance(p, dict))
        return [{"found": has, "what": "their account, its account groups and login keys" if has else "",
                 "ref": {"account": has}, "theirs": True}]
    if part in SIGNUP_OF:
        n = {x.split()[1]: int(x.split()[2]) for x in lines if re.fullmatch(r"KIWI-SIGNUP [a-z]+ \d+", x.strip())}
        if set(n) != {"accepted", "denied", "waiting"}:
            raise KiwiError("the sign-up page did not answer")
        what = "a request for an account" if part == "signup" else "a request for an XMPP address"
        one = part == "signup" and len(m["ids"]) == 1
        rows = [{"found": n["accepted"] > 0, "ref": {"signup": "accepted"}, "theirs": one, "why": "" if one else "shared" if part == "signup" and m["ids"] else "own",
                 "label": label(part) if one or not n["accepted"] else unknown(part),
                 "what": ("their request for an account, with the words they gave" if one else what + ", with the words given")
                 if n["accepted"] else ""}]
        if n["denied"]:
            rows.append({"sub": "denied", "found": True, "ref": {"signup": "denied"}, "theirs": False, "why": "denied",
                         "label": unknown(part), "what": what + " that was denied, with the words given"})
        if n["waiting"]:
            rows.append({"sub": "waiting", "found": None, "by_hand": True, "label": unknown(part),
                         "what": what + " waits: accept or deny it on the Accounts page"})
        return rows if rows[0]["found"] or len(rows) == 1 else rows[1:]
    if part in IDS:
        rows = []
        for u in users(part, out, name, m):
            row = dict(whose(part, u, m), found=True, ref=u["ref"])
            if part == "cloud":
                used = (u["info"].get("storage") or {}).get("used") if isinstance(u["info"].get("storage"), dict) else None
                row["what"] = "their user, files, calendars and contacts" + (" (%s)" % _size(used) if used else "")
            elif part == "paperless":
                row["what"] = "their user and %s" % _plural(u["documents"], "document")
            elif part == "immich":
                row["what"] = "their user and %s and video%s%s" % (
                    _plural(u["assets"], "photo"), "" if u["assets"] == 1 else "s", " (already marked to go)" if u["gone"] else "")
            else:
                row["what"], orgs = "their user and their repositories", u["orgs"]
                if orgs:
                    # purged with them: named, and the row's key marks these very organisations
                    row.update(what=row["what"] + "; the organisation%s %s, which they own alone, with all %s repositories" % (
                        "s" if len(orgs) > 1 else "", ", ".join(orgs), "their" if len(orgs) > 1 else "its"),
                        why=row["why"] or "orgs", sub="%s.%s" % (row["sub"], _mark(",".join(orgs))), orgs=orgs)
            rows.append(row)
        if len({r["sub"] for r in rows}) != len(rows):
            raise KiwiError("two users there look the same: settle that in %s first" % label(part))
        return rows or [{"found": False}]
    if part == "xmpp":
        if "KIWI-END" not in lines:
            raise KiwiError("XMPP did not answer")
        rows = []
        for x in lines:
            w = x.split()
            if x.startswith("KIWI-AT ") and len(w) == 3 and re.fullmatch(r"[a-z0-9-]+", w[1]) and re.fullmatch(r"[a-z0-9.-]+", w[2]):
                # Jabber addresses are kept apart from the accounts: one of the same name may be someone else
                rows.append({"sub": w[2], "label": unknown(part, "XMPP (%s)" % w[2]), "found": True, "theirs": False,
                             "what": "the address %s@%s with its contacts and stored messages" % (name, w[2]),
                             "ref": {"container": w[1], "domain": w[2]}})
            elif x.startswith("KIWI-STOPPED ") and len(w) == 2 and re.fullmatch(r"[a-z0-9-]+", w[1]):
                rows.append({"sub": w[1], "label": "XMPP (%s)" % w[1], "found": None,
                             "error": "%s does not run" % w[1]})
        return rows or [{"found": False}]
    raise KiwiError("%s is not asked" % part)


def _accounts_sh(m, name, op):
    return "set -e\n" + _head(m, name) + (
        'S=$(ls /home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh 2>/dev/null | head -1)\nsh "$S" %s "$name"\n' % op)


def erase_script(part, m, name, ref):
    h = "set -e\n" + _head(m, name)         # a step that fails stops it, and says so
    if part == "accounts":
        if not ref.get("account"):
            return h
        return _accounts_sh(m, name, "delete")
    if part in SIGNUP_OF:
        if ref.get("signup") not in ("accepted", "denied"):
            raise KiwiError("not a request that is answered: %r" % ref)
        # stopped: its file is not to be touched behind it, and the request is not gone
        return h + ('c="%s"\nup "$c" || { echo "the sign-up page does not run: the request is not forgotten" >&2; exit 1; }\n'
                    '$rt exec -e KIWI_NAME="$name" "$c" python3 -c %s forget %s\n' % (
                        SIGNUP_OF[part], shlex.quote(SIGNUP_PY), ref["signup"]))
    if part == "cloud":
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", ref) or ref.startswith("-"):
            raise KiwiError("not a Nextcloud user: %r" % ref)
        return h + '$rt exec --user 33 nextcloud-aio-nextcloud php /var/www/html/occ user:delete %s\n' % shlex.quote(ref)
    if part == "paperless":
        return h + ('$rt exec -e KIWI_REF=%s --user paperless -w /usr/src/paperless/src "$p-paperless" python3 manage.py shell -c %s\n'
                    % (shlex.quote(_paperless_ref(ref)), shlex.quote(PAPERLESS_ERASE)))
    if part == "immich":
        if not re.fullmatch(r"[0-9a-f-]{36}", ref):
            raise KiwiError("not an Immich user: %r" % ref)
        # what Immich's own "delete user" does (status deleted, its albums gone), dated so far back that
        # its nightly check takes the user, their photos and files at its next run; their logins end now
        return h + (
            '$rt exec -i "$p-immich-db" psql -U immich -d immich -qAt -v ON_ERROR_STOP=1 --single-transaction -v ref=%s <<\'SQL\'\n'
            "update \"user\" set status = 'deleted', \"isAdmin\" = false, \"deletedAt\" = now() - interval '10 years' where id = :'ref';\n"
            "update album set \"deletedAt\" = now() where \"deletedAt\" is null\n"
            "    and id in (select \"albumId\" from album_user where \"userId\" = :'ref' and role = 'owner');\n"
            "delete from session where \"userId\" = :'ref';\n"
            "SQL\n") % shlex.quote(ref)
    if part == "git":
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", ref["login"]) or int(ref["id"]) < 1:
            raise KiwiError("not a Forgejo user: %r" % ref)
        # both: Forgejo refuses when the user of that id has another name by now
        # as the owner of its data: Forgejo refuses root, which a container that looks for that owner starts as (kiwi-modules' git)
        return h + ('w=$($rt exec "$p-git" stat -c %%u:%%g /var/lib/gitea); [ "${w%%%%:*}" != 0 ] || w=git\n'
                    '$rt exec --user "$w" "$p-git" forgejo admin user delete --id %d --username %s --purge\n'
                    % (int(ref["id"]), shlex.quote(ref["login"])))
    if part == "xmpp":
        c, vh = ref.get("container") or "", ref.get("domain") or ""
        if not (re.fullmatch(r"[a-z0-9-]+", c) and re.fullmatch(r"[a-z0-9.-]+", vh)):
            raise KiwiError("not an XMPP address: %r" % ref)
        return h + ('$rt exec %s su ejabberd -s /bin/sh -c \'ejabberdctl unregister "$0" "$1"\' "$name" %s\n'
                    % (shlex.quote(c), shlex.quote(vh)))
    raise KiwiError("%s is not erased here" % part)


# ---- the network -------------------------------------------------------------------------------------
def duty(part, settings):
    """A part that keeps documents under a legal duty to keep them (GDPR Art. 17(3)(b)): Paperless,
    and Nextcloud when a company or archive setting of it is on. Without such a setting: none."""
    if part == "paperless":
        return True
    if part == "cloud":
        return any(v for k, v in (settings or {}).items() if "company" in str(k) or str(k).startswith("archive"))
    return False


def machine(h, prefix, accounts_host=None):
    """What a script needs to know of a machine: its container tool and its stack's prefix (kn, km),
    and the accounts' name (the accounts give each person <name>@<it> as their address)."""
    acc = accounts_host
    id_host = ""
    if acc is not None:
        id_host = (acc.module_settings.get("accounts") or {}).get("accounts_hostname") or "id." + acc.hostname
    return {"name": h.name, "host": h, "runtime": str((h.role_settings or {}).get("runtime") or "podman"),
            "prefix": prefix, "id_host": id_host}


def machine_script(parts, m, name):
    """One look at a machine for all its parts: each part's own script, its answer after a line
    KIWI-PART <part>, how it ended (KIWI-RC) and its last error line (KIWI-ERR)."""
    s = 't=$(mktemp -d); trap \'rm -rf "$t"\' EXIT\n'
    for part in parts:
        s += 'echo "KIWI-PART %s"\n(\n%s) 2>"$t/e"; rc=$?\necho "KIWI-RC $rc"\n' % (part, find_script(part, m, name))
        s += '[ "$rc" = 0 ] || tail -n 1 "$t/e" | sed "s/^/KIWI-ERR /"\n'
    return s


def split_answers(out):
    """{part: (rc, its output, its error)} of machine_script's output."""
    got, part = {}, None
    for line in out.splitlines():
        if line.startswith("KIWI-PART "):
            part = line.split()[1]
            got[part] = [None, [], ""]
        elif part is None:
            continue
        elif line.startswith("KIWI-RC "):
            got[part][0] = int(line.split()[1]) if line.split()[1:] and line.split()[1].isdigit() else 1
        elif line.startswith("KIWI-ERR "):
            got[part][2] = line[len("KIWI-ERR "):]
        else:
            got[part][1].append(line)
    return {p: (rc, "\n".join(lines), err) for p, (rc, lines, err) in got.items()}


def _row(part, m, got):
    """A row of the list from what a part said: its key, and whether it is ticked by itself."""
    row = {"part": part, "label": got.get("label") or label(part), "machine": m["name"],
           "key": "%s%s@%s" % (part, ":" + got["sub"] if got.get("sub") else "", m["name"])}
    if got.get("error"):
        # not asked: the account waits for it, but for Jabber, whose addresses are its own anyway
        row.update(found=None, error=str(got["error"])[:300], tick=False, blocks=part not in OWN)
        return row
    if got.get("by_hand"):
        row.update(found=None, what=got["what"], tick=False, why="by hand")
        return row
    row.update(found=got["found"], what=got.get("what") or "", ref=got.get("ref"))
    if got.get("kind") and got["found"]:
        row["kind"] = got["kind"]
    if got.get("orgs"):
        row["orgs"] = got["orgs"]
    if not got["found"]:
        row.update(tick=False, why="")
    elif part == "accounts":
        row.update(tick=True, why="")
    elif duty(part, (m["host"].module_settings or {}).get(part)):
        row.update(tick=False, why="retention")
    elif got.get("why"):
        row.update(tick=False, why=got["why"])
    elif not got.get("theirs"):
        row.update(tick=False, why="own")
    else:
        row.update(tick=True, why="")
    return row


def _ask(m, parts, name, run, reach, ssh):
    rows, asked = [], [p for p in parts if p not in BY_HAND and not (p in BY_ID and m.get("ids_error"))]
    answers, down = {}, None
    if asked:
        try:
            out = run(reach(m["host"], ssh), machine_script(asked, m, name), timeout=240).decode(errors="replace")
            answers = split_answers(out)
        except KiwiError as e:
            down = str(e)
    for part in parts:
        if part in BY_HAND:
            rows.append({"part": part, "label": label(part), "machine": m["name"], "key": "%s@%s" % (part, m["name"]),
                         "found": None, "what": BY_HAND[part], "tick": False, "why": "by hand"})
            continue
        try:
            if down or part in BY_ID and m.get("ids_error"):
                raise KiwiError(down or m["ids_error"])
            rc, out, err = answers.get(part) or (None, "", "")
            if rc != 0:
                raise KiwiError(err or ("%s did not answer" % label(part)))
            got = read_answer(part, out, name, m)
        except KiwiError as e:
            got = [{"error": str(e)}]
        rows += [_row(part, m, g) for g in got]
    return rows


def longest(keep):
    """(days, number, unit) of the longest these keep_* hold a deleted file once pruned: ({"weekly": 8}) -> (56, 8, "week")."""
    return max([(int(keep.get(k) or 0) * days, int(keep.get(k) or 0), unit) for k, days, unit in (
        ("daily", 1, "day"), ("weekly", 7, "week"), ("monthly", 31, "month"), ("yearly", 366, "year"))], key=lambda x: x[0])


def backups(hosts, found_on):
    """How long the backups keep what the parts held: the longest keep_* of the backup servers, when a machine with the
    person's data is backed up. {days, text, at}; `days` None where nothing prunes one of them: there is no end then.
    `at`: the backup server whose retention that is, where it is set (514: the sentence leads there)."""
    if not any("backup" in (h.modules or []) for h in hosts if h.name in found_on):
        return {"days": 0, "text": "", "at": ""}
    best, offsite, endless = (0, "", ""), False, []
    for h in hosts:
        if "backup-server" not in (h.modules or []):
            continue
        cfg = h.module_settings.get("backup-server") or {}
        days, n, unit = longest({k: cfg.get("keep_" + k, KEEP[k]) for k in KEEP})
        best = max(best, (days, _plural(n, unit), h.name), key=lambda x: x[0])
        offsite = offsite or bool(cfg.get("offsite_url"))
        if cfg.get("prune_every") == "off":
            endless.append(h.name)
    if endless:
        return {"days": None, "text": "without an end, pruning is off on %s" % ", ".join(sorted(endless)), "at": sorted(endless)[0]}
    if not best[0]:
        return {"days": 0, "text": "", "at": ""}
    return {"days": best[0], "text": "up to %s%s" % (best[1], ", the offsite copy 30 days longer" if offsite else ""), "at": best[2]}


def where(machines, accounts, name, run=None, reach=None, ssh=None):
    """Where the person with this account name has data: the accounts asked for their id, then every part on every
    machine at the same time. `machines`: machine() of each; `accounts`: the one with the accounts part.
    {name, parts: [{part, label, machine, key, found, what, tick, why, error, blocks, ref}], backups}"""
    if not NAME.match(name or ""):
        raise KiwiError("an account's name is 2-32 lowercase letters, digits, - and _")
    run, reach = run or remote.run, reach or remote.reach
    asked = []
    for m in with_ids(machines, accounts, name, run, reach, ssh):
        mods = m["host"].modules or []
        parts = (["accounts", "signup"] if accounts is not None and m["name"] == accounts["name"] else []) + [
            p for p in PARTS + tuple(x for x in BY_HAND if x not in PARTS) if p in mods] + (["xmpp-join"] if "xmpp" in mods else [])
        if parts:
            asked.append((m, parts))
    rows = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, len(asked)))) as pool:
        futures = {pool.submit(_ask, m, parts, name, run, reach, ssh if accounts is not None and m["name"] == accounts["name"] else None):
                   m["name"] for m, parts in asked}
        for f in concurrent.futures.as_completed(futures):
            rows[futures[f]] = f.result()
    out = [r for m, _p in asked for r in rows[m["name"]]]
    out.sort(key=lambda r: (r["part"] != "accounts", r["machine"], r["key"]))
    found_on = {r["machine"] for r in out if r.get("found")}
    return {"name": name, "parts": out, "backups": backups([m["host"] for m in machines], found_on)}


def erase(machines, accounts, name, only=None, run=None, reach=None, ssh=None, say=util.say, tell=None):
    """The person erased: each part asked again, the chosen ones (`only`: their keys; None: those ticked
    by themselves) erased one after the other, then their account, when nothing failed.
    `cloud@papaya` without an id: what is theirs there. {erase, erased, kept, failed, by_hand}: the parts' keys, nothing of
    the person. `tell()`: the apps end the logins of deleted accounts; returned are the ones where one is left (`waits`, "Vaultwarden
    on papaya"). The accounts' note of the id goes only after it: without the note no app is told any more."""
    run, reach = run or remote.run, reach or remote.reach
    for k in only or ():
        if not KEY.match(k):
            raise KiwiError("not an app on a machine: %r (like cloud@papaya)" % k)
    machines = with_ids(machines, accounts, name, run, reach, ssh)
    found = where(machines, accounts, name, run=run, reach=reach, ssh=ssh)
    by_name = {m["name"]: m for m in machines}
    who = meant(machines[0]) if machines else ""
    chosen = {r["key"] for r in found["parts"] if r.get("tick")} if only is None else set(only) | {
        r["key"] for r in found["parts"] if r.get("kind") == "theirs" and not r.get("orgs") and "%s@%s" % (r["part"], r["machine"]) in only}
    done, kept, failed, by_hand, waits = [], [], [], [], []
    # nothing chosen but what other accounts left, deleted ones or not, or an app's own user of that name (whose, nobody can
    # say): whoever has the name now keeps their account
    # (a chosen row that is not there any more: its key says whether it was theirs)
    listed = {r["key"]: r.get("kind") for r in found["parts"]}
    kinds = {listed.get(k) or _kind(k, who) for k in chosen} - {None}
    others = bool(kinds) and kinds <= {"earlier", "other", "own"}
    account = None
    for r in found["parts"]:
        where_ = "%s on %s" % (r["label"], r["machine"])
        if r.get("error") and not r.get("blocks"):
            kept.append(r["key"])
            say("%s: not asked, %s" % (where_, r["error"]))
            continue
        if r.get("error"):
            failed.append(r["key"])
            say("%s: not asked, %s" % (where_, r["error"]))
            continue
        if r.get("why") == "by hand":
            by_hand.append(r["key"])
            say("%s: %s" % (where_, r["what"]))
            continue
        if r["part"] == "accounts":
            account = r
            continue
        if not r.get("found"):
            continue
        if r["key"] not in chosen:
            kept.append(r["key"])
            say("%s: kept (%s)" % (where_, WHY.get(r.get("why"), "not chosen")))
            continue
        m = by_name[r["machine"]]
        try:
            run(reach(m["host"], None), erase_script(r["part"], m, name, r["ref"]), timeout=1800)
        except KiwiError as e:
            failed.append(r["key"])
            say("%s: not erased: %s" % (where_, e))
            continue
        done.append(r["key"])
        say("%s: erased (%s)" % (where_, r["what"]))
    free = not failed and not any(re.split("[:@]", k)[0] in IDS for k in kept)
    if account is None:
        pass                    # no accounts part asked: nothing to delete there
    elif others and account.get("found"):
        free = False
        say("the account %s stays: nothing that is sure to be theirs was chosen" % name)
    elif not account.get("found"):
        say("%s on %s: no account %s (deleted before)" % (label("accounts"), account["machine"], name))
    elif failed:
        say("the account %s stays until every app is done: erase again once %s %s reachable" % (
            name, ", ".join(failed), "is" if len(failed) == 1 else "are"))
    else:
        try:
            # asked anew: the apps took their time, and the name may be somebody else's by now
            if [x["id"] for x in ids(accounts, name, run, reach, ssh)[0] if not x["until"]] != [who]:
                raise KiwiError("the account %s is another one now" % name)
            run(reach(accounts["host"], ssh), erase_script("accounts", accounts, name, account["ref"]), timeout=300)
            done.append(account["key"])
            say("%s on %s: erased (%s)" % (label("accounts"), account["machine"], account["what"]))
        except KiwiError as e:
            failed.append(account["key"])
            free = False
            say("%s on %s: not erased: %s" % (label("accounts"), account["machine"], e))
    if account is not None and free and tell:
        try:
            waits = tell()
        except KiwiError as e:
            util.warn("the apps do not have it yet: %s" % e)
            waits = [label("accounts")]
        if waits:               # (it is told once it answers, from the note; the note goes with the next erase)
            free = False
            say("the name %s stays noted: its logins are not ended yet in %s. Erase again after that" % (name, ", ".join(waits)))
    if account is not None and free:
        try:
            run(reach(accounts["host"], ssh), _accounts_sh(accounts, name, "forget"), timeout=300)
        except KiwiError as e:
            failed.append(account["key"])
            say("%s on %s: the name %s stays noted: %s" % (label("accounts"), account["machine"], name, e))
    if not done and not failed and not kept and not by_hand:
        say("no app knows %s: nothing to erase" % name)
    return {"erase": name, "erased": done, "kept": kept, "failed": failed, "by_hand": by_hand, "waits": waits}
