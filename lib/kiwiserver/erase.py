"""A person erased in every part that knows them (GDPR Art. 17; docs/design/compliance.md,
proposal 8).

First the list (`where`): each part on each machine is asked whether it knows the account's
name, and what it keeps of them. Then `erase`: the chosen parts delete what they keep, and
the accounts part deletes the account. The account goes last, and only when no part failed:
an erase that stopped half way is run again for the same name.

Nextcloud knows people by their account's id, so the accounts are asked for it first. They note the
name and the id of a deleted account: its files are found by the id afterwards too, and Forgejo and
Immich refuse whoever has the name next. The note goes when none of the three keeps anything of it.

Not chosen by themselves:
- a part with documents under a legal duty to keep them (Art. 17(3)(b)): Paperless always,
  Nextcloud when its company settings are on. The list says "kept: retention duty";
- a user that the accounts did not make (a Jabber address, a request at Jabber's sign-up page,
  a Nextcloud, Forgejo or Immich user of its own): it may be someone else;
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

from . import remote, titles, util
from .util import KiwiError

NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")                          # accounts.sh's rule for a name
# a part on a machine, with what of it when a part has several rows: cloud@papaya, xmpp:jabber.papaya.home@papaya
KEY = re.compile(r"^[a-z][a-z0-9-]{0,40}(:[a-z0-9][a-z0-9.-]{0,252})?@[a-z0-9][a-z0-9-]{0,62}$")
# a part is named by its module's title (module.yaml, titles.py); these two are a part's sign-up pages
PAGES = {"signup": "Sign-up page", "xmpp-join": "XMPP's sign-up page"}
PARTS = ("cloud", "paperless", "immich", "git", "xmpp", "vault")       # the parts that keep a person's data
OWN = ("xmpp", "xmpp-join")             # kept apart from the accounts: one not asked keeps no account back
KEEP = {"daily": 7, "weekly": 4, "monthly": 6}                         # backup-server's defaults (backup.KEEP)
HELD = ("cloud", "git", "immich")      # what is found by the note of a deleted account, or refuses the next one of that name
UID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
WHY = {"retention": "retention duty", "own": "a user of its own with the same name", "earlier": "an earlier account of that name",
       "orgs": "owns organisations alone: hand them over in Forgejo, or tick it to purge them too"}

# the sign-up pages (kiwi-server signup) keep each request with its name and the person's words:
# found, and with "forget" taken out. The page reads its file at every step, so it keeps no old copy.
# "show": the requests as JSON for their data (export.py), without the link that sets their password
# and the digest of their code
SIGNUP_PY = r'''
import json, os, sys, time
p, name = "/state/signup.json", os.environ["KIWI_NAME"]
try:
    st = json.load(open(p))
except (OSError, ValueError):
    st = {}
mine = [r for r in st.get("requests") or [] if r.get("name") == name]
if sys.argv[1:] == ["show"]:
    shown = [dict({k: r[k] for k in ("name", "why", "state", "page") if r.get(k) not in (None, "")},
                  **{k: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(r[k])) for k in ("at", "answered")
                     if isinstance(r.get(k), (int, float)) and r[k]}) for r in mine]
    print("KIWI-REQUESTS " + json.dumps(shown))
if mine and sys.argv[1:] == ["forget"]:
    st["requests"] = [r for r in st["requests"] if r.get("name") != name]
    tmp = p + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(st, fh, indent=1)
        fh.flush()
        os.fsync(fh.fileno())           # on the disk before it takes the list's place (a power cut)
    os.replace(tmp, p)
print("KIWI-SIGNUP %d" % len(mine))
'''

# Paperless: the user that the person's first sign-in made (django-allauth's social account, by
# their name or the accounts' address of theirs), else one of its own with that name; with how many
# documents they own, the trash's too. Several that fit: said, never guessed
PAPERLESS_FIND = r'''
import json, os
from django.contrib.auth.models import User
from documents.models import Document
name, mail = os.environ["KIWI_NAME"], os.environ["KIWI_MAIL"].lower()
docs = getattr(Document, "global_objects", Document.objects)
mine = set()
try:
    from allauth.socialaccount.models import SocialAccount
    for sa in SocialAccount.objects.select_related("user"):
        d = sa.extra_data if isinstance(sa.extra_data, dict) else {}
        said = [d.get("preferred_username")] + [(d.get(k) or {}).get("preferred_username") for k in ("userinfo", "id_token")
                                                if isinstance(d.get(k), dict)]
        if name in said or (sa.user.email or "").lower() == mail:
            mine.add(sa.user_id)
except ImportError:
    pass
if len(mine) > 1:
    print("KIWI " + json.dumps({"several": len(mine)}))
else:
    u = User.objects.filter(id__in=mine).first() or User.objects.filter(username=name).first()
    print("KIWI " + (json.dumps({"id": u.id, "theirs": u.id in mine, "documents": docs.filter(owner=u).count()}) if u else "{}"))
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

# Forgejo, in its container: the organisations whose owners are this user alone. `--purge` deletes
# those with all their repositories (services/user: DeleteOrganization). Asked of its API as its
# admin; the password stays inside the container and reaches curl on its input, as start.sh does it
FORGEJO_ORGS = r'''
[ -n "${KIWI_ADMIN_USER:-}" ] && [ -n "${KIWI_ADMIN_PASSWORD:-}" ] ||
    { echo "Forgejo's admin has no password in its settings: its organisations could not be asked" >&2; exit 1; }
pw=$(printf '%s' "$KIWI_ADMIN_PASSWORD" | sed 's/[\\"]/\\&/g')
api() { printf 'user = "%s:%s"\n' "$KIWI_ADMIN_USER" "$pw" | curl -fsS -K - "http://127.0.0.1:3000/api/v1/$1"; }
page=1
while [ "$page" -le 20 ]; do
    got=$(api "users/$1/orgs?limit=50&page=$page") || exit 1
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
        printf '%s' "$m" | grep -o '"login":"[^"]*"' | cut -d'"' -f4 | grep -qvix "$1" || echo "KIWI-ORG $o"
    done
    page=$((page + 1))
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


def ids(accounts, name, run, reach, ssh=None):
    """The ids of the accounts that have or had this name: [{id, until}], the one that is there now first (until "")."""
    out = run(reach(accounts["host"], ssh), ids_script(accounts, name), timeout=240).decode(errors="replace")
    people, before = _payload(out, "KIWI-LIST "), _payload(out, "KIWI-EARLIER ")
    if not people or before is None:            # (accounts.sh says [] when Kanidm's list fails too)
        raise KiwiError("the accounts did not say the person's id")
    got = []
    for p in people:
        p = p.get("attrs") if isinstance(p.get("attrs"), dict) else p
        if name in (p.get("name") or []):
            got += [{"id": str(x), "until": ""} for x in p.get("uuid") or []]
            if not got:
                raise KiwiError("the accounts did not say the person's id")
    got += [{"id": str(x.get("id")), "until": str(x.get("until") or "")} for x in reversed(before.get("earlier") or [])]
    if any(not UID.match(x["id"]) for x in got):
        raise KiwiError("the accounts gave an id that is none")
    return got


def with_ids(machines, accounts, name, run, reach, ssh=None):
    """The machines, those with Nextcloud with the person's ids (`ids`), or why they are not known (`ids_error`)."""
    if not any("cloud" in (m["host"].modules or []) for m in machines):
        return machines
    try:
        if accounts is None:
            raise KiwiError("no accounts app to ask for the person's id")
        more = {"ids": ids(accounts, name, run, reach, ssh)}
    except KiwiError as e:
        more = {"ids": [], "ids_error": str(e)}
    return [dict(m, **more) if "cloud" in (m["host"].modules or []) else m for m in machines]


def cloud_users(out, m, name):
    """The Nextcloud users find_script's answer names: [{info, until}], `until` None: one of Nextcloud's own with that name."""
    if "KIWI-END" not in out.splitlines():
        raise KiwiError("Nextcloud did not answer")
    said = {}
    for x in out.splitlines():
        if x.startswith("KIWI-USER "):
            uid, info = x[len("KIWI-USER "):].split(" ", 1)
            said[uid] = _payload("KIWI " + info)
    return [{"info": said[x["id"]], "until": x["until"]} for x in m.get("ids") or [] if x["id"] in said] + \
        ([{"info": said[name], "until": None}] if name in said else [])


def _plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


SIGNUP_OF = {"signup": "$p-signup", "xmpp-join": "$p-xmpp-join"}


# ---- each part: the script that asks it, what its answer says, the script that erases ------------
def find_script(part, m, name):
    h = _head(m, name)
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
        if m.get("ids_error"):
            raise KiwiError(m["ids_error"])
        return h + (
            'up nextcloud-aio-nextcloud || { echo KIWI-DOWN; exit 0; }\n'
            'for u in %s "$name"; do\n'
            '    if out=$($rt exec --user 33 nextcloud-aio-nextcloud php /var/www/html/occ user:info --output=json "$u" 2>&1); then\n'
            '        printf "KIWI-USER %%s %%s\\n" "$u" "$(printf "%%s" "$out" | tr -d "\\n")"\n'
            '    elif printf "%%s\\n" "$out" | grep -qx "user not found"; then :\n'
            '    else printf "%%s\\n" "$out" | tail -1 >&2; exit 1; fi\n'
            'done\necho KIWI-END\n' % " ".join(x["id"] for x in m["ids"]))
    if part == "paperless":
        return h + (
            'up "$p-paperless" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec -e KIWI_NAME="$name" -e KIWI_MAIL=%s --user paperless -w /usr/src/paperless/src "$p-paperless" '
            'python3 manage.py shell -c %s\n' % (shlex.quote(_mail(name, m)), shlex.quote(PAPERLESS_FIND)))
    if part == "immich":
        # by the whole address the accounts gave them; more than one: said, never guessed
        return h + (
            'up "$p-immich-db" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec -i "$p-immich-db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt -v mail=%s <<\'SQL\'\n'
            "select 'KIWI ' || json_build_object('count', (select count(*) from \"user\" where lower(email) = lower(:'mail')),\n"
            "  'user', (select json_build_object('id', u.id, 'theirs', coalesce(u.\"oauthId\", '') <> '',\n"
            "    'assets', (select count(*) from asset a where a.\"ownerId\" = u.id), 'gone', u.\"deletedAt\" is not null)\n"
            "  from \"user\" u where lower(u.email) = lower(:'mail') limit 1))::text;\n"
            "SQL\n" % shlex.quote(_mail(name, m)))
    if part == "git":
        return h + (
            'up "$p-git" || { echo KIWI-DOWN; exit 0; }\n'
            'out=$($rt exec "$p-git" forgejo admin user list 2>&1) || { printf "%%s\\n" "$out" | tail -1 >&2; exit 1; }\n'
            'u=$(printf "%%s\\n" "$out" | awk -v n="$name" \'NR > 1 && tolower($2) == n { print $2 " " $3; exit }\')\n'
            'if [ -n "$u" ]; then\n'
            '    echo "KIWI-USER $u"\n'
            '    $rt exec "$p-git" sh -c %s kiwi "${u%%%% *}" || exit 1\n'
            'fi\n'
            'echo KIWI-END\n' % shlex.quote(FORGEJO_ORGS))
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
        n = sum(int(x.split()[1]) for x in lines if re.fullmatch(r"KIWI-SIGNUP \d+", x.strip()))
        what = ("their request for an account, with the words they gave" if part == "signup"
                else "a request for an XMPP address, with the words given")
        return [{"found": n > 0, "what": what if n else "", "ref": {"signup": n}, "theirs": part == "signup"}]
    if part == "cloud":
        rows, here = [], any(not x["until"] for x in m.get("ids") or [])
        for u in cloud_users(out, m, name):
            info, until = u["info"], u["until"]
            used = (info.get("storage") or {}).get("used") if isinstance(info.get("storage"), dict) else None
            row = {"found": True, "what": "their user, files, calendars and contacts" + (" (%s)" % _size(used) if used else ""),
                   "ref": str(info.get("user_id") or name), "theirs": until is not None}
            if until:                   # a deleted account's: chosen by itself only when nobody has the name now
                row.update(sub=row["ref"][:8], label="%s, account until %s" % (label(part), until), **({"why": "earlier"} if here else {}))
            elif until is None and rows:
                row.update(sub="own")
            rows.append(row)
        return rows or [{"found": False}]
    if part == "paperless":
        got = _payload(out)
        if got is None:
            raise KiwiError("Paperless did not answer")
        if got.get("several"):
            raise KiwiError("%d Paperless users fit %s: settle that in Paperless first" % (got["several"], name))
        if not got:
            return [{"found": False}]
        return [{"found": True, "what": "their user and %s" % _plural(int(got.get("documents") or 0), "document"),
                 "ref": str(int(got["id"])), "theirs": bool(got.get("theirs"))}]
    if part == "immich":
        got = _payload(out)
        if got is None:
            raise KiwiError("Immich did not answer")
        if int(got.get("count") or 0) > 1:
            raise KiwiError("%d Immich users have the address %s: settle that in Immich first" % (got["count"], _mail(name, m)))
        u = got.get("user")
        if not u:
            return [{"found": False}]
        n = int(u.get("assets") or 0)
        return [{"found": True, "what": "their user and %s and video%s%s" % (
                    _plural(n, "photo"), "" if n == 1 else "s", " (already marked to go)" if u.get("gone") else ""),
                 "ref": str(u["id"]), "theirs": bool(u.get("theirs"))}]
    if part == "git":
        if "KIWI-END" not in lines:
            raise KiwiError("Forgejo did not answer")
        row = next((x.split()[1:] for x in lines if x.startswith("KIWI-USER ")), None)
        if not row:
            return [{"found": False}]
        user, mail = (row + [""])[:2]
        orgs = sorted({x.split()[1] for x in lines if x.startswith("KIWI-ORG ") and len(x.split()) == 2})
        got = {"found": True, "what": "their user and their repositories", "ref": user,
               "theirs": mail.lower() == _mail(name, m).lower()}
        if orgs:
            # purged with them: named, and the row's key marks these very organisations
            got.update(what=got["what"] + "; the organisation%s %s, which they own alone, with all %s repositories" % (
                "s" if len(orgs) > 1 else "", ", ".join(orgs), "their" if len(orgs) > 1 else "its"),
                why="orgs", sub=hashlib.sha256(",".join(orgs).encode()).hexdigest()[:8], orgs=orgs)
        return [got]
    if part == "xmpp":
        if "KIWI-END" not in lines:
            raise KiwiError("XMPP did not answer")
        rows = []
        for x in lines:
            w = x.split()
            if x.startswith("KIWI-AT ") and len(w) == 3 and re.fullmatch(r"[a-z0-9-]+", w[1]) and re.fullmatch(r"[a-z0-9.-]+", w[2]):
                # Jabber addresses are kept apart from the accounts: one of the same name may be someone else
                rows.append({"sub": w[2], "label": "XMPP (%s)" % w[2], "found": True, "theirs": False,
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
        # stopped: its file is not to be touched behind it, and the request is not gone
        return h + ('c="%s"\nup "$c" || { echo "the sign-up page does not run: the request is not forgotten" >&2; exit 1; }\n'
                    '$rt exec -e KIWI_NAME="$name" "$c" python3 -c %s forget\n' % (SIGNUP_OF[part], shlex.quote(SIGNUP_PY)))
    if part == "cloud":
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", ref) or ref.startswith("-"):
            raise KiwiError("not a Nextcloud user: %r" % ref)
        return h + '$rt exec --user 33 nextcloud-aio-nextcloud php /var/www/html/occ user:delete %s\n' % shlex.quote(ref)
    if part == "paperless":
        return h + ('$rt exec -e KIWI_REF=%s --user paperless -w /usr/src/paperless/src "$p-paperless" python3 manage.py shell -c %s\n'
                    % (shlex.quote(str(int(ref))), shlex.quote(PAPERLESS_ERASE)))
    if part == "immich":
        if not re.fullmatch(r"[0-9a-f-]{36}", ref):
            raise KiwiError("not an Immich user: %r" % ref)
        # what Immich's own "delete user" does (status deleted, its albums gone), dated so far back that
        # its nightly check takes the user, their photos and files at its next run; their logins end now
        return h + (
            'db() { $rt exec -i "$p-immich-db" psql -U immich -d immich -qAt -v ref=%s "$@"; }\n'
            "db -v ON_ERROR_STOP=1 <<'SQL'\n"
            "update \"user\" set status = 'deleted', \"isAdmin\" = false, \"deletedAt\" = now() - interval '10 years' where id = :'ref';\n"
            "SQL\n"
            "db <<'SQL' >/dev/null 2>&1 || true\n"
            "update album set \"deletedAt\" = now() where \"ownerId\" = :'ref' and \"deletedAt\" is null;\n"
            "delete from session where \"userId\" = :'ref';\n"
            "SQL\n") % shlex.quote(ref)
    if part == "git":
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", ref):
            raise KiwiError("not a Forgejo user: %r" % ref)
        return h + '$rt exec "$p-git" forgejo admin user delete --username %s --purge\n' % shlex.quote(ref)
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
    row.update(found=got["found"], what=got.get("what") or "", ref=got.get("ref"))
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
    rows, asked = [], [p for p in parts if p != "vault" and not (p == "cloud" and m.get("ids_error"))]
    answers, down = {}, None
    if asked:
        try:
            out = run(reach(m["host"], ssh), machine_script(asked, m, name), timeout=240).decode(errors="replace")
            answers = split_answers(out)
        except KiwiError as e:
            down = str(e)
    for part in parts:
        if part == "vault":
            # its users only its admin page lists (with its admin token): asked there, by a person
            rows.append({"part": part, "label": label(part), "machine": m["name"], "key": "vault@%s" % m["name"],
                         "found": None, "what": "its admin page shows their user and deletes it", "tick": False, "why": "by hand"})
            continue
        try:
            if down or part == "cloud" and m.get("ids_error"):
                raise KiwiError(down or m["ids_error"])
            rc, out, err = answers.get(part) or (None, "", "")
            if rc != 0:
                raise KiwiError(err or ("%s did not answer" % label(part)))
            got = read_answer(part, out, name, m)
        except KiwiError as e:
            got = [{"error": str(e)}]
        rows += [_row(part, m, g) for g in got]
    return rows


def backups(hosts, found_on):
    """How long the backups keep what the parts held: the longest keep_* of the backup servers, when
    a machine with the person's data is backed up. {days, text}"""
    if not any("backup" in (h.modules or []) for h in hosts if h.name in found_on):
        return {"days": 0, "text": ""}
    best, offsite = (0, ""), False
    for h in hosts:
        if "backup-server" not in (h.modules or []):
            continue
        cfg = h.module_settings.get("backup-server") or {}
        keep = {k: int(cfg.get("keep_" + k, KEEP[k]) or 0) for k in KEEP}
        days = max(keep["daily"], keep["weekly"] * 7, keep["monthly"] * 31)
        n, unit = ((keep["monthly"], "month") if keep["monthly"] else (keep["weekly"], "week") if keep["weekly"]
                   else (keep["daily"], "day"))
        if days > best[0]:
            best = (days, _plural(n, unit))
        offsite = offsite or bool(cfg.get("offsite_url"))
    if not best[0]:
        return {"days": 0, "text": ""}
    return {"days": best[0], "text": "up to %s%s" % (best[1], ", the offsite copy too" if offsite else "")}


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
            p for p in PARTS if p in mods] + (["xmpp-join"] if "xmpp" in mods else [])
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


def erase(machines, accounts, name, only=None, run=None, reach=None, ssh=None, say=util.say):
    """The person erased: each part asked again, the chosen ones (`only`: their keys; None: those ticked
    by themselves) erased one after the other, then their account, when nothing failed.
    {erase, erased, kept, failed, by_hand}: the parts' keys, nothing of the person."""
    run, reach = run or remote.run, reach or remote.reach
    for k in only or ():
        if not KEY.match(k):
            raise KiwiError("not an app on a machine: %r (like cloud@papaya)" % k)
    found = where(machines, accounts, name, run=run, reach=reach, ssh=ssh)
    by_name = {m["name"]: m for m in machines}
    chosen = set(only) if only is not None else {r["key"] for r in found["parts"] if r.get("tick")}
    done, kept, failed, by_hand = [], [], [], []
    # nothing chosen but what deleted accounts of that name left: whoever has the name now keeps their account
    before = {r["key"] for r in found["parts"] if r.get("why") == "earlier"}
    others = bool(chosen) and chosen <= before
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
    free = not failed and not any(re.split("[:@]", k)[0] in HELD for k in kept)
    if account is None:
        pass                    # no accounts part asked: nothing to delete there
    elif others:
        free = False
        say("the account %s stays: only data of an earlier account of that name was chosen" % name)
    elif not account.get("found"):
        say("%s on %s: no account %s (deleted before)" % (label("accounts"), account["machine"], name))
    elif failed:
        say("the account %s stays until every app is done: erase again once %s %s reachable" % (
            name, ", ".join(failed), "is" if len(failed) == 1 else "are"))
    else:
        try:
            run(reach(accounts["host"], ssh), erase_script("accounts", accounts, name, account["ref"]), timeout=300)
            done.append(account["key"])
            say("%s on %s: erased (%s)" % (label("accounts"), account["machine"], account["what"]))
        except KiwiError as e:
            failed.append(account["key"])
            free = False
            say("%s on %s: not erased: %s" % (label("accounts"), account["machine"], e))
    if account is not None and free:
        try:
            run(reach(accounts["host"], ssh), _accounts_sh(accounts, name, "forget"), timeout=300)
        except KiwiError as e:
            failed.append(account["key"])
            say("%s on %s: the name %s stays noted: %s" % (label("accounts"), account["machine"], name, e))
    if not done and not failed and not kept and not by_hand:
        say("no app knows %s: nothing to erase" % name)
    return {"erase": name, "erased": done, "kept": kept, "failed": failed, "by_hand": by_hand}
