"""A person erased in every part that knows them (GDPR Art. 17; docs/design/compliance.md,
proposal 8).

First the list (`where`): each part on each machine is asked whether it knows the account's
name, and what it keeps of them. Then `erase`: the chosen parts delete what they keep, and
the accounts part deletes the account and the person's request at its sign-up page. The
account goes last, and only when no part failed: an erase that stopped half way is run again
for the same name.

Not chosen by themselves:
- a part with documents under a legal duty to keep them (Art. 17(3)(b)): Paperless always,
  Nextcloud when its company settings are on. The list says "kept: retention duty";
- a user that the accounts did not make (a Jabber address, a Nextcloud, Forgejo or Immich user
  of its own with the same name): it may be someone else.

Each part is asked in its own containers, the way its own scripts do (kiwi-modules'
cloud-accounts.sh, paperless-accounts.sh, immich-accounts.sh, git's start.sh). Nothing of the
person is written here beyond the account's name."""
import concurrent.futures
import json
import re
import shlex

from . import remote, util
from .util import KiwiError

NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")                          # accounts.sh's rule for a name
KEY = re.compile(r"^[a-z][a-z0-9-]{0,40}@[a-z0-9][a-z0-9-]{0,62}$")    # a part on a machine: cloud@papaya
LABELS = {"accounts": "Accounts", "cloud": "Nextcloud", "paperless": "Paperless", "immich": "Immich",
          "git": "Forgejo", "xmpp": "Jabber", "vault": "Vaultwarden"}
PARTS = ("cloud", "paperless", "immich", "git", "xmpp", "vault")       # the parts that keep a person's data
KEEP = {"daily": 7, "weekly": 4, "monthly": 6}                         # backup-server's defaults (backup.KEEP)

# the sign-up pages (kiwi-server signup) keep each request with its name and the person's words:
# found, and with "forget" taken out. The page reads its file at every step, so it keeps no old copy
SIGNUP_PY = r'''
import json, os, sys
p, name = "/state/signup.json", os.environ["KIWI_NAME"]
try:
    st = json.load(open(p))
except (OSError, ValueError):
    st = {}
mine = [r for r in st.get("requests") or [] if r.get("name") == name]
if mine and sys.argv[1:] == ["forget"]:
    st["requests"] = [r for r in st["requests"] if r.get("name") != name]
    tmp = p + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        json.dump(st, fh, indent=1)
    os.replace(tmp, p)
print("KIWI-SIGNUP %d" % len(mine))
'''

# Paperless: the user that the person's first sign-in made (django-allauth's social account), else
# one of its own with that name; with how many documents they own
PAPERLESS_FIND = r'''
import json, os
from django.contrib.auth.models import User
from documents.models import Document
name, u, theirs = os.environ["KIWI_NAME"], None, False
try:
    from allauth.socialaccount.models import SocialAccount
    for sa in SocialAccount.objects.select_related("user"):
        d = sa.extra_data if isinstance(sa.extra_data, dict) else {}
        said = [d.get("preferred_username")] + [(d.get(k) or {}).get("preferred_username") for k in ("userinfo", "id_token")
                                                if isinstance(d.get(k), dict)]
        if name in said or sa.user.username == name:
            u, theirs = sa.user, True
            break
except ImportError:
    pass
u = u or User.objects.filter(username=name).first()
print("KIWI " + (json.dumps({"id": u.id, "theirs": theirs, "documents": Document.objects.filter(owner=u).count()}) if u else "{}"))
'''
# ...and erased: their documents to the trash and out of it (files and all), then the user
PAPERLESS_ERASE = r'''
import json, os
from django.contrib.auth.models import User
from documents.models import Document
u = User.objects.get(id=int(os.environ["KIWI_REF"]))
docs = Document.objects.filter(owner=u)
ids = list(docs.values_list("id", flat=True))
docs.delete()
try:
    from documents.tasks import empty_trash
except ImportError:             # a Paperless without a trash: delete() was the end already
    empty_trash = None
if empty_trash and ids:
    empty_trash(ids)
u.delete()
print("KIWI " + json.dumps({"documents": len(ids)}))
'''


def _head(m, name):
    """The start of every script: the container tool, the person's name, the stack's prefix."""
    return ("rt=%s\nname=%s\np=%s\n"
            'up() { [ "$($rt container inspect -f "{{.State.Running}}" "$1" 2>/dev/null)" = true ]; }\n'
            % (shlex.quote(m["runtime"]), shlex.quote(name), shlex.quote(m["prefix"])))


def _signup(container, forget=False):
    return ('if up %s; then $rt exec -e KIWI_NAME="$name" %s python3 -c %s%s; fi\n'
            % (container, container, shlex.quote(SIGNUP_PY), " forget" if forget else ""))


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


def _signups(out):
    return sum(int(x.split()[1]) for x in out.splitlines() if re.fullmatch(r"KIWI-SIGNUP \d+", x.strip()))


# ---- each part: the script that asks it, what its answer says, the script that erases ------------
def find_script(part, m, name):
    h = _head(m, name)
    if part == "accounts":
        return h + (
            'S=$(ls /home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh 2>/dev/null | head -1)\n'
            '[ -n "$S" ] || { echo "the accounts part is not set up here" >&2; exit 1; }\n'
            'l=$(sh "$S" list) || exit 1\n'         # Kanidm down is no "no account"
            'printf "KIWI-LIST %s\\n" "$(printf "%s" "$l" | tr -d "\\n")"\n') + _signup('"$p-signup"') + 'echo KIWI-END\n'
    if part == "cloud":
        return h + (
            'up nextcloud-aio-nextcloud || { echo KIWI-DOWN; exit 0; }\n'
            'if out=$($rt exec --user 33 nextcloud-aio-nextcloud php /var/www/html/occ user:info --output=json "$name" 2>&1); then\n'
            '    printf "KIWI %s\\n" "$(printf "%s" "$out" | tr -d "\\n")"\n'
            'elif printf "%s" "$out" | grep -qi "not found"; then echo "KIWI {}"\n'
            'else printf "%s\\n" "$out" | tail -1 >&2; exit 1; fi\n')
    if part == "paperless":
        return h + (
            'up "$p-paperless" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec -e KIWI_NAME="$name" --user paperless -w /usr/src/paperless/src "$p-paperless" '
            'python3 manage.py shell -c %s\n' % shlex.quote(PAPERLESS_FIND))
    if part == "immich":
        return h + (
            'up "$p-immich-db" || { echo KIWI-DOWN; exit 0; }\n'
            '$rt exec -i "$p-immich-db" psql -U immich -d immich -v ON_ERROR_STOP=1 -qAt -v name="$name" <<\'SQL\'\n'
            "select 'KIWI ' || coalesce((select json_build_object('id', u.id, 'theirs', coalesce(u.\"oauthId\", '') <> '',\n"
            "    'assets', (select count(*) from asset a where a.\"ownerId\" = u.id), 'gone', u.\"deletedAt\" is not null)::text\n"
            "  from \"user\" u where lower(split_part(u.email, '@', 1)) = :'name'\n"
            "  order by (coalesce(u.\"oauthId\", '') <> '') desc limit 1), '{}');\n"
            "SQL\n")
    if part == "git":
        return h + (
            'up "$p-git" || { echo KIWI-DOWN; exit 0; }\n'
            'out=$($rt exec "$p-git" forgejo admin user list 2>&1) || { printf "%s\\n" "$out" | tail -1 >&2; exit 1; }\n'
            'printf "%s\\n" "$out" | awk -v n="$name" \'NR > 1 && tolower($2) == n { print "KIWI-USER " $2 " " $3; exit }\'\n'
            'echo KIWI-END\n')
    if part == "xmpp":
        return h + (
            'seen=\n'
            'for c in "$p-xmpp" "$p-xmpp-public"; do\n'
            '    up "$c" || continue\n'
            '    seen=1\n'
            '    for vh in $($rt exec "$c" su ejabberd -s /bin/sh -c "ejabberdctl registered_vhosts" 2>/dev/null); do\n'
            '        $rt exec "$c" su ejabberd -s /bin/sh -c \'ejabberdctl check_account "$0" "$1"\' "$name" "$vh" >/dev/null 2>&1 &&\n'
            '            echo "KIWI-AT $c $vh"\n'
            '    done\n'
            'done\n'
            '[ -n "$seen" ] || { echo KIWI-DOWN; exit 0; }\n') + _signup('"$p-xmpp-join"') + 'echo KIWI-END\n'
    raise KiwiError("%s is not asked" % part)


def read_answer(part, out, name, m):
    """{found, what, ref, theirs} of a part's answer to find_script."""
    if "KIWI-DOWN" in out.splitlines():
        raise KiwiError("%s does not run there" % LABELS[part])
    if part == "accounts":
        line = next((x[len("KIWI-LIST "):] for x in out.splitlines() if x.startswith("KIWI-LIST ")), None)
        if line is None or "KIWI-END" not in out.splitlines():
            raise KiwiError("the accounts did not answer")
        try:
            people = json.loads(line or "[]")
        except ValueError:
            raise KiwiError("the accounts' answer could not be read")
        has = any(name in (p.get("name") or []) for p in people if isinstance(p, dict))
        asked = _signups(out)
        bits = (["their account, its groups and sign-in keys"] if has else []) + (
            ["their request at the sign-up page"] if asked else [])
        return {"found": bool(bits), "what": "; ".join(bits), "ref": {"account": has, "signup": asked}, "theirs": True}
    if part == "cloud":
        info = _payload(out)
        if info is None:
            raise KiwiError("Nextcloud did not answer")
        if not info:
            return {"found": False}
        used = (info.get("storage") or {}).get("used") if isinstance(info.get("storage"), dict) else None
        what = "their user, files, calendars and contacts" + (" (%s)" % _size(used) if used else "")
        # made by the accounts (user_oidc): else a user of Nextcloud's own that only has the same name
        theirs = "oidc" in str(info.get("backend") or "").lower()
        uid = str(info.get("user_id") or name)
        return {"found": True, "what": what, "ref": uid, "theirs": theirs}
    if part == "paperless":
        got = _payload(out)
        if got is None:
            raise KiwiError("Paperless did not answer")
        if not got:
            return {"found": False}
        n = int(got.get("documents") or 0)
        return {"found": True, "what": "their user and %d document%s" % (n, "" if n == 1 else "s"),
                "ref": str(int(got["id"])), "theirs": bool(got.get("theirs"))}
    if part == "immich":
        got = _payload(out)
        if got is None:
            raise KiwiError("Immich did not answer")
        if not got:
            return {"found": False}
        n = int(got.get("assets") or 0)
        return {"found": True, "what": "their user and %d photo%s and video%s%s" % (
                    n, "" if n == 1 else "s", "" if n == 1 else "s", " (already marked to go)" if got.get("gone") else ""),
                "ref": str(got["id"]), "theirs": bool(got.get("theirs"))}
    if part == "git":
        if "KIWI-END" not in out.splitlines():
            raise KiwiError("Forgejo did not answer")
        row = next((x.split()[1:] for x in out.splitlines() if x.startswith("KIWI-USER ")), None)
        if not row:
            return {"found": False}
        user, mail = (row + [""])[:2]
        mine = "%s@%s" % (name, m.get("id_host") or "")
        return {"found": True, "what": "their user and their repositories", "ref": user,
                "theirs": mail.lower() == mine.lower()}
    if part == "xmpp":
        if "KIWI-END" not in out.splitlines():
            raise KiwiError("Jabber did not answer")
        at = [x.split()[1:3] for x in out.splitlines() if x.startswith("KIWI-AT ") and len(x.split()) == 3]
        at = [a for a in at if re.fullmatch(r"[a-z0-9-]+", a[0]) and re.fullmatch(r"[a-z0-9.-]+", a[1])]
        asked = _signups(out)
        bits = (["the address%s %s with contacts and stored messages" % ("es" if len(at) > 1 else "",
                                                                         ", ".join("%s@%s" % (name, vh) for _c, vh in at))]
                if at else []) + (["a request at its sign-up page"] if asked else [])
        # Jabber addresses are kept apart from the accounts: one of the same name may be someone else
        return {"found": bool(bits), "what": "; ".join(bits), "ref": {"at": at, "signup": asked}, "theirs": False}
    raise KiwiError("%s is not asked" % part)


def erase_script(part, m, name, ref):
    h = "set -e\n" + _head(m, name)         # a step that fails stops it, and says so
    if part == "accounts":
        s = h + (_signup('"$p-signup"', forget=True) if ref.get("signup") else "")
        if ref.get("account"):
            s += ('S=$(ls /home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh 2>/dev/null | head -1)\n'
                  'sh "$S" delete "$name"\n')
        return s
    if part == "cloud":
        if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", ref):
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
        s = h
        for c, vh in ref.get("at") or []:
            s += ('$rt exec %s su ejabberd -s /bin/sh -c \'ejabberdctl unregister "$0" "$1"\' "$name" %s\n'
                  % (shlex.quote(c), shlex.quote(vh)))
        return s + (_signup('"$p-xmpp-join"', forget=True) if ref.get("signup") else "")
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
    and the accounts' name (Forgejo's users made by the accounts have <name>@<it> as their address)."""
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


def _ask(m, parts, name, run, reach, ssh):
    rows, asked = [], [p for p in parts if p != "vault"]
    answers, down = {}, None
    if asked:
        try:
            out = run(reach(m["host"], ssh), machine_script(asked, m, name), timeout=240).decode(errors="replace")
            answers = split_answers(out)
        except KiwiError as e:
            down = str(e)
    for part in parts:
        row = {"part": part, "label": LABELS[part], "machine": m["name"], "key": "%s@%s" % (part, m["name"])}
        if part == "vault":
            # its users only its admin page lists (with its admin token): asked there, by a person
            row.update(found=None, what="its admin page shows their user and deletes it", tick=False, why="by hand")
            rows.append(row)
            continue
        try:
            if down:
                raise KiwiError(down)
            rc, out, err = answers.get(part) or (None, "", "")
            if rc != 0:
                raise KiwiError(err or ("%s did not answer" % LABELS[part]))
            got = read_answer(part, out, name, m)
        except KiwiError as e:
            # not asked: the account waits for it, but for Jabber, whose addresses are its own anyway
            row.update(found=None, error=str(e)[:300], tick=False, blocks=part != "xmpp")
            rows.append(row)
            continue
        row.update(found=got["found"], what=got.get("what") or "", ref=got.get("ref"))
        if not got["found"]:
            row.update(tick=False, why="")
        elif part == "accounts":
            row.update(tick=True, why="")
        elif duty(part, (m["host"].module_settings or {}).get(part)):
            row.update(tick=False, why="retention")
        elif not got.get("theirs"):
            row.update(tick=False, why="own")
        else:
            row.update(tick=True, why="")
        rows.append(row)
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
            best = (days, "%d %s%s" % (n, unit, "" if n == 1 else "s"))
        offsite = offsite or bool(cfg.get("offsite_url"))
    if not best[0]:
        return {"days": 0, "text": ""}
    return {"days": best[0], "text": "up to %s%s" % (best[1], ", the copy at another place too" if offsite else "")}


def where(machines, accounts, name, run=None, reach=None, ssh=None):
    """Where the person with this account name has data: every part on every machine asked, at the
    same time. `machines`: machine() of each; `accounts`: the one with the accounts part.
    {name, parts: [{part, label, machine, key, found, what, tick, why, error, ref}], backups}"""
    if not NAME.match(name or ""):
        raise KiwiError("an account's name is 2-32 lowercase letters, digits, - and _")
    run, reach = run or remote.run, reach or remote.reach
    asked = []
    for m in machines:
        parts = (["accounts"] if accounts is not None and m["name"] == accounts["name"] else []) + [
            p for p in PARTS if p in (m["host"].modules or [])]
        if parts:
            asked.append((m, parts))
    rows = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(8, len(asked)))) as pool:
        futures = {pool.submit(_ask, m, parts, name, run, reach, ssh if accounts is not None and m["name"] == accounts["name"] else None):
                   m["name"] for m, parts in asked}
        for f in concurrent.futures.as_completed(futures):
            rows[futures[f]] = f.result()
    out = [r for m, _p in asked for r in rows[m["name"]]]
    out.sort(key=lambda r: (r["part"] != "accounts", r["machine"], r["part"]))
    found_on = {r["machine"] for r in out if r.get("found")}
    return {"name": name, "parts": out, "backups": backups([m["host"] for m in machines], found_on)}


def erase(machines, accounts, name, only=None, run=None, reach=None, ssh=None, say=util.say):
    """The person erased: each part asked again, the chosen ones (`only`: their keys; None: those ticked
    by themselves) erased one after the other, then their account, when nothing failed.
    {erase, erased, kept, failed, by_hand}: the parts' keys, nothing of the person."""
    run, reach = run or remote.run, reach or remote.reach
    for k in only or ():
        if not KEY.match(k):
            raise KiwiError("not a part on a machine: %r (like cloud@papaya)" % k)
    found = where(machines, accounts, name, run=run, reach=reach, ssh=ssh)
    by_name = {m["name"]: m for m in machines}
    chosen = set(only) if only is not None else {r["key"] for r in found["parts"] if r.get("tick")}
    done, kept, failed, by_hand = [], [], [], []
    account = None
    for r in found["parts"]:
        where_ = "%s on %s" % (r["label"], r["machine"])
        if r.get("error") and not r.get("blocks") and r["key"] not in chosen:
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
        if not r.get("found"):
            continue
        if r["part"] == "accounts":
            account = r
            continue
        if r["key"] not in chosen:
            kept.append(r["key"])
            say("%s: kept (%s)" % (where_, {"retention": "retention duty", "own": "a user of its own with the same name"}.get(
                r.get("why"), "not chosen")))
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
    if account is not None and failed:
        say("the account %s stays until every part is done: erase again once %s answer%s" % (
            name, ", ".join(failed), "s" if len(failed) == 1 else ""))
    elif account is not None:
        try:
            run(reach(accounts["host"], ssh), erase_script("accounts", accounts, name, account["ref"]), timeout=300)
            done.append(account["key"])
            say("Accounts on %s: erased (%s)" % (account["machine"], account["what"]))
        except KiwiError as e:
            failed.append(account["key"])
            say("Accounts on %s: not erased: %s" % (account["machine"], e))
    if not done and not failed and not kept and not by_hand:
        say("no part knows %s: nothing to erase" % name)
    return {"erase": name, "erased": done, "kept": kept, "failed": failed, "by_hand": by_hand}
