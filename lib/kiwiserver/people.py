"""What a person may still do in the apps once their account is disabled or deleted, or no longer in `admins`.

An app that signs people in with the network's accounts keeps sessions, API tokens and SSH keys of its own: they go on
without the account. kiwi-modules writes a script for each app that can end them (~/docker/kiwi/people/APP.sh: end, begin
and noadmin with the account's ids); here is who is named to them, and when.

Three rules, so that a broken, a restored or a new accounts app locks nobody out:
- Only an id that the accounts name as disabled or as deleted is ended. No answer, or no account in it, changes nothing,
  and who is only missing in the list is not named to any app.
- What was ended stays ended until somebody enables the account here (accounts enable, SCIM). An older copy of the
  accounts app says that they are active: that is shown, and opens nothing.
- Nobody is taken for "no admin any more" but who was seen in `admins` before; an empty `admins` counts as not known,
  unless they were taken out of it here.

What is kept (the network's state, "people"; no secret): `gone` {id: {name, day, why: disabled|deleted}}, `back` and `lost`
{id: {name, day}} until every app has it (dicts: a list is sent to the control node item by item, and kept there sorted), `unread`
{why, since}: the accounts did not answer the last look, `admins` [ids], `asked` {on|off|noadmin: [ids or names]}: pending requests,
`ended` {name: when}: the logins at the control page and the game page that began before then are over (Control), `play_ended` the
same for the game page alone ("*": everybody's), `players` {id: name}: who was in its group at the last look, `apps` {"MACHINE/APP": {told: {sum: when}, state, why, open}},
`join` {"APP@MACHINE": {user of the app's own: {id, name} of the account that takes it over, or "-" with no id for nobody}} (joins). Written before any app is asked: a cut in
between is made up for by the next look. Erasing data is a step of its own (erase.py); nothing here deletes any."""
import hashlib
import json
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor

from . import remote, scim, util
from .util import KiwiError

ID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
# whose accounts: the network's own, or those of people from outside (the module accounts-public). Where the network's state keeps
# what is known, the script that lists them, and the setting of an app that signs them in
KINDS = {False: ("people", "accounts", "accounts_client"), True: ("people_public", "accounts-public", "public_accounts_client")}
NOT_APPS = ("control", "control-page")      # (their logins end here: Control.sessions_end)
BACK = 8                                    # days that "enabled" stays noted (took)
AGAIN_WAITING = 300
AGAIN = 86400                               # an app is asked anew this often although nothing changed: its data may be a restored copy
TITLES = {"cloud": "Nextcloud", "git": "Forgejo", "immich": "Immich", "paperless": "Paperless", "vault": "Vaultwarden"}


class NotKnown(KiwiError):
    """The accounts did not say who there is: nothing may follow from that."""


class Changed(NotKnown):
    """Somebody was enabled, disabled or deleted while the accounts were asked: their answer may be from before it."""


def _day(now):
    return time.strftime("%Y-%m-%d", time.gmtime(now))


def _names(values):
    return {str(v).split("@")[0] for v in values if v}


def read(answer):
    """`accounts.sh people` as ({id: (name, active, groups)}, {id: (name, day)} of the deleted ones). NotKnown when it is no
    such answer, or says that there is no account at all."""
    try:
        answer = json.loads(answer) if isinstance(answer, (str, bytes)) else answer
        entries, earlier = answer["people"], answer["earlier"]
        people, now = {}, time.time()
        for e in entries:
            a = e.get("attrs") or e
            pid, name = (a.get("uuid") or [""])[0], (a.get("name") or [""])[0]
            if ID.match(pid) and name:
                people[pid] = (name, not expired(a, now), _names(a.get("memberof") or []))
        deleted = {x["id"]: (x["name"], x["until"]) for x in earlier if ID.match(x["id"]) and x["id"] not in people}
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        raise NotKnown("the accounts app gave no list of its accounts")
    if not people:
        raise NotKnown("the accounts app has no account")
    return people, deleted


def expired(a, now):
    """Disabled is an expiry that has passed (accounts.sh disable). Not "valid from": who starts next month was never here."""
    return bool(a.get("account_expire")) and not scim.active({"account_expire": a["account_expire"]}, now)


def ask(kept, on=(), noadmin=(), off=()):
    """Keep the last request for each account until a read that started after it."""
    for key, names in (("on", on), ("off", off), ("noadmin", noadmin)):
        if names:
            asked = kept.setdefault("asked", {})
            asked[key] = sorted(set(asked.get(key) or []) | set(names))
            if key != "noadmin":
                other = "off" if key == "on" else "on"
                left = set(asked.pop(other, [])) - set(names)
                if left:
                    asked[other] = sorted(left)


def request(kept, op, name, answer):
    """Use the ID the command changed. Older scripts returned only a name."""
    try:
        reply = json.loads(answer.splitlines()[-1])
        pid = reply["id"] if reply["name"] == name and ID.fullmatch(reply["id"]) else ""
    except (ValueError, KeyError, TypeError, IndexError):
        pid = ""
    if pid:         # (an earlier answer of an older script had only the name: this is the later word for the same account)
        asked = kept.get("asked") or {}
        for key in ("on", "off"):
            if name in (asked.get(key) or []):
                asked[key] = [x for x in asked[key] if x != name]
    if op == "enable":
        ask(kept, on=[pid or name])
    else:
        if pid:
            disabled(kept, pid, name)
            if op == "delete":
                kept["gone"][pid]["why"] = "deleted"
        ask(kept, off=[pid or name])


def over(kept, names, now, key="ended"):
    """The logins of `names` at the control page and the game page end (`key` "play_ended": at the game page only): noted for
    longer than one lasts."""
    ended = kept.setdefault(key, {})
    for n in [n for n, at in ended.items() if at < now - 8 * 86400]:
        del ended[n]
    for n in names:           # two changes in the same second can have a login between them
        ended[n] = max(int(now), ended.get(n, 0) + 1)


def play_group(hosts):
    """The group whose members sign in at the game page, or "": no control node here has one."""
    for h in hosts:
        c = (h.module_settings or {}).get("control") or {}
        if "control" in (h.modules or []) and c.get("play_page"):
            return c.get("play_group") or "games"
    return ""


def disabled(kept, pid, name, day=None, handover=None):
    """Record the disabled id even when a hand-over ends access before the next look."""
    kept.setdefault("back", {}).pop(pid, None)
    kept.setdefault("gone", {}).setdefault(pid, {"day": day or _day(time.time()), "why": "disabled"})["name"] = name
    if handover:
        # A direct end supersedes this app's receipt for a previous Enable of the same id.
        (kept.get("apps") or {}).get(handover, {}).pop("told", None)


def look(kept, answer, now=None, play=""):
    """Update `kept` from the accounts' answer and return the ids confirmed active this time."""
    now = now or time.time()
    day = _day(now)
    people, deleted = read(answer)
    asked = kept.pop("asked", None) or {}
    gone, back, lost = (kept.setdefault(k, {}) for k in ("gone", "back", "lost"))
    before = {"gone": set(gone), "lost": set(lost)}
    on, off = set(asked.get("on") or []), set(asked.get("off") or [])
    for pid in off & back.keys():
        disabled(kept, pid, back[pid]["name"], day)
    for pid, (name, active, _groups) in people.items():
        if not active or pid in off or name in off and (pid in back or pid in on):
            disabled(kept, pid, name, day)
        elif pid in back:
            back[pid]["name"] = name
        elif (pid in on or name in on) and pid in gone and gone[pid]["why"] == "disabled":
            back[pid] = {"name": name, "day": day}
            del gone[pid]
        elif pid in gone:                   # (renamed since: said, and enabled, by the name it has now)
            gone[pid]["name"] = name
    for pid, (name, until) in deleted.items():
        back.pop(pid, None)
        gone[pid] = {"name": name, "day": (gone.get(pid) or {"day": until})["day"], "why": "deleted"}
    # A partial list cannot confirm the request. A disabled or deleted id, or a name now
    # in use by somebody else, must never leave a request for a future account.
    names = {p[0] for p in people.values()}
    # A missing ID may have been renamed. Wait for the directory to identify the account.
    missing = {pid for pid, x in gone.items() if pid not in people and x["why"] == "disabled"
               and (pid in on or x["name"] in on - names)}
    pending = {x["name"] for x in back.values()} | {gone[pid]["name"] for pid in missing}
    ask(kept, on=missing, off=(off - names) & pending)
    admins = {pid for pid, p in people.items() if "admins" in p[2]}
    was = set(kept.get("admins") or [])
    for pid, (name, _active, _groups) in people.items():
        if pid in admins:
            lost.pop(pid, None)
        elif name in (asked.get("noadmin") or []) or (pid in was and admins):
            lost[pid] = {"name": name, "day": day}
    # (without one admin, those before stay noted: the next answer that has some says who is missing)
    kept["admins"] = sorted(admins or {pid for pid in was if pid not in lost})
    kept["again"] = sorted(pid for pid in gone if pid in people and people[pid][1])
    # (who left the game page's group, wherever that was done: a sign-in there asks for the group, an open login does not)
    played, kept["players"] = kept.get("players") or {}, {pid: p[0] for pid, p in people.items() if play and play in p[2]}
    left = [pid for pid in played if play and pid in people and pid not in kept["players"]]
    over(kept, {n for pid in left for n in (played[pid], people[pid][0])}, now, "play_ended")
    kept["read"] = int(now)
    kept.pop("unread", None)
    # (each apart: who left `admins` and is disabled later signed in again in between. Who was taken out of `admins` here: the
    # command ended the logins it meant to end, and one goes on with another role)
    over(kept, {x["name"] for pid, x in gone.items() if pid not in before["gone"]} |
         {x["name"] for pid, x in lost.items() if pid not in before["lost"] and x["name"] not in (asked.get("noadmin") or [])}, now)
    return {pid for pid, p in people.items() if p[1]}


def orders(kept):
    """{op: [ids]} for every app, in the order they are done."""
    return {"begin": sorted(kept.get("back") or {}), "noadmin": sorted(kept.get("lost") or {}), "end": sorted(kept.get("gone") or {})}


def joins(kept):
    """What Enable single sign-on was told of users that the apps have already: [("APP@MACHINE", their user, the account's name, its id)], done
    with the next apply of the machine (handover.join). The id counts: the account may have another name by then."""
    return [(k, u, a["name"], a["id"]) for k, pairs in sorted((kept.get("join") or {}).items()) for u, a in sorted(pairs.items()) if a.get("id")]


def choices(kept, key, names):
    """The last choice for each user, including Nobody. Only an account with an id waits for an apply."""
    return {u: names.get(a["id"], a["name"]) for u, a in ((kept.get("join") or {}).get(key) or {}).items()}


def joining(orders):
    """The machines with an account takeover still waiting."""
    return {key.partition("@")[2] for key, _user, _account, _pid in orders}


def join(kept, key, user, name="", pid=""):
    """An id waits for the apply. A choice of "-" stays until changed. Clear the entry after a successful takeover."""
    pairs = kept.setdefault("join", {}).setdefault(key, {})
    if pid or name == "-":
        pairs[user] = {"id": pid, "name": name}
    else:
        pairs.pop(user, None)
    kept["join"] = {k: v for k, v in kept["join"].items() if v}


def ended(m, app, ids, ssh=None, run=None, reach=None, back=()):
    """These ids named to one app now, for what may not wait for the next look (a hand-over): True once it has ended them all, False when Kiwi has no
    script there. KiwiError when it did not do it. `back`: who waits for an Enable there, for the record of an app that moved without it."""
    got = ask_apps([(m, app)], {"end": list(ids), "defer": sorted(set(back) - set(ids))}, ssh, run, reach)["%s/%s" % (m.name, app)]
    if got["state"] == "waiting":
        raise KiwiError("%s has not ended their access: %s" % (TITLES.get(app, app), got["why"]))
    return got["state"] == "ok"


def _sum(kept):
    return hashlib.sha256(json.dumps(orders(kept), sort_keys=True).encode()).hexdigest()[:16]


def apps(hosts, public=False):
    """[(machine, app)] that sign people in with the network's accounts, or with the public ones."""
    return [(h, m) for h in sorted(hosts, key=lambda h: h.name) for m in sorted(h.modules or [])
            if m not in NOT_APPS and (h.module_settings.get(m) or {}).get(KINDS[public][2])]


def connected(fleet, hosts, public=False):
    """`accounts connect` keeps what it was told in a file of its own (cli.accounts_file), which only an apply puts into the
    settings: here the settings of `hosts` say at least that an app is connected."""
    from . import oauth
    for h in hosts:
        for m in h.modules or []:
            saved = oauth.account(fleet, h.name, m, public)
            if saved is not None:
                s = h.module_settings.setdefault(m, {})
                s[KINDS[public][2]] = s.get(KINDS[public][2]) or saved.get("client") or True


def _told(a):
    """What an app was told last: the sum, "" for nothing. By its time, not by who wrote it down last: a computer and the control
    node each tell the apps, and hear of each other later."""
    told = a.get("told") or {}
    return max(told, key=lambda s: told[s]) if told else ""


def _note(a, told, now):
    """`a["told"]` with this sum as the newest. The others stay a month: one taken out here could be a later one elsewhere."""
    old = {s: at for s, at in (a.get("told") or {}).items() if s != told and at > now - 30 * 86400}
    return dict(old, **{told: max([int(now)] + [at + 1 for at in old.values()])})


def due(kept, found, now):
    """The ones of `found` to ask now: never asked, another answer since, not done, or a day ago."""
    want, out = _sum(kept), []
    for h, app in found:
        a = (kept.get("apps") or {}).get("%s/%s" % (h.name, app)) or {}
        if a.get("state") != "ok" or _told(a) != want or now - a["told"][want] > AGAIN or a.get("open"):
            out.append((h, app))
    return out if any(orders(kept).values()) else []


def _said_as(kept, name, pid):
    """What a request for this account can say: its id, and its name now. Once it was renamed its old name can be somebody else's."""
    who = ((kept.get("gone") or {}).get(pid) or (kept.get("back") or {}).get(pid) or {}) if pid else {}
    return {pid or name, who.get("name") or name}


def enabled_again(kept, name, pid):
    """An Enable here, or an account the directory now reports as active. Older records have only the name."""
    asked, mine = kept.get("asked") or {}, _said_as(kept, name, pid)
    if mine.intersection(asked.get("off") or []):
        return False
    if mine.intersection(asked.get("on") or []):
        return True
    active = set(kept.get("back") or {}) | set(kept.get("again") or [])
    if pid:
        return pid in active
    return any(who["name"] == name and i in active for k in ("gone", "back") for i, who in (kept.get(k) or {}).items())


def pending_ends(kept, found, name, pid, waiting=(), opened=None):
    """Apps still missing confirmation for this account. Older offboardings kept only the name.
    A missing script is not a sign-out. Only a current reply can say what is still open (`opened`)."""
    # Switching a module off removes it from the next pass, even if it still holds sessions.
    known = {"%s/%s" % (h.name, app) for h, app in found}
    keys = sorted(set(waiting) | known)
    ids = {i for i, who in (kept.get("gone") or {}).items() if (i == pid if pid else who["name"] == name)}
    asked = kept.get("asked") or {}
    if not ids or ids.intersection(kept.get("again") or ()) or any(
            (ids | _said_as(kept, name, pid)).intersection(asked.get(k) or []) for k in ("off", "on")):
        return keys
    want, left = _sum(kept), []
    for key in keys:
        a = (kept.get("apps") or {}).get(key) or {}
        if key not in known or a.get("state") != "ok" or _told(a) != want:
            left.append(key)
            continue
        reasons = {a["open"][i] for i in ids.intersection(a.get("open") or {})}
        if reasons:
            left.append(key)
            if opened is not None and len(reasons) == 1:
                opened[key] = reasons.pop()
    return left


# On the machine, as root. On its input: "OP ID" lines. APP.ended keeps the ids that Kiwi ended in the app, so that `begin` opens
# none that somebody disabled in the app itself. An id is written there first; one that was ended before Kiwi came goes out of it
# again. After a move the file may be missing. Rebuild it with the deferred IDs too, but never pass them to the app.
SCRIPT = r'''
t=$(mktemp -d) || exit 1
trap 'rm -rf "$t"' EXIT
cat > "$t/in" || exit 1
d=$(ls -d /home/*/docker/kiwi/people /var/home/*/docker/kiwi/people 2>/dev/null | head -n 1)
keep() { sort -u "$@" > "$e.new" && sync "$e.new" && mv -f "$e.new" "$e" && sync "$d"; }
filter() { grep "$@" || [ "$?" = 1 ]; }
one() { # APP
    e=$d/$1.ended
    if [ ! -e "$e" ]; then
        sed -n -e 's/^begin //p' -e 's/^defer //p' -e 's/^end //p' "$t/in" > "$t/initial" || return 1
        keep "$t/initial" || return 1
    fi
    for op in begin noadmin end; do
        sed -n "s/^$op //p" "$t/in" > "$t/ids" || return 1
        if [ $op = begin ]; then
            filter -xFf "$e" "$t/ids" > "$t/some" && mv "$t/some" "$t/ids" || return 1
        fi
        [ -s "$t/ids" ] || continue
        if [ $op = end ]; then
            filter -vxFf "$e" "$t/ids" > "$t/fresh" || return 1
            keep "$t/ids" "$e" || return 1
        fi
        # (all in one call, as far as one takes them: an app that two accounts sign in to as one user looks whether both are named)
        xargs -n 3000 bash "$d/$1.sh" $op < "$t/ids" > "$t/out"; rc=$?
        cat "$t/out"
        [ $rc = 0 ] && [ "$(tail -n 1 "$t/out")" = done ] || return 1
        case $op in
        begin) remove=$t/ids ;;
        end) sed -n 's/^already //p' "$t/out" > "$t/already" || return 1
             filter -xFf "$t/fresh" "$t/already" > "$t/not" || return 1
             remove=$t/not ;;
        *) continue ;;
        esac
        if [ -s "$remove" ]; then
            filter -vxFf "$remove" "$e" > "$t/left" && keep "$t/left" || return 1
        fi
    done
    return 0
}
umask 077
for a; do
    echo "KIWI-APP $a"
    if [ -z "$d" ] || [ ! -e "$d/$a.sh" ]; then
        echo "KIWI-NONE"
        continue
    fi
    one "$a" 2> "$t/err" < /dev/null; rc=$?
    echo "KIWI-RC $rc"; [ $rc = 0 ] || tail -n 1 "$t/err" | sed 's/^/KIWI-ERR /'
done
'''


def answers(out):
    """{app: {state: ok|waiting|none, why, open: {id: "links N"|"byhand"|"shared"}, changed: [ids]}} of SCRIPT's output."""
    got, a = {}, None
    for line in out.splitlines():
        word, _s, rest = line.partition(" ")
        if word == "KIWI-APP":
            a = got[rest] = {"state": "waiting", "why": "It gave no answer", "open": {}, "changed": []}
        elif a is None:
            continue
        elif word == "KIWI-NONE":
            a.update(state="none", why="")
        elif word == "KIWI-RC":
            a.update(state="ok", why="") if rest == "0" else a.update(why="It failed")
        elif word == "KIWI-ERR" and rest.strip():
            a["why"] = rest.strip()[:200]
        elif word == "changed" and ID.match(rest):
            a["changed"].append(rest)
        elif word == "open" and ID.match(rest.split(" ")[0]):
            a["open"][rest.split(" ")[0]] = rest.partition(" ")[2]
    return got


def ask_apps(found, want, ssh=None, run=None, reach=None, current=None):
    """Every machine at the same time, its apps one after the other: {"MACHINE/APP": answer}."""
    run, reach = run or remote.run, reach or remote.reach
    lines = "".join("%s %s\n" % (op, pid) for op, ids in want.items() for pid in ids).encode()
    by = {}
    for h, app in found:
        by.setdefault(h.name, (h, []))[1].append(app)

    def batch(h, names):
        try:
            target = reach(h, ssh)
            if current and not current():
                raise KiwiError("The accounts changed during the check. Kiwi will check again.")
            got = answers(run(target, "sudo bash -c %s kiwi-people %s" % (shlex.quote(SCRIPT), " ".join(shlex.quote(a) for a in names)), data=lines,
                              timeout=120 + 60 * len(names)).decode(errors="replace"))
        except KiwiError as e:
            got = {a: {"state": "waiting", "why": str(e).splitlines()[0][:200] if str(e) else "It does not answer", "open": {},
                       "changed": []} for a in names}
        return {"%s/%s" % (h.name, a): got.get(a) or {"state": "waiting", "why": "It gave no answer", "open": {}, "changed": []}
                for a in names}

    def one(h, names):
        if not current:
            return batch(h, names)
        # A previous app on this machine may take minutes. Recheck before each grant.
        result = {}
        for name in names:
            result.update(batch(h, [name]))
        return result

    out = {}
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(by)))) as pool:
        for got in pool.map(lambda x: one(*x), by.values()):
            out.update(got)
    return out


def took(kept, found, asked_sum, got, now):
    """Only a successful reply to the full request from every app can retire an Enable."""
    kept_apps = kept.setdefault("apps", {})
    for name in [n for n in kept_apps if n not in {"%s/%s" % (h.name, a) for h, a in found}]:
        del kept_apps[name]
    for name, a in got.items():
        kept_apps[name] = {"told": _note(kept_apps.get(name) or {}, asked_sum, now), "state": a["state"], "why": a["why"], "open": a["open"],
                           "since": (kept_apps.get(name) or {}).get("since") if (kept_apps.get(name) or {}).get("state") in ("waiting", "none")
                           and a["state"] != "ok" else int(now)}
    mine = [kept_apps.get("%s/%s" % (h.name, a)) or {} for h, a in found]
    if (mine and not (kept.get("asked") or {}).get("off") and asked_sum == _sum(kept)
            and all(_told(a) == asked_sum and a.get("state") == "ok" for a in mine)):
        # (`back` stays some days: a control node that did not hear of an Enable at once had ended the person again by then, and
        # opens the apps as soon as it hears. An app opens only who was ended here, so asking again changes nothing)
        stay = {p: x for p, x in (kept.get("back") or {}).items() if x["day"] > _day(now - BACK * 86400)}
        if stay != (kept.get("back") or {}) or kept.get("lost"):
            kept["back"], kept["lost"] = stay, {}
            new = _sum(kept)                        # (the same people are ended as before: no app is asked again for that)
            for h, a in found:
                kept_apps["%s/%s" % (h.name, a)]["told"] = _note(kept_apps["%s/%s" % (h.name, a)], new, now)


def owed(kept, now):
    """Whether an app may have to be asked again, or the accounts: a network without a control node, where `status` and `apply` do
    it. Not within AGAIN_WAITING seconds of the last try."""
    return (kept.get("tried") or 0) <= now - AGAIN_WAITING and bool(any(orders(kept).values()) or kept.get("unread") or kept.get("asked"))


def waits(kept, now, found, accounts):
    """The machines whose answer is missing then: of `found` (apps) what is `due`, and `accounts`, the accounts app's machine,
    when it did not answer the last look or a person's word was not worked out yet."""
    if not owed(kept, now):
        return set()
    return {h.name for h, _app in due(kept, found, now)} | ({accounts} if kept.get("unread") or kept.get("asked") else set())


def forget(kept, name, answer):
    """An erased person's id is named to no app any more, once the accounts have no note of it either: somebody of the same
    name whose data is kept stays."""
    people, deleted = read(answer)
    for key in ("gone", "back", "lost"):
        for pid in [p for p, x in (kept.get(key) or {}).items() if x["name"] == name and p not in people and p not in deleted]:
            del kept[key][pid]
            for a in (kept.get("apps") or {}).values():
                (a.get("open") or {}).pop(pid, None)


def settle(change, state, hosts, accounts, ssh=None, run=None, reach=None, now=None, every=False, erased=None,
           public=False):
    """One look: the accounts read, the apps asked that have to be. `change(mutate)` changes the network's state, `state()`
    reads it; `erased`: the name of who was just erased. What there is to say, as status() gives it."""
    run_, reach_, at, now = run or remote.run, reach or remote.reach, now, now or time.time()
    key, script, _client = KINDS[public]
    found = apps(hosts, public)
    active = set()

    cmd = 'S=$(ls /home/*/docker/kiwi/%s.sh /var/home/*/docker/kiwi/%s.sh 2>/dev/null | head -1); sudo sh "$S" people' % (script, script)

    def refresh():
        def update(s):
            kept = s.setdefault(key, {})
            # An accounts command can finish while the list is on its way. Its request belongs to the next read.
            if any(kept.get(k) != before.get(k) for k in ("asked", "back", "gone")):
                raise Changed("The accounts changed during the check. Kiwi will check again.")
            active.update(look(kept, answer, at, "" if public else play_group(hosts)))
            if erased:
                forget(kept, erased, answer)

        active.clear()
        try:
            for left in (2, 1, 0):
                before = state().get(key) or {}
                answer = run_(reach_(accounts, ssh), cmd, timeout=300).decode(errors="replace").strip().splitlines()
                answer = answer[-1] if answer else ""
                try:
                    change(update)
                    return ""
                except Changed:
                    if not left:
                        raise
        except KiwiError as e:
            unknown = str(e).splitlines()[0][:200] if str(e) else "The accounts app does not answer"
            change(lambda s: s.setdefault(key, {}).update(unread={"why": unknown, "since": (
                (s[key].get("unread") or {}).get("since") or int(now))}))
            return unknown

    unknown = refresh()
    # Revocations can still go out without a fresh answer. Only acknowledge the orders actually sent.
    names = {"%s/%s" % (h.name, a) for h, a in found}
    if set((state().get(key) or {}).get("apps") or {}) - names:     # (an app that is no more is waited for no longer)
        change(lambda s: [s[key]["apps"].pop(n) for n in list(s[key]["apps"]) if n not in names])
    kept = state().get(key) or {}
    ask_now = found if every and any(orders(kept).values()) else due(kept, found, now)
    send = dict(kept, back={pid: who for pid, who in (kept.get("back") or {}).items() if pid in active})

    def current():
        latest = state().get(key) or {}
        return not (latest.get("asked") or {}).get("off") and latest.get("back") == kept.get("back") and not latest.get("unread")

    def deliver(targets, batch, guard=None):
        want = _sum(batch)
        instructions = orders(batch)
        instructions["defer"] = sorted((kept.get("back") or {}).keys() - batch["back"].keys())
        got = ask_apps(targets, instructions, ssh, run, reach, guard)
        change(lambda s: took(s.setdefault(key, {}), found, want, got, now))
        return state().get(key) or {}

    if ask_now and any(orders(send).values()):
        kept = deliver(ask_now, send, current if send["back"] else None)
        # A later Disable may still be a name. Resolve it again in case the name changed hands.
        if send["back"] and (kept.get("asked") or {}).get("off"):
            unknown = refresh()
            # A missing read must not lose the disable that triggered this check.
            kept = state().get(key) or kept
        # While the directory is away undo the grant to the ID we just sent. Leave the request pending.
        off = (kept.get("asked") or {}).get("off") or ()
        stop = {pid: who for pid, who in send["back"].items() if pid in off or who["name"] in off}
        gone = kept.get("gone") or {}
        if stop or send["back"].keys() & gone.keys() or gone.keys() - (send.get("gone") or {}).keys():
            kept = deliver(found, dict(kept, back={}, gone=gone | stop))
    elif ask_now and kept.get("back"):
        # A new app has no receipt yet, even if the directory could confirm none of the IDs.
        change(lambda s: [s.setdefault(key, {}).setdefault("apps", {}).setdefault(n, {"since": int(now)}) for n in names])
        kept = state().get(key) or {}
    return dict(status(kept, found), unknown=unknown)


# the container whose running an app's script asks for first (modules/*/*people*.j2), without k[nm]-; the others are called like the app
CONTAINERS = {"cloud": "nextcloud-aio-nextcloud", "immich": "immich-db"}
_UP = re.compile(r"^container=(?:k[nm]-)?([^|]+)\|running\|Up (\d+|About a|Less than a) (second|minute)s?(?: \(healthy\))?\|", re.M)


def started(text, app):
    """How many seconds ago this app's container started, (at most, at least), as its machine's report says it: "Up 47 seconds (healthy)", and from a
    minute on "Up 3 minutes". None: it is off, not ready yet, up for an hour or longer, or the report does not say."""
    for name, n, unit in _UP.findall(text):
        if name == CONTAINERS.get(app, app):
            n, one = int(n) if n.isdigit() else int(n.startswith("About")), 60 if unit == "minute" else 1
            return (n + 1) * one, n * one
    return None


def status(kept, found=None):
    """For the page, the app and the command line: `waiting` [{machine, app, title, why, since}], the apps that do not have it
    yet; `open` [{name, id, machine, app, title, what: links|byhand|shared|none, n}], what a person has to look at; `again` [{name,
    day}]: active in the accounts, ended in the apps."""
    gone, waiting, still = kept.get("gone") or {}, [], []
    want = _sum(kept) if kept.get("back") else ""
    names = {"%s/%s" % (h.name, a) for h, a in found} if found is not None else None
    for key, a in sorted((kept.get("apps") or {}).items()):
        if names is not None and key not in names:
            continue
        machine, _s, app = key.partition("/")
        about = {"machine": machine, "app": app, "title": TITLES.get(app, app)}
        if a.get("state") in ("waiting", "none"):
            why = "Its script is not there. Apply %s" % machine if a["state"] == "none" else a.get("why") or ""
            waiting.append(dict(about, why=why, since=a.get("since") or 0))
        elif (kept.get("asked") or {}).get("on") or want and _told(a) != want:
            waiting.append(dict(about, why="Kiwi will retry when the accounts confirm access.", since=kept.get("read") or 0))
        for pid, who in sorted(gone.items(), key=lambda x: x[1]["name"]):
            what = "none" if a.get("state") == "none" else (a.get("open") or {}).get(pid)
            if what:
                word, _s, n = what.partition(" ")
                still.append(dict(about, name=who["name"], id=pid, day=who["day"], what=word, n=int(n) if n.isdigit() else 0))
    return {"waiting": waiting, "open": still, "again": [{"name": gone[p]["name"], "day": gone[p]["day"]} for p in kept.get("again") or [] if p in gone],
            "ended": len(gone), "unread": kept.get("unread") or {}}


def everybody(state, own=True, public=True):
    """status() of the network's accounts and the public ones together, from the network's state. `own`, `public`: whether
    the network has these accounts (what was noted of an accounts app that is no more waits for nothing)."""
    out = status(own and state.get("people") or {})
    more = status(public and state.get("people_public") or {})
    seen = {(w["machine"], w["app"]) for w in out["waiting"]}
    out["waiting"] += [w for w in more["waiting"] if (w["machine"], w["app"]) not in seen]
    out["open"] += more["open"]
    out["again"] += [dict(a, public=True) for a in more["again"]]
    out["ended"] += more["ended"]
    out["unread"] = out["unread"] or (dict(more["unread"], public=True) if more["unread"] else {})
    return out


def words(s):
    """status() in lines, for the command line and the log."""
    out = ["The accounts are not known now (%s): nobody's access is changed" % s["unknown"]] if s.get("unknown") else []
    out += ["%s on %s has it not yet: %s" % (w["title"], w["machine"], w["why"]) for w in s["waiting"]]
    out += ["%s: %s" % (x["name"], still_open(x)) for x in s["open"]]
    out += ["%s is active in the accounts, but ended in the apps since %s: enable the account to open them" % (a["name"], a["day"])
            for a in s["again"]]
    return out


def still_open(x):
    """What of a person is still open in an app, and what to do."""
    where = "%s on %s" % (x["title"], x["machine"])
    if x["what"] == "links":
        return "%d public link%s still open in %s: end %s there" % (x["n"], "" if x["n"] == 1 else "s", where, "it" if x["n"] == 1 else "them")
    if x["what"] == "shared":
        return "another account signs in to %s as the same user: look who it belongs to" % where
    if x["app"] == "vault":
        return "the master password still logs in to %s: disable the user on its admin page" % where
    return "sessions in %s are not ended: remove the user's access there" % where
