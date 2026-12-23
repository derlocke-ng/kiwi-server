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

What is kept (the network's state, "people"; no secret): `gone` {id: [name, day, disabled|deleted]}, `back` and `lost` {id:
[name, day]} until every app has it, `admins` [ids], `asked` {on|noadmin: [names]}: a person's word not worked out yet,
`ended` {name: when}: the logins at the control page and the game page that began before then are over (Control), `apps` {"MACHINE/APP": {sum, at, state, why, open}}. Written before any app is asked: a cut in between is made up for by
the next look. Erasing data is a step of its own (erase.py); nothing here deletes any."""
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
AGAIN = 86400                               # an app is asked anew this often although nothing changed: its data may be a restored copy
TITLES = {"cloud": "Nextcloud", "git": "Forgejo", "immich": "Immich", "paperless": "Paperless", "vault": "Vaultwarden"}


class NotKnown(KiwiError):
    """The accounts did not say who there is: nothing may follow from that."""


def _day(now):
    return time.strftime("%Y-%m-%d", time.gmtime(now))


def _names(values):
    return {str(v).split("@")[0] for v in values if v}


def read(answer):
    """`accounts.sh people` as ({id: (name, active, admin)}, {id: (name, day)} of the deleted ones). NotKnown when it is no
    such answer, or says that there is no account at all."""
    try:
        answer = json.loads(answer) if isinstance(answer, (str, bytes)) else answer
        entries, earlier = answer["people"], answer["earlier"]
        people, now = {}, time.time()
        for e in entries:
            a = e.get("attrs") or e
            pid, name = (a.get("uuid") or [""])[0], (a.get("name") or [""])[0]
            if ID.match(pid) and name:
                people[pid] = (name, not _expired(a, now), "admins" in _names(a.get("memberof") or []))
        deleted = {x["id"]: (x["name"], x["until"]) for x in earlier if ID.match(x["id"]) and x["id"] not in people}
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        raise NotKnown("the accounts app gave no list of its accounts")
    if not people:
        raise NotKnown("the accounts app has no account")
    return people, deleted


def _expired(a, now):
    """Disabled is an expiry that has passed (accounts.sh disable). Not "valid from": who starts next month was never here."""
    return bool(a.get("account_expire")) and not scim.active({"account_expire": a["account_expire"]}, now)


def ask(kept, on=(), noadmin=()):
    """A person's word, by name, noted before the accounts are read: `on` enabled, `noadmin` out of `admins`."""
    for key, names in (("on", on), ("noadmin", noadmin)):
        if names:
            asked = kept.setdefault("asked", {})
            asked[key] = sorted(set(asked.get(key) or []) | set(names))


def over(kept, names, now):
    """The logins of `names` at the control page and the game page end: noted for longer than one lasts."""
    ended = kept.setdefault("ended", {})
    for n in [n for n, at in ended.items() if at < now - 8 * 86400]:
        del ended[n]
    ended.update({n: int(now) for n in names})


def look(kept, answer, now=None):
    """Work out who is named to the apps from the accounts' answer, into `kept` (changed in place)."""
    now = now or time.time()
    day = _day(now)
    people, deleted = read(answer)
    asked = kept.pop("asked", None) or {}
    gone, back, lost = (kept.setdefault(k, {}) for k in ("gone", "back", "lost"))
    before = set(gone) | set(lost)
    for pid, (name, active, _admin) in people.items():
        if not active:
            back.pop(pid, None)
            gone.setdefault(pid, [name, day, "disabled"])
        elif name in (asked.get("on") or []) and pid in gone:
            back[pid] = [name, day]
            del gone[pid]
    for pid, (name, until) in deleted.items():
        back.pop(pid, None)
        gone[pid] = [name, (gone.get(pid) or [0, until])[1], "deleted"]
    admins = {pid for pid, p in people.items() if p[2]}
    was = set(kept.get("admins") or [])
    for pid, (name, _active, admin) in people.items():
        if admin:
            lost.pop(pid, None)
        elif name in (asked.get("noadmin") or []) or (pid in was and admins):
            lost[pid] = [name, day]
    # (without one admin, those before stay noted: the next answer that has some says who is missing)
    kept["admins"] = sorted(admins or {pid for pid in was if pid not in lost})
    kept["again"] = sorted(pid for pid in gone if pid in people and people[pid][1])
    kept["read"] = int(now)
    over(kept, {x[0] for k in (gone, lost) for pid, x in k.items() if pid not in before}, now)


def orders(kept):
    """{op: [ids]} for every app, in the order they are done."""
    return {"begin": sorted(kept.get("back") or {}), "noadmin": sorted(kept.get("lost") or {}), "end": sorted(kept.get("gone") or {})}


def _sum(kept):
    return hashlib.sha256(json.dumps(orders(kept), sort_keys=True).encode()).hexdigest()[:16]


def apps(hosts, public=False):
    """[(machine, app)] that sign people in with the network's accounts, or with the public ones."""
    return [(h, m) for h in sorted(hosts, key=lambda h: h.name) for m in sorted(h.modules or [])
            if m not in NOT_APPS and (h.module_settings.get(m) or {}).get(KINDS[public][2])]


def due(kept, found, now):
    """The ones of `found` to ask now: never asked, another answer since, not done, or a day ago."""
    want, out = _sum(kept), []
    for h, app in found:
        a = (kept.get("apps") or {}).get("%s/%s" % (h.name, app)) or {}
        if a.get("sum") != want or a.get("state") != "ok" or now - (a.get("at") or 0) > AGAIN:
            out.append((h, app))
    return out if any(orders(kept).values()) else []


# On the machine, as root. On its input: "OP ID" lines. APP.ended keeps the ids that Kiwi ended in the app, so that `begin` opens
# none that somebody disabled in the app itself. An id is written there first; one that was ended before Kiwi came goes out of it
# again. Without the file (a new one, or an app moved here with its data) nothing is known of that: then all of them count as Kiwi's.
SCRIPT = r'''
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT; cat > "$t/in"
d=$(ls -d /home/*/docker/kiwi/people /var/home/*/docker/kiwi/people 2>/dev/null | head -n 1)
keep() { sort -u > "$e.new" && sync "$e.new" && mv -f "$e.new" "$e" && sync "$d"; }
one() { # APP
    e=$d/$1.ended; old=; [ -e "$e" ] && old=1 || : > "$t/none"
    for op in begin noadmin end; do
        sed -n "s/^$op //p" "$t/in" > "$t/ids"
        [ $op != begin ] || { [ -z "$old" ] || grep -xFf "$e" "$t/ids" > "$t/some"; [ -z "$old" ] || mv "$t/some" "$t/ids"; }
        [ -s "$t/ids" ] || continue
        if [ $op = end ]; then
            if [ -n "$old" ]; then grep -vxFf "$e" "$t/ids" > "$t/fresh"; else : > "$t/fresh"; fi
            cat "$t/ids" $([ -z "$old" ] || echo "$e") | keep || return 1
        fi
        xargs -n 500 bash "$d/$1.sh" $op < "$t/ids" > "$t/out"; rc=$?
        cat "$t/out"
        [ $rc = 0 ] && [ "$(tail -n 1 "$t/out")" = done ] || return 1
        case $op in
        begin) [ -z "$old" ] || { grep -vxFf "$t/ids" "$e" || :; } | keep || return 1 ;;
        end) sed -n 's/^already //p' "$t/out" | grep -xFf "$t/fresh" > "$t/not" && { grep -vxFf "$t/not" "$e" || :; } | keep ;;
        esac
    done
    return 0
}
umask 077
for a; do
    echo "KIWI-APP $a"
    if [ -z "$d" ] || [ ! -e "$d/$a.sh" ]; then echo "KIWI-NONE"; continue; fi
    one "$a" 2> "$t/err" < /dev/null; rc=$?
    echo "KIWI-RC $rc"; [ $rc = 0 ] || tail -n 1 "$t/err" | sed 's/^/KIWI-ERR /'
done
'''


def answers(out):
    """{app: {state: ok|waiting|none, why, open: {id: "links N"|"byhand"}, changed: [ids]}} of SCRIPT's output."""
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


def ask_apps(found, want, ssh=None, run=None, reach=None):
    """Every machine at the same time, its apps one after the other: {"MACHINE/APP": answer}."""
    run, reach = run or remote.run, reach or remote.reach
    lines = "".join("%s %s\n" % (op, pid) for op, ids in want.items() for pid in ids).encode()
    by = {}
    for h, app in found:
        by.setdefault(h.name, (h, []))[1].append(app)

    def one(h, names):
        try:
            got = answers(run(reach(h, ssh), "sudo bash -c %s kiwi-people %s" % (shlex.quote(SCRIPT), " ".join(shlex.quote(a) for a in names)), data=lines,
                              timeout=120 + 60 * len(names)).decode(errors="replace"))
        except KiwiError as e:
            got = {a: {"state": "waiting", "why": str(e).splitlines()[0][:200] if str(e) else "It does not answer", "open": {},
                       "changed": []} for a in names}
        return {"%s/%s" % (h.name, a): got.get(a) or {"state": "waiting", "why": "It gave no answer", "open": {}, "changed": []}
                for a in names}
    out = {}
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(by)))) as pool:
        for got in pool.map(lambda x: one(*x), by.values()):
            out.update(got)
    return out


def took(kept, found, asked_sum, got, now):
    """The apps' answers into `kept`. What was only to be passed on once (back, lost) goes when every app has it."""
    kept_apps = kept.setdefault("apps", {})
    for name in [n for n in kept_apps if n not in {"%s/%s" % (h.name, a) for h, a in found}]:
        del kept_apps[name]
    for name, a in got.items():
        kept_apps[name] = {"sum": asked_sum, "at": int(now), "state": a["state"], "why": a["why"], "open": a["open"],
                           "since": (kept_apps.get(name) or {}).get("since") if (kept_apps.get(name) or {}).get("state") == "waiting"
                           and a["state"] == "waiting" else int(now)}
    if asked_sum == _sum(kept) and all(kept_apps.get("%s/%s" % (h.name, a), {}).get("sum") == asked_sum and
                                       kept_apps["%s/%s" % (h.name, a)]["state"] != "waiting" for h, a in found):
        if kept.get("back") or kept.get("lost"):
            kept["back"], kept["lost"] = {}, {}
            new = _sum(kept)                        # (the same people are ended as before: no app is asked again for that)
            for h, a in found:
                kept_apps["%s/%s" % (h.name, a)]["sum"] = new


def forget(kept, name, answer):
    """An erased person's id is named to no app any more, once the accounts have no note of it either: somebody of the same
    name whose data is kept stays."""
    people, deleted = read(answer)
    for key in ("gone", "back", "lost"):
        for pid in [p for p, x in (kept.get(key) or {}).items() if x[0] == name and p not in people and p not in deleted]:
            del kept[key][pid]
            for a in (kept.get("apps") or {}).values():
                (a.get("open") or {}).pop(pid, None)


def settle(change, state, hosts, accounts, ssh=None, run=None, reach=None, now=None, every=False, erased=None,
           public=False):
    """One look: the accounts read, the apps asked that have to be. `change(mutate)` changes the network's state, `state()`
    reads it; `erased`: the name of who was just erased. What there is to say, as status() gives it."""
    run_, reach_, now = run or remote.run, reach or remote.reach, now or time.time()
    key, script, _client = KINDS[public]
    found = apps(hosts, public)
    cmd = 'S=$(ls /home/*/docker/kiwi/%s.sh /var/home/*/docker/kiwi/%s.sh 2>/dev/null | head -1); sudo sh "$S" people' % (script, script)
    try:
        answer = run_(reach_(accounts, ssh), cmd, timeout=150).decode(errors="replace").strip().splitlines()
        answer, unknown = answer[-1] if answer else "", ""
        change(lambda s: look(s.setdefault(key, {}), answer, now))
        if erased:
            change(lambda s: forget(s[key], erased, answer))
    except KiwiError as e:
        unknown = str(e).splitlines()[0] if str(e) else "The accounts app does not answer"
    # (what is known from before still goes to an app that did not have it)
    kept = state().get(key) or {}
    ask_now = found if every and any(orders(kept).values()) else due(kept, found, now)
    if ask_now:
        want = _sum(kept)
        got = ask_apps(ask_now, orders(kept), ssh, run, reach)
        change(lambda s: took(s.setdefault(key, {}), found, want, got, now))
        kept = state().get(key) or {}
    return dict(status(kept, found), unknown=unknown)


def status(kept, found=None):
    """For the page, the app and the command line: `waiting` [{machine, app, title, why, since}], the apps that do not have it
    yet; `open` [{name, id, machine, app, title, what: links|byhand|none, n}], what a person has to look at; `again` [{name,
    day}]: active in the accounts, ended in the apps."""
    gone, waiting, still = kept.get("gone") or {}, [], []
    names = {"%s/%s" % (h.name, a) for h, a in found} if found is not None else None
    for key, a in sorted((kept.get("apps") or {}).items()):
        if names is not None and key not in names:
            continue
        machine, _s, app = key.partition("/")
        about = {"machine": machine, "app": app, "title": TITLES.get(app, app)}
        if a.get("state") == "waiting":
            waiting.append(dict(about, why=a.get("why") or "", since=a.get("since") or 0))
        for pid, (name, day, _why) in sorted(gone.items(), key=lambda x: x[1][0]):
            what = "none" if a.get("state") == "none" else (a.get("open") or {}).get(pid)
            if what:
                word, _s, n = what.partition(" ")
                still.append(dict(about, name=name, id=pid, day=day, what=word, n=int(n) if n.isdigit() else 0))
    return {"waiting": waiting, "open": still, "again": [{"name": gone[p][0], "day": gone[p][1]} for p in kept.get("again") or [] if p in gone],
            "ended": len(gone)}


def everybody(state):
    """status() of the network's accounts and the public ones together, from the network's state."""
    out = status(state.get("people") or {})
    more = status(state.get("people_public") or {})
    seen = {(w["machine"], w["app"]) for w in out["waiting"]}
    out["waiting"] += [w for w in more["waiting"] if (w["machine"], w["app"]) not in seen]
    out["open"] += more["open"]
    out["again"] += [dict(a, public=True) for a in more["again"]]
    out["ended"] += more["ended"]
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
    if x["app"] == "vault":
        return "the master password still logs in to %s: disable the user on its admin page" % where
    return "sessions in %s are not ended: remove the user's access there" % where
