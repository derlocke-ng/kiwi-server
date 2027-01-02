"""Offboarding (backlog 184; the owner, 18 Dec 2026: remove an admin's account and controllers and rotate what they could
know). A person who managed the network leaves: their account, controllers and VPN devices end at once, then the control
node makes new what they could know, one job after the other. What they own in Nextcloud, Forgejo and Paperless goes to somebody else,
when the admin names one (handover.py), after their access there has ended. Somebody without an account (backlog 742) is the name that
stands at their controllers and devices (persons.py); there is then no account to disable, but their user in each app that is named; the rest is the same.

What they could know is worked out, not asked. A controller holds the network's data, so whoever had one knows all of it; the
audit log says which LUKS passwords and logins were shown to somebody without one. What only a person can change (an app's
own admin password, the hosting provider's token) is listed, with its Done.

The state is offboard.json in the control node's folder: names, steps and times, no secret. A restart goes on where it was,
and so does the spare control node that took over: the file goes there too. The one that was replaced does nothing more."""
import contextlib
import json
import os
import re
import threading
import time

from . import emergencylogin, fleetstate, handover, health, people as peoplemod, persons as personsmod, providers, store as storemod, titles, util
from .util import KiwiError

PERSON = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")       # (an account's name is one too; control.PERSON)
FILE = "offboard.json"
KEEP = 50                       # finished ones kept, for who asks later (their audit entries stay as the log's do)
TRIES = 3                       # a job that this node's own restart cut is started again, so often at most
AGAIN = 2                       # a rotation whose job ended well and that still shows none since they left: so often anew
REPORT_WAIT = 3600              # seconds the machines have after a new seed to report with their new key: then it says who did not
WAIT = 3                        # seconds a click waits for what follows it: in the usual case all of it is done by then
DESK_DAYS = 7                   # a desktop's disk takes its new LUKS password with its agent's next report: so long waited for
DISK_PIN = " (LUKS password)"   # rotate.left_behind, including in existing offboard.json records
SETTLED = ("ok", "skipped")
ACCESS = ("account", "controller", "device")
# each rotation: the job that does it. `of`: what a key's second half goes in as
JOBS = {"ssh": ("rotate", ""), "seed": ("rotate-seed", ""), "ring": ("rotate-ring", "module"), "luks": ("rotate-luks", "hosts"),
        "ca": ("rotate-ca", ""), "wireguard": ("rotate-wireguard", "module"), "off": ("handover", "app"), "over": ("handover", "app")}
PLAIN = ("luks", "off", "over") # no rotation of Rotate keys: nothing of it stood anywhere before
LONG = ("ca", "wireguard")      # a job only begins these: every machine takes the new one, then the control node finishes it
TIED = "Desktops' LUKS passwords derive from it"
TIED_OFF = "Nothing is handed over while the user can still log in"
SILENT = "It did not answer: "    # (an app whose things nobody saw before it began)
UNKNOWN = "Not known yet"       # what they knew, while a controller has no person: it may be theirs, with all of the network's data
# the apps where whoever logged in as the app's own admin can make an API key that no rotation ends (tried 29 Dec 2026, backlog 742)
API_KEYS = {"git": "Forgejo", "immich": "Immich", "paperless": "Paperless"}
# the apps whose users can be made in the app itself, apart from the accounts app: one of them may be this person's. Those that
# sign people in with their account have only the ones from before. Also the words of "Open Nextcloud"
OWN_USERS = {"cloud": "Nextcloud", "git": "Forgejo", "immich": "Immich", "paperless": "Paperless", "vault": "Vaultwarden", "opencloud": "OpenCloud",
             "portainer": "Portainer", "btcpay": "BTCPay", "authenticator": "2FAuth"}


def knew(name, controllers, log):
    """What the audit log says `name` saw: {"luks": {machine: day}, "logins": {machine: day}, "media": {machine: day},
    "rescue": {machine: day}, "console": {machine: day}, "devices": {device: day}, "signed": day, "copy": day, "fleet": day, "worked": day,
    "recovery": day, "onion": day, "scim": day, "provider": day}, each with the last day. Theirs is an entry that names
    them, their account's login, or one of their controllers (entries from before controllers had a person name the
    controller only). `worked`: they did something at a controller, their own or a shared one: it held the network's
    data. `log`: the newest first, as Control.audit_tail gives it."""
    out = {"luks": {}, "logins": {}, "console": {}, "media": {}, "rescue": {}, "devices": {}, "desktops": {}, "at": {}, "signed": "", "copy": "",
           "fleet": "", "worked": "", "recovery": "", "onion": "", "scim": "", "provider": ""}
    for e in reversed(log or []):
        # (an emergency login in their name counts: too much is rotated then, never too little)
        if e.get("person") != name and e.get("user") not in ("account:" + name, emergencylogin.user(name)) and \
                not (e.get("user") in controllers and not e.get("person")):
            continue
        what, day, hosts = str(e.get("what") or ""), str(e.get("time") or "")[:10], e.get("hosts") or []
        if e.get("person") == name and not str(e.get("user") or "").startswith("account:"):
            out["worked"] = day
            out["at"][str(e.get("user") or "")] = day           # (the controller they did it at)
        if what in ("LUKS password shown", "unlock kit fetched"):
            out["luks"].update({str(h): day for h in hosts})
        elif what.startswith("login shown: Console password"):         # (typed by somebody: no rotation changes it)
            out["console"].update({str(h): day for h in hosts})
        elif what == "logins shown" or what.startswith("login shown: "):
            out["logins"].update({str(h): day for h in hosts})
        elif what == "install media fetched":
            out["media"].update({str(h): day for h in hosts})
        elif what == "rescue password shown":
            out["rescue"].update({str(h): day for h in hosts})
        elif what.startswith("added the device ") and len(what.split()) > 3:
            out["devices"][what.split()[3]] = day
        elif what.startswith(("added the desktop ", "added the managed desktop ")):
            out["desktops"][what.split()[4 if what.split()[2] == "managed" else 3]] = day
        elif what.startswith("an SSH key signed"):
            out["signed"] = day
        elif what == "downloaded a network backup":
            out["copy"] = day
        elif what == "fetched the fleet":
            out["fleet"] = day
        elif what == "a new recovery key":
            out["recovery"] = day
        elif what.startswith("showed the client authorization key"):
            out["onion"] = day
        elif what == "SCIM token made":
            out["scim"] = day
        elif what.startswith("signing in at the hosting provider"):
            out["provider"] = day
    return out


def rotations(all_data, seen, rot, disks, desks=(), unset=False):
    """What is made new: [{key, title, why, on, hosts, with}] in the order it is done. `all_data`: they had a controller, or a
    copy of the network's data. `rot`: the control node's rotation (Control.rotation); `disks`: the machines and desktops
    whose LUKS password the network keeps, `desks`: the desktops among them. `on`: they could know it. `with`: the step
    this one always goes with. A desktop's LUKS password is made from the seed: for who held the network's data a new
    one says nothing while the seed is the old one, so the service secrets are rotated whenever those are (TIED).
    `unset`: a controller has no person: whether they held the network's data is not known."""
    held = "They held the network's data" if all_data else ""
    no = UNKNOWN if unset else "Not seen by them"
    logins = sorted(seen["logins"])         # (a shared login that was shown to them: the seed gives it anew)
    known = held or ("Logins shown to them: %s" % ", ".join(logins) if len(", ".join(logins)) < 18 else
                     "Logins of %d machines shown to them" % len(logins)) if held or logins else ""
    tied = bool(held and desks)
    out = [{"key": "ssh", "title": "SSH keys", "on": bool(held or seen["signed"]),
            "why": held or ("They had an SSH key signed on %s" % seen["signed"] if seen["signed"] else no)},
           dict({"key": "seed", "title": "Service secrets", "on": bool(known),
                 "why": (TIED if tied else known) + ". Some apps restart" if known else no}, **({"with": "luks"} if tied else {}))]
    for r in rot.get("rings") or []:
        out.append({"key": "ring:%s" % r["name"], "title": "Tang keys: %s" % r["name"], "on": bool(held), "why": held or no})
    shown = [d for d in disks if d in seen["luks"]]
    if disks:
        which = list(disks) if held or not shown else shown
        out.append({"key": "luks", "title": "LUKS passwords", "hosts": which, "on": bool(held or shown),
                    "why": ("%d disks: they held them all" % len(which) if len(which) > 1 else "1 disk: they held it") if held else
                    "Shown to them: %s" % ", ".join(shown) if shown else UNKNOWN if unset else "Not shown to them"})
    if (rot.get("ca") or {}):
        out.append({"key": "ca", "title": "CA certificate", "on": bool(held),
                    "why": "They held it. The old one stays trusted a while" if held else no})
    for w in rot.get("wireguard") or []:
        out.append({"key": "wireguard:%s" % w["name"], "title": "WireGuard key: %s" % w["name"], "on": bool(held),
                    "why": held or no})
    return out


def by_hand(all_data, seen, admin, shared, jabber, token, keys=(), apps=(), kept=(), added=None, desks=None, others=(), offsite=(),
            password=True, own=(), api=(), users=(), whose=None):
    """What only a person can change: [{key, title, why, do}]. `keys`: the names of the SSH keys somebody put into the
    settings (admin.ssh_keys): the rotation leaves them in, and one of them may be this person's own. `apps`, `kept`:
    the apps whose own admin password no rotation changes, and the other generated secrets none changes (rotate.kept),
    for who held the network's data. `added`: {device: day}, the VPN devices they added that are still there; `others`: the
    ones somebody else added, one of which may be theirs. `offsite`: the backup servers with an offsite copy: its login is
    the provider's, and was in the data they held. `password`: does the network have one? `own`: [(machine, app)] whose admin
    password somebody set in the app (rotate.theirs); `api`: [(machine, app, its web address)] of API_KEYS; `users`: the same of the
    apps whose users are not the accounts app's (OWN_USERS), a group of their own (`group`: "users") that names the API keys itself.
    `whose`: {(machine, app): their user there}, where the app was asked. `desks`: {desktop: why it is on the list}. `open`: what the line's button says, where that is not Open."""
    admins = all_data or seen["logins"]         # (they could log in to the apps as their admin)
    out = []
    if keys:
        said = ", ".join(keys)
        out.append({"key": "ssh-keys", "title": "Added SSH keys", "why": "Is one theirs? %s" % said if len(said) < 40
                    else "Is one of these %d theirs?" % len(keys), "do": "/settings"})
    if password and (admin or all_data):
        out.append({"key": "password", "title": "Network password", "why": "Change it if they knew it", "do": "network-password", "open": "New password…"})
    if seen["recovery"]:
        out.append({"key": "recovery", "title": "Recovery key", "why": "They made it on %s" % seen["recovery"], "do": "/controllers"})
    for d, day in sorted((added or {}).items()):
        out.append({"key": "added:%s" % d, "title": d, "why": "VPN device they added on %s" % day, "do": "device-remove:%s" % d})
    if others:
        said = ", ".join(others)
        out.append({"key": "devices", "title": "VPN devices", "why": "Is one theirs? %s" % said if len(said) < 34
                    else "Is one of these %d theirs?" % len(others), "do": "/devices"})
    for d, why in sorted((desks or {}).items()):
        out.append({"key": "desk:%s" % d, "title": d, "why": why, "do": "/desktops/%s" % d})
    for h, day in sorted(seen["logins"].items()):
        out.append({"key": "logins:%s" % h, "title": "Logins: %s" % h, "why": "Shown to them on %s" % day, "do": "logins:%s" % h})
    for h, day in sorted(seen["console"].items()):
        out.append({"key": "console:%s" % h, "title": "Console password: %s" % h, "why": "Shown to them on %s" % day, "do": "/settings"})
    for h, a in own if admins else ():
        out.append(own_word(h, a))
    for h, a, at in users:
        out.append({"key": "user:%s/%s" % (h, a), "group": "users", "title": titles.title(a), "why": short("User %s" % whose[(h, a)], at or h) if whose and (h, a) in whose else at or h,
                    "do": "https://" + at if at else "logins:%s" % h, "open": "Open %s" % OWN_USERS[a] if at else "Open"})
    for h, a, at in api if admins else ():
        if (h, a, at) not in users:         # (its line among the users says it: USERS_INFO)
            out.append({"key": "api:%s/%s" % (h, a), "title": titles.title(a), "why": "Delete API keys made as its admin", "do": "https://" + at if at else "logins:%s" % h,
                        "open": "Open %s" % API_KEYS[a] if at else "Open"})
    for a in apps if all_data else ():
        out.append({"key": "app:%s" % a, "title": "Admin login: %s" % a, "why": "Change its password in the app", "do": ""})
    if all_data:            # (each machine makes its new one itself, machinekey.py: no step of its own until that ran on real machines)
        out.append({"key": "machine-key", "title": "WireGuard keys", "why": "The machines' own. Rotate them on Controllers", "do": "/controllers/lost"})
    for h in offsite if all_data else ():
        out.append({"key": "offsite:%s" % h, "title": "Offsite login: %s" % h, "why": "They held it. Change it at its provider", "do": ""})
    if kept and all_data:
        out.append({"key": "kept", "title": "Other secrets (%d kinds)" % len(kept), "why": "No rotation changes them yet",
                    "do": "", "info": ", ".join(kept)})
    for h, day in sorted(seen["media"].items()):
        out.append({"key": "media:%s" % h, "title": "Install media: %s" % h, "why": "Fetched on %s: it holds this machine's keys" % day,
                    "do": "/hosts/%s" % h})
    for h, day in sorted(seen["rescue"].items()):
        out.append({"key": "rescue:%s" % h, "title": "Rescue system: %s" % h, "why": "Its password was shown to them on %s" % day,
                    "do": "/hosts/%s" % h})
    if seen["onion"]:
        out.append({"key": "onion", "title": "Onion service key", "why": "Shown to them on %s" % seen["onion"], "do": ""})
    if seen["scim"]:
        out.append({"key": "scim", "title": "SCIM token", "why": "They made it on %s" % seen["scim"], "do": "accounts:scim"})
    if seen["provider"] or (token and all_data):
        out.append({"key": "provider", "title": "Hosting provider", "do": "", "why": "They signed in there on %s: renew its token"
                    % seen["provider"] if seen["provider"] else "Its API token: renew it there"})
    if jabber:
        out.append({"key": "xmpp", "title": "XMPP account", "why": "Kept apart from this account", "do": ""})
    for c in shared:
        out.append({"key": "shared:%s" % c, "title": c, "why": "Shared controller: its data stays on it", "do": "/controllers"})
    return out


def own_word(host, app):
    """The line of an app whose admin password somebody set in the app itself: no rotation changes it."""
    return {"key": "own:%s/%s" % (host, app), "title": "Admin login: %s" % app, "why": "Set in the app: change it there", "do": "logins:%s" % host}


def signout_words(waits):
    """The retry list in the record. The page can show the same list as separate rows."""
    return " ".join("Kiwi will retry the sign-out in %s on %s." % (peoplemod.TITLES.get(app, app), host)
                    for host, _, app in (key.partition("/") for key in waits or [])) or "Kiwi will check the apps again."


def _pid(value):
    if not isinstance(value, str) or not peoplemod.ID.fullmatch(value):
        raise KiwiError("Kiwi could not check the account ID.")
    return value


def who(rec):
    """Whose things go over, as `accounts handover` takes it: NAME/ID of the account that left, whoever has the name by now; NAME/- for somebody who had
    no account."""
    step = next((s for s in rec["steps"] if s["key"] == "account"), None)
    if step is not None and (step.get("named") or not peoplemod.ID.fullmatch(step.get("pid") or "")):
        raise KiwiError("This offboarding has no account ID on record: hand it over in the app")
    return "%s/%s" % (rec["name"], step["pid"] if step else "-")


def leaving(recs):
    """Those of `recs` without an account, for Controllers: Accounts lists the others."""
    return [x for x in recs or [] if not any(s["key"] == "account" for s in x["steps"])]


class Offboarding:
    """The offboardings of one control node (`control`: its Control).

    Three locks, all the control node's: `offboard_lock` for the record (read, changed and written in one piece, never
    held over anything slow), `offboard_work` for the removals and the jobs (one tick at a time; a removal waits for the
    job that runs, and nobody's click waits for that), `offboard_cuts` for what the masters' VPN servers are told (cut)."""

    def __init__(self, control):
        self.c = control

    # ---- what is kept -----------------------------------------------------------------
    def _file(self):
        return os.path.join(self.c.dir, FILE)

    def all(self):
        try:
            got = json.loads(util.read_text(self._file()))
        except (OSError, ValueError):
            return []
        return [x for x in got if isinstance(x, dict) and x.get("name")] if isinstance(got, list) else []

    def _write(self, rec):
        """This one's state, in place of what was kept of it; and who is refused from now on (Control.barred)."""
        with self.c.offboard_lock:
            rest = [x for x in self.all() if (x["name"], x["begun"]) != (rec["name"], rec["begun"])]
            ended = [x for x in rest if x.get("ended")]
            rest = [x for x in rest if not x.get("ended")] + ended[-KEEP:]
            os.makedirs(self.c.dir, exist_ok=True)
            util.write_text(self._file(), json.dumps(rest + [rec], sort_keys=True) + "\n", 0o600)
            self.c._barred = self.barred([x for x in rest + [rec] if not x.get("ended")])

    def under_way(self, name=None):
        """The open ones, the one begun first first; or this person's (None)."""
        found = sorted((x for x in self.all() if not x.get("ended")), key=lambda x: (x.get("begun") or 0, x["name"]))
        return found if name is None else next((x for x in found if x["name"] == name), None)

    def barred(self, recs=None):
        """(controllers, accounts) refused while their person is being offboarded: the controllers whose key is not out
        of the store yet (one whose removal a person skipped stays, and is let in), and every account: no login here
        before this is over."""
        recs = self.under_way() if recs is None else recs
        return (frozenset(s["key"].partition(":")[2] for r in recs for s in r["steps"]
                          if s["key"].startswith("controller:") and s["state"] not in SETTLED),
                frozenset(r["name"] for r in recs))

    # ---- what would be done -------------------------------------------------------------
    def view(self, name, ids=None):
        """{name, display, account, admin, controllers, shared, unset, devices, steps, hand, record}: what offboarding this
        person does, or, once it is under way, how far it is (`record`). `account`: do they have one? `unset`: the controllers
        without a person: one of them may be theirs. `ids` (a dict) gets the accounts' ids as they were read for it."""
        name = str(name or "").strip().lower()
        if not PERSON.fullmatch(name):
            raise KiwiError(personsmod.NAME_RULE)
        if self.c.locked():
            raise KiwiError("the secret store is closed: log in")
        rec = self.under_way(name)
        if rec:
            disks = self.c.disk_waits()
            for step in rec["steps"]:
                if step["state"] in ("failed", "begun") and step["key"] in ("luks", "seed"):
                    names = step.get("waits") or []
                    if step["key"] == "seed":
                        names = [p.removesuffix(DISK_PIN) for p in step.get("pins") or [] if p.endswith(DISK_PIN)]
                    if any(n in disks for n in names):
                        step["disk_waits"] = {n: disks[n] for n in names if n in disks}
            return {"name": name, "display": rec.get("display") or name, "record": rec, "account": any(s["key"] == "account" for s in rec["steps"])}
        people, whose = self._people(ids), self.c.persons()
        account = next((p for p in people if p["name"] == name), None)
        person, things = account or {}, whose.theirs(name)
        if account is None and not things["controllers"] and not things["devices"]:
            raise util.NamedError("no-such-account", "there is no account called %s" % name if self.c.has_accounts() else
                                  "nothing here belongs to %s: say it at their devices and controllers first (Person…)" % name)
        persons, kinds = self.c.controller_persons(), self.c.controller_kinds()
        have = [n for n, _k in self.c.controllers() if n not in storemod.OWN_WAYS]
        theirs = [n for n in have if persons.get(n) == name]
        shared = [n for n in have if persons.get(n) == self.c.SHARED]
        seen = knew(name, theirs, self.c.audit_tail(1000000))
        # a controller holds the network's data: one of theirs, one that is gone since, a shared one they worked at
        all_data = bool(theirs or seen["copy"] or seen["fleet"] or seen["worked"])
        devices = self.c.devices()
        machines, desks = self._disks()
        apps, kept = self._kept() if all_data else ((), ())
        own, api, users = self._apps()
        unset = [n for n in have if persons.get(n) in (None, "", self.c.NOBODY)]
        desktops = set()
        with contextlib.suppress(KiwiError, OSError, ValueError):
            desktops = {d["name"] for d in self.c.clients()}
        said = whose.of_devices()
        take, take_error = self._take(name)
        # (what there is of theirs in it is known, and the user goes with it; one of Immich's own has to be ended there by hand)
        asked = {x["key"] for x in take if x["user"] and not x["error"] and x["app"] in handover.GIVES}
        users = [x for x in users if "%s@%s" % (x[1], x[0]) not in asked]
        desks_theirs = {d: "Desktop they added on %s" % day for d, day in seen["desktops"].items() if d in desktops and d not in said}
        desks_theirs.update({d: "Their desktop" for d in things["devices"] if d in desktops})
        return {"name": name, "display": person.get("display") or name, "account": account is not None, "record": None, "admin": bool(person.get("admin")),
                "controllers": [{"name": n, "kind": kinds.get(n) or ""} for n in theirs], "shared": shared,
                "unset": unset,
                # the audit log names them at it, and it is somebody else's now: an admin gave it on; said, to judge
                "named": [{"name": n, "person": persons[n], "day": seen["at"][n]} for n in have
                          if n in seen["at"] and persons.get(n) not in (None, "", name, self.c.SHARED, self.c.NOBODY)],
                # nobody could log in at the page afterwards: said before it begins (the network password stays for
                # when the accounts are down)
                "last_admin": bool(person.get("admin") and not person.get("off")) and not any(p["admin"] and not p.get("off") and p["name"] != name for p in people),
                "mode": self.c.network_mode(), "emergency_only": bool(self.c.password_emergency()),
                "warning": self.c.recovery_warnings(people).get("remove_admin", {}).get(name, ""),
                "devices": [d for d in devices if d in theirs or d in things["devices"]],
                "take": take, "take_error": take_error,
                "steps": rotations(all_data, seen, self.c.rotation(), machines + desks, desks, bool([n for n in unset if persons.get(n) != self.c.NOBODY])),
                "hand": self._own_there(take, account is None, {(h, a) for h, a, _at in users}) + by_hand(all_data, seen, bool(person.get("admin")), shared, bool(person.get("jabber")),
                                any(os.path.isfile(os.path.join(self.c.fleet_dir, p.token_file())) for p in providers.PROVIDERS.values()), self._keys(), apps, kept,
                                {d: day for d, day in seen["devices"].items() if d in devices and d not in theirs and d not in said},
                                desks_theirs,
                                [d for d in devices if d not in seen["devices"] and d not in have and d not in desktops and d not in said
                                 and not d.endswith("-join")],
                                self._offsite() if all_data else (), self.c.network_mode() == "password", own, api, users,
                                {(x["machine"], x["app"]): x["own"] for x in take if x["own"]})}

    def _take(self, name):
        """(what is theirs in the apps and who could take it over, the apps that did not answer among them; "" or why nobody could be
        asked). Each row (handover.look) with its web address."""
        machines = (self.c.fleet_info() or {}).get("hosts") or []
        if not any(m in handover.PARTS for h in machines for m in h.get("modules") or []):
            return [], ""
        at = self._addresses()
        try:
            rows = self.c.handover_look(name)
        except (KiwiError, OSError) as e:       # (each of them by its name: none is left out of the record without a word)
            why = (str(e).splitlines() or ["the apps did not answer"])[0][:200]
            return [{"key": "%s@%s" % (app, h["name"]), "machine": h["name"], "app": app, "title": titles.title(app), "user": "", "has": "", "own": "", "people": [],
                     "more": 0, "error": why, "at": at.get((h["name"], app), "")} for h in machines for app in handover.GIVES if app in (h.get("modules") or [])], why
        leaves = self.barred()[1]           # (nobody who is leaving takes over)
        return [dict(x, at=at.get((x["machine"], x["app"]), ""), people=[list(p) for p in x["people"] if p[0] not in leaves]) for x in rows], ""

    def _own_there(self, take, alone, listed=()):
        """By hand, of what the apps said: what an app cannot hand over, and a second user of their name with a password of its own.
        `listed`: {(machine, app)} with a line among Users in the apps, which names that user."""
        out = []
        for x in take:
            app = handover.APPS[x["app"]]
            line = {"title": x["title"], "do": "https://" + x["at"] if x["at"] else "logins:" + x["machine"], "open": "Open %s" % app if x["at"] else "Open"}
            if x["user"] and x["app"] not in handover.GIVES:
                out.append(dict(line, key="give:" + x["key"], group="take", why=short("%s: %s" % (x["has"], handover.BY_HAND[x["app"]]), handover.BY_HAND[x["app"]])))
            if x["own"] and (x["machine"], x["app"]) not in listed:
                out.append(dict(line, key="local:" + x["key"], title="%s user %s" % (app, x["own"]), why="Disable it: this user has its own password"))
        if not alone and any("vault" in (h.get("modules") or []) for h in (self.c.fleet_info() or {}).get("hosts") or []):
            from . import cli
            with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
                fleet = self.c.with_apps()[0]
                peoplemod.connected(fleet, fleet.hosts.values())
                at = self._addresses()
                for h, m in peoplemod.apps(fleet.hosts.values()):
                    if m == "vault" and not h.standby_of:
                        # The site list is empty without a VPN. Use the same address as Enable single sign-on.
                        site = at.get((h.name, m)) or cli.CONNECTABLE[m][1](h.module_settings[m], h)
                        out.append({"key": "give:%s@%s" % (m, h.name), "group": "take", "title": titles.title(m),
                                    "why": handover.BY_HAND[m], "do": "https://" + site, "open": "Open Vaultwarden"})
        return out

    def _apps(self):
        """([(machine, app)] whose admin password somebody set in the app, [(machine, app, address)] that hold API keys of their admin,
        [(machine, app, address)] with users of their own)."""
        from . import rotate
        with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
            fleet = self.c.with_apps()[0]
            peoplemod.connected(fleet, fleet.hosts.values())
            here = [(h, m) for h in sorted(fleet.hosts.values(), key=lambda h: h.name) if not h.standby_of for m in h.modules or []]
            at = self._addresses()
            return ([(n, m) for n, m, _key in rotate.theirs(fleet)], [(h.name, m, at.get((h.name, m), "")) for h, m in here if m in API_KEYS],
                    [(h.name, m, at.get((h.name, m), "")) for m in OWN_USERS for h, x in here
                     if x == m and not (h.module_settings.get(m) or {}).get("accounts_client")])
        return [], [], []

    def _addresses(self):
        """{(machine, app): its web address}, the first one it has."""
        out = {}
        for h in (self.c.fleet_info() or {}).get("hosts") or []:
            for site in h.get("sites") or {}:
                out.setdefault((h["name"], health.module_of(site)), site)
        return out

    def _people(self, ids=None):
        """The accounts as Accounts shows them; none in a network without the accounts app, or while its machine is not installed yet.
        Accounts that do not answer: KiwiError, since somebody may have one. `ids` gets each one's id, by its name."""
        if not self.c.has_accounts() or self.c.accounts_wait():
            return []
        raw = self.c.accounts_read("list") or []
        if ids is not None:
            ids.update({(p.get("name") or [""])[0]: (p.get("uuid") or [""])[0] for p in raw})
        return ui_people(raw)

    def _found(self, rec):
        """What the rotation of the service secrets found: an app whose admin password somebody set in the app keeps it. Its line
        goes on By hand, before this offboarding can be over."""
        from . import rotate
        s = next((s for s in rec["steps"] if s["key"] == "seed" and s["state"] == "ok" and not s.get("looked")), None)
        if s is None:
            return
        with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
            from . import config
            there = {h["key"] for h in rec["hand"]}
            rec["hand"] += [dict(own_word(n, m), done=False) for n, m, _key in rotate.theirs(config.Fleet.load(self.c.fleet_path)) if own_word(n, m)["key"] not in there]
            s["looked"] = True

    def _offsite(self):
        """The backup servers with an offsite copy. With the apps worked out: a network's file alone does not say which are on."""
        from . import backup
        with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
            return sorted(h.name for h in backup.offsite_hosts(self.c.with_apps()[0]))
        return []

    def _keys(self):
        from . import config, rotate
        with contextlib.suppress(KiwiError, OSError, ValueError):
            return [(" ".join(k.split()[2:]) or k.split()[1][-12:]) if config.is_ssh_key(k) else os.path.basename(k)
                    for k in rotate.other_keys(config.Fleet.load(self.c.fleet_path))]
        return []

    def _kept(self):
        """The generated secrets no rotation changes (rotate.kept): (the apps with an admin password of their own, the rest)."""
        from . import rotate
        with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
            return rotate.kept(*self.c.with_apps()[:2])
        return [], []

    def _person(self, name):
        from . import ui
        person = next((p for p in ui.account_people(self.c.accounts_read("list") or []) if p["name"] == name), None)
        if person is None:
            raise util.NamedError("no-such-account", "there is no account called %s" % name)
        return person

    def _entry(self, name, fresh=False, pid=""):
        """The account with its id, or None if it was deleted meanwhile. With `pid` by that alone: it may have another name by now."""
        if fresh:
            self.c.accounts_anew("list")
        got = self.c.accounts_read("list")
        if got is None:
            raise KiwiError("The accounts did not answer.")
        return next((p for p in got if ((p.get("uuid") or [""])[0] == pid if pid else (p.get("name") or [""])[0] == name)), None)

    def _disks(self):
        """(the machines, the desktops) whose LUKS password the network keeps."""
        out, desks = [], []
        names = [h["name"] for h in (self.c.fleet_info() or {}).get("hosts") or []]
        for n in names:
            with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
                if self.c.machine_password(n):
                    out.append(n)
        with contextlib.suppress(KiwiError, OSError, ValueError):
            for d in self.c.clients():
                with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
                    if d["name"] not in out and self.c.desk_password(d["name"]):
                        desks.append(d["name"])
        return out, desks

    def _marks(self, key):
        """(open, done) of the rotation of `key`: what tells it from any other, as the rotations keep it (rotate.marks)."""
        from . import rotate
        return rotate.marks(self.c.rotation_state(), key, ca_under_way=os.path.isfile(
            os.path.join(self.c.fleet_dir, "secrets", "ca", "kiwiCA.cross.pem")))

    def _since(self, rec, key):
        """(under, older, new) of the rotation of `key` for this offboarding. `under`: one is under way; `older`: it is the
        one that was under way when they left; `new`: a finished one exists that the control node had not seen in any
        form then, neither finished nor under way. What the file says of times counts for nothing: it is network data
        that the person could write until they left, and its stamps have no time zone (the second review, 22 Dec 2026)."""
        under, done = self._marks(key)
        was_open, was_done = (rec.get("rotated") or {}).get(key) or (None, None)
        return (under is not None, under is not None and under == was_open,
                under is None and done is not None and done != was_done and done[0] != was_open)

    def _stuck(self):
        """The service secrets that still have their value from before the seed of now, as "machine app", and the machines that
        lack the files of one that was changed since (Control.seed_left); and what no rotation reaches now: an app that is
        switched off, a desktop's disk (rotate.left_behind). None when the network's data cannot be read just now."""
        from . import rotate
        try:
            return list(dict.fromkeys(self.c.seed_left() + rotate.left_behind(*self.c.with_apps())))
        except (KiwiError, OSError, ValueError, KeyError):
            return None

    def _unreported(self):
        """The machines that have not reported since the last new seed: one that was skipped has the values from before
        (Control.seed_waits). None when the network's data cannot be read just now."""
        try:
            return self.c.seed_waits()
        except (KiwiError, OSError, ValueError, KeyError):
            return None

    def _barred_self(self, user):
        """Is who asks being offboarded themselves? (Two admins at each other: both refused everywhere, neither's ever ends.)"""
        accounts = self.barred()[1]
        return (str(user).startswith("account:") and user[8:] in accounts) or self.c.person_of(user) in accounts \
            or any(s["key"] == "controller:%s" % user for r in self.under_way() for s in r["steps"])

    def _not_oneself(self, name, user):
        if user == "account:" + name or self.c.person_of(user) == name:
            raise KiwiError("This is you: another admin offboards %s." % name)

    def _held(self, asked=False):
        """Why this machine goes on with nothing: another one is the control node now, or may be (charge.py); "" when it does.
        `asked`: a person's click here, which counts as any job a person starts does: also while nobody confirms this
        control node, never once another one took over."""
        return self.c.charge.holds() if not asked or self.c.charge.over is not None else ""

    def _in_charge(self):
        """A person's word is taken here, or KiwiError: the record of a control node that was replaced counts nowhere."""
        why = self._held(asked=True)
        if why:
            raise util.NamedError("not-in-charge", why)

    # ---- doing it -------------------------------------------------------------------------
    def _gives(self, v, over):
        """The hand-overs as steps, from `over`: {"APP@MACHINE": who takes over, "-" for nobody}. With accounts the account's end is the end in the
        app too; without them their user there is a step of its own ("off:"), before any of the hand-overs. An app that is not named (it did not answer
        when it was asked about, and does now) is a step that asks who takes over; in a network without accounts it keeps its line By hand. One that
        does not answer stays a step, for a person to try again or to skip."""
        rows, out, left = {x["key"]: x for x in v.get("take") or [] if x["app"] in handover.GIVES}, [], []
        for key, to in (over or {}).items():
            if key in rows and rows[key]["error"] and to not in ("", "-"):
                raise KiwiError("%s does not answer now: %s. Nothing was begun" % (rows[key]["title"], rows[key]["error"].rstrip(".")))
            if key not in rows or not rows[key]["user"] and not rows[key]["error"]:
                raise KiwiError("%s has nothing of %s to hand over" % (str(key)[:80], v["name"]))
            if to not in ("", "-") and to not in [p[0] for p in rows[key]["people"]]:
                raise KiwiError("%s cannot take over in %s: they log in there once first" % (str(to)[:64], rows[key]["title"]))
        for key, x in rows.items():
            to = (over or {}).get(key) or ""
            if x["error"]:
                if to != "-":
                    out.append({"key": "over:" + key, "title": x["title"], "state": "failed", "to": "", "hosts": [x["machine"]], "why": "", "error": SILENT + x["error"]})
            elif not to and not v["account"] and x["user"]:
                left.append({"key": "user:" + key, "group": "users", "title": x["title"], "why": short("User %s: %s" % (x["user"], x["has"] or "nothing yet"), "User " + x["user"]),
                             "do": "https://" + x["at"] if x["at"] else "logins:" + x["machine"], "open": "Open %s" % handover.APPS[x["app"]] if x["at"] else "Open"})
            elif to:
                out += self._over(x, to, v["account"])
            elif x["user"] and x["has"]:
                out.append({"key": "over:" + key, "title": x["title"], "to": "", "hosts": [x["machine"]]})
                self._asked(out[-1], x, True)
        out.sort(key=lambda s: not s["key"].startswith("off:"))
        return out, left

    @staticmethod
    def _over(x, to, account):
        """The steps of one app (`x`: a row of _take) whose things go to `to`, "-" for nobody."""
        gives = to != "-" and (account or bool(x["has"]))
        off = {"key": "off:" + x["key"], "title": x["title"], "state": "waiting", "to": "-", "hosts": [x["machine"]], "why": short("User %s: disabled" % x["user"], "User: disabled"),
               **({"with": "over:" + x["key"]} if gives else {})}
        return [off] * (not account) + [{"key": "over:" + x["key"], "title": x["title"], "state": "waiting", "to": to, "hosts": [x["machine"]],
                                         "why": short("To %s: %s" % (to, x["has"]), "To " + to) if x["has"] else "To " + to}] * gives

    def begin(self, name, chosen, user="admin", over=None):
        """Ends the person's access now, and keeps what is to be rotated (`chosen`: the steps' keys) and who takes over what (`over`, _gives) for tick. From the
        record's write on their controllers and their account are refused here (Control.barred) and their logins are
        over; the keys leave the store and the accounts disable them with the next tick (soon)."""
        self._in_charge()
        ids = {}
        v = self.view(name, ids)
        name = v["name"]
        if v["record"]:
            raise KiwiError("%s is being offboarded already" % name)
        self._not_oneself(name, user)
        chosen = [str(k) for k in chosen or []]
        unknown = [k for k in chosen if k not in [s["key"] for s in v["steps"]]]
        if unknown:
            raise KiwiError("nothing to rotate called %s" % ", ".join(unknown[:3]))
        # what goes with something chosen is chosen too (the page ticks it; a request without it is put right, and the
        # record says so: `also`)
        also = [s["key"] for s in v["steps"] if s.get("with") in chosen and s["key"] not in chosen]
        chosen += also
        steps = []
        if v["account"]:
            steps.append({"key": "account", "title": "Account", "state": "waiting", "pid": ids.get(name) or ""})      # (whom the preview showed)
        steps += [{"key": "controller:%s" % c["name"], "title": c["name"], "state": "waiting"} for c in v["controllers"]]
        steps += [{"key": "device:%s" % d, "title": d, "state": "waiting"} for d in v["devices"]]
        gives, left = self._gives(v, over)
        steps += gives                  # (before the rotations: one of them may restart the app)
        steps += [dict({"key": s["key"], "title": s["title"], "why": s["why"], "state": "waiting" if s["key"] in chosen else "skipped"},
                       **{k: s[k] for k in ("hosts", "with") if s.get(k)}) for s in v["steps"]]
        rec = {"name": name, "display": v["display"], "begun": int(self.c.clock()), "by": user, "person": self.c.person_of(user),
               "ended": None, "steps": steps, "hand": [dict(h, done=False) for h in v["hand"] + left], "also": also, "rotated": None}         # (how each rotation stands when they are out: _snapshot, after the write)
        with self.c.offboard_lock:
            if self.under_way(name):
                raise KiwiError("%s is being offboarded already" % name)
            if self._barred_self(user):
                raise KiwiError("You are being offboarded yourself.")
            self._write(rec)            # first the record: what a restart cuts, it goes on with
            self.c.audit(user, "offboarding begun", name=name, chosen=chosen)
            self._snapshot(name)
            rec = self.under_way(name)
        self.c.sessions_end(name, "offboarded")         # (and the invites it made; both are this process's: no restart keeps them)
        for c in v["controllers"]:
            self.c.withdraw_invites_of(c["name"], name)
        return rec

    def _snapshot(self, name):
        """How each rotation stands, under way and finished, kept once the record is written: from that write on the
        person's controllers are refused, so nothing they could still push is in it. What counts later is a rotation that
        is neither (_since). And the machines whose new LUKS password waits now: that one is from before (luks.renew,
        anew). A restart between the write and this: the next tick takes it, the person is as much out then."""
        with self.c.offboard_lock:
            rec = self.under_way(name)
            if not rec or rec.get("rotated") is not None:
                return
            rec["rotated"] = {s["key"]: list(self._marks(s["key"])) for s in rec["steps"]
                              if s["key"].partition(":")[0] in JOBS and s["key"].partition(":")[0] not in PLAIN}
            for s in rec["steps"]:
                if s["key"] == "luks":
                    s["anew"] = [h for h in s.get("hosts") or []
                                 if any(os.path.isfile(os.path.join(self.c.fleet_dir, "secrets", "luks", "%s.%s" % (h, k))) for k in ("renew", "own"))]
            self._write(rec)

    def cut(self, asked=False):
        """The VPN devices that wait for their removal, taken off the masters' VPN servers (Control.device_cut), and a skipped
        one onto them again: it stays. With every look of the control node's loop, for a master that did not answer or was set
        up anew. Waits for no job, only for the cut that runs. Each step says what the last look found: `cut`, and `back`
        (False until every master has a skipped one again)."""
        if self.c.locked() or self._held(asked):
            return
        with self.c.offboard_cuts:
            for name, key in [(rec["name"], s["key"]) for rec in self.under_way() for s in rec["steps"] if s["key"].startswith("device:")]:
                s = next((s for s in (self.under_way(name) or {}).get("steps") or [] if s["key"] == key), {})     # (as it is now)
                device, state = key.partition(":")[2], s.get("state")
                undo = state == "skipped" and s.get("back") is False
                if not undo and state not in ("waiting", "failed"):
                    continue
                found = None
                with contextlib.suppress(KiwiError, OSError, ValueError):
                    if undo and device not in self.c.devices():         # (removed by hand meanwhile)
                        found = {device: True}
                    else:
                        found = self.c.device_cut(device, undo=True) if undo else self.c.device_cut(device)
                done = bool(found) and all(found.values())
                self._step(name, key, only=state, **({"back": done} if undo else {"cut": done, "cut_at": int(self.c.clock())}))

    def soon(self, wait=WAIT):
        """The next tick in a thread of its own, `wait` seconds waited for: a removal waits for the job that runs."""
        t = threading.Thread(target=self._soon, daemon=True)
        t.start()
        t.join(wait)

    def _soon(self):
        try:
            self.tick(asked=True)
        except Exception as e:      # noqa: BLE001 -- said; the control node's loop takes it up again
            util.warn("control: the offboarding under way: %s" % e)

    def tick(self, wait=True, asked=False):
        """One look: what is left of each one's access removed, the job that runs asked for its end, the next one started,
        one rotation at a time over all of them. Called by the control node's loop (`wait` False: another tick is at
        work, its next look does it) and after a person's word (`asked`); the ids of the jobs started. Only on the machine
        that is the control node now (_held): the spare that took over goes on with it, the one before does not."""
        started = []
        if self.c.locked() or self._held(asked) or not self.c.offboard_work.acquire(blocking=wait):
            return started
        try:
            for rec in self.under_way():
                self._snapshot(rec["name"])
            before = self._access_left()
            for rec in self.under_way():
                self._access(rec, asked)
                self._looked(rec["name"])
            if self._access_left() != before:   # their access ended just now: the spare has that before a rotation begins
                self.c.spare_first()            # (one that takes over in the middle of it goes on with it, and lets nobody in)
            if self._held(asked):       # (a removal may have waited for a long job: another machine took over meanwhile)
                return started
            busy = any(s["state"] == "running" for rec in self.under_way() for s in rec["steps"])
            for rec in self.under_way():
                jid = None if busy else self._start(rec["name"])
                if jid:
                    started.append(jid)
                    busy = True
                self._end(rec["name"])
        finally:
            self.c.offboard_work.release()
        return started

    def _step(self, name, key, only=None, hand=(), **change):
        """One step's change into the record as it is kept now (`only`: while it still is in that state)."""
        with self.c.offboard_lock:
            rec = self.under_way(name)
            s = next((s for s in (rec or {}).get("steps") or [] if s["key"] == key), None)
            if s is not None and (only is None or s["state"] == only):
                s.update(change)
                rec["hand"].extend(hand)
                self._write(rec)

    def _access_left(self):
        """What is still to be removed of anybody's access."""
        return [(r["name"], s["key"]) for r in self.under_way() for s in r["steps"]
                if s["key"].partition(":")[0] in ACCESS and s["state"] == "waiting"]

    def _access(self, rec, asked=False):
        """The account, the controllers and their VPN devices; each on its own, so that one that fails holds up no other.
        Outside the record's lock: a controller's key leaves the store after the job that runs. A VPN device is taken
        off the masters' VPN servers before anything waits, and again with every look of the loop (cut)."""
        self.cut(asked)
        account = next((s for s in rec["steps"] if s["key"] == "account"), None)
        if account and (account["state"] in ("begun", "ok") or account["state"] == "failed" and account.get("disabled") is not None):
            # An older release marked the command itself done. Keep its time and all the jobs already started.
            self._signouts(rec, account)
        for s in [s for s in rec["steps"] if s["state"] == "waiting" and s["key"].partition(":")[0] in ACCESS]:
            kind, _c, what = s["key"].partition(":")
            try:
                with self.c.done_for(rec["by"], rec.get("person")):
                    if kind == "account":
                        if s.get("disabled") is not None:       # Retry after the apps timed out
                            self.c.people_soon()
                        else:
                            s["pid"] = self._account(rec)
                        s["disabled"] = int(self.c.clock())
                        self._signouts(rec, s)
                        continue
                    elif kind == "controller":
                        self.c.withdraw_invites_of(what)
                        if what in dict(self.c.controllers()):
                            self.c.remove(what, rec["by"])
                    else:
                        if self.c.has_pc(what):
                            self.c.offboard_pc(what, rec["by"])
                        if what in self.c.devices() or self.c.left_on(what):      # (still on a master that was away)
                            self.c.remove_device(what, rec["by"])
                self._step(rec["name"], s["key"], state="ok", at=int(self.c.clock()), error="")
            except (KiwiError, OSError, ValueError) as e:
                self._step(rec["name"], s["key"], only="waiting", state="failed", at=int(self.c.clock()), error=str(e)[:300])

    def _account(self, rec):
        """Disable the account, remove its roles and return its id for the apps' replies."""
        name = rec["name"]
        self.c.sessions_end(name, "offboarded")
        step = next((s for s in rec.get("steps", ()) if s["key"] == "account"), {})
        # By its id: an account with another name by now is theirs all the same, and somebody else's with this name is not
        entry = self._entry(name, fresh=True, pid=step.get("pid") or "")
        if entry is None:
            return _pid(step.get("pid"))
        pid, now = _pid((entry.get("uuid") or [""])[0]), (entry.get("name") or [""])[0]
        if now != name:
            if not isinstance(now, str) or not PERSON.fullmatch(now):
                raise KiwiError("Kiwi could not check the account's name.")
            self.c.sessions_end(now, "offboarded")
            name = now
        try:
            answer = self.c.accounts("disable", name, user=rec["by"])
        except KiwiError:
            if self._entry(name, fresh=True, pid=pid) is None:
                return _pid(pid)
            raise
        if not isinstance(answer, dict) or answer.get("name", name) != name or type(answer.get("active")) is not bool:
            raise KiwiError("Kiwi could not confirm that the account is disabled.")
        if answer["active"]:
            raise KiwiError("The account is still active.")
        pid = _pid(answer.get("id", pid))
        if step.get("pid") and pid != step["pid"]:      # (renamed in this second, and somebody else took the name: the next try finds them by the id)
            raise KiwiError("Kiwi could not check the account ID.")
        if step and pid != step.get("pid"):
            # Removing a role can fail, and the account may disappear before the retry.
            self._step(rec["name"], "account", only="waiting", pid=pid)
        for group in self._role_groups(name):
            self.c.accounts("member", group, name, "off", user=rec["by"])
        return pid

    def _signouts(self, rec, s):
        """Read the background worker's receipts without waiting for any machine or holding the record lock."""
        now = int(self.c.clock())
        since = s.get("disabled", s.get("at", now))
        pid = s.get("pid", "")
        confirmed = s["state"] == "ok" and "disabled" in s and bool(pid)
        opened, hand, actions, named = {}, [], {}, {}
        # A machine can disappear between the choice of a recipient and the first check.
        waiting = set(s.get("waits") or [])
        for step in rec["steps"]:
            if step["key"].startswith("over:") and step["state"] not in SETTLED:
                app, _, host = step["key"][5:].partition("@")
                waiting.add("%s/%s" % (host, app))
        try:
            if not pid:
                entry = self._entry(rec["name"], fresh=True)
                if entry is None and s["state"] == "ok" and "disabled" in s:
                    return
                pid = _pid(((entry or {}).get("uuid") or [""])[0])       # (gone, and nobody knows its id: no app's reply is surely about it)
                named = {"named": True}             # (who has the name now: good for the apps' replies, never for whose things go over)
            kept = fleetstate.read(self.c.fleet_dir, strict=True).get("people") or {}
            if peoplemod.enabled_again(kept, rec["name"], pid):
                self._step(rec["name"], "account", only=s["state"], state="failed", disabled=None, waits=[], at=now,
                           why="", error="The account was enabled again.")
                return
            if confirmed:
                return
            fleet, _, unknown = self.c.with_apps()
            hosts = [h for h in fleet.hosts.values() if h.name not in unknown]
            peoplemod.connected(fleet, hosts)
            left = peoplemod.pending_ends(kept, peoplemod.apps(hosts), rec["name"], pid, waiting, opened)
            for key, reason in opened.items():
                host, _, app = key.partition("/")
                if app == "vault" and reason == "byhand":
                    left.remove(key)
                    if not any(h["key"] == "end:" + key for h in rec["hand"]):
                        hand.append({"key": "end:" + key, "title": peoplemod.TITLES[app], "done": False,
                                     "why": "Disable the user on the admin page.",
                                     "info": "The master password still works on %s. Set an admin token if the page is off." % host})
                elif reason == "shared":
                    actions[key] = "Check who uses this shared login."
                elif reason.startswith("links "):
                    actions[key] = "Close the public link." if reason == "links 1" else "Close the public links."
            if unknown and not left:
                left = None
        except (KiwiError, OSError, ValueError, KeyError):
            if confirmed:
                return
            left = sorted(waiting) or None
        change = dict(named, disabled=since, pid=pid, waits=left, why="", error="")
        if actions or s.get("actions"):
            change["actions"] = actions
        if left == []:
            change.update(state="ok", at=s["at"] if s["state"] == "ok" and "at" in s else now)
        else:
            why = signout_words(left)
            if now - since >= REPORT_WAIT:
                change.update(state="failed", at=s.get("at", now), error=why)
            else:
                change.update(state="begun", why=why)
        if hand or any(s.get(k) != v for k, v in change.items()):
            self._step(rec["name"], "account", only=s["state"], hand=hand, **change)

    def _role_groups(self, name):
        """The groups that give this account a role (may.GROUPS), as the accounts say it now: enabled again, it has none."""
        from . import may
        self._person(name)
        self.c.accounts_anew("list")
        raw = next((p for p in self.c.accounts_read("list") or [] if (p.get("name") or [""])[0] == name), {})
        return sorted({str(g).split("@")[0] for g in raw.get("memberof") or []} & set(may.GROUPS))

    def _looked(self, name):
        """What its job, and the rotations' state, say of each step that is under way; a device that is gone is done."""
        with self.c.offboard_lock:
            rec = self.under_way(name)
            if not rec:
                return
            before = json.dumps(rec, sort_keys=True)
            for s in rec["steps"]:
                if s["state"] == "running":
                    job = self.c.job(s.get("job") or "") or {}
                    if job.get("state") in ("waiting", "running"):
                        continue
                    if job.get("state") == "ok":
                        self._settle(rec, s)
                    elif job.get("state") == "failed" and s.get("pins") and self._stuck():    # (tried again: which ones are left)
                        self._settle(rec, s)
                    elif job.get("state") in ("failed", "stopped"):         # (stopped by a person: not started again unasked)
                        s.update(state="failed", at=int(self.c.clock()), error="Stopped" if job["state"] == "stopped" else
                                 self._job_said(s["job"]) if s["key"].startswith(("over:", "off:")) else "See its job")
                    elif s.get("tries", 1) < TRIES:             # cut by this node's restart (an update): again
                        s.update(state="waiting")
                    else:
                        s.update(state="failed", at=int(self.c.clock()), error="Cut off %d times" % TRIES)
                elif s["state"] == "begun" and s["key"] != "account":
                    self._settle(rec, s)
                elif s["state"] == "failed" and (
                        (s["key"] == "seed" and (s.get("error", "").startswith("No report since: ")      # (it may report yet)
                         or s.get("error", "").startswith("Still the old value") and any(p.endswith(DISK_PIN) for p in s.get("pins") or [])))
                        or (s["key"] == "luks" and s.get("error", "").startswith("No report in ") and s.get("made"))):
                    self._settle(rec, s)  # including steps left failed by an earlier release
                elif s["state"] == "failed" and s["key"] == "seed" and s.get("pins") and s.get("waits"):   # (which ones reported since)
                    away = self._unreported()
                    if away is not None:
                        s["waits"] = [n for n in s["waits"] if n in away]
                        s["error"] = self._old_words(s["pins"], s["waits"])
            self._found(rec)
            devices = self.c.devices() if any(h["key"].startswith("added:") and not h["done"] for h in rec["hand"]) else []
            for h in rec["hand"]:
                if h["key"].startswith("added:") and not h["done"] and h["key"][6:] not in devices and not self.c.left_on(h["key"][6:]):
                    h.update(done=True, at=int(self.c.clock()), by="removed")
            if json.dumps(rec, sort_keys=True) != before:
                self._write(rec)

    def _job_said(self, jid):
        """What a hand-over ended with, from its log: which file or user it was, a person has to know."""
        with contextlib.suppress(KiwiError, OSError, ValueError, TypeError, AttributeError):
            lines = [x for x in self.c.log(jid)[0].splitlines() if x.startswith("error: ")]
            if lines:
                return handover.said(lines[-1].removeprefix("error: "))
        return "See its job"

    def _came(self, jid):
        """What its command found at the new owner afterwards, in words; None when the log does not say."""
        with contextlib.suppress(KiwiError, OSError, ValueError, TypeError, AttributeError, IndexError, KeyError):
            return str(json.loads([x for x in self.c.log(jid)[0].splitlines() if x.startswith('{"name"')][-1])["came"])[:200]
        return None

    @staticmethod
    def _old_words(left, away):
        return "Still the old value: %s%s" % (", ".join(left), ". No report since: %s" % ", ".join(away) if away else "")

    def _settle(self, rec, s):
        """A step whose job ended well. Done is what the rotations' state shows: a rotation that began after this
        offboarding did, and is finished. A job's `ok` says less: one that found a rotation under way finished that
        one, whose keys were made while the person still read the network's data; a CA and a WireGuard key it only
        begins (rotate.py)."""
        now, kind = int(self.c.clock()), s["key"].partition(":")[0]
        if kind in ("over", "off"):     # (its command looked at the new owner itself: what it found there is what the record says)
            s.update(state="ok", at=now, error="", **({"came": self._came(s.get("job") or "")} if kind == "over" else {}))
            return
        if kind == "luks":
            # a machine's disk has its new one when the job ends well. A desktop's only got it made: its agent gives it to
            # the disk with its next report, and says which one the disk takes. Until then the old one opens it
            made = s.setdefault("made", now)
            try:
                left = self.c.desks_behind(s.get("hosts") or [])
            except (KiwiError, OSError, ValueError):        # (the fleet file cannot be read just now: none is known to have it)
                left = s.get("waits") or list(s.get("hosts") or [])
            if not left:
                s.update(state="ok", at=now, error="", waits=[])
            elif now - made > DESK_DAYS * 86400:
                s.update(state="failed", at=s.get("at", now), waits=left, error="No report in %d days: %s. The old LUKS password still opens"
                         % (DESK_DAYS, ", ".join(left)))
            else:
                s.update(state="begun", older=False, waits=left, error="")
            return
        under, older, new = self._since(rec, s["key"])
        mine = s["state"] == "begun" and not s.get("older")     # one begun for this offboarding was under way
        if under and (kind in LONG or (mine and kind == "seed")):      # one from before (`older`) ends first, then a new one is begun
            s.update(state="begun", older=older, error="")
        elif new and kind == "seed":
            # a new seed is one half: a secret that lives in an app's database keeps its value when it could not be changed there
            # (pins); and a machine that has not reported since has all of them from before (waits)
            left, away = self._stuck(), self._unreported()
            made = s.setdefault("made", now)
            if left is None or away is None:
                s.update(state="begun", older=False)
            elif [p for p in left if not p.endswith(DISK_PIN)]:
                apps = [p for p in left if not p.endswith(DISK_PIN)]
                if s["state"] != "failed":
                    s["at"] = now
                s.update(state="failed", older=False, pins=left, waits=away, error=self._old_words(apps, away))
            elif away and now - made >= REPORT_WAIT:
                if s["state"] != "failed":
                    s["at"] = now
                s.update(state="failed", older=False, pins=left, waits=away, error="No report since: %s" % ", ".join(away))
            elif left or away:
                s.update(state="begun", older=False, pins=left, waits=away, error="")
            else:
                s.update(state="ok", at=now, older=False, pins=[], waits=[], error="")
        elif new:
            s.update(state="ok", at=now, error="", older=False)
        elif mine:                      # neither under way nor finished: a person took it back (Rotate keys)
            s.update(state="failed", at=now, error="Undone or cancelled under Rotate keys")
        elif s.get("again", 0) < AGAIN:
            # the job finished one from before, or left machines to one that somebody else began: once more
            s.update(state="waiting", again=s.get("again", 0) + 1, tries=0, older=False)
        else:
            s.update(state="failed", at=now, older=False, error="Its job ended well, but no rotation since then shows")

    def _start(self, name):
        """The next rotation that waits, started: its job's id, or None."""
        with self.c.offboard_lock:
            rec = self.under_way(name)
            for s in [s for s in (rec or {}).get("steps") or [] if s["state"] == "waiting" and s["key"].partition(":")[0] in JOBS]:
                kind, _c, what = s["key"].partition(":")
                action, goes = JOBS[kind]
                first = [t for t in rec["steps"] if t.get("with") == s["key"] and t["state"] != "ok"
                         and not t.get("pins") and not t.get("waits")]
                if first:               # (a new seed before the desktops' LUKS passwords, which derive from it; their user off before its things go)
                    continue
                if kind == "over":
                    app, _, host = what.partition("@")
                    if any(t["key"] == "account" and t["state"] != "ok" and
                           (not t.get("waits") or "%s/%s" % (host, app) in t["waits"]) for t in rec["steps"]):
                        continue        # Only this app's sign-out holds up its hand-over.
                if kind == "luks" and s.get("made"):        # made already (Retry): waited for anew, no third password
                    s.update(state="begun", made=int(self.c.clock()), error="")
                    self._write(rec)
                    continue
                under, older, new = self._since(rec, s["key"]) if kind not in PLAIN else (False, False, False)
                again, hosts = "", s.get("hosts") or [] if goes in ("hosts", "app") else []
                if kind in ("over", "off"):
                    try:
                        what, again = what.partition("@")[0], "%s>%s" % (who(rec), s["to"])
                    except KiwiError as e:
                        s.update(state="failed", at=int(self.c.clock()), error=str(e))
                        self._write(rec)
                        continue
                if new and kind == "seed":      # (the seed is new; what kept its value is tried again, without another seed)
                    left, away = self._stuck(), self._unreported()
                    if left is None or away is None:
                        continue
                    if left and all(p.endswith(DISK_PIN) for p in left) and not away:
                        self._settle(rec, s)
                        self._write(rec)
                        continue
                    if away and not left and not s.get("waits"):        # (made by somebody else: their reports are waited for)
                        s.update(state="begun", older=False, pins=[], waits=away, made=int(self.c.clock()), error="")
                        self._write(rec)
                        continue
                    s.update(pins=left, waits=away, made=int(self.c.clock()))
                    again = "again" if left and (not away or self.c.seed_left()) else ""     # (it changes nothing of an app that is off)
                    if away and not again:      # (Retry: they get what they lack, as any apply brings it)
                        action, hosts = "apply", away
                if new and not again and not hosts:     # rotated since they left (another one's offboarding, a person under Rotate keys)
                    s.update(state="ok", at=int(self.c.clock()), error="")
                    self._write(rec)
                    continue
                if under and kind in LONG:      # (a job would do nothing: it waits for the machines)
                    s.update(state="begun", older=older, error="")
                    self._write(rec)
                    continue
                try:
                    with self.c.done_for(rec["by"], rec.get("person")):
                        # (luks: the machines whose new one waited when they left: not gone on with, luks.renew)
                        jid = self.c.start(action, hosts, user=rec["by"],
                                           module=what if goes in ("module", "app") else "", at=again or ",".join(s.get("anew") or []), step=True)
                except (KiwiError, OSError, ValueError) as e:
                    s.update(state="failed", at=int(self.c.clock()), error=str(e)[:300])
                    self._write(rec)
                    continue
                s.update(state="running", job=jid, tries=s.get("tries", 0) + 1, error="")
                self._write(rec)
                return jid
        return None

    def _end(self, name):
        """Everything done, skipped or ticked off: said in the audit log, once. A skipped VPN device is on every master again first."""
        with self.c.offboard_lock:
            rec = self.under_way(name)
            if rec and all(s["state"] in SETTLED and s.get("back") is not False for s in rec["steps"]) and all(h["done"] for h in rec["hand"]):
                rec["ended"] = int(self.c.clock())
                self._write(rec)
                skipped = [s["title"] for s in rec["steps"] if s["state"] == "skipped"]
                self.c.audit("control", "offboarding finished", name=rec["name"], **({"skipped": skipped} if skipped else {}))

    def mark(self, name, key, what, user="admin", to=""):
        """A person's word on one line: `retry` or `skip` a step that failed or waits, `done` for what only a person changes, `give` with `to`: who takes over
        in an app that did not answer before (_asked). Never the person's own (what is left of their access may still reach this)."""
        name = str(name or "").strip().lower()
        self._in_charge()
        self._not_oneself(name, user)
        if self._barred_self(user):
            raise KiwiError("You are being offboarded yourself.")
        # (one that did not answer when it began: Retry asks it again, outside the lock)
        asks = what == "retry" and any(s["key"] == key and key.startswith("over:") and not s["to"] and s["state"] in ("failed", "skipped")
                                       for s in (self.under_way(name) or {}).get("steps") or [])
        if asks and self.c.fleet_info() is None:       # (no machine to ask is no answer that there is nothing)
            raise KiwiError("the secret store is closed: log in" if self.c.locked() else "the network's data could not be read: try again")
        rec = self.under_way(name) if asks else None
        x = next((x for x in self._take(who(rec))[0] if x["key"] == key.partition(":")[2]), None) if rec else None
        with self.c.offboard_lock:
            rec = self.under_way(name)
            if not rec:
                raise KiwiError("nobody called %s is being offboarded" % name)
            if any(s["key"] == "controller:%s" % user for s in rec["steps"]):
                raise KiwiError("This is you: another admin offboards %s." % name)
            if what == "done":
                h = next((h for h in rec["hand"] if h["key"] == key and not h["done"]), None)
                if h is None:
                    raise KiwiError("not on the list, or done already")
                h.update(done=True, at=int(self.c.clock()), by=self.c.person_of(user) or user)
                title = h["title"]
            elif asks or what == "give":
                i = next((i for i, s in enumerate(rec["steps"]) if s["key"] == key and s["state"] in ("failed", "skipped") and (asks or s.get("people"))), None)
                if i is None:
                    raise KiwiError("this step cannot be changed now")
                title, account = rec["steps"][i]["title"], any(s["key"] == "account" for s in rec["steps"])
                if asks:
                    self._asked(rec["steps"][i], x, account)
                else:
                    rec["steps"][i:i + 1] = self._given(rec["steps"][i], str(to or "").strip(), account)
                    rec.update(by=user, person=self.c.person_of(user))
            elif what in ("retry", "skip"):
                can = ("failed", "waiting", "skipped") + (("begun",) if what == "skip" else ())
                s = next((s for s in rec["steps"] if s["key"] == key and s["state"] in can), None)
                if s is None or (what == "skip" and key == "account"):
                    raise KiwiError("this step cannot be changed now")
                other = next((t for t in rec["steps"] if t["key"] == s.get("with")), None)
                if what == "skip" and other is not None and other["state"] != "skipped" and not s.get("pins") and not s.get("waits"):
                    raise KiwiError("%s: skip %s first" % (TIED, other["title"]) if not key.startswith("off:") else "%s. Skip that first" % TIED_OFF)
                if what == "retry":         # (who goes on with it: who began it may be no admin any more)
                    rec.update(by=user, person=self.c.person_of(user))
                s.update(state="waiting" if what == "retry" else "skipped", error="", tries=0, again=0, older=False)
                if key.startswith("device:"):           # (it was taken off the VPN: on again, or off again)
                    s.pop("cut", None)
                    s["back"] = None if what == "retry" else False
                for t in rec["steps"] if what == "retry" else ():       # (and what it goes with, when that was left out)
                    if t.get("with") == key and t["state"] == "skipped":
                        t.update(state="waiting", error="", tries=0, again=0, older=False)
                title = s["title"]
            else:
                raise KiwiError("retry, skip, give or done")
            self._write(rec)
            self.c.audit(user, "offboarding: %s %s" % (what, title), name=rec["name"])
        return rec

    def _asked(self, s, x, account):
        """An app that did not answer when it began, asked again (`x`: its row of _take now): still silent, nothing of theirs there, or a person says who
        takes over (`people`, mark's `give`)."""
        now = int(self.c.clock())
        for k in ("people", "has", "user"):
            s.pop(k, None)
        if x is None or not x["error"] and (not x["user"] or account and not x["has"]):
            s.update(state="ok", at=now, error="", came="", why="")
        elif x["error"]:
            s.update(state="failed", at=now, error=SILENT + x["error"])
        else:
            s.update(state="failed", at=now, error="Who takes over?", why=x["has"] or "nothing yet", people=x["people"], has=x["has"], user=x["user"])

    def _given(self, s, to, account):
        """...and what that person said, as this step's own and the one before it: a name of its `people`, "-" for nobody, "" for "not theirs"."""
        if to and to != "-" and to not in [p[0] for p in s["people"]]:
            raise KiwiError("%s cannot take over in %s: they log in there once first" % (to[:64], s["title"]))
        x = {"key": s["key"].partition(":")[2], "title": s["title"], "machine": s["hosts"][0], "user": s["user"], "has": s["has"]}
        return (self._over(x, to, account) if to else []) or [dict({k: v for k, v in s.items() if k not in ("people", "has", "user")}, state="skipped", error="", at=int(self.c.clock()))]


def short(text, else_):
    """`text`, or what stands in its place where a row has no room for it: no line is cut."""
    return text if len(text) <= 60 else else_


def ui_people(raw):
    from . import ui
    return ui.account_people(raw)


def day(t):
    return util.at(t, "%d %b %H:%M") if t else ""
