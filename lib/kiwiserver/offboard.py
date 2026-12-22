"""Offboarding (backlog 184; the owner, 18 Dec 2026: remove an admin's account and controllers and rotate what they could
know). A person who managed the network leaves: their account, controllers and VPN devices end at once, then the control
node makes new what they could know, one job after the other.

What they could know is worked out, not asked. A controller holds the network's data, so whoever had one knows all of it; the
audit log says which LUKS passwords and logins were shown to somebody without one. What only a person can change (an app's
own admin password, the hosting provider's token) is listed, with its Done.

The state is offboard.json in the control node's folder: names, steps and times, no secret. A restart goes on where it was."""
import contextlib
import json
import os
import re
import time

from . import util
from .util import KiwiError

NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
FILE = "offboard.json"
KEEP = 50                       # finished ones kept, for who asks later (their audit entries stay as the log's do)
TRIES = 3                       # a job that this node's own restart cut is started again, so often at most
SETTLED = ("ok", "skipped")
# each rotation: the job that does it. `of`: what a key's second half goes in as
JOBS = {"ssh": ("rotate", ""), "seed": ("rotate-seed", ""), "ring": ("rotate-ring", "module"), "luks": ("rotate-luks", "hosts"),
        "ca": ("rotate-ca", ""), "wireguard": ("rotate-wireguard", "module")}


def knew(name, controllers, log):
    """What the audit log says `name` saw: {"luks": {machine: day}, "logins": {machine: day}, "signed": day, "copy": day,
    "recovery": day, "onion": day, "scim": day}, each with the last day. Theirs is an entry that names them, their account's
    login, or one of their controllers (entries from before controllers had a person name the controller only). `log`: the
    newest first, as Control.audit_tail gives it."""
    out = {"luks": {}, "logins": {}, "signed": "", "copy": "", "recovery": "", "onion": "", "scim": ""}
    for e in reversed(log or []):
        if e.get("person") != name and e.get("user") != "account:" + name and \
                not (e.get("user") in controllers and not e.get("person")):
            continue
        what, day, hosts = str(e.get("what") or ""), str(e.get("time") or "")[:10], e.get("hosts") or []
        if what in ("LUKS password shown", "unlock kit fetched"):
            out["luks"].update({str(h): day for h in hosts})
        elif what == "logins shown":
            out["logins"].update({str(h): day for h in hosts})
        elif what.startswith("an SSH key signed"):
            out["signed"] = day
        elif what == "downloaded a network backup":
            out["copy"] = day
        elif what == "a new recovery key":
            out["recovery"] = day
        elif what.startswith("showed the client authorization key"):
            out["onion"] = day
        elif what == "SCIM token made":
            out["scim"] = day
    return out


def rotations(all_data, seen, rot, disks):
    """What is made new: [{key, title, why, on, hosts}] in the order it is done. `all_data`: they had a controller, or a copy
    of the network's data. `rot`: the control node's rotation (Control.rotation); `disks`: the machines and desktops whose
    LUKS password the network keeps. `on`: they could know it."""
    held = "They held the network's data" if all_data else ""
    out = [{"key": "ssh", "title": "SSH keys", "on": bool(held or seen["signed"]),
            "why": held or ("They had an SSH key signed on %s" % seen["signed"] if seen["signed"] else "Not seen by them")},
           {"key": "seed", "title": "Service secrets", "on": bool(held), "why": held + ". Some apps restart" if held else "Not seen by them"}]
    for r in rot.get("rings") or []:
        out.append({"key": "ring:%s" % r["name"], "title": "Tang keys: %s" % r["name"], "on": bool(held), "why": held or "Not seen by them"})
    shown = [d for d in disks if d in seen["luks"]]
    if disks:
        which = list(disks) if held or not shown else shown
        out.append({"key": "luks", "title": "LUKS passwords", "hosts": which, "on": bool(held or shown),
                    "why": "%d disks: they held them all" % len(which) if held else
                    "Shown to them: %s" % ", ".join(shown) if shown else "Not shown to them"})
    if (rot.get("ca") or {}):
        out.append({"key": "ca", "title": "CA certificate", "on": bool(held),
                    "why": "They held it. The old one stays trusted a while" if held else "Not seen by them"})
    for w in rot.get("wireguard") or []:
        out.append({"key": "wireguard:%s" % w["name"], "title": "WireGuard key: %s" % w["name"], "on": bool(held),
                    "why": held or "Not seen by them"})
    return out


def by_hand(all_data, seen, admin, shared, jabber, token, keys=()):
    """What only a person can change: [{key, title, why, do}]. `keys`: the names of the SSH keys somebody put into the
    settings (admin.ssh_keys): the rotation leaves them in, and one of them may be this person's own."""
    out = []
    if keys:
        said = ", ".join(keys)
        out.append({"key": "ssh-keys", "title": "Added SSH keys", "why": "Is one theirs? %s" % said if len(said) < 40
                    else "Is one of these %d theirs?" % len(keys), "do": "/settings"})
    if admin or all_data:
        out.append({"key": "password", "title": "Network password", "why": "Change it if they knew it", "do": "/controllers"})
    if seen["recovery"]:
        out.append({"key": "recovery", "title": "Recovery key", "why": "They made it on %s" % seen["recovery"], "do": "/controllers"})
    for h, day in sorted(seen["logins"].items()):
        out.append({"key": "logins:%s" % h, "title": "Logins: %s" % h, "why": "Shown to them on %s" % day, "do": "logins:%s" % h})
    if seen["onion"]:
        out.append({"key": "onion", "title": "Onion service key", "why": "Shown to them on %s" % seen["onion"], "do": ""})
    if seen["scim"]:
        out.append({"key": "scim", "title": "SCIM token", "why": "They made it on %s" % seen["scim"], "do": "accounts:scim"})
    if token and all_data:
        out.append({"key": "provider", "title": "Hosting provider", "why": "Its API token: renew it there", "do": ""})
    if jabber:
        out.append({"key": "xmpp", "title": "XMPP account", "why": "Kept apart from this account", "do": ""})
    for c in shared:
        out.append({"key": "shared:%s" % c, "title": c, "why": "Shared controller: its data stays on it", "do": "/controllers"})
    return out


class Offboarding:
    """The offboardings of one control node (`control`: its Control)."""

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
        """This one's state, in place of what was kept of it."""
        rest = [x for x in self.all() if (x["name"], x["begun"]) != (rec["name"], rec["begun"])]
        ended = [x for x in rest if x.get("ended")]
        rest = [x for x in rest if not x.get("ended")] + ended[-KEEP:]
        os.makedirs(self.c.dir, exist_ok=True)
        util.write_text(self._file(), json.dumps(rest + [rec], sort_keys=True) + "\n", 0o600)

    def under_way(self, name=None):
        """The open ones, or this person's (None)."""
        found = [x for x in self.all() if not x.get("ended")]
        return found if name is None else next((x for x in found if x["name"] == name), None)

    # ---- what would be done -------------------------------------------------------------
    def view(self, name):
        """{name, display, account, admin, controllers, shared, devices, steps, hand, record}: what offboarding this person
        does, or, once it is under way, how far it is (`record`)."""
        name = str(name or "").strip().lower()
        if not NAME.match(name):
            raise KiwiError("An account's name is 2-32 lowercase letters, digits, - and _.")
        if self.c.locked():
            raise KiwiError("the secret store is closed: log in")
        rec = self.under_way(name)
        if rec:
            return {"name": name, "display": rec.get("display") or name, "record": rec}
        person = self._person(name)
        persons, kinds = self.c.controller_persons(), self.c.controller_kinds()
        have = [n for n, _k in self.c.controllers() if n not in ("control", "recovery")]
        theirs = [n for n in have if persons.get(n) == name]
        shared = [n for n in have if persons.get(n) == self.c.SHARED]
        seen = knew(name, theirs, self.c.audit_tail(1000000))
        all_data = bool(theirs or seen["copy"])
        return {"name": name, "display": person.get("display") or name, "record": None, "admin": bool(person.get("admin")),
                "controllers": [{"name": n, "kind": kinds.get(n) or ""} for n in theirs], "shared": shared,
                "devices": [d for d in self.c.devices() if d in theirs],
                "steps": rotations(all_data, seen, self.c.rotation(), self._disks()),
                "hand": by_hand(all_data, seen, bool(person.get("admin")), shared, bool(person.get("jabber")),
                                os.path.isfile(os.path.join(self.c.fleet_dir, "secrets", "netcup.token")), self._keys())}

    def _keys(self):
        from . import config, rotate
        with contextlib.suppress(KiwiError, OSError, ValueError):
            return [(" ".join(k.split()[2:]) or k.split()[1][-12:]) if config.is_ssh_key(k) else os.path.basename(k)
                    for k in rotate.other_keys(config.Fleet.load(self.c.fleet_path))]
        return []

    def _person(self, name):
        from . import ui
        person = next((p for p in ui.account_people(self.c.accounts_read("list") or []) if p["name"] == name), None)
        if person is None:
            raise util.NamedError("no-such-account", "there is no account called %s" % name)
        return person

    def _disks(self):
        """The machines and desktops whose LUKS password the network keeps."""
        out = []
        names = [h["name"] for h in (self.c.fleet_info() or {}).get("hosts") or []]
        for n in names:
            with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
                if self.c.machine_password(n):
                    out.append(n)
        with contextlib.suppress(KiwiError, OSError, ValueError):
            for d in self.c.clients():
                with contextlib.suppress(KiwiError, OSError, ValueError, KeyError):
                    if d["name"] not in out and self.c.desk_password(d["name"]):
                        out.append(d["name"])
        return out

    # ---- doing it -------------------------------------------------------------------------
    def begin(self, name, chosen, user="admin"):
        """Ends the person's access now, and keeps what is to be rotated (`chosen`: the steps' keys) for tick."""
        v = self.view(name)
        name = v["name"]
        if v["record"]:
            raise KiwiError("%s is being offboarded already" % name)
        if user == "account:" + name or self.c.person_of(user) == name:
            raise KiwiError("This is you: another admin offboards %s." % name)
        chosen = [str(k) for k in chosen or []]
        unknown = [k for k in chosen if k not in [s["key"] for s in v["steps"]]]
        if unknown:
            raise KiwiError("nothing to rotate called %s" % ", ".join(unknown[:3]))
        steps = [{"key": "account", "title": "Account", "state": "waiting"}]
        steps += [{"key": "controller:%s" % c["name"], "title": c["name"], "state": "waiting"} for c in v["controllers"]]
        steps += [{"key": "device:%s" % d, "title": d, "state": "waiting"} for d in v["devices"]]
        steps += [dict({"key": s["key"], "title": s["title"], "why": s["why"], "state": "waiting" if s["key"] in chosen else "skipped"},
                       **({"hosts": s["hosts"]} if s.get("hosts") else {})) for s in v["steps"]]
        rec = {"name": name, "display": v["display"], "begun": int(self.c.clock()), "by": user, "person": self.c.person_of(user),
               "ended": None, "steps": steps, "hand": [dict(h, done=False) for h in v["hand"]]}
        with self.c.offboard_lock:
            if self.under_way(name):
                raise KiwiError("%s is being offboarded already" % name)
            self._write(rec)            # first the record: what a restart cuts, it goes on with
            self.c.audit(user, "offboarding begun", name=name, chosen=chosen)
            self._access(rec)
        return rec

    def _access(self, rec):
        """The account and the controllers, at once; each on its own, so that one that fails holds up no other."""
        for s in [s for s in rec["steps"] if s["state"] == "waiting" and s["key"].partition(":")[0] in ("account", "controller", "device")]:
            kind, _c, what = s["key"].partition(":")
            try:
                if kind == "account":
                    self.c.accounts("disable", rec["name"], user=rec["by"])
                    self.c.sessions_end(rec["name"], "offboarded")
                    if self._person(rec["name"]).get("admin"):
                        group = str((self.c.admin_client() or {}).get("group") or "admins")
                        self.c.accounts("member", group, rec["name"], "off", user=rec["by"])
                elif kind == "controller":
                    self.c.withdraw_invites_of(what)
                    if what in dict(self.c.controllers()):
                        self.c.remove(what, rec["by"])
                elif what in self.c.devices():
                    self.c.remove_device(what, rec["by"])
                s.update(state="ok", at=int(self.c.clock()), error="")
            except (KiwiError, OSError, ValueError) as e:
                s.update(state="failed", at=int(self.c.clock()), error=str(e)[:300])
            self._write(rec)

    def tick(self):
        """One look: the job that runs asked for its end, the next one started. Called by the control node's loop and right
        after a step; the ids of the jobs started."""
        started = []
        if self.c.locked():
            return started
        with self.c.offboard_lock:
            for rec in self.under_way():
                self._access(rec)           # (what a restart cut before it was done)
                jid = self._next(rec)
                if jid:
                    started.append(jid)
                    break                   # one rotation at a time, over all of them
                if any(s["state"] == "running" for s in rec["steps"]):
                    break
                self._end(rec)
        return started

    def _next(self, rec):
        for s in rec["steps"]:
            if s["state"] == "running":
                job = self.c.job(s.get("job") or "") or {}
                if job.get("state") in ("waiting", "running"):
                    return None
                if job.get("state") == "ok":
                    s.update(state="ok", at=int(self.c.clock()), error="")
                elif job.get("state") == "failed":
                    s.update(state="failed", at=int(self.c.clock()), error="See its job")
                elif s.get("tries", 1) < TRIES:             # cut by this node's restart (an update), or stopped: again
                    s.update(state="waiting")
                else:
                    s.update(state="failed", at=int(self.c.clock()), error="Cut off %d times" % TRIES)
                self._write(rec)
        s = next((s for s in rec["steps"] if s["state"] == "waiting"), None)
        if s is None:
            return None
        kind, _c, what = s["key"].partition(":")
        action, goes = JOBS[kind]
        try:
            jid = self.c.start(action, s.get("hosts") or [] if goes == "hosts" else [], user=rec["by"],
                               module=what if goes == "module" else "")
        except (KiwiError, OSError, ValueError) as e:
            s.update(state="failed", at=int(self.c.clock()), error=str(e)[:300])
            self._write(rec)
            return self._next(rec)
        s.update(state="running", job=jid, tries=s.get("tries", 0) + 1, error="")
        self._write(rec)
        return jid

    def _end(self, rec):
        """Everything done, skipped or ticked off: said in the audit log, once."""
        if all(s["state"] in SETTLED for s in rec["steps"]) and all(h["done"] for h in rec["hand"]):
            rec["ended"] = int(self.c.clock())
            self._write(rec)
            skipped = [s["title"] for s in rec["steps"] if s["state"] == "skipped"]
            self.c.audit("control", "offboarding finished", name=rec["name"], **({"skipped": skipped} if skipped else {}))

    def mark(self, name, key, what, user="admin"):
        """A person's word on one line: `retry` or `skip` a step that failed or waits, `done` for what only a person changes."""
        with self.c.offboard_lock:
            rec = self.under_way(str(name or "").strip().lower())
            if not rec:
                raise KiwiError("nobody called %s is being offboarded" % name)
            if what == "done":
                h = next((h for h in rec["hand"] if h["key"] == key and not h["done"]), None)
                if h is None:
                    raise KiwiError("not on the list, or done already")
                h.update(done=True, at=int(self.c.clock()), by=self.c.person_of(user) or user)
                title = h["title"]
            elif what in ("retry", "skip"):
                s = next((s for s in rec["steps"] if s["key"] == key and s["state"] in ("failed", "waiting", "skipped")), None)
                if s is None or (what == "skip" and key == "account"):
                    raise KiwiError("this step cannot be changed now")
                s.update(state="waiting" if what == "retry" else "skipped", error="", tries=0)
                title = s["title"]
            else:
                raise KiwiError("retry, skip or done")
            self._write(rec)
            self.c.audit(user, "offboarding: %s %s" % (what, title), name=rec["name"])
        return rec


def day(t):
    return time.strftime("%d %b %H:%M", time.localtime(t)) if t else ""
