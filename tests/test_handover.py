"""Who takes over (backlog 742): what somebody who leaves owns in Nextcloud, Forgejo and Paperless goes to somebody else there before their
access ends (lib/kiwiserver/handover.py), as steps of an offboarding (offboard.py)."""
import argparse
import contextlib
import io
import json
import os
import re
import shlex
import sys
import tempfile
import types
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_offboard import OffboardTest as Base, flat, person  # noqa: E402
from test_people import ANNA, BEN, CARLA, NOW, Network, answer, fleet_people, host, person as account  # noqa: E402
from kiwi_test import own_network  # noqa: E402
from kiwiserver import cli, fleetstate, handover, offboard, people, remote, ui  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

IDS = {"anna": ANNA, "ben": BEN, "carla": CARLA}


class Apps:
    """The three apps of a machine, as far as handover.py talks to them: what it sends is read as the app reads it."""

    def __init__(self, own=False):
        ident = lambda n: "" if own else IDS[n]                                     # noqa: E731 (own: the apps' own users, no accounts)
        self.cloud = {(n if own else IDS[n]): {"id": ident(n), "name": n, "on": True, "files": 0, "calendars": 0, "books": 0} for n in IDS}
        self.cloud[next(iter(k for k, u in self.cloud.items() if u["name"] == "carla"))].update(files=212, calendars=1)
        self.papers = {n: {"id": ident(n), "on": True, "documents": 38 if n == "carla" else 0} for n in IDS}
        self.git = {n: {"id": ident(n), "off": False} for n in IDS}
        self.git["boss"] = {"id": "", "off": False}
        self.repos = {("carla", "wiki"), ("carla", "tools"), ("ben", "tools")}
        self.orgs = {"office": ["carla"], "club": ["anna", "carla"]}
        self.tokens = {"carla": [7]}
        self.connected = not own
        self.dead, self.sent, self.stuck = set(), [], 0

    def run(self, tgt, script, data=None, timeout=None):
        self.sent.append(script)
        app = "cloud" if "nextcloud-aio-nextcloud" in script else "paperless" if "$p-paperless" in script else "git" if "$p-git" in script else "immich"
        if app in self.dead:
            raise KiwiError("%s does not run" % handover.APPS[app])
        said = re.search(r"KIWI_IN=('[^']*'|\S+)", script)
        op, a, b = (shlex.split(said.group(1))[0].split("\n") + ["", "", ""])[:3] if said else ("", "", "")
        return (getattr(self, "at_" + app)(op, a, b, script)).encode()

    def at_cloud(self, op, a, b, script):
        if op == "look":
            return "KIWI " + json.dumps({"users": [{"user": k, "id": u["id"], "name": u["name"], "on": u["on"]} for k, u in self.cloud.items()],
                                         "connected": self.connected,
                                         "has": {k: {x: u[x] for x in ("files", "calendars", "books")} for k, u in self.cloud.items() if k in a.split() or b == "own" and not u["id"]}})
        if op == "make":
            self.cloud.setdefault(a, {"id": a, "name": b, "on": True, "files": 0, "calendars": 0, "books": 0})
            return "KIWI " + json.dumps({"user": a})
        if op == "off":
            self.cloud[a]["on"] = False
            return "KIWI " + json.dumps({"on": False})
        if op == "calendars":
            self.cloud[b]["calendars"] += self.cloud[a]["calendars"]
            self.cloud[a]["calendars"] = 0
            return "KIWI " + json.dumps({"left": [], "files": self.cloud[a]["files"], "calendars": 0})
        old, new = shlex.split(re.search(r"--no-interaction (\S+ \S+)", script).group(1))
        self.cloud[new]["files"] += self.cloud[old]["files"] - self.stuck
        self.cloud[old]["files"] = self.stuck
        return ""

    def at_paperless(self, op, a, b, _script):
        if op == "look":
            return "KIWI " + json.dumps({"admin": "boss", "users": [{"user": k, "id": u["id"], "name": k.title(), "on": u["on"]} for k, u in self.papers.items()],
                                         "connected": self.connected,
                                         "has": {k: {"documents": u["documents"]} for k, u in self.papers.items() if k in a.split() or u["id"] in a.split() or b == "own" and not u["id"]}})
        if op == "tie":
            self.papers[a]["id"] = b
            return "KIWI " + json.dumps({"user": a})
        if op == "off":
            self.papers[a]["on"] = False
            return "KIWI " + json.dumps({"on": False})
        n, self.papers[a]["documents"] = self.papers[a]["documents"], 0
        self.papers[b]["documents"] += n
        return "KIWI " + json.dumps({"left": 0, "came": n, "moved": n})

    def at_git(self, _op, _a, _b, script):
        out = ["KIWI-ADMIN boss"]
        for line in script.split("<<'KIWIAPI'\n")[1].split("KIWIAPI")[0].splitlines():
            method, path, body = (line.split(" ", 2) + [""])[:3]
            out.append("KIWI %d %s" % self.api(method, path.split("?")[0], json.loads(body or "{}")))
        return "\n".join(out)

    def user(self, n):
        return {"login": n, "login_name": self.git[n]["id"], "source_id": 1 if self.git[n]["id"] else 0, "full_name": n.title(), "prohibit_login": self.git[n]["off"]}

    def api(self, method, path, body):
        p, repo = path.split("/"), lambda o, r: json.dumps({"name": r, "owner": {"login": o}})
        if path == "admin/users":
            return 200, json.dumps([self.user(n) for n in self.git])
        if p[0] == "admin":
            self.git[p[2]]["off"] = body["prohibit_login"]
            return 200, "{}"
        if p[0] == "users" and len(p) == 2:
            return 200, json.dumps(self.user(p[1]))
        if p[0] == "users" and p[2] == "repos":
            return 200, "[%s]" % ", ".join(repo(o, r) for o, r in sorted(self.repos) if o == p[1])
        if p[0] == "users" and p[2] == "orgs":
            return 200, json.dumps([{"name": o} for o, who in self.orgs.items() if p[1] in who])
        if p[0] == "users" and p[2] == "tokens":
            if method == "DELETE":
                self.tokens[p[1]].remove(int(p[3]))
                return 204, ""
            return 200, json.dumps([{"id": i} for i in self.tokens.get(p[1], [])])
        orgs = list(self.orgs)
        if p[0] == "orgs":
            return 200, json.dumps([{"name": "Owners", "id": orgs.index(p[1]) + 1}])
        if p[0] == "teams" and method == "PUT":
            self.orgs[orgs[int(p[1]) - 1]].append(p[3])
            return 204, ""
        if p[0] == "teams":
            return 200, json.dumps([{"login": n} for n in self.orgs[orgs[int(p[1]) - 1]]])
        old = (p[1], p[2])
        if method == "PATCH":
            self.repos = self.repos - {old} | {(p[1], body["name"])}
            return 200, "{}"
        if method == "POST":
            if (body["new_owner"], p[2]) in self.repos:
                return 422, '{"message": "it exists"}'
            self.repos = self.repos - {old} | {(body["new_owner"], p[2])}
            return 202, "{}"
        return (200, repo(*old)) if old in self.repos else (404, "{}")


def machine():
    h = types.SimpleNamespace(name="fig", modules=["cloud", "git", "paperless"], module_settings={}, role_settings={}, hostname="fig.home")
    return {"name": "fig", "host": h, "runtime": "podman", "prefix": "kn", "id_host": "id.fig.home"}


class HandOver(unittest.TestCase):
    def setUp(self):
        self.apps, self.m = Apps(), machine()
        self.kw = {"run": lambda *a, **k: self.apps.run(*a, **k), "reach": lambda h, s: h, "say": lambda x: None}

    def look(self, name="carla", ids=(CARLA,), names=None):
        names = {v: k for k, v in IDS.items()} if names is None and ids else names
        return {x["app"]: x for x in handover.look([self.m], name, list(ids), names, run=self.kw["run"], reach=self.kw["reach"])}

    def give(self, app, to="ben", **kw):
        ids = {"ids": [CARLA], "to_ids": [IDS[to]] if to else []}
        return handover.hand_over(self.m, app, "carla", to, **dict(dict(ids, **kw), **self.kw))

    def test_what_is_theirs_is_said_by_their_accounts_id(self):
        got = self.look()
        self.assertEqual({k: (x["key"], x["has"], x["error"]) for k, x in got.items()}, {
            "cloud": ("cloud@fig", "212 files, 1 calendar", ""), "git": ("git@fig", "2 repositories, 1 organisation", ""),
            "paperless": ("paperless@fig", "38 documents", "")})
        self.assertEqual([p[0] for p in got["cloud"]["people"]], ["anna", "ben"])       # (accounts that have a user there)
        self.apps.git["ben"]["off"], self.apps.papers["anna"]["on"] = True, False
        got = self.look()
        self.assertEqual(([p[0] for p in got["git"]["people"]], [p[0] for p in got["paperless"]["people"]]), (["anna"], ["ben"]))
        self.apps.dead.add("git")
        self.assertEqual((self.look()["git"]["error"], self.look()["cloud"]["has"]), ("Forgejo does not run", "212 files, 1 calendar"))

    def test_without_accounts_the_user_of_that_name_is_theirs_and_the_shared_admin_nobodys(self):
        self.apps = Apps(own=True)
        self.assertEqual({k: x["user"] for k, x in self.look(ids=()).items()}, {"cloud": "carla", "git": "carla", "paperless": "carla"})
        self.assertEqual(self.look("boss", ids=()), {})                 # (Forgejo's admin, which all admins share)
        self.assertEqual(self.look("dora", ids=()), {})
        self.apps.papers["carla"]["id"] = CARLA                         # (an account had this one, before the network lost its accounts)
        self.assertEqual(self.look(ids=())["paperless"]["user"], "carla")
        # with accounts one of that name beside the account's is another user, and only said
        self.apps.git["carla"]["id"] = ""
        got = self.look()
        self.assertEqual((got["git"]["user"], got["git"]["own"]), ("", "carla"))
        self.apps.git["carla"]["off"] = True                            # (one that is off already needs nobody)
        self.assertNotIn("git", self.look())

    def test_everything_goes_over_and_the_person_stays_on(self):
        self.assertEqual(self.give("cloud"), "212 files, 1 calendar")
        self.assertEqual((self.apps.cloud[BEN]["files"], self.apps.cloud[BEN]["calendars"], self.apps.cloud[CARLA]["on"]), (212, 1, True))
        self.assertEqual(self.give("paperless"), "38 documents")
        self.assertEqual(self.give("git"), "2 repositories, 1 organisation")
        self.assertEqual(self.apps.repos, {("ben", "wiki"), ("ben", "tools"), ("ben", "tools-carla")})      # (he had one of that name)
        self.assertEqual(self.apps.orgs, {"office": ["carla", "ben"], "club": ["anna", "carla"]})           # (club has another owner)
        self.assertEqual([self.give(a) for a in handover.GIVES], ["", "", ""])      # once more: nothing is left, nothing is doubled

    def test_without_accounts_their_user_is_off_after_it(self):
        self.apps = Apps(own=True)
        for app in handover.GIVES:
            handover.hand_over(self.m, app, "carla", "ben", off=True, **self.kw)
        self.assertEqual((self.apps.cloud["carla"]["on"], self.apps.papers["carla"]["on"], self.apps.git["carla"]["off"], self.apps.tokens["carla"]),
                         (False, False, True, []))
        self.assertEqual((self.apps.cloud["ben"]["files"], self.apps.papers["ben"]["documents"]), (212, 38))
        self.apps = Apps(own=True)                          # nobody takes over: the user is off, what is theirs stays
        handover.hand_over(self.m, "cloud", "carla", "", off=True, **self.kw)
        self.assertEqual((self.apps.cloud["carla"]["on"], self.apps.cloud["carla"]["files"]), (False, 212))

    def test_what_is_left_behind_stops_it_and_the_user_stays_on(self):
        self.apps = Apps(own=True)
        self.apps.stuck = 3
        with self.assertRaisesRegex(KiwiError, "3 files of theirs are still there"):
            handover.hand_over(self.m, "cloud", "carla", "ben", off=True, **self.kw)
        self.assertTrue(self.apps.cloud["carla"]["on"])
        self.apps.stuck = 0
        handover.hand_over(self.m, "cloud", "carla", "ben", off=True, **self.kw)
        self.assertEqual((self.apps.cloud["carla"]["on"], self.apps.cloud["ben"]["files"]), (False, 212))

    def test_who_has_no_user_there_takes_nothing(self):
        del self.apps.papers["ben"]
        with self.assertRaisesRegex(KiwiError, "ben has no user in Paperless"):
            self.give("paperless")
        self.apps.git["ben"]["off"] = True
        with self.assertRaisesRegex(KiwiError, "ben has no user in Forgejo"):
            self.give("git")
        with self.assertRaisesRegex(KiwiError, "cannot take over from themselves"):
            self.give("cloud", "carla")
        self.assertEqual((self.apps.papers["carla"]["documents"], ("carla", "wiki") in self.apps.repos), (38, True))

    def test_no_login_reaches_the_machines_command_line(self):
        for app in handover.GIVES:
            self.give(app)
        self.assertTrue(all("KIWI_ADMIN_PASSWORD:-" in s for s in self.apps.sent if "$p-git" in s))
        self.assertFalse([s for s in self.apps.sent if re.search(r"-u ['\"]?\S+:\S", s)])


class JoinTest(HandOver):
    """An app that people use already gets single sign-on: which account takes over whose user there."""

    def setUp(self):
        super().setUp()
        self.apps = Apps(own=True)
        self.apps.papers["boss"] = {"id": "", "on": True, "documents": 5}
        self.names = {v: k for k, v in IDS.items()}
        self.ask = {k: self.kw[k] for k in ("run", "reach")}

    def join(self, app, old="carla", to="carla"):
        return handover.join(self.m, app, old, to, IDS[to], **self.kw)

    def test_who_is_there_and_what_the_app_can_do(self):
        got = handover.users(self.m, "paperless", self.names, **self.ask)
        self.assertEqual((got["connected"], got["admin"]), (False, "boss"))
        self.assertEqual([(u["user"], u["has"], u["how"], u["account"]) for u in got["users"]],
                         [("anna", "", "join", "anna"), ("ben", "", "join", "ben"), ("carla", "38 documents", "join", "carla")])
        got = handover.users(self.m, "git", self.names, **self.ask)
        self.assertEqual({(u["user"], u["how"]) for u in got["users"]}, {("anna", "asks"), ("ben", "asks"), ("carla", "asks")})
        self.apps.git["c2"] = {"id": CARLA, "off": False}               # (she made a new one at Forgejo's question: it links no more)
        self.assertEqual({u["user"]: u["how"] for u in handover.users(self.m, "git", self.names, **self.ask)["users"]}["carla"], "join")

    def test_before_single_sign_on_nothing_is_done(self):
        self.assertEqual([self.join("cloud"), self.join("paperless")], [False, False])
        self.assertEqual((self.apps.cloud["carla"]["files"], self.apps.papers["carla"]["id"]), (212, ""))

    def test_the_account_has_the_old_things_after_it(self):
        self.apps.connected = True
        self.assertTrue(self.join("paperless"))         # (the same user: nothing moves)
        self.assertEqual((self.apps.papers["carla"]["id"], self.apps.papers["carla"]["documents"], self.apps.papers["carla"]["on"]), (CARLA, 38, True))
        self.assertTrue(self.join("cloud"))
        self.assertEqual((self.apps.cloud[CARLA]["files"], self.apps.cloud[CARLA]["calendars"], self.apps.cloud["carla"]["on"]), (212, 1, False))

    def test_right_after_an_apply_the_app_gets_its_time(self):
        slept = []

        def sleep(n):                                   # (it starts again, then it is there without its sign-in, then with it)
            slept.append(n)
            self.apps.dead.clear()
            self.apps.connected = len(slept) > 2
        self.apps.dead.add("paperless")
        self.assertTrue(handover.join(self.m, "paperless", "carla", "carla", IDS["carla"], wait=60, sleep=sleep, **self.kw))
        self.assertEqual((slept, self.apps.papers["carla"]["id"]), ([10, 10, 10], CARLA))
        self.apps.connected = False
        self.assertFalse(handover.join(self.m, "cloud", "carla", "carla", IDS["carla"], wait=20, sleep=lambda n: slept.append(n), **self.kw))
        self.assertEqual(len(slept), 5)

    def test_somebody_who_logged_in_before_has_both(self):
        self.apps.connected = True
        self.apps.papers["carla2"] = {"id": CARLA, "on": True, "documents": 2}
        self.join("paperless")
        self.assertEqual((self.apps.papers["carla2"]["documents"], self.apps.papers["carla"]["on"]), (40, False))

    def test_what_is_refused(self):
        self.apps.connected = True
        for app, old, why in (("git", "carla", "asks to link carla"), ("paperless", "boss", "stays for emergencies"), ("paperless", "dora", "no user dora")):
            with self.assertRaisesRegex(KiwiError, why):
                self.join(app, old)
        self.assertEqual(self.apps.papers["boss"]["on"], True)


for _n in [n for n in dir(HandOver) if n.startswith("test_")]:
    if _n not in vars(JoinTest):
        setattr(JoinTest, _n, None)


class CommandTest(unittest.TestCase):
    """`kiwi-server accounts` handover, users and join, and the end of an apply, in a network with and one without the accounts app."""

    def network(self, *modules):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        own_network(self)
        self.path, self.dir = os.path.join(t.name, "fleet.yaml"), t.name
        with open(self.path, "w") as f:
            yaml.safe_dump({"defaults": {"admin": {"user": "core", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ made@up"]}, "domain": "home"},
                            "hosts": {"fig": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"},
                                              "node": {"modules": ["reverse-proxy", *modules], "vpn": False}}}}, f)

    def run_(self, tgt, script, data=None, timeout=None, **_kw):
        if "KIWI-EARLIER" in script:
            return ("KIWI-LIST %s\nKIWI-EARLIER %s\n" % (json.dumps([{"name": [n], "uuid": [i]} for n, i in IDS.items()]), '{"earlier": []}')).encode()
        return self.apps.run(tgt, script, data, timeout)

    def kiwi(self, *words, rc=0, then=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(remote, "run", self.run_), mock.patch.object(remote, "reach", lambda h, o=None: h.name), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(then() if then else cli.main(["accounts", self.path, *words]), rc, err.getvalue())
        self.err = err.getvalue()
        return next((json.loads(x) for x in reversed(out.getvalue().splitlines()) if x.startswith("{")), None)

    def test_without_accounts(self):
        self.apps = Apps(own=True)
        self.network("cloud", "git", "paperless")
        got = self.kiwi("handover", "carla")
        self.assertEqual([(x["key"], x["user"], x["has"]) for x in got["apps"]], [
            ("cloud@fig", "carla", "212 files, 1 calendar"), ("git@fig", "carla", "2 repositories, 1 organisation"), ("paperless@fig", "carla", "38 documents")])
        got = self.kiwi("handover", "carla", "cloud@fig", "ben")
        self.assertEqual((got["came"], self.apps.cloud["ben"]["files"], self.apps.cloud["carla"]["on"]), ("212 files, 1 calendar", 212, False))
        self.kiwi("handover", "carla", "paperless@fig", "-")
        self.assertEqual((self.apps.papers["carla"]["on"], self.apps.papers["carla"]["documents"]), (False, 38))
        self.kiwi("handover", "carla", "immich@fig", "ben", rc=1)
        self.kiwi("handover", "carla", "git@fig", "ben", "--dry-run")
        self.assertIn(("carla", "wiki"), self.apps.repos)

    def test_with_accounts_the_user_stays_on(self):
        self.apps = Apps()
        self.network("accounts", "cloud", "git", "paperless")
        self.assertEqual([p[0] for p in self.kiwi("handover", "carla")["apps"][0]["people"]], ["anna", "ben"])
        self.kiwi("handover", "carla", "git@fig", "ben")
        self.assertEqual((("ben", "wiki") in self.apps.repos, self.apps.git["carla"]["off"]), (True, False))       # (people.py ends the account there)
        self.kiwi("handover", "carla", "git@fig", "dora", rc=1)
        self.assertIn("no account called dora", self.err)

    def test_users_that_accounts_take_over_with_the_next_apply(self):
        self.apps = Apps(own=True)
        self.network("accounts", "cloud", "git", "paperless")
        self.assertEqual([u["account"] for u in self.kiwi("users", "paperless@fig")["users"]], ["anna", "ben", "carla"])
        got = self.kiwi("join", "paperless@fig", "carla=carla", "ben=-")
        self.assertEqual(got["users"], [{"user": "carla", "account": "carla", "done": False}, {"user": "ben", "account": "", "done": False}])
        self.assertEqual(people.joins(fleet_people(self.dir)), [("paperless@fig", "carla", "carla")])
        self.assertEqual({u["user"]: u["noted"] for u in self.kiwi("users", "paperless@fig")["users"]}["carla"], "carla")

        def applied():
            args = argparse.Namespace(fleet=self.path, ssh=None)
            cli.joins_now(args, *cli.load(args), {"fig"})
            return 0
        self.kiwi(then=applied)                 # (applied, but its single sign-on is not there yet: it goes on waiting)
        self.assertEqual((self.apps.papers["carla"]["id"], len(people.joins(fleet_people(self.dir)))), ("", 1))
        self.apps.connected = True
        self.apps.dead.add("paperless")
        self.kiwi(then=applied)
        self.assertIn("carla does not have the user carla yet", self.err)
        self.apps.dead.clear()
        self.kiwi(then=applied)
        self.assertEqual((self.apps.papers["carla"]["id"], self.apps.papers["ben"]["id"], people.joins(fleet_people(self.dir))), (CARLA, "", []))
        for word in ("carla", "carla=dora", "carla=anna carla"):
            self.kiwi("join", "paperless@fig", word, rc=1)
        # an apply that restarted the control node cut that command: a job does the rest, by the same words without a pair
        fleetstate.change(self.dir, lambda s: people.join(s.setdefault("people", {}), "paperless@fig", "ben", "ben"))
        self.assertEqual(self.kiwi("join", "paperless@fig")["users"], [{"user": "ben", "account": "ben", "done": True}])
        self.assertEqual(self.apps.papers["ben"]["id"], IDS["ben"])
        self.assertEqual(self.kiwi("join", "paperless@fig")["users"], [])
        self.assertEqual(people.joins(fleet_people(self.dir)), [])


class HoldTest(unittest.TestCase):
    """An app where something is handed over ends the account no earlier (people.hold); the others at once."""

    def test_only_that_app_waits(self):
        with tempfile.TemporaryDirectory() as tmp:
            n = Network(tmp, [host("fig", "cloud", "git")])
            for app in ("cloud", "git"):
                n.put("fig", app, {ANNA: "on", BEN: "on"})
            n.accounts = answer(account(ANNA, "anna"), account(BEN, "ben"))
            n.settle(NOW)
            people.hold(n.kept, "fig/cloud", BEN, "ben")
            n.accounts = answer(account(ANNA, "anna"), account(BEN, "ben", off=True))
            n.settle(NOW + 60)
            self.assertEqual((n.users("fig", "cloud")[BEN], n.users("fig", "git")[BEN]), ("on", "off"))
            n.settle(NOW + 90000)                       # (a day later they are all told again)
            self.assertEqual((n.users("fig", "cloud")[BEN], n.users("fig", "cloud")[ANNA]), ("on", "on"))
            people.hold_end(n.kept, "fig/cloud", BEN)
            n.settle(NOW + 90001)
            self.assertEqual((n.users("fig", "cloud")[BEN], n.kept["hold"]), ("off", {}))


class StepsTest(Base):
    """The hand-overs of an offboarding: first of all its jobs, and that app ends the person only after its own."""

    def setUp(self):
        super().setUp()
        self.people = [dict(person(n, "admins"), uuid=[IDS[n]]) for n in ("anna", "carla")]
        self.look = [{"key": "%s@fig" % a, "machine": "fig", "app": a, "title": t, "user": CARLA, "has": has, "own": "", "error": "",
                      "people": [["anna", "anna"], ["ben", "ben"]] if a != "immich" else []}
                     for a, t, has in (("cloud", "Files (Nextcloud)", "212 files"), ("git", "Git (Forgejo)", "3 repositories"), ("immich", "Photos (Immich)", "86 photos"))]
        self.c.handover_look = lambda name: [dict(x) for x in self.look]
        info = {"hosts": [{"name": "fig", "hostname": "fig.home", "role": "bare", "phase": "applied", "modules": ["cloud", "git", "immich"]}]}
        self.c.fleet_info = lambda fresh=False: info
        self.told = mock.Mock()
        self.c.people_soon = self.told

    def holds(self):
        return (fleet_people(self.c.fleet_dir) if fleetstate.read(self.c.fleet_dir).get("people") else {}).get("hold") or {}

    def test_the_view_the_steps_and_the_end(self):
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, [x["key"] for x in v["take"]], v["take_error"]), (200, ["cloud@fig", "git@fig", "immich@fig"], ""))
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("Who takes over?", "Files (Nextcloud)", "212 files", 'name="take:cloud@fig"', "86 photos: no transfer in Immich", ">Nobody<"):
            self.assertIn(words, page)
        code, v = self.call("annas-pixel", {"rotate": ["ssh"], "over": {"cloud@fig": "anna", "git@fig": "-"}})
        self.assertEqual(code, 200, v)
        rec = v["record"]
        self.assertEqual([(s["key"], s["to"], s["why"]) for s in rec["steps"] if s["key"].startswith("over")], [("over:cloud@fig", "anna", "To anna: 212 files")])
        self.assertEqual([(j["action"], j["hosts"], j["module"], j["at"]) for j in self.jobs.values()], [("handover", ["fig"], "cloud", "carla>anna")])
        self.assertEqual(self.holds(), {"fig/cloud": {CARLA: "carla"}})            # Nextcloud waits, Forgejo does not
        self.assertEqual(self.states()["account"], "ok")
        o = offboard.Offboarding(self.c)
        self.jobs["j1"]["state"] = "failed"
        self.c.log = lambda jid, offset=0: (":: x\nerror: core@192.168.1.30: 3 files of theirs are still there\n", 0)
        o.tick()
        s = next(s for s in o.under_way("carla")["steps"] if s["key"] == "over:cloud@fig")
        self.assertEqual((s["state"], s["error"]), ("failed", "3 files of theirs are still there"))
        self.assertEqual((self.holds(), self.jobs["j2"]["action"]), ({"fig/cloud": {CARLA: "carla"}}, "rotate"))        # (it holds up nothing else)
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("3 files of theirs are still there", "carla can still use this app until it is handed over or skipped."):
            self.assertIn(words, page)
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "retry"})[0], 200)
        self.jobs["j2"]["state"] = "failed"
        o.tick()
        self.assertEqual((self.jobs["j3"]["action"], self.jobs["j3"]["at"]), ("handover", "carla>anna"))
        self.jobs.pop("j3")                         # the control node restarted in the middle of it: once more, it goes on with what is left
        offboard.Offboarding(self.c).tick()
        self.assertEqual([j["action"] for j in self.jobs.values()], ["handover", "rotate", "handover"])
        self.assertEqual(self.holds(), {"fig/cloud": {CARLA: "carla"}})
        self.told.reset_mock()
        self.jobs[list(self.jobs)[-1]]["state"] = "ok"
        o.tick()
        self.assertEqual((self.states()["over:cloud@fig"], self.holds(), self.told.called), ("ok", {}, True))
        self.assertIn("anna has it: 212 files", self.ask("/accounts/offboard/carla")[1])

    def test_skip_ends_the_wait(self):
        self.assertEqual(self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "anna"}})[0], 200)
        self.jobs["j1"]["state"] = "failed"
        self.c.log = lambda jid, offset=0: ("", 0)
        offboard.Offboarding(self.c).tick()
        self.assertEqual(self.holds(), {"fig/cloud": {CARLA: "carla"}})
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "skip"})[0], 200)
        self.assertEqual(self.holds(), {})
        self.assertIn("not handed over", self.ask("/accounts/offboard/carla")[1])

    def test_what_is_refused(self):
        for over in ({"cloud@fig": "dora"}, {"paperless@fig": "anna"}, {"immich@fig": "anna"}, {"cloud@fig": "anna; id"}):
            code, _v = self.call("annas-pixel", {"rotate": [], "over": over})
            self.assertEqual(code, 409 if code == 409 else 400, over)
        self.assertEqual(self.call("annas-pixel", {"rotate": [], "over": ["cloud@fig"]})[0], 400)
        self.assertEqual((self.asked, self.jobs, offboard.Offboarding(self.c).under_way()), ([], {}, []))
        for at, hosts, module in (("carla", ["fig"], "cloud"), ("carla>", ["fig"], "cloud"), ("carla>a b", ["fig"], "cloud"), ("carla>anna", [], "cloud"), ("carla>anna", ["fig"], "")):
            with self.assertRaises(KiwiError):
                self.c.argv("handover", hosts, at=at, module=module)
        self.assertEqual(self.c.argv("handover", ["fig"], at="carla>anna", module="cloud")[-4:], ["handover", "carla", "cloud@fig", "anna"])

    def test_apps_that_do_not_answer_hold_up_nothing(self):
        def dead(name):
            raise KiwiError("the apps did not answer in time")
        self.c.handover_look = dead
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, v["take"], v["take_error"]), (200, [], "the apps did not answer in time"))
        self.assertIn("They could not be asked now", self.ask("/accounts/offboard/carla")[1])
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)

        # one of them is away: it is said, a choice for it is refused with that, and the others go on
        self.look[1].update(user="", has="", people=[], error="Forgejo does not run")
        self.c.handover_look = lambda name: [dict(x) for x in self.look]
        self.assertIn("No answer: look there first", self.ask("/accounts/offboard/anna")[1])
        self.asked.clear()
        with self.assertRaisesRegex(KiwiError, "does not answer now: Forgejo does not run. Nothing was begun"):
            offboard.Offboarding(self.c).begin("anna", [], over={"git@fig": "ben"})
        self.assertEqual(self.asked, [])

    def test_without_accounts_the_apps_own_user_goes(self):
        self.without_accounts()
        for x in self.look:
            x["user"] = "carla"
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, v["account"], [x["user"] for x in v["take"]]), (200, False, ["carla"] * 3))
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("User carla: 212 files", ">Not theirs<", ">Nobody<"):
            self.assertIn(words, page)
        code, v = self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "ben", "git@fig": "-"}})
        self.assertEqual(code, 200, v)
        self.assertEqual([(s["key"], s["to"], s["why"]) for s in v["record"]["steps"] if s["key"].startswith("over")],
                         [("over:cloud@fig", "ben", "To ben: 212 files"), ("over:git@fig", "-", "Disables the user carla")])
        self.assertEqual(self.jobs["j1"]["at"], "carla>ben")
        self.assertEqual(self.holds(), {})              # (no account: the job itself disables the user, after its look)
        self.jobs["j1"]["state"] = "ok"
        offboard.Offboarding(self.c).tick()
        self.assertEqual(self.jobs["j2"]["at"], "carla>-")

    def test_not_theirs_leaves_a_line_by_hand(self):
        self.without_accounts()
        for x in self.look:
            x["user"] = "carla"
        _code, v = self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "", "git@fig": "ben"}})
        self.assertEqual([s["key"] for s in v["record"]["steps"] if s["key"].startswith("over")], ["over:git@fig"])
        self.assertIn(("user:cloud@fig", "User carla: 212 files"), [(h["key"], h["why"]) for h in v["record"]["hand"]])

    def sign_on(self, connected=False, **users):
        """The accounts' commands, as the page asks them for a Paperless that people use already."""
        def run(*argv, user="admin"):
            self.asked.append(argv)
            if argv[0] == "users":
                return {"key": argv[1], "title": "Documents (Paperless)", "connected": connected, "admin": "admin", "accounts": ["anna", "carla"],
                        "users": [dict({"user": u, "name": u, "has": "38 documents", "how": "join", "account": "carla" if u == "carla" else "", "noted": ""}, **x) for u, x in users.items()]}
            return {}
        self.c.accounts = run

    def test_enable_single_sign_on_asks_first_where_people_are(self):
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.ask("/accounts/offboard/carla")[1]).group(1)
        self.sign_on()                                                  # nobody has a user there: enabled at once
        self.assertEqual(self.ask("/accounts/connect", {"name": "fig", "note": "paperless", "csrf": csrf})[0], 200)
        self.assertEqual([a[0] for a in self.asked], ["users", "connect"])
        self.sign_on(carla={}, office={})
        self.asked.clear()
        self.assertEqual(self.ask("/accounts/connect", {"name": "fig", "note": "paperless", "csrf": csrf}), (303, "/accounts/sign-on/fig/paperless"))
        self.assertEqual([a[0] for a in self.asked], ["users"])
        page = self.ask("/accounts/sign-on/fig/paperless")[1]
        for words in ("Users there now", "Which account takes over?", "38 documents", "Then apply fig.", "Paperless&#x27;s own admin", "Emergency", 'name="join:office"'):
            self.assertIn(words.replace("&#x27;", "'"), page.replace("&#x27;", "'").replace("&#39;", "'"))
        self.asked.clear()
        code, said = self.ask("/accounts/sign-on/fig/paperless", {"join:carla": "carla", "join:office": "-", "csrf": csrf})
        self.assertIn("Single sign-on for Paperless on fig is enabled", said)
        self.assertNotIn("starts with a new one", said)                 # (that was just asked)
        self.assertEqual((code, [a for a in self.asked if a[0] in ("join", "connect")]), (200, [("join", "paperless@fig", "carla=carla", "office=-"), ("connect", "fig", "paperless")]))
        self.assertEqual(self.jobs, {})
        self.asked.clear()
        for join in ({"join:carla": "dora"}, {"join:admin": "carla"}):      # (an account that is none, a user that is not offered)
            self.ask("/accounts/sign-on/fig/paperless", dict(join, csrf=csrf))
        self.assertEqual({a[0] for a in self.asked}, {"users"})

    def test_afterwards_a_job_hands_over(self):
        self.sign_on(connected=True, carla={}, office={})
        place = ui.sign_on_place(dict(self.c.accounts("users", "paperless@fig"), host="fig", app="paperless", admins=["anna"]))
        self.assertEqual((place["title"], place["parts"][0]["buttons"][0]["label"]), ("Own users", "Hand over"))
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.ask("/accounts/sign-on/fig/paperless")[1]).group(1)
        code, to = self.ask("/accounts/sign-on/fig/paperless", {"join:carla": "carla", "join:office": "-", "csrf": csrf})
        self.assertEqual((code, to, self.jobs["j1"]["action"], self.jobs["j1"]["at"], self.jobs["j1"]["module"]), (303, "/jobs/j1", "handover", "carla=carla", "paperless"))
        self.assertNotIn("join", [a[0] for a in self.asked])
        self.assertEqual(self.c.argv("handover", ["fig"], module="paperless", at="carla=carla,office=anna")[-4:], ["join", "paperless@fig", "carla=carla", "office=anna"])
        with self.assertRaises(KiwiError):
            self.c.argv("handover", ["fig"], module="paperless", at="carla=carla,--yes")

    def test_the_words_are_short(self):
        for rows in (self.look, [dict(x, user="a-rather-long-name-of-a-user-in-an-app", own="carla", has="123456 files, 12 calendars, 3 address books") for x in self.look]):
            self.look = rows
            for p in flat(ui.offboard_place(offboard.Offboarding(self.c).view("carla"))):
                self.assertLessEqual(len(p.get("info") or ""), ui.TEXT_LIMITS["info"], p)
                for r in p["rows"]:
                    for k in ("title", "sub", "info"):
                        self.assertLessEqual(len(r.get(k) or ""), ui.TEXT_LIMITS[k], r)
        lines = "\n".join(cli.offboard_lines(offboard.Offboarding(self.c).view("carla")))
        self.assertIn("over:cloud@fig", lines)
        self.assertIn("--over cloud@fig=anna", lines)


for _n in [n for n in dir(Base) if n.startswith("test_")]:         # (the offboarding's own run in test_offboard)
    setattr(StepsTest, _n, None)
del Base


if __name__ == "__main__":
    unittest.main()
