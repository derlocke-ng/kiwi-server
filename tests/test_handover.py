"""Who takes over (backlog 742): what somebody who leaves owns in Nextcloud, Forgejo and Paperless goes to somebody else there, after their
access there has ended (lib/kiwiserver/handover.py), as steps of an offboarding (offboard.py)."""
import argparse
import atexit
import collections
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.request
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_offboard import OffboardTest as Base, flat, person  # noqa: E402
from test_people import ANNA, BEN, CARLA, fleet_people  # noqa: E402
from kiwi_test import own_network  # noqa: E402
from kiwiserver import cli, controlsync, fleetstate, handover, offboard, people, remote, ui  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

IDS = {"anna": ANNA, "ben": BEN, "carla": CARLA}


# The scripts run as they are, in a shell; podman, systemctl and systemd-run are these, and podman asks the stand-in below (over a socket)
PODMAN = '''#!%s -S
import json, os, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(os.environ["APPS_SOCKET"])
s.sendall(json.dumps([os.environ["APPS_ID"], sys.argv[1:], sys.stdin.read() if "-i" in sys.argv else ""]).encode()); s.shutdown(socket.SHUT_WR)
code, out, err = json.loads(b"".join(iter(lambda: s.recv(65536), b"")))
sys.stdout.write(out); sys.stderr.write(err); sys.exit(code)
'''
UNIT = '''#!/bin/bash
while :; do case $1 in --unit) u=$APPS_UNITS/$2; shift 2 ;; -*) shift ;; *) break ;; esac; done
: > "$u"; "$@"; rc=$?; rm -f "$u"; exit $rc
'''
CTL = '''#!/bin/bash
[ "$1" != is-active ] || [ -e "$APPS_UNITS/$3" ]
'''


class Asked(socketserver.StreamRequestHandler):
    def handle(self):
        which, argv, said = json.loads(self.rfile.read())
        try:
            got = [0, Apps.all[which].podman(argv, said), ""]
        except KiwiError as e:
            got = [1, "", "%s\n" % e]
        self.wfile.write(json.dumps(got).encode())


class Apps:
    """The three apps of a machine as far as handover.py talks to them. Everything in them has a number, by which its place is looked up."""
    all, home = {}, None

    @classmethod
    def begin(cls):
        cls.home = tempfile.mkdtemp()
        atexit.register(shutil.rmtree, cls.home, True)
        for name, text in (("podman", PODMAN % sys.executable), ("systemd-run", UNIT), ("systemctl", CTL)):
            with open(os.path.join(cls.home, name), "w") as fh:
                fh.write(text)
            os.chmod(fh.name, 0o755)
        server = type("Server", (socketserver.ThreadingUnixStreamServer,), {"daemon_threads": True})(os.path.join(cls.home, "s"), Asked)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def __init__(self, own=False):
        if not Apps.home:
            Apps.begin()
        self.dir = tempfile.mkdtemp(dir=Apps.home)
        Apps.all[self.dir] = self
        ident = lambda n: "" if own else IDS[n]                                     # noqa: E731 (own: the apps' own users, no accounts)
        self.cloud = {(n if own else IDS[n]): {"id": ident(n), "name": n, "on": True, "files": set(), "calendars": set(), "books": {}} for n in IDS}
        self.uid = {u["name"]: k for k, u in self.cloud.items()}
        self.cloud[self.uid["carla"]].update(files=set(range(1000, 1212)), calendars={5})
        self.books = []                                                             # [(uid, uri)]: a book's number is its place here
        self.papers = {n: {"id": ident(n), "on": True} for n in IDS}
        self.docs = {i: "carla" for i in range(1, 39)}
        self.git = {n: {"id": ident(n), "off": False} for n in IDS}
        self.git["boss"] = {"id": "", "off": False}
        self.repos = {1: ("carla", "wiki"), 2: ("carla", "tools"), 3: ("ben", "tools")}
        self.orgs = {"office": ["carla"], "club": ["anna", "carla"]}
        self.tokens = {"carla": [7]}
        self.connected = not own
        self.dead, self.sent, self.did, self.stuck, self.cards, self.refuses = set(), [], [], 0, 10 ** 6, {}
        self.slow = lambda app: None

    def on(self, app):
        return {"cloud": self.cloud, "paperless": self.papers}[app][self.uid["carla"] if app == "cloud" else "carla"]["on"] if app != "git" else not self.git["carla"]["off"]

    def has(self, name):
        u = self.cloud[self.uid[name]]
        return len(u["files"]), len(u["calendars"]), sorted(u["books"])

    def docs_of(self, name):
        return sum(who == name for who in self.docs.values())

    def run(self, tgt, script, data=None, timeout=None):
        self.sent.append(script)
        people_ = re.search(r"kiwi-people (\w+)$", script)
        if people_:                 # (the app's own script that ends an account's access there, test_people has it)
            if people_.group(1) in self.dead:
                return b"KIWI-APP %s\nKIWI-RC 1\nKIWI-ERR It does not run\n" % people_.group(1).encode()
            for pid in [x.split()[1] for x in data.decode().splitlines() if x.startswith("end ")]:
                self.off(people_.group(1), pid)
            return b"KIWI-APP %s\nKIWI-RC 0\n" % people_.group(1).encode()
        os.makedirs(os.path.join(self.dir, "units"), exist_ok=True)
        r = subprocess.run(["bash", "-c", script], input=data or b"", capture_output=True, timeout=60, env={
            "PATH": Apps.home + ":" + os.environ["PATH"], "KIWI_HAND_OVER": os.path.join(self.dir, "over"), "APPS_ID": self.dir,
            "APPS_SOCKET": os.path.join(Apps.home, "s"), "APPS_UNITS": os.path.join(self.dir, "units")})
        if r.returncode:
            raise KiwiError((r.stderr.decode().strip().splitlines() or ["exit %d" % r.returncode])[-1])
        return r.stdout

    def off(self, app, pid):
        for n, u in (self.cloud if app == "cloud" else self.papers if app == "paperless" else self.git).items():
            if u["id"] == pid:
                u.update({"off": True} if app == "git" else {"on": False})
                self.did.append("off " + app)

    def podman(self, argv, said):
        app = {"nextcloud-aio-nextcloud": "cloud", "kn-paperless": "paperless", "kn-git": "git", "kn-immich-db": "immich"}
        app = next(app[a] for a in argv if a in app)
        if argv[0] == "container":
            return "false" if app in self.dead else "true"
        if "files:transfer-ownership" in argv:
            old, new = argv[-2:]
            self.did.append("give cloud" + " while on" * self.cloud[old]["on"])
            self.slow(app)
            stay = set(sorted(self.cloud[old]["files"])[:self.stuck])
            self.cloud[new]["files"] |= self.cloud[old]["files"] - stay
            self.cloud[old]["files"] = stay
            return ""
        op, a, b = (next((x[8:] for x in argv if x.startswith("KIWI_IN=")), "").split("\n") + ["", "", ""])[:3]
        got = getattr(self, "at_" + app)(op, a, b, said)
        return got if isinstance(got, str) else "KIWI %s\n" % json.dumps(got) if isinstance(got, dict) else "".join(x + "\n" for x in list(got) + ["end"])

    def book(self, uid, uri):
        if (uid, uri) not in self.books:
            self.books.append((uid, uri))
        return self.books.index((uid, uri))

    def whole(self, uid, uri, to=None):
        """Has somebody, or `to`, every card of this book, as it is or newer?"""
        cards = self.cloud[uid]["books"][uri]
        return any(all(c in copy and (copy[c][0] == x[0] or copy[c][1] >= x[1]) for c, x in cards.items())
                   for copy in [u["books"].get("kiwi-%s-%s" % (uid, uri)) for k, u in self.cloud.items() if to in (None, k)] if copy is not None)

    def at_cloud(self, op, a, b, said):
        old, new = self.cloud.get(a), self.cloud.get(b)

        def there():
            return [] if old is None else ["f %d" % i for i in sorted(old["files"])] + ["c %d" % i for i in sorted(old["calendars"])] + [
                "b %d" % self.book(a, uri) for uri, cards in old["books"].items() if cards and not self.whole(a, uri)]
        if op == "look":
            return {"users": [{"user": k, "id": u["id"], "name": u["name"], "on": u["on"]} for k, u in self.cloud.items()], "connected": self.connected,
                    "has": {k: {"files": len(u["files"]), "calendars": len(u["calendars"]), "books": sum(not self.whole(k, uri) for uri, c in u["books"].items() if c)}
                            for k, u in self.cloud.items() if k in a.split() or b == "own" and not u["id"]}}
        if op == "make":
            self.cloud.setdefault(a, {"id": a, "name": b, "on": True, "files": set(), "calendars": set(), "books": {}})
            return {"user": a}
        if op == "off":
            old["on"] = False
            self.did.append("off cloud")
            return {"on": False}
        if op == "list":
            return there()
        if op == "judge":
            left, out = there(), []
            for x in said.splitlines():
                kind, i = x[0], int(x[2:])
                here = i in new["files"] if kind == "f" else i in new["calendars"] if kind == "c" else self.whole(*self.books[i], b)
                out += [] if x in left else ["%s %s" % ("came" if here else "gone", x)]
            return ["left " + x for x in left] + out
        new["calendars"] |= old["calendars"]
        old["calendars"] = set()
        for uri, cards in [x for x in old["books"].items() if not self.whole(a, x[0])]:
            copy = new["books"].setdefault("kiwi-%s-%s" % (a, uri), {})
            for c, x in cards.items():
                if c not in copy or copy[c][0] != x[0] and copy[c][1] < x[1]:
                    self.cards -= 1
                    if self.cards < 0:
                        self.cards = 10 ** 6
                        raise KiwiError("cut off")
                    copy[c] = x
        return {}

    def at_paperless(self, op, a, b, said):
        if op == "look":
            return {"admin": "boss", "users": [{"user": k, "id": u["id"], "name": k.title(), "on": u["on"]} for k, u in self.papers.items()], "connected": self.connected,
                    "has": {k: {"documents": self.docs_of(k)} for k, u in self.papers.items() if k in a.split() or u["id"] in a.split() or b == "own" and not u["id"]}}
        if op == "tie":
            self.papers[a]["id"] = b
            return {"user": a}
        if op == "off":
            self.papers[a]["on"] = False
            self.did.append("off paperless")
            return {"on": False}
        mine = [i for i, who in self.docs.items() if who == a]
        if op == "list":
            return ["d %d" % i for i in mine]
        if op == "judge":
            return ["%s d %d" % ("left" if i in mine else "came" if self.docs.get(i) == b else "gone", i) for i in sorted({int(x[2:]) for x in said.splitlines()} | set(mine))]
        self.did.append("give paperless" + " while on" * self.papers[a]["on"])
        self.docs.update({i: b for i in mine})
        return {}

    def at_git(self, _op, _a, _b, said):
        out = ["KIWI-ADMIN boss"]
        for line in said.splitlines():
            method, path, body = (line.split(" ", 2) + [""])[:3]
            out.append("KIWI %d %s" % self.api(method, path, json.loads(body or "{}")))
        return "\n".join(out) + "\n"

    def user(self, n):
        return {"login": n, "login_name": self.git[n]["id"], "source_id": 1 if self.git[n]["id"] else 0, "full_name": n.title(), "prohibit_login": self.git[n]["off"]}

    def api(self, method, path, body):
        path, _q, query = path.partition("?")
        page = int((re.search(r"page=(\d+)", query) or [0, 1])[1])
        some = lambda all_: (200, json.dumps(all_[page * 50 - 50:page * 50]))        # noqa: E731 (a list, a page of 50 at a time)
        p, repo = path.split("/"), lambda i: {"id": i, "name": self.repos[i][1], "owner": {"login": self.repos[i][0]}}
        if path == "admin/users":
            return some([self.user(n) for n in self.git])
        if p[0] == "admin":
            self.git[p[2]]["off"] = body["prohibit_login"]
            self.did.append("off git")
            return 200, "{}"
        if p[0] == "users" and len(p) == 2:
            return 200, json.dumps(self.user(p[1]))
        if p[0] == "users" and p[2] == "repos":
            return some([repo(i) for i, x in sorted(self.repos.items()) if x[0] == p[1]])
        if p[0] == "users" and p[2] == "orgs":
            return some([{"name": o} for o, who in self.orgs.items() if p[1] in who])
        if p[0] == "users" and p[2] == "tokens":
            if method == "DELETE":
                self.tokens[p[1]].remove(int(p[3]))
                return 204, ""
            return some([{"id": i} for i in self.tokens.get(p[1], [])])
        orgs = list(self.orgs)
        if p[0] == "orgs":
            return some([{"name": "Owners", "id": orgs.index(p[1]) + 1}])
        if p[0] == "teams" and method == "PUT":
            self.orgs[orgs[int(p[1]) - 1]].append(p[3])
            return 204, ""
        if p[0] == "teams":
            return some([{"login": n} for n in self.orgs[orgs[int(p[1]) - 1]]])
        if p[0] == "repositories":
            return (200, json.dumps(repo(int(p[1])))) if int(p[1]) in self.repos else (404, "{}")
        i = next((i for i, x in self.repos.items() if x == (p[1], p[2])), None)
        if i is None:
            return 404, "{}"
        if (method, p[2]) in self.refuses:
            return self.refuses[method, p[2]]
        to = (p[1], body.get("name")) if method == "PATCH" else (body.get("new_owner"), p[2])
        if method != "GET" and to in self.repos.values():
            return 422, '{"message": "it exists"}'
        if method == "POST":
            self.did.append("give git" + " while on" * (not self.git[p[1]]["off"]))
        if method != "GET":
            self.repos[i] = to
        return (200, json.dumps(repo(i))) if method != "POST" else (202, "{}")


def machine():
    h = types.SimpleNamespace(name="fig", modules=["cloud", "git", "paperless"], module_settings={}, role_settings={}, hostname="fig.home")
    return {"name": "fig", "host": h, "runtime": "podman", "prefix": "kn", "id_host": "id.fig.home"}


class HandOver(unittest.TestCase):
    def setUp(self):
        self.apps, self.m = Apps(), machine()
        self.apps.cloud[self.apps.uid["carla"]]["books"] = {"contacts": {"alice.vcf": ("Alice", 1), "bert.vcf": ("Bert", 1)}}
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
            "cloud": ("cloud@fig", "212 files, 1 calendar, 1 address book", ""), "git": ("git@fig", "2 repositories, 1 organisation", ""),
            "paperless": ("paperless@fig", "38 documents", "")})
        self.assertEqual([p[0] for p in got["cloud"]["people"]], ["anna", "ben"])       # (accounts that have a user there)
        self.apps.git["ben"]["off"], self.apps.papers["anna"]["on"] = True, False
        got = self.look()
        self.assertEqual(([p[0] for p in got["git"]["people"]], [p[0] for p in got["paperless"]["people"]]), (["anna"], ["ben"]))
        self.apps.dead.add("git")
        self.assertEqual((self.look()["git"]["error"], self.look()["cloud"]["has"]), ("Forgejo does not run", "212 files, 1 calendar, 1 address book"))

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

    def test_a_person_without_an_account_owns_no_user_of_a_living_one(self):
        """`names` only (a network with accounts, a person who stands at a controller): a colleague's user who is called like them is the colleague's."""
        names = {BEN: "ben", ANNA: "anna"}
        self.apps.papers["carla"]["id"] = BEN           # (Ben was called Carla once: his Paperless user still is)
        self.apps.git["carla"]["id"] = CARLA            # (an account that is gone)
        got = self.look(ids=(), names=names)
        self.assertEqual({k: x["user"] for k, x in got.items()}, {"git": "carla"})
        with self.assertRaisesRegex(KiwiError, "Paperless has no such user any more"):
            handover.hand_over(self.m, "paperless", "carla", "anna", (), [ANNA], off=True, names=names, **self.kw)
        self.assertEqual((self.apps.papers["carla"]["on"], self.apps.docs_of("carla")), (True, 38))

    def test_everything_goes_over(self):
        self.assertEqual(self.give("cloud"), "212 files, 1 calendar, 1 address book")
        self.assertEqual((self.apps.has("ben"), self.apps.has("carla")[:2]), ((212, 1, ["kiwi-%s-contacts" % CARLA]), (0, 0)))
        self.assertEqual(self.apps.cloud[BEN]["books"]["kiwi-%s-contacts" % CARLA], {"alice.vcf": ("Alice", 1), "bert.vcf": ("Bert", 1)})
        self.assertEqual(self.give("paperless"), "38 documents")
        self.assertEqual(self.give("git"), "2 repositories, 1 organisation")
        self.assertEqual(self.apps.repos, {1: ("ben", "wiki"), 2: ("ben", "tools-carla"), 3: ("ben", "tools")})      # (he had one of that name)
        self.assertEqual(self.apps.orgs, {"office": ["carla", "ben"], "club": ["anna", "carla"]})           # (club has another owner)
        # once more, as after a cut right at its end: what it says is what arrived, and nothing is doubled
        self.assertEqual([self.give(a) for a in handover.GIVES], ["212 files, 1 calendar, 1 address book", "2 repositories, 1 organisation", "38 documents"])
        self.assertEqual((self.apps.did, len(self.apps.repos), self.apps.has("ben")[0]), (["give cloud while on", "give paperless while on", "give git while on", "give git while on"], 3, 212))

    def test_without_accounts_their_user_is_off_before_anything_moves(self):
        self.apps = Apps(own=True)
        for app in handover.GIVES:
            handover.hand_over(self.m, app, "carla", "ben", off=True, **self.kw)
        self.assertEqual(self.apps.did, ["off cloud", "give cloud", "off git", "give git", "give git", "off paperless", "give paperless"])
        self.assertEqual((self.apps.on("cloud"), self.apps.on("paperless"), self.apps.on("git"), self.apps.tokens["carla"]), (False, False, False, []))
        self.assertEqual((self.apps.has("ben")[0], self.apps.docs_of("ben")), (212, 38))
        self.apps = Apps(own=True)                          # nobody takes over: the user is off, what is theirs stays
        handover.hand_over(self.m, "cloud", "carla", "", off=True, **self.kw)
        self.assertEqual((self.apps.on("cloud"), self.apps.has("carla")[0]), (False, 212))

    def test_what_is_left_behind_is_no_success(self):
        self.apps.stuck = 3
        with self.assertRaisesRegex(KiwiError, "still there: 3 files"):
            self.give("cloud")
        self.apps.stuck = 0
        self.assertEqual(self.give("cloud"), "212 files, 1 calendar, 1 address book")       # (all of it, not only the last three)

    def test_a_cut_anywhere_is_made_up_for(self):
        """After every step of it (Forgejo's many: every fourth) the connection is cut once; the next try ends with everything there, and says all of it."""
        for app, all_ in (("cloud", "212 files, 1 calendar, 1 address book"), ("git", "2 repositories, 1 organisation"), ("paperless", "38 documents")):
            at, done = 0, False
            while not done:
                self.setUp()
                at, n, run = at + (4 if app == "git" else 1), [0], self.kw["run"]

                def cut(*a, **k):
                    out = run(*a, **k)
                    n[0] += 1
                    if n[0] == at:
                        raise KiwiError("the connection was cut")
                    return out
                try:
                    self.kw["run"] = cut
                    done = self.give(app) == all_ and n[0] < at
                except KiwiError:
                    pass
                self.kw["run"] = run
                self.assertEqual(self.give(app), all_, (app, at))
            self.assertGreater(at, 5)
            self.assertEqual((self.apps.has("ben")[0] or self.apps.docs_of("ben") or len([x for x in self.apps.repos.values() if x[0] == "ben"])), {"cloud": 212, "git": 3, "paperless": 38}[app])

    def test_two_people_one_after_the_other(self):
        self.assertEqual(self.give("cloud", "anna"), "212 files, 1 calendar, 1 address book")
        with self.assertRaisesRegex(KiwiError, "nothing is left there: anna got it"):       # (her address book stays where it was: Anna's copy counts)
            self.give("cloud", "ben")
        # Carla goes on for a while; then her things go to Ben: what is there now
        self.apps.cloud[CARLA]["files"] = {7, 8}
        self.assertEqual(self.give("cloud", "ben"), "2 files")
        self.assertEqual((self.apps.has("anna")[0], self.apps.has("ben")), (212, (2, 0, [])))
        self.apps.cloud[CARLA]["books"]["contacts"]["dora.vcf"] = ("Dora", 9)
        self.assertEqual((self.give("cloud", "ben"), self.apps.has("ben")), ("1 address book", (2, 0, ["kiwi-%s-contacts" % CARLA])))
        self.assertEqual(self.give("paperless", "anna"), "38 documents")
        with self.assertRaisesRegex(KiwiError, "nothing is left there: anna got it"):
            self.give("paperless", "ben")
        self.assertEqual(self.give("paperless", "anna"), "38 documents")          # (to her once more: she has it, and it says so again)
        self.assertEqual((self.apps.docs_of("anna"), self.apps.docs_of("ben")), (38, 0))

    def test_what_went_on_since_is_not_said_again(self):
        """In the lab, 30 Dec: Finn's documents had gone to Eva, and from her to Ben; asked for Eva once more, it was "4 documents" again."""
        for app, all_ in (("cloud", "212 files, 1 calendar, 1 address book"), ("git", "2 repositories, 1 organisation"), ("paperless", "38 documents")):
            with self.subTest(app=app):
                self.setUp()
                self.assertEqual((self.give(app, "anna"), self.give(app, "anna")), (all_, all_))
                uid = self.apps.uid                 # one of it went on, or was deleted by her
                if app == "cloud":
                    self.apps.cloud[uid["anna"]]["files"].pop()
                elif app == "git":
                    self.apps.repos[1] = ("ben", "wiki")
                else:
                    self.apps.docs[next(i for i, who in self.apps.docs.items() if who == "anna")] = "ben"
                with self.assertRaisesRegex(KiwiError, r"^nothing is left there: anna got it on \d\d \w+ \d\d:\d\d, and some of it is elsewhere now$"):
                    self.give(app, "anna")
                with self.assertRaisesRegex(KiwiError, "^nothing is left there: anna got it$"):
                    self.give(app, "ben")

    def test_who_got_it_last_is_named(self):
        at = iter((1e9, 1.1e9, 1.2e9))
        with mock.patch.object(handover, "time", mock.Mock(time=lambda: next(at))):
            self.give("paperless", "ben")
            self.apps.docs[39] = "carla"
            self.assertEqual(self.give("paperless", "anna"), "1 document")
            self.apps.docs[39] = "ben"
            with self.assertRaisesRegex(KiwiError, "there: anna got it on 09 Nov .*, and some of it is elsewhere now$"):
                self.give("paperless", "anna")
            self.apps.docs[1] = "anna"
            with self.assertRaisesRegex(KiwiError, "there: anna got it$"):
                self.give("paperless", "ben")

    def test_two_at_the_same_time(self):
        """Carla to Anna while Carla to Ben begins: Ben's waits, reads anew and says that Anna has it."""
        self.apps.cloud[CARLA]["books"] = {}
        begun, go, got = threading.Event(), threading.Event(), {}

        def slow(_app):
            begun.set()
            go.wait(20)
        self.apps.slow = slow

        def run(to):
            try:
                got[to] = self.give("cloud", to)
            except KiwiError as e:
                got[to] = str(e)
        a = threading.Thread(target=run, args=("anna",))
        a.start()
        begun.wait(20)
        b = threading.Thread(target=run, args=("ben",))
        b.start()
        b.join(3)
        self.assertEqual((b.is_alive(), self.apps.has("ben")[0]), (True, 0))
        go.set()
        a.join(30)
        b.join(30)
        self.assertEqual(got, {"anna": "212 files, 1 calendar", "ben": "nothing is left there: anna got it"})
        self.assertEqual((self.apps.has("anna")[:2], self.apps.has("ben")[:2], self.apps.did), ((212, 1), (0, 0), ["give cloud while on"]))

    def test_the_turn_of_one_that_was_cut_off_ends(self):
        over = os.path.join(self.apps.dir, "over")
        os.makedirs(over)
        now = os.path.join(over, "paperless.now")
        with open(now, "w") as fh:
            fh.write("somebody-else\n")
        os.utime(now, (time.time() - 600,) * 2)
        self.assertEqual(self.give("paperless"), "38 documents")
        self.assertFalse(os.path.exists(now))

    def test_an_address_book_is_compared_card_by_card(self):
        """Cut after Alice, then Ben writes a card of his own into the copy: two and two, but Bert is not there."""
        self.apps.cards = 1
        with self.assertRaisesRegex(KiwiError, "cut off"):
            self.give("cloud")
        copy = self.apps.cloud[BEN]["books"]["kiwi-%s-contacts" % CARLA]
        copy["chris.vcf"] = ("Chris", 5)
        self.assertEqual((sorted(copy), self.look()["cloud"]["has"]), (["alice.vcf", "chris.vcf"], "1 address book"))
        self.assertEqual(self.give("cloud"), "212 files, 1 calendar, 1 address book")
        self.assertEqual(sorted(copy), ["alice.vcf", "bert.vcf", "chris.vcf"])
        copy["alice.vcf"] = ("Alice, changed by Ben", 9)                # (a later one stays)
        self.apps.cloud[CARLA]["books"]["contacts"]["bert.vcf"] = ("Bert, changed by Carla", 8)
        self.assertEqual(self.give("cloud"), "1 address book")
        self.assertEqual((copy["alice.vcf"][0], copy["bert.vcf"][0]), ("Alice, changed by Ben", "Bert, changed by Carla"))

    def test_whole_as_nextclouds_database_sees_it(self):
        """The query itself, which the stand-in only plays: SQLite takes it as Nextcloud's own databases do."""
        said = re.search(r"\$whole = fn\(\$id, \$new\) => \(int\)\$one\((.*?), \[\(int\)\$id", handover.CLOUD_PHP, re.S).group(1)
        sql = "".join(re.findall(r'"([^"]*)"', said)).replace("*PREFIX*", "oc_")
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE oc_cards (addressbookid, uri, etag, lastmodified)")
        whole = lambda: db.execute(sql, (1, 2)).fetchone()[0] == 0                                  # noqa: E731
        db.executemany("INSERT INTO oc_cards VALUES (?, ?, ?, ?)", [(1, "alice", "a", 1), (1, "bert", "b", 1), (2, "alice", "a", 5), (2, "chris", "c", 5)])
        self.assertFalse(whole())
        db.execute("INSERT INTO oc_cards VALUES (2, 'bert', 'b', 5)")
        self.assertTrue(whole())
        db.execute("UPDATE oc_cards SET etag = 'b2', lastmodified = 9 WHERE addressbookid = 1 AND uri = 'bert'")
        self.assertFalse(whole())

    def test_a_user_who_is_gone_is_an_error_unless_it_arrived(self):
        for app, gone in (("cloud", lambda: self.apps.cloud.pop(CARLA)), ("paperless", lambda: self.apps.papers.pop("carla")), ("git", lambda: self.apps.git.pop("carla"))):
            self.setUp()
            gone()
            with self.assertRaisesRegex(KiwiError, "%s has no such user any more, and nothing went to ben" % handover.APPS[app]):
                self.give(app)
            self.setUp()
            came = self.give(app)
            gone()
            self.assertEqual(self.give(app), came)

    def test_a_refused_transfer_renames_nothing(self):
        self.apps.refuses["POST", "wiki"] = (422, '{"message": "ben has reached his limit"}')
        with self.assertRaisesRegex(KiwiError, "wiki did not move: ben has reached his limit"):
            self.give("git")
        self.assertEqual(self.apps.repos[1], ("carla", "wiki"))
        # one of that name is there, and the rename does not take: said, and no transfer under a name it does not have
        self.setUp()
        self.apps.refuses["PATCH", "tools"] = (422, '{"message": "no"}')
        with self.assertRaisesRegex(KiwiError, "ben has a repository tools already, and this one took no other name: no"):
            self.give("git")
        self.assertEqual((self.apps.repos[2], self.apps.repos[3]), (("carla", "tools"), ("ben", "tools")))
        # renamed, and then refused: it has its own name again, and the next try begins with that
        self.setUp()
        self.apps.refuses["POST", "tools-carla"] = (403, '{"message": "not now"}')
        with self.assertRaisesRegex(KiwiError, "tools did not move: not now"):
            self.give("git")
        self.assertEqual(self.apps.repos[2], ("carla", "tools"))
        self.apps.refuses.clear()
        self.assertEqual((self.give("git"), self.apps.repos[2]), ("2 repositories, 1 organisation", ("ben", "tools-carla")))

    def test_what_somebody_deleted_meanwhile_is_said_once(self):
        run = self.kw["run"]

        def deleted(tgt, script, *a, **k):
            if "KIWI_IN='judge" in script:
                self.apps.docs.pop(3, None)
            return run(tgt, script, *a, **k)
        self.kw["run"] = deleted
        with self.assertRaisesRegex(KiwiError, "not there any more: 1 document. Look for them in Paperless"):
            self.give("paperless")
        self.assertEqual(self.give("paperless"), "37 documents")

    def test_the_machine_is_looked_for_once(self):
        """In the lab, 30 Dec: 30 repositories took a quarter of an hour, since every question looked for the machine first and its firewall
        takes 20 new connections a minute from one address."""
        self.apps.repos = {i: ("carla", "r%d" % i) for i in range(1, 41)}
        looked, run = [], self.kw["run"]
        self.kw["reach"] = lambda h, s: looked.append(h.name) or h
        self.assertEqual(self.give("git"), "40 repositories, 1 organisation")
        self.assertEqual(looked, ["fig"])
        # one that went away is looked for again
        a = handover.Asker(self.m, lambda *x, **k: (_ for _ in ()).throw(KiwiError("cut off")), self.kw["reach"])
        for _ in range(2):
            self.assertRaises(KiwiError, a.said, "true")
        self.assertEqual((looked, run is self.kw["run"]), (["fig"] * 3, True))

    def test_long_lists_are_read_to_their_end(self):
        self.apps.repos = {i: ("carla", "r%d" % i) for i in range(1, 603)}
        self.assertEqual(self.look()["git"]["has"], "602 repositories, 1 organisation")
        self.apps.git.update({"u%d" % i: {"id": "", "off": False} for i in range(120)})
        with mock.patch.object(handover, "MOST", 100):
            row = self.look(ids=())["git"]
            self.assertEqual((len(row["people"]), row["more"]), (100, 22))  # The shared admin is not a recipient.
            got = handover.users(self.m, "git", {}, run=self.kw["run"], reach=self.kw["reach"])
            self.assertEqual((len(got["users"]), got["more"]), (100, 20))
        for script in (handover.CLOUD_PHP, handover.PAPERLESS_PY):      # (no app cuts its own list short)
            self.assertNotRegex(script, r"5000|200\b")

    def test_who_has_no_user_there_takes_nothing(self):
        del self.apps.papers["ben"]
        with self.assertRaisesRegex(KiwiError, "ben has no user in Paperless"):
            self.give("paperless")
        self.apps.git["ben"]["off"] = True
        with self.assertRaisesRegex(KiwiError, "ben has no user in Forgejo"):
            self.give("git")
        with self.assertRaisesRegex(KiwiError, "cannot take over from themselves"):
            self.give("cloud", "carla")
        self.assertEqual((self.apps.docs_of("carla"), self.apps.repos[1]), (38, ("carla", "wiki")))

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
        self.apps.papers["boss"] = {"id": "", "on": True}
        self.apps.docs.update({i: "boss" for i in range(101, 106)})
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
        self.assertEqual((self.apps.has("carla")[0], self.apps.papers["carla"]["id"]), (212, ""))

    def test_the_account_has_the_old_things_after_it(self):
        self.apps.connected = True
        self.assertTrue(self.join("paperless"))         # (the same user: nothing moves)
        self.assertEqual((self.apps.papers["carla"]["id"], self.apps.docs_of("carla"), self.apps.papers["carla"]["on"]), (CARLA, 38, True))
        self.assertTrue(self.join("paperless"))         # (cut off after that, before its note was gone: it is done, not "no user carla")
        for _once_more in range(2):
            self.assertTrue(self.join("cloud"))
            self.assertEqual((len(self.apps.cloud[CARLA]["files"]), self.apps.cloud[CARLA]["calendars"], self.apps.cloud["carla"]["on"]), (212, {5}, False))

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
        self.apps.papers["carla2"] = {"id": CARLA, "on": True}
        self.apps.docs.update({201: "carla2", 202: "carla2"})
        self.join("paperless")
        self.assertEqual((self.apps.docs_of("carla2"), self.apps.papers["carla"]["on"]), (40, False))

    def test_join_refuses_a_recipient_who_cannot_log_in(self):
        self.apps.connected = True
        self.apps.cloud["anna"].update(id=ANNA, on=False)
        self.apps.papers["anna"].update(id=ANNA, on=False)
        for app in ("cloud", "paperless"):
            with self.subTest(app=app):
                with self.assertRaisesRegex(KiwiError, "cannot log in to " + handover.APPS[app]):
                    self.join(app, to="anna")
                self.assertTrue(self.apps.on(app))
                self.assertEqual(self.apps.did, [])

    def test_paperless_cannot_link_a_disabled_user(self):
        self.apps.connected = True
        self.apps.papers["carla"]["on"] = False
        for pid in ("", CARLA):
            with self.subTest(linked=bool(pid)):
                self.apps.papers["carla"]["id"] = pid
                with self.assertRaisesRegex(KiwiError, "cannot log in to Paperless"):
                    self.join("paperless")
                self.assertEqual(self.apps.papers["carla"]["id"], pid)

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
        self.earlier = []
        self.path, self.dir = os.path.join(t.name, "fleet.yaml"), t.name
        with open(self.path, "w") as f:
            yaml.safe_dump({"defaults": {"admin": {"user": "core", "ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ made@up"]}, "domain": "home"},
                            "hosts": {"fig": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"},
                                              "node": {"modules": ["reverse-proxy", *modules], "vpn": False}}}}, f)

    names, away = IDS, ()                   # who has an account: {name: id}, and whose is disabled

    def run_(self, tgt, script, data=None, timeout=None, **_kw):
        if "KIWI-EARLIER" in script:
            return ("KIWI-LIST %s\nKIWI-EARLIER %s\n" % (json.dumps([dict({"name": [n], "uuid": [i]}, **({"account_expire": ["1970-01-01T00:00:00+00:00"]} if n in self.away else {}))
                                                                     for n, i in self.names.items()]), json.dumps({"earlier": [{"id": i, "until": "2026-12-30"} for i in self.earlier]}))).encode()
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
        self.assertEqual((got["came"], self.apps.did), ("212 files, 1 calendar", ["off cloud", "give cloud"]))
        self.kiwi("handover", "carla", "paperless@fig", "-")
        self.assertEqual((self.apps.papers["carla"]["on"], self.apps.docs_of("carla")), (False, 38))
        self.kiwi("handover", "carla", "immich@fig", "ben", rc=1)
        self.kiwi("handover", "carla", "git@fig", "ben", "--dry-run")
        self.assertIn(("carla", "wiki"), self.apps.repos.values())

    def test_forgejo_join_after_first_login(self):
        self.apps = Apps(own=True)
        self.network("accounts", "git")
        self.kiwi("join", "git@fig", "carla=carla", rc=1)
        self.assertIn("asks to link carla", self.err)
        self.assertEqual(self.apps.did, [])
        self.apps.git["carla2"] = {"id": CARLA, "off": False}
        self.apps.repos[4] = ("carla2", "wiki")
        got = self.kiwi("users", "git@fig")
        self.assertEqual([u["user"] for u in got["users"] if u["how"] == "join"], ["carla"])
        self.assertIn("join:carla", str(ui.sign_on_place(dict(got, app="git", host="fig"))))
        for _ in range(2):
            joined = self.kiwi("join", "git@fig", "carla=carla")
            self.assertEqual(joined["users"], [{"user": "carla", "account": "carla", "done": True}])
            self.assertEqual(self.apps.repos, {1: ("carla2", "wiki-carla"), 2: ("carla2", "tools"), 3: ("ben", "tools"), 4: ("carla2", "wiki")})
            self.assertEqual(self.apps.orgs, {"office": ["carla", "carla2"], "club": ["anna", "carla"]})
            self.assertEqual((self.apps.on("git"), self.apps.tokens["carla"]), (False, []))
        self.assertEqual(people.joins(fleetstate.read(self.dir).get("people") or {}), [])

    def test_forgejo_join_requires_a_working_recipient(self):
        self.network("accounts", "git")
        for off in (False, True):
            with self.subTest(disabled_in="Forgejo" if off else "Accounts"):
                self.apps = Apps(own=True)
                self.away = [] if off else ["carla"]
                self.apps.git["carla2"] = {"id": CARLA, "off": off}
                self.kiwi("join", "git@fig", "carla=carla", rc=1)
                self.assertEqual((self.apps.did, self.apps.tokens["carla"]), ([], [7]))

    def test_service_admin_is_only_an_explicit_recipient(self):
        self.apps = Apps(own=True)
        self.network("paperless", "git", "cloud")
        self.apps.papers["boss"] = {"id": "", "on": True}
        self.apps.cloud["admin"] = dict(self.apps.cloud["anna"], name="admin")
        for app in self.kiwi("handover", "carla")["apps"]:
            with self.subTest(app=app["key"]):
                self.assertEqual(app["people"], [["anna", "anna"], ["ben", "ben"]])
        got = self.kiwi("handover", "carla", "paperless@fig", "boss")
        self.assertEqual((got["came"], self.apps.docs_of("boss")), ("38 documents", 38))

    def test_the_choice_goes_to_the_control_node_that_is_in_charge(self):
        self.apps = Apps(own=True)
        self.network("accounts", "cloud", "git", "paperless")
        asked = []
        for job in ("", "j7"):
            api = types.SimpleNamespace(call=lambda *a, job=job: asked.append(a) or (200, {"job": job}))
            with mock.patch.object(cli, "to_control_node", lambda _dir: True), mock.patch.object(controlsync, "api_for", lambda *a: (api, None)):
                got = self.kiwi("join", "paperless@fig", "carla=carla", "ben=-")
            self.assertEqual((got["job"], [u["done"] for u in got["users"]]), (job, [False, False]))
        self.assertEqual(asked, [("POST", "/api/accounts/sign-on/fig/paperless", {"join": {"carla": "carla", "ben": "-"}, "enable": False})] * 2)
        self.assertEqual(people.joins(fleetstate.read(self.dir).get("people") or {}), [])       # (nothing of it only here)

    def test_a_disabled_accounts_access_ends_before_anything_moves(self):
        self.apps, self.away = Apps(), ["carla"]
        self.network("accounts", "cloud", "git", "paperless")
        for app in handover.GIVES:
            self.kiwi("handover", "carla", app + "@fig", "ben")
        self.assertEqual(self.apps.did, ["off cloud", "give cloud", "off git", "give git", "give git", "off paperless", "give paperless"])
        self.apps, self.away, self.names, self.earlier = Apps(), [], {n: i for n, i in IDS.items() if n != "carla"}, [CARLA]
        self.kiwi("handover", "carla", "paperless@fig", "ben")          # (deleted: known by its id still)
        self.assertEqual(self.apps.did, ["off paperless", "give paperless"])
        self.apps, self.names, self.away = Apps(), IDS, ["carla"]
        self.apps.dead.add("git")                                       # an app that did not end it moves nothing
        run = self.apps.run
        self.apps.run = lambda tgt, script, *a: (self.apps.dead.discard("git") if "kiwi-people" not in script else self.apps.dead.add("git")) or run(tgt, script, *a)
        self.kiwi("handover", "carla", "git@fig", "ben", rc=1)
        self.assertIn("Forgejo has not ended their access: It does not run", self.err)
        self.assertEqual(self.apps.did, [])

    def test_somebody_else_has_the_name_by_now(self):
        """Carla's account was deleted in the middle of her offboarding and another person got the name: Retry gave the NEW person's files,
        calendar and address book to who takes over, and Carla's stayed (a lab with Nextcloud, 2 Jan 2027)."""
        new = "77777777-7777-4777-8777-777777777777"
        self.network("accounts", "cloud", "git", "paperless")
        self.names, self.earlier = dict(IDS, carla=new), [CARLA]
        self.apps = Apps()
        self.apps.cloud[new] = {"id": new, "name": "carla", "on": True, "files": {1, 2}, "calendars": {9}, "books": {}}
        self.kiwi("handover", "carla", "cloud@fig", "ben", rc=1)        # typed by the name: which of the two?
        for words in ("2 accounts had the name carla", "carla/%s (there now)" % new, "carla/%s (deleted 2026-12-30)" % CARLA):
            self.assertIn(words, self.err)
        self.assertEqual(self.apps.did, [])
        self.assertEqual([x["has"] for x in self.kiwi("handover", "carla")["apps"]], ["2 files, 1 calendar"])      # (the page, before anything begins: who is there)
        self.assertEqual([x["has"].split(",")[0] for x in self.kiwi("handover", "carla/" + CARLA)["apps"]], ["212 files", "2 repositories", "38 documents"])
        for app in handover.GIVES:
            self.assertTrue(self.kiwi("handover", "carla/" + CARLA, app + "@fig", "ben")["came"], app)
        self.assertEqual((self.apps.cloud[new]["files"], self.apps.cloud[new]["calendars"], self.apps.cloud[new]["on"]), ({1, 2}, {9}, True))
        self.assertEqual((len(self.apps.cloud[BEN]["files"]), self.apps.docs_of("ben"), self.apps.on("cloud")), (212, 38, False))
        for who, why in (("carla/" + CARLA[:8], "not the id of an account"), ("carla/", "not the id of an account")):
            self.kiwi("handover", who, "cloud@fig", "ben", rc=1)
            self.assertIn(why, self.err)

    def test_with_an_account_that_goes_on_only_the_things_go(self):
        self.apps, self.away = Apps(), ["anna"]
        self.network("accounts", "cloud", "git", "paperless")
        self.assertEqual([p[0] for p in self.kiwi("handover", "carla")["apps"][0]["people"]], ["ben"])        # (Anna's account is disabled)
        self.kiwi("handover", "carla", "git@fig", "ben")
        self.assertEqual((("ben", "wiki") in self.apps.repos.values(), self.apps.git["carla"]["off"]), (True, False))
        for to, why in (("dora", "no account called dora"), ("anna", "the account anna is disabled")):
            self.kiwi("handover", "carla", "git@fig", to, rc=1)
            self.assertIn(why, self.err)

    def test_enable_after_handover_before_the_first_background_read(self):
        from test_people import answer, person as entry
        self.apps, self.away = Apps(), ["carla"]
        self.network("accounts", "cloud", "paperless")
        os.makedirs(os.path.join(self.dir, "secrets", "accounts"))
        for app in ("cloud", "paperless"):
            with open(os.path.join(self.dir, "secrets", "accounts", "fig-%s.json" % app), "w") as f:
                json.dump({}, f)
            self.kiwi("handover", "carla", app + "@fig", "ben")
            self.assertFalse(self.apps.on(app))

        def run(tgt, script, data=None, **kw):
            if script.endswith('" enable carla'):
                return b'{"active":true}'
            if script.endswith('" people'):
                return answer(entry(CARLA, "carla"), entry(BEN, "ben")).encode()
            self.assertEqual(data, ("begin %s\n" % CARLA).encode())
            app = script.split()[-1]
            {"cloud": self.apps.cloud[CARLA], "paperless": self.apps.papers["carla"]}[app]["on"] = True
            return b"KIWI-APP %s\nKIWI-RC 0\n" % app.encode()

        hand, self.run_ = self.run_, run
        self.kiwi("enable", "carla", "--later")
        self.assertFalse(self.apps.on("cloud"))
        self.kiwi("access", "--later")
        self.assertTrue(self.apps.on("cloud") and self.apps.on("paperless"))
        self.assertEqual(self.apps.has("ben")[:2], (212, 1))
        self.assertEqual(self.apps.docs_of("ben"), 38)
        self.assertEqual(self.apps.did, ["off cloud", "give cloud", "off paperless", "give paperless"])
        # A second departure happens while the previous Enable is still cached.
        self.run_ = hand
        self.kiwi("handover", "carla", "cloud@fig", "-")
        self.assertFalse(self.apps.on("cloud"))
        self.run_ = run
        self.kiwi("enable", "carla", "--later")
        self.kiwi("access", "--later")
        self.assertTrue(self.apps.on("cloud"))

    def test_an_option_it_does_not_know_is_refused(self):
        self.apps = Apps()
        self.network("accounts", "cloud", "git", "paperless")
        for more in (["--public"], ["--jabber"], ["--to", "nowhere"]):
            self.kiwi("handover", "carla", "cloud@fig", "ben", *more, rc=1)
            self.kiwi("handover", "carla", *more, rc=1)
        self.assertEqual(self.apps.did, [])
        self.kiwi("handover", "carla", "cloud@fig", "ben", "--to", "fig")
        self.assertEqual(self.apps.did, ["give cloud while on"])

    def test_immich_compares_the_accounts_address_with_its_own(self):
        self.network("accounts", "immich")
        self.apps = Apps(own=True)
        old = self.run_
        def addresses(*args, **kw):
            return old(*args, **kw).replace(b'"name": ["anna"]', b'"name": ["anna"], "mail": ["anna@work.example"]')
        self.run_ = addresses
        rows = [{"user": n + "@photos.example", "name": n, "photos": 8, "id": ""} for n in ("anna", "ben")]
        with mock.patch.object(handover.Asker, "json", return_value={"rows": rows}):
            got = self.kiwi("users", "immich@fig")
        self.assertEqual([u.get("email") for u in got["users"]], ["anna@work.example", "ben@id.fig.home"])
        place = ui.sign_on_place(dict(got, app="immich", host="fig"))
        for words in ("anna@work.example", "ben@id.fig.home", "ben@photos.example", "same email address"):
            self.assertIn(words, str(place))
        self.assertNotIn("join:", str(place))
        self.assertIn("anna uses anna@work.example.", str(place))

    def test_the_window_reads_the_choices_on_the_control_node(self):
        self.network("accounts", "paperless")
        api = mock.Mock()
        api.call.return_value = (200, {"users": [{"user": "carla", "noted": "-"}]})
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "api_for", return_value=(api, None)):
            self.apps = Apps(own=True)
            self.assertEqual(self.kiwi("users", "paperless@fig")["users"][-1]["noted"], "-")
        api.call.assert_called_once_with("GET", "/api/accounts/sign-on/fig/paperless")

    def test_nobody_stays_selected_until_someone_is_chosen(self):
        self.noted()
        reply = self.kiwi("join", "paperless@fig", "carla=-")
        self.assertEqual(people.joins(fleet_people(self.dir)), [])
        got = self.kiwi("users", "paperless@fig")
        self.assertEqual(next(u["account"] for u in got["users"] if u["user"] == "carla"), "")
        self.assertEqual(ui.joined_words(reply, "fig"), "Nobody will take over.")
        fields = [r["field"] for r in flat(ui.sign_on_place(dict(got, host="fig", app="paperless")))[0]["rows"]]
        carla = next(f for f in fields if f["name"] == "join:carla")
        self.assertEqual(carla["value"], "-")
        self.assertIn("carla", [o["value"] for o in carla["options"]])
        self.assertEqual(fields[0]["value"], "anna")
        self.kiwi("join", "paperless@fig", "carla=carla")
        self.assertEqual(people.joins(fleet_people(self.dir)), [("paperless@fig", "carla", "carla", CARLA)])

    def test_pending_takeover_on_the_machine_until_done(self):
        self.noted()
        def listing(*opts):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["list", self.path, *opts]), 0)
            return out.getvalue()
        row = json.loads(listing("--porcelain"))["hosts"][0]
        self.assertIn("account takeover", listing())
        overview = ui.machine_overview(ui.machine("fig", row, None))
        self.assertIn("account takeover", str(overview))
        api = mock.Mock()
        api.call.return_value = (200, {"hosts": [{"name": "fig", "join_waiting": False}]})
        with mock.patch.object(controlsync, "remote_of", return_value={"url": "https://control.x"}), \
                mock.patch.object(controlsync, "api_for", return_value=(api, None)):
            self.assertFalse(json.loads(listing("--porcelain"))["hosts"][0]["join_waiting"])
        self.apps.connected = True
        self.applied()
        self.assertNotIn("account takeover", listing())

    def test_users_that_accounts_take_over_with_the_next_apply(self):
        self.apps = Apps(own=True)
        self.network("accounts", "cloud", "git", "paperless")
        self.assertEqual([u["account"] for u in self.kiwi("users", "paperless@fig")["users"]], ["anna", "ben", "carla"])
        got = self.kiwi("join", "paperless@fig", "carla=carla", "ben=-")
        self.assertEqual(got["users"], [{"user": "carla", "account": "carla", "done": False}, {"user": "ben", "account": "", "done": False}])
        self.assertEqual(people.joins(fleet_people(self.dir)), [("paperless@fig", "carla", "carla", CARLA)])
        self.assertEqual({u["user"]: u["noted"] for u in self.kiwi("users", "paperless@fig")["users"]}["carla"], "carla")

        def applied():
            args = argparse.Namespace(fleet=self.path, ssh=None)
            cli.joins_now(args, *cli.load(args), {"fig"})
            return 0
        self.kiwi(then=applied)                 # (applied, but its single sign-on is not there: said, and it goes on waiting)
        self.assertEqual((self.apps.papers["carla"]["id"], len(people.joins(fleet_people(self.dir)))), ("", 1))
        self.assertIn("carla does not have the user carla yet: its single sign-on is not there. The next apply tries again", self.err)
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
        fleetstate.change(self.dir, lambda s: people.join(s.setdefault("people", {}), "paperless@fig", "ben", "ben", BEN))
        self.assertEqual(self.kiwi("join", "paperless@fig")["users"], [{"user": "ben", "account": "ben", "done": True}])
        self.assertEqual(self.apps.papers["ben"]["id"], IDS["ben"])
        self.assertEqual(self.kiwi("join", "paperless@fig")["users"], [])
        self.assertEqual(people.joins(fleet_people(self.dir)), [])


    def noted(self, *modules):
        """Carla's account is to take over Paperless' own user `carla` with the next apply."""
        self.apps, self.names = Apps(own=True), IDS
        self.network("accounts", "cloud", "git", "paperless")
        self.kiwi("join", "paperless@fig", "carla=carla")

    def applied(self, waits=None):
        def then():
            args = argparse.Namespace(fleet=self.path, ssh=None)
            with mock.patch.object(handover, "join", side_effect=lambda *a, **k: (waits.append(k["wait"]), real(*a, **dict(k, wait=0)))[1]) if waits is not None else contextlib.nullcontext():
                cli.joins_now(args, *cli.load(args), {"fig"})
            return 0
        real = handover.join
        self.kiwi(then=then)

    def test_the_app_gets_its_time_after_the_apply_that_connects_it(self):
        """What `accounts connect` kept is in a file until the settings are made: resolving them anew forgot it, and nobody waited."""
        self.noted()
        os.makedirs(os.path.join(self.dir, "secrets", "accounts"), exist_ok=True)
        with open(os.path.join(self.dir, "secrets", "accounts", "fig-paperless.json"), "w") as fh:
            fh.write("{}")
        waits = []
        self.applied(waits)
        self.assertEqual(waits, [cli.JOIN_WAIT])

    def test_an_account_that_was_renamed_takes_over_all_the_same(self):
        self.noted()
        self.apps.connected, self.names = True, {"carla-cook": CARLA, "ben": BEN}
        self.applied()
        self.assertEqual((self.apps.papers["carla"]["id"], people.joins(fleet_people(self.dir))), (CARLA, []))
        self.noted()                            # (deleted meanwhile: nobody else of that name gets it)
        self.apps.connected, self.names = True, {"carla": ANNA, "ben": BEN}
        self.applied()
        self.assertIn("there is no account called carla any more", self.err)
        self.assertEqual((self.apps.papers["carla"]["id"], len(people.joins(fleet_people(self.dir)))), ("", 1))


class Table:
    """What PAPERLESS_PY asks of a Django table: rows in a list, `owner__username` and `id__in` in a filter."""

    def __init__(self, *rows):
        self.rows, self.objects = [types.SimpleNamespace(**r) for r in rows], self
        if any("name" in r for r in rows):
            self.name = "a field"
            self._meta = types.SimpleNamespace(get_field=lambda field: types.SimpleNamespace(max_length=16))
        for i, x in enumerate(self.rows, 1):
            x.id = x.pk = getattr(x, "id", i)

    def some(self, rows):
        out = Table()
        out.rows = rows
        out.table = getattr(self, "table", self)
        return out

    @staticmethod
    def fits(x, key, value):
        key, _in, many = key.partition("__in")
        for part in key.split("__"):
            x = getattr(x, part)
        return x in value if _in else x == value

    def filter(self, **kw):
        return self.some([x for x in self.rows if all(self.fits(x, k, v) for k, v in kw.items())])

    def values_list(self, *names, flat=False):
        if flat:
            return (getattr(x, names[0]) for x in self.rows)
        return [tuple(self.of(x, n) for n in names) for x in self.rows]

    @staticmethod
    def of(x, name):
        for part in name.split("__"):
            x = getattr(x, part)
        return x

    def update(self, **kw):
        for x in self.rows:
            vars(x).update(kw)

    def select_for_update(self):
        return self

    def delete(self):
        for x in self.rows:
            if hasattr(x, "user"):
                x.user = None
            else:
                self.table.rows.remove(x)

    def get(self, **kw):
        return self.filter(**kw).rows[0]

    def order_by(self, *_a):
        return self

    def __iter__(self):
        return iter(list(self.rows))


class PaperlessTest(unittest.TestCase):
    """The script itself, which the stand-in only plays: on tables like Paperless', with a queue that may be down."""
    FAR = datetime.datetime(2027, 3, 1, 12, tzinfo=datetime.timezone.utc)

    def setUp(self):
        def user(name):
            u = types.SimpleNamespace(username=name, is_active=True, password="x")
            u.set_unusable_password, u.save = lambda: setattr(u, "password", "!"), lambda: None
            return u
        self.carla, self.anna = user("carla"), user("anna")
        own = lambda **kw: dict({"owner": self.carla}, **kw)            # noqa: E731
        users = Table()
        users.rows = [self.carla, self.anna]
        link = lambda **kw: own(**dict({"expiration": None, "document_id": 1}, **kw))     # noqa: E731
        self.t = {"Document": Table(own(), own(), dict(owner=self.anna), own()), "Tag": Table(own(name="bill"), own(name="car"), dict(owner=self.anna, name="bill")),
                  "ShareLink": Table(link(), link(expiration=self.FAR), link(expiration=self.FAR.replace(year=2020)), link(owner=self.anna)),
                  "ShareLinkBundle": Table(link(status="ready", last_error=None), link(status="failed", last_error={"disk": "full"})),
                  "Correspondent": Table(), "DocumentType": Table(), "StoragePath": Table()}
        self.tags = Table(*[dict(document_id=d, tag_id=t) for d, t in [(1, 1), (1, 2), (2, 1), (2, 3), (3, 1)]])
        self.t["Document"].tags = types.SimpleNamespace(through=self.tags)
        self.bundles = Table(*[dict(sharelinkbundle_id=b, document_id=d) for b in (1, 2) for d in (1, 2)])
        self.t["ShareLinkBundle"].documents = types.SimpleNamespace(through=self.bundles)
        self.fields = {"Correspondent": "correspondent", "DocumentType": "document_type", "StoragePath": "storage_path"}
        for kind, field in self.fields.items():
            name = "a" * 16
            table = self.t[kind] = Table(own(name=name), own(owner=self.anna, name=name), own(name="other"))
            for doc, x in zip(self.t["Document"], [0, 2, 0, None]):
                setattr(doc, field, table.rows[x] if x is not None else None)
        self.token, self.sent, self.down = Table(dict(user=self.carla)), [], False

        @contextlib.contextmanager
        def atomic():
            saved = [(t, list(t.rows)) for t in (self.tags,)]
            was = [(x, dict(vars(x))) for t in [*self.t.values(), users, self.token, self.tags] for x in t.rows]
            try:
                yield
            except BaseException:
                for t, rows in saved:
                    t.rows[:] = rows
                for x, kept in was:
                    vars(x).clear()
                    vars(x).update(kept)
                raise

        def queue(**kw):
            if self.down:
                raise OSError("the queue does not answer")
            self.sent.append((kw["kwargs"]["document_ids"], kw["countdown"] > 0))
        put = {"django": {}, "django.contrib": {}, "django.contrib.auth": {}, "django.contrib.auth.models": {"User": users}, "django.db": {"transaction": types.SimpleNamespace(atomic=atomic)},
               "documents": {}, "documents.models": self.t, "documents.tasks": {"bulk_update_documents": types.SimpleNamespace(apply_async=queue)},
               "guardian": {}, "guardian.shortcuts": {"get_objects_for_user": None}, "rest_framework": {}, "rest_framework.authtoken": {}, "rest_framework.authtoken.models": {"Token": self.token}}
        mods = {}
        for name, has in put.items():
            mods[name] = types.ModuleType(name)
            vars(mods[name]).update(has)
        self.enterContext(mock.patch.dict(sys.modules, mods))

    def run_it(self, op, a="carla", b="anna"):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"KIWI_IN": "\n".join((op, a, b))}), contextlib.redirect_stdout(out):
            exec(compile(handover.PAPERLESS_PY, "paperless", "exec"), {"__name__": "paperless"})
        return out.getvalue()

    def owners(self, table):
        return [x.owner.username for x in self.t[table].rows]

    def links(self):
        return [x.expiration for x in self.t["ShareLink"].rows], [(x.status, x.last_error) for x in self.t["ShareLinkBundle"].rows]

    def test_a_queue_that_is_down_leaves_all_of_it_with_who_leaves(self):
        """The documents had a new owner and the search's index the old one, for good: a try again found nothing to move."""
        was, before = self.links(), self.metadata()
        self.down = True
        with self.assertRaises(OSError):
            self.run_it("give")
        self.assertEqual((self.owners("Document"), self.owners("Tag"), self.links()), (["carla", "carla", "anna", "carla"], ["carla", "carla", "anna"], was))
        self.assertEqual(self.metadata(), before)
        self.assertEqual(self.run_it("list"), "d 1\nd 2\nd 4\nend\n")
        self.down = False
        self.run_it("give")
        self.assertEqual((set(self.owners("Document")), self.sent, self.run_it("list")), ({"anna"}, [([1, 2, 4], True)], "end\n"))
        self.assertEqual(self.owners("Tag"), ["anna"] * 3)

    def metadata(self):
        return (sorted(self.tags.values_list("document_id", "tag_id")),
                [[x and x.pk for x in self.t["Document"].values_list(f, flat=True)] for f in self.fields.values()],
                [[(x.owner.username, x.name) for x in self.t[kind]] for kind in ["Tag", *self.fields]])

    def test_only_transferred_documents_use_the_recipients_matching_names(self):
        outsider = types.SimpleNamespace(username="ben")
        self.t["Document"].rows[2].owner = outsider
        self.t["Tag"].rows[1].name = "bill (2)"
        before = self.metadata()
        self.run_it("give")
        self.assertEqual(self.owners("Document"), ["anna", "anna", "ben", "anna"])
        tags, references, names = self.metadata()
        self.assertEqual(tags, [(1, 2), (1, 3), (2, 3), (3, 1)])
        self.assertEqual(references, [[2, 3, 1, None]] * 3)
        for group in names:
            self.assertEqual(len(set(group)), 3)
            self.assertTrue(all(owner == "anna" and len(name) <= 16 for owner, name in group))
        for original, moved in zip(before[2], names):
            self.assertEqual([name for owner, name in moved[1:]], [name for owner, name in original[1:]])
        self.run_it("give")
        self.assertEqual(self.metadata(), (tags, references, names))
        self.assertEqual(self.sent, [([1, 2, 4], True)])

    def test_share_links_are_closed_and_opened_for_who_takes_over(self):
        was = self.links()
        self.run_it("off")
        dates, bundles = self.links()
        self.assertTrue(all(d.year < 1900 for d in dates[:2]))
        self.assertEqual((dates[2:], bundles), (was[0][2:], [("failed", {"kiwi": "ready", "was": None}), ("failed", {"disk": "full"})]))     # (what was closed, and Anna's)
        self.assertEqual((self.carla.is_active, self.carla.password, self.token.rows[0].user), (False, "!", None))
        closed = self.links()
        self.run_it("off")                      # (tried again: closed once)
        self.assertEqual(self.links(), closed)
        self.run_it("give")
        self.assertEqual((self.links(), set(self.owners("ShareLink"))), (was, {"anna"}))

    def test_links_to_somebody_elses_document_stay_closed(self):
        doc = self.t["Document"].rows[2]
        doc.owner = types.SimpleNamespace(username="ben")
        single = self.t["ShareLink"].rows[0]
        single.document_id = doc.pk
        bundle = self.t["ShareLinkBundle"].rows[0]
        self.bundles.filter(sharelinkbundle_id=bundle.pk, document_id=2).update(document_id=doc.pk)
        self.run_it("off")
        closed = single.expiration, bundle.last_error
        self.run_it("give")
        self.assertEqual((single.owner, bundle.owner), (self.carla, self.carla))
        self.assertEqual((single.expiration, bundle.last_error), closed)
        self.assertEqual(bundle.status, "failed")
        self.assertEqual(list(self.tags.filter(document_id=doc.pk).values_list("tag_id", flat=True)), [1])


class StepsTest(Base):
    """The hand-overs of an offboarding: first of all its jobs, after their access has ended."""

    def setUp(self):
        super().setUp()
        self.people = [dict(person(n, "admins"), uuid=[IDS[n]]) for n in ("anna", "carla")]
        self.look = [{"key": "%s@fig" % a, "machine": "fig", "app": a, "title": t, "user": CARLA, "has": has, "own": "", "error": "",
                      "people": [["anna", "anna"], ["ben", "ben"]] if a != "immich" else []}
                     for a, t, has in (("cloud", "Files (Nextcloud)", "212 files"), ("git", "Git (Forgejo)", "3 repositories"), ("immich", "Photos (Immich)", "86 photos"))]
        self.c.handover_look = lambda name: [dict(x) for x in self.look]
        info = {"hosts": [{"name": "fig", "hostname": "fig.home", "role": "bare", "phase": "applied", "modules": ["cloud", "git", "immich"]}]}
        self.c.fleet_info = lambda fresh=False: info
        self.log = ""
        self.c.log = lambda jid, offset=0: (self.log, 0)

    def over(self, key="cloud@fig"):
        o = offboard.Offboarding(self.c)
        o.tick()
        return next(s for s in next(r for r in o.all() if r["name"] == "carla")["steps"] if s["key"] == "over:" + key)

    def came(self, words):
        """The end of the job that runs: what its command printed."""
        self.log = ':: x\n{"name": "carla", "app": "cloud@fig", "to": "anna", "came": %s}\n' % json.dumps(words)
        self.jobs[list(self.jobs)[-1]]["state"] = "ok"

    def signouts(self):
        import test_people as tp
        h = tp.host("fig", "cloud", "git", "immich", "control", plain=("paperless",))
        h.standby_of, h.hostname = "", "fig.home"
        fleet = types.SimpleNamespace(hosts={"fig": h}, dir=self.c.fleet_dir, has_seed=lambda: False, pins=dict,
                                      resolve_path=lambda p: os.path.join(self.c.fleet_dir, p))
        self.c.with_apps = lambda: (fleet, {}, [])
        n = tp.Network(self.c.fleet_dir, [h])
        n.accounts = tp.answer(tp.person(CARLA, "carla", off=True))
        for app in ("cloud", "git", "immich"):
            n.put("fig", app, {CARLA: "on"})
        return n

    def confirmed(self):
        """The page tests that start a hand-over need the apps' replies from fig."""
        n = self.signouts()
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))

    def test_vaultwarden_by_hand_needs_done_but_does_not_hold_up_other_apps(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        n = self.signouts()
        h = n.hosts[0]
        h.modules.append("vault")
        h.module_settings["vault"] = {"accounts_client": "x"}
        n.hook("fig", "vault")
        with open(n.file("fig", "vault") + ".open", "w") as f:
            f.write("open %s byhand\n" % CARLA)
        with open(n.file("fig", "git") + ".open", "w") as f:
            f.write("open %s shared\n" % CARLA)
        o.tick()
        n.settle()
        vault = n.kept["apps"]["fig/vault"]
        told = vault.pop("told")
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertEqual(o.under_way("carla")["steps"][0]["waits"], ["fig/git", "fig/vault"])
        self.assertEqual(self.jobs["j1"]["module"], "cloud")
        self.came("212 files")
        vault["told"] = told
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        rec = o.under_way("carla")
        self.assertEqual(rec["steps"][0]["waits"], ["fig/git"])
        row, = [r for g in ui._offboard_state("carla", rec) for r in g["rows"] if "Vaultwarden" in r["title"]]
        self.assertIn("Disable the user", row["sub"])
        self.assertIn("admin page", row["sub"])
        self.assertIn("fig", str(row))
        for item in rec["hand"]:
            if not item["done"]:
                o.mark("carla", item["key"], "done", "annas-pixel")
        self.assertIn("offboard-done:carla:", str(row["buttons"]))
        o = self.c.offboarding()
        o.tick()
        self.assertEqual(len(o.under_way("carla")["hand"]), len(rec["hand"]))
        os.unlink(n.file("fig", "git") + ".open")
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertEqual(o.under_way(), [])

    def test_the_page_says_what_keeps_the_signout_open(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "-", "git@fig": "anna"})
        n = self.signouts()
        n.hosts[0].module_settings["paperless"] = {"accounts_client": "x"}
        n.hook("fig", "paperless")
        for app, reason in (("paperless", "links 2"), ("git", "shared")):
            with open(n.file("fig", app) + ".open", "w") as f:
                f.write("open %s %s\n" % (CARLA, reason))
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        rows = ui._offboard_state("carla", o.under_way("carla"))[0]["rows"]
        self.assertEqual(self.jobs, {})
        self.assertIn("shared login", str(rows))
        self.assertIn("public links", str(rows))
        with open(n.file("fig", "paperless") + ".open", "w") as f:
            f.write("open %s links 1\n" % CARLA)
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertEqual(o.under_way("carla")["steps"][0]["actions"]["fig/paperless"], "Close the public link.")
        os.unlink(n.file("fig", "paperless") + ".open")
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        rows = ui._offboard_state("carla", o.under_way("carla"))[0]["rows"]
        self.assertIn("shared login", str(rows))
        self.assertNotIn("public links", str(rows))

    def test_an_unknown_machine_keeps_the_last_signout_open(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "-", "git@fig": "-"})
        self.confirmed()
        fleet, _, _ = self.c.with_apps()
        self.c.with_apps = lambda: (fleet, {}, ["mango"])
        o.tick()
        step = o.under_way("carla")["steps"][0]
        self.assertEqual(step["state"], "begun")
        self.assertIsNone(step["waits"])

    def test_an_unknown_machine_cannot_hand_over_while_another_app_waits(self):
        import test_people as tp
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        n = self.signouts()
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        fleet, _, _ = self.c.with_apps()
        fleet.hosts["mango"] = tp.host("mango", "immich")
        # A previous receipt cannot confirm an app on a machine whose settings are unknown.
        self.c.with_apps = lambda: (fleet, {}, ["fig"])
        o.tick()
        self.assertEqual(self.jobs, {})
        fig = fleet.hosts.pop("fig")
        self.c.with_apps = lambda: (fleet, {}, [])
        o.tick()
        self.assertEqual(self.jobs, {})
        fleet.hosts["fig"] = fig
        o.tick()
        self.assertEqual(self.jobs["j1"]["module"], "cloud")
        self.assertEqual(o.under_way("carla")["steps"][0]["waits"], ["mango/immich"])

    def test_a_missing_machine_does_not_count_as_a_signout(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        self.signouts()
        self.c.with_apps()[0].hosts.clear()
        o.tick()
        self.assertEqual((self.jobs, self.states()["account"]), ({}, "begun"))

    def test_a_partial_list_from_an_older_check_cannot_release_a_handover(self):
        o = self.c.offboarding()
        rec = o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        rec["steps"][0].update(state="begun", disabled=rec["begun"], pid=CARLA, waits=["mango/immich"])
        o._write(rec)
        with mock.patch.object(self.c, "with_apps", side_effect=KiwiError("The settings could not be read.")):
            o.tick()
        self.assertEqual(self.jobs, {})
        self.assertIn("mango/immich", o.under_way("carla")["steps"][0]["waits"])

    def test_nobody_still_waits_for_signout_across_restart(self):
        o = self.c.offboarding()
        o.begin("carla", ["ssh"], "annas-pixel", {"cloud@fig": "-", "git@fig": "anna"})
        n = self.signouts()
        def account():
            return o.under_way("carla")["steps"][0]
        def settle():
            n.settle()
            fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
            o.tick()
        o.tick()
        self.assertEqual(account()["state"], "begun")
        self.assertEqual(account()["waits"], ["fig/cloud", "fig/git", "fig/immich"])
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate"])
        self.done("j1")
        for app in ("cloud", "immich"):
            open(n.file("fig", app) + ".down", "w").close()
        settle()
        self.assertEqual(account()["waits"], ["fig/cloud", "fig/immich"])
        self.assertEqual(self.jobs["j2"]["module"], "git")
        self.came("3 repositories")
        self.assertEqual(n.users("fig", "cloud")[CARLA], "on")
        self.assertIn("Nextcloud", self.ask("/accounts/offboard/carla")[1])
        o = self.c.offboarding()
        os.unlink(n.file("fig", "cloud") + ".down")
        settle()
        self.assertEqual(account()["waits"], ["fig/immich"])
        self.assertEqual(n.users("fig", "cloud")[CARLA], "off")
        # A machine switched off in the settings has supplied no new receipt.
        n.hosts[0].modules.remove("immich")
        settle()
        self.assertEqual(account()["waits"], ["fig/immich"])
        n.hosts[0].modules.append("immich")
        before = self.c.clock()
        self.c.clock = lambda: before + offboard.REPORT_WAIT + 1
        o.tick()
        self.assertEqual(account()["state"], "failed")
        self.assertIn("Immich", account()["error"])
        self.assertIn("retry", account()["error"])
        with self.assertRaises(KiwiError):
            o.mark("carla", "account", "skip", "annas-pixel")
        for item in o.under_way("carla")["hand"]:
            if not item["done"]:
                o.mark("carla", item["key"], "done", "annas-pixel")
        o.tick()
        self.assertIsNotNone(o.under_way("carla"))
        os.unlink(n.file("fig", "immich") + ".down")
        settle()
        self.assertEqual((o.under_way(), n.users("fig", "immich")[CARLA]), ([], "off"))
        self.assertEqual(self.asked.count(("disable", "carla")), 1)

    def test_a_failed_read_does_not_reopen_confirmed_signouts(self):
        o = self.c.offboarding()
        self.confirmed()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "-", "git@fig": "-"})
        o.tick()
        rec = o.under_way("carla")
        step = rec["steps"][0]
        self.assertEqual(step["state"], "ok")
        for delay, error in ((1, KiwiError), (offboard.REPORT_WAIT + 1, OSError)):
            with self.subTest(delay=delay), mock.patch.object(fleetstate, "read", side_effect=error), mock.patch.object(self.c, "clock", return_value=step["at"] + delay):
                o._write(rec)
                o._signouts(rec, step)
                self.assertEqual(o.under_way("carla")["steps"][0], step)

    def test_reenabled_while_other_steps_run_is_not_done(self):
        import test_people as tp
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "-", "git@fig": "-"})
        n = self.signouts()
        o.tick()
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertEqual(self.states()["account"], "ok")
        for item in o.under_way("carla")["hand"]:
            if not item["done"]:
                o.mark("carla", item["key"], "done", "annas-pixel")
        n.accounts = tp.answer(tp.person(CARLA, "carla"))
        people.ask(n.kept, on=["carla"])
        n.settle()
        self.assertEqual(n.users("fig", "cloud")[CARLA], "on")
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertIsNotNone(o.under_way("carla"))
        self.assertEqual(self.states()["account"], "failed")
        o.mark("carla", "account", "retry", "annas-pixel")
        o.tick()
        self.assertEqual(self.asked.count(("disable", "carla")), 2)

    def test_retry_signout_only_and_no_transfer_until_confirmed(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        self.signouts()
        self.c.people_soon = mock.Mock()
        o.tick()
        before = self.c.clock()
        self.c.clock = lambda: before + offboard.REPORT_WAIT + 1
        o.tick()
        o.mark("carla", "account", "retry", "annas-pixel")
        o.tick()
        self.assertEqual(self.asked.count(("disable", "carla")), 1)
        self.c.people_soon.assert_called_once()
        self.assertEqual((self.jobs, self.states()["account"]), ({}, "begun"))

    def test_an_active_account_blocks_completion_even_on_an_old_record(self):
        import test_people as tp
        o = self.c.offboarding()
        rec = o.begin("carla", [], "annas-pixel", {"cloud@fig": "-", "git@fig": "-"})
        n = self.signouts()
        n.settle()
        n.accounts = tp.answer(tp.person(CARLA, "carla"))
        for enabled_here in (False, True):
            with self.subTest(enabled_here=enabled_here):
                if enabled_here:
                    people.ask(n.kept, on=["carla"])
                n.settle()
                fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
                rec["steps"][0] = dict(key="account", title="Account", state="ok", at=rec["begun"])
                if not enabled_here:
                    rec["steps"][0].update(pid=CARLA, disabled=rec["begun"])
                o._write(rec)
                o.tick()
                self.assertEqual(self.states()["account"], "failed")
                self.assertIn("enabled", o.under_way("carla")["steps"][0]["error"])

    def test_disable_that_reports_active_cannot_start_a_handover(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        self.c.accounts = lambda *a, **kw: {"active": True}
        o.tick()
        self.assertEqual((self.jobs, self.states()["account"]), ({}, "failed"))

    def test_removing_roles_cannot_lose_the_disabled_id(self):
        o = self.c.offboarding()
        rec = o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        rec["steps"][0].pop("pid")          # (begun before the steps kept it)
        o._write(rec)
        self.c.accounts = mock.Mock(side_effect=[dict(active=False, id=CARLA), KiwiError("The accounts did not answer.")])
        o.tick()
        self.assertEqual(self.states()["account"], "failed")
        self.people.pop()
        self.confirmed()
        o.mark("carla", "account", "retry", "annas-pixel")
        o.tick()
        self.assertEqual(o.under_way("carla")["steps"][0]["pid"], CARLA)
        self.assertEqual(self.jobs["j1"]["module"], "cloud")

    def test_the_answer_about_another_account_ends_nothing(self):
        o = self.c.offboarding()
        o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        self.c.accounts = mock.Mock(return_value=dict(active=False, id=BEN))
        self.confirmed()
        o.tick()
        step = o.under_way("carla")["steps"][0]
        self.assertEqual((step["state"], step["pid"], step["error"]), ("failed", CARLA, "Kiwi could not check the account ID."))
        self.assertEqual(self.jobs, {})

    def test_old_record_cannot_use_another_deleted_accounts_receipts(self):
        o = self.c.offboarding()
        rec = o.begin("carla", [], "annas-pixel", {"cloud@fig": "anna", "git@fig": "-"})
        rec["steps"][0] = dict(key="account", title="Account", state="ok", at=rec["begun"])
        o._write(rec)
        self.confirmed()
        self.people.pop()
        o.tick()
        self.assertEqual(self.jobs, {})
        self.assertNotEqual(self.states()["account"], "ok")

    def test_old_record_checks_the_apps_without_restarting(self):
        o = self.c.offboarding()
        rec = o.begin("carla", [], "annas-pixel", {"cloud@fig": "-", "git@fig": "-"})
        rec["steps"][0] = {"key": "account", "state": "ok", "title": "Account", "at": rec["begun"]}
        o._write(rec)
        n = self.signouts()
        n.settle()
        n.kept["apps"]["fig/git"].pop("told")
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        step = o.under_way("carla")["steps"][0]
        self.assertEqual((step["state"], step["waits"], self.asked), ("begun", ["fig/git"], []))
        rec = o.under_way("carla")
        rec["steps"][0].pop("pid")
        o._write(rec)
        o.tick()
        self.assertEqual(o.under_way("carla")["steps"][0].get("pid"), CARLA)
        self.c.people_soon = mock.Mock()
        self.c._people_looked = self.c.clock() - people.AGAIN_WAITING
        self.c.people_tick()
        self.c.people_soon.assert_called_once()
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertEqual(self.states()["account"], "ok")

    def test_the_view_the_steps_and_the_end(self):
        self.confirmed()
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, [x["key"] for x in v["take"]], v["take_error"]), (200, ["cloud@fig", "git@fig", "immich@fig"], ""))
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("Who takes over?", "Files (Nextcloud)", "212 files", 'name="take:cloud@fig"', "86 photos: no transfer in Immich", ">Nobody<"):
            self.assertIn(words, page)
        code, v = self.call("annas-pixel", {"rotate": ["ssh"], "over": {"cloud@fig": "anna", "git@fig": "-"}})
        self.assertEqual(code, 200, v)
        rec = v["record"]
        self.assertEqual([(s["key"], s["to"], s["why"]) for s in rec["steps"] if s["key"].startswith("over")], [("over:cloud@fig", "anna", "To anna: 212 files")])
        self.assertEqual([(j["action"], j["hosts"], j["module"], j["at"]) for j in self.jobs.values()], [("handover", ["fig"], "cloud", "carla/%s>anna" % CARLA)])
        self.assertEqual(self.states()["account"], "ok")
        self.jobs["j1"]["state"], self.log = "failed", ":: x\nerror: core@192.168.1.30: still there: 3 files\n"
        s = self.over()
        self.assertEqual((s["state"], s["error"], self.jobs["j2"]["action"]), ("failed", "still there: 3 files", "rotate"))        # (it holds up nothing else)
        page = self.ask("/accounts/offboard/carla")[1]
        self.assertIn("still there: 3 files", page)
        self.assertNotIn("can still use this app", page)
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "retry"})[0], 200)
        self.jobs["j2"]["state"] = "failed"
        self.over()
        self.assertEqual((self.jobs["j3"]["action"], self.jobs["j3"]["at"]), ("handover", "carla/%s>anna" % CARLA))
        self.jobs.pop("j3")                         # the control node restarted in the middle of it: once more, it goes on with what is left
        self.over()
        self.assertEqual([j["action"] for j in self.jobs.values()], ["handover", "rotate", "handover"])
        self.came("214 files, 1 calendar")
        self.assertEqual(self.over()["state"], "ok")
        page = self.ask("/accounts/offboard/carla")[1]      # (what was found there, not what was to go there)
        self.assertIn("anna has it: 214 files, 1 calendar", page)
        self.assertNotIn("212 files", page)

    def test_a_record_without_the_accounts_id_moves_nothing(self):
        """Never by the name then: somebody else may have it."""
        self.confirmed()
        self.dead.add("disable")                        # (nothing starts yet)
        self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "anna"}})
        o = offboard.Offboarding(self.c)
        o._step("carla", "account", state="ok", pid="")
        s = self.over()
        self.assertEqual((s["state"], s["error"], self.jobs), ("failed", "This offboarding has no account ID on record: hand it over in the app", {}))

    def test_no_word_of_a_success_that_brought_nothing(self):
        self.confirmed()
        self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "anna"}})
        self.came("")
        self.assertEqual(self.over()["state"], "ok")
        self.look = []
        rec = next(r for r in offboard.Offboarding(self.c).all() if r["name"] == "carla")
        self.assertIn("Nothing was left to hand over", json.dumps(ui.offboard_place({"name": "carla", "record": rec})))
        self.assertNotIn("anna has it", json.dumps(ui.offboard_place({"name": "carla", "record": rec})))

    def test_nothing_moves_while_the_account_is_on(self):
        self.confirmed()
        self.dead.add("disable")
        code, v = self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "anna"}})
        self.assertEqual((code, self.states()["account"], self.jobs), (200, "failed", {}))
        self.dead.clear()
        self.assertEqual(self.call("annas-pixel", {"key": "account", "what": "retry"})[0], 200)
        self.assertEqual((self.states()["account"], [j["at"] for j in self.jobs.values()]), ("ok", ["carla/%s>anna" % CARLA]))

    def test_skip(self):
        self.confirmed()
        self.assertEqual(self.call("annas-pixel", {"rotate": [], "over": {"cloud@fig": "anna"}})[0], 200)
        self.jobs["j1"]["state"] = "failed"
        self.over()
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "skip"})[0], 200)
        self.assertIn("not handed over", self.ask("/accounts/offboard/carla")[1])

    def test_what_is_refused(self):
        for over in ({"cloud@fig": "dora"}, {"paperless@fig": "anna"}, {"immich@fig": "anna"}, {"cloud@fig": "anna; id"}):
            code, _v = self.call("annas-pixel", {"rotate": [], "over": over})
            self.assertEqual(code, 409 if code == 409 else 400, over)
        self.assertEqual(self.call("annas-pixel", {"rotate": [], "over": ["cloud@fig"]})[0], 400)
        self.assertEqual((self.asked, self.jobs, offboard.Offboarding(self.c).under_way()), ([], {}, []))
        for at, hosts, module in (("carla", ["fig"], "cloud"), ("carla>", ["fig"], "cloud"), ("carla/->a b", ["fig"], "cloud"), ("carla/->anna", [], "cloud"), ("carla/->anna", ["fig"], ""),
                                  ("carla>anna", ["fig"], "cloud"), ("carla/x>anna", ["fig"], "cloud")):         # (whose, by the name alone: nobody knows)
            with self.assertRaises(KiwiError):
                self.c.argv("handover", hosts, at=at, module=module)
        self.assertEqual(self.c.argv("handover", ["fig"], at="carla/%s>anna" % CARLA, module="cloud")[-4:], ["handover", "carla/" + CARLA, "cloud@fig", "anna"])

    def test_apps_that_do_not_answer_stay_in_the_record(self):
        self.confirmed()
        def dead(name):
            raise KiwiError("the apps did not answer in time")
        self.c.handover_look = dead
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, [(x["key"], x["error"]) for x in v["take"]], v["take_error"]),
                         (200, [("cloud@fig", "the apps did not answer in time"), ("git@fig", "the apps did not answer in time")], "the apps did not answer in time"))
        self.assertIn("No answer: look there first", self.ask("/accounts/offboard/carla")[1])
        code, v = self.call("annas-pixel", {"rotate": ["ssh"], "over": {"git@fig": "-"}})       # (Nobody was said for Forgejo: that is an answer)
        self.assertEqual([(s["key"], s["state"], s["error"]) for s in v["record"]["steps"] if s["key"].startswith("over")],
                         [("over:cloud@fig", "failed", "It did not answer: the apps did not answer in time")])
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate"])                 # (the others go on)
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("Files (Nextcloud)", "It did not answer: the apps did not answer in time", ">Retry<", ">Skip"):
            self.assertIn(words, page)
        # Retry asks it again: silent still, then it says what is there, and a person says who takes over
        code, v = self.call("annas-pixel", {"key": "over:cloud@fig", "what": "retry"})
        self.assertEqual((code, self.states()["over:cloud@fig"], len(self.jobs)), (200, "failed", 1))
        whose = []
        self.c.handover_look = lambda name: whose.append(name) or [dict(x) for x in self.look]
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "retry"})[0], 200)
        self.assertEqual(whose, ["carla/" + CARLA])
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("not handed over yet", "212 files", 'name="to"', ">Hand over<", '/accounts/offboard/carla/give'):
            self.assertIn(words, page)
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "give", "to": "dora"})[0], 400)
        self.jobs["j1"]["state"] = "failed"
        code, v = self.call("annas-pixel", {"key": "over:cloud@fig", "what": "give", "to": "anna"})
        s = next(s for s in v["record"]["steps"] if s["key"] == "over:cloud@fig")
        self.assertEqual((s["state"], s["to"], s["why"], "people" in s, self.jobs["j2"]["at"]), ("running", "anna", "To anna: 212 files", False, "carla/%s>anna" % CARLA))
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "give", "to": "ben"})[0], 400)

    def test_an_app_that_was_silent_and_has_nothing_is_done(self):
        for x in self.look:
            x.update(user="", has="", people=[], error="Nextcloud does not run")
        self.assertEqual(self.call("annas-pixel", {"rotate": [], "over": {}})[0], 200)
        read, self.c.fleet_info = self.c.fleet_info, lambda fresh=False: None    # (a closed secret store: nobody can be asked, which is no "nothing")
        code, said = self.call("annas-pixel", {"key": "over:cloud@fig", "what": "retry"})
        self.assertEqual((code, said["error"], self.states()["over:cloud@fig"]), (400, "the network's data could not be read: try again", "failed"))
        self.c.fleet_info = read
        self.look = [dict(self.look[1], user=CARLA, has="", error="")]          # (Nextcloud has no user of hers, Forgejo one without anything)
        for key in ("over:cloud@fig", "over:git@fig"):
            self.call("annas-pixel", {"key": key, "what": "retry"})
        self.assertEqual({k: s for k, s in self.states().items() if k.startswith("over")}, {"over:cloud@fig": "ok", "over:git@fig": "ok"})

    def test_an_app_nobody_was_asked_about_asks(self):
        """In the lab, 30 Dec: Nextcloud did not answer the page, so there was no choice; it did when the offboarding began, and 204 files
        stayed with nobody, without a word."""
        self.confirmed()
        code, v = self.call("annas-pixel", {"rotate": [], "over": {"git@fig": "-"}})
        self.assertEqual((code, self.jobs), (200, {}))
        s, = [s for s in v["record"]["steps"] if s["key"].startswith("over:")]
        self.assertEqual((s["key"], s["state"], s["to"], s["why"], s["people"]), ("over:cloud@fig", "failed", "", "212 files", [["anna", "anna"], ["ben", "ben"]]))
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("not handed over yet", "212 files", ">Hand over<"):
            self.assertIn(words, page)
        out = io.StringIO()
        with mock.patch.object(controlsync, "offboard_api", lambda *a: v), contextlib.redirect_stdout(out):
            cli.main(["control", "offboard", self.c.fleet_path, "carla"])
        self.assertRegex(out.getvalue(), r"over:cloud@fig +open +212 files\. Who takes over\? --mark give=over:cloud@fig --over cloud@fig=anna, or =nobody\n")
        self.assertEqual(self.call("annas-pixel", {"key": "over:cloud@fig", "what": "give", "to": "-"})[0], 200)
        self.assertEqual(self.jobs, {})
        self.assertEqual([r for r in offboard.Offboarding(self.c).under_way() if any(s["state"] == "failed" for s in r["steps"])], [])

    def test_a_choice_for_a_silent_app_begins_nothing(self):
        self.look[1].update(user="", has="", people=[], error="Forgejo does not run")
        self.assertIn("No answer: look there first", self.ask("/accounts/offboard/carla")[1])
        self.asked.clear()
        with self.assertRaisesRegex(KiwiError, "does not answer now: Forgejo does not run. Nothing was begun"):
            offboard.Offboarding(self.c).begin("carla", [], over={"git@fig": "ben"})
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
        # every app's user is off before the first of them hands over, however long that takes
        self.assertEqual([(s["key"], s["to"], s["why"]) for s in v["record"]["steps"] if s["key"].startswith(("over", "off"))],
                         [("off:cloud@fig", "-", "User carla: disabled"), ("off:git@fig", "-", "User carla: disabled"), ("over:cloud@fig", "ben", "To ben: 212 files")])
        self.assertEqual(self.jobs["j1"]["at"], "carla/->-")           # (nobody's account)
        self.jobs["j1"]["state"] = "failed"             # Nextcloud's was not: nothing is handed over there, and that cannot be left out alone
        o = offboard.Offboarding(self.c)
        o.tick()
        self.assertEqual([(j["at"], j["module"]) for j in self.jobs.values()], [("carla/->-", "cloud"), ("carla/->-", "git")])
        self.jobs["j2"]["state"] = "ok"
        o.tick()
        self.assertEqual((len(self.jobs), self.states()["over:cloud@fig"]), (2, "waiting"))
        code, said = self.call("annas-pixel", {"key": "off:cloud@fig", "what": "skip"})
        self.assertEqual((code, said["error"]), (400, "Nothing is handed over while the user can still log in. Skip that first"))
        self.call("annas-pixel", {"key": "off:cloud@fig", "what": "retry"})
        self.jobs["j3"]["state"] = "ok"
        o.tick()
        self.assertEqual(self.jobs["j4"]["at"], "carla/->ben")

    def test_without_accounts_a_silent_app_has_all_three_answers_later(self):
        for to, steps in (("ben", {"off:cloud@fig": "running", "over:cloud@fig": "waiting"}), ("-", {"off:cloud@fig": "running"}), ("", {"over:cloud@fig": "skipped"})):
            with self.subTest(to=to):
                self.setUp()
                self.without_accounts()
                self.look = [dict(self.look[0], user="", has="", people=[], error="Nextcloud does not run")]
                self.call("annas-pixel", {"rotate": [], "over": {}})
                self.look[0].update(user="carla", has="212 files", people=[["ben", "ben"]], error="")
                self.call("annas-pixel", {"key": "over:cloud@fig", "what": "retry"})
                self.assertIn(">Not theirs<", self.ask("/accounts/offboard/carla")[1])
                self.call("annas-pixel", {"key": "over:cloud@fig", "what": "give", "to": to})
                self.assertEqual({k: s for k, s in self.all_states().items() if k.startswith("o")}, steps)

    def all_states(self):
        return {s["key"]: s["state"] for s in next(r for r in offboard.Offboarding(self.c).all() if r["name"] == "carla")["steps"]}

    def test_the_controllers_command_and_its_arguments(self):
        """`control offboard`: every recipient on its own, nothing said twice or left over, the last admin only with --last."""
        sent = []

        def api(_dir, name, body=None, key=None):
            sent.append(body)
            return dict(self.c.offboarding().view("carla"), last_admin=True) if not body else {"name": name, "ended": True}
        self.look[0]["people"] = [["anna", "anna"], ["ben", "ben"], ["cleo", "cleo"], ["dora", "dora"]]

        def kiwi(*words):
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(controlsync, "offboard_api", api), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(["control", "offboard", self.c.fleet_path, "carla", *words])
            return rc, out.getvalue() + err.getvalue()
        rc, said = kiwi()
        self.assertIn("to hand it over: --over cloud@fig=anna, or to ben or cleo (1 more) instead", said)
        self.assertEqual((rc, sent), (0, [{}]))
        for words, why in ((["--over", "cloud@fig=anna,cloud@fig=ben"], "names cloud@fig twice"), (["--over", "cloud@fig=anna,", "git@fig=ben"], "git@fig=ben is no part of it"),
                           (["--over", "cloud@fig=anna", "cloud@fig=ben"], "cloud@fig=ben is no part of it"), (["--over", "cloud@fig="], "cloud@fig names nobody"),
                           (["--over", "cloud@fig"], "cloud@fig names nobody"), (["--over", "=ben"], "names no app")):
            sent.clear()
            rc, said = kiwi("--yes", "--only", "", *words)
            self.assertEqual((rc, sent), (1, []), words)
            self.assertIn(why, said)
        sent.clear()
        kiwi("--yes", "--only", "ssh", "--over", "cloud@fig=anna,git@fig=nobody", "--last")
        kiwi("--mark", "give=over:cloud@fig", "--over", "cloud@fig=ben")
        self.assertEqual(sent, [{}, {"rotate": ["ssh"], "over": {"cloud@fig": "anna", "git@fig": "-"}, "last": True}, {"what": "give", "key": "over:cloud@fig", "to": "ben"}])

    def test_a_switch_that_is_off_rotates_nothing(self):
        """A client that sends a switch's state sends "None" or "no" for one that is off: only on is on."""
        self.confirmed()
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.ask("/accounts/offboard/carla")[1]).group(1)
        for off in "None", "no":
            self.assertEqual(self.ask("/accounts/offboard/carla", {"rotate:seed": off, "rotate:ssh": "yes", "take:cloud@fig": "ben", "csrf": csrf})[0], 303)
            self.assertEqual({k: s for k, s in self.all_states().items() if k in ("ssh", "seed")}, {"ssh": "waiting", "seed": "skipped"})

    def test_what_is_over_at_once_says_so(self):
        """One VPN device and no account: nothing is left before the answer goes out, and the view of somebody who is nobody is no answer."""
        self.without_accounts()
        self.look = []
        for n in ("carlas-pc",):
            self.c.set_person(n, "ben")
        with mock.patch.object(offboard.Offboarding, "begin", lambda o, name, *a, **k: {"name": name, "steps": [], "hand": []}):
            code, v = self.call("annas-pixel", {"rotate": []})
        self.assertEqual((code, v), (200, {"name": "carla", "record": None, "ended": True}))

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
        code, to = self.ask("/accounts/connect", {"name": "fig", "note": "paperless", "csrf": csrf})
        self.assertEqual((code, to.partition("?")[0]), (303, "/accounts"))
        self.assertIn("Single sign-on for Paperless on fig is enabled. Apply that machine now", self.ask(to)[1])
        self.assertEqual([a[0] for a in self.asked if a[0] in ("users", "connect")], ["users", "connect"])
        self.sign_on(carla={}, office={})
        self.asked.clear()
        self.assertEqual(self.ask("/accounts/connect", {"name": "fig", "note": "paperless", "csrf": csrf}), (303, "/accounts/sign-on/fig/paperless"))
        self.assertEqual([a[0] for a in self.asked], ["users"])
        page = self.ask("/accounts/sign-on/fig/paperless")[1]
        for words in ("Users there now", "Which account takes over?", "38 documents", "Then apply fig.", "Paperless&#x27;s own admin", "Emergency", 'name="join:office"'):
            self.assertIn(words.replace("&#x27;", "'"), page.replace("&#x27;", "'").replace("&#39;", "'"))
        self.asked.clear()
        code, to = self.ask("/accounts/sign-on/fig/paperless", {"join:carla": "carla", "join:office": "-", "csrf": csrf})
        said = self.ask(to)[1]                                          # (Kiwi stayed on the form as if nothing had happened: 31 Dec 2026)
        self.assertIn("Single sign-on for Paperless on fig is enabled. Apply that machine now", said)
        self.assertNotIn("starts with a new one", said)                 # (that was just asked)
        self.assertEqual((code, to.partition("?")[0], [a for a in self.asked if a[0] in ("join", "connect")]), (303, "/accounts", [("join", "paperless@fig", "carla=carla", "office=-"), ("connect", "fig", "paperless")]))
        self.assertEqual(self.jobs, {})
        self.asked.clear()                                              # (`accounts join` of a controller: noted here, and not enabled by it)
        req = urllib.request.Request(self.url + "/api/accounts/sign-on/fig/paperless", data=json.dumps({"join": {"carla": "carla"}, "enable": False}).encode(), method="POST", headers={
            "Authorization": "Bearer " + self.c._controller_token("annas-pixel"), "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            self.assertEqual(json.loads(r.read()), {"job": ""})
        self.assertEqual([a for a in self.asked if a[0] in ("join", "connect")], [("join", "paperless@fig", "carla=carla")])
        self.asked.clear()
        for join in ({"join:carla": "dora"}, {"join:admin": "carla"}):      # (an account that is none, a user that is not offered)
            self.ask("/accounts/sign-on/fig/paperless", dict(join, csrf=csrf))
        self.assertEqual({a[0] for a in self.asked}, {"users"})

    def test_from_the_page_to_the_app_itself(self):
        """Enable single sign-on over people who use Paperless already: the page's choice, the note, the end of the apply and the app;
        afterwards the same as a job. The commands are the real ones, the app's scripts too."""
        there = CommandTest()
        self.addCleanup(there.doCleanups)
        there.apps = Apps(own=True)
        there.network("accounts", "cloud", "git", "paperless")
        connects = []
        self.c.accounts = lambda *argv, user="admin": connects.append(argv) or {} if argv[0] == "connect" else there.kiwi(*argv) or {}
        self.c.accounts_read = lambda *a: self.people
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.ask("/accounts/offboard/carla")[1]).group(1)
        self.assertEqual(self.ask("/accounts/connect", {"name": "fig", "note": "paperless", "csrf": csrf}), (303, "/accounts/sign-on/fig/paperless"))
        self.assertIn("38 documents", self.ask("/accounts/sign-on/fig/paperless")[1])
        self.ask("/accounts/sign-on/fig/paperless", {"join:carla": "carla", "join:ben": "-", "csrf": csrf})
        self.assertEqual((len(connects), people.joins(fleet_people(there.dir))), (1, [("paperless@fig", "carla", "carla", CARLA)]))
        self.assertEqual(there.apps.papers["carla"]["id"], "")
        there.apps.connected = True

        def applied():
            args = argparse.Namespace(fleet=there.path, ssh=None)
            cli.joins_now(args, *cli.load(args), {"fig"})
            return 0
        there.kiwi(then=applied)
        self.assertEqual((there.apps.papers["carla"]["id"], there.apps.docs_of("carla"), people.joins(fleet_people(there.dir))), (CARLA, 38, []))
        code, to = self.ask("/accounts/sign-on/fig/paperless", {"join:ben": "ben", "csrf": csrf})
        self.assertEqual((code, to), (303, "/jobs/j1"))
        argv = self.c.argv("handover", ["fig"], module="paperless", at=self.jobs["j1"]["at"])
        there.kiwi(*argv[argv.index("accounts") + 2:])
        self.assertEqual(there.apps.papers["ben"]["id"], BEN)

    def test_a_list_that_is_cut_says_so(self):
        self.sign_on(connected=True, carla={})
        v = dict(self.c.accounts("users", "paperless@fig"), host="fig", app="paperless", admins=["anna"], more=812)
        r = ui.sign_on_place(v)["parts"][0]
        self.assertIn('"812 more"', json.dumps(r))
        self.assertIn("join paperless@fig USER=ACCOUNT", json.dumps(r))
        for x in flat({"parts": [r]}):
            for k in ("title", "sub", "info"):
                for y in x["rows"]:
                    self.assertLessEqual(len(y.get(k) or ""), ui.TEXT_LIMITS[k], y)
        # one that is not listed is not refused for that: the command looks at it
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.ask("/accounts/offboard/carla")[1]).group(1)
        run = self.c.accounts
        for more, asked in ((812, 1), (0, 0)):
            self.c.accounts = lambda *a, user="admin", more=more: dict(run(*a), more=more)
            before = len(self.jobs)
            self.ask("/accounts/sign-on/fig/paperless", {"join:u6000": "carla", "csrf": csrf})
            self.assertEqual(len(self.jobs) - before, asked)

    def test_nobody_can_still_cancel_a_pending_takeover_after_connection(self):
        self.sign_on(connected=True, carla={"noted": "carla"}, office={})
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.ask("/accounts/offboard/carla")[1]).group(1)
        self.ask("/accounts/sign-on/fig/paperless", {"join:carla": "-", "join:office": "-", "csrf": csrf})
        self.assertIn("carla=-", [j["at"] for j in self.jobs.values()])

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

    def test_an_app_that_answers_late_has_its_choice_under_a_title(self):
        """Its row above says "not handed over yet": the choice below it stood there without a word (seen on the phone, 30 Dec 2026)."""
        step = lambda key, title: {"key": key, "title": title, "why": "3 repositories", "state": "failed", "error": "", "job": "", "user": "carla",
                                   "has": "3 repositories", "people": [["anna", "Anna"]]}
        rec = {"name": "carla", "steps": [step("over:git@fig", "Git (Forgejo)"), step("over:cloud@fig", "Files (Nextcloud)")], "hand": []}
        sheets = [p for p in ui.offboard_place({"name": "carla", "display": "", "record": rec})["parts"] if p["kind"] == "sheet"]
        self.assertEqual([[g["title"] for g in p["parts"]] for p in sheets], [["Hand over now"], [""]])

    def test_vaultwarden_has_a_manual_line_even_without_a_listed_site(self):
        import test_people as tp
        h = tp.host("fig", plain=("vault",))
        h.standby_of, h.hostname = "", "fig.home"
        fleet = types.SimpleNamespace(hosts={"fig": h}, dir=self.c.fleet_dir, has_seed=lambda: False, pins=dict,
                                      resolve_path=lambda p: os.path.join(self.c.fleet_dir, p))
        self.c.with_apps = lambda: (fleet, {}, [])
        sites = ["vault.fig.home"]
        self.c.fleet_info = lambda **kw: {"hosts": [{"name": "fig", "modules": ["vault"], "sites": sites}]}
        o = self.c.offboarding()
        self.assertIn("user:fig/vault", [x["key"] for x in o.view("carla")["hand"]])
        os.makedirs(fleet.resolve_path("secrets/accounts"), exist_ok=True)
        with open(cli.accounts_file(fleet, "fig", "vault"), "w") as f:
            json.dump({"client": "vault-fig"}, f)
        v = o.view("carla")
        self.assertEqual(v["take"], [])
        row, = [x for x in v["hand"] if "vault" in x["key"]]
        self.assertEqual((row["key"], row["group"], row["do"]), ("give:vault@fig", "take", "https://vault.fig.home"))
        self.assertIn("Open Vaultwarden", str(ui.takes_over(v)))
        self.assertNotIn("take:vault", str(ui.takes_over(v)))
        sites.clear()
        h.module_settings["vault"]["vault_domain"] = "https://pw.example.org/"
        rec = o.begin("carla", [], "annas-pixel")
        self.assertIn("give:vault@fig", [x["key"] for x in rec["hand"]])
        manual, = [x for x in rec["hand"] if x["key"] == "give:vault@fig"]
        self.assertEqual(manual["do"], "https://pw.example.org")
        self.assertEqual(manual["why"], "Give their organisations a new owner.")
        n = tp.Network(self.c.fleet_dir, [h])
        n.put("fig", "vault", {CARLA: "on"})
        n.accounts = tp.answer(tp.person(CARLA, "carla", off=True))
        o.tick()
        self.assertEqual(self.states()["account"], "begun")
        n.settle()
        fleetstate.change(self.c.fleet_dir, lambda s: s.update(people=n.kept))
        o.tick()
        self.assertEqual((self.states()["account"], n.users("fig", "vault")[CARLA]), ("ok", "off"))
        self.assertFalse(next(x for x in o.under_way("carla")["hand"] if x["key"] == "give:vault@fig")["done"])
        self.assertEqual(self.jobs, {})

    def test_a_user_of_the_apps_own_has_one_line(self):
        """Paperless stood under Users in the apps and once more under By hand, each with a Done of its own (31 Dec 2026)."""
        self.look = [{"key": "paperless@fig", "machine": "fig", "app": "paperless", "title": "Documents (Paperless)", "user": "", "has": "", "own": "carla", "error": "", "people": []}]
        for users, keys in (([("fig", "paperless", "paper.fig.home")], ["user:fig/paperless"]), ([], ["local:paperless@fig"])):
            with mock.patch.object(offboard.Offboarding, "_apps", lambda o, users=users: ([], [], users)):
                hand = [h for h in offboard.Offboarding(self.c).view("carla")["hand"] if "paperless" in h["key"]]
            self.assertEqual([h["key"] for h in hand], keys)
            self.assertIn("ser carla", hand[0]["title"] + hand[0]["why"])       # (whose it is stands in the one that is left)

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
