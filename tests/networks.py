"""Made-up networks for tests that read the control page as a person or a controller (Kiwi) does, each behind a page of
its own on 127.0.0.1:

    first_run()     a network just made on the first-run page: a master and a machine on site, neither installed
    media_made()    the same, and the machine's install media are made: it waits to be started from them
    master_only()   the same, and the master is installed (it does not answer: its name resolves nowhere)
    full()          the made-up network of the drills (madeup.py): every kind of machine, problem, app and device

    with networks.first_run() as net:
        place = net.json("/machines")           # as a controller gets it: {place, said, acts, …}
        body = net.html("/machines")            # as a browser gets it
        answer = net.post("/devices/add", name="phone")         # what comes after a form, as a controller gets it

Nothing real is asked: first_run and media_made ask this checkout's own command line about the network they just made
(its machines' names do not resolve), full() a stand-in that answers from madeup.py.
"""
import contextlib
import json
import os
import re
import sys
import time
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [p for p in (os.path.join(HERE, "drills"), HERE, os.path.join(HERE, "..", "lib")) if p not in sys.path]
import madeup                                                                                               # noqa: E402
import test_kiwiserver as base                                                                              # noqa: E402
from kiwiserver import cli, config                                                                          # noqa: E402

STAND_IN = r'''import json, sys
sys.path.insert(0, %(here)r)
import madeup
what = sys.argv[1] if len(sys.argv) > 1 else ""
if what == "access" and "--porcelain" in sys.argv:
    print(json.dumps(madeup.access(json.loads(%(listed)r))))
elif what in ("roles", "targets") and "--porcelain" in sys.argv:
    # what the program itself knows (roles, modules, their settings): the real CLI's answer, no network, no fleet,
    # so Add machine shows its presets and apps (a preview without them showed an empty Preset, 12 Dec 2026)
    sys.path.insert(0, %(lib)r)
    from kiwiserver import cli
    sys.exit(cli.main(sys.argv[1:]))
elif what == "vps" and sys.argv[2:3] == ["snapshots"]:      # a rented machine's server snapshots, made up
    print(json.dumps([{"name": "kiwi-20261206-0300", "creationTime": "2026-12-06T03:00:12Z", "online": True, "description": "before the update"},
                      {"name": "kiwi-20261213-1400", "creationTime": "2026-12-13T14:00:40Z", "online": True, "description": ""}]))
else:
    print(%(listed)r if what == "list" else %(status)r if what == "status" else "ran " + " ".join(sys.argv[1:]))
'''


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


class Network:
    """One made-up network's page, logged in."""

    def __init__(self, url, cookie, control, csrf=""):
        self.url, self.cookie, self.control, self.csrf = url, cookie, control, csrf

    def _ask(self, path, accept, form=None):
        data = urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None
        req = urllib.request.Request(self.url + path, data=data, headers={"Cookie": self.cookie, "Accept": accept})
        try:
            with urllib.request.build_opener(_Stay).open(req, timeout=60) as r:
                return r.status, r.read().decode("utf-8", "replace"), r.headers.get("content-type") or "", r.headers.get("location") or ""
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode("utf-8", "replace"), e.headers.get("content-type") or "", e.headers.get("location") or ""

    def html(self, path):
        return self._ask(path, "text/html")[1]

    def json(self, path):
        """The place at `path` as a controller gets it, or None where the page is no place (a file, a form of its own)."""
        status, body, kind, where = self._ask(path, "application/json")
        if status == 303:
            return self.json(where) if where.startswith("/") else None
        return json.loads(body) if status == 200 and kind.startswith("application/json") else None

    def post(self, path, **fields):
        """A form sent as a controller sends it: what it is shown then."""
        status, body, kind, where = self._ask(path, "application/json", dict(fields, csrf=self.csrf))
        got = json.loads(body) if body and kind.startswith("application/json") else {}
        if status == 303:                       # (what was done is the `said` of the place it leads to)
            return self.json(where.partition("#")[0]) or {}
        return got or {"error": "%d: %s" % (status, body[:200])}

    def form(self, path, **fields):
        """A form as a browser sends it: (status, body, address it leads to)."""
        status, body, _kind, where = self._ask(path, "text/html", dict(fields, csrf=self.csrf))
        return status, body, where

    def places(self, most=400):
        """Every place a person comes to from Home and the areas, by the buttons and rows that open one: {path: answer}."""
        seen, todo = {}, ["/"] + ["/" + x for x in ("machines", "services", "devices", "accounts", "access", "federation", "backups",
                                                   "recovery", "unlock", "compliance", "controllers", "activity", "settings",
                                                   "modules", "help")]
        while todo and len(seen) < most:
            path = todo.pop(0)
            if path in seen:
                continue
            seen[path] = got = self.json(path)
            if not got or not got.get("place"):
                continue
            for act in (got.get("acts") or {}).values():
                to = (act or {}).get("href") or ""
                if (act or {}).get("type") == "page" and to.startswith("/") and to.partition("#")[0] not in seen:
                    todo.append(to.partition("#")[0])
        return {k: v for k, v in seen.items() if v and v.get("place")}


@contextlib.contextmanager
def _case(cls, name):
    """A test's own page, made and taken down as the test would."""
    with unittest.mock.patch.dict(os.environ, {"KIWI_UI": "shared"}):
        case = cls(name)
        case.setUp()
        try:
            yield case
        finally:
            case.doCleanups()
            case.tearDown()


@contextlib.contextmanager
def first_run(media=False, installed=()):
    with _case(base.TestFirstRunPage, "test_the_machines_are_set_up_from_the_page") as case:
        case.FORM = dict(case.FORM, **{"master_name": "sorbet", "nodes.0.name": "papaya"})      # (else picked at random)
        cookie, csrf = case.made()
        if media:
            name = media if isinstance(media, str) else next(h["name"] for h in case.c.fleet_info()["hosts"] if h["role"] == "node")
            folder = os.path.join(case.c.media_dir(), name)
            os.makedirs(folder, exist_ok=True)
            with open(os.path.join(folder, name + ".iso"), "w") as fh:
                fh.write("install media")
            case.c.fleet_info(fresh=True)
        if installed:
            cli.record_applied(config.Fleet.load(case.c.fleet_path), *installed)
            case.c.fleet_info(fresh=True)
        case.c.refresh_status()
        yield Network(case.url, cookie, case.c, csrf)


def media_made():
    return first_run(media=True)


def master_only():
    return first_run(installed=("sorbet",))


def master_media():
    """The master's install media made: its Next step's install steps."""
    return first_run(media="sorbet")


@contextlib.contextmanager
def full(held=False):
    """`held`: a machine's restart waits for its maintenance window."""
    with _case(base.TestWeb, "test_the_page_changes_its_password_and_replaces_the_keys") as case:
        listed, status = madeup.answers()
        stand_in = os.path.join(case.tmp, "stand-in.py")
        with open(stand_in, "w") as fh:
            fh.write(STAND_IN % {"here": os.path.join(HERE, "drills"), "listed": json.dumps(listed), "status": json.dumps(status),
                                 "lib": os.path.join(HERE, "..", "lib")})
        case.c.kiwi = [sys.executable, stand_in]
        case.ask("/login", {"password": case.PW})
        case.c.refresh_status()
        if held:
            case.c.engine = lambda: {"lychee": {"state": "held", "held": ["reverse-proxy"], "window": "Sunday from 03:30", "whole": True}}
        with open(case.c.health_file, "w") as fh:           # what the status checks would have kept
            json.dump(madeup.health(time.time()), fh)
        net = Network(case.url, case.cookie, case.c)
        net.csrf = (re.search(r'name="csrf" value="([^"]+)"', net.html("/")) or [None, ""])[1]
        yield net
