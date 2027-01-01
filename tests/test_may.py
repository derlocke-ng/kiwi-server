"""Roles of the people who manage a network (backlog 184, step 2; docs/design/controllers.md, Roles). The owner: an
operator starts jobs and updates, changes no settings and no accounts, sees no secrets; a viewer reads only. One table
(lib/kiwiserver/may.py) and one gate before every route (web.py). A wrong rule lets somebody in or locks an admin out:
every route and every job is walked here, in both directions, for every role."""
import io
import json
import os
import re
import shutil
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import backup, cli, clientagent, config, control as controlmod, machineagent, may, store as storemod, ui, util  # noqa: E402

class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


NoRedirect = urllib.request.build_opener(_Stay)
JOB = "20261222-101010-abcdef"          # a job's id, as Control.start makes it
MADE_UP = {"jid": JOB, "rest:path": "Users", "mac": "aa-bb-cc-dd-ee-ff", "kind": "role"}


class WordsTest(unittest.TestCase):
    def test_each_role_has_all_of_the_one_before(self):
        self.assertEqual(may.may("viewer"), ["read"])
        self.assertEqual(may.may("operator"), ["read", "jobs", "updates"])
        self.assertEqual(may.may("admin"), ["read", "jobs", "updates", "settings", "accounts", "controllers", "secrets"])
        self.assertEqual((may.may(""), may.may("root"), may.may(None)), ([], [], []))
        for lower, higher in zip(may.ROLES, may.ROLES[1:]):
            self.assertLess(set(may.may(lower)), set(may.may(higher)))

    def test_what_the_owner_said(self):
        """An operator starts jobs and updates, changes no settings and no accounts, sees no secrets; a viewer reads only."""
        for word in ("settings", "accounts", "controllers", "secrets"):
            self.assertFalse(may.allows("operator", word), word)
            self.assertEqual(may.needs(word), "admin")
        self.assertTrue(may.allows("operator", "jobs") and may.allows("operator", "updates"))
        self.assertFalse(may.allows("viewer", "jobs") or may.allows("viewer", "updates"))
        self.assertEqual((may.needs("read"), may.needs("jobs"), may.needs("updates")), ("viewer", "operator", "operator"))

    def test_two_ways_in_count_as_the_lesser(self):
        self.assertEqual(may.least_of(["admin", "viewer"]), "viewer")
        self.assertEqual(may.least_of(["operator", "admin"]), "operator")
        self.assertEqual(may.least_of(["admin"]), "admin")
        self.assertEqual((may.least_of(["admin", ""]), may.least_of([]), may.least_of(["admin", "root"])), ("", "", ""))

    def test_the_highest_group_gives_the_role(self):
        self.assertEqual(may.role_of_groups(["admins@id.papaya.example", "viewers@id.papaya.example", "games"]), "admin")
        self.assertEqual(may.role_of_groups(["operators", "viewers"]), "operator")
        self.assertEqual(may.role_of_groups(["viewers@id.papaya.example", "tech@id.papaya.example"]), "viewer")
        self.assertEqual((may.role_of_groups(["games", "tech", "idm_admins"]), may.role_of_groups([]), may.role_of_groups(None)), ("", "", ""))

    def test_a_computers_kill_switch_is_enforced_by_admins_only(self):
        """On the page and through the API that Kiwi Server uses (the owner, 28 Dec 2026)."""
        self.assertEqual(may.order_needs("enforce"), "settings")
        self.assertEqual(may.LEAST[may.order_needs("enforce")], "admin")
        self.assertEqual(may.ROUTES[("POST", "/desktops/{name}/{what}")].get("enforce", may.ROUTES[("POST", "/desktops/{name}/{what}")][""]), "settings")

    def test_every_job_and_every_order_has_its_rule(self):
        orders = set(machineagent.ORDERS) | set(clientagent.ORDERS)
        self.assertEqual(may.problems(list(may.ROUTES), controlmod.ACTIONS, orders), [])
        self.assertEqual(may.problems(list(may.ROUTES), list(controlmod.ACTIONS) + ["new-job"], orders), ["no rule for the job new-job"])
        self.assertEqual(may.problems(list(may.ROUTES), controlmod.ACTIONS, orders | {"reinstall"}), ["no rule for the order reinstall"])
        self.assertEqual(may.problems(list(may.ROUTES) + [("POST", "/api/new")], controlmod.ACTIONS, orders), ["no rule for POST /api/new"])

    def test_a_job_by_what_it_does(self):
        # both directions for every action: who may start it, who may not
        operators = {a for a in controlmod.ACTIONS if may.allows("operator", may.job_needs(a))}
        self.assertEqual(operators, {"status", "plan", "apply", "check", "watch", "doctor", "tell-test", "backup", "save", "unlock", "wake",
                                     "reboot", "poweroff", "vps-restart", "vps-snapshot", "mtu", "service", "update", "self-update",
                                     "firmware", "firmware-now"})
        for a in controlmod.ACTIONS:
            self.assertTrue(may.allows("admin", may.job_needs(a)), a)
            self.assertFalse(may.allows("viewer", may.job_needs(a)), a)
        # an apply goes where the network's data says the machine is; to an address the asker names: settings
        self.assertEqual([may.job_needs("apply", at) for at in ("", "192.168.1.30", "203.0.113.66", "x")],
                         ["jobs", "settings", "settings", "settings"])
        # a container: its restart is a job, back to the image before an update is an update's
        self.assertEqual([may.job_needs("service", at) for at in ("restart", "stop", "start", "logs", "go-back", "forget")],
                         ["jobs", "jobs", "jobs", "jobs", "updates", "updates"])
        # a restore brings older data back over what is there (the accounts as they were): an admin's
        self.assertEqual((may.job_needs("restore"), may.job_needs("vps-revert"), may.job_needs("rotate-luks")),
                         ("settings", "settings", "controllers"))
        self.assertIsNone(may.job_needs("no-such-job"))
        # a reboot without "Unlock it too" is the safer act: whoever may reboot (the outside review of 25 Dec 2026, 6.2); with
        # Self-unlock, or anything else named: an admin's
        self.assertEqual([may.job_needs("reboot", at) for at in ("", "no-unlock", "self", "x")], ["jobs", "jobs", "settings", "settings"])
        # Unlock all is Unlock disk for each machine it names: whoever may unlock
        self.assertEqual((may.takes("POST", "/unlock/all"), may.job_needs("unlock")), ("jobs", "jobs"))

    def test_the_place_a_browser_is_shown(self):
        place = ui.refused_place("admin", "operator")
        self.assertEqual((place["parts"][0]["title"], place["parts"][0]["desc"]), ("Needs an admin", "Your role is operator."))
        self.assertEqual(ui.refused_place("viewer")["parts"][0]["desc"], "You have no role.")


def filled(path, what="x"):
    """A route's path with made-up words for its parameters."""
    return re.sub(r"\{([^}]+)\}", lambda m: what if m.group(1) == "what" else MADE_UP.get(m.group(1), "olive"), path)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class GateTest(WebBase):
    """The gate before every route, with the route's own work left out: a twin of the control page whose routes are the
    same paths and methods under the same gate, each answering only that it ran. So every route can be asked as every
    role without doing what it does."""

    def setUp(self):
        super().setUp()
        from fastapi import FastAPI
        from kiwiserver import web
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.app = web.make_app(self.c)
        self.routes = [r for r in self.app.routes if hasattr(r, "dependant")]
        self.gate = self.app.router.dependencies[0].dependency
        twin = FastAPI(dependencies=self.app.router.dependencies, exception_handlers=self.app.exception_handlers)
        for r in self.routes:
            twin.add_api_route(r.path, lambda: {"ran": True}, methods=sorted(r.methods))
        _server, port = serve_app(self, twin, log_level="error")
        self.twin = "http://127.0.0.1:%d" % port
        self.c.store.add("pixel", storemod.keygen(self.c.store.pq())[1])

    def send(self, method, path, headers=None):
        headers = dict({"Cookie": self.cookie, "Accept": "application/json"} if headers is None else headers)
        req = urllib.request.Request(self.twin + path, data=b"" if method != "GET" else None, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def test_every_route_has_a_rule_and_the_gate(self):
        served = [(m, r.path) for r in self.routes for m in r.methods]
        self.assertGreater(len(served), 280)
        self.assertEqual(may.problems(served, controlmod.ACTIONS, set(machineagent.ORDERS) | set(clientagent.ORDERS)), [])
        for r in self.routes:
            self.assertTrue(any(d.call is self.gate for d in r.dependant.dependencies), r.path)
        # nothing is served beside them (FastAPI's own list of the routes was, without a login)
        self.assertEqual([getattr(r, "path", r) for r in self.app.routes if r not in self.routes], [])
        self.assertEqual(self.ask("/openapi.json")[0], 404)

    def walk(self):
        """(method, path asked, the rule it falls under) for every route; a route with a rule by {what}: each of them."""
        for r in self.routes:
            for method in sorted(r.methods - {"HEAD"}):
                rule = may.ROUTES[(method, r.path)]
                for what in (rule if isinstance(rule, dict) else ["x"]):
                    yield method, filled(r.path, what or "x"), may.route_rule(method, r.path, {"what": what})

    def expected(self, rule, role):
        """Whether the gate lets `role` through to a route of this rule, and the least role it names when not."""
        if rule in (may.OPEN, may.SELF, may.WATCH, may.JOB, may.ORDER):
            return True, None       # (the watch: by its own token, test_the_watch; a job, an order: the route, RoutesTest)
        return may.allows(role, rule), may.needs(rule)

    def test_every_route_as_every_role(self):
        counts = {}
        for role in ("admin", "operator", "viewer", ""):
            with mock.patch.object(self.c, "role_of", lambda who, role=role, **kw: role):
                for method, path, rule in self.walk():
                    passes, needs = self.expected(rule, role)
                    status, body = self.send(method, path)
                    if passes:
                        self.assertEqual((status, body), (200, {"ran": True}), "%s %s as %r" % (method, path, role))
                    else:
                        self.assertEqual((status, body), (403, {"error": "role", "needs": needs}), "%s %s as %r" % (method, path, role))
                    counts[role, passes] = counts.get((role, passes), 0) + 1
        self.assertEqual(counts.get(("admin", False)), None)                # an admin is refused nothing
        self.assertGreater(counts["operator", False], 100)
        self.assertGreater(counts["viewer", False], counts["operator", False])
        self.assertGreater(counts["", False], counts["viewer", False])
        self.assertGreater(counts["viewer", True], 100)                     # (what a viewer reads, and what is open)

    def test_nobody_logged_in_gets_the_routes_own_answer(self):
        with mock.patch.object(self.c, "role_of", lambda who, **kw: ""):
            for method, path, _rule in self.walk():
                self.assertEqual(self.send(method, path, {}), (200, {"ran": True}), path)
                self.assertEqual(self.send(method, path, {"Cookie": "kiwi_session=made|up|1|x"})[0], 200, path)
                self.assertEqual(self.send(method, path, {"Authorization": "Bearer made-up"})[0], 200, path)

    def test_a_controller_by_its_token_and_two_ways_in(self):
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel")}
        roles = {"admin": "admin", "pixel": "viewer"}
        with mock.patch.object(self.c, "role_of", lambda who, **kw: roles[who]):
            self.assertEqual(self.send("GET", "/api/machines", token), (200, {"ran": True}))
            self.assertEqual(self.send("POST", "/api/check", token), (403, {"error": "role", "needs": "operator"}))
            self.assertEqual(self.send("GET", "/api/fleet", token), (403, {"error": "role", "needs": "admin"}))
            # the page's login beside it is an admin's: the request counts as the lesser of the two
            both = dict(token, Cookie=self.cookie)
            self.assertEqual(self.send("GET", "/api/fleet", both), (403, {"error": "role", "needs": "admin"}))
            self.assertEqual(self.send("GET", "/api/fleet", {"Cookie": self.cookie}), (200, {"ran": True}))
            roles.update(admin="viewer", pixel="admin")
            self.assertEqual(self.send("GET", "/api/fleet", both), (403, {"error": "role", "needs": "admin"}))
            self.assertEqual(self.send("GET", "/api/fleet", token), (200, {"ran": True}))

    def test_the_watch_by_its_own_token(self):
        watch = {"Authorization": "Bearer " + self.c.watch_token("pixel")}
        for role, said in (("viewer", (200, {"ran": True})), ("admin", (200, {"ran": True})),
                           ("", (403, {"error": "role", "needs": "viewer"}))):
            with mock.patch.object(self.c, "role_of", lambda who, role=role, **kw: role):
                self.assertEqual(self.send("GET", "/api/watch", watch), said, role)
        # (no token, or one that is none: the route's own 401)
        with mock.patch.object(self.c, "role_of", lambda who, **kw: ""):
            self.assertEqual(self.send("GET", "/api/watch", {"Authorization": "Bearer made-up"}), (200, {"ran": True}))

    def test_a_role_that_changed_counts_at_the_next_request(self):
        now = ["admin"]
        with mock.patch.object(self.c, "role_of", lambda who, **kw: now[0]):
            self.assertEqual(self.send("POST", "/api/settings")[0], 200)
            now[0] = "operator"                     # (the same login)
            self.assertEqual(self.send("POST", "/api/settings"), (403, {"error": "role", "needs": "admin"}))
            self.assertEqual(self.send("POST", "/api/check")[0], 200)
            now[0] = "viewer"
            self.assertEqual(self.send("POST", "/api/check"), (403, {"error": "role", "needs": "operator"}))
            now[0] = "admin"
            self.assertEqual(self.send("POST", "/api/settings")[0], 200)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class RoutesTest(WebBase):
    """What a rule leaves to its route, on the control page itself: a job by its action, a secret shown only when asked
    for. And that nothing changed for an admin."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.csrf = self.c.csrf(self.cookie.split("=", 1)[1])
        self.c.store.add("pixel", storemod.keygen(self.c.store.pq())[1])
        self.machine = "papaya"
        self.info = {"hosts": [{"name": n, "hostname": n + ".home", "role": "node", "phase": "applied", "modules": [], "sites": []}
                               for n in ("papaya", "lime")]}
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps(self.info))

    def as_role(self, role):
        return mock.patch.object(self.c, "role_of", lambda who, **kw: role)

    def call(self, method, path, body=None, cookie=False):
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        headers.update({"Cookie": self.cookie} if cookie else {"Authorization": "Bearer " + self.c._controller_token("pixel")})
        req = urllib.request.Request(self.url + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw[:1] in (b"{", b"[") else raw
        except urllib.error.HTTPError as e:
            with e:
                raw = e.read()
                return e.code, json.loads(raw) if raw[:1] in (b"{", b"[") else raw

    def test_no_account_permission_no_inline_creation(self):
        self.c.has_accounts = lambda: True
        self.c.accounts_wait = lambda: ""
        self.c.accounts_read = lambda *a: []
        self.c.accounts = mock.Mock()
        self.c.add_one = mock.Mock()
        # Even if the caller can add devices, making an account needs its own permission.
        allows = may.allows
        with mock.patch.object(may, "allows", lambda r, word: word != "accounts" and allows(r, word)):
            self.assertNotIn("New account…", self.ask("/add?kind=phone")[1])
            self.assertNotIn("New account…", self.ask("/controllers/add")[1])
            got = self.call("GET", "/api/add")[1]
            self.assertFalse(got.get("new_account"))
            self.assertNotIn("New account…", str(got))
            for path in ("/api/add", "/api/invite", "/api/accounts"):
                self.refused(self.call("POST", path, dict(kind="phone", name="phone", new_account="ben", op="create")), "admin")
            self.refused(self.call("GET", "/accounts/display/anna"), "admin")
        self.c.accounts.assert_not_called()
        self.c.add_one.assert_not_called()

    def test_every_route_that_asks_by_itself_is_walked_here(self):
        """A rule that leaves the asking to its route (a job by its action, an order): a new such route fails here until
        the tests below ask it as every role."""
        left = sorted(k for k, rule in may.ROUTES.items() if rule in (may.JOB, may.ORDER))
        self.assertEqual(left, [("POST", "/api/jobs"), ("POST", "/api/jobs/{jid}/again"), ("POST", "/api/jobs/{jid}/stop"),
                                ("POST", "/api/orders"), ("POST", "/jobs/{jid}/again"), ("POST", "/jobs/{jid}/stop"),
                                ("POST", "/run"), ("POST", "/run-many")])

    def refused(self, answer, needs):
        self.assertEqual(answer, (403, {"error": "role", "needs": needs}))

    def test_every_job_as_every_role_on_the_page_and_the_api(self):
        started = []

        def start(action, hosts=(), user="admin", **kw):
            started.append((action, user))
            return JOB
        with mock.patch.object(self.c, "start", start), mock.patch.object(self.c, "desk_media", lambda name, who: JOB):
            for role in may.ROLES:
                for action in controlmod.ACTIONS:
                    names = [] if action in controlmod.WHOLE else [self.machine]        # (a network's action names no machine)
                    ats = [{"*": "192.168.1.30"}.get(k, k) for k in may.JOBS[action]] + ["restart"] if isinstance(may.JOBS[action], dict) else [""]
                    if action in ("erase", "export"):
                        ats.append("dora")
                    for at in ats:
                        word = may.job_needs(action, at)
                        with self.as_role(role):
                            del started[:]
                            form = dict({"action": action, "at": at, "csrf": self.csrf}, **({"host": names[0]} if names else {}))
                            body = {"action": action, "hosts": names, "at": at}
                            if action == "remove-left":
                                form["confirmed"], body["confirmed"] = "1", True
                            if action == "peer-remove":
                                form["peer_confirmed"], body["confirmed"] = "1", True
                            page = self.ask("/run", form)
                            api = self.call("POST", "/api/jobs", body)
                        if may.allows(role, word):
                            if action == "export":     # (its password shown once, then Open job)
                                self.assertEqual(page[0], 200)
                                self.assertIn('href="/jobs/%s"' % JOB, page[1])
                            else:
                                self.assertEqual(page, (303, "/jobs/" + JOB), "%s %s as %s" % (action, at, role))
                            self.assertNotEqual(api[0], 403, "%s %s as %s" % (action, at, role))
                            self.assertIn((action, "admin"), started)
                        else:
                            self.assertEqual(page[0], 403, "%s %s as %s" % (action, at, role))
                            self.assertIn("Needs %s" % ui.ROLE_WORDS[may.needs(word)], page[1])
                            self.refused(api, may.needs(word))
                            self.assertEqual(started, [], "%s %s as %s" % (action, at, role))

    def test_old_app_folders_need_one_admin_confirmation(self):
        from kiwiserver import volumeleft
        path = "/var/lib/docker/volumes/paste_data.left-2026-12-29T101122Z"
        folders = [{"path": path, "id": "1:2:3", "kib": 2048}]
        seen = volumeleft.seen(self.machine, folders)
        status = {"hosts": [{"host": self.machine, "state": "ok", "ok": True, "facts": {"volume_left": folders}}]}
        self.enterContext(mock.patch.object(self.c, "status", lambda: status))
        form = {"action": "remove-left", "at": seen, "host": self.machine, "csrf": self.csrf}
        body = {"action": "remove-left", "at": seen, "hosts": [self.machine]}
        with mock.patch.object(self.c, "fleet_info", lambda fresh=False: self.info), mock.patch.object(self.c, "look"):
            for role in may.ROLES:
                with self.as_role(role):
                    code, html = self.ask("/hosts/%s?look=shared" % self.machine)
                    self.assertEqual(code, 200)
                    self.assertIn(path, html)
                    self.assertEqual('value="remove-left"' in html, role == "admin")
                    if role == "admin":
                        self.assertEqual(html.count("Remove the old app data on %s?" % self.machine), 1)
                        self.assertIn('name="at" value="%s"' % seen, html)
            with self.as_role("admin"), mock.patch.object(self.c, "start", return_value=JOB) as start:
                self.ask("/run", form)
                self.ask("/run", dict(form, csrf="bad", confirmed="1"))
                self.assertEqual(self.call("POST", "/api/jobs", dict(body, confirmed="false"))[0], 400)
                start.assert_not_called()
                self.assertEqual(self.ask("/run", dict(form, confirmed="1")), (303, "/jobs/" + JOB))
                self.assertEqual(start.call_args.kwargs["at"], seen)

    def test_only_an_admin_can_confirm_one_unknown_vpn_peer_and_the_job_records_who(self):
        self.assertIn("peer-remove", controlmod.ACTIONS)
        self.assertEqual(may.job_needs("peer-remove", ""), "settings")
        key = "abcdefgh" + "A" * 34 + "E="
        self.info["hosts"][0]["role"] = "master"
        peer = {"key": key, "address": "10.10.3.4", "handshake": 0}
        status = {"hosts": [{"host": self.machine, "state": "ok", "ok": True, "facts": {"unknown_peers": [peer]}}]}
        self.enterContext(mock.patch.object(self.c, "status", lambda: json.loads(json.dumps(status))))
        form = {"action": "peer-remove", "at": key, "host": self.machine, "csrf": self.csrf}
        body = {"action": "peer-remove", "at": key, "hosts": [self.machine]}
        with mock.patch.object(self.c, "fleet_info", lambda fresh=False: self.info), mock.patch.object(self.c, "look"):
            for role in may.ROLES:
                with self.as_role(role):
                    code, html = self.ask("/hosts/%s?look=shared" % self.machine)
                    self.assertEqual(code, 200)
                    self.assertTrue("10.10.3.4" in html, role)
                    self.assertEqual('value="peer-remove"' in html, role == "admin")
                    got = self.call("GET", "/api/status")[1]["hosts"][0]["facts"]["unknown_peers"][0]
                    seen = self.call("GET", "/api/machines/" + self.machine)[1]["status"]["facts"]["unknown_peers"][0]
                    for item in (got, seen):
                        self.assertEqual(item.get("remove", True), role == "admin")
                        self.assertEqual(item["key"], key if role == "admin" else key[:8])
            with self.as_role("admin"):
                self.assertTrue("Remove VPN peer abcdefgh from papaya?" in html)
                self.assertTrue('name="at" value="%s"' % key in html)
                with mock.patch.object(self.c, "start") as start:
                    self.ask("/run", form)
                    self.ask("/run", dict(form, csrf="bad", peer_confirmed="1"))
                    self.assertEqual(self.call("POST", "/api/jobs", body)[0], 400)
                    self.assertEqual(self.call("POST", "/api/jobs", dict(body, confirmed="false"))[0], 400)
                    start.assert_not_called()
                for bad in (dict(body, at=key[:8]), dict(body, hosts=["a", "b"])):
                    self.assertEqual(self.call("POST", "/api/jobs", dict(bad, confirmed=True))[0], 400)
                start = self.c.start
                with mock.patch.object(self.c, "_run") as run, mock.patch.object(self.c, "start", lambda *a, **kw: start(*a, wait=True, **kw)):
                    code, job = self.call("POST", "/api/jobs", dict(body, confirmed=True))
                self.assertEqual(code, 200, job)
                self.assertEqual(run.call_args.args[1][-4:], [self.machine, "--remove-peer", key, "--yes"])
                line = next(e for e in self.c.audit_tail(20) if e["what"] == "peer-remove")
                self.assertEqual((line["user"], line["hosts"], line["key"], line["job"]), ("pixel", [self.machine], key, job["job"]))
                self.assertIsNone(self.c.retry(dict(self.c.job(job["job"]), state="failed")))

    def test_several_machines_and_the_ticked_desktops(self):
        ordered = []
        with mock.patch.object(self.c, "start", lambda action, hosts=(), user="admin", **kw: JOB), \
                mock.patch.object(self.c, "order", lambda name, what, target="", user="control": ordered.append(what) or {"id": "1"}):
            form = lambda action: urllib.parse.urlencode({"action": action, "host": self.machine, "desk": "office-pc", "csrf": self.csrf})  # noqa: E731
            for action, word in (("apply", "jobs"), ("status", "jobs"), ("plan", "jobs"), ("update", "updates"),
                                 ("desk-update", "updates"), ("desk-profile", "jobs"), ("desk-restart", "jobs")):
                for role in may.ROLES:
                    with self.as_role(role):
                        status, said = self.raw_post("/run-many", form(action))
                    self.assertEqual(status == 403, not may.allows(role, word), "%s as %s" % (action, role))
            # an order through the API, and a desktop's page
            for what, word in (("restart", "jobs"), ("update", "updates"), ("held", "updates"), ("again", "jobs")):
                for role in may.ROLES:
                    with self.as_role(role):
                        del ordered[:]
                        got = self.call("POST", "/api/orders", {"host": self.machine, "what": what, "target": "kn-vault"})
                    if may.allows(role, word):
                        self.assertEqual((got[0], ordered), (200, [what]), "%s as %s" % (what, role))
                    else:
                        self.refused(got, may.needs(word))
                        self.assertEqual(ordered, [])
            for what, word in (("update", "updates"), ("restart", "jobs"), ("profile", "jobs"), ("remove", "settings"), ("join", "settings")):
                for role in may.ROLES:
                    with self.as_role(role), mock.patch.object(self.c, "remove_computer", lambda *a: None), \
                            mock.patch.object(self.c, "client_invite", lambda *a, **kw: ("", "", "code")):
                        status, _said = self.raw_post("/desktops/office-pc/" + what, urllib.parse.urlencode({"csrf": self.csrf}))
                    self.assertEqual(status == 403, not may.allows(role, word), "%s as %s" % (what, role))

    def raw_post(self, path, data):
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        req = urllib.request.Request(self.url + path, data=data.encode(), headers={"Cookie": self.cookie, "Origin": "null"})
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()

    def test_a_jobs_stop_and_retry_take_what_starting_it_takes(self):
        jobs = {JOB: {"id": JOB, "action": "rotate-seed", "hosts": [], "state": "running", "ask": {}},
                JOB[:-1] + "0": {"id": JOB[:-1] + "0", "action": "apply", "hosts": [self.machine], "state": "failed", "ask": {}},
                JOB[:-1] + "1": {"id": JOB[:-1] + "1", "action": "service", "hosts": [self.machine], "state": "failed", "ask": {"at": "go-back"}},
                JOB[:-1] + "2": {"id": JOB[:-1] + "2", "action": "apply", "hosts": [self.machine], "state": "failed", "ask": {"at": "192.168.1.30"}},
                JOB[:-1] + "3": {"id": JOB[:-1] + "3", "action": "apply", "hosts": [self.machine], "state": "waiting", "ask": {"module": "without-backup:app"}}}
        done = []
        with mock.patch.object(self.c, "job", lambda jid: jobs.get(jid)), \
                mock.patch.object(self.c, "stop", lambda jid, user="admin": done.append(("stop", jid)) or True), \
                mock.patch.object(self.c, "again", lambda jid, user="admin", skip=False: done.append(("again", jid)) or JOB):
            for jid, word in ((JOB, "controllers"), (JOB[:-1] + "0", "jobs"), (JOB[:-1] + "1", "updates"),
                              (JOB[:-1] + "2", "settings"), (JOB[:-1] + "3", "settings")):
                for role in may.ROLES:
                    with self.as_role(role):
                        del done[:]
                        got = [self.call("POST", "/api/jobs/%s/stop" % jid, {}), self.call("POST", "/api/jobs/%s/again" % jid, {}),
                               self.ask("/jobs/%s/stop" % jid, {"csrf": self.csrf}), self.ask("/jobs/%s/again" % jid, {"csrf": self.csrf})]
                    if may.allows(role, word):
                        self.assertEqual([g[0] for g in got], [200, 200, 303, 303], "%s as %s" % (jid, role))
                        self.assertEqual(done, [("stop", jid), ("again", jid)] * 2)
                    else:
                        self.assertEqual([g[0] for g in got], [403] * 4, "%s as %s" % (jid, role))
                        self.refused(got[0], may.needs(word))
                        self.refused(got[1], may.needs(word))
                        self.assertEqual(done, [])

    def test_stop_is_offered_only_to_who_may_apply_with_that_answer(self):
        self.info["hosts"][0]["modules"] = ["app"]
        with mock.patch.object(threading.Thread, "start"), mock.patch.object(self.c, "fleet_info", return_value=self.info):
            jid = self.c.start("apply", [self.machine], module="without-backup:app")
        for role in may.ROLES:
            with self.as_role(role), self.subTest(role=role):
                queue = self.call("GET", "/api/activity")[1]["queue"]
                jobs = self.call("GET", "/api/jobs")[1]["queue"]
                page = self.ask("/jobs/" + jid)[1]
                self.assertEqual((queue[0].get("can_stop", True), jobs[0].get("can_stop", True), 'id="stop"' in page),
                                 (role == "admin",) * 3)

    def test_a_jobs_log_is_for_who_may_start_jobs(self):
        """What a machine printed: a viewer sees how a job ended, not its log."""
        job = {"id": JOB, "action": "apply", "hosts": [self.machine], "user": "admin", "state": "ok", "started": 1, "ended": 2, "rc": 0}
        with mock.patch.object(self.c, "job", lambda jid: dict(job) if jid == JOB else None), \
                mock.patch.object(self.c, "log", lambda jid, offset=0: ("the machine said so\n", 20)), \
                mock.patch.object(self.c, "retry", lambda j: None):
            for role in may.ROLES:
                with self.as_role(role):
                    state = self.call("GET", "/api/jobs/" + JOB)
                    page = self.ask("/jobs/" + JOB)
                    log = self.call("GET", "/api/jobs/%s/log" % JOB)
                    text = self.call("GET", "/api/jobs/%s/log?text=1" % JOB)
                self.assertEqual((state[0], state[1]["state"], page[0]), (200, "ok", 200), role)
                self.assertEqual("/log?" in page[1], role != "viewer", role)         # (a viewer's page does not ask for it)
                self.assertNotIn("the machine said so", page[1])
                if role == "viewer":
                    self.refused(log, "operator")
                    self.refused(text, "operator")
                else:
                    self.assertEqual((log[0], log[1]["text"], text), (200, "the machine said so\n", (200, b"the machine said so\n")), role)

    def test_retry_is_offered_to_who_may_start_the_job(self):
        for action, ask, least in (("apply", {}, "operator"), ("remove", {}, "admin"), ("apply", {"module": "data-from:app:docker"}, "admin")):
            job = {"id": JOB, "action": action, "ask": ask, "hosts": [self.machine], "user": "admin", "state": "failed", "started": 1, "ended": 2, "rc": 1}
            with mock.patch.object(self.c, "job", lambda jid: dict(job) if jid == JOB else None), \
                    mock.patch.object(self.c, "retry", lambda j: {"ask": "", "skip": False}):
                for role in may.ROLES:
                    with self.as_role(role):
                        got, page = self.call("GET", "/api/jobs/" + JOB)[1], self.ask("/jobs/" + JOB)[1]
                    yes = may.ROLES.index(role) >= may.ROLES.index(least)
                    self.assertEqual((bool(got["retry"]), "/jobs/%s/again" % JOB in page), (yes, yes), (action, role))

    def test_what_a_button_does_is_refused_like_the_button(self):
        for role, least in (("viewer", "operator"), ("operator", None), ("admin", None)):
            with self.as_role(role):
                got = self.call("POST", "/api/act", {"do": "machine:reboot:" + self.machine})
                away = self.call("POST", "/api/act", {"do": "machine:remove:" + self.machine})
                areas = self.call("GET", "/api/areas")[1]
            self.refused(got, least) if least else self.assertEqual((got[0], got[1]["type"]), (200, "job"), role)
            self.refused(away, "admin") if role != "admin" else self.assertEqual(away[0], 200)
            tos = [a["to"] for a in areas["nav"]]
            self.assertIn("/machines", tos)
            self.assertEqual(("/accounts" in tos, bool(areas["add"])), (role == "admin",) * 2, role)
            with self.as_role(role):        # (Overview's shortcuts as Kiwi is sent them; the page leaves the same ones out: uihtml)
                home = [x["title"] for x in self.call("GET", "/api/home")[1]["shortcuts"]]
            self.assertEqual(("Add device" in home, "Update network" in home, "Machines" in home), (role == "admin", role != "viewer", True), role)
            keys = [m["key"] for m in areas["machine_menu"]]
            self.assertEqual(("reboot" in keys, "remove" in keys, "luks" in keys), (role != "viewer", role == "admin", role == "admin"), role)

    def test_the_event_stream_ends_with_the_role(self):
        with self.as_role("viewer"):
            r = urllib.request.urlopen(urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": self.cookie}), timeout=30)
            self.assertIn(b"event: change", r.readline())
        with r, mock.patch.object(self.c, "role_of", lambda who, **kw: ""), mock.patch.object(self.c, "changes", lambda: "another"):
            said = b""
            for _ in range(20):
                said += r.readline()
                if b"gone" in said:
                    break
        self.assertIn(b"event: gone", said)
        self.assertNotIn(b"another", said)

    def test_a_secret_read_again_is_one_entry(self):
        said = lambda: [(a["user"], a["what"]) for a in self.c.audit_tail(50) if a["what"] == "VPN configuration shown"]    # noqa: E731
        for _ in range(3):
            self.c.shown("pixel", "sum1", "VPN configuration shown", device="annas-phone")
        self.c.shown("pixel", "sum2", "VPN configuration shown", device="annas-phone")
        self.c.shown("other", "sum2", "VPN configuration shown", device="annas-phone")
        self.assertEqual(sorted(said()), [("other", "VPN configuration shown")] + [("pixel", "VPN configuration shown")] * 2)

    def test_a_password_change_that_was_cut_off_is_shown_with_the_one_before(self):
        import copy
        from kiwiserver import logins, luks, unlock
        fleet = config.Fleet.load(self.c.fleet_path)            # (the page's machine is a stand-in's: into the fleet file's words)
        h = fleet.hosts[self.machine] = copy.copy(next(iter(fleet.hosts.values())))
        h.name = self.machine
        self.enterContext(mock.patch.object(config.Fleet, "load", lambda *a, **kw: fleet))
        util.make_folder(os.path.dirname(luks.key_file(h)))
        util.write_text(luks._path(h.fleet, h.name, "renew"), "new-one-of-it", 0o600)
        with mock.patch.object(unlock, "_way", lambda h: "console"):
            self.assertEqual(self.c.machine_passwords(self.machine), [])         # (none known before it: nobody can say what it is)
            util.write_text(luks.key_file(h), "one-before-it", 0o600)
            self.assertEqual((self.c.machine_password(self.machine), self.c.machine_passwords(self.machine)),
                             ("one-before-it", ["one-before-it", "new-one-of-it"]))
            body = self.ask("/hosts/%s?look=shared&show=luks" % self.machine)[1]
            self.assertLess(body.index("one-before-it"), body.index("new-one-of-it"))
            self.assertIn(logins.PENDING, body)
            self.assertNotIn("new-one-of-it", self.ask("/hosts/%s?look=shared" % self.machine)[1])
            shown = self.call("GET", "/api/hosts/%s/luks-password" % self.machine)[-1]
            self.assertIn("new-one-of-it", json.dumps(shown))
            os.remove(luks._path(h.fleet, h.name, "renew"))
            self.assertEqual(self.c.machine_passwords(self.machine), ["one-before-it"])

    def test_a_machines_logins_are_an_admins(self):
        """Whose each is and every password (backlog 742): nobody else gets the page, the list or one of them, and no row says that there are any."""
        login = {"key": "files.cloud", "module": "cloud", "label": "Files (Nextcloud)", "address": "https://cloud.papaya.home", "user": "admin", "note": "",
                 "has_password": True, "kind": "emergency", "sso": True, "who": "admins", "changed": False}
        for h in self.info["hosts"]:
            h.update(sites=["cloud.papaya.home"], logins=[login])
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps(self.info))
        rows = ("/services", "/services?look=classic", "/hosts/papaya?tab=services", "/hosts/papaya?tab=services&look=classic", "/api/services", "/find?q=logins")
        ways = ["/hosts/papaya/logins", "/hosts/papaya/logins?show=files.cloud"] + [
            "/api/%s/papaya/logins%s" % (kind, one) for kind in ("hosts", "machines") for one in ("", "/files.cloud")]

        def said(path):
            status, body = self.ask(path)
            self.assertEqual(status, 200, path)
            return [w for w in ("/hosts/papaya/logins", "logins:papaya", ">Logins<", "Logins of papaya", '"logins":true') if w in body]
        with mock.patch.object(self.c, "logins", lambda name: [dict(login, password="made-up-word")]):
            for who in ("operator", "viewer"):
                with self.as_role(who):
                    for path in ways:
                        self.refused(self.call("GET", path), "admin")
                    self.refused(self.call("POST", "/hosts/papaya/logins", {}), "admin")
                    self.assertEqual({p: said(p) for p in rows}, dict.fromkeys(rows, []), who)
            self.assertEqual([e["what"] for e in self.c.audit_tail(9) if "shown" in e["what"]], [])
            with self.as_role("admin"):
                self.assertEqual([p for p in rows if not said(p)], [])
                for path in ways:
                    self.assertEqual(self.call("GET", path)[0], 200, path)
                self.assertNotIn("made-up-word", json.dumps(self.call("GET", ways[2])[-1]))

    def test_a_secret_shown_only_when_asked_for(self):
        shown = lambda: [e["what"] for e in self.c.audit_tail(4) if "shown" in e["what"] or "fetched" in e["what"]]  # noqa: E731
        with mock.patch.object(self.c, "machine_password", lambda name: "luks-of-" + name), \
                mock.patch.object(self.c, "vps_server", lambda name: {"rescue_password": True, "snapshots": []}), \
                mock.patch.object(self.c, "rescue_password", lambda name: "rescue-of-" + name), \
                mock.patch.object(self.c, "device_info", lambda name: {"name": name, "config": "[Interface]", "vpn_next": None, "sum": "1"}), \
                mock.patch.object(self.c, "note_phone", lambda *a: None):
            for role in ("operator", "viewer"):
                with self.as_role(role):
                    # its page, and the same page asked for its LUKS password
                    status, body = self.ask("/hosts/%s?look=shared" % self.machine)
                    self.assertEqual(status, 200)
                    self.assertNotIn("luks-of-", body)
                    status, body = self.ask("/hosts/%s?look=shared&show=luks" % self.machine)
                    self.assertEqual(status, 403)
                    self.assertNotIn("luks-of-", body)
                    self.assertIn("Needs an admin", body)
                    self.refused(self.call("GET", "/hosts/%s?show=luks" % self.machine), "admin")
                    self.refused(self.call("GET", "/api/hosts/%s/luks-password" % self.machine), "admin")
                    # its server at the hosting provider, and its rescue password
                    self.assertEqual(self.ask("/hosts/%s/server" % self.machine)[0], 200)
                    status, body = self.ask("/hosts/%s/server?show=rescue" % self.machine)
                    self.assertEqual(status, 403)
                    self.assertNotIn("rescue-of-", body)
                    self.refused(self.call("GET", "/api/hosts/%s/rescue-password" % self.machine), "admin")
                    # install media: what there is, never the file
                    self.assertEqual(self.call("GET", "/api/machines/%s/media?info=1" % self.machine)[0], 200)
                    self.refused(self.call("GET", "/api/machines/%s/media" % self.machine), "admin")
                    self.refused(self.call("GET", "/hosts/%s/media" % self.machine, cookie=True), "admin")
                    # a device's VPN configuration: its keys are in it
                    self.refused(self.call("GET", "/api/devices/annas-phone"), "admin")
                    self.refused(self.call("GET", "/api/devices/pixel"), "admin")
                    # the network's data, its backup, the unlock kit, a certificate for SSH
                    self.refused(self.call("GET", "/api/fleet"), "admin")
                    self.refused(self.call("GET", "/backups/network.tar", cookie=True), "admin")
                    self.refused(self.call("GET", "/api/unlock/kit"), "admin")
                    self.refused(self.call("POST", "/api/sshca/sign", {"public_key": "ssh-ed25519 AAAA"}), "admin")
            self.assertEqual(shown(), [])                   # nothing was shown, so the audit log has nothing of it
            with self.as_role("admin"):
                status, body = self.ask("/hosts/%s?look=shared&show=luks" % self.machine)
                self.assertEqual(status, 200)
                self.assertIn("luks-of-" + self.machine, body)
                self.assertIn("rescue-of-", self.ask("/hosts/%s/server?show=rescue" % self.machine)[1])
                self.assertEqual(self.call("GET", "/api/devices/annas-phone")[0], 200)
                self.assertEqual(self.call("GET", "/api/fleet")[0], 200)
            self.assertEqual(sorted(shown()), ["LUKS password shown", "VPN configuration shown", "fetched the fleet", "rescue password shown"])

    def test_a_desktops_page_without_its_luks_password(self):
        """A desktop's page has its LUKS password in its Overview, in both looks: only for who may see secrets."""
        with open(self.f.path, "a") as f:
            f.write("clients:\n  office-pc: {kind: desktop}\n")
        with mock.patch.object(self.c, "desk_password", lambda name: "luks-of-" + name), \
                mock.patch.object(self.c, "desk_luks", lambda name: ("luks-of-" + name, True)):
            for role in may.ROLES:
                with self.as_role(role):
                    pages = [self.ask("/desktops/office-pc?look=%s" % look) for look in ("classic", "shared")]
                    shown = len([a for a in self.c.audit_tail(200) if a["what"] == "LUKS password shown"])
                    asked = [self.ask("/desktops/office-pc?show=luks&look=%s" % look) for look in ("classic", "shared")]
                    place = self.call("GET", "/desktops/office-pc")
                for status, body in pages:              # (a link to it, for who may see it)
                    self.assertEqual((status, "luks-of-office-pc" in body, "show=luks" in body), (200, False, role == "admin"), role)
                for status, body in asked:
                    self.assertEqual((status, "luks-of-office-pc" in body), (200, role == "admin"), role)
                self.assertEqual(len([a for a in self.c.audit_tail(200) if a["what"] == "LUKS password shown"]) - shown,
                                 2 if role == "admin" else 0, role)
                self.assertEqual((place[0], "luks-of-office-pc" in json.dumps(place[1])), (200, False), role)   # (a controller asks for it)

    def test_no_secret_on_anything_a_viewer_or_an_operator_reads(self):
        """Every route of the rule `read`, in both looks and as a controller draws it, with each thing the control node
        could show marked: none of the marks is in any answer (the owner: a viewer reads only, no secrets)."""
        import contextlib
        with open(self.f.path, "a") as f:
            f.write("clients:\n  office-pc: {kind: desktop}\n")
        info = dict(self.info, module_sources=[{"name": "own", "url": "https://MARK-source@git.example/own.git", "path": "/x"}])
        info["hosts"] = [dict(info["hosts"][0], games=[{"server": "world", "password": "MARK-game"}], provider="netcup")] + info["hosts"][1:]
        marked = {"machine_password": lambda name: "MARK-luks", "desk_password": lambda name: "MARK-desk",
                  "desk_luks": lambda name: ("MARK-desk-luks", True), "rescue_password": lambda name: "MARK-rescue",
                  "logins": lambda name: [{"module": "vault", "label": "Vault", "address": "https://vault.x", "password": "MARK-login"}],
                  "device_config": lambda name: "[Interface]\nPrivateKey = MARK-device\n",
                  "device_info": lambda name: {"name": name, "config": "MARK-device-info", "vpn_next": None},
                  "export": lambda: ("rev", {"secrets.age": b"MARK-fleet"}), "network_copy": lambda u: ("net.tar", b"MARK-copy"),
                  "unlock_kit": lambda who, address: (b"MARK-kit", "sum"),
                  "first_admin": lambda: {"name": "anna", "link": "https://id.x/ui/reset?token=MARK-link", "until": 9e12},
                  "vps_server": lambda name: {"rescue_password": True, "snapshots": []},
                  "fleet_info": lambda fresh=False: info}
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel"), "Accept": "application/json"}

        def fetch(path, headers):
            req = urllib.request.Request(self.url + path, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.read()
        asked = answered = 0
        with contextlib.ExitStack() as stack:
            for name, made in marked.items():
                stack.enter_context(mock.patch.object(self.c, name, made))
            for role in ("viewer", "operator", "admin"):
                seen = set()
                with self.as_role(role):
                    for (method, path), rule in sorted(may.ROUTES.items()):
                        if method != "GET" or rule != "read" or path == "/api/v1/events":       # (a stream of marks: it never ends)
                            continue
                        name = "office-pc" if "desktops" in path else "partner" if "federation" in path else "papaya"
                        url = re.sub(r"\{[^}]+\}", lambda m: JOB if m.group(0) == "{jid}" else name, path)
                        more = ["?show=luks", "?show=rescue", "?tab=services", "?tab=backups", "?tab=history", "?tab=settings", "?info=1"] \
                            if "{name}" in path and role != "admin" else ["?show=luks"] if path == "/desktops/{name}" else []
                        for q in [""] + more:
                            ways = [(token, "")] if path.startswith("/api/") else [({"Cookie": self.cookie}, "look=shared"), (token, "")]
                            if not path.startswith("/api/") and (not q or role == "admin"):
                                ways.append(({"Cookie": self.cookie}, "look=classic"))
                            for way, look in ways:
                                look = ("&" if q else "?") + look if look else ""
                                status, body = fetch(url + q + look, way)
                                asked += 1
                                answered += status == 200
                                found = sorted(set(re.findall(rb"MARK-[a-z-]+", body)))
                                if role == "admin":
                                    seen.update(found)
                                else:
                                    self.assertEqual(found, [], "%s %s%s%s as %s" % (method, url, q, look, role))
                if role == "admin":         # the marks are where an admin reads them: this test would see one
                    self.assertLessEqual({b"MARK-desk", b"MARK-desk-luks", b"MARK-game", b"MARK-source"}, seen)
        self.assertGreater(answered, 150)

    def test_the_machines_list_without_a_game_servers_password(self):
        info = dict(self.info, module_sources=[{"name": "own", "url": "https://token@git.example/own.git", "path": "/x"}])
        info["hosts"] = [dict(info["hosts"][0], games=[{"server": "world", "password": "join-me"}])] + info["hosts"][1:]
        with mock.patch.object(self.c, "fleet_info", lambda fresh=False: info):
            for role, password in (("viewer", ""), ("operator", ""), ("admin", "join-me")):
                with self.as_role(role):
                    status, got = self.call("GET", "/api/machines")
                    one = self.call("GET", "/api/machines/" + self.machine)[1]
                self.assertEqual((status, got["hosts"][0]["games"][0]["password"]), (200, password), role)
                self.assertEqual(one["machine"]["games"][0]["password"], password, role)
                self.assertEqual("module_sources" in got, role == "admin")

    def test_the_page_says_it_to_a_browser(self):
        with self.as_role("viewer"):
            status, body = self.ask("/settings")
            self.assertEqual(status, 403)
            self.assertIn("Needs an admin", body)
            self.assertIn("Your role is viewer.", body)
            self.assertEqual(self.ask("/")[0], 200)
            self.assertEqual(self.ask("/refresh", {"csrf": self.csrf, "back": "/"})[0], 403)
            self.assertEqual(self.ask("/logout", {"csrf": self.csrf}), (303, "/login?out=1"))

    def test_nothing_changed_for_an_admin(self):
        # (the role every login has today: no route's answer is the gate's)
        for path in ("/", "/machines", "/services", "/devices", "/accounts", "/access", "/controllers", "/settings", "/activity",
                     "/backups", "/unlock", "/compliance", "/help", "/recovery", "/federation", "/modules", "/hosts/" + self.machine,
                     "/hosts/%s/settings" % self.machine):
            self.assertEqual(self.ask(path)[0], 200, path)
        for path in ("/api/machines", "/api/status", "/api/controllers", "/api/accounts", "/api/settings", "/api/fleet", "/api/jobs"):
            self.assertNotIn(self.call("GET", path)[0], (401, 403), path)
        self.assertEqual(self.c.role_of("admin"), "admin")
        self.assertEqual(self.c.role_of("pixel", controller=True), "admin")          # (no controller has a person: as before)


def people(**groups):
    """The accounts' list as Kanidm says it: name=[its groups]."""
    return [{"name": [n], "displayname": [n], "memberof": ["%s@id.papaya.example" % g for g in gs]} for n, gs in sorted(groups.items())]


PEOPLE = people(anna=["admins", "games"], olga=["operators"], bert=["games"], carl=["admins", "operators"], vik=["viewers"])


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class WhoHasWhichRoleTest(WebBase):
    """The roles of the accounts' groups, of controllers by their person, while the accounts are down, for a person
    whose role changes while logged in, and for the last admin."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.admin = self.cookie
        self.c.kiwi = [sys.executable, "-c", "print('{}')"]          # (the accounts' command: done, nothing said)
        self.now = [self.c.clock()]
        self.c.clock = lambda: self.now[0]
        self.c.has_accounts = lambda: True
        self.c.look = lambda *a, **kw: None                          # (Check now: no look outlives the test)
        for name in ("pixel", "lime", "fig"):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
        self.c.note_kind("pixel", "phone")

    def afresh(self):
        """The network as before its first person."""
        def anew(got):
            keys = {n: {k: e[k] for k in ("key", "keys")} for n, e in got["controllers"].items() if "key" in e}
            got.clear()
            got.update(controllers=keys)
        with self.c.lock:
            self.c._whose_put(anew)
        self.c.keys_follow()

    def said(self, n):
        """The audit log's last lines, without those of who opens the secret store (they follow a person or a switch)."""
        return [e for e in self.c.audit_tail(n + 12) if "the secret store" not in e["what"]][:n]

    def read(self, listed=PEOPLE):
        with mock.patch.object(self.c, "accounts_read", lambda *a: listed):
            self.c.roles_read()

    def me(self, who=None, said="", cookie=None):
        headers = {"Accept": "application/json"}
        if who:
            headers["Authorization"] = "Bearer " + self.c._controller_token(who)
        if said:
            headers["X-Kiwi-Person"] = said
        if cookie:
            headers["Cookie"] = cookie
        status, got = self.get("/api/me", headers)      # (without what an app's login screen needs: test_emergency_login)
        self.assertEqual("csrf" in got, status == 200 and not who)      # (what the page's forms send: for the page's own login, never a controller)
        return status, {k: v for k, v in got.items() if k not in ("login", "account_login", "password", "lock_after", "csrf")}

    def get(self, path, headers, method="GET", body=None):
        req = urllib.request.Request(self.url + path, headers=dict(headers, **({"Content-Type": "application/json"} if body is not None else {})),
                                     data=json.dumps(body).encode() if body is not None else None, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read() or b"{}")

    def login(self, name, groups):
        return "kiwi_session=" + self.c.login_person(name, "10.0.0.9", groups)

    def test_a_space_around_what_a_job_is_asked_with_changes_no_role(self):
        """Every action whose role depends on its `at`: " self" is "self" to the job, so it is to the gate too, in the API and /run."""
        self.read()
        self.c.set_person("pixel", "olga")
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel")}
        name = next(iter(config.Fleet.load(self.c.fleet_path).hosts))
        started, ways = [], [(a, at) for a, rule in may.JOBS.items() if isinstance(rule, dict) for at in rule if at not in ("", "*")]
        ways += [("reboot", "self"), ("apply", "192.0.2.7")]            # (named by their "*")
        self.assertGreaterEqual(len(ways), 4)

        def run(fields):
            req = urllib.request.Request(self.url + "/run", data=urllib.parse.urlencode(fields).encode(), headers=dict(token, Accept="application/json"))
            try:
                with NoRedirect.open(req, timeout=20) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                with e:
                    return e.code
        with mock.patch.object(self.c, "start", lambda *a, **kw: started.append((a[0], kw["at"])) or JOB):
            for action, at in ways:
                refused = not may.allows("operator", may.job_needs(action, at))
                for given in (at, " " + at, at + " ", "\t%s\n" % at, "\u00a0" + at):
                    ask = dict({"action": action, "at": given}, **({"module": "web"} if action == "service" else {}))
                    code = self.get("/api/jobs", token, "POST", dict(ask, hosts=[name]))[0]
                    self.assertEqual(code, 403 if refused else 200, (action, given))
                    self.assertEqual(run(dict(ask, host=name)), 403 if refused else 303, ("/run", action, given))
        self.assertEqual({a for a in started if not may.allows("operator", may.job_needs(*a))}, set())
        self.assertTrue(started)

    def test_an_accounts_groups_give_its_role(self):
        gone = people(dora=["admins"])
        gone[0]["account_expire"] = ["1970-01-01T00:00:00Z"]          # disabled: it stays in its groups
        self.read(PEOPLE + gone)
        self.assertEqual([self.c.account_role(n) for n in ("anna", "olga", "bert", "carl", "dora", "nobody", "")],
                         ["admin", "operator", "", "admin", "", "", ""])
        self.assertEqual(self.c.admin_accounts(), ["anna", "carl"])
        kept = json.loads(util.read_text(os.path.join(self.c.dir, "roles.json")))
        self.assertEqual(kept["groups"], {"anna": ["admins"], "carl": ["admins", "operators"], "olga": ["operators"],
                                          "vik": ["viewers"]})                   # names, nothing else
        self.assertEqual(os.stat(os.path.join(self.c.dir, "roles.json")).st_mode & 0o777, 0o600)
        self.assertEqual(self.me(cookie=self.admin), (200, {"role": "admin", "name": "admin", "person": "", "may": may.may("admin")}))
        olga = self.login("olga", ["operators@id.papaya.example", "games@id.papaya.example"])
        self.assertEqual(self.me(cookie=olga), (200, {"role": "operator", "name": "account:olga", "person": "olga",
                                                      "may": ["read", "jobs", "updates"]}))
        self.assertEqual(self.get("/api/status", {"Cookie": olga})[0], 200)
        self.assertEqual(self.get("/api/settings", {"Cookie": olga}), (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(self.me(), (401, {"error": "who?"}))
        # no group that gives a role: no login, and the audit log says so
        self.assertIsNone(self.c.login_person("bert", "10.0.0.9", ["games@id.papaya.example"]))
        self.assertEqual([(e["user"], e["what"]) for e in self.c.audit_tail(1)], [("account:bert", "login refused: no role")])
        self.assertIsNone(self.c.login_person("bert", "10.0.0.9", []))

    def test_a_viewer_reads_and_does_nothing(self):
        """The owner: a viewer reads only, no secrets."""
        self.read()
        self.c.set_person("pixel", "vik")
        vik = self.login("vik", ["viewers@id.papaya.example"])
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel")}
        self.assertEqual(self.me(cookie=vik)[1], {"role": "viewer", "may": ["read"], "name": "account:vik", "person": "vik"})
        self.assertEqual(self.me("pixel")[1], {"role": "viewer", "may": ["read"], "name": "pixel", "person": "vik"})
        for way in ({"Cookie": vik}, token):
            for path in ("/api/status", "/api/machines", "/api/jobs", "/api/timeline", "/api/devices", "/api/access"):
                self.assertNotIn(self.get(path, way)[0], (401, 403), path)
            for path, needs in (("/api/jobs/%s/log" % JOB, "operator"), ("/api/settings", "admin"), ("/api/accounts", "admin"),
                                ("/api/hosts/papaya/logins", "admin"), ("/api/hosts/papaya/logins/files.cloud", "admin"), ("/api/hosts/papaya/luks-password", "admin")):
                self.assertEqual(self.get(path, way), (403, {"error": "role", "needs": needs}), path)
        self.assertEqual(self.get("/api/controllers", {"Cookie": vik}), (403, {"error": "role", "needs": "admin"}))
        status, got = self.get("/api/controllers", token)                   # (their own device: test_join_login.TestOwnDevice)
        self.assertEqual((status, got["own"], [r["name"] for r in got["controllers"]]), (200, True, ["pixel"]))
        started = []
        with mock.patch.object(self.c, "start", lambda *a, **kw: started.append(a) or JOB):
            for action, needs in (("status", "operator"), ("apply", "operator"), ("update", "operator"), ("rotate", "admin")):
                self.assertEqual(self.get("/api/jobs", token, "POST", {"action": action, "hosts": ["papaya"]}),
                                 (403, {"error": "role", "needs": needs}), action)
            self.assertEqual(self.get("/api/check", token, "POST", {}), (403, {"error": "role", "needs": "operator"}))
            self.assertEqual(self.get("/api/v1/ack", token, "POST", {"key": "machine:papaya"}), (403, {"error": "role", "needs": "operator"}))
        self.assertEqual(started, [])
        # made an operator, through this control node: at the next request
        with mock.patch.object(self.c, "accounts_read", lambda *a: people(anna=["admins"], vik=["operators", "viewers"])):
            self.c.accounts("member", "operators", "vik", "on", user="admin")
        self.assertEqual((self.me(cookie=vik)[1]["role"], self.me("pixel")[1]["role"]), ("operator", "operator"))
        self.c.accounts("member", "operators", "vik", "off", user="admin")
        self.assertEqual(self.me("pixel")[1]["may"], ["read"])
        # a shared controller that names a viewer is a viewer
        self.c.set_person("lime", "*")
        self.assertEqual(self.me("lime", "vik")[1]["role"], "viewer")

    def test_overview_shows_a_role_only_what_it_may_use(self):
        """Update network and Add device stood on a viewer's Overview as rows where nothing happened (seen 29 December 2026)."""
        self.read()
        update, add = ('<span class="title">%s</span>' % t for t in ("Update network", "Add device"))
        with mock.patch.dict(os.environ, KIWI_UI="shared"):
            for name, group, there in (("vik", "viewers", (False, False)), ("ola", "operators", (True, False)), ("anna", "admins", (True, True))):
                req = urllib.request.Request(self.url + "/", headers={"Cookie": self.login(name, [group + "@id.papaya.example"])})
                with urllib.request.urlopen(req, timeout=60) as r:
                    body = r.read().decode()
                self.assertIn("The state of each, add one, update the network", body)
                self.assertEqual((update in body, add in body), there, name)

    def test_only_the_groups_give_a_role(self):
        """What the accounts tell a service about admins (the claims kiwi_roles and immich_role: "admin", "user", or none)
        gives no role here and is no error: the groups of may.GROUPS do."""
        from kiwiserver import play
        conf = {"token_endpoint": "https://id.x/token", "userinfo_endpoint": "https://id.x/me"}

        def signs_in(groups, **claims):
            def open_(req, timeout=None, context=None):
                got = {"access_token": "at"} if req.full_url.endswith("/token") else dict(claims, preferred_username="olga@id.x", groups=groups)
                return io.BytesIO(json.dumps(got).encode())
            return play.signed_in(conf, "control-page", "s", "code", "v", "https://control.x/login/back", None, opener=open_)
        for claims in ({}, {"kiwi_roles": ["user"]}, {"kiwi_roles": "user", "immich_role": "user"}, {"kiwi_roles": None}, {"kiwi_roles": ["admin"]}):
            name, groups = signs_in(["kiwi_not_admin@id.x", "idm_all_persons@id.x"], **claims)
            self.assertIsNone(self.c.login_person(name, "10.0.0.9", groups), claims)
            self.assertEqual(self.c.account_role("olga"), "", claims)
            name, groups = signs_in(["operators@id.x", "kiwi_not_admin@id.x"], **claims)
            self.assertTrue(self.c.login_person(name, "10.0.0.9", groups), claims)
            self.assertEqual(self.c.account_role("olga"), "operator", claims)
            self.c.role_note("olga")
        self.read(people(anna=["admins"], olga=["kiwi_not_admin"], vik=["operators", "kiwi_not_admin"]))
        self.assertEqual(self.c.role_groups(), {"anna": ["admins"], "vik": ["operators"]})

    def test_the_accounts_do_not_answer(self):
        self.c.lock_after = lambda: 30
        self.read()
        self.c.set_person("pixel", "olga")
        olga = self.login("olga", ["operators"])
        self.assertEqual(self.me(cookie=olga)[0], 200)                # (she is at work)
        with mock.patch.object(self.c, "accounts_read", mock.Mock(side_effect=controlmod.KiwiError("no answer"))):
            self.now[0] += 700
            with self.assertRaises(controlmod.KiwiError):
                self.c.roles_tick()
            self.assertEqual((self.me(cookie=olga)[1]["role"], self.me("pixel")[1]["role"]), ("operator", "operator"))
        # (Kanidm said nothing and the accounts' script gave an empty list: no answer either)
        self.read([])
        self.assertEqual(self.c.account_role("anna"), "admin")
        # the control node restarted meanwhile: the roles as last read count, for a controller with a person too
        again = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))
        again.accounts_read = mock.Mock(side_effect=controlmod.KiwiError("no answer"))
        self.assertEqual([again.account_role(n) for n in ("anna", "olga", "bert")], ["admin", "operator", ""])
        self.assertEqual((again.role_of("pixel", controller=True), again.role_of("account:olga")), ("operator", "operator"))
        again.accounts_read.assert_not_called()                      # (asking for a role never waits for the accounts)

    def test_a_role_that_changes_while_logged_in(self):
        self.c.lock_after = lambda: 30              # (she is at work for ten minutes without a click)
        self.read()
        self.c.set_person("pixel", "olga")
        olga = self.login("olga", ["operators"])
        both = lambda: (self.me(cookie=olga)[1].get("role"), self.me("pixel")[1].get("role"))        # noqa: E731
        self.assertEqual(both(), ("operator", "operator"))
        with mock.patch.object(self.c, "accounts_read", lambda *a: people(anna=["admins"], olga=["admins", "operators"])):
            self.c.accounts("member", "admins", "olga", "on", user="admin")     # through this control node: at once
        self.assertEqual(both(), ("admin", "admin"))
        self.assertEqual(self.get("/api/settings", {"Cookie": olga})[0] == 403, False)
        self.c.accounts("member", "admins", "olga", "off", user="admin")
        self.assertEqual(both(), ("operator", "operator"))
        self.assertEqual(self.get("/api/settings", {"Cookie": olga}), (403, {"error": "role", "needs": "admin"}))
        self.c.accounts("group", "admins", "add", "olga", "bert", user="scim")  # a directory's way (SCIM)
        self.assertEqual((both(), self.c.account_role("bert")), (("operator", "operator"), ""))    # (a higher role: only the list says it)
        with mock.patch.object(self.c, "accounts_read", lambda *a: people(anna=["admins"], olga=["admins", "operators"], bert=["admins"])):
            self.c.accounts("group", "admins", "add", "olga", "bert", user="scim")
        self.assertEqual((both(), self.c.account_role("bert")), (("admin", "admin"), "admin"))
        self.c.accounts("group", "admins", "remove", "olga", "bert", user="scim")
        self.assertEqual((both(), self.c.account_role("bert")), (("operator", "operator"), ""))
        # changed at the accounts themselves: found within ten minutes, while she is at work
        with mock.patch.object(self.c, "accounts_read", lambda *a: people(anna=["admins"], olga=["admins"])):
            self.now[0] += 601
            self.c.roles_tick()
        self.assertEqual(both(), ("admin", "admin"))
        with mock.patch.object(self.c, "accounts_read", mock.Mock(side_effect=AssertionError("asked every minute"))):
            self.now[0] += 60
            self.c.roles_tick()
        # the last group gone: her login ends, her controller has no role
        self.c.accounts("member", "admins", "olga", "off", user="admin")
        self.assertEqual(self.me(cookie=olga), (401, {"error": "who?"}))
        self.assertEqual(self.me("pixel")[1], {"role": None, "may": [], "name": "pixel", "person": "olga"})
        self.assertEqual(self.get("/api/status", {"Authorization": "Bearer " + self.c._controller_token("pixel")}),
                         (403, {"error": "role", "needs": "viewer"}))
        self.assertIn("ended the logins of account:olga: no role any more", [e["what"] for e in self.c.audit_tail(3)])
        # deleted: the same
        carl = self.login("carl", ["admins"])
        self.c.accounts("delete", "carl", user="admin")
        self.assertEqual((self.me(cookie=carl)[0], self.c.account_role("carl")), (401, ""))

    def test_a_controller_has_its_persons_role(self):
        self.read()
        token = lambda who: {"Authorization": "Bearer " + self.c._controller_token(who)}      # noqa: E731
        # nobody has a person: every controller is an admin, as before
        self.assertEqual([self.me(n)[1]["role"] for n in ("pixel", "lime", "fig")], ["admin"] * 3)
        self.assertEqual((self.c.role_of("control", controller=True), self.c.role_of("recovery", controller=True)), ("admin", "admin"))
        self.c.set_person("fig", "-")                                           # (nobody's: no person either)
        self.assertEqual(self.me("pixel")[1]["role"], "admin")
        # the first person: from then on a controller without one has no role
        self.c.set_person("pixel", "olga")
        self.assertEqual([self.me(n)[1]["role"] for n in ("pixel", "lime", "fig")], ["operator", None, None])
        self.assertEqual(self.get("/api/machines", token("lime")), (403, {"error": "role", "needs": "viewer"}))
        self.assertEqual(self.get("/api/check", token("pixel"), "POST", {})[0], 200)
        self.assertEqual(self.get("/api/fleet", token("pixel")), (403, {"error": "role", "needs": "admin"}))
        self.c.set_person("lime", "anna")
        self.assertEqual((self.me("lime")[1]["role"], self.get("/api/fleet", token("lime"))[0]), ("admin", 200))
        self.c.set_person("lime", "bert")                                       # an account without a role
        self.assertEqual(self.me("lime")[1], {"role": None, "may": [], "name": "lime", "person": "bert"})
        # the page's login is the way back for an admin, whatever the controllers are
        self.assertEqual(self.me(cookie=self.admin)[1]["role"], "admin")

    def test_only_a_controller_held_back_by_its_key_waits_for_accounts(self):
        self.read()
        c = self.c
        c.set_person("pixel", "anna")
        c.set_person("lime", "anna")
        c._roles_limited = {"anna": [c._key_sums()["lime"]]}
        self.assertEqual(self.me("pixel")[1], {"role": None, "may": [], "name": "pixel", "person": "anna", "waits": "accounts"})
        with mock.patch.object(c, "locked", return_value=True):         # (a closed store asks nothing: opening it is what helps)
            self.assertEqual(self.me("pixel")[1]["waits"], "store")
            self.assertNotIn("waits", self.me("lime")[1])
        for answer in (self.me("lime"), self.me("fig"), self.me(cookie=self.admin)):
            self.assertNotIn("waits", answer[1])
        c.set_person("fig", "*")
        self.assertNotIn("waits", self.me("fig", "anna")[1])
        c.set_person("fig", "bert")
        self.assertNotIn("waits", self.me("fig")[1])
        self.now[0] += c.ADMIN_KEPT_HOURS * 3600 + 1
        self.assertNotIn("waits", self.me("pixel")[1])
        self.read(people(carl=["admins"]))
        self.assertNotIn("waits", self.me("pixel")[1])
        self.assertIsNone(self.me("pixel")[1]["role"])

    def test_only_the_waiting_row_says_so(self):
        self.read()
        c = self.c
        for name in ("pixel", "lime"):
            c.set_person(name, "anna")
        c._roles_limited = {"anna": [c._key_sums()["lime"]]}
        words = "Waits for the accounts."
        page = self.ask("/controllers?look=shared")[1]
        self.assertEqual(page.count(words), 1)
        c.set_person("pixel", "anna")
        self.assertNotIn(words, self.ask("/controllers?look=shared")[1])
        self.assertNotIn("waits", self.me("pixel")[1])

    def test_a_shared_controller_is_no_admin_by_naming_one(self):
        self.read()
        self.c.set_person("lime", "*")
        token = {"Authorization": "Bearer " + self.c._controller_token("lime")}
        for said, role in (("anna", "operator"), ("carl", "operator"), ("olga", "operator"), ("bert", ""), ("", ""), ("root", "")):
            self.assertEqual(self.me("lime", said)[1], {"role": role or None, "may": may.may(role), "name": "lime", "person": said}, said)
            self.assertEqual(self.get("/api/fleet", dict(token, **({"X-Kiwi-Person": said} if said else {})))[0], 403, said)
            self.assertEqual(self.get("/api/settings", dict(token, **({"X-Kiwi-Person": said} if said else {})))[0], 403, said)
        self.assertEqual(self.get("/api/check", dict(token, **{"X-Kiwi-Person": "anna"}), "POST", {})[0], 200)
        self.assertEqual(self.get("/api/check", dict(token, **{"X-Kiwi-Person": "bert"}), "POST", {}), (403, {"error": "role", "needs": "operator"}))
        # its watch token names nobody: it reads, as who made it could
        watch = {"Authorization": "Bearer " + self.c.watch_token("lime")}
        status, got = self.get("/api/watch", watch)
        self.assertEqual((status, got["joining"]), (200, []))
        self.assertEqual(self.c.role_of("lime", controller=True, watch=True), "viewer")

    def test_a_shared_controller_where_an_admin_said_so(self):
        """Nothing people have is taken away without a way to keep it: a workstation that admins share has "Admin here",
        a switch an admin sets from the page or from another controller, never the controller itself."""
        self.read()
        self.c.set_person("lime", "*")
        self.c.set_person("pixel", "anna")
        self.c.set_person("fig", "olga")
        token = lambda who, said="": dict({"Authorization": "Bearer " + self.c._controller_token(who)},      # noqa: E731
                                          **({"X-Kiwi-Person": said} if said else {}))
        switch = lambda who, name, on, said="": self.get("/api/controllers/%s/admin-here" % name, token(who, said), "POST", {"on": on})  # noqa: E731
        roles = lambda: [self.me("lime", said)[1]["role"] or "" for said in ("anna", "carl", "olga", "vik", "bert", "")]      # noqa: E731
        rows = lambda got: {c["name"]: c.get("admin_here") for c in got["controllers"]}                      # noqa: E731
        # off as it starts: operator at most, whoever it names
        self.assertEqual(self.c.admin_here(), set())
        self.assertEqual(roles(), ["operator", "operator", "operator", "viewer", "", ""])
        # who may not: the controller itself, an operator's controller, a shared one that names an admin while it is off
        self.assertEqual(switch("lime", "lime", True, "anna"), (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(switch("fig", "lime", True), (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(self.c.admin_here(), set())
        # an admin, from another controller: on, and in the audit log with the person
        status, got = switch("pixel", "lime", True)
        self.assertEqual((status, rows(got)), (200, {"desktop": None, "control": None, "recovery": None, "pixel": None, "fig": None,
                                                     "lime": True}))             # (a shared one says it, no other)
        self.assertEqual([(e["user"], e.get("person"), e["what"]) for e in self.said(1)], [("pixel", "anna", "lime: admin here on")])
        self.assertIs(json.loads(util.read_text(os.path.join(self.c.dir, "controller-persons.json")))["controllers"]["lime"]["admin"], True)
        # the account it names has its own role in full: an admin is one, nobody else is more than they are
        self.assertEqual(roles(), ["admin", "admin", "operator", "viewer", "", ""])
        self.assertEqual(self.get("/api/fleet", token("lime", "anna"))[0], 200)
        self.assertEqual(self.get("/api/settings", token("lime", "olga")), (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(self.get("/api/fleet", token("lime")), (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(self.c.role_of("lime", controller=True, watch=True), "viewer")     # (its watch token names nobody)
        # its own page of itself: said, no switch; another's has the switch
        for who, said, words in (("lime", "anna", "On. Set on another controller"), ("pixel", "", 'role="switch" aria-checked="true"')):
            with urllib.request.urlopen(urllib.request.Request(self.url + "/controllers/lime/person", headers=token(who, said)), timeout=20) as r:
                body = r.read().decode()
            self.assertIn(words, body)
            self.assertEqual('action="/controllers/admin-here"' in body, who == "pixel")
        # never by itself, also as an admin there, also with the page's form
        self.assertEqual(switch("lime", "lime", False, "anna")[0], 409)
        self.assertEqual(switch("lime", "lime", True, "anna")[0], 409)
        req = urllib.request.Request(self.url + "/controllers/admin-here", data=urllib.parse.urlencode({"name": "lime", "on": "off"}).encode(),
                                     headers=dict(token("lime", "anna"), Accept="application/json"))
        with self.assertRaises(urllib.error.HTTPError) as r:
            urllib.request.urlopen(req, timeout=20)
        with r.exception as e:
            self.assertEqual(e.code, 400)
            self.assertIn("not on lime itself", e.read().decode())
        self.assertEqual(self.c.admin_here(), {"lime"})
        # what is refused: one that is not shared, one that is none, the node's own keys, no yes or no
        self.assertEqual(switch("pixel", "fig", True)[0], 400)
        self.assertEqual((switch("pixel", "nobody", True)[0], switch("pixel", "recovery", True)[0]), (404, 404))
        self.assertEqual(self.get("/api/controllers/lime/admin-here", token("pixel"), "POST", {"on": "yes"})[0], 400)
        self.assertEqual(self.get("/api/controllers/lime/admin-here", {}, "POST", {"on": True})[0], 401)
        self.assertEqual(self.c.admin_here(), {"lime"})
        # the page's login turns it off: at the next request an operator at most
        self.c.set_admin_here("lime", False, "admin")
        self.assertEqual((roles()[0], self.get("/api/fleet", token("lime", "anna"))[0]), ("operator", 403))
        self.assertEqual([e["what"] for e in self.said(1)], ["lime: admin here off"])
        # another person, or removed: off for whoever is shared under that name next
        for undo in (lambda: self.c.set_person("lime", "olga"), lambda: self.c.remove("lime")):
            self.c.set_admin_here("lime", True, "admin")
            self.assertEqual(roles()[0], "admin")
            undo()
            self.assertEqual(self.c.admin_here(), set())
            if "lime" not in dict(self.c.controllers()):
                self.c.store.add("lime", storemod.keygen(self.c.store.pq())[1])
            self.c.set_person("lime", "*")
            self.assertEqual(roles()[0], "operator")
        with self.assertRaises(util.KiwiError):
            self.c.set_admin_here("pixel", True, "admin")                       # (pixel is anna's)

    def test_nobody_locks_their_controller_out_with_the_first_person(self):
        self.read()
        status, said = self.get("/api/controllers/pixel/person", {"Authorization": "Bearer " + self.c._controller_token("lime")}, "POST",
                                {"person": "olga"})                             # lime has no person itself: kept, and no role counts yet
        self.assertEqual((status, self.c.controller_persons(), self.c._whose().get("roles")), (200, {"pixel": "olga"}, None))
        self.assertEqual(self.c.role_of("lime", controller=True), "admin")
        self.c.set_person("pixel", "", "lime", True)
        self.assertEqual(self.get("/api/controllers/unknown/person", {"Authorization": "Bearer " + self.c._controller_token("lime")}, "POST",
                                  {"person": "olga"})[0], 404)
        with self.assertRaisesRegex(util.KiwiError, "own controller"):
            self.c.set_person("lime", "anna", "lime", True)
        self.c.set_person("lime", "anna")                                       # on the page: it keeps its role
        self.c.set_person("pixel", "olga", "lime", True)
        self.assertEqual(self.c.controller_persons(), {"lime": "anna", "pixel": "olga"})
        # the page's form posted with a controller's token (Kiwi) is a controller's too
        self.afresh()
        token = self.c._controller_token("lime")
        req = urllib.request.Request(self.url + "/controllers/person", data=urllib.parse.urlencode({"name": "pixel", "person": "olga"}).encode(),
                                     headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=20):
            pass
        self.assertEqual((self.c.controller_persons(), self.c._whose().get("roles")), ({"pixel": "olga"}, None))
        self.c.set_person("pixel", "olga", "admin")                             # the page's login turns the roles on with it
        self.assertEqual((self.c.controller_persons(), self.c._whose()["roles"]), ({"pixel": "olga"}, True))

    # ---- only an admin's controller opens the secret store ----
    def with_key(self, name):
        if not os.path.isfile(self.c.fleet_path + ".age"):          # the fleet file encrypted, as it lies on a control node
            self.c.lock_store()
            util.write_bytes(self.c.fleet_path + ".age", storemod.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.c.fleet_path)), 0o600)
            os.remove(self.c.fleet_path)
            self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        secret, public = storemod.keygen(self.c.store.pq())
        self.c.store.add(name, public)
        self.c._for_the_keys_now()
        return secret

    def opens(self, secret):
        """How many of the network's two encrypted files this key opens, as they lie on the disk."""
        n = 0
        for path in (self.c.store.file, self.c.fleet_path + ".age"):
            try:
                storemod.decrypt_file(secret, path)
                n += 1
            except util.KiwiError:
                pass
        return n

    def proves(self, name, secret):
        """A controller's login as it does it: the challenge opened with its key, the token taken by the API."""
        path = os.path.join(self.tmp, "challenge.age")
        util.write_bytes(path, self.c.challenge(name), 0o600)
        status, got = self.get("/api/me", {"Authorization": "Bearer " + storemod.decrypt_file(secret, path).decode()})
        return status, got.get("role")

    def test_the_recipients_follow_the_roles(self):
        olga, anna, kiosk = self.with_key("olgas-phone"), self.with_key("annas-laptop"), self.with_key("kiosk")
        self.read()
        self.assertEqual([self.opens(k) for k in (olga, anna, kiosk)], [2, 2, 2])           # (no roles yet)
        self.c.set_person("annas-laptop", "anna")               # roles count from here: who has no person opens nothing
        self.assertEqual([self.opens(k) for k in (olga, anna, kiosk)], [0, 2, 0])
        self.c.set_person("olgas-phone", "olga")
        self.c.set_person("kiosk", "*")
        self.assertEqual([self.opens(k) for k in (olga, anna, kiosk)], [0, 2, 0])
        self.assertEqual(self.proves("olgas-phone", olga), (200, "operator"))               # it proves itself all the same
        self.assertEqual(self.proves("annas-laptop", anna), (200, "admin"))
        self.c.set_admin_here("kiosk", True)
        self.assertEqual(self.opens(kiosk), 2)
        self.c.set_admin_here("kiosk", False)
        self.assertEqual(self.opens(kiosk), 0)
        # a role that changes at the accounts: the next tick, both ways
        self.read(people(olga=["admins"], anna=["operators"]))
        self.c.keys_follow()
        self.assertEqual([self.opens(k) for k in (olga, anna)], [2, 0])
        self.assertEqual((self.proves("olgas-phone", olga)[1], self.proves("annas-laptop", anna)[1]), ("admin", "operator"))
        self.c.set_roles(False)
        self.assertEqual([self.opens(k) for k in (olga, anna, kiosk)], [2, 2, 2])
        self.assertFalse([n for n, e in self.c._whose()["controllers"].items() if "key" in e])
        log = util.read_text(os.path.join(self.c.dir, "audit.jsonl"))
        self.assertIn("olgas-phone does not open the secret store any more", log)
        self.assertIn("olgas-phone opens the secret store", log)

    def test_the_recipients_stay_while_a_role_is_not_known(self):
        anna = self.with_key("annas-laptop")
        self.read()
        self.c.set_person("annas-laptop", "anna")
        was = self.c.store.ways()
        os.remove(self.c._roles_file())
        self.c._roles, self.c._roles_read, self.c._roles_said = None, 0, {}      # the roles lost, the accounts do not answer
        self.c.keys_follow()
        self.assertEqual(self.c.store.ways(), was)
        self.assertEqual(self.opens(anna), 2)

    def test_an_admins_controller_stays_a_recipient_when_the_role_is_too_old(self):
        """The accounts away for longer than an admin's role counts: the gate refuses, nothing is encrypted anew."""
        anna = self.with_key("annas-laptop")
        self.read()
        self.c.set_person("annas-laptop", "anna")
        self.now[0] += 8 * 24 * 3600
        self.assertEqual(self.c.role_of("annas-laptop", controller=True), "")
        self.c.keys_follow()
        self.assertEqual(self.opens(anna), 2)
        self.read(people(anna=["operators"]))                   # they answer again, and say otherwise
        self.c.keys_follow()
        self.assertEqual(self.opens(anna), 0)

    def test_a_change_of_recipients_cut_off_in_the_middle(self):
        olga = self.with_key("olgas-phone")
        self.read()
        self.c.set_person("pixel", "anna")
        self.c.set_roles(False)
        self.assertEqual(self.opens(olga), 2)
        for where in ("set_ways", "_for_the_keys_now", "_whose_put"):
            with self.subTest(where):
                at, calls = self.c.store if where == "set_ways" else self.c, []

                def cut(*a, _real=getattr(at, where), _where=where, _calls=calls, **kw):
                    _calls.append(1)
                    if _where == "_whose_put" and len(_calls) < 3:      # (first the roles, then what is under way, then done)
                        return _real(*a, **kw)
                    raise util.KiwiError("the power went")
                with mock.patch.object(at, where, cut):
                    self.c.set_roles(True)
                self.assertTrue(calls)
                self.assertTrue(self.c._whose().get("reseal"))
                self.assertEqual(self.proves("olgas-phone", olga)[0], 200)      # a controller all the while
                self.c.keys_follow()
                self.assertEqual(self.opens(olga), 0)
                self.assertFalse(self.c._whose().get("reseal"))
                self.c.set_roles(False)
                self.assertEqual(self.opens(olga), 2)

    def test_a_controller_that_joins_opens_nothing_until_its_person_is_an_admin(self):
        self.with_key("annas-laptop")
        self.read()
        self.c.set_person("pixel", "anna")
        secret, public = storemod.keygen(self.c.store.pq())
        link = self.c.new_invite("https://control.x", "admin")
        self.assertEqual(self.c.join(link.partition("#join=")[2], "tablet", public), "tablet")
        if "tablet" not in dict(self.c.controllers()):
            self.c.answer_join("tablet", True, fingerprint=self.c.waiting_fingerprint("tablet"))
        self.assertNotIn("tablet", dict(self.c.store.ways()))
        self.assertEqual((self.opens(secret), self.proves("tablet", secret)[0]), (0, 200))
        self.c.set_person("tablet", "anna")
        self.assertEqual((self.opens(secret), self.proves("tablet", secret)), (2, (200, "admin")))
        self.c.set_person("tablet", "vik")
        self.assertEqual((self.opens(secret), self.proves("tablet", secret)), (0, (200, "viewer")))
        self.c.remove("tablet")
        self.assertNotIn("tablet", dict(self.c.controllers()))
        self.assertIsNone(self.c.challenge("tablet"))

    def test_the_boot_systems_key_goes_with_the_role(self):
        import base64
        from kiwiserver import config, unlock
        line = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + b"k" * 32).decode()
        self.with_key("olgas-phone")
        self.read()
        self.c.set_person("pixel", "anna")
        self.c.set_roles(False)
        with mock.patch.object(self.c, "start", lambda *a, **kw: "job"):
            self.c.set_unlock_key("olgas-phone", line)
            self.assertIn("olgas-phone", unlock.controller_keys(config.Fleet.load(self.c.fleet_path)))
            self.c.set_roles(True)
        self.assertNotIn("olgas-phone", unlock.controller_keys(config.Fleet.load(self.c.fleet_path)))

    def roles_of(self, *names):
        return [self.c.role_of(n, controller=True) for n in names or ("pixel", "lime", "fig")]

    def test_a_record_that_is_gone_makes_nobody_an_admin(self):
        """Whose the controllers are goes with the network's data, and without it nobody is more than before."""
        self.read()
        self.c.set_person("pixel", "olga")
        self.c.set_person("lime", "anna")
        now = ["operator", "admin", ""]
        self.assertEqual(self.roles_of(), now)
        copy, kept = os.path.join(self.c.dir, "controller-persons.json"), os.path.join(self.c.fleet_dir, "secrets", "controllers.json")
        self.assertEqual(json.loads(util.read_text(copy)), json.loads(util.read_text(kept)))
        self.assertEqual([os.stat(f).st_mode & 0o777 for f in (copy, kept)], [0o600] * 2)
        os.remove(copy)                         # the control node's own folder lost: the store has it
        self.assertEqual(self.roles_of(), now)
        self.assertEqual(self.get("/api/fleet", {"Authorization": "Bearer " + self.c._controller_token("pixel")})[0], 403)
        for broken in ("", "{", "[]", '{"controllers": []}', '{"roles": "off", "controllers": {}}', '{"controllers": {"pixel": "olga"}}'):
            util.write_text(copy, broken, 0o600)
            self.assertEqual(self.roles_of(), now, broken)
        # the store closed: the copy counts; without one, or with a broken one, no controller has a role
        self.c._whose_copy()
        self.c.lock_store()
        self.assertEqual(self.roles_of(), now)
        util.write_text(copy, "{", 0o600)
        self.assertEqual(self.roles_of() + self.roles_of("control", "recovery"), ["", "", "", "admin", "admin"])
        os.remove(copy)
        self.assertEqual(self.roles_of(), ["", "", ""])
        self.assertEqual(self.c.role_of("admin"), "admin")              # (the network password: the way in)
        with self.assertRaises(util.KiwiError):
            self.c.set_person("fig", "anna")                            # (nothing is written while it is closed)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)     # opened: all as before, and a copy again
        self.assertEqual(self.roles_of(), now)
        self.assertEqual(json.loads(util.read_text(copy)), json.loads(util.read_text(kept)))
        # broken in the store itself: nobody, until an admin says whose they are
        util.write_text(kept, "{", 0o600)
        self.assertEqual(self.roles_of(), ["", "", ""])
        self.c.set_person("lime", "anna")
        self.assertEqual(self.roles_of(), ["", "admin", ""])

    def test_a_network_restored_elsewhere_keeps_whose_they_are(self):
        self.read()
        self.c.set_person("pixel", "olga")
        self.c.set_person("lime", "anna")
        self.c.save_fleet()
        there = os.path.join(self.tmp, "there")
        os.makedirs(os.path.join(there, "control"))
        for name in ("secrets.age", "secrets.recipients", "control/salt"):      # what a network backup and a push carry
            shutil.copyfile(os.path.join(self.c.fleet_dir, name), os.path.join(there, name))
        util.write_bytes(os.path.join(there, "fleet.yaml.age"),
                         storemod.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.f.path)))
        with mock.patch.dict(os.environ, {"KIWI_STORE_RAM": os.path.join(self.tmp, "ram3")}):
            new = controlmod.Control(os.path.join(there, "fleet.yaml"), kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "run3"))
            roles = lambda: [new.role_of(n, controller=True) for n in ("pixel", "lime", "fig")]      # noqa: E731
            self.assertEqual(roles(), ["", "", ""])                     # (closed, and nothing is known yet)
            token = new.login(self.PW, "10.0.0.7")
            self.assertEqual(new.role_of(new.session(token)), "admin")
            self.assertEqual(new.controller_persons(), {"pixel": "olga", "lime": "anna"})
            self.assertEqual(roles(), ["", "", ""])                     # (the accounts were not asked yet)
            new.has_accounts, new.accounts_read = (lambda: True), (lambda *a: PEOPLE)
            new.roles_tick()
            self.assertEqual(roles(), ["operator", "admin", ""])
            new.lock_store()

    def test_roles_stay_on_until_an_admin_turns_them_off(self):
        self.read()
        self.c.set_person("lime", "anna")
        self.assertEqual([(e["user"], e["what"]) for e in self.said(2)],
                         [("admin", "controllers' roles on"), ("admin", "lime: anna's")])
        self.c.set_person("fig", "-")
        self.c.remove("lime")                                           # the only one with a person: gone
        self.assertEqual((self.c.controller_persons(), self.roles_of("pixel", "fig")), ({"fig": "-"}, ["", ""]))
        # off: by an admin only, said in the audit log; then every controller is an admin, whoever's it is
        token = lambda who: {"Authorization": "Bearer " + self.c._controller_token(who)}      # noqa: E731
        switch = lambda who, on: self.get("/api/controllers/roles", token(who), "POST", {"on": on})     # noqa: E731
        self.assertEqual(switch("pixel", False), (403, {"error": "role", "needs": "admin"}))
        self.c.set_person("pixel", "olga")
        self.assertEqual(switch("pixel", False), (403, {"error": "role", "needs": "admin"}))
        csrf = self.c.csrf(self.admin.partition("=")[2])
        self.assertEqual(self.ask("/controllers/roles", {"on": "off", "csrf": csrf})[1].partition("?")[0], "/controllers")
        self.assertEqual(self.said(1)[0]["what"], "controllers' roles off: every controller is an admin")
        self.assertEqual((self.roles_of("pixel", "fig"), self.c.controller_persons()["pixel"]), (["admin"] * 2, "olga"))
        # off stays off: another person does not turn them on again
        self.c.set_person("fig", "anna")
        self.assertEqual(self.roles_of("pixel", "fig"), ["admin"] * 2)
        # on again: by a controller that stays an admin, never by one that would not
        self.assertEqual(switch("pixel", True)[0], 409)
        self.assertEqual(self.roles_of("pixel"), ["admin"])
        self.assertEqual((switch("pixel", "yes")[0], self.get("/api/controllers/roles", {}, "POST", {"on": True})[0]), (400, 401))
        self.assertEqual(switch("fig", True), (200, {"on": True}))
        self.assertEqual(self.roles_of("pixel", "fig"), ["operator", "admin"])

    def home(self):
        with mock.patch.dict(os.environ, KIWI_UI="shared"), urllib.request.urlopen(urllib.request.Request(self.url + "/", headers={"Cookie": self.admin}), timeout=20) as r:
            return r.read().decode()

    def test_a_restored_network_with_the_roles_off_says_so(self):
        """An admin had turned them off: that is the restored network's own switch, and Home says it."""
        self.read()
        self.c.set_person("lime", "anna")
        self.c.set_roles(False)
        self.assertNotIn("every controller is an admin", self.home())
        util.write_text(os.path.join(self.c.dir, "restored.json"), '{"at": 1765300000}')
        self.assertIn("every controller is an admin", self.home())
        self.c.set_roles(True)
        self.assertNotIn("every controller is an admin", self.home())

    def test_a_network_backup_from_before_the_first_person_makes_nobody_an_admin(self):
        """Restored, it has no record of the persons: the roles count, no controller has one, Home says it until one is set."""
        self.read()
        self.afresh()
        os.remove(self.c._whose_file())
        os.remove(self.c._persons_file())
        self.assertEqual(self.roles_of("lime"), ["admin"])              # (a network where nobody was asked yet)
        self.assertNotIn("No controller has a person", self.home())
        with mock.patch.object(backup, "_with_accounts", lambda path: False):
            self.assertIs(backup.roles_restored(self.f.path, self.c.store), False)
        self.assertFalse(os.path.exists(self.c._whose_file()))
        with mock.patch.object(backup, "_with_accounts", lambda path: True):
            self.assertEqual(backup.roles_restored(self.f.path, self.c.store), "again")
            self.assertIs(backup.roles_restored(self.f.path, self.c.store), True)          # (its own switch from now on)
        self.assertEqual(self.roles_of("lime", "pixel", "fig"), ["", "", ""])
        self.assertEqual((self.c.role_of("admin"), self.roles_of("control", "recovery")), ("admin", ["admin"] * 2))
        self.assertIn("No controller has a person", self.home())
        self.c.lock_store()                                              # (it is in the store, not only in memory)
        self.assertEqual(self.roles_of("lime"), [""])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c.set_person("lime", "anna")
        self.assertEqual(self.roles_of("lime", "pixel"), ["admin", ""])
        self.assertNotIn("No controller has a person", self.home())
        # a record that cannot be read gives nobody a role either, and is not written over by a restore
        util.write_text(self.c._whose_file(), "{", 0o600)
        self.assertEqual(backup.roles_restored(self.f.path, self.c.store), "again")
        self.assertEqual(self.roles_of("lime"), [""])

    def test_a_person_without_the_accounts_app_takes_nobodys_role(self):
        self.c.has_accounts = lambda: False
        self.c.set_person("pixel", "anna")
        self.assertEqual((self.c.person_of("pixel"), self.roles_of()), ("anna", ["admin"] * 3))       # (the audit log names her)
        with self.assertRaises(util.KiwiError):
            self.c.set_roles(True)
        self.assertEqual(self.roles_of(), ["admin"] * 3)

    def test_a_name_does_not_bring_the_person_of_the_one_before(self):
        """A controller that left the store another way than Remove (a rekey, a controller's push) leaves nothing behind."""
        self.read()
        self.c.set_person("lime", "anna")
        self.c.set_person("pixel", "olga")
        self.c.store.remove("lime")
        self.assertEqual(self.c.controller_persons(), {"pixel": "olga"})
        code = self.c.new_invite("https://control.papaya.example").partition("#join=")[2]
        self.assertEqual(self.c.join(code, "lime", storemod.keygen(self.c.store.pq())[1]), "lime")
        self.assertEqual((self.c.controller_persons(), self.roles_of("lime")), ({"pixel": "olga"}, [""]))
        self.c.set_person("lime", "olga")                               # (asked anew, for its own key)
        self.assertEqual(self.roles_of("lime"), ["operator"])

    def test_only_restored_roles_retry_every_minute(self):
        c = self.c
        self.read()
        c.set_person("pixel", "anna")
        c._roles_limited = {"anna": [c._key_sums()["pixel"]]}
        c._roles_looked = self.now[0]
        c._at_work = 0
        with mock.patch.object(c, "accounts_read", side_effect=[[], controlmod.KiwiError("offline"), people(carl=["admins"]), PEOPLE, PEOPLE]) as read:
            def tick(seconds, calls):
                self.now[0] += seconds
                c.roles_tick()
                self.assertEqual(read.call_count, calls)

            tick(59, 0)
            tick(1, 1)
            self.assertEqual(c.role_of("pixel", controller=True), "admin")
            tick(59, 1)
            with self.assertRaises(controlmod.KiwiError):
                c.roles_tick(now=True)
            tick(59, 2)
            tick(1, 3)
            self.assertEqual(c._roles_limited, {})
            self.assertFalse(c.role_of("pixel", controller=True))
            tick(599, 3)
            tick(1, 4)
            c._at_work = 0
            tick(3599, 4)
            tick(1, 5)

    def test_how_long_a_role_counts_while_the_accounts_do_not_answer(self):
        self.read()
        for name, person in (("pixel", "olga"), ("lime", "anna")):
            self.c.set_person(name, person)
        down = mock.Mock(side_effect=controlmod.KiwiError("no answer"))
        hours = lambda n: self.now.__setitem__(0, self.now[0] + n * 3600)       # noqa: E731
        with mock.patch.object(self.c, "accounts_read", down):
            hours(11.9)
            self.assertEqual(self.roles_of("pixel", "lime"), ["operator", "admin"])
            self.c.role_note("bert", "operators", True)                 # (what is learned of one says nothing of the others)
            hours(0.2)
            self.assertEqual(self.roles_of("pixel", "lime"), ["", "admin"])        # an admin's longer: somebody has to mend it
            self.assertEqual(self.c.account_role("bert"), "operator")
            again = controlmod.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"), clock=self.c.clock)
            self.assertEqual([again.account_role(n) for n in ("olga", "anna", "bert")], ["", "admin", "operator"])      # (a restart changes nothing)
            down.reset_mock()
            hours(1)
            with self.assertRaises(controlmod.KiwiError):
                self.c.roles_tick()
            self.assertEqual(down.call_count, 1)
            hours(7 * 24 - 13.2)
            self.assertEqual((self.roles_of("lime"), self.c.admin_accounts()), (["admin"], ["anna", "carl"]))
            hours(0.2)                                                  # seven days: the network password is the way in
            self.assertEqual((self.roles_of("lime"), self.c.admin_accounts(), self.c.role_of("account:anna")), ([""], [], ""))
            self.assertEqual((self.c.role_of("admin"), self.roles_of("control", "recovery")), ("admin", ["admin"] * 2))
        with mock.patch.object(self.c, "accounts_read", lambda *a: PEOPLE):
            hours(1)
            self.c.roles_tick()
        self.assertEqual(self.roles_of("pixel", "lime"), ["operator", "admin"])
        # nobody at work: asked every hour all the same, so who comes back has the role the accounts say
        with mock.patch.object(self.c, "accounts_read", lambda *a: people(anna=["admins"])):
            self.c._at_work = 0
            self.now[0] += 1800
            self.c.roles_tick()
            self.assertEqual(self.c.account_role("olga"), "operator")
            self.now[0] += 1801
            self.c.roles_tick()
            self.assertEqual(self.roles_of("pixel"), [""])

    def test_the_last_admin_is_never_locked_out(self):
        self.read(people(anna=["admins"], olga=["operators"]))
        self.c.set_password_emergency(True)
        self.c.admin_client = lambda: {"client": "x", "secret": "y", "issuer": "z"}
        self.c.admin_back = lambda: "https://control.papaya.example/login/back"
        self.c._password_put(lambda kept, been: been.add("anna"))
        with mock.patch.object(self.c, "accounts_answer", lambda: True):
            with mock.patch.object(self.c, "accounts_read", lambda *a: people(anna=["admins"], olga=["operators"])):
                self.assertIsNone(self.c.login(self.PW, "10.0.0.7"))             # anna logs in with her account
            self.c.accounts("member", "admins", "anna", "off", user="admin")    # the last admin's group taken away
            self.assertEqual(self.c.admin_accounts(), [])
            token = self.c.emergency_logins.enter(self.c.login(self.PW, "10.0.0.7"), "anna", "10.0.0.7")     # an admin's way in again
            self.assertEqual(self.c.role_of(self.c.session(token)), "admin")
        # whatever the controllers' persons are, the password's login and the recovery key stay admins
        self.c.set_person("pixel", "olga")
        self.assertEqual([self.c.role_of("admin"), self.c.role_of("recovery", controller=True), self.c.role_of("control", controller=True)],
                         ["admin"] * 3)

    def test_a_change_of_the_admins_waits_for_the_directorys(self):
        """The page and a directory (scim.py) could each take one of the last two admins away at the same moment."""
        import threading
        said = []
        change = threading.Thread(target=lambda: said.append(self.c.accounts("member", "admins", "anna", "off", user="admin")))
        with self.c.accounts_turn:
            change.start()
            look = threading.Thread(target=self.c.accounts, args=("groups",))
            look.start()
            look.join(10)
            self.assertFalse(look.is_alive())               # who only reads does not wait
            change.join(0.5)
            self.assertEqual(said, [])
        change.join(10)
        self.assertEqual(len(said), 1)

    def test_the_page_says_when_no_admin_is_left(self):
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel"), "Content-Type": "application/json"}
        for op, listed, left in (("admins", people(anna=["admins"], olga=["admins"]), False), ("admins", people(anna=["admins"]), True),
                                 ("public-delete", people(anna=["admins"]), False)):       # (a public account of that name is somebody else's)
            with mock.patch.object(self.c, "accounts", lambda *a, **kw: listed if a == ("list",) else []):
                status, got = self.get("/api/accounts", token, "POST", {"op": op, "name": "anna", "note": "off", "last": True})
            self.assertEqual((status, "No admin is left" in got["said"]), (200, left), got)

    def test_the_last_admin_is_asked_about_once_more_when_the_list_changed(self):
        """The page asked "Remove anna from admins?" while there were two. By the click olga was gone: nobody asked about the last one."""
        import threading
        import urllib.parse
        listed = [people(anna=["admins"], olga=["admins"])]
        done, slow = [], threading.Event()

        def accounts(*argv, **kw):
            if argv[0] in ("list", "groups"):
                return listed[0]
            if argv[0] not in ("member", "role", "disable", "delete"):
                return []
            slow.wait(0.2)
            done.append(argv)
            gone = argv[2] if argv[0] == "member" else argv[1]
            listed[0] = [p for p in listed[0] if p["name"] != [gone]] + people(**{gone: []})
        self.enterContext(mock.patch.object(self.c, "accounts", accounts))
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel"), "Content-Type": "application/json"}
        do = lambda **body: self.get("/api/accounts", token, "POST", body)      # noqa: E731

        def fields():           # what the page's own button of anna's sends
            self.c.accounts_anew()
            acts = self.get("/accounts", {"Authorization": token["Authorization"], "Accept": "application/json"})[1]["acts"]
            return {k: v["fields"] for k, v in acts.items() if v and k.endswith((":anna", ":olga")) and "last" in (v.get("fields") or {})}
        self.assertEqual(fields(), {})
        # both at the same moment: the second one is asked
        got = []
        two = [threading.Thread(target=lambda n=n: got.append(do(op="admins", name=n, note="off"))) for n in ("anna", "olga")]
        for t in two:
            t.start()
        for t in two:
            t.join(20)
        self.assertEqual((sorted(s for s, _g in got), len(done)), ([200, 400], 1), got)
        left = next(n for n in ("anna", "olga") if ("member", "admins", n, "off") not in done)
        no = next(g for s, g in got if s == 400)
        self.assertEqual((no["reason"], no["error"].startswith(left + " is the last admin now: only the network password logs in then."),
                          "Nothing was changed" in no["error"]), ("last-admin", True, True), no)
        # a controller that knows nothing of it chooses the same again, and that is its yes
        listed[0] = people(anna=["admins"])
        self.assertEqual(do(op="delete", name="anna")[0], 400)
        self.assertEqual(do(op="disable", name="anna")[0], 400)     # (at once, as a double click: no yes)
        self.now[0] += 5
        self.assertEqual((do(op="disable", name="anna")[0], done[-1]), (200, ("disable", "anna")))
        # the page's form: its question of now says it, so that click is the yes
        listed[0] = people(anna=["admins"], ben=["operators"])
        now = fields()
        self.assertEqual({k.split(":")[0] for k in now}, {"account-group", "account-role", "account-disable", "account-delete"})
        self.assertEqual({v["last"] for v in now.values()}, {"1"})
        opener, count = urllib.request.build_opener(urllib.request.HTTPCookieProcessor()), len(done)
        for more, words in (({}, "anna is the last admin now"), ({"last": "1"}, "No admin is left")):
            form = urllib.parse.urlencode(dict({"name": "anna", "note": "viewer", "csrf": self.c.csrf(self.admin.split("=", 1)[1])}, **more)).encode()
            with opener.open(urllib.request.Request(self.url + "/accounts/role", data=form, headers={"Cookie": self.admin}), timeout=20) as r:
                self.assertIn(words, r.read().decode())
        self.assertEqual(done[count:], [("role", "anna", "viewer")])

    def test_what_the_accounts_say_now_is_asked_although_they_were_down(self):
        """The mark that they did not answer, 30 s old, was kept: a person's offboarding took the old error for the state of now."""
        with mock.patch.object(self.c, "accounts", side_effect=util.KiwiError("no answer")), self.assertRaises(util.KiwiError):
            self.c.accounts_read("groups")
        self.c.accounts_anew("list")
        with mock.patch.object(self.c, "accounts", return_value=["anna"]):
            self.assertEqual(self.c.accounts_read("list"), ["anna"])

    def test_a_list_read_before_a_change_is_not_kept_after_it(self):
        """The directory's look found the admin that the page had just taken away, and took the last one too."""
        import threading
        begun, go, change = threading.Event(), threading.Event(), self.c.accounts
        now = [["anna", "olga"]]

        def accounts(*argv, **kw):
            if argv != ("groups",):
                return change(*argv, **kw)
            got = list(now[0])
            if not begun.is_set():
                begun.set()
                go.wait(10)
            return got
        with mock.patch.object(self.c, "accounts", accounts):
            early = threading.Thread(target=self.c.accounts_read, args=("groups",))
            early.start()
            begun.wait(10)
            now[0] = ["olga"]
            self.c.accounts("member", "admins", "anna", "off", user="admin")
            go.set()
            early.join(10)
            self.assertEqual(self.c.accounts_read("groups"), ["olga"])

    def test_the_turn_ends_once_the_role_is_noted_and_the_wait_for_it_ends_too(self):
        import threading
        free = []

        def look():
            t = threading.Thread(target=lambda: free.append(self.c.accounts_turn.acquire(blocking=False) and not self.c.accounts_turn.release()))
            t.start()
            t.join()
        note = self.c.role_note
        with mock.patch.object(self.c, "role_note", lambda *a, **kw: (look(), note(*a, **kw))):
            self.c.accounts("member", "admins", "anna", "off", user="admin")
        look()
        self.assertEqual(free, [False, True])
        # a request does not wait for ever, and only so many wait at all
        token = {"Authorization": "Bearer " + self.c._controller_token("pixel"), "Content-Type": "application/json"}
        ask = lambda: self.get("/api/accounts", token, "POST", {"op": "admins", "name": "anna", "note": "off"})     # noqa: E731
        with mock.patch.object(self.c, "ACCOUNTS_WAIT", 0.2), self.c.accounts_turn:
            status, got = ask()
            self.assertEqual((status, "still under way" in got["error"]), (400, True), got)
            with mock.patch.object(self.c.lock, "WAITERS", 0):
                self.assertEqual(ask()[0], 503)

    def test_the_password_when_the_last_admin_went_at_the_accounts(self):
        """Emergency only: the kept roles can be an hour old, so the accounts are asked before the password is refused."""
        self.read(people(anna=["admins"]))
        self.c.set_password_emergency(True)
        self.c._password_put(lambda kept, been: been.add("anna"))
        with mock.patch.object(self.c, "accounts_answer", lambda: True):
            for listed, way_in in ((people(anna=["admins"]), False), (people(anna=["operators"]), True), ([], True)):
                self.read(people(anna=["admins"]))
                with mock.patch.object(self.c, "accounts_read", lambda *a, now=listed: now):
                    self.assertEqual(self.c.login(self.PW, "10.0.0.7") is not None, way_in, listed)
            self.read(people(anna=["admins"]))
            with mock.patch.object(self.c, "accounts_read", side_effect=util.KiwiError("no answer")):
                self.assertIsNone(self.c.login(self.PW, "10.0.0.7"))             # as it was kept

    def invites(self):
        return sorted(j["by"] for j in self.c._joins.values())

    def test_an_admins_invites_end_with_the_admin(self):
        """What joins with one is a controller with everything: void as soon as who made it is no admin any more, also when
        another role is left, and whichever way it was learned."""
        ways = {"the page": lambda: self.c.accounts("member", "admins", "olga", "off", user="admin"),
                "the role menu": lambda: self.c.accounts("role", "olga", "operator", user="admin"),
                "a directory": lambda: self.c.accounts("group", "admins", "remove", "olga", user="scim"),
                "read at the accounts": lambda: self.read(people(anna=["admins"], olga=["operators"]))}
        silent, answers = self.c.kiwi, [sys.executable, "-c", """import sys; "list" in sys.argv and sys.exit(1); print('{"groups": ["operators"]}')"""]     # (as `accounts role`)
        for way, change in ways.items():
            self.c.kiwi = silent
            self.read(people(anna=["admins"], olga=["admins", "operators"]))
            self.c._joins.clear()
            for who in ("olga", "anna"):
                self.c.new_invite("http://x", user="account:" + who)
            self.assertEqual(self.invites(), ["account:anna", "account:olga"], way)
            self.c.kiwi = answers
            change()
            self.assertEqual(self.c.account_role("olga"), "operator", way)
            self.assertEqual(self.invites(), ["account:anna"], way)

    def test_a_deleted_persons_controllers_are_nobodys(self):
        """The next person of that name does not lend their role to a phone of the one before."""
        self.read(people(anna=["admins"], olga=["admins"]))
        for name, person in (("pixel", "olga"), ("lime", "olga"), ("fig", "anna")):
            self.c.set_person(name, person)
        self.assertEqual(self.roles_of("pixel", "lime", "fig"), ["admin"] * 3)
        self.c.accounts("disable", "olga", user="admin")
        self.assertEqual(self.c.controller_persons()["pixel"], "olga")               # (disabled: it can come back)
        self.c.accounts("delete", "olga", user="admin")
        self.read(people(anna=["admins"], olga=["admins"]))                          # another olga
        self.assertEqual(self.c.controller_persons(), {"pixel": "-", "lime": "-", "fig": "anna"})
        self.assertEqual(self.roles_of("pixel", "lime", "fig"), ["", "", "admin"])

    def test_an_account_deleted_elsewhere_too(self):
        from kiwiserver import fleetstate
        self.read(people(anna=["admins"], olga=["admins"]))
        self.c.set_person("pixel", "olga")
        gone = {"people": {"gone": {"id-1": {"name": "olga", "day": "2026-12-20", "why": "deleted"},
                                    "id-2": {"name": "anna", "day": "2026-12-20", "why": "disabled"}}}}
        with mock.patch.object(fleetstate, "read", lambda *a, **kw: gone):
            self.c._persons_gone()
            self.assertEqual(self.c.controller_persons(), {"pixel": "-"})
            self.c.set_person("pixel", "olga")                                       # the next olga's now, said by an admin
            self.c._persons_gone()
            self.assertEqual(self.c.controller_persons(), {"pixel": "olga"})         # (each deleted account counts once)

    def test_a_public_accounts_name_is_nobodys_here(self):
        self.read(people(anna=["admins"]))
        self.c.set_person("fig", "anna")
        cookie = self.login("anna", ["admins"])
        for what in ("disable", "delete"):
            self.c.accounts(what, "anna", "--public", user="admin")
        self.assertEqual(self.c.account_role("anna"), "admin")
        self.assertEqual(self.c.controller_persons(), {"fig": "anna"})
        self.assertEqual(self.me(cookie=cookie)[0], 200)

    def test_a_job_that_waited_asks_for_the_role_again(self):
        """Queued behind a long one, its person loses the role: it does not begin."""
        self.read(people(anna=["admins"], olga=["admins"]))
        self.c.set_person("pixel", "olga")
        may_no_more = lambda who, action, person="", at="": self.c._may_no_more(        # noqa: E731
            {"user": who, "person": person, "action": action, "ask": {"at": at} if at else {}})
        mine = (("account:olga", "rotate"), ("pixel", "rotate"), ("account:olga", "status"), ("admin", "rotate"), ("control", "rotate"))
        self.assertEqual([may_no_more(*m) for m in mine], [""] * 5)
        self.read(people(anna=["admins"], olga=["operators"]))
        self.assertEqual([bool(may_no_more(*m)) for m in mine], [True, True, False, False, False])
        self.read(people(anna=["admins"]))
        self.assertEqual([bool(may_no_more(*m)) for m in mine], [True, True, True, False, False])
        self.assertIn("olga may not do this any more", may_no_more("account:olga", "status"))

        held = threading.Event()
        self.read(people(anna=["admins"], olga=["admins"]))
        self.c.argv = lambda *a, **kw: [sys.executable, "-c", "print('ran')"]
        run, first = self.c._may_no_more, []

        def hold(meta):
            if not first:
                first.append(meta["id"])
                held.wait(20)
            return run(meta)
        with mock.patch.object(self.c, "_may_no_more", hold):
            a = self.c.start("check", user="account:anna")
            t = threading.Thread(target=lambda: (time.sleep(0.5), self.read(people(anna=["admins"])), held.set()), daemon=True)
            t.start()
            b = self.c.start("check", user="account:olga")
            for _ in range(200):
                if self.c.job(b)["state"] not in ("waiting", "running"):
                    break
                time.sleep(0.1)
        self.assertEqual(self.c.job(a)["state"], "ok")
        self.assertEqual(self.c.job(b)["state"], "failed")
        self.assertIn("may not do this any more", self.c.log(b)[0])

    def ended(self, jid):
        for _ in range(400):
            job = self.c.job(jid) or {}
            if job.get("state") not in ("waiting", "running"):
                break
            time.sleep(0.1)
        return job.get("state"), self.c.log(jid)[0]

    def behind_a_job(self, user, then):
        """`user`'s rotation waits behind a job that runs, and `then` happens meanwhile: how the rotation ended."""
        go = os.path.join(self.tmp, "go-%d" % time.monotonic_ns())
        self.c.argv = lambda action, *a, **kw: [sys.executable, "-c", "import os, time\nwhile not os.path.exists(%r): time.sleep(0.05)" % go
                                                if action == "check" else "print('ran')"]
        # (jobs of a machine: what waits to change the network's data goes before them, as for most jobs)
        self.enterContext(mock.patch.object(self.c, "_machines_of", lambda _meta: {"m1"}))
        first = self.c.start("check", user="admin")
        for _ in range(100):
            if self.c.job(first)["state"] == "running":
                break
            time.sleep(0.05)
        jid = self.c.start("rotate", user=user)
        t = threading.Thread(target=then, daemon=True)
        t.start()
        for _ in range(200):                # (it is done, or waits for the job that runs)
            if not t.is_alive() or self.c.lock._asking:
                break
            time.sleep(0.05)
        util.write_text(go, "")
        got = self.ended(jid)
        t.join(20)
        return got

    def test_a_controller_removed_or_offboarded_meanwhile_starts_nothing(self):
        """A controller is removed under the lock its own job waits for; an offboarding ends its person before that."""
        for roles in (True, False):
            for name in ("pixel", "lime", "fig"):
                if name not in dict(self.c.controllers()):
                    self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.read(people(anna=["admins"], olga=["admins"]))
            for name, person in (("pixel", "olga"), ("lime", "anna")):
                self.c.set_person(name, person)
            self.c.set_roles(roles)
            state, said = self.behind_a_job("pixel", lambda: self.c.remove("pixel", "account:anna"))
            self.assertEqual((state, "may not do this any more" in said, "ran" in said.splitlines()), ("failed", True, False), roles)
            self.assertEqual(self.behind_a_job("lime", lambda: None)[0], "ok", roles)
            self.c.set_person("fig", "olga")
            for user in ("fig", "account:olga"):
                self.c._barred = (set(), set())
                state, said = self.behind_a_job(user, lambda: setattr(self.c, "_barred", ({"fig"}, {"olga"})))
                self.assertEqual((state, "may not do this any more" in said), ("failed", True), (user, roles))
            self.c._barred = (set(), set())

    def test_the_game_page_goes_on_with_roles(self):
        from kiwiserver import play
        self.read(people(anna=["admins"], bert=["games"]))
        self.c.argv = lambda *a, **kw: [sys.executable, "-c", "print('ran')"]
        self.c.set_person("pixel", "anna")
        self.assertTrue(self.c.roles_on())
        with mock.patch.object(play, "allowed", lambda *a, **kw: True):
            self.assertEqual(self.ended(self.c.play_start("bert", "papaya", "kn-minecraft", "start"))[0], "ok")

    def test_an_offboarding_goes_on_without_who_began_it(self):
        """Its rotation is the network's: done also when its admin is none any more; Retry is by who pressed it."""
        self.c.argv = lambda *a, **kw: [sys.executable, "-c", "raise SystemExit(%d)" % fails[0]]
        fails, now = [1], people(anna=["operators"], bo=["admins"])
        self.read(people(anna=["admins"], bo=["admins"], olga=["admins"]))
        self.c.set_person("lime", "bo")
        o = self.c.offboarding()
        with self.c.offboard_lock:
            o._write({"name": "olga", "display": "Olga", "begun": int(self.c.clock()), "by": "account:anna", "person": "anna", "ended": None,
                      "steps": [{"key": "ssh", "title": "SSH keys", "why": "x", "state": "waiting"}], "hand": [], "also": [], "rotated": {"ssh": [None, None]}})
        self.read(now)
        with mock.patch.object(self.c, "accounts_read", lambda *a: now):
            (jid,) = o.tick()
            state, said = self.ended(jid)
            self.assertEqual((state, "may not" in said), ("failed", False))
            o.tick()
            o.mark("olga", "ssh", "retry", "account:bo")
            fails[0] = 0
            (jid,) = o.tick()
            self.assertEqual((self.ended(jid)[0], self.c.job(jid)["user"]), ("ok", "account:bo"))

    def test_update_network_goes_on_for_the_person_a_shared_controller_named(self):
        from kiwiserver import selfupdate
        self.c.argv = lambda *a, **kw: [sys.executable, "-c", "print('ran')", "--update", "papaya"]
        self.read(people(anna=["admins"], olga=["operators"]))
        self.c.set_person("lime", "anna")
        self.c.set_person("pixel", "*")
        said = controlmod.SAID_PERSON.set("olga")
        try:
            with mock.patch.object(self.c, "newest_release", lambda: "99.0.0"), mock.patch.object(selfupdate, "takes", lambda *a: True), \
                    mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "papaya"}):
                self.ended(self.c.start("update", user="pixel"))
        finally:
            controlmod.SAID_PERSON.reset(said)
        self.assertEqual(selfupdate.read(self.c.dir)["person"], "olga")
        with mock.patch.object(selfupdate, "due", lambda d, *a: dict(selfupdate.read(d), moved=True)):
            jid = self.c.handed_tick()
        self.assertEqual((self.ended(jid)[0], self.c.job(jid)["person"]), ("ok", "olga"))

    ID = "11111111-1111-1111-1111-%012d"

    def with_ids(self, listed, **ids):
        return [dict(p, uuid=[self.ID % ids[p["name"][0]]]) for p in listed]

    def test_the_next_person_of_a_name_is_somebody_else(self):
        """Erased, or deleted with Kanidm's own tool: no list of deleted accounts names them. The account's id does."""
        self.read(self.with_ids(people(anna=["admins"], olga=["admins"]), anna=1, olga=2))
        self.c.set_person("pixel", "olga")
        self.c.set_person("fig", "anna")
        self.read(people(anna=["admins"]))                                      # (gone, and nobody said so)
        self.assertEqual(self.roles_of("pixel", "fig"), ["", "admin"])
        self.read(self.with_ids(people(anna=["admins"], olga=["admins"]), anna=1, olga=3))
        self.assertEqual(self.roles_of("pixel", "fig"), ["", "admin"])
        self.assertEqual(self.c._whose()["controllers"]["pixel"]["person"], "-")
        self.c.set_person("pixel", "olga")                                      # hers, says an admin
        self.read(self.with_ids(people(anna=["admins"], olga=["admins"]), anna=1, olga=3))
        self.assertEqual(self.roles_of("pixel"), ["admin"])

    def test_an_id_that_was_not_known_comes_with_the_next_look(self):
        self.read(people(anna=["admins"], olga=["admins"]))
        self.c.set_person("pixel", "olga")
        self.assertEqual(self.c._roles_looked, 0)
        self.read(self.with_ids(people(anna=["admins"], olga=["admins"]), anna=1, olga=2))
        self.assertEqual(self.c._whose()["controllers"]["pixel"]["id"], self.ID % 2)
        self.read(self.with_ids(people(anna=["admins"], olga=["admins"]), anna=1, olga=3))
        self.assertEqual(self.roles_of("pixel"), [""])

    def test_a_new_account_has_no_controllers_of_an_older_one(self):
        self.read(people(anna=["admins"], olga=["admins"]))
        self.c.set_person("pixel", "olga")
        self.c.accounts("create", "olga", "Olga", user="admin")
        self.assertEqual((self.c.controller_persons(), self.roles_of("pixel")), ({"pixel": "-"}, [""]))

    def test_an_erase_ends_the_role_and_the_controllers(self):
        self.read(people(anna=["admins"], olga=["admins"], bo=["admins"]))
        for name, person in (("pixel", "olga"), ("lime", "bo"), ("fig", "anna")):
            self.c.set_person(name, person)
        for name, erased in (("olga", ["cloud@papaya", "accounts@papaya"]), ("bo", ["cloud@papaya"])):       # (bo's account stays)
            said = json.dumps({"erase": name, "erased": erased, "kept": [], "failed": [], "by_hand": []})
            self.c.argv = lambda *a, **kw: [sys.executable, "-c", "print(%r)" % said]                       # noqa: B023
            self.assertEqual(self.ended(self.c.start("erase", user="account:anna", at=name))[0], "ok")
        self.assertEqual([self.c.account_role(n) for n in ("olga", "bo")], ["", "admin"])
        for _ in range(100):
            if self.c._whose()["controllers"]["pixel"]["person"] == "-":        # (written once the job let go of the lock)
                break
            time.sleep(0.05)
        self.assertEqual(self.c.controller_persons(), {"pixel": "-", "lime": "bo", "fig": "anna"})

    def test_nobodys_at_once_while_a_job_runs(self):
        """The control node's loop looks after the machines too: it does not wait for a job's end. The role ends all the same."""
        from kiwiserver import fleetstate
        self.read(people(anna=["admins"], olga=["admins"]))
        self.c.set_person("pixel", "olga")
        gone = {"people": {"gone": {"id-1": {"name": "olga", "day": "2026-12-20", "why": "deleted"}}}}
        with mock.patch.object(fleetstate, "read", lambda *a, **kw: gone):
            with self.c.lock:
                began = time.monotonic()
                self.c.accounts("delete", "bert", user="scim")                  # (no controllers of theirs: nothing to wait for)
                self.assertLess(time.monotonic() - began, 4)
                began = time.monotonic()
                self.c._persons_gone()
                self.assertLess(time.monotonic() - began, 8)
                self.assertEqual((self.roles_of("pixel"), self.c._whose()["controllers"]["pixel"]["person"]), ([""], "olga"))
            self.c._persons_gone()
            self.assertEqual(self.c._whose()["controllers"]["pixel"]["person"], "-")
            self.assertEqual(self.c._whose()["over"], ["id-1"])
            # the control node's own look at the accounts beside this one may have said it again after it was written: the
            # next one takes that back (it failed once on a slow runner, 23 Dec 2026)
            self.c._nobodys(["pixel"])
            self.assertTrue(self.c._no_ones)
            self.c._persons_gone()
            self.assertEqual(self.c._whose()["controllers"]["pixel"]["person"], "-")
            for _ in range(50):
                if not self.c._no_ones:
                    break
                time.sleep(0.1)
            self.assertFalse(self.c._no_ones)

    def test_no_controller_is_called_as_what_starts_jobs_by_itself(self):
        for name in self.c.AUTOMATIC + self.c.OWN:
            self.assertIn(name, controlmod.OWN_USERS)

    def test_a_controller_is_not_taken_for_the_pages_login_by_its_name(self):
        """A joining computer names itself: one called admin is a controller like any other."""
        self.read()
        self.c.store.add("admin", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("pixel", "olga")                                      # (persons are in use)
        self.assertEqual(self.me("admin")[1], {"role": None, "may": [], "name": "admin", "person": ""})
        with self.assertRaisesRegex(util.KiwiError, "no such controller"):       # (one of that name joined before: a new one gets a number)
            self.c.set_person("admin", "olga")
        self.assertEqual(self.get("/api/fleet", {"Authorization": "Bearer " + self.c._controller_token("admin")}),
                         (403, {"error": "role", "needs": "admin"}))
        self.assertEqual(self.me(cookie=self.admin)[1], {"role": "admin", "may": may.may("admin"), "name": "admin", "person": ""})
        self.assertEqual((self.c.role_of("pixel"), self.c.role_of("account:"), self.c.role_of("")), ("", "", ""))     # (no login of the page)

    def test_the_accounts_page_gives_the_group(self):
        asked = []
        with mock.patch.object(self.c, "accounts", lambda *argv, user="admin": asked.append(argv) or {}):
            token = {"Authorization": "Bearer " + self.c._controller_token("pixel")}
            self.assertEqual(self.get("/api/accounts", token, "POST", {"op": "operators", "name": "Olga"})[0], 200)
            self.assertEqual(self.get("/api/accounts", token, "POST", {"op": "operators", "name": "olga", "note": "off"})[0], 200)
        self.assertEqual(asked, [("member", "operators", "olga", "on"), ("member", "operators", "olga", "off")])
        with mock.patch.object(self.c, "accounts", lambda *argv, user="admin": asked.append(argv) or {}):
            self.assertEqual(self.get("/api/accounts", token, "POST", {"op": "viewers", "name": "vik"})[0], 200)
        self.assertEqual(asked[-1], ("member", "viewers", "vik", "on"))
        with mock.patch.object(self.c, "accounts", lambda *argv, user="admin": asked.append(argv) or {}):
            self.assertEqual(self.get("/api/accounts", token, "POST", {"op": "role", "name": "Vik", "note": "operator"})[0], 200)
        self.assertEqual(asked[-1], ("role", "vik", "operator"))

    def test_the_menu_offers_the_other_roles(self):
        do = lambda **p: [(e["do"], bool(e.get("ask"))) for e in ui.role_menu(dict({"name": "vik"}, **p))]                # noqa: E731
        self.assertEqual(do(role="viewer"), [("account-role:admin:vik", True), ("account-role:operator:vik", False),
                                             ("account-role:none:vik", False)])
        self.assertEqual(do(), [("account-role:admin:vik", True), ("account-role:operator:vik", False), ("account-role:viewer:vik", False)])
        self.assertEqual(do(role="admin"), [("account-role:operator:vik", True), ("account-role:viewer:vik", True), ("account-role:none:vik", True)])
        raw = [{"name": ["vik"], "memberof": ["viewers@id.x", "operators@id.x", "games@id.x"]}, {"name": ["bo"], "memberof": []}]
        self.assertEqual([(p["name"], p["role"]) for p in ui.account_people(raw)], [("bo", ""), ("vik", "operator")])

    def test_a_role_goes_into_its_group_first(self):
        """The command: the new role's group, then out of the others; what the accounts say after it is what counts."""
        from kiwiserver import remote
        for want, on in (("admin", "admins"), ("operator", "operators"), ("viewer", "viewers"), ("none", None)):
            ran = []

            def run(_target, script, **_kw):
                words = [line.split(" || ")[0].split()[-4:] for line in script.splitlines() if " member " in line]        # noqa: B023
                ran.extend(tuple(w[1:]) for w in words)                                                    # noqa: B023
                self.assertLess(script.index(" members admins"), script.index(" member "))                 # (asked before it changes)
                return ('{"group": "admins", "members": ["anna", "olga"]}\n' if want != "viewer" else "").encode() + "".join(   # noqa: B023
                    '{"name": "%s", "group": "%s", "member": "%s"}\n' % (n, g, o) for _m, g, n, o in words).encode()
            with mock.patch.object(remote, "run", run), mock.patch.object(remote, "reach", lambda h, ssh: "x"):
                got = cli.accounts_role(None, None, ["olga", want])
            self.assertEqual((got["role"], got["groups"], got["was_admin"], len(ran)), (want, [on] if on else [], want != "viewer", 3))
            if on:
                self.assertEqual(ran[0], (on, "olga", "on"))
            self.assertEqual([o for _g, _n, o in ran], (["on"] if on else ["off"]) + ["off", "off"])
        with mock.patch.object(remote, "run", lambda *a, **kw: b'{"group": "admins", "member": "on"}'), \
                mock.patch.object(remote, "reach", lambda h, ssh: "x"), self.assertRaisesRegex(cli.KiwiError, "did not take"):
            cli.accounts_role(None, None, ["olga", "viewer"])
        for wrong in (["olga"], ["olga", "boss"], []):
            with self.assertRaises(cli.KiwiError):
                cli.accounts_role(None, None, wrong)

    def test_a_role_set_here_counts_at_once(self):
        """An admin made an operator: the login goes on as an operator's, it does not end in between; none: it ends."""
        self.read(people(anna=["admins"], olga=["admins"]))
        ended = []
        answers = {"operator": ["operators"], "none": []}

        def run(argv, **_kw):
            if "role" not in argv:              # (a look the page takes meanwhile: no answer)
                return mock.Mock(returncode=1, stderr="", stdout="")
            role = argv[argv.index("role") + 2]
            return mock.Mock(returncode=0, stderr="", stdout=json.dumps({"name": "olga", "role": role, "groups": answers[role]}))
        with mock.patch.object(controlmod.subprocess, "run", run), \
                mock.patch.object(self.c, "sessions_end", lambda name, why: ended.append(name)):
            self.c.accounts("role", "olga", "operator")
            self.assertEqual((self.c.account_role("olga"), ended), ("operator", []))
            self.c.accounts("role", "olga", "none")
            self.assertEqual((self.c.account_role("olga"), "olga" in ended), ("", True))
        self.assertEqual(self.c.account_role("anna"), "admin")
        self.assertEqual([a["name"] for a in self.c.audit_tail(5) if a["what"] == "accounts: role"][:2], ["olga none", "olga operator"])


if __name__ == "__main__":
    unittest.main()
