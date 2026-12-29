"""The control page's guards (the security scan of 20 Dec 2026, backlog 241): what a stranger may send, how long a login counts,
the recovery key, the controllers' hello, and three small bugs of the outside review."""
import json
import os
import socket
import stat
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, WebBase, _have_web, have  # noqa: E402
from kiwiserver import agent, clientagent, control as controlmod, machineagent, recovery, store  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

AGE = have("age") and have("age-keygen")


@unittest.skipUnless(AGE and _have_web(), "age, fastapi or uvicorn not installed")
class WhatAStrangerMaySend(WebBase):
    def chunked(self, path, size, end=True, kind="application/json"):
        """The status line for `size` bytes without a Content-Length, as anyone can send them. end=False: more would follow."""
        host, port = self.url[7:].split(":")
        with socket.create_connection((host, int(port)), timeout=20) as s:
            s.sendall(("POST %s HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nContent-Type: %s\r\n\r\n"
                       % (path, host, kind)).encode())
            while size:
                n = min(size, 65536)
                s.sendall(b"%x\r\n" % n + b"x" * n + b"\r\n")
                size -= n
            if end:
                s.sendall(b"0\r\n\r\n")
            return s.recv(4096).split(b"\r\n")[0].decode()

    def test_a_body_is_refused_while_it_arrives(self):
        for path, limit in (("/api/report", machineagent.LIMIT), ("/api/v1/report", machineagent.LIMIT),
                            ("/api/client-report", clientagent.LIMIT), ("/api/client/report", clientagent.LIMIT),
                            ("/api/controller/hello", 1 << 20), ("/api/controller/join", 1 << 20)):
            self.assertIn(" 413 ", self.chunked(path, limit + 1, end=False), path)      # one byte over, and not waited for the rest
        self.assertIn(" 413 ", self.chunked("/login", (1 << 20) + 1, end=False, kind="application/x-www-form-urlencoded"))

    def test_a_declared_size_is_enough_to_say_no(self):
        # (the headers alone: a client that goes on sending sometimes finds the connection closed before it reads the answer)
        host, port = self.url[7:].split(":")
        with socket.create_connection((host, int(port)), timeout=20) as s:
            s.sendall(("POST /api/report HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n" % (host, machineagent.LIMIT + 1)).encode())
            got = b""
            while b"too big" not in got:
                more = s.recv(4096)
                if not more:
                    break
                got += more
        self.assertIn(b" 413 ", got.split(b"\r\n")[0])
        self.assertIn(b'{"error": "too big"}', got.replace(b'":"', b'": "'))

    def test_what_is_in_order_passes(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.assertIn(" 403 ", self.chunked("/api/report", 65536))              # read, and its signature refused
        self.assertNotEqual(self.ask("/accounts/import", {"csv": "x" * (2 << 20), "csrf": "no"})[0], 413)

    def test_every_route_that_reads_a_body_is_behind_the_limit(self):
        from kiwiserver import bodylimit, web
        app = web.make_app(self.c)
        self.assertIn(bodylimit.BodyLimit, [m.cls for m in app.user_middleware])
        self.assertEqual(bodylimit.BodyLimit(None, [("/scim/", 5), ("/a", None)]).limit_of("/scim/v2/Users"), 5)
        self.assertIsNone(bodylimit.BodyLimit(None, [("/scim/", 5), ("/a", None)]).limit_of("/a"))
        self.assertEqual(bodylimit.BodyLimit(None, [("/a", None)]).limit_of("/ab"), bodylimit.DEFAULT)

    def test_a_change_over_the_api_with_the_pages_login_comes_from_the_page(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)

        def stop(path="/api/jobs/none/stop", **headers):
            req = urllib.request.Request(self.url + path, data=b"", headers=dict({"Cookie": self.cookie}, **headers))
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                with e:
                    return e.code
        fine = stop(Origin=self.url)
        self.assertNotEqual(fine, 403)
        self.assertEqual(stop(), 403)
        self.assertEqual(stop(**{"Sec-Fetch-Site": "same-origin", "Origin": self.url}), fine)
        self.assertEqual(stop(**{"Sec-Fetch-Site": "same-origin", "Origin": "null"}), fine)   # (a form under no-referrer)
        self.assertEqual(stop(Origin="null"), 403)
        # nginx in front: https for the browser, http here, and Host without the port. Its own page is not refused for that
        self.assertEqual(stop(Origin=self.url.replace("http:", "https:"), Host="127.0.0.1"), fine)
        self.assertEqual(stop(**{"Sec-Fetch-Site": "same-site"}), 403)              # another app under this machine's name
        self.assertEqual(stop(**{"Sec-Fetch-Site": "cross-site"}), 403)
        self.assertEqual(stop(Origin="https://cloud.papaya.example"), 403)
        self.assertEqual(stop(**{"X-Kiwi-CSRF": self.c.csrf(self.cookie.partition("=")[2])}), fine)
        for path in ("/api/jobs/none/again", "/api/v1/jobs/none/stop", "/api/client/invite", "/api/v1/credential-reset/stop", "/api/credential-reset?what=stop"):
            self.assertEqual(stop(path, Authorization="Bearer invalid"), 403, path)

    def test_the_recovery_key_stays_whatever_address_asks(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        csrf = self.c.csrf(self.cookie.split("=", 1)[1])
        before = [n for n, _k in self.c.controllers()]
        self.assertIn("recovery", before)
        self.assertNotEqual(self.ask("/controllers/remove", {"name": "recovery", "csrf": csrf})[0], 303)
        self.assertEqual([n for n, _k in self.c.controllers()], before)

    def test_hello_takes_a_few_at_a_time(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        import threading
        go, codes = threading.Event(), []

        def slow(name):
            go.wait(10)
            return b"blob"

        def one():
            req = urllib.request.Request(self.url + "/api/controller/hello", data=b'{"name": "control"}')
            try:
                with urllib.request.urlopen(req, timeout=15) as r:
                    codes.append(r.status)
            except urllib.error.HTTPError as e:
                with e:
                    codes.append(e.code)
        from kiwiserver import web
        with mock.patch.object(self.c, "challenge", slow), mock.patch.object(web, "HELLO_WAIT", 1):
            ts = [threading.Thread(target=one) for _ in range(9)]
            for t in ts:
                t.start()
            end = time.time() + 10
            while codes.count(429) < 5 and time.time() < end:
                time.sleep(0.05)
            self.assertEqual(self.ask("/healthz")[0], 200)                          # the pages go on
            go.set()
            for t in ts:
                t.join()
            self.assertEqual((codes.count(429), codes.count(200)), (5, 4))
            codes.clear()
            one()
            self.assertEqual(codes, [200])                                          # and it is let in again
        codes.clear()
        with mock.patch.object(self.c, "challenge", lambda name: time.sleep(0.3) or b"blob"):
            ts = [threading.Thread(target=one) for _ in range(20)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        self.assertEqual(codes, [200] * 20)                                         # ordinary ones wait for their turn

    def test_a_network_backup_counts_once_it_went_out(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        with mock.patch.object(recovery, "record_copy") as noted:
            self.c.network_copy("admin")
            self.assertFalse(noted.called)                                          # made: nobody has it yet
            req = urllib.request.Request(self.url + "/backups/network.tar", headers={"Cookie": self.cookie})
            with urllib.request.urlopen(req) as r:
                got = r.read()
            self.assertTrue(got)
            end = time.time() + 10
            while not noted.called and time.time() < end:
                time.sleep(0.05)
            self.assertEqual(noted.call_args.kwargs, {"fetched": True, "data": got})      # (its key is read from what went out)
            # one that hangs up after the first bytes has no copy
            noted.reset_mock()
            host, port = self.url[7:].split(":")
            with mock.patch.object(self.c, "network_copy", lambda u: ("x.tar", b"x" * (40 << 20))):
                with socket.create_connection((host, int(port)), timeout=20) as s:
                    s.sendall(("GET /backups/network.tar HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\n\r\n" % (host, self.cookie)).encode())
                    self.assertIn(b"200 OK", s.recv(400))
                time.sleep(1.5)
            self.assertFalse(noted.called)

    def test_a_stream_ends_with_the_login(self):
        """It asked whether the login still holds only after 20 quiet seconds: with something changing all the time, never."""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        n, live = [0], [True]

        def changes():
            n[0] += 1
            return str(n[0])
        real = self.c.session
        with mock.patch.object(self.c, "changes", changes), mock.patch.object(self.c, "session", lambda t: real(t) if live[0] else None):
            req = urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": self.cookie})
            with urllib.request.urlopen(req, timeout=15) as r:
                got = r.readline() + r.readline()
                self.assertIn(b"event: ", got)
                live[0] = False
                end = time.time() + 10
                while b"event: gone" not in got and time.time() < end:
                    got += r.readline()
            self.assertIn(b"event: gone", got)

    def test_a_busy_control_node_still_knows_its_controllers(self):
        """The command line took any refusal of its hello for "unknown controller", and the app then offered to push over it."""
        from kiwiserver import controlsync, util
        answers = [(429, {}), (429, {}), (404, {"error": "unknown"})]
        api = controlsync.Api.__new__(controlsync.Api)
        api.u, api.call, api.token, api.again = mock.Mock(netloc="control.x"), lambda *a, **k: answers.pop(0), None, False
        with mock.patch.object(controlsync.time, "sleep"):
            with self.assertRaises(util.NamedError) as e:
                api.login("lime", "key", self.tmp)
            self.assertTrue(util.named(e.exception, "unknown-controller", "does not know"))
            self.assertEqual(answers, [])
            answers += [(429, {})] * 4
            with self.assertRaises(util.NamedError) as e:
                api.login("lime", "key", self.tmp)
            self.assertFalse(util.named(e.exception, "unknown-controller", "does not know"))


@unittest.skipUnless(AGE, "age not installed")
class HowLongALoginCounts(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.now = [1_000_000]
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"),
                                    clock=lambda: self.now[0])
        self.c.set_password("a long enough password")
        self.c.admin_client = lambda: {"client": "x", "secret": "y", "issuer": "z"}
        self.people = lambda *names: [{"name": [n], "memberof": ["admins@x" if n in names else "idm@x"]} for n in ("mira", "ben")]

    def test_no_admin_any_more_no_login_any_more(self):
        for argv in (("member", "admins", "mira", "off"), ("delete", "mira"), ("disable", "mira")):
            mira, ben = self.c.login_person("mira", groups=["admins"]), self.c.login_person("ben", groups=["admins"])
            self.now[0] += 5
            self.assertEqual((self.c.session(mira), self.c.session(ben)), ("account:mira", "account:ben"))
            fresh = self.c.refresh(mira)
            self.c.accounts(*argv)
            self.assertEqual([self.c.session(t) for t in (mira, fresh, ben)], [None, None, "account:ben"], argv)
            self.assertIsNone(self.c.refresh(mira))
            again = self.c.login_person("mira", groups=["admins"])                 # an admin again: a new login counts, at once
            self.assertEqual(self.c.session(again), "account:mira")
            self.now[0] += 5
        self.c.accounts("member", "games", "mira", "off")        # another group: nothing to do with it
        self.assertEqual(self.c.session(again), "account:mira")

    def test_changed_at_the_accounts_it_is_found_within_ten_minutes(self):
        self.c.lock_after = lambda: 30          # (the page does not lock in between: test_page_lock)
        mira = self.c.login_person("mira", groups=["admins"])
        self.c.session(mira)
        with mock.patch.object(self.c, "accounts_read", lambda *a: self.people("mira", "ben")):
            self.c.roles_tick()
        self.assertEqual(self.c.session(mira), "account:mira")
        self.now[0] += 60
        with mock.patch.object(self.c, "accounts_read", side_effect=AssertionError("asked every minute")):
            self.c.roles_tick()
        self.now[0] += 600
        with mock.patch.object(self.c, "accounts_read", side_effect=KiwiError("no answer")), self.assertRaises(KiwiError):
            self.c.roles_tick()
        self.assertEqual(self.c.session(mira), "account:mira")   # accounts that are down throw nobody out
        self.now[0] += 601
        with mock.patch.object(self.c, "accounts_read", lambda *a: self.people("ben")):
            self.c.roles_tick()
        self.assertIsNone(self.c.session(mira))

    def test_an_account_disabled_at_the_accounts_is_logged_out_too(self):
        """It stays in its groups, only its date says that it may not log in."""
        mira, ben = self.c.login_person("mira", groups=["admins"]), self.c.login_person("ben", groups=["admins"])
        self.c.session(mira), self.c.session(ben)
        people = self.people("mira", "ben")
        people[0]["account_expire"] = ["1970-01-01T00:00:00Z"]
        people[1]["account_expire"] = ["2099-01-01T00:00:00Z"]
        with mock.patch.object(self.c, "accounts_read", lambda *a: people):
            self.c.roles_tick()
        self.assertEqual((self.c.session(mira), self.c.session(ben)), (None, "account:ben"))

    def test_an_invite_ends_with_who_made_it(self):
        self.c.ca_pem = lambda: "pem"
        self.c.login_person("mira", groups=["admins"])
        with mock.patch.object(self.c, "accounts_read", lambda *a: self.people("mira")):
            self.c.new_invite("https://x", "account:mira")
        self.c.new_invite("https://x", "admin")
        self.assertEqual(sorted(j["by"] for j in self.c.invites_out()), ["account:mira", "admin"])
        self.c.accounts("member", "admins", "mira", "off")
        self.assertEqual([j["by"] for j in self.c.invites_out()], ["admin"])

    def test_a_controller_invite_is_for_who_is_an_admin_now(self):
        self.c.ca_pem = lambda: "pem"
        self.c.login_person("mira", groups=["admins"])
        with mock.patch.object(self.c, "accounts_read", lambda *a: self.people("mira")):
            self.assertIn("#join=", self.c.new_invite("https://x", "account:mira"))
        with mock.patch.object(self.c, "accounts_read", lambda *a: self.people("ben")), self.assertRaises(KiwiError):
            self.c.new_invite("https://x", "account:mira")
        self.c.login_person("olga", groups=["operators"])
        with self.assertRaises(KiwiError):                                          # (a role, and not that one)
            self.c.new_invite("https://x", "account:olga")
        self.assertIn("#join=", self.c.new_invite("https://x", "admin"))          # (the network's password)

    def test_a_controllers_token_is_kept_nowhere_and_bound_to_its_key(self):
        name, key = next((n, k) for n, k in self.c.controllers() if n != "control")
        with mock.patch.object(store, "encrypt_to", lambda key, data: data):
            tokens = [self.c.challenge(name).decode() for _ in range(3)]
        self.assertEqual([self.c.controller(t) for t in tokens], [name] * 3)       # several at once: two commands on one PC
        self.assertFalse(hasattr(self.c, "_tokens"))
        self.assertIsNone(self.c.challenge("nobody"))
        bad = tokens[0][:-2] + ("AA" if tokens[0][-2:] != "AA" else "BB")
        for t in (bad, "", None, "made-up", "é", "a" * 5000):
            self.assertIsNone(self.c.controller(t))
        with mock.patch.object(self.c, "controllers", lambda: [(name, "age1another")]):
            self.assertIsNone(self.c.controller(tokens[0]))                         # the name has another key now
        self.now[0] += 601
        self.assertIsNone(self.c.controller(tokens[0]))

    def test_every_machine_leaves_the_waiting_list(self):
        self.c._write_waiting({n: {"since": 1} for n in "abcd"})
        self.c.forget_waiting("a", "b", "c")
        self.assertEqual(sorted(self.c.waiting()), ["d"])

    def test_an_order_that_waits_is_never_dropped(self):
        def order(i, state):
            return {"id": "%d" % i, "host": "h%d" % i, "state": state, "at": self.now[0]}
        self.c._keep_orders([order(i, "waiting") for i in range(1001)] + [order(i, "ok") for i in range(2000, 2700)])
        got = self.c._orders()
        self.assertEqual(sum(o["state"] == "waiting" for o in got), 1001)
        self.assertEqual([o["id"] for o in got if o["state"] == "ok"], [str(i) for i in range(2200, 2700)])
        self.now[0] += machineagent.ORDER_AGE + 1
        self.c._keep_orders(got)                                                    # nobody took them: history now, the last 500
        self.assertEqual(len(self.c._orders()), 500)


class WhatARestoreLeft(unittest.TestCase):
    def test_an_app_kept_down_is_named(self):
        from kiwiserver import facts
        raw = "kiwi-facts=1\nnow=100000\nbackup=99000\nbackup_not_back=paperless cloud \n"
        got = facts.parse(raw, local_now=100000)
        self.assertEqual(got["backup"]["not_back"], ["paperless", "cloud"])
        _state, problems, _notes = facts.assess(got)
        said = [p for p in problems if p["key"] == "restore-broke"]
        self.assertEqual([(p["level"], p["text"]) for p in said], [("bad", "%s stays down: its restore broke off" % n) for n in ("paperless", "cloud")])
        self.assertTrue(all(p["hint"] and "backup.sh" not in p["hint"] for p in said))

    def test_a_restored_app_that_keeps_the_secrets_of_its_backup_is_named(self):
        from kiwiserver import facts, ui
        got = facts.parse("kiwi-facts=1\nnow=100000\nbackup=99000\nbackup_not_set=paperless.db_password.waits "
                          "paperless.admin_password.waits immich.admin_password.unknown ../x a.b.c \n", local_now=100000)
        self.assertEqual(len(got["backup"]["not_set"]), 3)
        wait, unknown = [p for p in facts.assess(got)[1] if p["key"].startswith("restore-")]
        rows = ui.problem_rows([("papaya", wait), ("papaya", unknown)], False)
        self.assertEqual([(p["level"], r["title"], [b["do"] for b in r["buttons"]]) for p, r in zip((wait, unknown), rows)],
                         [("warn", "paperless: older secrets", ["backup-now:papaya"]), ("warn", "immich: unknown password", ["backup-now:papaya", "lost"])])
        self.assertIn("next backup", rows[0]["info"])
        self.assertIn("in the app", rows[1]["info"])
        self.assertIn("another admin_password than any the network had", unknown["text"])

    def test_the_facts_script_joins_what_is_left_to_set(self):
        import subprocess
        from kiwiserver import facts
        (line,) = [x for x in facts.PROBE.splitlines() if "backup_not_set" in x]
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "kiwi", "backup"))
            with open(os.path.join(d, "kiwi", "backup", "not-set"), "w") as f:
                f.write("paperless db_password waits\nimmich admin_password unknown\n")
            r = subprocess.run(["bash", "-c", 'kv() { echo "$1=$2"; }; STACK_DIR=$1; %s' % line, "x", d], capture_output=True, text=True)
        got = facts.parse("kiwi-facts=1\nnow=100000\nbackup=99000\n" + r.stdout, local_now=100000)
        self.assertEqual(got["backup"]["not_set"], [["paperless", "db_password", "waits"], ["immich", "admin_password", "unknown"]])

    def test_a_password_a_person_set_is_not_named_after_a_rotation_looked_at_it(self):
        from kiwiserver import rotate, seedline
        pins = {rotate.THEIRS + "fig.kiwi/immich/admin_password": "1"}
        fleet, host = mock.Mock(pins=lambda: pins, has_seed=lambda: False), mock.Mock(hostname="fig.kiwi")
        m = {"backup": {"not_set": [["immich", "admin_password", "unknown"], ["paperless", "admin_password", "unknown"]]}}
        seedline.newer(fleet, host, m)
        self.assertEqual(m, {"backup": {"not_set": [["paperless", "admin_password", "unknown"]]}})

    def test_a_machine_with_newer_secrets_than_a_restored_network_is_named(self):
        from kiwiserver import facts, ui
        raw = "kiwi-facts=1\nnow=100000\nseeds=%s\n"
        self.assertEqual(facts.parse(raw % "seed cccccccccccc aaaaaaaaaaaa", local_now=100000)["seeds"], ["cccccccccccc", "aaaaaaaaaaaa"])
        for odd in ("", "nothing", "seed ../x", "seed"):
            self.assertNotIn("seeds", facts.parse(raw % odd, local_now=100000), odd)
        (p,) = [p for p in facts.assess(dict(facts.parse(raw % "", local_now=100000), newer_secrets=True))[1] if p["key"] == "newer-secrets"]
        (row,) = ui.problem_rows([("papaya", p)], False)
        self.assertEqual((p["key"], p["level"], row["title"], [(b["label"], b["do"]) for b in row["buttons"]]),
                         ("newer-secrets", "bad", "Newer service secrets", [("Rotate keys", "lost")]))
        self.assertIn("older backup", row["info"])

    def test_its_services_are_down_on_purpose_and_said_once(self):
        """Home named each container of the app as a fault of its own, with a Restart that systemd refuses (masked)."""
        from kiwiserver import facts
        raw = ("kiwi-facts=1\nnow=100000\nbackup=99000\nbackup_not_back=paperless \nbackup_kept_down=kn-paperless kn-paperless-db \n"
               "service=kn-paperless inactive\nservice=kn-paperless-db inactive\nservice=kn-vault inactive\n")
        got = facts.parse(raw, local_now=100000)
        self.assertEqual(got["kept_down"], ["kn-paperless", "kn-paperless-db"])
        _state, problems, _notes = facts.assess(got)
        self.assertEqual([(p["key"], p["target"]) for p in problems if p["key"] in ("service", "restore-broke")],
                         [("service", "kn-vault"), ("restore-broke", "paperless")])

    def test_home_and_its_backups_offer_both_ways_out(self):
        from kiwiserver import facts, ui
        got = facts.parse("kiwi-facts=1\nnow=100000\nbackup=99000\nbackup_not_back=paperless \n", local_now=100000)
        problems = [p for p in facts.assess(got)[1] if p["key"] == "restore-broke"]
        (row,) = ui.problem_rows([("papaya", p) for p in problems], False)
        self.assertEqual((row["title"], row["sub"]), ("paperless stays down", "Its restore broke off"))
        self.assertEqual([(b["label"], b["do"], b["ask"][0]) for b in row["buttons"]], [
            ("Restore again", "restore-app:paperless:papaya", "Restore paperless again?"),
            ("Start anyway", "start-anyway:paperless:papaya", "Start paperless on half of its data?")])
        machine = {"name": "papaya", "facts": got, "problems": problems}
        self.assertIn(row, ui.backup_rows(machine))
        self.assertNotIn("paperless stays down", [r["title"] for r in ui.backup_rows(machine, listed=True)])


class WhereTheAgentListens(unittest.TestCase):
    def test_only_in_a_folder_of_ones_own(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": d}):
                self.assertEqual(agent.socket_path(), os.path.join(d, "kiwi-server-agent.sock"))
                os.chmod(d, 0o777)
                real = os.lstat

                def no_login(p, *a, **k):
                    if str(p).startswith("/run/user/"):
                        raise FileNotFoundError(p)
                    return real(p, *a, **k)
                with mock.patch.object(os, "lstat", no_login):
                    self.assertIsNone(agent.socket_path())                          # others may write there
                    self.assertIsNone(agent.ask(["version"]))
                    self.assertEqual(agent.serve(), 0)
                    del os.environ["XDG_RUNTIME_DIR"]
                    self.assertIsNone(agent.socket_path())                          # (it was /tmp)
                os.chmod(d, stat.S_IRWXU)


if __name__ == "__main__":
    unittest.main()
