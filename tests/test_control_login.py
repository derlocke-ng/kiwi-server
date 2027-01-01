"""Logins on the control node, through the page, the game page and the API."""
import contextlib
import json
import re
import os
import sys
import threading
import time
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, eventually, have, serve_app  # noqa: E402
from kiwiserver import auditchain, conformity, control, copylogin, fleetstate, people, play, store, util  # noqa: E402


class Forms(HTMLParser):
    """What the page actually sends with a button, also with no script and no Origin."""
    def __init__(self, page, path="/"):
        super().__init__()
        self.path, self.posts, self.fields = path, {}, None
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and a.get("method", "").lower() == "post":
            self.fields = {}
            self.posts[urllib.parse.urljoin(self.path, a.get("action", ""))] = self.fields
        if tag == "input" and self.fields is not None and a.get("type") == "hidden":
            self.fields[a["name"]] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.fields = None


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class LoginTest(WebBase):
    def setUp(self):
        self.enterContext(mock.patch.dict(store.SCRYPT, n=2 ** 10))
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="192.168.2.0/24", KIWI_PROXY="127.0.0.1",
                                          KIWI_PLAY_HOST="play.example"))
        super().setUp()
        self.c.look = mock.Mock()
        self.c.arm_auto = mock.Mock()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.token = self.cookie.partition("=")[2]
        self.csrf = self.c.csrf(self.token)
        for name in ("phone", "laptop"):
            self.c.store.add(name, store.keygen(self.c.store.pq())[1])

    def send(self, path, body=None, who="", method=None, cookie="", form=None, url="", **headers):
        if who:
            headers["Authorization"] = "Bearer " + self.c._controller_token(who)
        if cookie:
            headers["Cookie"] = cookie
        data = None
        if isinstance(body, bytes):
            data = body
        elif form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request((url or self.url) + path, data=data, method=method, headers=headers)
        try:
            r = urllib.request.build_opener(Stay).open(req, timeout=20)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            raw = r.read()
            return r.status, json.loads(raw) if raw[:1] == b"{" else raw.decode(), r.headers

    def test_login_help_has_the_same_reach_as_recover(self):
        for headers in ({}, {"X-Real-IP": "192.168.2.42"}, {"X-Real-IP": "192.168.2.42", "Authorization": "Bearer invalid"}):
            self.assertEqual(self.send("/login/help", **headers)[0], self.send("/recover", **headers)[0])
        self.assertEqual(self.send("/login/help", form={})[0], 405)
        with mock.patch.object(self.c, "fresh", return_value=True):
            self.assertEqual(self.send("/login/help")[2]["location"], "/setup")

    def test_damage_reaches_the_login_page_and_api(self):
        from kiwiserver import cli, storeopen, web
        c = self.c
        util.write_text(c._whose_file(), "{")
        util.write_text(c.open_file, "{")
        for path in ("/unlock-page", "/recovery/try"):
            with self.subTest(path=path):
                status, page, _ = self.send(path, form={"password": self.PW, "csrf": self.csrf}, cookie=self.cookie)
                self.assertIn(status, (200, 503))
                self.assertIn("secrets/controllers.json", page)
        c.lock_store()
        # A readable copy can hide damage in the encrypted record until the password opens it.
        util.write_text(c._persons_file(), '{"controllers":{}}')
        _, page, _ = self.send("/login", form={"password": self.PW})
        self.assertIn("secrets/controllers.json", page)
        self.assertTrue(c.locked())
        util.write_text(c._persons_file(), "{")
        self.assertTrue(self.send("/healthz")[1]["damaged"])
        for path, form in (("/login", None), ("/login", {"password": self.PW}), ("/login/help", None),
                           ("/recover", {"password": self.PW, "again": self.PW})):
            with self.subTest(path=path, posted=bool(form)):
                status, page, _ = self.send(path, form=form)
                self.assertIn(status, (200, 503))
                self.assertIn("network data is damaged", page)
                self.assertIn(storeopen.COPY, page)
                self.assertNotIn(self.tmp, page)
        for path, options in (("/api/me", {"who": "phone"}), ("/api/store/open", {"who": "phone"}),
                              ("/api/store/open", {"who": "control"}),
                              ("/api/store/open", {"body": {}, "who": "phone"}),
                              ("/api/v1/store/open", {"body": {}, "Authorization": "Bearer bad", "X-Real-IP": "192.168.2.42"}),
                              ("/api/recovery/try", {"body": {"recovery": "x"}, "who": "control"})):
            with self.subTest(path=path, options=options):
                status, body, _ = self.send(path, **options)
                self.assertEqual(status, 503)
                self.assertIn(storeopen.COPY, body["error"])
                self.assertNotIn(self.tmp, str(body))
        self.assertTrue(c.locked())
        with mock.patch.object(control, "Control", return_value=c), mock.patch.object(web, "serve") as serve:
            cli.cmd_serve(types.SimpleNamespace(fleet=c.fleet_path, set_password=False, status_minutes=10, wait=True,
                                                https=False, listen="127.0.0.1:0"))
            serve.assert_called_once()

    def test_controller_lan(self):
        lan = {"X-Real-IP": "192.168.2.42"}
        self.assertEqual(self.send("/login", **lan)[0], 403)
        self.assertEqual(self.send("/api/me", cookie=self.cookie, **lan)[0], 403)
        self.assertEqual(self.send("/api/v1/me", who="phone", **lan)[0], 200)
        with mock.patch.object(self.c, "controller", return_value=None):
            self.assertEqual(self.send("/login", Authorization="Bearer invalid", **lan)[0], 403)
        self.assertEqual(self.send("/healthz", **lan)[0], 200)

    def test_lan_token_and_agents(self):
        from kiwiserver import controlsync, web
        with mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="127.0.0.0/8"):
            _, port = serve_app(self, web.make_app(self.c), log_level="error")
        url = "http://127.0.0.1:%d" % port
        for path in ("/login", "/recover", "/api/v1/setup", "/api/unknown"):
            with self.subTest(path):
                self.assertEqual(self.send(path, url=url, Authorization="Bearer invalid")[0], 403)
        self.assertEqual(self.send("/api/me", url=url, who="laptop")[0], 200)
        watch = self.send("/api/watch", {}, who="phone", url=url)[1]["token"]
        self.assertEqual(self.send("/api/v1/watch", url=url, Authorization="Bearer " + watch)[0], 200)
        with self.subTest("watch only"):
            self.assertEqual(self.send("/login", url=url, Authorization="Bearer " + watch)[0], 403)
        key, public = store.keygen(self.c.store.pq())
        self.c.store.add("lime", public)
        api = controlsync.Api(url)
        api.login("lime", key, self.tmp)
        self.c.clock = lambda: time.time() + 601
        self.assertEqual(api.call("GET", "/api/me"), (401, {"error": "who?"}))
        api.login("lime", key, self.tmp)
        self.assertEqual(api.call("GET", "/api/me")[1]["name"], "lime")

    def test_only_a_pass_is_sent_back(self):
        """What the control node encrypted for this controller goes back as its pass only when it looks like one."""
        import base64
        from kiwiserver import controlsync, util
        key, public = store.keygen(self.c.store.pq())
        api = controlsync.Api("http://127.0.0.1:1")
        for text, good in (("abc_-9", True), ("two\nlines", False), ("a b", False), ('{"a": 1}', False), ("", False)):
            blob = base64.b64encode(store.encrypt_to(public, text.encode() or b" ")).decode()
            with self.subTest(text), mock.patch.object(api, "call", return_value=(200, {"challenge": blob})):
                if good:
                    api.login("lime", key, self.tmp)
                    self.assertEqual(api.token, text)
                    continue
                with self.assertRaises(util.NamedError) as e:
                    api.login("lime", key, self.tmp)
                self.assertEqual((util.error_name(e.exception), api.token), ("control-node-odd", None))
                self.assertNotIn("lines", str(e.exception))

    def test_lan_asks_the_controller_to_log_in_again(self):
        expired = self.c._controller_token("phone", "phone|1|old")
        for token in ("invalid", expired):
            headers = {"Authorization": "Bearer " + token, "X-Real-IP": "192.168.2.42"}
            for path in ("/api/me", "/api/v1/me", "/api/v1/events", "/api/watch", "/status", "/api/client/invite",
                         "/api/store/open", "/api/v1/store/open", "/api/recover", "/api/v1/recover", "/api/v1/ack", "/api/v1/state"):
                with self.subTest(path, token=token):
                    body = None if path.endswith(("/me", "/watch", "/events", "/status")) else {}
                    self.assertEqual(self.send(path, body, **headers)[:2], (401, {"error": "who?"}))
            for path in ("/login", "/login/account", "/recover", "/setup", "/api/setup", "/api/v1/setup/code", "/api/unknown"):
                self.assertEqual(self.send(path, {} if path.endswith("code") else None, **headers)[0], 403)

    def test_controller_token_on_every_declared_route(self):
        from test_may import filled
        from kiwiserver import may
        headers = {"Authorization": "Bearer invalid", "X-Real-IP": "192.168.2.42"}
        open_ones = ("/api/controller/hello", "/api/ca", "/healthz", "/api/charge", "/api/client/ca", "/api/client/join/{code}",
                     "/api/desktops/enrol/{code}", "/api/client/code/{code_id}")
        for method, route in may.ROUTES:
            if route.startswith("/scim/"):         # this header is the directory's, even when it is wrong
                continue
            if route in open_ones:                 # an old token changes nothing there: the login itself is one of them
                with self.subTest(method=method, route=route):
                    asked = [self.send(filled(route), method=method, **h)[0] for h in (headers, {"X-Real-IP": "192.168.2.42"})]
                    self.assertEqual(asked[0], asked[1])
                    self.assertNotEqual(asked[0], 401)
                continue
            with self.subTest(method=method, route=route):
                status, out, _ = self.send(filled(route), method=method, **headers)
                if route == "/recover" or route.startswith(("/login", "/setup", "/api/setup")):
                    self.assertEqual(status, 403)
                else:
                    self.assertEqual((status, out), (401, {"error": "who?"}))

    def test_a_controller_called_admin_gets_no_login_of_the_page(self):
        self.c.store.add("admin", store.keygen(self.c.store.pq())[1])
        form = {"old": self.PW, "new": "another long password", "again": "another long password"}
        status, _, headers = self.send("/controllers/password", form=form, who="admin")
        self.assertNotIn("Set-Cookie", headers)
        self.assertLess(status, 400)
        self.assertTrue(self.c.login("another long password"))

    def test_an_origin_nobody_can_read(self):
        for origin in ("http://[", "http://[::1", "https://a]b"):
            self.assertEqual(self.send("/api/jobs/1/stop", {}, cookie=self.cookie, Origin=origin)[0], 403, origin)

    def test_only_the_phone_counts_on_the_lan(self):
        self.c.play_client = lambda: {"client": "game"}
        game = play.COOKIE + "=" + play.token(self.c._session_key, "anna")
        self.c.clock = lambda: time.time() + 60
        for ip, lan in (("192.168.2.42", True), ("10.0.0.9", False)):
            headers = {"X-Real-IP": ip}
            self.assertEqual("Set-Cookie" in self.send("/healthz", cookie=self.cookie, Accept="text/html", **headers)[2], not lan)
            self.assertEqual("anna ·" in self.send("/play/", who="phone", cookie=game, **headers)[1], not lan)
            for api in ("/api/", "/api/v1/"):
                token = self.send(api + "watch", {}, "phone", **headers)[1]["token"]
                self.assertEqual(self.send(api + "watch", Authorization="Bearer " + token, **headers)[0], 200)
                self.assertEqual(self.send(api + "me", who="phone", **headers)[1]["name"], "phone")
                self.assertEqual(self.send(api + "store/open", {"password": self.PW}, "phone", **headers)[0], 200)
        for proto in ("http", "https"):
            reply = self.send("/login", form={"password": self.PW}, **{"X-Forwarded-Proto": proto, "Host": "control.example"})
            self.assertEqual("Secure" in reply[2]["Set-Cookie"], proto == "https")

    def test_only_the_proxy_says_https(self):
        from kiwiserver import web
        token = self.c.scim_token("admin")
        for proxy, scheme in (("", "http"), ("192.0.2.1", "http"), ("127.0.0.1", "https")):
            with self.subTest(proxy=proxy), mock.patch.dict(os.environ, KIWI_PROXY=proxy), mock.patch("uvicorn.run") as run, \
                    mock.patch.object(self.c, "loop"), mock.patch.object(self.c, "spare_loop"):
                web.serve(self.c)
                _, port = serve_app(self, *run.call_args.args, **{k: v for k, v in run.call_args.kwargs.items() if k not in ("host", "port")})
                args = {"url": "http://127.0.0.1:%d" % port, "Host": "node:8740", "X-Forwarded-Proto": "https"}
                cookie = self.send("/login", form={"password": self.PW}, **args)[2]["Set-Cookie"]
                link = self.send("/api/invite", {}, "phone", **args)[1]["link"]
                scim = self.send("/scim/v2/ServiceProviderConfig", Authorization="Bearer " + token, **args)[1]
                self.assertEqual(("Secure" in cookie, link.partition("/#")[0], scim["meta"]["location"]),
                                 (scheme == "https", scheme + "://node:8740", scheme + "://node:8740/scim/v2/ServiceProviderConfig"))

    def desktop(self):
        from kiwiserver import config, fleettext, machineagent
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {"desk": {}}), 0o600)
        fleet = config.Fleet.load(path)
        self.c.answers.ready(fleet)
        util.write_text(fleet.resolve_path("secrets/ca/kiwiCA.pem"), "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
        self.enterContext(mock.patch.object(machineagent, "url", return_value="https://control.example"))
        return fleet

    def test_enrolled_machines_and_desktops_on_the_lan(self):
        import desktop_keys
        from kiwiserver import answers, clientagent, machineagent, pieces
        fleet = self.desktop()
        key, now = machineagent.key(fleet, fleet.hosts["a"]), str(int(time.time()))
        lan = {"X-Real-IP": "192.168.2.5"}
        boot, body = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9", b"uptime=100\n"
        head = dict(lan, **{"X-Kiwi-Host": "a", "X-Kiwi-Time": now})
        pieces.keep_names(self.c.pieces_dir, "a.home", ["a"], now)
        for api in ("/api/", "/api/v1/"):
            for report, bundle, join in (("report", "pieces", "client/join"), ("machines/report", "bundle", "desktops/enrol")):
                self.c._reported_at.clear()
                signed = {"X-Kiwi-Boot": boot, "X-Kiwi-Sign": machineagent.signature(key, "a", now, boot, body)}
                self.assertEqual(self.send(api + report, body, **head, **signed)[0], 200)
                result = self.send(api + bundle + "/names", **head, **{"X-Kiwi-Sign": pieces.request_signature(key, "a", now, "names")})
                self.assertEqual(result[:2], (200, "a.home"))
                self.assertEqual(result[2]["X-Kiwi-Sign"], pieces.signature(key, b"a.home"))
                code = self.c.client_invite("desk", both=True)[2].rsplit("/", 1)[1]
                status, script, _ = self.send(api + join + "/" + code, **lan)
                self.assertEqual(status, 200)
                once = re.search(r"\nkey='([0-9a-f]+) ", script).group(1)
                pem, public = desktop_keys.pair(code)
                path = os.path.join(self.tmp, "desk.pem")
                util.write_text(path, pem, 0o600)
                signature = clientagent.first_signature(once, "desk", public)
                self.assertEqual(self.send(api + "client/first-key", public.encode(), **lan, **{"X-Kiwi-Client": "desk", "X-Kiwi-Sign": signature})[0], 200)
            for report in ("client-report", "client/report", "desktops/report"):
                self.c._reported_at.clear()
                raw = b"os Test\nagent 1\n"
                self.assertEqual(self.send(api + report, raw, **lan, **desktop_keys.headers(path, "report", "desk", now, answers.public(fleet), raw))[0], 200)

    def test_buttons_on_plain_http(self):
        # The job script polls the API. Stop, Retry, enrolment and Stop reset are page forms, including in the shared look.
        headers = {"Host": "control.home:8080", "Origin": "null"}
        def submit(page, action):
            status, text, _ = self.send(page, cookie=self.cookie, Host=headers["Host"])
            self.assertEqual(status, 200, page)
            fields = Forms(text, page).posts[action]
            self.assertEqual(fields["csrf"], self.csrf)
            return self.send(action, form=fields, cookie=self.cookie, **headers)[0]
        self.desktop()
        self.c.kiwi = [os.path.abspath(os.path.join(os.path.dirname(__file__), "../bin/kiwi-server"))]
        job = {"id": "20261228-010203-abcdef", "state": "running", "action": "apply", "hosts": ["a"]}
        at = "/jobs/" + job["id"]
        with mock.patch.object(self.c, "job", return_value=job), mock.patch.object(self.c, "stop", return_value=True) as stop:
            for state in ("running", "waiting"):
                job["state"] = state
                self.assertEqual(submit(at, at + "/stop"), 303)
                stop.assert_called_once_with(job["id"], user="admin")
                stop.reset_mock()
            headers.pop("Origin")
            job["state"] = "failed"
            for skip in (False, True):
                with mock.patch.object(self.c, "retry", return_value={"skip": skip}), mock.patch.object(self.c, "again", return_value="new") as again:
                    self.assertEqual(submit(at, at + "/again"), 303)
                    again.assert_called_once_with(job["id"], user="admin", skip=skip)
        with mock.patch.object(self.c, "client_invite", wraps=self.c.client_invite) as invite:
            for page, action in (("/desktops/desk?look=classic", "/desktops/desk/join"), ("/devices?look=classic", "/devices/computer-join"),
                                 ("/desktops/desk?look=shared", "/desktops/desk/join")):
                with self.subTest(page):
                    self.assertEqual(submit(page, action), 200)
                    invite.assert_called_with("desk", "admin", both=True)
        self.c.cred_reset()._tell = lambda text: None
        self.assertEqual(self.send("/api/credential-reset", {}, "phone")[0], 200)
        self.assertEqual(submit("/?look=shared", "/credential-reset/stop"), 303)
        self.assertFalse(self.c.cred_reset().waits())

    def test_all_five_api_writes_use_the_page_mark(self):
        # Use the mark the page gave this browser on plain HTTP, where Fetch Metadata need not be sent.
        host = "control.home:8080"
        mark = Forms(self.send("/", cookie=self.cookie, Host=host)[1]).posts["/logout"]["csrf"]
        for api in ("/api/", "/api/v1/"):
            for name in ("jobs/none/stop", "jobs/none/again", "client/invite", "credential-reset", "credential-reset/stop"):
                def ask(**extra):
                    return self.send(api + name, {}, cookie=self.cookie, Host=host, **extra)[:2]
                with self.subTest(api + name):
                    expected = ask(Origin="http://" + host)
                    self.assertNotEqual(expected[0], 403)
                    self.assertEqual(ask(**{"X-Kiwi-CSRF": "wrong"}), (403, {"error": "from this page only"}))
                    self.assertEqual(ask(**{"X-Kiwi-CSRF": mark}), expected)
                    self.assertEqual(ask(**{"Origin": "null", "X-Kiwi-CSRF": mark}), expected)
                    self.assertEqual(ask(**{"Origin": "null", "Sec-Fetch-Site": "same-origin"}), expected)

    def test_spare(self):
        from kiwiserver import spareweb
        taker = mock.Mock()
        taker.state.return_value = {"taking": False, "error": "", "busy": ""}
        _, port = serve_app(self, spareweb.make_app(self.f.path, taker=taker), log_level="error")
        url = "http://127.0.0.1:%d" % port
        take = "/api/v1/spare/take"
        with self.subTest("limit"):
            # The spare answers as soon as it sees the size, before it takes even the first byte.
            for path in (take, "/take"):
                self.assertEqual(self.send(path, url=url, method="POST", **{"Content-Length": str((1 << 20) + 1)})[0], 413)
        with self.subTest("LAN"):
            self.assertEqual(self.send(take, {"password": "pw"}, url=url, **{"X-Real-IP": "192.168.2.42"})[0], 403)
        taker.start.reset_mock()
        self.assertEqual(self.send(take, {"password": "pw"}, url=url, **{"X-Real-IP": "10.8.0.4"})[0], 202)
        taker.start.assert_called_once_with("pw", "10.8.0.4", False)
        self.assertEqual(self.send("/api/spare/take", {"password": "pw"}, url=url)[0], 202)
        taker.start.assert_called_with("pw", "127.0.0.1", False)
        with mock.patch.object(spareweb.spare, "received", return_value={"at": int(time.time())}):
            form = Forms(self.send("/", url=url)[1]).posts["/take"]
        for ip, status in (("192.168.2.42", 403), ("10.8.0.7", 303)):
            self.assertEqual(self.send("/take", form=dict(form, password="pw"), url=url, **{"X-Real-IP": ip})[0], status)
        taker.start.assert_called_with("pw", "10.8.0.7", False)

    def test_no_self_removal(self):
        status, out, _ = self.send("/controllers/remove", who="phone", cookie=self.cookie,
                                   form={"name": "phone", "csrf": self.csrf}, Accept="application/json")
        self.assertEqual(status, 409, out)
        self.assertIn("phone", dict(self.c.controllers()))
        for closed in (False, True):
            with self.subTest(closed=closed):
                if closed:
                    self.c.cred_reset()._tell = lambda text: None
                    self.assertEqual(self.send("/api/credential-reset", {}, "phone")[0], 200)
                    self.c.lock_store()
                status = self.send("/controllers/remove", who="phone", form={"name": "phone"}, Accept="application/json")[0]
                self.assertIn(status, (400, 409))
                self.assertEqual(self.send("/api/me", who="phone")[0], 200)
                self.assertNotIn("phone", self.c.barred()[0])

    def invites(self, person=""):
        self.c.join_approval = True
        def invite(who):
            status, out, _h = self.send("/api/invite", {}, who, **{"X-Kiwi-Person": person})
            self.assertEqual(status, 200, out)
            return out["link"].partition("#join=")[2]
        invite("laptop")
        invite("phone")
        code = invite("phone")
        self.assertTrue(self.send("/api/join", {"name": "tablet", "code": code, "key": store.keygen(self.c.store.pq())[1]})[1]["waits"])

    def withdrawn(self):
        self.assertEqual([j["by"] for j in self.send("/api/invites", who="laptop")[1]["invites"]], ["laptop"])
        self.assertEqual(self.c.join_state("tablet"), ("refused", None))

    def test_remove_withdraws_both(self):
        self.invites()
        self.assertEqual(self.send("/api/controllers/phone", who="laptop", method="DELETE")[0], 200)
        self.withdrawn()

    def test_removed_while_the_invite_is_being_made(self):
        pem = self.c.ca_pem()
        def removed():
            self.assertEqual(self.send("/api/controllers/phone", who="laptop", method="DELETE")[0], 200)
            return pem
        with mock.patch.object(self.c, "ca_pem", removed):
            self.assertEqual(self.send("/api/invite", {}, "phone")[0], 409)
        self.assertEqual(self.send("/api/invites", who="laptop")[1]["invites"], [])

    def test_account_demoted_during_invite(self):
        self.accounts()
        entered, go = threading.Event(), threading.Event()
        def pem():
            entered.set()
            go.wait(5)
            return "ca"
        with mock.patch.object(self.c, "ca_pem", pem), mock.patch.object(self.c, "roles_tick"):
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(1) as pool:
                result = pool.submit(self.c.new_invite, self.url, "account:anna")
                self.assertTrue(entered.wait(5))
                self.c._roles_put({"anna": ["operators"]})
                go.set()
                with self.assertRaisesRegex(util.KiwiError, "may not manage"):
                    result.result(5)
        self.assertEqual(self.c.invites_out(), [])

    def test_approval_and_removal(self):
        self.invites()
        entered, go = threading.Event(), threading.Event()
        original = self.c._answer_join
        def approve(*args):
            entered.set()
            go.wait(5)
            return original(*args)
        with mock.patch.object(self.c, "_answer_join", approve):
            result = []
            fp = self.c.waiting_fingerprint("tablet")
            allow = threading.Thread(target=lambda: result.append(self.c.answer_join("tablet", True, fingerprint=fp)), daemon=True)
            allow.start()
            self.assertTrue(entered.wait(5))
            remove = threading.Thread(target=self.c.remove, args=("phone",), daemon=True)
            remove.start()
            remove.join(0.1)
            self.assertTrue(remove.is_alive())
            go.set()
            for t in (allow, remove):
                t.join(10)
                self.assertFalse(t.is_alive())
        self.assertEqual(result, ["tablet"])
        self.assertIn("tablet", dict(self.c.controllers()))
        self.assertNotIn("phone", dict(self.c.controllers()))
        self.assertEqual([x["by"] for x in self.c.invites_out()], ["laptop"])

    def test_first_person_withdraws_both(self):
        self.invites()
        self.accounts()
        self.assertEqual(self.ask("/controllers/person", {"name": "laptop", "person": "anna", "csrf": self.csrf})[0], 303)
        self.withdrawn()

    def accounts(self):
        self.c.has_accounts = lambda: True
        self.c._roles_put({"anna": ["admins"], "bert": ["admins"], "olga": ["operators"]})

    def test_roles_on_withdraws_both(self):
        self.accounts()
        self.c.set_roles(False)
        self.c.set_person("laptop", "anna")
        self.invites()
        self.assertEqual(self.send("/api/controllers/roles", {"on": True}, "laptop")[0], 200)
        self.withdrawn()

    def test_another_person_withdraws_both(self):
        self.accounts()
        self.c.set_person("laptop", "anna")
        self.c.set_person("phone", "bert")
        self.invites()
        self.assertEqual(self.send("/api/controllers/phone/person", {"person": "olga"}, "laptop")[0], 200)
        self.withdrawn()

    def test_shared_controller_withdraws_both(self):
        self.accounts()
        self.c.set_person("laptop", "anna")
        self.c.set_person("phone", "*")
        self.c.set_admin_here("phone", True)
        self.invites("bert")
        self.assertEqual(self.send("/api/controllers/phone/admin-here", {"on": False}, "laptop")[0], 200)
        self.withdrawn()

    def test_logout_ends_just_this_login_including_its_refresh(self):
        now = int(time.time())
        self.c.clock = lambda: now
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        other = self.cookie
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        original = self.cookie
        csrf = self.c.csrf(original.partition("=")[2])
        self.assertEqual(self.ask("/logout", {"csrf": "wrong"})[0], 303)
        now += 45
        status, _body, headers = self.send("/controllers", cookie=original, Accept="text/html")
        self.assertEqual(status, 200)
        refreshed = headers["Set-Cookie"].partition(";")[0]
        self.assertNotEqual(original, refreshed)
        self.cookie = refreshed
        self.assertEqual(self.ask("/logout", {"csrf": csrf})[0], 303)
        for cookie in (refreshed, original):
            status, _body, headers = self.send("/api/me", cookie=cookie)
            self.assertEqual(status, 401)
            self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(self.send("/api/me", cookie=other)[0], 200)

    def test_logout_during_refresh_and_clock_correction(self):
        now = int(time.time())
        self.c.clock = lambda: now
        started, go, cookies = threading.Event(), threading.Event(), []
        make = self.c._token
        def refresh(*args):
            started.set()
            go.wait(5)
            return make(*args)
        with mock.patch.object(self.c, "_token", refresh):
            t = threading.Thread(target=lambda: cookies.append(self.c.refresh(self.token)))
            t.start()
            self.assertTrue(started.wait(5))
            self.c.logout(self.token)
            go.set()
            t.join(5)
        self.assertTrue(cookies[0])
        now += 86400
        self.c.logout(self.c.again_token())
        now -= 86400
        for cookie in cookies + [self.token]:
            self.assertIsNone(self.c.session(cookie))
            self.assertIsNone(self.c.refresh(cookie))
        fresh = self.c.again_token()
        again = control.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))
        self.assertIsNone(again._parts(fresh))
        self.assertIsNone(play.who(again._session_key, play.token(self.c._session_key, "anna")))

    def test_accounts_in_the_synced_state(self):
        now = int(time.time())
        self.c.clock = lambda: now
        def end(at):
            fleetstate.change(self.tmp, lambda s: people.over(s.setdefault("people", {}), ["anna"], at))
        end(now + 600)
        first = self.c.login_person("anna", groups=["admins"])
        self.assertEqual(self.c.session(first), "account:anna")
        end(now + 600)
        with self.subTest("same tick"):
            self.assertIsNone(self.c.session(first))
        second = self.c.login_person("anna", groups=["admins"])
        end(now - 5)
        with self.subTest("the other clock was put right"):
            self.assertIsNone(self.c.session(second))
        third = self.c.login_person("anna", groups=["admins"])
        fleetstate.take(self.tmp, {"people": {"ended": {"anna": now}}})
        self.assertIsNone(self.c.session(third))
        path = fleetstate.path(self.tmp)
        os.rename(path, path + ".away")
        with self.subTest("briefly unreadable"):
            self.assertIsNone(self.c.session(third))
        os.rename(path + ".away", path)
        last = self.c.login_person("anna", groups=["admins"])
        fleetstate.change(self.tmp, lambda s: people.over(s["people"], [], now + 9 * 86400))
        self.assertEqual(self.c.session(last), "account:anna")
        self.assertIsNone(self.c.session(third))

    def test_game_logout(self):
        self.c.play_client = lambda: {"client": "game"}
        def login():
            return play.token(self.c._session_key, "anna")
        first, second = login(), login()
        cookie = play.COOKIE + "=" + first
        page = self.send("/play/", cookie=cookie)[1]
        self.assertIn("anna ·", page)
        form = Forms(page, "/play/").posts["/play/out"]
        with self.subTest("only the game's own form"):
            self.assertNotIn("Set-Cookie", self.send("/play/out", form={"csrf": self.csrf}, cookie=cookie)[2])
        status, _, headers = self.send("/play/out", form=form, cookie=cookie)
        self.assertEqual(status, 303)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        self.assertNotIn("anna ·", self.send("/play/", cookie=cookie)[1])
        other = play.COOKIE + "=" + second
        self.assertIn("anna ·", self.send("/play/", cookie=other)[1])
        fleetstate.change(self.tmp, lambda s: people.over(s.setdefault("people", {}), ["anna"], time.time(), "play_ended"))
        for gone in (other, play.COOKIE + "=" + play.token(self.c._session_key, "bert", now=1)):
            self.assertNotIn("/play/out", Forms(self.send("/play/", cookie=gone)[1], "/play/").posts)
            self.assertEqual(self.send("/play/out", form=form, cookie=gone)[0], 303)

    def test_odd_marks(self):
        self.c.play_client = lambda: {"client": "game"}
        game = play.COOKIE + "=" + play.token(self.c._session_key, "anna")
        for path, who, cookie in (("/logout", "", self.cookie), ("/logout", "phone", self.cookie), ("/lock", "", self.cookie),
                                  ("/play/out", "", game), ("/play/do", "", game)):
            with self.subTest(path, who=who):
                status, _, headers = self.send(path, who=who, form={"csrf": "ñ"}, cookie=cookie)
                self.assertIn(status, (303, 401))
                self.assertEqual(self.c.session(self.token), "admin")
        _, cookie = play.begin(b"k", "page", {"authorization_endpoint": "https://id.example"}, "back")
        for mark, state in ((cookie, "ñ"), (cookie[:-1] + "ñ", cookie.split("|")[0])):
            with self.subTest(state):
                self.assertIsNone(play.verifier_of(b"k", mark, state))

    def test_odd_proofs(self):
        from kiwiserver import backup, machineagent, pieces, setup
        self.c.new_invite(self.url)
        with self.subTest("invite"), self.assertRaisesRegex(util.KiwiError, "no controller invite"):
            self.c.withdraw_invite("ñ")
        self.assertEqual(len(self.c.invites_out()), 1)
        with self.subTest("setup"), mock.patch.object(self.c, "setup_code", return_value="abc"):
            self.assertFalse(self.c.setup_code_ok("", mac=(["a"], "ñ")))
        with self.subTest("starter"), self.assertRaisesRegex(util.KiwiError, "setup code"):
            util.write_text(os.path.join(self.tmp, "secrets", "admin_ed25519.pub"), "ssh-ed25519 test")
            control.starter_handshake(self.c.fleet_path, self.tmp, "192.0.2.1", "abc", next(iter(setup.PRESETS)), "new", "net",
                                      ask=lambda *a: {"mac": "ñ"})
        with self.subTest("network backup"):
            self.assertFalse(backup.signed_with({"signature": "ñ"}, "key"))
            with self.assertRaisesRegex(util.KiwiError, "signature"):
                backup.check_signature({"signature": "ñ"}, store.keygen(False)[0])
        for check, args in ((machineagent.check, ("boot", "ñ", b"body")), (machineagent.check_first_key, ("boot", "media", "ñ")),
                            (machineagent.check_netboot_fetch, ("ñ", "mac")), (pieces.check_request, ("ñ", "names"))):
            with self.subTest(check.__name__):
                self.assertIn("sign", check("a" * 64, "a", "1", *args, now=1))

    def test_login_derives_the_public_key_once_and_keeps_checking_the_store(self):
        for closed in (False, True):
            with self.subTest(closed=closed):
                if closed:
                    self.c.lock_store()
                identity = self.c._password_key(self.PW)
                with mock.patch.object(store, "public_of", wraps=store.public_of) as public:
                    self.assertTrue(self.c.login(self.PW))
                self.assertEqual(sum(call.args == (identity,) for call in public.call_args_list), 1)

    def test_failed_password_checks_are_not_wrong_tries(self):
        c = self.c
        for error in (OSError("private path"), util.KiwiError("private path")):
            for at in ("public", "first", "after-key", "after-token"):
                with self.subTest(at=at, error=error), contextlib.ExitStack() as stack:
                    def fail():
                        stack.enter_context(mock.patch.object(c, "_control_key", side_effect=error))

                    if at == "public":
                        stack.enter_context(mock.patch.object(store, "public_of", side_effect=error))
                    elif at == "first":
                        fail()
                    else:
                        name = "_key" if at == "after-key" else "_token"
                        real = getattr(c, name)

                        def then_fail(*args, **kw):
                            result = real(*args, **kw)
                            fail()
                            return result
                        stack.enter_context(mock.patch.object(c, name, then_fail))
                    self.assertIsNone(c.login(self.PW, "10.0.0.9"))
                    self.assertEqual(c.login_why, c.NOT_CHECKED)
                    self.assertFalse(c.failures.get("10.0.0.9"))
        self.assertTrue(c.login(self.PW, "10.0.0.9"))

    def test_login_cannot_check_a_missing_recipient_or_read_it_after_opening(self):
        c = self.c
        with mock.patch.object(c, "_control_key", return_value=None):
            self.assertIsNone(c.login(self.PW))
            self.assertEqual(c.login_why, c.NOT_CHECKED)
            self.assertFalse(c.failures.get("?"))
        c.lock_store()
        real = c._open

        with contextlib.ExitStack() as stack:
            def opened(*args, **kw):
                real(*args, **kw)
                stack.enter_context(mock.patch.object(c, "_control_key", side_effect=OSError("private path")))
            stack.enter_context(mock.patch.object(c, "_open", opened))
            self.assertIsNone(c.login(self.PW))
            self.assertEqual(c.login_why, c.NOT_CHECKED)
            self.assertTrue(c.locked())
            self.assertFalse(c.failures.get("?"))
        self.assertTrue(c.login(self.PW))

    def test_a_closed_store_needs_the_key_kind_before_trying_a_password(self):
        c = self.c
        c.lock_store()
        for ways in (OSError("unreadable"), []):
            for login, args in ((c.login, (self.PW,)), (c.open_store, (self.PW, "phone"))):
                with self.subTest(ways=ways, login=login.__name__), mock.patch.object(c.store, "ways", side_effect=[ways]), \
                        mock.patch.object(c, "_open", side_effect=store.WrongKey("no identity matched")) as opened:
                    self.assertFalse(login(*args))
                    self.assertFalse(c.failures.get("?"))
                    self.assertEqual(c.login_why, c.NOT_CHECKED)
                    opened.assert_not_called()
        self.assertTrue(c.login(self.PW))

    def test_a_missing_control_key_cannot_say_the_password_is_wrong(self):
        c = self.c
        self.assertTrue(c.lock_page(self.token))
        self.enterContext(mock.patch.object(c, "_password_key", return_value=c._password_key(self.PW)))
        with mock.patch.object(c, "_control_key", return_value="age1"):
            self.assertIsNone(c.login(self.PW))
            self.assertFalse(c.failures.get("?"))
            self.assertEqual(c.login_why, c.NOT_CHECKED)
        with mock.patch.object(c, "_control_key", return_value=None):
            self.assertIsNone(c.unlock_page(self.token, self.PW))
            self.assertFalse(c.failures.get("?"))
            self.assertEqual(c.login_why, c.NOT_CHECKED)
        self.assertTrue(c.unlock_page(self.token, self.PW))

    def test_password_checks_for_key_changes_need_the_control_key(self):
        c = self.c
        self.enterContext(mock.patch.object(c, "_password_key", return_value=c._password_key(self.PW)))
        for what in ("recovery", "move", "password"):
            with self.subTest(what=what), mock.patch.object(c, "_control_key", return_value=None):
                with self.assertRaisesRegex(util.KiwiError, "control key"):
                    if what == "password":
                        c.change_password(self.PW, "another long password")
                    else:
                        c._password_look(what, self.PW, "admin", what, None)
                self.assertFalse(c.failures.get(what))

    def test_a_cut_password_change_needs_the_key_kind_for_the_new_salt_too(self):
        c = self.c
        util.write_text(c.salt_file + ".next", "00" * 16)
        with mock.patch.object(c.store, "ways", side_effect=OSError()), mock.patch.object(store, "password_identity", wraps=store.password_identity) as derive:
            self.assertIsNone(c.login(self.PW))
            self.assertEqual(c.login_why, c.NOT_CHECKED)
            derive.assert_not_called()

    def test_password_change_cannot_split_the_login_check(self):
        from concurrent.futures import ThreadPoolExecutor
        c, derived, changing, finished = self.c, threading.Event(), threading.Event(), threading.Event()
        real, new = c._password_key, "a different network password"

        def slow(*args, **kw):
            identity = real(*args, **kw)
            if not derived.is_set():
                derived.set()
                self.assertTrue(changing.wait(5))
                finished.wait(1)
            return identity

        def change():
            changing.set()
            c.change_password(self.PW, new)
            finished.set()

        with mock.patch.object(c, "_password_key", slow), ThreadPoolExecutor(2) as pool:
            login = pool.submit(c.login, self.PW, "10.0.0.9")
            self.assertTrue(derived.wait(5))
            pool.submit(change).result(timeout=10)
            token = login.result(timeout=10)
        self.assertFalse(token and c.session(token))
        self.assertFalse(c.failures.get("10.0.0.9"))
        self.assertTrue(c.login(new, "10.0.0.9"))

    def test_a_login_beside_a_password_change_leaves_its_salt(self):
        """28 Dec 2026: the login took salt.next for a left-over and removed it: no password opened the store any more."""
        steady, beside = type(self.c.answers).steady, []

        @contextlib.contextmanager
        def slow():
            if not beside:
                beside.append(None)
                beside[0] = self.c.login(self.PW)
            with steady() as got:
                yield got
        with mock.patch.object(type(self.c.answers), "steady", staticmethod(slow)):
            self.c.change_password(self.PW, "one new network password")
        self.assertTrue(beside[0])                          # it still counted then
        self.assertIsNone(self.c.session(beside[0]))        # and ended with the change
        self.assertFalse(os.path.exists(self.c.salt_file + ".next"))
        for closed in (False, True):
            if closed:
                self.c.lock_store()
            self.assertIsNone(self.c.login(self.PW, "10.0.0.8"))
            self.assertTrue(self.c.login("one new network password"))

    def test_the_look_after_a_login_has_begun_when_the_login_answers(self):
        """In a thread of its own it began a moment later: the next page did not say that a look runs (28 Dec 2026)."""
        self.c.lock_store()
        begun = []

        def look():
            time.sleep(0.2)
            begun.append(1)
        with mock.patch.object(self.c, "look", look):
            self.assertTrue(self.c.login(self.PW, look=True))
            self.assertEqual(begun, [1])
        self.c.lock_store()
        with mock.patch.object(self.c, "look", side_effect=RuntimeError("can't start new thread")):     # (never in a login's way)
            self.assertTrue(self.c.login(self.PW, look=True))

    def test_a_login_looked_at_before_a_password_change_ends_with_it(self):
        for at in ("_key", "reload_if_pushed", "_token"):
            with self.subTest(at):
                old, new, did = getattr(self, "now", self.PW), "a password after " + at, []
                real = getattr(self.c, at)

                def change(*a, **kw):
                    if did:
                        return real(*a, **kw)
                    did.append(1)
                    got = real(*a, **kw) if at == "_token" else None
                    self.c.change_password(old, new)
                    return got if at == "_token" else real(*a, **kw)
                with mock.patch.object(self.c, at, change):
                    token = self.c.login(old)
                self.assertFalse(token and self.c.session(token))
                self.assertEqual(store.public_of(self.c._identity), self.c._control_key())
                self.now = new
                self.assertTrue(self.c.login(new))

    def test_a_cut_password_change_is_tidied_by_the_next_login(self):
        nxt = self.c.salt_file + ".next"
        util.write_text(nxt, "00" * 16 + "\n", 0o600)         # cut before the store took the new key
        with self.c.lock.machines(["a"]):                    # a job runs: the login does not wait for it
            self.assertTrue(self.c.login(self.PW))
            self.assertTrue(os.path.exists(nxt))
        self.assertTrue(self.c.login(self.PW))
        self.assertFalse(os.path.exists(nxt))
        settle = util.settle

        def cut(tmp, *a, **kw):
            if tmp == nxt:
                raise OSError("cut")
            return settle(tmp, *a, **kw)
        with mock.patch.object(util, "settle", cut), self.assertRaises(OSError):
            self.c.set_password("a password that was cut")    # cut after the store took it
        self.assertTrue(os.path.exists(nxt))
        self.assertIsNone(self.c.login(self.PW, "10.0.0.8"))
        self.assertTrue(self.c.login("a password that was cut"))
        self.assertFalse(os.path.exists(nxt))
        self.assertTrue(self.c.login("a password that was cut"))

    def test_wrong_passwords_sent_at_the_same_moment_all_count(self):
        """Each login made the address's list of wrong tries anew: of thirty at once one was counted, and thirty more could follow."""
        gate, real = threading.Barrier(12), self.c._password_key

        def slow(password):
            with contextlib.suppress(threading.BrokenBarrierError):
                gate.wait(20)
            return real(password)
        with mock.patch.object(self.c, "_password_key", slow):
            threads = [threading.Thread(target=self.c.login, args=("wrong", "10.0.0.9")) for _ in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
        self.assertEqual(len(self.c.failures["10.0.0.9"]), 12)
        self.assertIsNone(self.c.login(self.PW, "10.0.0.9"))

    def test_wrong_tries_of_a_clock_that_was_ahead_do_not_count(self):
        now = int(self.c.clock())
        self.c.clock = lambda: now + 30 * 86400
        for _ in range(5):
            self.assertIsNone(self.c.login("wrong", "10.0.0.8"))
        self.assertIsNone(self.c.login(self.PW, "10.0.0.8"))
        self.c.clock = lambda: now
        self.assertTrue(self.c.login(self.PW, "10.0.0.8"))

    def test_an_invite_does_not_wait_for_a_job_behind_a_change(self):
        began, end = threading.Event(), threading.Event()

        def job():
            with self.c.lock.machines(["a"]):
                began.set()
                end.wait(20)
        threads = [threading.Thread(target=job), threading.Thread(target=self.c.remove, args=("laptop", "phone"))]
        threads[0].start()
        began.wait(5)
        threads[1].start()
        time.sleep(0.3)
        made = []
        third = threading.Thread(target=lambda: made.append(self.c.new_invite("https://control.example", "phone")))
        third.start()
        third.join(5)
        try:
            self.assertTrue(made)
            self.assertIn("laptop", dict(self.c.controllers()))
        finally:
            end.set()
            for t in threads + [third]:
                t.join(10)
        self.assertNotIn("laptop", dict(self.c.controllers()))

    def test_the_page_removes_a_controller_called_admin(self):
        self.c.store.add("admin", store.keygen(self.c.store.pq())[1])
        self.assertEqual(self.send("/api/controllers/admin", who="admin", method="DELETE")[0], 409)     # (it asks itself)
        self.c.cred_reset().remove("admin", "admin")
        self.assertNotIn("admin", dict(self.c.controllers()))

    def test_two_password_changes(self):
        from concurrent.futures import ThreadPoolExecutor
        both = threading.Barrier(2)
        take = self.c.lock.acquire
        def acquire(*a, **kw):
            if not a and not kw:
                both.wait(10)
            return take(*a, **kw)
        def change(password):
            try:
                return self.c.change_password(self.PW, password, page=True)
            except util.KiwiError as e:
                self.assertIn("current password", str(e))
                return None
        choices = ["one new network password", "another new network password"]
        with mock.patch.object(self.c.lock, "acquire", acquire), ThreadPoolExecutor(2) as pool:
            results = list(pool.map(change, choices))
        self.assertEqual(results.count(None), 1)
        self.assertIsNone(self.c.session(self.token))
        for new, token in zip(choices, results):
            self.assertEqual(bool(self.c.login(new)), bool(token))
            if token:
                self.assertEqual(self.c.session(token), "admin")

    def test_account_back_after_an_end(self):
        now = int(self.c.clock())
        self.c.clock = lambda: now
        self.c.admin_client = lambda: {"issuer": "https://id.example", "client": "page", "secret": "s"}
        self.c.admin_back = lambda: "https://control.example/login/back"
        self.c.play_conf = lambda issuer: {"authorization_endpoint": issuer + "/login"}
        def login():
            _, _, headers = self.send("/login/account")
            state = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["state"][0]
            status, _, answer = self.send("/login/back?code=ok&state=" + state, cookie=headers["Set-Cookie"].partition(";")[0])
            self.assertEqual(status, 200)           # (a page of our own that goes on: pagelock.ARRIVED)
            return answer["Set-Cookie"].partition(";")[0]
        with mock.patch.object(play, "signed_in", return_value=("anna", {"admins"})):
            old = login()
            self.c.sessions_end("anna")
            self.c._ended["*"] = now
            again = login()
            with self.subTest("same second"):
                self.assertEqual(self.send("/api/me", cookie=again)[0], 200)
                self.assertEqual(self.send("/api/me", cookie=old)[0], 401)
            fleetstate.change(self.tmp, lambda s: s.update(people={"ended": {"anna": now + 600}}))
            self.assertEqual(self.send("/api/me", cookie=again)[0], 401)
            fresh = login()
            now += 5
            self.assertEqual(self.send("/api/me", cookie=fresh)[0], 200)
            self.c.sessions_end("anna")
            self.assertEqual(self.send("/api/me", cookie=fresh)[0], 401)

    def emergency(self):
        self.accounts()
        self.c.accounts_answer = self.c._admin_now = lambda: True
        self.c.set_password_emergency(True)
        for name in self.c.admin_accounts():
            self.c._password_put(lambda kept, been, name=name: been.add(name))
        secret, public = store.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, store.copy_key_from(secret))
        return secret

    def test_recover_on_page(self):
        key = self.emergency()
        new = "a different network password"
        self.c.lock_store()
        self.c.arm_auto.reset_mock()
        status, body = self.ask("/recover", {"password": new, "again": new, "recovery": key})[:2]
        self.assertEqual(status, 200)               # (Emergency only is on: whose login is it?)
        self.cookie = "kiwi_session=" + self.c.emergency_logins.enter(re.search('name="mark" value="([^"]+)"', body).group(1), "anna", "127.0.0.1")
        self.assertEqual(self.send("/api/me", cookie=self.cookie)[1]["name"], "emergency (anna)")
        self.assertEqual(self.send("/api/me", cookie="kiwi_session=" + self.token)[0], 401)
        self.assertFalse(self.c._held_closed)
        self.c.arm_auto.assert_called_once()
        self.assertEqual(copylogin.read(self.c.store.link)["key"], copylogin.pair(store.copy_key_from(key), new)[1])
        self.assertTrue(eventually(lambda: not self.c.emergency_logins._running, seconds=10))
        self.assertIn("emergency login: with the recovery key, no name", [e["what"] for e in self.c.audit_tail(8)])
        self.assertIsNone(self.c.login(new))
        self.c.lock_store()
        self.assertIsNone(self.c.login(self.PW))
        self.assertTrue(self.c.login(new))

    def test_recover_by_controller(self):
        key = self.emergency()
        self.c.set_person("phone", "olga")
        self.c.look.reset_mock()
        self.c.arm_auto.reset_mock()
        self.c.cred_reset()._tell = lambda text: None
        self.c.set_person("laptop", "anna")
        self.assertEqual(self.send("/api/credential-reset", {}, "laptop")[0], 200)
        with self.subTest("wrong key"):
            self.assertEqual(self.send("/api/recover", {"new": self.PW, "recovery": "wrong"}, "phone")[0], 400)
            self.assertEqual(self.c.audit_tail(1)[0]["user"], "phone")
        status, out = self.send("/api/recover", {"new": "a different network password", "recovery": key}, "phone")[:2]
        self.assertEqual((status, out["changed"], out["emergency"]["name"], out["emergency"]["known"]), (200, True, "olga", False))
        self.c.look.assert_called_once()
        self.c.arm_auto.assert_called_once()
        self.assertEqual(copylogin.read(self.c.store.link)["key"], copylogin.pair(store.copy_key_from(key), "a different network password")[1])
        reset = self.c.cred_reset()
        self.assertFalse(reset.waits())
        self.assertEqual((reset.wait.last["by"], reset.wait.last["how"]), ("phone", "not needed"))
        self.assertIsNone(self.c.session(self.token))
        self.assertFalse(any(e["what"] == "login" and e["user"] == "phone" for e in self.c.audit_tail(12)))
        entries = [e for e in self.c.audit_tail(12) if e["what"] in ("recovery failed", "the recovery key set a new control password")]
        self.assertEqual([(e["user"], e["person"], e["address"]) for e in entries], [("phone", "olga", "127.0.0.1")] * 2)

    def test_recovery_with_ordinary_password_login(self):
        key, public = store.keygen(self.c.store.pq())
        with self.c.lock:
            self.c.store.take_recovery(public, store.copy_key_from(key))
        new = "a different network password"
        self.assertEqual(self.ask("/recover", {"password": new, "again": new, "recovery": key})[0], 303)
        self.c.lock_store()
        again = control.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))
        with mock.patch.object(again, "_note_copy_login") as note:
            self.assertTrue(again.login(new))
            self.assertEqual(copylogin.read(again.store.link)["key"], copylogin.pair(store.copy_key_from(key), new)[1])
            note.assert_called_once_with(new)
        again.lock_store()

    def test_controller_called_admin_gets_no_page_login(self):
        # A name taken before it was reserved does not tell a controller from the login on the page.
        self.c.store.add("admin", store.keygen(self.c.store.pq())[1])
        key = self.emergency()
        body = {"new": "another network password", "recovery": key}
        before = len([e for e in self.c.audit_tail(30) if e["what"] == "login"])
        status, out, headers = self.send("/api/recover", body, "admin")
        self.assertEqual((status, out["changed"], sorted(out["emergency"])), (200, True, ["id", "known", "name", "reason"]))
        self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(len([e for e in self.c.audit_tail(30) if e["what"] == "login"]), before)

    def test_each_login_says_why(self):
        self.emergency()
        login, refused, done, answers = self.c.login, threading.Event(), threading.Event(), []
        def together(password, *a, **kw):
            result = login(password, *a, **kw)
            if password == self.PW:
                refused.set()
                done.wait(8)
            else:
                done.set()
            return result
        with mock.patch.object(self.c, "login", together):
            first = threading.Thread(target=lambda: answers.append(self.send("/login", form={"password": self.PW})[1]))
            first.start()
            self.assertTrue(refused.wait(8))
            other = self.send("/login", form={"password": "other"})[1]
            first.join(10)
        self.assertIn("Wrong password", other)
        self.assertIn("log in with your account", answers[0])

    def test_store_open_needs_a_controller_login(self):
        expired = self.c._controller_token("phone", "phone|1|old")
        for path in ("/api/store/open", "/api/v1/store/open"):
            for headers in ({}, {"Authorization": "Bearer " + expired}):
                with self.subTest(path=path, headers=headers):
                    self.assertEqual(self.send(path, {"password": self.PW}, **headers)[:2], (401, {"error": "who?"}))
            for mode in ("password", "accounts"):
                with mock.patch.object(self.c, "network_mode", return_value=mode):
                    self.assertEqual(self.send(path, {"password": self.PW}, **{"X-Real-IP": "192.168.2.42"})[:2],
                                     (403, {"error": "from this network, a controller's token only"}))
        self.assertFalse(self.c.failures.get("127.0.0.1"))

    def test_open_store_checks_the_password_and_shares_the_pages_limit(self):
        c, address = self.c, "127.0.0.1"
        now = c.clock()
        self.assertIsNone(c.login("wrong", address))
        error = {"error": "Wrong password. After five tries, wait ten minutes."}
        for path in ("/api/store/open", "/api/v1/store/open") * 2:
            with self.subTest(path=path):
                self.assertEqual(self.send(path, {"password": "wrong"}, "phone")[:2], (403, error))
        self.assertEqual(len(c.failures[address]), 5)
        self.assertIsNone(c.login(self.PW, address))
        self.assertEqual(self.send("/api/store/open", {"password": self.PW}, "phone")[:2], (403, error))
        self.assertFalse(c.locked())
        with mock.patch.object(c, "clock", return_value=now + 610):
            self.assertEqual(self.send("/api/store/open", {"password": self.PW}, "phone")[:2], (200, {"open": True}))
        self.assertFalse(c.failures[address])

    def test_an_open_store_check_neither_logs_in_nor_counts_a_tool_failure(self):
        c = self.c
        c.look.reset_mock()
        with mock.patch.object(c, "_token") as token, mock.patch.object(c, "_note_copy_login") as note:
            with mock.patch.object(store, "public_of", side_effect=util.KiwiError("private path")):
                self.assertEqual(self.send("/api/store/open", {"password": self.PW}, "phone")[:2],
                                 (409, {"error": c.NOT_CHECKED}))
            self.assertFalse(c.failures.get("127.0.0.1"))
            note.assert_not_called()
            self.assertEqual(self.send("/api/store/open", {"password": self.PW}, "phone")[:2], (200, {"open": True}))
            note.assert_called_once_with(self.PW)
            token.assert_not_called()
            c.look.assert_not_called()

    def test_store_open_looks_once(self):
        self.c.lock_store()
        self.c.look.reset_mock()
        for pw, status in (("bad", 403), (self.PW, 200), (self.PW, 200)):
            self.assertEqual(self.send("/api/store/open", {"password": pw}, "phone")[0], status)
        self.c.look.assert_called_once()

    def test_a_store_that_is_stuck_is_no_wrong_password(self):
        """kiwi2, 30 Dec 2026: the store opened with no key. The right password was "wrong", and after five it was refused for ten minutes."""
        self.c.lock_store()
        stuck = mock.patch.object(store.Store, "_open", side_effect=util.KiwiError("no room in memory for /secret/path"))
        with stuck:
            for _n in range(6):
                status, said, _h = self.send("/api/store/open", {"password": self.PW}, "phone")
                self.assertEqual((status, said), (409, {"error": self.c.NOT_THE_KEY}))
            self.assertIsNone(self.c.login(self.PW, "127.0.0.1"))
            self.assertEqual(self.c.login_why, self.c.NOT_THE_KEY)
            self.assertFalse(self.c.failures.get("127.0.0.1"))
            self.assertEqual(self.send("/api/store/open", {"password": "bad"}, "phone")[0], 403)       # (a wrong one is a wrong one)
            self.assertEqual(len(self.c.failures["127.0.0.1"]), 1)
        self.assertEqual(self.send("/api/store/open", {"password": self.PW}, "phone")[0], 200)

    def test_open_does_not_wait_for_the_look(self):
        from concurrent.futures import ThreadPoolExecutor
        self.c.lock_store()
        entered, go, both = threading.Event(), threading.Event(), threading.Barrier(2)
        opening = self.c.open_store
        def open_together(*args):
            both.wait(5)
            return opening(*args)
        def look():
            entered.set()
            go.wait(10)                 # (no machine answers: the look goes on in a thread of its own)
        with mock.patch.object(self.c, "open_store", open_together), mock.patch.object(self.c, "refresh_status", side_effect=look) as looks, \
                mock.patch.object(self.c, "look", types.MethodType(type(self.c).look, self.c)):
            with ThreadPoolExecutor(2) as pool:
                calls = [pool.submit(self.send, "/api/store/open", {"password": self.PW}, name) for name in ("phone", "laptop")]
                try:
                    self.assertTrue(entered.wait(5))
                    for f in calls:
                        self.assertEqual(f.result(3)[:2], (200, {"open": True}))
                    looks.assert_called_once()
                finally:
                    go.set()

    def test_hoster_and_logins(self):
        from kiwiserver import offboard, providers
        self.accounts()
        self.c.set_person("phone", "anna")
        self.c.logins = lambda name: [{"key": "files.cloud", "label": "Files", "module": "cloud", "address": "", "user": "admin", "password": "pw-of-the-test", "note": ""}]
        via = {"X-Real-IP": "10.8.0.7"}
        with mock.patch.object(providers, "get", return_value=mock.Mock(id="netcup", fields=(), servers=lambda path: [])):
            self.assertEqual(self.send("/machines/hoster", {"provider": "netcup", "csrf": self.csrf}, cookie=self.cookie, **via)[0], 200)
            self.assertEqual(self.send("/api/hosters/netcup/login", {}, "phone", **via)[0], 200)
        for path in ("/api/machines/a/logins", "/api/hosts/a/logins"):              # (the list shows no password: no line for it)
            for one in ("", "/files.cloud"):
                self.assertEqual(self.send(path + one, who="phone", **via)[0], 200)
        log = self.c.audit_tail(10)
        with self.subTest("hosting provider"):
            self.assertEqual([(e["user"], e["address"]) for e in log if e["what"] == "signing in at the hosting provider netcup"],
                             [("phone", "10.8.0.7"), ("admin", "10.8.0.7")])
            self.assertTrue(offboard.knew("anna", [], log)["provider"])
        self.assertEqual([(e["person"], e.get("address")) for e in log if e["what"].startswith("login shown")],
                         [("anna", "10.8.0.7")] * 2)
        self.assertEqual({e["what"] for e in log if e["what"].startswith("login shown")}, {"login shown: Files, admin"})

    def test_chain_after_a_long_line(self):
        path = os.path.join(self.c.dir, "audit.jsonl")
        self.c.audit("admin", "a long entry", detail="x" * 140000)
        self.assertEqual(self.send("/api/invite", {}, "phone")[0], 200)
        self.assertEqual(auditchain.verify(path, auditchain.keys(self.tmp))["broken"], [])

    def test_chain_after_the_clock_went_back(self):
        path = os.path.join(self.c.dir, "audit.jsonl")
        old = "2001-01-01T00:00:00+0000"
        util.write_text(path, "")
        self.c.audit("admin", "first", time=old)
        self.c.audit("admin", "second")
        self.c.audit("admin", "third", time=old)
        self.c._audit_looked = 0
        with mock.patch.object(self.c, "_audit_days", return_value=(True, 30)):
            self.assertEqual(self.send("/api/invite", {}, "phone")[0], 200)
        self.assertEqual(auditchain.verify(path, auditchain.keys(self.tmp))["broken"], [])
        self.assertEqual([x["what"] for x in self.c.audit_tail(5)][1:], ["third", "second"])

    def test_closed_store_entries_are_named_in_the_check(self):
        self.c.kiwi = [os.path.abspath(os.path.join(os.path.dirname(__file__), "../bin/kiwi-server"))]
        self.assertEqual(self.ask("/lock", {"csrf": self.csrf})[0], 303)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        status, page = self.ask("/compliance")
        self.assertEqual(status, 200)
        self.assertTrue("Audit log" in page and "unsigned" in page.lower())

        check = self.audit_check()
        self.assertEqual(check["state"], "partly")
        self.assertIn("unsigned", check["line"])

    def audit_check(self):
        path = os.path.join(self.c.dir, "audit.jsonl")
        audit = auditchain.verify(path, auditchain.keys(self.tmp))
        check = next(c for c in conformity.checks({}, {}, self.f, audit=audit) if c["key"] == "audit")
        if not audit["broken"]:
            self.assertGreater(audit["signed"], 0)
            self.assertLess(audit["signed"], audit["chained"])
            self.assertIn("%d of %d" % (audit["chained"] - audit["signed"], audit["chained"]), check["line"])
        return check

    def test_audit_with_a_line_that_is_not_utf8(self):
        path = os.path.join(self.c.dir, "audit.jsonl")
        before = b'{"time":"2001-01-01T00:00:00+0000"}\n{"what":"\xff"}\n'
        util.write_bytes(path, before)
        self.c._audit_looked = 0
        with mock.patch.object(self.c, "_audit_days", return_value=(True, 30)):
            self.assertEqual(self.send("/api/invite", {}, "phone")[0], 200)
        data = util.read_bytes(path)
        self.assertTrue(data.startswith(before))
        self.assertEqual(json.loads(data[len(before):])["what"], "made a controller invite")
        self.assertFalse(os.path.exists(util.tmp_name(path)))
        self.assertEqual(auditchain.verify(path)["broken"], [(2, "not an entry")])
        self.assertEqual(self.audit_check()["state"], "open")

    def test_desktops_leave_room_for_the_page(self):
        """Four per address, twelve altogether. Waiting takes no page thread, also when a site sends many at once."""
        from concurrent.futures import ThreadPoolExecutor
        from kiwiserver import web
        let_go, counts = threading.Event(), []
        def check(*a):
            counts.append(1)
            let_go.wait(12)
            return ""
        def report(ip):
            return self.send("/api/desktops/report", {}, **{"X-Real-IP": ip})[0]
        with mock.patch.object(self.c, "client_report", check), ThreadPoolExecutor(15) as pool:
            try:
                calls = [pool.submit(report, "10.8.0.%d" % (i // 4)) for i in range(12)]
                until = time.monotonic() + 6
                while len(counts) != 12 and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertEqual(len(counts), 12)
                waiting = [pool.submit(report, "10.8.0.0"), pool.submit(report, "10.8.0.4")]
                self.assertEqual(self.send("/healthz")[0], 200)
                self.assertEqual(self.send("/api/me", cookie=self.cookie)[0], 200)
                with mock.patch.object(web, "DESKTOP_WAIT", 0.1):
                    for path in ("client/profile", "client/near", "client/agent", "client-report", "client/report"):
                        status, _, headers = self.send("/api/v1/" + path, {} if "report" in path else None)
                        self.assertEqual((status, headers.get("Retry-After")), (429, "2"), path)
                self.assertEqual(len(counts), 12)
                self.assertFalse(any(f.done() for f in waiting))
            finally:
                let_go.set()
            self.assertEqual([f.result(5) for f in calls + waiting], [200] * 14)
        self.assertEqual(self.send("/api/client/profile")[0], 403)

    def test_a_report_that_never_arrives_holds_no_place(self):
        import socket
        from kiwiserver import web
        host, port = self.url.split("//")[1].split(":")
        with mock.patch.object(web, "DESKTOP_BODY", 1), mock.patch.object(self.c, "client_report", return_value=""):
            asleep = []
            for _ in range(13):
                s = socket.create_connection((host, int(port)), 10)
                self.addCleanup(s.close)
                s.sendall(b"POST /api/desktops/report HTTP/1.1\r\nHost: control.example\r\nContent-Length: 40\r\n\r\n")
                asleep.append(s)
            time.sleep(0.3)
            at = time.monotonic()
            self.assertEqual(self.send("/api/desktops/report", {})[0], 200)
            self.assertLess(time.monotonic() - at, 3)
            asleep[0].settimeout(10)
            self.assertIn(b" 408 ", asleep[0].recv(200).split(b"\r\n")[0])

    def test_too_many_desktops_that_wait(self):
        from concurrent.futures import ThreadPoolExecutor
        from kiwiserver import web
        self.assertLess(web.DESKTOP_WAIT, 15)       # their curl gives up after 20 seconds and would try every other address
        busy, go = threading.Barrier(5), threading.Event()
        def first(*a):
            if not go.is_set():
                busy.wait(6)
                go.wait(6)
            return ""
        with mock.patch.object(self.c, "client_report", first), mock.patch.object(web, "DESKTOP_QUEUE", 1), ThreadPoolExecutor(5) as pool:
            four = [pool.submit(self.send, "/api/client/report", {}) for _ in range(4)]
            busy.wait(6)
            fifth = pool.submit(self.send, "/api/client/report", {})
            time.sleep(0.5)
            at = time.monotonic()
            status, _, headers = self.send("/api/client/report", {})
            self.assertEqual((status, headers["Retry-After"]), (429, "2"))
            self.assertLess(time.monotonic() - at, 3)
            go.set()
            self.assertEqual([x.result(5)[0] for x in four + [fifth]], [200] * 5)
        self.assertEqual(self.send("/api/client/report", {})[0], 403)       # its turn at once (and no signature): nobody waits

    def test_office_desktops_wait_their_turn(self):
        from concurrent.futures import ThreadPoolExecutor
        busy, go = threading.Barrier(5), threading.Event()
        def first(*a):
            if not go.is_set():
                busy.wait(6)
                go.wait(6)
            return ""
        with mock.patch.object(self.c, "client_report", first), ThreadPoolExecutor(5) as pool:
            four = [pool.submit(self.send, "/api/client/report", {}) for _ in range(4)]
            busy.wait(6)
            fifth = pool.submit(self.send, "/api/desktops/report", {})
            time.sleep(0.3)
            go.set()
            self.assertEqual([x.result(5)[0] for x in four + [fifth]], [200] * 5)

    @unittest.skipUnless(have("curl") and have("openssl"), "curl or openssl not installed")
    def test_desktop_reports_next_minute(self):
        from concurrent.futures import ThreadPoolExecutor
        from test_new_seed import Desktop
        from kiwiserver import clientagent, web
        desktop = Desktop(self, clientagent.disk_password(self.desktop(), "desk"))
        code = self.c.client_invite("desk", both=True)[2].rsplit("/", 1)[1]
        desktop.installed(self.send("/api/client/join/" + code)[1])
        busy, go = threading.Barrier(5), threading.Event()
        def first(*a):
            busy.wait(10)
            go.wait(15)
            return ""
        with mock.patch.object(self.c, "client_report", first), ThreadPoolExecutor(4) as pool:
            try:
                calls = [pool.submit(self.send, "/api/client/report", {}) for _ in range(4)]
                busy.wait(10)
                with mock.patch.object(web, "DESKTOP_WAIT", 0.1):
                    self.assertEqual(self.send("/api/client/agent", **{"X-Real-IP": "10.8.0.3"})[0], 403)
                    status, _, headers = self.send("/api/client/report", {})
                    self.assertEqual((status, headers["Retry-After"]), (429, "2"))
                    desktop.run()
                    self.assertTrue(desktop.answer().startswith("429 "), desktop.answer())
            finally:
                go.set()
            self.assertEqual([c.result(5)[0] for c in calls], [200] * 4)
        desktop.run()
        self.assertEqual(desktop.answer(), "200")

    def test_sign_in_that_did_not_finish(self):
        self.c.admin_client = self.c.play_client = lambda: {"issuer": "https://id.example", "client": "page", "secret": "s"}
        self.c.admin_back = lambda: "https://control.example/login/back"
        self.c.play_conf = lambda issuer: {"authorization_endpoint": issuer + "/login"}
        for start, back, name in (("/login/account", "/login/back", "kiwi_login_state"), ("/play/signin", "/play/back", play.STATE_COOKIE)):
            with self.subTest(start):
                status, _, headers = self.send(start)
                self.assertEqual(status, 303)
                state = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)["state"][0]
                status, _, end = self.send(back + "?error=cancelled&state=" + state, cookie=headers["Set-Cookie"].partition(";")[0])
                self.assertEqual(status, 200)
                self.assertIn(name + "=", end.get("Set-Cookie", ""))
                self.assertIn("Max-Age=0", end["Set-Cookie"])

                def begin():
                    h = self.send(start)[2]
                    return urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["state"][0], h["Set-Cookie"].partition(";")[0]
                old, _ = begin()
                new, cookie = begin()
                self.assertNotIn("Set-Cookie", self.send(back + "?error=cancelled&state=" + old, cookie=cookie)[2])
                with mock.patch.object(play, "signed_in", return_value=("anna", {"admins", "games"})):
                    self.assertEqual(self.send(back + "?code=ok&state=" + new, cookie=cookie)[0], 200 if back == "/login/back" else 303)
                new, cookie = begin()
                with mock.patch.object(play, "signed_in", side_effect=util.KiwiError("account refused")):
                    failed = self.send(back + "?code=bad&state=" + new, cookie=cookie)[2]
                    self.assertIn(name + "=", failed["Set-Cookie"])
                    self.assertIn("Max-Age=0", failed["Set-Cookie"])
