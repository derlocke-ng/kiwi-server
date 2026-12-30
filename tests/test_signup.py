"""The sign-up page's rules, with a stand-in for Kanidm."""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import signup as signupmod, util      # noqa: E402
from test_kiwiserver import _have_web, serve_app, web_module  # noqa: E402
from kiwiserver.util import KiwiError           # noqa: E402


class FakeKanidm:
    def __init__(self):
        self.people, self.calls = {}, []

    def __call__(self, method, path, body):
        self.calls.append((method, path))
        if method == "POST" and path == "/v1/person":
            name = body["attrs"]["name"][0]
            if name in self.people:
                raise KiwiError("that name is taken")
            self.people[name] = body
            return None
        if method == "GET" and "/_credential/_update_intent/" in path:
            return {"token": "tok-" + path.split("/")[3]}
        raise AssertionError(path)


class TestSignup(unittest.TestCase):
    def setUp(self):
        self.k = FakeKanidm()
        self.t = [1_800_000_000.0]
        self.s = signupmod.Signup(self.enterContext(tempfile.TemporaryDirectory()), id_host="id.example.org", opener=self.k, clock=lambda: self.t[0])

    def test_revoking_one_invite_leaves_the_other_usable(self):
        with mock.patch.object(signupmod, "_code", side_effect=["kiwi-1111-2222-3333", "kiwi-1111-2222-4444"]):
            first, other = self.s.invite(), self.s.invite()
        self.assertEqual(self.s.revoke(first[-4:]), 1)
        with self.assertRaisesRegex(KiwiError, "not good"):
            self.s.join(first, "anna")
        self.assertEqual(self.k.calls, [])
        self.assertEqual([i["used"] for i in self.s.invites()], [0])
        self.s.join(other, "bert")
        self.assertEqual(list(self.k.people), ["bert"])

    def test_only_unspent_unexpired_invites_are_live(self):
        code = self.s.invite(days=2)
        self.s.invite(days=1)
        self.s.invite(days=3)
        self.s.join(code, "anna")
        self.t[0] += 86400
        self.assertEqual([i["live"] for i in self.s.invites()], [False, False, True])

    def test_only_the_named_waiting_request_can_be_answered(self):
        with mock.patch.object(signupmod, "_code", side_effect=["ask-1111-2222-3333", "ask-1111-2222-4444"]):
            first = self.s.ask("anna", "Anna from the club")
            other = self.s.ask("bert", "Bert from the club")
        self.assertEqual(self.s.answer(other[-4:], False), "denied")
        self.assertEqual(self.s.status(first), ("waiting", {}))
        for hint in (other[-4:], "5555"):
            with self.assertRaisesRegex(KiwiError, "no waiting request"):
                self.s.answer(hint, True)
        self.assertEqual(self.k.calls, [])
        self.assertEqual(self.s.status(other), ("denied", {}))

    def test_only_an_accepted_request_with_a_link_shows_it(self):
        code = self.s.ask("anna", "Anna from the club")
        self.s.answer(code[-4:], True)
        self.assertTrue(self.s.requests()[0]["has_link"])
        self.assertNotIn("link", self.s.requests()[0])
        # Even if the saved fields disagree, neither a denial nor an empty link is a credential.
        state = self.s.load()
        request = state["requests"][0]
        request["state"] = "denied"
        self.s.save(state)
        self.assertEqual(self.s.status(code), ("denied", {}))
        request.update(state="accepted", link="")
        self.s.save(state)
        self.assertEqual(self.s.status(code), ("expired", {}))

    def test_no_reset_token_does_not_spend_the_invite(self):
        code = self.s.invite()
        self.s.opener = lambda method, path, body: {}
        with self.assertRaisesRegex(KiwiError, "gave no link"):
            self.s.join(code, "anna")
        self.assertEqual(self.s.invites()[0]["used"], 0)

    def test_requests_and_invites_keep_identity_service_names_free(self):
        code = self.s.invite()
        with self.assertRaisesRegex(KiwiError, "kept for the network"):
            self.s.ask(" IDM_robot ", "I would like to join")
        with self.assertRaisesRegex(KiwiError, "kept for the network"):
            self.s.join(code, "idm_robot")
        self.assertEqual(self.s.requests(), [])
        self.assertEqual(self.k.calls, [])

    def test_a_denied_name_can_be_requested_again_but_an_accepted_one_cannot(self):
        why = "Anna from the club"
        code = self.s.ask("anna", why)
        self.s.answer(code[-4:], False)
        again = self.s.ask("anna", why)
        self.s.answer(again[-4:], True)
        with self.assertRaisesRegex(KiwiError, "asked for that name"):
            self.s.ask("anna", why)

    def test_answering_a_request_frees_room_in_the_queue(self):
        with mock.patch.object(signupmod, "PENDING_MAX", 1):
            code = self.s.ask("anna", "Anna from the club")
            with self.assertRaisesRegex(KiwiError, "Too many requests are waiting"):
                self.s.ask("bert", "Bert from the club")
            self.s.answer(code[-4:], False)
            self.s.ask("bert", "Bert from the club")
        self.assertEqual([r["name"] for r in self.s.requests(waiting_only=True)], ["bert"])

    def test_open_registration_never_makes_a_network_account(self):
        self.s.ways["captcha"] = True
        pid, letters = self.s.picture_test()
        with self.assertRaisesRegex(KiwiError, "not made here"):
            self.s.open_join(pid, letters, "anna", "a long password")
        self.assertEqual(self.k.calls, [])

    def test_kanidm_errors_stop_registration(self):
        import urllib.error
        with tempfile.NamedTemporaryFile() as token:
            s = signupmod.Signup(self.s.dir, kanidm="https://accounts.example.org", token_file=token.name)
            self.enterContext(mock.patch.object(s, "_kanidm_tls"))
            for status, body, why in ((409, b"", "taken"), (400, b"Duplicate name", "taken"),
                                      (400, b"already exists", "taken"), (503, b"busy", "did not take it")):
                error = urllib.error.HTTPError(s.kanidm_url, status, "", {}, io.BytesIO(body))
                with mock.patch("urllib.request.urlopen", side_effect=error), self.assertRaisesRegex(KiwiError, why):
                    s.kanidm("POST", "/v1/person", {})

    def test_long_notes_and_reasons_are_bounded_on_disk(self):
        self.s.invite(note="a" * 81)
        self.s.ask("anna", "b" * 401)
        self.assertEqual(self.s.invites()[0]["note"], "a" * 80)
        self.assertEqual(self.s.requests()[0]["why"], "b" * 400)

    def serve(self):
        if not _have_web():
            self.skipTest("fastapi or uvicorn not installed")
        import http.client
        import urllib.parse
        _server, port = serve_app(self, signupmod.make_app(self.s), log_level="error")

        def ask(path, form=None, cookie=""):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            self.addCleanup(c.close)
            c.request("POST" if form else "GET", path, body=urllib.parse.urlencode(form) if form else None,
                      headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie})
            r = c.getresponse()
            return r.status, r.headers, r.read().decode()
        return ask

    def test_missing_chain_stops_account_requests_and_sign_in(self):
        token = self.enterContext(tempfile.NamedTemporaryFile())
        token.write(b"service-token")
        token.flush()
        missing = os.path.join(self.s.dir, "missing.pem")
        for cert in ("", missing):
            s = signupmod.Signup(self.s.dir, kanidm="https://accounts", token_file=token.name, kanidm_cert=cert)
            for call, args in ((s.link, ("anna",)), (s.signed_in, ("code", "verifier"))):
                with self.subTest(cert=cert, call=call.__name__), mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"{}")) as send:
                    with self.assertRaises(KiwiError) as caught:
                        call(*args)
                    send.assert_not_called()
                    self.assertIn(cert or "/certs/kanidm.pem", str(caught.exception))
                    self.assertIn("apply", str(caught.exception).lower())
                    self.assertIn("machine", str(caught.exception))

    def test_chain_removed_while_loading_it(self):
        cert = self.enterContext(tempfile.NamedTemporaryFile())
        s = signupmod.Signup(self.s.dir, kanidm="https://accounts", kanidm_cert=cert.name)
        with mock.patch("ssl.create_default_context", side_effect=FileNotFoundError), mock.patch("urllib.request.urlopen") as send:
            with self.assertRaises(KiwiError) as caught:
                s.link("anna")
            send.assert_not_called()
        self.assertIn(cert.name, str(caught.exception))

    def test_missing_chain_is_named_in_the_log_only(self):
        self.s.opener = None
        self.s.kanidm_url = "https://accounts"
        self.s.kanidm_cert = os.path.join(self.s.dir, "missing.pem")
        self.s.token_file = self.enterContext(tempfile.NamedTemporaryFile()).name
        self.s.name_client = "kiwi-display-name"
        ask = self.serve()
        _, headers, _ = ask("/display-name/signin")
        state = re.search(r"[?&]state=([^&]+)", headers["Location"]).group(1)
        tok = signupmod.play.token(self.s.key, "anna")
        cookie = signupmod.NAME_COOKIE + "=" + tok
        form = {"display": "Anna", "csrf": signupmod.play.csrf(self.s.key, tok)}
        for path, data, cookies in (("/join/invite", {"code": self.s.invite(), "name": "anna"}, ""),
                                    ("/display-name/back?code=c&state=" + state, None, headers["Set-Cookie"].split(";")[0]),
                                    ("/display-name", None, cookie), ("/display-name", form, cookie)):
            with self.subTest(path=path, post=bool(data)), contextlib.redirect_stderr(io.StringIO()) as log:
                with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"{}")) as send:
                    status, _, body = ask(path, data, cookies)
                send.assert_not_called()
                self.assertEqual(status, 200)
                self.assertIn("The certificate file for the accounts server is missing.", body)
                self.assertNotIn("missing.pem", body)
                self.assertIn(self.s.kanidm_cert, log.getvalue())
        self.assertEqual(self.s.invites()[0]["used"], 0)

    def test_signup_commands_reuse_the_pages_chain_unless_overridden(self):
        if not _have_web():
            self.skipTest("fastapi or uvicorn not installed")
        from kiwiserver import cli
        token = self.enterContext(tempfile.NamedTemporaryFile())
        cert = self.enterContext(tempfile.NamedTemporaryFile())
        account = ["--kanidm", "https://accounts", "--token-file", token.name, "--id-host", self.s.id_host]
        state = ["--state", self.s.dir]
        with mock.patch("uvicorn.run"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["signup", "serve", *state, *account, "--kanidm-cert", cert.name]), 0)
        code = self.s.ask("anna", "Anna from the club")
        with mock.patch("ssl.create_default_context") as tls, contextlib.redirect_stdout(io.StringIO()):
            with mock.patch("urllib.request.urlopen", side_effect=[io.BytesIO(b"{}"), io.BytesIO(b'{"token":"link"}')]):
                self.assertEqual(cli.main(["signup", "accept", code[-4:], *state]), 0)
            self.assertEqual(tls.call_args_list, [mock.call(cafile=cert.name)] * 2)
            with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b'{"token":"link"}')):
                self.assertEqual(cli.main(["signup", "link", "anna", *state, *account]), 0)
            self.assertEqual(tls.call_count, 3)
            missing = os.path.join(self.s.dir, "override.pem")
            for options, path in ((["--kanidm-cert", missing], missing),
                                  (["--kanidm", "https://other", "--token-file", token.name], "/certs/kanidm.pem")):
                with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"{}")) as send, contextlib.redirect_stderr(io.StringIO()) as log:
                    self.assertEqual(cli.main(["signup", "link", "anna", *state, *options]), 1)
                send.assert_not_called()
                self.assertIn(path, log.getvalue())

    def test_closed_signup_routes_do_not_take_forms(self):
        self.s.ways.update(invites=False, requests=False)
        code = self.s.invite()
        ask = self.serve()
        self.assertIn("Invite codes are not taken", ask("/join/invite", {"name": "anna", "code": code})[2])
        self.assertIn("Requests are not taken", ask("/join/ask", {"name": "anna", "why": "Anna from the club"})[2])
        self.assertEqual(ask("/join/picture/missing")[0], 404)
        self.assertEqual(self.k.calls, [])
        self.assertEqual(self.s.requests(), [])
        self.assertEqual(self.s.invites()[0]["used"], 0)

    def test_join_forms_keep_the_callers_address_and_only_jabber_takes_a_password(self):
        ask = self.serve()
        self.assertEqual(ask("/join")[0], 200)
        self.assertEqual(self.s.pictures, {})
        ask("/join/ask", {"name": "anna", "why": "Anna from the club"})
        self.assertEqual(list(self.s.load()["asked"]), [signupmod._digest("127.0.0.1")])
        ask("/join/invite", {"code": self.s.invite(), "name": "bert", "password": "short"})
        self.assertEqual(list(self.k.people), ["bert"])

    def test_display_name_needs_a_code_and_a_signed_in_person(self):
        self.s.name_client = "kiwi-display-name"
        self.s.signed_in = mock.Mock(return_value="anna")
        ask = self.serve()
        _, headers, _ = ask("/display-name/signin")
        state = re.search(r"[?&]state=([^&]+)", headers["Location"]).group(1)
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("did not finish", ask("/display-name/back?state=" + state, cookie=cookie)[2])
        self.s.signed_in.assert_not_called()
        # Even a matching form token cannot stand in for the missing session.
        form = {"display": "Anna", "csrf": signupmod.play.csrf(self.s.key, "")}
        self.assertEqual(ask("/display-name", form)[1]["Location"], "/display-name")
        self.assertEqual(self.k.calls, [])

    def test_a_disabled_account_changes_nothing_with_a_cookie_from_before(self):
        entry, puts = {"displayname": ["Anna"]}, []
        self.s.kanidm = lambda method, path, body=None: puts.append(body) if method == "PUT" else {"attrs": entry}
        self.assertEqual(self.s.set_display_name("anna", "Anna Berg"), "Anna Berg")
        entry["account_expire"] = ["1970-01-01T00:00:00Z"]
        for ask in (lambda: self.s.set_display_name("anna", "Somebody"), lambda: self.s.display_name("anna")):
            with self.assertRaisesRegex(KiwiError, "disabled"):
                ask()
        entry.clear()                               # (gone at the accounts, or an answer without it)
        with self.assertRaisesRegex(KiwiError, "disabled"):
            self.s.set_display_name("anna", "Somebody")
        self.assertEqual(puts, [["Anna Berg"]])
        for name in ("system_bot", "domain_admins", "kiwi_not_admin"):
            with self.assertRaisesRegex(KiwiError, "kept for the network"):
                self.s.check_name(name)

    def test_an_ipv6_connection_is_one_address(self):
        self.assertEqual(signupmod.near("2001:db8:1:2:3:4:5:6"), signupmod.near("2001:db8:1:2::9"))
        self.assertNotEqual(signupmod.near("2001:db8:1:2::9"), signupmod.near("2001:db8:1:3::9"))
        self.assertEqual([signupmod.near(a) for a in ("::ffff:192.0.2.7", "192.0.2.7", "")], ["192.0.2.7", "192.0.2.7", ""])
        for i in range(signupmod.ASK_PER_HOUR):
            self.s.ask("anna%d" % i, "I would like to join you all.", "2001:db8::%d" % i)
        with self.assertRaisesRegex(KiwiError, "from here"):
            self.s.ask("berta", "I would like to join you all.", "2001:db8::ffff")
        self.s.ask("berta", "I would like to join you all.", "2001:db8:0:1::1")

    def test_the_name_of_a_deleted_account_is_taken(self):
        """accounts.sh notes it in a folder the sign-up page only reads: Forgejo and Immich keep it for that person."""
        noted = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "used-names")
        env = mock.patch.dict(os.environ, {"KIWI_USED_NAMES": noted})
        env.start(); self.addCleanup(env.stop)
        self.assertFalse(self.s.was_used("anna"))           # nobody was deleted yet: no file
        with open(noted, "w") as f:
            f.write("anna-b 2026-12-01 0f8fad5b-d9cb-469f-a165-70867728950e\nanna 2026-12-22 7c9e6679-7425-40de-944b-e07fc1f90ae7\n")
        code = self.s.invite(uses=5)
        with self.assertRaisesRegex(KiwiError, "taken"):
            self.s.join(code, "anna")
        ask = self.s.ask("anna-b", "a friend of the house")
        with self.assertRaisesRegex(KiwiError, "taken"):
            self.s.answer(ask[-4:], True)
        self.assertEqual(self.k.people, {})
        self.assertEqual([i["used"] for i in self.s.invites()], [0])        # the code still counts
        self.s.join(code, "ann")
        self.assertEqual(list(self.k.people), ["ann"])

    def test_people_change_their_own_display_name(self):
        """Not at Kanidm: its rule for the display name takes the user name along, and that stays (backlog 265)."""
        if not _have_web():
            self.skipTest("fastapi or uvicorn not installed")
        import http.client
        import urllib.parse
        names = {"anna": "Anna B"}

        def kanidm(method, path, body=None):
            who = path.split("/")[3]
            if method == "PUT":
                self.assertTrue(path.endswith("/_attr/displayname"))
                names[who] = body[0]
                return None
            return {"attrs": {"name": [who], "displayname": [names[who]]}}
        s = signupmod.Signup(self.enterContext(tempfile.TemporaryDirectory()), id_host="id.example.org", kanidm="https://kn-accounts:8443", opener=kanidm,
                             name_client="kiwi-display-name", id_onion="abc.onion")
        asked = []

        def answers(req, timeout, context):
            asked.append((req.full_url, req.get_header("Authorization"), (req.data or b"").decode()))
            return io.BytesIO(json.dumps({"access_token": "t0k"} if req.full_url.endswith("/token") else
                                         {"preferred_username": "anna", "groups": []}).encode())
        real = s.signed_in
        s.signed_in = lambda code, verifier: real(code, verifier, opener=lambda *a, **k: contextlib.closing(answers(*a, **k)))
        _server, port = serve_app(self, signupmod.make_app(s, brand="Kiwi"), log_level="error")
        jar = {}

        def ask(method, path, form=None, host="id.example.org", cookies=True):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            self.addCleanup(c.close)
            c.request(method, path, body=urllib.parse.urlencode(form) if form else None,
                      headers={"Host": host, "Content-Type": "application/x-www-form-urlencoded",
                               **({"Cookie": "; ".join("%s=%s" % kv for kv in jar.items())} if cookies else {})})
            r = c.getresponse()
            for line in r.headers.get_all("Set-Cookie") or []:
                self.assertIn("httponly", line.lower()); self.assertIn("secure", line.lower())
                k, _, v = line.split(";")[0].partition("=")
                jar[k] = v.strip('"')
            return r.status, r.headers.get("Location") or "", r.read().decode()
        self.assertIn("/display-name/signin", ask("GET", "/display-name")[2])
        self.assertNotIn("/display-name/signin", ask("GET", "/display-name", host="abc.onion")[2])     # (Kanidm signs in over https only)
        status, to, _ = ask("GET", "/display-name/signin")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(to).query)
        self.assertTrue(to.startswith("https://id.example.org/ui/oauth2?"))
        # (the scopes the accounts module gives this client: with one more Kanidm refuses everybody)
        self.assertEqual((q["client_id"], q["redirect_uri"], q["code_challenge_method"], q["scope"]),
                         (["kiwi-display-name"], ["https://id.example.org/display-name/back"], ["S256"], ["openid profile"]))
        self.assertIn("did not finish", ask("GET", "/display-name/back?code=c&state=other")[2])
        self.assertEqual(asked, [])
        self.assertEqual(ask("GET", "/display-name/back?code=c&state=" + q["state"][0])[:2], (303, "/display-name"))
        self.assertEqual([(u, a) for u, a, _ in asked], [("https://kn-accounts:8443/oauth2/token", None),
                                                         ("https://kn-accounts:8443/oauth2/openid/kiwi-display-name/userinfo", "Bearer t0k")])
        self.assertIn("code_verifier=", asked[0][2])
        body = ask("GET", "/display-name")[2]
        self.assertIn('value="Anna B"', body)
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', body).group(1)
        # only their own, only from the page's own form, and only a name
        for form, cookies in (({"display": "X"}, True), ({"display": "X", "csrf": "\u00e9"}, True), ({"display": "X", "csrf": csrf}, False)):
            self.assertEqual(ask("POST", "/display-name", form, cookies=cookies)[:2], (303, "/display-name"))
        for bad in (" ", "x" * 65, "a\u202eb"):
            self.assertIn("1 to 64", ask("POST", "/display-name", {"display": bad, "csrf": csrf})[2])
        self.assertEqual(names, {"anna": "Anna B"})
        self.assertEqual(ask("POST", "/display-name", {"display": " Anna  <Berg> ", "csrf": csrf})[:2], (303, "/display-name?saved=1"))
        self.assertEqual(names, {"anna": "Anna <Berg>"})
        body = ask("GET", "/display-name?saved=1")[2]
        self.assertIn("Saved.", body); self.assertIn("Anna &lt;Berg&gt;", body)
        # without the client there is no such page
        _server, port = serve_app(self, signupmod.make_app(self.s, brand="Kiwi"), log_level="error")
        self.assertEqual(ask("GET", "/display-name")[0], 404)

    def test_an_invite_makes_an_account_once(self):
        code = self.s.invite(uses=1, days=7, note="for anna")
        made = self.s.join(code, "anna", "Anna")
        self.assertEqual(made, {"link": "https://id.example.org/ui/reset?token=tok-anna"})
        with self.assertRaisesRegex(KiwiError, "not good"):
            self.s.join(code, "bert")                               # used up
        self.assertEqual([i["used"] for i in self.s.invites()], [1])
        self.assertNotIn(code, open(self.s.path).read())            # only its digest is kept
        late = self.s.invite(days=1)
        self.t[0] += 2 * 86400
        with self.assertRaisesRegex(KiwiError, "not good"):
            self.s.join(late, "carl")                               # expired
        with self.assertRaisesRegex(KiwiError, "kept for the network"):
            self.s.join(self.s.invite(), "admin")
        with self.assertRaisesRegex(KiwiError, "lowercase"):
            self.s.join(self.s.invite(), "Bad Name")

    def test_a_request_waits_for_an_answer_and_then_shows_its_link_for_a_day(self):
        code = self.s.ask("dora", "Dora from the climbing club, for the shared files", "203.0.113.5")
        self.assertEqual(self.s.status(code), ("waiting", {}))
        hint = self.s.requests()[0]["hint"]
        self.assertEqual(self.s.answer(hint, True), "accepted")
        self.assertEqual(self.s.status(code), ("accepted", {"link": "https://id.example.org/ui/reset?token=tok-dora"}))
        self.assertIn("dora", self.k.people)
        self.t[0] += 2 * 86400
        self.assertEqual(self.s.status(code), ("expired", {}))
        self.assertEqual(self.s.status("ask-0000-0000-0000"), ("unknown", {}))
        other = self.s.ask("emil", "Emil, a friend of Dora's", "203.0.113.6")
        self.s.answer(self.s.requests(waiting_only=True)[0]["hint"], False)
        self.assertEqual(self.s.status(other), ("denied", {}))
        self.assertNotIn("emil", self.k.people)

    def test_who_comes_over_tor_gets_a_link_on_tor(self):
        s = signupmod.Signup(self.enterContext(tempfile.TemporaryDirectory()), id_host="id.example.org", opener=self.k, clock=lambda: self.t[0],
                             id_onion="abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion")
        made = s.join(s.invite(uses=2), "tora", page="abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion")
        self.assertEqual(made["link"], "http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion/ui/reset?token=tok-tora")
        made = s.join(s.invite(), "webby", page="id.example.org")
        self.assertEqual(made["link"], "https://id.example.org/ui/reset?token=tok-webby")
        code = s.ask("toro", "asked over Tor, for the club", "203.0.113.4", page="abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion")
        s.answer(s.requests(waiting_only=True)[0]["hint"], True)
        self.assertTrue(s.status(code)[1]["link"].startswith("http://abcdefghijklmnopqrstuvwxyz234567"))

    def test_over_tor_the_page_offers_a_password_not_a_passkey(self):
        try:
            import jinja2
            from kiwiserver import web
        except ImportError:
            self.skipTest("needs jinja2 and FastAPI (the control image has them)")
        env = jinja2.Environment(loader=jinja2.DictLoader({"base.html": web.TEMPLATES["base.html"], "join.html": signupmod.JOIN}), autoescape=True)
        env.globals.update(icon=web.icon, version="")
        made = {"name": "torb", "link": "http://x.onion/ui/reset?token=t"}

        def render(over_tor):
            return env.get_template("join.html").render(brand="Kiwi", terms="", id_host="id.example.org", nav=None, jabber=False, host="",
                                                        onion="", over_tor=over_tor, page_host="", ways=["invites"], made=made)
        self.assertIn("a passkey belongs to the network", render(True))
        self.assertNotIn("(or a passkey)", render(True))
        self.assertIn("(or a passkey)", render(False))

    def test_requests_are_limited(self):
        with self.assertRaisesRegex(KiwiError, "few words"):
            self.s.ask("fritz", "hi", "203.0.113.7")
        for n in range(signupmod.ASK_PER_HOUR):
            self.s.ask("fritz%d" % n, "a person who would like an account", "203.0.113.7")
        with self.assertRaisesRegex(KiwiError, "Too many requests from here"):
            self.s.ask("fritzx", "a person who would like an account", "203.0.113.7")
        self.t[0] += 3601
        self.s.ask("fritzy", "a person who would like an account", "203.0.113.7")
        with self.assertRaisesRegex(KiwiError, "asked for that name"):
            self.s.ask("fritzy", "the same name again, please", "203.0.113.8")


class FakeEjabberd:
    def __init__(self):
        self.users, self.calls = {}, []

    def __call__(self, method, path, body):
        self.calls.append(path.rsplit("/", 1)[1])
        if path.endswith("/check_account"):
            return 0 if (body["user"], body["host"]) in self.users else 1
        if path.endswith("/register"):
            self.users[(body["user"], body["host"])] = body["password"]
            return "registered"
        raise AssertionError(path)


class TestJabberSignup(unittest.TestCase):
    def setUp(self):
        self.e = FakeEjabberd()
        self.s = signupmod.Signup(self.enterContext(tempfile.TemporaryDirectory()), opener=self.e, ejabberd={
            "jabber.medlar.home": {"api": "http://kn-xmpp:5281/api", "host": "medlar.home"},
            "xmpp.example.org": {"api": "http://kn-xmpp-public:5281/api", "host": "xmpp.example.org"}})

    def test_open_registration_checks_the_name_and_password(self):
        self.s.ways["captcha"] = True
        for name, password, why in (("admin", "a long password", "kept for the network"), ("anna", "short", "10 characters")):
            pid, text = self.s.picture_test()
            with self.assertRaisesRegex(KiwiError, why):
                self.s.open_join(pid, text, name, password)
        self.assertEqual(self.e.calls, [])

    def test_a_picture_expires_both_for_viewing_and_for_joining(self):
        now = [1_800_000_000.0]
        self.s.clock = lambda: now[0]
        self.s.ways["captcha"] = True
        pid, text = self.s.picture_test()
        now[0] += signupmod.PICTURE_SECONDS
        self.assertIsNone(self.s.picture_text(pid))
        with self.assertRaisesRegex(KiwiError, "did not match"):
            self.s.open_join(pid, text, "anna", "a long password")
        self.assertEqual(self.e.calls, [])

    def test_one_address_does_not_take_every_picture(self):
        with mock.patch.object(signupmod, "PICTURES_MAX", 6), mock.patch.object(signupmod, "PICTURES_EACH", 3):
            first = self.s.picture_test("2001:db8::1")[0]
            for i in range(20):
                last = self.s.picture_test("2001:db8::%d" % (i + 2))[0]
            other = self.s.picture_test("192.0.2.7")[0]
        self.assertEqual([bool(self.s.picture_text(p)) for p in (first, last, other)], [False, True, True])

    def test_only_live_pictures_take_up_space(self):
        now = [1_800_000_000.0]
        self.s.clock = lambda: now[0]
        with mock.patch.object(signupmod, "PICTURES_MAX", 1):
            self.s.picture_test()
            with self.assertRaisesRegex(KiwiError, "Too many people"):
                self.s.picture_test()
            now[0] += signupmod.PICTURE_SECONDS
            pid, text = self.s.picture_test()
            self.assertEqual(self.s.picture_text(pid), text)

    def test_an_address_can_join_again_after_ten_minutes(self):
        now = [1_800_000_000.0]
        self.s.clock = lambda: now[0]
        self.s.ways["captcha"] = True
        for name in ("anna", "bert"):
            pid, text = self.s.picture_test()
            self.s.open_join(pid, text, name, "a long password", "203.0.113.1")
            now[0] += signupmod.OPEN_EVERY
        self.assertEqual(len(self.e.users), 2)

    def test_jabber_http_errors_and_existing_users_stop_before_register(self):
        import urllib.error
        self.s.opener = None
        code = self.s.invite()
        with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b"0")) as ask:
            with self.assertRaisesRegex(KiwiError, "taken"):
                self.s.join(code, "anna")
            self.assertEqual(ask.call_count, 1)
        for status, body, why in ((409, b"", "taken"), (400, b"Already exists", "taken"), (503, b"busy", "did not take it")):
            error = urllib.error.HTTPError("http://kn-xmpp:5281/api/check_account", status, "", {}, io.BytesIO(body))
            with mock.patch("urllib.request.urlopen", side_effect=error), self.assertRaisesRegex(KiwiError, why):
                self.s.join(code, "anna")
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            with self.assertRaisesRegex(KiwiError, "does not answer"):
                self.s.join(code, "anna")
        self.assertEqual(self.s.invites()[0]["used"], 0)

    def test_a_picture_cannot_be_used_under_another_id(self):
        self.s.ways["captcha"] = True
        pid, letters = self.s.picture_test()
        self.assertIsNone(self.s.picture_text("missing"))
        with self.assertRaisesRegex(KiwiError, "did not match"):
            self.s.open_join("missing", letters, "anna", "a long password")
        self.assertEqual(self.s.picture_text(pid), letters)
        self.assertEqual(self.e.calls, [])

    def test_an_invite_makes_a_jabber_address_with_the_persons_password(self):
        made = self.s.join(self.s.invite(uses=2), "anna", page="xmpp.example.org", password="a long password")
        self.assertEqual(made, {"address": "anna@xmpp.example.org", "password": ""})
        self.assertEqual(self.e.users[("anna", "xmpp.example.org")], "a long password")
        with self.assertRaisesRegex(KiwiError, "10 characters"):
            self.s.join(self.s.invite(), "bert", page="xmpp.example.org", password="short")
        with self.assertRaisesRegex(KiwiError, "taken"):
            self.s.join(self.s.invite(), "anna", page="xmpp.example.org", password="another long one")

    def test_a_name_on_the_list_of_admins_is_nobodys_to_register(self):
        """Backlog 742: whoever has an address that xmpp.admins names is an admin of the server."""
        self.s.ejabberd["xmpp.example.org"]["admins"], self.s.ways["captcha"] = ["bert"], True
        code = self.s.invite(uses=1)
        with self.assertRaisesRegex(KiwiError, "kept for an admin"):
            self.s.join(code, "bert", page="xmpp.example.org", password="a long password")
        pid, text = self.s.picture_test()
        with self.assertRaisesRegex(KiwiError, "kept for an admin"):
            self.s.open_join(pid, text, "bert", "a long password", page="xmpp.example.org")
        self.assertEqual(self.e.calls, [])
        self.s.join(code, "bert", page="jabber.medlar.home", password="a long password")       # (the other server; the code was not used up)
        self.s.ask("bert", "Bert, the second admin", "203.0.113.9", page="xmpp.example.org")    # an admin decides about it
        self.s.answer(self.s.requests()[0]["hint"], True)
        self.assertIn(("bert", "xmpp.example.org"), self.e.users)

    def test_an_accepted_request_shows_its_made_password_once(self):
        code = self.s.ask("carl", "Carl, a neighbour, for chatting", "203.0.113.9", page="jabber.medlar.home")
        self.s.answer(self.s.requests()[0]["hint"], True)
        state, made = self.s.status(code)
        self.assertEqual((state, made["address"]), ("accepted", "carl@medlar.home"))
        self.assertTrue(re.fullmatch(util.TYPED_PASSWORD, made["password"]))
        self.assertEqual(self.e.users[("carl", "medlar.home")], made["password"])
        self.assertEqual(self.s.status(code)[1]["password"], "")                # shown once
        self.assertNotIn(made["password"], open(self.s.path).read())            # and forgotten


    def test_the_open_way_takes_the_picture_tests_letters_once(self):
        s = signupmod.Signup(self.enterContext(tempfile.TemporaryDirectory()), opener=self.e, ejabberd=self.s.ejabberd, invites=False, requests=False,
                             captcha=True)
        pid, text = s.picture_test()
        self.assertEqual(s.picture_text(pid), text)
        with self.assertRaisesRegex(KiwiError, "did not match"):
            s.open_join(pid, "wrong!", "dora", "a long password", "203.0.113.20", page="xmpp.example.org")
        with self.assertRaisesRegex(KiwiError, "did not match"):          # a test counts once, right or wrong
            s.open_join(pid, text, "dora", "a long password", "203.0.113.20", page="xmpp.example.org")
        pid, text = s.picture_test()
        made = s.open_join(pid, " %s " % text.upper(), "dora", "a long password", "203.0.113.20", page="xmpp.example.org")
        self.assertEqual(made, {"address": "dora@xmpp.example.org", "password": ""})
        self.assertEqual(self.e.users[("dora", "xmpp.example.org")], "a long password")
        # one new address per Internet address in ten minutes
        pid, text = s.picture_test()
        with self.assertRaisesRegex(KiwiError, "ten minutes"):
            s.open_join(pid, text, "emil", "a long password", "203.0.113.20", page="xmpp.example.org")
        pid, text = s.picture_test()
        s.open_join(pid, text, "emil", "a long password", "203.0.113.21", page="xmpp.example.org")
        self.assertNotIn("203.0.113.2", open(s.path).read())                    # only digests of the addresses

    def test_each_page_is_called_after_its_own_service(self):
        """Two separate Jabber services (xmpp: separate): the internal page says the internal name,
        not the public one (seen on medlar, 17 Nov 2026)."""
        if not _have_web():
            self.skipTest("fastapi or uvicorn not installed")
        import urllib.request
        pages = {"jabber.medlar.home": dict(self.s.ejabberd["jabber.medlar.home"], brand="jabber.medlar.home"),
                 "xmpp.example.org": dict(self.s.ejabberd["xmpp.example.org"], brand="xmpp.example.org")}
        s = signupmod.Signup(self.enterContext(tempfile.TemporaryDirectory()), opener=self.e, ejabberd=pages)
        _server, port = serve_app(self, signupmod.make_app(s, brand="xmpp.example.org"), log_level="error")
        for host in ("jabber.medlar.home", "xmpp.example.org"):
            req = urllib.request.Request("http://127.0.0.1:%d/" % port, headers={"Host": host})
            with urllib.request.urlopen(req) as r:
                body = r.read().decode()
            title = body.split("<title>", 1)[1].split("</title>", 1)[0]
            self.assertTrue(title.startswith(host), (host, title))

    def test_the_open_way_is_only_where_it_is_switched_on(self):
        pid, text = self.s.picture_test()
        with self.assertRaisesRegex(KiwiError, "not made here"):
            self.s.open_join(pid, text, "fred", "a long password", "203.0.113.30")

    def test_the_picture_is_a_png(self):
        try:
            import PIL      # noqa: F401
        except ImportError:
            self.skipTest("no Pillow here (the control image has it)")
        png = signupmod.draw_picture("ab3k7m")
        self.assertTrue(png.startswith(b"\x89PNG"))
        self.assertGreater(len(png), 2000)



class TestKanidmTLS(unittest.TestCase):
    """The sign-up talks to Kanidm over TLS with Kanidm's own certificate pinned (review, 16 Nov):
    a stranger on the stack network answering as Kanidm gets no token."""
    def test_only_the_pinned_certificate_is_trusted(self):
        import http.server, shutil, ssl, subprocess, threading
        if not shutil.which("openssl"):
            self.skipTest("openssl not installed")
        web = web_module()
        d = self.enterContext(tempfile.TemporaryDirectory())
        _k, cert, _fp = web.self_signed(os.path.join(d, "real"))
        _k2, other, _fp2 = web.self_signed(os.path.join(d, "other"))

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok": true}')

            def log_message(self, *a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, os.path.join(d, "real", "page.key"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: self.assertEqual(srv.fileno(), -1))
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        token = os.path.join(d, "token")
        with open(token, "w") as f:
            f.write("t")
        url = "https://127.0.0.1:%d" % srv.server_address[1]
        good = signupmod.Signup(os.path.join(d, "s1"), kanidm=url, token_file=token, kanidm_cert=cert)
        self.assertEqual(good.kanidm("GET", "/v1/x"), {"ok": True})
        bad = signupmod.Signup(os.path.join(d, "s2"), kanidm=url, token_file=token, kanidm_cert=other)
        with self.assertRaisesRegex(KiwiError, "do not answer"):
            bad.kanidm("GET", "/v1/x")


if __name__ == "__main__":
    unittest.main()
