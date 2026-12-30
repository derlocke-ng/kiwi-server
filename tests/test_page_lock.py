"""The control page locks itself (docs/design/page-lock.md, pagelock.py): the server's side, with a page whose script never runs."""
import ast
import base64
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_control_login as logins  # noqa: E402
from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import config, control, form, machineagent, pagelock, play, store, util  # noqa: E402

CLIENT = {"client": "papaya-control-page", "secret": "s", "issuer": "https://id.papaya.example/oauth2/openid/papaya-control-page"}
CONF = {"authorization_endpoint": "https://id.papaya.example/ui/oauth2", "token_endpoint": "https://id.papaya.example/oauth2/token",
        "userinfo_endpoint": "https://id.papaya.example/me", "_issuer": CLIENT["issuer"]}


def id_token(**claims):
    return "h.%s.s" % base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class LockBase(WebBase):
    send = logins.LoginTest.send

    def setUp(self):
        self.enterContext(mock.patch.dict(store.SCRYPT, n=2 ** 10))
        super().setUp()
        self.c.look = mock.Mock()
        self.c.arm_auto = mock.Mock()
        self.enterContext(mock.patch.object(self.c, "back_here", lambda: True))
        self.now = [time.time()]
        self.c.clock = lambda: self.now[0]
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)

    @property
    def token(self):
        return self.cookie.partition("=")[2]

    def later(self, minutes):
        self.now[0] += minutes * 60

    def get(self, path, **headers):
        """As a browser goes to a page: (status, body)."""
        return self.send(path, cookie=self.cookie, **headers)[:2]

    def took(self, headers):
        """The login's cookie out of an answer, as the browser keeps it."""
        new = [v.split(";")[0] for k, v in headers.items() if k.lower() == "set-cookie" and v.startswith("kiwi_session=") and "Max-Age=0" not in v]
        if new:
            self.cookie = new[0]
        return bool(new)

    def form(self, path, cookie=None, **fields):
        cookie = cookie or self.cookie
        status, got, headers = self.send(path, form=dict(fields, csrf=self.c.csrf(cookie.partition("=")[2])), cookie=cookie, Accept="application/json")
        self.took(headers)
        return status, got

    # ---- the accounts, as Kanidm 1.12.4 answers (tried on 28 Dec 2026: prompt=login, auth_time, iat) ----
    def accounts(self, off=0):
        """`self.at`: who logs in there, when they gave their password, and by how much their clock is off."""
        self.at = {"person": "mira", "auth": None, "off": off, "groups": ["admins@x"], "claims": {}}

        def get(url, ca, headers=None, data=None, opener=None):
            if url.endswith("/me"):
                return {"preferred_username": self.at["person"], "groups": self.at["groups"]}
            now = int(time.time() + self.at["off"])
            asked = now if self.at["auth"] is None else int(self.at["auth"] + self.at["off"])
            return {"access_token": "a", "id_token": id_token(**dict({"iss": CLIENT["issuer"], "aud": CLIENT["client"], "iat": now, "exp": now + 900,
                                                                     "auth_time": asked}, **self.at["claims"]))}
        self.enterContext(mock.patch.object(play, "_get", get))
        self.c.admin_client = lambda: None if self.c.locked() else CLIENT          # (it is in the store)
        self.c.admin_back = lambda: "https://control.damson.example/login/back"
        self.c.play_conf = lambda issuer: CONF

    def by_account(self, path="/login/account", cookie=None):
        """There and back: (status, where or page), as the browser goes; the accounts' page sends no login along (SameSite=Strict)."""
        status, _, headers = self.send(path, cookie=cookie if cookie is not None else self.cookie)
        self.assertEqual(status, 303)
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(headers["location"]).query))
        self.asked = q
        state = headers["set-cookie"].split(";")[0]
        status, body, headers = self.send("/login/back?code=c&state=" + q["state"], cookie=state)
        self.new = self.took(headers)
        to = re.search(r"location\.replace\(\"([^\"]*)\"\)", body)       # (no redirect: a login's cookie is not sent after one from there)
        return (303, to.group(1)) if self.new and to else (status, headers.get("location") or body)


def gui_method(name, **env):
    """Run a desktop method against stand-ins without needing GTK."""
    path = os.path.join(os.path.dirname(__file__), "..", "gui", "kiwi-server-gui")
    tree = ast.parse(util.read_text(path))
    method = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)
    exec(compile(ast.Module(body=[method], type_ignores=[]), path, "exec"), env)
    return env[name]


class LockScriptTest(unittest.TestCase):
    @unittest.skipUnless(have("node"), "node not installed")
    def test_idle_and_accepted_use(self):
        # Run the page's actual script with a clock, a second tab and the two HTTP replies.
        script = pagelock.JS.removeprefix("<script>").removesuffix("</script>").replace(
            "{{ lock.js | tojson }}", "{after:300,left:300}")
        subprocess.run(["node", "-e", """
const assert=require('node:assert/strict');
async function check(status){
  let now=0,tick,bc,left=false,events={},messages=[];
  const setInterval=f=>tick=f, addEventListener=(k,f)=>events[k]=f, dispatchEvent=()=>{}, scrollTo=()=>{},scrollY=0;
  const Date={now:()=>now}, location={search:'',replace:()=>left=true};
  const body={querySelectorAll:()=>[],appendChild(){},insertBefore(){}};
  const password={textContent:'shown'};
  const document={body,documentElement:{style:{}},addEventListener,querySelectorAll:s=>s.includes('[data-password]')?[password]:[],
    createDocumentFragment:()=>({}),getElementById:()=>({focus(){},addEventListener,content:{cloneNode(){}},querySelector:()=>({}),remove(){}})};
  const BroadcastChannel=class{constructor(){bc=this}postMessage(m){messages.push(m.t)}};
  const L={mark:'one',other:()=>document.cookie!=='kiwi_page=one',wait:[],on:false,fetch:async()=>({status,ok:status===204,
    json:async()=>({mark:'one',state:'open',left:290})})};
  const window={BroadcastChannel,kiwiLock:L}, flush=()=>new Promise(setImmediate);
""" + script + """
  if(!status){
    now=200000; events.visibilitychange(); await flush();
    now=301000; tick(); await flush(); assert.ok(L.on);
    assert.equal(password.textContent,'••••••••');
    events.visibilitychange(); await flush(); assert.ok(L.on);
    bc.onmessage({data:{mark:'one',t:'unlocked'}}); await flush(); assert.ok(!L.on);
    now=600000; tick(); await flush(); assert.ok(L.on);
    document.cookie='kiwi_page=one'; events.visibilitychange(); await flush(); assert.ok(!L.on);
  }else{
    now=20000; events.keydown(); assert.deepEqual(messages,[]); await flush();
    assert.equal(messages.includes('used'),status===204);
    assert.equal(left,status===401);
    if(status===423)assert.ok(L.on);
  }
}
Promise.all([0,423,401,204,500].map(check)).catch(e=>{console.error(e);process.exitCode=1});
"""], check=True)


class PageLockTest(LockBase):
    def test_only_navigation_and_forms_count(self):
        for path, headers in (("/api/jobs/x/log?offset=0", {}), ("/api/applying", {}), ("/api/invites", {}),
                              ("/api/controllers", {}), ("/api/devices/a/seen", {}), ("/page-lock", {"Sec-Fetch-Mode": "navigate"}),
                              ("/controllers", {"Accept": "text/html, application/json"}), ("/controllers", {"Accept": "*/*"}),
                              ("/controllers", {"Accept": "text/html", "Sec-Fetch-Mode": "cors"}),
                              ("/controllers", {"Accept": "text/html", "method": "HEAD"}),
                              ("/controllers?auto=1", {"Sec-Fetch-Mode": "navigate"})):
            with self.subTest(path, **headers):
                self.later(.2)
                self.assertFalse(self.took(self.send(path, cookie=self.cookie, **headers)[2]))
        self.later(3)
        self.assertEqual(self.get("/page-lock")[1]["state"], "locked")

    def test_link_without_script_and_form_count(self):
        for headers in ({"Accept": "text/html,*/*"}, {"Sec-Fetch-Mode": "navigate"}):
            self.later(4)
            self.assertTrue(self.took(self.send("/controllers", cookie=self.cookie, **headers)[2]))
        self.later(4)
        self.assertEqual(self.form("/controllers/password-mode", emergency_only="")[0], 303)
        self.later(4)
        self.assertEqual(self.get("/page-lock")[1]["state"], "open")

    def machine(self):
        self.c.fleet_info = mock.Mock(return_value={"hosts": [dict(name="a", hostname="a.home", role="node", phase="applied", modules=[], sites=[])]})

    def test_automatic_reloads(self):
        from kiwiserver import web
        self.machine()
        self.c.erase_asked = lambda name: None
        self.c.vps_server = lambda name: {"waiting": True}
        for path in ("/hosts/a/remove", "/hosts/a/server"):
            with self.subTest(path):
                self.assertIn("auto=1", self.send(path, cookie=self.cookie)[2]["Refresh"])
        for script in (web.LIVE, web.TEMPLATES["job.html"], pagelock.HEAD_JS):
            self.assertNotIn("location.reload()", script)
            self.assertIn("kiwiReload()", script)
        self.assertIn('searchParams.set("auto","1")', web.TEMPLATES["base.html"])
        self.assertIn("auto=1", web.TEMPLATES["play.html"])

    def test_secret_pages(self):
        self.machine()
        self.c.machine_password = self.c.rescue_password = lambda name: "shown-password"
        self.c.vps_server = lambda name: {"rescue_password": True}
        self.c.job = lambda jid: {"state": "ok"}
        self.c.log = lambda *a: ("job text", 8)
        with mock.patch.dict(os.environ, KIWI_UI="shared"):
            for path in ("/controllers", "/hosts/a", "/hosts/a/server", "/settings"):
                with self.subTest(path):
                    self.assertNotIn("Cache-Control", self.send(path, cookie=self.cookie)[2])
            self.c.admins = lambda: {"state": "on", "people": [{"name": "mira", "link": "https://id.x/reset"}]}
            for path, value in (("/controllers", "https://id.x/reset"), ("/api/controllers", "https://id.x/reset"),
                                ("/hosts/a?show=luks", "shown-password"), ("/hosts/a/server?show=rescue", "shown-password"),
                                ("/api/jobs/x/log?text=1", "job text"), ("/api/jobs/x/log?text=1&download=1", "job text")):
                with self.subTest(path):
                    status, body, headers = self.send(path, cookie=self.cookie)
                    self.assertEqual(status, 200)
                    self.assertIn(value, str(body))
                    self.assertEqual(headers.get("Cache-Control"), "no-store")
                    if value == "shown-password":
                        self.assertRegex(body, r'data-password[^>]*>shown-password')
                        self.assertIn("[data-password]", pagelock.JS)

    def test_link_file_shown_once(self):
        link = {"for": "fruit", "file": "link.yaml", "text": "signed-file"}
        self.c.take_card = lambda *a, **kw: (["ok"], link, [])
        for look in ("shared", "classic"):
            with self.subTest(look), mock.patch.dict(os.environ, KIWI_UI=look):
                _, body, headers = self.send("/federation/card", form={"csrf": self.c.csrf(self.token)}, cookie=self.cookie)
                self.assertIn("signed-file", body)
                self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_game_password_response(self):
        self.machine()
        paths = ("/api/machines", "/api/machines/a")
        for path in paths:
            self.assertNotIn("Cache-Control", self.send(path, cookie=self.cookie)[2])
        self.c.fleet_info()["hosts"][0]["games"] = [{"name": "one", "password": "game password"}]
        for path in paths:
            with self.subTest(path):
                _, body, headers = self.send(path, cookie=self.cookie)
                self.assertIn("game password", str(body))
                self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_locked_mark_and_used(self):
        for path, form in (("/lock-page", {"csrf": self.c.csrf(self.token)}), ("/controllers", None)):
            with self.subTest(path):
                headers = self.send(path, form=form, cookie=self.cookie)[2]
                self.assertIn("kiwi_page=locked", headers.get("Set-Cookie", ""))
        self.assertEqual(self.form("/page-used")[0], 423)

    def test_ended_login(self):
        self.c._logins.clear()
        with self.subTest("state"):
            self.assertEqual(self.c.page_state(self.token), ("", 0))
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 401)

    def test_clock_back_with_never(self):
        self.c.lock_after = lambda: 0
        self.later(-2)
        self.assertEqual(self.c.page_state(self.token)[0], "locked")
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 200)

    def test_lock_routes_after_takeover(self):
        self.c.charge.over = (1, "other")
        for path, status, form in (("/page-lock", 200, None), ("/page-used", 204, {}), ("/lock-page", 200, {}),
                                   ("/unlock-page", 200, {"password": self.PW}), ("/login/back", 303, None)):
            with self.subTest(path):
                got = self.get(path, Accept="application/json") if form is None else self.form(path, **form)
                self.assertEqual(got[0], status)

    def test_five_minutes_unused_and_nothing_is_answered(self):
        """No script has to run for it: the login's cookie alone."""
        self.assertEqual(self.get("/controllers")[0], 200)
        self.later(4.9)
        self.assertEqual(self.get("/api/me?auto=1")[0], 200)
        self.later(0.2)
        status, body, headers = self.send("/controllers?tab=x", cookie=self.cookie)
        self.assertEqual((status, headers[pagelock.HEAD]), (423, "1"))
        self.assertIn("Logged in as <b>admin</b>", body)
        self.assertIn('value="/controllers?tab=x"', body)               # (and there it goes on)
        self.assertNotIn("Recovery", body)
        self.assertNotIn('<aside class="side', body)
        for path, more in (("/", {}), ("/api/me", {}), ("/api/v1/status", {}), ("/api/v1/events", {}), ("/hosts/papaya", {}), ("/no-such-page", {}),
                           ("/run", {"form": {"action": "status", "csrf": self.c.csrf(self.token)}}),
                           ("/lock", {"form": {"csrf": self.c.csrf(self.token)}}), ("/api/jobs/x/stop", {"body": {}, "Sec-Fetch-Site": "same-origin"})):
            with self.subTest(path):
                status, got, headers = self.send(path, cookie=self.cookie, **more)
                self.assertEqual(status, 423, got)
                self.assertFalse(self.took(headers))
        self.assertFalse(self.c.locked())                               # (/lock closed no store)
        self.assertEqual(self.send("/controllers", cookie=self.cookie, Accept="application/json")[:2], (423, {"error": "locked"}))
        self.assertIsNone(self.c.session(self.token))
        self.assertIsNone(self.c.refresh(self.token))

    def test_the_pages_own_looks_do_not_count_and_a_click_does(self):
        for _ in range(4):
            self.later(1)
            self.assertEqual(self.get("/controllers?auto=1")[0], 200)
            self.assertEqual(self.get("/page-lock?auto=1")[1]["state"], "open")
        self.assertLess(self.get("/page-lock?auto=1")[1]["left"], 61)
        self.assertEqual(self.form("/page-used")[0], 204)
        self.assertGreater(self.get("/page-lock?auto=1")[1]["left"], 290)
        self.later(4)
        self.assertEqual(self.get("/controllers?auto=1")[0], 200)
        self.later(1.1)
        self.assertEqual(self.get("/controllers?auto=1")[0], 423)
        self.assertEqual(self.send("/page-used", form={"csrf": "x"}, cookie=self.cookie)[0], 401)

    def test_what_is_open_to_everybody_stays_so_and_shows_nothing_of_the_login(self):
        """Compatibility with the public pages while the original login is locked."""
        self.later(6)
        self.assertEqual(self.get("/controllers")[0], 423)
        for path in ("/healthz", "/login", "/status", "/api/ca"):
            with self.subTest(path):
                self.assertEqual(self.get(path)[0], self.send(path)[0])
        self.assertNotIn("Log out", self.get("/status")[1])

    def test_the_network_password_opens_the_same_login(self):
        csrf, old = self.c.csrf(self.token), self.cookie
        self.later(2)
        self.took(self.send("/controllers", cookie=self.cookie, Accept="text/html")[2])  # (a second tab: a newer cookie of the same login)
        self.later(6)
        self.assertEqual(self.form("/unlock-page", password="not the password")[0], 403)
        self.assertEqual(self.get("/")[0], 423)
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 200)
        self.assertEqual(self.c.csrf(self.token), csrf)                 # (a form that was typed into before is still good)
        self.assertEqual((self.get("/controllers")[0], self.send("/controllers", cookie=old)[0]), (200, 303))
        said = [(e["user"], e["what"]) for e in self.c.audit_tail(2)]
        self.assertEqual(sorted(said), [("admin", "login failed"), ("admin", "unlocked the control page")])
        self.later(5.1)
        status, where, headers = self.send("/unlock-page", form={"password": self.PW, "back": "/controllers?tab=x", "csrf": csrf}, cookie=self.cookie)
        self.assertEqual((status, headers["location"]), (303, "/controllers?tab=x"))       # (without a script)
        self.assertTrue(self.took(headers))
        for back in ("//evil.example/", "https://evil.example/", "/\\evil.example", "", "x"):
            headers = self.send("/unlock-page", form={"password": self.PW, "back": back, "csrf": csrf}, cookie=self.cookie)[2]
            self.assertEqual(headers["location"], "/")
            self.took(headers)

    def test_wrong_tries_count_as_wrong_logins(self):
        self.later(6)
        for _ in range(5):
            self.assertIsNone(self.c.unlock_page(self.token, "not the password", "127.0.0.1"))
        self.assertIsNone(self.c.unlock_page(self.token, self.PW, "127.0.0.1"))
        self.assertIsNone(self.c.login(self.PW, "127.0.0.1"))
        self.later(4.5)
        self.assertIsNone(self.c.unlock_page(self.token, self.PW, "127.0.0.1"))
        self.later(6)
        self.assertTrue(self.c.unlock_page(self.token, self.PW, "127.0.0.1"))

    def test_lock_now_locks_every_cookie_of_the_login_and_no_other_login(self):
        old, other = self.cookie, None
        self.later(1)
        self.took(self.send("/controllers", cookie=self.cookie, Accept="text/html")[2])
        mine, self.cookie = self.cookie, ""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        other, self.cookie = self.cookie, mine
        self.assertEqual(self.send("/lock-page", form={"csrf": "x"}, cookie=mine)[0], 303)
        self.assertEqual(self.get("/")[0], 200)
        self.assertEqual(self.form("/lock-page")[0], 200)
        self.assertEqual([self.send("/", cookie=c)[0] for c in (mine, old, other)], [423, 423, 200])
        self.now[0] -= 3600                                             # (a clock that is put back opens nothing)
        self.assertEqual(self.get("/")[0], 423)
        self.now[0] += 3600
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 200)
        self.assertEqual(self.c.session(self.token), "admin")
        self.assertIsNone(self.c.session(mine.partition("=")[2]))  # locked and unlocked in the same second

    def test_a_clock_put_back_does_not_keep_the_page_open(self):
        self.now[0] -= 3600
        self.assertEqual(self.get("/")[0], 423)
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 200)
        self.assertEqual(self.get("/")[0], 200)

    def test_twelve_hours_after_the_login_it_ends_locked_or_not(self):
        self.later(11.9 * 60)
        self.assertEqual(self.get("/")[0], 423)
        self.assertTrue(self.c.unlock_page(self.token, self.PW))
        self.later(0.2 * 60)
        self.assertEqual(self.send("/", cookie=self.cookie)[2]["location"], "/login")
        self.assertIsNone(self.c.unlock_page(self.token, self.PW))
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 401)

    def test_never_leaves_it_as_it_was(self):
        self.c.lock_after = lambda: 0
        self.later(29)
        self.assertEqual(self.get("/controllers?auto=1")[0], 200)
        self.later(1.1)
        self.assertEqual(self.send("/", cookie=self.cookie)[2]["location"], "/login")
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.assertEqual(self.form("/lock-page")[0], 200)               # (Lock now is there all the same)
        self.assertEqual(self.get("/")[0], 423)
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 200)

    def test_the_live_stream_ends_with_the_lock_and_not_before(self):
        """It was opened with the cookie of then: the login's last use counts, not that cookie's."""
        got, mark = [], ["1"]
        self.enterContext(mock.patch.object(self.c, "changes", lambda: mark[0]))

        def listen(cookie):
            req = urllib.request.Request(self.url + "/api/v1/events", headers={"Cookie": cookie})
            with urllib.request.urlopen(req, timeout=20) as r:
                for line in r:
                    got.append(line.decode().strip())
                    if got[-1] == "event: gone":
                        return
        t = threading.Thread(target=listen, args=(self.cookie,), daemon=True)
        t.start()
        self.later(4)
        self.assertEqual(self.get("/controllers", Accept="text/html")[0], 200)
        self.later(4)
        for n in ("2", "3"):                                            # (3: two minutes later, and nobody clicked since)
            mark[0] = n
            until = time.time() + 10
            while time.time() < until and t.is_alive() and 'data: {"mark": "%s"}' % n not in got:
                time.sleep(0.1)
            if n == "2":
                self.assertIn('data: {"mark": "2"}', got)               # (eight minutes after it began, four after the last click)
                self.later(2)
        t.join(10)
        self.assertEqual(got[-1], "event: gone")
        self.assertNotIn('data: {"mark": "3"}', got)

    def test_switch_user_ends_the_locked_login(self):
        self.accounts()
        old = self.cookie
        self.later(6)
        self.assertEqual(self.send("/logout", form={"csrf": "x"}, cookie=old)[2]["location"], "/login")
        self.assertEqual(self.c.page_state(self.token)[0], "locked")
        status, _, headers = self.send("/logout", form={"csrf": self.c.csrf(self.token)}, cookie=old)
        self.assertEqual((status, headers["location"]), (303, "/login?out=1"))
        gone = [v for k, v in headers.items() if k.lower() == "set-cookie"]
        self.assertTrue(any(v.startswith("kiwi_session=") and "Max-Age=0" in v for v in gone))
        self.assertTrue(any(v.startswith(pagelock.MARK + "=") and "Max-Age=0" in v for v in gone))
        self.assertIn("https://id.papaya.example/ui/logout", self.send("/login?out=1")[1])         # (the sign-in at the accounts too)
        self.assertEqual(self.c.page_state(old.partition("=")[2])[0], "")
        self.assertIsNone(self.c.unlock_page(old.partition("=")[2], self.PW))
        self.assertEqual(self.send("/", cookie=old)[2]["location"], "/login")

    def test_a_running_job_goes_on(self):
        self.c.kiwi = [sys.executable, "-c", "import time; print('begun', flush=True); time.sleep(3); print('done')"]
        jid = self.c.start("status", [], user="admin")
        self.assertEqual(self.form("/lock-page")[0], 200)
        self.assertEqual(self.get("/")[0], 423)
        until = time.time() + 30
        while time.time() < until and self.c.job(jid)["state"] in ("waiting", "running"):
            time.sleep(0.2)
        self.assertEqual(self.c.job(jid)["state"], "ok")

    def test_controllers_and_agents_use_tokens_of_their_own(self):
        """Kiwi and Kiwi Server are not locked by it, nor with a locked page's cookie beside their token."""
        with mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None):
            for minutes in (0, 6, 120):
                self.later(minutes)
                self.assertEqual(self.send("/api/me", Authorization="Bearer tok")[0], 200)
                self.assertEqual(self.send("/controllers", Authorization="Bearer tok", Accept="application/json")[0], 200)
            self.assertEqual(self.send("/api/me", cookie=self.cookie, Authorization="Bearer tok")[:2][0], 200)
            self.assertEqual(self.send("/api/me", cookie=self.cookie, Authorization="Bearer other")[0], 423)
        # an agent's report has its signature: judged by it, with such a cookie as without
        name, key = next(iter(self.c._agent_keys().items()))
        with mock.patch.object(self.c, "_back"):
            for cookie in ("", self.cookie):
                self.later(1)
                when = str(int(self.c.clock()))
                body = ("os Fedora\nuptime %s\n" % when).encode()
                headers = {"X-Kiwi-Host": name, "X-Kiwi-Time": when, "X-Kiwi-Boot": "b1", "Content-Type": "text/plain",
                           "X-Kiwi-Sign": machineagent.signature(key, name, when, "b1", body)}
                self.assertEqual(self.send("/api/report", body=body, cookie=cookie, **headers)[:2], (200, {"ok": True}))
                self.assertEqual(util.read_bytes(os.path.join(self.c.reports_dir, name + ".txt")), body)

    def test_a_store_that_closed_meanwhile_opens_with_the_password(self):
        self.later(6)
        self.assertEqual(self.get("/")[0], 423)
        self.c.lock_store("phone")
        self.assertEqual(self.send("/", cookie=self.cookie)[2]["location"], "/login")
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 401)
        self.assertIn("Secret store closed", self.get("/login")[1])
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.assertEqual(self.get("/controllers")[0], 200)

    def test_the_page_carries_the_lock_screen_and_the_script(self):
        body = self.get("/controllers")[1]
        self.assertIn('<template id="kiwi-lock-t">', body)
        self.assertIn('"after": 300', body)
        with mock.patch.dict(os.environ, KIWI_UI="shared"):
            self.assertIn('action="/lock-page"', self.get("/controllers")[1])
        self.assertNotIn("kiwi-lock-t", self.send("/login")[1])
        self.assertIn(self.c.page_mark(self.token), body)
        self.assertNotIn(self.token, body)


class CornerTest(LockBase):
    """Who is logged in, at the foot of the page's sidebar (ui.logged_in, Kiwi Server's too): name, role and menu, under the store's line."""
    def corner(self):
        with mock.patch.dict(os.environ, KIWI_UI="shared"):
            body = self.get("/controllers")[1]
        self.assertLess(body.index('class="adw-store"'), body.index('start adw-me"'))
        self.assertEqual(body.count('action="/lock-page"'), 1)
        part = re.search(r'<details class="pm start adw-me".*?</details>', body, re.S).group()
        return [re.search(r"<%s>([^<]*)</%s>" % (t, t), part).group(1) for t in ("b", "small")], \
            re.findall(r'action="([^"]+)".*?<b>([^<]*)</b>', part, re.S), re.search(r'adw-face"[^>]*>([^<]*)<', part).group(1)

    def test_with_one_password(self):
        self.assertEqual(self.corner(), (["admin", ""], [("/lock-page", "Lock now"), ("/logout", "Log out")], "A"))
        self.accounts()                         # (admins with accounts of their own: somebody else can log in here)
        self.assertEqual([e[1] for e in self.corner()[1]], ["Lock now", "Switch user", "Log out"])

    def test_the_lock_screens_second_button(self):
        """Nobody else can log in with one password: Log out. With accounts there is somebody (backlog 728)."""
        ends = lambda: re.search(r'action="/logout">.*?<button class="link">([^<]*)<', self.get("/controllers")[1], re.S).group(1)       # noqa: E731
        self.later(6)
        self.assertEqual(self.get("/controllers")[0], 423)
        self.assertEqual(ends(), "Log out")
        self.accounts()
        self.assertEqual(ends(), "Switch user")

    def test_an_account_and_its_role(self):
        self.accounts()
        for person, group, role in (("mira", "admins", "Admin"), ("kai", "viewers", "Viewer")):
            self.cookie = "kiwi_session=" + self.c.login_person(person, "?", [group])
            self.assertEqual(self.corner(), ([person, role], [("/lock-page", "Lock now"), ("/logout", "Switch user"), ("/logout", "Log out")],
                                             person[0].upper()))

    def test_an_emergency_login(self):
        with mock.patch.object(self.c, "session", lambda t: "emergency (omar)"):
            self.assertEqual(self.corner()[0], ["omar", "Emergency login"])


class AccountLockTest(LockBase):
    def setUp(self):
        super().setUp()
        self.accounts()
        self.cookie = ""
        self.assertEqual(self.by_account(), (303, "/"))
        self.assertEqual(self.c.session(self.token), "account:mira")

    def test_return_place_of_a_different_or_ended_login(self):
        self.later(6)
        self.at["person"] = "omar"
        path = "/login/account?unlock=1&back=/private"
        self.assertEqual(self.by_account(path), (303, "/"))
        self.later(6)

        def after_logout(*a, **kw):
            self.c.logout(self.token)
            return "omar", ["admins"]
        with mock.patch.object(play, "signed_in", after_logout):
            self.assertEqual(self.by_account(path), (303, "/"))

    def test_return_place_in_bytes(self):
        self.later(6)
        place = "/" + "é" * 500
        status, to = self.by_account("/login/account?unlock=1&back=" + urllib.parse.quote(place))
        self.assertEqual((status, json.loads('"' + to + '"')), (303, place[:-1]))

    def test_the_account_is_asked_every_time(self):
        """The browser may still be signed in at the accounts: without a password given now nobody gets in, whatever became of the address."""
        self.assertEqual(self.asked["prompt"], "login")
        self.at["auth"] = time.time() - 60                              # (prompt=login taken out: Kanidm says when it was asked)
        status, body = self.by_account(cookie="")
        self.assertEqual((status, self.new), (200, False))
        self.assertIn("did not ask for your password", body)
        self.later(6)
        locked = self.cookie
        for path in ("/login/account", "/login/account?unlock=1", "/login/account?unlock=tab"):
            with self.subTest(path):
                self.assertEqual((self.by_account(path)[0], self.new), (200, False))
                self.assertEqual(self.send("/", cookie=locked)[0], 423)

    def test_help_before_and_after_the_page_locks(self):
        self.c._roles_put({"mira": ["admins"], "jonas": ["admins"]})
        self.c.store.add("phone", store.keygen(self.c.store.pq())[1])
        self.c.set_person("phone", "mira")
        for status in (200, 423):
            code, body = self.get("/")
            self.assertEqual(code, status)
            self.assertEqual(body.count('href="/login/help">Can\'t log in?'), 1)
            self.later(6)
        for cookie in ("", self.cookie):
            code, body, headers = self.send("/login/help", cookie=cookie)
            self.assertEqual(code, 200)
            self.assertNotIn("set-cookie", headers)
            self.assertNotIn("mira", body)
            for words in ("Another admin", "Your phone or computer", 'href="/recover">Recovery key', "Sets a new network password", "Kiwi Server", "No recovery key"):
                self.assertIn(words, body)
            self.assertGreaterEqual(body.count('class="pm adw-help"'), 2)
        self.assertEqual(self.c.page_state(self.token)[0], "locked")

    def test_the_same_login_goes_on(self):
        csrf, locked = self.c.csrf(self.token), self.cookie
        self.later(6)
        body = self.get("/controllers")[1]
        for words in ("Logged in as <b>mira</b>", "Unlock with account", "Switch user"):
            self.assertIn(words, body)
        self.assertNotIn("Network password", body)
        way = re.search(r'data-account href="([^"]+)"', body).group(1).replace("&amp;", "&")
        self.assertEqual(self.by_account(way), (303, "/controllers"))
        self.assertEqual((self.c.csrf(self.token), self.send("/controllers", cookie=locked)[0]), (csrf, 303))
        self.assertEqual(self.c.audit_tail(1)[0]["what"], "unlocked the control page")
        self.later(6)
        status, body = self.by_account("/login/account?unlock=tab")     # (in a tab of its own, over what was typed)
        self.assertEqual((status, self.new), (200, True))
        self.assertIn("window.close()", body)
        self.assertEqual(self.get("/controllers")[0], 200)

    def test_another_person_gets_a_login_of_their_own(self):
        locked, mark = self.cookie, self.c.page_mark(self.token)
        self.later(6)
        self.at["person"] = "omar"
        self.assertEqual(self.by_account("/login/account?unlock=tab"), (303, "/"))
        self.assertEqual(self.c.session(self.token), "account:omar")
        self.assertNotEqual(self.c.page_mark(self.token), mark)         # (by it the waiting page knows that it is not its login)
        self.assertEqual(self.c.page_state(locked.partition("=")[2])[0], "")
        self.assertEqual(self.send("/", cookie=locked)[2]["location"], "/login")

    def test_the_network_password_does_not_open_it(self):
        self.later(6)
        self.assertEqual(self.form("/unlock-page", password=self.PW)[0], 403)
        self.assertEqual(self.get("/")[0], 423)
        # accounts that are down shut nobody out: Switch user, then the password
        self.assertEqual(self.form("/logout")[0], 303)
        self.assertIn('name="password"', self.send("/login")[1])

    def test_an_account_that_may_no_longer_log_in_stays_out(self):
        self.later(6)
        self.at["groups"] = ["idm_all_persons@x"]
        self.assertEqual((self.by_account("/login/account?unlock=1")[0], self.new), (200, False))
        self.assertEqual(self.send("/", cookie=self.cookie)[2]["location"], "/login")

    def test_what_the_id_token_says(self):
        now, since = 1000000, 1000000 - 60
        good = {"iss": CLIENT["issuer"], "aud": CLIENT["client"], "iat": now, "exp": now + 900, "auth_time": now - 5}
        ask = lambda **c: play.asked_since(id_token(**{k: v for k, v in dict(good, **c).items() if v is not None}), CLIENT["issuer"],  # noqa: E731
                                           CLIENT["client"], since, now)
        ask()
        ask(aud=["other", CLIENT["client"]])
        for off in (-7200, 7200):                                       # (the accounts' clock is two hours off)
            ask(iat=now + off, exp=now + off + 900, auth_time=now + off - 5)
        for bad in ({"iss": "https://id.other.example"}, {"aud": "other"}, {"aud": None}, {"auth_time": None}, {"auth_time": "x"}, {"iat": None},
                    {"exp": now}, {"exp": None}, {"auth_time": now - 63}, {"auth_time": now + 60}):
            with self.subTest(bad), self.assertRaises(util.KiwiError):
                ask(**bad)
        for token in (None, "", "a", "a.b.c", "a.%s.c" % base64.urlsafe_b64encode(b"[]").decode()):
            with self.subTest(token), self.assertRaises(util.KiwiError):
                play.asked_since(token, CLIENT["issuer"], CLIENT["client"], since, now)

    def test_a_clock_that_differs_locks_nobody_out(self):
        """Compatibility with clocks ahead and behind, both checked by asked_since."""
        mark = self.c.page_mark(self.token)
        self.at["off"] = -3 * 3600
        self.later(6)
        self.assertEqual(self.get("/")[0], 423)
        with mock.patch.object(play, "asked_since", wraps=play.asked_since) as checked:
            self.assertEqual(self.by_account("/login/account?unlock=1"), (303, "/"))
            self.assertEqual((self.c.page_mark(self.token), self.get("/")[0]), (mark, 200))
            checked.assert_called_once()
            self.at["off"] = 3 * 3600
            self.assertEqual(self.by_account("/login/account", cookie=""), (303, "/"))
            self.assertEqual(checked.call_count, 2)


class LoginPageTest(LockBase):
    def shown(self):
        body = self.send("/login")[1]
        account, password = "Log in with account" in body, 'name="password"' in body
        self.assertEqual(body.count('href="/login/help">Can\'t log in?'), 1)            # (one way to help, in every kind of network)
        for words in ('href="/recover"', "Credential reset", "Forgot", "Trouble logging in?"):
            self.assertNotIn(words, body)
        self.assertNotIn("<details", body.split("Can't log in?")[0].replace("<details><summary>Network password</summary>", ""))
        said = self.send("/login/help")[1]
        for words in ('href="/recover">Recovery key', "Sets a new network password", "Controllers, Network password, New…", "Controllers, Credential reset"):
            self.assertEqual(said.count(words), 1, words)
        self.assertEqual("For an emergency only" in said, not password)
        self.assertEqual(('name="password"' in said, "Another admin" in said), (password and (account or self.c.locked()), account))
        return account, password

    def test_a_wrong_password_beside_the_accounts_can_be_typed_again(self):
        self.accounts()
        body = self.send("/login", form={"password": "not this one at all"})[1]         # (from "Can't log in?" too)
        self.assertIn("Wrong password.", body)
        self.assertRegex(body, r'<details open><summary>Network password</summary>\s*<form method="post" action="/login"')
        self.assertIn('name="password"', body)

    def test_a_closed_store_with_accounts_asks_for_the_password_at_once(self):
        """After a restart: nobody can log in with an account, so the form is open and has the focus, as without accounts."""
        self.accounts()
        self.c.lock_store()
        for back in (False, True):              # (True: back from an account's login that was under way when the store closed)
            with self.subTest(back=back), mock.patch.object(self.c, "account_login", lambda back=back: back):
                body = self.send("/login")[1]
                self.assertIn("Secret store closed.", body)
                self.assertIn('autocomplete="current-password" autofocus>', body)
                self.assertIn('<button class="primary">Open and log in</button>', body)
                self.assertNotIn("<summary>Network password</summary>", body)
                self.assertNotIn("Open the store to log in with your account", body)
        self.assertEqual(self.send("/login", form={"password": self.PW})[0], 303)

    def test_the_network_password_is_there_while_it_would_be_taken(self):
        self.assertEqual(self.shown(), (False, True))            # (no accounts)
        self.accounts()
        self.assertEqual(self.shown(), (True, True))
        self.c.set_password_emergency(True)
        self.c.accounts_answer = lambda: self.answers
        self.answers = True
        self.assertEqual(self.shown(), (True, True))             # (no admin logged in with an account yet: the login takes it)
        self.assertTrue(self.c.login(self.PW))
        with mock.patch.object(self.c, "_admin_now", lambda: True), mock.patch.object(self.c, "admin_accounts", lambda: ["mira"]), \
                mock.patch.object(self.c, "accounts_been", lambda: {"mira"}):
            self.later(0.6)                                             # (an answer counts for half a minute)
            self.assertEqual(self.shown(), (True, False))
            self.assertIsNone(self.c.login(self.PW))
            self.answers = False                                        # (they went down: half a minute at most)
            self.later(0.6)
            self.assertEqual(self.shown(), (True, True))
            self.assertTrue(self.c.login(self.PW))
            self.answers = True
            self.c.lock_store()
            self.assertEqual(self.shown(), (False, True))        # (a closed store opens with it only)

    def test_login_caches(self):
        self.c._why_kept = (self.c.clock() + 30, "")
        self.c.set_password_emergency(True)
        with self.subTest("mode"):
            self.assertTrue(self.c.password_shown())
        self.c._back_heard = (self.c.clock(), True)
        self.later(-1)
        self.c.charge.now = lambda: {"before": "old"}
        self.c.admin_back = lambda: ""
        self.assertFalse(control.Control.back_here(self.c))

    def test_a_no_is_not_asked_of_the_accounts_at_every_look(self):
        self.c.set_password_emergency(True)
        asked = mock.Mock(return_value="")
        with mock.patch.object(self.c, "password_why", asked):
            for _ in range(5):
                self.assertFalse(self.c.password_shown())
            self.assertEqual(asked.call_count, 1)
            self.later(1)
            self.c.password_shown()
            self.assertEqual(asked.call_count, 2)
            now = self.c.clock()
            with mock.patch.object(self.c, "clock", lambda: now - 86400):       # (the clock was a day ahead and is set right)
                self.c.password_shown()
                self.assertEqual(asked.call_count, 3)

    def test_accounts_that_hang_hold_one_visitor_and_hide_nothing(self):
        self.c.set_password_emergency(True)
        go = threading.Event()
        self.addCleanup(go.set)
        with mock.patch.object(self.c, "password_why", lambda: go.wait(20) and ""):
            first = threading.Thread(target=self.c.password_shown)
            first.start()
            while not self.c._why_lock.locked():
                pass
            before = time.monotonic()
            self.assertTrue(self.c.password_shown())
            self.assertLess(time.monotonic() - before, 2)
            go.set()
            first.join(10)


class SettingTest(LockBase):
    def test_the_networks_setting_counts_at_once(self):
        self.assertEqual(self.c.lock_after(), 5)
        with open(self.c.fleet_path) as fh:
            text = fh.read()
        for value, minutes in (("15", 15), ("'30'", 30), ("60", 60), ("never", 0), ("7", 5), ("[1]", 5)):
            with self.subTest(value):
                util.write_text(self.c.fleet_path, text.replace("defaults:\n", "defaults:\n  security: {lock_after: %s}\n" % value, 1))
                self.assertEqual(self.c.lock_after(), minutes)
        util.write_text(self.c.fleet_path, "defaults: {security: {lock_after: 30}}")
        self.assertEqual(self.c.lock_after(), 30)
        for damaged in ("defaults: [", "defaults: [oops]", "defaults: []", "defaults: {security: oops}", "[]", ""):
            util.write_text(self.c.fleet_path, damaged)
            self.assertEqual(self.c.lock_after(), 30, damaged)
        util.write_text(self.c.fleet_path, "defaults:\n  security:\n")
        self.assertEqual(self.c.lock_after(), 5)
        util.write_text(self.c.fleet_path, "defaults: {}")
        self.assertEqual(self.c.lock_after(), 5)

    def test_numeric_minutes_survive_both_pages_and_the_app(self):
        path = self.c.fleet_path
        text = util.read_text(path).replace("defaults:\n", "defaults:\n  security: {lock_after: 30}\n", 1)
        util.write_text(path, text)
        self.c.schema = lambda: {}
        self.c.fleet_info = lambda **kw: {}
        for look in ("classic", "shared"):
            with self.subTest(look), mock.patch.dict(os.environ, KIWI_UI=look):
                html = self.get("/settings")[1]
                options = re.search(r'<select[^>]*name="f:security.lock_after"[^>]*>(.*?)</select>', html, re.S).group(1)
                self.assertIn('value="30" selected>30 minutes', options)
                self.assertEqual(self.ask("/settings", {"csrf": self.c.csrf(self.token), "f:security.lock_after": "30"})[0], 303)
                self.assertEqual(util.read_text(path), text)
        field = dict(form.BASE_GROUPS)["Security"][0]
        widget, app = mock.Mock(), mock.Mock(scope="defaults")
        app.current.return_value = form.Doc.parse(text).get(None, field["path"])
        app.inherited.return_value = field["default"]
        enum_row = gui_method("enum_row", Adw=mock.Mock(), Gtk=mock.Mock(), whole_choice=lambda _: widget)
        enum_row(app, field)
        widget.set_selected.assert_called_once_with(field["options"].index("30"))
        app.write.assert_not_called()

    def test_what_may_be_written(self):
        for good in (None, 5, "15", 30, "60", "never"):
            self.assertEqual(pagelock.problems({"security": {"lock_after": good}}), [], good)
        for bad in (0, 7, True, "", "often", [5]):
            self.assertEqual(len(pagelock.problems({"security": {"lock_after": bad}})), 1, bad)
        self.assertIn("for the whole network", pagelock.problems({"security": {"lock_after": 5}}, machine=True)[0])
        self.assertIn("security", config.DEFAULTS)
        self.assertEqual(control.SESSION_IDLE_MINUTES, 30)


if __name__ == "__main__":
    unittest.main()
