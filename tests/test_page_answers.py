"""After every action of the control page: one short word, never nothing (the owner, 19 Dec 2026: "we need feedback when we
did something"). The forms' handlers are read out of web.py, each way they can end; then some are pressed for real."""
import ast
import json
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from kiwiserver import ui                                                                                   # noqa: E402
from kiwiserver.util import KiwiError                                                                       # noqa: E402

from test_kiwiserver import _have_web, have  # noqa: E402

# the forms whose way on is their answer: a login (also with the recovery key: its page says a wrong one, the login page what is missing), the page's lock (its script reads the status), a first run's next page, the game page (its own log and its own words)
OWN = {"/login", "/login/who", "/login/recovery", "/logout", "/page-used", "/lock-page", "/unlock-page", "/lock", "/setup", "/setup/fetch", "/setup/offsite", "/setup/restore", "/setup/hoster", "/recover", "/recovery/try", "/machines/hoster", "/play/do", "/play/out",
       "/join/{ident}/add", "/join/{ident}/password"}
# what a page is given that it shows as the answer: words, or something shown once
SHOWN = {"say", "said", "error", "card_error", "join", "own", "config", "key", "made", "shown", "ca_made", "cert", "changed", "done", "invite", "rows", "ended"}
# pages that are an answer themselves (change_key: test_change_key_answers reads its ends)
PAGES = {"login_page", "login_view", "went", "added", "back_to_add", "order_and_back", "settings_post", "account_imported_place", "change_key"}


def posts():
    """[(route, its function)] of the page's forms in web.py."""
    with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py"), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for f in ast.walk(tree):
        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in f.decorator_list:
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr == "post" and d.args \
                        and isinstance(d.args[0], ast.Constant) and not d.args[0].value.startswith(("/api", "/scim")):
                    yield d.args[0].value, f


def helper(name):
    with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py"), encoding="utf-8") as fh:
        return next(f for f in ast.walk(ast.parse(fh.read())) if isinstance(f, ast.FunctionDef) and f.name == name)


def names_of(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def mute(f):
    """The ways this handler ends without a word: [(line, what)]."""
    out = []
    for n in ast.walk(f):
        if isinstance(n, ast.ExceptHandler) and len(n.body) == 1 and isinstance(n.body[0], ast.Pass) and "KiwiError" in ast.unparse(n.type or n):
            out.append((n.lineno, "a refusal is dropped"))
        if not isinstance(n, ast.Return) or n.value is None:
            continue
        said = ast.unparse(n.value)
        if names_of(n.value) & PAGES or re.search(r"RedirectResponse\(f?['\"]/jobs/(?!.* else )", said):
            continue
        if isinstance(n.value, ast.Call) and {k.arg for k in n.value.keywords} & SHOWN:
            continue
        if re.search(r"scim_page\(request, \{", said) or said == "r":       # (a token shown once; its headers set after)
            continue
        if said.startswith(("Response(", "page('erase.html'", "RedirectResponse('/accounts/sign-on/")):     # (a file; where a person has data; whose an app's users are)
            continue
        out.append((n.lineno, said[:110]))
    return out


class TestKiwiServerAnswers(unittest.TestCase):
    """Kiwi Server: a job says at its end what it was, and why it failed (it said "Done", or "see the output")."""

    def test_a_jobs_end(self):
        self.assertEqual(ui.job_ended("Backing up papaya…", True, "x"), "Backing up papaya: done")
        self.assertEqual(ui.job_ended("Backing up papaya…", False, ":: papaya\nerror: papaya does not answer\n(see its log)"),
                         "Backing up papaya: failed: papaya does not answer")
        self.assertEqual(ui.job_ended("", False), "The job: failed")
        self.assertEqual(ui.job_ended("Rebooting papaya…", False, "error: core@papaya.home: ssh: connect to host papaya.home port 22: No route to host"),
                         "Rebooting papaya: failed: papaya is unreachable")

    def test_a_failed_jobs_page_says_why(self):
        steps = lambda *errors: {"summary": {"steps": [{"name": "m", "state": "failed", "error": e} for e in errors]}}       # noqa: E731
        for job, said in ((dict(error="its LUKS password is not on record"), "Failed: its LUKS password is not on record."),
                          (dict(steps("no space left"), error="no space left"), "Failed: no space left."),
                          (dict(steps("no space left", "not enrolled yet"), error="not enrolled yet"), "Failed. Each machine below says why."),
                          (dict(error=""), "Failed. Its log says why."), ({}, "Failed. Its log says why.")):
            self.assertEqual(ui.job_failed(job), said)
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui"), encoding="utf-8") as fh:
            self.assertNotRegex(fh.read(), r'toast\("(?:Done|Failed)')


class TestEveryFormAnswers(unittest.TestCase):
    def test_each_handler(self):
        found = list(posts())
        self.assertGreater(len(found), 45)          # (the walk finds them)
        mutes = {"%s, line %d" % (route, line): what for route, f in found if route not in OWN for line, what in mute(f)}
        self.assertEqual(mutes, {})

    def test_change_key_answers(self):
        """A new recovery key and the move to combined keys, by the password or by a fresh login: done, why not, or the accounts' login."""
        self.assertEqual([what for _line, what in mute(helper("change_key"))], ["fresh_login(request, what, typed)"])

    def test_the_walk_sees_a_mute_one(self):
        f = ast.parse("def x():\n    try:\n        a()\n    except KiwiError:\n        pass\n    return RedirectResponse('/', status_code=303)\n").body[0]
        self.assertEqual([w for _n, w in mute(f)][0][:20], "RedirectResponse('/'")
        self.assertIn("a refusal is dropped", [w for _n, w in mute(f)])
        f = ast.parse("def x():\n    return RedirectResponse('/jobs/' + j if j else '/', status_code=303)\n").body[0]
        self.assertEqual(len(mute(f)), 1)           # (nothing to do: said too)

    def test_one_sentence(self):
        """What a form says is one sentence, as a controller shows it (test_place_words.answer_faults)."""
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        texts = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "went" or isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in (
                    "saved", "MEDIA_GONE", "ORDERED_MANY"):
                texts += [c.value for c in ast.walk(n) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
            elif isinstance(n, ast.FunctionDef) and n.name in ("in_group", "ordered_words"):
                texts += [c.value for r in ast.walk(n) if isinstance(r, ast.Return) for c in ast.walk(r) if isinstance(c, ast.Constant)]
        self.assertGreater(len(texts), 60)
        self.assertEqual([t for t in texts if re.search(r"[.!?] [A-Z%]", str(t))], [])

    def test_no_words_travel_in_a_link(self):
        """Anyone can send a link: what a page says comes from the control node, never from its address."""
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(re.findall(r"[?&](?:error|ordered|added|removed|moved|tor|refused|said)=", text), [])


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestAnswersForReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import networks
        made = networks.full()
        cls.net = made.__enter__()
        cls.addClassCleanup(made.__exit__, None, None, None)

    def after(self, path, **fields):
        """The page a form leads to, as a browser shows it: (its address, the banner's words, whether they are bad)."""
        status, body, where = self.net.form(path, **fields)
        self.assertEqual(status, 303, body[:300])
        body = self.net.html(where)
        m = re.search(r'<p class="banner (ok|bad)" role="(?:status|alert)">([^<]*)</p>', body)
        self.assertTrue(m, where)
        return where, m.group(2), m.group(1) == "bad"

    def test_said_at_the_top_of_the_page_it_leads_to(self):
        where, words, bad = self.after("/refresh", back="/machines")
        self.assertTrue(where.startswith("/machines?answer="))
        self.assertEqual((words, bad), ("Every machine is being checked.", False))
        self.assertIn("Every machine is being checked.", self.net.html(where + "&auto=1"))     # (the page's own reload keeps it)
        self.assertNotIn("Every machine is being checked.", self.net.html(where))              # (said once)
        self.assertNotIn("answer=", self.net.html(where).split('name="back" value="', 1)[1].split('"', 1)[0])

    def test_on_a_machines_page_too(self):
        where, words, bad = self.after("/hosts/papaya/quiet", key="clock")
        self.assertEqual((where.split("?")[0], words, bad), ("/hosts/papaya", "No such machine: papaya", True))    # (it is in no fleet file here)

    def test_why_not(self):
        for path, fields in (("/hosts/papaya/quiet", {"key": "no-such"}), ("/run", {"action": "no-such", "host": "papaya"}),
                             ("/run-many", {"action": "apply"}), ("/controllers/withdraw", {"name": "gone"}),
                             ("/desktops/nobody/update", {}), ("/accounts/delete", {"name": "nobody"}), ("/modules/add", {"url": "x"}), ("/machines/bare", {"name": "-"}),
                             ("/ack", {"key": "?"})):
            _status, body, where = self.net.form(path, **fields)
            for _hop in range(3):                       # (no such machine: its page leads on)
                if "answer=" in where:
                    _status, body, _kind, where = self.net._ask(where.split("#")[0], "text/html")
            with self.subTest(path):
                self.assertRegex(body, r'class="banner bad"', where)

    def test_why_not_where_a_place_stays(self):
        """Saved nothing: the words at the top, and for Kiwi no answer that looks like done."""
        no = KiwiError("The secret store is closed: log in.")
        for path, does in (("/access", "save_access"), ("/onion", "save_onion"), ("/federation", "save_federation"), ("/federation/card", "take_card"),
                           ("/accounts/accept", "accounts"), ("/hosts/papaya/settings", "settings")):
            with self.subTest(path), mock.patch.object(self.net.control, does, side_effect=no):
                _status, body, _where = self.net.form(path)
                self.assertRegex(body, r'class="banner bad" role="alert">The secret store is closed: log in\.<')
                status, body, _kind, _where = self.net._ask(path, "application/json", {"csrf": self.net.csrf})
                self.assertEqual((status, json.loads(body).get("error")), (400, str(no)))

    def test_a_link_says_nothing_of_its_own(self):
        for path in ("/", "/machines", "/hosts/papaya", "/access", "/machines/add?kind=home", "/controllers", "/desktops/nobody"):
            for k in ("answer", "error", "ordered", "tor", "removed", "added", "moved", "said"):
                self.assertNotIn("Call+this", self.net.html(path + ("&" if "?" in path else "?") + k + "=Call%2Bthis"), (path, k))

    def test_a_controller_gets_the_words_at_once(self):
        """Kiwi posts the page's forms with its token: why not is an error (it said "Done"), what was done stands beside the address."""
        status, body, _kind, where = self.net._ask("/hosts/papaya/quiet", "application/json", {"key": "no-such", "csrf": self.net.csrf})
        self.assertEqual((status, where), (400, ""))
        self.assertIn("not a warning that can be left out", json.loads(body)["error"])
        status, body, _kind, where = self.net._ask("/refresh", "application/json", {"back": "/machines", "csrf": self.net.csrf})
        self.assertEqual(status, 303, body)
        self.assertRegex(where, r"^/machines\?answer=[A-Za-z0-9_-]{12}$")

    def sent(self, path, **fields):
        """A form as Kiwi sends it: the address it leads to."""
        status, body, _kind, where = self.net._ask(path, "application/json", dict(fields, csrf=self.net.csrf))
        self.assertEqual(status, 303, body[:300])
        return where.partition("#")[0]

    def test_a_controller_finds_the_words_in_the_place_it_is_led_to(self):
        """One hop, once: the place at Location has them as `said`, asked again it has none, and its `here` has no token."""
        c = self.net.control
        rules = c.access()
        with mock.patch.object(c, "save_access", return_value=["kids"]), mock.patch.object(c, "save_federation"), \
                mock.patch.object(c, "access", return_value=rules), mock.patch.object(c, "order"):
            for path, fields, says in (("/refresh", {"back": "/machines"}, "Every machine is being checked."),    # a word of its own
                                       ("/access", {}, "Saved."), ("/federation", {}, "Saved."),                  # a page with its own row for it
                                       ("/settings", {}, "Nothing was changed."),                                 # nothing to do
                                       ("/hosts/papaya/now", {}, "papaya restarts what waits, within a minute.")):    # an order to a machine
                with self.subTest(path):
                    where = self.sent(path, **fields)
                    first, again = self.net.json(where), self.net.json(where)
                    self.assertEqual((first["said"], again["said"]), (says, ""))
                    self.assertNotIn("answer=", first["here"])

    def test_some_desktops_took_the_order(self):
        """An order some took is no failure (the person would order it again): one sentence says for whom, and for whom not.
        One nobody took is."""
        def order(name, what, user="admin", **_kw):
            if name != "anna-pc":
                raise KiwiError("%s is no managed desktop: its person restarts it" % name if name == "bens-pc" else "no such machine: %s. Look again." % name)
        fields = {"action": "desk-restart", "csrf": self.net.csrf}
        with mock.patch.object(self.net.control, "order", side_effect=order):
            status, body, _kind, where = self.net._ask("/run-many", "application/json", dict(fields, desk=["anna-pc", "bens-pc", "lime"]))
            self.assertEqual(status, 303, body)
            got = self.net.json(where)
            self.assertEqual(got["said"], "Restart ordered for anna-pc; bens-pc is no managed desktop: its person restarts it; "
                                          "not for lime: no such machine: lime; Look again.")
            self.assertNotIn("error", got)
            where, words, bad = self.after("/run-many", action="desk-restart", desk=["anna-pc", "lime"])
            self.assertEqual((words.startswith("Restart ordered for anna-pc; not for lime: "), bad), (True, False))
            status, body, _kind, _where = self.net._ask("/run-many", "application/json", dict(fields, desk=["lime"]))
            self.assertEqual((status, json.loads(body)["error"]), (400, "Nothing was ordered: not for lime: no such machine: lime; Look again."))

    def test_a_machines_disks_have_the_words_and_apply(self):
        """Add data disk as Kiwi sends it: the Disks place it is led to says it, with Apply (it was no place until backlog
        527, a 406 with the words)."""
        with mock.patch.object(self.net.control, "add_data_disk"):
            where = self.sent("/hosts/papaya/disks", line="/dev/sdb1 /var/mnt/data")
        with mock.patch.object(self.net.control, "disks", create=True, return_value={}):
            status, body, _kind, _where = self.net._ask(where, "application/json")
        got = json.loads(body)
        self.assertEqual((status, got["said"], got["place"]["key"]), (200, "/dev/sdb1 is a data disk now: Apply mounts it.", "disks"))
        self.assertEqual(got["acts"]["run:apply:papaya"]["fields"], {"action": "apply", "host": "papaya"})

    def test_the_page_draws_its_own_row_once(self):
        """Saved: the page's row with its Apply, and no banner above it with the same words."""
        with mock.patch.object(self.net.control, "save_federation"):
            _status, _body, where = self.net.form("/federation")
        body = self.net.html(where)
        self.assertNotIn('class="banner ok" role="status">Saved', body)
        self.assertIn("Saved", body)

    def test_nobody_else_gets_them(self):
        where = self.sent("/refresh", back="/machines")
        mine = self.net.control.session
        with mock.patch.object(self.net.control, "session", side_effect=lambda c: "somebody" if mine(c) else None), \
                mock.patch.object(self.net.control, "role_of", return_value="admin"):       # (another admin's login)
            self.assertEqual(self.net.json(where)["said"], "")
        self.assertEqual(self.net.json(where)["said"], "Every machine is being checked.")


if __name__ == "__main__":
    unittest.main()
