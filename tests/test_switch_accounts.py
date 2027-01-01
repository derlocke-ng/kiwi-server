"""Use accounts for admins, on the control node."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import jinja2

import test_kiwiserver as tk
from kiwiserver import adminlogin, control, controlsync, notify, store, ui, util


class AdminRow(unittest.TestCase):
    def test_password(self):
        for state in ("none", "locked", "on", "off", "down"):
            rows = ui.admins_group(dict(state=state, mode="password"))["rows"]
            password = next(r for r in rows if r["title"] == "Network password")
            self.assertEqual(password["buttons"], [] if state in ("none", "locked") else
                             [ui.button("Use accounts…", "/controllers/accounts")])

    def test_accounts(self):
        a = dict(state="on", mode="accounts", people=[dict(name="mira")], roles=True)
        place = ui.controllers(dict(side="page", admins=a, session="account:mira"))
        self.assertNotIn("network password", str(place).lower())
        rows = place["parts"][0]["rows"]
        self.assertIn(ui.row("Admins log in with accounts", go="/controllers/accounts", stays=True), rows)
        self.assertFalse(rows[-1]["switch"])
        self.assertNotIn("Network password", str(ui.rotate_keys(dict(side="page", mode="accounts"), {})))


URL = "/controllers/accounts"


class Factors(unittest.TestCase):
    def test_accounts_script(self):
        source = Path(__file__).resolve().parents[1] / "modules/accounts/accounts.sh.j2"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            rt = path / "rt"
            rt.write_text(r"""#!/bin/sh
case "$*" in
    *recover-account*) echo "new_password: test," ;;
    *"kanidm login") ;;
    *"group get admins")
        printf 'name: admins\nmember: mira@id\nmember: jonas@id\nmember: kim@id\nmember: off@id\n'
        echo "credential_type_minimum: $ADMINS" ;;
    *"group get idm_all_persons") echo "name: idm_all_persons"; echo "credential_type_minimum: $ALL" ;;
    *"group get operators") printf 'name: operators\nmember: op@id\n' ;;
    *"group get viewers") printf 'name: viewers\nmember: reader@id\n' ;;
    *"person list -o json") echo "$PEOPLE" ;;
    *"person get jonas") printf 'name: jonas\npasskeys: laptop\n' ;;
    *"person get reader") printf 'name: reader\npasskeys: phone\n' ;;
    *"credential status op") printf 'uuid: abcd\npassword: set\n' ;;
    *"credential status reader") [ -z "$READER_DOWN" ] || exit 1; printf 'uuid: abce\ntotp:\n' ;;
    *"credential status mira") printf 'totp:\n    phone\n' ;;
    *"credential status jonas") echo "Error getting credential status -> EmptyResponse" >&2 ;;     # only a passkey (Kanidm 1.12.4)
    *"credential status off") echo "security keys:" ;;
    *"credential status kim") printf 'totp: disabled\npasskeys: none registered\n' ;;
    *) exit 1 ;;
esac
""")
            rt.chmod(0o700)
            script = jinja2.Template(source.read_text()).render(internal=True, runtime=rt, docker_dir=tmp,
                                                               container_prefix="kn", part="accounts")
            mark = path / "kn-accounts/data/.kiwi-policy"
            mark.parent.mkdir(parents=True)
            mark.write_text(re.search('^policy="(.*)"', script, re.M)[1])
            people = [dict(name=[n], memberof=["admins@id"]) for n in ("mira", "jonas", "kim", "off")]
            people[-1]["account_expire"] = ["1970-01-01T00:00:00Z"]
            people[0]["primary_credential"] = ["primary"]
            people[1]["passkeys"] = ["laptop"]
            people.append(dict(name=["reader"], memberof=["viewers@id"], passkeys=["phone"]))
            people.append(dict(name=["op"], memberof=["operators@id"]))
            for admins, all_people in (("mfa", "any"), ("any", "mfa"), ("any", "any"), ("passkey", "mfa"), ("mfa", "attested_passkey")):
                env = dict(os.environ, KIWI_ACCOUNTS_LOCK="1", ADMINS=admins, ALL=all_people, PEOPLE=json.dumps(people))
                answer = subprocess.check_output(["sh", "-s", "factors"], text=True, input=script, env=env)
                self.assertNotIn("reader", json.loads(answer)["enrolled"])     # unchanged: admins under the admin rule
                self.assertEqual(json.loads(answer)["password_factors"], {"op": False, "reader": True, "mira": True, "off": True})
                enrolled = set() if "attested" in all_people else {"jonas"} if admins == "passkey" else {"mira", "jonas"}
                self.assertEqual(adminlogin.factors(json.loads(answer)),
                                 (admins != "any" or all_people != "any", {"mira", "jonas", "kim"}, enrolled))

            self.assertNotIn("sums", json.loads(answer))          # (asks once more a person: only where it is wanted)
            answer = subprocess.check_output(["sh", "-s", "factors", "sums"], text=True, input=script, env=env)
            sums = json.loads(answer)["sums"]
            self.assertEqual(set(sums), {"jonas", "reader"})      # (the others' entries did not come: they are not guessed)
            for name in ("jonas", "reader"):
                single = subprocess.check_output(["sh", "-s", "login", name], text=True, input=script, env=env)
                self.assertRegex(sums[name], r"^[0-9a-f]{64}$")
                self.assertEqual(json.loads(single)["factors"], sums[name])

            # A failed viewer check cannot prevent an admin check or claim that the viewer has no factor.
            answer = subprocess.check_output(["sh", "-s", "factors"], text=True, input=script, env=dict(env, READER_DOWN="yes"))
            self.assertNotIn("password_factors", json.loads(answer))
            self.assertNotIn("sums", json.loads(answer))
            self.assertEqual(adminlogin.factors(json.loads(answer))[1], {"mira", "jonas", "kim"})

    def test_what_a_login_proves(self):
        """accounts.sh login: a second factor only where the rule asks for one and the account has one. As Kanidm 1.12.4 answered on
        29 Dec 2026: it goes on letting in an account with a password alone after the rule was switched on."""
        source = Path(__file__).resolve().parents[1] / "modules/accounts/accounts.sh.j2"
        password = "---\nuuid: 9cd012d8-6118-4a97-b2da-681b51a39137\npassword: set\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            rt = path / "rt"
            rt.write_text(r"""#!/bin/sh
case "$*" in
    *recover-account*) echo "new_password: test," ;;
    *"kanidm login") ;;
    *"group get idm_all_persons") [ "$ALL" != down ] || exit 1; printf 'name: idm_all_persons\ncredential_type_minimum: %s\n' "$ALL" ;;
    *"group get admins") printf 'name: admins\ncredential_type_minimum: %s\n' "$ADMINS" ;;
    *"group get operators") printf 'name: operators\n' ;;
    *"person get mira") printf '%s\n' "$WHO" ;;
    *"credential status mira") [ "$STATUS" != down ] || exit 1; printf '%s' "$STATUS" ;;
    *"create-reset-token mira --ttl 86400") echo "https://id/ui/reset?token=abc" ;;
    *) exit 1 ;;
esac
""")
            rt.chmod(0o700)
            script = jinja2.Template(source.read_text()).render(internal=True, runtime=rt, docker_dir=tmp, container_prefix="kn", part="accounts")
            mark = path / "kn-accounts/data/.kiwi-policy"
            mark.parent.mkdir(parents=True)
            mark.write_text(re.search('^policy="(.*)"', script, re.M)[1])
            admin, operator = "name: mira\nmemberof: admins@id", "name: mira\nmemberof: operators@id"
            totp = password + "totp:\n    phone\n"
            for who, everyone, admins, status, second in (
                    (admin, "mfa", "any", totp, True), (admin, "any", "mfa", totp, True), (operator, "any", "mfa", totp, False),
                    (admin, "any", "any", totp, False), (admin, "mfa", "any", password, False), (admin, "mfa", "any", password + "totp: disabled\n", False),
                    (admin, "passkey", "any", password + "security keys:\n", True), (admin + "\npasskeys: laptop", "mfa", "any", "", True),
                    (admin + "\npasskeys: laptop", "mfa", "any", password, False), (admin, "mfa", "any", "", False),
                    (admin, "down", "mfa", totp, None), (admin, "mfa", "mfa", "down", None), ("name: miranda", "mfa", "mfa", totp, None)):
                env = dict(os.environ, KIWI_ACCOUNTS_LOCK="1", WHO=who, ALL=everyone, ADMINS=admins, STATUS=status)
                r = subprocess.run(["sh", "-s", "login", "mira"], text=True, input=script, env=env, capture_output=True)
                with self.subTest(who=who, everyone=everyone, admins=admins, status=status):
                    if second is None:
                        self.assertNotEqual(r.returncode, 0)
                        self.assertEqual(r.stdout, "")
                    else:
                        answer = json.loads(r.stdout)
                        self.assertIs(answer.pop("strong"), second or status == totp)
                        self.assertRegex(answer.pop("factors"), r"^[0-9a-f]{64}$" if status or "passkeys:" in who else "^$")
                        self.assertEqual(answer, {"name": "mira", "account_id": "", "second_factor": second,
                                                  "required": everyone != "any" or who == admin and admins == "mfa",
                                                  "credential": "9cd012d8-6118-4a97-b2da-681b51a39137" if status else ""})

            def login(status, *extra):
                env = dict(os.environ, KIWI_ACCOUNTS_LOCK="1", WHO="\n".join((admin, *extra)), ALL="any", ADMINS="any", STATUS=status)
                return json.loads(subprocess.check_output(["sh", "-s", "login", "mira"], text=True, input=script, env=env))

            keys = ("passkeys: laptop", "attested_passkeys: phone", "passkeys: tablet")
            both = login(totp, *keys)
            self.assertTrue(both["strong"])
            self.assertFalse(both["second_factor"])
            self.assertEqual(both, login(totp, *reversed(keys)))
            self.assertTrue(login("", *keys)["strong"])
            self.assertFalse(login(password, *keys)["strong"])
            sums = [login(status, *extra)["factors"] for status, extra in (
                (totp, keys), (password, keys), ("", keys), (totp.replace("9cd0", "7cd0"), keys),
                (totp.replace("totp:", "security keys:"), keys), (totp, keys[:2]), (totp, ("passkeys: desk", *keys[1:])),
                (totp, (*keys, "uuid: 11111111-2222-3333-4444-555555555555")))]        # (another account of the name)
            self.assertEqual(len(set(sums)), len(sums))
            self.assertNotIn("", sums)
            for status, extra in (("totp:\n", keys), (password + password, keys), ("", ("primary_credential: primary", *keys)), ("", ())):
                self.assertEqual(login(status, *extra)["factors"], "")
            # a reset link: nothing is known while it is open, and what stands there afterwards is new, whatever its labels are
            links, before = path / "kn-accounts/names/links", login(totp, *keys)
            links.parent.mkdir(parents=True)
            links.write_text("miranda 99999999999\nmira %d\n" % (time.time() + 600))
            self.assertEqual((login(totp, *keys)["factors"], login(totp, *keys)["strong"]), ("", False))
            links.write_text("mira %d\n" % (time.time() - 600))
            after = login(totp, *keys)
            self.assertTrue(after["strong"])
            self.assertNotEqual(after["factors"], before["factors"])
            ident = "11111111-2222-3333-4444-555555555555"
            made = subprocess.check_output(["sh", "-s", "reset", "mira"], text=True, input=script,
                                           env=dict(os.environ, KIWI_ACCOUNTS_LOCK="1", WHO=admin + "\nuuid: " + ident))
            self.assertIn("token=abc", json.loads(made)["link"])
            self.assertEqual(json.loads(made)["account_id"], ident)
            self.assertEqual(login(totp, "uuid: " + ident)["account_id"], ident)
            self.assertRegex(links.read_text(), r"^mira \d+\n$")
            self.assertAlmostEqual(int(links.read_text().split()[1]), time.time() + 86400, delta=60)
            self.assertEqual(login(totp, *keys)["factors"], "")
            # the links cannot be read or written: nothing is known, and no link is made that nobody could tell of later
            links.unlink()
            links.mkdir()
            self.assertEqual((login(totp, *keys)["factors"], login(totp, *keys)["strong"]), ("", False))
            none = subprocess.run(["sh", "-s", "reset", "mira"], text=True, input=script, env=dict(os.environ, KIWI_ACCOUNTS_LOCK="1", WHO=admin), capture_output=True)
            self.assertEqual((none.returncode, none.stdout), (4, ""), none.stderr)
            self.assertIn("the link of mira could not be written down, so none was made", none.stderr)
            self.assertNotIn("no account", none.stderr)


class SwitchBase(tk.WebBase):
    def init(self):
        self.recovery = super().init()

    def setUp(self):
        self.enterContext(mock.patch.dict(store.SCRYPT, n=1024))
        self.enterContext(mock.patch.object(control.Control, "arm_auto", return_value=None))
        self.enterContext(mock.patch.object(control.Control, "_disk_encrypted", return_value=False))
        self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False))
        super().setUp()
        c = self.c
        self.password = c.login(self.PW)
        self.people = [dict(name=[n], memberof=["admins@id.example"]) for n in ("mira", "jonas")]
        self.factors = dict(required=True, enrolled=["mira", "jonas"], people=self.people)
        c.has_accounts = c.accounts_answer = lambda: True
        c.accounts = lambda cmd: self.factors if cmd == "factors" else self.people
        c._roles_put(dict(mira=["admins"], jonas=["admins"], kim=["operators"]))
        self.secret, public = store.keygen(c.store.pq())
        c.store.add("pixel", public)
        c.set_person("pixel", "mira")
        self.token = c.login_person("mira", groups=["admins"])
        self.cookie = "kiwi_session=" + self.token
        self.form = dict(csrf=c.csrf(self.token), recovery=self.recovery, mode="accounts")

    def ready(self):
        self.c._note_controller_login("pixel", dict(self.c.controllers())["pixel"], self.c.clock(), ["store-open"])
        self.c.tell_all = mock.Mock(return_value=[])

    def send(self, **kw):
        status, where = self.ask(URL, dict(self.form, **kw))
        self.assertEqual(status, 303)
        self.assertTrue(where.startswith(URL + "?job="), where)
        return where.split("=", 1)[1].split("&", 1)[0]

    def ended(self, jid):
        return tk.eventually(lambda: self.c.job(jid), lambda j: j.get("ended") and j["stage"] != "tell", seconds=8)

    def shown(self):
        status, data = self.ask(URL + "?auto=1&poll=1")
        self.assertEqual(status, 200, data)
        return json.loads(data)


class Checklist(SwitchBase):
    def test_slow_accounts(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        self.c.accounts_answer = lambda: gate.wait(8)
        self.factors["enrolled"] = []
        status, page = self.ask(URL)
        self.assertEqual(status, 200)
        for word in ("Accounts app", "Checking…", "Logged in as mira", "Open Kiwi on your phone", "Check key",
                     "Network backup", "Set person…", "disabled>Use accounts", "Missing:"):
            self.assertIn(word, page)
        data = self.shown()
        self.assertIn("accounts app", data["missing"])
        self.assertEqual(data["html"].count("Reset link"), 2)
        for name in ("jonas", "mira"):
            self.assertIn('href="/accounts/link/%s"' % name, data["html"])
            form = self.ask("/accounts/link/" + name)[1]
            self.assertIn('name="name" value="%s"' % name, form)
            self.assertIn("Tell the person", form)
        gate.set()
        data = tk.eventually(self.shown, lambda d: "accounts app" not in d["missing"])
        self.assertEqual(data["missing"], ["second factor", "secret store", "recovery key"])

    def test_an_admin_made_at_the_accounts_counts_at_once(self):
        """Made by the command line since the roles were read here: they are read anew before this refuses (backlog 816)."""
        c, asked = self.c, []
        c.roles_tick(now=True)
        self.people.append(dict(name=["neu"], memberof=["admins@id.example"]))
        self.factors["enrolled"].append("neu")
        c.accounts = lambda cmd: asked.append(cmd) or (self.factors if cmd == "factors" else self.people)
        self.assertNotIn("neu", c.role_groups())
        self.assertEqual(c.admin_login.second_factor(True)["state"], "ok")
        self.assertEqual(c.role_groups()["neu"], ["admins"])
        self.assertEqual(asked, ["factors", "list"])
        c.admin_login.second_factor(True)
        self.assertEqual(asked[2:], ["factors"])            # (the same admins: the roles are not read again)
        # one who is an admin here only, and the accounts give no list: refused as before
        c.accounts = lambda cmd: self.factors if cmd == "factors" else []
        self.factors["people"] = self.people[:1]
        self.assertEqual(c.admin_login.second_factor(True)["line"], "Check the admins in Accounts")

    def test_check_key_and_session(self):
        self.assertIn('href="/controllers/accounts"', self.ask("/controllers?look=shared")[1])
        for key in ("wrong", self.recovery):
            status, result = self.ask(URL, dict(self.form, mode="check", recovery=key))
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(result)["state"], "ok" if key == self.recovery else "missing")
            self.assertNotIn(self.recovery, result)
        self.assertIn("recovery key", self.shown()["missing"])
        self.cookie = "kiwi_session=" + self.password
        self.assertIn("your account", self.shown()["missing"])
        self.cookie = "kiwi_session=" + self.c.login_person("kim", groups=["operators"])
        self.assertEqual(self.ask(URL)[0], 403)
        self.c.lock_store()
        self.assertEqual(self.ask(URL)[1], "/login")         # (nobody is logged in while it is closed)

    def test_an_account_login_counts_for_ten_minutes(self):
        """A page that was left open changes nobody's way in: the account signs in anew, then it goes on."""
        self.ready()
        c, now = self.c, self.c.clock()
        c.lock_after = lambda: 0                    # (else the page itself locks before)
        c.clock = lambda: now + control.ACCOUNT_FRESH - 5
        self.assertNotIn("your account", self.shown()["missing"])
        c.clock = lambda: now + control.ACCOUNT_FRESH + 5
        self.assertEqual(c.session(self.token), "account:mira")         # (still logged in)
        data = self.shown()
        self.assertIn("your account", data["missing"])
        row = re.search("Your account.{0,900}", data["html"], re.S)[0]
        self.assertIn("Log in again to change this", row)
        self.assertIn("/login/account?unlock=1", row)
        self.assertTrue(self.ask(URL, dict(self.form))[1].startswith(URL + "?answer="))         # (refused: no job)
        self.assertEqual(c.network_mode(), "password")
        self.assertEqual(c.account_fresh(self.password), "")            # the network password is nobody's account
        self.token = c.login_person("mira", groups=["admins"])
        self.cookie, self.form["csrf"] = "kiwi_session=" + self.token, c.csrf(self.token)
        self.assertNotIn("your account", self.shown()["missing"])

    def test_only_warnings(self):
        c = self.c
        c.store.add("old", store.keygen(c.store.pq())[1])
        c._note_controller_login("pixel", dict(c.controllers())["pixel"], c.clock(), ["store-open"])
        checks = c.admin_login.rows("account:mira", self.recovery, fresh=True)
        self.assertEqual(adminlogin.missing(checks), [])
        self.assertEqual([r["key"] for r in checks if r["state"] == "warn"], ["backup", "devices"])
        self.assertIn("controller-person:old", str(ui.login_checks(checks)))
        self.factors["required"] = False
        self.assertEqual(c.admin_login.second_factor(True)["state"], "missing")


class SwitchJob(SwitchBase):
    def test_an_admin_made_since_the_last_look_does_not_stop_it(self):
        self.ready()
        self.c.roles_tick(now=True)
        self.people.append(dict(name=["neu"], memberof=["admins@id.example"]))
        self.factors["enrolled"].append("neu")
        result = self.ended(self.send())
        self.assertEqual(result["state"], "ok", result)
        self.assertEqual(self.c.network_mode(), "accounts")

    def test_double_click(self):
        c = self.c
        self.ready()
        c.set_roles(False)
        self.assertFalse(c.roles_on())
        gate = threading.Event()
        self.addCleanup(gate.set)
        c.accounts_answer = lambda: gate.wait(8)
        with mock.patch.object(c.store, "swap", wraps=c.store.swap) as swap:
            jid = self.send()
            self.assertEqual(self.send(), jid)
            self.assertIn("Check access", self.ask(URL + "?job=" + jid)[1])
            gate.set()
            result = self.ended(jid)
            self.assertEqual(result["state"], "ok", result)
            self.assertEqual(self.send(), jid)
            swap.assert_called_once()
        self.assertNotIn(self.recovery, str(result))
        self.assertIsNone(c.session(self.password))
        self.assertIsNone(c.login(self.PW))
        self.assertEqual(c.session(self.token), "account:mira")
        self.assertTrue(c.roles_on())
        self.assertEqual(c.network_mode(), "accounts")
        self.assertEqual(c.tell_all.call_count, 1)
        title, text = c.tell_all.call_args.args
        self.assertEqual(title, "Admins log in with accounts now")
        self.assertIn("mira", text)
        self.assertEqual([e["user"] for e in c.audit_tail(30) if e["what"] == title], ["account:mira"])
        self.assertIn("Notify everyone", self.ask(URL + "?job=" + jid)[1])

    def test_recheck(self):
        self.ready()
        c = self.c
        self.assertTrue(c.try_recovery(self.recovery))
        self.assertEqual(self.ended(self.send(recovery=""))["state"], "failed")
        self.assertEqual(self.ended(self.send(recovery="wrong"))["state"], "failed")
        self.factors.update(required=False)
        self.assertIn("second factor", self.ended(self.send())["error"])
        self.factors.update(required=True)
        c.accounts_answer = lambda: False
        self.assertIn("accounts app", self.ended(self.send())["error"])
        c.accounts_answer = lambda: True
        c._controller_logins.clear()
        self.assertIn("secret store", self.ended(self.send())["error"])
        self.assertEqual(c.network_mode(), "password")
        self.assertTrue(c.session(self.password))
        self.assertEqual(c.tell_all.call_count, 0)
        self.cookie = "kiwi_session=" + self.password
        self.assertNotIn("?job=", self.ask(URL, dict(self.form, csrf=c.csrf(self.password)))[1])

    def test_session_ended_in_queue(self):
        self.ready()
        with self.c.lock:
            jid = self.send()
            self.c.end_login(self.c._parts(self.token)[3])
        self.assertEqual(self.ended(jid)["state"], "failed")
        self.assertEqual(self.c.network_mode(), "password")

    def test_demotion_while_waiting_for_accounts(self):
        self.ready()
        c = self.c
        arrived, proceed = threading.Event(), threading.Event()
        self.addCleanup(proceed.set)
        c.accounts_answer = lambda: arrived.set() or proceed.wait(8)
        jid = self.send()
        self.assertTrue(arrived.wait(3))
        demote = threading.Thread(target=c._roles_put, args=(dict(jonas=["admins"]),))
        demote.start()
        demote.join(3)
        self.assertFalse(demote.is_alive())             # (while Accounts has not answered yet)
        self.assertEqual(c.admin_accounts(), ["jonas"])
        proceed.set()
        self.assertEqual({k: self.ended(jid)[k] for k in ("state", "error")}, {"state": "failed", "error": "Log in with your own admin account first."})
        self.assertEqual(c.network_mode(), "password")

    def test_two_admins_with_two_passwords(self):
        """Both were told that theirs was set (outside review, 29 Dec 2026)."""
        c = self.c
        self.ready()
        self.assertEqual(self.ended(self.send())["state"], "ok")
        mira, jonas = ((w, c.login_person(w[8:], groups=["admins"])) for w in ("account:mira", "account:jonas"))
        first, other = "the first password", "another password"

        def asks(who, password):
            return c.admin_login.start("password", *who, "here", "", password, password)
        with c.lock:
            jid = asks(mira, first)
            self.assertEqual(asks(mira, first), jid)            # the same form twice
            for who, password in ((jonas, other), (jonas, first), (mira, other)):
                with self.assertRaisesRegex(util.KiwiError, "being set already"):
                    asks(who, password)
        self.assertEqual(self.ended(jid)["state"], "ok")
        self.assertEqual((bool(c.login(first)), bool(c.login(other))), (True, False))

    def test_the_same_password_after_another_one_is_no_old_success(self):
        c = self.c
        self.ready()
        self.assertEqual(self.ended(self.send())["state"], "ok")
        token, first = c.login_person("mira", groups=["admins"]), "the first password"
        ask = ("password", "account:mira", token, "here", "", first, first)
        jid = c.admin_login.start(*ask)
        self.assertEqual(self.ended(jid)["state"], "ok")
        self.assertEqual(c.admin_login.start(*ask), jid)
        c.change_password(first, "another password")
        with self.assertRaisesRegex(util.KiwiError, "already uses"):
            c.admin_login.start(*ask)

    def test_another_changes_swap_decides_nothing_for_a_switch(self):
        """The renewal of the opening keys before it failed in its last step: this switch did not happen."""
        c = self.c
        self.ready()

        def other(_mode):
            with mock.patch.object(c.store, "_swap_in", side_effect=OSError(28, "No space left on device")):
                c.store.swap({os.path.join(c.dir, "other"): (b"x", 0o600)})
        with mock.patch.object(c, "_switch_ready", other), mock.patch.object(util, "warn"):
            jid = self.send()
            self.assertEqual(self.ended(jid)["state"], "failed")
        self.assertTrue(c.store.swap_begun())
        c.finish_change()
        self.assertEqual(c.network_mode(), "password")

    def test_a_receipt_that_comes_after_the_start_is_found(self):
        c = self.c
        self.ready()
        with mock.patch.object(c.admin_login, "retry"):
            jid = self.send()
            tk.eventually(lambda: jid in c.admin_login.pending)
        c.admin_login.pending.clear()               # (as a process that started before the swap could be finished)
        c.admin_login.retry()
        self.assertEqual(self.ended(jid)["state"], "ok")
        tk.eventually(lambda: not c.admin_login.pending)
        c.admin_login.pending.add("20261229-120000-abcdef")
        with mock.patch.object(util, "warn") as warn:
            c.admin_login.retry()
            warn.assert_not_called()                # (one whose receipt is gone is not looked for every minute)
        self.assertEqual(c.admin_login.pending, set())

    def test_a_disk_that_fails_after_the_change_is_decided(self):
        c = self.c
        self.ready()
        settle = util.settle

        def full(tmp, dest):
            if "admin-login-" in dest and os.path.exists(os.path.join(c.fleet_dir, store.SWAP, "list")):
                raise OSError(28, "No space left on device")
            settle(tmp, dest)
        with mock.patch.object(util, "settle", full), mock.patch.object(util, "warn"):
            jid = self.send()
            tk.eventually(lambda: jid in c.admin_login.pending)
            self.assertTrue(c.store.swap_begun())
            self.assertEqual(c.job(jid)["state"], "running")
        self.assertTrue(c.store.finish_swap())
        c.admin_login.retry()
        self.assertEqual(self.ended(jid)["state"], "ok")
        tk.eventually(lambda: not c.admin_login.pending)
        self.assertEqual((c.network_mode(), c.admin_login.current["state"]), ("accounts", "ok"))

    def test_retry_owes_only_the_failed_channel(self):
        c = self.c
        self.ready()
        del c.tell_all
        cfg = {"ntfy": {"url": "here"}, "webhook": {"url": "there"}}
        with mock.patch.object(c.cred_reset(), "_channels", return_value=(cfg, "Test")), \
                mock.patch.object(notify, "_ntfy") as phone, mock.patch.object(notify, "_webhook", side_effect=[OSError(), None]) as hook:
            jid = self.send()
            path = Path(c.admin_login.receipt(jid))
            tk.eventually(lambda: path.exists() and json.loads(path.read_text()), lambda m: m and m.get("next"))
            self.assertEqual(json.loads(path.read_text())["due"], ["webhook"])
            with mock.patch.object(c, "clock", return_value=c.clock() + 61):
                c.admin_login.retry()
            self.assertEqual(self.ended(jid)["stage"], "done")
            phone.assert_called_once()
            self.assertEqual(hook.call_count, 2)
            self.assertFalse(path.exists())


def kill_at_commit():
    """A separate process. Stop without running even a finally clause."""
    path, run, cut, mode = sys.argv[1:]
    store.SCRYPT["n"] = 1024
    c = control.Control(path, run_dir=run)
    c.arm_auto = lambda: None
    c._disk_encrypted = lambda: False
    key = sys.stdin.read()
    if mode == "password":
        assert c.open_with_recovery(key)
    else:
        assert c.login(SwitchBase.PW)
    c.accounts_answer = lambda: True
    c.accounts = lambda cmd: dict(required=True, enrolled=["mira", "jonas"],
                                  people=[dict(name=[n], memberof=["admins@id.example"]) for n in ("mira", "jonas")])
    c._note_controller_login("pixel", dict(c.controllers())["pixel"], c.clock(), ["store-open"])
    token = c.login_person("mira", groups=["admins"])
    settle = util.settle

    def stop(tmp, dest):
        if cut in ("before", "after") and dest == os.path.join(c.fleet_dir, store.SWAP, "list"):
            if cut == "after":
                settle(tmp, dest)
            os.kill(os.getpid(), signal.SIGKILL)
        settle(tmp, dest)

    util.settle = stop
    if cut == "notified":
        keep = c._keep

        def finish(meta):
            if meta["stage"] == "done":
                os.kill(os.getpid(), signal.SIGKILL)
            keep(meta)

        c._keep = finish
        c.tell_all = mock.Mock(return_value=[])
    jid = c.admin_login.start(mode, "account:mira", token, "here", key, "new password here", "new password here")
    raise RuntimeError(tk.eventually(lambda: c.job(jid), lambda j: j.get("ended") and j["stage"] != "tell", seconds=8))


class Cut(SwitchBase):
    def cut(self, at, mode="accounts"):
        if mode == "password":
            self.assertTrue(self.c.try_recovery(self.recovery))
            self.c.switch_to_accounts()
        self.c.lock_store()
        result = subprocess.run([sys.executable, "-c", "import test_switch_accounts as t; t.kill_at_commit()",
                                 self.f.path, self.c.run, at, mode], input=self.recovery, text=True, timeout=15)
        self.assertEqual(result.returncode, -signal.SIGKILL)
        after = control.Control(self.f.path, run_dir=self.c.run)
        after.tell_all = mock.Mock(return_value=[])
        return after

    def test_before_password(self):
        after = self.cut("before", "password")
        self.assertEqual(after.network_mode(), "accounts")
        self.assertFalse(after.login("new password here"))
        self.assertTrue(after.open_with_recovery(self.recovery))
        after.admin_login.retry()
        after.tell_all.assert_not_called()

    def test_after_password(self):
        after = self.cut("after", "password")
        self.assertEqual(after.network_mode(), "password")
        self.assertFalse(after.login(self.PW))
        self.assertTrue(after.login("new password here"))
        after.admin_login.retry()
        after.admin_login.retry()
        after.tell_all.assert_called_once()

    def test_restart_while_waiting_does_not_switch_logins(self):
        self.ready()
        with mock.patch.object(threading.Thread, "start"):
            jid = self.c.admin_login.start("accounts", "account:mira", self.token, "here", self.recovery)
        for path in Path(self.c.dir).rglob("*.json"):
            self.assertNotIn(self.recovery, path.read_text())
        after = control.Control(self.f.path, run_dir=self.c.run + "-new")
        self.assertEqual(after.queue(), [])
        self.assertEqual(after.job(jid)["state"], "restarted")
        self.assertIn("Start this job again.", after.job(jid)["error"])
        self.assertEqual(after.network_mode(), "password")
        self.assertTrue(after.login(self.PW))

    def test_before_commit(self):
        after = self.cut("before")
        self.assertEqual(after.network_mode(), "password")
        self.assertTrue(after.login(self.PW))
        after.admin_login.retry()
        after.tell_all.assert_not_called()
        self.assertEqual(after.jobs(1)[0]["state"], "restarted")

    def test_after_commit(self):
        after = self.cut("after")
        self.assertEqual(after.network_mode(), "accounts")
        self.assertEqual(after.jobs(1)[0]["stage"], "tell")
        self.assertFalse(after.login(self.PW))
        self.assertTrue(after.open_with_recovery(self.recovery))
        after.admin_login.retry()
        after.admin_login.retry()
        after.tell_all.assert_called_once()
        self.assertEqual(after.jobs(1)[0]["stage"], "done")
        self.assertEqual([e["user"] for e in after.audit_tail(30) if e["what"] == "Admins log in with accounts now"], ["account:mira"])

    def test_after_notification(self):
        after = self.cut("notified")
        self.assertTrue(after.open_with_recovery(self.recovery))
        after.admin_login.retry()
        after.tell_all.assert_not_called()
        self.assertEqual(after.jobs(1)[0]["stage"], "done")
        self.assertEqual([e["user"] for e in after.audit_tail(30) if e["what"] == "Admins log in with accounts now"], ["account:mira"])


class Capabilities(SwitchBase):
    def test_only_a_proved_hello_counts(self):
        c = self.c
        api = controlsync.Api(self.url)
        c.page_named = lambda: ""
        api.login("pixel", self.secret, self.tmp)
        self.assertEqual(c.controller_logins(), {})
        self.assertEqual(c.admin_login.device()["state"], "missing")
        status, data = api.call("GET", "/api/controllers")
        self.assertEqual(status, 200)
        row = next(r for r in data["controllers"] if r["name"] == "pixel")
        self.assertEqual(row["can"], ["store-open"])
        self.assertEqual(c.admin_login.device()["state"], "ok")
        after = control.Control(self.f.path, run_dir=c.run)
        self.assertEqual(after.controller_logins()["pixel"]["at"], row["at"])
        with mock.patch.object(c, "clock", return_value=row["at"] + 600):
            self.assertEqual(c.admin_login.device()["state"], "missing")
        with mock.patch.object(c, "controllers", return_value=[("pixel", "different")]):
            self.assertFalse(c.controller_logins())
        previous = api.token
        api.token = store._decrypt_blob(self.secret, c.challenge("pixel")).decode()
        self.assertEqual(api.call("GET", "/api/me")[0], 200)
        self.assertEqual(c.controller(previous), "pixel")
        self.assertEqual(c.controller_logins()["pixel"]["can"], [])
        self.assertEqual(c.admin_login.device()["state"], "missing")

    def test_short_words(self):
        c = self.c
        for can, wanted in (("store-open", []), ([1, {}, "s" * 50, "store open", "", "a", "a", "store-open"], ["a", "store-open"]),
                            (list("abcdefghij"), list("abcdefgh"))):
            token = store._decrypt_blob(self.secret, c.challenge("pixel", can)).decode()
            self.assertEqual(c.controller(token), "pixel")
            self.assertEqual(c.controller_logins()["pixel"]["can"], wanted)


class SwitchBack(SwitchBase):
    def test_password_twice(self):
        c = self.c
        self.ready()
        self.assertEqual(self.ended(self.send())["state"], "ok")
        self.assertIn("Use a password…", self.ask(URL)[1])
        page = self.ask(URL + "?change=1")[1]
        for word in ('name="password"', 'name="again"', 'name="mode" value="password"', 'minlength="12"'):
            self.assertIn(word, page)
        word = "a new network password"
        for new, again in (("short", "short"), (word, ""), (word, "different")):
            result = self.ask(URL, dict(csrf=self.form["csrf"], mode="password", password=new, again=again))
            self.assertNotIn("?job=", result[1])
            self.assertEqual(c.network_mode(), "accounts")
        args = dict(mode="password", recovery="", password=word, again=word)
        with mock.patch.object(c.store, "swap", wraps=c.store.swap) as swap:
            jid = self.send(**args)
            self.assertEqual(self.send(**args), jid)
            result = self.ended(jid)
            self.assertEqual(result["state"], "ok", result)
            swap.assert_called_once()
        self.assertEqual(c.session(self.token), "account:mira")
        self.assertEqual(c.network_mode(), "password")
        self.assertIsNone(c.login(self.PW))
        self.assertTrue(c.login(word))
        self.assertEqual(c.tell_all.call_count, 2)
        self.assertNotIn(word, str(c.jobs()) + str(c.audit_tail(30)))


class WaysLeft(SwitchBase):
    def test_removing_an_admin_also_takes_their_devices(self):
        own = dict(pixel="mira", mac="mira", pad="jonas")
        ways = ui.ways_in({"mira", "jonas"}, {"mira"}, own, 0, remove_admin="mira")
        self.assertEqual(ways, ["pad (jonas's device)"])
        self.assertEqual(ui.ways_in({"mira"}, {"mira"}, {}, 0, remove_factor="mira"), [])
        warnings = ui.recovery_warnings({"mira", "jonas"}, own, 0, {"mira"})
        self.assertIn("pad", warnings["remove_admin"]["mira"])
        # an account logs in only while the store is open: without any admin's device it is the recovery key that opens it
        left = "only the recovery key opens the secret store"
        for tried in (0, 1700000000):
            warnings = ui.recovery_warnings({"mira", "jonas"}, dict(pixel="mira"), tried, {"mira", "jonas"})
            self.assertIn(left, warnings["remove_device"]["pixel"])
            self.assertIn(left, warnings["remove_admin"]["mira"])
            self.assertEqual(warnings["remove_admin"]["jonas"], "")
        self.assertIn("only known way back in is the recovery key", ui.recovery_warnings({"mira"}, dict(pixel="mira"), 1700000000, set())["remove_device"]["pixel"])
        warnings = ui.recovery_warnings({"mira", "jonas"}, own, 0, {"mira"})
        self.assertFalse(warnings["remove_device"]["pixel"])

    def test_one_warning_per_confirmation(self):
        c = self.c
        self.ready()
        self.assertEqual(self.ended(self.send())["state"], "ok")
        self.factors.update(enrolled=["mira"])
        admins = c.admins()
        warning = admins["remove_admin"]["mira"]
        self.assertIn("the recovery key (checked", warning)
        self.assertIn("only the recovery key opens the secret store", admins["remove_device"]["pixel"])      # (the last one)
        v = dict(admins, people=admins["all"], available=True, invites=[], waiting=[])
        mira = next(r for g in ui.accounts(v)["parts"] if g.get("title") == "Accounts" for r in g["rows"] if r["title"] == "mira")
        asks = [mira["expand"][0]["switch"]["ask"]]
        asks += [item["ask"] for item in mira["menu"] if item["do"].startswith(("account-disable:", "account-role:", "account-delete:"))]
        self.assertEqual(len(asks), 6)
        for ask in asks:
            self.assertEqual(ask[1].count(warning), 1)
        self.factors.update(enrolled=[])
        c.accounts_anew()
        page = self.ask("/controllers?look=shared")[1]
        self.assertIn("only known way back in", page)
        self.assertNotIn(">Network password<", page)
        self.assertNotIn(">Network password<", self.ask("/controllers?look=classic")[1])
        self.assertNotIn(">Network password<", self.ask("/controllers/lost")[1])
        self.assertIn("only known way back in", c.admins()["remove_device"]["pixel"])
        c.set_unlock_key = mock.Mock(return_value=[])
        status, _ = self.ask("/controllers/remove", dict(name="pixel", csrf=c.csrf(self.token)))
        self.assertEqual(status, 303)
        self.assertNotIn("pixel", dict(c.controllers()))


class SwitchAPI(SwitchBase):
    def call(self, body=None, cookie=True, **headers):
        import urllib.request
        import urllib.error
        if cookie:
            headers["Cookie"] = self.cookie
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + "/api" + URL, data, dict(headers, **{"Content-Type": "application/json"}))
        try:
            response = urllib.request.urlopen(req)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            return response.status, json.loads(response.read())

    def test_api_round_trip(self):
        self.ready()
        status, data = self.call()
        self.assertEqual(status, 200)
        self.assertEqual(data["mode"], "password")
        self.assertEqual([r["key"] for r in data["checks"]], ["app", "account", "factor", "store", "recovery", "backup", "devices"])
        for row in data["checks"]:
            self.assertTrue(row.keys() >= {"key", "title", "line", "state"})
            self.assertIn(row["state"], ("ok", "missing", "warn", "checking"))
        headers = {"X-Kiwi-CSRF": data["csrf"]}
        self.assertEqual(self.call(self.form)[0], 403)
        self.assertEqual(self.call(dict(mode="accounts", recovery="wrong"), **headers)[0], 400)
        status, data = self.call(dict(mode="check", recovery=self.recovery), **headers)
        self.assertEqual(status, 200)
        self.assertNotIn("recovery key", data["missing"])
        self.assertEqual(self.c.network_mode(), "password")
        status, data = self.call(self.form, **headers)
        self.assertEqual(status, 202, data)
        self.assertNotIn(self.recovery, str(data))
        self.assertEqual(self.ended(data["job"])["state"], "ok")
        self.assertEqual(self.call()[1]["mode"], "accounts")
        status, data = self.call(dict(mode="password", password="something new", again="something new"), **headers)
        self.assertEqual(status, 202)
        self.assertEqual(self.ended(data["job"])["state"], "ok")
        self.assertTrue(self.c.login("something new"))

    def test_controller_is_not_an_account_login(self):
        self.assertEqual(self.call(cookie=False)[0], 401)
        auth = {"Authorization": "Bearer " + self.c._controller_token("pixel"), "X-Kiwi-Person": "mira"}
        status, data = self.call(cookie=False, **auth)
        self.assertEqual(status, 200)
        self.assertIn("your account", data["missing"])
        self.assertNotIn("csrf", data)
        self.assertEqual(self.call(self.form, cookie=False, **auth)[0], 403)
        self.c.lock_store()
        self.assertEqual(self.call(cookie=False, **auth)[1]["checks"][0]["title"], "Store closed")
