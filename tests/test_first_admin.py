"""First-run for organisations (backlog 187, the owner 17 Dec 2026: "make accounts the default in first-run setup for orgas"):
the Accounts app on the first machine that keeps files, the person's own admin account made by the control node once the
app answers, and its password link on Controllers → Admins until its first login."""
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import setup as setupmod, ui, util  # noqa: E402


class WithAccountsTest(unittest.TestCase):
    def test_the_first_machine_with_files_gets_the_accounts_app(self):
        nodes = [{"name": "mango", "preset": "gateway"}, {"name": "quince", "preset": "cloud"}, {"name": "lime", "preset": "cloud"}]
        out = setupmod.with_accounts(nodes)
        self.assertNotIn("accounts", setupmod.machine_modules(out[0]))
        self.assertIn("accounts", setupmod.machine_modules(out[1]))
        self.assertNotIn("accounts", setupmod.machine_modules(out[2]))
        self.assertEqual(setupmod.machine_modules(out[1])[0], "mesh")
        self.assertEqual(nodes[1], {"name": "quince", "preset": "cloud"})                  # (the answers are not changed)

    def test_ticked_or_taken_off_by_the_person(self):
        two = [{"name": "a", "preset": "cloud", "apps": ["cloud", "accounts"]}, {"name": "b", "preset": "cloud", "apps": ["vault", "accounts"]}]
        out = setupmod.with_accounts(two)
        self.assertEqual(["accounts" in setupmod.machine_modules(n) for n in out], [True, False])     # one per network
        off = [{"name": "a", "preset": "cloud", "apps": ["cloud", "vault"]}]
        self.assertEqual(setupmod.with_accounts(off), off)                                 # taken off on purpose
        self.assertEqual(setupmod.with_accounts([{"name": "a", "preset": "cloud"}], on=False), [{"name": "a", "preset": "cloud"}])
        self.assertEqual(setupmod.with_accounts([{"name": "g", "preset": "gateway"}]), [{"name": "g", "preset": "gateway"}])

    def test_the_wizard_ticks_it_and_asks_for_the_admin_account(self):
        _groups, starts = setupmod.apps_catalogue()
        ticked = {s["preset"]: "accounts" in s["apps"] for s in starts}
        self.assertEqual((ticked["cloud"], ticked["cloud-gateway"], ticked["gateway"], ticked["minimal"]), (True, True, False, False))
        keys = next(s for s in setupmod.questions() if s["id"] == "keys")
        q = next(q for q in keys["questions"] if q["id"] == "admin_account")
        self.assertEqual(q["label"], "Admin account")
        with mock.patch("getpass.getuser", lambda: "Anna.Berg"):
            self.assertEqual(setupmod.admin_name(), "annaberg")
        with mock.patch("getpass.getuser", lambda: "root"):
            self.assertEqual(setupmod.admin_name(), "")


class FirstAdminTest(unittest.TestCase):
    def control(self):
        from kiwiserver import control as controlmod
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        c = controlmod.Control.__new__(controlmod.Control)
        c.fleet_dir, c.dir = tmp, os.path.join(tmp, "control")
        os.makedirs(c.dir)
        c.clock = lambda: 1000.0
        c.locked = lambda: False
        c.fleet_info = lambda: {"hosts": [{"name": "quince", "modules": ["accounts"], "phase": "applied"}]}
        c.admin_client = lambda: None
        c.audit_lines, c.ran = [], []
        c._ended, c._password_lock = {}, threading.Lock()
        c._signed_in, c._login_factors, c._parts = {}, {}, lambda token: ("", 0, 0, "its login")
        c.last_logins = lambda n: {}
        c.audit = lambda user, what, **kw: c.audit_lines.append((user, what, kw))
        def accounts(*argv, user="admin"):
            c.ran.append(argv)
            return {"name": argv[1], "link": "https://id.x/ui/reset?token=t"} if argv[0] == "create" else {}
        c.accounts = accounts
        return c

    def test_the_control_node_makes_it_once_the_accounts_answer(self):
        c = self.control()
        pending = os.path.join(c.fleet_dir, "secrets", "accounts", "first-admin")
        os.makedirs(os.path.dirname(pending))
        util.write_text(pending, "anna\n")
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "papaya"}):
            c.first_admin_tick()
        self.assertEqual(c.ran, [("create", "anna"), ("member", "admins", "anna", "on"), ("connect", "papaya", "control-page")])
        self.assertFalse(os.path.exists(pending))
        self.assertEqual(c.first_admin(), {"name": "anna", "link": "https://id.x/ui/reset?token=t", "until": 87400.0})
        g = ui.admins_group({"state": "on", "people": [{"name": "anna", "link": c.first_admin()["link"]}]})
        self.assertEqual([(b["label"], b["do"]) for b in g["rows"][0]["buttons"]], [("Set password", "https://id.x/ui/reset?token=t")])
        c._token = lambda who, t: "tok"
        c.login_person("anna", groups=["admins"])                                  # its first login: the link goes
        self.assertIsNone(c.first_admin())

    def test_it_waits_for_the_accounts_app(self):
        c = self.control()
        c.fleet_info = lambda: {"hosts": [{"name": "quince", "modules": ["accounts"], "phase": "install"}]}
        pending = os.path.join(c.fleet_dir, "secrets", "accounts", "first-admin")
        os.makedirs(os.path.dirname(pending))
        util.write_text(pending, "anna\n")
        c.first_admin_tick()
        self.assertEqual(c.ran, [])
        self.assertTrue(os.path.exists(pending))


if __name__ == "__main__":
    unittest.main()
