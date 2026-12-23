"""Which services the network's accounts can sign people in to, and where each one lives."""
import ast
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
from kiwiserver import cli  # noqa: E402


class TestConnectable(unittest.TestCase):
    def test_each_service_has_its_name_and_its_callback(self):
        h = types.SimpleNamespace(hostname="papaya.home")
        names = {m: (where({}, h), path) for m, (label, where, path) in cli.CONNECTABLE.items()}
        self.assertEqual(names["git"], ("git.papaya.home", "/user/oauth2/accounts/callback"))
        self.assertEqual(names["cloud"], ("cloud.papaya.home", "/apps/user_oidc/code"))
        self.assertEqual(names["paperless"], ("paperless.papaya.home", "/accounts/oidc/accounts/login/callback/"))
        self.assertEqual(names["vault"], ("vault.papaya.home", "/identity/connect/oidc-signin"))
        self.assertEqual(names["immich"], ("immich.papaya.home", ("/auth/login", "/user-settings", "/api/oauth/mobile-redirect")))
        self.assertEqual(names["control"], ("play.papaya.home", "/back"))                 # the game page
        self.assertEqual(names["control-page"], ("control.papaya.home", "/login/back"))    # the control page, its admins
        self.assertEqual(cli.PKCE, {"immich", "control", "control-page"})
        self.assertEqual(cli.GROUPED, {"control": ("play_group", "games"), "control-page": ("", "admins,operators,viewers")})
        self.assertEqual(cli.SSO_MODULE, {"control-page": "control"})

    def test_a_vault_with_its_own_address_is_found_there(self):
        h = types.SimpleNamespace(hostname="papaya.home")
        where = cli.CONNECTABLE["vault"][1]
        self.assertEqual(where({"vault_domain": "https://pw.example.org/"}, h), "pw.example.org")
        self.assertEqual(where({"vault_domain": ""}, h), "vault.papaya.home")


    def test_the_app_and_the_page_offer_the_same_services(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "gui", "kiwi-server-gui")) as f:
            app = f.read()
        tree = ast.parse(app)
        cls = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "AccountsDialog")
        value = next(n.value for n in cls.body if isinstance(n, ast.Assign) and n.targets[0].id == "CONNECTABLE")
        self.assertEqual([m for m, _ in ast.literal_eval(value)], list(cli.CONNECTABLE))
        with open(os.path.join(root, "lib", "kiwiserver", "web.py")) as f:
            page = f.read()
        self.assertIn("for m in uimod.SSO_MODULES\n                       if uimod.SSO_MODULE.get(m, m) in", page)   # each by its module's title
        from kiwiserver import ui
        self.assertEqual(list(ui.SSO_MODULES), list(cli.CONNECTABLE))


    def test_the_app_offers_the_presets_the_first_run_knows(self):
        from kiwiserver import setup as setupmod
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "gui", "kiwi-server-gui")) as f:
            tree = ast.parse(f.read())
        found = [n.value for n in ast.walk(tree) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "PRESETS"]
        self.assertEqual(len(found), 1)
        self.assertEqual(sorted(k for k, _ in ast.literal_eval(found[0])), sorted(setupmod.PRESETS))


if __name__ == "__main__":
    unittest.main()
