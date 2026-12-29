"""Access rules as drawn and saved by the page, the app and the API."""
import re
import unittest
from unittest import mock

import test_api_forms
import test_app_places as app
import test_ui
from kiwiserver import access, may, ui, uihtml, util

NODES = [{"name": "papaya", "hostname": "papaya.home", "master": False, "services": ["cloud", "paste"], "admin": []}]


def rules():
    groups = {"kids": {"subnet": "10.8.4.0/24", "reach": ["apps", "papaya:22"], "peers": False,
                       "block": ["cloud.papaya", "admin", "papaya:23", "kiwi2"]}}
    return {"machines": NODES, "who": access.view(groups, {}, NODES, "home"), "master": "gate"}


class Choices(unittest.TestCase):
    def test_wait_names_old_access_on_the_page_and_in_the_app(self):
        for wait, words in [({"less": ["everything"]}, "It still reaches everything."),
                            ({"less": ["family"]}, "It still has the access of family."),
                            ({"previous": ["family"], "still": "papaya"}, "It may still reach papaya."),
                            ({"previous": ["family"], "blocked": "papaya"}, "The old rules still block papaya.")]:
            d = {"name": "anna", "groups": [], "reaches": "nothing", "waits": dict(wait, machines=["gate"])}
            data = dict(rules(), devices={"anna": d})
            views = [ui.access(data), ui.vpn_group_place("anna", d, [])]
            for view in views:
                html = str(uihtml.draw(view["parts"], test_ui.SheetCtx()))
                self.assertIn("Waits for Apply", html)
                self.assertIn(words, html)
                if wait.get("previous"):
                    self.assertIn("family", html)
            self.assertIn(words, ui.device_row(d)["cells"]["group"]["text"])

    def test_app_and_page_round_trip(self):
        data = rules()
        parts = ui.access(data)["parts"]
        group = parts[0]["parts"][1]
        self.assertTrue(group["info"].endswith("Blocked wins over what another group of the device allows."), group["info"])
        fields = {r["field"]["name"]: r["field"] for row in group["rows"] for r in [row] + row.get("expand", []) if r.get("field")}
        self.assertNotIn("b.kids", fields)
        for key in ("s.kids.papaya.cloud", "s.kids.papaya.paste", "admin.kids", "internet.kids", "peers.kids"):
            self.assertEqual(fields[key]["kind"], "choice")
            self.assertEqual([o["label"] for o in fields[key]["options"]], ["Allowed", "Not allowed", "Blocked"])
        html = str(uihtml.draw(parts, test_ui.SheetCtx()))
        sent = {k: v[-1] for k, v in test_ui.sent_by(html).items()}
        self.assertEqual(sent["s.kids.papaya.cloud"], "block")
        self.assertEqual(sent["s.kids.papaya.paste"], "no")
        self.assertEqual(sent["p.kids"], "papaya:22 !papaya:23 !kiwi2")
        self.assertEqual(access.change_argv(data, ui.access_changes(data, sent)), [])
        sent.update({"all.kids": "yes", "s.kids.papaya.cloud": "no", "s.kids.papaya.paste": "block", "peers.kids": "yes",
                     "admin.kids": "no", "internet.kids": "block", "p.kids": "!papaya:42"})
        change = ui.access_changes(data, sent)["kids"]
        self.assertEqual(set(change["block"]), {"paste.papaya", "internet", "papaya:42"})
        self.assertEqual(change["reach"], ["all"])
        self.assertTrue(change["peers"])
        self.assertFalse(change["internet"])

    def test_gtk_keeps_settings_banner_and_one_access_editor(self):
        draw = next(f for f in app.classes["Window"].body if getattr(f, "name", "") == "render_desktop_shared")
        settings = [{"kind": "group", "key": "groups-wait"}, {"kind": "form"}, {"kind": "sheet", "parts": []}]
        call = next(n for n in app.ast.walk(draw) if isinstance(n, app.ast.Assign) and getattr(n.targets[0], "id", "") == "sbox")
        shown = eval(compile(app.ast.Expression(call.value.args[0]), app.APP, "eval"), {"settings": settings, "sheet": settings[-1]})
        self.assertEqual(shown, settings[:2])
        save = next(f for f in app.classes["Window"].body if getattr(f, "name", "") == "vpn_group")
        self.assertIn("Waits for Apply", app.ast.unparse(save))
        for method in ("build", "save"):
            body = next(f for f in app.classes["AccessDialog"].body if getattr(f, "name", "") == method)
            self.assertNotIn("CLASSIC_UI", app.ast.unparse(body))

    def test_blocks_do_not_vanish_on_a_partial_form(self):
        self.assertEqual(ui.access_changes(rules(), {"new": "iot"}), {})
        with self.assertRaises(util.KiwiError):
            access.change_argv(rules(), access.api_changes(rules(), {"kids": {"block": ["nothing"]}}))
        self.assertEqual(access.change_argv(rules(), ui.access_changes(rules(), {"apps.kids": "yes", "p.kids": "papaya:22 !papaya:23 !kiwi2",
                                                                                "internet.kids": "yes"})), [])
        with self.assertRaises(util.KiwiError):
            access.api_changes(rules(), {"local": {"block": ["admin"]}}, "local", "192.168.10.0/24")


class Forms(test_api_forms.FormsBase):
    def setUp(self):
        super().setUp()
        self.log_in()
        self.enterContext(mock.patch.object(self.c, "access", side_effect=rules))
        self.enterContext(mock.patch.object(self.c, "onion", return_value={}))

    def test_page_saves_choices_and_bang(self):
        for path in ("/access", "/access?look=classic"):
            code, html = self.ask(path)
            self.assertEqual(code, 200)
            self.assertRegex(html, '<select[^>]*name="s.kids.papaya.cloud"')
            self.assertNotIn('name="b.kids"', html)
            self.assertIn("!papaya:23", html)
            self.assertIn("Blocked wins over what another group of the device allows.", html)
        csrf = re.search('name="csrf" value="([^"]+)"', html)[1]
        with mock.patch.object(self.c, "save_access", return_value=[]) as save:
            code, _ = self.ask("/access", {"csrf": csrf, "s.kids.papaya.cloud": "yes", "admin.kids": "no",
                                           "peers.kids": "block", "p.kids": "!papaya:22 !kiwi2"})
            self.assertEqual(code, 303)
            c = save.call_args.args[0]["kids"]
            self.assertEqual(c["reach"], ["cloud.papaya"])
            self.assertEqual(set(c["block"]), {"peers", "papaya:22", "kiwi2"})

    def test_devices_report_an_unreadable_address(self):
        with mock.patch.object(self.c, "device_rows", side_effect=access.DeviceError("The VPN address of anna could not be read.")):
            self.assertIn("The VPN address of anna could not be read.", self.ask("/devices?look=shared")[1])
            status, out, _ = self.call("GET", "/api/devices")
            self.assertEqual(status, 409)
            self.assertIn("anna", out["error"])

    def test_device_forms_and_put_alias(self):
        self.assertEqual(may.route_rule("POST", "/devices/{name}/group"), "settings")
        with mock.patch.object(self.c, "set_device_groups", return_value={"groups": ["kids"]}) as save, \
                mock.patch.object(self.c, "device_rows", return_value=[]), mock.patch.object(self.c, "device_info", return_value={}), \
                mock.patch.object(self.c, "may_split", return_value=False):
            csrf = re.search('name="csrf" value="([^"]+)"', self.ask("/access")[1])[1]
            for path, data in [("/devices/phone/group", {"in:kids": "1"}), ("/devices/group", {"name": "phone", "group": "kids"}),
                               ("/desktops/desk/group", {"in:kids": "1"})]:
                self.assertEqual(self.ask(path, dict(data, csrf=csrf))[0], 303)
                self.assertEqual(save.call_args.args[:2], ("desk" if "desk" in path else "phone", ["kids"]))
            for data in ({"groups": ["kids"]}, {"group": "kids"}):
                self.assertEqual(self.call("PUT", "/api/devices/phone", data)[0], 200)
                self.assertEqual(save.call_args.args[:2], ("phone", ["kids"]))
            self.assertEqual(self.call("PUT", "/api/devices/phone", {"group": "kids", "groups": []})[0], 400)
