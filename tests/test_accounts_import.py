"""People from a CSV file (backlog 186, B1): `kiwi-server accounts NETWORK import FILE`, POST /api/accounts {op: import}."""
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import cli  # noqa: E402
from kiwiserver.util import KiwiError, told  # noqa: E402


class ImportRowsTest(unittest.TestCase):
    def test_columns_by_their_usual_names(self):
        got = cli.import_rows("Username,Full Name,Groups\nanna,Anna Berg,computers tech\nBen,,\n")
        self.assertEqual(got, [{"name": "anna", "display": "Anna Berg", "groups": ["computers", "tech"]},
                               {"name": "ben", "display": "ben", "groups": []}])

    def test_a_file_excel_saved_with_semicolons(self):
        got = cli.import_rows("\ufeffname;display name;groups\r\ncarl;Carl Öz;computers,admins\r\n;;\r\n")
        self.assertEqual(got, [{"name": "carl", "display": "Carl Öz", "groups": ["computers", "admins"]}])

    def test_what_powershell_export_csv_writes(self):
        # Export-Csv -NoTypeInformation -Encoding UTF8 (Windows PowerShell 5.1): a BOM, every field quoted, CRLF
        got = cli.import_rows('\ufeff"name","display name","groups"\r\n"anna-berg","Anna Berg","computers"\r\n"bo","Bo ""B"" Li",""\r\n')
        self.assertEqual(got, [{"name": "anna-berg", "display": "Anna Berg", "groups": ["computers"]},
                               {"name": "bo", "display": 'Bo "B" Li', "groups": []}])

    def test_one_wrong_line_and_nothing_is_made(self):
        for text, said in (("name\nanna\nanna\n", "anna twice"), ("name\nA b\n", "line 2: name"),
                           ("name,groups\nanna,idm_admins\n", "group idm_admins"), ("name,groups\nanna,system_admins\n", "system_admins"),
                           ("name,groups\nanna,kiwi_not_admin\n", "kiwi_not_admin"), ("name\nsystem_bot\n", "system_bot (Kanidm's own)"),
                           ("name,display name\nanna,-Anna\n", "line 2: display name"),
                           ("login,groups\nx\n", "line 2: name"), ("mail\nanna@x\n", "names the columns"), ("name\n\n", "no rows")):
            with self.assertRaises(KiwiError) as e:
                cli.import_rows(text)
            self.assertIn(said, str(e.exception))
        with self.assertRaises(KiwiError) as e:
            cli.import_rows("name\n" + "".join("p%d\n" % i for i in range(cli.IMPORT_MOST + 1)))
        self.assertIn("at most %d" % cli.IMPORT_MOST, str(e.exception))


class ImportScriptTest(unittest.TestCase):
    def test_runs_as_written_and_quotes_what_people_typed(self):
        people = cli.import_rows('name,display name,groups\nanna,"Anna \'$(touch /tmp/x)\' Berg",computers tech\nben,,admins\n')
        fake = ('#!/bin/sh\ncase "$1" in\n'
                ' create) [ "$2" = ben ] && exit 3; printf \'%s\\n\' "$3" >> "$D/display"; echo "{\\"name\\": \\"$2\\", \\"link\\": \\"https://id/reset?t=$2\\"}" ;;\n'
                ' member) [ "$2" = tech ] && exit 1; echo "$2 $3 $4" >> "$D/members" ;;\nesac\n')
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + "/home/kiwi/docker/kiwi")
            with open(d + "/home/kiwi/docker/kiwi/accounts.sh", "w") as f:
                f.write(fake)
            script = cli.import_script(people).replace("/home/*/docker", d + "/home/*/docker").replace("/var/home/*/docker", d + "/none/*/docker")
            out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env={"D": d, "PATH": "/usr/bin:/bin"}).stdout
            self.assertEqual(open(d + "/display").read(), "Anna '$(touch /tmp/x)' Berg\n")
            self.assertEqual(open(d + "/members").read().split("\n"), ["computers anna on", "admins ben on", ""])
        got = cli.import_answer(people, out)
        self.assertEqual(got, [{"name": "anna", "groups": ["computers"], "link": "https://id/reset?t=anna", "failed": ["tech"]},
                               {"name": "ben", "groups": ["admins"], "exists": True}])
        json.dumps(got)
        self.assertEqual(cli.import_answer(people[:1], '{"name": "anna", "link": "", "used": ""}\n')[0]["error"],
                         "made without a link: Reset link makes one")
        self.assertEqual(cli.import_answer(people[:1], '{"name": "anna", "link": "", "used": "2027-01-04"}\n')[0]["used"], "2027-01-04")


class RoleTest(unittest.TestCase):
    def test_a_group_that_does_not_take_it_does_not_hide_the_others(self):
        from kiwiserver import may
        answers = {"members": '{"group": "admins", "members": ["ben"]}', "admins": '{"group": "admins", "member": "off"}',
                   "operators": '{"group": "operators", "member": "on"}', "viewers": '{"group": "viewers", "member": "off"}'}
        self.assertEqual(sorted(may.GROUPS), ["admins", "operators", "viewers"])
        with mock.patch.object(cli.remote, "reach", lambda h, ssh: "t"):
            for lost in ("", "viewers", "admins"):
                with mock.patch.object(cli.remote, "run", lambda t, s: "\n".join(v for k, v in answers.items() if k != lost).encode()):
                    got = cli.accounts_role(None, None, ["ben", "operator"])
                self.assertEqual((got["groups"], got["was_admin"], got.get("error")), (
                    ["operators"], lost != "admins", "ben may still be in %s: the accounts did not take that change. Choose the role again" % lost if lost else None))


class ImportPlacesTest(unittest.TestCase):
    """The page's and Kiwi Server's Import CSV (Accounts ⋮), and what it shows afterwards: each link once."""

    def test_the_form_and_the_result(self):
        from kiwiserver import ui
        form = ui.account_import_place()["parts"][0]
        self.assertEqual((form["do"], form["fields"][0]["name"], form["fields"][0]["file"]), ("account-import", "csv", True))
        self.assertIn({"label": "Import CSV…", "line": "Many accounts at once, with groups", "do": "accounts:import"},
                      ui.accounts({"available": True, "people": []})["menu"])

    def test_no_answer_is_not_no_accounts(self):
        """The accounts did not answer: nobody knows whether there are any, and an admin took the line for a loss."""
        from kiwiserver import ui
        for error, rows in (("", ["No accounts yet"]), ("The accounts did not answer.", [])):
            group = next(p for p in ui.accounts({"available": True, "people": [], "error": error})["parts"] if p.get("title") == "Accounts")
            self.assertEqual([r["title"] for r in group["rows"]], rows)
            self.assertEqual([b["label"] for b in group["buttons"]], ["Invite code…", "New account…"])
        got = ui.account_imported_place([{"name": "jonas", "groups": ["computers"], "link": "https://id/reset?t=J"},
                                         {"name": "anna", "groups": ["computers"], "exists": True},
                                         {"name": "lena", "groups": [], "link": "https://id/reset?t=L", "failed": ["tech"]}])
        self.assertEqual((got["title"], got["sub"]), ("Imported", "2 new, 1 existing"))
        titles = [g["title"] for g in got["parts"]]
        self.assertEqual(titles, ["Reset links", "Failed", "Existing"])
        links = got["parts"][0]
        self.assertTrue(links["once"])
        self.assertEqual([r["buttons"][0]["do"] for r in links["rows"]], ["copy:https://id/reset?t=J", "copy:https://id/reset?t=L"])
        # a deleted account had the name: Forgejo and Immich keep it for that person
        got = ui.account_imported_place([{"name": "jonas", "groups": [], "link": "https://id/reset?t=J", "used": "2026-12-22"},
                                         {"name": "lena", "groups": [], "link": "https://id/reset?t=L", "used": ""}])
        self.assertEqual([(g["title"], [r["title"] for r in g["rows"]]) for g in got["parts"]],
                         [("Reset links", ["jonas", "lena"]), ("Names in use before", ["jonas"])])
        self.assertLessEqual(len(ui.used_text("2026-12-22")), 140)


class ImportAppTest(unittest.TestCase):
    """Kiwi Server's form and result, with stand-ins for GTK."""

    def setUp(self):
        from kiwiserver import ui
        from test_app_changes import gui_part
        self.gtk, self.adw = mock.Mock(), mock.Mock(ApplicationWindow=object, ExpanderRow=type)
        self.gtk.Button.side_effect = lambda **kw: mock.Mock(**kw)
        ns = gui_part("Window", "AccountsDialog", ns={"Gtk": self.gtk, "Adw": self.adw, "GLib": mock.Mock(Error=OSError),
                      "Area": object, "OffboardPages": type("Pages", (), {}), "Column": mock.Mock(), "uimod": ui, "CLASSIC_UI": False, "DOCS": "",
                      "info_button": mock.Mock(), "enter_does": mock.Mock()})
        self.win = object.__new__(ns["Window"])
        self.win.current_scope, self.win.doc = ":accounts", mock.Mock(data={})
        self.win.toast, self.win.get_clipboard = mock.Mock(), mock.Mock()
        self.accounts = object.__new__(ns["AccountsDialog"])
        self.accounts.win, self.accounts.push, self.accounts.load = self.win, mock.Mock(), mock.Mock()
        self.accounts.handlers = {"account-import": mock.Mock()}

    def emit(self, widget, signal):
        name, callback = widget.connect.call_args.args
        self.assertEqual(name, signal)
        callback(widget)

    def test_tell_for_one_link(self):
        self.accounts.act = mock.Mock()
        self.accounts.unreachable = ["bert"]
        for on in (False, True):
            self.accounts.reset_link("bert")
            switch = self.adw.SwitchRow
            self.assertEqual((switch.call_args.kwargs["title"], switch.call_args.kwargs["active"]), ("Tell the person", True))
            self.assertEqual(switch.call_args.kwargs["subtitle"], "We cannot reach this person.")
            switch.return_value.get_active.return_value = on
            self.accounts.act.assert_not_called()
            self.emit(self.adw.PreferencesGroup.return_value.add.call_args.args[0], "clicked")
            self.assertEqual(self.accounts.act.call_args.args[0], ["link", "bert"] + ([] if on else ["--no-tell"]))
            self.accounts.act.reset_mock()

    def test_without_a_control_node(self):
        self.accounts.unreachable = None
        self.accounts.reset_link("bert")
        self.assertEqual(self.adw.SwitchRow.call_args.kwargs["subtitle"], "We cannot reach this person.")

    def test_link_warning_is_visible(self):
        dialog = mock.Mock()
        with mock.patch.dict(self.accounts.after.__globals__, TextDialog=dialog, told=told):
            self.accounts.after(0, '{"link":"once"}', "warning: We could not tell the person.", "The reset link is ready.",
                                ("Reset link", "link", "It works once within a day."))
        self.assertIn("We could not tell the person.", dialog.call_args.args[1])
        self.assertIn("once", dialog.call_args.args[1])

    def test_reset_links_until_back(self):
        link = "https://id/reset?t=J"
        self.accounts.imported(0, json.dumps({"people": [{"name": "jonas", "link": link}]}), "")
        self.adw.ActionRow.assert_called_once_with(title="jonas", subtitle=link, use_markup=False, title_lines=0, subtitle_lines=0)
        row = self.adw.PreferencesGroup.return_value.add.call_args.args[0]
        row.set_subtitle_selectable.assert_called_once_with(True)
        self.emit(row.add_suffix.call_args.args[0], "clicked")
        self.win.get_clipboard.return_value.set.assert_called_once_with(link)
        self.assertNotIn(link, str(self.win.toast.call_args_list))
        self.accounts.load.assert_not_called()
        self.emit(self.accounts.push.call_args.args[0], "hidden")
        self.accounts.load.assert_called_once_with()

    def test_file_fills_the_csv_field(self):
        buf = self.gtk.TextView.return_value.get_buffer.return_value
        buf.set_text.side_effect = lambda text: setattr(buf.props, "text", text)
        self.accounts.sub("import")
        row = self.adw.ActionRow.return_value
        row.add_suffix.assert_called_once()
        self.emit(row.add_suffix.call_args.args[0], "clicked")
        dlg = self.gtk.FileDialog.return_value
        file = dlg.open_finish.return_value
        text = "name,display name\nanna,Anna Berg\ncarl,Carl Öz\n"
        file.load_contents_finish.return_value = True, text.encode("utf-8-sig"), None
        dlg.open.call_args.args[2](dlg, None)
        file.load_contents_async.call_args.args[1](file, None)
        self.assertEqual(buf.props.text, text)
        send = self.accounts.handlers["account-import"]
        send.assert_not_called()
        buf.props.text += "ben,Ben\n"
        self.emit(self.adw.PreferencesGroup.return_value.add.call_args.args[0], "clicked")
        send.assert_called_once_with("", {"csv": text + "ben,Ben\n"})


if __name__ == "__main__":
    unittest.main()
