"""People from a CSV file (backlog 186, B1): `kiwi-server accounts NETWORK import FILE`, POST /api/accounts {op: import}."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import cli  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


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



class ImportPlacesTest(unittest.TestCase):
    """The page's and Kiwi Server's Import CSV (Accounts ⋮), and what it shows afterwards: each link once."""

    def test_the_form_and_the_result(self):
        from kiwiserver import ui
        form = ui.account_import_place()["parts"][0]
        self.assertEqual((form["do"], form["fields"][0]["name"], form["fields"][0]["file"]), ("account-import", "csv", True))
        self.assertIn({"label": "Import CSV…", "line": "Many accounts at once, with groups", "do": "accounts:import"},
                      ui.accounts({"available": True, "people": []})["menu"])
        got = ui.account_imported_place([{"name": "jonas", "groups": ["computers"], "link": "https://id/reset?t=J"},
                                         {"name": "anna", "groups": ["computers"], "exists": True},
                                         {"name": "lena", "groups": [], "link": "https://id/reset?t=L", "failed": ["tech"]}])
        self.assertEqual((got["title"], got["sub"]), ("Imported", "2 new, 1 existing"))
        titles = [g["title"] for g in got["parts"]]
        self.assertEqual(titles, ["Reset links", "Failed", "Existing"])
        links = got["parts"][0]
        self.assertTrue(links["once"])
        self.assertEqual([r["buttons"][0]["do"] for r in links["rows"]], ["copy:https://id/reset?t=J", "copy:https://id/reset?t=L"])
        # a deleted account had the name: Nextcloud opens the earlier person's files for it
        got = ui.account_imported_place([{"name": "jonas", "groups": [], "link": "https://id/reset?t=J", "used": "2026-12-22"},
                                         {"name": "lena", "groups": [], "link": "https://id/reset?t=L", "used": ""}])
        self.assertEqual([(g["title"], [r["title"] for r in g["rows"]]) for g in got["parts"]],
                         [("Reset links", ["jonas", "lena"]), ("Names in use before", ["jonas"])])
        self.assertLessEqual(len(ui.used_text("2026-12-22")), 140)


if __name__ == "__main__":
    unittest.main()
