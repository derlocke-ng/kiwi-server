"""Run both forms of accounts.sh against a stand-in for the Kanidm container."""
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

import jinja2


class Kanidm:
    def __init__(self, path, internal):
        self.path = path
        rt = path / "rt"
        rt.write_text(r"""#!/bin/sh
for last do :; done
cd "${0%/*}"
case "$*" in
    *recover-account*) echo "new_password: test," ;;
    *"kanidm login") ;;
    *"person get anna") echo "name: anna"; echo "uuid: aaaaaaaa-1111-4111-8111-111111111111" ;;
    *"person get ben") echo "name: ben" ;;
    *"person validity expire-at ben "*) ;;
    *"person validity expire-at anna "*) ;;
    *"person delete anna") echo deleted ;;
    *"system oauth2 list -o json")
        printf '['
        comma=''
        for file in *-*; do
            [ -f "$file" ] || continue
            printf '%s{"name":["%s"],"secret":["private"]}' "$comma" "$file"
            comma=,
        done
        echo ']' ;;
    *"system oauth2 create "*)
        while [ "$1" != create ]; do shift; done
        [ ! -e "$2" ] || exit 1
        echo "private-oauth-$$" > "$2"
        echo Success ;;
    *"system oauth2 update-"*|*"system oauth2 add-redirect-url "*|*"system oauth2 disable-consent-prompt "*) echo Success ;;
    *"group get "*) echo "name: $last" ;;
    *"system oauth2 show-basic-secret "*) cat "$last" ;;
    *"system oauth2 get "*)
        [ ! -e down ] || { echo private >&2; exit 1; }
        if [ -e "$last" ]; then echo "name: $last"; echo private
        else echo "No matching entries"; fi ;;
    *"system oauth2 delete "*)
        echo private >&2
        [ -e refuse ] || rm "$last" ;;
    *) exit 1 ;;
esac
""")
        rt.chmod(0o700)
        source = Path(__file__).resolve().parents[1] / "modules/accounts/accounts.sh.j2"
        self.script = path / "accounts.sh"
        self.script.write_text(jinja2.Template(source.read_text()).render(
            internal=internal, runtime=rt, docker_dir=path, container_prefix="kn",
            part="accounts" if internal else "accounts-public", id_host="id.id1.kiwi" if internal else "id.example.org"))
        mark = path / ("kn-accounts" if internal else "kn-accounts-public") / "data/.kiwi-policy"
        mark.parent.mkdir(parents=True)
        mark.write_text(re.search('^policy="(.*)"', self.script.read_text(), re.M)[1])

    def call(self, *args, data=None):
        return subprocess.run(["sh", self.script, *args], text=True, capture_output=True, input=data,
                              env=dict(os.environ, KIWI_ACCOUNTS_LOCK="1", KIWI_CHECK_CLIENT="1" if data is not None else ""))


class TestOauthScript(unittest.TestCase):
    def test_access_changes_report_the_id_they_changed(self):
        for internal in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                k = Kanidm(Path(tmp), internal)
                for op in ("disable", "enable", "delete"):
                    result = k.call(op, "anna")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout).get("id"), "aaaaaaaa-1111-4111-8111-111111111111")
                    self.assertNotEqual(k.call(op, "ben").returncode, 0)

    def test_names_only_and_a_replacement_is_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            k = Kanidm(Path(tmp), True)
            client = Path(tmp) / "git-lime"
            client.write_text("private")
            self.assertEqual(json.loads(k.call("oauth-list").stdout), ["git-lime"])
            for secret in ("", "before", "private"):
                result = k.call("oauth-delete", client.name, data=secret + "\n")
                self.assertNotIn("private", result.stderr + result.stdout)
                self.assertEqual(client.exists(), secret != "private")
                self.assertEqual(result.returncode == 0, bool(secret))
                if secret == "before":
                    self.assertEqual(json.loads(result.stdout), dict(client=client.name, deleted=False, kept=True))

    def test_the_secret_is_read_as_connect_reads_it(self):
        """Blank lines around it are no other secret, and Kanidm's own words with a good end are no answer: asked again later."""
        with tempfile.TemporaryDirectory() as tmp:
            k = Kanidm(Path(tmp), True)
            client = Path(tmp) / "git-lime"
            for text, rc, kept in (("connection refused: https://id\n", 4, None), ("\n\n", 4, None), ("No secret configured\n", 0, True),
                                   ("someoneelse\n", 0, True), ("\n  ours \n\n", 0, None)):
                client.write_text(text)
                r = subprocess.run(["sh", str(k.script), "oauth-delete", "git-lime"], input="ours\n", text=True, capture_output=True,
                                   env=dict(os.environ, KIWI_CHECK_CLIENT="1"))
                self.assertEqual(r.returncode, rc, text + r.stderr)
                self.assertEqual(json.loads(r.stdout).get("kept") if r.stdout else None, kept, text)
                self.assertEqual(client.exists(), rc != 0 or bool(kept), text)

    def test_a_client_that_is_there_is_taken_with_its_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            k = Kanidm(Path(tmp), True)
            (Path(tmp) / "git-lime").write_text("before")
            r = k.call("oauth", "git-lime", "Git", "https://git.lime", "https://git.lime/back")
            self.assertEqual(json.loads(r.stdout.splitlines()[-1])["secret"], "before", r.stderr)

    def test_oauth_delete(self):
        for internal in (True, False):
            with self.subTest(internal=internal), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                k = Kanidm(path, internal)
                client = "git-lime_2"
                for name in (client, client + "a", "kiwi-display-name", "kiwi-signup"):
                    (path / name).touch()
                for bad in ("", "a", "A2", "a" * 33, "--help", "bad.name", "ab\ncd", "kiwi-display-name",
                            "kiwi-signup", "idm_admin", "system_test", "domain_admins", "admin"):
                    self.assertEqual(k.call("oauth-delete", bad).returncode, 2, bad)
                for fault in ("down", "refuse"):
                    (path / fault).touch()
                    result = k.call("oauth-delete", client)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("private", result.stderr + result.stdout)
                    (path / fault).unlink()
                for deleted in (True, False):
                    result = k.call("oauth-delete", client)
                    self.assertEqual((result.returncode, result.stderr), (0, ""))
                    self.assertEqual(len(result.stdout.splitlines()), 1)
                    self.assertEqual(json.loads(result.stdout), dict(client=client, deleted=deleted))
                    self.assertFalse((path / client).exists())
                for name in (client + "a", "kiwi-signup", "kiwi-display-name"):
                    self.assertTrue((path / name).exists())
