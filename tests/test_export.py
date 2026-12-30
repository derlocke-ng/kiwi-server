"""A person's data as one encrypted file (export.py): the password, the parts found for a made-up
person on stand-in machines (test_erase's stand-ins for the container tool and accounts.sh, the
scripts run for real with `sh`), the README, and the AES-256 zip itself. The zip's tests need
pyzipper: the control image has it from this change on, and until that image is published they
skip there; everything before the zip runs without it."""
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
from kiwiserver import export as exportmod, util          # noqa: E402
from kiwiserver.util import KiwiError               # noqa: E402
from test_erase import ACCOUNTS_SH, BEFORE, DORA, FAKE_CURL, FAKE_RT, forgejo         # noqa: E402

try:
    import pyzipper
except ImportError:
    pyzipper = None

WHEN = 1797250800.0         # 2026-12-14 12:20 UTC
WORDS = "made-up words of a made-up person"


class ExportBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-export-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = os.path.join(self.tmp, "machine")
        os.makedirs(os.path.join(self.state, "bin"))
        self.rt, self.sh = os.path.join(self.state, "rt"), os.path.join(self.state, "accounts.sh")
        for path, text in ((self.rt, FAKE_RT), (self.sh, ACCOUNTS_SH), (os.path.join(self.state, "bin", "curl"), FAKE_CURL)):
            with open(path, "w") as fh:
                fh.write(text.replace("@PY@", sys.executable))
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        # (Nextcloud and Immich on lychee and Paperless on quince run and do not know dora: their own data is TestCloud's,
        # TestImmich's and TestPaperless's)
        self.parts = {"running": ["kn-signup", "nextcloud-aio-nextcloud", "kn-immich-db", "kn-paperless"], "cloud": {}, "paperless": [], "immich": {}, "git": [],
                      "xmpp": {}}
        self.people = [{"name": ["dora"], "uuid": [DORA], "displayname": ["Dora"], "mail": ["dora@id.lychee.kiwi"],
                        "memberof": ["admins@id.lychee.kiwi", "idm_all_persons@id.lychee.kiwi", "admins@id.lychee.kiwi"]},
                       {"name": ["emil"], "displayname": ["Emil"], "memberof": ["games@id.lychee.kiwi"]}]
        self.signup = {"kn-signup": [
            {"digest": "d" * 64, "hint": "q7k2", "name": "dora", "why": WORDS, "at": WHEN - 86400, "state": "accepted",
             "link": "https://id.lychee.kiwi/ui/reset?token=SECRETTOKEN", "link_until": WHEN, "page": "", "answered": WHEN - 3600},
            {"digest": "e" * 64, "hint": "x9m3", "name": "emil", "why": "someone else entirely", "at": WHEN, "state": "waiting",
             "link": "", "link_until": 0, "page": ""}]}
        self.audit = os.path.join(self.tmp, "control", "audit.jsonl")
        os.makedirs(os.path.dirname(self.audit))
        lines = [{"time": "2026-12-01T10:00:00+0000", "user": "admin", "what": "login", "address": "10.0.0.2"},
                 {"time": "2026-12-01T10:01:00+0000", "user": "admin", "what": "accounts: create", "name": "dora"},
                 {"time": "2026-12-01T10:02:00+0000", "user": "admin", "what": "accounts: member", "name": "admins dora on"},
                 {"time": "2026-12-02T08:00:00+0000", "user": "account:dora", "what": "login", "address": "10.0.0.7"},
                 {"time": "2026-12-02T09:00:00+0000", "user": "admin", "what": "accounts: create", "name": "dorabelle"},
                 {"time": "2026-12-02T09:01:00+0000", "user": "account:emil", "what": "login", "address": "10.0.0.9"},
                 {"time": "2026-12-03T09:00:00+0000", "user": "admin", "what": "erase", "name": "emil", "chosen": []}]
        with open(self.audit, "w") as fh:
            for n, line in enumerate(lines):
                fh.write(json.dumps(dict(line, prev="%064x" % n, mac="%064x" % (n + 100))) + "\n")
            fh.write('{"time": "2026-12-04T00:00:00+0000", "user": "acc')          # cut off by a power cut
        self.scripts = []
        self.save()

    def save(self):
        for name, data in (("parts.json", self.parts), ("people.json", self.people)):
            with open(os.path.join(self.state, name), "w") as fh:
                json.dump(data, fh)
        for c, reqs in self.signup.items():
            with open(os.path.join(self.state, c + "-signup.json"), "w") as fh:
                json.dump({"invites": [], "requests": reqs, "asked": {}}, fh)

    def run_here(self, tgt, script, data=None, timeout=None):
        """remote.run, but here: the script as the machine would run it, accounts.sh where the stand-in is."""
        self.scripts.append((tgt, script))
        script = script.replace("/home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh", self.sh)
        r = subprocess.run(["sh", "-c", script], input=data, capture_output=True, env=dict(os.environ, FAKE_STATE=self.state))
        if r.returncode:
            raise KiwiError("%s: %s" % (tgt, (r.stderr.decode().strip().splitlines() or ["failed"])[-1]))
        return r.stdout

    def machines(self):
        def host(name, modules):
            return types.SimpleNamespace(name=name, hostname="%s.kiwi" % name, modules=modules,
                                         module_settings={"accounts": {}}, role_settings={"runtime": self.rt})
        from kiwiserver import erase as erasemod
        acc = host("lychee", ["accounts", "cloud", "immich", "xmpp"])
        ms = [erasemod.machine(h, "kn", acc) for h in (acc, host("quince", ["backup-server", "paperless"]))]
        return ms, ms[0]

    def known(self, *ids, **names):
        """The machines as they are once the accounts said the ids: (id, until) each, dora's alone without."""
        ms, _acc = self.machines()
        return [dict(m, ids=[{"id": i, "until": u} for i, u in ids or ((DORA, ""),)], names=names) for m in ms]

    def collect(self, name="dora", audit=True, **kw):
        ms, acc = self.machines()
        said = kw.pop("said", [])
        return exportmod.collect(ms, acc, name, audit=("kiwi2", self.audit if audit else None), run=self.run_here,
                                 reach=lambda h, o=None: "core@" + h.name, say=said.append, **kw)

    def machine_files(self):
        """Every file of the stand-in machine but the stand-in's own call log."""
        return sorted(os.path.relpath(os.path.join(d, f), self.state) for d, _s, fs in os.walk(self.state) for f in fs
                      if f != "calls.log")


class TestPassword(unittest.TestCase):
    def test_four_groups_of_five_on_german_and_us_keyboards(self):
        seen = {exportmod.password() for _ in range(300)}
        self.assertEqual(len(seen), 300)                    # never twice
        for pw in seen:
            self.assertRegex(pw, exportmod.PASSWORD)
            self.assertEqual([len(g) for g in pw.split(".")], [5] * 4)
        used = set("".join(seen).replace(".", ""))
        self.assertLessEqual(used, set(util.PASSWORD_ALPHABET))
        self.assertGreater(len(used), 20)                   # the whole alphabet comes up
        for c in "0O1lIiYyZzo":                             # mistaken for another, or swapped on German keyboards
            self.assertNotIn(c, util.PASSWORD_ALPHABET)
        self.assertTrue(util.PASSWORD_ALPHABET.isalnum() and util.PASSWORD_ALPHABET == util.PASSWORD_ALPHABET.lower())
        self.assertGreater(20 * __import__("math").log2(len(util.PASSWORD_ALPHABET)), 96)       # bits

    def test_it_is_made_with_secrets(self):
        with mock.patch.object(util.secrets, "choice", side_effect=lambda s: s[0]) as choice:
            self.assertEqual(exportmod.password(), "aaaaa.aaaaa.aaaaa.aaaaa")
        self.assertEqual(choice.call_count, 20)
        self.assertEqual(util.PASSWORD_ALPHABET, "abcdefghjkmnpqrstuvwx23456789")

    def test_only_the_two_export_password_forms_are_accepted(self):
        old = "abcd-efgh-jkmn-pqrs-2345"
        new = "h7kqd.m3xwp.4rtnc.bv9ue"
        self.assertIsNone(re.fullmatch(util.TYPED_PASSWORD, old))
        self.assertTrue(re.fullmatch(util.TYPED_PASSWORD, new))
        for pw in old, new:
            self.assertTrue(exportmod.PASSWORD.match(pw))
        for bad in (new + "\n", new.replace(".", "-"), new.replace(".", "x"), new.replace("h", "i"), new[:-1],
                    "aaaa-aaaa-aaaa-aaaa", "aaaa-aaaa-aaaa-aaaa-aaa0", "AAAA-aaaa-aaaa-aaaa-aaaa", "aaaa aaaa aaaa aaaa aaaa",
                    "aaaa-aaaa-aaaa-aaaa-aaaa\n"):
            self.assertIsNone(exportmod.PASSWORD.match(bad), bad)


class TestCollect(ExportBase):
    def test_the_accounts_app_need_not_be_on_the_first_machine(self):
        ms, acc = self.machines()
        with mock.patch.object(self, "machines", return_value=(ms[::-1], acc)):
            row = next(p for p in self.collect(only=["accounts@lychee"])["parts"] if p["part"] == "accounts")
        self.assertEqual((row["machine"], row["found"]), ("lychee", True))
        self.assertEqual([t for t, _s in self.scripts], ["core@lychee", "core@lychee"])

    def test_a_network_without_accounts_has_no_accounts_or_signup_part(self):
        ms, _acc = self.machines()
        with mock.patch.object(self, "machines", return_value=(ms[1:], None)):
            got = self.collect(only=[])
        self.assertEqual([p["key"] for p in got["parts"]], ["paperless@quince", "audit@kiwi2"])
        self.assertEqual(self.scripts, [])

    def test_only_a_known_part_can_be_asked_or_its_answer_taken(self):
        m = self.known()[0]
        with self.assertRaisesRegex(KiwiError, "is not exported here"):
            exportmod.export_script("other", m, "dora")
        with self.assertRaisesRegex(KiwiError, "is not exported here"):
            exportmod.read_part("other", "KIWI-END", "dora", m)

    def test_an_incomplete_or_unreadable_answer_is_no_proof_they_are_unknown(self):
        m = self.known()[0]
        for part, answer, why in (("accounts", "KIWI-LIST " + json.dumps(self.people), "did not answer"),
                                  ("accounts", "KIWI-END", "did not answer"),
                                  ("accounts", "KIWI-LIST [\nKIWI-END", "could not be read"),
                                  ("signup", "", "did not answer"),
                                  ("signup", "KIWI-REQUESTS [", "could not be read")):
            with self.subTest(part=part, answer=answer), self.assertRaisesRegex(KiwiError, why):
                exportmod.read_part(part, answer, "dora", m)

    def test_an_empty_account_list_after_the_id_lookup_is_a_failure(self):
        with self.assertRaisesRegex(KiwiError, "listed nobody"):
            exportmod.read_part("accounts", "KIWI-LIST []\nKIWI-END", "dora", self.known()[0])

    def test_an_unrelated_non_record_does_not_hide_the_matching_account(self):
        answer = "KIWI-LIST %s\nKIWI-END" % json.dumps([None, self.people[0]])
        row = exportmod.read_part("accounts", answer, "dora", self.known()[0])
        self.assertEqual(json.loads(dict(row["files"])["account.json"])["uuid"], [DORA])

    def test_no_audit_part_without_a_control_node(self):
        ms = self.known()
        got = exportmod.collect(ms, ms[0], "dora", only=[], audit=None, run=self.run_here)
        self.assertNotIn("audit", [p["part"] for p in got["parts"]])
        self.assertEqual(self.scripts, [])

    def test_the_parts_found_for_a_person(self):
        said = []
        got = self.collect(said=said)
        rows = {p["key"]: p for p in got["parts"]}
        self.assertEqual(list(rows), ["accounts@lychee", "signup@lychee", "cloud@lychee", "immich@lychee", "xmpp@lychee",
                                      "paperless@quince", "audit@kiwi2"])
        for k in ("cloud@lychee", "immich@lychee", "xmpp@lychee", "paperless@quince"):
            self.assertEqual((rows[k]["found"], rows[k]["error"]), (False, ""), k)          # asked: not there
            rows.pop(k)
        self.assertTrue(all(p["found"] and not p["error"] and not p["left"] for p in rows.values()))
        files = {k: dict(p["files"]) for k, p in rows.items()}
        self.assertEqual(json.loads(files["accounts@lychee"]["account.json"]), self.people[0])      # theirs, nobody else's
        self.assertEqual(json.loads(files["accounts@lychee"]["groups.json"]),
                         ["admins@id.lychee.kiwi", "idm_all_persons@id.lychee.kiwi"])
        asked = json.loads(files["signup@lychee"]["requests.json"])
        self.assertEqual(asked, [{"name": "dora", "why": WORDS, "state": "accepted", "at": "2026-12-13 12:20 UTC",
                                  "answered": "2026-12-14 11:20 UTC"}])
        # the link that sets their password and the digest of their code stay on the page
        self.assertNotIn("SECRETTOKEN", files["signup@lychee"]["requests.json"].decode())
        self.assertNotIn("d" * 64, files["signup@lychee"]["requests.json"].decode())
        lines = [json.loads(x) for x in files["audit@kiwi2"]["audit.jsonl"].decode().splitlines()]
        self.assertEqual([(x["user"], x["what"], x.get("name")) for x in lines],
                         [("admin", "accounts: create", "dora"), ("admin", "accounts: member", "admins dora on"),
                          ("account:dora", "login", None)])
        self.assertFalse([x for x in lines if "prev" in x or "mac" in x])          # the chain is the log's, not theirs
        self.assertEqual(got["later"], [])                                         # (no passwords app here)
        self.assertEqual([t for t, _s in self.scripts], ["core@lychee"] * 6 + ["core@quince"])   # their id, then one look per part
        self.assertIn("Accounts (Kanidm) on lychee: their account, 2 groups", said)
        self.assertIn("Sign-up page on lychee: 1 request", said)
        self.assertIn("Audit log of the control node on kiwi2: 3 lines", said)
        self.assertNotIn(WORDS, " ".join(said))                                     # what they keep is not said

    def test_kanidms_entries_with_their_attributes_apart(self):
        self.people = [{"attrs": p} for p in self.people]
        self.save()
        got = {p["key"]: p for p in self.collect()["parts"]}["accounts@lychee"]
        self.assertEqual(json.loads(dict(got["files"])["account.json"])["displayname"], ["Dora"])

    def test_someone_the_parts_do_not_know(self):
        got = self.collect(name="zora")
        self.assertEqual([(p["key"], p["found"], p["files"], p["error"]) for p in got["parts"]],
                         [("accounts@lychee", False, [], ""), ("signup@lychee", False, [], ""), ("cloud@lychee", False, [], ""),
                          ("immich@lychee", False, [], ""), ("xmpp@lychee", False, [], ""), ("paperless@quince", False, [], ""),
                          ("audit@kiwi2", False, [], "")])
        with mock.patch.object(exportmod, "pyzipper_module", lambda: None):
            out = os.path.join(self.tmp, "zora.zip")
            ms, acc = self.machines()
            with self.assertRaisesRegex(KiwiError, "nothing here keeps anything of zora: no file was made"):
                exportmod.export(ms, acc, "zora", out, exportmod.password(), audit=("kiwi2", self.audit),
                                 run=self.run_here, reach=lambda h, o=None: h.name, say=lambda s: None)
            self.assertFalse(os.path.exists(out))

    def test_a_part_that_fails_is_said_and_the_rest_taken(self):
        self.parts["running"], self.parts["stopped"] = [], ["kn-signup"]
        self.save()
        said = []
        rows = {p["key"]: p for p in self.collect(said=said)["parts"]}
        self.assertEqual(rows["signup@lychee"]["error"], "Sign-up page does not run there")
        self.assertTrue(rows["accounts@lychee"]["found"])
        self.assertIn("Sign-up page on lychee: not taken: Sign-up page does not run there", said)
        # no sign-up page at all: nothing there, not a failure
        self.parts["stopped"] = []
        self.save()
        rows = {p["key"]: p for p in self.collect()["parts"]}
        self.assertEqual((rows["signup@lychee"]["found"], rows["signup@lychee"]["error"]), (False, ""))
        # the accounts app answers with nobody: not known, so a failure, never "no account"
        self.people = []
        self.save()
        rows = {p["key"]: p for p in self.collect()["parts"]}
        self.assertIn("listed nobody", rows["accounts@lychee"]["error"])

    def test_only_the_parts_chosen_are_asked(self):
        got = self.collect(only=["signup@lychee"])
        rows = {p["key"]: p for p in got["parts"]}
        self.assertEqual((rows["accounts@lychee"]["left"], rows["audit@kiwi2"]["left"]), ("not chosen", "not chosen"))
        self.assertEqual(len(self.scripts), 2)                                # (the ids first)
        self.assertIn("' show || exit 1", self.scripts[1][1])
        for only, why in ((["cloud@quince"], "none of what this export takes"), (["cloud"], "not an app on a machine")):
            with self.assertRaisesRegex(KiwiError, why):
                self.collect(only=only)
        with self.assertRaisesRegex(KiwiError, "lowercase"):
            self.collect(name="Dora;id")

    def test_away_from_the_control_node_its_audit_log_is_said_not_taken(self):
        said = []
        got = self.collect(audit=False, said=said)
        audit = {p["key"]: p for p in got["parts"]}["audit@kiwi2"]
        self.assertEqual((audit["files"], audit["left"]),
                         ([], "it is on the control node kiwi2; this file was made on another computer"))
        self.assertIn("Audit log of the control node on kiwi2: not here, it is on the control node", said)
        self.assertIn("- Audit log of the control node on kiwi2: it is on the control node kiwi2; this file was made "
                      "on another computer.", exportmod.readme(got, WHEN))

    def test_the_scripts_write_nothing_on_the_machine(self):
        before = self.machine_files()
        self.collect()
        self.assertEqual(self.machine_files(), before)
        for _t, script in self.scripts:
            script = script.replace(self.rt, "podman")
            self.assertNotIn("mktemp", script)
            # no output into a file (SQL's "<>" is a comparison, and so is a ">" in quoted code handed to an app)
            shell = re.sub(r"'[^']*'", "", script.replace("<>", ""))
            self.assertNotIn(">", re.sub(r"[12]?>(/dev/null|&[12])", "", shell))
            self.assertNotIn("/tmp", script)

    def test_the_readme_says_what_is_in_it_what_is_not_and_how_to_open_it(self):
        self.parts["running"], self.parts["stopped"] = [], ["kn-signup"]
        self.save()
        text = exportmod.readme(self.collect(), WHEN)
        self.assertTrue(text.startswith("The data of the account dora, taken 2026-12-14 12:20 UTC (kiwi-server "))
        self.assertIn("In it, a folder for each app:\n- accounts/: Accounts (Kanidm) on lychee: their account (account.json) "
                      "and its groups (groups.json)\n", text)
        self.assertIn("- audit/: Audit log of the control node on kiwi2: each line that names them (audit.jsonl)\n", text)
        self.assertIn("- Sign-up page on lychee: not taken: Sign-up page does not run there.\n", text)
        self.assertIn("- Passwords and passkeys: the accounts app keeps them so that nobody can read them", text)
        self.assertIn("- XMPP (ejabberd) on lychee: it keeps nothing of dora.\n", text)
        got = self.collect()
        got["later"] = [{"part": "vault", "label": "Passwords (Vaultwarden)", "machine": "quince"}]
        self.assertIn("- Passwords (Vaultwarden) on quince: encrypted end to end, so only they can export it (in the app: Tools, "
                      "Export vault)", exportmod.readme(got, WHEN))
        self.assertIn("- Documents (Paperless) on quince: not taken: Documents (Paperless) does not run there.\n", text)
        self.assertIn("7-Zip, WinRAR, Keka and The Unarchiver", text)
        self.assertIn("The tools built into Windows and macOS cannot.", text)
        self.assertLess(len(text.splitlines()), 20)
        self.assertEqual(exportmod.folder(WHEN), "kiwi-export-2026-12-14")

    def test_a_part_from_a_second_machine_is_numbered_and_the_readme_says_where_each_came_from(self):
        got = self.collect()
        second = dict(got["parts"][0], key="accounts@quince", machine="quince")
        got["parts"].insert(1, second)
        self.assertEqual(exportmod.folders(got["parts"]),
                         {"accounts@lychee": "accounts", "accounts@quince": "accounts-2", "signup@lychee": "signup",
                          "audit@kiwi2": "audit"})
        text = exportmod.readme(got, WHEN)
        self.assertIn("- accounts/: Accounts (Kanidm) on lychee: ", text)
        self.assertIn("- accounts-2/: Accounts (Kanidm) on quince: ", text)
        # a part with nothing to put in takes no number
        got["parts"][0] = dict(got["parts"][0], files=[])
        self.assertEqual(exportmod.folders(got["parts"])["accounts@quince"], "accounts")

    def test_without_pyzipper_it_says_so_before_any_machine_is_asked(self):
        ms, acc = self.machines()
        with mock.patch.dict(sys.modules, {"pyzipper": None}):
            for env, said in (({"KIWI_CONTROL_HOST": "kiwi2"}, "this kiwi-server lacks pyzipper: update the control node's image"),
                              ({}, "this kiwi-server lacks pyzipper, which makes the encrypted file")):
                with mock.patch.dict(os.environ, env):
                    if not env:
                        os.environ.pop("KIWI_CONTROL_HOST", None)
                    with self.assertRaisesRegex(KiwiError, said):
                        exportmod.export(ms, acc, "dora", os.path.join(self.tmp, "x.zip"), exportmod.password(),
                                         run=self.run_here, reach=lambda h, o=None: h.name)
        self.assertEqual(self.scripts, [])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "x.zip")))


class TestWhose(ExportBase):
    """Only what has the id of the account (erase.whose): what has no id goes in when it cannot be another's."""
    def test_when_the_ids_cannot_be_read_no_account_requests_or_log_are_taken(self):
        ms = self.known()
        for m in ms:
            m.update(ids=[], ids_error="accounts did not answer")
        keys = ["accounts@lychee", "signup@lychee", "audit@kiwi2"]
        with mock.patch.object(self, "machines", return_value=(ms, ms[0])):
            rows = {p["key"]: p for p in self.collect(only=keys)["parts"]}
        for k in keys:
            self.assertEqual(rows[k]["files"], [], k)
            self.assertIn("accounts did not answer", rows[k]["error"] or rows[k]["left"])
        self.assertEqual(self.scripts, [])

    def test_the_export_of_all_parts_leaves_an_unconfirmed_xmpp_address_out(self):
        self.parts["running"].append("kn-xmpp")
        self.parts["xmpp"]["kn-xmpp"] = {"vhosts": ["jabber.lychee.kiwi"], "at": ["dora@jabber.lychee.kiwi"]}
        self.save()
        row = next(p for p in self.collect()["parts"] if p["part"] == "xmpp")
        self.assertIn("may be somebody else's", row["left"])
        self.assertEqual(row["files"], [])
        self.assertFalse(any("get_roster" in s for _t, s in self.scripts))

    def test_a_missing_log_contributes_no_lines(self):
        os.unlink(self.audit)
        self.assertEqual(exportmod.audit_lines(self.audit, "dora"), [])

    def test_an_emergency_login_in_their_name_is_theirs(self):
        before = exportmod.audit_lines(self.audit, "dora")
        with open(self.audit, "a") as fh:
            for who in ("dora", "omar"):
                fh.write('\n{"time": "2026-12-29T09:00:00+0100", "user": "emergency (%s)", "what": "emergency login: the store was closed"}\n' % who)
        self.assertEqual(len(exportmod.audit_lines(self.audit, "dora")), len(before) + 1)

    def test_a_line_of_json_that_is_no_log_entry_is_left_out(self):
        before = exportmod.audit_lines(self.audit, "dora")
        with open(self.audit, "a") as fh:
            fh.write("\nnull\n")
        self.assertEqual(exportmod.audit_lines(self.audit, "dora"), before)

    def test_a_name_that_an_earlier_account_had(self):
        with open(os.path.join(self.state, "earlier.json"), "w") as fh:
            json.dump([{"until": "2026-12-01", "id": BEFORE}], fh)
        self.parts["cloud"] = {BEFORE: {"user_id": BEFORE}, "dora": {"user_id": "dora"}}
        self.save()
        rows = {p["key"]: p for p in self.collect()["parts"]}
        self.assertEqual((rows["cloud@lychee"]["found"], rows["cloud@lychee"]["left"]),
                         (False, "not taken: a user of its own with the same name, an earlier account of that name"))
        self.assertEqual((rows["signup@lychee"]["files"], rows["signup@lychee"]["left"]), ([], "not taken: several accounts had that name"))
        self.assertEqual(rows["audit@kiwi2"]["what"], "1 line")                     # hers only: after the earlier one's last day
        self.assertTrue(rows["accounts@lychee"]["found"])

    def test_a_request_that_waits_is_handed_to_nobody(self):
        """Dora is deleted, a newcomer asks for the name: their own words are not hers."""
        self.people = [p for p in self.people if p["name"] != ["dora"]]
        with open(os.path.join(self.state, "earlier.json"), "w") as fh:
            json.dump([{"until": "2026-12-01", "id": DORA}], fh)
        self.signup["kn-signup"][0]["state"] = "waiting"
        self.save()
        row = {p["key"]: p for p in self.collect()["parts"]}["signup@lychee"]
        self.assertEqual((row["found"], row["files"]), (False, []))

    def test_the_log_is_left_out_where_people_change_their_user_names(self):
        ms, acc = self.machines()
        acc["host"].module_settings["accounts"]["self_rename"] = True
        with mock.patch.object(self, "machines", lambda: (ms, acc)):
            row = {p["key"]: p for p in self.collect()["parts"]}["audit@kiwi2"]
        self.assertEqual((row["found"], row["files"]), (False, []))
        self.assertIn("may change their user name", row["left"])

    def test_the_log_begins_with_the_making_of_the_account(self):
        with open(self.audit, "a") as fh:
            fh.write("\n" + json.dumps({"time": "2026-12-05T10:00:00+0000", "user": "admin", "what": "accounts: create", "name": "dora Dora"}) + "\n")
        self.assertEqual([x["time"][:10] for x in exportmod.audit_lines(self.audit, "dora")], ["2026-12-05"])


@unittest.skipUnless(pyzipper, "pyzipper is not here (the control image has it from the release after 2.357.1 on)")
class TestArchive(ExportBase):
    def export(self, out, pw, **kw):
        ms, acc = self.machines()
        return exportmod.export(ms, acc, "dora", out, pw, audit=("kiwi2", self.audit), run=self.run_here,
                                reach=lambda h, o=None: h.name, say=lambda s: None, when=WHEN, **kw)

    def test_one_aes_256_zip_and_nothing_else_on_the_disk(self):
        pw = exportmod.password()
        outdir, scratch = os.path.join(self.tmp, "out"), os.path.join(self.tmp, "scratch")
        os.makedirs(outdir)
        os.makedirs(scratch)
        out = os.path.join(outdir, "dora.zip")
        machine = self.machine_files()
        with mock.patch.dict(os.environ, {"TMPDIR": scratch}), mock.patch.object(tempfile, "tempdir", None):
            done = self.export(out, pw)
        self.assertEqual(done, {"export": "dora", "exported": ["accounts@lychee", "signup@lychee", "audit@kiwi2"],
                                "empty": ["cloud@lychee", "immich@lychee", "xmpp@lychee", "paperless@quince"], "failed": [], "left": [],
                                "file": out})     # not there
        self.assertEqual(os.listdir(outdir), ["dora.zip"])                     # the zip alone: no half-written one beside it
        self.assertEqual(os.listdir(scratch), [])                              # nothing in the temporary folder
        self.assertEqual(self.machine_files(), machine)                        # nothing on the machine
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        top = "kiwi-export-2026-12-14/"
        names = ["README.txt", "accounts/account.json", "accounts/groups.json", "signup/requests.json", "audit/audit.jsonl"]
        with zipfile.ZipFile(out) as z:                                        # the standard library sees how it is made
            infos = z.infolist()
            self.assertEqual([i.filename for i in infos], [top + n for n in names])
            for i in infos:
                # the names are not encrypted: nothing of the person, nothing of the network in them
                for word in ("dora", "Dora", "lychee", "quince", "kiwi2", "@"):
                    self.assertNotIn(word, i.filename)
                self.assertTrue(i.flag_bits & 0x1, i.filename)                 # encrypted
                self.assertEqual(i.compress_type, 99)                          # WinZip AES
                at = i.extra.find(b"\x01\x99")
                self.assertGreaterEqual(at, 0)
                self.assertEqual(i.extra[at + 8], 3, i.filename)               # strength 3: AES-256
                self.assertEqual(i.date_time, (2026, 12, 14, 12, 20, 0))
            with self.assertRaises((RuntimeError, NotImplementedError)):
                z.read(infos[0])                                               # not without the password
        with open(out, "rb") as fh:
            raw = fh.read()
        for plain in (WORDS, "Dora", "10.0.0.7", "idm_all_persons", pw):
            self.assertNotIn(plain.encode(), raw)                              # their data and the password: not readable
        with pyzipper.AESZipFile(out) as z:
            z.setpassword(pw.encode())
            self.assertIn("The data of the account dora", z.read(top + "README.txt").decode())
            self.assertEqual(json.loads(z.read(top + "accounts/account.json")), self.people[0])
            self.assertIn(WORDS, z.read(top + "signup/requests.json").decode())
        with pyzipper.AESZipFile(out) as z:
            z.setpassword(exportmod.password().encode())
            with self.assertRaises(RuntimeError):
                z.read(top + "README.txt")

    def test_a_file_there_is_never_replaced(self):
        out = os.path.join(self.tmp, "dora.zip")
        with open(out, "w") as fh:
            fh.write("mine")
        with self.assertRaisesRegex(KiwiError, "is there already"):
            self.export(out, exportmod.password())
        with open(out) as fh:
            self.assertEqual(fh.read(), "mine")
        with self.assertRaisesRegex(KiwiError, "not a password"):
            self.export(os.path.join(self.tmp, "other.zip"), "hunter2")
        self.assertEqual(sorted(os.listdir(self.tmp)), ["control", "dora.zip", "machine"])

    def test_a_part_that_failed_is_named_in_the_file(self):
        self.parts["running"], self.parts["stopped"] = [], ["kn-signup"]
        self.save()
        out, pw = os.path.join(self.tmp, "dora.zip"), exportmod.password()
        done = self.export(out, pw, only=["accounts@lychee", "signup@lychee"])
        self.assertEqual((done["exported"], done["failed"], done["left"]),
                         (["accounts@lychee"], ["signup@lychee"], ["cloud@lychee", "immich@lychee", "xmpp@lychee", "paperless@quince",
                                                                   "audit@kiwi2"]))
        with pyzipper.AESZipFile(out) as z:
            z.setpassword(pw.encode())
            self.assertEqual(z.namelist(), ["kiwi-export-2026-12-14/README.txt", "kiwi-export-2026-12-14/accounts/account.json",
                                            "kiwi-export-2026-12-14/accounts/groups.json"])
            text = z.read("kiwi-export-2026-12-14/README.txt").decode()
        self.assertIn("- accounts/: Accounts (Kanidm) on lychee: their account", text)
        self.assertIn("- Sign-up page on lychee: not taken: Sign-up page does not run there.", text)
        self.assertIn("- Audit log of the control node on kiwi2: not chosen.", text)


TZ = "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"


def event(uid, summary):
    return ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Nextcloud//EN\r\n" + TZ +
            "BEGIN:VEVENT\r\nUID:%s\r\nSUMMARY:%s\r\nDTSTART;TZID=Europe/Berlin:20261223T100000\r\n"
            "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n" % (uid, summary))


class TestCloud(ExportBase):
    """Nextcloud's part (step 3): its details, each calendar and address book as one file, and the files as one tar written
    straight into its entry."""

    def setUp(self):
        super().setUp()
        self.dav = {"calendars": [{"name": "Work, home; more", "objects": [event("a1", WORDS), event("a2", "dentist")]},
                                  {"name": "empty", "objects": []}],
                    "addressbooks": [{"name": "Contacts", "cards": ["BEGIN:VCARD\nFN:Anna\nEND:VCARD\n", "BEGIN:VCARD\r\nFN:Ben\r\nEND:VCARD"]}]}
        self.dirs = {"files": 2048, "files_versions": 1}
        self.down, self.asked = False, []

    def run_cloud(self, tgt, script, data=None, timeout=None):
        self.asked.append(script)
        if self.down:
            return b"KIWI-DOWN\n"
        if "occ user:info" in script:
            return ('KIWI-USER %s {"user_id": "%s", "display_name": "Dora", "backend": "OIDC"}\nKIWI-END\n' % (DORA, DORA)).encode()
        return ("KIWI-DAV %s\n%sKIWI-END\n" % (json.dumps(self.dav), "".join("KIWI-DIR %s %d\n" % kv for kv in self.dirs.items()))).encode()

    def part(self, room=10 << 30):
        ms = self.known()
        return exportmod.cloud_part(ms[0], "dora", self.run_cloud, lambda h, o=None: "core@" + h.name, None, room)

    def test_when_the_second_answer_fails_the_details_alone_do_not_count(self):
        user = self.run_cloud("t", "occ user:info")
        for reply, why in ((b"KIWI-DOWN\n", "does not run there"), (b"KIWI-DAV {}\n", "did not say"),
                           (b"KIWI-END\n", "did not say"), (b"KIWI-DAV {\nKIWI-END\n", "could not be read")):
            with mock.patch.object(self, "run_cloud", side_effect=[user, reply]), self.assertRaisesRegex(KiwiError, why):
                self.part()

    def test_only_known_folders_with_a_size_call_for_a_tar(self):
        user = self.run_cloud("t", "occ user:info")
        for line in (b"KIWI-DIR other 100", b"KIWI-DIR files unknown", b"KIWI-DIR files", b"KIWI-DIR files 0"):
            reply = b"KIWI-DAV {}\n" + line + b"\nKIWI-END\n"
            with mock.patch.object(self, "run_cloud", side_effect=[user, reply]):
                self.assertEqual([f for f, _ in self.part(room=1)["files"]], ["user.json"], line)

    def test_the_calendar_title_stays_on_one_line(self):
        text = exportmod.ics("Work\r\nand\nhome", []).decode()
        self.assertIn("X-WR-CALNAME:Work and home\r\n", text)

    def test_a_failed_calendar_or_data_directory_lookup_stops_the_script(self):
        m = self.known()[0]
        details = exportmod.cloud_script(m, DORA)
        files = exportmod.cloud_files_script(m, DORA, ["files"])
        self.assertIn('up "$c" || { echo KIWI-DOWN; exit 0; }', details)
        self.assertIn('php -r ', details)
        self.assertIn(' || exit 1\nd=$(', details)
        for script in (details, files):
            self.assertIn("config:system:get datadirectory) || exit 1\n", script)

    def test_only_the_folders_there_under_that_users_directory_are_counted(self):
        script = exportmod.cloud_script(self.known()[0], DORA)
        inner = script.split(" sh -c '", 1)[1].split("' sh ", 1)[0]
        # A files folder in the starting directory belongs to nobody we asked for.
        os.mkdir(os.path.join(self.tmp, "files"))
        for present in (False, True):
            if present:
                os.makedirs(os.path.join(self.tmp, DORA, "files"))
            r = subprocess.run(["sh", "-c", inner, "sh", self.tmp, DORA], cwd=self.tmp, capture_output=True, text=True)
            self.assertEqual([x.split()[1] for x in r.stdout.splitlines()], ["files"] if present else [])

    def test_calendars_and_address_books_belong_to_the_same_principal(self):
        script = exportmod.cloud_script(self.known()[0], DORA)
        self.assertIn('$p = "principals/users/" . $uid;', script)
        self.assertIn("getCalendarsForUser($p)", script)
        self.assertIn("getAddressBooksForUser($p)", script)

    def test_its_details_calendars_contacts_and_files(self):
        got = self.part()
        self.assertTrue(got["found"])
        self.assertEqual([f for f, _d in got["files"]], ["user.json", "calendar-1.ics", "contacts-1.vcf", "files.tar"])
        self.assertEqual(got["what"], "their details, 1 calendar, 1 address book, their files (2.0 MB)")
        files = dict(got["files"])
        cal = files["calendar-1.ics"].decode()
        self.assertTrue(cal.startswith("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Kiwi Network//"))
        self.assertIn("X-WR-CALNAME:Work\\, home\\; more\r\n", cal)
        self.assertEqual((cal.count("BEGIN:VCALENDAR"), cal.count("BEGIN:VTIMEZONE"), cal.count("BEGIN:VEVENT")), (1, 1, 2))
        self.assertEqual(cal.count("BEGIN:VALARM"), 2)                      # what is inside an event stays with it
        self.assertTrue(cal.endswith("END:VCALENDAR\r\n"))
        self.assertEqual(files["contacts-1.vcf"], b"BEGIN:VCARD\r\nFN:Anna\r\nEND:VCARD\r\nBEGIN:VCARD\r\nFN:Ben\r\nEND:VCARD\r\n")
        self.assertTrue(callable(files["files.tar"]))                       # written later, into its entry
        self.assertEqual(len(self.asked), 2)
        streamed = []
        with mock.patch.object(exportmod.remote, "run_into", lambda tgt, script, fh: streamed.append((tgt, script)) or fh.write(b"tar")):
            files["files.tar"](io.BytesIO())
        tgt, script = streamed[0]
        self.assertEqual(tgt, "core@lychee")
        self.assertIn("tar -C \"$d/\"%s -cf - files files_versions\n" % DORA, script)        # its own folders, nothing else

    def test_a_disk_without_room_is_said_before_anything_is_written(self):
        with self.assertRaisesRegex(KiwiError, "not enough room for their files where the export goes: 2.0 MB needed, 1.0 MB free"):
            self.part(room=1 << 20)
        self.dirs = {}
        got = self.part(room=1 << 20)                                       # no files: nothing to make room for
        self.assertEqual([f for f, _d in got["files"]], ["user.json", "calendar-1.ics", "contacts-1.vcf"])
        self.assertTrue(got["what"].endswith(", no files"))

    def test_whose_files_when_the_name_had_several_accounts(self):
        ms, _acc = self.machines()

        def of(*ids):
            m = dict(ms[0], ids=[{"id": i * 8 + "-0000-4000-8000-" + i * 12, "until": u} for i, u in ids], names={})
            run = lambda tgt, script, **kw: ("".join('KIWI-USER %s {"user_id": "%s"}\n' % (x["id"], x["id"]) for x in m["ids"]) + "KIWI-END\n").encode() \
                if "occ user:info" in script else self.run_cloud(tgt, script)       # noqa: E731
            got = exportmod.cloud_part(m, "dora", run, lambda h, o=None: h.name, None, None)
            return json.loads(dict(got["files"])["user.json"])["user_id"][0] if got["found"] else None
        self.assertEqual(of(("a", ""), ("b", "2026-11-02")), "a")               # the account of now
        self.assertEqual(of(("b", "2026-11-02")), "b")                          # deleted: still theirs
        self.assertIsNone(of())
        self.assertIsNone(of(("b", "2026-11-02"), ("c", "2026-12-20")))         # nobody can say which is meant

    def test_not_running_unknown_and_strange_names(self):
        self.down = True
        with self.assertRaisesRegex(KiwiError, "Nextcloud. does not run there"):
            self.part()
        ms, _acc = self.machines()
        for uid in ("../root", "a b", ""):
            with self.assertRaises(KiwiError):
                exportmod.cloud_script(ms[0], uid)
        with self.assertRaises(KiwiError):
            exportmod.cloud_files_script(ms[0], "dora", ["files", "../../etc"])
        self.assertIn("-e KIWI_UID=\"$uid\"", exportmod.cloud_script(ms[0], "dora"))   # to PHP as a variable, never as code

    @unittest.skipUnless(pyzipper, "pyzipper not installed")
    def test_the_files_go_into_the_zip_as_they_come(self):
        pw = exportmod.password()
        out = os.path.join(self.tmp, "dora.zip")
        ms, acc = self.machines()
        big = os.urandom(3 << 20)

        def run(tgt, script, data=None, timeout=None):
            return self.run_cloud(tgt, script) if "nextcloud" in script else self.run_here(tgt, script, data, timeout)
        with mock.patch.object(exportmod.remote, "run_into", lambda tgt, script, fh: fh.write(big)):
            done = exportmod.export(ms, acc, "dora", out, pw, audit=("kiwi2", self.audit), run=run,
                                    reach=lambda h, o=None: h.name, say=lambda s: None, when=WHEN)
        self.assertIn("cloud@lychee", done["exported"])
        with pyzipper.AESZipFile(out) as z:
            z.setpassword(pw.encode())
            self.assertEqual(z.read("kiwi-export-2026-12-14/cloud/files.tar"), big)
            info = z.getinfo("kiwi-export-2026-12-14/cloud/files.tar")
            self.assertTrue(info.flag_bits & 0x1)
            self.assertIn("cloud/: Files (Nextcloud) on lychee", z.read("kiwi-export-2026-12-14/README.txt").decode())
        with open(out, "rb") as fh:
            self.assertNotIn(WORDS.encode(), fh.read())


class TestRunInto(unittest.TestCase):
    """remote.run_into: a script's output into a file as it comes, its last line of stderr when it fails."""

    def fake(self, out, err=b"", rc=0):
        class P:
            def __init__(self, argv, **kw):
                self.argv, self.stdout, self.stderr, self.killed = argv, io.BytesIO(out), io.BytesIO(err), False

            def wait(self):
                return rc

            def kill(self):
                self.killed = True
        return P

    def test_its_output_goes_into_the_file_in_pieces(self):
        from kiwiserver import remote
        sink = io.BytesIO()
        self.assertEqual(remote.run_into("core@x", "tar -cf - files", sink, chunk=7, popen=self.fake(b"a" * 100)), 100)
        self.assertEqual(sink.getvalue(), b"a" * 100)

    def test_a_failure_says_its_last_line(self):
        from kiwiserver import remote
        with self.assertRaisesRegex(KiwiError, "core@x: tar: files: Cannot open"):
            remote.run_into("core@x", "tar", io.BytesIO(), popen=self.fake(b"", b"first\ntar: files: Cannot open\n", 2))


class TestTarList(ExportBase):
    """The end of both file scripts with a real tar: a stored path with a line break in it is one file, never two (28 Dec 2026)."""

    def packed(self, script, inner, paths):
        last = script.rstrip("\n").split("\n")[-1]
        self.assertIn(inner, last)
        kept = os.path.join(self.dir, "list")
        with open(kept, "w") as fh:
            fh.write("".join(p + "\n" for p in paths))
        out = subprocess.run(["sh", "-c", 'paths=$(cat "$0")\n' + last.replace(inner, "tar"), kept], capture_output=True)
        with tarfile.open(fileobj=io.BytesIO(out.stdout)) as t:
            return {"/" + m.name: t.extractfile(m).read() for m in t if m.isfile()}

    def test_a_line_break_in_a_path_never_names_another_file(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        theirs = os.path.join(self.dir, "bob")
        mine = [os.path.join(self.dir, "a\n" + self.dir, "bob"), os.path.join(self.dir, "back\\nslash"), os.path.join(self.dir, "-T plain é")]
        for path, text in [(theirs, "bob's")] + [(f, "mine") for f in mine]:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        said = io.StringIO()
        with contextlib.redirect_stdout(said):      # the line the list in Paperless's container is written with
            space = {}
            exec(exportmod.PAPERLESS_PATHS[exportmod.PAPERLESS_PATHS.index("line = "):].split("\n")[0], space)
            for f in mine:
                space["line"](f)
        listed = said.getvalue().splitlines()
        self.assertEqual(len(listed), len(mine))
        ms = self.known()
        for script, inner in ((exportmod.immich_files_script(ms[0], TestImmich.UID), '$rt exec -i "$p-immich" tar'),
                              (exportmod.paperless_files_script(ms[1], 3), '$rt exec -i --user paperless "$p-paperless" tar')):
            self.assertEqual(self.packed(script, inner, listed), {f: b"mine" for f in mine})

    def test_an_album_names_only_their_own_photos(self):
        albums = dict(exportmod.IMMICH_SMALL)["albums.json"]
        self.assertIn("join asset a on a.id = aa.\"assetId\" where aa.\"albumId\" = al.id and a.\"ownerId\" = :'uid'", albums)


class TestImmich(ExportBase):
    """Immich's part: what its database keeps of the user, as JSON, and their originals and sidecars as one tar written
    straight into its entry."""
    UID = "a9544bcf-59b3-4cce-a8b1-7e3b53c02ff5"

    def setUp(self):
        super().setUp()
        self.found = [{"id": self.UID, "assets": 2, "oauth": DORA}]
        self.size, self.down, self.asked = "4096", False, []

    def run_immich(self, tgt, script, data=None, timeout=None):
        self.asked.append(script)
        if self.down:
            return b"KIWI-DOWN\n"
        if "select 'KIWI '" in script:
            return ("KIWI %s\n" % json.dumps(self.found)).encode()
        if "fileSizeInByte" in script:
            return self.size.encode() + b"\n"
        if "to_jsonb(u)" in script:
            return json.dumps({"id": self.UID, "email": "dora@id.lychee.kiwi", "name": WORDS}).encode() + b"\n"
        if "from album al" in script:
            return json.dumps([{"albumName": "Summer", "role": "owner", "assets": ["x", "y"]}]).encode() + b"\n"
        return b"[]\n"

    def part(self, room=10 << 30):
        ms = self.known()
        return exportmod.immich_part(ms[0], "dora", self.run_immich, lambda h, o=None: "core@" + h.name, None, room)

    def test_the_query_also_needs_an_immich_id(self):
        with self.assertRaisesRegex(KiwiError, "not an Immich user"):
            exportmod._immich_psql(self.known()[0], "dora", exportmod.IMMICH_SIZE)

    def test_a_database_that_stops_or_returns_half_a_record_is_said(self):
        first = self.run_immich("t", "select 'KIWI '")
        for reply, why in ((b"KIWI-DOWN\n", "database does not run"), (b"{", "answer about user could not be read")):
            with mock.patch.object(self, "run_immich", side_effect=[first, reply]), self.assertRaisesRegex(KiwiError, why):
                self.part()

    def test_an_unknown_size_does_not_remove_photos_or_the_reserve(self):
        self.size = "unknown"
        with self.assertRaisesRegex(KiwiError, "not enough room"):
            self.part(room=(64 << 20) - 1)
        self.assertIn("photos.tar", dict(self.part(room=64 << 20)["files"]))

    def test_each_record_query_names_its_owner_and_leaves_link_secrets_behind(self):
        queries = dict(exportmod.IMMICH_SMALL)
        for what, owner in (("user", "u.id"), ("albums", 'au."userId"'), ("people", 'p."ownerId"'),
                            ("faces", 'f."ownerId"'), ("tags", 't."userId"'), ("shared-links", 'l."userId"')):
            self.assertIn("where %s = :'uid'" % owner, queries[what + ".json"], what)
        self.assertIn("""where x."sharedById" = :'uid' or x."sharedWithId" = :'uid'""", queries["partners.json"])
        self.assertIn("to_jsonb(l) - 'key' - 'password'", queries["shared-links.json"])

    def test_the_count_records_originals_and_sidecars_all_have_the_same_owner(self):
        originals, sidecars = exportmod.IMMICH_PATHS.split(" union all ")
        for sql in (exportmod.IMMICH_SIZE, exportmod.IMMICH_ASSETS, originals, sidecars):
            self.assertIn("""where a."ownerId" = :'uid'""", sql)

    def test_a_failed_database_or_partial_list_never_starts_the_photo_tar(self):
        m = self.known()[0]
        records = exportmod._immich_psql(m, self.UID, exportmod.IMMICH_SIZE)
        photos = exportmod.immich_files_script(m, self.UID)
        self.assertIn('up "$p-immich-db" || { echo KIWI-DOWN; exit 0; }', records)
        self.assertIn('up "$p-immich-db" && up "$p-immich" || { %s; }' % exportmod.IMMICH_STOP, photos)
        for script in (records, photos):
            self.assertIn("-v ON_ERROR_STOP=1", script)
        self.assertIn("SQL\n) || exit 1\nprintf", photos)

    def test_the_assets_of_each_album_or_tag_are_its_own(self):
        queries = dict(exportmod.IMMICH_SMALL)
        self.assertIn('on au."albumId" = al.id', queries["albums.json"])
        self.assertIn('where aa."albumId" = al.id', queries["albums.json"])
        self.assertIn('where ta."tagId" = t.id', queries["tags.json"])

    def test_the_size_exif_and_sidecars_are_of_the_selected_asset(self):
        for sql in (exportmod.IMMICH_SIZE, exportmod.IMMICH_ASSETS):
            self.assertIn('on e."assetId" = a.id', sql)
        self.assertIn('on a.id = f."assetId"', exportmod.IMMICH_PATHS)

    def test_its_records_and_its_photos(self):
        got = self.part()
        self.assertEqual([f for f, _d in got["files"]], ["user.json", "albums.json", "people.json", "faces.json", "tags.json",
                                                         "shared-links.json", "partners.json", "assets.jsonl", "photos.tar"])
        self.assertEqual(got["what"], "their details, 2 photos and videos (4.0 KB), 1 album")
        files = dict(got["files"])
        self.assertEqual(json.loads(files["user.json"])["name"], WORDS)
        self.assertTrue(callable(files["assets.jsonl"]) and callable(files["photos.tar"]))
        user_sql = next(s for s in self.asked if "to_jsonb(u)" in s)
        self.assertIn("- 'password' - 'pinCode'", user_sql)                    # never their password's hash or PIN
        self.assertIn("-v uid=%s" % self.UID, user_sql)                         # the id as a variable of psql, never in the SQL
        streamed = []
        with mock.patch.object(exportmod.remote, "run_into", lambda tgt, script, fh: streamed.append(script) or fh.write(b"x")):
            files["assets.jsonl"](io.BytesIO())
            files["photos.tar"](io.BytesIO())
        self.assertIn("left join asset_exif", streamed[0])
        self.assertIn('exit 1; }', streamed[0].splitlines()[4])                  # a database that is down fails the stream
        self.assertIn("paths=$(", streamed[1])                                   # the list first, its end checked
        self.assertIn(") || exit 1\n", streamed[1])
        self.assertIn('tar -cf - --ignore-failed-read --null -T -', streamed[1])
        self.assertIn("f.type = 'sidecar'", streamed[1])

    def test_no_user_two_users_no_room_not_running(self):
        self.found = []
        self.assertEqual(self.part(), {"found": False, "files": [], "what": "", "left": ""})
        for oauth, why in (("", "a user of its own with the same name"), (self.UID, "another account's")):       # her address, not her id
            self.found = [{"id": self.UID, "assets": 2, "oauth": oauth}]
            self.asked = []
            self.assertEqual(self.part(), {"found": False, "files": [], "what": "", "left": "not taken: " + why})
            self.assertEqual(len(self.asked), 1)                                # nothing of theirs is even read
        self.found = [{"id": self.UID, "assets": 2, "oauth": DORA}]
        with self.assertRaisesRegex(KiwiError, "not enough room for their photos where the export goes"):
            self.part(room=1 << 20)
        self.found = [{"id": self.UID, "assets": 0, "oauth": DORA}]
        self.assertNotIn("photos.tar", [f for f, _d in self.part(room=1 << 20)["files"]])     # none: no tar, no room needed
        self.down = True
        with self.assertRaisesRegex(KiwiError, "Immich. does not run there"):
            self.part()
        ms, _acc = self.machines()
        for uid in ("dora", "'; drop table asset; --", ""):
            with self.assertRaises(KiwiError):
                exportmod.immich_files_script(ms[0], uid)


class TestPaperless(ExportBase):
    """Paperless's part: the user without their password, each document's record, and the documents as one tar written
    straight into its entry."""

    def setUp(self):
        super().setUp()
        self.found, self.said, self.down, self.asked = [{"id": 3, "uids": [DORA], "documents": 2}], "KIWI-USER %s\nKIWI-SIZE 2 4096\n", False, []

    def run_paperless(self, tgt, script, data=None, timeout=None):
        self.asked.append(script)
        if self.down:
            return b"KIWI-DOWN\n"
        if "KIWI_NAME" in script:
            return ("KIWI %s\n" % json.dumps(self.found)).encode()
        return (self.said % json.dumps({"username": "dora", "email": "dora@id.lychee.kiwi", "first_name": WORDS})).encode()

    def part(self, room=10 << 30):
        ms = self.known()
        return exportmod.paperless_part(ms[1], "dora", self.run_paperless, lambda h, o=None: "core@" + h.name, None, room)

    def test_a_query_also_needs_the_number_of_the_paperless_user(self):
        with self.assertRaisesRegex(KiwiError, "not a Paperless user"):
            exportmod._paperless(self.known()[1], "dora", exportmod.PAPERLESS_USER)

    def test_paperless_can_stop_between_the_lookup_and_the_count(self):
        self.said = "KIWI-DOWN\n%s\n"
        with self.assertRaisesRegex(KiwiError, "does not run there"):
            self.part()

    def test_the_count_records_and_paths_are_for_that_paperless_user_only(self):
        for code in (exportmod.PAPERLESS_USER, exportmod.PAPERLESS_DOCS, exportmod.PAPERLESS_PATHS):
            self.assertIn("u = User.objects.get(id=int(os.environ['KIWI_UID']))", code)
            self.assertIn(".filter(owner=u)", code)

    def test_a_stopped_service_or_a_partial_list_never_starts_the_document_tar(self):
        m = self.known()[1]
        records = exportmod._paperless(m, 3, exportmod.PAPERLESS_USER)
        files = exportmod.paperless_files_script(m, 3)
        self.assertIn('up "$p-paperless" || { echo KIWI-DOWN; exit 0; }', records)
        self.assertIn('up "$p-paperless" || { %s; }' % exportmod.PAPERLESS_STOP, files)
        self.assertIn(") || exit 1\nprintf", files)

    def test_its_records_and_its_documents(self):
        got = self.part()
        self.assertEqual([f for f, _d in got["files"]], ["user.json", "documents.jsonl", "documents.tar"])
        self.assertEqual(got["what"], "their details, 2 documents (4.0 KB)")
        files = dict(got["files"])
        self.assertEqual(json.loads(files["user.json"])["first_name"], WORDS)
        self.assertNotIn("password", exportmod.PAPERLESS_USER)                  # never their password's hash
        self.assertIn("-e KIWI_UID=3", self.asked[1])                          # the id as a variable, never in the code
        streamed = []
        with mock.patch.object(exportmod.remote, "run_into", lambda tgt, script, fh: streamed.append(script) or fh.write(b"x")):
            files["documents.jsonl"](io.BytesIO())
            files["documents.tar"](io.BytesIO())
        self.assertIn("django.setup()", streamed[0])                           # no manage.py shell: its banner would land in it
        self.assertIn('exit 1; }', streamed[0].splitlines()[4])                 # not running: the stream fails
        self.assertIn("paths=$(", streamed[1])
        self.assertIn(") || exit 1\n", streamed[1])
        self.assertIn("tar -cf - --ignore-failed-read --null -T -", streamed[1])

    def test_none_several_no_room_not_running_and_strange_ids(self):
        self.found = []
        self.assertEqual(self.part(), {"found": False, "files": [], "what": "", "left": ""})
        self.found = [{"id": 3, "uids": []}, {"id": 4, "uids": [TestImmich.UID]}]
        self.assertEqual(self.part()["left"], "not taken: a user of its own with the same name, another account's")
        self.found = [{"id": 3, "uids": [DORA]}, {"id": 4, "uids": [DORA]}]
        with self.assertRaisesRegex(KiwiError, "2 users there have the id of dora"):
            self.part()
        self.found = [{"id": 3, "uids": [DORA]}]
        with self.assertRaisesRegex(KiwiError, "not enough room for their documents where the export goes"):
            self.part(room=1 << 20)
        self.said = "KIWI-USER %s\nKIWI-SIZE 0 0\n"
        self.assertEqual([f for f, _d in self.part(room=1 << 20)["files"]], ["user.json"])       # none: only their details
        self.said = "something else %s\n"
        with self.assertRaisesRegex(KiwiError, "Paperless did not say what it keeps"):
            self.part()
        self.down = True
        with self.assertRaisesRegex(KiwiError, "Paperless. does not run there"):
            self.part()
        ms, _acc = self.machines()
        for uid in ("3; rm -rf /", "", "x"):
            with self.assertRaises(KiwiError):
                exportmod.paperless_files_script(ms[1], uid)


class TestForgejo(ExportBase):
    """Forgejo's part: the user erase finds, and the folders of bare repositories of them and of the organisations they own
    alone, as one tar written straight into its entry."""

    def setUp(self):
        super().setUp()
        self.find = "KIWI-GIT %s\nKIWI-GIT []\nKIWI-ORG Dora acme\nKIWI-END\n" % json.dumps(forgejo(5, "Dora", DORA, "dora@id.lychee.kiwi"))
        self.sizes, self.asked = "KIWI-DIR dora 200\nKIWI-DIR acme 100\nKIWI-END\n", []

    def run_git(self, tgt, script, data=None, timeout=None):
        self.asked.append(script)
        return (self.find if "admin/users" in script else self.sizes).encode()

    def part(self, room=10 << 30):
        ms = self.known()
        return exportmod.forgejo_part(ms[0], "dora", self.run_git, lambda h, o=None: "core@" + h.name, None, room)

    def test_no_repositories_are_taken_on_a_partial_size_report(self):
        for self.sizes in ("KIWI-DIR dora 200\n", "KIWI-DOWN\nKIWI-END\n"):
            with self.assertRaisesRegex(KiwiError, "did not say what it keeps"):
                self.part()

    def test_only_a_complete_size_counts_towards_the_repositories(self):
        self.sizes = "KIWI-DIR dora unknown\nKIWI-DIR acme\nKIWI-END\n"
        self.assertEqual([f for f, _ in self.part(room=1)["files"]], ["user.json"])

    def test_only_existing_owners_under_the_configured_root_are_counted(self):
        ini, root = os.path.join(self.tmp, "app.ini"), os.path.join(self.tmp, "repos")
        with open(ini, "w") as fh:
            fh.write("[repository]\nROOT = %s\n" % root)
        cmd = ["sh", "-c", exportmod.FORGEJO_ROOT + 'echo "$@"', "kiwi", "Dora", "Acme"]
        env = dict(os.environ, GITEA_APP_INI=ini)
        self.assertNotEqual(subprocess.run(cmd, env=env, cwd=self.tmp, capture_output=True).returncode, 0)
        os.makedirs(os.path.join(root, "dora"))
        r = subprocess.run(cmd, env=env, cwd=self.tmp, capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout, "dora\n")

    def test_a_stopped_forgejo_or_a_failed_size_query_is_not_an_empty_repository(self):
        m = self.known()[0]
        sizes = exportmod.forgejo_size_script(m, "dora", [])
        files = exportmod.forgejo_files_script(m, "dora", [])
        self.assertIn('up "$p-git" || { echo KIWI-DOWN; exit 0; }', sizes)
        self.assertIn("kiwi dora || exit 1\necho KIWI-END", sizes)
        self.assertIn('up "$p-git" || { echo "Forgejo does not run there" >&2; exit 1; }', files)
        self.assertIn('[ $# -gt 0 ] || exit 0; tar -cf - "$@"', files)

    def test_their_details_and_repositories(self):
        got = self.part()
        self.assertEqual([f for f, _d in got["files"]], ["user.json", "repositories.tar"])
        self.assertEqual(got["what"], "their details and their repositories (300.0 KB), with those of acme")
        files = dict(got["files"])
        self.assertEqual(json.loads(files["user.json"]), {"username": "Dora", "email": "dora@id.lychee.kiwi",
                                                          "organisations_owned_alone": ["acme"]})
        self.assertIn("kiwi Dora acme", self.asked[1])                         # the owners, as arguments, never in the code
        streamed = []
        with mock.patch.object(exportmod.remote, "run_into", lambda tgt, script, fh: streamed.append(script) or fh.write(b"x")):
            files["repositories.tar"](io.BytesIO())
        self.assertIn('tar -cf - "$@"', streamed[0])
        self.assertIn('[ $# -gt 0 ] || exit 0;', streamed[0])
        self.assertNotIn('echo "$d"', streamed[0])                            # nothing but the tar on its output

    def test_none_no_room_not_running_and_strange_names(self):
        self.find = "KIWI-END\n"
        self.assertEqual(self.part(), {"found": False, "files": [], "what": "", "left": ""})
        self.find = "KIWI-GIT %s\nKIWI-END\n" % json.dumps(forgejo(5, "dora", TestImmich.UID))
        self.assertEqual(self.part()["left"], "not taken: another account's")
        self.find = "KIWI-GIT %s\nKIWI-END\n" % json.dumps(forgejo(5, "dora", DORA))
        with self.assertRaisesRegex(KiwiError, "not enough room for their repositories where the export goes"):
            self.part(room=1 << 10)
        self.sizes = "KIWI-END\n"
        self.assertEqual([f for f, _d in self.part(room=1)["files"]], ["user.json"])       # no repositories: no tar
        self.find = "KIWI-DOWN\n"
        with self.assertRaisesRegex(KiwiError, "Forgejo. does not run there"):
            self.part()
        ms, _acc = self.machines()
        for bad in (("dora; rm -rf /", []), ("dora", ["../x"]), ("", [])):
            with self.assertRaises(KiwiError):
                exportmod.forgejo_files_script(ms[0], *bad)


class TestXmpp(ExportBase):
    """XMPP's part: for each service that knows them, the address, contacts, vCard, rooms and status, small and in memory."""

    def setUp(self):
        super().setUp()
        self.find = "KIWI-AT kn-xmpp jabber.lychee.kiwi\nKIWI-AT kn-xmpp-public chat.example.org\nKIWI-END\n"
        self.asked = []

    def run_xmpp(self, tgt, script, data=None, timeout=None):
        self.asked.append(script)
        if "registered_vhosts" in script:
            return self.find.encode()
        return ("KIWI-ROSTER\nanna@jabber.lychee.kiwi\tAnna\tboth\tundefined\tFriends;Work\nKIWI-END-ROSTER\n"
                "KIWI-VCARD FN\t%s \nKIWI-VCARD BDAY\terror_no_value_found_in_vcard \n"
                "KIWI-VCARD TEL NUMBER\tUnhandled exception occurred executing the command: ** exception error \n"
                "KIWI-ROOMS\nteam@conference.jabber.lychee.kiwi\nKIWI-END-ROOMS\n"
                "KIWI-LAST 2026-12-17T09:51:47Z\tOnline\nKIWI-OFFLINE 3\nKIWI-END\n" % WORDS).encode()

    def part(self, chosen=True):
        ms, _acc = self.machines()
        return exportmod.xmpp_part(ms[0], "dora", self.run_xmpp, lambda h, o=None: "core@" + h.name, None, chosen)

    def test_a_cut_off_answer_from_discovery_or_the_service_is_a_failure(self):
        for replies, why in (([b"KIWI-AT kn-xmpp jabber.lychee.kiwi\n"], "did not answer"),
                             ([self.find.encode(), b"KIWI-ROSTER\n"], "did not say what it keeps")):
            with mock.patch.object(self, "run_xmpp", side_effect=replies), self.assertRaisesRegex(KiwiError, why):
                self.part()

    def test_a_failed_roster_query_stops_before_the_end_marker(self):
        self.part()
        self.assertIn('get_roster "$u" "$vh" || exit 1; echo KIWI-END-ROSTER', self.asked[1])

    def test_an_incomplete_service_line_names_no_address(self):
        self.find = "KIWI-STOPPED \nKIWI-AT kn-xmpp\nKIWI-END\n"
        self.assertEqual(self.part(), {"found": False, "files": [], "what": ""})
        self.assertEqual(len(self.asked), 1)

    def test_each_address_with_its_contacts_vcard_rooms_and_status(self):
        got = self.part()
        self.assertEqual(got["what"], "2 addresses, 2 contacts")
        files = dict(got["files"])
        self.assertEqual(sorted(files), sorted("account-%d/%s.json" % (n, f) for n in (1, 2)
                                               for f in ("account", "roster", "vcard", "rooms", "status")))
        self.assertEqual(json.loads(files["account-1/account.json"]), {"address": "dora@jabber.lychee.kiwi", "service": "in the VPN"})
        self.assertEqual(json.loads(files["account-2/account.json"])["service"], "public")
        self.assertEqual(json.loads(files["account-1/roster.json"]),
                         [{"address": "anna@jabber.lychee.kiwi", "name": "Anna", "subscription": "both", "ask": "", "groups": ["Friends", "Work"]}])
        self.assertEqual(json.loads(files["account-1/vcard.json"]), {"FN": WORDS})       # no error's words for empty fields
        self.assertEqual(json.loads(files["account-1/rooms.json"]), ["team@conference.jabber.lychee.kiwi"])
        self.assertEqual(json.loads(files["account-1/status.json"]),
                         {"last_seen": "2026-12-17T09:51:47Z", "last_status": "Online", "waiting_messages": 3})
        self.assertIn("su ejabberd -s /bin/sh -c", self.asked[1])
        self.assertTrue(self.asked[1].rstrip().endswith('"$name" jabber.lychee.kiwi'))   # account and host as arguments

    def test_an_address_is_taken_only_when_somebody_chose_it(self):
        self.assertEqual(self.part(chosen=False), {"found": False, "files": [], "what": "",
                                                   "left": "not taken: an XMPP address with this name, which may be somebody else's"})
        self.assertEqual(len(self.asked), 1)

    def test_none_stopped_and_strange_services(self):
        self.find = "KIWI-END\n"
        self.assertEqual(self.part(), {"found": False, "files": [], "what": ""})
        self.find = "KIWI-STOPPED kn-xmpp-public\nKIWI-END\n"
        with self.assertRaisesRegex(KiwiError, "kn-xmpp-public is stopped: whether it knows them is not known"):
            self.part()
        for line in ("KIWI-AT other-xmpp jabber.lychee.kiwi", "KIWI-AT kn-xmpp 'jabber;rm'"):
            self.find = line + "\nKIWI-END\n"
            with self.assertRaisesRegex(KiwiError, "not an XMPP service of this network"):
                self.part()


if __name__ == "__main__":
    unittest.main()
