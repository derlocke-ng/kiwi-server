"""Erase a person everywhere (erase.py): each part's own script, run for real with `sh`, against a
stand-in for the container tool that answers as Nextcloud, Paperless, Immich, Forgejo, ejabberd
and the sign-up pages would. The people are made up."""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import erase as erasemod        # noqa: E402
from kiwiserver.util import KiwiError           # noqa: E402

# the container tool: `container inspect` says what runs, `exec` answers as the part in that container
FAKE_RT = r'''#!@PY@
import json, os, subprocess, sys
state = os.environ["FAKE_STATE"]
parts = json.load(open(os.path.join(state, "parts.json")))
a = sys.argv[1:]
with open(os.path.join(state, "calls.log"), "a") as fh:
    fh.write(json.dumps(a) + "\n")
if a[:2] == ["container", "inspect"]:
    if a[-1] in parts["running"]:
        print("true")
    elif a[-1] in parts.get("stopped", []):
        print("false")
    else:
        sys.exit(1)
    sys.exit(0)
i, env = 1, {}
while a[i].startswith("-"):
    if a[i] in ("-e", "--user", "-w"):
        if a[i] == "-e":
            k, _, v = a[i + 1].partition("=")
            env[k] = v
        i += 2
    else:
        i += 1
c, cmd = a[i], a[i + 1:]
said = lambda what: open(os.path.join(state, "done.log"), "a").write(json.dumps(what) + "\n")
if cmd[:3] == ["php", "/var/www/html/occ", "user:info"]:
    u = parts["cloud"].get(cmd[-1])
    if parts.get("cloud_error"):
        print(parts["cloud_error"])
        sys.exit(1)
    if u is None:
        print("user not found")
        sys.exit(1)
    print(json.dumps(u, indent=2))
elif cmd[:3] == ["php", "/var/www/html/occ", "user:delete"]:
    said(["cloud", c, cmd[3]])
    print("The specified user was deleted")
elif cmd[:3] == ["python3", "manage.py", "shell"]:
    code = cmd[4]
    if "empty_trash" in code:
        said(["paperless", c, env["KIWI_REF"]])
        print("KIWI {\"documents\": 3}")
    else:
        print("KIWI " + json.dumps([{k: v for k, v in u.items() if k not in ("name", "mail")} for u in parts["paperless"]
                                    if u.get("name") == env["KIWI_NAME"] or u.get("mail") == env["KIWI_MAIL"]
                                    or set(u["uids"]) & set(env["KIWI_IDS"].split())]))
elif cmd[:1] == ["psql"]:
    sql = sys.stdin.read()
    v = dict(x.split("=", 1) for x in cmd if "=" in x and not x.startswith("ON_"))
    if "select 'KIWI '" in sql:
        print("KIWI " + json.dumps([u for k, u in parts["immich"].items() if k.lower() == v["mail"].lower()
                                    or u["oauth"] and u["oauth"] in v["ids"].split()]))
    else:
        said(["immich", c, v["ref"], " ".join(sql.split())])
elif cmd[:4] == ["forgejo", "admin", "user", "delete"]:
    said(["git", c, cmd[cmd.index("--id") + 1] + " " + cmd[cmd.index("--username") + 1]])
elif cmd[:2] == ["sh", "-c"]:
    # Forgejo's own shell, its admin in its environment, its API behind the stand-in curl
    r = subprocess.run(cmd, env=dict(os.environ, KIWI_ADMIN_USER="admin", KIWI_ADMIN_PASSWORD='pa"ss\\word',
                                     PATH=os.path.join(state, "bin") + os.pathsep + os.environ["PATH"]))
    sys.exit(r.returncode)
elif cmd[:1] == ["su"]:
    line, rest = cmd[5], cmd[6:]
    if "registered_vhosts" in line:
        print("\n".join(parts["xmpp"].get(c, {}).get("vhosts", [])))
    elif "check_account" in line:
        sys.exit(0 if "%s@%s" % tuple(rest) in parts["xmpp"].get(c, {}).get("at", []) else 1)
    elif "unregister" in line:
        said(["xmpp", c, "%s@%s" % tuple(rest)])
elif cmd[:2] == ["python3", "-c"]:
    # the sign-up page's own file, here per container: the real code, run as it would be
    code = cmd[2].replace("/state/signup.json", os.path.join(state, c + "-signup.json"))
    r = subprocess.run([sys.executable, "-c", code] + cmd[3:], env=dict(os.environ, **env))
    sys.exit(r.returncode)
else:
    print("no such command: %r" % cmd, file=sys.stderr)
    sys.exit(2)
'''

# Forgejo's API: what it answers for each path, compact as Forgejo writes it; the config comes on the input
FAKE_CURL = r'''#!@PY@
import json, os, sys
state = os.environ["FAKE_STATE"]
parts = json.load(open(os.path.join(state, "parts.json")))
api = dict(parts.get("git_api", {}), **({} if parts.get("git_error") else {"users/" + u["login"].lower(): u for u in parts["git"]}))
with open(os.path.join(state, "curl.log"), "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "input": sys.stdin.read()}) + "\n")
path = sys.argv[-1].split("/api/v1/", 1)[1]
if "login_name=" in path and not parts.get("git_error"):
    api[path] = [u for u in parts["git"] if u["login_name"] == path.split("login_name=")[1]]
if "-w" in sys.argv:
    print(json.dumps(api.get(path, {"message": "?"}), separators=(",", ":")) + "\n" +
          str(500 if parts.get("git_error") else 200 if path in api else 404), end="")
    sys.exit(0)
if path not in api:
    print("curl: (22) The requested URL returned error: 404", file=sys.stderr)
    sys.exit(22)
print(json.dumps(api[path], separators=(",", ":")))
'''

ACCOUNTS_SH = r'''#!/bin/sh
case $1 in
    list) cat "$FAKE_STATE/people.json" ;;
    delete) echo "$2" >> "$FAKE_STATE/deleted"; printf '{"name": "%s", "deleted": true}\n' "$2" ;;
    earlier) printf '{"name": "%s", "earlier": %s}\n' "$2" "$(cat "$FAKE_STATE/earlier.json" 2>/dev/null || echo "[]")" ;;
    forget) echo "$2" >> "$FAKE_STATE/forgotten"; printf '{"name": "%s", "forgotten": true}\n' "$2" ;;
esac
'''

UUID = "0f8fad5b-d9cb-469f-a165-70867728950e"
DORA, BEFORE = "7c9e6679-7425-40de-944b-e07fc1f90ae7", "9b2c1f04-52aa-4c53-8f0e-3d1f0a7b6c55"     # her account's id, and an earlier dora's


def org(name):
    return {"id": len(name), "name": name, "full_name": "", "email": "", "avatar_url": "", "description": "",
            "website": "", "location": "", "visibility": "public", "repo_admin_change_team_access": False, "username": name}


def team(tid, name, of):
    return {"id": tid, "name": name, "description": "", "organization": org(of), "includes_all_repositories": True,
            "permission": "owner" if name == "Owners" else "write", "units": ["repo.code"], "units_map": {"repo.code": "write"},
            "can_create_org_repo": True}


def forgejo(n, login, uid="", mail=""):
    return {"id": n, "login": login, "login_name": uid, "source_id": 2 if uid else 0, "full_name": login.title(),
            "email": mail or "%s@id.lychee.kiwi" % login, "is_admin": False, "username": login}


class TestErase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-erase-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(os.path.join(self.tmp, "bin"))
        self.rt, self.sh = os.path.join(self.tmp, "rt"), os.path.join(self.tmp, "accounts.sh")
        for path, text in ((self.rt, FAKE_RT), (self.sh, ACCOUNTS_SH), (os.path.join(self.tmp, "bin", "curl"), FAKE_CURL)):
            with open(path, "w") as fh:
                fh.write(text.replace("@PY@", sys.executable))
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        self.parts = {
            "running": ["kn-signup", "nextcloud-aio-nextcloud", "kn-paperless", "kn-immich-db", "kn-git", "kn-xmpp", "kn-xmpp-join"],
            "cloud": {DORA: {"user_id": DORA, "backend": "user_oidc", "storage": {"used": 3 * 1024 ** 3}}},
            "paperless": [{"id": 7, "name": "dora", "uids": [DORA], "documents": 3}],
            "immich": {"dora@id.lychee.kiwi": {"id": UUID, "oauth": DORA, "assets": 120, "gone": False},
                       "dora@example.org": {"id": "1" * 36, "oauth": "", "assets": 1, "gone": False}},
            "git": [forgejo(5, "dora", DORA), forgejo(6, "emil")],
            "git_api": {"users/dora/orgs?limit=50&page=1": []},
            "xmpp": {"kn-xmpp": {"vhosts": ["jabber.lychee.kiwi"], "at": ["dora@jabber.lychee.kiwi"]}}}
        self.people = [{"name": ["dora"], "displayname": ["Dora"], "uuid": [DORA]}, {"name": ["emil"]}]
        self.earlier = []
        self.signup = {"kn-signup": [{"name": "dora", "why": "made-up words of a made-up person", "state": "accepted"},
                                     {"name": "emil", "why": "someone else", "state": "waiting"}],
                       "kn-xmpp-join": [{"name": "dora", "why": "a Jabber address please", "state": "accepted"}]}
        self.reached = []
        self.save()

    def save(self):
        for name, data in (("parts.json", self.parts), ("people.json", self.people), ("earlier.json", self.earlier)):
            with open(os.path.join(self.tmp, name), "w") as fh:
                json.dump(data, fh)
        for c, reqs in self.signup.items():
            with open(os.path.join(self.tmp, c + "-signup.json"), "w") as fh:
                json.dump({"invites": [], "requests": reqs, "asked": {}}, fh)

    def run_here(self, tgt, script, data=None, timeout=None):
        """remote.run, but here: the script as the machine would run it, accounts.sh where the stand-in is."""
        self.reached.append(tgt)
        script = script.replace("/home/*/docker/kiwi/accounts.sh /var/home/*/docker/kiwi/accounts.sh", self.sh)
        r = subprocess.run(["sh", "-c", script], input=data, capture_output=True, env=dict(os.environ, FAKE_STATE=self.tmp))
        if r.returncode:
            raise KiwiError("%s: %s" % (tgt, (r.stderr.decode().strip().splitlines() or ["failed"])[-1]))
        return r.stdout

    def machines(self, cloud=None, backup=True):
        def host(name, modules, settings=None):
            return types.SimpleNamespace(name=name, hostname="%s.kiwi" % name, modules=modules,
                                         module_settings=settings or {}, role_settings={"runtime": self.rt}, role_settings_raw={},
                                         fleet=types.SimpleNamespace(hosts={}))
        acc = host("lychee", ["accounts", "cloud", "paperless", "immich", "git", "xmpp", "vault"] + (["backup"] if backup else []),
                   {"accounts": {}, "cloud": cloud or {}})
        store = host("quince", ["backup-server"], {"backup-server": {"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6}})
        ms = [erasemod.machine(h, "kn", acc) for h in (acc, store)]
        return ms, ms[0]

    def where(self, **kw):
        self.reached = []
        ms, acc = self.machines(**kw)
        return erasemod.where(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: "core@" + h.name)

    def rows(self, **kw):
        return {r["key"]: r for r in self.where(**kw)["parts"]}

    def erase(self, only=None, said=None, **kw):
        ms, acc = self.machines(**kw)
        return erasemod.erase(ms, acc, "dora", only=only, run=self.run_here, reach=lambda h, o=None: h.name,
                              say=(said.append if said is not None else lambda s: None))

    def text(self, name):
        with open(os.path.join(self.tmp, name)) as fh:
            return fh.read()

    def requests(self, container):
        """What a sign-up page's file holds now: the names of its requests."""
        return [r["name"] for r in json.loads(self.text(container + "-signup.json"))["requests"]]

    def done(self):
        path = os.path.join(self.tmp, "done.log")
        return [json.loads(x) for x in self.text("done.log").splitlines()] if os.path.isfile(path) else []

    def test_each_part_is_asked_what_it_keeps(self):
        got = self.where()
        rows = {r["key"]: r for r in got["parts"]}
        self.assertEqual(got["parts"][0]["key"], "accounts@lychee")                 # the account first
        self.assertEqual((rows["accounts@lychee"]["found"], rows["accounts@lychee"]["tick"]), (True, True))
        self.assertEqual((rows["signup@lychee"]["tick"], rows["signup@lychee"]["ref"]), (True, {"signup": "accepted"}))
        self.assertEqual((rows["cloud:7c9e6679@lychee"]["tick"], rows["cloud:7c9e6679@lychee"]["what"]),
                         (True, "their user, files, calendars and contacts (3.0 GB)"))
        # Paperless keeps documents under a duty to keep them: kept unless ticked
        self.assertEqual((rows["paperless:7c9e6679@lychee"]["tick"], rows["paperless:7c9e6679@lychee"]["why"]), (False, "retention"))
        self.assertEqual(rows["paperless:7c9e6679@lychee"]["what"], "their user and 3 documents")
        # Immich: the user with the accounts' address, not the one with another address of the same name
        self.assertEqual((rows["immich:7c9e6679@lychee"]["tick"], rows["immich:7c9e6679@lychee"]["ref"]), (True, UUID))
        self.assertEqual((rows["git:7c9e6679@lychee"]["tick"], rows["git:7c9e6679@lychee"]["ref"]), (True, {"id": 5, "login": "dora"}))
        # Jabber keeps its own addresses: one row per name, none ticked
        self.assertEqual((rows["xmpp:jabber.lychee.kiwi@lychee"]["tick"], rows["xmpp:jabber.lychee.kiwi@lychee"]["why"]), (False, "own"))
        self.assertEqual(rows["xmpp:jabber.lychee.kiwi@lychee"]["label"], "XMPP (jabber.lychee.kiwi), owner not known")
        self.assertEqual((rows["xmpp-join@lychee"]["tick"], rows["xmpp-join@lychee"]["why"]), (False, "own"))
        self.assertEqual((rows["vault@lychee"]["found"], rows["vault@lychee"]["why"]), (None, "by hand"))
        self.assertEqual(got["backups"], {"days": 186, "text": "up to 6 months", "at": "quince"})
        # her id first (Nextcloud goes by it), then one look per machine; the backup machine keeps no part
        self.assertEqual(self.reached, ["core@lychee"] * 2)
        self.assertEqual(self.done(), [])                      # asking erases nothing
        self.assertTrue(all(erasemod.KEY.match(k) for k in rows), list(rows))

    def test_immich_marks_and_signs_out_only_the_selected_user_or_nobody(self):
        """No PostgreSQL here: the statements are read. Each takes only that user, and one that fails undoes them all."""
        ms, _acc = self.machines()
        script = erasemod.erase_script("immich", ms[0], "dora", UUID)
        update = next(line for line in script.splitlines() if line.startswith('update "user"'))
        self.assertIn(" -v ref=" + UUID, script)
        self.assertTrue(update.endswith(" where id = :'ref';"), update)
        self.assertIn("delete from session where \"userId\" = :'ref';", script)
        self.assertIn("-v ON_ERROR_STOP=1", script)
        self.assertIn("--single-transaction", script)

    def test_the_ticked_parts_are_erased_then_the_account(self):
        said = []
        got = self.erase(said=said)
        self.assertEqual(got, {"erase": "dora", "erased": ["cloud:7c9e6679@lychee", "git:7c9e6679@lychee", "immich:7c9e6679@lychee", "signup@lychee", "accounts@lychee"],
                               "kept": ["paperless:7c9e6679@lychee", "xmpp-join@lychee", "xmpp:jabber.lychee.kiwi@lychee"], "failed": [],
                               "by_hand": ["vault@lychee"], "waits": []})
        done = self.done()
        self.assertIn(["cloud", "nextcloud-aio-nextcloud", DORA], done)
        self.assertIn(["git", "kn-git", "5 dora"], done)
        immich = next(d for d in done if d[0] == "immich")
        self.assertEqual(immich[2], UUID)
        self.assertIn("status = 'deleted'", immich[3])
        # an album is its album_user with the role owner (Immich 4 has no album.ownerId: the statement failed, unsaid)
        self.assertIn("select \"albumId\" from album_user where \"userId\" = :'ref' and role = 'owner'", immich[3])
        self.assertFalse([d for d in done if d[0] in ("paperless", "xmpp")])      # kept
        self.assertEqual(self.text("deleted").split(), ["dora"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))     # Paperless keeps hers, found by the noted id
        # the sign-up page forgets the request with the person's words; the others' stay, and Jabber's too (kept)
        self.assertEqual(self.requests("kn-signup"), ["emil"])
        self.assertEqual(self.requests("kn-xmpp-join"), ["dora"])
        self.assertIn("Documents (Paperless) on lychee: kept (retention duty)", said)
        self.assertIn("XMPP (jabber.lychee.kiwi), owner not known on lychee: kept (a user of its own with the same name)", said)
        self.assertNotIn("made-up words", json.dumps(got) + " ".join(said))          # nothing of the person but the name

    def test_a_part_ticked_by_hand_is_erased_and_one_left_out_is_kept(self):
        rows = self.rows(cloud={"company": True})               # the company settings (another PR): a duty to keep
        self.assertEqual((rows["cloud:7c9e6679@lychee"]["tick"], rows["cloud:7c9e6679@lychee"]["why"]), (False, "retention"))
        got = self.erase(only=["paperless@lychee", "xmpp:jabber.lychee.kiwi@lychee", "git@lychee"], cloud={"company": True})
        self.assertEqual(sorted(got["erased"]), ["accounts@lychee", "git:7c9e6679@lychee", "paperless:7c9e6679@lychee", "xmpp:jabber.lychee.kiwi@lychee"])
        self.assertEqual(sorted(got["kept"]), ["cloud:7c9e6679@lychee", "immich:7c9e6679@lychee", "signup@lychee", "xmpp-join@lychee"])
        done = self.done()
        self.assertIn(["paperless", "kn-paperless", "7"], done)
        self.assertIn(["xmpp", "kn-xmpp", "dora@jabber.lychee.kiwi"], done)
        self.assertEqual(self.requests("kn-xmpp-join"), ["dora"])                # its own tick, not given
        self.assertEqual(self.text("deleted").split(), ["dora"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))    # Nextcloud and Immich kept hers: nobody else gets the name unsaid

    def test_each_jabber_service_is_its_own_row(self):
        """The VPN's Jabber and the public one may hold the same name for two people: one tick erases one."""
        self.parts["running"].append("kn-xmpp-public")
        self.parts["xmpp"]["kn-xmpp-public"] = {"vhosts": ["chat.example.org"], "at": ["dora@chat.example.org"]}
        self.save()
        rows = self.rows()
        self.assertIn("xmpp:chat.example.org@lychee", rows)
        got = self.erase(only=["xmpp:chat.example.org@lychee"])
        self.assertEqual([d for d in self.done() if d[0] == "xmpp"], [["xmpp", "kn-xmpp-public", "dora@chat.example.org"]])
        self.assertIn("xmpp:jabber.lychee.kiwi@lychee", got["kept"])

    def test_a_local_forgejo_login_that_matches_the_id_is_not_theirs(self):
        self.parts["git"] = [dict(forgejo(5, "dora", DORA), source_id=0)]
        self.save()
        row = next(r for r in self.where()["parts"] if r["part"] == "git")
        self.assertEqual((row["tick"], row["why"]), (False, "own"))

    def test_incomplete_organisation_ownership_blocks_forgejo_erasure(self):
        api = self.parts["git_api"]
        api.update({"users/dora/orgs?limit=50&page=1": [org("acme")], "users/dora/orgs?limit=50&page=2": []})
        for missing in ("teams", "members"):
            with self.subTest(missing):
                if missing == "members":
                    api["orgs/acme/teams?limit=50"] = [team(7, "Owners", "acme")]
                self.save()
                row = next(r for r in self.where()["parts"] if r["part"] == "git")
                self.assertIn("404", row.get("error", ""))
                self.assertTrue(row["blocks"])

    def test_a_forgejo_server_error_is_not_an_absent_user(self):
        self.parts["git_error"] = True
        self.save()
        row = self.rows()["git@lychee"]
        self.assertIn("Forgejo answered 500", row["error"])
        self.assertTrue(row["blocks"])

    def test_organisations_they_own_alone_are_named_and_never_purged_by_themselves(self):
        self.parts["git_api"] = {
            "users/dora/orgs?limit=50&page=1": [org("acme"), org("band")], "users/dora/orgs?limit=50&page=2": [],
            "orgs/acme/teams?limit=50": [team(8, "Helpers", "acme"), team(7, "Owners", "acme")],
            "teams/7/members?limit=50": [{"id": 5, "login": "dora", "full_name": "Dora"}],
            "orgs/band/teams?limit=50": [team(9, "Owners", "band")],
            "teams/9/members?limit=50": [{"id": 5, "login": "dora"}, {"id": 6, "login": "emil"}]}
        self.save()
        rows = self.rows()
        git = next(r for k, r in rows.items() if k.startswith("git"))
        self.assertEqual((git["tick"], git["why"], git["orgs"]), (False, "orgs", ["acme"]))        # band has another owner
        self.assertIn("the organisation acme, which they own alone, with all its repositories", git["what"])
        self.assertRegex(git["key"], r"^git:7c9e6679\.[0-9a-f]{8}@lychee$")
        self.assertTrue(erasemod.KEY.match(git["key"]))
        self.assertIn("git:", " ".join(self.erase()["kept"]))                     # not by itself
        self.assertIn(git["key"], self.erase(only=["git@lychee"])["kept"])         # nor by a tick given without them
        self.assertFalse([d for d in self.done() if d[0] == "git"])
        self.assertIn(git["key"], self.erase(only=[git["key"]])["erased"])         # ticked as listed: purged knowingly
        self.assertEqual([d for d in self.done() if d[0] == "git"], [["git", "kn-git", "5 dora"]])
        for call in (json.loads(x) for x in self.text("curl.log").splitlines()):     # the password on curl's input only
            self.assertNotIn("word", " ".join(call["argv"]))
            self.assertEqual(call["input"], 'user = "admin:pa\\"ss\\\\word"\n')
        # Forgejo's API refuses: not known, so nothing is erased there and the account waits
        self.parts["git_api"] = {}
        self.save()
        git = next(r for k, r in self.rows().items() if k.startswith("git"))
        self.assertEqual((git["found"], git["blocks"]), (None, True))
        self.assertIn("404", git["error"])

    def test_a_delete_that_fails_after_discovery_keeps_the_account(self):
        def run(tgt, script, **kw):
            if "occ user:delete" in script:
                raise KiwiError("Nextcloud refused deletion")
            return self.run_here(tgt, script, **kw)
        ms, acc = self.machines()
        acc["host"].modules = ["cloud"]
        got = erasemod.erase(ms, acc, "dora", run=run, reach=lambda h, o=None: h.name, say=lambda s: None)
        self.assertEqual(got["failed"], ["cloud:7c9e6679@lychee"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))

    def test_a_stopped_app_cannot_answer_for_its_users(self):
        ms, _acc = self.machines()
        self.parts["running"] = []
        self.save()
        for part in ("cloud", "paperless", "git"):
            with self.subTest(part):
                script = erasemod.find_script(part, ms[0], "dora")
                self.assertEqual(self.run_here("lychee", script), b"KIWI-DOWN\n")

    def test_a_part_that_does_not_answer_keeps_the_account(self):
        self.parts["running"].remove("kn-immich-db")
        self.save()
        said = []
        got = self.erase(said=said)
        self.assertEqual(got["failed"], ["immich@lychee"])
        self.assertNotIn("accounts@lychee", got["erased"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))             # the account stays
        self.assertIn("cloud:7c9e6679@lychee", got["erased"])                                     # the rest is done
        self.assertTrue(any("stays until every app is done" in s for s in said), said)
        # a Jabber that is stopped: its addresses are its own, so the account does not wait for it
        self.parts["running"] = [c for c in self.parts["running"] if not c.startswith("kn-xmpp")] + ["kn-immich-db"]
        self.parts["stopped"] = ["kn-xmpp", "kn-xmpp-join"]
        self.save()
        rows = self.rows()
        self.assertEqual((rows["xmpp:kn-xmpp@lychee"]["error"], rows["xmpp:kn-xmpp@lychee"]["blocks"]), ("kn-xmpp does not run", False))
        self.assertEqual(rows["xmpp-join@lychee"]["blocks"], False)
        got = self.erase()
        self.assertEqual(got["failed"], [])
        self.assertIn("accounts@lychee", got["erased"])

    def test_a_stopped_page_is_reported_as_stopped(self):
        self.parts["running"].remove("kn-signup")
        self.parts["stopped"] = ["kn-signup"]
        self.save()
        row = self.rows()["signup@lychee"]
        self.assertIn("does not run there", row["error"])
        self.assertTrue(row["blocks"])

    def test_a_stopped_sign_up_page_is_said_not_skipped(self):
        self.parts["running"].remove("kn-signup")
        self.parts["stopped"] = ["kn-signup"]
        self.save()
        rows = self.rows()
        self.assertEqual((rows["signup@lychee"]["found"], rows["signup@lychee"]["blocks"]), (None, True))
        got = self.erase()
        self.assertIn("signup@lychee", got["failed"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))             # the account waits for it
        ms, _acc = self.machines()                                                       # and forgetting on a stopped page fails
        with self.assertRaisesRegex(KiwiError, "the sign-up page does not run"):
            self.run_here("lychee", erasemod.erase_script("signup", ms[0], "dora", {"signup": "accepted"}))
        self.parts["stopped"] = []                                                       # no sign-up page at all: no row
        self.save()
        self.assertNotIn("signup@lychee", self.rows())

    def test_an_answer_that_is_not_occs_own_is_a_failure(self):
        """Only occ's exact "user not found" means no user; "Class … not found" is Nextcloud failing."""
        self.parts["cloud_error"] = "Class \"OC\\\\Core\\\\Command\\\\User\\\\Info\" not found"
        self.save()
        row = self.rows()["cloud@lychee"]
        self.assertEqual((row["found"], row["blocks"]), (None, True))
        got = self.erase()
        self.assertIn("cloud@lychee", got["failed"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
        self.parts["cloud_error"] = ""
        self.parts["cloud"] = {}
        self.save()
        self.assertEqual(self.rows()["cloud@lychee"]["found"], False)

    def test_users_the_accounts_did_not_make_are_not_ticked(self):
        self.parts["cloud"] = {"dora": {"user_id": "dora", "backend": "Database"}}      # Nextcloud's own user of that name
        self.parts["git"][0] = forgejo(5, "dora")                       # Forgejo's own, with her very address
        self.parts["immich"]["dora@id.lychee.kiwi"]["oauth"] = ""       # the address, but not from a sign-in
        self.parts["paperless"][0]["uids"] = []
        self.save()
        rows = self.rows()
        for part in ("cloud", "git", "immich"):
            (key, row), = [(k, r) for k, r in rows.items() if r["part"] == part]
            self.assertEqual((row["found"], row["tick"], row["why"]), (True, False, "own"), part)
            self.assertRegex(key, "^%s:own-[0-9a-f]{8}@lychee$" % part)
        # "what is theirs there" is not one of the app's own
        self.assertEqual(self.erase(only=["cloud@lychee", "git@lychee", "immich@lychee", "paperless@lychee"])["erased"], ["accounts@lychee"])
        self.assertEqual(self.done(), [])

    def test_an_apps_own_user_of_the_name_goes_without_the_account(self):
        """Only Nextcloud's own user "dora" ticked: whose it is, nobody can say. The account of today was deleted with it."""
        self.parts["cloud"] = {"dora": {"user_id": "dora", "backend": "Database"}}
        self.save()
        key = next(k for k in self.rows() if k.startswith("cloud:own-"))
        said = []
        got = self.erase(only=[key], said=said)
        self.assertEqual((got["erased"], got["failed"]), ([key], []))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))
        self.assertIn("the account dora stays: nothing that is sure to be theirs was chosen", said)

    def test_the_apps_end_the_logins_before_the_note_of_the_id_goes(self):
        """The note went first, and nobody could tell Vaultwarden and Immich any more whose logins end."""
        deleted, forgotten = (os.path.join(self.tmp, n) for n in ("deleted", "forgotten"))
        for waits in (["Vaultwarden on lychee"], KiwiError("The accounts app does not answer"), []):
            seen, said = [], []
            for f in (deleted, forgotten):
                if os.path.exists(f):
                    os.remove(f)
            self.save()

            def tell(waits=waits, seen=seen):
                seen.append((os.path.exists(deleted), os.path.exists(forgotten)))
                if isinstance(waits, KiwiError):
                    raise waits
                return waits
            ms, acc = self.machines()
            got = erasemod.erase(ms, acc, "dora", only=["%s@lychee" % a for a in erasemod.IDS], run=self.run_here,
                                 reach=lambda h, o=None: h.name, say=said.append, tell=tell)
            self.assertEqual((seen, got["failed"]), ([(True, False)], []))
            self.assertEqual(got["waits"], waits if isinstance(waits, list) else ["Accounts (Kanidm)"])
            self.assertEqual(os.path.exists(forgotten), not waits)
            self.assertEqual(any("the name dora stays noted" in x for x in said), bool(waits))

    # ---- whose data it is: the one rule (erase.whose) -------------------------------------------------
    MIRA = "3d6f0a11-0c5e-4f1b-9a77-5b1f0c2d9e10"          # a colleague's account
    APPS = ("cloud", "git", "immich", "paperless")

    def users(self, **who):
        """What every app keeps: who={login: id or ""}; the first has dora's address."""
        self.parts["cloud"] = {(i or n): {"user_id": i or n} for n, i in who.items()}
        self.parts["git"] = [forgejo(n + 5, k, i) for n, (k, i) in enumerate(who.items())]
        self.parts["immich"] = {"%s@id.lychee.kiwi" % k: {"id": "%08d-0000-4000-8000-000000000000" % n, "oauth": i, "assets": 1, "gone": False}
                                for n, (k, i) in enumerate(who.items())}
        self.parts["paperless"] = [{"id": n + 5, "name": k, "uids": [i] if i else [], "documents": 1} for n, (k, i) in enumerate(who.items())]
        self.parts["git_api"] = {"users/%s/orgs?limit=50&page=1" % k: [] for k in who}

    def kinds(self):
        """{app: {id's start or "own": why, "theirs" when it is}} of the list, and what an erase with every key by its app alone deletes."""
        got = {}
        for r in self.where()["parts"]:
            if r["part"] in self.APPS and r["found"]:
                sub = r["key"].split(":")[1].split("@")[0]
                got.setdefault(r["part"], {})["own" if sub.startswith("own-") else sub] = r["why"] or "theirs"
        return got

    def test_whose_data_it_is_goes_by_the_id_alone(self):
        d, b, m = DORA[:8], BEFORE[:8], self.MIRA[:8]
        now, colleague = {"name": ["dora"], "uuid": [DORA]}, {"name": ["mira-k"], "uuid": [self.MIRA]}
        cases = (       # words, accounts now, deleted ones noted, what the apps keep, whose it is
            ("the usual case", [now], [], {"dora": DORA}, {d: "theirs"}),
            ("the same name again, the apps still hold the earlier one", [now], [BEFORE], {"dora": BEFORE}, {b: "earlier"}),
            ("the same name again, both there", [now], [BEFORE], {"dora": BEFORE, "dora1": DORA}, {b: "earlier", d: "theirs"}),
            ("a colleague was called dora and kept the address", [now, colleague], [], {"dora": self.MIRA}, {m: "other"}),
            ("renamed: her apps still have the old name", [now], [], {"dora-old": DORA}, {d: "theirs"}),
            ("deleted once", [colleague], [DORA], {"dora": DORA}, {d: "theirs"}),
            ("deleted twice", [colleague], [BEFORE, DORA], {"dora": DORA, "dora1": BEFORE}, {d: "earlier", b: "earlier"}),
            ("deleted twice, one left something", [colleague], [BEFORE, DORA], {"dora": DORA}, {d: "earlier"}),
            ("a deletion that was cut after its note", [now], [DORA], {"dora": DORA}, {d: "theirs"}),
            ("the same, then renamed", [dict(colleague, uuid=[DORA])], [DORA], {"dora": DORA}, {d: "other"}),
            ("an app's own user", [now], [], {"dora": ""}, {"own": "own"}))
        for words, people, earlier, there, want in cases:
            with self.subTest(words):
                for f in ("done.log", "deleted", "forgotten"):
                    if os.path.exists(os.path.join(self.tmp, f)):
                        os.remove(os.path.join(self.tmp, f))
                self.people, self.earlier = people + [{"name": ["emil"]}], [{"until": "2026-11-02", "id": x} for x in earlier]
                self.users(**there)
                self.save()
                got = self.kinds()
                want_docs = {k: "retention" for k in want}          # (a duty to keep comes first)
                self.assertEqual(got, {k: v for k, v in (
                    ("cloud", {k: v for k, v in want.items() if v != "other"}),         # (Nextcloud has no name of theirs to find it by)
                    ("git", want), ("immich", want), ("paperless", want_docs)) if v})
                # by itself, and with the apps' names alone: theirs, nothing else. Nextcloud's ids say whose it was
                for only in (None, ["%s@lychee" % a for a in self.APPS]):
                    self.erase(only=only)
                    ids = [x[2] for x in self.done() if x[0] == "cloud"]
                    self.assertEqual({x[:8] for x in ids}, {k for k, v in want.items() if v == "theirs"})
                    self.assertEqual({x[0] for x in self.done()} - {"paperless"}, {"cloud", "git", "immich"} if ids else set())
                # a row of another account's ticked: today's account stays, whatever its settings say
                for sub in (k for k, v in want.items() if v in ("earlier", "other")):
                    for f in ("done.log", "deleted"):
                        if os.path.exists(os.path.join(self.tmp, f)):
                            os.remove(os.path.join(self.tmp, f))
                    self.assertEqual(self.erase(only=["git:%s@lychee" % sub])["erased"], ["git:%s@lychee" % sub])
                    self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
                    self.erase(only=["cloud:%s@lychee" % sub], cloud={"company": True})
                    self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
        # an id that a tick was given for stays that one's: a list from before the name changed hands erases nothing of the new dora
        self.people, self.earlier = [now, {"name": ["emil"]}], [{"until": "2026-11-02", "id": BEFORE}]
        self.users(dora=DORA)
        self.save()
        for f in ("done.log", "deleted"):
            if os.path.exists(os.path.join(self.tmp, f)):
                os.remove(os.path.join(self.tmp, f))
        self.assertEqual(self.erase(only=["%s:%s@lychee" % (a, b) for a in self.APPS] + ["signup@lychee"])["erased"], ["signup@lychee"])
        self.assertFalse(self.done() or os.path.exists(os.path.join(self.tmp, "deleted")))

    def test_the_same_command_again_after_an_app_was_down_or_the_run_was_cut(self):
        """At each step the run is cut off; the same command again finishes hers and never takes another's."""
        only = ["%s@lychee" % a for a in self.APPS]
        steps = ["cloud", "git", "immich", "paperless", "deleted", "forgotten"]
        for stop in range(len(steps) + 1):
            with self.subTest(steps[:stop]):
                for f in ("done.log", "deleted", "forgotten"):
                    if os.path.exists(os.path.join(self.tmp, f)):
                        os.remove(os.path.join(self.tmp, f))
                self.people, self.earlier = [{"name": ["dora"], "uuid": [DORA]}, {"name": ["emil"]}], []
                self.users(**{"dora1": DORA, "dora": ""})           # hers, and one of each app's own with her name
                left = []

                class Cut(Exception):
                    pass

                def run(tgt, script, data=None, timeout=None):
                    out = self.run_here(tgt, script)
                    done = {x[0] for x in self.done()} | {f for f in ("deleted", "forgotten") if os.path.exists(os.path.join(self.tmp, f))}
                    for x in done - set(left):              # what is deleted is gone when it is asked again
                        left.append(x)
                        if x == "deleted":
                            self.people, self.earlier = [{"name": ["emil"]}], [{"until": "2026-12-22", "id": DORA}]
                        elif x == "forgotten":
                            self.earlier = []
                        else:
                            own = {"cloud": {"dora": {"user_id": "dora"}}, "git": [forgejo(6, "dora")], "paperless": self.parts["paperless"][1:],
                                   "immich": {k: v for k, v in self.parts["immich"].items() if not v["oauth"]}}
                            self.parts[x] = own[x]
                        self.save()
                        if len(left) == stop:
                            raise Cut()
                    return out
                self.save()
                ms, acc = self.machines()
                for _ in range(3):
                    try:
                        got = erasemod.erase(ms, acc, "dora", only=only, run=run, reach=lambda h, o=None: h.name, say=lambda s: None)
                        break
                    except Cut:
                        continue
                self.assertEqual(got["failed"], [])
                self.assertEqual(sorted({x[2] for x in self.done()}), sorted([DORA, "5 dora1", "00000000-0000-4000-8000-000000000000", "5"]))
                self.assertEqual(self.text("deleted").split(), ["dora"])

    def test_a_failed_account_delete_keeps_the_name_on_record(self):
        def run(tgt, script, **kw):
            if 'sh "$S" delete "$name"' in script:
                raise KiwiError("account deletion refused")
            return self.run_here(tgt, script, **kw)
        ms, acc = self.machines()
        acc["host"].modules = ["accounts"]
        got = erasemod.erase(ms, acc, "dora", run=run, reach=lambda h, o=None: h.name, say=lambda s: None)
        self.assertEqual(got["failed"], ["accounts@lychee"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))

    def test_the_name_is_somebody_elses_before_the_account_goes(self):
        asked = []

        def run(tgt, script, data=None, timeout=None):
            asked.append(script)
            if any("occ user:delete" in x for x in asked):
                self.people[0]["uuid"] = [BEFORE]
                self.save()
            return self.run_here(tgt, script)
        ms, acc = self.machines()
        said = []
        got = erasemod.erase(ms, acc, "dora", run=run, reach=lambda h, o=None: h.name, say=said.append)
        self.assertEqual(got["failed"], ["accounts@lychee"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
        self.assertTrue([x for x in said if "the account dora is another one now" in x], said)

    def test_a_request_of_a_name_that_several_accounts_had(self):
        self.earlier = [{"until": "2026-11-02", "id": BEFORE}]
        self.save()
        row = self.rows()["signup@lychee"]
        self.assertEqual((row["found"], row["tick"], row["why"]), (True, False, "shared"))

    def test_what_has_no_id_says_that_its_owner_is_not_known(self):
        """Whatever else the row says: a duty to keep Paperless's documents made a stranger's row read like the person's own."""
        self.users(dora="")
        self.save()
        rows = {r["part"]: r for r in self.where(cloud={"company": True})["parts"] if r["found"]}
        self.assertEqual((rows["paperless"]["why"], rows["cloud"]["why"]), ("retention", "retention"))
        for part in self.APPS + ("xmpp", "xmpp-join"):
            self.assertTrue(rows[part]["label"].endswith(", owner not known"), rows[part])
        self.assertNotIn("not known", rows["accounts"]["label"] + rows["signup"]["label"])

    def test_an_accepted_request_with_another_name_stays(self):
        other = {"name": "emil", "state": "accepted", "why": "his words"}
        self.signup["kn-signup"] = [self.signup["kn-signup"][0], other]
        self.save()
        ms, _acc = self.machines()
        self.run_here("lychee", erasemod.erase_script("signup", ms[0], "dora", {"signup": "accepted"}))
        self.assertEqual(json.loads(self.text("kn-signup-signup.json"))["requests"], [other])

    def test_a_waiting_request_cannot_be_forgotten_by_the_erase_script(self):
        ms, _acc = self.machines()
        for part in ("signup", "xmpp-join"):
            with self.subTest(part), self.assertRaisesRegex(KiwiError, "not a request that is answered"):
                erasemod.erase_script(part, ms[0], "dora", {"signup": "waiting"})

    def test_a_pending_request_is_left_to_the_accounts_page(self):
        self.signup["kn-signup"] = [{"name": "dora", "state": "waiting"}]
        self.save()
        got = self.erase(only=["signup:waiting@lychee"])
        self.assertIn("signup:waiting@lychee", got["by_hand"])
        self.assertEqual(self.requests("kn-signup"), ["dora"])

    def test_an_incomplete_sign_up_count_is_no_answer(self):
        out = "KIWI-SIGNUP accepted 1\nKIWI-SIGNUP denied 0\n"
        with self.assertRaisesRegex(KiwiError, "sign-up page did not answer"):
            erasemod.read_answer("signup", out, "dora", {"ids": []})

    def test_a_request_that_waits_is_nobodys(self):
        """Dora is deleted, somebody new asks for the name: only a person at the Accounts page answers that."""
        self.people, self.earlier = [{"name": ["emil"]}], [{"until": "2026-11-02", "id": DORA}]
        for state in ("waiting", "denied"):
            self.signup["kn-signup"] = [{"name": "dora", "why": "the newcomer's own words", "state": state}]
            self.save()
            row = next(r for k, r in self.rows().items() if k.startswith("signup"))
            self.assertEqual((row["key"], row["tick"]), ("signup:%s@lychee" % state, False))
            self.assertIn("owner not known", row["label"])
            self.erase()
            self.erase(only=["signup@lychee"])
            self.assertEqual(self.requests("kn-signup"), ["dora"], state)
        self.assertEqual(self.erase(only=["signup:denied@lychee"])["erased"], ["signup:denied@lychee"])          # ticked by a person
        self.assertEqual(self.requests("kn-signup"), [])
        # one that was accepted goes, and the one that waits beside it stays
        self.signup["kn-signup"] = [{"name": "dora", "why": w, "state": w} for w in ("accepted", "waiting", "denied")]
        self.save()
        self.assertIn("signup@lychee", self.erase()["erased"])
        self.assertEqual([r["state"] for r in json.loads(self.text("kn-signup-signup.json"))["requests"]], ["waiting", "denied"])

    def test_the_lookup_script_waits_for_the_account_ids(self):
        ms, _acc = self.machines()
        m = dict(ms[0], ids_error="accounts unavailable")
        for part in erasemod.BY_ID:
            with self.subTest(part), self.assertRaisesRegex(KiwiError, "accounts unavailable"):
                erasemod.find_script(part, m, "dora")

    def test_requests_wait_while_the_ids_are_not_known(self):
        self.people = []
        self.save()
        row = self.rows()["signup@lychee"]
        self.assertEqual((row["found"], row["blocks"]), (None, True))
        got = self.erase(only=["signup@lychee"])
        self.assertIn("signup@lychee", got["failed"])
        self.assertEqual(self.requests("kn-signup"), ["dora", "emil"])

    def test_one_deleted_account_goes_in_one_run(self):
        """Nothing "stays" of an account that is gone, and its name is free after the first run."""
        self.people, self.earlier = [{"name": ["emil"]}], [{"until": "2026-11-02", "id": DORA}]
        self.save()
        said = []
        got = self.erase(only=["%s:%s@lychee" % (a, DORA[:8]) for a in self.APPS], said=said)
        self.assertFalse(got["failed"])
        self.assertFalse([x for x in said if "stays" in x], said)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "forgotten")))

    def test_the_rows_kind_decides_not_the_look_of_its_key(self):
        """Forgejo's user of an LDAP login source: its id there is no id of ours, and may hold anything."""
        for other in ("dora", "uid=dora,ou=People,dc=example,dc=org", "Dora@Example.org", self.MIRA):
            for f in ("done.log", "deleted"):
                if os.path.exists(os.path.join(self.tmp, f)):
                    os.remove(os.path.join(self.tmp, f))
            self.users(dora=DORA)
            self.parts["git"] = [forgejo(5, "dora", other)]
            self.save()
            row = next(r for r in self.where()["parts"] if r["part"] == "git")
            self.assertEqual((row["why"], row["tick"]), ("other", False))
            self.assertRegex(row["key"], erasemod.KEY)
            self.assertEqual(self.erase(only=[row["key"]])["erased"], [row["key"]])
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")), other)          # today's account stays

    def test_a_paperless_user_with_two_sign_ins_is_theirs_only_when_both_are(self):
        self.parts["paperless"] = [{"id": 9, "name": "mira-k", "uids": [DORA, self.MIRA], "documents": 40}]
        self.save()
        row = next(r for r in self.where()["parts"] if r["part"] == "paperless")
        self.assertEqual((row["kind"], row["tick"]), ("other", False))
        self.erase(only=["paperless@lychee"])
        self.assertNotIn("paperless", [x[0] for x in self.done()])
        out = 'KIWI [{"id": 9, "uids": ["%s", "%s"], "documents": 40}]' % (DORA, self.MIRA)
        m = {"ids": [{"id": DORA, "until": ""}], "names": {DORA: "dora", self.MIRA: "mira-k"}}
        self.assertEqual(erasemod.theirs("paperless", out, "dora", m), (None, "not taken: another account's"))

    def test_two_accounts_with_the_same_short_id_are_not_one_choice(self):
        other = DORA[:8] + BEFORE[8:]
        self.earlier = [{"id": other, "until": "2026-11-02"}]
        self.parts["cloud"][other] = {"user_id": other, "backend": "user_oidc"}
        self.save()
        got = self.erase(only=["cloud:%s@lychee" % DORA[:8]])
        self.assertIn("cloud@lychee", got["failed"])
        self.assertEqual(self.done(), [])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))

    def test_nextcloud_is_asked_by_the_accounts_id(self):
        """An earlier dora's files are hers alone: shown apart, not ticked while somebody has the name now, and found by the id
        after her account was deleted too."""
        self.parts["cloud"][BEFORE] = {"user_id": BEFORE, "backend": "user_oidc"}
        self.parts["cloud"]["dora"] = {"user_id": "dora", "backend": "Database"}
        self.earlier = [{"until": "2026-11-02", "id": BEFORE}]
        self.save()
        rows = {k: (r["ref"], r["tick"], r["why"], r["label"]) for k, r in self.rows().items() if k.startswith("cloud")}
        before = "Files (Nextcloud), account until 2026-11-02"
        self.assertEqual(rows, {"cloud:7c9e6679@lychee": (DORA, True, "", "Files (Nextcloud)"),
                                "cloud:9b2c1f04@lychee": (BEFORE, False, "earlier", before),
                                "cloud:own-%s@lychee" % erasemod._mark("dora"): ("dora", False, "own", "Files (Nextcloud), owner not known")})
        got = self.erase()
        self.assertIn("cloud:9b2c1f04@lychee", got["kept"])
        self.assertEqual([d[2] for d in self.done() if d[0] == "cloud"], [DORA])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))        # the earlier one's id is needed still
        # the earlier one's files alone: whoever is called dora now keeps their account
        for name in ("deleted", "done.log"):
            os.remove(os.path.join(self.tmp, name))
        got = self.erase(only=["cloud:9b2c1f04@lychee"])
        self.assertEqual((got["erased"], [d[2] for d in self.done()]), (["cloud:9b2c1f04@lychee"], [BEFORE]))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))
        # her account was deleted before: both are found, and nobody has the name now
        self.people = [{"name": ["emil"]}]
        self.earlier.append({"until": "2026-12-20", "id": DORA})
        del self.parts["cloud"]["dora"]
        self.save()
        self.assertEqual({r["ref"]: r["tick"] for k, r in self.rows().items() if k.startswith("cloud")}, {DORA: False, BEFORE: False})
        # an id that is not known is no "not found": the account stays
        self.earlier.append({"until": "2026-12-21", "id": "x; rm -rf /"})
        self.save()
        row = self.rows()["cloud@lychee"]
        self.assertEqual((row["found"], row["blocks"], row["error"]), (None, True, "the accounts gave an id that is none"))
        self.assertIn("cloud@lychee", self.erase()["failed"])

    def test_a_complete_account_row_without_the_end_is_no_answer(self):
        out = "KIWI-LIST " + json.dumps(self.people)
        with self.assertRaisesRegex(KiwiError, "accounts app did not answer"):
            erasemod.read_answer("accounts", out, "dora", {})

    def test_a_list_cut_before_its_end_is_not_an_empty_app(self):
        for part in ("cloud", "git", "xmpp"):
            with self.subTest(part), self.assertRaisesRegex(KiwiError, "did not answer"):
                erasemod.read_answer(part, "", "dora", {"ids": []})

    def test_an_app_without_a_user_list_has_not_answered(self):
        for part in ("immich", "paperless"):
            with self.subTest(part), self.assertRaisesRegex(KiwiError, "did not answer"):
                erasemod.read_answer(part, "a warning\n", "dora", {"ids": []})

    def test_the_current_list_alone_does_not_say_who_had_the_name(self):
        _ms, acc = self.machines()

        def run(tgt, script, **kw):
            return ("KIWI-LIST " + json.dumps(self.people) + "\nKIWI-END\n").encode()
        with self.assertRaisesRegex(KiwiError, "did not say the person's id"):
            erasemod.ids(acc, "dora", run, lambda h, o=None: h.name)

    def test_a_named_account_without_its_id_blocks_erasure(self):
        del self.people[0]["uuid"]
        self.save()
        row = self.rows()["cloud@lychee"]
        self.assertEqual((row.get("blocks"), row.get("error")), (True, "the accounts did not say the person's id"))
        self.assertFalse(self.done())

    def test_invalid_user_json_stops_the_lookup(self):
        with self.assertRaisesRegex(KiwiError, "could not be read"):
            erasemod.users("immich", "KIWI [{", "dora", {"ids": []})

    def test_a_broken_directory_answer_is_no_list_of_accounts(self):
        with self.assertRaisesRegex(KiwiError, "could not be read"):
            erasemod.read_answer("accounts", "KIWI-LIST [{\nKIWI-END\n", "dora", {})

    def test_an_empty_list_of_accounts_is_no_answer(self):
        """accounts.sh lists [] when Kanidm's list fails: not taken for "no account"."""
        self.people = []
        self.save()
        row = self.rows()["accounts@lychee"]
        self.assertEqual((row["found"], row["blocks"]), (None, True))
        self.assertIn("accounts@lychee", self.erase()["failed"])

    def test_an_explicit_choice_that_has_disappeared_is_skipped(self):
        self.parts["cloud"] = {}
        self.save()
        got = self.erase(only=["cloud@lychee"])
        self.assertFalse(got["failed"])
        self.assertNotIn("cloud@lychee", got["erased"] + got["kept"])
        self.assertFalse(self.done())

    def test_an_absent_account_does_not_get_a_delete_command(self):
        ms, _acc = self.machines()
        script = erasemod.erase_script("accounts", ms[0], "dora", {"account": False})
        self.run_here("lychee", script)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))

    def test_someone_deleted_before_and_someone_nobody_knows(self):
        self.people = [{"name": ["emil"]}]
        self.save()
        rows = self.rows()
        self.assertEqual((rows["accounts@lychee"]["found"], rows["signup@lychee"]["found"]), (False, True))
        said = []
        got = self.erase(said=said)
        self.assertEqual((rows["signup@lychee"]["tick"], rows["signup@lychee"]["why"]), (False, "own"))        # no account to say whose it is
        self.assertNotIn("signup@lychee", got["erased"])
        self.assertEqual(self.erase(only=["signup@lychee"])["erased"], ["signup@lychee"])
        self.assertNotIn("accounts@lychee", got["erased"])
        self.assertIn("Accounts (Kanidm) on lychee: no account dora (deleted before)", said)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))     # no account to delete
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "forgotten")))
        self.parts.update(cloud={}, paperless=[], immich={}, git=[], xmpp={})
        self.signup = {"kn-signup": [], "kn-xmpp-join": []}
        self.save()
        got = self.where()
        self.assertFalse([r for r in got["parts"] if r.get("found")])
        self.assertEqual(got["backups"], {"days": 0, "text": "", "at": ""})     # nothing found: no backup holds it

    def test_a_nextcloud_user_cannot_be_an_occ_option(self):
        ms, _acc = self.machines()
        with self.assertRaisesRegex(KiwiError, "not a Nextcloud user"):
            erasemod.erase_script("cloud", ms[0], "dora", "--help")

    def test_forgejo_refuses_an_invalid_login_even_with_a_user_id(self):
        ms, _acc = self.machines()
        for login in ("", "dora/other", "x" * 41):
            with self.subTest(login), self.assertRaisesRegex(KiwiError, "not a Forgejo user"):
                erasemod.erase_script("git", ms[0], "dora", {"id": 5, "login": login})

    def test_forgejo_requires_a_positive_id_even_with_a_login(self):
        ms, _acc = self.machines()
        for uid in (0, -1):
            with self.subTest(uid), self.assertRaisesRegex(KiwiError, "not a Forgejo user"):
                erasemod.erase_script("git", ms[0], "dora", {"id": uid, "login": "dora"})

    def test_a_jabber_address_needs_a_valid_container_too(self):
        ms, _acc = self.machines()
        with self.assertRaisesRegex(KiwiError, "not an XMPP address"):
            erasemod.erase_script("xmpp", ms[0], "dora", {"container": "kn xmpp", "domain": "jabber.lychee.kiwi"})

    def test_nextcloud_refuses_an_invalid_user_reference(self):
        ms, _acc = self.machines()
        for ref in ("", "dora/other", "x" * 65):
            with self.subTest(ref), self.assertRaisesRegex(KiwiError, "not a Nextcloud user"):
                erasemod.erase_script("cloud", ms[0], "dora", ref)

    def test_a_part_not_supported_here_is_neither_asked_nor_erased(self):
        ms, _acc = self.machines()
        with self.assertRaisesRegex(KiwiError, "not asked"):
            erasemod.find_script("unknown", ms[0], "dora")
        with self.assertRaisesRegex(KiwiError, "not asked"):
            erasemod.read_answer("unknown", "", "dora", ms[0])
        with self.assertRaisesRegex(KiwiError, "not erased here"):
            erasemod.erase_script("unknown", ms[0], "dora", {})

    def test_paperless_requires_a_numeric_user_reference(self):
        ms, _acc = self.machines()
        with self.assertRaises((ValueError, KiwiError)):
            erasemod.erase_script("paperless", ms[0], "dora", "dora")

    def test_the_scripts_take_the_trash_too_and_check_what_they_get(self):
        ms, acc = self.machines()
        self.assertIn("global_objects", erasemod.find_script("paperless", ms[0], "dora"))
        self.assertIn("global_objects", erasemod.erase_script("paperless", ms[0], "dora", "7"))
        for bad in ("Dora", "d", "dora;rm", "../x", ""):
            with self.assertRaisesRegex(KiwiError, "2-32 lowercase"):
                erasemod.where(ms, acc, bad, run=self.run_here, reach=lambda h, o=None: h.name)
        with self.assertRaisesRegex(KiwiError, "not an app on a machine"):
            erasemod.erase(ms, acc, "dora", only=["cloud"], run=self.run_here, reach=lambda h, o=None: h.name)
        with self.assertRaisesRegex(KiwiError, "not an Immich user"):
            erasemod.erase_script("immich", ms[0], "dora", "1; drop table")
        with self.assertRaisesRegex(KiwiError, "not an XMPP address"):
            erasemod.erase_script("xmpp", ms[0], "dora", {"container": "kn-xmpp", "domain": "x; rm -rf /"})

    def test_how_long_the_backups_keep_it(self):
        fleet = types.SimpleNamespace(hosts={})

        def h(name, modules, module_settings, raw=None):
            fleet.hosts[name] = types.SimpleNamespace(name=name, hostname=name + ".kiwi", modules=modules, module_settings=module_settings,
                                                      role_settings_raw=dict(raw or {}, modules=modules), fleet=fleet)
            return fleet.hosts[name]
        server = h(name="quince", modules=["backup-server"], module_settings={"backup-server": {"keep_monthly": 0, "keep_weekly": 8}})
        data = h(name="lychee", modules=["cloud", "backup"], module_settings={}, raw={"backup": {"servers": ["https://backup.quince.kiwi/"]}})
        self.assertEqual(erasemod.backups([data, server], {"lychee"}), {"days": 56, "text": "up to 8 weeks", "at": "quince"})
        server.module_settings["backup-server"].update(keep_monthly=12, offsite_url="sftp://box.example.org:23/kiwi")
        self.assertEqual(erasemod.backups([data, server], {"lychee"})["text"], "up to 12 months, the offsite copy 30 days longer")
        server.module_settings["backup-server"].update(keep_yearly=2)       # the longest one counts, whatever its unit
        self.assertEqual(erasemod.backups([data, server], {"lychee"})["days"], 732)
        server.module_settings["backup-server"].update(keep_monthly=1, keep_yearly=0, keep_daily=90, offsite_url="")
        self.assertEqual(erasemod.backups([data, server], {"lychee"})["text"], "up to 90 days")
        server.module_settings["backup-server"].update(prune_every="off")   # nothing prunes it: no end, and it says so
        self.assertEqual(erasemod.backups([data, server], {"lychee"}), {"days": None, "text": "without an end, pruning is off on quince",
                                                                        "at": "quince"})
        server.module_settings["backup-server"].update(prune_every="week")
        # backlog 646, 2.15: another backup server's times, which has nothing of that machine
        other = h(name="fig", modules=["backup-server"], module_settings={"backup-server": {"keep_yearly": 10, "offsite_url": "sftp://x"}})
        self.assertEqual(erasemod.backups([data, other, server], {"lychee"}), {"days": 90, "text": "up to 90 days", "at": "quince"})
        other.role_settings_raw["backup-server"] = {"clients": ["lychee.kiwi"]}         # (it has them too)
        self.assertEqual(erasemod.backups([data, other, server], {"lychee"})["at"], "fig")
        other.role_settings_raw.pop("backup-server")
        data.role_settings_raw["backup"] = {"servers": ["https://backup.elsewhere.example"]}        # (none of the network's: all of them, as before)
        self.assertEqual(erasemod.backups([data, other, server], {"lychee"})["at"], "fig")
        data.modules = ["cloud"]                                            # that machine is not backed up
        self.assertEqual(erasemod.backups([data, server], {"lychee"})["days"], 0)


if __name__ == "__main__":
    unittest.main()
