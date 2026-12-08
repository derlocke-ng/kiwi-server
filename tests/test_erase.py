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
    up = a[-1] in parts["running"]
    print("true" if up else "false")
    sys.exit(0 if up else 1)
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
        print("KIWI " + json.dumps(parts["paperless"].get(env["KIWI_NAME"]) or {}))
elif cmd[:1] == ["psql"]:
    sql = sys.stdin.read()
    v = dict(x.split("=", 1) for x in cmd if "=" in x and not x.startswith("ON_"))
    if "select 'KIWI '" in sql:
        print("KIWI " + json.dumps(parts["immich"].get(v["name"]) or {}))
    else:
        said(["immich", c, v["ref"], " ".join(sql.split())])
elif cmd[:4] == ["forgejo", "admin", "user", "list"]:
    print("ID   Username Email                IsActive IsAdmin 2FA")
    for n, (uid, mail) in enumerate(parts["git"].items()):
        print("%d    %s %s true false false" % (n + 1, uid, mail))
elif cmd[:4] == ["forgejo", "admin", "user", "delete"]:
    said(["git", c, cmd[cmd.index("--username") + 1]])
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

ACCOUNTS_SH = r'''#!/bin/sh
case $1 in
    list) cat "$FAKE_STATE/people.json" ;;
    delete) echo "$2" >> "$FAKE_STATE/deleted"; printf '{"name": "%s", "deleted": true}\n' "$2" ;;
esac
'''

UUID = "0f8fad5b-d9cb-469f-a165-70867728950e"


class TestErase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-erase-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.rt = os.path.join(self.tmp, "rt")
        with open(self.rt, "w") as fh:
            fh.write(FAKE_RT.replace("@PY@", sys.executable))
        self.sh = os.path.join(self.tmp, "accounts.sh")
        with open(self.sh, "w") as fh:
            fh.write(ACCOUNTS_SH)
        for p in (self.rt, self.sh):
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        self.parts = {
            "running": ["kn-signup", "nextcloud-aio-nextcloud", "kn-paperless", "kn-immich-db", "kn-git", "kn-xmpp", "kn-xmpp-join"],
            "cloud": {"dora": {"user_id": "dora", "backend": "user_oidc", "storage": {"used": 3 * 1024 ** 3}}},
            "paperless": {"dora": {"id": 7, "theirs": True, "documents": 3}},
            "immich": {"dora": {"id": UUID, "theirs": True, "assets": 120, "gone": False}},
            "git": {"dora": "dora@id.lychee.kiwi", "emil": "emil@example.org"},
            "xmpp": {"kn-xmpp": {"vhosts": ["jabber.lychee.kiwi"], "at": ["dora@jabber.lychee.kiwi"]}}}
        self.people = [{"name": ["dora"], "displayname": ["Dora"]}, {"name": ["emil"]}]
        self.signup = {"kn-signup": [{"name": "dora", "why": "made-up words of a made-up person", "state": "accepted"},
                                     {"name": "emil", "why": "someone else", "state": "waiting"}],
                       "kn-xmpp-join": [{"name": "dora", "why": "a Jabber address please", "state": "waiting"}]}
        self.reached = []
        self.save()

    def save(self):
        for name, data in (("parts.json", self.parts), ("people.json", self.people)):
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
                                         module_settings=settings or {}, role_settings={"runtime": self.rt})
        acc = host("lychee", ["accounts", "cloud", "paperless", "immich", "git", "xmpp", "vault"] + (["backup"] if backup else []),
                   {"accounts": {}, "cloud": cloud or {}})
        store = host("quince", ["backup-server"], {"backup-server": {"keep_daily": 7, "keep_weekly": 4, "keep_monthly": 6}})
        ms = [erasemod.machine(h, "kn", acc) for h in (acc, store)]
        return ms, ms[0]

    def where(self, **kw):
        self.reached = []
        ms, acc = self.machines(**kw)
        return erasemod.where(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: "core@" + h.name)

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
        self.assertIn("their request at the sign-up page", rows["accounts@lychee"]["what"])
        self.assertEqual((rows["cloud@lychee"]["tick"], rows["cloud@lychee"]["what"]),
                         (True, "their user, files, calendars and contacts (3.0 GB)"))
        # Paperless keeps documents under a duty to keep them: kept unless ticked
        self.assertEqual((rows["paperless@lychee"]["tick"], rows["paperless@lychee"]["why"]), (False, "retention"))
        self.assertEqual(rows["paperless@lychee"]["what"], "their user and 3 documents")
        self.assertEqual((rows["immich@lychee"]["tick"], rows["immich@lychee"]["ref"]), (True, UUID))
        self.assertEqual((rows["git@lychee"]["tick"], rows["git@lychee"]["ref"]), (True, "dora"))
        # Jabber keeps its own addresses: one of the same name may be someone else
        self.assertEqual((rows["xmpp@lychee"]["tick"], rows["xmpp@lychee"]["why"]), (False, "own"))
        self.assertIn("dora@jabber.lychee.kiwi", rows["xmpp@lychee"]["what"])
        self.assertIn("a request at its sign-up page", rows["xmpp@lychee"]["what"])
        self.assertEqual((rows["vault@lychee"]["found"], rows["vault@lychee"]["why"]), (None, "by hand"))
        self.assertEqual(got["backups"], {"days": 186, "text": "up to 6 months"})
        self.assertEqual(self.reached, ["core@lychee"])        # one look per machine; the backup machine keeps no part
        self.assertEqual(self.done(), [])                      # asking erases nothing

    def test_the_ticked_parts_are_erased_then_the_account(self):
        self.reached = []
        ms, acc = self.machines()
        said = []
        got = erasemod.erase(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: "core@" + h.name, say=said.append)
        self.assertEqual(got, {"erase": "dora", "erased": ["cloud@lychee", "git@lychee", "immich@lychee", "accounts@lychee"],
                               "kept": ["paperless@lychee", "xmpp@lychee"], "failed": [], "by_hand": ["vault@lychee"]})
        done = self.done()
        self.assertIn(["cloud", "nextcloud-aio-nextcloud", "dora"], done)
        self.assertIn(["git", "kn-git", "dora"], done)
        immich = next(d for d in done if d[0] == "immich")
        self.assertEqual(immich[2], UUID)
        self.assertIn("status = 'deleted'", immich[3])
        self.assertFalse([d for d in done if d[0] in ("paperless", "xmpp")])      # kept
        self.assertEqual(self.text("deleted").split(), ["dora"])
        # the sign-up page forgets the request with the person's words; the others' stay, and Jabber's too (kept)
        self.assertEqual(self.requests("kn-signup"), ["emil"])
        self.assertEqual(self.requests("kn-xmpp-join"), ["dora"])
        self.assertIn("Paperless on lychee: kept (retention duty)", said)
        self.assertIn("Jabber on lychee: kept (a user of its own with the same name)", said)
        self.assertNotIn("made-up words", json.dumps(got) + " ".join(said))          # nothing of the person but the name

    def test_a_part_ticked_by_hand_is_erased_and_one_left_out_is_kept(self):
        ms, acc = self.machines(cloud={"company": True})         # the company settings (another PR): a duty to keep
        self.reached = []
        rows = {r["key"]: r for r in erasemod.where(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: h.name)["parts"]}
        self.assertEqual((rows["cloud@lychee"]["tick"], rows["cloud@lychee"]["why"]), (False, "retention"))
        got = erasemod.erase(ms, acc, "dora", only=["paperless@lychee", "xmpp@lychee", "git@lychee"], run=self.run_here,
                             reach=lambda h, o=None: h.name, say=lambda s: None)
        self.assertEqual(sorted(got["erased"]), ["accounts@lychee", "git@lychee", "paperless@lychee", "xmpp@lychee"])
        self.assertEqual(sorted(got["kept"]), ["cloud@lychee", "immich@lychee"])
        done = self.done()
        self.assertIn(["paperless", "kn-paperless", "7"], done)
        self.assertIn(["xmpp", "kn-xmpp", "dora@jabber.lychee.kiwi"], done)
        self.assertEqual(self.requests("kn-xmpp-join"), [])

    def test_a_part_that_does_not_answer_keeps_the_account(self):
        self.parts["running"].remove("kn-immich-db")
        self.save()
        ms, acc = self.machines()
        said = []
        got = erasemod.erase(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: h.name, say=said.append)
        self.assertEqual(got["failed"], ["immich@lychee"])
        self.assertNotIn("accounts@lychee", got["erased"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))             # the account stays
        self.assertIn("cloud@lychee", got["erased"])                                     # the rest is done
        self.assertTrue(any("stays until every part is done" in s for s in said), said)
        self.assertEqual(self.requests("kn-signup"), ["dora", "emil"])
        # Jabber not asked: its addresses are its own, so the account does not wait for it
        self.parts["running"] += ["kn-immich-db"]
        self.parts["running"] = [c for c in self.parts["running"] if not c.startswith("kn-xmpp")]
        self.save()
        got = erasemod.erase(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: h.name, say=said.append)
        self.assertEqual((got["failed"], got["kept"][-1]), ([], "xmpp@lychee"))
        self.assertIn("accounts@lychee", got["erased"])

    def test_users_the_accounts_did_not_make_are_not_ticked(self):
        self.parts["cloud"]["dora"]["backend"] = "Database"                  # Nextcloud's own user of that name
        self.parts["git"]["dora"] = "dora@example.org"                       # Forgejo's own, another address
        self.parts["immich"]["dora"]["theirs"] = False
        self.save()
        rows = {r["key"]: r for r in self.where()["parts"]}
        for k in ("cloud@lychee", "git@lychee", "immich@lychee"):
            self.assertEqual((rows[k]["found"], rows[k]["tick"], rows[k]["why"]), (True, False, "own"), k)

    def test_someone_deleted_before_and_someone_nobody_knows(self):
        self.people = [{"name": ["emil"]}]
        self.save()
        rows = {r["key"]: r for r in self.where()["parts"]}
        self.assertEqual(rows["accounts@lychee"]["ref"], {"account": False, "signup": 1})    # their request is still there
        self.assertEqual(rows["cloud@lychee"]["found"], True)
        ms, acc = self.machines()
        got = erasemod.erase(ms, acc, "dora", run=self.run_here, reach=lambda h, o=None: h.name, say=lambda s: None)
        self.assertIn("accounts@lychee", got["erased"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "deleted")))     # no account to delete
        self.parts.update(cloud={}, paperless={}, immich={}, git={}, xmpp={})
        self.signup = {"kn-signup": [], "kn-xmpp-join": []}
        self.save()
        got = self.where()
        self.assertFalse([r for r in got["parts"] if r.get("found")])
        self.assertEqual(got["backups"], {"days": 0, "text": ""})            # nothing found: no backup holds it

    def test_names_and_parts_are_checked(self):
        ms, acc = self.machines()
        for bad in ("Dora", "d", "dora;rm", "../x", ""):
            with self.assertRaisesRegex(KiwiError, "2-32 lowercase"):
                erasemod.where(ms, acc, bad, run=self.run_here, reach=lambda h, o=None: h.name)
        with self.assertRaisesRegex(KiwiError, "not a part on a machine"):
            erasemod.erase(ms, acc, "dora", only=["cloud"], run=self.run_here, reach=lambda h, o=None: h.name)
        with self.assertRaisesRegex(KiwiError, "not an Immich user"):
            erasemod.erase_script("immich", ms[0], "dora", "1; drop table")

    def test_how_long_the_backups_keep_it(self):
        h = types.SimpleNamespace
        server = h(name="quince", modules=["backup-server"], module_settings={"backup-server": {"keep_monthly": 0, "keep_weekly": 8}})
        data = h(name="lychee", modules=["cloud", "backup"], module_settings={})
        self.assertEqual(erasemod.backups([data, server], {"lychee"}), {"days": 56, "text": "up to 8 weeks"})
        server.module_settings["backup-server"].update(keep_monthly=12, offsite_url="sftp://box.example.org:23/kiwi")
        self.assertEqual(erasemod.backups([data, server], {"lychee"})["text"], "up to 12 months, the copy at another place too")
        data.modules = ["cloud"]                                            # that machine is not backed up
        self.assertEqual(erasemod.backups([data, server], {"lychee"})["days"], 0)


if __name__ == "__main__":
    unittest.main()
