"""Open a backup (openbackup.py, backlog 604): what a machine's backups hold, read on the backup server, with restic's answers
made up here as restic 0.20.0 gives them. The real restic: kiwi-modules' tests/apps/backup-open.sh."""
import io
import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), HERE]

from test_kiwiserver import WebBase  # noqa: E402
from kiwiserver import backup, cli, openbackup, remote, store as storemod, ui, util  # noqa: E402
from kiwiserver.openbackup import Refused  # noqa: E402

FLEET = """fleet: kiwi
defaults:
  domain: home
  timezone: Europe/Berlin
  admin: {user: core}
hosts:
  papaya:
    role: master
    master: {vpn-server: {wg_host: vpn.example.org}}
  lime:
    role: node
    node:
      docker_dir: /srv/docker
      modules: [vpn-client, reverse-proxy, cloud, vault, backup]
      cloud: {nextcloud_datadir: /mnt/data/nextcloud, shared_folders: {Family: /mnt/data/family, Everything: /mnt/data, Docker: /srv}}
      backup: {servers: [https://backup.pear.home, https://store.home]}
  pear:
    role: node
    node: {modules: [vpn-client, reverse-proxy, backup-server], backup-server: {clients: [lime.home, old.home]}}
  plum:
    role: node
    node: {modules: [vpn-client, reverse-proxy, backup-server], docker_dir: /opt/docker, backup-server: {backup_domain: store.home, data_dir: /mnt/store}}
  fig:
    role: node
    node: {modules: [vpn-client, reverse-proxy, backup-server], backup-server: {clients: [other.home]}}
  kiwano:
    role: node
    node: {modules: [vpn-client, reverse-proxy]}
"""
DATA = "/source/mnt/data/nextcloud"
A, B, C, V = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
PW = "derived-secret"


def snap(ident, at, tags, paths, host="lime.home", size=1000):
    return {"time": at, "tree": "0" * 64, "paths": paths, "hostname": host, "username": "root", "tags": tags, "original": "e" * 64,
            "program_version": "restic 0.20.0", "summary": {"total_files_processed": 3, "total_bytes_processed": size}, "id": ident, "short_id": ident[:8]}


ROOTS = ["/source/mnt/data", DATA, "/source/mnt/data/family", "/volume/nextcloud_aio_nextcloud"]
SNAPS = [snap(A, "2026-12-26T02:14:00.123456789Z", ["cloud", "bulk", "rewrite"], ROOTS, size=212 * 10**9),
         snap("f" * 64, "2026-12-26T02:14:00.123456789Z", ["cloud", "frozen", "rewrite"], ["/volume/nextcloud_aio_database"], size=10**9),
         snap(B, "2026-12-25T02:14:00Z", ["cloud", "bulk"], ROOTS),
         snap(V, "2026-12-26T02:15:00Z", ["vault", "bulk", "rewrite"], ["/source/srv/docker/vault"])]


def node(path, kind="file", size=5, at="2026-12-25T18:42:11.5Z", **more):
    r = {"name": path.rsplit("/", 1)[1], "type": kind, "path": path, "uid": 33, "gid": 33, "mode": 420, "permissions": "-rw-r--r--", "mtime": at,
         "atime": at, "ctime": at, "inode": 7, "message_type": "node", "struct_type": "node"}
    return dict(r, **dict({"size": size} if kind == "file" else {}, **more))


class Net(unittest.TestCase):
    """A network of its own on a disk, whose backup servers are a script here: `ssh` answers what self.says has."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        os.mkdir(os.path.join(self.tmp, "secrets"))
        with open(os.path.join(self.tmp, "secrets", "seed"), "wb") as f:
            f.write(b"\x07" * 32)
        with open(self.path, "w") as f:
            f.write(FLEET)
        self.asked, self.snaps, self.tree, self.rc = [], {"pear": SNAPS, "plum": SNAPS[:1]}, {}, {}
        for what, new in (("reach", lambda h, o=None: "core@" + h.name), ("Pieces", self.pieces)):
            p = unittest.mock.patch.object(remote, what, new)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(util.network_zone, None)
        util.network_zone(self.path)

    def pieces(self, tgt, script, data=b"", **_kw):
        host, ident, path, rest = data.split(b"\0")
        name, mode = tgt.split("@")[1], script.split()[-1]
        self.asked.append({"at": name, "script": script, "host": host.decode(), "id": ident.decode(), "path": path.decode(), "rest": rest.decode()})
        if mode == "snapshots":
            out = json.dumps(self.snaps.get(name, [])).encode()
        else:
            top, all_of = path.decode(), next(s for s in self.snaps[name] if s["id"] == ident.decode())
            rows = [dict(all_of, message_type="snapshot")] + [n for n in self.tree.get(top, [])]
            out = "".join(json.dumps(r) + "\n" for r in rows).encode()
        rc = self.rc.get((name, mode), 0)

        class Out:
            def __enter__(self):
                return self

            def __exit__(self, *_e):
                pass

            def __iter__(self):
                for i in range(0, len(out), 700):
                    yield out[i:i + 700]
                if rc:
                    e = util.KiwiError("%s: Fatal: /source/mnt/data/nextcloud/anna said no" % tgt)
                    e.status = rc
                    raise e
        return Out()

    def folder(self, path, *nodes):
        self.tree[path] = [node(path, "dir")] + list(nodes)

    def ask(self, name="lime", **q):
        fleet, roles, ms = cli.load(unittest.mock.Mock(fleet=self.path, porcelain=True))
        out = io.StringIO()
        rc = openbackup.command(fleet, roles, ms, fleet.hosts[name], json.dumps(q).encode(), out)
        said = json.loads(out.getvalue())
        self.assertEqual(rc, 0 if "answer" in said else 1)
        return said.get("answer") or said

    def refused(self, status, name="lime", **q):
        said = self.ask(name, **q)
        self.assertEqual(said.get("status"), status, said)
        self.assertNotIn("anna", said["error"])
        return said["error"]


class TestWhoKeepsThem(Net):
    def test_the_servers_that_take_its_backups_and_no_other(self):
        """By their clients and by the machine's own list, a name of its own and a data directory of its own too; the machine
        itself is not asked."""
        got = self.ask(what="open")
        self.assertEqual({x["at"] for x in self.asked}, {"pear", "plum"})
        self.assertEqual({x["script"] for x in self.asked}, {"exec bash /home/user/docker/kiwi/backup-open.sh snapshots",
                                                             "exec bash /opt/docker/kiwi/backup-open.sh snapshots"})
        self.assertEqual({(x["host"], x["id"], x["path"]) for x in self.asked}, {("lime.home", "", "")})
        self.assertEqual(got["missed"], [])
        self.assertEqual([(b["source"], b["app"], b["kind"], b["id"][:1]) for b in got["backups"]],
                         [("pear", "vault", "bulk", "d"), ("pear", "cloud", "bulk", "a"), ("pear", "cloud", "frozen", "f"), ("plum", "cloud", "bulk", "a"),
                          ("pear", "cloud", "bulk", "b")])
        self.assertEqual({a["app"]: (a["backups"], a["sources"], a["size"], a["opens"]) for a in got["apps"]},
                         {"cloud": (2, ["pear", "plum"], 213 * 10**9, True), "vault": (1, ["pear"], 1000, False)})

    def test_the_password_is_the_one_a_prune_uses_and_goes_on_standard_input(self):
        fleet, roles, ms = cli.load(unittest.mock.Mock(fleet=self.path, porcelain=True))
        lime, plum = fleet.hosts["lime"], fleet.hosts["plum"]
        for h in (lime, plum):
            cli.rolesmod.resolve_settings(roles[h.role], h, ms)
        rt, repo, image, pw = backup.repository(plum, lime)
        self.assertEqual((rt, repo), ("podman", "/mnt/store/lime.home"))
        self.assertEqual(pw, lime.secrets.derive_secret("lime.home", "backup", "repo_password"))
        self.assertIn("restic/restic:", image)
        self.ask(what="open")
        self.assertEqual({x["rest"] for x in self.asked}, {pw + "\n"})
        self.assertNotIn(pw, json.dumps([x["script"] for x in self.asked]))

    def test_a_password_written_in_the_file_counts(self):
        with open(self.path, "w") as f:
            f.write(FLEET.replace("backup: {servers:", "backup: {repo_password: my-own-one, servers:"))
        self.ask(what="open")
        self.assertEqual({x["rest"] for x in self.asked}, {"my-own-one\n"})

    def test_without_a_seed_none_is_made(self):
        os.remove(os.path.join(self.tmp, "secrets", "seed"))
        self.refused(503, what="open")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "secrets", "seed")))
        self.assertEqual(self.asked, [])

    def test_a_machine_without_backups_and_a_server_that_is_not_its(self):
        self.refused(404, "kiwano", what="open")
        self.refused(404, what="ls", app="cloud", source="fig", id=A)
        self.assertEqual(self.asked, [])

    def test_one_server_that_does_not_answer_is_said_beside_the_others(self):
        self.rc["pear", "snapshots"] = 66
        got = self.ask(what="open")
        self.assertEqual(got["missed"], [{"source": "pear", "error": "The backup disk of pear is not mounted."}])
        self.assertEqual([b["source"] for b in got["backups"]], ["plum"])
        self.folder(DATA)
        self.assertEqual(self.ask(what="ls", app="cloud")["backup"]["source"], "plum")
        self.rc["plum", "snapshots"] = 12
        self.refused(503, what="ls", app="cloud")

    def test_each_failure_in_words_and_never_what_restic_said(self):
        for rc, status in ((1, 502), (10, 404), (11, 409), (12, 502), (66, 503), (67, 503), (75, 429), (124, 504), (127, 503)):
            self.rc["pear", "snapshots"] = rc
            self.assertNotIn("Fatal", self.refused(status, what="ls", app="cloud", source="pear", id=A))

    def test_what_is_not_as_the_backup_app_writes_it_is_no_backup(self):
        self.snaps["plum"] = []
        self.snaps["pear"] = [snap(A, "2026-12-26T02:14:00Z", *x) for x in (
            (["cloud", "bulk"], ROOTS, "pear.home"), (["cloud", "bulk"], ROOTS, "lime.home.pending"), (["cloud"], ROOTS), (["bulk"], ROOTS),
            (["cloud", "bulk", "other"], ROOTS), (["cloud", "bulk", "frozen"], ROOTS), (None, ROOTS))] + [
            snap("latest", "2026-12-26T02:14:00Z", ["cloud", "bulk"], ROOTS), snap(A, "yesterday", ["cloud", "bulk"], ROOTS), "text"]
        self.assertEqual(self.ask(what="open")["backups"], [])
        self.refused(404, what="ls", app="cloud", source="pear", id=A)

    def test_two_runs_in_one_minute_stay_two(self):
        self.snaps = {"pear": [snap(A, "2026-12-26T02:14:01Z", ["cloud", "bulk"], ROOTS), snap(B, "2026-12-26T02:14:40Z", ["cloud", "bulk"], ROOTS)]}
        got = self.ask(what="open")
        self.assertEqual([b["id"] for b in got["backups"]], [B, A])
        self.assertEqual(got["apps"][0]["backups"], 2)

    def test_many_backups_come_a_page_at_a_time(self):
        self.snaps = {"pear": [snap("%064x" % i, "2026-01-01T00:%02d:%02dZ" % (i // 60, i % 60), ["cloud", "bulk"], ROOTS) for i in range(450)]}
        got, seen = self.ask(what="open"), []
        while True:
            seen += [b["id"] for b in got["backups"]]
            self.assertLessEqual(len(got["backups"]), 200)
            if not got["next"]:
                break
            got = self.ask(what="open", cursor=got["next"])
        self.assertEqual((len(seen), len(set(seen)), got["apps"][0]["backups"]), (450, 450, 450))

    def test_a_prune_can_take_the_boundary_between_pages(self):
        self.snaps = {"pear": [dict(SNAPS[0], id="%064x" % i) for i in reversed(range(201))], "plum": SNAPS[:1]}
        first = self.ask(what="open")
        self.snaps["pear"] = [s for s in self.snaps["pear"] if s["id"] != first["backups"][-1]["id"]]
        second = self.ask(what="open", cursor=first["next"])
        self.assertEqual([(b["source"], b["id"]) for b in second["backups"]], [("pear", "%064x" % 200), ("plum", A)])
        self.refused(400, what="open", app="cloud", cursor=first["next"])


class TestWhichFolders(Net):
    def setUp(self):
        super().setUp()
        self.folder(DATA, *[node(DATA + "/" + n, "dir") for n in ("anna", "ben k.", "appdata_oc1x", "updater-oc1x", "files_external", "files_encryption", "__groupfolders", ".hidden")],
                    node(DATA + "/nextcloud.log"), node(DATA + "/odd", "symlink"))
        self.folder(DATA + "/anna", *[node(DATA + "/anna/" + n, "dir") for n in ("files", "files_versions", "files_trashbin", "files_encryption", "uploads", "cache")])
        self.folder(DATA + "/anna/files", node(DATA + "/anna/files/Photos", "dir"), node(DATA + "/anna/files/notes.txt"))

    def ls(self, *path, root=1, **q):
        return self.ask(**dict({"what": "ls", "app": "cloud", "source": "pear", "id": A, "root": root, "path": list(path)}, **q))

    def names(self, got):
        return [e["name"] for e in got["entries"]]

    def test_the_people_first_and_nextclouds_own_files_never(self):
        got = self.ask(what="ls", app="cloud")
        self.assertEqual((got["backup"]["id"], got["backup"]["source"], got["root"], got["path"]), (A, "pear", 1, []))
        self.assertEqual(self.names(got), ["anna", "ben k."])
        self.assertEqual(self.names(self.ls("anna")), ["files", "files_trashbin", "files_versions"])
        self.assertEqual(self.names(self.ls("anna", "files")), ["Photos", "notes.txt"])

    def test_the_roots_a_person_may_open(self):
        """The data directory and the shared folder; not one that holds the data directory or the apps' folders, nor a volume."""
        got = self.ask(what="ls", app="cloud")
        self.assertEqual(got["backup"]["roots"], [{"root": 1, "label": ""}, {"root": 2, "label": "Family"}])
        self.folder("/source/mnt/data/family", node("/source/mnt/data/family/.hidden"), node("/source/mnt/data/family/Trip", "dir"))
        self.assertEqual(self.names(self.ls(root=2)), ["Trip", ".hidden"])
        for root in (3, 4, 999):
            self.assertEqual(self.ls("x", root=root)["status"], 403, root)
        self.assertEqual(self.ls("x", root=0)["status"], 403)

    def test_a_shared_folder_is_compared_as_the_machine_reads_it(self):
        host = unittest.mock.Mock(module_settings={"cloud": {"nextcloud_datadir": "/mnt/data/cloud", "shared_folders": {
            "inside": "/home/user/docker/cloud",
            "a": "/mnt/x/../data/cloud/anna", "b": "//mnt/data", "c": "/mnt/data/family", "d": "mnt/data/none", "": "/mnt/films/"}}}, role_settings={"docker_dir": "/home/user/docker"})
        self.assertEqual(openbackup.cloud(host), [("/mnt/data/cloud", "", "people"), ("/mnt/films", "/mnt/films", "all"), ("/mnt/data/family", "c", "all")])

    def test_a_shared_folder_that_restic_lists_first(self):
        """restic sorts a backup's folders by their path, so a shared one can be number 0: it opens, and is not taken for "none named"."""
        paths = ["/source/mnt/data/family", DATA]
        self.snaps["pear"] = [snap(A, "2026-12-26T02:14:00Z", ["cloud", "bulk", "rewrite"], paths), snap(B, "2026-12-25T02:14:00Z", ["cloud", "bulk"], paths[1:])]
        self.folder(paths[0], *[node(paths[0] + "/%03d" % i) for i in range(201)])
        got = self.ls(root=0)
        self.assertEqual((got["root"], got["whose"], len(got["entries"]), got["entries"][0]["name"]), (0, "all", 200, "000"))
        self.assertEqual(self.names(self.ls(root=0, cursor=got["next"])), ["200"])
        self.assertEqual(self.names(self.ask(what="ls", app="cloud", source="pear", id=A)), ["anna", "ben k."])        # (none named: the people)
        f = ui.backup_files_place("lime", got)["parts"][0]
        self.assertEqual([c["label"] for c in f["crumbs"]], ["All", "Family"])
        self.assertEqual(f["crumbs"][0]["q"]["root"], 1)
        self.assertEqual([(d["q"]["source"], d["q"]["root"], d["on"]) for d in f["days"] if d["q"]["id"] == A],
                         [("plum", 2, False), ("pear", 0, True)])
        # the day before had no shared folder: its files, from the top, and no path of the other one
        before = next(d["q"] for d in f["days"] if d["q"]["id"] == B)
        self.assertEqual((before["id"], before["path"]), (B, []))
        self.assertEqual(self.names(self.ask(what="ls", **before)), ["anna", "ben k."])

    def test_folders_that_hold_keys_or_settings_are_refused_whoever_asks(self):
        before = len(self.asked)
        for path in (["appdata_oc1x"], ["anna", "files_encryption"], ["anna", "uploads", "x"], ["updater-oc1x"], [".hidden"], ["__groupfolders", "1"],
                     ["files_external"], ["anna", "files_trashbin", "keys"]):
            self.assertEqual(self.ls(*path)["status"], 403, path)
        self.assertEqual({x["script"].split()[-1] for x in self.asked[before:]}, {"snapshots"})     # (restic was asked for no folder)

    def test_a_path_is_steps_and_nothing_else(self):
        for path in ([".."], ["anna", "files", "."], ["anna", "files", ""], ["anna/files"], ["anna", "files", "a\\b"], ["anna", "files", "C:"],
                     ["anna", "files", "a\0b"], ["anna", "files", "a\nb"], ["anna", "files", "a\x7f"], ["anna", "files", "a\x85"], ["anna", "files", "a\ufffdb"],
                     ["anna", "files", "\udc80"], ["anna", "files", 1], ["anna", "files", None], "anna", {"0": "anna"}, ["anna", "files", "a" * 4097]):
            self.assertEqual(self.refused_ls(path), 400, path)
        self.assertEqual(self.asked, [])

    def refused_ls(self, path):
        return self.ask(what="ls", app="cloud", source="pear", id=A, root=1, path=path).get("status")

    def test_the_question_has_its_fields_and_no_other(self):
        whole = {"what": "ls", "app": "cloud", "source": "pear", "id": A, "root": 1, "path": []}
        for change in ({"id": "latest"}, {"id": A[:8]}, {"id": A.upper()}, {"id": A + "\n"}, {"source": "pear; id"}, {"source": "/mnt"}, {"source": ""}, {"app": "vault"},
                       {"app": ""}, {"app": "../cloud"}, {"root": -1}, {"root": True}, {"root": "1"}, {"root": 1.0}, {"sort": "size"}, {"cursor": 5}, {"repo": "/mnt/x"},
                       {"mount": "/"}, {"what": "dump"}, {"cursor": "200.0000000000000000"}, {"cursor": "x"}, {"cursor": "-1." + "0" * 16}):
            self.assertEqual(self.ask(**dict(whole, **change)).get("status"), 400, change)
        for raw in (b"", b"[]", b"{", b"\xff", b"[" * 100000, b" " * 70000 + b"{}"):
            with self.assertRaises(Refused) as e:
                openbackup.question(raw)
            self.assertEqual(e.exception.status, 400)
        self.assertEqual(self.ask(what="ls", app="cloud", path=["anna"])["status"], 400)     # (a folder is named with its backup)

    def test_names_as_they_are_go_to_restic_whole(self):
        odd = ["-rf", "it's \"$(id)\" `x`", "Über uns 🌲", " space "]
        top = "/".join([DATA, "anna", "files"] + odd)
        self.folder(top, node(top + "/<b>.txt"))
        self.assertEqual(self.names(self.ls("anna", "files", *odd)), ["<b>.txt"])
        self.assertEqual(self.asked[-1]["path"], top)
        self.assertEqual(self.asked[-1]["script"], "exec bash /home/user/docker/kiwi/backup-open.sh ls")

    def test_a_folder_that_is_none(self):
        """Not there, a file, a link: restic lists nothing, or the file alone."""
        self.assertEqual(self.ls("anna", "files", "Gone")["status"], 404)
        top = DATA + "/anna/files/notes.txt"
        self.tree[top] = [node(top)]
        self.assertEqual(self.ls("anna", "files", "notes.txt")["status"], 404)

    def test_what_restic_did_not_say_of_this_folder_is_not_shown(self):
        """A record of another folder, or one whose name is not the end of its path (a repository made to mislead)."""
        top = DATA + "/anna/files"
        self.folder(top, node(top + "/a"), node(top + "/deep/b"), node(DATA + "/ben k./files/c"), node(top + "/d", name="e"), node(top + "/x", name="../x"),
                    node(top + "/deep/y", name="deep/y"))
        self.assertEqual(self.names(self.ls("anna", "files")), ["a"])

    def test_names_that_cannot_be_a_step_are_shown_and_do_not_open(self):
        top = DATA + "/anna/files"
        self.folder(top, node(top + "/12:30", "dir"), node(top + "/bad\ufffdname", "dir"), node(top + "/fine", "dir"), node(top + "/pipe", "fifo"), node(top + "/ln", "symlink"))
        self.assertEqual([(e["name"], e["type"], e["opens"]) for e in self.ls("anna", "files")["entries"]],
                         [("12:30", "dir", False), ("bad\ufffdname", "dir", False), ("fine", "dir", True), ("ln", "link", False), ("pipe", "other", False)])


class TestPages(Net):
    TOP = DATA + "/anna/files/Photos"

    def setUp(self):
        super().setUp()
        days = [(2026, 12, 300), (2026, 11, 40), (2024, 1, 60), (2019, 7, 10)]
        self.files = [node("%s/IMG_%d%02d_%03d.jpg" % (self.TOP, y, m, i), at="%d-%02d-10T10:%02d:%02d.25Z" % (y, m, i // 60, i % 60), size=1000)
                      for y, m, n in days for i in range(n)]
        self.folder(self.TOP, *(self.files + [node(self.TOP + "/Scans", "dir"), node(self.TOP + "/albums", "dir")]))

    def ls(self, **q):
        return self.ask(**dict({"what": "ls", "app": "cloud", "source": "pear", "id": A, "root": 1, "path": ["anna", "files", "Photos"]}, **q))

    def test_newest_first_by_month_and_page_by_page(self):
        got = self.ls()
        self.assertEqual([e["name"] for e in got["entries"][:3]], ["albums", "Scans", "IMG_202612_299.jpg"])
        self.assertEqual((len(got["entries"]), got["count"], got["before"]), (200, {"folders": 2, "files": 410, "size": 410000}, None))
        self.assertEqual(got["months"], {"2026-12": 300, "2026-11": 40, "2024-01": 60, "2019-07": 10})
        seen, page = [e["name"] for e in got["entries"]], got
        while page["next"]:
            page = self.ls(cursor=page["next"])
            seen += [e["name"] for e in page["entries"]]
        self.assertEqual((len(seen), len(set(seen))), (412, 412))
        self.assertEqual(self.ls(cursor=page["before"])["begin"], 200)

    def test_a_year_is_a_jump_in_the_list(self):
        years = dict(self.ls()["years"])
        self.assertEqual(list(years), ["2026", "2024", "2019"])
        got = self.ls(cursor=years["2024"])
        self.assertEqual((got["entries"][0]["month"], len(got["entries"]), got["next"]), ("2024-01", 70, None))

    def test_a_page_belongs_to_its_folder_and_its_order(self):
        nxt = self.ls()["next"]
        for change in ({"sort": "name"}, {"id": B}, {"path": ["anna", "files"]}):
            self.folder(DATA + "/anna/files")
            self.assertEqual(self.ls(cursor=nxt, **change)["status"], 400, change)

    def test_by_name(self):
        got = self.ls(sort="name")
        self.assertEqual([e["name"] for e in got["entries"][:3]], ["albums", "Scans", "IMG_201907_000.jpg"])
        self.assertEqual(got["years"], [])

    def test_older_backups_while_on_a_folders_second_page(self):
        self.snaps["pear"] = [SNAPS[0]] + [dict(SNAPS[2], id="%064x" % i) for i in range(199)]
        got = self.ls(cursor=self.ls()["next"])
        days = ui.backup_files_place("lime", got)["parts"][0]["days"]
        self.assertEqual((len(got["backups"]), days[-1]["label"]), (200, "Older backups"))
        self.snaps["plum"] = []
        older = self.ask(what="ls", **days[-1]["q"])
        self.assertEqual((older["entries"], older["next"]), (got["entries"], got["next"]))
        newest, last = ui.backup_files_place("lime", older)["parts"][0]["days"]
        self.assertEqual(self.ask(what="ls", **last["q"])["backup"]["id"], "%064x" % 198)
        self.assertEqual(self.ask(what="ls", **newest["q"])["begin"], 200)

    def test_the_month_is_the_networks(self):
        self.folder(self.TOP, node(self.TOP + "/a", at="2026-12-31T23:30:00Z"), node(self.TOP + "/b", at="no time"))
        self.assertEqual([(e["name"], e["month"], e["mtime"]) for e in self.ls()["entries"]], [("a", "2027-01", "2026-12-31T23:30:00Z"), ("b", None, None)])

    def test_a_folder_too_large_is_refused_and_not_read_on(self):
        read = []
        folder = openbackup.Source.folder

        def counted(*args):
            for entry in folder(*args):
                read.append(entry)
                yield entry
        with unittest.mock.patch.object(openbackup, "ENTRIES", 100), unittest.mock.patch.object(openbackup.Source, "folder", counted):
            self.assertIn("more than 100", self.refused(413, what="ls", app="cloud", source="pear", id=A, root=1, path=["anna", "files", "Photos"]))
        self.assertEqual(len(read), 101)

    def test_a_year_where_folders_fill_the_first_page(self):
        self.folder(self.TOP, *([node("%s/d%03d" % (self.TOP, i), "dir") for i in range(201)] + [node(self.TOP + "/a.jpg"), node(self.TOP + "/old", at="0001-01-01T00:00:00Z")]))
        got = self.ls()
        self.assertEqual([y for y, _c in got["years"]], ["2026", "0001"])
        self.assertEqual([e["name"] for e in self.ls(cursor=got["years"][0][1])["entries"]], ["a.jpg", "old"])
        ui.backup_files_place("lime", self.ls(cursor=got["years"][0][1]))           # (a date that no calendar has, as some cameras write)

    def test_the_lists_of_all_servers_have_one_limit(self):
        one = len(json.dumps(SNAPS)) + 10
        with unittest.mock.patch.object(openbackup, "LIST_MOST", one):
            self.assertEqual([m["error"].split(" holds")[1] for m in self.ask(what="open")["missed"]], [" too many backups of lime to list. Prune them first."])

    def test_the_newest_copy_its_place_and_its_size_are_one_servers(self):
        self.snaps = {"pear": [snap(B, "2026-12-26T02:14:00.123456780Z", ["cloud", "frozen"], ["/volume/x"]),
                               snap(A, "2026-12-26T02:14:00.123456789Z", ["cloud", "bulk"], ROOTS, size=7)],
                      "plum": [snap(C, "2026-12-26T02:14:00.123456789Z", ["cloud", "frozen"], ["/volume/x"], size=10)]}
        a, = self.ask(what="open")["apps"]
        self.assertEqual((a["size"], a["on"], sorted(a["sources"])), (7, "pear", ["pear", "plum"]))

    def test_two_of_one_minute_have_two_names(self):
        self.snaps["plum"] = []
        self.snaps["pear"] = [snap(i, "2026-12-26T02:14:%sZ" % s, ["cloud", "bulk"], ROOTS) for i, s in ((A, "01"), (B, "40"))]
        place = ui.backup_files_place("lime", self.ls())
        self.assertEqual([d["label"] for d in place["parts"][0]["days"]], ["26 Dec 2026, 03:14:40", "26 Dec 2026, 03:14:01"])

    def test_names_without_end_are_not_kept(self):
        """What a machine wrote that somebody broke into: every record may be long, all of them together may not."""
        top = DATA + "/anna/files"
        self.folder(top, *[node(top + "/" + c * 60) for c in "abc"])
        with unittest.mock.patch.object(openbackup, "LIST_MOST", 100000):
            self.assertEqual(len(self.ask(what="ls", app="cloud", source="pear", id=A, root=1, path=["anna", "files"])["entries"]), 3)
        with unittest.mock.patch.object(openbackup.Source, "backups", lambda s: [], create=False), unittest.mock.patch.object(openbackup, "LIST_MOST", 150):
            src = openbackup.Source.__new__(openbackup.Source)
            src.server = src.host = unittest.mock.Mock()
            src.pieces = lambda *a: contextlib.nullcontext([b'{"message_type": "snapshot", "id": "%s"}\n' % A.encode()] + [
                json.dumps(x).encode() + b"\n" for x in [dict(node(top, "dir"), message_type="node")] + [dict(node(top + "/" + c * 60), message_type="node") for c in "abc"]])
            with self.assertRaises(openbackup.Refused) as e:
                list(src.folder(A, top))
        self.assertEqual((e.exception.status, str(e.exception)), (413, "The names in this folder are too long to show."))

    def test_the_place(self):
        """The drafts of 28 Dec 2026: the crumbs without the word files, the months with their counts, the years, the ⋮."""
        got = self.ls()
        p = ui.backup_files_place("lime", got, {"cloud": "Files (Nextcloud)"})
        self.assertEqual((p["title"], p["sub"], [m["label"] for m in p["menu"]]), ("Files (Nextcloud)", "Backup of lime, on pear", ["Deleted files", "Older versions"]))
        f = p["parts"][0]
        self.assertEqual([(c["label"], (c["q"] or {}).get("path")) for c in f["crumbs"]], [("All", []), ("anna", ["anna", "files"]), ("Photos", None)])
        self.assertEqual((f["count"], f["day"]), ("410 files · 410 kB", "26 Dec 2026, 03:14"))
        self.assertEqual([(j["label"], j["on"]) for j in f["jump"]], [("2026", True), ("2024", False), ("2019", False)])
        self.assertEqual([r.get("month") or r["name"] for r in f["rows"][:4]], ["albums", "Scans", "December 2026 · 300 files", "IMG_202612_299.jpg"])
        self.assertEqual((f["rows"][3]["icon"], f["rows"][3]["changed"], f["rows"][3]["size"], f["rows"][3]["q"]), ("image", "10 Dec 2026, 11:04", "1 kB", None))
        self.assertEqual([(d["label"], d["sub"], d["on"]) for d in f["days"]],
                         [("26 Dec 2026, 03:14", "On pear", True), ("26 Dec 2026, 03:14", "On plum", False), ("25 Dec 2026, 03:14", "On pear", False)])
        other = self.ask(what="ls", **f["days"][1]["q"])
        self.assertEqual((other["backup"]["source"], other["path"]), ("plum", got["path"]))
        self.assertEqual({b["source"] for b in other["backups"]}, {"pear", "plum"})
        self.rc["pear", "snapshots"] = 66
        self.assertEqual(self.ask(what="ls", **f["days"][1]["q"])["missed"][0]["source"], "pear")

    def test_the_place_of_the_people_leads_into_their_files(self):
        self.folder(DATA, node(DATA + "/anna", "dir"))
        f = ui.backup_files_place("lime", self.ask(what="ls", app="cloud"))["parts"][0]
        self.assertEqual([(r["name"], r["q"]["root"], r["q"]["path"], r["size"]) for r in f["rows"]],
                         [("anna", 1, ["anna", "files"], ""), ("Family", 2, [], "Shared folder")])
        self.assertEqual({d["sub"] for d in f["days"]}, {"On pear", "On plum"})


SSH = r"""#!/usr/bin/env python3
import os, sys, time
open(os.environ["SSH_LOG"], "a").write(repr(sys.argv[1:]) + "\n")
exec(os.environ["SSH_DOES"])
"""


PHOTOS = DATA + "/anna/files/Photos"
END = b"\nkiwi-part-end\n"


class TestDownload(Net):
    """Files out of a backup: what comes as one file, what as a ZIP, in how many runs of restic, and what never happens."""

    def setUp(self):
        super().setUp()
        self.fs = {PHOTOS: None, PHOTOS + "/a.jpg": b"aa" * 700, PHOTOS + "/b 12:30.jpg": b"b", PHOTOS + "/empty": b"", PHOTOS + "/Norway": None,
                   PHOTOS + "/Norway/fjord.jpg": b"f" * 3000, PHOTOS + "/Norway/none": None, "/source/mnt/data/family": None, "/source/mnt/data/family/trip.txt": b"trip"}
        self.breaks, self.shifts = "", False

    def rows(self, top):
        return sorted((p for p in self.fs if p == top or p.startswith(top + "/")), key=lambda p: p.split("/"))

    def pieces(self, tgt, script, data=b"", **kw):
        mode = script.split()[-1]
        if mode not in ("tree", "data"):
            return super().pieces(tgt, script, data, **kw)
        host, ident, *paths, end, rest = data.split(b"\0")
        self.assertEqual((host, end, rest), (b"lime.home", b"", self.asked[0]["rest"].encode()))
        paths = [p.decode() for p in paths]
        self.asked.append({"mode": mode, "paths": paths})
        kind = lambda p: "dir" if self.fs[p] is None else "symlink" if self.fs[p] == "link" else "file"     # noqa: E731
        if mode == "tree":
            out = json.dumps({"message_type": "snapshot", "id": ident.decode()}).encode() + b"\n"
            every = sorted({q for p in paths for q in self.rows(p)}, key=lambda p: p.split("/"))
            out += b"".join(json.dumps(node(p, kind(p), len(self.fs[p]) if kind(p) == "file" else None)).encode() + b"\n" for p in every)
        else:
            import tarfile
            out = b""
            for p in paths:
                if p[0] == "f":
                    out += self.fs[p[1:]] if not self.shifts else self.fs[p[1:]][:-1] if p.endswith("a.jpg") else b"b" + self.fs[p[1:]]
                else:
                    into = io.BytesIO()
                    with tarfile.open(fileobj=into, mode="w", format=getattr(self, "tar_format", tarfile.PAX_FORMAT)) as t:
                        for q in self.rows(p[1:])[1:]:
                            m = tarfile.TarInfo(self.tar_name(q[len(p):]))
                            m.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "file": tarfile.REGTYPE}[kind(q)]
                            m.size = len(self.fs[q]) if kind(q) == "file" else 0
                            m.pax_headers = {"SCHILY.xattr.user.x": "1"} if q.endswith("a.jpg") else {}
                            t.addfile(m, io.BytesIO(self.fs[q]) if m.size else None)
                        at = t.offset
                    out += into.getvalue()[:at] + bytes(1024)           # (Go ends a tar with two blocks, not with a record)
                out += END
        return self.Out(out, mode == "data" and self.breaks)

    def tar_name(self, name):
        return name

    class Out:
        def __init__(self, out, breaks):
            self.out, self.breaks = out, breaks

        def __enter__(self):
            return self

        def __exit__(self, *_e):
            pass

        def __iter__(self):
            if self.breaks == "busy":
                e = util.KiwiError("busy")
                e.status = 75
                raise e
            out = self.out[:len(self.out) // 2] if self.breaks == "half" else self.out + b"x" if self.breaks == "more" else self.out
            for i in range(0, len(out), 700):
                yield out[i:i + 700]
            if self.breaks in ("half", "end"):
                e = util.KiwiError("Fatal: %s" % PHOTOS)
                e.status = 1
                raise e

    def get(self, *names, path=("anna", "files", "Photos"), root=1, **q):
        """(the answer's first line, the bytes after it, the runs of restic for the bytes)."""
        fleet, roles, ms = cli.load(unittest.mock.Mock(fleet=self.path, porcelain=True))
        raw, self.asked = io.BytesIO(), []
        out = io.TextIOWrapper(raw, encoding="utf-8", write_through=True)
        q = dict({"what": "download", "app": "cloud", "source": "pear", "id": A, "root": root, "path": list(path), "names": list(names)}, **q)
        self.rc_said = openbackup.command(fleet, roles, ms, fleet.hosts["lime"], json.dumps(q).encode(), out)
        line, _n, body = raw.getvalue().partition(b"\n")
        said = json.loads(line)
        if "answer" not in said:
            self.assertEqual((body, self.rc_said), (b"", 1))
            self.assertNotIn("anna", said["error"])
        return said.get("answer") or said, body, next((a["paths"] for a in self.asked if a.get("mode") == "data"), None)

    def zip(self, *names, **q):
        """(the ZIP's name, {name in it: its bytes}, the runs), after every check of it that Python's zipfile has."""
        import zipfile
        head, body, runs = self.get(*names, **q)
        self.assertEqual((head.get("type"), head.get("length"), self.rc_said), ("application/zip", len(body), 0), head)
        z = zipfile.ZipFile(io.BytesIO(body))
        self.assertIsNone(z.testzip())
        self.assertEqual(len(z.namelist()), len({x.casefold() for x in z.namelist()}))
        self.zipped = z
        return head["name"], {n: z.read(n) for n in z.namelist()}, runs

    def test_one_file_as_it_is(self):
        self.assertEqual(self.get("a.jpg"), ({"name": "a.jpg", "type": "application/octet-stream", "length": 1400}, b"aa" * 700, ["f" + PHOTOS + "/a.jpg"]))
        self.assertEqual(self.get("empty")[:2], ({"name": "empty", "type": "application/octet-stream", "length": 0}, b""))
        self.assertEqual(self.get("b 12:30.jpg")[:2], ({"name": "b 12_30.jpg", "type": "application/octet-stream", "length": 1}, b"b"))
        self.assertEqual(self.get("a.jpg", **{"as": "file"})[1], b"aa" * 700)
        self.assertEqual(self.get("Norway", **{"as": "file"})[0]["status"], 400)

    def test_several_as_one_zip_one_run_each(self):
        name, got, runs = self.zip("empty", "a.jpg", "b 12:30.jpg", "Norway")
        self.assertEqual(name, "Photos.zip")
        self.assertEqual(got, {"a.jpg": b"aa" * 700, "b 12_30.jpg": b"b", "empty": b"", "Norway/": b"", "Norway/fjord.jpg": b"f" * 3000, "Norway/none/": b""})
        self.assertEqual(runs, ["d" + PHOTOS + "/Norway"] + ["f%s/%s" % (PHOTOS, x) for x in ("a.jpg", "b 12:30.jpg", "empty")])
        info = self.zipped.getinfo("a.jpg")
        self.assertEqual((info.date_time, info.external_attr >> 16), ((2026, 12, 25, 19, 42, 10), 0o100644))        # (the network's clock)

    def test_refusal_before_a_folder_or_empty_file_header(self):
        self.breaks = "busy"
        for names in ((), ("Norway", "empty"), ("empty",)):
            head, body, _ = self.get(*names, **{"as": "zip"})
            self.assertEqual((head, body), ({"status": 429, "error": "pear is reading another backup. Try again when that is done."}, b""))

    def test_a_folder_alone_has_its_content_at_the_top(self):
        for got in (self.zip("Norway"), self.zip(path=("anna", "files", "Photos", "Norway"))):
            self.assertEqual(got[:2], ("Norway.zip", {"fjord.jpg": b"f" * 3000, "none/": b""}))
        self.assertEqual(self.zip("a.jpg", **{"as": "zip"})[:2], ("a.jpg.zip", {"a.jpg": b"aa" * 700}))

    def test_people_and_shared_folders(self):
        self.fs[DATA + "/anna/files"] = self.fs[DATA + "/ben/files"] = None
        self.fs[DATA + "/anna/files_encryption"], self.fs[DATA + "/anna/files_encryption/key"] = None, b"key"
        name, got, _runs = self.zip("anna", "ben", 2, path=())
        self.assertEqual((name, sorted(got)), ("Files.zip", ["Family/", "Family/trip.txt", "anna/", "anna/Photos/", "anna/Photos/Norway/", "anna/Photos/Norway/fjord.jpg",
                                                             "anna/Photos/Norway/none/", "anna/Photos/a.jpg", "anna/Photos/b 12_30.jpg", "anna/Photos/empty", "ben/"]))
        self.assertEqual(self.zip("anna", path=())[0], "anna.zip")
        self.assertEqual(self.zip(path=(), root=2)[:2], ("Family.zip", {"trip.txt": b"trip"}))
        self.assertNotIn("encryption", json.dumps(self.asked))

    def test_many_of_one_folder_come_in_one_run_where_little_is_beside_them(self):
        for i in range(20):
            self.fs["%s/n%02d" % (PHOTOS, i)] = b"%d" % i * 600
        some = ["n%02d" % i for i in range(3, 9)]
        self.assertEqual(self.zip(*some[:5])[2], ["f%s/%s" % (PHOTOS, x) for x in some[:5]])
        _n, got, runs = self.zip(*some)
        self.assertEqual((sorted(got), runs), (some, ["d" + PHOTOS]))
        self.assertEqual(got["n07"], b"7" * 600)
        with unittest.mock.patch.object(openbackup, "SKIP", 10):         # (much beside them)
            self.assertEqual((self.zip(*some)[1], self.asked[-1]["paths"]), (got, ["f%s/%s" % (PHOTOS, x) for x in some]))
        with unittest.mock.patch.object(openbackup, "ENTRIES", 15):      # (too many beside them to list)
            self.assertEqual((self.zip(*some)[1], self.asked[-1]["paths"]), (got, ["f%s/%s" % (PHOTOS, x) for x in some]))
        self.assertEqual(self.zip("n01", "n02")[2], ["f%s/%s" % (PHOTOS, x) for x in ("n01", "n02")])
        self.assertEqual(self.get("gone", *some)[0]["status"], 404)
        self.fs[PHOTOS + "/link"] = "link"
        self.assertEqual(self.get("link", *some)[0]["status"], 400)

    def test_skip_at_most_256_mib(self):
        chosen = unittest.mock.Mock(folder="/x", items=[(n, "/x/" + n) for n in "abcdef"])
        source = unittest.mock.Mock()
        for extra in (0, 1):
            rows = [((), node("/x", "dir"))] + [((n,), node(p)) for n, p in chosen.items]
            rows.append((("large",), node("/x/large", size=(256 << 20) + extra)))
            source.tree.side_effect = [{"/x": rows}, {p: [((), node(p))] for n, p in chosen.items}]
            self.assertEqual(len(openbackup.plan(source, A, chosen)), 6 if extra else 1)

    def test_names_that_would_be_a_path_or_the_same(self):
        """What is in a ZIP stays in the folder it is unpacked in, and nothing in it is there twice, on any system."""
        for n in ("..\\up.txt", "C:\\x", "\u202egpj.exe", "IMG.jpg", "img.jpg", "IMG (2).jpg", "e\u0301", "\u00e9", "bad\ufffdname", "con\x01trol"):
            self.fs["%s/%s" % (PHOTOS, n)] = b"x"
        self.fs[PHOTOS + "/NORWAY"], self.fs[PHOTOS + "/NORWAY/Fjord.jpg"] = None, b"other"
        got = self.zip()[1]
        self.assertEqual((len(got), got["NORWAY/Fjord.jpg"], got["Norway (2)/fjord.jpg"]), (18, b"other", b"f" * 3000))
        for k in got:
            self.assertNotRegex(k, r"[\\:\x00-\x1f\u202e]|^/|(^|/)\.\.?(/|$)")
        from kiwiserver import zipstream
        self.assertEqual([zipstream.clean(x) for x in ("..", ".", "a/../b", "...", ". .")], ["__", "_", "a_.._b", "___", "___"])

    def test_the_name_of_the_file_it_becomes(self):
        for name, want in {"a.jpg": "a.jpg", "../../etc/passwd": "_.._etc_passwd", ".bashrc": "bashrc", "con.txt": "_con.txt", "a\r\nSet-Cookie: x": "a__Set-Cookie_ x",
                           'q".html': "q_.html", "...": "___", "x" * 300 + ".jpg": "x" * 146 + ".jpg", "\u00e4" * 100 + ".jpg": "\u00e4" * 73 + ".jpg", "end. ": "end"}.items():
            self.assertEqual(openbackup.file_name(name), want)
        self.assertEqual(len(openbackup.file_name("x" * 300, ".zip")), 150)
        self.assertEqual(openbackup.file_name(".LPT².log"), "_LPT².log")
        self.assertEqual(openbackup.file_name("CONOUT$.txt"), "_CONOUT$.txt")
        self.assertEqual(openbackup.file_name("CON" + " " * 150 + "x"), "_CON")

    def test_windows_names_keep_each_folders_files(self):
        import zipfile
        self.fs = {PHOTOS: None}
        for folder in ("April", "April.", "APRIL ", "aux.txt"):
            top = PHOTOS + "/" + folder
            self.fs[top] = None
            for name in ('a?b.jpg', 'a_b.jpg', 'cOn.png', 'LPT².log', 'com1 .txt', 'a<>"|*.txt. '):
                self.fs[top + "/" + name] = folder.encode()
        got = self.zip()[1]
        self.assertEqual(len(got), 28)
        self.assertEqual(len({zipfile.ZipFile._sanitize_windows_name(n, "/").casefold() for n in got}), len(got))
        for folder, original in zip(("APRIL", "April (2)", "April (3)", "_aux.txt"), ("APRIL ", "April", "April.", "aux.txt")):
            for name in ("a_b.jpg", "a_b (2).jpg", "_cOn.png", "_LPT².log", "_com1 .txt", "a_____.txt"):
                self.assertEqual(got[folder + "/" + name], original.encode())

    def test_the_zip_name_budget_is_in_utf8_bytes(self):
        runs = [("f/x", [("日本語", (), node("/x"), True)])]
        with unittest.mock.patch.object(openbackup, "NAMES_MOST", 8), self.assertRaises(Refused) as refused:
            openbackup.packed(runs, False)
        self.assertEqual(refused.exception.status, 413)

    def test_zip_path_limit_before_data(self):
        self.fs[PHOTOS + "/" + "é" * 32768] = b"x"
        head, body, runs = self.get()
        self.assertEqual((head["status"], body, runs), (413, b"", None))

    def test_the_tree_is_released_before_reading(self):
        import weakref

        class Rows(list):
            pass

        def plan(*args):
            rows = Rows([(None, ("a.jpg",), node("/a.jpg"), True)])
            self.listing = weakref.ref(rows)
            return [("d" + PHOTOS, rows)]

        q = dict(app="cloud", source="pear", id=A, root=1, path=["anna", "files", "Photos"], names=[], **{"as": "zip"})
        found = [(unittest.mock.Mock(), [dict(app="cloud", id=A, kind="bulk", paths=ROOTS)])]
        found[0][0].server.name = "pear"
        with unittest.mock.patch.object(openbackup, "plan", plan):
            _, pieces = openbackup.download(cli.load(unittest.mock.Mock(fleet=self.path, porcelain=True))[0].hosts["lime"], found, q)
        self.assertIsNone(self.listing())
        pieces.close()

    def test_a_link_is_said_and_never_followed(self):
        self.fs[PHOTOS + "/Norway/link"] = "link"
        got = self.zip("Norway")[1]
        self.assertEqual(sorted(got), ["Not in this ZIP.txt", "fjord.jpg", "none/"])
        self.assertIn(b"\nlink\n", got["Not in this ZIP.txt"])
        self.fs[PHOTOS + "/away"] = "link"
        self.assertEqual(self.get("away")[0]["status"], 400)

    def test_a_download_that_breaks_never_looks_whole(self):
        """Fewer bytes than its first line said, and no list at the end of the ZIP; what restic said is nowhere."""
        import zipfile
        for how in ("half", "end", "more"):
            self.breaks = how
            for names in (("a.jpg",), ("a.jpg", "Norway"), ("Norway",)):
                head, body, _runs = self.get(*names)
                if "status" in head:            # (a small one fails before its first byte)
                    self.assertEqual(head["status"], 502)
                    continue
                self.assertEqual(self.rc_said, 1)
                self.assertLess(len(body), head["length"], (how, names))
                if len(names) > 1:
                    with self.assertRaises(zipfile.BadZipFile):
                        zipfile.ZipFile(io.BytesIO(body))
        self.breaks = "end"
        self.assertEqual(self.get("a.jpg")[0].get("length", 1400), 1400)

    def test_what_comes_is_checked_against_what_was_listed(self):
        real = openbackup.tar_member
        for change in (lambda m: (m[0], "other", m[2]), lambda m: (m[0], m[1], m[2] - 1)):
            with unittest.mock.patch.object(openbackup, "tar_member", lambda r, change=change: (lambda m: change(m) if m and m[0] else m)(real(r))):
                head, body, _runs = self.get("Norway", "a.jpg")
                self.assertTrue(head.get("status") == 502 or len(body) < head["length"])

    def test_same_leaf_and_size_in_different_folders(self):
        import tarfile
        for self.tar_format in (tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT, tarfile.GNU_FORMAT):
            a, b = "A" * 100, "B" * 100
            self.fs = {PHOTOS: None}
            for folder in (a, b):
                top = PHOTOS + "/" + folder
                self.fs[top], self.fs[top + "/img.jpg"] = None, folder.encode()
            self.assertEqual(self.zip()[1][a + "/img.jpg"], a.encode())
            with unittest.mock.patch.object(self, "tar_name", lambda n: n.replace(a + "/", b + "/")):
                head, body, _runs = self.get()
                self.assertTrue(head.get("status") == 502 or len(body) < head["length"])

    def test_gnu_long_links_and_binary_size(self):
        import tarfile
        m = tarfile.TarInfo("x" * 120 + "\udcff")
        m.type, m.linkname = tarfile.SYMTYPE, "target" * 30
        big = tarfile.TarInfo("large")
        big.size = 9 << 30
        r = openbackup.Reader([m.tobuf(tarfile.GNU_FORMAT), big.tobuf(tarfile.GNU_FORMAT)])
        self.assertEqual(openbackup.tar_member(r), (False, "x" * 120 + "\ufffd", 0))
        self.assertEqual(openbackup.tar_member(r), (True, "large", big.size))

    def test_a_file_shorter_than_listed_and_the_next_one_longer(self):
        """As many bytes as said, and yet not the files: the line after each path is not where it has to be."""
        self.shifts = True
        head, body, _runs = self.get("a.jpg", "b 12:30.jpg")
        self.assertTrue(head.get("status") == 502 or len(body) < head["length"])

    def test_folders_that_hold_keys_are_refused(self):
        for names, path in ((("files_encryption",), ("anna",)), ((), ("anna",)), ((), ()), (("files_trashbin",), ("anna",)), (("keys",), ("anna", "files_trashbin")),
                            (("appdata_oc1x",), ()), ((7,), ()), ((2,), ("anna", "files")), ((0,), ())):
            self.assertEqual(self.get(*names, path=path)[0]["status"], 403, (names, path))
        self.assertEqual([a for a in self.asked if a.get("mode")], [])
        for names in (("..",), ("a/b",), ("",), ("a", "a"), (True,), (None,), ("a\n",)):
            self.assertEqual(self.get(*names)[0]["status"], 400, names)

    def test_too_many(self):
        said = self.get(*["n%d" % i for i in range(501)])[0]
        self.assertEqual((said["status"], "At most 500" in said["error"]), (413, True))
        with unittest.mock.patch.object(openbackup, "ENTRIES", 3):
            said = self.get("Norway", "a.jpg", "empty")[0]
            self.assertEqual((said["status"], "too many for one ZIP" in said["error"]), (413, True))
        long = ["%03d" % i + "x" * 240 for i in range(200)]
        with unittest.mock.patch.object(openbackup, "PATHS_MOST", 40000):
            self.assertEqual(self.get(*long)[0]["status"], 413)

    def test_a_zip_beyond_4_gb_and_65535_entries(self):
        """ZIP64, read by Python's zipfile from the parts of it that say where things are; the bytes of the files are not kept."""
        import zipfile
        from kiwiserver import zipstream
        entries = [zipstream.Entry("big", 5 << 30, 1.8e9), zipstream.Entry("after", 3, None)] + [zipstream.Entry("d%d/" % i) for i in range(70000)]
        zeros = bytes(1 << 24)

        class Sparse(io.RawIOBase):
            """The ZIP without the zeros of its large file."""
            def __init__(self):
                self.parts, self.at, self.pos = [], 0, 0

            def add(self, b):
                if b is not zeros:
                    self.parts.append((self.at, b))
                self.at += len(b)

            def seekable(self):
                return True

            def seek(self, to, whence=0):
                self.pos = to + (0, self.pos, self.at)[whence]
                return self.pos

            def tell(self):
                return self.pos

            def read(self, n=-1):
                n = self.at - self.pos if n < 0 else min(n, self.at - self.pos)
                out = bytearray(n)
                for at, b in self.parts:
                    lo, hi = max(at, self.pos), min(at + len(b), self.pos + n)
                    if lo < hi:
                        out[lo - self.pos:hi - self.pos] = b[lo - at:hi - at]
                self.pos += n
                return bytes(out)
        f = Sparse()
        for b in zipstream.write(entries, lambda e: [b"end"] if e.name == "after" else (zeros for _ in range(320))):
            f.add(b)
        self.assertEqual(f.at, zipstream.length(entries))
        z = zipfile.ZipFile(f)
        self.assertEqual((len(z.namelist()), z.getinfo("big").file_size, z.getinfo("after").header_offset > 5 << 30, z.read("after")), (70002, 5 << 30, True, b"end"))
        small = b"".join(zipstream.write(entries[2:], lambda e: ()))
        self.assertEqual(len(small), zipstream.length(entries[2:]))
        self.assertEqual(small[-98:-94], b"PK\6\6")
        self.assertEqual(int.from_bytes(small[-66:-58], "little"), 70000)


class TestPieces(unittest.TestCase):
    """remote.Pieces with an ssh of our own: bounded, and nothing of it stays."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        with open(os.path.join(self.tmp, "ssh"), "w") as f:
            f.write(SSH)
        os.chmod(os.path.join(self.tmp, "ssh"), 0o755)
        self.log = os.path.join(self.tmp, "log")

    def pieces(self, does, data=b"", **kw):
        def popen(argv, **more):
            env = dict(os.environ, SSH_LOG=self.log, SSH_DOES=does)
            return subprocess.Popen([sys.executable, os.path.join(self.tmp, "ssh")] + argv[1:], env=env, **more)
        out = remote.Pieces("core@pear", "exec bash x ls", data, popen=popen, **kw)
        self.addCleanup(lambda: self.assertIsNotNone(out.p.poll()))
        return out

    def test_all_of_it_in_small_pieces_and_its_input_whole(self):
        with self.pieces("d = sys.stdin.buffer.read(); sys.stdout.buffer.write(d * 3)", b"\0x\n" * 200000) as out:
            got = list(out)
        self.assertEqual((sum(map(len, got)), max(map(len, got)) <= remote.PIECE), (1800000, True))
        self.assertEqual(b"".join(got), b"\0x\n" * 600000)
        with open(self.log) as f:
            said = f.read()
        self.assertIn("StrictHostKeyChecking=yes", said)
        self.assertIn("ControlPath=none", said)
        self.assertNotIn("ControlPersist", said)

    def test_a_reader_that_is_slow_keeps_it_waiting_not_in_memory(self):
        with self.pieces("""sys.stdout.buffer.write(b'x' * 65536)
sys.stdout.buffer.flush()
while not os.path.exists(os.environ["SSH_LOG"] + ".go"): time.sleep(.01)
for _ in range(39): sys.stdout.buffer.write(b'x' * 65536)""", quiet=1) as out:
            n = 0
            for i, piece in enumerate(out):
                n += len(piece)
                if i == 0:
                    self.assertIsNone(out.p.poll())
                    open(self.log + ".go", "w").close()
                    time.sleep(1.5)             # (longer than `quiet`: the machine is not silent, we are)
        self.assertEqual(n, 40 * 65536)

    def test_noisy_errors_neither_stall_it_nor_are_kept(self):
        with self.assertRaises(util.KiwiError) as e:
            with self.pieces("sys.stderr.write('noise\\n' * 200000 + 'no space left'); print('one'); sys.stdout.flush(); sys.exit(12)") as out:
                list(self.until_it_fails(out))
        self.assertEqual(e.exception.status, 12)
        self.assertEqual(self.seen, [b"one\n"])
        self.assertLessEqual(len(out.said), remote.SAID)
        self.assertIn("no space left", str(e.exception))            # (its last words count, not its first)

    def until_it_fails(self, out):
        self.seen = []
        for piece in out:
            self.seen.append(piece)
            yield piece

    def test_silence_ends_it_before_the_first_byte_and_after(self):
        for does, kw in (("time.sleep(60)", {"first": 0.5}), ("print('a'); sys.stdout.flush(); time.sleep(60)", {"quiet": 0.5}),
                         ("[(print('a', flush=True), time.sleep(.1)) for _ in range(600)]", {"total": 1})):
            began = time.monotonic()
            with self.assertRaises(remote.Silent):
                with self.pieces(does, **kw) as out:
                    list(out)
            self.assertLess(time.monotonic() - began, 20)
            self.assertIsNotNone(out.p.poll())

    def test_whoever_stops_reading_ends_it(self):
        with self.pieces("[print('a' * 1000) for _ in range(100000)]") as out:
            next(iter(out))
        self.assertIsNotNone(out.p.poll())
        self.assertFalse(out.errors.is_alive() or out.writes.is_alive())


class TestPruneGoesFirst(unittest.TestCase):
    """The prune's side of the two locks (backup.readers_out); the reader's: kiwi-modules' tests/test_backup_open.py."""

    @unittest.skipUnless(shutil.which("flock"), "no flock here")
    def test_the_line_before_each_thing_that_deletes(self):
        import fcntl
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        name = ("a" * 58 + ".") * 3 + "b" * 60
        repo = os.path.join(tmp, name)
        os.mkdir(repo)
        locks = [tmp + "/kiwi-backup-%s-%s.lock" % (kind, name[:200]) for kind in ("want", "read")]
        # A separate shared lock must fail during each real forget and prune.
        check = """restic() {
            echo "$1" >&2
            for f in %s; do
                if flock -n -s "$f" true; then echo free >&2; else echo held >&2; fi
            done
            echo '[]'
        }
        """ % shlex.join(locks)

        def runner(argv, **kw):
            script = shlex.split(argv[-1])[-1].replace("/run", tmp).replace("-w 60 ", "-w 0 ").replace("-w 120 ", "-w 0 ")
            result = subprocess.run(["sh", "-c", check + script], timeout=5, **kw)
            ran.append(result.stderr.decode().splitlines()[-3:])
            return result
        for dry, blocked in ((True, None), (False, None), (False, 0), (False, 1)):
            ran, log = [], io.StringIO()
            with self.subTest(dry=dry, blocked=blocked), contextlib.ExitStack() as stack:
                if blocked is not None:
                    fcntl.flock(stack.enter_context(open(locks[blocked], "a")), fcntl.LOCK_SH)
                with unittest.mock.patch.object(backup, "_restic", return_value="restic"), contextlib.redirect_stderr(log):
                    backup.prune_repository("core@pear", "podman", repo, "restic", "pw", dry_run=dry, runner=runner)
                self.assertEqual("reader did not stop in time" in log.getvalue(), blocked is not None)
                states = ["free" if dry or i == blocked else "held" for i in range(2)]
                self.assertEqual(ran, [["forget", *states]] if dry else [["unlock", "free", "free"], ["forget", *states], ["prune", *states]])

    @unittest.skipUnless(shutil.which("flock"), "no flock here")
    def test_it_waits_for_the_reader_and_nothing_else(self):
        import fcntl
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        line = backup.readers_out("/srv/store/lime.home").replace("/run", tmp)
        with open(tmp + "/kiwi-backup-read-lime.home.lock", "w") as read, open(tmp + "/kiwi-backup-want-lime.home.lock", "w") as want:
            fcntl.flock(read, fcntl.LOCK_SH)
            p = subprocess.Popen(["sh", "-c", line + "echo alone"], stdout=subprocess.PIPE)
            self.addCleanup(lambda: (p.kill(), p.communicate()))
            for _ in range(100):
                try:
                    fcntl.flock(want, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    fcntl.flock(want, fcntl.LOCK_UN)
                except OSError:
                    break
                time.sleep(0.05)
            else:
                self.fail("it never asked")
            self.assertIsNone(p.poll())
            fcntl.flock(read, fcntl.LOCK_UN)
            self.assertEqual(p.communicate(timeout=20)[0], b"alone\n")


class TestEnds(unittest.TestCase):
    """How the page's process ends a look or a download: with everything it started, also what does not end at the first word."""

    def child(self):
        code = """import time
print('{"answer":{"name":"x","type":"application/zip","length":1}}', flush=True)
time.sleep(60)"""
        p = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        self.addCleanup(lambda: (p.kill(), p.wait(), p.__exit__(None, None, None)))
        return p

    def ended(self, p):
        self.assertIsNotNone(p.poll())
        self.assertTrue(p.stdin.closed and p.stdout.closed and p.stderr.closed)

    def test_cancelled_even_with_a_header_ready(self):
        import select
        p, gone = self.child(), threading.Event()
        self.assertTrue(select.select([p.stdout], [], [], 5)[0])
        gone.set()
        with self.assertRaises(Refused):
            openbackup.Download(p, "lime", 5, gone)
        self.ended(p)

    def test_a_thread_cannot_start(self):
        start = threading.Thread.start
        for fail in ("_errors", "_write", "_watch"):
            p, started = self.child(), []

            def failing(thread):
                if thread._target.__name__ == fail:
                    raise RuntimeError("no thread")
                start(thread)
                started.append(thread)
            with self.subTest(fail=fail), unittest.mock.patch.object(threading.Thread, "start", failing), self.assertRaisesRegex(RuntimeError, "no thread"):
                if fail == "_watch":
                    openbackup.Download(p, "lime", 5)
                else:
                    remote.Pieces("pear", "ls", popen=lambda *_a, **_kw: p)
            self.ended(p)
            self.assertFalse(any(t.is_alive() for t in started))

    def test_nobody_of_its_group_is_left(self):
        child = "import signal, time; signal.signal(signal.SIGTERM, lambda *_a: (time.sleep(1), exit())); print('here', flush=True); time.sleep(60)"
        p = subprocess.Popen([sys.executable, "-c", "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', %r]); time.sleep(60)" % child],
                             stdout=subprocess.PIPE, start_new_session=True)
        p.stdout.readline()
        openbackup.end(p)
        with self.assertRaises(ProcessLookupError):
            os.killpg(p.pid, 0)

    def test_a_long_question_reaches_a_command_that_reads_late(self):
        """In a pipe the rest of it was lost where the command began to read after half a second (review of 29 Dec 2026)."""
        import types
        from kiwiserver import control
        c = types.SimpleNamespace(LOOKS=control.Control.LOOKS, OPEN_MOST=20, locked=lambda: False, fleet_info=lambda: {"hosts": [{"name": "lime"}]}, fleet_path="/x",
                                  fleet_dir="/", _env=lambda: dict(os.environ),
                                  kiwi=[sys.executable, "-c", "import json, sys, time; time.sleep(1.2); print(json.dumps({'answer': json.load(sys.stdin)}))"])
        for name in ("_open_command", "_one_of_few"):
            setattr(c, name, getattr(control.Control, name).__get__(c))
        ask = {"what": "ls", "path": ["x" * 200000]}
        self.assertEqual(control.Control.open_backup(c, "lime", ask), ask)
        gone = threading.Event()
        gone.set()
        c.kiwi = ["/nothing/to/start"]
        with self.assertRaises(Refused):                # (who asked is gone before it began: nothing is started)
            control.Control.open_backup(c, "lime", ask, stop=gone)


STAND_IN = r"""import json, os, sys, time
sys.path.insert(0, %(lib)r); sys.path.insert(0, %(drills)r)
if "--open" not in sys.argv: print("{}"); sys.exit()
asked = json.loads(sys.stdin.read())
open(%(log)r, "a").write(json.dumps([sys.argv[1:], asked, os.getpid()]) + "\n")
if os.path.exists(%(log)r + ".hang"): time.sleep(60)
if os.path.exists(%(log)r + ".silent") and asked["what"] == "download":
    print('{"answer":{"name":"x","type":"application/zip","length":2}}')
    print('x', end='', flush=True)
    time.sleep(60)
if os.path.exists(%(log)r + ".bad"): print(open(%(log)r + ".bad").read()); sys.exit(1)
import madeup
madeup.send_backup(sys.argv[3], asked, sys.stdout, breaks=os.path.exists(%(log)r + ".breaks") and open(%(log)r + ".breaks").read() or "")
"""


class TestRoutes(WebBase):
    """Open and the folders over HTTP: who may, what is written in Activity before anything is read, and the page."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.csrf = self.c.csrf(self.cookie.split("=", 1)[1])
        self.c.store.add("pixel", storemod.keygen(self.c.store.pq())[1])
        util.write_text(os.path.join(self.c.run, "fleet.json"), json.dumps({"hosts": [
            {"name": n, "hostname": n + ".home", "role": "node", "phase": "applied", "modules": ["cloud", "backup"], "sites": []} for n in ("papaya", "lime")]}))
        self.log = os.path.join(self.tmp, "asked")
        script = os.path.join(self.tmp, "stand-in.py")
        with open(script, "w") as f:
            f.write(STAND_IN % {"lib": os.path.join(HERE, "..", "lib"), "drills": os.path.join(HERE, "drills"), "log": self.log})
        self.c.kiwi = [sys.executable, script]
        for p in (unittest.mock.patch.dict(os.environ, {"KIWI_UI": "shared"}), unittest.mock.patch.object(self.c, "fleet_info", lambda *_a, **_k: {
                "hosts": [{"name": n, "hostname": n + ".home", "role": "node", "phase": "applied", "modules": ["cloud", "backup"], "sites": []}
                          for n in ("papaya", "lime")]})):
            p.start()
            self.addCleanup(p.stop)

    def send(self, what, body, headers=None, name="papaya", form=False):
        """(status, the answer, its headers) of a program's question: with a controller's token, or the page's cookie."""
        import urllib.error
        import urllib.request
        head = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
        head.update({"Authorization": "Bearer " + self.c._controller_token("pixel")} if headers is None else headers)
        req = urllib.request.Request("%s/api/machines/%s/backups/%s" % (self.url, name, what), data=body if isinstance(body, bytes) else json.dumps(body).encode(),
                                     headers={k: v for k, v in head.items() if v}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                code, raw, got = r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            with e:
                code, raw, got = e.code, e.read(), e.headers
        return code, json.loads(raw) if raw[:1] == b"{" else raw.decode(), got

    def activity(self):
        with open(os.path.join(self.c.dir, "audit.jsonl")) as f:
            return [x for x in map(json.loads, f) if "backup" in x["what"]]

    def ran(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [json.loads(x) for x in f]

    def test_a_controller_opens_it_and_looks_into_a_folder(self):
        code, got, head = self.send("open", {})
        self.assertEqual((code, head["Cache-Control"], len(got["backups"]), got["missed"]), (200, "no-store", 155, []))
        self.assertEqual(got["place"]["title"], "papaya")
        newest = next(b for b in got["backups"] if b["app"] == "cloud")
        q = {"app": "cloud", "source": newest["source"], "id": newest["id"], "root": 0, "path": ["anna", "files", "Photos"]}
        code, got, head = self.send("ls", q)
        self.assertEqual((code, head["Cache-Control"], len(got["entries"]), got["entries"][0]["name"]), (200, "no-store", 200, "Holiday Norway"))
        self.assertEqual({(x["type"], x["download"]) for x in got["entries"]}, {("dir", "zip"), ("file", "file")})
        self.assertEqual(self.send("ls", dict(q, cursor=got["next"]))[1]["begin"], 200)
        # (what is asked goes on standard input: nothing of it is in the command, which every process list shows)
        self.assertEqual({tuple(x[0][:1] + x[0][2:]) for x in self.ran()}, {("backups", "papaya", "--open", "--porcelain")})

    def test_each_look_is_a_line_in_activity_and_names_no_file(self):
        self.send("open", {})
        ident = next(b["id"] for b in self.send("open", {})[1]["backups"] if b["app"] == "cloud")
        q = {"app": "cloud", "source": "lychee", "id": ident, "root": 0, "path": ["anna", "files", "Photos"]}
        self.send("ls", q)
        self.send("ls", q)
        self.send("ls", dict(q, path=["anna", "files", "Gone"]))
        lines = self.activity()
        self.assertEqual([x["what"] for x in lines], ["list of backups opened"] * 2 + ["folder of a backup opened: cloud on lychee"] * 3 + ["backup not opened"])
        self.assertEqual({(x["user"], tuple(x["hosts"])) for x in lines}, {("pixel", ("papaya",))})
        self.assertEqual((lines[2]["backup"], lines[-1]["status"], lines[-1]["request"]), (ident, 404, lines[-2]["request"]))
        self.assertEqual(len({x["request"] for x in lines}), 5)
        for word in ("anna", "Photos", "Gone"):
            self.assertNotIn(word, json.dumps(lines))
        from kiwiserver import timeline
        more = [{"what": x} for x in ("files of a backup downloaded: cloud on lychee", "download from a backup broke off")]
        self.assertEqual({timeline._logged(x)["kind"] for x in lines + more}, {"backup"})       # (Activity > Backups has them)

    def test_nothing_is_read_when_activity_cannot_be_written(self):
        with unittest.mock.patch.object(self.c, "audit", side_effect=OSError(28, "No space left on device")):
            for what, q in (("open", {}), ("ls", {"app": "cloud"})):
                code, got, _h = self.send(what, q)
                self.assertEqual((code, "Activity" in got["error"]), (507, True))
        self.assertEqual(self.ran(), [])

    def test_who_may(self):
        """An admin; not an operator or a viewer, nobody without a login, no form of another site."""
        for role, want in (("admin", 200), ("operator", 403), ("viewer", 403)):
            with unittest.mock.patch.object(self.c, "role_of", lambda who, role=role, **_k: role):
                code, got, _h = self.send("ls", {"app": "cloud"})
                self.assertEqual(code, want, role)
                if want == 403:
                    self.assertEqual(got, {"error": "role", "needs": "admin"})
                    self.assertEqual(self.send("open", {}, {"Cookie": self.cookie, "X-Kiwi-Csrf": self.csrf})[0], 403)
                self.assertEqual("/api/machines/papaya/backups/open" in self.ask("/backups")[1], want == 200, role)     # (no button that says no)
        ran = len(self.ran())
        self.assertEqual(self.send("open", {}, {})[0], 401)
        self.assertEqual(self.send("open", {}, {"Authorization": "Bearer made-up"})[0], 401)
        self.assertEqual(self.send("open", {}, {"Cookie": self.cookie})[0], 401)
        self.assertEqual(self.send("ls", {"app": "cloud"}, {"Cookie": self.cookie, "X-Kiwi-Csrf": "x"})[0], 401)
        self.assertEqual(len(self.ran()), ran)
        self.assertEqual(self.send("open", {}, {"Cookie": self.cookie, "X-Kiwi-Csrf": self.csrf})[0], 200)

    def photo(self, *names, night=0, **more):
        sys.path.insert(0, os.path.join(HERE, "drills"))
        import madeup
        return dict(json.loads(madeup.in_backup("anna/files/Photos", night=night)), names=list(names), **more)

    def fetch(self, q, form=None, read=True):
        """(status, headers, bytes) of a download, as a program or as the page's form."""
        import http.client
        import urllib.parse
        at = urllib.parse.urlsplit(self.url)
        c = http.client.HTTPConnection(at.hostname, at.port, timeout=30)
        self.addCleanup(c.close)
        head = {"Content-Type": "application/json", "Authorization": "Bearer " + self.c._controller_token("pixel")}
        if form is not None:
            head = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": self.cookie}
        c.request("POST", "/api/machines/papaya/backups/download", body=json.dumps(q) if form is None else urllib.parse.urlencode(form), headers=head)
        r = c.getresponse()
        return r.status, r.headers, r.read() if read else (c, r)

    def test_a_download(self):
        """One file and a ZIP over HTTP: always an attachment, of a length known before, nothing kept by a cache or guessed at."""
        import zipfile
        code, head, body = self.fetch(self.photo("IMG_2071.jpg"))
        self.assertEqual((code, head["Content-Type"], head["Content-Length"], len(body)), (200, "application/octet-stream", "3700000", 3700000))
        self.assertEqual((head["Content-Disposition"], head["X-Content-Type-Options"], head["Cache-Control"], head["X-Accel-Buffering"]),
                         ("attachment; filename=\"IMG_2071.jpg\"; filename*=UTF-8''IMG_2071.jpg", "nosniff", "no-store", "no"))
        code, head, body = self.fetch(self.photo("IMG_2070.jpg", "Scans", "Packing list.pdf"))
        self.assertEqual((code, head["Content-Type"], head["Content-Length"]), (200, "application/zip", str(len(body))))
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            self.assertEqual((z.testzip(), sorted(z.namelist())), (None, ["IMG_2070.jpg", "Packing list.pdf", "Scans/", "Scans/scan.pdf"]))
        lines = self.activity()
        self.assertEqual([(x["what"], x["chosen"], x["hosts"]) for x in lines], [("files of a backup downloaded: cloud on lychee", n, ["papaya"]) for n in (1, 3)])
        self.assertNotIn("IMG", json.dumps(lines))

    def test_the_form_sends_its_ticks(self):
        q = {k: v for k, v in self.photo().items() if k != "names"}
        code, head, body = self.fetch(None, [("csrf", self.csrf), ("q", json.dumps(q)), ("mark", "0123456789abcdef"), ("pick", '"IMG_2071.jpg"'), ("pick", '"Scans"')])
        self.assertEqual((code, head["Content-Type"], body[:2]), (200, "application/zip", b"PK"))
        self.assertIn("kiwi-download=0123456789abcdef;", head["Set-Cookie"])
        code, _h, body = self.fetch(None, [("csrf", self.csrf), ("q", json.dumps(q)), ("mark", "0123456789abcdef")])
        self.assertEqual((code, "Nothing is ticked." in body.decode()), (400, True))        # (never the whole folder instead)
        code, _h, body = self.fetch(None, [("csrf", self.csrf), ("q", json.dumps(dict(q, names=["IMG_2071.jpg"]))), ("pick", '"Scans"')])
        self.assertEqual((code, len(body)), (200, 3700000))                                  # (a row's own arrow: that file alone)
        self.assertEqual(self.fetch(None, [("csrf", "x"), ("q", json.dumps(q)), ("pick", '"Scans"')])[0], 303)

    def test_who_may_download(self):
        for role in ("operator", "viewer"):
            with unittest.mock.patch.object(self.c, "role_of", lambda who, role=role, **_k: role):
                self.assertEqual(self.fetch(self.photo("IMG_2071.jpg"))[0], 403)
        with unittest.mock.patch.object(self.c, "audit", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.fetch(self.photo("IMG_2071.jpg"))[0], 507)
        self.assertEqual(self.ran(), [])

    def test_a_download_that_breaks_off_is_a_broken_one(self):
        import http.client
        for why, said in (("cut", "broke off"), ("pruned", "stopped: the backups are being pruned")):
            with open(self.log + ".breaks", "w") as f:
                f.write(why)
            _s, _h, (_c, r) = self.fetch(self.photo("IMG_2071.jpg"), read=False)
            with self.assertRaises(http.client.IncompleteRead) as got:
                r.read()
            self.assertLess(len(got.exception.partial), 3700000)
            self.until(lambda said=said: self.activity()[-1]["what"] == "download from a backup " + said)

    def until(self, there):
        for _ in range(150):
            if there():
                return
            time.sleep(0.1)
        self.fail("not within 15 s")

    def gone(self, pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True

    def test_who_downloads_is_gone_so_is_the_command(self):
        _s, _h, (c, r) = self.fetch(self.photo("VID_2069.mp4"), read=False)
        r.read(100000)
        pid = self.ran()[0][2]
        self.assertFalse(self.gone(pid))                # (182 MB: it waits for who reads, not in memory)
        r.close()
        c.close()
        self.until(lambda: self.gone(pid))
        self.assertEqual(self.activity()[-1]["what"], "files of a backup downloaded: cloud on lychee")

    def test_cancel_while_the_worker_has_the_download(self):
        import asyncio
        from kiwiserver import web
        route = next(r.endpoint for r in self.server.config.app.routes if r.name == "api_backups_download")
        ready, release, closed = threading.Event(), threading.Event(), threading.Event()
        download = unittest.mock.Mock(type="application/zip", length=1, close=closed.set)
        download.name = "x.zip"

        def prepare(*args, stop):
            ready.set()
            release.wait(5)
            self.assertTrue(stop.is_set())
            return download

        async def cancel():
            headers = [(b"content-type", b"application/json"), (b"authorization", ("Bearer " + self.c._controller_token("pixel")).encode())]
            req = web.Request({"type": "http", "headers": headers}, receive=asyncio.Event().wait)
            req._body = json.dumps(self.photo("IMG_2071.jpg")).encode()
            task = asyncio.create_task(route(req, "papaya"))
            self.assertTrue(await asyncio.to_thread(ready.wait, 5))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            release.set()
            self.assertTrue(await asyncio.to_thread(closed.wait, 5))
        with unittest.mock.patch.object(self.c, "download_backup", prepare):
            asyncio.run(cancel())

    def test_who_stops_reading_does_not_hold_it_for_ever(self):
        with unittest.mock.patch.object(openbackup.Download, "STALLS", 1):
            _s, _h, _r = self.fetch(self.photo("VID_2069.mp4"), read=False)
            self.until(lambda: self.gone(self.ran()[0][2]))

    def test_four_downloads_until_closed(self):
        with open(self.log + ".silent", "w"):
            pass
        q = self.photo("IMG_2071.jpg")
        for _ in range(4):
            status, _, (c, r) = self.fetch(q, read=False)
            self.assertEqual((status, r.read(1)), (200, b"x"))
            self.addCleanup(r.close)
        code, _, body = self.fetch(q)
        self.assertEqual(code, 429)
        self.assertIn("Four downloads", json.loads(body)["error"])
        self.assertEqual(len(self.ran()), 4)
        self.assertEqual(self.send("open", {})[0], 200)
        r.close()
        c.close()
        self.until(lambda: len(self.c._downloads) == 3)
        code, _, (c, r) = self.fetch(q, read=False)
        r.close()
        c.close()
        self.assertEqual(code, 200)

    def test_access_ends_even_while_waiting_for_data(self):
        from kiwiserver import web
        import http.client
        q = self.photo("IMG_2071.jpg")
        with open(self.log + ".silent", "w"):
            pass
        with unittest.mock.patch.object(web.BackupFiles, "CHECK", 0.1):
            for change in ("role", "locked", "barred", "logout"):
                form = {"q": json.dumps(q), "csrf": self.csrf} if change == "logout" else None
                status, _, (_c, r) = self.fetch(q, form=form, read=False)
                self.assertEqual((status, r.read(1)), (200, b"x"))
                pid = self.ran()[-1][2]
                with contextlib.ExitStack() as stack:
                    if change == "logout":
                        self.c.logout(self.cookie.split("=", 1)[1])
                    else:
                        attr, value = {"role": ("role_of", "viewer"), "locked": ("locked", True), "barred": ("barred", ({"pixel"}, set()))}[change]
                        stack.enter_context(unittest.mock.patch.object(self.c, attr, return_value=value))
                    self.until(lambda: self.gone(pid))
                    with self.assertRaises(http.client.IncompleteRead):
                        r.read()

    def test_a_look_that_ends_after_its_login_shows_nothing(self):
        import http.client
        import urllib.parse
        real, token, at = self.c.open_backup, self.cookie.split("=", 1)[1], urllib.parse.urlsplit(self.url)

        def then(change):
            def look(*a, **kw):
                got = real(*a, **kw)
                change()
                return got
            return unittest.mock.patch.object(self.c, "open_backup", look)
        with contextlib.ExitStack() as stack:
            stack.enter_context(then(lambda: stack.enter_context(unittest.mock.patch.object(self.c, "role_of", return_value="viewer"))))
            self.assertEqual(self.send("ls", {"app": "cloud"})[:2], (403, {"error": "This is no longer allowed."}))
        for what, q, change in (("ls", {"app": "cloud"}, self.c.lock_page), ("open", {}, self.c.logout)):
            with self.subTest(what=what), then(lambda change=change: change(token)):
                c = http.client.HTTPConnection(at.hostname, at.port, timeout=30)
                self.addCleanup(c.close)
                c.request("POST", "/api/machines/papaya/backups/" + what, body=urllib.parse.urlencode({"q": json.dumps(q), "csrf": self.csrf}),
                          headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": self.cookie})
                r = c.getresponse()
                self.assertEqual((r.status, r.headers.get("Location"), r.read()), (303, "/backups", b""))
                self.assertEqual(self.activity()[-1]["what"], "backup not opened")
            self.c._page_locked.clear()

    def test_shutdown_ends_the_process_group(self):
        with open(self.log + ".silent", "w"):
            pass
        got = self.c.download_backup("papaya", dict(self.photo("IMG_2071.jpg"), what="download"))
        self.addCleanup(got.close)
        self.server.should_exit = True
        self.until(lambda: self.gone(got.p.pid))
        with self.assertRaises(ProcessLookupError):
            os.killpg(got.p.pid, 0)

    def test_a_question_that_is_none_reaches_nothing(self):
        for body in (b"", b"[]", b"{", b"\xff\xfe", b'{"app": "vault"}', b'{"app": "cloud", "path": [".."]}', b'{"app": "cloud", "repo": "/mnt"}', b" " * 300000 + b"{}"):
            self.assertEqual(self.send("ls", body)[0], 400, body[:40])
        self.assertEqual(self.send("open", {}, name="nobody")[0], 404)
        self.assertEqual(self.ran(), [])

    def test_a_closed_store(self):
        with unittest.mock.patch.object(self.c, "locked", return_value=True):
            self.assertIn(self.send("open", {})[0], (423, 503))
        self.assertEqual(self.ran(), [])

    def test_a_few_looks_at_a_time(self):
        """One waits up to five minutes in one of the page's threads: many of them must not stop the page."""
        held = 0
        while self.c.LOOKS.acquire(blocking=False):
            held += 1
        try:
            self.assertEqual((held, self.send("open", {})[0], self.ran()), (4, 429, []))
        finally:
            for _ in range(held):
                self.c.LOOKS.release()
        self.assertEqual(self.send("open", {})[0], 200)

    def test_the_server_says_no_in_its_words(self):
        with open(self.log + ".bad", "w") as f:
            f.write(json.dumps({"error": "The backup disk of lychee is not mounted.", "status": 503}))
        self.assertEqual(self.send("ls", {"app": "cloud"})[:2], (503, {"error": "The backup disk of lychee is not mounted."}))
        code, headers, body = self.fetch(None, {"q": json.dumps(self.photo("Scans")), "csrf": self.csrf, "mark": "0123456789abcdef"})
        self.assertEqual(code, 503)
        self.assertIn(b"The backup disk of lychee is not mounted.", body)
        self.assertNotIn("kiwi-download", headers.get("Set-Cookie", ""))
        self.assertFalse(self.c._downloads)
        page = self.ask("/api/machines/papaya/backups/ls", {"q": json.dumps({"app": "cloud"}), "csrf": self.csrf})
        self.assertEqual((page[0], "The backup disk of lychee is not mounted." in page[1]), (503, True))
        with open(self.log + ".bad", "w") as f:
            f.write("Traceback")
        self.assertEqual(self.send("ls", {"app": "cloud"})[0], 502)

    def test_who_asked_is_gone_so_is_the_look(self):
        """Cancel, or a closed tab: the command ends, and with it what it started, not only after its time."""
        import http.client
        import urllib.parse
        with open(self.log + ".hang", "w"):
            pass
        at = urllib.parse.urlsplit(self.url)
        c = http.client.HTTPConnection(at.hostname, at.port, timeout=30)
        c.request("POST", "/api/machines/papaya/backups/open", body="{}", headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.c._controller_token("pixel")})
        for _ in range(100):
            if self.ran():
                break
            time.sleep(0.1)
        self.assertEqual(len(self.ran()), 1)
        c.close()
        for _ in range(100):
            if self.activity()[-1]["what"] == "backup not opened":
                break
            time.sleep(0.1)
        self.assertEqual(self.activity()[-1]["what"], "backup not opened")
        with self.assertRaises(ProcessLookupError):
            os.kill(self.ran()[0][2], 0)

    def test_the_page(self):
        """Backups > Open… > Open files… > a folder, each a form with its question in it; no name in an address, all of it escaped."""
        self.assertEqual(self.ask("/backups")[0], 200)
        code, body = self.ask("/api/machines/papaya/backups/open", {"q": "{}", "csrf": self.csrf})
        self.assertEqual((code, "Open files…" in body, "31 backups since" in body), (200, True, True))
        self.assertEqual(body.count(">Open files…<"), 1)              # (the other apps' files hold passwords or keys: Restore… alone)
        self.assertIn('action="/api/machines/papaya/backups/ls"', body)
        sys.path.insert(0, os.path.join(HERE, "drills"))
        import madeup
        code, body = self.ask("/api/machines/papaya/backups/ls", {"q": madeup.in_backup("anna/files/Photos"), "csrf": self.csrf})
        self.assertEqual(code, 200)
        for said in ("Holiday Norway", "IMG_2071.jpg", "June 2026 ·", "460 files", "Backup of papaya, on lychee", "Deleted files", "Older versions"):
            self.assertIn(said, body)
        self.assertEqual((body.count('name="pick"'), body.count('aria-label="Download ')), (200, 200))
        self.assertIn('formaction="/api/machines/papaya/backups/download"', body)
        self.assertEqual(self.ask("/api/machines/papaya/backups/ls", {"q": json.dumps({"app": "cloud"}), "csrf": "x"})[:2], (303, "/login"))

    def test_backups_says_open_in_a_browser_and_in_a_kiwi_that_can_draw_it(self):
        """Kiwi draws the page's places in its own widgets. One that does not say it knows a backup's files has no button that leads nowhere."""
        self.assertIn('action="/api/machines/papaya/backups/open"', self.ask("/backups")[1])
        import urllib.request
        token = self.c._controller_token("pixel")
        for can, there in ((None, False), ("new-account", False), ("files", True), ("new-account, files,more", True)):
            headers = dict({"Accept": "application/json", "Authorization": "Bearer " + token}, **({"X-Kiwi-Can": can} if can else {}))
            with urllib.request.urlopen(urllib.request.Request(self.url + "/backups", headers=headers), timeout=20) as r:
                said = json.load(r)
            self.assertIn("papaya", json.dumps(said))
            self.assertEqual("backup-open" in json.dumps(said), there, can)
            if there:       # (and the way it goes, not a button without one)
                self.assertTrue([v for k, v in said["acts"].items() if k.startswith("backup-open:") and v], said["acts"])
        # what it opens comes as a place too, each button with its way, when the form is sent as the page sends it
        import urllib.parse
        sys.path.insert(0, os.path.join(HERE, "drills"))
        import madeup
        for where, q, way in (("open", "{}", "backup-files:"), ("ls", madeup.in_backup("anna/files/Photos"), "backup-get:")):
            for can in ("files", ""):
                req = urllib.request.Request(self.url + "/api/machines/papaya/backups/" + where, data=urllib.parse.urlencode({"q": q}).encode(), headers={
                    "Accept": "application/json", "Authorization": "Bearer " + token, "X-Kiwi-Can": can})
                with urllib.request.urlopen(req, timeout=20) as r:
                    said = json.load(r)
                self.assertEqual(bool([v for k, v in said["acts"].items() if k.startswith(way) and v]), bool(can), (where, can, said["acts"]))

    def test_a_name_is_text_on_the_page_whatever_it_says(self):
        from kiwiserver import uihtml
        evil = '"><script>alert(1)</script>\u202egpj.exe'
        got = {"backup": {"source": "lychee", "app": "cloud", "time": "2026-12-26T02:14:00Z", "kind": "bulk", "id": A, "roots": [{"root": 0, "label": ""}]},
               "root": 0, "path": ["anna", "files", evil], "sort": "changed", "whose": "people", "begin": 0, "count": {"folders": 1, "files": 1, "size": 5},
               "entries": [{"name": evil, "type": t, "size": 5, "mtime": "2026-12-25T18:42:11Z", "month": "2026-12", "opens": t == "dir", "download": "zip" if t == "dir" else "file"}
                           for t in ("dir", "file")], "months": {"2026-12": 1}, "years": [["2026", ""]], "before": None, "next": None, "backups": [], "missed": []}
        place = ui.backup_files_place("papaya", got)
        ctx = unittest.mock.Mock(tok="", act=lambda do, label="": {"post": "/x", "fields": {}})
        html = str(uihtml.draw(place["parts"], ctx))
        self.assertNotIn("<script", html)
        self.assertEqual(html.count("<bdi>&quot;&gt;&lt;script&gt;alert(1)"), 3)
        self.assertNotIn("</script>alert", uihtml.files_js("/x", json.dumps({"path": [evil]})).replace(uihtml.FILES_JS, ""))


if __name__ == "__main__":
    unittest.main()
