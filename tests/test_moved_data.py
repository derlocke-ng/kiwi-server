"""A moved app's old data (lib/kiwiserver/partmove.py; the owner, 18 Dec 2026: "30 days is fine (make that a setable
option nonetheless)"): the setting, the record a move leaves on the control node, the sweep that says when it goes and
then removes it on that machine, what keeps it (0 days, a machine that does not answer, the app there again), and the
guard on what may be removed, here and in the script on the machine (run here, with stand-ins for podman)."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import cli, config, control as controlmod, form as formmod, partmove, remote, roles as rolesmod, timeline, util, wgplain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

D = "/var/home/core/docker"
DAY = 86400
BACKUP_SH = '''restic() { podman run --rm --network host --env-file x; }
FREEZE[vault]="kn-vault"
FROZEN[vault]="%(d)s/kn-vault:/source%(d)s/kn-vault\t%(d)s/kiwi/backup/dumps/vault:/source%(d)s/kiwi/backup/dumps/vault"
BULK[vault]=""
FREEZE[cloud]="kn-db"
FROZEN[cloud]="nextcloud_aio_database:/volume/nextcloud_aio_database"
BULK[cloud]="/mnt/data/nextcloud:/source/mnt/data/nextcloud\t%(d)s/kiwi:/source%(d)s/kiwi"
FREEZE[paste]=""
FROZEN[paste]=""
BULK[paste]="privatebin_data:/volume/privatebin_data"
''' % {"d": D}


def bundle(text=BACKUP_SH):
    return types.SimpleNamespace(files={"kiwi/backup.sh": (text, 0o755)}, prefix="kn")


class TestSetting(Base):
    def test_the_days_are_a_setting_of_the_defaults_30_unless_set(self):
        field, group = next((f, t) for t, fs in formmod.BASE_GROUPS for f in fs if f["path"] == ("recovery", "old_data_days"))
        self.assertEqual((group, field["type"], field["scope"], field["default"]), ("Runbook", "int", "defaults", 30))
        self.assertEqual(field["label"], "Moved app data (d)")
        self.assertLessEqual(len(field["help"]), 140)
        self.assertEqual(config.DEFAULTS["recovery"]["old_data_days"], 30)
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}}})
        self.assertEqual((partmove.old_data_days(f), f.errors), (30, []))
        for days in (0, 7):
            f = self.fleet({"defaults": self.base_defaults(recovery={"old_data_days": days}), "hosts": {"a": {}}})
            self.assertEqual((partmove.old_data_days(f), f.errors), (days, []))
        self.assertEqual(f.defaults["recovery"]["master"], {"after": 15, "do": "tell"})        # the rest stays as it was
        for wrong in (-1, "x", True, 5000):
            f = self.fleet({"defaults": self.base_defaults(recovery={"old_data_days": wrong}), "hosts": {"a": {}}})
            self.assertIn("recovery.old_data_days is a number of days, 0 to 3650; 0 keeps a moved app's old data (got %r)"
                          % (wrong,), f.errors)
        self.assertEqual(formmod.from_text("int", "0"), 0)                                   # 0 is a value, not empty


class TestGuard(unittest.TestCase):
    def test_only_what_lies_under_the_stack_folder(self):
        ok = [D + "/kn-vault", D + "/kn-vault/data", D + "/kiwi/backup/dumps/vault", D + "/kiwi/backup/dumps/vault/x.sql"]
        self.assertEqual([partmove.unsafe(p, D) for p in ok], [""] * len(ok))
        self.assertEqual(partmove.unsafe(D, D), "outside the stack folder")                        # never the folder itself
        for p in ("/", "/etc", "/var/home/core", "/mnt/data/nextcloud", D + "x/kn-vault"):
            self.assertEqual(partmove.unsafe(p, D), "outside the stack folder", p)
        for p in (D + "/kiwi", D + "/kiwi/backup", D + "/kiwi/backup/dumps", D + "/kiwi/env"):
            self.assertEqual(partmove.unsafe(p, D), "the stack's own folder", p)
        for p in (D + "/../etc", D + "/kn-vault/", D + "//kn-vault", "kn-vault", D + "/kn vault", D + "/kn-*", None, ""):
            self.assertEqual(partmove.unsafe(p, D), "not a plain name", p)
        for base in ("/", "/home", "/var/home/core", "/root", "", "relative/docker"):
            self.assertIn("is no place for it", partmove.unsafe("/var/home/core/x", base), base)
        self.assertTrue(partmove.plain_name("privatebin_data") and partmove.plain_name("kn-vault"))
        self.assertFalse(any(partmove.plain_name(n) for n in ("", "-rf", "a b", "a;b", "../x", None)))

    def test_what_a_move_leaves_is_what_the_backup_script_names_as_the_apps(self):
        self.assertEqual(partmove.old_data(bundle(), "vault", D),
                         {"paths": [D + "/kn-vault", D + "/kiwi/backup/dumps/vault"], "volumes": [], "outside": []})
        self.assertEqual(partmove.old_data(bundle(), "cloud", D),
                         {"paths": [], "volumes": ["nextcloud_aio_database"],
                          "outside": [["/mnt/data/nextcloud", "outside the stack folder"], [D + "/kiwi", "the stack's own folder"]]})
        self.assertEqual(partmove.old_data(bundle(), "paste", D)["volumes"], ["privatebin_data"])
        self.assertEqual(partmove.old_data(bundle(), "nothing", D), {"paths": [], "volumes": [], "outside": []})
        # the backup server's store: no backup carries it, a move leaves it behind
        host = types.SimpleNamespace(module_settings={})
        store = partmove.store_of(host, bundle(), D)
        self.assertEqual(store, D + "/kn-backup-server/data")
        self.assertEqual(partmove.old_data(bundle(), "backup-server", D, store)["paths"], [store])
        host.module_settings = {"backup-server": {"data_dir": "/mnt/backup"}}
        self.assertEqual(partmove.old_data(bundle(), "backup-server", D, partmove.store_of(host, bundle(), D))["outside"],
                         [["/mnt/backup", "outside the stack folder"]])


class TestWhen(unittest.TestCase):
    def test_the_notes_say_when_it_goes_and_what_changes_that(self):
        note = partmove.old_note("paste", "quince", 30, now=0)
        self.assertTrue(note.startswith("paste's old data on quince goes in 30 days, on "), note)
        self.assertTrue(note.endswith("; recovery.old_data_days changes that"), note)
        self.assertIn(" 1970", partmove.old_note("paste", "quince", 30, now=0))
        self.assertEqual(partmove.old_note("paste", "quince", 0), "paste's old data stays on quince's disk (recovery.old_data_days: 0)")
        self.assertIn("backup-server's old store, with the backups from before the move, on quince goes in 1 day",
                      partmove.old_note("backup-server", "quince", 1))
        with mock.patch.dict(os.environ, {"KIWI_FROM_APP": "1"}):
            self.assertTrue(partmove.old_note("paste", "quince", 30).endswith("; Moved app data in Network settings changes that"))

    def test_it_is_said_three_days_before_and_never_goes_sooner_than_said(self):
        step = partmove.old_data_step
        rec = {"at": 0}
        self.assertEqual(step(rec, 30, 26 * DAY), ("keep", None))
        self.assertEqual(step(rec, 30, 27 * DAY), ("tell", 30 * DAY))
        self.assertEqual(step(dict(rec, told=27 * DAY), 30, 29 * DAY), ("keep", 30 * DAY))
        self.assertEqual(step(dict(rec, told=27 * DAY), 30, 30 * DAY), ("remove", 30 * DAY))
        self.assertEqual(step(rec, 0, 400 * DAY), ("keep", None))                                 # 0: kept
        self.assertEqual(step(dict(rec, told=27 * DAY), 0, 400 * DAY), ("keep", None))
        # the control node was away when it was due: said now, and it goes three days later, as said
        self.assertEqual(step(rec, 30, 40 * DAY), ("tell", 43 * DAY))
        self.assertEqual(step(dict(rec, told=40 * DAY), 30, 42 * DAY), ("keep", 43 * DAY))
        # a day: said at once, goes a day later; lowered after it was said: not before what was said
        self.assertEqual(step(rec, 1, 0), ("tell", DAY))
        self.assertEqual(step(dict(rec, told=27 * DAY), 2, 28 * DAY), ("keep", 29 * DAY))
        # raised after it was said: said again when the new time comes near
        self.assertEqual(step(dict(rec, told=27 * DAY), 60, 30 * DAY), ("keep", None))
        self.assertEqual(step(dict(rec, told=27 * DAY), 60, 57 * DAY), ("tell", 60 * DAY))


class TestMoveLeavesARecord(Base):
    """The move itself, as the control node's job: its line names what it leaves behind."""
    network = tk.TestRecovery.network

    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)

    def moved_fleet(self, **defaults):
        quince = self.network().raw["hosts"]["quince"]
        f = self.network(quince=dict(quince, node=dict(quince["node"], modules=["vpn-client", "reverse-proxy", "backup"],
                                                       backup={"servers": ["https://backup.lychee.kiwi"]})))
        if defaults:
            data = yaml.safe_load(util.read_text(f.path))
            data["defaults"].update(defaults)
            write(f.path, yaml.safe_dump(data, sort_keys=False))
            f = config.Fleet.load(f.path)
        for m in f.masters():               # (a master that was applied has its VPN server's keys in the network's data)
            wgplain.Peers(f, m, new=True).save()
        for name in f.hosts:
            cli.record_applied(f, name)
        return f

    def move(self, f, job=True):
        args = cli.build_parser().parse_args(["move", f.path, "vault", "papaya", "quince", "--yes"])
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {partmove.JOB_ENV: "1" if job else ""}), \
                mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), \
                mock.patch.object(remote, "run", lambda tgt, script, data=None, **k: b""), \
                mock.patch.object(remote, "run_stream", lambda tgt, script, **k: 0), \
                mock.patch.object(cli, "main", lambda argv: 0), mock.patch.object(cli, "restore_from", lambda *a, **k: ""), \
                contextlib.redirect_stdout(buf):
            args.fn(args)
        return buf.getvalue()

    def test_a_move_on_the_control_node_names_what_it_leaves_and_says_when_it_goes(self):
        f = self.moved_fleet()
        papaya = f.hosts["papaya"]
        cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, cli.modset(f)).prepare(papaya)
        d = rolesmod.stack_spec(papaya, self.roles[papaya.role]).docker_dir
        said = self.move(f)
        line = partmove.last_line(said, partmove.MOVED)
        self.assertEqual((line["moved"], line["from"], line["to"]), ("vault", "papaya", "quince"))
        self.assertEqual(line["paths"], [d + "/kn-vault"])
        self.assertIn("kn-vault", line["containers"])
        self.assertEqual((line["volumes"], line["outside"]), ([], []))
        self.assertIn("vault runs on quince now, as vault.papaya.kiwi. vault's old data on papaya goes in 30 days, on ", said)
        self.assertIn("; recovery.old_data_days changes that", said)
        self.assertNotIn("delete it there", said)

    def test_with_0_days_it_says_the_data_stays_and_the_record_is_kept_for_a_later_change(self):
        said = self.move(self.moved_fleet(recovery={"old_data_days": 0}))
        self.assertIn("vault's old data stays on papaya's disk (recovery.old_data_days: 0)", said)
        self.assertIsNotNone(partmove.last_line(said, partmove.MOVED))

    def test_without_a_control_node_nothing_is_recorded_and_the_note_is_as_before(self):
        f = self.moved_fleet()
        p = partmove.plan(f, self.roles, self.ms, "vault", "papaya", "quince", applied={"papaya": 1, "quince": 1})
        self.assertIn("vault's data stays on papaya's disk after the move, unused: delete it there when the app runs well on quince",
                      p["notes"])
        p = partmove.plan(f, self.roles, self.ms, "vault", "papaya", "quince", applied={"papaya": 1, "quince": 1}, old_days=30)
        self.assertTrue(any(n.startswith("vault's old data on papaya goes in 30 days") for n in p["notes"]), p["notes"])
        said = self.move(f, job=False)
        self.assertIsNone(partmove.last_line(said, partmove.MOVED))
        self.assertIn("Its data is still on papaya's disk, unused: delete it there when all is well", said)

    def test_moving_the_backup_server_leaves_its_store_behind(self):
        f = self.moved_fleet()
        p = partmove.plan(f, self.roles, self.ms, "backup-server", "lychee", "quince", old_days=30)
        self.assertIn("backup-server's store does not move: quince starts an empty one", p["notes"])
        self.assertTrue(any(n.startswith("backup-server's old store, with the backups from before the move, on lychee goes in 30 days")
                            for n in p["notes"]), p["notes"])


FAKE_KIWI = r'''import json, os, sys
args = sys.argv[1:]
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "ran.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": args, "stdin": sys.stdin.read() if args[:1] == ["old-data"] else ""}) + "\n")
if args[:1] == ["move"]:
    print(":: quince: paste stopped")
    if os.path.exists(os.path.join(here, "moved.json")):
        print(open(os.path.join(here, "moved.json")).read().strip())
    print(":: applying quince")
elif args[:1] == ["old-data"]:
    said = json.loads(open(os.path.join(here, "said.json")).read())
    print(":: something before")
    print(json.dumps(said))
    sys.exit(1 if said.get("down") or said.get("runs") or said.get("stop") else 0)
'''


class TestTheControlNodeKeepsAndSweeps(Base):
    """The record at the move's end, the timeline's line three days before, the removal as a job on that machine."""
    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        self.hosts = {"quince": {"role": "node", "node": {"modules": ["vpn-client"]}},
                      "fig": {"role": "node", "node": {"modules": ["vpn-client", "paste"]}}}
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": self.hosts})
        self.bin = os.path.join(self.tmp, "fakekiwi")
        write(os.path.join(self.bin, "kiwi.py"), FAKE_KIWI)
        self.now = [1000.0]
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, os.path.join(self.bin, "kiwi.py")],
                                    clock=lambda: self.now[0], run_dir=os.path.join(self.tmp, "ram"))
        for name, value in (("locked", lambda *a: False), ("restored", lambda *a: None), ("save_fleet", lambda *a, **k: None),
                            ("fleet_info", lambda *a, **k: {}), ("look", lambda *a, **k: None)):
            p = mock.patch.object(self.c, name, value)
            p.start()
            self.addCleanup(p.stop)
        start = self.c.start               # the sweep's jobs, waited for here
        p = mock.patch.object(self.c, "start", lambda *a, **k: start(*a, **dict(k, wait=True)))
        p.start()
        self.addCleanup(p.stop)
        self.moved_line({"moved": "paste", "from": "quince", "to": "fig", "paths": [D + "/kn-paste"],
                         "volumes": ["privatebin_data"], "containers": ["kn-paste"],
                         "outside": [["/mnt/x", "outside the stack folder"]]})

    def moved_line(self, got):
        write(os.path.join(self.bin, "moved.json"), json.dumps(got))

    def said(self, **got):
        write(os.path.join(self.bin, "said.json"), json.dumps(dict({"old-data": "paste", "machine": "quince", "removed": [],
                                                                   "absent": [], "kept": [], "runs": [], "back": False,
                                                                   "down": "", "stop": ""}, **got)))

    def ran(self):
        try:
            with open(os.path.join(self.bin, "ran.jsonl")) as fh:
                return [json.loads(x) for x in fh]
        except OSError:
            return []

    def lines(self):
        return [e["what"] for e in self.c.audit_tail(100)]

    def tick(self, days):
        self.now[0] = 1000 + days * DAY
        return self.c.old_data_tick()

    def test_a_move_is_recorded_said_three_days_before_and_removed_on_that_machine(self):
        self.c.start("move", ["quince", "fig"], module="paste")
        rec = self.c.moved()["paste@quince"]
        self.assertEqual((rec["part"], rec["from"], rec["to"], rec["at"]), ("paste", "quince", "fig", 1000))
        self.assertEqual((rec["paths"], rec["volumes"], rec["containers"]), ([D + "/kn-paste"], ["privatebin_data"], ["kn-paste"]))
        self.assertEqual(os.stat(os.path.join(self.c.dir, "moved.json")).st_mode & 0o777, 0o600)
        self.assertEqual(self.tick(26), [])
        self.assertFalse([w for w in self.lines() if "goes in" in w])
        self.assertEqual(self.tick(27), [])
        told = [e for e in self.c.audit_tail(100) if "goes in" in e["what"]]
        self.assertEqual([(e["what"], e["hosts"]) for e in told], [("paste's old data on quince goes in 3 days", ["quince"])])
        self.tick(28)
        self.assertEqual(len([w for w in self.lines() if "goes in" in w]), 1)                  # said once
        self.assertEqual([r["argv"][0] for r in self.ran()], ["move"])                          # nothing removed yet
        # its day: a job on quince, with the record on its standard input
        self.said(removed=[D + "/kn-paste", "privatebin_data"], kept=[[D + "/kn-other", "a container uses it"]])
        jobs = self.tick(30)
        self.assertEqual(len(jobs), 1)
        last = self.ran()[-1]
        self.assertEqual(last["argv"][:4], ["old-data", self.f.path, "quince", "paste"])
        self.assertEqual(json.loads(last["stdin"]), {"paths": [D + "/kn-paste"], "volumes": ["privatebin_data"],
                                                     "containers": ["kn-paste"]})
        self.assertNotIn("paste@quince", self.c.moved())                                        # the record ends
        self.assertEqual(self.c.job(jobs[0])["state"], "ok")
        self.assertIn("paste's old data on quince: %s/kn-other, /mnt/x stay (a container uses it; outside the stack folder): "
                      "delete by hand" % D, self.lines())
        entry = next(i for i in timeline.merge(log=self.c.audit_tail(100)) if i.get("action") == "old-data")
        self.assertEqual((entry["what"], entry["hosts"], entry["state"]), ("Removed old data · paste", ["quince"], "ok"))
        self.assertEqual(self.tick(31), [])                                                      # nothing left to do

    def test_a_machine_that_does_not_answer_keeps_its_record_and_is_tried_again(self):
        self.c.start("move", ["quince", "fig"], module="paste")
        self.tick(27)
        self.said(down="ssh: connect to host quince port 22: No route to host")
        first = self.tick(30)
        self.assertEqual(len(first), 1)
        rec = self.c.moved()["paste@quince"]
        self.assertEqual((rec["tries"], rec["said"], rec["next"]), (1, "quince does not answer", 1000 + 30 * DAY + 3600))
        self.assertEqual(self.c.job(first[0])["state"], "failed")
        self.assertIn("paste's old data on quince is not removed yet: quince does not answer; tried again later", self.lines())
        self.now[0] = 1000 + 30 * DAY + 700
        self.assertEqual(self.c.old_data_tick(), [])                                              # not before its next try
        self.now[0] = 1000 + 30 * DAY + 3700
        self.assertEqual(len(self.c.old_data_tick()), 1)
        rec = self.c.moved()["paste@quince"]
        self.assertEqual((rec["tries"], rec["next"]), (2, 1000 + 30 * DAY + 3700 + 7200))          # later, and later
        self.assertEqual(len([w for w in self.lines() if "not removed yet" in w]), 1)              # said once
        # its containers are still there (its apply after the move failed): kept, said, tried again
        self.said(runs=["kn-paste"])
        self.now[0] = 1000 + 31 * DAY
        self.c.old_data_tick()
        self.assertIn("paste's old data on quince is not removed yet: paste still has its containers there; tried again later",
                      self.lines())
        self.assertIn("paste@quince", self.c.moved())
        self.said(removed=[D + "/kn-paste"])
        self.now[0] = 1000 + 33 * DAY
        self.c.old_data_tick()
        self.assertNotIn("paste@quince", self.c.moved())

    def test_0_days_keep_it_and_nothing_is_said_or_removed(self):
        self.c.start("move", ["quince", "fig"], module="paste")
        write(self.f.path, yaml.safe_dump({"defaults": self.base_defaults(recovery={"old_data_days": 0}), "hosts": self.hosts}))
        for days in (27, 30, 400):
            self.assertEqual(self.tick(days), [])
        self.assertIn("paste@quince", self.c.moved())
        self.assertFalse([w for w in self.lines() if "old data" in w])
        self.assertEqual([r["argv"][0] for r in self.ran()], ["move"])

    def test_the_app_back_on_that_machine_or_the_machine_gone_ends_the_record_said(self):
        self.c.start("move", ["quince", "fig"], module="paste")
        self.tick(27)
        # moved back to quince: its data there is its own again
        self.moved_line({"moved": "paste", "from": "fig", "to": "quince", "paths": [D + "/kn-paste"], "volumes": [],
                         "containers": ["kn-paste"], "outside": []})
        self.c.start("move", ["fig", "quince"], module="paste")
        self.assertEqual(sorted(self.c.moved()), ["paste@fig"])
        self.assertIn("paste is on quince again: its data there stays", self.lines())
        # the fleet file has it on fig again (a network backup put back, say): that record ends too, said if it was said
        self.c._moved_change("paste@fig", told=self.now[0])
        self.tick(28)
        self.assertEqual(self.c.moved(), {})
        self.assertIn("paste is on fig again: its data there stays", self.lines())
        # a machine no longer in the network
        self.c._moved_change("paste@gone", {"part": "paste", "from": "gone", "to": "fig", "at": 1000, "paths": []})
        self.tick(29)
        self.assertEqual(self.c.moved(), {})
        self.assertIn("paste's old data on gone is not removed: gone is no longer in the network", self.lines())

    def test_a_move_without_its_line_records_nothing(self):
        os.remove(os.path.join(self.bin, "moved.json"))
        self.c.start("move", ["quince", "fig"], module="paste")
        self.assertEqual(self.c.moved(), {})
        self.assertEqual(self.c.argv("old-data", ["quince"], module="paste")[-4:], ["old-data", self.f.path, "quince", "paste"])
        for hosts, module in ((["quince"], ""), (["quince", "fig"], "paste"), (["quince"], "paste; rm -rf /")):
            with self.assertRaisesRegex(KiwiError, "which app, on which machine"):
                self.c.argv("old-data", hosts, module=module)


class TestOldDataCommand(Base):
    """`kiwi-server old-data`, the job: what it sends to the machine and what it says, the machine stubbed."""
    network = tk.TestRecovery.network

    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        papaya, quince = self.network().raw["hosts"]["papaya"], self.network().raw["hosts"]["quince"]
        self.after = dict(papaya=dict(papaya, node=dict(papaya["node"], modules=["vpn-client", "reverse-proxy", "backup"])),
                          quince=dict(quince, node=dict(quince["node"], modules=["vpn-client", "reverse-proxy", "vault"])))
        self.f = self.network(**self.after)
        h = self.f.hosts["papaya"]
        cli.Renderer(self.f, self.roles, os.path.join(self.tmp, "out"), None, cli.modset(self.f)).prepare(h)
        self.d = rolesmod.stack_spec(h, self.roles[h.role]).docker_dir

    def old_data(self, rec, run):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", run), \
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(rec) if rec is not None else "")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(["old-data", self.f.path, "papaya", "vault"])
            except SystemExit as e:
                rc = e.code
        return rc, partmove.last_line(out.getvalue(), partmove.SAID), out.getvalue() + err.getvalue()

    def test_only_what_passes_the_guard_goes_to_the_machine_and_its_answer_is_said(self):
        sent = []

        def run(tgt, script, data=None, **kw):
            sent.append((tgt, script, data.decode()))
            return ("kiwi-removed path %s/kn-vault\nkiwi-absent volume vault_data\nkiwi-kept path %s/kn-vault-x busy\nkiwi-done\n"
                    % (self.d, self.d)).encode()
        rec = {"paths": [self.d + "/kn-vault", "/etc", self.d + "/../x", self.d + "/kiwi", self.d + "/kn-vault-x"],
               "volumes": ["vault_data", "bad;name"], "containers": ["kn-vault", "$(reboot)"]}
        rc, got, _said = self.old_data(rec, run)
        self.assertEqual(rc, 0)
        self.assertEqual(sent[0][0], "core@papaya")
        self.assertEqual(sent[0][2], "path %s/kn-vault\npath %s/kn-vault-x\nvolume vault_data\ncontainer kn-vault\n" % (self.d, self.d))
        self.assertEqual(sent[0][1], partmove.removal_script())
        self.assertEqual((got["removed"], got["absent"], got["runs"], got["down"], got["stop"]),
                         ([self.d + "/kn-vault"], ["vault_data"], [], "", ""))
        self.assertEqual(got["kept"], [["/etc", "outside the stack folder"], [self.d + "/../x", "not a plain name"],
                                       [self.d + "/kiwi", "the stack's own folder"], [self.d + "/kn-vault-x", "a container uses it"]])

    def test_a_machine_down_its_containers_there_or_the_app_back_remove_nothing(self):
        def down(tgt, script, data=None, **kw):
            raise KiwiError("core@papaya: ssh: connect to host papaya port 22: No route to host")
        rc, got, said = self.old_data({"paths": [self.d + "/kn-vault"]}, down)
        self.assertEqual((rc, got["down"]), (1, "core@papaya: ssh: connect to host papaya port 22: No route to host"))
        self.assertIn("papaya does not answer: vault's old data there stays until the next try", said)
        rc, got, said = self.old_data({"paths": [self.d + "/kn-vault"]}, lambda *a, **k: b"kiwi-runs kn-vault\n")
        self.assertEqual((rc, got["runs"], got["removed"]), (1, ["kn-vault"], []))
        rc, got, _said = self.old_data({"paths": [self.d + "/kn-vault"]}, lambda *a, **k: b"kiwi-removed path x\n")
        self.assertEqual((rc, got["stop"]), (1, "it stopped before its end"))      # cut off: not taken for done
        # the fleet file has vault on papaya again: its data there is its own, nothing is asked of papaya
        self.f = self.network()
        rc, got, said = self.old_data({"paths": [self.d + "/kn-vault"]}, lambda *a, **k: self.fail("nothing goes to papaya"))
        self.assertEqual((rc, got["back"]), (0, True))
        # kept ready there for another machine (a warm standby): the same
        papaya, quince = self.after["papaya"], self.after["quince"]
        self.f = self.network(papaya=papaya, quince=dict(quince, keep_ready={"vault": "papaya"}))
        rc, got, said = self.old_data({"paths": [self.d + "/kn-vault"]}, lambda *a, **k: self.fail("nothing goes to papaya"))
        self.assertEqual((rc, got["back"]), (0, True))

    def test_without_a_record_it_does_nothing(self):
        rc, got, said = self.old_data(None, lambda *a, **k: self.fail("nothing goes to papaya"))
        self.assertEqual((rc, got), (1, None))
        self.assertIn("which data?", said)


PODMAN = r'''#!/bin/sh
f=$FAKE
case "$1" in
    container) grep -qx -- "$3" "$f/containers" 2>/dev/null; exit $? ;;
    ps)
        for a in "$@"; do case $a in volume=*) grep -qx -- "${a#volume=}" "$f/busy-volumes" 2>/dev/null && echo c0ffee; exit 0 ;; esac; done
        cat "$f/ids" 2>/dev/null; exit 0 ;;
    inspect) cat "$f/mounts" 2>/dev/null; exit 0 ;;
    volume)
        case "$2" in
            inspect) grep -qx -- "$3" "$f/volumes" 2>/dev/null; exit $? ;;
            rm) grep -vx -- "$3" "$f/volumes" > "$f/volumes.new"; mv "$f/volumes.new" "$f/volumes"; exit 0 ;;
        esac ;;
esac
exit 1
'''


class TestRemoveScript(unittest.TestCase):
    """partmove.REMOVE as the machine runs it (sh), with stand-ins for podman and systemctl."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-old-data-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.base = os.path.join(self.tmp, "docker")
        self.fake, self.bin = os.path.join(self.tmp, "fake"), os.path.join(self.tmp, "bin")
        for d in (self.base, self.fake, self.bin):
            os.makedirs(d)
        write(os.path.join(self.bin, "podman"), PODMAN)
        write(os.path.join(self.bin, "systemctl"), "#!/bin/sh\nexit 1\n")
        for name in ("podman", "systemctl"):
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.env = os.path.join(self.tmp, "stack.env")
        write(self.env, "STACK_RUNTIME=podman\nSTACK_DIR=%s\n" % self.base)
        write(os.path.join(self.fake, "ids"), "c1\nc2\n")
        write(os.path.join(self.fake, "volumes"), "privatebin_data\nshared_data\n")
        write(os.path.join(self.fake, "busy-volumes"), "shared_data\n")

    def folder(self, *rel):
        path = os.path.join(self.base, *rel)
        os.makedirs(path, exist_ok=True)
        write(os.path.join(path, "file"), "data")
        return path

    def remove(self, paths=(), volumes=(), containers=(), env=None):
        r = subprocess.run(["sh", "-c", partmove.removal_script(env or self.env)],
                           input=partmove.removal_input(paths, volumes, containers), capture_output=True,
                           env=dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get("PATH", ""), FAKE=self.fake))
        self.assertEqual(r.returncode, 0, r.stderr)
        return partmove.read_removal(r.stdout.decode(), {"removed": [], "absent": [], "kept": [], "runs": [], "stop": ""})

    def test_it_removes_what_lies_under_the_stack_folder_and_nothing_else(self):
        vault, dumps = self.folder("kn-vault", "data"), self.folder("kiwi", "backup", "dumps", "vault")
        own, outside = self.folder("kiwi", "env"), os.path.join(self.tmp, "elsewhere")
        os.makedirs(outside)
        write(os.path.join(outside, "file"), "precious")
        os.symlink(outside, os.path.join(self.base, "kn-link"))
        os.symlink(self.tmp, os.path.join(self.base, "kn-around"))
        busy, around = self.folder("kn-git"), self.folder("kn-cloud", "data")
        write(os.path.join(self.fake, "mounts"), "%s\n%s\n%s\n%s/kiwi\n\n" % (busy, os.path.dirname(around), self.base, self.base))
        got = self.remove(paths=[os.path.join(self.base, "kn-vault"), dumps, os.path.join(self.base, "kiwi"), own, outside,
                                 os.path.join(self.base, "kn-link"), os.path.join(self.base, "kn-around", "elsewhere"),
                                 busy, around, os.path.join(self.base, "kn-never"), self.base, "/"],
                          volumes=["privatebin_data", "shared_data", "gone_data"], containers=["kn-vault"])
        self.assertEqual(got["stop"], "")
        self.assertEqual(got["removed"], [os.path.join(self.base, "kn-vault"), dumps, "privatebin_data"])
        self.assertEqual(got["absent"], [os.path.join(self.base, "kn-never"), "gone_data"])
        self.assertEqual(got["kept"], [
            [os.path.join(self.base, "kiwi"), "the stack's own folder"], [own, "the stack's own folder"],
            [outside, "outside the stack folder"], [os.path.join(self.base, "kn-link"), "a symbolic link"],
            [os.path.join(self.base, "kn-around", "elsewhere"), "outside the stack folder"],
            [busy, "a container uses it"], [around, "a container uses it"],
            [self.base, "outside the stack folder"], ["/", "outside the stack folder"], ["shared_data", "a container uses it"]])
        self.assertFalse(os.path.exists(vault) or os.path.exists(dumps))
        for kept in (own, outside, busy, around, os.path.join(outside, "file")):
            self.assertTrue(os.path.exists(kept), kept)
        self.assertEqual(util.read_text(os.path.join(self.fake, "volumes")).split(), ["shared_data"])

    def test_nothing_goes_while_its_containers_are_there_or_the_machine_has_no_stack(self):
        vault = self.folder("kn-vault")
        write(os.path.join(self.fake, "containers"), "kn-vault\n")
        got = self.remove(paths=[vault], volumes=["privatebin_data"], containers=["kn-vault"])
        self.assertEqual((got["runs"], got["removed"]), (["kn-vault"], []))
        self.assertTrue(os.path.exists(vault))
        self.assertIn("privatebin_data", util.read_text(os.path.join(self.fake, "volumes")))
        os.remove(os.path.join(self.fake, "containers"))
        got = self.remove(paths=[vault], env=os.path.join(self.tmp, "no-such.env"))
        self.assertEqual((got["stop"], got["removed"]), ("this machine has no stack", []))
        for base in ("/", "/root", os.path.join(self.tmp, "nowhere")):
            write(self.env, "STACK_RUNTIME=podman\nSTACK_DIR=%s\n" % base)
            got = self.remove(paths=[vault])
            self.assertTrue(got["stop"], base)
            self.assertEqual(got["removed"], [])
        self.assertTrue(os.path.exists(vault))
        write(self.env, "STACK_RUNTIME=podman\nSTACK_DIR=%s\n" % self.base)
        os.remove(os.path.join(self.bin, "podman"))
        write(os.path.join(self.bin, "podman"), "#!/bin/sh\nexit 1\n")                    # it does not answer
        os.chmod(os.path.join(self.bin, "podman"), 0o755)
        got = self.remove(paths=[vault], containers=["kn-vault"])
        self.assertEqual((got["stop"], got["removed"]), ("podman does not answer", []))
        self.assertTrue(os.path.exists(vault))


if __name__ == "__main__":
    unittest.main()
