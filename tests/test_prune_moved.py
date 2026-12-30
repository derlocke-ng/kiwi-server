"""An app that moved to another machine: its backups in the old machine's repository age out as if it had stayed. restic looks
at one repository, and there an app without new backups keeps its last days, weeks and months for good (14 of them, 22 Dec 2026)."""
import concurrent.futures
import datetime
import json
import os
import random
import subprocess
import unittest
from unittest import mock

from kiwiserver import backup, cli, fleetstate, partmove, remote
import test_kiwiserver as tk
from test_kiwiserver import Base, have, write

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 22, 3, 0, tzinfo=UTC)
KEEP = {"daily": 7, "weekly": 4, "monthly": 6, "yearly": 0}


def snap(days, part="cloud", kind="data", of="q", hour=2):
    """One snapshot, `days` before NOW: its id says whose it is."""
    t = (NOW - datetime.timedelta(days=days)).replace(hour=hour)
    return {"id": "%s%s-%s-%d" % (of, days, kind, hour), "time": t.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"), "tags": [part, kind]}


def ago(days):
    return (NOW - datetime.timedelta(days=days)).timestamp()


def group(snapshots):
    """What restic keeps of them in one repository, in its answer's shape."""
    out = {}
    for s in snapshots:
        out.setdefault(tuple(s["tags"]), []).append(s)
    return [{"tags": list(t), "keep": [s for s in row if s["id"] in backup.kept_by_rules(row, KEEP)]} for t, row in out.items()]


class TestOutlived(unittest.TestCase):
    def test_without_a_later_copy_even_a_tighter_rule_drops_nothing(self):
        old = group([snap(10), snap(11)])
        moved = [{"part": "cloud", "begin": 0, "end": ago(5), "later": []}]
        self.assertEqual(backup.outlived(old, moved, {"daily": 1}, now=ago(0)), [])

    def test_a_message_after_the_snapshots_does_not_replace_the_list(self):
        snapshots = [snap(1)]
        lines = ["started", json.dumps(snapshots), "finished"]
        self.assertEqual(backup._answer(lines, "t", "/repo"), snapshots)

    def test_a_cut_short_list_of_snapshots_is_not_an_empty_one(self):
        with self.assertRaisesRegex(backup.KiwiError, "could not be read"):
            backup._answer(["started", '[{"id":'], "t", "/repo")

    def test_only_the_requested_apps_snapshots_count_on_the_new_machine(self):
        cloud, vault = snap(1), snap(2, part="vault")
        with mock.patch.object(remote, "run", return_value=json.dumps([cloud, vault]).encode()):
            got = backup.snapshots_in("t", "podman", "/repo", "image", "pw", "quince", "cloud")
        self.assertEqual(got, [cloud])

    def gone(self, old, later, end, begin=0.0, part="cloud"):
        return backup.outlived(group(old), [{"part": part, "begin": begin, "end": end, "later": later}], KEEP, now=NOW.timestamp())

    def test_together_they_are_what_one_repository_would_hold(self):
        for moved in (1, 3, 8, 40, 100, 170, 400):
            old = [snap(d) for d in range(moved, 500)]
            new = [snap(d, of="l") for d in range(0, moved)]
            left = {s["id"] for g in group(old) for s in g["keep"]} - set(self.gone(old, new, ago(moved) + 3600))
            one = backup.kept_by_rules(old + new, KEEP)
            self.assertEqual(left, {i for i in one if i.startswith("q")}, moved)

    def test_none_is_left_once_the_last_rule_is_full(self):
        old = [snap(d) for d in range(220, 500)]
        self.assertEqual(len(group(old)[0]["keep"]), 14)            # restic alone: for good
        self.assertEqual(len(self.gone(old, [snap(d, of="l") for d in range(0, 220)], ago(219.9))), 14)

    def test_without_newer_backups_the_old_ones_stay(self):
        old = [snap(d) for d in range(220, 500)]
        self.assertEqual(self.gone(old, [], ago(219.9)), [])
        # its database's, which the new machine has not backed up: the files' new backups do not count for them
        dumps = [snap(d, kind="db") for d in range(220, 300)]
        self.assertEqual([i for i in self.gone(old + dumps, [snap(d, of="l") for d in range(0, 220)], ago(219.9)) if "-db-" in i], [])
        # one the new machine dates ahead of the clock, or before the move, pushes nothing out
        self.assertEqual(self.gone(old, [snap(-d, of="l") for d in range(1, 400)], ago(219.9)), [])
        self.assertEqual(self.gone(old, [snap(d, of="l") for d in range(221, 400)], ago(219.9)), [])

    def test_only_the_app_that_moved_and_only_from_its_time_there(self):
        # added there anew three days ago, after the move: those are another app's
        old = [snap(d) for d in [0, 1, 2] + list(range(30, 60))] + [snap(d, part="vault") for d in range(30, 60)]
        new = [snap(d, of="l", hour=4) for d in range(0, 30)]
        gone = self.gone(old, new, ago(30))
        self.assertTrue(gone)
        self.assertTrue(all(int(i[1:].split("-")[0]) >= 30 for i in gone), gone)
        self.assertEqual(self.gone(old, new, ago(30), part="paste"), [])


class TestMoves(unittest.TestCase):
    def state(self, *moves):
        out = {}
        for part, src, dst, at in moves:
            partmove.note_move(out, part, src, dst, at)
        return out

    def test_where_an_app_was_afterwards(self):
        inf = float("inf")
        s = self.state(("cloud", "quince", "lime", 100), ("vault", "lime", "quince", 150), ("cloud", "lime", "papaya", 200),
                       ("cloud", "medlar", "sorbet", 250))
        self.assertEqual(partmove.left_behind(s, "quince"),
                         [{"part": "cloud", "begin": 0.0, "end": 100.0, "since": [("lime", 100.0, 200.0), ("papaya", 200.0, inf)]}])
        self.assertEqual(partmove.left_behind(s, "lime"),
                         [{"part": "cloud", "begin": 100.0, "end": 200.0, "since": [("papaya", 200.0, inf)]},
                          {"part": "vault", "begin": 0.0, "end": 150.0, "since": [("quince", 150.0, inf)]}])
        self.assertEqual(partmove.left_behind(s, "papaya"), [])
        self.assertEqual(partmove.left_behind({}, "papaya"), [])

    def test_there_and_back(self):
        s = self.state(("cloud", "quince", "lime", 100), ("cloud", "lime", "quince", 200), ("cloud", "quince", "lime", 300))
        self.assertEqual([(x["begin"], x["end"], [n for n, _b, _e in x["since"]]) for x in partmove.left_behind(s, "quince")],
                         [(0.0, 100.0, ["lime", "quince", "lime"]), (200.0, 300.0, ["lime"])])

    def test_a_removed_machine_takes_its_moves_with_it(self):
        s = self.state(("cloud", "quince", "lime", 100), ("cloud", "lime", "papaya", 200), ("vault", "quince", "medlar", 50))
        partmove.forget_moves(s, "lime")
        self.assertEqual(s, {"moved": {"vault": {"50": {"from": "quince", "to": "medlar"}}}})
        partmove.forget_moves(s, "medlar")
        self.assertEqual(s, {})

    def test_the_keeper_takes_it_as_a_change(self):
        s = self.state(("cloud", "quince", "lime", 100))
        self.assertEqual(fleetstate.apply({}, fleetstate.diff({}, s)), s)


# `podman run … -v REPO:/repo IMAGE -r /repo ARGS`, as the backup server has it: restic itself on that folder
PODMAN = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
repo = a[a.index("-v") + 1][:-len(":/repo")]
rest = a[a.index("-r") + 2:]
os.execvp("restic", ["restic", "-r", repo] + rest)
'''


@unittest.skipUnless(have("restic"), "restic not installed")
class TestWithRestic(Base):
    def restic(self, repo, *args):
        env = dict(os.environ, RESTIC_PASSWORD=self.passwords[os.path.basename(repo)], RESTIC_REPOSITORY=repo, TZ="UTC",
                   RESTIC_CACHE_DIR=os.path.join(self.tmp, "cache"))
        r = subprocess.run(["restic", "-q"] + list(args), env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def setUp(self):
        super().setUp()
        self.passwords = {}
        write(os.path.join(self.tmp, "data", "file"), "x")
        self.bin = os.path.join(self.tmp, "bin")
        write(os.path.join(self.bin, "podman"), PODMAN)
        os.chmod(os.path.join(self.bin, "podman"), 0o755)

    def repo(self, name, password, snapshots):
        """A repository of one machine: `snapshots`: [(time, part, kind)]."""
        path = os.path.join(self.tmp, "store", name)
        self.passwords[name] = password
        self.restic(path, "init")
        with concurrent.futures.ThreadPoolExecutor(4) as many:
            list(many.map(lambda s: self.restic(path, "backup", "--time", s[0].strftime("%Y-%m-%d %H:%M:%S"), "--host", name,
                                                "--tag", "%s,%s" % s[1:], os.path.join(self.tmp, "data")), snapshots))
        return path

    def held(self, repo):
        return sorted((backup.taken(s), s["tags"][0]) for s in json.loads(self.restic(repo, "snapshots", "--json")))

    def test_the_rules_are_restics(self):
        rnd = random.Random(7)
        times = sorted({NOW - datetime.timedelta(days=rnd.choice((rnd.randint(0, 15), rnd.randint(0, 120), rnd.randint(0, 900))),
                                                 hours=rnd.randint(0, 23)) for _ in range(30)})
        repo = self.repo("quince.kiwi", "p", [(t, "cloud", "data") for t in times])
        every = json.loads(self.restic(repo, "snapshots", "--json"))
        for keep in (KEEP, {"daily": 3}, {"weekly": 60, "yearly": 5}, {"daily": 100, "weekly": 1, "monthly": 1, "yearly": 1}):
            said = json.loads(self.restic(repo, "forget", "--dry-run", "--json", "--group-by", "host,tags",
                                          *[x for k, n in keep.items() for x in ("--keep-" + k, str(n))]))
            self.assertEqual(backup.kept_by_rules(every, keep), {s["id"] for s in said[0]["keep"]}, keep)

    def test_a_prune_over_both_machines_repositories(self):
        node = {"vpn_ip": "10.8.0.9", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}
        app = {"modules": ["vpn-client", "reverse-proxy", "backup"], "backup": {"server": "https://backup.store.kiwi"}}
        docker = os.path.join(self.tmp, "docker")
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "store": {"role": "node", "node": dict(node, modules=["vpn-client", "reverse-proxy", "backup-server"], docker_dir=docker, **{
                "backup-server": {"clients": ["quince.kiwi", "lime.kiwi"], "data_dir": os.path.join(self.tmp, "store")}})},
            "quince": {"role": "node", "node": dict(node, vpn_ip="10.8.0.10", **app)},
            "lime": {"role": "node", "node": dict(node, vpn_ip="10.8.0.11", **app)}}})
        now = datetime.datetime.now(UTC).replace(hour=0, minute=30, second=0, microsecond=0)
        moved = now - datetime.timedelta(days=16, hours=-1)
        # (three months, each a month of its own: on 30 December 60 and 90 days ago are both in October)
        months = [(now - now.replace(year=now.year - (now.month <= k), month=(now.month - k - 1) % 12 + 1, day=15)).days for k in (3, 4, 5)]
        days = [d for d in range(0, 16)], [16, 17, 18, 19, 20, 21, 22, 30, 37] + months

        def at(d):
            return now - datetime.timedelta(days=d)
        quince = self.repo("quince.kiwi", f.derive_secret("quince.kiwi", "backup", "repo_password"),
                           [(at(d), "cloud", "data") for d in days[1]] + [(at(d), "vault", "data") for d in (0, 1, 16)])
        lime = self.repo("lime.kiwi", f.derive_secret("lime.kiwi", "backup", "repo_password"), [(at(d), "cloud", "data") for d in days[0]])
        # what one repository would keep of all of them
        want = backup.kept_by_rules([{"id": d, "time": at(d).isoformat()} for d in days[0] + days[1]], KEEP)
        told = os.path.join(self.tmp, "fewer")
        write(os.path.join(docker, "kiwi", "backup-offsite.sh"), '#!/bin/sh\n# forgot NAME\necho "$*" >> %s\n' % told)
        os.chmod(os.path.join(docker, "kiwi", "backup-offsite.sh"), 0o755)

        def here(tgt, script, data=None, runner=None, **kw):
            r = subprocess.run(["sh", "-c", script], input=data, capture_output=True, env=dict(
                os.environ, PATH=self.bin + ":" + os.environ["PATH"], RESTIC_CACHE_DIR=os.path.join(self.tmp, "cache")))
            if r.returncode:
                raise backup.KiwiError(r.stderr.decode())
            return r.stdout

        def prune(*more):
            with mock.patch.object(remote, "run", here):
                rc, out, err = tk.TestManage.run_cli(self, "prune", f.path, *more)
            self.assertEqual(rc, 0, err)
            return out + err
        self.assertIn("quince.kiwi: 15 backups kept, 0 removed", prune())     # nobody knows of a move: as restic alone
        cli.change_state(f, lambda s: partmove.note_move(s, "cloud", "quince", "lime", moved.timestamp()))
        os.remove(told)
        before = self.held(quince)
        left = sorted(d for d in want if d >= 16)
        self.assertIn("%d would go, %d of them of apps that moved away" % (len(days[1]) - len(left), len(days[1]) - len(left)), prune("--dry-run"))
        self.assertEqual((self.held(quince), os.path.exists(told)), (before, False))
        said = prune()
        self.assertIn("quince.kiwi: %d backups kept, %d removed" % (3 + len(left), len(days[1]) - len(left)), said)
        self.assertEqual([t for t, part in self.held(quince) if part == "cloud"], sorted(at(d) for d in left))
        self.assertEqual(len([1 for _t, part in self.held(quince) if part == "vault"]), 3)       # it still runs there
        own = backup.kept_by_rules([{"id": d, "time": at(d).isoformat()} for d in days[0]], KEEP)
        self.assertEqual([t for t, _p in self.held(lime)], sorted(at(d) for d in own))          # the new one's: as restic alone
        self.assertLessEqual({d for d in want if d < 16}, own)
        with open(told) as fh:                                      # its offsite copy is told that this is on purpose
            self.assertEqual([ln for ln in fh.read().splitlines() if "quince" in ln],
                             [w + " quince.kiwi" for w in ("pruning", "forgot", "forgot", "pruned")])
        self.restic(quince, "check")
        self.assertIn("quince.kiwi: %d backups kept, 0 removed" % (3 + len(left)), prune())

    def test_the_new_machines_backups_unreadable_nothing_more_goes(self):
        def answer(tgt, script, data=None, runner=None, **kw):
            if " snapshots " in script:
                raise backup.KiwiError("lime's repository is locked")
            return json.dumps([{"tags": ["cloud", "data"], "keep": [dict(snap(d), id="%064x" % d) for d in range(220, 234)],
                                "remove": None}]).encode() if " forget " in script else b""
        node = {"vpn_ip": "10.8.0.9", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}
        app = {"modules": ["vpn-client", "reverse-proxy", "backup"], "backup": {"server": "https://backup.store.kiwi"}}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "store": {"role": "node", "node": dict(node, modules=["vpn-client", "reverse-proxy", "backup-server"], **{
                "backup-server": {"clients": ["quince.kiwi", "lime.kiwi"]}})},
            "quince": {"role": "node", "node": dict(node, vpn_ip="10.8.0.10", **app)},
            "lime": {"role": "node", "node": dict(node, vpn_ip="10.8.0.11", **app)}}})
        cli.change_state(f, lambda s: partmove.note_move(s, "cloud", "quince", "lime", ago(219)))
        with mock.patch.object(remote, "run", answer):
            rc, out, err = tk.TestManage.run_cli(self, "prune", f.path)
        self.assertIn("quince.kiwi: 14 backups kept, 0 removed", out + err)
        self.assertIn("cloud's backups on lime could not be read", out + err)


if __name__ == "__main__":
    unittest.main()
