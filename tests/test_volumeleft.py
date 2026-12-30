"""Folders put aside by ks_volumes_switch, from the machine's report to its removal job."""
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import test_kiwiserver  # noqa: F401
from kiwiserver import cli, control, facts, machineagent, may, remote, ui, util

DOCKER = "/var/lib/docker/volumes"
PODMAN = "/var/lib/containers/storage/volumes"
STAMP = ".left-2026-12-29T101122Z"


class TestFolders(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.book = self.root / "volumes-copied"
        self.lock = self.root / "lock"
        self.roots = [self.root / "data" / x / "volumes" for x in ("docker", "podman")]
        self.folders = []
        for root in self.roots:
            (root / "paste_data/_data").mkdir(parents=True)
            self.folders.append(root / ("paste_data" + STAMP))
            self.folders[-1].mkdir()
            (self.folders[-1] / "paste").write_text("a paste")
        from kiwiserver import volumeleft
        self.enterContext(mock.patch.object(volumeleft, "ROOTS", tuple(map(str, self.roots))))
        self.book.write_text("paste\tpodman\t%s/paste_data/_data\t%s/paste_data/_data\t2026-12-29T10:11:22Z\tdone\t%s\n"
                             % (*self.roots, "a" * 64))
        (self.root / "stack.env").write_text("STACK_RUNTIME=podman\n")
        self.used = self.root / "used"
        self.used.touch()
        rt = self.root / "podman"
        rt.write_text('#!/bin/sh\ncase $1 in ps) echo abc ;; inspect) cat "%s" ;; esac\n' % self.used)
        rt.chmod(0o755)
        system = self.root / "systemctl"
        system.write_text("#!/bin/sh\nexit 1\n")
        system.chmod(0o755)
        self.enterContext(mock.patch.dict(os.environ, PATH=str(self.root) + ":" + os.environ["PATH"]))
        self.enterContext(mock.patch.object(util, "say"))

    def shell(self, script, data=None):
        for old, new in ((DOCKER, self.roots[0]), (PODMAN, self.roots[1]), (machineagent.APPLY_LOCK, self.lock),
                         ("/run/kiwi-server/volume-left", self.root / "run/sizes"),
                         ("/etc/kiwi-server/volumes-copied", self.book), ("/etc/kiwi-server/stack.env", self.root / "stack.env")):
            script = script.replace(old, str(new))
        return subprocess.run(["sh", "-c", script], input=data, capture_output=True, check=True, timeout=10).stdout

    def reported(self):
        from kiwiserver import volumeleft
        self.assertIn(volumeleft.PROBE, facts.SCRIPT)
        return facts.parse(self.shell(volumeleft.PROBE).decode())

    def seen(self):
        from kiwiserver import volumeleft
        return volumeleft.seen("quince", self.reported()["volume_left"])

    def remove(self, seen):
        def run(tgt, script, data=None, **kw):
            self.assertTrue(kw["strict"])
            return self.shell(script, data)
        fleet = types.SimpleNamespace(hosts={"quince": object()})
        with mock.patch.object(cli, "load", return_value=(fleet, {}, {})), mock.patch.object(remote, "reach", return_value="quince"), \
                mock.patch.object(remote, "run", run), mock.patch.dict(os.environ, KIWI_CONTROL_JOB="a"):
            cli.cmd_remove_left(types.SimpleNamespace(host="quince", fleet="f", confirmed=seen))

    def test_one_row_and_one_named_confirmation_on_both_sides(self):
        f = self.reported()
        size = sum(int(subprocess.check_output(["du", "-sk", d]).split()[0]) for d in self.folders)
        m = ui.machine("quince", {}, {"ok": True, "state": "ok", "facts": f})
        for side in ("app", "page"):
            row, = [r for g in ui.for_side(ui.machine_overview(m), side) for r in g.get("rows", []) if STAMP in r.get("sub", "")]
            b, = row["buttons"]
            self.assertEqual(b["do"], "remove-left:%s:quince" % self.seen())
            self.assertIn("quince", b["ask"][0])
            self.assertIn(row["sub"], facts.assess(f)[2])
            for text in ("2 folders", facts.human(size), *map(str, self.folders)):
                self.assertIn(text, row["sub"])
                self.assertIn(text, b["ask"][1])

    def test_only_exact_siblings_of_recorded_volumes_go(self):
        root = self.roots[0]
        keep = [root / n for n in ("paste_data", "other" + STAMP, "paste_data.left-notes", "paste_data" + STAMP + ".bak",
                                   "paste_data.left-2026-02-31T121212Z", "paste_data/_data/extra" + STAMP)]
        for d in keep:
            d.mkdir(exist_ok=True)
        (keep[1] / "_data").mkdir()
        (root / "other/_data").mkdir(parents=True)
        link = root / "paste_data.left-2026-12-29T101123Z"
        link.symlink_to(keep[0])
        (self.folders[0] / "link").symlink_to(keep[0])
        self.remove(self.seen())
        self.assertTrue(all(d.exists() for d in keep + [link, root / "paste_data/_data"]))
        self.assertFalse(any(d.exists() for d in self.folders))
        self.assertFalse(self.reported().get("volume_left"))

    def test_a_change_a_lock_or_a_container_stops_the_whole_removal(self):
        seen = self.seen()
        with self.lock.open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(util.KiwiError):
                self.remove(seen)
        self.used.write_text(str(self.folders[-1] / "paste") + "\n")
        with self.assertRaises(util.KiwiError):
            self.remove(seen)
        self.used.write_text("")
        new = self.roots[0] / "paste_data.left-2026-12-29T101125Z"
        new.mkdir()
        with self.assertRaises(util.KiwiError):
            self.remove(seen)
        self.assertTrue(all(d.exists() for d in self.folders + [new]))
        seen = self.seen()
        new.rename(self.root / "saved")
        new.symlink_to(self.root / "saved")
        with self.assertRaises(util.KiwiError):
            self.remove(seen)
        self.assertTrue(new.is_symlink())
        self.assertTrue(all(d.exists() for d in self.folders))

    def test_the_machine_rechecks_the_whole_list_under_the_lock(self):
        from kiwiserver import volumeleft
        folders = self.reported()["volume_left"]
        script = volumeleft.removal_script()
        new = self.roots[1] / "paste_data.left-2026-12-30T120000Z"
        new.mkdir()
        self.assertIn(b"kiwi-stop", self.shell(script, volumeleft.record(folders).encode()))
        self.assertTrue(all(d.exists() for d in self.folders + [new]))
        for line in (b"path /", b"volume_left=/tmp/oops 1:2:3 0"):
            self.assertIn(b"kiwi-stop", self.shell(script, line))
        (self.root / "mounted").write_text("1 2 3 4 %s/subfolder 6\n" % new)
        self.assertIn(b"kiwi-stop", self.shell(script.replace("/proc/self/mountinfo", str(self.root / "mounted")),
                                               volumeleft.record(self.reported()["volume_left"]).encode()))
        self.assertTrue(all(d.exists() for d in self.folders + [new]))

    def test_a_folder_that_takes_long_to_measure_is_listed_and_goes(self):
        for name, text in (("du", 'case "$*" in *docker*) sleep 1.5 ;; esac\nexec /usr/bin/du "$@"'),
                           ("systemd-run", 'while [ "$1" != /bin/sh ]; do shift; done\nexec "$@"')):
            (self.root / name).write_text("#!/bin/sh\n" + text + "\n")
            (self.root / name).chmod(0o755)
        self.assertEqual([x["path"] for x in self.reported()["volume_left"]], [str(self.folders[1])])
        self.assertEqual([x["path"] for x in self.reported()["volume_left"]], [str(f) for f in self.folders])
        self.remove(self.seen())
        self.assertFalse(any(d.exists() for d in self.folders))

    def test_choosing_an_empty_source_also_identifies_the_old_folder(self):
        from test_apply_answers import function
        self.book.unlink()
        dest = self.roots[1] / "paste_data/_data"
        script = function("ks_copy_note") + "\n" + function("ks_volumes_said") + r"""
ks_write() { cat > "$1.new" && mv "$1.new" "$1"; }
KS_COPIES=("$1")
ks_volumes_said
"""
        subprocess.run(["bash", "-c", script, "bash", "paste\tclear\t-\t%s\tpaste_data\tpaste_data\t0" % dest],
                       env=dict(os.environ, KS_COPIED=str(self.book), KS_STACK_RUNTIME="podman"), check=True)
        self.assertEqual([x["path"] for x in self.reported().get("volume_left", [])], [str(self.folders[1])])

    def test_incomplete_copies_and_malformed_facts_are_ignored(self):
        self.book.write_text(self.book.read_text().replace("done", "begun"))
        self.assertFalse(self.reported().get("volume_left"))
        for bad in ("/etc/paste" + STAMP, str(self.roots[0] / ("../paste" + STAMP)), str(self.folders[0]) + ".old"):
            self.assertFalse(facts.parse("volume_left=%s 1:2:3 4" % bad).get("volume_left"))
        self.assertFalse(facts.parse("volume_left=%s : 4" % self.folders[0]).get("volume_left"))

    def test_a_linked_copy_sends_the_confirmed_job_to_its_control_node(self):
        from kiwiserver import controlsync
        seen = self.seen()
        path = str(self.root / "fleet.yaml")
        with mock.patch.dict(os.environ, KIWI_CONTROL_JOB=""), mock.patch.object(controlsync, "remote_of", return_value=True), \
                mock.patch.object(controlsync, "run_api", return_value=True) as job:
            self.assertEqual(cli.main(["remove-left", path, "quince", "--confirmed", seen]), 0)
            job.assert_called_once_with(str(self.root), "fleet.yaml", "remove-left", ["quince"], at=seen,
                                        bare=True, confirmed=True, again=False)

    def test_the_job_and_the_app_send_only_the_confirmation_for_that_machine(self):
        from test_app_changes import window_part
        self.assertEqual(may.job_needs("remove-left"), "settings")
        seen = self.seen()
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        argv = control.Control.argv(me, "remove-left", ["quince"], seen)
        self.assertEqual(argv, ["kiwi-server", "remove-left", "f", "quince", "--confirmed", seen])
        for hosts, at in (([], seen), (["a", "b"], seen), (["a"], ""), (["a"], "/tmp/path")):
            with self.assertRaises(util.KiwiError):
                control.Control.argv(me, "remove-left", hosts, at)
        w = mock.Mock(ui_local={})
        w.doc.path = "f"
        window_part("ui_action", {"CLASSIC_UI": False})(w, "remove-left:%s:quince" % seen)()
        self.assertEqual(w.spawn.call_args.args[0], argv[1:])
        self.assertEqual(cli.build_parser().parse_args(argv[1:]).fn, cli.cmd_remove_left)
