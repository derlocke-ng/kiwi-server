"""Update actions in the GTK window, using the real methods with a stand-in for the dialog."""
import ast
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from kiwiserver import control, ui


def window_methods():
    """Load the update methods without starting GTK, as in test_app_changes.window_part."""
    source = ROOT / "gui/kiwi-server-gui"
    tree = ast.parse(source.read_text())
    window = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Window")
    names = {"update_all", "update_ticked", "save", "ensure_saved", "via_control_node"}
    nodes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "SavedThere"]
    nodes.extend(n for n in window.body if isinstance(n, ast.FunctionDef) and n.name in names)
    ns = {"os": os, "gui_conf": lambda: {}}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), ns)
    return ns, type("Window", (), {name: ns[name] for name in names})


class UpdateWindow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns, cls.Window = window_methods()

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "control").mkdir()
        (root / "control/remote").touch()
        self.path = str(root / "fleet.yaml")
        self.win = w = self.Window()
        w.status = {"gate": "applied", "lime": "applied", "pear": "new"}
        w.doc = SimpleNamespace(path=self.path, hosts=lambda: list(w.status), dirty=False, get=lambda *_where: None, base={}, data={})
        w.phase_of = w.status.get
        w.control_host = lambda: "gate"
        w.ticked = {"lime"}
        w.writing = lambda: ""
        w.saving = False
        w.save_on_node = mock.Mock(return_value=("node", True))
        w.spawn, w.toast = mock.Mock(), mock.Mock()
        self.adw = mock.Mock()
        self.enterContext(mock.patch.dict(self.ns, {"Adw": self.adw}))

    def test_an_answer_to_an_apply_goes_with_its_job(self):
        """Update without backup… and Choose data… (applyask.py): the control node's job gets the answer, never an apply without it."""
        from kiwiserver import applyask
        with mock.patch.dict(self.ns, {"applyask": applyask}):
            for options, spec in ((["--without-backup=immich"], "without-backup:immich"),
                                  (["--without-backup=immich", "--data-from=paste:docker"], "without-backup:immich,data-from:paste:docker")):
                self.assertEqual(self.win.via_control_node(["apply", self.path, "lime"] + options),
                                 ["control", "run", self.path, "apply", "lime", "--part", spec])
            self.assertIsNone(self.win.via_control_node(["apply", self.path, "lime", "gate", "--without-backup=immich"]))
            self.assertIsNone(self.win.via_control_node(["apply", self.path, "lime", "--changed", "--without-backup=immich"]))
        self.assertEqual(self.win.via_control_node(["apply", self.path, "lime"]), ["control", "run", self.path, "apply", "lime"])

    def test_wait_for_a_current_local_copy(self):
        w = self.win
        w.doc.dirty = True
        for saved in (False, self.ns["SavedThere"]()):
            w.save_on_node.return_value = ("node", saved)
            w.update_all()
            w.update_ticked()
            self.adw.AlertDialog.assert_not_called()
        self.assertEqual(w.save_on_node.call_count, 4)

    def test_dont_save_over_a_writer(self):
        w = self.win
        w.doc.dirty = True
        w.writing = lambda: "Apply"
        w.update_all()
        w.writing = lambda: ""
        w.saving = True
        w.update_ticked()
        w.save_on_node.assert_not_called()
        self.adw.AlertDialog.assert_not_called()

    def test_no_network_or_no_targets(self):
        w = self.win
        w.doc.path = None
        w.update_all()
        w.doc.path = self.path
        w.ticked.clear()
        w.update_ticked()
        w.status.pop("lime")
        w.status.pop("gate")
        w.update_all()
        self.adw.AlertDialog.assert_not_called()

    def confirm(self, action, yes, names, network=False):
        action()
        dialog = self.adw.AlertDialog.return_value
        response = dialog.connect.call_args.args[1]
        response(dialog, "cancel")
        self.win.spawn.assert_not_called()
        response(dialog, yes)
        self.win.spawn.assert_called_once()
        self.assertEqual(self.win.spawn.call_args.args[0],
                         ["apply", self.path] + ["--network-update"] * network + ["--update", "--careful", "--reboot"] + names)

    def test_only_installed_machines_and_control_last(self):
        self.confirm(self.win.update_all, "go", ["lime", "gate"], network=True)

    def test_ticked_machines_only(self):
        self.confirm(self.win.update_ticked, "update", ["lime"])

    def test_forward_subset_without_broadening_it(self):
        w = self.win
        args = ["apply", self.path, "--update", "--careful", "--reboot"]
        command = ["control", "run", self.path, "update"]
        self.assertIsNone(w.via_control_node(args))
        self.assertIsNone(w.via_control_node(args + ["lime", "--no-run"]))
        self.assertEqual(w.via_control_node(args + ["lime"]), command + ["lime"])
        self.assertEqual(w.via_control_node(args + ["lime", "gate"]), command + ["lime", "gate"])
        self.assertEqual(w.via_control_node(args + ["--network-update", "lime", "gate"]), command)
        w.status = {"lime": "applied"}
        w.phase_of = w.status.get
        listed = [{"name": n, "phase": "applied"} for n in ("lime", "fig")]
        targets = w.via_control_node(args + ["lime"])[4:]
        self.assertEqual(control.update_hosts(listed, targets), ["lime"])
        w.status.clear()
        self.assertEqual(w.via_control_node(args + ["lime"]), command + ["lime"])

    def test_bar_keeps_a_failed_step_visible(self):
        job = {"action": "update", "state": "ok", "id": "job", "ended": 1,
               "summary": {"steps": [{"name": "lime", "state": "failed"}]}}
        bar = ui.applying([job], now=2)
        self.assertIsNotNone(bar)
        self.assertEqual((bar["level"], bar["count"], bar["failed"]), ("bad", "0 of 1", "1 failed"))
