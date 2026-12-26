"""A control node that is off (backlog 424, 24 Dec 2026): its connection attempt ends after seconds, not after the time an
answer may take; a slow answer still gets its time."""
import ast
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import cli, controlsync, machtable, ui, unlock, util  # noqa: E402


class SilentControlNode(unittest.TestCase):
    def test_every_way_to_it_connects_within_seconds(self):
        for url, address in (("https://control.x.internal", "192.0.2.1"), ("https://control.x.internal", None),
                             ("http://control.x.internal", None)):
            asked = []

            def no(at, timeout=None, *more):
                asked.append((at, timeout))
                raise socket.timeout("timed out")
            with self.subTest(url=url, address=address), mock.patch.object(controlsync.socket, "create_connection", no):
                with self.assertRaises(util.KiwiError):
                    controlsync.Api(url, address=address, verify=False).call("GET", "/api/status")
                self.assertEqual([t for _at, t in asked], [controlsync.CONNECT_TAKES])
                self.assertEqual(asked[0][0][0], address or "control.x.internal")

    def test_a_shorter_limit_stays_shorter(self):
        with mock.patch.object(controlsync.socket, "create_connection", side_effect=socket.timeout("timed out")) as dial:
            with self.assertRaises(util.KiwiError):
                controlsync.Api("http://control.x.internal").call("GET", "/", timeout=2)
        self.assertEqual(dial.call_args[0][1], 2)

    def test_a_slow_answer_gets_its_time(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)

        def slow():
            c, _ = srv.accept()
            c.recv(4096)
            time.sleep(0.6)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"a\": true}")
            c.close()
        threading.Thread(target=slow, daemon=True).start()
        with mock.patch.object(controlsync, "CONNECT_TAKES", 0.2):
            got = controlsync.Api("http://127.0.0.1:%d" % srv.getsockname()[1]).call("GET", "/", timeout=5)
        self.assertEqual(got, (200, {"a": True}))


class TangServersAway(unittest.TestCase):
    """An update while a machine's Tang servers are off (backlog 426): its boot system is brought up to date all the same."""
    def run_it(self, target, bound, ssh=True, fails=False):
        did, said = [], []
        h = types.SimpleNamespace(name="lemonaide", target=target, cfg={"unlock": {"ssh": ssh, "rings": ["home"]}})

        def boot(_h, tgt, servers):
            did.append(("boot ssh", tgt, servers))
            if fails:
                raise util.KiwiError("no room")
        with mock.patch.object(unlock, "rings_bound", lambda *_a: bound), mock.patch.object(unlock, "_initramfs_ssh", boot), \
                mock.patch.object(unlock, "boot_network_kargs", lambda _h: ["rd.neednet=1"]), \
                mock.patch.object(unlock, "drop_standin", lambda *_a: did.append("standin")), \
                mock.patch.object(unlock, "boot_ssh_off", lambda *_a: did.append("boot ssh off")), \
                mock.patch.object(cli.remote, "run", lambda _t, script, *_a: did.append(
                    "boot network" if script == unlock.BOOT_NETWORK_COREOS else "key only") or b""), \
                mock.patch.object(cli.util, "warn", said.append):
            cli.tang_away(h, "t", {"home": 1}, util.KiwiError("papaya: timed out"))
        return did, said

    def test_a_bound_machine_gets_its_boot_ssh(self):
        for target in ("ucore", "coreos", "debian", "armbian"):
            did, said = self.run_it(target, ["2"])
            network = ["boot network"] if target in ("ucore", "coreos") else []
            self.assertEqual(did, network + [("boot ssh", "t", {"home": 1})], target)
            self.assertEqual(len(said), 1)
            self.assertIn("Clevis binding stays as it was", said[0])

    def test_one_that_was_never_bound_too(self):
        self.assertEqual(self.run_it("debian", [])[0], ["key only", ("boot ssh", "t", {"home": 1})])
        self.assertEqual(self.run_it("ucore", [])[0], ["standin", "boot network", ("boot ssh", "t", {"home": 1})])

    def test_without_boot_ssh_nothing_is_put_there(self):
        # (and what an earlier apply put there goes: backlog 535, test_unlock_hardening)
        self.assertEqual(self.run_it("ucore", ["2"], ssh=False)[0], ["boot ssh off"])

    def test_a_boot_system_that_was_not_updated_is_said(self):
        did, said = self.run_it("ucore", ["2"], fails=True)
        self.assertEqual(len(said), 2)
        self.assertIn("after a restart Unlock disk may not open it", said[1])


class TheBootSystemsRebuild(unittest.TestCase):
    """Debian's: a rebuild that failed is done again, never taken for done (the script for real, its tools stand-ins)."""
    def test_a_failed_rebuild_is_repeated(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        os.makedirs(tmp + "/bin")
        os.makedirs(tmp + "/etc")
        for name, does in (("dpkg", "exit 0"), ("dropbearkey", "echo 'ssh-ed25519 AAAA x'"), ("dropbear", "echo v2025.88"),
                           ("update-initramfs", 'echo x >> "%s/tries"; [ ! -e "%s/full" ]' % (tmp, tmp))):
            with open("%s/bin/%s" % (tmp, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % does)
            os.chmod("%s/bin/%s" % (tmp, name), 0o755)
        script = (unlock.PREPARE_DROPBEAR % ("conf", tmp + "/hook", "hook", "")).replace("/etc/dropbear/initramfs", tmp + "/etc") \
            .replace("/var/lib/kiwi-server", tmp + "/state")

        def run():
            r = subprocess.run(["bash", "-c", script], input="key", capture_output=True, text=True,
                               env={"PATH": "%s/bin:%s" % (tmp, os.environ["PATH"])})
            with open(tmp + "/tries") as f:
                return r.returncode, len(f.readlines())
        open(tmp + "/full", "w").close()
        self.assertEqual(run(), (1, 1))
        self.assertEqual(run(), (1, 2))         # the files are right by now, the boot system is not
        os.unlink(tmp + "/full")
        self.assertEqual(run(), (0, 3))
        self.assertEqual(run(), (0, 3))         # done: not again


class EachAsItAnswers(unittest.TestCase):
    """`status --as-they-answer`: the control node's look whole, or each machine's row without waiting for a silent one."""
    def test_a_silent_control_node_keeps_nothing_back(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        with mock.patch.object(cli, "CONTROL_SOON", 0.1), mock.patch.object(cli, "status_from_control", lambda *_a: gate.wait(20)):
            began = time.monotonic()
            self.assertIsNone(cli.control_soon(None, None, []))
            self.assertLess(time.monotonic() - began, 5)

    def test_its_look_when_it_answers_and_none_when_it_fails(self):
        with mock.patch.object(cli, "status_from_control", lambda *_a: {"hosts": []}):
            self.assertEqual(cli.control_soon(None, None, []), {"hosts": []})

        def no(*_a):
            raise ValueError("odd answer")
        with mock.patch.object(cli, "status_from_control", no), mock.patch.object(cli.util, "warn"):
            self.assertIsNone(cli.control_soon(None, None, []))

    def test_a_slow_one_still_says_it(self):
        gate, got = threading.Event(), []
        with mock.patch.object(cli, "CONTROL_SOON", 0.05), \
                mock.patch.object(cli, "status_from_control", lambda *_a: gate.wait(20) and {"hosts": [], "from": "control"}):
            self.assertIsNone(cli.control_soon(None, None, got))
            gate.set()
            until = time.monotonic() + 10
            while not got and time.monotonic() < until:
                time.sleep(0.01)
        self.assertEqual(got, [{"hosts": [], "from": "control"}])

    def test_the_look_is_one_line(self):
        args = types.SimpleNamespace(as_they_answer=True, porcelain=True)
        out = io.StringIO()
        with mock.patch.object(cli, "load", lambda _a: (None, None, None)), contextlib.redirect_stdout(out), \
                mock.patch.object(cli, "status_from_control", lambda *_a: {"hosts": [{"host": "a"}], "from": "control"}):
            cli.cmd_status(args)
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        self.assertEqual(json.loads(out.getvalue())["from"], "control")


def app_window():
    """The app's methods for a look, without its window (no GTK here)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gui", "kiwi-server-gui")
    with open(path) as f:
        tree = ast.parse(f.read())
    names = {"look", "answer_machine", "draw_answers", "answer_machines", "as_planned", "node_goes", "show_down"}
    cls = next(c for c in tree.body if isinstance(c, ast.ClassDef)
               and names <= {m.name for m in c.body if isinstance(m, ast.FunctionDef)})
    cls = ast.ClassDef(name="Window", bases=[], keywords=[], decorator_list=[], type_params=[], body=[
        m for m in cls.body if isinstance(m, ast.FunctionDef) and m.name in names
        or isinstance(m, ast.Assign) and getattr(m.targets[0], "id", "") in ("LOOK_TAKES", "CONTROL_SAID")])
    later = []
    glib = types.SimpleNamespace(idle_add=lambda f, *a: f(*a), timeout_add=lambda _ms, f, *a: later.append((f, a)))
    env = {"subprocess": subprocess, "threading": threading, "json": json, "time": time, "GLib": glib, "cli_env": lambda: dict(os.environ),
           "machtable": machtable, "uimod": types.SimpleNamespace(heard_down=ui.heard_down, in_words=lambda p, _w: p["text"], problem_words=lambda p, _w: [p["text"]]),
           "UnlockDialog": type("UnlockDialog", (), {})}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])), path, "exec"), env)
    w = env["Window"]()
    w.generation, w.polling, w.live, w.checked, w.last_seen = 1, True, {}, None, {}
    w._last_live, w._drawing, w.said, w.drawn, w._control_said, w.emergencies, w.silent = None, False, [], [], 0, [], []
    w.b_refresh, w.down_banner, w.down, w.node_away = mock.Mock(), mock.Mock(), ({}, 0), False
    w.area_bins = {}                # (Disk unlock's area is not drawn here)
    w.locked = lambda: False
    w.remember = lambda text, *_a: w.said.append(text)
    w.update_rows = w.notify_waits = w.update_jobbar = lambda: None
    w.render_current = lambda: w.drawn.append(sorted(w.live))
    return w, later


class TheAppShowsEach(unittest.TestCase):
    def cli(self, *lines, end=""):
        f = tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False)
        self.addCleanup(os.unlink, f.name)
        f.write("#!/bin/sh\n" + "".join("echo '%s'\n" % ln for ln in lines) + end + "\n")
        f.close()
        os.chmod(f.name, 0o700)
        return f.name

    def test_each_row_is_shown_while_the_others_are_asked(self):
        w, later = app_window()
        w.cli = self.cli('{"host": "a", "ok": false, "locked": true}', "no json", '{"host": "b", "ok": true}')
        got = w.look(1, "fleet.yaml")
        self.assertEqual([h["host"] for h in got["hosts"]], ["a", "b"])
        self.assertTrue(w.live["a"]["locked"])
        self.assertEqual(len(later), 1)         # drawn once for both
        later[0][0](*later[0][1])
        self.assertEqual(w.drawn, [["a", "b"]])

    def test_what_answered_counts_when_the_time_is_up(self):
        w, _later = app_window()
        w.LOOK_TAKES = 0.5
        w.cli = self.cli('{"host": "a", "ok": false, "locked": true}', end="exec sleep 20")
        began = time.monotonic()
        w.live = {"b": {"host": "b", "ok": True, "problems": []}}
        got = w.look(1, "fleet.yaml")
        self.assertEqual([h["host"] for h in got["hosts"]], ["a"])
        self.assertLess(time.monotonic() - began, 10)
        w.answer_machines(1, got)
        self.assertEqual(sorted(w.live), ["a", "b"])        # b's last word stands: nobody asked it to the end

    def test_nothing_answered_and_the_control_nodes_look(self):
        w, _later = app_window()
        w.cli = self.cli()
        self.assertIsNone(w.look(1, "fleet.yaml"))
        w.cli = self.cli('{"hosts": [{"host": "a"}], "from": "control"}')
        self.assertEqual(w.look(1, "fleet.yaml")["from"], "control")
        w.cli = self.cli("{", '"hosts": [{"host": "a"}]', "}")
        self.assertEqual(w.look(1, "fleet.yaml"), {"hosts": [{"host": "a"}]})

    def test_a_new_problem_is_told_once_at_the_end(self):
        w, _later = app_window()
        w.live, w.checked = {"a": {"host": "a", "ok": True, "problems": []}}, 5
        row = {"host": "a", "ok": True, "problems": [{"text": "disk full"}]}
        w.answer_machine(1, row)
        self.assertEqual(w.said, [])
        w.answer_machines(1, {"hosts": [row]})
        self.assertEqual(w.said, ["a: disk full"])
        self.assertIsNone(w._last_live)

    def test_the_control_nodes_emergencies_stand_while_it_is_silent(self):
        w, _later = app_window()
        w.answer_machines(1, {"hosts": [], "from": "control", "emergencies": [{"key": "x"}], "silent": [{"site": "s"}]})
        w.answer_machines(1, {"hosts": [{"host": "a", "ok": True, "problems": []}]})
        self.assertEqual((w.emergencies, w.silent), ([{"key": "x"}], [{"site": "s"}]))
        w._control_said -= w.CONTROL_SAID + 1
        w.answer_machines(1, {"hosts": [{"host": "a", "ok": True, "problems": []}]})
        self.assertEqual((w.emergencies, w.silent), ([], []))

    def test_another_networks_answer_is_dropped(self):
        w, later = app_window()
        w.answer_machine(0, {"host": "x", "ok": True})
        self.assertEqual((w.live, later), ({}, []))


if __name__ == "__main__":
    unittest.main()
