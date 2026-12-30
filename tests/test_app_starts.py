"""The app (gui/kiwi-server-gui) is started for real and walked through: tests/drills/app-walk.py
opens the made-up network, every machine's page and settings, the menus, Preferences, every
dialog and the setup wizard, and says where Python raised.

Until 1 Dec 2026 no test started the app. Started once by a script it showed two places that
were broken for weeks: Activity was blank on a network without a control node, and a machine
that was asleep stopped the look at every machine (the sidebar stayed on "Checking…").

It needs GTK 4 with libadwaita 1.6 or later, a display without a screen (mutter, or GTK's own
gtk4-broadwayd) and dbus-run-session, and is skipped
where they are missing (the control image, CI's Ubuntu); CI runs it in a job of its own, where
KIWI_APP_TEST=must turns "skipped" into "failed". On a desktop it only ever runs in a private
session (tools/private-session.sh): tests/drills/app-preview.sh sees to that.
"""
import ast
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "tests"))        # (GitHub's job "app" and tools/app-gate.sh load this file alone, as tests.test_app_starts)
PROBE = ("import gi, sys\ngi.require_version('Gtk', '4.0')\ngi.require_version('Adw', '1')\n"
         "from gi.repository import Adw\nsys.exit(0 if (Adw.MAJOR_VERSION, Adw.MINOR_VERSION) >= (1, 6) else 3)\n")


def missing():
    """What this computer lacks to start the app, or None."""
    if not shutil.which("dbus-run-session"):
        return "dbus-run-session is not installed"
    if not shutil.which("mutter") and not shutil.which("gtk4-broadwayd"):      # the walk's display: either
        return "neither mutter nor gtk4-broadwayd is installed"
    # the preview cuts its real commands off from the network (the wizard's questions ping the local network);
    # only CI, whose network is nobody's home, may run them without
    apart = (["bwrap", "--dev-bind", "/", "/", "--unshare-net", "--", "true"], ["unshare", "-r", "-n", "true"])
    if os.environ.get("CI") != "true" and not any(
            shutil.which(c[0]) and subprocess.run(c, capture_output=True).returncode == 0 for c in apart):
        return "neither bwrap nor unshare can cut the preview off from the network"
    rc = subprocess.run([sys.executable, "-c", PROBE], capture_output=True).returncode
    if rc == 3:
        return "libadwaita is older than 1.6 (the app's button rows and spinners need it)"
    return "GTK 4 and libadwaita for Python (gi) are not installed" if rc else None


class TestSettled(unittest.TestCase):
    def setUp(self):
        # Drive the real generator without GTK or wall clock sleeps.
        path = os.path.join(ROOT, "tests", "drills", "app-walk.py")
        with open(path) as f:
            functions = [n for n in ast.parse(f.read()).body if isinstance(n, ast.FunctionDef) and n.name in ("settled", "until")]
        threads = mock.Mock()
        self.live = [threads.main_thread()]
        threads.enumerate.side_effect = lambda: list(self.live)
        env = dict(threading=threads)
        exec(compile(ast.Module(functions, []), path, "exec"), env)
        self.settle = env["settled"]

    def test_a_slow_worker_is_never_counted_as_a_watcher(self):
        from test_app_places import bind
        win, threads = mock.Mock(generation=1, watching=None), mock.Mock()
        win.doc.path = os.path.join(ROOT, "fleet.yaml")
        bind(win, dict(os=os, threading=threads), "Window", "watch_control")
        with mock.patch.object(os.path, "isfile", return_value=True):
            win.watch_control()
        watcher = mock.Mock()
        watcher.name = threads.Thread.call_args.kwargs.get("name")
        self.live.append(watcher)
        self.assertEqual(list(self.settle()), [350, 200])
        slow = mock.Mock()
        slow.name = "loading"
        self.live.append(slow)
        draw = self.settle()
        self.assertEqual(next(draw), 350)
        for _ in range(42):       # still busy after eight seconds
            self.assertEqual(next(draw), 200)
        self.live.remove(slow)
        self.assertEqual(list(draw), [200])
        self.live.remove(watcher)
        self.live.append(slow)   # same number of threads, different work
        with self.assertRaises(RuntimeError):
            list(self.settle(limit=400))


class TestAppStarts(unittest.TestCase):
    def test_every_place_of_the_app_opens_without_an_error(self):
        why = missing()
        if why and os.environ.get("KIWI_APP_TEST") == "must":
            self.fail("the app cannot be started here: %s" % why)
        if why:
            self.skipTest(why)
        env = dict(os.environ, KIWI_BROADWAY="17")      # a display of its own: a preview may be open on :7
        env.pop("KIWI_PREVIEW_MANY", None)
        for _again in range(6):
            r = subprocess.run([os.path.join(ROOT, "tests", "drills", "app-preview.sh"),
                                os.path.join(ROOT, "tests", "drills", "app-walk.py")],
                               capture_output=True, text=True, timeout=660, env=env)
            # GTK's display daemon for the walk (gtk4-broadwayd) crashed once in five runs on 1 Dec
            # 2026, the app with it ("Unable to read from broadway server"): that is not the app's
            # error, so the walk is tried again, six times at most (it crashes in its decode_nodes, in about one run in three
            # since the pages grew: a headless Wayland compositor instead of Broadway would end that)
            if r.returncode == 0 or "app-walk:" in r.stdout or "broadway server" not in r.stdout + r.stderr:
                break
        said = r.stdout[-8000:] + "\n" + r.stderr[-2000:]
        self.assertEqual(r.returncode, 0, said)
        self.assertIn("nothing broke", r.stdout, said)
        # a text GTK could not read as markup ("<hostname>" in a module's description): shown, but
        # with a warning per row; 119 of them went unseen until the output was counted
        marked = [line for line in (r.stdout + r.stderr).splitlines() if "Failed to set text" in line]
        self.assertEqual(marked, [], "\n".join(marked[:5]))


    def test_a_network_nobody_has_installed_yet(self):
        """The same walk through a network as the first run leaves it (`init --answers`, this
        checkout's kiwi-server for every command, no network at all): Getting started on Home, a
        machine that is not set up on every page. The made-up network has no such machine.
        Skipped where bwrap cannot make a network namespace (a container that is not privileged);
        CI's job is privileged for it, and KIWI_APP_TEST=must makes the skip a failure there."""
        why = missing()
        if why:
            if os.environ.get("KIWI_APP_TEST") == "must":
                self.fail("the app cannot be started here: %s" % why)
            self.skipTest(why)
        if subprocess.run(["bwrap", "--dev-bind", "/", "/", "--unshare-net", "--", "true"], capture_output=True).returncode != 0 \
                if shutil.which("bwrap") else True:
            if os.environ.get("KIWI_APP_TEST") == "must":
                self.fail("bwrap cannot make a network namespace here (is the container privileged, is bubblewrap installed?)")
            self.skipTest("bwrap cannot make a network namespace here")
        env = dict(os.environ, KIWI_BROADWAY=os.environ.get("KIWI_BROADWAY", "17"), KIWI_PREVIEW="fresh")
        for _again in range(6):
            r = subprocess.run([os.path.join(ROOT, "tests", "drills", "app-preview.sh"),
                                os.path.join(ROOT, "tests", "drills", "app-walk.py")],
                               capture_output=True, text=True, timeout=900, env=env)
            if r.returncode == 0 or "app-walk:" in r.stdout or "broadway server" not in r.stdout + r.stderr:
                break
        said = r.stdout[-8000:] + "\n" + r.stderr[-2000:]
        self.assertEqual(r.returncode, 0, said)
        self.assertIn("nothing broke", r.stdout, said)


if __name__ == "__main__":
    unittest.main()
