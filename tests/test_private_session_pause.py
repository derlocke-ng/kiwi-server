import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "tools/private-session.sh"

# Wait for the test to inspect the child before letting the session finish.
WRAPPED_COMMAND = r"""
import os
from pathlib import Path
import signal
import subprocess
import sys

pidfile = Path(os.environ["XDG_RUNTIME_DIR"]) / "libpod/tmp/pause.pid"
pidfile.parent.mkdir(parents=True)
if sys.argv[4] == "ignore":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
pause = subprocess.Popen([sys.argv[1], "60"], env={}, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
pidfile.write_text(str(pause.pid) + sys.argv[2])
print(pause.pid, flush=True)
sys.stdin.read()
sys.exit(int(sys.argv[3]))
"""


class PrivateSessionPauseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not Path("/proc/self/comm").exists():
            raise unittest.SkipTest("private-session.sh needs Linux /proc")
        for tool in ("dbus-run-session", "dbus-daemon", "readlink", "sleep"):
            if not shutil.which(tool):
                raise unittest.SkipTest(f"private-session.sh needs {tool} on PATH")
        runtime = Path("/run/user") / str(os.getuid())
        if runtime.is_dir() and not os.access(runtime, os.W_OK):
            raise unittest.SkipTest(f"private-session.sh cannot create a session in {runtime}")
        try:
            os.close(os.pidfd_open(os.getpid()))
        except (AttributeError, OSError) as exc:
            raise unittest.SkipTest(f"tracking the stand-in requires Linux pidfds: {exc}")

    def check_pause(self, name="catatonit", suffix="", status=0, send_signal=None,
                    should_exit=True, exe_name=None, ignore_term=False):
        with tempfile.TemporaryDirectory() as tmp:
            command = Path(tmp) / name
            if exe_name:
                # the program's own name counts here: a copy of sleep under that name, reached by a
                # link (Linux sets comm to the link's name, while exe points to its target)
                target = shutil.copy(shutil.which("sleep"), Path(tmp) / exe_name)
                if not os.access(target, os.X_OK):
                    self.skipTest("the temporary directory does not allow executables")
                command.symlink_to(target)
                if subprocess.run([command, "0"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL).returncode:
                    self.skipTest("sleep is one program for many names here: it does not run under another name")
            else:
                # a script: its file name is the process's comm on every system. (A link to sleep is
                # not: where sleep is one program for many names, as on Ubuntu 26.04, it ends at
                # once under a name it does not know, and a test of what survives proves nothing.)
                command.write_text(f"#!{sys.executable}\nimport sys, time\ntime.sleep(float(sys.argv[1]))\n")
                command.chmod(0o755)
            args = [SCRIPT, sys.executable, "-c", WRAPPED_COMMAND, command, suffix,
                    str(status), "ignore" if ignore_term else "default"]
            # (a shell cannot trap a signal that was ignored when it started: a test run from a
            # background job would inherit an ignored SIGINT and prove nothing about the trap)
            with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL)) as session:
                line = session.stdout.readline()
                self.assertTrue(line, "private session failed to start the stand-in")
                pid = int(line)
                # Track this child even if it becomes a zombie or its PID is reused.
                fd = os.pidfd_open(pid)
                exited = select.poll()
                exited.register(fd, select.POLLIN)
                try:
                    self.assertEqual(Path(f"/proc/{pid}/comm").read_text(), name + "\n")
                    self.assertEqual(Path(f"/proc/{pid}/environ").read_bytes(), b"")
                    self.assertFalse(exited.poll(200), "the stand-in ended by itself")
                    if send_signal:
                        session.send_signal(send_signal)
                    session.communicate(timeout=30)
                    self.assertEqual(session.returncode, 130 if send_signal else status)
                    self.assertEqual(bool(exited.poll(2000 if should_exit else 0)),
                                     should_exit, f"pause PID {pid}")
                finally:
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.close(fd)

    def test_pause_ends_on_exit(self):
        self.check_pause()

    def test_pause_ends_on_failure(self):
        self.check_pause(name="podman", suffix="\n", status=7)

    def test_pause_ends_on_signal(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=sig):
                self.check_pause(send_signal=sig)

    def test_exe_match_ignoring_term(self):
        self.check_pause(name="sleeper", exe_name="catatonit", ignore_term=True)

    def test_unrelated_process_survives(self):
        self.check_pause(name="catatonit-other", should_exit=False)

    def test_malformed_pid_survives(self):
        self.check_pause(suffix="\nx", should_exit=False)


if __name__ == "__main__":
    unittest.main()
