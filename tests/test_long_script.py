"""A script for a machine is one argument, and Linux takes 128 KiB for one: a longer one goes packed (backlog 609's lab, 30 Dec 2026)."""
import base64
import gzip
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import test_run_apart  # noqa: E402
from kiwiserver import clientagent, facts, machineagent, remote  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KERNEL = 128 * 1024         # (MAX_ARG_STRLEN: one argument, its last zero byte included)
LONG = "kiwi's %d \"$HOME\" `x` \\ $(y) \u00fc\n" * 9000
SHELLS = [s for s in ("dash", "bash") if shutil.which(s)]


def here(argv, input=None, shell="sh", **_kw):
    """What ssh does there, without sudo: a shell takes the last word, and starts the one that runs the script."""
    assert argv[-1].startswith("sudo sh -c ")
    return subprocess.run([shell, "-c", shell + argv[-1][len("sudo sh"):]], input=input, capture_output=True)


class TestLongScript(unittest.TestCase):
    def test_the_limit_is_real_here(self):
        with self.assertRaises(OSError):
            subprocess.run(["sh", "-c", "# " + "x" * KERNEL])

    def test_it_runs_with_its_input_in_either_shell(self):
        self.assertGreater(len(LONG), KERNEL)
        script = "set -eu\nkey=$(cat)\ncat <<'KIWI_EOF'\n" + LONG + "KIWI_EOF\nprintf 'key %s of %s' \"$key\" \"$0\"\n"
        for shell in SHELLS:
            out = remote.run("core@quince", script, b"the key", runner=lambda argv, shell=shell, **kw: here(argv, shell=shell, **kw))
            self.assertEqual(out.decode(), LONG + "key the key of " + shell)

    def test_its_end_and_its_errors_are_its_own(self):
        long = ": '" + "a line\n" * 20000 + "'\n"
        for shell in SHELLS:
            def end(script, shell=shell):
                r = here([remote.as_root(long + script)], shell=shell)
                return r.returncode, r.stdout, r.stderr
            self.assertEqual(end("echo out; exit 0; echo never"), (0, b"out\n", b""))
            self.assertEqual(end("echo no >&2; exit 75"), (75, b"", b"no\n"))
            self.assertEqual(end("set -e; false; echo never")[:2], (1, b""))
            self.assertEqual(end("trap 'echo bye' EXIT; (exit 3)"), (3, b"bye\n", b""))

    def test_it_runs_byte_for_byte(self):
        """$(…) takes the newlines at the end away: a backslash before two of them then stood before nothing, and was printed."""
        fill = "# " + "x" * 101000 + "\n"
        for script in ("printf '%s\\n' ok\\\n\n", "echo ok", "echo ok\n\n\n", "\n\necho ok.", "cat <<'E'\nok\n\nE\n", "# ok"):
            for shell in SHELLS:
                with self.subTest(script=script, shell=shell):
                    want, got = (subprocess.run([shell, "-c", x], capture_output=True) for x in (script, remote.packed(fill + script)))
                    self.assertEqual((got.stdout, got.returncode), (want.stdout, want.returncode))
        for shell in SHELLS:
            got = subprocess.run([shell, "-c", remote.packed("env; set | grep '^kiwi_script='; echo $LINENO")], capture_output=True, text=True,
                                 env=dict(os.environ, kiwi_script="from outside")).stdout
            self.assertNotIn("kiwi_script", got)            # (what it starts does not get the whole text in its environment)
        with self.assertRaisesRegex(KiwiError, "NUL"):
            remote.as_root(fill + "echo a\0b")

    def test_one_that_does_not_arrive_whole_runs_not_at_all(self):
        good = remote.packed("echo ran\n" + "# x\n" * 9000)
        text = re.search(r"%s (\S+) \|", good).group(1)
        half = base64.b64encode(base64.b64decode(text)[:-20]).decode()
        for bad in (half, text[: len(text) // 2 // 4 * 4], base64.b64encode(gzip.compress(b"")).decode(), "''"):
            for shell in SHELLS:
                r = subprocess.run([shell, "-c", good.replace(text, bad)], capture_output=True)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stdout, b"")
                self.assertIn(b"did not arrive whole", r.stderr)

    def test_a_short_one_goes_as_it_is_and_quotes_count(self):
        self.assertEqual(remote.as_root("echo \"it's\""), "sudo sh -c " + shlex.quote("echo \"it's\""))
        self.assertIn("base64 -d", remote.as_root("#" + "'" * 30000))       # (30 KB of quotes are 150 KB there)
        self.assertNotIn("base64 -d", remote.as_root("#" + "x" * 60000))

    def test_what_no_packing_helps_is_said(self):
        with self.assertRaises(KiwiError) as e:
            remote.as_root("# " + os.urandom(200000).hex())
        self.assertIn("too long for one command", str(e.exception))

    def test_every_way_to_a_machine(self):
        """run_into, run_stream and Pieces start ssh themselves: each with an argument the kernel takes."""
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("ssh", '#!/bin/bash\nexec bash -c "${@: -1}"\n'), ("sudo", '#!/bin/bash\nexec "$@"\n')):
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
                os.chmod(os.path.join(d, name), 0o755)
            script = "cat <<'KIWI_EOF'\n" + LONG + "KIWI_EOF\n"
            with mock.patch.dict(os.environ, {"PATH": d + ":" + os.environ["PATH"], "KIWI_SSH_REUSE": "0"}), \
                    mock.patch.object(remote, "_strict", lambda opts: opts):
                out = io.BytesIO()
                remote.run_into("core@quince", script, out)
                self.assertEqual(out.getvalue().decode(), LONG)
                with remote.Pieces("core@quince", script + "cat\n", b"its input") as got:
                    self.assertEqual(b"".join(got).decode(), LONG + "its input")
                self.assertEqual(remote.run_stream("core@quince", ": '" + LONG.replace("'", "") + "'\nexit 7\n"), 7)

    def test_the_machine_agent_has_room_to_grow(self):
        """With a CA certificate of 4096 bits and one more while it is rotated, long names, two masters: packed below half of what
        goes in one argument. The day this fails, its files go to the machine another way (remote.put)."""
        ca = "-----BEGIN CERTIFICATE-----\n" + "\n".join(base64.b64encode(os.urandom(1500)).decode()[i:i + 64] for i in range(0, 2000, 64)) \
            + "\n-----END CERTIFICATE-----\n"
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "secrets", "ca"))
            with open(os.path.join(d, "secrets", "ca", "kiwiCA.pem"), "w") as f:
                f.write(ca * 2)
            fleet = types.SimpleNamespace(resolve_path=lambda p: os.path.join(d, p))
            host = types.SimpleNamespace(name="q" * 63, admin={"user": "a" * 32})
            with mock.patch.object(machineagent, "url", lambda *_a: "https://control.%s.example" % ("n" * 60)), \
                    mock.patch.object(clientagent, "salt", lambda _f: "s" * 16), \
                    mock.patch.object(machineagent, "addresses", lambda *_a: ["203.0.113.%d" % i for i in range(1, 7)]):
                script = machineagent.install_text(fleet, host, None)
        self.assertIn(facts.SCRIPT, script)
        said = remote.as_root(script)
        self.assertLess(len(said.encode()), remote.MOST_ARGUMENT * 0.8)
        self.assertLess(remote.MOST_ARGUMENT, KERNEL)


class TestLongUnit(test_run_apart.TestRunApart):
    """A script as a unit of its own: it is an argument of systemd-run and of the unit's bash too."""

    def test_a_long_one(self):
        script = "cat > /dev/null; cat <<'KIWI_EOF' | tail -n 1\n" + LONG + "KIWI_EOF\nn=(4 5); echo \"${n[1]} $$\" | wc -w; exit ${n[0]}\n"
        for unit in (None, "kiwi-self-apply"):
            (rc, _tgt), said = self.go(script, unit=unit)
            self.assertEqual((rc, said), (4, [LONG.splitlines()[-1], "2"]))


# (that class's own tests run in its own file)
for _name in [n for n in dir(test_run_apart.TestRunApart) if n.startswith("test_")]:
    setattr(TestLongUnit, _name, None)


if __name__ == "__main__":
    unittest.main()
