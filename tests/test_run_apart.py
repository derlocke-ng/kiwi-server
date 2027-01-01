"""A long script as a unit of its own on the machine (remote.run_apart, backlog 69): it goes on when the connection it was
asked over goes away, and is followed again from where its output stopped."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import remote  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

# the machine: ssh runs its last argument here. The Nth connection that follows is cut after $NET/cut seconds
SSH = r'''#!/bin/bash
cmd=${@: -1}; echo "${@: -2:1}" >> "$NET/asked"
case "$cmd" in
    *kiwi-unit-end*)
        [ -e "$NET/cut" ] || exec bash -c "$cmd"
        s=$(cat "$NET/cut"); rm -f "$NET/cut"; timeout "$s" bash -c "$cmd"; exit 255 ;;
    *) [ ! -e "$NET/refuse" ] && exec bash -c "$cmd"; echo "Connection refused" >&2; exit 255 ;;
esac
'''
SUDO = '#!/bin/bash\nexec "$@"\n'
# What systemd does with a unit's command before anything runs: $$ is a $, and ${NAME} is filled in from the unit's environment,
# with nothing where there is no such name (measured with systemd 257, 29 December 2026: ${PIPESTATUS[0]} came out empty)
AS_SYSTEMD = r'''python3 -c 'import os, re, sys
for a in sys.argv[1:]:
    sys.stdout.write(re.sub(r"\$(?:(\$)|\{([^}]*)\})", lambda m: m[1] or os.environ.get(m[2], ""), a) + "\0")' '''
# systemd-run: the unit in the background, its pid in a file; systemctl answers from there
SYSTEMD_RUN = r'''#!/bin/bash
mapfile -d "" -t cmd < <(''' + AS_SYSTEMD + r'''"${@: -3}")
[ ! -e "$NET/read-again" ] || cmd=("${@: -3}")
for a in "$@"; do case $a in --unit=*) u=${a#--unit=} ;; esac; done
# (a parent of its own that waits for it, as systemd does: in a container nobody else takes a finished process away, and
# `tail --pid` would go on waiting for it)
# ($NET/late: the unit runs, and its script comes to its first line only after a while)
setsid bash -c 'f=$1; shift; { [ ! -e "$NET/late" ] || command sleep .4; exec "$@"; } & echo $! > "$f.new"; mv "$f.new" "$f"; wait' sh "$NET/$u.pid" "${cmd[@]}" >/dev/null 2>&1 < /dev/null &
for _ in $(seq 100); do [ -s "$NET/$u.pid" ] && exit 0; sleep .02; done
exit 1
'''
SYSTEMCTL = r'''#!/bin/bash
u=${@: -1}; u=${u%.service}; p=$(cat "$NET/$u.pid" 2>/dev/null)
alive() { [ -n "$p" ] && kill -0 "$p" 2>/dev/null; }
case $1 in show) alive && echo "$p" || echo 0 ;; is-active) alive ;; esac
'''


@unittest.skipUnless(shutil.which("bash") and shutil.which("setsid") and shutil.which("timeout"), "bash, setsid and timeout needed")
class TestRunApart(unittest.TestCase):
    def setUp(self):
        self.net = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.net, True)
        bin_ = os.path.join(self.net, "bin")
        os.makedirs(bin_)
        for name, text in (("ssh", SSH), ("sudo", SUDO), ("systemd-run", SYSTEMD_RUN), ("systemctl", SYSTEMCTL)):
            with open(os.path.join(bin_, name), "w") as fh:
                fh.write(text)
            os.chmod(os.path.join(bin_, name), 0o755)
        for p in (mock.patch.dict(os.environ, {"PATH": bin_ + ":" + os.environ["PATH"], "NET": self.net, "KIWI_SSH_REUSE": "0"}),
                  mock.patch.object(remote, "UNITS", os.path.join(self.net, "units"))):
            p.start()
            self.addCleanup(p.stop)

    def put(self, name, text=""):
        with open(os.path.join(self.net, name), "w") as fh:
            fh.write(text)

    def go(self, script, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            got = remote.run_apart("core@m", script, pause=0.05, **kw)
        return got, out.getvalue().split("\n")[:-1]

    def test_its_lines_and_its_exit(self):
        self.assertEqual(self.go("echo one; echo; echo two >&2; exit 3"), ((3, "core@m"), ["one", "", "two"]))
        self.assertEqual(self.go("printf 'no newline'", prefix="m"), ((0, "core@m"), ["m | no newline"]))

    def test_self_updates_follow_only_their_own_answer(self):
        answers = []
        for result, rc in (("network", 75), ("new", 0)):
            got, lines = self.go("echo here; echo images: photo=%s; exit %d" % (result, rc), unit="kiwi-self-apply", images=answers)
            self.assertEqual((got, lines), ((rc, "core@m"), ["here"]))
        self.assertEqual(answers, ["images: photo=network", "images: photo=new"])

    def test_a_script_comes_to_the_machine_as_it_is_written(self):
        """systemd reads the command too: nothing in a script is for it."""
        for unit in (None, "kiwi-self-apply"):
            got, lines = self.go('x=one; (exit 9) | cat; echo "a${x}b $x ${x:-none} ${PIPESTATUS[0]} $$" | sed "s/ [0-9]*$/ pid/"; exit 7', unit=unit)
            self.assertEqual((got, lines), ((7, "core@m"), ["aoneb one one 9 pid"]))

    def test_systemd_reads_its_units_again_before_it_starts(self):
        """A daemon-reload in that moment: the unit ran with its command as it was handed over, nothing in it filled in (the lab, 1 Jan 2027)."""
        self.put("read-again")
        for unit in (None, "kiwi-self-apply"):
            got, lines = self.go('x=$(echo one; exit 9); echo "$? ${x}b 50% ${PIPESTATUS[0]}"; exit 7', unit=unit)
            self.assertEqual((got, lines), ((7, "core@m"), ["9 oneb 50% 9"]))

    def test_a_unit_whose_script_does_not_unpack_fails(self):
        """Nothing of it runs, and it is no apply that went well."""
        script = "echo ran\ncat <<'EOF'\n$HOME 100%\nEOF\nexit 7"
        whole = remote.unit_text(script)
        p = subprocess.run(["bash", "-c", whole], capture_output=True, text=True)
        self.assertEqual((p.returncode, p.stdout), (7, "ran\n$HOME 100%\n"))
        self.assertFalse(set("$%") & set(whole))
        with tempfile.TemporaryDirectory() as d:
            for tool in ("base64", "gzip"):
                with open(os.path.join(d, tool), "w") as f:
                    f.write("#!/bin/sh\nexit 1\n")
                os.chmod(f.name, 0o755)
                p = subprocess.run(["bash", "-c", whole], capture_output=True, text=True, env=dict(os.environ, PATH=d + ":" + os.environ["PATH"]))
                self.assertEqual((p.returncode, p.stdout), (1, ""), tool)
                os.remove(f.name)
            with open(os.path.join(d, "gzip"), "w") as f:       # the first half of it, and a failure
                f.write("#!/bin/sh\necho '{ echo ran'\nexit 1\n")
            os.chmod(f.name, 0o755)
            p = subprocess.run(["bash", "-c", whole], capture_output=True, text=True, env=dict(os.environ, PATH=d + ":" + os.environ["PATH"]))
            self.assertEqual(p.stdout, "")
            self.assertNotEqual(p.returncode, 0)
        with self.assertRaisesRegex(KiwiError, "too long for one command"):
            remote.unit_text("# " + os.urandom(150000).hex())

    def test_an_end_without_a_status_is_said(self):
        """Never a crash of the whole update for a machine that is through (damson, 29 December 2026)."""
        with mock.patch.object(remote, "FOLLOW_UNIT", "echo here; printf '\\n%(end)s \\n' # %(dir)s %(id)s %(line)d"), self.assertRaises(KiwiError) as e:
            self.go("true")
        self.assertIn("did not say how it ended", str(e.exception))

    def test_image_answers_are_read_without_losing_the_log(self):
        from kiwiserver import jobsummary
        answers = []
        (rc, _), lines = self.go("echo warning: hello; echo 'images: a=new b=network c=fetched-rate-limit d=no-space e=held f=here g=current h=back i=backup j=unavailable k=failed'; exit 75", images=answers)
        self.assertEqual((rc, lines), (75, ["warning: hello"]))
        waits = jobsummary.image_waits(answers[-1])
        self.assertEqual([x.split()[0] for x in waits], list("bcdehijk"))
        for line, word in zip(waits, ("reach", "download", "space", "failed before", "went back", "backup", "available", "fetch")):
            self.assertIn(word, line)
            self.assertLessEqual(len(line), 140)
        self.assertIn("not in use", waits[1])
        self.assertNotIn("rate-limit", str(waits))

    def test_the_connection_goes_and_it_goes_on(self):
        """Every line once, in order, and the target that answers now comes back."""
        self.put("cut", "0.6")
        script = "for i in 1 2 3 4 5 6; do echo line $i; sleep .25; done; touch %s/through; exit 76" % self.net
        (rc, tgt), lines = self.go(script, again=lambda: "core@elsewhere")
        self.assertEqual((rc, tgt), (76, "core@elsewhere"))
        self.assertTrue(os.path.exists(os.path.join(self.net, "through")))
        said = [x for x in lines if x.startswith("line")]
        self.assertEqual(said, ["line %d" % i for i in range(1, 7)])
        self.assertEqual(len([x for x in lines if "the connection went away" in x]), 1)

    def test_a_machine_that_restarted_meanwhile(self):
        self.put("cut", "0.4")

        def gone():
            shutil.rmtree(os.path.join(self.net, "units"), True)
            for f in os.listdir(self.net):
                if f.endswith(".pid"):
                    os.unlink(os.path.join(self.net, f))
        with self.assertRaises(KiwiError) as e:
            self.go("echo a; sleep 3", again=gone)
        self.assertIn("restarted before it was through", str(e.exception))

    def test_a_unit_slower_than_its_follower(self):
        """crumble-b, 16 December 2026: the follower looked 25 ms after the start, found no log, waited ten seconds and said
        "restarted" of an apply that ran on and went well. (Its short waits are a hundredth here, so ten seconds are half a one.)"""
        self.put("late")
        path = os.path.join(self.net, "bin", "sleep")
        with open(path, "w") as fh:
            fh.write('#!/bin/bash\ncase $1 in .1|.2) exec %s .01 ;; esac\nexec %s "$@"\n' % ((shutil.which("sleep"),) * 2))
        os.chmod(path, 0o755)
        self.assertEqual(self.go("echo one; sleep 1.5; echo two; exit 4"), ((4, "core@m"), ["one", "two"]))

    def test_one_that_stays_away(self):
        self.put("cut", "0.2")
        t = iter(range(0, 100000, 600))
        with mock.patch.object(remote, "FOLLOW_UNIT", "exit 255 # %(dir)s %(id)s %(end)s %(line)d kiwi-unit-end"), self.assertRaises(KiwiError) as e:
            self.go("sleep 1", clock=lambda: next(t))
        self.assertIn("has not answered for 15 minutes; what it does goes on there", str(e.exception))

    def test_it_cannot_be_started(self):
        self.put("refuse")
        with self.assertRaises(KiwiError):
            self.go("echo never")


if __name__ == "__main__":
    unittest.main()
