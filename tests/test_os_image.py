"""The OS image of a master in RAM: how old it is, and that a newer one is out (osimage.py, backlog 332)."""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from kiwiserver import facts, osimage

DAY = 86400
NOW = 1798012800        # 23 Dec 2026, 08:00 UTC
BASE = "now=%d\nos=Fedora CoreOS\napplied=2026-12-01T00:00:00Z\nuptime=99999\nclock=yes\nluks=ram\n---stack---\n" % NOW
OLD, NEW, NEXT = "45.20261118.3.0", "45.20261201.3.0", "45.20261215.3.0"


def said(**lines):
    text = "".join("%s=%s\n" % x for x in lines.items())
    return facts.parse(BASE.replace("---stack---", text + "---stack---"), local_now=NOW)


class TestWhatTheMachineSays(unittest.TestCase):
    def test_the_image_and_its_age(self):
        f = said(image=OLD)
        self.assertEqual(f["image"], {"version": OLD, "days": 35, "newer": "", "waits": 0})
        state, problems, notes = facts.assess(f)
        self.assertEqual((state, problems), ("ok", []))
        self.assertIn({"title": "OS image", "line": "45.20261118.3.0, 35 days old", "info": ""}, facts.details(notes))
        self.assertFalse([n for n in notes if "out" in n])
        self.assertEqual(facts.update_waits(f), 0)

    def test_an_installed_machine_has_no_such_line(self):
        self.assertNotIn("image", said())
        for odd in ("", "stable", "45.20261340.3.0", "$(reboot)", "45.20261118.3.0; x"):       # (a machine's word is no fact)
            self.assertNotIn("image", said(image=odd), odd)

    def test_a_newer_one_is_a_note_first_and_a_warning_after_two_weeks(self):
        f = said(image=OLD, image_newer=NEW, image_waits=3 * DAY)
        state, problems, notes = facts.assess(f)
        self.assertEqual((state, problems), ("ok", []))
        self.assertIn({"title": "Update pending", "line": "45.20261201.3.0 is out", "info": ""}, facts.details(notes))
        f = said(image=OLD, image_newer=NEW, image_waits=16 * DAY)
        state, problems, _notes = facts.assess(f)
        self.assertEqual((state, [(p["key"], p["level"], p["title"], p["line"]) for p in problems]),
                         ("warn", [("image-waits", "warn", "Update overdue", "An update has waited 16 days")]))
        self.assertIn("its OS image is 35 days old, 45.20261201.3.0 is out", problems[0]["text"])
        self.assertTrue(problems[0]["hint"])
        self.assertEqual(facts.update_waits(f), 16 * DAY)
        self.assertEqual(facts.assess(f, quiet=["image-waits"])[1], [])         # (Mute, as "Reboot overdue" has it)

    def test_what_is_no_release_is_not_taken_for_one(self):
        f = said(image=OLD, image_newer="<b>99</b>", image_waits=99 * DAY)
        self.assertEqual((f["image"]["newer"], f["image"]["waits"]), ("", 0))
        self.assertEqual(facts.assess(f)[1], [])

    def test_an_update_that_waits_for_a_reboot_counts_the_same(self):
        self.assertEqual(facts.update_waits(said(reboot="yes", reboot_age=20 * DAY)), 20 * DAY)
        self.assertEqual(facts.update_waits({}), 0)


@unittest.skipUnless(all(shutil.which(t) for t in ("bash", "sort", "grep", "find")), "needs a shell and its tools")
class TestTheLook(unittest.TestCase):
    """The probe and its look, run here: the folders and commands of a live system stand in a folder of the test."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        os.makedirs(self.tmp + "/run")
        os.makedirs(self.tmp + "/etc")
        self.fake("systemd-run", 'while [ $# -gt 0 ] && [ "$1" != /bin/sh ]; do shift; done\nshift\nexec sh "$@"')
        self.fake("curl", 'for u; do :; done\necho "$u" >> %s/asked\ncat %s/stream.json' % (self.tmp, self.tmp))
        self.runs(OLD)
        self.live()

    def fake(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n%s\n" % body)
        os.chmod(path, 0o755)

    def runs(self, version):
        with open(self.tmp + "/etc/os-release", "w") as fh:
            fh.write('NAME="Fedora Linux"\nPRETTY_NAME="Fedora CoreOS %s"\nOSTREE_VERSION=\'%s\'\n' % (version, version))

    def live(self, on=True):
        path = self.tmp + "/run/ostree-live"
        if on:
            open(path, "w").close()
        elif os.path.exists(path):
            os.remove(path)

    def stream(self, release, at):
        """Fedora's stream file, as much of it as counts, written with line breaks as Fedora does."""
        modified = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))
        with open(self.tmp + "/stream.json", "w") as fh:
            json.dump({"stream": "stable", "metadata": {"last-modified": modified, "generator": "x"}, "architectures": {
                a: {"artifacts": {p: {"release": release, "formats": {}} for p in ("aws", "metal")},
                    "images": {"aws": {"regions": {"eu": {"release": release, "image": "ami-1"}}}}}
                for a in ("aarch64", "x86_64")}}, fh, indent=2)

    def probe(self):
        script = osimage.PROBE.replace("/run/", self.tmp + "/run/").replace("/etc/os-release", self.tmp + "/etc/os-release")
        out = subprocess.run(["bash", "-c", "kv() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n" + script], capture_output=True, text=True,
                             env={"PATH": self.bin + ":" + os.environ["PATH"], "HOME": self.tmp})
        self.assertEqual(out.stderr, "")
        return dict(line.split("=", 1) for line in out.stdout.splitlines())

    def asked(self):
        try:
            with open(self.tmp + "/asked") as fh:
                return fh.read().split()
        except OSError:
            return []

    def again(self):
        """A day later: the look is due."""
        os.utime(self.tmp + osimage.ASKED, (1, 1))

    def test_an_installed_system_says_nothing_and_asks_nobody(self):
        self.live(False)
        self.stream(NEW, time.time())
        self.assertEqual((self.probe(), self.asked()), ({}, []))

    def test_a_newer_release_is_said_since_it_came_out(self):
        self.stream(NEW, time.time() - 5 * DAY)
        got = self.probe()
        self.assertEqual((got["image"], got["image_newer"]), (OLD, NEW))
        self.assertAlmostEqual(int(got["image_waits"]), 5 * DAY, delta=60)
        self.assertEqual(self.asked(), ["https://builds.coreos.fedoraproject.org/streams/stable.json"])
        self.probe()
        self.assertEqual(len(self.asked()), 1)          # (once a day)

    def test_the_next_release_does_not_make_the_wait_young_again(self):
        self.stream(NEW, time.time() - 13 * DAY)
        self.probe()
        self.stream(NEXT, time.time())
        self.again()
        got = self.probe()
        self.assertEqual(got["image_newer"], NEXT)
        self.assertAlmostEqual(int(got["image_waits"]), 13 * DAY, delta=60)

    def test_the_newest_image_has_none_to_wait_for(self):
        for newest in (OLD, "45.20261103.3.0", "9.20261118.3.0"):     # (the same, one before it: a stream taken back)
            self.stream(newest, time.time())
            if self.asked():
                self.again()
            self.assertEqual(self.probe(), {"image": OLD}, newest)

    def test_the_stream_is_the_running_release_s(self):
        for version, name in (("45.20261118.2.0", "testing"), ("45.20261118.1.0", "next")):
            self.runs(version)
            self.stream("45.20261201.%s.0" % version.split(".")[2], time.time())
            if self.asked():
                self.again()
            self.probe()
            self.assertTrue(self.asked()[-1].endswith("/%s.json" % name))

    def test_no_answer_keeps_the_last_one_and_is_asked_again_in_an_hour(self):
        self.stream(NEW, time.time() - 5 * DAY)
        self.probe()
        self.fake("curl", "exit 22")
        self.again()
        self.assertEqual(self.probe()["image_newer"], NEW)
        self.assertAlmostEqual(time.time() - os.path.getmtime(self.tmp + osimage.ASKED), (osimage.DAILY - 60) * 60, delta=120)

    def test_an_answer_that_is_no_stream_file_changes_nothing(self):
        with open(self.tmp + "/stream.json", "w") as fh:
            fh.write('<html>"release": "$(touch %s/pwned)"</html>' % self.tmp)
        self.assertEqual(self.probe(), {"image": OLD})
        self.assertFalse(os.path.exists(self.tmp + "/pwned"))

    def test_the_status_probe_carries_it(self):
        self.assertIn(osimage.PROBE, facts.PROBE)


if __name__ == "__main__":
    unittest.main()
