"""Use for data… on each surface (docs/design/disks.md): the command, the control node's API, its page and the row of
a machine's Overview. On every one of them a disk with data is erased only with its name typed, the disk is named by
the name of it that stays, and what is on it is said. The logic itself: tests/test_datadisk.py."""
import json
import os
import re
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_kiwiserver  # noqa: E402     (its classes by this name: one imported here would run here too)
from test_kiwiserver import ROOT, _have_web, have  # noqa: E402
import test_api_node_writes  # noqa: E402
from test_datadisk import BYID_LINKS, DRIVES, LSBLK, SIGNS, SSD  # noqa: E402
from kiwiserver import cli, config, datadisk, facts, form, remote, ui, unlock, util  # noqa: E402

WD = "ata-WDC_WD20EFAX-68B2RN1_WD-WX12D80"
ARCHIVE = "ata-ST4000VN008-2DR166_ZDH1ABCD"
# what the machine answers `disks`: its filesystems, the mark, its whole disks as JSON, its by-path names
ANSWER = ('NAME="sdc" SIZE="3.6T" TYPE="disk" FSTYPE="xfs" LABEL="archive" UUID="66666666-ffff" MOUNTPOINT=""\n'
          + cli.DRIVES_MARK + "\n" + json.dumps(LSBLK) + "\nbypath virtio-pci-0000:04:00.0 /dev/vdb\n"
          "bypath virtio-pci-0000:04:00.0-part1 /dev/vdb1\n"
          + "".join("signs %s %s\n" % pair for pair in SIGNS.items())
          + "".join("byid %s %s\n" % pair for pair in BYID_LINKS)).encode()
PLAIN = "this machine's system disk is not"         # (the tests' machines: a plain disk that a person accepted, quiet: [disk-plain])


def canned(mounts=(), change=None, plain=PLAIN):
    """`disks --porcelain` as the control node reads it, for the disks of tests/test_datadisk.py. `change`: {name:
    what is on that disk now}, for a disk that holds something else than a moment ago."""
    drives = [dict(d, **(change or {}).get(d["name"], {})) for d in DRIVES.values()]
    for d in drives:
        can, why = datadisk.ways(d, list(mounts))
        d.update(ways=can, why=why, title=datadisk.title(d), what=datadisk.what_is_on(d), type_name=datadisk.name_of(d),
                 at=datadisk.place(list(mounts)) if can else "", plain=plain, keyed="" if plain else "file",
                 says={w: datadisk.said(d, list(mounts), w, plain=plain) for w in can},
                 lines={w: datadisk.line_of(w, datadisk.place(list(mounts)), plain, "" if plain else "file") for w in can})
    return {"host": "x", "disks": [], "mounts": [list(m) for m in mounts], "drives": drives}


# the disk under the SSD's name holds something else now: one partition with somebody's photos
PHOTOS = {"sdb": {"mark": datadisk.mark_of(["photos-uuid", "pt-2"]), "holds": [
    {"name": "sdb1", "type": "part", "fstype": "ext4", "label": "photos-2019-2026", "size": 10 ** 12, "uuid": "photos-uuid"}]}}
MARK = DRIVES["sdb"]["mark"]


class TestTheCommand(test_kiwiserver.Base):
    run_cli = test_kiwiserver.TestManage.run_cli

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {"role": "bare", "quiet": ["disk-plain"]}}})
        self.erased, self.answer = [], ANSWER

        def run(tgt, script, *a, **kw):         # the machine: its disks, or the one act of erasing one
            if "kiwi-erase" in script:
                self.erased.append(next(ln for ln in script.splitlines() if ln.startswith("dev=")))
                return b"kiwi-erase: done\n"
            return self.answer
        for target, name, fn in ((remote, "run", run), (remote, "reach", lambda h, o=None: "core@x")):
            p = mock.patch.object(target, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def mounts(self):
        return config.Fleet.load(self.f.path).hosts["x"].cfg.get("mounts") or []

    def test_it_lists_the_whole_disks_with_what_can_be_done(self):
        rc, out, err = self.run_cli("disks", self.f.path, "x", "--porcelain")
        self.assertEqual(rc, 0, err)
        got = json.loads(out)
        self.assertEqual(got["drives"], canned()["drives"])                     # as every surface gets them
        by = {d["name"]: d for d in got["drives"]}
        self.assertEqual((by["sda"]["ways"], by["sdb"]["ways"], by["sdc"]["ways"], by["nvme0n1"]["ways"]),
                         (["use"], ["erase"], ["keep", "erase"], []))
        self.assertEqual(by["vdb"]["id"], "/dev/disk/by-path/virtio-pci-0000:04:00.0")
        rc, out, err = self.run_cli("disks", self.f.path, "x")
        self.assertIn("WDC WD20EFAX, 2.0 TB (%s): empty. Use for data: kiwi-server disks" % WD, out)
        self.assertIn("Samsung SSD 870, 1.0 TB, serial number S5Y1NX0R (%s)" % SSD, out)       # model and serial beside it
        self.assertIn("%s --use --erase %s --mark %s" % (SSD, SSD, MARK), out)   # the mark of what this listing showed
        self.assertNotIn("nvme-Samsung", out.split("Use for data", 1)[1])        # the system disk is not offered

    def test_an_empty_disk_becomes_a_data_disk_by_its_stable_name(self):
        rc, out, err = self.run_cli("disks", self.f.path, "x", WD, "--use", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("is empty. It gets a filesystem (xfs)", out)
        self.assertEqual(self.mounts(), [])                                     # a dry run writes nothing
        rc, out, err = self.run_cli("disks", self.f.path, "x", WD, "--use")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mounts(), ["/dev/disk/by-id/%s /mnt/data xfs" % WD])
        rc, out, err = self.run_cli("disk", "use", self.f.path, "x", "/dev/disk/by-id/" + ARCHIVE, "--keep")  # its new name
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.mounts()[1], "UUID=66666666-ffff /mnt/data2")     # the second one: /mnt/data2
        for name in ("sda", "/dev/sda"):                                        # never by the name that changes
            rc, out, err = self.run_cli("disks", self.f.path, "x", name, "--use")
            self.assertEqual(rc, 1)
            self.assertIn("name the disk by the name of it that stays: " + WD, err)
        rc, out, err = self.run_cli("disks", self.f.path, "x", "ata-Nope", "--use")
        self.assertIn("reported no disk ata-Nope", err)
        self.assertEqual((len(self.mounts()), self.erased), (2, []))

    def test_it_says_encrypted_only_where_the_key_can_lie(self):
        """This machine's system disk is not encrypted: a new data disk is not either, and it is said before anything
        is written; with an encrypted system disk it is encrypted (the review of #1003, 6 and 8)."""
        rc, out, err = self.run_cli("disks", self.f.path, "x", WD, "--use", "--dry-run")
        self.assertIn("Not encrypted: this machine's system disk is not.", out)
        self.assertNotIn("encrypted (LUKS", out)
        with mock.patch.object(unlock, "plain_system", lambda host: False):
            rc, out, err = self.run_cli("disks", self.f.path, "x", WD, "--use", "--dry-run")
        self.assertIn("It is encrypted (LUKS: its key on the encrypted system disk)", out)
        self.assertNotIn("Not encrypted", out)

    def test_no_key_reaches_a_machine_whose_system_disk_is_not_encrypted(self):
        """The role script of such a machine names no key of a data disk and no way to keep one; with an encrypted
        system disk the script says how the key is kept, and still holds no key (the review of #1003, 8: no secret at
        rest in the clear; the key comes over SSH before the role, or with the machine's pieces)."""
        self.assertEqual(self.run_cli("disks", self.f.path, "x", WD, "--use")[0], 0)
        host = config.Fleet.load(self.f.path).hosts["x"]
        script = self.render(config.Fleet.load(self.f.path), "x")
        key = host.secrets.derive_secret(host.hostname, "disk", "/mnt/data")
        self.assertIn("/dev/disk/by-id/%s /mnt/data xfs 0 -\nKS_MOUNTS" % WD, script)
        with mock.patch.object(unlock, "plain_system", lambda host: False):
            self.assertEqual(unlock.data_rows(host), [("/mnt/data", "file")])
            with_key = self.render(config.Fleet.load(self.f.path), "x")
        self.assertIn("/dev/disk/by-id/%s /mnt/data xfs 1 file\nKS_MOUNTS" % WD, with_key)
        for text in (script, with_key):
            self.assertNotIn(key, text)
            self.assertNotIn(util.b64(key), text)
        self.assertEqual(unlock.data_rows(host), [])                        # (its system disk is not encrypted: no key anywhere)

    def test_a_disk_with_data_is_erased_only_with_its_name_and_the_mark_shown(self):
        said = '2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB'
        for words in ([], ["--erase"], ["--erase", "yes", "--mark", MARK], ["--erase", "sdb", "--mark", MARK],
                      ["--erase", WD, "--mark", MARK], ["--keep"], ["--yes"], ["--erase", "--yes"], ["--erase", SSD], ["--erase", SSD, "--mark", "0" * 16]):
            with self.subTest(words):
                rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", *words)
                self.assertEqual(rc, 1)
                self.assertEqual((self.mounts(), self.erased), ([], []))
                if words != ["--keep"]:
                    self.assertIn(said, err)                                    # it says what is on it
        rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("is erased now: " + said, out)
        self.assertEqual((self.mounts(), self.erased), ([], []))
        rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase", SSD, "--mark", MARK)
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(self.erased), 1)                                   # the one act, on the machine
        self.assertIn("dev=/dev/disk/by-id/%s; mark=%s" % (SSD, MARK), self.erased[0])
        self.assertEqual(self.mounts(), ["/dev/disk/by-id/%s /mnt/data xfs" % SSD])        # an empty disk's line: no word of it
        self.assertEqual(config.Fleet.load(self.f.path).hosts["x"].validate(self.roles), [])

    def test_what_was_shown_is_what_is_erased(self):
        """`--erase NAME --mark MARK` from an earlier listing, and the disk under that name holds something else by now:
        refused, with what it holds (the review of #1003, 1)."""
        self.answer = ANSWER.replace(b'"uuid": "44444444-dddd"', b'"uuid": "photos-uuid"')
        rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase", SSD, "--mark", MARK)
        self.assertEqual(rc, 1)
        self.assertIn("holds something else now than what was shown", err)
        self.assertEqual((self.mounts(), self.erased), ([], []))

    def test_a_person_at_a_terminal_is_shown_it_and_types_the_name(self):
        tty = mock.MagicMock()
        tty.isatty.return_value = True
        for typed, done in (("sdb", False), (SSD, True)):
            with mock.patch.object(cli.sys, "stdin", tty), mock.patch("builtins.input", lambda prompt: typed):
                rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase")
            self.assertEqual((rc == 0, bool(self.mounts()), len(self.erased)), (done, done, int(done)), err)

    def test_with_the_network_left_out_it_is_asked_about(self):
        from kiwiserver import front
        self.assertTrue(front.reads("disks", ["x"], set()))
        self.assertFalse(front.reads("disks", ["x", SSD], {"use"}))
        self.assertTrue(front.reads("disks", ["x", SSD], {"use", "dry_run"}))


class TestTheOverviewRow(unittest.TestCase):
    def test_use_for_data_on_an_empty_disk_and_one_with_data(self):
        g = ui.disks_group(list(DRIVES.values()), "papaya")
        by = {r["sub"].split(" · ")[0]: r for r in g["rows"]}
        for model in ("WDC WD20EFAX", "Samsung SSD 870", "ST4000VN008"):
            self.assertEqual([(b["label"], b["do"]) for b in by[model]["buttons"]], [("Use for data…", "disks:papaya")])
        self.assertEqual(by["Samsung SSD 980 250GB"]["buttons"], [])            # the system: none
        # a data disk: Disks…, where its mount is changed (514 step 2: the Data disks setting's own button opens the same)
        self.assertEqual([(b["label"], b["do"]) for b in by["Data"]["buttons"]], [("Disks…", "disks:papaya")])
        self.assertNotIn("Stick", by)
        self.assertEqual([r["buttons"] for r in ui.disks_group(list(DRIVES.values()))["rows"]], [[]] * len(g["rows"]))
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        self.assertIn('"disks": lambda: DisksDialog(self, host, None).present(self)', app)     # Kiwi Server's way for it
        self.assertIn('["--erase", entry.get_text().strip(), "--mark", d.get("mark") or ""]', app)    # what was typed, for what it showed
        self.assertIn('said = (d.get("lines") or {}).get(how()) or {}', app)    # the same short line as the page, and its ⓘ
        self.assertIn('.replace("/", "/\\u2060")', app)                       # no line break inside the place


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestTheControlNode(test_api_node_writes.NodeApi):
    def setUp(self):
        # (a save checks the fleet file with `validate`: that one runs for real here too)
        self.enterContext(mock.patch.object(test_api_node_writes, "KIWI", test_api_node_writes.KIWI.replace(
            "(['list'], ", "(['list'], ['validate'], ")))
        super().setUp()
        self.host = next(n for n, h in self.fleet_file()["hosts"].items() if h.get("role") != "master")
        self.now = None                 # what a disk holds by now, when that is something else (canned's change)
        self.enterContext(mock.patch.object(self.c, "disks", lambda name: canned(config.mounts_of({"mounts": self.lines()}), self.now)))

    def lines(self):
        return list((self.fleet_file()["hosts"][self.host] or {}).get("mounts") or [])

    def page(self, path, form=None):
        """(status, text, where it sends on) of a page, logged in; `form`: posted, with the page's own token."""
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        data = None
        if form is not None:
            token = re.search(r'name="csrf" value="([^"]+)"', self.page("/hosts/%s/disks" % self.host)[1]).group(1)
            data = urllib.parse.urlencode(dict(form, csrf=token)).encode()
        req = urllib.request.Request(self.url + path, data=data, headers={"Cookie": self.cookie})
        try:
            with urllib.request.build_opener(Stay).open(req) as r:
                return r.status, r.read().decode(), ""
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode(), urllib.parse.unquote(e.headers.get("location") or "")

    def test_the_api_lists_them_and_uses_an_empty_one(self):
        st, out = self.call("GET", "/api/machines/%s/disks" % self.host)
        self.assertEqual(st, 200, out)
        self.assertEqual({d["name"]: d["ways"] for d in out["drives"]}["sda"], ["use"])
        st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": WD, "how": "use"})
        self.assertEqual((st, out), (200, {"line": "/dev/disk/by-id/%s /mnt/data xfs" % WD}))
        self.assertEqual(self.lines(), ["/dev/disk/by-id/%s /mnt/data xfs" % WD])
        st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": WD, "how": "use"})
        self.assertEqual(st, 400)
        self.assertIn("a data disk already", out["error"])
        self.assertEqual(self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": WD, "how": "use"}, token="")[0], 401)
        self.assertEqual(self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": WD, "erase": True})[0], 400)

    def erases(self):
        return [w for _u, w in self.audit(6) if w.startswith("disk erased for data: ")]

    def test_the_api_erases_only_with_the_name_typed_and_the_mark_shown(self):
        for body in ({"disk": SSD, "how": "use"}, {"disk": SSD, "how": "erase"}, {"disk": SSD, "how": "erase", "name": SSD},
                     {"disk": SSD, "how": "erase", "name": "sdb", "mark": MARK}, {"disk": SSD, "how": "erase", "name": WD, "mark": MARK},
                     {"disk": "sdb", "how": "erase", "name": "sdb", "mark": MARK}, {"disk": SSD, "how": "erase", "name": SSD, "mark": "0" * 16}):
            with self.subTest(body):
                st, out = self.call("POST", "/api/machines/%s/disks" % self.host, body)
                self.assertEqual(st, 400, out)
                self.assertEqual((self.lines(), self.erases()), ([], []))
        st, out = self.call("GET", "/api/machines/%s/disks" % self.host)
        shown = {d["name"]: d for d in out["drives"]}["sdb"]                    # what a person is shown: its mark with it
        self.assertEqual((shown["mark"], shown["type_name"]), (MARK, SSD))
        st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": SSD, "how": "erase", "name": SSD, "mark": shown["mark"]})
        self.assertEqual(st, 200, out)
        self.assertEqual(self.lines(), ["/dev/disk/by-id/%s /mnt/data xfs" % SSD])      # an empty disk's line
        self.assertEqual(len(self.erases()), 1)               # the one act, in the audit log

    def test_what_was_shown_is_what_is_erased(self):
        """The page showed two partitions; by the click the disk under that name holds one with photos. The mark the
        page sends is of what it showed: refused, nothing erased (the review of #1003, 1)."""
        st, text, _to = self.page("/hosts/%s/disks/use?disk=%s" % (self.host, SSD))
        self.assertIn('name="mark" value="%s"' % MARK, text)
        self.assertIn("2 partitions: ext4", text)
        self.now = PHOTOS
        st, text, to = self.page("/hosts/%s/disks/use" % self.host, {"disk": SSD, "how": "erase", "typed": SSD, "mark": MARK})
        self.assertEqual(st, 303)
        text = self.page(to)[1]                                                 # the disk's page again, with why
        self.assertIn("holds something else now than what was shown", text)
        self.assertIn("photos-2019-2026", text)
        st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": SSD, "how": "erase", "name": SSD, "mark": MARK})
        self.assertEqual(st, 400, out)
        self.assertEqual((self.lines(), self.erases()), ([], []))

    def test_a_second_click_while_the_first_one_runs_is_refused(self):
        """From the look at the machine's disks to its new line, one Use for data at a time for a machine: a second
        click would find the same disk free and write a second line for it."""
        import threading
        looking, go = threading.Event(), threading.Event()
        first = {}

        def slow(name):
            looking.set()
            go.wait(20)
            return canned(config.mounts_of({"mounts": self.lines()}))
        with mock.patch.object(self.c, "disks", slow):
            t = threading.Thread(target=lambda: first.update(line=self.c.use_disk(self.host, WD, "use")))
            t.start()
            self.assertTrue(looking.wait(20))
            st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": WD, "how": "use"})
            self.assertEqual(st, 400, out)
            self.assertIn("is being made a data disk right now", out["error"])
            go.set()
            t.join(30)
        self.assertEqual(self.lines(), [first["line"]])                         # one line, the first click's
        st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": ARCHIVE, "how": "keep"})
        self.assertEqual(st, 200, out)                                          # afterwards the next one goes through

    def test_a_data_disk_saved_while_it_waits_for_a_job_stays(self):
        """Backlog 646, 2.11: the Data disks were read before the wait for the jobs that run, and written whole after it."""
        import threading
        with mock.patch.object(self.c, "disks", lambda name: canned([])):
            with self.c.lock.machines({"another-machine"}):
                t = threading.Thread(target=lambda: self.c.use_disk(self.host, WD, "use"))
                t.start()
                for _i in range(400):
                    if self.c.lock._asking:
                        break
                    time.sleep(0.05)
                path = os.path.realpath(self.c.fleet_path)
                doc = form.Doc.parse(util.read_text(path))
                doc.apply(self.host, {("mounts",): ["LABEL=media /mnt/media"]})
                util.write_text(path, doc.dump(), 0o600)
            t.join(30)
        self.assertEqual([str(x).split()[0] for x in self.lines()], ["LABEL=media", "/dev/disk/by-id/" + WD])

    def test_an_erase_waits_for_a_job_on_its_machine(self):
        import threading
        with mock.patch.object(self.c, "disks", lambda name: canned([])):
            with self.c.lock.machines({self.host}):
                t = threading.Thread(target=lambda: self.c.use_disk(self.host, SSD, "erase", typed=SSD, mark=MARK))
                t.start()
                time.sleep(2)
                self.assertEqual(self.erases(), [])
            t.join(30)
        self.assertEqual((len(self.erases()), len(self.lines())), (1, 1))

    def test_no_line_carries_an_erase(self):
        """There is no erase word: Settings and the settings API take no line with one, for this disk or another (the
        review of #1003, 2 and 3)."""
        for line in ("/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, MARK), "/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (ARCHIVE, MARK)):
            st, out = self.call("POST", "/api/settings", {"host": self.host, "values": {"mounts": [line]}})
            self.assertEqual(st, 400, out)
            self.assertEqual(self.lines(), [])
        st, out = self.call("POST", "/api/settings", {"host": self.host, "values": {"mounts": ["LABEL=media /mnt/media"]}})
        self.assertEqual(st, 200, out)                                          # an ordinary line: as before

    def test_the_button_before_an_erase_is_red(self):
        """look.md, Buttons: red only in the question before something is erased, as the app has it. The page's button
        is red where Erase it is the only way, and in the Keep window while Erase it is picked (a CSS rule, no script)."""
        red = "button.danger,form:has(input[name=how][value=erase]:checked) button.primary{background:var(--badfill)"
        st, text, _to = self.page("/hosts/%s/disks/use?disk=%s" % (self.host, SSD))
        self.assertEqual(st, 200)
        self.assertIn(red, text)
        self.assertIn('<button class="danger">Use for data</button>', text)
        archive = datadisk.name_of(DRIVES["sdc"])
        st, text, _to = self.page("/hosts/%s/disks/use?disk=%s" % (self.host, archive))
        self.assertEqual(st, 200)
        self.assertIn(red, text)
        self.assertIn('<input type="radio" name="how" value="erase">', text)
        self.assertIn('<button class="primary">Use for data</button>', text)        # blue while Keep its data is picked
        self.assertRegex(text, r"--badfill:#[0-9a-f]{6}")

    def test_the_page_says_what_is_on_it_and_wants_the_name(self):
        st, text, _to = self.page("/hosts/%s/disks" % self.host)
        self.assertEqual(st, 200)
        self.assertIn("Use for data…", text)
        self.assertIn(SSD, text)
        self.assertIn("2 partitions: ext4 &#34;home&#34;, 500 GB; ntfs &#34;Windows&#34;, 500 GB", text)
        st, text, _to = self.page("/hosts/%s/disks/use?disk=%s" % (self.host, SSD))
        self.assertEqual(st, 200)
        self.assertIn("/dev/disk/by-id/" + SSD, text)
        self.assertIn("Its name, to erase it", text)
        self.assertIn("Erased now. At the next apply: xfs, mounted at /mnt/data, not encrypted.", text)
        self.assertIn("Erasing cannot be undone.", text)
        self.assertIn('<button class="danger">Use for data</button>', text)
        self.assertIn("serial number S5Y1NX0R", text)                           # model, size and serial beside the name
        self.assertIn('data-tip="Not encrypted: this machine&#39;s system disk is not."', text)     # said before, behind its ⓘ
        # backlog 498: each fact once (the disk, what is on it, where it goes)
        body = text.split("<main", 1)[-1]
        for fact in (datadisk.title(DRIVES["sdb"]), '2 partitions: ext4 &#34;home&#34;', "/mnt/data,", "undone"):
            self.assertEqual(body.count(fact), 1, fact)
        for typed in ("", "sdb", WD):
            st, text, to = self.page("/hosts/%s/disks/use" % self.host, {"disk": SSD, "how": "erase", "typed": typed, "mark": MARK})
            self.assertEqual(st, 303)
            self.assertTrue(to.startswith("/hosts/%s/disks/use?disk=%s&answer=" % (self.host, SSD)), to)
            self.assertIn("rasing it needs its name typed", self.page(to)[1])
            self.assertEqual((self.lines(), self.erases()), ([], []))
        st, text, to = self.page("/hosts/%s/disks/use" % self.host, {"disk": SSD, "how": "erase", "typed": SSD, "mark": MARK})
        self.assertEqual(st, 303)
        self.assertTrue(to.startswith("/hosts/%s/disks?answer=" % self.host), to)       # (no words in the address)
        text = self.page(to)[1]
        self.assertIn("/dev/disk/by-id/%s is a data disk now: Apply mounts it." % SSD, text)
        self.assertIn(">Apply %s</button>" % self.host, text)
        self.assertEqual(self.lines(), ["/dev/disk/by-id/%s /mnt/data xfs" % SSD])
        self.assertEqual(len(self.erases()), 1)
        st, text, to = self.page("/hosts/%s/disks/use?disk=%s" % (self.host, "nvme-Samsung_SSD_980_250GB_S64DNX0R"))
        self.assertEqual(st, 303)                                               # the system disk: no such page
        self.assertIn("This disk cannot be used for data now.", self.page(to)[1])


if __name__ == "__main__":
    unittest.main()
