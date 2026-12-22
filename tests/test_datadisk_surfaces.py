"""Use for data… on each surface (docs/design/disks.md): the command, the control node's API, its page and the row of
a machine's Overview. On every one of them a disk with data is erased only with its name typed, the disk is named by
the name of it that stays, and what is on it is said. The logic itself: tests/test_datadisk.py."""
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_kiwiserver  # noqa: E402     (its classes by this name: one imported here would run here too)
from test_kiwiserver import ROOT, _have_web, have  # noqa: E402
import test_api_node_writes  # noqa: E402
from test_datadisk import DRIVES, LSBLK, SSD  # noqa: E402
from kiwiserver import cli, config, datadisk, facts, remote, ui, util  # noqa: E402

WD = "ata-WDC_WD20EFAX-68B2RN1_WD-WX12D80"
ARCHIVE = "ata-ST4000VN008-2DR166_ZDH1ABCD"
# what the machine answers `disks`: its filesystems, the mark, its whole disks as JSON, its by-path names
ANSWER = ('NAME="sdc" SIZE="3.6T" TYPE="disk" FSTYPE="xfs" LABEL="archive" UUID="66666666-ffff" MOUNTPOINT=""\n'
          + cli.DRIVES_MARK + "\n" + json.dumps(LSBLK) + "\nbypath virtio-pci-0000:04:00.0 /dev/vdb\n"
          "bypath virtio-pci-0000:04:00.0-part1 /dev/vdb1\n").encode()


def canned(mounts=()):
    """`disks --porcelain` as the control node reads it, for the disks of tests/test_datadisk.py."""
    drives = [dict(d) for d in DRIVES.values()]
    for d in drives:
        can, why = datadisk.ways(d, list(mounts))
        d.update(ways=can, why=why, title=datadisk.title(d), what=datadisk.what_is_on(d), type_name=datadisk.name_of(d),
                 at=datadisk.place(list(mounts)) if can else "")
    return {"host": "x", "disks": [], "mounts": [list(m) for m in mounts], "drives": drives}


class TestTheCommand(test_kiwiserver.Base):
    run_cli = test_kiwiserver.TestManage.run_cli

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {"role": "bare"}}})
        for target, name, fn in ((remote, "run", lambda *a, **kw: ANSWER), (remote, "reach", lambda h, o=None: "core@x")):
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
        self.assertIn("%s --use --erase %s" % (SSD, SSD), out)
        self.assertNotIn("nvme-Samsung", out.split("Use for data", 1)[1])        # the system disk is not offered

    def test_an_empty_disk_becomes_a_data_disk_by_its_stable_name(self):
        rc, out, err = self.run_cli("disks", self.f.path, "x", WD, "--use", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("is empty. It is encrypted (LUKS, as the system disk)", out)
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
        self.assertEqual(len(self.mounts()), 2)

    def test_a_disk_with_data_is_erased_only_with_its_name(self):
        said = '2 partitions: ext4 "home", 500 GB; ntfs "Windows", 500 GB'
        for words in ([], ["--erase"], ["--erase", "yes"], ["--erase", "sdb"], ["--erase", WD], ["--keep"]):
            with self.subTest(words):
                rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", *words)
                self.assertEqual(rc, 1)
                self.assertEqual(self.mounts(), [])
                if words != ["--keep"]:
                    self.assertIn(said, err)                                    # it says what is on it
        rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase", "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertIn("is erased: " + said, out)
        self.assertEqual(self.mounts(), [])
        rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase", SSD)
        self.assertEqual(rc, 0, err)
        self.assertIn("is erased: " + said, out)
        self.assertEqual(self.mounts(), ["/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, DRIVES["sdb"]["mark"])])
        self.assertEqual(config.Fleet.load(self.f.path).hosts["x"].validate(self.roles), [])

    def test_a_person_at_a_terminal_types_the_name(self):
        tty = mock.MagicMock()
        tty.isatty.return_value = True
        for typed, done in (("sdb", False), (SSD, True)):
            with mock.patch.object(cli.sys, "stdin", tty), mock.patch("builtins.input", lambda prompt: typed):
                rc, out, err = self.run_cli("disks", self.f.path, "x", SSD, "--use", "--erase")
            self.assertEqual((rc == 0, bool(self.mounts())), (done, done), err)

    def test_with_the_network_left_out_it_is_asked_about(self):
        from kiwiserver import front
        self.assertTrue(front.reads("disks", ["x"], set()))
        self.assertFalse(front.reads("disks", ["x", SSD], {"use"}))
        self.assertTrue(front.reads("disks", ["x", SSD], {"use", "dry_run"}))


class TestTheOverviewRow(unittest.TestCase):
    def test_use_for_data_on_an_empty_disk_and_one_with_data(self):
        g = ui.disks_group(list(DRIVES.values()), "papaya")
        by = {r["title"]: r for r in g["rows"]}
        for model in ("WDC WD20EFAX", "Samsung SSD 870", "ST4000VN008"):
            self.assertEqual([(b["label"], b["do"]) for b in by[model]["buttons"]], [("Use for data…", "disks:papaya")])
        for model in ("Samsung SSD 980 250GB", "Data"):                         # the system, a data disk: none
            self.assertEqual(by[model]["buttons"], [])
        self.assertNotIn("Stick", by)
        self.assertEqual([r["buttons"] for r in ui.disks_group(list(DRIVES.values()))["rows"]], [[]] * len(g["rows"]))
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            app = fh.read()
        self.assertIn('"disks": lambda: DisksDialog(self, host, None).present(self)', app)     # Kiwi Server's way for it
        self.assertIn('["--erase", entry.get_text().strip()]', app)             # what the person typed, nothing made up


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestTheControlNode(test_api_node_writes.NodeApi):
    def setUp(self):
        # (a save checks the fleet file with `validate`: that one runs for real here too)
        self.enterContext(mock.patch.object(test_api_node_writes, "KIWI", test_api_node_writes.KIWI.replace(
            "(['list'], ", "(['list'], ['validate'], ")))
        super().setUp()
        self.host = next(n for n, h in self.fleet_file()["hosts"].items() if h.get("role") != "master")
        self.mounted = []
        self.enterContext(mock.patch.object(self.c, "disks", lambda name: canned(config.mounts_of({"mounts": self.lines()}))))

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

    def test_the_api_erases_only_with_the_name_typed(self):
        for body in ({"disk": SSD, "how": "use"}, {"disk": SSD, "how": "erase"}, {"disk": SSD, "how": "erase", "name": "sdb"},
                     {"disk": SSD, "how": "erase", "name": WD}, {"disk": "sdb", "how": "erase", "name": "sdb"}):
            with self.subTest(body):
                st, out = self.call("POST", "/api/machines/%s/disks" % self.host, body)
                self.assertEqual(st, 400, out)
                self.assertEqual(self.lines(), [])
        st, out = self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": SSD, "how": "erase", "name": SSD})
        self.assertEqual(st, 200, out)
        self.assertEqual(self.lines(), ["/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, DRIVES["sdb"]["mark"])])

    def test_no_other_way_of_saving_data_disks_brings_an_erase_in(self):
        line = "/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, DRIVES["sdb"]["mark"])
        st, out = self.call("POST", "/api/settings", {"host": self.host, "values": {"mounts": [line]}})
        self.assertEqual(st, 400, out)
        self.assertIn("only through Use for data", json.dumps(out))
        self.assertEqual(self.lines(), [])
        st, out = self.call("POST", "/api/settings", {"host": self.host, "values": {"mounts": ["LABEL=media /mnt/media"]}})
        self.assertEqual(st, 200, out)                                          # an ordinary line: as before
        # one that is there (written by Use for data…) stays through another save
        self.assertEqual(self.call("POST", "/api/machines/%s/disks" % self.host, {"disk": SSD, "how": "erase", "name": SSD})[0], 200)
        st, out = self.call("POST", "/api/settings", {"host": self.host, "values": {"mounts": self.lines() + ["LABEL=b /mnt/b"]}})
        self.assertEqual(st, 200, out)
        self.assertEqual(len(self.lines()), 3)

    def test_the_save_itself_refuses_a_new_erase_word_however_it_comes(self):
        from kiwiserver.util import KiwiError
        line = "/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, DRIVES["sdb"]["mark"])
        for value in ([line], line, "LABEL=a /mnt/a\n" + line, ["/dev/disk/by-id/x /mnt/data xfs erase=yes"]):
            with self.subTest(value), self.assertRaisesRegex(KiwiError, "only through Use for data"):
                self.c.save_settings(self.host, {("mounts",): value})
            self.assertEqual(self.lines(), [])
        self.c.save_settings(self.host, {("mounts",): [line]}, erase_confirmed=True)        # (what use_disk does)
        self.assertEqual(self.lines(), [line])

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
        self.assertIn("is erased: 2 partitions", text)
        for typed in ("", "sdb", WD):
            st, text, to = self.page("/hosts/%s/disks/use" % self.host, {"disk": SSD, "how": "erase", "typed": typed})
            self.assertEqual(st, 303)
            self.assertIn("Erasing it needs its name typed", to)
            self.assertEqual(self.lines(), [])
        st, text, to = self.page("/hosts/%s/disks/use" % self.host, {"disk": SSD, "how": "erase", "typed": SSD})
        self.assertEqual(st, 303)
        self.assertIn("/hosts/%s/disks?added=" % self.host, to)
        self.assertNotIn("erase=", to)
        self.assertEqual(self.lines(), ["/dev/disk/by-id/%s /mnt/data xfs erase=%s" % (SSD, DRIVES["sdb"]["mark"])])
        st, text, to = self.page("/hosts/%s/disks/use?disk=%s" % (self.host, "nvme-Samsung_SSD_980_250GB_S64DNX0R"))
        self.assertEqual(st, 303)                                               # the system disk: no such page


if __name__ == "__main__":
    unittest.main()
