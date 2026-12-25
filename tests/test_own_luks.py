"""A machine's LUKS password of a person's own (the owner, 23 Dec 2026: "if we set one, it uses them. If it's empty, it
generates one"): typed, kept in the secret store until the disk has it, given to the disk by New LUKS password, by the first
apply, or by the next one. Whatever is cut off, the key of the disk is always in the store's file."""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_ui import SheetCtx  # noqa: E402
from test_kiwiserver import Base, WebBase, _have_web, have, write  # noqa: E402
from kiwiserver import cli, luks, remote, ui, uihtml, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

OWN = "correct horse 7 battery!"


class Disk:
    """One encrypted disk, and what luks.SWAP_SCRIPT does with it."""

    def __init__(self, key):
        self.key = key

    def run(self, tgt, script, data=None, **kw):
        if script != luks.SWAP_SCRIPT:
            return b"uuid-1 " if script == luks.DISKS_SCRIPT else b""
        once, new, now = data.decode().split("\n")[:3]
        if self.key == once:
            if once == new:             # (cryptsetup changes it, and the old one still opens it: the script says exit 3)
                raise KiwiError("the replaced key did not check out")
            self.key = new
            return b"swapped /dev/vda5\n"
        return b"already /dev/vda5\n" if self.key == new else b"current /dev/vda5\n" if now and self.key == now else b"none\n"


class TestOwnLuks(Base):
    def machine(self, once="", key=""):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {"role": "bare", "target": "debian", "debian": {"encrypt": True}}}})
        h = f.hosts["fig"]
        if once:
            write(luks.once_file(h), once)
        if key:
            write(luks.key_file(h), key)
        return h

    def left(self, h):
        d = os.path.dirname(luks.key_file(h))
        return sorted(f for f in os.listdir(d) if f.endswith((".once", ".key", ".own", ".next", ".renew")))

    def test_what_a_password_of_ones_own_may_be(self):
        h = self.machine(key="old-old-old-1")
        for wrong, says in (("short", "12 characters at least"), ("x" * 513, "512 characters at most"), ("Straßenbahn 1234", "without accents"),
                            ("two\nlines of it", "without accents"), ("a\ttab in it all", "without accents"), (OWN + " ", "no space at its start or end"), (" " + OWN, "no space")):
            with self.assertRaisesRegex(KiwiError, says):
                luks.choose(h, wrong)
        self.assertEqual(self.left(h), ["fig.key"])
        luks.choose(h, OWN)
        self.assertEqual((luks.chosen(h), oct(os.stat(luks.own_file(h)).st_mode & 0o777)), (OWN, "0o600"))
        self.assertEqual(luks.shown_key(h), "old-old-old-1")          # what opens the disk now, until it has the other
        luks.choose(h, "")                                          # none any more: the next one is generated
        self.assertEqual(self.left(h), ["fig.key"])
        luks.choose(h, "old-old-old-1")                              # the one it has: nothing to do
        self.assertEqual(self.left(h), ["fig.key"])

    def test_the_one_the_disk_has_already_is_said_and_no_run_makes_another(self):
        """Typed again by somebody who was not sure whether it had worked: the run went on and gave the disk a generated one."""
        h = self.machine(key=OWN)
        with self.assertRaisesRegex(KiwiError, "fig has this LUKS password already"):
            luks.refuse_same(h, OWN)
        for other in ("", "another one of mine"):
            luks.refuse_same(h, other)
        with mock.patch("sys.stdin", io.StringIO(OWN + "\n")), mock.patch.object(luks, "renew") as run, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["rotate", h.fleet.path, "luks", "fig", "--own"]), 1)
        self.assertIn("fig has this LUKS password already", err.getvalue())
        run.assert_not_called()
        # a run that was cut off left one that the disk may have: the typed one is given to it then
        write(os.path.join(os.path.dirname(luks.key_file(h)), "fig.renew"), "maybe-on-the-disk")
        luks.refuse_same(h, OWN)
        luks.choose(h, OWN)
        disk = Disk("maybe-on-the-disk")
        with mock.patch.object(remote, "run", disk.run):
            luks.renew(h, "core@fig")
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))

    def test_the_disk_gets_it(self):
        h, disk = self.machine(key="old-old-old-1"), Disk("old-old-old-1")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", disk.run):
            luks.renew(h, "core@fig")
            self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))
            luks.renew(h, "core@fig")                               # nothing typed: generated
        self.assertEqual((disk.key, self.left(h)), (luks.current_key(h), ["fig.key"]))
        self.assertRegex(disk.key, "^[%s]{%d}$" % (luks.ALPHABET, luks.KEY_LENGTH))

    def test_the_first_apply_gives_it_and_the_install_media_never_hold_it(self):
        h = self.machine(once="one-time-14ch")
        luks.choose(h, OWN)
        self.assertEqual(luks.install_key(h), "one-time-14ch")
        disk = Disk("one-time-14ch")
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))

    def test_one_that_waits_goes_in_with_the_next_apply_and_never_stops_it(self):
        h, disk = self.machine(key="old-old-old-1"), Disk("old-old-old-1")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", mock.Mock(side_effect=KiwiError("fig: the connection broke"))), \
                mock.patch.object(util, "warn") as warned:
            luks.swap(h, "core@fig")                                # the apply goes on
        self.assertIn("waits", warned.call_args[0][0])
        self.assertEqual(luks.chosen(h), OWN)
        with mock.patch.object(remote, "run", disk.run):
            luks.swap(h, "core@fig")
        self.assertEqual((disk.key, luks.current_key(h), self.left(h)), (OWN, OWN, ["fig.key"]))
        # a disk with a key nobody has on record: said, and what is on record stays
        luks.choose(h, "another one of mine")
        with mock.patch.object(remote, "run", Disk("changed by hand").run), mock.patch.object(util, "warn"):
            luks.swap(h, "core@fig")
        self.assertEqual((luks.current_key(h), luks.chosen(h)), (OWN, "another one of mine"))

    def test_after_somebody_left_one_that_waited_is_not_used(self):
        h, disk = self.machine(key="old-old-old-1"), Disk("old-old-old-1")
        luks.choose(h, OWN)
        with mock.patch.object(remote, "run", disk.run):
            luks.renew(h, "core@fig", anew=True)
        self.assertNotEqual(disk.key, OWN)
        self.assertEqual((disk.key, self.left(h)), (luks.current_key(h), ["fig.key"]))

    def test_cut_off_anywhere_the_disks_key_is_in_the_store_and_the_next_run_ends_it(self):
        """The power goes at every step, before or after it: what the store's file held last is all there is then."""
        class Off(BaseException):
            pass
        for start in ({"key": "old-old-old-1"}, {"once": "one-time-14ch"}, {"key": "old-old-old-1", "waits": "a-run-cut-off-1"},
                      {"key": "old-old-old-1", "waits": "a-run-cut-off-1", "has": "a-run-cut-off-1"}):
            step, cuts = 0, 0
            while True:
                step += 1
                h = self.machine(once=start.get("once", ""), key=start.get("key", ""))
                folder = os.path.dirname(luks.key_file(h))
                if start.get("waits"):
                    write(luks.key_file(h)[:-3] + "renew", start["waits"])
                luks.choose(h, OWN)
                saved = os.path.join(tempfile.mkdtemp(dir=self.tmp), "saved")
                shutil.copytree(folder, saved)
                disk, count = Disk(start.get("has") or start.get("once") or start["key"]), [0]

                def tick():
                    count[0] += 1
                    if count[0] == step:
                        raise Off()

                def keep():
                    tick()
                    shutil.rmtree(saved)
                    shutil.copytree(folder, saved)
                    tick()

                def run(tgt, script, data=None, **kw):
                    tick()
                    out = disk.run(tgt, script, data)
                    tick()
                    return out
                go = luks.swap if start.get("once") else luks.renew
                try:
                    with mock.patch.object(remote, "run", run):
                        go(h, "core@fig", keep)
                    cut = False
                except Off:
                    cut = True
                    cuts += 1
                    shutil.rmtree(folder)
                    shutil.copytree(saved, folder)
                    kept = {util.read_text(os.path.join(folder, n)).strip() for n in os.listdir(folder)}
                    self.assertIn(disk.key, kept, (start, step))
                    with mock.patch.object(remote, "run", disk.run):
                        (luks.swap if luks._read(luks.once_file(h)) else luks.renew)(h, "core@fig")
                        if disk.key != OWN:                         # (the first run ended the one before: the next takes it)
                            luks.swap(h, "core@fig")
                self.assertEqual(disk.key, luks.current_key(h), (start, step))
                self.assertFalse(os.path.exists(luks.key_file(h)[:-3] + "renew"), (start, step))
                if not cut:
                    self.assertEqual(disk.key, OWN, (start, step))
                    break
                for n in os.listdir(folder):
                    os.remove(os.path.join(folder, n))
            self.assertGreaterEqual(cuts, 6)

    def test_the_form_and_the_menu(self):
        m = {"name": "fig", "new": False, "luks_waits": False}
        form = ui.luks_new_place(m)["parts"][0]
        self.assertEqual(([f["name"] for f in form["fields"]], form["submit"]["label"]), (["new", "again"], "New LUKS password"))
        self.assertFalse(any(f.get("required") for f in form["fields"]))        # empty: generated
        self.assertIn('placeholder="empty: generated"', str(uihtml.draw([form], SheetCtx())))      # (in sight on the page)
        self.assertEqual(ui.luks_new_place(dict(m, new=True))["title"], "LUKS password")
        self.assertIn(ui.LUKS_WAITS, [p.get("text") for p in ui.luks_new_place(dict(m, luks_waits=True))["parts"]])


@unittest.skipUnless(have("age") and _have_web(), "age, fastapi or uvicorn not installed")
class TestOwnLuksPage(WebBase):
    def test_typed_on_the_page_it_is_kept_in_the_store_only(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts=(), **kw: started.append((action, list(hosts))) or "job-1"), \
                mock.patch("kiwiserver.unlock._way", lambda h: "Tang"), mock.patch.object(luks, "at_first_boot", lambda h: False), \
                mock.patch.object(luks, "current_key", lambda h: "old-old-old-1"):
            name = sorted(self.c._fleet().hosts)[0] if hasattr(self.c, "_fleet") else self.first()
            self.assertEqual(self.c.luks_new(name, OWN, "admin", "10.0.0.5"), "job-1")
            self.assertEqual(started, [("rotate-luks", [name])])
            with self.assertRaisesRegex(KiwiError, "12 characters"):
                self.c.luks_new(name, "short", "admin")
            with self.assertRaisesRegex(KiwiError, "has this LUKS password already"):
                self.c.luks_new(name, "old-old-old-1", "admin")
            self.assertEqual(len(started), 1)
        said = self.c.audit_tail(1)[0]
        self.assertEqual((said["what"], said["hosts"]), ("own LUKS password set", [name]))
        for root, _d, files in os.walk(self.tmp):
            for f in files:
                path = os.path.join(root, f)
                if not f.endswith(".own") and os.path.isfile(path):
                    with open(path, "rb") as fh:
                        self.assertNotIn(OWN.encode(), fh.read(), path)

    def first(self):
        from kiwiserver import config
        return sorted(config.Fleet.load(self.c.fleet_path).hosts)[0]


if __name__ == "__main__":
    unittest.main()
