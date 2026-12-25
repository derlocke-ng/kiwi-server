"""Nothing on the control node is said as done that is not saved (24 Dec 2026): a device added while a controller's push waited
to be opened stood in the audit log, and was gone after the next login. The restart of the page with the store open, a
takeover, a sync and a change in that state, and a job's own changes."""
import base64
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_push_keys  # noqa: E402
import test_takeover  # noqa: E402
from test_kiwiserver import WebBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import control as controlmod, store as storemod, util  # noqa: E402

# a command of kiwi-server's that adds a device, as `enroll` does: its config into the open store, and a mark that it ran
ENROLL = """import os, sys
a = sys.argv[1:]
if a[:1] == ["enroll"]:
    open(%(ran)r, "a").write("enroll\\n")
    d = os.path.join(os.path.dirname(a[1]), "secrets", "devices")
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, a[2] + ".conf"), "w").write("[Interface]\\n")
"""


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class Restarted(WebBase):
    """The control node's page started anew, its store open in memory, on a disk that is not encrypted."""
    call, push, said = (getattr(test_push_keys.PushKeysTest, n) for n in ("call", "push", "said"))

    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.secret, mine = storemod.keygen(self.c.store.pq())
        self.c.store.add("lime", mine)
        self.c.look = lambda *a, **kw: None
        self.c.lock_store()                     # (the fleet file rests encrypted, as on a node)
        util.write_bytes(self.c.fleet_path + ".age", storemod.encrypt_bytes(self.c.store.recipients, util.read_bytes(self.c.fleet_path)), 0o600)
        os.remove(self.c.fleet_path)
        self.ran = os.path.join(self.tmp, "enrolled")
        self.clear = self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False, create=True))
        self.enterContext(mock.patch.object(controlmod.Control, "_disk_encrypted", lambda self: False))
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))

    def restart(self, key=True):
        """`key`: the machine keeps it in memory; False: its memory can land on a disk that is not encrypted."""
        from kiwiserver import web
        if not key and hasattr(self.c, "_ram_key") and os.path.exists(self.c._ram_key()):
            os.remove(self.c._ram_key())
        self.clear.return_value = not key
        self.c = controlmod.Control(self.c.fleet_path, run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", ENROLL % {"ran": self.ran}])
        self.c.look = lambda *a, **kw: None
        self.assertFalse(self.c.locked())
        _server, port = serve_app(self, web.make_app(self.c), port=0, log_level="error")
        self.url = "http://127.0.0.1:%d" % port

    def pushed_over_ssh(self, name="pushed.conf"):
        """What `control push` over SSH leaves: another secrets.age on the disk, taken in by nobody yet."""
        st = self.c.store
        tree = tempfile.mkdtemp(dir=self.tmp)
        storemod.extract(storemod.snapshot(os.path.join(st.runtime(), "secrets")), tree)
        util.write_text(os.path.join(tree, name), "pushed")
        util.write_bytes(st.file, storemod.encrypt_bytes(st.recipients, storemod.snapshot(tree)), 0o600)

    def has(self, name):
        return os.path.isfile(os.path.join(self.c.fleet_dir, "secrets", name))

    def test_a_sync_is_opened_at_once_and_what_is_added_after_it_stays(self):
        self.restart()
        status, got = self.push(lambda t: t, store=lambda tree: util.write_text(os.path.join(tree, "note.txt"), "from lime"))
        self.assertEqual(status, 200, got)
        status, got = self.call("POST", "/api/devices", {"name": "probe-eight"})
        self.assertEqual(status, 200, got)
        self.c.reload_if_pushed()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.c.reload_if_pushed()
        self.assertTrue(self.has("note.txt"))
        self.assertTrue(self.has("devices/probe-eight.conf"))
        self.c.lock_store()                         # and it is on the disk, not in memory alone
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("devices/probe-eight.conf"))

    def test_the_key_stays_after_a_sync_and_the_next_restart(self):
        """The lab, 25 Dec 2026: each opening makes the folder in memory anew, and the key was gone with the first sync."""
        for n in ("one.txt", "two.txt", "three.txt"):
            self.restart()
            status, got = self.push(lambda t: t, store=lambda tree, n=n: util.write_text(os.path.join(tree, n), "from lime"))
            self.assertEqual(status, 200, got)
            self.assertTrue(self.has(n), n)
            self.assertTrue(os.path.isfile(self.c._ram_key()))

    def test_no_other_key_that_opened_it_is_kept(self):
        """A credential reset opens a closed store with the asking controller's own key."""
        self.c.lock_store()
        self.c._identity = None
        self.c._open(self.secret)
        self.assertFalse(os.path.exists(self.c._ram_key()))
        self.assertIsNone(self.c._key())

    def test_a_sync_that_cannot_be_opened_is_refused(self):
        self.restart(key=False)
        before = self.c.export()[0]
        status, got = self.push(lambda t: t, store=lambda tree: util.write_text(os.path.join(tree, "note.txt"), "from lime"))
        self.assertEqual(status, 400, got)
        self.assertIn("log in", got["error"])
        self.assertEqual(self.c.export()[0], before)
        self.assertFalse([w for w in self.said() if "network data" in w and "push" in w])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual(self.push(lambda t: t, store=lambda tree: util.write_text(os.path.join(tree, "note.txt"), "x"))[0], 200)

    def test_a_device_added_while_a_push_waits_is_refused_before_a_master_hears_of_it(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        status, got = self.call("POST", "/api/devices", {"name": "probe-eight"})
        self.assertNotEqual(status, 200)
        self.assertIn("log in", got["error"])
        self.assertFalse(os.path.exists(self.ran))
        self.assertFalse([w for w in self.said() if "probe-eight" in w])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("pushed.conf"))
        self.assertEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)
        self.c.lock_store()
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("devices/probe-eight.conf") and self.has("pushed.conf"))

    def test_a_joining_controller_is_told_and_its_code_counts_on(self):
        """No login: it hears the refusal, and nothing of the server's own errors (test_the_join_api_says_why…)."""
        self.restart(key=False)
        code = self.c.new_invite("https://control.example", "admin").split("#join=")[1]
        joins = dict(self.c._joins)
        self.pushed_over_ssh()
        key = storemod.keygen(self.c.store.pq())[1]
        body = {"code": code, "name": "fig", "key": key}
        status, got = self.call("POST", "/api/join", body)
        self.assertEqual((status, got), (409, {"error": self.c.LOGIN_FIRST}))
        self.assertEqual(self.c._joins, joins)
        self.assertNotIn("fig", dict(self.c.controllers()))
        self.assertFalse([w for w in self.said() if "joined" in w])
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertEqual(self.call("POST", "/api/join", body)[0], 200)

    def test_a_setting_saved_while_a_push_waits_is_refused(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        before = util.read_text(self.c.fleet_path)
        with self.assertRaisesRegex(util.KiwiError, "log in"):
            self.c.save_settings(None, {"timezone": "Europe/Paris"})
        self.assertEqual(util.read_text(self.c.fleet_path), before)
        self.assertFalse([w for w in self.said() if "settings" in w])

    def test_a_job_that_waits_for_the_key_says_so(self):
        self.restart(key=False)
        self.pushed_over_ssh()
        jid = self.c.start("apply", ["a"], user="admin", wait=True)
        self.assertEqual(self.c.job(jid)["state"], "failed")
        self.assertIn("log in", self.c.log(jid)[0])

    def test_what_a_job_changed_and_could_not_be_saved_is_said(self):
        self.restart()
        real = self.c._wait

        def wait(proc, meta, log):
            rc = real(proc, meta, log)
            util.write_text(os.path.join(self.c.fleet_dir, "secrets", "made-by-the-job"), "x")
            self.pushed_over_ssh()
            return rc
        with mock.patch.object(self.c, "_wait", wait):
            jid = self.c.start("apply", ["a"], user="admin", wait=True)
        job = self.c.job(jid)
        self.assertEqual(job["state"], "failed", job)
        self.assertIn("not saved", job["error"])

    def test_the_key_lies_in_memory_only_while_the_store_is_open(self):
        path = self.c._ram_key()
        self.assertTrue(path.startswith(self.run_dir + os.sep))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        key = util.read_text(path).strip()
        _name, copy = self.c.network_copy()
        places = {"what is synced": b"".join(self.c.export()[1].values()), "the network backup": copy,
                  "the commands' environment": json.dumps(self.c._env()).encode()}
        for d, dirs, files in os.walk(self.c.fleet_dir):
            dirs[:] = [n for n in dirs if os.path.join(d, n) != self.run_dir]       # (memory: here it lies below the network's folder)
            places.update({os.path.join(d, n): util.read_bytes(os.path.join(d, n)) for n in files})
        # (the key itself is never in what a failure prints)
        self.assertEqual([n for n, data in places.items() if key.encode() in data or base64.b64encode(key.encode())[:40] in data], [])
        self.c.lock_store()
        self.assertFalse(os.path.exists(path))

    def test_no_key_in_memory_that_can_land_on_a_plain_disk(self):
        self.clear.return_value = True
        self.assertTrue(self.c.login(self.PW, "10.0.0.9"))
        self.assertFalse(os.path.exists(self.c._ram_key()))

    def test_a_password_for_emergencies_brings_the_key_and_no_session(self):
        self.c.set_password_emergency(True)
        self.restart(key=False)
        self.pushed_over_ssh()
        with mock.patch.multiple(self.c, admin_accounts=lambda: ["anna"], accounts_answer=lambda: True, _admin_now=lambda: True):
            self.assertIsNone(self.c.login(self.PW, "10.0.0.9"))
        self.assertTrue(self.has("pushed.conf"))
        self.assertEqual(self.call("POST", "/api/devices", {"name": "probe-eight"})[0], 200)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TakenOver(test_takeover.Two):
    def after(self, encrypted):
        self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False, create=True))
        self.enterContext(mock.patch.object(controlmod.Control, "_disk_encrypted", lambda self: encrypted))
        self.sent()
        self.close_old()
        self.assertEqual(self.take().error, "")
        c = self.control("quince")
        c._adopt_open()
        self.assertFalse(c.locked())
        return c

    def test_the_new_control_node_opens_what_a_controller_syncs(self):
        c = self.after(False)
        self.assertEqual(storemod.public_of(c._key() or ""), c._control_key())
        self.assertFalse(os.path.exists(c.disk_key_file))

    def test_its_own_encrypted_disk_opens_it_after_a_restart(self):
        c = self.after(True)
        self.assertEqual(util.read_text(c.disk_key_file).strip(), c._key())


class Swap(unittest.TestCase):
    def swaps(self, rows, crypt=()):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        util.write_text(os.path.join(d, "swaps"), "Filename Type Size Used Priority\n" + "".join(r + "\n" for r in rows))
        for n in crypt:
            os.makedirs(os.path.join(d, n, "dm"))
            util.write_text(os.path.join(d, n, "dm", "uuid"), "CRYPT-LUKS2-1\n")
        return util.swaps_in_clear(os.path.join(d, "swaps"), d)

    def test_only_memory_and_encrypted_disks_count(self):
        self.assertFalse(self.swaps([]))
        self.assertFalse(self.swaps(["/dev/zram0 partition 1 0 100"]))
        self.assertFalse(self.swaps(["/dev/dm-1 partition 1 0 -2"], crypt=["dm-1"]))
        self.assertTrue(self.swaps(["/dev/dm-1 partition 1 0 -2"]))
        self.assertTrue(self.swaps(["/dev/zram0 partition 1 0 100", "/dev/vda3 partition 1 0 -2"]))
        self.assertTrue(self.swaps(["/swapfile file 1 0 -2"]))
        self.assertTrue(util.swaps_in_clear("/nowhere", "/nowhere"))


if __name__ == "__main__":
    unittest.main()
