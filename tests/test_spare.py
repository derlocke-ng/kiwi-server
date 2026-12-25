"""The spare control node (backlog 16, docs/design/control-twice.md): it gets the control node's data as it lies encrypted
on its disk, whole or not at all, says how old it is, and does nothing with it."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import StoreBase, have, _have_web, serve_app, write  # noqa: E402
import test_api_link  # noqa: E402
from test_control_name import Net  # noqa: E402

from kiwiserver import VERSION, charge, cli, control as controlmod, controlsync, machineagent as agent, modules as modmod, names, roles as rolesmod, shape, spare, store as storemod, ui, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PASSWORD = "seven words for a test only"


class Host:
    name = "quince"


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestData(StoreBase):
    """Both sides, the spare's machine being a folder here."""

    def setUp(self):
        super().setUp()
        self.dir, self.there = os.path.join(self.tmp, "node"), os.path.join(self.tmp, "kn-control")
        os.makedirs(self.dir)
        os.makedirs(self.there)
        write(os.path.join(self.dir, "fleet.yaml"), "defaults: {timezone: Pacific/Auckland}\nhosts: {}\n")
        self.addCleanup(util.network_zone, util._network["path"])
        write(os.path.join(self.dir, "secrets", "seed"), "S" * 32)
        self.store = storemod.Store(self.dir)
        self.store.init()
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"))
        self.c.set_password(PASSWORD)
        self.changed()
        self.key = self.c._password_key(PASSWORD)
        write(os.path.join(self.dir, "control", "audit.jsonl"), '{"what": "a"}\n')
        self.work = os.path.join(self.tmp, "work")
        self.ran, self.cut = [], None
        patch = mock.patch.object(controlsync, "remote_dir", lambda host: self.there)
        patch.start()
        self.addCleanup(patch.stop)

    def run_there(self, tgt, script, data=None, timeout=None):
        self.ran.append(len(data or b""))
        if self.cut and self.cut in script:         # the machine loses its power there
            script = script[:script.index(self.cut)] + "\nexit 9"
        r = subprocess.run(["sh", "-c", script], input=data, capture_output=True)
        if r.returncode:
            raise KiwiError(r.stderr.decode() or "it ended")
        return r.stdout

    def changed(self):
        """The network file as a job saved it: other bytes each time."""
        util.write_bytes(os.path.join(self.dir, "fleet.yaml.age"), storemod.encrypt_bytes(self.store.recipients, b"hosts: {}\n"), 0o600)

    def send(self, now=1000.0):
        spare.stage(self.dir, self.work, self.key, now)
        return spare.send(Host, None, self.work, "https://control.kiwi", "papaya", now, run=self.run_there, page="https://control-spare.kiwi")

    def test_it_gets_everything_once_and_then_only_the_word(self):
        self.assertIsNone(spare.received(self.there))
        self.assertEqual(self.send(), "sent")
        got = spare.received(self.there)
        self.assertEqual((got["control"], got["url"], got["timezone"], got["at"], got["wrong"]),
                         ("papaya", "https://control.kiwi", "Pacific/Auckland", 1000, ""))
        for name in controlsync.ON_NODE:
            here = os.path.join(self.dir, name)
            if os.path.isfile(here):
                self.assertEqual(util.read_bytes(here), util.read_bytes(os.path.join(got["dir"], name)), name)
        self.ran.clear()
        self.assertEqual(self.send(1060.0), "kept")
        self.assertEqual(len(self.ran), 1)
        self.assertLess(self.ran[0], 400)           # one line, no data
        self.assertEqual(spare.received(self.there)["at"], 1060)

    def test_nothing_readable_lies_on_the_spare(self):
        write(os.path.join(self.dir, "control", "password.json"), '{"emergency_only": true}')
        self.send()
        for base, _d, files in os.walk(self.there):
            for f in files:
                data = util.read_bytes(os.path.join(base, f))
                for word in (b"hosts:", b"S" * 32, b"emergency_only", b'"what"'):
                    self.assertNotIn(word, data, f)
                self.assertEqual(os.stat(os.path.join(base, f)).st_mode & 0o077, 0, f)
        for name in ("auto.key", "auto.jwe"):
            self.assertFalse([1 for _b, _d, fs in os.walk(self.there) if name in fs])

    def test_a_change_brings_a_new_state_and_two_are_kept(self):
        self.send()
        first = spare.received(self.there)["digest"]
        for n in range(3):
            self.changed()
            self.assertEqual(self.send(2000.0 + n), "sent")
        kept = [d for d in os.listdir(os.path.join(self.there, "spare")) if spare.DIGEST.fullmatch(d)]
        self.assertEqual(len(kept), 2)
        self.assertNotIn(first, kept)

    def test_after_a_new_recovery_key_the_old_one_opens_nothing_there(self):
        old = self.store.new_recovery(keep=lambda _s: True)
        self.changed()
        self.send()
        new = self.store.new_recovery(keep=lambda _s: True)
        self.changed()
        self.assertEqual(self.send(2000.0), "sent")
        found = [os.path.join(base, f) for base, _d, fs in os.walk(os.path.join(self.there, "spare")) for f in fs if f.endswith(".age")]
        self.assertEqual(sorted(os.path.basename(p) for p in found), ["fleet.yaml.age", "secrets.age", "state.age"])
        for path in found:
            storemod.decrypt_file(new, path)
            with self.assertRaises(KiwiError):
                storemod.decrypt_file(old, path)

    def test_the_audit_log_goes_every_ten_minutes_and_with_a_change_at_once(self):
        self.send(1000.0)
        write(os.path.join(self.dir, "control", "audit.jsonl"), '{"what": "a"}\n{"what": "b"}\n')
        self.assertEqual(self.send(1060.0), "kept")
        self.assertEqual(self.send(1000.0 + spare.STATE_EVERY), "sent")
        write(os.path.join(self.dir, "control", "audit.jsonl"), '{"what": "c"}\n')
        self.changed()
        self.assertEqual(self.send(1000.0 + spare.STATE_EVERY + 60), "sent")
        blob = os.path.join(spare.received(self.there)["dir"], spare.STATE_FILE)
        self.assertIn(b'{"what": "c"}', storemod.decrypt_file(self.key, blob))

    def test_what_the_control_node_knows_goes_at_once(self):
        """Who is refused, a restored network's pause: not after ten minutes. What changes all the time waits for them."""
        self.send(1000.0)
        write(os.path.join(self.dir, "control", "kiwi-phones.json"), '{"annas-phone": {}}')
        self.assertEqual(self.send(1060.0), "kept")
        for i, name in enumerate(("restored.json", "a-later-release.json")):
            write(os.path.join(self.dir, "control", name), "{}")
            self.assertEqual(self.send(1120.0 + 120 * i), "sent", name)
            self.assertEqual(self.send(1180.0 + 120 * i), "kept", name)
        os.remove(os.path.join(self.dir, "control", "restored.json"))
        self.assertEqual(self.send(1400.0), "sent")

    def test_a_power_cut_at_any_step_leaves_a_whole_state(self):
        self.send()
        was = spare.received(self.there)
        self.changed()
        for step in ("(cd spare/.in", "find spare/.in", "was=$(cat", "echo ", "mv -f spare/now.new", "mv -f spare/about.new spare/about.json; sync -f"):
            self.cut = step
            with self.assertRaises(KiwiError, msg=step):
                self.send(2000.0)
            got = spare.received(self.there)
            self.assertEqual(got["wrong"], "", step)
            if "about.new" not in step:
                self.assertEqual((got["digest"], got["at"]), (was["digest"], 1000), step)
        self.cut = None
        self.send(3000.0)
        self.assertEqual((spare.received(self.there)["at"], spare.received(self.there)["wrong"]), (3000, ""))

    def test_a_damaged_state_is_said_and_sent_again(self):
        self.send()
        got = spare.received(self.there)
        write(os.path.join(got["dir"], "secrets.age"), "x")
        self.assertEqual(spare.received(self.there)["wrong"], "secrets.age is damaged")
        self.assertEqual(self.send(1060.0), "sent")
        self.assertEqual(spare.received(self.there)["wrong"], "")
        os.remove(os.path.join(got["dir"], "control", "salt"))
        self.assertIn("not whole", spare.received(self.there)["wrong"])
        write(os.path.join(got["dir"], "SUMS"), "")
        self.assertIn("list of files was changed", spare.received(self.there)["wrong"])

    def test_a_store_without_the_control_pages_password_is_no_spare(self):
        path = os.path.join(self.dir, "secrets.recipients")
        write(path, util.read_text(path).replace("# control", "# contrary"))
        self.send()
        self.assertIn("password does not open it", spare.received(self.there)["wrong"])

    def test_what_the_page_cannot_open_is_not_sent(self):
        """In the middle of a change of the store's keys: one file is for the new ones already."""
        self.send()
        was = spare.received(self.there)["digest"]
        _other, public = storemod.keygen(self.store.pq())
        write(os.path.join(self.tmp, "others"), public + "\n")
        util.write_bytes(os.path.join(self.dir, "fleet.yaml.age"), storemod.encrypt_bytes(os.path.join(self.tmp, "others"), b"hosts: {}\n"), 0o600)
        with self.assertRaises(KiwiError):
            self.send(2000.0)
        self.assertEqual(spare.received(self.there)["digest"], was)

    def test_a_spare_not_set_up_yet_and_a_control_node_not_whole(self):
        shutil.rmtree(self.there)
        self.assertEqual(self.send(), "none")
        os.remove(os.path.join(self.dir, "control", "salt"))
        with self.assertRaisesRegex(KiwiError, "not whole: .*control/salt"):
            self.send()


    def test_the_control_node_sends_it_every_minute_and_says_what_is_wrong(self):
        with mock.patch.object(self.c, "arm_auto"):
            self.c.login(PASSWORD)
        info = {"hosts": [{"name": "papaya", "modules": ["control"]}, {"name": "quince", "modules": ["control-spare"]}],
                "spare_url": "https://control-spare.kiwi", "spare_choices": ["quince"]}
        said = [{"machine": "quince", "did": "sent"}, {"machine": "quince", "why": "it does not answer"}]
        self.c.clock = lambda: 5000.0
        real = subprocess.run
        asked = []

        def run(argv, **kw):
            if "spare-send" not in argv:
                return real(argv, **kw)
            asked.append(argv)
            self.assertTrue(os.path.isfile(os.path.join(argv[argv.index("--dir") + 1], "out", spare.SUMS)))
            return subprocess.CompletedProcess(argv, 0, json.dumps(said[len(asked) - 1]), "")
        with mock.patch.object(self.c, "fleet_info", lambda fresh=False: info), mock.patch.object(controlmod.subprocess, "run", run):
            self.assertEqual(self.c.spare_state()["words"], "no network data sent yet")
            self.c.spare_tick()
            got = self.c.spare_state()
            self.assertEqual((got["machine"], got["sent"], got["level"], got["words"]), ("quince", 5000, "", "network data sent 0 s ago"))
            self.c.clock = lambda: 5600.0
            self.c.spare_tick()
            got = self.c.spare_state()
            self.assertEqual((got["level"], got["words"]), ("warn", "it does not answer: network data sent 10 min ago"))
            # it took over itself, and the network's settings do not say so yet: it is not its own spare
            with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}):
                self.assertEqual(self.c.spare_name(), "")
            # no spare: nothing is asked, nothing is laid out for one
            info["hosts"].pop()
            self.c.spare_tick()
            self.assertEqual((len(asked), self.c.spare_state()["machine"], self.c.spare_state()["words"]), (2, "", ""))


    def ticks(self, info=None):
        """The control node with quince as its spare, logged in; what it sends goes into the returned list, as the files it
        laid out."""
        with mock.patch.object(self.c, "arm_auto"):
            self.c.login(PASSWORD)
        info = info or {"hosts": [{"name": "papaya", "modules": ["control"]}, {"name": "quince", "modules": ["control-spare"]}],
                        "spare_url": "https://control-spare.kiwi", "spare_choices": ["quince"]}
        real, sent = subprocess.run, []

        def run(argv, **kw):
            if "spare-send" not in argv:
                return real(argv, **kw)
            out = os.path.join(argv[argv.index("--dir") + 1], "out")
            sent.append({n: util.read_bytes(os.path.join(out, n)) for n in controlsync.ON_NODE if os.path.isfile(os.path.join(out, n))})
            return subprocess.CompletedProcess(argv, 0, json.dumps({"machine": "quince", "did": "sent"}), "")
        self.enterContext(mock.patch.object(self.c, "fleet_info", lambda fresh=False: info))
        self.enterContext(mock.patch.object(controlmod.subprocess, "run", run))
        self.enterContext(mock.patch.object(self.c, "EXPORT_WAIT", 0.1))
        return sent

    def disk(self):
        return {n: util.read_bytes(os.path.join(self.dir, n)) for n in controlsync.ON_NODE if os.path.isfile(os.path.join(self.dir, n))}

    def test_a_push_says_whether_the_spare_has_it(self):
        """A rotation on another controller goes on only then (cli.spread)."""
        sent = self.ticks()
        self.assertEqual(self.c.spare_knows(), {})              # nobody else has the data: nobody is waited for
        self.assertEqual(sent, [])
        self.enterContext(mock.patch.object(self.c.charge, "asks", lambda: True))
        self.assertEqual(self.c.spare_knows(), {"machine": "quince", "why": ""})
        self.assertEqual(sent, [self.disk()])
        self.changed()
        with mock.patch.object(self.c, "SPARE_FIRST", 0.3), mock.patch.object(self.c, "spare_tick", lambda: time.sleep(2)):
            self.assertEqual(self.c.spare_knows(), {"machine": "quince", "why": "it does not answer"})
        self.assertEqual(self.c.spare_knows()["why"], "")
        self.assertEqual(sent[-1], self.disk())

    def test_files_of_two_moments_are_never_sent(self):
        """A job writes the secret store, then the network file: between the two nothing goes to the spare, which would keep
        the pair when the control node dies right there."""
        sent = self.ticks()
        self.c.spare_tick()
        whole = self.disk()
        self.assertEqual(sent, [whole])
        with self.c.lock.machines(["gate"]):
            self.c.spare_tick()                     # a job runs and has changed nothing: the spare hears that it has the newest
            self.assertEqual(sent, [whole, whole])
            write(os.path.join(self.dir, "secrets", "new"), "of a machine the network file does not name yet")
            self.c.store.sync()
            self.assertNotEqual(self.disk(), whole)
            self.c.clock = lambda: time.time() + 100
            self.c.spare_tick()
            self.assertEqual(len(sent), 2)
            self.assertEqual(self.c.spare_state()["why"], "")
            self.changed()
        self.c.spare_tick()                         # the job ended
        self.assertEqual(sent[2:], [self.disk()])

    def test_a_job_asks_that_the_spare_has_what_is_on_the_disk(self):
        """rotate-machine-key, machine after machine: before one is told, the spare has the store as it is by then, not the
        one from before the job. A spare that is off does not hold it up for long."""
        from kiwiserver import machinekey
        sent, env = self.ticks(), {}
        self.enterContext(mock.patch.object(self.c.charge, "asks", lambda: True))
        self.c.spare_tick()
        before = self.disk()

        def asks():
            with mock.patch.dict(os.environ, env):
                return machinekey.spare_knows(wait=20)
        with self.c.lock, self.c._as_it_begins(True), self.c._spare_asked({"action": "rotate-machine-key"}, env):
            write(os.path.join(self.dir, "secrets", "new"), "both keys of a machine")
            self.c.store.sync()
            self.c.spare_tick()
            self.assertEqual(sent[-1], before)              # (nobody asked: a job may be between two files)
            self.assertEqual(asks(), "")
            self.assertEqual(sent[-1], self.disk())
            self.assertNotEqual(sent[-1], before)
            write(os.path.join(self.dir, "secrets", "new"), "the next machine")
            self.c.store.sync()
            with mock.patch.object(self.c, "SPARE_FIRST", 0.5), mock.patch.object(self.c, "spare_tick", lambda: time.sleep(3)):
                self.assertEqual(asks(), "it does not answer")
            self.assertEqual(asks(), "")
            self.assertEqual(sent[-1], self.disk())
            folder = env[machinekey.SPARE_ASK]
        self.assertFalse(os.path.exists(folder))
        with self.c._spare_asked({"action": "apply"}, {}) as _:     # (others may write two files at that moment)
            self.assertEqual(machinekey.spare_knows(), "")

    def test_a_job_of_the_control_nodes_has_the_way_to_ask(self):
        sent = self.ticks()
        self.enterContext(mock.patch.object(self.c.charge, "asks", lambda: True))
        code = "from kiwiserver import machinekey; import os; print('answer=%r %s' % (machinekey.spare_knows(wait=20), machinekey.SPARE_ASK in os.environ))"
        meta = {"id": "20261223-000000-abcd", "action": "rotate-machine-key", "hosts": [], "user": "admin", "queued": 1}
        with mock.patch.dict(os.environ, {"PYTHONPATH": os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib")}):
            self.c._run(meta, [sys.executable, "-c", code])
        with open(os.path.join(self.c.jobs_dir, meta["id"] + ".log")) as f:
            self.assertIn("answer='' True", f.read())
        self.assertEqual(sent[-1], self.disk())

    def test_after_a_restart_a_running_job_comes_first(self):
        """Nothing is known about the files on the disk yet: they are read once no job holds them."""
        sent = self.ticks()
        with self.c.lock.machines(["gate"]):
            self.c.spare_tick()
        self.assertEqual(sent, [])
        self.c.spare_tick()
        self.assertEqual(len(sent), 1)

    def test_its_address_is_noted_when_it_is_chosen(self):
        """Not at the first word to it: this node may be off by then."""
        info = {"hosts": [{"name": "papaya", "modules": ["control"], "control_url": "https://control.kiwi"}, {"name": "quince", "modules": []}],
                "spare_choices": ["quince"], "spare_url": "https://control-spare.kiwi", "spare_at": ["10.8.0.40"]}
        self.ticks(info)
        with mock.patch.object(controlmod.subprocess, "run", return_value=mock.Mock(returncode=0)), mock.patch.object(self.c, "start", return_value="job"), \
                mock.patch.object(self.c, "save_fleet"):
            self.assertEqual(self.c.set_spare("quince"), "job")
        self.assertEqual(charge.pages(self.c.fleet_dir), ("https://control.kiwi", "https://control-spare.kiwi"))
        self.assertEqual(charge.holders(self.c.fleet_dir)["quince"]["at"], ["10.8.0.40"])

    def test_a_name_is_checked_before_anything_is_done(self):
        """`--porcelain` as the machine's name went to the command as an option, and the audit log said that it is the spare."""
        info = {"hosts": [{"name": "papaya", "modules": ["control"]}, {"name": "quince", "modules": []}], "spare_choices": ["quince"]}
        self.ticks(info)
        with mock.patch.object(controlmod.subprocess, "run", side_effect=AssertionError("it was run")):
            for name in ("--porcelain", "off", "none", "nobody", "papaya", "quince --gone"):
                with self.assertRaisesRegex(KiwiError, "cannot be the spare control node: it can be quince"):
                    self.c.set_spare(name)
            info["spare_choices"] = []
            with self.assertRaisesRegex(KiwiError, "that takes a second node with containers"):
                self.c.set_spare("quince")
            self.c.store.lock()
            with self.assertRaisesRegex(KiwiError, "the secret store is closed"):
                self.c.set_spare("quince")
        self.assertFalse([e for e in self.c.audit_tail(20) if "spare" in e["what"]])


class TestARotationElsewhere(unittest.TestCase):
    """`rotate` on another controller (cli.spread, backlog 316): the spare knows what is new before a machine has only that."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        self.enterContext(mock.patch.object(cli, "_spare_off", {}))
        self.answer, self.asked = {}, []

        def push_api(_dir, _name, spare=None, **_k):
            self.asked.append(spare is not None)
            if spare is not None:
                spare.update(self.answer)
            return 1
        self.enterContext(mock.patch.object(controlsync, "remote_of", lambda d: {"url": "https://control.kiwi"}))
        self.enterContext(mock.patch.object(controlsync, "push_api", push_api))

    def spread(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(err):
            self.assertTrue(cli.spread(self.path))
        return err.getvalue()

    def test_it_waits_and_says_when_the_spare_is_behind(self):
        for self.answer in ({}, {"machine": "quince", "why": ""}):
            self.assertEqual(self.spread(), "")
        self.answer = {"machine": "quince", "why": "it does not answer"}
        said = self.spread()
        self.assertIn("it does not answer", said)
        self.assertIn("do not take over with it", said)
        # it is off: said once, and no machine after it waits a minute for it
        self.assertEqual([self.spread(), self.spread()], ["", ""])
        self.assertEqual(self.asked, [True, True, True, False, False])
        with mock.patch.object(cli, "SPARE_AGAIN", 0):
            self.answer = {}                                    # (nothing was new, or it has no spare any more)
            self.assertEqual(self.spread(), "")
            self.answer = {"machine": "quince", "why": ""}
            self.assertIn("has the new keys", self.spread())
        self.assertEqual(self.spread(), "")

    def test_the_new_ssh_keys_and_a_luks_password_are_there_first(self):
        """The order on a controller: known to the control node and its spare, then on the machine."""
        order = []
        host = mock.Mock(fleet=None)
        host.name = "gate"
        with mock.patch.object(cli, "share", lambda _p, action, spare=None: order.append("%s %s" % (action, spare is not None)) or True), \
                mock.patch.object(cli, "load", lambda args: (mock.Mock(path=self.path, hosts={"gate": host}, select=lambda names: [host]), {}, None)), \
                mock.patch.object(cli, "ssh_configure", lambda *a: None), mock.patch.object(cli, "forward_to_control", lambda *a, **k: False), \
                mock.patch("kiwiserver.clientagent.names", lambda fleet: {}), mock.patch.object(cli.unlock, "_way", lambda h: "tang"), \
                mock.patch.object(cli.remote, "reach", lambda h, *a: "core@gate"), \
                mock.patch("kiwiserver.rotate.resolve", lambda *a: None), mock.patch("kiwiserver.rotate.begin", lambda *a: order.append("new keys")), \
                mock.patch("kiwiserver.rotate.ssh", lambda *a: order.append("machines") or []), \
                mock.patch.object(cli.luks, "renew", lambda h, tgt, keep, anew=False: (order.append("new password"), keep(), order.append("disk"), keep())), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["rotate", self.path, "ssh"])
            self.assertEqual(order, ["pull False", "new keys", "push True", "machines", "push True"])
            order.clear()
            cli.main(["rotate", self.path, "luks", "gate"])
            self.assertEqual(order, ["pull False", "new password", "push True", "disk", "push True", "push True"])


class TestWords(unittest.TestCase):
    def test_how_old(self):
        self.assertEqual([spare.heard(1000, 1000 + s) for s in (0, 90, 600, 7300, 200000)],
                         ["0 s ago", "90 s ago", "10 min ago", "2 h ago", "2 days ago"])
        self.assertEqual(spare.heard(0), "never")
        self.assertEqual(spare.said({"sent": 990}, 1000), ("", "network data sent 10 s ago"))
        self.assertEqual(spare.said({"none": True}, 1000), ("warn", "not set up yet"))
        self.assertEqual(spare.said({"why": "it does not answer", "sent": 400}, 1000),
                         ("warn", "it does not answer: network data sent 10 min ago"))
        self.assertEqual(spare.said({"why": "it does not answer"}, 1000)[0], "bad")
        older = spare.behind("2.9.0", "2.10.0")
        self.assertEqual(spare.said({"sent": 990, "behind": older}, 1000),
                         ("warn", "Kiwi Server 2.9.0, the control node 2.10.0: network data sent 10 s ago"))
        self.assertEqual([spare.behind(*x) for x in (("2.10.0", "2.10.0"), ("2.11.0", "2.10.0"), ("", "2.10.0"), (None, "2.10.0"))], [""] * 4)

    def test_controllers_offers_it_where_a_machine_can_be_it(self):
        self.assertEqual(ui.spare_parts(None), [])
        self.assertEqual(ui.spare_parts({"machine": "", "choices": []}), [])
        form = ui.spare_parts({"machine": "", "choices": ["quince"]})[-1]
        self.assertEqual((form["do"], form["fields"][0]["options"]), ("spare-set", [("", "None"), ("quince", "quince")]))
        group, form = ui.spare_parts({"machine": "quince", "choices": ["quince"], "words": "network data sent 10 s ago", "url": "https://control-spare.kiwi"})
        self.assertEqual((group["rows"][0]["title"], form["fields"][0]["value"]), ("quince", "quince"))
        self.assertEqual([b["do"] for b in group["rows"][0]["buttons"]], ["https://control-spare.kiwi"])
        group = ui.spare_parts({"machine": "quince", "choices": ["quince"], "behind": "2.9.0, the control node 2.10.0"})[0]
        self.assertEqual([(b["label"], b["do"]) for b in group["rows"][0]["buttons"]], [("Apply", "apply:quince")])


class TestNetwork(Net):
    """Names, records, certificate and the agents' ways; with a control-spare part (kiwi-modules 1.0.0 of it)."""

    def setUp(self):
        super().setUp()
        if spare.MODULE not in self.ms.modules:
            self.skipTest("the vendored modules have no control-spare yet")

    def with_spare(self, **more):
        return self.net(quince={"role": "node", "network": {"dhcp": False, "address": "192.168.1.40/24"},
                                "node": self.node("10.8.0.40", "control-spare")}, **more)

    def test_the_records_lead_to_the_control_node_and_the_spare_is_ready_for_the_name(self):
        f = self.with_spare()
        names.assign(f, self.ms)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        r.scan()
        where = {}
        for ip, name in r._records:
            where.setdefault(name, set()).add(ip)
        self.assertEqual(where["control.kiwi"], {"10.8.0.30"})
        self.assertEqual(where["control-spare.kiwi"], {"10.8.0.40"})
        self.assertIn("control.kiwi", r._names[f.hosts["quince"].hostname])
        self.assertEqual(spare.url(f, self.ms), "https://control-spare.kiwi")

    def test_its_unit_names_the_release_of_the_control_node(self):
        """It opens the control node's data at a takeover: the major tag moved with its machine's weekly update, and it ran
        another release. A newer release alone is no change of the network, as for the control node's machine."""
        f, prints = self.with_spare(), []
        for release, updating in ((VERSION, False), (VERSION, True), ("2.9999.0", False)):
            r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
            r.updating = updating
            with mock.patch.object(cli, "VERSION", release), mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "papaya"}):
                script = r.script(f.hosts["quince"])[0]
            text = script.decode() if isinstance(script, bytes) else script
            self.assertEqual(set(re.findall(r"kiwi-server-control:[0-9.]+", text)), {"kiwi-server-control:" + release}, updating)
            prints.append(rolesmod.data_print_of(script))
        self.assertEqual(len(set(prints)), 1)
        self.assertTrue(prints[0])

    def test_an_image_somebody_set_stays(self):
        f = self.net(quince={"role": "node", "network": {"dhcp": False, "address": "192.168.1.40/24"},
                             "node": self.node("10.8.0.40", "control-spare", **{"control-spare": {"image": "registry.example.net/control:mine"}})})
        script = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms).script(f.hosts["quince"])[0]
        self.assertIn("registry.example.net/control:mine", script.decode() if isinstance(script, bytes) else script)

    def test_an_agent_asks_the_spare_after_the_control_node(self):
        f = self.with_spare()
        self.assertEqual(agent.addresses(f), ["192.168.1.30", "10.8.0.30", "192.168.1.40", "10.8.0.40"])
        self.assertEqual(agent.addresses(f, f.hosts["papaya"]), ["192.168.1.40", "10.8.0.40"])
        self.assertEqual(agent.addresses(f, f.hosts["quince"]), ["192.168.1.30", "10.8.0.30", "192.168.1.40", "10.8.0.40"])
        self.assertEqual(agent.addresses(self.net()), ["192.168.1.30", "10.8.0.30"])

    def test_one_spare_and_never_without_a_control_node(self):
        f = self.with_spare(fig={"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.50", "control-spare")})
        with self.assertRaisesRegex(KiwiError, "quince and fig are spare control nodes"):
            names.assign(f, self.ms)
        f = self.with_spare(papaya={"modules": ["vpn-client", "reverse-proxy"]})
        with self.assertRaisesRegex(KiwiError, "no machine is the control node"):
            names.assign(f, self.ms)

    def test_choosing_it_changes_two_lists_of_modules(self):
        f = self.with_spare(fig={"role": "node", "network": {"dhcp": True}, "node": self.node("10.8.0.50")})
        self.assertEqual(spare.candidates(f, self.roles), ["quince", "fig"])
        data = spare.chosen(f.raw, f, "fig")
        self.assertIn("control-spare", data["hosts"]["fig"]["node"]["modules"])
        self.assertNotIn("control-spare", data["hosts"]["quince"]["node"]["modules"])
        self.assertNotIn("control-spare", f.raw["hosts"]["fig"]["node"]["modules"])           # (a copy)
        self.assertEqual(spare.chosen(f.raw, f, "quince"), f.raw)

    @unittest.skipUnless(have("age"), "age not installed")
    def test_the_control_nodes_own_command_brings_it_over_ssh(self):
        """`control spare-send`, as the control node runs it each minute, with a stand-in for ssh that runs the script here."""
        import io
        from contextlib import redirect_stdout
        there, work, bin_ = (os.path.join(self.tmp, x) for x in ("docker", "work", "bin"))
        f = self.net(quince={"role": "node", "network": {"dhcp": False, "address": "192.168.1.40/24"},
                             "node": self.node("10.8.0.40", "control-spare", docker_dir=there)})
        for name, text in (("ssh", '#!/bin/bash\neval "${@: -1}"\n'), ("sudo", '#!/bin/bash\nexec "$@"\n')):
            write(os.path.join(bin_, name), text)
            os.chmod(os.path.join(bin_, name), 0o755)
        node = os.path.join(self.tmp, "disk")
        _key, public = storemod.keygen(False)
        write(os.path.join(node, "secrets.recipients"), "# store: 0123456789abcdef\n# control (the network password)\n%s\n" % public)
        for name in ("secrets.age", "fleet.yaml.age", "control/salt"):
            write(os.path.join(node, name), "x")
        spare.stage(node, work)

        def asked():
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"PATH": bin_ + ":" + os.environ["PATH"]}), redirect_stdout(out):
                self.assertEqual(cli.main(["control", "spare-send", f.path, "--dir", work, "--ssh", "core@quince"]) or 0, 0)
            return json.loads(out.getvalue())
        self.assertEqual(asked(), {"machine": "quince", "did": "none"})
        os.makedirs(os.path.join(there, "kn-control"))
        self.assertEqual(asked(), {"machine": "quince", "did": "sent"})
        self.assertEqual(asked(), {"machine": "quince", "did": "kept"})
        got = spare.received(os.path.join(there, "kn-control"))
        self.assertEqual((got["control"], got["url"], got["wrong"]), ("papaya", "https://control.kiwi", ""))

    def test_the_command_line_sets_it_and_takes_it_away(self):
        import io
        from contextlib import redirect_stdout
        f = self.net()

        def asked(*argv):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = cli.main(["control", "spare", f.path] + list(argv) + ["--porcelain"])
            self.assertEqual(rc or 0, 0)
            return json.loads(out.getvalue())
        self.assertEqual(asked(), {"machine": "", "choices": ["quince"]})
        self.assertEqual(asked("quince")["machine"], "quince")
        self.assertEqual(asked()["machine"], "quince")
        self.assertIn("control-spare", util.read_text(f.path))
        self.assertEqual(asked("off")["machine"], "")
        self.assertNotIn("control-spare", util.read_text(f.path))
        for wrong in ("papaya", "gate", "nobody"):
            self.assertNotEqual(cli.main(["control", "spare", f.path, wrong]) or 0, 0, wrong)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestControlPage(StoreBase):
    """The control node's own page and API: which machine is the spare."""
    page, call, network, fleet_file = (getattr(test_api_link.TestLinkApi, n) for n in ("page", "call", "network", "fleet_file"))

    def setUp(self):
        if spare.MODULE not in modmod.discover().modules:
            self.skipTest("the vendored modules have no control-spare yet")
        super().setUp()
        from kiwiserver import web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", test_api_link.KIWI.replace("['desktop']", "['desktop'], ['control']")])
        _server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url, self.cookie = "http://127.0.0.1:%d" % port, ""
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_UI": "shared"}))

    def test_it_is_chosen_on_the_page_and_over_the_api(self):
        self.network(dict(test_api_link.WITH_MASTER, **{"nodes.1.name": "quince", "nodes.1.preset": "cloud", "nodes.1.address": "192.168.1.31"}))
        status, got, _h = self.call("GET", "/api/spare")
        self.assertEqual((status, got["machine"], got["spare"], got["choices"]), (200, "", False, []))
        self.assertNotIn("Spare control node", self.page("/controllers")[1])       # (no machine is the control node: it has no spare)
        data = self.fleet_file()
        data["hosts"]["papaya"].setdefault("node", {})["modules"] = ["vpn-client", "reverse-proxy", "control"]
        util.write_text(os.path.realpath(self.c.fleet_path), yaml.safe_dump(data))
        self.c.fleet_info(fresh=True)
        self.assertEqual(self.call("GET", "/api/spare")[1]["choices"], ["quince"])
        name = "quince"
        self.assertEqual(self.call("GET", "/api/spare", token="")[0], 401)
        self.assertEqual(self.call("POST", "/api/spare", {"machine": name}, token="")[0], 401)
        self.assertEqual(self.call("POST", "/api/spare", {})[0], 400)
        self.assertIn("cannot be the spare", self.call("POST", "/api/spare", {"machine": "nobody"})[1]["error"])
        status, page, _c = self.page("/controllers")
        self.assertEqual(status, 200)
        self.assertIn("Spare control node", page)
        self.assertIn("/controllers/spare", page)
        status, got, _h = self.call("POST", "/api/spare", {"machine": name})
        self.assertEqual((status, got.get("machine")), (200, name), got)
        self.assertTrue(got["job"])
        self.assertIn("control-spare", self.fleet_file()["hosts"][name]["node"]["modules"])
        self.assertIn("the spare control node is " + name, [e["what"] for e in self.c.audit_tail(10)])
        self.assertIn("no network data sent yet", self.page("/controllers")[1])
        # the same again changes nothing and starts no job. (With a spare a node answers once it looked whether it was
        # replaced: a running one did at its start, Control.spare_loop, which does not run here)
        self.c._looked = True
        got = self.call("POST", "/api/spare", {"machine": name})[1]
        self.assertIsNone(got.get("job", got))


@unittest.skipUnless(_have_web(), "fastapi or uvicorn not installed")
class TestPage(unittest.TestCase):
    def setUp(self):
        import tempfile
        from kiwiserver import spareweb
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        _server, self.port = serve_app(self, spareweb.make_app(os.path.join(self.tmp, "fleet.yaml"), clock=lambda: 5000.0), log_level="error")

    def ask(self, method, path, body=None, **head):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body, head)
        self.addCleanup(c.close)
        r = c.getresponse()
        return r.status, r.read().decode()

    def received(self, at=4990, digest=None, mark=""):
        files = {n: b"x" for n in spare.NEEDED}
        files["secrets.recipients"] = b"# control (the network password)\nage1x\n"
        files["SUMS"] = spare._sums(files)
        import hashlib
        d = hashlib.sha256(files["SUMS"]).hexdigest()
        for n, data in files.items():
            os.makedirs(os.path.dirname(os.path.join(self.tmp, "spare", d, n)), exist_ok=True)
            util.write_bytes(os.path.join(self.tmp, "spare", d, n), data)
        write(os.path.join(self.tmp, "spare", "now"), d + "\n")
        write(os.path.join(self.tmp, "spare", "about.json"), json.dumps(
            {"control": "papaya", "url": "https://control.kiwi", "page": "https://control-spare.kiwi", "digest": digest or d, "at": at, "spare": "quince", "shape": mark}))
        return d

    def test_it_says_whose_spare_it_is_and_how_old_its_data_is(self):
        status, text = self.ask("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Waiting for the control node", text)
        self.received()
        _status, text = self.ask("GET", "/")
        self.assertIn("of papaya", text)
        self.assertIn("10 s ago", text)
        copy_at = lambda: json.loads(self.ask("GET", "/api/spare")[1])["copy_at"]       # noqa: E731
        self.assertEqual(copy_at(), 4990)
        self.received(at=4000)
        self.assertIn('<td class="warn">16 min ago', self.ask("GET", "/")[1])
        self.assertEqual(copy_at(), 4000)
        # its time is the network's: the spare's container runs in UTC, and the network's file is closed there
        path = os.path.join(self.tmp, "spare", "about.json")
        about = json.loads(util.read_text(path))
        for release, words in (("2.999.0", "%s, the control node 2.999.0" % VERSION), (VERSION, None)):     # it was updated alone
            write(path, json.dumps(dict(about, release=release)))
            (self.assertIn if words else self.assertNotIn)(words or "Kiwi Server</td>", self.ask("GET", "/")[1])
        for zone, when in (("Pacific/Auckland", "01 Jan 13:06"), ("Nowhere/None", None)):
            write(path, json.dumps(dict(about, timezone=zone)))
            text = self.ask("GET", "/")[1]
            self.assertIn("as of %s" % (when or ""), text)
        # a word about another state than the one here is no word about this one
        self.received(digest="0" * 64)
        self.assertIsNone(copy_at())
        d = self.received()
        write(os.path.join(self.tmp, "spare", d, "secrets.age"), "y")
        text = self.ask("GET", "/")[1]
        self.assertIn("secrets.age is damaged", text)
        self.assertIn("sent again within a minute", text)
        self.assertIsNone(copy_at())
        # a copy that a newer release wrote in a form this one does not read (shape.py) is none to take over with either
        self.received(mark="%d 2.999.0" % (shape.SHAPE + 1))
        text = self.ask("GET", "/")[1]
        self.assertIn("kiwi-server 2.999.0 wrote it", text)
        self.assertNotIn("sent again within a minute", text)
        self.assertIsNone(copy_at())
        self.received(mark="%d 2.999.0" % shape.SHAPE)
        self.assertEqual(copy_at(), 4990)

    def test_it_is_not_the_control_node(self):
        for method, path in (("POST", "/api/report"), ("GET", "/api/pieces/role"), ("POST", "/api/client-report")):
            self.assertEqual(self.ask(method, path)[0], 421, path)
        for method, path in (("GET", "/api/status"), ("GET", "/api/ca"), ("POST", "/login")):
            self.assertEqual(self.ask(method, path)[0], 409, path)
        self.assertEqual(json.loads(self.ask("GET", "/healthz")[1])["spare"], True)
        self.assertEqual(self.ask("GET", "/machines")[0], 303)
        for path in ("/", "/machines"):                         # a program that only shows its token is no browser
            self.assertEqual(self.ask("GET", path, Authorization="Bearer x")[0], 409, path)


if __name__ == "__main__":
    unittest.main()
