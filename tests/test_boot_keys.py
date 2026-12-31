"""The controllers' SSH keys in the boot systems (docs/design/unlock-kit.md, backlog 711): written behind the change, machine by machine,
as soon as each answers. One that is off is no failure, and a key that went is named with the machines that still have it."""
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_api_node_writes  # noqa: E402
import test_app_changes  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
from kiwiserver import auditwords, bootrelay, cli, config, control, controlsync, remote, timeline, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEYS = ["ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + bytes([n]) * 32).decode() for n in (1, 2)]


class Net(tk.Base):
    HOSTS = ("damson", "lime", "quince")

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {n: {} for n in self.HOSTS}})
        self.enterContext(mock.patch.object(cli, "boot_systems", lambda fleet, names=(): [fleet.hosts[n] for n in names or self.HOSTS if n in fleet.hosts]))

    def has(self, *names, keys=()):
        """What these machines' boot systems have, as _initramfs_ssh writes it down."""
        got = unlock._json_at(self.f, unlock.CONTROLLER_KEYS_IN)
        got.update({n: sorted(unlock.key_print(k) for k in keys) for n in names})
        util.write_text(self.f.resolve_path(unlock.CONTROLLER_KEYS_IN), json.dumps(got))


class Node(Net):
    def setUp(self):
        super().setUp()
        self.now, self.states, self.started = 1_800_000_000.0, {}, []
        self.node()

    def node(self):
        """The control node, started anew: only what is on the disk is left."""
        self.c = c = control.Control(self.f.path, kiwi_cmd=["true"], clock=lambda: self.now, run_dir=self.tmp + "/ram")
        c.locked = c._pushed = lambda: False
        c._sync_store = c._allow_soon = lambda: None
        c.controllers = lambda: [("pixel", "k"), ("tablet", "k")]
        c.own_device = lambda n: {"name": "annas-phone"} if n == "pixel" else None
        c.status = lambda: {"hosts": [{"host": n, "state": self.states.get(n, "ok")} for n in self.HOSTS]}
        c.start = lambda action, hosts=(), **kw: self.started.append((action, list(hosts), kw.get("user"))) or "j%d" % len(self.started)
        c.job = lambda jid: {"state": self.job} if self.job else None
        self.job = None

    def tick(self, later=60):
        self.now += later
        self.started.clear()
        self.c.boot_keys_tick()
        return [h for _a, hosts, _u in self.started for h in hosts]

    def said(self):
        return [e["what"] for e in reversed(self.c.audit_tail(30))]


class TestControllersApi(test_api_node_writes.NodeApi):
    def setUp(self):
        super().setUp()
        self.f = config.Fleet.load(self.c.fleet_path)
        self.names = sorted(self.f.hosts)
        self.enterContext(mock.patch.object(cli, "boot_systems", lambda fleet: [fleet.hosts[n] for n in reversed(self.names)]))

    def test_removed_controllers_and_the_machines_that_still_have_their_keys(self):
        f = self.f
        unlock.set_controller_key(f, "tablet", KEYS[0])
        unlock.set_controller_key(f, "pixel", KEYS[1])
        has = {n: [unlock.key_print(KEYS[0])] for n in self.names}
        has[self.names[0]].append(unlock.key_print(KEYS[1]))
        unlock._keep_json(f, unlock.CONTROLLER_KEYS_IN, has)
        unlock.set_controller_key(f, "tablet", None)
        unlock.set_controller_key(f, "pixel", None, device="annas-phone")
        status, got = self.call("GET", "/api/controllers")
        self.assertEqual(status, 200)
        self.assertEqual(got["unlock_keys_left"], [{"controller": "pixel", "machines": self.names[:1]},
                                                   {"controller": "tablet", "machines": self.names}])
        # Reading the list leaves the notices for Activity. Naming a machine there does not clear it here.
        self.assertEqual(unlock.boot_keys_named(f, self.names), [("pixel", self.names[0])] + [("tablet", n) for n in self.names])
        self.assertEqual(self.call("GET", "/api/controllers")[1]["unlock_keys_left"], got["unlock_keys_left"])

    def test_the_last_key_is_out_before_the_next_look(self):
        f, machine = self.f, self.names[0]
        unlock.set_controller_key(f, "pixel", KEYS[0])
        unlock.set_controller_key(f, "tablet", KEYS[1])
        unlock._keep_json(f, unlock.CONTROLLER_KEYS_IN, {machine: [unlock.key_print(k) for k in KEYS]})
        unlock.set_controller_key(f, "pixel", None)
        self.assertEqual(unlock.boot_keys_named(f, self.names), [("pixel", machine)])
        unlock._keep_json(f, unlock.CONTROLLER_KEYS_IN, {machine: [unlock.key_print(KEYS[1])]})
        # The tablet only replaced its key. It is still a controller.
        unlock.set_controller_key(f, "tablet", KEYS[1][:-4] + "AAAA")
        status, got = self.call("GET", "/api/controllers")
        self.assertEqual(status, 200)
        self.assertEqual(got["unlock_keys_left"], [])
        self.assertEqual(unlock.boot_keys_out(f), [("pixel", machine)])


class TestAsSoonAsItAnswers(Node):
    def test_a_missing_record_does_not_confirm_a_key_is_gone(self):
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has("lime", keys=KEYS[:1])
        self.states = {"lime": "down"}
        self.assertEqual(self.c.set_unlock_key("pixel", None), ["lime"])
        unlock._keep_json(self.f, unlock.CONTROLLER_KEYS_IN, {})
        self.assertEqual(unlock.boot_keys_out(self.f), [])
        self.has("lime")
        self.assertEqual(unlock.boot_keys_out(self.f), [("pixel", "lime")])

    def test_a_key_that_comes_is_written_machine_by_machine_and_later_where_one_is_off(self):
        self.has(*self.HOSTS)
        self.states = {"lime": "down", "quince": "asleep"}
        self.assertEqual(self.c.set_unlock_key("pixel", KEYS[0]), [])
        self.assertEqual(self.started, [])                              # the answer waits for no job, and none runs behind it at once
        self.assertEqual(self.tick(10), [])
        self.assertEqual(self.tick(30), ["damson"])
        self.assertEqual(self.started, [("boot-keys", ["damson"], "control")])
        self.job = "running"
        self.states = {}
        self.assertEqual(self.tick(), [])                               # one at a time: what asks for the node gets it in between
        self.job = "ok"
        self.has("damson", keys=KEYS[:1])
        self.states = {"lime": "down", "quince": "asleep"}
        self.assertEqual(self.tick(86400), [])                          # nobody is asked who is away
        self.node()                                                     # (a restart forgets nothing)
        self.states = {"lime": "warn", "quince": "asleep"}
        self.assertEqual(self.tick(), ["lime"])
        self.has("lime", "quince", keys=KEYS[:1])                       # (its own apply wrote it meanwhile)
        self.assertEqual(self.tick(86400), [])

    def test_a_key_that_went_is_first_and_named_until_it_is_out(self):
        self.has(*self.HOSTS)
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has("lime", "quince", keys=KEYS[:1])
        self.states = {"lime": "down", "quince": "down"}
        self.c.set_unlock_key("tablet", KEYS[1])
        self.assertEqual(self.c.set_unlock_key("pixel", None), ["lime", "quince"])
        self.assertEqual(self.c._boot_key_still(self.f, "annas-phone"), ["lime", "quince"])         # by its device too
        self.assertEqual(self.c._boot_key_still(self.f, "tablet"), [])
        self.node()
        self.states = {"quince": "down"}
        self.assertEqual(self.tick(), ["lime"])                         # before damson, which only lacks one
        self.has("lime", keys=KEYS[1:])
        self.assertEqual(self.tick(), ["damson"])
        self.assertIn("the unlock key of pixel is out of lime's boot system", self.said())
        self.assertNotIn("the unlock key of pixel is out of quince's boot system", self.said())
        self.has("damson", "quince", keys=KEYS[1:])                     # (quince was installed anew: its boot system never had it)
        self.assertEqual(self.tick(), [])
        self.assertEqual(self.said().count("the unlock key of pixel is out of quince's boot system"), 1)
        self.assertEqual(unlock._json_at(self.f, unlock.CONTROLLER_KEYS_GONE), {})
        self.tick()
        self.assertEqual(len([x for x in self.said() if "is out of" in x]), 2)

    def test_nothing_due_is_no_work_until_something_changes(self):
        self.has(*self.HOSTS)
        self.assertEqual(self.tick(), [])
        with mock.patch.object(config.Fleet, "load", side_effect=AssertionError("read again")):
            self.assertEqual(self.tick(), [])
        self.c.set_unlock_key("pixel", KEYS[0])
        self.assertEqual(self.tick(), ["damson"])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.c.set_unlock_key("pixel", None)
        self.has(*self.HOSTS)
        self.assertEqual([self.tick(), self.tick()], [[], []])          # (forgotten with the first, seen as done with the second)
        with mock.patch.object(config.Fleet, "load", side_effect=AssertionError("read again")):
            self.assertEqual(self.tick(), [])

    def test_who_answers_is_not_named(self):
        """Its key is out within minutes: only a machine that is away is worth a word."""
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.assertEqual(self.c.set_unlock_key("pixel", None), [])

    def test_one_that_goes_away_after_the_removal_is_named_then(self):
        """Everybody answered when the phone was removed: nobody was named. One went off before its job began."""
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.assertEqual(self.c.set_unlock_key("pixel", None), [])
        self.states = {"lime": "down"}
        self.assertEqual(self.tick(10), [])
        self.assertEqual([x for x in self.said() if "boot system" in x], ["the unlock key of pixel is still in lime's boot system"])
        self.tick(60)
        self.has("damson", "quince")
        self.states = {}
        self.assertEqual(self.tick(), ["lime"])
        self.has("lime")
        self.tick()
        self.assertEqual([x for x in self.said() if "boot system" in x],
                         ["the unlock key of pixel is %s lime's boot system" % x for x in ("still in", "out of")])

    def test_one_whose_job_ended_without_writing_it_is_named_too(self):
        """It answered at the last look and not to the job, or its boot system was not made."""
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has("damson", "lime")
        self.has("quince", keys=KEYS[:1])
        self.c.set_unlock_key("pixel", None)
        self.assertEqual(self.tick(), ["quince"])
        self.job = "running"
        self.tick()
        self.assertEqual([x for x in self.said() if "still in" in x], [])
        self.job = "failed"
        self.tick()
        self.tick()
        self.assertEqual([x for x in self.said() if "still in" in x], ["the unlock key of pixel is still in quince's boot system"])

    def test_nobody_is_named_before_the_first_look_nor_for_a_key_that_was_replaced(self):
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.c.set_unlock_key("pixel", KEYS[1])         # (a new one of a controller that stays)
        self.states = {"lime": "down"}
        self.tick()
        self.c.set_unlock_key("pixel", None)
        self.node()
        self.c.status = lambda: None
        said = len(self.said())
        self.tick()
        self.assertEqual([x for x in self.said()[said:] if "still in" in x], [])

    def test_a_key_that_comes_back_leaves_nothing_behind(self):
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.states = {"lime": "down"}
        self.assertEqual(self.c.set_unlock_key("pixel", None), ["lime"])
        self.c.set_unlock_key("tablet", KEYS[0])
        self.assertEqual(unlock._json_at(self.f, unlock.CONTROLLER_KEYS_GONE), {})
        self.assertEqual(self.tick(), [])
        with mock.patch.object(config.Fleet, "load", side_effect=AssertionError("read again")):
            self.assertEqual(self.tick(), [])

    def test_a_machine_that_left_the_network_is_forgotten(self):
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.states = {"lime": "down"}
        self.assertEqual(self.c.set_unlock_key("pixel", None), ["lime"])
        self.has("damson", "quince")
        util.write_text(self.f.path, cli.file_without(self.f, "lime", {}, self.roles))
        self.assertEqual(self.tick(), [])
        self.assertEqual((unlock._json_at(self.f, unlock.CONTROLLER_KEYS_GONE), [x for x in self.said() if "is out of" in x]), ({}, []))

    def test_one_that_fails_is_tried_later_and_later(self):
        self.has(*self.HOSTS)
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has("lime", "quince", keys=KEYS[:1])
        self.assertEqual([self.tick(), self.tick(), self.tick(1800), self.tick(1800), self.tick(1800)], [["damson"], [], ["damson"], [], ["damson"]])
        self.states = {"damson": "down"}
        self.assertEqual(self.tick(), [])
        self.states = {}
        self.assertEqual(self.tick(), ["damson"])                       # back: at once
        self.c.set_unlock_key("tablet", KEYS[1])
        self.assertEqual(self.tick(), ["damson"])                       # another key: at once

    def test_the_job_holds_only_its_machine(self):
        self.assertEqual(self.c._machines_of({"action": "boot-keys", "hosts": ["lime"]}), {"lime"})
        self.assertEqual(control.Control.argv(self.c, "boot-keys", ["lime"])[-3:], [self.f.path, "lime", "--boot-keys"])
        self.assertEqual(control.not_taken("boot-keys", ["lime"]), "")

    def test_a_restored_network_waits_until_it_is_published(self):
        self.has(*self.HOSTS)
        self.c.set_unlock_key("pixel", KEYS[0])
        self.c.restored = lambda: {"at": 1}
        self.assertEqual(self.tick(), [])


class TestWhatIsSaid(Node):
    """A removed controller, and the device it was."""

    def setUp(self):
        super().setUp()
        self.c.set_unlock_key("pixel", KEYS[0])
        self.has(*self.HOSTS, keys=KEYS[:1])
        self.states = {"lime": "down"}
        self.c.store = mock.Mock(ways=lambda: [("pixel", "k")], dir=os.path.dirname(self.f.path))     # (a network with one password)
        self.c._for_the_keys_now = self.c._whose_put = lambda *a: None
        self.c.controller_kinds, self.c._whose = dict, lambda: None

    def shown(self, start):
        return next(timeline._logged(e) for e in self.c.audit_tail(20) if e["what"].startswith(start))

    def test_a_removed_controller(self):
        self.assertEqual(self.c.remove("pixel", "tablet"), "Its key is still in lime's boot system")
        self.assertEqual(self.started, [])
        row = json.dumps(self.shown("removed controller"))
        self.assertIn("Controller pixel removed", row)
        self.assertIn("Its key is still in lime's boot system", row)

    def test_a_removed_device(self):
        self.c.remove("pixel", "tablet")
        self.c.devices = lambda: {"annas-phone": {}}
        self.c.save_fleet = lambda: None
        self.assertEqual(self.c.remove_device("annas-phone", "tablet"), "Its key is still in lime's boot system.")
        row = json.dumps(self.shown("removed the device"))
        self.assertIn("Device annas-phone removed", row)
        self.assertIn("Its key is still in lime's boot system", row)
        self.states = {}
        self.assertEqual(self.c.remove_device("annas-phone", "tablet"), "")

    def test_a_device_whose_machine_went_away_after_its_controller_was_removed(self):
        self.states = {}
        self.assertEqual(self.c.remove("pixel", "tablet"), "")
        self.states = {"lime": "down"}
        self.c.devices = lambda: {"annas-phone": {}}
        self.c.save_fleet = lambda: None
        self.assertEqual(self.c.remove_device("annas-phone", "tablet"), "Its key is still in lime's boot system.")
        self.states = {}
        self.has(*self.HOSTS)
        self.tick()
        self.assertIn("the unlock key of pixel is out of lime's boot system", self.said())

    def test_what_activity_says(self):
        for what, title, line in (
                ("removed controller pixel: its key is still in the boot systems of lime, quince; it gets nothing new; what it saw before it knows",
                 "Controller pixel removed", "Its key is still in the boot systems of lime, quince"),
                ("removed controller pixel: it gets nothing new; what it saw before it knows", "Controller pixel removed", ""),
                ("removed the device annas-phone: its key is still in lime's boot system", "Device annas-phone removed", "Its key is still in lime's boot system"),
                ("removed the device annas-phone", "Device annas-phone removed", ""),
                ("the unlock key of pixel is still in lime's boot system", "Unlock key remains", "Of pixel, still in lime's boot system"),
                ("the unlock key of pixel is out of lime's boot system", "Unlock key gone", "Of pixel, from lime's boot system")):
            with self.subTest(what=what):
                got = auditwords.said({"what": what})
                self.assertEqual((got["title"], got["line"]), (title, line))

    def test_the_command_says_the_control_nodes_warning(self):
        err = io.StringIO()
        api = mock.Mock(**{"call.return_value": (200, {"removed": "pixel", "controllers": [], "warning": "Its key is still in lime's boot system."})})
        with mock.patch.object(controlsync, "api_for", return_value=(api, "key")), contextlib.redirect_stderr(err):
            self.assertEqual(controlsync.controllers_api("/n", remove="pixel"), [])
        self.assertIn("warning: Its key is still in lime's boot system.", err.getvalue())

    def test_the_app_shows_it_whatever_line_comes_after_it(self):
        toasts, answer = [], {}
        dlg = mock.Mock(connect=lambda what, then: answer.update(then=then))
        ns = {"Adw": mock.Mock(AlertDialog=lambda **kw: dlg), "GLib": mock.Mock(idle_add=lambda f, *a: f(*a)), "json": json, "os": os,
              "threading": mock.Mock(Thread=lambda target, daemon: mock.Mock(start=target)),
              "run_cli": lambda *a, **kw: (0, '{"controllers": []}', "warning: Its key is still in lime's boot system.\n:: the control node is at 192.0.2.1\n")}
        win = mock.Mock(toast=lambda *a: toasts.append(a), _controllers=None, _admins=None, current_scope="x")
        win.doc.path = self.f.path
        with mock.patch.object(controlsync, "folder_too", lambda d: ""):
            test_app_changes.window_part("ask_remove_controller", ns)(win, "pixel")
            answer["then"](dlg, "remove")
        self.assertIn(("Its key is still in lime's boot system.", "warn"), toasts)

    def test_the_words(self):
        self.assertEqual([unlock.still_in(x) for x in ([], ["a"], ["a", "b"])],
                         ["", "Its key is still in a's boot system", "Its key is still in the boot systems of a, b"])


class TestTheCommand(Net):
    """`unlock NETWORK [MACHINE…] --boot-keys`: who does not answer is left out, and only a boot system that was not made is a failure."""

    def test_one_that_was_being_made_is_looked_at_again(self):
        """Its keys on record are the ones of now, and only a look says that its Boot SSH is there: an update restarts it from then on."""
        key = unlock.CONTROLLER_KEYS
        util.write_text(self.f.resolve_path(key), json.dumps({"pixel": KEYS[0]}))
        self.has(*self.HOSTS, keys=KEYS[:1])
        for word, due in (("there", False), ("gone", True), ("try", True), ("install", True), ("keys", True), ("replace", False)):
            unlock._boot_ssh_is(self.f.hosts["lime"], word)
            self.assertEqual(unlock.boot_keys_left(self.f, self.HOSTS), {"lime": {"go": [], "come": []}} if due else {}, word)

    def run_it(self, *names, waits=(), **why):
        wrote, out = [], io.StringIO()

        def write(h, tgt, servers=None, images=None, only_keys=False):
            self.assertTrue(only_keys)
            if h.name in why:
                raise why[h.name]
            wrote.append(h.name)
        with mock.patch.object(unlock, "_initramfs_ssh", write), mock.patch.object(remote, "reach", lambda h, ssh=None: h.name), \
                mock.patch.object(unlock, "waiting_place", lambda h, **k: ("192.168.2.9", 2222, None) if h.name in waits else None), \
                mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1"), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(["unlock", self.f.path, *names, "--boot-keys"])
        return rc, wrote, out.getvalue()

    def test_the_command_does_not_claim_staged_keys_or_turn_boot_ssh_back_on(self):
        with mock.patch.object(unlock, "install_ssh", side_effect=lambda h: h.name != "lime"):
            with mock.patch.object(unlock, "_initramfs_ssh") as put, mock.patch.object(remote, "reach", return_value="t"), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                put.side_effect = lambda h, *a, **k: setattr(h, "boot_ssh_next", "keys")
                cli.main(["unlock", self.f.path, "lime", "quince", "--boot-keys"])
            self.assertEqual([c.args[0].name for c in put.call_args_list], ["quince"])
            self.assertNotIn("has the SSH keys of now", out.getvalue())
            self.assertIn("restart", out.getvalue())

    def test_off_or_waiting_at_boot_is_no_failure(self):
        rc, wrote, out = self.run_it(waits=["quince"], lime=remote.Unreachable("lime: timed out"), quince=KiwiError("the machine is waiting"))
        self.assertEqual((rc or 0, wrote), (0, ["damson"]), out)
        for n in ("lime", "quince"):
            self.assertIn("%s does not answer: its boot system gets the SSH keys when it is back" % n, out)

    def test_a_boot_system_that_was_not_made_is(self):
        rc, wrote, out = self.run_it("damson", "lime", lime=KiwiError("update-initramfs failed"))
        self.assertEqual((rc, wrote), (1, ["damson"]), out)
        self.assertIn("failed: lime", out)


class TestTheRecords(tk.Base):
    """Each record has every machine's part in one file, and the jobs of several machines run side by side."""

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {n: {} for n in ("damson", "lime", "quince")}})
        self.wrote, self.asked = {}, threading.Barrier(1)
        for p in (mock.patch.object(unlock, "debian_like", lambda h: False), mock.patch.object(unlock, "takes_password", lambda h: True),
                  mock.patch.object(unlock, "authorized_line", lambda h: "ssh-ed25519 AAAAnetwork"), mock.patch.object(bootrelay, "boot_targets", lambda h: []),
                  mock.patch.object(bootrelay, "coreos_part", lambda h, relay: ("", "")), mock.patch.object(bootrelay, "took", lambda *a: None),
                  mock.patch.object(remote, "addresses", lambda h: ["192.0.2.%d" % (10 + list(self.f.hosts).index(h.name))]),
                  mock.patch.object(remote, "run", self.machine)):
            self.enterContext(p)

    def machine(self, tgt, script, keys=b"", **kw):
        self.wrote[tgt] = keys.decode() or self.wrote.get(tgt, "")
        self.asked.wait(10)                         # (every boot system is made: now all of them are written down at once)
        return b"ssh-ed25519 AAAAof%s\ndropbear 2024.86\n" % tgt.encode()

    def slow(self, name, on=unlock):
        """What is read here is written back only a while later."""
        real = getattr(on, name)

        def late(*a, **kw):
            got = real(*a, **kw)
            time.sleep(0.05)
            return got
        self.enterContext(mock.patch.object(on, name, late))

    def test_two_jobs_at_once_keep_each_others_part(self):
        unlock.set_controller_key(self.f, "pixel", KEYS[0])
        self.slow("_json_at")
        self.slow("named", bootrelay)
        self.asked = threading.Barrier(3)
        jobs = [threading.Thread(target=unlock._initramfs_ssh, args=(h, n)) for n, h in self.f.hosts.items()]
        for t in jobs:
            t.start()
        for t in jobs:
            t.join(20)
        mine = [unlock.key_print(KEYS[0])]
        self.assertEqual(unlock._json_at(self.f, unlock.CONTROLLER_KEYS_IN), dict.fromkeys(self.f.hosts, mine))
        self.assertEqual(unlock._json_at(self.f, unlock.BOOT_DROPBEAR), dict.fromkeys(self.f.hosts, "2024.86"))
        known = util.read_text(self.f.resolve_path("secrets/known_hosts.initramfs"))
        self.assertEqual([n for n in self.f.hosts if "AAAAof%s\n" % n not in known], [])

    def test_a_key_that_goes_while_the_boot_system_is_made_is_on_record_as_written(self):
        """And one that goes between two looks at the keys: what is sent and what is written down are the same."""
        unlock.set_controller_key(self.f, "pixel", KEYS[0])
        real, looks = unlock.controller_keys, []

        def goes(fleet):
            looks.append(1)
            return real(fleet) if len(looks) == 1 else {}
        with mock.patch.object(unlock, "controller_keys", goes):
            unlock._initramfs_ssh(self.f.hosts["lime"], "lime")
        self.assertIn(KEYS[0], self.wrote["lime"])
        self.assertEqual(unlock._json_at(self.f, unlock.CONTROLLER_KEYS_IN)["lime"], [unlock.key_print(KEYS[0])])

    def test_the_lock_ends_with_a_job_that_is_killed_and_is_never_waited_for_long(self):
        path = os.path.join(os.path.dirname(os.path.abspath(unlock.__file__)), "..")
        job = subprocess.Popen([sys.executable, "-c", "import sys, time; sys.path.insert(0, sys.argv[1])\nfrom kiwiserver import unlock, config\n"
                                "with unlock._recording(config.Fleet.load(sys.argv[2])):\n    print('in', flush=True); time.sleep(60)", path, self.f.path],
                               stdout=subprocess.PIPE, text=True)
        self.addCleanup(job.stdout.close)
        self.addCleanup(job.wait)
        self.addCleanup(job.kill)
        self.assertEqual(job.stdout.readline(), "in\n")
        with mock.patch.object(util, "LOCK_WAIT", 0.3), self.assertRaisesRegex(KiwiError, "another job writes down"):
            unlock.set_controller_key(self.f, "pixel", KEYS[0])
        job.kill()
        job.wait()
        began = time.monotonic()
        self.assertTrue(unlock.set_controller_key(self.f, "pixel", KEYS[0]))
        self.assertLess(time.monotonic() - began, 5)


if __name__ == "__main__":
    unittest.main()
