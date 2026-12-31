"""Opening the control node without a network password, including a restart at every swap step."""
import base64
import concurrent.futures
import contextlib
import errno
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import backup, cli, control, controlsync, copylogin, may, spare, store, storeopen, takeover, util

OLD = "these words open it"
NEW = "a different password"


class Cut(BaseException):
    pass


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class Accounts(tk.StoreBase):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(store.SCRYPT, n=1024))
        self.arm_auto = control.Control.arm_auto
        self.enterContext(mock.patch.object(control.Control, "arm_auto", return_value=None))
        self.enterContext(mock.patch.object(control.Control, "_disk_encrypted", return_value=False))
        self.enterContext(mock.patch.object(util, "swaps_in_clear", return_value=False))
        self.recovery = self.init(combined=store.makes_pq())
        self.c = c = self.node(self.tmp)
        c.set_password(OLD)
        self.keys = {}
        for name in ("pixel", "laptop"):
            self.keys[name], public = store.keygen(c.store.pq())
            c.store.add(name, public)
        self.network = c.store.store_id()
        util.write_bytes(self.f.path + ".age", store.encrypt_bytes(c.store.recipients, util.read_bytes(self.f.path)), 0o600)
        os.remove(self.f.path)
        c.store.lock()
        self.login = c.login(OLD)
        self.assertTrue(self.login)
        c._roles_put({"mira": ["admins"], "anna": ["admins"], "max": ["operators"], "kai": ["viewers"]})
        c.set_person("pixel", "mira")
        c.set_person("laptop", "anna")
        self.assertTrue(c.login_person("mira", groups=["admins"]))
        self.assertTrue(c.try_recovery(self.recovery))

    def node(self, folder):
        c = control.Control(os.path.join(folder, "fleet.yaml"), run_dir=os.path.join(self.tmp, "run-node"))
        c.accounts_answer = c.has_accounts = lambda: True
        c.set_unlock_key = mock.Mock(return_value=[])
        return c

    def request_key(self, c, name="pixel"):
        return storeopen.unwrap(c.open_blob(name), self.keys[name], self.network)

    def test_password_stays_a_password(self):
        c = self.c
        c.renew_open()
        c.lock_store()
        self.assertEqual(c.network_mode(), "password")
        self.assertTrue(c.ready())
        self.assertIsNone(c.open_blob("pixel"))
        self.assertFalse(c.open_with_key("pixel", "0" * 32, "0" * 64))
        self.assertTrue(c.login(OLD))
        self.assertEqual(c.network_mode(), "password")
        self.assertNotIn(storeopen.FILE, c.export()[1])
        self.assertFalse(os.path.exists(c.open_file))

    def test_switch_checks_before_writing(self):
        c = self.c
        before = c.export()
        with mock.patch.object(c, "accounts_answer", return_value=False), self.assertRaisesRegex(util.KiwiError, "Accounts"):
            c.switch_to_accounts()
        with mock.patch.object(c, "accounts_been", return_value=set()), self.assertRaisesRegex(util.KiwiError, "log in"):
            c.switch_to_accounts()
        with mock.patch("kiwiserver.fleetstate.read", return_value={}), self.assertRaisesRegex(util.KiwiError, "recovery"):
            c.switch_to_accounts()
        with mock.patch.object(c, "_open_devices", return_value={}), self.assertRaisesRegex(util.KiwiError, "device"):
            c.switch_to_accounts()
        self.assertEqual(before, c.export())
        c.lock_store()
        with self.assertRaisesRegex(util.KiwiError, "Open"):
            c.switch_to_accounts()

    def test_switch_and_recovery(self):
        c = self.c
        c.answers.ready(self.f)
        held = c.answers.held()
        c.switch_to_accounts()
        self.assertIsNone(c.session(self.login))
        self.assertFalse(os.path.exists(c.salt_file))
        self.assertEqual(c.network_mode(), "accounts")
        self.assertEqual(c.damaged(), [])
        self.assertEqual(util.read_bytes(c._persons_file()), util.read_bytes(c._whose_file()))
        got = copylogin.read(c.store.link)          # the line of the recovery key stays, the password's goes
        self.assertEqual((got["recovery"], got.get("key")), (copylogin.pair(store.copy_key_from(self.recovery))[1], None))
        self.assertEqual(self.node(self.tmp)._key(), c._key())
        c.lock_store()
        self.assertTrue(c.ready())
        self.assertFalse(c.password_shown())
        self.assertIsNone(c.login(OLD))
        self.assertIsNone(c.reset_password(self.recovery, NEW))
        self.assertFalse(c.open_with_recovery(self.keys["pixel"]))
        self.assertTrue(c.locked())
        old = c._control_key()
        self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(c.answers.held(), held)
        with self.assertRaisesRegex(util.KiwiError, "12"):
            c.switch_to_password("short")
        c.switch_to_password(NEW)
        self.assertFalse(os.path.exists(c.open_file))
        got = copylogin.read(c.store.link)          # the recovery key alone fetches no network backup any more
        self.assertEqual((got["key"], got.get("recovery")), (copylogin.pair(store.copy_key_from(self.recovery), NEW)[1], None))
        c.lock_store()
        self.assertEqual(c.network_mode(), "password")
        self.assertIsNone(c.login(OLD))
        self.assertTrue(c.login(NEW))
        self.assertEqual(c.answers.held(), held)

    def test_the_last_admin_device_is_said_and_no_phone_hears_of_it(self):
        """Backlog 718: with it lost only the recovery key opens the closed store. A row on the pages, one a person can mute."""
        from kiwiserver import facts, health
        c = self.c
        self.assertEqual(c.lone_admin_device(), {})             # (one password: it opens the store)
        c.switch_to_accounts()
        self.assertEqual(c.lone_admin_device(), {})             # mira's phone and anna's laptop
        c._roles_put({"mira": ["admins"], "max": ["operators"], "kai": ["viewers"]})
        self.assertEqual(c.lone_admin_device(), {"KIWI_ADMIN_DEVICE": "pixel"})
        c.set_person("laptop", "mira")
        self.assertEqual(c.lone_admin_device(), {})             # a second one of hers
        c.set_person("laptop", "max")
        self.assertEqual(c.lone_admin_device(), {"KIWI_ADMIN_DEVICE": "pixel"})
        c.set_person("pixel", "max")
        self.assertEqual(c.lone_admin_device(), {"KIWI_ADMIN_DEVICE": ""})
        c._roles_put({"mira": ["admins"], "anna": ["admins"]})
        self.assertEqual(c.lone_admin_device(), {})             # another admin exists: an owner's rule
        c.lock_store()
        self.assertEqual(c.lone_admin_device(), {})

        said = lambda **f: facts.assess(dict({"applied": "x", "uptime": 9999}, **f))  # noqa: E731
        plain = [p["key"] for p in said()[1]]
        for name, title in (("pixel", "One admin device"), ("", "No admin device")):
            state, problems, _notes = said(admin_device=name)
            p, = [p for p in problems if p["key"] not in plain]
            self.assertEqual((state, p["level"], p["key"], p["title"], p["text"].startswith(name or "no admin device")),
                             ("warn", "warn", "one-admin-device", title, True))
            _s, problems, notes = facts.assess({"applied": "x", "uptime": 9999, "admin_device": name}, quiet=["one-admin-device"])
            self.assertEqual(([x["key"] for x in problems], [n.quiet for n in notes if n.quiet]), (plain, ["one-admin-device"]))
            events = [health.update(st, [{"name": "papaya", "ok": True, "problems": [p, {"level": "warn", "key": "clock", "text": "its clock"}]}], None, [], now)
                      for st in [{}] for now in (0, 3600)]
            self.assertEqual([e["text"] for x in events for e in x], ["papaya: its clock"])

    def test_the_look_gets_the_last_device_for_this_nodes_own_machine(self):
        ran = []
        with mock.patch.object(self.c, "lone_admin_device", return_value={"KIWI_ADMIN_DEVICE": "pixel"}), \
                mock.patch.object(control.subprocess, "Popen", side_effect=lambda *a, **k: ran.append(k["env"]) or (_ for _ in ()).throw(OSError("no"))):
            with contextlib.suppress(OSError, util.KiwiError):
                self.c.refresh_status()
        self.assertEqual([e.get("KIWI_ADMIN_DEVICE") for e in ran], ["pixel"])
        self.assertIn("PATH", ran[0])

    def test_what_is_said_beside_a_new_recovery_key(self):
        """After ADMIN_KEPT_HOURS without an answer of Accounts no device has an admin's role before it opened the store, and the recovery key still opens."""
        from kiwiserver import ui
        c = self.c
        c.switch_to_accounts()
        self.assertEqual(c.role_of("pixel", controller=True), "admin")
        c.clock = lambda now=c.clock: now() + (c.ADMIN_KEPT_HOURS + 1) * 3600
        self.assertEqual((c.role_of("pixel", controller=True), c.admin_accounts()), ("", []))
        c.lock_store()
        self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertIn("for %d days" % (c.ADMIN_KEPT_HOURS // 24), ui.KEY_ALONE)

    def silent(self, hours=None):
        """The accounts do not answer from here on, and `hours` pass."""
        c, clock = self.c, self.c.clock
        c.switch_to_accounts()
        down = mock.Mock(side_effect=util.KiwiError("Accounts does not answer"))
        self.enterContext(mock.patch.object(c, "accounts_read", down))
        self.enterContext(mock.patch.object(c, "tell_all", mock.Mock(return_value=[])))
        c.clock = lambda: clock() + (c.ADMIN_KEPT_HOURS + 1 if hours is None else hours) * 3600
        return down

    def opened(self, who="pixel"):
        """`who` opens the store with its own key, as POST /api/store/open does."""
        return self.c.open_with_key(who, **self.request_key(self.c, who)) and self.c.stand_in(who, "10.9.1.5")

    def quiet(self):
        for _ in range(200):
            if not self.c.emergency_logins._running:
                return
            time.sleep(0.02)
        self.fail("the emergency login is still being told")

    def test_an_admins_own_device_while_the_accounts_are_silent(self):
        """Backlog 708: a device that reads every secret anyway, after ADMIN_KEPT_HOURS without an answer."""
        c = self.c
        self.silent()
        self.assertEqual(c.role_of("pixel", controller=True), "")
        self.assertTrue(c.may_stand_in("pixel"))
        row = self.opened()
        self.assertEqual((row["name"], row["known"], row["why"], row["controller"]), ("mira", True, "own-device", "pixel"))
        self.assertEqual([c.role_of(n, controller=True) for n in ("pixel", "laptop")], ["admin", ""])       # (who opened it, nobody else)
        self.assertEqual(c.role_of("account:mira"), "")
        self.assertFalse(c.may_stand_in("pixel"))
        self.assertIsNone(self.opened())                    # one emergency login, not one for each request
        self.quiet()
        said = [e for e in c.audit_tail(20) if e["what"].startswith("emergency login: ")]
        self.assertEqual([(e["user"], e["what"], e["address"]) for e in said],
                         [("emergency (mira)", "emergency login: the accounts were silent for 7 days, on pixel", "10.9.1.5")])
        c.tell_all.assert_called_once_with("Emergency login with an admin's device", "pixel, while Accounts has not answered for 7 days.")
        # the accounts answer again: their word counts at once
        people = [{"name": ["mira"], "memberof": ["operators@x"]}, {"name": ["anna"], "memberof": ["admins@x"]}]
        with mock.patch.object(c, "accounts_read", return_value=people):
            self.assertTrue(c.roles_read())
        self.assertEqual([c.role_of(n, controller=True) for n in ("pixel", "laptop")], ["operator", "admin"])
        self.assertFalse(c.stands_in("pixel"))

    def test_a_store_that_was_closed_all_the_time(self):
        """Opened by its device after seven days: the accounts are asked first, and answered all along."""
        c = self.c
        down = self.silent()
        c.lock_store()
        request = self.request_key(c)
        self.assertTrue(c.open_with_key("pixel", **request))
        self.assertEqual(c.role_of("pixel", controller=True), "")
        down.side_effect, down.return_value = None, [{"name": ["mira"], "memberof": ["admins@x"]}]
        self.assertIsNone(c.stand_in("pixel"))
        self.assertEqual((c.role_of("pixel", controller=True), c.stands_in("pixel"), c.emergency_logins.rows()), ("admin", False, []))

    def test_no_emergency_login_before_the_seven_days(self):
        self.silent(self.c.ADMIN_KEPT_HOURS - 1)
        self.assertIsNone(self.opened())
        self.assertEqual((self.c.role_of("pixel", controller=True), self.c.emergency_logins.rows()), ("admin", []))

    def never(self, change):
        """`change`, once the device stands in: that is over, and it cannot open the store for it anew. As this node knew it last."""
        c = self.c
        self.silent()
        self.assertTrue(self.opened())
        self.assertEqual(c.role_of("pixel", controller=True), "admin")
        change(c)
        for _ in range(2):
            self.assertNotEqual(c.role_of("pixel", controller=True), "admin")
            self.assertFalse(c.may_stand_in("pixel") or c.stand_in("pixel"))
            c._stood_in = {}
        self.assertEqual(len(c.emergency_logins.rows()), 1)

    def test_no_admin_any_more(self):
        self.never(lambda c: (c.role_note("mira", "operators", True), c.role_note("mira", "admins", False)))
        self.assertEqual(self.c.role_of("pixel", controller=True), "operator")

    def test_disabled_or_deleted(self):
        self.never(lambda c: c.role_note("mira"))

    def test_stopped_since_not_me(self):
        self.never(lambda c: c.join_logins._keep(lambda got: got["stopped"].update(mira={"at": 1, "by": "anna", "credential": None}), anyway=True))

    def test_offboarded(self):
        self.never(lambda c: setattr(c, "_barred", (frozenset(), frozenset({"mira"}))))

    def test_a_shared_computer(self):
        self.never(lambda c: (c.set_person("pixel", c.SHARED), c.set_admin_here("pixel", True)))

    def test_a_removed_key(self):
        self.never(lambda c: c.remove("pixel"))

    def test_the_device_itself_confirms_nothing(self):
        """Whoever has a stolen device would have confirmed its own login, and its person had never seen it. Nor does another admin's device
        that came in the same way dismiss it before its person has answered."""
        c = self.c
        self.silent()
        row = self.opened()
        self.assertTrue(self.opened("laptop"))
        can = lambda device: {r["name"]: r["can"] for r in c.emergency_logins.seen_by({"pixel": "mira", "laptop": "anna"}[device], True, device)}    # noqa: E731
        self.assertEqual(can("pixel"), {"mira": ["not-mine"], "anna": []})
        self.assertEqual(can("laptop"), {"mira": [], "anna": ["not-mine"]})
        with self.assertRaises(util.KiwiError):
            c.emergency_logins.answer(row["id"], "mine", "pixel", person="mira", admin=True, controller="pixel")
        self.assertEqual([r["state"] for r in c.emergency_logins.rows()], ["open", "open"])
        with mock.patch.object(c, "accounts_read", return_value=[{"name": [n], "memberof": ["admins@x"]} for n in ("mira", "anna")]):
            self.assertTrue(c.roles_read())
        self.assertEqual(can("pixel"), {"mira": ["mine", "not-mine"], "anna": []})          # (an admin by the accounts again)

    def test_who_may_go_on_to_the_opening(self):
        """The closed store: an admin's own device, but none of a person who was stopped or said Not me to it."""
        c = self.c
        self.silent()
        self.assertTrue(c.may_try_open("pixel"))
        c.lock_store()
        self.assertTrue(c.may_try_open("pixel"))
        self.assertFalse(c.may_try_open("nobody"))
        with mock.patch.object(c.emergency_logins, "refused", return_value=True):
            self.assertFalse(c.may_try_open("pixel"))
        with mock.patch.object(c.join_logins, "stops", return_value=True):
            self.assertFalse(c.may_try_open("pixel"))

    def test_not_me_ends_it(self):
        c = self.c
        self.silent()
        row = self.opened()
        c.emergency_logins.answer(row["id"], "not-mine", "tablet", person="mira", controller="tablet")
        self.assertEqual(c.role_of("pixel", controller=True), "")
        self.assertIsNone(self.opened())                    # nor anew, until another admin has dismissed that
        self.assertEqual(self.opened("laptop")["name"], "anna")
        self.assertEqual(c.role_of("laptop", controller=True), "admin")
        self.quiet()
        c.tell_all.assert_any_call("Emergency login denied", "The person it names says: not me. Remove the controller pixel.")

    def test_what_fetches_the_network_backup(self):
        """With one password the machines take the recovery key and that password together. The key alone only while admins have
        accounts, and what a machine has is replaced with its next network backup."""
        c, key = self.c, store.copy_key_from(self.recovery)
        alone, both, new = copylogin.pair(key)[1], copylogin.pair(key, OLD)[1], copylogin.pair(key, NEW)[1]

        def on_a_machine():
            c._note_copy_login()                    # (each opening does it, and the daily network backup)
            mine, sent = copylogin.read(c.store.link), []
            copylogin.install(None, "t", mine.get("key"), recovery=mine.get("recovery"), runner=lambda tgt, script, lines: sent.append(lines.decode()))
            return [x for x in (alone, both, new) if x in sent[0]]
        c.lock_store()
        self.assertTrue(c.login(OLD))
        self.assertEqual(on_a_machine(), [both])
        c.switch_to_accounts()
        self.assertEqual(on_a_machine(), [alone])
        c.switch_to_password(NEW)
        self.assertEqual(on_a_machine(), [new])

    def test_a_damaged_copy_keeps_the_password(self):
        c = self.c
        c.lock_store()
        util.write_text(c._persons_file(), "{")
        self.assertEqual(c.network_mode(), "password")
        self.assertTrue(c.whose_unknown())
        self.assertEqual(c.role_of("pixel", controller=True), "")
        self.assertTrue(c.login(OLD))
        util.write_text(c._persons_file(), "{")
        self.assertTrue(c.login(OLD))
        util.write_text(c._whose_file(), "{")
        self.assertTrue(c.login(OLD))
        self.assertEqual(c.role_of("pixel", controller=True), "")
        os.remove(c.salt_file)
        with self.assertRaises(util.KiwiError):
            c.network_mode()

    def test_damage_is_not_a_password(self):
        c = self.c
        c.switch_to_accounts()
        self.assertEqual(stat.S_IMODE(os.stat(c.open_file).st_mode), 0o600)
        util.write_text(c._whose_file(), "{")
        self.assertEqual(c.network_mode(), "accounts")
        self.assertTrue(c.whose_unknown())
        util.write_bytes(c._whose_file(), util.read_bytes(c._persons_file()), 0o600)
        c.lock_store()
        data = storeopen.read(self.tmp)
        for bad in ({}, dict(data, gen=2), dict(data, v=True), dict(data, box="x"), dict(data, **{"for": {"pixel": "x"}})):
            util.write_text(c.open_file, json.dumps(bad), 0o600)
            self.assertEqual(c.damaged(), [storeopen.FILE])
        util.write_bytes(c.open_file, storeopen.encode(data), 0o644)
        self.assertEqual(c.damaged(), [storeopen.FILE])
        self.assertIsNone(c.open_blob("pixel"))
        util.write_text(c._persons_file(), '{"mode":"other","controllers":{}}')
        self.assertEqual(c.network_mode(), "accounts")
        self.assertEqual(c.damaged(), [storeopen.FILE])
        self.assertIsNone(c.open_blob("pixel"))
        self.assertEqual(c.role_of("pixel", controller=True), "")
        util.write_text(c.salt_file, "old")
        self.assertEqual(c.damaged(), [storeopen.COPY])
        with self.assertRaises(util.KiwiError):
            c.network_mode()
        os.remove(c.salt_file)
        self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertEqual(c.damaged(), [])

    def test_only_a_valid_key_removes_a_leftover_salt(self):
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        util.write_text(c.salt_file, "old")
        request = self.request_key(c)
        with mock.patch.object(util, "warn") as warn:
            self.assertFalse(c.open_with_key("pixel", request["gen"], "0" * 64))
            self.assertTrue(os.path.exists(c.salt_file))
            self.assertTrue(c.open_with_key("pixel", **request))
            self.assertFalse(os.path.exists(c.salt_file))
            c.lock_store()
            self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertEqual(sum("salt" in str(call) for call in warn.call_args_list), 1)

    def full_disk(self):
        write = util.write_bytes

        def full(path, *args, **kw):
            if os.path.dirname(path) == os.path.join(self.tmp, store.SWAP):
                raise OSError(errno.ENOSPC, "disk full")
            return write(path, *args, **kw)
        return mock.patch.object(util, "write_bytes", full)

    def test_full_disk_at_open(self):
        c = self.c
        c.switch_to_accounts()
        for recovery in (False, True):
            with self.subTest(recovery=recovery):
                c.lock_store()
                old, request = c._control_key(), self.request_key(c)
                with self.full_disk(), mock.patch.object(util, "warn") as warn:
                    self.assertTrue(c.open_with_recovery(self.recovery) if recovery else c.open_with_key("pixel", **request))
                    self.assertFalse(c.locked())
                    self.assertIn("disk full", str(warn.call_args_list))
                    self.assertEqual(storeopen.read(self.tmp)["gen"], request["gen"])
                    c.keys_follow()
                c.keys_follow()
                after = storeopen.read(self.tmp)
                self.assertNotEqual(after["gen"], request["gen"])
                self.assertEqual(old != c._control_key(), recovery)
                self.assertEqual(store.public_of(c._key()), c._control_key())
                c.keys_follow()
                self.assertEqual(storeopen.read(self.tmp), after)

    def test_restart_with_renewal_due(self):
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        old = c._control_key()
        with self.full_disk(), mock.patch.object(c, "audit", side_effect=OSError(errno.ENOSPC, "audit full")), \
                mock.patch.object(util, "warn") as warn:
            self.assertTrue(c.open_with_recovery(self.recovery))
            self.assertIn("audit full", str(warn.call_args_list))
        after = self.node(self.tmp)
        # A failed look at Accounts must not skip the next chance to renew.
        node = mock.Mock()
        node.locked.return_value = node.charge.holds.return_value = False
        node._renew_due, node._arm_due = after._renew_due, after._arm_due
        node.roles_tick.side_effect = util.KiwiError("Accounts down")
        node.keys_follow.side_effect = after.keys_follow
        node.offboarding.side_effect = Cut
        with mock.patch.object(util, "warn"), self.assertRaises(Cut):
            control.Control.loop(node, threading.Event())
        self.assertNotEqual(after._control_key(), old)
        self.assertFalse(after.locked())

    def test_renew_before_changing_access(self):
        c = self.c
        c.switch_to_accounts()
        for change in (lambda: c.set_person("pixel", "max"), lambda: c.remove("pixel"),
                       lambda: c.role_note("max"), lambda: c.switch_to_password(NEW)):
            c.lock_store()
            with self.full_disk(), mock.patch.object(util, "warn"):
                self.assertTrue(c.open_with_key("laptop", **self.request_key(c, "laptop")))
            with mock.patch.object(c.store, "swap", wraps=c.store.swap) as swap:
                change()
                self.assertEqual(len(swap.call_args_list), 2)
                self.assertEqual(list(swap.call_args_list[0].args[0]), [c.open_file])

    def test_a_written_swap_finishes_at_the_next_opening(self):
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        with mock.patch.object(c.store, "_swap_in", side_effect=OSError("disk full")), mock.patch.object(util, "warn"), \
                self.assertRaises(c.StoreStuck):            # (a full disk is no wrong key)
            c.open_with_recovery(self.recovery)
        self.assertTrue(c.store.swap_begun())
        self.assertTrue(c.open_with_recovery(self.recovery))
        self.assertFalse(c.store.swap_begun())

    def test_recover_before_reading(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        c.lock_store()
        for ask in (lambda: c.open_blob("pixel"), lambda: c.open_with_key("pixel", **request),
                    lambda: c.open_with_recovery(self.recovery), c.try_auto):
            with self.subTest(ask=ask), mock.patch.object(c.store, "recover_move", side_effect=Cut), \
                    mock.patch.object(c, "network_mode", side_effect=AssertionError("read before recovery")), \
                    mock.patch.object(c.store, "is_recovery", side_effect=AssertionError("read before recovery")):
                with self.assertRaises(Cut):
                    ask()
        with mock.patch.object(store.Store, "finish_swap", side_effect=OSError("disk full")), mock.patch.object(util, "warn") as warn:
            self.node(self.tmp)
            self.assertIn("disk full", str(warn.call_args_list))

    def test_unreadable_opening_files_do_not_block_recovery(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        c.lock_store()
        for path, why in ((c.open_file, "opening file"), (c._persons_file(), "controller records")):
            data = util.read_bytes(path)
            util.write_text(path, "{", 0o600)
            with self.subTest(path=path), mock.patch.object(util, "warn") as warn:
                for _ in range(5):
                    self.assertIsNone(c.open_blob("pixel"))
                    self.assertFalse(c.open_with_key("pixel", **request))
                self.assertTrue(c.locked())
                self.assertFalse(c.failures["?"])
                self.assertIn(why, str(warn.call_args_list))
            util.write_bytes(path, data, 0o600)
        self.assertTrue(c.open_with_recovery(self.recovery))

    def test_an_unreadable_controller_record_inside_the_store_is_logged(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        util.write_text(c._whose_file(), "{", 0o600)
        c.lock_store()
        with mock.patch.object(util, "warn") as warn:
            self.assertFalse(c.open_with_key("pixel", **request))
        self.assertTrue(c.locked())
        self.assertFalse(c.failures["?"])
        self.assertIn("controller records", str(warn.call_args_list))

    def test_a_failed_key_check_does_not_block_recovery(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        c.lock_store()
        with mock.patch.object(store, "public_of", side_effect=util.KiwiError("age-keygen failed")), mock.patch.object(util, "warn") as warn:
            for _ in range(5):
                self.assertFalse(c.open_with_key("pixel", **request))
            self.assertIn("age-keygen failed", str(warn.call_args_list))
            self.assertNotIn(request["key"], str(warn.call_args_list))
            warn.reset_mock()
            for _ in range(5):
                self.assertFalse(c.open_with_recovery(self.recovery))
            self.assertTrue(c.locked())
            self.assertFalse(c.failures["?"])
            self.assertIn("age-keygen failed", str(warn.call_args_list))
            self.assertNotIn(self.recovery, str(warn.call_args_list))
        self.assertTrue(c.open_with_recovery(self.recovery))

    def test_only_a_password_mismatch_counts_at_login_and_page_unlock(self):
        c = self.c
        self.assertTrue(c.lock_page(self.login))
        with mock.patch.object(store, "public_of", side_effect=util.KiwiError("age-keygen failed")), mock.patch.object(util, "warn") as warn:
            for _ in range(5):
                self.assertIsNone(c.login(OLD))
                self.assertEqual(c.login_why, c.NOT_CHECKED)
                self.assertIsNone(c.unlock_page(self.login, OLD))
            self.assertFalse(c.failures["?"])
            self.assertIn("age-keygen failed", str(warn.call_args_list))
        self.assertIsNone(c.login(NEW))
        self.assertEqual(len(c.failures["?"]), 1)
        self.assertTrue(c.unlock_page(self.login, OLD))

    def test_open_refused(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        c.lock_store()
        for error in (store.WrongKey, util.KiwiError):
            with mock.patch.object(c, "_open", side_effect=error("not this one")):
                self.assertFalse(c.open_with_key("pixel", **request))
                self.assertFalse(c.open_with_recovery(self.recovery))
        self.assertEqual(len(c.failures["?"]), 2)      # only WrongKey
        self.assertTrue(c.open_with_recovery(self.recovery))

    def test_old_key_in_memory(self):
        c = self.c
        old = c._key()
        c.switch_to_accounts()
        c.lock_store()
        c._ident = old
        with mock.patch.object(c, "_bind_auto") as bind, mock.patch.object(control.Control, "arm_auto", self.arm_auto):
            self.assertTrue(c.open_with_recovery(self.recovery))
            self.assertEqual(store.public_of(bind.call_args.args[0]), c._control_key())
        c._ident = old
        c.renew_open()
        c.lock_store()
        self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))

    def test_kind_decided_under_lock(self):
        c = self.c
        mode = c.network_mode

        def locked():
            self.assertTrue(c.lock.locked())
            return mode()
        with mock.patch.object(c, "network_mode", locked):
            c._roles_put(c.role_groups())
            c.set_password_emergency(False)
            c.switch_to_accounts()
            public = store.public_of(self.recovery)
            ck = store.copy_key_from(self.recovery)
            for change in (lambda: c.set_roles(False), lambda: c.set_password(NEW), lambda: c.change_password(OLD, NEW),
                           lambda: c.recovery_take(OLD, public, ck), lambda: c._keys_move(OLD, "admin", "?", None, public, ck, {}),
                           lambda: c.cred_reset().ask("pixel"), lambda: c.cred_reset().finish("pixel", NEW, public, ck)):
                with self.subTest(change=change), self.assertRaises(util.KiwiError):
                    change()
            self.assertIsNone(c.reset_password(self.recovery, NEW))
            c.lock_store()
            self.assertIsNone(c.login(OLD))

    # ---- the last outside reviews (29 Dec 2026)
    def stops_at(self, n):
        """The disk is full at the n-th file that a change of the keys puts in place."""
        settle, left = util.settle, [n]

        def full(new, path):
            if os.sep + store.SWAP + os.sep in new and store.SWAP not in path:
                if not left[0]:
                    raise OSError(errno.ENOSPC, "disk full")
                left[0] -= 1
            return settle(new, path)
        return mock.patch.object(util, "settle", full)

    def a_round(self, c):
        """The loop's first step, as it begins a round."""
        node = mock.Mock()
        node.finish_change.side_effect, node._say_owed.side_effect = c.finish_change, Cut
        with contextlib.suppress(Cut):
            control.Control.loop(node, threading.Event())

    def test_a_change_that_a_full_disk_stopped_ends_once_there_is_room(self):
        """Without a restart, and the store is open as before. Until then nothing else is changed."""
        c = self.c
        for n in (0, 1, 3):
            with self.subTest(files=n), mock.patch.object(util, "warn"):
                login = c.login(NEW if n else OLD)
                with self.stops_at(n), self.assertRaises(util.KiwiError) as e:
                    c.switch_to_accounts()
                self.assertEqual(util.error_name(e.exception), "swap-begun")
                self.assertTrue(c.store.swap_begun())
                with self.stops_at(0):
                    self.a_round(c)
                    self.assertEqual((c.store.swap_begun(), c.locked()), (True, False))
                    with self.assertRaises(util.Unsaved), c.lock:
                        self.fail("a change began on top of it")
                self.a_round(c)
                self.assertFalse(c.store.swap_begun())
                self.assertFalse(c.locked())
                self.assertEqual((c.network_mode(), c.session(login)), ("accounts", None))
                self.assertTrue(c._key())
                self.assertIn("hosts", util.read_text(c.fleet_path))
                c.lock_store()
                self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
                c.switch_to_password(NEW)

    def test_the_same_with_one_password_and_a_new_recovery_key(self):
        c = self.c
        secret, public = store.keygen(c.store.pq())
        with self.stops_at(1), mock.patch.object(util, "warn"), self.assertRaisesRegex(util.KiwiError, "keep both recovery keys"):
            c.recovery_take(OLD, public, store.copy_key_from(secret))
        self.a_round(c)
        self.assertFalse(c.locked())
        self.assertEqual(c.session(self.login), "admin")            # (a password's login goes on, as after any new recovery key)
        self.assertTrue(c.try_recovery(secret))
        c.lock_store()
        self.assertTrue(c.login(OLD))

    def test_full_memory_after_the_change_says_keep_both_keys(self):
        c = self.c
        secret, public = store.keygen(c.store.pq())
        with mock.patch.object(c.store, "_refresh", side_effect=OSError(errno.ENOSPC, "memory full")), mock.patch.object(util, "warn"), \
                self.assertRaisesRegex(util.KiwiError, "keep both recovery keys"):
            c.recovery_take(OLD, public, store.copy_key_from(secret))
        self.a_round(c)
        self.assertFalse(c.locked())
        self.assertTrue(c.store.is_recovery(secret))

    def test_a_push_during_a_new_recovery_key_is_not_written_over(self):
        c = self.c
        from kiwiserver import answers
        path, sealed = c.fleet_path + ".age", answers.Answers.sealed
        pushed = store.encrypt_bytes(c.store.recipients, util.read_bytes(c.fleet_path) + b"# from a controller\n")
        secret, public = store.keygen(c.store.pq())

        def push(*a):
            util.write_bytes(path, pushed, 0o600)
            return sealed(*a)
        with mock.patch.object(answers.Answers, "sealed", push), self.assertRaisesRegex(util.KiwiError, "just pushed"):
            c.recovery_take(OLD, public, store.copy_key_from(secret))
        self.assertEqual(util.read_bytes(path), pushed)
        self.assertTrue(c.store.is_recovery(self.recovery))
        c.reload_if_pushed()
        self.assertIn("# from a controller", util.read_text(c.fleet_path))

    def test_a_wrong_password_is_said_beside_a_running_job(self):
        c, said = self.c, []
        _secret, public = store.keygen(c.store.pq())

        def tries():
            for change in (lambda: c.recovery_take("not the password", public, "0" * 64), lambda: c._keys_move("not the password", "admin", "?", None, public, "0" * 64, {})):
                try:
                    change()
                except util.KiwiError as e:
                    said.append(str(e))
        with c.lock.anyway():
            t = threading.Thread(target=tries, daemon=True)
            t.start()
            t.join(10)
            self.assertEqual(said, ["the password is not right: nothing changed"] * 2)

    def test_one_password_makes_no_key_for_the_recovery_key_alone(self):
        with mock.patch.object(copylogin, "pair", side_effect=AssertionError("openssl was asked")):
            self.c._note_copy_login()
        self.c.switch_to_accounts()
        with mock.patch.object(copylogin, "pair", wraps=copylogin.pair) as pair:
            self.c._note_copy_login()
            pair.assert_called_once()

    def test_the_recovery_key_on_data_that_is_not_complete(self):
        c = self.c
        for mode, gone in (("password", c.salt_file), ("accounts", c.store.recipients)):
            c.lock_store()
            os.rename(gone, gone + ".away")
            for login in (False, True):
                with self.subTest(mode=mode, login=login), self.assertRaisesRegex(util.KiwiError, "^The network data on this control node is not complete.$"):
                    c.open_with_recovery(self.recovery, login=login)
            os.rename(gone + ".away", gone)
            if mode == "password":
                c.login(OLD)
                c.switch_to_accounts()

    def test_a_try_of_the_automatic_opening_that_fails_is_noted_and_holds_nothing_up(self):
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        with mock.patch.object(c, "arm_auto", side_effect=OSError("Tang")) as arm, mock.patch.object(util, "warn"):
            self.assertTrue(c.open_with_recovery(self.recovery))
            self.assertTrue(self.node(self.tmp)._arm_due)               # a spare that takes over starts anew right after
            arm.reset_mock()
            with mock.patch.object(c, "_boot_keys_follow") as rest:
                c.keys_follow()
                c.keys_follow()
                self.assertEqual((arm.call_count, rest.call_count), (1, 2))
                c._arm_again = 0
                c.keys_follow()
                self.assertEqual(arm.call_count, 2)
        with mock.patch.object(c, "audit") as audit:
            for why in ("away", "away", "refused"):
                c._not_armed(why)
            self.assertEqual(audit.call_count, 2)

    def test_the_disk_key_follows_a_rekey_at_once(self):
        """No password opens an accounts network after a cut there."""
        c = self.c
        c.switch_to_accounts()
        _secret, public = store.keygen(c.store.pq())
        moved = {"dropped": [], "old": []}
        with mock.patch.object(c, "_second_look"), mock.patch.object(c, "_disk_encrypted", return_value=True), \
                mock.patch.object(c.store, "move_pq", return_value=moved) as move, mock.patch.object(c.answers, "write_for"), \
                mock.patch.object(store, "keygen", side_effect=lambda pq=False, _k=store.keygen: _k(False)):
            c._keys_move(None, "account:mira", "?", None, public, "0" * 64, {}, fresh=mock.Mock())
            self.assertEqual(util.read_text(c.disk_key_file).strip(), move.call_args.args[0]["control"])
            self.assertTrue(c._arm_due)

    def test_a_key_in_a_folder_of_its_own_is_made_again(self):
        c = self.c
        util.write_text(c.disk_key_file, "old", 0o600)
        stat = os.stat

        def other(path, *a, **kw):
            got = stat(path, *a, **kw)
            return mock.Mock(wraps=got, st_dev=-1, st_mode=got.st_mode) if path == c.dir else got
        with mock.patch.object(c, "_disk_encrypted", return_value=True), mock.patch.object(control.os, "stat", other):
            c.switch_to_accounts()
        self.assertFalse(os.path.exists(c.disk_key_file))
        self.assertTrue(c._arm_due)

    def test_a_line_that_others_hear_of_waits_for_room(self):
        c = self.c
        with mock.patch.object(c, "audit", side_effect=OSError(errno.ENOSPC, "disk full")), mock.patch.object(util, "warn"):
            c.remove("laptop")
        self.assertNotIn("laptop", dict(c.controllers()))
        self.assertNotIn("removed controller laptop", str(c.audit_tail(5)))
        c._say_owed()
        self.assertIn("removed controller laptop", str(c.audit_tail(5)))
        self.assertEqual(c._owed, [])

    def test_a_copy_says_its_kind_by_its_list_of_keys(self):
        """One restored from a network backup has no salt in either kind."""
        c = self.c
        c.lock_store()
        here = os.path.join(self.tmp, "copy")
        for kind in ("password", "accounts"):
            os.makedirs(here)
            for name in ("secrets.age", "secrets.recipients"):
                shutil.copy(os.path.join(self.tmp, name), here)
            self.assertEqual((controlsync.kind_here(here), controlsync.by_accounts(here)), (kind, kind == "accounts"))
            st = store.Store(here)
            if kind == "accounts":          # (a controller writes the list too)
                st._write_ways([w for w in st.ways() if w[0] != "laptop"], st.store_id())
                self.assertEqual(controlsync.kind_here(here), kind)
            shutil.rmtree(here)
            if kind == "password":
                c.login(OLD)
                c.switch_to_accounts()

    def test_a_merged_list_keeps_whose_the_control_key_is(self):
        from kiwiserver import merge
        self.c.switch_to_accounts()
        base = {merge.WAYS: util.read_bytes(self.c.store.recipients)}
        ways, network = self.c.store.ways(), self.c.store.store_id()
        sides = [{merge.WAYS: store.Store._ways_text(ways + [(n, store.keygen(self.c.store.pq())[1])], network, None, True).encode()} for n in ("one", "two")]
        text = merge.merge_ways(base, *sides)[0].decode()
        self.assertEqual({"one", "two"} - set(dict(store.list_ways(text))), set())
        self.assertIn(store.CONTROL_OWN, text)

    def test_the_role_counts_while_the_keys_wait(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c)
        with self.full_disk(), mock.patch.object(util, "warn") as warn:
            c.role_note("mira")
            self.assertIn("disk full", str(warn.call_args_list))
        self.assertNotIn("mira", json.loads(util.read_text(c._roles_file()))["groups"])
        self.assertFalse(c.account_role("mira"))
        self.assertFalse(c.open_with_key("pixel", **request))
        self.assertEqual(c._control_key(), old)
        c.keys_follow()
        self.assertNotIn("pixel", dict(c.store.ways()))
        self.assertNotEqual(c._control_key(), old)
        with c.lock.anyway():
            t = threading.Thread(target=c.role_note, args=("mira", "admins", True))
            t.start()
            t.join(2)
            self.assertFalse(t.is_alive(), "roles waited for a job holding the store lock")
            self.assertEqual(c.account_role("mira"), "admin")
        c.keys_follow()
        self.assertIn("pixel", storeopen.read(self.tmp)["for"])

    def test_no_room_even_for_roles(self):
        c = self.c
        c.switch_to_accounts()
        with mock.patch.object(util, "write_bytes", side_effect=OSError(errno.ENOSPC, "disk full")), mock.patch.object(util, "warn"):
            c.role_note("mira")
            self.assertFalse(c.account_role("mira"))
        c = self.node(self.tmp)
        self.assertFalse(c.account_role("mira"))
        c.keys_follow()
        self.assertNotIn("mira", json.loads(util.read_text(c._roles_file()))["groups"])
        self.assertNotIn("pixel", dict(c.store.ways()))

    def test_client_checks_both_plaintexts(self):
        c = self.c
        c.switch_to_accounts()
        reply = c.open_blob("pixel")
        api = controlsync.Api("https://node")
        api.call = mock.Mock(return_value=(200, {"challenge": reply["blob"]}))
        with self.assertRaises(util.KiwiError):
            api.login("pixel", self.keys["pixel"], self.tmp)
        self.assertIsNone(api.token)
        challenge = base64.b64encode(c.challenge("pixel")).decode()
        for bad, network in ((dict(reply, blob=challenge), self.network), (dict(reply, gen="0" * 32), self.network), (reply, "elsewhere")):
            api.call = mock.Mock(return_value=(200, bad))
            with self.assertRaises(util.KiwiError):
                api.open_store(self.keys["pixel"], network)
            api.call.assert_called_once_with("GET", "/api/store/open")

    def test_another_control_key_is_refused_before_opening(self):
        c = self.c
        c.switch_to_accounts()
        request = self.request_key(c)
        got = storeopen.read(self.tmp)
        c.lock_store()
        got["box"] = store.wrap(self.recovery, request["key"])
        util.write_bytes(c.open_file, storeopen.encode(got), 0o600)
        with mock.patch.object(c, "_open") as opened:
            self.assertFalse(c.open_with_key("pixel", **request))
            opened.assert_not_called()
        self.assertTrue(c.locked())
        self.assertEqual(len(c.failures["?"]), 1)

    def test_join_and_promotion(self):
        c = self.c
        c.switch_to_accounts()
        old = storeopen.read(self.tmp)
        self.keys["phone"], public = store.keygen(c.store.pq())
        with c.lock:
            c._let_in("phone", public)
        joined = storeopen.read(self.tmp)
        self.assertNotEqual(joined["gen"], old["gen"])
        self.assertNotIn("phone", joined["for"])
        c.set_person("phone", "max")
        self.assertNotIn("phone", storeopen.read(self.tmp)["for"])
        c.role_note("max", "admins", True)
        c.lock_store()
        self.assertTrue(c.open_with_key("phone", **self.request_key(c, "phone")))

    def test_only_personal_devices_and_only_once(self):
        c = self.c
        for n, p in (("desk", "*"), ("read", "kai"), ("work", "max"), ("unknown", ""), ("left", "-")):
            with c.lock:
                c._let_in(n, store.keygen(c.store.pq())[1])
            if p:
                c.set_person(n, p)
        c.set_admin_here("desk", True)
        c.switch_to_accounts()
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), set(self.keys))
        c.lock_store()
        for name in ("desk", "work", "read", "unknown", "left", "control", "recovery"):
            self.assertIsNone(c.open_blob(name, name))
        request = self.request_key(c)
        with mock.patch.object(c, "barred", return_value=({"pixel"}, set())):
            self.assertFalse(c.open_with_key("pixel", **request))
        with mock.patch.object(c, "barred", return_value=(set(), {"mira"})):
            self.assertFalse(c.open_with_key("pixel", **request))
        self.assertFalse(c.failures["?"])               # neither refusal checked a key
        self.assertFalse(c.open_with_key("pixel", "1" * 32, request["key"]))
        for _ in range(3):
            self.assertFalse(c.open_with_key("pixel", request["gen"], "1" * 64))
        self.assertFalse(c.open_with_key("pixel", request["gen"], None))
        self.assertFalse(c.open_with_key("pixel", **request))
        self.assertEqual(len(c.failures["?"]), 5)
        self.assertTrue(c.locked())
        self.assertTrue(c.open_with_key("pixel", address="elsewhere", **request))
        self.assertNotEqual(request["key"], storeopen.unwrap(c.open_blob("laptop", "elsewhere"), self.keys["laptop"], self.network)["key"])
        c.lock_store()
        self.assertFalse(c.open_with_key("laptop", address="elsewhere", **request))
        self.assertTrue(c.locked())

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_two_devices_at_once(self):
        from kiwiserver import web
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        _, port = tk.serve_app(self, web.make_app(c), log_level="error")
        api = controlsync.Api("http://127.0.0.1:%d" % port)
        path = "/api/store/open"
        self.assertEqual(may.route_rule("GET", path), "controllers")
        self.assertFalse(may.frozen("POST", path))
        self.assertEqual(api.call("GET", path)[0], 401)
        api.login("pixel", self.keys["pixel"], self.tmp)
        other = controlsync.Api("http://127.0.0.1:%d" % port)
        other.login("laptop", self.keys["laptop"], self.tmp)
        request = self.request_key(c)
        self.assertEqual(api.call("POST", path, dict(request, key="x"))[0], 403)
        self.assertTrue(c.locked())
        with mock.patch.object(c, "_open", wraps=c._open) as opened, concurrent.futures.ThreadPoolExecutor(2) as pool:
            calls = [pool.submit(device.call, "POST", path, request) for device in (api, other)]
            self.assertEqual([x.result(20) for x in calls], [(200, {"open": True})] * 2)
            self.assertEqual(opened.call_count, 1)
        self.assertEqual(api.call("POST", path, request)[0], 403)
        self.assertEqual(api.call("POST", path, dict(request, key="1" * 64))[0], 403)
        row = next(r for r in c.audit_tail(10) if r["what"] == "opened the secret store")
        self.assertIn((row["user"], row["person"]), (("pixel", "mira"), ("laptop", "anna")))
        c.lock_store()
        with mock.patch.object(api, "call", wraps=api.call) as call:
            self.assertEqual(api.open_store(self.keys["pixel"], self.network), {})
            self.assertEqual(set(call.call_args.args[2]), {"gen", "key"})
            self.assertNotIn(self.keys["pixel"], str(call.call_args_list))
        c.role_note("mira")
        c.lock_store()
        self.assertEqual(api.call("POST", path, request)[0], 403)
        self.assertTrue(c.locked())

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_a_controller_makes_no_recovery_key_for_nothing(self):
        """Where admins have accounts a new recovery key and the rekey are the control page's. A controller said "keep both recovery keys"
        after a key was written down that opens nothing (the last review, 29 Dec 2026)."""
        from kiwiserver import web
        c = self.c
        _, port = tk.serve_app(self, web.make_app(c), log_level="error")
        api = controlsync.Api("http://127.0.0.1:%d" % port)
        api.login("pixel", self.keys["pixel"], self.tmp)
        secret, _public = store.keygen(c.store.pq())
        before, path = dict(c.store.ways())["recovery"], c.fleet_path

        def said(*args, given="", app=False):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("sys.stdin", io.StringIO(given)), \
                    mock.patch("getpass.getpass", side_effect=AssertionError("asked for a password")), \
                    mock.patch.dict(os.environ, {"KIWI_FROM_APP": "1"} if app else {}):
                return cli.main(list(args)), out.getvalue(), err.getvalue()

        # one password: a key is made for the app, as ever, and the plan of a rekey asks for that password
        self.assertRegex(said("secrets", "recovery", path, "--make")[1], "^AGE-SECRET-KEY-")
        self.assertFalse(controlsync.by_accounts(self.tmp))
        self.assertTrue(cli.keys_plan(path, c.store)["control_password"])
        c.switch_to_accounts()
        self.assertTrue(controlsync.by_accounts(self.tmp))
        with mock.patch.object(controlsync, "api_for", return_value=(api, self.keys["pixel"])):
            for args in (("--make",), ("--key-stdin",), ()):
                for app in (False, True):
                    rc, out, err = said("secrets", "recovery", path, *args, given=secret + "\n\n", app=app)
                    self.assertEqual((rc, out), (1, ""), args)
                    self.assertIn("control page: Controllers, Recovery key", err)
            rc, _out, err = said("control", "new-password", path)
            self.assertEqual(rc, 1)
            self.assertIn("There is no network password", err)
            with mock.patch.object(store.Store, "pq", return_value=False):
                plan = cli.keys_plan(path, c.store)
            self.assertEqual((plan["can"], plan["control_password"]), (False, False))
            self.assertIn("control page: Controllers, Rekey", plan["why"])
            # a copy from before the change asks the control node, and that says it. Nothing is left open
            with mock.patch.object(controlsync, "by_accounts", return_value=False), self.assertRaises(util.KiwiError) as e:
                controlsync.recovery_api(self.tmp, "fleet.yaml", OLD, secret)
            self.assertEqual(util.error_name(e.exception), "on-the-page")
            self.assertRegex(str(e.exception), "^Nothing changed.*control page")
        self.assertEqual(dict(c.store.ways())["recovery"], before)

    def test_nothing_speaks_of_a_password_that_is_not_there(self):
        """What an accounts network can still reach of the texts that name the network password (the last review, 29 Dec 2026)."""
        from kiwiserver import offboard, recovery, ui
        c, net = self.c, {"side": "app", "joined": True, "me": "pixel", "reset": {"state": "none", "can": ["ask"]}}
        seen = offboard.knew("anna", [], [])

        def texts():
            with mock.patch.object(c, "_waits", return_value="x"), mock.patch.object(c, "_opening_due", return_value=False):
                waits = c.unsaved()["text"]
            err = io.StringIO()
            with contextlib.redirect_stderr(err), mock.patch.object(cli, "has_control_node", return_value=True):
                self.assertEqual(cli.main(["secrets", "remove", c.fleet_path, "control"]), 1)
            return [waits, c._first(c.LOGIN_FIRST), c._first(c.CANNOT_OPEN), err.getvalue(),
                    json.dumps(ui.controllers(dict(net, admins={"mode": c.network_mode(), "state": "on"})), default=str),
                    json.dumps(offboard.by_hand(True, seen, True, [], False, False, password=c.network_mode() == "password"))]
        for text in texts():
            self.assertIn("network password", text.lower())
        self.assertFalse(recovery.by_accounts(c.store))
        c.switch_to_accounts()
        self.assertTrue(recovery.by_accounts(c.store))
        for text in texts():
            self.assertNotIn("network password", text.lower())
            self.assertNotIn("Credential reset", text)
        with mock.patch("getpass.getpass", side_effect=AssertionError("asked for a password")), mock.patch("sys.stdin", io.StringIO("a new network password\n")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["serve", c.fleet_path, "--set-password"]), 1)
        self.assertIn("There is no network password", err.getvalue())
        out = io.StringIO()
        with mock.patch("kiwiserver.controlsync.admins_api", return_value={"mode": "accounts", "roles": True}), contextlib.redirect_stdout(out), \
                mock.patch("kiwiserver.controlsync.remote_of", return_value={"url": "x"}):
            cli.main(["control", "admins", c.fleet_path])
        self.assertIn("network password: none, admins log in with accounts", out.getvalue())

    def test_a_key_of_the_control_nodes_own_is_named_so_in_a_sync(self):
        from kiwiserver import merge
        before = {merge.WAYS: util.read_bytes(self.c.store.recipients)}
        self.assertEqual(merge.way_words("control", before), "the network password")
        self.c.switch_to_accounts()
        after = {merge.WAYS: util.read_bytes(self.c.store.recipients)}
        self.assertEqual([merge.way_words("control", *t) for t in ((after,), (before, after), (None, after))], ["the control node's key"] * 3)
        self.assertIn("the control node's key", merge.new_ways(after, before))
        self.assertEqual(merge.way_words("recovery", after), "the recovery key")

    def test_a_new_recovery_key_opens_and_the_old_one_does_not(self):
        c = self.c
        c.switch_to_accounts()
        secret, public = store.keygen(c.store.pq())
        with mock.patch.object(c, "_second_look"):
            c.recovery_take(None, public, store.copy_key_from(secret))
        c.lock_store()
        self.assertFalse(c.open_with_recovery(self.recovery, "a"))
        self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
        c.lock_store()
        self.assertTrue(c.open_with_recovery(secret, "b"))
        c.try_recovery(secret)
        c.switch_to_password(NEW)
        c.lock_store()
        self.assertTrue(c.reset_password(secret, "yet another password"))
        self.assertTrue(c.login("yet another password"))

    def test_the_last_admin_goes_and_comes_back(self):
        """Nobody has the admin role any more: only the recovery key opens. An admin made again opens with their device."""
        self.c.switch_to_accounts()
        for closed in (False, True):
            with self.subTest(closed=closed):
                c = self.c
                if closed:
                    c.lock_store()
                c._roles_put({"max": ["operators"]})
                if not closed:
                    c.lock_store()
                c = self.c = self.node(self.tmp)
                self.assertIsNone(c.open_blob("pixel", "x"))
                self.assertIsNone(c.open_blob("laptop", "y"))
                token = c.emergency_logins.enter(c.open_with_recovery(self.recovery, "z", login=True), "mira", "z")
                self.assertEqual(c.role_of(c.session(token)), "admin")
                c._roles_put({"mira": ["admins"], "anna": ["admins"], "max": ["operators"]})
                c.set_person("pixel", "mira")
                c.set_person("laptop", "anna")
                c.keys_follow()
                c.lock_store()
                self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))

    def test_roles_and_removal(self):
        c = self.c
        c.switch_to_accounts()
        for action in (lambda: c.role_note("mira", "admins", False), lambda: c.set_person("pixel", "max"), lambda: c.remove("pixel")):
            old, request = storeopen.read(self.tmp), self.request_key(c)
            secret = storeopen.unseal(old, request["gen"], request["key"], c._control_key())
            action()
            for key in (secret, self.keys["pixel"]):
                for path in (c.store.file, c.fleet_path + ".age"):
                    with self.assertRaises(store.WrongKey):
                        store.decrypt_file(key, path)
            self.assertNotIn("pixel", storeopen.read(self.tmp)["for"])
            self.assertNotIn("pixel", dict(c.store.ways()))
            files, _digest = spare.bundle(self.tmp, os.path.join(self.tmp, "work"))
            self.assertEqual(files[storeopen.FILE], util.read_bytes(c.open_file))
            if "pixel" not in dict(c.controllers()):
                break
            c.role_note("mira", "admins", True)
            c.set_person("pixel", "mira")
        self.assertNotIn("pixel", dict(c.controllers()))

    def pushed(self, change):
        c = self.c
        rev, files = c.export()
        with tempfile.TemporaryDirectory(dir=self.tmp) as tree:
            store.extract(store.snapshot(c.store.link), tree)
            record, ways = c._whose(), dict(c.store.ways())
            change(record["controllers"], ways)
            util.write_bytes(os.path.join(tree, c.WHOSE), storeopen.encode(record))
            listed = os.path.join(self.tmp, "pushed.recipients")
            util.write_text(listed, c.store._next_text(list(ways.items()), self.network, accounts=True))
            files[store.RECIPIENTS] = util.read_bytes(listed)
            files[store.FILE] = store.encrypt_bytes(listed, store.snapshot(tree))
            files["fleet.yaml.age"] = store.encrypt_bytes(listed, util.read_bytes(c.fleet_path))
        return rev, files

    def ssh_push(self, files):
        def run(_target, script, data=None):
            return subprocess.run(["sh", "-c", script], input=data, capture_output=True, check=True).stdout
        with mock.patch.object(controlsync, "remote_dir", return_value=self.tmp), mock.patch.object(controlsync.remote, "run", run), \
                mock.patch.object(controlsync, "_blobs", return_value=files), mock.patch.object(controlsync, "_save_base"):
            controlsync.push(self.f, None, None, force=True, identity=self.keys["pixel"])

    def test_pushed_keys_already_match_the_list(self):
        c = self.c
        c.switch_to_accounts()

        def laptop(people, ways):
            self.keys["laptop"], ways["laptop"] = store.keygen(c.store.pq())
            people["laptop"] = {"person": "anna", "keys": [c._key_sum(ways["laptop"])]}

        def aside(people, ways):
            people["laptop"].update(person="max", key=ways.pop("laptop"))

        def remove(people, ways):
            del people["laptop"], ways["laptop"]

        for change, lost in ((laptop, True), (aside, True), (laptop, False), (remove, True), (laptop, False)):
            old = c._key()
            rev, files = self.pushed(change)
            self.assertTrue(c.replace(rev, files, "pixel"))
            self.assertEqual(set(storeopen.read(self.tmp)["for"]), set(c._open_devices()))
            self.assertEqual(c._whose(), c._whose_read(c._persons_file()))
            if lost:
                self.assertNotEqual(c._control_key(), store.public_of(old))
                for path in (c.store.file, c.fleet_path + ".age"):
                    with self.assertRaises(store.WrongKey):
                        store.decrypt_file(old, path)
            if change == laptop:
                self.request_key(c, "laptop")

    def list_only(self, closed):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c, "laptop")
        rev, files = c.export()
        ways = [(n, k) for n, k in c.store.ways() if n != "laptop"]
        files[store.RECIPIENTS] = c.store._next_text(ways, self.network, accounts=True).encode()
        if closed:
            c.lock_store()
        self.assertTrue(c.replace(rev, files, "pixel"))
        if closed:
            self.assertTrue(c.unsaved())
            self.assertFalse(c.open_with_key("laptop", **request))
            self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
        self.assertNotEqual(c._control_key(), old)
        self.assertNotIn("laptop", c._whose()["controllers"])
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"pixel"})
        self.assertIsNone(c.unsaved())

    def test_list_only_open(self):
        self.list_only(False)

    def test_list_only_closed(self):
        self.list_only(True)

    def test_ssh_before_the_next_tick(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c, "laptop")
        _, files = self.pushed(lambda people, ways: people["laptop"].update(person="mira"))
        self.ssh_push(files)
        self.assertFalse(c.open_with_key("laptop", **request))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(c.person_of("laptop"), "mira")
        self.request_key(c, "laptop")

    def test_ssh_node_keys_without_comments(self):
        c = self.c
        c.switch_to_accounts()
        for way in store.OWN_WAYS:
            rev, files = c.export()
            files[store.RECIPIENTS] += ("# %s\n%s\n" % (way, store.keygen(c.store.pq())[1])).encode()
            with self.subTest(way=way), self.assertRaises(subprocess.CalledProcessError):
                self.ssh_push(files)
            self.assertEqual(c.revision(), rev)

    def test_closed_ssh_demotion_before_open(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c, "laptop")
        _, files = self.pushed(lambda people, ways: people["laptop"].update(person="max"))
        c.lock_store()
        self.ssh_push(files)
        c = self.node(self.tmp)
        self.assertFalse(c.open_with_key("laptop", **request))
        self.assertTrue(c.locked())
        self.assertTrue(c.unsaved())
        self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
        self.assertIsNone(c.unsaved())
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(c.controller_persons()["laptop"], "max")
        self.assertNotIn("laptop", dict(c.store.ways()))
        self.assertNotIn("laptop", storeopen.read(self.tmp)["for"])

    def test_ssh_removal_waits_for_disk(self):
        c = self.c
        c.switch_to_accounts()
        old = c._control_key()
        _, files = self.pushed(lambda people, ways: (people.pop("laptop"), ways.pop("laptop")))
        self.ssh_push(files)
        with self.full_disk(), mock.patch.object(util, "warn"):
            self.assertEqual(c.reload_if_pushed(), "reloaded")
            self.assertTrue(c.unsaved())
            self.assertIsNone(c.open_blob("laptop"))
            with self.assertRaisesRegex(util.KiwiError, "opening keys"):
                spare.stage(self.tmp, os.path.join(self.tmp, "work"), c._key())
            c.lock_store()
        c = self.node(self.tmp)
        self.assertTrue(c.unsaved())
        self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"pixel"})
        self.assertIsNone(c.unsaved())

    def test_change_beside_the_page(self):
        c = self.c
        c.switch_to_accounts()
        old = c._control_key()
        c.store.remove("laptop")
        self.assertTrue(c.unsaved())
        c.keys_follow()
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"pixel"})
        self.assertNotIn("laptop", c._whose()["controllers"])
        self.assertEqual(c._whose(), c._whose_read(c._persons_file()))

    def test_closed_role_change_is_due_after_restart(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c)
        c.lock_store()
        c.role_note("mira")
        c = self.node(self.tmp)
        self.assertTrue(c.unsaved())
        self.assertFalse(c.open_with_key("pixel", **request))
        self.assertTrue(c.open_with_key("laptop", **self.request_key(c, "laptop")))
        self.assertIsNone(c.unsaved())
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"laptop"})

    def test_closed_roles_file_full(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c)
        c.lock_store()
        with mock.patch.object(util, "write_bytes", side_effect=OSError(errno.ENOSPC, "disk full")), mock.patch.object(util, "warn"):
            c.role_note("mira")
        c = self.node(self.tmp)
        self.assertFalse(c.open_with_key("pixel", **request))
        c.role_note("mira", "admins", True)
        c = self.node(self.tmp)
        self.assertTrue(c.open_with_key("laptop", **self.request_key(c, "laptop")))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), set(self.keys))
        self.assertFalse(c.unsaved())

    def test_person_gone_while_closed(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c)
        c.lock_store()
        c.persons_over(["mira"], ["old-account"])
        c = self.node(self.tmp)
        self.assertTrue(c.unsaved())
        self.assertFalse(c.open_with_key("pixel", **request))
        self.assertTrue(c.open_with_key("laptop", **self.request_key(c, "laptop")))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(c._whose()["controllers"]["pixel"]["person"], c.NOBODY)
        self.assertEqual(c._whose(), c._whose_read(c._persons_file()))
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"laptop"})
        self.assertIsNone(c.unsaved())

    def test_password_checks_beside_a_job(self):
        c = self.c
        c.MOVE_WAIT = 0
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            with c.lock.machines(["a"]), mock.patch.object(c.cred_reset(), "_tell"):
                calls = [pool.submit(f, *args) for f, args in (
                    (c.set_password_emergency, (True,)), (c.cred_reset().ask, ("pixel",)),
                    (c.reset_password, ("bad", NEW)), (c.reset_password, (self.recovery, "short")))]
                self.assertFalse(concurrent.futures.wait(calls, timeout=3).not_done)
                for call in calls[:3]:
                    self.assertIsNone(call.result())
                with self.assertRaisesRegex(util.KiwiError, "12"):
                    calls[3].result()
        self.assertTrue(c.cred_reset().waits())
        self.assertTrue(c.password_emergency())

    def test_password_roles_beside_a_job(self):
        c = self.c
        with c.lock.machines(["a"]):
            c._roles_put(dict(c.role_groups(), max=["viewers"]))
            self.assertFalse(c._renew_due)
            with mock.patch.object(util, "write_bytes", side_effect=OSError("disk full")), self.assertRaises(OSError):
                c._roles_put({})
            self.assertIsNone(c._roles_pending)

    def test_closed_sync_prompts_once(self):
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        wrapped = store.wrap(self.keys["pixel"], NEW)
        with mock.patch.object(store, "keyring_get", return_value=wrapped), mock.patch.object(store.Store, "password", return_value=NEW) as ask, \
                mock.patch.object(controlsync, "remote_of", return_value={"store": self.network, "name": "pixel", "url": "https://node"}), \
                mock.patch.object(controlsync, "network_ca"), mock.patch.object(controlsync.Api, "login"), \
                mock.patch.object(controlsync, "_revision", side_effect=Cut), self.assertRaises(Cut):
            controlsync._push_api(self.tmp, "fleet.yaml")
        ask.assert_called_once()

    def test_closed_before_set_password(self):
        folder = os.path.join(self.tmp, "new")
        st = store.Store(folder)
        os.makedirs(st.link)
        util.write_text(os.path.join(st.link, "seed"), "S" * 32)
        st.init()
        st.lock()
        with mock.patch.object(store, "keyring_key", return_value=None) as ask, self.assertRaisesRegex(util.KiwiError, "no network password yet"):
            controlsync._store(folder)
        ask.assert_not_called()

    def test_restore_refuses_non_backup(self):
        new = self.node(os.path.join(self.tmp, "restore"))
        with self.assertRaises(util.NamedError) as error:
            new.restore_run(new.setup_code(), "", b"not a backup", self.recovery)
        self.assertEqual(error.exception.name, "copy")

    def test_folder_reconcile_takes_away_the_salt(self):
        c, key = self.c, self.keys["pixel"]
        with tempfile.TemporaryDirectory(dir=self.tmp) as folder:
            local = store.Store(folder, ram=folder)
            controlsync._take(folder, "fleet.yaml", local, c.export()[1], key)
            self.assertTrue(os.path.isfile(os.path.join(folder, "control/salt")))
            c.switch_to_accounts()
            controlsync._reconcile(folder, "fleet.yaml", local, c.export()[1], key, "folder", "there", controlsync.FOLDER_STAMP, folder=folder)
            self.assertEqual(storeopen.mode(local), "accounts")
            self.assertNotIn("control/salt", controlsync._blobs(folder, "fleet.yaml", local))
            self.assertTrue(controlsync._store(folder))
            local.lock()

    def test_folder_pull_to_a_closed_node(self):
        c = self.c
        c.switch_to_accounts()
        old = c._control_key()
        _, files = self.pushed(lambda people, ways: (people.pop("laptop"), ways.pop("laptop")))
        c.lock_store()
        controlsync._take(self.tmp, "fleet.yaml", c.store, files, self.keys["pixel"], controlsync.FOLDER_STAMP, force=True)
        c = self.node(self.tmp)
        self.assertTrue(c.unsaved())
        self.assertFalse(os.path.lexists(c.fleet_path))
        self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
        self.assertNotEqual(c._control_key(), old)
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"pixel"})

    def test_folder_merge_on_a_closed_node(self):
        c = self.c
        c.switch_to_accounts()
        old, request = c._control_key(), self.request_key(c, "laptop")
        _, files = self.pushed(lambda people, ways: people["laptop"].update(person="max"))
        c.lock_store()
        controlsync._reconcile(self.tmp, "fleet.yaml", c.store, files, self.keys["pixel"], "folder", "there", controlsync.FOLDER_STAMP, folder=self.tmp)
        self.assertFalse(os.path.lexists(c.fleet_path))
        self.assertTrue(c.unsaved())
        self.assertFalse(c.open_with_key("laptop", **request))
        self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
        self.assertNotEqual(c._control_key(), old)
        self.assertNotIn("laptop", storeopen.read(self.tmp)["for"])

    def test_folder_merge_on_an_open_node(self):
        c = self.c
        c.switch_to_accounts()
        old = c._control_key()
        _, files = self.pushed(lambda people, ways: people["laptop"].update(person="max"))
        changed = util.read_bytes(c.fleet_path) + b"\n# From the other controller.\n"
        files["fleet.yaml.age"] = store.encrypt_bytes(c.store.recipients, changed)
        controlsync._reconcile(self.tmp, "fleet.yaml", c.store, files, self.keys["pixel"], "folder", "there", controlsync.FOLDER_STAMP, folder=self.tmp)
        self.assertTrue(os.path.islink(c.fleet_path))
        self.assertEqual(util.read_bytes(c.fleet_path), changed)
        c.keys_follow()
        self.assertNotEqual(c._control_key(), old)
        self.assertNotIn("laptop", storeopen.read(self.tmp)["for"])
        self.assertIsNone(c.unsaved())
        self.assertEqual(store.decrypt_file(c._key(), c.fleet_path + ".age"), changed)

    def test_restore_uses_roles_from_the_copy(self):
        c = self.c
        c.switch_to_accounts()
        # A demotion arrived after the last encryption. The node kept the roles with its backup.
        self.f.defaults["backup"] = {"extra": ["control/roles.json"]}
        with c.lock.machines(["a"]):
            c.role_note("mira")
            archive = backup.create_copy(self.f)
        c.lock_store()
        new = self.node(os.path.join(self.tmp, "restore"))
        new._roles_put({"mira": ["admins"]})
        new.restore_run(new.setup_code(), "", archive, self.recovery)
        self.assertEqual(set(storeopen.read(new.fleet_dir)["for"]), {"laptop"})
        self.assertNotIn("pixel", dict(new.store.ways()))
        new.lock_store()
        new = self.node(new.fleet_dir)
        self.assertIsNone(new.open_blob("pixel"))
        self.assertTrue(new.open_with_key("laptop", **self.request_key(new, "laptop")))
        new._roles_put({"mira": ["admins"]})
        self.assertEqual(set(storeopen.read(new.fleet_dir)["for"]), {"pixel"})
        new.lock_store()

    def test_restore_does_not_promote_a_key_set_aside(self):
        c = self.c
        c.switch_to_accounts()
        with c.lock:
            c._let_in("other", store.keygen(c.store.pq())[1])
        record = c._whose()
        record["controllers"]["other"]["person"] = "mira"
        util.write_bytes(c._whose_file(), storeopen.encode(record))
        archive = backup.create_copy(self.f)
        phone = store.keygen(c.store.pq())[1]
        c.lock_store()
        new = self.node(os.path.join(self.tmp, "restore"))
        new.restore_run(new.setup_code(), "", archive, self.recovery, controller=("phone", phone))
        for restart in (False, True):
            if restart:
                new.lock_store()
                new = self.node(new.fleet_dir)
                self.assertTrue(new.open_with_key("pixel", **self.request_key(new)))
            new.keys_follow()
            self.assertEqual(set(storeopen.read(new.fleet_dir)["for"]), {"pixel", "laptop"})
            for name in ("other", "phone"):
                self.assertIn(name, dict(new.controllers()))
                self.assertNotIn(name, dict(new.store.ways()))
                self.assertFalse(new.role_of(name, controller=True))
        new._roles_put({"mira": ["admins"], "anna": ["admins"]})
        self.assertIn("other", storeopen.read(new.fleet_dir)["for"])
        new.lock_store()

    def test_emergency_login_assigns_the_restoring_phone(self):
        self.c.switch_to_accounts()
        archive = backup.create_copy(self.f)
        self.c.lock_store()
        self.keys["phone"], public = store.keygen(self.c.store.pq())
        c = self.node(os.path.join(self.tmp, "restore"))
        c.restore_run(c.setup_code(), "", archive, self.recovery, controller=("phone", public))
        key = c._key_sum(public)
        before = json.loads(util.read_text(c._roles_file()))
        self.assertFalse(c.role_of("phone", controller=True))
        c.set_person("phone", "mira", "emergency (mira)")
        self.assertEqual(c.role_of("phone", controller=True), "admin")
        before["limited"]["mira"].append(key)
        self.assertEqual(json.loads(util.read_text(c._roles_file())), dict(before, said={}))
        c.lock_store()
        c = self.node(c.fleet_dir)
        self.assertTrue(c.open_with_key("phone", **self.request_key(c, "phone")))
        self.assertEqual(c.role_of("pixel", controller=True), "admin")
        c.set_person("phone", "anna")
        self.assertNotIn(key, c._roles_limited["mira"])
        self.assertIn(key, c._roles_limited["anna"])
        c.set_person("phone", "-")
        self.assertNotIn(key, c._roles_limited["anna"])
        self.assertNotIn("phone", storeopen.read(c.fleet_dir)["for"])
        c.set_person("phone", "mira", "laptop", True)
        c.remove("phone")
        self.assertNotIn(key, json.loads(util.read_text(c._roles_file()))["limited"]["mira"])
        c.remove("pixel")
        self.assertEqual(c._roles_limited["mira"], [])
        c.lock_store()

    def test_only_a_manual_assignment_approves_a_waiting_key(self):
        c = self.c
        c.switch_to_accounts()
        c._restore_roles(None)
        c._roles = None
        with c.lock:
            c._let_in("joined", store.keygen(c.store.pq())[1], person="anna")
            c._let_in("invited", store.keygen(c.store.pq())[1], {"whose": "anna"})
            c._let_in("synced", store.keygen(c.store.pq())[1])
        rev, files = self.pushed(lambda people, ways: people["synced"].update(person="anna", id="original"))
        self.assertTrue(c.replace(rev, files, "pixel"))
        for name in ("joined", "invited", "synced"):
            self.assertEqual(c.controller_persons()[name], "anna")
            self.assertFalse(c.role_of(name, controller=True))
            self.assertNotIn(name, dict(c.store.ways()))
        c.set_person("synced", "anna", "pixel", True)
        self.assertEqual(c.role_of("synced", controller=True), "admin")
        self.assertEqual(c._whose()["controllers"]["synced"]["id"], "original")
        self.assertIn("synced", storeopen.read(self.tmp)["for"])
        self.assertFalse(c.role_of("joined", controller=True))
        self.assertFalse(c.role_of("invited", controller=True))
        rev, files = self.pushed(lambda people, ways: people["synced"].update(person="-"))
        self.assertTrue(c.replace(rev, files, "pixel"))
        self.assertNotIn(c._key_sums()["synced"], c._roles_limited["anna"])
        c.accounts_read = lambda *a: [{"name": ["mira"], "memberof": ["admins"]}, {"name": ["anna"]}]
        self.assertTrue(c.roles_read())
        self.assertEqual(c._roles_limited, {})
        self.assertFalse(c.role_of("laptop", controller=True))
        self.assertEqual(set(storeopen.read(self.tmp)["for"]), {"pixel"})

    def test_sync_and_backup(self):
        c = self.c
        c.switch_to_accounts()
        self.assertEqual(controlsync._store(self.tmp).store_id(), self.network)
        self.f.defaults["backup"] = {"extra": ["control/open.json"]}
        self.assertNotIn(storeopen.FILE, dict((n, p) for p, n in backup.copy_files(self.f)))
        archive = backup.create_copy(self.f)
        manifest, members = backup.read_copy(archive)
        self.assertEqual((manifest["without"], [n for n in dict(members) if "open.json" in n]), (["control/open.json"], []))     # (left out, and named)
        self.assertNotIn(util.read_bytes(c.open_file), archive)
        rev, files = c.export()
        self.assertNotIn("control/salt", files)
        self.assertNotIn(storeopen.FILE, files)
        self.assertEqual(set(c.open_blob("pixel")), {"gen", "blob"})
        self.assertEqual(c.replace(rev, files, "pixel"), rev)
        with self.assertRaises(util.KiwiError):
            c.replace(rev, dict(files, **{storeopen.FILE: b"{}"}), "pixel")
        self.assertEqual(c.export(), (rev, files))
        with tempfile.TemporaryDirectory(dir=self.tmp) as folder:
            local = store.Store(folder, ram=folder)
            controlsync._take(folder, "fleet.yaml", local, files, self.keys["pixel"])
            self.assertEqual(storeopen.mode(local), "accounts")
            self.assertFalse(os.path.exists(os.path.join(folder, storeopen.FILE)))
            self.assertEqual(controlsync._store(folder).store_id(), self.network)
            c.switch_to_password(NEW)
            controlsync._take(folder, "fleet.yaml", local, c.export()[1], self.keys["pixel"], force=True)
            self.assertEqual(storeopen.mode(local), "password")
            self.assertFalse(os.path.exists(os.path.join(folder, storeopen.FILE)))
            c.switch_to_accounts()
            controlsync._take(folder, "fleet.yaml", local, c.export()[1], self.keys["pixel"], force=True)
            self.assertFalse(os.path.exists(os.path.join(folder, "control/salt")))
            self.assertEqual(controlsync._store(folder).store_id(), self.network)
            local.lock()

    def test_only_the_spare_gets_the_box(self):
        c = self.c
        c.switch_to_accounts()
        here, there = controlsync.here_digest(self.tmp, "fleet.yaml"), c.revision()
        before = spare.net_digest(self.tmp)
        c.renew_open()
        self.assertNotEqual(before, spare.net_digest(self.tmp))
        self.assertEqual((here, there), (controlsync.here_digest(self.tmp, "fleet.yaml"), c.revision()))
        work = os.path.join(self.tmp, "work")
        name = takeover.keep_unsent(self.tmp, work, "")
        kept = os.path.join(self.tmp, takeover.UNSENT, name)
        self.assertFalse(os.path.exists(os.path.join(kept, storeopen.FILE)))
        self.assertNotIn(storeopen.FILE, util.read_text(os.path.join(kept, spare.SUMS)))
        folder = os.path.join(self.tmp, "folder")
        controlsync.push_dir(self.tmp, "fleet.yaml", folder, key=self.keys["pixel"])
        self.assertFalse(os.path.exists(os.path.join(folder, storeopen.FILE)))
        self.assertNotIn(storeopen.FILE, util.read_text(os.path.join(folder, controlsync.MANIFEST)))
        self.f.defaults["backup"] = {"extra": ["control"]}
        util.write_text(c.disk_key_file, c._key(), 0o600)
        os.symlink(c.open_file, os.path.join(c.dir, "link"))
        for name in ("open.json", "auto.key"):              # (a rekey to hybrid keys leaves them under these names too: outside review, 29 Dec 2026)
            for more in (store.OLD, store.NEW):
                shutil.copy(c.open_file, os.path.join(c.dir, name + more))
        for listing in (backup.fleet_files, backup.copy_files):
            self.assertEqual([n for _, n in listing(self.f) if "open.json" in n or "auto.key" in n or n == "control/link"], [])
        self.assertEqual([n for n in spare.state_files(self.tmp) if "open.json" in n or "auto.key" in n], [])
        out = os.path.join(self.tmp, "handover")
        takeover.unpack(controlsync.pack(spare.net_files(self.tmp)), out)
        self.assertEqual(storeopen.read(out), storeopen.read(self.tmp))
        takeover.lay_out(out, {"control/salt": b"password"})
        with mock.patch.object(takeover.chargemod, "read", return_value={"role": takeover.chargemod.ACTING}):
            takeover.settle(out)
        self.assertFalse(os.path.exists(os.path.join(out, storeopen.FILE)))

    def test_backups_skip_key_aliases_and_unfinished_swaps(self):
        c = self.c
        c.switch_to_accounts()
        safe = os.path.join(self.tmp, "more")
        os.makedirs(safe)
        os.link(c.open_file, os.path.join(safe, "another"))
        os.symlink(c._ram_key(), os.path.join(safe, "memory"))
        util.write_bytes(os.path.join(self.tmp, store.SWAP, "3"), util.read_bytes(c.open_file), 0o600)
        self.f.defaults["backup"] = {"extra": ["more", store.SWAP]}
        for listing in (backup.fleet_files, backup.copy_files):
            self.assertFalse({"more/another", "more/memory", store.SWAP + "/3"} & {n for _, n in listing(self.f)})
        self.assertLessEqual({"more/another", "more/memory", store.SWAP + "/3"}, set(backup.left_out(self.f)))
        # files of the same names in other folders are ordinary ones: they were missing without a word (outside review, 29 Dec 2026)
        for n in ("reports/control/open.json", "reports/fleet/.key", "reports/%s/3" % store.SWAP, "reports/spare/control/auto.key"):
            os.makedirs(os.path.dirname(os.path.join(self.tmp, n)), exist_ok=True)
            util.write_text(os.path.join(self.tmp, n), "mine")
        self.f.defaults["backup"] = {"extra": ["reports", "control/open.json"]}
        for listing in (backup.fleet_files, backup.copy_files):
            self.assertEqual(sum(n.startswith("reports/") for _, n in listing(self.f)), 4)
        self.assertEqual(backup.left_out(self.f), ["control/open.json"])
        self.assertIn("never leaves the control node", backup.shortfalls(self.f, b"")[0])
        self.f.defaults["backup"] = {}
        self.assertEqual(backup.left_out(self.f), [])

    def test_push_cannot_switch_kind(self):
        c = self.c
        c.switch_to_accounts()
        rev, files = c.export()
        files.pop(storeopen.FILE, None)
        before = storeopen.read(self.tmp)
        with tempfile.TemporaryDirectory(dir=self.tmp) as tree:
            store.extract(store.snapshot(c.store.link), tree)
            path = os.path.join(tree, c.WHOSE)
            for kind in ("password", None):
                record = c._whose()
                record["mode"] = kind
                if not kind:
                    del record["mode"]
                util.write_bytes(path, storeopen.encode(record))
                files[store.FILE] = store.encrypt_bytes(c.store.recipients, store.snapshot(tree))
                with self.assertRaises(util.KiwiError):
                    c.replace(rev, files, "pixel")
            record["mode"] = "accounts"
            record["controllers"]["laptop"]["person"] = "mira"
            util.write_bytes(path, storeopen.encode(record))
            files[store.FILE] = store.encrypt_bytes(c.store.recipients, store.snapshot(tree))
            self.assertTrue(c.replace(rev, files, "pixel"))
        self.assertEqual(c.controller_persons()["laptop"], "mira")
        self.assertNotEqual(storeopen.read(self.tmp)["gen"], before["gen"])
        c.switch_to_password(NEW)
        rev, files = c.export()
        files.pop("control/salt")
        with self.assertRaises(util.KiwiError):
            c.replace(rev, files, "pixel")
        self.assertTrue(c.login(NEW))

    def test_failed_password_or_recovery_login_closes_again(self):
        c = self.c
        c.lock_store()
        with mock.patch.object(c, "audit", side_effect=OSError("disk full")), mock.patch.object(util, "warn"):
            self.assertIsNone(c.login(OLD))
        self.assertTrue(c.locked())
        self.assertIsNone(c._ident)
        with mock.patch.object(c, "_set_password", side_effect=OSError("disk full")), self.assertRaises(OSError):
            c.reset_password(self.recovery, NEW)
        self.assertTrue(c.locked())
        self.assertIsNone(c._ident)
        self.assertFalse(os.path.lexists(c.fleet_path))
        self.assertTrue(c.login(OLD))

    def test_closed_push_cannot_switch_kind(self):
        c = self.c
        c.set_roles(False)
        rev, files = c.export()
        with tempfile.TemporaryDirectory(dir=self.tmp) as tree:
            store.extract(store.snapshot(c.store.link), tree)
            util.write_bytes(os.path.join(tree, c.WHOSE), storeopen.encode(dict(c._whose(), mode="accounts")))
            files[store.FILE] = store.encrypt_bytes(c.store.recipients, store.snapshot(tree))
        c.lock_store()
        self.assertTrue(c.replace(rev, files, "pixel"))
        for error in (util.LockBusy(), OSError("disk full")):
            with mock.patch.object(c, "_sync_store", side_effect=error), mock.patch.object(util, "warn"):
                self.assertIsNone(c.login(OLD))
            self.assertTrue(c.locked())
            self.assertIsNone(c._ident)
            self.assertFalse(os.path.lexists(c.fleet_path))
            self.assertEqual(c.network_mode(), "password")
        self.assertTrue(c.login(OLD))
        self.assertEqual(c.network_mode(), "password")
        self.assertFalse(os.path.exists(c.open_file))

    def test_ssh_leaves_the_box_alone(self):
        c = self.c
        c.switch_to_accounts()
        there = os.path.join(self.tmp, "remote")
        os.makedirs(os.path.join(there, "control"))
        for name, blob in spare.net_files(self.tmp).items():
            util.write_bytes(os.path.join(there, name), blob, 0o600)
        before = storeopen.read(there)
        c.renew_open()

        def run(_target, script, data=None):
            self.assertNotIn(storeopen.FILE, script)
            return subprocess.run(["sh", "-c", script], input=data, capture_output=True, check=True).stdout

        with mock.patch.object(controlsync, "remote_dir", return_value=there), mock.patch.object(controlsync.remote, "run", run):
            self.assertNotIn(storeopen.FILE, controlsync._fetch(None, there))
            controlsync.push(self.f, None, None, force=True)
            self.assertEqual(storeopen.read(there), before)
            self.assertEqual(controlsync.remote_state(None, there)[0], controlsync.node_digest(there))
            wrong = store.public_of(self.keys["laptop"]).encode()
            files = c.export()[1]
            files[store.RECIPIENTS] = files[store.RECIPIENTS].replace(c._control_key().encode(), wrong)
            with mock.patch.object(controlsync, "_blobs", return_value=files), self.assertRaises(subprocess.CalledProcessError):
                controlsync.push(self.f, None, None, force=True)

    def test_accounts_restore(self):
        from kiwiserver import offsite
        c = self.c
        c.answers.ready(self.f)
        held = c.answers.held()
        c.switch_to_accounts()
        archive, old = backup.create_copy(self.f), c._control_key()
        c.lock_store()
        for via in ("file", "machine", "offsite", "cli"):
            with self.subTest(via=via), tempfile.TemporaryDirectory(dir=self.tmp) as folder:
                if via == "cli":
                    path = os.path.join(self.tmp, "backup.tar")
                    util.write_bytes(path, archive)
                    with mock.patch.dict(os.environ, KIWI_RECOVERY_KEY=self.recovery):
                        rc, _, err = self.run_cli("restore", path, "--into", folder)
                    self.assertEqual(rc, 0, err)
                    local = controlsync._store(folder)
                    self.assertEqual(storeopen.mode(local), "accounts")
                    self.assertFalse(os.path.exists(os.path.join(folder, storeopen.FILE)))
                    local.lock()
                    continue
                new = self.node(folder)
                code = new.setup_code()
                if via == "file":
                    result = new.restore_run(code, "", archive, self.recovery)
                elif via == "machine":
                    new._roles_put({"anna": ["admins"]})
                    with mock.patch.object(copylogin, "fetch", return_value=archive):
                        result = new.restore_from(code, None, "papaya", self.recovery)
                else:
                    with mock.patch.object(offsite, "network_backup", return_value=("copy", archive)):
                        result = new.restore_offsite(code, NEW, "https://example.org", "user", "offsite", self.recovery)
                self.assertEqual(result, (None, None))
                self.assertIn("No network password was needed or set", str(new.audit_tail(5)))
                self.assertNotEqual(new._control_key(), old)
                self.assertEqual(new.network_mode(), "accounts")
                self.assertFalse(os.path.exists(new.salt_file))
                self.assertEqual(set(storeopen.read(folder)["for"]), {"pixel", "laptop"})
                new.lock_store()
                new = self.node(folder)
                self.assertTrue(new.open_with_key("pixel", **self.request_key(new)))
                self.assertEqual(new.role_of("pixel", controller=True), "admin")
                new.lock_store()
                self.assertFalse(new.login(NEW))
                self.assertTrue(new.open_with_recovery(self.recovery))
                self.assertEqual(new.answers.held(), held)
                self.assertEqual(util.read_bytes(new._persons_file()), util.read_bytes(new._whose_file()))
                new._roles_put({"mira": ["admins"], "anna": ["operators"]})
                new.lock_store()
                self.assertEqual(set(storeopen.read(folder)["for"]), {"pixel"})
                self.assertTrue(new.open_with_key("pixel", **self.request_key(new)))
                new.lock_store()

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_accounts_restore_forms(self):
        from kiwiserver import offsite, web
        self.c.switch_to_accounts()
        archive = backup.create_copy(self.f)
        public = store.keygen(self.c.store.pq())[1]
        self.c.lock_store()
        for via in ("restore", "fetch", "offsite"):
            with self.subTest(via=via):
                new = self.node(os.path.join(self.tmp, via))
                _, port = tk.serve_app(self, web.make_app(new), log_level="error")
                self.url = "http://127.0.0.1:%d" % port
                form = dict(code=new.setup_code(), recovery=self.recovery, controller_name="phone", controller_key=public)
                if via == "restore":
                    status, reply, _ = tk.TestFirstRunPage.send(self, "/setup/restore", dict(form, password="unused"),
                                                               {"copy": ("fleet.tar", archive)})
                else:
                    with mock.patch.object(copylogin, "fetch", return_value=archive), \
                            mock.patch.object(offsite, "network_backup", return_value=("copy", archive)):
                        status, reply = controlsync.Api(self.url).call("POST", "/api/setup/" + via,
                                                                      dict(form, machine="papaya", url="https://example.org", password=None, new_password=None))
                self.assertIn(status, (200, 303), reply)
                self.assertFalse(new.fresh())
                self.assertEqual(new.network_mode(), "accounts")
                new.lock_store()

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_pending_keys_on_the_login_page(self):
        import urllib.request
        from kiwiserver import web
        c = self.c
        c.switch_to_accounts()
        c.lock_store()
        c.role_note("mira")
        _, port = tk.serve_app(self, web.make_app(c), log_level="error")
        with urllib.request.urlopen("http://127.0.0.1:%d/login" % port, timeout=5) as reply:
            self.assertIn(c.unsaved()["text"], reply.read().decode())

    def test_a_stray_opening_file_cannot_switch_kind(self):
        c = self.c
        c.lock_store()
        util.write_text(c.open_file, "{}", 0o600)
        self.assertTrue(c.login(OLD))
        self.assertEqual(c.network_mode(), "password")
        self.assertTrue(os.path.exists(c.salt_file))

    def test_ssh_cannot_write_a_password_mode(self):
        c = self.c
        c.switch_to_accounts()
        _, files = c.export()
        with tempfile.TemporaryDirectory(dir=self.tmp) as tree:
            store.extract(store.snapshot(c.store.link), tree)
            util.write_bytes(os.path.join(tree, c.WHOSE), storeopen.encode(dict(c._whose(), mode="password", roles=False)))
            files[store.FILE] = store.encrypt_bytes(c.store.recipients, store.snapshot(tree))
        self.ssh_push(files)
        c.keys_follow()
        self.assertEqual(c.network_mode(), "accounts")
        self.assertTrue(c.roles_on())
        self.assertEqual(c._whose(), c._whose_read(c._persons_file()))
        self.assertFalse(os.path.exists(c.salt_file))
        self.assertIsNone(c.unsaved())

    def test_a_backup_whose_owners_cannot_be_read(self):
        """With one password it comes back and the owners are given again, as before there were accounts (outside review, 29 Dec 2026).
        With accounts nobody could log in without them: refused, and the machine stays empty."""
        c = self.c
        for accounts in (False, True):
            c.lock_store()
            self.assertTrue(c.login(OLD))
            record = os.path.join(c.store.link, "controllers.json")
            if accounts:
                c.switch_to_accounts()
            was = util.read_bytes(record)
            util.write_text(record, "{")
            archive = backup.create_copy(self.f)
            util.write_bytes(record, was)
            c.lock_store()
            new = self.node(os.path.join(self.tmp, "restore-%s" % accounts))
            if accounts:
                with self.assertRaises(storeopen.Damaged):
                    new.restore_run(new.setup_code(), NEW, archive, self.recovery)
                self.assertTrue(new.fresh())
            else:
                new.restore_run(new.setup_code(), NEW, archive, self.recovery)
                self.assertEqual(new.network_mode(), "password")
                self.assertIn("assign them again", str(new.audit_tail(9)))
                new.lock_store()
                self.assertTrue(new.login(NEW), new.login_why)
                new.lock_store()

    def test_accounts_restore_undo(self):
        self.c.switch_to_accounts()
        archive = backup.create_copy(self.f)
        self.c.lock_store()
        new = self.node(os.path.join(self.tmp, "restore"))
        settle = util.settle

        def cut(tmp, dest):
            settle(tmp, dest)
            if dest == new.store.file:
                raise Cut
        with mock.patch.object(util, "settle", cut), self.assertRaises(Cut):
            new.restore_run(new.setup_code(), NEW, archive, self.recovery)
        self.assertTrue(new.fresh())
        for name in (new.open_file, new.salt_file, new._persons_file(), new.store.file, new.store.recipients):
            self.assertFalse(os.path.exists(name), name)

    def test_auto_open_renews_and_rotation_rearms(self):
        c = self.c
        with mock.patch.object(control.Control, "_disk_encrypted", return_value=True):
            c.switch_to_accounts()
            old = storeopen.read(self.tmp)
            c.lock_store()
            after = self.node(self.tmp)
            self.assertTrue(after.try_auto())
            self.assertNotEqual(storeopen.read(self.tmp)["gen"], old["gen"])
            before = after._key()
            after.remove("laptop")
            self.assertNotEqual(after._key(), before)
            self.assertEqual(util.read_text(after.disk_key_file).strip(), after._key())

    def tang(self):
        kept, real = {}, subprocess.run
        self.down = ""

        def ring(cmd, **kw):
            if cmd[-3:-1] == ["control", "ring"]:
                if self.down == "ring":
                    return subprocess.CompletedProcess(cmd, 1, "", "Tang is down")
                return subprocess.CompletedProcess(cmd, 0, '{"url":"here","adv":{},"ring":"A","server":"one"}')
            if cmd[:2] == ["clevis", "encrypt"]:
                if self.down == "clevis":
                    raise subprocess.TimeoutExpired(cmd, 60)
                blob = os.urandom(16)
                kept[blob] = kw["input"]
                return subprocess.CompletedProcess(cmd, 0, blob)
            if cmd[:2] == ["clevis", "decrypt"]:
                return subprocess.CompletedProcess(cmd, 0, kept[kw["input"]])
            return real(cmd, **kw)

        self.enterContext(mock.patch.object(subprocess, "run", ring))
        self.enterContext(mock.patch.object(control.Control, "arm_auto", self.arm_auto))
        self.c.arm_auto()
        return kept

    def test_tang_follows_the_control_key(self):
        c = self.c
        kept = self.tang()
        c.switch_to_accounts()
        c.remove("laptop")
        key = c._key()
        self.assertEqual(kept[util.read_bytes(c.auto_file)], key.encode())
        c.lock_store()
        after = self.node(self.tmp)
        self.assertTrue(after.try_auto())
        self.assertEqual(after._key(), key)

    def test_nobody_waits_for_a_silent_tang_server(self):
        """45 seconds until clevis gives up: the lock is free meanwhile, and what a person did in that time counts."""
        c = self.c
        self.tang()
        c.switch_to_accounts()
        c.lock_store()
        after = self.node(self.tmp)
        asked = subprocess.run
        free = []

        def slow(cmd, **kw):
            if cmd[:2] == ["clevis", "decrypt"]:
                other = threading.Thread(target=lambda: free.append(after.lock.acquire(timeout=5)) or free[-1] and after.lock.release())
                other.start()
                other.join()
                after._held_closed = True           # a person pressed Lock meanwhile
            return asked(cmd, **kw)
        with mock.patch.object(subprocess, "run", slow):
            self.assertFalse(after.try_auto())
        self.assertEqual(free, [True])
        self.assertTrue(after.locked())

    def test_tang_down_at_removal_and_recovery(self):
        c = self.c
        c.switch_to_accounts()
        kept = self.tang()
        for failure in ("ring", "clevis"):
            self.down = failure
            old = c._control_key()
            with mock.patch.object(c.store, "swap", wraps=c.store.swap) as swap, mock.patch.object(util, "warn") as warn:
                if self.down == "ring":
                    c.remove("pixel")
                else:
                    c.lock_store()
                    self.assertTrue(c.open_with_recovery(self.recovery))
                self.assertIn("Tang", str(warn.call_args_list))
            swap.assert_called_once()
            for path in (c.auto_file, c.auto_file + ".json"):
                self.assertIsNone(swap.call_args.args[0][path][0])
                self.assertFalse(os.path.exists(path))
            self.assertNotEqual(c._control_key(), old)
            self.assertNotIn("pixel", dict(c.store.ways()))
            self.assertNotIn("pixel", storeopen.read(self.tmp)["for"])
            self.down = ""
            c.keys_follow()
            self.assertEqual(kept[util.read_bytes(c.auto_file)], c._key().encode())

    @unittest.skipUnless(tk._have_web(), "no web server")
    def test_spare_takes_the_right_copy(self):
        from kiwiserver import spareweb
        for accounts in (False, True):
            c = self.c
            if accounts:
                c.switch_to_accounts()
            work = os.path.join(self.tmp, "work")
            digest = spare.stage(self.tmp, work, c._key())
            self.assertEqual(spare.stage(self.tmp, work, c._key()), digest)
            gen = storeopen.read(self.tmp)["gen"] if accounts else None
            c.lock_store()
            for how in ("recovery", "device", "password"):
                with self.subTest(accounts=accounts, how=how), tempfile.TemporaryDirectory(dir=self.tmp) as folder:
                    dest = os.path.join(folder, "spare", digest)
                    shutil.copytree(os.path.join(work, "out"), dest)
                    util.write_text(os.path.join(folder, "spare", "now"), digest)
                    self.assertEqual(spare.received(folder)["wrong"], "")
                    self.assertEqual(os.path.isfile(os.path.join(dest, "control/salt")), not accounts)
                    self.assertEqual(os.path.isfile(os.path.join(dest, storeopen.FILE)), accounts)
                    done = threading.Event()
                    t = takeover.Taker(os.path.join(folder, "fleet.yaml"), "spare", again=done.set)
                    t._cli = lambda *a: {"state": "silent"}
                    if how == "device":
                        _, port = tk.serve_app(self, spareweb.make_app(t.path, taker=t), log_level="error")
                        api = controlsync.Api("http://127.0.0.1:%d" % port)
                        self.assertEqual(api.call("GET", "/api/spare/take")[0], 403)
                        if not accounts:
                            self.assertEqual(api.call("POST", "/api/spare/hello", {"name": "pixel"})[0], 404)
                            for body in ({"recovery": self.recovery}, {"gen": "y", "key": "z"}):
                                self.assertEqual(api.call("POST", "/api/spare/take", body),
                                                 (400, {"error": "a JSON object: {password, anyway}"}))
                            self.assertFalse(t.done)
                            continue
                        api.login("pixel", self.keys["pixel"], self.tmp, spare=True)
                        controlsync.take_over(api, key=self.keys["pixel"], network=self.network)
                    elif how == "password" and accounts:
                        with self.assertRaises(util.KiwiError):
                            t.start(OLD)
                        self.assertFalse(t.done)
                        continue
                    elif how == "recovery":
                        with self.assertRaises(util.KiwiError):
                            t.start(recovery=self.keys["pixel"])
                        t.start(recovery=self.recovery)
                    else:
                        t.start(OLD)
                    self.assertTrue(done.wait(10), t.error)
                    new = self.node(folder)
                    self.assertFalse(new.locked())
                    self.assertEqual(new.network_mode(), "accounts" if accounts else "password")
                    if accounts:
                        self.assertNotEqual(storeopen.read(folder)["gen"], gen)
                    else:
                        self.assertFalse(os.path.exists(new.open_file))
                    new.lock_store()
            if not accounts:
                self.assertTrue(c.login(OLD))

    def test_spare_rechecks_the_newest_roles(self):
        c = self.c
        c.switch_to_accounts()
        folder = os.path.join(self.tmp, "other")
        digest = spare.stage(self.tmp, folder, c._key())
        shutil.copytree(os.path.join(folder, "out"), os.path.join(folder, "spare", digest))
        util.write_text(os.path.join(folder, "spare", "now"), digest)
        t = takeover.Taker(os.path.join(folder, "fleet.yaml"), "spare", again=lambda: None)
        token = store._decrypt_blob(self.keys["pixel"], t.challenge("pixel")).decode()
        request = storeopen.unwrap(t.blob(token), self.keys["pixel"], self.network)
        c.lock_store()

        def hand(net, what, *more):
            if what != "hand":
                return {}
            out = more[1]
            os.makedirs(out)
            for name in ("secrets.age", "secrets.recipients", "fleet.yaml.age"):
                shutil.copy(os.path.join(self.tmp, name), out)
            shutil.copytree(c.dir, os.path.join(out, "control"))
            util.write_text(os.path.join(out, "control/roles.json"), '{"groups":{"mira":["operators"]}}', 0o600)
            return {"state": "handed"}

        t._cli = hand
        t.start(token=token, **request).join(10)
        self.assertFalse(t.done)
        self.assertIn("newest", t.error)
        self.assertFalse(os.path.exists(os.path.join(folder, store.FILE)))

    def test_what_waits_for_the_opening_keys_is_handed_over(self):
        """A role ended while the store was closed and the disk was full: in open-due alone, which stayed behind (outside review, 29 Dec 2026)."""
        c = self.c
        c.switch_to_accounts()
        folder = os.path.join(self.tmp, "other")
        digest = spare.stage(self.tmp, folder, c._key())
        shutil.copytree(os.path.join(folder, "out"), os.path.join(folder, "spare", digest))
        util.write_text(os.path.join(folder, "spare", "now"), digest)
        done, request = threading.Event(), self.request_key(c)
        c.lock_store()
        with mock.patch.object(util, "write_bytes", side_effect=OSError(errno.ENOSPC, "disk full")), mock.patch.object(util, "warn"):
            c.role_note("mira")
        self.assertTrue(os.path.exists(c._opening_note))
        t = takeover.Taker(os.path.join(folder, "fleet.yaml"), "spare", again=done.set)

        def hand(_net, what, *more):
            if what != "hand":
                return {}
            shutil.rmtree(more[1], ignore_errors=True)
            takeover.unpack(controlsync.pack(takeover.laid(self.tmp)), more[1])
            return {"state": "handed"}
        t._cli = hand
        token = store._decrypt_blob(self.keys["pixel"], t.challenge("pixel")).decode()
        t.start(token=token, **storeopen.unwrap(t.blob(token), self.keys["pixel"], self.network)).join(20)
        self.assertFalse(t.done)                            # (her own phone is no admin's any more)
        t.start(recovery=self.recovery)
        self.assertTrue(done.wait(20), t.error)
        new = self.node(folder)
        self.assertFalse(new.locked() or os.path.exists(new._opening_note))
        self.assertEqual(set(storeopen.read(folder)["for"]), {"laptop"})
        self.assertNotIn("pixel", dict(new.store.ways()))
        new.lock_store()
        self.assertFalse(new.open_with_key("pixel", **request))

    def test_spare_tokens(self):
        c = self.c
        c.switch_to_accounts()
        got = {"dir": self.tmp, "digest": spare.net_digest(self.tmp), "wrong": ""}
        t = takeover.Taker(c.fleet_path, "spare", clock=lambda: 1)
        with mock.patch.object(spare, "received", return_value=got):
            token = store._decrypt_blob(self.keys["pixel"], t.challenge("pixel")).decode()
            self.assertRegex(token, "^[a-zA-Z0-9_-]+$")
            self.assertEqual(t.blob(token), c.open_blob("pixel"))
            self.assertFalse(getattr(t, "tokens", {}))
            self.assertIsNone(t.blob(token + "A"))
            self.assertIsNone(t.blob("invalid"))
            self.assertIsNone(takeover.Taker(c.fleet_path, "spare", clock=t.clock).blob(token))
            with mock.patch.dict(got, digest="another"):
                self.assertIsNone(t.blob(token))
            with mock.patch.object(store.Store, "ways", return_value=[("pixel", store.public_of(self.keys["laptop"]))]):
                self.assertIsNone(t.blob(token))
            t.clock = lambda: 601
            self.assertIsNone(t.blob(token))

    def test_one_commit_at_every_cut(self):
        c = self.c
        c.answers.ready(self.f)
        c.store.sync()
        c.lock_store()
        self.cuts("accounts")
        self.cuts("recovery of a password network")
        self.assertTrue(c.login(OLD))
        c.switch_to_accounts()
        c.lock_store()
        for change in ("password", "renew", "remove", "demote", "recovery"):
            self.cuts(change)

    def cuts(self, change):
        target, by_password, new = 0, change in ("accounts", "recovery of a password network"), store.keygen(self.c.store.pq())
        while True:
            with self.subTest(change=change, target=target), tempfile.TemporaryDirectory(dir=self.tmp) as folder:
                for name in ("fleet.yaml.age", "secrets.age", "secrets.recipients", ".kiwi-state.json"):
                    shutil.copy(os.path.join(self.tmp, name), folder)
                shutil.copytree(self.c.dir, os.path.join(folder, "control"))
                c = self.node(folder)
                if by_password:
                    self.assertTrue(c.login(OLD))
                else:
                    self.assertTrue(c.open_with_key("pixel", **self.request_key(c)))
                    old = storeopen.read(folder)
                    request = self.request_key(c, "laptop")
                    secret = storeopen.unseal(old, request["gen"], request["key"], c._control_key())
                swap = os.path.join(folder, store.SWAP)
                journal = os.path.join(swap, "list")
                seen = []
                real, remove = util.settle, os.remove

                def step(name):
                    seen.append(name)
                    if len(seen) == target:
                        raise Cut()

                def put(tmp, dest):
                    if dest == journal:
                        step("before")
                    real(tmp, dest)
                    if dest == journal or os.path.dirname(tmp) == swap and os.path.dirname(dest) != swap:
                        step(dest)

                def drop(path, *args, **kwargs):
                    remove(path, *args, **kwargs)
                    if path == journal:
                        step("after")
                    elif isinstance(path, str) and path in (c.open_file, c.salt_file):
                        step(path)

                def renewed():
                    with mock.patch.object(c, "_second_look"):
                        c.recovery_take(OLD if by_password else None, new[1], store.copy_key_from(new[0]))

                with mock.patch.object(util, "settle", put), mock.patch.object(os, "remove", drop):
                    try:
                        {"accounts": c.switch_to_accounts, "password": lambda: c.switch_to_password(NEW),
                         "renew": c.renew_open, "remove": lambda: c.remove("laptop"),
                         "demote": lambda: c.role_note("anna")}.get(change, renewed)()
                    except Cut:
                        pass
                if not target:
                    self.assertEqual(seen.count("before"), 1)
                    self.assertEqual(seen[:2], ["before", journal])
                    if change in ("accounts", "password"):
                        self.assertEqual(seen[-2], c.salt_file)
                    self.assertEqual(seen[-1], "after")
                    count = len(seen)
                else:
                    self.assertEqual(len(seen), target)
                after = self.node(folder)
                if not after.locked():
                    after.lock_store()
                committed = target != 1
                password = change == "accounts" and not committed or change == "password" and committed or by_password and change != "accounts"
                self.assertEqual(after.network_mode(), "password" if password else "accounts")
                self.assertTrue(after.ready())
                self.assertEqual(after.damaged(), [])
                self.assertEqual(os.path.isfile(after.salt_file), password)
                self.assertEqual(os.path.isfile(after.open_file), not password)
                keys = [self.recovery, new[0]][::-1 if committed and change.startswith("recovery") else 1]
                for path in (after.store.file, after.fleet_path + ".age", after.answers.own):     # (one recovery key opens all of it, and no other any)
                    self.assertTrue(store.decrypt_file(keys[0], path))
                    with self.assertRaises(store.WrongKey):
                        store.decrypt_file(keys[1], path)
                if change.startswith("recovery"):
                    self.assertTrue(after.open_with_recovery(keys[0]))
                    self.assertEqual(copylogin.read(after.store.link)["key" if by_password else "recovery"],
                                     copylogin.pair(store.copy_key_from(keys[0]), OLD if by_password else None)[1])
                    self.assertFalse(store.copy_key_names_another(util.read_bytes(os.path.join(after.store.link, store.COPY_KEY_FOR)),
                                                                  util.read_text(after.store.recipients)))
                    after.lock_store()
                    if not by_password:                     # (opened with the recovery key: the devices' ways in are made anew)
                        old = storeopen.read(folder)
                elif change != "accounts" and not password:
                    self.assertEqual(storeopen.read(folder)["gen"] != old["gen"], committed)
                if committed and change in ("remove", "demote"):
                    self.assertNotIn("laptop", dict(after.store.ways()))
                    self.assertFalse(after.open_with_key("laptop", **request))
                    with self.assertRaises(store.WrongKey):
                        store.decrypt_file(secret, after.store.file)
                    if not target:
                        current = util.read_bytes(after.open_file)
                        util.write_bytes(after.open_file, storeopen.encode(old), 0o600)
                        self.assertFalse(after.open_with_key("pixel", **self.request_key(after)))
                        self.assertTrue(after.locked())
                        util.write_bytes(after.open_file, current, 0o600)
                if password:
                    self.assertTrue(after.login(OLD if by_password else NEW))
                else:
                    self.assertTrue(after.open_with_key("pixel", **self.request_key(after)))
                self.assertTrue(after.answers.held())
                after.lock_store()
            if target == count:
                break
            target += 1


if __name__ == "__main__":
    unittest.main()
