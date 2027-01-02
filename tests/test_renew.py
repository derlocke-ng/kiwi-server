"""A newer OS image for a master in RAM (renew.py, backlog 332): from its provider's storage to a machine that is well on it, and
back when it is not. A provider and a machine are played here; the process that does it is ended at every single step."""
import argparse
import ast
import contextlib
import datetime
import functools
import io
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import careful, cli, connect, control as controlmod, facts, iso, jobsummary, osimage, remote, renew, thin, ui, util  # noqa: E402
from kiwiserver.targets.coreos_ram import live as ram, renewal  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402
import test_kiwiserver as tk  # noqa: E402

OLD, NEW = "45.20261118.3.0", "45.20261201.3.0"
TRIFLE, GATE = "kiwi-trifle-1798123456.iso", "kiwi-gate-1798123456.iso"     # their own images at the provider


class Cut(BaseException):
    """The process that does it is gone (no `except` of the code sees that)."""


class World:
    """A server at a provider with its image storage, and the network's memory of it."""

    def __init__(self, tmp):
        self.now, self.log, self.ops, self.cut = 1000.0, [], 0, None
        self.store, self.attached, self.power_on = {TRIFLE: OLD}, TRIFLE, True
        self.runs, self.up_at, self.role = OLD, 0.0, True       # the release it runs, when it answers, has it its role
        self.starts = {OLD: True, NEW: True}                    # does a machine come up on this release
        self.sick, self.away, self.undeletable, self.other_gone = [], False, set(), ""
        self.refused = set()                                    # images the provider does not attach
        self.state, self.kept = {}, []
        self.containers = b""
        path = os.path.join(tmp, "trifle.yaml")
        util.write_text(path, "hosts:\n  trifle: {target: coreos-ram, vps: {server: 7}}\n")
        self.fleet = cli.config.Fleet.load(path)
        self.host = self.fleet.hosts["trifle"]

    def op(self, what):
        """One thing that is done; the cut comes right before it, or right after."""
        if self.cut == (self.ops, "before"):
            raise Cut()
        self.ops += 1
        self.log.append(what)

    def after(self):
        if self.cut == (self.ops - 1, "after"):
            raise Cut()

    # the provider
    def _there(self):
        if self.away:
            raise KiwiError("netcup is not reachable: no route")

    def upload_iso(self, key, media, say=None, sha256=None):
        self._there()
        self.op("upload " + key)
        self.store[key] = NEW
        self.after()

    def delete_iso(self, key):
        self._there()
        self.op("delete " + key)
        if key in self.undeletable:
            raise KiwiError("netcup DELETE /users/1/isos/%s: 500 try later" % key)
        if key not in self.store:
            raise KiwiError("netcup DELETE /users/1/isos/%s: 404 not found" % key)
        del self.store[key]
        self.after()

    def attached_iso(self, _sid):
        self._there()
        return self.attached

    def stored_isos(self):
        self._there()
        return list(self.store)

    def attach_iso(self, _sid, key):
        self._there()
        assert not self.power_on, "attached while it runs"
        if key in self.refused:
            raise KiwiError("netcup POST /servers/7/iso: 422 no such image")
        self.op("attach " + key)
        self.attached = key
        self.after()

    def client_state(self, _sid):
        self._there()
        return "RUNNING" if self.power_on else "SHUTOFF"

    def power(self, _sid, on, restore=False):
        self._there()
        self.op("on" if on else "off")
        self.power_on = on
        if on:
            self.boot()
        self.after()

    def boot(self):
        self.runs, self.role = self.store.get(self.attached, ""), False
        self.up_at = self.now + 60 if self.starts.get(self.runs) else 1e12

    # the machine
    def run(self, _tgt, script):
        if not self.power_on or self.now < self.up_at:
            raise KiwiError("no route to host")
        if "ps --format" in script:
            return self.containers
        if "systemctl reboot" in script:
            self.op("reboot")
            self.boot()
            self.after()
            return b""
        return ("image %s\n%s\n" % (self.runs, "ready" if self.role else "blank")).encode()

    def send(self):
        self.op("role")
        self.role = True
        self.after()

    def ready(self):
        if self.other_gone:
            raise renew.NotNow("trifle is the only master left (%s)" % self.other_gone)

    def change(self, fn):
        self.op("note")
        fn(self.state)
        self.after()

    def sleep(self, s):
        self.now += s

    def renewal(self):
        client = types.SimpleNamespace(find=lambda ref: {"id": int(ref), "ipv4Addresses": [{"ip": "203.0.113.8"}, {"ip": "203.0.113.9"}]},
                                       upload_iso=self.upload_iso, delete_iso=self.delete_iso, attached_iso=self.attached_iso,
                                       stored_isos=self.stored_isos, attach_iso=self.attach_iso, state=self.client_state, power=self.power)
        said = []
        r = renew.Renewal(self.fleet, self.host, client, lambda: self.state, self.change, self.send, lambda: list(self.sick),
                          lambda: self.kept.append(self.role), self.ready, say=said.append, run=self.run,
                          reach=lambda h: "core@trifle", clock=lambda: self.now, sleep=self.sleep)
        r.said = said
        return r

    def media(self):
        path = self.fleet.resolve_path(self.host.name + ".iso")
        util.write_text(path, "RAM")
        util.write_text(path + ".bare", "bare")
        cli.installmod.made(self.host, path)
        return path

    def begin(self, key="new.iso"):
        r = self.renewal()
        with mock.patch.object(thin, "size", lambda p: 1 << 30):
            r.begin(7, self.media(), key, NEW, OLD)
        return r

    def done(self):
        return [x for x in self.log if x != "note"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.w = World(self.tmp)

    def settled(self, w, on):
        """It runs, on this release, with its role; one image is left at the provider, the one it starts from."""
        self.assertEqual((w.power_on, w.runs, w.role), (True, on, True))
        self.assertEqual(list(w.store), [w.attached])
        self.assertEqual(w.store[w.attached], on)
        self.assertNotIn(renew.KEY, w.state)


class TestTheChange(Base):
    def test_a_refused_first_power_request_keeps_only_a_turn_already_in_use(self):
        for earlier in (True, False):
            with self.subTest(earlier=earlier):
                w = World(self.tmp)
                r = w.begin()
                r.turn = types.SimpleNamespace(pending=earlier)
                r.reach = mock.Mock(side_effect=remote.Unreachable("no address answers"))
                refused = KiwiError("provider refused")
                refused.kind = "refused"
                with mock.patch.object(r.provider, "power", side_effect=refused), self.assertRaisesRegex(KiwiError, "provider refused"):
                    r._switch_off(r.rec(), w.attached)
                self.assertEqual(r.turn.pending, earlier)

    def test_only_a_known_refusal_can_give_back_a_resumed_turn(self):
        refused = KiwiError("refused")
        refused.status = 1
        for error, pending in ((refused, False), (OSError("lost the reply"), True)):
            with self.subTest(error=error):
                w = World(self.tmp)
                r = w.begin()
                r.turn = types.SimpleNamespace(pending=False)
                r.run = mock.Mock(side_effect=error)
                with self.assertRaises(renew.NotNow):
                    r._down(True, False)
                self.assertEqual(r.turn.pending, pending)
                self.assertNotIn("off", w.log)

    def test_only_a_reboot_that_cut_its_own_connection_continues(self):
        for unopened in (True, False):
            w = World(self.tmp)
            r = w.begin()

            def run(tgt, script):
                if "systemctl reboot" not in script:
                    return w.run(tgt, script)
                if not unopened:
                    w.run(tgt, script)
                error = KiwiError("SSH stopped")
                error.status, error.unopened = 255, unopened
                raise error

            r.run = run
            if unopened:
                with self.assertRaises(renew.NotNow):
                    r.step()
                self.assertNotIn("off", w.log)
                self.assertFalse(r.rec()["down"])
            else:
                r.step()
                self.assertIn("off", w.log)
                self.assertEqual(r.rec()["phase"], "boot")

    def test_only_the_recorded_release_counts_as_back(self):
        for version in ("45.20261215.3.0", "", NEW):
            with self.subTest(version=version):
                w = World(self.tmp)
                r = w.begin()
                r.note(phase="return", started=True)
                w.runs = version
                self.assertFalse(r.step())
                w.now += renew.BACK
                self.assertRaises(renew.Stuck, r.step)
                self.assertFalse(r.settle_for())
                self.assertEqual((r.outcome, w.done(), r.rec()["phase"]), ("", ["upload new.iso"], "return"))
                self.assertFalse(renew.failed(w.state, "trifle"))
                w.runs = OLD
                self.assertTrue(r.step())
                self.assertEqual(r.outcome, "back")
                self.settled(w, OLD)

    def test_a_busy_machine_is_neither_done_nor_waited_for_forever(self):
        for phase, version in (("boot", NEW), ("return", OLD)):
            with self.subTest(phase=phase):
                w = World(self.tmp)
                r = w.begin()
                r.note(phase=phase, started=True)
                r.look = lambda: (version, "busy")
                self.assertFalse(r.step())
                w.now += renew.BACK
                self.assertRaises(renew.Stuck, r.step)
                self.assertFalse(r.settle_for())
                self.assertEqual(w.done(), ["upload new.iso"])

    def test_another_image_chosen_while_the_change_waited_stays(self):
        for phase in ("switch", "back"):
            with self.subTest(phase=phase):
                w = World(self.tmp)
                r = w.begin()
                r.note(phase=phase)
                w.attached, w.runs, w.power_on = "mine.iso", "45.20261215.3.0", False
                w.store[w.attached] = w.runs
                self.assertRaises(renew.Stuck, r.step)
                self.assertEqual((w.attached, w.done()), ("mine.iso", ["upload new.iso"]))
                w.power_on = True
                w.attached = TRIFLE if phase == "switch" else "new.iso"      # the machine alone says it
                self.assertRaises(renew.Stuck, r.step)
                self.assertEqual(w.done(), ["upload new.iso"])

    def test_a_record_from_before_the_attachment_was_noted(self):
        """A change that the release before began. It did not write down what was attached: that is no other image."""
        w = self.w
        r = w.begin()
        w.attached = "elsewhere.iso"
        w.store[w.attached] = w.runs

        def before(state):
            rec = state[renew.KEY][r.host.name]
            del rec["attached"]
            rec["old"] = ""
        r.change(before)
        self.assertIn(r.step(), (False, None))
        self.assertEqual((w.attached, w.power_on), ("new.iso", True))

    def test_an_interrupted_switch_without_the_attachment_on_record(self):
        """The record before Kiwi noted the attachment. The old image was still attached but missing from the storage list."""
        w, key = self.w, "kiwi-trifle-1798123457.iso"
        w.store, w.power_on, w.role = {key: NEW}, False, False
        w.state = {renew.KEY: {"trifle": {"phase": "switch", "server": 7, "new": key, "old": "", "version": NEW, "had": OLD,
                                           "drop": [], "tries": 0, "since": 1000, "before": [], "down": True, "at": 1000, "by": renew.me(w.fleet)}}}
        w.other_gone = "gate is down"
        self.assertEqual(w.renewal().through(), "done")
        self.assertEqual(w.done(), ["attach " + key, "on", "role"])
        self.settled(w, NEW)

    def test_a_failed_power_on_goes_back_to_the_working_image(self):
        w = self.w
        power, refused = w.power, []

        def start(sid, on):
            if on and w.attached == "new.iso":
                refused.append(w.attached)
                raise KiwiError("cannot start this image")
            power(sid, on)
            w.other_gone = "gate is down"
        w.power = start
        r = w.begin()
        for _ in range(renew.TRIES):
            with contextlib.suppress(KiwiError):
                w.renewal().step()
        self.assertEqual((len(refused), r.rec()["phase"], w.power_on), (renew.TRIES, "back", False))
        self.assertEqual(w.renewal().through(), "back")
        self.assertEqual(w.done()[-4:], ["attach " + TRIFLE, "on", "role", "delete new.iso"])
        self.settled(w, OLD)

    def test_a_late_power_off_keeps_the_record_until_power_is_back(self):
        for change in ("other master", "window", "attachment", "more lost replies", "no earlier image"):
            with self.subTest(change=change):
                w = World(self.tmp)
                if change == "no earlier image":
                    w.store.clear()
                power = w.power
                w.power = mock.Mock(side_effect=KiwiError("no reply"))
                r = w.begin()
                self.assertRaises(KiwiError, r.step)
                w.now += 60
                w.role = True                       # back from its own reboot, the provider still says RUNNING
                if change == "other master":
                    w.other_gone = "gate is down"
                elif change == "window":
                    r.note(until=1)
                elif change == "attachment":
                    w.attached = "mine.iso"
                    w.store[w.attached] = OLD
                for _ in range(renew.TRIES + 1):
                    with contextlib.suppress(KiwiError):
                        w.renewal().step()
                    self.assertTrue(r.rec().get("off"))
                    self.assertIn("new.iso", w.store)
                w.power = power
                w.power(7, False)                   # only now does the provider finish the first request
                with contextlib.suppress(renew.Stuck):
                    w.renewal().through()
                self.assertTrue(w.power_on)
                self.assertFalse(r.rec())
                if change == "attachment":
                    self.assertEqual((w.attached, w.store["mine.iso"]), ("mine.iso", OLD))
                else:
                    self.settled(w, NEW)

    def test_a_lost_power_off_reply_never_sends_a_second_request(self):
        for phase in ("switch", "back"):
            with self.subTest(phase=phase):
                w = World(self.tmp)
                r = w.begin()
                if phase == "back":
                    r.step()
                    w.now += 60
                    w.send()
                    r.note(phase="back", started=True)
                w.log = []
                r.client.power = mock.Mock(side_effect=KiwiError("reply lost"))
                self.assertRaises(KiwiError, r.step)
                r.client.power.assert_called_once_with(7, False)
                w.now += 60
                w.send()
                for _ in range(renew.TRIES + 1):
                    with contextlib.suppress(KiwiError):
                        w.renewal().step()         # another request would succeed at once
                    w.now += 60
                self.assertEqual(w.done(), ["reboot", "role"])
                self.assertTrue(r.rec()["off"])
                w.power(7, False)                 # only now does the first request take effect
                self.assertEqual(w.renewal().through(), "done" if phase == "switch" else "back")
                self.settled(w, NEW if phase == "switch" else OLD)

    def test_a_power_off_that_was_never_sent_is_asked_for_again(self):
        """Kiwi ended between its note and the request: the server would have run on, and every look would have waited for good."""
        w = World(self.tmp)
        r = w.begin()
        r.client.power = mock.Mock(side_effect=KiwiError("cut"))
        self.assertRaises(KiwiError, r.step)
        w.now += renew.STOPPING - 1
        self.assertRaisesRegex(KiwiError, "not switched the server off yet", w.renewal().step)
        w.now += 2
        self.assertEqual(w.renewal().through(), "done")
        self.settled(w, NEW)

    def test_only_a_server_that_is_off_can_have_its_image_changed(self):
        w = self.w
        r = w.begin()
        r.client.power = mock.Mock()        # the request got through, but power-off is still to come
        with contextlib.suppress(KiwiError):
            r.step()
        self.assertTrue(r.rec().get("off"))
        self.assertEqual(w.attached, TRIFLE)
        w.power(7, False)
        w.other_gone = "gate is down"
        r.step()                           # the reply to power-on also comes before the server is on
        self.assertTrue(r.rec().get("off"))
        self.assertFalse(w.power_on)
        self.assertEqual(w.renewal().through(), "done")
        self.settled(w, NEW)

    def test_going_back_waits_for_the_other_master_too(self):
        w = self.w
        r = w.begin()
        r.note(phase="back", started=True)
        w.attached, w.runs, w.other_gone = "new.iso", NEW, "gate is down"
        self.assertRaises(renew.NotNow, r.step)
        self.assertEqual((r.rec()["phase"], w.done()), ("back", ["upload new.iso"]))
        w.other_gone = ""
        self.assertEqual(r.through(), "back")
        self.settled(w, OLD)

    def test_a_lost_reply_or_a_busy_role_is_no_permission_to_cut_power(self):
        for state, down in (("unreachable", False), ("unreachable", True), ("busy", False), ("busy", True)):
            with self.subTest(state=state, down=down):
                w = World(self.tmp)
                r = w.begin()
                r.note(phase="back", started=True, down=down)
                w.attached, w.runs = "new.iso", NEW
                if state != "busy":
                    w.other_gone = "gate is down"
                r.look = lambda: ("", state) if state == "unreachable" else (NEW, state)
                self.assertRaises(renew.NotNow, r.step)
                self.assertEqual((r.rec()["phase"], w.done()), ("back", ["upload new.iso"]))
                w.other_gone = "gate is down"
                r.note(down=True)
                r.look = lambda: (NEW, "blank")
                self.assertFalse(r.step())      # already down and empty: the other master needs no protection from it
                self.assertEqual(w.attached, TRIFLE)

    def test_silence_after_an_answer_does_not_allow_a_rollback(self):
        for answer in ("ready", "busy", "blank"):
            with self.subTest(answer=answer):
                w = World(self.tmp)
                w.begin().step()
                w.now += 60
                w.sick, w.role = ["ring:7500"], answer == "ready"
                r = w.renewal()
                if answer == "busy":
                    r.look = lambda: (NEW, "busy")
                self.assertFalse(r.step())
                w.up_at, w.other_gone = 1e12, "gate is down"
                w.now += renew.BACK
                self.assertFalse(w.renewal().step())
                w.log = []
                self.assertRaises(renew.NotNow, w.renewal().step)
                self.assertEqual((w.done(), w.power_on, r.rec()["phase"]), ([], True, "back"))

    def test_a_failed_role_can_leave_the_vpn_running(self):
        w = self.w
        w.begin().step()
        w.now += 60

        def fail():
            w.containers = b"km-vpn-server\nkm-pihole\n"
            raise KiwiError("missing container image")
        r = w.renewal()
        r.role = fail
        for _ in range(renew.TRIES):
            self.assertFalse(r.step())
        w.other_gone, w.log = "gate is down", []
        self.assertRaises(renew.NotNow, w.renewal().step)
        self.assertEqual((r.rec()["phase"], w.done()), ("back", []))
        w.other_gone = ""
        self.assertEqual(w.renewal().through(), "back")
        self.settled(w, OLD)

    def test_a_master_still_blank_after_its_last_try_can_go_back(self):
        w = self.w
        w.begin().step()
        w.now += 60
        w.other_gone = "gate is down"
        r = w.renewal()
        r.role = mock.Mock(side_effect=KiwiError("role failed"))
        for _ in range(renew.TRIES):
            self.assertFalse(r.step())
        self.assertEqual((r.role.call_count, r.rec()["phase"], w.role), (renew.TRIES, "back", False))
        self.assertEqual(w.renewal().through(), "back")
        self.settled(w, OLD)

    def test_an_upload_does_not_replace_an_image_of_the_same_name(self):
        w = self.w
        w.store["new.iso"] = "mine"
        self.assertRaises(KiwiError, w.begin)
        self.assertEqual((w.store["new.iso"], w.done()), ("mine", []))

    def test_an_attachment_changed_while_powering_off_is_left_alone_and_power_is_restored(self):
        w = self.w
        power = w.power

        def changed(sid, on):
            power(sid, on)
            if not on:
                w.attached = "mine.iso"
        w.power = changed
        r = w.begin()
        with self.assertRaises(renew.Stuck) as said:
            r.step()
        self.assertEqual((w.power_on, w.attached, w.done()), (True, "mine.iso", ["upload new.iso", "reboot", "off", "on", "delete new.iso"]))
        self.assertIn("switched back on", str(said.exception))
        self.assertFalse(r.rec())

    def test_another_image_chosen_before_the_power_on_reply(self):
        w = self.w
        w.store["mine.iso"] = OLD
        r = w.begin()

        def power(sid, on):
            if on:
                w.attached = "mine.iso"
            w.power(sid, on)
            if on:
                raise Cut()
        r.client.power = power
        self.assertRaises(Cut, r.step)
        self.assertRaises(renew.Stuck, w.renewal().step)
        self.assertEqual((w.power_on, w.attached, w.store["mine.iso"]), (True, "mine.iso", OLD))
        self.assertFalse(r.rec())

    def test_switched_on_by_hand_after_the_new_image_was_attached(self):
        """The cut comes before our own power-on, and a person starts the server at the provider: it runs the new image, so the
        change goes on instead of waiting for a power-off that is long done."""
        w = self.w
        r = w.begin()
        attach = r.client.attach_iso

        def cut(sid, key):
            attach(sid, key)
            raise Cut()
        r.client.attach_iso = cut
        self.assertRaises(Cut, r.step)
        self.assertTrue(r.rec().get("off"))
        w.power(1, True)
        r = w.renewal()
        self.assertRaises(renew.NotNow, r.step)     # it still starts: nothing to see yet
        w.sleep(600)
        r.step()
        self.assertEqual(r.rec().get("phase"), "boot")
        self.assertFalse(r.rec().get("off"))

    def test_a_cut_after_power_off_and_a_refused_power_on(self):
        w = self.w
        r = w.begin()
        power = w.power

        def cut(sid, on):
            power(sid, on)
            w.attached = "mine.iso"
            raise Cut()
        r.client.power = cut
        self.assertRaises(Cut, r.step)
        refused = mock.Mock(side_effect=KiwiError("cannot power on"))
        with mock.patch.object(w, "power", refused):
            for _ in range(renew.TRIES + 1):
                with self.assertRaisesRegex(renew.Stuck, r"Server 7 is off.*Start.*provider"):
                    w.renewal().step()
                self.assertTrue(r.rec())
        self.assertEqual(refused.call_args_list, [mock.call(7, True)] * (renew.TRIES + 1))
        with mock.patch.object(w, "power"):          # even a successful reply is not enough while the provider still says off
            self.assertRaises(renew.Stuck, w.renewal().step)
            self.assertTrue(r.rec())
        self.assertRaises(renew.NotNow, w.begin, "third.iso")
        self.assertRaises(renew.Stuck, w.renewal().step)
        self.assertEqual((w.power_on, w.attached, w.done()), (True, "mine.iso", ["upload new.iso", "reboot", "off", "on", "delete new.iso"]))
        self.assertFalse(r.rec())

    def test_an_image_selected_again_stays_even_at_a_later_cleanup(self):
        for later in (False, True):
            with self.subTest(later=later):
                w = World(self.tmp)
                r = w.begin()
                r.step()
                w.now += 60
                if later:
                    w.undeletable.add(TRIFLE)
                    self.assertTrue(r.step())
                    w.undeletable.clear()
                    w.now += renew.CLEAN_AGAIN
                w.log, w.attached = [], TRIFLE
                self.assertTrue(w.renewal().step())
                self.assertIn(TRIFLE, w.store)
                self.assertNotIn("delete " + TRIFLE, w.done())
                self.assertFalse(r.rec())           # theirs from now on: it stands in the way of no later update
                w.begin("third.iso")
                self.assertEqual(r.rec()["old"], TRIFLE)

    def test_one_that_never_answered_goes_back_whatever_the_other_master_does(self):
        """Both masters away: nothing else would bring the network back."""
        w = self.w
        w.starts[NEW] = False
        r = w.begin()
        self.assertFalse(r.step())
        w.other_gone = "gate is down"
        self.assertEqual(r.through(), "back")
        self.assertEqual((w.attached, w.runs, w.power_on), (TRIFLE, OLD, True))

    def test_one_that_answers_again_waits_for_the_other_master(self):
        w = self.w
        w.starts[NEW] = False
        r = w.begin()
        self.assertFalse(r.step())
        w.now += renew.BACK
        self.assertFalse(r.step())                  # it said nothing: back to the one before
        self.assertFalse(r.rec().get("answered"))
        w.up_at, w.role, w.other_gone = 0, True, "gate is down"
        self.assertRaises(renew.NotNow, r.step)     # it is up after all, and carries the network alone
        self.assertEqual((w.attached, w.power_on), ("new.iso", True))
        w.up_at = 1e12                              # losing it again does not undo that answer
        self.assertRaises(renew.NotNow, w.renewal().step)
        self.assertEqual((w.attached, w.power_on), ("new.iso", True))

    def test_a_refused_turn_does_not_spend_a_role_try_on_either_image(self):
        w = self.w
        r = w.begin()
        r.role = mock.Mock(side_effect=renew.NotNow("the other master is away"))
        with self.assertRaises(renew.NotNow):
            r._settle(True)
        r.note(phase="return", started=True)
        w.role = False
        with self.assertRaises(renew.NotNow):
            r.step()
        self.assertFalse(r.rec().get("tries"))

    def test_a_failed_role_on_return_does_not_finish_the_change(self):
        w = self.w
        r = w.begin()
        r.note(phase="return", started=True)
        w.role = False
        r.role = mock.Mock(side_effect=KiwiError("role failed"))
        with self.assertRaises(renew.Stuck):
            for _ in range(renew.TRIES + 1):
                self.assertFalse(r.step())
        self.assertRaises(renew.Stuck, r.step)
        self.assertEqual((r.role.call_count, w.done()), (renew.TRIES, ["upload new.iso"]))
        w.role = True
        self.assertEqual(r.through(), "back")
        self.settled(w, OLD)

    def test_a_failed_role_without_a_way_back_runs_out_of_tries_too(self):
        w = self.w
        w.attached, w.store = None, {}
        r = w.begin()
        r.note(update=False)              # a role alone: once it is there, no container update is owed
        r.role = mock.Mock(side_effect=KiwiError("role failed"))
        self.assertRaises(renew.Stuck, r.through)
        self.assertRaises(renew.Stuck, r.step)
        self.assertEqual(r.role.call_count, renew.TRIES)
        self.assertFalse(r.settle_for())
        w.role = True                       # somebody helped it
        self.assertTrue(r.step())
        self.settled(w, NEW)

    def test_the_ram_image_is_checked_after_the_health_check_and_during_upload(self):
        w = self.w
        r, media = w.renewal(), w.media()
        r.well = lambda: util.write_text(media, "disk installer") or []
        with self.assertRaises(KiwiError):
            r.begin(7, media, "new.iso", NEW, OLD)
        self.assertEqual(w.done(), [])
        with mock.patch.object(w, "upload_iso", wraps=w.upload_iso) as upload:
            w.begin()
            self.assertEqual(upload.call_args.kwargs["sha256"], util.sha256_file(media))

    def test_an_update_checks_the_server_again_after_building_before_the_upload(self):
        w = self.w
        r = w.renewal()
        r.well = lambda: os.environ.update(KIWI_NEVER="203.0.113.9") or []
        with mock.patch.dict(os.environ, KIWI_NEVER=""), self.assertRaisesRegex(renew.Stuck, "KIWI_NEVER"):
            r.begin(7, w.media(), "new.iso", NEW, OLD)
        self.assertEqual(w.done(), [])
        self.assertFalse(r.rec())

    def test_a_resumed_update_checks_before_reboot_and_power_off(self):
        for never in ("7", "203.0.113.9"):
            for running in (True, False):
                with self.subTest(never=never, running=running):
                    w = World(self.tmp)
                    w.begin()
                    w.power_on = running
                    with mock.patch.dict(os.environ, KIWI_NEVER=never), self.assertRaisesRegex(renew.Stuck, "KIWI_NEVER"):
                        w.renewal().step()
                    self.assertEqual(w.done(), ["upload new.iso"])
        w = World(self.tmp)
        w.begin()
        r = w.renewal()
        r.client.find = mock.Mock(return_value={"id": 8})
        with self.assertRaisesRegex(renew.Stuck, "server 8"):
            r.step()
        self.assertEqual(w.done(), ["upload new.iso"])

    def test_a_new_update_cannot_drop_another_servers_images(self):
        w = self.w
        r = w.begin()
        with self.assertRaisesRegex(renew.Stuck, "server"):
            r.begin(8, w.media(), "different.iso", NEW, OLD)
        self.assertEqual(r.rec()["server"], 7)
        self.assertEqual(w.done(), ["upload new.iso"])

    def test_recovery_after_a_provider_change_uses_the_recorded_login(self):
        w = self.w
        w.power_on = False
        rec = dict(phase="switch", server=7, off=True, new="new.iso", old=TRIFLE)
        cli.change_state(w.fleet, lambda st: st.update(os_image={"trifle": rec}))
        w.host.cfg["vps"]["provider"] = "shed"
        api = w.renewal().client
        api.power = mock.Mock(wraps=w.power)
        with mock.patch.object(cli, "_image_store", return_value=api) as store, self.assertRaisesRegex(renew.Stuck, "switched back on"):
            cli.finish_image(argparse.Namespace(), w.fleet, w.host, None, None)
        store.assert_called_once_with(w.fleet, w.host, "netcup")
        api.power.assert_called_once_with(7, True)
        self.assertTrue(w.power_on)

    def test_a_change_after_the_reboot_stops_the_power_off(self):
        w = self.w
        r = w.begin()
        down = r._down
        with mock.patch.dict(os.environ, KIWI_NEVER=""):
            r._down = lambda *a: (down(*a), os.environ.update(KIWI_NEVER="7"))
            with self.assertRaisesRegex(renew.Stuck, "KIWI_NEVER"):
                r.step()
        self.assertEqual(w.done(), ["upload new.iso", "reboot"])

    def test_recovery_never_starts_a_protected_server(self):
        for never in ("7", "007", "203.0.113.9"):
            with self.subTest(never=never):
                w = World(self.tmp)
                w.begin().note(off=True, stopping=1000)
                w.power_on = False
                r = w.renewal()
                with mock.patch.dict(os.environ, KIWI_NEVER=never), self.assertRaisesRegex(renew.Stuck, r"(?i)server 7 is off.*start.*provider"):
                    r.step()
                self.assertFalse(w.power_on)
                self.assertTrue(r.rec()["off"])
                self.assertEqual(w.done(), ["upload new.iso"])

    def test_recovery_uses_the_recorded_number_even_when_a_nickname_disappears(self):
        w = self.w
        r = w.begin()
        util.write_text(w.fleet.path, util.read_text(w.fleet.path).replace("server: 7", "server: west"))
        r.note(off=True, stopping=1000, server="007", image=dict(r.rec()["image"], ref="west"))
        w.power_on = False
        r = w.renewal()

        def find(ref):
            if ref == "west":
                raise KiwiError("no such nickname")
            return {"id": int(ref)}
        r.client.find = mock.Mock(side_effect=find)
        r.client.power = mock.Mock(wraps=w.power)
        r.step()
        self.assertFalse(r.rec()["stopping"])
        self.assertTrue(w.power_on)
        r.client.power.assert_called_once_with(7, True)
        self.assertEqual(r.client.find.call_args_list, [mock.call("7")])

    def test_an_update_checks_what_the_provider_attached(self):
        r = self.w.begin()
        r.client.attach_iso = mock.Mock()
        with self.assertRaises(KiwiError):
            r.step()
        self.assertNotIn("on", self.w.done())

    def test_settings_that_changed_since_keep_the_master_running(self):
        """Its scratch disk set after the image was made: the new image never goes to the server, and it is not switched off for it.
        Set while it goes off: the image before starts again, also when it is not known by its name."""
        original = util.read_text(self.w.fleet.path)
        other = original.replace("target:", "ram: {scratch_disk: /dev/vda}, target:")
        for late in (False, True):
            for known in (True, False):
                with self.subTest(late=late, known=known):
                    util.write_text(self.w.fleet.path, original)
                    w = World(self.tmp)
                    r = w.begin()
                    if not known:
                        r.note(old="")
                    if late:
                        off = r._switch_off
                        r._switch_off = lambda *a: (off(*a), util.write_text(w.fleet.path, other))[0]
                    else:
                        util.write_text(w.fleet.path, other)
                    for _ in range(renew.TRIES + 3):
                        with contextlib.suppress(KiwiError):
                            r.step()
                        w.now += 60
                    self.assertTrue(w.power_on)
                    self.assertEqual(w.runs, OLD)
                    self.assertFalse([x for x in w.done() if x.startswith("attach") and x != "attach " + str(r.rec().get("old") or TRIFLE)])
                    if not late:
                        self.assertNotIn("off", w.done())
        util.write_text(self.w.fleet.path, original)

    def only_image_left(self, w):
        image = cli.installmod.built(w.fleet.resolve_path("trifle.iso"))
        self.assertEqual(w.state, {"server_installs": {"netcup:7": dict(image, key=w.attached, ref="7", pending=False, media=image["id"])}})

    def test_a_restart_after_an_update_checks_the_new_images_scratch_disk(self):
        w = self.w
        original = util.read_text(w.fleet.path)
        util.write_text(w.fleet.path, original.replace("target:", "ram: {scratch_disk: /dev/vda}, target:"))
        w.host = cli.config.Fleet.load(w.fleet.path).hosts["trifle"]
        w.state["server_installs"] = {"netcup:7": dict(cli.installmod.disks(w.host), key=TRIFLE, media="first", pending=False, ref="7")}
        self.assertEqual(w.begin().through(), "done")
        cli.statemod._write(w.fleet.dir, w.state)
        util.write_text(w.fleet.path, original)
        with self.assertRaises(KiwiError):
            cli.installmod.check_attached(w.fleet, w, 7, restart=True)

    def test_a_newer_image(self):
        w = self.w
        self.assertEqual(w.begin().through(), "done")
        self.assertEqual(w.done(), ["upload new.iso", "reboot", "off", "attach new.iso", "on", "role", "delete " + TRIFLE])
        self.settled(w, NEW)
        self.assertEqual(w.kept, [True, True])          # what it holds in RAM: after the upload, and right before it goes
        self.only_image_left(w)

    def test_an_image_that_does_not_start(self):
        w = self.w
        w.starts[NEW] = False
        r = w.begin()
        self.assertEqual(r.through(), "back")
        self.assertIn("did not answer within 15 minutes", r.why)
        self.assertEqual(w.done()[-5:], ["off", "attach " + TRIFLE, "on", "role", "delete new.iso"])
        self.assertEqual((w.runs, list(w.store), w.attached), (OLD, [TRIFLE], TRIFLE))
        self.assertEqual(renew.failed(w.state, "trifle")["version"], NEW)
        # not tried again unasked for a week; a newer one is
        self.assertTrue(renew.held(w.state, "trifle", NEW, now=w.now + 86400))
        self.assertFalse(renew.held(w.state, "trifle", NEW, now=w.now + 8 * 86400))
        self.assertFalse(renew.held(w.state, "trifle", "45.20261215.3.0", now=w.now))
        self.assertTrue(renew.held(w.state, "trifle", NEW, now=w.now + 7.02 * 86400))        # (the window a week later, some minutes on)
        # asked for again, it is, and a success forgets the failure
        w.starts[NEW] = True
        self.assertEqual(w.begin("again.iso").through(), "done")
        self.settled(w, NEW)
        self.only_image_left(w)

    def test_an_image_on_which_it_is_not_well(self):
        w = self.w
        r = w.begin()
        w.sick = ["its VPN server is not up"]
        self.assertEqual(r.through(), "back")
        self.assertEqual(r.why, "its VPN server is not up")
        self.assertEqual(w.done().count("role"), 2)     # (once on each: its role ran, it is only asked again whether it is well)
        self.assertEqual(w.attached, TRIFLE)

    def test_the_image_before_cannot_be_started_any_more(self):
        """Deleted at the provider meanwhile, or a fault there: on again from the new one, never left switched off."""
        w = self.w
        w.refused = {TRIFLE}
        w.starts[NEW] = False
        r = w.begin()
        up = w.sleep

        def later(s):                       # (its first start failed for a reason that passed)
            up(s)
            if "back" in str(w.state.get(renew.KEY)):
                w.starts[NEW] = True
        w.sleep = later
        r.sleep = later
        self.assertEqual(r.through(), "done")
        self.assertIn("the OS image before cannot be started", " ".join(r.said))
        self.settled(w, NEW)
        self.only_image_left(w)

    def test_not_well_on_the_new_one_and_the_one_before_is_gone(self):
        w = self.w
        r = w.begin()
        w.refused, w.sick = {TRIFLE}, ["its VPN server is not up"]
        with self.assertRaises(renew.Stuck) as e:
            r.through()
        self.assertIn("does not work on its new OS image (its VPN server is not up), and the one before cannot be started", str(e.exception))
        self.assertEqual((w.power_on, w.runs, w.role), (True, NEW, True))
        n = len(w.done())
        for _ in range(5):                  # it stays there: no more restarts
            with self.assertRaises(renew.Stuck):
                w.renewal().step()
        self.assertEqual(len(w.done()), n)
        w.sick = []                         # somebody mended it: the next look ends the change
        self.assertTrue(w.renewal().step())
        self.settled(w, NEW)

    def test_dead_on_the_new_one_and_the_one_before_is_gone(self):
        """It is not switched off and on for ever: twice at most, then it stays on and the job ends."""
        w = self.w
        w.refused, w.starts[NEW] = {TRIFLE}, False
        with self.assertRaises(renew.Stuck) as e:
            w.begin().through()
        self.assertIn("the one before cannot be started at its provider", str(e.exception))
        self.assertTrue(w.power_on)
        n = len(w.done())
        self.assertLessEqual(w.done().count("off"), 2)
        for _ in range(100):                # the look every minute
            w.now += 60
            with contextlib.suppress(KiwiError):
                w.renewal().step()
        self.assertEqual((len(w.done()), w.power_on), (n, True))
        w.up_at = 0                         # somebody helped it
        self.assertEqual(w.renewal().through(), "done")
        self.settled(w, NEW)

    def test_one_look_that_does_not_reach_it_restarts_nothing(self):
        w = self.w
        r = w.begin()
        w.refused, w.sick = {TRIFLE}, ["its VPN server is not up"]
        with self.assertRaises(renew.Stuck):
            r.through()
        n, w.now, w.up_at = len(w.done()), w.now + 7200, w.now + 7260
        for _ in range(5):
            with self.assertRaises(renew.Stuck):
                w.renewal().step()
        self.assertEqual((len(w.done()), w.power_on), (n, True))

    def test_a_provider_that_does_not_switch_it_off(self):
        """Its own restart once, not with every look: a master that reboots every minute serves nobody."""
        for phase in ("switch", "back"):
            with self.subTest(phase=phase):
                w = self.w = World(self.tmp)
                w.begin()
                if phase == "back":
                    w.attached, w.runs = "new.iso", NEW
                    w.change(lambda state: state[renew.KEY]["trifle"].update(phase="back", why="not well"))
                switch, w.log = w.power, []

                def power(sid, on, w=w, switch=switch):
                    if not on:
                        raise KiwiError("netcup PATCH /servers/7: 503 busy")
                    switch(sid, on)
                w.power = power
                for _ in range(2 if phase == "switch" else 60):
                    w.now += 60
                    with contextlib.suppress(KiwiError):
                        w.renewal().step()
                    w.role = True           # (the look every minute sends it its role)
                self.assertEqual((w.done(), w.power_on), (["reboot"], True))
                w.power = switch
                w.renewal().through()
                self.settled(w, NEW if phase == "switch" else OLD)
                self.assertEqual(w.done().count("reboot"), 1)

    def test_blank_and_the_other_master_went_away_meanwhile(self):
        """It rebooted for the change and its provider did not switch it off: it holds nothing any more, so it goes on. With
        its role again it stays."""
        for role in (False, True):
            with self.subTest(role=role):
                w = self.w = World(self.tmp)
                w.begin()
                switch = w.power
                w.power = lambda sid, on: (_ for _ in ()).throw(KiwiError("netcup PATCH /servers/7: 503 busy"))
                with self.assertRaises(KiwiError):
                    w.renewal().step()
                w.now, w.power, w.other_gone, w.role = w.now + 120, switch, "gate-b is gone", role
                if role:
                    self.assertRaises(renew.NotNow, w.renewal().through)
                else:
                    self.assertEqual(w.renewal().through(), "done")
                self.settled(w, OLD if role else NEW)

    def test_a_provider_that_does_not_take_it_is_no_fault_of_the_image(self):
        w = self.w
        w.refused = {"new.iso"}
        r = w.begin()
        self.assertEqual((r.through(), r.started), ("back", False))
        self.assertIn("could not be started there", " ".join(r.said))
        self.settled(w, OLD)                # (with its role)
        self.assertEqual(w.state, {})       # no mark: tried again at the next window

    def test_a_refused_attachment_without_a_stored_image_still_gets_power(self):
        w = self.w
        w.store, w.refused = {}, {"new.iso"}       # the previous image is still attached
        r = w.begin()
        for _ in range(renew.TRIES + 1):
            with contextlib.suppress(KiwiError):
                w.renewal().step()
        self.assertEqual((w.power_on, w.attached), (True, TRIFLE))
        self.assertEqual(w.done().count("off"), 1)
        self.assertFalse(r.rec())

    def test_an_image_that_is_attached_and_no_longer_stored_is_no_way_back(self):
        """netcup, 23 Dec 2026: 404 for the image a master had run from for ten days. It went off and on for nothing."""
        w = self.w
        w.store = {}
        w.sick = []
        r = w.begin()
        self.assertIn("not in the provider's storage any more", r.said[0])
        self.assertIn("no way back", r.said[1])
        self.assertEqual(r.rec()["old"], "")
        w.sick = ["dns:down"]
        self.assertRaisesRegex(renew.Stuck, "no earlier one at its provider", r.through)
        self.assertEqual((w.power_on, w.runs, w.done().count("on")), (True, NEW, 1))
        w = World(self.tmp)
        w.store = {}
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1"}):
            self.assertRaisesRegex(KiwiError, "not by itself", w.begin)
        self.assertEqual((w.done(), w.state), ([], {}))

    def test_what_was_not_well_before_is_no_fault_of_the_image(self):
        w = self.w
        w.sick = ["ring:7501"]
        r = w.begin()
        self.assertIn("not counted against it: ring:7501", " ".join(r.said))
        w.sick = ["ring:7501"]
        self.assertEqual((r.through(), r.left), ("done", ["ring:7501"]))
        self.settled(w, NEW)
        w = World(self.tmp)                 # (the same container, by another word)
        w.sick = ["km-chat:unhealthy"]
        r = w.begin()
        w.sick = ["km-chat:starting"]
        self.assertEqual(r.through(), "done")
        w = World(self.tmp)                 # (and one more thing is its fault)
        w.sick = ["ring:7501"]
        r = w.begin()
        w.sick = ["ring:7501", "dns:down"]
        self.assertEqual((r.through(), r.why), ("back", "dns:down"))

    def test_a_master_that_is_not_well_gets_no_new_image(self):
        """Its VPN server was down before and after: that passed as well, and the image before was deleted (a review, 23 Dec 2026)."""
        for bad in ("its VPN server is not up", "its Pi-hole does not answer", "trifle does not answer (ssh: no route: 1)", "trifle (exit 255)", "?"):
            with self.subTest(bad=bad):
                w = World(self.tmp)
                w.sick = ["km-chat:unhealthy", bad]
                self.assertRaisesRegex(KiwiError, "is not well now", w.begin)
                self.assertEqual((w.done(), w.state), ([], {}))

    def test_no_image_before_no_way_back(self):
        w = self.w
        w.attached, w.store = None, {}
        w.starts[NEW] = False
        r = w.begin()
        self.assertIn("no way back", r.said[0])
        self.assertRaises(renew.Stuck, r.through)
        self.assertEqual(w.store, {"new.iso": NEW})     # (nothing else to start from: it stays)
        w.starts[NEW], w.up_at = True, 0                # somebody helped it at the provider: the next look ends it
        self.assertEqual(w.renewal().through(), "done")
        self.settled(w, NEW)

    def test_the_provider_goes_away_while_it_is_off(self):
        w = self.w
        r = w.begin()
        power = w.power

        def off(sid, on):
            power(sid, on)
            if not on and "gone" not in w.log:
                w.away, w.back = True, w.now + 45
                w.log.append("gone")
        w.power = off
        sleep = w.sleep

        def nap(s):
            sleep(s)
            w.away = w.away and w.now < w.back
        w.sleep = nap
        r = w.renewal()
        self.assertIn(r.through(), ("done", "back"))
        self.assertTrue(w.power_on)
        self.assertEqual(list(w.store), [w.attached])

    def test_it_loses_its_power_while_it_starts(self):
        w = self.w
        r = w.begin()
        self.assertFalse(r.step())
        w.power_on = False
        self.assertEqual(r.through(), "done")
        self.settled(w, NEW)
        self.assertEqual(w.log.count("on"), 2)

    def test_an_image_that_switches_it_off_every_time(self):
        w = self.w
        w.starts[NEW] = False
        boot = w.boot

        def off():
            boot()
            w.power_on = w.runs != NEW
        w.boot = off
        self.assertEqual(w.begin().through(), "back")
        self.assertEqual((w.runs, w.power_on, w.log.count("on")), (OLD, True, 1 + renew.TRIES + 1))

    def test_the_provider_stays_away(self):
        w = self.w
        r = w.begin()
        w.away = True
        with self.assertRaises(KiwiError) as e:
            r.through()
        self.assertIn("It goes on when the provider answers", str(e.exception))
        self.assertEqual((w.runs, w.power_on), (OLD, True))         # (asked before it goes down: nothing happened to it)
        w.away = False
        w.renewal().through()
        w.role or w.send()
        self.assertEqual(list(w.store), [w.attached])

    def test_the_other_master_goes_away_while_it_uploads(self):
        w = self.w
        r = w.begin()
        w.other_gone = "compote is unreachable"
        self.assertRaises(renew.NotNow, r.through)
        self.assertEqual(w.done(), ["upload new.iso", "delete new.iso"])
        self.settled(w, OLD)

    def test_the_other_master_goes_away_during_the_last_backup_or_reboot(self):
        for when in ("backup", "reboot"):
            with self.subTest(when=when):
                w = World(self.tmp)
                r = w.begin()
                w.log = []

                def gone(*args):
                    w.other_gone = "gate is down"
                if when == "backup":
                    r.keep = gone
                else:
                    r.sleep = lambda s: (w.sleep(s), gone())
                self.assertRaises(renew.NotNow, r.step)
                self.assertEqual((w.power_on, w.done()), (True, [] if when == "backup" else ["reboot"]))
                w.now += 60
                self.assertRaises(renew.NotNow, w.renewal().step)
                self.assertTrue(w.power_on)
                self.assertEqual(r.rec()["phase"], "switch")
                w.other_gone = ""
                w.now += 60
                self.assertEqual(w.renewal().through(), "done")
                self.assertEqual(w.done().count("reboot"), 1)
                self.settled(w, NEW)

    def test_a_master_that_waits_after_its_reboot_has_its_role(self):
        """An update from a person's computer: nobody looks every minute, and it stayed blank with the other master away."""
        w = self.w
        r = w.begin()
        w.log = []
        run = w.run

        def alone(tgt, script):
            out = run(tgt, script)
            if "systemctl reboot" in script:
                w.other_gone = "gate is down"
            return out
        r.run = alone
        self.assertRaises(renew.NotNow, r.through)
        self.assertEqual((w.power_on, w.runs, w.role, w.done()), (True, OLD, True, ["reboot", "role"]))
        self.assertEqual(r.rec()["phase"], "switch")
        w.other_gone = ""
        self.assertEqual(w.renewal().through(), "done")
        self.settled(w, NEW)

    def test_its_window_ends_while_it_restarts(self):
        """The change is given up and its record goes: it stayed blank, because nothing said any more that it was taken down."""
        w = self.w
        r = w.begin()
        run = w.run

        def alone(tgt, script):
            out = run(tgt, script)
            if "systemctl reboot" in script:
                w.other_gone, w.now = "gate is down", w.now + 3600
            return out
        r.run = alone
        r.note(until=int(w.now) + 1800)
        self.assertRaises(renew.NotNow, r.through)
        self.assertEqual((w.power_on, w.runs, w.role), (True, OLD, True))
        self.settled(w, OLD)

    def test_a_provider_that_is_ill_is_no_server_that_is_gone(self):
        w = self.w
        r = w.begin()
        for said, there in (("netcup GET /servers/7/iso: 502 upstream: 404 page", True), ("netcup GET /servers/7/iso: 404 not found", False)):
            with self.subTest(said=said):
                r.client.attached_iso = mock.Mock(side_effect=KiwiError(said))
                r.clean(["new.iso"], force=True)
                self.assertEqual("new.iso" in w.store, there, (r.said, r.rec()))

    def test_a_hold_on_return_also_checks_health(self):
        r = self.w.begin()
        r.note(phase="return", started=True, off=False, images_left=True, tries=0)
        r.role = mock.Mock(side_effect=renew.ImagesWaiting("trifle"))
        r.well = mock.Mock(side_effect=[[], ["ring:7500"]])
        self.assertRaises(renew.ImagesWaiting, r.step)
        with self.assertRaisesRegex(renew.Stuck, "ring:7500"):
            r.step()
        self.assertEqual(r.well.call_count, 2)
        self.assertEqual(r.rec()["phase"], "return")

    def test_waiting_containers_do_not_restart_the_only_master_that_went_back(self):
        w = self.w
        r = w.begin()
        r.note(phase="return", started=True, off=False, images_left=True, tries=0, since=int(w.now))
        w.other_gone, w.log = "gate is down", []
        self.assertRaises(renew.NotNow, r.step)
        self.assertEqual((w.done(), r.rec()["images_left"]), ([], True))
        w.other_gone = ""
        self.assertTrue(r.step())
        self.assertIn("role", w.done())

    def test_waiting_containers_do_not_restart_the_only_master(self):
        w = self.w
        r = w.begin()
        while r.rec().get("phase") != "boot":
            r.step()
        w.now, w.role, w.other_gone = w.now + 60, True, "gate is down"      # the role is on, its containers' update is not done
        w.log = []
        self.assertTrue(r.rec()["images_left"])
        self.assertRaises(renew.NotNow, r.step)
        self.assertEqual((w.done(), r.rec()["images_left"]), ([], True))
        w.role = False                                  # blank: it gets its role whatever the other one does
        r.step()
        self.assertEqual(w.done()[:1], ["role"])

    def test_the_image_before_started_by_hand_ends_the_way_back(self):
        """Going back was cut right after the image before was attached, and a person switched the server on."""
        w = self.w
        r = w.begin()
        r.note(phase="back", why="its role failed", started=True, off=True, starting=False, attached=TRIFLE, last=TRIFLE)
        w.power_on = False
        w.power(7, True)
        w.now += 120
        self.assertEqual((w.runs, w.role), (OLD, False))
        self.assertEqual(w.renewal().through(), "back")
        self.settled(w, OLD)

    def test_an_upload_whose_reply_was_lost_leaves_no_image(self):
        w = self.w
        real = w.upload_iso

        def lost(key, media, say=None, sha256=None):
            real(key, media)
            raise KiwiError("netcup is not reachable: timed out")
        w.upload_iso = lost
        self.assertRaises(KiwiError, w.begin, cli._iso_key(w.host))
        self.assertEqual(list(w.store), [TRIFLE])
        self.assertNotIn(renew.KEY, w.state)

    def test_what_it_holds_is_not_overwritten_by_a_blank_machine(self):
        w = self.w
        r = w.begin()
        w.role = False                                  # it restarted meanwhile: nothing in RAM
        r.through()
        self.assertEqual(w.kept, [True])                # only the copy from before


class TestItsStorage(Base):
    def test_a_persons_image_is_replaced_but_stays_in_storage(self):
        for key in ("mine.iso", "kiwi-trifle-mine.iso", "kiwi-trifle-b-1798123456.iso", "kiwi-trifle-1798123456.iso.copy"):
            with self.subTest(key=key):
                w = World(self.tmp)
                w.store, w.attached = {key: OLD}, key
                with mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1"):
                    r = w.begin()
                    self.assertEqual(r.through(), "done")
                self.assertEqual((w.power_on, w.attached, w.store), (True, "new.iso", {key: OLD, "new.iso": NEW}))
                self.assertTrue(any(key in line and "stays" in line for line in r.said), r.said)
                r.note(phase="clean", server=7, drop=[key])       # a list of things to delete says nothing about who made them
                self.assertTrue(w.renewal().step())
                self.assertNotIn("delete " + key, w.done())
                self.assertIn(key, w.store)

    def test_a_refused_upload_never_deletes_the_image_that_got_there_first(self):
        w = self.w

        def refused(key, media, say=None, sha256=None):
            w.store[key] = "mine"
            raise KiwiError("netcup POST: 409 already exists")
        w.upload_iso = refused
        key = cli._iso_key(w.host)
        self.assertRaises(KiwiError, w.begin, key)
        w.renewal().step()
        self.assertEqual((w.done(), w.store.get(key)), ([], "mine"))

    def test_uploads_in_the_same_second_have_different_names(self):
        with mock.patch.object(cli.time, "time", return_value=1798123456):
            self.assertNotEqual(cli._iso_key(self.w.host), cli._iso_key(self.w.host))

    def test_never_two_old_images(self):
        """Each carries its SSH host key. One that cannot be deleted is tried again, and until then no other one goes up."""
        w = self.w
        w.undeletable = {TRIFLE}
        self.assertEqual(w.begin().through(), "done")
        self.assertEqual(renew.record(w.state, "trifle")["drop"], [TRIFLE])
        self.assertRaises(KiwiError, w.begin, "third.iso")
        self.assertEqual(set(w.store), {"new.iso", TRIFLE})
        w.undeletable = set()
        r = w.renewal()
        self.assertTrue(r.step())                       # (every minute: asked of the provider twice an hour)
        self.assertIn(TRIFLE, w.store)
        w.now += renew.CLEAN_AGAIN + 1
        self.assertTrue(r.step())
        self.settled(w, NEW)

    def test_a_provider_that_is_away_at_the_clean_up_fails_no_update(self):
        w = self.w
        r = w.begin()
        attached, gone = w.attached_iso, []

        def away(sid):
            if r.rec().get("phase") == "clean":
                gone.append(1)
                raise KiwiError("netcup did not answer")
            return attached(sid)
        w.attached_iso = away
        r = w.renewal()
        self.assertEqual(r.through(), "done")
        self.assertTrue(gone)
        self.assertEqual(renew.record(w.state, "trifle")["drop"], [TRIFLE])      # with a later look
        w.attached_iso = attached
        w.now += renew.CLEAN_AGAIN + 1
        self.assertTrue(w.renewal().step())
        self.settled(w, NEW)

    def test_an_image_chosen_while_it_goes_down_leaves_it_on(self):
        w = self.w
        r = w.begin()
        run = w.run

        def chosen(tgt, script):
            out = run(tgt, script)
            if "systemctl reboot" in script:
                w.attached = "mine.iso"
            return out
        w.run = chosen
        r = w.renewal()
        with self.assertRaises(renew.Stuck) as said:
            r.step()
        self.assertNotIn("switched off", str(said.exception))
        self.assertTrue(w.power_on)

    def test_one_that_is_gone_already_is_deleted(self):
        w = self.w
        r = w.begin()
        del w.store[TRIFLE]
        self.assertEqual(r.through(), "done")
        self.settled(w, NEW)

    def test_an_upload_that_fails_leaves_nothing(self):
        w = self.w
        with mock.patch.object(w, "upload_iso", side_effect=KiwiError("netcup's storage refused the ISO: 500")):
            self.assertRaises(KiwiError, w.begin)
        self.settled(w, OLD)

    def test_another_controller_took_it_over_meanwhile(self):
        w = self.w
        up = w.upload_iso

        def slow(key, media, say=None, sha256=None):
            up(key, media)
            w.state[renew.KEY]["trifle"].update(new="theirs.iso", by="another")
        w.upload_iso = slow
        self.assertRaises(KiwiError, w.begin)
        self.assertNotIn("new.iso", w.store)
        self.assertEqual(renew.record(w.state, "trifle")["new"], "theirs.iso")      # theirs is left alone


class TestACutAnywhere(Base):
    def test_every_step(self):
        """The control node restarts, a power cut: at every step, before it and after it, on an image that starts and on one that
        does not. The next process finds what the network remembers, and nothing else."""
        for starts in (True, False):
            whole = World(self.tmp)
            whole.starts[NEW] = starts
            key = cli._iso_key(whole.host)
            whole.begin(key).through()
            for n in range(whole.ops):
                for when in ("before", "after"):
                    w = World(self.tmp)
                    w.starts[NEW], w.cut = starts, (n, when)
                    try:
                        w.begin(key).through()
                    except Cut:
                        pass
                    w.cut = None
                    w.now += 60
                    with self.subTest(starts=starts, step=n, when=when, log=w.log[-3:]):
                        if w.power_on and w.renewal().rec().get("stopping"):
                            # A cut just before sending looks exactly like a cut just after acceptance. Only seeing it off
                            # can settle that, or that nothing came of it for STOPPING seconds. No second request before.
                            before = w.done()
                            self.assertRaises(KiwiError, w.renewal().step)
                            self.assertEqual(w.done(), before)
                            self.assertTrue(w.renewal().rec()["off"])
                            w.now += renew.STOPPING
                        for _ in range(200):            # the look every minute, a new process each time
                            if w.renewal().step():
                                break
                            w.now += 60
                        self.assertTrue(w.power_on)
                        self.assertLessEqual(w.up_at, w.now)
                        self.assertIn(w.runs, (OLD, NEW) if starts else (OLD,))
                        if not w.role:                  # back, or never begun: the look sends the role as after any start
                            w.send()
                        self.settled(w, w.runs)
                        self.assertLessEqual(w.log.count("attach " + key), 1)


class TestWhoDoesIt(Base):
    def test_one_process_at_a_time(self):
        with renew.alone(self.w.fleet, "trifle") as a, renew.alone(self.w.fleet, "trifle") as b, renew.alone(self.w.fleet, "compote") as c:
            self.assertEqual((a, b, c), (True, False, True))
        with renew.alone(self.w.fleet, "trifle") as again:
            self.assertTrue(again)

    def test_another_controllers_is_left_to_it_until_it_stands_still(self):
        rec = {"by": "other", "phase": "boot", "at": 1000}
        self.assertFalse(renew.ours(rec, "me", now=1000 + 600))
        self.assertTrue(renew.ours(rec, "me", now=1000 + 3600))
        self.assertFalse(renew.ours(dict(rec, phase="upload"), "me", now=1000 + 3600))     # (an upload takes as long as it takes)
        self.assertTrue(renew.ours(dict(rec, by="me"), "me", now=1001))


class TestTheDisk(Base):
    def file(self, *parts, size=1):
        p = os.path.join(self.tmp, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write("x" * size)
        return p

    def test_no_room_is_said_before_anything_happens(self):
        cache = os.path.join(self.tmp, "cache")
        with mock.patch.object(thin, "wanted", lambda: True):
            with self.assertRaises(KiwiError) as e:
                renew.room(cache, self.tmp, NEW, free=lambda d: 2 << 30)
            self.assertIn("2.1 GB are free on this disk, 2.4 GB are needed. Nothing was changed", str(e.exception))
            renew.room(cache, self.tmp, NEW, free=lambda d: 3 << 30)
            self.file("cache", "fedora-coreos-%s-live-iso.x86_64.iso" % NEW)
            renew.room(cache, self.tmp, NEW, free=lambda d: 1 << 20)       # it is there already: thin media take a few KB
        with mock.patch.object(thin, "wanted", lambda: False):              # a controller keeps the image whole
            self.assertRaises(KiwiError, renew.room, cache, self.tmp, NEW, lambda d: 2 << 30)

    def test_the_stock_images_nothing_needs_go(self):
        used = self.file("cache", "fedora-coreos-%s-live-iso.x86_64.iso" % OLD)
        self.file("cache", "fedora-coreos-%s-live-iso.x86_64.iso" % NEW)
        self.file("cache", "fedora-coreos-%s-live-iso.x86_64.iso.sig" % NEW)
        self.file("cache", "debian-13.iso")
        media = self.file("media", "quince", "quince.iso.thin")
        with open(media, "w") as fh:
            fh.write('{"base": "%s", "ranges": []}' % used)
        cache = os.path.join(self.tmp, "cache")
        with mock.patch.object(thin, "wanted", lambda: False):
            self.assertEqual(renew.tidy(cache, os.path.join(self.tmp, "media")), [])        # a controller's own: they stay
        with mock.patch.object(thin, "wanted", lambda: True):
            self.assertEqual(renew.tidy(cache, os.path.join(self.tmp, "media")), ["fedora-coreos-%s-live-iso.x86_64.iso" % NEW])
        self.assertEqual(sorted(os.listdir(cache)), ["debian-13.iso", os.path.basename(used)])

    def test_the_release_of_a_stock_image(self):
        self.assertEqual(renew.stock_version("/c/fedora-coreos-%s-live-iso.x86_64.iso" % NEW), NEW)
        self.assertRaises(KiwiError, renew.stock_version, "/c/fedora-coreos-%s-live-iso.aarch64.iso" % NEW)
        self.assertRaises(KiwiError, renew.stock_version, "/c/debian.iso")


class TestWhatIsShown(unittest.TestCase):
    IMAGE = {"version": OLD, "days": 35, "newer": NEW, "waits": 16 * 86400}

    def rows(self, was=None, quiet=(), can=True):
        problems = [facts.problem("warn", "an update has waited", "image-waits", "An update has waited 16 days")]
        notes = [facts.Note("a newer OS image is out", "Update pending", "x")]
        new = renew.told(self.IMAGE, was or {}, problems, notes, quiet, can)
        return new, problems, notes

    def test_update_is_offered_where_it_can_bring_one(self):
        new, (p,), _notes = self.rows()
        self.assertEqual((new, [a["do"] for a in p["actions"]]), (False, ["machine:update:{host}"]))
        new, (p,), _notes = self.rows(can=False)
        self.assertEqual((p["actions"], p["hint"]), ([], facts.HINTS["image-waits"]))

    def test_an_image_that_did_not_work(self):
        was = {"version": NEW, "before": OLD, "at": 1, "why": "it did not answer within 15 minutes"}
        new, (p,), notes = self.rows(was)
        self.assertEqual((new, p["title"], p["line"], notes), (True, "OS update failed", "It runs %s again" % OLD, []))
        self.assertIn("did not answer within 15 minutes", p["text"])
        new, problems, notes = self.rows(was, quiet=["image-failed"])
        self.assertEqual((new, problems, [n.title for n in notes]), (False, [], ["OS update failed"]))
        # it has just started and not asked yet (the drill, 23 Dec 2026); on the newest image by hand, it is no news any more
        for image, said in ((dict(self.IMAGE, newer="", waits=0), True), (dict(self.IMAGE, version=NEW, newer="", waits=0), False)):
            problems = []
            self.assertEqual((renew.told(image, was, problems, [], (), True), len(problems)), (said, int(said)))
        # a release after that one: it is news again, no failure
        self.assertEqual(self.rows(dict(was, version="45.20261125.3.0"))[1][0]["key"], "image-waits")


class TestUpdateNetwork(tk.Base):
    """`apply --update --careful --reboot` (Update network) over two masters in RAM, and the control node's look at them."""

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(target="coreos-ram", disk=None), "hosts": {
            "gate": {"role": "master", "vps": {"server": 7}, "master": self.master()},
            "gate-b": {"role": "master", "vps": {"server": 8}, "master": self.master(mesh_subnet="10.9.0.0/16")}}})
        tk.write(self.f.resolve_path("secrets/netcup.token"), "{}")
        self.w = {"gate": World(self.tmp), "gate-b": World(self.tmp)}
        self.now, self.log, self.newest = [2e9], [], NEW
        self.roles = lambda name: 0
        self.images = lambda name: 0
        self.answers = {}
        for name, w in self.w.items():
            w.fleet = self.f
            w.op = lambda what, name=name: self.log.append("%s: %s" % (name, what))
            w.attached = "kiwi-%s-1798123456.iso" % name
            w.store = {w.attached: OLD}

    def client(self):
        by_id = {7: self.w["gate"], 8: self.w["gate-b"]}

        def on(sid, what, *a):
            by_id[sid].now = self.now[0]
            return getattr(by_id[sid], what)(*a)

        def owner(key):
            return self.w["gate-b" if "gate-b" in key else "gate"]
        return types.SimpleNamespace(
            upload_iso=lambda key, media, say=None, sha256=None: owner(key).upload_iso(key, media), delete_iso=lambda key: owner(key).delete_iso(key),
            stored_isos=lambda: [k for w in self.w.values() for k in w.store],
            attached_iso=lambda sid: on(sid, "attached_iso", sid), attach_iso=lambda sid, key: on(sid, "attach_iso", sid, key),
            state=lambda sid: on(sid, "client_state", sid), power=lambda sid, up: on(sid, "power", sid, up), find=lambda ref: {"id": int(ref)})

    def run_cli(self, *args, call=None):
        out, err = io.StringIO(), io.StringIO()
        name_of = lambda tgt: tgt.split("@")[-1].split(".")[0]      # noqa: E731

        def run(tgt, text, data=None, runner=None, **kw):
            w = self.w[name_of(tgt)]
            w.now = self.now[0]
            said = w.run(tgt, text)
            if "OSTREE_VERSION" in text or "ROLE" in text:
                return said
            return said.split(b"\n")[1] if ram.STATE_PROBE in text else b""

        def role(tgt, script, prefix="", **k):
            name = name_of(tgt)
            if script == cli.UPDATE_IMAGES:
                if self.answers.get(name):
                    k["images"].append("images: " + self.answers[name].pop(0))
                return self.images(name), tgt
            self.w[name].send()
            return self.roles(name), tgt

        def nap(s):
            self.now[0] += s

        def build(_r, host, cache):
            o = types.SimpleNamespace(iso=os.path.join(self.tmp, "output", host.name, host.name + ".iso"))
            tk.write(o.iso, "its image")
            tk.write(o.iso + ".bare", "no role in it")
            return o
        with contextlib.ExitStack() as st:
            for p in (mock.patch.object(remote, "run", run), mock.patch.object(remote, "run_apart", role),
                      mock.patch.object(remote, "answering", lambda h: remote.target(h)),
                      mock.patch.object(connect, "resolves", lambda n, s: True),
                      mock.patch.object(careful, "to_ask", lambda r, roles, h: ([], False)),
                      mock.patch.object(careful, "answers", lambda *a, **k: []),
                      mock.patch.object(careful, "heard", lambda h, tgt, *a, **k: ("one", [])),
                      mock.patch.object(careful, "master_back", lambda h, tgt, *a, **k: []),
                      mock.patch.object(osimage, "latest", lambda stream: self.newest),
                      mock.patch.object(iso, "fcos_base_iso", lambda tc, stream, cache: "/c/fedora-coreos-%s-live-iso.x86_64.iso" % NEW),
                      mock.patch.object(iso, "room_for", lambda *a, **k: None), mock.patch.object(renewal, "room", lambda *a, **k: None),
                      mock.patch.object(cli.Renderer, "_build", build), mock.patch.object(cli, "_image_store", lambda fleet, h: self.client()),
                      mock.patch.object(renew, "Renewal", functools.partial(renew.Renewal, run=run, clock=lambda: self.now[0], sleep=nap)),
                      contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
                st.enter_context(p)
            rc = call() if call else cli.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def update(self, *names):
        return self.run_cli("apply", self.f.path, "--update", "--careful", "--reboot", *(names or ("gate", "gate-b")))

    def test_apply_restores_the_live_master_before_its_role_and_saves_only_after_success(self):
        events = []
        with mock.patch.object(cli.systems.get("coreos-ram"), "persistence") as get:
            get.return_value.restore.side_effect = lambda h, tgt: events.append("restore")
            get.return_value.save.side_effect = lambda fleet, h, tgt: events.append("save")
            for result, wanted in [(1, ["restore", "role"]), (0, ["restore", "role", "save"])]:
                events.clear()
                self.roles = lambda name: events.append("role") or result
                rc, out, err = self.run_cli("apply", self.f.path, "gate")
                self.assertEqual(rc, result, out + err)
                self.assertEqual(events, wanted)

    def test_apply_without_running_neither_restores_nor_saves_the_live_master(self):
        with mock.patch.object(cli.systems.get("coreos-ram"), "persistence") as get:
            rc, out, err = self.run_cli("apply", self.f.path, "gate", "--no-run")
            self.assertEqual(rc, 0, out + err)
            get.assert_not_called()

    def test_one_after_the_other(self):
        rc, out, err = self.update()
        self.assertEqual(rc, 0, err)
        did = [x.split(" ")[0] + x.split(" ")[1] for x in self.log]
        one = ["role", "upload", "reboot", "off", "attach", "on", "role", "delete"]
        self.assertEqual(did, ["gate:" + x for x in one] + ["gate-b:" + x for x in one])       # never both away
        for name, w in self.w.items():
            self.assertEqual((w.runs, list(w.store.values())), (NEW, [NEW]))
            self.assertIn("%s: back from its reboot, on OS image %s (before: %s)" % (name, NEW, OLD), out)
            lines = [ln for ln in out.splitlines() if ln.endswith("%s: its OS update waits for a reboot: rebooting it from the new image" % name)]
            self.assertEqual([(s["name"], s["step"]) for s in jobsummary.summarize([name], lines, "running")["steps"]], [(name, "rebooting")])
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))
        steps = jobsummary.summarize(["gate", "gate-b"], out.splitlines(), "ok")["steps"]
        self.assertEqual([(s["name"], s["state"]) for s in steps], [("gate", "ok"), ("gate-b", "ok")])

    def test_a_newer_release_advertised_but_not_fetched_is_still_waiting(self):
        with mock.patch.object(renewal, "stock_version", return_value=OLD):
            rc, out, err = self.update("gate")
        self.assertEqual((rc, self.log), (75, ["gate: role"]), out + err)
        self.assertNotIn("update complete", out)
        step, = jobsummary.summarize(["gate"], out.splitlines(), "stopped")["steps"]
        self.assertEqual(step["state"], "waiting")
        self.assertIn(NEW, step["error"])

    def test_the_last_answer_for_each_image_counts_across_the_reboot(self):
        self.answers = {"gate": ["photo=held", "photo=new"], "gate-b": ["photo=held music=back", "photo=current"]}
        rc, out, err = self.update()
        self.assertEqual(rc, 75, out + err)
        self.assertIn("gate: update complete", out)
        self.assertNotIn("gate-b: update complete", out)
        first, second = jobsummary.summarize(["gate", "gate-b"], out.splitlines(), "stopped")["steps"]
        self.assertEqual((first["state"], second["state"]), ("ok", "waiting"))
        self.assertNotIn("photo", str([first, second]))
        self.assertEqual([x.split()[0] for x in second["images"]], ["music"])
        self.assertIn("music", second["error"])
        self.assertEqual(set(self.w["gate-b"].store.values()), {OLD, NEW})

    def test_only_the_missing_image_can_release_the_rollback_image(self):
        self.answers = {"gate": ["photo=held music=back", "photo=current", "photo=current", "music=current"]}
        self.assertEqual(self.update("gate")[0], 75)
        self.look(1)
        self.assertIn(GATE, self.w["gate"].store)
        self.look(1)
        self.assertNotIn(GATE, self.w["gate"].store)

    def test_missing_images_survive_another_update_and_the_watch(self):
        self.answers = {"gate": ["photo=held music=back", "photo=current", "photo=current", "photo=current", "music=new"]}
        with mock.patch.object(careful, "unclaim") as release:
            rc, out, err = self.update()
            self.assertEqual(rc, 75, out + err)
            self.assertEqual([call.args[0].name for call in release.call_args_list], ["gate", "gate-b"])
            self.assertIn("gate-b: update complete", out)
        rc, out, err = self.update()
        self.assertEqual(rc, 75, out + err)
        self.assertIn("gate-b: update complete", out)
        self.assertIn("music", out)
        self.look(1)
        self.assertIn(GATE, self.w["gate"].store)
        self.look(1)
        self.assertNotIn(GATE, self.w["gate"].store)

    def test_a_held_container_does_not_prevent_rollback(self):
        w = self.w["gate"]
        self.answers = {"gate": ["photo=current"] + ["photo=held"] * renew.TRIES + ["photo=current"]}
        with mock.patch.object(careful, "unwell", lambda *a, **kw: ["ring:7500"] if w.runs == NEW else []):
            rc, out, err = self.update()
        self.assertEqual((rc, w.runs), (1, OLD), out + err)
        self.assertNotIn("gate-b: role", self.log)

    def test_a_held_image_that_was_updated_after_the_reboot_is_done(self):
        self.answers = {"gate": ["photo=held", "photo=new"]}
        rc, out, err = self.update("gate")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("gate: update complete", out)
        self.assertNotIn("photo", str(jobsummary.summarize(["gate"], out.splitlines(), "ok")))

    def test_an_image_held_after_the_reboot_keeps_the_rollback_image(self):
        self.answers = {"gate": ["photo=current", "photo=held"]}
        rc, out, err = self.update("gate")
        self.assertEqual(rc, 75, out + err)
        self.assertNotIn("update complete", out)
        self.assertTrue(renew.record(cli.fleet_state(self.f), "gate").get("images_left"))
        self.assertEqual(set(self.w["gate"].store.values()), {OLD, NEW})
        self.answers = {"gate": ["photo=new"]}
        self.assertEqual(self.update("gate")[0], 0)
        self.assertEqual(list(self.w["gate"].store.values()), [NEW])

    def test_the_newest_already(self):
        self.newest = OLD
        rc, _out, err = self.update()
        self.assertEqual((rc, self.log), (0, ["gate: role", "gate-b: role"]), err)

    def test_an_image_that_does_not_start_stops_it_before_the_other_master(self):
        self.w["gate"].starts[NEW] = False
        rc, out, err = self.update()
        self.assertEqual(rc, 1)
        self.assertIn("gate is back from its reboot, and on the OS image before (%s): %s did not work there" % (OLD, NEW), err)
        self.assertIn("Stopped here. Not touched: gate-b", err)
        self.assertEqual((self.w["gate"].runs, list(self.w["gate"].store)), (OLD, [GATE]))
        self.assertFalse([x for x in self.log if x.startswith("gate-b")])
        self.assertTrue(self.w["gate"].role)        # (sent before the job ended: without a control node nobody else does)
        steps = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")["steps"]
        self.assertEqual([(s["name"], s["state"]) for s in steps], [("gate", "failed"), ("gate-b", "left")])
        # the control node's own update does not try it again; a person's does, and at once
        self.log[:] = []
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1"}):
            rc, out, err = self.update("gate")
        self.assertEqual((rc, self.log), (75, ["gate: role"]), err)
        self.assertIn("not tried again unasked until", out)
        self.assertNotIn("update complete", out)
        step = jobsummary.summarize(["gate"], out.splitlines(), "stopped")["steps"][0]
        self.assertEqual(step["state"], "waiting")
        self.assertIn(NEW, step["error"])
        self.assertIn("did not work", step["error"])
        self.w["gate"].starts[NEW] = True
        rc, out, err = self.update("gate")
        self.assertEqual((rc, self.w["gate"].runs), (0, NEW), err)

    def test_a_blocked_rollback_stops_before_the_other_master(self):
        w = self.w["gate"]

        def carry(h, *a, **k):
            if h.name == "gate" and w.runs == NEW:
                raise renew.NotNow("gate-b is unreachable")
        with mock.patch.object(cli, "_others_carry", carry), \
                mock.patch.object(careful, "unwell", lambda *a, **kw: ["ring:7500"] if w.runs == NEW else []):
            for attempt in range(2):            # also when it starts with the rollback on record
                rc, out, err = self.update()
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(renew.record(cli.fleet_state(self.f), "gate")["phase"], "back")
                self.assertFalse([op for op in self.log if op.startswith("gate-b:")], err)
                self.assertIn("Not touched: gate-b", err)
                job = jobsummary.summarize(["gate", "gate-b"], (out + err).splitlines(), "failed")
                self.assertEqual(job["left"], ["gate-b"])
                self.assertEqual(set(w.store.values()), {OLD, NEW})
        self.assertEqual(self.update()[0], 1)      # the next try goes back first
        self.assertEqual(w.runs, OLD)

    def test_a_failed_role_after_the_ram_reboot_is_said_as_that(self):
        w = self.w["gate"]
        self.roles = lambda name: int(name == "gate" and w.runs == NEW)
        rc, out, err = self.update()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("its role failed", err)
        self.assertNotIn("the container images were not updated", err)

    def test_a_role_with_something_waiting_is_applied(self):
        self.roles = lambda name: 76
        rc, out, err = self.run_cli("apply", self.f.path, "gate")
        self.assertEqual(rc, 0, err)
        self.assertIn("tries again", out + err)
        self.assertIn("gate", cli.fleet_state(self.f)["applied"])
        updates = []
        self.images = lambda name: updates.append(name) or 0
        rc, out, err = self.update("gate")
        self.assertEqual((rc, updates), (0, ["gate", "gate"]), out + err)
        self.assertIn("gate: update complete", out)

    def test_waiting_after_boot_keeps_both_os_images_and_its_tries(self):
        self.images = lambda name: 75 if self.w[name].runs == NEW else 0
        rc, out, err = self.update("gate")
        self.assertEqual(rc, 75, out + err)
        rec = renew.record(cli.fleet_state(self.f), "gate")
        self.assertEqual((rec["phase"], rec["tries"], rec["images_left"]), ("boot", 0, True))
        self.assertIn(GATE, self.w["gate"].store)
        self.assertNotIn("update complete", out)
        self.images = lambda name: 0
        self.assertEqual(self.update("gate")[0], 0)
        self.assertFalse(renew.record(cli.fleet_state(self.f), "gate"))

    def test_container_images_failed_after_the_ram_reboot(self):
        w = self.w["gate"]
        self.images = lambda name: int(name == "gate" and w.runs == NEW)
        rc, out, err = self.update()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("the container images were not updated", err)
        self.assertFalse([op for op in self.log if op.startswith("gate-b:")])
        self.assertIn(GATE, w.store)
        self.look(2)                            # the role alone says "ready"
        self.assertIn(GATE, w.store)

    def test_a_lost_image_reply_after_the_ram_reboot_is_tried_again(self):
        w, tried = self.w["gate"], []

        def images(name):
            if name == "gate" and w.runs == NEW:
                tried.append(name)
                if len(tried) == 1:
                    raise KiwiError("the connection went away")
            return 0
        self.images = images
        rc, out, err = self.update("gate")
        self.assertEqual((rc, tried), (0, ["gate", "gate"]), out + err)
        self.assertEqual(w.runs, NEW)
        self.assertNotIn(GATE, w.store)

    def test_a_lost_role_reply_does_not_skip_the_new_images_containers(self):
        w, tried = self.w["gate"], []
        send = w.send

        def lost():
            send()
            if w.runs == NEW:
                w.send = send
                raise KiwiError("lost the reply")
        w.send = lost
        self.images = lambda name: tried.append(w.runs) or 0
        rc, out, err = self.update("gate")
        self.assertEqual((rc, tried), (0, [OLD, NEW]), out + err)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_the_watch_finishes_the_containers_from_switch(self):
        self.broken_off()
        w, tried = self.w["gate"], []

        def images(name):
            tried.append(w.runs)
            return int(len(tried) == 1)
        self.images = images
        said = self.look(2)
        self.assertEqual((w.role, tried), (True, [NEW]), said)
        self.assertTrue(renew.record(cli.fleet_state(self.f), "gate").get("images_left"))
        self.assertIn(GATE, w.store)
        self.look(2)
        self.assertEqual(tried, [NEW, NEW])
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))
        self.assertNotIn(GATE, w.store)

    def test_ready_cannot_finish_an_update_with_no_way_back_and_containers_left(self):
        w, tried = self.w["gate"], []
        w.attached, w.store = None, {}

        def images(name):
            if w.runs == NEW:
                tried.append(name)
                return 1
            return 0
        self.images = images
        for n in (1, 2):
            rc, out, err = self.update("gate")
            self.assertEqual((rc, len(tried)), (1, n * renew.TRIES), out + err)
            self.assertTrue(renew.record(cli.fleet_state(self.f), "gate").get("images_left"))
            self.assertNotIn("update complete", out)
            self.look(2)
            self.assertEqual(len(tried), n * renew.TRIES)
        self.images = lambda name: 0
        self.assertEqual(self.update("gate")[0], 0)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_a_busy_timeout_does_not_accept_the_next_ready_reply(self):
        self.broken_off()
        w = self.w["gate"]
        w.attached, w.power_on, w.runs = "new-gate.iso", True, NEW
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="boot", started=True, since=1))
        run = w.run

        def once(tgt, script):
            if renew.LOOK in script:
                w.run = run
                return ("image %s\nbusy\n" % NEW).encode()
            return run(tgt, script)
        w.run = once
        with mock.patch.object(careful, "unwell", return_value=["its VPN server is not up"]) as well:
            rc, out, err = self.update("gate")
            self.assertEqual(rc, 1, out + err)
            self.assertIn(GATE, w.store)
            self.look(renew.TRIES + 4)
        self.assertTrue(well.called)
        self.assertEqual(w.runs, OLD)

    def test_a_window_that_ends_before_its_image_is_ready(self):
        """Started by the control node in the maintenance window (image_tick): after its end no master goes down."""
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1", "KIWI_UNTIL": "1000"}):
            rc, _out, err = self.update("gate")
        w = self.w["gate"]
        self.assertEqual((rc, w.runs, w.power_on, list(w.store)), (1, OLD, True, [GATE]), err)
        self.assertNotIn("gate: reboot", " ".join(self.log))
        self.assertIn("its maintenance window ended before its new OS image was ready", err)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1", "KIWI_UNTIL": str(2 ** 40)}):
            rc, _out, err = self.update("gate")
        self.assertEqual((rc, w.runs), (0, NEW), err)

    def test_its_window_is_over_when_somebody_goes_on_with_it(self):
        """The control node restarted after the upload: the look every minute keeps to the window too, a person does not."""
        for person in (False, True):
            self.broken_off()
            w = self.w["gate"]
            w.power_on, w.role = True, True
            w.runs, w.attached, w.store = OLD, GATE, {GATE: OLD, "new-gate.iso": NEW}
            cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(until=int(self.now[0]) - 60))
            if person:
                rc, _out, said = self.update("gate")
                self.assertEqual((rc, w.runs, w.role), (0, NEW, True), said)
            else:
                said = self.look(2)
                self.assertIn("its maintenance window ended", said)
                self.assertEqual((w.power_on, w.runs, list(w.store)), (True, OLD, [GATE]))
            self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_by_itself_never_without_a_way_back(self):
        w = self.w["gate"]
        w.attached, w.store = None, {}
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1", "KIWI_UNTIL": str(2 ** 40)}):
            rc, _out, err = self.update("gate")
        self.assertEqual((rc, self.log), (1, ["gate: role"]))
        self.assertIn("there is no way back if the new one does not start: not by itself", err)
        self.assertEqual(self.update("gate")[0], 0)         # a person's does
        self.assertEqual(w.runs, NEW)

    def test_the_first_master_dies_while_the_second_ones_image_is_uploaded(self):
        """It was well after its turn, an hour ago: it is asked again right before the other one goes down."""
        up = self.w["gate-b"].upload_iso

        def slow(key, media, say=None):
            up(key, media)
            self.w["gate"].power_on = False
        self.w["gate-b"].upload_iso = slow
        rc, _out, err = self.update()
        self.assertEqual(rc, 1)
        self.assertIn("gate-b is the only master left (gate ", err)
        self.assertEqual([x for x in self.log if x.startswith("gate-b")][-2:], ["gate-b: upload " + self.log[-2].split(" ")[-1],
                                                                              "gate-b: delete " + self.log[-2].split(" ")[-1]])
        self.assertEqual((self.w["gate-b"].power_on, self.w["gate-b"].runs, self.w["gate-b"].role), (True, OLD, True))

    def test_a_server_that_is_never_to_be_touched(self):
        with mock.patch("kiwiserver.netcup.untouchable", lambda server: server["id"] == 7):
            rc, _out, err = self.update("gate")
        self.assertEqual((rc, self.log), (1, ["gate: role"]))
        self.assertIn("listed in KIWI_NEVER", err)

    def test_only_the_image_is_locked_during_the_renewal_upload(self):
        import kiwi_test
        world = self.w["gate"]
        upload = world.upload_iso
        power = world.power
        iso = self.f.resolve_path("output/gate/gate.iso")

        def send(key, media):
            kiwi_test.check_media_lock(self, media, True)
            self.assertFalse(os.path.exists(iso + cli.mediaexpiry.END))
            upload(key, media)

        def restart(sid, on):
            self.assertFalse(os.path.exists(iso))
            kiwi_test.check_build_free(iso)
            power(sid, on)

        world.upload_iso, world.power = send, restart
        rc, out, err = self.update("gate")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(world.runs, NEW)

    def test_an_update_can_upload_thin_media(self):
        # A control node keeps only the changed bytes in .thin. Its id and the update's own mark stay beside the ISO name.
        made = cli.installmod.made
        def in_ram(host, path):
            stock = os.path.join(self.tmp, "stock.iso")
            tk.write(stock, "stock")
            image = types.SimpleNamespace(stdout=io.BytesIO(b"its image"), stderr=io.BytesIO(), wait=lambda: 0)
            thin.write(["coreos-installer"], stock, path, popen=lambda *a, **k: image)
            made(host, path)
        with mock.patch.dict(os.environ, KIWI_MEDIA_DIR=os.path.join(self.tmp, "output")), mock.patch.object(cli.installmod, "made", in_ram):
            rc, out, err = self.update("gate")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.w["gate"].runs, NEW)

    def test_the_media_it_made_go_and_a_persons_stay(self):
        media = os.path.join(self.tmp, "output", "gate", "gate.iso")
        folder = os.path.dirname(media)
        self.assertEqual(self.update("gate")[0], 0)
        self.assertEqual([f for f in os.listdir(folder) if ".iso" in f], [])
        for end in ("", ".renewal", ".bare"):       # a run that was ended left its own: the next one deletes them
            tk.write(media + end, "left")
        self.newest = OLD
        self.broken_off()
        self.assertEqual(self.update("gate")[0], 0)
        self.assertEqual([f for f in os.listdir(folder) if ".iso" in f], [])
        tk.write(media, "left")             # a run that was ended while it made them, and then a person makes some
        tk.write(media + ".renewal", "left")
        rc, out, err = self.run_cli("build", self.f.path, "gate")
        self.assertEqual(rc, 0, out + err)
        self.assertRegex(out + err, r"It will be deleted on [0-9]+ [A-Za-z]+\.")
        self.assertEqual(sorted(f for f in os.listdir(folder) if ".iso" in f),
                         ["gate.iso", "gate.iso.bare", "gate.iso.id", "gate.iso.install", "gate.iso.kiwi-media.json"])
        tk.write(media, "a person made these")
        self.w["gate"].store, self.w["gate"].attached, self.w["gate"].runs, self.newest = {"o-gate.iso": OLD}, "o-gate.iso", OLD, NEW
        self.assertEqual(self.update("gate")[0], 0)
        self.assertEqual([f for f in os.listdir(folder) if f == "gate.iso"], ["gate.iso"])

    def test_retry_names_the_master_still_waiting_for_its_os_image(self):
        self.w["gate"].runs = ""
        rc, out, err = self.update()
        self.assertEqual(rc, 1, out + err)
        hosts = ["gate", "gate-b"]
        summary = jobsummary.summarize(hosts, (out + err).splitlines(), "failed")
        self.assertEqual([s["state"] for s in summary["steps"]], ["failed", "ok"])
        self.assertIn("release", summary["steps"][0]["error"])
        retry = controlmod.Control.retry(dict(action="update", state="failed", hosts=hosts, summary=summary))
        self.assertEqual(retry["hosts"], ["gate"])

    def test_without_its_providers_token_it_stays_and_the_update_goes_on(self):
        def none(fleet, h):
            raise KiwiError("no API token of its hosting provider is here")
        self.client = lambda: none(None, None)
        rc, out, err = self.update()
        self.assertEqual((rc, self.log), (1, ["gate: role", "gate-b: role"]))
        self.assertIn("gate: its OS image stays as it is: no API token of its hosting provider is here", err)
        self.assertIn("not on the newest OS image: gate, gate-b", err)
        hosts = ["gate", "gate-b"]
        summary = jobsummary.summarize(hosts, (out + err).splitlines(), "failed")
        self.assertEqual([s["state"] for s in summary["steps"]], ["failed", "failed"])
        self.assertEqual(controlmod.Control.retry(dict(action="update", state="failed", hosts=hosts, summary=summary))["hosts"], hosts)
        self.assertIn("token", summary["steps"][0]["error"])

    def broken_off(self):
        """The control node restarts while gate is off: what the network remembers of it."""
        w = self.w["gate"]
        # Also after another update in the same test: the attached image is the one this change began with.
        w.store, w.attached, w.runs, w.power_on = {GATE: OLD, "new-gate.iso": NEW}, GATE, OLD, False
        cli.change_state(self.f, lambda st: st.setdefault(renew.KEY, {}).update(gate={
            "phase": "switch", "server": 7, "new": "new-gate.iso", "uploaded": "new-gate.iso", "old": GATE, "attached": w.attached, "version": NEW, "had": OLD, "drop": [],
            "image": dict(cli.installmod.disks(self.f.hosts["gate"]), id="new", key="new-gate.iso", ref="7"),
            "tries": 0, "since": int(self.now[0]), "at": int(self.now[0]), "by": renew.me(self.f)}))

    def test_a_return_at_the_provider_stands_until_update(self):
        w = self.w["gate"]
        for cut in ("attach", "on", "boot"):
            with self.subTest(cut=cut):
                self.broken_off()
                r = cli._renewal(self.f, self.f.hosts["gate"], self.client())
                r.note(off=True, down=True)
                if cut == "attach":
                    attach = r.client.attach_iso

                    def lost(sid, key):
                        attach(sid, key)
                        raise Cut()
                    r.client.attach_iso = lost
                if cut == "on":
                    r.client.power = mock.Mock(side_effect=Cut)
                if cut == "boot":
                    r.step()
                    w.power(7, False)
                else:
                    self.assertRaises(Cut, r.step)
                self.assertEqual(w.attached, "new-gate.iso")
                w.attach_iso(7, GATE)
                w.power(7, True)
                w.send()
                self.now[0] += 120
                self.log.clear()
                self.look(2)
                with mock.patch.dict(os.environ, {"KIWI_CONTROL_OWN": "1"}):
                    self.update("gate")
                self.assertEqual((w.attached, w.runs, w.power_on, w.store.get(GATE)), (GATE, OLD, True, OLD))
                self.assertNotIn("gate: off", self.log)
                self.assertNotIn("gate: reboot", self.log)
                rc, out, err = self.update("gate")
                self.assertEqual((rc, w.runs), (0, NEW), out + err)

    def test_the_next_update_goes_on_first(self):
        self.broken_off()
        rc, _out, err = self.update()
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.log[:4], ["gate: attach new-gate.iso", "gate: on", "gate: role", "gate: delete " + GATE])
        self.assertEqual({n: w.runs for n, w in self.w.items()}, {"gate": NEW, "gate-b": NEW})

    def test_an_update_on_one_that_can_not_go_back(self):
        """It is not well on the new image and the one before cannot be started: Update sends it its role, or a newer image."""
        self.broken_off()
        w = self.w["gate"]
        w.attached, w.power_on, w.runs, w.role, w.refused = "new-gate.iso", True, NEW, True, {GATE}
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="boot", stay=True, started=True, tries=renew.TRIES))
        w.sick = ["its VPN server is not up"]
        with mock.patch.object(careful, "unwell", lambda h, *a, **kw: [] if "gate: role" in self.log else list(self.w[h.name].sick)):
            rc, _out, err = self.update("gate")
        self.assertEqual((rc, self.log), (0, ["gate: delete " + GATE, "gate: role"]), err)
        self.assertIn("cannot be started at its provider", err)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_the_look_every_minute_goes_on(self):
        self.broken_off()
        a = argparse.Namespace(fleet=self.f.path, hosts=[], ssh=None, once=True, interval=60, timer=None, toolchain="auto",
                               output_dir=None, cache=None, verbose=False)
        for _ in range(4):
            _rc, out, err = self.run_cli(call=lambda: cli.cmd_watch(a))
            self.now[0] += 60
        w = self.w["gate"]
        self.assertEqual((w.power_on, w.runs, w.role, list(w.store)), (True, NEW, True, ["new-gate.iso"]), out + err)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))
        self.assertFalse([x for x in self.log if x.startswith("gate-b")])

    def look(self, times, **state):
        a = argparse.Namespace(fleet=self.f.path, hosts=[], ssh=None, once=True, interval=60, timer=None, toolchain="auto",
                               output_dir=None, cache=None, verbose=False)
        said = ""
        for _ in range(times):
            _rc, out, err = self.run_cli(call=lambda: cli.cmd_watch(a))
            said, self.now[0] = said + out + err, self.now[0] + 60
        return said

    def test_the_watch_keeps_its_hands_off_one_that_is_being_changed(self):
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.role = True, False
        with renew.alone(self.f, "gate") as free:
            self.assertTrue(free)
            said = self.look(1)
        self.assertNotIn("gate: role", self.log, said)
        self.assertIn("is being changed already", said)
        # an upload can take an hour, and has not touched the machine: blank after a power cut, it gets its role
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="upload"))
        with renew.alone(self.f, "gate"):
            said = self.look(1)
        self.assertTrue(w.role, said)

    def test_the_watch_updates_no_containers_on_another_image(self):
        """The update that waits is for the image it was started with. A person's own one gets its role, and no more."""
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.role, w.runs, w.attached = True, False, "45.20270115.3.0", "mine.iso"
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="boot", images_left=True, started=True))
        updated = []
        self.images = lambda name: updated.append(name) or 0
        said = self.look(1)
        self.assertEqual((w.role, updated), (True, []), said)
        self.assertTrue(renew.record(cli.fleet_state(self.f), "gate")["images_left"])

    def test_the_watch_goes_on_to_the_next_master(self):
        self.w["gate-b"].role = False
        real = remote.reach

        def reach(h, *a, **k):
            if h.name == "gate":
                raise remote.Unreachable("no address of gate answers")
            return real(h, *a, **k)
        with mock.patch.object(remote, "reach", reach):
            said = self.look(1)
        self.assertTrue(self.w["gate-b"].role, said)

    def test_the_provider_goes_away_after_the_restart(self):
        """The master is blank, on the image before, and its provider answers nobody: it gets its role all the same."""
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.role, w.away = True, False, True
        said = self.look(3)
        self.assertEqual((w.power_on, w.runs, w.role), (True, OLD, True), said)
        self.assertIn(renew.KEY, cli.fleet_state(self.f))
        w.away = False                      # after three tries it is given up for now: no fault of the image, so no mark
        said = self.look(5)
        self.assertEqual((w.power_on, w.runs, w.role, list(w.store)), (True, OLD, True, [GATE]), said)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))
        self.assertEqual(renew.failed(cli.fleet_state(self.f), "gate"), {})

    def test_the_watch_restores_the_role_while_the_switch_waits(self):
        self.broken_off()
        w, other = self.w["gate"], self.w["gate-b"]
        w.power_on = True
        run = w.run

        def alone(tgt, script):
            out = run(tgt, script)
            if "systemctl reboot" in script:
                other.power_on = False
            return out
        w.run = alone
        said = self.look(5)
        self.assertEqual((w.power_on, w.runs, w.role), (True, OLD, True), said)
        self.assertEqual(self.log, ["gate: reboot", "gate: role"])
        self.assertEqual(renew.record(cli.fleet_state(self.f), "gate")["phase"], "switch")
        other.power_on = True
        self.look(4)
        self.assertEqual((w.power_on, w.runs, w.role), (True, NEW, True))
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_a_cut_after_every_provider_call_with_or_without_the_other_master(self):
        """Include reads. The provider has done its part, but the reply and everything outside the record are lost."""
        loaded = cli.load(argparse.Namespace(fleet=self.f.path))
        phases = set()

        def play(end, cut=None, away=False):
            w, other = World(self.tmp), self.w["gate-b"]
            self.w["gate"], w.fleet, w.host = w, self.f, self.f.hosts["gate"]
            key = "kiwi-gate-1798123457.iso"
            w.attached, w.store = GATE, {GATE: OLD, "mine.iso": OLD}
            if end == "not attached":
                w.refused.add(key)
            other.power_on = True
            r, calls = w.renewal(), []
            op = w.op

            def operation(what):
                if what in ("off", "reboot"):
                    self.assertTrue(other.power_on, w.log)
                op(what)
            w.op = operation

            def provider(method, *args, **kw):
                calls.append((r.rec().get("phase"), method.__name__))
                if method == w.attach_iso:
                    self.assertEqual(r.rec().get("last"), args[1])
                if method == w.power and not args[1]:
                    self.assertTrue(r.rec().get("off"))
                try:
                    if method == w.power and args[1] and end == "refused" and w.attached == key:
                        raise KiwiError("cannot start this image")
                    result = method(*args, **kw)
                    if method == w.power and not args[1] and end == "power":
                        w.attached = "mine.iso"         # somebody chose another image while it was off
                    return result
                finally:
                    if len(calls) == cut:
                        raise Cut()
            for name, method in vars(r.client).items():
                setattr(r.client, name, functools.partial(provider, method))
            try:
                with mock.patch.object(thin, "size", return_value=1 << 30):
                    r.begin(7, w.media(), key, NEW, OLD)
                if end == "back":
                    w.sick = ["ring:7500"]
                r.through(every=30)
            except renew.Stuck:
                self.assertEqual(end, "power")
            except Cut:
                pass
            if cut is None:
                phases.update(phase for phase, _ in calls)
                return calls
            self.assertEqual(len(calls), cut)
            self.now[0] = w.now + 60
            # A second failure while this one is already off cannot be prevented. Lose contact in either case, and
            # take the other master down only when this one carries the network.
            other.power_on = not (away and w.power_on and w.role)
            with mock.patch.object(cli, "load", return_value=loaded), mock.patch.object(cli, "cmd_apply", lambda a: w.send()), \
                    mock.patch.object(cli, "fleet_state", lambda f: w.state), mock.patch.object(cli, "change_state", lambda f, fn: w.change(fn)), \
                    mock.patch.object(self, "client", lambda: r.client), mock.patch.object(ram, "keep_due", return_value=False), \
                    mock.patch.object(careful, "unwell", lambda *a, **kw: list(w.sick) if w.runs == NEW else []):
                for n in range(12):
                    if n == 3:
                        other.power_on = True
                    with mock.patch.object(careful, "look", return_value="is unreachable" if away and n < 3 else ""):
                        self.look(1)
                    self.assertTrue(other.power_on or w.power_on and w.role, w.log)
                    if not r.rec() and w.role:
                        break
            self.assertEqual((w.power_on, w.role, r.rec()), (True, True, {}), w.log)
            self.assertEqual(w.store["mine.iso"], OLD)
            self.assertNotIn("delete mine.iso", w.log)
            if end == "power" and "off" in w.log:
                self.assertEqual(w.attached, "mine.iso")

        for end in ("done", "back", "power", "refused", "not attached"):
            for i, call in enumerate(play(end), 1):
                for away in (False, True):
                    with self.subTest(end=end, cut=i, call=call, away=away):
                        play(end, i, away)
        self.assertTrue({"upload", "switch", "boot", "back", "return", "power", "clean"} <= phases)

    def test_a_blank_master_on_another_image_gets_its_role(self):
        for phase in ("switch", "boot", "back", "return"):
            with self.subTest(phase=phase):
                self.broken_off()
                w = self.w["gate"]
                w.power_on, w.role, w.attached = True, False, "mine.iso"
                w.store[w.attached] = w.runs = "45.20261215.3.0"
                cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase=phase))
                self.log = []
                said = self.look(2)
                self.assertEqual((w.role, w.attached, self.log), (True, "mine.iso", ["gate: role"]), said)
                self.assertEqual(set(w.store), {GATE, "new-gate.iso", "mine.iso"})

    def test_an_answer_while_the_provider_token_is_missing_counts_too(self):
        self.broken_off()
        self.look(1)                             # the new image started
        w = self.w["gate"]
        w.role = True
        with mock.patch.object(self, "client", side_effect=KiwiError("no API token")):
            self.assertIn("no API token", self.look(1))
        w.up_at, self.w["gate-b"].power_on = 1e12, False
        self.now[0] += renew.BACK
        self.log = []
        self.look(3)
        self.assertEqual((self.log, w.power_on, w.attached), ([], True, "new-gate.iso"))

    def test_the_look_does_not_start_the_failed_role_again_after_the_last_try(self):
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.role = True, False
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="return", started=True))
        w.send = mock.Mock(side_effect=KiwiError("role failed"))
        said = self.look(renew.TRIES + 2)
        self.assertEqual(w.send.call_count, renew.TRIES, said)
        self.assertEqual(set(w.store), {GATE, "new-gate.iso"})

    def test_a_persons_update_gets_one_new_set_of_role_tries(self):
        self.broken_off()
        w = self.w["gate"]
        w.attached, w.runs, w.power_on, w.role = "new-gate.iso", NEW, True, False
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="boot", started=True, old="", tries=renew.TRIES))
        send = w.send
        w.send = mock.Mock(side_effect=KiwiError("role failed"))
        with mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1"):
            self.assertEqual(self.update("gate")[0], 1)
        self.assertEqual(w.send.call_count, 0)
        rc, out, err = self.update("gate")
        self.assertEqual((rc, w.send.call_count), (1, renew.TRIES), out + err)
        self.look(2)
        self.assertEqual(w.send.call_count, renew.TRIES)
        w.send = send
        rc, out, err = self.update("gate")
        self.assertEqual((rc, w.role), (0, True), out + err)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_the_watch_uses_only_the_tries_left_after_an_update_on_return(self):
        self.broken_off()
        w, tried = self.w["gate"], []
        w.power_on, w.role = True, True
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="return", started=True, images_left=True, tries=renew.TRIES))

        def images(name):
            tried.append(w.runs)
            return 1
        self.images = images
        through = renew.Renewal.through

        def interrupted(r):
            r.sleep = mock.Mock(side_effect=Cut)      # end the command between its first and second tries
            return through(r)
        with mock.patch.object(renew.Renewal, "through", interrupted), contextlib.suppress(Cut):
            self.update("gate")
        self.assertEqual(tried, [OLD])
        self.look(renew.TRIES + 2)
        self.assertEqual(tried, [OLD] * renew.TRIES)
        self.images = lambda name: tried.append(w.runs) or 0
        self.assertEqual(self.update("gate")[0], 1)     # back, so the job still reports that the new image failed
        self.assertEqual(tried, [OLD] * (renew.TRIES + 1))
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_no_more_role_tries_when_the_provider_token_goes_missing(self):
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.role = True, False
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="return", started=True, tries=renew.TRIES))
        w.send = mock.Mock(side_effect=KiwiError("role failed"))
        store = cli._image_store
        os.remove(self.f.resolve_path("secrets/netcup.token"))
        self.client = lambda: store(self.f, self.f.hosts["gate"])
        said = self.look(3)
        self.assertIn("no API token", said)
        self.assertEqual(w.send.call_count, 0, said)
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(tries=renew.TRIES - 1))
        said = self.look(3)
        self.assertEqual(w.send.call_count, 1, said)       # even without the provider, that was its last try
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(phase="switch"))
        self.look(1)                           # failed attempts at the provider have nothing to do with the role
        self.assertEqual(w.send.call_count, 2)

    def test_a_stopped_image_change_still_keeps_what_the_master_holds_in_ram(self):
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.attached = True, "mine.iso"
        w.store[w.attached] = w.runs = "45.20261215.3.0"
        with mock.patch.object(ram, "keep") as keep:
            said = self.look(1)
        self.assertIn("gate", [call.args[0].name for call in keep.call_args_list], said)
        self.assertEqual((self.log, w.attached), ([], "mine.iso"))

    def test_a_full_disk_here_does_not_keep_the_role_back(self):
        self.broken_off()
        w = self.w["gate"]
        w.power_on, w.role = True, False
        with mock.patch.object(renew.Renewal, "note", side_effect=OSError(28, "No space left on device")):
            said = self.look(2)
        self.assertTrue(w.role, said)

    def test_the_look_leaves_the_only_master_up(self):
        self.broken_off()
        w = self.w["gate"]
        w.power_on = True
        self.w["gate-b"].power_on = False
        said = self.look(2)
        self.assertIn("gate is the only master left", said)
        self.assertEqual((w.power_on, w.runs, w.role), (True, OLD, True))

    def test_new_install_media_take_the_place_of_one_that_broke_off(self):
        """`vps install` from media made by hand: what the change left at the provider goes with it."""
        self.broken_off()
        w = self.w["gate"]
        media = os.path.join(self.tmp, "media", "gate", "gate.iso")
        tk.write(media, "its image")
        tk.write(media + ".bare", "no role in it")
        cli.installmod.made(self.f.hosts["gate"], media)
        with mock.patch.object(cli, "media_dir_for", lambda *_a: os.path.join(self.tmp, "media")), \
                mock.patch("kiwiserver.netcup.Netcup", return_value=self.client()):
            rc, _out, err = self.run_cli("vps", "install", self.f.path, "gate", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertEqual((w.power_on, len(w.store), w.attached in w.store), (True, 1, True), err)
        self.assertNotIn("new-gate.iso", w.store)
        self.assertNotIn(renew.KEY, cli.fleet_state(self.f))

    def test_another_controllers_change_is_left_alone(self):
        self.broken_off()
        cli.change_state(self.f, lambda st: st[renew.KEY]["gate"].update(by="another", at=int(__import__("time").time())))
        rc, _out, err = self.update("gate")
        self.assertEqual((rc, self.log), (1, []))
        self.assertIn("gate: skipped: another controller changes the OS image of gate now", err)


class TestTheUpload(unittest.TestCase):
    def test_it_says_how_far_it_is(self):
        """A job that says nothing for an hour is ended: on a slow line the upload would never be through."""
        from kiwiserver import netcup
        now, said = [0], []
        f = netcup._Told(io.BytesIO(b"x" * (4 << 20)), 4 << 20, said.append, clock=lambda: now[0])
        got = b""
        while True:
            part = f.read(1 << 20)
            if not part:
                break
            got += part
            now[0] += 200
        self.assertEqual(len(got), 4 << 20)
        self.assertEqual(said, ["3 of 4 MB uploaded"])


class TestTheApp(unittest.TestCase):
    def test_it_can_mute_what_the_page_can(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gui", "kiwi-server-gui"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "QUIETABLE"
                 or isinstance(n, ast.FunctionDef) and n.name == "attention_group"]
        win, gtk, adw = mock.Mock(), mock.Mock(), mock.Mock()
        env = dict(Gtk=gtk, Adw=adw, uimod=ui, dot=mock.Mock())
        exec(compile(ast.Module(nodes, []), "kiwi-server-gui", "exec"), env)
        # no-backup belongs to Overview alone. The shared rows and the app's own both have to be allowed by facts.
        self.assertEqual(set(env["QUIETABLE"]), set(facts.QUIETABLE) - {"no-backup"})
        self.assertEqual(set(ui.QUIETABLE) | {"update-missed", "crash-loop"}, set(env["QUIETABLE"]))
        for key in env["QUIETABLE"]:
            win.problem.return_value = {"key": key, "text": facts.QUIETABLE[key], "level": "warn"}
            gtk.Button.reset_mock()
            env["attention_group"](win, [("lime", "warn", facts.QUIETABLE[key])], False)
            gtk.Button.return_value.connect.call_args.args[1](None)
            win.leave_out.assert_called_with("lime", key)


class TestInItsWindow(tk.Base):
    """The control node's part: in the maintenance window it starts by itself what Update on the machine's page does."""

    def setUp(self):
        super().setUp()
        ram_master = lambda **k: dict({"role": "master", "target": "coreos-ram", "master": self.master()}, **k)       # noqa: E731
        self.f = self.fleet({"defaults": self.base_defaults(disk=None, timezone="UTC", updates={"days": ["Sun"], "time": "03:30", "length_minutes": 90}),
                             "hosts": {"gate": ram_master(vps={"server": 7}),
                                       "gate-b": ram_master(vps={"server": 8}, master=self.master(mesh_subnet="10.9.0.0/16"))}})
        tk.write(self.f.resolve_path("secrets/netcup.token"), "{}")
        self.sunday = datetime.datetime(2026, 12, 27, 3, 30, tzinfo=datetime.timezone.utc).timestamp()
        self.now, self.jobs = [self.sunday - 60], []
        self.c = controlmod.Control(self.f.path, kiwi_cmd=["false"], clock=lambda: self.now[0], run_dir=os.path.join(self.tmp, "ram"))
        self.rows = {n: {"host": n, "state": "ok", "facts": {"image": {"version": OLD, "newer": NEW}}} for n in ("gate", "gate-b")}
        for p in (mock.patch.object(controlmod.Control, "locked", lambda _self: False),
                  mock.patch.object(self.c, "status", lambda: {"hosts": list(self.rows.values())}),
                  mock.patch.object(self.c, "_masters", lambda: ["gate", "gate-b"]),
                  mock.patch.object(self.c, "start", lambda action, hosts, **k: self.jobs.append((action, hosts, k)) or "job")):
            p.start()
            self.addCleanup(p.stop)

    def tick(self, minutes=0):
        self.now[0] += 60 * minutes
        return self.c.image_tick()

    def test_one_master_after_the_other(self):
        self.assertIsNone(self.tick())                          # a minute before the window
        self.assertEqual(self.tick(1), "job")
        ask = {"user": "control", "self_first": False, "until": self.sunday + 90 * 60}
        self.assertEqual(self.jobs, [("update", ["gate"], ask)])
        self.c._busy = {"gate"}
        self.assertIsNone(self.tick(1))                         # its job runs
        self.c._busy = None
        self.rows["gate"]["state"] = "down"
        self.assertIsNone(self.tick(5))                         # not while the first is away
        self.rows["gate"].update(state="ok", facts={"image": {"version": NEW, "newer": ""}})
        self.assertEqual(self.tick(5), "job")
        self.assertEqual([h for _a, h, _k in self.jobs], [["gate"], ["gate-b"]])
        self.rows["gate-b"]["facts"] = {"image": {"version": NEW, "newer": ""}}
        self.assertIsNone(self.tick(35))

    def test_one_that_did_not_work_out(self):
        del self.rows["gate-b"]["facts"]["image"]
        self.tick(1)
        for _ in range(100):                                    # tried again after half an hour, and an hour after that no more: the window is over
            self.tick(1)
        self.assertEqual(len(self.jobs), 2)
        self.now[0] = self.sunday + 7 * 86400
        self.assertEqual(self.tick(), "job")                    # the next window
        # it went back to the image before: that release waits a week, a newer one does not
        self.now[0] += 7 * 86400
        cli.change_state(self.f, lambda st: st.setdefault(renew.FAILED, {}).update(
            gate={"version": NEW, "before": OLD, "at": int(self.now[0]) - 60, "why": "it did not answer"}))
        self.assertIsNone(self.tick())
        self.rows["gate"]["facts"]["image"]["newer"] = "45.20270115.3.0"
        self.assertEqual(self.tick(), "job")

    def test_not_where_it_cannot_or_shall_not(self):
        self.tick(1)
        self.jobs.clear()
        self.c._image_tried.clear()
        os.rename(self.f.resolve_path("secrets/netcup.token"), os.path.join(self.tmp, "away"))
        self.assertIsNone(self.tick())                          # no way to its provider: its page says how
        os.rename(os.path.join(self.tmp, "away"), self.f.resolve_path("secrets/netcup.token"))
        cli.change_state(self.f, lambda st: st.setdefault(renew.KEY, {}).update({n: {"phase": "boot"} for n in ("gate", "gate-b")}))
        self.assertIsNone(self.tick())                          # one is under way: the look every minute goes on with it
        cli.change_state(self.f, lambda st: st.pop(renew.KEY))
        text = util.read_text(self.f.path)
        tk.write(self.f.path, text.replace("days: [Sun]", "enabled: false").replace("- Sun", "- Sun\n    enabled: false"))
        self.assertIsNone(self.tick())                          # updates are off
        tk.write(self.f.path, text)
        with mock.patch.object(controlmod.storemod.Store, "exists", lambda _self: True):
            self.assertIsNone(self.tick())                      # its store stays closed after a restart: nobody would go on
            with mock.patch.object(self.c, "auto_state", lambda: {"disk": True}):
                self.assertEqual(self.tick(), "job")
        self.c._image_tried.clear()
        tk.write(self.f.path, text.replace("server: 7", "note: x").replace("server: 8", "note: x"))
        self.assertIsNone(self.tick())                          # nobody said that it is at netcup

    def test_the_job_hears_when_the_window_ends(self):
        """From the timer to the process: KIWI_UNTIL, and that nobody asked for it."""
        seen = []

        class Ran:
            pid, returncode, stdin = 1, 0, None

            def __init__(self, _argv, env=None, **_k):
                seen.append({k: env.get(k) for k in ("KIWI_UNTIL", "KIWI_CONTROL_OWN")})

            def wait(self, timeout=None):
                return 0

            def poll(self):
                return 0
        info = {"hosts": [{"name": "gate", "role": "master"}, {"name": "gate-b", "role": "master"}]}
        with mock.patch.object(controlmod.Control, "locked", lambda _self: False), mock.patch.object(self.c, "fleet_info", lambda *a, **k: info), \
                mock.patch.object(controlmod.subprocess, "Popen", Ran), mock.patch.object(self.c, "_pushed", lambda: False), \
                mock.patch.object(self.c, "look", lambda: None):
            # Only this call needs the real start. The timer's stand-in is on the instance.
            controlmod.Control.start(self.c, "update", ["gate"], user="control", self_first=False, until=self.sunday + 5400, wait=True)
        self.assertEqual(seen[:1], [{"KIWI_UNTIL": str(int(self.sunday + 5400)), "KIWI_CONTROL_OWN": "1"}])

    def test_the_timer_looks(self):
        import inspect
        self.assertIn("self.image_tick()", inspect.getsource(controlmod.Control))


class TestTheRestart(unittest.TestCase):
    def test_it_goes_down_by_itself_first(self):
        self.assertIn("systemctl reboot", careful.REBOOT_SCRIPT)        # (its goodbye to the control node and to its peers)


if __name__ == "__main__":
    unittest.main()
