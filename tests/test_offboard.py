"""Offboarding (backlog 184; the owner, 18 Dec 2026: remove an admin's account and controllers and rotate what they could
know): what is worked out from who had a controller and from the audit log, what ends at once, and the rotations one after
the other, also over a restart of the control node."""
import contextlib
import io
import json
import os
import re
import sys
import shutil
import subprocess
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
import uuid
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import cli, control as controlmod, luks, offboard, remote, rotate, store as storemod, ui, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

ROT = {"rings": [{"name": "home"}], "ca": {"kind": "rsa4096"}, "wireguard": [{"name": "papaya"}]}


def person(name, *groups):
    return {"name": [name], "uuid": [str(uuid.uuid5(uuid.NAMESPACE_DNS, name))],
            "displayname": [name.title()], "memberof": ["%s@id.papaya.example" % g for g in groups]}


def flat(place):
    """A place's groups, those of its form too."""
    return [p for q in place["parts"] for p in (q["parts"] if q["kind"] == "sheet" else [q])]


class AccountTest(unittest.TestCase):
    def setUp(self):
        self.c = mock.Mock()
        self.o = offboard.Offboarding(self.c)
        self.o._step = mock.Mock()
        self.o._role_groups = mock.Mock(return_value=[])
        self.rec = dict(name="carla", by="anna", steps=[dict(key="account")])
        self.c.accounts_read.return_value = [person("carla")]

    def test_no_answer_does_not_mean_the_account_is_gone(self):
        self.c.accounts_read.return_value = None
        with self.assertRaisesRegex(KiwiError, "The accounts did not answer"):
            self.o._entry("carla", fresh=True)

    def test_disable_identifies_the_replacement(self):
        pid = str(uuid.uuid4())
        self.c.accounts.return_value = dict(active=False, id=pid)
        self.assertEqual(self.o._account(self.rec), pid)

    def test_old_disable_uses_a_fresh_list(self):
        new = dict(person("carla"), uuid=[str(uuid.uuid4())])
        self.c.accounts_anew.side_effect = lambda key: setattr(self.c.accounts_read, "return_value", [new])
        self.c.accounts.return_value = dict(active=False)
        self.assertEqual(self.o._account(self.rec), new["uuid"][0])

    def test_disable_needs_confirmation(self):
        for answer in (None, {}, [], "off", dict(active=0), dict(active=False, id=["bad"]), dict(active=False, name="anna")):
            with self.subTest(answer=answer), self.assertRaises(KiwiError):
                self.c.accounts.return_value = answer
                self.o._account(self.rec)
        self.o._role_groups.assert_not_called()

    def test_no_id_for_a_deleted_account(self):
        # gone before its id was known: it may have another name only, so it is not said to be disabled
        self.c.accounts_read.return_value = []
        with self.assertRaisesRegex(KiwiError, "check the account ID"):
            self.o._account(self.rec)
        self.c.accounts.assert_not_called()

    def test_an_account_with_another_name_by_now_is_disabled(self):
        mine, other = dict(person("carla2"), uuid=[str(uuid.uuid4())]), person("carla")
        pid = self.rec["steps"][0]["pid"] = mine["uuid"][0]
        for there in ([mine], [other, mine]):
            self.c.reset_mock()
            self.c.accounts_read.return_value = there
            self.c.accounts.return_value = dict(active=False, name="carla2", id=pid)
            self.o._role_groups.return_value = ["admin"]
            self.assertEqual(self.o._account(self.rec), pid)
            self.assertEqual([c.args for c in self.c.accounts.call_args_list], [("disable", "carla2"), ("member", "admin", "carla2", "off")])
            self.o._role_groups.assert_called_with("carla2")
            self.assertEqual([c.args[0] for c in self.c.sessions_end.call_args_list], ["carla", "carla2"])

    def test_a_name_that_somebody_else_takes_in_that_second_ends_nothing(self):
        mine = dict(person("carla2"), uuid=[str(uuid.uuid4())])
        self.rec["steps"][0]["pid"] = mine["uuid"][0]
        self.c.accounts_read.return_value = [mine]
        self.c.accounts.return_value = dict(active=False, name="carla2", id=str(uuid.uuid4()))
        with self.assertRaisesRegex(KiwiError, "check the account ID"):
            self.o._account(self.rec)
        self.o._step.assert_not_called()
        self.o._role_groups.assert_not_called()

    def test_only_a_name_goes_into_a_command(self):
        for name in ("--public", "", None, "a b", ["carla2"]):
            with self.subTest(name=name), self.assertRaisesRegex(KiwiError, "the account's name"):
                mine = dict(person("carla2"), name=[name])
                self.rec["steps"][0]["pid"] = mine["uuid"][0]
                self.c.accounts_read.return_value = [mine]
                self.o._account(self.rec)
        self.c.accounts.assert_not_called()

    def test_somebody_else_with_the_name_keeps_their_account(self):
        pid = str(uuid.uuid4())
        self.rec["steps"][0]["pid"] = pid
        self.assertEqual(self.o._account(self.rec), pid)
        self.c.accounts.assert_not_called()
        self.o._role_groups.assert_not_called()

    def test_an_older_record_without_an_id_stays_done(self):
        self.c.accounts_read.return_value = []
        self.c.clock.return_value = 1000
        self.o._signouts(self.rec, dict(key="account", state="ok", disabled=10, at=10))
        self.o._step.assert_not_called()


class WordsTest(unittest.TestCase):
    LOG = [{"time": "2026-12-20T09:00:00+0100", "user": "account:carla", "what": "LUKS password shown", "hosts": ["fig"]},      # newest first
           {"time": "2026-12-19T09:00:00+0100", "user": "pixel", "person": "anna", "what": "LUKS password shown", "hosts": ["olive"]},
           {"time": "2026-12-18T09:00:00+0100", "user": "carlas-pc", "what": "logins shown", "hosts": ["fig"]},
           {"time": "2026-12-01T09:00:00+0100", "user": "account:carla", "what": "LUKS password shown", "hosts": ["fig"]}]

    def test_only_pending_signouts_point_to_rows_below(self):
        error = "Kiwi could not finish signing this person out because the account was enabled again."
        def rows(**values):
            step = dict({"key": "account", "title": "Account", "state": "failed", "error": error, "disabled": 10}, **values)
            return ui._offboard_state("carla", {"steps": [step], "hand": []})[0]["rows"]

        for waits in (None, [], ["fig/cloud"]):
            with self.subTest(waits=waits):
                one, = rows(disabled=None, waits=waits)
                self.assertNotIn("below", one["sub"])
                self.assertEqual(one["info"], error)
        pending = ["fig/cloud", "lime/git"]
        with self.subTest("finished"):
            self.assertEqual(len(rows(state="ok", waits=pending)), 1)
        for state in ("begun", "failed"):
            one, cloud, git = rows(state=state, waits=pending)
            self.assertIn("below", one["sub"])
            self.assertEqual(one["info"], error)
            self.assertEqual([cloud["sub"], git["sub"]], ["Kiwi will retry on fig.", "Kiwi will retry on lime."])
        self.assertNotIn("below", rows(error="", waits=None)[0]["sub"])

    def test_account_errors_keep_the_last_sentence(self):
        error = ("Kiwi could not disable this account because the accounts machine did not answer. "
                 "Check that the machine is running and connected to the network.")
        step = dict(key="account", title="Account", state="failed", disabled=None, waits=[], error=error)
        rows = ui._offboard_state("carla", {"steps": [step], "hand": []})[0]["rows"]
        self.assertIn(error, str(rows))
        self.assertNotIn("below", str(rows))

    def test_a_long_list_of_signouts_is_shown_once(self):
        hosts = ["fig", "mango", "lime"]
        retry = " ".join("Kiwi will retry the sign-out in Nextcloud on %s." % h for h in hosts)
        for state in ("begun", "failed"):
            with self.subTest(state=state):
                step = dict(key="account", title="Account", state=state, disabled=10, waits=[h + "/cloud" for h in hosts])
                step["why" if state == "begun" else "error"] = retry
                rows = ui._offboard_state("carla", {"steps": [step], "hand": []})[0]["rows"]
                self.assertEqual(len(rows), 4)
                self.assertEqual([str(rows).count(h) for h in hosts], [1, 1, 1])

    def test_what_the_log_says_they_saw(self):
        seen = offboard.knew("carla", ["carlas-pc"], self.LOG)
        self.assertEqual((seen["luks"], seen["logins"]), ({"fig": "2026-12-20"}, {"fig": "2026-12-18"}))
        self.assertEqual(offboard.knew("carla", [], self.LOG)["logins"], {})        # that computer is not known as theirs
        self.assertEqual(offboard.knew("anna", ["pixel"], self.LOG)["luks"], {"olive": "2026-12-19"})
        mine = [{"time": "2026-12-21T09:00:00+0100", "user": "emergency (%s)" % who, "what": "LUKS password shown", "hosts": ["quince"]} for who in ("carla", "Jo")]
        self.assertEqual(offboard.knew("carla", [], mine[:1])["luks"], {"quince": "2026-12-21"})        # (an emergency login in her name)
        self.assertEqual(offboard.knew("carla", [], mine[1:])["luks"], {})

    def test_a_controller_means_everything_a_login_only_what_was_shown(self):
        seen = offboard.knew("carla", [], self.LOG)
        steps = offboard.rotations(False, seen, ROT, ["fig", "olive"])
        self.assertEqual([(s["key"], s["on"]) for s in steps], [("ssh", False), ("seed", False), ("ring:home", False), ("luks", True),
                                                                ("ca", False), ("wireguard:papaya", False)])
        self.assertEqual(next(s for s in steps if s["key"] == "luks")["hosts"], ["fig"])
        steps = offboard.rotations(True, seen, ROT, ["fig", "olive"])
        self.assertTrue(all(s["on"] for s in steps))
        self.assertEqual(next(s for s in steps if s["key"] == "luks")["hosts"], ["fig", "olive"])
        self.assertTrue(all(offboard.JOBS[s["key"].partition(":")[0]] for s in steps))

    def test_a_login_shown_to_them_is_made_new(self):
        """Backlog 742: the audit log names the login; the seed gives a shared one anew, the console's stays to be typed anew."""
        log = [{"time": "2026-12-2%dT09:00:00+0100" % i, "user": "account:carla", "what": what, "hosts": ["fig"]} for i, what in enumerate((
            "login shown: Files (Nextcloud), admin", "login shown: Console password, core"))]
        seen = offboard.knew("carla", [], log[::-1])
        self.assertEqual((seen["logins"], seen["console"], seen["luks"]), ({"fig": "2026-12-20"}, {"fig": "2026-12-21"}, {}))
        steps = {s["key"]: s for s in offboard.rotations(False, seen, ROT, ["fig"])}
        self.assertEqual([k for k, s in steps.items() if s["on"]], ["seed"])
        self.assertEqual(steps["seed"]["why"], "Logins shown to them: fig. Some apps restart")
        hand = {h["key"]: h for h in offboard.by_hand(False, seen, False, [], False, False, own=[("fig", "paperless")], api=[("fig", "git", "git.fig.home")], users=[("fig", "portainer", "")])}
        self.assertEqual(sorted(hand), ["api:fig/git", "console:fig", "logins:fig", "own:fig/paperless", "user:fig/portainer"])
        self.assertEqual((hand["user:fig/portainer"]["why"], hand["user:fig/portainer"]["do"]), ("fig", "logins:fig"))      # (no address of its own is known)
        self.assertEqual([hand["api:fig/git"][k] for k in ("title", "why", "do", "open")],
                         ["Git (Forgejo)", "Delete API keys made as its admin", "https://git.fig.home", "Open Forgejo"])
        many = offboard.by_hand(False, offboard.knew("carla", [], []), False, [], False, False, own=[("fig", "paperless")], api=[("fig", "git", "")],
                                users=[("fig", m, "") for m in offboard.OWN_USERS])
        self.assertEqual([h["key"] for h in many], ["user:fig/%s" % m for m in offboard.OWN_USERS])       # (no admin login was shown to them)
        both = offboard.by_hand(True, seen, False, [], False, False, api=[("fig", "git", "")], users=[("fig", "git", "")])
        self.assertEqual([h["key"] for h in both if "git" in h["key"]], ["user:fig/git"])       # (one line an app: it says the API keys too)
        for h in list(hand.values()) + many + list(steps.values()):
            self.assertLessEqual(len(h["title"]), ui.TEXT_LIMITS["title"], h)
            self.assertLessEqual(len(h["why"]), ui.TEXT_LIMITS["sub"], h)
            self.assertLessEqual(len(h.get("info") or ""), ui.TEXT_LIMITS["info"], h)

    def test_nothing_is_called_unseen_while_a_controller_has_no_person(self):
        steps = offboard.rotations(False, offboard.knew("carla", [], []), ROT, ["fig"], unset=True)
        self.assertEqual({s["why"] for s in steps}, {"Not known yet"})
        self.assertEqual([s["on"] for s in steps], [False] * len(steps))

    def test_what_else_the_log_says_they_saw(self):
        """The review of 22 Dec 2026 (5): a device they added, install media, a rescue password, the hosting provider's
        sign-in and the network's data fetched were no reason for anything."""
        log = [{"time": "2026-12-2%dT09:00:00+0100" % i, "user": "account:carla", "what": what, "hosts": ["fig"]}
               for i, what in enumerate(("install media fetched", "rescue password shown", "added the device carlas-ipad",
                                         "added the device old-phone with the WireGuard key made on it",
                                         "signing in at the hosting provider netcup"))]
        seen = offboard.knew("carla", [], log[::-1])
        self.assertEqual((seen["media"], seen["rescue"], seen["provider"]), ({"fig": "2026-12-20"}, {"fig": "2026-12-21"}, "2026-12-24"))
        self.assertEqual(seen["devices"], {"carlas-ipad": "2026-12-22", "old-phone": "2026-12-23"})
        self.assertEqual((seen["fleet"], seen["worked"]), ("", ""))             # a login at the page alone holds nothing
        hand = {h["key"]: h for h in offboard.by_hand(False, seen, False, [], False, False, added={"carlas-ipad": "2026-12-22"})}
        self.assertEqual(sorted(hand), ["added:carlas-ipad", "media:fig", "provider", "rescue:fig"])
        self.assertEqual(hand["added:carlas-ipad"]["do"], "device-remove:carlas-ipad")
        # the network's data fetched, by a controller that is gone since: everything
        gone = [{"time": "2026-12-20T09:00:00+0100", "user": "carlas-pc", "person": "carla", "what": "fetched the fleet"}]
        self.assertEqual(offboard.knew("carla", [], gone)["fleet"], "2026-12-20")
        self.assertEqual(offboard.knew("anna", [], gone)["fleet"], "")

    def test_who_worked_at_a_controller_held_everything(self):
        """(2): a shared controller names who is logged in there; what that person did there, they did with all of the
        network's data at hand."""
        log = [{"time": "2026-12-20T09:00:00+0100", "user": "office-pc", "person": "carla", "what": "apply", "hosts": ["fig"]},
               {"time": "2026-12-19T09:00:00+0100", "user": "account:bert", "what": "apply", "hosts": ["fig"]}]
        self.assertEqual(offboard.knew("carla", [], log)["worked"], "2026-12-20")
        self.assertEqual(offboard.knew("bert", [], log)["worked"], "")         # the page's login holds no data

    def test_the_apps_own_admin_logins_are_listed(self):
        """(6): no rotation changes an app's own admin password; who held the network's data knows it."""
        hand = offboard.by_hand(True, offboard.knew("carla", [], []), False, [], False, False, apps=["cloud", "immich"],
                                kept=["dns.api_key", "vault.token"])
        keys = [h["key"] for h in hand]
        self.assertEqual([k for k in keys if k.startswith(("app:", "kept"))], ["app:cloud", "app:immich", "kept"])
        self.assertEqual(offboard.by_hand(False, offboard.knew("carla", [], []), False, [], False, False), [])
        for h in hand:
            self.assertLessEqual(len(h["title"]), ui.TEXT_LIMITS["title"], h)
            self.assertLessEqual(len(h["why"]), ui.TEXT_LIMITS["sub"], h)

    def test_what_no_step_changes_is_said(self):
        """Who held the network's data also held the machines' own WireGuard keys and the offsite login; and a phone somebody else
        added for them stayed on the VPN, unsaid."""
        seen = offboard.knew("carla", [], [])
        hand = {h["key"]: h for h in offboard.by_hand(True, seen, False, [], False, False, others=["carlas-ipad"], offsite=["fig"])}
        self.assertEqual(sorted(hand), ["devices", "machine-key", "offsite:fig", "password"])
        self.assertEqual((hand["machine-key"]["do"], hand["devices"]["do"]), ("/controllers/lost", "/devices"))
        self.assertEqual(hand["devices"]["why"], "Is one theirs? carlas-ipad")
        # who held nothing of it: only the devices, and their number where the names are long
        less = offboard.by_hand(False, seen, False, [], False, False, others=["phone-%d" % i for i in range(9)], offsite=["fig"])
        self.assertEqual([(h["key"], h["why"]) for h in less], [("devices", "Is one of these 9 theirs?")])
        for h in list(hand.values()) + less:
            self.assertLessEqual(len(h["title"]), ui.TEXT_LIMITS["title"], h)
            self.assertLessEqual(len(h["why"]), ui.TEXT_LIMITS["sub"], h)

    def test_a_rotation_is_told_from_another_by_its_marks(self):
        """(1): what tells one rotation from another, as the state keeps it. Never a time to compare: the stamps have no
        time zone, and the file is network data any controller writes."""
        state = {"ssh": {"started": "2026-12-20T10:00:00", "done": []}, "last": {"seed": "2026-12-21T10:00:00", "ca": "2026-12-01T10:00:00"},
                 "began": {"seed": "2026-12-20T10:00:00"}, "rings": {"home": {"begun": "2026-12-22T10:00:00", "pending": ["fig"]}}}
        self.assertEqual(rotate.marks(state, "ssh"), ("2026-12-20T10:00:00", None))
        self.assertEqual(rotate.marks(state, "seed"), (None, ["2026-12-20T10:00:00", "2026-12-21T10:00:00"]))
        self.assertEqual(rotate.marks(state, "ring:home"), ("2026-12-22T10:00:00", None))
        self.assertEqual(rotate.marks(state, "ca"), (None, ["", "2026-12-01T10:00:00"]))
        self.assertEqual(rotate.marks(state, "ca", ca_under_way=True)[0], "?")      # its files say under way, the state not since when
        self.assertEqual(rotate.marks(state, "wireguard:papaya"), (None, None))
        self.assertFalse(hasattr(rotate, "times"))

    def test_a_desktop_they_added_is_listed(self):
        """The second review (A6)."""
        log = [{"time": "2026-12-21T09:00:00+0100", "user": "account:carla", "what": "added the managed desktop desk-2 (enrolment code made)"},
               {"time": "2026-12-20T09:00:00+0100", "user": "account:carla", "what": "added the desktop desk-1"}]
        seen = offboard.knew("carla", [], log)
        self.assertEqual(seen["desktops"], {"desk-1": "2026-12-20", "desk-2": "2026-12-21"})
        hand = offboard.by_hand(False, seen, False, [], False, False, desks={"desk-1": "Their desktop"})
        self.assertEqual([(h["key"], h["why"], h["do"]) for h in hand], [("desk:desk-1", "Their desktop", "/desktops/desk-1")])

    def test_the_place_keeps_to_the_short_texts(self):
        seen = dict(offboard.knew("carla", ["carlas-pc"], self.LOG), signed="2026-12-02", recovery="2026-12-02", onion="2026-12-02", scim="2026-12-02",
                    media={"fig": "2026-12-02"}, rescue={"fig": "2026-12-02"}, provider="2026-12-02")
        hand = offboard.by_hand(True, seen, True, ["office-pc"], True, True, ["anna@lime", "carla@laptop"], apps=["paperless"],
                                kept=["dns.api_key"], added={"carlas-ipad": "2026-12-02"})
        v = {"name": "carla", "display": "Carla Weiss", "admin": True, "controllers": [{"name": "carlas-pc", "kind": "computer"}], "shared": [],
             "devices": [], "unset": ["thinkpad"], "steps": offboard.rotations(True, seen, ROT, ["fig"]), "hand": hand, "record": None}
        for x in v["steps"] + hand:
            self.assertLessEqual(len(x["title"]), ui.TEXT_LIMITS["title"], x)
            self.assertLessEqual(len(x["why"]), ui.TEXT_LIMITS["sub"], x)
        parts = flat(ui.offboard_place(v))
        self.assertIn("Their public links close", json.dumps(ui.offboard_place(v)))
        self.assertNotIn("stay open", json.dumps(parts))
        self.assertEqual([p["title"] for p in parts], ["Access", "Rotate", "By hand"])
        self.assertIn("thinkpad", [r["title"] for r in parts[0]["rows"]])      # (2): a controller without a person, to judge
        rec = {"name": "carla", "steps": [{"key": "ca", "title": "CA certificate", "state": "begun", "job": "j1"},
                                          {"key": "ssh", "title": "SSH keys", "state": "failed", "job": "j2", "error": "See its job"}],
               "hand": [dict(h, done=False) for h in hand]}
        rows = {r["title"]: r for p in ui.offboard_place({"name": "carla", "display": "", "record": rec})["parts"] for r in p["rows"]}
        self.assertEqual(rows["CA certificate"]["pills"], [("under way", "dim")])
        self.assertEqual([b["do"] for b in rows["SSH keys"]["buttons"]], ["offboard-retry:carla:ssh", "offboard-job:j2"])     # (10)
        self.assertEqual([b["label"] for b in rows["carlas-ipad"]["buttons"]], ["Remove…", "Done"])
        for r in rows.values():
            self.assertLessEqual(len(r["sub"]), ui.TEXT_LIMITS["sub"], r)
        # long lists of names: the line says some of them, the ⓘ all
        names = ["desktop-number-%d" % n for n in range(6)]
        rec["steps"] = [{"key": "seed", "title": "Service secrets", "state": "failed", "pins": names, "error": "Still the old value: " + ", ".join(names)},
                        {"key": "luks", "title": "LUKS passwords", "state": "failed", "waits": names, "error": "No report in 7 days: %s" % ", ".join(names)},
                        {"key": "ring:fig", "title": "Tang keys", "state": "begun", "waits": []},
                        {"key": "ssh", "title": "SSH keys", "state": "failed", "error": "ssh: " + "it did not answer, " * 6}]
        rows = {r["title"]: r for p in ui.offboard_place({"name": "carla", "display": "", "record": rec})["parts"] for r in p["rows"]}
        self.assertEqual((rows["Service secrets"]["sub"], rows["LUKS passwords"]["sub"], rows["SSH keys"]["sub"]),
                         ("Still the old value: desktop-number-0 and 5 more", "No report: desktop-number-0, desktop-number-1 and 4 more", ""))
        self.assertTrue(all(n in rows[t]["info"] for n in names for t in ("Service secrets", "LUKS passwords")))
        self.assertIn("it did not answer", rows["SSH keys"]["info"])
        rec["steps"][1].update(state="begun", error="")
        shown = next(r for p in ui.offboard_place({"name": "carla", "display": "", "record": rec})["parts"] for r in p["rows"] if r["title"] == "LUKS passwords")
        self.assertEqual(shown["sub"], "Waits for a report of: desktop-number-0 and 5 more")
        self.assertIn("desktop-number-5", shown["info"])
        for r in rows.values():
            self.assertLessEqual(len(r["sub"]), ui.TEXT_LIMITS["sub"], r)
        for text in (ui.OFFBOARD_INFO, ui.OFFBOARD_ACCESS_INFO):
            self.assertLessEqual(len(text), ui.TEXT_LIMITS["info"])


class RenewTest(unittest.TestCase):
    """A machine's new LUKS password for somebody who left (luks.renew, `since`)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        fleet = types.SimpleNamespace(resolve_path=lambda p: os.path.join(self.tmp, p))
        self.h = types.SimpleNamespace(fleet=fleet, name="fig", target="coreos", role="node", cfg={"debian": {}}, provider=lambda: "")
        os.makedirs(os.path.join(self.tmp, "secrets", "luks"))
        self.put("key", "old-one")
        self.disk, self.asked = {"old-one"}, []         # the passwords that open its disk; what the machine was asked

    def put(self, kind, text):
        with open(os.path.join(self.tmp, "secrets", "luks", "fig." + kind), "w") as fh:
            fh.write(text)

    def has(self, kind):
        return os.path.exists(os.path.join(self.tmp, "secrets", "luks", "fig." + kind))

    def machine(self, tgt, script, data=None, **kw):
        key, new = data.decode().split("\n")[:2]
        self.asked.append((key, new))
        if new in self.disk:
            return b"already /dev/vda3\n"
        if key not in self.disk:
            return b"none\n"
        self.disk = {new}
        return b"swapped /dev/vda3\n"

    def test_a_password_that_waited_when_they_left_is_not_the_new_one(self):
        """A run that was cut off leaves the password it made on record, to go on with. Whoever read the network's data
        until they left knows that one, or put it there: it is finished with (the disk may have it already), then
        another follows. No file says since when it lies there: they write the files (the second review, B3)."""
        self.put("renew", "theirs")
        self.put("made", "4070908800")                  # (the year 2099: such a file counts for nothing)
        with mock.patch.object(remote, "run", self.machine):
            luks.renew(self.h, "core@fig", anew=True)
        new = luks.current_key(self.h)
        self.assertNotIn(new, ("old-one", "theirs"))
        self.assertEqual((self.disk, self.asked), ({new}, [("old-one", "theirs"), ("theirs", new)]))
        self.assertFalse(self.has("renew"))

    def test_the_disk_had_it_already(self):
        self.put("renew", "theirs")
        self.disk = {"theirs"}                          # the run was cut off after the disk took it
        with mock.patch.object(remote, "run", self.machine):
            luks.renew(self.h, "core@fig", anew=True)
        new = luks.current_key(self.h)
        self.assertEqual((self.disk, self.asked), ({new}, [("old-one", "theirs"), ("theirs", new)]))

    def test_one_that_waits_goes_on_as_before(self):
        """New LUKS password in a machine's menu, cut off and asked for again: the same new one."""
        self.put("renew", "by-hand")
        with mock.patch.object(remote, "run", self.machine):
            luks.renew(self.h, "core@fig")
        self.assertEqual((luks.current_key(self.h), self.asked), ("by-hand", [("old-one", "by-hand")]))

    def test_one_that_waits_stays_while_its_disk_is_not_found(self):
        """The disk took it, the answer was lost, and the next run does not find the disk, or two: this is its only copy."""
        for says in (b"none\n", b"several /dev/vda3 /dev/vdb3\n"):
            for anew in (False, True):
                self.put("renew", "on-the-disk")
                with mock.patch.object(remote, "run", lambda *a, **kw: says), self.assertRaises(KiwiError):
                    luks.renew(self.h, "core@fig", anew=anew)
                self.assertTrue(self.has("renew"), (says, anew))
        self.disk = {"on-the-disk"}
        with mock.patch.object(remote, "run", self.machine):
            luks.renew(self.h, "core@fig")
        self.assertEqual((luks.current_key(self.h), self.has("renew")), ("on-the-disk", False))


def stamp(ago=0):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - ago))


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class OffboardTest(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.people = [person("anna", "admins"), person("carla", "admins")]
        self.asked, self.jobs, self.dead = [], {}, set()
        self.c.has_accounts, self.c.accounts_read = (lambda: True), (lambda *a: self.people if a == ("list",) else [])
        self.c.accounts = self.accounts
        for name, kind, whose in (("carlas-pc", "computer", "carla"), ("annas-pixel", "phone", "anna"), ("office-pc", "computer", "*")):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.c.note_kind(name, kind)
            self.c.set_person(name, whose)
        self.c.start, self.c.job = self.start, self.jobs.get
        self.c.rotation = lambda: ROT
        self.c.set_unlock_key = lambda *a, **k: None

    def test_an_admin_password_set_in_the_app_goes_on_by_hand_after_the_rotation(self):
        """Backlog 742: the rotation leaves such a password, and the step said done; only the job's log named it."""
        from kiwiserver import config
        fleet = config.Fleet.load(self.c.fleet_path)
        h = sorted(fleet.hosts.values(), key=lambda h: h.name)[0]
        rec = {"name": "carla", "steps": [{"key": "ssh", "state": "ok"}, {"key": "seed", "state": "running"}], "hand": []}
        o = offboard.Offboarding(self.c)
        fleet.change_pins(lambda p: p.update({rotate.THEIRS + "%s/paperless/admin_password" % h.hostname: "1"}))
        o._found(rec)
        self.assertEqual(rec["hand"], [])                       # (its rotation is not over)
        rec["steps"][1]["state"] = "ok"
        o._found(rec)
        self.assertEqual([(x["key"], x["title"], x["done"]) for x in rec["hand"]], [("own:%s/paperless" % h.name, "Admin login: paperless", False)])
        rec["hand"][0]["done"] = True
        o._found(rec)                                           # (looked once: what a person ticked off stays so)
        self.assertEqual([x["done"] for x in rec["hand"]], [True])
        self.assertEqual(o._apps()[0], [(h.name, "paperless")])

    def accounts(self, *argv, user="admin"):
        if argv[0] in self.dead:
            raise KiwiError("the accounts machine did not answer")
        self.asked.append(argv)
        if argv[0] == "disable":
            return {"active": False}
        if argv[0] == "member":             # (off: out of the admins)
            self.people = [dict(person(argv[2]), **{k: p[k] for k in ("uuid",) if k in p}) if p["name"] == [argv[2]] else p for p in self.people]

    def start(self, action, hosts=(), user="admin", module="", **kw):
        jid = "j%d" % (len(self.jobs) + 1)
        self.jobs[jid] = {"id": jid, "action": action, "hosts": list(hosts), "module": module, "user": user, "state": "running",
                          "person": self.c.person_of(user), "at": kw.get("at", "")}
        return jid

    # ---- the rotations' state, as rotate.py keeps it (secrets/rotation.json) ----
    def state(self, change=None):
        path = os.path.join(self.c.fleet_dir, "secrets", "rotation.json")
        try:
            with open(path) as fh:
                st = json.load(fh)
        except (OSError, ValueError):
            st = {}
        if change:
            change(st)
            with open(path, "w") as fh:
                json.dump(st, fh)
        return st

    @staticmethod
    def _slot(st, key):
        """(where a rotation of `key` is kept while it is under way, its name there, how its beginning is called)."""
        kind, _c, name = key.partition(":")
        if kind in ("ring", "wireguard"):
            return st.setdefault("rings" if kind == "ring" else kind, {}), name, "begun"
        return st, kind, "begun" if kind == "ca" else "started"

    def under_way(self, key, ago=0):
        """A rotation of `key` is under way since `ago` seconds."""
        def change(st):
            where, name, word = self._slot(st, key)
            where[name] = {word: stamp(ago), "done": [], "pending": []}
        self.state(change)

    def finished(self, key):
        """The rotation of `key` that is under way ends (its last machine changed; the control node finished it)."""
        def change(st):
            where, name, word = self._slot(st, key)
            st.setdefault("last", {})[key] = stamp()
            st.setdefault("began", {})[key] = where[name][word]
            where[name] = None
        self.state(change)

    def done(self, jid, state="ok"):
        """A job ends. One that ends well did what the real one does: it finished the rotation that was under way, or made
        one from its beginning to its end (SSH keys, service secrets, Tang keys); a CA or a WireGuard key it only begins."""
        job = self.jobs[jid]
        job["state"] = state
        key = {"rotate": "ssh", "rotate-seed": "seed", "rotate-ring": "ring:" + job["module"], "rotate-ca": "ca",
               "rotate-wireguard": "wireguard:" + job["module"]}.get(job["action"])
        if state != "ok" or key is None:
            return
        open_since = rotate.marks(self.state(), key)[0]
        if open_since is None:
            self.under_way(key)
        if not key.startswith(("ca", "wireguard")):
            self.finished(key)

    def call(self, who, body, name="carla", logged_in="", token=None, timeout=20):
        headers = {"Authorization": "Bearer " + (token or self.c._controller_token(who)), "Content-Type": "application/json"}
        if logged_in:
            headers["X-Kiwi-Person"] = logged_in
        req = urllib.request.Request(self.url + "/api/accounts/offboard/" + name, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def get(self, path, who="", token=None, logged_in=""):
        headers = {"Authorization": "Bearer " + (token or self.c._controller_token(who))}
        if logged_in:
            headers["X-Kiwi-Person"] = logged_in
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, headers=headers), timeout=20) as r:
                return r.status
        except urllib.error.HTTPError as e:
            with e:
                return e.code

    def states(self, name="carla"):
        rec = offboard.Offboarding(self.c).under_way(name)
        return {s["key"]: s["state"] for s in rec["steps"]} if rec else None

    def said(self, since="MARK"):
        """The audit log's lines since the one called `since`, the oldest first."""
        out = []
        for e in self.c.audit_tail(200):
            if e["what"] == since:
                break
            out.append(e)
        return out[::-1]

    def test_from_the_first_look_to_the_end(self):
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, v["record"], v["admin"], [c["name"] for c in v["controllers"]]), (200, None, True, ["carlas-pc"]))
        self.assertTrue(all(s["on"] for s in v["steps"]))                   # a controller knew everything
        self.assertEqual(self.asked, [])                                    # and asking did nothing
        code, v = self.call("annas-pixel", {"rotate": ["ssh", "seed", "ring:home"]})
        self.assertEqual(code, 200, v)
        self.assertEqual([a[:3] for a in self.asked], [("disable", "carla"), ("member", "admins", "carla")])
        self.assertNotIn("carlas-pc", dict(self.c.controllers()))
        self.assertIn("office-pc", dict(self.c.controllers()))              # a shared one stays, and is listed
        self.assertIn("shared:office-pc", [h["key"] for h in v["record"]["hand"]])
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate"])     # one at a time
        o = offboard.Offboarding(self.c)
        o.tick()
        self.assertEqual(len(self.jobs), 1)
        self.done("j1")
        o.tick()
        self.jobs.pop("j2")                                                 # this node restarted in the middle of it
        offboard.Offboarding(self.c).tick()
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate", "rotate-seed"])
        self.done("j2", "failed")
        o.tick()
        self.assertEqual((self.states()["seed"], self.states()["ring:home"]), ("failed", "running"))    # it holds up no other
        self.assertEqual(self.jobs["j3"]["module"], "home")
        self.done("j3")
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.done("j4")
        o.tick()
        for h in list(o.under_way("carla")["hand"]):
            code, v = self.call("annas-pixel", {"key": h["key"], "what": "done"})
            self.assertEqual(code, 200, v)
        self.assertEqual((v.get("ended"), o.under_way()), (True, []))
        said = [(e["what"], e.get("person")) for e in self.c.audit_tail(60) if e["what"].startswith("offboarding")]
        self.assertEqual((said[0], said[-1]), (("offboarding finished", None), ("offboarding begun", "anna")))
        self.assertEqual(self.get("/api/fleet", "annas-pixel"), 200)        # and who offboarded is still in

    # ---- a person without an account (backlog 742) ----
    def without_accounts(self):
        """The network without the accounts app: who somebody is, is the name at their controllers and devices."""
        self.c.has_accounts, self.c.accounts_read = (lambda: False), mock.Mock(side_effect=KiwiError("nobody to ask"))
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        for name in ("berts-ipad", "carlas-pc", "carlas-ipad", "tablet"):
            util.write_text(os.path.join(d, name + ".conf"), "[Interface]\nAddress = 10.8.0.9/32\n")
        self.c.remove_device = lambda name, user="admin": os.remove(os.path.join(d, name + ".conf"))
        self.c.persons().set("carlas-ipad", "carla")
        self.c.persons().set("berts-ipad", "bert.l")
        self.asked.clear()
        return d

    def test_somebody_without_an_account_leaves(self):
        d = self.without_accounts()
        page = self.ask("/accounts/offboard/carla")[1]
        for words in ("Offboard carla", "No account", "carlas-pc", "carlas-ipad", "Rotate", "New password…", 'href="/controllers"'):
            self.assertIn(words, page)
        for words in ("Disabled", "Whose controllers", "Sessions, API keys"):
            self.assertNotIn(words, page)
        code, v = self.call("annas-pixel", {})
        self.assertEqual((code, v["account"], v["admin"], v["last_admin"], v["mode"]), (200, False, False, False, "password"))
        self.assertEqual(([c["name"] for c in v["controllers"]], v["devices"]), (["carlas-pc"], ["carlas-ipad", "carlas-pc"]))
        self.assertTrue(all(s["on"] for s in v["steps"]))           # (their controller held the network's data)
        hand = {h["key"]: h for h in v["hand"]}
        self.assertEqual((hand["password"]["do"], hand["devices"]["why"]), ("network-password", "Is one theirs? tablet"))      # (bert's is known)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        with mock.patch.object(self.c, "accounts_read") as read:
            self.assertEqual(self.ask("/accounts/offboard/carla", {"rotate:ssh": "yes", "csrf": csrf})[0], 303)
        read.assert_not_called()
        rec = offboard.Offboarding(self.c).under_way("carla")
        self.assertEqual({s["key"]: s["state"] for s in rec["steps"] if not s["key"].startswith(("ring", "wire"))},
                         {"controller:carlas-pc": "ok", "device:carlas-pc": "ok", "device:carlas-ipad": "ok", "ssh": "running", "seed": "skipped", "ca": "skipped"})
        self.assertEqual((self.asked, sorted(os.listdir(d))), ([], ["berts-ipad.conf", "tablet.conf"]))      # no account was asked for
        self.assertNotIn("carlas-pc", dict(self.c.controllers()))
        self.assertEqual(self.get("/api/fleet", "annas-pixel"), 200)
        page = self.ask("/accounts/offboard/carla")[1]              # (nothing is theirs any more: the record goes on)
        self.assertIn("Offboarding carla", page)
        del self.c.rotation
        self.assertIn('href="/accounts/offboard/carla"', self.ask("/controllers?look=shared")[1])           # Controllers lists it
        self.c.rotation = lambda: ROT
        o = offboard.Offboarding(self.c)
        self.done("j1")
        o.tick()
        for h in list(o.under_way("carla")["hand"]):
            code, where = self.ask("/accounts/offboard/carla/done", {"key": h["key"], "csrf": csrf})
        self.assertEqual((code, where.partition("?")[0], o.under_way()), (303, "/controllers", []))

    def test_who_may_be_offboarded_without_an_account(self):
        self.without_accounts()
        o = offboard.Offboarding(self.c)
        with self.assertRaisesRegex(KiwiError, "nothing here belongs to dora"):
            o.view("dora")
        self.assertEqual(self.call("annas-pixel", {}, "dora")[0], 404)
        with self.assertRaisesRegex(KiwiError, "This is you"):      # never oneself
            o.begin("anna", [], "annas-pixel")
        v = o.view("bert.l")                                        # a device alone held nothing: nothing to rotate for it
        self.assertEqual((v["controllers"], v["devices"], [s["key"] for s in v["steps"] if s["on"]]), ([], ["berts-ipad"], []))
        self.assertIn("no account of that name", "\n".join(cli.offboard_lines(v)))

    def test_with_accounts_a_name_without_one_leaves_the_same_way(self):
        """The account was deleted, or never made: the name at the devices is what is left. Accounts that do not answer stop it: they may have one."""
        d = self.without_accounts()
        self.c.has_accounts, self.c.accounts_read = (lambda: True), (lambda *a: self.people if a == ("list",) else [])
        o = offboard.Offboarding(self.c)
        self.assertEqual((o.view("bert.l")["account"], o.view("bert.l")["devices"], o.view("carla")["account"]), (False, ["berts-ipad"], True))
        self.assertEqual(o.view("carla")["devices"], ["carlas-ipad", "carlas-pc"])       # (hers without being asked: it stands at the device)
        self.assertEqual(self.call("annas-pixel", {"rotate": []}, "bert.l")[0], 200)
        self.assertNotIn("berts-ipad.conf", os.listdir(d))
        self.assertEqual(self.asked, [])
        self.c.accounts_read = mock.Mock(side_effect=KiwiError("the accounts machine did not answer"))
        with self.assertRaisesRegex(KiwiError, "did not answer"):
            o.view("carla")

    def test_an_account_cannot_begin_its_own_offboarding(self):
        o = offboard.Offboarding(self.c)
        with self.assertRaisesRegex(KiwiError, "This is you"):
            o.begin(" Carla ", [], "account:carla")
        self.assertIsNone(o.under_way("carla"))
        self.assertNotIn("carla", self.c.barred()[1])
        self.assertNotIn("carlas-pc", self.c.barred()[0])

    def test_the_accounts_going_away_hold_up_nobody_s_leaving(self):
        """The person's row was just read; the accounts are away the moment after. Their access ends all the same, and the account
        itself is tried again, by its id: it may have another name by then."""
        o = self.c.offboarding()
        pid = o._entry("carla")["uuid"][0]
        with mock.patch.object(o, "_entry", side_effect=KiwiError("The accounts did not answer.")):
            o.begin("carla", ["ssh"], "annas-pixel")
        account = next(s for s in o.under_way("carla")["steps"] if s["key"] == "account")
        self.assertEqual((account["state"], account["pid"]), ("waiting", pid))
        self.assertIn("carla", self.c.barred()[1])

    def test_the_person_of_the_preview_is_the_one_who_leaves(self):
        """Renamed between the preview and the click, and somebody else has the name now: the account of the preview counts."""
        o = self.c.offboarding()
        pid = o._entry("carla")["uuid"][0]
        with mock.patch.object(o, "_entry", return_value={"name": ["carla"], "uuid": ["another-person"]}):
            rec = o.begin("carla", [], "annas-pixel")
        self.assertEqual(next(s for s in rec["steps"] if s["key"] == "account")["pid"], pid)

    def test_a_second_begin_after_the_same_preview_cannot_replace_the_first(self):
        o = offboard.Offboarding(self.c)
        preview = o.view("carla")
        first = o.begin("carla", ["ssh"], "annas-pixel")
        with mock.patch.object(o, "view", return_value=preview), self.assertRaisesRegex(KiwiError, "being offboarded already"):
            o.begin("carla", [], "admin")
        self.assertEqual(o.under_way(), [first])

    def test_not_oneself_and_nobody_unknown(self):
        self.assertEqual(self.call("office-pc", {"rotate": []}, logged_in="anna"), (403, {"error": "role", "needs": "admin"}))
        self.c.set_roles(False)                             # (with the roles on a shared controller is an operator at most)
        self.assertIn("This is you", self.call("carlas-pc", {"rotate": []})[1]["error"])
        self.assertIn("This is you", self.call("office-pc", {"rotate": []}, logged_in="carla")[1]["error"])
        self.assertEqual(self.call("annas-pixel", {}, name="dora")[0], 404)
        self.c.charge.over = (1, "quince")                  # (another machine took over: refused, not "no such account")
        code, said = self.call("annas-pixel", {"rotate": []})
        self.assertEqual((code, said["error"]), (409, "not-in-charge"))
        self.c.charge.over = None
        self.assertIn("nothing to rotate", self.call("annas-pixel", {"rotate": ["everything"]})[1]["error"])
        self.assertEqual((self.asked, self.states()), ([], None))
        self.assertIn("carlas-pc", dict(self.c.controllers()))
        self.assertEqual(self.get("/api/fleet", "carlas-pc"), 200)          # nothing begun: nobody is refused

    def test_accounts_that_do_not_answer_hold_up_nothing_else(self):
        self.dead = {"disable"}
        code, v = self.call("annas-pixel", {"rotate": ["ssh"]})
        st = self.states()
        self.assertEqual((code, st["account"], st["controller:carlas-pc"], st["ssh"]), (200, "failed", "ok", "running"))
        self.assertIn("cannot be changed", self.call("annas-pixel", {"key": "account", "what": "skip"})[1]["error"])
        self.dead = set()
        self.call("annas-pixel", {"key": "account", "what": "retry"})
        self.assertEqual(self.states()["account"], "ok")

    def test_the_page(self):
        code, body = self.ask("/accounts/offboard/carla")
        self.assertEqual(code, 200)
        self.assertIn('name="rotate:ssh"', body)
        self.assertIn("carlas-pc", body)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        self.assertEqual(self.ask("/accounts/offboard/carla", {"rotate:ssh": "yes", "csrf": csrf})[0], 303)
        st = self.states()
        self.assertEqual((st["ssh"], st["seed"]), ("running", "skipped"))
        body = self.ask("/accounts/offboard/carla")[1]
        self.assertIn("Offboarding carla", body)
        self.assertIn("not rotated", body)
        self.assertEqual([r["name"] for r in offboard.Offboarding(self.c).under_way()], ["carla"])
        rows = ui.offboard_rows(offboard.Offboarding(self.c).under_way())
        self.assertRegex(rows[0]["sub"], r"^2 of 3 done · \d by hand$")
        # what was left out while a controller belonged to nobody: what they knew was not known, and "all done" would say too much
        rec = offboard.Offboarding(self.c).under_way()[0]
        for step in rec["steps"]:
            step.update({"state": "ok"} if step["state"] != "skipped" else {"why": offboard.UNKNOWN})
        self.assertEqual({s["key"]: s.get("why") for s in offboard.Offboarding(self.c).under_way()[0]["steps"]}["ssh"], "They held the network's data")
        left = sum(s["state"] == "skipped" for s in rec["steps"])
        self.assertGreater(left, 0)
        self.assertRegex(ui.offboard_rows([rec])[0]["sub"], r"^3 of 3 done · %d not rotated · \d by hand$" % left)
        self.assertEqual(self.ask("/accounts/offboard/carla/retry", {"key": "seed", "csrf": csrf})[0], 303)
        self.assertEqual(self.states()["seed"], "waiting")

    # ---- the review of 22 Dec 2026: ten faults, each as it showed ----
    def test_1_a_rotation_from_before_is_finished_and_then_done_again(self):
        """SSH keys made while the person still read the network's data are theirs too: a rotation that was under way
        counted as done, with no new key."""
        self.under_way("ssh", ago=3600)
        self.assertEqual(self.call("annas-pixel", {"rotate": ["ssh"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.done("j1")                                     # its job finished the one from before
        o.tick()
        self.assertEqual((self.states()["ssh"], [j["action"] for j in self.jobs.values()]), ("running", ["rotate", "rotate"]))
        self.done("j2")                                     # and this one made the keys they never read
        o.tick()
        self.assertEqual((self.states()["ssh"], len(self.jobs)), ("ok", 2))

    def test_1_a_job_that_ends_well_without_a_new_key_is_no_rotation(self):
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed"]})[0], 200)
        o = offboard.Offboarding(self.c)
        for jid in ("j1", "j2", "j3"):                      # (a job that says ok and changes nothing)
            self.jobs[jid]["state"] = "ok"
            o.tick()
        rec = o.under_way("carla")
        seed = next(s for s in rec["steps"] if s["key"] == "seed")
        self.assertEqual((seed["state"], len(self.jobs)), ("failed", 3))
        self.assertIn("no rotation", seed["error"])

    def test_1_a_ca_or_a_wireguard_key_is_done_when_its_rotation_is_finished(self):
        """A job that ends well has only begun them; and one that was under way before waits for its end, then a new one."""
        self.under_way("ca", ago=3600)
        self.assertEqual(self.call("annas-pixel", {"rotate": ["ca", "wireguard:papaya"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.assertEqual((self.states()["ca"], [j["action"] for j in self.jobs.values()]), ("begun", ["rotate-wireguard"]))
        self.done("j1")
        o.tick()
        self.assertEqual((self.states()["wireguard:papaya"], self.states()["ca"]), ("begun", "begun"))
        self.finished("ca")                                 # the one from before: the control node finished it
        o.tick()
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate-wireguard", "rotate-ca"])
        self.done("j2")
        o.tick()
        self.assertEqual(self.states()["ca"], "begun")      # begun after they left, not finished yet
        for h in list(o.under_way("carla")["hand"]):
            self.call("annas-pixel", {"key": h["key"], "what": "done"})
        self.assertEqual([r["name"] for r in o.under_way()], ["carla"])        # so it is not over
        self.finished("ca")
        self.state(lambda st: st["wireguard"].update(papaya=None))     # --cancel under Rotate keys: no new key after all
        o.tick()
        self.assertEqual((self.states()["ca"], self.states()["wireguard:papaya"]), ("ok", "failed"))
        self.assertEqual(len(self.jobs), 2)                 # (a person took it back: not begun again unasked)
        self.assertEqual(self.call("annas-pixel", {"key": "wireguard:papaya", "what": "retry"})[0], 200)
        self.done("j3")
        self.finished("wireguard:papaya")
        o.tick()
        self.assertEqual(o.under_way(), [])

    def disks(self):
        """A desktop whose LUKS password the network keeps; `self.behind`: the desktops whose disk has not taken the one
        the network wants on it (Control.desks_behind)."""
        self.behind = ["carlas-laptop"]
        self.c.clients, self.c.desk_password = (lambda: [{"name": "carlas-laptop"}]), (lambda n: "on-record")
        self.c.desks_behind = lambda names: [n for n in names if n in self.behind]

    def test_1_a_secret_that_kept_its_value_fails_the_service_secrets(self):
        """A new seed is one half: a database password is changed in the database. Where that did not work (its container
        does not run) the secret still is the one the person knew, though the rotation is finished."""
        self.disks()
        stuck = [("fig", "immich.db_password"), ("olive", "paperless.db_password")]
        self.enterContext(mock.patch.object(rotate, "stuck", lambda *_a: list(stuck)))
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed", "luks"]})[0], 200)
        o = offboard.Offboarding(self.c)
        step = lambda: next(s for s in o.under_way("carla")["steps"] if s["key"] == "seed")     # noqa: E731
        self.done("j1")
        o.tick()
        self.assertEqual((step()["state"], step()["error"]), ("failed", "Still the old value: fig immich, olive paperless"))
        row = next(r for p in ui.offboard_place(o.view("carla"))["parts"] for r in p["rows"] if r["title"] == "Service secrets")
        self.assertEqual((row["sub"], [b["label"] for b in row["buttons"]], [m["label"] for m in row["menu"]]),
                         ("Still the old value: fig immich, olive paperless", ["Retry", "Job"], ["Skip"]))
        # the seed is new: the desktops' LUKS passwords derive from it and do not wait for a database
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate-seed", "rotate-luks"])
        self.done("j2")
        o.tick()
        # Retry: these alone, without another new seed
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.assertEqual((self.jobs["j3"]["action"], self.jobs["j3"]["at"]), ("rotate-seed", "again"))
        self.assertEqual(self.c.argv("rotate-seed", at="again")[-3:], [self.c.fleet_path, "seed", "--again"])
        del stuck[0]                                        # one of them worked: the job says 1, the row says which is left
        self.jobs["j3"]["state"] = "failed"
        o.tick()
        self.assertEqual((step()["state"], step()["error"]), ("failed", "Still the old value: olive paperless"))
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.assertEqual(self.jobs["j4"]["at"], "again")
        stuck.clear()
        self.jobs["j4"]["state"] = "ok"
        o.tick()
        self.assertEqual((step()["state"], step()["error"], len(self.jobs)), ("ok", "", 4))

    def test_1_a_changed_secret_whose_files_are_not_there_is_no_end_either(self):
        """The database has the new password, the apply after it failed or was cut off: Retry applies, it does not say Done."""
        self.disks()
        stuck, behind = [("fig", "immich.db_password")], []
        self.enterContext(mock.patch.object(rotate, "stuck", lambda *_a: list(stuck)))
        self.enterContext(mock.patch.object(rotate, "behind", lambda *_a: list(behind)))
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.done("j1")
        o.tick()
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        stuck.clear()
        behind.append("fig")
        self.jobs["j2"]["state"] = "failed"
        o.tick()
        step = next(s for s in o.under_way("carla")["steps"] if s["key"] == "seed")
        self.assertEqual((step["state"], step["error"]), ("failed", "Still the old value: fig (not applied)"))
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.assertEqual((self.jobs["j3"]["action"], self.jobs["j3"]["at"]), ("rotate-seed", "again"))
        behind.clear()
        self.jobs["j3"]["state"] = "ok"
        o.tick()
        self.assertEqual(self.states()["seed"], "ok")

    def apps(self):
        """fig runs Immich and Paperless in the network's data, as it is on a control node: nothing worked out beforehand."""
        with open(self.c.fleet_path) as fh:
            data = yaml.safe_load(fh)
        data["hosts"]["fig"] = {"role": "node", "node": {"modules": ["vpn-client", "immich", "paperless"], "vpn_ip": "10.8.0.77",
                                                         "vpn-client": {"wireguard_config": "secrets/fig.conf"}}}
        with open(self.c.fleet_path, "w") as fh:
            yaml.safe_dump(data, fh)
        from kiwiserver import config
        return config.Fleet.load(self.c.fleet_path).hosts["fig"].hostname

    def pins(self, **more):
        from kiwiserver import config
        config.Fleet.load(self.c.fleet_path).change_pins(lambda pins: (pins.clear(), pins.update({k.replace("__", "/"): v for k, v in more.items()})))

    def test_1_a_secret_that_kept_its_value_in_the_networks_own_data(self):
        """Nothing stands in for the rotation here: Immich's database kept its password (its pin), and the step said Done."""
        self.disks()
        host = self.apps()
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.pins(**{host + "__immich__db_password": "the one they knew"})
        self.done("j1")
        o.tick()
        step = lambda: next(s for s in o.under_way("carla")["steps"] if s["key"] == "seed")     # noqa: E731
        self.assertEqual((step()["state"], step()["error"]), ("failed", "Still the old value: fig immich"))
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.assertEqual((self.jobs["j2"]["action"], self.jobs["j2"]["at"]), ("rotate-seed", "again"))
        self.pins()
        self.jobs["j2"]["state"] = "ok"
        o.tick()
        self.assertEqual(self.states()["seed"], "ok")

    def test_1_a_skipped_machine_beside_an_app_that_is_off(self):
        self.disks()
        host = self.apps()
        with open(self.c.fleet_path) as fh:
            data = yaml.safe_load(fh)
        data["hosts"]["plum"] = {"role": "node", "node": dict(data["hosts"]["fig"]["node"], modules=["vpn-client"], vpn_ip="10.8.0.78")}
        with open(self.c.fleet_path, "w") as fh:
            yaml.safe_dump(data, fh)
        from kiwiserver import config, util
        plum = config.Fleet.load(self.c.fleet_path).hosts["plum"].hostname
        util.write_text(os.path.join(self.c.fleet_dir, "secrets", "fig.conf"), "[Interface]\nPrivateKey = x\n", 0o600)
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed"]})[0], 200)
        self.c._note_seen(["fig"])
        o = offboard.Offboarding(self.c)
        off = {plum + "__immich__db_password": "from before"}
        self.pins(**off, **{".old-key__machine__%s__aaaa" % host: "fig was skipped"})
        self.done("j1")
        o.tick()
        step = lambda: next(s for s in o.under_way("carla")["steps"] if s["key"] == "seed")     # noqa: E731
        self.assertEqual((step()["state"], step()["error"]),
                         ("failed", "Still the old value: plum immich (switched off). No report since: fig"))
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.assertEqual((self.jobs["j2"]["action"], self.jobs["j2"]["hosts"]), ("apply", ["fig"]))     # (--again changes nothing here)
        self.done("j2")
        o.tick()
        self.pins(**off)                                    # fig reported
        o.tick()
        self.assertEqual((step()["state"], step()["error"]), ("failed", "Still the old value: plum immich (switched off)"))

    def test_1_another_ones_new_seed_while_the_reports_are_waited_for(self):
        """Carla's is made; Dave's begins before every machine reported: hers waits on, nobody took it back."""
        self.disks()
        host = self.apps()
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed"]})[0], 200)
        self.c._note_seen(["fig"])
        o = offboard.Offboarding(self.c)
        self.pins(**{".old-key__machine__%s__aaaa" % host: "not yet"})
        self.done("j1")
        o.tick()
        self.assertEqual(self.states()["seed"], "begun")
        self.enterContext(mock.patch.object(o, "_since", lambda *_a: (True, False, False)))
        o.tick()
        self.assertEqual(self.states()["seed"], "begun")

    def test_1_one_whose_settings_do_not_resolve_is_no_end_either(self):
        """A machine whose settings are wrong just now: its pins say it; and the others are looked at all the same."""
        self.disks()
        host = self.apps()
        with open(self.c.fleet_path) as fh:
            data = yaml.safe_load(fh)
        data["hosts"]["bad"] = {"role": "node", "node": dict(data["hosts"]["fig"]["node"], vpn_ip="10.8.0.78", immich={"no_such": 1})}
        with open(self.c.fleet_path, "w") as fh:
            yaml.safe_dump(data, fh)
        self.pins(**{host + "__paperless__db_password": "x", host.replace("fig", "bad") + "__immich__db_password": "y"})
        self.assertEqual(sorted(offboard.Offboarding(self.c)._stuck()), ["bad immich", "fig paperless"])

    def test_1_the_apps_own_admin_logins_come_from_the_networks_data(self):
        """An app whose admin password no rotation changes is named; Immich's and Paperless's follow one (kiwi-modules 0.223.0)."""
        self.apps()
        self.assertEqual(sorted(offboard.Offboarding(self.c)._kept()[0]), [])
        with mock.patch("kiwiserver.rotate.kept", lambda *_a: (["paste"], [])):
            self.assertEqual(offboard.Offboarding(self.c)._kept()[0], ["paste"])

    def test_1_a_machine_that_was_skipped_has_the_values_from_before(self):
        """Skip under Rotate keys ends the rotation without a machine. It takes the new secrets with its next apply, and its
        agent then reports with the new key: until that report the step is not done."""
        self.disks()
        host = self.apps()
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed", "luks"]})[0], 200)
        self.c._note_seen(["fig"])
        o = offboard.Offboarding(self.c)
        self.pins(**{".old-key__machine__%s__aaaa" % host: "the key from before"})
        self.done("j1")
        o.tick()
        step = lambda: next(s for s in o.under_way("carla")["steps"] if s["key"] == "seed")     # noqa: E731
        self.assertEqual((step()["state"], step().get("waits")), ("begun", ["fig"]))
        self.assertEqual(self.states()["luks"], "running")          # the seed is new: what derives from it goes on
        row = lambda: next(r for p in ui.offboard_place(o.view("carla"))["parts"] for r in p["rows"] if r["title"] == "Service secrets")   # noqa: E731
        self.assertEqual((row()["sub"], [m["label"] for m in row()["menu"]]), ("Waits for a report of: fig", ["Skip"]))
        self.done("j2")
        self.behind = []
        real = self.c.clock
        self.c.clock = lambda: real() + offboard.REPORT_WAIT + 60
        o.tick()
        self.assertEqual((step()["state"], step()["error"], row()["sub"]), ("failed", "No report since: fig", "No report since: fig"))
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.assertEqual((self.jobs["j3"]["action"], self.jobs["j3"]["hosts"], self.jobs["j3"]["at"]), ("apply", ["fig"], ""))
        self.jobs["j3"]["state"] = "ok"
        o.tick()
        self.assertEqual(step()["state"], "begun")
        self.pins()                                                 # its report came, signed with the new key
        o.tick()
        self.assertEqual((step()["state"], step()["error"]), ("ok", ""))

    def test_1_an_app_that_is_gone_for_good_can_be_left_out(self):
        self.disks()
        self.enterContext(mock.patch.object(rotate, "stuck", lambda *_a: [("fig", "immich.db_password")]))
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed", "luks"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.done("j1")
        o.tick()
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "skip"})[0], 200)
        self.assertEqual((self.states()["seed"], self.states()["luks"]), ("skipped", "running"))

    def test_1_a_desktops_luks_password_is_done_when_its_disk_has_it(self):
        """The job only makes a desktop's new LUKS password; its agent gives it to the disk with its next report. Until
        that report the old one opens the disk."""
        self.disks()
        code, v = self.call("annas-pixel", {"rotate": ["seed", "luks"]})
        self.assertEqual(code, 200, v)
        rec = v["record"]
        o = offboard.Offboarding(self.c)
        self.done("j1")                                     # (the service secrets first: see test_6_…)
        o.tick()
        self.assertEqual((self.jobs["j2"]["hosts"], self.jobs["j2"]["at"], rec["name"]), (["carlas-laptop"], "", "carla"))
        self.done("j2")
        o.tick()
        step = next(s for s in o.under_way("carla")["steps"] if s["key"] == "luks")
        self.assertEqual((step["state"], step["waits"]), ("begun", ["carlas-laptop"]))
        for h in o.under_way("carla")["hand"]:
            self.call("annas-pixel", {"key": h["key"], "what": "done"})
        self.assertEqual([r["name"] for r in o.under_way()], ["carla"])        # not over while its disk has the old one
        row = next(r for p in ui.offboard_place(o.view("carla"))["parts"] for r in p["rows"] if r["title"] == "LUKS passwords")
        self.assertIn("carlas-laptop", row["sub"])
        self.behind = []                                    # its agent reported: its disk takes the new one
        o.tick()
        self.assertEqual((o.under_way(), len(self.jobs)), ([], 2))

    def test_1_a_desktop_that_does_not_report_fails_the_step_with_its_name(self):
        self.disks()
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed", "luks"]})[0], 200)
        o = offboard.Offboarding(self.c)
        for jid in ("j1", "j2"):
            self.done(jid)
            o.tick()
        real = self.c.clock
        self.c.clock = lambda: real() + (offboard.DESK_DAYS - 1) * 86400
        o.tick()
        self.assertEqual(self.states()["luks"], "begun")
        self.c.clock = lambda: real() + offboard.DESK_DAYS * 86400 + 60
        o.tick()
        step = next(s for s in o.under_way("carla")["steps"] if s["key"] == "luks")
        self.assertEqual(step["state"], "failed")
        self.assertRegex(step["error"], r"%d days: carlas-laptop\." % offboard.DESK_DAYS)
        self.c.roles_read()                                 # (a week later: the accounts said meanwhile that anna is an admin)
        # Retry waits again: the new one is made already, and no machine gets a third
        self.assertEqual(self.call("annas-pixel", {"key": "luks", "what": "retry"})[0], 200)
        self.assertEqual((self.states()["luks"], len(self.jobs)), ("begun", 2))
        self.behind = []
        o.tick()
        self.assertEqual(self.states()["luks"], "ok")

    def test_1_which_desktops_are_behind(self):
        """Control.desks_behind: by the sum of the LUKS password its disk takes, which a desktop's agent reports."""
        import yaml
        from kiwiserver import clientagent, config
        with open(self.c.fleet_path) as fh:
            data = yaml.safe_load(fh)
        data["clients"] = {"desk": {}, "own": {"install": {"disk_key": "own"}}}
        with open(self.c.fleet_path, "w") as fh:
            yaml.safe_dump(data, fh)
        fleet = config.Fleet.load(self.c.fleet_path)
        self.assertEqual(self.c.desks_behind(["a", "desk", "own", "nobody"]), ["desk"])     # no report yet: not known to have it
        clientagent.keep(self.c.reports_dir, "desk", ("disk %s\n" % clientagent.disk_sum(clientagent.disk_password(fleet, "desk"))).encode())
        self.assertEqual(self.c.desks_behind(["a", "desk", "own"]), [])
        clientagent.disk_renew(fleet, "desk")               # New LUKS password: the one its disk has is the one before
        self.assertEqual(self.c.desks_behind(["a", "desk", "own"]), ["desk"])

    def test_2_who_worked_at_a_controller_held_everything(self):
        tok = self.c._controller_token("carlas-pc")
        self.assertEqual(self.get("/api/fleet", token=tok), 200)
        self.c.remove("carlas-pc", "annas-pixel")           # removed the day before the offboarding
        v = offboard.Offboarding(self.c).view("carla")
        self.assertTrue(all(s["on"] for s in v["steps"]), v["steps"])
        self.assertIn("They held", v["steps"][0]["why"])
        # a shared computer: what the person logged in there did
        self.c.set_roles(False)                             # (with the roles on a shared controller is an operator at most)
        self.people.append(person("dora"))
        self.assertFalse(any(s["on"] for s in offboard.Offboarding(self.c).view("dora")["steps"]))
        self.assertEqual(self.get("/api/fleet/revision", "office-pc", logged_in="dora"), 200)      # (no entry: nothing known)
        self.assertFalse(any(s["on"] for s in offboard.Offboarding(self.c).view("dora")["steps"]))
        self.assertEqual(self.get("/api/fleet", "office-pc", logged_in="dora"), 200)
        self.assertTrue(all(s["on"] for s in offboard.Offboarding(self.c).view("dora")["steps"]))
        # a controller nobody was asked about: said, so that an admin can judge
        self.c.store.add("thinkpad", storemod.keygen(self.c.store.pq())[1])
        v = offboard.Offboarding(self.c).view("carla")
        self.assertEqual(v["unset"], ["desktop", "thinkpad"])      # (desktop: the computer the network was made on)
        self.assertIn("thinkpad", json.dumps(ui.offboard_place(v)))

    def test_3_access_ends_at_once_also_while_a_job_runs(self):
        """A controller's key leaves the store after the job that runs; the controller is refused before."""
        tok, annas = self.c._controller_token("carlas-pc"), self.c._controller_token("annas-pixel")
        go, inside = threading.Event(), threading.Event()

        def job():
            with self.c.lock.machines({"fig"}):
                inside.set()
                go.wait(60)
        threading.Thread(target=job, daemon=True).start()
        self.addCleanup(go.set)
        inside.wait(10)
        t0 = time.monotonic()
        code, v = self.call("annas-pixel", {"rotate": ["ssh"]})
        self.assertEqual(code, 200, v)
        self.assertLess(time.monotonic() - t0, 12)          # the answer does not wait for the job
        self.assertEqual(self.states()["controller:carlas-pc"], "waiting")
        self.assertIn("carlas-pc", dict(self.c.controllers()))      # its key is still in the store,
        self.assertIsNone(self.c.controller(tok))                   # and opens nothing
        self.assertEqual(self.get("/api/fleet", token=tok), 401)
        self.assertIsNone(self.c.challenge("carlas-pc"))
        self.c._barred = None                               # (the same after a restart of the control node: from its file)
        self.assertIsNone(self.c.controller(tok))
        self.assertEqual(self.get("/api/fleet", token=annas), 200)  # nobody else is locked out
        self.assertIsNotNone(self.c.challenge("annas-pixel"))
        t0 = time.monotonic()
        self.assertEqual(offboard.Offboarding(self.c).tick(wait=False), [])     # the control node's loop goes on
        hand = offboard.Offboarding(self.c).under_way("carla")["hand"][0]["key"]
        self.assertEqual(self.call("annas-pixel", {"key": hand, "what": "done"})[0], 200)       # and so does a person's click
        self.assertLess(time.monotonic() - t0, 12)
        go.set()
        for _ in range(100):
            if self.states()["ssh"] == "running":
                break
            time.sleep(0.1)
        self.assertEqual((self.states()["controller:carlas-pc"], self.states()["ssh"]), ("ok", "running"))
        self.assertNotIn("carlas-pc", dict(self.c.controllers()))
        self.assertEqual(self.c.barred()[0], frozenset())           # (gone from the store: no name is held back)

    def test_4_their_logins_end_whatever_the_accounts_do(self):
        self.c.set_roles(False)                             # (with the roles on a shared controller is an operator at most)
        tok = self.c.login_person("carla", groups=["admins"])
        annas = self.c.login_person("anna", groups=["admins"])
        self.assertEqual(self.c.session(tok), "account:carla")
        csrf = self.c.csrf(tok)
        self.dead = {"disable"}
        self.assertEqual(self.call("annas-pixel", {"rotate": ["ssh", "seed"]})[0], 200)
        self.assertEqual((self.states()["account"], self.states()["seed"]), ("failed", "waiting"))
        self.assertIsNone(self.c.session(tok))              # the account is not disabled; her login here is over all the same
        self.assertIsNone(self.c.login_person("carla", groups=["admins"]))      # and no new one while she is being offboarded
        self.assertEqual(self.c.session(annas), "account:anna")
        self.assertIsNotNone(self.c.login_person("anna", groups=["admins"]))
        admin, self.cookie = self.cookie, "kiwi_session=" + tok
        self.ask("/accounts/offboard/carla/skip", {"key": "seed", "csrf": csrf})
        self.cookie = admin
        self.assertEqual(self.states()["seed"], "waiting")
        o = offboard.Offboarding(self.c)
        for user in ("account:carla", "carlas-pc"):         # not oneself, by whatever is left of one's access
            with self.assertRaisesRegex(KiwiError, "This is you|being offboarded yourself"):
                o.mark("carla", "seed", "skip", user)
        self.assertEqual(self.call("office-pc", {"key": "seed", "what": "skip"}, logged_in="carla")[0], 401)    # (test_a1_…)
        self.assertEqual(self.call("office-pc", {"key": "seed", "what": "skip"}, logged_in="anna")[0], 200)
        self.assertEqual(self.states()["seed"], "skipped")

    def test_4_a_new_network_password_ends_the_logins_by_the_old_one(self):
        """Also one made in the same second as the login that changes it: a session token says who and when, nothing
        per login, so that one is the same token (the second review, A4). Who changes it gets a new login."""
        was = self.cookie.split("=", 1)[1]
        other = self.c._token("admin", self.c._parts(was)[1])      # the old password, somewhere else, in that second
        self.assertEqual(self.c.session(other), "admin")
        new = "another long password"
        body = self.ask("/controllers")[1]
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        code, where = self.ask("/controllers/password", {"old": self.PW, "new": new, "again": new, "csrf": csrf})
        self.assertEqual(code, 303, where)
        self.assertIsNone(self.c.session(other))
        self.assertIsNone(self.c.session(was))
        self.assertNotEqual(self.cookie.split("=", 1)[1], was)     # who changed it stays in, with a login of its own
        code, body = self.ask(where)
        self.assertEqual(code, 200)
        self.assertIn("The password is changed", body)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        code, where = self.ask("/controllers/password-mode", {"emergency_only": "", "csrf": csrf})
        self.assertEqual((code, where.partition("?")[0]), (303, "/controllers"))        # (the new login's forms work)
        self.assertIsNone(self.c.login(self.PW))
        self.assertEqual(self.c.session(self.c.login(new)), "admin")       # (in the same second: not ended with the old ones)

    def test_5_a_device_they_added_is_listed_until_it_is_removed(self):
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        for name in ("carlas-ipad", "carlas-pc"):
            with open(os.path.join(d, name + ".conf"), "w") as fh:
                fh.write("[Interface]\n")
        self.c.audit("account:carla", "added the device carlas-ipad")
        self.c.audit("account:carla", "added the device gone-phone")
        self.c.remove_device = lambda name, user="admin": os.remove(os.path.join(d, name + ".conf"))
        v = offboard.Offboarding(self.c).view("carla")
        self.assertEqual(v["devices"], ["carlas-pc"])       # her controller's own: removed at once
        self.assertEqual([h["key"] for h in v["hand"] if h["key"].startswith("added:")], ["added:carlas-ipad"])
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        self.assertEqual(os.listdir(d), ["carlas-ipad.conf"])
        os.remove(os.path.join(d, "carlas-ipad.conf"))      # Remove… on Devices
        o = offboard.Offboarding(self.c)
        o.tick()
        self.assertTrue(next(h for h in o.under_way("carla")["hand"] if h["key"] == "added:carlas-ipad")["done"])

    def test_5_a_device_that_one_master_still_has_is_not_done(self):
        """The second master was away when it was removed: Retry found no device of that name and said it was done, and its key
        stayed on the VPN there. One she added herself was ticked off the same way."""
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        self.c.audit("account:carla", "added the device carlas-ipad")
        for name in ("carlas-pc", "carlas-pc@sorbet", "carlas-ipad", "carlas-ipad@sorbet"):
            util.write_text(os.path.join(d, name + ".conf"), "[Interface]\n")
        away, asked = [True], []

        def remove(name, user="admin"):
            asked.append(name)
            for f in [f for f in os.listdir(d) if f[:-5].split("@")[0] == name and not (away[0] and "@" in f)]:
                os.remove(os.path.join(d, f))
            if away[0]:
                raise util.NamedError("vpn-place-kept", "%s is still on sorbet: Remove again takes it off there" % name)
        self.c.remove_device, self.c.device_cut = remove, lambda *a, **k: {}
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        o = offboard.Offboarding(self.c)

        def step():
            return next(s for s in o.under_way("carla")["steps"] if s["key"] == "device:carlas-pc")["state"]
        self.assertEqual((step(), asked), ("failed", ["carlas-pc"]))
        os.remove(os.path.join(d, "carlas-ipad.conf"))      # Remove… on Devices, sorbet away
        o.tick()
        self.assertFalse(next(h for h in o.under_way("carla")["hand"] if h["key"] == "added:carlas-ipad")["done"])
        away[0] = False
        o._step("carla", "device:carlas-pc", state="waiting", error="")
        o._access(o.under_way("carla"))
        self.assertEqual((step(), asked, os.listdir(d)), ("ok", ["carlas-pc"] * 2, ["carlas-ipad@sorbet.conf"]))
        os.remove(os.path.join(d, "carlas-ipad@sorbet.conf"))
        o.tick()
        self.assertTrue(next(h for h in o.under_way("carla")["hand"] if h["key"] == "added:carlas-ipad")["done"])

    def test_the_offsite_login_and_the_other_devices_are_listed(self):
        """Read from the network as it is: which apps a machine has, its file alone does not say."""
        raw = yaml.safe_load(util.read_text(self.c.fleet_path))
        name = next(iter(raw["hosts"]))
        raw["hosts"][name]["role"] = "node"
        node = raw["hosts"][name].setdefault("node", {})
        node["modules"] = sorted(set(node.get("modules") or []) | {"backup-server"})
        node["backup-server"] = {"offsite_url": "https://dav.example.org/kiwi", "offsite_user": "me"}
        util.write_text(self.c.fleet_path, yaml.safe_dump(raw))
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        for f in ("carlas-pc", "tablet", "tablet-join", "annas-pixel"):
            util.write_text(os.path.join(d, f + ".conf"), "[Interface]\n")
        hand = {h["key"]: h["why"] for h in offboard.Offboarding(self.c).view("carla")["hand"]}
        self.assertIn("offsite:%s" % name, hand)
        self.assertEqual(hand["devices"], "Is one theirs? tablet")
        self.assertIn("machine-key", hand)

    def test_6_desktops_luks_passwords_never_without_the_service_secrets(self):
        """A desktop's LUKS password is made from the seed. Who held the network's data works a new one out while the
        seed is the old one: such a rotation would only look like one. So the service secrets go with it."""
        self.disks()
        v = offboard.Offboarding(self.c).view("carla")
        seed = next(s for s in v["steps"] if s["key"] == "seed")
        self.assertEqual((seed["with"], seed["why"]), ("luks", "Desktops' LUKS passwords derive from it. Some apps restart"))
        self.assertLessEqual(len(seed["why"]), ui.TEXT_LIMITS["sub"])
        fields = {r["field"]["name"]: r["field"] for p in flat(ui.offboard_place(v)) for r in p["rows"] if r.get("field")}
        self.assertEqual((fields["rotate:seed"]["with"], fields["rotate:luks"]["ties"]), ("rotate:luks", "rotate:seed"))
        body = self.ask("/accounts/offboard/carla")[1]
        self.assertRegex(body, r'name="rotate:seed" value="yes" checked onchange="[^"]*rotate:luks')      # the page keeps it on,
        self.assertRegex(body, r'name="rotate:luks" value="yes" checked onchange="[^"]*rotate:seed')      # and ticks it
        # asked for without them (the API, the command line): put right, and said
        code, v = self.call("annas-pixel", {"rotate": ["luks"]})
        self.assertEqual((code, v["record"]["also"], self.states()["seed"]), (200, ["seed"], "running"))
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate-seed"])
        o = offboard.Offboarding(self.c)
        self.done("j1", "failed")
        o.tick()
        self.assertEqual((self.states()["seed"], self.states()["luks"], len(self.jobs)), ("failed", "waiting", 1))    # never before them
        # while they are on, the service secrets cannot be left out
        self.assertIn("skip LUKS passwords first", self.call("annas-pixel", {"key": "seed", "what": "skip"})[1]["error"])
        rows = {r["title"]: r for p in ui.offboard_place(o.view("carla"))["parts"] for r in p["rows"]}
        self.assertEqual([e["label"] for e in rows["Service secrets"].get("menu") or []], [])
        self.assertEqual([e["label"] for e in rows["LUKS passwords"]["menu"]], ["Skip"])
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.done("j2")
        o.tick()
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate-seed", "rotate-seed", "rotate-luks"])
        # both left out, then LUKS passwords after all: the service secrets come back with them
        self.people.append(person("dora", "admins"))
        self.c.store.add("doras-pc", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("doras-pc", "dora")
        self.assertEqual(self.call("annas-pixel", {"rotate": []}, name="dora")[0], 200)
        self.assertEqual((self.states("dora")["seed"], self.states("dora")["luks"]), ("skipped", "skipped"))
        self.assertEqual(self.call("annas-pixel", {"key": "luks", "what": "retry"}, name="dora")[0], 200)
        self.assertNotEqual(self.states("dora")["seed"], "skipped")

    def test_6_who_only_saw_a_desktops_luks_password_needs_no_new_seed(self):
        self.disks()
        self.people.append(person("dora"))
        self.c.audit("account:dora", "LUKS password shown", hosts=["carlas-laptop"])
        v = offboard.Offboarding(self.c).view("dora")
        self.assertEqual([(s["key"], s["on"], s.get("with")) for s in v["steps"] if s["key"] in ("seed", "luks")],
                         [("seed", False, None), ("luks", True, None)])
        code, v = self.call("annas-pixel", {"rotate": ["luks"]}, name="dora")
        self.assertEqual((code, v["record"]["also"], self.states("dora")["seed"]), (200, [], "skipped"))
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate-luks"])

    def test_7_the_audit_log_names_who_did_it(self):
        self.c.set_roles(False)                             # (with the roles on a shared controller is an operator at most)
        # (a) whose a controller is, changed: said as who did it (and nobody changes their own: test_a3_…)
        self.c.set_person("office-pc", "carla", "annas-pixel")
        self.assertEqual((self.c.audit_tail(1)[0]["what"], self.c.audit_tail(1)[0]["person"]), ("office-pc: carla's", "anna"))
        self.c.set_person("office-pc", "*", "annas-pixel")
        # (b) what an offboarding removes and starts is done for who began it: also from the control node's loop, hours
        # later, and from the click of somebody else at another shared computer
        self.people.append(person("bert", "admins"))
        self.c.store.add("lab-pc", storemod.keygen(self.c.store.pq())[1])
        self.c.set_person("lab-pc", "*")
        self.c.audit("control", "MARK")
        self.assertEqual(self.call("office-pc", {"rotate": ["ssh", "seed", "ring:home"]}, logged_in="anna")[0], 200)
        self.done("j1")
        offboard.Offboarding(self.c).tick()                 # the loop: nobody is logged in there
        self.done("j2")
        self.assertEqual(self.call("lab-pc", {"key": "shared:office-pc", "what": "done"}, logged_in="bert")[0], 200)
        self.assertEqual([(j["action"], j["user"], j["person"]) for j in self.jobs.values()],
                         [("rotate", "office-pc", "anna"), ("rotate-seed", "office-pc", "anna"), ("rotate-ring", "office-pc", "anna")])
        said = {e["what"].split(":")[0]: (e["user"], e.get("person")) for e in self.said()}
        self.assertEqual(said["removed controller carlas-pc"], ("office-pc", "anna"))
        self.assertEqual(said["offboarding"], ("lab-pc", "bert"))          # a person's own word on a line: theirs
        # (c) the page's login by the network password is nobody's, whatever a controller is called
        self.c.store.add("admin", storemod.keygen(self.c.store.pq())[1])
        with self.assertRaises(KiwiError):
            self.c.set_person("admin", "anna")
        with open(self.c._persons_file(), "w") as fh:       # (set by an older release)
            json.dump(dict(self.c.controller_persons(), admin="anna"), fh)
        self.cookie = ""
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        last = self.c.audit_tail(1)[0]
        self.assertEqual((last["user"], last["what"], last.get("person")), ("admin", "login", None))
        self.assertEqual(self.c.person_of("account:carla"), "")

    def test_7_no_new_controller_is_called_admin(self):
        link = self.c.new_invite("https://control.papaya.example", "admin")
        code = link.split("#join=")[1]
        self.assertEqual(self.c.join(code, "admin", storemod.keygen(self.c.store.pq())[1]), "admin-2")

    def test_8_a_stopped_job_is_not_started_again(self):
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed", "ssh"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.done("j1", "stopped")                          # Stop on its job
        o.tick()
        self.assertEqual((self.states()["ssh"], self.states()["seed"]), ("failed", "running"))      # (the next one goes on)
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate", "rotate-seed"])
        self.assertEqual(self.call("annas-pixel", {"key": "ssh", "what": "skip"})[0], 200)
        self.assertEqual(self.states()["ssh"], "skipped")

    def test_takeover_during_an_account_removal_stops_the_next_rotation(self):
        o = offboard.Offboarding(self.c)
        o.begin("carla", ["ssh"], "annas-pixel")

        def accounts(*argv, **kw):
            self.accounts(*argv, **kw)
            self.c.charge.over = (1, "quince")
        self.c.accounts = accounts
        self.assertEqual(o.tick(asked=True), [])
        self.assertIn(("disable", "carla"), self.asked)
        self.assertEqual((self.jobs, self.states()["ssh"]), ({}, "waiting"))

    def test_8_one_rotation_at_a_time_over_everybody(self):
        self.people.append(person("dora"))
        self.c.audit("account:dora", "downloaded a network backup")
        self.assertEqual(self.call("annas-pixel", {"rotate": ["ssh", "seed"]})[0], 200)
        self.assertEqual(self.call("annas-pixel", {"rotate": ["seed"]}, name="dora")[0], 200)
        o = offboard.Offboarding(self.c)
        for _ in range(8):
            o.tick()
            running = [j for j in self.jobs if self.jobs[j]["state"] == "running"]
            self.assertLessEqual(len(running), 1, self.jobs)
            for j in running:
                self.done(j)
        # (and one rotation of the service secrets after both left does for both)
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate", "rotate-seed"])
        self.assertEqual((self.states()["seed"], self.states("dora")["seed"]), ("ok", "ok"))

    def test_9_an_account_deleted_meanwhile_is_done(self):
        self.dead = {"disable"}
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        self.assertEqual(self.states()["account"], "failed")
        self.assertEqual(self.c.offboarding().under_way("carla")["steps"][0]["pid"], self.people[1]["uuid"][0])
        self.people = [person("anna", "admins")]            # Delete… in Accounts

        def accounts(*argv, user="admin"):
            raise KiwiError("accounts: no account carla")
        self.c.accounts = accounts
        o = offboard.Offboarding(self.c)
        for h in o.under_way("carla")["hand"]:
            self.assertEqual(self.call("annas-pixel", {"key": h["key"], "what": "done"})[0], 200)
        code, v = self.call("annas-pixel", {"key": "account", "what": "retry"})
        self.assertEqual((code, v.get("ended"), o.under_way()), (200, True, []))

    # ---- the second review, 22 Dec 2026 ----
    def test_b_what_the_rotations_file_said_when_they_left_counts_for_nothing(self):
        """secrets/rotation.json is network data that any controller writes, and its stamps have no time zone. A rotation
        they made up before they left, and one a computer in another time zone wrote half an hour ago, both read as
        "rotated since": every step was done at once, with no new key (B1, B2)."""
        def plant(st):
            st["last"] = {"ssh": "2099-01-01T00:00:00", "seed": stamp(-1800)}
            st["began"] = dict(st["last"])
            st["rings"] = {"home": {"begun": stamp(-600), "pending": []}}      # "under way", as begun in ten minutes
        self.state(plant)
        self.assertEqual(self.call("annas-pixel", {"rotate": ["ssh", "seed", "ring:home"]})[0], 200)
        o = offboard.Offboarding(self.c)
        self.assertEqual((self.states()["ssh"], [j["action"] for j in self.jobs.values()]), ("running", ["rotate"]))
        self.done("j1")
        o.tick()
        self.assertEqual((self.states()["ssh"], self.states()["seed"]), ("ok", "running"))
        self.done("j2")
        o.tick()
        self.assertEqual((self.states()["seed"], self.states()["ring:home"]), ("ok", "running"))
        self.done("j3")                                     # its job finished the one they left under way: their keys
        o.tick()
        self.assertEqual((self.states()["ring:home"], [j["action"] for j in self.jobs.values()][3:]), ("running", ["rotate-ring"]))
        self.done("j4")
        o.tick()
        self.assertEqual((self.states()["ring:home"], len(self.jobs)), ("ok", 4))

    def test_b_how_the_rotations_stand_is_taken_once_they_are_out(self):
        """The marks are kept after the record's write, which is what refuses their controllers; a restart between the
        two leaves a record without them, and the next tick takes them before it starts anything."""
        o = offboard.Offboarding(self.c)
        seen = []
        real = o._marks
        o._marks = lambda key: seen.append(bool(o.under_way("carla"))) or real(key)
        o.begin("carla", ["ssh"], "annas-pixel")
        self.assertTrue(seen and all(seen))                 # (asked only once the record was there)
        rec = o.under_way("carla")
        self.assertEqual(sorted(rec["rotated"]), ["ca", "ring:home", "seed", "ssh", "wireguard:papaya"])
        rec["rotated"] = None                               # as a restart between the write and the marks leaves it
        self.state(lambda st: st.update(last={"ssh": "2099-01-01T00:00:00"}, began={"ssh": "2099-01-01T00:00:00"}))
        o._write(rec)
        o.tick()
        self.assertEqual((self.states()["ssh"], o.under_way("carla")["rotated"]["ssh"][1]), ("running", ["2099-01-01T00:00:00"] * 2))

    def test_b_a_machines_new_luks_password_that_waited_when_they_left(self):
        """B3: the job is told which machines had one waiting; it does not ask a file since when."""
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": "a"}, {"name": "fig"}]}
        self.c.machine_password = lambda n: "on-record"
        d = os.path.join(self.c.fleet_dir, "secrets", "luks")
        os.makedirs(d, exist_ok=True)
        for name, text in (("fig.renew", "theirs"), ("fig.made", "4070908800")):
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
        self.assertEqual(self.call("annas-pixel", {"rotate": ["luks"]})[0], 200)
        self.assertEqual((self.jobs["j1"]["hosts"], self.jobs["j1"]["at"]), (["a", "fig"], "fig"))
        self.assertEqual(self.c.argv("rotate-luks", ["a", "fig"], at="fig")[-4:], ["a", "fig", "--anew", "fig"])
        with self.assertRaises(KiwiError):
            self.c.argv("rotate-luks", ["a"], at="--yes")

    def test_an_open_page_follows_its_steps(self):
        """They move after the audit log's line: the page stayed at "waiting" until it was opened anew (1 Jan 2027, on a phone)."""
        o = offboard.Offboarding(self.c)
        before = self.c.changes()
        o.begin("carla", [], "admin")
        begun = self.c.changes()
        self.assertNotEqual(begun, before)
        o._step("carla", "account", state="begun", why="Kiwi will retry the sign-outs below.")
        self.assertNotEqual(self.c.changes(), begun)

    def test_a_shared_controller_cannot_begin_an_offboarding_for_a_barred_person(self):
        o = offboard.Offboarding(self.c)
        o.begin("carla", [], "admin")
        token = controlmod.SAID_PERSON.set("carla")
        try:
            with self.assertRaisesRegex(KiwiError, "being offboarded yourself"):
                o.begin("anna", [], "office-pc")
        finally:
            controlmod.SAID_PERSON.reset(token)
        self.assertIsNone(o.under_way("anna"))

    def test_a1_a_shared_controller_is_no_way_in_for_who_is_being_offboarded(self):
        self.c.set_roles(False)                             # (with the roles on a shared controller is an operator at most)
        self.assertEqual(self.get("/api/fleet", "office-pc", logged_in="carla"), 200)
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        self.assertEqual(self.get("/api/fleet", "office-pc", logged_in="carla"), 401)
        self.assertEqual(self.call("office-pc", {"key": "password", "what": "done"}, logged_in="carla")[0], 401)
        self.assertEqual(self.get("/api/fleet", "office-pc", logged_in="anna"), 200)    # the computer is not: others work on
        # and a controller that is one person's is theirs, whatever its computer's login name is (it may be "carla" too)
        self.assertEqual(self.get("/api/fleet", "annas-pixel", logged_in="carla"), 200)

    def test_a2_an_invite_they_made_at_a_shared_controller_is_void(self):
        url = "https://control.papaya.example"
        token = controlmod.SAID_PERSON.set("carla")
        try:
            hers = self.c.new_invite(url, "office-pc").split("#join=")[1]
        finally:
            controlmod.SAID_PERSON.reset(token)
        token = controlmod.SAID_PERSON.set("anna")
        try:
            annas = self.c.new_invite(url, "office-pc").split("#join=")[1]
        finally:
            controlmod.SAID_PERSON.reset(token)
        self.assertEqual(len(self.c.invites_out()), 2)
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        self.assertEqual(len(self.c.invites_out()), 1)
        self.assertIsNone(self.c.join(hers, "new-phone", storemod.keygen(self.c.store.pq())[1], address="10.8.0.50"))
        self.assertEqual(self.c.join(annas, "annas-laptop", storemod.keygen(self.c.store.pq())[1], address="10.8.0.51"), "annas-laptop")

    def test_a3_nobody_changes_whose_their_own_controller_is(self):
        """carlas-pc made itself anna's: the offboarding listed and barred no controller, and the log named anna."""
        for user, said in (("carlas-pc", ""), ("office-pc", "carla"), ("account:carla", "")):
            token = controlmod.SAID_PERSON.set(said)
            try:
                with self.assertRaisesRegex(KiwiError, "own controller"):
                    self.c.set_person("carlas-pc", "anna", user)
            finally:
                controlmod.SAID_PERSON.reset(token)
        self.assertEqual(self.c.controller_persons()["carlas-pc"], "carla")
        self.c.store.add("thinkpad", storemod.keygen(self.c.store.pq())[1])
        with self.assertRaisesRegex(KiwiError, "own controller"):
            self.c.set_person("thinkpad", "anna", "thinkpad")           # nor the first time
        # one that an admin gave to somebody else since: listed, for an admin to judge
        self.assertEqual(self.get("/api/fleet", "carlas-pc"), 200)
        self.c.set_person("carlas-pc", "anna", "annas-pixel")
        v = offboard.Offboarding(self.c).view("carla")
        self.assertEqual(([c["name"] for c in v["controllers"]], [c["name"] for c in v["named"]]), ([], ["carlas-pc"]))
        self.assertIn("carlas-pc", json.dumps(ui.offboard_place(v)))

    def test_a5_their_vpn_device_is_off_at_once_also_while_a_job_runs(self):
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "carlas-pc.conf"), "w") as fh:
            fh.write("[Interface]\n")
        cut, off = [], {"papaya": True}
        self.c.device_cut = lambda name: cut.append(name) or dict(off)
        go, inside = threading.Event(), threading.Event()

        def job():
            with self.c.lock.machines({"fig"}):
                inside.set()
                go.wait(60)
        threading.Thread(target=job, daemon=True).start()
        self.addCleanup(go.set)
        inside.wait(10)
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        self.assertEqual((cut, self.states()["device:carlas-pc"]), (["carlas-pc"], "waiting"))
        o = offboard.Offboarding(self.c)
        sub = lambda: [r["sub"] for p in ui.offboard_place(o.view("carla"))["parts"] for r in p["rows"]       # noqa: E731
                       if r["title"] == "carlas-pc" and "VPN" in r["sub"]]
        self.assertEqual(sub(), ["Off the VPN. Removed after the job that runs"])
        # a master that did not answer, or was set up anew, has the key: the loop cuts with every look while the removal
        # waits, without waiting for the tick that is at work, and says what it found
        o.cut()
        o.cut()
        self.assertEqual(cut, ["carlas-pc"] * 3)
        off["papaya"] = False                               # the master does not answer just now
        o.cut()
        self.assertEqual(sub(), ["Still on the VPN: a master did not answer"])
        off["papaya"] = True
        go.set()
        for _ in range(100):
            if self.states()["device:carlas-pc"] == "ok":
                break
            time.sleep(0.1)
        n = len(cut)
        o.cut()
        self.assertEqual((self.states()["device:carlas-pc"], len(cut)), ("ok", n))      # removed: nothing left to cut

    def test_a_cut_answer_after_skip_cannot_change_the_new_state(self):
        o = offboard.Offboarding(self.c)
        self.c.devices = lambda: ["carlas-pc"]
        o.begin("carla", [], "annas-pixel")

        def during_cut(name):
            o.mark("carla", "device:" + name, "skip", "annas-pixel")
            return {"papaya": True}
        self.c.device_cut = during_cut
        o.cut()
        step = next(s for s in o.under_way("carla")["steps"] if s["key"] == "device:carlas-pc")
        self.assertEqual((step["state"], step["back"]), ("skipped", False))
        self.assertNotIn("cut", step)

    def test_a_device_removed_by_hand_is_not_put_back_on_the_vpn(self):
        o = offboard.Offboarding(self.c)
        devices = ["carlas-pc"]
        self.c.devices = lambda: devices
        with mock.patch.object(self.c, "device_cut", return_value={"papaya": True}) as cut:
            o.begin("carla", [], "annas-pixel")
            o.cut()
            o.mark("carla", "device:carlas-pc", "skip", "annas-pixel")
            devices.clear()
            o.cut()
        cut.assert_called_once_with("carlas-pc")
        step = next(s for s in o.under_way("carla")["steps"] if s["key"] == "device:carlas-pc")
        self.assertIs(step["back"], True)

    def test_a5_a_skipped_vpn_device_is_on_the_vpn_again(self):
        """Skip says that it stays as it is: the masters load its key again, and the offboarding is over once each has."""
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "carlas-pc.conf"), "w") as fh:
            fh.write("[Interface]\n")
        asked, on = [], {"papaya": True}
        self.c.device_cut = lambda name, undo=False: asked.append("undo" if undo else "cut") or dict(on)
        o = offboard.Offboarding(self.c)
        # the job that runs holds the removal up (and the test's own thread is not it)
        self.c.remove_device = lambda name, user="admin": (_ for _ in ()).throw(KiwiError("papaya does not answer"))
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        self.assertEqual(self.states()["device:carlas-pc"], "failed")
        self.assertEqual(set(asked), {"cut"})
        sub = lambda: next(r["sub"] for p in ui.offboard_place(o.view("carla"))["parts"] for r in p["rows"] if r["title"] == "carlas-pc"  # noqa: E731
                           and "VPN" in r["sub"])
        on["papaya"], asked[:] = False, []
        self.assertEqual(self.call("annas-pixel", {"key": "device:carlas-pc", "what": "skip"})[0], 200)
        o.tick()
        self.assertEqual((set(asked), self.states()["device:carlas-pc"]), ({"undo"}, "skipped"))
        self.assertEqual(sub(), "Still off the VPN: a master did not answer")
        for h in [h["key"] for h in o.under_way("carla")["hand"]]:
            o.mark("carla", h, "done", "account:anna")
        o.tick()
        self.assertTrue(o.under_way("carla"))               # (nothing would put it back once this is over)
        on["papaya"], asked[:] = True, []
        o.cut()
        self.assertEqual((asked, sub()), (["undo"], "It stays on the VPN"))
        o.cut()
        self.assertEqual(asked, ["undo"])                   # said once, each master has it
        # Retry: off again, and Skip once more
        o.mark("carla", "device:carlas-pc", "retry", "account:anna")
        o.cut()
        o.mark("carla", "device:carlas-pc", "skip", "account:anna")
        o.cut()
        self.assertEqual(asked, ["undo", "cut", "undo"])
        o.tick()
        self.assertIsNone(o.under_way("carla"))

    def test_a5_the_masters_drop_the_key(self):
        """Off the interface now, and on the list of what the VPN server never loads (its wg0.conf names the key until the device is
        removed): on every master in use with the key the device has there, and on their standbys, which are not in the answer."""
        from kiwiserver import wgconf, wgplain
        d = os.path.join(self.tmp, "cut")
        os.makedirs(os.path.join(d, "secrets", "devices"))
        keys = {}
        for stem in ("carlas-pc", "carlas-pc@sorbet", "carlas-pixel", "office-pc"):     # (a desktop has a key of its own on each master)
            private, keys[stem] = wgplain.new_key()
            with open(os.path.join(d, "secrets", "devices", stem + ".conf"), "w") as fh:
                fh.write("[Interface]\nPrivateKey = %s\n" % private)
        keys["carlas-pixel@sorbet"] = keys["carlas-pixel"]                              # (a phone has one)
        hosts = {n: types.SimpleNamespace(name=n, standby_of=of) for n, of in (("papaya", None), ("sorbet", None), ("fig", "papaya"))}
        fleet = types.SimpleNamespace(masters=lambda: [hosts["papaya"], hosts["sorbet"]], resolve_path=lambda p: os.path.join(d, p),
                                      standbys=lambda n: [h for h in hosts.values() if h.standby_of == n])
        bin_ = os.path.join(d, "bin")
        os.makedirs(bin_)
        with open(os.path.join(bin_, "podman"), "w") as fh:         # (the standby's VPN server does not run)
            fh.write('#!/bin/sh\n[ "$HOST" != fig ] || exit 125\necho "$*" >> "$D/ran"\n')
        os.chmod(os.path.join(bin_, "podman"), 0o755)
        away = set()

        def conf(host, ids="aa-%d"):
            os.makedirs(os.path.join(d, host, "km-vpn-server"), exist_ok=True)
            at = "@sorbet" if host == "sorbet" else ""
            with open(os.path.join(d, host, "km-vpn-server", "wg0.conf"), "w") as fh:
                fh.write("# PublicKey = S\n[Interface]\n" + "".join("\n# %s (%s)\n[Peer]\nPublicKey = %s\n" % (n, ids % i, keys.get(n + at) or keys[n])
                                                                   for i, n in enumerate(("office-pc", "carlas-pc", "carlas-pixel"))))

        def listed(host):
            try:
                with open(os.path.join(d, host, "km-vpn-server", "cut-keys")) as fh:
                    return [x for x in fh.read().split("\n") if x]
            except FileNotFoundError:
                return []

        def ran():
            path = os.path.join(d, "ran")
            if not os.path.exists(path):
                return []
            with open(path) as fh:
                got = fh.read().split("\n")[:-1]
            os.remove(path)
            return sorted(got)

        def run(tgt, script, **kw):
            if tgt in away:
                raise KiwiError("%s does not answer" % tgt)
            r = subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                               env=dict(os.environ, PATH=bin_ + ":" + os.environ["PATH"], D=d, HOST=tgt, STACK_DIR=os.path.join(d, tgt)))
            if r.returncode:
                raise KiwiError(r.stderr or "it failed")
            return r.stdout.encode()
        for h in hosts:
            conf(h)
        with mock.patch.object(remote, "reach", lambda m: m.name):
            self.assertEqual(cli.device_cut(fleet, "carlas-pc", run=run), {"papaya": True, "sorbet": True})
            self.assertEqual(ran(), sorted("exec km-vpn-server wg set wg0 peer %s remove" % keys[k] for k in ("carlas-pc", "carlas-pc@sorbet")))
            self.assertEqual({h: listed(h) for h in hosts}, {"papaya": ["aa-1 " + keys["carlas-pc"]], "fig": ["aa-1 " + keys["carlas-pc"]],
                                                             "sorbet": ["aa-1 " + keys["carlas-pc@sorbet"]]})
            self.assertEqual(os.stat(os.path.join(d, "papaya", "km-vpn-server", "cut-keys")).st_mode & 0o777, 0o600)
            # again (the control node's loop), one more device, a line that a power cut left half written
            with open(os.path.join(d, "papaya", "km-vpn-server", "cut-keys"), "a") as fh:
                fh.write("aa-")
            away.add("sorbet")
            for _ in range(2):
                self.assertEqual(cli.device_cut(fleet, "carlas-pc", run=run), {"papaya": True, "sorbet": False})
            away.clear()
            # off papaya already, and still on sorbet, which was away: it stays cut there
            ran()
            mine = fleet.resolve_path("secrets/devices/carlas-pc.conf")
            kept = util.read_text(mine)
            os.remove(mine)
            self.assertEqual(cli.device_cut(fleet, "carlas-pc", run=run), {"papaya": True, "sorbet": True})
            self.assertEqual(ran(), ["exec km-vpn-server wg set wg0 peer %s remove" % keys["carlas-pc@sorbet"]])
            with self.assertRaisesRegex(KiwiError, "no device called carlas"):
                cli.device_cut(fleet, "carlas", run=run)
            util.write_text(mine, kept, 0o600)
            self.assertEqual(cli.device_cut(fleet, "carlas-pixel", run=run), {"papaya": True, "sorbet": True})
            self.assertEqual(listed("papaya"), ["aa-1 " + keys["carlas-pc"], "aa-", "aa-2 " + keys["carlas-pixel"]])
            self.assertEqual(listed("sorbet"), ["aa-1 " + keys["carlas-pc@sorbet"], "aa-2 " + keys["carlas-pixel"]])
            ran()
            # It stays after all. The other keys stay on the list.
            self.assertEqual(cli.device_cut(fleet, "carlas-pc", run=run, undo=True), {"papaya": True, "sorbet": True})
            self.assertEqual([listed(h) for h in ("papaya", "sorbet", "fig")],
                             [["aa-", "aa-2 " + keys["carlas-pixel"]]] + [["aa-2 " + keys["carlas-pixel"]]] * 2)
            self.assertEqual(ran(), [])
            # the same key added again has another ID: the old line does not stop it, and it can be cut off too
            conf("papaya", "bb-%d")
            cli.device_cut(fleet, "carlas-pixel", run=run)
            self.assertIn("bb-2 " + keys["carlas-pixel"], listed("papaya"))
            # not in wg0.conf any more: nothing to put on the list
            self.assertTrue(cli.device_cut(fleet, "office-pc", run=run)["papaya"])
            os.remove(os.path.join(d, "papaya", "km-vpn-server", "wg0.conf"))
            n = len(listed("papaya"))
            self.assertTrue(cli.device_cut(fleet, "carlas-pc", run=run)["papaya"])
            self.assertEqual(len(listed("papaya")), n)
            with self.assertRaisesRegex(KiwiError, "no device called nobody"):
                cli.device_cut(fleet, "nobody", run=run)
        self.assertTrue(wgconf.is_public_key(keys["carlas-pc"]))

    def test_removing_roles_leaves_unrelated_groups_alone(self):
        self.people = [person("anna", "admins"), person("carla", "operators", "jabber", "family")]
        o = offboard.Offboarding(self.c)
        o.begin("carla", [], "annas-pixel")
        o.tick()
        self.assertEqual(self.asked, [("disable", "carla"), ("member", "operators", "carla", "off")])
        self.assertEqual(self.states()["account"], "ok")

    def test_no_group_that_gives_a_role_is_left(self):
        """An operator leaves: out of that group too, so that the account has no role should it be enabled again."""
        self.people.append(person("olga", "operators"))
        self.assertEqual(self.call("annas-pixel", {"rotate": []}, name="olga")[0], 200)
        self.assertEqual(self.asked, [("disable", "olga"), ("member", "operators", "olga", "off")])
        self.assertEqual(self.states("olga")["account"], "ok")

    def test_somebody_being_offboarded_cannot_skip_another_persons_removal(self):
        o = offboard.Offboarding(self.c)
        o.begin("carla", [], "admin")
        before = o.begin("anna", [], "admin")
        for who in ("account:carla", "carlas-pc"):
            with self.subTest(who=who), self.assertRaisesRegex(KiwiError, "being offboarded yourself"):
                o.mark("anna", "controller:annas-pixel", "skip", who)
        self.assertEqual(o.under_way("anna"), before)
        self.assertIn("annas-pixel", self.c.barred()[0])

    def test_a_controller_named_while_mark_waits_cannot_skip_its_own_removal(self):
        o = offboard.Offboarding(self.c)
        self.c.set_person("carlas-pc", "anna")
        barred = o._barred_self

        def meanwhile(user):
            was = barred(user)
            self.c.set_person("carlas-pc", "carla")
            offboard.Offboarding(self.c).begin("carla", [], "admin")
            return was
        with mock.patch.object(o, "_barred_self", meanwhile), self.assertRaisesRegex(KiwiError, "This is you"):
            o.mark("carla", "controller:carlas-pc", "skip", "carlas-pc")
        self.assertEqual(self.states()["controller:carlas-pc"], "waiting")
        self.assertIn("carlas-pc", self.c.barred()[0])

    def test_c_two_who_offboard_each_other(self):
        self.assertEqual(self.call("annas-pixel", {"rotate": []})[0], 200)
        o = offboard.Offboarding(self.c)
        for user in ("account:carla", "carlas-pc"):
            with self.assertRaisesRegex(KiwiError, "being offboarded"):
                o.begin("anna", [], user)
        self.assertIsNone(o.under_way("anna"))

    def test_c_the_last_admin_while_the_password_is_for_emergencies(self):
        self.people = [person("anna"), person("carla", "admins")]
        self.c.password_emergency = lambda: True
        v = offboard.Offboarding(self.c).view("carla")
        self.assertTrue(v["last_admin"])
        self.assertIn("Last admin", json.dumps(ui.offboard_place(v)))
        self.assertIn("last admin", "\n".join(cli.offboard_lines(v)).lower())
        warned = "\n".join(cli.offboard_lines(dict(v, mode="accounts", warning=" Only the recovery key is left.")))
        self.assertIn("Only the recovery key is left.", warned)
        self.assertNotIn("last admin", warned.lower())
        # the network password logs in daily: said as well (the owner, 28 Dec 2026), in other words
        self.c.password_emergency = lambda: False
        v = offboard.Offboarding(self.c).view("carla")
        self.assertTrue(v["last_admin"])
        for said in (json.dumps(ui.offboard_place(v)), "\n".join(cli.offboard_lines(v))):
            self.assertIn(ui.LAST_ADMIN, said)
            self.assertNotIn(ui.OFFBOARD_LAST, said)
        self.people = [person("anna", "admins"), person("carla", "admins")]
        self.c.password_emergency = lambda: True
        self.assertFalse(offboard.Offboarding(self.c).view("carla")["last_admin"])

    def test_c_the_other_admin_went_since_the_page_was_drawn(self):
        self.people = [person("anna"), person("carla", "admins")]
        status, got = self.call("annas-pixel", {"rotate": []})
        self.assertEqual((status, "carla is the last admin now" in got["error"], self.states()), (400, True, None), got)
        self.assertEqual(self.call("annas-pixel", {"rotate": [], "last": True})[0], 200)

    def test_10_the_command_says_what_the_page_says(self):
        v = offboard.Offboarding(self.c).view("carla")
        self.assertIn("controller:carlas-pc", "\n".join(cli.offboard_lines(v)))
        self.c.set_person("carlas-pc", "-", "annas-pixel")
        v = offboard.Offboarding(self.c).view("carla")
        lines = "\n".join(cli.offboard_lines(v))
        row = next(r for p in flat(ui.offboard_place(v)) for r in p["rows"] if r["title"] == "Whose controllers?")
        self.assertIn(row["sub"], lines)
        self.assertNotIn(ui.OFFBOARD_NONE, lines + json.dumps(ui.offboard_place(v), ensure_ascii=False))
        v = dict(v, unset=[])                               # (every controller's person is known, and none is theirs)
        self.assertIn(ui.OFFBOARD_NONE, "\n".join(cli.offboard_lines(v)))
        self.assertIn(ui.OFFBOARD_NONE, json.dumps(ui.offboard_place(v), ensure_ascii=False))
        self.assertIn("carlas-pc", lines)                   # (and the one without a person, as the page lists it)

    def test_10_the_command_explains_a_waiting_disk(self):
        from kiwiserver import cli, controlsync
        why = "The computer is offline."
        step = {"key": "luks", "state": "begun", "disk_waits": {"desk": why}}
        got = {"record": {"steps": [step], "hand": []}}
        out = io.StringIO()
        with mock.patch.object(controlsync, "offboard_api", return_value=got), contextlib.redirect_stdout(out):
            cli.main(["control", "offboard", self.c.fleet_path, "carla"])
        self.assertIn("desk", out.getvalue())
        self.assertEqual(out.getvalue().count(why), 1)

    def test_10_the_command_lists_and_with_yes_begins(self):
        """As it is typed: `control offboard NETWORK NAME` lists, `--yes` begins it, `--only` some of the rotations."""
        from kiwiserver import cli, controlsync
        asked, view = [], offboard.Offboarding(self.c).view("carla")

        def api(_dir, name, body, _key):
            asked.append((name, body))
            return dict(view, record={"steps": [], "hand": []}) if "rotate" in body else view
        out = io.StringIO()
        with mock.patch.object(controlsync, "offboard_api", api), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.main(["control", "offboard", self.c.fleet_path, "carla"])
            self.assertEqual(asked, [("carla", {})])
            self.assertIn("controller:carlas-pc", out.getvalue())
            cli.main(["control", "offboard", self.c.fleet_path, "carla", "--yes", "--only", "ssh,seed"])
            self.assertEqual(asked[1:], [("carla", {}), ("carla", {"rotate": ["ssh", "seed"]})])
            asked.clear()
            cli.main(["control", "offboard", self.c.fleet_path, "carla", "--yes", "--only", "", "--over", "cloud@fig=anna, git@fig=nobody"])
        self.assertEqual(asked[-1], ("carla", {"rotate": [], "over": {"cloud@fig": "anna", "git@fig": "-"}}))


if __name__ == "__main__":
    unittest.main()
