"""Offboarding (backlog 184; the owner, 18 Dec 2026: remove an admin's account and controllers and rotate what they could
know): what is worked out from who had a controller and from the audit log, what ends at once, and the rotations one after
the other, also over a restart of the control node."""
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import offboard, store as storemod, ui  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

ROT = {"rings": [{"name": "home"}], "ca": {"kind": "rsa4096"}, "wireguard": [{"name": "papaya"}]}


def person(name, *groups):
    return {"name": [name], "displayname": [name.title()], "memberof": ["%s@id.papaya.example" % g for g in groups]}


class WordsTest(unittest.TestCase):
    LOG = [{"time": "2026-12-20T09:00:00+0100", "user": "account:carla", "what": "LUKS password shown", "hosts": ["fig"]},      # newest first
           {"time": "2026-12-19T09:00:00+0100", "user": "pixel", "person": "anna", "what": "LUKS password shown", "hosts": ["olive"]},
           {"time": "2026-12-18T09:00:00+0100", "user": "carlas-pc", "what": "logins shown", "hosts": ["fig"]},
           {"time": "2026-12-01T09:00:00+0100", "user": "account:carla", "what": "LUKS password shown", "hosts": ["fig"]}]

    def test_what_the_log_says_they_saw(self):
        seen = offboard.knew("carla", ["carlas-pc"], self.LOG)
        self.assertEqual((seen["luks"], seen["logins"]), ({"fig": "2026-12-20"}, {"fig": "2026-12-18"}))
        self.assertEqual(offboard.knew("carla", [], self.LOG)["logins"], {})        # that computer is not known as theirs
        self.assertEqual(offboard.knew("anna", ["pixel"], self.LOG)["luks"], {"olive": "2026-12-19"})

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

    def test_the_place_keeps_to_the_short_texts(self):
        seen = dict(offboard.knew("carla", ["carlas-pc"], self.LOG), signed="2026-12-02", recovery="2026-12-02", onion="2026-12-02", scim="2026-12-02")
        hand = offboard.by_hand(True, seen, True, ["office-pc"], True, True, ["anna@lime", "carla@laptop"])
        v = {"name": "carla", "display": "Carla Weiss", "admin": True, "controllers": [{"name": "carlas-pc", "kind": "computer"}], "shared": [],
             "devices": [], "steps": offboard.rotations(True, seen, ROT, ["fig"]), "hand": hand, "record": None}
        for x in v["steps"] + hand:
            self.assertLessEqual(len(x["title"]), ui.TEXT_LIMITS["title"], x)
            self.assertLessEqual(len(x["why"]), ui.TEXT_LIMITS["sub"], x)
        parts = ui.offboard_place(v)["parts"]
        self.assertEqual([p["title"] for p in parts], ["Access", "By hand", "Rotate"])
        for text in (ui.OFFBOARD_INFO, ui.OFFBOARD_ACCESS_INFO):
            self.assertLessEqual(len(text), ui.TEXT_LIMITS["info"])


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

    def accounts(self, *argv, user="admin"):
        if argv[0] in self.dead:
            raise KiwiError("the accounts machine did not answer")
        self.asked.append(argv)
        if argv[0] == "member":
            self.people = [person("anna", "admins"), person("carla")]

    def start(self, action, hosts=(), user="admin", module="", **kw):
        jid = "j%d" % (len(self.jobs) + 1)
        self.jobs[jid] = {"id": jid, "action": action, "hosts": list(hosts), "module": module, "user": user, "state": "running"}
        return jid

    def call(self, who, body, name="carla", logged_in=""):
        headers = {"Authorization": "Bearer " + self.c._controller_token(who), "Content-Type": "application/json"}
        if logged_in:
            headers["X-Kiwi-Person"] = logged_in
        req = urllib.request.Request(self.url + "/api/accounts/offboard/" + name, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def states(self):
        rec = offboard.Offboarding(self.c).under_way("carla")
        return {s["key"]: s["state"] for s in rec["steps"]} if rec else None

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
        self.jobs["j1"]["state"] = "ok"
        o.tick()
        self.jobs.pop("j2")                                                 # this node restarted in the middle of it
        offboard.Offboarding(self.c).tick()
        self.assertEqual([j["action"] for j in self.jobs.values()], ["rotate", "rotate-seed"])
        self.jobs["j2"]["state"] = "failed"
        o.tick()
        self.assertEqual((self.states()["seed"], self.states()["ring:home"]), ("failed", "running"))    # it holds up no other
        self.assertEqual(self.jobs["j3"]["module"], "home")
        self.jobs["j3"]["state"] = "ok"
        self.assertEqual(self.call("annas-pixel", {"key": "seed", "what": "retry"})[0], 200)
        self.jobs["j4"]["state"] = "ok"
        o.tick()
        for h in list(o.under_way("carla")["hand"]):
            code, v = self.call("annas-pixel", {"key": h["key"], "what": "done"})
            self.assertEqual(code, 200, v)
        self.assertEqual((v.get("ended"), o.under_way()), (True, []))
        said = [(e["what"], e.get("person")) for e in self.c.audit_tail(60) if e["what"].startswith("offboarding")]
        self.assertEqual((said[0], said[-1]), (("offboarding finished", None), ("offboarding begun", "anna")))

    def test_not_oneself_and_nobody_unknown(self):
        self.assertIn("This is you", self.call("carlas-pc", {"rotate": []})[1]["error"])
        self.assertIn("This is you", self.call("office-pc", {"rotate": []}, logged_in="carla")[1]["error"])
        self.assertEqual(self.call("annas-pixel", {}, name="dora")[0], 404)
        self.assertIn("nothing to rotate", self.call("annas-pixel", {"rotate": ["everything"]})[1]["error"])
        self.assertEqual((self.asked, self.states()), ([], None))
        self.assertIn("carlas-pc", dict(self.c.controllers()))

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
        self.assertEqual(self.ask("/accounts/offboard/carla", {"rotate:ssh": "1", "csrf": csrf})[0], 303)
        st = self.states()
        self.assertEqual((st["ssh"], st["seed"]), ("running", "skipped"))
        body = self.ask("/accounts/offboard/carla")[1]
        self.assertIn("Offboarding carla", body)
        self.assertIn("not rotated", body)
        self.assertEqual([r["name"] for r in offboard.Offboarding(self.c).under_way()], ["carla"])
        rows = ui.offboard_rows(offboard.Offboarding(self.c).under_way())
        self.assertRegex(rows[0]["sub"], r"^2 of 3 done · \d by hand$")
        self.assertEqual(self.ask("/accounts/offboard/carla/retry", {"key": "seed", "csrf": csrf})[0], 303)
        self.assertEqual(self.states()["seed"], "waiting")


if __name__ == "__main__":
    unittest.main()
