"""A phone's own place on the VPN for who is no admin (docs/design/phone-vpn.md, docs/design/controllers.md, Roles): the code
an admin made is the yes to one place, and the phone makes, reads and changes that one and nothing else of the devices."""
import json
import os
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import WebBase, _have_web, have  # noqa: E402
from kiwiserver import machtable, store as storemod, ui, util  # noqa: E402

KEY, OTHER = "A" * 42 + "E=", "B" * 42 + "E="
# the masters, made up: `enroll` writes the device's configuration into the store, as the real one does at its end
FAKE = r'''
import os, sys
argv = sys.argv[2:]
if argv[:1] != ["enroll"]:
    print("{}"); sys.exit(0)
top = os.path.join(os.path.dirname(argv[1]), "secrets", "devices"); os.makedirs(top, exist_ok=True)
path = os.path.join(top, argv[2] + ".conf")
open(sys.argv[1], "a").write(" ".join(argv[2:]) + "\n")
if os.path.exists(sys.argv[1] + ".broken"):
    print("error: the master does not answer", file=sys.stderr); sys.exit(1)
if "--remove" in argv:
    os.remove(path); sys.exit(0)
open(path, "w").write("[Interface]\nPrivateKey =%s\nAddress = 10.9.3.7/32\n\n[Peer]\nPublicKey = x\nAllowedIPs = %s\n" % (
    "" if "--public-key" in argv or "--existing" in argv else " made-by-the-master", "10.9.0.0/16" if "--split" in argv else "0.0.0.0/0"))
if "--porcelain" in argv:           # whether each master's running VPN server has the key now
    print('{"name": "%s", "ready": {"gate": true, "gate-b": false}}' % argv[2])
'''


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class OwnDeviceTest(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        self.log = os.path.join(self.tmp, "enrolled")
        self.c.kiwi = [sys.executable, "-c", FAKE, self.log]
        self.now = [self.c.clock()]
        self.c.clock = lambda: self.now[0]
        self.c.has_accounts = lambda: True
        self.c.has_vpn = lambda: False                          # (the one-time place's own making: tests/test_kiwiserver.py)
        self.c.look = lambda *a, **kw: None
        self.c.accounts_read = mock.Mock(side_effect=util.KiwiError("no answer"))
        self.c.store.add("lime", storemod.keygen(self.c.store.pq())[1])
        self.c._roles_put({"anna": {"admins"}, "olga": {"operators"}, "vik": {"viewers"}})
        self.c.set_person("lime", "anna")

    def join(self, name="viks-phone", person="vik", **code):
        """A phone that scanned its code; `person`: set afterwards, "" not yet."""
        made = self.c.phone_code("https://control.x", name, "family", **code)
        got = self.c.join(made["link"].partition("#join=")[2].split("&")[0], name, storemod.keygen(self.c.store.pq())[1], client="kiwi-app")
        if name not in dict(self.c.controllers()):
            self.c.answer_join(got, True, fingerprint=self.c.waiting_fingerprint(got))
        if person:
            self.c.set_person(name, person)
        return name

    def call(self, method, path, who, body=None, token=None):
        req = urllib.request.Request(self.url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "Bearer " + (token or self.c._controller_token(who)), "Accept": "application/json",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def make(self, who, **body):
        return self.call("POST", "/api/devices", who, dict({"name": who, "public_key": KEY}, **body))

    def runs(self):
        return util.read_text(self.log).splitlines() if os.path.isfile(self.log) else []

    REFUSED = (403, {"error": "role", "needs": "admin"})

    def test_a_viewers_phone_makes_its_own_place_and_no_other(self):
        self.join()
        for body in ({"name": "olgas-phone"}, {"group": "admins"}, {"public_key": None}):
            self.assertEqual(self.make("viks-phone", **body), self.REFUSED, body)
        self.assertEqual(self.make("viks-phone", public_key="nonsense")[0], 400)
        self.assertEqual(self.runs(), [])
        status, got = self.make("viks-phone", group="", split=True)
        self.assertEqual(status, 200)
        self.assertEqual({k: got[k] for k in ("name", "qr", "split", "may_split")},
                         {"name": "viks-phone", "qr": "", "split": False, "may_split": False})      # (an admin said full, whatever it asks)
        self.assertEqual(self.runs(), ["viks-phone --group family --public-key " + KEY + " --porcelain"])
        self.assertEqual(self.make("viks-phone", group="family"), (status, got))        # the answer got lost: the same again
        self.assertEqual(len(self.runs()), 1)
        self.assertEqual(self.make("viks-phone", public_key=OTHER)[0], 409)
        status, got = self.call("GET", "/api/devices/viks-phone", "viks-phone")
        self.assertEqual((status, got["split"], got["may_split"]), (200, False, False))
        self.now[0] += 3700                                                             # its hour is over: it reads on, and makes none
        self.assertEqual(self.make("viks-phone"), self.REFUSED)
        self.assertEqual(self.call("GET", "/api/devices/viks-phone", "viks-phone")[0], 200)

    def test_nothing_else_of_the_devices(self):
        self.join()
        self.make("viks-phone")
        self.assertEqual(self.call("POST", "/api/devices", "lime", {"name": "laptop", "group": "family"})[0], 200)
        for method, path, body in (("GET", "/api/devices/laptop", None), ("GET", "/api/devices/nothing", None), ("DELETE", "/api/devices/laptop", None),
                                   ("DELETE", "/api/devices/viks-phone", None), ("DELETE", "/api/devices/laptop-join", None),
                                   ("PUT", "/api/devices/viks-phone", {"split": True}), ("PUT", "/api/devices/viks-phone", {"tunnel_choice": True}),
                                   ("PUT", "/api/devices/viks-phone", {"group": "admins"}), ("PUT", "/api/devices/laptop", {"split": True})):
            self.assertEqual(self.call(method, path, "viks-phone", body), self.REFUSED, (method, path, body))
        self.assertEqual(self.c.devices(), ["laptop", "viks-phone"])
        # another viewer's phone has no more of this one
        self.join("vals-phone")
        self.assertEqual(self.call("GET", "/api/devices/viks-phone", "vals-phone"), self.REFUSED)
        # the page's login of the same person is no phone
        cookie = "kiwi_session=" + self.c.login_person("vik", "127.0.0.1", ["viewers"])
        req = urllib.request.Request(self.url + "/api/devices/viks-phone", headers={"Cookie": cookie, "Accept": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=20)
        with e.exception:
            self.assertEqual(e.exception.code, 403)

    def test_the_admin_says_whether_the_person_may_change_the_tunnel(self):
        self.join(split=True, tunnel_choice=True)
        got = self.make("viks-phone", split=False)[1]
        self.assertEqual((got["split"], got["may_split"]), (False, True))                           # the person's choice
        status, got = self.call("PUT", "/api/devices/viks-phone", "viks-phone", {"split": True})
        self.assertEqual((status, got["split"], got["may_split"]), (200, True, True))
        for body in ({"split": True, "group": "admins"}, {"split": True, "tunnel_choice": True}):
            self.assertEqual(self.call("PUT", "/api/devices/viks-phone", "viks-phone", body), self.REFUSED)
        status, got = self.call("PUT", "/api/devices/viks-phone", "lime", {"tunnel_choice": False, "split": False})     # the admin, later
        self.assertEqual((status, got["split"], got["may_split"]), (200, False, True))              # (an admin's: always)
        self.assertEqual(self.c.own_device("viks-phone")["tunnel"], "full")
        self.assertEqual(self.call("PUT", "/api/devices/viks-phone", "viks-phone", {"split": True}), self.REFUSED)
        self.assertFalse(self.call("GET", "/api/devices/viks-phone", "viks-phone")[1]["may_split"])
        self.assertIn("viks-phone: the person may not change its tunnel", [e["what"] for e in self.c.audit_tail(6)])
        # the same from the page's row, and what the row says
        row = next(r for r in self.c.device_rows() if r["name"] == "viks-phone")
        self.assertIs(row["tunnel_choice"], False)
        self.assertIn("device-choice:on:viks-phone", [m["do"] for m in ui.device_row(row)["menu"]])
        change = next(m["ask"][1] for m in ui.device_row(row)["menu"] if m["do"] == "device-tunnel:viks-phone")
        self.assertIn("Block connections without VPN", change)                                      # (to a split tunnel)
        csrf = self.c.csrf(self.cookie.split("=", 1)[1])
        status, where = self.ask("/devices/tunnel-choice", {"name": "viks-phone", "on": "on", "csrf": csrf})
        self.assertEqual((status, where.partition("?answer=")[0]), (303, "/devices"))
        self.assertIn("its person may change its tunnel now", self.ask(where)[1])
        self.assertIs(next(r for r in self.c.device_rows() if r["name"] == "viks-phone")["tunnel_choice"], True)
        self.assertEqual(self.call("PUT", "/api/devices/nothing", "lime", {"tunnel_choice": True})[0], 404)
        self.assertEqual(self.call("PUT", "/api/devices/viks-phone", "lime", {"tunnel_choice": "yes"})[0], 400)

    def test_an_admins_own_phone_chooses(self):
        self.join("annas-phone", "anna")
        got = self.make("annas-phone", split=True)[1]
        self.assertEqual((got["split"], got["may_split"]), (True, True))
        self.assertEqual(self.call("PUT", "/api/devices/annas-phone", "annas-phone", {"split": False})[1]["split"], False)
        self.c._roles_put({"anna": {"viewers"}})                                                # no admin any more: the record counts
        self.assertEqual(self.call("PUT", "/api/devices/annas-phone", "annas-phone", {"split": True}), self.REFUSED)
        self.assertEqual(self.call("GET", "/api/devices/annas-phone", "annas-phone")[1]["may_split"], False)

    def test_a_phone_whose_person_is_not_set(self):
        name = self.join(person="")
        status, got = self.call("GET", "/api/me", name)
        self.assertEqual((status, got["role"], got["may"], got["name"], got["person"]), (200, None, [], name, ""))
        self.assertEqual(self.call("POST", "/api/watch", name, {})[0], 403)                     # (no place of its own yet)
        self.assertEqual(self.make(name)[0], 200)
        status, got = self.call("POST", "/api/watch", name, {})
        self.assertEqual(status, 200)
        self.assertEqual(self.call("GET", "/api/watch", None, token=got["token"])[0], 200)
        # nothing of the network's machines and of others' devices before somebody says whose it is
        down, odd = [{"name": "lemon", "why": "reboot"}], [{"key": "k", "text": "lemon restarted, not planned", "at": 1}]
        reset = [{"key": "credential-reset:1:0", "text": "A controller asked", "at": 1}]
        nxt = {name: {"public_key": "n"}, "lime": {"public_key": "o"}}
        with mock.patch.object(self.c, "down", lambda: down), mock.patch.object(self.c, "odd", lambda who: reset + odd), \
                mock.patch.object(type(self.c.cred_reset()), "odd", lambda _s, who: reset), mock.patch.object(self.c, "note_phone") as noted, \
                mock.patch.object(self.c, "device_info", lambda n: {"name": n, "vpn_next": nxt[n]} if n in nxt else None):
            nothing = {"waiting": [], "waiting_pcs": [], "down": [], "emergencies": [], "odd": reset, "joining": [], "restarted": []}
            for path, said in (("", nothing), ("?device=lime", nothing), ("?device=nobody", nothing), ("?device=" + name, dict(nothing, vpn_next=nxt[name]))):
                self.assertEqual(self.call("GET", "/api/watch" + path, None, token=got["token"])[1], said, path)
            noted.assert_called_once_with(name, nxt[name])
            self.c.set_person(name, "olga")                                                     # an operator's: as before
            seen = self.call("GET", "/api/watch?device=lime", None, token=got["token"])[1]
            self.assertEqual((seen["down"], seen["odd"], seen["vpn_next"]), (down, reset + odd, nxt["lime"]))
            self.c.set_person(name, "")
        for method, path in (("GET", "/api/devices/lime"), ("GET", "/api/machines"), ("GET", "/api/unlock/kit"), ("GET", "/api/fleet")):
            self.assertEqual(self.call(method, path, name)[0], 403, path)
        got_it = self.call("GET", "/api/devices/" + name, name)                                 # (its own, which it has already)
        self.assertEqual((got_it[0], got_it[1]["may_split"]), (200, False))
        self.assertEqual(self.call("PUT", "/api/devices/" + name, name, {"split": True}), self.REFUSED)
        for person, code in (("-", 403), ("olga", 200), ("nora", 403)):                         # nobody's; an operator's; no role
            self.c.set_person(name, person)
            self.assertEqual(self.call("GET", "/api/devices/" + name, name)[0], code, person)
            self.assertEqual(self.call("GET", "/api/watch", None, token=got["token"])[0], code, person)
            self.assertEqual(self.make(name)[0], code, person)
        self.c.set_person(name, "olga")
        self.assertEqual(self.call("GET", "/api/unlock/kit", name), self.REFUSED)
        self.assertEqual(self.call("POST", "/api/unlock/key", name, {"key": "x"}), self.REFUSED)

    def test_its_one_time_place(self):
        self.join()
        self.make("viks-phone")
        path = os.path.join(self.c.fleet_dir, "secrets", "devices", "viks-phone-join.conf")
        util.write_text(path, "[Interface]\n")
        self.c._phone_code_put("viks-phone-join", **{"for": "viks-phone", "until": self.now[0] + 900})
        self.assertEqual(self.call("DELETE", "/api/devices/viks-phone-join", "viks-phone"), (200, {"removed": "viks-phone-join"}))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.c._phone_codes(), {})
        self.assertEqual(self.call("DELETE", "/api/devices/viks-phone-join", "viks-phone")[0], 200)         # gone already
        self.assertEqual(self.call("DELETE", "/api/devices/viks-phone-join", "lime")[0], 404)               # (an admin's: as before)

    def test_the_answer_says_which_master_has_the_key(self):
        """A phone switches to its own key when the answer comes: it keeps its one-time place for a master that does not have
        it yet (backlog 543: the masters took the new key 10 to 15 s after the answer)."""
        self.join()
        had = self.c.device_info
        self.c.device_info = lambda n: dict(had(n), masters=[{"name": "gate"}, {"name": "gate-b"}]) if had(n) else None
        status, got = self.make("viks-phone")
        self.assertEqual((status, got["masters"]), (200, [{"name": "gate", "ready": True}, {"name": "gate-b", "ready": False}]))
        self.assertEqual(self.make("viks-phone"), (status, got))                    # the answer got lost: the same again
        self.c._ready = {}                                                          # ... after the control node started anew
        self.assertEqual(self.make("viks-phone")[1]["masters"], [{"name": "gate", "ready": None}, {"name": "gate-b", "ready": None}])

    def test_a_master_that_does_not_answer_and_a_place_taken_away(self):
        self.join()
        open(self.log + ".broken", "w").close()
        self.assertEqual(self.make("viks-phone")[0], 400)
        self.assertNotIn("key", self.c.own_device("viks-phone"))
        os.remove(self.log + ".broken")
        self.assertEqual(self.make("viks-phone", public_key=OTHER)[0], 200)                     # another try, another key
        self.c.remove_device("viks-phone", "lime")
        self.assertEqual(self.make("viks-phone", public_key=OTHER), self.REFUSED)               # what an admin took away stays away
        self.assertEqual(self.call("GET", "/api/devices/viks-phone", "viks-phone"), self.REFUSED)

    def test_somebody_elses_device_of_that_name(self):
        self.join()
        self.assertEqual(self.call("POST", "/api/devices", "lime", {"name": "viks-phone", "group": "family"})[0], 200)
        self.assertEqual(self.make("viks-phone")[0], 409)
        self.assertEqual(self.call("GET", "/api/devices/viks-phone", "viks-phone"), self.REFUSED)

    def test_the_hour_counts_from_the_yes_and_the_record_goes_with_the_controller(self):
        made = self.c.phone_code("https://control.x", "viks-phone", "family")
        self.c.join_approval = True
        name = self.c.join(made["link"].partition("#join=")[2].split("&")[0], "", storemod.keygen(self.c.store.pq())[1], client="kiwi-app")
        self.now[0] += 600
        self.c.answer_join(name, True, fingerprint=self.c.waiting_fingerprint(name))
        self.assertEqual(self.c.own_device(name)["until"], int(self.now[0]) + 3600)
        self.c.set_person(name, "vik")
        self.assertEqual(self.c.own_device(name)["group"], "family")                            # (a person set keeps it)
        folder = os.path.join(self.c.fleet_dir, "secrets", "devices")
        self.make(name)
        self.assertEqual(machtable.device_rows(folder, [name], {})[0]["tunnel_choice"], False)     # (Kiwi Server reads the same)
        self.c.remove(name)
        self.assertIsNone(self.c.own_device(name))


if __name__ == "__main__":
    unittest.main()
