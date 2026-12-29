"""SCIM 2.0 on the control node (scim.py, /scim/v2): Entra ID and Okta, through their on-premises provisioning agent, make,
change, disable and delete the network's accounts and their groups' members (the owner, 18 Dec 2026). The requests below
are the ones Microsoft's and Okta's docs show their clients sending, Entra's older forms included ("op": "Replace",
"value": "False", members removed with a value list)."""
import json
import os
import sys
import threading
import unittest
from unittest import mock

from kiwi_test import own_network

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import cli, scim, ui  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

BASE = "https://control.papaya.example/scim/v2"
DOMAIN = "@id.papaya.example"
NOW = 1766000000


class Accounts:
    """A stand-in for `kiwi-server accounts` on the control node: accounts.sh's answers (Kanidm's list, its groups), and
    each change written down as it would go to the machine."""

    def __init__(self):
        self.people = {"anna": {"name": ["anna"], "displayname": ["Anna Berg"], "mail": ["anna" + DOMAIN]},
                       "bert": {"name": ["bert"], "displayname": ["Bert"], "mail": ["bert@corp.example"],
                                "account_expire": ["1970-01-01T00:00:00Z"]}}
        self.groups = {"admins": {"anna"}, "computers": {"anna", "bert"}, "tech": set(), "games": set(),
                       "idm_admins": {"anna"}, "idm_all_persons": {"anna", "bert"}}
        self.calls, self.reads, self.down, self.older = [], [], False, False

    def read(self, *argv):
        self.reads.append(argv)
        if self.down:
            raise KiwiError("kiwi@10.8.0.5 did not answer within 180 s")
        if argv == ("list",):
            return [dict(a, memberof=sorted(g + DOMAIN for g, ms in self.groups.items() if n in ms)) for n, a in self.people.items()]
        if argv == ("groups",):
            return [{"name": [g], "member": sorted(m + DOMAIN for m in ms)} for g, ms in self.groups.items()]
        raise AssertionError(argv)

    def run(self, *argv):
        self.calls.append(argv)
        op, name = argv[0], argv[1]
        if op == "create":
            if name in self.people or name in self.groups:
                raise KiwiError("kiwi@10.8.0.5: accounts: %s exists already" % name)
            self.people[name] = {"name": [name], "displayname": [argv[2]], "mail": [argv[3] or name + DOMAIN]}
            if "--disabled" in argv and not self.older:
                self.people[name]["account_expire"] = ["1970-01-01T00:00:00Z"]
            return {"name": name, "link": "https://id.papaya.example/ui/reset?token=SECRET"}
        if name not in self.people and op in ("update", "disable", "enable", "delete"):
            raise KiwiError("kiwi@10.8.0.5: accounts: no account %s" % name)
        if op == "update":
            if argv[2]:
                self.people[name]["displayname"] = [argv[2]]
            if argv[3]:
                self.people[name]["mail"] = [argv[3]]
            return {"name": name, "updated": True}
        if op in ("disable", "enable"):
            if op == "disable":
                self.people[name]["account_expire"] = ["1970-01-01T00:00:00Z"]
            else:
                self.people[name].pop("account_expire", None)
            return {"name": name, "active": op == "enable"}
        if op == "delete":
            del self.people[name]
            return {"name": name, "deleted": True}
        if op == "group":
            what = argv[2]
            if what == "make":
                self.groups.setdefault(name, set())
            elif what == "delete":
                self.groups.pop(name, None)
            elif what == "add":
                self.groups.setdefault(name, set()).update(argv[3:])
            elif what == "remove":
                self.groups[name] -= set(argv[3:])
            return {"group": name, "exists": name in self.groups} if what in ("make", "delete") else \
                {"group": name, "members": sorted(self.groups[name])}
        raise AssertionError(argv)


class ScimBase(unittest.TestCase):
    def setUp(self):
        self.acc = Accounts()
        self.api = scim.Scim(self.acc.run, self.acc.read, clock=lambda: NOW)

    def ask(self, method, path, body=None, **query):
        status, out = self.api.handle(method, path, query, body, BASE)
        json.dumps(out)                                  # (always JSON, or nothing)
        return status, out

    def another_admin(self, off=False):
        self.acc.people["carla"] = {"name": ["carla"], "displayname": ["Carla"], "mail": ["carla" + DOMAIN],
                                    **({"account_expire": ["1970-01-01T00:00:00Z"]} if off else {})}
        self.acc.groups["admins"].add("carla")

    def assertScimError(self, got, status, kind=None, said=""):
        self.assertEqual(got[0], status, got)
        self.assertEqual(got[1]["schemas"], ["urn:ietf:params:scim:api:messages:2.0:Error"])
        self.assertEqual(got[1]["status"], str(status))
        if kind:
            self.assertEqual(got[1].get("scimType"), kind)
        self.assertIn(said, got[1]["detail"])


class DiscoveryTest(ScimBase):
    def test_service_provider_config_resource_types_and_schemas(self):
        status, cfg = self.ask("GET", "ServiceProviderConfig")
        self.assertEqual(status, 200)
        self.assertTrue(cfg["patch"]["supported"])
        self.assertFalse(cfg["bulk"]["supported"])
        self.assertEqual(cfg["filter"], {"supported": True, "maxResults": scim.MOST})
        self.assertEqual(cfg["authenticationSchemes"][0]["type"], "oauthbearertoken")
        status, types = self.ask("GET", "ResourceTypes")
        self.assertEqual([t["endpoint"] for t in types["Resources"]], ["/Users", "/Groups"])
        self.assertEqual(self.ask("GET", "ResourceTypes/Group")[1]["schema"], scim.GROUP)
        status, schemas = self.ask("GET", "Schemas")
        self.assertEqual((status, schemas["totalResults"]), (200, 2))
        user = self.ask("GET", "Schemas/" + scim.USER)[1]
        attrs = {a["name"]: a for a in user["attributes"]}
        self.assertEqual(attrs["userName"]["uniqueness"], "server")
        self.assertEqual(attrs["groups"]["mutability"], "readOnly")
        self.assertNotIn("null", json.dumps(user))                         # (no attribute sent as null)
        self.assertScimError(self.ask("GET", "Schemas/urn:nothing"), 404)
        self.assertScimError(self.ask("POST", "ServiceProviderConfig", {}), 405)
        self.assertScimError(self.ask("GET", "Bulk"), 501)
        self.assertScimError(self.ask("GET", "Devices"), 404)
        self.assertEqual(self.acc.reads, [])                # (no account asked for any of it)


class UsersTest(ScimBase):
    def test_a_user_as_scim_has_it(self):
        status, u = self.ask("GET", "Users/anna")
        self.assertEqual(status, 200)
        self.assertEqual(u["schemas"], [scim.USER])
        self.assertEqual((u["id"], u["userName"], u["displayName"], u["active"]), ("anna", "anna", "Anna Berg", True))
        self.assertEqual(u["emails"], [{"value": "anna@id.papaya.example", "type": "work", "primary": True}])
        self.assertEqual([g["value"] for g in u["groups"]], ["admins", "computers"])        # (Kanidm's own are not there)
        self.assertEqual(u["meta"], {"resourceType": "User", "location": BASE + "/Users/anna"})
        self.assertFalse(self.ask("GET", "Users/bert")[1]["active"])                      # (its expiry is past)
        self.assertScimError(self.ask("GET", "Users/nobody"), 404)
        self.assertScimError(self.ask("GET", "Users/anna/more"), 404)

    def test_kanidms_own_accounts_are_not_there(self):
        self.acc.people["idm_admin"] = {"name": ["idm_admin"]}
        self.acc.people["admin"] = {"name": ["admin"]}
        self.assertEqual([u["id"] for u in self.ask("GET", "Users")[1]["Resources"]], ["anna", "bert"])
        self.assertScimError(self.ask("GET", "Users/idm_admin"), 404)
        self.assertScimError(self.ask("DELETE", "Users/admin"), 404)
        self.assertEqual(self.acc.calls, [])

    def test_filters_entra_and_okta_send(self):
        def ids(**q):
            status, got = self.ask("GET", "Users", **q)
            self.assertEqual(status, 200, got)
            self.assertEqual(got["schemas"], ["urn:ietf:params:scim:api:messages:2.0:ListResponse"])
            return [r["id"] for r in got["Resources"]], got["totalResults"]
        self.assertEqual(ids(filter='userName eq "anna"'), (["anna"], 1))
        self.assertEqual(ids(filter='userName eq "Anna"'), (["anna"], 1))              # (userName: no case, RFC 7643)
        # Okta: the filter with startIndex and count; Entra's own parameter on the tenant URL is let be
        self.assertEqual(ids(filter='userName eq "bert"', startIndex="1", count="100", aadOptscim062020=""), (["bert"], 1))
        # Entra's Test Connection: a user that is not there, by a GUID, is an empty list, not an error
        self.assertEqual(ids(filter='userName eq "Test_User_00aa00aa-bb11-cc22-dd33-44ee44ee44ee"'), ([], 0))
        self.assertEqual(ids(filter='userName eq "non-existent user"'), ([], 0))
        self.assertEqual(ids(filter='emails[type eq "work"].value eq "bert@corp.example"'), (["bert"], 1))
        self.assertEqual(ids(filter='userName eq "anna" and active eq true'), (["anna"], 1))
        self.assertEqual(ids(filter='urn:ietf:params:scim:schemas:core:2.0:User:userName EQ "anna"'), (["anna"], 1))
        self.assertEqual(ids(), (["anna", "bert"], 2))
        # one page: startIndex counts from 1
        status, got = self.ask("GET", "Users", startIndex="2", count="1")
        self.assertEqual((got["totalResults"], got["startIndex"], got["itemsPerPage"], got["Resources"][0]["id"]), (2, 2, 1, "bert"))
        self.assertEqual(self.ask("GET", "Users", count="0")[1]["Resources"], [])
        self.assertScimError(self.ask("GET", "Users", startIndex="x"), 400, "invalidValue")
        # what is not offered says so
        self.assertScimError(self.ask("GET", "Users", filter='externalId eq "58342554"'), 400, "invalidFilter", "userName")
        self.assertScimError(self.ask("GET", "Users", filter='userName co "an"'), 400, "invalidFilter")
        self.assertScimError(self.ask("GET", "Users", filter='userName eq "a" or userName eq "b"'), 400, "invalidFilter")
        self.assertScimError(self.ask("GET", "Users", filter='userName eq "anna'), 400, "invalidFilter")

    def test_attributes_and_excluded_attributes(self):
        u = self.ask("GET", "Users/anna", attributes="userName,emails")[1]
        self.assertEqual(sorted(u), ["emails", "id", "meta", "schemas", "userName"])
        u = self.ask("GET", "Users/anna", excludedAttributes="groups")[1]
        self.assertNotIn("groups", u)
        self.assertIn("userName", u)

    def test_create_as_entra_sends_it(self):
        body = {"schemas": [scim.USER, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
                "externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef", "userName": "Carla",
                "active": True, "displayName": "Carla Weiss",
                "emails": [{"primary": True, "type": "work", "value": "carla.weiss@corp.example"}],
                "meta": {"resourceType": "User"}, "name": {"formatted": "Carla Weiss", "familyName": "Weiss", "givenName": "Carla"},
                "roles": [], "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Sales"}}
        status, u = self.ask("POST", "Users", body)
        self.assertEqual(status, 201, u)
        self.assertEqual((u["id"], u["userName"], u["displayName"], u["active"]), ("carla", "carla", "Carla Weiss", True))
        self.assertEqual(u["emails"][0]["value"], "carla.weiss@corp.example")
        self.assertEqual(self.acc.calls, [("create", "carla", "Carla Weiss", "carla.weiss@corp.example", "--no-link")])     # (no reset link nobody reads)
        self.assertNotIn("SECRET", json.dumps(u))                                    # (the reset link is not passed on)
        # the same again: 409, as Entra's validator expects
        self.assertScimError(self.ask("POST", "Users", body), 409, "uniqueness", "carla")
        self.assertEqual(len(self.acc.calls), 1)

    def test_create_as_okta_sends_it(self):
        # Okta sends a password even without password sync, and groups: neither is taken
        body = {"schemas": [scim.USER], "userName": "dora", "name": {"givenName": "Dora", "familyName": "Lind"},
                "emails": [{"primary": True, "value": "dora@corp.example", "type": "work"}], "displayName": "",
                "locale": "en-US", "externalId": "00ujl29u0le5T6Aj10h7", "groups": [], "password": "1mz050nq", "active": False}
        status, u = self.ask("POST", "Users", body)
        self.assertEqual((status, u["displayName"], u["active"]), (201, "Dora Lind", False))
        # in one step: an account that may not log in is never there without that
        self.assertEqual(self.acc.calls, [("create", "dora", "Dora Lind", "dora@corp.example", "--no-link", "--disabled")])
        self.acc.older = True                       # an accounts app from before 1.10.2 does not know the word
        status, u = self.ask("POST", "Users", dict(body, userName="emil"))
        self.assertEqual((status, u["active"], self.acc.calls[-1]), (201, False, ("disable", "emil")))
        self.assertNotIn("1mz050nq", json.dumps(self.acc.calls))

    def test_a_user_name_that_is_no_account_name_is_refused(self):
        for name in ("anna.berg@corp.example", "Anna Berg", "a", "1anna", "x" * 33, "idm_people", "admin", "", None, 7):
            got = self.ask("POST", "Users", {"schemas": [scim.USER], "userName": name})
            self.assertScimError(got, 400, "invalidValue")
            if isinstance(name, str) and len(name) > 1 and name != "admin":
                self.assertIn("attribute mapping", got[1]["detail"], name)
        self.assertScimError(self.ask("POST", "Users", {"userName": "eve", "emails": [{"value": "not an address"}]}), 400, "invalidValue")
        self.assertScimError(self.ask("POST", "Users", {"userName": "eve", "displayName": "-x"}), 400, "invalidValue")
        self.assertScimError(self.ask("POST", "Users", {"userName": "eve", "active": "maybe"}), 400, "invalidValue")
        self.assertScimError(self.ask("POST", "Users", "eve"), 400, "invalidSyntax")
        self.assertEqual(self.acc.calls, [])

    def test_entra_disables_with_a_string_and_a_capital_op(self):
        self.another_admin()
        # without Entra's aadOptscim062020 flag (its docs: "Requests made to disable users")
        old = {"schemas": [scim.PATCH], "Operations": [{"op": "Replace", "path": "active", "value": "False"}]}
        status, u = self.ask("PATCH", "Users/anna", old)
        self.assertEqual((status, u["active"]), (200, False))
        self.assertEqual(self.acc.calls, [("disable", "anna")])
        self.assertEqual(self.ask("GET", "Users/anna")[1]["active"], False)
        # with the flag: a boolean; and back
        new = {"schemas": [scim.PATCH], "Operations": [{"op": "replace", "path": "active", "value": True}]}
        self.assertTrue(self.ask("PATCH", "Users/anna", new)[1]["active"])
        self.assertEqual(self.acc.calls[-1], ("enable", "anna"))
        # the same once more changes nothing
        self.ask("PATCH", "Users/anna", new)
        self.assertEqual(len(self.acc.calls), 2)

    def test_okta_deactivates_without_a_path(self):
        self.another_admin()
        body = {"schemas": [scim.PATCH], "Operations": [{"op": "replace", "value": {"active": False}}]}
        self.assertFalse(self.ask("PATCH", "Users/anna", body)[1]["active"])
        self.assertEqual(self.acc.calls, [("disable", "anna")])

    def test_entra_replaces_several_attributes(self):
        # without the flag: one operation each, emails by a filtered path, externalId and the enterprise extension too
        old = {"schemas": [scim.PATCH], "Operations": [
            {"op": "Replace", "path": "displayName", "value": "Anna B."},
            {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "anna.berg@corp.example"},
            {"op": "Replace", "path": "name.givenName", "value": "Anna"},
            {"op": "Replace", "path": "name.familyName", "value": "Berg"},
            {"op": "Replace", "path": "externalId", "value": "Eqpj"},
            {"op": "Replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber", "value": "Eqpj"},
            {"op": "Add", "path": "nickName", "value": "Babs"}]}
        status, u = self.ask("PATCH", "Users/anna", old)
        self.assertEqual((status, u["displayName"], u["emails"][0]["value"]), (200, "Anna B.", "anna.berg@corp.example"))
        self.assertEqual(self.acc.calls, [("update", "anna", "Anna B.", "anna.berg@corp.example")])
        # with the flag: several in one value object, keys as paths
        new = {"schemas": [scim.PATCH], "Operations": [
            {"op": "replace", "path": 'emails[type eq "work"].value', "value": "anna@corp.example"},
            {"op": "replace", "value": {"displayName": "Anna Berg", "name.givenName": "Anna", "name.familyName": "Berg",
                                        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber": "Aklq"}}]}
        self.ask("PATCH", "Users/anna", new)
        self.assertEqual(self.acc.calls[-1], ("update", "anna", "Anna Berg", "anna@corp.example"))
        # given and family name alone make the display name; one of them alone changes nothing
        self.ask("PATCH", "Users/bert", {"Operations": [{"op": "replace", "value": {"name.givenName": "Bert", "name.familyName": "Ott"}}]})
        self.assertEqual(self.acc.calls[-1], ("update", "bert", "Bert Ott", ""))
        n = len(self.acc.calls)
        self.ask("PATCH", "Users/bert", {"Operations": [{"op": "replace", "path": "name.familyName", "value": "Otto"}]})
        self.assertEqual(len(self.acc.calls), n)

    def test_a_rename_is_refused_and_the_same_name_is_not(self):
        rename = {"schemas": [scim.PATCH], "Operations": [{"op": "Replace", "path": "userName", "value": "anna.berg@corp.example"}]}
        self.assertScimError(self.ask("PATCH", "Users/anna", rename), 400, "mutability", "does not change")
        same = {"schemas": [scim.PATCH], "Operations": [{"op": "Replace", "path": "userName", "value": "Anna"}]}
        self.assertEqual(self.ask("PATCH", "Users/anna", same)[0], 200)
        self.assertScimError(self.ask("PUT", "Users/anna", {"userName": "anja"}), 400, "mutability")
        self.assertEqual(self.acc.calls, [])

    def test_patch_bodies_that_cannot_be_read(self):
        for body in ({}, {"Operations": []}, {"Operations": [{"op": "move", "path": "active", "value": False}]},
                     {"Operations": [{"op": "replace", "value": "x"}]}, {"Operations": ["x"]}, []):
            self.assertEqual(self.ask("PATCH", "Users/anna", body)[0], 400, body)
        self.assertScimError(self.ask("PATCH", "Users/anna", {"Operations": [{"op": "remove"}]}), 400, "noTarget")
        self.assertScimError(self.ask("PATCH", "Users/nobody", {"Operations": [{"op": "replace", "path": "active", "value": False}]}), 404)

    def test_put_as_okta_sends_it(self):
        body = {"schemas": [scim.USER], "id": "bert", "userName": "bert", "name": {"givenName": "Bert", "familyName": "Ott"},
                "emails": [{"primary": True, "value": "bert.ott@corp.example", "type": "work"}], "active": True,
                "groups": [], "meta": {"resourceType": "User"}}
        status, u = self.ask("PUT", "Users/bert", body)
        self.assertEqual((status, u["displayName"], u["active"]), (200, "Bert Ott", True))
        self.assertEqual(self.acc.calls, [("update", "bert", "Bert Ott", "bert.ott@corp.example"), ("enable", "bert")])

    def test_delete(self):
        self.assertEqual(self.ask("DELETE", "Users/bert"), (204, None))
        self.assertEqual(self.acc.calls, [("delete", "bert")])
        self.assertScimError(self.ask("DELETE", "Users/bert"), 404)
        self.assertScimError(self.ask("POST", "Users/anna", {}), 405)

    def test_the_accounts_away_and_their_refusals(self):
        self.acc.down = True
        self.assertScimError(self.ask("GET", "Users", filter='userName eq "anna"'), 503, said="did not answer")
        self.acc.down = False

        def refuse(*argv):
            raise KiwiError("kiwi@10.8.0.5: accounts: Kanidm did not take the address x@y.example")
        self.api.run = refuse
        got = self.ask("PATCH", "Users/anna", {"Operations": [{"op": "replace", "path": "emails", "value": [{"value": "x@y.example"}]}]})
        self.assertScimError(got, 400, "invalidValue")
        self.assertEqual(got[1]["detail"], "Kanidm did not take the address x@y.example")      # (not the machine's address)


class LastAdminTest(ScimBase):
    """A directory that filters wrongly took the network's only admin away (the owner, 28 Dec 2026: refused)."""

    ways = (("DELETE", "Users/anna", None),
            ("PATCH", "Users/anna", {"schemas": [scim.PATCH], "Operations": [{"op": "replace", "path": "active", "value": False}]}),
            ("PUT", "Users/anna", {"schemas": [scim.USER], "userName": "anna", "displayName": "Other", "active": False}),
            ("PUT", "Groups/admins", {"schemas": [scim.GROUP], "displayName": "admins", "members": []}),
            ("PUT", "Groups/admins", {"schemas": [scim.GROUP], "displayName": "admins", "members": [{"value": "bert"}]}),
            ("PATCH", "Groups/admins", {"schemas": [scim.PATCH], "Operations": [{"op": "remove", "path": 'members[value eq "anna"]'}]}))

    def test_a_directory_does_not_take_the_last_admin_away(self):
        for method, path, body in self.ways:                # (bert is switched off: an admin who cannot log in is none)
            self.assertScimError(self.ask(method, path, body), 400, "mutability", "anna is the network's last admin")
        self.assertEqual(self.acc.calls, [])                # (and nothing else of the request was written)
        self.another_admin(off=True)
        for method, path, body in self.ways[:4]:
            self.assertScimError(self.ask(method, path, body), 400, "mutability", "anna is the network's last admin")
        self.assertEqual(self.acc.calls, [])

    def test_with_another_admin_it_does(self):
        for method, path, body in self.ways[:3] + self.ways[5:]:        # (the two lists of members leave the other one out as well)
            self.setUp()
            self.another_admin()
            self.assertLess(self.ask(method, path, body)[0], 300, (method, path))
            self.assertTrue(self.acc.calls)

    def test_a_directory_hands_the_role_over_in_one_request(self):
        self.acc.people["carla"] = {"name": ["carla"], "displayname": ["Carla"], "mail": ["carla" + DOMAIN]}
        got = self.ask("PUT", "Groups/admins", {"schemas": [scim.GROUP], "displayName": "admins", "members": [{"value": "carla"}]})
        self.assertEqual((got[0], self.acc.groups["admins"]), (200, {"carla"}))
        self.assertEqual([c[2] for c in self.acc.calls], ["add", "remove"])

    def test_the_last_admin_goes_only_when_the_new_one_is_really_in(self):
        self.acc.people["carla"] = {"name": ["carla"], "displayname": ["Carla"], "mail": ["carla" + DOMAIN]}
        run = self.api.run
        self.api.run = lambda *argv: {} if argv[2:3] == ("add",) or "add" in argv else run(*argv)      # (says nothing, did nothing)
        got = self.ask("PUT", "Groups/admins", {"schemas": [scim.GROUP], "displayName": "admins", "members": [{"value": "carla"}]})
        self.assertScimError(got, 400, "mutability", "anna is the network's last admin")
        self.assertEqual(self.acc.groups["admins"], {"anna"})

    def test_nobody_else_takes_an_admin_away_between_its_look_and_its_change(self):
        """Two admins, one taken by the directory and one on the page at the same moment: each look found the other one."""
        turn = threading.RLock()

        def free():
            got = []
            t = threading.Thread(target=lambda: got.append(turn.acquire(blocking=False)) or got[0] and turn.release())
            t.start()
            t.join()
            return got[0]
        self.another_admin()
        run, seen = self.api.run, []
        self.api.turn = lambda: turn
        self.api.run = lambda *argv: seen.append(free()) or run(*argv)
        self.assertEqual(self.ask("DELETE", "Users/anna")[0], 204)
        self.assertEqual((seen, free()), ([False], True))
        self.assertScimError(self.ask("DELETE", "Users/carla"), 400, "mutability", "last admin")
        self.assertTrue(free())                             # (also after a refusal)

        def taken():
            raise KiwiError("Another change of the accounts is still under way.")
        self.api.turn, calls = taken, len(self.acc.calls)
        self.assertScimError(self.ask("DELETE", "Users/carla"), 503)        # (a directory tries again later)
        self.assertEqual(len(self.acc.calls), calls)
        # nor does a request wait for ever for the one before it: the page's threads are the same ones
        with mock.patch.object(self.api, "WAIT", 0.1), self.api.gate:
            self.assertScimError(self.ask("GET", "Users/carla"), 503)
        self.assertEqual(self.ask("GET", "Users/carla")[0], 200)

    def test_a_network_without_an_admin_account_is_not_held_up(self):
        self.acc.groups["admins"] = set()
        self.assertEqual(self.ask("DELETE", "Users/anna")[0], 204)


class GroupsTest(ScimBase):
    def test_groups_kanidms_own_are_not_there(self):
        status, got = self.ask("GET", "Groups")
        self.assertEqual([g["id"] for g in got["Resources"]], ["admins", "computers", "games", "tech"])
        g = self.ask("GET", "Groups/computers")[1]
        self.assertEqual((g["displayName"], g["members"]), ("computers", [{"value": "anna", "display": "anna"},
                                                                          {"value": "bert", "display": "bert"}]))
        for own in ("idm_admins", "idm_all_persons"):
            self.assertScimError(self.ask("GET", "Groups/" + own), 404)
            self.assertScimError(self.ask("PATCH", "Groups/" + own, {"Operations": [{"op": "add", "path": "members", "value": [{"value": "bert"}]}]}), 404)
            self.assertScimError(self.ask("DELETE", "Groups/" + own), 404)
        self.assertEqual(self.ask("GET", "Groups", filter='displayName eq "idm_admins"')[1]["totalResults"], 0)
        self.assertScimError(self.ask("POST", "Groups", {"displayName": "idm_people_admins"}), 400, "invalidValue", "Kanidm's own")
        self.assertEqual(self.acc.calls, [])

    def test_entra_looks_a_group_up_without_its_members(self):
        status, got = self.ask("GET", "Groups", filter='displayName eq "Admins"', excludedAttributes="members")
        self.assertEqual((status, got["totalResults"]), (200, 1))
        self.assertEqual(got["Resources"][0], {"schemas": [scim.GROUP], "id": "admins", "displayName": "admins",
                                               "meta": {"resourceType": "Group", "location": BASE + "/Groups/admins"}})
        self.assertNotIn("members", self.ask("GET", "Groups/admins", excludedAttributes="members")[1])
        self.assertEqual(self.ask("GET", "Groups", filter='displayName eq "Sales Team"')[1]["Resources"], [])
        self.assertEqual(self.ask("GET", "Groups", filter='id eq "tech"')[1]["totalResults"], 1)
        self.assertEqual(self.ask("GET", "Groups", filter='displayName eq "computers" and members eq "bert"')[1]["totalResults"], 1)
        self.assertEqual(self.ask("GET", "Groups", filter='displayName eq "admins" and members eq "bert"')[1]["totalResults"], 0)
        self.assertScimError(self.ask("GET", "Groups", filter='externalId eq "x"'), 400, "invalidFilter")

    def test_create_as_okta_and_entra_send_it(self):
        status, g = self.ask("POST", "Groups", {"schemas": [scim.GROUP], "displayName": "Sales", "members": []})
        self.assertEqual((status, g["id"], g["members"]), (201, "sales", []))
        self.assertEqual(self.acc.calls, [("group", "sales", "make")])
        # Entra: with its objectId as externalId, members in it
        status, g = self.ask("POST", "Groups", {"schemas": [scim.GROUP], "externalId": "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159",
                                                "displayName": "support", "members": [{"value": "anna"}], "meta": {"resourceType": "Group"}})
        self.assertEqual((status, [m["value"] for m in g["members"]]), (201, ["anna"]))
        self.assertEqual(self.acc.calls[-2:], [("group", "support", "make"), ("group", "support", "add", "anna")])
        self.assertScimError(self.ask("POST", "Groups", {"displayName": "Sales"}), 409, "uniqueness")
        self.assertScimError(self.ask("POST", "Groups", {"displayName": "anna"}), 409, "uniqueness")      # (a person's name)
        got = self.ask("POST", "Groups", {"displayName": "Sales Team"})
        self.assertScimError(got, 400, "invalidValue", "attribute mapping")
        self.assertScimError(self.ask("POST", "Groups", {"displayName": "x", "members": []}), 400, "invalidValue")

    def test_members_added_and_removed_in_entras_and_oktas_forms(self):
        def patch(*ops):
            status, g = self.ask("PATCH", "Groups/tech", {"schemas": [scim.PATCH], "Operations": list(ops)})
            self.assertEqual(status, 200, g)
            return [m["value"] for m in g["members"]]
        self.acc.people["carla"] = {"name": ["carla"]}
        # Entra (its docs' "Update Group [Add Members]"), several at once: one call
        self.assertEqual(patch({"op": "Add", "path": "members", "value": [{"$ref": None, "value": "anna"}, {"value": "carla"}]}),
                         ["anna", "carla"])
        self.assertEqual(self.acc.calls, [("group", "tech", "add", "anna", "carla")])
        # Entra without its flag: Remove with a value list
        self.assertEqual(patch({"op": "Remove", "path": "members", "value": [{"value": "carla"}]}), ["anna"])
        self.assertEqual(self.acc.calls[-1], ("group", "tech", "remove", "carla"))
        # Entra with its flag, and Okta: a filtered path
        patch({"op": "add", "path": "members", "value": [{"value": "bert"}]})
        self.assertEqual(patch({"op": "remove", "path": 'members[value eq "bert"]'}), ["anna"])
        self.assertEqual(self.acc.calls[-1], ("group", "tech", "remove", "bert"))
        # Okta: all members replaced
        self.assertEqual(patch({"op": "replace", "path": "members", "value": [{"value": "bert"}, {"value": "carla"}]}), ["bert", "carla"])
        self.assertEqual(self.acc.calls[-2:], [("group", "tech", "add", "bert", "carla"), ("group", "tech", "remove", "anna")])
        # Okta renames with a value object: the same name is fine, another is refused
        n = len(self.acc.calls)
        patch({"op": "replace", "value": {"id": "tech", "displayName": "Tech"}})
        self.assertEqual(len(self.acc.calls), n)                                   # (nothing to change)
        self.assertScimError(self.ask("PATCH", "Groups/tech", {"Operations": [{"op": "replace", "value": {"id": "tech", "displayName": "technik"}}]}),
                             400, "mutability")
        self.assertScimError(self.ask("PATCH", "Groups/tech", {"Operations": [{"op": "add", "path": "members", "value": [{"value": "nobody"}]}]}),
                             400, "invalidValue", "no account nobody")
        self.assertScimError(self.ask("PATCH", "Groups/tech", {"Operations": [{"op": "add", "path": "members", "value": [{"value": "Bad Name"}]}]}),
                             400, "invalidValue")
        # all of them out
        self.assertEqual(patch({"op": "remove", "path": "members"}), [])

    def test_kiwis_own_group_of_who_is_no_admin_is_not_there(self):
        self.acc.groups["kiwi_not_admin"] = {"bert"}
        self.assertNotIn("kiwi_not_admin", json.dumps(self.ask("GET", "Groups")[1]))
        self.assertEqual(self.ask("DELETE", "Groups/kiwi_not_admin")[0], 404)
        self.assertEqual(self.ask("POST", "Groups", {"schemas": [scim.GROUP], "displayName": "kiwi_not_admin"})[0], 400)
        self.assertEqual(self.acc.calls, [])

    def test_many_admins_at_once_go_in_small_calls(self):
        """Each becomes a Unix account as well, a second or two each, and every other change of the accounts waits for the call."""
        many = ["p%02d" % i for i in range(45)]
        self.acc.people.update({n: {"name": [n]} for n in many})
        for group, sizes in (("tech", [20, 20, 5]), ("games", [45])):
            del self.acc.calls[:]
            self.ask("PATCH", "Groups/" + group, {"schemas": [scim.PATCH], "Operations": [
                {"op": "add", "path": "members", "value": [{"value": n} for n in many]}]})
            self.assertEqual([len(c) - 3 for c in self.acc.calls], sizes, group)

    def test_put_as_okta_sends_it(self):
        status, g = self.ask("PUT", "Groups/computers", {"schemas": [scim.GROUP], "id": "computers", "displayName": "computers",
                                                         "members": [{"value": "bert", "display": "bert"}]})
        self.assertEqual((status, [m["value"] for m in g["members"]]), (200, ["bert"]))
        self.assertEqual(self.acc.calls, [("group", "computers", "remove", "anna")])
        self.assertScimError(self.ask("PUT", "Groups/computers", {"displayName": "pcs"}), 400, "mutability")

    def test_delete_and_the_networks_own_groups(self):
        self.assertEqual(self.ask("DELETE", "Groups/games"), (204, None))
        self.assertEqual(self.acc.calls, [("group", "games", "delete")])
        for kept in ("admins", "computers", "tech"):
            self.assertScimError(self.ask("DELETE", "Groups/" + kept), 400, "mutability", "the group stays")
        self.assertScimError(self.ask("DELETE", "Groups/games"), 404)
        self.assertEqual(len(self.acc.calls), 1)


class AccountsCommandTest(unittest.TestCase):
    """`kiwi-server accounts` passes the SCIM API's operations to accounts.sh (accounts module 1.4.1)."""

    def test_the_operations_and_their_words(self):
        own_network(self)
        for op in ("update", "disable", "enable", "groups", "group"):
            self.assertIn(op, cli.ACCOUNT_OPS)
        ran = []

        class Host:
            role_settings = {}
            name, role, modules, module_settings = "papaya", "node", ["accounts"], {}

            def validate(self, roles):
                return []

        class Role:
            node_type = "node"

        class Fleet:
            hosts = {"papaya": Host()}
        args = mock.Mock(to=None, jabber=False, public=False, ssh=None, dry_run=False, what="group", arg=["staff", "add"] + ["p%d" % i for i in range(100)])
        with mock.patch.object(cli, "load", lambda a: (Fleet(), {"node": Role()}, None)), \
                mock.patch.object(cli.rolesmod, "resolve_settings", lambda *a: None), \
                mock.patch.object(cli.remote, "reach", lambda h, ssh: "kiwi@papaya"), \
                mock.patch.object(cli.remote, "run", lambda tgt, cmd, **kw: ran.append(cmd) or b'{"group": "staff", "members": []}'), \
                mock.patch("builtins.print"):
            cli.cmd_accounts(args)
            # more were cut off without a word, and at the game page's group the login of who was not taken out ended
            args.arg = ["staff", "remove"] + ["p%d" % i for i in range(101)]
            with self.assertRaisesRegex(KiwiError, "101 names, at most 100 at once. Nothing was changed"):
                cli.cmd_accounts(args)
            self.assertEqual(len(ran), 1)
            args.what, args.arg = "update", ["anna", "Anna 'B' Berg", "", "extra"]
            cli.cmd_accounts(args)
        self.assertIn('sudo sh "$S" group staff add p0 p1', ran[0])
        self.assertTrue(ran[0].endswith(" p99"))                       # (a hundred names at most a call)
        self.assertTrue(ran[1].endswith("""sudo sh "$S" update anna 'Anna '"'"'B'"'"' Berg' ''"""), ran[1])
        with mock.patch.object(cli, "load", lambda a: (Fleet(), {"node": Role()}, None)), \
                mock.patch.object(cli.rolesmod, "resolve_settings", lambda *a: None), \
                mock.patch.object(cli.remote, "reach", lambda h, ssh: "kiwi@papaya"), \
                mock.patch.object(cli.remote, "run", lambda tgt, cmd, **kw: ran.append(cmd) or b'{"name": "carla", "link": ""}'), \
                mock.patch("builtins.print"):
            # SCIM's, no reset link: through the command line as the control node calls it. The option was unknown there, and
            # every account that a directory wanted to make was refused (the lab, 25 Dec 2026)
            for words in (["carla", "Carla", "c@corp.example"], ["carla", "Carla", ""], ["carla"]):
                self.assertEqual(cli.main(["accounts", "fleet.yaml", "create"] + words + ["--no-link"]), 0)
            self.assertEqual(cli.main(["accounts", "fleet.yaml", "create", "carla", "Carla"]), 0)
        self.assertEqual([x.rsplit('sudo sh "$S" ', 1)[1] for x in ran[2:]], [
            "create carla Carla c@corp.example --no-link", "create carla Carla '' --no-link", "create carla '' '' --no-link", "create carla Carla"])


class TokenTest(unittest.TestCase):
    """The SCIM token on the control node: made by a controller or an admin, one at a time, only its sum kept."""

    def test_made_checked_replaced_and_withdrawn(self):
        import tempfile
        from kiwiserver import control as controlmod
        with tempfile.TemporaryDirectory() as d:
            c = controlmod.Control.__new__(controlmod.Control)
            c.dir, c.lock, lines = d, mock.MagicMock(), []
            c.audit = lambda who, what, **more: lines.append((who, what))
            self.assertIsNone(c.scim_state())
            self.assertIsNone(c.scim_of("anything"))
            tok = c.scim_token("kiwi-phone")
            with open(os.path.join(d, "scim.json")) as f:
                self.assertNotIn(tok, f.read())
            self.assertEqual(oct(os.stat(os.path.join(d, "scim.json")).st_mode & 0o777), "0o600")
            self.assertEqual(c.scim_of(tok), "scim")
            self.assertIsNone(c.scim_of(tok[:-1]))
            self.assertIsNone(c.scim_of(""))
            self.assertEqual(c.scim_state()["by"], "kiwi-phone")
            again = c.scim_token("admin")
            self.assertIsNone(c.scim_of(tok))                         # one at a time: the new one replaces it
            self.assertEqual(c.scim_of(again), "scim")
            self.assertTrue(c.scim_drop("admin"))
            self.assertIsNone(c.scim_of(again))
            self.assertFalse(c.scim_drop("admin"))
            self.assertEqual(lines, [("kiwi-phone", "SCIM token made"), ("admin", "SCIM token made"), ("admin", "SCIM token withdrawn")])


class PlaceTest(unittest.TestCase):
    """Accounts ⋮ SCIM token…: the page's and Kiwi Server's place."""

    def test_the_menu_entry_and_the_place(self):
        menu = ui.accounts({"available": True, "people": []})["menu"]
        self.assertIn({"label": "SCIM token…", "line": "Entra ID or Okta provisioning", "do": "accounts:scim"}, menu)
        url = "https://control.papaya.example/scim/v2"
        none = ui.scim_place({"url": url, "made": None})
        rows = {r["title"]: r for r in none["parts"][-1]["rows"]}
        self.assertEqual((rows["Tenant URL"]["sub"], rows["Token"]["buttons"][0]["do"]), (url, "scim-make"))
        self.assertEqual(none["back"], ui.BACK_TO_ACCOUNTS)
        self.assertNotIn("shown_once", none)
        made = ui.scim_place({"url": url, "made": {"made": NOW, "by": "kiwi-phone"}},
                             {"title": "SCIM token", "text": "Shown once", "value": "tok-xyz", "note": ""})
        self.assertEqual(made["shown_once"][0]["code"], "tok-xyz")
        once = made["parts"][0]
        self.assertTrue(once["once"])
        self.assertEqual(once["where"], "page")
        rows = {r["title"]: r for r in made["parts"][-1]["rows"]}
        self.assertIn("by kiwi-phone", rows["Token"]["sub"])
        self.assertEqual(rows["Token"]["buttons"][0]["ask"][2], "Replace")
        self.assertEqual(rows["Token"]["menu"][0]["do"], "scim-drop")
        self.assertIn("ask", rows["Token"]["menu"][0])


from test_kiwiserver import WebBase, _have_web, have  # noqa: E402


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class WebTest(WebBase):
    """/scim/v2 over a real socket: only the SCIM token opens it, and it opens nothing else."""

    def call(self, method, path, token=None, body=None, raw=None, kind="application/scim+json", ip="10.0.0.3"):
        import urllib.error
        import urllib.request
        data = raw if raw is not None else None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, method=method, data=data,
                                     headers=dict({"Content-Type": kind, "X-Real-IP": ip}, **({"Authorization": "Bearer " + token} if token else {})))
        try:
            with urllib.request.urlopen(req) as r:
                text = r.read()
                return r.status, r.headers, json.loads(text) if text else None
        except urllib.error.HTTPError as e:
            with e:
                text = e.read()
                return e.code, e.headers, json.loads(text) if text else None

    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="192.168.3.0/24", KIWI_PROXY="127.0.0.1"))
        super().setUp()
        self.acc, self.users = Accounts(), []

        def accounts(*argv, user="admin"):
            if argv[0] in ("list", "groups"):
                return self.acc.read(*argv)
            self.users.append(user)
            self.c._accounts_kept = {}          # (as control.accounts after a change)
            return self.acc.run(*argv)
        tokens = {"tok": "kiwi-phone"}
        for name, fake in (("controller", lambda t: tokens.get(t)), ("accounts", accounts)):
            patch = mock.patch.object(self.c, name, fake)
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_token_opens_scim_and_nothing_else(self):
        import urllib.parse
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)       # (the store open, as on a node)
        for tok in (None, "made-up", "tok"):                     # no token, a made-up one, a controller's
            status, headers, got = self.call("GET", "/scim/v2/Users", tok)
            self.assertEqual((status, got["schemas"], got["status"]), (401, [scim.ERROR], "401"), tok)
            self.assertIn("application/scim+json", headers["content-type"])
            self.assertIn("Bearer", headers["www-authenticate"])
        self.assertEqual(self.call("POST", "/api/scim/token", None, {})[0], 401)
        status, _h, got = self.call("POST", "/api/scim/token", "tok", {})
        self.assertEqual(status, 200)
        token = got["token"]
        self.assertTrue(got["url"].startswith("https://") and got["url"].endswith("/scim/v2"), got["url"])
        with open(os.path.join(self.c.dir, "scim.json")) as f:
            self.assertNotIn(token, f.read())                      # only its sum is kept
        self.assertEqual(self.call("GET", "/api/scim/token", "tok")[2]["made"]["by"], "kiwi-phone")
        # the SCIM token is no controller's token
        for path in ("/api/accounts", "/api/scim/token", "/api/watch"):
            self.assertEqual(self.call("GET", path, token)[0], 401, path)
        # the API itself
        status, headers, got = self.call("GET", "/scim/v2/Users?filter=" + urllib.parse.quote('userName eq "anna"'), token)
        self.assertEqual((status, got["totalResults"], got["Resources"][0]["id"]), (200, 1, "anna"))
        self.assertIn("application/scim+json", headers["content-type"])
        self.assertTrue(got["Resources"][0]["meta"]["location"].endswith("/scim/v2/Users/anna"))
        status, _h, got = self.call("POST", "/scim/v2/Users", token, {"schemas": [scim.USER], "userName": "carla",
                                                                       "displayName": "Carla Weiss", "active": True})
        self.assertEqual((status, got["id"]), (201, "carla"))
        status, _h, got = self.call("PATCH", "/scim/v2/Users/carla", token,
                                    {"schemas": [scim.PATCH], "Operations": [{"op": "Replace", "path": "active", "value": "False"}]})
        self.assertEqual((status, got["active"]), (200, False))
        self.assertEqual(self.call("DELETE", "/scim/v2/Users/carla", token)[0::2], (204, None))
        status, _h, got = self.call("POST", "/scim/v2/Users", token, raw=b"{not json", kind="application/json")
        self.assertEqual((status, got["scimType"]), (400, "invalidSyntax"))
        self.assertEqual(self.call("GET", "/scim/v2/ServiceProviderConfig", token)[0], 200)
        self.assertEqual(self.users, ["scim"] * 3)                 # every change in the audit log as scim
        # withdrawn: the token opens nothing
        self.assertEqual(self.call("DELETE", "/api/scim/token", "tok")[2], {"dropped": True})
        self.assertEqual(self.call("GET", "/scim/v2/Users", token)[0], 401)
        self.assertIsNone(self.call("GET", "/api/scim/token", "tok")[2]["made"])
        whats = [e["what"] for e in self.c.audit_tail(20)]
        self.assertIn("SCIM token made", whats)
        self.assertIn("SCIM token withdrawn", whats)

    def test_during_a_credential_reset_the_directory_may_read_only(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        token = self.call("POST", "/api/scim/token", "tok", {})[2]["token"]
        with mock.patch.object(self.c.cred_reset(), "waits", return_value=True):
            self.assertEqual(self.call("GET", "/scim/v2/Users", token)[0], 200)
            for method, path, body in (("POST", "Users", {"userName": "carla"}), ("PUT", "Users/anna", {"userName": "anna", "active": False}),
                                       ("PATCH", "Users/anna", {"Operations": [{"op": "replace", "path": "active", "value": False}]}),
                                       ("DELETE", "Users/anna", None)):
                status, headers, got = self.call(method, "/scim/v2/" + path, token, body)
                self.assertEqual((status, got["status"]), (423, "423"), method)
                self.assertIn("application/scim+json", headers["content-type"])
            self.assertEqual(self.users, [])

    def test_directory_through_a_reset(self):
        from kiwiserver import control, store
        from test_kiwiserver import serve_app
        from kiwiserver import web
        lan, vpn = "192.168.3.4", "10.0.0.3"
        self.assertTrue(self.c.login(self.PW))
        token = self.c.scim_token("desktop")
        self.c.cred_reset()._tell = lambda text: None
        def answers(read, write):
            for ip in (lan, vpn):
                with self.subTest(ip=ip, read=read, write=write):
                    for method, status in (("GET", read), ("POST", write)):
                        code, headers, got = self.call(method, "/scim/v2/Users", token, {} if method == "POST" else None, ip=ip)
                        self.assertEqual(code, status, got)
                        self.assertIn("application/scim+json", headers["Content-Type"])
        answers(200, 400)
        self.assertEqual(self.call("GET", "/scim/v2", "tok", ip=lan)[2]["status"], "401")
        self.c.cred_reset().ask("desktop")
        answers(200, 423)
        self.c.lock_store()
        answers(503, 503)
        self.c = control.Control(self.f.path, kiwi_cmd=self.c.kiwi, run_dir=os.path.join(self.tmp, "ram2"))
        _, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        reset = self.c.cred_reset()
        reset._tell = lambda text: None
        self.assertTrue(reset.waits())
        self.assertTrue(self.c.login(self.PW))
        self.c.accounts_read = self.acc.read
        self.c.accounts = lambda *a, user="": self.acc.run(*a)
        answers(200, 423)
        reset.stop("desktop", ("desktop", reset.wait.request["at"]))
        self.assertEqual(self.call("POST", "/scim/v2/Users", token, {"userName": "carla"}, ip=lan)[0], 201)
        reset.ask("desktop")
        after = reset.wait.clock() + 86401
        reset.wait.clock = lambda: after
        recovery, public = store.keygen(self.c.store.pq())
        reset.finish("desktop", "another password", public, store.copy_key_from(recovery))
        self.assertFalse(reset.waits())
        self.assertEqual(self.call("DELETE", "/scim/v2/Users/carla", token, ip=lan)[0], 204)

    def test_reset_begins_while_the_directory_reads_before_writing(self):
        from concurrent.futures import ThreadPoolExecutor
        self.assertTrue(self.c.login(self.PW))
        token = self.c.scim_token("desktop")
        reset = self.c.cred_reset()
        reset._tell = lambda text: None
        started, go, read = threading.Event(), threading.Event(), self.acc.read
        def reading(*args):
            started.set()
            go.wait(8)
            return read(*args)
        with mock.patch.object(self.acc, "read", reading), ThreadPoolExecutor(1) as pool:
            result = pool.submit(self.call, "POST", "/scim/v2/Users", token, {"userName": "carla"})
            self.assertTrue(started.wait(5))
            reset.ask("desktop")
            go.set()
            self.assertEqual(result.result(5)[0], 423)
        self.assertEqual(self.acc.calls, [])

    def test_reset_does_not_leave_an_inactive_account_enabled(self):
        self.assertTrue(self.c.login(self.PW))
        token = self.c.scim_token("desktop")
        reset = self.c.cred_reset()
        reset._tell = lambda text: None
        run = self.acc.run
        def change(*args):
            got = run(*args)
            if args[0] == "create":
                reset.ask("desktop")
            return got
        with mock.patch.object(self.acc, "run", change):
            status, _, account = self.call("POST", "/scim/v2/Users", token, {"userName": "carla", "active": False})
        self.assertIn("account_expire", self.acc.people["carla"])
        self.assertEqual((status, account["active"]), (201, False))
        self.assertEqual(self.call("DELETE", "/scim/v2/Users/carla", token)[0], 423)

    def test_while_the_store_is_closed(self):
        tok = self.c.scim_token("kiwi-phone")
        status, _h, got = self.call("GET", "/scim/v2/Users", tok)
        self.assertEqual((status, got["status"]), (503, "503"))
        self.assertEqual(self.acc.reads, [])

    def test_the_page_makes_shows_and_withdraws_it(self):
        import re
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        status, body = self.ask("/accounts/scim")
        self.assertEqual(status, 200)
        self.assertIn("/scim/v2", body)
        self.assertIn("Make token", body)
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        status, body = self.ask("/accounts/scim", {"csrf": csrf})
        self.assertEqual(status, 200)
        self.assertIsNotNone(self.c.scim_state())
        shown = sorted({t for t in re.findall(r"[A-Za-z0-9_-]{43}", body) if self.c.scim_of(t)})
        self.assertEqual(len(shown), 1)                            # the token, on the page this once
        self.assertIn("New token", body)
        self.assertNotIn(shown[0], self.ask("/accounts/scim")[1])
        self.ask("/accounts/scim/drop", {"csrf": csrf})
        self.assertIsNone(self.c.scim_state())
        self.assertEqual(self.ask("/accounts/scim", {"csrf": "wrong"})[0], 303)       # (no form of this session: no token)
        self.assertIsNone(self.c.scim_state())


if __name__ == "__main__":
    unittest.main()
