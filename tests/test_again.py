"""A job run again (Retry), what a job may be asked for, and what a controller is told of both: Kiwi's session and a review,
20 Dec 2026. The answers here are the examples Kiwi's own tests hold."""
import os
import tempfile
import types
import unittest

from kiwiserver import config, federation
from kiwiserver.control import HOSTS_MOST, Control
from kiwiserver.util import KiwiError


def ended(action, hosts, state="failed", ask=None, steps=None, left=()):
    job = {"id": "20261220-070000-abc", "action": action, "hosts": list(hosts), "state": state}
    if ask is not None:
        job["ask"] = ask
    if steps:
        job["summary"] = {"steps": [{"name": n, "state": s, "step": "", "error": ""} for n, s in steps], "left": list(left), "stopped": ""}
    return job


class TestRetry(unittest.TestCase):
    def test_what_failed_and_what_was_not_reached(self):
        job = ended("apply", ["papaya", "quince", "mango"], ask={}, steps=[("papaya", "ok"), ("quince", "failed"), ("mango", "left")])
        self.assertEqual(Control.retry(job), {"hosts": ["quince", "mango"], "skip": ["mango"], "ask": ""})
        job["state"] = "stopped"
        job["summary"]["steps"][0]["state"] = "running"
        self.assertEqual(Control.retry(job)["hosts"], ["papaya", "quince", "mango"])
        for state in ("ok", "running", "waiting"):
            self.assertIsNone(Control.retry(dict(job, state=state)))

    def test_a_restore_says_what_it_replaces(self):
        job = ended("restore", ["papaya"], ask={"module": "vault", "at": "2026-12-19T03:15:00Z"})
        self.assertEqual(Control.retry(job), {"hosts": ["papaya"], "skip": [], "ask":
                         "Restore vault on papaya to 2026-12-19 03:15? What it has now is replaced."})
        self.assertIn("Restore everything on papaya to the newest snapshot?", Control.retry(ended("restore", ["papaya"], ask={}))["ask"])

    def test_not_what_cannot_be_asked_the_same_way(self):
        self.assertIsNone(Control.retry(ended("restore", ["papaya"])))                # from before: which app is not known
        self.assertIsNone(Control.retry(ended("setup", ["papaya"], steps=[("papaya", "failed")])))     # ...nor "never install"
        self.assertEqual(Control.retry(ended("apply", ["papaya"], steps=[("papaya", "failed")]))["hosts"], ["papaya"])
        for action in ("export", "adopt-debian", "router", "move", "switch", "rotate-ca", "erase"):
            self.assertIsNone(Control.retry(ended(action, ["papaya"], ask={})), action)

    def test_it_asks_for_the_same_again(self):
        asked = []
        job = ended("restore", ["papaya"], ask={"module": "vault", "at": "2026-12-19T03:15:00Z"})
        me = types.SimpleNamespace(job=lambda jid: job, retry=Control.retry, start=lambda *a, **kw: asked.append((a, kw)) or "new")
        self.assertEqual(Control.again(me, "x", user="plum"), "new")
        self.assertEqual(asked.pop(), (("restore", ["papaya"]), {"user": "plum", "at": "2026-12-19T03:15:00Z", "module": "vault", "only": False}))
        job = ended("setup", ["papaya"], ask={"only": True}, steps=[("papaya", "failed")])
        Control.again(me, "x")
        self.assertIs(asked.pop()[1]["only"], True)                                   # set up, never install: so again
        job = ended("apply", ["papaya", "quince"], ask={}, steps=[("papaya", "failed"), ("quince", "left")])
        Control.again(me, "x", skip=True)
        self.assertEqual(asked.pop()[0], ("apply", ["quince"]))
        for job, why in ((dict(job, state="ok"), "it went through"), (dict(job, state="running"), "it still runs"),
                         (ended("export", [], ask={}), "cannot be run again"), (None, "no such job")):
            with self.assertRaisesRegex(KiwiError, why):
                Control.again(me, "x")
        job = ended("apply", ["papaya"], ask={}, steps=[("papaya", "failed")])
        with self.assertRaisesRegex(KiwiError, "no machine is left"):
            Control.again(me, "x", skip=True)


class TestNamesOfTheInternet(unittest.TestCase):
    CARD = {"endpoint": "203.0.113.7", "public_key": "A" * 43 + "=", "mesh": "10.37.0.0/16"}

    def test_whose_a_domain_is(self):
        for d in ("com", "example.com", "kiwi", "de", "xn--p1ai", "\u0440\u0444", "a.DEV."):
            self.assertTrue(config.public_domain(d), d)
        for d in ("home", "kiwi2", "lan", "x.internal", "home.arpa", "my.corp", ""):
            self.assertFalse(config.public_domain(d), d)

    def test_a_link_that_takes_all_names_of_an_ending_says_so(self):
        for d, said in (("com", True), ("kiwi", True), ("plum", False), ("home", False), ("example.com", False), ("", False)):
            self.assertEqual(federation.field_problems("plum", dict(self.CARD, domain=d)), [], d)       # a warning, as for our own
            self.assertEqual("every name that ends in it" in federation.whole_ending(dict(self.CARD, domain=d)), said, d)
        self.assertEqual(federation.whole_ending(dict(self.CARD, domain="com", seen_as={"domain": "plum.home"})), "")

    def test_a_ca_for_names_of_the_internet_is_nobodys_to_import(self):
        ok, why = federation.ca_offer({"ca": "x", "domain": "example.com"}, "home", ["example.com"])
        self.assertFalse(ok)
        self.assertIn("a domain of the Internet", why)
        self.assertTrue(federation.ca_offer({"ca": "x", "domain": "plum"}, "home", ["plum"])[0])


class TestUseThisNetwork(unittest.TestCase):
    def test_the_mark_is_shown_as_two_people_compare_it(self):
        from kiwiserver import ui
        mark = "7f3a91c4" * 4
        self.assertEqual(ui.in_fours(mark), "7F3A 91C4 7F3A 91C4 7F3A 91C4 7F3A 91C4")
        link = "https://status.papaya.home/#use=" + mark
        place = ui.use_network({"mark": mark, "link": link})
        said = [r["title"] for p in place["parts"] if p["kind"] == "group" for r in p["rows"]]
        self.assertIn(ui.in_fours(mark), said)
        self.assertIn("copy:" + link, str(place))
        self.assertEqual(ui.use_network({"mark": "", "link": ""})["parts"][0]["title"], "No CA yet")


if __name__ == "__main__":
    unittest.main()
