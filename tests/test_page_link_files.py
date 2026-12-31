"""Linked networks on the control page next to Kiwi Server's (page parity, 14 Dec 2026). Kiwi Server links a network
three ways: this network's link file, theirs opened from a file, and another network of one's own from its fleet file.
The page has the first two; the third needs the other network's whole fleet file with its secrets, which has no
business on this network's control node, so it stays Kiwi Server's (`link A B` on a computer that holds both).

What the page lacked of the two: their link file only pasted (Kiwi Server opens the file), and when the other network
has this network's domain (translated at the link), the certificates this network's CA signs for it on taking its link
file were made in a folder that went at once: the other network never got them. Both are closed here. The commands
behind the page run for real, on a network made by the page's first run in a folder of the test's own."""
import os
import re
import sys
import unittest
import urllib.parse
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_api_link as link  # noqa: E402
from test_kiwiserver import StoreBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import certs, ui, uihtml, util  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402
from kiwiserver import federation as fedmod  # noqa: E402

SIGNED = {"file": "node.signed-for-kiwi2.yaml", "for": "kiwi2",
          "text": "# node's certificates for kiwi2's machines\nfederation-signed: 1\nby: node\nfor: kiwi2\ncerts: {}\n"}


class LinkedNetworksPlaceTest(unittest.TestCase):
    def test_their_link_file_opens_from_a_file_on_the_page(self):
        form = next(p for p in ui.linked_networks({})["parts"] if p["kind"] == "form")
        self.assertEqual((form["do"], form["where"], form["fields"][0]["name"], form["fields"][0]["file"]),
                         ("link-take", "page", "card", True))

        class Ctx:
            tok = '<input type="hidden" name="csrf" value="t">'

            def act(self, do, _label=""):
                return {"post": "/federation/card"} if do == "link-take" else None
        html = uihtml.form(form, Ctx())
        self.assertIn('<button class="adw-btn pill suggested">Link network</button> <label class="adw-btn pill">Open…'
                      '<input type="file"', html)
        self.assertIn("this.form.elements[&quot;card&quot;]", html)       # read into the field, sent by Link network
        self.assertNotIn('enctype=', html)                               # (nothing new reaches the control node)

    def test_the_certificates_to_send_back_are_shown_once(self):
        place = ui.linked_networks({"kiwi2": {"share": [], "domain": "kiwi2.home", "mesh": "10.77.0.0/16"}},
                                   said=["kiwi2 linked: nothing shared. Set access."], signed=SIGNED)
        back = next(p for p in place["parts"] if p.get("title") == "Return to kiwi2")
        self.assertEqual((back["where"], back["once"]), ("page", True))
        r = back["rows"][0]
        self.assertEqual((r["title"], [b["label"] for b in r["buttons"]]), (SIGNED["file"], ["Download", "Copy"]))
        self.assertEqual(r["buttons"][0]["do"], "download:%s:%s" % (SIGNED["file"], SIGNED["text"]))
        self.assertEqual(r["buttons"][1]["do"], "copy:" + SIGNED["text"])
        # a controller gets it as shown_once, in its own words, never in the place it keeps
        self.assertEqual(place["shown_once"], [{"title": "Return to kiwi2", "code": SIGNED["text"], "note": "",
                                                "text": "node.signed-for-kiwi2.yaml: kiwi2's admin takes it as their link file."}])
        for side in ("app", "page"):
            for p in ui.for_side(place["parts"], side):
                self.assertLessEqual(len(p.get("desc") or ""), ui.TEXT_LIMITS["desc"])
                self.assertLessEqual(len(p.get("info") or ""), ui.TEXT_LIMITS["info"])
        # nothing taken, nothing to send back
        self.assertNotIn("shown_once", ui.linked_networks({}))
        self.assertFalse([p for p in ui.linked_networks({})["parts"] if p.get("once")])


@unittest.skipUnless(have("age") and have("age-keygen") and have("openssl") and _have_web(),
                     "age, openssl, fastapi or uvicorn not installed")
class LinkFilesOnThePageTest(StoreBase):
    def setUp(self):                    # (as test_api_link's: a control node in a folder of the test's own)
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_UI": "shared"}))      # (the page's default look)
        super().setUp()
        from kiwiserver import web
        self.dir = os.path.join(self.tmp, "node")
        os.makedirs(self.dir)
        self.c = controlmod.Control(os.path.join(self.dir, "fleet.yaml"), run_dir=os.path.join(self.tmp, "ram"),
                                    kiwi_cmd=[sys.executable, "-c", link.KIWI])
        self.server, port = serve_app(self, web.make_app(self.c), log_level="error")
        self.url = "http://127.0.0.1:%d" % port
        self.enterContext(mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None))
        self.cookie = ""

    page = link.TestLinkApi.page
    call = link.TestLinkApi.call
    network = link.TestLinkApi.network
    no_leftovers = link.TestLinkApi.no_leftovers

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.page("/federation")[1]).group(1)

    def test_allowed_ips_keep_the_group_through_a_save_and_a_new_link_file(self):
        self.network()
        take = "/api/federation/accept"
        self.assertEqual(self.call("POST", take, {"card": link.their_card()})[0], 200)
        path = "/api/federation"
        st, out, _h = self.call("POST", path, {"kiwi2": {"from": ["devices", "10.77.0.2"]}})
        self.assertEqual(st, 200, out)
        self.assertEqual(self.call("POST", path, {"kiwi2": {"share": ["mango"]}})[0], 200)
        self.assertEqual(self.call("GET", path)[1]["kiwi2"]["from"], ["devices", "10.77.0.2"])
        shown = re.search(r'name="from.kiwi2" value="([^"]+)"', self.page("/federation")[1]).group(1)
        self.assertEqual(shown, "devices 10.77.0.2")
        self.assertEqual(self.page("/federation", {"csrf": self.csrf(), "from.kiwi2": shown, "share.kiwi2": "mango"})[0], 303)
        moved = link.their_card(groups={"devices": "10.77.8.0/24"})
        self.assertEqual(self.call("POST", take, {"card": moved, "again": True})[0], 200)
        self.assertEqual(fedmod.partners(self.dir)["kiwi2"]["from"], ["10.77.8.0/24", "10.77.0.2/32"])
        st, out, _h = self.call("POST", path, {"kiwi2": {"from": ["nobody"]}})
        self.assertEqual(st, 400)
        self.assertIn("taking its link file again", out["error"])
        self.assertNotIn("kiwi-server", out["error"])
        self.assertEqual(self.call("GET", path)[1]["kiwi2"]["from"], ["devices", "10.77.0.2"])

    def test_saving_the_page_keeps_a_link_made_while_it_was_open(self):
        self.network()
        take, path = "/api/federation/accept", "/api/federation"
        self.assertEqual(self.call("POST", take, {"card": link.their_card()})[0], 200)
        form = {"csrf": self.csrf(), "share.kiwi2": "mango", "from.kiwi2": ""}
        third = link.their_card("kiwi3", endpoint="192.0.2.4", public_key=link.key(9), mesh="10.78.0.0/16")
        self.assertEqual(self.call("POST", take, {"card": third})[0], 200)
        self.assertEqual(self.call("POST", path, {"kiwi3": {"from": ["10.78.0.9"], "exit": ["family"]}})[0], 200)
        self.assertEqual(self.page("/federation", form)[0], 303)
        got = self.call("GET", path)[1]
        self.assertEqual(got["kiwi2"]["share"], ["mango"])
        self.assertEqual((got["kiwi3"]["from"], got["kiwi3"]["exit"]), (["10.78.0.9"], ["family"]))

    def same_domain_card(self):
        """kiwi2's link file with this network's domain and a certificate request for its machine papaya."""
        theirs = os.path.join(self.tmp, "theirs-ca")
        certs.ensure_ca(theirs)
        domain = yaml.safe_load(util.read_text(os.path.realpath(self.c.fleet_path)))["defaults"]["domain"]
        entry = {"endpoint": "198.51.100.9", "public_key": link.key(7), "mesh": "10.77.0.0/16", "domain": domain,
                 "dns": "10.77.0.1", "groups": {"devices": "10.77.3.0/24"}}
        return domain, fedmod.card_text("kiwi2", entry, {"papaya": certs.request_for(os.path.join(theirs, "kiwiCA.key"), "papaya")})

    def test_link_network_shows_the_certificates_to_send_back(self):
        self.network()
        domain, card = self.same_domain_card()
        status, body, _c = self.page("/federation/card", {"card": card, "csrf": self.csrf()})
        self.assertEqual(status, 200, body)
        self.assertIn("kiwi2 linked: nothing shared", body)
        self.assertIn("kiwi2 has this network&#x27;s own domain", body)          # its alias here, in words
        self.assertNotIn("share and from in", body)                          # (backlog 97: a file and a command)
        self.assertIn('<h2 class="heading">Return to kiwi2</h2>', body)
        got = re.search(r'<a class="adw-btn suggested" href="data:application/yaml;charset=utf-8,([^"]+)" '
                        r'download="home-[a-z2-9]{4}.signed-for-kiwi2.yaml">Download</a>', body)
        self.assertTrue(got, body)
        sent = yaml.safe_load(urllib.parse.unquote(got.group(1).replace("&amp;", "&")))
        self.assertEqual((sent["federation-signed"], sent["by"], sent["for"], sorted(sent["certs"])), (1, fedmod.network_name(self.dir), "kiwi2", ["papaya"]))
        pem = os.path.join(self.tmp, "papaya.pem")
        util.write_text(pem, sent["certs"]["papaya"])
        self.assertEqual(sorted(certs.cert_names(pem)), sorted(["papaya.kiwi2.%s" % domain, "*.papaya.kiwi2.%s" % domain]))
        ca = os.path.join(self.c.fleet_dir, "secrets", "ca", "kiwiCA.pem")
        self.assertTrue(certs.signed_by(sent["certs"]["papaya"], util.read_text(ca)))       # this network's CA signed it
        self.assertNotIn("PRIVATE", body)
        self.assertNotIn(self.c.run, body)                      # the folder the command wrote it in: gone, not named
        self.assertNotIn("THEIR-NETWORK", body)                 # (nor the command's line about it)
        self.no_leftovers()
        # the page as it is drawn again: shown once, kept nowhere
        self.assertNotIn("Send this back", self.page("/federation")[1])

    def test_the_classic_page_returns_the_signed_file_too(self):
        self.network()
        _domain, card = self.same_domain_card()
        status, body, _c = self.page("/federation/card?look=classic", {"card": card, "csrf": self.csrf()})
        self.assertEqual(status, 200)
        got = re.search(r'href="data:application/yaml;charset=utf-8,([^"]+)" download="home-[a-z2-9]{4}.signed-for-kiwi2.yaml"', body)
        self.assertIsNotNone(got)
        sent = yaml.safe_load(urllib.parse.unquote(got.group(1)))
        self.assertEqual((sent["by"], sent["for"], sorted(sent["certs"])), (fedmod.network_name(self.dir), "kiwi2", ["papaya"]))
        self.assertNotIn(fedmod.network_name(self.dir) + ".signed-for-kiwi2.yaml", self.page("/federation?look=classic")[1])
        self.no_leftovers()

    def test_kiwi_gets_the_certificates_from_link_network(self):
        self.network()
        _domain, card = self.same_domain_card()
        st, out, _h = self.call("POST", "/api/federation/accept", {"card": card})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["signed"]["file"], fedmod.network_name(self.dir) + ".signed-for-kiwi2.yaml")
        self.assertEqual(sorted(yaml.safe_load(out["signed"]["text"])["certs"]), ["papaya"])
        self.assertNotIn(self.c.run, " ".join(out["said"]))
        # a link file of a network with a domain of its own: nothing to send back
        st, out, _h = self.call("POST", "/api/federation/accept", {"card": link.their_card("kiwi3", endpoint="192.0.2.4",
                                                                                           public_key=link.key(9), mesh="10.78.0.0/16")})
        self.assertEqual((st, out["signed"]), (200, None), out)
        self.no_leftovers()

    def test_link_network_offers_the_masters_apply(self):
        """Backlog 97: after Link network the page said "share and from in /…/federation.yaml, then apply the master".
        Now it says what happened in words, and when the master waits for its apply, its Apply is beside the line that
        says so: the Apply every machine has on the page (/run, action apply), with its question."""
        self.network()
        master = next(h["name"] for h in self.c.fleet_info()["hosts"] if h.get("role") == "master")
        real = self.c.fleet_info
        with mock.patch.object(self.c, "fleet_info", lambda fresh=False: dict(real(fresh=fresh) or {}, changed=[master])):
            status, body, _c = self.page("/federation/card", {"card": link.their_card(), "csrf": self.csrf()})
        self.assertEqual(status, 200, body)
        said = body[body.rindex("<section", 0, body.index("kiwi2 linked")):]
        said = said[:said.index("</section>")]                    # (Link network's lines: a group of their own)
        self.assertIn("%s: at next apply" % master, said)
        self.assertRegex(said, r'<form class="adw-f" method="post" action="/run"[^>]*Apply to %s now\?[^>]*>'
                               r'<input type="hidden" name="csrf" value="[^"]+"><input type="hidden" name="action" value="apply">'
                               r'<input type="hidden" name="host" value="%s"><button class="adw-btn suggested">Apply</button></form>'
                               % (master, master))
        words = re.findall(r'<span class="(?:title|subtitle)">([^<]*)</span>', said)
        self.assertEqual(words, ["Link file taken", "kiwi2 linked: nothing shared. Set access.",
                                 "Not applied", "%s: at next apply" % master])
        self.assertEqual(link.said_cli_only(words), [])         # no file, folder or command in its lines
        for gone in ("federation.yaml", "share and from", "apply the master", self.c.fleet_dir):
            self.assertNotIn(gone, body)
        self.no_leftovers()

    def test_the_page_opens_their_link_file(self):
        self.network()
        body = self.page("/federation")[1]
        self.assertIn('<form class="adw-form" method="post" action="/federation/card">', body)
        self.assertIn('<label class="adw-btn pill">Open…<input type="file"', body)
        self.assertIn("Link file", body)


if __name__ == "__main__":
    unittest.main()
