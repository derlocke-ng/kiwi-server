"""Words, codes or buttons on the control page and in Kiwi, never a command to type (the owner, 7 Dec 2026; backlog 100).
Two leftovers of Linked networks: a linked network whose link file brought no CA said "link it again (kiwi-server link)"
beside *CA certificate*, and a Save said "Saved. Now apply the master" with no button. Now the CA row says it in words
with the way there (*Their link file…*, to *Link a network* on the same place), and Saved names the machines that take
it with their Apply beside it, as Link network does since #754. The command line keeps its own text. Then every place
the page and Kiwi draw (tests/test_ui.py places()) is swept for a command."""
import html as htmlmod
import os
import re
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "drills"))

import test_api_link as link  # noqa: E402
import test_ui  # noqa: E402
from test_kiwiserver import StoreBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402
from kiwiserver import federation as fedmod  # noqa: E402
from kiwiserver import ui, uihtml, util  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def subcommands():
    """kiwi-server's commands and their other names, as its command line registers them (cli.py: sub("name", …))."""
    src = util.read_text(os.path.join(ROOT, "lib", "kiwiserver", "cli.py"))
    names = set(re.findall(r'\bsub\("([a-z0-9-]+)"', src))
    names |= {a for x in re.findall(r"aliases=\[([^\]]*)\]", src) for a in re.findall(r'"([a-z0-9-]+)"', x)}
    return sorted(names, key=len, reverse=True)


# a command to type: kiwi-server or kiwi-stack with one of its commands, sudo with a command ("sudo on every target"
# names the right, not a command), systemctl, journalctl. "kiwi-server 2.362.0 is out" and "kiwi-server units" name the
# program, not a command of it.
COMMAND = re.compile(r"(?<![\w-])(?:kiwi-server (?:%s)\b|kiwi-stack [a-z]|sudo (?!on\b)[a-z/-]|systemctl |journalctl )"
                     % "|".join(map(re.escape, subcommands())))

# places that deliberately show a command or a script to copy or read: none in the list of places. (A machine's
# Inspect, Script, shows the role script the machine runs, as code: its made-up script here has no command in it.)
SHOWS_A_COMMAND = set()


class Ctx:
    """The page's ways, as far as a drawing needs them."""
    tok = ""
    open_details = True

    @staticmethod
    def act(do, label=""):
        return {"href": do} if do.startswith(("/", "https://")) else {"post": "/run", "fields": {"a": do}}

    @staticmethod
    def slot(name, part):
        return ""


def page_texts(parts):
    """What a person reads of a place on the page: its text, a tooltip, a field's hint, a question asked first."""
    out = str(uihtml.draw(parts, Ctx()))
    out = re.sub(r"<script.*?</script>|<style.*?</style>", " ", out, flags=re.S)
    said = re.findall(r'\s(?:title|aria-label|placeholder|data-ask)="([^"]*)"', out)
    return [htmlmod.unescape(x).strip() for x in re.sub(r"<[^>]+>", "\n", out).splitlines() + said if x.strip()]


TEXT_KEYS = ("title", "sub", "desc", "info", "text", "label", "hint", "line", "said", "words", "placeholder")


def app_texts(x, out):
    """What Kiwi Server and Kiwi draw of a place: every text a part, row, field or button shows."""
    if isinstance(x, dict):
        for k in TEXT_KEYS:
            if isinstance(x.get(k), str):
                out.append(x[k])
        for v in x.values():
            app_texts(v, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            app_texts(v, out)
    return out


def ca_row(place, name):
    return next(r for p in test_ui.every(place["parts"]) for r in p.get("rows") or [] if r.get("mark") == ("ca", name))


class CaWordsTest(unittest.TestCase):
    def test_the_command_line_keeps_its_command_and_the_page_gets_words(self):
        _ok, cli = fedmod.ca_offer({"domain": "internal"}, "home", [])
        self.assertEqual(cli, "its link file brought no CA: link it again (kiwi-server link) to bring it")
        ok, page = fedmod.ca_offer({"domain": "internal"}, "home", [], side="page")
        self.assertEqual((ok, page), (False, "its link file brought no CA: take their link file again to bring it"))
        self.assertIsNone(COMMAND.search(page))
        # the control node's reading of it (/federation, /api/federation's ca_why): the page's words, and that none came
        node = types.SimpleNamespace(fleet_info=lambda: {"domain": "home"}, federation=lambda: {"kiwi2": {"domain": "internal"}})
        got = controlmod.Control.partner_cas(node)["kiwi2"]
        self.assertEqual((got["offered"], got["why"], got["missing"], got["pem"]), (False, page, True, ""))

    def test_the_ca_row_leads_to_their_link_file(self):
        place = ui.linked_networks(test_ui.made_up_partners(), test_ui.made_up_cas())
        r = ca_row(place, "kiwi2")
        self.assertEqual((r["sub"], r["info"]), ("Not offered: its link file brought no CA", "Take their link file again to bring it."))
        self.assertEqual([(b["label"], b["do"]) for b in r["buttons"]], [("Their link file…", "link")])
        # Link a network, on the same place: the page's anchor for "link" (/federation#link), Kiwi Server's dialog
        self.assertIn("link", [p.get("key") for p in place["parts"]])
        self.assertIn("Their link file…", page_texts(place["parts"]))
        # a CA that is there but may sign other names: nothing to take again, no button
        bad = {"kiwi2": {"offered": False, "why": "its CA is not limited to its own names: it could sign any name", "pem": "",
                         "mark": "", "missing": False}}
        self.assertEqual(ca_row(ui.linked_networks(test_ui.made_up_partners(), bad), "kiwi2")["buttons"], [])
        offered = {"kiwi2": {"offered": True, "why": "it can sign names under .internal only", "pem": "x", "mark": "ab", "missing": False}}
        self.assertEqual([b["do"] for b in ca_row(ui.linked_networks(test_ui.made_up_partners(), offered), "kiwi2")["buttons"]],
                         ["partner-ca:kiwi2"])


class SavedWordsTest(unittest.TestCase):
    INFO = {"hosts": [{"name": "sorbet", "role": "master"}, {"name": "sorbet-b", "role": "master", "standby_of": "sorbet"},
                      {"name": "papaya", "role": "node"}, {"name": "quince", "role": "node"}, {"name": "lime", "role": "node"}]}

    def test_who_takes_a_change_of_linked_networks(self):
        partners = {"kiwi2": {"share": ["cloud.papaya", "quince:22"]}, "kiwi3": {"share": ["lime"]}}
        waits = dict(self.INFO, changed=["sorbet", "sorbet-b", "papaya", "quince", "lime"])
        self.assertEqual(controlmod.linked_apply(waits, partners), ["sorbet", "papaya", "quince", "lime"])
        # only whose Apply waits (Apply only when needed); a machine nothing is shared of is not offered here
        self.assertEqual(controlmod.linked_apply(dict(self.INFO, changed=["papaya", "guava"]), partners), ["papaya"])
        self.assertEqual(controlmod.linked_apply(dict(self.INFO, changed=[]), partners), [])
        self.assertEqual(controlmod.linked_apply(dict(self.INFO, changed=["sorbet", "papaya"]), {}), ["sorbet"])
        # Link network's own line takes the masters from the same place (control.link_said)
        _said, apply = controlmod.link_said([], {"name": "kiwi2"}, {"kiwi2": {}}, dict(self.INFO, changed=["sorbet", "papaya"]))
        self.assertEqual(apply, ["sorbet"])

    def test_saved_names_them_with_their_apply(self):
        partners = test_ui.made_up_partners()
        for apply, sub, buttons in (
                (["sorbet"], "sorbet takes it with its next Apply", [("Apply", "apply:sorbet")]),
                (["sorbet", "papaya", "quince"], "sorbet, papaya and quince take it with their next Apply",
                 [("Apply sorbet", "apply:sorbet"), ("Apply papaya", "apply:papaya"), ("Apply quince", "apply:quince")]),
                ([], "", [])):
            place = ui.linked_networks(partners, saved=True, apply=apply)
            r = next(r for p in place["parts"] if p["kind"] == "group" for r in p["rows"] if r["title"] == "Saved")
            self.assertEqual((r["sub"], [(b["label"], b["do"]) for b in r.get("buttons") or []]), (sub, buttons))
            texts = page_texts(place["parts"])
            self.assertFalse([x for x in texts if "Now apply" in x or COMMAND.search(x)])
        # (the page's own: Kiwi Server saves in its window, its bar says what waits)
        self.assertFalse(any(r["title"] == "Saved" for p in ui.for_side(place["parts"], "app") if p["kind"] == "group"
                             for r in p["rows"]))


class NoCommandInAnyPlaceTest(unittest.TestCase):
    def test_the_pattern_finds_commands_and_leaves_the_programs_name(self):
        for x in ("link it again (kiwi-server link) to bring it", "run kiwi-server apply ~/kiwi/fleet.yaml papaya",
                  "sudo systemctl restart x", "journalctl -u kiwi-update", "kiwi-stack apply", "with sudo cat /etc/x"):
            self.assertTrue(COMMAND.search(x), x)
        for x in ("kiwi-server 2.362.0 is out", "kiwi-server units", "Settings: what kiwi-server sets.",
                  "New kiwi-server releases by themselves", "Passwordless sudo on every target; must not be root",
                  "sudo on the managed desktops", "kiwi-servers"):
            self.assertIsNone(COMMAND.search(x), x)
        self.assertIn("link", subcommands())
        self.assertIn("federate", subcommands())

    def test_no_place_shows_a_command(self):
        found = []
        for place, sides in test_ui.places():
            name = place.get("key") or place.get("title") or "?"
            if name in SHOWS_A_COMMAND:
                continue
            texts = (page_texts(place["parts"]) if "page" in sides else []) + \
                (app_texts(ui.for_side(place["parts"], "app"), []) if "app" in sides else [])
            found += ["%s: %s" % (name, x) for x in texts if COMMAND.search(x)]
        self.assertEqual(sorted(set(found)), [])

    def test_a_message_of_the_command_line_leaves_its_command_out(self):
        self.assertEqual(util.without_command("not a link file (kiwi-server link NETWORK --invite writes one)"), "not a link file")
        self.assertEqual(util.without_command("kiwi2: from: x is neither an address nor a group of kiwi2 (its groups: devices; "
                                              "kiwi-server link fills them in)"),
                         "kiwi2: from: x is neither an address nor a group of kiwi2 (its groups: devices)")
        self.assertEqual(util.without_command("the link file was not taken"), "the link file was not taken")


@unittest.skipUnless(have("age") and have("age-keygen") and have("openssl") and _have_web(),
                     "age, openssl, fastapi or uvicorn not installed")
class LinkedNetworksPageWordsTest(StoreBase):
    def setUp(self):                    # (as test_page_link_files': a control node in a folder of the test's own)
        self.enterContext(mock.patch.dict(os.environ, {"KIWI_UI": "shared"}))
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

    def csrf(self):
        return re.search(r'name="csrf" value="([^"]+)"', self.page("/federation")[1]).group(1)

    def linked(self):
        """A network with a master and a node, kiwi2 linked by its link file (which brings no CA)."""
        self.network()
        status, body, _c = self.page("/federation/card", {"card": link.their_card(), "csrf": self.csrf()})
        self.assertEqual(status, 200, body)
        hosts = self.c.fleet_info(fresh=True)["hosts"]
        return (next(h["name"] for h in hosts if h.get("role") == "master"),
                next(h["name"] for h in hosts if h.get("role") != "master"))

    def test_the_ca_row_says_it_in_words_with_the_way_there(self):
        self.linked()
        body = self.page("/federation")[1]
        self.assertIn("Not offered: its link file brought no CA", body)
        self.assertIn("Take their link file again to bring it.", body)
        self.assertRegex(body, r'<a class="adw-btn[^"]*" href="/federation#link">Their link file…</a>')
        self.assertIn('id="link"', body)                    # (where it leads: Link a network, with their link file's field)
        self.assertNotIn("kiwi-server link", body)
        st, rows, _h = self.call("GET", "/api/federation")
        self.assertEqual((st, rows["kiwi2"]["ca_why"]), (200, "its link file brought no CA: take their link file again to bring it"))

    def test_saved_offers_the_apply_of_who_takes_it(self):
        master, node = self.linked()
        real = self.c.fleet_info
        waits = lambda fresh=False: dict(real(fresh=fresh) or {}, changed=[master, node])   # noqa: E731
        with mock.patch.object(self.c, "fleet_info", waits):
            status, where, _c = self.page("/federation", {"csrf": self.csrf(), "share.kiwi2": "cloud.%s" % node, "from.kiwi2": ""})
            self.assertEqual((status, where), (303, "/federation?saved=1"))
            body = self.page(where)[1]
            said = body[body.rindex("<section", 0, body.index(">Saved<")):]
            said = said[:said.index("</section>")]
            self.assertIn("%s and %s take it with their next Apply" % (master, node), said)
            for m in (master, node):
                self.assertRegex(said, r'<form class="adw-f" method="post" action="/run"[^>]*Apply to %s now\?[^>]*>'
                                       r'<input type="hidden" name="csrf" value="[^"]+"><input type="hidden" name="action" '
                                       r'value="apply"><input type="hidden" name="host" value="%s"><button class="adw-btn '
                                       r'suggested">Apply %s</button></form>' % (m, m, m))
            self.assertNotIn("Now apply the master", body)
            # Kiwi: the same after its save over the API
            st, out, _h = self.call("POST", "/api/federation", {"kiwi2": {"share": ["cloud.%s" % node]}})
            self.assertEqual((st, out), (200, {"saved": True, "apply": [master, node]}))
        # nothing waits: Saved, and no Apply to press
        with mock.patch.object(self.c, "fleet_info", lambda fresh=False: dict(real(fresh=fresh) or {}, changed=[])):
            body = self.page("/federation?saved=1")[1]
        said = body[body.rindex("<section", 0, body.index(">Saved<")):]
        self.assertNotIn('value="apply"', said[:said.index("</section>")])

    def test_what_is_wrong_is_said_without_the_files_path_or_a_command(self):
        self.network()
        body = self.page("/federation/card", {"card": "something else", "csrf": self.csrf()})[1]
        self.assertIn("not a link file", body)
        self.assertNotIn("kiwi-server link", body)
        self.linked()
        body = self.page("/federation", {"csrf": self.csrf(), "share.kiwi2": "", "from.kiwi2": "10.99.0.0/24"})[1]
        self.assertIn("is not in its VPN subnet", body)
        self.assertNotIn("federation.yaml", body)
        self.assertNotIn(self.c.fleet_dir, body)


if __name__ == "__main__":
    unittest.main()
