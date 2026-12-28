"""UI build 3 (26 Dec 2026): Accounts' sign-up requests with ONE button, Review, that unfolds the request; Deny and
Accept only inside it (backlog 521 D, the owner: "click on review, then it pops down and you click deny or accept ...
better not that you accidentally accept someone"); and the sentences of a machine's Next step, Rebuild… and Erase
everywhere built once in ui.py, their words that name a setting a link to where it is set (514 step 3)."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_ui import made_up_accounts  # noqa: E402  (it puts tests/drills on the path)
import madeup  # noqa: E402
from kiwiserver import erase as erasemod, ui, uihtml  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
NOW = 1_800_000_000


def read(*path):
    with open(os.path.join(ROOT, *path)) as fh:
        return fh.read()


class Ctx:
    """What a page's draw needs of it: a path as a link, every other `do` as a form."""
    tok = ""

    @staticmethod
    def act(go, label=""):
        return {"href": go} if go and go.startswith("/") else {"post": "/run"}

    @staticmethod
    def slot(name, part):
        return ""


def waiting(place):
    return next(p for p in place["parts"] if p.get("title") == "Waiting for you")["rows"]


class Review(unittest.TestCase):
    def test_each_request_has_one_button_review_and_its_answer_inside(self):
        rows = waiting(ui.accounts(made_up_accounts(), NOW))
        self.assertTrue(rows)
        for r in rows:                      # the network's own and XMPP's alike: the same way
            self.assertEqual((r["opens"], r.get("buttons", []), r.get("info")), ("Review", [], ""), r["title"])
            dos = [b["do"] for x in r["expand"] for b in x.get("buttons") or []]
            self.assertEqual([d.split(":")[0] for d in dos], ["signup-deny", "signup-accept"], r["title"])
            answer = r["expand"][-1]["buttons"]
            self.assertEqual([(b["label"], b["style"]) for b in answer], [("Deny", ""), ("Accept", "suggested")])
            self.assertEqual(answer[0]["ask"][0], "Deny %s?" % r["title"])       # (asked first, as before)
        self.assertEqual({r["title"]: r["pills"] for r in rows}.get("gustav"), [("XMPP", "dim")])

    def test_what_a_request_unfolds_to(self):
        emil = next(r for r in madeup.accounts("requests") if r["name"] == "emil")
        inside = ui.review_rows(emil, "", NOW)
        self.assertEqual([x["title"] for x in inside], ["Name", "They wrote", "Asked", "Request code", "Invite code", "Gets", ""])
        self.assertTrue(all(x.get("property") for x in inside[:-1]))
        self.assertEqual(inside[1]["sub"], " ".join(emil["why"].split()))     # their words whole, not behind an ⓘ
        self.assertEqual(inside[3]["sub"], "…" + emil["hint"])
        self.assertTrue(inside[2]["sub"].endswith(" ago"))
        self.assertEqual(inside[5]["sub"], "An account in Kanidm, no groups")
        self.assertEqual(ui.review_rows(emil, "xmpp", NOW)[5]["sub"], "An XMPP address")
        self.assertEqual(ui.review_rows(emil, "public", NOW)[5]["sub"], "A public account in Kanidm")
        self.assertEqual([b["do"] for b in ui.review_rows(emil, "public", NOW)[-1]["buttons"]],
                         ["signup-deny:public:" + emil["hint"], "signup-accept:public:" + emil["hint"]])
        # a long text: the head row has it behind no ⓘ any more; the whole of it is inside
        long = dict(emil, why="x " * 200)
        head = ui._requests([long], "", NOW)[0]
        self.assertEqual((head["sub"], head["info"]), ("%s ago" % ui.short(NOW - long["at"]), ""))
        self.assertEqual(head["expand"][1]["sub"], " ".join(long["why"].split()))

    def test_the_page_draws_review_in_the_head_and_the_answer_inside(self):
        rows = waiting(ui.accounts(made_up_accounts(), NOW))
        html = uihtml.row(rows[0], Ctx())
        head, inside = html.split("</summary>", 1)
        self.assertTrue(head.startswith('<details class="adw-exp" id="request-%s"><summary>' % rows[0]["title"]))
        self.assertIn('<span class="adw-btn adw-opens">Review</span>', head)          # (a click on the head opens it)
        self.assertNotIn("<form", head)                                                 # no Accept or Deny before it is open
        self.assertIn(">Accept</button>", inside)
        self.assertIn(">Deny</button>", inside)
        self.assertLess(inside.index(">Deny</button>"), inside.index(">Accept</button>"))
        # a row that opens without `opens` (an account) keeps its own buttons and no Review
        anna = next(r for p in ui.accounts(made_up_accounts(), NOW)["parts"] if p.get("title") == "Accounts" for r in p["rows"]
                    if r["title"] == "anna")
        self.assertNotIn("adw-opens", uihtml.row(anna, Ctx()))

    def test_kiwi_server_draws_review_as_a_button_that_opens_the_row(self):
        app = read("gui", "kiwi-server-gui")
        self.assertIn('if r.get("opens") and isinstance(row, Adw.ExpanderRow):', app)
        self.assertIn('w.connect("clicked", lambda *_, row=row: row.set_expanded(not row.get_expanded()))', app)


class SaidWhereSet(unittest.TestCase):
    def test_after_install_leads_to_its_setting(self):
        off = ui.install_done_words("lime", "poweroff", "the USB stick")
        self.assertEqual(ui.said_plain(off), "Start the machine from the USB stick. It erases its disk, installs itself and powers itself "
                                             "off: take the USB stick out and power it on again.")
        self.assertEqual(ui.said_links(off), [{"words": "powers itself off", "go": "/hosts/lime?tab=settings&section=base:Machine"}])
        self.assertIn("take the ISO or USB stick out", ui.said_plain(ui.install_done_words("sorbet", "poweroff", "them")))
        self.assertIn("take the install media out", ui.said_plain(ui.install_done_words("lime", "poweroff", "the install media")))
        again = ui.install_done_words("lime", "reboot", "them")
        self.assertEqual((ui.said_plain(again)[-8:], ui.said_links(again)[0]["words"]), ("reboots.", "reboots"))

    def test_no_role_and_rebuild_lead_to_theirs(self):
        self.assertEqual(ui.said_links(ui.no_role_words("fig")), [{"words": "Role", "go": "/hosts/fig?tab=settings&section=role"}])
        backed = ui.rebuild_data_words("papaya", ["cloud", "backup"], "node")
        self.assertEqual(ui.said_links(backed), [{"words": "Restore after rebuild", "go": "/hosts/papaya?tab=settings&section=mod:backup"}])
        self.assertEqual(ui.said_links(ui.rebuild_data_words("sorbet", [], "master")), [{"words": "Recovery plan", "go": "/recovery"}])
        self.assertEqual(ui.said_plain(ui.rebuild_data_words("fig", [], "node")), "No backups: it starts empty.")
        self.assertEqual(ui.said_links(ui.rebuild_data_words("fig", [], "node"))[0]["go"], "/hosts/fig?tab=settings&section=parts")

    def test_erase_everywhere_leads_to_the_retention_of_its_backup_server(self):
        self.assertEqual(ui.kept_words({"text": "", "at": ""}), ["No backup holds it."])
        kept = ui.kept_words({"days": 56, "text": "up to 8 weeks", "at": "quince"})
        self.assertEqual(ui.said_plain(kept), "The backups keep it until they are pruned: up to 8 weeks (the backup settings).")
        self.assertEqual(ui.said_links(kept), [{"words": "the backup settings", "go": "/hosts/quince?tab=settings&section=mod:backup-server"}])
        self.assertEqual(ui.said_links(ui.kept_words({"text": "up to 8 weeks"})), [])        # (no server named: the words alone)
        import types

        def h(**k):
            return types.SimpleNamespace(hostname=k["name"] + ".kiwi", role_settings_raw={}, fleet=types.SimpleNamespace(hosts={}), **k)
        servers = [h(name="quince", modules=["backup-server"], module_settings={"backup-server": {"keep_weekly": 8, "keep_monthly": 0}}),
                   h(name="pear", modules=["backup-server"], module_settings={"backup-server": {"keep_monthly": 12}})]
        data = h(name="lychee", modules=["backup"], module_settings={})
        self.assertEqual(erasemod.backups([data] + servers, {"lychee"})["at"], "pear")      # (the longest is the one meant)

    def test_the_page_draws_a_sentence_with_its_links_escaped(self):
        self.assertEqual(uihtml.said(["a <b> ", ui.said_link("Role", "/hosts/x?tab=settings&section=role"), "."]),
                         'a &lt;b&gt; <a class="said" href="/hosts/x?tab=settings&amp;section=role">Role</a>.')

    def test_each_side_draws_the_same_sentence(self):
        page = read("lib", "kiwiserver", "web.py")
        app = read("gui", "kiwi-server-gui")
        for words in ("sentence(uimod.no_role_words(m.name))", "sentence(uimod.install_done_words(m.name, m.on_done,",
                      "sentence(uimod.rebuild_data_words(m.name, m.modules, m.role))", "sentence(uimod.kept_words(backups))",
                      "uimod.said_plain(words)", "uimod.said_links(done)"):
            self.assertIn(words, page)
        for words in ("uimod.install_done_words(h, on_done, \"the install media\" if master else \"the USB stick\")", "uimod.no_role_words(h)",
                      "uimod.rebuild_data_words(\n            host,", "uimod.install_done_words(host, on_done, \"them\")",
                      "uimod.kept_words(b)"):
            self.assertIn(words, app)
        # (`said` is the page's banner after an action: a global of that name stood on every page as a function's name)
        self.assertNotIn("env.globals.update(said=", page)
        self.assertNotIn("Then press the button", app)            # (a sentence that names a button no more)
        self.assertNotIn("(the backup settings).\" % b[\"text\"]", app)
        self.assertNotIn("Set it in its settings, under Role.\", [settings]", page)
        self.assertEqual(len(re.findall(r"it starts empty", page)), 0)             # (only ui.py says it now)


if __name__ == "__main__":
    unittest.main()
