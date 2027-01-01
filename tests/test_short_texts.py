"""docs/design/look.md, Words (the owner, 12 Dec 2026): no long texts. Every text of every place Kiwi Server, the page
and Kiwi draw, and the shared lists of what can be added and done, keep to kiwiserver.ui.TEXT_LIMITS; what does not
fit goes behind an ⓘ (`info`) or into the docs."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "drills"))
import test_ui  # noqa: E402
from kiwiserver import addflow, addone, areas, ui  # noqa: E402

LIMITS = ui.TEXT_LIMITS


def too_long(x, where, out, seen):
    """Each text of a place longer than its limit: (where, key, length, text)."""
    if isinstance(x, dict):
        for key, most in LIMITS.items():
            v = x.get(key)
            if isinstance(v, str) and longest(key, v) > most and (key, v) not in seen:
                seen.add((key, v))
                out.append((where, key, longest(key, v), v))
        for v in x.values():
            too_long(v, where, out, seen)
    elif isinstance(x, (list, tuple)):
        for v in x:
            too_long(v, where, out, seen)


# headlines, buttons, menu entries, row titles: at most three words (the owner, 17 Dec 2026: "short and direct for
# headlines/buttons ... 1-3 words max"). A name is not a word here: a machine, an app, a person, a number, an address, a
# unit, a version
WORDS = 3
UNITS = {"h", "d", "min", "s", "ms", "kb", "mb", "gb", "tb", "kib", "mib", "gib", "%"}


def names():
    import re
    here = os.path.dirname(os.path.abspath(__file__))
    src = open(os.path.join(here, "drills", "madeup.py")).read()
    out = set(re.findall(r'\("([a-z0-9-]+)", "(?:node|master)"', src)) | set(re.findall(r'"name": \["([a-z]+)"\]', src))
    out |= set(os.listdir(os.path.join(here, "..", "modules")))
    return out | {"kiwi", "kiwi2", "phoenix", "crumble", "mira", "anna", "bert", "carla", "photos", "id", "desk", "office-1"}


def words(text, known):
    import re
    toks = [t for t in re.split(r"\s+", text.replace("…", " ").strip()) if t and t not in ("·", "–", "-", "+", "→", "&")]
    return [t for t in toks if not (t.lower().strip(",.:;()'") in known or t.lower().strip(",.:;()") in UNITS
                                    or re.search(r"[./:0-9@_]", t.strip(",;()")))]


def wordy(x, where, out, seen, known):
    """Each title or label of a place with more than WORDS words: (where, key, text)."""
    if isinstance(x, dict):
        for key in ("title", "label"):
            v = x.get(key)
            if isinstance(v, str) and len(words(v, known)) > WORDS and (key, v) not in seen:
                seen.add((key, v))
                out.append((where, key, v))
        for v in x.values():
            wordy(v, where, out, seen, known)
    elif isinstance(x, (list, tuple)):
        for v in x:
            wordy(v, where, out, seen, known)


# sublines and ⓘ texts: facts in standard terms, not explanations (the owner, 17 Dec 2026: "everything you write sounds
# like ELI5"). What a person typed (a sign-up request) and addresses are data, not ours
TONE_LIMITS = {"sub": 50, "line": 50, "desc": 70, "text": 80, "info": 140, "help": 140, "hint": 50}
BANNED = (r"\bwho (may|can|sees|reaches|opens|connects|is allowed)\b", r"\bwhat (it|they|each|you|its \w+) (may|can|need|reach)",
          r"\bby (itself|themselves)\b", r"\bhouse key\b", r"\blike a\b", r"\bat a friend'?s\b", r"\bpeople you do not know\b",
          r"\byou would\b", r"\bplease\b", r"\bsimply\b", r"\bjust\b", r"\beasily\b", r"\bopens? whom\b", r"\bnot well\b",
          r"\bfor good\b", r"\bin a moment\b", r"\bthe people of the house\b")
NORMS = r"(?:\s*(?:DSGVO|GDPR|NIS2|BSI|GoBD|DIN SPEC|TR-\d+)[^·]*(?:·|$))+$"       # a compliance row's references: not words
MOUNT = r"(?<=mounted at )/[\w./-]*[\w-]"        # where a disk is mounted (a setting, /var/mnt/data): data, not words


def data(place):
    import madeup
    said = {r.get("why") for r in madeup.accounts("requests") + madeup.accounts("requests", "--jabber") + madeup.accounts("requests", "--public")}
    return lambda v: ".onion" in v or any(w and w[:30] in v for w in said)


def longest(key, text):
    """What a limit counts: the text, and under a title each of two lines by itself (a disk: how full, then its model)."""
    parts = text.split("\n")
    return max(map(len, parts)) if key == "sub" and len(parts) == 2 else len(text)


def tone(x, where, out, seen, is_data):
    import re
    if isinstance(x, dict):
        for key, most in TONE_LIMITS.items():
            v = x.get(key)
            if not isinstance(v, str) or not v.strip() or (key, v) in seen or is_data(v):
                continue
            seen.add((key, v))
            text = re.sub(MOUNT, "", re.sub(NORMS, "", v)).strip()
            why = [b for b in BANNED if re.search(b, text, re.I)]
            if longest(key, text) > most:
                why.append("%d > %d" % (longest(key, text), most))
            if why:
                out.append((where, key, v, why))
        for v in x.values():
            tone(v, where, out, seen, is_data)
    elif isinstance(x, (list, tuple)):
        for v in x:
            tone(v, where, out, seen, is_data)


class ShortTextsTest(unittest.TestCase):
    def test_offboarding_signouts_fit_even_with_long_machine_names(self):
        for host in ("fig", "m" * 34, "m" * 63):
            with self.subTest(host=host):
                step = dict(key="account", title="Account", state="begun", disabled=1, waits=[host + "/vault"],
                            why="Kiwi will retry the sign-out in Vaultwarden on %s." % host)
                parts = ui._offboard_state("carla", {"steps": [step], "hand": []})
                out = []
                tone(parts, "offboard", out, set(), lambda v: False)
                too_long(parts, "offboard", out, set())
                self.assertEqual(out, [])
                self.assertIn(host, str(parts))

    def test_sublines_and_info_are_facts_in_standard_terms(self):
        out, seen = [], set()
        for place, _sides in test_ui.places():
            tone(place, place.get("key") or place.get("title") or "?", out, seen, data(place))
        self.assertEqual(["%s %s: %s %s" % x for x in out], [])

    def test_a_mount_path_is_data_and_the_words_around_it_count(self):
        """Use for data…'s line names where the disk is mounted, a path of the machine's settings: only the words around it
        are measured (a longer path is no longer sentence), and only a path after "mounted at"."""
        def found(text):
            out = []
            tone({"desc": text}, "x", out, set(), lambda v: False)
            return [why for _w, _k, _v, why in out]
        self.assertEqual(found("Erased now. At the next apply: xfs, mounted at /var/mnt/a-much-longer-path/data2, not encrypted."), [])
        self.assertEqual(found("Erased now. At the next apply: xfs with its new files, mounted at /mnt/data, not encrypted."), [["82 > 70"]])
        self.assertEqual(found("Erased now. At the next apply: xfs, put at /var/mnt/a-much-longer-path, not encrypted."), [["86 > 70"]])

    def test_two_lines_under_a_title_count_each_and_three_as_one(self):
        half = "x" * 50
        for text, right in ((half + "\n" + half, True), (half + half + "\n" + half, False), (half + "\n" + half + "\n" + half, False)):
            for walk in (lambda o: tone({"sub": text}, "x", o, set(), lambda v: False), lambda o: too_long({"sub": text}, "x", o, set())):
                out = []
                walk(out)
                self.assertEqual(not out, right, text)

    def test_headlines_and_buttons_are_three_words_at_most(self):
        out, seen, known = [], set(), names()
        for place, _sides in test_ui.places():
            wordy(place, place.get("key") or place.get("title") or "?", out, seen, known)
        rows = [n for _k, n, _l, _p in areas.ADD] + [n for _k, n, _l, _s in areas.MACHINE_MENU]
        out += [("menu", "label", n) for n in rows if len(words(n, known)) > WORDS]
        self.assertEqual(["%s %s: %s" % x for x in out], [])

    def test_the_limits_of_the_kill_switch_are_among_them(self):
        self.assertEqual([x["title"] for x in test_ui.made_up_limits()], ["Masters", "Subnets", "DNS servers"])

    def test_every_place_keeps_its_texts_short(self):
        out, seen = [], set()
        for place, _sides in test_ui.places():
            too_long(place, place.get("key") or place.get("title") or "?", out, seen)
        self.assertEqual(["%s %s (%d): %s" % x for x in out], [])

    def test_what_can_be_added_and_done_is_named_in_a_few_words(self):
        rows = [("+", n, ln) for _k, n, ln, _p in areas.ADD] + [("⋮", n, ln) for _k, n, ln, _s in areas.MACHINE_MENU]
        rows += [("add machine", t, x) for _k, t, x in addflow.KINDS] + [("add", t, x) for _k, t, x in addone.KINDS + addone.PC_WAYS]
        for kind, *_ in addflow.KINDS:
            rows += [("way", w["title"], w["text"]) for w in addflow.ways(kind) + addflow.ways(kind, alone=True)]
        long = [(w, t, x) for w, t, x in rows if len(t) > LIMITS["label"] or len(x) > LIMITS["line"]]
        self.assertEqual(long, [])


class ShortTemplatesTest(unittest.TestCase):
    """The page's own templates that the default look still draws (Add, a phone's QR code, login, first run, logins,
    rebuild, the public status and game pages): no paragraph over 100 characters of words (look.md, Words)."""
    DRAWN = ("hoster.html", "addone.html", "login.html", "setup.html", "logins.html", "rebuild.html", "status.html", "play.html")

    def test_no_long_paragraph_on_the_pages_people_see(self):
        import re
        with open(os.path.join(test_ui.ROOT, "lib", "kiwiserver", "web.py")) as f:
            src = f.read()
        long = []
        for name, body in re.findall(r'"([\w.-]+\.html)":\s*"""(.*?)"""', src, re.S) + \
                re.findall(r'TEMPLATES\["([\w.-]+\.html)"\]\s*=\s*"""(.*?)"""', src, re.S):
            if name not in self.DRAWN:
                continue
            body = re.sub(r"<script.*?</script>|<style.*?</style>|\{#.*?#\}", " ", body, flags=re.S)
            body = re.sub(r"\{%-?\s*(?:else|elif|endif|if|for|endfor)\b.*?%\}", "<>", body, flags=re.S)   # (each branch its own run)
            text = re.sub(r"\{%.*?%\}|\{\{.*?\}\}", " ", body, flags=re.S)
            for m in re.finditer(r">([^<>]{101,})<", text):
                words = " ".join(m.group(1).split())
                if len(words) > 100 and not re.search(r"[{};]\s*\w+:", words):     # (not CSS)
                    long.append("%s: %s" % (name, words[:90]))
        self.assertEqual(long, [])


class KiwiServerWordsTest(unittest.TestCase):
    """Kiwi Server's own widgets (the owner, 17 Dec 2026): a button, a heading, a field's or a row's title in three words at
    most; what the shared places draw is checked above."""
    HEAD = {"Gtk.Button": "label", "Adw.ButtonContent": "label", "Adw.EntryRow": "title", "Adw.PasswordEntryRow": "title",
            "Adw.ActionRow": "title", "Adw.SwitchRow": "title", "Adw.ComboRow": "title", "Adw.PreferencesGroup": "title",
            "Adw.AlertDialog": "heading", "Adw.StatusPage": "title", "Adw.ExpanderRow": "title", "Adw.SpinRow": "title",
            "Adw.Dialog": "title", "Adw.WindowTitle": "title", "Gtk.CheckButton": "label", "Adw.ButtonRow": "title",
            "Adw.NavigationPage": "title", "Gtk.ToggleButton": "label", "Gtk.MenuButton": "label"}

    def test_its_buttons_and_headings_are_three_words_at_most(self):
        import re
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gui", "kiwi-server-gui")).read()
        known, out = names(), []
        for m in re.finditer(r"\b(%s)\(" % "|".join(re.escape(k) for k in self.HEAD), src):
            k = re.search(r'\b%s="([^"%%{]+)"' % self.HEAD[m.group(1)], src[m.end(): m.end() + 400])
            if k and len(words(k.group(1), known)) > WORDS:
                out.append("%s: %s" % (m.group(1), k.group(1)))
        self.assertEqual(out, [])


class TemplateWordsTest(unittest.TestCase):
    """The page's own templates still drawn (ShortTemplatesTest.DRAWN): headings and buttons in three words at most, and
    none of the phrasings of BANNED."""

    def test_headings_buttons_and_phrasings(self):
        import re
        with open(os.path.join(test_ui.ROOT, "lib", "kiwiserver", "web.py")) as f:
            src = f.read()
        known, out = names(), []
        for name, body in re.findall(r'"([\w.-]+\.html)":\s*"""(.*?)"""', src, re.S) + \
                re.findall(r'TEMPLATES\["([\w.-]+\.html)"\]\s*=\s*"""(.*?)"""', src, re.S):
            if name not in ShortTemplatesTest.DRAWN:
                continue
            text = re.sub(r"\{%.*?%\}|\{\{.*?\}\}|\{#.*?#\}", " ", body, flags=re.S)
            for tag in re.findall(r"<(?:h1|h2|h3|button|summary)[^>]*>([^<]+)<", text):
                if len(words(" ".join(tag.split()), known)) > WORDS:
                    out.append("%s: %s" % (name, " ".join(tag.split())))
            plain = " ".join(re.sub(r"<[^>]+>", " ", text).split())
            out += ["%s: %s" % (name, b) for b in BANNED if re.search(b, plain, re.I)]
        self.assertEqual(out, [])



class DocsWordsTest(unittest.TestCase):
    """The user docs, docs/*.md (not docs/design/): none of the phrasings of BANNED in their text (the owner, 17 Dec 2026:
    short, direct, industry terms; no narration). Fenced code blocks and inline code are not text; a phrasing that a line
    break splits still counts."""
    FENCE = r"^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$"
    CODE = r"(`+)(?:(?!\n[ \t]*\n).)+?(?<!`)\1(?!`)"
    maxDiff = None                                                      # (every file and line on failure)
    # a page written by a tool (apps.md from the modules' summaries) is checked as the others: its words change in
    # kiwi-modules (the cloud's analogy went in 0.196.0, backlog 189)
    GENERATED = {}

    @classmethod
    def text(cls, src):
        """src with its code blocks and code spans blanked out, each line where it was."""
        import re
        blank = lambda m: re.sub(r"[^\n]", " ", m.group(0))             # noqa: E731
        src = re.sub(cls.FENCE, blank, src, flags=re.S | re.M)
        return re.sub(cls.CODE, blank, src, flags=re.S)

    def test_boot_ssh_upgrade_and_switch(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        notes = (root / "CHANGELOG.md").read_text().splitlines()
        self.assertTrue(any(all(word in line for word in ("Boot SSH", "first apply", "Tang", "control node", "unlock.ssh: true", "defaults:"))
                            for line in notes))
        for page in ("security-reference.md", "design/unlock.md"):
            text = " ".join((root / "docs" / page).read_text().lower().split())
            self.assertNotIn("on for every encrypted machine", text)
            self.assertNotIn("on by default for encrypted machines", text)
            self.assertIn("unlock.ssh: true", text)

    def test_no_banned_phrasing_in_the_docs(self):
        import glob
        import re
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
        pages = sorted(glob.glob(os.path.join(here, "*.md")))
        self.assertTrue(pages)
        out = []
        for path in pages:
            with open(path, encoding="utf-8") as f:
                text = f.read()
            tool = self.GENERATED.get(os.path.basename(path))
            if tool:
                self.assertIn("<!-- written by %s" % tool, text)
                continue
            text = self.text(text)
            for b in BANNED:
                for m in re.finditer(b.replace(" ", r"\s+"), text, re.I):
                    out.append("docs/%s:%d: %s" % (os.path.basename(path), text.count("\n", 0, m.start()) + 1,
                                                   " ".join(m.group(0).split())))
        self.assertEqual(sorted(out), [])


class CliWordsTest(unittest.TestCase):
    """kiwi-server's help texts (17 Dec, backlog 185): the same tone rules; an option's help 140 characters at most
    (an action's list of what it does may be longer)."""

    def test_help_texts(self):
        import argparse
        import re
        from kiwiserver import cli

        def helps(p, path):
            for act in p._actions:
                if isinstance(act, argparse._SubParsersAction):
                    for ch in act._choices_actions:
                        yield path + [ch.dest], ch.help
                    for name, sub in act.choices.items():
                        yield from helps(sub, path + [name])
                elif act.help and act.help != argparse.SUPPRESS:
                    yield path + ["/".join(act.option_strings) or act.dest], act.help
        bad = []
        for where, h in helps(cli.build_parser(), []):
            if not isinstance(h, str):
                continue
            why = [b for b in BANNED if re.search(b, h, re.I)]
            if len(h) > TONE_LIMITS["help"] and where[-1].startswith("-"):
                why.append("%d > %d" % (len(h), TONE_LIMITS["help"]))
            if why:
                bad.append("%s: %s %s" % (" ".join(where), why, h))
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
