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
            if isinstance(v, str) and len(v) > most and (key, v) not in seen:
                seen.add((key, v))
                out.append((where, key, len(v), v))
        for v in x.values():
            too_long(v, where, out, seen)
    elif isinstance(x, (list, tuple)):
        for v in x:
            too_long(v, where, out, seen)


class ShortTextsTest(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()


class ShortTemplatesTest(unittest.TestCase):
    """The page's own templates that the default look still draws (Add, a phone's QR code, login, first run, logins,
    rebuild, the public status and game pages): no paragraph over 100 characters of words (look.md, Words)."""
    DRAWN = ("add.html", "addone.html", "login.html", "setup.html", "logins.html", "rebuild.html", "status.html", "play.html")

    def test_no_long_paragraph_on_the_pages_people_see(self):
        import re
        from kiwiserver import web
        src = open(web.__file__).read()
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
