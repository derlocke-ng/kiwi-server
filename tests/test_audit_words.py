"""The audit log's words (auditwords.py): every sentence the control node writes has a title and a line of its own, short,
and no title is cut from a sentence (the owner, 22 Dec 2026)."""
import ast
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.join(HERE, "..", "lib", "kiwiserver")
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from kiwiserver import timeline, ui  # noqa: E402


def texts(node):
    """The strings an expression can be, with "x" for what is filled in."""
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else []
    if isinstance(node, ast.IfExp):
        return texts(node.body) + texts(node.orelse)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [a + b for a in texts(node.left) for b in texts(node.right)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        given = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        out = []
        for form in texts(node.left):
            kinds, filled = re.findall(r"%[sd]", form), [form]
            for i, kind in enumerate(kinds):
                here = (texts(given[i]) if i < len(given) and isinstance(given[i], (ast.IfExp, ast.Constant, ast.BinOp)) else []) or \
                    ["2" if kind == "%d" else "xx"]
                filled = [f.replace(kind, h.replace("%", ""), 1) for f in filled for h in here]
            out += filled
        return out
    return []


# what stands in the code as a word from elsewhere: the command of `kiwi-server accounts`, an order's end, why a machine goes down
FILLED = ((r"accounts: (XMPP |public )?xx$", [r"accounts: \1" + w for w in (
    "invite", "revoke", "accept", "deny", "create", "link", "delete", "jabber", "desktop", "connect", "member", "update", "disable", "enable", "group")]),
          (r"module source xx$", ["module source added", "module source updated", "module source removed"]),
          (r"(xx's (?:Kiwi Agent|machine agent): xx) xx$", [r"\1 done", r"\1 failed", r"\1 not taken: no answer"]),
          (r"offboarding: xx xx$", ["offboarding: %s Tang keys: papaya" % w for w in ("retry", "skip", "done")]),
          (r"xx goes down: xx( \(xx\))?$", [r"xx goes down: it restarts\1", r"xx goes down: it switches off\1", r"xx goes down: it stops\1"]),
          (r"xx: xx$", ["lime: person not set", "lime: shared, by the account logged in", "lime: nobody's", "lime: anna's"]))


def sentences():
    """[(file:line, sentence)] of every audit(user, "…") and audit_later(user, "…") in the code whose sentence stands there."""
    out = []
    for name in sorted(n for n in os.listdir(LIB) if n.endswith(".py")):
        with open(os.path.join(LIB, name)) as fh:
            tree = ast.parse(fh.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("audit", "audit_later") and len(n.args) > 1:
                for t in texts(n.args[1]):
                    for pattern, to in FILLED:
                        if re.fullmatch(pattern, t):
                            out += [("%s:%d" % (name, n.lineno), re.sub(pattern, x, t)) for x in to]
                            break
                    else:
                        out.append(("%s:%d" % (name, n.lineno), t))
    return out


class AuditWordsTest(unittest.TestCase):
    def test_every_sentence_has_words(self):
        from kiwiserver import auditwords, timeline
        found = sentences()
        self.assertGreater(len(found), 120)
        # the ones put together elsewhere: a netboot node's news, what a refused use of install media was, the watchdog's
        found += [("control.py:_netboot_said", t) for t in (
            "lime holds fig's installer (aa:bb): fig installs itself at its next network boot",
            "fig fetched its installer from lime (aa:bb): it installs itself",
            "lime no longer holds fig's installer (aa:bb): its netboot app restarted, or its time ran out. fig waits for no reinstall: start it again",
            "lime could not take fig's installer (aa:bb): no space. fig waits for no reinstall: start it again once that is fixed",
            "fig's installer (aa:bb) is gone: its time ran out before it started from the network",
            "this control node restarted before lime fetched fig's installer (aa:bb): it is lost and fig waits for no reinstall: start it again")]
        found += [("control.py:_media_refused", t) for t in ("install media used again", "old install media used", "install media used while it ran")]
        found += [("watchdog.py", "sorbet is reachable again, after 12 minutes away. It was rebooted once."),
                  ("control.py", "lime's machine agent: update - failed: no space left")]
        without = []
        for at, text in found:
            if text in timeline.VERBS or text in ("netboot", "update"):
                continue
            w = auditwords.said({"what": text, "hosts": ["papaya"], "name": "anna"})
            if w is None:
                without.append("%s: %s" % (at, text))
                continue
            self.assertLessEqual(len(w["title"]), 40, (at, w))
            self.assertLessEqual(len(w["line"]), 60, (at, w))
            self.assertNotRegex(w["title"] + w["line"], r"[{}…]|\bitself\b.*\bby itself\b", (at, w))
            words = [x for x in re.sub(r"\bxx\b|\bpapaya\b", "", w["title"]).split() if not re.fullmatch(r"[\d.%]+", x)]
            self.assertLessEqual(len(words), 3, (at, w))
        self.assertEqual(without, [])

    def test_a_device_that_asks_to_join(self):
        """The owner, 22 Dec 2026: "asks to manage the network laptop", "asks to manage the network 1 machine", "? (127.0.0.1)"."""
        from kiwiserver import timeline, ui
        log = [{"time": "2026-12-22T10:00:00+01:00", "user": "?", "what": "asks to manage the network", "hosts": ["laptop"], "address": "127.0.0.1"},
               {"time": "2026-12-22T10:01:00+01:00", "user": "?", "what": "asks to manage the network, with a controller invite that was used already",
                "hosts": ["laptop"], "address": "127.0.0.1"}]
        rows = [r for p in ui.audit_log(timeline.merge(log=log))["parts"] if p["kind"] == "group" for r in p["rows"] if "asks" in r["title"]]
        self.assertEqual([r["title"] for r in rows], ["laptop asks to join"] * 2)
        self.assertIn("With a used invite", rows[0]["sub"])
        self.assertIn("From 127.0.0.1", rows[1]["sub"])
        self.assertNotIn("?", rows[1]["sub"])

    def test_what_odd_reads_stays_as_it_is_written(self):
        """The words are for the page: the signed line keeps its sentence, and Control.ODD finds it by it."""
        from kiwiserver import auditwords
        from kiwiserver.control import Control
        have = {t for _at, t in sentences()} | {"disk password refused", "boot key differs", "install media used again", "old install media used",
                                                "install media used while it ran"}
        self.assertEqual([w for w in Control.ODD if w not in have], [])
        self.assertTrue(all(auditwords.said({"what": w, "hosts": ["fig"]}) for w in Control.ODD if not w.startswith(("disk", "boot"))))


class WhichMachineTest(unittest.TestCase):
    def rows(self, state, **more):
        """The Activity rows of one job whose end is not in the log yet (28 Dec 2026: "Loaded a model on · ai: … 1 machine")."""
        log = [dict({"time": "2026-12-28T04:18:54+01:00", "what": "ai-load", "user": "admin", "hosts": ["guava"], "job": "j1",
                     "part": "ai: unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL"}, **more)]
        jobs = [{"id": "j1", "action": log[0]["what"], "hosts": log[0]["hosts"], "state": state, "user": "admin", "started": log[0]["time"]}]
        page = ui.audit_log(timeline.merge(jobs=jobs, log=log))
        return [r for g in page["parts"] for r in g.get("rows") or [] if "guava" in json.dumps(r) or "quince" in json.dumps(r)]

    def test_the_machine_stands_right_after_the_words(self):
        for state, title in (("ok", "Loaded a model on guava"), ("running", "Loading a model on guava")):
            r, = self.rows(state)
            self.assertEqual(r["title"], title)
            self.assertIn("unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL", json.dumps(r))        # which model: said beside it, never lost
        r, = self.rows("ok", what="reboot", part="with self-unlock", hosts=["quince"])
        self.assertEqual(r["title"], "Rebooted quince · with self-unlock")          # (short enough: in the title)


if __name__ == "__main__":
    unittest.main()
