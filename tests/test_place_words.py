"""What a person reads on every place of the shared look (docs/design/look.md, Words), in networks as people have them: a
first run with nothing installed, a machine whose install media wait, the drills' whole network. Kiwi shows a place's
JSON as it comes, so a title cut in the middle, a file's name or a program's error reached the owner's phone (22 Dec
2026: "blah, blah, blah, long text, it's a URL. Nobody will read that").

A title and the line under it are two texts, each written for its place. None is cut from a longer one.
"""
import json
import os
import re
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import networks                                                                                             # noqa: E402
import test_kiwiserver as base                                                                              # noqa: E402
import test_ui                                                                                              # noqa: E402
from kiwiserver import ui                                                                                   # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
READ = ("title", "label", "sub", "line", "desc", "text", "said", "error", "info", "tip")         # what a person reads of a place


def settings():
    """Every setting as the network's file names it: backup.restore_test, network.mac, …"""
    out = set()
    for name in os.listdir(os.path.join(ROOT, "modules")):
        path = os.path.join(ROOT, "modules", name, "module.yaml")
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                got = (yaml.safe_load(fh) or {}).get("settings") or []
            out |= {"%s.%s" % (name, s["key"]) for s in got if isinstance(s, dict) and s.get("key")}
    return out


KEYS = settings()
FILE = re.compile(r"(?<![\w.:/])(?:~/|\.{0,2}/)?(?:secrets|etc|var|home|tmp|opt|usr|srv|root|run|kiwi|ram|output)/[\w.*-]+")
RAW = re.compile(r"Traceback|\bErrno\b|\b\w+(?:Error|Exception)\b|does not answer \(|\bexit(?: code| status)? \d|^\w[\w-]*: \w+(?:\.[\w-]+)+: ")


def wrong(key, text, act=False):
    """What is wrong with a text a person reads, or "". `act`: the row is a button, "…" its sign for a question or a form."""
    text = text.strip()
    if key in ("title", "sub", "line", "desc", "said", "error") and text.endswith("…") and not act and " " in text \
            and not re.match(r"[A-Z][a-z]+ing\b", text):              # ("Checking your machines…": under way)
        return "cut"
    if text.startswith("("):
        return "starts with a bracket"
    if key in ("title", "sub", "line") and (text.count("(") != text.count(")") or text.endswith((",", ":", ";", " -"))):
        return "cut in the middle"
    if FILE.search(text) and not (key == "info" and "Mounted at /" in text):       # (a data disk's place, for who looks for it)
        return "names a file: %s" % FILE.search(text).group(0)
    if re.search(r"\b(?:defaults|hosts|node|master|network|unlock)\.[a-z_]+(?:\.[a-z_-]+)+\b|\b(?:node|master|defaults|network)\.[a-z]+_[a-z_]+\b"
                 r"|\bnetwork\.(?:mac|site|address|gateway)\b", text):
        return "names a setting's key"
    for word in re.findall(r"\b[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*\b(?!\.)", text):
        if word in KEYS:
            return "names a setting's key: %s" % word
    if RAW.search(text):
        return "a program's error"
    if key == "info" and len(text) > ui.TEXT_LIMITS["info"]:
        return "longer than an ⓘ, %d" % len(text)
    return ""


JUDGED = re.compile(r"\b(?:waits? for (?:a person|its LUKS|unlock)|manual|not encrypted|no backup|not backed up|none:|depends on|unreachable|"
                    r"critical|lost|locked|unlock(?:s|ed)?|encrypted|met|gap|reinstall|rebuild)\b", re.I)


def of_new(x, new, where, out):
    """What a place says of a machine that was never installed, as if it were there: a judgement of its disk, its backup or its
    state in the words beside its name, or a warning's colour: (where, why, text). Its row may say that it is not installed."""
    if isinstance(x, dict):
        said = " | ".join(x[k] for k in ("title", "sub", "line", "desc", "text", "value", "info", "tip") if isinstance(x.get(k), str))
        if re.search(r"(?<![\w.-])(?:%s)(?![\w.-])" % "|".join(new), said):
            levels = {x.get("level"), x.get("dot"), (x.get("icon") or [None, None])[1] if isinstance(x.get("icon"), (list, tuple)) else None} | \
                {p[1] for p in x.get("pills") or [] if isinstance(p, (list, tuple)) and len(p) > 1}
            if levels & {"bad", "warn", "down"}:
                out.append((where, "a warning's colour", said))
            if JUDGED.search(said) and not re.search(r"\bnot installed|\b(?:once|until) .*\binstalled", said, re.I):
                out.append((where, "judged: %s" % JUDGED.search(said).group(0), said))
        for key, v in x.items():
            if key not in ("acts", "facts", "code"):
                of_new(v, new, where, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            of_new(v, new, where, out)
    return out


def answer_faults(answer):
    """What is wrong with the answer to an action: `said` and `error` are plain text, `said` one sentence, and a code or a
    link to use goes into `shown_once` (each with a title and the code), never into the two."""
    out = []
    said, codes = answer.get("said") or "", [c["code"] for c in answer.get("shown_once") or []]
    for key in ("said", "error"):
        text = answer.get(key) or ""
        if "<" in text or "&amp;" in text or "\n" in text:
            out.append("%s is no plain text: %s" % (key, text))
        if re.search(r"\bhttps?://|PrivateKey|AGE-SECRET-KEY|\b[A-Za-z0-9+/_-]{32,}", text) or any(c in text for c in codes):
            out.append("%s holds a link or a code: %s" % (key, text))
        why = wrong(key, text)
        if why:
            out.append("%s, %s: %s" % (key, why, text))
    if len(said) > 120 or re.search(r"[.!?] [A-Z]", said):
        out.append("said is more than one sentence: %s" % said)
    for c in answer.get("shown_once") or []:
        if not (c.get("title") and c.get("code")):
            out.append("shown_once without its title or code: %s" % c.get("title"))
    return out


def faults(x, where, out):
    """Every text of a place that is no text for a person: (where, key, why, text)."""
    if isinstance(x, dict):
        act = bool(x.get("act") or (x.get("do") and x.get("label")) or (str(x.get("go") or "x")[:1] not in "/x" and x.get("title")))
        for key in READ:
            v = x.get(key)
            why = wrong(key, v, act) if isinstance(v, str) and x.get("kind") != "code" else ""
            if why and (key, v) not in {(k, t) for _w, k, _y, t in out}:
                out.append((where, key, why, v))
        for key, v in x.items():
            if key not in ("acts", "facts", "code"):
                faults(v, where, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            faults(v, where, out)
    return out


class PlacesTest(unittest.TestCase):
    maxDiff = None

    def test_the_guard_finds_what_the_phone_showed(self):
        for key, text in (("title", "After a power cut that stops every…"), ("sub", "(the network needs them) and 6 more are away until it is…"),
                          ("sub", "(unreachable: papaya does not answer (papaya.home, 192.168.1.30))"),
                          ("title", "papaya: node.vpn-client.wireguard_config: file not found: secrets/papaya.home.conf"),
                          ("line", "Its MAC address is not known: set it in its settings (network.mac)"),
                          ("info", "backup.restore_test: weekly restores a snapshot"), ("said", "Traceback (most recent call last)")):
            self.assertTrue(wrong(key, text), text)
        for key, text, act in (("title", "Install firmware updates…", True), ("sub", "cloud.papaya.example", False),
                               ("line", "10.9.3.0/24, exit through sorbet", False), ("title", "kiwiCA.pem", False)):
            self.assertEqual(wrong(key, text, act), "", text)

    def test_every_place_of_the_shared_look(self):
        out = []
        for place, _sides in test_ui.places():
            faults(place, place.get("key") or place.get("title") or "?", out)
        self.assertEqual(["%s %s, %s: %s" % x for x in out], [])


@unittest.skipUnless(base.have("age") and base.have("age-keygen") and base._have_web(), "age, fastapi or uvicorn not installed")
class NetworksTest(unittest.TestCase):
    """The places as a controller gets them, wherever a person comes to by their buttons."""
    maxDiff = None

    def read(self, net, least, new=()):
        """Every place of a network, read as a person does. `new`: its machines that were never installed."""
        left, whole = [], ui.info_of

        def info_of(*parts):
            said = whole(*parts)
            for x in parts:
                for one in re.split(r"(?<=[.?!])\s+(?=[A-Z“])", str(x or "").strip().removeprefix("→ ")):
                    if one.strip(". ").lower() not in said.lower():
                        left.append(one)
            return said
        with mock.patch.object(ui, "info_of", info_of):
            places = net.places()
        out = []
        for path, answer in places.items():
            faults({k: v for k, v in answer.items() if k != "acts"}, path, out)
            out += [(path, "answer", "", x) for x in answer_faults(answer)]
            for act in (answer.get("acts") or {}).values():         # (each filter of the audit log added its own to the address)
                names = [x.partition("=")[0] for x in ((act or {}).get("href") or "").partition("?")[2].partition("#")[0].split("&") if x]
                out += [(path, "act", "a parameter twice", act["href"])] if len(set(names)) < len(names) else []
            if new and not path.startswith("/activity"):            # (the log says what was done, with each name)
                out += [(path, "of a machine not installed", why, said) for _w, why, said in of_new(answer["place"], new, path, [])]
        self.assertGreater(len(places), least)
        self.assertEqual(["%s %s, %s: %s" % x for x in out], [])
        self.assertEqual([x for x in dict.fromkeys(left) if x not in self.whole_elsewhere()], [])         # (no ⓘ lost a sentence)

    @staticmethod
    def whole_elsewhere():
        """The sentences of the apps' and roles' descriptions: each has its page (the link beside the ⓘ) that says all of them."""
        out = set()
        for folder in ("modules", "roles"):
            for name in os.listdir(os.path.join(ROOT, folder)):
                path = os.path.join(ROOT, folder, name, folder[:-1] + ".yaml")
                if os.path.isfile(path):
                    with open(path, encoding="utf-8") as fh:
                        got = yaml.safe_load(fh) or {}
                    said = " ".join(str(got.get("description") or (got.get("module") or {}).get("description") or "").split())
                    out |= set(re.split(r"(?<=[.?!])\s+(?=[A-Z“])", said))
        return out

    def test_a_first_run_with_nothing_installed(self):
        with networks.first_run() as net:
            self.read(net, 20, ("papaya", "sorbet"))

    def test_a_master_that_is_installed_and_a_machine_that_is_not(self):
        with networks.master_only() as net:
            self.read(net, 20, ("papaya",))
            machines = next(p for p in net.json("/unlock")["place"]["parts"] if p.get("title") == "Each machine")
            self.assertEqual([(r["title"], r["sub"], bool(r.get("switch"))) for r in machines["rows"]],
                             [("papaya", "Not installed yet", False), ("sorbet", "Once papaya is installed", False)])

    def test_a_machine_whose_install_media_wait(self):
        with networks.media_made() as net:
            self.read(net, 20, ("papaya", "sorbet"))

    def test_a_machine_that_was_never_installed_is_no_fault(self):
        """It waits for its install media: said so, with the button that leads there and without a warning colour."""
        def levels(x):
            if isinstance(x, dict):
                return {x.get("level"), x.get("dot")} | {v for y in x.values() for v in levels(y)} | \
                    {p[1] for p in x.get("pills") or [] if isinstance(p, (list, tuple))}
            return {v for y in x for v in levels(y)} if isinstance(x, (list, tuple)) else set()
        with networks.media_made() as net:
            for name, says, button in (("sorbet", "Waits for its install media", "Install media"),
                                       ("papaya", "The master comes first", "sorbet")):
                got = net.json("/hosts/%s" % name)["place"]
                row = got["parts"][0]["rows"][0]
                self.assertEqual((row["title"], row["sub"], row["buttons"][0]["label"]), ("Not installed", says, button))
                self.assertEqual((got["hero"]["pill"], got["hero"]["chips"]), (["Not installed", "new"], []))
                self.assertFalse(levels(got["parts"]) & {"bad", "warn", "down"}, name)
            home, body = net.json("/")["place"], net.html("/")
            self.assertFalse(levels(home["parts"]) & {"bad", "down"})
            self.assertEqual({b["state"] for b in net.json("/api/home")["map"]["boxes"]}, {"new"})       # (the network map: no red dot)
            for text in (json.dumps(home), body, net.html("/hosts/papaya")):
                self.assertNotRegex(text, "Unreachable|Check power|Recovery…")
            self.assertNotIn("The master comes first", net.html("/hosts/papaya"))          # (the page has the card Next step)
            # nothing is a gap or proven where nothing is installed
            said = {c["title"]: c for p in net.json("/compliance")["place"]["parts"] for c in p.get("rows") or []}
            for title in ("Full backups", "Offsite copy", "Restore tested", "Disks encrypted", "Update windows"):
                self.assertEqual(said[title]["pills"], [["no evidence", "dim"]], title)
                self.assertTrue(said[title]["sub"].startswith("Not installed yet: papaya"), said[title]["sub"])
            ready = next(p for p in net.json("/recovery")["place"]["parts"] if p.get("title") == "Readiness")
            self.assertEqual([(r["title"], r["sub"]) for r in ready["rows"] if "papaya" in r["title"] + r["sub"] or "sorbet" in r["title"] + r["sub"]],
                             [("Not installed yet", "papaya and sorbet"), ("Backup not planned", "papaya")])     # (its settings, before its install)
            self.assertEqual([(r["title"], r["sub"]) for p in net.json("/unlock")["place"]["parts"] for r in p.get("rows") or []],
                             [("After a restart", "No machine is installed yet"), ("Pause automatic unlock", "Automatic machines unlock after every restart"),
                              ("papaya", "Not installed yet"), ("sorbet", "Not installed yet")])
            self.assertEqual({b["cap"] for b in net.json("/api/home")["map"]["boxes"]}, {"not installed"})
            self.assertIn("not installed", next(p for p in home["parts"] if p.get("name") == "picture")["desc"])

    def test_what_an_action_answers(self):
        """One sentence that says what happened, or why it did not; the code or link it made beside it, as `shown_once`."""
        with networks.first_run() as net:
            net.control.fleet_info(fresh=True)
            for path, fields, says, codes in (
                    ("/controllers/invite", {}, "invite", 1),
                    ("/controllers/remove", {"name": "nobody"}, "", 0),
                    ("/controllers/password", {"old": "x", "new": "a", "again": "b"}, "", 0),
                    ("/devices/computer-add", {"name": "anna-laptop"}, "", 0),          # (no control page address yet)
                    ("/devices/add", {"name": "anna-phone"}, "anna-phone", 1),
                    ("/devices/remove", {"name": "anna-phone"}, "anna-phone is off the VPN: its WireGuard config no longer connects.", 0),
                    ("/devices/computer-restart", {"name": "nobody"}, "", 0),
                    ("/run", {"action": "backup"}, "", 0),
                    ("/run-many", {"action": "desk-restart", "desk": ["anna-laptop", "nobody"]}, "", 0)):
                answer = net.post(path, **fields)
                self.assertEqual(answer_faults(answer), [], path)
                self.assertTrue(answer.get("said") or answer.get("error"), "%s says nothing: %s" % (path, sorted(answer)))
                self.assertIn(says, answer.get("said") or "", path)
                self.assertEqual(len(answer.get("shown_once") or []), codes, path)

    def test_the_drills_network(self):
        with networks.full() as net:
            self.read(net, 40)


if __name__ == "__main__":
    unittest.main()
