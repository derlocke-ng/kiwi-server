"""Words, codes or buttons on the control page and in Kiwi, never a command to type (the owner, 7 Dec 2026; backlog 100).
Two leftovers of Linked networks: a linked network whose link file brought no CA said "link it again (kiwi-server link)"
beside *CA certificate*, and a Save said "Saved. Now apply the master" with no button. Now the CA row says it in words
with the way there (*Their link file…*, to *Link a network* on the same place), and Saved names the machines that take
it with their Apply beside it, as Link network does since #754. The command line keeps its own text. Then every place
the page and Kiwi draw (tests/test_ui.py places()) is swept for a command.

Backlog 105: what a command the control node runs says when it fails reached the page as it was, the command it named
too (access, the move's preview, disks, Apply over IP address …). Now an error that names a command says it in words
for the apps as well (util.Worded, NamedError's page): the control node runs its commands as an app, so they say those;
the page reads their last line through util.failed, which leaves a command out only where no words are there yet (an
older kiwi-server). Every such error of the library has its words, or its reason to stay the command line's alone
(CLI_ONLY); each is made to happen here, and one of them goes through every command the page runs."""
import ast
import builtins
import contextlib
import html as htmlmod
import importlib
import io
import itertools
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from kiwi_test import own_network

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "drills"))

import test_api_link as link  # noqa: E402
import test_ui  # noqa: E402
from test_kiwiserver import StoreBase, _have_web, have, serve_app  # noqa: E402
from kiwiserver import cli, controlsync, fleettext  # noqa: E402
from kiwiserver import control as controlmod  # noqa: E402
from kiwiserver import federation as fedmod  # noqa: E402
from kiwiserver import jobsummary, ui, uihtml, util  # noqa: E402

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
        node = types.SimpleNamespace(fleet_info=lambda: {"domain": "home"}, federation=lambda: {"kiwi2": {"domain": "internal"}},
                                     _links_refused={})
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
                (["sorbet"], "sorbet: at next apply", [("Apply", "apply:sorbet")]),
                (["sorbet", "papaya", "quince"], "sorbet, papaya and quince: at next apply",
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
                  "Auto-update kiwi-server", "Passwordless sudo on every target; must not be root",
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
        StoreBase.setUp(self)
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
        if not self.cookie:         # (made once: a second /setup on a network that is there is a login page)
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
            self.assertEqual((status, where.split("&answer=")[0]), (303, "/federation?saved=1"))
            body = self.page(where)[1]
            said = body[body.rindex("<section", 0, body.index(">Saved<")):]
            said = said[:said.index("</section>")]
            self.assertIn("%s and %s: at next apply" % (master, node), said)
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
        self.assertIn("Not a link file", body)
        self.assertNotIn("kiwi-server link", body)
        self.linked()
        body = self.page("/federation", {"csrf": self.csrf(), "share.kiwi2": "", "from.kiwi2": "10.99.0.0/24"})[1]
        self.assertIn("is not in its VPN subnet", body)
        self.assertNotIn("federation.yaml", body)
        self.assertNotIn(self.c.fleet_dir, body)


# ---- every error that names a command: words for the page and Kiwi (backlog 105) ----------------------------------
LIB = os.path.join(ROOT, "lib", "kiwiserver")

# the errors that stay the command line's alone, and why: (file, a phrase of the message): the reason
USAGE = "how the command is typed: the apps give every argument themselves"
TERMINAL = "the terminal's own first run: the apps give its answers as a file"
SYNC = ("a controller's sync with the control node or with a synced folder, on a computer: the control node never runs "
        "it (Kiwi Server decides by its name or says it itself)")
FRONT = "which network a command typed in a terminal means, its help: the apps always name the fleet file"
CLI_ONLY = {
    ("cli.py", "kiwi-server desktop add|install|list|remove NETWORK"): USAGE,
    ("cli.py", "the first-run setup needs a terminal"): TERMINAL,
    ("cli.py", "Nothing changed. Run sudo kiwi-client-agent leave on the desktop"): USAGE,        # (desktop remove --ssh)
    ("cli.py", "stopped. Nothing was written; kiwi-server init starts again"): TERMINAL,
    ("cli.py", "--address, --set-up and --install-again are about one machine"): USAGE,
    ("cli.py", "needs the fleet file: kiwi-server sources NETWORK"): USAGE,
    ("cli.py", "kiwi-server vps rescue <network> <machine> --name on|off"): USAGE,
    ("cli.py", "which server snapshot? kiwi-server vps revert"): USAGE,
    ("cli.py", "which server? kiwi-server vps"): USAGE,
    ("cli.py", "which machine? kiwi-server secrets show"): USAGE,
    ("cli.py", "give the recovery key: kiwi-server secrets copy-key"): USAGE,
    ("cli.py", "kiwi-server secrets add <network> <name>"): USAGE,
    ("cli.py", "kiwi-server secrets remove <network> <name>"): USAGE,
    ("cli.py", "which machine? kiwi-server apply <network>"): USAGE,
    ("cli.py", "which machine? kiwi-server adopt"): USAGE,
    ("cli.py", "what? kiwi-server desktop set"): USAGE,
    ("cli.py", "KEY=VALUE goes with set: kiwi-server desktop set"): USAGE,
    ("cli.py", "which desktop? kiwi-server desktop"): USAGE,
    ("cli.py", "--lan goes with --new: kiwi-server access"): USAGE,
    ("cli.py", "which device? kiwi-server device %s"): USAGE,
    ("cli.py", "which device? kiwi-server device seen"): USAGE,
    ("cli.py", "which controller? kiwi-server control"): USAGE,
    ("cli.py", "which action? kiwi-server control run"): USAGE,
    ("cli.py", "which incident? kiwi-server control ack"): USAGE,
    ("cli.py", "kiwi-server control order NETWORK MACHINE"): USAGE,
    ("cli.py", "which SSH key? kiwi-server sshca"): USAGE,
    ("cli.py", "which Tang server? kiwi-server rotate"): USAGE,
    ("cli.py", "which master? kiwi-server rotate"): USAGE,
    ("cli.py", "which app? kiwi-server backups"): USAGE,
    ("controlsync.py", "changed on both sides since the last sync"): SYNC,
    ("front.py", "which network? This computer knows"): FRONT,
    ("front.py", "which network? Name its fleet file"): FRONT,
    ("front.py", "which network? kiwi-server network use"): FRONT,
    ("front.py", "which network? The default"): FRONT,
    ("front.py", "kiwi-server secrets %s wants a yes at a terminal"): FRONT,
    ("front.py", "kiwi-server help all lists them"): FRONT,
}


def _is_worded(call):
    """util.Worded(…), or an error with its page text (NamedError(…, page=…))."""
    f = call.func
    return (f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")) == "Worded" or \
        any(k.arg == "page" for k in call.keywords)


def _page_arg(call):
    """The node of a worded call's page text."""
    kw = [k.value for k in call.keywords if k.arg == "page"]
    return kw[0] if kw else call.args[1]


def library():
    """(file, module name, source, tree) of every module of the library, targets/ included."""
    for path in sorted(itertools.chain(*(
            [os.path.join(d, f) for f in fs if f.endswith(".py")] for d, _s, fs in os.walk(LIB) if "__pycache__" not in d))):
        rel = os.path.relpath(path, LIB)
        src = util.read_text(path)
        yield rel, "kiwiserver." + rel[:-3].replace(os.sep, ".").removesuffix(".__init__"), src, ast.parse(src)


def said_outside_words(node, out):
    """The texts of an error's message that are said as they are in the apps too: not inside a worded call (its message
    is the command line's), not the command line's half of util.do(app, terminal)."""
    if isinstance(node, ast.Call) and _is_worded(node):
        return out
    if isinstance(node, ast.Call) and len(node.args) == 2 and \
            (getattr(node.func, "attr", None) or getattr(node.func, "id", None)) == "do":
        return said_outside_words(node.args[0], out)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        out.append(node.value)
    for child in ast.iter_child_nodes(node):
        said_outside_words(child, out)
    return out


def errors_naming_a_command():
    """[(file, line, its message's text)]: every raise whose message, as an app reads it, still names a command."""
    found = []
    for rel, _mod, _src, tree in library():
        for node in ast.walk(tree):
            if isinstance(node, ast.Raise) and node.exc is not None:
                text = "".join(said_outside_words(node.exc, []))
                if COMMAND.search(text):
                    found.append((rel, node.lineno, text))
    return found


def worded_calls():
    """[(file, module name, function node or None, call node)]: every error with words of the library."""
    out = []
    for rel, mod, _src, tree in library():
        functions = [f for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for call in ast.walk(tree):
            if isinstance(call, ast.Call) and _is_worded(call) and \
                    (getattr(call.func, "attr", None) or getattr(call.func, "id", None)) in ("Worded", "NamedError"):
                inner = [f for f in functions if f.lineno <= call.lineno <= f.end_lineno]
                out.append((rel, mod, max(inner, key=lambda f: f.lineno) if inner else None, call))
    return out


class _Any:
    """What an error's message takes from where it is raised (a machine, its name, a path, a number, a list), made up:
    the error is made as its raise makes it."""
    def __getattr__(self, k):
        if k.startswith("__"):
            raise AttributeError(k)
        return self

    def __getitem__(self, k):
        return self

    def __call__(self, *a, **kw):
        return self

    def __str__(self):
        return "papaya"

    def __repr__(self):
        return "'papaya'"

    def __fspath__(self):
        return "/home/anna/kiwi/fleet.yaml"

    def __int__(self):
        return 3
    __index__ = __int__

    def __float__(self):
        return 3.0

    def __floordiv__(self, o):
        return 3
    __truediv__ = __mul__ = __sub__ = __add__ = __mod__ = __floordiv__

    def __radd__(self, o):
        return o + "papaya" if isinstance(o, str) else 3

    def __len__(self):
        return 1

    def __iter__(self):
        return iter(["papaya"])

    def __bool__(self):
        return True

    def __contains__(self, x):
        return False


ANY = _Any()


def made(rel, mod, fn, call, app):
    """The error a worded call makes, as its raise makes it, read in an app (`app`) or in a terminal."""
    module = importlib.import_module(mod)
    mine = set()
    if fn is not None:
        a = fn.args
        mine = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs + [y for y in (a.vararg, a.kwarg) if y]}
        mine |= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    where = dict(vars(module))
    for n in ast.walk(call):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and (
                n.id in mine or (n.id not in where and not hasattr(builtins, n.id))):
            where[n.id] = ANY
    code = compile(ast.Expression(call), "%s:%d" % (rel, call.lineno), "eval")
    env = {k: v for k, v in os.environ.items() if k not in ("KIWI_FROM_APP", "KIWI_CONTROL_HOST")}
    with mock.patch.dict(os.environ, dict(env, **({"KIWI_FROM_APP": "1"} if app else {})), clear=True):
        return eval(code, where)


def forced():
    """{file:line: (in a terminal, in an app)}: every error with words, made both ways."""
    return {"%s:%d" % (rel, call.lineno): (made(rel, mod, fn, call, False), made(rel, mod, fn, call, True))
            for rel, mod, fn, call in worded_calls()}


# a stand-in for kiwi-server: it fails with the error it is given (STANDIN_CLI, STANDIN_PAGE, STANDIN_NAME) as kiwi-server
# says one (util.error): in the apps' words when it runs as an app's (the control node runs it so), its name when asked;
# without STANDIN_PAGE as an older kiwi-server said it, the command in it
STANDIN = ("import os, sys\nsys.path.insert(0, %r)\nfrom kiwiserver import util\n"
           "cli, page, name = (os.environ.get('STANDIN_' + k) or None for k in ('CLI', 'PAGE', 'NAME'))\n"
           "e = util.Worded(cli, page, name) if page else util.NamedError(name, cli)\n"
           "print('kiwi-server ran', *sys.argv[1:3])\nutil.error(e)\nsys.exit(1)\n" % os.path.join(ROOT, "lib"))


class EveryErrorInWordsTest(unittest.TestCase):
    def test_an_error_that_names_a_command_has_words_or_a_reason(self):
        found = errors_naming_a_command()
        loose = ["%s:%d: %s" % (rel, line, text) for rel, line, text in found
                 if not any(f == os.path.basename(rel) and phrase in text for f, phrase in CLI_ONLY)]
        self.assertEqual(loose, [], "an error that names a command: give it the apps' words (util.Worded, NamedError's "
                                    "page), or its reason in CLI_ONLY")
        stale = [k for k in CLI_ONLY if not any(os.path.basename(rel) == k[0] and k[1] in text for rel, _l, text in found)]
        self.assertEqual(stale, [], "a reason for an error that has words now, or is gone")
        self.assertIn(("cli.py", "--lan goes with --new: kiwi-server access"), CLI_ONLY)        # (the scan finds them)

    def test_the_words_name_no_command_and_the_terminal_keeps_its_own(self):
        both = forced()
        self.assertGreater(len(both), 50)
        for where, (terminal, app) in both.items():
            self.assertIsInstance(app, util.NamedError, where)
            self.assertTrue(app.page, where)
            self.assertIsNone(COMMAND.search(app.page), "%s: %s" % (where, app.page))
            self.assertEqual(str(app), app.page, where)                   # read in an app: its words
            self.assertEqual(str(terminal), terminal.cli, where)          # in a terminal: as it was
            self.assertNotIn("\n", app.page, where)
        for shared in (util.STORE_CLOSED, util.NO_STORE, cli_not_joined()):
            self.assertIsNone(COMMAND.search(shared), shared)

    def test_each_one_reaches_the_page_in_words(self):
        """Every error with words as kiwi-server says it to an app (util.error), read as the control node reads it."""
        for where, (_t, app) in forced().items():
            err = io.StringIO()
            with contextlib.redirect_stderr(err), mock.patch.dict(os.environ, {"KIWI_FROM_APP": "1", util.NAMES_ASKED: "1"}):
                util.error(app)
            got = util.failed(err.getvalue(), "?")
            self.assertEqual((str(got), got.name), (app.page[:300], app.name), where)

    def test_an_older_kiwi_server_loses_the_command_and_keeps_the_rest(self):
        got = util.failed("ran\nerror: papaya: its name papaya.home resolves on the VPN only, and no other address of it is on "
                          "record here. The first time: kiwi-server next ~/kiwi/fleet.yaml papaya finds it\n", "?")
        self.assertEqual(str(got), "papaya: its name papaya.home resolves on the VPN only, and no other address of it is on "
                                   "record here. The first time")
        self.assertIsNone(got.name)
        self.assertEqual(str(util.failed("", "the preview could not be made")), "the preview could not be made")
        self.assertEqual(str(util.failed("error: kiwi-server move <network> <app> <from> <to>\n", "no answer")), "no answer")
        # a name kept apart from the words (KIWI_NAMES=1)
        got = util.failed("error: lost-phone is still on sorbet-b: Remove again takes it off there\nkiwi-error: vpn-place-kept\n", "?")
        self.assertEqual((str(got), got.name), ("lost-phone is still on sorbet-b: Remove again takes it off there", "vpn-place-kept"))
        # the program's own name is no command
        self.assertEqual(util.without_command("this needs kiwi-server 2.300.0 or newer"), "this needs kiwi-server 2.300.0 or newer")
        self.assertEqual(util.without_command("passwordless sudo on every target"), "passwordless sudo on every target")


def cli_not_joined():
    from kiwiserver import cli
    return cli.NOT_JOINED % "the desktops report to the control node"


def pick(both, phrase, alone=False):
    """(command line's, apps', name) of the error with words whose command line's message has `phrase` (as made: its
    machine papaya). `alone`: none has, the command line's alone: (`phrase` itself, None, None)."""
    for _where, (terminal, app) in sorted(both.items()):
        if phrase in terminal.cli:
            return terminal.cli, app.page, app.name
    if alone:
        return phrase, None, None
    raise AssertionError("no error says %r" % phrase)


class EveryCommandThePageRunsTest(unittest.TestCase):
    """Each command the page and Kiwi run fails with an error as kiwi-server says it (a stand-in): what they show is in
    words, never with a command; one with words shows those."""

    @classmethod
    def setUpClass(cls):
        cls.both = forced()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-page-words-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        own_network(self)
        util.write_text(os.path.join(self.tmp, "fleet.yaml"), "defaults: {}\nhosts: {}\n", 0o600)
        # a page served anywhere: the control node's own word for it is not there, the commands are run as an app's still
        self.enterContext(mock.patch.dict(os.environ, {}))
        for k in ("KIWI_FROM_APP", "KIWI_CONTROL_HOST", util.NAMES_ASKED, "STANDIN_CLI", "STANDIN_PAGE", "STANDIN_NAME"):
            os.environ.pop(k, None)
        self.c = controlmod.Control(os.path.join(self.tmp, "fleet.yaml"), kiwi_cmd=[sys.executable, "-c", STANDIN],
                                    run_dir=os.path.join(self.tmp, "ram"))
        for name, value in (("locked", lambda: False), ("save_fleet", lambda *a, **kw: None), ("audit", lambda *a, **kw: None),
                            ("_pushed", lambda: True), ("devices", lambda: {"lost-phone": {}}),
                            ("_client_keys", lambda: {"annas-laptop": "x"}), ("fleet_info", lambda *a, **kw: {})):
            self.enterContext(mock.patch.object(self.c, name, value))

    def fails_with(self, cli, page=None, name=None):
        os.environ.update(STANDIN_CLI=cli, STANDIN_PAGE=page or "", STANDIN_NAME=name or "")

    def said(self, do):
        """What the page shows of a command that failed: the error raised, or the {error} answered."""
        try:
            got = do()
        except util.KiwiError as e:
            return str(e)
        if isinstance(got, tuple):          # (sources: (it worked, what it said))
            self.assertFalse(got[0])
            return str(got[1])
        return got["error"]

    def test_every_command_says_it_in_words(self):
        c = self.c
        commands = [
            # (the command line's alone, as an older kiwi-server says any: the command is left out, the rest stays)
            ("access", c.access, "--lan goes with --new: kiwi-server access NETWORK <name> --new --lan 192.168.20.0/24 <what…>"),
            ("preview", lambda: c.move_plan("cloud", "papaya", "quince"), "has a warm standby for several machines"),
            ("disks", lambda: c.disks("papaya"), "the secret store is closed: kiwi-server secrets open "),
            ("onion", c.onion, "onion.services.papaya.round is a whole number"),
            ("accounts", lambda: c.accounts("list"), "this network has no secret store: kiwi-server secrets init"),
            ("sshca", lambda: c.sshca_do("sign", "x"), "which SSH key? kiwi-server sshca NETWORK sign ~/.ssh/id_ed25519.pub"),
            ("backups", lambda: c.snapshots("papaya"), "kiwi-stack exited with"),
            ("logins", lambda: c.logins("papaya"), "sudo there wants a password"),
            ("inspect", lambda: c.inspect("papaya"), "no Ignition config: butane is needed"),
            ("boot key", lambda: c.boot_key("papaya"), "shows an SSH host key that is not on record"),
            ("server snapshots", lambda: c._vps_snapshots("papaya"), "not logged in to netcup"),
            ("link file", c.federation_card, "not a link file (kiwi-server link"),
            ("sources", lambda: c.sources_run(["add", "x"]), "sources add needs the fleet file: kiwi-server sources NETWORK add"),
            ("checks", c.compliance_checks, "kiwi-server secrets open papaya first"),
            ("problems", c._problems, "its name papaya resolves on the VPN only"),
            ("desktop remove", lambda: c.remove_computer("annas-laptop"), "no desktop called papaya (kiwi-server desktop list"),
            ("device remove", lambda: c.remove_device("lost-phone"), "is still on papaya: kiwi-server device remove"),
            ("router", lambda: c._kiwi_or_say(["router", "x"], "not done"), "which machine? kiwi-server apply <network> <machine...>"),
        ]
        for what, do, phrase in commands:
            with self.subTest(what):
                cli, page, name = pick(self.both, phrase, alone=True)
                self.fails_with(cli, page, name)
                shown = self.said(do)
                self.assertIsNone(COMMAND.search(shown), "%s: %s" % (what, shown))
                self.assertNotIn("kiwi-server ran", shown)
                if page:
                    self.assertIn(page[:60], shown, what)
                else:
                    self.assertEqual(shown, util.without_command(cli), what)
        # the commands left: their words come from kiwi-server itself, as an app's (and asked for names where the page
        # decides by one: Remove again)
        self.assertEqual(self.c._env()["KIWI_FROM_APP"], "1")
        self.assertEqual(self.c._app_env()["KIWI_FROM_APP"], "1")
        self.assertNotIn(util.NAMES_ASKED, self.c._env())

    def test_a_device_a_master_kept_is_said_with_its_name(self):
        cli, page, name = pick(self.both, "is still on papaya: kiwi-server device remove")
        self.fails_with(cli, page, name)
        with self.assertRaises(util.KiwiError) as e:
            self.c.remove_device("lost-phone")
        self.assertEqual((util.error_name(e.exception), str(e.exception)),
                         ("vpn-place-kept", "papaya is still on papaya: Remove again takes it off there"))

    def test_a_machine_that_still_takes_a_removed_device_is_said(self):
        """The page said "no longer connects" also while a standby master had not heard of it."""
        self.fails_with("", "", "")
        done = mock.Mock(returncode=0, stdout="", stderr="kiwi-note: x\nwarning: gateb does not answer: it accepts the WireGuard key of "
                                                         "lost-phone until its next update, which takes it out\n")
        with mock.patch("subprocess.run", return_value=done):
            self.assertEqual(self.c.remove_device("lost-phone"), "gateb does not answer: it accepts the WireGuard key of lost-phone until "
                                                                 "its next update, which takes it out.")
            done.stderr = ""
            self.assertEqual(self.c.remove_device("lost-phone"), "")

    def test_apply_over_ip_address_says_it_in_words(self):
        """A job's one line about a machine (jobsummary): the reason in words, the log keeps what it said."""
        cli, page, _n = pick(self.both, "its name papaya resolves on the VPN only")
        for line in ("error: " + cli, "error: " + page):
            got = jobsummary.summarize(["papaya"], ["papaya: sending the role script", line], "failed")
            step = got["steps"][0]
            self.assertEqual(step["state"], "failed")
            self.assertIsNone(COMMAND.search(step["error"]), step["error"])
            self.assertIsNone(COMMAND.search(got["stopped"]), got["stopped"])
            self.assertTrue(step["error"].startswith("its name papaya resolves on the VPN only"), step["error"])      # (its row has its name)
        self.assertIn("Apply over IP address", page)


@unittest.skipUnless(have("age") and have("age-keygen") and have("openssl") and _have_web(),
                     "age, openssl, fastapi or uvicorn not installed")
class RemoveAgainTest(StoreBase):
    """A device a master kept (it did not answer): the page says so in words, with *Remove again* beside it; Kiwi gets
    the same words."""
    setUp = LinkedNetworksPageWordsTest.setUp
    page = link.TestLinkApi.page
    call = link.TestLinkApi.call
    network = link.TestLinkApi.network

    def test_remove_again_beside_the_words(self):
        self.network()
        cli = ("lost-phone is still on sorbet-b (it did not answer): kiwi-server device remove ~/kiwi/fleet.yaml lost-phone "
               "again takes it off there")
        words = "lost-phone is still on sorbet-b (it did not answer): Remove again takes it off there"
        self.enterContext(mock.patch.dict(os.environ, {"STANDIN_CLI": cli, "STANDIN_PAGE": words, "STANDIN_NAME": "vpn-place-kept"}))
        self.enterContext(mock.patch.object(self.c, "kiwi", [sys.executable, "-c", STANDIN]))
        self.enterContext(mock.patch.object(self.c, "devices", lambda: {"lost-phone": {}}))
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.page("/devices")[1]).group(1)
        status, body, _c = self.page("/devices/remove", {"csrf": csrf, "name": "lost-phone"})
        self.assertEqual(status, 200, body)
        self.assertIn('<p class="banner bad" role="alert">%s</p>' % htmlmod.escape(words), body)
        self.assertRegex(body, r'<form class="inline" method="post" action="/devices/remove"><input type="hidden" name="csrf" '
                               r'value="[^"]+"><input type="hidden" name="name" value="lost-phone"><button class="primary">'
                               r'Remove again</button></form>')
        self.assertNotIn("kiwi-server device", body)
        # another error: said, and no Remove again
        os.environ.update(STANDIN_CLI="the master did not answer", STANDIN_PAGE="", STANDIN_NAME="")
        body = self.page("/devices/remove", {"csrf": csrf, "name": "lost-phone"})[1]
        self.assertIn("The master did not answer", body)
        self.assertNotIn("Remove again", body)
        # Kiwi: the same words
        os.environ.update(STANDIN_CLI=cli, STANDIN_PAGE=words, STANDIN_NAME="vpn-place-kept")
        st, out, _h = self.call("DELETE", "/api/devices/lost-phone")
        self.assertEqual((st, out), (400, {"error": words}))


    def test_a_removed_desktop_that_one_master_still_has_is_said_with_remove_again(self):
        """Backlog 646: only the command's own log said it. The page said "removed", the app nothing."""
        self.network()
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        util.write_text(os.path.join(d, "annas-laptop@sorbet-b.conf"), "[Interface]\n", 0o600)
        self.enterContext(mock.patch.dict(os.environ, {"STANDIN_CLI": "", "STANDIN_PAGE": "", "STANDIN_NAME": "vpn-place-kept"}))
        self.enterContext(mock.patch.object(self.c, "kiwi", [sys.executable, "-c", STANDIN.replace("sys.exit(1)", "sys.exit(0 if 'client' in sys.argv else 1)")]))
        self.enterContext(mock.patch.object(self.c, "_client_keys", lambda: {"annas-laptop": {"public": "x"}}))
        self.enterContext(mock.patch.object(self.c, "save_fleet", lambda *a, **k: None))
        words = "Removed, but annas-laptop is still on the VPN of sorbet-b. Remove again takes it off there"
        self.assertEqual(self.c.remove_computer("annas-laptop"), words)
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.page("/devices")[1]).group(1)
        body = self.page("/desktops/annas-laptop/remove", {"csrf": csrf})[1]
        self.assertIn('<p class="banner bad" role="alert">%s</p>' % htmlmod.escape(words), body)
        self.assertRegex(body, r'name="name" value="annas-laptop"><button class="primary">Remove again</button>')
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {"annas-laptop": {}}), 0o600)
        with mock.patch.object(controlsync, "desktop_remove_api", lambda *_a, **_k: {"removed": "annas-laptop", "desktops": [], "still": words}), \
                mock.patch.object(controlsync, "on_node", lambda _d, _f, call, said: said(call())), \
                mock.patch.object(cli, "to_control_node", lambda _d: True), mock.patch.dict(os.environ, {util.NAMES_ASKED: "1"}), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["desktop", "remove", path, "annas-laptop"]), 0, err.getvalue())
        self.assertIn("warning: %s: kiwi-server device remove " % words, err.getvalue())
        self.assertIn("kiwi-note: vpn-place-kept", err.getvalue())

    def test_remove_again_after_the_other_master_is_back(self):
        """The first master's file was gone, so Remove again said there was no such device, and its key stayed on the second one."""
        self.network()
        d = os.path.join(self.c.fleet_dir, "secrets", "devices")
        os.makedirs(d, exist_ok=True)
        util.write_text(os.path.join(d, "lost-phone@sorbet-b.conf"), "[Interface]\n", 0o600)
        ran, real = [], subprocess.run

        def run(cmd, *a, **k):
            if "enroll" not in cmd:
                return real(cmd, *a, **k)
            ran.append(cmd[-3:])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        self.enterContext(mock.patch.object(self.c, "save_fleet", lambda *a, **k: None))
        self.assertEqual((self.c.left_on("lost-phone"), self.c.left_on("lost"), self.c.left_on("../x")), (["sorbet-b"], [], []))
        with mock.patch("kiwiserver.control.subprocess.run", run):
            got = self.call("DELETE", "/api/devices/lost-phone")
            self.assertEqual(got[0], 200, got)
            self.assertEqual(ran, [[self.c.fleet_path, "lost-phone", "--remove"]])
            self.assertEqual(self.call("DELETE", "/api/devices/lost")[0], 404)          # (never a part of a name)
            self.assertEqual(len(ran), 1)


class TestJobReasonNeverEmpty(unittest.TestCase):
    def test_a_reason_that_was_only_a_command_still_says_something(self):
        """A job's one-line reason loses a command it names (the page's words); a line that was nothing but a command
        says where to look instead of leaving the row as "failed" with nothing after it (review of #762)."""
        from kiwiserver import jobsummary
        self.assertEqual(jobsummary._one_line("kiwi-server apply fleet.yaml sorbet"), "its log says why")
        self.assertEqual(jobsummary._one_line(""), "")
        self.assertEqual(jobsummary._one_line("sorbet did not answer"), "sorbet did not answer")


if __name__ == "__main__":
    unittest.main()
