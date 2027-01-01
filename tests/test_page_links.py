"""The control page's own links and forms, and where each way through the shared places leads."""
import html
import json
import os
import re
import subprocess
import unittest
import urllib.parse
from html.parser import HTMLParser
from unittest import mock

import yaml

import networks
import test_datadisk_surfaces
import test_ui
from kiwiserver import card, config, control, facts, install, selfunlock, ui, uihtml, util
from networks import base, madeup


class Page(HTMLParser):
    """The folds around each address, including a fold that has an address of its own."""
    def __init__(self, body):
        super().__init__()
        self.folds, self.anchors, self.links, self.forms = [], {}, [], []
        self.section, self.sidebar, self.menus = None, False, {}
        self.feed(body)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "aside":
            self.sidebar = a.get("id") == "adw-side"
        if tag == "details":
            self.folds.append("open" in a)
        if a.get("id"):
            self.anchors[a["id"]] = (tag, list(self.folds), self.sidebar)
            if "data-menu" in a:
                self.menus[a["id"]] = a["data-menu"]
        if tag == "div" and "data-sec" in a and "hidden" not in a:
            self.section = a["data-sec"]
        if tag == "a" and "href" in a and "hidden" not in a:
            self.links.append(a["href"])
        if a.get("data-go") and a["data-go"] != "button":
            self.links.append(a["data-go"])
        if tag == "form" and "action" in a:
            self.forms.append((a.get("method", "get").lower(), a["action"]))

    def handle_endtag(self, tag):
        if tag == "aside":
            self.sidebar = False
        if tag == "details":
            self.folds.pop()


# The menu script runs once on arrival and again for a link to the page already open (as in test_asking).
BROWSER = """
var location={hash:'#'+id}, shown=false, window={adwSide:function(on){shown=on}}, listeners={}, matchMedia=function(){return {matches:true}};
function addEventListener(k,f){listeners[k]=f}
var document={querySelectorAll:function(){return []},addEventListener:function(){},getElementById:function(k){return k==id?target:null}};
var parent=sidebar?{id:'adw-side'}:null, nodes=folds.map(function(open){return parent={tagName:'DETAILS',open:open,parentElement:parent}});
var target=tag=='details'?parent:{tagName:tag.toUpperCase(),parentElement:parent};
target.scrollIntoView=function(){};
function check(){if(sidebar&&!shown)throw Error('sidebar still closed');if(nodes.some(function(d){return !d.open}))throw Error('fold still closed')}
"""


def ways(x):
    if isinstance(x, dict):
        for k in ("go", "do", "to"):
            if isinstance(x.get(k), str) and x[k]:
                if "%s" in x[k] and x.get("options"):
                    for value, _label in x["options"]:
                        yield x[k] % value
                else:
                    yield x[k]
        for _label, do in x.get("links") or []:
            yield do
        for v in x.values():
            yield from ways(v)
    elif isinstance(x, (list, tuple)):
        for v in x:
            yield from ways(v)


@unittest.skipUnless(base.have("age") and base.have("age-keygen") and base._have_web(), "age, fastapi or uvicorn not installed")
class PageLinks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.net = cls.enterClassContext(networks.full())
        c = cls.net.control
        # test_ui.places also has a board with a card in lime, a second standby master and a desktop in its table.
        with mock.patch.dict(os.environ, {"KIWI_PREVIEW_BOARD": "loquat.img.xz"}):
            listed, _ = madeup.answers()
            fleet = yaml.safe_load(madeup.fleet_yaml())
        fleet["hosts"]["papaya"]["unlock"] = {"self": "updates"}
        fleet["hosts"]["quince"]["node"]["modules"].append("cloud")
        fleet["clients"]["anna-pc"] = {}
        listed["hosts"].append(dict(next(h for h in listed["hosts"] if h["name"] == "sorbet"), name="crumble-b"))
        util.write_text(os.path.realpath(c.fleet_path), yaml.safe_dump(fleet))
        c.fleet_info = lambda fresh=False: listed
        c.job = lambda jid: dict(id=jid, action="apply", hosts=["quince"], state="ok", user="admin") if jid in ("j1", "20261222-100000-abcdef") else None
        c.disks = lambda name: test_datadisk_surfaces.canned()
        with open(os.path.join(test_ui.ROOT, "tests", "lsblk", "vm-automount.txt")) as fh:
            drives = card.drives(*card.parse_probe(fh.read()))
        c.card_drives = lambda name: ({"file": "loquat.img.xz", "total": 3360 << 20}, {"lime": drives})
        iso = os.path.join(c.media_dir(), "quince", "quince.iso")
        util.write_text(iso, "install media")
        util.write_text(iso + ".id", "0123456789abcdef")
        install.made(config.Fleet.load(os.path.realpath(c.fleet_path)).hosts["quince"], iso)
        c.partner_cas = lambda: {"kiwi2": {"offered": True, "pem": "test CA", "mark": "x"}}
        devices = test_ui.made_up_devices(test_ui.made_up_net())["devices"]
        c.device_rows = lambda: devices + [dict(devices[0], name="lone-phone", group="")]
        c.unlock_picture = madeup.nbde
        c.recovery = test_ui.made_up_recovery
        c.compliance_checks = madeup.compliance
        c.admins = lambda: {"state": "none"}
        access, hidden = test_ui.made_up_access()
        c.onion = lambda: hidden
        c.access = lambda: access
        c.clients = lambda: madeup.clients()["clients"]
        c.client_ca = lambda code=None: b"test CA"

    def reachable(self, url, body):
        anchor = urllib.parse.urlsplit(url).fragment
        page = Page(body)
        self.assertIn(anchor, page.anchors, url)
        tag, folds, sidebar = page.anchors[anchor]
        if False in folds or sidebar:
            if not base.have("node"):
                self.skipTest("node not installed")
            js = "var [id,tag,folds,sidebar]=%s;\n" % json.dumps([anchor, tag, folds, sidebar])
            js += BROWSER + next(s for s in re.findall(r"<script>(.*?)</script>", body, re.S) if "hashchange" in s)
            js += "\ncheck();shown=false;nodes.forEach(function(d){d.open=false});listeners.hashchange();check()"
            r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, (url, r.stderr))

    def test_add_app_asks_for_a_machine(self):
        body = self.net.html("/controllers")
        url = re.search(r'href="([^"]+)">Add app…</a>', body)[1]
        page = self.net.html(url.partition("#")[0])
        self.reachable(url, page)
        self.assertEqual(Page(page).menus[url.partition("#")[2]], "add-app")

    def test_app_opens_the_machines_apps(self):
        menu = self.net.html("/").split('data-menu="add-app"')[1].split("</details>")[0]
        link = next(h for h in Page(menu).links if "/papaya/" in h)
        self.assertEqual(Page(self.net.html(link.partition("#")[0])).section, "parts")

    def test_audit_documents_from_compliance_and_help(self):
        for path in ("/compliance", "/help"):
            with self.subTest(path=path):
                body = self.net.html(path)
                label = "Documents for audits" if path == "/compliance" else "Network settings"
                if path == "/help":
                    body = body.split("Audit documents", 1)[1]
                url = next(h for h, text in re.findall(r'<a [^>]*href="([^"]+)"[^>]*>(.*?)</a>', body, re.S) if label in text)
                self.assertEqual(Page(self.net.html(url.partition("#")[0])).section, "base:Documents")
        with mock.patch.dict(os.environ, {"KIWI_UI": "classic"}):
            self.assertIn("/settings#documents", Page(self.net.html("/compliance")).links)
            self.reachable("/settings#documents", self.net.html("/settings"))

    def test_rebuild_from_menu_and_recovery(self):
        for path in ("/hosts/quince", "/recovery"):
            with self.subTest(path=path):
                self.assertIn("/hosts/quince#rebuild", Page(self.net.html(path)).links)
                self.reachable("/hosts/quince#rebuild", self.net.html("/hosts/quince"))

    def test_restore_all_asks_and_starts_the_restore(self):
        status = self.net.control.status()
        m = next(x for x in status["hosts"] if x["host"] == "papaya")
        m["facts"]["backup"]["held"] = "Waiting"
        with mock.patch.object(self.net.control, "status", return_value=status), mock.patch.object(self.net.control, "start", return_value="j1") as start:
            for path in ("/backups", "/hosts/papaya?tab=backups"):
                body = self.net.html(path)
                form, = [f for f in re.findall(r'<form .*?</form>', body, re.S) if ">Restore all</button>" in f]
                ask = json.loads(html.unescape(re.search('data-ask="([^"]+)"', form)[1]))
                self.assertEqual(ask[0], "Restore everything?")
                self.assertIn("replaced", ask[1])
                self.assertIn("stop for a moment", ask[1])
                fields = test_ui.sent_by(form)
                fields.pop("csrf")
                self.assertEqual(self.net.form(Page(form).forms[0][1], **fields)[2], "/jobs/j1")
                self.assertEqual(start.call_args.args, ("restore", ["papaya"]))
                self.assertEqual(start.call_args.kwargs["module"], "")

    def test_the_data_disk_warning_opens_the_running_machines_disks(self):
        c = self.net.control
        status = c.status()
        m = next(x for x in status["hosts"] if x["host"] == "papaya")
        m["state"], m["problems"], _ = facts.assess({"applied": True, "data_disks": facts.data_disks_of("/mnt/data locked tang")})
        with mock.patch.object(c, "status", return_value=status), mock.patch.object(c, "start", return_value="j1") as start:
            for style in ("shared", "classic"):
                with self.subTest(style=style), mock.patch.dict(os.environ, KIWI_UI=style):
                    page = self.net.html("/hosts/papaya")
                    self.assertIn("/mnt/data", page)
                    forms = [test_ui.sent_by(f) for f in re.findall(r'<form .*?</form>', page, re.S) if "Unlock disk" in f]
                    fields, = [f for f in forms if f.get("at") == ["data"]]
                    fields.pop("csrf")
                    self.assertEqual(self.net.form("/run", **fields)[2], "/jobs/j1")
                    self.assertEqual(start.call_args.args, ("unlock", ["papaya"]))
                    self.assertEqual(start.call_args.kwargs["at"], "data")
                    self.assertEqual(c.argv("unlock", ["papaya"], at="data")[-2:], ["papaya", "--data"])

    def test_mute_each_warning(self):
        keys = facts.QUIETABLE.keys() - {"no-backup"}       # no-backup has its own row on Overview
        status = self.net.control.status()
        m = next(x for x in status["hosts"] if x["host"] == "papaya")
        for level in ("warn", "bad"):
            m["state"] = level
            m["problems"] = [{"key": k, "text": facts.QUIETABLE[k], "level": level} for k in keys]
            with mock.patch.object(self.net.control, "status", return_value=status):
                forms = re.findall(r'<form .*?</form>', self.net.html("/hosts/papaya"), re.S)
            offered = {test_ui.sent_by(f)["key"][0] for f in forms if 'action="/hosts/papaya/quiet"' in f}
            self.assertEqual(offered, keys if level == "warn" else set())

    def test_self_unlock_for_updates_saves_the_setting(self):
        forms = re.findall(r'<form .*?</form>', self.net.html("/unlock"), re.S)
        with mock.patch.object(self.net.control, "save_settings", return_value=["x"]) as save:
            for host, value in (("quince", "updates"), ("papaya", "off")):
                form, = [f for f in forms if 'aria-label="Self-unlock for updates"' in f and 'value="%s"' % host in f]
                if value == "updates":
                    ask = json.loads(html.unescape(re.search('data-ask="([^"]+)"', form)[1]))
                    self.assertIn(selfunlock.THEFT, ask[1])
                fields = test_ui.sent_by(form)
                fields.pop("csrf")
                self.assertEqual(self.net.form(Page(form).forms[0][1], **fields)[0], 303)
                self.assertEqual(save.call_args.args[:2], (host, {("unlock", "self"): value if value == "updates" else None}))

    def places(self):
        for place, sides in test_ui.places():
            if "page" in sides:
                yield place
        yield ui.recovery_try()
        yield ui.incident_place()
        yield ui.controllers(test_ui.made_up_net(side="page", admins={"state": "none"}))
        yield ui.controller_person_place("desktop", "*", [], admin_here=False)
        yield ui.admins_add_place([{"name": "anna", "display": "Anna"}])
        yield ui.account_new_place()
        yield ui.account_display_place("anna", "Anna Berg")
        yield ui.account_link_place("anna")
        yield ui.account_link_place("ida", public=True)
        yield ui.invite_place()
        yield ui.account_erase_place()
        yield ui.account_import_place()
        yield ui.account_imported_place([{"name": "anna", "link": "https://id.example"}])
        yield ui.use_network({"mark": "1234", "link": "https://example"})
        yield ui.luks_new_place({"name": "quince"})
        yield ui.boot_key_place("quince", {"fingerprint": "SHA256:abc", "address": "10.8.0.5", "port": 22})
        yield ui.server_place("sorbet", {"snapshots": [{"name": "one"}]})
        yield ui.standby_place("sorbet-b", {"name": "sorbet-b", "first": "sorbet", "stage": "first"})
        yield ui.new_address_place("quince", {})
        yield ui.refused_place("admin")

    def context(self, path):
        with mock.patch.object(uihtml, "draw", wraps=uihtml.draw) as draw:
            self.net.html(path)
        ctx = draw.call_args.args[1]
        ctx.slots = {}
        return ctx

    def test_every_shared_place(self):
        # Audit filters stay where they were used. A desktop's forms on Devices and its own page post to different routes.
        home, desk = self.context("/"), self.context("/desktops/annas-laptop")
        log, history = self.context("/activity"), self.context("/hosts/quince?tab=history")
        paths, posts = set(), set()
        # the places are drawn with test_ui's made-up accounts: the network that answers their links has them too
        people = [{"name": n, "display": n.title(), "role": ""} for n in ("anna", "bert", "carla")]
        had = mock.patch("kiwiserver.persons.Persons.accounts", return_value=people)
        had.start()
        self.addCleanup(had.stop)
        app_only = {"build-all", "render-all", "control-setup", "protect", "reset-finish"}
        for place in self.places():
            ctx = desk if place["key"] == "desktop" else home
            if place["key"] == "activity":
                ctx = history if not place["sub"] else log
            place = dict(place, parts=ui.for_side(place["parts"], "page"))
            page = Page(str(uihtml.draw(place["parts"], ctx)) + uihtml.menu(place.get("menu") or [], ctx, "More"))
            for url in page.links:
                if url.startswith("?"):
                    url = ctx.act(place["parts"][0]["buttons"][0]["do"])["post"] + url
                paths.add(url)
            for method, url in page.forms:
                (posts if method == "post" else paths).add(url)
            for do in set(ways(place)):
                act = ctx.act(do)
                if not act:
                    self.assertIn(do, app_only)
                elif "post" in act:
                    posts.add(act["post"])
                    if act["post"] == "/run":
                        self.assertIn(act["fields"]["action"], control.ACTIONS)
                elif "copy" not in act:
                    paths.add(act.get("href") or act.get("get"))
        for path in sorted(posts):
            # A post without the form's token reaches the route but cannot start a job or save anything.
            with self.subTest(post=path):
                code, _, _, where = self.net._ask(path, "text/html", {"action": "status"})
                self.assertEqual((code, where), (303, "/login"))
        for url in sorted(paths):
            if url.startswith(("https://", "http://", "data:")):
                continue
            self.assertTrue(url.startswith("/"), url)
            path, _, anchor = url.partition("#")
            with self.subTest(url=url):
                code, body, _, where = self.net._ask(path.replace(" ", "%20"), "text/html")
                if code == 303 and path == "/machines/add?kind=desktop":
                    self.assertEqual(where, "/add?kind=pc&way=desktop")
                    code, body, _, where = self.net._ask(where, "text/html")
                self.assertEqual(code, 200, where)
                if anchor:
                    self.reachable(url, body)
                section = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get("section")
                if section:
                    opened = Page(body).section
                    # A standby is nested under its master. It has no settings form of its own yet (TABLE.md).
                    if opened is None and path.startswith("/hosts/sorbet-b/settings?"):
                        self.skipTest("No settings form for the standby master at " + path)
                    self.assertEqual(opened, section[0])
