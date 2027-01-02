"""GET /api/steps: Home's "Setup steps" cards as JSON for the Kiwi app, which does the first run itself and
then offers the same next steps as buttons. Every branch of the STEP macro, each read against the card the page
itself shows: the same sentences, the same buttons, and each button's job doing what the card's form does."""
import contextlib
import html
import json
import os
import re
import sys
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import config, install, providers, util  # noqa: E402
from test_kiwiserver import WebBase, _have_web, have  # noqa: E402

MB = 1048576


def row(name, role="node", phase="applied", **more):
    return dict({"name": name, "hostname": name + ".home", "role": role, "phase": phase, "modules": [], "sites": [], "control_url": "https://control.home"}, **more)


# the master is not set up yet: its own media (an ISO for the hoster, no address asked), a node that waits for it
FIRST = {"hosts": [row("sorbet", "master", "install", address="dhcp"), row("kiwi", phase="enroll")]}
# the master is set up: every other branch
LATER = {"hosts": [
    row("sorbet", "master", "applied"),
    row("kumquat", phase="applied", provider="netcup"),
    row("papaya", phase="applied"),
    row("bad", phase="invalid", next="fix the fleet file: bad: disk is not set"),
    row("empty", "bare", "bare"),
    row("fig", phase="enroll"),
    row("vps", phase="build", provider="netcup"),
    row("plain", phase="build"),
    row("mango", phase="install", here=True),
    row("lime", phase="install", address="dhcp", on_done="reboot"),
    row("pear", phase="install", address="192.168.1.40", standby_of="lime"),
    row("nashi", phase="install", address="dhcp", on_done="reboot", over_vpn=True, luks_kept=True),        # at another site
    row("ringo", phase="install", address="dhcp", on_done="reboot", over_vpn=True, target="ucore"),
    row("lychee", phase="build", target="debian", address="192.168.1.41/24"),         # it runs Debian: added to be adopted
]}
SIZES = {"sorbet": 812 * MB, "lime": 1500 * MB + 1, "nashi": 758 * MB, "ringo": 939 * MB}


def plain(text):
    """What a card says, without its tags and without any white space (the page breaks its lines anywhere)."""
    return re.sub(r"\s+", "", html.unescape(re.sub(r"<[^>]+>", "", text)))


def cards(body):
    """{machine: its card's HTML} under "Setup steps"."""
    body = body.split("<h2>Setup steps</h2>", 1)[1]
    body = body.split("<h2>", 1)[0]
    out = {}
    for piece in body.split('<div class="card"><div class="row"><strong>')[1:]:
        name, rest = piece.split("</strong>", 1)
        out[name] = rest
    return out


@contextlib.contextmanager
def patched(patches):
    """Several patches in one `with`."""
    with contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        yield


def page_actions(name, card):
    """The card's buttons and links, as /api/steps should give them: {label: action}. A link in a sentence (`said`, to
    where a setting is set) is none: /api/steps has those as `links`."""
    out = {}
    for m in re.finditer(r'<form([^>]*)>(.*?)</form>|<a (?![^>]*class="said")[^>]*href="([^"]+)"[^>]*>([^<]+)</a>', card, re.S):
        if m.group(3):
            out[m.group(4)] = {"label": m.group(4), "href": html.unescape(m.group(3))}
            continue
        tag, inner = m.group(1), m.group(2)
        label = re.search(r"<button[^>]*>([^<]+)</button>", inner).group(1)
        to = re.search(r'action="([^"]+)"', tag).group(1)
        if to == "/hosts/%s/media/drop" % name:
            out[label] = {"label": label, "href": "/hosts/%s" % name}       # the machine's page: no route of the API drops them
            continue
        if to == "/hosts/%s/media/make" % name:
            out[label] = {"label": label, "job": {"action": "build", "hosts": [name]}}
            continue
        assert to == "/run", to
        hidden = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', inner))
        hidden.pop("csrf")
        a = {"label": label, "job": dict({"action": hidden.pop("action"), "hosts": [hidden.pop("host")]},
                                         **dict({"only": True} if hidden.pop("only", "") else {}, **({"at": hidden.pop("at")} if "at" in hidden else {}),
                                                **({"again": True} if hidden.pop("again", "") else {})))}
        if "confirmed" in hidden:
            a["job"]["confirmed"] = hidden.pop("confirmed")
        assert not hidden, hidden
        asked = re.search(r"confirm\((?:'([^']*)'|(&#34;.*?&#34;))\)", tag)
        if asked:
            a["confirm"] = json.loads(html.unescape(asked.group(2))) if asked.group(2) else html.unescape(asked.group(1))
        if 'name="at"' in inner and "at" not in a["job"]:        # (a field a person fills, not one the card knows)
            a["needs"] = ["at"]
        out[label] = a
    return out


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class TestSteps(WebBase):
    def get(self, path, token=None):
        headers = {"Authorization": "Bearer " + token} if token else {}
        if self.cookie and not token:
            headers["Cookie"] = self.cookie
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url + path, headers=headers)) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def network(self, info):
        media = (lambda name: ("/ram/media/%s/%s.iso" % (name, name), SIZES[name]) if name in SIZES else None)
        def record(name, sha=False):
            row = next(h for h in info["hosts"] if h["name"] == name)
            return {"id": "test", "sha256": None, "target": row.get("target", "ucore"), "scratch": row.get("scratch_disk", "")}
        def saved(path, name, folder):
            row = next(h for h in info["hosts"] if h["name"] == name)
            host = {"target": row.get("target", "ucore"), "disk": "/dev/sda", "ram": {"scratch_disk": row.get("scratch_disk", "")},
                    "vps": {"server": 7, "provider": row.get("provider")}}
            return install.plan(config.Fleet(path, {"hosts": {name: host}}).hosts[name], folder)
        return [mock.patch.object(install, "saved", saved), mock.patch.object(self.c, "fleet_info", lambda *a, **kw: info),
                mock.patch.object(self.c, "media", media), mock.patch.object(self.c, "media_record", record),
                mock.patch.object(self.c, "controller", lambda t: "phone" if t == "tok" else None)]

    def steps(self, info, path="/api/steps"):
        """(the steps by a controller's token, the same by the page's login, Home's page)."""
        with patched(self.network(info)):
            status, by_token = self.get(path, "tok")
            self.assertEqual(status, 200, by_token)
            self.assertEqual(self.get(path)[1], by_token)                   # the page's login: the same answer
            home = self.ask("/")[1]
        return {s["machine"]: s for s in by_token["steps"]}, [s["machine"] for s in by_token["steps"]], home

    def login(self):
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)

    def test_reboot_asks_with_who_sends_the_password(self):
        """A machine's page: after its Reboot the control node sends the LUKS password where it can, and the question says that."""
        self.login()
        for sent, want in ((True, "the control node sends it."), (False, "Unlock disk on its page sends it.")):
            info = {"hosts": [row("sorbet", "master", "applied"), row("papaya", opens="by a person", unlock_ssh=True, unlock_sent=sent)]}
            with self.subTest(sent=sent), patched(self.network(info)):
                said = html.unescape(self.ask("/hosts/papaya")[1])
                self.assertIn("Reboot papaya? It is away for a few minutes. Its disk waits for its LUKS password: " + want, said)

    def test_reboot_and_power_on_ask_with_unlock_it_too(self):
        """The switch is data in the act, so Kiwi draws it as the page does; a machine whose disk unlocks by itself has none."""
        self.login()
        switch = {"name": "no-unlock", "label": "Unlock it too", "off": True}
        for too in (True, False):
            info = {"hosts": [row("sorbet", "master", "applied"),
                              row("papaya", opens="by a person", unlock_ssh=True, unlock_sent=True, unlock_too=too, wol=True)]}
            with self.subTest(too=too), patched(self.network(info)):
                def act(do):
                    with urllib.request.urlopen(urllib.request.Request(self.url + "/api/act", json.dumps({"do": do, "here": "/hosts/papaya"}).encode(), {
                            "Authorization": "Bearer tok", "Content-Type": "application/json"})) as r:
                        return json.loads(r.read())
                reboot, wake = act("machine:reboot:papaya"), act("run:wake:papaya")
                self.assertEqual(reboot.get("switch"), switch if too else None)
                self.assertIn("Unlock it too sends it." if too else "the control node sends it.", reboot["confirm"])
                self.assertNotIn("switch", act("machine:poweroff:papaya"))
                self.assertNotIn("switch", act("machine:reboot-self:papaya"))
                self.assertEqual((wake.get("switch"), wake.get("confirm"), wake["fields"]), (
                    switch if too else None, "Power on papaya? Another machine of its LAN wakes it." if too else None, {"action": "wake", "host": "papaya"}))

    def same_as_the_page(self, steps, home):
        shown = cards(home)
        self.assertEqual(sorted(shown), sorted(steps))                      # one step per card, no more
        for name, s in steps.items():
            card = shown[name]
            said = plain(card)
            self.assertIn(plain(s["title"]), said, name)
            for line in s["text"].split("\n"):
                self.assertIn(plain(line), said, name)
            for a in s["actions"]:
                for word in (a.get("ask") or {}).get("at", {}).values():
                    self.assertIn(plain(word), said, name)
            self.assertNotIn("<", s["title"] + s["text"])                    # plain text
            self.assertNotIn("kiwi-server ", s["title"] + s["text"])         # no command to paste
            # the words of its sentences that lead to a setting: the same on the page and for Kiwi (514 step 3)
            self.assertEqual([(html.unescape(go), words) for go, words in re.findall(r'<a class="said" href="([^"]+)">([^<]+)</a>', card)],
                             [(x["go"], x["words"]) for x in s.get("links", [])], name)
            want = page_actions(name, card)
            got = {a["label"]: {k: v for k, v in a.items() if k != "ask"} for a in s["actions"]}
            self.assertEqual(got, want, name)

    def test_the_first_machine_while_it_sets_itself_up(self):
        """"Set up" of the machine this page runs on ends at once and goes on by itself for minutes: Home said
        "Everything runs" and offered Apply for it (the first-use walk, 15 Dec 2026)."""
        self.login()
        hosts = [dict(h, phase="applied", here=h["name"] == "kiwi") for h in FIRST["hosts"]]
        said = {"time": 1, "hosts": [{"host": "kiwi", "state": "warn", "ok": True, "problems": [
            {"level": "warn", "text": "no role has been applied here yet", "key": "not-applied", "hint": "Apply it.", "actions": []}]}]}
        with mock.patch.object(self.c, "status", lambda *a, **k: said):
            steps, order, home = self.steps(dict(FIRST, hosts=hosts))
        self.assertEqual(order, ["kiwi"])
        self.assertEqual((steps["kiwi"]["title"], steps["kiwi"]["actions"]), ("It sets itself up now. That takes about five minutes.", []))
        self.assertEqual(steps["kiwi"]["moves_to"], "https://control.home")
        self.same_as_the_page(steps, home)
        self.assertIn("kiwi sets itself up", home)
        self.assertNotIn("No role has been applied", home)
        said["hosts"][0]["problems"] = [{"level": "bad", "text": "the role failed: no space left", "key": "role-failed", "actions": []}]
        with mock.patch.object(self.c, "status", lambda *a, **k: said):
            steps, _order, home = self.steps(dict(FIRST, hosts=hosts))
        self.assertEqual((steps["kiwi"]["title"], [a["label"] for a in steps["kiwi"]["actions"]]), ("Its set-up stopped.", ["Try again"]))
        self.same_as_the_page(steps, home)

    def test_no_login_no_steps(self):
        with patched(self.network(LATER)):
            self.assertEqual(self.get("/api/steps"), (401, {"error": "log in"}))
            self.assertEqual(self.get("/api/steps", "not-a-token"), (401, {"error": "log in"}))
            self.assertEqual(self.get("/api/v1/steps")[0], 401)

    def test_page_and_app_take_media_actions_from_the_target(self):
        from kiwiserver import targets
        self.login()
        actions = targets.get("debian").actions
        hosts = [row("plain", phase="build", target="debian"), row("lime", phase="install", target="debian")]
        with mock.patch.object(actions, "BUILD", "Build test media"), mock.patch.object(actions, "FETCH", "Fetch test media"):
            steps, _, home = self.steps({"hosts": hosts})
        self.assertEqual(steps["plain"]["actions"][0]["label"], "Build test media")
        self.assertEqual(steps["lime"]["actions"][0]["label"], "Fetch test media")
        self.same_as_the_page(steps, home)

    def test_before_the_master_is_set_up(self):
        self.login()
        steps, order, home = self.steps(FIRST)
        self.assertEqual(order, ["sorbet", "kiwi"])
        self.assertEqual(steps["kiwi"], {"machine": "kiwi", "role": "node", "standby_of": "", "phase": "enroll",
                                         "title": "Its turn comes when the master is set up.", "text": "", "actions": [],
                                         "here": False, "media": {"state": "none", "size": 0, "kind": None, "file": None,
                                                                  "sha256": None, "outdated": False, "url": "/api/machines/kiwi/media"}})
        # the master's media: an ISO for its hoster; started from them, it switches itself off; no address asked
        self.assertEqual(steps["sorbet"], {
            "machine": "sorbet", "role": "master", "standby_of": "", "phase": "install",
            "title": "1. Fetch its install media (812 MB) and upload them as an ISO at your hosting provider (a master on site: "
                     "write them to a USB stick).",
            "text": "Fedora Media Writer and balenaEtcher write sticks. The file holds this machine's secrets: delete it from "
                    "your computer afterwards.\n2. Start the machine from them. It erases its disk, installs itself and powers "
                    "itself off: take the ISO or USB stick out and power it on again.\n3. When it is on again:",
            "actions": [{"label": "Fetch install media", "href": "/hosts/sorbet/media"},
                        {"label": "Remove install media", "href": "/hosts/sorbet"},
                        {"label": "Set up", "job": {"action": "setup", "hosts": ["sorbet"], "only": True}}],
            "media_mb": 812, "here": False,
            # the words that name its setting After install, where it is set (514 step 3)
            "links": [{"words": "powers itself off", "go": "/hosts/sorbet?tab=settings&section=base:Machine"}],
            # the same file for Kiwi, fetched with its token (GET /api/machines/sorbet/media; the SHA-256 once a build took it)
            "media": {"state": "ready", "size": 812 * MB, "kind": "iso", "file": "sorbet.iso", "sha256": None,
                      "outdated": False, "url": "/api/machines/sorbet/media"}})
        self.same_as_the_page(steps, home)

    def test_media_made_before_a_rotation_are_not_offered(self):
        self.login()
        with mock.patch.object(self.c, "media_outdated", lambda name: name == "sorbet"):
            steps, _order, home = self.steps(FIRST)
        self.assertEqual(steps["sorbet"]["title"], "Its install media are outdated: they were made before its keys were rotated.")
        self.assertEqual([a["label"] for a in steps["sorbet"]["actions"]], ["Set up", "Make install media"])
        self.assertEqual((steps["sorbet"]["media"]["state"], steps["sorbet"]["media"]["outdated"]), ("ready", True))
        self.same_as_the_page(steps, home)

    def test_every_other_branch_as_the_page_has_it(self):
        self.login()
        steps, order, home = self.steps(LATER)
        self.assertEqual(order, ["bad", "empty", "fig", "vps", "plain", "mango", "lime", "pear", "nashi", "ringo", "lychee"])   # Home's: set up ones not
        phases = {n: s["phase"] for n, s in steps.items()}
        self.assertEqual(phases, {"bad": "invalid", "empty": "bare", "fig": "enroll", "vps": "build", "plain": "build",
                                  "mango": "install", "lime": "install", "pear": "install", "nashi": "install", "ringo": "install", "lychee": "build"})
        # installed over the VPN: the password its disk asks for at another site, and no address to look up (17 Dec 2026)
        self.assertIn("3. At its first start its disk asks for a LUKS password: somebody types it at the machine.", steps["nashi"]["text"])
        self.assertEqual([a["label"] for a in steps["nashi"]["actions"]], ["Fetch install media", "Remove install media", "Show LUKS password", "Set up"])
        self.assertNotIn("needs", steps["nashi"]["actions"][-1])
        # one whose disk asks for nothing at its first start (uCore): no word of a password
        self.assertIn("3. At its first start it comes onto the VPN by itself.", steps["ringo"]["text"])
        self.assertEqual([a["label"] for a in steps["ringo"]["actions"]], ["Fetch install media", "Remove install media", "Set up"])
        self.assertEqual((steps["bad"]["title"], steps["bad"]["text"]),
                         ("Its settings are not complete", "fix the fleet file: bad: disk is not set"))
        self.assertEqual(steps["bad"]["actions"], [{"label": "Open settings", "href": "/hosts/bad/settings"}])
        self.assertEqual(steps["empty"]["actions"], [{"label": "Open settings", "href": "/hosts/empty/settings"}])
        self.assertEqual(steps["fig"]["actions"], [{"label": "Connect to VPN",
                                                    "job": {"action": "setup", "hosts": ["fig"], "only": True}}])
        # a rented server: installed there, after the question the page asks
        self.assertEqual(steps["vps"]["provider"], "netcup")
        # (installed again too, when it was before: Install at … asks for it by name, a plain set-up never does)
        self.assertTrue(steps["vps"]["actions"][0]["job"].get("confirmed"))
        self.assertEqual(steps["vps"]["actions"], [{"label": "Install at netcup", "job": {"action": "setup", "hosts": ["vps"], "again": True,
                                                                                        "confirmed": steps["vps"]["actions"][0]["job"]["confirmed"]},
                                                    "confirm": "Install vps on netcup server 7 with new install media (ucore)? Disk /dev/sda. EVERYTHING ON THAT SERVER IS ERASED."}])
        self.assertEqual(steps["plain"]["actions"], [{"label": "Make install media", "job": {"action": "build", "hosts": ["plain"]}}])
        self.assertNotIn("provider", steps["plain"])
        # one whose adoption did not work (a wrong password): once more, and never install media, which erase it
        self.assertEqual((steps["lychee"]["title"], steps["lychee"]["actions"]), (
            "It runs Debian already and is not adopted yet.",
            [{"label": "Adopt machine", "href": "/machines/add?kind=home&way=debian&address=192.168.1.41&name=lychee"}]))
        # the machine this page runs on: set up in place, and the page moves to its control name
        mango = steps["mango"]
        self.assertEqual((mango["here"], mango["moves_to"]), (True, "https://control.home"))
        self.assertEqual(mango["actions"][0], {"label": "Set up", "job": {"action": "setup", "hosts": ["mango"], "only": True},
                                               "confirm": "Set up mango now? The control page moves to https://control.home, on "
                                                          "your VPN."})
        self.assertNotIn("moves_to", steps["lime"])
        self.assertNotIn("media_mb", mango)
        # a node the router gives its address: its stick, a restart, and its address asked for at Set up
        lime = steps["lime"]
        self.assertEqual(lime["media_mb"], 1500)
        self.assertIn("2. Start the machine from the USB stick. It erases its disk, installs itself and reboots.", lime["text"])
        self.assertEqual(lime["title"], "1. Fetch its install media (1500 MB) and write them to a USB stick.")
        self.assertEqual(lime["actions"][-1], {
            "label": "Set up", "job": {"action": "setup", "hosts": ["lime"], "only": True}, "needs": ["at"],
            "ask": {"at": {"label": "IP address",
                           "help": "The router's page lists it under the name lime."}}})
        # its media gone: Set up at its fixed address, or the media made again
        pear = steps["pear"]
        self.assertEqual((pear["standby_of"], pear["title"], pear["text"]),
                         ("lime", "Its install media are not here any more (they are kept in memory only).",
                          "When the machine is installed and on:"))
        self.assertEqual(pear["actions"], [{"label": "Set up", "job": {"action": "setup", "hosts": ["pear"], "only": True}},
                                           {"label": "Make install media", "job": {"action": "build", "hosts": ["pear"]}}])
        self.same_as_the_page(steps, home)

    def test_the_lost_first_machine_on_other_hardware(self):
        """A network restored on a new machine from the starter stick (tests/test_lost_first_machine.py): first a look and
        Publish, then this machine takes the lost one's place."""
        self.login()
        hosts = {"hosts": [row("sorbet", "master", "applied"), row("papaya", phase="install", here=True, lost=True)]}
        marker = os.path.join(self.c.dir, self.c.RESTORED)
        with open(marker, "w", encoding="utf-8") as fh:
            json.dump({"at": 1}, fh)
        steps, _order, home = self.steps(hosts)
        self.assertEqual((steps["papaya"]["title"], steps["papaya"]["actions"]), ("This machine can take the place of papaya.", []))
        self.assertIn("publish the restored network", steps["papaya"]["text"])
        self.same_as_the_page(steps, home)
        os.remove(marker)
        steps, _order, home = self.steps(hosts)
        card = steps["papaya"]
        self.assertEqual(card["title"], "This machine takes the place of papaya.")
        self.assertIn("the data of papaya, from the backups. The lost machine must stay switched off", card["text"])
        self.assertEqual(card["actions"][0]["job"], {"action": "setup", "hosts": ["papaya"], "only": True})
        self.assertIn("Set up this machine as papaya now?", card["actions"][0]["confirm"])
        self.assertIn(", on your VPN.", card["actions"][0]["confirm"])
        self.same_as_the_page(steps, home)
        # without a master there is no VPN it could move to (backlog 728)
        util.write_text(os.path.join(self.c.run, "fleet.json"), "{}")           # (known already: a page never waits for it)
        steps, _order, home = self.steps({"hosts": hosts["hosts"][1:]})
        self.assertIn("The lost one must not come back onto the network.", steps["papaya"]["actions"][0]["confirm"])
        self.assertNotIn("VPN", json.dumps(steps["papaya"]))
        self.assertIn("in your local network.", steps["papaya"]["actions"][0]["confirm"])
        self.assertIn("in your local network.", home)
        self.assertNotIn("moves to https://control.home, on your VPN", home)

    def test_one_machine_and_one_that_was_lost(self):
        self.login()
        with patched(self.network(LATER)):
            self.assertEqual(self.get("/api/steps?machine=nobody", "tok"), (404, {"error": "there is no machine called nobody"}))
            status, one = self.get("/api/v1/steps?machine=Fig", "tok")
            self.assertEqual((status, [s["machine"] for s in one["steps"]]), (200, ["fig"]))
            # set up: the first install's steps again, as "This machine is lost or was replaced" has them
            sorbet = self.get("/api/steps?machine=sorbet", "tok")[1]["steps"]
            kumquat = self.get("/api/steps?machine=kumquat", "tok")[1]["steps"]
            papaya = self.get("/api/steps?machine=papaya", "tok")[1]["steps"]
            page = self.ask("/hosts/kumquat")[1]
        self.assertNotIn("kiwi:", page)
        self.assertEqual([(s["phase"], s["rebuild"], s["actions"][0]["label"]) for s in sorbet],
                         [("install", True, "Fetch install media")])             # its media are made already
        self.assertEqual([(s["phase"], s["rebuild"], s["actions"][0]["label"]) for s in papaya],
                         [("build", True, "Make install media")])
        self.assertEqual([(s["phase"], s["rebuild"], s["actions"][0]["label"]) for s in kumquat],
                         [("build", True, "Install at netcup")])
        self.assertIn(">Install at netcup</button>", page.split('<details id="rebuild"', 1)[1])
        self.assertIn("vps.server", page.split('<details id="rebuild"', 1)[1])
        self.assertIn("vps.server", kumquat[0]["text"].split("\n")[0])
        # what it gets back first, as Rebuild… says it, its words that name a setting among the links (514 step 3)
        self.assertEqual([(x["words"], x["go"]) for x in sorbet[0]["links"]],
                         [("Recovery plan", "/recovery"), ("powers itself off", "/hosts/sorbet?tab=settings&section=base:Machine")])
        self.assertEqual(papaya[0]["text"].split("\n")[0], "No backups: it starts empty.")
        self.assertEqual(papaya[0]["links"], [{"words": "No backups", "go": "/hosts/papaya?tab=settings&section=parts"}])
        self.assertIn('<a class="said" href="/hosts/kumquat?tab=settings&amp;section=parts">No backups</a>: it starts empty.', page)

    def test_each_button_starts_what_the_cards_form_starts(self):
        """Every job of /api/steps posted to POST /api/jobs starts what the card's form on Home starts at /run."""
        self.login()
        started = []
        steps, _order, home = self.steps(LATER)
        first, _o, home_first = self.steps(FIRST)
        csrf = re.search(r'name="csrf" value="([^"]+)"', home).group(1)

        def start(action, hosts=(), **kw):
            started.append((action, list(hosts), kw.get("at") or "", bool(kw.get("only")), kw.get("module") or "", kw.get("again") or False, kw.get("confirmed") or ""))
            return "j1"
        tried = 0
        for info, got, body in ((LATER, steps, home), (FIRST, first, home_first)):
            shown = cards(body)
            for name, s in got.items():
                forms = re.findall(r'<form([^>]*)>(.*?)</form>', shown[name], re.S)
                for a in s["actions"]:
                    if "job" not in a:
                        continue
                    form = next((tag, inner) for tag, inner in forms if ">%s</button>" % a["label"] in inner)
                    to = re.search(r'action="([^"]+)"', form[0]).group(1)
                    fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', form[1]), csrf=csrf)
                    body = dict(a["job"])
                    if "at" in a.get("needs", []):
                        fields["at"] = body["at"] = "192.168.1.77"
                    del started[:]
                    with patched(self.network(info) + [mock.patch.object(self.c, "start", start)]):
                        self.assertEqual(self.ask(to, fields)[0], 303, (name, a["label"]))
                        req = urllib.request.Request(self.url + "/api/jobs", data=json.dumps(body).encode(), method="POST",
                                                     headers={"Content-Type": "application/json", "Authorization": "Bearer tok"})
                        with urllib.request.urlopen(req) as r:
                            self.assertEqual(json.loads(r.read()), {"job": "j1"})
                    self.assertEqual(len(started), 2, started)
                    self.assertEqual(started[0], started[1], (name, a["label"]))
                    tried += 1
        self.assertEqual(tried, 10)           # fig, vps, plain, mango, lime, pear's two, nashi, ringo, and the master's in the first

    def test_a_rented_server_whose_installation_failed_can_be_installed(self):
        """Its media are made (or gone again) and its installation failed: Retry and Set up never install a server, so its card
        has Install at … beside Set up, on the page and in the API."""
        self.login()
        hosts = [row("sorbet", "master", "install", provider="netcup"), row("kumquat", phase="install", provider="netcup")]
        steps, _order, home = self.steps({"hosts": hosts})
        for name in ("sorbet", "kumquat"):                      # with media here (SIZES), and without
            last = steps[name]["actions"][-1]
            self.assertTrue(last["job"].pop("confirmed"))
            self.assertEqual(last, {"label": "Install at netcup", "job": {"action": "setup", "hosts": [name], "again": True},
                                    "confirm": "Install %s on netcup server 7 with new install media (ucore)? Disk /dev/sda. EVERYTHING ON THAT SERVER IS ERASED." % name})
            self.assertIn({"action": "setup", "hosts": [name], "only": True}, [a.get("job") for a in steps[name]["actions"]])
            form = next(f for f in cards(home)[name].split("<form ") if ">Install at netcup</button>" in f)
            self.assertIn('name="again" value="1"', form)
            self.assertIn("EVERYTHING ON THAT SERVER IS ERASED", form)

    def test_start_from_ram_at_the_provider(self):
        self.login()
        for phase in ("build", "install", "applied"):
            for scratch in ("", "/dev/vda"):
                name = "sorbet"
                info = {"hosts": [row(name, "master", phase, provider="netcup", target="coreos-ram", scratch_disk=scratch)]}
                steps, _order, home = self.steps(info, "/api/steps?machine=" + name)
                if phase == "applied":
                    with patched(self.network(info)):
                        card = self.ask("/hosts/sorbet")[1].split('<details id="rebuild"', 1)[1].split("</details>", 1)[0]
                else:
                    card = cards(home)[name]
                action = page_actions(name, card)["Install at netcup"]
                self.assertEqual(action, steps[name]["actions"][-1])
                self.assertIn("RAM", action["confirm"])
                self.assertIn(scratch or "disk stays as it is", action["confirm"])
                self.assertEqual("erased" in action["confirm"].lower(), bool(scratch))
                for text in (card, steps[name]["text"]):
                    self.assertNotIn("everything on that server", text.lower())
                    self.assertNotIn("erases its disk", text)

    def test_installed_server_without_media(self):
        self.login()
        steps, _order, home = self.steps({"hosts": [row("gate", "master", "install", provider="netcup", installed=True)]})
        self.same_as_the_page(steps, home)
        self.assertIn("installation at netcup was started", steps["gate"]["title"])
        self.assertEqual([a["label"] for a in steps["gate"]["actions"]], ["Set up", "Make install media", "Install at netcup"])
        self.assertTrue(steps["gate"]["actions"][0]["job"]["only"])

    def test_a_name_with_a_quote_stays_text_in_the_question(self):
        """The question of Install at … was HTML escaped alone: a browser undoes that before it reads the JavaScript."""
        self.login()
        self.enterContext(mock.patch.dict(providers.PROVIDERS, {"o'net": mock.Mock(wraps=providers.PROVIDERS["netcup"], can=providers.PROVIDERS["netcup"].can,
                                                                                         untested=False, iso=None)}))
        providers.PROVIDERS["o'net"].name = "o'net"
        for phase in ("build", "install"):
            steps, _order, home = self.steps({"hosts": [row("kumquat", phase=phase, provider="o'net")]})
            shown = page_actions("kumquat", cards(home)["kumquat"])["Install at o&#39;net"]
            self.assertEqual(shown["confirm"], "Install kumquat on o'net server 7 with new install media (ucore)? Disk /dev/sda. EVERYTHING ON THAT SERVER IS ERASED.")
            self.assertEqual(steps["kumquat"]["actions"][-1]["confirm"], shown["confirm"])
            asked = html.unescape(re.search(r'onsubmit="(return confirm\([^"]*Install kumquat[^"]*)"', cards(home)["kumquat"]).group(1))
            self.assertEqual(json.loads(asked[len("return confirm("):-1]), shown["confirm"])      # (what the browser runs)

    def test_a_server_at_a_provider_kiwi_cannot_install_at(self):
        """vps.provider: elsewhere. Its one button was Install at elsewhere, which made its media; asked for by name now, it was
        refused and nothing made them. It has the steps of media started by hand, again after it was set up too."""
        self.login()
        media = {"label": "Make install media", "job": {"action": "build", "hosts": ["quince"]}}
        for phase in ("build", "install", "applied"):
            info = {"hosts": [row("quince", "master", phase, provider="elsewhere")]}
            steps, _order, home = self.steps(info, "/api/steps?machine=quince")
            self.assertIn(media, steps["quince"]["actions"], phase)
            self.assertEqual(steps["quince"]["provider"], "elsewhere")
            if phase == "applied":
                with patched(self.network(info)):
                    home = self.ask("/hosts/quince")[1]
            self.assertIn(">Make install media</button>", home)
            self.assertNotIn("Install at elsewhere", home)

    def test_no_card_has_two_buttons_of_one_name(self):
        """The Kiwi app tells a card's buttons apart by their label."""
        self.login()
        rented = {"hosts": [row("sorbet", "master", "install", provider="netcup")] + [
            row(n, phase=ph, provider="netcup", **more) for n, ph, more in (
                ("kumquat", "install", {}), ("lime", "install", {"address": "dhcp"}), ("nashi", "install", {"over_vpn": True, "luks_kept": True}),
                ("vps", "build", {}), ("mango", "install", {"here": True}), ("fig", "enroll", {}), ("pear", "install", {"target": "armbian"}))]}
        seen = 0
        for info in (FIRST, LATER, rented):
            asked = [self.steps(info)[0]] + [self.steps(info, "/api/steps?machine=" + h["name"])[0] for h in info["hosts"]]
            for steps in asked:
                for name, s in steps.items():
                    labels = [a["label"] for a in s["actions"]]
                    self.assertEqual(len(labels), len(set(labels)), (name, labels))
                    seen += len(labels)
        self.assertGreater(seen, 40)

    def test_a_starter_machine_whose_adoption_failed(self):
        """The lab, 16 Dec 2026: it installed its first system update just then, and its card said to make a USB stick for it."""
        self.login()
        hosts = [dict(h, address="192.168.2.44/24") if h["name"] == "plain" else h for h in LATER["hosts"]]
        tasks = [{"id": "3", "action": "adopt", "hosts": ["plain"], "state": "failed"}, {"id": "2", "action": "build", "hosts": ["plain"], "state": "ok"},
                 {"id": "1", "action": "adopt", "hosts": ["sorbet"], "state": "failed"}]
        with mock.patch.object(self.c, "jobs", lambda n=20: tasks):
            self.assertEqual(self.c.not_taken_in(), {"plain", "sorbet"})
            steps, _order, home = self.steps(dict(LATER, hosts=hosts))
        self.assertEqual((steps["plain"]["title"], steps["plain"]["actions"]), ("It is not adopted yet: the last try failed.", [
            {"label": "Adopt again", "job": {"action": "adopt", "hosts": ["plain"], "at": "192.168.2.44"}}]))
        self.assertNotIn("sorbet", steps)                   # (set up since: nothing is said)
        self.same_as_the_page(steps, home)
        with mock.patch.object(self.c, "jobs", lambda n=20: [dict(tasks[0], state="ok")] + tasks):
            self.assertEqual(self.c.not_taken_in(), {"sorbet"})         # it worked the second time

    def test_the_docs_name_the_route(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "control-reference.md"), encoding="utf-8") as fh:
            self.assertIn("| `GET /api/steps` |", fh.read())


if __name__ == "__main__":
    unittest.main()
