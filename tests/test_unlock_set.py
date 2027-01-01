"""Disk unlock's controls (unlockset.py; docs/design/unlock.md, "A row that says how a thing is set is where it is set"): a
machine's Tang servers, Required responses, Boot SSH, Allowed networks and Reboot on Tang loss, set from its row of Disk unlock.
The owner, 25 Dec 2026: "where do I set it? ... if it successfully sets a setting and shows it and it works in the end, doesn't
[break] stuff, let's do it". Each control types into the machine's own Settings form: the value saved is the one its Settings
tab shows and the one an apply binds; a choice that cannot work is refused in words, and the fleet file stays as it was."""
import json
import os
import re
import sys
import unittest
from unittest import mock

import yaml

import test_kiwiserver as t
from kiwiserver import cli, config, form, ui, unlock, unlockset, util
from kiwiserver.util import KiwiError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = {"roles": [], "modules": []}
ADV = {"payload": "x", "protected": "y", "signature": "z"}


def network(test, lychee=None, ssh_from=None):
    """papaya runs the Tang server infra, lime the Tang server home; lychee (Debian, encrypted) and fig (uCore) are bound."""
    node = {"vpn_ip": "10.8.0.9", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}
    d = test.base_defaults(network={"dhcp": False, "gateway": "192.168.2.1", "dns": ["9.9.9.9"]})
    t.write(os.path.join(test.tmp, "secrets", "luks", "lychee.key"), "thediskkey\n")
    return test.fleet({"defaults": d, "hosts": {
        "papaya": {"network": {"address": "192.168.2.30/16"}, "disk": "/dev/sda", "role": "node",
                   "node": dict(node, modules=["vpn-client", "reverse-proxy", "tang"])},
        "lime": {"network": {"address": "192.168.2.40/16"}, "disk": "/dev/sda", "role": "node",
                 "node": dict(node, modules=["vpn-client", "reverse-proxy", "tang"], tang={"rings": {"home": "7500"}})},
        "lychee": {"target": "debian", "network": {"address": "192.168.2.61/16"}, "disk": "/dev/sda",
                   "debian": {"encrypt": True}, "unlock": dict({"rings": ["infra"], "threshold": 1}, **(lychee or {})),
                   "role": "node", "node": dict(node, preset="minimal")},
        "fig": {"network": {"address": "192.168.2.62/16"}, "disk": "/dev/sda", "role": "node",
                "unlock": {"rings": ["infra"], **({"ssh_from": ssh_from} if ssh_from else {})}, "node": dict(node)}}})


class Controls(t.Base):
    def groups(self, f, host):
        """The machine's Settings form, as its Settings tab draws it (form.groups)."""
        return form.groups(SCHEMA, {}, form.Doc.parse(util.read_text(f.path)), host)

    def shown(self, f, host, key):
        """What its Settings tab shows for unlock.KEY: set here, else inherited."""
        fld = next(x for g in self.groups(f, host) for x in g["fields"] if tuple(x["path"]) == ("unlock", key))
        return fld["value"] if fld["value"] is not None else fld["inherited"]

    def set_from_row(self, f, host, what, value):
        """A control of the machine's row: typed into its form, saved as Save saves it, checked by `validate`, as
        control.save_settings does (a refused change leaves the file as it was). -> the fleet loaded again."""
        groups = self.groups(f, host)
        changes, wrong = form.changes(groups, unlockset.typed(groups, host, what, value))
        self.assertEqual(wrong, {})
        before = util.read_text(f.path)
        doc = form.Doc.parse(before)
        doc.apply(host, changes)
        util.write_text(f.path, doc.dump())
        g = config.Fleet.load(f.path)
        errs = g.hosts[host].validate(self.roles)
        if errs:
            util.write_text(f.path, before)
            raise KiwiError(errs[0])
        return g

    def bound(self, f, host):
        """The Clevis tree its agent binds the disk with after an apply (cli.ring_tree_files, the pieces' Tang servers)."""
        reports = os.path.join(self.tmp, "reports")
        os.makedirs(reports, exist_ok=True)
        from kiwiserver import tangkeys
        util.write_text(f.resolve_path(tangkeys.ADVS), json.dumps({  # (its own key, and its emergency key where two are required)
            "papaya/infra": {host: json.dumps(ADV), host + ".now": json.dumps(ADV)},
            "lime/home": {host: json.dumps(ADV), host + ".now": json.dumps(ADV)}}))
        with mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": reports}):
            got = cli.ring_tree_files(f, self.roles, self.ms, f.hosts[host])
        return json.loads((got.get(cli.RING_TREE) or got[cli.RING_KEYS])[0].decode()) if got else None


class TestTang(Controls):
    def test_only_the_disk_and_tang_rows_explain_bad_settings(self):
        from kiwiserver import machtable

        def shown(settings, fixed=True):
            fleet = network(self, lychee=dict(settings, ssh=True))
            if not fixed:
                fleet.raw["hosts"]["papaya"]["network"] = {"dhcp": True}
                fleet = self.fleet(fleet.raw)
            machines = unlock.picture(fleet, self.roles, self.ms)
            m = next(x for x in machines if x["name"] == "lychee")
            machine = ui.ways_to_unlock(machines, m)
            v = {"name": "desk", "block": {"unlock": settings}, "rings": machtable.rings_of(fleet.raw),
                 "ring_gaps": machtable.ring_gaps(fleet.raw), "report": {"facts": {"crypt": 1, "clevis": 1}}}
            desktop = ui.desktop_place(v, now=1000)
            disk = next(r for p in desktop["parts"] for r in p.get("rows", []) if r["title"] == "Disk")
            tang = next(r for r in machine if r["title"] == "Tang")
            return (disk.pop("sub"), tang.pop("sub")), (desktop, machine)

        normal, pages = shown({"rings": ["infra"]})
        self.assertEqual(normal, ("encrypted, bound to the network's Tang servers", "papaya, 1 needed"))
        for settings, fixed, why in (({"rings": ["absent"]}, True, "No machine runs the Tang server absent."),
                                     ({"rings": ["infra"], "threshold": 2}, True, "Tang needs 2 replies from only 1 server."),
                                     ({"rings": ["infra"]}, False, "Tang needs a fixed IP address or unlock.via.")):
            with self.subTest(settings=settings):
                words, other = shown(settings, fixed)
                self.assertEqual(words, (why, why))
                self.assertEqual(other[0], pages[0])
                if not fixed:
                    self.assertEqual(other, shown(dict(settings, via={"infra": "http://192.168.2.3:7500"}), False)[1])
        self.assertEqual(shown({"rings": ["infra"], "via": {"infra": "http://192.168.2.3:7500"}}, False)[0], normal)
        for words in shown({"rings": ["missing" * 8]})[0]:
            self.assertLessEqual(len(words), 50)
            self.assertTrue(words.endswith("."))

    def test_boot_addresses_use_the_master_or_an_explicit_route_between_sites(self):
        def ring(raw):
            rows = unlock.picture(self.fleet(raw), self.roles, self.ms)
            return next(m for m in rows if m["name"] == "lychee")["rings"][0]

        raw = network(self).raw
        raw["hosts"]["papaya"]["network"] = {"dhcp": True}
        raw["hosts"]["sorbet"] = {"role": "master", "network": {"dhcp": True}, "disk": "/dev/sda",
                                    "master": {"vpn-server": {"wg_host": "vpn.example.org"}}}
        with self.subTest("relay"):
            self.assertFalse(ring(raw).get("no_address"))
        with self.subTest("unknown"), mock.patch.object(unlock, "relays", side_effect=KiwiError("port conflict")):
            self.assertFalse(ring(raw).get("no_address"))
        del raw["hosts"]["sorbet"]
        for net in ({"address": "192.168.2.30/16", "site": "office"}, {"address": "10.1.2.3/24"}):
            with self.subTest(network=net):
                raw["hosts"]["papaya"]["network"] = net
                settings = raw["hosts"]["lychee"]["unlock"]
                settings.pop("via", None)
                self.assertTrue(ring(raw).get("no_address"))
                settings["via"] = {"infra": "http://192.168.2.1:7600"}
                self.assertFalse(ring(raw).get("no_address"))

    def test_unknown_or_malformed_tang_settings_keep_the_reported_disk_status(self):
        for settings, known in (({"rings": "infra"}, ["infra"]), ({"rings": 3}, ["infra"]),
                                ({"rings": ["infra"], "via": "bad"}, ["infra"]),
                                ({"rings": ["infra"], "via": {"infra": []}}, ["infra"]),
                                ({"rings": ["infra"], "threshold": "bad"}, ["infra"]),
                                ({"rings": ["infra"], "threshold": [2]}, ["infra"]),
                                ({"rings": ["infra"], "threshold": []}, ["infra"]),
                                ({"rings": ["infra"], "threshold": 2.5}, ["infra"]),
                                ({"rings": ["infra"]}, None)):
            with self.subTest(settings=settings, known=known):
                v = {"name": "desk", "block": {"unlock": settings}, "rings": known,
                     "ring_gaps": {"infra": "unknown"}, "report": {"facts": {"crypt": 1, "clevis": 1}}}
                desktop = ui.desktop_place(v, now=1000)
                disk = next(r for p in desktop["parts"] for r in p.get("rows", []) if r["title"] == "Disk")
                self.assertEqual(disk["sub"], "encrypted, bound to the network's Tang servers")

    def test_existing_repeated_names_count_once_without_changing_the_file(self):
        for rings, need, count in ((["infra", "infra", "home"], 2, 2), (["infra", "infra", "home"], 3, 2), (["home", "home"], 2, 1)):
            with self.subTest(rings=rings, need=need):
                f = network(self, lychee={"rings": rings, "threshold": need})
                h = f.hosts["lychee"]
                self.assertEqual(h.validate(self.roles), [])
                tree = self.bound(f, h.name)
                required = tree["pins"]["sss"][0] if count > 1 else tree
                self.assertEqual((required["t"], len(required["pins"]["tang"])), (count, count))
                self.assertEqual(h.cfg["unlock"]["rings"], list(dict.fromkeys(rings)))
                self.assertEqual(h.cfg["unlock"]["threshold"], count)
                self.assertEqual(f.raw["hosts"][h.name]["unlock"]["rings"], rings)
                self.assertEqual(form.changes(self.groups(f, h.name), {"unlock.rings": " ".join(rings)}), ({}, {}))

    def test_saving_repeated_tang_servers_is_refused(self):
        from kiwiserver import machtable
        f = network(self)
        why = "List each Tang server only once."
        for host in (None, "lychee"):
            with self.subTest(host=host, save="form"):
                self.assertEqual(form.changes(self.groups(f, host), {"unlock.rings": "home infra home"}), ({}, {"unlock.rings": why}))
            with self.subTest(host=host, save="settings"):
                doc = form.Doc.parse(util.read_text(f.path))
                with self.assertRaisesRegex(KiwiError, re.escape(why)):
                    doc.apply(host, {"unlock.rings": ["infra", "infra"]})
        with self.assertRaisesRegex(KiwiError, re.escape(why)):
            machtable.desk_settings({}, rings=["home", "home"], network_rings=["infra", "home"])

    def test_controls_count_each_existing_server_once(self):
        f = network(self, lychee={"rings": ["home", "home"]})
        groups = self.groups(f, "lychee")
        with self.assertRaises(KiwiError):
            unlockset.typed(groups, "lychee", "need", "2")
        self.assertEqual(unlockset.typed(groups, "lychee", "tang-on", "infra"), {"unlock.rings": "home infra"})

    def test_a_tang_server_switched_on_is_shown_and_bound(self):
        f = network(self)
        f = self.set_from_row(f, "lychee", "tang-on", "home")
        self.assertEqual(self.shown(f, "lychee", "rings"), ["infra", "home"])
        tree = self.bound(f, "lychee")
        self.assertEqual(tree["t"], 1)
        self.assertEqual(sorted(p["url"] for p in tree["pins"]["tang"]), ["http://192.168.2.30:7500", "http://192.168.2.40:7500"])
        f = self.set_from_row(f, "lychee", "need", "2")             # Required responses: both
        self.assertEqual(self.shown(f, "lychee", "threshold"), 2)
        tree = self.bound(f, "lychee")      # both of them, or its emergency key on either (docs/design/unlock.md)
        self.assertEqual([x["t"] for x in tree["pins"]["sss"]], [2, 1])
        f = self.set_from_row(f, "lychee", "need", "1")
        f = self.set_from_row(f, "lychee", "tang-off", "infra")
        self.assertEqual(self.shown(f, "lychee", "rings"), ["home"])
        self.assertEqual([p["url"] for p in self.bound(f, "lychee")["pins"]["tang"]], ["http://192.168.2.40:7500"])

    def test_what_cannot_work_is_refused_and_nothing_is_written(self):
        f = network(self, lychee={"rings": ["infra", "home"], "threshold": 2})
        before = util.read_text(f.path)
        for what, value, said in (("tang-off", "home", "2 Tang servers must answer. Set Required responses to 1 first"),
                                  ("tang-on", "infra", None), ("need", "3", "Required responses: 1 to 2"),
                                  ("leash", "3", "0 (off) or 5 to 60 minutes"), ("tang-on", "nowhere", "no machine of the network runs")):
            if said is None:            # already on: nothing to change
                self.assertEqual(form.changes(self.groups(f, "lychee"), unlockset.typed(self.groups(f, "lychee"), "lychee", what, value)),
                                 ({}, {}))
                continue
            with self.assertRaisesRegex(KiwiError, re.escape(said)):
                self.set_from_row(f, "lychee", what, value)
            self.assertEqual(util.read_text(f.path), before)
        with self.assertRaisesRegex(KiwiError, "papaya runs this Tang server: it cannot unlock itself"):
            unlockset.typed(self.groups(f, "papaya"), "papaya", "tang-on", "infra")
        with self.assertRaisesRegex(KiwiError, "needs a Tang server on its LAN"):
            unlockset.check({"leash_can": False}, "leash", "10")
        unlockset.check({"leash_can": False}, "leash", "0")         # (off always)
        # Allowed networks on Debian: `validate` refuses it as the Settings tab's Save does, and the file stays
        with self.assertRaisesRegex(KiwiError, "works on CoreOS only"):
            self.set_from_row(f, "lychee", "from-on", "10.8.0.0/16")
        self.assertEqual(util.read_text(f.path), before)

    def test_reboot_on_tang_loss_is_its_leash(self):
        f = self.set_from_row(network(self), "lychee", "leash", "15")
        self.assertEqual(self.shown(f, "lychee", "leash"), 15)
        f.hosts["lychee"].cfg.setdefault("network", {})
        self.assertIn("15", unlock.leash_script(f.hosts["lychee"], self.bound(f, "lychee")) or "")
        f = self.set_from_row(f, "lychee", "leash", "0")
        self.assertIsNone(unlock.leash_script(f.hosts["lychee"], self.bound(f, "lychee")))


class TestBootSsh(Controls):
    def test_boot_ssh_and_its_networks(self):
        f = self.set_from_row(network(self), "fig", "ssh", "off")
        self.assertIs(self.shown(f, "fig", "ssh"), False)
        self.assertFalse(unlock.takes_password(f.hosts["fig"]))     # what an apply reads: no Boot SSH
        f = self.set_from_row(f, "fig", "ssh", "on")
        self.assertTrue(unlock.takes_password(f.hosts["fig"]))
        f = self.set_from_row(f, "fig", "from-on", "10.8.0.0/16")
        f = self.set_from_row(f, "fig", "from-on", "192.168.0.0/16")
        self.assertEqual(self.shown(f, "fig", "ssh_from"), ["10.8.0.0/16", "192.168.0.0/16"])
        self.assertEqual(f.hosts["fig"].cfg["unlock"]["ssh_from"], ["10.8.0.0/16", "192.168.0.0/16"])
        f = self.set_from_row(f, "fig", "from-off", "10.8.0.0/16")
        self.assertEqual(self.shown(f, "fig", "ssh_from"), ["192.168.0.0/16"])
        with self.assertRaisesRegex(KiwiError, "a network like"):
            unlockset.typed(self.groups(f, "fig"), "fig", "from-on", "not a network")


class TestTheRows(unittest.TestCase):
    """The rows draw what the picture says, each with its control, from one model for the page and Kiwi Server."""

    def rows(self, **more):
        tang = lambda ring, server: {"ring": ring, "server": server, "path": "the LAN", "on": True}     # noqa: E731
        base = dict(way="by itself", at_boot="automatic", acts="automatic", paused=False, off=False, by_control=True, minutes=5,
                    over_ssh=True, luks_kept=True, leash=False, emergency=False, tunnel=False, openers=[], needs=[],
                    power_cut="opens", refill="papaya", is_control=False, target="ucore", ssh=True, ssh_from=[],
                    ssh_nets=[["10.8.0.0/16", "VPN"], ["192.168.2.0/24", "Its LAN"]], leash_min=0, leash_can=True)
        rows = [dict(base, name="papaya", rings=[], threshold=0, serves=[{"ring": "infra", "on": True, "unlocks": ["fig"], "alone": []}]),
                dict(base, name="lime", rings=[], threshold=0, serves=[{"ring": "home", "on": True, "unlocks": [], "alone": []}]),
                dict(base, name="fig", **dict({"rings": [tang("infra", "papaya")], "threshold": 1}, **more))]
        for r in rows:
            r["chip"], r["line"] = unlock.by(r)
        return rows

    def fig(self, rows, pending=()):
        place = ui.nbde(rows, unlock.summary(rows), "", {}, pending)
        each = next(p for p in place["parts"] if p.get("title") == "Machines")
        return {r["title"]: r for r in next(r for r in each["rows"] if r["title"] == "fig")["expand"]}

    def test_tang_opens_to_its_servers_and_their_settings(self):
        got = self.fig(self.rows())
        inside = {r["title"]: r for r in got["Tang"]["expand"]}
        self.assertEqual(inside["papaya"]["switch"], {"on": True, "do": "unlock-set:tang-off:infra:fig", "tip": "Tang on papaya",
                                                      "ask": inside["papaya"]["switch"]["ask"]})
        self.assertEqual(inside["lime"]["switch"]["do"], "unlock-set:tang-on:home:fig")
        self.assertNotIn("Required responses", inside)                  # one Tang server: nothing to choose
        self.assertEqual(inside["Reboot on Tang loss"]["choice"]["do"] % "15", "unlock-set:leash:15:fig")
        two = self.rows(rings=[{"ring": "infra", "server": "papaya", "path": "the LAN", "on": True},
                               {"ring": "home", "server": "lime", "path": "the LAN", "on": True}], threshold=2)
        inside = {r["title"]: r for r in self.fig(two)["Tang"]["expand"]}
        self.assertEqual(inside["Required responses"]["choice"]["value"], "2")
        self.assertEqual(inside["Required responses"]["choice"]["options"], [("1", "Any one"), ("2", "Both")])
        self.assertNotIn("ask", inside["papaya"]["switch"])            # (not its last one)

    def test_its_own_tang_server_is_no_choice(self):
        rows = self.rows()
        papaya = next(r for r in rows if r["name"] == "papaya")
        place = ui.nbde(rows, unlock.summary(rows), "", {})
        each = next(p for p in place["parts"] if p.get("title") == "Machines")
        tang = next(r for r in next(r for r in each["rows"] if r["title"] == "papaya")["expand"] if r["title"] == "Tang")
        own = next(r for r in tang["expand"] if r["title"] == "papaya")
        self.assertEqual((own["sub"], own.get("off"), own.get("switch")), ("This machine: it cannot unlock itself", True, None))
        self.assertTrue(papaya["serves"])

    def test_boot_ssh_says_what_stops_before_it_goes_off(self):
        ssh = self.fig(self.rows())["Boot SSH"]
        self.assertEqual(ssh["sub"], "If Tang is silent: LUKS password from papaya")
        self.assertEqual(ssh["switch"]["do"], "unlock-set:ssh:off:fig")
        self.assertEqual(ssh["switch"]["ask"][0], "Turn off Boot SSH?")
        self.assertIn("If Tang is silent, papaya can no longer send its LUKS password.", ssh["switch"]["ask"][1])
        nets = {r["title"]: r for r in ssh["expand"]}
        self.assertEqual(nets["10.8.0.0/16"]["switch"]["do"], "unlock-set:from-on:10.8.0.0/16:fig")
        self.assertTrue(nets["Allowed networks"]["go"].startswith("/hosts/fig?tab=settings&section="))   # any other: typed there
        off = self.fig(self.rows(over_ssh=False, ssh=False))["Boot SSH"]
        self.assertEqual((off["sub"], off["switch"]["on"], off["switch"]["do"]),
                         ("Off: no LUKS password if Tang is silent", False, "unlock-set:ssh:on:fig"))
        debian = self.fig(self.rows(target="debian", ssh_nets=[]))["Boot SSH"]
        self.assertNotIn("expand", debian)                              # Dropbear has no Allowed networks

    def test_a_change_waits_for_apply_and_says_so(self):
        got = self.fig(self.rows(), pending={"fig"})
        first = next(iter(got.values()))
        self.assertEqual((first["title"], first["buttons"][0]["do"]), ("Not applied", "apply:fig"))
        self.assertEqual(unlockset.SAVED % "fig", "Saved. Apply brings it to fig.")

    def test_a_do_names_its_machine_last(self):
        self.assertEqual(unlockset.parts("from-on:fd00::/64:fig"), ("from-on", "fd00::/64", "fig"))
        self.assertEqual(unlockset.parts(unlockset.do("need", "2", "fig").split(":", 1)[1]), ("need", "2", "fig"))


class TestBothSides(unittest.TestCase):
    def test_the_page_and_kiwi_server_type_into_the_same_form(self):
        """The page's /unlock/set and Kiwi Server's unlock_set both type with unlockset.typed into form.groups of the machine
        and save as their Settings tab saves (settings_change; save_on_node, checked on the control node)."""
        with open(os.path.join(ROOT, "lib", "kiwiserver", "web.py")) as fh:
            web = fh.read()
        page = web[web.index("    def unlock_set(request"):web.index('    @app.post("/unlock/all")')]
        for word in ("unlocksetmod.check(", "unlocksetmod.typed(groups", "control.settings(name)", "settings_change(name, groups, typed"):
            self.assertIn(word, page)
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            gui = fh.read()
        app = gui[gui.index("    def unlock_set(self"):gui.index("    # (what asks by itself before it does anything")]
        for word in ("unlocksetmod.check(", "formmod.groups(", "unlocksetmod.typed(groups", "formmod.changes(", "self.save_on_node("):
            self.assertIn(word, app)


@unittest.skipUnless(t.have("age") and t.have("age-keygen") and t._have_web(), "age, fastapi or uvicorn not installed")
class TestThePage(t.WebBase):
    def test_a_control_saves_through_the_settings_form_and_a_refusal_saves_nothing(self):
        os.environ["KIWI_UI"] = "shared"
        self.addCleanup(os.environ.pop, "KIWI_UI", None)
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        text = yaml.safe_dump({"defaults": {"target": "ucore"}, "hosts": {
            "papaya": {"role": "node", "node": {"modules": ["tang"]}},
            "lime": {"role": "node", "node": {"modules": ["tang"], "tang": {"rings": {"home": "7500"}}}},
            "fig": {"role": "node", "unlock": {"rings": ["infra", "home"], "threshold": 2}}}})
        doc = form.Doc.parse(text)
        saved = []
        settings = lambda host: {"host": host, "groups": form.groups(SCHEMA, {}, doc, host)}      # noqa: E731
        with mock.patch.object(self.c, "settings", settings), \
                mock.patch.object(self.c, "unlock_picture", lambda: [{"name": "fig", "leash_can": True}]), \
                mock.patch.object(self.c, "save_settings", lambda host, changes, user="admin": saved.append((host, changes)) or ["x"]):
            body = self.ask("/")[1]
            csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
            code, where = self.ask("/unlock/set", {"csrf": csrf, "name": "fig", "what": "tang-off", "value": "home"})
            self.assertEqual((code, saved), (303, []))                       # both required: refused, nothing saved
            self.assertIn("2 Tang servers must answer", self.ask("/?" + where.split("?", 1)[1])[1])
            code, where = self.ask("/unlock/set", {"csrf": csrf, "name": "fig", "what": "need", "value": "1"})
            self.assertEqual(saved, [("fig", {("unlock", "threshold"): None})])     # (1 is what it inherits: the override goes)
            self.assertTrue(where.startswith("/unlock?saved=fig&answer="), where)
            self.assertIn("Saved. Apply brings it to fig.", self.ask("/?" + where.split("?", 1)[1])[1])
            code, where = self.ask("/unlock/set", {"csrf": csrf, "name": "fig", "what": "leash", "value": "10"})
            self.assertEqual(saved[-1], ("fig", {("unlock", "leash"): 10}))


if __name__ == "__main__":
    unittest.main()
