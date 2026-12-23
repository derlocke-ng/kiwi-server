"""The Machines table's own logic (lib/kiwiserver/machtable.py): states, the filter, sites."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import machtable as mt  # noqa: E402


def m(name, state="ok", site="home", **kw):
    d = {"name": name, "state": state, "site": site, "role": "node", "kind": "Node", "modules": [], "phase": "applied"}
    d.update(kw)
    return d


class TestMachineTable(unittest.TestCase):
    def test_a_machine_has_one_state(self):
        self.assertEqual(mt.state(m("a")), "ok")
        self.assertEqual(mt.state(m("a", "down")), "down")
        self.assertEqual(mt.state(m("a", "down", locked=True)), "unlock")          # never "not reachable"
        self.assertEqual(mt.state(m("a", "down", stage="waits")), "unlock")
        self.assertEqual(mt.state(m("a", "down", stage="installing")), "installing")
        self.assertEqual(mt.state(m("a", "asleep")), "asleep")
        self.assertEqual(mt.state(m("a", "unknown", phase="build")), "new")
        self.assertEqual(mt.state(m("a", "ok", phase="install")), "ok")            # it answers: that counts
        self.assertEqual(mt.state(m("a", "something new")), "unknown")

    def test_the_filter_has_a_text_form(self):
        f = mt.parse("site:Main state:down state:unlock part:dns lychee")
        self.assertEqual(f, {"state": ["down", "unlock"], "site": ["main"], "part": ["dns"], "role": [], "text": ["lychee"]})
        self.assertEqual(mt.parse("")["text"], [])
        self.assertEqual(mt.parse("state:")["state"], [])                           # half typed: no filter yet

    def test_a_part_in_the_parts_column_is_its_modules_name(self):
        """The owner, 2 Dec 2026: the page said git where the app said Forgejo. The Parts column says
        each module's name, what runs, the same in app and page; the settings keep the titles."""
        for name, title in (("git", "Git (Forgejo)"), ("cloud", "Files (Nextcloud)"), ("reverse-proxy", "Reverse proxy (nginx)"),
                            ("gateway", "Gateway (policy routing)"), ("dns", "DNS server (Pi-hole)"), ("someones-own", "A part (of someone)")):
            self.assertEqual(mt.short(name, title), name)
            self.assertEqual(mt.short(name), name)
        # as many chips as fit, the telling ones first, then how many more
        self.assertEqual(mt.part_chips(["vpn-client", "reverse-proxy", "cloud", "vault", "portainer", "tang", "backup"]),
                         (["cloud", "vault", "portainer", "tang"], 3))
        self.assertEqual(mt.part_chips(["a-very-long-module-name-that-alone-is-wider-than-the-room"]),
                         (["a-very-long-module-name-that-alone-is-wider-than-the-room"], 0))
        self.assertEqual(mt.part_chips([]), ([], 0))
        for name, title, said in (("git", "Git (Forgejo)", "Forgejo"), ("cloud", "Files (Nextcloud)", "Nextcloud"),
                                  ("vpn-client", "VPN client (gluetun)", "VPN client"), ("paste", "Pastebin", "Pastebin"),
                                  ("tang", "Tang server (NBDE)", "Tang server"), ("games", "Game servers", "Game servers"),
                                  ("x", "A part (of someone (else))", "A part (of someone (else))"), ("y", None, "y")):
            self.assertEqual(mt.product_name(name, title), said, name)

    def test_every_part_has_a_name_of_its_own_in_the_list_of_its_settings(self):
        """Kiwi Server's narrow list of a machine's settings names each part from its title (module.yaml);
        the titles of 8 Dec 2026 gave backup and backup-server one name (restic), tang a standard (NBDE).
        Every built-in module gets a name no other has, and the few said otherwise are real modules.
        This checkout's modules, read here: not the ones another test read first, nor the image's (KIWI_SERVER_HOME)."""
        from kiwiserver import titles
        with mock.patch.dict(os.environ, {"KIWI_SERVER_HOME": ROOT}), mock.patch.object(titles, "_READ", []):
            for k in ("KIWI_MODULES_HOME", "KIWI_SERVER_MODULES"):         # (put back when the patch ends)
                os.environ.pop(k, None)
            ms = titles.built_in()
        said = {n: mt.product_name(n, m.title) for n, m in ms.modules.items()}
        self.assertEqual(sorted(x for x in set(said.values()) if list(said.values()).count(x) > 1), [])
        self.assertEqual([n for n in mt.SETTINGS_SHORT if n not in ms.modules], [])
        self.assertEqual((said["backup"], said["backup-server"], said["tang"], said["vip"]),
                         ("Backup client", "Backup server", "Tang server", "Virtual IP"))

    def test_where_a_machine_and_a_desktop_stand_is_worked_out_from_where_they_report_from(self):
        """The owner, 2 Dec 2026: sites as dynamic as possible, because nodes move too. A place is the
        router a machine reports, summed; what has a gateway node as its router stands where that node
        stands; a place is called what most machines reporting from it have as their written site."""
        def mach(name, site, place="", here="", role="node"):
            return {"name": name, "site": site, "role": role, "standby_of": "", "facts": {"place": place, "here": here} if place else {}}
        ms = [mach("sorbet", "home", "hoster", "s", role="master"),
              mach("papaya", "home", "A", "p"), mach("lime", "home", "A", "L"),       # both see the site's router
              mach("quince", "home", "L", "q"),                                       # behind lime, the gateway
              mach("kumquat", "friend", "F", "k"),
              mach("lychee", "home", "F", "y"),                                       # carried over to the friend's
              mach("medlar", "home"),                                                 # reports nothing: as written
              mach("fig", "Office 2", "O", "o"), mach("plum", "office-2", "O", "u"), mach("kiwi", "office-2", "O", "w")]
        desks = mt.desktops({"annas-laptop": {}, "pentest-stick": {}, "office-pc": {"kind": "managed"}, "on-the-road": {}},
                            {"annas-laptop": {"state": "on", "facts": {"place": "L"}},       # at home, on lime's network
                             "pentest-stick": {"state": "away", "facts": {"place": "F"}},
                             "office-pc": {"state": "never", "facts": {}},
                             "on-the-road": {"state": "on", "facts": {"place": "train"}}})
        mt.where(ms, desks)
        site = {m["name"]: m["site"] for m in ms}
        self.assertEqual(site, {"sorbet": "home", "papaya": "home", "lime": "home", "quince": "home", "kumquat": "friend",
                                "lychee": "friend", "medlar": "home", "fig": "office-2", "plum": "office-2", "kiwi": "office-2"})
        self.assertEqual([m["name"] for m in ms if m["written_site"] != m["site"]], ["lychee", "fig"])
        self.assertEqual([m["name"] for m in ms if m["moved"]], ["lychee", "fig"])              # "moved here", in app and page
        self.assertEqual({d["name"]: d["site"] for d in desks},
                         {"annas-laptop": "home", "pentest-stick": "friend", "office-pc": "elsewhere", "on-the-road": "elsewhere"})
        # in the table: each desktop under its site's machines, a place nobody stands at last
        for m in ms:
            m.update(state="ok", phase="applied", modules=[])
        t = mt.table(ms, "", {}, desks)
        groups = [(g["site"], [m["name"] for m in g["machines"]], [d["name"] for d in g["desktops"]]) for g in t["groups"]]
        self.assertEqual(groups[0][0], mt.MASTERS)
        self.assertEqual(groups[1:], [("friend", ["kumquat", "lychee"], ["pentest-stick"]),
                                      ("home", ["lime", "medlar", "papaya", "quince"], ["annas-laptop"]),
                                      ("office-2", ["fig", "kiwi", "plum"], []),
                                      ("elsewhere", [], ["office-pc", "on-the-road"])])
        self.assertFalse(t["groups"][-1]["fine"])                                    # no machine there: nothing to call fine
        # the filter: by name, by site, role:desktop; by state or part it is about the machines
        names = lambda q: sorted(d["name"] for g in mt.table(ms, q, {}, desks)["groups"] for d in g["desktops"])   # noqa: E731
        self.assertEqual(names("site:friend"), ["pentest-stick"])
        self.assertEqual(names("anna"), ["annas-laptop"])
        self.assertEqual(names("role:desktop"), ["annas-laptop", "office-pc", "on-the-road", "pentest-stick"])
        self.assertEqual(sorted(m["name"] for g in mt.table(ms, "role:desktop", {}, desks)["groups"] for m in g["machines"]), [])
        for q in ("state:down", "part:dns", "role:node"):
            self.assertEqual(names(q), [], q)
        # a desktop's row
        rows = {d["name"]: d for d in desks}
        self.assertEqual((rows["office-pc"]["kind"], rows["office-pc"]["state"]), ("Managed desktop", "not joined"))
        self.assertEqual((rows["annas-laptop"]["kind"], rows["annas-laptop"]["state"], rows["annas-laptop"]["level"]), ("Desktop", "on", "ok"))
        self.assertEqual([(d["state"], d["line"]) for d in mt.desktops({"x": {}}, None, "no control node to ask (Controllers)")],
                         [("–", "no control node to ask (Controllers)")])
        self.assertEqual((mt.kind("node"), mt.kind("master"), mt.kind("node-gw"), mt.kind("node", "sorbet")),
                         ("Node", "Master", "Gateway node", "Standby master of sorbet"))

    def test_the_table_for_a_controller_is_the_pages_rows_and_nothing_more(self):
        """GET /api/machine-table (kiwi-app): table()'s answer with each row as the page shows it: a
        machine's name, state, role in words, standby, site and whether it was carried there; a desktop's
        name, state and site. No facts, no output, no address."""
        def mach(name, site, place, here, role="node", state="ok", standby_of=""):
            return m(name, state, site, role=role, standby_of=standby_of, facts={"place": place, "here": here},
                     output="its role log", address="192.0.2.9")
        ms = [mach("sorbet", "hoster", "dc", "s", role="master"), mach("sorbet-b", "hoster", "dc", "b", role="master", standby_of="sorbet"),
              mach("papaya", "home", "A", "p"), mach("lime", "home", "A", "L", role="node-gw"),
              mach("kumquat", "friend", "F", "k", state="down"), mach("lychee", "home", "F", "y")]    # carried to the friend's
        desks = mt.desktops({"annas-laptop": {}, "spare": {}}, {"annas-laptop": {"state": "on", "facts": {"place": "L"}},
                                                               "spare": {"state": "never", "facts": {}}})
        mt.where(ms, desks)
        for x in ms:                        # as the page has them (web.machines_table)
            x["kind"] = mt.KIND.get(x["role"], x["role"])
        t = mt.table_json(mt.table(ms, "", {}, desks))
        ok = lambda n: {"key": "ok", "words": "OK", "level": "ok", "n": n}                       # noqa: E731
        row = lambda name, role, kind, site, st="ok", standby_of="", moved=False: {                 # noqa: E731
            "name": name, "st": st, "role": role, "kind": kind, "standby_of": standby_of, "site": site, "moved": moved}
        self.assertEqual(t, {
            "all": 6, "shown": 6, "filtered": False, "q": "",
            "counts": [{"key": "down", "words": "unreachable", "level": "bad", "n": 1}, ok(5)],
            "sites": ["elsewhere", "friend", "home", "hoster"],
            "groups": [
                {"site": "Masters", "masters": True, "level": "ok", "fine": True, "counts": [ok(2)], "desktops": [],
                 "machines": [row("sorbet", "master", "Master", "hoster"),
                              row("sorbet-b", "master", "Standby master of sorbet", "hoster", standby_of="sorbet")]},
                {"site": "friend", "masters": False, "level": "bad", "fine": False, "desktops": [],
                 "counts": [{"key": "down", "words": "unreachable", "level": "bad", "n": 1}, ok(1)],
                 "machines": [row("kumquat", "node", "Node", "friend", st="down"), row("lychee", "node", "Node", "friend", moved=True)]},
                {"site": "home", "masters": False, "level": "ok", "fine": True, "counts": [ok(2)],
                 "machines": [row("lime", "node-gw", "Gateway node", "home"), row("papaya", "node", "Node", "home")],
                 "desktops": [{"name": "annas-laptop", "state": "on", "site": "home"}]},
                {"site": "elsewhere", "masters": False, "level": "plain", "fine": False, "counts": [], "machines": [],
                 "desktops": [{"name": "spare", "state": "not joined", "site": "elsewhere"}]}]})
        import json
        for gone in ("facts", "output", "192.0.2.9", "place"):
            self.assertNotIn(gone, json.dumps(t))
        # the page's filter, parsed by the same code
        t = mt.table_json(mt.table(ms, "site:friend  lych", {}, desks))
        self.assertEqual((t["all"], t["shown"], t["filtered"], t["q"]), (6, 1, True, "site:friend lych"))
        self.assertEqual([(g["site"], [x["name"] for x in g["machines"]]) for g in t["groups"]], [("friend", ["lychee"])])
        self.assertEqual([d["name"] for g in mt.table_json(mt.table(ms, "role:desktop", {}, desks))["groups"] for d in g["desktops"]],
                         ["annas-laptop", "spare"])

    def test_a_machine_without_the_agent_says_where_it_stands_through_a_direct_look(self):
        """A network without a control node has no agent and no salt on its machines: they say their
        router's card as it is, and kiwi-server sums it with the network's salt, as the agent would, and
        keeps only the sum (2 Dec 2026, tried on kiwi2: damson at home, crumble at the hoster)."""
        import hashlib
        from kiwiserver import facts
        raw = facts.parse("gwmac=AA:BB:CC:DD:EE:FF\nmac=11:22:33:44:55:66\n")
        self.assertEqual(raw["gwmac"], "AA:BB:CC:DD:EE:FF")
        m = facts.place_from_raw(dict(raw), "salt")
        self.assertNotIn("gwmac", m)
        self.assertEqual(m["place"], hashlib.sha256(b"salt\naa:bb:cc:dd:ee:ff").hexdigest()[:16])     # as the agent sums it
        self.assertEqual(m["here"], hashlib.sha256(b"salt\n11:22:33:44:55:66").hexdigest()[:16])
        agent = facts.place_from_raw(dict(raw, place="fromagent", here="agenthere"), "salt")              # the agent's own sums win
        self.assertEqual((agent["place"], agent["here"]), ("fromagent", "agenthere"))
        self.assertEqual(facts.place_from_raw(dict(raw), "")["place"], "")                             # no salt: nothing guessed
        self.assertIn("kv gwmac", facts.PROBE)

    def test_a_desktops_settings_are_checked_the_same_in_app_and_page(self):
        """Its tunnel and the rings that open its disk, on a desktop's Settings (2 Dec 2026)."""
        from kiwiserver.util import KiwiError
        rings = ["away", "home"]
        # a person's own computer: its tunnel is theirs
        b = mt.desk_settings({"tunnel": "off", "tunnel_choice": True}, rings=["home"], network_rings=rings)
        self.assertEqual(b, {"unlock": {"rings": ["home"]}})
        with self.assertRaisesRegex(KiwiError, "its person's"):
            mt.desk_settings({}, tunnel="split", network_rings=rings)
        with self.assertRaisesRegex(KiwiError, "its person's"):
            mt.desk_settings({}, choice=True, network_rings=rings)
        self.assertEqual(mt.desk_settings({}, tunnel="", choice=False, network_rings=rings), {})
        # a managed desktop: the network sets it, full unless said, and whether its person may change it
        m = mt.desk_settings(b, managed=True, tunnel="split", network_rings=rings)
        self.assertEqual(m, {"kind": "managed", "tunnel": "split", "unlock": {"rings": ["home"]}})
        self.assertEqual(mt.desk_settings(m, tunnel="full", network_rings=rings), {"kind": "managed", "unlock": {"rings": ["home"]}})
        may = mt.desk_settings(m, choice=True, network_rings=rings)
        self.assertEqual((may["tunnel"], may["tunnel_choice"]), ("split", True))
        self.assertEqual(mt.desk_settings(may, choice=False, network_rings=rings), m)
        self.assertEqual(mt.desk_settings(may, managed=False, network_rings=rings), {"unlock": {"rings": ["home"]}})
        # off: no choice (it is between full and split)
        self.assertNotIn("tunnel_choice", mt.desk_settings(may, tunnel="off", network_rings=rings))
        with self.assertRaisesRegex(KiwiError, "no user choice"):
            mt.desk_settings(m, tunnel="off", choice=True, network_rings=rings)
        self.assertEqual(mt.desk_settings(m, managed=False, network_rings=rings), {"unlock": {"rings": ["home"]}})  # its person's again
        for bad in (dict(managed=True, tunnel="loud"), dict(managed=True, choice="maybe"), dict(rings=["nowhere"])):
            with self.assertRaises(KiwiError, msg=bad):
                mt.desk_settings({}, network_rings=rings, **bad)
        # its apps: a managed desktop's, each id checked, once each
        m = mt.desk_settings({"kind": "managed"}, apps="org.gimp.GIMP, org.gimp.GIMP\norg.mozilla.firefox")
        self.assertEqual(m, {"kind": "managed", "apps": ["org.gimp.GIMP", "org.mozilla.firefox"]})
        self.assertEqual(mt.desk_settings(m, apps=[]), {"kind": "managed"})
        with self.assertRaisesRegex(KiwiError, "its person installs them"):
            mt.desk_settings({}, apps=["org.gimp.GIMP"])
        self.assertEqual(mt.desk_settings({"unlock": {"rings": ["home"], "threshold": 1}}, rings=[], network_rings=rings),
                         {"unlock": {"threshold": 1}})                            # what else it has stays
        self.assertEqual(mt.rings_of({"hosts": {"a": {"node": {"modules": ["tang"], "tang": {"rings": {"home": "7500"}}}},
                                                "m": {"role": "master", "master": {"modules": ["vpn-server", "tang"],
                                                                                   "tang": {"rings": {"away": "7501"}}}},
                                                "n": {"node": {"tang": {"rings": {"old": "7502"}}}}, "x": None}}), ["away", "home"])
        # the tang module without rings written serves its own default ring, as the app's ring picker says
        self.assertEqual(mt.ring_holders({"hosts": {"b": {"node": {"modules": ["vpn-client", "tang"]}}}}), {"infra": "b"})
        # installed over the VPN: yes or no, said either way, and gone when it is off
        self.assertEqual(mt.desk_install({}, over_vpn="yes"), {"install": {"over_vpn": True}})
        self.assertEqual(mt.desk_install({"install": {"over_vpn": True}}, over_vpn=False), {})
        self.assertIs(mt.install_of({})["over_vpn"], False)
        with self.assertRaisesRegex(KiwiError, "yes or no"):
            mt.desk_install({}, over_vpn="maybe")
        # one that a desktop's boot cannot reach: said where it is ticked (the managed desktop's test drive, 16 Dec 2026)
        self.assertEqual(mt.ring_gaps({"hosts": {
            "a": {"network": {"address": "192.168.1.4/24"}, "node": {"modules": ["tang"], "tang": {"rings": {"home": "7500"}}}},
            "b": {"network": {"dhcp": True}, "node": {"modules": ["tang"], "tang": {"rings": {"far": "7500"}}}},
            "m": {"role": "master", "master": {"modules": ["vpn-server", "tang"], "vpn-server": {"wg_host": "203.0.113.7"},
                                               "tang": {"rings": {"away": "7501"}}}}}}),
            {"far": "On b, which has no static IP address: the desktop cannot reach it at boot"})
        # what "as it was added" is, in app and page alike: its VPN file says it
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "desk.conf")
            self.assertEqual(mt.added_mode(conf), "split")                         # added elsewhere: no file here
            with open(conf, "w") as fh:
                fh.write("[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\n")
            self.assertEqual(mt.added_mode(conf), "full")
            with open(conf, "w") as fh:
                fh.write("[Peer]\nAllowedIPs = 10.8.0.0/24\n")
            self.assertEqual(mt.added_mode(conf), "split")

    def test_what_a_filter_lets_through(self):
        ms = [m("lychee", "down", "Main building", modules=["dns", "cloud"]), m("lime", "down", "Main building", locked=True),
              m("fig", "ok", "CEO", role="master", kind="Master")]
        t = lambda q: [x["name"] for g in mt.table(ms, q, {"dns": "DNS server (Pi-hole)", "cloud": "Files (Nextcloud)"})["groups"]
                       for x in g["machines"]]
        self.assertEqual(t(""), ["fig", "lychee", "lime"])                          # the master, then by site, the worst first
        self.assertEqual(t("state:down"), ["lychee"])                               # lime waits for its key
        self.assertEqual(t("state:unlock"), ["lime"])
        self.assertEqual(t("state:ok"), ["fig"])                                  # by its word too
        self.assertEqual(t("state:down state:fine"), ["fig", "lychee"])             # the same key twice: either
        self.assertEqual(t("site:main"), ["lychee", "lime"])
        self.assertEqual(t("site:main-building li"), ["lime"])                      # and a part of a name
        self.assertEqual(t("part:dns"), ["lychee"])
        self.assertEqual(t("part:pi-hole"), ["lychee"])                             # by the part's title
        self.assertEqual(t("role:master"), ["fig"])
        self.assertEqual(t("site:nowhere"), [])

    def test_counts_and_sites(self):
        ms = [m("a", "ok"), m("b", "warn"), m("c", "warn"), m("d", "down", "CEO"), m("e", "ok", "CEO")]
        t = mt.table(ms)
        self.assertEqual([(c["key"], c["n"], c["words"]) for c in t["counts"]],
                         [("down", 1, "unreachable"), ("warn", 2, "warnings"), ("ok", 2, "OK")])
        self.assertEqual([(g["site"], g["level"], g["fine"]) for g in t["groups"]], [("CEO", "bad", False), ("home", "warn", False)])
        self.assertEqual((t["all"], t["shown"], t["filtered"]), (5, 5, False))
        self.assertTrue(mt.table([m("a")])["groups"][0]["fine"])

    def test_masters_are_a_group_of_their_own(self):
        ms = [m("lychee"), m("sorbet", role="master", kind="Master"), m("sorbet-b", role="master", standby_of="sorbet"),
              m("far", "down", "Abroad", role="master")]
        t = mt.table(ms)
        self.assertEqual([(g["site"], g["masters"], [x["name"] for x in g["machines"]]) for g in t["groups"]],
                         [("Masters", True, ["far", "sorbet", "sorbet-b"]), ("home", False, ["lychee"])])
        self.assertEqual([x["name"] for g in mt.table(ms, "site:abroad")["groups"] for x in g["machines"]], ["far"])   # its site still filters

    def test_a_count_toggles_its_filter(self):
        self.assertEqual(mt.toggled("", "state", "down"), "state:down")
        self.assertEqual(mt.toggled("site:ceo state:warn", "state", "down"), "site:ceo state:down")
        self.assertEqual(mt.toggled("site:ceo state:down", "state", "down"), "site:ceo")

    def test_the_devices_table(self):
        rows = [{"name": "annas-phone", "address": "10.9.3.2", "group": "family", "split": False},
                {"name": "laptop", "address": "10.9.3.3", "group": "family", "split": True},
                {"name": "desk-07", "address": "10.9.8.9", "group": "staff", "split": True},
                {"name": "old", "address": "", "group": "", "split": False}]
        t = lambda q: [d["name"] for d in mt.device_table(rows, q)["devices"]]
        self.assertEqual(t(""), ["annas-phone", "laptop", "desk-07", "old"])        # by group, then name; no group last
        self.assertEqual(t("group:staff"), ["desk-07"])
        self.assertEqual(t("group:staff group:family"), ["annas-phone", "laptop", "desk-07"])
        self.assertEqual(t("lap"), ["laptop"])
        self.assertEqual(t("10.9.8"), ["desk-07"])                                  # the start of an address
        self.assertEqual(t("group:family phone"), ["annas-phone"])
        full = mt.device_table(rows, "group:family")
        self.assertEqual(full["groups"], [{"group": "family", "n": 2}, {"group": "staff", "n": 1}])
        self.assertEqual((full["all"], full["shown"], full["filtered"]), (4, 2, True))
        self.assertEqual(full["site_names"], [])                                    # one network, no sites known: one table

    def test_the_devices_by_the_site_of_their_master(self):
        rows = [{"name": "annas-phone", "group": "family", "site": "Main building", "master": "gate"},
                {"name": "desk-07", "group": "staff", "site": "HQ abroad", "master": "gate2"},
                {"name": "desk-08", "group": "staff", "site": "HQ abroad", "master": "gate2"},
                {"name": "old", "group": "", "site": "", "master": ""}]
        t = mt.device_table(rows)
        self.assertEqual(t["site_names"], ["HQ abroad", "Main building"])
        self.assertEqual([(g["site"], [d["name"] for d in g["devices"]]) for g in t["sites"]],
                         [("HQ abroad", ["desk-07", "desk-08"]), ("Main building", ["annas-phone"]), ("", ["old"])])
        self.assertEqual([d["name"] for d in mt.device_table(rows, "site:hq-abroad")["devices"]], ["desk-07", "desk-08"])
        self.assertEqual([d["name"] for d in mt.device_table(rows, "site:main-building group:staff")["devices"]], [])

    def test_many_machines_stay_fast(self):
        import time
        ms = [m("node%03d" % i, "ok", "site%d" % (i % 5), modules=["dns"]) for i in range(1000)]
        # this thread's own CPU time (2 ms here): neither a busy computer nor another thread's turn with the GIL counts,
        # as wall time did (0.52 s with several suites at once)
        t0 = time.thread_time()
        t = mt.table(ms, "part:dns site:site3")
        self.assertEqual(t["shown"], 200)
        self.assertLess(time.thread_time() - t0, 0.5)


class TestParts(unittest.TestCase):
    def test_the_parts_every_machine_has_come_last(self):
        """The column shows the start of the list: it began with "VPN connection, Web address" in every row."""
        self.assertEqual(mt.parts_first(["vpn-client", "reverse-proxy", "cloud", "vault", "backup", "control"]),
                         ["cloud", "vault", "control", "vpn-client", "reverse-proxy", "backup"])
        self.assertEqual(mt.parts_first(["vpn-client", "backup"]), ["vpn-client", "backup"])
        self.assertEqual(mt.parts_first(None), [])


class TestTwoMasters(unittest.TestCase):
    """docs/design/one-address.md: what the page and the app show of two masters in use. A device has one address on both."""
    A = {"name": "gate", "mesh": "10.8.0.0/16", "address": "10.8.0.1", "dns": "10.8.0.1", "wg_host": "a.example"}
    B = {"name": "gate-b", "mesh": "10.9.0.0/16", "address": "10.8.0.2", "dns": "10.9.0.2", "wg_host": "b.example"}
    PHONE = ("[Interface]\nPrivateKey = k\nAddress = 10.8.5.4/16\nDNS = 10.8.0.1, 10.9.0.2\n\n[Peer]\nPublicKey = a\n"
             "AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = a.example:51820\n\n[Peer]\nPublicKey = b\nAllowedIPs = 10.9.0.0/16\n"
             "Endpoint = b.example:51820\n")

    def test_one_master_shows_nothing(self):
        self.assertEqual(mt.masters_in_use({"masters": [self.A]}), [])
        self.assertEqual(mt.masters_in_use({}), [])
        self.assertEqual(mt.masters_now([], [m("gate")]), ([], ""))
        self.assertEqual(mt.device_places({"gate": self.PHONE}, []), [])
        self.assertEqual(mt.internet_master(self.PHONE, []), "")
        self.assertEqual(mt.desk_exit({"exit": "b"}, []), "")

    def test_each_master_with_whether_it_answers(self):
        two = mt.masters_in_use({"masters": [self.A, self.B]})
        got, line = mt.masters_now(two, [m("gate"), m("gate-b", "down")])
        self.assertEqual([(x["name"], x["mesh"], x["words"], x["level"]) for x in got],
                         [("gate", "10.8.0.0/16", "reachable", "ok"), ("gate-b", "10.9.0.0/16", "unreachable", "bad")])
        self.assertEqual(line, "gate-b is unreachable: gate carries the network until it is back")
        self.assertEqual(mt.masters_now(two, [m("gate", "warn"), m("gate-b")])[1], "")              # both answer
        self.assertEqual(mt.masters_now(two, [m("gate", "down"), m("gate-b", "down")])[1], "")      # nobody carries it
        self.assertEqual(mt.masters_now(two, [])[0][0]["words"], "pending")                  # not looked at yet
        waits = mt.masters_now(two, [m("gate", "down", locked=True), m("gate-b")])
        self.assertEqual((waits[0][0]["words"], waits[0][0]["level"], waits[1]), ("waiting for unlock", "warn", ""))
        # machines that get no answer from one that answers elsewhere: named beside it; not while it is down for everyone
        lost = [m(n, "warn", facts={"masters_away": [{"name": "gate-b", "other": "gate"}]}) for n in ("fig", "mango")]
        self.assertEqual([x["away_from"] for x in mt.masters_now(two, [m("gate"), m("gate-b")] + lost)[0]], ["", "unreachable from fig, mango"])
        self.assertEqual([x["away_from"] for x in mt.masters_now(two, [m("gate"), m("gate-b", "down")] + lost)[0]], ["", ""])
        self.assertEqual(mt.mesh_of(two), {"gate": "", "gate-b": "10.9.0.0/16"})     # only a second master has a range of its own

    def test_a_devices_address_on_each_and_who_carries_its_internet(self):
        two = [self.A, self.B]
        places = mt.device_places({"gate": self.PHONE}, two)
        self.assertEqual(places, [{"master": "gate", "address": "10.8.5.4"}, {"master": "gate-b", "address": "10.8.5.4"}])
        self.assertEqual(mt.places_by(places), [("10.8.5.4", ["gate", "gate-b"])])             # said once
        self.assertEqual(mt.peer_masters(self.PHONE, two), ["gate", "gate-b"])
        self.assertEqual(mt.internet_master(self.PHONE, two), "gate")
        split = self.PHONE.replace("0.0.0.0/0, ::/0", "10.8.0.0/16")
        self.assertEqual(mt.internet_master(split, two), "")                         # only the network: its own Internet
        # a computer: a config per master (its agent makes a connection each)
        desk_a = "[Interface]\nAddress = 10.8.0.40/24\n[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = a.example:51820\n"
        desk_b = "[Interface]\nAddress = 10.8.0.40/24\n[Peer]\nAllowedIPs = 10.9.0.0/16\nEndpoint = b.example:51820\n"
        self.assertEqual([x["address"] for x in mt.device_places({"gate": desk_a, "gate-b": desk_b}, two)], ["10.8.0.40", "10.8.0.40"])
        half = mt.device_places({"gate": desk_a}, two)
        self.assertEqual(mt.places_by(half), [("10.8.0.40", ["gate"]), ("", ["gate-b"])])      # not on B yet
        # both masters behind one name: a second master's peer is known by its range, the other is the one left
        same = self.PHONE.replace("b.example", "a.example")
        self.assertEqual(mt.internet_master(same, two), "gate")
        rows = [{"name": "annas-phone", "address": "10.8.5.4", "places": places}]
        self.assertEqual([d["name"] for d in mt.device_table(rows, "10.8.5")["devices"]], ["annas-phone"])

    def test_a_desktops_internet_as_its_agent_says(self):
        two = [self.A, self.B]
        self.assertEqual(mt.desk_exit({"exit": "a"}, two), "gate")
        self.assertEqual(mt.desk_exit({"exit": "b"}, two), "gate-b")
        self.assertEqual(mt.desk_exit({}, two), "")                                  # not everything through the VPN
        # where its connection asks its master: its first connection goes to its group's exit, which may be B
        self.assertEqual(mt.desk_exit({"exit": "a", "exit_via": "10.9.0.2"}, two), "gate-b")
        self.assertEqual(mt.desk_exit({"exit": "b", "exit_via": "10.8.0.1"}, two), "gate")
        self.assertEqual(mt.desk_exit({"exit": "a", "exit_via": "10.9.0.2"}, []), "")    # one master: nothing to say

    def test_a_computers_internet_goes_by_its_groups_exit(self):
        """A computer has a config per master; its agent's first connection goes to its group's exit."""
        two = [self.A, self.B]
        desk_a = "[Interface]\nAddress = 10.8.5.40/24\n[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = a.example:51820\n"
        desk_b = "[Interface]\nAddress = 10.8.5.40/24\n[Peer]\nAllowedIPs = 0.0.0.0/0\nEndpoint = b.example:51820\n"
        both, groups = {"gate": desk_a, "gate-b": desk_b}, {"family": "10.8.5.0/24", "devices": "10.8.3.0/24"}
        self.assertEqual(mt.internet_of(both, two, groups, {"family": "gate-b"}), "gate-b")
        self.assertEqual(mt.internet_of(both, two, groups, {"devices": "gate-b"}), "gate")      # another group's
        self.assertEqual(mt.internet_of(both, two, groups, {}), "gate")
        self.assertEqual(mt.internet_of({"gate": desk_a}, two, groups, {"family": "gate-b"}), "gate")   # no place on B yet
        self.assertEqual(mt.internet_of({"gate": self.PHONE}, two, groups, {"family": "gate-b"}), "gate")   # a phone: its config
        self.assertEqual(mt.internet_of({}, two), "")


if __name__ == "__main__":
    unittest.main()
