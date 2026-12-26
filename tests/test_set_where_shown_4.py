"""UI build 4 (26 Dec 2026), backlog 514 "set where shown" (the owner: a row that states how a thing is set leads to where
it is set, or sets it in place): the rows of a machine's System fold, Devices, a desktop's pages and Backups, by the list
notes/set-where-shown-2026-12-26.md. The System fold says its settings in one group of kiwiserver.ui now, the same on
the page, in Kiwi Server and for Kiwi; Automatic OS updates is a switch there and the maintenance window opens to its days,
start and length, each set in place through the Settings form's own fields."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_ui import made_up_desktop, made_up_net  # noqa: E402  (it puts tests/drills on the path)
from kiwiserver import ui, uihtml  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def read(*path):
    with open(os.path.join(ROOT, *path)) as fh:
        return fh.read()


class Ctx:
    """What a page's draw needs of it: a path as a link, a set-here as the page's act makes it, every other `do` a form."""
    tok = ""

    @staticmethod
    def act(go, label=""):
        if go and go.startswith("/"):
            return {"href": go}
        if go and go.startswith("set-here:"):
            got = ui.set_here_parts(go.partition(":")[2])
            return {"post": "/hosts/%s/settings" % got[2], "fields": {"f:" + got[0]: got[1], "back": "details"}} if got else None
        if go and go.startswith("device-group:"):
            return {"href": "/devices/%s/group" % go.partition(":")[2]}
        return {"post": "/run"}

    @staticmethod
    def slot(name, part):
        return ""


def machine(**listed):
    base = {"role": "node", "phase": "applied", "applied": 5, "hostname": "quince.home", "modules": ["cloud", "backup"],
            "address": "dhcp", "target": "ucore", "disk": "/dev/sda", "vpn_open": [],
            "updates": {"enabled": True, "days": ["Sun"], "time": "03:30", "length_minutes": 90}}
    base.update(listed)
    return ui.machine("quince", base, {"ok": True, "state": "ok", "facts": {}})


def settings_of(m, titles=None):
    fold = next(p for p in ui.machine_overview(m, titles=titles) if p["kind"] == "fold")
    self_ = fold["parts"][0]
    assert self_["title"] == "Settings" and fold["parts"][-1] == {"kind": "slot", "name": "details"}
    return {r["title"]: r for r in self_["rows"]}


class SystemFold(unittest.TestCase):
    def test_each_setting_leads_to_its_field(self):
        rows = settings_of(machine(vpn_open=[{"app": "cloud", "ports": [443], "proto": "tcp"}]), {"cloud": "Files (Nextcloud)"})
        at = "/hosts/quince?tab=settings&section="
        self.assertEqual({t: r.get("go") for t, r in rows.items() if r.get("go")}, {
            "Name": at + "base:Machine", "Operating system": at + "base:Machine", "Role": at + "base:Machine", "Apps": at + "parts",
            "Install disk": at + "base:Machine", "IP address": at + "base:LAN", "Open on the VPN": "/access"})
        self.assertEqual((rows["Name"]["value"], rows["Operating system"]["value"], rows["Role"]["value"], rows["IP address"]["value"],
                          rows["Install disk"]["value"]), ("quince.home", "ucore", "node", "by DHCP", "/dev/sda"))
        self.assertEqual(rows["Apps"]["parts"], [["cloud", "Files (Nextcloud)"], ["backup", ""]])
        # never in place (the list: they rename, re-address or wipe): only a link, no switch, no choice
        for t in ("Name", "Operating system", "Role", "Install disk", "IP address", "Open on the VPN"):
            self.assertFalse(rows[t].get("switch") or rows[t].get("choice") or rows[t].get("expand"), t)

    def test_a_second_masters_range_for_phones_leads_to_its_vpn_server(self):
        m = machine(role="master")
        m["mesh"] = "10.9.0.0/16"
        r = settings_of(m)["Range for phones"]
        self.assertEqual((r["value"], r["go"], r["info"]), ("10.9.0.0/16", "/hosts/quince?tab=settings&section=mod:vpn-server", ui.MESH_INFO))
        self.assertNotIn("Range for phones", settings_of(machine()))

    def test_automatic_os_updates_is_a_switch_and_its_window_opens_to_its_three_fields(self):
        rows = settings_of(machine())
        sw = rows["Automatic OS updates"]["switch"]
        self.assertEqual((sw["on"], sw["do"]), (True, "set-here:updates.enabled:no:quince"))
        window = rows["Maintenance window"]
        self.assertEqual(window["sub"], "Sunday from 03:30 for 1 h 30 min")
        inside = {r["title"]: r for r in window["expand"]}
        self.assertEqual(list(inside), ["Days", "Start", "Length", "OS updates settings"])
        self.assertEqual((inside["Days"]["choice"]["value"], inside["Days"]["choice"]["do"]), ("Sun", "set-here:updates.days:%s:quince"))
        self.assertIn(("Mon Tue Wed Thu Fri Sat Sun", "Every day"), inside["Days"]["choice"]["options"])
        self.assertEqual((inside["Start"]["choice"]["value"], inside["Start"]["choice"]["do"]), ("03:30", "set-here:updates.time:%s:quince"))
        self.assertEqual(len(inside["Start"]["choice"]["options"]), 48)
        self.assertEqual((inside["Length"]["choice"]["value"], inside["Length"]["choice"]["options"][2]), ("90", ("90", "1 h 30 min")))
        self.assertEqual(inside["OS updates settings"]["go"], "/hosts/quince?tab=settings&section=base:OS%20updates")

    def test_a_window_set_otherwise_is_among_the_choices_as_it_is(self):
        inside = {r["title"]: r["choice"] for r in settings_of(machine(updates={
            "enabled": True, "days": ["wed", "Mon"], "time": "04:15", "length_minutes": 45}))["Maintenance window"]["expand"] if r.get("choice")}
        self.assertEqual(inside["Days"]["value"], "Mon Wed")
        self.assertEqual(inside["Days"]["options"][0], ("Mon Wed", "Monday, Wednesday"))
        self.assertIn(("04:15", "04:15"), inside["Start"]["options"])
        self.assertIn(("45", "45 min"), inside["Length"]["options"])
        # no days named: every day, as its timer takes it
        days = {r["title"]: r for r in settings_of(machine(updates={"enabled": True, "days": [], "time": "03:30", "length_minutes": 90}))[
            "Maintenance window"]["expand"]}["Days"]["choice"]
        self.assertEqual(days["value"], "Mon Tue Wed Thu Fri Sat Sun")

    def test_updates_off_turn_on_and_its_window_waits(self):
        rows = settings_of(machine(updates={"enabled": False, "days": ["Sun"], "time": "03:30", "length_minutes": 90}))
        self.assertEqual(rows["Automatic OS updates"]["switch"]["do"], "set-here:updates.enabled:yes:quince")
        self.assertEqual(rows["Automatic OS updates"]["sub"], "Off: only Update installs them")
        self.assertNotIn("Maintenance window", rows)

    def test_installed_updates_and_an_overlap_are_said_there(self):
        m = machine(updates_why="After its Tang servers' machines", updates_overlap={"title": "Maintenance windows overlap",
                                                                                    "line": "papaya restarts then too", "info": ""})
        m["facts"]["reboot"] = True
        rows = settings_of(m)
        self.assertEqual(rows["Automatic OS updates"]["sub"], "Installed: it reboots in its maintenance window")
        self.assertEqual(rows["Maintenance window"]["info"], "After its Tang servers' machines")
        self.assertEqual((rows["Maintenance windows overlap"]["sub"], rows["Maintenance windows overlap"]["icon"][1]),
                         ("papaya restarts then too", "warn"))

    def test_only_the_window_fields_are_set_in_place(self):
        self.assertEqual(ui.SET_HERE, ("updates.enabled", "updates.days", "updates.time", "updates.length_minutes"))
        self.assertEqual(ui.set_here_parts("updates.time:03:30:quince"), ("updates.time", "03:30", "quince"))
        self.assertEqual(ui.set_here_parts("updates.days:Sat Sun:quince"), ("updates.days", "Sat Sun", "quince"))
        for bad in ("hostname:evil:quince", "disk:/dev/sdb:quince", "updates.enabled:yes:", "network.address:1.2.3.4/24:quince"):
            self.assertIsNone(ui.set_here_parts(bad), bad)

    def test_the_made_up_network_has_it_on_every_side(self):
        net = made_up_net()
        place = ui.machine_place(net, "papaya")
        fold = next(p for p in place["parts"] if p["kind"] == "fold")
        self.assertEqual(fold["parts"][0]["title"], "Settings")
        json.dumps(place)               # (Kiwi reads it as it is)

    def test_the_page_draws_the_switch_and_the_choices_as_posts_back_to_the_fold(self):
        html = str(uihtml.draw([ui.group("Settings", list(settings_of(machine()).values()))], Ctx()))
        self.assertIn('action="/hosts/quince/settings"', html)
        self.assertIn('<input type="hidden" name="f:updates.enabled" value="no"><input type="hidden" name="back" value="details">', html)
        self.assertIn('<select class="adw-select" name="f:updates.time"', html)
        self.assertIn('<span class="adw-parts"><span class="ks-part">cloud</span>', html)

    def test_each_side_draws_its_own_rows_without_the_moved_ones(self):
        page = read("lib", "kiwiserver", "web.py")
        self.assertIn('{% if not ui_body %}{% if m.vpn_open %}<dt>Open on the VPN', page)      # (the classic look keeps them)
        self.assertIn('if verb == "set-here":', page)
        self.assertIn('back = "/hosts/%s?details=1#details" % host if host and str(sent.get("back") or "") == "details" else ""', page)
        app = read("gui", "kiwi-server-gui")
        self.assertIn('self.network_group(name, st, live, f, shared=True)', app)
        self.assertIn('self.deploy_group(name, st, f, shared=True)', app)
        self.assertIn('"set-here": lambda: self.set_here(rest),', app)
        self.assertIn('changes, wrong = formmod.changes(groups, {field: value})', app)
        self.assertIn('uimod.machine_overview(self.ui_machine(name), titles=self.part_titles())', app)


class DevicesLeadThere(unittest.TestCase):
    def test_an_exit_leads_to_its_groups_access_rules(self):
        d = {"name": "annas-phone", "group": "family", "address": "10.9.3.2", "internet": "papaya", "split": False}
        entry = next(e for e in ui.device_row(d, groups=True)["menu"] if e["label"] == "Exit through…")
        self.assertEqual(entry["do"], "/access#who-family")
        # no group: its exit is the first master of its config, and no field sets it (reported, not invented)
        self.assertNotIn("Exit through…", [e["label"] for e in ui.device_row(dict(d, group=""))["menu"]])
        self.assertNotIn("Exit through…", [e["label"] for e in ui.device_row(dict(d, internet=""))["menu"]])

    def test_no_vpn_groups_leads_to_access_rules(self):
        place = ui.vpn_group_place("annas-phone", {"address": "10.9.3.2", "group": ""}, [])
        status = place["parts"][-1]
        self.assertEqual((status["kind"], [(b["label"], b["do"]) for b in status["buttons"]]), ("status", [("Access rules", "/access")]))

    def test_each_device_in_no_group_leads_to_its_vpn_group(self):
        from test_ui import made_up_access
        note = ui.access(*made_up_access(), loose=["lone-phone", "old-tablet"])["parts"][-1]
        self.assertEqual(note["text"], "Devices in no group reach everything on the VPN: lone-phone, old-tablet.")
        self.assertEqual(ui.said_links(note["said"]), [{"words": "lone-phone", "go": "device-group:lone-phone"},
                                                       {"words": "old-tablet", "go": "device-group:old-tablet"}])
        html = str(uihtml.draw([note], Ctx()))
        self.assertIn('<a class="said" href="/devices/lone-phone/group">lone-phone</a>', html)
        self.assertEqual(ui.access(*made_up_access(), loose=[])["parts"][-1]["text"], "Devices in no group reach everything on the VPN.")


class DesktopLeadsThere(unittest.TestCase):
    def test_its_tunnel_leads_to_its_settings(self):
        v = made_up_desktop()
        v["report"] = dict(v["report"] or {}, facts=dict((v["report"] or {}).get("facts") or {}, network_mode="full"))
        rows = [r for p in ui.desktop_place(v, "overview")["parts"] for r in p.get("rows") or [] if r["title"] == "Tunnel"]
        self.assertEqual(rows[0]["go"], "/desktops/annas-laptop?tab=settings")

    def test_an_unmanaged_ones_user_choice_leads_to_devices_and_no_tang_to_disk_unlock(self):
        v = made_up_desktop(rings=[])
        rows = {r["title"]: r for p in ui.desktop_place(v, "settings")["parts"] for x in [p] + list(p.get("parts") or [])
                for r in x.get("rows") or []}
        self.assertNotEqual(v["block"].get("kind"), "managed")
        self.assertEqual(rows["User choice"]["go"], "/devices?q=annas-laptop")
        off = {r["title"]: r for p in ui.desktop_place(dict(v, on_vpn=False), "settings")["parts"]
               for x in [p] + list(p.get("parts") or []) for r in x.get("rows") or []}
        self.assertIsNone(off["User choice"].get("go"))        # (not on the VPN: no row of Devices)
        self.assertEqual(rows["LUKS password only"]["go"], "/unlock")


class BackupsLeadThere(unittest.TestCase):
    def test_a_backup_server_with_nobody_yet_leads_to_backups(self):
        m = {"name": "quince", "facts": {"backup_store": {"repos": [], "free_kib": 1024, "mount": "/var/mnt/backup"}}}
        rows = ui.stored_rows(m, {"machines": []})
        self.assertEqual((rows[0]["title"], rows[0]["go"]), ("No machine yet", "/backups"))

    def test_a_warm_standby_has_its_setting_under_its_menu(self):
        net = made_up_net()
        m = next(x for x in net["machines"] if x["ok"] and not x["new"] and x["phase"] == "applied")
        net["standby"] = {m["name"]: [{"part": "vault", "ready_on": "medlar", "age": 30}]}
        group = next(p for p in ui.machine_backups(m, net) if p.get("title") == "Warm standby")
        r = next(r for r in group["rows"] if r["title"] == "vault standby: medlar")
        self.assertEqual(r["menu"], [{"label": "Warm standby settings", "line": "Its setting under LAN",
                                      "do": "/hosts/%s?tab=settings&section=base:LAN" % m["name"]}])
        self.assertEqual(r["buttons"][0]["label"], "Switch over")             # (as before: a link, never a switch)


if __name__ == "__main__":
    unittest.main()
