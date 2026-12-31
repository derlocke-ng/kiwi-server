"""Add machine and Add device: one place per step (kiwiserver.ui.add_machine_place, add_device_place) that the control page,
Kiwi Server and Kiwi draw, and the command Kiwi Server runs for each form (addflow.command)."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "lib"))

from kiwiserver import addflow, addone, cli, ui  # noqa: E402

CATALOGUE = [{"name": "git", "title": "Forgejo", "category": "productivity", "summary": "Git server"},
             {"name": "dns", "title": "Pi-hole", "category": "network", "summary": "DNS and blocklists"}]
PRESETS = [("minimal", "VPN only", []), ("cloud", "Cloud", ["git"])]
FILLED = {"name": "fig", "address": "192.168.1.31", "code": "abcd-1234", "login": "odroid", "password": "pw once", "board": "odroidm1",
          "preset": "cloud", "modules": ["git", "dns"], "target": "ucore", "gateway": "192.168.1.1", "plain": "yes", "full": "yes"}


def fields_of(place):
    return {r["field"]["name"]: r for p in place["parts"][0]["parts"] for r in p.get("rows") or [] if r.get("field")}


class StepsTest(unittest.TestCase):
    def test_each_step_leads_to_the_next(self):
        first = ui.add_machine_place()
        self.assertEqual([r["go"] for r in first["parts"][0]["rows"]], ["/machines/add?kind=" + k for k, _t, _x in addflow.KINDS])
        second = ui.add_machine_place("home")
        self.assertEqual((second["back"]["to"], second["parts"][0]["title"]), ("/machines/add", addflow.ASK["way"]))
        self.assertEqual(second["parts"][0]["rows"][1]["go"], "/machines/add?kind=home&way=media")
        w = addflow.way("home", "media")
        form = ui.add_machine_place("home", w, fields=addflow.fields("media", "", PRESETS), catalogue=CATALOGUE)
        self.assertEqual((form["back"]["to"], form["parts"][0]["do"]), ("/machines/add?kind=home", "add-machine:media:home:media"))
        self.assertEqual([r["go"] for r in ui.add_device_place()["parts"][0]["rows"]], ["/add?kind=phone", "/add?kind=pc"])
        self.assertEqual([r["go"] for r in ui.add_device_place("pc")["parts"][0]["rows"]], ["/add?kind=pc&way=" + k for k, _t, _x in addone.PC_WAYS])

    def test_a_form_has_every_field_once_with_the_preset_ticked(self):
        for kind, _t, _x in addflow.KINDS:
            for alone in (True, False):
                for w in [w for w in addflow.ways(kind, alone, "sorbet") if w["form"] != "desktop"]:
                    flds = addflow.fields(w["form"], "", PRESETS, provider=("netcup", "netcup") if w["key"] == "netcup" else None)
                    place = ui.add_machine_place(kind, w, alone, "sorbet", flds, CATALOGUE, {"name": "fig"})
                    got = fields_of(place)
                    self.assertEqual(sorted(got), sorted(f["name"] for f in flds if f["type"] not in ("apps", "sign-in", "server")), w["key"])
                    self.assertEqual(got["name"]["field"]["value"], "fig")
                    self.assertEqual({f["name"] for f in flds if f["required"]}, {n for n, r in got.items() if r["field"].get("required")})
                    apps = [p for p in place["parts"][0]["parts"] if p["kind"] == "apps"]
                    self.assertEqual([p["on"] for p in apps], [["git"]] if "preset" in got else [], w["key"])
        # a network whose presets do not have the one suggested: the first
        place = ui.add_machine_place("home", addflow.way("home", "media"), fields=addflow.fields("media", "", PRESETS[:1]), catalogue=CATALOGUE)
        self.assertEqual(fields_of(place)["preset"]["field"]["value"], "minimal")

    def test_every_forms_command_is_one_kiwi_server_takes(self):
        for form, kind, has in (("stick", "home", "take-in 192.168.1.31 --code abcd-1234"), ("media", "home", "--home --address 192.168.1.31"),
                                ("debian", "home", "--take-over odroid@192.168.1.31 --password-stdin --accept-plain-disk"),
                                ("debian", "board", "--arch arm64"), ("board", "board", "--target armbian --board odroidm1 --accept-plain-disk"),
                                ("bare", "home", "bare --target ucore"), ("master", "rented", "master --address 192.168.1.31"),
                                ("standby", "rented", "standby --address 192.168.1.31"), ("router", "router", "openwrt --apply root@192.168.1.31 --full")):
            args, says = addflow.command(form, FILLED, kind)
            for word in has.split():
                self.assertIn(word, args, form)
            self.assertIn("{fleet}", args)
            self.assertNotIn("pw once", " ".join(args) + says)
            if form in ("stick", "media", "debian", "board"):
                self.assertEqual(args[args.index("--modules") + 1], "git,dns")
                self.assertIn("--gateway", args)
            cli.build_parser().parse_args(args)          # (an argument it does not know ends the test)
        self.assertNotIn("--accept-plain-disk", addflow.command("debian", dict(FILLED, plain=None))[0])
        self.assertNotIn("--full", addflow.command("router", dict(FILLED, full="no"))[0])

    def test_new_account_fields_follow_person(self):
        people = {"accounts": True, "names": [], "new_account": True}
        for place in [ui.add_controller_place(people), ui.add_device_place("phone", people=people)] + [
                ui.add_device_place("pc", way, people=people) for way in ("vpn", "desktop", "managed")]:
            rows = fields_of(place)
            start = list(rows).index("person")
            self.assertEqual(list(rows)[start:start + 3], ["person", "new_account", "display"])
            self.assertEqual(rows["person"]["field"]["options"][-1], {"value": "+", "label": "New account…"})
            self.assertEqual(rows["new_account"]["field"]["pattern"], ui.account_new_place()["parts"][0]["fields"][0]["pattern"])
            self.assertFalse(rows["display"]["field"].get("required"))
            if place["sub"] == "Managed desktop":
                self.assertNotIn("role", rows)
            else:
                self.assertIn("Viewer", rows["role"]["field"]["help"])
                if "manage" in rows:            # (right under the switch that shows it)
                    self.assertEqual(list(rows).index("role"), list(rows).index("manage") + 1)
                role = rows["role"]["field"]
                self.assertEqual((role["value"], role["options"][0]["value"]), ("", ""))
                self.assertEqual({o["label"] for o in role["options"][1:]}, {"Viewer", "Operator", "Admin", "Tech"})
        self.assertNotIn("new_account", fields_of(ui.device_person_place("pc", "", people, None)))

    def test_control_admins_still_accepts_role_for_roles(self):
        import contextlib
        import io
        from unittest import mock
        from kiwiserver import controlsync
        with mock.patch.object(controlsync, "admins_api", return_value={}) as admins, contextlib.redirect_stdout(io.StringIO()):
            for option in ("--roles", "--role", "--rol", "--ro"):
                args = cli.build_parser().parse_args(["control", "admins", "fleet.yaml", option, "on"])
                cli.cmd_control(args)
                self.assertEqual(admins.call_args.args[-1], "on")

    def test_control_add_and_invite_account_options(self):
        import contextlib
        import io
        import json
        from unittest import mock
        from kiwiserver import controlsync, util
        api = mock.Mock()
        self.enterContext(mock.patch.object(controlsync, "api_for", return_value=(api, "key")))
        self.enterContext(mock.patch.object(controlsync, "remote_of", return_value={"url": "https://home"}))
        for action, extra in (("add", ["desktop", "pc", "--manage"]), ("invite", [])):
            api.call.return_value = (200, {"name": "pc", "link": "https://home/#join=abcd.ef", "reset_link": "secret", "person": "ada"})
            args = ["control", action, "fleet.yaml"] + extra + ["--new-account", "ada", "--display", "Ada Bee", "--role", "operator"]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.cmd_control(cli.build_parser().parse_args(args + ["--porcelain"]))
            self.assertEqual(json.loads(out.getvalue())["reset_link"], "secret")
            self.assertEqual(api.call.call_args.kwargs["timeout"], 600)
            method, path, body = api.call.call_args.args
            self.assertEqual((method, path, body["new_account"], body["display"], body["role"]),
                             ("POST", "/api/" + action, "ada", "Ada Bee", "operator"))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.cmd_control(cli.build_parser().parse_args(args))
            self.assertEqual(out.getvalue().count("secret"), 1)
            api.call.return_value = (400, {"person": "ada", "error": "The account ada was created.", "reset_link": "secret"})
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(util.KiwiError) as error:
                cli.cmd_control(cli.build_parser().parse_args(args + ["--porcelain"]))
            self.assertEqual(json.loads(out.getvalue())["person"], "ada")
            self.assertNotIn("secret", str(error.exception))
        api.call.reset_mock()
        for extra in (["--person", "ada", "--new-account", "ada"], ["--role", "admin"], ["--display", "A"]):
            with self.assertRaises(util.KiwiError):
                cli.cmd_control(cli.build_parser().parse_args(["control", "add", "fleet.yaml", "phone", "mobile"] + extra))
        api.call.assert_not_called()

    def test_a_device_is_asked_only_what_its_way_needs(self):
        groups = [{"name": "admins", "says": "everything", "admin": True}, {"name": "family", "says": "every app", "admin": False}]
        names = lambda *a, **kw: list(fields_of(ui.add_device_place(*a, groups=groups, pick="family", **kw)))  # noqa: E731
        self.assertEqual(names("phone"), ["name", "manage", "group", "traffic", "tunnel_choice"])
        self.assertEqual(names("pc", "vpn"), ["name", "manage", "group", "traffic"])
        self.assertEqual(names("pc", "desktop"), ["name", "manage", "vpn", "group", "traffic"])
        self.assertEqual(names("pc", "managed"), ["name", "vpn", "group", "traffic"])
        # without a master there is no VPN to put a desktop on (backlog 728): nothing of it is asked, and no way that is only a VPN offered
        alone = lambda way: list(fields_of(ui.add_device_place("pc", way, alone=True)))        # noqa: E731
        self.assertEqual((alone("desktop"), alone("managed")), (["name", "manage"], ["name"]))
        self.assertEqual([r["go"] for r in ui.add_device_place("pc", alone=True)["parts"][0]["rows"]], ["/add?kind=pc&way=desktop", "/add?kind=pc&way=managed"])
        self.assertNotIn("VPN", str(ui.add_device_place(alone=True)) + str(ui.add_device_place("pc", alone=True)))
        # the title names the thing, and Controller picks the group (the owner, 30 Dec 2026, on Kiwi's form)
        self.assertEqual([ui.add_device_place(*a, groups=groups)["title"] for a in ((), ("phone",), ("pc",), ("pc", "vpn"))],
                         ["Add device", "Add smartphone", "Add PC", "Add PC"])
        self.assertEqual((addone.controller_groups(groups, True), addone.controller_groups(groups, False)), (["admins"], ["admins", "family", "none"]))
        self.assertEqual([ui.add_device_place(*a, groups=groups)["parts"][0]["controller"] for a in (("phone",), ("pc", "vpn"), ("pc", "desktop"), ("pc", "managed"))],
                         ["auto", "auto", "auto", ""])
        shut = fields_of(ui.add_device_place("phone", groups=groups[1:], pick="family"))["manage"]
        self.assertEqual((shut["sub"], shut["field"]["shut"]), ("No group opens the admin services.", True))
        unknown = [dict(groups[1], admin=None)]             # (the rules could not be read: it can be switched on, and is refused with the reason)
        self.assertNotIn("shut", fields_of(ui.add_device_place("phone", groups=unknown))["manage"]["field"])
        self.assertEqual(addone.controller_groups(unknown, True), ["family", "none"])
        phone = fields_of(ui.add_device_place("phone", groups=groups, pick="admins"))
        self.assertEqual(phone["manage"]["sub"], "This device may manage your network.")
        self.assertTrue(phone["manage"]["field"]["value"])               # (its group opens the admin services)
        self.assertEqual(phone["traffic"]["field"]["value"], "everything")
        # (who may change it: the admin's to say, off; both sides show it while Controller is on)
        self.assertIs(phone["tunnel_choice"]["field"]["value"], False)
        self.assertEqual((phone["tunnel_choice"]["title"], phone["tunnel_choice"]["sub"]), ("User choice", "The person may change it"))
        self.assertEqual(phone["traffic"]["field"]["help"], addone.TUNNEL_INFO_PHONE)
        self.assertEqual(fields_of(ui.add_device_place("pc", "desktop"))["traffic"]["field"]["value"], "network")
        lacks = ui.add_device_place("pc", "managed", missing=addone.NO_ACCOUNTS)["parts"][0]["parts"][0]["rows"][0]
        self.assertEqual((lacks["title"], lacks["go"]), ("No Accounts app yet", "/machines"))

    def test_no_info_is_longer_than_a_phone_shows(self):
        flds = [f for form in addflow.ROUTES for f in addflow.fields(form, "", PRESETS, provider=("netcup", "netcup"))]
        flds += [f for form in ("stick", "media") for f in addflow.fields(form, "", PRESETS)]
        flds += [f for way in addone.ROUTES for f in addone.fields(way)]
        self.assertEqual([(f["name"], x) for f in flds for x in (f.get("help"), f.get("info")) if len(x or "") > 140 or re.search(r"\s\s", x or "")], [])


GIB = 1024 * 1024        # kB, as /proc/meminfo and df -k say


def facts(mem_gb, free_gb, mount="/var"):
    return {"memory": {"total": int(mem_gb * GIB), "available": GIB}, "disks": [{"mount": mount, "size": (free_gb + 10) * GIB, "used": 10 * GIB}]}


class BoardTest(unittest.TestCase):
    """Add machine > Board to its end (backlog 539): encrypted by default on a builder of the network, its unlock named, gateway
    and DNS asked, Orange Pi 4 LTS suggested, and after the build Image ready with its file, size, SHA-256 and Download."""
    HOSTS = [{"name": "damson", "role": "node", "phase": "applied", "target": "ucore", "modules": ["control"]},
             {"name": "lime", "role": "node", "phase": "applied", "target": "ucore", "modules": ["gateway", "tang"],
              "address": "192.168.2.20/16"},
             {"name": "quince", "role": "node", "phase": "applied", "target": "debian", "modules": ["git"]},
             {"name": "crumble", "role": "master", "phase": "applied", "target": "ucore", "modules": ["vpn-server"]},
             {"name": "fig", "role": "node", "phase": "build", "target": "ucore", "modules": []},
             {"name": "kumquat", "role": "node", "phase": "applied", "target": "coreos-ram", "modules": []}]
    SAID = {"damson": facts(1.9, 12), "lime": facts(3.7, 31), "quince": facts(16, 120), "crumble": facts(32, 500),
            "fig": facts(16, 500), "kumquat": facts(16, 500)}

    def test_the_machines_that_can_build_it_have_the_room_and_the_control_node_comes_last(self):
        got = addflow.builders(self.HOSTS, self.SAID, "damson")
        # a master (its provider reads its disk), one not set up, one in RAM, the control node without the room: none of them
        self.assertEqual([b["value"] for b in got], ["quince", "lime"])
        self.assertEqual(got[0]["sub"], "16 GB RAM · 120 GB free")
        self.assertEqual(got[1]["sub"], "4 GB RAM · 31 GB free")            # (4 GB RAM shows as 3.7 GiB)
        roomy = dict(self.SAID, damson=facts(8, 200))
        self.assertEqual([b["value"] for b in addflow.builders(self.HOSTS, roomy, "damson")], ["quince", "lime", "damson"])
        self.assertEqual(addflow.builders(self.HOSTS, {}, "damson"), [])          # nothing reported: nobody
        on_root = {"quince": facts(16, 120, mount="/")}                           # (a machine without its own /var)
        self.assertEqual([b["value"] for b in addflow.builders(self.HOSTS, on_root)], ["quince"])

    def test_the_form_is_encrypted_by_default_names_its_unlock_and_asks_gateway_and_dns(self):
        data = {"hosts": {"lime": {"network": {"address": "192.168.2.20/16", "gateway": "192.168.2.1"},
                                   "node": {"tang": {"rings": {"house": "x"}}}}}}
        ctx = addflow.board_context(self.HOSTS, self.SAID, data, "damson")
        self.assertEqual((ctx["unlock"], ctx["gateway"], ctx["dns"]), ("Tang on lime", "192.168.2.1", "192.168.2.20"))
        self.assertEqual(addflow.board_context(self.HOSTS, self.SAID, {"hosts": {}}, "damson")["unlock"],
                         "damson")       # no Tang server at home: Boot SSH from the control node
        fresh = [dict(h, phase="build") for h in self.HOSTS]           # nothing installed yet: nobody unlocks it but a person
        self.assertEqual(addflow.board_context(fresh, self.SAID, data, "damson")["unlock"], "you in Kiwi")
        flds = {f["name"]: f for f in addflow.fields("board", "", PRESETS, board=ctx)}
        self.assertIn("orangepi4-lts", flds["board"]["suggestions"])
        self.assertEqual((flds["gateway"]["default"], flds["dns"]["default"]), ("192.168.2.1", "192.168.2.20"))
        self.assertEqual(flds["builder"]["default"], "quince")
        self.assertEqual([c["value"] for c in flds["builder"]["choices"]], ["quince", "lime"])
        self.assertEqual(flds["plain"]["sub"], "Off: encrypted (LUKS), unlocked by Tang on lime")     # the disk's, on its switch
        self.assertNotIn("sub", flds["builder"])                    # (Built on says only what builds it)
        self.assertIs(flds["plain"]["default"], False)            # the switch for Armbian's own image stays, off
        self.assertIn("Off: encrypted (LUKS)", flds["plain"]["info"])
        self.assertNotIn("not set up", flds["plain"]["info"])      # (the default was a dead end, F1)
        # nobody can: said in the field, nothing to pick
        none = {f["name"]: f for f in addflow.fields("board", "", PRESETS, board=dict(ctx, builders=[]))}
        self.assertEqual(none["builder"]["choices"], [{"value": "", "label": "No machine can", "sub": "One needs 4 GB RAM and 30 GB free"}])
        # drawn the same on the page and in Kiwi Server
        place = ui.add_machine_place("board", addflow.way("board", "image"), fields=addflow.fields("board", "", PRESETS, board=ctx),
                                     catalogue=CATALOGUE)
        got = fields_of(place)
        self.assertEqual((got["plain"]["sub"], got["builder"]["sub"]), ("Off: encrypted (LUKS), unlocked by Tang on lime", ""))
        self.assertEqual([o["value"] for o in got["builder"]["field"]["options"]], ["quince", "lime"])

    def test_its_command_names_the_builder_and_dns(self):
        v = dict(FILLED, plain=None, builder="quince", dns="192.168.2.20")
        args, _says = addflow.command("board", v, "board")
        self.assertEqual(args[args.index("--builder") + 1], "quince")
        self.assertEqual(args[args.index("--dns") + 1], "192.168.2.20")
        self.assertNotIn("--accept-plain-disk", args)
        cli.build_parser().parse_args(args)
        plain, _says = addflow.command("board", dict(v, plain=True), "board")
        self.assertNotIn("--builder", plain)
        self.assertIn("--accept-plain-disk", plain)

    def test_image_ready_has_its_file_size_sum_download_and_three_lines(self):
        sha = "ab" * 32
        ready = {"state": "ready", "size": 312 << 20, "file": "opi.img.xz", "sha256": sha, "outdated": False}
        place = ui.media_place("opi", ready, target="armbian", builder="quince")
        groups = [p for p in place["parts"] if p["kind"] == "group"]
        self.assertEqual(groups[0]["title"], addflow.IMAGE_READY)
        top = groups[0]["rows"][0]
        self.assertEqual((top["title"], top["sub"]), ("opi.img.xz", "312 MB · it holds its secrets"))
        self.assertEqual([b["do"] for b in top["buttons"]], ["media-file:opi", "/hosts/opi/card", "media-drop:opi"])     # (Write card…, backlog 542)
        self.assertEqual(top["buttons"][0]["label"], "Download")
        self.assertEqual((groups[0]["rows"][1]["title"], groups[0]["rows"][1]["sub"]), ("SHA-256", sha))
        lines = [r["title"] for r in groups[1]["rows"]]
        self.assertEqual(lines, addflow.board_steps("quince"))
        self.assertTrue(lines[0].startswith("1. Write it to its SD card: Write card…, or any image writer"))
        self.assertIn("LUKS password", lines[2])
        self.assertNotIn("kiwi-server", " ".join(lines))
        self.assertEqual(addflow.board_steps("")[2], "3. " + addflow.BOARD_STEP_PLAIN)
        building = ui.media_place("opi", {"state": "building"}, target="armbian", builder="quince", job="j1")
        self.assertEqual(building["parts"][0]["rows"][0]["sub"], "On quince, some minutes")
        hours = ui.media_place("opi", {"state": "building"}, target="armbian", builder="quince", job="j1", kernel_build=True)
        self.assertEqual(hours["parts"][0]["rows"][0]["sub"], "On quince")
        none = ui.media_place("opi", {"state": "none"}, target="armbian", builder="quince")
        self.assertEqual(none["parts"][0]["rows"][0]["buttons"][0]["do"], "run:build:opi")
        build = none["parts"][0]["rows"][0]
        self.assertEqual(build["sub"], "Encrypted, on quince")
        self.assertTrue(build["info"].startswith("Some minutes. It takes the newest commit of the Armbian release with a kernel ready,"), build["info"])
        self.assertLessEqual(len(build["info"]), 140)
        self.assertIn("stops", build["buttons"][0]["ask"][1])
        _t, line, info = addflow.board_build("quince", kernel_build=True)
        self.assertIn("hours", line)
        self.assertNotIn("stops", info)
        self.assertNotIn("kernel", addflow.board_build("")[1])
        for kernel in (False, True):
            self.assertLessEqual(len(addflow.board_build("quince", kernel)[1]), 50)
        for line in addflow.board_steps("quince") + list(addflow.board_build("quince")) + list(addflow.board_build("")):
            self.assertLessEqual(len(line), 140, line)


if __name__ == "__main__":
    unittest.main()
