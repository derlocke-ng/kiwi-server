"""A laptop away from home unlocks by a Tang server at home through a master (backlog 461; away.py; docs/design/unlock.md, "Away from
home"). What must never happen: a machine's key, or another computer's, at the public port; the port open while the switch is off; a disk
opened there On demand without a person; anything changed for a machine at home."""
import contextlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver as t  # noqa: E402
from test_api_forms import FormsBase  # noqa: E402
from test_tang_keys import Sandbox  # noqa: E402
from test_unlock_groups import HOUR, NOW, Network  # noqa: E402
from kiwiserver import away, cli, clientagent, config, control as controlmod, fleetstate, may, roles as rolesmod, rotate, tangkeys, timeline, ui, unlock, util  # noqa: E402
from kiwiserver.schema import Setting  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PORT = str(away.port_of("infra-public"))


def public_modules(test):
    """Supply the settings from the matching module release in memory."""
    ms = test.ms
    test.installed_public = any(s.key == "public" for s in ms.get("tang").settings)
    for module, key, kind in (("tang", "public", "map"), ("vpn-server", "unlock_public", "map"), ("vpn-server", "unlock_public_closed", "list")):
        settings = ms.get(module).settings
        if key not in [s.key for s in settings]:
            settings.append(Setting(module, {"key": key, "type": kind, "default": [] if kind == "list" else {}}))
    test.enterContext(mock.patch.object(t.modmod, "discover", return_value=ms))


class Base(Network):
    """papaya's Tang server infra unlocks lychee and fig (machines) and the PCs; sorbet is the master."""
    LAPTOPS = {"dev-1": ("10.8.20.2", {"rings": ["infra"], "at_boot": "on-demand", "away": "on-demand"}),
               "dev-2": ("10.8.20.3", {"rings": ["infra"], "away": "automatic"}), "dev-book": ("10.8.20.4", {"rings": ["infra"]}),
               "desk-1": ("10.8.30.2", {"rings": ["infra", "home"], "away": "on-demand"}), "alone": ("10.8.0.77", {})}

    def setUp(self):
        super().setUp()
        public_modules(self)
        self.enterContext(mock.patch.dict(tangkeys._HEARD, clear=True))
        self.asked, self.ran, self.off = [], [], set()
        self.enterContext(mock.patch.object(tangkeys, "ask", self.ask))
        self.enterContext(mock.patch.object(away.remote, "run", self.run_there))
        self.enterContext(mock.patch.object(away.remote, "reach", lambda h: h.name))

    def ask(self, server, ring, command, names, minutes=0, number=None):
        if ring in self.off or server.name in self.off:
            raise KiwiError("%s does not answer" % server.name)
        self.asked.append((ring, command, sorted(names)) + ((minutes,) if minutes else ()))
        return "".join("key %s T%s {}\n" % (n, n) for n in names) if command == "keys" else ""

    def run_there(self, tgt, script, *a, **k):
        if tgt in self.off:
            raise KiwiError("%s does not answer" % tgt)
        self.ran.append((tgt, script.splitlines()[0][len("set -- "):].split()))
        return b""

    def public(self, on=True, stopped=(), pcs=None, **more):
        f = self.network(pcs=self.LAPTOPS if pcs is None else pcs, **more)
        raw = f.raw
        raw["hosts"]["sorbet"]["master"] = dict(self.master(), **raw["hosts"]["sorbet"]["master"])
        t.write(os.path.join(self.tmp, "secrets", "luks", "papaya.key"), "its\n")       # (its disk is encrypted)
        raw["hosts"]["papaya"]["node"]["tang"] = dict({"rings": {"infra": "7500"}}, **({"public": {"infra": "7590"}} if on else {}), **({"stopped": list(stopped)} if stopped else {}))
        return self.fleet(raw)

    def servers(self, f):
        return unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))

    def at_the_port(self):
        """Every name whose key the public part was ever asked to answer for."""
        return {n for ring, command, names, *_ in self.asked if ring.endswith(away.PART) and command in ("may", "open", "lend", "keys", "new") for n in names}


class TestWho(Base):
    def test_the_chosen_laptops_and_nobody_else(self):
        f = self.public()
        s = self.servers(f)
        self.assertEqual(sorted(away.chosen(f, s)), ["dev-1", "dev-2"])
        self.assertEqual({n: a["why"] for n, a in away.shown(f, s).items() if a["why"]}, {
            "desk-1": "LUKS header full: it requires several Tang servers", "alone": "Its disk is bound to no Tang server"})
        self.assertEqual(away.allowed(f, s, "infra-public"), ["dev-2"])
        self.assertEqual(away.allowed(f, s, "home-public"), [])
        tangkeys.settle(f, s)
        lists = {ring: names for ring, command, names in self.asked if command == "may"}
        self.assertEqual(lists, {"home": ["desk-1"], "infra": ["desk-1", "dev-2", "dev-book", "fig", "lychee"], "infra-public": ["dev-2"]})

    def test_nobody_while_it_is_off_paused_or_switched_off(self):
        f = self.public(on=False)
        self.assertEqual((away.parts(self.servers(f)), away.shown(f, self.servers(f))["dev-1"]["why"]), ({}, "No Tang server is publicly available"))
        tangkeys.settle(f, self.servers(f))
        tangkeys.let(f, self.servers(f), ["dev-1", "dev-2", "fig"], 5)
        self.assertEqual(self.at_the_port(), set())
        f = self.public(stopped=["infra"])
        self.assertEqual(away.allowed(f, self.servers(f), "infra-public"), [])
        f = self.public(defaults={"unlock": {"paused": True}})
        self.assertEqual(away.allowed(f, self.servers(f), "infra-public"), [])

    def test_for_some_hours_and_then_as_it_was(self):
        f = self.public()
        s = self.servers(f)
        end = tangkeys.set_time(f, away.TIMES, "dev-1", 8, "mira", NOW)["until"]
        self.assertEqual(away.allowed(f, s, "infra-public", NOW), ["dev-1@%d" % end, "dev-2"])
        self.assertEqual(away.allowed(f, s, "infra-public", end), ["dev-2"])
        f = self.public(defaults={"unlock": {"paused": True}})
        self.assertEqual(away.allowed(f, s, "infra-public", NOW), ["dev-1@%d" % end])           # (a person gave them: the pause leaves them, as a VPN group's)
        now = away.shown_now(away.shown(f, s), away.times(f, NOW), paused=True)
        self.assertEqual({n: (a["acts"], a["until"], a["by"]) for n, a in now.items()}, {"dev-1": ("automatic", end, "mira"), "dev-2": ("on-demand", None, ""),
                         "dev-book": ("off", None, ""), "desk-1": ("off", None, ""), "alone": ("off", None, "")})

    def test_a_vpn_groups_hours_count_at_home_only(self):
        f = self.public()
        self.give(f, "secure-dev")
        self.assertEqual(away.allowed(f, self.servers(f), "infra-public", NOW), ["dev-2"])

    def test_only_a_person_opens_it(self):
        f = self.public()
        s = self.servers(f)
        tangkeys.let(f, s, ["dev-1", "fig"], 30, person=False)
        tangkeys.let(f, s, ["fig"], 30, person=False, until="update")
        tangkeys.lend(f, s, ["dev-1"], 10)
        self.assertEqual(self.at_the_port(), set())
        done = tangkeys.let(f, s, ["dev-1", "dev-book", "fig"], 30)
        self.assertIn(("infra-public", "open", ["dev-1"], 5), self.asked)                       # (never longer than five minutes, no emergency key, no machine)
        self.assertEqual((self.at_the_port(), done["dev-1"]), ({"dev-1"}, ["papaya"]))
        self.off = {"infra"}
        self.assertEqual(tangkeys.let(f, s, ["dev-1"], 5), {"dev-1": ["papaya"]})
        del self.asked[:]
        self.off = set()
        tangkeys.shut(f, s, ["dev-1"])
        self.assertIn(("infra-public", "close", ["dev-1"]), self.asked)

    def test_a_list_or_map_is_a_configuration_error(self):
        for value in (["automatic"], {"hours": 1}, [], {}):
            with self.subTest(value=value):
                f = self.public(pcs={"dev-1": ("10.8.20.2", {"rings": ["infra"], "away": value})})
                self.assertIn("Use on-demand, automatic or off for clients.dev-1.unlock.away.", f.errors)
                self.assertEqual(away.setting(f.raw["clients"]["dev-1"]), "off")

    def test_a_wrong_value_is_said(self):
        pcs = dict(self.LAPTOPS, **{"dev-1": ("10.8.20.2", {"rings": ["infra"], "away": "always"})})
        self.assertIn("Use on-demand, automatic or off for clients.dev-1.unlock.away.", self.public(pcs=pcs).errors)
        pcs = dict(self.LAPTOPS, **{"dev-1": ("10.8.20.2", {"rings": ["infra"], "away": False})})        # (`away: off`, as YAML reads it)
        self.assertEqual(self.public(pcs=pcs).errors, [])


class TestTheSwitch(Base):
    def test_old_modules_keep_the_home_server(self):
        for module, key in (("tang", "public"), ("vpn-server", "unlock_public"), ("vpn-server", "unlock_public_closed")):
            mod = self.ms.get(module)
            f = self.public(on=False)
            before, err = util.read_text(f.path), io.StringIO()
            with mock.patch.object(mod, "settings", [s for s in mod.settings if s.key != key]), contextlib.redirect_stderr(err), \
                    mock.patch.object(cli, "cmd_apply") as apply:
                self.assertEqual(cli.main(["ring", f.path, "infra", "public"]), 1)
                self.assertEqual(err.getvalue().splitlines(), ["error: Update the Tang and VPN server modules before making Tang public."])
                apply.assert_not_called()
                self.assertEqual(util.read_text(f.path), before)
                self.assertEqual(self.servers(config.Fleet.load(f.path))["infra"][0].name, "papaya")

    def test_the_whole_fleet_is_checked_before_writing(self):
        f = self.public(on=False)
        f.raw["hosts"]["lime"]["node"]["tang"]["unknown"] = True
        f = self.fleet(f.raw)
        servers = self.servers(f)
        with mock.patch.object(util, "write_text", wraps=util.write_text) as write:
            with self.assertRaisesRegex(KiwiError, "lime"):
                away.switch(f, servers, "infra", True)
        self.assertNotIn(f.path, [c.args[0] for c in write.call_args_list])
        self.assertFalse(away.parts(servers))

    def test_an_invalid_candidate_makes_no_secrets(self):
        f = self.public(on=False)
        f.raw["hosts"]["lime"]["node"]["tang"]["unknown"] = True
        f = self.fleet(f.raw)
        before = util.read_text(f.path)
        self.assertFalse(f.has_seed())
        with mock.patch.object(cli, "cmd_apply") as apply:
            self.assertEqual(cli.main(["ring", f.path, "infra", "public"]), 1)
            apply.assert_not_called()
        self.assertEqual(util.read_text(f.path), before)
        self.assertFalse(f.has_seed())

    def test_on_and_off(self):
        f = self.public(on=False)
        s = self.servers(f)
        self.assertEqual(away.switch(f, s, "infra", True), (["papaya", "sorbet"], {}))
        f = config.Fleet.load(f.path)
        self.assertEqual(f.raw["hosts"]["papaya"]["node"]["tang"], {"rings": {"infra": "7500"}, "public": {"infra": "7590"}})
        self.assertEqual((self.asked, self.ran), ([], []))              # (the applies bring it)
        s = self.servers(f)
        self.assertEqual(away.switch(f, s, "infra", True), ([], {}))
        self.assertEqual(away.tell_ports(f, s), {})
        self.assertEqual((self.ran, away.told(f)), ([("sorbet", [PORT])], {"sorbet": [PORT]}))
        del self.ran[:]
        self.assertEqual(away.switch(f, s, "infra", False), (["papaya", "sorbet"], {}))
        # (Unlock disk of just before: no list ends its minutes)
        self.assertEqual((self.ran, self.asked), ([("sorbet", [])], [("infra-public", "may", []), ("infra-public", "close", sorted(self.LAPTOPS))]))
        f = config.Fleet.load(f.path)
        self.assertEqual(f.raw["hosts"]["papaya"]["node"]["tang"], {"rings": {"infra": "7500"}})
        self.assertEqual(away.setting(f.raw["clients"]["dev-1"]), "on-demand")          # (their setting stays for the next time)

    def test_the_second_master_is_there_without_an_apply(self):
        """Only the renderer told of its tunnel: a switch and a laptop's policy knew the first master alone, and the second one's port stayed open."""
        f = self.public()
        raw = f.raw
        raw["hosts"]["tart"] = {"role": "master", "network": {"dhcp": True}, "disk": "/dev/sda",
                                "master": dict(self.master(), **{"mesh_subnet": "10.9.0.0/16", "vpn-server": {"wg_host": "vpn2.example.org"}})}
        raw["hosts"]["papaya"]["node"]["modules"] = sorted(set(raw["hosts"]["papaya"]["node"]["modules"]) | {"mesh"})
        f = self.fleet(raw)
        both = lambda: [(m.name, a) for m, a in away.ways(f, self.servers(f)["infra"][0])]      # noqa: E731
        self.assertEqual(both(), [("sorbet", "vpn.example.org")])                               # (that master issued nothing for it yet)
        t.write(os.path.join(self.tmp, "secrets", f.hosts["papaya"].hostname + "@tart.conf"), "[Interface]\nAddress = 10.8.0.30/32\n")
        self.assertEqual(both(), [("sorbet", "vpn.example.org"), ("tart", "vpn2.example.org")])
        self.assertEqual(away.ports(f, self.servers(f)), {"sorbet": [PORT], "tart": [PORT]})
        got = away.policy(f, self.servers(f), "dev-1", f.raw["clients"]["dev-1"], lambda *_a: "{}")
        self.assertEqual([p["url"] for p in got["pins"]["tang"]], ["http://away@vpn.example.org:%s" % PORT, "http://away@vpn2.example.org:%s" % PORT])
        away.tell_ports(f, self.servers(f))
        del self.ran[:]
        need, _failed = away.switch(f, self.servers(f), "infra", False)
        self.assertEqual((need, sorted(self.ran)), (["papaya", "sorbet", "tart"], [("sorbet", []), ("tart", [])]))

    def test_a_machine_with_an_unknown_role_is_named(self):
        f = self.public(on=False)
        servers, raw = self.servers(f), f.raw
        raw["hosts"]["nectarine"] = {"role": "gatway", "network": {"dhcp": True}, "disk": "/dev/sda"}
        with self.assertRaisesRegex(KiwiError, "nectarine.*unknown role"):
            away.switch(self.fleet(raw), servers, "infra", True)

    def test_a_master_that_cannot_be_told_is_told_later(self):
        f = self.public()
        away.tell_ports(f, self.servers(f))
        self.off = {"sorbet"}
        _need, failed = away.switch(f, self.servers(f), "infra", False)
        self.assertEqual(failed, {"sorbet": "sorbet does not answer"})
        f = config.Fleet.load(f.path)
        self.assertEqual((away.told(f), away.ports(f, self.servers(f))), ({"sorbet": [PORT]}, {"sorbet": []}))
        self.off = set()
        with contextlib.redirect_stderr(io.StringIO()):
            cli._settle(f.path, self.servers(f))
        self.assertEqual((self.ran[-1], away.told(f)), (("sorbet", []), {"sorbet": []}))

    def test_where_it_cannot_be_on(self):
        def why(change=None, defaults=None):
            f = self.public(on=False, defaults=defaults)
            (change or (lambda raw: None))(f.raw)
            f = self.fleet(f.raw)
            return away.switch_cannot(f, self.servers(f), "infra")
        self.assertEqual(why(), "")
        self.assertEqual(why(lambda raw: raw["hosts"]["papaya"].update(target="debian", debian={"encrypt": False})), "Not encrypted: its Tang keys are readable")
        for host in ("192.168.2.5", "10.1.1.1", "[fd00::1]"):
            self.assertEqual(why(lambda raw: raw["hosts"]["sorbet"]["master"]["vpn-server"].update(wg_host=host)), "No master with a public address reaches it")
        self.assertEqual(why(lambda raw: raw["hosts"]["sorbet"]["master"]["vpn-server"].update(wg_host="203.0.113.7")), "")
        self.assertEqual(why(lambda raw: raw["hosts"].pop("sorbet")), "No master with a public address reaches it")
        f = self.public(on=False)
        s = self.servers(f)
        with mock.patch("kiwiserver.masters.on_vpn", lambda h: False):
            self.assertEqual(away.switch_cannot(f, s, "infra"), "No master with a public address reaches it")
        f = self.network(pcs=self.LAPTOPS)
        f.raw["hosts"]["papaya"].update(target="debian", debian={"encrypt": False})
        f = self.fleet(f.raw)
        with self.assertRaisesRegex(KiwiError, "papaya: Not encrypted: its Tang keys are readable"):
            away.switch(f, self.servers(f), "infra", True)
        self.assertNotIn("public", util.read_text(f.path))

    def test_a_port_of_its_own_on_its_machine(self):
        f = self.public(on=False)
        for rings, public, port in (({"infra": "7500"}, {}, "7590"), ({"infra": "7500", "b": "7501"}, {"b": "7590"}, "7592"), ({"infra": "7590"}, {}, "7592")):
            server = self.servers(f)["infra"][0]
            server.module_settings["tang"].update(rings=rings, public=public)
            self.assertEqual(away._free_port(server), port)

    def test_an_apply_that_failed_runs_again(self):
        for state in ("public", "private"):
            with self.subTest(state=state):
                f = self.public(on=state == "private")
                command = ["ring", f.path, "infra", state]
                with mock.patch.object(cli, "cmd_apply", side_effect=[KiwiError("Apply failed."), 7, None]) as apply:
                    results = [cli.main(command) for _ in range(4)]
                self.assertEqual((results, [c.args[0].hosts for c in apply.call_args_list]), ([1, 7, 0, 0], [["papaya", "sorbet"]] * 3))

    def test_cut_off_right_after_the_fleet_file(self):
        """The same again said "already", and neither machine was ever applied: what is to be applied is noted first."""
        for state in ("public", "private"):
            with self.subTest(state=state):
                f, write = self.public(on=state == "private"), util.write_text
                self.ran[:], self.asked[:] = [], []

                def cut(path, text, *a, **k):
                    write(path, text, *a, **k)
                    if path == f.path:
                        raise KeyboardInterrupt
                command = ["ring", f.path, "infra", state]
                with mock.patch.object(cli, "cmd_apply") as apply, contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as said:
                    with mock.patch.object(util, "write_text", cut):
                        try:
                            cli.main(command)
                        except KeyboardInterrupt:
                            pass
                    self.assertEqual((apply.call_count, bool(away.of(self.servers(config.Fleet.load(f.path))["infra"][0]))), (0, state == "public"))
                    cli.main(command)
                    self.assertEqual([c.args[0].hosts for c in apply.call_args_list], [["papaya", "sorbet"]])
                    self.assertEqual(("infra-public", "may", []) in self.asked, state == "private")       # (off counts at once, also then)
                    cli.main(command)
                self.assertEqual(apply.call_count, 1)
                self.assertIn("already " + state, said.getvalue())

    def test_two_names_with_one_port_are_refused_before_anything_is_saved(self):
        self.assertEqual((away.port_of("room10-public"), away.port_of("room28-public")), (7732, 7732))
        f = self.public(on=False)
        f.raw["hosts"]["papaya"]["node"]["tang"] = {"rings": {"infra": "7500", "room10": "7501", "room28": "7502"}, "public": {"room10": "7590"}}
        f = self.fleet(f.raw)
        before = util.read_text(f.path)
        with self.assertRaisesRegex(KiwiError, "^The Tang servers room10 and room28 would have the same public port 7732. Rename one of them.$"):
            away.switch(f, self.servers(f), "room28", True)
        self.assertEqual(util.read_text(f.path), before)
        self.assertEqual(away.switch(f, self.servers(f), "infra", True)[0], ["papaya", "sorbet"])
        f = self.public(on=False)
        f.raw["hosts"]["sorbet"]["master"]["vpn-server"]["unlock_relay"] = {PORT: "10.8.0.9:7500"}
        f = self.fleet(f.raw)
        with self.assertRaisesRegex(KiwiError, "The public port %s of the Tang server infra is taken by vpn-server.unlock_relay on sorbet" % PORT):
            away.switch(f, self.servers(f), "infra", True)
        self.assertNotIn("public:", util.read_text(f.path))

    def test_the_command(self):
        f, applied = self.public(on=False), []
        real = cli.main
        with mock.patch.object(cli, "main", lambda argv: applied.append(argv) if argv[0] == "apply" else real(argv)):
            real(["ring", f.path, "infra", "public"])
            real(["ring", f.path, "infra", "private"])
        self.assertEqual(applied, [["apply", f.path, "papaya", "sorbet"]] * 2)


class TestALaptopsSetting(Base):
    def setting(self, f, name):
        return away.setting(config.Fleet.load(f.path).raw["clients"][name])

    def test_each_value(self):
        f = self.public()
        s = self.servers(f)
        self.assertEqual(away.set_away(f, s, ["dev-book"], "on-demand"), {})
        self.assertEqual(self.setting(f, "dev-book"), "on-demand")
        self.assertIn(("infra-public", "may", ["dev-2"]), self.asked)
        away.set_away(config.Fleet.load(f.path), s, ["dev-book"], "automatic")
        self.assertEqual(self.asked[-1][0:2] and [x for x in self.asked if x[0] == "infra-public"][-1], ("infra-public", "may", ["dev-2", "dev-book"]))
        away.set_away(config.Fleet.load(f.path), s, ["dev-1"], "8", by="mira")
        for value in ("\u00b2", "25", "-1"):                                # (isdigit says yes to the first, and int refuses it)
            with self.assertRaisesRegex(KiwiError, "for how many hours"):
                away.set_away(f, s, ["dev-1"], value)
        names = [x for x in self.asked if x[0] == "infra-public"][-1][2]
        self.assertRegex(" ".join(names), r"^dev-1@\d+ dev-2 dev-book$")
        self.assertEqual(self.setting(f, "dev-1"), "on-demand")
        away.set_away(config.Fleet.load(f.path), s, ["dev-1"], "on-demand")                     # ends the hours
        self.assertEqual((away.times(f), [x for x in self.asked if x[0] == "infra-public"][-1][2]), ({}, ["dev-2", "dev-book"]))

    def test_hours_for_one_that_was_off(self):
        f = self.public()
        away.set_away(f, self.servers(f), ["dev-book"], "4")
        self.assertEqual(self.setting(f, "dev-book"), "on-demand")
        self.assertEqual(away.times(f)["dev-book"]["hours"], 4)

    def test_off_takes_its_key_out_at_once(self):
        f = self.public()
        s = self.servers(f)
        tangkeys.advs(f, s["infra"][0], "infra-public", ["dev-1", "dev-2"])
        self.assertEqual(away.set_away(f, s, ["dev-1"], "off"), {})
        self.assertIn(("infra-public", "gone", ["dev-1"]), self.asked)
        self.assertNotIn("dev-1", json.loads(util.read_text(f.resolve_path(tangkeys.ADVS)))["papaya/infra-public"])
        self.assertEqual(config.Fleet.load(f.path).raw["clients"]["dev-1"]["unlock"], {"rings": ["infra"], "at_boot": "on-demand"})
        self.assertNotIn(("infra", "gone", ["dev-1"]), self.asked)                              # (at home it opens as before)

    def test_what_cannot_be_set(self):
        f = self.public()
        before = util.read_text(f.path)
        for name, value, words in (("desk-1", "on-demand", "LUKS header full"), ("alone", "automatic", "bound to no Tang server"), ("fig", "on-demand", "no PC or laptop"),
                                   ("dev-1", "always", "1 to 24"), ("dev-1", "25", "1 to 24"), ("dev-1", "0", "1 to 24")):
            with self.assertRaisesRegex(KiwiError, words):
                away.set_away(f, self.servers(f), [name], value)
        f2 = self.public(on=False)
        with self.assertRaisesRegex(KiwiError, "No Tang server is publicly available"):
            away.set_away(f2, self.servers(f2), ["dev-1"], "automatic")
        self.assertEqual((self.asked, away.times(f)), ([], {}))
        del before

    def test_the_command(self):
        f = self.public()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.main(["unlock", f.path, "dev-1", "--away", "automatic"])
            cli.main(["unlock", f.path, "dev-1", "dev-book", "--away", "8"])
        self.assertIn("dev-1, away from home: Automatic", out.getvalue())
        self.assertIn("dev-1, dev-book, away from home: Automatic for 8 h", out.getvalue())
        self.assertEqual(sorted(away.times(f)), ["dev-1", "dev-book"])


class TestRemovedOrStolen(Base):
    def test_its_key_is_gone_at_once(self):
        f = self.public()
        s = self.servers(f)
        tangkeys.set_time(f, away.TIMES, "dev-1", 8, "mira")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.forget_tang_keys(f, self.roles, self.ms, "dev-1")
        self.assertEqual(sorted(x[0] for x in self.asked if x[1:] == ("gone", ["dev-1"])), ["home", "infra", "infra-public"])
        self.assertEqual((away.times(f), away.held(f, s)), ({}, []))

    def test_the_masters_close_the_port_while_its_tang_server_is_away(self):
        f, err = self.public(), io.StringIO()
        s = self.servers(f)
        away.tell_ports(f, s)
        self.off = {"papaya"}
        with contextlib.redirect_stdout(err), contextlib.redirect_stderr(err):
            cli.forget_tang_keys(f, self.roles, self.ms, "dev-1")
        self.assertEqual((self.ran[-1], away.held(f, s)), (("sorbet", []), ["infra-public"]))
        self.assertIn("The masters keep its public port closed until then", err.getvalue())
        self.assertEqual(away.forwards(f, s, f.hosts["sorbet"], lambda h: "10.8.0.9"), ({PORT: "10.8.0.9:7590"}, [PORT]))      # (an apply does not open it)
        self.off = set()
        with contextlib.redirect_stderr(err):
            cli._settle(f.path, s)
        self.assertIn(("infra-public", "gone", ["dev-1"]), self.asked)
        self.assertEqual((self.ran[-1], away.held(f, s)), (("sorbet", [PORT]), []))

    def test_the_keys_of_a_laptop_that_is_no_longer_chosen(self):
        """By hand in the fleet file, or bound to several Tang servers now: its key goes with the next list."""
        f = self.public()
        s = self.servers(f)
        tangkeys.advs(f, s["infra"][0], "infra-public", ["dev-1", "dev-2"])
        f.raw["clients"]["dev-1"]["unlock"].pop("away")
        f = self.fleet(f.raw)
        tangkeys.settle(f, s)
        self.assertIn(("infra-public", "gone", ["dev-1"]), self.asked)


    def test_removed_while_the_switch_is_off(self):
        """The public part's folder still has its keys then: they go before the part answers anybody again, and before a new laptop of that
        name gets one there."""
        f = self.public()
        s = self.servers(f)
        tangkeys.advs(f, s["infra"][0], "infra-public", ["dev-1", "dev-2"])
        f = self.public(on=False)
        s = self.servers(f)
        self.asked.clear()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.forget_tang_keys(f, self.roles, self.ms, "dev-1")
            away.set_away(f, s, ["dev-2"], "off")
        self.assertEqual([x for x in self.asked if x[0] == "infra-public"], [])         # (it does not run)
        self.assertEqual(tangkeys.unlock_json(f, tangkeys.GONE), {"papaya/infra-public": ["dev-1", "dev-2"]})
        f = self.public()
        s = self.servers(f)
        self.assertEqual(away.held(f, s), ["infra-public"])                              # (the masters keep its port closed until it has confirmed)
        self.asked.clear()
        tangkeys.advs(f, s["infra"][0], "infra-public", ["dev-1"])
        self.assertEqual(self.asked, [("infra-public", "gone", ["dev-1"]), ("infra-public", "keys", ["dev-1"])])
        tangkeys.settle(f, s)
        self.assertEqual([x[1:3] for x in self.asked if x[0] == "infra-public"][2:], [("gone", ["dev-2"]), ("may", ["dev-2"])])
        self.assertEqual(away.held(f, s), [])

    def test_one_that_never_was_public_is_not_noted(self):
        f = self.public(on=False)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.forget_tang_keys(f, self.roles, self.ms, "dev-1")
        self.assertCountEqual(self.asked, [("infra", "gone", ["dev-1"]), ("home", "gone", ["dev-1"])])
        self.assertEqual(tangkeys.unlock_json(f, tangkeys.GONE), {})


class TestACopiedHeader(Base):
    def test_servers_change_as_rotation_finishes(self):
        name, u = "dev-1", {"rings": ["home", "infra"]}
        f = self.public(pcs={name: ("10.8.20.2", u)})
        servers = self.servers(f)
        rotate.pc_tang(f, name, u, servers, say=lambda *_a: None)
        home, _ = tangkeys.unlock_json(f, tangkeys.RENEWED)[name]
        clientagent.keep(self.tmp, name, ("bound_to " + home).encode())

        def change(*args):
            tangkeys.keep_applied(f)
            f.raw["clients"][name]["unlock"] = {"rings": ["home"]}
            self.assertIn(name, tangkeys.bound(f, "infra"))

        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp), mock.patch.object(tangkeys, "unlend", change):
            rotate.pc_tang_done(f, name, u, servers, say=lambda *_a: None)
        self.assertEqual(tangkeys.bound_to(f)[name], tangkeys.named_on(f, dict(u, threshold=2)))
        tangkeys.applied_now(f, name, {"rings": ["home"]})
        self.assertNotIn(name, tangkeys.bound(f, "infra"))

    def test_the_public_key_must_be_fresh_too(self):
        f = self.public()
        s = self.servers(f)
        def ask(server, ring, command, names, **kwargs):
            if command == "keys" and ring == "infra-public":
                raise KiwiError("The public server did not answer.")
            return self.ask(server, ring, command, names, **kwargs)
        with mock.patch.object(tangkeys, "ask", ask), self.assertRaisesRegex(KiwiError, "did not answer"):
            rotate.pc_tang(f, "dev-1", f.raw["clients"]["dev-1"]["unlock"], s)
        # The first new key is there, so the note is too: the control node goes on with it, and nothing ends it before that
        self.assertEqual((tangkeys.renewed(f), tangkeys.unlock_json(f, tangkeys.RENEWED)), (["dev-1"], {"dev-1": True}))
        with self.assertRaisesRegex(KiwiError, "Not every Tang server of dev-1 has its new key yet"):
            rotate.pc_tang_done(f, "dev-1", f.raw["clients"]["dev-1"]["unlock"], s)
        rotate.pc_tang(f, "dev-1", f.raw["clients"]["dev-1"]["unlock"], s, say=lambda *_a: None)
        self.assertEqual(len(tangkeys.unlock_json(f, tangkeys.RENEWED)["dev-1"]), 2)

    def test_one_tang_server_that_is_off_holds_the_key_before_on_itself_alone(self):
        """All of them were asked first: with one off, the key before answered on at the others too."""
        two = {"rings": ["home", "infra"], "threshold": 2}
        f = self.public(pcs={"dev-1": ("10.8.20.2", two)})
        s, off = self.servers(f), ["home"]
        rotate.pc_tang(f, "dev-1", two, s, say=lambda *_a: None)
        noted = tangkeys.unlock_json(f, tangkeys.RENEWED)["dev-1"]
        clientagent.keep(self.tmp, "dev-1", ("bound_to " + noted[0]).encode())

        def ask(server, ring, command, names, **kwargs):
            if ring in off:
                raise KiwiError("SSH could not reach it")
            return self.ask(server, ring, command, names, **kwargs)
        done = lambda: [x[0] for x in self.asked if x[1] == "done"]         # noqa: E731
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp), mock.patch.object(tangkeys, "ask", ask), mock.patch.dict(tangkeys._HEARD, clear=True):
            with self.assertRaisesRegex(KiwiError, "the key before is still on %s .SSH could not reach it" % s["home"][0].name):
                rotate.pc_tang_done(f, "dev-1", two, s)
            self.assertEqual((done(), tangkeys.renewed(f)), (["infra"], ["dev-1"]))
            del off[:]
            rotate.pc_tang_done(f, "dev-1", two, s, say=lambda *_a: None)
            self.assertEqual((done(), tangkeys.renewed(f)), (["infra", "home", "infra"], []))
            # Away from home went off, and its slot is still there, on its new key
            u = {"rings": ["infra"], "away": "on-demand"}
            rotate.pc_tang(f, "dev-1", u, s, say=lambda *_a: None)
            have, more = tangkeys.unlock_json(f, tangkeys.RENEWED)["dev-1"]
            clientagent.keep(self.tmp, "dev-1", ("bound_to %s\naway_to %s" % (have, more)).encode())
            rotate.pc_tang_done(f, "dev-1", dict(u, away="off"), s, say=lambda *_a: None)
            self.assertEqual((more != "", tangkeys.renewed(f)), (True, []))
            # A machine's the same: its disk is bound anew by then
            del self.asked[:]
            host, off[:] = mock.Mock(cfg={"unlock": {"rings": ["home", "infra"]}}), []
            host.name = "fig"
            with mock.patch.object(rotate, "ring_keys", lambda *_a: ["fig"]), self.assertRaisesRegex(KiwiError, "the key before is still on"):
                rotate.machine_tang(f, host, s, lambda _h: off.append("home"))
            self.assertEqual(done(), ["infra"])

    def test_a_tang_server_named_twice_counts_once(self):
        """Its disk is bound to one (config.disk_unlock). Away from home it was said to need several, and its rotation made a key that nothing uses."""
        twice = {"rings": ["infra", "infra"], "away": "on-demand"}
        f = self.public(pcs={"dev-1": ("10.8.20.2", twice)})
        s = self.servers(f)
        self.assertEqual((away.cannot(s, {"unlock": twice}), away.part_for(s, {"unlock": twice})), ("", "infra-public"))
        self.assertEqual((rotate.pc_keys("dev-1", twice), rotate._pc_rings("dev-1", twice, s)), (["dev-1"], ["infra"]))
        row, = [r for r in unlock.pc_rows(f, s) if r["name"] == "dev-1"]
        self.assertEqual((len(row["rings"]), row["threshold"], row["off"]), (1, 1, False))

    def test_a_new_key_at_the_public_part_too(self):
        f = self.public()
        s = self.servers(f)
        u = f.raw["clients"]["dev-1"]["unlock"]
        rotate.pc_tang(f, "dev-1", u, s, say=lambda *_a: None)
        self.assertEqual([x for x in self.asked if x[1] != "keys"], [("infra", "new", ["dev-1"]), ("infra-public", "new", ["dev-1"])])     # (nothing is opened)
        from test_unlock_pcs import binding
        home = clientagent.unlock_tree("dev-1", {"unlock": u}, s, cli._pc_adv(f))
        other = away.policy(f, s, "dev-1", {"unlock": u}, cli._pc_adv(f))
        have, more = binding(f, home, other)
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp):
            for report in ("bound_to %s\naway_to 0123456789ab\naway_full %s" % (have, more), "bound_to 0123456789ab\naway_to %s" % more):
                clientagent.keep(self.tmp, "dev-1", report.encode())            # (one of its two slots is for the key before)
                with self.assertRaises(KiwiError):
                    rotate.pc_tang_done(f, "dev-1", u, s)
            self.assertEqual([x for x in self.asked if x[1] == "done"], [])
            for report, there in (("bound_to %s\naway_to %s" % (have, more), ["infra", "infra-public"]), ("bound_to %s\naway_full %s" % (have, more), ["infra", "infra-public"]),
                                  ("bound_to %s" % have, ["infra"])):           # (both; no room for the second; Away from home is Off by now)
                clientagent.keep(self.tmp, "dev-1", report.encode())
                tangkeys.note_renewed(f, "dev-1", ["0123456789ab", "ba9876543210"])
                rotate.pc_tang_done(f, "dev-1", dict(u, away="off") if there == ["infra"] else u, s, say=lambda *_a: None)
                self.assertEqual(([x[0] for x in self.asked if x[1] == "done"], tangkeys.renewed(f)), (there, []), report)
                self.asked[:] = [x for x in self.asked if x[1] != "done"]
        del self.asked[:]
        rotate.pc_tang(f, "dev-book", f.raw["clients"]["dev-book"]["unlock"], s, say=lambda *_a: None)
        self.assertEqual(self.at_the_port(), set())


class TestTheMaster(Base):
    def bundle(self, f, name):
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        with contextlib.redirect_stderr(io.StringIO()):
            return r.bundle(f.hosts[name], r.prepare(f.hosts[name]))

    def settings(self, f):
        self.bundle(f, "sorbet")
        return f.hosts["sorbet"].module_settings["vpn-server"]

    def test_the_rendered_services_use_the_port_file(self):
        if not self.installed_public:
            self.skipTest("The installed modules lack the public Tang templates.")
        f = self.public()
        node = self.bundle(f, "papaya").compose["services"]
        self.assertIn("kn-tang-infra-public", list(node))
        self.assertTrue(any("infra-public:/db" in v for v in node["kn-tang-infra-public"]["volumes"]))
        master = self.bundle(f, "sorbet")
        vpn = master.compose["services"]["km-vpn-server"]
        self.assertTrue(any(p.endswith(":%s/tcp" % PORT) for p in vpn["ports"]))
        self.assertTrue(any("/km-vpn-server:/etc/wireguard" in v for v in vpn["volumes"]))
        self.assertEqual(master.files["km-vpn-server/public.ports"][0].split(), [PORT])
        start = master.files["km-vpn-server/start.sh"][0]
        self.assertIn("public.ports", start)
        self.assertIn("--dport %s" % PORT, start)
        self.assertIn("10.8.0.9:7590", start)
        util.write_text(f.resolve_path(tangkeys.GONE), json.dumps({"papaya/infra-public": ["dev-1"]}))
        self.assertEqual(self.bundle(f, "sorbet").files["km-vpn-server/public.ports"][0].split(), [])

    def test_an_apply_of_the_master_alone_knows_the_tang_servers(self):
        """Its own disk asks for none, so nobody looked for them, and the ports file was written empty."""
        f = self.public()
        resolve = lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms)       # noqa: E731
        servers, missing = cli.public_tang(f, [f.hosts["sorbet"]], resolve)
        self.assertEqual((sorted(away.parts(servers)), missing), (["infra-public"], []))
        self.assertEqual(cli.public_tang(f, [f.hosts["fig"]], resolve), ({}, []))            # (no master: nobody asks for them)

        def broken(h):
            if h.name == "papaya":
                raise KiwiError("papaya: its secrets are closed")
            resolve(h)
        self.assertEqual(cli.public_tang(f, [f.hosts["sorbet"]], broken)[1], ["papaya: its secrets are closed"])

    def test_an_apply_of_a_master_does_not_stop_at_another_machines_role(self):
        """Its role is not here: the look for what is publicly available ended the apply of every master (outside review)."""
        raw = self.public().raw
        raw["hosts"]["nectarine"] = {"role": "gatway", "network": {"dhcp": True}, "disk": "/dev/sda"}
        f, sent = self.fleet(raw), []
        out = io.StringIO()
        with mock.patch.object(cli.remote, "put", lambda tgt, body, path, *a, **k: sent.append((tgt, path))), mock.patch.object(cli.remote, "run", lambda *a, **k: b""), \
                mock.patch.object(cli.remote, "reach", lambda h, *a, **k: "core@192.0.2.1"), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(["apply", f.path, "sorbet", "--no-run", "--ssh", "core@192.0.2.1"])
        self.assertEqual((rc, sent), (0, [("core@192.0.2.1", "/var/lib/kiwi-server/role.sh")]), out.getvalue())
        self.assertEqual(cli.public_tang(f, [f.hosts["sorbet"]], cli.known_role(self.roles, self.ms))[1], ["nectarine: no role gatway"])

    def test_it_passes_one_port_on_and_only_while_the_switch_is_on(self):
        got = self.settings(self.public())
        self.assertEqual((got["unlock_public"], got["unlock_public_closed"], got.get("unlock_relay") or {}), ({PORT: "10.8.0.9:7590"}, [], {}))
        self.assertFalse(self.settings(self.public(on=False)).get("unlock_public"))

    def test_one_with_a_lan_address_passes_none_on(self):
        f = self.public()
        f.raw["hosts"]["sorbet"]["master"]["vpn-server"]["wg_host"] = "192.168.2.5"
        self.assertFalse(self.settings(self.fleet(f.raw)).get("unlock_public"))

    def test_the_file_of_open_ports_on_a_machine(self):
        d = os.path.join(self.tmp, "docker", "km-vpn-server")
        os.makedirs(d)
        script = away.PORTS_SH.replace("/home/user/docker", os.path.join(self.tmp, "docker")).replace("/etc/kiwi-server/stack.env", os.path.join(self.tmp, "none"))
        run = lambda *p: self.assertEqual(subprocess.run(["sh", "-c", "set -- %s\n%s" % (" ".join(p), script)], timeout=20).returncode, 0)      # noqa: E731
        run("7601")
        self.assertEqual(os.listdir(d), [])                                 # (no forward there: only an apply makes one)
        t.write(os.path.join(d, "public.ports"), "7601\n7602\n")
        kept = open(os.path.join(d, "public.ports"))                        # (written beside: the VPN server reads it every two seconds, never half of it)
        self.addCleanup(kept.close)
        run("7601")
        self.assertEqual((kept.read(), os.listdir(d)), ("7601\n7602\n", ["public.ports"]))
        self.assertEqual(util.read_text(os.path.join(d, "public.ports")), "7601\n")
        run()
        self.assertEqual(util.read_text(os.path.join(d, "public.ports")), "")

        def execute(target, command):
            self.assertEqual(target, "sorbet")
            subprocess.run(["sh", "-c", command], check=True, timeout=20)

        f = self.public()
        s = self.servers(f)
        with mock.patch.object(away, "PORTS_SH", script), mock.patch.object(away.remote, "run", execute):
            self.assertEqual(away.tell_ports(f, s), {})
            self.assertEqual(util.read_text(os.path.join(d, "public.ports")).split(), [PORT])
            util.write_text(f.resolve_path(tangkeys.GONE), json.dumps({"papaya/infra-public": ["dev-1"]}))
            self.assertEqual(away.tell_ports(f, s), {})
            self.assertEqual(util.read_text(os.path.join(d, "public.ports")), "")


class TestAfterAStart(unittest.TestCase):
    """The key script on the Tang server's machine: the public part answers by the control node's word only."""
    C = "kn-tang-infra-public"

    def setUp(self):
        self.s = Sandbox(self, ("kn-tang-infra", self.C))
        for c in ("kn-tang-infra", self.C):
            self.s.t("keys", "quince", c=c)
            self.s.t("may", "3", "quince", c=c)
        with open(self.s.conf, "a") as f:
            f.write('public="%s"\n' % self.C)

    def test_never_by_its_own_list(self):
        import shutil
        for c in ("kn-tang-infra", self.C):
            self.assertTrue(self.s.answers("quince", c))
            shutil.rmtree(self.s.ram(c))
            os.makedirs(self.s.ram(c))
        self.assertEqual(self.s.h("timer").returncode, 0)
        for c in ("kn-tang-infra", self.C):                                 # ...it is alone for longer than it waits
            util.write_text(os.path.join(self.s.ram(c), "since"), "-100000\n")
        self.assertEqual(self.s.h("timer").returncode, 0)
        self.assertEqual((self.s.answers("quince"), self.s.answers("quince", self.C)), (True, False))
        self.s.t("may", "3", "quince", c=self.C)
        self.assertTrue(self.s.answers("quince", self.C))

    def test_never_by_another_tang_hosts_list(self):
        lines = os.path.join(self.s.root, "lines")
        util.write_text(lines, "\n".join(tangkeys.line("k-lychee", "lychee", c, 9, []) for c in ("kn-tang-infra", self.C)) + "\n")
        host = util.read_text(self.s.host)
        one = os.path.join(self.s.root, "peer")
        util.write_text(one, host.replace('take "$2"; keep "$2"', 'take "$2" peer'))
        os.chmod(one, 0o755)
        got = subprocess.run([one, "take", lines], text=True, capture_output=True, env=self.s.env, timeout=30)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual((self.s.answers("quince"), self.s.answers("quince", self.C)), (False, True))
        self.assertEqual(self.s.h("take", lines).returncode, 0)             # ...and by the control node's at once
        self.assertFalse(self.s.answers("quince", self.C))

    def test_its_place_in_the_machines_list(self):
        seen = []
        server = mock.Mock(module_settings={"tang": {"rings": {"infra": "7500", "b": "7501"}, "public": {"infra": "7590"}}}, role="node", role_settings={}, spec=["module_settings", "role", "role_settings"])
        tangkeys.install(server, "tgt", run=lambda tgt, script, *a: seen.append(script.splitlines()[0]))
        self.assertEqual(seen, ["set -- '' podman kn-tang-infra-public kn-tang-infra kn-tang-b kn-tang-infra-public"])


class TestTheRows(Base):
    def rows(self, f, said=None, now=NOW):
        s = self.servers(f)
        aways = away.shown_now(away.shown(f, s), away.times(f, now), tangkeys.paused(f)) if away.parts(s) else {}
        said = {n: dict({"facts": {"chassis": "laptop", "crypt": 1, "clevis": 1}}, **({"away": aways[n]} if n in aways else {}), **(said or {}).get(n, {}))
                for n in self.LAPTOPS}
        return unlock.picture(f, self.roles, self.ms), unlock.pcs_now(unlock.pc_rows(f, s), {}, said)

    def tang(self, f, **k):
        machines, pcs = self.rows(f, **k)
        return next(r for r in ui.tang_rows(machines, pcs) if r["mark"] == ("tang", "infra"))

    def test_the_switch_and_its_laptops(self):
        r = self.tang(self.public())
        self.assertEqual([(x["title"], (x.get("choice") or {}).get("value"), x.get("sub") or "") for x in r["expand"]], [
            ("Publicly available", None, "For laptops away from home, through sorbet"), ("alone", None, "Its disk is bound to no Tang server"),
            ("desk-1", None, "LUKS header full: it requires several Tang servers"), ("dev-1", "on-demand", ""), ("dev-2", "automatic", ""), ("dev-book", "off", "")])
        sw = r["expand"][0]["switch"]
        self.assertEqual((sw["on"], sw["do"], sw["ask"][1]), (True, "ring:private:infra", "Its public port closes now. dev-1 and dev-2 then need the LUKS password away from home."))
        self.assertEqual(r["expand"][3]["choice"]["do"] % "8", "away:8:dev-1")
        self.assertEqual([lab for _v, lab in r["expand"][3]["choice"]["options"]], [
            "Off", "On demand", "Automatic", "Automatic for 1 h", "Automatic for 4 h", "Automatic for 8 h", "Automatic for 24 h"])
        for x in r["expand"]:
            self.assertLessEqual(len(x.get("sub") or ""), 50, x)

    def test_a_pc_that_travels_is_chosen_on_its_own_page(self):
        """Only what its SMBIOS calls portable is offered under the switch. Any other computer has the same choice on its page, and is in that
        list from then on."""
        f = self.public()
        _m, pcs = self.rows(f)
        pc = dict(next(p for p in pcs if p["name"] == "dev-book"), kind="PC")
        s = {"ring": "infra", "public": {"on": True, "why": "", "masters": ["sorbet"]}}
        self.assertEqual([r["title"] for r in ui.public_rows({"name": "papaya"}, s, [pc])], ["Publicly available"])
        report = {"name": "dev-book", "state": "on", "seen": 1000, "facts": {"crypt": 1, "clevis": 1}, "away": pc["away"]}
        v = {"name": "dev-book", "row": {}, "report": report, "block": {"unlock": {"rings": ["infra"]}}, "orders": []}
        got = [r for p in ui.desktop_place(v)["parts"] for r in p.get("rows") or [] if r["title"] == "Away from home"]
        self.assertEqual([r["choice"]["do"] for r in got], ["away:%s:dev-book"])
        pc["away"] = dict(pc["away"], set="on-demand", acts="on-demand")
        rows = ui.public_rows({"name": "papaya"}, s, [pc])
        self.assertEqual([r["title"] for r in rows], ["Publicly available", "dev-book"])
        self.assertIn("Choose a PC on its page", rows[0]["info"])

    def test_off_and_where_it_cannot_be_on(self):
        r = self.tang(self.public(on=False))
        self.assertEqual([(x["title"], x["switch"]["on"], x["switch"]["do"]) for x in r["expand"]], [("Publicly available", False, "ring:public:infra")])
        self.assertEqual(r["expand"][0]["switch"]["ask"][1], "papaya and sorbet are applied, and VPN connections drop for a moment. Then choose the laptops.")
        f = self.public(on=False)
        f.raw["hosts"].pop("sorbet")
        for h in f.raw["hosts"].values():
            h.pop("dns", None)
        f = self.fleet(f.raw)
        with mock.patch.object(tangkeys, "computers", lambda fleet: {n: [] for n in self.LAPTOPS}):
            r = self.tang(f)
        self.assertEqual([(x["title"], x["sub"], x["off"]) for x in r["expand"]], [("Publicly available", "No master with a public address reaches it", True)])

    def test_a_network_without_laptops_sees_nothing_new(self):
        f = self.public(on=False, pcs={})
        machines = unlock.picture(f, self.roles, self.ms)
        rows = ui.tang_rows(machines)
        self.assertEqual({r["switch"]["do"] for r in rows}, {"ring:off:infra", "ring:off:home"})
        self.assertFalse([r for r in rows if r.get("expand")])
        offered = self.tang(self.public(on=False))["expand"]
        self.assertEqual([r["switch"]["do"] for r in offered], ["ring:public:infra"])

    def test_a_running_time_the_pause_and_home(self):
        f = self.public()
        end = tangkeys.set_time(f, away.TIMES, "dev-1", 8, "mira", NOW)["until"]
        with mock.patch.object(ui, "clock_at", lambda x: "17:12" if x == end else "?"):
            r = next(x for x in self.tang(f)["expand"] if x["title"] == "dev-1")
        self.assertEqual((r["choice"]["value"], r["choice"]["options"][0], r["sub"]), ("until", ("until", "Automatic until 17:12"), "Opens at home too"))
        f = self.public(defaults={"unlock": {"paused": True}})
        self.assertEqual([x["sub"] for x in self.tang(f)["expand"] if x["title"] == "dev-2"], ["Paused: waits for Unlock disk"])

    def test_until_its_disk_has_the_binding(self):
        f = self.public()
        s = self.servers(f)
        a = away.shown_now(away.shown(f, s), {})["dev-1"]
        for said, line in (({"bound": False, "full": False}, "From its next contact with the network"), ({"bound": True, "full": False}, ""), ({"bound": True, "start": True}, "From its next start"),
                           ({"bound": False, "full": True}, "LUKS header full: LUKS password away from home")):
            self.assertEqual(ui.away_row({"name": "dev-1", "away": dict(a, **said)}).get("sub") or "", line)
            self.assertFalse(ui.away_row({"name": "dev-1", "away": dict(a, set="off", **said)}).get("sub"))

    def test_an_os_image_says_why(self):
        f = self.public()
        a = dict(away.shown_now(away.shown(f, self.servers(f)), {})["dev-1"], why=away.IMAGE, acts="off")
        r = ui.away_row({"name": "dev-1", "away": a})
        self.assertEqual((r["sub"], r.get("choice")), ("Not with its OS image: LUKS password there", None))
        self.assertLessEqual(len(away.IMAGE), 50)
        self.assertEqual([away.on_image(x) for x in (None, {}, {"away_boot": "ready"}, {"away_boot": "next"}, {"away_boot": "image"})], [False] * 4 + [True])
        self.assertEqual(clientagent.parse("away_boot image\naway_boot else").get("away_boot"), "image")
        self.assertTrue(away.on_image(clientagent.parse("away_boot none")))

    def test_on_its_page_and_while_it_waits(self):
        f = self.public()
        _m, pcs = self.rows(f, said={"dev-1": {"waits": True, "waits_away": True}})
        p = next(x for x in pcs if x["name"] == "dev-1")
        machine = {"name": "lychee", "way": "by itself", "line": "via papaya", "chip": "Tang", "rings": [], "power_cut": "opens"}
        self.assertEqual([(r["title"], r["sub"]) for r in ui.nbde([machine], ("ok", ""), pcs=pcs)["parts"][0]["rows"]][0], ("dev-1 waits for unlock", "Away from home"))
        report = {"name": "dev-1", "state": "away", "seen": 1000, "facts": {"crypt": 1, "clevis": 1}, "waits": True, "waits_away": True, "away": p["away"]}
        v = {"name": "dev-1", "row": {"state": "unlock", "level": "warn"}, "report": report, "block": {"unlock": {"rings": ["infra"]}}}
        parts = ui.desktop_place(v)["parts"]
        self.assertEqual(parts[0]["title"], "Waiting for unlock, away from home")
        row = next(r for x in parts for r in x.get("rows") or [] if r["title"] == "Away from home")
        self.assertEqual(row["choice"]["do"], "away:%s:dev-1")
        self.assertIn("away from home", ui.desktop_place(v)["hero"]["line"])                                # (never "at home", its last report's)
        self.assertEqual([r["sub"] for r in ui.waiting_part({"pcs_waiting": ["dev-1", "dev-2"], "pcs_away": ["dev-1"]})[0]["rows"]], ["Away from home", "PC or laptop"])
        for gone in (dict(v, locked=True), dict(v, report=dict(report, away=None))):
            self.assertFalse([r for x in ui.desktop_place(gone)["parts"] for r in x.get("rows") or [] if r["title"] == "Away from home"])


class TestOnTheControlNode(FormsBase):
    LAPTOPS, network, public = Base.LAPTOPS, Network.network, Base.public

    def setUp(self):
        super().setUp()
        public_modules(self)
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared"))

    def report(self, name, text):
        os.makedirs(os.path.join(self.c.reports_dir, "clients"), exist_ok=True)
        util.write_text(os.path.join(self.c.reports_dir, name + ".txt"), text)

    def test_the_lists_in_the_answer_to_a_report(self):
        self.log_in()
        f = self.public()
        keys = {"papaya": "k-papaya", "lime": "k-lime"}
        with mock.patch.object(self.c, "_agent_keys", lambda: keys), mock.patch.object(self.c, "_tang_peers", lambda: {"lime": ["papaya"], "papaya": ["lime"]}):
            lines = {x.split()[2]: x.split()[4] for x in self.c.tang_lines("papaya")}
            self.assertEqual(lines, {"kn-tang-infra": "desk-1,dev-2,dev-book,fig,lychee", "kn-tang-infra-public": "dev-2", "kn-tang-home": "desk-1"})
            self.assertEqual({x.split()[2] for x in self.c.tang_lines("lime")}, {"kn-tang-home", "kn-tang-infra"})        # (never the public part's)
            raw = self.public(on=False).raw         # (a Tang server for home may have such a name of its own)
            raw["hosts"]["papaya"]["node"]["tang"]["rings"]["infra-public"] = "7502"
            self.fleet(raw)
            self.assertEqual({x.split()[2] for x in self.c.tang_lines("lime")}, {"kn-tang-home", "kn-tang-infra", "kn-tang-infra-public"})
            f = self.public()
            end = tangkeys.set_time(f, away.TIMES, "dev-1", 8, "mira")["until"]
            self.assertIn("tang-until papaya kn-tang-infra-public dev-1@%d,dev-2" % end,
                          [" ".join(x.split()[:3] + [x.split()[4]]) for x in self.c.tang_lines("papaya")])
            self.public(on=False)
            self.assertNotIn("kn-tang-infra-public", " ".join(self.c.tang_lines("papaya")))
            self.report("papaya", "tang_said=infra-public always:dev-2, now:dev-2, n:5\n")       # switched off, its container still runs: nobody
            self.assertIn("kn-tang-infra-public -", [" ".join([x.split()[2], x.split()[4]]) for x in self.c.tang_lines("papaya")])

    def test_what_could_not_be_told_is_told_again(self):
        self.log_in()
        f, told = self.public(), []
        s = away.parts(self.servers(f))
        self.assertEqual(sorted(s), ["infra-public"])
        with mock.patch.object(self.c, "_settle_tang", lambda: told.append(1)):
            self.assertTrue(self.c.away_tick(now=0))                        # (sorbet was never told)
            util.write_text(f.resolve_path(away.PORTS), json.dumps({"sorbet": [PORT]}))
            self.assertFalse(self.c.away_tick(now=100))
            self.assertFalse(self.c.away_tick(now=400))
            util.write_text(f.resolve_path(tangkeys.GONE), json.dumps({"papaya/infra-public": ["dev-1"]}))
            self.assertTrue(self.c.away_tick(now=500))
            self.assertFalse(self.c.away_tick(now=700))                     # (every five minutes)
            self.assertTrue(self.c.away_tick(now=900))
        self.assertEqual(len(told), 3)

    servers = Base.servers

    def test_the_jobs(self):
        self.log_in()
        f = self.public()
        self.assertEqual(self.c.argv("unlock-away", ["dev-1"], at="8")[len(self.c.kiwi):], ["unlock", f.path, "dev-1", "--away", "8"])
        self.assertEqual(self.c.argv("ring-public", [], module="infra")[len(self.c.kiwi):], ["ring", f.path, "infra", "public"])
        for hosts, at in (([], "8"), (["dev-1"], "25"), (["dev-1"], "0"), (["dev-1"], "always"), (["dev-1"], "")):
            with self.assertRaises(KiwiError):
                self.c.argv("unlock-away", hosts, at=at)
        for action in ("unlock-away", "ring-public", "ring-private"):
            self.assertEqual(may.JOBS[action] if hasattr(may, "JOBS") else "settings", "settings")
            self.assertIn(action, timeline.VERBS)
            self.assertIn(action, controlmod.CHANGES)
        started = []
        with mock.patch.object(self.c, "start", lambda action, hosts, **k: started.append((action, list(hosts), k.get("at") or k.get("module"))) or "20261230-200000-abcdef"):
            for value in ("automatic", "until", "24"):
                self.assertEqual(self.ask("/unlock/away", {"value": value, "name": "dev-1", "csrf": self.c.csrf(self.cookie.partition("=")[2])})[0], 303)
            self.assertEqual(self.call("POST", "/api/jobs", {"action": "ring-public", "module": "infra"})[0], 200)
        self.assertEqual(started, [("unlock-away", ["dev-1"], "automatic"), ("unlock-away", ["dev-1"], "24"), ("ring-public", [], "infra")])

    def test_where_it_is_shown(self):
        self.log_in()
        self.public()
        self.report("papaya", "tang_asks=infra-public dev-1,\n")
        self.report("clients/dev-1", "crypt 1\nclevis 1\nchassis laptop\n")
        os.utime(os.path.join(self.c.reports_dir, "clients", "dev-1.txt"), (1000, 1000))
        row = next(c for c in self.c.clients() if c["name"] == "dev-1")
        self.assertEqual((row["waits"], row["waits_away"], row["away"]["set"]), (True, True, "on-demand"))
        machines = unlock.picture(config.Fleet.load(self.c.fleet_path), self.roles, self.ms)
        with mock.patch.object(self.c, "unlock_picture", lambda: machines):
            status, page = self.ask("/unlock")
            self.assertEqual(status, 200)
            for words in ("Publicly available", "Away from home", 'value="on-demand"', "/unlock/away"):
                self.assertIn(words, page)
            status, page = self.ask("/desktops/dev-1")
            self.assertEqual((status, "Waiting for unlock, away from home" in page, "/unlock/away" in page), (200, True, True))
        self.report("clients/dev-1", "crypt 1\nclevis 1\nchassis laptop\naway_boot image\n")
        row = next(c for c in self.c.clients() if c["name"] == "dev-1")
        self.assertEqual((row["away"]["why"], row["away"]["acts"]), (away.IMAGE, "off"))
        for at in ("on-demand", "8"):
            with self.assertRaisesRegex(KiwiError, "dev-1: " + away.IMAGE):
                self.c.argv("unlock-away", ["dev-1"], at=at)
        self.assertEqual(self.c.argv("unlock-away", ["dev-1"], at="off")[-1], "off")
        os.utime(os.path.join(self.c.reports_dir, "clients", "dev-1.txt"), (1000, 1000))
        self.report("papaya", "tang_asks=infra dev-1,\ntang_asks=infra-public dev-1,\n")        # at home it asks both
        row = next(c for c in self.c.clients() if c["name"] == "dev-1")
        self.assertEqual((row["waits"], row.get("waits_away")), (True, None))


if __name__ == "__main__":
    unittest.main()
