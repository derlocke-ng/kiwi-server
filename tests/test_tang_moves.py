"""A Tang server moves from one machine to another: whose turn is when, and what the one that gives it up waits for."""
import copy
import json
import os
import types
import unittest
from unittest import mock

from test_kiwiserver import Base
import test_cli_dry_run as dry_run
import test_masters_in_turn as turns
from kiwiserver import careful, cli, config, facts, jobsummary, remote, rings, tangkeys, ui, unlock, util, wipe
from kiwiserver.util import KiwiError


def on_lan(n, **more):
    return dict({"network": {"dhcp": False, "address": "10.1.1.%d/24" % n, "gateway": "10.1.1.1"}, "role": "node"}, **more)


def runs(*held):
    """The apps of a node: a Tang server each."""
    return {"node": {"modules": ["vpn-client"] + (["tang"] if held else []), "vpn-client": {"wireguard_config": "secrets/wg.conf"}, **({"tang": {"rings": {r: 7500 + i for i, r in enumerate(held)}}} if held else {})}}


BEFORE = {"gate": {"role": "master"}, "alma": on_lan(2, **runs("home")), "bert": on_lan(3, unlock={"rings": ["home"]}, **runs()),
          "cedar": on_lan(4, **runs()), "dora": on_lan(5, **runs())}


class Moves(Base):
    def setUp(self):
        super().setUp()
        self.gate = {"role": "master", "master": self.master()}

    def net(self, **change):
        """The network with these machines changed, saved as the page saves it: what each disk was bound to is on record before."""
        hosts, change = copy.deepcopy((dict(BEFORE, gate=self.gate), change))
        util.make_folder(os.path.join(self.tmp, "secrets"))
        for more in (hosts, change):
            if more is change:
                tangkeys.keep_applied(self.f)
            for name, block in more.items():
                hosts[name] = dict(hosts[name], **block)
                if "node" in hosts[name]:
                    hosts[name]["node"]["vpn_ip"] = "10.8.0.%d" % (10 + sorted(hosts).index(name))
            self.f = self.fleet({"defaults": self.base_defaults(), "hosts": hosts})
        return self.f

    def bound(self, name, *also):
        """A bind that worked, as an apply's or the control node's notes it."""
        for n in (name,) + also:
            tangkeys.applied_now(self.f, n, tangkeys.named_on(self.f, self.f.hosts[n].cfg["unlock"]))

    def order(self, me=""):
        """(the waves of an apply of all, the machines of an update one after the other)."""
        roles = {"master": types.SimpleNamespace(node_type="master"), "node": types.SimpleNamespace(node_type="node")}
        hosts = [types.SimpleNamespace(name=h.name, role=h.role, standby_of=h.standby_of, modules=config.configured_modules(h), role_settings_raw={})
                 for h in self.f.hosts.values()]
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST=me):
            return [[h.name for h in w] for w in cli.apply_waves(self.f, roles, hosts)], \
                [h.name for h in careful.order(self.f, roles, hosts, None, holds=lambda *a: None, me=me)]


HERE = dict(alma=runs(), dora=runs("home"))                             # the same Tang server, on another machine
OTHER = dict(alma=runs(), dora=runs("house"), bert={"unlock": {"rings": ["house"]}})


class TestWhoseTurn(Moves):
    def test_first_who_gets_it_then_who_is_bound_anew_last_who_gives_it_up(self):
        """alma's apply took its Tang server away with the first wave, and bert was bound anew after it (a reader, 31 Dec 2026)."""
        self.net()
        self.assertEqual(self.order(), ([["gate"], ["alma"], ["bert", "cedar", "dora"]], ["bert", "cedar", "dora", "alma", "gate"]))
        self.assertEqual(rings.moving(self.f), (set(), set(), {}, {}))
        for change in (HERE, OTHER):
            self.setUp()
            self.net(**change)
            self.assertEqual(rings.moving(self.f), ({"dora"}, {"bert"}, {"alma": ["bert"]}, {}))
            self.assertEqual(self.order(), ([["gate"], ["dora"], ["cedar"], ["bert"], ["alma"]], ["cedar", "dora", "gate", "bert", "alma"]))
            waves, one_by_one = self.order(me="cedar")
            self.assertEqual((waves[-2:], one_by_one[-2:]), ([["alma"], ["cedar"]], ["alma", "cedar"]))      # the control node stays the last one
            self.bound("bert")
            self.assertEqual(rings.moving(self.f), (set(), set(), {}, {}))
            self.assertEqual(self.order()[0], [["gate"], ["dora"], ["alma", "bert", "cedar"]])

    def test_a_master_that_is_bound_anew_waits_for_it_too(self):
        self.gate["unlock"] = {"rings": ["home"]}
        self.net(**HERE)
        self.assertEqual(self.order(), ([["dora"], ["cedar"], ["gate"], ["bert"], ["alma"]], ["cedar", "dora", "bert", "gate", "alma"]))
        # and one that gives a Tang server up is the last one
        self.gate["master"].update(modules=["vpn-server", "tang"], tang={"rings": {"away": 7500}})
        self.gate["unlock"] = {}
        self.setUp_bert({"unlock": {"rings": ["away"]}})
        self.net(gate={"master": self.master(modules=["vpn-server"])}, bert={"unlock": {"rings": ["home"]}})
        self.assertEqual(self.order(), ([["alma"], ["cedar", "dora"], ["bert"], ["gate"]], ["cedar", "dora", "alma", "bert", "gate"]))

    def setUp_bert(self, block):
        p = mock.patch.dict(BEFORE, bert=dict(BEFORE["bert"], **block))
        p.start()
        self.addCleanup(p.stop)
        os.remove(self.f.resolve_path(tangkeys.APPLIED))

    def test_one_of_two_may_go_while_the_other_one_is_enough(self):
        """Any one of two: the one that stays opens the disk meanwhile. Both needed: neither may go."""
        for need, needed in ((1, {}), (2, {"alma": ["bert"]})):
            self.setUp()
            with mock.patch.dict(BEFORE, bert=on_lan(3, unlock={"rings": ["home", "house"], "threshold": need}, **runs()), cedar=on_lan(4, **runs("house"))):
                self.net(alma=runs(), dora=runs("home"))
            self.assertEqual(rings.moving(self.f), ({"dora"}, {"bert"}, needed, {}))

    def test_what_is_on_record(self):
        """Where a disk was bound: noted before a change of the Tang servers, once; not of a machine that gave it up since."""
        path = self.net(**HERE).resolve_path(tangkeys.APPLIED)
        self.assertEqual(json.loads(util.read_text(path)), {"bert": {"rings": ["home"], "threshold": 1, "on": {"home": "alma"}}})
        self.assertEqual(tangkeys.applied(self.f), {"bert": {"rings": ["home"], "threshold": 1}})
        tangkeys.keep_applied(self.f)                       # (another change before anything was applied)
        self.assertEqual(tangkeys.bound_to(self.f)["bert"]["on"], {"home": "alma"})
        tangkeys.gave_up(self.f, "dora")
        self.assertEqual(rings.moving(self.f)[2], {"alma": ["bert"]})
        tangkeys.gave_up(self.f, "alma")
        self.assertEqual(rings.moving(self.f), ({"dora"}, {"bert"}, {}, {}))         # (still to be bound anew, and nobody waits for it)
        tangkeys.keep_applied(self.f)
        self.assertEqual(tangkeys.bound_to(self.f)["bert"]["on"], {"home": ""})
        self.bound("bert")
        self.assertEqual(tangkeys.bound_to(self.f)["bert"]["on"], {"home": "dora"})
        # a record from before this one did: known from the next change on
        util.write_text(path, json.dumps({"bert": {"rings": ["home"], "threshold": 1}}))
        self.assertEqual(rings.moving(self.f), (set(), set(), {}, {}))
        tangkeys.keep_applied(self.f)
        self.assertEqual(tangkeys.bound_to(self.f)["bert"]["on"], {"home": "dora"})


class TestAnApplyOfAll(Moves):
    away, refuses, back, images, answer, role_answer, checking = frozenset(), (), {}, 0, "", "", ""

    def setUp(self):
        super().setUp()
        self.events, self.asked, self.said, self.prints, self.agent, self.silent = [], ([], False), (lambda *a, **k: []), b"", None, set()
        self.no_room = ()

    def apply(self, *args):
        """An apply through stand-ins for SSH; a bind works where the Tang server's machine was applied and is not `silent`."""
        self.events.clear()

        def bind(h, tgt, servers, force=False):
            self.events.append("bind " + h.name)
            for r in h.cfg["unlock"]["rings"]:
                if servers[r][0].name in self.silent or r not in self.up.get(servers[r][0].name, ()):
                    raise KiwiError("%s: timed out" % servers[r][0].name)
            self.bound(h.name)
            return True
        def boot_ssh(h, tgt):
            if h.name in self.away:
                raise remote.Unreachable("%s: timed out" % h.name)
            self.events.append("ssh " + h.name)
            if h.name in self.no_room:
                raise KiwiError("%s: the boot partition is full" % h.name)
            unlock._boot_ssh_is(h, "there")
        self.agent = lambda name: self.up.update({name: list(config.serves_rings(self.f.hosts[name]))})
        with mock.patch.object(unlock, "boot_ssh", boot_ssh), mock.patch.object(unlock, "bind", bind), mock.patch.object(cli, "tang_away", lambda h, tgt, s, e: self.events.append("silent " + h.name)), \
                mock.patch.object(cli, "data_disk_keys"), mock.patch.object(rings, "after_apply"), mock.patch.object(cli, "without_tang"), \
                mock.patch("kiwiserver.address.settle", lambda h, tgt, *a, **k: tgt):
            return turns.TestUpdateTakesThemInTurn.run_cli(self, "apply", self.f.path, *args)

    def net(self, up=None, **change):
        super().net(**change)
        self.up = {"alma": ["home"], "cedar": ["house"]} if up is None else up

    def ran(self):
        return [e.split()[1] for e in self.events if e.startswith("role ")]

    def test_the_whole_move_with_one_apply(self):
        for change in (HERE, OTHER):
            for flags in ([], ["--careful"]):
                self.setUp()
                self.net(**change)
                rc, out, err = self.apply(*flags)
                with self.subTest(change=change, flags=flags):
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(self.events[-3:], ["role bert", "bind bert", "role alma"])
                    self.assertLess(self.events.index("role dora"), self.events.index("role bert"))
                    self.assertNotIn("needed by", err)

    def test_who_still_opens_a_disk_is_left_out_and_goes_by_itself(self):
        for flags in ([], ["--careful"]):
            self.setUp()
            self.net(**HERE)
            self.silent = {"dora"}
            rc, out, err = self.apply(*flags)
            with self.subTest(flags=flags):
                self.assertEqual(rc, 75, out + err)
                self.assertNotIn("alma", self.ran())
                self.assertIn("warning: alma is needed by bert: skipped, nothing changed there (its Tang server still unlocks bert. Apply bert "
                              "first. If bert is gone for good, apply alma alone)", err)
                steps = jobsummary.summarize(["alma", "bert"], err.splitlines(), "stopped", update=True)["steps"]
                self.assertEqual((steps[0]["state"], steps[0]["error"][:15]), ("skipped", "needed by bert:"))
                # its page says why its Tang server is there still
                note, = cli.tang_stays_note(self.f, self.f.hosts["alma"])
                self.assertEqual((note.title, note.line), ("Tang server", "Stays while it unlocks bert"))
                self.assertIsInstance(note, facts.Note)
                self.assertEqual(cli.tang_stays_note(self.f, self.f.hosts["dora"]), [])
                # the control node's own apply of it alone is no person's word
                with mock.patch.dict(os.environ, KIWI_CONTROL_OWN="1"):
                    self.assertEqual(self.apply(*flags, "alma")[0], 75)
                self.assertEqual(self.ran(), [])
                # asked for by itself it goes, said before; from then on it waits for nobody
                rc, out, err = self.apply(*flags, "alma")
                self.assertEqual((rc, self.ran()), (0, ["alma"]), out + err)
                self.assertIn("alma gives up the Tang server that unlocks bert. Until bert is applied, its disk opens only with its LUKS password", err)
                self.assertEqual(cli.tang_stays_note(self.f, self.f.hosts["alma"]), [])
                rc, out, err = self.apply(*flags, "alma", "cedar")
                self.assertEqual((rc, sorted(self.ran())), (0, ["alma", "cedar"]), out + err)

    def test_whom_it_opens_goes_by_the_disks_and_not_by_the_settings_of_now(self):
        for change in (HERE, OTHER, dict(alma=runs(), bert={"unlock": {}})):
            self.net(**change)
            self.assertEqual([rings.opened_only_by(self.f, n) for n in ("alma", "dora", "cedar")], [["bert"], [], []], change)
            self.bound("bert")
            self.assertEqual(rings.opened_only_by(self.f, "alma"), [], change)
            util.write_text(self.f.resolve_path(tangkeys.APPLIED), "{}")

    def test_who_it_still_opens_gets_boot_ssh_back_first(self):
        """Applied by itself it goes, and Boot SSH was out of bert, as Tang opened it alone: nothing but its screen was left there."""
        gives_up = "alma gives up the Tang server that unlocks bert. Until bert is applied, its disk opens only with its LUKS password"
        dark = "bert did not get back its Boot SSH: it waits at its screen until an Apply"
        for change in (HERE, OTHER):
            for flags in (["alma"], ["--careful", "alma"], ["alma", "--ssh", "core@alma"]):
                for word, case in (("gone", ""), ("", ""), ("there", ""), ("gone", "away"), ("gone", "full")):
                    self.setUp()
                    self.net(**change)
                    unlock._boot_ssh_is(self.f.hosts["bert"], word)
                    self.away, self.no_room = {"bert"} if case == "away" else frozenset(), ("bert",) if case == "full" else ()
                    rc, out, err = self.apply(*flags)
                    with self.subTest(change=change, flags=flags, word=word, case=case):
                        self.assertEqual(rc, 0, out + err)
                        self.assertIn(gives_up, err)
                        got = [e for e in self.events if e in ("ssh bert", "role alma")]
                        self.assertEqual(got, ["role alma"] if word == "there" or case == "away" else ["ssh bert", "role alma"])
                        self.assertEqual(dark in err, bool(case))
                        self.assertEqual("bert: Boot SSH is back, as alma stops unlocking it" in out, word != "there" and not case)
        # switched off by a person: that one's to know. And an apply of all: bert is bound anew before that, nothing is asked for
        for change, flags in ((dict(HERE, bert={"unlock": {"rings": ["home"], "ssh": False}}), ["alma"]), (HERE, [])):
            self.setUp()
            self.net(**change)
            unlock._boot_ssh_is(self.f.hosts["bert"], "gone")
            rc, out, err = self.apply(*flags)
            self.assertEqual((rc, [e for e in self.events if e.startswith("ssh ")]), (0, []), out + err)

    def test_two_that_open_each_other_both_give_it_up(self):
        """Neither could go first: each disk is bound to the new Tang server before either gives its own up."""
        before = dict(alma=on_lan(2, unlock={"rings": ["house"]}, **runs("home")), bert=on_lan(3, unlock={"rings": ["home"]}, **runs("house")))
        for flags in ([], ["--careful"]):
            self.setUp()
            with mock.patch.dict(BEFORE, before):
                self.net(up={"alma": ["home"], "bert": ["house"]}, alma=dict(runs(), unlock={"rings": ["new"]}),
                         bert=dict(runs(), unlock={"rings": ["new"]}), dora=runs("new"))
            rc, out, err = self.apply(*flags)
            with self.subTest(flags=flags):
                self.assertEqual(rc, 0, out + err)
                for one, other in (("alma", "bert"), ("bert", "alma")):
                    self.assertLess(self.events.index("bind " + one), self.events.index("role " + other))

    def test_another_one_on_the_same_machine(self):
        """It has to go first there: who is bound to it can only follow. One that does not answer now could not, and waits at its screen."""
        change = dict(alma=runs("house"), bert={"unlock": {"rings": ["house"]}})
        for flags in ([], ["--careful"]):
            for away in ((), ("bert",)):
                self.setUp()
                self.net(up={"alma": ["home"]}, **change)
                self.assertEqual(rings.moving(self.f), ({"alma"}, {"bert"}, {"alma": ["bert"]}, {"alma": ["bert"]}))
                self.away = set(away)
                rc, out, err = self.apply(*flags)
                with self.subTest(flags=flags, away=away):
                    self.assertEqual("alma" in self.ran(), not away, out + err)
                    self.assertEqual("alma is needed by bert" in err, bool(away))
                    self.assertEqual("bind bert" in self.events, not away)
                    if not away:            # (between the two nothing would have opened it)
                        self.assertLess(self.events.index("ssh bert"), self.events.index("role alma"))

    def test_its_agent_gets_nothing_that_takes_it_away(self):
        """Save alone took it away: every machine fetches its new bundle within a minute, whatever the order of an apply is."""
        self.net(**HERE)
        made = os.path.join(self.tmp, "made")

        def pieces():
            with mock.patch.object(cli.Renderer, "pieces", lambda r, h, extra=None: {"plain": b"p", "secret": b"s"}), \
                    mock.patch.object(cli.piecesmod, "keep", lambda out, name, *a, **k: {"plain": "1", "secret": "2"}), \
                    mock.patch("kiwiserver.machineagent.key", return_value="k"), mock.patch("kiwiserver.zone.keep"), \
                    mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.tmp + "/reports"):
                rc, out, err = turns.TestUpdateTakesThemInTurn.run_cli(self, "pieces", self.f.path, "--out", made)
            self.assertEqual(rc, 0, out + err)
            return {ln.split()[0] for ln in out.splitlines() if ln.endswith(" 1 2")}
        self.assertEqual(pieces() & {"alma", "bert", "dora"}, {"bert", "dora"})
        self.bound("bert")
        self.assertEqual(pieces() & {"alma", "bert", "dora"}, {"alma", "bert", "dora"})
        # another Tang server on the same machine: it has to be there first, once bert reports
        self.setUp()
        self.net(alma=runs("house"), bert={"unlock": {"rings": ["house"]}})
        self.assertNotIn("alma", pieces())
        os.makedirs(self.tmp + "/reports")
        util.write_text(self.tmp + "/reports/bert.txt", "x=1\n")
        self.assertIn("alma", pieces())

    def test_a_disk_that_is_not_bound_as_set_counts_as_changed(self):
        self.net()
        cli.change_state(self.f, lambda s: s.update(rendered={n: "v2:x" for n in ("alma", "bert", "dora")}))
        with mock.patch.object(cli.Renderer, "script", side_effect=KiwiError("no")):
            r = cli.Renderer(self.f, self.roles, self.tmp + "/out", None, self.ms)
            self.assertEqual(cli.changed_since_apply(self.f, self.roles, r), [])
            self.net(**HERE)
            self.assertEqual(cli.changed_since_apply(self.f, self.roles, r), ["bert"])


class TestItLeavesTheNetwork(Moves):
    """alma has the only Tang server of bert and dora, and leaves. Boot SSH was out of both: from then on they waited at their screens until
    somebody applied them (a reader, 31 Dec 2026)."""
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(BEFORE, dora=on_lan(5, unlock={"rings": ["home", "house"]}, **runs()), cedar=on_lan(4, **runs("house")),
                                          elder=on_lan(6, unlock={"rings": ["home"], "ssh": False}, **runs()),
                                          fig=on_lan(7, unlock={"rings": ["home", "house"], "threshold": 2}, **runs())))
        self.net()
        self.word(bert="gone", dora="gone", elder="gone", fig="gone")
        self.away, self.events = set(), []

    def word(self, **words):
        for n, w in words.items():
            unlock._boot_ssh_is(self.f.hosts[n], w)

    def remove(self, *args):
        def there(h, tgt):
            self.events.append("ssh %s %s" % (h.name, tgt))
            self.reasons[h.name] = (h.boot_ssh_reason, h.cfg["unlock"]["ssh"])
            unlock._boot_ssh_is(h, "there")
        self.reasons = {}

        def reach(h, *a, **k):
            if h.name in self.away:
                raise remote.Unreachable("%s: no address answers" % h.name)
            return "core@" + h.name
        with mock.patch.object(remote, "reach", reach), mock.patch.object(unlock, "boot_ssh", there), \
                mock.patch.object(remote, "answering", lambda h, *a, **k: None if h.name in self.away else "core@" + h.name), \
                mock.patch.object(cli, "off_every_vpn"), mock.patch.object(cli, "forward_to_control", return_value=False), \
                mock.patch.object(cli, "forget_tang_keys", lambda *a: self.events.append("Tang keys")), \
                mock.patch.object(wipe, "run", lambda *a, **k: self.events.append("erase") or []), \
                mock.patch("kiwiserver.bootrelay.take_back", return_value=[]):
            return dry_run.run_cli("remove", self.f.path, "alma", *args)

    def test_boot_ssh_is_back_before_its_tang_keys_go(self):
        rc, out, err = self.remove("--yes")
        self.assertEqual(rc, 0, out + err)
        # (dora has another one that is enough; elder's a person switched off)
        self.assertEqual((sorted(self.events[:-1]), self.events[-1]), (["ssh bert core@bert", "ssh fig core@fig"], "Tang keys"))
        self.assertEqual(self.reasons["bert"], ("no-tang", True))               # (with the settings that it has without alma)
        self.assertIn("bert: Boot SSH is back, as alma stops unlocking it", out)
        self.assertNotIn("did not get back", err)
        self.assertNotIn("alma", config.Fleet.load(self.f.path).hosts)

    def test_who_has_it_needs_nothing(self):
        self.word(bert="there", fig="keys")
        rc, out, err = self.remove("--yes")
        self.assertEqual((rc, self.events), (0, ["Tang keys"]), out + err)

    def test_who_does_not_answer_is_named_before_and_after(self):
        """And the machine leaves all the same: one that died has nobody to wait for."""
        self.away = {"alma", "bert"}
        with mock.patch.object(cli.sys, "stdin", mock.Mock(isatty=lambda: True)), mock.patch("builtins.input", return_value="no"):
            rc, out, err = self.remove()
        self.assertEqual(rc, 1)
        self.assertIn("bert does not answer now and gets no Boot SSH: it waits at its screen until an Apply", err)
        self.assertEqual(self.events, [])
        rc, out, err = self.remove("--yes")
        self.assertEqual((rc, self.events), (0, ["ssh fig core@fig", "Tang keys"]), out + err)
        self.assertIn("bert did not get back its Boot SSH: it waits at its screen until an Apply", err)
        self.assertEqual(cli.dark_said(["bert", "fig"]), "bert, fig did not get back their Boot SSH: they wait at their screens until an Apply")

    def test_the_question_of_an_erase_names_it_and_the_erase_comes_after_it(self):
        self.away = {"bert"}
        with mock.patch.object(remote, "answering", lambda h, *a, **k: None if h.name in self.away else "core@" + h.name):
            self.assertEqual(cli.without_a_way_in(self.f, "alma"), ["bert"])
            with mock.patch.object(remote, "run", return_value=b""):
                q = wipe.question(self.f, self.roles, self.ms, "alma", wipe.ask(self.f, self.roles, self.ms, "alma"))
        rows = {x["who"]: x["what"] for x in q["others"]}
        self.assertEqual((rows["bert"], rows["fig"], rows["dora"]), (wipe.DARK, "Its disk needs its LUKS password at boot", "One Tang server less for its disk"))
        self.assertEqual(q["dark"], ["bert"])
        ask = next(p for p in ui.remove_place(q)["parts"] if p.get("key") == "remove")["submit"]["ask"]
        self.assertIn("bert then waits at its screen until an Apply.", ask[1])
        with mock.patch.object(cli, "erase_question", return_value=dict(q, can="")), mock.patch.object(cli, "say_erase_question"), \
                mock.patch.object(wipe, "refuse_unnamed"), mock.patch.object(wipe, "record", return_value={}):
            rc, out, err = self.remove("--erase", "alma")
        self.assertEqual((rc, self.events[:2]), (0, ["ssh fig core@fig", "erase"]), out + err)


class TestBootSSHComesBack(Moves):
    """Out of a machine that needs it from now on, in a network without a phone or another controller's key: nobody was due."""
    def setUp(self):
        super().setUp()
        util.make_folder(os.path.join(self.tmp, "secrets", "luks"))
        util.write_text(os.path.join(self.tmp, "secrets", "luks", "bert.key"), "a password", 0o600)

    def due(self):
        with mock.patch.object(cli, "not_installed", return_value=[]):
            return sorted(unlock.boot_keys_left(self.f, [h.name for h in cli.boot_systems(self.f)]))

    def test_the_control_nodes_round_brings_it_back(self):
        self.net()
        unlock._boot_ssh_is(self.f.hosts["bert"], "gone")
        unlock._keep_json(self.f, unlock.CONTROLLER_KEYS_IN, {"bert": []})
        self.assertEqual(self.due(), [])
        for change in ({"unlock": {}}, {"unlock": {"rings": ["home"], "at_boot": "on-demand"}}, {"unlock": {"rings": ["home"], "ssh": True}},
                       {"node": {"modules": ["vpn-client", "control"], "vpn-client": {"wireguard_config": "secrets/wg.conf"}}}):
            super().net(bert=change)
            with self.subTest(change=change):
                for word, is_due in (("gone", True), ("off", True), ("out", True), ("there", False)):
                    unlock._boot_ssh_is(self.f.hosts["bert"], word)
                    self.assertEqual(self.due(), ["bert"] if is_due else [], word)
                    # and without a control node it counts as changed, until an apply
                    self.assertIs(unlock.boot_ssh_missing(self.f.hosts["bert"]), is_due)
                    # (what the page and Unlock disk go by until then: it takes no password)
                    self.assertIs(unlock.password_reaches(self.f.hosts["bert"]), word != "gone")
        super().net(bert={"unlock": {"rings": ["home"], "ssh": False}})
        unlock._boot_ssh_is(self.f.hosts["bert"], "gone")
        self.assertEqual(self.due(), [])

    def test_the_job_brings_its_network_at_boot_too(self):
        self.net(bert={"unlock": {}})
        for word, network in (("gone", True), ("there", False)):
            unlock._boot_ssh_is(self.f.hosts["bert"], word)
            ran = []
            with mock.patch.object(cli, "not_installed", return_value=[]), mock.patch.object(remote, "reach", lambda h: "core@" + h.name), \
                    mock.patch.object(unlock, "_ssh_network", lambda h, tgt: ran.append("network")), \
                    mock.patch.object(unlock, "_initramfs_ssh", lambda h, tgt, servers, only_keys: ran.append("ssh") and []):
                rc, out, err = dry_run.run_cli("unlock", self.f.path, "bert", "--boot-keys")
            self.assertEqual((rc, ran), (0, ["network", "ssh"] if network else ["ssh"]), out + err)


if __name__ == "__main__":
    unittest.main()
