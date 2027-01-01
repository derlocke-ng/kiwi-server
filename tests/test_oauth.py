"""OAuth clients follow completed changes to the apps, including the ones a machine applies itself."""
import json
import os
from pathlib import Path
import shlex
import unittest
from unittest import mock

import test_kiwiserver as tk
from test_oauth_script import Kanidm
from kiwiserver import backup, cli, config, oauth, partmove, people, recovery, remote, store, util


class Clients:
    run_cli = tk.TestManage.run_cli

    def setUp(self):
        super().setUp()
        self.idp = {}
        for public in (False, True):
            path = Path(self.tmp) / ("public" if public else "internal")
            path.mkdir()
            self.idp[public] = Kanidm(path, not public)
        self.calls = []
        self.rc = 0
        self.enterContext(mock.patch.object(remote, "run", self.run_remote))
        self.enterContext(mock.patch.object(cli.addressmod, "settle", lambda h, tgt: tgt))
        self.enterContext(mock.patch.object(remote, "run_apart", tk.apart(lambda *a, **k: self.rc)))
        self.enterContext(mock.patch.object(remote, "reach", lambda h, ssh=None: h.name))
        self.enterContext(mock.patch.object(remote, "answering", lambda h: h.name))
        self.enterContext(mock.patch.object(cli, "forward_to_control", return_value=False))
        self.enterContext(mock.patch.object(cli, "_master_of", side_effect=util.KiwiError("no master")))
        self.f = self.network()

    def network(self, apps=(), second=(), accounts=True):
        def node(i, modules):
            return dict(role="node", network=dict(dhcp=False, address="192.168.1.%s/24" % i, gateway="192.168.1.1"),
                        node=dict(vpn=False, modules=["reverse-proxy", *modules]))
        hosts = dict(lime=node(31, apps), pear=node(32, second))
        if accounts:
            hosts["id1"] = node(30, ["accounts", "accounts-public"])
            hosts["id1"]["node"]["accounts-public"] = {"accounts_hostname": "id.example.org"}
        return self.fleet(dict(defaults=self.base_defaults(), hosts=hosts))

    def saved(self, app="git", host="lime", public=False):
        return Path(cli.accounts_file(self.f, host, app, public))

    def seed(self, app="git", host="lime", public=False, client=None):
        k = self.idp[public]
        name = client or app + "-" + host
        (k.path / name).write_text("private-oauth")
        issuer = "https://%s/oauth2/openid/%s" % ("id.example.org" if public else "id.id1.kiwi", name)
        tk.write(str(self.saved(app, host, public)), json.dumps(dict(client=name, secret="private-oauth", issuer=issuer)))

    def run_remote(self, tgt, script, data=None, runner=None, **kw):
        if script.endswith('sh "$S" list'):
            return b"[]\n"
        if 'sh "$S" oauth' not in script:
            return b""
        self.assertEqual(tgt, "id1")
        self.assertNotIn("private-oauth", script)
        self.calls.append(script)
        k = self.idp["accounts-public.sh" in script]
        args = shlex.split(script.split('sh "$S" ')[1])
        result = k.call(*args, data=data.decode() if data else None)
        if result.returncode:
            raise util.KiwiError("private-oauth")
        return result.stdout.encode()

    def cmd(self, what, *args, rc=0):
        status, out, err = self.run_cli(what, self.f.path, *args)
        self.assertNotIn("private-oauth", out + err)
        self.assertEqual(status, rc, out + err)
        return out + err

    def moved(self, public=False):
        self.seed(public=public)
        partmove.carry_kept(self.f, "git", self.f.hosts["lime"], self.f.hosts["pear"], [partmove.SIGN_IN])
        self.network(second=["git"])
        partmove.left_sign_in(self.f, self.ms, "git", "lime")
        self.network(["git"], ["git"])

    def apply_secret(self):
        real, rendered = cli.Renderer.script, []

        def script(renderer, host):
            result = real(renderer, host)
            rendered.append(host.module_settings["git"].get("accounts_secret"))
            return result

        with mock.patch.object(cli.Renderer, "script", script):
            self.cmd("apply", "lime")
        secret, = rendered
        return secret


class TestClients(Clients, tk.Base):
    def test_only_the_file_seen_by_apply_can_be_removed(self):
        self.seed()
        self.seed(host="pear")
        arriving = dict(json.loads(self.saved(host="pear").read_bytes()), origin="pear")
        self.saved(host="pear").unlink()

        def finish(*args, **kw):
            self.saved().write_text(json.dumps(arriving))
            return 0

        with mock.patch.object(remote, "run_apart", tk.apart(finish)):
            self.cmd("apply", "lime")
        self.assertTrue((self.idp[False].path / "git-pear").exists())
        self.assertEqual(json.loads(self.saved().read_bytes()), arriving)
        self.assertNotIn("lime/git", cli.fleet_state(self.f).get(oauth.LEFT, {}))

    def test_removing_the_destination_in_settings_is_not_an_apply(self):
        self.moved()
        self.network(["git"])
        secret = self.apply_secret()
        self.cmd("accounts", "connect", "lime", "git")
        self.cmd("apply", "pear")
        self.assertNotEqual(secret, "private-oauth")
        self.assertEqual((self.idp[False].path / "git-lime_2").read_text().strip(), secret)

    def test_a_cleanup_copy_cannot_move_with_a_new_app(self):
        self.moved()
        self.assertEqual(partmove.carry_kept(self.f, "git", self.f.hosts["lime"], self.f.hosts["id1"], [partmove.SIGN_IN]), 0)
        self.assertFalse(self.saved(host="id1").exists())
        self.assertEqual([partmove.SIGN_IN in partmove.kept_of(self.f, "git", self.f.hosts[n], None) for n in ("lime", "pear")], [False, True])

    def test_connect_does_not_replace_a_running_client(self):
        self.network(["git"])
        self.cmd("accounts", "connect", "lime", "git")
        self.cmd("apply", "lime")
        self.saved(host="pear").write_bytes(self.saved().read_bytes())
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(json.loads(self.saved().read_bytes())["client"], "git-lime_2")
        self.cmd("apply", "pear")
        old = self.idp[False].path / "git-lime"
        self.assertTrue(old.exists())
        self.rc = 1
        self.cmd("apply", "lime", rc=1)
        self.assertTrue(old.exists())
        self.rc = 0
        self.cmd("apply", "lime")
        self.assertFalse(old.exists())

    def test_pieces_confirm_the_client_they_contain(self):
        from kiwiserver import control, pieces
        self.network(["git"])
        self.cmd("accounts", "connect", "lime", "git")
        folder = os.path.join(self.tmp, "pieces")
        self.cmd("pieces", "lime", "--out", folder)
        sums = pieces.read_sums(folder, "lime")
        self.saved(host="pear").write_bytes(self.saved().read_bytes())
        self.cmd("accounts", "connect", "lime", "git")
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        with mock.patch.object(control.Control, "pieces_dir", folder):
            c._note_runs("lime", dict(agent=pieces.WHOLE_AGENT, runs=(sums["plain"], sums["secret"])))
        self.cmd("apply", "pear")
        self.assertTrue((self.idp[False].path / "git-lime").exists())

    def test_move_over_a_cleanup_copy(self):
        data = self.network(["git"]).raw
        data["hosts"]["plum"] = dict(data["hosts"]["lime"], node=dict(vpn=False, modules=["reverse-proxy", "git"]), network=dict(
            data["hosts"]["lime"]["network"], address="192.168.1.33/24"))
        self.f = self.fleet(data)
        for machine in ("lime", "plum"):
            self.cmd("accounts", "connect", machine, "git")
        for src, dst in (("lime", "pear"), ("plum", "lime")):
            partmove.carry_kept(self.f, "git", self.f.hosts[src], self.f.hosts[dst], [partmove.SIGN_IN])
            data = self.f.raw
            data["hosts"][src]["node"]["modules"].remove("git")
            data["hosts"][dst]["node"]["modules"].append("git")
            self.f = self.fleet(data)
            partmove.left_sign_in(self.f, self.ms, "git", src)
        data["hosts"]["lime"]["node"]["modules"].remove("git")
        self.f = self.fleet(data)
        self.cmd("apply", "pear")
        client = self.idp[False].path / "git-plum"
        self.assertTrue(client.exists())
        self.assertEqual(json.loads(self.saved().read_bytes())["client"], client.name)
        self.cmd("apply", "lime")
        self.assertFalse(client.exists())

    def test_connect_after_a_move(self):
        self.moved()
        original = self.idp[False].path / "git-lime"
        self.cmd("accounts", "connect", "lime", "git")
        second = json.loads(self.saved().read_bytes())
        self.assertNotEqual(second["client"], original.name)
        self.assertNotEqual(second["secret"], original.read_text())
        self.assertFalse(any("oauth git-lime " in call for call in self.calls))
        self.assertEqual(original.read_text(), "private-oauth")
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(json.loads(self.saved().read_bytes()), second)
        self.network(second=["git"])
        self.cmd("apply", "lime")
        self.assertFalse((original.parent / second["client"]).exists())
        self.assertEqual(original.read_text(), "private-oauth")
        self.assertEqual(json.loads(self.saved(host="pear").read_bytes())["secret"], original.read_text())
        self.network()
        self.cmd("apply", "pear")
        self.assertFalse(original.exists())

    def test_remove_the_moved_app_first(self):
        self.moved(public=True)
        self.cmd("accounts", "connect", "lime", "git", "--public")
        second = json.loads(self.saved(public=True).read_bytes())
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(json.loads(self.saved().read_bytes())["client"], "git-lime")
        self.network(["git"])
        self.cmd("apply", "pear")
        self.assertFalse((self.idp[True].path / "git-lime").exists())
        self.cmd("accounts", "connect", "lime", "git", "--public")
        self.assertEqual(json.loads(self.saved(public=True).read_bytes()), second)
        self.assertEqual((self.idp[True].path / second["client"]).read_text().strip(), second["secret"])

    def test_apply_after_a_move(self):
        self.moved()
        self.cmd("apply", "pear")
        self.cmd("apply", "lime")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["client"], "git-lime")
        self.assertEqual(json.loads(self.saved(host="pear").read_bytes())["client"], "git-lime")

    def test_sign_ins_lists_both_kinds_and_needs_a_readable_fleet(self):
        self.seed()
        self.seed(public=True)
        self.assertEqual(oauth.sign_ins(self.f.path), {("lime", "git", False), ("lime", "git", True)})
        self.assertEqual(oauth.sign_ins(self.f.path + ".missing"), set())

    def test_legacy_pieces_cannot_release_a_moved_client(self):
        from kiwiserver import control, pieces
        self.moved()
        self.network(second=["git"])
        self.seed(host="pear")
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        with mock.patch.object(pieces, "read_sums", return_value={"plain": "a", "secret": "b", "print": "c"}):
            c._note_runs("pear", dict(agent=pieces.WHOLE_AGENT, runs=["a", "b"]))
        state = cli.fleet_state(self.f)
        self.assertEqual(state["rendered"]["pear"], "c")
        oauth.settle(self.f)
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.assertEqual(state[oauth.LEFT]["lime/git"]["status"], ["pear"])

    def test_restart_between_apply_and_cleanup(self):
        self.moved()
        cli.change_state(self.f, lambda state: oauth.applied(state, "pear", [], {}))
        secret = self.apply_secret()
        self.assertTrue(secret)
        self.assertNotEqual(secret, "private-oauth")
        self.assertEqual(json.loads(self.saved(host="pear").read_bytes())["secret"], "private-oauth")

    def test_partial_settings_cannot_release_a_cleanup_copy(self):
        self.moved()
        cli.change_state(self.f, lambda state: oauth.applied(state, "pear", [], {}))
        fleet = config.Fleet.load(self.f.path)
        hosts = recovery._resolved(fleet, self.roles, self.ms)
        del hosts["pear"]
        with mock.patch.object(recovery, "_resolved", return_value=hosts):
            oauth.settle(self.f)
        self.assertIn("lime/git", cli.fleet_state(self.f).get(oauth.LEFT, {}))
        self.assertIsNone(oauth.account(self.f, "lime", "git"))
        with mock.patch.object(oauth, "_listed", side_effect=util.KiwiError("Accounts did not answer.")):
            self.assertFalse(self.apply_secret())

    def test_an_unknown_client_cannot_release_a_cleanup_copy(self):
        self.network(["git"], ["git"])
        self.seed(client="git-plum")
        self.seed(host="pear", client="git-plum")
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"lime/git": []}}))
        oauth.settle(self.f)
        self.assertIsNone(oauth.account(self.f, "lime", "git"))

    def test_partial_settings_cannot_return_a_secret_on_connect(self):
        self.moved()
        cli.change_state(self.f, lambda state: oauth.applied(state, "pear", [], {}))
        self.saved(host="pear").unlink()
        hosts = recovery._resolved(config.Fleet.load(self.f.path), self.roles, self.ms)
        del hosts["pear"]
        with mock.patch.object(recovery, "_resolved", return_value=hosts):
            self.cmd("accounts", "connect", "lime", "git")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["secret"], "private-oauth")

    def test_a_group_stays_with_its_app(self):
        data = self.network(["control"], ["control"]).raw
        data["hosts"]["lime"]["node"]["control"] = {"play_group": "chess"}
        self.fleet(data)
        self.seed("control")
        self.seed("control", host="pear", client="control-lime")
        self.cmd("accounts", "connect", "lime", "control")
        second = json.loads(self.saved("control").read_bytes())["client"]
        self.assertNotEqual(second, "control-lime")
        connect, = [call for call in self.calls if '"$S" oauth ' in call]
        self.assertIn("oauth " + second + " ", connect)
        self.assertIn("--pkce --group chess", connect)

    def test_the_first_unused_name_must_be_confirmed(self):
        self.moved()
        before = self.saved().read_bytes(), self.saved(host="pear").read_bytes()
        with mock.patch.object(remote, "run", return_value=b'{"error":"private-oauth"}') as run:
            self.cmd("accounts", "connect", "lime", "git", rc=1)
            self.assertEqual(run.call_count, 1)
            self.assertIn("oauth-list", run.call_args.args[1])
        self.assertEqual(before, (self.saved().read_bytes(), self.saved(host="pear").read_bytes()))
        with mock.patch.object(remote, "run", side_effect=[b'["git-lime"]', before[0]]):
            self.cmd("accounts", "connect", "lime", "git", rc=1)
        self.assertEqual(before, (self.saved().read_bytes(), self.saved(host="pear").read_bytes()))

    def test_a_manual_client_is_taken_even_without_a_departure(self):
        data = self.network(["git"], ["vault"]).raw
        data["hosts"]["pear"]["node"]["vault"] = {"accounts_client": "git-lime"}
        self.fleet(data)
        with mock.patch.object(recovery, "_resolved", return_value={}):     # (no machine's settings resolve: the name is found all the same)
            self.cmd("accounts", "connect", "lime", "git")
            first = json.loads(self.saved().read_bytes())["client"]
            self.assertNotEqual(first, "git-lime")
            self.cmd("accounts", "connect", "lime", "git")
            self.assertEqual(json.loads(self.saved().read_bytes())["client"], first)
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(json.loads(self.saved().read_bytes())["client"], first)

    def test_another_move_and_a_network_restore(self):
        self.moved()
        self.cmd("accounts", "connect", "lime", "git")
        second = json.loads(self.saved().read_bytes())
        data = self.network(second=["git"]).raw
        data["hosts"]["plum"] = dict(data["hosts"]["pear"], network=dict(
            data["hosts"]["pear"]["network"], address="192.168.1.33/24"))
        self.f = self.fleet(data)
        partmove.carry_kept(self.f, "git", self.f.hosts["lime"], self.f.hosts["plum"], [partmove.SIGN_IN])
        partmove.left_sign_in(self.f, self.ms, "git", "lime")
        data["hosts"]["lime"]["node"]["modules"].append("git")
        self.f = self.fleet(data)
        self.cmd("accounts", "connect", "lime", "git")
        third = json.loads(self.saved().read_bytes())
        self.assertEqual(len({"git-lime", second["client"], third["client"]}), 3)
        restored = os.path.join(self.tmp, "restored")
        backup.restore(backup.create(self.f, "passphrase"), "passphrase", restored)
        self.f = config.Fleet.load(os.path.join(restored, "fleet.yaml"))
        for machine, expected in (("lime", third), ("plum", second)):
            self.cmd("accounts", "connect", machine, "git")
            self.assertEqual(json.loads(self.saved(host=machine).read_bytes()), expected)
        self.cmd("remove", "plum", "--yes")
        self.assertFalse((self.idp[False].path / second["client"]).exists())
        self.assertEqual((self.idp[False].path / third["client"]).read_text().strip(), third["secret"])

    def test_list_recognises_an_unused_alternative(self):
        self.moved()
        self.cmd("accounts", "connect", "lime", "git")
        second = json.loads(self.saved().read_bytes())["client"]
        self.assertNotIn(second, self.cmd("accounts", "list"))
        self.network(second=["git"])
        out = self.cmd("accounts", "list")
        self.assertIn("client %s." % second, out)
        self.assertNotIn("client git-lime.", out)

    def test_a_leaver_is_signed_out_of_both_apps(self):
        from test_people import ANNA, BEN, Network, answer, person
        self.moved()
        self.cmd("accounts", "connect", "lime", "git")
        fleet = config.Fleet.load(self.f.path)
        hosts = recovery._resolved(fleet, self.roles, self.ms)
        people.connected(fleet, hosts.values())
        apps = people.apps(hosts.values())
        clients = {h.name: h.module_settings[m]["accounts_client"] for h, m in apps}
        self.assertEqual(clients, {"lime": json.loads(self.saved().read_bytes())["client"], "pear": "git-lime"})
        net = Network(self.tmp, [h for h, _ in apps])
        net.accounts = answer(person(ANNA, "anna", off=True), person(BEN, "ben"))
        for machine in clients:
            net.put(machine, "git", {ANNA: "on", BEN: "on"})
        net.settle()
        for machine in clients:
            self.assertEqual(net.users(machine, "git"), {ANNA: "off", BEN: "on"})

    def test_an_outage_never_puts_the_moved_secret_in_the_new_app(self):
        self.moved()

        def away(tgt, *args, **kw):
            if tgt == "id1":
                raise util.KiwiError("down")
            return self.run_remote(tgt, *args, **kw)

        with mock.patch.object(remote, "run", away):
            self.assertFalse(self.apply_secret())
        self.cmd("apply", "lime")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["client"], "git-lime")
        self.assertEqual((self.idp[False].path / "git-lime").read_text(), "private-oauth")

    def test_accounts_in_the_desktop_app_skips_cleanup_copies(self):
        from test_app_changes import gui_part
        from kiwiserver import fleetstate, ui
        self.moved()
        self.moved(public=True)
        ns = gui_part("AccountsDialog", ns=dict(Area=object, OffboardPages=type("Pages", (), {}), CLASSIC_UI=False,
                                              uimod=ui, peoplemod=people, fleetstate=fleetstate))
        dialog = object.__new__(ns["AccountsDialog"])
        dialog.win = mock.Mock(doc=self.f, part_titles=dict)
        hosts = [dict(name=name, modules=["git"]) for name in ("lime", "pear")]
        with mock.patch.object(ui, "accounts", side_effect=StopIteration) as draw, self.assertRaises(StopIteration):
            dialog.build(dict(hosts=hosts, people=([], ""), invites=([],), requests=([],), jrequests=(None,), jinvites=(None,),
                              public=dict(list=([], ""), invites=([],), requests=([],))))
        view = draw.call_args.args[0]
        for section in (view, view["public"]):
            self.assertEqual([x["host"] for x in section["connectable"] if x["connected"]], ["pear"])

    def test_move_home_before_the_old_machine_confirms(self):
        self.moved()
        partmove.carry_kept(self.f, "git", self.f.hosts["pear"], self.f.hosts["lime"], [partmove.SIGN_IN])
        self.network(["git"])
        with mock.patch.object(cli, "_moving_part") as moving:
            moving.get.return_value = "git"
            self.assertEqual(self.apply_secret(), "private-oauth")
        self.assertEqual(self.calls, [])
        self.assertEqual(cli.fleet_state(self.f).get(oauth.RUNNING, {}).get("lime"), {"git": "git-lime"})

    def test_an_old_removal_cannot_revoke_an_arriving_client(self):
        self.network(["git"])
        self.cmd("accounts", "connect", "lime", "git")
        original = self.saved().read_bytes()
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": "waiting"}}))
        partmove.carry_kept(self.f, "git", self.f.hosts["lime"], self.f.hosts["pear"], [partmove.SIGN_IN])
        self.network(second=["git"])
        partmove.left_sign_in(self.f, self.ms, "git", "lime")
        self.cmd("apply", "pear")
        self.cmd("accounts", "connect", "pear", "git")
        self.assertFalse(any("oauth-delete" in call for call in self.calls))
        self.assertEqual(self.saved(host="pear").read_bytes(), original)

    def test_a_legacy_arrival_is_not_the_previous_removal(self):
        self.network(second=["git"])
        self.seed()
        self.saved(host="pear").write_bytes(self.saved().read_bytes())
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": "waiting"}}))
        old = self.idp[False].path / "git-pear"
        old.write_text("previous")
        self.cmd("accounts", "connect", "pear", "git")
        self.assertFalse(any("oauth-delete" in call for call in self.calls))
        self.assertEqual(old.read_text(), "previous")
        self.assertNotEqual(json.loads(self.saved(host="pear").read_bytes())["secret"], "previous")

    def test_an_apply_keeps_a_legacy_arrival(self):
        """A record of an earlier release has no checksum: a file with another machine's client came with a move, and runs."""
        self.network(second=["git"])
        self.seed()
        self.saved(host="pear").write_bytes(self.saved().read_bytes())
        before = self.saved(host="pear").read_bytes()
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": "waiting"}}))
        self.assertEqual(oauth.account(self.f, "pear", "git")["client"], "git-lime")
        self.cmd("apply", "pear")
        self.assertEqual(self.saved(host="pear").read_bytes(), before)

    def test_connect_takes_another_name_when_kanidm_keeps_the_old_one(self):
        self.seed(host="pear")
        self.network(second=["git"])
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": "waiting"}}))
        with mock.patch.object(oauth, "_remove", return_value="kept"):
            self.cmd("accounts", "connect", "pear", "git")
        self.assertEqual(json.loads(self.saved(host="pear").read_bytes())["client"], "git-pear_2")

    def test_an_unbound_removal_cannot_delete_a_different_client(self):
        self.seed()
        saved = dict(json.loads(self.saved().read_bytes()), origin="lime")
        self.saved(host="pear").write_text(json.dumps(saved))
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": "waiting", "lime/git": []}}))
        oauth.settle(self.f)
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.assertTrue(self.saved(host="pear").exists())

    def test_a_reconnect_on_both_machines_waits_for_the_destination(self):
        self.moved()
        self.cmd("accounts", "connect", "pear", "git")
        self.cmd("accounts", "connect", "lime", "git")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["secret"], "private-oauth")

    def test_moving_a_different_app_does_not_confirm_git(self):
        self.moved()
        self.network(second=["git"])
        self.cmd("accounts", "connect", "pear", "git")
        self.seed("cloud", "pear")
        partmove.left_sign_in(self.f, self.ms, "cloud", "pear")
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.cmd("apply", "pear")
        self.assertFalse((self.idp[False].path / "git-lime").exists())

    def test_a_third_copy_waits_for_the_same_apply(self):
        self.moved()
        self.network(second=["git"])
        self.cmd("accounts", "connect", "pear", "git")
        previous = dict(json.loads(self.saved().read_bytes()), origin="lime")
        self.saved(host="id1").write_text(json.dumps(previous))
        self.cmd("apply", "id1")
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.cmd("apply", "pear")
        self.assertFalse((self.idp[False].path / "git-lime").exists())

    def test_a_moved_legacy_file_cannot_claim_an_occupied_name(self):
        self.moved()
        old = self.idp[False].path / "git-pear"
        old.write_text("someone-else")
        self.cmd("accounts", "connect", "pear", "git")
        self.assertNotEqual(json.loads(self.saved(host="pear").read_bytes())["secret"], "someone-else")

    def test_return_when_the_destination_sorts_first(self):
        self.network(second=["git"])
        self.cmd("accounts", "connect", "pear", "git")
        partmove.carry_kept(self.f, "git", self.f.hosts["pear"], self.f.hosts["lime"], [partmove.SIGN_IN])
        self.network(["git"])
        partmove.left_sign_in(self.f, self.ms, "git", "pear")
        self.network(second=["git"])
        self.cmd("apply", "lime")
        self.cmd("apply", "pear")
        saved = json.loads(self.saved(host="pear").read_bytes())
        self.assertEqual((self.idp[False].path / saved["client"]).read_text().strip(), saved["secret"])

    def test_a_legacy_move_can_be_removed_and_added_again(self):
        self.moved()
        self.network()
        self.cmd("apply", "pear")
        client = self.idp[False].path / "git-lime"
        self.assertFalse(client.exists())
        self.network(second=["git"])
        self.cmd("apply", "pear")
        saved = json.loads(self.saved(host="pear").read_bytes())
        self.assertNotEqual(saved["secret"], "private-oauth")
        self.assertEqual((client.parent / saved["client"]).read_text().strip(), saved["secret"])

    def test_matching_copies_from_an_older_move(self):
        self.seed(host="pear")
        self.saved().write_bytes(self.saved(host="pear").read_bytes())
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": ["lime"]}}))
        self.cmd("apply", "lime")
        self.assertFalse((self.idp[False].path / "git-pear").exists())
        self.network(["git"])
        self.cmd("apply", "lime")
        saved = json.loads(self.saved().read_bytes())
        self.assertNotEqual(saved["secret"], "private-oauth")
        self.assertEqual((self.idp[False].path / saved["client"]).read_text().strip(), saved["secret"])

    def test_unsaved_origin_keeps_the_cleanup_copy_hidden(self):
        self.seed()
        copy = self.saved(host="pear")
        original = self.saved().read_bytes() + b"\r\n"
        copy.write_bytes(original)
        ended = oauth.left(self.f, self.ms, "pear")
        cli.change_state(self.f, lambda state: oauth.departed(state, ended))
        with mock.patch.object(store.Store, "sync", side_effect=OSError), self.assertRaises(OSError):
            oauth.connected(self.f, "lime", "git", False, dict(client="git-lime_2"))
        self.assertIsNone(oauth.account(self.f, "pear", "git"))
        self.assertEqual(copy.read_bytes(), original)

    def test_adding_origin_does_not_confirm_a_missing_machine(self):
        self.network(["git"])
        self.seed()
        self.saved(host="pear").write_bytes(self.saved().read_bytes())
        partmove.left_sign_in(self.f, self.ms, "git", "pear", gone=True)
        self.cmd("accounts", "connect", "lime", "git")
        self.cmd("apply", "id1")
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.cmd("apply", "pear")
        self.assertFalse((self.idp[False].path / "git-lime").exists())

    def test_a_full_length_name_and_an_occupied_alternative(self):
        name = "a" * 28
        data = self.network(["git"], ["git"]).raw
        data["hosts"][name] = data["hosts"].pop("lime")
        self.f = self.fleet(data)
        first = "git-" + name
        self.seed(host=name)
        self.seed(host="pear", client=first)
        occupied = oauth.client_name("git", name, 2)
        self.assertNotEqual(occupied, oauth.client_name("git", "a" * 27 + "b", 2))
        (self.idp[False].path / occupied).write_text("another")
        self.cmd("accounts", "connect", name, "git")
        saved = json.loads(self.saved(host=name).read_bytes())
        self.assertNotIn(saved["client"], [first, occupied])
        self.assertRegex(saved["client"], "^[a-z][a-z0-9_-]{1,31}$")
        self.assertNotIn(saved["secret"], ["private-oauth", "another"])
        self.cmd("accounts", "connect", name, "git")
        self.assertEqual(json.loads(self.saved(host=name).read_bytes()), saved)
        self.assertIn(occupied, self.cmd("accounts", "list"))

    def test_only_after_a_successful_apply(self):
        self.seed()
        self.seed(public=True)
        self.rc = 1
        self.cmd("apply", "lime", rc=1)
        self.cmd("apply", "lime", "--no-run")
        self.assertEqual(self.calls, [])
        self.rc = 0
        self.cmd("apply", "lime")
        self.assertEqual(len(self.calls), 2)
        for public, k in self.idp.items():
            self.assertFalse((k.path / "git-lime").exists())
            self.assertFalse(self.saved(public=public).exists())

    def test_remove_machine(self):
        self.network(["git"])
        self.seed()
        self.cmd("remove", "lime", "--yes")
        self.assertNotIn("lime", config.Fleet.load(self.f.path).hosts)
        self.assertFalse((self.idp[False].path / "git-lime").exists())
        self.assertFalse(self.saved().exists())

    def test_offline_then_restart(self):
        self.seed()
        down = self.idp[False].path / "down"
        down.touch()
        self.assertIn("Kiwi will try again", self.cmd("apply", "lime"))
        self.assertTrue(self.saved().exists())
        self.assertNotIn("private-oauth", json.dumps(cli.fleet_state(self.f)))
        self.assertNotIn("Kiwi will try again", self.cmd("apply", "lime"))
        down.unlink()
        self.cmd("apply", "id1")
        self.assertFalse(self.saved().exists())

    def test_cut_after_confirmation(self):
        self.seed()
        remove = os.remove

        def cut(path):
            if Path(path) == self.saved():
                raise OSError("private-oauth")
            remove(path)
        with mock.patch.object(os, "remove", cut):
            self.cmd("apply", "lime")
        self.assertFalse((self.idp[False].path / "git-lime").exists())
        self.assertTrue(self.saved().exists())
        self.cmd("apply", "id1")
        self.assertFalse(self.saved().exists())

    def test_hand_made_and_wrong_file(self):
        self.seed(client="personal")
        self.seed("vault", client="vault-pear")
        (self.idp[False].path / "git-lime").touch()
        self.assertIn("does not match", self.cmd("apply", "lime"))
        self.assertEqual(self.calls, [])
        self.assertTrue(self.saved().exists() and self.saved("vault").exists())

    def test_shared_until_last_use(self):
        self.network(second=["git"])
        self.seed()
        self.seed(host="pear", client="git-lime")
        self.cmd("apply", "lime")
        self.assertEqual(self.calls, [])
        self.assertTrue(self.saved().exists())
        self.network()
        self.cmd("apply", "pear")
        self.assertFalse((self.idp[False].path / "git-lime").exists())
        self.assertFalse(self.saved().exists())

    def test_return_and_restore(self):
        self.seed()
        self.seed(public=True)
        self.cmd("apply", "lime")
        self.network(["git", "backup"])
        import yaml
        data = config.Fleet.load(self.f.path).raw
        data["hosts"]["lime"]["node"]["backup"] = {"server": "https://backup.pear.kiwi"}
        tk.write(self.f.path, yaml.safe_dump(data))
        self.cmd("apply", "lime")

        def restored(tgt, command):
            self.assertIn("kiwi-stack restore", command)
            for public, k in self.idp.items():
                answer = json.loads(self.saved(public=public).read_text())
                self.assertEqual(answer["client"], "git-lime")
                self.assertNotEqual(answer["secret"], "private-oauth")
                self.assertEqual(answer["secret"], (k.path / "git-lime").read_text().strip())
            return 0
        with mock.patch.object(remote, "run_stream", restored):
            self.cmd("backups", "lime", "git", "--restore")
        self.assertEqual(len(self.calls), 4)

    def test_accounts_that_are_away_fail_no_restore(self):
        """The data is back: only the sign-in's own service could not end."""
        import yaml
        self.network(["cloud", "backup"], ["backup"])
        data = config.Fleet.load(self.f.path).raw
        for n in ("lime", "pear"):
            data["hosts"][n]["node"]["backup"] = {"server": "https://backup.id1.kiwi"}
        tk.write(self.f.path, yaml.safe_dump(data))
        self.seed("cloud")

        def run(tgt, command, *args, **kw):
            if "kn-cloud-accounts.service" in command:
                self.assertTrue(command.startswith("timeout "))
                raise util.KiwiError("exit 124")
            return self.run_remote(tgt, command, *args, **kw)
        with mock.patch.object(remote, "run_stream", return_value=0), mock.patch.object(remote, "run", run):
            self.assertIn("Kiwi restored cloud on lime. Apply its settings again", self.cmd("backups", "lime", "cloud", "--restore"))

    def test_accounts_that_are_away_are_asked_once(self):
        for app in ("git", "cloud", "immich"):
            self.seed(app)
        down = self.idp[False].path / "down"
        down.touch()
        self.cmd("apply", "lime")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual({r["status"] for r in cli.fleet_state(self.f)["oauth_left"].values()}, {"waiting"})
        down.unlink()
        self.cmd("apply", "id1")
        self.assertEqual([p.name for p in Path(self.saved()).parent.glob("lime-*.json")], [])

    def test_a_move_there_after_an_earlier_one_was_removed(self):
        """pear had a Git of its own once. Now lime's runs there, with lime's sign-in, and leaves the settings before pear applies."""
        from kiwiserver import oauth
        self.seed()
        self.seed(host="pear", client="git-lime")
        cli.change_state(self.f, lambda state: state.update({oauth.LEFT: {"pear/git": "back/id1"}}))
        self.cmd("apply", "lime")
        self.assertEqual(self.calls, [])
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.cmd("apply", "pear")
        self.assertFalse((self.idp[False].path / "git-lime").exists())

    def test_the_bundle_made_during_an_outage_is_made_again(self):
        from kiwiserver import control
        self.seed()
        self.cmd("apply", "lime")               # (its client is deleted)
        self.network(["git"])
        folder = os.path.join(self.tmp, "pieces")
        with mock.patch.object(remote, "run", side_effect=util.KiwiError("no answer")):
            self.assertIn("The accounts did not answer", self.cmd("pieces", "lime", "--out", folder))
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        c._pieces_stamp = "made"
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "publish") as publish:
            c.oauth_tick()
            self.assertEqual((publish.call_count, c._pieces_stamp), (1, None))
            c.oauth_tick()
            self.assertEqual(publish.call_count, 1)         # (once an hour)
            self.cmd("pieces", "lime", "--out", folder)
            self.assertTrue(self.saved().exists())
            c._oauth_back_at = 0
            c.oauth_tick()
            self.assertEqual(publish.call_count, 1)

    def test_a_report_while_the_network_cannot_be_read_is_looked_at_again(self):
        from kiwiserver import control, pieces
        self.seed()
        folder = os.path.join(self.tmp, "pieces")
        self.cmd("pieces", "lime", "--out", folder)
        sums = pieces.read_sums(folder, "lime")
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        current = dict(agent=pieces.WHOLE_AGENT, runs=(sums["plain"], sums["secret"]))
        with mock.patch.object(control.Control, "pieces_dir", folder):
            with mock.patch.object(config.Fleet, "load", side_effect=util.KiwiError("half written")):
                c._note_runs("lime", current)
            self.assertFalse(cli.fleet_state(self.f).get("oauth_left"))
            c._note_runs("lime", current)
        self.assertEqual(cli.fleet_state(self.f)["oauth_left"], {"lime/git": dict(file=util.sha256_file(self.saved()), status="new")})

    def test_a_move_that_is_undone_leaves_no_sign_in_behind(self):
        from kiwiserver import partmove
        self.network(["git"])
        self.seed()
        lime, pear = self.f.hosts["lime"], self.f.hosts["pear"]
        partmove.carry_kept(self.f, "git", lime, pear, [partmove.SIGN_IN])
        self.assertTrue(self.saved(host="pear").exists())
        partmove.put_back(self.f, "git", lime, pear, {})
        self.assertFalse(self.saved(host="pear").exists())
        self.assertTrue(self.saved().exists())
        self.seed(host="pear")                  # (its own one stays)
        partmove.put_back(self.f, "git", lime, pear, {})
        self.assertTrue(self.saved(host="pear").exists())

    def test_reconnect_after_an_outage(self):
        self.seed()
        down = self.idp[False].path / "down"
        down.touch()
        self.cmd("apply", "lime")
        self.network(["git"])
        down.unlink()
        self.cmd("accounts", "connect", "lime", "git")
        new = self.saved().read_bytes()
        self.assertNotEqual(json.loads(new)["secret"], "private-oauth")
        self.cmd("apply", "lime")
        self.assertEqual(self.saved().read_bytes(), new)
        self.assertFalse(cli.fleet_state(self.f).get("oauth_left"))

    def test_list_leaves_the_json_and_the_clients_alone(self):
        self.network(["git"])
        self.seed()
        k = self.idp[False]
        for client in ("personal", "kiwi-display-name", "git-old-machine", "cloud-lime"):
            (k.path / client).touch()
        out = self.cmd("accounts", "list")
        self.assertIn("git-old-machine", out)
        self.assertIn("cloud-lime", out)
        self.assertNotRegex(out, "personal|kiwi-display-name|git-lime|private")
        self.assertEqual(json.loads(out.splitlines()[0]), [])
        self.assertTrue(all("oauth-list" in cmd for cmd in self.calls))
        self.assertTrue((k.path / "git-old-machine").exists())

    def test_a_machine_confirms_its_pieces_before_cleanup(self):
        from kiwiserver import auditwords, control, pieces
        self.seed()
        folder = os.path.join(self.tmp, "pieces")
        self.cmd("pieces", "lime", "--out", folder)
        sums = pieces.read_sums(folder, "lime")
        self.assertTrue(self.saved().exists())
        self.assertEqual(self.calls, [])
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        with mock.patch.object(control.Control, "pieces_dir", folder):
            c._note_runs("lime", dict(agent=pieces.WHOLE_AGENT, runs=["wrong", "piece"]))
            self.assertFalse(cli.fleet_state(self.f).get("oauth_left"))
            current = dict(agent=pieces.WHOLE_AGENT, runs=(sums["plain"], sums["secret"]))
            c._note_runs("lime", dict(current, held=["kn-git"]))
            self.assertFalse(cli.fleet_state(self.f).get("oauth_left"))
            c._note_runs("lime", current)
        self.assertTrue(cli.fleet_state(self.f).get("oauth_left"))
        down = self.idp[False].path / "down"
        down.touch()
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "audit_later") as said:
            c.oauth_tick()
            self.assertEqual(said.call_count, 1)
            self.assertIn("Kiwi will try again", auditwords.said({"what": said.call_args.args[1]})["line"])
        down.unlink()
        again = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        with mock.patch.object(again, "locked", return_value=False):
            again.oauth_tick()
        self.assertFalse(self.saved().exists())

    def test_the_other_machine_has_not_applied_its_removal_yet(self):
        self.seed()
        self.seed(host="pear", client="git-lime")
        self.cmd("apply", "lime")
        self.assertEqual(self.calls, [])
        self.cmd("apply", "pear")
        self.assertFalse(self.saved().exists())

    def test_the_new_name_has_to_work_first(self):
        self.network(second=["git"])
        self.seed()
        self.seed(host="pear", client="git-lime")
        self.cmd("apply", "lime")
        self.cmd("accounts", "connect", "pear", "git")
        self.cmd("apply", "id1")
        self.assertTrue(self.saved().exists())
        self.rc = 1
        self.cmd("apply", "pear", rc=1)
        self.assertTrue(self.saved().exists())
        self.rc = 0
        self.cmd("apply", "pear")
        self.assertFalse(self.saved().exists())
        self.assertTrue((self.idp[False].path / "git-pear").exists())

    def test_a_real_move_and_its_rollback(self):
        import yaml
        self.network(["git", "backup"], ["backup"])
        data = config.Fleet.load(self.f.path).raw
        for n in ("lime", "pear"):
            data["hosts"][n]["node"]["backup"] = {"servers": ["https://backup.id1.kiwi"]}
            cli.record_applied(self.f, n)
        tk.write(self.f.path, yaml.safe_dump(data))
        self.seed()

        def run(tgt, *a, **kw):
            if tgt == "lime":
                raise util.KiwiError("down")
            return self.run_remote(tgt, *a, **kw)

        def restore(*a, **kw):
            self.assertTrue(self.saved().exists())
            self.assertEqual(self.calls, [])
            if failed:
                raise util.KiwiError("no restore")
            self.seed(host="pear")
            return ""

        args = cli.build_parser().parse_args(["move", self.f.path, "git", "lime", "pear", "--gone", "--yes"])
        with mock.patch.object(remote, "run", run), mock.patch.object(cli, "main", return_value=0), \
                mock.patch.object(cli, "restore_from", restore):
            failed = True
            with self.assertRaisesRegex(util.KiwiError, "no restore"):
                args.fn(args)
            self.assertTrue(self.saved().exists())
            failed = False
            args.fn(args)
        # Lime could still be running its copy. Only its own Apply confirms that it stopped.
        self.assertTrue((self.idp[False].path / "git-lime").exists())
        self.assertIsNone(oauth.account(self.f, "lime", "git"))
        self.assertTrue(self.saved(host="pear").exists())
        self.cmd("apply", "lime")
        self.assertFalse((self.idp[False].path / "git-lime").exists())

    def test_a_replacement_with_the_same_name(self):
        self.seed()
        client = self.idp[False].path / "git-lime"
        client.write_text("someone-else")
        out = self.cmd("apply", "lime")
        self.assertIn("left it alone", out)
        self.assertEqual(client.read_text(), "someone-else")
        self.assertTrue(self.saved().exists())
        self.cmd("apply", "id1")
        self.assertEqual(len(self.calls), 1)
        self.network(["git"])
        self.cmd("accounts", "connect", "lime", "git")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["client"], client.name)
        self.assertEqual(client.read_text(), "someone-else")

    def test_wrong_issuer_in_the_file(self):
        self.seed()
        data = json.loads(self.saved().read_text())
        data["issuer"] = "https://id.id1.kiwi/oauth2/openid/git-someone-else"
        self.saved().write_text(json.dumps(data))
        self.assertIn("left it alone", self.cmd("apply", "lime"))
        self.assertEqual(self.calls, [])

    def test_removal_of_the_accounts_needs_no_remote_call(self):
        self.seed()
        self.network(accounts=False)
        self.cmd("apply", "lime")
        self.assertEqual(self.calls, [])
        self.assertFalse(self.saved().exists())

    def test_removed_machine_offline_provider(self):
        self.network(["git"])
        self.seed()
        down = self.idp[False].path / "down"
        down.touch()
        self.assertIn("Kiwi will try again", self.cmd("remove", "lime", "--yes"))
        self.assertTrue(self.saved().exists())
        self.assertNotIn("lime", config.Fleet.load(self.f.path).hosts)
        down.unlink()
        self.cmd("apply", "id1")
        self.assertFalse(self.saved().exists())

    def test_restore_refreshes_the_database_sign_in(self):
        import yaml
        self.seed("cloud")
        self.seed("immich")
        self.cmd("apply", "lime")
        self.network(["cloud", "immich", "backup"], ["backup"])
        data = config.Fleet.load(self.f.path).raw
        for n in ("lime", "pear"):
            data["hosts"][n]["node"]["backup"] = {"server": "https://backup.id1.kiwi"}
        tk.write(self.f.path, yaml.safe_dump(data))
        self.cmd("apply", "lime")
        with mock.patch.object(remote, "run_stream", return_value=0), mock.patch.object(remote, "run", wraps=self.run_remote) as run:
            self.cmd("backups", "lime", "cloud", "--restore")
            self.assertTrue(any("restart kn-cloud-accounts.service" in call.args[1] for call in run.call_args_list))

        def restore(tgt, command, *args, **kw):
            if "kiwi-stack restore" in command:
                return ("kiwi-rc=%d\n" % rc).encode()
            return self.run_remote(tgt, command, *args, **kw)
        for rc in (1, 0):
            with mock.patch.object(remote, "run", side_effect=restore) as run:
                self.cmd("backups", "lime", "immich", "--restore", "--from-machine", "pear", rc=rc)
                self.assertEqual(any("restart kn-immich-accounts.service" in call.args[1] for call in run.call_args_list), not rc)

    def test_connect_puts_a_sign_in_right_after_an_older_backup(self):
        """The accounts or the network came back from a backup: Kanidm has the client, the network has no secret or another one."""
        self.network(["git"])
        client = self.idp[False].path / "git-lime"
        client.write_text("the-one-kanidm-has")
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(json.loads(self.saved().read_bytes())["secret"], "the-one-kanidm-has")
        client.write_text("an-older-one")
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(json.loads(self.saved().read_bytes())["secret"], "an-older-one")

    def test_an_app_comes_back_while_the_accounts_are_away(self):
        self.seed()
        down = self.idp[False].path / "down"
        down.touch()
        self.cmd("apply", "lime")
        self.network(["git"])
        self.assertIn("Sign-in for git on lime is set up at its next Apply", self.cmd("apply", "lime"))
        self.assertTrue(cli.fleet_state(self.f).get("oauth_left"))
        down.unlink()
        self.cmd("apply", "lime")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["secret"], "private-oauth")
        self.assertFalse(cli.fleet_state(self.f).get("oauth_left"))

    def test_do_not_send_a_secret_to_another_provider(self):
        self.seed()
        data = json.loads(self.saved().read_text())
        data["issuer"] = "https://id.elsewhere/oauth2/openid/git-lime"
        self.saved().write_text(json.dumps(data))
        self.assertIn("left it alone", self.cmd("apply", "lime"))
        self.assertEqual(self.calls, [])

    def test_the_control_node_still_uses_its_sign_in(self):
        self.seed("control-page")
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "lime"}):
            self.cmd("apply", "lime")
            self.assertTrue(self.saved("control-page").exists())
            self.assertEqual(self.calls, [])
        self.cmd("apply", "lime")
        self.assertFalse(self.saved("control-page").exists())

    def test_the_public_report_only_counts_public_sign_ins(self):
        self.network(["git"])
        self.seed()
        k = self.idp[True]
        for client in ("git-lime", "git--bad", "personal", "immich-unused"):
            (k.path / client).touch()
        out = self.cmd("accounts", "list", "--public")
        self.assertIn("git-lime", out)
        self.assertNotRegex(out, "git--bad|immich-unused|personal")
        self.assertTrue((k.path / "git-lime").exists())

    def test_the_last_provider_is_removed_during_an_outage(self):
        self.seed()
        (self.idp[False].path / "down").touch()
        self.cmd("apply", "lime")
        self.cmd("remove", "id1", "--yes")
        self.assertFalse(self.saved().exists())
        self.assertEqual(len(self.calls), 1)

    def test_a_page_removal_waits_for_the_saved_network(self):
        from kiwiserver import control, leaving
        self.network(["git"])
        self.seed()
        with mock.patch.dict(os.environ, {util.PARENT_SAVES: "1"}):
            self.cmd("remove", "lime", "--yes")
        self.assertTrue(leaving.waits(self.f.dir))
        self.assertTrue(self.saved().exists())
        self.assertEqual(self.calls, [])
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        c.save_fleet()
        self.assertFalse(leaving.waits(self.f.dir))
        self.assertEqual(self.calls, [])            # (a save keeps pushes and the page waiting: it asks no other machine)
        with mock.patch.object(c, "locked", return_value=False):
            c.oauth_tick()
        self.assertFalse(self.saved().exists())

    def test_no_changes_can_retry_an_interrupted_removal(self):
        self.seed()
        down = self.idp[False].path / "down"
        down.touch()
        self.cmd("apply", "lime")
        down.unlink()
        with mock.patch.object(cli, "changed_since_apply", return_value=[]):
            self.cmd("apply", "--changed", "--no-run")
            self.assertTrue(self.saved().exists())
            self.cmd("apply", "--changed")
        self.assertFalse(self.saved().exists())

    def test_a_new_machine_of_the_same_name_gets_no_old_connections(self):
        self.seed()
        self.cmd("apply", "lime")
        self.assertFalse((self.idp[False].path / "git-lime").exists())
        self.cmd("remove", "lime", "--yes")
        self.network(["git"])
        self.cmd("apply", "lime")
        self.assertFalse(self.saved().exists())

    def test_the_first_apply_reconnects_after_an_outage(self):
        self.seed()
        down = self.idp[False].path / "down"
        down.touch()
        self.cmd("apply", "lime")
        self.network(["git"])
        down.unlink()
        self.cmd("apply", "lime")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["secret"], "private-oauth")
        self.assertFalse(cli.fleet_state(self.f).get("oauth_left"))

    def test_the_reply_only_covers_the_file_that_was_checked(self):
        self.seed()

        def run(*a, **kw):
            out = self.run_remote(*a, **kw)
            if "oauth-delete" in a[1]:
                self.seed(client="personal")
            return out
        with mock.patch.object(remote, "run", run):
            self.assertIn("left it alone", self.cmd("apply", "lime"))
        self.assertEqual(json.loads(self.saved().read_bytes())["client"], "personal")

    def test_a_client_set_by_hand_on_another_app(self):
        import yaml
        self.network(second=["vault"])
        data = config.Fleet.load(self.f.path).raw
        data["hosts"]["pear"]["node"]["vault"] = {"accounts_client": "git-lime"}
        tk.write(self.f.path, yaml.safe_dump(data))
        self.seed()
        self.cmd("apply", "lime")
        self.assertTrue(self.saved().exists())
        self.assertEqual(self.calls, [])
        self.network()
        self.cmd("apply", "pear")
        self.assertFalse(self.saved().exists())
        self.assertFalse((self.idp[False].path / "git-lime").exists())

    def test_list_help(self):
        from kiwiserver import actions
        self.assertIn("unused", actions.ACTIONS["accounts"]["list"][1])

    def test_a_late_report_cannot_revoke_the_new_client(self):
        from kiwiserver import control, pieces
        self.seed()
        folder = os.path.join(self.tmp, "pieces")
        self.cmd("pieces", "lime", "--out", folder)
        sums = pieces.read_sums(folder, "lime")
        self.cmd("apply", "lime")
        self.network(["git"])
        self.cmd("accounts", "connect", "lime", "git")
        saved = self.saved().read_bytes()
        c = control.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"))
        with mock.patch.object(control.Control, "pieces_dir", folder):
            c._note_runs("lime", dict(agent=pieces.WHOLE_AGENT, runs=(sums["plain"], sums["secret"])))
        self.cmd("apply", "lime")
        self.assertEqual(self.saved().read_bytes(), saved)
        self.assertEqual(len(self.calls), 2)

    def test_return_uses_the_same_accounts_when_there_are_two(self):
        self.network(second=["accounts"])
        self.seed()
        self.cmd("apply", "lime")
        self.network(["git"], second=["accounts"])
        self.cmd("apply", "lime")
        self.assertNotEqual(json.loads(self.saved().read_bytes())["secret"], "private-oauth")
        self.assertEqual(len(self.calls), 2)

    def test_a_bad_answer_never_counts_as_a_confirmation(self):
        self.seed()

        def bad(tgt, script, *args, **kw):
            if "oauth-delete" in script:
                return b'{"client":"git-lime","deleted":"false","error":"private-oauth"}'
            return self.run_remote(tgt, script, *args, **kw)
        with mock.patch.object(remote, "run", bad):
            self.assertIn("Kiwi will try again", self.cmd("apply", "lime"))
        self.assertTrue(self.saved().exists())
        self.cmd("apply", "id1")
        self.assertFalse(self.saved().exists())

    def test_move_back_with_the_same_client(self):
        from kiwiserver import partmove
        ms = cli.modset(self.f)
        self.network(second=["git"])
        self.seed()
        self.seed(host="pear", client="git-lime")
        partmove.left_sign_in(self.f, ms, "git", "lime")
        self.network(["git"])
        partmove.left_sign_in(self.f, ms, "git", "pear")
        self.cmd("apply", "lime")
        self.assertEqual(self.calls, [])
        self.assertEqual(json.loads(self.saved().read_bytes())["secret"], "private-oauth")

    def test_self_apply_follows_only_a_departure_on_that_machine(self):
        self.seed()
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "lime"}):
            self.rc = 1
            self.cmd("apply", "lime", rc=1)
            self.assertTrue(self.saved().exists())
            self.rc = 0
            self.cmd("apply", "lime")
            self.assertFalse(self.saved().exists())
            with mock.patch.object(cli, "self_apply", wraps=cli.self_apply) as apply:
                self.cmd("apply", "lime")
                self.assertFalse(apply.call_args.kwargs.get("follow"))

    def test_no_unchecked_fields_of_a_connect_answer_are_printed(self):
        self.network(["git"])
        with mock.patch.object(remote, "run", return_value=b'{"client":"git-lime","secret":"private-oauth","issuer":"private-oauth"}'):
            self.cmd("accounts", "connect", "lime", "git", rc=1)
        self.assertFalse(self.saved().exists())


@unittest.skipUnless(tk.have("age") and tk.have("age-keygen"), "age not installed")
class TestEncrypted(Clients, tk.StoreBase):
    def reopen(self):
        for op in ("lock", "unlock"):
            self.assertEqual(self.run_cli("secrets", op, self.f.path)[0], 0, op)

    def test_failed_delete_keeps_the_cleanup_copy_after_restart(self):
        self.enterContext(mock.patch.object(store, "screen_watcher", return_value=False))
        self.enterContext(mock.patch.dict(os.environ, XDG_CONFIG_HOME=os.path.join(self.tmp, "config"), HOME=self.tmp))
        self.seed()
        self.saved(host="pear").write_bytes(self.saved().read_bytes())
        self.init()
        for name in ("lime", "pear"):
            ended = oauth.left(self.f, self.ms, name)
            cli.change_state(self.f, lambda state: oauth.departed(state, ended))
        (self.idp[False].path / "down").touch()
        vault = store.Store.for_fleet(self.f.path)
        sync = mock.Mock(wraps=vault.sync)
        oauth.settle(self.f, sync=sync)
        self.assertIn("oauth-delete", self.calls[0])
        vault._discard(vault.runtime())
        self.reopen()
        self.assertIsNone(oauth.account(self.f, "pear", "git"))
        self.assertEqual(json.loads(self.saved(host="pear").read_bytes())["origin"], "lime")
        sync.assert_called_once()

    def test_a_second_client_survives_reopening_the_store(self):
        self.enterContext(mock.patch.object(store, "screen_watcher", return_value=False))
        self.enterContext(mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.tmp, "config"), "HOME": self.tmp}))
        self.moved()
        self.init()
        self.cmd("accounts", "connect", "lime", "git")
        saved = self.saved().read_bytes()
        self.assertNotEqual(json.loads(saved)["client"], "git-lime")
        self.reopen()
        self.cmd("accounts", "connect", "lime", "git")
        self.assertEqual(self.saved().read_bytes(), saved)
        self.assertEqual(self.apply_secret(), json.loads(saved)["secret"])
        self.assertEqual(json.loads(self.saved(host="pear").read_bytes())["secret"], "private-oauth")

    def test_the_first_render_after_reopening_the_store(self):
        self.enterContext(mock.patch.object(store, "screen_watcher", return_value=False))
        self.enterContext(mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.tmp, "config"), "HOME": self.tmp}))
        self.seed()
        self.init()
        down = self.idp[False].path / "down"
        down.touch()
        self.assertIn("Kiwi will try again", self.cmd("apply", "lime"))
        self.reopen()
        self.assertTrue(self.saved().exists())
        down.unlink()
        self.cmd("apply", "id1")
        self.reopen()
        self.assertFalse(self.saved().exists())
        self.network(["git"])
        real, rendered = cli.Renderer.script, []

        def script(renderer, host):
            result = real(renderer, host)
            if host.name == "lime":
                rendered.append(host.module_settings["git"].get("accounts_secret"))
            return result
        with mock.patch.object(cli.Renderer, "script", script):
            self.cmd("apply", "lime")
        new = (self.idp[False].path / "git-lime").read_text().strip()
        self.assertTrue(rendered and rendered[-1] == new and new != "private-oauth")
        self.reopen()
        self.assertTrue(self.saved().exists())
