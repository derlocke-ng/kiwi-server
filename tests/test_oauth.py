"""OAuth clients follow completed changes to the apps, including the ones a machine applies itself."""
import json
import os
from pathlib import Path
import shlex
import unittest
from unittest import mock

import test_kiwiserver as tk
from test_oauth_script import Kanidm
from kiwiserver import cli, config, remote, store, util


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


class TestClients(Clients, tk.Base):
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
        self.assertEqual(set(cli.fleet_state(self.f)["oauth_left"].values()), {"waiting"})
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
        self.assertEqual(cli.fleet_state(self.f)["oauth_left"], {"lime/git": "new"})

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
        self.assertFalse(self.saved().exists())
        self.assertTrue(self.saved(host="pear").exists())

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
