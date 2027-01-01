"""Changes a computer makes go to the control node when the network has one (authority.md §1b, step 2; backlog 5):
`access --new` and the LAN groups (POST /api/access), `link --invite` (POST /api/federation/invite) and `desktop set`
(PUT /api/desktops/NAME/settings and /install). Here with a stand-in for the node's API: what is sent, that this copy
is not edited, a control node that cannot be reached (an error, nothing written here: never two writers), and
KIWI_NO_FORWARD, which keeps the change here as before. The node's side of the same calls: test_api_node_writes.py."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_kiwiserver import Base, write  # noqa: E402
from kiwiserver import access as accessmod, cli, controlsync, federation as fedmod, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

SILENT = KiwiError("the control node at control.x does not answer: timed out")


class NodeBase(Base):
    """A controller's copy of a network that has a control node (control/remote), push and pull standing in."""

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for k in ("KIWI_NO_FORWARD", "KIWI_CONTROL_HOST"):
            os.environ.pop(k, None)
        self.steps = []
        for name, word in (("push_api", "push"), ("pull_api", "pull")):
            p = mock.patch.object(controlsync, name, lambda d, n, _w=word, **kw: self.steps.append(_w) or 0)
            p.start()
            self.addCleanup(p.stop)

    def run_cli(self, *args, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", io.StringIO(stdin)):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def network(self, folder, remote=True, **more):
        """A network with a master (its VPN groups), a node and a LAN group, in a folder of its own; `remote`: the copy of
        a controller whose network has a control node."""
        d = os.path.join(self.tmp, folder)
        groups = {"guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"], "peers": False}}
        data = dict({"defaults": dict(self.base_defaults(domain="home"), lan={"groups": {
                         "iot": {"subnet": "192.168.20.0/24", "reach": ["cloud.papaya"]}}}),
                     "hosts": {"gate": {"role": "master", "target": "debian", "master": self.master(**{"vpn-server": {
                                   "wg_host": "vpn.example.org", "groups": groups}})},
                               "papaya": {"role": "node", "node": self.node_cloud(preset="cloud")}}}, **more)
        write(os.path.join(d, "secrets", "seed"), "T" * 32)
        write(os.path.join(d, "secrets", "wg.conf"), "[Interface]\nPrivateKey=x\n")
        if remote:
            write(os.path.join(d, "control", "remote"), json.dumps({"url": "https://control.x"}))
        write(os.path.join(d, "fleet.yaml"), yaml.safe_dump(data, sort_keys=False))
        return os.path.join(d, "fleet.yaml")


class TestJoinedCommands(NodeBase):
    def setUp(self):
        super().setUp()
        self.path = self.network("copy")
        self.before = util.read_text(self.path)
        self.calls = []
        self.enterContext(mock.patch.object(controlsync, "api_for", return_value=(self, None)))

    def call(self, method, path, body, **kw):
        self.assertEqual(method, "POST")
        self.steps.append(path)
        self.calls.append(body)
        self.assertEqual(util.read_text(self.path), self.before)
        if path == "/api/jobs":
            return 200, {"job": "42"}
        if path == "/api/accounts":
            return 200, {"done": body["op"], "shown": {"text": "Apply the machine now."}}
        if path == "/api/masters":
            return 200, {"name": body["name"], "done": [], "failed": []}
        if path == "/api/machines/add":
            return 200, {"name": "lime", "job": "42"}
        self.fail(path)

    def test_apply_and_disk_settings_are_jobs(self):
        from kiwiserver import rings
        for cmd, args, expected in (
                ("apply", ["papaya"], dict(action="apply", hosts=["papaya"])),
                ("apply", ["papaya", "--data-from", "cloud:docker", "--without-backup", "cloud"],
                 dict(action="apply", hosts=["papaya"], module="without-backup:cloud,data-from:cloud:docker")),
                ("unlock", ["--pause", "on"], dict(action="unlock-pause", hosts=[], at="on")),
                ("unlock", ["--at-boot", "planned"], dict(action="at-boot", hosts=[], at="planned")),
                ("unlock", ["gate", "papaya", "--at-boot", "automatic"], dict(action="at-boot", hosts=["gate", "papaya"], at="automatic")),
                ("unlock", ["--tang"], dict(action="nbde-tang", hosts=[])),
                ("ring", ["home", "off"], dict(action="ring-off", hosts=[], module="home"))):
            with self.subTest(args=args), mock.patch.object(cli, "cmd_apply"), mock.patch.object(cli, "_settle"), \
                    mock.patch.object(rings, "plan", return_value={"unlock": {}}), mock.patch.object(controlsync, "follow_job", return_value="ok"):
                self.steps.clear()
                write(self.path, self.before)
                rc, out, err = self.run_cli(cmd, self.path, *args)
                self.assertEqual(rc, 0, err)
                self.assertEqual(self.steps, ["push", "/api/jobs", "pull"])
                self.assertEqual(self.calls[-1], expected)
                self.assertEqual(util.read_text(self.path), self.before)

    def test_apply_changed_keeps_named_machines_and_never_turns_none_into_all(self):
        with mock.patch.object(cli, "cmd_apply") as local, mock.patch.object(controlsync, "follow_job", return_value="ok"), \
                mock.patch.object(cli, "changed_since_apply", side_effect=[[], ["gate"]]):
            self.assertEqual(self.run_cli("apply", self.path, "--changed")[0], 0)
            self.assertFalse(self.calls)
            self.assertEqual(self.run_cli("apply", self.path, "papaya", "--changed")[0], 0)
            self.assertEqual(self.calls, [dict(action="apply", hosts=["gate", "papaya"])])
            local.assert_not_called()

    def test_failed_jobs_do_not_run_here(self):
        with mock.patch.object(controlsync, "run_api", return_value=False), mock.patch.object(cli, "cmd_apply") as local:
            self.assertEqual(self.run_cli("apply", self.path, "papaya")[0], 1)
            local.assert_not_called()

    def test_local_and_preview(self):
        with mock.patch.object(cli, "cmd_apply") as local, mock.patch.object(cli, "cmd_plan") as preview:
            for flag in ("KIWI_CONTROL_HOST", "KIWI_NO_FORWARD"):
                with mock.patch.dict(os.environ, {flag: "1"}):
                    self.assertEqual(self.run_cli("apply", self.path, "papaya")[0], 0)
            self.assertEqual(local.call_count, 2)
            self.assertEqual(self.run_cli("apply", self.path, "papaya", "--dry-run")[0], 0)
            preview.assert_called_once()
            self.assertFalse(self.steps)

    def accounts(self):
        data = yaml.safe_load(self.before)
        data["hosts"]["id1"] = {"role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"},
                                 "node": {"vpn": False, "modules": ["reverse-proxy", "accounts", "accounts-public"]}}
        self.before = yaml.safe_dump(data, sort_keys=False)
        write(self.path, self.before)

    def test_connect_keeps_the_secret_on_the_node_and_gets_it_by_pull(self):
        self.accounts()
        for public in (False, True):
            path = os.path.join(os.path.dirname(self.path), "secrets", "accounts", "papaya-cloud%s.json" % ("-public" if public else ""))
            issuer = "https://id.id1.home/oauth2/openid/cloud-papaya"

            def pull(*args, **kw):
                self.steps.append("pull")
                write(path, json.dumps({"client": "cloud-papaya", "issuer": issuer, "secret": "sensitive"}))

            self.steps.clear()
            with self.subTest(public=public), mock.patch.object(controlsync, "pull_api", pull), mock.patch.object(cli.remote, "reach") as ssh, \
                    mock.patch.object(cli.remote, "run", return_value=b'{"client":"local","issuer":"local"}'):
                rc, out, err = self.run_cli("accounts", self.path, "connect", "papaya", "cloud", *(["--public"] if public else []))
                self.assertEqual(rc, 0, err)
                self.assertEqual(self.steps, ["push", "/api/accounts", "pull"])
                self.assertEqual(self.calls[-1], dict(op="public-connect" if public else "connect", name="papaya", note="cloud"))
                ssh.assert_not_called()
                self.assertNotIn("sensitive", out + err)
                self.assertEqual(json.loads(out.splitlines()[-1]), dict(host="papaya", module="cloud", client="cloud-papaya", issuer=issuer))

    def test_no_accounts_change_after_a_refusal(self):
        self.accounts()
        with mock.patch.object(controlsync, "push_api", side_effect=SILENT), mock.patch.object(cli.remote, "reach", side_effect=KiwiError("local")):
            rc, out, err = self.run_cli("accounts", self.path, "connect", "papaya", "cloud")
            self.assertEqual(rc, 1)
            self.assertIn("timed out", err)
            self.assertFalse(self.calls)

    def test_options_the_page_cannot_take_are_done_here_as_ever(self):
        """--to, --ssh, --anyway and the like have no word for the control node: such a command runs here, and is neither refused nor
        sent without them (refused on a branch of 30 Dec 2026)."""
        self.accounts()
        connect = ["accounts", self.path, "connect", "papaya", "cloud", "--to", "id1"]
        standby = ["masters", self.path, "gate", "--standby", "--anyway", "--porcelain"]
        with mock.patch.object(cli.remote, "reach", side_effect=KiwiError("local")), mock.patch.object(cli, "cmd_apply") as here:
            for words in (connect, standby):
                with self.subTest(words=words), mock.patch("kiwiserver.masters.stand_by", side_effect=KiwiError("local")):
                    rc, out, err = self.run_cli(*words)
                    self.assertEqual((rc, "local" in err, self.steps), (1, True, []), err)
            self.run_cli("apply", self.path, "gate", "--at-once", "2")
            here.assert_called_once()
        with mock.patch.object(cli.remote, "reach", return_value="id1"), \
                mock.patch.object(cli.remote, "run", return_value=b'{"client": "cloud-papaya", "issuer": "https://id.id1.home/oauth2/openid/cloud-papaya", "secret": "s"}\n'), \
                mock.patch("kiwiserver.masters.stand_by", return_value={"standby": True}):
            for words in (connect, standby):
                with self.subTest(done=words):
                    self.steps.clear()
                    rc, out, err = self.run_cli(*words)
                    self.assertEqual((rc, self.steps), (0, ["push"]), err)      # (done, then the control node has it)
        self.assertFalse(self.calls)

    def test_connect_reports_only_the_assigned_name_after_a_pull(self):
        self.accounts()
        path = os.path.join(os.path.dirname(self.path), "secrets", "accounts", "papaya-cloud.json")
        for client in ("cloud-papaya_2", "cloud-another_2"):
            issuer = "https://id.id1.home/oauth2/openid/" + client
            write(path, json.dumps(dict(client=client, issuer=issuer, secret="sensitive", origin="papaya", number=2)))
            rc, out, err = self.run_cli("accounts", self.path, "connect", "papaya", "cloud")
            self.assertEqual(rc, 0, err)
            self.assertNotIn("sensitive", out + err)
            expected = dict(host="papaya", module="cloud")
            if client == "cloud-papaya_2":
                expected.update(client=client, issuer=issuer)
            self.assertEqual(json.loads(out.splitlines()[-1]), expected)

    def test_an_add_sends_its_boot_setting_with_the_new_machine_only(self):
        def pull(*args, **kw):
            data = yaml.safe_load(self.before)
            data["hosts"].update(lime={"role": "node"}, other={"role": "node"})
            write(self.path, yaml.safe_dump(data))
        with mock.patch.object(controlsync, "pull_api", pull), mock.patch.object(cli, "_settle"):
            rc, out, err = self.run_cli("add", self.path, "node", "lime", "--home", "--at-boot", "planned")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls[0].get("at_boot"), "planned")
        self.assertNotIn("unlock", yaml.safe_load(util.read_text(self.path))["hosts"]["other"])

    def test_internal_steps_can_still_apply_here_when_the_node_itself_is_away(self):
        with mock.patch.object(cli, "cmd_apply") as local, mock.patch.object(controlsync, "run_api", return_value=True) as job:
            cli.apply_step(["apply", self.path, "papaya"])
            local.assert_called_once()
            job.assert_not_called()
            self.assertEqual(self.run_cli("apply", self.path, "papaya")[0], 0)
            job.assert_called_once()

    def test_a_failed_pull_does_not_report_old_login_details(self):
        self.accounts()
        write(os.path.join(os.path.dirname(self.path), "secrets", "accounts", "papaya-cloud.json"),
              json.dumps({"client": "old-client", "issuer": "old-issuer"}))
        with mock.patch.object(controlsync, "pull_api", side_effect=SILENT):
            rc, out, err = self.run_cli("accounts", self.path, "connect", "papaya", "cloud")
        self.assertEqual(rc, 0, err)
        self.assertIn("timed out", err)
        self.assertNotIn("old-client", out)

    def test_standby_form_needs_its_own_at_boot_job(self):
        with mock.patch.object(controlsync, "follow_job", return_value="ok"):
            rc, out, err = self.run_cli("add", self.path, "standby", "--address", "203.0.113.8", "--at-boot", "planned")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.calls, [dict(kind="rented", way="standby", address="203.0.113.8"),
                                      dict(action="at-boot", hosts=["lime"], at="planned")])

    def test_apply_can_use_an_address_but_cannot_change_the_user(self):
        from kiwiserver import config
        login = config.Fleet.load(self.path).hosts["papaya"].admin["user"]
        with mock.patch.object(controlsync, "follow_job", return_value="ok"):
            rc, out, err = self.run_cli("apply", self.path, "papaya", "--ssh", login + "@192.168.1.3")
            self.assertEqual(rc, 0, err)
            self.assertEqual(self.calls, [dict(action="apply", hosts=["papaya"], at="192.168.1.3")])
            self.assertEqual(self.run_cli("apply", self.path, "papaya", "--ssh", "someone@192.168.1.3")[0], 1)
            self.assertEqual(len(self.calls), 1)

    def test_failed_push_reports_the_local_copy_and_keeps_the_edit(self):
        with mock.patch.object(controlsync, "push_api", side_effect=OSError("disk full")):
            rc, out, err = self.run_cli("add", self.path, "bare", "lime")
        self.assertEqual(rc, 1)
        self.assertIn("saved here", err)
        self.assertIn("disk full", err)
        self.assertIn("lime", yaml.safe_load(util.read_text(self.path))["hosts"])

    def test_local_forms_of_add_send_the_new_machine(self):
        for role in ("bare", "node"):
            with self.subTest(role=role):
                self.steps.clear()
                rc, out, err = self.run_cli("add", self.path, role, role + "-one")
                self.assertEqual(rc, 0, err)
                self.assertIn(role + "-one", yaml.safe_load(util.read_text(self.path))["hosts"])
                self.assertEqual(self.steps[-1:], ["push"])

    def test_an_admin_password_moved_out_of_yaml_reaches_the_node(self):
        st = mock.Mock()
        st.is_open.return_value = True
        data = yaml.safe_load(self.before)
        data["defaults"]["admin"]["password"] = "unchanged"
        write(self.path, yaml.safe_dump(data))
        cli.admin_password_into_store(self.path, st)
        self.assertNotIn("unchanged", util.read_text(self.path))
        self.assertEqual(self.steps, ["push"])

    def test_the_address_supplied_by_a_provider_reaches_the_node(self):
        network = {"address": "192.168.1.3/24", "gateway": "192.168.1.1"}
        with mock.patch.object(cli.providers, "for_host"), mock.patch.object(cli.providers, "before", return_value={"network": network}), \
                mock.patch.object(cli.reinstallmod, "ready"):
            self.assertTrue(cli.before_the_question(self.path, "papaya", "7"))
        self.assertIn(network["address"], util.read_text(self.path))
        self.assertEqual(self.steps, ["push"])

    def test_a_locally_measured_mtu_reaches_the_node(self):
        with mock.patch.object(cli.remote, "reach"), mock.patch.object(cli.mtu, "search", return_value=(1280, [])):
            rc, out, err = self.run_cli("mtu", self.path, "papaya", "--master", "gate", "--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("wg_mtu: 1280", util.read_text(self.path))
        self.assertEqual(self.steps, ["push"])

    def test_enrollment_sends_membership_changes_after_the_whole_enrollment(self):
        def enroll(args):
            self.assertFalse(self.steps)
            write(self.path, self.before + "# changed membership\n")
        with mock.patch.object(cli, "enroll_one", enroll):
            self.assertEqual(self.run_cli("device", "add", self.path, "phone", "--group", "guests")[0], 0)
        self.assertEqual(self.steps, ["push"])

    def test_master_changes_go_to_the_masters_page(self):
        from kiwiserver import masters
        for flag, body in [(["--in-use", "--vpn-subnet", "10.9.0.0/16"], {"in_use": True, "vpn_subnet": "10.9.0.0/16"}),
                           (["--standby"], {"standby": True}), (["--places"], {"places": True})]:
            with self.subTest(flag=flag), mock.patch.multiple(masters, stand_by=mock.DEFAULT, in_use=mock.DEFAULT, give_places=mock.DEFAULT,
                                                             report=mock.DEFAULT) as local:
                self.steps.clear()
                for fn in local.values():
                    fn.return_value = {"failed": []}
                rc, out, err = self.run_cli("masters", self.path, "gate", "--porcelain", *flag)
                self.assertEqual(rc, 0, err)
                self.assertEqual(self.steps, ["push", "/api/masters", "pull"])
                self.assertEqual(self.calls[-1], dict(body, name="gate"))
                self.assertEqual(json.loads(out)["name"], "gate")

    def test_take_in_follows_the_job_and_sets_at_boot_there(self):
        from kiwiserver import control
        with mock.patch.object(control, "starter_handshake", side_effect=KiwiError("local")), \
                mock.patch.object(controlsync, "follow_job", return_value="ok") as follow:
            rc, out, err = self.run_cli("take-in", self.path, "192.168.1.40", "--gateway", "192.168.1.1", "--code", "321654", "--preset", "minimal",
                                        "--modules", "cloud,git", "--at-boot", "planned")
            self.assertEqual(rc, 0, err)
            self.assertEqual(self.calls, [dict(kind="home", way="stick", address="192.168.1.40", gateway="192.168.1.1", code="321654", preset="minimal",
                                               modules=["cloud", "git"], at_boot="planned")])
            self.assertEqual(follow.call_count, 1)
            self.assertNotIn("321654", out + err)


class TestAccessOnTheNode(NodeBase):
    """A new group and the LAN groups go to Access rules there (POST /api/access), as the other changes of `access` do
    since 2.358.0. The node makes of the body what this command makes here: its API's reading (access.api_changes), the
    commands for it (access.change_argv), each run as `kiwi-server access` on its own copy."""

    def setUp(self):
        super().setUp()
        self.copy, self.there, self.here = self.network("copy"), self.network("node", remote=False), self.network("here", remote=False)
        self.sent, self.before = [], None

        def pull(d, n, **kw):           # this copy follows: the node's file, as a pull brings it
            self.steps.append("pull")
            util.write_text(self.copy, util.read_text(self.there), 0o600)
        p = mock.patch.object(controlsync, "pull_api", pull)
        p.start()
        self.addCleanup(p.stop)

    def node(self, d, body, key=None):
        self.steps.append("access")
        self.assertEqual(util.read_text(self.copy), self.before)            # nothing written here before it is sent
        self.sent.append(json.loads(json.dumps(body)))
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "gate"}):
            rc, out, err = self.run_cli("access", self.there, "--porcelain")
            self.assertEqual(rc, 0, err)
            rules, new = json.loads(out), str(body.get("new") or "")
            todo = accessmod.change_argv(rules, accessmod.api_changes(rules, body.get("who") or {}, new), new,
                                         str(body.get("new_lan") or ""), str(body.get("new_as") or "nothing"))
            for _n, argv in todo:
                rc, out, err = self.run_cli("access", self.there, *argv)
                if rc:
                    raise KiwiError(err.strip())
        return {"saved": list(dict.fromkeys(n for n, _a in todo))}

    def same_as_here(self, *argv):
        """The command sent from the copy, and the same command run here without a control node: the node's copy and
        this one are the same afterwards; the controller's copy was not edited, it has the node's by the pull."""
        self.before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "access_api", self.node):
            rc, out, err = self.run_cli("access", self.copy, *argv)
        self.assertEqual(rc, 0, err)
        self.assertEqual(util.read_text(self.copy), util.read_text(self.there))
        rc, _out, herr = self.run_cli("access", self.here, *argv)
        self.assertEqual(rc, 0, herr)
        self.assertEqual(yaml.safe_load(util.read_text(self.there)), yaml.safe_load(util.read_text(self.here)))
        return out + err

    def test_a_new_group_is_made_there_with_its_rules(self):
        said = self.same_as_here("kids", "--new", "apps", "papaya:22", "--peers", "yes")
        self.assertEqual(self.sent, [{"new": "kids", "who": {"kids": {"reach": ["apps", "papaya:22"], "peers": True}}}])
        self.assertEqual(self.steps, ["push", "access", "pull"])
        self.assertIn("kids (10.8.2.0/24) may reach: every app, papaya:22 (saved on the control node", said)
        self.assertRegex(said, r"device add \S*fleet\.yaml <device> --group kids")
        groups = yaml.safe_load(util.read_text(self.there))["hosts"]["gate"]["master"]["vpn-server"]["groups"]
        self.assertEqual(groups["kids"], {"subnet": "10.8.2.0/24", "reach": ["apps", "papaya:22"], "peers": True})

    def test_new_of_a_group_there_is_changes_it(self):
        """--new of a name the network has already changes that group, as here: no second one."""
        self.same_as_here("guests", "--new", "all")
        self.assertEqual(list(self.sent[0]), ["who"])

    def test_a_lan_group_made_and_changed_there(self):
        said = self.same_as_here("lab", "--new", "--lan", "192.168.30.0/24", "papaya", "--admin", "yes")
        self.assertEqual(self.sent[-1], {"new": "lab", "new_lan": "192.168.30.0/24",
                                         "who": {"lab": {"reach": ["papaya"], "admin": True}}})
        self.assertIn("lab (192.168.30.0/24, LAN group) may reach: papaya (saved on the control node", said)
        self.same_as_here("iot", "--add", "vault.papaya")
        self.assertEqual(self.sent[-1], {"who": {"iot": {"reach": ["cloud.papaya", "vault.papaya"], "admin": False}}})
        self.same_as_here("iot", "--add", "--lan", "192.168.21.0/24")           # its subnet on site
        self.assertEqual(self.sent[-1], {"who": {"iot": {"reach": ["cloud.papaya", "vault.papaya"], "admin": False,
                                                         "subnet": "192.168.21.0/24"}}})
        lan = yaml.safe_load(util.read_text(self.there))["defaults"]["lan"]["groups"]
        self.assertEqual(lan["iot"]["subnet"], "192.168.21.0/24")
        self.assertEqual(self.steps, ["push", "access", "pull"] * 3)

    def test_an_older_control_node_is_said(self):
        """Review of #750: a control node older than this kiwi-server drops a LAN group's subnet (it answers that nothing
        changed) and knows no group it should make with rules of its own: said as such, not as saved. A subnet as it is
        is no change, and not sent."""
        before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "access_api", lambda d, body, key=None: {"saved": []}):
            rc, out, err = self.run_cli("access", self.copy, "iot", "--add", "--lan", "192.168.21.0/24")
        self.assertEqual(rc, 1)
        self.assertIn("the control node is older than this kiwi-server: update it first", err)
        self.assertNotIn("saved on the control node", out + err)
        old = KiwiError("no group or linked network called kids")
        with mock.patch.object(controlsync, "access_api", mock.Mock(side_effect=old)):
            rc, _out, err = self.run_cli("access", self.copy, "kids", "--new", "apps")
        self.assertEqual(rc, 1)
        self.assertIn("the control node is older than this kiwi-server: update it first", err)
        self.assertEqual(util.read_text(self.copy), before)
        self.same_as_here("iot", "--add", "--lan", "192.168.20.0/24")          # (the one it has)
        self.assertEqual(self.sent[-1], {"who": {"iot": {"reach": ["cloud.papaya"], "admin": False}}})

    def test_what_is_wrong_is_said_here_before_anything_is_sent(self):
        rc, _out, err = self.run_cli("access", self.copy, "lab", "--new", "--lan", "192.168.30.0/24", "--peers", "yes")
        self.assertIn("the router of its site decides those", err)
        self.assertEqual(self.sent, [])

    def test_a_control_node_that_does_not_answer_changes_nothing_here(self):
        before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "access_api", mock.Mock(side_effect=SILENT)):
            rc, _out, err = self.run_cli("access", self.copy, "kids", "--new", "apps")
        self.assertEqual(rc, 1)
        self.assertIn("does not answer", err)
        with mock.patch.object(controlsync, "push_api", mock.Mock(side_effect=SILENT)), \
                mock.patch.object(controlsync, "access_api", mock.Mock(side_effect=AssertionError("sent"))):
            rc, _out, err = self.run_cli("access", self.copy, "iot", "--add", "vault.papaya")
        self.assertEqual(rc, 1)
        self.assertIn("does not answer", err)
        self.assertEqual(util.read_text(self.copy), before)

    def test_kiwi_no_forward_keeps_it_here(self):
        os.environ["KIWI_NO_FORWARD"] = "1"
        with mock.patch.object(controlsync, "access_api", mock.Mock(side_effect=AssertionError("sent"))):
            for argv in (("kids", "--new", "apps"), ("lab", "--new", "--lan", "192.168.30.0/24"), ("iot", "--add", "vault.papaya")):
                rc, _out, err = self.run_cli("access", self.copy, *argv)
                self.assertEqual(rc, 0, err)
                self.assertEqual(self.run_cli("access", self.here, *argv)[0], 0)
        self.assertEqual(self.steps, [])
        self.assertEqual(yaml.safe_load(util.read_text(self.copy)), yaml.safe_load(util.read_text(self.here)))


class TestLinkInviteOnTheNode(NodeBase):
    """`link --invite` writes the link file the control node makes (POST /api/federation/invite, Download link file):
    from its data, not this copy's; the person gets the file and the line as before."""

    def setUp(self):
        super().setUp()
        self.copy = self.network("copy")
        self.out = os.path.join(self.tmp, "mine.card.yaml")
        self.card = fedmod.card_text("kiwi", {"endpoint": "vpn.example.org", "public_key": "A" * 43 + "=", "mesh": "10.8.0.0/16",
                                              "domain": "home", "dns": "10.8.0.1", "groups": {"guests": "10.8.1.0/24"}})

    def test_the_link_file_comes_from_the_control_node(self):
        before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "link_invite_api", lambda d, key=None: self.steps.append("invite") or self.card):
            rc, out, err = self.run_cli("link", self.copy, "--invite", self.out)
        self.assertEqual(rc, 0, err)
        self.assertEqual(util.read_text(self.out), self.card)
        self.assertIn("kiwi's link file: %s." % self.out, out + err)
        self.assertIn("kiwi-server link THEIR-NETWORK --accept mine.card.yaml", out + err)
        self.assertEqual(self.steps, ["push", "invite", "pull"])
        self.assertEqual(util.read_text(self.copy), before)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.copy), "secrets", "ca")))    # no CA made here

    def test_two_fleet_link_uses_the_nodes_name_even_before_the_copy_catches_up(self):
        other = self.network("other", remote=False)
        write(os.path.join(os.path.dirname(other), "secrets", "seed"), "U" * 32)
        with mock.patch.object(controlsync, "link_invite_api", return_value=self.card):
            rc, out, err = self.run_cli("link", self.copy, other)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("kiwi", fedmod.partners(os.path.dirname(other)))

    def test_invite_brings_the_outside_name_back_to_the_controller(self):
        def pull(d, n, **kw):
            data = yaml.safe_load(util.read_text(self.copy))
            self.assertNotIn("outside_name", data["defaults"])
            data["defaults"]["outside_name"] = "home-abcd"
            write(self.copy, yaml.safe_dump(data))

        card = fedmod.card_text("home-abcd", yaml.safe_load(self.card))
        with mock.patch.object(controlsync, "link_invite_api", return_value=card), \
                mock.patch.object(controlsync, "pull_api", pull):
            rc, out, err = self.run_cli("link", self.copy, "--invite", self.out)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(fedmod.network_name(os.path.dirname(self.copy)), "home-abcd")
        self.assertEqual(util.read_text(self.out), card)

    def test_first_accept_writes_both_replies_beside_the_card_after_sync(self):
        import shutil
        from kiwiserver import certs
        folder = os.path.join(self.tmp, "exchange")
        card = os.path.join(folder, "theirs.yaml")
        key, _ = certs.ensure_ca(os.path.join(self.tmp, "theirs"), key_type="ecdsa-p256")
        entry = yaml.safe_load(self.card)
        write(card, fedmod.card_text("kiwi", entry, {"web": certs.request_for(key, "web")}))

        def pull(d, n, **kw):
            data = yaml.safe_load(util.read_text(self.copy))
            self.assertNotIn("outside_name", data["defaults"])
            data["defaults"]["outside_name"] = "home-abcd"
            write(self.copy, yaml.safe_dump(data))
            fedmod.write(d, "kiwi", dict(entry, seen_as={"domain": "kiwi.home"}), our_name="home-abcd")
            shutil.copytree(os.path.dirname(node_ca), os.path.join(d, "secrets", "ca"))

        _, node_ca = certs.ensure_ca(os.path.join(self.tmp, "node"), key_type="ecdsa-p256", name_constraints=["home"])
        with mock.patch.object(controlsync, "link_accept_api", return_value={"network": "kiwi"}), \
                mock.patch.object(controlsync, "pull_api", pull):
            rc, out, err = self.run_cli("link", self.copy, "--accept", card)
        self.assertEqual(rc, 0, out + err)
        reply = yaml.safe_load(util.read_text(os.path.join(folder, "home-abcd.card.yaml")))
        signed = yaml.safe_load(util.read_text(os.path.join(folder, "home-abcd.signed-for-kiwi.yaml")))
        self.assertEqual(reply["ca"], util.read_text(node_ca))
        self.assertTrue(certs.signed_by(signed["certs"]["web"], reply["ca"]))

    def test_a_control_node_that_does_not_answer_writes_nothing(self):
        with mock.patch.object(controlsync, "link_invite_api", mock.Mock(side_effect=SILENT)):
            rc, _out, err = self.run_cli("link", self.copy, "--invite", self.out)
        self.assertEqual(rc, 1)
        self.assertIn("does not answer", err)
        self.assertFalse(os.path.exists(self.out))

    def test_kiwi_no_forward_makes_it_here(self):
        os.environ["KIWI_NO_FORWARD"] = "1"
        with mock.patch.object(controlsync, "link_invite_api", mock.Mock(side_effect=AssertionError("asked"))):
            rc, _out, err = self.run_cli("link", self.copy, "--invite", self.out)
        self.assertEqual(rc, 0, err)
        self.assertEqual(yaml.safe_load(util.read_text(self.out))["federation"], 1)
        self.assertEqual(self.steps, [])


class TestSecretsForgetOnTheNode(NodeBase):
    """`secrets forget NETWORK MACHINE SETTING` with a control node: cleared there as its page clears a kept password
    (POST /api/settings, the setting by its full name), the copy here follows (engine step 4, backlog 5)."""

    def setUp(self):
        super().setUp()
        self.copy = self.network("copy")
        self.sent = []

    def node(self, saved=True):
        def call(d, bodies, key=None, on_saved=None):
            self.steps.append("settings")
            self.sent.extend(json.loads(json.dumps(bodies)))
            return {"saved": [c for b in bodies for c in b["clear"]] if saved else [], "done": len(bodies), "error": "",
                    "wrong": {}, "host": ""}
        return call

    def test_cleared_there(self):
        before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "settings_api", self.node()):
            rc, out, err = self.run_cli("secrets", "forget", self.copy, "gate", "dns.pihole_password")
            self.assertEqual(rc, 0, err)
            rc, out2, err = self.run_cli("secrets", "forget", self.copy, "defaults", "notify.mail.password")
            self.assertEqual(rc, 0, err)
        self.assertEqual(self.sent, [{"host": "gate", "values": {}, "clear": ["master.dns.pihole_password"]},
                                     {"host": "", "values": {}, "clear": ["notify.mail.password"]}])
        self.assertIn("gate dns.pihole_password: out of the secret store on the control node", out + err)
        self.assertEqual(self.steps, ["push", "settings", "pull", "push", "settings", "pull"])
        self.assertEqual(util.read_text(self.copy), before)            # (the pull brings what changed there)

    def test_one_not_kept_there_is_said(self):
        with mock.patch.object(controlsync, "settings_api", self.node(saved=False)):
            rc, _out, err = self.run_cli("secrets", "forget", self.copy, "papaya", "cloud.admin_password")
        self.assertEqual(rc, 1)
        self.assertIn("papaya cloud.admin_password is not kept in the secret store", err)

    def test_wrong_ones_are_said_here_before_anything_is_sent(self):
        for argv, why in ((("nobody", "dns.pihole_password"), "no such machine: nobody"),
                          (("gate", "pihole_password"), "a module's setting"),
                          (("defaults", "notify.x.y"), "notify.mail.password or notify.ntfy.token")):
            rc, _out, err = self.run_cli("secrets", "forget", self.copy, *argv)
            self.assertEqual(rc, 1, argv)
            self.assertIn(why, err)
        self.assertEqual(self.steps, [])


class TestSecretsKeepOnTheNode(NodeBase):
    """`secrets keep NETWORK` with a control node: done there (POST /api/secrets/keep), the copy here follows."""

    def test_done_there(self):
        copy = self.network("copy")
        before = util.read_text(copy)

        def keep(d, key=None):
            self.steps.append("keep")
            return ["gate: dns.pihole_password"]
        with mock.patch.object(controlsync, "secrets_keep_api", keep):
            rc, out, err = self.run_cli("secrets", "keep", copy)
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.steps, ["push", "keep", "pull"])
        self.assertIn("gate: dns.pihole_password is in the secret store on the control node now", out + err)
        self.assertEqual(util.read_text(copy), before)

    def test_the_api_call(self):
        calls = []

        class Api:
            def call(self, method, path, body=None, timeout=None):
                calls.append((method, path, body))
                return (200, {"moved": ["papaya: cloud.admin_password"]}) if len(calls) == 1 else (404, {"detail": "Not Found"})
        with mock.patch.object(controlsync, "api_for", lambda d, key=None, timeout=None: (Api(), "k")):
            self.assertEqual(controlsync.secrets_keep_api(self.tmp), ["papaya: cloud.admin_password"])
            with self.assertRaises(KiwiError) as e:
                controlsync.secrets_keep_api(self.tmp)
        self.assertIn("older than this kiwi-server", str(e.exception))
        self.assertEqual(calls[0], ("POST", "/api/secrets/keep", {}))


class TestDesktopSet(NodeBase):
    """`desktop set NETWORK NAME KEY=VALUE…`: a desktop's settings and how it is installed, as its Settings on the control
    page; with a control node saved there (PUT /api/desktops/NAME/settings and /install, through the bodies Kiwi Server
    sends too), here with the same checks without one."""

    def setUp(self):
        super().setUp()
        self.copy = self.network("copy", clients={"desk": {}, "office": {"kind": "managed"}})
        self.sent = []

    def clients(self, path=None):
        return yaml.safe_load(util.read_text(path or self.copy))["clients"]

    def node(self, answer=None):
        def call(d, bodies, key=None, on_saved=None):
            self.steps.append("settings")
            self.sent.extend(json.loads(json.dumps(bodies)))
            return answer or {"saved": ["%s: %s" % (b["desktop"], k) for b in bodies for k in b.get("settings") or b.get("install")],
                              "done": len(bodies), "error": "", "wrong": {}, "host": ""}
        return call

    def test_sent_as_its_settings_save_them(self):
        before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "settings_api", self.node()):
            rc, out, err = self.run_cli("desktop", "set", self.copy, "office", "managed=yes", "tunnel=split",
                                        "rings=", "keymap=de", "network=192.168.1.40/24,192.168.1.1,192.168.1.2",
                                        "wifi=Home", "--tunnel-choice", "on", stdin="a wifi password\n")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.sent, [
            {"desktop": "office", "settings": {"managed": True, "tunnel": "split", "tunnel_choice": True, "rings": []}},
            {"desktop": "office", "install": {"keymap": "de", "network": {"address": "192.168.1.40/24", "gateway": "192.168.1.1",
                                                                         "dns": ["192.168.1.2"]},
                                              "wifi": {"ssid": "Home", "password": "a wifi password"}}}])
        self.assertIn("office: saved on the control node: managed, tunnel, rings, tunnel_choice, keymap, network, wifi", out + err)
        self.assertNotIn("a wifi password", out + err)
        self.assertEqual(self.steps, ["push", "settings", "pull"])
        self.assertEqual(util.read_text(self.copy), before)

    def test_a_refusal_there_is_said_with_its_field(self):
        no = "the tunnel of an unmanaged desktop is its person's: the network sets it on a managed desktop"
        with mock.patch.object(controlsync, "settings_api", self.node({"saved": [], "done": 0, "error": no,
                                                                       "wrong": {"tunnel": no}, "host": "desk"})):
            rc, _out, err = self.run_cli("desktop", "set", self.copy, "desk", "tunnel=off")
        self.assertEqual(rc, 1)
        self.assertIn("desk: tunnel: the tunnel of an unmanaged desktop", err)

    def test_a_control_node_that_does_not_answer_changes_nothing_here(self):
        before = util.read_text(self.copy)
        with mock.patch.object(controlsync, "settings_api", mock.Mock(side_effect=SILENT)):
            rc, _out, err = self.run_cli("desktop", "set", self.copy, "desk", "managed=yes")
        self.assertEqual(rc, 1)
        self.assertIn("does not answer", err)
        self.assertEqual(util.read_text(self.copy), before)

    def test_one_the_control_node_enrolled_since_the_last_sync(self):
        """The simulated network, 26 Dec 2026 (backlog 523, finding 25): a managed desktop enrolled on the control node;
        `desktop list` (the control node's) named it, `desktop set` right after said "no desktop called user3" until a
        `control pull`. This copy follows the control node first."""
        text = util.read_text(self.copy)

        def pull(d, n, **kw):
            self.steps.append("pull")
            util.write_text(self.copy, text.replace("clients:\n", "clients:\n  user3: {kind: managed}\n", 1), 0o600)
            return 0
        with mock.patch.object(controlsync, "pull_api", pull), mock.patch.object(controlsync, "settings_api", self.node()):
            rc, _out, err = self.run_cli("desktop", "set", self.copy, "user3", "rings=")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.sent, [{"desktop": "user3", "settings": {"rings": []}}])
        self.assertEqual(self.steps[0], "pull")
        # one the control node does not know either: said as before
        rc, _out, err = self.run_cli("desktop", "set", self.copy, "nobody", "rings=")
        self.assertEqual(rc, 1)
        self.assertIn("no desktop called nobody", err)

    def test_kiwi_no_forward_keeps_it_here_with_the_same_checks(self):
        os.environ["KIWI_NO_FORWARD"] = "1"
        with mock.patch.object(controlsync, "settings_api", mock.Mock(side_effect=AssertionError("sent"))):
            rc, out, err = self.run_cli("desktop", "set", self.copy, "office", "tunnel=off", "keymap=de", "wifi=Home",
                                        stdin="first password\n")
            self.assertEqual(rc, 0, err)
            self.assertEqual(self.clients()["office"], {"kind": "managed", "tunnel": "off", "install": {
                "keymap": "de", "wifi": {"ssid": "Home", "password": "first password"}}})
            self.assertIn("office: tunnel, keymap, wifi saved in", out + err)
            # its name again without a password: the one it has, as on the page; then none, and back to the defaults
            self.assertEqual(self.run_cli("desktop", "set", self.copy, "office", "wifi=Home", stdin="\n")[0], 0)
            self.assertEqual(self.clients()["office"]["install"]["wifi"], {"ssid": "Home", "password": "first password"})
            self.assertEqual(self.run_cli("desktop", "set", self.copy, "office", "wifi=", "keymap=", "managed=no")[0], 0)
            self.assertEqual(self.clients()["office"], {})
            before = util.read_text(self.copy)
            for argv, why in ((("desk", "tunnel=off"), "the tunnel of an unmanaged desktop is its person's"),
                              (("desk", "rings=away"), "no Tang server called away"),
                              (("desk", "keymap=DE!"), "its keyboard is a layout's short name"),
                              (("desk", "managed=maybe"), "managed=yes or managed=no"),
                              (("desk", "colour=red"), "a desktop has no setting colour"),
                              (("desk", "keymap"), "KEY=VALUE"),
                              (("desk",), "what?"),
                              (("nobody", "managed=yes"), "no desktop called nobody")):
                rc, _out, err = self.run_cli("desktop", "set", self.copy, *argv)
                self.assertEqual(rc, 1, argv)
                self.assertIn(why, err)
            self.assertEqual(util.read_text(self.copy), before)
        self.assertEqual(self.steps, [])

    def test_the_bodies_go_to_the_desktops_api(self):
        """controlsync.settings_api, which `desktop set` and Kiwi Server's Save (`control settings`) use: a desktop's
        bodies are PUT to its settings and install, a machine's POSTed to the settings API, one after the other."""
        calls, answers = [], []

        class Api:
            def call(self, method, path, body=None, timeout=None):
                calls.append((method, path, body))
                return answers.pop(0)
        bodies = [{"host": "papaya", "values": {"timezone": "UTC"}}, {"desktop": "office", "settings": {"managed": False}},
                  {"desktop": "office", "install": {"keymap": "de", "wifi": None}}]
        with mock.patch.object(controlsync, "api_for", lambda d, key=None, timeout=None: (Api(), "k")):
            answers[:] = [(200, {"saved": ["timezone"]}), (200, {"desktop": "office"}), (200, {"desktop": "office"})]
            got = controlsync.settings_api(os.path.dirname(self.copy), bodies)
            self.assertEqual(calls, [("POST", "/api/settings", {"host": "papaya", "values": {"timezone": "UTC"}, "clear": []}),
                                     ("PUT", "/api/desktops/office/settings", {"managed": False}),
                                     ("PUT", "/api/desktops/office/install", {"keymap": "de", "wifi": None})])
            self.assertEqual(got, {"saved": ["papaya: timezone", "office: managed", "office: keymap", "office: wifi"], "done": 3,
                                   "error": "", "wrong": {}, "host": ""})
            no = "its keyboard is a layout's short name, like us, de or fr"
            answers[:] = [(200, {"saved": ["timezone"]}), (200, {}), (400, {"error": no, "wrong": {"keymap": no}})]
            got = controlsync.settings_api(os.path.dirname(self.copy), bodies)
            self.assertEqual((got["done"], got["host"], got["wrong"]), (2, "office", {"keymap": no}))
            answers[:] = [(200, {"saved": ["timezone"]}), (404, {"detail": "Not Found"})]     # a node from before this release
            got = controlsync.settings_api(os.path.dirname(self.copy), bodies)
            self.assertEqual((got["done"], got["host"], got["older"]), (1, "office", True))      # (said: Kiwi Server keeps them)
            self.assertIn("older than this kiwi-server", got["error"])
            answers[:] = [(404, {"detail": "Not Found"})]
            with self.assertRaisesRegex(KiwiError, "older than this kiwi-server"):
                controlsync.settings_api(os.path.dirname(self.copy), bodies[:1])          # (a machine's: as before)

    def test_key_value_goes_with_set_only(self):
        rc, _out, err = self.run_cli("desktop", "remove", self.copy, "desk", "managed=yes")
        self.assertEqual(rc, 1)
        self.assertIn("KEY=VALUE goes with set", err)
        self.assertIn("desk", self.clients())


if __name__ == "__main__":
    unittest.main()
