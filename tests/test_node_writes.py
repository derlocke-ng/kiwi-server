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
                                   "wg_host": "vpn.example.org", "wg_password": "w", "groups": groups}})},
                               "papaya": {"role": "node", "node": self.node_cloud(preset="cloud")}}}, **more)
        write(os.path.join(d, "secrets", "seed"), "T" * 32)
        write(os.path.join(d, "secrets", "wg.conf"), "[Interface]\nPrivateKey=x\n")
        if remote:
            write(os.path.join(d, "control", "remote"), json.dumps({"url": "https://control.x"}))
        write(os.path.join(d, "fleet.yaml"), yaml.safe_dump(data, sort_keys=False))
        return os.path.join(d, "fleet.yaml")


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
        self.same_as_here("iot", "--add", "--lan", "192.168.21.0/24")           # its subnet at home
        self.assertEqual(self.sent[-1], {"who": {"iot": {"reach": ["cloud.papaya", "vault.papaya"], "admin": False,
                                                         "subnet": "192.168.21.0/24"}}})
        lan = yaml.safe_load(util.read_text(self.there))["defaults"]["lan"]["groups"]
        self.assertEqual(lan["iot"]["subnet"], "192.168.21.0/24")
        self.assertEqual(self.steps, ["push", "access", "pull"] * 3)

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
        self.assertIn("kiwi's link file: %s. The other network's admin takes it with: kiwi-server link THEIR-NETWORK "
                      "--accept mine.card.yaml" % self.out, out + err)
        self.assertEqual(self.steps, ["push", "invite"])          # nothing changes there: nothing to pull
        self.assertEqual(util.read_text(self.copy), before)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.copy), "secrets", "ca")))    # no CA made here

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


if __name__ == "__main__":
    unittest.main()
