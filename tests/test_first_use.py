"""A newcomer's first networks, as the first-run setup makes them from a person's answers (the first-use walk of
15 December 2026, backlog 113): one machine that does everything with its backups at an outside provider; two machines
at home; a machine at home and one at another place added later."""
import contextlib
import io
import os
import shutil
import tempfile
import unittest

import yaml

from kiwiserver import cli, config, recovery, roles as rolesmod, setup


def answers(*nodes, **more):
    a = {"admin_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ7hOZ0k1mFqX4x0v0m3o0c0o0c0o0c0o0c0o0c0o0c0 t", "store": False,
         "master_where": "vps", "master_address": "203.0.113.7", "master_name": "sorbet", "exit": "direct",
         "lan_subnet": "192.168.1.0/24", "lan_gateway": "192.168.1.1",
         "nodes": [{"name": n, "preset": p, "address": "192.168.1.%d" % (20 + i)} for i, (n, p) in enumerate(nodes)]}
    a.update(more)
    return a


OUTSIDE = {"backup": "outside", "backup_url": "sftp://u12345.your-storagebox.de:23/kiwi", "backup_user": "u12345",
           "backup_password": "test-value"}


class FirstUse(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-first-use-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def network(self, a):
        data, _made = setup.make(a, self.tmp)
        self.path = os.path.join(self.tmp, "fleet.yaml")
        setup.write(self.path, data)
        return data

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(argv)) or 0
            except SystemExit as e:
                rc = e.code or 0
        return rc, out.getvalue() + err.getvalue()

    def valid(self):
        rc, said = self.run_cli("validate", self.path)
        self.assertEqual(rc, 0, said)
        self.assertNotIn("error:", said)

    def readiness(self):
        rc, said = self.run_cli("recovery", self.path)
        self.assertEqual(rc, 0, said)
        return " ".join(said.split("Scenarios")[0].split())

    def test_one_machine_for_everything_with_its_backups_outside(self):
        data = self.network(answers(("papaya", "cloud-gateway"), **OUTSIDE))
        node = data["hosts"]["papaya"]["node"]
        for part in ("gateway", "dns", "cloud", "vault", "backup", "backup-server"):
            self.assertIn(part, node["modules"])
        self.assertEqual(node["backup"], {"servers": ["https://backup.papaya.home"], "restore_test": "weekly"})
        self.assertEqual(node["backup-server"]["offsite_url"], OUTSIDE["backup_url"])
        self.valid()
        said = self.readiness()
        self.assertNotIn("only on itself", said)
        self.assertIn("It backs up to itself, with an offsite copy", said)
        self.assertIn("ok Every machine with data keeps two copies of it, one of them elsewhere (3-2-1).", said)
        # and the server lets it in: it is on its own list of clients
        f = config.Fleet.load(self.path)
        self.assertEqual(cli.backup_clients_of(f.hosts["papaya"]), ["papaya.home"])

    def test_two_machines_at_home_back_up_to_each_other(self):
        data = self.network(answers(("papaya", "gateway"), ("lychee", "cloud"), backup="machine"))
        self.assertEqual(data["hosts"]["lychee"]["node"]["backup"]["servers"], ["https://backup.papaya.home"])
        self.assertEqual(data["hosts"]["papaya"]["node"]["backup"]["servers"], ["https://backup.lychee.home"])
        self.valid()
        said = self.readiness()
        self.assertNotIn("has no backup", said)
        self.assertNotIn("does not take the backups", said)
        self.assertNotIn("keeps two copies", said)       # one copy, in the same place: never called well
        self.assertIn("lychee and papaya keep every copy in the same place", said)

    def test_two_machines_with_an_outside_provider(self):
        data = self.network(answers(("papaya", "gateway"), ("lychee", "cloud"), **OUTSIDE))
        self.assertIn("offsite_url", data["hosts"]["papaya"]["node"]["backup-server"])
        self.assertNotIn("backup-server", data["hosts"]["lychee"]["node"]["modules"])
        self.valid()
        self.assertIn("ok Every machine with data keeps two copies", self.readiness())

    def test_without_backups_nothing_says_all_is_well(self):
        self.network(answers(("papaya", "cloud-gateway")))
        self.valid()
        said = self.readiness()
        self.assertIn("gap papaya keeps data", said)
        self.assertNotIn("keeps two copies", said)

    def test_a_machine_added_later_can_be_built(self):
        self.network(answers(("papaya", "cloud-gateway")))
        rc, said = self.run_cli("add", self.path, "node", "plum", "--preset", "gateway")
        self.assertEqual(rc, 0, said)
        with open(self.path) as f:
            self.assertEqual(yaml.safe_load(f)["hosts"]["plum"]["disk"], "auto")
        rc, said = self.run_cli("validate", self.path)
        self.assertEqual(rc, 0, said)
        self.assertNotIn("no disk:", said)

    def test_the_phone_is_asked_what_the_first_machine_does(self):
        """Kiwi draws no fields of a machine: GET /api/setup of a machine from the starter stick asks it as a question
        of its own, and takes its answer (the app's session, 15 Dec 2026)."""
        import json
        import urllib.error
        import urllib.request
        from unittest import mock
        try:
            from test_kiwiserver import serve_app
            from kiwiserver import control, web
            import fastapi          # noqa: F401
        except ImportError as e:
            self.skipTest(str(e))
        path = os.path.join(self.tmp, "node", "fleet.yaml")
        os.makedirs(os.path.dirname(path))
        c = control.Control(path, run_dir=os.path.join(self.tmp, "ram"))
        found = {"subnet": "192.168.1.0/24", "gateway": "192.168.1.1", "timezone": "UTC", "keyboard": "us",
                 "locale": "en_US.UTF-8", "addresses": [], "ssh_key": "", "this": "192.168.1.20"}
        with mock.patch.object(setup, "detect", lambda probe=True: dict(found)):
            _server, port = serve_app(self, web.make_app(c), log_level="error")
            url = "http://127.0.0.1:%d/api/setup" % port
            with urllib.request.urlopen(url) as r:
                steps = json.load(r)["steps"]
            qs = {q["id"]: q for st in steps for q in st["questions"]}
            self.assertEqual([o["value"] for o in qs["this_preset"]["options"]], list(setup.PRESETS))
            self.assertEqual([o["value"] for o in qs["backup"]["options"]], ["outside", "later"])      # one machine

            def post(answers):
                body = json.dumps({"code": "x", "password": "p", "answers": answers}).encode()
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(req)
                with e.exception as err:
                    return json.load(err)["wrong"]
            self.assertIn("with a master", post({"this_preset": "cloud-gateway", "master_where": "none"})["this_preset"])
            self.assertIn("One of cloud", post({"this_preset": "castle"})["this_preset"])
            wrong = post({"this_preset": "cloud-gateway", "master_where": "vps", "master_address": "203.0.113.7", "exit": "direct"})
            self.assertEqual(sorted(wrong), ["controller", "controller.key", "controller.name", "password"])

    def test_what_the_backup_question_refuses(self):
        one = answers(("papaya", "cloud"))
        self.assertIn("second machine", setup.check(dict(one, backup="machine"))["backup"])
        bad = setup.check(dict(one, backup="outside", backup_url="ftp://x", backup_user="", backup_password=""))
        self.assertEqual(sorted(bad), ["backup_password", "backup_url", "backup_user"])
        self.assertIn("nothing to back up", setup.check(dict(answers(), backup="machine"))["backup"])
        alone = dict(one, master_where="none", backup="outside", **{k: v for k, v in OUTSIDE.items() if k != "backup"})
        self.assertIn("with a master", setup.check(alone)["backup"])
        self.assertIn("with a master", setup.check(dict(answers(("papaya", "cloud-gateway")), master_where="none"))["nodes.0.preset"])
        self.assertEqual(setup.check(one), {})

    def test_every_preset_of_the_questions_is_one_of_the_role(self):
        self.assertEqual(sorted(setup.PRESETS), sorted(rolesmod.discover()["node"].presets))

    def test_a_provider_that_does_not_answer_is_no_fault_of_the_file(self):
        phase, said = cli.next_step(config.Fleet.load(self.write_plain()), {}, None, ["riseup: its API does not answer (x)"], "")
        self.assertEqual((phase, said), ("invalid", "try again in a while: riseup: its API does not answer (x)"))

    def write_plain(self):
        self.network(answers(("papaya", "cloud")))
        return self.path


if __name__ == "__main__":
    unittest.main()
