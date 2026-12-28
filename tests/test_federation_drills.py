"""Run the linked network drills with two local fleet files. No device, container or machine is touched."""
import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwiserver import federation, util

HERE = os.path.join(server.ROOT, "tests", "drills")
sys.path.insert(0, HERE)
import drill  # noqa: E402


class Drills(server.Base):
    def setUp(self):
        super().setUp()
        self.a, self.b, self.other = server.TestFederation.two_fleets(self)
        self.path = os.path.join(self.tmp, "federation.yaml")
        data = yaml.safe_load(util.read_text(self.a))
        data["hosts"]["papaya"] = {"role": "node", "node": self.node_cloud()}
        server.write(self.a, yaml.safe_dump(data))
        server.write(os.path.join(self.tmp, "drills.yaml"), "allowed: [gate, papaya]\n")
        server.write(os.path.join(self.other, "drills.yaml"), "allowed: [gate]\n")
        entry = {"mesh": "10.10.0.0/16", "endpoint": "gate.example.org", "public_key": "A" * 43 + "="}
        self.original = "# keep this too\n" + federation.dump({"third": dict(entry, mesh="10.11.0.0/16"), "other": entry})
        server.write(self.path, self.original)
        server.write(os.path.join(self.other, "federation.yaml"), federation.dump({
            "here": dict(entry, mesh="10.9.0.0/16", domain="kiwi", seen_as={"domain": "here.kiwi"})}))
        self.commands, self.asked, self.applied, self.containers = [], [], [], []
        self.failure = False

    def kiwi(self, *args, **kw):
        self.commands.append(args)
        if args[0] == "enroll":
            server.write(os.path.join(self.other, "secrets", "devices", args[2] + ".conf"),
                         "[Interface]\nAddress = 10.10.3.8/24\nDNS = 10.10.0.9\n")
        if args[0] == "apply":
            self.applied.append((args[2], util.read_text(self.path)))
            if self.failure and args[2] == "papaya":
                self.failure = False
                return 1, ["apply failed"]
        return 0, []

    def external(self, args, **kw):
        out = ""
        if "status" in args:
            self.commands.append(args)
            out = json.dumps({"hosts": [{"facts": {"opened": {"other": ["paste.web"]}, "partner_masters": {"other": "gate"}}}]})
        elif "logs" in args:
            out = "Public IP address is"
        elif args[0] == "podman" and args[1] in ("rm", "run"):
            self.containers.append(args[1])
        elif "nslookup" in args:
            self.asked.append(args[-2:])
            out = "Address: 10.10.0.9\nName: cloud.papaya.here.kiwi\nAddress: 10.9.0.25\n"
        elif "wget" in args:
            out = "HTTP/1.1 200 OK"
        elif args[1].endswith("nginx-check.py"):
            out = "0 of 1 would not start"
        return subprocess.CompletedProcess(args, 0, out, "")

    def invoke(self, script, *args):
        path = os.path.join(HERE, script)
        with mock.patch.object(sys, "argv", [path, self.a, self.b, *args]), mock.patch.object(drill, "kiwi", self.kiwi), \
                mock.patch("subprocess.run", self.external), mock.patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()), \
                self.assertRaises(SystemExit) as e:
            runpy.run_path(path, run_name="__main__")
        return e.exception.code

    def styles(self):
        return self.invoke("federation-styles.py", "--service", "cloud.papaya", "--unshared", "vault.papaya",
                           "--node", "lychee", "--port", "papaya:22", "--only", "3")

    def test_device_uses_the_selected_master_its_dns_and_the_linked_name(self):
        rc = self.invoke("federation.py", "--master", "gate", "--shared", "cloud.papaya")
        self.assertIn("--master", self.commands[0])
        self.assertEqual(self.asked, [["cloud.papaya.here.kiwi", "10.10.0.9"]])
        self.assertIn("--direct", self.commands[-1])
        self.assertEqual(rc, 0)    # the TXT records are those of other, not the first entry

    def test_two_masters_still_need_a_choice(self):
        data = yaml.safe_load(util.read_text(self.b))
        data["hosts"]["west"] = {"role": "master", "master": self.master(mesh_subnet="10.11.0.0/16")}
        server.write(self.b, yaml.safe_dump(data))
        self.assertIn("--master", str(self.invoke("federation.py", "--shared", "cloud.papaya")))
        self.assertEqual(self.commands, [])

    def test_styles_fetch_the_same_device_and_check_its_group(self):
        self.assertEqual(self.styles(), 0)
        data = yaml.safe_load(util.read_text(self.b))
        data["hosts"]["gate"]["master"]["vpn-server"]["groups"]["devices"]["subnet"] = "10.10.8.0/24"
        server.write(self.b, yaml.safe_dump(data))
        self.commands.clear()
        self.assertIn("devices", str(self.styles()))
        self.assertIn("--reuse-peer", self.commands[0])
        self.assertNotIn("--group", self.commands[0])
        self.assertEqual(len(self.commands), 1)

    def test_styles_use_the_groups_without_linking_both_networks_again(self):
        self.assertEqual(self.styles(), 0)
        self.assertNotIn("federate", [c[0] for c in self.commands])
        trial = yaml.safe_load(self.applied[0][1])["other"]
        self.assertEqual((trial["from"], trial["groups"]), (["devices"], {"devices": "10.10.3.0/24"}))
        self.assertEqual(self.asked, [["cloud.papaya.here.kiwi", "10.10.0.9"]])
        self.assertEqual(util.read_text(self.path), self.original)

    def test_styles_restore_even_the_node_whose_apply_failed(self):
        self.failure = True
        self.assertIn("apply failed", self.styles())
        self.assertEqual(util.read_text(self.path), self.original)
        self.assertEqual(self.applied[-2:], [("gate", self.original), ("papaya", self.original)])

    def test_styles_do_not_apply_an_untouched_node_during_restore(self):
        run = self.kiwi

        def fail_first(*args, **kw):
            result = run(*args, **kw)
            if args[0] == "apply" and len(self.applied) == 1:
                return 1, ["master failed"]
            return result
        self.kiwi = fail_first
        self.assertIn("master failed", self.styles())
        self.assertEqual([name for name, _ in self.applied], ["gate", "gate"])
        self.assertEqual(self.applied[-1][1], self.original)

    def test_styles_restore_the_node_after_the_master_fails_to_come_back(self):
        self.failure = True
        run = self.kiwi

        def fail_restore(*args, **kw):
            result = run(*args, **kw)
            if args[0] == "apply" and self.applied[-1] == ("gate", self.original):
                return 1, ["master still away"]
            return result
        self.kiwi = fail_restore
        said = self.styles()
        self.assertEqual(self.applied[-2:], [("gate", self.original), ("papaya", self.original)])
        self.assertIn("master still away", said)
        self.assertIn("apply failed", said)
        self.assertIn(self.original, [util.read_text(os.path.join(self.tmp, f)) for f in os.listdir(self.tmp) if f.startswith(".federation-")])

    def test_styles_try_the_next_machine_even_when_restore_raises(self):
        run = self.kiwi

        def broken(*args, **kw):
            result = run(*args, **kw)
            if args[0] == "apply" and self.applied[-1] == ("gate", self.original):
                raise subprocess.CalledProcessError(1, args)
            return result
        self.kiwi = broken
        self.assertIn("gate", self.styles())
        self.assertEqual(self.applied[-1], ("papaya", self.original))

    def test_a_machine_must_be_named_in_the_list(self):
        server.write(os.path.join(self.other, "drills.yaml"), "allowed: gateway\n")
        self.assertIn("gate", str(self.styles()))
        self.assertEqual(self.commands, [])

    def test_both_masters_standbys_need_permission_before_enrolment(self):
        for path, standby in ((self.a, "east"), (self.b, "west")):
            data = yaml.safe_load(util.read_text(path))
            data["hosts"]["gate"]["standby"] = {standby: {}}
            server.write(path, yaml.safe_dump(data))
            self.assertIn(standby, str(self.styles()))
            self.assertEqual(self.commands, [])
            server.write(os.path.join(os.path.dirname(path), "drills.yaml"), "allowed: [gate, papaya, %s]\n" % standby)

    def test_a_failed_container_start_does_not_remove_any_container(self):
        run = self.external

        def busy(args, **kw):
            if args[:2] == ["podman", "run"]:
                raise subprocess.CalledProcessError(1, args)
            return run(args, **kw)
        self.external = busy
        with self.assertRaises(subprocess.CalledProcessError):
            self.styles()
        self.assertEqual((self.containers, self.applied), ([], []))
        self.assertEqual(util.read_text(self.path), self.original)

    def test_styles_keep_the_nginx_check_before_apply(self):
        run = self.external

        def failed(args, **kw):
            result = run(args, **kw)
            if args[1].endswith("nginx-check.py"):
                result.returncode = 1
            return result
        self.external = failed
        self.assertIn("nginx-check refused", str(self.styles()))
        self.assertNotIn("papaya", [name for name, _ in self.applied])
        self.assertEqual(util.read_text(self.path), self.original)

    def test_styles_check_the_sharing_machines_before_enrolment(self):
        server.write(os.path.join(self.tmp, "drills.yaml"), "allowed: [gate]\n")
        self.assertIn("papaya", str(self.styles()))
        self.assertEqual(self.commands, [])

    def test_styles_leave_a_later_edit_and_the_original_for_the_owner(self):
        run = self.kiwi

        def edit(*args, **kw):
            result = run(*args, **kw)
            if args[0] == "apply" and args[2] == "papaya":
                server.write(self.path, "# changed elsewhere\n" + self.original)
            return result
        self.kiwi = edit
        self.assertNotEqual(self.styles(), 0)
        self.assertEqual(util.read_text(self.path), "# changed elsewhere\n" + self.original)
        self.assertIn(self.original, [util.read_text(os.path.join(self.tmp, f)) for f in os.listdir(self.tmp) if "federation" in f])

    def test_styles_keep_a_file_in_ram_in_ram(self):
        ram = os.path.join(self.tmp, "ram")
        os.mkdir(ram)
        path = os.path.join(ram, "federation.yaml")
        os.rename(self.path, path)
        os.symlink(path, self.path)
        run = self.kiwi
        copies = []

        def watch(*args, **kw):
            if args[0] == "apply":
                copies.extend(util.read_text(os.path.join(ram, f)) for f in os.listdir(ram) if f.startswith(".federation-"))
            return run(*args, **kw)
        self.kiwi = watch
        self.assertEqual(self.styles(), 0)
        self.assertIn(self.original, copies)
        self.assertTrue(os.path.islink(self.path))
        self.assertEqual(util.read_text(path), self.original)

    def test_only_the_container_the_drill_started_is_removed(self):
        self.styles()
        self.assertEqual(self.containers, ["run", "rm"])

    def test_a_device_can_use_the_group_the_network_gave_access(self):
        self.invoke("federation.py", "--shared", "cloud.papaya", "--group", "devices")
        self.assertTrue(self.commands)
        enrol = self.commands[0]
        self.assertEqual(enrol[enrol.index("--group") + 1], "devices")
