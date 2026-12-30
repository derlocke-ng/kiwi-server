"""The address that opens the disk need not be the one that takes the role."""
import os
import json
import subprocess
import time
from unittest import mock

import test_kiwiserver as server
from kiwiserver import cli, control, luks, remote, util


class AfterUnlock(server.Base):
    boot = "192.168.1.50"
    lan = "192.168.1.51"
    vpn = "10.8.0.25"
    key = "ssh-ed25519 " + "A" * 68

    def setUp(self):
        super().setUp()
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {
            "target": "armbian", "armbian": {"board": "orangepi4-lts", "builder": "lime", "encrypt": True},
            "network": {"dhcp": True}, "unlock": {"ssh": True}}}})
        self.h = self.f.hosts["fig"]
        luks.install_key(self.h)
        self.reports = self.tmp + "/reports"
        self.known = self.f.resolve_path("secrets/known_hosts")
        self.probes = []
        self.calls = []

    def next(self, where, report=None, port=22):
        main = cli.main
        def run(argv):
            self.calls.append(argv)
            if argv[0] != "unlock":
                opts = remote.ssh_opts(tgt=argv[-1])
                self.assertIn("StrictHostKeyChecking=yes", opts)
                self.assertNotIn("StrictHostKeyChecking=accept-new", opts)
                path = next(x.split("=", 1)[1] for x in opts if x.startswith("UserKnownHostsFile="))
                self.assertIn(self.key, util.read_text(path))
                self.assertNotIn("wrong", util.read_text(path))
                self.assertNotIn("ControlMaster=auto", remote._reused(opts))
            return 0
        def sleep(_):
            if report:
                util.write_text(self.reports + "/fig.txt", report)
        def probe(a, p, path, **kw):
            self.probes.append((a, p))
            self.assertNotIn("wrong", util.read_text(path))
            return a == where and p == port and self.key in util.read_text(path)
        with mock.patch.object(cli, "next_step", return_value=("install", "")), \
                mock.patch.object(remote, "speaks_ssh", side_effect=lambda a, p: p == 2222 or bool(self.calls)), \
                mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(remote, "shows_key_from", probe), \
                mock.patch.object(remote, "run_ok", side_effect=AssertionError("unverified login")), \
                mock.patch.object(cli.time, "sleep", sleep), mock.patch.object(cli.time, "monotonic", side_effect=range(500)), \
                mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.reports), mock.patch.object(cli, "STARTS_IN", 12), \
                mock.patch.object(cli, "main", side_effect=run):
            self.assertEqual(main(["next", self.f.path, "fig", "--yes", "--set-up", "--at", self.boot]), 0)

    def test_report_during_wait_moves_adoption(self):
        util.write_text(self.known, self.boot + " ssh-ed25519 wrong\n")
        self.next(self.lan, "lan=%s\nsshhostkey=%s\n" % (self.lan, self.key))
        self.assertEqual(self.calls, [["unlock", self.f.path, "fig", "--manual", "--address", self.boot],
                                      ["adopt", self.f.path, "fig", "--as", "root@" + self.lan]])
        self.assertIn("wrong", util.read_text(self.known))
        self.assertIn("fig.kiwi " + self.key, util.read_text(self.known))

    def test_report_source_with_recorded_key(self):
        c = control.Control(self.f.path, run_dir=self.tmp)
        util.write_text(self.known, "fig.kiwi " + self.key + "\n")
        c.reported_to("fig", "control.kiwi", self.lan)
        self.next(self.lan, "lan=bad/24\n")
        self.assertEqual(self.calls[-1][-1], "root@" + self.lan)

    def test_media_contact_is_only_an_address_hint(self):
        util.write_text(self.known, "fig.kiwi " + self.key + "\n")
        ids = {"ok": {"host": "fig", "address": self.lan, "at": int(time.time())},
               "bad": {"host": "fig", "address": "192.168.1.52", "at": int(time.time()), "refused": True},
               "other": {"host": "pear", "address": "192.168.1.53", "at": int(time.time())}}
        util.write_text(self.tmp + "/control/media-keys.json", json.dumps({"ids": ids}))
        self.next(self.lan)
        self.assertEqual(self.calls[-1][-1], "root@" + self.lan)
        self.assertTrue(all(a in (self.boot, self.lan) for a, _ in self.probes))

    def test_the_discovered_port_is_used_even_if_another_is_open(self):
        self.h.admin["ssh_port"] = 2200
        with remote.setup_key(self.lan, [self.key]), mock.patch.object(remote, "_answers", return_value=True):
            self.assertEqual(remote.reach(self.h, "core@" + self.lan), "core@" + self.lan)
        self.assertEqual(remote.setup_opts("core@" + self.lan), [])

    def test_root_copy_and_admin_commands_keep_the_proof(self):
        def refused(argv, **kwargs):
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("HostKeyAlias=kiwi-setup", argv)
            self.assertNotIn("StrictHostKeyChecking=accept-new", argv)
            return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed")
        with remote.setup_key(self.lan, [self.key]), mock.patch.object(remote, "ram_folder", return_value=self.tmp), \
                mock.patch.object(cli.adoptmod, "bundle", return_value=b""):
            with self.assertRaises(util.KiwiError):
                cli.adoptmod.run(self.h, "root@" + self.lan, runner=refused)
            with self.assertRaises(util.KiwiError):
                remote.run("core@" + self.lan, "true", runner=refused)

    def test_ipv6_on_the_admin_port_keeps_the_proof(self):
        with mock.patch.object(remote, "ssh_port", return_value=2200):
            with remote.setup_key("fd00::51", [self.key]):
                tgt = remote.with_port("root@fd00::51", 2200)
                self.assertIn("StrictHostKeyChecking=yes", remote.ssh_opts(tgt=tgt))
                self.assertEqual(cli.adoptmod.admin_target(self.h, tgt), "ssh://core@[fd00::51]:2200")

    def test_vpn_and_admin_port(self):
        util.write_text(self.known, "[fig.kiwi]:2200 " + self.key + "\n")
        with mock.patch.object(remote, "ssh_port", return_value=2200), \
                mock.patch.object(cli.agentmod, "vpn_address", return_value=self.vpn):
            self.next(self.vpn, port=2200)
        self.assertEqual(self.calls[-1][-1], "ssh://root@%s:2200" % self.vpn)

    def test_machine_name_and_a_hashed_record(self):
        util.write_text(self.known, "fig.kiwi " + self.key + "\n")
        subprocess.run(["ssh-keygen", "-H", "-f", self.known], capture_output=True, check=True)
        self.assertNotIn("fig.kiwi", util.read_text(self.known))
        with open(self.known, "a") as out:
            out.write("*.kiwi ssh-ed25519 wrong\n")
        self.assertEqual(cli._running_keys(self.h), [self.key])
        self.next("fig.kiwi")
        self.assertEqual(self.calls[-1][-1], "root@fig.kiwi")

    def test_other_machine_at_old_address_is_no_proof(self):
        util.write_text(self.known, self.boot + " ssh-ed25519 wrong\npear.kiwi ssh-ed25519 wrong\n")
        self.next(None, "lan=192.168.1.0/24\n")
        self.assertEqual([a[0] for a in self.calls], ["unlock"])
        self.assertFalse(self.probes)

    def test_unmatched_key_only_probes_known_addresses(self):
        self.next(None, "lan=%s\nsshhostkey=%s\n" % (self.lan, self.key))
        self.assertEqual([a[0] for a in self.calls], ["unlock"])
        self.assertEqual(set(self.probes), {(self.lan, 22), (self.boot, 22), ("fig.kiwi", 22)})

    def test_report_at_the_original_address(self):
        self.next(self.boot, "sshhostkey=%s\n" % self.key)
        self.assertEqual(self.calls[-1][-1], "root@" + self.boot)
