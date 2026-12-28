"""What a fleet file can ask of the VPN server, and what the controllers offer."""
import argparse
import base64
import json
import os
from pathlib import Path
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import cli, config, remote, util, wgplain

WARNING = "wg-easy is gone. The VPN server is plain WireGuard."


class TestServer(tk.Base):
    run_cli = tk.TestManage.run_cli

    def test_retired_settings_warn_once_and_apply_plain_wireguard(self):
        for old in ({"wg_easy": True}, {"wg_easy": False}, {"wg_password": "old-password"}, {"wg_hostname": "old.home"},
                    {"ui_traffic_stats": False}, {"wg_easy": True, "wg_password": "old-password", "ui_traffic_stats": True}):
            with self.subTest(old=old):
                master = self.master(**{"vpn-server": {"wg_host": "vpn.example.org", **old}})
                gate = {"role": "master"}
                if len(old) > 1:
                    gate.update(master={"vpn-server": {"wg_easy": True}}, standby={"spare": {"endpoint": "198.51.100.8"}})
                f = self.fleet({"defaults": self.base_defaults(domain="home", master=master), "hosts": {"gate": gate}})
                before = util.read_bytes(f.path)
                rc, out, err = self.run_cli("validate", f.path, "--porcelain")
                self.assertEqual(rc, 0, err)
                self.assertEqual(json.loads(out)["warnings"].count(WARNING), 1)
                _script, bundle = self.full_script(f, "gate")
                service = bundle.compose["services"]["km-vpn-server"]
                self.assertEqual(service["command"], ["/etc/wireguard/run.sh"])
                self.assertFalse(any("51821" in port for port in service["ports"]))
                self.assertNotIn("old-password", str(service))
                for h in f.hosts.values():
                    self.prepare(h)
                    self.assertFalse(h.module_settings["vpn-server"].get("wg_easy"))
                with mock.patch.object(remote, "answering", return_value="core@gate"), mock.patch.object(remote, "run", return_value=b""), \
                        mock.patch.object(remote, "put") as put:
                    rc, out, err = self.run_cli("apply", f.path, "gate", "--no-run")
                self.assertEqual(rc, 0, err)
                self.assertEqual(err.count(WARNING), 1)
                self.assertNotIn(b"wg.$KS_HOSTNAME", put.call_args.args[1])
                conf = util.read_bytes(f.resolve_path("secrets/wg-easy/gate.conf"))
                self.assertIn(base64.b64encode(conf), put.call_args.args[1])
                self.assertEqual(util.read_bytes(f.path), before)
        vpn = self.ms.get("vpn-server").as_dict()
        self.assertFalse({"wg_easy", "wg_password", "wg_hostname", "ui_traffic_stats"} & {s["key"] for s in vpn["settings"]})
        self.assertEqual((vpn["sites"], vpn["logins"]), ([], []))
        for item in (self.roles["master"], self.ms.get("vpn-server"), self.ms.get("vpn-client")):
            for setting in item.settings:
                self.assertNotIn("wg-easy", setting.help.replace("secrets/wg-easy", ""))

    def test_a_master_that_ran_before_gets_no_new_key(self):
        """Its peers and its key gone from the network's data: a new key and an empty list would cut off every device."""
        f = self.fleet({"defaults": self.base_defaults(domain="home", master=self.master()), "hosts": {"gate": {"role": "master"}}})
        path = wgplain.state_path(f, "gate")
        self.assertEqual(self.run_cli("list", f.path)[0], 0)
        self.assertTrue(os.path.isfile(path))                   # (a new master: made here)
        cli.change_state(f, lambda st: st.setdefault("applied", {}).__setitem__("gate", 1700000000))
        self.assertEqual(self.run_cli("list", f.path)[0], 0)
        os.unlink(path)
        rc, _out, err = self.run_cli("list", f.path)
        self.assertEqual(rc, 0, err)                            # (looking at the network goes on, and says it)
        self.assertRegex(err, "gate: its WireGuard key and its peers are gone.*cannot be updated until")
        rc, _out, err = self.run_cli("render", f.path, "gate")
        self.assertEqual(rc, 1)
        self.assertRegex(err, "gate: its WireGuard key and its peers are gone.*Restore the network backup")
        self.assertFalse(os.path.exists(path))
        with mock.patch.object(wgplain, "push", side_effect=AssertionError("nothing goes to the master")):
            rc, _out, err = self.run_cli("enroll", f.path, "annas-phone")       # (whoever adds or removes a device: the same)
        self.assertEqual(rc, 1)
        self.assertIn("its peers are gone", err)
        self.assertFalse(os.path.exists(path))

    def test_a_lost_phone_is_gone_only_once_the_master_answered(self):
        f = self.fleet({"defaults": self.base_defaults(domain="home", master=self.master()), "hosts": {"gate": {"role": "master"}}})
        up = ["gate"]

        def reach(h, ssh=None):
            if h.name not in up:
                raise util.KiwiError("no route to it")
            return "root@" + h.name
        names = lambda: [c["name"] for c in wgplain.Peers(config.Fleet.load(f.path), f.hosts["gate"]).clients()]  # noqa: E731
        waits = lambda: (cli.fleet_state(f).get("vpn_off") or {}).get("gate") or {}                               # noqa: E731
        with mock.patch.object(cli.remote, "reach", reach), mock.patch.object(wgplain, "push", lambda *a, **kw: True):
            rc, _out, err = self.run_cli("enroll", f.path, "annas-phone")
            self.assertEqual((rc, names()), (0, ["annas-phone"]), err)
            cli.record_applied(f, "gate")                       # (a master that never ran accepts no key: gone at once)
            up.clear()
            rc, out, err = self.run_cli("enroll", f.path, "annas-phone", "--remove")
            self.assertEqual((rc, names(), list(waits())), (1, [], ["annas-phone"]))
            self.assertIn("gate did not answer", err)
            self.assertNotIn("is off the VPN", out)
            up.append("gate")
            rc, out, err = self.run_cli("enroll", f.path, "annas-phone", "--remove")
            self.assertEqual((rc, names(), waits()), (0, [], {}), err)
            self.assertIn("annas-phone is off the VPN", out)
            self.assertEqual(self.run_cli("enroll", f.path, "annas-phone", "--remove")[0], 1)      # (there is none any more)

    def test_every_peer_of_a_machines_name_comes_off(self):
        """Two peers of one name, from a state of before: a removed machine keeps no way onto the VPN."""
        f = self.fleet({"defaults": self.base_defaults(domain="home", master=self.master()),
                        "hosts": {"gate": {"role": "master"}, "fig": {"role": "node", "node": {"vpn_ip": "10.8.0.9", "preset": "minimal"}}}})
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        cli.rolesmod.resolve_settings(roles["master"], fleet.hosts["gate"], ms)
        peers = wgplain.Peers(fleet, fleet.hosts["gate"])
        one = peers.create("fig.home")
        peers.create("lime")
        peers.state["clients"]["another"] = dict(peers.state["clients"][one["id"]], publicKey=wgplain.new_key()[1])
        peers.save()
        with mock.patch.object(wgplain, "push_all", lambda *a, **kw: []):
            cli.off_every_vpn(fleet, roles, ms, fleet.hosts["fig"], argparse.Namespace(master=None, ssh=None))
        self.assertEqual([c["name"] for c in wgplain.Peers(fleet, fleet.hosts["gate"]).clients()], ["lime"])

    def test_no_old_server_words(self):
        root = Path(tk.ROOT)
        for folder in ("lib", "gui", "docs"):
            for path in (root / folder).rglob("*"):
                if not path.is_file() or path.name == "CHANGELOG.md" or {"kiwimodules", "__pycache__"} & set(path.parts):
                    continue
                text = path.read_text(errors="ignore").replace(WARNING, "").replace("secrets/wg-easy", "").replace('"secrets", "wg-easy"', "")
                self.assertFalse("wg-easy" in text.lower(), path)
