"""What a fleet file can ask of the VPN server, and what the controllers offer."""
import base64
import json
from pathlib import Path
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import remote, util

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

    def test_no_old_server_words(self):
        root = Path(tk.ROOT)
        for folder in ("lib", "gui", "docs"):
            for path in (root / folder).rglob("*"):
                if not path.is_file() or path.name == "CHANGELOG.md" or {"kiwimodules", "__pycache__"} & set(path.parts):
                    continue
                text = path.read_text(errors="ignore").replace(WARNING, "").replace("secrets/wg-easy", "").replace('"secrets", "wg-easy"', "")
                self.assertFalse("wg-easy" in text.lower(), path)
