"""The master's running VPN peers, from its report to Remove. A WireGuard key can have the same first eight
characters as another: only a person sees the short form."""
import contextlib
import io
import json
import os
import subprocess
import sys
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import Base, write  # noqa: E402
from test_masters import FLEET, wg_key  # noqa: E402
from kiwiserver import auditchain, cli, config, control, controlsync, facts, front, masters, ui, util, wgplain  # noqa: E402

A = wg_key(9)
B = A[:8] + wg_key(10)[8:]
REPORT = (facts.MARK + "\napplied=2026-12-01\npeers=2 0\nvpn_handshake=%s 1700000000\nvpn_handshake=%s 0\n"
          "vpn_ips=%s 10.10.0.5/32\nvpn_ips=%s 10.10.0.6/32\n") % (A, B, A, B)


class TestRunning(Base):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.tmp, "fleet.yaml")
        write(self.path, (FLEET % "").replace("node: {preset: minimal, vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.9}",
                                              "node: {preset: minimal}"))
        self.f = config.Fleet.load(self.path)
        self.master = self.f.hosts["crumble"]
        self.peers = wgplain.Peers(self.f, self.master)
        self.peers.save()
        self.report = os.path.join(self.tmp, "reports", "crumble.txt")
        write(self.report, REPORT)

    def cli(self, command, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(util, "QUIET", False):
            try:
                rc = cli.main([command, self.path, *args])
            except SystemExit as e:
                rc = e.code
        self.assertFalse(rc, err.getvalue())
        return out.getvalue() if "--porcelain" in args else err.getvalue()

    def test_validate_and_both_views_use_the_same_report_without_changing_anything(self):
        had = util.read_bytes(self.peers.path)
        folder = os.path.dirname(self.report)
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=folder), mock.patch.object(cli.remote, "run", side_effect=AssertionError):
            said = json.loads(self.cli("status", "crumble", "--reports", folder, "--porcelain"))["hosts"][0]
            m = ui.machine("crumble", {"role": "master"}, said)
            parts = ui.machine_overview(m)
            by_side = [[r for p in ui.for_side(parts, side) if p.get("key") == "unknown-peers" for r in p["rows"]] for side in ("app", "page")]
            self.assertEqual(len(by_side[0]), 1)
            self.assertEqual(*by_side)
            rows = by_side[0][0]["expand"]
            self.assertEqual(len(rows), 2)
            warnings = json.loads(self.cli("validate", "crumble", "--porcelain"))["warnings"]
            plain = self.cli("validate", "crumble")
            for r, k, ip, when in zip(rows, (A, B), ("10.10.0.5", "10.10.0.6"), (util.at(1700000000, "%d %b %Y %H:%M"), "never")):
                for word in (k[:8], ip, when):
                    self.assertIn(word, r["title"] + r["sub"])
                    self.assertIn(word, plain)
                    self.assertTrue(any("crumble" in w and word in w for w in warnings))
                self.assertNotIn(k, plain)
                b, = r["buttons"]
                self.assertEqual((b["label"], b["do"]), ("Remove", "peer-remove:%s:crumble" % k))
                self.assertIn("crumble", b["ask"][0])
                self.assertIn(ip, " ".join(b["ask"]))
            self.assertNotIn(A[:8], self.cli("validate", "papaya"))
            os.utime(self.report, (1, 1))
            self.assertNotIn(A[:8], self.cli("validate", "crumble"))
        self.assertEqual(util.read_bytes(self.peers.path), had)

    def test_validate_finds_reports_here_and_on_a_control_node(self):
        with mock.patch.dict(os.environ, XDG_RUNTIME_DIR=self.tmp, KIWI_AGENT_REPORTS=""):
            where = os.path.join(control.runtime_dir(self.path), "reports", "crumble.txt")
            write(where, REPORT)
            self.assertIn(A[:8], self.cli("validate", "crumble"))
            status = {"time": time.time(), "hosts": [{"host": "crumble", "ok": True, "facts": {"unknown_peers": facts.parse(REPORT)["vpn_peers"]}}]}
            os.remove(where)
            path = os.path.join(control.runtime_dir(self.path), "status.json")
            write(path, json.dumps(status))
            self.assertIn(A[:8], self.cli("validate", "crumble"))
            write(path, json.dumps(status).replace('"handshake"', '"missing"'))
            self.assertNotIn(A[:8], self.cli("validate", "crumble"))
            os.remove(path)
            with mock.patch.object(controlsync, "remote_of", return_value={"controller": "pixel"}), mock.patch.object(controlsync, "status_api", return_value=status):
                self.assertIn(A[:8], self.cli("validate", "crumble"))
                status["time"] = 1
                self.assertNotIn(A[:8], self.cli("validate", "crumble"))

    def server(self):
        # The real shell on the far side of remote.run, with a VPN server that keeps just the keys on wg0.
        d = os.path.join(self.tmp, "mine-vpn-server")
        self.conf, self.state = [os.path.join(d, "wg0." + ext) for ext in ("conf", "json")]
        self.live = os.path.join(self.tmp, "live")
        write(self.live, A + "\n" + B + "\n")
        write(self.conf, "[Interface]\nPrivateKey = private\n# by hand\n[Peer]\nPublicKey=" + A + "\nAllowedIPs=10.10.0.5/32\n"
                         "# keep this\n[Peer]\nPublicKey = " + B + "\nAllowedIPs = 10.10.0.6/32\n")
        self.peers.state["clients"] = {"one": {"name": "gone", "publicKey": A, "address": "10.10.0.5"},
                                       "two": {"name": "gone", "publicKey": B, "address": "10.10.0.6"}}
        self.peers.save()
        write(self.state, util.read_text(self.peers.path))
        runtime = os.path.join(self.tmp, "podman")
        write(runtime, """#!/bin/sh
[ "$1 $2" = "exec mine-vpn-server" ] || exit 1
shift 2
case "$*" in
    "wg show wg0 public-key") echo "$SERVER" ;;
    "wg show wg0 peers") cat "$LIVE" ;;
    "wg show wg0 latest-handshakes") awk '{print $1, 0}' "$LIVE" ;;
    "wg show wg0 allowed-ips") awk '{print $1, "(none)"}' "$LIVE" ;;
    "wg set wg0 peer "*" remove") grep -vxF "$5" "$LIVE" > "$LIVE.tmp"; mv "$LIVE.tmp" "$LIVE" ;;
    *) exit 1 ;;
esac
""")
        os.chmod(runtime, 0o700)

        def run(tgt, script, data=None, **kw):
            self.assertEqual(tgt, "core@crumble")
            r = subprocess.run(["sh", "-c", script], input=data, capture_output=True,
                               env=dict(os.environ, STACK_RUNTIME=runtime, STACK_PREFIX="mine", STACK_DIR=self.tmp,
                                        SERVER=self.peers.state["server"]["publicKey"], LIVE=self.live))
            if r.returncode:
                raise util.KiwiError(r.stderr.decode())
            return r.stdout
        self.enterContext(mock.patch.object(cli.remote, "reach", lambda h: "core@" + h.name))
        return self.enterContext(mock.patch.object(cli.remote, "run", side_effect=run))

    def test_only_the_chosen_key_on_this_master_in_memory_and_on_disk(self):
        self.server()
        self.f.seed()
        standby = wgplain.conf_path(self.f, "crumble-b")
        had = util.read_bytes(standby)
        self.cli("masters", "crumble", "--remove-peer", A, "--yes")
        self.assertEqual(util.read_text(self.live), B + "\n")
        self.assertIn("# keep this\n[Peer]\nPublicKey = " + B, util.read_text(self.conf))
        for path in (self.conf, wgplain.conf_path(self.f, "crumble")):
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))
        for path in (self.state, self.peers.path):
            self.assertEqual(json.loads(util.read_text(path))["clients"], {"two": self.peers.state["clients"]["two"]})
        self.assertEqual(util.read_bytes(standby), had)
        path = os.path.join(self.tmp, "control", "audit.jsonl")
        line = json.loads(util.read_text(path))
        self.assertEqual((line["what"], line["hosts"], line["key"]), ("peer-remove", ["crumble"], A))
        self.assertEqual(auditchain.verify(path, auditchain.keys(self.tmp))["signed"], 1)

    def test_a_peer_only_on_wg0_and_another_added_while_the_page_was_open(self):
        run = self.server()
        had = {p: util.read_bytes(p) for p in (self.conf, self.state, self.peers.path)}
        write(self.live, A + "\n" + B + "\n" + wg_key(11) + "\n")
        # A reload of the file would drop the third key too. Removing that one alone needs no file change.
        with self.assertRaises(util.KiwiError):
            self.remove(A)
        self.assertIn(A, util.read_text(self.live))
        self.remove(wg_key(11))
        self.assertEqual(util.read_text(self.live), A + "\n" + B + "\n")
        run_script = run.side_effect
        def meanwhile(tgt, script, data=None, **kw):
            if data:
                write(self.live, util.read_text(self.live) + wg_key(12) + "\n")
            return run_script(tgt, script, data, **kw)
        run.side_effect = meanwhile
        with self.assertRaises(util.KiwiError):
            self.remove(A)
        for path, before in had.items():
            self.assertEqual(util.read_bytes(path), before)
        write(self.live, A + "\n" + B + "\n")
        def changed(tgt, script, data=None, **kw):
            if data:
                write(self.conf, util.read_text(self.conf) + "# a change\n")
            return run_script(tgt, script, data, **kw)
        run.side_effect = changed
        with self.assertRaises(util.KiwiError):
            self.remove(A)
        self.assertEqual(util.read_bytes(self.conf), had[self.conf] + b"# a change\n")
        self.assertEqual(util.read_text(self.live), A + "\n" + B + "\n")

    def remove(self, key, easy=False):
        self.master.modules = ["vpn-server"]
        self.master.module_settings = {"vpn-server": {"wg_easy": easy, "wg_password": "w"}}
        cli.remove_peer(self.master, key)

    def test_wg_easy_must_still_have_that_key_under_that_id(self):
        self.server()
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        api.clients.return_value = [{"id": "one", "publicKey": wg_key(14)}, {"id": "two", "publicKey": B}]
        def drop(cid):
            self.assertEqual(cid, "one")
            state = json.loads(util.read_text(self.state))
            del state["clients"][cid]
            write(self.state, json.dumps(state))
            write(self.conf, wgplain.server_conf(state, "crumble"))
            write(self.live, B + "\n")
        api.delete.side_effect = drop
        with self.assertRaises(util.KiwiError):
            self.remove(A, True)
        api.delete.assert_not_called()
        api.clients.return_value[0]["publicKey"] = A
        self.remove(A, True)
        api.delete.assert_called_once_with("one")
        for path in (self.live, self.conf, self.state, self.peers.path):
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))

    def test_a_joined_computer_asks_the_control_node_without_sending_its_own_copy(self):
        with mock.patch.object(controlsync, "remote_of", return_value={"controller": "pixel"}), \
                mock.patch.object(controlsync, "run_api", return_value=True) as job:
            self.cli("masters", "crumble", "--remove-peer", A, "--yes")
            job.assert_called_once_with(self.tmp, "fleet.yaml", "peer-remove", ["crumble"], at=A, bare=True, confirmed=True)

    def test_configured_machine_and_exit_keys_and_an_unreadable_config(self):
        said = facts.parse(REPORT)["vpn_peers"]
        def unknown():
            return masters.unknown_running(self.f, "crumble", said)
        path = self.f.resolve_path("secrets/elsewhere.conf")
        self.f.hosts["papaya"].role_settings_raw["mesh"] = {"config_b": "secrets/elsewhere.conf"}
        self.assertEqual(unknown(), [])
        write(path, "[Interface]\n# PublicKey = %s\nPrivateKey =\n" % A)
        self.assertEqual(unknown(), said[1:])
        self.master.role_settings_raw["vpn-client"]["wireguard_config"] = "secrets/exit.conf"
        write(self.f.resolve_path("secrets/exit.conf"), "[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\n" % (wg_key(2), B))
        self.assertEqual(unknown(), [])
        del self.master.role_settings_raw["vpn-client"]["wireguard_config"]
        self.master.role_settings_raw["vpn-server"]["server_config"] = "secrets/mine.conf"
        write(self.f.resolve_path("secrets/mine.conf"), "[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\n" % (wg_key(2), B))
        self.assertEqual(unknown(), [])
        del self.master.role_settings_raw["vpn-server"]["server_config"]
        write(path, "broken")
        self.assertEqual(unknown(), [])

    def test_a_stale_pair_loses_only_the_selected_key(self):
        self.server()
        client = self.peers.state["clients"]["one"]
        client["next"] = {"publicKey": wg_key(11), "preSharedKey": wg_key(12)}
        self.peers.save()
        conf, state = util.read_bytes(wgplain.conf_path(self.f, "crumble")), util.read_bytes(self.peers.path)
        for gone, stays in ((A, wg_key(11)), (wg_key(11), A)):
            text, saved, _keys = wgplain.without_peer(conf, state, gone)
            self.assertNotIn(gone.encode(), text)
            self.assertIn(stays.encode(), text)
            clients = json.loads(saved)["clients"]
            self.assertEqual(clients["one"]["publicKey"], stays)
            self.assertNotIn("next", clients["one"])
            self.assertEqual(clients["two"]["publicKey"], B)

    def test_rechecks_ownership_and_the_running_interface_before_any_change(self):
        run = self.server()
        self.assertFalse(front.reads("masters", ["crumble"], {"remove_peer", "yes"}))
        def refused(key, host="crumble", yes=True):
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                try:
                    rc = cli.main(["masters", self.path, host, "--remove-peer", key] + (["--yes"] if yes else []))
                except SystemExit as e:
                    rc = e.code
            self.assertTrue(rc)
        refused(A, yes=False)
        refused(A[:8])
        refused(A, "papaya")
        refused(A, "crumble-b")
        run.assert_not_called()
        write(self.live, B + "\n")              # an old page
        refused(A)
        write(self.live, A + "\n" + B + "\n")
        write(self.f.resolve_path("secrets/devices/found.pub"), A)
        refused(A)
        write(self.f.resolve_path("secrets/devices/found.pub"), "bad")
        refused(A)
        self.assertEqual(util.read_text(self.live), A + "\n" + B + "\n")
        for path in (self.conf, self.peers.path, self.state):
            self.assertIn(A, util.read_text(path))
