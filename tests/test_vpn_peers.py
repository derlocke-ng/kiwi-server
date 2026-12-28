"""The master's running VPN peers, from its report to Remove. A WireGuard key can have the same first eight
characters as another: only a person sees the short form."""
import contextlib
import io
import json
import os
import subprocess
import sys
import time
from types import SimpleNamespace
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
        write(self.path, (FLEET % "").replace("wireguard_private_key: k,", "wireguard_private_key: " + wg_key(20) + ",").replace("node: {preset: minimal, vpn-client: {wireguard_config: secrets/wg.conf}, vpn_ip: 10.10.0.9}",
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
                rc = cli.main([command, self.path, *args] if command != "device" else [command, args[0], self.path, *args[1:]])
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
                self.assertIn("every master", " ".join(b["ask"]))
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
            self.assertIn("VPN peer check failed", self.cli("validate", "crumble"))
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
        write(self.conf, "[Interface]\nPrivateKey = " + self.peers.state["server"]["privateKey"] + "\n# by hand\n[Peer]\nPublicKey=" + A + "\nAllowedIPs=10.10.0.5/32\n"
                         "# keep this\n[Peer]\nPublicKey = " + B + "\nAllowedIPs = 10.10.0.6/32\n")
        self.peers.state["clients"] = {"one": {"name": "gone", "publicKey": A, "address": "10.10.0.5"},
                                       "two": {"name": "gone", "publicKey": B, "address": "10.10.0.6"}}
        self.peers.save()
        write(self.state, util.read_text(self.peers.path))
        runtime = os.path.join(self.tmp, "podman")
        self.servers = {"core@crumble": (self.tmp, self.peers.state["server"]["publicKey"])}
        self.stop_at = ""
        write(runtime, """#!/bin/sh
if [ -f "$LIVE.stopped" ]; then [ "$1" = ps ] && exit 0; exit 1; fi
[ "$1 $2" = "exec mine-vpn-server" ] || exit 1
shift 2
case "$*" in
    "wg show wg0 public-key") echo "$SERVER" ;;
    "wg show wg0 peers")
        if [ "$FAIL" = "unreadable" ] && ! grep -qxF "$GONE" "$LIVE"; then touch "$LIVE.failed"; exit 1; fi
        if [ "$FAIL" = "after" ] && ! grep -qxF "$GONE" "$LIVE" && [ ! -e "$LIVE.failed" ]; then touch "$LIVE.failed"; exit 1; fi
        cat "$LIVE" ;;
    "wg show wg0 latest-handshakes") awk '{print $1, 0}' "$LIVE" ;;
    "wg show wg0 allowed-ips") awk '{print $1, "(none)"}' "$LIVE" ;;
    "wg set wg0 peer "*" remove")
        if [ "$FAIL" = "set" ]; then touch "$LIVE.failed"; exit 1; fi
        grep -vxF "$5" "$LIVE" > "$LIVE.tmp"; mv "$LIVE.tmp" "$LIVE"
        if [ "$FAIL" = "reply" ]; then touch "$LIVE.failed"; exit 1; fi ;;
    *) exit 1 ;;
esac
""")
        os.chmod(runtime, 0o700)

        move = os.path.join(self.tmp, "mv")
        write(move, """#!/bin/sh
for last do :; done
if [ "$last" = "$STACK_DIR/mine-vpn-server/wg0.$FAIL" ]; then touch "$LIVE.failed"; exit 1; fi
exec /bin/mv "$@"
""")
        os.chmod(move, 0o700)

        def run(tgt, script, data=None, **kw):
            if tgt not in self.servers:
                raise cli.remote.Unreachable("away")
            folder, public = self.servers[tgt]
            r = subprocess.run(["sh", "-c", script], input=data, capture_output=True,
                               env=dict(os.environ, STACK_RUNTIME=runtime, STACK_PREFIX="mine", STACK_DIR=folder,
                                        SERVER=public, LIVE=os.path.join(folder, "live"), GONE=A, FAIL=self.stop_at,
                                        PATH=self.tmp + ":" + os.environ["PATH"]))
            if r.returncode:
                raise util.KiwiError(r.stderr.decode())
            return r.stdout
        self.enterContext(mock.patch.object(cli.remote, "reach", lambda h: "core@" + h.name))
        return self.enterContext(mock.patch.object(cli.remote, "run", side_effect=run))

    def test_only_the_chosen_key_in_memory_and_on_disk(self):
        self.server()
        self.f.seed()
        standby = wgplain.conf_path(self.f, "crumble-b")
        write(standby, util.read_text(standby) + "# standby note\n")
        said = self.cli("masters", "crumble", "--remove-peer", A, "--yes")
        self.assertIn("crumble-b", said)
        self.assertEqual(util.read_text(self.live), B + "\n")
        self.assertIn("# keep this\n[Peer]\nPublicKey = " + B, util.read_text(self.conf))
        for path in (self.conf, wgplain.conf_path(self.f, "crumble")):
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))
        for path in (self.state, self.peers.path):
            self.assertEqual(json.loads(util.read_text(path))["clients"], {"two": self.peers.state["clients"]["two"]})
        self.assertEqual(util.read_text(standby), util.read_text(wgplain.conf_path(self.f, "crumble")) + "# standby note\n")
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
        # The names in wg-easy's wg0.conf, as in its saveConfig (test_kiwiserver).
        write(self.conf, util.read_text(self.conf).replace("# by hand", "# Client: gone (one)").replace("# keep this", "# Client: gone (two)"))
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
        with self.assertRaisesRegex(util.KiwiError, "elsewhere.conf"):
            unknown()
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
        with self.assertRaisesRegex(util.KiwiError, "elsewhere.conf"):
            unknown()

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
            self.assertIn(b"AllowedIPs = 10.10.0.5/32", text.split(stays.encode(), 1)[1].split(b"[Peer]", 1)[0])
            clients = json.loads(saved)["clients"]
            self.assertEqual(clients["one"]["publicKey"], stays)
            self.assertNotIn("next", clients["one"])
            self.assertEqual(clients["two"]["publicKey"], B)
            # Plain WireGuard has only wg0.conf on the master.
            self.assertEqual(wgplain.without_peer(conf, b"", gone)[0], text)

    def test_rechecks_ownership_and_the_running_interface_before_any_change(self):
        run = self.server()
        self.assertFalse(front.reads("masters", ["crumble"], {"remove_peer", "yes"}))
        def refused(key, reason, host="crumble", yes=True):
            with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
                try:
                    rc = cli.main(["masters", self.path, host, "--remove-peer", key] + (["--yes"] if yes else []))
                except SystemExit as e:
                    rc = e.code
            self.assertTrue(rc)
            self.assertIn(reason, err.getvalue())
        refused(A, "every master", yes=False)
        refused(A[:8], "Confirm")
        refused(A, "master in use", "papaya")
        refused(A, "master in use", "crumble-b")
        run.assert_not_called()
        write(self.live, B + "\n")              # an old page
        refused(A, "no longer")
        write(self.live, A + "\n" + B + "\n")
        write(self.f.resolve_path("secrets/devices/found.pub"), A)
        refused(A, "belongs")
        write(self.f.resolve_path("secrets/devices/found.pub"), "bad")
        refused(A, "found.pub")
        self.assertEqual(util.read_text(self.live), A + "\n" + B + "\n")
        for path in (self.conf, self.peers.path, self.state):
            self.assertIn(A, util.read_text(path))
        os.remove(self.f.resolve_path("secrets/devices/found.pub"))
        self.remove(A)
        self.assertEqual(util.read_text(self.live), B + "\n")

    def test_inline_and_kept_keys_of_a_machine_keep_its_peer(self):
        self.server()
        private = wg_key(17)
        public = cli.wgeasy.public_key(private)
        text = util.read_text(self.path).replace("node: {preset: minimal}", "node: {modules: [vpn-client], vpn_ip: 10.10.0.9, "
                 "vpn-client: {wireguard_private_key: %s, wireguard_addresses: 10.10.0.9/32, wireguard_public_key: %s, "
                 "wireguard_endpoint_ip: 192.0.2.1, vpn_endpoint_port: 51820}}" % (private, B))
        write(self.live, public + "\n" + B + "\n")
        for path in (self.conf, self.state, self.peers.path, wgplain.conf_path(self.f, self.master.name)):
            write(path, util.read_text(path).replace(A, public))
        for kept in (False, True):
            write(self.path, text.replace(private, '""') if kept else text)
            if kept:
                write(self.f.resolve_path("secrets/pins.json"), json.dumps({"papaya.kiwi/vpn-client/wireguard_private_key": private}))
            f = config.Fleet.load(self.path)
            h = f.hosts["papaya"]
            cli.rolesmod.resolve_settings(self.roles["node"], h, self.ms)
            self.assertEqual(h.module_settings["vpn-client"]["wireguard_private_key"], private)
            with self.subTest(kept=kept), self.assertRaisesRegex(util.KiwiError, "belongs"):
                self.remove(public)
            self.assertIn(public, util.read_text(self.live))
            self.assertEqual(masters.unknown_running(f, "crumble", [{"key": B}]), [])

    def test_a_client_key_from_the_preset_is_checked_again(self):
        self.server()
        private = wg_key(25)
        public = cli.wgeasy.public_key(private)
        self.roles["node"].presets["minimal"]["module_defaults"]["vpn-client"] = {"wireguard_private_key": private}
        write(self.path, util.read_text(self.path).replace("node: {preset: minimal}", "node: {preset: minimal, modules: [vpn-client]}"))
        write(self.live, util.read_text(self.live) + public + "\n")
        with mock.patch.object(cli.rolesmod, "discover", return_value=self.roles), self.assertRaisesRegex(util.KiwiError, "belongs"):
            self.remove(public)
        self.assertIn(public, util.read_text(self.live))

    def test_declared_peers_and_damaged_sections(self):
        self.server()
        write(self.path, util.read_text(self.path).replace("wg_password: w", "wg_password: w, server_config: secrets/declared.conf"))
        for section in ("[Peer] # desk", "[peer]", "[Peer", "[Other]", "", "[Peer]\nPrivateKey ="):
            write(self.f.resolve_path("secrets/declared.conf"), "[Interface]\nPrivateKey=%s\n%s\npublickey = %s # desk\n" % (wg_key(2), section, A))
            with self.subTest(section=section), self.assertRaisesRegex(util.KiwiError, "belongs" if section in ("[Peer] # desk", "[peer]") else "declared.conf"):
                self.remove(A)
            self.assertIn(A, util.read_text(self.live))

    def test_each_device_key_must_agree(self):
        self.server()
        path = self.f.resolve_path("secrets/devices/desk")
        private = wg_key(22)
        public = cli.wgeasy.public_key(private)
        write(path + ".pub", public)
        write(path + ".conf", "[Interface]\nPrivateKey =\n")
        said = [{"key": public}, {"key": B}]
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said[1:])
        for comment, side in (("", A), ("# PublicKey = %s" % A, public), ("# PublicKey = bad", public)):
            write(path + ".pub", side)
            write(path + ".conf", "[Interface]\n%s\nPrivateKey = %s\n" % (comment, private))
            with self.subTest(comment=comment), self.assertRaisesRegex(util.KiwiError, "desk"):
                self.remove(B)
            self.assertIn(B, util.read_text(self.live))
        write(path + ".conf", "[Interface]\n# PublicKey = %s\nPrivateKey = %s\n" % (public, private))
        self.remove(B)

    def test_master_knows_a_machine_or_join_only_there_and_its_next_key(self):
        self.server()
        state = json.loads(util.read_text(self.state))
        write(self.peers.path, json.dumps(dict(state, clients={})))
        write(self.f.resolve_path("control/phone-codes.json"), json.dumps({"phone-join": {"until": time.time() + 120}}))
        for owner in ("papaya.kiwi", "join-papaya", "phone-join"):
            state["clients"] = {"other": {"name": owner, "publicKey": A, "next": {"publicKey": B}}}
            write(self.state, json.dumps(state))
            for key in (A, B):
                with self.subTest(owner=owner, key=key), self.assertRaisesRegex(util.KiwiError, "belongs"):
                    self.remove(key)
                self.assertIn(key, util.read_text(self.live))

    def test_contradictory_master_record_blocks_even_another_key(self):
        self.server()
        state = json.loads(util.read_text(self.state))
        state["clients"]["two"]["publicKey"] = wg_key(24)
        write(self.state, json.dumps(state))
        with self.assertRaisesRegex(util.KiwiError, "disagree"):
            self.remove(A)
        self.assertIn(A, util.read_text(self.live))

    def test_plain_master_with_just_its_wireguard_file(self):
        self.server()
        os.remove(self.state)
        state = json.loads(util.read_text(self.peers.path))
        state["clients"]["one"]["name"] = "papaya.kiwi"
        write(self.conf, wgplain.server_conf(state, "crumble"))
        with self.assertRaisesRegex(util.KiwiError, "belongs|disagree"):
            self.remove(A)
        self.assertIn(A, util.read_text(self.live))
        write(self.conf, wgplain.server_conf(self.peers.state, "crumble"))
        self.remove(B)
        self.assertEqual(util.read_text(self.live), A + "\n")

    def test_phones_waiting_keys_and_rotation_files(self):
        said = [{"key": A}, {"key": B}]
        for path, text in (("secrets/controllers.json", json.dumps({"controllers": {"kiwi": {"device": {"name": "phone", "key": A}}}})),
                           ("control/controller-persons.json", json.dumps({"controllers": {"kiwi": {"device": {"name": "phone", "key": A}}}})),
                           (".kiwi-state.json", json.dumps({"vpn_off": {"crumble": {"desk": A}}})),
                           ("secrets/wg-easy/crumble.next.key", wg_key(31))):
            write(self.f.resolve_path(path), text)
            with self.subTest(path=path):
                key = cli.wgeasy.public_key(text) if path.endswith(".key") else A
                self.assertEqual(masters.unknown_running(self.f, "crumble", [{"key": key}, said[1]]), said[1:])
            os.remove(self.f.resolve_path(path))

    def test_a_phone_record_and_its_file_must_agree(self):
        write(self.f.resolve_path("secrets/devices/phone.pub"), A)
        write(self.f.resolve_path("secrets/controllers.json"), json.dumps({"controllers": {"kiwi": {"device": {"name": "phone", "key": B, "until": time.time() + 300}}}}))
        with self.assertRaisesRegex(util.KiwiError, "disagree"):
            masters.unknown_running(self.f, "crumble", [{"key": wg_key(19)}])

    def test_wg_easy_must_agree_before_deleting_anything(self):
        self.server()
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        api.clients.return_value = [{"id": "one", "publicKey": A}, {"id": "two", "publicKey": wg_key(11)}]
        with mock.patch.object(cli.backupmod, "give_back", side_effect=util.KiwiError("too late")), self.assertRaisesRegex(util.KiwiError, "first"):
            self.remove(A, True)
        api.delete.assert_not_called()
        self.assertIn(B, util.read_text(self.live))

    def test_wg_easy_must_not_switch_another_client_off(self):
        self.server()
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        api.clients.return_value = [{"id": "one", "publicKey": A}, {"id": "two", "publicKey": B, "enabled": False}]
        with self.assertRaisesRegex(util.KiwiError, "disagree"):
            self.remove(A, True)
        api.delete.assert_not_called()

    def test_the_name_in_wg_easy_cannot_contradict_its_file(self):
        self.server()
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        api.clients.return_value = [{"id": "one", "publicKey": A, "name": "papaya.kiwi"}, {"id": "two", "publicKey": B}]
        with self.assertRaisesRegex(util.KiwiError, "disagree"):
            self.remove(A, True)
        api.delete.assert_not_called()

    def test_wg_easy_is_asked_even_with_no_matching_record_on_disk(self):
        self.server()
        state = json.loads(util.read_text(self.state))
        del state["clients"]["one"]
        write(self.state, json.dumps(state))
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        api.clients.return_value = [{"id": "one", "publicKey": A}, {"id": "two", "publicKey": B}]
        with self.assertRaisesRegex(util.KiwiError, "wg-easy"):
            self.remove(A, True)
        api.clients.assert_called_once()
        api.delete.assert_not_called()
        self.assertIn(A, util.read_text(self.live))

    def test_add_and_enrol_wait_until_removal_is_done(self):
        from concurrent.futures import ThreadPoolExecutor
        self.server()
        self.master.modules = ["vpn-server"]
        def add():
            cli.setupmod.add_host(self.path, "new", "node")
        def enrol():
            cli.enroll_one(SimpleNamespace(fleet=self.path, name="desk", remove=False, group=None, existing=False, master=None, api=None,
                                           address=None, ssh=None, mtu=None, split=False, qr=False))
        page = mock.Mock(fleet_path=self.path, _own_lock=contextlib.nullcontext(), lock=contextlib.nullcontext())
        page.own_device.return_value = {"name": "phone", "group": "devices"}
        page.devices.return_value = []
        page.add_device.return_value = ""
        def phone():
            control.Control.add_own_device(page, "person", "phone", "", False, A, True)
        with ThreadPoolExecutor(3) as pool, mock.patch.object(wgplain, "push_all", return_value=[]):
            before = wgplain.remove_on
            pending = []
            def during(*args):
                pending.extend(pool.submit(fn) for fn in (add, enrol, phone))
                for future in pending:
                    with self.assertRaises(TimeoutError):
                        future.result(timeout=.2)
                before(*args)
            with mock.patch.object(wgplain, "remove_on", during):
                cli.remove_peer(self.master, A)
            for future in pending:
                future.result(timeout=10)
        page._own_put.assert_called_once_with("phone", key=A)
        self.assertIn("new", config.Fleet.load(self.path).hosts)
        self.assertTrue(os.path.isfile(self.f.resolve_path("secrets/devices/desk.conf")))

    def test_failed_remote_write_is_not_a_success_in_activity(self):
        self.server()
        self.master.modules = ["vpn-server"]
        with mock.patch.object(wgplain, "remove_on", side_effect=util.KiwiError("changed")), self.assertRaisesRegex(util.KiwiError, "changed"):
            cli.remove_peer(self.master, A, audit=True)
        path = os.path.join(self.tmp, "control", "audit.jsonl")
        if os.path.exists(path):
            self.assertNotIn("peer-remove", [json.loads(line)["what"] for line in util.read_text(path).splitlines()])

    def test_rejected_login_reports_only_operation_and_status(self):
        import urllib.error
        api = cli.wgeasy.WgEasy("http://localhost", "very-private")
        for body in (b'{"error":"very-private"}', b'["very-private"]', b"very-private"):
            error = urllib.error.HTTPError(api.url, 403, "refused", {}, io.BytesIO(body))
            with mock.patch.object(api.opener, "open", side_effect=error), self.assertRaises(util.KiwiError) as caught:
                api.login()
            self.assertIn("403", str(caught.exception))
            self.assertIn("session", str(caught.exception))
            self.assertNotIn("very-private", str(caught.exception))

    def test_window_logs_only_the_start_but_sends_the_full_key(self):
        import shlex
        from test_app_changes import window_part
        process = mock.Mock(stdout=[], wait=lambda: 0)
        popen = mock.Mock(return_value=process)
        ns = dict(shlex=shlex, cli_env=dict, agent_ask=mock.Mock(), split_names=mock.Mock(), CLASSIC_UI=False,
                  GLib=SimpleNamespace(timeout_add_seconds=mock.Mock(), idle_add=lambda fn, *args: fn(*args)),
                  threading=SimpleNamespace(Thread=lambda target, daemon: SimpleNamespace(start=target)), subprocess=subprocess)
        w = mock.Mock(busy=False, cli="kiwi-server", via_control_node=mock.Mock(return_value=None), ui_local={})
        w.doc.path = self.path
        window_part("ui_action", ns)(w, "peer-remove:%s:crumble" % A)()
        cmd, message = w.spawn.call_args.args
        self.assertIn("every master", message)
        self.assertEqual(cmd, ["masters", self.path, "crumble", "--remove-peer", A, "--yes"])
        with mock.patch.object(subprocess, "Popen", popen):
            window_part("spawn", ns)(w, cmd, message)
        self.assertIn(A, popen.call_args.args[0])
        logged = w.append_log.call_args.args[0]
        self.assertIn(A[:8], logged)
        self.assertNotIn(A, logged)

    def test_bad_report_or_owner_is_a_warning_in_both_views_and_validation(self):
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=os.path.dirname(self.report)):
            for bad in (REPORT.split("vpn_ips=")[0], REPORT.replace("/32", "/99"), REPORT):
                write(self.report, bad)
                if bad == REPORT:
                    write(self.f.resolve_path("secrets/devices/lost.pub"), "bad")
                with self.subTest(bad=bad):
                    got = json.loads(self.cli("status", "crumble", "--reports", os.path.dirname(self.report), "--porcelain"))["hosts"][0]
                    self.assertNotIn("unknown_peers", got["facts"])
                    self.assertIn("VPN peer check failed", got["facts"]["vpn_error"])
                    self.assertIn("VPN peer check failed", self.cli("validate", "crumble"))
                    view = ui.machine_overview(ui.machine("crumble", {"role": "master"}, got))
                    for side in ("page", "app"):
                        self.assertIn("VPN peer check failed", json.dumps(ui.for_side(view, side)))

    def test_unreadable_report_or_saved_list_also_warns_without_a_live_list(self):
        with mock.patch.dict(os.environ, XDG_RUNTIME_DIR=self.tmp, KIWI_AGENT_REPORTS=""):
            where = os.path.join(control.runtime_dir(self.path), "reports", "crumble.txt")
            os.makedirs(where)
            self.assertIn("crumble: VPN peer check failed", self.cli("validate", "crumble"))
            os.rmdir(where)
            write(self.peers.path, "{")
            self.assertIn("crumble: VPN peer check failed", self.cli("validate", "crumble"))

    def test_bad_cache_keeps_the_other_master_and_uses_its_own_time(self):
        masters.in_use(self.f, "crumble-b")
        f = config.Fleet.load(self.path)
        wgplain.Peers(f, f.hosts["crumble-b"]).save()
        one, two = facts.parse(REPORT)["vpn_peers"]
        st = {"time": time.time(), "hosts": [{"host": n, "ok": True, "facts": {"unknown_peers": [p]}}
                                            for n, p in (("crumble", one), ("crumble-b", dict(two, handshake=None)))]}
        with mock.patch.object(controlsync, "remote_of", return_value=True), mock.patch.object(controlsync, "status_api", return_value=st):
            before = self.cli("validate")
            st["hosts"][1]["facts"]["unknown_peers"] = [two]
            st["hosts"][0]["seen"] = 1
            after = self.cli("validate")
        self.assertIn("crumble: Unknown VPN peer", before)
        self.assertIn("crumble-b: VPN peer check failed", before)
        self.assertIn("crumble-b: Unknown VPN peer", after)
        self.assertNotIn("crumble: Unknown VPN peer", after)

    def test_validation_reports_a_master_that_did_not_answer(self):
        st = {"time": time.time(), "hosts": [{"host": "crumble", "ok": False, "facts": {}}]}
        with mock.patch.object(controlsync, "remote_of", return_value=True), mock.patch.object(controlsync, "status_api", return_value=st):
            self.assertIn("crumble: VPN peer check failed", self.cli("validate", "crumble"))
            st["hosts"][0].update(ok=True, facts={"peers": {"total": 2, "recent": 1}})
            self.assertIn("crumble: VPN peer check failed", self.cli("validate", "crumble"))

    def test_a_failed_cached_check_never_offers_remove(self):
        good = {"unknown_peers": facts.parse(REPORT)["vpn_peers"]}
        page = SimpleNamespace(run=self.tmp, opened=dict)
        for bad in (dict(good, vpn_error=facts.VPN_FAILED), {"unknown_peers": [{}]}):
            write(os.path.join(self.tmp, "status.json"), json.dumps({"hosts": [{"host": n, "state": "ok", "facts": f}
                                                                            for n, f in (("lime", bad), ("pear", good))]}))
            lime, pear = control.Control.status(page)["hosts"]
            self.assertNotIn("unknown_peers", lime["facts"])
            self.assertEqual(lime["state"], "warn")
            self.assertIn("VPN peer check failed", str(lime["problems"]))
            self.assertEqual(pear["facts"], good)

    def test_joined_status_checks_each_machines_time(self):
        args = SimpleNamespace(hosts=[], ssh=False, porcelain=True)
        st = {"time": time.time(), "hosts": [{"host": n} for n in self.f.names()]}
        with mock.patch.object(controlsync, "remote_of", return_value=True), mock.patch.object(controlsync, "status_api", return_value=st):
            self.assertIsNotNone(cli.status_from_control(self.f, args))
            st["hosts"][0]["seen"] = None
            self.assertIsNotNone(cli.status_from_control(self.f, args))
            st["hosts"][0]["seen"] = 1
            self.assertIsNone(cli.status_from_control(self.f, args))

    def test_removed_device_and_its_replacement(self):
        # The control node keeps the person's choices, and even an old copy can still name the phone.
        saved = self.f.resolve_path("secrets/controllers.json")
        copy = self.f.resolve_path("control/controller-persons.json")
        history = self.f.resolve_path("control/kiwi-phones.json")
        path = self.f.resolve_path("secrets/devices/phone.pub")
        said = [{"key": k} for k in (A, B, wg_key(25))]
        for command in (("device", "remove"), ("enroll", "--remove"), ("page", "")):
            with self.subTest(command=command), mock.patch.object(wgplain, "push_all", return_value=[]):
                self.cli("enroll", "phone", "--public-key", A)
                device = {"name": "phone", "key": A, "until": time.time() + 300, "group": "family"}
                for p in (saved, copy):
                    write(p, json.dumps({"controllers": {"kiwi": {"device": device}}}))
                write(history, json.dumps({"phone": {"key": A, "told": [wg_key(25)]}}))
                old = util.read_bytes(self.peers.path)
                if command[0] == "page":
                    page = mock.Mock(locked=lambda: False, devices=lambda: ["phone"], lock=contextlib.nullcontext(),
                                     kiwi=["kiwi-server"], fleet_path=self.path)
                    def put(name, **changes):
                        self.assertEqual(name, "phone")
                        for p in (saved, copy):
                            write(p, json.dumps({"controllers": {"kiwi": {"device": {"name": name, "until": 0}}}}))
                    page._own_put.side_effect = put
                    def removed(*args, **kw):
                        for ext in (".pub", ".conf"):
                            os.remove(path[:-4] + ext)
                        return SimpleNamespace(returncode=0)
                    with mock.patch.object(subprocess, "run", removed):
                        control.Control.remove_device(page, "phone")
                elif command[0] == "device":
                    self.cli("device", "remove", "phone")
                else:
                    self.cli("enroll", "phone", "--remove")
                after = util.read_bytes(self.peers.path)
                util.write_bytes(self.peers.path, old)
                try:
                    self.assertEqual(masters.unknown_running(self.f, "crumble", said), said)
                finally:
                    util.write_bytes(self.peers.path, after)
                if command[0] == "page":
                    self.peers.save()
                self.cli("enroll", "phone", "--public-key", B)
                self.assertEqual(masters.unknown_running(self.f, "crumble", said), [said[0], said[2]])
                self.cli("enroll", "phone", "--remove")

    def test_an_old_phone_report_does_not_vouch_for_any_key(self):
        write(self.f.resolve_path("control/kiwi-phones.json"), json.dumps({"phone": {"key": A, "told": [B]}}))
        said = [{"key": A}, {"key": B}]
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said)
        write(self.f.resolve_path("secrets/devices/phone.pub"), B)
        self.peers.state["clients"] = {"old": {"name": "phone", "publicKey": A}}
        self.peers.save()
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said[:1])

    def test_an_open_place_and_a_device_changing_keys(self):
        path = self.f.resolve_path("secrets/controllers.json")
        def place(until):
            write(path, json.dumps({"controllers": {"kiwi": {"device": {"name": "phone", "until": until}}}}))
        self.peers.state["clients"] = {"one": {"name": "phone", "publicKey": A, "address": "10.10.0.5",
                                               "next": {"publicKey": B, "preSharedKey": wg_key(23)}}}
        self.peers.save()
        said = [{"key": A}, {"key": B}]
        place(time.time() + 120)
        self.assertEqual(masters.unknown_peers(self.f, "crumble"), [])
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), [])
        place(1)
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said)
        write(self.f.resolve_path("secrets/devices/phone.pub"), B)
        write(self.f.resolve_path("control/kiwi-phones.json"), json.dumps({"phone": {"key": A}}))
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), [])
        self.peers.take_next("phone")
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said[:1])

    def test_only_open_phone_joins_own_a_peer(self):
        rec = self.f.resolve_path("control/phone-codes.json")
        path = self.f.resolve_path("secrets/devices/phone-join")
        peer = self.peers.create("phone-join")
        said = [{"key": peer["publicKey"]}]
        def check(active):
            self.assertEqual(masters.unknown_running(self.f, "crumble", said), [] if active else said)
            self.assertEqual(masters.unknown_peers(self.f, "crumble"), [] if active else ["phone-join"])
        check(False)
        write(rec, json.dumps({"phone-join": {"until": time.time() + 300}}))
        check(True)                  # the code is noted before its config is made
        write(path + ".conf", self.peers.configuration(peer["id"]))
        write(path + ".ends", str(int(time.time()) + 600))
        check(True)
        write(rec, json.dumps({"phone-join": {"until": 1, "next": time.time() + 600}}))
        check(False)                 # a retry is no extension
        os.remove(rec)
        check(True)
        write(path + ".ends", "1")
        check(False)
        write(rec, "{")
        with self.assertRaisesRegex(util.KiwiError, "phone-codes.json"):
            check(False)

    def test_a_master_not_yet_applied_and_a_lost_state_file(self):
        os.remove(wgplain.conf_path(self.f, "crumble-b"))
        masters.in_use(self.f, "crumble-b")
        f = config.Fleet.load(self.path)
        said = [{"key": A}]
        self.assertEqual(masters.unknown_running(f, "crumble", said), said)
        self.assertFalse(os.path.exists(wgplain.state_path(f, "crumble-b")))
        write(self.f.resolve_path(".kiwi-state.json"), json.dumps({"applied": {"crumble-b": 1}}))
        with self.assertRaisesRegex(util.KiwiError, "crumble-b"):
            masters.unknown_running(f, "crumble", said)

    def test_short_status_is_the_control_nodes_word(self):
        peer = dict(facts.parse(REPORT)["vpn_peers"][0], key=A[:8], remove=False)
        row = {"host": "crumble", "ok": True, "facts": {"unknown_peers": [peer]}}
        st = {"time": time.time(), "hosts": [row]}
        with mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=""), mock.patch.object(controlsync, "remote_of", return_value=True), \
                mock.patch.object(controlsync, "status_api", return_value=st), \
                mock.patch.object(masters, "unknown_running", side_effect=util.KiwiError("closed")) as checked:
            for seen in (time.time(), None):
                row["seen"] = seen
                with self.subTest(seen=seen):
                    self.assertIn("Unknown VPN peer " + A[:8], self.cli("validate", "crumble"))
            checked.assert_not_called()

    def test_cached_failure_is_listed_once(self):
        why = facts.VPN_FAILED
        problem = facts.problem("warn", why, "vpn-peers", why.partition(". ")[2])
        other = {"key": "other"}
        for before in (None, [problem, other], [problem, other, problem]):
            h = {"state": "ok", "facts": {"vpn_error": why, "unknown_peers": []}, "problems": before}
            write(os.path.join(self.tmp, "status.json"), json.dumps({"hosts": [h]}))
            with self.subTest(before=before):
                got, = control.Control.status(SimpleNamespace(run=self.tmp, opened=dict))["hosts"]
                self.assertEqual(got["problems"], [problem, other] if before else [problem])
                self.assertNotIn("unknown_peers", got["facts"])

    def test_only_the_removed_sections_comments_go(self):
        start = b"[Interface]\r\nPrivateKey = x\r\n"
        gone = b"# by hand\r\n# Removed (first)\r\n[Peer]\r\nPublicKey=" + A.encode() + b"\r\n"
        for label in (b"", b"# keep this\r\n# Client: kept (two)\r\n"):
            keep = label + b"[Peer]\r\nPublicKey = " + B.encode()
            with self.subTest(label=label):
                self.assertEqual(wgplain.without_peer(start + gone + keep, b"", A)[0], start + keep)
                self.assertEqual(wgplain.without_peer(start + keep + b"\r\n" + gone.rstrip(), b"", A)[0], start + keep + b"\r\n")
        pair = b"# Next = " + B.encode() + b" " + A.encode() + b" 10.10.0.5/32"
        self.assertEqual(wgplain.without_peer(start + gone + keep + b"\r\n" + pair, b"", A)[0], start + keep + b"\r\n")

    def test_wait_for_an_enrolment_before_offering_remove(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(1) as pool:
            with config.vpn_lock(self.path):
                # The master may have made this key already, just before enroll saves the device's config.
                checking = pool.submit(masters.unknown_running, self.f, "crumble", [{"key": A}])
                with self.assertRaises(TimeoutError):
                    checking.result(timeout=.2)
                write(self.f.resolve_path("secrets/devices/desk.pub"), A)
            self.assertEqual(checking.result(timeout=5), [])

    def test_a_control_node_link_and_another_masters_keys(self):
        masters.in_use(self.f, "crumble-b")
        write(self.path, util.read_text(self.path).replace("node: {preset: minimal}", "node: {modules: [control]}"))
        f = config.Fleet.load(self.path)
        write(f.resolve_path("federation.yaml"), "pear: {endpoint: 192.0.2.1, mesh: 10.77.0.0/16, public_key: %s}\n" % A)
        write(f.resolve_path("secrets/papaya.kiwi@crumble-b.conf"), "[Interface]\n# PublicKey = %s\nPrivateKey =\n" % B)
        second = wgplain.Peers(f, f.hosts["crumble-b"])
        said = [{"key": k} for k in (A, B, second.state["server"]["publicKey"], wg_key(11))]
        self.assertEqual(masters.unknown_running(f, "crumble", said), said[-1:])
        # On the way back to standby it still runs with its own keys until its next apply.
        self.assertIn(self.f.hosts["crumble-b"], masters.changing(self.f))
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said[-1:])

    def another(self, standby=False):
        if not standby:
            masters.in_use(self.f, "crumble-b")
            self.f = config.Fleet.load(self.path)
            self.master = self.f.hosts["crumble"]
        peer = wgplain.Peers(self.f, self.f.hosts["crumble-b"])
        peer.state["clients"] = dict(self.peers.state["clients"])
        peer.save()
        folder = os.path.join(self.tmp, "other")
        self.servers["core@crumble-b"] = (folder, peer.state["server"]["publicKey"])
        live, conf, state = [os.path.join(folder, f) for f in ("live", "mine-vpn-server/wg0.conf", "mine-vpn-server/wg0.json")]
        write(live, util.read_text(self.live))
        write(conf, wgplain.server_conf(peer.state, "crumble-b"))
        write(state, util.read_text(peer.path))
        return live, conf, state, peer.path, wgplain.conf_path(self.f, "crumble-b")

    def test_every_master_loses_only_the_selected_key(self):
        self.server()
        other = self.another()
        self.remove(A)
        for path in other + (self.live, self.conf, self.state, self.peers.path):
            with self.subTest(path=path):
                self.assertNotIn(A, util.read_text(path))
                self.assertIn(B, util.read_text(path))

    def test_a_running_standby_loses_the_peer_too(self):
        self.server()
        other = self.another(standby=True)
        self.remove(A)
        for path in other:
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))

    def test_an_unreachable_master_is_named_and_its_copies_are_clean(self):
        self.server()
        other = self.another()
        del self.servers["core@crumble-b"]
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.remove(A)
        self.assertIn("crumble-b", err.getvalue())
        for path in other[-2:] + (self.live, self.conf, self.state, self.peers.path):
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))

    def test_a_peer_owned_only_on_the_other_master_blocks_the_whole_removal(self):
        self.server()
        other = self.another()
        saved = json.loads(util.read_text(other[2]))
        saved["clients"]["one"]["name"] = "papaya.kiwi"
        write(other[2], json.dumps(saved))
        with self.assertRaisesRegex(util.KiwiError, "belongs|disagree"):
            self.remove(A)
        for path in other + (self.live, self.conf, self.state, self.peers.path):
            self.assertIn(A, util.read_text(path))

    def test_a_stop_at_each_step_leaves_one_answer(self):
        self.server()
        self.f.seed()
        self.master.modules = ["vpn-server"]
        paths = (self.live, self.state, self.conf, self.peers.path, wgplain.conf_path(self.f, "crumble"), wgplain.conf_path(self.f, "crumble-b"))
        before = {p: util.read_bytes(p) for p in paths}
        log = os.path.join(self.tmp, "control", "audit.jsonl")
        for step in ("json", "conf", "set", "reply", "after", "unreadable"):
            with self.subTest(step=step):
                self.stop_at = step
                for path, content in before.items():
                    util.write_bytes(path, content)
                if os.path.exists(self.live + ".failed"):
                    os.remove(self.live + ".failed")
                was = util.read_bytes(log) if os.path.exists(log) else b""
                with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(util, "QUIET", False):
                    try:
                        cli.remove_peer(self.master, A, audit=True)
                    except util.KiwiError:
                        removed = False
                    else:
                        removed = True
                self.assertTrue(os.path.exists(self.live + ".failed"))
                self.assertEqual(set(os.listdir(os.path.dirname(self.state))), {"wg0.json", "wg0.conf"})
                self.assertEqual(removed, "removed VPN peer " + A[:8] in out.getvalue())
                self.assertEqual(removed, b"peer-remove" in (util.read_bytes(log)[len(was):] if os.path.exists(log) else b""))
                for path in paths:
                    if removed:
                        self.assertNotIn(A, util.read_text(path))
                        self.assertIn(B, util.read_text(path))
                    else:
                        self.assertEqual(util.read_bytes(path), before[path], path)

    def test_a_local_write_failure_leaves_every_copy_as_it_was(self):
        self.server()
        paths = (self.live, self.state, self.conf, self.peers.path, wgplain.conf_path(self.f, "crumble"), wgplain.conf_path(self.f, "crumble-b"))
        before = {p: util.read_bytes(p) for p in paths}
        save = util.write_bytes
        for fail in paths[3:]:
            def full(path, data, *args):
                if path == fail:
                    raise OSError("full")
                save(path, data, *args)
            with self.subTest(fail=fail), mock.patch.object(util, "write_bytes", full):
                for p, content in before.items():
                    save(p, content)
                with self.assertRaises(util.KiwiError):
                    self.remove(A)
                for path in paths:
                    self.assertEqual(util.read_bytes(path), before[path], path)

    def test_a_lost_reply_from_wg_easy_after_the_delete(self):
        self.server()
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        api.clients.return_value = [{"id": "one", "publicKey": A}, {"id": "two", "publicKey": B}]
        def drop(cid):
            saved = json.loads(util.read_text(self.state))
            del saved["clients"][cid]
            write(self.state, json.dumps(saved))
            write(self.conf, wgplain.server_conf(saved, "crumble"))
            write(self.live, B + "\n")
            raise util.KiwiError("reply lost")
        api.delete.side_effect = drop
        self.remove(A, True)
        api.delete.assert_called_once_with("one")
        for path in (self.live, self.state, self.conf, self.peers.path, wgplain.conf_path(self.f, "crumble-b")):
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))

    def test_a_local_change_during_the_check_is_kept(self):
        self.server()
        path = self.peers.path
        before = util.read_text(path)
        check = masters.unknown_running
        def meanwhile(*args):
            answer = check(*args)
            write(path, before + " ")
            return answer
        with mock.patch.object(masters, "unknown_running", meanwhile), self.assertRaisesRegex(util.KiwiError, "changed"):
            self.remove(A)
        self.assertEqual(util.read_text(path), before + " ")
        for p in (self.live, self.conf, self.state, wgplain.conf_path(self.f, "crumble")):
            self.assertIn(A, util.read_text(p))

    def test_a_lost_reply_after_the_master_finished(self):
        run = self.server()
        send = run.side_effect
        def lost(tgt, script, data=None, **kw):
            result = send(tgt, script, data, **kw)
            if data:
                raise util.KiwiError("reply lost")
            return result
        run.side_effect = lost
        self.remove(A)
        for p in (self.live, self.conf, self.state, self.peers.path, wgplain.conf_path(self.f, "crumble-b")):
            self.assertNotIn(A, util.read_text(p))

    def test_closed_store_still_shows_the_control_nodes_warning(self):
        write(os.path.join(self.tmp, "secrets.age"), "closed")
        peer = dict(facts.parse(REPORT)["vpn_peers"][0], key=A[:8], remove=False)
        row = {"host": "crumble", "ok": True, "facts": {"unknown_peers": [peer]}}
        st = {"time": time.time(), "hosts": [row]}
        with mock.patch.object(controlsync, "remote_of", return_value=True), mock.patch.object(controlsync, "status_api", return_value=st), \
                mock.patch.object(masters, "unknown_running", side_effect=AssertionError), mock.patch.object(masters, "unknown_peers", side_effect=AssertionError), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertTrue(cli.main(["validate", self.path, "crumble"]))
        self.assertIn("secret store is closed", err.getvalue())
        self.assertIn("Unknown VPN peer " + A[:8], err.getvalue())

    def test_a_machine_and_its_second_key_only_in_the_standby_conf(self):
        saved = dict(self.peers.state, clients={"desk": {"name": "papaya.kiwi", "publicKey": A, "address": "10.10.0.5",
                                                         "next": {"publicKey": B, "preSharedKey": wg_key(18)}}})
        path = wgplain.conf_path(self.f, "crumble-b")
        write(path, wgplain.server_conf(saved, self.master.name))
        said = [{"key": A}, {"key": B}, {"key": wg_key(15)}]
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said[-1:])
        write(path, util.read_text(path).replace(A, "broken"))
        with self.assertRaisesRegex(util.KiwiError, "crumble-b.conf"):
            masters.unknown_running(self.f, "crumble", said)

    def test_wg_easy_stops_while_saving_the_removal(self):
        self.server()
        self.enterContext(mock.patch.object(cli.remote, "Tunnel"))
        api = self.enterContext(mock.patch.object(cli.wgeasy, "WgEasy")).return_value.login.return_value
        paths = (self.live, self.state, self.conf, self.peers.path, wgplain.conf_path(self.f, "crumble"), wgplain.conf_path(self.f, "crumble-b"))
        before = {p: util.read_bytes(p) for p in paths}
        for step in ("before", "json", "conf", "read"):
            with self.subTest(step=step):
                for path, content in before.items():
                    util.write_bytes(path, content)
                api.clients.return_value = [{"id": "one", "publicKey": A}, {"id": "two", "publicKey": B}]
                read = wgplain.read_peers
                def drop(cid):
                    if step == "before":
                        raise util.KiwiError("refused")
                    api.clients.return_value.pop(0)
                    saved = json.loads(util.read_text(self.state))
                    del saved["clients"][cid]
                    write(self.state, json.dumps(saved))
                    if step != "json":
                        write(self.conf, wgplain.server_conf(saved, "crumble"))
                    if step != "read":
                        raise util.KiwiError("save stopped")
                    write(self.live, B + "\n")
                    ask.side_effect = [util.KiwiError("read stopped"), read("core@crumble", cli._VPN_SERVER_SH.replace("@KEY@", A))]
                api.delete.side_effect = drop
                with mock.patch.object(wgplain, "read_peers", side_effect=read) as ask:
                    if step == "before":
                        with self.assertRaisesRegex(util.KiwiError, "refused"):
                            self.remove(A, True)
                        self.assertEqual({p: util.read_bytes(p) for p in paths}, before)
                    else:
                        self.remove(A, True)
                        for path in paths:
                            self.assertNotIn(A, util.read_text(path))
                            self.assertIn(B, util.read_text(path))

    def test_an_expired_controller_record_cannot_claim_a_key_after_removal(self):
        for path in ("secrets/controllers.json", "control/controller-persons.json"):
            write(self.f.resolve_path(path), json.dumps({"controllers": {"kiwi": {"device": {"name": "phone", "key": A, "until": 0}}}}))
        said = [{"key": A}]
        self.assertEqual(masters.unknown_running(self.f, "crumble", said), said)

    def test_removed_phone_and_expired_join_can_actually_be_removed(self):
        self.server()
        clients = self.peers.state["clients"]
        clients["one"]["name"], clients["two"]["name"] = "phone", "phone-join"
        self.peers.save()
        write(self.state, util.read_text(self.peers.path))
        write(self.conf, wgplain.server_conf(self.peers.state, "crumble"))
        write(self.f.resolve_path("secrets/controllers.json"), json.dumps({"controllers": {"kiwi": {"device": {"name": "phone", "until": 0}}}}))
        write(self.f.resolve_path("control/kiwi-phones.json"), json.dumps({"phone": {"key": A, "told": [B]}}))
        code = self.f.resolve_path("control/phone-codes.json")
        write(code, json.dumps({"phone-join": {"until": time.time() + 300}}))
        with self.assertRaisesRegex(util.KiwiError, "belongs"):
            self.remove(B)
        self.remove(A)
        self.assertEqual(util.read_text(self.live), B + "\n")
        write(code, json.dumps({"phone-join": {"until": 1}}))
        self.remove(B)
        self.assertEqual(util.read_text(self.live), "")
        for path in (self.conf, self.state, self.peers.path, wgplain.conf_path(self.f, "crumble-b")):
            self.assertNotIn(A, util.read_text(path))
            self.assertNotIn(B, util.read_text(path))

    def test_a_stopped_standby_will_not_load_the_key_at_failover(self):
        self.server()
        other = self.another(standby=True)
        write(other[0] + ".stopped", "")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.remove(A)
        for path in other[1:]:
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))
        self.assertNotIn("still to do", err.getvalue())

    def test_a_late_wg_easy_copy_keeps_new_clients_without_bringing_back_the_removed_one(self):
        self.server()
        other = self.another()
        del self.servers["core@crumble-b"]
        h = self.f.hosts["crumble-b"]
        h.role_settings_raw["vpn-server"]["wg_easy"] = True
        write(self.path, util.read_text(self.path).replace("    vpn-server:\n", "    vpn-server:\n      wg_easy: true\n", 1))
        self.remove(A)
        # When it answers again, apply refreshes the network's copy from wg-easy. It may have new clients too.
        h.modules, h.module_settings = ["vpn-server"], {"vpn-server": {"wg_easy": True}}
        saved = json.loads(util.read_text(other[2]))
        saved["clients"]["three"] = {"name": "new", "publicKey": wg_key(21), "address": "10.10.0.7"}
        def refresh():
            with mock.patch.object(cli.remote, "run", return_value=json.dumps(saved).encode()):
                cli.backupmod.keep_wireguard(h, "other")
            return json.loads(util.read_text(other[3]))["clients"]
        self.assertEqual(refresh(), {i: saved["clients"][i] for i in ("two", "three")})
        # The admin can give the same key a place again. No old removal may discard that place.
        write(self.f.resolve_path("secrets/devices/found.pub"), A)
        self.assertEqual(refresh(), saved["clients"])

    def test_a_name_check_also_waits_while_the_control_node_enrols_a_phone(self):
        from concurrent.futures import ThreadPoolExecutor
        # The control node's fleet file is a link into RAM. Its lock lives beside the real file.
        other = self.f.resolve_path("ram/fleet.yaml")
        write(other, util.read_text(self.path))
        os.replace(self.path, self.path + ".was")
        os.symlink(other, self.path)
        self.peers.create("phone")
        with ThreadPoolExecutor(1) as pool:
            with config.vpn_lock(self.path):
                checking = pool.submit(masters.unknown_peers, self.f, "crumble")
                with self.assertRaises(TimeoutError):
                    checking.result(timeout=.2)
                write(self.f.resolve_path("secrets/devices/phone.pub"), self.peers.client("phone")["publicKey"])
            self.assertEqual(checking.result(timeout=5), [])

    def test_the_explicit_server_file_can_be_the_generated_path(self):
        path = "secrets/wg-easy/crumble.conf"
        self.master.role_settings_raw["vpn-server"]["server_config"] = path
        self.peers.create("added")
        text = util.read_text(self.f.resolve_path(path)).replace(self.peers.client("added")["publicKey"], A)
        write(self.f.resolve_path(path), text)
        self.assertEqual(masters.unknown_running(self.f, "crumble", [{"key": A}, {"key": B}]), [{"key": B}])

    def test_a_second_master_stops_once_after_the_first_has_finished(self):
        run = self.server()
        other = self.another()
        send = run.side_effect
        def stop(tgt, *args, **kw):
            self.stop_at = "conf" if tgt == "core@crumble-b" and not os.path.exists(other[0] + ".failed") else ""
            return send(tgt, *args, **kw)
        run.side_effect = stop
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.remove(A)
        self.assertTrue(os.path.isfile(other[0] + ".failed"))
        for path in other + (self.live, self.conf, self.state, self.peers.path):
            self.assertNotIn(A, util.read_text(path))
            self.assertIn(B, util.read_text(path))
        self.assertNotIn("still to do", err.getvalue())

    def test_cannot_read_the_enrolment_lock(self):
        os.mkdir(self.f.resolve_path(".vpn.lock"))
        with self.assertRaisesRegex(util.KiwiError, "VPN peer check failed"):
            masters.unknown_running(self.f, "crumble", [{"key": A}])
