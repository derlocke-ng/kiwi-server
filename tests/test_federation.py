"""The settings of a link on both sides, and what the master and the node get from them."""
import argparse
import os
import unittest
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwiserver import certs, cli, config, controlsync, federation, linkinfo, store, util


class Linked(server.Base):
    two_fleets = server.TestFederation.two_fleets
    run_cli = server.TestManage.run_cli

    def test_a_new_link_file_keeps_our_address_and_ca_history(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b)[0], 0)
        path = os.path.join(self.tmp, federation.FILE)
        data = yaml.safe_load(util.read_text(path))
        data["other"].update({"as": "10.9.255.7", "from": ["devices"], "share": ["cloud.papaya"],
                              "ca_was": "previous", "ca_since": "2026-12-22"})
        server.write(path, federation.dump(data))
        card = os.path.join(other, "moved.yaml")
        new = dict(data["other"], endpoint="gate.example.org", public_key="B" * 43 + "=", groups={"devices": "10.10.5.0/24"})
        server.write(card, federation.card_text("other", new))
        rc, out, err = self.run_cli("link", a, "--accept", card)
        self.assertEqual(rc, 0, err)
        got = federation.partners(self.tmp)["other"]
        self.assertEqual((got["endpoint"], got["public_key"], got["from"]), (new["endpoint"], new["public_key"], ["10.10.5.0/24"]))
        self.assertEqual((got["as"], got["ca_was"], got["ca_since"]), ("10.9.255.7", "previous", "2026-12-22"))
        self.assertIn("Shares kept", out)

    def test_a_link_renewed_on_the_control_node_says_what_it_kept(self):
        a, b, other = self.two_fleets()
        card = os.path.join(other, "moved.yaml")
        self.assertEqual(self.run_cli("link", b, "--invite", card)[0], 0)
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "push_api"), \
                mock.patch.object(controlsync, "pull_api"), mock.patch.object(controlsync, "link_accept_api",
                    return_value={"network": "other", "share": ["cloud.papaya"]}):
            rc, out, err = self.run_cli("link", a, "--accept", card)
        self.assertEqual(rc, 0, err)
        self.assertIn("Shares kept", out)
        self.assertNotIn("nothing is shared", out)

    def test_a_missing_group_leaves_the_link_as_it_was(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b)[0], 0)
        path = os.path.join(self.tmp, federation.FILE)
        data = yaml.safe_load(util.read_text(path))
        data["other"]["from"] = ["devices"]
        before = federation.dump(data)
        server.write(path, before)
        card = os.path.join(other, "changed.yaml")
        server.write(card, federation.card_text("other", dict(data["other"], groups={})))
        rc, _out, err = self.run_cli("link", a, "--accept", card)
        self.assertNotEqual(rc, 0)
        self.assertIn("devices", err)
        self.assertEqual(util.read_text(path), before)

    def test_refused_exit_changes_neither_network(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b, "--exit", "family")[0], 0)
        paths = [os.path.join(d, federation.FILE) for d in (self.tmp, other)]
        before = [util.read_text(p) for p in paths]
        rc, _out, err = self.run_cli("federate", b, a, "--exit")
        self.assertNotEqual(rc, 0)
        self.assertIn("cannot leave through each other", err)
        self.assertEqual([util.read_text(p) for p in paths], before)

    def test_a_shared_service_on_the_control_node_with_its_own_name(self):
        """The name in Access rules is paste.papaya. The browser asks for paste.home."""
        f = self.fleet({"defaults": self.base_defaults(domain="home", names="service"), "hosts": {
            "gate": {"role": "master", "target": "debian", "master": self.master()},
            "papaya": {"role": "node", "node": self.node_cloud(modules=["vpn-client", "reverse-proxy", "control", "paste"])}}})
        federation.write(self.tmp, "other", {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "mesh": "10.10.0.0/16"})
        federation.set_share(self.tmp, "other", ["paste.papaya"])
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        r = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms)
        node, gate = fleet.hosts["papaya"], fleet.hosts["gate"]
        master = r.bundle(gate, r.prepare(gate)).files["km-vpn-server/start.sh"][0]
        self.assertIn("-d 10.8.0.25 -p tcp --dport 443 -j ACCEPT", master)
        self.assertIn("-o wg0 -j SNAT --to-source 10.8.255.1", master)
        nginx = r.bundle(node, r.prepare(node)).files["kn-nginx/nginx.conf"][0]
        page = nginx.split("server_name paste.home;", 1)[1].split("location /", 1)[0]
        self.assertIn("allow 10.8.255.1;", page)
        self.assertLess(page.index("allow 10.8.255.1;"), page.index("deny 10.8.255.1;"))

    def test_the_master_and_node_use_the_masters_vpn_subnet(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master(mesh_subnet="10.41.0.0/16")},
            "papaya": {"role": "node", "node": self.node_cloud()}}})
        federation.write(self.tmp, "other", {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "mesh": "10.41.0.0/16",
                                              "seen_as": {"mesh": "10.209.0.0/16"}})
        federation.set_share(self.tmp, "other", ["cloud.papaya"])
        fleet = config.Fleet.load(f.path)
        p = fleet.hosts["gate"].cfg["master"]["vpn-server"]["federation"]["other"]
        rules = fleet.hosts["papaya"].cfg["node"]["reverse-proxy"]["federation"]
        self.assertEqual((p["as"], p["seen_as"]["link"]), ("10.41.255.1", "10.41.255.254"))
        self.assertEqual(rules["names"]["cloud.papaya.kiwi"]["allow"], [p["as"]])

    def test_dns_nginx_and_both_certificate_exchanges_use_the_same_alias(self):
        a, b, other = self.two_fleets()
        renamed = os.path.join(self.tmp, "My_Net")
        os.rename(other, renamed)
        b = os.path.join(renamed, "fleet.yaml")
        data = yaml.safe_load(util.read_text(b))
        data["defaults"]["domain"] = "kiwi"
        data["hosts"]["papaya"] = {"role": "node", "node": self.node_cloud()}
        server.write(b, yaml.safe_dump(data))
        ca = os.path.join(renamed, "secrets", "ca")
        certs.ensure_ca(ca, key_type="ecdsa-p256")
        certs.ensure_host_cert(ca, "papaya.kiwi")
        card = os.path.join(renamed, "mine.yaml")
        for args in ((b, "--invite", card), (a, "--accept", card), (b, "--accept", os.path.join(renamed, os.path.basename(self.tmp) + ".card.yaml"))):
            rc, _out, err = self.run_cli("link", *args)
            self.assertEqual(rc, 0, err)
        domain = federation.seen(federation.partners(self.tmp)["My_Net"])[1]
        self.assertEqual(domain, "my-net.kiwi")
        fleet = config.Fleet.load(b)
        rules = fleet.hosts["papaya"].cfg["node"]["reverse-proxy"]["federation"]
        self.assertEqual(rules["alias"]["as"], domain)
        name = os.path.basename(self.tmp)
        rc, _out, err = self.run_cli("link", b, "--accept", os.path.join(renamed, name + ".signed-for-My_Net.yaml"))
        self.assertEqual(rc, 0, err)
        self.assertEqual(linkinfo.told(fleet)[name]["requests"], {})

    def test_a_removed_networks_certificate_is_kept_but_no_longer_served(self):
        f = self.fleet({"defaults": self.base_defaults(domain="home"), "hosts": {"web": {"role": "node", "node": self.node_cloud()}}})
        ca = linkinfo.ca_dir(f)
        certs.ensure_ca(ca, key_type="ecdsa-p256")
        key, _ = certs.ensure_host_cert(ca, "web.home")
        alias = "web.here.home"
        old = linkinfo.alias_path(f, "away", "web")
        server.write(old, certs.sign_for(ca, key, [alias, "*." + alias]))
        federation.write(self.tmp, "other", {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "mesh": "10.10.0.0/16",
                                             "domain": "home", "seen_as": {"domain": "other.home"}}, our_name="here")
        self.assertIsNone(cli.alias_cert(config.Fleet.load(f.path).hosts["web"], key, alias))
        self.assertTrue(os.path.isfile(old))


@unittest.skipUnless(server.have("age") and server.have("age-keygen"), "age not installed")
class BothStores(server.StoreBase):
    def test_link_saves_the_second_networks_new_ca_too(self):
        a, b, other = server.TestFederation.two_fleets(self)
        second = store.Store.for_fleet(b)
        second.init()
        self.assertFalse(second.changed())
        rc, _out, err = self.run_cli("link", a, b)
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.isfile(os.path.join(other, "secrets", "ca", "kiwiCA.key")))
        self.assertFalse(second.changed())
