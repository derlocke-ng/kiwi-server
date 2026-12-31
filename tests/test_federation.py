"""The settings of a link on both sides, and what the master and the node get from them."""
import argparse
import ipaddress
import os
import shutil
import unittest
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwiserver import certs, cli, config, controlsync, federation, linkinfo, store, util


class Linked(server.Base):
    two_fleets = server.TestFederation.two_fleets
    run_cli = server.TestManage.run_cli

    def test_a_linked_ca_cannot_drop_its_permitted_names(self):
        ca = os.path.join(self.tmp, "ca")
        _, pem = certs.ensure_ca(ca, key_type="ecdsa-p256", name_constraints=["home"])
        held = util.read_text(pem)
        with mock.patch.object(certs, "_permitted", return_value="excluded;DNS:elsewhere"):
            certs.begin_rotation(ca, "ecdsa-p256", name_constraints=["home"])
        new = certs.first_cert(util.read_text(pem))
        self.assertEqual(certs.ca_permitted(new), [])
        self.assertTrue(certs.signed_by(certs.chain(ca), held))
        self.assertIsNone(linkinfo.next_ca(held, None, new, certs.chain(ca)))

    def test_a_taken_alias_gets_a_number_but_a_different_partner_cannot_replace_the_first(self):
        a, b, other = self.two_fleets()
        card = os.path.join(other, "card.yaml")
        first = {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "domain": "kiwi", "mesh": "10.11.0.0/16"}
        server.write(card, federation.card_text("My_Net", first))
        self.assertEqual(self.run_cli("link", a, "--accept", card)[0], 0)
        federation.set_share(self.tmp, "My_Net", ["gate"])
        path = os.path.join(self.tmp, federation.FILE)
        before = util.read_text(path)
        second = dict(first, endpoint="elsewhere.example.org", public_key="B" * 43 + "=", mesh="10.12.0.0/16")
        server.write(card, federation.card_text("My_Net", second))
        rc, _out, err = self.run_cli("link", a, "--accept", card)
        self.assertNotEqual(rc, 0)
        self.assertIn("My_Net", err)
        self.assertEqual(util.read_text(path), before)
        server.write(card, federation.card_text("my-net", second))
        rc, _out, err = self.run_cli("link", a, "--accept", card)
        self.assertEqual(rc, 0, err)
        self.assertEqual(federation.seen(federation.partners(self.tmp)["my-net"])[1], "my-net-2.internal")
        # Taking the first link file again is still possible.
        server.write(card, federation.card_text("My_Net", first))
        self.assertEqual(self.run_cli("link", a, "--accept", card)[0], 0)
        self.assertEqual(federation.partners(self.tmp)["My_Net"]["share"], ["gate"])

    def test_a_name_taken_on_the_second_side_is_numbered_on_both(self):
        a, b, other = self.two_fleets()
        data = yaml.safe_load(util.read_text(b))
        data["defaults"]["domain"] = "kiwi"
        server.write(b, yaml.safe_dump(data))
        alias = "here-abcd.internal"
        federation.write(other, "first", {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "mesh": "10.11.0.0/16",
                                          "domain": "kiwi", "seen_as": {"domain": alias}})
        rc, _out, err = self.run_cli("link", a, b)
        self.assertEqual(rc, 0, err)
        self.assertEqual(federation.seen(federation.partners(other)["here-abcd"])[1], "here-abcd-2.internal")
        self.assertEqual(federation.partners(self.tmp)["other"]["our_alias"], "here-abcd-2.internal")

    def test_a_file_with_the_same_name_twice_is_read_as_it_was(self):
        first = {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "domain": "kiwi", "mesh": "10.11.0.0/16",
                 "seen_as": {"domain": "my-net.kiwi"}}
        second = dict(first, endpoint="elsewhere.example.org", public_key="B" * 43 + "=", mesh="10.12.0.0/16",
                      seen_as={"domain": "MY-NET.kiwi"})
        path = os.path.join(self.tmp, federation.FILE)
        server.write(path, federation.dump({"My_Net": first, "my-net": second}))
        self.assertEqual(sorted(federation.partners(self.tmp)), ["My_Net", "my-net"])     # (a file of today is read as it was)

    def test_two_networks_with_the_same_domain_of_their_own_are_linked_and_it_says_so(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b)[0], 0)
        path = os.path.join(self.tmp, federation.FILE)
        before = util.read_text(path)
        card = os.path.join(other, "card.yaml")
        server.write(card, federation.card_text("third", {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=",
                                                         "domain": "Internal", "mesh": "10.11.0.0/16"}))
        rc, _out, err = self.run_cli("link", a, "--accept", card)
        self.assertEqual(rc, 0, err)
        self.assertIn("other", err)
        self.assertIn("different domain", err)
        self.assertNotEqual(util.read_text(path), before)
        self.assertIn("third", federation.partners(self.tmp))

    def test_a_split_tunnel_uses_the_linked_names_and_addresses_as_seen_here(self):
        from kiwiserver import wgplain
        f = server.TestManage.manage_fleet(self, **{"vpn-server": {"wg_host": "vpn.example.org"}})
        federation.write(self.tmp, "My_Net", {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "domain": "kiwi", "dns": "10.8.0.1",
                                              "mesh": "10.8.0.0/16", "seen_as": {"mesh": "10.209.0.0/16", "domain": "my-net.kiwi"}})
        with mock.patch.object(wgplain, "push_all", return_value=[]):
            rc, out, err = self.run_cli("enroll", f.path, "phone", "--split")
        self.assertEqual(rc, 0, err)
        self.assertIn("~kiwi,~my-net.kiwi", out)
        self.assertIn("AllowedIPs = 10.8.0.0/16, 10.209.0.0/16\n", util.read_text(os.path.join(self.tmp, "secrets", "devices", "phone.conf")))

    def test_empty_exit_groups_do_not_send_everyone_through_the_link(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b, "--exit", "family")[0], 0)
        paths = [os.path.join(d, federation.FILE) for d in (self.tmp, other)]
        before = [util.read_text(p) for p in paths]
        for empty in ("", " ", ", ,"):
            with self.subTest(empty=empty):
                rc, _out, err = self.run_cli("link", a, b, "--exit", empty)
                self.assertNotEqual(rc, 0)
                self.assertIn("group", err)
                self.assertEqual([util.read_text(p) for p in paths], before)

    def test_empty_exit_groups_in_a_file_or_from_the_page_mean_off(self):
        entry = {"endpoint": "gate.example.org", "public_key": "A" * 43 + "=", "mesh": "10.11.0.0/16"}
        path = os.path.join(self.tmp, federation.FILE)
        server.write(path, federation.dump({"other": dict(entry, exit=[])}))
        self.assertIs(federation.partners(self.tmp)["other"]["exit"], False)
        federation.set_flag(self.tmp, "other", "exit", ["family"])
        self.assertEqual(federation.partners(self.tmp)["other"]["exit"], ["family"])
        federation.set_flag(self.tmp, "other", "exit", [])
        self.assertIs(federation.partners(self.tmp)["other"]["exit"], False)

    def test_both_networks_can_be_folders(self):
        a, b, other = self.two_fleets()
        for command in ("link", "federate"):
            rc, _out, err = self.run_cli(command, self.tmp, other, "--exit", "family")
            self.assertEqual(rc, 0, err)
            self.assertEqual(federation.partners(self.tmp)["other-efgh"]["exit"], ["family"])
            self.assertTrue(federation.partners(other)["here-abcd"]["internet"])

    def test_a_new_link_file_keeps_our_address_and_ca_history(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b)[0], 0)
        path = os.path.join(self.tmp, federation.FILE)
        data = yaml.safe_load(util.read_text(path))
        data["other-efgh"].update({"as": "10.9.255.7", "from": ["devices"], "share": ["cloud.papaya"],
                              "ca_was": "previous", "ca_since": "2026-12-22"})
        server.write(path, federation.dump(data))
        card = os.path.join(other, "moved.yaml")
        new = dict(data["other-efgh"], endpoint="gate.example.org", public_key="B" * 43 + "=", groups={"devices": "10.10.5.0/24"})
        server.write(card, federation.card_text("other-efgh", new))
        rc, out, err = self.run_cli("link", a, "--accept", card)
        self.assertEqual(rc, 0, err)
        got = federation.partners(self.tmp)["other-efgh"]
        self.assertEqual((got["endpoint"], got["public_key"], got["from"]), (new["endpoint"], new["public_key"], ["10.10.5.0/24"]))
        self.assertEqual((got["as"], got["ca_was"], got["ca_since"]), ("10.9.255.7", "previous", "2026-12-22"))
        self.assertIn("Shares kept", out)

    def test_a_link_renewed_on_the_control_node_says_what_it_kept(self):
        a, b, other = self.two_fleets()
        card = os.path.join(other, "moved.yaml")
        self.assertEqual(self.run_cli("link", b, "--invite", card)[0], 0)
        with mock.patch.object(cli, "to_control_node", return_value=True), mock.patch.object(controlsync, "push_api"), \
                mock.patch.object(controlsync, "pull_api"), mock.patch.object(controlsync, "link_invite_api", return_value=util.read_text(card)), \
                mock.patch.object(controlsync, "link_accept_api",
                    return_value={"network": "other-efgh", "share": ["cloud.papaya"]}):
            rc, out, err = self.run_cli("link", a, "--accept", card)
        self.assertEqual(rc, 0, err)
        self.assertIn("Shares kept", out)
        self.assertNotIn("nothing is shared", out)

    def test_a_missing_group_leaves_the_link_as_it_was(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b)[0], 0)
        path = os.path.join(self.tmp, federation.FILE)
        data = yaml.safe_load(util.read_text(path))
        data["other-efgh"]["from"] = ["devices"]
        before = federation.dump(data)
        server.write(path, before)
        card = os.path.join(other, "changed.yaml")
        server.write(card, federation.card_text("other-efgh", dict(data["other-efgh"], groups={})))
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

    def test_a_failed_second_write_puts_back_the_first_file(self):
        a, b, other = self.two_fleets()
        self.assertEqual(self.run_cli("link", a, b)[0], 0)
        paths = [os.path.join(d, federation.FILE) for d in (self.tmp, other)]
        server.write(paths[0], "# my settings\n" + util.read_text(paths[0]))
        before = [util.read_bytes(p) for p in paths]
        write = util.write_text

        def full(path, *args, **kw):
            if path == paths[1]:
                raise OSError("disk full")
            return write(path, *args, **kw)
        with mock.patch.object(util, "write_text", full):
            rc, _out, err = self.run_cli("link", a, b, "--exit")
        self.assertNotEqual(rc, 0)
        self.assertIn("disk full", err)
        self.assertEqual([util.read_bytes(p) for p in paths], before)

    def test_a_failed_second_write_leaves_a_later_edit_alone(self):
        a, b, other = self.two_fleets()
        first = os.path.join(self.tmp, federation.FILE)
        write = util.write_text

        def full(path, *args, **kw):
            if path == os.path.join(other, federation.FILE):
                server.write(first, "# edited meanwhile\n")
                raise OSError("disk full")
            return write(path, *args, **kw)
        with mock.patch.object(util, "write_text", full):
            rc, _out, err = self.run_cli("link", a, b)
        self.assertNotEqual(rc, 0)
        self.assertIn("disk full", err)
        self.assertEqual(util.read_text(first), "# edited meanwhile\n")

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
        files = r.bundle(gate, r.prepare(gate)).files
        master = files["km-vpn-server/start.sh"][0]
        self.assertIn("-d 10.8.0.25 -p tcp --dport 443 -j ACCEPT", files["km-vpn-server/shares.rules"][0])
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
        for args in ((b, "--invite", card), (a, "--accept", card), (b, "--accept", os.path.join(renamed, "here-abcd" + ".card.yaml"))):
            rc, _out, err = self.run_cli("link", *args)
            self.assertEqual(rc, 0, err)
        domain = federation.seen(federation.partners(self.tmp)["other-efgh"])[1]
        self.assertEqual(domain, "other-efgh.internal")
        fleet = config.Fleet.load(b)
        rules = fleet.hosts["papaya"].cfg["node"]["reverse-proxy"]["federation"]
        self.assertEqual(rules["alias"]["as"], domain)
        name = "here-abcd"
        rc, _out, err = self.run_cli("link", b, "--accept", os.path.join(renamed, name + ".signed-for-other-efgh.yaml"))
        self.assertEqual(rc, 0, err)
        self.assertEqual(linkinfo.told(fleet)[name]["requests"], {})

    def test_a_node_reaches_a_linked_network_and_trusts_its_ca_for_its_own_names_only(self):
        """Two Nextclouds that share ask each other themselves: the node, not a device (the lab, 29 Dec 2026)."""
        def ca(name, *permitted):
            return util.read_text(certs.ensure_ca(os.path.join(self.tmp, name), key_type="ecdsa-p256", name_constraints=list(permitted))[1])
        good, before, wide = ca("good", "south.internal"), ca("before", "south.internal"), ca("wide", "south.internal", "kiwi")
        link = {"mesh": "10.41.0.0/16", "domain": "south.internal"}
        got = federation.for_nodes({"south": dict(link, ca=good, ca_was=before), "wide": dict(link, ca=wide, seen_as={"mesh": "10.42.0.0/16"}),
                                    "none": dict(link, ca="no certificate")}, "kiwi")
        self.assertEqual(got, [{"name": "none", "mesh": "10.41.0.0/16", "cas": []}, {"name": "south", "mesh": "10.41.0.0/16", "cas": [good, before]},
                               {"name": "wide", "mesh": "10.42.0.0/16", "cas": []}])
        # two certificates in one text: whoever imports it trusts both, so the second one counts as the first does
        any_name = util.read_text(certs.ensure_ca(os.path.join(self.tmp, "any"), key_type="ecdsa-p256")[1])
        self.assertEqual((certs.ca_permitted(good + before), certs.ca_permitted(good + any_name), certs.ca_permitted(good + wide)),
                         (["south.internal"], None, ["south.internal", "kiwi"]))
        self.assertEqual(federation.for_nodes({"south": dict(link, ca=good + any_name, ca_was=good + wide)}, "home")[0]["cas"], [])
        # a machine here has a name under the other network's domain: that CA could sign it
        self.assertEqual(federation.for_nodes({"south": dict(link, ca=good)}, ["kiwi", "mail.south.internal"])[0]["cas"], [])
        # its addresses are among this machine's own ones: left out, or its LAN would go over the link
        lan = [("its LAN", ipaddress.ip_network("10.41.7.0/24"))]
        self.assertEqual(federation.for_nodes({"south": dict(link, ca=good), "wide": dict(link, ca=wide, seen_as={"mesh": "10.42.0.0/16"})}, "kiwi", lan),
                         [{"name": "wide", "mesh": "10.42.0.0/16", "cas": []}])
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()},
                                                                    "papaya": {"role": "node", "node": self.node_cloud()}}})
        federation.write(self.tmp, "south", dict(link, endpoint="gate.example.org", public_key="A" * 43 + "=", ca=good))
        out = os.path.join(self.tmp, "out")
        rc, _out, err = self.run_cli("render", f.path, "-o", out)
        self.assertEqual(rc, 0, err)
        found = [os.path.join(d, n) for d, _dirs, names in os.walk(out) for n in names if n == "linked-south.crt"]
        self.assertEqual([util.read_text(x) for x in found], [good])    # the node's, not the master's
        self.assertIn("papaya", os.path.relpath(found[0], out))
        # a node without the VPN has no way there; one whose LAN has such addresses is said
        for more, said in ((dict(node={"vpn": False, "modules": ["reverse-proxy", "vault"], "vault": {}}, network={"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"}), ""),
                           (dict(node=self.node_cloud(), network={"dhcp": False, "address": "10.41.0.5/24", "gateway": "10.41.0.1"}), "has addresses of its LAN")):
            g = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()},
                                                                        "papaya": dict({"role": "node"}, **more)}})
            shutil.rmtree(out)
            rc, text, err = self.run_cli("render", g.path, "-o", out)
            self.assertEqual(rc, 0, err)
            self.assertFalse([n for _d, _dirs, names in os.walk(out) for n in names if n == "linked-south.crt"])
            self.assertIn(said, text + err)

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
    def test_the_second_folder_is_saved_even_when_the_first_save_fails(self):
        a, b, other = server.TestFederation.two_fleets(self)
        with mock.patch.object(cli, "save_store", side_effect=[False, True]) as save:
            rc, _out, err = self.run_cli("link", a, other)
        self.assertEqual([call.args[0].fleet for call in save.call_args_list], [a, b])
        self.assertNotEqual(rc, 0)
        self.assertTrue(os.path.isfile(os.path.join(other, federation.FILE)), err)

    def test_link_saves_the_second_networks_new_ca_too(self):
        a, b, other = server.TestFederation.two_fleets(self)
        second = store.Store.for_fleet(b)
        second.init()
        self.assertFalse(second.changed())
        rc, _out, err = self.run_cli("link", a, b)
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.isfile(os.path.join(other, "secrets", "ca", "kiwiCA.key")))
        self.assertFalse(second.changed())
