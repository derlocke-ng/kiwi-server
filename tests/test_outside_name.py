"""Names belong to the network, even when two admins picked the same folder and domain."""
import argparse
import json
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwiserver import backup, certs, cli, config, connect, federation, linkinfo, util


class OutsideName(server.Base):
    run_cli = server.TestManage.run_cli

    def network(self, label="  Äpfel & Öl, Café!  ", domain="home"):
        return self.fleet({"defaults": self.base_defaults(network_label=label, domain=domain),
                           "hosts": {"gate": {"role": "master", "target": "debian", "master": self.master()}}})

    def test_invites_at_once_and_after_a_move(self):
        f = self.network()
        before = f.hosts["gate"].cfg
        for cmd in ("list", "plan", "validate"):
            rc, out, err = self.run_cli(cmd, f.path)
            self.assertEqual(rc, 0, out + err)
        self.assertNotIn("outside_name", config.Fleet.load(f.path).defaults_raw)

        def invite(i):
            card = os.path.join(self.tmp, "card%d" % i)
            result = subprocess.run([sys.executable, "-c", "from kiwiserver import cli; import sys; sys.exit(cli.main(sys.argv[1:]))",
                                     "link", f.path, "--invite", card], env=dict(os.environ, PYTHONPATH=os.path.join(server.ROOT, "lib")),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return yaml.safe_load(util.read_text(card))["name"]
        with ThreadPoolExecutor(2) as pool:
            a, b = pool.map(invite, range(2))
        self.assertEqual(a, b)
        self.assertRegex(a, r"^aepfel-oel-cafe-[abcdefghjkmnpqrstuvwx23456789]{4}$")
        f = config.Fleet.load(f.path)
        self.assertEqual(f.defaults_raw["outside_name"], a)
        self.assertEqual(f.hosts["gate"].cfg, before)
        self.assertEqual(federation.network_name(f.dir), a)
        f.as_file["defaults"].update(network_label="A new name", domain="new.home")
        server.write(f.path, yaml.safe_dump(f.as_file))
        moved = os.path.join(self.tmp, "moved")
        os.makedirs(moved)
        os.rename(f.path, os.path.join(moved, "fleet.yaml"))
        self.assertEqual(federation.network_name(moved, "new.home"), a)

    def test_name_alone_does_not_change_rendering(self):
        f = self.network()
        before = cli.inputs_key(f, self.ms)
        federation.ensure_name(f)
        self.assertEqual(cli.inputs_key(config.Fleet.load(f.path), self.ms), before)

    def test_own_key_and_equal_names(self):
        f = self.network()
        card = f.resolve_path("mine.yaml")
        self.assertEqual(self.run_cli("link", f.path, "--invite", card)[0], 0)
        data = yaml.safe_load(util.read_text(card))
        server.write(card, yaml.safe_dump(dict(data, name="renamed")))
        rc, _, err = self.run_cli("link", f.path, "--accept", card)
        self.assertEqual(rc, 1)
        self.assertIn("This link file is your own network's. Take the other network's.", err)
        card = f.resolve_path(data["name"] + ".card.yaml")
        server.write(card, yaml.safe_dump(dict(data, public_key="B" * 43 + "=")))
        rc, _, err = self.run_cli("link", f.path, "--accept", card)
        self.assertEqual(rc, 0, err)
        self.assertEqual(federation.seen(federation.partners(f.dir)[data["name"]])[1], data["name"] + ".internal")
        self.assertNotEqual(yaml.safe_load(util.read_text(card))["public_key"], data["public_key"])
        reply = f.resolve_path(data["name"] + ".reply.card.yaml")
        self.assertEqual(yaml.safe_load(util.read_text(reply))["public_key"], data["public_key"])

    def twins(self):
        fleets = []
        for n in (1, 2):
            path = os.path.join(self.tmp, str(n), "home", "fleet.yaml")
            data = {"defaults": self.base_defaults(network_label="Hütte", domain="home",
                                                    tls={"ca_key": "ecdsa-p256", "name_constraints": ["home"]}),
                    "hosts": {"gate": {"role": "master", "target": "debian", "master": self.master()},
                              "web": {"role": "node", "node": self.node_cloud()}}}
            data["hosts"]["gate"]["master"]["vpn-server"]["wg_host"] = "192.0.2.%d" % n
            server.write(path, yaml.safe_dump(data))
            f = config.Fleet.load(path)
            server.write(f.resolve_path("secrets/wg.conf"), "[Interface]\nPrivateKey=x\n")
            certs.ensure_host_cert(linkinfo.ca_dir(f), "web.home", key_type="ecdsa-p256", name_constraints=["home"])
            fleets.append(f)
        return fleets

    def link(self, f, *args):
        rc, out, err = self.run_cli("link", f.path, *args)
        self.assertEqual(rc, 0, out + err)
        return out

    def check_link(self, a, b, suffix=""):
        name, by = federation.network_name(b.dir), federation.network_name(a.dir)
        alias = name + suffix + ".internal"
        entry = federation.partners(a.dir)[name]
        self.assertEqual(federation.seen(entry)[1], alias)
        self.assertNotEqual(federation.seen(entry)[0], entry["mesh"])
        peer = config.Fleet.load(b.path)
        self.assertEqual(peer.hosts["web"].cfg["node"]["reverse-proxy"]["federation"]["alias"]["as"], alias)
        pem = linkinfo.alias_path(peer, by, "web")
        self.assertIn("web." + alias, certs.cert_names(pem))
        self.assertEqual(linkinfo.told(peer)[by]["requests"], {})
        rc, ca, err = self.run_cli("link", a.path, "--ca", name)
        self.assertEqual(rc, 0, err)
        self.assertEqual(certs.ca_permitted(ca), [alias])
        server.write(self.tmp + "/device.pem", ca)
        self.verify(self.tmp + "/device.pem", "web." + alias, pem)
        leaf, root, _proof = certs.certificates(util.read_text(pem))
        partner_ca = federation.partners(b.dir)[by]["ca"]
        for invalid in (leaf + root, leaf + root + root):
            self.assertIn("not signed", linkinfo.why_not(peer, by, alias, "web", invalid, partner_ca))
        self.assertEqual(certs.ca_permitted(util.read_text(a.resolve_path("secrets/ca/kiwiCA.pem"))), ["home"])
        return name

    def verify(self, ca, host, path):
        r = subprocess.run(["openssl", "verify", "-CAfile", ca, "-verify_hostname", host, path], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_rendered_names(self):
        a, b = self.twins()
        self.link(a, b.path)
        alias = federation.network_name(b.dir) + ".internal"
        federation.set_share(b.dir, federation.network_name(a.dir), ["web"])

        def render(f, machine):
            fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
            r = cli.Renderer(fleet, roles, self.tmp + "/out-" + machine, None, ms)
            h = fleet.hosts[machine]
            return r.bundle(h, r.prepare(h)).files

        files = render(b, "web")
        self.assertIn("web." + alias, files["kn-nginx/nginx.conf"][0])
        entry = federation.partners(a.dir)[federation.network_name(b.dir)]
        self.assertEqual(federation.for_nodes(federation.partners(a.dir), ["home"])[0]["cas"], [entry["alias_ca"]])
        self.assertEqual(federation.for_nodes(federation.partners(a.dir), ["home", alias])[0]["cas"], [])
        trusted = []
        with mock.patch.object(connect, "trust", lambda pem, name, tc: trusted.append((util.read_text(pem), name)) or ([], "")):
            cli._trust_partners(a, "home", None)
        self.assertEqual(trusted, [(entry["alias_ca"], alias)])
        self.assertIn("kn-nginx/alias-fullchain.pem", files)
        self.assertEqual(len(certs.certificates(files["kn-nginx/alias-fullchain.pem"][0])), 2)
        self.verify(b.resolve_path("secrets/ca/kiwiCA.pem"), "web.home", b.resolve_path("secrets/ca/hosts/web.home/cert.pem"))
        dns = json.loads(render(a, "gate")["km-vpn-server/fed-dns/fed-dns.json"][0])
        self.assertEqual((dns[0]["real"], dns[0]["alias"]), ("home", alias))

    @unittest.skipUnless(server.have("ssh-keygen"), "ssh-keygen is needed for setup")
    def test_two_inits_with_a_blank_domain(self):
        networks = []
        for i in (1, 2):
            path = os.path.join(self.tmp, str(i), "home", "fleet.yaml")
            answers = os.path.join(self.tmp, "answers%d.json" % i)
            server.write(answers, json.dumps(dict(server.TestSetup.ANSWERS, domain="", network_label="Hütte",
                                                  master_address="203.0.113.%d" % i, mesh="10.37.0.0/16")))
            rc, out, err = self.run_cli("init", path, "--answers", answers, "--no-store")
            self.assertEqual(rc, 0, out + err)
            f = config.Fleet.load(path)
            self.assertEqual(f.defaults["domain"], "huette.internal")
            self.assertNotIn("outside_name", f.defaults_raw)
            certs.ensure_host_cert(linkinfo.ca_dir(f), "mango.huette.internal", name_constraints=["huette.internal"])
            networks.append(f)
        a, b = networks
        self.link(a, b.path)
        for here, there in ((a, b), (b, a)):
            peer = federation.network_name(there.dir)
            self.assertEqual(federation.seen(federation.partners(here.dir)[peer])[1], peer + ".internal")
            pem = linkinfo.alias_path(there, federation.network_name(here.dir), "mango")
            server.write(self.tmp + "/device.pem", self.link(here, "--ca", peer))
            self.verify(self.tmp + "/device.pem", "mango." + peer + ".internal", pem)

    def test_twins_end_and_relink(self):
        a, b = self.twins()
        self.link(a, b.path)
        first = self.check_link(a, b)
        second = self.check_link(b, a)
        for f, name in ((a, first), (b, second)):
            self.link(f, "--end", name, "--yes")
            self.assertFalse(federation.partners(f.dir))
            self.assertFalse(os.path.isdir(os.path.join(linkinfo.ca_dir(f), linkinfo.FOLDER, name)))
            self.assertFalse(os.path.exists(linkinfo.alias_path(f, name, "web")))
        self.link(b, a.path)
        self.assertEqual(first, self.check_link(a, b))
        self.assertEqual(second, self.check_link(b, a))

    def test_reissue_after_rotation(self):
        a, b = self.twins()
        self.link(a, b.path)
        name = federation.network_name(b.dir)
        before = federation.partners(a.dir)[name]["alias_ca"]
        certs.begin_rotation(linkinfo.ca_dir(a), key_type="ecdsa-p256", name_constraints=["home"])
        for sender, receiver in ((a, b), (b, a), (a, b)):
            message = linkinfo.told(sender)[federation.network_name(receiver.dir)]
            done, refused = linkinfo.take(receiver, federation.network_name(sender.dir), linkinfo._clean(message))
            self.assertFalse(refused)
        self.check_link(a, b)
        self.assertEqual(federation.partners(a.dir)[name]["alias_ca"], before)

    def test_card_collision_and_renewal(self):
        a, b = self.twins()
        card = self.tmp + "/their.yaml"
        self.link(b, "--invite", card)
        name = federation.network_name(b.dir)
        federation.write(a.dir, "third", {"endpoint": "gate.example.org", "public_key": "A"*43+"=",
                                          "mesh": "10.11.0.0/16", "domain": name+".internal"}, our_name="ours")
        self.link(a, "--accept", card)
        self.link(b, "--accept", self.tmp + "/ours.card.yaml")
        self.link(b, "--accept", self.tmp + "/ours.signed-for-" + name + ".yaml")
        self.check_link(a, b, "-2")
        federation.save_alias(b, "ours", name + ".internal")
        self.assertTrue(linkinfo.take(b, "ours", linkinfo._clean({"alias": "other.internal"}))[1])
        os.remove(linkinfo.alias_path(b, "ours", "web"))
        for left, right in ((a, b), (b, a)):
            message = linkinfo.told(right)[federation.network_name(left.dir)]
            done, refused = linkinfo.take(left, federation.network_name(right.dir), linkinfo._clean(message))
            self.assertEqual(refused, [])
            self.assertTrue(done)
        self.check_link(a, b, "-2")

    def test_report_before_the_machines_have_keys(self):
        a, b = self.twins()
        for f in (a, b):
            os.remove(f.resolve_path("secrets/ca/hosts/web.home/privkey.pem"))
        self.link(b, "--invite", self.tmp + "/their.yaml")
        name = federation.network_name(b.dir)
        federation.write(a.dir, "third", {"endpoint": "gate.example.org", "public_key": "A"*43+"=",
                                          "mesh": "10.11.0.0/16", "domain": name+".internal"}, our_name="ours")
        self.link(a, "--accept", self.tmp + "/their.yaml")
        self.link(b, "--accept", self.tmp + "/ours.card.yaml")
        message = linkinfo.told(a)[name]
        self.assertEqual(message["signed"], {})
        done, refused = linkinfo.take(b, "ours", linkinfo._clean(message))
        self.assertFalse(refused)
        self.assertEqual(federation.partners(b.dir)["ours"]["our_alias"], name + "-2.internal")
        self.assertTrue(done)
        self.assertEqual(linkinfo.take(b, "ours", linkinfo._clean(message)), ([], []))

    def test_own_domain_is_taken_even_before_any_certificate_request(self):
        a, b = self.twins()
        for f, name in ((a, "left-2345"), (b, "right-2345")):
            f.as_file["defaults"].update(domain="right-2345.internal", outside_name=name)
            server.write(f.path, yaml.safe_dump(f.as_file))
        self.link(b, "--invite", self.tmp + "/their.yaml")
        said = self.link(a, "--accept", self.tmp + "/their.yaml")
        self.assertNotIn("CA signed", said)
        self.assertIn("Use right-2345-2.internal here.", said)
        self.link(b, "--accept", self.tmp + "/left-2345.card.yaml")
        self.link(b, "--accept", self.tmp + "/left-2345.signed-for-right-2345.yaml")
        left = federation.partners(a.dir)["right-2345"]
        right = federation.partners(b.dir)["left-2345"]
        self.assertEqual(left["seen_as"]["domain"], "right-2345-2.internal")
        self.assertEqual(right["our_alias"], left["seen_as"]["domain"])
        self.assertTrue(federation.field_problems("left", dict(right, our_alias=123), card=False))

    def test_legacy_link(self):
        a, b = self.twins()
        for f, own, other in ((a, "one", "two"), (b, "two", "one")):
            federation.write(f.dir, other, {"endpoint": "gate.example.org", "public_key": "A"*43+"=",
                                             "mesh": "10.8.0.0/16", "domain": "home",
                                             "seen_as": {"domain": other+".home", "mesh": "10.222.0.0/16"}}, our_name=own)
        self.link(a, b.path)
        self.assertEqual(federation.partners(a.dir)["two"]["seen_as"], {"domain": "two.home", "mesh": "10.222.0.0/16"})
        self.assertIn("web.two.home", certs.cert_names(linkinfo.alias_path(b, "one", "web")))
        self.assertEqual(linkinfo.told(b)["one"]["requests"], {})

    def test_label(self):
        for label, expected in (("ß-ü_ê", "ss-ue-e"), ("!" + "x"*19 + "--y", "x"*19), ("家", ""), ("Ångström", "angstroem")):
            self.assertEqual(config.dns_label(label), expected)
        f = self.network("", "North.Example")
        self.assertRegex(federation.ensure_name(f), "^north-[a-z2-9]{4}$")


@unittest.skipUnless(server.have("age") and server.have("age-keygen"), "age not installed")
class Backup(server.StoreBase):
    def test_restore(self):
        recovery = self.init()
        name = federation.ensure_name(self.f)
        dest = os.path.join(self.tmp, "restored")
        backup.restore_copy(backup.create_copy(self.f), recovery, dest)
        self.assertEqual(federation.network_name(dest), name)
