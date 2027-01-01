"""Names belong to the network, even when two admins picked the same folder and domain."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwiserver import backup, certs, cli, config, connect, federation, linkinfo, util, zone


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
        self.assertEqual(rc, 1)
        self.assertIn("Both networks have the same outside name.", err)
        self.assertFalse(federation.partners(f.dir))
        self.assertNotEqual(yaml.safe_load(util.read_text(card))["public_key"], data["public_key"])

    def test_copied_fleet(self):
        a, b = self.twins()
        federation.ensure_name(a)
        shutil.copyfile(a.path, b.path)
        rc, _, err = self.run_cli("link", a.path, b.path)
        self.assertEqual(rc, 1)
        self.assertIn("same outside name", err)
        for f in (a, b):
            self.assertFalse(federation.partners(f.dir))

    def twins(self, count=2):
        fleets = []
        for n in range(1, count + 1):
            path = os.path.join(self.tmp, str(n), "home", "fleet.yaml")
            data = {"defaults": self.base_defaults(network_label="Hütte", domain="home",
                                                    tls={"ca_key": "ecdsa-p256", "name_constraints": ["home"]}),
                    "hosts": {"gate": {"role": "master", "target": "debian", "master": self.master()},
                              "web": {"role": "node", "node": self.node_cloud()}}}
            data["hosts"]["gate"]["master"]["vpn-server"]["wg_host"] = "192.0.2.%d" % n
            if n > 2:           # (the first two have one VPN subnet)
                data["defaults"]["master"] = {"mesh_subnet": "10.%d.0.0/16" % (30 + n)}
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

    def check_link(self, a, b):
        name, by = federation.network_name(b.dir), federation.network_name(a.dir)
        alias = name + ".home"
        entry = federation.partners(a.dir)[name]
        self.assertEqual(federation.seen(entry)[1], alias)
        self.assertNotEqual(federation.seen(entry)[0], entry["mesh"])
        peer = config.Fleet.load(b.path)
        self.assertEqual(peer.hosts["web"].cfg["node"]["reverse-proxy"]["federation"]["alias"]["as"], alias)
        pem = linkinfo.alias_path(peer, by, "web")
        self.assertIn("web." + alias, certs.cert_names(pem))
        message = linkinfo.told(peer)[by]
        self.assertNotIn("alias", message)
        self.assertEqual(message["requests"], {})
        self.assertNotEqual(self.run_cli("link", a.path, "--ca", name)[0], 0)
        self.verify(a.resolve_path("secrets/ca/kiwiCA.pem"), "web." + alias, pem)
        return name

    def verify(self, ca, host, path):
        r = subprocess.run(["openssl", "verify", "-no-CApath", "-no-CAstore", "-CAfile", ca,
                            "-verify_hostname", host, path], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def render(self, f, machine):
        fleet, roles, ms = cli.load(argparse.Namespace(fleet=f.path, roles_dir=None))
        r = cli.Renderer(fleet, roles, self.tmp + "/out-" + machine, None, ms)
        h = fleet.hosts[machine]
        return r.bundle(h, r.prepare(h)).files

    def test_two_linked_networks_with_this_networks_domain_each_get_their_own_certificate(self):
        a, b, c = self.twins(3)
        self.link(a, b.path)
        alone = self.render(b, "web")
        self.assertFalse([f for f in alone if f.startswith("kn-nginx/alias-10.") or f == "kn-nginx/start.sh"])
        self.link(c, b.path)
        name_a, name_c = (federation.network_name(f.dir) for f in (a, c))
        alias = federation.network_name(b.dir) + ".home"
        at = {n: p["as"] for n, p in federation.with_addresses(federation.partners(b.dir), "10.8.0.0/16").items()}

        def text(files, f):
            got = files["kn-nginx/" + f][0]
            return got.decode() if isinstance(got, bytes) else got

        def fits(files, *of):
            conf = text(files, "nginx.conf")
            for f, name in of:
                pem = linkinfo.alias_path(config.Fleet.load(b.path), name, "web")
                self.verify(f.resolve_path("secrets/ca/kiwiCA.pem"), "web." + alias, pem)
                self.assertEqual(text(files, "alias-%s.pem" % at[name]), util.read_text(pem))
                self.assertRegex(conf, r"\n +%s alias-%s\.pem;\n" % (at[name], at[name]))
        both = self.render(b, "web")
        fits(both, (a, name_a), (c, name_c))
        self.assertIn("ssl_certificate     /etc/nginx/$kiwi_alias_cert;", text(both, "nginx.conf"))
        self.assertIn(text(both, "alias-fullchain.pem"), [text(both, "alias-%s.pem" % x) for x in at.values()])
        self.assertNotIn("PRIVATE KEY", text(both, "nginx.conf") + text(both, "start.sh"))
        # the other CA rotates: its certificate alone is another one, for the same key, so nginx does not have to start again
        self.assertEqual(self.run_cli("rotate", c.path, "ca")[0], 0)
        self.link(c, b.path)
        after = self.render(b, "web")
        fits(after, (a, name_a), (c, name_c))
        self.assertEqual({f for f in both if f.startswith("kn-nginx/") and text(both, f[9:]) != text(after, f[9:])} - {"kn-nginx/alias-fullchain.pem"},
                         {"kn-nginx/alias-%s.pem" % at[name_c]})
        # one that cannot be read is left out and said: the other one's stays
        path = linkinfo.alias_path(b, name_c, "web")
        good = util.read_text(path)
        for bad in ("", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"):
            server.write(path, bad)
            with mock.patch.object(util, "warn") as warned:
                left = self.render(b, "web")
            self.assertEqual(text(left, "alias-fullchain.pem"), text(alone, "alias-fullchain.pem"))
            self.assertFalse([f for f in left if f.startswith("kn-nginx/alias-10.")])
            self.assertIn("the certificate %s signed" % name_c, " ".join(str(x) for x in warned.call_args_list))
        server.write(path, good)
        # the link ends: nothing of it stays
        self.link(b, "--end", name_c, "--yes")
        self.assertFalse(os.path.exists(path))
        ended = self.render(b, "web")
        self.assertEqual({f: x for f, x in ended.items() if f.startswith("kn-nginx/")}, {f: x for f, x in alone.items() if f.startswith("kn-nginx/")})

    def test_nextclouds_outside_name_answers_a_linked_network_of_another_domain(self):
        """a is linked to b, which has the domain home too, and to c, which has another one. a's Nextcloud signs under one name for both,
        its outside name: c looks for the key there. a's DNS knows it, and shows c a certificate of a's own CA."""
        a, b, c = self.twins(3)
        a.as_file["hosts"]["web"]["node"]["modules"] = ["vpn-client", "reverse-proxy", "cloud"]
        server.write(a.path, yaml.safe_dump(a.as_file))
        a = config.Fleet.load(a.path)
        data = dict(c.as_file, defaults=dict(c.as_file["defaults"], domain="south.internal", network_label="South", tls={"ca_key": "ecdsa-p256"}))
        shutil.rmtree(c.resolve_path("secrets/ca"))
        server.write(c.path, yaml.safe_dump(data))
        c = config.Fleet.load(c.path)

        def text(x):
            return x.decode() if isinstance(x, bytes) else x

        def look():
            fleet, roles, ms = cli.load(argparse.Namespace(fleet=a.path, roles_dir=None))
            return ({f: text(x[0]) for f, x in self.render(a, "web").items()}, text(self.render(a, "gate")["km-pihole/names/kiwi.hosts"][0]),
                    zone.make(fleet, roles, ms))
        before = look()
        self.link(a, c.path)
        name = federation.network_name(a.dir)
        outside = "cloud.web.%s.home" % name
        for one in look()[1:]:
            self.assertNotIn(name, one)
        self.link(a, b.path)
        web, hosts, names = look()
        at = {n: p["as"] for n, p in federation.with_addresses(federation.partners(a.dir), "10.8.0.0/16").items()}
        south, twin = at[federation.network_name(c.dir)], at[federation.network_name(b.dir)]
        self.assertIn("\n10.8.0.25 %s\n" % outside, hosts)
        self.assertRegex(names, r"(?m)^A\t%s\t-\t-\textra\t10\.8\.0\.25$" % re.escape(outside))
        self.assertEqual(web["kn-nginx/alias-%s.pem" % south], web["kn-nginx/fullchain.pem"])
        self.verify(a.resolve_path("secrets/ca/kiwiCA.pem"), outside, a.resolve_path("secrets/ca/hosts/web.home/cert.pem"))
        self.assertEqual(web["kn-nginx/alias-%s.pem" % twin], web["kn-nginx/alias-fullchain.pem"])
        self.assertIn("'%s'" % outside, web["nextcloud-aio-nextcloud/kiwi.config.php"])
        self.assertIn("NAME=%s\n" % outside, web["kiwi/cloud-linked.sh"])
        # what the administrator wrote for that name stays
        a.as_file["hosts"]["gate"]["master"]["dns"] = dict(a.as_file["hosts"]["gate"]["master"].get("dns") or {}, extra_records={outside: "10.8.0.77"})
        data = dict(yaml.safe_load(util.read_text(a.path)), hosts=a.as_file["hosts"])
        server.write(a.path, yaml.safe_dump(data))
        _web, hosts, names = look()
        self.assertEqual(re.findall(r"(?m)^(\S+) %s$" % re.escape(outside), hosts), ["10.8.0.77"])
        self.assertEqual(re.findall(r"(?m)^A\t%s\t.*\t(\S+)$" % re.escape(outside), names), ["10.8.0.77"])
        del data["hosts"]["gate"]["master"]["dns"]["extra_records"]
        server.write(a.path, yaml.safe_dump(data))
        # with one of the two links nothing of it is there
        self.link(a, "--end", federation.network_name(c.dir), "--yes")
        web, hosts, names = look()
        self.assertNotIn(outside, hosts + names)
        self.assertFalse([f for f in web if f.startswith("kn-nginx/alias-10.")])
        self.link(a, "--end", federation.network_name(b.dir), "--yes")
        self.assertEqual({k: x for k, x in look()[0].items() if "cloud" in k}, {k: x for k, x in before[0].items() if "cloud" in k})

    def test_a_rotation_ends_with_a_linked_network_that_has_no_control_node(self):
        """a's control node asks b over the link whether its machines show what the new CA signed. The command that links both
        kept no copy of it on a's side, so the end of the rotation waited for ever (lab, 31 Dec 2026)."""
        a, b = self.twins()
        self.link(a, b.path)
        name_a, name_b = (federation.network_name(f.dir) for f in (a, b))
        heard = os.path.join(self.tmp, "links")

        def waits():
            linkinfo.keep(heard, name_b, linkinfo.told(config.Fleet.load(b.path))[name_a], 1)
            return linkinfo.waits(config.Fleet.load(a.path), heard)

        def applied(at):
            with mock.patch("kiwiserver.fleetstate.read", lambda d, **_kw: {"applied": {n: at for n in ("gate", "web")}}):
                return waits()
        now = os.path.getmtime(linkinfo.alias_path(b, name_a, "web"))
        self.assertEqual(applied(now + 60), [])
        self.assertEqual(self.run_cli("rotate", a.path, "ca")[0], 0)
        self.assertIn("does not know the new CA yet", applied(now + 60)[0][1])
        # by one command, and by files: b's request in its link file, a's answer back
        for by_files in (False, True):
            if by_files:
                card, folder = os.path.join(self.tmp, "b.yaml"), os.path.join(self.tmp, "in")
                self.link(b, "--invite", card)
                os.makedirs(folder)
                shutil.copy(card, folder)
                self.link(a, "--accept", os.path.join(folder, "b.yaml"))
                answer = [x for x in os.listdir(folder) if ".signed-for-" in x]
                self.assertEqual(len(answer), 1)
                self.link(b, "--accept", os.path.join(folder, answer[0]))
            else:
                self.link(a, b.path)
            now = os.path.getmtime(linkinfo.alias_path(b, name_a, "web"))
            self.assertIn("web", applied(now - 60)[0][1])           # (not applied since)
            self.assertEqual(applied(now + 60), [], by_files)

    def test_an_app_named_for_itself_has_a_certificate_under_the_outside_name_too(self):
        """`names: service`: cloud.home here, cloud.OUTSIDE.home for a linked network of the same domain. That network's CA signs it."""
        a, b = self.twins()
        web = b.as_file["hosts"]["web"]
        web["names"], web["node"]["modules"] = "service", ["vpn-client", "reverse-proxy", "cloud"]
        server.write(b.path, yaml.safe_dump(b.as_file))
        self.render(b, "web")
        self.link(a, b.path)
        by, alias = federation.network_name(a.dir), federation.network_name(b.dir) + ".home"
        pem = linkinfo.alias_path(config.Fleet.load(b.path), by, "web")
        self.assertEqual(sorted(certs.cert_names(pem)), ["*.web." + alias, "cloud." + alias, "web." + alias])
        self.verify(a.resolve_path("secrets/ca/kiwiCA.pem"), "cloud." + alias, pem)
        conf = self.render(b, "web")["kn-nginx/nginx.conf"][0]
        conf = conf.decode() if isinstance(conf, bytes) else conf
        self.assertRegex(conf, r"server_name cloud\.%s;\n(?:.*\n){0,6}? +ssl_certificate +/etc/nginx/alias-fullchain\.pem;" % re.escape(alias))
        # and its own certificate has it for a linked network of another domain, which trusts this network's own CA
        self.assertIn("cloud." + alias, certs.cert_names(b.resolve_path("secrets/ca/hosts/web.home/cert.pem")))

    def test_a_machine_whose_own_name_has_another_domain(self):
        """web.lan.test serves cloud.home: its certificate has that name, and what a linked network calls it. Its own name has none there."""
        a, b = self.twins()
        web = b.as_file["hosts"]["web"]
        web["names"], web["hostname"], web["node"]["modules"] = "service", "web.lan.test", ["vpn-client", "reverse-proxy", "cloud"]
        b.as_file["defaults"]["tls"]["name_constraints"] = ["home", "lan.test"]
        server.write(b.path, yaml.safe_dump(b.as_file))
        self.link(a, b.path)
        self.render(b, "web")
        alias = federation.network_name(b.dir) + ".home"
        names = certs.cert_names(b.resolve_path("secrets/ca/hosts/web.lan.test/cert.pem"))
        self.assertEqual(sorted(names), sorted(["web.lan.test", "*.web.lan.test", "cloud.home", "cloud." + alias]))

    def test_a_name_its_ca_may_not_sign_is_left_out(self):
        # one such name, and every browser refuses the whole certificate
        a, b = self.twins()
        web = b.as_file["hosts"]["web"]
        web["names"], web["hostname"], web["node"]["modules"] = "service", "web.lan.test", ["vpn-client", "reverse-proxy", "cloud"]
        b.as_file["defaults"]["tls"]["name_constraints"] = ["lan.test"]
        server.write(b.path, yaml.safe_dump(b.as_file))
        self.render(b, "web")
        names = certs.cert_names(b.resolve_path("secrets/ca/hosts/web.lan.test/cert.pem"))
        self.assertEqual(sorted(names), ["*.web.lan.test", "web.lan.test"])

    def test_a_name_longer_than_a_name_can_be_is_left_out(self):
        alias = "berg-k7mq.home"
        fits, long = ("a" * 60 + ".") * 3 + "b" * 55, ("a" * 60 + ".") * 3 + "b" * 56
        self.assertEqual(len(fits) + 1 + len(alias), certs.NAME_MAX)
        self.assertEqual(linkinfo.signed_names("web", alias, [fits, long, "cloud"]),
                         ["web." + alias, "*.web." + alias, fits + "." + alias, "cloud." + alias])

    def test_rendered_names(self):
        a, b = self.twins()
        self.link(a, b.path)
        alias = federation.network_name(b.dir) + ".home"
        federation.set_share(b.dir, federation.network_name(a.dir), ["web"])

        files = self.render(b, "web")
        self.assertIn("web." + alias, files["kn-nginx/nginx.conf"][0])
        self.assertEqual(federation.for_nodes(federation.partners(a.dir), ["home"])[0]["cas"], [])
        trusted = []
        with mock.patch.object(connect, "trust", lambda pem, name, tc: trusted.append((util.read_text(pem), name)) or ([], "")):
            cli._trust_partners(a, "home", None)
        self.assertEqual(trusted, [])
        self.assertIn("kn-nginx/alias-fullchain.pem", files)
        pem = files["kn-nginx/alias-fullchain.pem"][0]
        pem = pem.decode() if isinstance(pem, bytes) else pem
        self.assertEqual(len(certs.certificates(pem)), 2)
        self.assertTrue(certs.signed_by(pem, util.read_text(a.resolve_path("secrets/ca/kiwiCA.pem"))))
        local = b.resolve_path("secrets/ca/hosts/web.home/cert.pem")
        self.assertIn("web." + alias, certs.cert_names(local))
        self.verify(b.resolve_path("secrets/ca/kiwiCA.pem"), "web.home", local)
        dns = json.loads(self.render(a, "gate")["km-vpn-server/fed-dns/fed-dns.json"][0])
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
            self.assertEqual(federation.seen(federation.partners(here.dir)[peer])[1], peer + ".huette.internal")
            pem = linkinfo.alias_path(there, federation.network_name(here.dir), "mango")
            self.verify(here.resolve_path("secrets/ca/kiwiCA.pem"), "mango." + peer + ".huette.internal", pem)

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

    def test_legacy_link(self):
        a, b = self.twins()
        for f, own, other in ((a, "one", "two"), (b, "two", "one")):
            federation.write(f.dir, other, {"endpoint": "gate.example.org", "public_key": "A"*43+"=",
                                             "mesh": "10.8.0.0/16", "domain": "home",
                                             "seen_as": {"domain": other+".home", "mesh": "10.222.0.0/16"}}, our_name=own)
        self.link(a, b.path)
        before = {"domain": "two.home", "mesh": "10.222.0.0/16"}
        self.assertEqual(federation.partners(a.dir)["two"]["seen_as"], before)
        self.assertIn("web.two.home", self.render(b, "web")["kn-nginx/nginx.conf"][0])
        self.assertIn("web.one.home", self.render(a, "web")["kn-nginx/nginx.conf"][0])
        self.assertEqual(federation.partners(a.dir)["two"]["seen_as"], before)

        third = {"endpoint": "gate.example.org", "public_key": "B"*43+"=", "mesh": "10.11.0.0/16", "domain": "home"}
        card = self.tmp + "/third.yaml"
        server.write(card, federation.card_text("berg-k7mq", third))
        self.link(a, "--accept", card)
        self.assertEqual(federation.partners(a.dir)["two"]["seen_as"], before)
        self.assertEqual(federation.seen(federation.partners(a.dir)["berg-k7mq"])[1], "berg-k7mq.home")
        self.assertEqual(yaml.safe_load(util.read_text(self.tmp + "/one.card.yaml"))["name"], "one")

        ca = linkinfo.ca_dir(a)
        certs.begin_rotation(ca, key_type="ecdsa-p256", name_constraints=["home"])
        for sender, receiver in ((a, b), (b, a), (a, b)):
            message = linkinfo.told(sender)[federation.network_name(receiver.dir)]
            _, refused = linkinfo.take(receiver, federation.network_name(sender.dir), linkinfo._clean(message))
            self.assertEqual(refused, [])
        certs.finish_rotation(ca)
        self.assertEqual(federation.partners(a.dir)["two"]["seen_as"], before)
        self.check_link(a, b)
        self.check_link(b, a)

    def test_copy_cannot_replace_a_partner_with_the_same_outside_name(self):
        a, b = self.twins()
        self.link(a, b.path)
        name = federation.network_name(b.dir)
        federation.set_share(a.dir, name, ["web"])
        path = a.resolve_path(federation.FILE)
        before = util.read_text(path)
        # A copy of the fleet file for another server has the same name and subnet but its own seed and CA.
        c = self.tmp + "/copy/fleet.yaml"
        server.write(c, util.read_text(b.path).replace("192.0.2.2", "192.0.2.3"))
        rc, _, err = self.run_cli("link", a.path, c)
        self.assertEqual(rc, 1)
        self.assertIn("same outside name", err)
        self.assertEqual(util.read_text(path), before)
        self.assertFalse(federation.partners(os.path.dirname(c)))

    def test_a_network_set_up_anew_at_its_address_is_taken_again(self):
        a, b = self.twins()
        self.link(a, b.path)
        name = federation.network_name(b.dir)
        federation.set_share(a.dir, name, ["web"])
        before = federation.partners(a.dir)[name]
        shutil.rmtree(b.resolve_path("secrets"))
        os.remove(b.resolve_path(federation.FILE))
        rc, _, err = self.run_cli("link", a.path, b.path)
        self.assertEqual(rc, 0, err)
        now = federation.partners(a.dir)[name]
        self.assertEqual((now["share"], now["endpoint"], now["seen_as"]), (before["share"], before["endpoint"], before["seen_as"]))
        self.assertNotEqual((now["public_key"], now["ca"]), (before["public_key"], before["ca"]))

    def test_refresh_keeps_the_alias_chosen_before_a_rename(self):
        a, b = self.twins()
        self.link(a, b.path)
        path = a.resolve_path(federation.FILE)
        data = yaml.safe_load(util.read_text(path))
        entry = data[federation.network_name(b.dir)]
        entry["seen_as"]["domain"] = "previous.home"
        server.write(path, federation.dump(data))
        self.link(a, b.path)
        self.assertEqual(federation.partners(a.dir)[federation.network_name(b.dir)]["seen_as"], entry["seen_as"])

    def test_two_networks_with_a_new_domain_are_seen_under_that_one(self):
        """home became internal on both sides: papaya.berg-k7mq.home is a name that the other network's CA may not sign any more."""
        a, b = self.twins(2)
        self.link(a, b.path)
        nets = []
        for f in (a, b):
            data = yaml.safe_load(util.read_text(f.path))
            data["defaults"]["domain"] = "south.internal"
            server.write(f.path, yaml.safe_dump(data))
            shutil.rmtree(f.resolve_path("secrets/ca"))
            nets.append(config.Fleet.load(f.path))
            certs.ensure_host_cert(linkinfo.ca_dir(nets[-1]), "web.south.internal", key_type="ecdsa-p256", name_constraints=["south.internal"])
        self.link(nets[0], nets[1].path)
        for x, y in (nets, nets[::-1]):
            name = federation.network_name(y.dir)
            alias = name + ".south.internal"
            self.assertEqual(federation.seen(federation.partners(x.dir)[name])[1], alias)
            pem = linkinfo.alias_path(config.Fleet.load(y.path), federation.network_name(x.dir), "web")
            self.verify(x.resolve_path("secrets/ca/kiwiCA.pem"), "web." + alias, pem)

    def test_a_linked_network_writes_the_name_its_links_use(self):
        """Links from before the outside name was in the fleet file: the invitation said the old name, and once the last of them had
        ended this network went by the new one."""
        for our, want in (({"our_name": "berg"}, "berg"), ({}, None)):          # (without our_name a link used the folder's name)
            f = self.network("Hut-%s" % len(our), "home")
            server.write(f.resolve_path(federation.FILE), yaml.safe_dump({"old": dict(our, mesh="10.30.0.0/16")}))
            want = want or os.path.basename(f.dir)
            self.assertEqual(federation.network_name(f.dir), want)
            self.assertEqual(federation.ensure_name(f), want)
            self.assertEqual(yaml.safe_load(util.read_text(f.path))["defaults"]["outside_name"], want)
            os.unlink(f.resolve_path(federation.FILE))
            self.assertEqual(federation.network_name(f.dir), want)

    def test_label(self):
        for label, expected in (("ß-ü_ê", "ss-ue-e"), ("!" + "x"*19 + "--y", "x"*19), ("家", ""), ("Ångström", "angstroem")):
            self.assertEqual(config.dns_label(label), expected)
        f = self.network("", "North.Example")
        self.assertRegex(federation.ensure_name(f), "^north-[a-z2-9]{4}$")


@unittest.skipUnless(server.have("age") and server.have("age-keygen"), "age not installed")
class Backup(server.StoreBase):
    def test_restore(self):
        self.f = self.fleet({"defaults": self.base_defaults(tls={"ca_key": "ecdsa-p256"}),
                             "hosts": {"gate": {"role": "master", "target": "debian", "master": self.master()}}})
        recovery = self.init()
        card = self.f.resolve_path("mine.card.yaml")
        rc, _, err = self.run_cli("link", self.f.path, "--invite", card)
        self.assertEqual(rc, 0, err)
        name = yaml.safe_load(util.read_text(card))["name"]
        dest = os.path.join(self.tmp, "restored")
        backup.restore_copy(backup.create_copy(self.f), recovery, dest)
        self.assertEqual(federation.network_name(dest), name)
        server.store.Store(self.f.dir).lock()
        server.store.Store(dest).unlock(recovery)
        rc, _, err = self.run_cli("link", dest, "--accept", card)
        self.assertEqual(rc, 1)
        self.assertIn("your own network's", err)
        self.assertFalse(federation.partners(dest))
        self.assertFalse(federation.partners(self.f.dir))
