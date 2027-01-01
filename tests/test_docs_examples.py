"""Use the settings in the design papers as fleet settings and compare them with what the machines get."""
import configparser
import os
from pathlib import Path
import re
import shlex
import unittest

import yaml

import test_kiwiserver as ks
from kiwimodules import resolver
from kiwiserver import cli, control, federation, privacy, setup, tangkeys, turns, ui


def examples(doc, key):
    text = (Path(ks.ROOT) / "docs" / (doc + ".md")).read_text()
    return [yaml.safe_load(line)[key] for line in re.findall(r"`(%s: [^`\n]+)`" % key, text)]


class Examples(ks.Base):
    def test_linked_names(self):
        for doc in ("network", "network-reference", "design/federation"):
            text = (Path(ks.ROOT) / "docs" / (doc + ".md")).read_text()
            alias = federation.our_alias("berg-k7mq", "home", {"other": {"domain": "home"}})
            self.assertIn("`papaya.%s`" % alias, text)
            self.assertIn("nothing to import", text)
            if doc != "design/federation":
                self.assertIn("`blue-hill.internal`", text)

    def test_gateway(self):
        fleet = ks.TestManage.two_masters_gateway(self, ["mesh", "gateway", "vip"], vip=True)
        render = cli.Renderer(fleet, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        host = fleet.hosts["sh3"]
        bundle = render.bundle(host, render.prepare(host))
        [addresses] = examples("design/two-masters", "check_ping")
        self.assertEqual(bundle.compose["services"]["kn-vip"]["environment"]["VIP_CHECK_PING"].split(), addresses)

    def test_retry(self):
        text = (Path(ks.ROOT) / "docs/design/two-masters.md").read_text()
        [unit] = set(re.findall(r"`(kiwi-stack-[\w-]+\.service)`", text))
        master = ks.TestManage.two_masters_gateway(self, ["mesh", "gateway"]).hosts["gate"]
        drop = configparser.ConfigParser()
        for path, body, _, _, beside in turns.files(master):
            if os.path.basename(beside) == unit and path.startswith(beside + ".d/"):
                drop.read_string(body)
        self.assertEqual(shlex.split(drop["Service"]["ExecCondition"]), ["/bin/bash", turns.PATH, "images"])

    def test_through_vpn(self):
        [paste] = examples("design/onion", "paste")
        apps, why, _ = resolver.vpn_app(self.ms, ["mesh", "paste"], {"paste": paste}, "node", "lime.home")
        self.assertEqual((apps, why), (["vpn-client", "paste"], ["paste"]))

    def test_retention(self):
        [settings] = examples("design/compliance", "privacy")
        data, _ = setup.make(ks.TestSetup.ANSWERS, self.tmp)
        self.assertEqual({key: privacy.days(data["defaults"], key) for key in privacy.KEYS}, settings)

    def test_restore_test(self):
        data, _ = setup.make(dict(ks.TestSetup.ANSWERS, backup="machine"), self.tmp)
        first = data["hosts"]["quince"]["node"]["backup"]["restore_test"]
        default = next(s.default for s in self.ms.get("backup").settings if s.key == "restore_test")
        self.assertEqual(examples("security-reference", "restore_test"), [first, default])

    def test_fingerprints(self):
        docs = Path(ks.ROOT) / "docs"
        api = (docs / "control-reference.md").read_text().splitlines()
        for route, fields in (
            ("POST /api/machines/add", ["fingerprint"]),
            ("POST /api/machines/adopt", ["fingerprint", "host-key-new"]),
            ("GET /api/jobs/{job}", ["200", "failed", "reason", "host-key-new", "fingerprints"]),
            ("POST /api/controllers/waiting/{name}", ["fingerprint", "400", "fingerprint-missing", "Refuse"]),
        ):
            row = next((line for line in api if line.startswith("| `" + route + "`")), "")
            for field in fields:
                self.assertIn(field, row, route)
        self.assertIn("--fingerprint SHA256:", (docs / "boards.md").read_text())

    def test_first_binding(self):
        text = (Path(ks.ROOT) / "docs/control-reference.md").read_text()
        [command] = re.findall(r"`(kiwi-server unlock FLEET MACHINE [^`]+)`", text)
        node = control.Control(os.path.join(self.tmp, "fleet.yaml"), kiwi_cmd=["kiwi-server"], run_dir=self.tmp)
        self.assertEqual(shlex.split(command.replace("FLEET", node.fleet_path).replace("MACHINE", "lime")),
                         node.argv("nbde-bind", ["lime"]))

    def test_at_boot(self):
        options = ui.at_boot_row({"name": "lime"})["choice"]["options"]
        modes = examples("security-reference", "at_boot")
        self.assertEqual(modes, [value for value, label in options])
        for value in modes:
            self.assertEqual(tangkeys.mode({"at_boot": value}), value)


if __name__ == "__main__":
    unittest.main()
