"""Disk encryption off for one machine (no TPM 2.0): a switch among what counts at its next install. Until 22 Dec 2026 the
installer named a line of the fleet file, which a person at the page or in Kiwi cannot write; and a machine whose media were
to encrypt its disk was listed as "not encrypted" until its first apply."""
import json
import os
import tempfile
import unittest

from kiwiserver import cli, config, form, util


class TestSwitch(unittest.TestCase):
    def fleet(self, **host):
        self.path = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "fleet.yaml")
        with open(self.path, "w") as f:         # (JSON is YAML too)
            json.dump({"defaults": {"admin": {"user": "core"}}, "hosts": {"kiwano": dict({"role": "bare"}, **host)}}, f)
        return config.Fleet.load(self.path)

    def opens(self, applied=False, **host):
        f = self.fleet(**host)
        if applied:
            cli.change_state(f, lambda s: s.setdefault("applied", {}).update(kiwano="2026-12-22T07:00:00+01:00"))
        return cli.disk_opens(f, f.hosts["kiwano"])

    def test_what_the_list_says_before_and_after_the_install(self):
        self.assertEqual(self.opens(target="ucore"), "not installed yet")
        self.assertEqual(self.opens(target="coreos"), "not installed yet")
        self.assertEqual(self.opens(target="ucore", encryption=False), "not encrypted")         # switched off: said from the start
        self.assertEqual(self.opens(target="debian"), "not encrypted")                          # Debian's own setting is off
        self.assertEqual(self.opens(target="ucore", applied=True), "not encrypted")             # taken in as it was, no ring, no password

    def test_the_switch(self):
        f = [x for _title, fields in form.BASE_GROUPS for x in fields if x["path"] == ("encryption",)]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["type"], f[0]["default"], f[0]["scope"]), ("bool", True, "host"))
        self.fleet(target="ucore")
        doc = form.Doc.parse(util.read_text(self.path))
        self.assertIsNone(doc.get("kiwano", ("encryption",)))
        self.assertIs(self.fleet(target="ucore", encryption=False).hosts["kiwano"].cfg["encryption"], False)


if __name__ == "__main__":
    unittest.main()
