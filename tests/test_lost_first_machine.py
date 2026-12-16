"""The machine with the control node is lost, and its network comes back on other hardware from the starter stick
(Control.restore_run with KIWI_STARTER): that machine is not set up, so it is offered as the one that takes the lost one's
place. Until 2.370.0 the page said "It sets itself up now" for good (the lab, 16 Dec 2026)."""
import os
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import have, write  # noqa: E402
from test_restore_passphrase import NEW, OlderKindBase  # noqa: E402
from kiwiserver import backup, config, fleetstate, store, util  # noqa: E402


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestRestoredOnOtherHardware(OlderKindBase):
    def back(self, starter):
        recovery = self.init()
        raw = yaml.safe_load(util.read_text(self.f.path))
        raw["hosts"] = {"sorbet": {"role": "master", "master": {"vpn-server": {"wg_host": "203.0.113.40"}}},
                        "papaya": {"role": "node", "node": {"modules": ["vpn-client", "reverse-proxy", "control"]}},
                        "lychee": {"role": "node", "node": {"modules": ["vpn-client"]}}}
        write(self.f.path, yaml.safe_dump(raw))
        fleetstate._write(os.path.dirname(self.f.path), {"applied": {"sorbet": 5, "papaya": 7, "lychee": 9}, "renewed": {"papaya": 8},
                                                         "installed_media": {"papaya": "x"}, "backed_up": {"papaya": 6}})
        copy = backup.create_copy(config.Fleet.load(self.f.path))
        store.Store.for_fleet(self.f.path).lock()
        c, folder = self.node()
        with mock.patch.dict(os.environ, {"KIWI_STARTER": "1" if starter else ""}):
            c.restore_run(c.setup_code(), NEW, copy, recovery)
        return c, fleetstate.read(folder)

    def test_the_lost_one_is_not_set_up_any_more(self):
        c, state = self.back(True)
        self.assertEqual(state["applied"], {"sorbet": 5, "lychee": 9})          # the others run on
        self.assertEqual(state["lost"], {"papaya": 7})
        self.assertNotIn("papaya", state["installed_media"])
        self.assertNotIn("papaya", state["renewed"])
        self.assertEqual(state["backed_up"], {"papaya": 6})                     # its data is in its backups: it fetches them
        # nobody has looked at it yet: no network backup of it, which would be the newest, and no pruning
        self.assertIsNotNone(c.restored())
        with mock.patch.object(c, "start", side_effect=AssertionError("a job by itself")):
            self.assertIsNone(c.copy_tick(now=10 ** 10))
            self.assertIsNone(c.prune_tick(now=10 ** 10))

    def test_the_same_machine_with_its_page_made_anew_stays_set_up(self):
        _c, state = self.back(False)
        self.assertEqual(state["applied"], {"sorbet": 5, "papaya": 7, "lychee": 9})
        self.assertNotIn("lost", state)


if __name__ == "__main__":
    unittest.main()
