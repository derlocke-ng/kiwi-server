"""A desktop's join codes (Control.client_join): a code that is too old spends nothing but itself. Before, it spent the
other code of the same desktop, the one on its install stick (the outside review of 20 Dec 2026, L3)."""
import hashlib
import json
import os
import sys
import time
import unittest
from unittest import mock

from kiwiserver import clientagent, config, control as controlmod, util
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")


@unittest.skipUnless(AGE, "age not installed")
class TestClientJoin(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.c.set_password("the network password")      # (it opens the store with it: the pair it signs with is written for it)
        self.enterContext(mock.patch.object(clientagent, "names", lambda fleet: {"desk1": {}}))
        self.enterContext(mock.patch.object(clientagent, "join_script", lambda *a, **k: "the install script"))
        self.enterContext(mock.patch.object(self.c, "media", lambda name: None))
        ca = os.path.join(os.path.dirname(self.f.path), "secrets", "ca", "kiwiCA.pem")
        os.makedirs(os.path.dirname(ca), exist_ok=True)
        util.write_text(ca, "a CA\n")

    def codes(self, **kinds):
        seed = self.c._seed_of_codes(config.Fleet.load(self.f.path))
        held = {hashlib.sha256(code.encode()).hexdigest(): {"name": "desk1", "until": int(time.time()) + left, "seed": seed,
                                                              **({"media": True} if kind == "stick" else {})}
                for kind, (code, left) in kinds.items()}
        os.makedirs(os.path.dirname(self.c._invites_path()), exist_ok=True)
        util.write_text(self.c._invites_path(), json.dumps(held) + "\n", 0o600)

    def test_an_old_code_spends_only_itself(self):
        self.codes(hand=("old-code-typed-by-hand", -60), stick=("the-code-on-the-stick", 86400))
        self.assertIsNone(self.c.client_join("old-code-typed-by-hand"))
        self.assertEqual(self.c.client_join("the-code-on-the-stick"), "the install script")

    def test_a_good_code_spends_the_other_one(self):
        self.codes(hand=("typed-by-hand", 3600), stick=("the-code-on-the-stick", 86400))
        self.assertEqual(self.c.client_join("typed-by-hand"), "the install script")
        self.assertIsNone(self.c.client_join("the-code-on-the-stick"))
        self.assertIsNone(self.c.client_join("typed-by-hand"))                  # once

    def test_a_removed_desktop_takes_its_codes_along(self):
        """A code made for a desktop that was removed enrolled the next desktop of that name: its stick lay in a drawer for
        up to two weeks."""
        self.codes(hand=("typed-by-hand", 3600), stick=("the-code-on-the-stick", 86400))
        iso = os.path.join(self.c.media_dir(), "desk1", "desk1.iso")
        os.makedirs(os.path.dirname(iso), exist_ok=True)
        util.write_text(iso, "an ISO with that code and its LUKS password\n")
        with mock.patch.object(self.c, "_client_keys", lambda: {"desk1": {"public": "x"}}):
            self.c.remove_computer("desk1")         # (its `client remove` is the stand-in's: it says nothing and ends well)
        self.assertFalse(os.path.exists(iso))       # (the next desktop of its name was offered it as ready)
        # a new desktop of the same name (names() still gives desk1): neither code is good for it
        self.assertIsNone(self.c.client_join("the-code-on-the-stick"))
        self.assertIsNone(self.c.client_join("typed-by-hand"))


if __name__ == "__main__":
    unittest.main()
