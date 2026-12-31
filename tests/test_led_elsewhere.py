"""Two networks with a machine of the same name: a made-up network's master was called as a live one, this computer's SSH config knew that
name with its address and key, and the VPN data went onto the live master (24 Dec 2026). Backlog 790."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_kiwiserver as tk  # noqa: E402
from kiwiserver import remote  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEdz2mt5tnUD"
# what the user's SSH config makes of a target, and whether the machine there shows a certificate of the network's CA
SSH = """#!/bin/sh
for a; do last=$a; [ "$a" = -G ] && ask=1; done
if [ -n "$ask" ]; then echo "user core"; echo "hostname $LEADS"; exit 0; fi
[ "$OURS" = yes ]
"""


class LedElsewhere(tk.Base):
    def setUp(self):
        super().setUp()
        self.bin, self.known = os.path.join(self.tmp, "bin"), os.path.join(self.tmp, "known_hosts")
        os.makedirs(self.bin, exist_ok=True)
        tk.write(os.path.join(self.bin, "ssh"), SSH)
        os.chmod(os.path.join(self.bin, "ssh"), 0o755)
        self.h = self.fleet({"defaults": self.base_defaults(), "hosts": {"sorbet": {"role": "master"}}}).hosts["sorbet"]
        self.name = self.h.hostname
        for p in (mock.patch.object(remote, "KNOWN_HOSTS", self.known), mock.patch.object(remote, "leads_nowhere", lambda a: False),
                  mock.patch.object(remote, "own_key", lambda h: None), mock.patch.object(remote, "_answers", lambda a, *r, **k: a == self.name)):
            p.start()
            self.addCleanup(p.stop)

    def reach(self, leads, known="", ours="no", **kw):
        tk.write(self.known, known)
        with mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"], "LEADS": leads, "OURS": ours, "KIWI_SSH_JUMP": ""}):
            return remote.reach(self.h, **kw)

    def test_a_name_that_leads_to_another_networks_machine_is_refused(self):
        ca = "@cert-authority *.home,sorbet,%s %s\n" % (self.name, KEY)
        for known in ("", ca):          # (the network's CA stands for every name of it and proves nothing about that machine)
            with self.assertRaisesRegex(KiwiError, "sends %s to 5.45.103.17.*Nothing was sent" % self.name):
                self.reach("5.45.103.17", known)
        self.assertIsNone(self.asked("5.45.103.17", ca))

    def asked(self, leads, known):
        tk.write(self.known, known)
        with mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ["PATH"], "LEADS": leads, "OURS": "no", "KIWI_SSH_JUMP": ""}):
            return remote.answering(self.h)

    def test_what_worked_goes_on(self):
        ca = "@cert-authority *.home,sorbet,%s %s\n" % (self.name, KEY)
        port = remote.ssh_port(self.h)
        on_record = "%s %s\n" % (self.name if port == 22 else "[%s]:%d" % (self.name, port), KEY)
        for leads, known, ours in ((self.name, "", "no"),               # no entry of the user's for it
                                   ("5.45.103.17", ca, "yes"),          # an entry, and the machine there proves that it is this network's
                                   ("5.45.103.17", on_record, "no")):   # met before: ssh asks for that very key
            self.assertIn(self.name, self.reach(leads, known, ours), (leads, known))
        self.assertIn("5.45.103.17", self.reach("5.45.103.17", override="core@5.45.103.17"))      # a person's own word


if __name__ == "__main__":
    unittest.main()
