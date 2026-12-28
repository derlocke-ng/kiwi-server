"""A desktop's VPN connection made anew never leaves it without one (clientagent.SCRIPT, con_swap): the new profile is
imported beside the old one, and only then the old one goes. It went first, and an import that failed left the computer
without its VPN (the outside review of 20 Dec 2026, L3). nmcli is a stand-in that answers as NetworkManager 1.56 did in a
try on 22 Dec 2026: two profiles of one name may stand side by side, and the new one takes the interface when the old goes."""
import os
import re
import subprocess
import tempfile
import unittest

from kiwiserver import clientagent

NMCLI = r'''#!/bin/bash
echo "$*" >> "$T/calls"
case "$*" in
    "-t -f UUID,NAME connection show") cat "$T/profiles" ;;
    "connection import type wireguard file "*) grep -q PrivateKey "$6" || { echo "Error: failed to import" >&2; exit 1; }
        u=$(printf '%08d-1111-4111-8111-111111111111' "$(wc -l < "$T/profiles")"); n=${6##*/}; echo "$u:${n%.conf}" >> "$T/profiles"
        echo "Connection '${n%.conf}' ($u) successfully added." ;;
    "connection delete uuid "*) [ -e "$T/cut" ] && { kill -9 $PPID; exit 1; }
        sed -i "/^$4:/d" "$T/profiles" ;;
esac
'''
OLD = "5ba078d1-6950-45e6-9605-7685e845afab"


class TestSwap(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        os.makedirs(os.path.join(self.t, "bin"))
        with open(os.path.join(self.t, "bin", "nmcli"), "w") as f:
            f.write(NMCLI)
        os.chmod(os.path.join(self.t, "bin", "nmcli"), 0o755)
        self.fn = re.search(r"^con_swap\(\) \{.*?^\}$", clientagent.SCRIPT, re.S | re.M).group(0).replace("%%", "%")

    def swap(self, profiles, good=True):
        for name, text in (("profiles", "".join(p + "\n" for p in profiles)), ("calls", ""),
                           ("kiwi-net.conf", "[Interface]\nPrivateKey = x\n" if good else "[Interface]\n")):
            with open(os.path.join(self.t, name), "w") as f:
                f.write(text)
        r = subprocess.run(["bash", "-c", 'err=%s/err\n%s\ncon_swap kiwi-net %s/kiwi-net.conf' % (self.t, self.fn, self.t)],
                           env=dict(os.environ, T=self.t, PATH=self.t + "/bin:" + os.environ["PATH"]), capture_output=True, text=True)
        with open(os.path.join(self.t, "profiles")) as f:
            left = f.read().split()
        with open(os.path.join(self.t, "calls")) as f:
            return r.returncode, left, f.read()

    def test_the_new_one_is_in_before_the_old_one_goes(self):
        others = ["11111111-2222-4333-8444-555555555555:kiwi-net-b", "21111111-2222-4333-8444-555555555555:my-kiwi-net"]
        rc, left, calls = self.swap([OLD + ":kiwi-net"] + others)
        self.assertEqual(rc, 0)
        self.assertEqual(left[:2], others)                                          # nobody else's are touched
        self.assertEqual([x.split(":")[1] for x in left[2:]], ["kiwi-net"])
        self.assertNotIn(OLD, " ".join(left))
        self.assertLess(calls.index("connection import"), calls.index("connection delete uuid " + OLD))

    def test_an_import_that_fails_leaves_what_is_there(self):
        rc, left, calls = self.swap([OLD + ":kiwi-net"], good=False)
        self.assertEqual((rc, left), (1, [OLD + ":kiwi-net"]))
        self.assertNotIn("delete", calls)
        with open(os.path.join(self.t, "err")) as f:
            self.assertIn("failed to import", f.read())                             # the reason is there to be said

    def test_a_power_cut_between_the_two_leaves_both_and_the_next_one_puts_it_right(self):
        with open(os.path.join(self.t, "cut"), "w"):
            pass
        _rc, left, _c = self.swap([OLD + ":kiwi-net"])
        self.assertEqual([x.split(":")[1] for x in left], ["kiwi-net"] * 2)      # never none; which one stays: test_auto_connect.py
        os.remove(os.path.join(self.t, "cut"))
        self.assertEqual(len(self.swap(left)[1]), 1)

    def test_the_first_one_and_leftovers(self):
        self.assertEqual([x.split(":")[1] for x in self.swap([])[1]], ["kiwi-net"])
        rc, left, _c = self.swap([OLD + ":kiwi-net", "61111111-2222-4333-8444-555555555555:kiwi-net"])
        self.assertEqual((rc, len(left)), (0, 1))                                    # two of its name from before: one is left


if __name__ == "__main__":
    unittest.main()
