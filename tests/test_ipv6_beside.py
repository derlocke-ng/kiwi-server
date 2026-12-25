"""A site's gateway says when it hears an IPv6 router beside itself (docs/design/ipv6.md, "Until it is built"; backlog 281): it
carries IPv4 only, so devices without the VPN send IPv6 past it. Only said: a note on its page, in the app and in `status`."""
import subprocess
import unittest

from kiwiserver import facts, ui

ROUTES = {
    # as iproute2 prints them: NetworkManager's, the kernel's, systemd-networkd's with two routers
    "nm": "default via fe80::1 dev enp1s0 proto ra metric 100 pref medium",
    "kernel": "default via fe80::1 dev eth0 proto ra metric 1024 expires 1795sec hoplimit 64 pref medium",
    "two": "default proto ra metric 1024 expires 1700sec pref medium\n\tnexthop via fe80::1 dev eth0 weight 1\n\tnexthop via fe80::2 dev eth0 weight 1",
}


class TestIpv6Beside(unittest.TestCase):
    def probe(self, routes, gateway=True):
        """The probe's own lines, with `ip` and `systemctl` as the machine would answer."""
        at = facts.PROBE.index("# a site's gateway that hears an IPv6 router")
        lines = facts.PROBE[at:facts.PROBE.index("\nfi\n", at) + 4]
        stub = ('kv() { printf "%%s=%%s\\n" "$1" "$2"; }\n'
                'ip() { [ "$*" = "-6 route show default table main proto ra" ] || exit 9; printf "%%s" "$ROUTES"; }\n'
                'systemctl() { [ "$*" = "is-active -q kn-gateway.service" ] && [ "%s" = yes ]; }\n' % ("yes" if gateway else "no"))
        r = subprocess.run(["bash", "-c", stub + lines], capture_output=True, text=True, env={"ROUTES": routes, "PATH": "/usr/bin:/bin"})
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout

    def test_only_a_gateway_that_hears_a_router_says_so(self):
        for how, routes in ROUTES.items():
            self.assertEqual(self.probe(routes), "ipv6_beside=yes\n", how)
        self.assertEqual(self.probe(""), "")
        self.assertEqual(self.probe(ROUTES["nm"], gateway=False), "")

    def test_it_is_a_note_with_the_designs_words(self):
        f = facts.parse("now=1000\nuptime=99999\napplied=1\nipv6_beside=yes\n")
        state, problems, notes = facts.assess(f)
        self.assertNotIn("IPv6", " ".join(p["text"] for p in problems))
        said = [d for d in facts.details(notes) if "IPv6" in d["title"]]
        self.assertEqual([(d["title"], d["line"]) for d in said], [("IPv6 bypasses VPN", "The site's router advertises IPv6")])
        self.assertIn("switch off IPv6 router advertisement on that router", said[0]["info"])
        self.assertLessEqual(len(said[0]["info"]), ui.TEXT_LIMITS["info"])
        # the command line prints the note as it is
        self.assertIn("IPv6 bypasses the VPN at its site: the site's router advertises IPv6, and devices without the VPN use it", notes)
        self.assertEqual(state, facts.assess(facts.parse("now=1000\nuptime=99999\napplied=1\n"))[0])

    def test_without_one_nothing_is_said(self):
        for more in ("", "ipv6_beside=\n", "ipv6_beside=no\n"):
            f = facts.parse("now=1000\nuptime=99999\napplied=1\n" + more)
            self.assertNotIn("ipv6_beside", f)
            self.assertNotIn("IPv6", " ".join(facts.assess(f)[2]))


if __name__ == "__main__":
    unittest.main()
