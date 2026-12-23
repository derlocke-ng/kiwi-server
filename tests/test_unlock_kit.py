"""The unlock kit (docs/design/unlock-kit.md): what a controller's phone needs to send a waiting machine its LUKS
password itself, when the control node is the machine that waits (the owner, 13 Dec 2026)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_kiwiserver import Base, write  # noqa: E402
from kiwiserver import remote, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

PHONE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"
OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGnFgYyqkPBcQ1Go4hTBFl6T4Jc3Tn0eTTxcd1WkVn0k"
BOOT = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBootBootBootBootBootBootBootBootBootBootBoot"


class UnlockKitTest(Base):
    def network(self):
        write(os.path.join(self.tmp, "secrets", "luks", "damson.key"), "thediskkey\n")
        write(os.path.join(self.tmp, "secrets", "unlock_ed25519"), "x")
        write(os.path.join(self.tmp, "secrets", "unlock_ed25519.pub"), "ssh-ed25519 AAAAnetwork kiwi-unlock\n")
        return self.fleet({"defaults": self.base_defaults(network={"dhcp": False, "gateway": "192.168.2.1", "dns": ["9.9.9.9"]}), "hosts": {
            "damson": {"target": "debian", "network": {"address": "192.168.2.71/24"}, "disk": "/dev/vda",
                       "debian": {"encrypt": True}, "unlock": {"ssh": True}, "role": "node",
                       "node": {"vpn_ip": "10.8.0.9", "preset": "minimal"}},
            "plain": {"target": "debian", "network": {"address": "192.168.2.72/24"}, "disk": "/dev/vda", "role": "node",
                      "node": {"vpn_ip": "10.8.0.10", "preset": "minimal"}}}})

    def test_a_controllers_key_is_an_ed25519_public_key_and_nothing_else(self):
        f = self.network()
        for bad in ("", "ssh-rsa AAAA", PHONE + '\n,command="sh" ssh-ed25519 AAAA', "ssh-ed25519 short", 'ssh-ed25519 "x"'):
            with self.assertRaises(KiwiError, msg=bad):
                unlock.set_controller_key(f, "phone", bad)
        self.assertTrue(unlock.set_controller_key(f, "phone", PHONE + " kiwi@pixel"))        # (its comment is dropped)
        self.assertFalse(unlock.set_controller_key(f, "phone", PHONE))
        self.assertEqual(unlock.controller_keys(f), {"phone": PHONE})
        self.assertTrue(unlock.set_controller_key(f, "phone", None))
        self.assertFalse(unlock.set_controller_key(f, "phone", None))
        self.assertEqual(unlock.controller_keys(f), {})

    def test_the_boot_system_lets_a_controllers_key_unlock_and_nothing_else(self):
        f = self.network()
        unlock.set_controller_key(f, "phone", PHONE)
        lines = unlock.authorized_lines(f.hosts["damson"])
        self.assertEqual(len(lines), 2)                                  # the network's own key, and the phone's
        mine = lines[1]
        self.assertTrue(mine.endswith(PHONE))
        for must in ("no-port-forwarding", "no-pty", "no-agent-forwarding", 'unlock) cryptroot-unlock;;'):
            self.assertIn(must, mine)
        f.hosts["damson"].target = "coreos"                               # OpenSSH there, and its own command
        line = unlock.authorized_lines(f.hosts["damson"])[1]
        self.assertTrue(line.startswith('restrict,command="case $SSH_ORIGINAL_COMMAND in unlock) exec /usr/bin/kiwi-boot-unlock;;'))
        self.assertTrue(line.endswith(PHONE))
        kit = unlock.kit(f, "phone")["machines"]
        self.assertEqual([(m["name"], m["port"], m["password"], m["pq"]) for m in kit], [("damson", 22, "thediskkey", True)])

    def test_the_job_writes_to_boot_systems_that_are_there(self):
        from kiwiserver import cli
        f = self.network()
        self.assertEqual(cli.boot_systems(f), [])                       # not set up yet: its first apply writes them
        cli.change_state(f, lambda s: s.setdefault("applied", {}).update(damson=1, plain=1))
        self.assertEqual([h.name for h in cli.boot_systems(f)], ["damson"])          # not the one without encryption

    def test_which_dropbear_offers_a_hybrid_post_quantum_key_exchange(self):
        self.assertTrue(unlock.pq_kex("2025.89"))           # mlkem768x25519
        self.assertTrue(unlock.pq_kex("2022.83"))           # sntrup761x25519 (Debian 12)
        self.assertFalse(unlock.pq_kex("2020.81"))          # Debian 11: none
        self.assertIsNone(unlock.pq_kex(""))                # not known yet

    def test_the_kit_holds_what_an_unlock_needs_and_says_when_it_is_ready(self):
        f = self.network()
        h = f.hosts["damson"]
        write(f.resolve_path("secrets/known_hosts.initramfs"), "[192.168.2.71]:2222 %s\n[other]:2222 ssh-ed25519 AAAAother\n" % BOOT)
        kit = unlock.kit(f, "phone")
        self.assertEqual([m["name"] for m in kit["machines"]], ["damson"])          # not the one without encryption
        m = kit["machines"][0]
        self.assertEqual((m["port"], m["host_key"], m["password"], m["ready"]), (2222, BOOT, "thediskkey", False))
        self.assertIn("192.168.2.71", m["addresses"])
        unlock.set_controller_key(f, "phone", PHONE)
        changed = unlock.kit(f, "phone")
        self.assertNotEqual(changed["sum"], kit["sum"])                  # its key came: Kiwi fetches the kit again
        self.assertFalse(changed["machines"][0]["ready"])                # not in the boot system yet
        ran = []
        with mock.patch.object(remote, "run", lambda tgt, script, data=None, **kw: ran.append(data) or
                               ("updated\n%s\ndropbear 2025.89\n" % BOOT).encode()):
            unlock._initramfs_ssh(h, "core@damson")                      # an apply, or the boot-keys job
        self.assertIn(PHONE.encode(), ran[0])                            # the line reached its authorized_keys
        ready = unlock.kit(f, "phone")
        self.assertTrue(ready["machines"][0]["ready"])
        # its boot system's dropbear offers a hybrid post-quantum key exchange (Kiwi takes no other, 13 Dec 2026)
        self.assertEqual((ready["machines"][0]["dropbear"], ready["machines"][0]["pq"]), ("2025.89", True))
        self.assertFalse(unlock.kit(f, "tablet")["machines"][0]["ready"])            # another controller: not its key
        self.assertEqual(unlock.kit(f, "phone")["sum"], ready["sum"])    # the same again: the same sum (not the time)
        unlock.set_controller_key(f, "phone", OTHER)                     # a new key: not ready until it is written
        self.assertFalse(unlock.kit(f, "phone")["machines"][0]["ready"])
        self.assertNotIn("thediskkey", json.dumps({k: v for k, v in ready.items() if k != "machines"}))


if __name__ == "__main__":
    unittest.main()
