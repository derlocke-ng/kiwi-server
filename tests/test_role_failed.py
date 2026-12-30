"""A machine whose apply failed after it was noted as applied counts as changed (Control._note_role_failed): this node's own
machine is noted when its apply starts, for that outlives the page (the outside review of 20 Dec 2026, U6)."""
import os
import sys
import unittest

from kiwiserver import cli, config, control as controlmod, fleetstate
from test_kiwiserver import StoreBase, have

AGE = have("age") and have("age-keygen")
BAD, GOOD = b"now=1\nrole_failed=ks_stack line 12: no space left\n", b"now=1\nrole_failed=\n"


@unittest.skipUnless(AGE, "age not installed")
class TestRoleFailed(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "print('{}')"], run_dir=os.path.join(self.tmp, "ram"))
        self.fleet = config.Fleet.load(self.f.path)
        self.sent("echo one\n")

    def sent(self, script):                 # what cmd_apply notes when this node's own machine starts to apply itself
        cli.record_applied(self.fleet, "a")
        cli.record_rendered(self.fleet, "a", script)

    def told(self):
        return fleetstate.read(self.c.fleet_dir).get("rendered", {}).get("a")

    def test_it_is_no_longer_what_it_was_sent_and_a_later_apply_is_whole(self):
        one = self.told()
        self.c._note_role_failed("a", GOOD)
        self.assertEqual(self.told(), one)
        self.assertNotIn("role_failed", fleetstate.read(self.c.fleet_dir))      # nothing written while all is well
        self.c._note_role_failed("a", BAD)
        self.assertEqual(self.told(), "failed")
        self.assertFalse(cli.stack_only(self.fleet, "a", "echo one\n"))          # never only the stack's steps on half a role
        self.c._note_role_failed("a", GOOD)                                     # it went through after all
        self.assertEqual(self.told(), one)

    def test_a_retry_that_fails_again_and_one_that_works(self):
        self.c._note_role_failed("a", BAD)
        self.sent("echo two\n")                                                  # Apply again: noted at its start
        two = self.told()
        self.c._note_role_failed("a", BAD)                                      # still the old mark, or it failed again
        self.assertEqual(self.told(), "failed")
        self.c._note_role_failed("a", GOOD)
        self.assertEqual(self.told(), two)
        self.assertEqual(fleetstate.read(self.c.fleet_dir).get("role_failed"), {})

    def test_what_its_agent_reports_does_not_make_a_boot_system_whole(self):
        """Its role is in, and a kernel's boot system was not made: noted as "failed" in the same place as the role's fingerprint, its agent's
        next report wrote that one back, and the machine counted as done with Boot SSH missing (Codex, 30 Dec 2026)."""
        from unittest import mock
        from kiwiserver import pieces
        roles, ms = cli.load(cli.argparse.Namespace(fleet=self.f.path, roles_dir=None))[1:]

        def changed():
            fleet = config.Fleet.load(self.f.path)
            return "a" in cli.since_apply(fleet, roles, cli.Renderer(fleet, roles, os.path.join(self.tmp, "o"), None, ms))[0]
        script = cli.Renderer(self.fleet, roles, os.path.join(self.tmp, "o"), None, ms).script(self.fleet.hosts["a"])[0]
        cli.record_rendered(self.fleet, "a", script)
        self.assertFalse(changed())
        cli.record_rendered(self.fleet, "a", script, whole=False)
        sums = {"plain": "p", "secret": "s", "print": cli._fingerprint(script), "data": cli._data_note(script)}
        with mock.patch.object(pieces, "read_sums", lambda *a: sums):
            self.c._note_runs("a", {"runs": ("p", "s"), "agent": pieces.WHOLE_AGENT})
        self.c._note_role_failed("a", BAD)
        self.c._note_role_failed("a", GOOD)
        self.assertEqual(self.told(), cli._fingerprint(script))
        self.assertTrue(changed())
        self.assertFalse(cli.stack_only(self.fleet, "a", script + "# another\n"))
        cli.record_rendered(self.fleet, "a", script)                            # the next apply made it
        self.assertFalse(changed())

    def test_one_never_applied_is_left_alone(self):
        self.c._note_role_failed("b", BAD)
        self.assertNotIn("b", fleetstate.read(self.c.fleet_dir).get("rendered", {}))


if __name__ == "__main__":
    unittest.main()
