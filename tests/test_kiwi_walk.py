"""What Kiwi's session stumbled over on its walk through 2.416.0 (23 Dec 2026): a button greyed with its reason instead of a
refusal after the click, no line in Activity for what is nobody's business, a word for each value of a setting."""
import os
import sys
import unittest
from unittest import mock

from kiwiserver import cli, config, control as controlmod, form, timeline, ui
from test_kiwiserver import StoreBase, have
from test_ui import made_up_net
from test_unlock_kit import PHONE

AGE = have("age") and have("age-keygen")


class WordsTest(unittest.TestCase):
    def test_a_network_backup_with_nowhere_to_go_is_greyed_with_the_reason(self):
        net = made_up_net()
        self.assertEqual(ui.backups(net)["parts"][0]["rows"][0]["go"], "backup-now")
        for m in net["machines"]:
            m["phase"] = "build"
        first, second = ui.backups(net)["parts"][0]["rows"][:2]
        self.assertTrue(first["off"])
        self.assertNotIn("buttons", first)
        self.assertIn(second["title"], first["sub"])                        # (the way that works, by its name)

    def test_restore_network_leads_somewhere_on_both_sides(self):
        parts = ui.backups(made_up_net())["parts"]
        for side, go in (("app", "restore"), ("page", "/recovery")):
            row = next(r for r in ui.for_side(parts, side)[0]["rows"] if r["title"] == "Restore network")
            self.assertEqual((row["go"], len(row["buttons"])), (go, 1))

    def test_every_value_of_a_base_setting_has_its_word(self):
        schema = {"roles": [{"name": n, "settings": []} for n in ("master", "node", "bare")], "modules": []}
        for host in (None, "quince"):
            for g in form.groups(schema, config.TARGETS, {"hosts": {"quince": {}}}, host):
                for o in (o for f in g["fields"] if f["type"] == "enum" for o in f["options"]):
                    self.assertNotEqual(o["label"], o["value"], (g["title"], o))
                    self.assertEqual(o["label"][:1], o["label"][:1].upper() if o["value"] != "ucore" else "u", o)
        self.assertEqual(set(form.TARGETS), set(config.TARGETS))


@unittest.skipUnless(AGE, "age not installed")
class ActivityTest(StoreBase):
    def setUp(self):
        super().setUp()
        self.init()
        self.c = controlmod.Control(self.f.path, kiwi_cmd=[sys.executable, "-c", "raise SystemExit('no Tang server answered')"],
                                    run_dir=os.path.join(self.tmp, "ram"))

    def test_what_a_controller_does_unasked_is_in_the_log_and_not_in_the_list(self):
        for what in ("login",) + timeline.ROUTINE:
            self.c.audit("phone", what)
        self.assertEqual([e["what"] for e in self.c.audit_tail(5, ssh="beside")], ["login"])
        self.assertEqual({e["what"] for e in self.c.audit_tail(5)}, {"login", *timeline.ROUTINE})      # (offboarding reads it there)

    def test_a_binding_that_failed_is_said_while_the_store_is_open_only(self):
        self.c._identity = "AGE-SECRET-KEY-1X"
        with mock.patch.object(self.c, "_arm_disk"):
            with mock.patch.object(self.c, "locked", side_effect=[False, True]):        # closed while it asked
                self.c.arm_auto()
            self.assertEqual(self.c.audit_tail(5), [])
            with mock.patch.object(self.c, "locked", return_value=False):
                self.c.arm_auto()
        self.assertIn("Clevis binding was not set up: ", self.c.audit_tail(1)[0]["what"])

    def test_no_job_for_boot_systems_that_do_not_exist(self):
        started = []
        with mock.patch.object(self.c, "start", lambda action, **kw: started.append(action) or "job1"), \
                mock.patch.object(self.c, "locked", return_value=False), \
                mock.patch.object(self.c, "controllers", lambda: [("phone", "age1x")]), \
                mock.patch.object(self.c.store, "sync"):
            with mock.patch.object(cli, "boot_systems", lambda fleet: []):
                self.assertEqual(self.c.set_unlock_key("phone", PHONE), "")
            with mock.patch.object(cli, "boot_systems", lambda fleet: ["damson"]):
                self.assertEqual(self.c.set_unlock_key("phone", None), "job1")
        self.assertEqual(started, ["boot-keys"])


if __name__ == "__main__":
    unittest.main()
