"""Codex's repairs of the updates that need the lab before a merge (27 Dec 2026): the checks an update must pass even when a
file, an answer or a process is gone."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from kiwiserver import cli, control, util  # noqa: E402


class Update(unittest.TestCase):
    def setUp(self):
        self.d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # Never call the machine's installed kiwi-stack (cache helpers and old-images can change it).
        self.stack = (ROOT / "roles/common/kiwi-stack").read_text().replace("/usr/local/bin/kiwi-stack", str(self.d / "absent"))
        self.lib = self.d / "lib.sh"
        self.lib.write_text((ROOT / "roles/common/lib.sh").read_text().replace("/usr/local/bin/kiwi-stack", str(self.d / "absent")))

    def bash(self, script):
        (self.d / "test.sh").write_text(script)
        return subprocess.run(["bash", "test.sh"], cwd=self.d, text=True, capture_output=True,
                              env=dict(os.environ, LIB=str(self.lib)))

    def function(self, name):
        start = self.stack.index("\n" + name + "()")
        return self.stack[start:self.stack.index("\n}", start) + 2] + "\n"

    apply = """set -eo pipefail
source "$LIB"
KS_STACK_ENV=stack.env KS_STACK_DIR=$PWD KS_STACK_RUNTIME=podman KS_PENDING=$PWD/pending KS_WAITING=$PWD/waits
KS_STACK_MODULES=(backup photos)
echo 'STACK_UNITS="kn-backup.timer"' > stack.env
ks_gets_newer() { return 0; }
ks_stack_keep_app() { return 1; }
ks_stack_backup_first
"""

    def test_backup_before_the_first_upgrade(self):
        (self.d / "kiwi").mkdir()
        script = self.d / "kiwi/backup.sh"
        script.write_text('#!/bin/bash\nSERVICES[photos]="kn-photos"\necho "$@" > tried\nexit 1\n')
        script.chmod(0o700)
        result = self.bash(self.apply)
        self.assertNotEqual(result.returncode, 0, result)
        self.assertEqual((self.d / "tried").read_text().strip(), "backup photos")
        self.assertEqual(self.bash("KIWI_NO_BACKUP_FOR=photos\n" + self.apply).returncode, 0)

    def test_missing_backup_script(self):
        result = self.bash(self.apply)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("backup.sh", result.stderr)
        self.assertEqual(self.bash("KIWI_UPDATE_NO_BACKUP=1\n" + self.apply).returncode, 0)

    def test_held_backup_stays_due(self):
        note = self.d / "pending"
        note.write_text("photos kn-photos\n")
        result = self.bash(self.function("backup_held") + """
KS_BACKUP_HELD=pending STACK_DIR=$PWD
backup_held
echo "$NOT_NOW"
""")
        self.assertIn("kn-photos", result.stdout)
        self.assertEqual(note.read_text(), "photos kn-photos\n")

    def test_a_failed_restart_is_no_proof(self):
        for state in ("gone - 0 error", "gone - 0 ''", "exited id 999 error", "exited id unknown ''", "exited id 999 ''"):
            with self.subTest(state=state):
                result = self.bash(self.function("never_ran") + """
declare -A NEVER_RAN=([app]=1) WAS_LIFE=()
STACK_RUNTIME=docker
never_ran app """ + state)
                self.assertEqual(result.returncode, 1, result)
        self.assertEqual(self.bash(self.function("never_ran") + "never_ran app created id 0 ''").returncode, 0)

    def test_podman_leaves_the_choice_to_the_stack(self):
        result = self.bash(self.function("update_podman") + """
WENT_BACK=/dev/null
remember_images() { :; }; went_back_tidy() { :; }; leave_first() { :; }; tight() { return 1; }
tries() { echo "$*"; }; update_done() { :; }; moved() { :; }; check_updated() { :; }
update_podman
""")
        self.assertIn("--rollback=false", result.stdout)

    def node(self):
        c = control.Control(str(self.d / "fleet.yaml"), run_dir=str(self.d / "run"))
        c.store = mock.Mock()
        c.store.runtime.return_value = str(self.d)
        c.store.is_open.return_value = True
        (self.d / "fleet").mkdir()
        (self.d / "fleet.yaml.age").write_text("sealed")
        return c

    def test_missing_fleet_link_or_tracking(self):
        c = self.node()
        with self.assertRaises(util.KiwiError):
            c._adopt_open()
        path = self.d / "fleet/fleet.yaml"
        path.write_text("open")
        os.symlink(path, c.fleet_path)
        (path.parent / c.NOTE).write_text('{"saved": {}, "age": {}}')
        with self.assertRaises(util.KiwiError):
            c._adopt_open()
        with self.assertRaises(util.KiwiError):
            c._change_begins()

    def test_missing_open_file_is_not_saved(self):
        c = self.node()
        os.symlink(self.d / "fleet/fleet.yaml", c.fleet_path)
        c._saved["fleet.yaml"] = c._age["fleet.yaml"] = "old"
        with self.assertRaises((util.KiwiError, OSError)):
            c.save_fleet()

    def test_adoption_failure_stops_startup(self):
        with mock.patch.object(control.Control, "_adopt_open", side_effect=util.KiwiError("cannot read the fleet")), self.assertRaises(util.KiwiError):
            control.Control(str(self.d / "fleet.yaml"), run_dir=str(self.d / "run"))

    def test_self_apply_returns_the_image_error(self):
        with mock.patch.object(cli, "OWN_NOTED", ":"), mock.patch.object(cli, "OWN_LOOK", ":"), \
                mock.patch.object(cli, "UPDATE_OWN_GUARDED", "(exit 17)"), mock.patch.object(cli.startermod, "DONE", "absent"):
            r = self.bash("""systemctl() { return 1; }; export -f systemctl
systemd-run() { shift 2; "$@"; }
""" + cli.self_apply(True, role="true"))
        self.assertEqual(r.returncode, 17, r)

    def test_guard_keeps_the_note_until_the_page_answers(self):
        for image, fail in (("old", "restart"), ("new", "tag"), ("new", "restart"), ("new", "health")):
            with self.subTest(image=image, fail=fail):
                note = self.d / "note"
                note.write_text("kn-control old repo:1.0.0 1 1 %s\n" % self.d)
                r = self.bash("""
set -- now
KIWI_GUARD_LIMIT=0 KIWI_OWN_NOTE=note KIWI_QUADLET_DIR=$PWD
logger() { :; }
systemctl() { [[ $1 != restart || %s != restart ]]; }
podman() {
    case $1 in
        inspect) echo %s ;;
        tag) [[ %s != tag ]] ;;
        exec) return 1 ;;
    esac
}
""" % (fail, image, fail) + cli.OWN_GUARD)
                self.assertTrue(note.exists(), r.stderr)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("damaged", cli.OWN_GUARD)

    def test_an_unreadable_shape_stops_the_page(self):
        folder = self.d / "control"
        folder.mkdir()
        for mark in ("99 99.0.0", "broken", "", "1 bad"):
            with self.subTest(mark=mark):
                (folder / "data-shape").write_text(mark)
                with self.assertRaises(util.KiwiError):
                    control.Control(str(self.d / "fleet.yaml"), run_dir=str(self.d / "run"))
                self.assertEqual((folder / "data-shape").read_text(), mark)

    def test_role_done_only_after_the_last_step(self):
        # Run the actual role with its machine operations replaced. Inspect the marker from inside the role too.
        lib = self.lib.read_text().replace("[[ $EUID -eq 0 ]]", "true")
        for end in ("ks_die stopped", "ks_not_up down", "false", "wait", ":"):
            with self.subTest(end=end):
                (self.d / "done").write_text("yesterday")
                result = self.bash("set -e\n" + lib + """
KS_STATE_DIR=$PWD KS_MARKER=done KS_FAILED=failed KS_LOG=log
ks_log_open() { :; }; ks_seed_ours() { :; }; ks_silence() { :; }; ks_base() { :; }; ks_wait_dns() { :; }
ks_role_apply() { if [[ -f done ]]; then touch stale; fi; }
ks_post_script() { :; }; ks_drop_script() { :; }; sync() { :; }
""" + ("KS_WAITS=('photos|failed')\n" if end == "wait" else "") + "ks_main --force\n" + (":" if end == "wait" else end))
                self.assertFalse((self.d / "stale").exists())
                self.assertEqual((self.d / "done").exists(), end == ":", result.stderr)
                self.assertEqual((self.d / "failed").exists(), end != ":")
                self.assertEqual(result.returncode, {":": 0, "ks_not_up down": 76, "wait": 76}.get(end, 1))

    def test_local_fallback_is_tried_again(self):
        r = self.bash("""
set -e
source "$LIB"
KS_STACK_RUNTIME=podman KS_STACK_IMAGES=(repo:new) KS_STACK_SERVICES=(kn-app) KS_STATE_DIR=$PWD KS_QUADLET_DIR=$PWD
echo Image=repo:new > kn-app.container
ks_stack_make_room() { :; }; ks_went_back_stays() { :; }
podman() {
    case "$1" in
        ps) echo 'kn-app old repo:old' ;;
        tag) touch local ;;
        image) [[ -f local ]] ;;
    esac
}
ks_pull_image() { echo pull >> tried; [[ -f online ]]; }
ks_stack_pull
test -f local
touch online
ks_stack_pull
ks_stack_pull
""")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.d / "tried").read_text().split(), ["pull", "pull"])

    def agent(self, function):
        from kiwiserver import machineagent
        start = machineagent.SCRIPT.index("\n" + function + "()")
        return machineagent.SCRIPT[start:machineagent.SCRIPT.index("\n}", start) + 2] + "\n"

    def test_window_failure_reaches_the_agent(self):
        r = self.bash(self.agent("run_pieces") + """
whole() { return 1; }; stack=/bin/true
echo 'exit 13' > role.sh
run_pieces . previous 0
""")
        self.assertEqual(r.returncode, 13, r.stderr)

    def test_failed_restore_is_reported(self):
        r = self.bash(self.agent("engine") + """
eng=$PWD NAME=lime stack=/bin/false
mkdir a-b; touch a-b/stack.sh
echo 'a b' > current
echo "want c d $(date +%s) now - signed" > want
sig() { echo signed; }; apply_lock() { :; }; fetch() { :; }; tar() { :; }
whole() { return 1; }; before_take() { return 1; }; logger() { :; }
run_pieces() { return 1; }
engine want
cat failed
""")
        self.assertIn("pieces before", r.stdout, r.stderr)
        self.assertTrue((self.d / "applying").exists())

    def test_systemd_failure_fails_the_window(self):
        from kiwiserver import roles
        r = self.bash("\n".join(roles.window_lines()) + """
KS_WINDOW_ROOT=$PWD
declare -A KS_WINDOW_FILES=([/etc/systemd/system/test.service]=new) KS_WINDOW_HOW=()
KS_WINDOW_ORDER=(/etc/systemd/system/test.service)
mkdir -p etc/systemd/system
touch etc/systemd/system/test.service
systemctl() { return 1; }; ks_say() { :; }
ks_update_window
""")
        self.assertNotEqual(r.returncode, 0, r)

    def test_pull_failures_reach_the_job(self):
        r = self.bash(self.function("update_one_by_one") + """
declare -A RENAMED=()
UPDATE_RC=0 NOT_UPDATED=$PWD/missed
tries() { echo "app.service repo:tag pending" > "$2"; }
pull_new() { return 1; }; image_id() { :; }; again_later() { :; }
update_one_by_one renamed
exit "$UPDATE_RC"
""")
        self.assertEqual((self.d / "missed").read_text(), "repo:tag\n")
        self.assertEqual(r.returncode, 1)

    def test_update_checks_the_stack_after_images(self):
        stack = self.d / "kiwi-stack"
        stack.write_text('#!/bin/sh\necho "$1" >> calls\n[ "$1" != verify ]\n')
        stack.chmod(0o700)
        r = self.bash(cli.UPDATE_IMAGES.replace("/usr/local/bin/kiwi-stack", str(stack)))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual((self.d / "calls").read_text().split(), ["update", "verify"])

    def test_the_retry_marks_survive_a_boot(self):
        from kiwiserver import facts
        for name in ("update-not-done", "update-postponed"):
            path = "/var/lib/kiwi-server/" + name
            self.assertTrue(path in self.stack, path)
            self.assertTrue(path in Path(facts.__file__).read_text(), path)
        missed = facts.parse("now=100\nupdate_missed=repo/photo\n", local_now=100)
        note = next(p for p in facts.assess(missed)[1] if p["key"] == "update-missed")
        self.assertNotIn("full", note["text"])

    def test_invalid_fleet_note_never_replaces_the_disk(self):
        c = self.node()
        path = self.d / "fleet/fleet.yaml"
        path.write_text("open")
        os.symlink(path, c.fleet_path)
        (path.parent / c.NOTE).write_text("{")
        with self.assertRaises(util.KiwiError):
            c._adopt_open()
        self.assertEqual((self.d / "fleet.yaml.age").read_text(), "sealed")

    def test_backup_runs_under_the_apply_lock(self):
        r = self.bash(self.function("update_verb") + """
UPDATE_RC=0 STACK_RUNTIME=podman POSTPONED=none
update_due() { :; }; apply_lock() { echo lock; }; backup_first() { echo backup; }
old_images() { :; }; update_podman() { echo update; }
update_verb
""")
        self.assertEqual(r.stdout.split(), ["lock", "backup", "update"])

    def test_guard_checks_the_answer_and_version(self):
        # Run the guard's own Python check with a local stand-in for the HTTP reply.
        for version, damaged, good in (("2.3.4", "true", False), ("2.3.3", "false", False), ("2.3.4", "false", True)):
            (self.d / "kn-control.container").write_text("Image=repo:2.3.4\n")
            note = self.d / "note"
            note.write_text("kn-control old repo:2.3.0 1 1 %s\n" % self.d)
            r = self.bash("""
set -- now
KIWI_GUARD_LIMIT=0 KIWI_OWN_NOTE=note KIWI_QUADLET_DIR=$PWD
logger() { :; }
systemctl() { [[ $1 != restart ]]; }
podman() {
    case $1 in
        inspect) echo new ;;
        exec) ANSWER='{"ok":true,"version":"%s","damaged":%s}' python3 -c "import io, os, urllib.request
urllib.request.urlopen = lambda *a, **k: io.StringIO(os.environ['ANSWER'])
$5" "$6" ;;
    esac
}
""" % (version, damaged) + cli.OWN_GUARD)
            self.assertEqual((r.returncode == 0, note.exists()), (good, not good), r)

    def test_bad_shape_stops_the_guard(self):
        (self.d / "control").mkdir()
        path = self.d / "control/data-shape"
        path.write_text("bad\n")
        r = self.bash(cli.OWN_SHAPE + '\nfolder_shape "$PWD"')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(path.read_text(), "bad\n")

    def test_guard_does_not_pass_an_impossible_rollback(self):
        (self.d / "control").mkdir()
        (self.d / "control/data-shape").write_text("2 2.3.4\n")
        (self.d / "note").write_text("kn-control old repo:2.3.0 1 1 %s\n" % self.d)
        r = self.bash("""
set -- now
KIWI_GUARD_LIMIT=0 KIWI_OWN_NOTE=note KIWI_QUADLET_DIR=$PWD
logger() { :; }; systemctl() { [[ $1 != restart ]] || touch restarted; }
podman() { [[ $1 == inspect ]] && echo new; }
""" + cli.OWN_GUARD)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.d / "restarted").exists())
        self.assertTrue((self.d / "control/own-update.said").read_text().startswith("unread "))

    def test_timer_reload_is_retried_after_the_file_changed(self):
        from kiwiserver import roles
        r = self.bash("\n".join(roles.window_lines()) + """
KS_WINDOW_ROOT=$PWD
declare -A KS_WINDOW_FILES=([/etc/systemd/system/test.service]=new) KS_WINDOW_HOW=()
KS_WINDOW_ORDER=(/etc/systemd/system/test.service)
mkdir -p etc/systemd/system
touch etc/systemd/system/test.service
systemctl() { echo "$*"; [[ -f ready ]]; }; ks_say() { :; }
ks_update_window && exit 2
touch ready
ks_update_window
ks_update_window
""")
        self.assertEqual(r.returncode, 0, r)
        self.assertEqual(r.stdout.splitlines(), ["daemon-reload", "daemon-reload"])

    def test_missing_encrypted_fleet_is_not_a_good_save(self):
        c = self.node()
        path = self.d / "fleet/fleet.yaml"
        path.write_text("open")
        os.symlink(path, c.fleet_path)
        c._saved["fleet.yaml"] = util.sha256_file(str(path))
        c._age["fleet.yaml"] = "old"
        (self.d / "fleet.yaml.age").unlink()
        with self.assertRaises(util.KiwiError):
            c.save_fleet()

    def test_a_missing_backup_script_cannot_erase_a_held_backup(self):
        note = self.d / "backup-pending"
        note.write_text("photos kn-photos\n")
        result = self.bash(self.apply.replace("kn-backup.timer", "kn-app.service"))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(note.read_text(), "photos kn-photos\n")

    def test_a_tracked_fleet_can_retry_a_failed_save(self):
        def adopt(c):
            # Adoption succeeded. Only the subsequent save failed, so the existing retry and warning still apply.
            c._saved["fleet.yaml"] = c._age["fleet.yaml"] = "old"
            c._unsaved = "disk full"
            raise OSError("disk full")
        path = self.d / "fleet.yaml"
        (self.d / "open").write_text("hosts: {}\n")
        (self.d / "fleet.yaml.age").write_text("sealed")
        path.symlink_to(self.d / "open")
        with mock.patch.object(control.Control, "_adopt_open", adopt):
            c = control.Control(str(path), run_dir=str(self.d / "run"))
        self.assertEqual(c._unsaved, "disk full")
        path.unlink()
        with mock.patch.object(control.Control, "_adopt_open", adopt), self.assertRaises(util.Unsaved):
            control.Control(str(path), run_dir=str(self.d / "run"))
