"""Execute the stack updater's Bash functions with local stand-ins for the runtime and systemd."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


STACK = Path(__file__).resolve().parents[1] / "roles/common/kiwi-stack"
FUNCTIONS = ("backup_first update_verb update_docker held_back keep_back never_ran wait_well "
             "may_go_back name_held go_back keep_new check_updated go_back_by_hand rolled_back pull_finished images_said looked_at")

# Only load function definitions. The command dispatch at the end of kiwi-stack is for a real host.
STUBS = r"""
declare -A WAS_REF=([app]=repo) WAS_IMAGE=([app]=old) WAS_GOOD=([app]=old) WAS_GOBACK=([app]=true)
declare -A WAS_LIFE WAS_HEALTH NEVER_RAN NEVER_NOW JUDGED PULL_RESULT=()
PULL_REASON= PULL_LAST=
STACK_RUNTIME=podman STACK_DIR=$PWD STACK_UNITS=app-backup.timer UPDATE_RC=0
KEEP_TAG=keep WENT_BACK=notes POSTPONED=postponed NOT_UPDATED=$PWD/failed KS_APPLIED=applied KS_STACK_ENV=stack.env
GOBACK_LABEL=label
logger() { :; }
systemctl() { echo "unit $*"; }
podman() { echo "podman $*" >> calls; }
ctr() {
    case "$1" in
        ps) echo "${other:-}" ;;
        container) echo "${inspection:-}" ;;
        tag) echo "$*" >> calls; return "${tag_rc:-0}" ;;
    esac
}
starts_as() { echo "$2"; }
runs_image() { if [[ $1 == app ]]; then echo "${runs:-new}"; else echo new; fi; }
image_id() { case $1 in old) echo "${earlier-old}" ;; *) echo "${current:-new}" ;; esac; }      # (an id names itself while the image is there)
compose() { :; }
docker_state() { echo running; }
again_later() { echo again; }
note_write() { echo "note $*"; }
note_of() { cat notes 2>/dev/null; }
went_back_drop() { echo "drop $1"; }
remember_images() { :; }
up_all() { echo up; return "${up_rc:-0}"; }
update_due() { return 0; }
update_podman() { echo updated; }
old_images() { echo pruned; }
apply_lock() { echo lock; return "${lock_rc:-0}"; }
tries() { PULL_REASON=${reason:-}; return "${pull_rc:-0}"; }
went_back_tidy() { :; }
leave_first() { :; }
update_done() { :; }
moved() { echo app; }
look() { echo "running|healthy||id|1"; }
epoch() { echo "$1"; }
health_bound() { echo "${bound:-1}"; }
sleep() { :; }
"""
REPORT = """
wait_well() {
    if [[ $1 == update ]]; then echo "app $issue id 30"
    elif [[ -n ${after:-} ]]; then echo "app $after old"; fi
}
"""


class Stack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = STACK.read_text()
        cls.script = "\n".join(re.search(r"^" + name + r"\(\) \{.*?^\}", source, re.M | re.S)[0]
                               for name in FUNCTIONS.split()) + "\n" + STUBS

    def stack(self, code, rc=0):
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(["bash", "-c", self.script + "\n" + code], cwd=work, timeout=5,
                                    env={"PATH": "/usr/bin:/bin", "TMPDIR": work}, capture_output=True, text=True)
            self.assertEqual(result.returncode, rc, result.stdout + result.stderr)
            calls = Path(work, "calls")
            return result.stdout + (calls.read_text() if calls.exists() else "")

    def test_backup_required_before_update(self):
        for setup in ("", "mkdir kiwi; echo 'exit 1' > kiwi/backup.sh; chmod +x kiwi/backup.sh"):
            with self.subTest(setup=setup):
                out = self.stack(setup + "\nupdate_verb", rc=1)
                self.assertNotIn("updated", out)
        self.assertIn("updated", self.stack("STACK_UNITS=none; update_verb"))

    def test_apply_during_backup_requires_another_successful_backup(self):
        for marker in ("applied", "stack.env"):
            with self.subTest(marker=marker):
                out = self.stack("""
backup_first() {
    echo backup
    [[ ! -e $marker ]] || return 1
    touch -d 'next hour' "$marker"
}
marker=""" + marker + "\nupdate_verb", rc=1)
                self.assertEqual(out.splitlines().count("backup"), 2)
                self.assertNotIn("updated", out)

    def test_apply_lock_required_for_update_and_manual_rollback(self):
        for args in ("", "--go-back app"):
            with self.subTest(args=args):
                out = self.stack("STACK_UNITS=none; lock_rc=1; update_verb " + args, rc=75)
                self.assertNotIn("updated", out)
                self.assertNotIn("tag ", out)

    def test_docker_partial_pull_does_not_start_containers(self):
        for setup, rc in (("pull_rc=5; reason=failed", 5), ("pull_rc=75; reason=network", 75)):
            with self.subTest(setup=setup):
                out = self.stack(setup + """
WAS_REF[db]=other
echo 'app repo new old 10 back' > notes
update_docker
images_said
echo result=$UPDATE_RC
cat failed
""")
                self.assertIn("tag old repo", out)
                self.assertNotIn("up\n", out)
                self.assertIn("result=%d" % rc, out)
                self.assertIn("images: other=%s repo=held" % setup.split("=")[-1], out)
                self.assertIn("not updated yet: other\n", out)
                self.assertEqual(out.splitlines()[out.splitlines().index("result=%d" % rc) + 1], "other")     # (the file kiwi-server reads)

    def test_docker_start_failure_keeps_images(self):
        out = self.stack("STACK_RUNTIME=docker; STACK_UNITS=none; up_rc=1; moved() { :; }; update_verb; echo result=$UPDATE_RC")
        self.assertIn("result=1", out)
        self.assertNotIn("pruned", out)

    def test_only_the_failed_image_is_held(self):
        code = "echo 'app repo bad old 10 back' > notes; "
        self.assertEqual(self.stack(code + "current=other; keep_back"), "")
        self.assertIn("drop app\n", self.stack(code + "current=other; keep_back complete"))
        self.assertEqual(self.stack(code + "current=bad; held_back unrelated", rc=1), "")
        self.assertIn("tag old repo", self.stack(code + "current=bad; held_back repo"))
        # the earlier image cannot be put back: nothing is dropped, and its image counts as not updated
        for setup in ("tag_rc=1", "earlier="):
            out = self.stack(code + "current=bad; %s; held_back repo; images_said" % setup)
            self.assertNotIn("drop ", out)
            self.assertIn("images: repo=unavailable", out)

    def test_rollback_requires_consent_of_all_containers_sharing_the_name(self):
        self.stack("may_go_back app")
        for setup in ("WAS_GOBACK[app]=false", "WAS_REF[db]=repo", "other=db; inspection='repo|false'"):
            with self.subTest(setup=setup):
                self.stack(setup + "; may_go_back app", rc=1)

    def test_tag_failure_or_missing_old_image_is_not_a_rollback(self):
        for setup in ("tag_rc=1", "WAS_GOOD[app]=''", "WAS_REF[app]=repo@digest"):
            with self.subTest(setup=setup):
                out = self.stack(setup + "; go_back app down new", rc=1)
                self.assertNotIn("note ", out)
                self.assertNotIn("restart", out)

    def test_restart_only_opted_in_peers(self):
        out = self.stack("WAS_REF[db]=repo; WAS_REF[web]=repo; WAS_GOBACK[web]=true; go_back app down new")
        self.assertIn("restart web.service", out)
        self.assertIn("restart app.service", out)
        self.assertNotIn("restart db.service", out)

    def judge(self, issue, setup="", result=1):
        out = self.stack(REPORT + "\nissue=" + issue + "\n" + setup + "\ncheck_updated app; echo result=$UPDATE_RC")
        self.assertIn("result=%d" % result, out)
        return out

    def test_never_started_preserves_a_shared_database(self):
        for setup in ("WAS_REF[db]=repo", "other=db; inspection='repo|false'"):
            with self.subTest(setup=setup):
                out = self.judge("never", setup)
                self.assertIn("note app repo new old kept", out)
                self.assertNotIn("tag old repo", out)
        out = self.judge("never", "WAS_GOBACK[app]=false", result=0)
        self.assertIn("tag old repo", out)

    def test_startup_and_preexisting_illness_do_not_trigger_rollback(self):
        for issue, setup in (("starting", ""), ("unhealthy", "WAS_HEALTH[app]=unhealthy")):
            with self.subTest(issue=issue):
                self.assertNotIn("tag ", self.judge(issue, setup, result=0))

    def test_slow_migration_and_stateful_app_keep_the_previous_image(self):
        for issue, setup in (("slow", ""), ("unhealthy", "WAS_GOBACK[app]=false")):
            with self.subTest(issue=issue):
                out = self.judge(issue, setup)
                self.assertIn("tag old keep:app", out)
                self.assertIn("note app repo new old kept", out)
                self.assertNotIn("tag old repo", out)

    def test_no_manual_recovery_promised_when_tag_fails(self):
        self.assertNotIn("note ", self.judge("slow", "tag_rc=1"))

    def test_unsuccessful_automatic_rollback_fails_update(self):
        for issue, setup in (("unhealthy", "after=down"), ("never", "tag_rc=1"),
                             ("unhealthy", "tag_rc=1"), ("down", "STACK_RUNTIME=docker; up_rc=1")):
            with self.subTest(issue=issue, setup=setup):
                self.assertIn("tag old repo", self.judge(issue, setup))

    def test_manual_rollback_needs_an_outstanding_note(self):
        out = self.stack("remember_images() { echo inspected; }; go_back_by_hand app", rc=1)
        self.assertNotIn("inspected", out)
        out = self.stack("echo 'app repo new old 10 back' > notes; runs=old; go_back_by_hand app")
        self.assertNotIn("tag ", out)
        self.assertIn("went back already", out)
        # a note alone proves nothing: the container still runs the image it was not well on
        self.assertIn("tag old repo", self.stack("echo 'app repo new old 10 back' > notes; go_back_by_hand app"))
        self.assertNotIn("drop ", self.stack("echo 'app repo new old 10 back' > notes; earlier=; go_back_by_hand app", rc=1))

    def test_manual_rollback_must_restore_service(self):
        for setup in ("after=down", "tag_rc=1", "STACK_RUNTIME=docker; up_rc=1"):
            with self.subTest(setup=setup):
                code = REPORT + "\necho 'app repo new old 10 kept' > notes\n" + setup
                self.assertIn("tag old repo", self.stack(code + "; go_back_by_hand app", rc=1))

    def test_podman_rollback_reports_failure_and_records_only_real_changes(self):
        out = self.stack("current=old; runs=old; rolled_back app; echo result=$UPDATE_RC")
        self.assertIn("result=1", out)
        self.assertNotIn("note ", out)
        self.assertNotIn("tag ", self.stack("rolled_back app"))         # (it does not run the earlier one: nothing is written down as gone back)
        out = self.stack("runs=old; WAS_REF[db]=repo; WAS_REF[web]=other; rolled_back app")
        self.assertIn("podman tag old repo", out)
        self.assertIn("note app repo new old back", out)
        self.assertIn("note db repo new old moved", out)
        self.assertNotIn("note web", out)

    def watch(self, first, later="", rc=1, setup=""):
        return self.stack("""
KS_HEALTH_WAIT=2 KS_HEALTH_STEP=1 KS_UPDATE_SETTLE=1
look() {
    if (( waited )); then echo "$later"; else echo "$initial_status"; fi
}
""" + f"initial_status='{first}'\nlater='{later or first}'\n" + setup + "\nwait_well update app", rc)

    def test_a_container_that_ran_may_have_written_data(self):
        self.assertIn("app down", self.watch("running|||id|1", "gone", setup="STACK_RUNTIME=docker"))
        self.assertIn("app never", self.watch("gone", setup="STACK_RUNTIME=docker"))
        self.assertIn("app down", self.watch("gone", setup="STACK_RUNTIME=podman"))
        self.assertIn("app never", self.watch("exited|||id|0"))
        self.assertIn("app down", self.watch("exited|||id|10"))

    def test_restart_and_unhealthy_are_failures(self):
        self.assertIn("app restarting", self.watch("running|||id|1", "running|||id|2"))
        self.assertIn("app unhealthy", self.watch("running|unhealthy||id|1"))
        self.assertEqual(self.watch("running|||id|1|container:a", "running|||id|2|container:b", rc=0), "")

    def test_health_deadline_respects_the_containers_own_startup_time(self):
        first = "running|starting||id|1"
        self.assertEqual(self.watch("exited|||id|0", "running|healthy||id|1", rc=0), "")
        self.assertEqual(self.watch(first, "running|healthy||id|1", rc=0), "")
        self.assertIn("app slow id 1", self.watch(first))
        self.assertIn("app starting id 2", self.watch(first, rc=0, setup="bound=60"))
