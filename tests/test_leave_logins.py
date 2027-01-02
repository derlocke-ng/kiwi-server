"""Run the installed desktop script, including managed(), with a private login database."""
import base64
import json
import os
import pty
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_clients
import test_kiwiserver
from kiwiserver import cli, clientagent, ui


class Leave(unittest.TestCase):
    setUp = test_clients.TestClientProfileAndOrders.setUp
    managed_stubs = test_clients.TestClientProfileAndOrders.managed_stubs
    run_managed = test_clients.TestClientProfileAndOrders.run_managed
    read = test_clients.TestClientProfileAndOrders.read
    answer = test_clients.TestClientProfileAndOrders.answer
    SSSD_AUTH = test_clients.TestClientProfileAndOrders.SSSD_AUTH
    SSSD_NSS = test_clients.TestClientProfileAndOrders.SSSD_NSS
    old = "sssd with-faillock with-mkhomedir"
    password = "$6$salt$" + "x" * 86

    def desktop(self, module="", setup=True):
        # SIGKILL also bypasses the cleanup trap for mktemp.
        self.enterContext(mock.patch.dict(os.environ, TMPDIR=self.t))
        self.managed_stubs(self.old)
        self.root = Path(self.t)
        self.agent = self.root / "bin/kiwi-client-agent"
        self.script = self.script.replace("/home/*", self.t + "/home/*").replace("/run/nologin", self.t + "/run/nologin")
        for d in ("sys/pam.d", "home/nina", "home/sam", "home/other"):
            (self.root / d).mkdir(parents=True)
        self.w("home/nina/work", "keep me")
        self.w("sys/passwd", "root:x:0:0::/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\n")
        self.w("sys/group", "wheel:x:10:sam\n")
        self.w("sys/shells", "/bin/bash\n")
        self.w("sys/sudoers", "%wheel ALL=(ALL) ALL\n")
        self.w("sys/pam.d/login", "auth substack system-auth\naccount include system-auth\n")
        self.w("sys/pam.d/sudo", "auth include system-auth\naccount include system-auth\n")
        self.w("sys/nsswitch.conf", "passwd: files sss\ngroup: files sss\n")
        for f in ("system-auth", "password-auth"):
            self.w("sys/pam.d/" + f, self.SSSD_AUTH)
        self.shadow()
        (self.root / "old").mkdir()
        for f in ("system-auth", "password-auth", "nsswitch.conf"):
            src = "sys/" if f == "nsswitch.conf" else "sys/pam.d/"
            self.w("old/" + f, self.read(src + f))
        self.w("modules", module)
        self.w("services", "off\n")
        self.w("people", f"nina:x:20000:20000::{self.t}/home/nina:/bin/bash\n")
        stubs = {
            "sync": "exit 0",
            "id": 'if [ "$1" = -u ]; then echo 0; else exit 1; fi',
            "getent": '''if [ "$1" = -s ]; then
                    [ "$2" = kanidm ] || exit 1
                    shift 2
                    if [ "$2" = -- ]; then shift; fi
                    [ -n "$2" ] || [ ! -f T/no-enumeration ] || exit 0
                    awk -F: -v u="$2" 'u=="" || $1==u || $3==u' T/people
                    exit
                fi
                case "$1" in
                passwd) cat T/sys/passwd T/people ;;
                group) cat T/sys/group ;;
                *) exit 2 ;; esac | awk -F: -v u="$2" 'u=="" || $1==u || $3==u' ''',
            "loginctl": 'echo "$*" >> T/session-calls; cat T/sessions 2>/dev/null',
            "faillock": 'if [ -f T/locked ]; then echo "2027-01-01 02:15:12 TTY /dev/tty1 V"; fi',
            "sudo": '''test ! -f T/denied || exit 1
                if [ -n "$BREAK" ] && [ "$(tail -1 T/steps)" = "$BREAK" ]; then exit 1; fi
                echo "    (ALL : ALL) ALL"''',
            "semodule": '''case "$1" in
                -l) if [ "$2" = --checksum ] && grep -qx kiwi-kanidm2 T/modules; then
                        echo "kiwi-kanidm2 $(cat T/module-id)"
                    else cat T/modules; fi ;;
                -i) echo kiwi-kanidm2 > T/modules ;;
                -r) : > T/modules; step module ;; esac''',
            "systemctl": '''case "$1" in
                enable) echo on > T/services ;;
                disable) if [[ $* = *kanidm* ]]; then
                        echo off > T/services
                        if [ -n "$EDIT" ]; then echo manual > T/sys/kanidm/config; fi
                        step services
                    else echo other >> T/steps; fi ;;
                is-enabled) # (word and exit code of the real one. Kanidm's package has its second service without [Install])
                    if [[ $* = *kanidm-unixd-tasks* ]]; then word=$(cat T/tasks-word 2>/dev/null || echo static)
                    elif grep -qx on T/services; then word=enabled; else word=disabled; fi
                    echo "$word"
                    case $word in enabled|enabled-runtime|static|indirect) exit 0 ;; not-found) exit 4 ;; *) exit 1 ;; esac ;;
                is-active) if [[ $* = *getty* ]]; then test ! -f T/no-console; else grep -qx on T/services; fi ;;
                esac''',
            "authselect": '''p=T/sys/authselect/custom/kanidm
                case $1 in
                current) cat T/auth-current ;;
                create-profile) mkdir -p "$p"; cp T/sys/pam.d/*-auth T/sys/nsswitch.conf "$p/" ;;
                check) test ! -e T/invalid ;;
                test) case "${*: -1}" in
                    --system-auth) cat T/old/system-auth ;;
                    --password-auth) cat T/old/password-auth ;;
                    --nsswitch) cat T/old/nsswitch.conf ;;
                    --all) cat T/old/* ;; *) exit 1 ;; esac ;;
                select|apply-changes)
                    if [ "$1" = select ]; then shift; raw="$*"; echo "${raw% --force}" > T/auth-current; fi
                    case "$(cat T/auth-current)" in custom/kanidm) ;; *) p=T/old ;; esac
                    cp "$p"/*-auth T/sys/pam.d/ && cp "$p"/nsswitch.conf T/sys/ || exit 1
                    if [ "$p" = T/old ]; then step select; fi ;;
                esac''',
            "rm": '''/bin/rm "$@" || exit 1
                case "${*: -1}" in */kiwi-network) step sudo ;; */ca.pem) step config ;; */custom/kanidm|*/custom/.kiwi.*) step profile ;; esac''',
        }
        for name, code in stubs.items():
            self.w("bin/" + name, ("#!/bin/bash\nstep() { echo \"$1\" >> T/steps; "
                                   "if [ \"$CUT\" = \"$1\" ]; then kill -KILL \"$PPID\"; fi; "
                                   "if [ \"$FAIL\" = \"$1\" ]; then exit 1; fi; }\n" + code + "\n").replace("T/", self.t + "/"), 0o755)
        self.w("module-id", "sha256:original\n")
        if not setup:
            return
        self.run_managed()
        self.assertEqual(self.read("auth-current").strip(), "custom/kanidm")
        self.w("steps", "")

    def shadow(self, name="sam", password=password, age="20000:0:99999:7:::"):
        self.w("sys/shadow", f"{name}:{password}:{age}\n", 0o600)

    def leave(self, *args, answer=None, **env):
        command = [self.agent, "leave", *args]
        environment = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], **env)
        if answer is None:
            return subprocess.run(command, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=30, env=environment)
        master, slave = pty.openpty()
        try:
            os.write(master, answer.encode())
            return subprocess.run(command, stdin=slave, text=True, capture_output=True, timeout=30, env=environment)
        finally:
            os.close(slave)
            os.close(master)

    def intact(self):
        self.assertEqual(self.read("auth-current").strip(), "custom/kanidm")
        self.assertIn("pam_kanidm.so", self.read("sys/pam.d/password-auth"))
        self.assertIn("kanidm", self.read("sys/nsswitch.conf"))
        self.assertIn("%admins", self.read("sys/sudoers.d/kiwi-network"))
        self.assertEqual(self.read("services"), "on\n")
        self.assertEqual(self.read("modules"), "kiwi-kanidm2\n")
        self.assertTrue(self.read("sys/kanidm/unixd"))
        self.assertTrue(self.read("sys/kanidm/config"))
        self.assertTrue(self.read("sys/kanidm/ca.pem"))
        self.assertEqual(self.read("home/nina/work"), "keep me")

    def removed(self, module=""):
        self.assertEqual(self.read("sys/pam.d/password-auth"), self.SSSD_AUTH)
        self.assertEqual(self.read("sys/nsswitch.conf"), self.read("old/nsswitch.conf"))
        self.assertEqual(self.read("auth-current").strip(), self.old)
        self.assertEqual(self.read("services"), "off\n")
        self.assertEqual(self.read("modules"), module)
        for f in ("sudoers.d/kiwi-network", "kanidm/config", "kanidm/unixd", "kanidm/ca.pem", "authselect/custom/kanidm"):
            self.assertFalse((self.root / "sys" / f).exists(), f)
        self.assertEqual(self.read("home/nina/work"), "keep me")
        self.assertFalse(self.agent.exists())
        self.assertFalse((self.root / "bin/kiwi-client-agent.new").exists())

    def test_yes(self):
        self.desktop()
        r = self.leave(answer="yes\n")
        self.assertEqual(r.returncode, 0, r)
        self.assertIn("admin rights", r.stdout)
        self.assertIn("nina", r.stdout)
        self.assertNotIn("sam", r.stdout)
        self.assertNotIn("other", r.stdout)
        self.assertEqual(self.read("steps").splitlines()[:6], ["select", "sudo", "services", "config", "module", "profile"])
        self.removed()

    def test_terminal_waits_before_changing_anything(self):
        self.desktop()
        (self.root / "bin/flock").unlink()
        lock = self.root / "run/kiwi-client-agent.lock"
        self.w("bin/authselect", self.read("bin/authselect").replace("case $1 in", f'''
            if [ "$1" = current ]; then
                if flock -n {lock} true; then echo unlocked; else echo locked; fi >> {self.t}/checks
            fi
            case $1 in'''), 0o755)
        master, slave = pty.openpty()
        try:
            env = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])
            with subprocess.Popen([self.agent, "leave"], stdin=slave, stdout=subprocess.PIPE, text=True, env=env) as process:
                try:
                    for line in process.stdout:
                        if "Remove network logins" in line:
                            break
                    else:
                        self.fail("The agent did not ask before leaving.")
                    self.assertTrue((self.root / "agent/conf").exists())
                    self.assertEqual(self.read("steps"), "")
                    self.intact()
                    self.assertEqual(self.read("checks"), "locked\n")
                    self.assertEqual(subprocess.call(["flock", "-n", lock, "true"]), 0)
                    self.w("sys/authselect/custom/kanidm/local", "keep me\n")
                    os.write(master, b"yes\n")
                    self.assertEqual(process.wait(timeout=30), 1)
                    self.assertEqual(self.read("checks"), "locked\nlocked\n")
                    self.assertEqual(self.read("sys/authselect/custom/kanidm/local"), "keep me\n")
                    self.still_enrolled()
                    self.intact()
                finally:
                    if process.poll() is None:
                        process.kill()
        finally:
            os.close(slave)
            os.close(master)

    def test_terminal_cannot_read_a_busy_record(self):
        self.desktop()
        self.w("bin/flock", f'#!/bin/sh\necho "$*" >> {self.t}/locks\nexit 1\n', 0o755)
        self.w("bin/authselect", f'#!/bin/sh\ntouch {self.t}/checked\nexit 1\n', 0o755)
        r = self.leave(answer="no\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("busy", r.stdout + r.stderr)
        self.assertEqual(self.read("locks"), "-w 60 9\n")
        self.assertFalse((self.root / "checked").exists())
        self.still_enrolled()
        self.intact()

    def test_no(self):
        self.desktop()
        r = self.leave(answer="no\n")
        self.assertIn("admin rights", r.stdout)
        self.assertFalse((self.root / "agent").exists())
        self.intact()

    def test_terminal_asks_again_after_a_wrong_word(self):
        self.desktop()
        r = self.leave(answer="maybe\nkeep\nno\n")
        self.assertEqual(r.returncode, 0, r)
        self.assertEqual(r.stdout.count("Answer yes or no."), 3)
        self.assertEqual(r.stdout.count("Remove network logins"), 1)
        self.assertNotIn("--logins", r.stdout + r.stderr)
        self.intact()

    def test_failure_after_each_change(self):
        self.desktop()
        for step in ("select", "sudo", "services", "config", "module", "profile"):
            with self.subTest(step=step):
                r = self.leave("--logins", "remove", FAIL=step)
                self.assertNotEqual(r.returncode, 0, r)
                self.assertIn("restored", r.stdout + r.stderr)
                self.assertTrue((self.root / "agent/conf").exists())
                self.intact()

    def test_a_service_is_off_by_the_word_systemd_gives(self):
        self.desktop()
        saved = self.enterContext(tempfile.TemporaryDirectory())
        shutil.copytree(self.t, saved, dirs_exist_ok=True)
        for word, off in (("static", True), ("indirect", True), ("disabled", True), ("masked", True), ("not-found", True),
                          ("enabled", False), ("enabled-runtime", False), ("linked", False), ("a-new-word", False)):
            with self.subTest(word=word):
                shutil.rmtree(self.t)
                shutil.copytree(saved, self.t)
                self.w("tasks-word", word + "\n")
                r = self.leave("--logins", "remove")
                if off:
                    self.assertEqual(r.returncode, 0, r)
                    self.removed()
                else:
                    self.assertNotEqual(r.returncode, 0, r)
                    self.assertIn("restored", r.stdout)
                    self.assertTrue((self.root / "agent/conf").exists())
                    self.intact()

    def test_hand_edits(self):
        self.desktop()
        self.w("sys/pam.d/system-auth", self.SSSD_AUTH + "# by hand\n")
        self.shadow(password="!")
        r = self.leave("--logins", "remove")
        self.assertEqual(r.returncode, 0, r)
        self.assertIn("changed", r.stdout + r.stderr)
        self.assertNotIn("password", r.stdout)
        self.intact()
        self.assertIn("by hand", self.read("sys/pam.d/system-auth"))
        self.assertFalse((self.root / "agent/conf").exists())
        self.assertFalse(self.agent.exists())
        self.assertFalse((self.root / "state-logins").exists())

    def test_cut_after_each_change(self):
        self.desktop()
        saved = self.enterContext(tempfile.TemporaryDirectory())
        shutil.copytree(self.t, saved, dirs_exist_ok=True)
        for step in ("select", "sudo", "services", "config", "module", "profile"):
            with self.subTest(step=step):
                shutil.rmtree(self.t)
                shutil.copytree(saved, self.t)
                r = self.leave("--logins", "remove", CUT=step)
                self.assertEqual(r.returncode, -9, r)
                self.assertEqual(self.read("auth-current").strip(), self.old)
                for pam in ("system-auth", "password-auth"):
                    self.assertIn("pam_unix.so", self.read("sys/pam.d/" + pam))
                self.assertIn("passwd: files", self.read("sys/nsswitch.conf"))
                self.assertIn("wheel:x:10:sam", self.read("sys/group"))
                self.assertIn("%wheel ALL=(ALL) ALL", self.read("sys/sudoers"))
                self.assertIn(self.password, self.read("sys/shadow"))
                r = self.leave("--logins", "remove")
                self.assertEqual(r.returncode, 0, r)
                self.removed()

    def test_access_rechecked_before_next_change(self):
        self.desktop()
        for step in ("select", "sudo", "services", "config", "module", "profile"):
            with self.subTest(step=step):
                self.w("steps", "")
                r = self.leave("--logins", "remove", BREAK=step)
                self.assertNotEqual(r.returncode, 0, r)
                self.assertIn("restored", r.stdout)
                self.assertEqual(self.read("steps").splitlines()[-1], step)
                self.intact()

    def test_original_profile_must_have_two_working_stacks(self):
        self.desktop()
        self.w("old/password-auth", "auth required pam_deny.so\n")
        self.eligible(False)
        self.w("old/password-auth", self.SSSD_AUTH)
        self.w("old/nsswitch.conf", "passwd: files\ngroup: sss\n")
        self.eligible(False)

    def test_local_login_must_be_reachable(self):
        self.desktop()
        self.w("old/password-auth", "auth required pam_unix.so\nauth required pam_deny.so\naccount required pam_unix.so\n")
        self.eligible(False)
        self.w("old/password-auth", self.SSSD_AUTH)
        self.w("old/nsswitch.conf", "passwd: sss [NOTFOUND=return] files\ngroup: files\n")
        self.eligible(False)
        self.w("old/nsswitch.conf", "passwd: files\ngroup: files\nshadow: sss\n")
        self.eligible(False)

    def test_previous_profile_checks_failed_logins(self):
        self.desktop()
        self.w("old/system-auth", "auth required pam_faillock.so preauth\n" + self.SSSD_AUTH)
        self.w("locked", "")
        self.eligible(False)
        (self.root / "locked").unlink()
        self.eligible(True)

    def test_sudo_must_accept_the_local_password(self):
        self.desktop()
        self.w("bin/sudo", '#!/bin/sh\necho "    rootpw"\necho "    (ALL) ALL"\n', 0o755)
        self.eligible(False)
        self.w("bin/sudo", '#!/bin/sh\necho "    (ALL) ALL"\necho "    (ALL) !ALL"\n', 0o755)
        self.eligible(False)
        self.w("sys/pam.d/login", "auth optional pam_warn.so # pam_unix.so\naccount include system-auth\n")
        self.w("bin/sudo", '#!/bin/sh\necho "    (ALL) ALL"\n', 0o755)
        self.eligible(False)

    def test_sudo_reads_the_local_grant(self):
        self.desktop()
        self.w("old/nsswitch.conf", "passwd: files\ngroup: files\nsudoers: sss\n")
        self.eligible(False)
        self.w("old/nsswitch.conf", "passwd: files\ngroup: files\nsudoers: files sss\n")
        self.w("sys/sudoers.d/local", self.read("sys/sudoers"))
        self.w("sys/sudoers", "")
        self.eligible(False)
        self.w("bin/visudo", f'#!/bin/sh\necho "{self.t}/sys/sudoers.d/local: parsed OK"\n', 0o755)
        self.eligible(True)

    def test_preinstalled_module_stays(self):
        self.desktop(module="kiwi-kanidm2\n")
        r = self.leave("--logins", "remove")
        self.assertEqual(r.returncode, 0, r)
        self.assertNotIn("module", self.read("steps"))
        self.removed(module="kiwi-kanidm2\n")

    def test_partial_profile_copy_is_never_published(self):
        self.desktop(setup=False)
        self.w("bin/cp", '''#!/bin/bash
            if [[ "$*" = *authselect/custom/kanidm* && "$*" = *state-logins/saved* ]]; then
                /bin/cp "$@" || exit 1
                find "''' + self.t + '''/state-logins" -name password-auth -delete
                exit 1
            fi
            exec /bin/cp "$@"
        ''', 0o755)
        self.run_managed()
        self.assertFalse((self.root / "state-logins/saved/kanidm").exists())
        self.assertFalse((self.root / "state-logins/active").exists())
        (self.root / "bin/cp").unlink()
        self.w("sys/authselect/custom/kanidm/local", "keep me\n")
        self.update_logins()
        self.assertFalse((self.root / "state-logins/active").exists())
        self.assertIn("original settings", self.leave("--logins", "remove").stdout)
        self.assertEqual(self.read("sys/authselect/custom/kanidm/local"), "keep me\n")

    def test_before_with_the_original_profile(self):
        self.desktop(setup=False)
        (self.root / "state-logins").mkdir()
        self.w("state-logins/before", self.old + "\n")
        self.run_managed()
        self.assertIn("ask", self.leave("--check-logins").stdout)

    def test_only_unfinished_files(self):
        self.desktop(setup=False)
        (self.root / "state-logins").mkdir()
        self.w("state-logins/before.new", "partial")
        self.w("state-logins/active.new", "partial")
        self.run_managed()
        self.assertEqual(self.read("state-logins/before").strip(), self.old)
        self.assertIn("ask", self.leave("--check-logins").stdout)

    def test_a_link_is_not_an_unfinished_record(self):
        self.desktop(setup=False)
        folder = self.root / "state-logins"
        folder.symlink_to(self.root / "home/nina")
        self.w("home/nina/before.new", "keep this too")
        self.run_managed()
        self.assertEqual(self.read("home/nina/before.new"), "keep this too")
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_a_link_inside_an_unfinished_record(self):
        self.desktop(setup=False)
        (self.root / "state-logins").mkdir()
        (self.root / "state-logins/before.new").symlink_to(self.root / "home/nina/work")
        self.run_managed()
        self.intact()
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_incomplete_refresh_preserves_the_previous_copy(self):
        self.desktop()
        saved = self.record()
        self.w("bin/cp", '''#!/bin/bash
            /bin/cp "$@" || exit 1
            if [[ "$*" = *state-logins/saved* ]]; then
                /bin/rm -f "${@: -1}/unixd"
            fi
        ''', 0o755)
        self.update_logins()
        for path, contents in saved.items():
            self.assertEqual(path.read_bytes(), contents)
        self.assertIn("settings changed", self.leave("--check-logins").stdout)

    def test_failed_sync_does_not_publish_before(self):
        self.desktop(setup=False)
        self.w("bin/sync", "#!/bin/sh\nexit 1\n", 0o755)
        self.run_managed()
        self.assertFalse((self.root / "state-logins/before").exists())
        self.intact()

    def test_module_query_must_finish_before_publication(self):
        self.desktop(setup=False)
        self.w("bin/semodule", self.read("bin/semodule").replace("case", '''
            if [ "$2" = --checksum ]; then echo "kiwi-kanidm2 partial"; exit 1; fi
            case''', 1), 0o755)
        self.run_managed()
        self.assertFalse((self.root / "state-logins/module").exists())
        self.intact()
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_an_empty_module_answer_is_not_a_record(self):
        self.desktop(setup=False)
        self.w("bin/semodule", self.read("bin/semodule").replace("case", 'if [ "$2" = --checksum ]; then exit 0; fi\ncase', 1), 0o755)
        self.run_managed()
        self.assertFalse((self.root / "state-logins/module").exists())
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_a_module_name_alone_cannot_authorise_removal(self):
        self.desktop(setup=False)
        self.w("module-id", "")
        self.run_managed()
        self.assertFalse((self.root / "state-logins/module").exists())
        self.update_logins()
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_each_line_of_moving_must_fit(self):
        self.desktop()
        self.w("full", 'echo() { if [ "$*" = "$FULL" ]; then return 1; fi; builtin echo "$@"; }\n')
        for line in ("module", "enable kanidm-unixd.service", "start kanidm-unixd.service"):
            with self.subTest(line=line):
                r = self.leave("--logins", "remove", BASH_ENV=self.t + "/full", FULL=line)
                self.assertNotEqual(r.returncode, 0, r)
                self.assertFalse((self.root / "state-logins/moving").exists())
                self.assertEqual(self.read("steps"), "")
                self.intact()

    def test_failed_sync_does_not_publish_moving(self):
        self.desktop()
        self.w("bin/sync", "#!/bin/sh\nexit 1\n", 0o755)
        r = self.leave("--logins", "remove")
        self.assertNotEqual(r.returncode, 0, r)
        self.assertFalse((self.root / "state-logins/moving").exists())
        self.assertEqual(self.read("steps"), "")
        self.intact()

    def test_a_replacement_module_stays(self):
        self.desktop()
        self.w("module-id", "sha256:replacement\n")
        r = self.leave("--logins", "remove")
        self.assertIn("changed", r.stdout)
        self.assertNotIn("module", self.read("steps"))
        self.intact()

    def test_a_change_during_removal_stays(self):
        self.desktop()
        r = self.leave("--logins", "remove", EDIT="yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Stay logged in", r.stdout)
        self.assertEqual(self.read("sys/kanidm/config"), "manual\n")
        self.assertIn("pam_unix.so", self.read("sys/pam.d/system-auth"))
        self.assertIn("%wheel", self.read("sys/sudoers"))

    def test_profile_changed_outside_agent(self):
        self.desktop()
        for f in ("sys/kanidm/config", "sys/authselect/custom/kanidm/password-auth", "auth-current"):
            with self.subTest(f=f):
                old = self.read(f)
                self.w(f, "custom/own\n")
                r = self.leave("--check-logins")
                self.assertNotIn("?", r.stdout)
                self.assertIn("changed", r.stdout)
                self.assertEqual(self.read("steps"), "")
                self.assertEqual(self.read(f), "custom/own\n")
                self.w(f, old)

    def update_logins(self):
        self.profile = self.profile.replace(base64.b64encode(self.ca.encode()), base64.b64encode(b"new CA"))
        (self.root / "state/profile.sum").unlink(missing_ok=True)
        self.run_managed(login="staff", admins="support")
        self.assertEqual(self.read("sys/kanidm/ca.pem"), "new CA\n")
        self.assertIn('pam_allowed_login_groups = ["staff"]', self.read("sys/kanidm/unixd"))
        self.assertIn("%support ", self.read("sys/sudoers.d/kiwi-network"))
        self.assertNotIn("%admins ", self.read("sys/sudoers.d/kiwi-network"))

    def record(self):
        return {p: p.read_bytes() for p in (self.root / "state-logins").rglob("*") if p.is_file()}

    def test_updates_after_an_outside_change(self):
        self.desktop()
        record = self.record()
        self.w("sys/nsswitch.conf", self.read("sys/nsswitch.conf") + "# by hand\n")
        self.update_logins()
        self.assertEqual(self.record(), record)
        self.assertIn("by hand", self.read("sys/nsswitch.conf"))
        r = self.leave("--logins", "remove")
        self.assertIn("settings changed", r.stdout)
        self.assertIn("%support ", self.read("sys/sudoers.d/kiwi-network"))

    def test_updates_after_a_feature_change(self):
        self.desktop()
        record = self.record()
        self.w("auth-current", "custom/kanidm with-fingerprint\n")
        self.w("modules", "")
        self.w("module-id", "sha256:new\n")
        self.update_logins()
        self.assertEqual(self.record(), record)
        self.assertIn("with-fingerprint", self.read("auth-current"))
        self.assertIn("settings changed", self.leave("--check-logins").stdout)

    def test_record_follows_our_profile_repair(self):
        self.desktop()
        for folder in ("sys/authselect/custom/kanidm", "state-logins/saved/kanidm"):
            self.w(folder + "/nsswitch.conf", self.read("old/nsswitch.conf"))
        self.update_logins()
        self.assertIn("kanidm", self.read("state-logins/saved/kanidm/nsswitch.conf"))
        self.assertIn("ask", self.leave("--check-logins").stdout)
        self.assertEqual(self.leave("--logins", "remove").returncode, 0)
        self.removed()

    def test_a_repair_cannot_claim_a_manual_file(self):
        self.desktop()
        record = self.record()
        folder = "sys/authselect/custom/kanidm/"
        self.w(folder + "local", "keep me\n")
        self.w(folder + "nsswitch.conf", self.read("old/nsswitch.conf"))
        self.update_logins()
        self.assertIn("kanidm", self.read(folder + "nsswitch.conf"))
        self.assertEqual(self.record(), record)
        self.assertIn("settings changed", self.leave("--logins", "remove").stdout)
        self.assertEqual(self.read(folder + "local"), "keep me\n")

    def test_missing_hashes_do_not_make_a_manual_file_removable(self):
        self.desktop()
        (self.root / "state-logins/active").unlink()
        self.w("sys/authselect/custom/kanidm/local", "keep me\n")
        self.update_logins()
        self.assertIn("original settings", self.leave("--logins", "remove").stdout)
        self.assertEqual(self.read("sys/authselect/custom/kanidm/local"), "keep me\n")

    def test_first_check_failure_only_costs_the_offer(self):
        self.desktop(setup=False)
        self.w("invalid", "")
        self.run_managed()
        (self.root / "invalid").unlink()
        self.update_logins()
        self.assertEqual(self.read("logged").count("could not record the login settings"), 1)
        self.assertFalse((self.root / "state-logins/before").exists())
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_preexisting_files_are_never_claimed_for_removal(self):
        self.desktop(setup=False)
        self.w("sys/kanidm/ca.pem", self.ca + "\n")
        self.run_managed()
        self.intact()
        self.update_logins()
        self.assertEqual(self.read("logged").count("could not record the login settings"), 1)
        self.assertIn("original settings", self.leave("--logins", "remove").stdout)
        self.assertEqual(self.read("sys/kanidm/ca.pem"), "new CA\n")

    def test_rollback_leaves_an_inactive_service_off(self):
        self.desktop()
        self.w("services", "off\n")
        r = self.leave("--logins", "remove", FAIL="module")
        self.assertIn("restored", r.stdout)
        self.assertEqual(self.read("services"), "off\n")

    def test_keep_after_a_cut(self):
        self.desktop()
        self.assertEqual(self.leave("--logins", "remove", CUT="module").returncode, -9)
        r = self.leave("--logins", "keep")
        self.assertEqual(r.returncode, 0, r)
        self.intact()

    def test_cut_during_profile_deletion(self):
        self.desktop()
        self.w("bin/rm", self.read("bin/rm").replace('/bin/rm "$@"', '''
            case "${*: -1}" in */custom/kanidm|*/custom/.kiwi.*)
                find "${*: -1}" -name password-auth -delete
                kill -KILL "$PPID"
                exit 1 ;;
            esac
            /bin/rm "$@"'''), 0o755)
        self.assertEqual(self.leave("--logins", "remove").returncode, -9)
        self.assertEqual(self.leave("--logins", "remove").returncode, 0)
        self.removed()

    def test_cut_during_rollback(self):
        self.desktop()
        self.w("bin/cp", '''#!/bin/bash
            if [[ "$*" = *state-logins/saved/kanidm* ]]; then
                mkdir -p "${@: -1}"
                touch "${@: -1}/partial"
                kill -KILL "$PPID"
                exit 1
            fi
            exec /bin/cp "$@"
        ''', 0o755)
        self.assertEqual(self.leave("--logins", "remove", FAIL="profile").returncode, -9)
        (self.root / "bin/cp").unlink()
        self.assertEqual(self.leave("--logins", "keep").returncode, 0)
        self.intact()

    def test_rollback_checks_the_copy_before_installing_it(self):
        self.desktop()
        self.w("bin/cp", '''#!/bin/bash
            if [[ "$*" = *state-logins/saved/unixd* ]]; then
                echo partial > "${@: -1}"
                exit 0
            fi
            exec /bin/cp "$@"
        ''', 0o755)
        self.assertNotEqual(self.leave("--logins", "remove", FAIL="config").returncode, 0)
        self.assertFalse((self.root / "sys/kanidm/unixd").exists())
        (self.root / "bin/cp").unlink()
        self.assertEqual(self.leave("--logins", "keep").returncode, 0)
        self.intact()

    def test_sudo_must_still_be_gone_at_commit(self):
        self.desktop()
        self.w("bin/systemctl", self.read("bin/systemctl").replace("step services",
               f"cp {self.t}/state-logins/saved/kiwi-network {self.t}/sys/sudoers.d/\nstep services"), 0o755)
        r = self.leave("--logins", "remove")
        self.assertNotEqual(r.returncode, 0, r)
        self.assertIn("restored", r.stdout)
        self.intact()

    def test_retry_cannot_touch_a_new_enrolment(self):
        self.desktop()
        self.leave("--logins", "keep")
        (self.root / "agent").mkdir()
        self.w("agent/conf", "NAME=other\n")
        self.leave("--logins", "remove")
        self.assertEqual(self.read("agent/conf"), "NAME=other\n")
        self.intact()

    def test_sudo_was_really_removed(self):
        self.desktop()
        self.w("bin/rm", '#!/bin/bash\n[[ ${*: -1} = */kiwi-network ]] || exec /bin/rm "$@"\n', 0o755)
        r = self.leave("--logins", "remove")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("restored", r.stdout)
        self.intact()

    def test_another_console(self):
        self.desktop()
        self.shadow(name="root")
        self.w("sys/securetty", "tty2\n")
        self.eligible(True)

    def test_gui_keep_is_never_yes(self):
        self.desktop()
        self.w("bin/zenity", "#!/bin/sh\nexit 1\n", 0o755)
        self.w("bin/systemd-run", '#!/bin/bash\necho Keep\n', 0o755)
        r = self.leave(PKEXEC_UID="20000")
        self.assertEqual(r.returncode, 0, r)
        self.intact()

    def test_gui_without_zenity(self):
        self.desktop()
        self.w("no-dialog", 'command() { [ "$*" != "-v zenity" ] && builtin command "$@"; }\n')
        self.w("bin/systemd-run", "#!/bin/sh\nexit 1\n", 0o755)
        r = self.leave(PKEXEC_UID="20000", BASH_ENV=self.t + "/no-dialog")
        self.assertEqual(r.returncode, 0, r)
        self.assertNotIn("Nothing changed", r.stdout)
        self.assertIn("Network logins and admin rights stay", r.stdout)
        self.assertIn("Give a local administrator a password if needed, then run sudo kiwi-client-agent leave in a terminal.", r.stdout)
        self.assertFalse((self.root / "agent/conf").exists())
        self.intact()
        self.assertEqual(self.leave(answer="yes\n").returncode, 0)
        self.removed()

    def test_password_later(self):
        self.desktop()
        self.shadow(password="!")
        r = self.leave("--logins", "remove")
        self.assertEqual(r.returncode, 0, r)
        self.assertNotIn("?", r.stdout)
        self.assertIn("Give a local administrator a password", r.stdout)
        self.assertIn("sudo kiwi-client-agent leave again", r.stdout)
        self.intact()
        self.assertFalse((self.root / "agent").exists())
        self.assertFalse((self.root / "state").exists())
        self.assertTrue(self.agent.exists())
        self.assertNotIn("curl ", self.agent.read_text())
        self.shadow()
        self.w("steps", "")
        self.w("sys/kanidm/other", "other")
        self.w("sys/sudoers.d/other", "# other")
        self.w("bin/kiwi-client-agent.new", self.read("bin/kiwi-client-agent"))     # (a power cut right after the first leave leaves it, lab)
        r = self.leave(answer="yes\n")
        self.assertEqual(r.returncode, 0, r)
        self.assertNotIn("other", self.read("steps"))
        self.assertEqual(self.read("sys/kanidm/other"), "other")
        self.assertEqual(self.read("sys/sudoers.d/other"), "# other")
        self.removed()

    def test_personal_computer(self):
        self.desktop()
        (self.root / "state/kind").unlink()
        self.assertTrue(self.leave("--check-logins").stdout.startswith("keep\n"))
        r = self.leave("--logins", "remove")
        self.assertEqual(r.returncode, 0, r)
        self.intact()
        self.assertFalse(self.agent.exists())

    def test_preview_without_network_logins(self):
        self.desktop(setup=False)
        self.w("bin/kiwi-client-agent", self.script, 0o755)
        for kind in ("personal", "managed"):
            self.w("state/kind", kind + "\n")
            self.assertEqual(self.leave("--check-logins").stdout, "none\n")
        self.assertTrue((self.root / "agent/conf").exists())

    def test_nothing_to_remove_is_done(self):
        self.desktop(setup=False)
        self.w("bin/kiwi-client-agent", self.script, 0o755)
        for kind in ("personal", "managed"):
            self.w("state/kind", kind + "\n")
            r = self.leave("--logins", "remove", "--only-logins")
            self.assertEqual((r.returncode, r.stdout), (0, "done\n"), r)
        self.assertTrue((self.root / "agent/conf").exists())

    def test_an_answer_ends_a_report_that_hangs(self):
        """Decided (--logins): the VPN may be gone already. Nobody asked yet: the report goes on (test_ssh_busy_does_not_stop_the_agent)."""
        for answer in ("keep", "remove"):
            with self.subTest(answer=answer):
                self.tearDown()
                self.setUp()
                self.desktop()
                self.w("bin/flock", f'#!/bin/sh\necho "$*" >> {self.t}/locks\n[ "$2" = 10 ]\n', 0o755)
                self.w("bin/systemctl", self.read("bin/systemctl").replace("#!/bin/bash\n", f'#!/bin/bash\necho "$*" >> {self.t}/systemctl\n', 1), 0o755)
                r = self.leave("--logins", answer)
                self.assertEqual(r.returncode, 0, r)
                self.assertIn("stop -q kiwi-client-agent.service", self.read("systemctl"))
                self.assertEqual(self.read("locks"), "-w 60 9\n-w 10 9\n")         # (held from there on)
                self.assertFalse((self.root / "agent/conf").exists())

    def test_hand_edit_after_a_cut(self):
        self.desktop()
        self.assertEqual(self.leave("--logins", "remove", CUT="sudo").returncode, -9)
        self.w("sys/nsswitch.conf", self.read("sys/nsswitch.conf") + "# by hand\n")
        r = self.leave("--logins", "keep")
        self.assertIn("changed", r.stdout)
        self.assertIn("by hand", self.read("sys/nsswitch.conf"))
        self.assertEqual(self.read("auth-current").strip(), self.old)

    def test_password_disabled_in_passwd(self):
        self.desktop()
        self.w("sys/passwd", self.read("sys/passwd").replace("sam:x:", "sam:!:"))
        self.eligible(False)

    def test_numeric_account_ids(self):
        self.desktop()
        original = self.read("sys/passwd")
        for ids in ("+1000:1000", "1000:staff", "1000:"):
            with self.subTest(ids=ids):
                self.w("sys/passwd", original.replace("1000:1000", ids))
                self.eligible(False)
        self.w("sys/passwd", original)
        self.w("sys/group", "wheel:x:1e3:\n")
        self.eligible(False)

    def test_numeric_polkit_uid(self):
        self.desktop()
        self.assertNotIn("nina cannot log in", self.leave("--check-logins", PKEXEC_UID="nina").stdout)
        self.assertIn("nina cannot log in", self.leave("--check-logins", PKEXEC_UID="20000").stdout)

    def test_missing_sudo_pam_with_console_root(self):
        self.desktop()
        self.shadow(name="root")
        (self.root / "sys/pam.d/sudo").unlink()
        r = self.leave("--logins", "remove", "--only-logins")
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "done\n", ""))

    def test_pam_file_lost_during_removal(self):
        self.desktop()
        original = self.read("bin/authselect")
        for name in ("login", "sudo", "system-auth", "password-auth"):
            with self.subTest(name=name):
                path = "sys/pam.d/" + name
                saved = self.read(path)
                self.w("bin/authselect", original.replace("step select", f"rm -f {self.t}/{path}; step select"), 0o755)
                r = self.leave("--logins", "remove", "--only-logins")
                self.w(path, saved)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("restored", r.stdout)
                self.assertEqual(r.stderr, "")
                self.intact()

    def test_pam_file_lost_between_checks(self):
        self.desktop()
        path = self.root / "sys/pam.d/system-auth"
        saved = path.read_bytes()
        for tool, condition in (("loginctl", "true"), ("sudo", f"grep -qx select {self.t}/steps"),
                                ("sync", '[[ $2 = */nsswitch.conf ]]')):
            with self.subTest(tool=tool):
                original = self.read("bin/" + tool)
                self.w("steps", "")
                self.w("bin/" + tool, f'#!/bin/bash\nif {condition}; then rm -f {path}; fi\n' + original, 0o755)
                r = self.leave(answer="yes\n")
                self.w("bin/" + tool, original, 0o755)
                path.write_bytes(saved)
                self.assertNotEqual(r.returncode, 0)
                self.assertEqual(r.stderr, "")
                self.still_enrolled()
                self.intact()

    def test_no_original_profile(self):
        self.desktop()
        shutil.rmtree(self.root / "state-logins")
        self.w("state/kind", "managed\n")
        r = self.leave("--logins", "remove")
        self.intact()
        self.assertIn("original settings", r.stdout)
        self.assertNotIn("?", r.stdout)
        self.assertFalse(self.agent.exists())
        self.assertFalse((self.root / "state-logins/retry").exists())

    def test_old_desktop_without_a_password_leaves_once(self):
        self.desktop()
        shutil.rmtree(self.root / "state-logins")
        self.shadow(password="!")
        shutil.copytree(self.root / "agent", self.root / "enrol")
        for r in (self.leave("--check-logins"), self.leave()):
            self.assertEqual(r.returncode, 0, r)
            self.assertEqual(r.stdout.count("original settings"), 1)
            self.assertNotIn("password", r.stdout)
            self.assertNotIn("again", r.stdout)
        self.intact()
        self.assertFalse(self.agent.exists())
        self.assertFalse((self.root / "state-logins/retry").exists())
        shutil.copytree(self.root / "enrol", self.root / "agent")
        self.update_logins()
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_old_desktop_with_logins_but_no_sudo_rule(self):
        self.desktop()
        shutil.rmtree(self.root / "state-logins")
        (self.root / "sys/sudoers.d/kiwi-network").unlink()
        r = self.leave()
        self.assertIn("original settings", r.stdout)
        self.assertFalse(self.agent.exists())
        self.assertIn("kanidm", self.read("sys/nsswitch.conf"))

    def test_reenrol_after_keep_reuses_a_matching_record(self):
        self.desktop()
        shutil.copytree(self.root / "agent", self.root / "enrol")
        self.assertEqual(self.leave("--logins", "keep").returncode, 0)
        self.assertTrue((self.root / "state-logins/retry").exists())
        shutil.copytree(self.root / "enrol", self.root / "agent")
        self.update_logins()
        self.assertFalse((self.root / "state-logins/retry").exists())
        self.assertEqual(self.read("state-logins/before").strip(), self.old)
        self.assertIn("ask", self.leave("--check-logins").stdout)
        self.assertEqual(self.leave("--logins", "remove").returncode, 0)
        self.removed()

    def reenrol(self):
        script = clientagent.install_script(test_clients.FakeFleet({"desk": {}}), "desk", "https://control.test", self.ca)
        script = script.replace(clientagent.DIR, self.t + "/agent").replace(clientagent.SCRIPT_PATH, str(self.agent))
        script = script.replace("/etc/systemd/system", self.t + "/units").replace("/var/lib/kiwi-client", self.t + "/state")
        self.w("install", script)
        self.w("bin/ip", "#!/bin/sh\nexit 0\n", 0o755)
        env = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])
        subprocess.run(["sh", self.t + "/install"], input="first " + test_clients.KEY, text=True, check=True, env=env)
        self.w("agent/facts.sh", "echo os Test\n")

    def test_reenrol_after_removal(self):
        self.desktop()
        r = self.leave("--logins", "remove", "--only-logins")
        self.assertEqual(r.stdout, "done\n", r)
        self.reenrol()
        self.assertFalse((self.root / "state-logins").exists())
        self.run_managed()
        self.intact()
        self.assertIn("ask", self.leave("--check-logins").stdout)

    def test_reenrol_after_interrupted_removal(self):
        self.desktop()
        self.assertEqual(self.leave("--logins", "remove", CUT="config").returncode, -9)
        self.w("sys/authselect/custom/kanidm/local", "keep me\n")
        self.reenrol()
        self.run_managed()
        self.intact()
        self.assertFalse((self.root / "state-logins/moving").exists())
        self.assertFalse((self.root / "state-logins/active").exists())
        self.update_logins()
        self.assertIn("original settings", self.leave("--logins", "remove").stdout)
        self.assertEqual(self.read("sys/authselect/custom/kanidm/local"), "keep me\n")

    def test_reenrol_after_interrupted_profile_deletion(self):
        self.desktop()
        self.assertEqual(self.leave("--logins", "remove", CUT="profile").returncode, -9)
        self.reenrol()
        self.run_managed()
        self.intact()
        self.assertIn("original settings", self.leave("--check-logins").stdout)

    def test_stale_retry_alone_does_not_block_a_new_record(self):
        self.desktop(setup=False)
        (self.root / "state-logins").mkdir()
        self.w("state-logins/retry", "")
        self.run_managed()
        self.assertFalse((self.root / "state-logins/retry").exists())
        self.w("steps", "")
        self.eligible(True)

    def test_a_partial_record_cannot_be_retried(self):
        self.desktop()
        (self.root / "state-logins/active").unlink()
        self.shadow(password="!")
        r = self.leave("--logins", "remove")
        self.assertIn("original settings", r.stdout)
        self.assertNotIn("password", r.stdout)
        self.assertFalse(self.agent.exists())
        self.assertFalse((self.root / "state-logins").exists())
        self.intact()

    def test_retry_after_a_hand_edit(self):
        self.desktop()
        self.assertEqual(self.leave(answer="no\n").returncode, 0)
        self.assertTrue(self.agent.exists())
        self.w("sys/authselect/custom/kanidm/local", "keep me\n")
        r = self.leave()
        self.assertEqual(r.returncode, 0, r)
        self.assertIn("settings changed", r.stdout)
        self.assertNotIn("password", r.stdout)
        self.assertFalse(self.agent.exists())
        self.assertFalse((self.root / "state-logins").exists())
        self.assertEqual(self.read("sys/authselect/custom/kanidm/local"), "keep me\n")
        self.intact()

    def eligible(self, expected):
        r = self.leave("--check-logins")
        self.assertEqual(r.returncode, 0, r)
        self.assertEqual("Remove network logins" in r.stdout, expected, r)
        self.assertFalse(self.read("steps"))
        self.intact()

    def test_password_and_account_ages(self):
        self.desktop()
        for bad in ("", "!", "!!", "*", "!" + self.password, "x", "$6$salt$short", "$bad$not$a_hash", "NP"):
            with self.subTest(password=bad):
                self.shadow(password=bad)
                self.eligible(False)
        for age in ("0:0:99999:7:::", "1:0:5:7:::", "20000:0:99999:7::1:", "20000:0:99999:7::0:"):
            with self.subTest(age=age):
                self.shadow(age=age)
                self.eligible(False)
        self.shadow(password="$y$j9T$salt$" + "a" * 43)
        self.eligible(True)

    def test_local_group_and_effective_sudo(self):
        self.desktop()
        self.w("sys/group", "wheel:x:10:samantha,nina\n")
        self.eligible(False)
        self.shadow(name="nina")
        self.eligible(False)
        self.shadow()
        self.w("sys/group", "sudo:x:1000:\n")
        self.eligible(False)
        self.w("sys/sudoers", "%sudo ALL=(ALL:ALL) /bin/date\n")
        self.eligible(False)
        self.w("sys/sudoers", "%sudo ALL=(ALL:ALL) ALL\n")
        self.eligible(True)
        self.w("denied", "")
        self.eligible(False)

    def test_shell_and_console(self):
        self.desktop()
        local = self.read("sys/passwd")
        for shell in ("", "/usr/sbin/nologin", "/bin/false", "/missing", "/bin/sync"):
            with self.subTest(shell=shell):
                self.w("sys/passwd", local.replace("/bin/bash", shell))
                self.eligible(False)
        self.w("sys/passwd", local)
        self.shadow(name="root")
        self.w("sys/securetty", "")
        self.eligible(False)
        self.w("sys/securetty", "tty1\n")
        self.w("no-console", "")
        self.eligible(False)
        (self.root / "no-console").unlink()
        self.eligible(True)
        self.w("sys/pam.d/login", "auth requisite pam_deny.so\n")
        self.eligible(False)

    def test_job_needs_an_answer(self):
        self.desktop()
        for args in ((), ("--logins",), ("--logins", "yes"), ("--logins", "remove", "keep")):
            with self.subTest(args=args):
                r = self.leave(*args)
                self.assertNotEqual(r.returncode, 0)
                if not args:
                    self.assertIn("sudo kiwi-client-agent leave", r.stdout)
                    self.assertIn("local administrator", r.stdout)
                self.assertEqual(self.read("steps"), "")
                self.assertTrue((self.root / "agent/conf").exists())
                self.intact()
        r = self.leave("--logins", "keep")
        self.assertEqual(r.returncode, 0, r)
        self.assertFalse((self.root / "agent/conf").exists())
        self.intact()

    def test_window(self):
        self.desktop()
        self.w("bin/zenity", "#!/bin/sh\nexit 1\n", 0o755)
        self.w("bin/systemd-run", '#!/bin/bash\necho "$@" >> ' + self.t + '/window\n'
               'case "$CLICK" in remove) exit 0 ;; keep) echo Keep ;; esac\nexit 1\n', 0o755)
        r = self.leave(PKEXEC_UID="20000", CLICK="cancel")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("20000@.host", self.read("window"))
        self.assertIn("nina", self.read("window"))
        self.assertIn("admin rights", self.read("window"))
        self.assertEqual(self.read("steps"), "")
        self.intact()
        r = self.leave(PKEXEC_UID="20000", CLICK="remove")
        self.assertEqual(r.returncode, 0, r)
        self.removed()

    def ssh_desktop(self):
        self.desktop()
        self.w("said", "")
        (self.root / "bin/flock").unlink()  # Use a real lock across the two services.
        self.w("bin/systemd-run", '''#!/bin/bash
            echo "systemd-run $*" >> T/said
            if [[ " $* " = *" --wait "* ]]; then
                while [[ $1 = --* ]]; do shift; done
                # (bash as sh forks for a command substitution, dash does not: the outermost of the same command)
                SSH_SHELL=$PPID
                while up=$(awk '{print $4}' "/proc/$SSH_SHELL/stat") && [ "$(tr '\\0' ' ' < "/proc/$up/cmdline")" = "$(tr '\\0' ' ' < "/proc/$SSH_SHELL/cmdline")" ]; do SSH_SHELL=$up; done
                export SSH_SHELL
                exec "$@"
            fi
            if [ -f T/state-logins/removed ]; then echo done; else echo early; fi > T/detached
        '''.replace("T/", self.t + "/"), 0o755)

    def there(self, name, choice, **env):
        script = clientagent.leave_there(name, logins=choice).replace(clientagent.SCRIPT_PATH, str(self.agent))
        script = script.replace(clientagent.DIR + "/", self.t + "/agent/")
        return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], **env))

    def still_enrolled(self):
        self.assertTrue((self.root / "agent/conf").exists())
        self.assertTrue(self.agent.exists())
        self.assertTrue((self.root / "anchors/kiwi-home.pem").exists())
        self.assertNotIn("connection delete", self.read("nm"))
        self.assertNotIn("other", self.read("steps"))

    def test_ssh_preview_before_the_unit(self):
        self.ssh_desktop()
        self.assertEqual(self.there("other", "check").stdout, "is desk\n")
        self.assertEqual(self.there("other", "remove").stdout, "is desk\n")
        self.assertEqual(self.read("said"), "")
        check = self.there("desk", "check").stdout
        self.assertIn("nina", check)
        self.assertNotIn("systemd-run", self.read("said"))
        self.assertEqual(self.read("steps"), "")
        self.intact()
        r = self.there("desk", "remove")
        self.assertEqual(r.stdout, "leaves\n", r)
        self.assertEqual(self.read("detached"), "done\n")
        self.still_enrolled()
        self.run_managed(login="different")
        self.assertFalse((self.root / "sys/sudoers.d/kiwi-network").exists())
        self.assertEqual(self.there("desk", "check").stdout, "done\n")
        self.assertEqual(self.leave().returncode, 0)
        self.removed()

    def test_login_replies_exclude_tool_output(self):
        self.desktop()
        self.shadow(name="root")
        for tool in ("systemctl", "semodule"):
            path = "bin/" + tool
            noise = f'echo "{tool} warning" >&2\n[[ $1 = -l || $1 = is-enabled ]] || echo "{tool} message"\n'
            self.w(path, self.read(path).replace("case", noise + "case", 1), 0o755)
        for fail in ("check", "module", ""):
            with self.subTest(fail=fail):
                if fail == "check":
                    r = self.leave("--check-logins")
                    self.assertTrue(r.stdout.startswith("ask\n"), r)
                else:
                    r = self.leave("--logins", "remove", "--only-logins", FAIL=fail)
                    if fail:
                        self.assertNotEqual(r.returncode, 0)
                        self.assertIn("restored", r.stdout)
                        self.intact()
                    else:
                        self.assertEqual((r.returncode, r.stdout), (0, "done\n"))
                self.assertNotRegex(r.stdout + r.stderr, "systemctl|semodule")

    def test_ssh_failure_and_a_changed_answer_stop_leave(self):
        self.ssh_desktop()
        self.assertIn("ask", self.there("desk", "check").stdout)
        r = self.there("desk", "remove", FAIL="services")
        self.assertNotEqual(r.returncode, 0, r)
        self.assertIn("restored", r.stderr)
        self.assertFalse((self.root / "state-logins/moving").exists())
        self.shadow(password="!")
        r = self.there("desk", "remove")
        self.assertNotEqual(r.returncode, 0, r)
        self.assertIn("password", r.stderr)
        self.assertFalse((self.root / "detached").exists())
        self.still_enrolled()
        self.intact()

    def test_ssh_lost_during_login_work(self):
        self.ssh_desktop()
        self.w("bin/systemctl", self.read("bin/systemctl").replace("step services", 'kill -KILL "$SSH_SHELL"\nstep services'), 0o755)
        for fail, outcome in (("config", "ask"), ("", "done")):
            r = self.there("desk", "remove", FAIL=fail)
            self.assertEqual(r.returncode, -9, r)
            self.assertFalse((self.root / "detached").exists())
            self.still_enrolled()
            check = self.there("desk", "check")
            self.assertEqual(check.stdout.splitlines()[0], outcome, check)
            if fail:
                self.intact()
        steps = self.read("steps")
        self.assertEqual(self.there("desk", "done").stdout, "leaves\n")
        self.assertEqual(self.read("steps"), steps)
        self.assertEqual(self.read("detached"), "done\n")

    def test_ssh_requires_confirmation_even_after_successful_exit(self):
        self.ssh_desktop()
        self.w("bin/systemd-run", self.read("bin/systemd-run").replace('exec "$@"', "exit 0"), 0o755)
        for choice in ("remove", "done"):
            r = self.there("desk", choice)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("could not confirm", r.stderr)
            self.assertFalse((self.root / "detached").exists())
        self.still_enrolled()
        self.intact()

    def test_waiting_leave_does_not_undo_a_completed_removal(self):
        self.desktop()
        self.w("bin/flock", f'''#!/bin/bash
            if [ -z "$INSIDE" ] && [ "$1" = -w ]; then
                INSIDE=yes {self.agent} leave --logins remove --only-logins 9>&- || exit 1
            fi
        ''', 0o755)
        r = self.leave("--logins", "keep")
        self.assertEqual(r.returncode, 0, r)
        self.removed()

    def test_ssh_busy_does_not_stop_the_agent(self):
        self.ssh_desktop()
        self.w("bin/flock", "#!/bin/sh\nexit 1\n", 0o755)
        self.w("bin/systemctl", '#!/bin/sh\necho "$*" >> ' + self.t + '/systemctl\n', 0o755)
        for choice in ("check", "remove"):
            r = self.there("desk", choice)
            self.assertNotEqual(r.returncode, 0, r)
            self.assertIn("busy", r.stderr)
        self.assertNotIn("stop", self.read("systemctl"))
        self.assertFalse((self.root / "detached").exists())
        self.still_enrolled()
        self.intact()

    def test_report_rechecks_moving_under_lock(self):
        self.desktop()
        self.w("bin/flock", '#!/bin/sh\nif [ "$1" = -n ]; then touch ' + self.t + '/state-logins/moving; fi\n', 0o755)
        self.run_managed(admins="support")
        self.intact()

    def test_sync_failure_cannot_leave_a_false_removed_marker(self):
        self.desktop()
        self.w("bin/sync", "#!/bin/sh\ntest ! -f " + self.t + "/state-logins/removed\n", 0o755)
        r = self.leave("--logins", "remove")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("restored", r.stdout)
        self.assertFalse((self.root / "state-logins/removed").exists())
        self.w("steps", "")
        self.eligible(True)

    def test_saved_files_are_compared_without_diff(self):
        """Names, kinds, where links lead and contents: one difference is enough, and what cannot be read or is gone is never the same."""
        text = clientagent.LOGINS
        text = text[text.index("login_sum() {"):text.index("login_files_ours() {")]
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        one, two = folder / "one", folder / "two"

        def same(a, b):
            env = dict(os.environ, PATH=str(folder / "bin"))
            return subprocess.run([shutil.which("bash"), "-c", text + 'login_same "$1" "$2"', "-", str(a), str(b)], env=env, capture_output=True).returncode == 0
        (folder / "bin").mkdir()
        for tool in ("find", "sort", "xargs", "sha256sum", "cut"):          # (and nothing else)
            (folder / "bin" / tool).symlink_to(shutil.which(tool))
        (one / "empty").mkdir(parents=True)
        (one / "a file").write_text("1")
        (one / "link").symlink_to("a file")

        def other(change):
            shutil.rmtree(two, ignore_errors=True)
            shutil.copytree(one, two, symlinks=True)
            change()
            return same(one, two)

        def link():
            (two / "link").unlink()
            (two / "link").symlink_to("elsewhere")

        def kind():
            (two / "empty").rmdir()
            (two / "empty").write_text("")
        self.assertTrue(other(lambda: None))
        for name, change in (("content", lambda: (two / "a file").write_text("2")), ("link", link), ("kind", kind),
                             ("name", lambda: (two / "a file").rename(two / "b")), ("more", lambda: (two / "more").write_text("")),
                             ("less", lambda: (two / "empty").rmdir())):
            with self.subTest(name):
                self.assertFalse(other(change))
        (folder / "copy").write_text("1")
        self.assertTrue(same(one / "a file", folder / "copy"))
        self.assertFalse(same(one, folder / "gone"))
        self.assertFalse(same(folder / "gone", folder / "gone"))

    def test_signed_in_network_people(self):
        self.desktop()
        self.w("sessions", "1 1000 sam seat0\n2 20000 nina seat1\n3 20000 nina tty2\n")
        self.w("no-enumeration", "")
        self.w("session-calls", "")
        r = self.leave(answer="yes\n")
        self.assertEqual(r.returncode, 0, r)
        self.assertIn("home folder for nina", r.stdout)
        self.assertEqual(r.stdout.count("nina cannot log in"), 1)
        self.assertLess(r.stdout.index("nina cannot log in"), r.stdout.index("Remove network logins"))
        self.assertNotIn("sam", r.stdout)
        self.assertIn("session stays open", r.stdout)
        self.assertNotRegex(self.read("session-calls"), "kill|terminate|lock|stop")
        self.removed()

    def test_sudo_caller_without_logind(self):
        self.desktop()
        self.w("sessions", "")
        r = self.leave("--check-logins", SUDO_USER="nina")
        self.assertIn("nina cannot log in", r.stdout)
        self.assertNotIn("sam", r.stdout)
        self.intact()


class Remote(test_kiwiserver.Base):
    manage_fleet = test_kiwiserver.TestManage.manage_fleet
    run_cli = test_kiwiserver.TestManage.run_cli

    def test_ssh_agent_with_plain_leave(self):
        f = self.manage_fleet()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "conf").write_text("NAME=desk\n")
        agent = root / "agent"
        agent.write_text('#!/bin/sh\nif [ "$1" = leave ]; then echo "$*" >> ' + str(root / "ran") + '; fi\n')
        agent.chmod(0o755)
        run = root / "systemd-run"
        run.write_text('#!/bin/sh\nwhile [ "${1#--}" != "$1" ]; do shift; done\nexec "$@"\n')
        run.chmod(0o755)

        def there(host, script):
            script = script.replace(clientagent.SCRIPT_PATH, str(agent)).replace(clientagent.DIR + "/", str(root) + "/")
            return subprocess.check_output(["sh", "-c", script], env=dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"]))

        args = ["desktop", "remove", f.path, "desk", "--ssh", "me@192.0.2.1"]
        with mock.patch.object(cli.remote, "run", side_effect=there), mock.patch("builtins.input", side_effect=AssertionError):
            for flag in ([], ["--logins", "keep"]):
                self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
                rc, out, err = self.run_cli(*args, "--logins", "remove")
                self.assertNotEqual(rc, 0)
                self.assertIn("too old", err)
                self.assertIn("desk", Path(f.path).read_text())
                self.assertFalse((root / "ran").exists())
                rc, out, err = self.run_cli(*args, *flag)
                self.assertEqual(rc, 0, err)
                self.assertEqual((out + err).count("Network logins and admin rights stay"), 1)
                self.assertEqual((root / "ran").read_text(), "leave\n")
                (root / "ran").unlink()

    def test_ssh_choices(self):
        f = self.manage_fleet()
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        args = ["desktop", "remove", f.path, "desk", "--ssh", "me@192.0.2.1"]
        for tty, flag, answer, expected in ((False, [], "", ""), (True, [], "no", "keep"), (True, [], "yes", "remove"),
                                            (False, ["--logins", "remove"], "", "remove"), (False, ["--logins", "keep"], "", "keep")):
            with self.subTest(tty=tty, flag=flag, answer=answer):
                with mock.patch.object(cli.remote, "run", side_effect=[b"ask\nThe home folder for nina will stay.\nRemove logins?\n", b"is other\n"]) as run, \
                        mock.patch.object(cli.sys.stdin, "isatty", return_value=tty), mock.patch("builtins.input", return_value=answer) as ask:
                    rc, out, err = self.run_cli(*args, *flag)
                self.assertNotEqual(rc, 0)  # a different computer answered on the second connection
                self.assertIn("--check-logins", run.call_args_list[0].args[1])
                self.assertNotIn("systemd-run", run.call_args_list[0].args[1])
                self.assertEqual(ask.called, tty)
                self.assertEqual(run.call_count, 2 if expected else 1)
                if expected:
                    self.assertIn("leave --logins " + expected, run.call_args.args[1])
                else:
                    self.assertIn("sudo kiwi-client-agent leave", err)
                self.assertIn("desk", Path(f.path).read_text())

    def test_ssh_asks_again_after_a_wrong_word(self):
        f = self.manage_fleet()
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        with mock.patch.object(cli.remote, "run", side_effect=[b"ask\nRemove logins?\n", b"leaves\n"]) as run, \
                mock.patch.object(cli.sys.stdin, "isatty", return_value=True), mock.patch("builtins.input", side_effect=["maybe", "no"]) as ask:
            rc, out, err = self.run_cli("desktop", "remove", f.path, "desk", "--ssh", "me@192.0.2.1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(ask.call_args_list, [mock.call("Answer yes or no. ")] * 2)
        self.assertEqual(run.call_count, 2)
        self.assertIn("leave --logins keep", run.call_args.args[1])

    def test_ssh_does_not_override_the_local_check(self):
        f = self.manage_fleet()
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        args = ["desktop", "remove", f.path, "desk", "--logins", "remove"]
        self.assertNotEqual(self.run_cli(*args)[0], 0)
        with mock.patch.object(cli.remote, "run", side_effect=[b"keep\nGive a local administrator a password.\n", b"leaves\n"]) as run, \
                mock.patch("builtins.input", side_effect=AssertionError):
            rc, out, err = self.run_cli(*args, "--ssh", "me@192.0.2.1")
        self.assertNotEqual(rc, 0)
        self.assertIn("Give a local administrator a password.", err)
        self.assertEqual(run.call_count, 1)
        self.assertIn("desk", Path(f.path).read_text())

    def test_ssh_no_logins_to_remove(self):
        f = self.manage_fleet()
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        with mock.patch.object(cli.remote, "run", side_effect=[b"none\n", b"leaves\n"]) as run:
            rc, out, err = self.run_cli("desktop", "remove", f.path, "desk", "--ssh", "me@192.0.2.1", "--logins", "remove")
        self.assertEqual(rc, 0, err)
        self.assertIn(" leave --logins remove || exit", run.call_args.args[1])      # (a report may have put its logins there since)
        self.assertNotIn("desk", Path(f.path).read_text())
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        with mock.patch.object(cli.remote, "run", side_effect=[b"none\n", b"leaves\n"]) as run:
            rc, out, err = self.run_cli("desktop", "remove", f.path, "desk", "--ssh", "me@192.0.2.1")
        self.assertEqual(rc, 0, err)
        self.assertIn(" leave --logins keep || exit", run.call_args.args[1])

    def test_ssh_retries_after_a_lost_reply(self):
        f = self.manage_fleet()
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        args = ["desktop", "remove", f.path, "desk", "--ssh", "me@192.0.2.1", "--logins", "remove"]
        reason = "A check failed. The agent restored network logins and admin rights."
        with mock.patch.object(cli.remote, "run", side_effect=[b"ask\n", cli.KiwiError(reason), b"done\n", b"leaves\n"]) as run:
            rc, out, err = self.run_cli(*args)
            self.assertNotEqual(rc, 0)
            self.assertIn(reason, err)
            self.assertIn("desk", Path(f.path).read_text())
            rc, out, err = self.run_cli(*args)
            self.assertEqual(rc, 0, err)
            self.assertEqual(run.call_count, 4)
            self.assertNotIn("desk", Path(f.path).read_text())

    def test_web_remove_question(self):
        web = test_kiwiserver.web_module()
        env = web.jinja2.Environment(autoescape=True)
        for page in ("desktop.html", "devices.html"):
            with self.subTest(page=page):
                form = next(line for line in web.TEMPLATES[page].splitlines() if "uimod.DESKTOP_REMOVE" in line)
                desk = {"name": "Sam's desk"}
                rendered = env.from_string(form).render(d=desk, c=desk, uimod=ui)
                question = rendered.split("confirm(", 1)[1].split(")", 1)[0]
                self.assertNotIn("'", question)
                self.assertEqual(json.loads(question), "Remove Sam's desk? " + ui.DESKTOP_REMOVE)

    def test_registration_only(self):
        for place in (ui.desktop_row({"name": "desk", "kind": "managed"}), ui.desktop_place({"name": "desk", "block": {"kind": "managed"}})):
            words = place["menu"][-1]["ask"][1]
            self.assertIn("Kiwi Agent", words)
            self.assertIn("Unenrol", words)
            self.assertNotIn("sudo", words)
            self.assertIn("admin rights", words)
