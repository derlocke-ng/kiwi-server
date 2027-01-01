"""Run the installed desktop script, including managed(), with a private login database."""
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
                is-active|is-enabled) if [[ $* = *getty* ]]; then test ! -f T/no-console; else grep -qx on T/services; fi ;;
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
                case "${*: -1}" in */kiwi-network) step sudo ;; */ca.pem) step config ;; */custom/kanidm) step profile ;; esac''',
        }
        for name, code in stubs.items():
            self.w("bin/" + name, ("#!/bin/bash\nstep() { echo \"$1\" >> T/steps; "
                                   "if [ \"$CUT\" = \"$1\" ]; then kill -KILL \"$PPID\"; fi; "
                                   "if [ \"$FAIL\" = \"$1\" ]; then exit 1; fi; }\n" + code + "\n").replace("T/", self.t + "/"), 0o755)
        if not setup:
            return
        self.w("module-id", "sha256:original\n")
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
                    os.write(master, b"no\n")
                    self.assertEqual(process.wait(timeout=30), 0)
                finally:
                    if process.poll() is None:
                        process.kill()
        finally:
            os.close(slave)
            os.close(master)

    def test_no(self):
        self.desktop()
        r = self.leave(answer="no\n")
        self.assertIn("admin rights", r.stdout)
        self.assertFalse((self.root / "agent").exists())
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

    def test_hand_edits(self):
        self.desktop()
        self.w("sys/pam.d/system-auth", self.SSSD_AUTH + "# by hand\n")
        r = self.leave("--logins", "remove")
        self.assertIn("changed", r.stdout + r.stderr)
        self.intact()
        self.assertIn("by hand", self.read("sys/pam.d/system-auth"))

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

    def test_setup_does_not_replace_manual_files(self):
        self.desktop(setup=False)
        self.w("sys/kanidm/config", "other login service\n")
        self.run_managed()
        self.assertEqual(self.read("sys/kanidm/config"), "other login service\n")
        self.assertEqual(self.read("auth-current").strip(), self.old)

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
        self.w("bin/systemd-run", '#!/bin/bash\necho Keep\n', 0o755)
        r = self.leave(PKEXEC_UID="20000")
        self.assertEqual(r.returncode, 0, r)
        self.intact()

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
        r = self.leave(answer="yes\n")
        self.assertEqual(r.returncode, 0, r)
        self.assertNotIn("other", self.read("steps"))
        self.assertEqual(self.read("sys/kanidm/other"), "other")
        self.assertEqual(self.read("sys/sudoers.d/other"), "# other")
        self.removed()

    def test_personal_computer(self):
        self.desktop()
        (self.root / "state/kind").unlink()
        r = self.leave("--logins", "remove")
        self.assertEqual(r.returncode, 0, r)
        self.intact()
        self.assertFalse(self.agent.exists())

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

    def test_no_original_profile(self):
        self.desktop()
        shutil.rmtree(self.root / "state-logins")
        self.w("state/kind", "managed\n")
        r = self.leave("--logins", "remove")
        self.intact()
        self.assertIn("original settings", r.stdout)
        self.assertNotIn("?", r.stdout)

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

    def test_ssh_preview_before_the_unit(self):
        self.desktop()
        self.w("said", "")

        def there(name, choice):
            script = clientagent.leave_there(name, logins=choice).replace(clientagent.SCRIPT_PATH, str(self.agent))
            script = script.replace(clientagent.DIR + "/", self.t + "/agent/")
            return subprocess.check_output(["sh", "-c", script], text=True, env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]))

        self.assertEqual(there("other", "check"), "is desk\n")
        self.assertEqual(there("other", "remove"), "is desk\n")
        self.assertEqual(self.read("said"), "")
        check = there("desk", "check")
        self.assertIn("nina", check)
        self.assertNotIn("systemd-run", self.read("said"))
        self.assertEqual(self.read("steps"), "")
        self.intact()
        self.assertEqual(there("desk", "remove"), "leaves\n")
        self.assertIn("leave --logins remove", self.read("said"))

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

    def test_ssh_does_not_override_the_local_check(self):
        f = self.manage_fleet()
        self.assertEqual(self.run_cli("desktop", "add", f.path, "desk")[0], 0)
        args = ["desktop", "remove", f.path, "desk", "--logins", "remove"]
        self.assertNotEqual(self.run_cli(*args)[0], 0)
        with mock.patch.object(cli.remote, "run", side_effect=[b"keep\nGive a local administrator a password.\n", b"leaves\n"]) as run, \
                mock.patch("builtins.input", side_effect=AssertionError):
            rc, out, err = self.run_cli(*args, "--ssh", "me@192.0.2.1")
        self.assertEqual(rc, 0, err)
        self.assertIn("Give a local administrator a password.", out + err)
        self.assertIn("leave --logins keep", run.call_args.args[1])

    def test_registration_only(self):
        for place in (ui.desktop_row({"name": "desk", "kind": "managed"}), ui.desktop_place({"name": "desk", "block": {"kind": "managed"}})):
            words = place["menu"][-1]["ask"][1]
            self.assertIn("Kiwi Agent", words)
            self.assertIn("Unenrol", words)
            self.assertNotIn("sudo", words)
            self.assertIn("admin rights", words)
