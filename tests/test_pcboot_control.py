"""The control node's side of a PC's Boot SSH."""
import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import desktop_keys
from test_api_forms import FormsBase
from test_unlock_pcs import Base
from kiwiserver import answers, cli, clientagent, config, control, controlsync, form, leaving, machtable, offboard, pcboot, rotate, tangkeys, timeline, ui, unlock, util


class Desktop(Base):
    def setUp(self):
        super().setUp()
        self.f = self.network(pcs={"desk": ("10.8.20.2", {"ssh": True}), "book": ("10.8.20.3", {})})
        self.c = control.Control(self.f.path, kiwi_cmd=["false"], run_dir=self.tmp + "/ram")
        self.enterContext(mock.patch.object(self.c, "locked", return_value=False))
        self.enterContext(mock.patch.object(self.c, "_sync_store"))
        self.enterContext(mock.patch.dict(os.environ, KIWI_AGENT_REPORTS=self.c.reports_dir))
        self.pem = self.tmp + "/sign.pem"
        util.write_text(self.pem, desktop_keys.pair()[0])
        self.f.change_pins(lambda pins: pins.update({clientagent.SIGNING % "desk": desktop_keys.pair()[1]}))
        self.c.answers.ready(self.f)
        self.key = answers.public(self.f)

    def signed(self, what, body=None, pem=None):
        h = desktop_keys.headers(pem or self.pem, what, "desk", int(time.time()), self.key, body)
        return "desk", h["X-Kiwi-Time"], h["X-Kiwi-Answers"], h["X-Kiwi-Sign"]

    def report(self, text):
        body = ("agent 79\ncrypt 1\n" + text).encode()
        self.assertIsNone(self.c.client_report(*self.signed("report", body), body))

    def profile(self):
        body, signature = self.c.client_profile(*self.signed("profile"))
        self.assertTrue(body, signature)
        self.assertTrue(clientagent.signed(self.key, clientagent.answer_text("profile", "desk", body), signature))
        self.assertEqual(self.c._client_profile("desk")[1], hashlib.sha256(body).hexdigest())
        return dict(x.split(" ", 1) for x in body.decode().splitlines() if x.startswith("boot_ssh"))

    def set_ssh(self, on):
        self.f.raw["clients"]["desk"]["unlock"] = {"ssh": True} if on else {}
        self.f = self.fleet(self.f.raw)

    def public(self, name):
        return " ".join(util.read_text(util.ssh_key(self.tmp + "/" + name, name) + ".pub").split()[:2])


class Keys(Desktop):
    def test_only_the_network_key_and_only_by_request(self):
        self.assertNotIn(b"boot_ssh", self.c._client_profile("book")[0])
        unlock.set_controller_key(self.f, "phone", self.public("phone"))
        key = self.public("secrets/unlock_ed25519")
        self.assertEqual(self.profile(), {"boot_ssh": "on", "boot_ssh_keys": base64.b64encode((key + "\n").encode()).decode()})
        self.assertNotIn("desk", [m["name"] for m in unlock.kit(self.f, "phone")["machines"]])
        self.set_ssh(False)
        self.assertEqual(self.profile(), {"boot_ssh": "off"})
        self.report("boot_ssh removing")
        self.assertEqual(self.profile(), {"boot_ssh": "off"})
        self.report("boot_ssh off")
        self.assertEqual(self.profile(), {})

    def test_key_changes_while_the_first_report_is_in_flight(self):
        digest = hashlib.sha256(base64.b64decode(self.profile()["boot_ssh_keys"])).hexdigest()
        path = unlock._unlock_key(self.f)
        old = util.read_bytes(path)
        self.public("replacement")
        for suffix in ("", ".pub"):
            os.replace(self.tmp + "/replacement" + suffix, path + suffix)
        self.report("boot_ssh on\nboot_ssh_keys " + digest)
        self.assertEqual(unlock.pc_keys_left(self.f), ["desk"])
        self.assertEqual(util.read_bytes(unlock.pc_identity(self.f, "desk")), old)
        # A PC that is off holds up no rotation of the servers' keys: theirs ends, and the old one goes.
        state = {"ssh": {"started": "now", "done": list(self.f.hosts), "keys": []}}
        with mock.patch.object(rotate, "begin", return_value=state), mock.patch.object(rotate, "_save"), \
                mock.patch.object(rotate, "load", return_value=state), mock.patch.object(rotate, "finish") as finish:
            self.assertEqual(rotate.ssh(self.f, say=lambda *_: None), [])
            finish.assert_called_once()
        self.assertEqual(rotate.pending(self.f), [])

    def test_wait_for_removal_even_before_the_first_status(self):
        self.report("agent 79")
        self.profile()
        self.set_ssh(False)
        self.assertEqual(self.c.unlock_pcs()[1]["boot_ssh"], "removing")
        self.report("boot_ssh off")
        self.assertEqual(self.c.unlock_pcs()[1]["boot_ssh"], "off")
        self.set_ssh(True)
        self.profile()
        self.set_ssh(False)
        self.assertEqual(self.profile(), {"boot_ssh": "off"})
        self.assertEqual(self.c.unlock_pcs()[1]["boot_ssh"], "removing")
        self.report("boot_ssh off")
        self.assertEqual(self.c.unlock_pcs()[1]["boot_ssh"], "off")
        self.assertEqual(self.profile(), {})

    def test_a_different_set_is_not_confirmation_of_a_profile(self):
        issued = self.profile()
        self.report("boot_ssh on\nboot_ssh_keys " + "e" * 64)
        # Keys that nobody here knows replace none that is known: the last one that may open it would be deleted.
        self.assertTrue(os.path.exists(unlock.pc_identity(self.f, "desk")))
        kept = unlock._unlock_key(self.f) + "." + hashlib.sha256(base64.b64decode(issued["boot_ssh_keys"])).hexdigest()
        self.assertTrue(os.path.isfile(kept))
        self.report("boot_ssh installed\nboot_ssh_keys " + hashlib.sha256(base64.b64decode(issued["boot_ssh_keys"])).hexdigest())
        self.assertFalse(unlock.pc_keys_left(self.f))

    def test_in_place_key_change_invalidates_a_cached_profile(self):
        new = self.public("replacement")
        self.profile()
        path = unlock._unlock_key(self.f)
        for suffix in ("", ".pub"):
            shutil.copyfile(self.tmp + "/replacement" + suffix, path + suffix)
        self.assertEqual(base64.b64decode(self.profile()["boot_ssh_keys"]), (new + "\n").encode())
        self.assertEqual(unlock.pc_keys_left(self.f), ["desk"])

    def test_old_identity_until_every_image_has_changed(self):
        self.profile()
        path = unlock._unlock_key(self.f)
        old = util.read_bytes(path)
        digest = lambda: hashlib.sha256((self.public("secrets/unlock_ed25519") + "\n").encode()).hexdigest()
        self.report("boot_ssh on\nboot_ssh_keys " + digest())
        self.public("new")
        for suffix in ("", ".pub"):
            os.replace(self.tmp + "/new" + suffix, path + suffix)
        self.assertEqual(unlock.pc_keys_left(self.f), ["desk"])
        shown = rotate.overview(self.f)
        self.assertEqual((shown["pending"], shown["boot_pcs"]), ([], ["desk"]))
        with mock.patch.object(self.c, "fleet_info", return_value={}):
            shown = self.c.rotation()
        self.assertEqual((shown["pending"], shown["boot_pcs"]), ([], ["desk"]))
        page = json.dumps(ui.rotate_keys({"side": "page"}, shown))
        self.assertIn("Key from before: desk", page)
        self.assertNotIn("Continue", page)
        self.assertIn("the key from before: desk", str(rotate.plan(self.f)))
        self.report("boot_ssh failed\nboot_ssh_why build")
        kept = unlock.pc_identity(self.f, "desk")
        self.assertEqual(util.read_bytes(kept), old)
        self.assertEqual(unlock.pc_keys_left(self.f), ["desk"])
        self.assertEqual(hashlib.sha256(base64.b64decode(self.profile()["boot_ssh_keys"])).hexdigest(), digest())
        self.report("boot_ssh installed\nboot_ssh_keys " + digest())
        self.assertEqual(unlock.pc_keys_left(self.f), [])
        self.assertEqual(unlock.pc_identity(self.f, "desk"), path)
        self.assertFalse(os.path.exists(kept))


class HostKey(Desktop):
    def test_signed_changes_only_and_the_ssh_keygen_pin(self):
        one, two = self.public("one"), self.public("two")
        self.profile()
        self.report("boot_ssh waiting\nboot_ssh_key " + one)
        self.assertIn(one, self.f.pins().values())
        expected = subprocess.check_output(["ssh-keygen", "-lf", self.tmp + "/one.pub"], text=True).split()[1]
        self.assertEqual(self.profile()["boot_ssh_pin"], expected)
        body = ("boot_ssh waiting\nboot_ssh_key " + two).encode()
        self.assertTrue(self.c.client_report(*self.signed("report", body + b"x"), body))
        self.assertNotIn(two, self.f.pins().values())
        with mock.patch.object(self.c, "audit") as audit:
            self.report(body.decode())
            self.report(body.decode())
            audit.assert_called_once()
            self.assertIn("desk", str(audit.call_args))
        self.assertEqual(self.profile()["boot_ssh_pin"], unlock.ssh_fingerprint(two))
        self.assertEqual(self.c._desk_facts("desk")["boot_ssh_key"], two)
        self.assertNotIn(one, self.f.pins().values())

    def test_the_signing_key_is_checked_again_under_the_pins_lock(self):
        host = self.public("stale")
        check = self.c._client_asks

        def changed(*args):
            result = check(*args)
            self.f.change_pins(lambda pins: pins.update({clientagent.SIGNING % "desk": desktop_keys.pair("next")[1]}))
            return result
        data = ("boot_ssh waiting\nboot_ssh_key " + host).encode()
        with mock.patch.object(self.c, "_client_asks", side_effect=changed):
            said = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
            self.assertIsNone(self.c.client_report(*self.signed("report", data), data))     # (the report counts; its key does not)
        self.assertIn("The PC's enrolment changed.", said.getvalue())
        self.assertNotIn(host, self.f.pins().values())
        self.assertFalse(unlock.pc_recorded(self.f, "desk"))

    def test_a_read_cannot_pin_and_new_enrolment_forgets(self):
        key = self.public("key")
        report = "boot_ssh waiting\nboot_ssh_key " + key
        clientagent.keep(self.c.reports_dir, "desk", report.encode())
        self.assertNotIn("boot_ssh_pin", self.profile())
        self.assertNotIn(key, self.f.pins().values())
        self.report(report)
        self.assertIn(key, self.f.pins().values())
        token = clientagent.enrol_begin(self.f, "desk", int(time.time()) + 600)
        public = desktop_keys.pair("new")[1]
        self.assertIsNone(self.c.client_enrol("desk", public, clientagent.first_signature(token, "desk", public)))
        self.assertNotIn(key, self.f.pins().values())
        self.assertFalse(unlock.pc_recorded(self.f, "desk"))
        self.assertNotIn(b"boot_ssh_pin", self.c._client_profile("desk")[0])


SSHD = shutil.which("sshd", path=os.defpath + ":/usr/sbin")


class Send(Desktop):
    def setUp(self):
        super().setUp()
        self.host = self.public("host")
        self.profile()
        self.password = clientagent.disk_password_now(self.f, "desk")[0].encode()
        self.facts = "boot_ssh installed\nboot_ssh_key %s\nvpn wg 172.20.1.1/32" % self.host
        self.report(self.facts)
        self.path = clientagent.report_path(self.c.reports_dir, "desk")
        self.source = os.path.splitext(self.path)[0] + ".from"
        util.write_text(self.source, "192.168.3.5")
        self.serving = self.servers(self.f)
        self.events = []
        self.said = io.StringIO()

    def back(self):
        clientagent.keep(self.c.reports_dir, "desk", self.facts.encode())
        self.events.append("report")

    def ssh(self, argv, input, **kw):
        self.events.append("ssh")
        self.assertEqual(input, self.password)
        self.assertNotIn(self.password.decode(), str(argv))
        self.assertEqual(argv[-2:], ["root@192.168.3.5", "unlock"])
        self.assertEqual(argv[argv.index("-p") + 1], str(pcboot.PORT))
        self.assertEqual(argv[argv.index("-F") + 1], "/dev/null")
        self.assertEqual(argv.count("-i"), 1)
        self.assertEqual(argv[argv.index("-i") + 1], unlock._unlock_key(self.f))
        for flag in ("BatchMode=yes", "CertificateFile=none", "IdentitiesOnly=yes", "IdentityAgent=none", "StrictHostKeyChecking=yes",
                     "GlobalKnownHostsFile=/dev/null", "ControlPath=none"):
            self.assertIn(flag, argv)
        self.assertNotIn("StrictHostKeyChecking=accept-new", argv)
        self.known = next(a.split("=", 1)[1] for a in argv if a.startswith("UserKnownHostsFile="))
        self.assertEqual(util.read_text(self.known).strip().split()[1:], self.host.split())
        self.back()
        return subprocess.CompletedProcess(argv, 0, input, input)

    def press(self, runner=None, sleep=None, **kw):
        with mock.patch.object(subprocess, "run", runner or self.ssh), mock.patch.object(time, "sleep", sleep or self.events.append), \
                contextlib.redirect_stdout(self.said), contextlib.redirect_stderr(self.said):
            cli.unlock_disks(self.f, self.serving, ["desk", "desk"], **kw)

    def test_once_on_stdin_then_a_report(self):
        self.press()
        self.assertEqual(self.events, ["ssh", "report"])
        self.assertFalse(os.path.exists(self.known))
        self.assertNotIn(self.password.decode(), self.said.getvalue())
        self.assertIn("desk is unlocked", self.said.getvalue())

    def test_tang_first_and_no_ssh_if_it_reports(self):
        self.f.raw["clients"]["desk"]["unlock"]["rings"] = ["infra"]
        with mock.patch.object(tangkeys, "let", side_effect=lambda *a, **k: self.events.append("Tang") or {"desk": ["papaya"]}):
            self.press(sleep=lambda _: self.back())
            self.assertEqual(self.events, ["Tang", "report"])
            self.events.clear()
            self.press()
            self.assertEqual((self.events[0], sum(self.events[1:-2]), self.events[-2:]), ("Tang", 20, ["ssh", "report"]))
            self.events.clear()
            self.press(person=False)
            self.assertEqual(self.events, ["Tang"])

    def test_no_automatic_send_or_unready_pc(self):
        for opts in ({"person": False}, {"restart": True}, {"planned": True}):
            with self.assertRaises(util.KiwiError):
                self.press(**opts)
        self.set_ssh(False)
        with self.assertRaises(util.KiwiError):
            self.press()
        self.set_ssh(True)
        for state in ("off", "failed", "waiting", "removing"):
            self.report("boot_ssh " + state)
            with self.assertRaises(util.KiwiError):
                self.press()
        self.assertFalse(self.events)

    def test_a_pc_that_is_off_is_no_failure_once_tang_was_told(self):
        """It opens at its next start, as one without Boot SSH. Another host key there is an error in every case."""
        self.f.raw["clients"]["desk"]["unlock"]["rings"] = ["infra"]
        off = mock.Mock(return_value=subprocess.CompletedProcess([], 255, b"", b"No route to host"))
        with mock.patch.object(tangkeys, "let", return_value={"desk": ["papaya"]}):
            self.press(runner=off)
            off.assert_called_once()
            self.assertIn("desk unlocks now if it waits, or at its next start", self.said.getvalue())
            self.assertIn("desk does not answer over SSH.", self.said.getvalue())
            self.assertNotIn("is unlocked", self.said.getvalue())
            other = mock.Mock(return_value=subprocess.CompletedProcess([], 255, b"", b"Host key verification failed"))
            with self.assertRaisesRegex(util.KiwiError, "Another SSH host key answers"):
                self.press(runner=other)
        with mock.patch.object(tangkeys, "let", return_value={}), self.assertRaisesRegex(util.KiwiError, "does not answer over SSH"):
            self.press(runner=off)

    def test_a_pc_that_runs_is_no_failure(self):
        """It closed the port with its boot system and reports within its minute."""
        off = mock.Mock(return_value=subprocess.CompletedProcess([], 255, b"", b"Connection refused"))
        naps = []
        self.press(runner=off, sleep=lambda s: naps.append(s) or (self.back() if len(naps) == 40 else None))
        off.assert_called_once()
        self.assertIn("desk is unlocked", self.said.getvalue())
        old = time.time() - 600             # (silent for ten minutes: nothing to wait for)
        os.utime(self.path, (old, old))
        naps.clear()
        with self.assertRaisesRegex(util.KiwiError, "does not answer over SSH"):
            self.press(runner=off, sleep=naps.append)
        self.assertFalse(naps)

    def test_an_admin_turns_it_off_while_tang_answers(self):
        self.f.raw["clients"]["desk"]["unlock"]["rings"] = ["infra"]
        with mock.patch.object(tangkeys, "let", return_value={"desk": ["papaya"]}):
            self.press(sleep=lambda _: self.set_ssh(False) if pcboot.setting(self.f.raw["clients"]["desk"]) else None)
        self.assertFalse(self.events)

    def test_a_laptop_asking_only_away_uses_only_tang(self):
        self.f.raw["clients"]["desk"]["unlock"]["rings"] = ["infra"]
        def public(folder, where):
            where["desk"] = {"infra-public"}
            return {"desk": time.time()}
        with mock.patch.object(tangkeys, "let", return_value={"desk": ["papaya"]}) as let, mock.patch.object(cli, "tang_asked", public):
            self.press()
            let.assert_called_once()
        self.assertFalse(self.events)

    def test_own_or_unknown_password_is_never_guessed(self):
        self.f.raw["clients"]["desk"]["install"] = {"disk_key": "own"}
        with self.assertRaises(util.KiwiError):
            self.press()
        self.f.raw["clients"]["desk"].pop("install")
        self.report(self.facts + "\ndisk ffffffffffffffff")
        with self.assertRaises(util.KiwiError):
            self.press()
        self.assertFalse(self.events)

    def test_a_report_can_arrive_as_the_boot_server_exits(self):
        def closed(argv, **kwargs):
            self.back()
            return subprocess.CompletedProcess(argv, 255, b"", b"Connection closed")
        self.press(runner=closed)
        self.assertIn("desk is unlocked", self.said.getvalue())

    def test_the_boot_server_ends_as_the_disk_opens(self):
        """Debian's ends with its boot system, before the command there can say how it went (tests/drills/pc-boot-ssh-vm.py): every time,
        and a PC that waited longer than two minutes was called silent while it started."""
        ended = mock.Mock(return_value=subprocess.CompletedProcess([], 255, b"", b"Please unlock disk sda3_crypt\nConnection to 192.168.3.5 closed by remote host.\r\n"))
        old, naps = time.time() - 600, []
        os.utime(self.path, (old, old))
        self.press(runner=ended, sleep=lambda s: naps.append(s) or (self.back() if len(naps) == 40 else None))
        ended.assert_called_once()
        self.assertIn("desk is unlocked", self.said.getvalue())
        self.assertNotIn("does not answer", self.said.getvalue())
        # no report follows (the cable pulled out in the middle): nobody knows that it took the password, so the job does not end well
        os.utime(self.path, (old, old))
        naps.clear()
        with self.assertRaisesRegex(util.KiwiError, "desk has not reported yet. Check its screen."):
            self.press(runner=ended, sleep=naps.append)
        self.assertEqual(len(naps), 180)
        # (before a session: nobody got the password)
        early = mock.Mock(return_value=subprocess.CompletedProcess([], 255, b"", b"kex_exchange_identification: Connection closed by remote host\r\nConnection closed by 192.168.3.5 port 2222\r\n"))
        os.utime(self.path, (old, old))
        with self.assertRaisesRegex(util.KiwiError, "does not answer over SSH"):
            self.press(runner=early)

    def test_the_first_report_after_a_long_wait(self):
        """OnBootSec is over when the disk opens late, and its report goes out before there is an address: one more counts from the system's start,
        well inside the three minutes that Unlock disk waits."""
        timer = clientagent.install_script(self.f, "desk", "https://control.test", "CA").partition("[Timer]")[2].partition("[Install]")[0]
        self.assertIn("OnBootSec=30s\nOnActiveSec=20s\nOnUnitActiveSec=1min\n", timer)

    def test_timeout_keeps_neither_output_nor_nested_exception(self):
        run = mock.Mock(side_effect=subprocess.TimeoutExpired("ssh", 30, output=self.password, stderr=self.password))
        with self.assertRaises(util.KiwiError) as error:
            self.press(runner=run)
        run.assert_called_once()
        self.assertIsNone(error.exception.__context__)
        self.assertNotIn(self.password.decode(), self.said.getvalue() + str(error.exception))

    def test_no_vpn_public_loopback_or_unpinned_connection(self):
        for address in ("10.8.20.2", "10.8.4.99", "172.20.1.1", "8.8.8.8", "127.0.0.1", "169.254.0.7", "-oTest", ""):
            util.write_text(self.source, address)
            with self.assertRaises(util.KiwiError):
                self.press()
        util.write_text(self.source, "192.168.3.5")
        self.f.change_pins(lambda pins: pins.pop(next(k for k in pins if pins[k] == self.host)))
        with self.assertRaises(util.KiwiError):
            self.press()
        self.assertFalse(self.events)

    def test_a_vpn_address_kept_by_the_network_is_excluded(self):
        with mock.patch.object(self.f, "device_ips", return_value={"desk": "192.168.3.5"}), self.assertRaises(util.KiwiError):
            self.press()
        self.assertFalse(self.events)

    def test_ssh_uses_the_old_key_for_an_offline_pc(self):
        path = unlock._unlock_key(self.f)
        old = util.read_bytes(path)
        self.public("new")
        for suffix in ("", ".pub"):
            os.replace(self.tmp + "/new" + suffix, path + suffix)

        def server(argv, **kwargs):
            self.assertEqual(util.read_bytes(argv[argv.index("-i") + 1]), old)
            self.back()
            return subprocess.CompletedProcess(argv, 0)
        self.press(runner=server)
        self.assertEqual(unlock.pc_keys_left(self.f), ["desk"])

    def test_a_wrong_key_is_named_even_if_the_pc_reports_elsewhere(self):
        def wrong(argv, **kwargs):
            self.back()
            return subprocess.CompletedProcess(argv, 255, b"", b"Host key verification failed")
        with self.assertRaisesRegex(util.KiwiError, "Another SSH host key answers at 192.168.3.5."):
            self.press(runner=wrong)
        self.assertNotIn("is unlocked", self.said.getvalue())

    def test_never_echo_an_answer_and_never_assume_success(self):
        for rc, why in ((255, "desk does not answer over SSH. Type its LUKS password at its screen."),
                        (0, "desk has not reported yet."), (1, "desk did not open its disk over SSH. Type its LUKS password at its screen.")):
            run = mock.Mock(return_value=subprocess.CompletedProcess([], rc, self.password, self.password))
            error = ""
            try:
                self.press(runner=run)
            except util.KiwiError as e:
                error = str(e)
            self.assertEqual(bool(error), rc != 0)      # (taken and not reported yet: said, and no failure)
            run.assert_called_once()
            text = self.said.getvalue() + error
            self.assertIn(why, text)
            self.assertNotIn(self.password.decode(), text)
            self.assertNotIn("is unlocked", text)

    @unittest.skipUnless(SSHD, "OpenSSH server is absent")
    def test_real_openssh_rejects_another_host(self):
        self.public("other")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        conf = self.tmp + "/sshd.conf"
        util.write_text(conf, "HostKey %s/other\nPidFile none\nListenAddress 127.0.0.1\nPort %d\nUsePAM no\n" % (self.tmp, port))
        server = subprocess.Popen([SSHD, "-D", "-e", "-f", conf], stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait)
        self.addCleanup(server.kill)
        for _ in range(100):
            with socket.socket() as sock:
                if sock.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(.02)
        run = subprocess.run

        def local(argv, **kwargs):
            argv[-2] = "root@127.0.0.1"
            argv[argv.index("-p") + 1] = str(port)
            result = run(argv, **kwargs)
            self.assertIn(b"REMOTE HOST IDENTIFICATION HAS CHANGED", result.stderr)
            return result
        with self.assertRaises(util.KiwiError) as error:
            self.press(runner=local)
        self.assertIn("Another SSH host key answers at 192.168.3.5.", self.said.getvalue() + str(error.exception))


class Jobs(Desktop):
    def test_forwarding_never_turns_a_timer_into_a_press_or_claims_success(self):
        message = io.StringIO()
        with mock.patch.object(cli, "to_control_node", return_value=True), \
                mock.patch.object(controlsync, "run_api", side_effect=util.KiwiError("offline")) as run, contextlib.redirect_stderr(message):
            self.assertFalse(cli.unlock_by_control(self.f, ["desk"], argparse.Namespace(no_emergency=True)))
            run.assert_not_called()
            self.assertFalse(cli.unlock_by_control(self.f, ["desk"], argparse.Namespace()))
            run.assert_called_once()
        self.assertNotIn("unlocked", message.getvalue())

    def test_several_at_once_and_one_fails(self):
        """The PC that its Tang servers were told of is not "Unlocked" because another one in the same job failed."""
        meta = {"id": "1", "action": "unlock", "user": "admin", "hosts": ["desk", "book"], "state": "failed", "pc_unlock": ["desk", "book"]}
        with mock.patch.object(self.c, "_failed_hosts", return_value={"book"}), mock.patch.object(self.c, "audit") as audit:
            self.c._say_ended(meta, {})
        self.assertEqual([(c.kwargs["hosts"], c.kwargs["result"], c.kwargs["pc_unlock"]) for c in audit.call_args_list],
                         [(["desk"], "ok", ["desk"]), (["book"], "failed", ["book"])])

    def test_only_a_person_and_only_a_report_confirms(self):
        with mock.patch.object(self.c, "_start_job") as start, mock.patch.object(self.c, "reload_if_pushed"):
            self.c.start("unlock", ["desk"], user="control")
            meta, argv = start.call_args.args[:2]
            self.assertIn("--no-emergency", argv)
            self.c.start("unlock", ["desk"], user="admin")
            meta, argv = start.call_args.args[:2]
            self.assertNotIn("--no-emergency", argv)
        meta.update(state="ok", started=time.time() - 1)
        with mock.patch.object(self.c, "_unlocked") as confirmed:
            self.c._unlock_result(meta)
            confirmed.assert_not_called()
            self.assertNotIn("Unlocked", timeline.merge(jobs=[meta])[0]["what"])
            log = [{"what": "unlock", "pc_unlock": ["desk"], "hosts": ["desk"], "result": "ok"}]
            self.assertNotIn("Unlocked", timeline.merge(log=log)[0]["what"])
            self.report("boot_ssh on")
            self.c._unlock_result(meta)
            confirmed.assert_called_once()

    def test_a_second_signed_report_with_the_same_facts_confirms_the_job(self):
        self.report("boot_ssh installed")
        started = time.time()
        time.sleep(.02)
        self.report("boot_ssh installed")
        meta = {"hosts": ["desk"], "pc_unlock": ["desk"], "started": started, "user": "admin"}
        with mock.patch.object(self.c, "_unlocked") as confirmed:
            self.c._unlock_result(meta)
            confirmed.assert_called_once()

    def test_report_peer_is_updated_even_at_the_same_page(self):
        self.report("boot_ssh on")
        for addr in ("192.168.11.3", "172.16.0.44", "8.8.8.8"):
            self.c.client_at("desk", "control.kiwi", source=addr)
            self.assertEqual(unlock.pc_lan(self.f, "desk", {}, self.c.reports_dir), "" if addr == "8.8.8.8" else addr)


def switch(place):
    sheet = next(p for p in place["parts"] if p["kind"] == "sheet")
    disk = next(p for p in sheet["parts"] if p["title"] == "Disk")
    return next((r for r in disk["rows"] if r["title"] == "Boot SSH"), None)


class Settings(Desktop):
    def row(self, on, agent="79", crypt=1, **facts):
        v = {"name": "desk", "block": {"unlock": {"ssh": True}} if on else {},
             "report": {"facts": dict(facts, agent=agent, crypt=crypt)}}
        return switch(ui.desktop_place(v, "settings"))

    def test_eligibility_and_every_state(self):
        for version, crypt in [("78", 1), ("", 1), ("79", 0), ("80", 0)]:
            self.assertIsNone(self.row(False, version, crypt))
            self.assertTrue(self.row(True, version, crypt)["field"]["value"])
        row = self.row(False, "80")
        self.assertEqual((row["sub"], row["field"]["kind"], row["field"]["value"]), ("", "switch", False))
        self.assertEqual(row["field"]["help"], "At home only, by cable, when Tang does not open the disk. Its SSH host key lies on the boot partition, which is not encrypted.")
        for state, line in [("", "Waiting for the PC"), ("waiting", "Waiting for the PC"), ("installed", "Counts from the next restart"),
                            ("on", ""), ("removing", "Being removed"), ("off", "Waiting for the PC")]:
            self.assertEqual(self.row(True, boot_ssh=state)["sub"], line)
        self.assertEqual(self.row(False, boot_ssh="on")["sub"], "Being removed")
        self.assertEqual(self.row(False, boot_ssh="off")["sub"], "")
        for why in pcboot.REPORT["boot_ssh_why"].split("|"):
            expected = {"no-disk": "Its disk is not encrypted", "other-ssh": "Another SSH server is in its boot system",
                        "room": "Not enough space on /boot"}.get(why, "Not with its boot system: LUKS password there"
                                                              if why in ("image", "boot-system") else "The boot image could not be built")
            self.assertEqual(self.row(True, boot_ssh="failed", boot_ssh_why=why)["sub"], expected)

    def test_a_password_that_only_its_person_has_is_never_offered(self):
        """Nothing could be sent: the switch is not offered, and a button would always fail."""
        facts = {"agent": "79", "crypt": 1}
        own = {"install": {"disk_key": "own"}}
        self.assertTrue(unlock.pc_ssh_offered({}, facts))
        self.assertFalse(unlock.pc_ssh_offered(own, facts))
        v = {"name": "desk", "block": dict(own, unlock={"ssh": True}), "report": {"facts": {"boot_ssh": "on", "crypt": 1}}}
        self.assertNotIn("run:unlock:desk", [b["do"] for b in ui.desktop_place(v)["menu"]])
        row = {"name": "desk", "rings": [], "ssh": True, "sends": False, "acts": "on-demand", "threshold": 0, "off": False, "groups": None, "minutes": 5}
        said = {"desk": {"facts": {"boot_ssh": "on", "crypt": 1}}}
        self.assertFalse(unlock.pcs_now([row], {}, said)[0]["can"])
        self.assertTrue(unlock.pcs_now([dict(row, sends=True)], {}, said)[0]["can"])

    def test_pc_menu_without_tang(self):
        v = {"name": "desk", "block": {"unlock": {"ssh": True}}, "report": {"facts": {"boot_ssh": "on"}}}
        button = next(b for b in ui.desktop_place(v)["menu"] if b["do"] == "run:unlock:desk")
        self.assertIn("SSH", button["line"])

    def test_shared_save_and_kiwi_server_changes(self):
        before = {"unlock": {"at_boot": "planned", "rings": ["infra"]}}
        settings, _ = ui.desktop_changes(before, {}, {"boot_ssh_shown": "1", "boot_ssh": "yes"})
        self.assertEqual(settings, {"boot_ssh": True})
        after = machtable.desk_settings(before, **settings)
        self.assertTrue(pcboot.setting(after))
        self.assertEqual(form._desktop_bodies("desk", before, after)[0][0]["settings"], settings)
        self.assertEqual(ui.desktop_changes(after, {}, {})[0], {})
        settings, _ = ui.desktop_changes(after, {}, {"boot_ssh_shown": "1"})
        self.assertEqual(machtable.desk_settings(after, **settings), before)
        self.assertEqual(form._desktop_bodies("desk", after, before)[0][0]["settings"], {"boot_ssh": False})
        self.assertEqual(machtable.desk_settings(after, rings=[], boot_ssh=False), {"unlock": {"at_boot": "planned"}})
        self.assertEqual(machtable.desk_settings({}, rings=["infra"], network_rings=["infra"], boot_ssh=True),
                         {"unlock": {"ssh": True, "rings": ["infra"]}})
        with self.assertRaises(util.KiwiError):
            machtable.desk_settings(before, boot_ssh="on")
        self.assertFalse(form._desktop_bodies("desk", {}, {"unlock": {"ssh": "yes"}})[0])

    def test_unlock_button_and_porcelain_without_tang(self):
        before = ui.unlock_pc(self.c.unlock_pcs()[1])
        for state in ("installed", "on"):
            self.report("boot_ssh " + state)
            row = self.c.unlock_pcs()[1]
            self.assertTrue(row["can"])
            shown = ui.unlock_pc(row)
            self.assertEqual(shown["sub"], before["sub"])
            self.assertEqual(shown["buttons"][0]["do"], "run:unlock:desk")
            page = ui.nbde([], ("ok", ""), pcs=[row])
            self.assertIn(shown, [item for section in page["parts"] for item in section.get("rows", [])])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["unlock", self.f.path, "--porcelain"]), 0)
            self.assertEqual(json.loads(out.getvalue())["pcs"][1]["boot_ssh"], state)
        self.set_ssh(False)
        self.assertFalse(self.c.unlock_pcs()[1]["can"])

    def test_controller_saves_on_the_control_node(self):
        with mock.patch.object(cli, "to_control_node", return_value=True), \
                mock.patch.object(controlsync, "on_node", side_effect=lambda folder, path, call: call()), \
                mock.patch.object(controlsync, "settings_api", return_value={"error": ""}) as save:
            cli.set_boot_ssh(self.f, "desk", "off")
            save.assert_called_once_with(self.f.dir, [{"desktop": "desk", "settings": {"boot_ssh": False}}])
            cli.set_boot_ssh(self.f, "lychee", "on")
            self.assertEqual(list(save.call_args.args[1][0]["values"].values()), ["yes"])
            save.return_value = {"error": "Only admins can do that."}
            with self.assertRaises(util.KiwiError):
                cli.set_boot_ssh(self.f, "desk", "off")
        self.assertTrue(pcboot.setting(config.Fleet.load(self.f.path).raw["clients"]["desk"]))

    def test_the_same_command_for_a_server_and_a_pc(self):
        for name, kind in [("desk", "clients"), ("lychee", "hosts")]:
            for value in ("off", "on"):
                self.assertEqual(cli.main(["unlock", self.f.path, name, "--boot-ssh", value]), 0)
                block = config.Fleet.load(self.f.path).raw[kind][name]
                self.assertEqual((block.get("unlock") or {}).get("ssh"), True if value == "on" else None if kind == "clients" else False)
        util.write_text(self.f.path, util.read_text(self.f.path).replace('"lychee":', '"bare": null, "lychee":', 1))
        if "bare" in config.Fleet.load(self.f.path).raw["hosts"]:
            self.assertEqual(cli.main(["unlock", self.f.path, "bare", "--boot-ssh", "on"]), 0)
            self.assertTrue(config.Fleet.load(self.f.path).raw["hosts"]["bare"]["unlock"]["ssh"])
        self.assertEqual(cli.main(["desktop", "set", self.f.path, "desk", "boot_ssh=no"]), 0)
        self.assertFalse(pcboot.setting(config.Fleet.load(self.f.path).raw["clients"]["desk"]))


class Page(FormsBase):
    PCS, network = Base.PCS, Base.network

    def test_signed_report_to_job_and_back(self):
        self.log_in()
        f = self.network(pcs={"desk": ("10.8.20.2", {"ssh": True})})
        self.c.answers.ready(f)
        key = answers.public(f)
        pem = self.tmp + "/desk.pem"
        util.write_text(pem, desktop_keys.pair()[0], 0o600)
        f.change_pins(lambda pins: pins.update({clientagent.SIGNING % "desk": desktop_keys.pair()[1]}))
        host = " ".join(util.read_text(util.ssh_key(self.tmp + "/server", "boot") + ".pub").split()[:2])
        policy = unlock.pc_profile(f, "desk", f.raw["clients"]["desk"], None)
        digest = hashlib.sha256(base64.b64decode(policy.split()[3])).hexdigest()
        body = ("agent 79\ncrypt 1\nboot_ssh on\nboot_ssh_key %s\nboot_ssh_keys %s\n" % (host, digest)).encode()

        def report(peer, extra=b""):
            headers = desktop_keys.headers(pem, "report", "desk", int(time.time()), key, body)
            req = urllib.request.Request(self.url + "/api/client/report", data=body + extra, headers=headers)
            with mock.patch.object(util, "client_address", return_value=peer), urllib.request.urlopen(req) as r:
                self.assertEqual(r.status, 200)

        report("192.168.9.4")
        with self.assertRaises(urllib.error.HTTPError) as err:
            report("192.168.9.5", b"changed")
        self.assertEqual(err.exception.code, 403)
        self.assertEqual(util.read_text(unlock.pc_source(self.c.reports_dir, "desk")), "192.168.9.4")
        password = clientagent.disk_password_now(f, "desk")[0]
        ready = self.tmp + "/received"
        util.write_text(self.tmp + "/ssh", """#!/usr/bin/env python3
import hashlib, sys
data = sys.stdin.buffer.read()
assert hashlib.sha256(data).hexdigest() == %r
assert sys.argv[-2:] == ["root@192.168.9.4", "unlock"]
assert data.decode() not in str(sys.argv)
sys.stdout.buffer.write(data)
sys.stderr.buffer.write(data)
with open(%r, 'a') as out:
    out.write('x')
""" % (hashlib.sha256(password.encode()).hexdigest(), ready), 0o700)
        kiwi = os.path.abspath(os.path.join(os.path.dirname(__file__), "../bin/kiwi-server"))
        with mock.patch.object(self.c, "kiwi", [kiwi]), mock.patch.dict(os.environ, PATH=self.tmp + ":" + os.environ["PATH"]):
            jid = self.c.start("unlock", ["desk"], user="admin")
            end = time.time() + 30
            while not os.path.exists(ready) and time.time() < end and not self.c.job(jid).get("ended"):
                time.sleep(.05)
            self.assertTrue(os.path.exists(ready), self.c.log(jid)[0])
            self.assertNotIn("is unlocked", self.c.log(jid)[0])
            report("192.168.9.4")
            while not self.c.job(jid).get("ended") and time.time() < end:
                time.sleep(.05)
        log = self.c.log(jid)[0]
        self.assertEqual(self.c.job(jid)["state"], "ok", log)
        self.assertIn("desk is unlocked", log)
        self.assertFalse(self.c.job(jid).get("pc_unlock"))
        self.assertEqual(util.read_text(ready), "x")
        self.assertNotIn(password, log + str(self.c.audit_tail(30)) + str(self.c.job(jid)) + str(self.call("GET", "/api/unlock")[1]))

    def test_page_android_and_permissions(self):
        self.log_in()
        self.network()
        self.enterContext(mock.patch.dict(os.environ, KIWI_UI="shared"))
        clientagent.keep(self.c.reports_dir, "dev-book", b"agent 79\ncrypt 1\n")
        path = "/api/desktops/dev-book/settings"
        self.assertEqual(self.call("PUT", path, {"boot_ssh": "on"})[0], 400)
        with mock.patch.object(self.c, "role_of", return_value="operator"):
            self.assertEqual(self.call("PUT", path, {"boot_ssh": True})[0], 403)
            with mock.patch.object(self.c, "start", return_value="job"):
                self.assertEqual(self.call("POST", "/api/jobs", {"action": "unlock", "hosts": ["dev-book"]})[0], 200)
        code, result, _ = self.call("PUT", path, {"boot_ssh": True})
        self.assertEqual(code, 200, result)
        self.assertTrue(result["settings"]["boot_ssh"])
        page = "/desktops/dev-book?tab=settings"
        self.assertIn("Waiting for the PC", self.ask(page)[1])
        got = self.call("GET", page + "&format=json")[1]
        self.assertTrue(switch(got["place"])["field"]["value"])
        self.assertTrue(self.call("PUT", path, {"boot_ssh": False})[0] == 200)
        self.assertFalse(self.c.desk_settings_now("dev-book")["settings"]["boot_ssh"])


class Leave(Desktop):
    def setUp(self):
        super().setUp()
        self.host = self.public("host")
        self.digest = hashlib.sha256(base64.b64decode(self.profile()["boot_ssh_keys"])).hexdigest()
        self.last = "boot_ssh on\nboot_ssh_key %s\nboot_ssh_keys %s" % (self.host, self.digest)
        self.report(self.last)
        self.c.client_at("desk", "control.kiwi", source="192.168.3.8")
        self.source = unlock.pc_source(self.c.reports_dir, "desk")
        self.assertTrue(os.path.isfile(self.source))
        self.saved = unlock._unlock_key(self.f) + "." + self.digest
        self.assertTrue(os.path.isfile(self.saved))

    def test_removal_waits_for_the_fleet_file_and_keeps_other_pcs_reachable(self):
        unlock.note_pc_keys(self.f, "book", {"boot_ssh_keys": self.digest})
        note = self.f.resolve_path(leaving.NOTE)
        for gone in (False, True):
            util.write_text(note, json.dumps({"desktop/desk": {"kept": {}}}))
            if gone:
                del self.f.raw["clients"]["desk"]
                self.fleet(self.f.raw)
            leaving.finish(self.f.path)
            self.assertEqual(os.path.exists(self.source), not gone)
            self.assertEqual(self.host in self.f.pins().values(), not gone)
            self.assertEqual("desktop/desk" in unlock._json_at(self.f, unlock.CONTROLLER_KEYS_IN), not gone)
            self.assertTrue(os.path.isfile(self.saved))
        self.f.name_is_free("desktop", "book")
        self.assertFalse(os.path.exists(self.saved))
        self.c._forget_reports(["desk"], desktops=True)
        self.assertFalse(os.path.exists(self.source))

    def test_a_damaged_record_stops_no_removal(self):
        """The signing key was gone already: the removal ended as failed, half done, for every PC."""
        util.write_text(self.f.resolve_path(unlock.CONTROLLER_KEYS_IN), "{ cut")
        with contextlib.redirect_stderr(io.StringIO()):
            self.f.name_is_free("desktop", "desk")
            self.f.name_is_free("desktop", "book")
        self.assertNotIn(clientagent.SIGNING % "desk", self.f.pins())

    def test_offboarding_the_pc_drops_boot_ssh_only(self):
        flow = offboard.Offboarding(self.c)
        rec = {"name": "anna", "by": "admin", "steps": [{"key": "device:desk", "state": "waiting"}]}
        with mock.patch.object(flow, "cut"), mock.patch.object(flow, "_step") as update, mock.patch.object(self.c, "devices", return_value=["desk"]), \
                mock.patch.object(self.c, "remove_device"), mock.patch.object(self.c, "save_fleet"):
            flow._access(rec)
            self.assertEqual(update.call_args.kwargs["state"], "ok")
        self.assertFalse(pcboot.setting(config.Fleet.load(self.f.path).raw["clients"]["desk"]))
        self.assertIn(clientagent.SIGNING % "desk", self.f.pins())
        # It is off now, and the control node restarts: what it last said is gone, and it still has to be told.
        shutil.rmtree(os.path.dirname(self.source))
        self.assertEqual(self.profile(), {"boot_ssh": "off"})
        self.report(self.last)
        self.assertEqual(self.profile(), {"boot_ssh": "off"})
        self.report("boot_ssh off")
        self.assertEqual(self.profile(), {})
        self.assertNotIn(self.host, self.f.pins().values())
        self.assertFalse(os.path.exists(self.saved))
