"""People's computers as clients (docs/design/clients.md): the client agent's script run for real
against a stand-in curl, its facts, its signature both sides make, and what the install script
carries (never the key)."""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import desktop_keys  # noqa: E402
import fake_token  # noqa: E402
from kiwiserver import answers, clientagent, machineagent, unlock  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = desktop_keys.pair("control")[1]       # what the control node signs its answers with: its public half

CA_TEXT = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n"


class FakeFleet:
    def __init__(self, clients, hosts=()):
        self.raw = {"clients": clients}
        self.hosts = {h: object() for h in hosts}

    def name_mark(self, kind, name):
        return ()

    def pins(self):
        return {answers.PIN: "seed %s ways" % KEY}

    def derive_secret(self, *parts, length=32):
        return ("".join(parts).replace("-", "") + "x" * length)[:length]


class TestClientProfileAndOrders(unittest.TestCase):
    """The agent takes its profile (the CA into the system's trust, the VPN as a NetworkManager
    connection) and its orders, all signed with its key, and refuses what is not."""

    def setUp(self):
        import base64
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("agent", "bin", "run", "state", "anchors"):
            os.makedirs(os.path.join(self.t, d))

        def w(p, text, mode=0o644):
            with open(os.path.join(self.t, p), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.t, p), mode)
        self.w = w
        w("agent/conf", "URL=https://control.test\nNAME=desk\n")
        w("agent/answers.pub", KEY, 0o600)
        w("agent/sign.pem", desktop_keys.pair()[0], 0o600)
        w("agent/salt", "s\n")
        w("agent/ca.pem", "")
        w("agent/facts.sh", "echo os Test\n")
        self.conf = "[Interface]\nPrivateKey = x\nAddress = 10.9.0.40/32\n[Peer]\nPublicKey = y\nAllowedIPs = 10.9.0.0/16\nEndpoint = vpn.test:51820\n"
        self.ca = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----"
        self.profile = ("profile 1\nnetwork home\nconnection kiwi-home\nca %s\nvpn %s\nvpn_mode split\nsearch ~home\n"
                        % (base64.b64encode(self.ca.encode()).decode(), base64.b64encode(self.conf.encode()).decode())).encode()
        w("profile", self.profile.decode())
        w("profile.sign", desktop_keys.answer("profile", "desk", self.profile))
        stubs = {
            # curl: the profile (GET .../profile, its signature in the headers) or the answer to a report
            "curl": 'o=; h=; b=; u=; while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; -D) h=$2; shift ;; --data-binary) b=${2#@}; shift ;;'
                    ' https://*) u=$1 ;; esac; shift; done\n'
                    'case $u in */api/client/profile) cp %(t)s/profile "$o"; printf "HTTP/2 200\\r\\nX-Kiwi-Sign: %%s\\r\\n" "$(cat %(t)s/profile.sign)" > "$h"; printf 200 ;;\n'
                    ' */api/client/disk) o=%(t)s/disk; echo "X-Kiwi-Sign: $(cat %(t)s/disk.sign)" > "$h"; cat "$o" ;;\n'
                    '  *) n=$(ls %(t)s/run | grep -c sent); cp "$b" %(t)s/run/sent.$n; cp %(t)s/answer "$o" 2>/dev/null || : > "$o";'
                    ' if [ -f %(t)s/retire ] && grep -qx "disk $(cat %(t)s/new.sum)" "$b"; then cat %(t)s/retire >> "$o"; fi; printf 200 ;; esac\n',
            "nmcli": '[ -s %(t)s/dns ] && [ "${*:1:2}" = "-g ipv4.dns" ] && exec sed -n "s/^${*: -1} //p" %(t)s/dns\n'
                     'echo "nmcli $*" >> %(t)s/nm\ncase "$*" in "-t -f NAME connection show") cat %(t)s/conns 2>/dev/null ;;'
                     ' "connection import type wireguard file "*) cp "${@: -1}" %(t)s/imported; echo kiwi-home >> %(t)s/conns ;; esac\n',
            "update-ca-trust": 'echo updated >> %(t)s/trust\n',
            "systemd-run": 'echo "systemd-run $*" >> %(t)s/said\n',
            "rpm-ostree": 'exit 0\n',
            "logger": 'shift 2; echo "$*" >> %(t)s/logged\n',
            "flock": 'exit 0\n',
        }
        w("control.pem", desktop_keys.pair("control")[0], 0o600)
        for name, body in stubs.items():
            w("bin/" + name, "#!/bin/bash\n" + (desktop_keys.REPLY.replace("T/", self.t + "/") if name == "curl" else "") + body % {"t": self.t}, 0o755)
        self.w("bin/lsblk", "exit 0\n", 0o755)          # no disk of this computer is ever looked at
        # every path of the system the script touches lies in the test's folder
        self.script = ((clientagent.SCRIPT % {"dir": self.t + "/agent", "version": clientagent.VERSION, "cil": clientagent.CIL})
                       .replace("/var/lib/kiwi-client", self.t + "/state")
                       .replace("/etc/pki/ca-trust/source/anchors", self.t + "/anchors")
                       .replace("/usr/local/share/ca-certificates", self.t + "/no-certificates")
                       .replace("/etc/default/grub.d", self.t + "/grub.d")
                       .replace("/etc/kiwi-client/boot", self.t + "/agent/pc")
                       .replace("/run/kiwi-pc-ssh", self.t + "/run/kiwi-pc-ssh")
                       .replace("/etc/kiwi-boot", self.t + "/sys/kiwi-boot")
                       .replace("/etc/kiwi-shadow", self.t + "/sys/kiwi-shadow")
                       .replace("/etc/shadow", self.t + "/sys/shadow")
                       .replace("/etc/passwd", self.t + "/sys/passwd")
                       .replace("/etc/group", self.t + "/sys/group")
                       .replace("/etc/kiwi-away", self.t + "/sys/kiwi-away")
                       .replace("/etc/initramfs-tools", self.t + "/sys/initramfs-tools")
                       .replace("/etc/dracut.conf.d", self.t + "/sys/dracut.conf.d")
                       .replace("/etc/resolv.conf", self.t + "/sys/resolv.conf")
                       .replace("/etc/initrd-release", self.t + "/sys/initrd-release")
                       .replace("/etc/systemd/system", self.t + "/units")
                       .replace("/etc/kanidm", self.t + "/sys/kanidm")
                       .replace("/etc/authselect", self.t + "/sys/authselect")
                       .replace("/etc/passwd", self.t + "/sys/passwd")
                       .replace("/etc/shadow", self.t + "/sys/shadow")
                       .replace("/etc/group", self.t + "/sys/group")
                       .replace("/etc/shells", self.t + "/sys/shells")
                       .replace("/etc/securetty", self.t + "/sys/securetty")
                       .replace("/etc/pam.d", self.t + "/sys/pam.d")
                       .replace("/etc/nsswitch.conf", self.t + "/sys/nsswitch.conf")
                       .replace("/etc/nologin", self.t + "/sys/nologin")
                       .replace("/etc/sudoers", self.t + "/sys/sudoers")
                       .replace("/etc/polkit-1", self.t + "/sys/polkit-1")
                       .replace("/etc/fapolicyd", self.t + "/sys/fapolicyd")
                       .replace("/etc/dconf", self.t + "/sys/dconf")
                       .replace("/etc/kiwi-killswitch", self.t + "/sys/kiwi-killswitch")
                       .replace("/app/etc/firefox", "/app-firefox")
                       .replace("/var/lib/flatpak", self.t + "/sys/flatpak")
                       .replace("/etc/firefox", self.t + "/sys/firefox")
                       .replace("/usr/local/sbin/kiwi-killswitchd", self.t + "/bin/kiwi-killswitchd")
                       .replace("/usr/local/bin/kiwi", self.t + "/root-bin/kiwi")
                       .replace("/usr/local/share/gnome-shell", self.t + "/gnome-shell")
                       .replace("/usr/share/kiwi-updater", self.t + "/share/kiwi-updater")
                       .replace("/etc/kiwi-updater", self.t + "/sys/kiwi-updater")
                       .replace("/run/kiwi-client", self.t + "/run/kiwi-client")
                       .replace("/run/kiwi-disk", self.t + "/run/kiwi-disk")
                       .replace("/etc/NetworkManager", self.t + "/sys/NetworkManager")
                       .replace("/proc/sys/kernel/random/boot_id", self.t + "/boot_id"))
        w("boot_id", "boot-1\n")
        for path in ("/etc/", "/usr/local/share", "/var/lib/"):
            self.assertNotIn(path, self.script.replace(self.t, ""), "a system path left in the script under test")

    def answer(self, *lines):
        self.w("answer", "".join(line + "\n" for line in lines))

    def run_agent(self, *args, typed=None, rc=0):
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        r = subprocess.run([path, *args], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]),
                           capture_output=True, input=typed, text=True, timeout=60)
        self.assertEqual(r.returncode, rc, r.stderr)
        return r.stdout

    def read(self, p):
        try:
            with open(os.path.join(self.t, p)) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def test_a_cut_facts_line_does_not_swallow_results(self):
        self.w("agent/facts.sh", "printf uptime=7")
        self.w("state/update-a.done", "kiwi-done a 0 done\n")
        self.run_agent()
        self.assertIn("kiwi-done a 0 done", self.read("run/sent.0").splitlines())

    def test_only_the_answer_to_this_report_can_drop_the_nodes(self):
        self.w("state/near", "old\n")
        self.answer("near -")
        self.w("replay.report", "")
        self.run_agent()
        self.assertEqual(self.read("state/near"), "old\n")
        os.remove(self.t + "/replay.report")
        self.run_agent()
        self.assertEqual(self.read("state/near"), "")
        self.w("state/near", "new\n")
        self.w("replay.report", "")
        self.run_agent()
        self.assertEqual(self.read("state/near"), "new\n")

    def test_reply_headers_ignore_case_and_spaces_or_tabs_around_the_signature(self):
        import hashlib
        curl = self.read("bin/curl")
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        for field in ("X-Kiwi-Reply: earlier\\r\\nX-KIWI-REPLY: %s", "X-Kiwi-Reply:\t%s \t"):
            with self.subTest(field=field):
                self.w("bin/curl", curl.replace("X-Kiwi-Reply: %s", field).replace("X-Kiwi-Sign: %s", "X-KIWI-SIGN:\t%s "), 0o755)
                self.run_agent()
                self.assertEqual(self.read("state/profile.sum").strip(), hashlib.sha256(self.profile).hexdigest())
                os.remove(self.t + "/state/profile.sum")

    def test_the_profile_must_be_the_one_named_and_signed_for_this_request(self):
        import hashlib
        self.answer("profile " + "0" * 64)
        self.run_agent()
        self.assertFalse(self.read("imported"))
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.w("replay.profile", "")
        self.run_agent()
        self.assertFalse(self.read("imported"))

    def test_a_profile_order_says_when_it_failed(self):
        at = int(time.time())
        for oid, signed in (("bad", False), ("good", True)):
            self.w("profile.sign", desktop_keys.answer("profile", "desk", self.profile, "control" if signed else "wrong"))
            self.answer("order %s profile - %d %s" % (oid, at, desktop_keys.by_control(clientagent.order_text("desk", oid, "profile", "-", at))))
            self.run_agent()
            self.assertIn("kiwi-done %s %s" % (oid, "0 applied again" if signed else "1 "), self.read("run/sent." + ("3" if signed else "1")))

    def test_a_profile_order_waiting_for_the_disk_has_not_succeeded(self):
        self.clevis_stub()
        self.cryptsetup_stub("old-password-23", "clevis-key")
        self.w("state/disk.key", "old-password-23")
        self.w("add-fails", "")
        self.with_disk_password("new-password-45")
        at = int(time.time())
        self.answer("order a profile - %d %s" % (at, desktop_keys.by_control(clientagent.order_text("desk", "a", "profile", "-", at))))
        self.run_agent()
        self.assertIn("kiwi-done a 1 the disk", self.read("run/sent.1"))
        self.assertEqual(self.read("state/disk.key"), "old-password-23")

    def test_a_short_write_keeps_the_ca(self):
        script = clientagent.install_script(FakeFleet({"desk": {}}), "desk", "https://control.test", CA_TEXT)
        script = script.replace(clientagent.DIR, self.t + "/agent").replace(clientagent.SCRIPT_PATH, self.t + "/bin/kiwi-client-agent")
        script = script.replace("/etc/systemd/system", self.t + "/units").replace("/var/lib/kiwi-client", self.t + "/state")
        self.w("bin/systemctl", "#!/bin/sh\nexit 0\n", 0o755)
        self.w("bin/cat", '#!/bin/bash\n[ $# = 0 ] || exec /bin/cat "$@"\nIFS= read -r line || exit 0\n'
               'if [ "$line" = "-----BEGIN CERTIFICATE-----" ]; then echo partial; exit 1; fi\necho "$line"; /bin/cat\n', 0o755)
        for tool in ("curl", "openssl", "sha256sum", "flock", "ip", "lsblk", "base64"):
            if not shutil.which(tool):          # (the installer only asks whether they are there: the control image lacks one)
                self.w("bin/" + tool, "#!/bin/sh\nexit 0\n", 0o755)
        self.w("agent/ca.pem", "previous")
        self.w("bin/kiwi-client-agent", "previous", 0o755)
        env = dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])
        self.w("install", script)
        r = subprocess.run(["sh", self.t + "/install"], input="", text=True, capture_output=True, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.read("agent/ca.pem"), "previous")
        self.assertEqual(self.read("bin/kiwi-client-agent"), "previous")
        os.remove(self.t + "/bin/cat")
        subprocess.run(["sh", self.t + "/install"], input="first public", text=True, env=env, check=True)
        self.assertEqual(self.read("agent/ca.pem"), CA_TEXT)
        self.assertEqual(self.read("agent/first"), "first")
        self.assertEqual(self.read("agent/answers.pub"), "public")
        self.assertEqual(os.stat(self.t + "/bin/kiwi-client-agent").st_mode & 0o777, 0o755)

    def test_a_new_profile_is_applied_once(self):
        import hashlib
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.run_agent()
        self.assertEqual(self.read("anchors/kiwi-home.pem").strip(), self.ca)        # the CA, trusted by the system
        self.assertIn("updated", self.read("trust"))
        # the VPN, imported as kiwi-home: its connection is the agent's (agent 39), which lets the Internet into it or not
        # (never-default), and its master is kept answering (the keepalive)
        self.assertEqual(self.read("imported"), self.conf.replace("AllowedIPs = 10.9.0.0/16\n",
                                                                  "AllowedIPs = 10.9.0.0/16, 0.0.0.0/0\nPersistentKeepalive = 25\n"))
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50", nm)
        self.assertIn("connection up kiwi-home", nm)
        self.assertFalse([f for f in os.listdir(os.path.join(self.t, "run")) if f.startswith("kiwi-client.")])  # the config left no copy
        self.assertIn("its profile is applied", self.read("logged"))
        # the same profile again: nothing is done anew
        os.remove(os.path.join(self.t, "nm"))
        os.remove(os.path.join(self.t, "trust"))
        self.run_agent()
        self.assertEqual((self.read("nm"), self.read("trust")), ("", ""))

    def test_a_system_without_a_place_for_cas_says_so(self):
        """NixOS keeps them in its configuration: the CA was passed over without a word (found in the code, 16 Dec 2026)."""
        import hashlib
        os.rmdir(os.path.join(self.t, "anchors"))
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.run_agent()
        self.assertIn("the network's CA is not trusted", self.read("logged"))
        self.assertTrue(os.path.exists(os.path.join(self.t, "state", "ca.none")))
        self.assertEqual(clientagent.parse("trust none\n")["trust"], "none")
        os.mkdir(os.path.join(self.t, "anchors"))                                     # a folder for them: the mark goes
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_agent()
        self.assertFalse(os.path.exists(os.path.join(self.t, "state", "ca.none")))

    def test_its_one_time_way_onto_the_vpn_goes_once_its_own_works(self):
        """Installed over the VPN (17 Dec 2026): kiwi-join came with the install media. It goes when the desktop's own connection
        leads to the control node, and comes back when it does not."""
        os.makedirs(os.path.join(self.t, "sys", "NetworkManager", "system-connections"))
        self.w("sys/NetworkManager/system-connections/kiwi-join.nmconnection", "[ipv4]\naddress1=10.9.1.9/32\n")
        self.w("state/vpn.name", "kiwi-home\n")
        self.run_agent()
        self.assertNotIn("kiwi-join", self.read("nm"))                                # its own is not up yet
        self.w("bin/nmcli", "#!/bin/bash\necho \"nmcli $*\" >> %s/nm\ncase \"$*\" in *--active*) echo kiwi-home ;; esac\n" % self.t, 0o755)
        whole = self.read("bin/curl")
        self.w("bin/curl", whole.replace("#!/bin/bash\n", "#!/bin/bash\ncase \"$*\" in */api/client/ca*) exit 7 ;; esac\n", 1), 0o755)
        self.run_agent()
        nm = self.read("nm")
        self.assertIn("connection down kiwi-join\nnmcli connection up kiwi-join", nm)  # it does not lead there: the one-time way stays
        self.assertNotIn("delete kiwi-join", nm)
        self.w("bin/curl", whole, 0o755)
        self.run_agent()
        self.assertIn("nmcli connection delete kiwi-join", self.read("nm"))
        self.assertIn("its one-time way onto the VPN is gone", self.read("logged"))
        self.assertEqual(self.read("state/joined"), "10.9.1.9\n")                     # what it tells the control node: the key it came in with
        self.assertEqual(clientagent.parse("joined 10.9.1.9\n")["joined"], "10.9.1.9")

    def test_firefox_trusts_the_networks_ca(self):
        """Firefox has a list of authorities of its own: on a managed desktop every service of the network was "Not
        secure" in it (16 Dec 2026). A Flatpak's reads its policies from its systemconfig folder."""
        import hashlib
        import json
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.w("bin/flatpak", "#!/bin/bash\nexit 0\n", 0o755)
        self.run_agent()
        there = "sys/flatpak/extension/org.mozilla.firefox.systemconfig/%s/stable/policies/" % os.uname().machine
        self.assertEqual(json.loads(self.read(there + "policies.json")),
                         {"policies": {"Certificates": {"Install": ["/app-firefox/policies/kiwi-home.pem"]}}})
        self.assertEqual(self.read(there + "kiwi-home.pem").strip(), self.ca)
        # policies that someone else wrote stay as they are, and it is said once
        self.w(there + "policies.json", '{"policies": {"DisableTelemetry": true}}\n')
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_agent()
        self.assertIn("DisableTelemetry", self.read(there + "policies.json"))
        self.assertIn("policies of its own", self.read("logged"))

    def test_a_managed_computers_firefox_sends_nothing_and_takes_the_admins_extensions(self):
        """Backlog 37 (the owner, 18 Dec 2026: "Firefox policy on managed desktops: yes"): beside the network's CA, no
        telemetry, no studies, and no extensions but the admins'. A person's own computer gets the CA only (above)."""
        import json
        self.managed_stubs()
        self.w("bin/flatpak", "#!/bin/bash\nexit 0\n", 0o755)
        self.run_managed()
        there = "sys/flatpak/extension/org.mozilla.firefox.systemconfig/%s/stable/policies/" % os.uname().machine
        pol = json.loads(self.read(there + "policies.json"))["policies"]
        self.assertEqual(pol["Certificates"], {"Install": ["/app-firefox/policies/kiwi-home.pem"]})
        self.assertIs(pol["DisableTelemetry"], True)
        self.assertIs(pol["DisableFirefoxStudies"], True)
        self.assertEqual(pol["ExtensionSettings"]["*"]["installation_mode"], "blocked")
        # its own policies.json is known as its own on the next run: kept up to date, not "policies of its own"
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_managed()
        self.assertNotIn("policies of its own", self.read("logged"))

    def test_a_newer_agent_installs_itself_when_its_profile_says_so(self):
        import hashlib
        newer = self.profile.decode().replace("network home", "network home\nagent_version %d" % (clientagent.VERSION + 1)).encode()
        self.w("profile", newer.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", newer))
        self.answer("profile " + hashlib.sha256(newer).hexdigest())
        installer = "VERSION=%d\necho \"installed $(cat)\" > %s/run/installed\n" % (clientagent.VERSION + 1, self.t)
        self.w("agent.new", installer)
        self.w("agent.sign", desktop_keys.answer("agent", "desk", installer.encode()))
        curl = self.read("bin/curl").replace("case $u in */api/client/profile)",
                                              'case $u in */api/client/agent) cp %(t)s/agent.new "$o"; printf "X-Kiwi-Sign: %%s\\r\\n" "$(cat %(t)s/agent.sign)" > "$h"; printf 200 ;;\n  */api/client/profile)' % {"t": self.t})
        self.w("bin/curl", curl, 0o755)
        self.run_agent()
        self.assertEqual(self.read("run/installed"), "installed \n")         # the installer ran, and brings no key: it has its own
        self.assertIn("its agent is version %d now" % (clientagent.VERSION + 1), self.read("logged"))
        self.assertFalse(os.path.exists(os.path.join(self.t, "state", "profile.sum")))   # the new one applies it once more
        # a fetch that failed is asked for again with the next report, though the profile stays the same
        self.w("state/profile.sum", hashlib.sha256(newer).hexdigest() + "\n")
        self.w("agent.sign", "not-its-signature")
        os.remove(os.path.join(self.t, "run", "installed"))
        self.run_agent()
        self.assertFalse(os.path.exists(os.path.join(self.t, "run", "installed")))
        self.w("agent.sign", desktop_keys.answer("agent", "desk", installer.encode()))
        self.run_agent()
        self.assertEqual(self.read("run/installed"), "installed \n")
        # one not signed by the control node is left
        os.remove(os.path.join(self.t, "run", "installed"))
        if os.path.exists(os.path.join(self.t, "state", "profile.sum")):
            os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.w("agent.sign", desktop_keys.answer("agent", "desk", installer.encode(), "other"))
        self.run_agent()
        self.assertFalse(os.path.exists(os.path.join(self.t, "run", "installed")))
        self.assertIn("its new agent is not signed by the control node", self.read("logged"))

        # signed for this request, but older than the version the profile names
        older = installer.replace("VERSION=%d" % (clientagent.VERSION + 1), "VERSION=1")
        self.w("agent.new", older)
        self.w("agent.sign", desktop_keys.answer("agent", "desk", older.encode()))
        self.run_agent()
        self.assertFalse(os.path.exists(self.t + "/run/installed"))

    def test_a_named_master_is_asked_for_before_the_connection_is_made(self):
        """With every name asked through the VPN, a connection made anew while the tunnel was down could not find
        its master by name (lab, 7 Dec 2026): its address goes in, and a new one is followed."""
        import hashlib
        self.w("bin/getent", 'case "$2" in vpn.test) cat %s/master-ip ;; esac\n' % self.t, 0o755)
        self.w("master-ip", "203.0.113.9 STREAM vpn.test\n")
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.run_agent()
        self.assertIn("Endpoint = 203.0.113.9:51820", self.read("imported"))
        self.assertEqual(self.read("state/vpn.endpoint"), "vpn.test 203.0.113.9\n")
        self.run_agent()                                                    # the same address: nothing anew
        self.assertEqual(self.read("nm").count("connection import"), 1)
        self.w("master-ip", "203.0.113.77 STREAM vpn.test\n")             # the master moved
        self.run_agent()
        self.assertIn("Endpoint = 203.0.113.77:51820", self.read("imported"))
        self.assertIn("its master vpn.test is at 203.0.113.77 now", self.read("logged"))

    def test_a_second_master_gets_a_connection_of_its_own(self):
        """docs/design/two-masters.md: the second master in use, a connection of its own with the same DNS priority
        (the lab, 7 Dec 2026: a negative priority on one shut the other's DNS out)."""
        import base64
        import hashlib
        conf_b = self.conf.replace("10.9.0.40/32", "10.10.0.40/32").replace("10.9.0.0/16", "10.10.0.0/16")
        body = self.profile.decode().replace("vpn_mode split", "vpn_mode split\nvpn_b " + base64.b64encode(conf_b.encode()).decode()).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent()
        nm = self.read("nm")
        self.assertIn("kiwi-home-b.conf", nm)
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50", nm)
        self.assertIn("connection modify kiwi-home ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50", nm)
        self.assertRegex(nm, r"modify kiwi-home ipv4\S* .*wireguard\.fwmark 51820")     # one mark on both connections
        self.assertRegex(nm, r"modify kiwi-home-b .*wireguard\.fwmark 51820")
        self.assertIn("its VPN connection kiwi-home-b is made", self.read("logged"))
        # gone from the profile: the connection it made goes
        self.w("profile", self.profile.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", self.profile))
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.run_agent()
        self.assertIn("connection delete kiwi-home-b", self.read("nm"))

    def test_the_status_for_the_app_holds_no_secret(self):
        self.answer()
        self.run_agent()
        status = self.read("run/kiwi-client/status")
        self.assertIn("name desk\n", status)
        self.assertIn("answer 200\n", status)
        self.assertRegex(status, r"\nok \d+\n")
        self.assertIn("os Test", status)
        self.assertNotIn(KEY, status)
        self.assertEqual(oct(os.stat(os.path.join(self.t, "run", "kiwi-client", "status")).st_mode & 0o777), "0o644")

    def test_leave_takes_away_what_the_agent_put_there(self):
        import hashlib
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.run_agent()                                                  # CA and VPN in place
        self.w("conns", "kiwi-home\nkiwi-other\n")
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        script = self.script.replace('[ "$(id -u)" = 0 ] || { echo "as root: sudo $0 leave" >&2; exit 2; }', ":")
        with open(path, "w") as f:
            f.write(script)
        self.w("bin/systemctl", "exit 0\n", 0o755)
        r = subprocess.run([path, "leave"], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("connection delete kiwi-home", self.read("nm"))
        self.assertNotIn("kiwi-other", self.read("nm"))                   # only the one it made
        self.assertFalse(os.path.exists(os.path.join(self.t, "anchors", "kiwi-home.pem")))
        self.assertFalse(os.path.exists(os.path.join(self.t, "agent")))
        self.assertFalse(os.path.exists(path))
        self.assertIn("is unenrolled", r.stdout)

    def test_remove_over_ssh_lets_the_named_desktop_leave_and_no_other(self):
        """It took the agent's files alone: a managed desktop's locked kill switch then blocked everything. And it never asked which
        computer answered: a wrong address would have taken another one's VPN."""
        agent = os.path.join(self.t, "bin", "kiwi-client-agent")
        self.w("bin/systemd-run", 'echo "$*" >> %s/said\n' % self.t, 0o755)
        new, before = clientagent.SCRIPT.replace("%%", "%"), 'if [ "${1:-}" = apps ]; then :; fi\n'
        for conf, script, answer in (("URL=x\nNAME=desk\n", new, "leaves"), ("URL=x\nNAME=desk2\n", new, "is desk2"), ("", new, ""),
                                     ("NAME=desk\n", before, "old")):
            self.w("said", "")
            self.w("agent/conf", conf)
            self.w("bin/kiwi-client-agent", script, 0o755)
            there = clientagent.leave_there("desk").replace(clientagent.SCRIPT_PATH, agent).replace(clientagent.DIR + "/", self.t + "/agent/")
            r = subprocess.run(["sh", "-c", there], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]),
                               capture_output=True, text=True, timeout=60)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, answer), r.stderr)
            self.assertEqual("--unit=%s %s leave" % (clientagent.LEAVE_UNIT, agent) in self.read("said"), answer == "leaves")

    def test_a_desktop_of_that_name_in_another_network_is_left_alone(self):
        def cert(c):
            return "-----BEGIN CERTIFICATE-----\n%s\n%s\nAA==\n-----END CERTIFICATE-----\n" % ("M" * 64, c * 64)
        self.w("bin/systemd-run", "exit 0\n", 0o755)
        self.w("bin/kiwi-client-agent", clientagent.SCRIPT.replace("%%", "%"), 0o755)
        ours, agent = "https://control.home", os.path.join(self.t, "bin", "kiwi-client-agent")
        for url, there, known, answer in ((ours, "a", "b", "leaves"), ("https://old.home", "b", "b", "leaves"),    # (one of them changed while it was off)
                                          ("https://control.else", "a", "b", "other https://control.else"), ("https://control.else", "a", "", "leaves")):
            self.w("agent/conf", "URL=%s\nNAME=desk\n" % url)
            self.w("agent/ca.pem", cert(there))
            script = clientagent.leave_there("desk", ours, cert(known) if known else "").replace(clientagent.SCRIPT_PATH, agent)
            r = subprocess.run(["sh", "-c", script.replace(clientagent.DIR + "/", self.t + "/agent/")],
                               env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]), capture_output=True, text=True, timeout=60)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, answer), r.stderr)
        os.remove(os.path.join(self.t, "agent/ca.pem"))         # (without a CA of its own only the address says whose it is)
        for url, answer in ((ours, "leaves"), ("https://control.else", "other https://control.else")):
            self.w("agent/conf", "URL=%s\nNAME=desk\n" % url)
            there = clientagent.leave_there("desk", ours, cert("a")).replace(clientagent.SCRIPT_PATH, agent)
            r = subprocess.run(["sh", "-c", there.replace(clientagent.DIR + "/", self.t + "/agent/")],
                               env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]), capture_output=True, text=True, timeout=60)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, answer), r.stderr)
        os.chmod(agent, 0o644)
        r = subprocess.run(["sh", "-c", script.replace(clientagent.DIR + "/", self.t + "/agent/")], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.strip(), "old")

    def leaves(self, **more):
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script.replace('[ "$(id -u)" = 0 ] || { echo "as root: sudo $0 leave" >&2; exit 2; }', ":"))
        return subprocess.run(["bash", path, "leave"], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], **more),
                              capture_output=True, text=True, timeout=60)

    def test_what_the_network_switched_on_goes_and_what_the_person_switched_on_stays(self):
        """Without the network's file the kill switch stays armed and, without the network's VPN, blocks everything."""
        for d in ("state", "agent", "sys/kiwi-killswitch"):
            os.makedirs(os.path.join(self.t, d), exist_ok=True)
        shutil.copytree(os.path.join(self.t, "agent"), os.path.join(self.t, "agent-was"))
        self.w("bin/sleep", "exit 0\n", 0o755)
        self.w("bin/systemctl", "exit 0\n", 0o755)
        # (as kiwi-killswitchd: it sees a moment later that the file is gone, and refuses until then on a locked computer)
        self.w("bin/kiwi-killswitch", """cd %s
if [ ! -e sys/kiwi-killswitch/network.json ] && [ -s net ]; then echo >> looks; [ "$(wc -l < looks)" -lt 4 ] || : > net; fi
case $1 in status) [ ! -s silent ] || { [ "$(cat silent)" = after ] && [ -e sys/kiwi-killswitch/network.json ]; } || exit 1
    cat armed net; if [ -s net ]; then echo 'vpn = wg-home'; else cat own; fi ;; disarm) [ ! -s net ] || exit 1; echo "armed = false" > armed ;; esac
""" % self.t, 0o755)
        off = "the network had switched it on"
        no = "the kill switch did not say"
        for locked, mode, armed, own, stays, words, *silent in (
                ("true", "full", "true", "", False, off), ("false", "full", "true", "", False, off),
                ("false", "network", "true", "", True, "stays on, as it was set here"), ("false", "own", "true", "wg-own", True, "own connection wg-own"),
                ("true", "full", "true", "wg-own", True, "own connection wg-own"),      # (it may have been on before the network came)
                ("true", "full", "false", "", False, ""), ("True", "network", "True", "", False, off),
                ("", None, "true", "", True, "it was turned on here"),                  # (the network's file lay there and was not in force)
                # (no answer is none: it may be the person's own, that restarts)
                ("false", "full", "true", "wg-own", True, no, "after"), ("false", "full", "true", "wg-own", True, no, "always")):
            with self.subTest(locked=locked, mode=mode, armed=armed, own=own):
                shutil.copytree(os.path.join(self.t, "agent-was"), os.path.join(self.t, "agent"), dirs_exist_ok=True)
                os.makedirs(os.path.join(self.t, "state"), exist_ok=True)
                self.w("state/killswitch.sum", "x")
                self.w("sys/kiwi-killswitch/network.json", "{}")
                self.w("looks", "\n" * 4 if silent else "")
                self.w("silent", "".join(silent))
                self.w("armed", "armed = %s\n" % armed)
                self.w("own", "vpn = %s\n" % own)
                self.w("net", "network = home\nnetwork_mode = %s\nnetwork_default = full\nnetwork_locked = %s\n" % (mode, locked) if mode else "")
                r = self.leaves()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertFalse(os.path.exists(os.path.join(self.t, "sys/kiwi-killswitch/network.json")))
                self.assertEqual(self.read("armed"), "armed = %s\n" % ("true" if stays else "false"))
                self.assertIn(words, r.stdout)
                self.assertEqual("the kill switch is" in r.stdout or "stays on" in r.stdout or no in r.stdout, bool(words))

    def test_leave_waits_for_a_run_under_way(self):
        """A report under way put the profile, the VPN connection and the kill switch's policy back after they had gone."""
        os.makedirs(os.path.join(self.t, "run"), exist_ok=True)
        self.w("bin/systemctl", 'echo "systemctl $*" >> %s/said\n' % self.t, 0o755)
        self.w("bin/flock", 'echo "flock $*" >> %s/said\n[ ! -e %s/busy ]\n' % (self.t, self.t), 0o755)
        self.w("busy", "")
        shutil.copytree(os.path.join(self.t, "agent"), os.path.join(self.t, "agent-was"))
        for busy in (False, True):          # (one that does not end within a minute is stopped, and leave goes on: the VPN may be gone)
            with self.subTest(busy=busy):
                shutil.copytree(os.path.join(self.t, "agent-was"), os.path.join(self.t, "agent"), dirs_exist_ok=True)
                self.w("said", "")
                if not busy:
                    os.remove(os.path.join(self.t, "busy"))
                else:
                    self.w("busy", "")
                self.assertEqual(self.leaves().returncode, 0)
                self.assertFalse(os.path.isdir(os.path.join(self.t, "agent")))
                said = self.read("said")
                self.assertEqual("stop -q kiwi-client-agent.service" in said, busy)
                self.assertLess(said.index("flock -w 60 9"), said.index("disable --now -q kiwi-client-agent.timer"))

    def test_leave_takes_what_only_restricts_and_keeps_every_way_in(self):
        """Backlog 649: a managed computer kept its locks after it left the network. Its logins and sudo stay, and it says so: whoever
        has no local password would be locked out without them."""
        self.managed_stubs()
        self.w("bin/dconf", 'echo "dconf $*" >> %s/said\n' % self.t, 0o755)
        self.w("bin/fagenrules", 'echo "fagenrules $*" >> %s/said\n' % self.t, 0o755)
        restricts = ("polkit-1/rules.d/49-kiwi-managed.rules", "polkit-1/rules.d/49-kiwi-kvm.rules", "fapolicyd/rules.d/05-kiwi-roles.rules",
                     "dconf/db/local.d/50-kiwi", "dconf/db/local.d/locks/50-kiwi")
        stays = ("sudoers.d/kiwi-network", "kanidm/unixd", "authselect/custom/kanidm/system-auth", "polkit-1/rules.d/50-own.rules",
                 "fapolicyd/rules.d/90-own.rules", "dconf/db/local.d/10-own")
        script = self.script.replace('[ "$(id -u)" = 0 ] || { echo "as root: sudo $0 leave" >&2; exit 2; }', ":")
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        shutil.copytree(os.path.join(self.t, "agent"), os.path.join(self.t, "agent-was"))
        for ours in (True, False):          # (fapolicyd switched on by the agent, or by somebody else: that one goes on)
            shutil.copytree(os.path.join(self.t, "agent-was"), os.path.join(self.t, "agent"), dirs_exist_ok=True)
            for f in restricts + stays:
                os.makedirs(os.path.dirname(os.path.join(self.t, "sys", f)), exist_ok=True)
                self.w("sys/" + f, "x\n")
            os.makedirs(os.path.join(self.t, "state"), exist_ok=True)
            self.w("said", "")
            if ours:
                self.w("state/fapolicyd.on", "")
            with open(path, "w") as f:
                f.write(script)
            r = subprocess.run(["bash", path, "leave"], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]),
                               capture_output=True, text=True, timeout=60)
            with self.subTest(ours=ours):
                self.assertEqual(r.returncode, 0, r.stderr)
                there = [f for f in restricts + stays if os.path.exists(os.path.join(self.t, "sys", f))]
                self.assertEqual(there, list(stays))
                said = self.read("said")
                self.assertEqual("disable --now -q fapolicyd" in said, ours)
                if ours:            # (stopped first: without these rules it would deny more, not less)
                    self.assertLess(said.index("disable --now -q fapolicyd"), said.index("fagenrules --load"))
                self.assertIn("dconf update", said)
                self.assertNotIn("authselect select", said)
                self.assertNotIn("kanidm-unixd", said)
                self.assertIn("logins with the network's accounts and its admins' sudo stay", r.stdout)

    def test_a_profile_not_signed_by_the_control_node_is_left(self):
        import hashlib
        self.w("profile.sign", desktop_keys.answer("profile", "desk", self.profile, "other"))
        self.answer("profile " + hashlib.sha256(self.profile).hexdigest())
        self.run_agent()
        self.assertEqual((self.read("anchors/kiwi-home.pem"), self.read("nm")), ("", ""))
        self.assertIn("not signed by the control node", self.read("logged"))

    def clevis_stub(self):
        """clevis on a disk /dev/vda3: `luks list` from a file of slots, bind adds slot 2, pass and
        unbind are written down."""
        self.w("slots", "1: sss {}\n")
        self.w("bin/cryptsetup", """case "$1" in
luksDump)
    if [ "$2" = --dump-json-metadata ]; then
        echo '{"keyslots":{},"tokens":{}}'
        [ ! -e %(t)s/full ] || head -c 12000 /dev/zero | tr '\\0' x
    else
        [ ! -e %(t)s/unreadable ] || exit 1
        echo "Metadata area: 16384 [bytes]"; printf 'Version: 2\\nKeyslots:\\n  0: luks2\\n'; sed 's/:.*/: luks2/; s/^/  /' %(t)s/slots
        echo Tokens:; sed 's/:.*//; s/^/\\tKeyslot:    /' %(t)s/slots; echo Digests:
    fi ;;
open) if [ "$4" = /dev/vda3 ]; then [ "$(cat)" != a-wrong-password ]; else [ ! -e %(t)s/no-proof ] && [ "$4" = 2 ] && [ "$(cat)" = the-old-key ]; fi ;;
*) exit 1 ;;
esac
""" % {"t": self.t}, 0o755)
        self.w("bin/clevis", 'echo "clevis $*" >> %(t)s/clevis\n'
               'case "$1 $2" in "encrypt sss") cat %(t)s/token ;; "luks list") cat %(t)s/slots ;;'
               ' "luks pass") [ ! -e %(t)s/opens ] || grep -qx "$6" %(t)s/opens || exit 1; echo the-old-key ;;'
               ' "luks bind") cat > %(t)s/bind-key; echo "2: sss {}" >> %(t)s/slots; if [ -e %(t)s/extra ]; then echo "3: sss {}" >> %(t)s/slots; fi ;;'
               ' "luks unbind") grep -v "^$6:" %(t)s/slots > %(t)s/slots.new; mv %(t)s/slots.new %(t)s/slots ;; esac\n' % {"t": self.t}, 0o755)
        fake_token.reader(self.t + "/bin", "cat %s/token" % self.t)
        self.w("token", fake_token.token(fake_token.ONE))
        self.w("bin/lsblk", "echo '/dev/vda3 crypto_LUKS'\n", 0o755)
        # the bind runs as root on a computer: here as whoever runs the tests (CI is no root)
        self.w("bin/id", '[ "$1" = -u ] && echo 0 || exec /usr/bin/id "$@"\n', 0o755)

    def with_unlock(self, policy):
        import base64
        import hashlib
        body = self.profile.decode().replace("ca ", "unlock %s\nca " % base64.b64encode(policy.encode()).decode(), 1).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())

    def test_a_disk_policy_waits_for_a_person_to_bind_it(self):
        self.clevis_stub()
        self.with_unlock('{"t":1,"pins":{"tang":[{"url":"http://192.168.2.30:7500"}]}}')
        self.run_agent()
        self.assertIn("192.168.2.30", self.read("state/unlock.json"))
        self.assertIn("sudo kiwi-client-agent bind", self.read("logged"))
        self.assertNotIn("luks bind", self.read("clevis"))                 # nothing bound without the person

    def test_a_debian_pc_gets_no_network_argument_for_its_kernel(self):
        """With ip= a laptop without a network waited for DHCP after its typed password too (lab, 29 Dec 2026)."""
        bind = self.script[self.script.index('if [ "${1:-}" = bind ]'):self.script.index('if [ "${1:-}" = update ]')]
        apt = bind[bind.index("command -v apt-get"):]
        self.assertIn("clevis-initramfs", apt)
        self.assertNotIn("GRUB_CMDLINE_LINUX", bind)
        os.makedirs(os.path.join(self.t, "grub.d"))
        self.w("grub.d/kiwi-clevis.cfg", 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ip=::::::dhcp"\n')         # one of before
        step = apt[apt.index("        if [ -e "):]
        step = step[:step.index("; fi\n") + 4]
        subprocess.run(["bash", "-euc", "update-grub() { echo again > %s/grub; }\n%s" % (self.t, step)], check=True)
        self.assertEqual((self.read("grub.d/kiwi-clevis.cfg"), self.read("grub")), ("", "again\n"))

    def test_the_luks_password_the_network_keeps_binds_the_rings(self):
        """install: disk_key: network (the default): the disk is bound to the rings with its LUKS password from the
        profile, nobody types anything; the password stays what it is."""
        import base64
        import hashlib
        self.clevis_stub()
        policy = '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.30:7500"}]}}'
        body = self.profile.decode().replace("ca ", "unlock %s\ndisk_password abcdefgh23456789\nca " % base64.b64encode(policy.encode()).decode(), 1).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        # (what a power cut right after it leaves: both notes are on the disk before the new initramfs is made, which takes its time)
        self.w("bin/sync", '#!/bin/sh\n[ "$*" != "-f %s/state" ] || cat %s/state/unlock.slot %s/state/unlock.sum > %s/synced\n' % ((self.t,) * 4), 0o755)
        self.w("bin/update-initramfs", '#!/bin/sh\ncp %s/synced %s/synced-first\n' % (self.t, self.t), 0o755)
        self.run_agent()
        self.assertEqual(self.read("synced-first"), "2\n%s\n" % hashlib.sha256(policy.encode()).hexdigest())
        self.assertLess(self.read("clevis").index("encrypt sss"), self.read("clevis").index("luks bind"))
        self.assertIn("luks bind -y -k - -d /dev/vda3 sss", self.read("clevis"))
        self.assertEqual(self.read("bind-key"), "abcdefgh23456789")
        self.assertEqual(self.read("state/unlock.slot").strip(), "2")
        self.assertIn("opens by the network's rings", self.read("logged"))
        self.assertNotIn("sudo kiwi-client-agent bind", self.read("logged"))  # nobody is asked to

    def cryptsetup_stub(self, *keys):
        """cryptsetup on /dev/vda3: the passphrases its disk takes, one a line in the file `keys`; `cryptsetup` says what ran."""
        self.w("keys", "".join(k + "\n" for k in keys))
        desktop_keys.encrypted_disk(self.w, self.t)

    def with_disk_password(self, key, own=False, retire="pabcdefgh2345678"):
        import hashlib
        self.w("agent/facts.sh", 'echo os Test\n[ -s %(t)s/state/disk.sum ] && echo "disk $(cut -c1-16 %(t)s/state/disk.sum)"\n' % {"t": self.t})
        body = self.profile.decode().replace("ca ", "disk_password %s\nca " % key, 1).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        if key == "new-password-45":
            private = ("f" * 64 + " " + ("own" if own else clientagent.disk_sum(key)) + " " + retire).encode()
            self.w("disk", private.decode())
            self.w("disk.sign", desktop_keys.answer("disk", "desk", private))
            self.w("new.sum", clientagent.disk_sum(key))
            self.w("retire", "retire " + hashlib.sha256(private).hexdigest() + "\n")

    def test_the_agent_retires_both_forms_of_the_network_password(self):
        self.clevis_stub()
        old, dotted = "pabcdefgh2345678", "h7kqd.m3xwp.4rtnc.bv9ue"
        self.cryptsetup_stub(old, dotted, "clevis-key")
        self.w("state/disk.key", dotted)
        self.with_disk_password("new-password-45", retire=old + " " + dotted)
        self.run_agent()
        self.assertEqual(sorted(self.read("keys").split()), ["clevis-key", "new-password-45"])

    def test_without_tang_the_networks_new_password_is_the_other_way_in(self):
        """A desktop whose LUKS password the network keeps, away from its Tang servers: the old password goes as it did."""
        self.clevis_stub()
        self.cryptsetup_stub("pabcdefgh2345678", "clevis-key")
        self.w("offline", "yes")
        self.w("state/disk.key", "pabcdefgh2345678")
        self.with_disk_password("new-password-45")
        self.run_agent()
        self.run_agent()
        self.assertEqual(sorted(self.read("keys").split()), ["clevis-key", "new-password-45"])

    def test_it_says_why_once_and_a_local_password_finishes_the_change(self):
        self.clevis_stub()
        old, own = "pabcdefgh2345678", " one of my own "
        self.cryptsetup_stub(old, "clevis-key", own)
        self.w("offline", "yes")
        self.w("state/disk.key", old)
        self.with_disk_password("new-password-45", own=True)
        self.run_agent()
        before = self.read("keys")
        self.assertIn(old, before)
        self.run_agent()
        self.assertEqual(self.read("keys"), before)
        self.assertNotIn("luksKillSlot", self.read("cryptsetup"))
        why = clientagent.DISK_RESULT["proof"]
        self.assertIn(why, self.run_agent("prove-disk", typed="wrong\n", rc=1))
        self.assertEqual(self.read("logged").count(why), 1)
        self.assertIn(clientagent.DISK_RESULT["done"], self.run_agent("prove-disk", typed=own + "\n"))
        self.assertNotIn(old, self.read("keys"))
        self.assertIn(own, self.read("keys"))
        for key in (old, own):
            for f in ("logged", "cryptsetup", "state/disk.old", "run/kiwi-client/status", "state/disk.result"):
                self.assertNotIn(key, self.read(f))

    def test_a_new_luks_password_is_given_to_the_disk_with_the_one_it_has(self):
        """New LUKS password, or a desktop under a removed one's name (17 Dec 2026): the agent adds the new one with the one
        its disk has, checks it, and takes the old one off once a report that names the new one was taken; its Clevis key
        stays."""
        self.clevis_stub()
        self.cryptsetup_stub("pabcdefgh2345678", "clevis-key")
        self.w("state/disk.key", "pabcdefgh2345678")
        self.with_disk_password("new-password-45")
        self.run_agent()
        self.assertEqual(sorted(self.read("keys").split()), ["clevis-key", "new-password-45"])
        self.assertEqual(self.read("state/disk.key"), "new-password-45")
        self.assertEqual(self.read("state/disk.sum").strip(), clientagent.disk_sum("new-password-45"))
        self.assertIn("its disk has its new LUKS password", self.read("logged"))
        self.assertFalse([f for f in os.listdir(os.path.join(self.t, "run")) if f.startswith("kiwi-disk.")])    # no copy left
        self.w("retire", "")
        ran = self.read("cryptsetup")
        self.run_agent()                                                    # the same again: nothing more is done
        self.assertEqual(self.read("cryptsetup"), ran)

    def test_the_sum_of_its_disk_password_is_known_before_its_report(self):
        """A new agent's first report said nothing of its disk, and the page took the network's new password for the one
        that opens it (kiwi2, 17 Dec 2026): the sum is made before the report, once; "unknown" when its password does not open it."""
        self.cryptsetup_stub("its-password-23")
        self.w("bin/lsblk", "echo '/dev/vda3 crypto_LUKS'\n", 0o755)
        self.w("state/disk.key", "its-password-23")
        self.answer("nothing new")
        self.run_agent()
        self.assertEqual(self.read("state/disk.sum").strip(), clientagent.disk_sum("its-password-23"))
        self.assertEqual(self.read("cryptsetup").count("open"), 1)
        self.run_agent()
        self.assertEqual(self.read("cryptsetup").count("open"), 1)          # asked once
        os.remove(os.path.join(self.t, "state", "disk.sum"))
        self.w("state/disk.key", "not-its-password")
        self.run_agent()
        self.assertEqual(self.read("state/disk.sum").strip(), "unknown")
        self.assertNotIn("disk", clientagent.parse("disk unknown\n"))

    def test_a_disk_that_does_not_take_the_new_password_keeps_the_old_one(self):
        self.clevis_stub()
        self.cryptsetup_stub("pabcdefgh2345678", "clevis-key")
        self.w("state/disk.key", "pabcdefgh2345678")
        self.w("add-fails", "")
        self.with_disk_password("new-password-45")
        self.run_agent()
        self.assertEqual(sorted(self.read("keys").split()), ["clevis-key", "pabcdefgh2345678"])
        self.assertEqual(self.read("state/disk.key"), "pabcdefgh2345678")            # tried again with the next report
        self.assertIn("did not take its new LUKS password: No space left", self.read("logged"))
        self.assertEqual(self.read("state/profile.sum"), "")                    # its profile is fetched again with the next report
        self.run_agent()
        self.assertEqual(self.read("logged").count("did not take"), 1)           # and said once
        self.assertEqual(self.read("cryptsetup").count("luksAddKey"), 2)
        os.remove(os.path.join(self.t, "add-fails"))                        # cut off after adding it: it has both
        self.w("keys", "pabcdefgh2345678\nnew-password-45\nclevis-key\n")
        self.run_agent()
        self.assertEqual(sorted(self.read("keys").split()), ["clevis-key", "new-password-45"])
        self.assertEqual(self.read("state/disk.key"), "new-password-45")
        # a disk that takes neither: both left, said
        self.cryptsetup_stub("someone-elses", "clevis-key")
        self.with_disk_password("third-password-67")
        self.run_agent()
        self.assertEqual(self.read("state/disk.key"), "new-password-45")
        self.assertIn("takes neither", self.read("logged"))

    def test_a_disk_waits_for_its_next_start_when_clevis_comes_with_it(self):
        """Bluefin: clevis is layered first and counts from the next start; the bind is not tried again
        before it, and then without anyone."""
        import base64
        import hashlib
        self.clevis_stub()
        real = self.read("bin/clevis")
        self.w("bin/clevis", 'echo "clevis $*" >> %s/clevis-tries\nexit 1\n' % self.t, 0o755)       # not there yet
        policy = '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.30:7500"}]}}'
        body = self.profile.decode().replace("ca ", "unlock %s\ndisk_password the-networks-key\nca " % base64.b64encode(policy.encode()).decode(), 1).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent()
        self.assertEqual(self.read("state/bind.boot").strip(), "boot-1")
        self.assertEqual(self.read("state/unlock.slot"), "")
        self.run_agent()                                                    # the same start: not tried again
        self.assertEqual(self.read("bind.log").count("bind"), 0)
        self.w("bin/clevis", real, 0o755)                                   # the next start: clevis is there
        self.w("boot_id", "boot-2\n")
        self.run_agent()
        self.assertEqual(self.read("state/unlock.slot").strip(), "2")
        self.assertEqual(self.read("bind-key"), "the-networks-key")

    def test_tang_servers_that_cannot_be_reached_hold_nothing_else(self):
        """Every report hung for over two minutes, and what comes after it never had its turn (a desktop, 19 Dec 2026)."""
        self.clevis_stub()
        real = self.read("bin/clevis")
        self.w("bin/clevis", 'echo "clevis $*" >> %s/clevis-tries\ncase "$*" in "luks pass"*) exec sleep 60 ;; esac\n' % self.t, 0o755)
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.sum", "an-older-policy\n")
        tries = lambda: self.read("clevis-tries").count("luks pass")           # noqa: E731
        with mock.patch.dict(os.environ, {"KIWI_CLEVIS_WAIT": "1"}):
            begun = time.monotonic()
            self.with_unlock('{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}')
            self.run_agent()
            self.assertLess(time.monotonic() - begun, 20)
            self.assertIn("its Tang servers do not open the disk now", self.read("logged"))
            self.assertEqual(tries(), 1)
            self.run_agent()                                                # the next minute: others have their turn
            self.assertEqual(tries(), 1)
            old = time.time() - 600
            os.utime(os.path.join(self.t, "state/unlock.tried"), (old, old))
            self.w("bin/clevis", real, 0o755)                               # they answer again: it is bound anew by itself
            self.run_agent()
        self.assertEqual(self.read("state/unlock.slot").strip(), "2")

    def test_two_new_slots_cannot_prove_which_one_is_ours(self):
        self.clevis_stub()
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.sum", "an-older-policy\n")
        self.with_unlock('{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}')
        self.w("extra", "")
        self.run_agent()
        self.assertNotIn("luks unbind", self.read("clevis"))
        self.assertEqual(self.read("state/unlock.slot"), "1\n")

    def test_ask_before_writing_the_header(self):
        self.clevis_stub()
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.sum", "an-older-policy\n")
        pins = [{"url": "http://one", "adv": {}}, {"url": "http://two", "adv": {}}]
        policy = unlock.tree_of(pins, 2, pins)
        self.w("token", fake_token.token(policy))
        real = self.read("bin/clevis")
        # The emergency key opens the whole token, but the required part fails.
        self.w("bin/clevis", '[ "$1" != decrypt ] || { [ "$(cat)" = "$(cat %s/token)" ]; exit; }\n' % self.t + real, 0o755)
        fails = self.read("bin/clevis")
        self.w("bin/timeout", '#!/bin/sh\n[ "$3" != decrypt ] || echo "$1" >> %s/waits\nexec /usr/bin/timeout "$@"\n' % self.t, 0o755)
        self.with_unlock(json.dumps(policy))
        for wait in ("", "7"):
            with mock.patch.dict(os.environ, KIWI_CLEVIS_WAIT=wait):
                self.run_agent()
            os.utime(self.t + "/state/unlock.tried", (1, 1))
        with self.subTest("both probes"):
            self.assertEqual(self.read("waits").split(), ["20", "20", "7", "7"])
        self.assertNotIn("luks bind", self.read("clevis"))
        self.assertNotIn("luks unbind", self.read("clevis"))
        self.assertEqual(self.read("state/unlock.slot"), "1\n")
        self.assertEqual(self.read("logged").count("new Clevis policy waits"), 1)
        self.w("bin/clevis", real, 0o755)
        self.run_agent()
        self.assertEqual(self.read("slots"), "2: sss {}\n")

        self.w("bin/clevis", fails, 0o755)
        self.with_unlock(json.dumps(dict(policy, another=True)))
        self.run_agent()
        self.assertEqual(self.read("logged").count("new Clevis policy waits"), 2)

    def test_a_replacement_must_fit_and_open_the_new_slot(self):
        self.clevis_stub()
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.sum", "an-older-policy\n")
        self.with_unlock('{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}')
        self.w("full", "")
        self.run_agent()
        self.assertNotIn("luks bind", self.read("clevis"))
        self.assertIn("does not fit the LUKS header.", self.read("logged"))
        os.unlink(self.t + "/full")
        self.w("no-proof", "")
        os.utime(self.t + "/state/unlock.tried", (1, 1))
        self.run_agent()
        self.assertIn("luks pass -d /dev/vda3 -s 2", self.read("clevis"))
        self.assertNotIn("luks unbind -d /dev/vda3 -s 1", self.read("clevis"))
        self.assertEqual(self.read("state/unlock.slot"), "1\n")
        self.assertEqual(self.read("slots"), "1: sss {}\n")

    def test_the_emergency_key_alone_moves_no_disk(self):
        """Two Tang servers required: Clevis gives the new slot's key also when only the emergency key of one answers. The part that needs both
        is asked alone (`clevis decrypt`), and the old binding goes only when it opens."""
        two = [{"url": u, "adv": {}} for u in ("http://192.168.2.30:7500", "http://192.168.2.31:7500")]
        policy = unlock.tree_of(two, 2, two)
        for opens, slot in (("exit 1", "1"), ("cat >/dev/null", "2")):
            with self.subTest(opens=opens):
                self.clevis_stub()
                self.w("token", fake_token.token(policy))
                # They stop answering after the check, when the new slot is on the disk.
                self.w("bin/clevis", '[ "$1" != decrypt ] || ! grep -q "^2:" %s/slots || { %s; exit; }\n' % (self.t, opens) + self.read("bin/clevis"), 0o755)
                self.w("state/unlock.slot", "1\n")
                self.w("state/unlock.sum", "an-older-policy\n")
                self.with_unlock(json.dumps(policy))
                if os.path.exists(self.t + "/state/unlock.tried"):
                    os.utime(self.t + "/state/unlock.tried", (1, 1))
                self.run_agent()
                self.assertIn("luks pass -d /dev/vda3 -s 2", self.read("clevis"))
                self.assertEqual((self.read("state/unlock.slot").strip(), self.read("slots")), (slot, slot + ": sss {}\n"))
                self.assertIn("The new binding did not open the disk from here. The old binding stays.", self.read("logged"))     # (the first time)

    def test_only_explicit_removal_unbinds_a_pc(self):
        import hashlib
        from kiwiserver import control
        self.clevis_stub()
        self.w("slots", "2: sss {}\n")
        self.script = self.script.replace("/dev/disk/by-uuid/", self.t + "/")
        self.w("abc", "")
        state = {"slot": "2\n", "sum": "older", "json": json.dumps(fake_token.ONE), "uuid": "abc"}
        for k, v in state.items():
            self.w("state/unlock." + k, v)
        block = {"install": {"disk_key": "own"}, "unlock": {"rings": ["infra"]}}
        fleet = FakeFleet({"desk": block})
        fleet.defaults = {}
        fleet.resolve_path = lambda path: os.path.join(self.t, path)
        c = mock.Mock(run=self.t, kiwi=["kiwi-server"], fleet_dir=self.t, fleet_path=self.t + "/fleet.yaml")

        def give(body):
            self.w("profile", body.decode())
            self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
            self.answer("profile " + hashlib.sha256(body).hexdigest())
            self.run_agent()

        with mock.patch.object(subprocess, "run", return_value=mock.Mock(returncode=1, stderr="offline")):
            unknown = control.Control._client_unlock(c, fleet, "desk")
        give(clientagent.profile(fleet, "desk", unlock=unknown, agent=clientagent.VERSION))
        self.run_agent()    # A pending retry also waits for a known policy.
        self.assertEqual(self.read("clevis"), "")
        self.assertEqual({k: self.read("state/unlock." + k) for k in state}, state)
        for line in (b"", b"unlock !!\n"):
            give(self.profile + line)
            self.assertEqual(self.read("state/unlock.slot"), "2\n")
        block["unlock"]["rings"] = []
        off = control.Control._client_unlock(c, fleet, "desk")
        self.assertIsNot(off, unknown)
        remove = clientagent.profile(fleet, "desk", unlock=off, agent=clientagent.VERSION)
        os.unlink(self.t + "/abc")
        give(remove)
        self.assertEqual({k: self.read("state/unlock." + k) for k in state}, state)
        self.w("abc", "")
        tool = self.read("bin/clevis")
        self.w("bin/clevis", "exit 1\n", 0o755)
        give(self.profile + b"unbind yes\n")
        self.assertEqual({k: self.read("state/unlock." + k) for k in state}, state)
        self.w("bin/clevis", tool, 0o755)
        # (shut off in the middle of its last new binding: the number it noted is the old one, which is gone; seen in the lab, 31 Dec 2026)
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.before", "1 \n")
        give(remove)
        self.assertIn("luks unbind -d " + self.t + "/abc -s 2", self.read("clevis"))
        self.assertFalse([n for n in os.listdir(self.t + "/state") if n in ("unlock.before", "unlock.json", "unlock.hold")])
        self.assertEqual(self.read("state/unlock.slot"), "")

    def test_shut_off_in_the_middle_of_a_new_binding(self):
        """Both bindings are on the disk, and with a header of 16 KB it takes no third; or the old one is gone and the number of the new one is not
        noted (both seen with the real Clevis, 31 Dec 2026). What opens the disk now stays, the new one first: the old Tang server may be
        what went away."""
        policy = '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}'
        now = hashlib.sha256(policy.encode()).hexdigest()
        for disk, noted, before, opens, left, slot, bound, made in (       # (its new one is slot 2 in each case)
                ("1 2", "1", "1", "2", "2", "2", now, False),              # the old Tang server is gone
                ("1 2", "1", "1", "1 2", "2", "2", now, False),
                ("1 2", "1", "1", "1", "1", "1", "older", True),           # not proven: it goes, and another one is tried
                ("1 2", "1", "1", "", "1 2", "1", "older", False),         # neither answers: both stay
                ("2", "1", "1", "", "2", "2", now, False),                 # the old one went, after the proof
                ("2", "2", "1", "", "2", "2", now, False),
                ("1 2", "1", "1 2", "1 2", "1 2", "1", now, False)):       # (2 was there before: a person's own)
            with self.subTest(disk=disk, noted=noted, before=before, opens=opens):
                self.clevis_stub()
                self.w("slots", "".join("%s: sss {}\n" % n for n in disk.split()))
                self.w("opens", opens.replace(" ", "\n") + "\n")
                self.w("clevis", "")
                self.w("state/unlock.slot", noted + "\n")
                self.w("state/unlock.sum", (now if noted == "2" or before == "1 2" else "older") + "\n")
                self.w("state/unlock.before", "%s \n%s\n" % (before, now))
                self.with_unlock(policy)
                if os.path.exists(self.t + "/state/profile.sum"):
                    os.unlink(self.t + "/state/profile.sum")
                self.run_agent()
                said = self.read("clevis")
                self.assertEqual((self.read("slots").replace(": sss {}\n", " ").strip(), self.read("state/unlock.slot").strip(),
                                  self.read("state/unlock.sum").strip()), (left, slot, bound), said)
                self.assertEqual("luks bind" in said, made)
                self.assertEqual(os.path.exists(self.t + "/state/unlock.before"), left == "1 2" and before == "1")
        # neither answered: asked again after five minutes, not with every report
        self.w("slots", "1: sss {}\n2: sss {}\n")
        self.w("state/unlock.before", "1 \n%s\n" % now)
        self.w("state/unlock.sum", now + "\n")        # (its settings were put back meanwhile)
        self.w("state/unlock.tried", "")
        self.w("opens", "2\n")
        self.w("clevis", "")
        self.run_agent()
        self.assertEqual(self.read("clevis"), "")
        os.utime(self.t + "/state/unlock.tried", (1, 1))
        self.run_agent()
        self.assertEqual((self.read("slots"), self.read("state/unlock.slot")), ("2: sss {}\n", "2\n"))

    def test_what_a_new_binding_leaves_when_clevis_fails_in_between(self):
        """The note of the slots from before stays until one binding is left: without it nobody knew the other one, and it kept its room."""
        policy = '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}'
        for fails, left, slot in (("luks list", "1 2", "1"), ("luks unbind", "1 2", "2")):
            with self.subTest(fails=fails):
                self.clevis_stub()
                tool = self.read("bin/clevis")
                self.w("bin/clevis", 'if [ "$1 $2" = "luks bind" ]; then : > %s/bound; elif [ "$1 $2" = "%s" ] && [ -e %s/bound ]; then exit 1; fi\n'
                       % (self.t, fails, self.t) + tool, 0o755)
                self.w("state/unlock.slot", "1\n")
                self.w("state/unlock.sum", "older\n")
                self.with_unlock(policy)
                if os.path.exists(self.t + "/state/profile.sum"):
                    os.unlink(self.t + "/state/profile.sum")
                self.run_agent()
                self.assertEqual((self.read("slots").replace(": sss {}\n", " ").strip(), self.read("state/unlock.slot").strip()), (left, slot))
                self.assertTrue(self.read("state/unlock.before"))
                os.unlink(self.t + "/bound")
                self.w("bin/clevis", tool, 0o755)
                self.w("clevis", "")
                self.run_agent()
                self.assertEqual(self.read("clevis"), "")          # (not with every report)
                os.utime(self.t + "/state/unlock.tried", (1, 1))
                self.run_agent()
                self.assertEqual((self.read("slots"), self.read("state/unlock.slot"), self.read("state/unlock.sum").strip()),
                                 ("2: sss {}\n", "2\n", hashlib.sha256(policy.encode()).hexdigest()))
                self.assertNotIn("luks bind", self.read("clevis"))
                self.assertFalse(os.path.exists(self.t + "/state/unlock.before"))

    def test_the_replaced_binding_stays_when_the_new_one_is_gone(self):
        """Its LUKS header was put back from a copy while the note was there: the old binding is the last one."""
        policy = '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}'
        self.clevis_stub()
        self.w("slots", "1: sss {}\n")
        self.w("state/unlock.slot", "2\n")
        self.w("state/unlock.sum", "%s\n" % hashlib.sha256(policy.encode()).hexdigest())
        self.w("state/unlock.before", "1 \n%s\n1\n" % hashlib.sha256(policy.encode()).hexdigest())
        tool = self.read("bin/clevis")
        self.w("bin/clevis", 'if [ "$1 $2" = "luks bind" ]; then exit 1; fi\n' + tool, 0o755)       # (and no new one can be made now)
        self.with_unlock(policy)
        self.run_agent()
        self.assertEqual((self.read("slots"), self.read("state/unlock.slot")), ("1: sss {}\n", "1\n"))
        self.assertFalse(os.path.exists(self.t + "/state/unlock.sum"))         # (known as the old one: it is bound anew when that can be done)

    def test_shut_off_right_after_the_disk_was_unbound(self):
        """The binding is gone, its notes are not: they were kept for ever, and the same policy given back was taken for bound."""
        policy = '{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}'
        notes = {"slot": "1\n", "sum": hashlib.sha256(policy.encode()).hexdigest() + "\n", "json": policy, "uuid": "abc\n"}

        def give(body):
            self.w("profile", body.decode())
            self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
            self.answer("profile " + hashlib.sha256(body).hexdigest())
            self.run_agent()
        for back in (False, True):
            with self.subTest(policy_given_back=back):
                self.clevis_stub()
                self.script = self.script.replace("/dev/disk/by-uuid/", self.t + "/")
                self.w("abc", "")
                self.w("slots", "")
                for k, v in notes.items():
                    self.w("state/unlock." + k, v)
                self.w("unreadable", "")        # (a header that cannot be read is no proof)
                give(self.profile + (b"unbind yes\n#1\n" if not back else b"unlock " + base64.b64encode(policy.encode()) + b"\n#1\n"))
                self.assertEqual({k: self.read("state/unlock." + k) for k in notes}, notes)
                os.unlink(self.t + "/unreadable")
                give(self.profile + (b"unbind yes\n" if not back else b"unlock " + base64.b64encode(policy.encode()) + b"\n"))
                self.assertEqual([self.read("state/unlock." + k) for k in ("slot", "sum", "uuid")], ["", "", ""])
                self.assertEqual(self.read("state/unlock.json"), policy if back else "")
                self.assertNotIn("luks unbind", self.read("clevis"))

    def test_a_disk_whose_tang_server_lost_its_key(self):
        """Its binding opens it no more. The LUKS password that the network keeps does, once the new policy's Tang servers answer for this
        computer: until then the disk is left as it is, and one whose password only its person knows waits."""
        real = None
        for kept, there, opens, slot in (("the-networks-key", "", True, "2"), ("the-networks-key", "exit 1", True, "1"),
                                         ("the-networks-key", "", False, "1"), (None, "", True, "1")):
            with self.subTest(kept=kept, there=there, opens=opens):
                self.clevis_stub()
                real = self.read("bin/clevis")
                self.w("bin/clevis", 'case "$*" in "luks pass"*"-s 1") exit 1 ;; decrypt) cat >/dev/null; %s ;; esac\n' % there + real, 0o755)
                tool = self.read("bin/cryptsetup")
                self.w("bin/cryptsetup", '[ "$1 $3" != "open --key-file" ] || { %s; exit; }\n' % ('grep -qx the-networks-key "$4"' if opens else "exit 2") + tool, 0o755)
                self.w("clevis", "")
                self.w("state/unlock.slot", "1\n")
                self.w("state/unlock.sum", "an-older-policy\n")
                if kept:
                    self.w("state/disk.key", kept)
                elif os.path.exists(self.t + "/state/disk.key"):
                    os.unlink(self.t + "/state/disk.key")
                self.with_unlock('{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}')
                if os.path.exists(self.t + "/state/unlock.tried"):
                    os.utime(self.t + "/state/unlock.tried", (1, 1))
                self.run_agent()
                self.assertEqual((self.read("state/unlock.slot").strip(), self.read("slots")), (slot, slot + ": sss {}\n"))
                self.assertEqual("luks bind" in self.read("clevis"), slot == "2")

    def test_a_bound_disk_follows_its_policy_without_a_passphrase(self):
        self.clevis_stub()
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.sum", "an-older-policy\n")
        self.with_unlock('{"t":1,"pins":{"tang":[{"url":"http://192.168.2.31:7500"}]}}')
        # (its new slot is on the disk before the slots from before are forgotten: a power cut brought the old number back. And while a profile
        # is applied, the one before does not count as applied)
        self.w("state/profile.sum", "an-older-profile\n")
        self.w("bin/sync", '#!/bin/sh\ncase "$*" in *unlock.slot) cd "%s/state"; echo "$(cat unlock.slot)" $(ls unlock.before profile.sum 2>/dev/null) >> ../synced ;; esac\n'
               % self.t, 0o755)
        self.run_agent()
        self.assertEqual(self.read("synced"), "2 unlock.before\n")
        said = self.read("clevis")
        self.assertIn("luks pass -d /dev/vda3 -s 1", said)
        self.assertIn("luks bind -y -k - -d /dev/vda3 sss", said)
        self.assertEqual(self.read("bind-key"), "the-old-key")             # the key from the binding it had
        self.assertIn("luks unbind -d /dev/vda3 -s 1 -f", said)
        self.assertEqual(self.read("state/unlock.slot").strip(), "2")
        # the policy taken away: the disk is unbound, its passphrase stays
        import hashlib
        body = self.profile + b"unbind yes\n"
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent()
        self.assertIn("luks unbind -d /dev/vda3 -s 2 -f", self.read("clevis"))
        self.assertEqual(self.read("state/unlock.slot"), "")

    SSSD_AUTH = (
        "auth        required                                     pam_env.so\n"
        "auth        sufficient                                   pam_unix.so {if not \"without-nullok\":nullok}\n"
        "auth        sufficient                                   pam_sss.so forward_pass\n"
        "auth        required                                     pam_deny.so\n"
        "account     required                                     pam_unix.so\n"
        "account     sufficient                                   pam_localuser.so\n"
        "account     [default=bad success=ok user_unknown=ignore] pam_sss.so\n"
        "account     required                                     pam_permit.so\n"
        "password    sufficient                                   pam_sss.so use_authtok\n"
        "session     optional                                     pam_sss.so\n")
    # as Fedora 45's authselect sssd profile has them: its with-tlog branch names sss first (lab, 7 Dec 2026)
    SSSD_NSS = ('passwd:     {if "with-tlog":sss }files altfiles {if not "with-tlog":sss }systemd\n'
                'group:      {if "with-tlog":sss }files altfiles {if not "with-tlog":sss }systemd {exclude if "with-group-merging"}\n'
                'netgroup:   files {if not "with-tlog":sss }\nsudoers:    files sss\n')

    def managed_stubs(self, current="sssd"):
        for d in ("kanidm", "authselect", "sudoers.d", "polkit-1/rules.d"):
            os.makedirs(os.path.join(self.t, "sys", d), exist_ok=True)
        self.w("auth-current", current + "\n")
        self.w("bin/kanidm_unixd", "exit 0\n", 0o755)
        self.w("bin/visudo", "exit 0\n", 0o755)
        self.w("bin/semodule", 'echo "semodule $*" >> %(t)s/said\ncase $1 in -l) cat %(t)s/modules 2>/dev/null ;;'
               ' -i) cp "$2" %(t)s/cil; basename "$2" .cil >> %(t)s/modules ;; esac\n' % {"t": self.t}, 0o755)
        self.w("modules", "kiwi-kanidm\n")
        self.w("bin/systemctl", 'echo "systemctl $*" >> %s/said\n' % self.t, 0o755)
        self.w("bin/authselect", (
            'echo "authselect $*" >> %(t)s/said\n'
            'case "$1" in current) cat %(t)s/auth-current ;;\n'
            '  create-profile) p=%(t)s/sys/authselect/custom/kanidm; mkdir -p $p; printf %%s "$SA" > $p/system-auth;'
            ' printf %%s "$SA" > $p/password-auth; printf %%s "$NS" > $p/nsswitch.conf ;;\n'
            '  select) echo custom/kanidm > %(t)s/auth-current ;;\n'
            '  apply-changes) : ;; esac\n') % {"t": self.t}, 0o755)

    def run_managed(self, apps="org.mozilla.firefox,org.libreoffice.LibreOffice", login="computers,staff", admins="admins"):
        import hashlib
        body = self.profile.decode().replace("network home", "network home\nkind managed\naccounts https://id.quince.home\n"
                                             f"login_groups {login}\nadmin_groups {admins}\nlock_software yes\n"
                                             "apps " + apps, 1).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        r = subprocess.run([path], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"], SA=self.SSSD_AUTH,
                                            NS=self.SSSD_NSS), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_managed_computer_logs_in_with_the_networks_accounts(self):
        self.managed_stubs()
        self.run_managed()
        self.assertEqual(self.read("sys/kanidm/config"), 'uri = "https://id.quince.home"\nca_path = "%s/sys/kanidm/ca.pem"\n' % self.t)
        unixd = self.read("sys/kanidm/unixd")
        self.assertIn("version = '2'\n", unixd)
        self.assertIn('uid_attr_map = "name"', unixd)
        self.assertIn('[kanidm]\npam_allowed_login_groups = ["computers", "staff"]\n', unixd)
        auth = self.read("sys/authselect/custom/kanidm/system-auth")
        self.assertIn("auth        sufficient                                   pam_kanidm.so ignore_unknown_user", auth)
        self.assertIn("account     sufficient                                   pam_kanidm.so ignore_unknown_user", auth)
        self.assertIn("session     optional                                     pam_kanidm.so", auth)
        self.assertNotIn("pam_sss", auth)
        self.assertIn("pam_unix.so", auth)                                   # the computer's own accounts still work
        # who may log in: pam_unix for the computer's own, pam_kanidm (its allowed groups) for the network's, and
        # nobody else (lab, 7 Dec 2026: pam_unix required refused every network account; pam_permit let in any)
        self.assertRegex(auth, r"account +sufficient +pam_unix\.so")
        self.assertRegex(auth, r"account +required +pam_deny\.so")
        self.assertNotIn("pam_permit", auth)
        # SELinux: logins may reach Kanidm's client (its socket belongs to an unconfined service)
        # and write to that socket, which has a type of its own: the login screen was refused without it (16 Dec 2026)
        self.assertEqual(self.read("cil"), clientagent.CIL)
        self.assertIn("(allow nsswitch_domain unconfined_service_t (unix_stream_socket (connectto)))\n", clientagent.CIL)
        self.assertIn("(allow nsswitch_domain kanidm_unixd_var_run_t (sock_file (", clientagent.CIL)
        self.assertIn("semodule -r kiwi-kanidm\n", self.read("said"))         # (an older agent's half rule goes)
        nss = self.read("sys/authselect/custom/kanidm/nsswitch.conf")
        self.assertIn('passwd:     {if "with-tlog":kanidm }files altfiles {if not "with-tlog":kanidm }systemd', nss)
        self.assertNotIn("sss", nss.replace("sudoers:    files sss", ""))   # every line in use asks Kanidm
        self.assertNotIn("sss", nss.split("netgroup:")[1].split("\n")[0])
        self.assertIn("authselect select custom/kanidm --force", self.read("said"))
        self.assertIn("enable -q --now kanidm-unixd.service kanidm-unixd-tasks.service", self.read("said"))
        self.assertEqual(self.read("sys/sudoers.d/kiwi-network"), "# kiwi-server: the network's admins on this computer "
                         "(its profile)\n%admins ALL=(ALL) ALL\n")
        # once more, nothing changed: authselect is not run again
        os.remove(os.path.join(self.t, "said"))
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_managed()
        self.assertNotIn("authselect select", self.read("said"))
        self.assertNotIn("apply-changes", self.read("said"))
        self.assertNotIn("semodule -i", self.read("said"))                  # in once: not again

    def test_its_logins_look_again_once_its_vpn_is_there(self):
        """The accounts' client starts before the VPN connection is made: restarted once, when the connection is new."""
        self.managed_stubs()
        self.run_managed()
        self.assertEqual(self.read("said").count("try-restart kanidm-unixd.service"), 1)
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_managed()                                                            # the same connection: left alone
        self.assertEqual(self.read("said").count("try-restart kanidm-unixd.service"), 1)

    def test_a_profile_an_older_agent_made_is_repaired(self):
        """Agents before 8 changed only the first sss of each line: the lines in use kept sss and the
        network's people were not found. The next profile repairs it."""
        self.managed_stubs(current="custom/kanidm")
        p = os.path.join(self.t, "sys", "authselect", "custom", "kanidm")
        os.makedirs(p, exist_ok=True)
        self.w("sys/authselect/custom/kanidm/nsswitch.conf",
               'passwd:     {if "with-tlog":kanidm }files altfiles {if not "with-tlog":sss }systemd\n')
        self.run_managed()
        self.assertEqual(self.read("sys/authselect/custom/kanidm/nsswitch.conf"),
                         'passwd:     {if "with-tlog":kanidm }files altfiles {if not "with-tlog":kanidm }systemd\n')
        self.assertIn("authselect apply-changes", self.read("said"))
        self.assertNotIn("authselect select", self.read("said"))

    def test_a_managed_computer_without_kanidm_layers_it_and_restarts_only_when_nobody_is_on(self):
        self.managed_stubs()
        os.remove(os.path.join(self.t, "bin", "kanidm_unixd"))
        self.w("bin/rpm-ostree", 'echo "rpm-ostree $*" >> %s/said\n' % self.t, 0o755)
        self.w("bin/loginctl", "echo '2 1000 anna seat0 tty2'\n", 0o755)
        self.run_managed()
        self.assertIn("rpm-ostree install -y --idempotent kanidm-unixd-clients", self.read("said"))
        self.assertNotIn("reboot", self.read("said"))                         # anna is logged in
        self.assertIn("from the next start", self.read("logged"))
        self.w("bin/loginctl", "echo 'c1 42 gdm seat0 tty1'\n", 0o755)
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_managed()
        self.assertIn("systemctl reboot", self.read("said"))                  # nobody but the login screen

    def test_an_app_that_did_not_install_is_tried_again(self):
        self.managed_stubs()
        self.w("bin/flatpak", 'echo "flatpak $*" >> %s/said\n[ "$1" = remote-add ]\n' % self.t, 0o755)      # Flathub does not answer
        self.run_managed()
        self.run_agent("apps")
        self.assertIn("org.mozilla.firefox did not install", self.read("logged"))
        self.assertTrue(self.read("state/apps.want"))
        self.assertEqual(self.read("said").count("--unit=kiwi-client-apps"), 1)
        self.run_agent()
        self.assertEqual(self.read("said").count("--unit=kiwi-client-apps"), 1)             # not every minute
        tried = os.path.join(self.t, "state", "apps.tried")
        long_ago = os.stat(tried).st_mtime - 660
        os.utime(tried, (long_ago, long_ago))
        self.run_agent()
        self.assertEqual(self.read("said").count("--unit=kiwi-client-apps"), 2)

    def test_a_managed_computer_gets_its_apps_and_only_admins_install(self):
        self.managed_stubs()
        self.w("bin/flatpak", 'echo "flatpak $*" >> %s/said\ncase "$1" in info) [ "$3" = org.mozilla.firefox ] ;; esac\n' % self.t, 0o755)
        self.run_managed()
        # in a job of their own, after everything else: a download kept the VPN and the logins waiting (17 Dec 2026)
        said, logged = self.read("said"), self.read("logged")
        self.assertNotIn("flatpak install", said)
        self.assertIn("its VPN connection kiwi-home is made", logged)
        self.assertEqual(said.strip().splitlines()[-1], "systemd-run --quiet --collect --unit=kiwi-client-apps %s/bin/kiwi-client-agent apps" % self.t)
        self.assertEqual(self.read("state/apps.want"), "org.mozilla.firefox,org.libreoffice.LibreOffice\n")
        self.run_agent("apps")
        said = self.read("said")
        self.assertIn("flatpak remote-add --system --if-not-exists flathub", said)
        self.assertIn("flatpak install --system -y --noninteractive flathub org.libreoffice.LibreOffice", said)
        self.assertNotIn("install --system -y --noninteractive flathub org.mozilla.firefox", said)     # there already
        self.assertEqual(self.read("state/apps"), "org.libreoffice.LibreOffice\n")                      # what this put here
        self.assertFalse(os.path.exists(os.path.join(self.t, "state", "apps.want")))                    # done: no more jobs
        n = said.count("kiwi-client-apps")
        self.run_agent()
        self.assertEqual(self.read("said").count("kiwi-client-apps"), n)
        # taken off the list: what this put here goes, what was there before (Firefox) stays
        self.w("bin/flatpak", 'echo "flatpak $*" >> %s/said\nexit 0\n' % self.t, 0o755)
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        self.run_managed(apps="")
        self.run_agent("apps")
        said = self.read("said")
        self.assertIn("flatpak uninstall --system -y --noninteractive org.libreoffice.LibreOffice", said)
        self.assertNotIn("uninstall --system -y --noninteractive org.mozilla.firefox", said)
        self.assertEqual(self.read("state/apps"), "")
        rules = self.read("sys/polkit-1/rules.d/49-kiwi-managed.rules")
        self.assertIn('!(subject.isInGroup("wheel") || subject.isInGroup("admins"))', rules)
        self.assertIn('"org.freedesktop.Flatpak."', rules)
        self.assertIn("return polkit.Result.NO;", rules)
        r = subprocess.run(["node", "--check", "-"], input=rules, text=True, capture_output=True) if shutil.which("node") else None
        if r is not None:
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_managed_computer_has_roles(self):
        """Backlog 186 (the owner, 17 Dec 2026): its people no terminal and no programs or scripts of their own, tech a
        terminal, their scripts and KVM, admins everything. fapolicyd's rules by group (supplementary groups count: tried
        on office-1), the read-only image (an overlay) watched, KVM by polkit; all of it gone with the profile's lock."""
        self.managed_stubs()
        os.makedirs(os.path.join(self.t, "sys", "fapolicyd"), exist_ok=True)
        self.w("sys/fapolicyd/fapolicyd.conf", "permissive = 0\nwatch_fs = ext4,xfs,tmpfs\n")
        self.w("bin/fapolicyd", "exit 0\n", 0o755)
        self.w("bin/fagenrules", 'echo "fagenrules $*" >> %s/said\n' % self.t, 0o755)
        self.w("bin/findmnt", "echo overlay\n", 0o755)
        self.w("bin/getent", 'case "$2" in computers) echo computers:x:2001: ;; staff) echo staff:x:2002: ;; tech) echo tech:x:2003: ;;'
               ' admins) echo admins:x:2004: ;; wheel) echo wheel:x:10: ;; *) exec /usr/bin/getent "$@" ;; esac\n', 0o755)
        self.w("bin/systemctl", 'echo "systemctl $*" >> %s/said\ncase "$*" in "is-active -q fapolicyd") exit 3 ;; esac\n' % self.t, 0o755)
        self.run_managed()
        rules = self.read("sys/fapolicyd/rules.d/05-kiwi-roles.rules").splitlines()
        self.assertEqual(rules[1], "allow perm=any uid=0 : all")
        self.assertEqual(rules[2:4], ["allow perm=any gid=10 : all", "allow perm=any gid=2004 : all"])        # wheel, admins
        self.assertIn("allow perm=any gid=2003 : ftype=text/x-shellscript", rules)                            # tech
        for gid in (2001, 2002):                                                                             # its people
            self.assertIn("deny_audit perm=any gid=%d : ftype=text/x-shellscript trust=0" % gid, rules)
        self.assertLess(rules.index("allow perm=any gid=2003 : ftype=text/x-shellscript"),
                        rules.index("deny_audit perm=any gid=2001 : ftype=text/x-shellscript trust=0"))        # tech are people too
        self.assertLess(rules.index("allow perm=any all : dir=/var/usrlocal/"), len(rules))                    # (the agent lives there)
        self.assertIn("allow perm=any all : dir=%s/sys/flatpak/" % self.t, rules)          # (/var/lib/flatpak, as the test has it)
        self.assertEqual(self.read("sys/fapolicyd/fapolicyd.conf").splitlines()[1], "watch_fs = ext4,xfs,tmpfs,overlay")
        said = self.read("said")
        self.assertIn("fagenrules", said)
        self.assertIn("systemctl enable -q fapolicyd", said)
        self.assertTrue(os.path.exists(os.path.join(self.t, "state", "fapolicyd.on")))
        # a group the accounts make later (tech, with 2.391.0): its rules from the next report on, the profile unchanged
        self.w("bin/getent", 'case "$2" in computers) echo computers:x:2001: ;; staff) echo staff:x:2002: ;; tech) echo tech:x:2003: ;;'
               ' admins) echo admins:x:2004: ;; wheel) echo wheel:x:10: ;; ops) echo ops:x:2009: ;; *) exec /usr/bin/getent "$@" ;; esac\n', 0o755)
        self.w("state/roles.in", self.read("state/roles.in").replace("admin_groups admins", "admin_groups admins,ops"))
        # fapolicyd runs now: the new rules are loaded in place, without a restart (agent 30: a restart denies for a moment)
        self.w("bin/systemctl", 'echo "systemctl $*" >> %s/said\n' % self.t, 0o755)
        self.w("bin/fapolicyd-cli", 'echo "fapolicyd-cli $*" >> %s/said\n' % self.t, 0o755)
        restarts = self.read("said").count("restart fapolicyd")
        self.run_agent()
        self.assertIn("allow perm=any gid=2009 : all", self.read("sys/fapolicyd/rules.d/05-kiwi-roles.rules").splitlines())
        self.assertIn("fapolicyd-cli --reload-rules", self.read("said"))
        self.assertEqual(self.read("said").count("restart fapolicyd"), restarts)
        n = self.read("said").count("fagenrules")
        self.run_agent()                                            # nothing new: not written again
        self.assertEqual(self.read("said").count("fagenrules"), n)
        kvm = self.read("sys/polkit-1/rules.d/49-kiwi-kvm.rules")
        self.assertIn('subject.isInGroup("tech")', kvm)
        self.assertIn('"org.libvirt.unix.manage"', kvm)
        self.assertIn("its roles hold", self.read("logged"))
        # the profile's lock off: the rules go, fapolicyd as before
        os.remove(os.path.join(self.t, "state", "profile.sum"))
        body = self.read("profile").replace("lock_software yes", "lock_software no")
        import hashlib
        self.w("profile", body)
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body.encode()))
        self.answer("profile " + hashlib.sha256(body.encode()).hexdigest())
        self.run_agent()
        self.assertFalse(os.path.exists(os.path.join(self.t, "sys", "fapolicyd", "rules.d", "05-kiwi-roles.rules")))
        self.assertFalse(os.path.exists(os.path.join(self.t, "sys", "polkit-1", "rules.d", "49-kiwi-kvm.rules")))
        self.assertIn("systemctl disable --now -q fapolicyd", self.read("said"))

    def test_a_managed_computers_desktop_is_set_and_locked(self):
        import base64
        self.managed_stubs()
        self.w("bin/dconf", 'echo "dconf $*" >> %s/said\n' % self.t, 0o755)
        keys, locks = clientagent.dconf_files({"desktop_settings": {"org/gnome/desktop/screensaver": {"lock-enabled": True}},
                                               "desktop_locks": ["org/gnome/desktop/screensaver/lock-enabled"]})
        self.profile = self.profile.decode().replace("network home", "network home\ndconf %s\ndconf_locks %s" % (
            base64.b64encode(keys.encode()).decode(), base64.b64encode(locks.encode()).decode()), 1).encode()
        self.run_managed()
        self.assertEqual(self.read("sys/dconf/profile/user"), "user-db:user\nsystem-db:local\n")
        self.assertIn("[org/gnome/desktop/screensaver]\nlock-enabled=true\n", self.read("sys/dconf/db/local.d/50-kiwi"))
        self.assertEqual(self.read("sys/dconf/db/local.d/locks/50-kiwi"), "/org/gnome/desktop/screensaver/lock-enabled\n")
        self.assertIn("dconf update", self.read("said"))

    def test_dconf_files_refuse_what_is_no_setting(self):
        self.assertIsNone(clientagent.dconf_files({}))
        for bad in ({"desktop_settings": {"org/gnome/x": {"a\nb": "1"}}}, {"desktop_settings": {"../etc": {"a": "1"}}},
                    {"desktop_locks": ["not a key"]}, {"desktop_settings": {"org/gnome/x": {"a": "1\n[evil]"}}}):
            with self.assertRaises(KiwiError):
                clientagent.dconf_files(bad)

    def test_the_agent_writes_the_kill_switchs_file_and_keeps_the_routing_itself(self):
        """kiwi-killswitch's network file version 2: it changes none of the masters' connections (agent 39; the agent's
        looks: tests/test_auto_connect.py)."""
        import base64
        import hashlib
        import json
        policy = {"version": 2, "network": "home", "modes": ["full", "network", "off"], "default": "network", "locked": False,
                  "masters": [{"name": "crumble", "vpn": "kiwi-home", "mesh": ["10.9.0.0/16"], "dns": ["10.9.0.1"], "domains": []}],
                  "prefer": "crumble", "gateways": []}
        body = self.profile.decode().replace("network home", "network home\nmaster a crumble 10.9.0.1 home\nkillswitch " +
                                              base64.b64encode(json.dumps(policy).encode()).decode(), 1).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        os.makedirs(os.path.join(self.t, "sys"), exist_ok=True)
        self.w("bin/kiwi-killswitchd", "exit 0\n", 0o755)
        self.w("bin/kiwi-killswitch", "echo 'version = 0.4.5'; echo 'network_mode = network'; echo 'network_gateway = '; echo 'vpn = '\n", 0o755)
        self.w("bin/systemctl", "exit 0\n", 0o755)
        self.run_agent()
        self.assertEqual(json.loads(self.read("sys/kiwi-killswitch/network.json")), policy)
        self.assertEqual(oct(os.stat(os.path.join(self.t, "sys", "kiwi-killswitch", "network.json")).st_mode & 0o777), "0o600")
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled ipv6.never-default no ipv6.routes  ipv6.routing-rules  wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertNotIn("ipv4.never-default no", nm)                      # the kill switch says network: never the Internet
        self.assertIn("connection up kiwi-home", nm)
        self.assertIn("AllowedIPs = 10.9.0.0/16, 0.0.0.0/0\n", self.read("imported"))

    def test_a_note_on_the_way_leaves_the_json_clean(self):
        import contextlib
        import io
        from kiwiserver import util
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            util.note("the control node answers at its LAN address (192.168.2.30)")
        self.assertEqual(out.getvalue(), "")                 # `client list --porcelain` is JSON only
        self.assertIn("at its LAN address", err.getvalue())

    def test_managed_of_reads_the_block(self):
        self.assertIsNone(clientagent.managed_of({}, "https://id.x"))
        self.assertEqual(clientagent.managed_of({"kind": "managed"}, "https://id.x"),
                         {"accounts": "https://id.x", "login": ["computers"], "admins": ["admins"], "tech": ["tech"], "apps": [],
                          "lock": True, "dconf": None})
        with self.assertRaisesRegex(KiwiError, "not a Flatpak app id"):
            clientagent.managed_of({"kind": "managed", "apps": ["firefox; rm -rf /"]}, "https://id.x")
        self.assertEqual(clientagent.managed_of({"kind": "managed", "login_groups": "staff"}, "https://id.x")["login"], ["staff"])
        with self.assertRaisesRegex(KiwiError, "needs the network's accounts"):
            clientagent.managed_of({"kind": "managed"}, None)
        with self.assertRaisesRegex(KiwiError, "not a plain group name"):
            clientagent.managed_of({"kind": "managed", "admin_groups": ["a b"]}, "https://id.x")

    def test_orders_update_and_profile_and_nothing_else(self):
        at = int(time.time())

        def order(oid, what, key="control", when=at):
            return "order %s %s - %d %s" % (oid, what, when, desktop_keys.by_control(clientagent.order_text("desk", oid, what, "-", when), key))
        self.w("bin/systemd-run", '#!/bin/bash\necho "systemd-run $*" >> %s/said\nwhile [[ $1 == --* ]]; do shift; done\n'
               'printf "%%s\\0" "$@" > %s/queued\n' % (self.t, self.t), 0o755)
        message = "upgrade failed".ljust(89, ".") + "é"
        self.w("bin/rpm-ostree", "#!/bin/sh\necho %sxxx >&2\nexit 7\n" % message, 0o755)
        self.answer(order("a1", "update"), order("a2", "reboot"), order("a3", "update", key="other"),
                    order("a4", "update", when=at - 3600), "order a5 update - %d" % at,
                    # a sum made with the public half, as a machine's orders are signed with its key: no signature here
                    "order a6 update - %d %s" % (at, machineagent.order_signature(KEY, "desk", "a6", "update", "-", at)))
        self.run_agent()
        said = self.read("said")
        self.assertIn("--unit=kiwi-order-a1", said)
        self.assertEqual(said.count("systemd-run"), 1)                                # a2, a3, a4: not run
        told = self.read("run/sent.1")                                                # the report after, at once
        self.assertNotIn("kiwi-done a1 ", told)
        self.assertIn("kiwi-done a2 2 not an order this agent takes: reboot", told)
        self.assertIn("kiwi-done a4 2 too old", told)
        self.assertNotIn("a3", told)
        for oid in ("a3", "a5", "a6"):
            self.assertIn("order %s is not signed by the control node" % oid, self.read("logged"))
        # systemd expands a doubled dollar in the arguments before running the unit
        cmd = [s.replace("$$", "$") for s in self.read("queued").split("\0")[:-1]]
        r = subprocess.run(cmd, cwd=self.t, env=dict(os.environ, LC_ALL="C", PATH=self.t + "/bin:" + os.environ["PATH"]), capture_output=True)
        self.assertEqual(r.returncode, 7)
        self.assertIn(message + " (journalctl", self.read("state/update-a1.done"))
        self.w("replay.report", "")
        self.run_agent()
        self.assertIn("kiwi-done a1 7 upgrade failed", self.read("run/sent.2"))
        os.remove(self.t + "/replay.report")
        self.run_agent()                                                              # an order runs once
        self.assertIn("kiwi-done a1 7 upgrade failed", self.read("run/sent.3"))
        self.assertFalse(os.path.exists(self.t + "/state/update-a1.done"))
        self.assertEqual(self.read("said").count("systemd-run"), 1)

    def test_a_restart_is_a_managed_desktops_and_tells_who_is_logged_in(self):
        at = int(time.time())
        self.w("bin/shutdown", "#!/bin/bash\necho \"shutdown $*\" >> %s/said\n" % self.t, 0o755)
        self.w("bin/runuser", "#!/bin/bash\necho \"runuser $*\" >> %s/said\n" % self.t, 0o755)

        def order(oid):
            return "order %s restart - %d %s" % (oid, at, desktop_keys.by_control(clientagent.order_text("desk", oid, "restart", "-", at)))

        def logged_in(text):
            self.w("bin/loginctl", "#!/bin/bash\ncase $1 in list-sessions) printf '%s' ;; show-session) case \"$2 $4\" in"
                   " '1 Class') echo greeter ;; '2 Class') echo user ;; '3 Class') echo user ;; '3 Seat') ;; *) echo seat0 ;; esac ;; esac\n" % text, 0o755)
        logged_in("1 42 gdm seat0\\n")                                                 # the login screen is nobody
        self.answer(order("r1"))
        self.run_agent()
        self.assertNotIn("shutdown", self.read("said") if os.path.exists(os.path.join(self.t, "said")) else "")
        self.assertIn("kiwi-done r1 2 only a managed desktop restarts from here", self.read("run/sent.1"))
        self.w("state/kind", "managed\n")
        self.answer(order("r2"))
        self.run_agent()
        self.assertIn("shutdown -r +1", self.read("said"))
        logged_in("1 42 gdm seat0\\n2 1001 mira seat0\\n3 1002 ssh-user\\n")             # (one over SSH has no seat)
        self.answer(order("r3"))
        self.run_agent()
        self.assertIn("shutdown -r +5", self.read("said"))
        last = max((f for f in os.listdir(os.path.join(self.t, "run")) if f.startswith("sent.")), key=lambda f: int(f.split(".")[1]))
        self.assertIn("kiwi-done r3 0 restarts in 5 minutes: mira is logged in", self.read("run/" + last))

    def test_the_disk_policy_from_the_rings_the_client_names(self):
        import json
        from kiwiserver import unlock as unlockmod
        lime = types.SimpleNamespace(name="lime", cfg={"network": {"dhcp": False, "address": "192.168.2.64/16"}})
        sorbet = types.SimpleNamespace(name="sorbet", cfg={"network": {"dhcp": True}})
        servers = {"home": (lime, 7500), "infra": (lime, 7501), "desk": (lime, 7502), "far": (sorbet, 7500)}
        facts = lambda server, ring, key: json.dumps({"ring": ring, "key": key})      # noqa: E731  (the PC's own key there)
        self.assertIsNone(clientagent.unlock_tree("desk", {}, servers, facts))
        tree = clientagent.unlock_tree("desk", {"unlock": {"rings": ["home", "infra"]}}, servers, facts)
        for extra in ({}, {"threshold": 2}, {"threshold": 3}, {"threshold": " 3 "}):
            with self.subTest(extra=extra):
                u = dict(extra, rings=["home", "home", "infra"])
                self.assertEqual(clientagent.unlock_tree("desk", {"unlock": u}, servers, facts), tree)
        both = {"t": 2, "pins": {"tang": [{"url": "http://192.168.2.64:7500", "adv": {"ring": "home", "key": "desk"}},
                                          {"url": "http://192.168.2.64:7501", "adv": {"ring": "infra", "key": "desk"}}]}}
        # both required: those, or its emergency key on any one of them (after Unlock disk only)
        self.assertEqual(tree, {"t": 1, "pins": {"sss": [both, {"t": 1, "pins": {"tang": [
            {"url": "http://192.168.2.64:7500", "adv": {"ring": "home", "key": "desk.now"}},
            {"url": "http://192.168.2.64:7501", "adv": {"ring": "infra", "key": "desk.now"}}]}}]}})
        tree = clientagent.unlock_tree("desk", {"unlock": {"rings": ["home", "infra"], "threshold": 1}}, servers, facts)
        self.assertEqual(tree["t"], 1)
        self.assertEqual([p["adv"]["key"] for p in tree["pins"]["tang"]], ["desk", "desk"])          # one is enough: no emergency key
        with self.assertRaisesRegex(KiwiError, "no static IP address on site"):
            clientagent.unlock_tree("desk", {"unlock": {"rings": ["far"]}}, servers, facts)
        self.assertEqual(clientagent.unlock_tree("desk", {"unlock": {"rings": ["far"], "via": {"far": "http://203.0.113.7:7600"}}},
                                                 servers, facts)["pins"]["tang"][0]["url"], "http://203.0.113.7:7600")
        # one on the master, without an address at home: at the master's public address, as for a machine at another site (16 Dec
        # 2026: the desktop's settings took it, and its disk was never bound)
        gate = types.SimpleNamespace(name="gate", cfg={"network": {"dhcp": True}}, modules=["vpn-server", "tang"],
                                     module_settings={"vpn-server": {"wg_host": "203.0.113.5"}})
        self.assertEqual(clientagent.unlock_tree("desk", {"unlock": {"rings": ["away"]}}, {"away": (gate, 7501)}, facts)
                         ["pins"]["tang"][0]["url"], "http://203.0.113.5:7501")
        with self.assertRaisesRegex(KiwiError, "runs the Tang server nope"):
            clientagent.unlock_tree("desk", {"unlock": {"rings": ["nope"]}}, servers, facts)
        self.assertTrue(unlockmod.OperatorRing)

    def test_the_profile_says_split_or_full_from_the_config(self):
        import base64
        tmp = self.enterContext(tempfile.TemporaryDirectory())

        class F(FakeFleet):
            defaults = {"domain": "home"}

            def resolve_path(self, rel):
                return os.path.join(tmp, rel)
        f = F({"desk": {}})
        os.makedirs(os.path.join(tmp, "secrets", "ca"))
        os.makedirs(os.path.join(tmp, "secrets", "devices"))
        with open(os.path.join(tmp, "secrets", "ca", "kiwiCA.pem"), "w") as fh:
            fh.write(self.ca)
        body = clientagent.profile(f, "desk").decode()
        self.assertIn("connection kiwi-home\n", body)
        self.assertNotIn("vpn ", body)                                                # no place on the VPN: the CA only
        with open(os.path.join(tmp, "secrets", "devices", "desk.conf"), "w") as fh:
            fh.write(self.conf)
        body = clientagent.profile(f, "desk", linked=["kiwi"]).decode()
        self.assertIn("vpn_mode split\nsearch ~home,~kiwi\n", body)
        self.assertEqual(base64.b64decode(body.split("\nvpn ")[1].split("\n")[0]).decode(), self.conf)
        with open(os.path.join(tmp, "secrets", "devices", "desk.conf"), "w") as fh:
            fh.write(self.conf.replace("10.9.0.0/16", "0.0.0.0/0, ::/0"))
        self.assertIn("vpn_mode full", clientagent.profile(f, "desk").decode())


class TestClientAgent(unittest.TestCase):
    def setUp(self):
        self.t = self.enterContext(tempfile.TemporaryDirectory())
        for d in ("agent", "bin", "run"):
            os.makedirs(os.path.join(self.t, d))

        def w(p, text, mode=0o644):
            with open(os.path.join(self.t, p), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.t, p), mode)
        w("agent/conf", "URL=https://control.test\nNAME=pentest-1\n")
        w("agent/answers.pub", KEY, 0o600)
        w("agent/sign.pem", desktop_keys.pair()[0], 0o600)
        w("agent/salt", "the-salt\n")
        w("agent/ca.pem", "")
        w("agent/facts.sh", clientagent.FACTS % {"version": clientagent.VERSION})
        # curl: keeps the headers and the body it was given, says 200
        w("control.pem", desktop_keys.pair("control")[0], 0o600)
        w("bin/curl", "#!/bin/bash\n" + desktop_keys.REPLY.replace("T/", self.t + "/") + (
            'b=; u=report; : > %(t)s/run/head\nwhile [ $# -gt 0 ]; do case $1 in -H) echo "$2" >> %(t)s/run/head; shift ;;'
            ' -D) h=$2; shift ;; -o) o=$2; shift ;; --data-binary) b=${2#@}; shift ;; esac; shift; done\n'
            'cp "$b" %(t)s/run/sent; printf 200\n' % {"t": self.t}), 0o755)
        w("bin/logger", "#!/bin/bash\necho \"$*\" >> %s/run/logged\n" % self.t, 0o755)
        w("bin/flock", "#!/bin/bash\nexit 0\n", 0o755)
        self.script = ((clientagent.SCRIPT % {"dir": self.t + "/agent", "version": clientagent.VERSION, "cil": clientagent.CIL})
                       .replace("/run/kiwi-client", self.t + "/run/kiwi-client").replace("/var/lib/kiwi-client", self.t + "/state"))

    def run_agent(self):
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        r = subprocess.run([path], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.t, "run", "head")) as f:
            head = dict(line.rstrip("\n").split(": ", 1) for line in f if ": " in line)
        with open(os.path.join(self.t, "run", "sent"), "rb") as f:
            return head, f.read()

    def test_with_two_masters_it_says_which_master_carries_its_internet(self):
        """`exit a|b` and where that connection asks its master (`exit_via`). Which master its first connection goes to
        follows its group's exit, so only the address names the master."""
        st = os.path.join(self.t, "st")
        os.makedirs(st)
        for k, v in (("vpn-b.sum", "x"), ("vpn.mode", "full"), ("vpn.name", "kiwi-home")):
            with open(os.path.join(st, k), "w") as f:
                f.write(v + "\n")
        with open(os.path.join(self.t, "bin", "nmcli"), "w") as f:       # each connection's DNS servers: its master first
            f.write('#!/bin/sh\ncase "$*" in "-g ipv4.dns connection show kiwi-home-b") echo "10.8.0.1, 10.8.0.9" ;;'
                    ' "-g ipv4.dns connection show kiwi-home") echo 10.9.0.2 ;; esac\n')
        os.chmod(os.path.join(self.t, "bin", "nmcli"), 0o755)
        facts = (clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", st)

        def said():
            r = subprocess.run(["bash", "-c", facts], env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]),
                               capture_output=True, text=True, timeout=60)
            got = clientagent.parse(r.stdout)
            return got.get("exit"), got.get("exit_via")
        self.assertEqual(said(), ("a", "10.9.0.2"))
        with open(os.path.join(st, "exit"), "w") as f:
            f.write("b\n")
        self.assertEqual(said(), ("b", "10.8.0.1"))
        self.assertNotIn("exit_via", clientagent.parse("exit a\nexit_via 10.9.0.1; rm -rf /\n"))     # an address, nothing else

    def test_it_reports_signed_with_its_own_key(self):
        head, body = self.run_agent()
        self.assertEqual(head["X-Kiwi-Client"], "pentest-1")
        public, held = desktop_keys.pair()[1], clientagent.held_sum(KEY)

        def check(public=public, what="report", name="pentest-1", held=held, body=body):
            return clientagent.check(public, what, name, head["X-Kiwi-Time"], held, head["X-Kiwi-Sign"], body)
        self.assertEqual(head["X-Kiwi-Answers"], held)
        self.assertIsNone(check())
        for other in ({"public": desktop_keys.pair("other")[1]}, {"public": ""}, {"what": "profile"}, {"name": "pentest-2"},
                      {"held": "0" * 16}, {"body": body + b"x"}, {"body": None}):
            self.assertEqual(check(**other), "the signature is not this client's", other)
        with open(os.path.join(self.t, "run", "logged")) as f:
            self.assertIn("report to https://control.test: 200", f.read())    # said once, when it changes
        facts = clientagent.parse(body.decode())
        self.assertEqual(facts["agent"], str(clientagent.VERSION))
        self.assertTrue(facts.get("os") and facts.get("kernel"))
        self.assertIsInstance(facts.get("uptime"), int)
        self.assertIn("crypt", facts)
        self.assertNotIn(KEY, body.decode())

    def test_with_two_masters_it_says_which_one_carries_its_internet(self):
        """docs/design/two-masters.md: everything through the VPN, two masters: its report says which master carries
        its Internet now (a: the first, b: the second), for the page and the app; without a second master, nothing."""
        st = os.path.join(self.t, "state")
        os.makedirs(st)
        path = os.path.join(self.t, "agent", "facts.sh")
        with open(path, "w") as f:
            f.write((clientagent.FACTS % {"version": clientagent.VERSION}).replace("/var/lib/kiwi-client", st))

        def said(**files):
            for name, text in files.items():
                with open(os.path.join(st, name.replace("_", ".")), "w") as f:
                    f.write(text)
            r = subprocess.run(["bash", path], env=dict(os.environ, d=os.path.join(self.t, "agent")), capture_output=True,
                               text=True, timeout=60)
            return clientagent.parse(r.stdout).get("exit")
        self.assertIsNone(said())                                       # one master
        self.assertEqual(said(vpn_mode="full\n", **{"vpn-b_sum": "x\n"}), "a")
        self.assertEqual(said(exit="b\n"), "b")
        self.assertIsNone(said(exit="none\n"))                          # only the network through the VPN: no master carries it
        self.assertEqual(clientagent.parse("exit c\nexit a\n").get("exit"), "a")      # nothing else is taken

    def test_a_request_is_checked_before_its_signature_is(self):
        when, body = int(time.time()), b"facts\n"
        public, pem = desktop_keys.pair()[1], os.path.join(self.t, "agent", "sign.pem")

        def check(when, body, sign=None):
            sign = sign or desktop_keys.headers(pem, "report", "pentest-1", when, KEY, body)["X-Kiwi-Sign"]
            return clientagent.check(public, "report", "pentest-1", when, clientagent.held_sum(KEY), sign, body)
        self.assertIsNone(check(when, body))
        self.assertIn("apart", check(when - 3600, body))
        self.assertEqual(check(when, b"x" * (clientagent.LIMIT + 1)), "too big")
        for bad in ("0" * 64, "not base64 at all", machineagent.signature(KEY, "pentest-1", when, "", body)):
            self.assertEqual(check(when, body, bad), "the signature is not this client's")

    def test_only_a_p256_public_key_is_a_signing_key(self):
        import base64
        public = desktop_keys.pair()[1]
        self.assertEqual(clientagent.public_key(public.encode() + b"\n"), public)
        other = base64.b64encode(desktop_keys.openssl("pkey", "-pubout", "-outform", "DER", data=desktop_keys.openssl("genpkey", "-algorithm", "ed25519")))
        for text in ("", "hello", public[:-8], public + public, other, base64.b64encode(b"\0" * 91), b"\xff\xfe"):
            self.assertIsNone(clientagent.public_key(text), text)

    def test_the_box_is_a_salted_sum_of_the_boards_id(self):
        """The same board gives the same sum in this network and another in the next: the sum alone
        tells nothing about the hardware outside the network."""
        uuid = "4c4c4544-0042-3510-8051-b4c04f4e3232"

        def box(salt):
            r = subprocess.run(["bash", "-c", "printf '%s\\n%s' \"$1\" \"$2\" | sha256sum | cut -c1-16", "-", salt, uuid],
                               capture_output=True, text=True)
            return r.stdout.strip()
        self.assertEqual(len(box("a")), 16)
        self.assertNotEqual(box("a"), box("b"))
        self.assertIn('box $(printf', clientagent.FACTS % {"version": 1})

    def test_the_install_script_carries_everything_but_the_key(self):
        f = FakeFleet({"pentest-1": {}})
        s = clientagent.install_script(f, "pentest-1", "https://control.papaya.home", "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----")
        self.assertIn('URL=https://control.papaya.home\nNAME=pentest-1\nAT=""\n', s)            # (no control node here)
        self.assertIn(clientagent.salt(f), s)
        self.assertIn("-----END CERTIFICATE-----\nKIWI_EOF", s)
        self.assertNotIn(KEY, s)            # what an enrolment brings comes on stdin
        self.assertIn("key=$(cat)", s)
        for text in (s, clientagent.SCRIPT % {"dir": "/etc/kiwi-client", "version": 1, "cil": clientagent.CIL}, clientagent.FACTS % {"version": 1}):
            r = subprocess.run(["bash", "-n"], input=text, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        with self.assertRaisesRegex(KiwiError, "no control node"):
            clientagent.install_script(f, "pentest-1", None, "ca")

    def test_the_join_script_carries_the_key_and_the_command_the_ca(self):
        f = FakeFleet({"kali": {}})
        s = clientagent.join_script(f, "kali", "https://control.papaya.home", "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----", "0ne")
        self.assertIn("key='0ne %s'\n" % KEY, s)
        f.pins = lambda: {}
        with self.assertRaisesRegex(KiwiError, "no key for its answers"):
            clientagent.join_script(f, "kali", "https://control.papaya.home", "ca", "0ne")
        self.assertNotIn("key=$(cat)", s)
        self.assertEqual(subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True).returncode, 0)
        c = clientagent.join_command("https://control.papaya.home", "abc_DEF-123", "QUJD")
        self.assertIn('echo QUJD | base64 -d > "$c"; s=$(curl -sS --fail-with-body --cacert "$c" '
                      'https://control.papaya.home/api/client/join/abc_DEF-123); r=$?; rm -f "$c"', c)
        # run for real against stand-ins: the script goes to sudo sh; a spent code fails and says why
        t = self.enterContext(tempfile.TemporaryDirectory())
        for name, body in (("curl", 'case "$*" in *spent*) echo "kiwi-server: used up"; exit 22 ;; esac; echo "echo ran-the-script"\n'),
                           ("sudo", '"$@"\n')):
            with open(os.path.join(t, name), "w") as f:
                f.write("#!/bin/bash\n" + body)
            os.chmod(os.path.join(t, name), 0o755)
        env = dict(os.environ, PATH=t + ":" + os.environ["PATH"])
        r = subprocess.run(["bash", "-c", c], env=env, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "ran-the-script"))
        spent = clientagent.join_command("https://control.papaya.home", "spent", "QUJD")
        r = subprocess.run(["bash", "-c", spent], env=env, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout, r.stderr.strip()), (1, "", "kiwi-server: used up"))

    def test_the_join_link_carries_the_cas_sum(self):
        import hashlib
        link = clientagent.join_link("https://control.papaya.home", "abcdefghijklmnop", CA_TEXT)
        self.assertEqual(link, "https://control.papaya.home/api/client/join/abcdefghijklmnop#ca=" + hashlib.sha256(CA_TEXT.encode()).hexdigest())

    def test_the_fleet_names_its_clients(self):
        self.assertEqual(clientagent.names(FakeFleet({"pentest-1": None, "desk": {"group": "admins"}})),
                         {"pentest-1": {}, "desk": {"group": "admins"}})
        with self.assertRaisesRegex(KiwiError, "not a plain name"):
            clientagent.names(FakeFleet({"Pentest_1": {}}))
        with self.assertRaisesRegex(KiwiError, "a machine of the network"):
            clientagent.names(FakeFleet({"lime": {}}, hosts=["lime"]))
        self.assertEqual(clientagent.names(FakeFleet(None)), {})

    def test_rows_say_whether_a_client_is_on_and_on_which_box(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        clientagent.keep(folder, "desk", b"box abc\nos Bluefin\nvpn wg0 10.9.0.40/32\n")
        old = os.path.join(folder, "clients", "desk.txt")
        rows = clientagent.rows(folder, ["desk", "laptop"], boxes={"abc": "lemonaide"}, now=os.path.getmtime(old) + 10)
        self.assertEqual([(r["name"], r["state"], r["box_of"]) for r in rows], [("desk", "on", "lemonaide"), ("laptop", "never", None)])
        self.assertEqual(rows[0]["facts"]["vpn"], [{"link": "wg0", "address": "10.9.0.40/32"}])
        later = clientagent.rows(folder, ["desk"], now=os.path.getmtime(old) + clientagent.FRESH + 1)
        self.assertEqual(later[0]["state"], "away")
        self.assertEqual(oct(os.stat(old).st_mode & 0o777), "0o600")
        # whether a time server keeps its clock right (agent 21); an older agent says nothing
        self.assertIsNone(clientagent.clock_words(rows[0]))
        clientagent.keep(folder, "desk", b"os Bluefin\nclock no\n")
        row = clientagent.rows(folder, ["desk"], now=os.path.getmtime(old) + 10)[0]
        self.assertEqual(clientagent.clock_words(row), ("Clock not synchronised", "warn"))
        self.assertIsNone(clientagent.clock_words(dict(row, state="away")))
        self.assertEqual([clientagent.clock_words({"clock_off": n})[0] for n in (-400, 3 * 3600, 10 * 86400)],
                         ["Clock 6 minutes behind", "Clock 3 hours ahead", "Clock 10 days ahead"])


class TestDiskPolicyIsSteady(unittest.TestCase):
    def test_a_pc_whose_policy_is_unknown_gets_the_rest_of_its_profile(self):
        """An agent before 75 too: held back, it would get no newer agent, no VPN change and no kill switch until the policy is known, which
        may take until a person corrects the settings. (Agent 75 keeps its binding without the line: test_only_explicit_removal_unbinds_a_pc.)"""
        from kiwiserver import control
        fleet = FakeFleet({"desk": {"unlock": {"rings": ["infra"]}}})
        fleet.defaults, fleet.dir = {}, "."
        fleet.resolve_path = lambda path: path
        c = mock.Mock(fleet_dir=fleet.dir)
        c._read_once.side_effect = lambda name, make, **kw: make()
        with mock.patch("kiwiserver.config.Fleet.load", return_value=fleet), mock.patch("kiwiserver.federation.partners", return_value={}), \
                mock.patch.object(machineagent, "url", return_value=""), mock.patch.object(machineagent, "addresses", return_value=[]):
            for agent in ("74", "75"):
                c._desk_facts.return_value = {"agent": agent}
                got = []
                for policy in ({"t": 1, "pins": {}}, None):         # (and the one for away from home is not known either)
                    c._client_unlock.side_effect = lambda fleet, name, away=False: None if away else policy
                    got.append(control.Control._client_profile(c, "desk")[0].decode().splitlines())
                self.assertEqual([x for x in got[0] if not x.startswith("unlock ")], got[1])
                self.assertEqual(len(got[0]), len(got[1]) + 1)
                self.assertFalse([x for x in got[1] if x.startswith("unbind")])
                self.assertIn("agent_version %d" % clientagent.VERSION, got[1])

    def test_a_ring_that_signs_anew_does_not_change_the_policy(self):
        """A ring signs its advertisement anew each time (ECDSA): the policy served stays the one kept while the
        rings and their keys are the same (lab, 7 Dec 2026: a desktop bound its disk anew every five minutes)."""
        import json
        import tempfile
        from unittest import mock
        from kiwiserver import control as controlmod
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d)

        def policy(sig, payload="keys-1"):
            return {"t": 1, "pins": {"tang": [{"url": "http://10.79.0.21:7500", "adv": {"payload": payload, "signatures": [{"signature": sig}]}}]}}
        c = mock.Mock()
        c.run, c.fleet_path, c.fleet_dir, c.kiwi = d, os.path.join(d, "fleet.yaml"), d, ["kiwi-server"]
        fleet = mock.Mock()
        answers = []

        def run(*_a, **_k):
            return mock.Mock(returncode=0, stdout=json.dumps(answers.pop(0)), stderr="")
        with mock.patch.object(controlmod.subprocess, "run", run), \
                mock.patch("kiwiserver.clientagent.names", lambda f: {"desk": {"unlock": {"rings": ["infra"]}}}):
            answers.append(policy("sig-a"))
            first = controlmod.Control._client_unlock(c, fleet, "desk")
            answers.append(policy("sig-b"))                          # the same keys, signed anew
            self.assertEqual(controlmod.Control._client_unlock(c, fleet, "desk"), first)
            answers.append(policy("sig-c", payload="keys-2"))       # the ring has new keys: the new policy
            self.assertEqual(controlmod.Control._client_unlock(c, fleet, "desk"), policy("sig-c", payload="keys-2"))
        with mock.patch.object(controlmod.subprocess, "run", side_effect=subprocess.TimeoutExpired("policy", 120)), \
                mock.patch("kiwiserver.clientagent.names", lambda f: {"desk": {"unlock": {"rings": ["infra"]}}}):
            self.assertEqual(controlmod.Control._client_unlock(c, fleet, "desk"), policy("sig-c", payload="keys-2"))


class TestReportText(unittest.TestCase):
    def test_a_report_brings_no_control_characters(self):
        """What a desktop says is printed as it came (kiwi-server desktop list): an escape sequence in it reached the
        admin's terminal."""
        got = clientagent.parse("os Fedora\x1b]0;owned\x07 43\nhostname desk\x1b[2J\nvpn wg0\x1b[1m 10.9.1.9\x9b\n")
        self.assertEqual((got["os"], got["hostname"]), ("Fedora]0;owned 43", "desk[2J"))
        self.assertEqual(got["vpn"], [{"link": "wg0[1m", "address": "10.9.1.9"}])
        self.assertEqual(clientagent.parse("os Fedora Linux 43 (Silverblue) ünd\n")["os"], "Fedora Linux 43 (Silverblue) ünd")


if __name__ == "__main__":
    unittest.main()
