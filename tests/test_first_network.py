"""Follow docs/first-network.md. A warning after the step that needed it is too late."""
from pathlib import Path
import re
import shlex
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from kiwiserver import addflow, cli, setup  # noqa: E402


def guide(name="first-network"):
    return " ".join((ROOT / "docs" / (name + ".md")).read_text().replace("*", "").split())


def section(title):
    return guide().split("## " + title, 1)[1].split("## ", 1)[0]


class FirstNetwork(unittest.TestCase):
    def mentions(self, text, *words):
        for word in words:
            with self.subTest(word=word):
                self.assertIn(word, text)

    def in_order(self, text, *steps):
        for step in steps:
            before, found, text = text.partition(step)
            self.assertTrue(found, "missing or out of order: " + step)

    def test_requirements(self):
        needs = section("Requirements")
        self.mentions(needs, "Debian", "TCP 22 ", "TCP 2222", "UDP 51820", "WireGuard", "uCore", "CoreOS", "TPM 2.0",
                      "writable", "HTTPS", "space", "network password", "LUKS password", "offsite login")
        self.mentions(guide("getting-started"), "TPM 2.0", "4 GB at first boot")
        self.assertNotIn("backs up to an outside provider every night", guide())

    def test_starter(self):
        start = section("Choose where you start")
        self.in_order(start, "kiwi-starter.iso", "getting-started-reference.md#the-starter-stick", "http://kiwi.local",
                      "ERASE", "PLAIN", "secrets", "https://kiwi.local", "fingerprint", "setup code")
        self.mentions(start, "Erase this disk and install", "several disks", "Internet", "downloads")
        self.mentions(section("When something does not work"), "16 GB", "removable", "Linux", "reboot", "http://", "https://")

    def test_linux_start(self):
        start = section("Choose where you start")
        self.mentions(start, "install.md", "New network", "Start a new network…", "ssh-keygen", "age-keygen", "kiwi-server doctor",
                      "~/kiwi/fleet.yaml", "kiwi-2", "What went wrong", "kiwi-server next")
        self.assertNotIn("ask the same questions", guide())
        self.mentions(guide("getting-started-reference"), "--no-store", "store: false", "--example", "no recovery key")

    def test_control_node(self):
        build = section("Build the machines")
        self.in_order(build, "Connect to VPN", "Set up control node", "Set up…", "network password")
        self.mentions(guide("control"), "starter stick", "Linux", "Control node…")
        self.assertNotIn("A new network gets one automatically", guide("control"))

    def test_first_node(self):
        answers = section("Answer the questions")
        self.in_order(answers, "Add machine", setup.PRESETS["cloud-gateway"], "Accounts", "Admin account")
        self.mentions(answers, "This machine", "Add machine? [Y/n]", "More apps, by name", "immich paperless", "?", "game-servers.md",
                      "Your local network", "Default gateway", "reserve", "DHCP", "Files and passwords")

    def test_master(self):
        answers = section("Answer the questions")
        self.mentions(answers, "netcup by default", "Log in, pick…", "setup code", "203.0.113.7", "local address", "DNS name",
                      "Through the master's own connection (simplest)")
        self.assertNotIn("fastest", answers)
        self.mentions(section("When something does not work"), "credentials", "gateway", "try again")

    def test_wizard(self):
        found = dict(subnet="", gateway="", timezone="UTC", locale="en_US.UTF-8", keyboard="us", ssh_key="")
        steps = {s["id"]: s for s in setup.questions(found)}
        q = {q["id"]: q for s in steps.values() for q in s["questions"]}
        self.mentions(" ".join(steps["start"]["notes"]), "TPM 2.0", "4 GB of memory")
        self.mentions(steps["backups"]["intro"], "Later", "no backup")
        self.mentions(steps["keys"]["intro"], "secret store", "write it down")
        self.assertNotIn("then your phone", " ".join(steps["keys"]["notes"]))
        self.assertEqual(q["backup"]["default"], "later")
        self.mentions(section("Answer the questions"), *(q[k]["label"] for k in ("backup_url", "backup_user", "backup_password")))

    def test_backup_choice(self):
        answers = section("Answer the questions")
        self.mentions(answers, "Later", "no backup", "An outside provider (a storage box, a WebDAV folder)", "two machines",
                      "need a master", "sftp://", "https://", "does not test")

    def test_admin(self):
        answers = section("Answer the questions")
        self.mentions(answers, "Admin account", "empty", "More settings", "Advanced", "init --all", "Setup code", "Network password",
                      "12 characters", "The password again")
        self.mentions(section("Look at what you have"), "Controllers → Admins", "Set password", "first login", "one day",
                      "No admins yet", "Daily login", "Emergency only", "second factor")
        self.mentions(section("When something does not work"), "five", "ten minutes", "passwords")

    def test_keep_key(self):
        answers = section("Answer the questions")
        self.in_order(answers, "Create my network", "recovery key", "last 8 characters", "First step")
        self.mentions(answers, "Copy key", "Start network", "Continue", "terminal", "15 minutes", "new recovery key",
                      "phone", "keyring", "Backup to file", "--local")
        self.mentions(section("Look at what you have"), "Recovery plan → Try…", "full recovery key", "old recovery key", "fresh network backup")

    def test_install_once(self):
        build = section("Build the machines")
        self.in_order(build, "erases", "Install at netcup", "one-time LUKS password", "kiwi-server next ~/kiwi/fleet.yaml sorbet --set-up")
        self.mentions(build, "Install at netcup…", "server is erased", "if asked", "console", "ISO", "again", "latest", "controller")
        self.assertNotIn("is no fault", guide())
        # the button the guide names: Kiwi Server offers Set up beside Install at … once the media are made, as the page
        app = (ROOT / "gui/kiwi-server-gui").read_text()
        offer = app.split("    def set_up_button(self, h):", 1)[1].split("\n    def ", 1)[0]
        self.mentions(offer, 'self.phase_of(h) != "install"', 'st.get("provider")', 'label="Set up"', "self.confirm_apply(h)")
        self.assertEqual(app.count("self.set_up_button("), 3)       # Setup steps, a machine's Next step, its page

    def test_media(self):
        build = section("Build the machines")
        self.in_order(build, "private", "Make install media", "Fetch install media", "upload")
        self.mentions(build, "~/kiwi/output/", "Its disk", "one disk", "delete", "Write stick…", "whole stick", "Fedora Media Writer",
                      "Where does it answer?", "papaya --at 192.168.1.50")
        self.mentions(section("When something does not work"), "kiwi-server toolchain build", "space", "download", "checksum",
                      "uCore", "30 minutes", "journalctl -u kiwi-role", "SSH", "sudo", "unlock")

    def test_join(self):
        build = section("Build the machines")
        self.in_order(build, "master", "devices", "Set up anyway", "Connect to VPN", "https://control.home", "Set up control node")
        self.mentions(build, "family", "untick Controller", "Smartphone", "PC or laptop", "VPN only", "once", "15 minutes",
                      "NetworkManager", "Connect…", "kiwiCA.pem", "handshake", "log in again", "Apply them now?", "Tell it now?")
        self.mentions(guide(), "Open settings", "Its set-up stopped", "Try again", "VPN peer", "import the new")
        self.assertNotIn("family, offered first", build)

    def test_before_power_cut(self):
        self.in_order(guide(), "Connect to VPN", "Logins…", "LUKS password", "away from", "Let the local network use the gateway")
        trouble = section("When something does not work")
        self.mentions(trouble, "Tang", "At boot", "Disk unlock")
        self.assertNotIn("then unlock automatically", trouble)

    def test_logins(self):
        look = section("Look at what you have")
        self.mentions(look, "Services", "Logins…", "Show password", "Show the password", "Vaultwarden", "changed", "Nextcloud", "`admin`", "file")
        self.assertNotIn("password of every service", look)

    def test_machine_backup(self):
        look = section("Look at what you have")
        self.in_order(look, "same disk", "papaya", "Back up now", "success", "new backup", "05:30", "07:00")
        self.mentions(look, "03:00", "one app", "week", "several nights", "does not start the offsite copy", "network backup", "Check now")
        self.mentions(guide(), "Not backed up", "Backup client (restic)", "restore still runs", "Last copy failed",
                      "Offsite host full", "Network backup not copied", "rest next night")

    def test_network_backup(self):
        look = section("Look at what you have")
        self.mentions(look, "Network backup → Back up now", "every day", "secret store", "Backup to file → Back up…",
                      "settings and keys", "fleet-fleet-", "USB stick", "None noted on this controller", "unknown", "gap", "Never tried")
        self.assertNotIn("one gap is left", look)
        self.assertNotIn("the whole network", section("Answer the questions"))

    def test_commands(self):
        commands = re.findall(r"`(kiwi-server [^`]+)`", guide())
        parser = cli.build_parser()
        for tail in ("backups ~/kiwi/fleet.yaml papaya --now", "backup ~/kiwi/fleet.yaml", "backup ~/kiwi/fleet.yaml --local /run/media/you/stick",
                     "next ~/kiwi/fleet.yaml sorbet --set-up", "next ~/kiwi/fleet.yaml papaya --at 192.168.1.50",
                     "connect ~/kiwi/fleet.yaml --group devices", "backups ~/kiwi/fleet.yaml papaya --to lychee",
                     "recovery ~/kiwi/fleet.yaml", "add ~/kiwi/fleet.yaml node lychee --home --address 192.168.1.31 --modules reverse-proxy,backup,backup-server"):
            with self.subTest(command=tail):
                self.assertIn("kiwi-server " + tail, commands)
                parser.parse_args(shlex.split(tail))

    def test_dhcp(self):
        lan = section("Let the local network use the gateway")
        self.in_order(lan, "DHCP server", "First address", "Last address", "static", "Default gateway", "Save and apply",
                      "running", "switch", "IPv6 bypasses the VPN at its site", "lease", "DNS", "gateway", "CA certificate")
        self.mentions(lan, "IPv6 bypasses VPN", "Two at once")

    def test_add_node(self):
        add = section("Add a second machine on site")
        self.mentions(add, "browser or Linux", "offsite copy", "Install method", *(w["title"] for w in addflow.ways("home")),
                      "User name", "SSH", "sudo", "Accept unencrypted disk", "Adopt again", "Backup client (restic)",
                      "Backup server (restic)", "destination", "machine with your files", "Back up to lychee too", "both machines")

    def test_another_site(self):
        site = section("Add a machine at another site")
        self.mentions(site, "LAN gateway", "Minimal", "home", "SSH", "3-2-1", "status check")
        self.in_order(site, "Default gateway", "Site", "Install over VPN", "Make install media", "one-time VPN key", "apply again", "Recovery plan")

    def test_restore(self):
        restore = guide("recovery").split("## The controller or control node", 1)[1].split("## ", 1)[0]
        self.mentions(restore, "setup code", "network password", "Linux", "fetch", "From a file…", "From offsite copy…",
                      "New network password", "fingerprint", "SFTP")
        dialog = (ROOT / "gui/kiwi-server-gui").read_text().split("class CopyDialog", 1)[1].split("def __init__", 1)[0]
        self.mentions(dialog, "lets a new machine fetch it", "if the offsite copy includes a network backup")
