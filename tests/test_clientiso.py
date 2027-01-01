"""Install media for a person's computer (clientiso.py): the kickstart, the installer's boot entries,
and the remaster of an ISO with xorriso."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import clientiso  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

CA = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
URL = "https://control.papaya.home/api/client/join/abcdefghijklmnop_QRST"


class TestClientIso(unittest.TestCase):
    def test_its_disk_network_and_key_come_from_its_settings(self):
        ks = clientiso.kickstart("desk", clientiso.image("phoenix"), URL, CA, keymap="de", lang="de_DE.UTF-8", disk="/dev/nvme0n1",
                                 network={"address": "192.168.1.40/24", "gateway": "192.168.1.1", "dns": ["192.168.1.2"]},
                                 wifi={"ssid": "Home", "password": "wifi-pass-1"}, luks="abcdefgh23456789",
                                 policy={"t": 1, "pins": {"tang": [{"url": "http://192.168.1.30:7500", "adv": {"keys": []}}]}})
        self.assertIn("lang de_DE.UTF-8\n", ks)
        self.assertIn("ignoredisk --only-use=nvme0n1\nclearpart --all --initlabel --drives=nvme0n1 --disklabel=gpt\n", ks)
        self.assertIn("network --bootproto=static --ip=192.168.1.40 --netmask=255.255.255.0 --gateway=192.168.1.1 "
                      "--nameserver=192.168.1.2 --essid=Home --wpakey=wifi-pass-1 --activate --hostname=desk\n", ks)
        self.assertIn("ssid=Home\n", ks)                                     # and the installed system joins it
        self.assertIn("psk=wifi-pass-1\n", ks)
        self.assertIn("autopart --type=btrfs --encrypted --luks-version=luks2 --passphrase=abcdefgh23456789\n", ks)
        self.assertLess(ks.index('tang_fits "$dev"'), ks.index('clevis luks bind'))
        self.assertNotIn("%%s", ks[ks.index("metadata_size()"):ks.index("clevis luks bind")])       # (the shell's own words, not doubled)
        self.assertIn("printf '%s' abcdefgh23456789 | clevis luks bind -y -k - -d", ks)    # phoenix: its rings from its first start
        self.assertNotIn("kiwi-client-disk", ks)                             # the password is nowhere on the disk
        self.assertNotIn("bootloader", ks)                                   # (its boot system starts the network itself)
        self.assertIn("\nsystemctl set-default graphical.target\n", ks)          # (the text installer sets text starts)
        plain = clientiso.kickstart("desk", clientiso.image("bluefin"), URL, CA)
        self.assertIn("clearpart --all --initlabel --disklabel=gpt\n", plain)   # every disk; DHCP; its person's passphrase
        self.assertIn("network --bootproto=dhcp --device=link --activate --hostname=desk\n", plain)
        self.assertIn("--luks-version=luks2\n", plain)
        for no in ("clevis luks bind", "essid", "bootloader --append", "ignoredisk"):
            self.assertNotIn(no, plain)
        with self.assertRaises(KiwiError):
            clientiso.kickstart("desk", clientiso.image("bluefin"), URL, CA, disk="/dev/sda; rm")

    def test_a_wifi_that_would_end_its_file_is_refused(self):
        """The Wi-Fi's name and password go into a here-document of %post, as root: a line of its end marker in them ran
        what followed. The page refuses line breaks; a fleet file written by hand reached the kickstart as it was."""
        for wifi in ({"ssid": "Home\nKIWI_EOF\ntouch /x", "password": "wifi-pass-1"}, {"ssid": "Home", "password": "pass\rword-1"},
                     {"ssid": "Home", "password": "wifi-pass-1\nKIWI_EOF"}):
            with self.assertRaisesRegex(KiwiError, "Wi-Fi"):
                clientiso.kickstart("desk", clientiso.image("bluefin"), URL, CA, wifi=wifi)

    def test_it_joins_where_the_sites_dns_does_not_know_the_network(self):
        """A managed desktop behind a router that knows nothing of the network's names never joined (16 Dec 2026): the
        control node's static LAN address goes onto the media, and the join asks there when the name gives nothing."""
        self.assertNotIn("/etc/kiwi-client-join/at\n", clientiso.kickstart("desk", clientiso.image("phoenix"), URL, CA))
        ks = clientiso.kickstart("desk", clientiso.image("phoenix"), URL, CA, at="control.papaya.home:443:192.168.1.30")
        self.assertIn("printf '%s\\n' 'control.papaya.home:443:192.168.1.30' > /etc/kiwi-client-join/at\n", ks)
        with self.assertRaises(KiwiError):
            clientiso.kickstart("desk", "x", URL, CA, at="x'; rm -rf /")
        # over the VPN: both addresses, and the one-time connection that leads to the control node only
        ks = clientiso.kickstart("desk", clientiso.image("phoenix"), URL, CA, at="control.papaya.home:443:192.168.1.30 control.papaya.home:443:10.9.0.5",
                                 tunnel="[connection]\nid=kiwi-join\n")
        self.assertIn("printf '%s\\n' 'control.papaya.home:443:192.168.1.30' 'control.papaya.home:443:10.9.0.5' > /etc/kiwi-client-join/at\n", ks)
        self.assertIn("cat > /etc/NetworkManager/system-connections/kiwi-join.nmconnection <<'KIWI_EOF'\n[connection]\nid=kiwi-join\nKIWI_EOF\nchmod 0600", ks)
        for at, dns, joined in (("control.papaya.home:443:192.168.1.30", False, True), ("", True, True), ("", False, False),
                                ("bad.example:443:192.168.9.9\ncontrol.papaya.home:443:10.9.0.5", False, True)):
            with tempfile.TemporaryDirectory() as t:
                os.makedirs(t + "/join"), os.makedirs(t + "/bin")
                for name, text in (("join/url", URL), ("join/at", at), ("join/ca.pem", CA),
                                   ("bin/curl", "#!/bin/sh\ncase \"$*\" in *192.168.9.9*) exit 7 ;; *--resolve*) ;; *) %s ;; esac\necho 'echo hello > %s/ran'\n"
                                    % ("true" if dns else "exit 6", t)),
                                   ("bin/sleep", "#!/bin/sh\n"), ("bin/systemctl", "#!/bin/sh\n")):
                    with open(os.path.join(t, name), "w") as f:
                        f.write(text)
                for b in os.listdir(t + "/bin"):
                    os.chmod(os.path.join(t, "bin", b), 0o755)
                r = subprocess.run(["sh", "-c", clientiso.JOIN_SCRIPT.replace("/etc/kiwi-client-join", t + "/join")],
                                   env=dict(os.environ, PATH=t + "/bin:" + os.environ["PATH"]), capture_output=True, text=True)
                self.assertEqual((r.returncode == 0, os.path.exists(t + "/ran")), (joined, joined), r.stderr)
                self.assertEqual(os.path.exists(t + "/join"), not joined)        # (the code is gone once it is spent)

    def test_fedoras_installer_is_found_by_its_checksum_file(self):
        listing = ('<a href="Fedora-Everything-45-1.4-x86_64-CHECKSUM">x</a> '
                   '<a href="Fedora-Everything-netinst-x86_64-45-1.4.iso">y</a>')
        self.assertEqual(clientiso.resolve_installer(listing), "Fedora-Everything-45-1.4-x86_64-CHECKSUM")
        sums = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
                "# Fedora-Everything-netinst-x86_64-45-1.4.iso: 1261156352 bytes\n"
                "SHA256 (Fedora-Everything-netinst-x86_64-45-1.4.iso) = " + "ab" * 32 + "\n")
        self.assertEqual(clientiso.resolve_installer(None, sums), ("Fedora-Everything-netinst-x86_64-45-1.4.iso", "ab" * 32))
        with self.assertRaises(KiwiError):
            clientiso.resolve_installer("nothing here")
        with self.assertRaises(KiwiError):
            clientiso.resolve_installer(None, "SHA256 (something-else.iso) = " + "ab" * 32)

    def test_the_kickstart_installs_the_image_encrypted_and_joins_once(self):
        ks = clientiso.kickstart("desk", clientiso.image("bluefin-dx"), URL, CA, keymap="de")
        self.assertIn("ostreecontainer --url=ghcr.io/ublue-os/bluefin-dx:stable --transport=registry", ks)
        self.assertIn("autopart --type=btrfs --encrypted --luks-version=luks2\n", ks)    # the passphrase is asked
        self.assertIn("keyboard --vckeymap=de\n", ks)
        self.assertIn("firstboot --enable", ks)                                         # GNOME asks for its person
        self.assertIn("\npoweroff\n", ks)                                               # the stick out first, then on
        self.assertNotIn("reboot", ks)
        self.assertNotIn("\nuser ", ks)
        self.assertIn("printf '%s\\n' '" + URL + "' > /etc/kiwi-client-join/url", ks)
        self.assertIn("ExecStart=/bin/sh /etc/kiwi-client-join/join.sh", ks)
        self.assertIn("systemctl enable kiwi-join-once.service", ks)
        self.assertIn("bootc switch --mutate-in-place --enforce-container-sigpolicy --transport registry "
                      "ghcr.io/ublue-os/bluefin-dx:stable", ks)                           # signed updates from then on
        self.assertNotIn("bootc switch", clientiso.kickstart("desk", clientiso.image("silverblue"), URL, CA))
        self.assertIn("bootc switch --mutate-in-place --enforce-container-sigpolicy --transport registry "
                      "ghcr.io/derlocke-ng/phoenix-desktop:stable", clientiso.kickstart("desk", clientiso.image("phoenix"), URL, CA))
        managed = clientiso.kickstart("desk", clientiso.image("bluefin"), URL, CA, managed=True,
                                      admin_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN it@company")
        self.assertIn('user --name=kiwi --groups=wheel --lock', managed)
        gecos = managed.split('--gecos="', 1)[1].split('"', 1)[0]
        self.assertNotIn(":", gecos)                # /etc/passwd's separator: the installer stopped on it
        self.assertIn('sshkey --username=kiwi "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN it@company"', managed)
        self.assertIn("systemctl enable sshd.service", managed)
        self.assertIn("printf 'kiwi ALL=(ALL) NOPASSWD: ALL\\n' > /etc/sudoers.d/kiwi-it", managed)
        self.assertNotIn("sshd", clientiso.kickstart("desk", "x", URL, CA))
        with self.assertRaisesRegex(KiwiError, "no SSH public key"):
            clientiso.kickstart("desk", "x", URL, CA, admin_key="-----BEGIN OPENSSH PRIVATE KEY-----")
        self.assertIn("firstboot --disable\n", managed)                                    # no local admin on it
        self.assertIn("--passphrase=kiwitest", clientiso.kickstart("desk", clientiso.image("silverblue"), URL, CA,
                                                                    passphrase="kiwitest"))

    def test_what_does_not_belong_is_refused(self):
        with self.assertRaisesRegex(KiwiError, "enrolment address"):
            clientiso.kickstart("desk", "x", "https://evil.example/x", CA)
        with self.assertRaisesRegex(KiwiError, "CA is missing"):
            clientiso.kickstart("desk", "x", URL, "")
        with self.assertRaisesRegex(KiwiError, "not a plain word"):
            clientiso.kickstart("desk", "x", URL, CA, keymap="de; rm -rf /")
        with self.assertRaisesRegex(KiwiError, "quote"):
            clientiso.kickstart("desk", "x", URL, CA, passphrase="it's")
        with self.assertRaisesRegex(KiwiError, "one of silverblue"):
            clientiso.image("windows")
        self.assertEqual(clientiso.image("bluefin", "ghcr.io/ublue-os/aurora:stable"), "ghcr.io/ublue-os/aurora:stable")

    def test_the_join_script_is_a_shell_script(self):
        r = subprocess.run(["sh", "-n"], input=clientiso.JOIN_SCRIPT, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('printf \'%s\\n\' "$s" | sh', clientiso.JOIN_SCRIPT)

    def test_the_installers_entries_read_the_kickstart(self):
        grub = ('set default="1"\n'
                "menuentry 'Install Fedora 45' --class fedora {\n"
                "\tlinux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=Fedora-SB-ostree-x86_64-45 quiet\n"
                "\tinitrd /images/pxeboot/initrd.img\n}\n"
                "menuentry 'Rescue' {\n\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=Fedora-SB-ostree-x86_64-45 inst.rescue\n}\n"
                "menuentry 'Memory test' {\n\tlinux /boot/memtest\n}\n")
        out = clientiso.grub_with_kickstart(grub, "Fedora-SB-ostree-x86_64-45")
        self.assertEqual(out.count("inst.ks=hd:LABEL=Fedora-SB-ostree-x86_64-45:/ks.cfg"), 2)
        self.assertIn("linux /boot/memtest\n", out)
        self.assertNotIn("rd.live.check", clientiso.grub_with_kickstart(grub.replace("quiet", "rd.live.check quiet"), "X"))
        self.assertTrue(out.startswith('set default="0"\n'))                                 # the install itself
        self.assertEqual(clientiso.grub_with_kickstart(out, "Fedora-SB-ostree-x86_64-45"), out)      # once
        self.assertIn("LABEL=My\\x20Disk:/ks.cfg", clientiso.grub_with_kickstart(grub, "My Disk"))

    @unittest.skipUnless(shutil.which("xorriso"), "no xorriso here")
    def test_an_iso_is_remastered_with_the_kickstart(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        tree = os.path.join(d, "tree")
        os.makedirs(os.path.join(tree, "EFI", "BOOT"))
        with open(os.path.join(tree, "EFI", "BOOT", "grub.cfg"), "w") as f:
            f.write("menuentry 'Install' {\n\tlinux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=TEST-ISO quiet\n}\n")
        base = os.path.join(d, "base.iso")
        subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-V", "TEST-ISO", "-o", base, tree], check=True, capture_output=True)

        class Here:
            def run(self, argv, mounts=(), capture=False, check=True, **kw):
                return subprocess.run(argv, capture_output=True, text=True, check=check)
        work = os.path.join(d, "work")
        os.makedirs(work)
        out = os.path.join(d, "out.iso")
        label = clientiso.build(Here(), base, out, "# the kickstart\n", work)
        self.assertEqual(label, "TEST-ISO")
        got = os.path.join(d, "got")
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", out, "-extract", "/", got], check=True, capture_output=True)
        with open(os.path.join(got, "ks.cfg")) as f:
            self.assertEqual(f.read(), "# the kickstart\n")
        with open(os.path.join(got, "EFI", "BOOT", "grub.cfg")) as f:
            self.assertIn("inst.ks=hd:LABEL=TEST-ISO:/ks.cfg", f.read())
        with self.assertRaisesRegex(KiwiError, "no such file"):
            clientiso.build(Here(), os.path.join(d, "none.iso"), out, "x", work)


if __name__ == "__main__":
    unittest.main()
