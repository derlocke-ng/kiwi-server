"""What every operating system gives a machine, frozen: its install media (the files, their modes, the commands that make
them), its disk and its encryption, its maintenance window and OS updates, and the words a person reads about it. Each machine
of the fixed fleet below is compared with tests/golden-targets/MACHINE.txt. The operating systems became folders of their own
(lib/kiwiserver/targets/NAME, backlog 667), which must not change a byte of it; a change made on purpose is written anew with
UPDATE_GOLDEN=1 and shows up in the diff of the commit.

Ubuntu snapshots are in tests/targets/. The original snapshots stay as they were before the new catalogue entries.
The role script is not in here (tests/test_golden.py has the stacks): one line stands in for it.
Run: python3 -m unittest tests.test_target_golden
"""
import contextlib
import difflib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from kiwi_test import checkout as setUpModule  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

import yaml  # noqa: E402

import kiwiserver  # noqa: E402
from kiwiserver import (addflow, adopt, atrest, baseline, careful, cli, compliance, config, firmware, form, install,  # noqa: E402
                        iso, luks, machtable, netboot, roles as rolesmod, selfunlock, setup, targets, ui, unlock, updateskip, util, wake)

GOLDEN = os.path.join(HERE, "golden-targets")
# the role's shell that tells the systems apart on the machine, and gives each its container runtime (roles/common/lib.sh)
RUNTIME = ("ks_detect_os", "ks_is_debian", "ks_is_ostree", "ks_apt", "ks_ensure_docker", "ks_ensure_podman", "ks_docker_ce")
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh+golden+kiwi+server+key+00000000000000000000 golden@kiwi"
HASH = "$6$golden$notarealpasswordhash"
SYSTEMS = ("ucore", "coreos", "debian", "armbian", "coreos-ram", "ubuntu")
STATIC = {"dhcp": False, "address": "192.0.2.10/24", "gateway": "192.0.2.1", "dns": ["192.0.2.1", "192.0.2.2"], "interface": "eth0"}
PINS = [{"url": "http://192.0.2.5:7500", "thp": "golden-thumbprint", "adv": "{\"payload\": \"golden\"}"}]
FLEET = {
    "defaults": {"target": "ucore", "role": "bare", "domain": "home", "timezone": "Europe/Berlin", "disk": "/dev/sda",
                 "tls": {"auto": False}, "admin": {"user": "core", "password_hash": HASH, "ssh_keys": [KEY]}},
    "hosts": {
        "debian": {"target": "debian"},
        "debian-crypt": {"target": "debian", "disk": "auto", "network": STATIC, "motd": "golden", "install": {"on_done": "reboot"},
                         "updates": {"time": "02:15", "days": ["Sat", "Sun"], "length_minutes": 90},
                         "debian": {"encrypt": True, "packages": ["htop"], "kernel_arguments": ["quiet"]}},
        "debian-parts": {"target": "debian", "updates": {"enabled": False}, "admin": {"user": "kiwi", "ssh_password_auth": True},
                         "debian": {"partitioning": "crypto", "passphrase": "golden-luks-password", "arch": "arm64"}},
        "coreos": {"target": "coreos", "network": STATIC, "coreos": {"console": "ttyS0,115200n8", "kernel_arguments": ["quiet"],
                                                                    "services": ["cockpit"]}},
        "coreos-tang": {"target": "coreos", "disk": "auto", "unlock": {"rings": ["tang"], "threshold": 1}},
        "coreos-plain": {"target": "coreos", "encryption": False, "updates": {"enabled": False}},
        "ucore": {"admin": {"user": "kiwi"}},
        "ucore-tang": {"network": STATIC, "unlock": {"rings": ["tang"], "threshold": 1}},
        "ram": {"target": "coreos-ram", "disk": None},
        "ram-scratch": {"target": "coreos-ram", "disk": None, "ram": {"scratch_disk": "/dev/vda", "copy_to_ram": True},
                        "coreos": {"console": "ttyS0"}},
        "armbian": {"target": "armbian", "disk": None, "armbian": {"board": "odroidn2"}},
        "armbian-crypt": {"target": "armbian", "disk": None, "network": STATIC,
                          "armbian": {"board": "odroidm1", "encrypt": True, "builder": "builder"}},
        "ubuntu": {"target": "ubuntu", "ubuntu": {"encrypt": False}, "updates": {"enabled": False}},
        "ubuntu-crypt": {"target": "ubuntu", "network": STATIC, "disk": "auto", "install": {"on_done": "reboot"},
                         "ubuntu": {"packages": ["htop"]}, "unlock": {"rings": ["tang"], "threshold": 1}},
    },
}


class Tools:
    """In place of the build tools: keeps every command and the small files it was given, and answers as the tools do."""
    verbose = False

    def __init__(self, clean):
        self.clean, self.said, self.mode = clean, [], "native"

    def how(self, tool):
        return "native", None

    def image_missing(self, tool):
        return False

    def argv_for(self, argv, mounts=(), cwd=None, relabel=True):
        return list(argv)

    def run(self, argv, mounts=(), cwd=None, capture=False, check=True, stdin=None, relabel=True):
        self.said.append("$ " + self.clean(" ".join(util.quote(str(a)) for a in argv)))
        given = [a for a in argv[1:] if re.search(r"(-install\.sh|\.live\.bu|debugfs\.cmds|/grub\.cfg|/txt\.cfg|isolinux\.cfg)$", str(a))]
        out = ""
        if argv[0] == "butane":
            util.write_text(argv[argv.index("-o") + 1], "ignition of %s\n" % os.path.basename(argv[-1]), 0o600)
        elif "-extract" in argv and any(str(a).endswith("/ubuntu.iso") for a in argv):
            util.write_text(argv[-1], {"release": "Ubuntu-Server 26.04 LTS test amd64", "grub.cfg": "/casper/vmlinuz /casper/initrd",
                                       "md5sum.txt": "stock\n"}[os.path.basename(argv[-1])])
            given = []
        elif "-extract" in argv:            # one file out of Debian's ISO
            util.write_text(argv[-1], {"grub.cfg": "set timeout=5\nmenuentry 'Install' {\n}\n", "txt.cfg": "default install\nlabel install\n",
                                       "isolinux.cfg": "include menu.cfg\ntimeout 0\n"}.get(os.path.basename(argv[-1]), "stock\n"))
            given = []
        elif argv[0] == "gzip":             # (packed and unpacked: the same text)
            os.rename(argv[-1], argv[-1][:-3] if "-d" in argv else argv[-1] + ".gz")
        elif argv[0] == "sfdisk":
            out = json.dumps({"partitiontable": {"label": "dos", "partitions": [{"node": "p1", "start": 8192, "size": 4194304, "type": "83"}]}})
        elif argv[0] == "debugfs" and "-R" in argv:
            out = "Type: directory" if argv[2] in ("stat /etc", "stat /etc/systemd", "stat /etc/systemd/system", "stat /var", "stat /var/lib") else ""
        for a in given:
            if os.path.isfile(a) and self.clean(a) != a:       # (one of the test's own: the names inside an ISO are no files of this computer)
                self.said += ["    < " + self.clean(a)] + ["    | " + ln for ln in self.clean(util.read_text(a)).splitlines()]
        for a in argv[1:]:
            if str(a).endswith("/out.iso") or (argv[0] in ("coreos-installer", "xorriso") and str(a).endswith(".iso") and "/out/" in str(a)):
                util.write_text(str(a), "golden iso\n")
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")


class TestTargetGolden(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-golden-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        secrets = os.path.join(self.tmp, "secrets")
        os.makedirs(os.path.join(secrets, "luks"), mode=0o700)
        with open(os.path.join(secrets, "seed"), "wb") as f:
            f.write(b"kiwi-golden-seed-0123456789abcdef")
        for name in ("admin_ed25519.pub", "unlock_ed25519.pub"):
            util.write_text(os.path.join(secrets, name), KEY + "\n")
        for name in ("admin_ed25519", "unlock_ed25519"):
            util.write_text(os.path.join(secrets, name), "golden private key\n", 0o600)
        for name in FLEET["hosts"]:
            if name.startswith("ram"):          # made with ssh-keygen where it is not there yet
                os.makedirs(os.path.join(secrets, "ram", name))
                for end, text in (("", "golden host key\n"), (".pub", KEY + "\n")):
                    util.write_text(os.path.join(secrets, "ram", name, "ssh_host_ed25519_key" + end), text, 0o600)
            else:                               # its one-time LUKS password, else random
                util.write_text(os.path.join(secrets, "luks", name + ".once"), "golden-one-time", 0o600)
        path = os.path.join(self.tmp, "fleet.yaml")
        with open(path, "w") as f:
            yaml.safe_dump(FLEET, f, sort_keys=False)
        self.fleet, self.roles = config.Fleet.load(path), rolesmod.discover()
        for name, value in (("media_id", lambda: "golden-media-id"),
                            ("fcos_base_iso", lambda tc, stream, cache: os.path.join(cache, "fcos-%s.iso" % stream)),
                            ("debian_base_iso", lambda tc, cfg, cache: os.path.join(cache, "debian-%s.iso" % cfg["arch"])),
                            ("room_for", lambda *a, **k: None)):
            self.patch(iso, name, value)
        from kiwiserver.targets.ubuntu import iso as live_server
        self.patch(live_server, "base", lambda tc, cfg, cache: os.path.join(cache, "ubuntu.iso"))
        self.patch(unlock, "pins", lambda host, *a, **k: PINS)
        self.patch(cli.armbian_t, "base_image", lambda tc, cfg, cache: os.path.join(cache, "armbian.img.xz"))
        self.patch(cli.armbian_build, "image", self.built)
        self.patch(cli.agentmod, "install_text", lambda *a, **k: "THE AGENT\n")
        self.patch(cli.agentmod, "media_install_key", lambda *a, **k: "golden-agent-key")
        self.patch(cli.Renderer, "script", lambda r, host: ("THE ROLE SCRIPT\n", None))
        self.patch(cli.Renderer, "scan", lambda r: None)
        self.patch(os, "urandom", lambda n: b"\x07" * n)

    def patch(self, where, name, value):
        p = mock.patch.object(where, name, value)
        p.start()
        self.addCleanup(p.stop)

    def clean(self, text):
        # (the folder of this run and the ones a build makes in it, the image file's own number and times (install.keep), and the
        # release, which is another one with every release)
        text = re.sub(r'"stamp": \[[0-9, ]+\]', '"stamp": "FILE"', str(text).replace("kiwi-server %s " % kiwiserver.VERSION, "kiwi-server VERSION "))
        return re.sub(r"TMP(/[^\s'\"]*)?/(?:\.work-|tmp)[a-z0-9_]{6,}(?=/|\b)", r"TMP\1/WORK", text.replace(self.tmp, "TMP"))

    def built(self, host, out_img):
        """A board's encrypted image: made on another machine over SSH. What goes there is what counts."""
        build = cli.armbian_build
        self.tools.said += ["$ the image build on %s: %s" % (host.cfg["armbian"]["builder"], build.compile_args(host.cfg["armbian"])),
                            "    LUKS password: " + luks.install_key(host)] + ["    | " + ln for ln in build.customize(host).splitlines()]
        util.write_text(out_img, "golden image\n")

    # ---- what is frozen ----------------------------------------------------------------------------------------------------

    def media(self, host):
        """(the files a build leaves: path and mode -> text; the commands that made them)"""
        self.tools = Tools(self.clean)
        out, cache = os.path.join(self.tmp, "out"), os.path.join(self.tmp, "cache")
        if host.target == "ubuntu":
            out = os.path.join(self.tmp, "live-server", host.name, "out")
        os.makedirs(cache, exist_ok=True)
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            cli.Renderer(self.fleet, self.roles, out, self.tools, {}).build(host, cache)
        files = {}
        for folder, _dirs, names in os.walk(out):
            for name in names:
                p = os.path.join(folder, name)
                files["%s %04o" % (os.path.relpath(p, out), os.stat(p).st_mode & 0o777)] = self.clean(util.read_text(p))
        return files, "\n".join(self.tools.said + ["", "said:"] + self.clean(said.getvalue()).splitlines()) + "\n"

    def without_window(self, host, text):
        """Butane holds the window's restart script (its own part below) on indented lines: named there, not written again."""
        lines = targets.window_restart_sh(host).splitlines()
        found = re.search(r"^( +)%s$" % re.escape(lines[0]), text, re.M)
        if not found:
            return text
        return text.replace("\n".join(found.group(1) + ln if ln else "" for ln in lines), found.group(1) + "(the window's restart script)")

    def machine(self, host):
        """{what: text} of its running system: window, OS updates, what each unit waits for, the adoption."""
        out = {}
        for path, text, mode, unit, beside in targets.window_files(host):
            out["window %s %04o unit=%s beside=%s" % (path, mode, unit, beside)] = text
        how, files = targets.os_updates(host)
        out["OS updates: %s" % (how or "none")] = "".join("---- %s\n%s" % f for f in files)
        out["skipped update units"] = "\n".join(x[4] for x in updateskip.services(host)) + "\n"
        out["Self-unlock"] = "Debian's boot system is made ready: %s\n" % ("update-initramfs" in selfunlock.install_text(host))
        try:
            files = adopt.coreos_files(host, "THE ROLE SCRIPT\n", root_encrypted=True)
            out.update(("adopted as it runs: %s %04o" % (n, m), t) for n, (t, m) in files.items())
        except Exception as e:
            out["adopted as it runs"] = "%s\n" % e
        if host.target in ("debian", "armbian"):
            out.update(("adopted over SSH: %s %04o" % (n, m), t) for n, (t, m) in sorted(adopt.bundle_files(host).items()))
        return out

    def answers(self, host):
        """One line for each question the rest of kiwi-server asks about its operating system."""
        r = {"role": "node", "target": host.target, "disk": "", "address": "192.0.2.10", "way": ""}
        ask = {
            "atrest.written": lambda: atrest.written(host), "config._disk_encrypted": host._disk_encrypted,
            "unlock.ssh": lambda: host.cfg["unlock"].get("ssh"), "unlock._way": lambda: unlock._way(host),
            "unlock.plain_system": lambda: unlock.plain_system(host), "unlock.debian_like": lambda: unlock.debian_like(host),
            "unlock.ssh_port": lambda: unlock.ssh_port(host), "unlock.takes_password": lambda: unlock.takes_password(host),
            "unlock.ssh_only": lambda: unlock.ssh_only(host), "unlock._ssh_nets": lambda: unlock._ssh_nets(self.fleet, host),
            "luks.uses_one_time_key": lambda: luks.uses_one_time_key(host), "luks.on_media": lambda: luks.on_media(host),
            "luks.supplied_key": lambda: luks.supplied_key(host), "luks.current_key": lambda: luks.current_key(host),
            "luks.at_first_boot": lambda: luks.at_first_boot(host), "luks.unasked": lambda: luks.unasked(host),
            "luks.shown_key": lambda: luks.shown_key(host), "luks.wants_reencrypt": lambda: luks.wants_reencrypt(host),
            "netboot.KINDS": lambda: host.target in netboot.KINDS, "netboot.takes_noswap": lambda: netboot.takes_noswap(host),
            "netboot.holder_refusal": lambda: netboot.holder_refusal(host),
            "baseline.sysctl": lambda: host.target in baseline.SYSCTL_TARGETS, "baseline.nftables": lambda: host.target in baseline.TARGETS,
            "baseline lines": lambda: rolesmod.baseline_setting_lines(host, None)[:1],
            "firmware.restart": lambda: firmware.restart(host.target, host.updates()), "wake.is_board": lambda: wake.is_board(host),
            "careful._not_waited": lambda: careful._not_waited(host, None, lambda h: None) if host.target == "coreos-ram" else "asked",
            "compliance._disk": lambda: compliance._disk(host), "install.disks": lambda: install.disks(host),
            "machtable.as_it_runs": lambda: machtable.as_it_runs(r), "ui.boot_ssh_can": lambda: ui.boot_ssh_can(r),
            "cli.built_image_end": lambda: cli.built_image_end(host),
            "status": lambda: cli.Outputs(os.path.join(self.tmp, "out"), host).status(),
            "roles": lambda: [n for n, x in sorted(self.roles.items()) if host.target in x.targets],
            "validate": lambda: (host.validate(self.roles), host.warnings),
        }
        out = []
        for name, f in ask.items():
            try:
                said = f()
            except Exception as e:
                said = "%s: %s" % (type(e).__name__, e)
            out.append("%s: %s" % (name, self.clean(json.dumps(said, sort_keys=True, default=str))))
        return "\n".join(out) + "\n"

    def words(self, target):
        """What a person reads about an operating system: its settings, its sections, the media's rows, the refusals."""
        sections = [t for t, where in form.SECTION_TARGETS.items() if target in where]
        fields = [f for _title, group in form.BASE_GROUPS for f in group]
        out = ["name: %s" % form.TARGETS[target], "about: %s" % config.TARGETS[target], "sections: %s" % ", ".join(sections)]
        out += ["field: " + json.dumps({k: list(v) if isinstance(v, tuple) else v for k, v in f.items()}, sort_keys=True, default=str)
                for f in fields if f["path"][0] in (target, "ram", "coreos") or target in (f.get("on") or ())]
        out += ["media row: " + json.dumps(ui.media_place("x", {}, disk=d, target=target), sort_keys=True, default=str)
                for d in ("", "/dev/sda")]
        for as_is in (False, True):
            out += ["a new machine%s:" % (", as it runs" if as_is else "")] + ["    " + ln for ln in self.new_machine(target, as_is)]
        out += ["Add: " + json.dumps(addflow.OS_CHOICES)] if target in dict(addflow.OS_CHOICES) else []
        return "\n".join(out) + "\n"

    def new_machine(self, target, as_is):
        path = os.path.join(self.tmp, "new.yaml")
        with open(path, "w") as f:
            yaml.safe_dump({"defaults": {"domain": "home", "admin": {"ssh_keys": [KEY]}},
                            "hosts": {"gate": {"role": "master", "target": "debian", "address": "198.51.100.7"}}}, f, sort_keys=False)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                setup.add_home_machine(path, "cloud", "192.0.2.20/24", "new", target=target, gateway="192.0.2.1", as_is=as_is,
                                       **({"board": "odroidn2", "accept_plain": True} if target == "armbian" else {}))
        except (util.KiwiError, TypeError) as e:
            return ["refused: %s" % self.clean(e)]
        return self.clean(util.read_text(path)).splitlines()

    # ---- the comparison ----------------------------------------------------------------------------------------------------

    def everything(self):
        """{file: text}: a text that an earlier part has already is named, not written again."""
        seen, out = {}, {}

        def part(where, title, text):
            head = "======== %s\n" % title
            if text.count("\n") > 2 and text in seen:
                return head + "(the same as %s)\n" % seen[text]
            seen.setdefault(text, "%s: %s" % (where, title))
            return head + text + ("" if text.endswith("\n") or not text else "\n(no line break at its end)\n")

        for name, host in self.fleet.hosts.items():
            if name == "ubuntu":
                seen.clear()
            files, commands = self.media(host)
            parts = [part(name, "file " + k, self.without_window(host, v)) for k, v in sorted(files.items())] + [part(name, "commands", commands)]
            parts += [part(name, k, v) for k, v in self.machine(host).items()]
            out[name + ".txt"] = "".join(parts + [part(name, "answers", self.answers(host))])
        for target in SYSTEMS:
            out["words-%s.txt" % target] = self.words(target)
        lib = util.read_text(os.path.join(ROOT, "roles", "common", "lib.sh"))
        out["runtime.txt"] = "\n".join(re.search(r"^%s\(\) \{(.*?\n\}|.*\})$" % name, lib, re.M | (0 if name.startswith("ks_is_") else re.S)).group(0)
                                       for name in RUNTIME) + "\n"
        return out

    @staticmethod
    def catalogue(text, *, original=False):
        # The three exact additions to lists in the original five systems' words.
        additions = [
            ('"armbian", "coreos", "coreos-ram"], "path": ["firewall"]',
             '"armbian", "ubuntu", "coreos", "coreos-ram"], "path": ["firewall"]'),
            ('["debian", "Debian 13"]]', '["debian", "Debian 13"], ["ubuntu", "Ubuntu Server 26.04 LTS (untried on real hardware)"]]'),
            ("ucore, coreos, debian or armbian", "ucore, coreos, debian, armbian or ubuntu"),
        ]
        for before, after in additions:
            text = text.replace(after, before) if original else text.replace(before, after)
        return text

    def test_every_system_gives_what_it_gave(self):
        got = self.everything()
        folder = os.path.join(HERE, "targets")
        new = {name: got.pop(name) for name in ("ubuntu.txt", "ubuntu-crypt.txt", "words-ubuntu.txt")}
        for path, snapshots in ((GOLDEN, got), (folder, new)):
            if os.environ.get("UPDATE_GOLDEN"):
                for name, text in snapshots.items():
                    if path == GOLDEN and name.startswith("words-"):
                        text = self.catalogue(text, original=True)
                    util.write_text(os.path.join(path, name), text, 0o644)
                continue
            self.assertEqual(sorted(os.listdir(path)), sorted(snapshots))
            for name, text in snapshots.items():
                want = util.read_text(os.path.join(path, name))
                if path == GOLDEN and name.startswith("words-"):
                    want = self.catalogue(want)
                if text != want:
                    self.fail("%s changed:\n%s" % (name, "\n".join(list(difflib.unified_diff(
                        want.splitlines(), text.splitlines(), "golden", "now", lineterm="", n=1))[:60])))

    def test_every_system_is_in_the_fleet(self):
        self.assertEqual(sorted({h.target for h in self.fleet.hosts.values()}), sorted(config.TARGETS))
        self.assertEqual(sorted(SYSTEMS), sorted(config.TARGETS))


if __name__ == "__main__":
    unittest.main()
