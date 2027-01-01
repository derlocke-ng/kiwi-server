"""How a data disk is keyed (docs/design/disks.md, "How a data disk is keyed"; the security finding of the review of
#1003): no key file on a disk that is not encrypted, no key in a role script. A machine that opens with Tang servers
has its data disk bound to the same ones, with the machine's LUKS password in a second key slot; a machine with an
encrypted system disk and no such Tang servers keeps a key file there; else the data disk is not encrypted.

The scripts run for real here (sh, bash), against stand-ins of the disk tools that keep each disk's key slots as LUKS
does (tests/fake_data_disks.py): what opens a disk after a script ran is what the tests look at. On real disks:
tests/drills/data-disk-vm.py."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fake_token  # noqa: E402
import test_kiwiserver  # noqa: E402     (its classes by this name: one imported here would run here too)
from test_kiwiserver import write  # noqa: E402
from kiwiserver import cli, config, facts, luks, machineagent, pieces, remote, roles as rolesmod, ui, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PW, OLD = "the-machines-password", "the-password-before"
TOOLS = ("cryptsetup", "clevis", "clevis-luks-unlock", "blkid", "findfs", "wipefs", "mkfs.xfs", "mkfs.ext4", "findmnt", "mount", "umount", "systemctl", "systemd-escape", "udevadm", "curl", "blockdev", "dd", "chattr", "dmsetup")
URL = "http://192.168.1.10:7500"
TREE = {"t": 1, "pins": {"tang": [{"url": URL, "adv": {"keys": []}}]}}
# two Tang servers, both required, or the emergency key on one of them; (which are away, whose emergency key is open, is a new binding proven)
A, B = "http://192.168.1.11:7500", "http://192.168.1.12:7500"
EMERGENCY = unlock.tree_of([{"url": u, "adv": {}} for u in (A, B)], 2, [{"url": u, "adv": {"now": True}} for u in (A, B)])
FOUR = (((), (), True), ((), (A,), True), ((B,), (), False), ((B,), (A,), False))


def sha(text):
    return hashlib.sha256(text if isinstance(text, bytes) else text.encode()).hexdigest()


class TestTheWay(test_kiwiserver.Base):
    """Which machine keeps a data disk's key how (unlock.data_way)."""

    def host(self, **more):
        hosts = {"ring": {"role": "node", "network": {"dhcp": False, "address": "192.168.1.10/24", "gateway": "192.168.1.1"},
                          "node": {"vpn": False, "modules": ["tang"], "tang": {"rings": {"home": 7500}}}},
                 "x": dict({"role": "bare", "network": {"dhcp": False, "address": "192.168.1.20/24", "gateway": "192.168.1.1"},
                            "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}, **more)}
        return self.fleet({"defaults": self.base_defaults(), "hosts": hosts}).hosts["x"]

    def test_tang_file_or_not_encrypted(self):
        enc = {"target": "debian", "debian": {"encrypt": True}}
        for more, way in (({"target": "debian", "debian": {"encrypt": False}}, ""),             # a plain system disk: no key may lie there
                          (enc, "file"),                                                        # encrypted, no Tang server
                          (dict(enc, encryption=False), ""),                                    # the machine says: not encrypted
                          (dict(enc, unlock={"rings": ["home"]}), "tang"),                      # it opens with Tang servers
                          (dict(enc, unlock={"rings": ["home"], "at_boot": "on-demand"}), "tang"),      # its Tang servers silent for it
                          # a Tang server that somebody forwards to its boot system answers nothing once it runs
                          (dict(enc, unlock={"rings": ["home"], "via": {"home": "http://127.0.0.1:7500"}}), "file"),
                          (dict(enc, unlock={"rings": ["home"], "via": {"home": "http://203.0.113.9:7611"}}), "tang")):
            h = self.host(**more)
            self.assertEqual(unlock.data_way(h), way, more)
            self.assertEqual(unlock.data_rows(h), [("/mnt/data", way)] if way else [], more)

    def test_the_role_script_says_the_way_and_never_a_key(self):
        """Neither as it is sent over SSH nor as the machine's pieces bring it (the folder's form)."""
        for more, row in (({"target": "debian", "debian": {"encrypt": True}}, "1 file"),
                          ({"target": "debian", "debian": {"encrypt": True}, "unlock": {"rings": ["home"]}}, "1 tang"),
                          ({"target": "debian", "debian": {"encrypt": False}}, "0 -")):
            h = self.host(**more)
            key = unlock.data_key(h, "/mnt/data")
            script = self.render(h.fleet, "x")
            self.assertIn("/dev/disk/by-id/ata-A /mnt/data xfs %s\nKS_MOUNTS" % row, script)
            for text in (key, util.b64(key)):
                self.assertNotIn(text, script, row)
            part = script[script.index("\nks_data_mounts() {"):script.rindex("\nKS_MOUNTS")]      # (elsewhere a tool decodes what it is given)
            self.assertNotIn("base64 -d", part, row)

    def test_the_role_takes_no_name_of_kiwi_stacks_library(self):
        """Both run in one shell and the later definition wins: the role's step for data disks had the name of the library's list of the
        containers' folders (kiwi-stack 0.12.0), so a change of the container runtime would have copied nothing (29 Dec 2026)."""
        lib = util.read_text(os.path.join(HERE, "..", "roles", "common", "lib.sh"))
        names = lambda text: set(re.findall(r"^\s*(\w+)\(\) *[{(]", text, re.M))      # noqa: E731
        for more in ({"target": "debian", "debian": {"encrypt": True}}, {"target": "ucore"}):
            script = self.render(self.host(**more).fleet, "x")
            self.assertIn(lib.rstrip("\n"), script)
            own = names(script.replace(lib.rstrip("\n"), ""))
            self.assertIn("ks_data_mounts", own)
            self.assertEqual(own & names(lib), set())

    def test_the_key_file_travels_in_the_secrets_bundle(self):
        """A machine that keeps key files gets them with its pieces: a file only root may read, so in the secrets bundle
        (pieces.is_secret), which is encrypted for that machine. A machine bound to Tang servers gets none."""
        from kiwiserver import cli, pieces
        self.assertTrue(pieces.is_secret("kiwi/disks/kiwi-data-mnt-data.key", b"k", 0o600, set()))
        text = util.read_text(cli.__file__)
        self.assertIn('whole["kiwi/disks/%s.key" % unlock.data_name(at)] = (unlock.data_key(host, at).encode(), 0o600)', text)
        self.assertIn('if way == "file":', text)
        self.assertEqual(unlock.data_name("/mnt/data"), "kiwi-data-mnt-data")
        role = "\n".join(rolesmod.mount_lines([("/dev/x", "/mnt/data", "xfs", True)], {"/mnt/data": "file"}))
        self.assertIn('piece=${KS_BUNDLE_DIR:-/nonexistent}/kiwi/disks/kiwi-data$(tr / - <<< "$at").key', role)

    def test_before_the_role_the_keys_go_over_ssh_on_stdin(self):
        h = self.host(target="debian", debian={"encrypt": True}, mounts=["/dev/disk/by-id/ata-A /mnt/data xfs", "LABEL=old /mnt/data2",
                                                                             "UUID=1-2 /mnt/plain xfs plain"])
        ran = []
        with mock.patch.object(remote, "run", lambda tgt, script, data=None, **kw: ran.append((script, data)) or b"key /mnt/data\n"):
            self.assertEqual(unlock.put_data_keys(h, "core@x"), 1)
        script, data = ran[0]
        self.assertEqual(script, unlock.PUT_KEYS_SCRIPT)
        self.assertEqual(data.decode(), "".join("%s %s\n" % (at, util.b64(unlock.data_key(h, at))) for at in ("/mnt/data", "/mnt/data2")))
        self.assertNotIn(unlock.data_key(h, "/mnt/data"), script)
        for more in ({"target": "debian", "debian": {"encrypt": True}, "unlock": {"rings": ["home"]}}, {"target": "debian", "debian": {"encrypt": False}}):
            with mock.patch.object(remote, "run", lambda *a, **kw: self.fail("no key goes to this machine")):
                self.assertEqual(unlock.put_data_keys(self.host(**more), "core@x"), 0)

    def test_apply_brings_the_keys_before_the_role_and_looks_at_the_slots_after_it(self):
        from kiwiserver import cli
        text = util.read_text(cli.__file__)
        one = text[text.index("    def one(h, prefix, after_boot=False, before_role=None):"):]
        self.assertLess(one.index("atrestmod.check(h, tgt)"), one.index("unlock.put_data_keys(h, tgt)"))     # never onto a plain disk
        self.assertLess(one.index("unlock.put_data_keys(h, tgt)"), one.index('remote.put(tgt, script.encode(), "/var/lib/kiwi-server/role.sh"'))
        self.assertLess(one.index("rc, tgt = remote.run_apart(tgt, times + told + run_role("), one.rindex("data_disk_keys(h, tgt)"))
        bind = util.read_text(unlock.__file__)
        bind = bind[bind.index("def bind(host, tgt, servers, force=False):"):bind.index("def data_way(host):")]
        self.assertIn("data_disks(host, tgt, wanted_tree, servers=servers, anew=force, singles=singles)", bind)     # both trees of its system disk


@unittest.skipUnless(all(shutil.which(t) for t in ("sh", "bash", "awk", "base64", "realpath", "timeout")), "sh, bash or coreutils missing")
class OnTheMachine(unittest.TestCase):
    """A folder as a machine: its disks (fake_data_disks.py), its key files, the role's table."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="kiwi-keys-")
        self.addCleanup(shutil.rmtree, self.t, ignore_errors=True)
        for d in ("bin", "keys", "dev", "mapper", "mnt", "run", "etc", "sbin", "units"):
            os.makedirs(os.path.join(self.t, d))
        for tool in TOOLS + (("gnudd",) if shutil.which("gnudd") else ()):         # (Ubuntu 26.04 has GNU's dd by that name)
            write(os.path.join(self.t, "bin", tool), "#!/bin/sh\nexec %s %s %s \"$@\"\n" % (sys.executable, os.path.join(HERE, "fake_data_disks.py"), tool.replace("gnudd", "dd")))
            os.chmod(os.path.join(self.t, "bin", tool), 0o755)
        fake_token.reader(os.path.join(self.t, "bin"), 'clevis luks read-slot -d "$1" -s "$2"')
        self.state = os.path.join(self.t, "state.json")
        self.disks = {}
        self.env = dict(os.environ, PATH=os.path.join(self.t, "bin") + ":" + os.environ["PATH"], FAKE_LUKS=self.state,
                        FAKE_MAPPER=os.path.join(self.t, "mapper"), KS_ETC=os.path.join(self.t, "etc"), KS_SBIN=os.path.join(self.t, "sbin"),
                        KS_SYSTEMD_DIR=os.path.join(self.t, "units"), KS_PLACE_DIR=os.path.join(self.t, "place"), KIWI_DATA_RUN=os.path.join(self.t, "run"))
        self.put(tang=True)

    def p(self, name):
        """A place for a data disk under the test's folder, as the system has it (/mnt itself is a link on some systems,
        and the scripts ask the system: on CoreOS /mnt/data is /var/mnt/data)."""
        return os.path.join(os.path.realpath(self.t), "mnt", name)

    def servers(self, dead=(), now=()):
        """Which Tang servers are away, and whose emergency key is open."""
        s = json.loads(util.read_text(self.state))
        s.update(dead=list(dead), now=list(now))
        write(self.state, json.dumps(s))

    def dev(self, name):
        path = os.path.join(self.t, "dev", name)
        if not os.path.exists(path):
            write(path, "")
        return os.path.realpath(path)

    def put(self, tang=None, **disks):
        """The machine's disks: {name: {luks, slots: [keys], clevis: {slot: urls}, fs, at, gone}}."""
        s = json.loads(util.read_text(self.state)) if os.path.exists(self.state) else {"disks": {}, "tang": True}
        if tang is not None:
            s["tang"] = tang
        for name, d in disks.items():
            keys = d.pop("slots", [])
            one = dict({"uuid": "uuid-" + name, "luks": bool(keys), "clevis": {}, "fs": "", "open": None, "mounted": None}, **d)
            one["slots"] = {str(i): sha(k) for i, k in enumerate(keys)}
            s["disks"][self.dev(name)] = one
        with open(self.state, "w") as f:
            json.dump(s, f)

    def system(self, name):
        """The disk of this name is the one the system is on: / is in its LUKS volume (atrest.OWN_DISKS)."""
        write(os.path.join(self.t, "bin", "lsblk"), "#!/bin/sh\nprintf '/dev/mapper/root crypt\\n%%s disk\\n' '%s'\n" % self.dev(name))
        os.chmod(os.path.join(self.t, "bin", "lsblk"), 0o755)

    def disk(self, name):
        return json.loads(util.read_text(self.state))["disks"][self.dev(name)]

    def opens(self, name, key):
        return sha(key) in self.disk(name)["slots"].values()

    def calls(self, tool=""):
        try:
            return [ln for ln in util.read_text(self.state + ".log").splitlines() if ln.startswith(tool)]
        except OSError:
            return []

    def key_file(self, at, content=None):
        path = os.path.join(self.t, "keys", unlock.data_name(at) + ".key")
        if content is not None:
            write(path, content)
            os.chmod(path, 0o600)
        return path

    def table(self, *rows):
        write(os.path.join(self.t, "keys", "table"), "".join("%s %s %s %s\n" % (unlock.data_name(at), uuid, at, way) for at, uuid, way in rows))

    def role_script(self, rows, ways, bundle=None):
        """The role's part for these data disks (none: what it does without any), on this machine's stand-ins."""
        lines = "\n".join(rolesmod.mount_lines(rows, ways, bundle))
        # (-E and the trap: as in the role, where a command that fails inside <(…) says that the role stopped)
        return ("set -Eeuo pipefail\ntrap 'echo \"the role stopped: $BASH_COMMAND\" >> %s' ERR\n" % os.path.join(self.t, "stopped") + "ks_die() { echo \"died: $*\"; exit 1; }\nks_say() { echo \":: $*\"; }\n"
                  + lines.replace("$etc/kiwi-server/disks", os.path.join(self.t, "keys")).replace("/dev/mapper/", os.path.join(self.t, "mapper") + "/")
                  .replace("== /dev/disk/by-id/*", "== %s*" % self.dev(""))
                  + "\nks_data_mounts\n")

    def run_role(self, rows, ways, bundle=None):
        script = self.role_script(rows, ways)
        env = dict(self.env, **({"KS_BUNDLE_DIR": bundle} if bundle else {}))
        write(os.path.join(self.t, "role.sh"), script)
        r = subprocess.run(["bash", os.path.join(self.t, "role.sh")], env=env, capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            self.assertFalse(os.path.exists(os.path.join(self.t, "stopped")) and util.read_text(os.path.join(self.t, "stopped")), r.stdout)
        return r

    def etc(self, name):
        return util.read_text(os.path.join(self.t, "etc", name))

    def cut_at(self, what):
        path = self.env["FAKE_LUKS"]
        s = json.loads(util.read_text(path))
        s["cut"] = what
        write(path, json.dumps(s))

    def run_slots(self, rows, pw=PW, old=(), tree=TREE):
        head = [pw, str(len(old))] + list(old)
        if tree is not None:
            head += [json.dumps(tree, separators=(",", ":")), str(tree["t"]), "".join(u + " " for u in sorted(set(unlock.tang_urls(tree))))]
        else:
            head += ["", "", ""]
        r = subprocess.run(["sh", "-c", self.here(unlock.DATA_SCRIPT)], input="\n".join(head + ["%s %s %s" % row for row in rows]) + "\n",
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        said = {}
        self.opened = []            # (the disks its LUKS password opens: luks.data_ids)
        for ln in r.stdout.splitlines():
            _d, at, words = ln.split(" ", 2)
            if words.startswith("opens "):
                self.opened.append(words.split()[1])
            else:
                said.setdefault(at, []).append(words)
        return said

    def low_memory(self):
        s = json.loads(util.read_text(self.state))
        s["low_memory"] = True
        write(self.state, json.dumps(s))

    def here(self, script):
        """A script of the product with this folder in place of the machine's own places. A stand-in disk is a file,
        so the test for a block device asks for a file."""
        return (script.replace("/etc/kiwi-server/disks", os.path.join(self.t, "keys")).replace("/run/kiwi-luks", os.path.join(self.t, "run", "kiwi-luks"))
                .replace('[ -b "$dev" ]', '[ -e "$dev" ]').replace('[ ! -b "$dev" ]', '[ ! -e "$dev" ]')
                .replace("/dev/mapper/", os.path.join(self.t, "mapper") + "/").replace(luks.DATA_OPENER, os.path.join(self.t, "sbin", "none")))


class TestTheKeySlots(OnTheMachine):
    """unlock.DATA_SCRIPT: after the role, each encrypted data disk gets the key slots its machine's way asks for."""

    def test_listing_failures_cannot_complete_a_disk_rotation(self):
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        tool = os.path.join(self.t, "bin", "clevis")
        normal = util.read_text(tool)
        old = {"1": {"cfg": json.dumps(TREE), "tree": TREE, "key": "old"}}
        for when, fault in (("before", "exit 1"), ("before", "exit 0"), ("before", "echo '1: sss {}'; exit 1"),
                            ("after", "echo '2: sss {}'; exit 1"), ("after", "exit 0"), ("after", "echo '3: sss {}'")):
            with self.subTest(when=when, fault=fault):
                self.put(a={"slots": [PW, "old"], "clevis": old})
                write(tool, normal.replace("exec ", '''
if [ "$2" = list ]; then
    if [ -e "$FAKE_LUKS.seen" ]; then when=after; else when=before; touch "$FAKE_LUKS.seen"; fi
    if [ "$when" = %s ]; then %s; fi
fi
exec ''' % (when, fault)))
                said = self.run_slots([(at, "tang", "stale")])[at]
                os.remove(self.state + ".seen")
                self.assertFalse({"bound", "bound now"} & set(said), said)
                self.assertTrue(self.opens("a", "old"))
                if when == "before":
                    self.assertEqual(self.disk("a")["clevis"], old)

    def test_a_luks1_disk_gets_its_first_binding(self):
        """Clevis lists a LUKS1 disk without a binding with exit status 1 (tried on Debian 13, Ubuntu 26.04 and Fedora 45): it has none, and is
        not one that could not be read. A new LUKS2 disk: exit status 0, and nothing said."""
        at = self.p("data")
        for kind in (True, 1):
            with self.subTest(luks=kind):
                self.table((at, "uuid-a", "tang"))
                self.put(a={"slots": [PW], "luks": kind})
                self.assertEqual(self.run_slots([(at, "tang", "-")])[at][-2:], ["bound now", "bound"])
                self.assertEqual(len(self.disk("a")["clevis"]), 1)
                self.table((at, "uuid-a", "file"))
                self.put(a={"slots": [PW], "luks": kind})
                self.assertEqual(self.run_slots([(at, "file", util.b64("file"))], tree=None)[at][-1], "file")

    def test_a_cut_between_the_new_binding_and_the_end_of_the_old_one(self):
        """Both are on the disk then. In a header of 16 KB there is no room for a third: every later apply said so, and changed nothing (seen with
        the real Clevis on 31 Dec 2026). One that opens the disk stays, the other makes room."""
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        cfg = json.dumps(TREE, separators=(",", ":"))
        both = {n: {"cfg": cfg, "tree": TREE, "key": k} for n, k in (("1", "one"), ("2", "two"))}
        for tang, left in ((True, 1), (False, 2)):      # (none answers: both stay, and it says so)
            with self.subTest(tang=tang):
                self.put(tang=tang, a={"slots": [PW, "one", "two"], "clevis": both, "each": 5500})
                said = self.run_slots([(at, "tang", "stale")])[at]
                self.assertEqual(said[-1], "bound" if tang else "failed The new binding does not fit the LUKS header.")
                self.assertEqual(len(self.disk("a")["clevis"]), left)
                self.assertTrue(self.opens("a", PW))

    def test_first_binding_requires_proof_even_without_a_key_file(self):
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        self.put(a={"slots": [PW]})
        self.servers(dead=[B], now=[A])
        said = self.run_slots([(at, "tang", "-")], tree=EMERGENCY)[at]
        self.assertFalse({"bound", "bound now"} & set(said), said)
        self.assertTrue(self.opens("a", PW))
        self.assertTrue(self.calls("clevis decrypt"))

    def test_a_tang_server_that_is_away_costs_no_write_to_the_header(self):
        """The control node tries again by itself: a binding was made and removed at every try, without an end (four writes each, real Clevis,
        31 Dec 2026)."""
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        cfg = json.dumps(TREE, separators=(",", ":"))
        for bound in ({}, {"1": {"cfg": cfg, "tree": TREE, "key": "one"}}):
            with self.subTest(bound=bool(bound)):
                write(self.state + ".log", "")
                self.put(a={"slots": [PW, "one"][:1 + len(bound)], "clevis": bound})
                self.servers(dead=[B], now=[A])
                before = self.disk("a")
                for _ in range(2):
                    said = self.run_slots([(at, "tang", "stale" if bound else "-")], tree=EMERGENCY)[at]
                    self.assertEqual(said, ["waits its new Tang servers do not give its key from this machine now"])
                self.assertEqual(self.disk("a"), before)
                self.assertFalse([c for c in self.calls("clevis luks") if c.split()[2] in ("bind", "unbind")])

    def test_the_tang_servers_answer_for_the_proof_beside_one_that_is_forwarded(self):
        """One of [home, away] opens the disk, and `away` reaches the machine through a forwarded port alone. On demand `home` is silent: nobody
        had it answer for the proof, and the data disk was never bound."""
        at = self.p("data")
        for ring, via in (("away", {"away": "http://127.0.0.1:7600"}), (unlock.OPERATOR, {unlock.OPERATOR: "http://127.0.0.1:7600"})):
            with self.subTest(ring=ring):
                self.table((at, "uuid-a", "tang"))
                self.put(a={"slots": [PW]}, tang=False)
                h = mock.Mock(cfg={"unlock": {"rings": ["home", ring], "threshold": 1, "via": via}}, relay_urls={})
                h.name = "lime"
                self.assertFalse(unlock.forwarded(h))
                pins = [dict(TREE["pins"]["tang"][0]), {"url": "http://127.0.0.1:7600", "adv": {"keys": []}}]

                def run(tgt, script, data):
                    return subprocess.run(["sh", "-c", self.here(script)], input=data, capture_output=True, env=self.env, check=True, timeout=30).stdout
                with mock.patch.object(unlock, "data_rows", return_value=[(at, "tang")]), mock.patch.object(luks, "current_key", return_value=PW), \
                        mock.patch.object(luks, "earlier_keys", return_value=[]), mock.patch.object(luks, "note_data"), mock.patch.object(remote, "run", run), \
                        mock.patch.object(unlock, "pins", return_value=pins), mock.patch("kiwiserver.tangkeys.lend", side_effect=lambda *a, **k: self.put(tang=True)), \
                        mock.patch("kiwiserver.tangkeys.unlend", side_effect=lambda *a, **k: self.put(tang=False)):
                    self.assertEqual(unlock.data_disks(h, "t", servers={}), {at: "bound"})
                self.assertEqual(len(self.disk("a")["clevis"]), 1)

    def test_the_list_fails_after_a_cut_was_cleaned_up(self):
        """An empty list is no disk without a binding: a third one was made."""
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        cfg = json.dumps(TREE, separators=(",", ":"))
        self.put(a={"slots": [PW, "one", "two"], "clevis": {n: {"cfg": cfg, "tree": TREE, "key": k} for n, k in (("1", "one"), ("2", "two"))}})
        clevis = os.path.join(self.t, "bin", "clevis")
        write(clevis, util.read_text(clevis).replace("exec ", 'case "$1 $2" in "luks unbind") : > "%s/did" ;; "luks list") [ ! -e "%s/did" ] || exit 1 ;; esac\nexec '
                                                     % (self.t, self.t)))
        self.assertEqual(self.run_slots([(at, "tang", "stale")])[at], ["failed The bindings in the LUKS header could not be checked."])
        self.assertEqual(len(self.disk("a")["clevis"]), 1)
        self.assertFalse([c for c in self.calls("clevis luks bind")])

    def test_failed_listing_cannot_unbind_a_disk_with_a_key_file(self):
        at = self.p("data")
        self.table((at, "uuid-a", "file"))
        self.put(a={"slots": [PW, "old"], "clevis": {"1": {"cfg": json.dumps(TREE), "key": "old"}}})
        write(os.path.join(self.t, "bin", "clevis"), '#!/bin/sh\nif [ "$2" = list ]; then echo "1: sss {}"; exit 1; fi\n'
              + util.read_text(os.path.join(self.t, "bin", "clevis")))
        said = self.run_slots([(at, "file", util.b64("file"))], tree=None)[at]
        self.assertNotIn("file", said)
        self.assertTrue(self.opens("a", "old"))

    def test_the_emergency_key_alone_replaces_nothing(self):
        """Two Tang servers required: neither the old binding of a data disk nor its key file goes while the emergency key of one of them is all
        that opens the new one."""
        at, old = self.p("data"), {"1": {"cfg": '{"t":1,"pins":{"tang":[{"url":"http://old"}]}}', "key": "old"}}
        self.table((at, "uuid-a", "tang"))
        for dead, now, bound in FOUR:
            with self.subTest(dead=dead, now=now):
                self.put(a={"slots": [PW, "old"], "clevis": old})
                self.servers(dead, now)
                said = self.run_slots([(at, "tang", "-")], tree=EMERGENCY)[at]
                self.assertEqual(said[-1], "bound" if bound else "waits its new Tang servers do not give its key from this machine now")
                self.assertEqual([c["key"] for c in self.disk("a")["clevis"].values()] == ["old"], not bound)
                self.assertTrue(self.opens("a", PW))
            with self.subTest(dead=dead, now=now, first="its key file goes"):
                kf = self.key_file(at, "file")
                self.put(a={"slots": [PW, "file"], "clevis": {}})
                said = self.run_slots([(at, "tang", "-")], tree=EMERGENCY)[at]
                self.assertEqual(said[-1], "bound" if bound else "waits its new Tang servers do not give its key from this machine now")
                self.assertEqual((os.path.exists(kf), self.opens("a", "file")), (not bound, not bound))
                self.assertEqual(len(self.disk("a")["clevis"]), int(bound))

    def test_a_disk_is_named_as_the_settings_name_it(self):
        """/mnt is a link to /var/mnt on CoreOS: the answer named the disk by the real path, and whoever asked did not find it."""
        os.symlink(os.path.join(os.path.realpath(self.t), "mnt"), os.path.join(self.t, "link"))
        self.put(a={"slots": [PW]})
        self.table((self.p("data"), "uuid-a", "tang"))
        at = os.path.join(self.t, "link", "data")
        self.assertEqual(list(self.run_slots([(at, "tang", "-"), (os.path.join(self.t, "link", "none"), "tang", "-")]).items()),
                         [(at, ["bound now", "bound"]), (os.path.join(self.t, "link", "none"), ["absent"])])

    def test_the_token_is_measured_before_binding_each_disk(self):
        disks = {"a": {"slots": [PW], "area": 16384}, "b": {"slots": [PW], "area": 65536},
                 "c": {"slots": [PW], "area": 65536, "used": 60000}, "d": {"slots": [PW], "dump_fails": True}}
        self.put(**disks)
        self.table(*[(self.p(n), "uuid-" + n, "tang") for n in disks])
        tree = {"t": 1, "pins": {"tang": [{"url": URL, "adv": {"key": "x" * 14000}}]}}
        said = self.run_slots([(self.p(n), "tang", "-") for n in disks], tree=tree)
        self.assertEqual([n for n in disks if self.disk(n)["clevis"]], ["b"])
        self.assertEqual(len([s for s in self.calls("clevis") if "luks bind" in s]), 1)
        for n in "acd":
            self.assertTrue(self.opens(n, PW))
            self.assertIn("LUKS header", said[self.p(n)][-1])
        self.assertIn("could not be checked.", said[self.p("d")][-1])

    def test_only_the_second_way_does_not_fit_on_a_data_disk(self):
        at = self.p("data")
        self.put(a={"slots": [PW]})
        self.table((at, "uuid-a", "tang"))
        self.run_slots([(at, "tang", "-")])
        before = self.disk("a")
        clevis = os.path.join(self.t, "bin", "clevis")
        tool = util.read_text(clevis)
        h = mock.Mock(cfg={"unlock": {"rings": ["home"], "threshold": 1}}, relay_urls={"home": ["http://second"]})
        h.name = "lime"
        pins = [dict(TREE["pins"]["tang"][0], also=h.relay_urls["home"])]

        def run(tgt, script, data):
            return subprocess.run(["sh", "-c", self.here(script)], input=data, capture_output=True, env=self.env, check=True, timeout=30).stdout
        with mock.patch.object(unlock, "data_rows", return_value=[(at, "tang")]), mock.patch.object(luks, "current_key", return_value=PW), \
                mock.patch.object(luks, "earlier_keys", return_value=[]), mock.patch.object(luks, "note_data"), mock.patch.object(remote, "run", run), \
                mock.patch.object(unlock, "pins", return_value=pins), mock.patch("kiwiserver.tangkeys.lend"), \
                mock.patch("kiwiserver.tangkeys.unlend"), mock.patch.object(util, "warn") as warn:
            self.put(tang=False)      # the extra way fits but the proof fails
            self.assertTrue(unlock.data_disks(h, "t", servers={})[at].startswith("waits "))
            self.assertEqual(self.disk("a"), before)
            self.put(tang=True)
            write(clevis, tool.replace("exec ", 'case "$*" in *second*) head -c 15000 /dev/zero | tr "\\0" x; exit 0 ;; esac\nexec '))
            for force in (False, True):
                self.assertEqual(unlock.data_disks(h, "t", servers={}, anew=force), {at: "bound"})
                self.assertEqual(self.disk("a") != before, force)     # only a rotation replaces the old binding
                self.assertTrue(self.opens("a", PW))
            self.assertEqual(warn.call_count, 3)

    def test_a_new_disk_of_a_machine_with_tang_servers_is_bound_and_its_key_file_goes(self):
        """As the role leaves it: one key slot, the key file's. Then: the machine's LUKS password, the Tang binding, and
        only when the Tang servers gave its key from the machine just now, the key file and its slot go."""
        self.put(a={"slots": ["made-on-the-machine"]})
        kf = self.key_file(self.p("data"), "made-on-the-machine")
        self.table((self.p("data"), "uuid-a", "tang"))
        said = self.run_slots([(self.p("data"), "tang", "-")])
        self.assertEqual((said[self.p("data")], self.opened), (["password added", "bound now", "bound"], ["uuid-a"]))
        d = self.disk("a")
        self.assertTrue(self.opens("a", PW))
        self.assertFalse(self.opens("a", "made-on-the-machine"))                # its slot is gone,
        self.assertFalse(os.path.exists(kf))                                    # and so is the file
        self.assertEqual(len(d["slots"]), 2)                                    # the LUKS password and the Tang binding
        self.assertEqual([json.loads(c["cfg"])["pins"]["tang"][0]["url"] for c in d["clevis"].values()], [URL])
        calls = self.calls("c")
        order = [next(i for i, c in enumerate(calls) if what in c) for what in ("luksAddKey", "luks bind", "luks pass", "luksRemoveKey")]
        self.assertEqual(order, sorted(order))                                  # each new way in before the old one goes
        self.assertEqual(self.run_slots([(self.p("data"), "tang", "-")])[self.p("data")], ["bound"])      # a second run changes nothing
        self.assertEqual(self.disk("a"), d)

    def test_a_machine_low_on_memory(self):
        """cryptsetup's warning comes before the key that Clevis prints (backlog 464): the key file stayed for good then."""
        self.put(a={"slots": ["made-on-the-machine"]})
        self.low_memory()
        kf = self.key_file(self.p("data"), "made-on-the-machine")
        self.table((self.p("data"), "uuid-a", "tang"))
        self.assertEqual(self.run_slots([(self.p("data"), "tang", "-")])[self.p("data")][-1], "bound")
        self.assertFalse(os.path.exists(kf))
        self.assertTrue(self.opens("a", PW))

    def test_the_key_file_stays_while_the_tang_servers_do_not_give_the_key(self):
        """Clevis binds without asking a Tang server (the advertisement comes along). A Tang server the machine cannot
        reach would lock the disk at the next start: the key file and its slot stay until it answered from there."""
        self.put(tang=False, a={"slots": ["made-on-the-machine"]})
        kf = self.key_file(self.p("data"), "made-on-the-machine")
        self.table((self.p("data"), "uuid-a", "tang"))
        said = self.run_slots([(self.p("data"), "tang", "-")])
        self.assertEqual(said[self.p("data")][-1], "waits its new Tang servers do not give its key from this machine now")
        self.assertTrue(os.path.exists(kf) and self.opens("a", "made-on-the-machine") and self.opens("a", PW))
        # (the binding goes again: the next apply took it for right, had no Tang server answer for a machine On demand, and the key file stayed for good)
        self.assertEqual(len(self.disk("a")["clevis"]), 0)
        self.put(tang=True)
        self.assertEqual(self.run_slots([(self.p("data"), "tang", "-")])[self.p("data")][-2:], ["bound now", "bound"])
        self.assertFalse(os.path.exists(kf) or self.opens("a", "made-on-the-machine"))
        self.assertEqual(len(self.disk("a")["clevis"]), 1)                      # bound once, not twice

    def test_without_a_luks_password_or_a_tree_nothing_goes(self):
        self.put(a={"slots": ["made-on-the-machine"]})
        kf = self.key_file(self.p("data"), "made-on-the-machine")
        self.table((self.p("data"), "uuid-a", "tang"))
        self.assertEqual(self.run_slots([(self.p("data"), "tang", "-")], tree=None)[self.p("data")][-1], "waits its Tang servers were not asked")
        self.assertEqual(self.run_slots([(self.p("data"), "tang", "-")], pw="")[self.p("data")][-1], "waits the machine has no LUKS password on record")
        self.assertTrue(os.path.exists(kf) and self.opens("a", "made-on-the-machine"))

    def test_a_binding_to_other_tang_servers_is_replaced(self):
        self.put(a={"slots": [PW]})
        self.table((self.p("data"), "uuid-a", "tang"))
        self.run_slots([(self.p("data"), "tang", "-")], tree={"t": 1, "pins": {"tang": [{"url": "http://192.168.1.99:7500", "adv": {}}]}})
        self.assertIn("192.168.1.99", json.dumps(self.disk("a")["clevis"]))
        said = self.run_slots([(self.p("data"), "tang", "-")])
        self.assertEqual(said[self.p("data")], ["bound now", "bound"])
        bound = self.disk("a")["clevis"]
        self.assertEqual(len(bound), 1)
        self.assertNotIn("192.168.1.99", json.dumps(bound))
        self.assertTrue(self.opens("a", PW))

    def test_a_binding_goes_only_when_the_new_tang_servers_gave_the_key(self):
        """Clevis binds with the advertisement it is handed and asks no Tang server: the disk lost the binding that
        opened it to one that never had."""
        at = self.p("data")
        old = {"cfg": '{"t":1,"pins":{"tang":[{"url":"http://192.168.1.9:7500"}]}}', "key": "the-old-binding"}
        self.put(tang=False, a={"slots": [PW, "the-old-binding"], "clevis": {"1": old}, "fs": "xfs"})
        self.table((at, "uuid-a", "tang"))
        for answer in ("", "the-old-binding"):
            self.put(tang=bool(answer))
            self.env["FAKE_PASS"] = answer
            said = self.run_slots([(at, "tang", "-")])
            self.assertIn("waits", said[at][-1])
            self.assertEqual(self.disk("a")["clevis"], {"1": old})
            self.assertEqual(len(self.disk("a")["slots"]), 2)
        del self.env["FAKE_PASS"]
        self.assertEqual(self.run_slots([(at, "tang", "-")])[at], ["bound now", "bound"])
        self.assertIn(URL, json.dumps(self.disk("a")["clevis"]))
        self.assertNotIn("192.168.1.9", json.dumps(self.disk("a")["clevis"]))

    def test_a_binding_to_tang_keys_that_are_gone_is_made_anew(self):
        """A data disk that was not plugged in while its Tang server's keys were rotated: the same URL, so it counted as
        bound, and it stayed locked at each start for good."""
        at = self.p("data")
        old = {"cfg": '{"t":1,"pins":{"tang":[{"url":"%s"}]}}' % URL, "key": "the-old-binding", "old_keys": True}
        self.put(tang=False, a={"slots": [PW, "the-old-binding"], "clevis": {"1": old}, "fs": "xfs"})
        self.table((at, "uuid-a", "tang"))
        self.assertEqual(self.run_slots([(at, "tang", "-")])[at], ["waits its Tang servers do not give its key from this machine now"])
        self.assertEqual(self.disk("a")["clevis"], {"1": old})                  # (none answers: nothing is written to its header)
        self.assertFalse([c for c in self.calls("clevis") if "luks bind" in c])
        self.put(tang=True)
        self.assertEqual(self.run_slots([(at, "tang", "-")])[at], ["bound now", "bound"])
        bound = self.disk("a")["clevis"]
        self.assertEqual([c.get("old_keys") for c in bound.values()], [None])
        self.assertFalse(self.opens("a", "the-old-binding"))
        self.assertTrue(self.opens("a", PW))

    def test_a_machine_with_a_key_file_gets_its_luks_password_too(self):
        self.put(a={"slots": ["key-from-the-seed"]})
        kf = self.key_file(self.p("data"), "key-from-the-seed")
        self.table((self.p("data"), "uuid-a", "file"))
        said = self.run_slots([(self.p("data"), "file", util.b64("key-from-the-seed"))], tree=None)
        self.assertEqual(said[self.p("data")], ["password added", "file"])
        self.assertTrue(self.opens("a", PW) and self.opens("a", "key-from-the-seed") and os.path.exists(kf))
        self.assertEqual(self.run_slots([(self.p("data"), "file", util.b64("key-from-the-seed"))], tree=None)[self.p("data")], ["file"])
        self.assertTrue(self.opens("a", "key-from-the-seed"))                   # (the same key again never costs its slot)
        self.assertNotIn("luksRemoveKey", " ".join(self.calls("cryptsetup")))
        self.assertNotIn("cmp ", unlock.DATA_SCRIPT)                            # (not on every machine: the test image has none)

    def test_a_new_seed_changes_the_key_on_the_disk_before_the_file(self):
        """The key comes from the seed, and a new seed gives another one. Written over the old file, it opened nothing
        at the next start, and the apps started on an empty folder."""
        self.put(a={"slots": ["key-from-the-old-seed", PW]})
        kf = self.key_file(self.p("data"), "key-from-the-old-seed")
        self.table((self.p("data"), "uuid-a", "file"))
        write(os.path.join(self.t, "bin", "sync"), "#!/bin/sh\necho \"sync $*\" >> %s.log\nexec %s \"$@\"\n" % (self.state, shutil.which("sync")))
        os.chmod(os.path.join(self.t, "bin", "sync"), 0o755)
        said = self.run_slots([(self.p("data"), "file", util.b64("key-from-the-new-seed"))], tree=None)
        self.assertEqual(said[self.p("data")], ["key changed", "file"])
        # the new name of the file is on the disk for good before the old key's slot goes (a power cut between the two)
        did = ["slot removed" if "luksRemoveKey" in c else "synced" for c in self.calls() if "luksRemoveKey" in c or c == "sync " + os.path.dirname(kf)]
        self.assertEqual(did[:2], ["synced", "slot removed"])
        self.assertEqual(util.read_text(kf), "key-from-the-new-seed")
        self.assertEqual(oct(os.stat(kf).st_mode & 0o777), "0o600")
        self.assertTrue(self.opens("a", "key-from-the-new-seed") and not self.opens("a", "key-from-the-old-seed"))
        add = next(i for i, c in enumerate(self.calls("cryptsetup")) if "luksAddKey" in c)
        remove = next(i for i, c in enumerate(self.calls("cryptsetup")) if "luksRemoveKey" in c)
        self.assertLess(add, remove)

    def test_a_machine_that_names_no_tang_server_any_more_gets_its_key_file_back(self):
        self.put(a={"slots": [PW]})
        self.table((self.p("data"), "uuid-a", "tang"))
        self.run_slots([(self.p("data"), "tang", "-")])
        self.assertEqual(len(self.disk("a")["clevis"]), 1)
        said = self.run_slots([(self.p("data"), "file", util.b64("key-from-the-seed"))], tree=None)
        self.assertEqual(said[self.p("data")], ["key changed", "unbound", "file"])
        self.assertEqual(self.disk("a")["clevis"], {})
        self.assertTrue(self.opens("a", "key-from-the-seed") and self.opens("a", PW))
        self.assertEqual(util.read_text(self.key_file(self.p("data"))), "key-from-the-seed")

    def test_password_only_can_still_use_an_existing_binding(self):
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        self.put(a={"slots": ["old"], "clevis": {"0": {"cfg": json.dumps(TREE), "key": "old"}}})
        tool = os.path.join(self.t, "bin", "clevis")
        normal = util.read_text(tool)
        write(tool, normal.replace("exec ", 'if [ "$2" = list ]; then echo "0: sss {}"; exit 1; fi\nexec '))
        self.assertEqual(self.run_slots([(at, "password", "-")], tree=None)[at], ["locked"])
        write(tool, normal)
        self.assertEqual(self.run_slots([(at, "password", "-")], tree=None)[at], ["password added", "password"])
        self.assertTrue(self.opens("a", "old") and self.opens("a", PW))

    def test_rotate_luks_puts_the_new_password_in_place_of_the_old_one(self):
        self.put(a={"slots": ["key-file", OLD]}, b={"slots": [OLD, PW]}, c={"slots": [PW]})
        self.key_file(self.p("data"), "key-file")
        self.table((self.p("data"), "uuid-a", "file"), (self.p("data2"), "uuid-b", "tang"), (self.p("data3"), "uuid-c", "tang"))
        rows = [(at, "password", "-") for at in (self.p("data"), self.p("data2"), self.p("data3"))]
        said = self.run_slots(rows, old=[OLD], tree=None)
        self.assertEqual(self.calls("clevis"), [])
        self.assertEqual(said, {self.p("data"): ["password replaced", "password"], self.p("data2"): ["password replaced", "password"],
                                self.p("data3"): ["password"]})
        for name in "abc":
            self.assertTrue(self.opens(name, PW), name)
            self.assertFalse(self.opens(name, OLD), name)                       # the old one opens no disk any more
        self.assertEqual(len(self.disk("a")["slots"]), 2)                       # changed in its slot, none more
        self.assertEqual(len(self.disk("b")["slots"]), 1)                       # (a run cut off before: both were in, the old one went)

    def test_a_disk_nothing_opens_or_that_is_not_there_is_left_alone(self):
        self.put(a={"slots": ["somebody-elses-key"]}, b={"slots": [PW], "gone": True})
        self.table((self.p("data"), "uuid-a", "tang"), (self.p("data2"), "uuid-b", "tang"), (self.p("plain"), "-", "plain"))
        before = self.disk("a")
        said = self.run_slots([(self.p("data"), "tang", "-"), (self.p("data2"), "tang", "-"), (self.p("plain"), "tang", "-"), (self.p("new"), "tang", "-")])
        self.assertEqual(said, {self.p("data"): ["locked"], self.p("data2"): ["missing"], self.p("plain"): ["plain"], self.p("new"): ["absent"]})
        self.assertEqual(self.disk("a"), before)
        self.assertFalse([c for c in self.calls("c") if "luksAddKey" in c or "luks bind" in c or "luksRemoveKey" in c])


class TestRotateLuks(test_kiwiserver.Base):
    def test_the_data_disks_take_the_new_password_with_the_system_disk(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {
            "role": "bare", "target": "debian", "debian": {"encrypt": True}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}}})
        h = f.hosts["x"]
        write(luks.key_file(h), OLD)
        ran, answers = [], {"data": "data /mnt/data password replaced\ndata /mnt/data password\n"}

        def run(tgt, script, data=None, **kw):
            ran.append((script, (data or b"").decode()))
            return b"swapped /dev/sda3\n" if script == luks.SWAP_SCRIPT else answers["data"].encode()
        with mock.patch.object(remote, "run", run):
            luks.renew(h, "core@x")
        new = luks.current_key(h)
        self.assertNotEqual(new, OLD)
        self.assertEqual([s for s, _d in ran], [luks.SWAP_SCRIPT, unlock.DATA_SCRIPT])        # the system disk first
        self.assertEqual(ran[1][1].splitlines()[:3], [new, "1", OLD])                         # the new one in place of the old one
        self.assertEqual(luks.earlier_keys(h), [])
        # a data disk that is not there keeps the old one: said, and the old one stays on record for it
        answers["data"] = "data /mnt/data missing\n"
        with mock.patch.object(remote, "run", run), self.assertRaisesRegex(KiwiError, "its data disk at /mnt/data still opens with the old LUKS password") as e:
            luks.renew(h, "core@x")
        self.assertTrue(util.named(e.exception, "data-disk-old-password"))      # (`rotate luks` does not say "stays as it was" then)
        self.assertEqual(luks.earlier_keys(h), [new])
        self.assertNotEqual(luks.current_key(h), new)                           # the system disk has its new one all the same

    def test_what_kiwi_server_says_and_keeps_of_it(self):
        """unlock.data_disks: the lines of the script, the machine's earlier LUKS passwords (a rotation a disk missed)
        kept until every disk took the present one."""
        h = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {
            "role": "bare", "target": "debian", "debian": {"encrypt": True, "passphrase": PW}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}}}).hosts["x"]
        luks.keep_earlier(h, OLD)
        sent = []

        def run(tgt, script, data=None, **kw):
            sent.append(data.decode())
            return said.encode()
        with mock.patch.object(remote, "run", run):
            said = "data /mnt/data missing\n"
            self.assertEqual(unlock.data_disks(h, "t", password_only=True), {"/mnt/data": "missing"})
            self.assertEqual(sent[-1].splitlines()[:3], [PW, "1", OLD])
            self.assertEqual(sent[-1].splitlines()[-1], "/mnt/data password -")
            self.assertEqual(luks.earlier_keys(h), [OLD])                       # the disk was away: it may still have it
            said = "data /mnt/data password replaced\ndata /mnt/data password added\ndata /mnt/data file\n"
            self.assertEqual(unlock.data_disks(h, "t"), {"/mnt/data": "file"})
            self.assertEqual(sent[-1].splitlines()[-1], "/mnt/data file %s" % util.b64(unlock.data_key(h, "/mnt/data")))
            self.assertEqual(luks.earlier_keys(h), [])                          # every disk has the present one: tried no longer

    def test_an_earlier_password_stays_while_the_role_has_not_set_the_disk_up(self):
        """A machine installed anew, and a LUKS password chosen for it: its data disk has the one of the installation before,
        and there is no table of its disks yet. That password was given up then."""
        h = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {
            "role": "bare", "target": "debian", "debian": {"encrypt": True, "passphrase": PW}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}}}).hosts["x"]
        for said, left in ((b"data /mnt/data absent\n", [OLD]), (b"data /mnt/data plain\n", [])):
            luks.keep_earlier(h, OLD)
            with mock.patch.object(remote, "run", return_value=said):
                unlock.data_disks(h, "t", password_only=True)
            self.assertEqual(luks.earlier_keys(h), left)

    def test_an_earlier_password_is_set_aside_and_still_opens_a_disk_that_was_not_looked_at(self):
        """A disk taken out of the data disks while it was away has an earlier LUKS password. It was deleted once the
        disks that were left had the present one, and nothing opened that disk any more."""
        h = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {
            "role": "bare", "target": "debian", "debian": {"encrypt": True, "passphrase": PW}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}}}).hosts["x"]
        for old in ("older", OLD):                                              # twice on one day: both are kept
            luks.keep_earlier(h, old)
            with mock.patch.object(remote, "run", return_value=b"data /mnt/data password\n"):
                unlock.data_disks(h, "t", password_only=True)
            self.assertEqual(luks.earlier_keys(h), [])
        self.assertEqual(sorted(luks.aside_keys(h)), sorted(["older", OLD]))
        self.assertEqual(luks.current_key(h), PW)
        kept = []
        with mock.patch.object(util, "say"), mock.patch.object(remote, "run", return_value=b"data /mnt/data opened 2\nnow /mnt/data ok tang\n") as run:
            unlock.open_data(h, "t", keep=lambda: kept.append(1))
        tried = run.call_args[0][2].decode().splitlines()
        self.assertEqual((tried[0], tried[1], sorted(tried[2:4])), (PW, "2", sorted(["older", OLD])))
        self.assertEqual((luks.earlier_keys(h), kept), ([tried[3]], [1]))       # and the next apply gives the disk the present one

    def test_rotate_luks_says_which_disk_has_the_old_password(self):
        """It said "the LUKS password stays as it was" of a machine whose system disk had the new one."""
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"x": {"role": "bare", "target": "debian", "debian": {"encrypt": True, "passphrase": PW}}}})
        for error, said in ((util.NamedError("data-disk-old-password", "x: its data disk"), "the LUKS password is new, but not on a data disk: x"),
                            (KiwiError("x: no answer"), "the LUKS password stays as it was: x")):
            with mock.patch.object(luks, "renew", side_effect=error), mock.patch.object(remote, "reach", return_value="t"), \
                    mock.patch.object(cli, "share"), mock.patch.object(cli, "ssh_configure"):
                rc, _out, err = test_kiwiserver.TestManage.run_cli(self, "rotate", f.path, "luks", "x")
            self.assertNotEqual(rc, 0)
            self.assertEqual([ln.split("error: ")[-1] for ln in err.splitlines() if "LUKS password" in ln], [said])


class TestTheSystemDisksOnly(OnTheMachine):
    def test_the_system_disks_scripts_leave_the_data_disks_out(self):
        """A data disk in LUKS opens with the machine's LUKS password too. The scripts that look for the machine's own disk took
        the first one that did: with a data disk listed before it, that one was bound and changed."""
        self.put(a={"slots": [OLD]}, b={"slots": [OLD]}, s={"slots": [OLD]})
        self.system("s")
        before = [self.disk(x) for x in "ab"]

        def run(script, *lines):
            return subprocess.run(["sh", "-c", self.here(script)], input="\n".join(lines) + "\n", env=self.env, capture_output=True, text=True).stdout.split()
        self.assertEqual(run(unlock.LIST_SCRIPT, OLD, "")[:2], ["device", self.dev("s")])
        self.assertEqual(run(luks.SWAP_SCRIPT, OLD, PW, "")[:2], ["swapped", self.dev("s")])
        self.assertEqual([self.disk(x) for x in "ab"], before)
        self.assertEqual(run(unlock.ADD_KEY_SCRIPT, PW, "")[:2], ["already", self.dev("s")])

    def test_the_key_before_the_role_never_goes_over_one_that_is_there(self):
        self.table((self.p("plain"), "-", "plain"))
        kf = self.key_file(self.p("data2"), "the-key-that-opens-it")
        data = "%s %s\n%s %s\n%s %s\n" % (self.p("data"), util.b64("k1"), self.p("data2"), util.b64("another-key"), self.p("plain"), util.b64("k3"))
        os.chmod(os.path.join(self.t, "keys"), 0o755)
        r = subprocess.run(["sh", "-c", self.here(unlock.PUT_KEYS_SCRIPT)], input=data, env=self.env, capture_output=True, text=True)
        self.assertEqual(oct(os.stat(os.path.join(self.t, "keys")).st_mode & 0o777), "0o700")
        self.assertNotIn("0700 /etc/kiwi-server ", unlock.PUT_KEYS_SCRIPT)      # (the folder above it holds what others read)
        self.assertEqual((r.returncode, r.stdout), (0, "key %s\n" % self.p("data")), r.stderr)
        self.assertEqual(util.read_text(self.key_file(self.p("data"))), "k1")
        self.assertEqual(oct(os.stat(self.key_file(self.p("data"))).st_mode & 0o777), "0o600")
        self.assertEqual(util.read_text(kf), "the-key-that-opens-it")           # (a new seed's key: DATA_SCRIPT changes the disk first)
        self.assertEqual(util.read_text(kf + ".net"), "another-key")            # beside it, for the role: does it open the disk, and this one not
        self.assertFalse(os.path.exists(self.key_file(self.p("plain"))))           # a disk that is not in LUKS needs none


class TestTheAgent(OnTheMachine):
    """machineagent's rings(): the disk the system is on is bound as the machine's pieces name it, and its data disks
    that are bound to Tang servers follow the same tree."""

    def rings(self, urls, tree=None):
        import shlex
        s = machineagent.SCRIPT
        body = luks.TANG_ROOM + "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, s, re.S | re.M).group(0)
                                          for f in ("own_disks", "apply_lock", "ring_bind", "rings"))
        eng = os.path.join(self.t, "engine")
        folder = os.path.join(eng, "aa-bb", "kiwi", "unlock")
        os.makedirs(folder, exist_ok=True)
        write(os.path.join(eng, "current"), "aa bb\n")
        tree = tree or {"pins": {"tang": [{"thp": "T" * 43, "url": u} for u in urls]}, "t": 1}
        write(os.path.join(folder, "tree.json"), json.dumps(tree, separators=(",", ":"), sort_keys=True) + "\n")
        write(os.path.join(self.t, "bin", "logger"), '#!/bin/sh\necho "$*" >> "$FAKE_LUKS.logged"\n')
        os.chmod(os.path.join(self.t, "bin", "logger"), 0o755)
        env = dict(self.env, KIWI_AGENT_RUN=os.path.join(self.t, "run"), KIWI_DATA_TABLE=os.path.join(self.t, "keys", "table"),
                   KIWI_BOUND_ANEW=os.path.join(self.t, "anew", "bound"))      # (not the /run of the computer that tests)
        r = subprocess.run(["bash", "-c", "eng=%s\n%s\nrings" % (shlex.quote(eng), body)], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return util.read_text(os.path.join(eng, "rings")).strip()

    def urls(self, name):
        return sorted(p["url"] for c in self.disk(name)["clevis"].values() for p in json.loads(c["cfg"])["pins"]["tang"])

    def test_failed_listing_cannot_confirm_the_data_disk(self):
        self.system("system")
        self.table((self.p("data"), "uuid-data", "tang"))
        cfg = json.dumps(TREE, separators=(",", ":"))
        self.put(**{n: {"slots": [PW, "old"], "clevis": {"1": {"cfg": cfg, "key": "old"}}} for n in ("system", "data")})
        tool = os.path.join(self.t, "bin", "clevis")
        write(tool, util.read_text(tool).replace("exec ", "") + 'case "$*" in *"luks list"*data) exit 1 ;; esac\n')
        self.assertTrue(self.rings([URL]).startswith("waits "))

    def applied(self, have, note=None, last=""):
        """Its system disk as an apply left it, bound to `have`, with the note of that binding (`note`: of another one). `last`: the sum its agent
        noted last. Its Tang servers are silent for it from then on, as On demand."""
        def bound(tree, key):
            self.put(system={"slots": [PW, key], "clevis": {"1": {"tree": tree, "cfg": json.dumps(fake_token.shown(tree), separators=(",", ":")), "key": key}}})
            r = subprocess.run(["sh", "-c", self.here(unlock.LIST_SCRIPT)], input=PW + "\n\n", env=self.env, capture_output=True, text=True)
            return unlock.bound_note(r.stdout, tree)
        eng = os.path.join(self.t, "engine")
        shutil.rmtree(eng, ignore_errors=True)
        os.makedirs(eng)
        self.system("system")
        said = bound(note or have, "its")
        self.assertRegex(said, "^[0-9a-f]{32} [0-9a-f]{32}$")
        bound(have, "its")
        write(os.path.join(eng, "rings.bound"), said + "\n")
        if last:
            write(os.path.join(eng, "rings.sum"), last + "\n")
        s = json.loads(util.read_text(self.state))
        write(self.state, json.dumps(dict(s, silent=True)))

    def tree(self, *keys, need=2, urls=(A, B)):
        from test_datadisk_swapped import adv
        pins = lambda to: [{"url": u, "adv": adv(k)} for u, k in zip(urls, to)]       # noqa: E731
        return unlock.tree_of(pins(keys[:2]), need, pins(keys[2:]) if keys[2:] else None)

    def test_a_binding_that_an_apply_made_is_left_alone(self):
        """It bound the same keys once more within a minute, and that start did not count for Boot SSH any more (the lab, 31 Dec 2026). A machine
        On demand could not: its Tang servers are silent for it, and it said that a restart needs its LUKS password."""
        want = self.tree("k1", "k2", "n1", "n2")
        for last in ("the keys before", ""):
            self.applied(want, last=last)
            before = self.disk("system")
            for _ in range(2):
                self.assertEqual(self.rings([], want), "ok")
            self.assertEqual(self.disk("system"), before)
            self.assertFalse([c for c in self.calls("clevis luks") if " list " not in c and " read-slot " not in c])
            self.assertFalse(os.path.exists(os.path.join(self.t, "anew")))
            self.assertRegex(util.read_text(os.path.join(self.t, "engine", "rings.sum")), "^[0-9a-f]{32}\n$")

    def test_only_that_very_binding_with_these_very_keys_is_left_alone(self):
        """Taken for the wanted one by mistake, it would stay on keys that nobody has any more."""
        want = self.tree("k1", "k2", "n1", "n2")
        others = {"a key": self.tree("k1", "gone", "n1", "n2"), "the emergency key": self.tree("k1", "k2", "n1", "gone"), "how many": self.tree("k1", "k2", need=1),
                  "no emergency key": self.tree("k1", "k2"), "the other's key": self.tree("k2", "k1", "n1", "n2"),
                  "a server": self.tree("k1", "k2", "n1", "n2", urls=(A, URL))}
        for what, have in others.items():
            for note in (None, want):           # (its own note names other keys; the note of the wanted one names another token)
                with self.subTest(what=what, note="of another binding" if note else "its own"):
                    self.applied(have, note=note)
                    before = self.disk("system")
                    self.assertTrue(self.rings([], want).startswith("waits "))      # (silent: it cannot bind it anew now, and says so)
                    self.assertEqual(self.disk("system"), before)
                    self.servers()
                    write(self.state, util.read_text(self.state).replace('"silent": true', '"silent": false'))
                    os.unlink(os.path.join(self.t, "engine", "rings.tried"))
                    self.assertEqual(self.rings([], want).split()[0], "bound")
                    self.assertEqual([c["tree"] for c in self.disk("system")["clevis"].values()], [want])

    def test_ask_before_writing_the_header(self):
        self.system("system")
        self.put(system={"slots": [PW, "old"], "clevis": {"1": {"cfg": json.dumps(TREE), "key": "old"}}})
        self.servers([B], [A])     # only the emergency key answers
        for _ in range(2):
            self.assertTrue(self.rings([], EMERGENCY).startswith("waits "))
            os.utime(os.path.join(self.t, "engine", "rings.tried"), (1, 1))
        self.assertFalse(self.calls("clevis luks bind") + self.calls("clevis luks unbind"))
        self.assertFalse(os.path.exists(os.path.join(self.t, "anew")))
        self.assertEqual(len(util.read_text(self.state + ".logged").splitlines()), 1)
        self.servers()
        self.assertTrue(self.rings([], EMERGENCY).startswith("bound "))
        self.assertEqual(len(self.calls("clevis luks unbind")), 1)

    def test_a_note_or_a_token_that_cannot_be_read_counts_for_nothing(self):
        want = self.tree("k1", "k2")
        reader = os.path.join(self.t, "bin", "clevis-luks-common-functions")
        reads = util.read_text(reader)
        for spoil in ("no note", "half a note", "no token", "an empty token"):
            with self.subTest(spoil=spoil):
                write(reader, reads)
                self.applied(want)
                note = os.path.join(self.t, "engine", "rings.bound")
                if spoil == "no note":
                    os.unlink(note)
                elif spoil == "half a note":
                    write(note, util.read_text(note).split()[0] + "\n")
                else:
                    fake_token.reader(os.path.join(self.t, "bin"), "false" if spoil == "no token" else "true")
                self.assertTrue(self.rings([], want).startswith("waits "))

    def test_the_binding_of_a_luks1_system_disk(self):
        """Its header has no tokens, so its apply cannot note the keys. It is taken for right at the first look, and from then on by the keys noted
        there. Without that, it waited for good while its Tang servers were silent (On demand)."""
        want = self.tree("k1", "k2", "n1", "n2")
        self.applied(want)
        os.unlink(os.path.join(self.t, "engine", "rings.bound"))
        s = json.loads(util.read_text(self.state))
        s["disks"][self.dev("system")]["luks"] = 1
        write(self.state, json.dumps(s))
        r = subprocess.run(["sh", "-c", self.here(unlock.LIST_SCRIPT)], input=PW + "\n\n", env=self.env, capture_output=True, text=True)
        self.assertEqual(unlock.bound_note(r.stdout, want), "")
        before = self.disk("system")
        for _ in range(2):
            self.assertEqual(self.rings([], want), "ok")
        self.assertEqual(self.disk("system"), before)
        self.assertTrue(self.rings([], self.tree("k1", "new", "n1", "n2")).startswith("waits "))         # (other keys are noticed)

    def test_a_token_that_is_not_clevis_own_stops_no_apply(self):
        want = self.tree("k1", "k2")
        self.applied(want)
        r = subprocess.run(["sh", "-c", self.here(unlock.LIST_SCRIPT)], input=PW + "\n\n", env=self.env, capture_output=True, text=True)
        note = unlock.bound_note(r.stdout, want)
        self.assertRegex(note, "^[0-9a-f]{32} [0-9a-f]{32}$")
        for odd in ('{"type": "other", "keyslots": ["9"], "jwe": 7}', '{not json}', '{"keyslots": 1}', '{"keyslots": ["1"], "jwe": "x"}'):
            self.assertEqual(unlock.bound_note(r.stdout + "token %s\n" % odd, want), note, odd)

    def test_what_clevis_said_of_a_binding_that_did_not_take_is_in_its_word(self):
        want = self.tree("k1", "k2")
        self.applied(self.tree("k0", "k2"))
        self.servers()
        write(self.state, util.read_text(self.state).replace('"silent": true', '"silent": false'))
        clevis = os.path.join(self.t, "bin", "clevis")
        write(clevis, util.read_text(clevis).replace("exec ", 'if [ "$2" = bind ]; then echo "Error: what is wrong here" >&2; exit 1; fi\nexec '))
        before = self.disk("system")
        self.assertEqual(self.rings([], want), "waits The new Tang binding did not take: Error: what is wrong here")
        self.assertEqual(self.disk("system"), before)

    def test_the_emergency_key_alone_moves_no_disk(self):
        """Two Tang servers required: neither disk goes to its new binding while the emergency key of one is all that opens it."""
        old = {"1": {"cfg": '{"t":1,"pins":{"tang":[{"url":"http://old"}]}}', "key": "old"}}
        self.system("system")
        self.table((self.p("data"), "uuid-data", "tang"))
        for dead, now, bound in FOUR:
            with self.subTest(dead=dead, now=now):
                shutil.rmtree(os.path.join(self.t, "engine"), ignore_errors=True)
                self.put(**{n: {"slots": [PW, "old"], "clevis": old} for n in ("system", "data")})
                self.servers(dead, now)
                self.assertEqual(self.rings([], EMERGENCY).split()[0], "bound" if bound else "waits")
                self.assertEqual([c["key"] for c in self.disk("system")["clevis"].values()] == ["old"], not bound)
                self.assertEqual(len(self.disk("system")["clevis"]), 1)
        # its system disk has the new binding: the data disk by itself
        cfg = json.dumps(fake_token.shown(EMERGENCY), separators=(",", ":"))
        for dead, now, bound in FOUR:
            with self.subTest(dead=dead, now=now, disk="data"):
                shutil.rmtree(os.path.join(self.t, "engine"), ignore_errors=True)
                self.put(system={"slots": [PW, "new"], "clevis": {"1": {"cfg": cfg, "key": "new"}}}, data={"slots": [PW, "old"], "clevis": old})
                self.servers(dead, now)
                self.assertEqual(self.rings([], EMERGENCY).split()[0], "bound" if bound else "waits")
                self.assertEqual([c["key"] for c in self.disk("data")["clevis"].values()] == ["old"], not bound)

    def test_an_unreadable_header_is_retried(self):
        cfg = '{"t":1,"pins":{"tang":[{"url":"http://old"}]}}'
        self.put(system={"slots": [PW, "k"], "clevis": {"1": {"cfg": cfg, "key": "k"}}, "dump_fails": True})
        self.system("system")
        self.assertIn("could not be checked.", self.rings(["http://new"]))
        self.assertNotIn(" full ", util.read_text(os.path.join(self.t, "engine", "rings.tried")))
        self.assertFalse(any("luks bind" in s for s in self.calls("clevis")))

    def test_the_agent_keeps_the_old_binding_if_the_token_would_not_fit(self):
        cfg = '{"t":1,"pins":{"tang":[{"url":"http://old"}]}}'
        self.put(system={"slots": [PW, "k"], "clevis": {"1": {"cfg": cfg, "key": "k"}}, "used": 12200})
        self.system("system")
        status = self.rings(["http://new"])
        why = "The new binding does not fit the LUKS header. The old binding stays. Run Apply."
        self.assertEqual(status, "waits " + why)
        report = facts.parse("engine_rings=" + status + "\n")
        self.assertEqual([p["text"] for p in facts.assess(report)[1] if p.get("key") == "rings-bind"], [why])
        self.assertEqual(self.urls("system"), ["http://old"])
        self.assertFalse(any("luks bind" in s for s in self.calls("clevis")))

    def test_a_data_disk_is_not_the_system_disk_and_follows_its_tree(self):
        a, b = "http://10.0.0.1:7500", "http://203.0.113.5:7612"

        def bound(url, n):
            return {"slots": [PW, "clevis-key-%d" % n], "clevis": {"1": {"cfg": json.dumps({"t": 1, "pins": {"tang": [{"url": url}]}}, separators=(",", ":")),
                                                                         "key": "clevis-key-%d" % n}}}
        self.put(system=bound(a, 1), data=bound(a, 2), fresh={"slots": ["made-on-the-machine"]})
        self.system("system")
        self.table((self.p("data"), "uuid-data", "tang"))
        self.low_memory()                                                       # (a warning before the key: no part of it)
        self.assertTrue(self.rings([a]).startswith("bound "))                   # two bound disks, one of them the system's: no doubt. (Nobody
        os.unlink(os.path.join(self.t, "engine", "rings"))                      # noted with which keys: each is bound anew once, and left alone then)
        self.assertEqual(self.rings([a]), "ok")
        self.assertEqual((self.urls("system"), self.urls("data")), ([a], [a]))
        clevis = os.path.join(self.t, "bin", "clevis")
        tool = util.read_text(clevis)
        write(clevis, tool.replace("exec ", 'case "$*" in *"luks bind"*data*) exit 1 ;; esac\nexec '))
        self.assertTrue(self.rings([b]).startswith("waits "))
        self.assertEqual((self.urls("system"), self.urls("data")), ([b], [a]))
        write(clevis, tool)
        os.utime(os.path.join(self.t, "engine", "rings.uuid-data.tried"), (1, 1))
        self.assertTrue(self.rings([b]).startswith("bound "))                   # its Tang server moved
        self.assertEqual((self.urls("system"), self.urls("data")), ([b], [b]))  # the data disk with it
        self.assertEqual(len(self.disk("data")["clevis"]), 1)                   # the old binding is gone
        self.assertTrue(self.opens("data", PW) and self.opens("system", PW))    # the LUKS password stays in its slot
        self.assertEqual(self.disk("fresh")["clevis"], {})                      # one not bound yet: the control node's (its first binding)
        self.table((self.p("new"), "uuid-fresh", "tang"))
        self.assertTrue(self.rings([b]).startswith("waits "))
        self.table((self.p("gone"), "uuid-gone", "tang"))                       # not there: it matters only with an older binding
        self.assertEqual(self.rings([b]), "waits The data disk at %s is missing. Its old Tang servers keep answering." % self.p("gone"))
        shutil.copy(os.path.join(self.t, "engine", "rings.sum"), os.path.join(self.t, "engine", "rings.uuid-gone.sum"))
        self.assertFalse(self.rings([b]).startswith("waits "))
        os.remove(os.path.join(self.t, "keys", "table"))                        # no data disk of this network's: never touched
        self.assertTrue(self.rings([a]).startswith("bound "))
        self.assertEqual((self.urls("system"), self.urls("data")), ([a], [b]))


class TestTheRole(OnTheMachine):
    """roles.mount_lines, run for real (bash)."""

    def test_a_machine_with_tang_servers_makes_the_key_of_a_new_disk_itself(self):
        self.put(a={})
        at = os.path.join(self.t, "mnt", "data")
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        kf = self.key_file(at)
        key = util.read_bytes(kf)
        self.assertEqual((oct(os.stat(kf).st_mode & 0o777), len(key)), ("0o600", 45))   # 32 random bytes, in base64
        d = self.disk("a")
        self.assertEqual((d["luks"], list(d["slots"].values()), d["fs"], d["mounted"]), (True, [sha(key)], "xfs", at))
        self.assertNotIn("kiwi-data", self.etc("crypttab"))                     # no key file at boot: opened after the network
        self.assertIn("%s %s auto nofail,x-systemd.device-timeout=30s,x-systemd.before=kiwi-stack.service 0 2"
                      % (os.path.join(self.t, "mapper", unlock.data_name(at)), at), self.etc("fstab"))
        self.assertEqual(util.read_text(os.path.join(self.t, "keys", "table")), "%s %s %s tang\n" % (unlock.data_name(at), d["uuid"], at))
        self.assertEqual(util.read_text(os.path.join(self.t, "run", "data-disks")), "%s ok tang-file\n" % at)
        unit = util.read_text(os.path.join(self.t, "units", "kiwi-data-disks.service"))
        self.assertIn("After=network-online.target", unit)
        self.assertIn("Restart=on-failure", unit)
        again = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})    # a second apply: nothing made anew
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertEqual(util.read_bytes(kf), key)
        made, = [c for c in self.calls("cryptsetup") if "luksFormat" in c]
        self.assertIn("--luks2-metadata-size 64k --luks2-keyslots-size 16646144", made)

    def test_a_power_cut_while_a_disk_is_formatted_is_made_good_by_the_next_apply(self):
        """A LUKS header without a key slot, or a filesystem that does not mount, passed for data: every apply after it
        ended there, and no surface offers to erase a disk that has its line (tests/drills/data-disk-vm.py)."""
        at = os.path.join(self.t, "mnt", "data")
        for cut, way in (("luks", "tang"), ("fs", "tang"), ("fs", ""), ("luks", "file"), ("wipe", "tang"), ("wipe", "file"), ("mkfs", "tang"), ("mkfs", "")):
            with self.subTest(cut=cut, way=way):
                shutil.rmtree(os.path.join(self.t, "mapper"))
                os.mkdir(os.path.join(self.t, "mapper"))
                for f in os.listdir(os.path.join(self.t, "keys")):
                    os.remove(os.path.join(self.t, "keys", f))
                self.put(a={})
                if way == "file":
                    self.key_file(at, "key-from-the-seed")
                row = [(self.dev("a"), at, "xfs", bool(way))], ({at: way} if way else {})
                self.cut_at(cut)
                self.assertNotEqual(self.run_role(*row).returncode, 0)
                self.assertFalse(self.disk("a").get("mounted"))
                r = self.run_role(*row)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                if cut != "mkfs":
                    self.assertIn("made again", r.stdout)
                d = self.disk("a")
                self.assertEqual((d["fs"], d["broken"], d["mounted"], len(d["slots"])), ("xfs", False, at, 1 if way else 0))
                self.assertEqual([f for f in os.listdir(os.path.join(self.t, "keys")) if "making" in f], [])

    def test_a_disk_full_of_data_without_a_signature_is_never_formatted(self):
        """An encrypted volume without a header, a disk whose signatures were wiped: blkid and wipefs find nothing on it."""
        at = os.path.join(self.t, "mnt", "data")
        note = os.path.join(self.t, "keys", unlock.data_name(at) + ".making")
        for said in ("", "luks 0000-1\non 1048576 %s-another\n" % self.dev("a"), "luks 0000-1\non 2097152 %s\n" % self.dev("a")):     # (a note of another disk)
            for way in ("tang", ""):
                with self.subTest(said=said, way=way):
                    self.put(a={"content": "a volume without a header"})
                    write(note, said)
                    r = self.run_role([(self.dev("a"), at, "xfs", bool(way))], {at: way} if way else {})
                    self.assertNotEqual(r.returncode, 0, r.stdout)
                    self.assertIn("is not empty and has no filesystem kiwi-server knows: nothing was done to it", r.stdout)
                    self.assertEqual([c for c in self.calls() if c.startswith("mkfs") or "luksFormat" in c], [])

    def test_only_what_was_being_made_here_is_made_again(self):
        """The note of a formatting that was cut off, and a disk that is not the half-made one: nothing is formatted."""
        at = os.path.join(self.t, "mnt", "data")
        note = os.path.join(self.t, "keys", unlock.data_name(at) + ".making")
        for words, said, disk in (
                ("another filesystem that does not mount", "fs 0000-1", {"fs": "xfs", "fs_uuid": "0000-2", "broken": True}),
                ("the same one, finished", "fs 0000-1", {"fs": "xfs", "fs_uuid": "0000-1"}),
                ("another disk in LUKS without a key slot", "luks 0000-1", {"luks": True, "slots": [], "uuid": "0000-2"}),
                ("the same LUKS with a key slot, that does not open", "luks 0000-1", {"slots": ["another key"], "uuid": "0000-1", "fs": "xfs"})):
            with self.subTest(words):
                way = "tang" if "LUKS" in words else ""
                self.put(tang=False, a=disk)
                write(note, said + "\n")
                before = len([c for c in self.calls() if c.startswith("mkfs") or "luksFormat" in c])
                r = self.run_role([(self.dev("a"), at, "xfs", bool(way))], {at: way} if way else {})
                self.assertEqual(r.returncode == 0, "finished" in words, r.stdout + r.stderr)
                self.assertEqual(len([c for c in self.calls() if c.startswith("mkfs") or "luksFormat" in c]), before, r.stdout)

    def test_a_bound_disk_is_opened_by_its_tang_servers(self):
        at = os.path.join(self.t, "mnt", "data")
        self.put(a={"slots": [PW], "fs": "xfs", "clevis": {"1": {"cfg": "{}", "key": "k"}}})
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.disk("a")["mounted"], at)
        self.assertFalse(os.path.exists(self.key_file(at)))                     # no key file is made for a disk that has its keys
        self.assertIn("ok tang\n", util.read_text(os.path.join(self.t, "run", "data-disks")))
        self.put(tang=False, a={"slots": [PW], "fs": "xfs", "clevis": {"1": {"cfg": "{}", "key": "k"}}})
        os.remove(os.path.join(self.t, "mapper", unlock.data_name(at)))
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not open: its Tang servers do not give its key from here now", r.stdout)

    def test_an_apply_while_the_unit_opens_the_same_disk(self):
        """Right after a start both open it, and the one that came second said that the Tang servers do not answer
        (tests/drills/data-disk-vm.py)."""
        at = os.path.join(self.t, "mnt", "data")
        self.put(a={"slots": [PW], "fs": "xfs", "clevis": {"1": {"cfg": "{}", "key": "k"}}})
        s = json.loads(util.read_text(self.state))
        s["race"] = at
        write(self.state, json.dumps(s))
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(util.read_text(os.path.join(self.t, "run", "data-disks")), "%s ok tang\n" % at)

    def test_a_machine_with_key_files_needs_its_key_before_it_encrypts(self):
        self.put(a={})
        at = os.path.join(self.t, "mnt", "data")
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "file"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the key of the data disk %s is not on this machine yet" % self.dev("a"), r.stdout)
        self.assertFalse(self.disk("a")["luks"] or self.disk("a")["fs"])        # nothing was made on it
        self.assertFalse(os.path.exists(self.key_file(at)))                     # and no key was made up for it
        # its key came before the role (unlock.put_data_keys)
        kf = self.key_file(at, "key-from-the-seed")
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "file"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        d = self.disk("a")
        self.assertEqual((list(d["slots"].values()), d["mounted"]), ([sha("key-from-the-seed")], at))
        self.assertIn("%s UUID=%s %s luks,nofail" % (unlock.data_name(at), d["uuid"], kf), self.etc("crypttab"))
        self.assertIn(" %s auto nofail,x-systemd.device-timeout=30s,x-systemd.before=kiwi-stack.service 0 2" % at, self.etc("fstab"))
        self.assertIn(" %s file\n" % at, util.read_text(os.path.join(self.t, "keys", "table")))

    def test_a_disk_that_was_taken_out_is_not_an_empty_one(self):
        """findfs gives a /dev name back as it is, there or not: a data disk that was taken out passed for one that is
        there and empty, and the role went on to make a filesystem on it (seen on a VM: tests/drills/data-disk-vm.py)."""
        gone = "/dev/disk/by-id/kiwi-test-no-such-disk"
        write(os.path.join(self.t, "bin", "findfs"), "#!/bin/sh\necho \"$1\"\n")       # as the real one answers a /dev name
        os.chmod(os.path.join(self.t, "bin", "findfs"), 0o755)
        for way in ("tang", "file", ""):
            at = os.path.join(self.t, "mnt", "data")
            r = self.run_role([(gone, at, "xfs", bool(way))], {at: way} if way else {})
            self.assertNotEqual(r.returncode, 0, way)
            self.assertIn("the data disk %s is not there" % gone, r.stdout)
        self.assertEqual([c for c in self.calls() if c.startswith(("mkfs", "cryptsetup", "wipefs"))], [])
        self.assertEqual(os.listdir(os.path.join(self.t, "keys")), [])           # and no key was made for it

    def test_its_pieces_bring_the_key_file(self):
        self.put(a={})
        at = os.path.join(self.t, "mnt", "data")
        bundle = os.path.join(self.t, "pieces")
        write(os.path.join(bundle, "kiwi", "disks", unlock.data_name(at) + ".key"), "key-from-the-seed")
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "file"}, bundle=bundle)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(util.read_text(self.key_file(at)), "key-from-the-seed")
        self.assertEqual(oct(os.stat(self.key_file(at)).st_mode & 0o777), "0o600")
        self.assertEqual(list(self.disk("a")["slots"].values()), [sha("key-from-the-seed")])

    def test_the_only_key_of_a_disk_is_kept_when_another_disk_takes_its_place(self):
        """A machine with Tang servers makes a new disk's key itself: until the control node has seen the disk nothing else
        opens it. With another disk at its place the file was used for that one, and went when that one was bound."""
        at = self.p("data")
        self.put(a={}, b={}, c={"fs": "xfs", "fs_uuid": "1-2"})

        def role(name, cut=""):
            for f in os.listdir(os.path.join(self.t, "mapper")):                # (a restart, with that disk in the machine)
                os.remove(os.path.join(self.t, "mapper", f))
            s = json.loads(util.read_text(self.state))
            for d in s["disks"].values():
                d.update(open=None, mounted=None)
            write(self.state, json.dumps(dict(s, cut=cut)))
            return self.run_role([(self.dev(name), at, "xfs", True)], {at: "tang"})
        self.assertEqual(role("a").returncode, 0)
        kf, first = self.key_file(at), util.read_bytes(self.key_file(at))
        self.assertTrue(self.opens("a", first))
        self.assertNotEqual(role("b", cut="luks").returncode, 0)                # the power goes while the other one is formatted
        self.assertEqual(role("b").returncode, 0)
        self.assertNotEqual(util.read_bytes(kf), first)
        self.assertTrue(self.opens("b", util.read_bytes(kf)))
        self.assertEqual(util.read_bytes(os.path.join(self.t, "keys", "%s.key" % self.disk("a")["uuid"])), first)
        self.assertEqual(role("c").returncode, 0)                               # and one that is not encrypted
        r = role("a")                                                           # the first one again
        self.assertEqual((r.returncode, self.disk("a")["mounted"]), (0, at), r.stdout)
        self.assertEqual(util.read_bytes(kf), first)
        self.assertEqual(role("b").returncode, 0)                               # and the other one
        self.assertEqual(self.disk("b")["mounted"], at)

    def test_no_key_on_a_machine_whose_system_disk_is_not_encrypted(self):
        at = os.path.join(self.t, "mnt", "data")
        self.put(a={}, b={"slots": [PW]})
        r = self.run_role([(self.dev("a"), at, "xfs", False)], {})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((self.disk("a")["luks"], self.disk("a")["fs"]), (False, "xfs"))
        self.assertEqual(sorted(os.listdir(os.path.join(self.t, "keys"))), ["details", "table"])
        self.assertIn(" - %s plain\n" % at, util.read_text(os.path.join(self.t, "keys", "table")))
        r = self.run_role([(self.dev("b"), at + "2", "xfs", False)], {})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is encrypted, and this machine keeps no key for it", r.stdout)

    def test_a_machine_without_data_disks_any_more_loses_what_was_set_up_for_them(self):
        at = os.path.join(self.t, "mnt", "data")
        self.put(a={"fs": "xfs"})
        self.assertEqual(self.run_role([(self.dev("a"), at, "", False)], {}).returncode, 0)
        self.assertIn("kiwi-server mounts: begin", self.etc("fstab"))
        script = ("set -euo pipefail\n" + "\n".join(rolesmod.no_mount_lines()).replace("$etc/kiwi-server/disks", os.path.join(self.t, "keys"))
                  + "\nks_data_mounts\n")
        r = subprocess.run(["bash", "-c", script], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.t, "keys", "details")))
        self.assertNotIn("kiwi-server", self.etc("fstab") + self.etc("crypttab"))
        self.assertFalse(os.path.exists(os.path.join(self.t, "keys", "table")) or os.path.exists(os.path.join(self.t, "units", "kiwi-data-disks.service")))


class TestTheWayBack(OnTheMachine):
    """Pieces that did not apply: the agent runs the ones before again. Those can be from before a data disk was in the network's
    settings (an apply over SSH brought it, and the agent's own pieces are older), and their role took the disk's lines out of
    crypttab and fstab as a disk that is no data disk any more (seen in a lab, 25 Dec 2026: a disk that did not open at a start)."""
    run_role, etc = TestTheRole.run_role, TestTheRole.etc

    def engine(self, before, new):
        """The agent's engine is told to run the pieces whose role is `new`, and runs the ones with the role `before`."""
        eng, body = os.path.join(self.t, "engine"), "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, machineagent.SCRIPT, re.S | re.M).group(0)
                                                                for f in ("whole", "apply_lock", "apply_pieces", "run_pieces", "engine"))
        for folder, role in (("aa-bb", before), ("sent", new)):
            for name, text in (("role.sh", role + "echo ran >> %s\n" % os.path.join(self.t, folder)), ("role.sum", folder), ("stack.sh", "")):
                write(os.path.join(eng, folder, name), text)
        write(os.path.join(eng, "current"), "aa bb\n")
        subprocess.run(["tar", "-czf", os.path.join(eng, "sent.tgz"), "-C", os.path.join(eng, "sent"), "."], check=True)
        write(os.path.join(eng, "want"), "want cc dd %d now - signed\n" % time.time())
        write(os.path.join(self.t, "bin", "logger"), "#!/bin/sh\necho \"$*\" >> %s\n" % os.path.join(self.t, "logged"))
        os.chmod(os.path.join(self.t, "bin", "logger"), 0o755)
        r = subprocess.run(["bash", "-c", "eng=%s stack=/none NAME=x\nsig() { cat > /dev/null; echo signed; }\nfetch() { cp %s/sent.tgz \"$3\"; }\n%s\nengine %s/want"
                            % (eng, eng, body, eng)], env=dict(self.env, KIWI_AGENT_RUN=os.path.join(self.t, "run"), KIWI_DATA_TABLE=os.path.join(self.t, "keys", "table")),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("the pieces cc dd did not apply", util.read_text(os.path.join(self.t, "logged")))
        self.assertTrue(os.path.exists(os.path.join(self.t, "aa-bb")), "the pieces before did not run again")
        self.assertFalse(os.path.exists(os.path.join(self.t, "sent")))
        self.assertIn("its data disks stay as they are", util.read_text(os.path.join(eng, "last.log")))
        said = pieces.said("kiwi-engine agent 10\nkiwi-engine failed " + util.read_text(os.path.join(eng, "failed")))["failed"]["said"]
        self.assertRegex(ui.engine_words({"state": "failed", "said": said, "tries": 1}),        # (what a person reads: the page and Kiwi Server)
                         r"^What changed did not apply here \(tried 1 time\): applying them ended with 1: died: .*; its data disks stayed as they were\. It runs")

    def files(self):
        return self.etc("fstab"), self.etc("crypttab"), util.read_text(os.path.join(self.t, "keys", "table"))

    def locked(self, name, at):
        """After a restart: its key file opens it no longer."""
        s = json.loads(util.read_text(self.env["FAKE_LUKS"]))
        s["disks"][self.dev(name)].update(slots={"0": sha(b"another")}, mounted="", open="")
        util.write_text(self.env["FAKE_LUKS"], json.dumps(s))
        os.remove(os.path.join(self.t, "mapper", unlock.data_name(at)))

    def test_a_disk_that_does_not_open_keeps_its_lines(self):
        at = self.p("data")
        for others in ((), ("b",)):         # the pieces before know of no data disk, or of another one
            with self.subTest(others):
                self.put(a={"slots": ["its-key"], "fs": "xfs"}, b={"slots": ["its-key"], "fs": "xfs"})
                rows = [(self.dev("b"), at + "2", "xfs", True)] if others else []
                for x in (at, at + "2"):
                    write(self.key_file(x), "its-key")
                ways = {at: "file", at + "2": "file"}
                r = self.run_role(rows + [(self.dev("a"), at, "xfs", True)], ways)      # an apply over SSH: it is a data disk
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                was = self.files()
                details = util.read_text(os.path.join(self.t, "keys", "details"))
                self.assertTrue(all(unlock.data_name(at) in x for x in was), was)
                self.locked("a", at)
                self.engine(self.role_script(rows, ways), self.role_script(rows + [(self.dev("a"), at, "xfs", True)], ways))
                self.assertEqual(self.files(), was)
                self.assertEqual(util.read_text(os.path.join(self.t, "keys", "details")), details)
                self.assertTrue(os.path.exists(os.path.join(self.t, "units", "kiwi-data-disks.service")))
                r = self.run_role(rows, ways)       # taken out of the settings: an apply of its own takes its lines out
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertNotIn(unlock.data_name(at) + " ", self.etc("fstab") + self.etc("crypttab"))


class TestInstalledAnew(OnTheMachine):
    """The review of #1003: a new installation has a new system disk, no table, no key file and no Clevis, and its data
    disk opens with the LUKS password of the installation before."""
    run_role = TestTheRole.run_role

    def drop(self, tool, script=None):
        path = os.path.join(self.t, "bin", tool)
        os.remove(path)
        if script:
            write(path, script)
            os.chmod(path, 0o755)

    def swap(self):
        return subprocess.run(["sh", "-c", self.here(luks.SWAP_SCRIPT)], input="one-time\nnew-password\n%s\n" % PW, env=self.env,
                              capture_output=True, text=True, timeout=60).stdout.split()

    def test_the_one_time_password_goes_from_the_system_disk_whichever_disk_is_listed_first(self):
        for data, system in (("a", "s"), ("s", "a")):
            self.put(**{data: {"slots": [PW], "fs": "xfs"}, system: {"slots": ["one-time"], "fs": "ext4"}})
            self.system(system)
            self.assertEqual(self.swap(), ["swapped", self.dev(system)])
            self.assertTrue(self.opens(system, "new-password") and not self.opens(system, "one-time"))
            self.assertTrue(self.opens(data, PW))                               # the data disk as it was
            os.remove(self.state)
        # neither key opens the system disk: a data disk that opens with the password on record is no answer
        self.put(a={"slots": [PW], "fs": "xfs"}, s={"slots": ["another"], "fs": "ext4"})
        self.system("s")
        self.assertEqual(self.swap(), ["none"])

    def test_the_password_of_the_installation_before_stays_until_the_data_disk_has_the_new_one(self):
        h = config.Fleet(os.path.join(self.t, "fleet.yaml"), {"hosts": {"x": {
            "role": "bare", "target": "debian", "debian": {"encrypt": True}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}}}).hosts["x"]
        write(luks.key_file(h), OLD)
        write(luks.once_file(h), "one-time")
        settle = util.settle

        def save(tmp, path):
            if path == luks.key_file(h):             # the last moment before the only copy of the old key could go
                self.assertIn(OLD, luks.earlier_keys(h))
            settle(tmp, path)
        with mock.patch.object(util, "settle", save), mock.patch.object(remote, "run", return_value=b"swapped /dev/sda3\n"):
            luks.swap(h, "core@x")
        self.assertNotEqual(luks.current_key(h), OLD)
        with mock.patch.object(remote, "run", return_value=b"data /mnt/data password replaced\ndata /mnt/data password\n") as ran:
            unlock.data_disks(h, "core@x", password_only=True)
        self.assertEqual(ran.call_args.args[2].decode().splitlines()[:3], [luks.current_key(h), "1", OLD])
        self.assertIn(OLD, luks.aside_keys(h))        # the previous system disk still needs it

    def test_the_role_brings_clevis_where_a_disk_needs_it(self):
        at = self.p("data")
        self.put(a={"slots": [PW], "fs": "xfs", "clevis": {"1": {"cfg": "{}", "key": "k"}}})
        real = util.read_text(os.path.join(self.t, "bin", "clevis"))
        self.drop("clevis")
        self.drop("clevis-luks-unlock")
        write(os.path.join(self.t, "clevis"), real)
        os.makedirs(os.path.join(self.t, "only"))
        for tool in ("sh", "bash", "cat", "tr", "sed", "awk", "grep", "realpath", "install", "chmod", "mv", "rm", "mkdir", "rmdir", "ls", "sync", "tee",
                     "timeout", "sleep", "mktemp", "cut", "head", "base64", "env", "dirname", "uname", "cp"):
            os.symlink(shutil.which(tool), os.path.join(self.t, "only", tool))
        self.env["PATH"] = os.path.join(self.t, "bin") + ":" + os.path.join(self.t, "only")       # (this computer may have a clevis)
        apt = "#!/bin/sh\necho \"$*\" >> %s/apt\ncase \"$*\" in *clevis-luks*) cp %s/clevis %s/bin/clevis; cp %s/clevis %s/bin/clevis-luks-unlock; chmod 755 %s/bin/clevis*;; esac\n"
        write(os.path.join(self.t, "bin", "apt-get"), apt % ((self.t,) * 6))
        os.chmod(os.path.join(self.t, "bin", "apt-get"), 0o755)
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.disk("a")["mounted"], at)
        self.assertIn("install -y -q clevis clevis-luks", util.read_text(os.path.join(self.t, "apt")))

    def test_a_person_opens_it_before_the_first_role(self):
        at = self.p("data")
        self.put(tang=False, a={"slots": [OLD], "fs": "xfs", "clevis": {"1": {"cfg": "{}", "key": "k"}}})
        r = subprocess.run(["sh", "-c", self.here(unlock.OPEN_DATA_SCRIPT)], input="%s\n1\n%s\n%s %s\n%s %s\n" % (PW, OLD, at, self.dev("a"), self.p("no"), "/nowhere"),
                           env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stdout.splitlines()[:4], ["data %s opened 1" % at, "now %s open new" % at, "data %s missing" % self.p("no"), "now %s missing new" % self.p("no")])
        r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "tang"})     # and the role goes on, its Tang servers still away
        self.assertEqual((r.returncode, self.disk("a")["mounted"]), (0, at), r.stdout + r.stderr)

    def test_a_disk_that_cannot_be_read_is_never_formatted(self):
        """It shows no filesystem and no signature, as an empty one does."""
        at = self.p("data")
        for way in ("tang", "file", ""):
            self.put(a={"slots": ["somebody"], "fs": "xfs", "unreadable": True})
            self.key_file(at, "k")
            r = self.run_role([(self.dev("a"), at, "xfs", bool(way))], {at: way} if way else {})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("cannot be read: nothing was done to it", r.stdout)
        # and in an encrypted disk that opens: what is in it cannot be read, or is nothing this knows
        for more in ({"unreadable": True}, {}):
            self.put(a={"slots": ["k"], "fs": ""})
            s = json.loads(util.read_text(self.state))
            s["disks"][self.dev("a")].update(more, open=unlock.data_name(at))
            write(self.state, json.dumps(s))
            write(os.path.join(self.t, "mapper", unlock.data_name(at)), "")
            s["disks"][self.dev("a")]["unreadable"] = False
            r = self.run_role([(self.dev("a"), at, "xfs", True)], {at: "file"})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("nothing was done to it", r.stdout)
        self.assertFalse([c for c in self.calls() if c.startswith("mkfs") or "luksFormat" in c])
        lsblk = json.dumps({"blockdevices": [{"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 10 ** 12}]})
        from kiwiserver import datadisk
        d = facts.disks_of(lsblk, {}, {"/dev/sdb": "unreadable"}, {"/dev/sdb": "ata-B"})[0]
        self.assertEqual((d["is"], datadisk.ways(d, [])[0], datadisk.what_is_on(d)), ("unreadable", [], "cannot be read"))
        self.assertEqual(facts.disks_of(lsblk, {}, {"/dev/sdb": "0 -"}, {"/dev/sdb": "ata-B"})[0]["is"], "empty")


class TestTheInstallMedia(unittest.TestCase):
    """The installer looks for the machine's data disks and erases none (datadisk.MEDIA_SH; the review of #1003)."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="kiwi-media-")
        self.addCleanup(shutil.rmtree, self.t, ignore_errors=True)
        for n in ("sda", "sdb"):
            os.makedirs(os.path.join(self.t, "sys/devices", n, n + "1"))
            write(os.path.join(self.t, "sys/devices", n, n + "1", "partition"), "1")
            os.makedirs(os.path.join(self.t, "sys/class/block"), exist_ok=True)
            for x, to in ((n, "../../devices/" + n), (n + "1", "../../devices/%s/%s1" % (n, n))):
                os.symlink(to, os.path.join(self.t, "sys/class/block", x))
                os.makedirs(os.path.join(self.t, "dev/disk/by-id"), exist_ok=True)
                write(os.path.join(self.t, "dev", x), "")
        os.makedirs(os.path.join(self.t, "dev/disk/by-uuid"))

    def link(self, name, to):
        path = os.path.join(self.t, "dev/disk", name)
        if os.path.islink(path):
            os.unlink(path)
        os.symlink(os.path.join(self.t, "dev", to), path)

    def ask(self, disk, *mounts):
        from kiwiserver import datadisk
        host = mock.Mock(cfg={"mounts": list(mounts), "disk": disk})
        host.name = "papaya"
        dev = os.path.realpath(self.t) + "/dev"
        sh = datadisk.media_sh(host).replace("/dev/disk/", dev + "/disk/")
        r = subprocess.run(["sh", "-c", sh + 'kiwi_data_disks "$1" && echo "ok$KIWI_DATA" || echo "stop $KIWI_WHY"', "sh", disk.replace("/dev/", dev + "/")],
                           env=dict(os.environ, KIWI_SYS=self.t + "/sys", KIWI_DEV="/dev"), capture_output=True, text=True, timeout=60)
        return r.stdout.strip()

    def test_the_disk_to_install_on_is_none_of_the_data_disks(self):
        by_id, by_uuid = "/dev/disk/by-id/ata-DATA /mnt/data xfs", "UUID=1-2 /mnt/data2"
        self.link("by-id/ata-DATA", "sda")
        self.link("by-id/ata-SYSTEM", "sdb")
        self.link("by-uuid/1-2", "sda1")                                        # (a kept disk: its filesystem in a partition)
        for line in (by_id, by_uuid):
            self.assertEqual(self.ask("/dev/sdb", line), "ok /dev/sda")
            self.assertEqual(self.ask("auto", line), "ok /dev/sda")             # (left out of the disks to choose from)
            self.assertIn("is a data disk of this machine now", self.ask("/dev/sda", line))
        self.link("by-id/ata-DATA", "sdb")                                      # the names of that day are the other way round
        self.assertEqual(self.ask("/dev/sda", by_id), "ok /dev/sdb")
        self.assertIn("is a data disk", self.ask("/dev/sdb", by_id))
        # one that is not found: a name that changes says nothing then; one that stays does
        for disk in ("auto", "/dev/sda"):
            self.assertIn("is not found here", self.ask(disk, "/dev/disk/by-id/ata-GONE /mnt/data xfs"))
            self.assertIn("is not found here", self.ask(disk, "/dev/sdb /mnt/data"))
        self.assertEqual(self.ask("/dev/disk/by-id/ata-SYSTEM", "/dev/disk/by-id/ata-GONE /mnt/data xfs"), "ok")

    def test_both_installers_ask_it_first(self):
        from kiwiserver import datadisk, iso
        host = mock.Mock(cfg={"mounts": ["/dev/disk/by-id/ata-DATA /mnt/data xfs"], "disk": "/dev/disk/by-id/ata-DATA"})
        host.name = "papaya"
        with self.assertRaisesRegex(KiwiError, "is one of its data disks"):
            datadisk.media_sh(host)
        self.assertEqual(datadisk.media_sh(mock.Mock(cfg={"mounts": [], "disk": "auto"})), "")
        self.assertIn('!index(data, " " $1 " ")', iso.AUTO_DISK_SCRIPT)


class TestAppMountCheck(test_kiwiserver.Base):
    def test_the_generated_start_checks_wait_for_the_apps_data_disk(self):
        at, service = "/mnt/data", "nextcloud-aio-nextcloud"
        folder = at + "/nextcloud"
        stack = os.path.join(HERE, "..", "roles", "common", "kiwi-stack")
        env = dict(os.environ, KS_FSTAB=os.path.join(self.tmp, "fstab"), KS_MOUNTINFO=os.path.join(self.tmp, "mountinfo"))
        write(env["KS_FSTAB"], "/dev/mapper/kiwi-data-mnt-data /mnt/data xfs nofail 0 2\n")
        for runtime in ("podman", "docker"):
            node = self.node_cloud(runtime=runtime, cloud={"admin_password": "a", "nextcloud_datadir": folder})
            host = {"role": "node-cloud", "node-cloud": node, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]}
            _, bundle = self.full_script(self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": host}}), "fig")
            check = bundle.compose["services"][service].get("x-kiwi-check")
            self.assertEqual(check, "/usr/local/bin/kiwi-stack mounted " + folder)
            if runtime == "podman":
                self.assertIn("ExecStartPre=" + check, bundle.quadlets[service + ".container"].splitlines())
            for mounted in (False, True):
                write(env["KS_MOUNTINFO"], "36 35 253:3 / /mnt/data rw - xfs /dev/dm-3 rw\n" if mounted else "")
                r = subprocess.run(["bash", stack, *check.split()[1:]], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(r.returncode, 0 if mounted else 1, (runtime, r.stderr))


class TestTheAppsOfADisk(OnTheMachine):
    """An app whose folder is on a data disk that is not there does not start, and starts when the disk comes: kiwi-stack's."""

    def test_kiwi_stack_and_the_backup_see_that_the_disk_is_missing(self):
        """Both look for the disks /etc/fstab names, and take one that is noauto for none: an app of a disk bound to Tang servers
        started on the empty folder, and the backup would have kept that."""
        at = self.p("data")
        stack = os.path.join(os.path.dirname(HERE), "roles", "common", "kiwi-stack")
        for way in ("tang", "file"):
            self.put(a={"slots": [PW, "k"], "fs": "xfs", "clevis": {"1": {"cfg": "{}", "key": "k"}}})
            shutil.rmtree(os.path.join(self.t, "mapper"))
            os.makedirs(os.path.join(self.t, "mapper"))
            self.key_file(at, "k")
            r = TestTheRole.run_role(self, [(self.dev("a"), at, "xfs", True)], {at: way})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            env = dict(self.env, KS_FSTAB=os.path.join(self.t, "etc", "fstab"), KS_MOUNTINFO=os.path.join(self.t, "mountinfo"))
            for there, rc in (("", 1), ("36 35 253:3 / %s rw - xfs /dev/x rw\n" % at, 0)):
                write(env["KS_MOUNTINFO"], there)
                r = subprocess.run(["bash", stack, "mounted", at + "/app"], env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual((r.returncode, "is not mounted" in r.stderr), (rc, bool(rc)), (way, r.stderr))
        self.assertNotIn("noauto", "\n".join(rolesmod.mount_lines([("/dev/x", at, "xfs", True)], {at: "tang"})).replace("never noauto", "").replace("that is noauto", ""))

    def test_nothing_is_written_at_its_place_while_it_is_not_mounted(self):
        at = self.p("data")
        self.put(a={"fs": "xfs", "fs_uuid": "1-2"})
        r = TestTheRole.run_role(self, [(self.dev("a"), at, "", False)], {})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.calls("chattr"), ["chattr +i %s/place/data" % self.t])
        order = [c.split()[0] for c in self.calls() if c.split()[0] in ("chattr", "mount")]
        self.assertEqual(order[-1], "mount")                                    # before the disk is mounted there
        # files that are there already would be hidden
        os.makedirs(at, exist_ok=True)
        write(os.path.join(at, "written-by-an-app"), "x")
        self.put(a={"fs": "xfs", "fs_uuid": "1-2"})
        r = TestTheRole.run_role(self, [(self.dev("a"), at, "", False)], {})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("holds files on the system disk", r.stdout)


class TestAPersonOpensThem(OnTheMachine):
    """unlock.OPEN_DATA_SCRIPT and open_data: a running machine whose Tang servers are away (`unlock MACHINE --data`)."""

    def run_open(self, pw=PW, old=()):
        script = self.here(unlock.OPEN_DATA_SCRIPT).replace("/run/kiwi-server/data-disks", os.path.join(self.t, "run", "data-disks"))
        return subprocess.run(["sh", "-c", script], input="\n".join([pw, str(len(old))] + list(old)) + "\n", env=self.env,
                              capture_output=True, text=True, timeout=60)

    def opener(self):
        path = os.path.join(self.t, "sbin", "none")
        write(path, self.here(rolesmod.DATA_OPENER_SH))
        os.chmod(path, 0o755)
        self.env.update(KIWI_DATA_TABLE=os.path.join(self.t, "keys", "table"), KIWI_DATA_KEYS=os.path.join(self.t, "keys"))

    def test_the_luks_password_opens_a_locked_disk_and_changes_none_of_its_key_slots(self):
        self.opener()
        a, b, c = self.p("data"), self.p("data2"), self.p("data3")
        bound = {"1": {"cfg": "{}", "key": "k"}}
        self.put(tang=False, a={"slots": [PW], "fs": "xfs", "at": a, "clevis": dict(bound)},
                 b={"slots": [OLD], "fs": "xfs", "at": b, "clevis": dict(bound)}, c={"slots": ["another"], "fs": "xfs", "at": c})
        self.table((a, "uuid-a", "tang"), (b, "uuid-b", "tang"), (c, "uuid-c", "tang"))
        before = [self.disk(x)["slots"] for x in "abc"]
        r = self.run_open(old=[OLD])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["data %s opened 0" % a, "data %s opened 1" % b, "data %s refused" % c,
                                                 "now %s ok tang" % a, "now %s ok tang" % b, "now %s locked tang" % c])
        self.assertEqual([self.disk(x)["mounted"] for x in "abc"], [a, b, None])
        self.assertEqual([self.disk(x)["slots"] for x in "abc"], before)
        self.assertEqual(os.listdir(os.path.join(self.t, "keys")), ["table"])       # no key stays on the machine
        self.assertFalse([x for x in os.listdir(os.path.join(self.t, "run")) if x.startswith("kiwi-luks")])
        self.assertNotIn(PW, "".join(self.calls()))                                 # nor in a command line
        r = self.run_open()
        self.assertNotIn("data %s " % a, r.stdout)                                  # an open one is left alone

    def test_what_a_person_is_told(self):
        host = mock.Mock(target="debian", cfg={"unlock": {"rings": []}, "debian": {"encrypt": True}, "mounts": ["/dev/disk/by-id/ata-A /mnt/data xfs"]})
        host.name, host.fleet = "x", None
        with mock.patch.object(luks, "current_key", return_value=PW), mock.patch.object(luks, "earlier_keys", return_value=[OLD]), \
                mock.patch.object(remote, "run") as run, mock.patch.object(util, "say") as say:
            run.return_value = b"data /mnt/data opened 0\nnow /mnt/data ok tang\n"
            self.assertEqual(unlock.open_data(host, "core@x"), 1)
            self.assertEqual(run.call_args[0][2].decode(), "%s\n1\n%s\n/mnt/data /dev/disk/by-id/ata-A\n" % (PW, OLD))
            self.assertNotIn(PW, run.call_args[0][1])
            self.assertIn("/mnt/data is open", say.call_args[0][0])
            run.return_value = b"data /mnt/data refused\nnow /mnt/data locked tang\n"
            with self.assertRaisesRegex(KiwiError, "at /mnt/data does not open with its LUKS password"):
                unlock.open_data(host, "core@x")
            run.return_value = b""
            self.assertEqual(unlock.open_data(host, "core@x"), 0)
            self.assertIn("none of its data disks is locked", say.call_args[0][0])
        with mock.patch.object(luks, "current_key", return_value=""), self.assertRaisesRegex(KiwiError, "not on record"):
            unlock.open_data(host, "core@x")


class TestTheOpener(OnTheMachine):
    """roles.DATA_OPENER_SH: at boot, and for the report."""

    def look(self, *args):
        path = os.path.join(self.t, "sbin", "kiwi-data-disks")
        write(path, self.here(rolesmod.DATA_OPENER_SH).replace("sleep 10", "sleep 0").replace('[ "$n" -lt 30 ]', '[ "$n" -lt 2 ]'))
        r = subprocess.run(["sh", path, *args], env=dict(self.env, KIWI_DATA_TABLE=os.path.join(self.t, "keys", "table"),
                                                         KIWI_DATA_KEYS=os.path.join(self.t, "keys")), capture_output=True, text=True, timeout=60)
        try:
            return r.returncode, util.read_text(os.path.join(self.t, "run", "data-disks")).splitlines(), r.stdout
        except OSError:
            return r.returncode, [], r.stdout

    def test_a_comment_in_fstab_cannot_hide_a_plain_disk(self):
        at = self.p("data")
        self.table((at, "-", "plain"))
        self.env["KIWI_FSTAB"] = os.path.join(self.t, "etc", "fstab")
        write(self.env["KIWI_FSTAB"], "   # %s old entry\n%s %s xfs nofail 0 2\n" % (at, self.dev("a"), at))
        self.assertEqual(self.look("--once")[1], [at + " unmounted plain"])
        os.unlink(self.dev("a"))
        self.assertEqual(self.look("--once")[1], [at + " missing plain"])

    def test_each_disk_opened_and_mounted_and_how_each_is(self):
        p = self.p
        self.put(tang=False, a={"slots": ["key-file"], "at": p("data")}, b={"slots": [PW], "clevis": {"1": {"cfg": "{}", "key": "k"}}, "at": p("data2")},
                 c={"slots": [PW], "gone": True, "at": p("data3")}, p={"fs": "xfs", "at": p("plain")}, t={"slots": ["made-here"], "at": p("new")})
        self.key_file(p("data"), "key-file")
        self.key_file(p("new"), "made-here")
        self.table((p("data"), "uuid-a", "file"), (p("data2"), "uuid-b", "tang"), (p("data3"), "uuid-c", "tang"), (p("plain"), "-", "plain"),
                   (p("new"), "uuid-t", "tang"))
        rc, lines, out = self.look("--once")
        self.assertEqual(rc, 0)
        self.assertEqual(lines, [p("data") + " ok file", p("data2") + " locked tang", p("data3") + " missing tang", p("plain") + " ok plain",
                                 p("new") + " ok tang-file"])
        self.assertEqual(self.disk("b")["mounted"], None)                       # nothing is mounted at a locked disk's place
        rc, lines, out = self.look()                                            # at boot: asked again and again, then given up for a minute
        self.assertEqual(rc, 1)
        self.assertIn(p("data2") + " locked tang", out)
        self.put(tang=True)                                                     # the Tang server answers now
        rc, lines, out = self.look()
        self.assertEqual((rc, lines[1]), (1, p("data2") + " ok tang"))          # opened and mounted; the missing one still fails it
        self.assertEqual(self.disk("b")["mounted"], p("data2"))
        self.assertEqual(facts.data_disks_of("|".join(lines))[2], {"at": p("data3"), "state": "missing", "way": "tang"})

    def test_a_disk_is_mounted_by_systemds_unit_and_once(self):
        """systemd mounts it in the moment its volume is there: a mount of our own beside that one lay over the other, and
        after an umount the disk was still in use (a VM, 25 Dec 2026)."""
        p = self.p
        self.put(a={"slots": ["key-file"], "at": p("data")})
        self.key_file(p("data"), "key-file")
        self.table((p("data"), "uuid-a", "file"))
        rc, lines, _out = self.look("--once")
        self.assertEqual((rc, lines, self.disk("a")["mounted"]), (0, [p("data") + " ok file"], p("data")))
        self.assertEqual(self.calls("mount"), [])
        self.assertEqual(self.calls("systemctl start"), ["systemctl start %s.mount" % p("data")])

    def test_the_report_takes_only_what_it_knows(self):
        self.assertEqual(facts.data_disks_of("/mnt/data ok file|/mnt/data2 locked tang-file|/mnt/x ok rm -rf|nope|/mnt/y gone tang|"),
                         [{"at": "/mnt/data", "state": "ok", "way": "file"}, {"at": "/mnt/data2", "state": "locked", "way": "tang-file"}])
        self.assertEqual(facts.parse("datadisks=/mnt/data missing plain|\n")["data_disks"], [{"at": "/mnt/data", "state": "missing", "way": "plain"}])
        self.assertIn("kv datadisks", facts.PROBE)


if __name__ == "__main__":
    unittest.main()
