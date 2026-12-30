"""A machine with other people's encrypted disks in it (atrest.OWN_DISKS): only the disk its own system is on is looked at. A
laptop as a node, started from a disk on USB, with two systems of its owner on the disks inside it: `blkid` lists those first.
The scripts run for real against stand-ins of findmnt, lsblk, blkid, cryptsetup and clevis, on which every disk opens with
every password and has every binding: what touches the wrong one shows."""
import os
import re
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from kiwiserver import atrest, clientiso, facts, luks, machineagent, unlock
from kiwiserver.util import KiwiError

LIB = os.path.dirname(os.path.abspath(atrest.__file__))
FOREIGN, OWN = ("/dev/nvme0n1p3", "/dev/nvme1n1p3"), "/dev/sda4"
BINDINGS = ("1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://192.0.2.61:7500\"}]}}'",
            "2: sss '{\"t\":1,\"pins\":{\"tpm2\":[{\"hash\":\"sha256\",\"key\":\"ecc\"}]}}'", "3: tpm2 '{\"hash\":\"sha256\",\"key\":\"ecc\"}'")
# where its system is: under /sysroot (/ is composefs), one LUKS device; Debian's under LVM
COREOS = {"/": "composefs", "/sysroot": "/dev/mapper/root[/ostree/deploy/x]", "/usr": "composefs[/usr]", "/var/lib": "/dev/mapper/root[/var/lib]"}
UNDER = {"/dev/mapper/root": ["/dev/mapper/root crypt", "/dev/sda4 part", "/dev/sda disk"]}


def cases(d):
    return "\n".join("%s) printf '%%s\\n' %s ;;" % (k, " ".join("'%s'" % x for x in ([v] if isinstance(v, str) else v))) for k, v in d.items())


class OwnDisk(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-own-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(self.tmp + "/bin")
        self.machine(COREOS, UNDER)
        self.fake("cryptsetup", 'case $1 in luksDump) echo "LUKS header of $2" ;; esac\nexit 0')
        self.fake("clevis", "[ \"$2\" = list ] && cat <<'X'\n%s\nX\n[ \"$2\" != pass ] || echo share\nexit 0" % "\n".join(BINDINGS))
        self.fake("clevis-luks-pass", "exit 0")

    def fake(self, name, body):
        path = os.path.join(self.tmp, "bin", name)
        with open(path, "w") as fh:
            fh.write("#!/bin/bash\necho \"%s $*\" >> %s/log\n%s\n" % (name, self.tmp, body))
        os.chmod(path, 0o755)

    def machine(self, on, under, listed=FOREIGN + (OWN,)):
        """`on`: {a place: its findmnt SOURCE}, `under`: {a source: lsblk's lines down from it}."""
        self.fake("findmnt", "case $* in *FSTYPE*) echo xfs; exit ;; esac\ncase ${*: -1} in\n%s\n*) exit 1 ;;\nesac" % cases(on))
        self.fake("lsblk", "case ${*: -1} in\n%s\nesac" % cases(under))
        self.fake("blkid", "case \"$*\" in *\" UUID \"*) echo \"id-of-${*: -1}\" ;; *UUID=second*) echo /dev/sdb1 ;; *) printf '%%s\\n' %s ;; esac" % " ".join(listed))

    def sh(self, script, data=""):
        open(self.tmp + "/log", "w").close()
        r = subprocess.run(["bash", "-c", script.replace("/run/kiwi-", self.tmp + "/kiwi-").replace("/etc/crypttab", self.tmp + "/crypttab")
                            .replace("readlink -f", "echo"), "x"], input=data, text=True, capture_output=True,
                           env={"PATH": self.tmp + "/bin:" + os.environ["PATH"], "HOME": self.tmp})
        with open(self.tmp + "/log") as fh:
            self.asked = [ln for ln in fh.read().splitlines() if ln.split()[0] in ("cryptsetup", "clevis")]
        return r

    def only_own(self, r, *says):
        self.assertEqual([ln for ln in self.asked for f in FOREIGN if f in ln], [], r.stdout)
        self.assertFalse([f for f in FOREIGN if f in r.stdout + r.stderr], r.stdout + r.stderr)
        self.assertEqual(r.returncode, 0, r.stderr)
        for x in says:
            self.assertIn(x, r.stdout)

    def test_metadata_size_is_of_the_system_disk_only(self):
        script = 'kv() { echo "$1=$2"; }\n' + facts.DISK
        for size in ("16384", "65536", "bad"):
            self.fake("cryptsetup", 'case "$2" in /dev/sda4) echo "Metadata area:  %s [bytes]" ;; *) exit 1 ;; esac' % size)
            r = self.sh(script)
            self.only_own(r)
            self.assertEqual(facts.parse(r.stdout).get("luks_metadata_size"), int(size) if size.isdigit() else None)
        self.machine({"/": "/dev/sda2"}, {"/dev/sda2": ["/dev/sda2 part"]})
        self.assertNotIn("luks_metadata_size", facts.parse(self.sh(script).stdout))

    def test_each_step_leaves_other_peoples_disks_alone(self):
        self.only_own(self.sh(unlock.LIST_SCRIPT, "pw\n\n"), "device /dev/sda4\nheader ")
        self.only_own(self.sh(unlock.ADD_KEY_SCRIPT, "pw\n\n"), "already /dev/sda4")
        self.assertIn("/dev/sda4", " ".join(self.asked))
        self.sh(luks.SWAP_SCRIPT, "once\nnext\n\n")                      # (every password opens here, so the check of the old one ends it)
        self.assertIn("luksChangeKey", " ".join(self.asked))
        self.assertEqual([ln for ln in self.asked for f in FOREIGN if f in ln], [])
        self.only_own(self.sh(unlock.DROP_TPM_SCRIPT), "dropped /dev/sda4 2")
        self.only_own(self.sh(unlock.BOUND_SCRIPT), "bound /dev/sda4")
        self.only_own(self.sh(unlock.UNBIND_SCRIPT, "pw"), "unbound /dev/sda4 1")
        self.only_own(self.sh(luks.DISKS_SCRIPT), "id-of-/dev/sda4 ")
        self.only_own(self.sh(unlock.RINGS_ANSWER))
        self.assertIn("clevis luks pass -d /dev/sda4 -s 1", self.asked)

    def test_a_password_that_does_not_open_it_is_tried_on_no_other(self):
        self.fake("cryptsetup", "[ \"$1\" != open ]")
        self.only_own(self.sh(unlock.LIST_SCRIPT, "pw\n\n"), "none")
        self.assertEqual(len([ln for ln in self.asked if " --test-passphrase " in ln]), 1)
        self.only_own(self.sh(luks.SWAP_SCRIPT, "once\nnext\nnow\n"), "none")

    def test_a_supplied_installer_password_is_only_checked(self):
        self.only_own(self.sh(luks.SWAP_SCRIPT, "\nsupplied\nold\n"), "already " + OWN)
        self.assertFalse(any("luksChangeKey" in c for c in self.asked))

    def test_a_swap_needs_a_successful_change_and_only_the_new_password(self):
        self.fake("cryptsetup", r'''
slots=$HOME/slots
case "$1" in
    open) [ "$2" = --test-passphrase ] && grep -qxF "$(cat "${3#--key-file=}")" "$slots" ;;
    luksChangeKey)
        grep -qxF "$(cat "${3#--key-file=}")" "$slots" || exit 2
        how=$(cat "$HOME/change")
        [ "$how" = both ] || : > "$slots"
        [ "$how" = neither ] || echo "$(cat "$5")" >> "$slots"
        [ "$how" != failed ] ;;  # even if it wrote the slot, its failure counts
    *) exit 2 ;;
esac''')
        for how, key, code, answer in (("failed", "once", 3, ""), ("both", "once", 3, ""), ("neither", "once", 3, ""),
                                       ("ok", "once", 0, "swapped"), ("ok", "next", 0, "already"), ("ok", "current", 0, "current")):
            with self.subTest(change=how, key=key):
                with open(self.tmp + "/slots", "w") as f:
                    f.write(key + "\n")
                with open(self.tmp + "/change", "w") as f:
                    f.write(how)
                r = self.sh(luks.SWAP_SCRIPT, "once\nnext\ncurrent\n")
                self.assertEqual((r.returncode, r.stdout), (code, answer + " " + OWN + "\n" if answer else ""), r.stderr)
                self.assertEqual(sum("luksChangeKey" in c for c in self.asked), int(key == "once"))

    def test_a_rejected_password_keeps_every_tang_slot(self):
        self.fake("cryptsetup", 'cat > "$HOME/tried"; exit 2')
        r = self.sh(unlock.UNBIND_SCRIPT, "wrong passphrase")
        self.only_own(r)
        with open(self.tmp + "/tried") as f:
            self.assertEqual(f.read(), "wrong passphrase")
        self.assertIn("cryptsetup open --test-passphrase %s --key-file -" % OWN, self.asked)
        self.assertFalse(any("luks unbind" in c for c in self.asked))
        self.assertEqual(r.stdout, "")

    def units(self):
        """systemd-run and systemctl: the unit runs at once, or it is over after three looks when $HOME/runs is there."""
        self.fake("systemd-run", 'while [ "${1#--}" != "$1" ]; do shift; done\n"$@"; exit 0')
        self.fake("systemctl", r'''[ "$1" = is-active ] || exit 0
[ -s "$HOME/runs" ] || exit 3
sed -i 1d "$HOME/runs"; [ -s "$HOME/runs" ] || echo ''' + OWN + r''' > "$HOME/kiwi-reencrypt.done"''')
        self.fake("journalctl", "echo 'No key available with this passphrase.'")
        self.fake("sleep", "exit 0")

    def test_a_new_volume_key_goes_on_without_its_kiwi(self):
        """cryptsetup cannot go on with a disk that is open once its process died (the lab, 29 Dec 2026: `Device is still in use`)."""
        self.units()
        self.fake("cryptsetup", "exit 9")
        for runs, said in (("1\n2\n3\n", ".\n.\n"), ("", "")):          # it still runs from the run before; it was over before
            with self.subTest(runs=runs):
                with open(self.tmp + "/runs", "w") as f:
                    f.write(runs)
                with open(self.tmp + "/kiwi-reencrypt.done", "w") as f:
                    f.write("" if runs else OWN + "\n")
                r = self.sh(luks.REENCRYPT_SCRIPT, "pw\n" + OWN + "\n")
                self.assertEqual((r.returncode, r.stdout, self.asked), (0, said, []), r.stderr)
                self.assertFalse(os.path.exists(self.tmp + "/kiwi-reencrypt.done"))       # (the next install's disk gets its own)
        with open(self.tmp + "/kiwi-reencrypt.done", "w") as f:
            f.write("/dev/sdz9\n")                                         # another disk's result is not this one's
        self.assertEqual(self.sh(luks.REENCRYPT_SCRIPT, "pw\n" + OWN + "\n").returncode, 3)

    def test_reencrypt_removes_the_key_directory_even_on_failure(self):
        self.units()
        for code in (0, 1):
            with self.subTest(code=code):
                self.fake("cryptsetup", r'''
[ "$1 $2" = "reencrypt --batch-mode" ] || exit 2
for arg; do case $arg in --key-file=*) key=${arg#*=} ;; esac; done
printf '%s\n' "$key" "${!#}" > "$HOME/used"
cat "$key" >> "$HOME/used" || exit 2
exit ''' + str(code))
                r = self.sh(luks.REENCRYPT_SCRIPT, "  key\\word  \n" + OWN + "\n")
                self.assertEqual(r.returncode, 3 if code else 0, r.stderr)
                self.assertEqual("No key available with this passphrase." in r.stderr, bool(code))
                with open(self.tmp + "/used") as f:
                    key, dev, password = f.read().split("\n", 2)
                self.assertEqual((dev, password), (OWN, "  key\\word  "))
                self.assertTrue(key.startswith(self.tmp + "/kiwi-luks."))
                self.assertFalse(os.path.exists(os.path.dirname(key)))

    def test_a_disk_that_opened_before_counts_only_while_it_is_its_own(self):
        """The device kept from the last time (luks.known_opens) may be another disk's name by now."""
        for script in (unlock.LIST_SCRIPT, unlock.ADD_KEY_SCRIPT):
            self.only_own(self.sh(script, "pw\n%s 0123456789abcdef\n" % FOREIGN[0]), "/dev/sda4")

    def test_no_disk_of_its_own_is_encrypted(self):
        """An unencrypted system beside somebody's encrypted disks: nothing is taken in its place."""
        for on, under in (({"/": "/dev/sda2", "/var/lib": "/dev/sda2"}, {"/dev/sda2": ["/dev/sda2 part", "/dev/sda disk"]}),
                          ({"/": "tmpfs", "/var/lib": "tmpfs"}, {"none": "none"})):
            self.machine(on, under)
            for script, says in ((unlock.LIST_SCRIPT, "none"), (unlock.ADD_KEY_SCRIPT, "none"), (luks.SWAP_SCRIPT, "none"), (unlock.DROP_TPM_SCRIPT, ""),
                                 (unlock.BOUND_SCRIPT, ""), (unlock.UNBIND_SCRIPT, ""), (luks.DISKS_SCRIPT, ""),
                                 (unlock.RINGS_ANSWER, "")):
                self.only_own(self.sh(script, "pw\npw\n\n"), says)
                self.assertEqual(self.asked, [], script[:200])

    def test_another_system_mounted_at_sysroot_is_not_its_own(self):
        """/sysroot says where the system is only where / is an image; on Debian somebody may mount another disk there."""
        theirs = {"/dev/mapper/theirs": ["/dev/mapper/theirs crypt", FOREIGN[0] + " part", "/dev/nvme0n1 disk"]}
        self.machine({"/": "/dev/sda2", "/sysroot": "/dev/mapper/theirs"}, dict(theirs, **{"/dev/sda2": ["/dev/sda2 part", "/dev/sda disk"]}))
        for script in (unlock.LIST_SCRIPT, unlock.ADD_KEY_SCRIPT, luks.SWAP_SCRIPT):
            self.only_own(self.sh(script, "pw\npw\n\n"), "none")
            self.assertEqual(self.asked, [], script[:200])
        self.machine({"/": "/dev/mapper/root", "/sysroot": "/dev/mapper/theirs"}, dict(theirs, **UNDER))
        self.only_own(self.sh(unlock.LIST_SCRIPT, "pw\n\n"), "device /dev/sda4\n")

    def test_a_system_on_two_encrypted_disks_is_left_as_it_is(self):
        self.machine({"/": "/dev/mapper/vg-root", "/var/lib": "/dev/mapper/vg-root"},
                     {"/dev/mapper/vg-root": ["/dev/mapper/vg-root lvm", "/dev/mapper/a crypt", "/dev/sda3 part", "/dev/sda disk", "/dev/mapper/b crypt",
                                              "/dev/sdb3 part", "/dev/sdb disk"]}, FOREIGN + ("/dev/sda3", "/dev/sdb3"))
        for script in (unlock.LIST_SCRIPT, unlock.ADD_KEY_SCRIPT, luks.SWAP_SCRIPT):
            self.only_own(self.sh(script, "pw\npw\n\n"), "several /dev/sda3 /dev/sdb3")
            self.assertEqual(self.asked, [])
        host = types.SimpleNamespace(name="quince")
        with self.assertRaises(KiwiError) as e:
            luks.several(host, "several /dev/sda3 /dev/sdb3\n")
        self.assertIn("quince: its system is on more than one encrypted disk (/dev/sda3, /dev/sdb3)", str(e.exception))
        with mock.patch.object(unlock.remote, "run", return_value=b"several /dev/sda3 /dev/sdb3\n"), mock.patch.object(luks, "known_opens", return_value=""):
            self.assertRaisesRegex(KiwiError, "more than one", unlock._listing, host, "t", "pw")

    def test_what_a_system_can_be_on(self):
        def own(on, under):
            self.machine(on, under)
            return self.sh(atrest.OWN_DISKS + "own_disks").stdout.split()
        disk = ["/dev/vda3 part", "/dev/vda disk"]
        self.assertEqual(own({"/": "/dev/mapper/vg-root", "/usr": "/dev/mapper/vg-root", "/var/lib": "/dev/mapper/vg-var"},
                             {"/dev/mapper/vg-root": ["/dev/mapper/vg-root lvm", "/dev/mapper/c crypt"] + disk,
                              "/dev/mapper/vg-var": ["/dev/mapper/vg-var lvm", "/dev/mapper/c crypt"] + disk}), ["/dev/vda3"])
        self.assertEqual(own({"/": "/dev/mapper/c"}, {"/dev/mapper/c": ["/dev/mapper/c crypt", "/dev/md0 raid1", "/dev/sda2 part", "/dev/sda disk"]}), ["/dev/md0"])
        self.assertEqual(own({"/": "/dev/mapper/c"}, {"/dev/mapper/c": ["/dev/mapper/c crypt", "/dev/mapper/c_dif crypt"] + disk}), ["/dev/vda3"])
        # a data disk of its settings (mounts:), wherever it is mounted, is not its system's
        self.assertEqual(own({"/": "/dev/mapper/c", "/var/lib": "/dev/mapper/kiwi-data-var-lib"}, {"/dev/mapper/c": ["/dev/mapper/c crypt"] + disk,
                              "/dev/mapper/kiwi-data-var-lib": ["/dev/mapper/kiwi-data-var-lib crypt", "/dev/vdb1 part"]}), ["/dev/vda3"])

    def test_the_guard_asks_for_what_its_own_boot_waits_for(self):
        """A second disk in its crypttab counts; one with nofail (Kiwi Server's own data disks) or noauto does not hold it back."""
        self.fake("clevis", "[ \"$2\" = list ] && cat <<'X'\n%s\nX\n[ \"$2\" != pass ] || [ \"$4\" != /dev/sdb1 ]" % BINDINGS[0])
        for line, held in (("data UUID=second none luks", True), ("data /dev/sdb1 none luks", True), ("data UUID=second none luks,nofail", False),
                           ("data /dev/sdb1 none noauto,luks", False), ("# data UUID=second none luks", False),
                           ("kiwi-data-mnt UUID=second /etc/kiwi-server/disks/x.key luks,nofail", False)):
            with open(self.tmp + "/crypttab", "w") as fh:
                fh.write(line + "\n")
            self.assertEqual(self.sh(unlock.RINGS_ANSWER).returncode != 0, held, line)
            self.assertFalse([ln for ln in self.asked for f in FOREIGN if f in ln])

    def test_the_agent_binds_its_own_disk_anew_and_no_other(self):
        rings = machineagent.SCRIPT.split("\nrings() {")[1].split("\n}\n")[0]
        self.assertIn("for dev in $(own_disks); do", rings)
        self.assertIn(atrest.OWN_DISKS, machineagent.SCRIPT)
        self.assertNotIn("TYPE=crypto_LUKS", rings)         # (its data disks by the LUKS id in the role's table)

    def test_a_stand_in_is_looked_for_on_its_own_disk(self):
        """unlock.drop_standin: its listing decides whether the TPM's binding goes at all."""
        ran = []

        def run(tgt, script, *a, **k):
            ran.append(script)
            return b""
        with mock.patch.object(unlock.remote, "run", side_effect=run):
            unlock.drop_standin(types.SimpleNamespace(name="quince"), "t")
        self.only_own(self.sh(ran[0]), "dev /dev/sda4\n1: sss")

    def test_the_installer_takes_the_disk_it_installed_to_or_the_only_one(self):
        post = clientiso._disk_post("pw", {"t": 1}).split("    install -d")[0] + "    echo \"bind $dev\"\nfi\n"
        self.only_own(self.sh(post), "bind /dev/sda4")
        self.machine({"none": "none"}, {"none": "none"})                # (its / not seen from in there, and three disks: none)
        self.assertEqual(self.sh(post).stdout, "")
        self.machine({"none": "none"}, {"none": "none"}, listed=("/dev/vda3",))
        self.assertEqual(self.sh(post).stdout, "bind /dev/vda3\n")

    def test_no_script_goes_through_every_encrypted_disk(self):
        """What lists them all may only look: the desktop's agent counts them, its installer takes the only one,
        and the page draws a lock at the disks a machine reported (ui.py runs nothing anywhere)."""
        found = set()
        for base, _dirs, files in os.walk(LIB):
            for f in files:
                if f.endswith(".py"):
                    with open(os.path.join(base, f), encoding="utf-8") as fh:
                        if re.search(r"TYPE=crypto_LUKS|\"crypto_LUKS\"", fh.read()):
                            found.add(f)
        self.assertEqual(sorted(found), ["clientagent.py", "clientiso.py", "ui.py"])
        with open(os.path.join(LIB, "ui.py"), encoding="utf-8") as fh:
            self.assertNotRegex(fh.read(), r"\bsubprocess\b|remote\.run|TYPE=crypto_LUKS")


if __name__ == "__main__":
    unittest.main()
