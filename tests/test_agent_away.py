"""Kiwi Agent (76): a laptop's disk has a LUKS slot of its own for away from home, beside the one for home (docs/design/unlock.md, "Away from
home"). A disk of its own here: its slots with their keys, and a clevis that asks its Tang servers."""
import base64
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import desktop_keys
import fake_token
import test_clients
from kiwiserver import away, awayboot, cli, clientagent, control, luks
from kiwiserver.util import KiwiError
from test_unlock_away import PORT, Base as Network

Agent = type("Agent", (unittest.TestCase,), {k: v for k, v in vars(test_clients.TestClientProfileAndOrders).items() if not k.startswith("test_")})
HOME = {"t": 1, "pins": {"tang": [{"url": "http://192.168.2.30:7500", "adv": {"payload": "home"}}]}}
HOME_2 = {"t": 1, "pins": {"tang": [{"url": "http://192.168.2.30:7500", "adv": {"payload": "home-new"}}]}}
AWAY = {"t": 1, "pins": {"tang": [{"url": "http://away@vpn.example.org:%s" % PORT, "adv": {"payload": "away"}}]}}
OWN = {"t": 1, "pins": {"tang": [{"url": "http://10.1.2.3:80", "adv": {"payload": "own"}}]}}        # (a binding that a person made)
AWAY_2 = {"t": 1, "pins": {"tang": [{"url": "http://away@vpn.example.org:%s" % PORT, "adv": {"payload": "away-new"}}]}}

DISK = r'''#!%(python)s
import json, os, sys
sys.path.insert(0, "%(tests)s")
import fake_token
at, a = "%(t)s", sys.argv[1:]
there = lambda n: os.path.exists(os.path.join(at, n))
disk = json.load(open(at + "/slots"))
size = int(open(at + "/size").read()) if there("size") else 3
opt = lambda k: a[a.index(k) + 1] if k in a else None
def keep(): json.dump(disk, open(at + "/slots", "w"))
ids = json.load(open(at + "/ids")) if there("ids") else {}         # (the number of a slot's token, where it is not the slot's)
ids = {n: int(ids.get(n, n)) for n in disk if disk[n][1]}
def cut(what):       # (a power cut right after it)
    if there("cut." + what): os.remove(at + "/cut." + what); os.kill(os.getppid(), 9)
if a[0] == "encrypt" and sys.stdin.read() == "x":
    print(fake_token.token(json.loads(a[2])))
elif a[0] == "encrypt":
    if there("breaks"): open(at + "/broken.dump", "w")       # (the room is measured with this: the dump after it breaks off)
    jwe = fake_token.token(json.loads(a[2]))
    print(jwe.ljust(int(open(at + "/size.new").read()) if there("size.new") else size, "j"))
elif a[0] == "decrypt":     # (the one for away from home answers nobody until a person opened it, or it is Automatic there)
    url = lambda pin: not there("public") if "vpn.example.org" in pin["url"] else there("silent")
    sys.exit(0 if fake_token.opens(sys.stdin.read().split(".")[0] + ".", lambda pin: not url(pin) and not there("silent.new")) else 1)
elif a[:2] == ["token", "export"]:
    print("j" * size)
elif a[0] == "luks" and a[1] == "list":
    if there("no.list") or there("no.list.both") and {"30", "31"} <= set(disk): sys.exit(1)
    for n in sorted(disk, key=int):
        if disk[n][1]: print("%%s: sss '%%s'" %% (n, json.dumps(fake_token.shown(disk[n][1]))))
elif a[0] == "luks" and a[1] == "pass":
    key, cfg = disk[opt("-s")]
    open(at + "/asked", "a").write(cfg["pins"]["tang"][0]["url"] + "\n")
    if "vpn.example.org" in json.dumps(cfg) and not there("public"): sys.exit(1)      # (nobody opened the one for away from home)
    if "vpn.example.org" not in json.dumps(cfg) and (there("silent") or there("silent." + opt("-s"))): sys.exit(1)
    print(key)
elif a[0] == "luks" and a[1] == "bind":
    if there("refuses") or sys.stdin.read() not in [k for k, _c in disk.values()]: sys.exit("no key available")
    n = opt("-s") or str(next(i for i in range(32) if str(i) not in disk))
    if n in disk or opt("-t") and int(opt("-t")) in ids.values(): sys.exit("slot in use")
    ids[n] = int(opt("-t") or next(i for i in range(32) if i not in ids.values())); json.dump(ids, open(at + "/ids", "w"))
    disk[n] = ["key-%%s-%%d" %% (n, len(open(at + "/bound").readlines()) if there("bound") else 0), json.loads(a[-1])]
    open(at + "/bound", "a").write(n + "\n"); keep(); cut("bind")
elif a[0] == "luks" and a[1] == "unbind":
    if there("keeps") or there("keeps." + opt("-s")): sys.exit(1)
    del disk[opt("-s")]; keep(); cut("unbind")
elif a[0] == "read-slot":
    print(fake_token.token(disk[a[2]][1]))
elif a[0] == "luksDump":
    if "--dump-json-metadata" in a:
        body = json.dumps({"keyslots": {}, "tokens": {}})
        print(body + "x" * (600 + sum(size + 448 for k, c in disk.values() if c) - len(body)))
    else:
        if there("broken.dump"): os.remove(at + "/broken.dump"); print("Version: 2"); sys.exit(1)
        print("Version: 2\nMetadata area: 16384 [bytes]\nKeyslots:\n" + "".join("  %%s: luks2\n\tKey: 512 bits\n" %% n for n in sorted(disk, key=int)) + "Tokens:\n" +
              "".join("  %%s: clevis\n\tKeyslot:    %%s\n" %% (i, n) for i, n in sorted((i, n) for n, i in ids.items())) + "Digests:")
elif a[0] == "luksUUID":
    print("abcd-1234")
elif a[0] == "open":
    f = opt("--key-file")
    key = open(f).read() if f and f != "-" else sys.stdin.read()
    n = opt("--key-slot")
    sys.exit(0 if key in ([disk[n][0]] if n in disk else [] if n else [k for k, _c in disk.values()]) else 2)
else:
    sys.exit(1)
'''


class TestTheDisk(Agent):
    def setUp(self):
        super().setUp()
        # The masters' port answers with its signing key where there is `adv`, and that key signed the policy where there is `signed`
        self.w("bin/curl", self.read("bin/curl").replace("#!/bin/bash\n", '#!/bin/bash\ncase "$*" in *:%s/adv) echo "$*" >> %s/knocks; cat %s/adv 2>/dev/null; exit ;; esac\n'
                                                         % (PORT, self.t, self.t), 1), 0o755)
        self.w("bin/jose", '#!/bin/sh\n[ "$1" != jws ] || [ -e %s/signed ]\n' % self.t, 0o755)
        for name in ("clevis", "cryptsetup"):
            self.w("bin/" + name, DISK % {"t": self.t, "python": sys.executable, "tests": os.path.dirname(os.path.abspath(__file__))}, 0o755)
        fake_token.reader(self.t + "/bin", 'clevis read-slot "$1" "$2"')
        self.w("bin/lsblk", "#!/bin/sh\necho '/dev/vda3 crypto_LUKS'\n", 0o755)
        self.w("bin/findmnt", "#!/bin/sh\nexit 1\n", 0o755)
        os.remove(self.t + "/bin/rpm-ostree")
        self.script = self.script.replace("/run/kiwi-away", self.t + "/run/kiwi-away")
        self.disk({"0": ["my-own", None], "1": ["key-home", HOME]})
        self.w("state/unlock.json", self.text(HOME))
        self.w("state/unlock.slot", "1\n")
        self.w("state/unlock.sum", hashlib.sha256(self.text(HOME).encode()).hexdigest() + "\n")
        self.w("state/boot.sum", awayboot.SUM + "\n")                # (its boot system has its part)

    def text(self, policy):
        return json.dumps(policy, sort_keys=True, separators=(",", ":"))

    def disk(self, slots=None):
        if slots is not None:
            self.w("slots", json.dumps(slots))
        return {n: (json.loads(json.dumps(c))["pins"]["tang"][0]["adv"]["payload"] if c else "password") for n, (_k, c) in json.loads(self.read("slots")).items()}

    def profiled(self, home=HOME, away=None, key="", rc=0, known=True, automatic=False):
        """`known`: False, where the control node could not work out a policy that is None."""
        body = self.profile.decode()
        for word, p, none in (("unlock", home, "unbind"), ("unlock_away", away, "unbind_away")):
            if p:
                body += "%s %s\n" % (word, base64.b64encode(self.text(p).encode()).decode())
            elif known:
                body += "%s yes\n" % none
        body = (body + "away_automatic yes\n" * automatic + ("disk_password %s\n" % key if key else "")).encode()
        self.w("profile", body.decode())
        self.w("profile.sign", desktop_keys.answer("profile", "desk", body))
        self.answer("profile " + hashlib.sha256(body).hexdigest())
        self.run_agent(rc=rc)

    def later(self, name="away.tried", ago=600):
        old = time.time() - ago
        os.utime(os.path.join(self.t, "state", name), (old, old))

    def facts(self):
        """What its report says of its disk."""
        at = clientagent.FACTS.replace("/var/lib/kiwi-client", self.t + "/state").replace("/run/kiwi-away", self.t + "/run/kiwi-away")
        lines = [x for x in at.splitlines() if "bound_to" in x or "away_" in x or "echo \"unlock " in x]
        said = subprocess.run(["bash", "-c", "\n".join(lines).replace("%%", "%")], capture_output=True, text=True, env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])).stdout
        return clientagent.parse(said)

    def test_a_slot_of_its_own_after_the_one_for_home(self):
        self.profiled(away=AWAY)
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})        # (Clevis tries the slots in their order)
        self.assertEqual((self.read("state/away.slot"), self.read("state/unlock.slot")), ("31\n", "1\n"))
        self.assertNotIn("vpn.example.org", self.read("asked"))                             # (it could not answer, and is not asked)
        got = self.facts()
        self.assertEqual((got["away_to"], got["bound_to"]), tuple(hashlib.sha256(self.text(p).encode()).hexdigest()[:12] for p in (AWAY, HOME)))
        for f in ("logged", "nm", "run/sent.0"):
            self.assertNotIn("key-home", self.read(f))
        self.run_agent()                                                                    # nothing more to do
        self.assertEqual(self.read("bound").split(), ["31"])

    def test_the_networks_luks_password_needs_no_tang_server(self):
        self.w("silent", "")
        self.disk({"0": ["the-networks", None], "1": ["key-home", HOME]})
        self.w("state/disk.key", "the-networks")
        self.profiled(away=AWAY, key="the-networks")
        self.assertEqual((self.disk()["31"], self.read("asked")), ("away", ""))

    def test_it_waits_for_its_tang_servers_and_tries_every_five_minutes(self):
        self.w("silent", "")
        self.profiled(away=AWAY)
        self.assertIn("its Tang servers do not answer now", self.read("logged"))
        os.remove(self.t + "/silent")
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})
        self.later()
        self.run_agent()
        self.assertEqual(self.disk()["31"], "away")

    def test_a_new_key_there_and_at_home(self):
        self.profiled(away=AWAY)
        self.profiled(home=HOME_2, away=AWAY_2)
        self.assertEqual(self.disk(), {"0": "password", "2": "home-new", "30": "away-new"})
        self.assertLess(*self.tokens("2", "30"))
        self.profiled(home=HOME, away=AWAY)
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})        # home's before it every time
        self.assertLess(*self.tokens("1", "31"))

    def tokens(self, *slots):
        """Debian's boot system asks for the slots in the order of their tokens: home's first."""
        ids = json.loads(self.read("ids"))
        return [int(ids.get(s, s)) for s in slots]

    def test_no_slot_before_its_boot_system_has_the_part(self):
        """A restart between the two asked for both slots in turn, at home too (outside review)."""
        os.remove(self.t + "/state/boot.sum")
        self.profiled(away=AWAY)
        self.assertEqual((self.disk(), self.read("state/away.rollback")), ({"0": "password", "1": "home"}, ""))
        self.w("state/boot.sum", awayboot.SUM + "\n")
        self.run_agent()                                                                   # (at once then, not after five minutes)
        self.assertEqual(self.disk()["31"], "away")

    def test_a_boot_system_that_gets_no_part(self):
        """Neither initramfs-tools nor dracut with NetworkManager: it was bound all the same, and nothing was said."""
        os.remove(self.t + "/state/boot.sum")
        self.script = self.script.replace("/usr/share/initramfs-tools", self.t + "/none").replace("/usr/lib/dracut", self.t + "/none")
        self.profiled(away=AWAY)
        for _ in range(3):
            self.run_agent()
        self.assertEqual((self.disk(), self.facts().get("away_boot")), ({"0": "password", "1": "home"}, "none"))
        self.assertEqual(self.read("logged").count("its boot system does not unlock it away from home: the LUKS password does"), 1)
        self.assertEqual((away.on_image(self.facts()), away.no_part(self.facts())), (True, "Not with its boot system: LUKS password there"))
        self.profiled()
        self.assertIsNone(self.facts().get("away_to"))

    def test_off_takes_it_off_the_disk_and_leaves_home(self):
        self.profiled(away=AWAY)
        self.profiled()
        self.assertEqual((self.disk(), self.read("state/away.json"), self.facts().get("away_to")), ({"0": "password", "1": "home"}, "", None))
        self.assertIn("no longer unlocks away from home", self.read("logged"))

    def test_a_policy_that_is_not_known_changes_nothing(self):
        """The control node could not read the Tang servers' keys: that is no switch that went off."""
        self.profiled(away=AWAY)
        for home in (HOME, None):
            self.profiled(home=home, known=False)
            self.assertEqual((self.disk(), self.read("state/away.slot")), ({"0": "password", "1": "home", "31": "away"}, "31\n"))
        self.assertEqual(self.read("bound").split(), ["31"])

    def test_what_a_new_binding_for_home_left_is_never_the_one_for_away(self):
        """The note of a cut names the slots from before it. The one for away from home came later: its public part answers (Automatic), so it was
        taken for the home's, and the home's went."""
        for silent, left, home in (("silent.1", ["2"], "2"), ("silent.2", ["1"], "1"), ("silent", ["1", "2"], "1")):
            with self.subTest(silent=silent):
                self.disk({"0": ["my-own", None], "1": ["key-home", HOME], "2": ["key-new", HOME_2], "31": ["key-away", AWAY]})
                for f, text in {"unlock.slot": "1", "unlock.sum": "older", "unlock.before": "1 \n%s\n1" % hashlib.sha256(self.text(HOME_2).encode()).hexdigest(),
                                "away.slot": "31", "away.sum": hashlib.sha256(self.text(AWAY).encode()).hexdigest(), "away.json": self.text(AWAY)}.items():
                    self.w("state/" + f, text + "\n" * (f != "away.json"))
                self.w("public", "")
                self.w(silent, "")
                self.profiled(home=HOME_2, away=AWAY)
                os.remove(self.t + "/" + silent)
                have = self.disk()
                self.assertEqual((have["0"], have["31"], self.read("state/away.slot")), ("password", "away", "31\n"))
                self.assertEqual((sorted(set(have) - {"0", "31"}), self.read("state/unlock.slot")), (left, home + "\n"))

    def test_the_agent_reports_a_removed_home_slot(self):
        self.profiled(home=None)
        self.assertEqual(self.disk(), {"0": "password"})
        self.assertEqual(self.facts().get("unlock"), "unbound")

    def test_the_slot_for_away_is_no_other_way_in(self):
        """Its key answers nobody On demand, and it goes with its switch: a disk with nothing else keeps its binding for home."""
        self.disk({"1": ["key-home", HOME], "31": ["key-away", AWAY]})
        self.w("state/away.slot", "31\n")
        self.w("keeps.31", "")
        self.profiled(home=None)
        self.assertEqual(self.disk(), {"1": "home", "31": "away"})
        self.assertIn("another way to open it could not be confirmed", self.read("logged"))

    def test_the_slot_for_away_proves_nothing(self):
        """The network's old LUKS password goes off a disk only when another way in is proven."""
        self.disk({"0": ["the-old-one", None], "1": ["key-home", HOME], "31": ["key-away", AWAY]})
        self.w("state/away.slot", "31\n")
        self.w("public", "")
        def proof():
            code = "st=%s/state dev=/dev/vda3 current=own drop=([0]=x) KIWI_CLEVIS_WAIT=5\n%s\nhead=$(cryptsetup luksDump $dev); active=$(disk_slots <<< \"$head\")\n" \
                   "disk_proof '' && echo $survivor" % (self.t, clientagent.RETIRE)
            return subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])).stdout
        self.assertEqual(proof(), "1\n")
        self.w("silent", "")
        self.assertEqual(proof(), "")

    def test_a_power_cut_while_it_is_bound(self):
        self.w("cut.bind", "")
        self.profiled(away=AWAY, rc=-9)
        self.assertEqual((self.disk()["31"], self.read("state/away.slot"), self.read("state/away.rollback").split("\n")[0]), ("away", "", "31"))
        self.later()
        self.run_agent()
        self.run_agent()
        self.assertEqual((self.disk(), self.read("state/away.slot"), self.read("state/away.rollback")),
                         ({"0": "password", "1": "home", "31": "away"}, "31\n", ""))

    def test_a_cut_after_the_one_before_went_and_nothing_answers_at_home(self):
        """The new one is the only one for away from home then: it was removed with the next start, and could not be made again there."""
        self.profiled(away=AWAY)
        self.w("cut.unbind", "")
        self.profiled(away=AWAY_2, rc=-9)
        self.w("silent", "")
        want = ({"0": "password", "1": "home", "30": "away-new"}, "30\n", "", hashlib.sha256(self.text(AWAY_2).encode()).hexdigest()[:12])
        for _ in range(3):
            self.later()
            self.run_agent()
            self.assertEqual((self.disk(), self.read("state/away.slot"), self.read("state/away.rollback"), self.facts()["away_to"]), want)
        self.assertEqual(self.read("bound").split(), ["31", "30"])

    def test_taking_it_over_is_cut_off_too(self):
        """Both notes name the same slot then: it is no leftover of itself."""
        self.profiled(away=AWAY)
        self.w("state/away.rollback", "31\n%s\nhttp://away@vpn.example.org:%s\n" % (self.read("state/away.sum").strip(), PORT))
        self.w("silent", "")
        self.run_agent()
        self.assertEqual((self.disk(), self.read("state/away.slot"), self.read("state/away.rollback")), ({"0": "password", "1": "home", "31": "away"}, "31\n", ""))

    def test_a_binding_of_somebody_else_is_never_removed(self):
        """A dump that broke off after its first line showed every slot as free, and the one that was in there went with the rollback."""
        self.disk({"0": ["my-own", None], "1": ["key-home", HOME], "31": ["key-own", OWN]})
        self.w("breaks", "")
        self.profiled(away=AWAY)
        for _ in range(2):
            self.later()
            self.run_agent()
            self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "own"})
        os.remove(self.t + "/breaks")
        self.later()
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "30": "away", "31": "own"})
        self.profiled()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "own"})

    def test_an_empty_policy_file_is_no_word_to_take_it_off(self):
        """A power cut while the file was written left it empty: the binding went before the next profile was there (outside review)."""
        self.profiled(away=AWAY)
        self.w("state/away.json", "")
        self.run_agent()
        self.assertEqual((self.disk()["31"], self.read("state/away.slot")), ("away", "31\n"))
        self.w("keeps", "")
        self.profiled()                                                                     # (Off could not be done: it is tried again)
        os.remove(self.t + "/keeps")
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})

    def test_a_slot_that_a_person_gave_to_another_binding_stays(self):
        """Slot 31 was noted, and its number was enough to take away whatever is in it (outside review)."""
        self.ready_to_leave()
        slots = json.loads(self.read("slots"))
        self.assertEqual(self.disk()["31"], "away")
        slots["31"] = ["my-key", OWN]
        self.disk(slots)
        self.profiled()
        self.assertEqual((self.disk(), self.read("state/away.slot")), ({"0": "password", "1": "home", "31": "own"}, ""))
        self.assertIn("Slot 31 of the disk has another binding than the agent's. It stays.", self.read("logged"))
        self.run_agent("leave")
        self.assertEqual(self.disk(), {"0": "password", "31": "own"})

    def test_a_number_that_somebody_else_has_by_now(self):
        """Shut off before the binding was made, and a person bound the disk themselves since: the note names their slot."""
        self.w("state/away.json", self.text(AWAY))
        self.w("state/away.rollback", "31\n%s\nhttp://away@vpn.example.org:%s\n" % ("0" * 64, PORT))
        self.disk({"0": ["my-own", None], "1": ["key-home", HOME], "31": ["key-own", OWN]})
        self.run_agent()
        self.assertEqual((self.disk()["31"], self.read("state/away.rollback")), ("own", ""))

    def test_a_power_cut_after_the_one_before_went(self):
        """The new one stays, and is the one for away from home from then on."""
        self.profiled(away=AWAY)
        self.w("cut.unbind", "")
        self.profiled(away=AWAY_2, rc=-9)
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "30": "away-new"})
        self.later()
        self.run_agent()
        self.run_agent()
        self.assertEqual((self.disk(), self.read("state/away.slot"), self.facts()["away_to"]),
                         ({"0": "password", "1": "home", "30": "away-new"}, "30\n", hashlib.sha256(self.text(AWAY_2).encode()).hexdigest()[:12]))

    def image(self, args="root=UUID=0 rd.neednet=1 ip=dhcp quiet rd.neednet=1 ip=dhcp\n"):      # (by the image and by its install media: a call takes one of each)
        for name in ("cmdline", "kargs"):
            self.w(name, args)
        self.w("bin/rpm-ostree", """#!/bin/sh
[ "$*" != kargs ] || { [ ! -e %s/silent ] || { echo away >&2; exit 1; }; cat %s/kargs; exit 0; }
echo "$*" >> %s/did; [ ! -e %s/refuses ] || { echo busy >&2; exit 1; }
sed -i 's/ rd.neednet=1//; s/ ip=dhcp//' %s/kargs
""" % ((self.t,) * 5), 0o755)
        self.w("bin/systemctl", "#!/bin/sh\n[ \"$1\" != is-system-running ] || echo running\n", 0o755)
        self.w("bin/ostree", "#!/bin/sh\n[ \"$*\" = 'admin status' ] && cat %s/status\n" % self.t, 0o755)
        self.w("status", "* default aaa.0\n    origin: new\n  default ccc.0 (rollback)\n")
        self.w("booted", "")
        self.script = self.script.replace("/proc/cmdline", self.t + "/cmdline").replace("/run/ostree-booted", self.t + "/booted").replace(
            "/run/ostree/staged-deployment", self.t + "/staged")

    def test_an_os_image_that_starts_the_network_itself_needs_no_kernel_arguments(self):
        """With them every start waited for a network after the typed password too, and `bind` or the image before had set them."""
        self.image()
        self.run_agent()
        self.assertEqual(self.read("did"), "")                      # (no part in its boot system: it needs them)
        os.makedirs(self.t + "/run/kiwi-away")
        self.w("silent", "")
        self.run_agent()
        self.assertEqual(self.read("did"), "")
        self.assertIn("its boot still waits for a network without one: away", self.read("logged"))
        os.remove(self.t + "/silent")
        self.w("refuses", "")
        self.later("kargs.tried", 90000)
        self.run_agent()
        self.run_agent()
        self.assertEqual(self.read("did"), "kargs --delete-if-present=rd.neednet=1 --delete-if-present=ip=dhcp\n")
        self.assertIn("its boot still waits for a network without one: busy", self.read("logged"))
        os.remove(self.t + "/refuses")
        for _ in range(3):                                          # (once, also before the restart that it counts from)
            self.later("kargs.tried", 90000)
            self.run_agent()
        self.assertEqual((self.read("did").count("\n"), self.read("logged").count("its boot no longer waits for a network")), (3, 1))
        self.assertEqual(self.read("kargs"), "root=UUID=0 quiet\n")

    def test_another_image_at_the_next_start_keeps_the_kernel_arguments(self):
        """rpm-ostree changes those of the next start: an older image, or one without the part, needs them to open its disk."""
        self.image()
        os.makedirs(self.t + "/run/kiwi-away")
        self.w("staged", "")
        self.run_agent()
        os.remove(self.t + "/staged")
        now = self.read("status")
        for status in ("  default ccc.0 (pending)\n* default aaa.0\n", ""):          # (gone back to, or chosen; no answer)
            self.w("status", status)
            self.run_agent()
        self.w("status", now)
        os.remove(self.t + "/booted")
        self.run_agent()
        self.assertEqual(self.read("did"), "")
        self.w("booted", "")
        self.run_agent()
        self.assertEqual(self.read("kargs"), "root=UUID=0 quiet\n")

    def test_kernel_arguments_that_are_not_the_agents_stay(self):
        """A computer whose disk is not bound has them from somebody else; a fixed address is a person's; and what was taken once and set again is too."""
        os.makedirs(self.t + "/run/kiwi-away")
        for args in ("my.rd.neednet=1 xip=dhcp", "rd.neednet=1 ip=192.0.2.9::192.0.2.1:255.255.255.0::eno1:none", "rd.neednet=1", "ip=dhcp",
                     "rd.neednet=1 ip=dhcp ip=192.0.2.9::192.0.2.1:255.255.255.0::eno1:none"):
            self.image("root=UUID=0 %s quiet\n" % args)
            self.run_agent()
        self.image()
        slot = self.read("state/unlock.slot")
        os.remove(self.t + "/state/unlock.slot")
        self.run_agent()
        self.assertEqual(self.read("did"), "")
        self.w("state/unlock.slot", slot)
        self.run_agent()
        did = self.read("did")
        self.assertEqual(self.read("kargs"), "root=UUID=0 quiet\n")
        self.image()
        self.later("kargs.tried", 90000)
        self.run_agent()
        self.assertEqual(self.read("did"), did)

    def test_arguments_that_stay_are_not_taken_again_and_again(self):
        """By the image itself, for one: rpm-ostree says yes and they are still there."""
        os.makedirs(self.t + "/run/kiwi-away")
        self.image()
        self.w("bin/rpm-ostree", self.read("bin/rpm-ostree").replace("sed -i", ": sed -i"), 0o755)
        self.run_agent()
        self.assertEqual(self.read("did").count("\n"), 1)
        self.assertIn("without one: rpm-ostree kept them", self.read("logged"))

    def test_an_os_image_without_the_part_gets_no_slot(self):
        """Clevis there asks for both slots in turn, the first time before there is a network: at home the public port opened the disk (lab)."""
        self.w("bin/rpm-ostree", "#!/bin/sh\nexit 0\n", 0o755)
        os.remove(self.t + "/state/boot.sum")
        self.profiled(away=AWAY)
        self.assertEqual((self.disk(), self.facts().get("away_boot"), self.read("bound")), ({"0": "password", "1": "home"}, "image", ""))
        self.later()
        self.run_agent()
        self.assertEqual(self.read("logged").count("does not unlock it away from home"), 1)
        os.makedirs(self.t + "/run/kiwi-away")                                              # (a newer image brings it: nobody chooses again)
        self.later()
        self.run_agent()
        self.assertEqual((self.disk(), self.facts().get("away_boot")), ({"0": "password", "1": "home", "31": "away"}, "ready"))
        os.rmdir(self.t + "/run/kiwi-away")                                                 # (and one without it again)
        self.assertEqual(self.facts()["away_to"], hashlib.sha256(self.text(AWAY).encode()).hexdigest()[:12])
        self.run_agent()
        self.assertEqual((self.disk(), self.facts().get("away_to")), ({"0": "password", "1": "home"}, None))

    def test_the_last_way_in_stays(self):
        self.profiled(away=AWAY)
        slots = json.loads(self.read("slots"))
        self.disk({"31": slots["31"]})                                                      # (a person took the others off)
        self.w("state/unlock.slot", "")
        self.profiled(home=None)
        self.assertEqual(self.disk(), {"31": "away"})

    def test_a_person_took_it_off(self):
        self.profiled(away=AWAY)
        slots = json.loads(self.read("slots"))
        del slots["31"]
        self.disk(slots)
        self.profiled()
        self.assertEqual((self.disk(), self.read("state/away.slot")), ({"0": "password", "1": "home"}, ""))

    def test_without_a_binding_for_home_it_waits(self):
        self.disk({"0": ["my-own", None]})
        for f in ("unlock.slot", "unlock.sum"):
            os.remove(os.path.join(self.t, "state", f))
        self.profiled(away=AWAY)
        self.assertEqual(self.disk(), {"0": "password"})

    def test_home_comes_first_when_the_header_is_full(self):
        """Each binding takes 4,448 of the header's 12,288 bytes: two have room, never three."""
        self.w("size", "4000")
        self.profiled(away=AWAY)
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})
        for f in ("adv", "signed"):                                                          # (the masters' port answers)
            self.w(f, "x\n")
        self.w("bin/timeout", '#!/bin/sh\n[ "$3" != decrypt ] || echo "$1" >> %s/waits\nexec /usr/bin/timeout "$@"\n' % self.t, 0o755)
        self.profiled(home=HOME_2, away=AWAY)
        self.assertEqual(len(self.read("waits").split()), 1)
        self.assertEqual(self.disk()["2"], "home-new")
        self.assertEqual(self.read("state/unlock.slot"), "2\n")
        self.assertEqual(sorted(self.disk().values()), ["away", "home-new", "password"])     # (bound again once home's old one was gone)
        self.profiled(home=HOME_2, away=AWAY_2)
        self.assertEqual(sorted(self.disk().values()), ["away-new", "home-new", "password"])

    def test_no_room_is_said_and_not_tried_again(self):
        self.w("size", "6000")
        self.profiled(away=AWAY)
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})
        self.assertIn(luks.TANG_ROOM and "The new binding does not fit the LUKS header. It does not unlock away from home.", self.read("logged"))
        self.assertEqual(self.facts().get("away_full"), hashlib.sha256(self.text(AWAY).encode()).hexdigest()[:12])
        before = self.read("asked")
        self.later()
        self.run_agent()
        self.assertEqual(self.read("asked"), before)
        self.w("size", "3")
        self.profiled(home=HOME_2, away=AWAY)                                               # another binding for home: there may be room now
        self.assertIn("away", self.disk().values())
        self.assertIsNone(self.facts().get("away_full"))

    def test_an_unanswered_policy_never_makes_room_by_removing_away(self):
        self.w("size", "4000")
        self.profiled(away=AWAY)
        self.w("silent.new", "")
        self.profiled(home=HOME_2, away=AWAY)
        self.assertEqual(self.read("bound").split(), ["31"])
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})

    def test_a_policy_that_never_fits_costs_nothing(self):
        """The one for away from home made room for it, and only then the header was found to be too small all the same."""
        self.w("size", "3000")
        self.profiled(away=AWAY)
        self.w("size.new", "9000")
        for home, away_ in ((HOME, AWAY_2), (HOME_2, AWAY)):
            self.profiled(home=home, away=away_)
            self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})
            self.assertEqual(self.read("bound").split(), ["31"])

    def test_the_word_about_a_full_header_goes(self):
        """With the next policy that fits, and before that only for the policy that did not."""
        self.w("size.new", "12000")
        self.profiled(away=AWAY)
        self.assertTrue(self.facts().get("away_full"))
        self.w("state/away.json", self.text(AWAY_2))
        self.assertIsNone(self.facts().get("away_full"))
        os.remove(self.t + "/size.new")
        self.profiled(away=AWAY_2)
        self.assertEqual((self.disk()["31"], self.facts().get("away_full"), self.read("state/away.full")), ("away-new", None, ""))

    def test_by_hand_a_wrong_password_costs_nothing(self):
        """`bind` again, with a header that has room for one more only when the one for away from home goes."""
        self.w("bin/id", '#!/bin/bash\n[ "$1" = -u ] && echo 0 || exec /usr/bin/id "$@"\n', 0o755)
        self.w("bin/apt-get", "#!/bin/sh\nexit 0\n", 0o755)
        self.w("size", "4000")
        self.profiled(away=AWAY)
        self.w("state/unlock.json", self.text(HOME_2))
        for more, pipe in ((("--stdin",), "wrong"), ((), "wrong\n")):
            r = self.by_hand(*more, said=pipe)
            self.assertEqual((r.returncode, self.disk()), (1, {"0": "password", "1": "home", "31": "away"}), r.stderr)
            self.assertIn("That password does not open the disk.", r.stderr)
        r = self.by_hand(said="my-own\n")
        self.assertEqual((r.returncode, sorted(self.disk().values())), (0, ["home", "home-new", "password"]), r.stderr)

    def test_by_hand_it_is_reported_once_its_tang_servers_open_the_disk(self):
        """The control node takes the key before away on that word: it came with the binding, whether anything opened it or not (outside review)."""
        self.w("bin/id", '#!/bin/bash\n[ "$1" = -u ] && echo 0 || exec /usr/bin/id "$@"\n', 0o755)
        self.w("bin/apt-get", "#!/bin/sh\nexit 0\n", 0o755)
        self.disk({"0": ["my-own", None]})
        for f in ("unlock.slot", "unlock.sum"):
            os.remove(os.path.join(self.t, "state", f))
        self.w("silent", "")
        r = self.by_hand("--stdin", said="my-own")
        self.assertEqual((r.returncode, self.disk()), (0, {"0": "password", "1": "home"}), r.stderr)
        self.assertEqual((self.read("state/unlock.slot"), self.facts().get("bound_to")), ("1\n", None))
        os.remove(self.t + "/state/unlock.uuid")                                            # (no such disk here)
        self.w("state/unlock.tried", "")
        for _ in range(2):
            self.later("unlock.tried")
            self.run_agent()
            self.assertIsNone(self.facts().get("bound_to"))
        os.remove(self.t + "/silent")
        self.later("unlock.tried")
        self.run_agent()
        self.assertEqual(self.facts()["bound_to"], hashlib.sha256(self.text(HOME).encode()).hexdigest()[:12])
        self.assertEqual((self.disk(), self.read("bound").split(), self.read("state/unlock.unproved")), ({"0": "password", "1": "home"}, ["1"], ""))      # (the same one)

    def by_hand(self, *more, said=""):
        with open(self.t + "/by-hand", "w") as f:
            f.write(self.script)
        return subprocess.run(["bash", self.t + "/by-hand", "bind", *more], input=said, capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"]))

    def test_automatic_the_new_one_opens_the_disk_first(self):
        """A new key that did not open took the place of the one that did (outside review)."""
        for f in ("public", "adv"):
            self.w(f, "x\n")
        self.profiled(away=AWAY, automatic=True)
        self.assertEqual(self.disk()["31"], "away")
        os.remove(self.t + "/public")                                                       # its port answers, and not for the new key
        self.profiled(away=AWAY_2, automatic=True)
        self.later()
        self.run_agent()
        self.assertEqual((self.disk(), self.read("bound").split()), ({"0": "password", "1": "home", "31": "away"}, ["31"]))         # (nor written for nothing)
        self.assertEqual(self.read("logged").count("The disk keeps its previous binding for away from home"), 1)
        self.w("public", "")
        self.w("bin/clevis", self.read("bin/clevis").replace('"vpn.example.org" in json.dumps(cfg) and not there("public")', '"vpn.example.org" in json.dumps(cfg)'), 0o755)
        self.later()
        self.run_agent()                                                                    # (the binding itself does not open)
        self.assertEqual((self.disk(), self.read("state/away.rollback")), ({"0": "password", "1": "home", "31": "away"}, ""))
        os.remove(self.t + "/adv")                                                          # nothing answers from here: the next start away proves it
        self.later()
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "30": "away-new"})
        self.profiled(away=AWAY, automatic=False)                                           # On demand nobody is asked
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})

    def test_a_full_header_keeps_the_one_before_until_the_new_servers_answer(self):
        """It went to make room, whether or not anybody answered for the new one."""
        for automatic, said in ((False, "signed"), (True, "public")):
            self.disk({"0": ["my-own", None], "1": ["key-home", HOME]})
            self.w("size", "4000")
            self.w("public", "")
            self.profiled(away=AWAY, automatic=automatic)
            os.remove(self.t + "/public")
            before = {"0": "password", "1": "home", "31": "away"}
            self.profiled(away=AWAY_2, automatic=automatic)
            self.assertEqual(self.disk(), before)                                           # nobody answers
            self.w("adv", "x\n")
            self.later()
            self.run_agent()
            self.assertEqual((self.disk(), self.facts().get("away_full")), (before, None))  # somebody else does
            self.w(said, "")
            self.w("refuses", "")
            self.later()
            self.run_agent()                                                                # and the new binding fails: home's stays, and it is made later
            self.assertEqual(self.disk(), {"0": "password", "1": "home"})
            self.assertEqual(self.read("state/away.rollback"), "")
            os.remove(self.t + "/refuses")
            self.later()
            self.run_agent()
            self.assertEqual(self.disk()["31"], "away-new")
            self.profiled()
            for f in ("adv", said):
                os.remove(self.t + "/" + f)

    def test_a_change_that_fails_leaves_the_one_that_opens(self):
        self.profiled(away=AWAY)
        self.w("refuses", "")
        self.profiled(away=AWAY_2)
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})
        os.remove(self.t + "/refuses")
        self.w("keeps", "")
        self.later()
        self.run_agent()
        both = {"0": "password", "1": "home", "30": "away-new", "31": "away"}
        self.assertEqual(self.disk(), both)
        self.assertEqual(self.read("state/away.slot"), "31\n")
        self.assertEqual(self.read("state/away.rollback").split("\n")[0], "30")
        self.assertIn("The disk still has both bindings", self.read("logged"))
        for _ in range(2):
            self.later()
            self.run_agent()
            self.assertEqual(self.disk(), both)
            self.assertEqual(self.read("bound").split(), ["31", "30"])
        os.remove(self.t + "/keeps")
        self.later()
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "30": "away-new"})
        self.assertEqual(self.read("state/away.rollback"), "")
        self.assertEqual(self.read("state/away.slot"), "30\n")

    def test_a_failed_slot_check_keeps_track_of_the_new_binding(self):
        self.profiled(away=AWAY)
        self.w("no.list", "")
        self.profiled(away=AWAY_2)
        self.assertEqual((self.disk(), self.read("state/away.rollback")), ({"0": "password", "1": "home", "31": "away"}, ""))      # (none is free for sure)
        os.rename(self.t + "/no.list", self.t + "/no.list.both")
        self.later()
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "30": "away-new", "31": "away"})
        self.assertEqual(self.read("state/away.rollback").split("\n")[0], "30")
        self.later()
        self.run_agent()
        self.assertEqual(self.read("bound").split(), ["31", "30"])
        os.remove(self.t + "/no.list.both")
        self.later()
        self.run_agent()
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "30": "away-new"})
        self.assertEqual(self.read("state/away.rollback"), "")

    def test_a_replacement_can_be_undone_and_disabled(self):
        self.profiled(away=AWAY)
        self.w("keeps.31", "")
        self.profiled(away=AWAY_2)
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})
        self.assertEqual(self.read("state/away.rollback"), "")
        self.w("keeps", "")
        self.later()
        self.run_agent()
        self.assertEqual(sorted(self.disk()), ["0", "1", "30", "31"])
        for f in ("keeps", "keeps.31"):
            os.remove(self.t + "/" + f)
        self.profiled()
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})

    def ready_to_leave(self):
        self.script = self.script.replace("/usr/share/initramfs-tools", self.t + "/share-tools")
        os.makedirs(self.t + "/share-tools")
        self.w("share-tools/hook-functions", "")
        self.w("bin/update-initramfs", '#!/bin/sh\necho "$*" >> %s/made\n[ ! -e %s/broken ] || { echo "no space" >&2; exit 1; }\n' % (self.t, self.t), 0o755)
        os.remove(self.t + "/state/boot.sum")
        self.profiled(away=AWAY)
        self.run_agent()
        self.run_agent()
        self.assertTrue(self.read("state/boot.sum"))
        self.assertTrue(self.read("sys/initramfs-tools/hooks/kiwi-away"))
        self.w("bin/id", '#!/bin/bash\n[ "$1" = -u ] && echo 0 || exec /usr/bin/id "$@"\n', 0o755)
        self.w("bin/systemctl", "#!/bin/sh\nexit 0\n", 0o755)
        for name in ("nft", "ip", "update-ca-trust"):
            self.w("bin/" + name, "#!/bin/sh\nexit 0\n", 0o755)

    def test_leaving_the_network(self):
        self.ready_to_leave()
        self.run_agent("leave")
        self.assertEqual(self.disk(), {"0": "password"})
        self.assertFalse(os.path.exists(self.t + "/sys/kiwi-away"))
        self.assertFalse(os.path.exists(self.t + "/sys/initramfs-tools/hooks/kiwi-away"))
        self.assertEqual(self.read("made"), "-u -k all\n" * 2)

    def test_leaving_stops_when_the_bindings_cannot_be_read(self):
        self.ready_to_leave()
        self.w("state/unlock.before", "0 1 31 \n%s\n1\n" % ("0" * 64))
        self.w("no.list", "")
        self.run_agent("leave", rc=1)
        self.assertEqual((self.disk(), bool(self.read("state/boot.sum"))), ({"0": "password", "1": "home", "31": "away"}, True))
        os.remove(self.t + "/no.list")
        self.run_agent("leave")
        self.assertEqual(self.disk(), {"0": "password"})

    def test_leaving_keeps_the_only_way_in(self):
        self.ready_to_leave()
        slots = json.loads(self.read("slots"))
        del slots["0"]
        self.disk(slots)
        self.run_agent("leave", rc=1)
        self.assertEqual(self.disk(), {"1": "home", "31": "away"})
        self.assertTrue(self.read("state/boot.sum"))
        self.assertTrue(self.read("sys/initramfs-tools/hooks/kiwi-away"))

    def test_leaving_goes_on_when_the_binding_for_home_stays(self):
        self.ready_to_leave()
        self.w("keeps.1", "")
        self.assertIn("could not be removed", self.run_agent("leave"))
        self.assertEqual(self.disk(), {"0": "password", "1": "home"})
        self.assertFalse(os.path.exists(self.t + "/state"))

    def test_leaving_without_the_part_for_away_from_home(self):
        """As before it existed: a disk that only the network's Tang servers open keeps nobody in the network."""
        self.ready_to_leave()
        for name in ("boot.sum", "away.slot", "away.sum", "away.json"):
            os.remove(self.t + "/state/" + name)
        self.disk({"1": json.loads(self.read("slots"))["1"]})
        self.assertIn("It has no other way in.", self.run_agent("leave"))
        self.assertEqual(self.disk(), {"1": "home"})
        self.assertFalse(os.path.exists(self.t + "/state"))

    def test_leaving_waits_for_a_failed_rollback(self):
        self.ready_to_leave()
        self.w("keeps", "")
        self.profiled(away=AWAY_2)
        self.w("logged", "")
        self.w("state/disk.said", "")
        self.run_agent("leave", rc=1)
        self.assertIn("The disk still has both bindings", self.read("logged"))
        self.assertEqual(self.read("state/away.rollback").split("\n")[0], "30")
        os.remove(self.t + "/keeps")
        self.run_agent("leave")
        self.assertEqual(self.disk(), {"0": "password"})

    def test_leaving_after_a_power_cut_in_a_replacement(self):
        """Its word about the new slot was written by a function that did not stand there yet: leaving failed every time (outside review)."""
        self.ready_to_leave()
        self.w("cut.unbind", "")
        self.profiled(away=AWAY_2, rc=-9)
        self.assertEqual((self.disk(), self.read("state/away.slot")), ({"0": "password", "1": "home", "30": "away-new"}, "31\n"))
        self.run_agent("leave")
        self.assertEqual(self.disk(), {"0": "password"})

    def test_leaving_waits_for_a_successful_rebuild(self):
        self.ready_to_leave()
        self.w("broken", "")
        self.run_agent("leave", rc=1)
        self.assertTrue(self.read("state/boot.sum"))
        self.assertTrue(self.read("agent/conf"))
        self.assertIn("no space", self.read("logged"))
        self.assertEqual(self.disk(), {"0": "password", "1": "home", "31": "away"})
        os.remove(self.t + "/broken")
        self.run_agent("leave")
        self.assertEqual(self.read("made"), "-u -k all\n" * 3)
        self.assertFalse(os.path.exists(self.t + "/state"))

    def test_the_kernel_argument_of_a_debian_pc_bound_before(self):
        """Left on it, a laptop away from home waited more than five minutes for DHCP after its typed LUKS password (lab, 29 Dec 2026)."""
        os.makedirs(self.t + "/grub.d")
        cfg = 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ip=::::::dhcp"\n'
        self.w("grub.d/kiwi-clevis.cfg", cfg)
        self.w("bin/update-grub", "#!/bin/sh\necho no >&2; exit 1\n", 0o755)
        self.answer("")
        self.run_agent()
        self.assertEqual(self.read("grub.d/kiwi-clevis.cfg"), cfg)                          # its boot has it still: said, tried again a day later
        self.w("bin/update-grub", "#!/bin/sh\nls %s/grub.d > %s/grub\n" % (self.t, self.t), 0o755)
        self.run_agent()
        self.assertFalse(os.path.exists(self.t + "/grub"))
        old = time.time() - 90000
        os.utime(self.t + "/state/grub.tried", (old, old))
        self.run_agent()
        self.assertEqual((self.read("grub"), os.listdir(self.t + "/grub.d"), self.read("state/kiwi-clevis.cfg")), ("", [], ""))


class TestThePolicy(Network):
    def policy(self, f, name):
        asked = []

        def adv(server, ring, key):
            asked.append((server.name, ring, key))
            return json.dumps({"payload": key + "@" + ring})
        return away.policy(f, self.servers(f), name, f.raw["clients"][name], adv), asked

    def test_its_own_key_through_the_master(self):
        got, asked = self.policy(self.public(), "dev-1")
        self.assertEqual(got, {"t": 1, "pins": {"tang": [{"url": "http://away@vpn.example.org:%s" % PORT, "adv": {"payload": "dev-1@infra-public"}}]}})
        self.assertEqual(asked, [("papaya", "infra-public", "dev-1")])

    def test_none(self):
        f = self.public()
        self.assertEqual([self.policy(f, n) for n in ("dev-book", "alone", "desk-1")], [(None, [])] * 3)
        f.raw["clients"]["dev-book"]["unlock"]["away"] = "automatic"
        got, asked = self.policy(f, "dev-book")
        self.assertEqual(asked, [("papaya", "infra-public", "dev-book")])
        self.assertEqual(got["pins"]["tang"][0]["adv"], {"payload": "dev-book@infra-public"})
        self.assertEqual(self.policy(self.public(on=False), "dev-1"), (None, []))

    def test_a_machine_that_cannot_be_read_now_is_no_switch_off(self):
        """Its answer was {}, as for Off, and the control node told the laptop to take the binding off its disk (outside review)."""
        resolve = cli.rolesmod.resolve_settings

        def broken(role, h, ms):
            if h.name == "papaya":
                raise KiwiError("papaya: no answer from the secret store")
            return resolve(role, h, ms)

        def asked(f, name):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(["client", "policy", f.path, name, "--away"])
            return rc, out.getvalue().strip(), err.getvalue()
        on, off = self.public(), self.public(on=False)
        self.assertEqual(asked(off, "dev-1")[:2], (0, "{}"))
        with mock.patch.object(cli.rolesmod, "resolve_settings", broken):
            rc, out, err = asked(off, "dev-1")
            self.assertEqual((rc, out), (1, ""))
            self.assertIn("its Tang servers are not known now (papaya: no answer from the secret store)", err)
            with mock.patch.object(away, "policy", lambda *_a: {"t": 1}):           # (another Tang server's, for as long as its own is not known)
                self.assertEqual(asked(on, "dev-1")[:2], (1, ""))
            self.assertEqual(asked(on, "dev-book")[:2], (0, "{}"))          # (off is its own setting, whatever the machines say)

    def test_any_one_of_two_masters(self):
        f = self.public()
        with mock.patch.object(away, "ways", lambda fleet, server: [(None, "a.example.org"), (None, "2001:db8::7")]):
            got, _asked = self.policy(f, "dev-1")
        self.assertEqual((got["t"], [p["url"] for p in got["pins"]["tang"]]), (1, ["http://away@a.example.org:%s" % PORT, "http://away@[2001:db8::7]:%s" % PORT]))

    def test_in_its_profile(self):
        f = self.public()
        lines = clientagent.profile(f, "dev-1", unlock=HOME, away=AWAY).decode().splitlines()
        self.assertEqual([json.loads(base64.b64decode(x.split(" ")[1])) for x in lines if x.startswith("unlock")], [HOME, AWAY])
        said = lambda n: "away_automatic yes" in clientagent.profile(f, n, unlock=HOME, away=AWAY).decode().splitlines()      # noqa: E731
        self.assertEqual((said("dev-1"), said("dev-2")), (False, True))                     # (On demand, Automatic)
        none = clientagent.UNBIND       # (none: said. Not known: no line, and nothing changes on the disk)
        for home, off, want in ((None, AWAY, []), (none, AWAY, ["unbind yes"]), (HOME, none, ["unbind_away yes"]), (none, none, ["unbind yes", "unbind_away yes"]), (HOME, None, [])):
            self.assertEqual([x for x in clientagent.profile(f, "dev-1", unlock=home, away=off).decode().splitlines() if x.startswith(("unbind", "unlock_away"))], want)

    def test_the_control_node_keeps_the_last_answer_but_takes_none_for_none(self):
        c, f, none = mock.Mock(run=self.tmp, fleet_path="x", fleet_dir=self.tmp, kiwi=["kiwi-server"]), self.public(), clientagent.UNBIND
        said = []

        def run(argv, **_k):
            self.assertEqual(argv[1:], ["client", "policy", "x", "dev-1", "--away"])
            rc, out = said.pop(0)
            return mock.Mock(returncode=rc, stdout=out, stderr="")
        ask = lambda: control.Control._client_unlock(c, f, "dev-1", away=True)       # noqa: E731
        with mock.patch.object(control.subprocess, "run", run):
            said += [(0, json.dumps(AWAY)), (1, ""), (0, "{}")]
            self.assertEqual([ask(), ask(), ask()], [AWAY, AWAY, none])
            self.assertIs(control.Control._client_unlock(c, f, "dev-book", away=True), none)
            os.remove(os.path.join(self.tmp, "client-unlock", "dev-1.away.json"))
            said += [(1, "")]
            self.assertIsNone(ask())                    # (nothing heard yet, no answer now: not known)


if __name__ == "__main__":
    unittest.main()
