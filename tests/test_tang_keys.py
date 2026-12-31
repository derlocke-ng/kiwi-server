"""A key for each machine on each Tang server (tangkeys.py; docs/design/unlock.md): who may be answered, the numbered and signed
lists, and the scripts in the Tang server's container and on its machine, run here with stand-ins for jose, the container runtime
and systemd."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import types
import time
import unittest
from unittest import mock

import fake_token
from kiwiserver import tangkeys, util
from kiwiserver.util import KiwiError

JOSE = r'''#!/bin/sh
# a stand-in for jose: files that look like keys, nothing secret
arg() { want=$1; shift; while [ $# -gt 0 ]; do [ "$1" != "$want" ] || { echo "$2"; return; }; shift; done; }
case "$1 $2" in
"jwk gen") printf '{"kty":"EC","alg":"ECMR","d":"%s"}' "$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')" > "$(arg -o "$@")" ;;
"jwk thp") sha256sum "$(arg -i "$@")" | cut -c1-20 > "$(arg -o "$@")" ;;
"jwk pub") cp "$(arg -i "$@")" "$(arg -o "$@")" ;;
"jws sig") printf '{"payload":"%s"}' "$(base64 -w0 < "$(arg -I "$@")")" > "$(arg -o "$@")" ;;
*) exit 9 ;;
esac
'''
# the container runtime: `RT exec -i CONTAINER sh -s -- ARG...` runs here, with that container's folders
RUNTIME = r'''#!/bin/sh
[ "$1" = exec ] && [ "$2" = -i ] || exit 9
c=$3; shift 3
KT_DB=$KT_ROOT/db-$c KT_RAM=$KT_ROOT/ram-$c exec "$@"
'''
SYSTEMD_RUN = '#!/bin/sh\necho "systemd-run $*" >> "$KT_ROOT/units"\n[ ! -e "$KT_ROOT/no-timer" ] || exit 1\n'
SYSTEMCTL = '#!/bin/sh\necho "systemctl $*" >> "$KT_ROOT/units"\n'


def here(script):
    """SCRIPT with its two folders in this test's place (in the product they are written out: /db and /dev/shm/kiwi)."""
    return script.replace("cd /db;", 'cd "$KT_DB";').replace("/dev/shm/kiwi", "$KT_RAM").replace("/proc/uptime", "${KT_UPTIME:-/proc/uptime}")


class Sandbox:
    def __init__(self, test, containers=("kn-tang-infra",)):
        self.root = tempfile.mkdtemp(prefix="tangkeys-")
        test.addCleanup(shutil.rmtree, self.root, True)
        self.bin = os.path.join(self.root, "bin")
        os.makedirs(self.bin)
        for name, text in (("jose", JOSE), ("rt", RUNTIME), ("systemd-run", SYSTEMD_RUN), ("systemctl", SYSTEMCTL)):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        for c in containers:
            os.makedirs(os.path.join(self.root, "db-" + c))
            os.makedirs(os.path.join(self.root, "ram-" + c))
            with open(os.path.join(self.root, "db-" + c, "sign.jwk"), "w") as f:
                f.write('{"kty":"EC","key_ops":["sign","verify"]}')
        self.agent = os.path.join(self.root, "agent")
        os.makedirs(self.agent)
        with open(os.path.join(self.agent, "conf"), "w") as f:
            f.write("URL=https://control.example\nNAME=lychee\n")
        with open(os.path.join(self.agent, "key"), "w") as f:
            f.write("k-lychee")
        self.conf = os.path.join(self.root, "tang-keys.conf")
        with open(self.conf, "w") as f:
            f.write('run=rt\ncontainers="%s"\n' % " ".join(containers))
        self.host = os.path.join(self.root, "kiwi-tang-keys")
        with open(self.host, "w") as f:
            f.write(tangkeys.HOST_SCRIPT.replace(tangkeys.SCRIPT.rstrip("\n"), here(tangkeys.SCRIPT).rstrip("\n"))
                    .replace(tangkeys.CONF, self.conf).replace(tangkeys.PATH, self.host)
                    .replace(tangkeys.PEER_FILE, os.path.join(self.root, "peer-lists"))
                    .replace('"$p" %d' % tangkeys.PEER_PORT, '"$p" "$KT_PEER_PORT"'))
        os.chmod(self.host, 0o755)
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], KT_ROOT=self.root, KIWI_AGENT_DIR=self.agent)

    def t(self, *args, c="kn-tang-infra", ok=True, at=None):
        """SCRIPT in that container. `at`: the control node's time in a list (now)."""
        if args[0] in ("may", "heard") and len(args) > 1:
            args = args[:2] + (str(int(time.time()) if at is None else at),) + args[2:]
        env = dict(self.env, KT_DB=self.db(c), KT_RAM=self.ram(c))
        got = subprocess.run(["sh", "-s", "--"] + list(args), input=here(tangkeys.SCRIPT), text=True, capture_output=True, env=env, timeout=30)
        if ok and got.returncode:
            raise AssertionError("%s: %s %s" % (args, got.returncode, got.stderr))
        return got

    def h(self, *args):
        """HOST_SCRIPT on the machine."""
        return subprocess.run([self.host] + list(args), text=True, capture_output=True, env=self.env, timeout=30)

    def db(self, c="kn-tang-infra"):
        return os.path.join(self.root, "db-" + c)

    def ram(self, c="kn-tang-infra"):
        return os.path.join(self.root, "ram-" + c)

    def answers(self, name, c="kn-tang-infra"):
        """tangd would answer for it: the hidden link in its folder leads to a key in memory."""
        thp = open(os.path.join(self.db(c), "machines", name + ".thp")).read().strip()
        return os.path.exists(os.path.join(self.db(c), ".%s.jwk" % thp))

    def units(self):
        try:
            return open(os.path.join(self.root, "units")).read()
        except OSError:
            return ""


class TestTheScriptInTheContainer(unittest.TestCase):
    def setUp(self):
        self.s = Sandbox(self)
        self.s.t("keys", "quince", "papaya", "quince.now")

    def test_it_says_which_key_it_has_made_just_now(self):
        said = lambda *names: [ln.split()[1] for ln in self.s.t("keys", *names).stdout.splitlines() if ln.startswith("made ")]
        self.assertEqual(said("quince", "lime", "quince.now"), ["lime"])
        self.s.t("new", "quince")
        self.assertEqual(said("quince", "lime"), [])        # (a rotation: the key before still answers)
        shutil.rmtree(os.path.join(self.s.db(), "machines"))
        os.makedirs(os.path.join(self.s.db(), "machines"))
        self.assertEqual(said("quince", "lime"), ["quince", "lime"])

    def test_repeated_number_with_different_contents_replaces_the_list(self):
        self.s.t("may", "4", "quince")
        self.s.t("may", "4", "papaya")
        self.assertFalse(self.s.answers("quince"))
        self.assertTrue(self.s.answers("papaya"))

    def test_first_peer_list_has_no_recent_local_confirmation(self):
        self.s.t("heard", "1", "quince")
        self.assertTrue(self.s.answers("quince"))
        may = os.path.join(self.s.db(), "machines", "may")
        self.assertLess(os.stat(may).st_mtime, 3 * 86400)

    def test_rotating_during_a_grant_keeps_the_same_end_for_both_keys(self):
        self.s.t("open", "5", "quince")
        end = util.read_text(os.path.join(self.s.ram(), "quince.min"))
        self.s.t("new", "quince")
        for name in ("quince", "quince.old"):
            self.assertEqual(util.read_text(os.path.join(self.s.ram(), name + ".min")), end)
            self.assertTrue(self.s.answers(name))

    def test_rotation_never_activates_either_silent_key(self):
        self.s.t("new", "lime")
        self.assertFalse(self.s.answers("lime"))
        self.s.t("new", "lime")
        self.assertFalse(self.s.answers("lime.old"))
        self.assertFalse(self.s.answers("lime"))

    def test_a_missing_thumbprint_names_nothing_to_delete(self):
        other = os.path.join(self.s.db(), "..jwk")
        util.write_text(other, "unrelated")
        self.s.t("gone", "absent")
        self.assertEqual(util.read_text(other), "unrelated")

    def test_an_exchange_key_cannot_sign_a_new_advertisement(self):
        util.write_text(os.path.join(self.s.db(), "sign.jwk"), '{"key_ops":["deriveKey"]}')
        got = self.s.t("keys", "lime", ok=False)
        self.assertNotEqual(got.returncode, 0)
        self.assertIn("no signing key", got.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.s.db(), "machines", "lime.jwk")))

    def test_close_only_touches_advertised_variants(self):
        mark = os.path.join(self.s.ram(), "quince.old.min")
        util.write_text(mark, "1234")
        self.s.t("close", "quince")
        self.assertEqual(util.read_text(mark), "1234")

    def test_only_a_whole_machine_name_matches_the_list(self):
        self.s.t("may", "1", "quince-tree")
        self.assertFalse(self.s.answers("quince"))

    def test_a_broken_deadline_expires_without_a_shell_error(self):
        for command in ("fill", "ends"):
            with self.subTest(command=command):
                self.s.t("open", "5", "quince")
                util.write_text(os.path.join(self.s.ram(), "quince.min"), "not-a-number")
                got = self.s.t(command, "quince")
                self.assertEqual(got.stderr, "")
                self.assertFalse(self.s.answers("quince"))

    def test_a_list_cannot_keep_an_emergency_key_when_minutes_end(self):
        self.s.t("open", "1", "quince.now")
        util.write_text(os.path.join(self.s.ram(), "quince.now.min"), "0")
        self.s.t("may", "1", "quince.now")
        self.assertFalse(self.s.answers("quince.now"))

    def test_fill_does_not_even_read_emergency_key_material(self):
        os.remove(os.path.join(self.s.db(), "machines", "quince.now.jwk"))
        self.s.t("may", "1", "quince", "quince.now")
        self.assertTrue(self.s.answers("quince"))
        self.assertFalse(self.s.answers("quince.now"))

    def test_open_and_lend_require_decimal_minutes(self):
        for cmd in ("open", "lend"):
            with self.subTest(command=cmd):
                got = self.s.t(cmd, "-1", "quince", ok=False)
                self.assertEqual(got.returncode, 2)
                self.assertIn("minutes first", got.stderr)
                self.assertFalse(self.s.answers("quince"))

    def test_a_list_granted_during_a_loan_or_open_survives_its_end(self):
        self.s.t("lend", "2", "quince")
        self.s.t("open", "2", "papaya")
        self.s.t("may", "1", "quince", "papaya")
        self.s.t("unlend", "quince")
        util.write_text(os.path.join(self.s.ram(), "papaya.min"), "0")
        self.s.t("ends", "papaya")
        self.assertTrue(self.s.answers("quince"))
        self.assertTrue(self.s.answers("papaya"))

    def test_a_missing_machine_key_stops_open(self):
        os.remove(os.path.join(self.s.db(), "machines", "quince.jwk"))
        got = self.s.t("open", "5", "quince", ok=False)
        self.assertNotEqual(got.returncode, 0)
        self.assertNotIn("open quince", got.stdout)
        self.assertFalse(self.s.answers("quince"))

    def test_sweep_skips_a_link_with_no_key(self):
        path = os.path.join(self.s.ram(), "quince.jwk")
        os.symlink("missing", path)
        self.s.t("fill")
        self.assertTrue(os.path.islink(path))

    def test_fill_skips_an_advertisement_that_is_not_there(self):
        path = os.path.join(self.s.db(), "machines", "quince.adv")
        os.remove(path)
        os.symlink("missing", path)
        self.s.t("may", "1", "quince")
        self.assertFalse(self.s.answers("quince"))

    def test_a_first_list_needs_no_previous_number(self):
        self.assertEqual(self.s.t("may", "1", "quince").stderr, "")
        self.assertTrue(self.s.answers("quince"))

    def test_silent_without_a_list_or_any_active_keys(self):
        self.assertEqual(self.s.t("said").stdout.strip(), "silent now: n:0")

    def test_its_machines_report_names_the_keys_it_has(self):
        """Those it is silent for too, and the one before in a rotation. A list that was cut off, or a script from before, names none."""
        from kiwiserver import facts

        def report():
            said = self.s.h("rt", "kn-tang-infra", "0", "said", "keys").stdout.strip()
            return facts.parse("tang_said=infra " + said, local_now=1798000000)["tang_said"]["infra"]
        self.assertIn("0 said keys", facts.PROBE)
        self.s.t("new", "quince")
        self.assertEqual(report()["now"], [])
        self.assertIn("old quince", self.s.t("keys", "quince").stdout.splitlines())
        self.assertEqual((report()["keys"], report()["at"]), ({n: util.read_text(os.path.join(self.s.db(), "machines", n + ".thp")).strip()[:16]
                                                               for n in ("papaya", "quince", "quince.old", "quince.now")}, 1798000000))
        self.s.t("done", "quince")
        self.assertNotIn("quince.old", report()["keys"])
        self.assertNotIn("old quince", self.s.t("keys", "quince").stdout.splitlines())
        shutil.rmtree(os.path.join(self.s.db(), "machines"))
        self.assertEqual(report()["keys"], {})
        for cut in ("", " keys:", " keys:quince:" + "x" * 16 + ",", " keys:quince:" + "x" * 9, " keys:quince:short,."):
            got = facts.parse("tang_said=infra silent now: n:3" + cut)["tang_said"]["infra"]
            self.assertEqual((got["n"], "keys" in got, "at" in got), (3, False, False), cut)

    def test_a_server_with_no_thumbprints_names_nobody(self):
        empty = Sandbox(self)
        self.assertEqual(empty.t("whose", "unmatched").stdout.strip(), "")

    def test_fill_does_not_read_keys_of_machines_outside_the_list(self):
        os.remove(os.path.join(self.s.db(), "machines", "papaya.jwk"))
        self.s.t("may", "1", "quince")
        self.assertTrue(self.s.answers("quince"))
        self.assertFalse(self.s.answers("papaya"))

    def test_a_timer_with_no_recorded_deadline_leaves_a_listed_key_alone(self):
        self.s.t("may", "1", "quince")
        self.s.t("ends", "quince")
        self.assertTrue(self.s.answers("quince"))

    def test_a_key_and_its_advertisement_for_each_machine(self):
        said = self.s.t("keys", "quince").stdout.split(" ", 3)
        self.assertEqual(said[:2], ["key", "quince"])
        self.assertEqual(said[3], self.s.t("keys", "quince").stdout.split(" ", 3)[3])     # asked again: the same key
        self.assertTrue(json.loads(said[3]))
        self.assertFalse(self.s.answers("quince"))      # made silent
        self.assertNotEqual(said[2], self.s.t("keys", "papaya").stdout.split()[2])

    def test_the_list_says_who_always(self):
        self.s.t("may", "5", "quince")
        self.assertTrue(self.s.answers("quince"))
        self.assertFalse(self.s.answers("papaya"))
        self.assertFalse(self.s.answers("quince.now"))      # the emergency key never by the list
        self.s.t("may", "6", "papaya")
        self.assertEqual((self.s.answers("quince"), self.s.answers("papaya")), (False, True))
        self.assertIn("always:papaya, now:papaya, n:6", self.s.t("said").stdout)

    def test_never_an_older_list(self):
        self.s.t("may", "7", "quince")
        got = self.s.t("may", "6", "quince", "papaya", ok=False)
        self.assertEqual(got.returncode, 3)
        self.assertFalse(self.s.answers("papaya"))
        self.assertEqual(self.s.t("may", "7", "quince").returncode, 0)        # the same again: confirmed
        self.assertEqual(self.s.t("may", "x", "quince", ok=False).returncode, 2)
        self.assertEqual(self.s.t("may", ok=False).returncode, 2)

    def test_open_for_minutes_and_close(self):
        self.s.t("open", "5", "quince")
        self.assertTrue(self.s.answers("quince"))
        self.assertFalse(self.s.answers("quince.now"))      # only when asked for
        self.s.t("open", "5", "quince.now")
        self.assertTrue(self.s.answers("quince.now"))
        self.s.t("close", "quince")
        self.assertEqual((self.s.answers("quince"), self.s.answers("quince.now")), (False, False))

    def test_a_new_list_leaves_the_minutes(self):
        self.s.t("may", "1", "quince")
        self.s.t("open", "5", "quince")             # pressed before its restart
        self.s.t("may", "2")                        # ...and then set to On demand
        self.assertTrue(self.s.answers("quince"))
        self.s.t("close", "quince")
        self.assertFalse(self.s.answers("quince"))
        self.s.t("may", "3", "quince")
        self.s.t("close", "quince")                 # the list keeps it
        self.assertTrue(self.s.answers("quince"))

    def test_after_a_start_it_is_silent_until_it_has_the_newest_list(self):
        self.s.t("may", "4", "quince")
        shutil.rmtree(self.s.ram())                 # the container started anew: its memory is empty
        os.makedirs(self.s.ram())
        self.assertIn("silent: it waits", self.s.t("fill").stdout)
        self.assertFalse(self.s.answers("quince"))
        self.s.t("may", "4", "quince")              # the control node's answer, or another Tang host's
        self.assertTrue(self.s.answers("quince"))

    def test_by_its_own_list_only_when_nobody_answered_and_it_is_fresh(self):
        self.s.t("may", "4", "quince")
        for stale in (False, True):
            shutil.rmtree(self.s.ram())
            os.makedirs(self.s.ram())
            with open(os.path.join(self.s.ram(), "since"), "w") as f:
                f.write("0")                        # started long ago
            if stale:
                os.utime(os.path.join(self.s.db(), "machines", "may"), (0, 0))
            said = self.s.t("fill").stdout
            self.assertEqual(self.s.answers("quince"), not stale, said)
        self.assertIn("nobody confirmed its list for a day", said)

    def test_a_key_that_nothing_keeps_goes_with_the_next_run_whatever_cut_off_the_one_before(self):
        """The outside review of 25 Dec 2026 (1.2): `fill` took a key out only when it had just left the list, so one whose
        removal was cut off (or raced) stayed in the memory and answered until the next restart."""
        self.s.t("may", "1", "quince")
        self.assertTrue(self.s.answers("quince"))
        with open(os.path.join(self.s.ram(), "may"), "w") as f:        # a run cut off: the list changed, the key still there
            f.write("")
        with open(os.path.join(self.s.db(), "machines", "may"), "w") as f:
            f.write("")
        self.s.t("fill")
        self.assertFalse(self.s.answers("quince"))
        self.s.t("may", "2", "papaya")
        self.assertTrue(self.s.answers("papaya") and not self.s.answers("quince"))

    def test_minutes_end_at_their_noted_end_without_their_timer(self):
        up = os.path.join(self.s.root, "uptime")
        with open(up, "w") as f:
            f.write("1000.00 1.00\n")
        self.s.env["KT_UPTIME"] = up
        self.s.t("open", "5", "quince", "quince.now")
        self.assertEqual(open(os.path.join(self.s.ram(), "quince.min")).read().strip(), "1300")
        self.s.t("fill")
        self.assertTrue(self.s.answers("quince") and self.s.answers("quince.now"))     # within its minutes
        with open(up, "w") as f:
            f.write("1301.00 1.00\n")
        self.s.t("fill")                                                   # every minute, by the timer of kiwi-tang-keys
        self.assertFalse(self.s.answers("quince") or self.s.answers("quince.now"))

    def test_a_list_from_another_tang_host_never_stretches_its_day(self):
        """The outside review of 25 Dec 2026 (2.1): the same list sent again refreshed its time, through the other Tang hosts'
        port too, so a Tang host cut off from the control node went by an old list for good."""
        may = os.path.join(self.s.db(), "machines", "may")
        self.s.t("may", "4", "quince")
        os.utime(may, (1000, 1000))
        self.s.t("heard", "4", "quince")                          # the same again, from another Tang host
        self.assertEqual(os.stat(may).st_mtime, 1000)
        self.assertTrue(self.s.answers("quince"))                 # (used all the same)
        self.s.t("heard", "5", "quince", "papaya")                # a newer one from there: used, its time stays
        self.assertEqual((os.stat(may).st_mtime, self.s.answers("papaya")), (1000, True))
        self.s.t("may", "5", "quince", "papaya")                  # the control node's own word confirms it
        self.assertGreater(os.stat(may).st_mtime, 1000)

    def test_a_clock_before_the_time_of_its_list_is_not_believed(self):
        """The outside review (1.4): a list "from the future" (a clock that went back, a board without a battery) counted as
        confirmed within a day."""
        self.s.t("may", "4", "quince")
        shutil.rmtree(self.s.ram())
        os.makedirs(self.s.ram())
        with open(os.path.join(self.s.ram(), "since"), "w") as f:
            f.write("0")
        os.utime(os.path.join(self.s.db(), "machines", "may"), (4102444800, 4102444800))      # 2100
        self.assertIn("its clock is before the time of its list", self.s.t("fill").stdout)
        self.assertFalse(self.s.answers("quince"))

    def test_one_run_at_a_time(self):
        lock = os.path.join(self.s.ram(), ".lock")
        holder = subprocess.Popen(["flock", lock, "sleep", "3"])
        self.addCleanup(holder.wait)
        import time
        time.sleep(0.5)
        t0 = time.monotonic()
        self.s.t("said")
        self.assertGreater(time.monotonic() - t0, 1.5)                    # it waited for the other run

    def test_a_new_key_and_the_one_before(self):
        self.s.t("may", "1", "quince")
        old = open(os.path.join(self.s.db(), "machines", "quince.thp")).read()
        self.s.t("new", "quince")
        self.assertNotEqual(open(os.path.join(self.s.db(), "machines", "quince.thp")).read(), old)
        self.assertTrue(self.s.answers("quince") and self.s.answers("quince.old"))
        self.s.t("done", "quince")
        self.assertFalse(os.path.exists(os.path.join(self.s.db(), "machines", "quince.old.adv")))
        self.assertFalse(os.path.exists(os.path.join(self.s.db(), ".%s.jwk" % old.strip())))
        self.s.t("gone", "quince")
        self.assertFalse([f for f in os.listdir(os.path.join(self.s.db(), "machines")) if f.startswith("quince.")])

    def test_a_key_whose_name_begins_with_a_dash(self):
        """A thumbprint may begin with "-" (the lab, 25 Dec 2026): cat and mv took such a name for their options."""
        os.rename(os.path.join(self.s.db(), "sign.jwk"), os.path.join(self.s.db(), "-5nVDo.jwk"))
        with open(os.path.join(self.s.db(), "-exch.jwk"), "w") as f:
            f.write('{"kty":"EC","key_ops":["deriveKey"]}')
        self.s.t("may", "1", "quince")
        self.s.t("new", "quince")
        self.assertTrue(self.s.answers("quince"))

    def test_a_rotation_hides_keys_whose_name_begins_with_a_dash(self):
        from kiwiserver import unlock
        got = []
        with mock.patch.object(unlock, "_in_ring", lambda _s, _r, command: got.append(command)), \
                mock.patch.object(unlock, "renew", lambda *a: None), mock.patch.object(unlock, "_forget_ring", lambda *a: None):
            unlock.rotate_ring(types.SimpleNamespace(name="lime"), "infra")
        db = self.s.db()
        for name in ("-5nVDo.jwk", "abc.jwk"):
            with open(os.path.join(db, name), "w") as f:
                f.write("{}")
        with open(os.path.join(self.s.bin, "tangd-keygen"), "w") as f:
            f.write('#!/bin/sh\necho "{}" > "$1/new.jwk"\n')
        os.chmod(os.path.join(self.s.bin, "tangd-keygen"), 0o755)
        r = subprocess.run(got[0].replace("/db", db), shell=True, capture_output=True, text=True, env=self.s.env, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual([f for f in os.listdir(db) if f.endswith(".jwk") and not f.startswith(".")], ["new.jwk"])
        self.assertTrue(os.path.exists(os.path.join(db, ".-5nVDo.jwk")) and os.path.exists(os.path.join(db, ".abc.jwk")))

    def test_only_its_commands(self):
        self.assertEqual(self.s.t("rm", ok=False).returncode, 2)


class TestTheScriptOnTheMachine(unittest.TestCase):
    def setUp(self):
        self.s = Sandbox(self, ("kn-tang-infra", "kn-tang-home"))
        for c in ("kn-tang-infra", "kn-tang-home"):
            self.s.t("keys", "quince", "quince.now", "papaya", c=c)

    def test_taking_a_list_requires_the_machine_agent_key(self):
        os.remove(os.path.join(self.s.agent, "key"))
        got = self.take(tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 9, ["quince"]) + "\n")
        self.assertNotEqual(got.returncode, 0)
        self.assertIn("no machine agent", got.stderr)
        self.assertFalse(self.s.answers("quince"))

    def test_a_container_no_longer_configured_gets_no_list(self):
        with open(self.s.conf, "w") as f:
            f.write('run=rt\ncontainers="kn-tang-infra"\n')
        line = tangkeys.line("k-lychee", "lychee", "kn-tang-home", 1, ["papaya"])
        self.assertEqual(self.take(line + "\n").returncode, 0)
        self.assertFalse(self.s.answers("papaya", "kn-tang-home"))

    def test_a_bad_list_number_is_rejected_before_signature_verification(self):
        got = self.take("tang lychee kn-tang-infra unknown quince bad\n")
        self.assertEqual(got.returncode, 0)
        self.assertNotIn("did not sign", got.stderr)
        self.assertFalse(self.s.answers("quince"))

    def test_a_peer_cannot_renew_the_local_confirmation(self):
        self.s.t("may", "2", "papaya")
        may = os.path.join(self.s.db(), "machines", "may")
        os.utime(may, (1000, 1000))
        self.started()
        self.serve(tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 3, ["quince"]) + "\n")
        got = self.s.h("timer")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(self.s.answers("quince"))
        self.assertEqual(os.stat(may).st_mtime, 1000)

    def test_a_running_host_does_not_consult_peers_again(self):
        for c in ("kn-tang-infra", "kn-tang-home"):
            self.s.t("may", "2", "papaya", c=c)
        self.serve(tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 3, ["quince"]) + "\n")
        self.assertEqual(self.s.h("timer").returncode, 0)
        self.assertFalse(self.s.answers("quince"))
        self.assertTrue(self.s.answers("papaya"))

    def test_both_containers_waiting_ask_peers_only_once(self):
        for c in ("kn-tang-infra", "kn-tang-home"):
            self.s.t("may", "1", c=c)
            self.started(c)
        self.serve(tangkeys.line("other-key", "lychee", "kn-tang-infra", 2, ["quince"]) + "\n")
        got = self.s.h("timer")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(got.stdout.count("did not sign"), 1)

    def test_a_signed_list_with_an_invalid_name_is_refused_as_a_whole(self):
        line = tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 5, ["quince", "bad_name"])
        self.assertEqual(self.take(line + "\n").returncode, 0)
        self.assertFalse(self.s.answers("quince"))
        self.assertIn("n:0", self.s.t("said").stdout)

    def test_an_empty_signed_list_records_no_machine_name(self):
        self.assertEqual(self.take(tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 2, []) + "\n").returncode, 0)
        self.assertEqual(util.read_text(os.path.join(self.s.db(), "machines", "may")), "")

    def test_the_end_of_an_update_cannot_close_another_controllers_window(self):
        def ask(minutes, cmd, *names):
            got = self.s.h("rt", "kn-tang-infra", str(minutes), cmd, *names)
            self.assertEqual(got.returncode, 0, got.stderr)
        ask(15, "open:123", "papaya", "quince")
        self.assertTrue(self.s.answers("papaya") and self.s.answers("quince"))
        ask(60, "open", "quince", "quince.now")
        ask(0, "close:123", "papaya", "quince")
        self.assertFalse(self.s.answers("papaya"))
        self.assertTrue(self.s.answers("quince") and self.s.answers("quince.now"))
        ask(0, "close", "quince")
        # the other way round: a person's hour first, then the update's minutes, its end, and the next update's
        ask(60, "open", "quince")
        for tag in ("456", "789"):
            ask(15, "open:" + tag, "papaya", "quince")
            ask(0, "close:" + tag, "papaya", "quince")
            self.assertFalse(self.s.answers("papaya"))
            self.assertTrue(self.s.answers("quince"))
        ask(0, "close", "quince")
        self.assertFalse(self.s.answers("quince"))

    def test_a_persons_five_minutes_stay_five(self):
        """An update's fifteen minutes on top of them, and its end before or after theirs."""
        up = os.path.join(self.s.root, "uptime")
        self.s.env["KT_UPTIME"] = up

        def at(second, minutes, cmd):
            with open(up, "w") as f:
                f.write("%d.00 1.00\n" % second)
            got = self.s.h("rt", "kn-tang-infra", str(minutes), cmd, "quince")
            self.assertEqual(got.returncode, 0, got.stderr)
        for ends, left in ((1100, True), (1400, False)):
            with self.subTest(ends=ends):
                at(1000, 5, "open")
                at(1010, 15, "open:123")
                at(ends, 0, "close:123")
                self.assertEqual(self.s.answers("quince"), left)
                if left:            # still a person's: the next update leaves it too, and it ends at its own end
                    at(1110, 15, "open:456")
                    at(1120, 0, "close:456")
                    self.assertTrue(self.s.answers("quince"))
                    at(1301, 0, "ends")
                    self.assertFalse(self.s.answers("quince"))

    def test_minutes_end_by_a_timer_there(self):
        up = os.path.join(self.s.root, "uptime")
        with open(up, "w") as f:
            f.write("1000.00 1.00\n")
        self.s.env["KT_UPTIME"] = up
        got = self.s.h("rt", "kn-tang-infra", "5", "open", "quince", "quince.now")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(self.s.answers("quince") and self.s.answers("quince.now"))
        units = self.s.units()
        self.assertEqual(units.count("systemd-run"), 1)         # one timer for the machine, its emergency key with it
        self.assertIn("--on-active=5m --unit=kiwi-tang-kn-tang-infra-quince %s rt kn-tang-infra 0 ends quince" % self.s.host, units)
        with open(up, "w") as f:                                # its five minutes later
            f.write("1300.00 1.00\n")
        self.assertEqual(self.s.h("rt", "kn-tang-infra", "0", "ends", "quince").returncode, 0)  # what that timer runs
        self.assertFalse(self.s.answers("quince") or self.s.answers("quince.now"))

    def test_without_a_timer_it_is_closed_again(self):
        open(os.path.join(self.s.root, "no-timer"), "w").close()
        got = self.s.h("rt", "kn-tang-infra", "5", "open", "quince")
        self.assertEqual(got.returncode, 1)
        self.assertIn("not opened", got.stderr)
        self.assertFalse(self.s.answers("quince"))      # (the timer comes first: a run cut off in between opens nothing)
        self.assertEqual(self.s.h("rt", "kn-tang-infra", "0", "open", "quince").returncode, 2)

    def take(self, lines):
        path = os.path.join(self.s.root, "answer")
        with open(path, "w") as f:
            f.write(lines)
        return self.s.h("take", path)

    def test_it_takes_the_control_nodes_list(self):
        ok = tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 9, ["quince"])
        got = self.take("want 1 2 3\n%s\nopens 5 x\n" % ok)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(self.s.answers("quince", "kn-tang-infra"))
        self.assertFalse(self.s.answers("quince", "kn-tang-home"))
        self.take(tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 10, []) + "\n")      # nobody: "-"
        self.assertFalse(self.s.answers("quince", "kn-tang-infra"))

    def test_it_takes_nothing_else(self):
        self.take(tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 20, ["papaya"]) + "\n")
        bad = [tangkeys.line("k-other", "lychee", "kn-tang-infra", 30, ["quince"]),            # another key
               tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 19, ["quince"]),           # an older number
               tangkeys.line("k-lychee", "papaya", "kn-tang-infra", 31, ["quince"]),           # for another machine
               tangkeys.line("k-lychee", "lychee", "kn-tang-gone", 32, ["quince"]),            # no Tang server of its own
               tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 33, ["-rf"]),
               tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 34, ["../x"]),
               tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 35, ["quince"]) + " more",
               "tang lychee kn-tang-infra 36 quince", "tang", "\x00\xff garbage ;rm -rf /", "x" * 200000]
        got = self.take("\n".join(bad) + "\n")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("did not sign", got.stderr)
        self.assertEqual((self.s.answers("papaya"), self.s.answers("quince")), (True, False))
        self.assertIn("n:20", self.s.t("said").stdout)

    def test_the_timer_fills_each_after_a_start(self):
        for c in ("kn-tang-infra", "kn-tang-home"):
            self.s.t("may", "3", "quince", c=c)
            shutil.rmtree(self.s.ram(c))
            os.makedirs(self.s.ram(c))
        got = self.s.h("timer")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("kn-tang-home: silent: it waits", got.stdout)
        self.assertFalse(self.s.answers("quince"))

    def test_it_keeps_the_other_tang_hosts_lists_to_serve_them(self):
        lines = [tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 9, ["quince"]),
                 tangkeys.line("k-lime", "lime", "kn-tang-home", 4, ["papaya"]), "opens 5 x"]
        self.assertEqual(self.take("\n".join(lines) + "\n").returncode, 0)
        self.assertTrue(self.s.answers("quince", "kn-tang-infra"))
        with open(os.path.join(self.s.root, "peer-lists")) as f:
            self.assertEqual(f.read(), lines[1] + "\n")                  # lime's, as the control node signed it; not its own

    def serve(self, text):
        """Another Tang host of the site: what it holds, as its kiwi-tang-lists.socket gives it."""
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        self.addCleanup(srv.close)

        def run():
            while True:
                try:
                    c, _a = srv.accept()
                except OSError:
                    return
                with c:
                    c.sendall(text.encode())
        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(srv.shutdown, socket.SHUT_RDWR)          # close alone need not wake accept in the other thread
        self.s.env["KT_PEER_PORT"] = str(srv.getsockname()[1])
        with open(self.s.conf, "a") as f:
            f.write('peers="127.0.0.1"\n')

    def started(self, c="kn-tang-infra"):
        shutil.rmtree(self.s.ram(c))
        os.makedirs(self.s.ram(c))

    def test_after_a_start_it_asks_the_other_tang_hosts_for_its_newest_list(self):
        self.s.t("may", "3", "papaya")
        self.started()
        self.serve("\n".join([tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 4, ["quince"]),
                              tangkeys.line("k-lime", "lime", "kn-tang-home", 8, ["papaya"])]) + "\n")
        got = self.s.h("timer")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual((self.s.answers("quince"), self.s.answers("papaya")), (True, False))      # the newest, at once
        self.assertIn("n:4", self.s.t("said").stdout)

    def test_what_another_tang_host_gives_is_checked(self):
        self.s.t("may", "6", "papaya")
        self.started()
        self.serve("\n".join([tangkeys.line("k-lime", "lychee", "kn-tang-infra", 9, ["quince"]),      # not its key
                              tangkeys.line("k-lychee", "lychee", "kn-tang-infra", 5, ["quince"])])    # older
                   + "\n" + "x" * 100000)
        got = self.s.h("timer")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("did not sign", got.stdout)
        self.assertIn("silent: it waits", got.stdout)                       # nothing taken: it waits on, then its own
        self.assertFalse(self.s.answers("quince") or self.s.answers("papaya"))
        self.assertIn("n:6", self.s.t("said").stdout)

    def test_no_other_tang_host_answers(self):
        self.s.t("may", "3", "papaya")
        self.started()
        with open(self.s.conf, "a") as f:
            f.write('peers="127.0.0.1"\n')
        self.s.env["KT_PEER_PORT"] = "9"                                   # (nothing listens)
        got = self.s.h("timer")
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertIn("kn-tang-infra: silent: it waits", got.stdout)

    def test_install_is_shell(self):
        self.assertEqual(subprocess.run(["sh", "-n"], input=tangkeys.INSTALL, text=True).returncode, 0)
        self.assertIn("kiwi-tang-keys.timer", tangkeys.INSTALL)
        for text in (tangkeys.SCRIPT, tangkeys.HOST_SCRIPT, tangkeys.INSTALL):
            self.assertNotRegex(text, r"(?m)^\s*set -[a-z]*x")           # it handles private keys


def host(name, u=None, tang=None, role="node"):
    return types.SimpleNamespace(name=name, role=role, cfg={"unlock": u or {}}, module_settings={"tang": tang} if tang else {},
                                 role_settings={})


class TestWhoMay(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(tangkeys._HEARD, clear=True))

    def fleet(self, defaults=None, **hosts):
        d = tempfile.mkdtemp(prefix="tangkeys-fleet-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "secrets"))
        hs = {"lime": host("lime", tang={"rings": {"infra": "7500"}}), "lychee": host("lychee", tang={"rings": {"home": "7501"}})}
        hs.update({n: host(n, u) for n, u in hosts.items()})
        return types.SimpleNamespace(hosts=hs, defaults=defaults or {}, resolve_path=lambda rel: os.path.join(d, rel), dir=d,
                                     raw={"clients": {"yuzu": {"unlock": {"rings": ["home"], "at_boot": "on-demand"}}, "fig": {}}})

    def test_operator_and_unselected_rings_are_not_contacted(self):
        from kiwiserver import unlock
        f = self.fleet()
        servers = self.servers(f)
        servers["operator"] = (unlock.OperatorRing(f), 0)
        self.assertEqual(tangkeys.servers_of(servers, ["home", "operator"]), [("home", f.hosts["lychee"])])

    def test_only_the_requested_machines_own_servers_are_asked(self):
        f = self.fleet(quince={"rings": ["home"]}, papaya={"rings": ["infra"]})
        with mock.patch.object(tangkeys, "ask") as ask:
            self.assertEqual(tangkeys.shut(f, self.servers(f), ["quince", "absent"]), {})
            ask.assert_called_once_with(f.hosts["lychee"], "home", "close", ["quince"])

    def test_open_and_loan_minutes_have_different_limits(self):
        f = self.fleet(quince={"rings": ["infra"]})
        servers = {"infra": (f.hosts["lime"], 7500)}
        for fn, command, limit in ((tangkeys.let, "open", 1440), (tangkeys.lend, "lend", 60)):
            for minutes, expected in ((0, 1), (2000, limit)):
                with self.subTest(command=command, minutes=minutes), mock.patch.object(tangkeys, "ask") as ask:
                    fn(f, servers, ["quince"], minutes)
                    ask.assert_called_once()
                    self.assertEqual(ask.call_args.args[2], command)
                    self.assertEqual(ask.call_args.args[-1], expected)

    def test_a_refusal_without_a_counter_is_reported_once(self):
        f = self.fleet()
        with mock.patch.object(tangkeys, "ask", side_effect=KiwiError("cannot apply")) as ask:
            failed = tangkeys.settle(f, self.servers(f), only=["infra"])
        self.assertEqual(failed, {("infra", "lime"): "cannot apply"})
        ask.assert_called_once()

    def test_pending_deletions_are_done_before_sending_the_stopped_list(self):
        f = self.fleet(quince={"rings": ["infra"]})
        f.hosts["lime"].module_settings["tang"]["stopped"] = ["infra"]
        util.write_text(f.resolve_path(tangkeys.GONE), json.dumps({"lime/infra": ["old"]}))
        with mock.patch.object(tangkeys, "ask") as ask:
            self.assertEqual(tangkeys.settle(f, self.servers(f), only=["infra"]), {})
        self.assertEqual([c.args[2:] for c in ask.call_args_list], [("gone", ["old"]), ("may", [])])
        self.assertEqual(tangkeys._gone(f), {})

    def test_an_unreachable_server_needs_every_requested_advertisement_on_file(self):
        f = self.fleet()
        lime = f.hosts["lime"]
        util.write_text(f.resolve_path(tangkeys.ADVS), json.dumps({"lime/infra": {"quince": "{}"}}))
        with mock.patch.object(tangkeys, "ask", side_effect=KiwiError("away")):
            self.assertEqual(tangkeys.advs(f, lime, "infra", ["quince"]), {"quince": "{}"})
            with self.assertRaisesRegex(KiwiError, "away"):
                tangkeys.advs(f, lime, "infra", ["quince", "papaya"])

    def test_only_complete_requested_key_records_are_saved(self):
        f = self.fleet()
        lime = f.hosts["lime"]
        for reply in ("note quince t {}", "key quince t {", "key other t {}", ""):
            with self.subTest(reply=reply), mock.patch.object(tangkeys, "ask", return_value=reply):
                with self.assertRaisesRegex(KiwiError, "no key for quince"):
                    tangkeys.advs(f, lime, "infra", ["quince"])
                self.assertEqual(tangkeys._known(f), {})

    def test_a_tang_server_installed_anew_without_its_keys_is_noted(self):
        """The disks that are bound to it do not open with it any more, and nobody but their LUKS passwords can bind them anew."""
        f = self.fleet(quince={"rings": ["infra"]}, papaya={"rings": ["home"]}, sloe={"rings": ["infra"]})
        lime = f.hosts["lime"]
        tangkeys.keep_applied(f)
        answers = "key quince t {}\nkey sloe t {}\nkey papaya t {}\nkey fig t {}\nkey quince.now t {}\n"
        names = ["quince", "sloe", "papaya", "fig", "quince.now"]
        with mock.patch.object(tangkeys, "ask", return_value="made sloe\n" + answers):
            tangkeys.advs(f, lime, "infra", names)
        self.assertEqual(tangkeys.lost(f, "sloe"), 0)                   # (its first key there)
        renewed = answers.replace("{}", '{"n":1}')
        with mock.patch.object(tangkeys, "ask", return_value=renewed):
            tangkeys.advs(f, lime, "infra", names, fresh=True)
        self.assertEqual(tangkeys.lost(f, "quince"), 0)                 # (a rotation)
        with mock.patch.object(tangkeys, "ask", return_value="made quince\nmade papaya\nmade fig\nmade quince.now\n" + answers), \
                mock.patch.object(util, "warn") as warn, mock.patch.object(tangkeys.time, "time", return_value=1800000000.5):
            tangkeys.advs(f, lime, "infra", names, fresh=True)
        warn.assert_called_once_with("lime: its Tang server infra had lost the keys of quince and made new ones. Its disk has to be bound anew")
        self.assertEqual({n: tangkeys.lost(f, n) for n in ("quince", "sloe", "papaya", "fig")}, {"quince": 1800000000, "sloe": 0, "papaya": 0, "fig": 0})
        self.assertEqual(tangkeys.applied(f)["quince"], {"rings": ["infra"], "threshold": 1})
        tangkeys.keep_applied(f)                                        # (a Save: it is still so)
        self.assertEqual(tangkeys.lost(f, "quince"), 1800000000)
        tangkeys.applied_now(f, "quince", tangkeys.named_on(f, f.hosts["quince"].cfg["unlock"]))
        self.assertEqual(tangkeys.lost(f, "quince"), 0)
        tangkeys.applied_now(f, "quince", {"rings": ["infra"], "threshold": 1, "on": {"infra": "lychee"}})
        with mock.patch.object(tangkeys, "ask", return_value="made quince\n" + renewed):      # it moved back, and the disk opens with the one between
            tangkeys.advs(f, lime, "infra", names, fresh=True)
        self.assertEqual(tangkeys.lost(f, "quince"), 0)

    # made by jose 14 in our Tang image: `jose jwk pub`, `jose jwk thp`
    KEY = {"alg": "ECMR", "crv": "P-521", "key_ops": ["deriveKey"], "kty": "EC",
           "x": "AWqVjSw2eZCOjG5XFqnOLwITAuwl-S0wd_Xvv7DW9xnHnosmR01Xa-nNHccMVXUxffFPgJZ4xYzCgykoVCfGy2hn",
           "y": "AfPmvOyVy5uK2AOtQxF0RpuaPu9YCoWv5qnkazuYvyFUwj7xqBfUtLC3EAjRMWSXhkaBqUPh1TH5dd27urM4nUgN"}
    THUMB = "hxoU32r_vOMD7_WC3g-MQSondxXb8xWbECQ_FjFMwS4"

    def test_which_keys_are_missing(self):
        import fake_token
        f = self.fleet()
        path = f.resolve_path(tangkeys.ADVS)
        adv = json.dumps({"payload": fake_token.b64({"keys": [{"alg": "ES512", "crv": "P-521", "key_ops": ["verify"], "kty": "EC", "x": "s", "y": "s"}, self.KEY]})})
        mine, other, heard = self.THUMB[:16], "x" * 16, 1798000000

        def missing(known, keys, at=heard + 121, names=("quince", "quince.now")):
            util.write_text(path, json.dumps({"lime/infra": known}))
            os.utime(path, (heard, heard))
            return tangkeys.missing(tangkeys.heard(f), "lime", "infra", names, {} if keys is None else {"keys": keys, "at": at})
        for known, keys, lost in (
                ({"quince": adv}, {"quince": mine}, False), ({"quince": adv}, {}, True), ({"quince": adv}, {"quince": other}, True),
                ({"quince": adv}, {"quince": other, "quince.old": mine}, False),            # a rotation under way: the one before is there
                ({"quince": adv}, None, False),                                             # a script from before, or its list cut off
                ({}, {}, False), ({"quince": "no key"}, {}, False),                         # never heard from it, or not readable
                ({"quince": adv, "quince.now": adv}, {"quince": mine}, True),               # its emergency key is gone
                ({"quince": adv, "quince.now": adv}, {"quince": mine, "quince.now": other, "quince.now.old": mine}, False),
                ({"fig": adv, "quince": adv}, {"quince": mine}, False)):
            self.assertEqual(missing(known, keys), lost, (known, keys))
        self.assertFalse(missing({"quince": adv, "quince.now": adv}, {"quince": mine}, names=["quince"]))       # (no emergency key in use)
        # (a rotation or a new machine a moment ago: its machine's report was from before)
        for at, lost in ((heard - 5, False), (heard + 30, False), (heard + 119, False), (heard + 120, True)):
            self.assertEqual(missing({"quince": adv}, {}, at), lost, at)
        os.unlink(path)
        self.assertFalse(tangkeys.missing(tangkeys.heard(f), "lime", "infra", ["quince"], {"keys": {}, "at": heard + 9999}))

    def test_a_tang_server_with_the_keys_of_an_older_backup(self):
        """It made none, and has other ones than the machine's disk is bound to. In a rotation the one before is beside the new one."""
        from test_datadisk_swapped import adv
        f = self.fleet(quince={"rings": ["infra"]})
        lime = f.hosts["lime"]
        tangkeys.keep_applied(f)
        for key, before, lost in (("first", "", False), ("second", "old quince\n", False), ("second", "", False), ("older", "", True)):
            with mock.patch.object(tangkeys, "ask", return_value=before + "key quince t " + json.dumps(adv(key))), mock.patch.object(util, "warn") as warn:
                tangkeys.advs(f, lime, "infra", ["quince"], fresh=True)
            self.assertEqual((bool(tangkeys.lost(f, "quince")), warn.called), (lost, lost), key)

    def test_fresh_advertisements_are_reused_and_unchanged_ones_not_rewritten(self):
        f = self.fleet()
        lime = f.hosts["lime"]
        path = f.resolve_path(tangkeys.ADVS)
        with mock.patch.object(tangkeys, "ask", return_value="key quince t {}") as ask, \
                mock.patch.object(tangkeys.time, "monotonic", return_value=10) as clock:
            tangkeys.advs(f, lime, "infra", ["quince"])
            os.utime(path, (100, 100))
            clock.return_value += 1
            self.assertEqual(tangkeys.advs(f, lime, "infra", ["quince"]), {"quince": "{}"})
            ask.assert_called_once()
            clock.return_value += tangkeys._TTL
            self.assertEqual(tangkeys.advs(f, lime, "infra", ["quince"]), {"quince": "{}"})
            self.assertEqual(ask.call_count, 2)
            self.assertEqual(os.stat(path).st_mtime, 100)

    def test_rotation_cannot_retire_a_key_from_the_cache(self):
        from kiwiserver import rotate, unlock
        f = self.fleet(quince={"rings": ["infra"], "threshold": 1})
        h, server = f.hosts["quince"], f.hosts["lime"]
        h.fleet, h.target, h.cfg["network"] = f, "debian", {}
        with mock.patch.object(tangkeys, "ask", return_value="key quince t {}"):
            tangkeys.advs(f, server, "infra", ["quince"])
        with mock.patch.object(tangkeys, "ask", side_effect=["", KiwiError("offline"), ""]) as ask, \
                mock.patch.object(unlock, "ring_facts", return_value=("t", "{}")), mock.patch.object(unlock, "url", return_value="http://a"), \
                mock.patch.object(unlock.luks, "current_key", return_value="k"), mock.patch.object(unlock, "_boot_run", return_value=b""), \
                mock.patch.object(unlock, "_rebind") as bind, mock.patch.object(unlock, "boot_ssh_off"), \
                mock.patch.object(unlock.remote, "run", return_value=b""), mock.patch.object(tangkeys, "applied_now"):
            with self.assertRaisesRegex(KiwiError, "offline"):
                rotate.machine_tang(f, h, self.servers(f), lambda h: unlock.bind(h, "t", self.servers(f), force=True))
            self.assertEqual([c.args[2] for c in ask.call_args_list], ["new", "keys"])
            bind.assert_not_called()

    def test_forgetting_a_server_keeps_the_other_servers_cache(self):
        f = self.fleet()
        with mock.patch.object(tangkeys, "ask", return_value="key quince t {}") as ask:
            for r, (s, _) in self.servers(f).items():
                tangkeys.advs(f, s, r, ["quince"])
            ask.reset_mock()
            tangkeys.forget_heard(f.hosts["lime"])
            for r, (s, _) in self.servers(f).items():
                tangkeys.advs(f, s, r, ["quince"])
            ask.assert_called_once_with(f.hosts["lime"], "infra", "keys", ["quince"])

    def test_acknowledging_one_deletion_keeps_the_rest(self):
        f = self.fleet()
        util.write_text(f.resolve_path(tangkeys.GONE), json.dumps({"lime/infra": ["a", "b"]}))
        tangkeys._gone_done(f, "lime/infra", ["a"])
        self.assertEqual(tangkeys._gone(f), {"lime/infra": ["b"]})

    def test_a_removed_server_is_never_asked_or_queued_to_delete_itself(self):
        f = self.fleet()
        util.write_text(f.resolve_path(tangkeys.GONE), json.dumps({"lime/infra": ["older"]}))
        with mock.patch.object(tangkeys, "ask") as ask:
            self.assertEqual(tangkeys.forget_machine(f, self.servers(f), "lime"), {})
            ask.assert_called_once_with(f.hosts["lychee"], "home", "gone", ["lime"])
        self.assertEqual(tangkeys._gone(f), {"lime/infra": ["older"]})

    def test_a_removed_name_loses_both_cached_advertisements(self):
        f = self.fleet()
        lime = f.hosts["lime"]
        names = ["quince", "quince.now"]
        with mock.patch.object(tangkeys, "ask", return_value="key quince t {}\nkey quince.now u {}") as ask:
            tangkeys.advs(f, lime, "infra", names)
            tangkeys.forget_machine(f, self.servers(f), "quince")
            ask.reset_mock()
            tangkeys.advs(f, lime, "infra", names)
            ask.assert_called_once_with(lime, "infra", "keys", names)

    def test_invalid_client_and_binding_entries_do_not_count(self):
        f = self.fleet()
        f.raw["clients"]["broken"] = {"unlock": 1}
        self.assertNotIn("broken", tangkeys.blocks(f, every=True))
        util.write_text(f.resolve_path(tangkeys.APPLIED), json.dumps({"bad": 1, "quince": {"rings": ["home"]}}))
        self.assertEqual(tangkeys.applied(f), {"quince": {"rings": ["home"], "threshold": 1}})

    def test_empty_and_unchanged_bindings_need_no_write(self):
        f = self.fleet()
        path = f.resolve_path(tangkeys.APPLIED)
        tangkeys.keep_applied(f)
        self.assertFalse(os.path.exists(path))
        tangkeys.applied_now(f, "quince", {"rings": []})
        self.assertFalse(os.path.exists(path))
        tangkeys.applied_now(f, "quince", {"rings": ["home"]})
        os.utime(path, (100, 100))
        tangkeys.applied_now(f, "quince", {"rings": ["home"]})
        tangkeys.applied_now(f, "missing", None)
        self.assertEqual(os.stat(path).st_mtime, 100)

    def test_without_current_or_saved_rings_a_machine_is_not_bound(self):
        f = self.fleet(quince={})
        self.assertNotIn("quince", tangkeys._named(f))

    def test_without_a_tang_server_install_writes_nothing(self):
        run = mock.Mock()
        tangkeys.install(host("quince"), "target", run=run)
        run.assert_not_called()

    def test_only_the_uncached_advertisement_is_requested(self):
        f = self.fleet()
        lime = f.hosts["lime"]
        with mock.patch.object(tangkeys, "ask", side_effect=["key quince t {}", "key sloe u {}"]) as ask:
            tangkeys.advs(f, lime, "infra", ["quince"])
            tangkeys.advs(f, lime, "infra", ["quince", "sloe"])
            ask.assert_called_with(lime, "infra", "keys", ["sloe"])

    def test_a_bad_machine_block_still_uses_the_networks_policy(self):
        self.assertEqual(tangkeys.mode("bad", {"unlock": {"at_boot": "planned"}}), "planned")

    def test_the_binding_on_record_keeps_its_threshold(self):
        f = self.fleet()
        binding = {"rings": ["infra", "home"], "threshold": 2}
        tangkeys.applied_now(f, "quince", binding)
        self.assertEqual(tangkeys.applied(f)["quince"], binding)

    def test_an_empty_selection_contacts_no_server(self):
        f = self.fleet()
        with mock.patch.object(tangkeys, "ask") as ask:
            self.assertEqual(tangkeys.settle(f, self.servers(f), only=[]), {})
        ask.assert_not_called()

    def test_a_machine_removed_loses_its_keys_everywhere_and_a_new_one_of_its_name_gets_its_own(self):
        """The outside review of 25 Dec 2026 (1.3): nothing called `gone`, and a new machine of a removed one's name got the
        same key on every Tang server, so the stolen and removed machine opened again once the new one was allowed."""
        f = self.fleet(quince={"rings": ["infra", "home"]})
        servers = {"infra": (f.hosts["lime"], 7500), "home": (f.hosts["lychee"], 7501)}
        util.write_text(f.resolve_path(tangkeys.ADVS), json.dumps({"lychee/home": {"quince": "{}", "sloe": "{}"}}), 0o600)
        asked, away = [], {"lychee"}

        def ask(server, ring, cmd, names, **_k):
            if server.name in away:
                raise KiwiError("unreachable")
            asked.append((server.name, cmd, list(names)))
            return "".join("key %s t {}\n" % n for n in names) if cmd == "keys" else ""
        with mock.patch.object(tangkeys, "ask", ask):
            failed = tangkeys.forget_machine(f, servers, "quince")
            self.assertEqual((asked, list(failed)), ([("lime", "gone", ["quince"])], [("home", "lychee")]))
            self.assertEqual(tangkeys._gone(f), {"lychee/home": ["quince"]})       # noted for the one that was away
            self.assertEqual(tangkeys._known(f), {"lychee/home": {"sloe": "{}"}})   # its advertisement as heard is gone too
            with self.assertRaises(KiwiError):                                      # never the old one while it is away
                tangkeys.advs(f, f.hosts["lychee"], "home", ["quince"])
            away.clear()
            del asked[:]
            tangkeys.advs(f, f.hosts["lychee"], "home", ["quince", "quince.now"])   # a new quince: its old keys go first
            self.assertEqual(asked, [("lychee", "gone", ["quince"]), ("lychee", "keys", ["quince", "quince.now"])])
            self.assertEqual(tangkeys._gone(f), {})

    def test_the_other_tang_hosts_of_its_site(self):
        def at(name, address, site="home", dhcp=False):
            h = host(name, tang={"rings": {name: "7500"}})
            h.cfg["network"] = {"dhcp": dhcp, "address": address, "site": site}
            return h
        lime, lychee, far, moving = at("lime", "192.168.1.64/24"), at("lychee", "192.168.1.65/24"), \
            at("medlar", "192.168.1.66/24", site="mum"), at("sloe", "", dhcp=True)
        other_lan = at("damson", "10.0.0.5/24")
        servers = {h.name: (h, 7500) for h in (lime, lychee, far, moving, other_lan)}
        self.assertEqual(tangkeys.peers(lime, servers), [("192.168.1.65", "lychee")])       # (a LAN of the same numbers elsewhere: no)
        self.assertEqual(tangkeys.peers(lychee, servers), [("192.168.1.64", "lime")])
        self.assertEqual(tangkeys.peers(moving, servers), [])
        self.assertEqual(tangkeys.peers(lime, None), [])

    def test_the_control_nodes_answer_carries_the_other_hosts_lists(self):
        from kiwiserver import control as controlmod
        c = controlmod.Control.__new__(controlmod.Control)
        with mock.patch.object(c, "_tangs", lambda: {"lime": [], "lychee": []}, create=True), \
                mock.patch.object(c, "_tang_peers", lambda: {"lime": ["lychee"], "lychee": ["lime"]}, create=True), \
                mock.patch.object(c, "_tang_lines_of", lambda n: ["tang %s ..." % n], create=True):
            self.assertEqual(c.tang_lines("lime"), ["tang lime ...", "tang lychee ..."])
            self.assertEqual(c.tang_lines("quince"), [])                        # (it runs no Tang server)

    def test_a_planned_restart_puts_it_in_and_takes_it_back_once_it_runs(self):
        from kiwiserver import cli, unlock
        f = self.fleet(quince={"rings": ["infra"], "at_boot": "planned"}, sloe={"rings": ["infra"], "at_boot": "on-demand"})
        f.select = lambda names: [f.hosts[n] for n in names]
        said = []
        with mock.patch.object(unlock, "ring_servers", lambda fleet, resolve: {}), \
                mock.patch.object(unlock, "wanted", lambda h: True), \
                mock.patch.object(cli, "unlock_order", lambda fleet, names: names), \
                mock.patch.object(tangkeys, "let", lambda fleet, servers, names, mins, person=True, until=None:
                                  said.append(("in", names, until)) or {names[0]: ["lime"] if said[0] else []}), \
                mock.patch.object(tangkeys, "shut", lambda fleet, servers, names, until=None: said.append(("out", names, until)) or {}):
            self.assertTrue(cli.planned_open(f, {}, {}, f.hosts["quince"]))
            self.assertFalse(cli.planned_open(f, {}, {}, f.hosts["sloe"]))           # On demand: no person asked
            cli.planned_over(f, {}, {}, f.hosts["quince"])
            self.assertEqual([(what, names) for what, names, _until in said], [("in", ["quince"]), ("out", ["quince"])])
            self.assertTrue(said[0][2])
            self.assertEqual(said[0][2], said[1][2])            # (its own minutes, by their name)
            # an hour of Unlock disk, and a planned restart that no Tang server was told of: its end closes nothing of a person's
            had = time.time() + 3600
            cli.change_state(f, lambda st: st.setdefault("unlock_windows", {}).__setitem__("quince", had))
            said[:] = [None]
            cli.planned_open(f, {}, {}, f.hosts["quince"])
            del said[:]
            cli.planned_over(f, {}, {}, f.hosts["quince"])
        self.assertEqual(said, [])
        self.assertEqual(cli.fleet_state(f)["unlock_windows"]["quince"], had)

    def test_at_boot_is_the_machines_then_the_networks(self):
        self.assertEqual(tangkeys.mode({}), "automatic")
        self.assertEqual(tangkeys.mode({}, {"unlock": {"at_boot": "planned"}}), "planned")
        self.assertEqual(tangkeys.mode({"at_boot": "on-demand"}, {"unlock": {"at_boot": "planned"}}), "on-demand")
        self.assertEqual(tangkeys.mode({"at_boot": "sometimes"}), "automatic")

    def test_pause_makes_automatic_act_as_planned(self):
        f = self.fleet({"unlock": {"paused": True}})
        self.assertEqual(tangkeys.acts(f, {}), "planned")
        self.assertEqual(tangkeys.acts(f, {"at_boot": "on-demand"}), "on-demand")
        self.assertEqual(tangkeys.acts(self.fleet(), {}), "automatic")

    def test_who_may_always(self):
        f = self.fleet(papaya={"rings": ["infra", "home"]}, quince={"rings": ["infra"], "at_boot": "on-demand"},
                       medlar={"rings": ["home"], "at_boot": "planned"}, sorbet={})
        self.assertEqual(sorted(tangkeys.blocks(f)), ["medlar", "papaya", "quince", "yuzu"])       # a PC too; none without Tang
        self.assertEqual(tangkeys.bound(f, "home"), ["medlar", "papaya", "yuzu"])
        self.assertEqual(tangkeys.allowed(f, "home"), ["papaya"])
        self.assertEqual(tangkeys.allowed(f, "home", stopped=True), [])        # its switch
        f.defaults = {"unlock": {"paused": True}}
        self.assertEqual(tangkeys.allowed(f, "infra"), [])

    def test_a_list_keeps_its_number_until_it_changes(self):
        f, lime = self.fleet(), host("lime")
        with mock.patch.object(tangkeys.time, "time", return_value=1000.0):
            a = tangkeys.numbered(f, lime, "infra", ["quince", "papaya"])
            self.assertEqual(tangkeys.numbered(f, lime, "infra", ["papaya", "quince"]), a)
            b = tangkeys.numbered(f, lime, "infra", ["papaya"])
            self.assertGreater(b, a)
            self.assertEqual(tangkeys.numbered(f, lime, "infra", ["papaya"], had=10 ** 13), 10 ** 13 + 1)   # it had more
            # a number no control node gives (the outside review, 2.2): not believed, so the lists stay readable everywhere
            self.assertLess(tangkeys.numbered(f, lime, "infra", ["quince"], had=10 ** 16), tangkeys.SANE)
        self.assertGreater(tangkeys.numbered(f, lime, "home", []), 0)

    def test_the_line_is_signed_with_the_machines_key(self):
        a = tangkeys.line("k", "lime", "kn-tang-infra", 4, ["quince", "papaya"])
        self.assertEqual(a.split()[:5], ["tang", "lime", "kn-tang-infra", "4", "papaya,quince"])
        self.assertNotEqual(a.split()[5], tangkeys.line("k2", "lime", "kn-tang-infra", 4, ["papaya", "quince"]).split()[5])
        self.assertEqual(tangkeys.line("k", "lime", "kn-tang-infra", 4, []).split()[4], "-")

    def servers(self, f):
        return {"infra": (f.hosts["lime"], 7500), "home": (f.hosts["lychee"], 7501)}

    def test_unlock_disk_opens_the_emergency_key_a_planned_restart_does_not(self):
        f = self.fleet(quince={"rings": ["infra", "home"], "threshold": 2})
        asked = []
        with mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, minutes=0, number=None: asked.append((s.name, cmd, sorted(names), minutes))):
            self.assertEqual(tangkeys.let(f, self.servers(f), ["quince"], 5), {"quince": ["lime", "lychee"]})
            self.assertEqual(sorted(asked), [("lime", "open", ["quince", "quince.now"], 5), ("lychee", "open", ["quince", "quince.now"], 5)])
            del asked[:]
            tangkeys.let(f, self.servers(f), ["quince"], 5, person=False)
            self.assertEqual(sorted(asked), [("lime", "open", ["quince"], 5), ("lychee", "open", ["quince"], 5)])

    def test_settle_numbers_each_list(self):
        f = self.fleet(quince={"rings": ["infra"]}, medlar={"rings": ["home"], "at_boot": "on-demand"})
        asked = {}
        with mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, minutes=0, number=None: asked.__setitem__(r, (cmd, names, number))):
            self.assertEqual(tangkeys.settle(f, self.servers(f), had={("home", "lychee"): 10 ** 14}), {})
        self.assertEqual(asked["infra"][:2], ("may", ["quince"]))
        self.assertEqual(asked["home"], ("may", [], 10 ** 14 + 1))

    def test_settle_counts_on_from_a_higher_number_the_tang_server_has(self):
        # (a control node restored from an older backup, or a list it signed and lost: the lab, 25 Dec 2026)
        f = self.fleet(quince={"rings": ["infra"]})
        asked = []

        def ask(s, r, cmd, names, minutes=0, number=None):
            asked.append(number)
            if number <= 10 ** 14:
                raise tangkeys.KiwiError("core@lime: an older list (%d): it keeps %d" % (number, 10 ** 14))
        with mock.patch.object(tangkeys, "ask", ask), mock.patch.object(tangkeys.time, "time", return_value=1000.0):
            self.assertEqual(tangkeys.settle(f, self.servers(f), only=["infra"]), {})
        self.assertEqual(asked[-1], 10 ** 14 + 1)

    def test_one_that_is_away_holds_no_other_up(self):
        f = self.fleet(quince={"rings": ["infra", "home"]})

        def ask(s, r, *a, **k):
            if s.name == "lime":
                raise tangkeys.KiwiError("ssh: connect to host lime: No route to host")
        with mock.patch.object(tangkeys, "ask", ask):
            self.assertEqual(tangkeys.let(f, self.servers(f), ["quince"], 5), {"quince": ["lychee"]})
            self.assertEqual(list(tangkeys.shut(f, self.servers(f), ["quince"])), [("infra", "lime")])

    def test_names_are_checked_before_anything_is_asked(self):
        with self.assertRaises(tangkeys.KiwiError):
            tangkeys.ask(host("lime"), "infra", "open", ["quince; reboot"])


class TestAskedInVain(unittest.TestCase):
    """The Tang host's report names the machines whose boot system asked for their own key and got none (facts.PROBE's `asks`).
    tangd's log cannot say which request got which answer (the lab, 25 Dec 2026: lines cut by jose's errors and by other
    requests), so: the keys asked for in these minutes whose link leads nowhere now."""
    T1, T2, T3 = "3XaJhSEMAs9W0a229dBraOcFWQ02k0EPdCTdp-iyQz4", "bZsi-MRVyXepG9nxoNFRv_8AGVgL5ViJRn7DlvYUMPU", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"
    # as tangd wrote it in the lab: two requests at once, one for a key in memory (T1), one for a key out of it (T2)
    LOG = ("<unknown> GET /adv => 200 (../src/tangd.c:101)\n"
           "<unknown> POST /rec/%(a)s<unknown> POST /rec/%(b)sCannot load JSON file (/db/.%(b)s.jwk); skipping\n"
           "error text unable to open /db/.%(b)s.jwk: No such file or directory, line -1, col -1, pos 0\n"
           " => 404 (../src/tangd.c:157)\n"
           " => 200 (../src/tangd.c:185)\n"
           "<unknown> POST /rec/%(c)s => 404 (../src/tangd.c:157)\n")      # a key it never had
    RT = """#!/bin/sh
case $1 in
logs) cat "%(log)s" ;;
exec) shift 4; s=$(printf %%s "$1" | sed "s|/db/|%(db)s/|g"); shift; sh -c "$s" "$@" ;;
esac
"""

    def test_the_keys_asked_for_that_are_out_of_the_memory(self):
        from kiwiserver import facts
        lines = facts.PROBE.splitlines()
        i = next(n for n, ln in enumerate(lines) if ln.strip().startswith("asks=$("))
        j = next(n for n in range(i + 1, len(lines)) if "exec" in lines[n])
        block = "\n".join(lines[i:j + 1])
        d = tempfile.mkdtemp(prefix="tang-asks-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "db", "machines"))
        with open(os.path.join(d, "db", ".%s.jwk" % self.T1), "w") as f:
            f.write("{}")                                                   # T1 is in the memory: answered
        for n, t in (("papaya", self.T1), ("quince", self.T2)):
            with open(os.path.join(d, "db", "machines", n + ".thp"), "w") as f:
                f.write(t + "\n")
        rt = os.path.join(d, "rt")
        with open(rt, "w") as f:
            f.write(self.RT % {"log": os.path.join(d, "log"), "db": os.path.join(d, "db")})
        os.chmod(rt, 0o755)

        def asks(log):
            with open(os.path.join(d, "log"), "w") as f:
                f.write(log)
            got = subprocess.run(["sh", "-c", 'rt=%s; c=kn-tang-t1\n%s\nprintf "%%s\\n" "$asks"' % (rt, block)],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(got.returncode, 0, got.stderr)
            return got.stdout.split()
        self.assertEqual(asks(self.LOG % {"a": self.T1, "b": self.T2, "c": self.T3}), [self.T2])     # (T3: no machine's key)
        # requests for 25 keys nobody has, sorted before quince's: they no longer hide it (the outside review, 7.2)
        flood = "".join("<unknown> POST /rec/0000000000000000000%02d => 404 (x)\n" % n for n in range(25))
        self.assertEqual(asks(flood + self.LOG % {"a": self.T1, "b": self.T2, "c": self.T3}), [self.T2])

    def test_whose_names_a_machine_by_its_own_key_only(self):
        s = Sandbox(self)
        s.t("keys", "quince", "quince.now", "papaya")
        thp = {}
        for n in ("quince", "quince.now", "papaya"):
            with open(os.path.join(s.db(), "machines", n + ".thp")) as f:
                thp[n] = f.read().strip()
        self.assertEqual(s.t("whose", thp["quince.now"]).stdout.strip(), "")            # (out after every Automatic start)
        self.assertEqual(s.t("whose", thp["quince"], thp["quince.now"], thp["papaya"]).stdout.strip(), "papaya,quince,")


class TestTheKeyIsNeverOnACommandLine(unittest.TestCase):
    """The outside review of 25 Dec 2026 (1.1): `openssl dgst -hmac "$(cat key)"` put the machine's own key on openssl's
    command line, which every process of the machine reads in /proc. unitsh.HMAC reads it from its file."""

    def test_no_script_hands_a_key_to_openssl(self):
        from kiwiserver import clientagent, machineagent
        for name, text in (("tangkeys.HOST_SCRIPT", tangkeys.HOST_SCRIPT), ("machineagent.SCRIPT", machineagent.SCRIPT),
                           ("clientagent.SCRIPT", clientagent.SCRIPT % {"dir": clientagent.DIR, "version": clientagent.VERSION,
                                                                       "cil": clientagent.CIL})):
            self.assertNotIn("-hmac", text, name)
            self.assertIn("kiwi_hmac() {", text, name)

    def test_the_same_signature_as_python_gives(self):
        import hashlib
        import hmac
        import random
        from kiwiserver import unitsh
        rnd = random.Random(7)
        keys = ["k-lychee", "6666", "\\x36\\\\%s", "a" * 64, "with a newline\n", "".join(rnd.choice("0123456789abcdef") for _ in range(32))]
        d = tempfile.mkdtemp(prefix="hmac-")
        self.addCleanup(shutil.rmtree, d, True)
        shells = [s for s in ("sh", "bash", "dash", "busybox") if shutil.which(s)]
        for sh in shells:
            for k in keys:
                path = os.path.join(d, "key")
                with open(path, "w") as f:
                    f.write(k)
                text = b"tang\nlychee\nkn-tang-infra\n9\nquince"
                argv = [sh] + (["sh"] if sh == "busybox" else []) + ["-c", unitsh.HMAC + '\nkiwi_hmac "$1"', "x", path]
                got = subprocess.run(argv, input=text, capture_output=True, timeout=30).stdout.decode().strip()
                self.assertEqual(got, hmac.new(k.rstrip("\n").encode(), text, hashlib.sha256).hexdigest(), (sh, k))


class TestHasNotHeardIt(unittest.TestCase):
    """The outside review of 25 Dec 2026 (7.1): "has not heard it" was never shown: nothing set `heard`. Now the number in the
    Tang host's report against the newest one the control node gave it."""

    def test_by_the_number_of_its_list(self):
        from kiwiserver import control, ui
        lists = {"lime/infra": [1700, ["quince"]]}
        serve = {"ring": "infra", "on": True, "unlocks": ["quince"], "alone": []}
        facts = lambda n: {"tang_said": {"infra": {"silent": False, "always": [], "now": [], "n": n}}}      # noqa: E731
        self.assertEqual(control.heard_of(lists, "lime", serve, facts(1699)), {"heard": False})
        self.assertEqual(control.heard_of(lists, "lime", serve, facts(1700)), {"heard": True})
        self.assertEqual(control.heard_of(lists, "lime", serve, None), {})            # no report: not known
        self.assertEqual(control.heard_of({}, "lime", serve, facts(5)), {})           # no list given yet
        rows = ui.tang_rows([{"name": "lime", "serves": [dict(serve, heard=False)], "way": "LUKS"}])
        self.assertEqual(rows[0]["sub"], "Not heard yet: a restart goes by its old list")


class TestTheMachinesOwnWindow(unittest.TestCase):
    """The outside review of 25 Dec 2026: (4.2) a machine's ask for its planned restart opened its Tang servers at any time,
    as often as it came; (4.1) nothing took them back when it came back from that restart: they stayed open for minutes."""

    def control(self, now):
        from kiwiserver import control as controlmod
        c = controlmod.Control.__new__(controlmod.Control)
        c.fleet_path, c._boots, c.started = "/x/fleet.yaml", {}, []
        c.clock = lambda: now
        c.start = lambda action, hosts, user="", at="": c.started.append((action, hosts[0], at)) or "j1"
        c.skips = types.SimpleNamespace(current=lambda now: {})
        return c

    def test_only_within_its_window_once_and_taken_back_when_it_is_back(self):
        import datetime
        from kiwiserver import config
        quince = types.SimpleNamespace(name="quince", cfg={"unlock": {"rings": ["infra"], "at_boot": "planned"}},
                                       updates=lambda: {"days": ["sun"], "time": "03:30", "length_minutes": 60})
        fleet = types.SimpleNamespace(hosts={"quince": quince}, defaults={"timezone": "UTC"})
        sunday = datetime.datetime(2026, 12, 27, tzinfo=datetime.timezone.utc).timestamp()
        ask = lambda q: ("tang_ask=%s\n" % q).encode()      # noqa: E731
        with mock.patch.object(config.Fleet, "load", lambda path: fleet):
            c = self.control(sunday + 12 * 3600)                                    # Sunday noon: not its window
            c._tang_ask_seen("quince", ask("a" * 36), "boot-1")
            self.assertEqual(c.started, [])
            c = self.control(sunday + 3 * 3600 + 40 * 60)                           # within it, and somebody said Not this time
            c.skips = types.SimpleNamespace(current=lambda now: {"quince": now + 1200})
            c._tang_ask_seen("quince", ask("a" * 36), "boot-1")
            self.assertEqual(c.started, [])
            c = self.control(sunday + 3 * 3600 + 40 * 60)                           # 03:40: within it
            c._tang_ask_seen("quince", ask("b" * 36), "boot-1")
            c._tang_ask_seen("quince", ask("c" * 36), "boot-1")                     # once in a window
            self.assertEqual(c.started, [("unlock", "quince", "planned")])
            c._tang_planned_over("quince", "boot-1")                                # still the same start: open
            c._tang_planned_over("quince", "boot-2")                                # back from its restart: closed at once
            c._tang_planned_over("quince", "boot-3")
            self.assertEqual(c.started, [("unlock", "quince", "planned"), ("unlock", "quince", "over")])


    def test_only_its_own_cancellation_ends_a_window_on_the_same_boot(self):
        c = self.control(0)
        c._tang_planned = {"quince": ("boot", "a" * 36)}
        c._tang_planned_over("quince", "boot", b"tang_over=" + b"b" * 36)
        self.assertEqual(c.started, [])
        c._tang_planned_over("quince", "boot", b"tang_over=" + b"a" * 36)
        self.assertEqual(c.started, [("unlock", "quince", "over")])


class TestUnlockFromAController(unittest.TestCase):
    """The outside review of 25 Dec 2026 (6.3): `kiwi-server unlock NETWORK MACHINE` on a controller unlocked from there, and
    the control node's audit log never heard of it."""

    def test_through_the_control_node_where_it_answers(self):
        import argparse
        from kiwiserver import cli, controlsync, machineagent
        fleet = types.SimpleNamespace(dir="/x", path="/x/fleet.yaml", hosts={})
        args = argparse.Namespace(manual=False, address=None, port=None, ring=None, minutes=None, planned=False, no_tunnel=False)
        ran = []
        with mock.patch.object(cli, "to_control_node", lambda d: True), \
                mock.patch.object(machineagent, "control_host", lambda f: types.SimpleNamespace(name="papaya")), \
                mock.patch.object(controlsync, "run_api", lambda d, f, action, hosts, **k: ran.append((action, hosts, k)) or True):
            self.assertTrue(cli.unlock_by_control(fleet, ["quince"], args))
            self.assertEqual(ran, [("unlock", ["quince"], {"bare": True})])
            self.assertFalse(cli.unlock_by_control(fleet, ["papaya"], args))       # the control node itself: from here
            self.assertFalse(cli.unlock_by_control(fleet, ["quince"], argparse.Namespace(**dict(vars(args), minutes=9))))
        with mock.patch.object(cli, "to_control_node", lambda d: True), \
                mock.patch.object(machineagent, "control_host", lambda f: None), \
                mock.patch.object(controlsync, "run_api", mock.Mock(side_effect=KiwiError("unreachable"))):
            self.assertFalse(cli.unlock_by_control(fleet, ["quince"], args))       # it does not answer: from here
        with mock.patch.object(cli, "to_control_node", lambda d: False):
            self.assertFalse(cli.unlock_by_control(fleet, ["quince"], args))


class TestTheNewBindingFirst(unittest.TestCase):
    """The outside review of 25 Dec 2026 (3.4): BIND_SCRIPT took the old binding out without trying the new one, and where
    the header had no room it took it out first without a word."""

    def run_bind(self, passes, room=True, data=b"k\n/dev/vda3\n{}\n1\nprove\n", fail_import=False, script=None, policy=fake_token.ONE, required=True):
        """`room`: True, "swap" (for one binding only, as CoreOS' headers) or False (the new one fits nowhere). `policy`: the new binding's,
        and `required`: does a part of it that is asked alone answer (luks.required_open)."""
        from kiwiserver import unlock
        d = tempfile.mkdtemp(prefix="bind-")
        self.addCleanup(shutil.rmtree, d, True)
        log = os.path.join(d, "log")
        stub = ('#!/bin/sh\necho "$(basename "$0") $*" >> %s\n' % log)
        slots = os.path.join(d, "slots")
        os.mkdir(slots)
        util.write_text(os.path.join(slots, "1"), "")
        fake_token.reader(d, "echo '%s'" % (policy if isinstance(policy, str) else fake_token.token(policy)))
        tools = {
            # A folder stands for each header. Its files are the slots.
            "clevis": stub + """for last; do case ${before:-} in -d) [ "$last" = /dev/vda3 ] && at=%s || at=$last ;; esac; before=$last; done
case "$1 $2" in
"decrypt ") cat > /dev/null; exit %d ;;
"encrypt sss") echo "$3" ;;
"luks bind") touch "$at/2" ;;
"luks list") for s in $(ls "$at"); do echo "$s: sss '{}'"; done ;;
"luks pass") %s ;;
"luks unbind") rm "$at/$last" ;;
esac
""" % (slots, not required, "exit 1" if passes is None else "printf real" if passes else "printf wrong"),
            "cryptsetup": stub + r"""for last; do dev=$before; before=$last; done
live=%s; at=$last; [ "$at" != /dev/vda3 ] || at=$live
case "$1" in
luksDump)
    [ ! -f "$live.uncertain" ] || exit 1
    if [ "$2" = --dump-json-metadata ]; then
        echo '{"keyslots":{},"tokens":{}}'
        case %s in False) head -c 12000 /dev/zero | tr '\0' x ;; swap) [ ! -e "$at/1" ] || head -c 12000 /dev/zero | tr '\0' x ;; esac
    else
        echo 'Label: Key Slot 0:'
        echo 'Metadata area: 16384 [bytes]'
        echo 'Tokens:'
        if [ %s = tokens ]; then for i in $(seq 2 32); do echo "  $i: other"; done; fi
        for s in $(ls "$at"); do echo "  $s: clevis"; echo "  Keyslot: $s"; done
        echo 'Digests:'
    fi ;;
luksHeaderBackup) cp -r "$live" "$last" ;;
token) case $2 in remove) rm "$at/1" ;; export) echo token ;; import) [ "$last" = /dev/vda3 ] || exit 0; case %s in uncertain) touch "$live.uncertain"; exit 1 ;; True) exit 1 ;; esac ;; esac ;;
luksAddKey) if [ "$dev" = /dev/vda3 ]; then touch "$live/2"; else touch "$dev/2"; fi ;;
luksKillSlot) if [ "$dev" = /dev/vda3 ]; then rm "$live/$last"; else rm -f "$dev/$last"; fi ;;     # (the copy's went with its token)
open) for a; do case $a in --key-file=*) grep -Eq "^(real|k)$" "${a#*=}"; exit ;; esac; done; exit 1 ;;
*) exit 1 ;;
esac
""" % (slots, room, room, fail_import),
            "timeout": '#!/bin/sh\nshift; exec "$@"\n', "mktemp": '#!/bin/sh\nmkdir -p %s/t; echo %s/t\n' % (d, d)}
        for n, text in tools.items():
            with open(os.path.join(d, n), "w") as f:
                f.write(text)
            os.chmod(os.path.join(d, n), 0o755)
        script = (script or unlock.BIND_SCRIPT).replace("/run/kiwi-server", d + "/run").replace("/var/lib/kiwi-server", d + "/lib")
        got = subprocess.run(["bash", "-c", script], input=data, capture_output=True,
                             env=dict(os.environ, PATH=d + ":" + os.environ["PATH"]), timeout=30)
        self.at, self.slots = slots, sorted(os.listdir(slots))
        return got, util.read_text(log) if os.path.exists(log) else ""

    def test_the_header_needs_a_free_token_number_as_well_as_bytes(self):
        got, log = self.run_bind(True, room="tokens", data=b"k\n/dev/vda3\n{}\n\n\n")
        self.assertEqual(got.returncode, 4)
        self.assertNotIn("luks bind", log)
        self.assertEqual(self.slots, ["1"])

    def test_no_attempt_to_bind_a_token_that_cannot_fit(self):
        for old in (b"", b"1"):
            got, log = self.run_bind(True, data=b"k\n/dev/vda3\n" + b"x" * 15000 + b"\n" + old + b"\nprove\n")
            self.assertEqual(got.returncode, 4)
            self.assertIn(b"does not fit the LUKS header.", got.stderr)
            self.assertNotIn("luks bind", log)
            self.assertNotIn("luks unbind", log)
            self.assertEqual(self.slots, ["1"])

    def test_an_uncertain_import_never_discards_either_key(self):
        got, log = self.run_bind(True, room="swap", fail_import="uncertain")
        self.assertNotEqual(got.returncode, 0)
        self.assertNotIn("luksKillSlot", log)
        self.assertIn(b"Both key slots were kept.", got.stderr)

    def test_a_header_with_room_for_one_lets_them_change_places(self):
        """CoreOS: Ignition's binding fills the header. Such a machine could never get other Tang keys."""
        got, log = self.run_bind(True, room="swap")
        self.assertEqual((got.returncode, self.slots), (0, ["2"]), got.stderr)
        order = [log.index(x) for x in ("luksHeaderBackup", "luks pass", "--key-slot 2", "luksAddKey", "--token-replace", "luksKillSlot")]
        self.assertEqual(order, sorted(order))
        self.assertNotIn("luks unbind -f -d /dev/vda3", log)
        self.assertEqual(log.count("luks bind"), 1)     # the exact token that passed, never generated a second time
        got, log = self.run_bind(True, room="swap", fail_import=True)
        self.assertEqual((got.returncode, self.slots), (1, ["1"]), got.stderr)
        for passes, room, status in ((False, "swap", 3), (True, False, 4)):
            with self.subTest(passes=passes, room=room):
                got, log = self.run_bind(passes, room=room)
                self.assertEqual((got.returncode, self.slots), (status, ["1"]), got.stderr)
                self.assertNotIn("luks unbind -f -d /dev/vda3", log)
                self.assertIn(b"The old binding stays.", got.stderr)

    def test_the_forwarded_ring_can_answer_for_the_proof(self):
        from kiwiserver import unlock
        h = types.SimpleNamespace(name="lime", fleet=types.SimpleNamespace(resolve_path=lambda rel: "/nowhere/" + rel),
                                  cfg={"unlock": {"rings": ["home"], "via": {"home": "http://127.0.0.1:7500"}}})
        listing = """device /dev/vda3
1: sss '{"t":1,"pins":{"tang":[{"url":"http://old"}]}}'
"""
        forward = "127.0.0.1:7500:192.168.1.2:7500"
        with mock.patch.object(unlock, "_listing", return_value=listing), \
                mock.patch.object(unlock, "_forward", return_value=("home", forward)), \
                mock.patch.object(tangkeys, "lend"), mock.patch.object(tangkeys, "unlend") as close, \
                mock.patch.object(unlock.remote, "run", return_value=b"") as run:
            unlock._rebind(h, "lime", "pw", {"t": 1, "pins": {"tang": [{"url": "http://127.0.0.1:7500"}]}}, servers={})
        self.assertEqual(run.call_args.kwargs.get("options"), ["-R", forward])
        close.assert_called_once()
        # One that is off does not end the renewal: the proof says whether the others open the disk.
        h.cfg["unlock"] = {"rings": ["home", "away"], "via": {"home": "http://127.0.0.1:7500", "away": "http://127.0.0.1:7501"}}
        with mock.patch.object(unlock, "_listing", return_value=listing), mock.patch.object(unlock.util, "warn") as warn, \
                mock.patch.object(unlock, "_forward", side_effect=[util.KiwiError("the Tang server home does not answer"), ("away", forward)]), \
                mock.patch.object(tangkeys, "lend"), mock.patch.object(tangkeys, "unlend"), \
                mock.patch.object(unlock.remote, "run", return_value=b"") as run:
            unlock._rebind(h, "lime", "pw", {"t": 1, "pins": {"tang": [{"url": "http://127.0.0.1:7500"}]}}, servers={})
        self.assertEqual(run.call_args.kwargs.get("options"), ["-R", forward])
        self.assertIn("does not answer", warn.call_args.args[0])

    def test_no_old_binding_goes_even_when_proof_was_not_requested(self):
        """The controller's own Tang server and one behind a tunnel do not answer the machine during an Apply."""
        got, log = self.run_bind(False, data=b"k\n/dev/vda3\n{}\n1\n\n")
        self.assertEqual((got.returncode, self.slots), (3, ["1"]), got.stderr)
        self.assertIn("luks pass", log)

    def test_a_slot_that_only_its_emergency_key_opens_is_no_proof(self):
        """Two Tang servers required, one away while the other's emergency key was open: Clevis gave the new slot's key by that one, and the old
        binding went (the review of 2.453.0; real Clevis, 31 Dec 2026). The required part is asked alone."""
        from kiwiserver import unlock
        two = [{"url": u, "adv": {}} for u in ("http://one", "http://two")]
        emergency = unlock.tree_of(two, 2, [dict(p, adv={"now": True}) for p in two])
        ways = unlock.tree_of([dict(p, also=["http://relay"]) for p in two], 2)
        verify = {"data": b"/dev/vda3\n1\n", "script": unlock.VERIFY_SCRIPT}
        for policy, answers, proven in ((emergency, False, False), (emergency, True, True),
                                        # nothing to ask: the slot's key is the proof
                                        (unlock.tree_of(two, 2), False, True), (ways, False, True), (fake_token.ONE, False, True), (unlock.tree_of(two, 1), False, True),
                                        (base64.urlsafe_b64encode(json.dumps(fake_token.head(fake_token.ONE), separators=(" , ", " : ")).encode()).decode().rstrip("=")
                                         + "..a.b.c", False, True),
                                        # what cannot be read is none
                                        ("", True, False), ("e30..iv.ct.tag", True, False), ("not a token", True, False),
                                        # (a header that is cut short, or names no pin)
                                        (fake_token.b64({"alg": "dir", "clevis": {"pin": "tang"}})[:28] + "..a.b.c", True, False),
                                        (fake_token.b64({"clevis": {}}) + "..a.b.c", True, False),
                                        (fake_token.b64({"clevis": {"pin": "sss", "sss": {"t": 1, "jwe": []}}}) + "..a.b.c", True, False)):
            for room in (True, "swap"):
                with self.subTest(policy=policy, answers=answers, room=room):
                    got, log = self.run_bind(True, room=room, policy=policy, required=answers)
                    self.assertEqual((got.returncode, self.slots), (0, ["2"]) if proven else (3, ["1"]), got.stderr)
                    self.assertEqual(b"The old binding stays." in got.stderr, not proven)
                    self.assertEqual("clevis decrypt" in log, policy is emergency)
            with self.subTest(policy=policy, answers=answers, script="verify"):        # (what takes Boot SSH out)
                self.assertEqual(self.run_bind(True, policy=policy, required=answers, **verify)[0].stdout, b"proven 1\n" if proven else b"")

    def test_only_a_disk_that_needs_more_than_one_server_has_an_emergency_key(self):
        """The proof tells the two parts of a policy apart by that: with one server required, an emergency key beside it would pass for it."""
        from kiwiserver import unlock
        two = [{"url": u, "adv": {}} for u in ("http://one", "http://two")]
        now = [dict(p, adv={"now": True}) for p in two]
        self.assertEqual(unlock.tree_of(two, 1, now), unlock.tree_of(two, 1))
        self.assertEqual([x["t"] for x in unlock.tree_of(two, 2, now)["pins"]["sss"]], [2, 1])
        for rings, need, has in ((["a", "b"], 2, True), (["a", "b"], 1, False), (["a"], 1, False), (["a", unlock.OPERATOR], 2, False)):
            self.assertEqual(unlock.emergency(types.SimpleNamespace(cfg={"unlock": {"rings": rings, "threshold": need}})), has, (rings, need))

    def test_the_old_one_goes_only_after_the_new_one_gave_the_key(self):
        got, log = self.run_bind(passes=True)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertLess(log.index("clevis luks pass -d /dev/vda3 -s 2"), log.index("cryptsetup open --test-passphrase --key-slot 2"))
        self.assertLess(log.index("cryptsetup open"), log.index("clevis luks unbind -f -d /dev/vda3 -s 1"))
        got, log = self.run_bind(False)
        self.assertEqual(got.returncode, 3)
        self.assertNotIn("unbind -f -d /dev/vda3 -s 1", log)
        self.assertIn("unbind -f -d /dev/vda3 -s 2", log)

    def apply(self, before, room, passes=True, required=1, force=False):
        from kiwiserver import unlock
        h = types.SimpleNamespace(name="lime", target="ucore", fleet=types.SimpleNamespace(hosts={}, resolve_path=lambda rel: "/nowhere/" + rel),
                                  relay_urls={"home": ["http://second"]},
                                  cfg={"unlock": {"rings": ["home", "other"][:required], "threshold": required}})
        main = [{"url": "http://first", "adv": {}}, {"url": "http://other", "adv": {}}][:required]
        now = [dict(p, adv={"emergency": True}) for p in main] if required > 1 else None
        plain = unlock.tree_of(main, required, now)
        ran = []

        def pins(host, servers, key=None, **kw):
            first, *rest = now if key else main
            return [dict(first, also=h.relay_urls["home"])] + rest

        def run(tgt, script, data=None):
            ran.append(script)
            if script != unlock.BIND_SCRIPT:
                return b""
            got, self.log = self.run_bind(passes, room, data)
            if got.returncode:
                error = KiwiError(got.stderr.decode())
                error.status = got.returncode
                raise error
            return got.stdout
        protected = lambda tree: fake_token.b64(fake_token.head(tree))         # noqa: E731
        listing = lambda tree: "device /dev/vda3\n1: sss '%s'\ntoken %s\n" % (json.dumps(tree), json.dumps(     # noqa: E731
            {"type": "clevis", "keyslots": ["1"], "jwe": {"protected": protected(tree)}}))
        with mock.patch.object(unlock, "_listing", side_effect=[listing(before), listing(plain)]), \
                mock.patch.object(unlock, "_bound_keys", lambda s: {"1": unlock._sig(json.loads(s.split("'")[1]), keys=True)}), \
                mock.patch.object(unlock, "_coreos_key"), mock.patch.object(unlock.luks, "current_key", return_value="k"), \
                mock.patch.object(unlock, "pins", pins), mock.patch.object(unlock, "leash_script", return_value="leash"), \
                mock.patch.object(unlock, "boot_network_kargs", return_value=[]), mock.patch.object(unlock, "boot_ssh_off") as ssh, \
                mock.patch.object(unlock, "data_disks", return_value={"/data": "bound"}) as disks, mock.patch.object(unlock.remote, "run", run), \
                mock.patch.object(tangkeys, "lend"), mock.patch.object(tangkeys, "unlend") as close, \
                mock.patch.object(tangkeys, "applied_now") as applied, mock.patch.object(util, "warn") as warn:
            changed = unlock.bind(h, "lime", {}, force=force)
        close.assert_called_once()
        for script in (unlock.BOOT_NETWORK_COREOS, unlock.REMOVE_KEY_ONLY, unlock.INSTALL_LEASH, unlock.RING_TIMEOUTS_COREOS):
            self.assertIn(script, ran)
        # (its agent binds new keys only for exactly the way the disk is bound now: the one that stayed, or the one of the two that fits)
        got, = [s for s in ran if s.endswith(unlock.INSTALL_RINGS_ANSWER)]
        # (... and leaves that very binding alone: it knows it by the keys it is made with and by its token)
        on = plain if changed or room is False and required > 1 else before
        noted = lambda x: hashlib.sha256(x.encode()).hexdigest()[:32]           # noqa: E731
        way, keys, token = re.fullmatch(r"KIWI_WAY=(\w{32}) KIWI_BOUND='(?:(\w{32}) (\w{32}))?'", got.splitlines()[0]).groups()
        self.assertEqual((way, token), (unlock.way_print(on), noted(protected(plain if changed else before))))
        # (one route of two that stayed is noted as that one: its agent, which is to bind both, does not take it for them)
        trees = [unlock.tree_of(pins(h, {}), required, pins(h, {}, key="now") if now else None, route=r) for r in (None, 0, -1)]
        self.assertEqual({unlock.way_print(t): noted(unlock.tree_text(t)) for t in trees}[way], keys)
        ssh.assert_called_once()
        disks.assert_called_once()
        applied.assert_called_once()
        warn.assert_called()
        return changed

    def test_either_route_stays_if_the_second_cannot_be_added(self):
        for route in ("second", "first"):
            before = {"t": 1, "pins": {"tang": [{"url": "http://" + route}]}}
            self.assertFalse(self.apply(before, room=False))
            self.assertNotIn("luks unbind", self.log)
            self.assertEqual(self.log.count("luks bind"), 0)
            self.assertFalse(self.apply(before, room=True, passes=False))
            self.assertNotIn("unbind -f -d /dev/vda3 -s 1", self.log)

    def test_required_servers_and_rotation_that_fit_nowhere_leave_the_old_binding(self):
        for url, required, force in (("first", 2, False), ("removed", 1, False), ("first", 1, True)):
            with self.subTest(url=url, required=required, force=force), self.assertRaisesRegex(KiwiError, "does not fit the LUKS header"):
                self.apply({"t": 1, "pins": {"tang": [{"url": "http://" + url}]}}, False, required=required, force=force)
            self.assertEqual(self.slots, ["1"])
            self.assertNotIn("luks unbind -f -d /dev/vda3", self.log)


class TestWhenATangServerOpened(unittest.TestCase):
    """The outside review of 25 Dec 2026 (7.3): bootopen.TANG read only `POST /rec/... => 200` on one line, and tangd's
    lines are cut by jose's errors and by other requests: such an answer was lost, and the machine counted as opened by
    its TPM."""

    def test_an_answer_on_a_line_of_its_own_counts(self):
        import re
        from kiwiserver import bootopen
        awk = re.search(r"awk '([^']*)'", bootopen.TANG).group(1)
        log = ("2026-12-25T10:00:01Z <unknown> GET /adv => 200 (../src/tangd.c:101)\n"
               "2026-12-25T10:00:02Z <unknown> POST /rec/abc<unknown> POST /rec/defCannot load JSON file (/db/.def.jwk); skipping\n"
               "2026-12-25T10:00:02Z  => 404 (../src/tangd.c:157)\n"
               "2026-12-25T10:00:03Z  => 200 (../src/tangd.c:185)\n"
               "2026-12-25T10:00:09Z <unknown> POST /rec/ghi => 200 (../src/tangd.c:185)\n")
        got = subprocess.run(["awk", awk], input=log, capture_output=True, text=True, timeout=10).stdout.split()
        self.assertEqual(got, ["2026-12-25T10:00:03Z", "2026-12-25T10:00:09Z"])


if __name__ == "__main__":
    unittest.main()
