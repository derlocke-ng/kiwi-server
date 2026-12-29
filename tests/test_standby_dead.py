"""An app started on its warm standby while its machine does not answer (`kiwi-server switchover --gone`, backlog 291), and
that it never runs twice (partstandby.py, "Never twice"): the gate on the machine it left, run here with stand-ins for
systemctl and ssh, in every order the two machines and the control node can come back in; what the command asks and
refuses; what the control node answers a machine that is back; what each place shows."""
import contextlib
import fcntl
import io
import json
import os
import re
import subprocess
import sys
import time
import types
import unittest
from unittest import mock

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)

from kiwiserver import (auditwords, careful, cli, config, control as controlmod, facts, fleetstate, machineagent as agent, may,  # noqa: E402
                        partmove, partstandby as ps, remote, ui, unitsh, util)
from kiwiserver.util import KiwiError  # noqa: E402
import test_kiwiserver as tk  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

KEY = "a-machine-key-of-the-test"


def commands(folder, **bodies):
    os.makedirs(folder, exist_ok=True)
    for name, body in bodies.items():
        write(os.path.join(folder, name), "#!/bin/bash\n" + body + "\n")
        os.chmod(os.path.join(folder, name), 0o755)


class Machine:
    """A machine's part of it, in a folder of its own: its gate as an apply sets it, a boot, what systemd would start."""

    def __init__(self, tmp):
        self.t = tmp
        self.bin, self.run_dir, self.units = (os.path.join(tmp, n) for n in ("bin", "run", "units"))
        for d in (self.run_dir, self.units, os.path.join(tmp, "standby", "state"), os.path.join(tmp, "profile.d"), os.path.join(tmp, "sbin")):
            os.makedirs(d, exist_ok=True)
        # (active: what `systemctl is-active` says until it is stopped; hangs: it does not stop. busctl: what systemd has of the drop-ins)
        commands(self.bin, logger="exit 0", podman="exit 1",
                 systemctl='echo "$*" >> %s/said\ncase $1 in is-active) cat %s/active 2>/dev/null ;; stop) [ -e %s/hangs ] || rm -f %s/active ;; esac' % (
                     (tmp,) * 4),
                 busctl='if [ "$1" = call ]; then echo "o \\"/unit/${@: -1}\\""; exit; fi\n'
                        'sed -n \'s|^ConditionPathExists=\\(.*\\)|a(sbbsi) 1 "ConditionPathExists" false false "\\1" 0|p\' "%s/${3##*/}.d/"*.conf 2>/dev/null' % self.units)
        self.env = {"PATH": self.bin + ":/usr/bin:/bin", "KIWI_STANDBY_DIR": tmp + "/standby", "KIWI_GATE_RUN": self.run_dir,
                    "KIWI_GATE_STOPS": "0", "KIWI_SYSTEMD_DIR": self.units, "KIWI_PROFILE_DIR": tmp + "/profile.d"}

    def here(self, text):
        return (text.replace("/etc/kiwi-server/standby", self.t + "/standby").replace("/usr/local/sbin/kiwi-standby", self.t + "/sbin/kiwi-standby")
                .replace(ps.MAY, self.run_dir + "/may").replace("/run/kiwi-server", self.run_dir).replace("/run/kiwi-standby.lock", self.t + "/lock")
                .replace("/etc/systemd/system", self.units))

    def sh(self, text, *argv, **env):
        return subprocess.run(["bash", "-c", self.here(text), "sh", *argv], env=dict(self.env, **env), capture_output=True, text=True)

    def apply(self, parts, free=(), runtime="podman"):
        """Its apply: `parts` {app: (standby, units)} with a warm standby, `free`: every app it runs without one."""
        conf = ps.gate_conf(parts, runtime)
        r = self.sh(ps._gate(ps.SET_GATE if parts else ps.CLEAR_GATE, conf if parts else "", list(free)))
        assert r.returncode == 0 and "could not be set" not in r.stderr, r.stderr
        return r.stdout.split()

    def boot(self):
        """/run is empty, and what it said before is forgotten."""
        subprocess.run(["rm", "-rf", self.run_dir])
        os.makedirs(self.run_dir)
        self.said()

    def starts(self, unit):
        """Would systemd start this unit now: every condition of its drop-ins holds."""
        d = os.path.join(self.units, unit + ".service.d")
        text = "".join(util.read_text(os.path.join(d, f)) for f in os.listdir(d)) if os.path.isdir(d) else ""
        return all(os.path.exists(p) for p in re.findall(r"^ConditionPathExists=(.+)$", text, re.M))

    def gate(self, *argv):
        r = subprocess.run([self.t + "/sbin/kiwi-standby", *argv], env=self.env, capture_output=True, text=True)
        return r.returncode, r.stdout.strip()

    def said(self):
        p = os.path.join(self.t, "said")
        out = util.read_text(p).splitlines() if os.path.exists(p) else []
        if out:
            os.remove(p)
        return [x for x in out if not x.startswith("is-active")]


VAULT = {"vault": ("medlar", ["kn-vault", "kn-vault-db"])}


class TestGate(Base):
    def setUp(self):
        super().setUp()
        self.m = Machine(self.tmp)

    def test_with_nobody_reachable_it_waits_and_with_a_word_it_starts(self):
        self.assertEqual(self.m.apply(VAULT, ["git"]), ["kiwi-gate", "vault"])
        self.assertTrue(self.m.starts("kn-vault"))                      # it runs there now: the apply interrupts nothing
        self.assertNotIn("stop", " ".join(self.m.said()))
        self.m.boot()
        self.assertFalse(self.m.starts("kn-vault") or self.m.starts("kn-vault-db"))
        self.assertTrue(self.m.starts("kn-git"))                         # (an app without a standby waits for nobody)
        self.assertEqual(self.m.gate("lines"), (0, "vault closed medlar kn-vault kn-vault-db"))
        self.assertIn("vault waits: neither medlar", self.m.gate()[1])
        self.assertEqual(self.m.gate("open", "vault", "said by medlar")[0], 0)
        self.assertTrue(self.m.starts("kn-vault"))
        self.assertEqual(self.m.said(), ["start --no-block kn-vault.service kn-vault-db.service"])
        self.m.gate("open", "vault", "said by the control node")          # both say it, each minute: started once
        self.assertEqual(self.m.said(), [])

    def test_a_restart_between_the_stop_and_its_apply_does_not_start_it(self):
        """An ordinary switchover stops the app here, starts it on the standby and applies this machine last. Restarted in
        between, it started the app again: its units are enabled."""
        self.m.apply(VAULT)
        self.m.boot()                                                    # after the stop, before its apply; the apps role as before
        self.assertFalse(self.m.starts("kn-vault"))
        self.m.gate("close", "vault", "said by medlar")
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(self.m.apply({}, ["git"]), [])                  # its apply: the app is not among its own any more
        self.assertNotIn("start --no-block kn-vault.service", self.m.said())

    def test_without_its_standby_it_waits_for_nobody(self):
        self.m.apply(VAULT)
        self.m.boot()
        self.assertFalse(self.m.starts("kn-vault"))
        self.m.apply({}, ["vault", "git"])                               # the standby is taken away while the app waits: it starts
        self.assertIn("start --no-block kn-vault-db.service kn-vault.service", self.m.said())
        self.m.boot()
        self.assertTrue(self.m.starts("kn-vault") and self.m.starts("kn-vault-db"))
        self.assertEqual((os.listdir(self.m.units), os.listdir(self.tmp + "/profile.d"), os.listdir(self.tmp + "/sbin")), ([], [], []))

    def test_a_person_starts_it_without_any_network(self):
        self.m.apply(VAULT)
        self.m.boot()
        rc, said = self.m.gate("start", "vault")
        self.assertEqual(rc, 1)
        self.assertIn("Was it started on medlar while this machine was away? Then it would run twice", said)
        self.assertIn("sudo kiwi-standby start vault --anyway", said)
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(self.m.gate("start", "kn-vault", "--anyway"), (0, "vault starts"))       # (by its container's name, too)
        self.assertTrue(self.m.starts("kn-vault"))
        self.assertEqual(self.m.gate("start", "nothing", "--anyway")[0], 1)
        # who logs in on the machine is told, also when it reaches nobody
        login = util.read_text(self.tmp + "/profile.d/kiwi-standby.sh")
        self.assertIn("sudo kiwi-standby start vault", login)
        self.m.boot()
        out = subprocess.run(["bash", "-i", "-c", login], capture_output=True, text=True).stdout
        self.assertEqual(out.strip(), "vault waits: neither medlar, its warm standby, nor the control node answers. "
                                      "More: sudo kiwi-standby start vault")

    def test_what_a_person_stopped_stays_stopped(self):
        self.m.apply(VAULT)
        self.m.boot()
        write(self.m.run_dir + "/stopped/kn-vault", "")
        self.m.gate("open", "vault", "x")
        self.assertEqual(self.m.said(), ["start --no-block kn-vault-db.service"])

    def test_no_stops_it_where_it_ran_on(self):
        self.m.apply(VAULT)
        write(self.tmp + "/active", "active\n")
        self.assertEqual(self.m.gate("close", "vault", "said by medlar")[0], 0)
        self.assertEqual([x for x in self.m.said() if x.startswith("stop")],
                         ["stop --no-block kn-vault.service", "stop --no-block kn-vault-db.service"])
        self.assertFalse(self.m.starts("kn-vault"))

    def test_no_has_done_its_work_when_nothing_of_it_runs_any_more(self):
        """The stop was only queued, and counted as done: the standby never said it again (a review, 25 Dec 2026)."""
        self.m.apply(VAULT)
        write(self.tmp + "/active", "active\n")
        write(self.tmp + "/hangs", "")
        self.assertEqual(self.m.gate("close", "vault", "said by medlar", "77")[0], 1)
        self.assertEqual(self.m.gate("lines")[1], "vault open medlar kn-vault kn-vault-db")             # (the control node goes on, too)
        self.assertIn("vault stops here: it runs on medlar now", self.m.gate()[1])
        self.assertFalse(self.m.starts("kn-vault"))
        write(self.tmp + "/active", "deactivating\n")
        self.assertEqual(self.m.gate("close", "vault", "said by medlar", "77")[0], 1)
        # its own take of the app is over, also while a copy of another app runs here
        taken = self.tmp + "/standby/state/vault.taken"
        write(taken, "medlar.home 1 kn-vault\n")
        with open(self.tmp + "/lock", "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            commands(self.m.bin, systemctl='echo "$*" >> %s/said; [ "$*" != "stop kiwi-standby.timer kiwi-standby.service" ] || kill $(cat %s/copy)' % ((self.tmp,) * 2))
            holder = subprocess.Popen(["sleep", "60"], pass_fds=[fh.fileno()])
            write(self.tmp + "/copy", str(holder.pid))
        self.m.said()
        self.assertEqual((self.m.gate("close", "vault", "said by medlar", "77")[0], os.path.exists(taken)), (0, False))
        self.assertEqual(self.m.said(), ["stop kiwi-standby.timer kiwi-standby.service", "start kiwi-standby.timer"])
        holder.wait()
        commands(self.m.bin, systemctl='echo "$*" >> %s/said; [ "$1" != is-active ] || cat %s/active' % ((self.tmp,) * 2))
        write(self.tmp + "/active", "failed\n")                          # (its service gave up, and the container is still there)
        commands(self.m.bin, podman="echo running")
        self.assertEqual(self.m.gate("close", "vault", "said by medlar", "77")[0], 1)
        commands(self.m.bin, podman="echo exited")
        self.assertEqual(self.m.gate("close", "vault", "said by medlar", "77")[0], 0)
        self.assertEqual(self.m.gate("lines")[1], "vault closed medlar kn-vault kn-vault-db")

    def test_it_knows_itself_that_it_went_to_its_standby(self):
        """An apply from an older copy of the network, with the app on the machine it left: its permission came with it (a review)."""
        went = self.tmp + "/standby/state/vault.went"
        self.m.apply(VAULT)
        self.m.gate("close", "vault", "said by medlar", "77")
        self.assertEqual(util.read_text(went), "medlar 77 kn-vault kn-vault-db\n")
        self.m.apply({}, ["git"])                                        # it became the standby
        self.m.apply(VAULT)                                              # the old copy
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(self.m.gate("open", "vault", "said by the control node")[0], 1)
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(self.m.gate("may", "vault", "said by medlar")[0], 0)        # medlar gave it back (partstandby.UNSEAL)
        self.assertEqual((self.m.starts("kn-vault"), os.path.exists(went)), (True, False))
        self.m.gate("close", "vault", "said by medlar", "78")
        self.assertEqual(self.m.gate("start", "vault", "--anyway")[0], 0)            # and a person decides
        self.assertEqual((self.m.starts("kn-vault"), os.path.exists(went)), (True, False))

    def test_its_standbys_word_starts_nothing_that_went_to_another_machine(self):
        """Moved to lychee while quince and medlar were both away: medlar still keeps it ready, and says every minute that it may run
        here. It took the record of the control node away, and the app ran here and on lychee (a review, 25 Dec 2026)."""
        self.m.apply(VAULT)
        self.m.boot()
        self.assertEqual(self.m.gate("close", "vault", "said by the control node", "77", "lychee")[0], 0)
        self.assertEqual(self.m.gate("may", "vault", "said by medlar, its warm standby")[0], 1)
        self.assertEqual(self.m.gate("open", "vault", "said by the control node")[0], 1)
        self.assertEqual((self.m.starts("kn-vault"), util.read_text(self.tmp + "/standby/state/vault.went").split()[0]), (False, "lychee"))
        self.m.gate("close", "vault", "said by the control node", "", "lychee")
        self.assertEqual(util.read_text(self.tmp + "/standby/state/vault.went").split()[:2], ["lychee", "77"])      # (said again: since when stays)
        self.assertEqual(self.m.gate("start", "vault", "--anyway")[0], 0)            # a person decides
        self.assertTrue(self.m.starts("kn-vault"))
        # it went to medlar and on from there: the last place counts
        self.m.gate("close", "vault", "said by medlar", "78")
        self.m.gate("close", "vault", "said by the control node", "", "lychee")
        self.assertEqual(self.m.gate("may", "vault", "said by medlar")[0], 1)

    def test_a_power_cut_while_the_gate_is_set_leaves_no_app_that_waits_unseen(self):
        """The power went when the containers had their condition and gate.conf did not name the app yet: it stayed down at every
        boot, no report said so, and neither a word nor a person could start it (a review)."""
        write(self.tmp + "/bin/systemctl", '#!/bin/bash\n[ "$1" != daemon-reload ] || kill -9 $PPID\n')
        self.m.sh(ps._gate(ps.SET_GATE, ps.gate_conf(VAULT, "podman"), []))
        self.assertTrue(os.path.exists(os.path.join(self.m.units, "kn-vault.service.d", ps.DROPIN)))
        commands(self.m.bin, systemctl="[ $1 != is-active ] || exit 3")
        self.m.boot()
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(self.m.gate("lines"), (0, "vault closed medlar kn-vault kn-vault-db"))
        self.assertEqual(self.m.gate("may", "vault", "said by medlar")[0], 0)
        self.assertTrue(self.m.starts("kn-vault"))
        # taken away again, and the power goes in the middle of that: named as long as one waits
        write(self.tmp + "/bin/systemctl", '#!/bin/bash\n[ "$1" != daemon-reload ] || kill -9 $PPID\n')
        self.m.sh(ps._gate(ps.CLEAR_GATE, "", ["vault"]))
        self.assertIn("vault", util.read_text(self.tmp + "/standby/gate.conf"))

    def test_a_container_that_waits_without_its_line_is_said_and_can_be_started(self):
        self.m.apply(VAULT)
        os.remove(self.tmp + "/standby/gate.conf")
        self.m.boot()
        self.assertEqual(sorted(self.m.gate("lines")[1].split()), sorted("vault closed medlar kn-vault kn-vault-db".split()))
        self.assertEqual(self.m.gate("start", "vault", "--anyway")[0], 0)
        self.assertTrue(self.m.starts("kn-vault"))
        self.m.boot()
        self.m.apply({}, ["vault"])                                      # an apply without a standby finds it too
        self.assertTrue(self.m.starts("kn-vault"))

    def test_an_app_waits_after_a_boot_only_where_systemd_says_so(self):
        """One of its units could not be changed, and the app passed for one that waits: started on its standby, it ran twice
        after the next boot (a review, 25 Dec 2026)."""
        for n, broken in enumerate(("mkdir=1", "reload=1", "")):
            with self.subTest(broken=broken):
                m = Machine(os.path.join(self.tmp, str(n)))
                if broken == "mkdir=1":
                    write(m.units + "/kn-vault-db.service.d", "a file in its way\n")
                elif broken:
                    commands(m.bin, busctl='[ "$1" != call ] || echo "o \\"/unit/${@: -1}\\""')          # (it did not read them)
                r = m.sh(ps._gate(ps.SET_GATE, ps.gate_conf(VAULT, "podman"), []))
                self.assertEqual(r.stdout.split(), {"mkdir=1": ["kiwi-ungated", "vault", "kn-vault-db"], "reload=1": ["kiwi-ungated", "vault", "kn-vault", "kn-vault-db"],
                                                    "": ["kiwi-gate", "vault"]}[broken], r.stderr)
        # nor when its script or its list could not be written
        for what in ("sbin/kiwi-standby", "standby/gate.conf"):
            m = Machine(os.path.join(self.tmp, what.replace("/", "-")))
            os.makedirs(os.path.join(m.t, what + ".new"))
            r = m.sh(ps._gate(ps.SET_GATE, ps.gate_conf(VAULT, "podman"), []))
            self.assertEqual((r.stdout, "its gate could not be set" in r.stderr), ("", True), r.stderr)

    def test_docker_has_no_gate(self):
        """Its containers start at every boot before anybody is asked: no app of such a machine is started elsewhere."""
        self.assertEqual(self.m.apply(VAULT, runtime="docker"), [])                       # not among those that ask
        self.m.boot()
        self.assertEqual((self.m.gate("lines")[1], os.listdir(self.m.units)), ("vault open medlar kn-vault kn-vault-db", []))

    def test_an_apply_while_it_waits_leaves_it_waiting(self):
        self.m.apply(VAULT)
        self.m.boot()
        self.m.apply(VAULT)
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual([x for x in self.m.said() if "start" in x], [])


class TestTheStandbysWord(Base):
    def setUp(self):
        super().setUp()
        self.m = Machine(self.tmp)

    def test_its_key_says_three_words_for_its_own_apps_only(self):
        self.m.apply(VAULT)
        self.m.boot()
        write(self.tmp + "/standby/send.conf", "runtime podman\n")

        def ask(cmd, *who):
            return self.m.sh(ps.SEND, *who, SSH_ORIGINAL_COMMAND=cmd).returncode
        self.assertEqual(ask("here", "medlar"), 0)
        self.assertNotEqual(ask("may vault", "lychee"), 0)               # another machine's key
        self.assertNotEqual(ask("may vault"), 0)
        self.assertNotEqual(ask("may git", "medlar"), 0)                 # an app it does not keep ready
        for bad in ("may vault; id", "may vault x", "no vault 1 2", "no vault $(id)", "start vault", "open vault", "may ../vault", "no"):
            self.assertNotEqual(ask(bad, "medlar"), 0, bad)
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(ask("may vault", "medlar"), 0)
        self.assertTrue(self.m.starts("kn-vault"))
        self.assertEqual(ask("no vault 77", "medlar"), 0)
        self.assertEqual(util.read_text(self.state("vault.went")), "medlar 77 kn-vault kn-vault-db\n")
        self.assertFalse(self.m.starts("kn-vault"))

    def test_a_time_from_the_standby_is_never_later_than_now(self):
        """`no vault 999999999999` with its key: later than anything the network knows, and every apply was refused for good (a review)."""
        self.m.apply(VAULT)
        write(self.tmp + "/standby/send.conf", "runtime podman\n")
        for at, late in ((999999999999, True), (int(time.time()) + 200, False)):
            self.m.sh(ps.SEND, "medlar", SSH_ORIGINAL_COMMAND="no vault %d" % at)
            got = int(util.read_text(self.state("vault.went")).split()[1])
            self.assertFalse(self.m.starts("kn-vault"))
            self.assertLess(abs(got - (time.time() if late else at)), 60)

    def leaves(self, *argv):
        write(self.tmp + "/sbin/kiwi-standby-pull", self.m.here(ps.PULL).replace("flock -w 180 9", "flock -w 0.1 9"))
        os.chmod(self.tmp + "/sbin/kiwi-standby-pull", 0o755)
        return self.m.sh(ps.leave_script(*argv)).stdout

    def test_an_app_that_went_elsewhere_has_no_word_and_no_copy_any_more(self):
        self.assertEqual(self.m.sh(ps.leave_script("vault", "quince.home")).stdout, "kiwi-gone\n")        # (nothing is fetched here at all)
        os.makedirs(self.tmp + "/v.kiwi-next")
        rest = "git quince.home /srv/g %s/g bulk\nvault lime.home /srv/v %s/w bulk\n" % (self.tmp, self.tmp)
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v frozen\n" % self.tmp + rest)
        self.assertEqual(self.leaves("vault", "quince.home"), "kiwi-gone\n")
        self.assertEqual((util.read_text(self.tmp + "/standby/pull.conf"), os.path.exists(self.tmp + "/v.kiwi-next")), (rest, False))
        self.assertIn("start kiwi-standby.timer", self.m.said())                 # (the others go on)
        self.assertEqual(self.leaves("vault", "quince.home"), "kiwi-gone\n")     # (nothing of it here: as good)
        with open(self.tmp + "/lock", "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            said = self.leaves("vault", "lime.home")
        self.assertEqual((said, util.read_text(self.tmp + "/standby/pull.conf")), ("kiwi-no another copy still runs\n", rest))
        self.assertEqual(self.m.said(), ["stop kiwi-standby.timer kiwi-standby.service", "start kiwi-standby.timer"])

    def test_after_its_own_boot_it_asks_first_and_speaks_when_the_control_node_was_heard(self):
        """Both come back at once, and the app went to a third machine meanwhile: the standby did not know that yet, and its word started
        the app a second time (a review). The Tang hosts have the same rule."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v bulk\n" % self.tmp)
        words, copied = self.pull(KIWI_STANDBY_EARLY="99999999999")
        self.assertEqual((words, len(copied)), (["here"], 1))             # (the copy waits for nothing)
        write(self.m.run_dir + "/heard", "")
        self.assertEqual(self.pull(KIWI_STANDBY_EARLY="99999999999")[0], ["may vault"])
        os.remove(self.m.run_dir + "/heard")
        self.assertEqual(self.pull(KIWI_STANDBY_EARLY="0")[0], ["may vault"])    # no control node: a minute and a half, then its own word

    def test_files_that_came_in_part_are_marked_until_all_of_it_came(self):
        """The machine died while its files were copied: the replica counts, and a start with it says so."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v frozen\nvault quince.home /srv/w %s/w bulk\ngit quince.home /srv/g %s/g bulk\n" % (
            (self.tmp,) * 3))
        look = lambda part="vault": ps.looked(self.m.sh(ps.LOOK % {"dir": ps.DIR, "part": part}).stdout)            # noqa: E731
        self.pull()
        self.assertEqual((look()["files"], look()["newer"]), (None, False))
        whole = look()["ok"]
        self.pull(RC="12")
        self.assertLess(time.time() - look()["files"], 60)
        self.assertEqual((look()["newer"], look("git")["newer"], look()["ok"], look()["half"]), (True, False, whole, None))
        at = look()["files"]
        self.pull(ssh="exit 255", RC="255")                                 # it is away: nothing was copied
        self.assertEqual(look()["files"], at)
        self.pull()
        self.assertEqual((look()["files"], look("git")["files"]), (None, None))

    def test_files_go_when_all_that_is_new_has_come(self):
        """A file that was moved on the other machine was deleted here before it came to its new place: cut off in between, no
        machine had it (a review). A database beside it is a copy of its own, and needs none of that."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/w %s/w bulk\nvault quince.home /srv/v %s/v frozen\n" % (self.tmp, self.tmp))
        commands(self.m.bin, ssh="exit 0", rsync='echo "$*" >> %s/copied' % self.tmp)
        self.m.sh(ps.PULL)
        files, *database = util.read_text(self.tmp + "/copied").splitlines()
        self.assertIn("/srv/w/", files)
        self.assertIn("--delete-delay", files)
        self.assertTrue(database and not [x for x in database if "--delete-delay" in x])

    def test_the_power_goes_between_the_two_steps_of_an_exchange(self):
        """Without `mv --exchange` the folder is away for a moment. The app was started on a folder that was not there (a review)."""
        v = self.tmp + "/v"
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s frozen\n" % v)
        write(self.state("vault.ok"), "%d\n" % (time.time() - 300))
        self.assertEqual(self.seal(), "kiwi-no its replica of vault is not whole: %s is not there" % v)
        write(v + ".kiwi-old/data", "of before")
        os.makedirs(v + ".kiwi-next")
        self.assertEqual(self.seal(), "kiwi-taken")
        self.assertEqual(util.read_text(v + "/data"), "of before")
        # and the next copy puts it back at once, also while the one after a long pause waits
        self.m.sh(ps.unseal_script("vault", "one"))
        os.rename(v, v + ".kiwi-old")
        write(self.state("vault.next"), "%d\n" % (time.time() + 3000))
        self.pull()
        self.assertEqual(util.read_text(v + "/data"), "of before")

    def test_two_databases_of_one_app_are_marked_while_they_take_their_place(self):
        """One after the other: the power went in between, and two times passed for one (a review)."""
        for n in ("v", "w"):
            write("%s/%s/data" % (self.tmp, n), "of before")
        write(self.tmp + "/standby/pull.conf", "".join("vault quince.home /srv/%s %s/%s frozen\n" % (n, self.tmp, n) for n in ("v", "w")))
        write(self.state("vault.ok"), "%d\n" % (time.time() - 300))
        commands(self.m.bin, mv='case "$*" in *w.kiwi-next*) exit 1 ;; esac\nexec /usr/bin/mv "$@"')
        commands(self.m.bin, ssh="exit 0", rsync="exit 0")
        self.m.sh(ps.PULL)
        self.assertTrue(os.path.exists(self.state("vault.half")))
        self.assertEqual(self.seal(), "kiwi-no its replica of vault is broken: it was cut off while the database was copied")
        os.remove(self.m.bin + "/mv")
        self.pull()
        self.assertFalse(os.path.exists(self.state("vault.half")))

    def test_a_clock_that_is_set_forward_makes_no_silence(self):
        """A board without a clock of its own: it said "it may run there", then its time was set, and the moment looked like hours."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s bulk\n" % self.tmp)
        write(self.state("vault.ok"), "5\n")
        up, boot = int(float(util.read_text("/proc/uptime").split()[0])), util.read_text("/proc/sys/kernel/random/boot_id").strip()
        write(self.state("vault.seen"), "%d %d %s\n" % (time.time() - 9000, up - 20, boot))
        self.assertEqual(self.seal(), "kiwi-no quince.home answers again")
        write(self.state("vault.seen"), "%d %d %s\n" % (time.time() - 9000, up - 20, "another-boot"))      # (its uptime says nothing then)
        self.assertEqual(self.seal(), "kiwi-taken")

    def test_what_stands_there_from_an_earlier_start_is_no_take(self):
        """The app ran here once and went back to quince, and medlar was not applied since: its mark said "taken", and none of the
        questions was asked (a review)."""
        write(self.state("vault.taken"), "quince.home 1000 kn-vault\n")
        write(self.state("vault.run"), "old\n")
        self.assertEqual(self.seal(after=2000), "kiwi-no it still holds vault from an earlier start, of quince.home: apply it first")
        self.assertFalse(os.path.exists(self.state("vault.tell")))
        self.assertEqual(self.seal(after=1000), "kiwi-taken")                    # (the same take goes on)
        write(self.state("vault.taken"), "lime.home 3000 kn-vault\n")
        self.assertIn("kiwi-no it still holds vault", self.seal(after=2000, run="two"))

    def pull(self, ssh="exit 0", **env):
        commands(self.m.bin, ssh='echo "$*" | sed "s/.*root@[^ ]* //" >> %s/words\n%s' % (self.tmp, ssh), rsync='echo "${@: -1}" >> %s/copied\nsleep ${TAKES:-0}\nexit ${RC:-0}' % self.tmp)
        r = self.m.sh(ps.PULL, **dict({"KIWI_STANDBY_EARLY": "0"}, **env))
        self.assertEqual(r.returncode, 0, r.stderr)
        out = [util.read_text(self.tmp + "/" + n).splitlines() if os.path.exists(self.tmp + "/" + n) else [] for n in ("words", "copied")]
        for n in ("words", "copied"):
            with contextlib.suppress(OSError):
                os.remove(self.tmp + "/" + n)
        return out

    def state(self, name):
        return os.path.join(self.tmp, "standby", "state", name)

    def test_the_minute_says_that_it_may_run_until_it_was_taken(self):
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v bulk\nvault quince.home /srv/w %s/w bulk\n" % (self.tmp, self.tmp))
        words, copied = self.pull()
        self.assertEqual((words, len(copied)), (["may vault"], 2))        # (once for the app, not for each folder)
        self.assertLess(time.time() - int(util.read_text(self.state("vault.seen")).split()[0]), 60)
        os.remove(self.state("vault.seen"))
        self.pull(ssh="exit 255", RC="255")
        self.assertFalse(os.path.exists(self.state("vault.seen")))         # it did not answer
        # taken: never again, nothing is fetched over the app, and the machine hears it until it has heard it
        write(self.state("vault.taken"), "quince.home 1 kn-vault\n")
        write(self.state("vault.tell"), "quince.home\n")
        self.assertEqual(self.pull(ssh="exit 255"), [["no vault 1"], []])
        self.assertEqual(self.pull(), [["no vault 1"], []])
        self.assertEqual(self.pull(), [[], []])
        self.assertTrue(os.path.exists(self.state("vault.taken")))

    def test_the_word_goes_on_while_a_big_one_is_copied(self):
        """The timer starts no second run while one goes on: a machine that came back waited for its word until another
        machine's big database was here (25 Dec 2026)."""
        write(self.tmp + "/standby/pull.conf", "cloud lime.home /srv/c %s/c bulk\nvault quince.home /srv/v %s/v bulk\n" % (self.tmp, self.tmp))
        words = self.pull(TAKES="1.2", KIWI_STANDBY_WORDS="0.3")[0]
        self.assertGreaterEqual(words.count("may vault"), 3, words)
        self.assertEqual(self.pull()[0], ["may cloud", "may vault"])             # (and nothing of it is left: the next one has the lock)

    def test_a_word_on_its_way_at_the_end_ends_with_the_run(self):
        """The copies were done while a word was on its way: the run ends with that word said, and nothing of it holds the
        lock or says a word after the run. Killed in the middle, the word's ssh went on alone: in CI on 26 Dec 2026 the next
        run found one 'may cloud' more (test_the_word_goes_on_while_a_big_one_is_copied)."""
        write(self.tmp + "/standby/pull.conf", "cloud lime.home /srv/c %s/c bulk\nvault quince.home /srv/v %s/v bulk\n" % (self.tmp, self.tmp))
        words = self.pull(ssh="sleep 0.4", TAKES="0.5", KIWI_STANDBY_WORDS="0")[0]       # (a word all the time: one is on its way at the end)
        with open(self.tmp + "/lock", "a") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.fail("a word of the run still holds the lock after it; words said: %s" % words)

    def test_a_take_that_a_power_cut_broke_off_stops_nothing(self):
        """The power went between the two files of the take: the machine that runs the app is not told to stop it."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v bulk\n" % self.tmp)
        write(self.state("vault.tell"), "quince.home\n")
        self.assertEqual(self.pull()[0], ["may vault"])

    def test_a_database_in_place_is_marked_while_it_is_half_a_copy(self):
        """A folder that is a disk of its own has no room for a second copy beside it: written in place."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v frozen\n" % self.tmp)
        commands(self.m.bin, mountpoint="exit 0")
        self.assertEqual(len(self.pull()[1]), 1)
        self.assertFalse(os.path.exists(self.state("vault.half")))
        self.pull(ssh="exit 255", RC="255")                              # silent already: nothing is touched, the copy stays whole
        self.assertFalse(os.path.exists(self.state("vault.half")))
        self.assertEqual(self.pull(ssh="exit 255")[1], [])
        self.pull(RC="12")                                               # it went in the middle
        self.assertTrue(os.path.exists(self.state("vault.half")))
        self.pull()
        self.assertFalse(os.path.exists(self.state("vault.half")))

    def seal(self, ssh="exit 255", run="one", **more):
        commands(self.m.bin, ssh=ssh)
        r = self.m.sh(ps.seal_script("vault", "quince.home", ["kn-vault"], run, **more))
        self.assertEqual(r.returncode, 0, r.stderr)
        return re.sub(r"^(kiwi-taken) [0-9]+$", r"\1", r.stdout.strip())

    def test_the_take_is_one_step_under_the_lock_of_the_copies(self):
        conf = "vault quince.home /srv/v %s bulk\ngit quince.home /srv/g /srv/g bulk\n" % self.tmp
        write(self.tmp + "/standby/pull.conf", conf)
        write(self.state("vault.ok"), "%d\n" % (time.time() - 300))
        write(self.state("vault.seen"), "%d\n" % (time.time() - 60))
        self.assertEqual(self.seal(), "kiwi-no quince.home answers again")     # it had its word a minute ago: it may run
        write(self.state("vault.seen"), "%d\n" % (time.time() - 600))
        self.assertEqual(self.seal(ssh="exit 0"), "kiwi-no quince.home answers again")
        self.assertEqual((util.read_text(self.tmp + "/standby/pull.conf"), os.path.exists(self.state("vault.taken"))), (conf, False))
        self.assertEqual(self.seal(), "kiwi-taken")
        self.assertEqual(util.read_text(self.tmp + "/standby/pull.conf"), "git quince.home /srv/g /srv/g bulk\n")
        self.assertRegex(util.read_text(self.state("vault.taken")), r"^quince\.home \d+ kn-vault\n$")
        self.assertEqual(self.seal(ssh="exit 0"), "kiwi-taken")               # again, after it was cut off: it stays taken
        got = ps.looked(self.m.sh(ps.look_script("vault", [], 22)).stdout)
        self.assertTrue(got["taken"] and got["ok"] and got["now"])
        # nothing was started after all: as before
        self.m.sh(ps.unseal_script("vault", "one"))
        self.assertEqual(sorted(util.read_text(self.tmp + "/standby/pull.conf").splitlines()), sorted(conf.splitlines()))
        self.assertEqual([n for n in os.listdir(self.tmp + "/standby/state") if n.startswith("vault")].count("vault.ok"), 1)
        self.assertFalse(os.path.exists(self.state("vault.taken")) or os.path.exists(self.state("vault.tell")))
        self.assertIn("keeps no copy", self.m.sh(ps.seal_script("cloud", "quince.home", [], "one")).stdout)

    def test_the_same_start_given_twice_at_once(self):
        """The second one waited for the lock, was told no, and its way back undid the first one's take: the old machine was told
        again that it may run the app, and its data was fetched over the one that ran here (the drill, 25 Dec 2026)."""
        conf, taken = "vault quince.home /srv/v %s bulk\n" % self.tmp, self.state("vault.taken")
        write(self.tmp + "/standby/pull.conf", conf)
        write(self.state("vault.ok"), "%d\n" % (time.time() - 300))
        self.assertEqual(self.seal(run="one"), "kiwi-taken")
        self.assertEqual(self.m.sh(ps.unseal_script("vault", "two")).stdout.strip(), "kiwi-left")         # (not its own)
        self.assertTrue(os.path.exists(taken))
        self.assertEqual(self.seal(run="two"), "kiwi-taken")            # the same start again, after the first one was cut off
        self.assertEqual(self.m.sh(ps.unseal_script("vault", "one")).stdout.strip(), "kiwi-left")         # (the second one builds on it)
        self.assertEqual((os.path.exists(taken), util.read_text(self.tmp + "/standby/pull.conf")), (True, ""))
        os.remove(taken)

    def test_a_way_back_beside_a_second_start(self):
        """Two controllers, each with a copy of the network of its own. The first one's way back asked whose take it is, and only then
        waited for the lock: a second start was told in between that it has the app, and the take went from under it (a review,
        25 Dec 2026). Now one of them has the lock, and asks behind it."""
        conf = "vault quince.home /srv/v %s bulk\n" % self.tmp
        other = os.path.join(self.tmp, "other.sh")
        for what, script in (("back", ps.unseal_script("vault", "one")), ("start", ps.seal_script("vault", "quince.home", ["kn-vault"], "two"))):
            with self.subTest(first=what):
                for n in os.listdir(os.path.dirname(self.state("x"))):
                    os.remove(self.state(n))
                write(self.tmp + "/standby/pull.conf", conf)
                write(self.state("vault.ok"), "%d\n" % (time.time() - 300))
                self.assertEqual(self.seal(run="one"), "kiwi-taken")
                write(other, self.m.here(ps.seal_script("vault", "quince.home", ["kn-vault"], "two") if what == "back" else ps.unseal_script("vault", "one")))
                # (the other one begins when this one has asked, and has ten times the time it needs)
                asks = '[ "$(cat "$d/state/$p.run" 2>/dev/null)" = "$run" ]' if what == "back" else 'if [ -s "$d/state/$p.taken" ]; then'
                self.assertEqual(script.count(asks), 1)
                begin = "bash %s > %s.said 9>&- & /usr/bin/sleep 0.5\n" % (other, other)
                r = self.m.sh(script.replace(asks, asks[:-6] + " && { %s true; }; then" % begin if what == "start" else asks + " && { %s true; }" % begin) + "\n")
                time.sleep(0.7)
                second = util.read_text(other + ".said")
                if what == "back":      # undone, and the second one has it as its own: it asked the machine itself again
                    self.assertRegex(second, r"^kiwi-taken [0-9]+\n$")
                    self.assertEqual(util.read_text(self.state("vault.run")), "two\n")
                else:                   # the second one builds on it: no way back
                    self.assertEqual((r.stdout.split()[0], second), ("kiwi-taken", "kiwi-left\n"))
                self.assertEqual((os.path.exists(self.state("vault.taken")), util.read_text(self.tmp + "/standby/pull.conf")), (True, ""))

    def test_without_the_lock_nothing_is_taken_and_nothing_undone(self):
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s bulk\n" % self.tmp)
        write(self.state("vault.ok"), "5\n")
        real = self.m.sh

        def held(text):
            with open(self.tmp + "/lock", "w") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                return real(text.replace("flock -w 180 9", "flock -w 0.1 9")).stdout.strip()
        self.assertEqual(held(ps.seal_script("vault", "quince.home", [], "one")), "kiwi-no another copy still runs")
        self.assertFalse(os.path.exists(self.state("vault.taken")))
        self.assertEqual(self.seal(), "kiwi-taken")
        self.assertEqual(held(ps.seal_script("vault", "quince.home", [], "two")), "kiwi-no another copy still runs")
        self.assertEqual(held(ps.unseal_script("vault", "one")), "kiwi-left")
        self.assertTrue(os.path.exists(self.state("vault.taken")))

    def test_half_a_copy_is_not_taken_whatever_was_asked_before(self):
        """Asked while the copy was whole, cut off, and given again: a copy in place had begun and broken off meanwhile (a review)."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s frozen\n" % self.tmp)
        self.assertEqual(self.seal(), "kiwi-no it has no whole replica of vault yet")
        write(self.state("vault.ok"), "5\n")
        write(self.state("vault.half"), "6\n")
        for gone in (True, False):
            self.assertEqual(self.seal(gone=gone), "kiwi-no its replica of vault is broken: it was cut off while the database was copied")
        os.remove(self.state("vault.half"))
        # (the power went in the middle of the take: its time was put aside already)
        os.rename(self.state("vault.ok"), self.state("vault.was-ok"))
        self.assertEqual(self.seal(gone=False), "kiwi-taken")
        self.assertFalse(os.path.exists(self.state("vault.tell")))              # an ordinary switchover: that machine was asked itself
        self.assertEqual(self.seal(run="two"), "kiwi-taken")                    # a person's start instead, when it was cut off
        self.assertEqual(util.read_text(self.state("vault.tell")), "quince.home\n")

    def test_the_mark_of_half_a_copy_is_on_the_disk_first(self):
        """The power went right after the first bytes, and the mark was not on the disk yet (a review, 25 Dec 2026)."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v frozen\n" % self.tmp)
        order = self.tmp + "/order"
        commands(self.m.bin, mountpoint="exit 0", ssh="exit 0", rsync="echo rsync >> " + order, sync='echo "sync $*" >> %s; exit ${NOSYNC:-0}' % order)
        self.m.sh(ps.PULL)
        said = util.read_text(order).splitlines()
        self.assertEqual([x.split()[0] for x in said], ["sync", "rsync", "sync"])           # (and the copy before the mark goes)
        self.assertIn("vault.half", said[0])
        self.assertTrue(os.path.exists(self.state("vault.ok")) and not os.path.exists(self.state("vault.half")))
        os.remove(order)
        self.m.sh(ps.PULL, NOSYNC="1")
        self.assertEqual([x.split()[0] for x in util.read_text(order).splitlines()], ["sync"])      # no mark: nothing is fetched

    def test_the_replica_is_from_when_its_copying_began(self):
        """It had the time of the end: with a big folder after the database, a backup that held more passed for the older one."""
        write(self.tmp + "/standby/pull.conf", "vault quince.home /srv/v %s/v bulk\nvault quince.home /srv/w %s/w bulk\n" % (self.tmp, self.tmp))
        began = time.time()
        self.pull(TAKES="1.2")
        self.assertLessEqual(int(util.read_text(self.state("vault.ok"))), began + 0.5)
        # one that an earlier take put aside is not said beside a newer one
        write(self.state("vault.ok"), "900\n")
        write(self.state("vault.was-ok"), "500\n")
        look = lambda: ps.looked(self.m.sh(ps.LOOK % {"dir": ps.DIR, "part": "vault"}).stdout)["ok"]            # noqa: E731
        self.assertEqual(look(), 900)
        os.remove(self.state("vault.ok"))
        self.assertEqual(look(), 500)

    def install(self, conf):
        commands(self.m.bin, rsync="exit 0", ssh="exit 0")
        r = self.m.sh((ps.INSTALL_PULL % {"dir": ps.DIR, "known": "", "conf": conf, "pull": ps.PULL_PATH, "script": ps.PULL, "unit": ps.UNIT,
                                          "service": ps.SERVICE, "timer": ps.TIMER, "runtime": "podman"}).replace("/usr/local/sbin/", self.tmp + "/sbin/"))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_an_apply_does_not_end_a_take(self):
        """An older copy of the network, with the app still on quince: its apply took the mark away, and quince's old data came over
        the app that runs here (a review, 25 Dec 2026)."""
        old = "git quince.home /srv/g /srv/g bulk\nvault quince.home /srv/v /srv/v bulk\n"
        write(self.state("vault.taken"), "quince.home 77 kn-vault\n")
        write(self.state("vault.tell"), "quince.home\n")
        self.install(old)
        self.assertEqual(util.read_text(self.tmp + "/standby/pull.conf"), old.splitlines()[0] + "\n")
        self.assertTrue(os.path.exists(self.state("vault.taken")) and os.path.exists(self.state("vault.tell")))
        # what the machine says of itself, and what a copy of the network makes of it
        write(self.state("git.went"), "lime 90\n")
        said = self.m.sh(ps.RECORDS % {"dir": ps.DIR}).stdout
        self.assertEqual([x.strip() for x in said.splitlines()], ["kiwi-record taken vault quince.home 77", "kiwi-record went git lime 90"])
        here = lambda *mods: types.SimpleNamespace(name="medlar", role="node", role_settings_raw={"modules": list(mods)}, modules=list(mods))     # noqa: E731
        self.assertEqual(ps.outdated(here("vault"), {}, said), ([], []))
        self.assertEqual(ps.outdated(here("git"), {}, said), ([("vault", "medlar", 77), ("git", "lime", 90)], []))
        self.assertEqual(ps.outdated(here("git"), {ps.KNOWN: {"vault": 77, "git": 89}}, said), ([("git", "lime", 90)], ["vault.taken"]))
        # its own start, undone, and medlar could not be told: this copy knows of it. Not once a second start builds on it
        write(self.state("vault.run"), "one\n")
        for runs, want in (("one\n", ([], ["vault.taken"])), ("one\ntwo\n", ([("vault", "medlar", 77)], []))):
            write(self.state("vault.run"), runs)
            self.assertEqual(ps.outdated(here(), {ps.LEFT: {"medlar": "one"}}, self.m.sh(ps.RECORDS % {"dir": ps.DIR}).stdout.splitlines()[0]), want)
        # one that knows of it, and the app is elsewhere since: only then the mark goes, and the app is fetched here again
        r = self.m.sh(ps.CLEAR % {"dir": ps.DIR, "unit": ps.UNIT, "over": "vault.taken"})
        self.assertEqual((r.returncode, os.path.exists(self.state("vault.taken")), os.path.exists(self.state("git.went"))), (0, False, True), r.stderr)
        self.install(old)
        self.assertEqual(util.read_text(self.tmp + "/standby/pull.conf"), old)


class TestRemembered(unittest.TestCase):
    def test_what_is_remembered_until_both_sides_have_it(self):
        state = {}
        ps.begin(state, "quince", "vault", to="medlar", at=100, gone=True, copied=40, tries=1)
        ps.begin(state, "quince", "vault", to="medlar", at=100, gone=True, copied=None, tries=2)
        self.assertEqual(ps.taken(state, "quince", "vault"), {"to": "medlar", "at": 100, "gone": True, "copied": 40, "tries": 2})
        raw = {"hosts": {"quince": {"role": "node", "node": {"modules": ["vault"]}}, "medlar": {"role": "node", "node": {"modules": []}}}}
        self.assertFalse(ps.may_run(raw, state, "quince", "vault"))       # whatever the fleet file says
        host = lambda *mods: types.SimpleNamespace(role_settings_raw={"modules": list(mods)})           # noqa: E731
        early = types.SimpleNamespace(hosts={"quince": host("vault"), "medlar": host()})
        self.assertEqual(ps.older(early, state), [("quince", "vault", "medlar")])
        self.assertEqual(ps.older(types.SimpleNamespace(hosts={"quince": host(), "medlar": host("vault")}), state), [])
        ps.mark(state, "quince", "vault", "done")
        self.assertTrue(ps.taken(state, "quince", "vault")["done"])
        ps.mark(state, "quince", "vault", "settled")
        self.assertEqual(state, {})
        self.assertTrue(ps.may_run(raw, state, "quince", "vault"))
        self.assertFalse(ps.may_run(raw, state, "medlar", "vault"))
        ps.begin(state, "quince", "vault", to="medlar", at=1)
        ps.forget_machine(state, "medlar")
        self.assertEqual(state, {})

    def test_a_second_start_neither_takes_the_note_nor_drops_it(self):
        state = {}
        ps.begin(state, "quince", "vault", fresh=True, run="one", to="medlar", at=100)
        with self.assertRaisesRegex(KiwiError, "vault is being started on medlar already"):
            ps.begin(state, "quince", "vault", fresh=True, run="two", to="medlar", at=101)
        ps.forget(state, "quince", "vault", "two")
        self.assertEqual(ps.taken(state, "quince", "vault")["run"], "one")
        ps.begin(state, "quince", "vault", run="three", to="medlar", at=100)          # (one that goes on)
        ps.forget(state, "quince", "vault", "three")
        self.assertEqual(state, {})


class TestCommand(Base):
    """kiwi-server switchover NETWORK vault papaya --gone."""
    BACK = 'rm -f "$d/state/$p.tell" "$d/state/$p.taken"'          # (partstandby.UNSEAL)
    network = tk.TestRecovery.network

    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        raw = self.network().raw["hosts"]
        papaya, lychee = raw["papaya"], raw["lychee"]
        self.with_backup = dict(lychee, node=dict(lychee["node"], modules=lychee["node"]["modules"] + ["backup"], backup={"servers": ["https://backup.papaya.kiwi"]}))
        self.f = self.network(papaya=dict(papaya, keep_ready={"vault": "lychee"}), lychee=self.with_backup)
        self.now = time.time() // 60 * 60 - 30             # (half a minute from the next: a second more or less is the same minute)
        cli.change_state(self.f, lambda s: s.update({ps.GATED: {"papaya": ["vault"]}, "backup_last": {"papaya": int(self.now - 40000)},
                                                     "seen_ok": {"papaya": self.now - 450}}))
        self.before = util.read_text(self.f.path)
        self.ran, self.applied, self.away = [], [], True
        self.look = {"ok": self.now - 600, "seen": self.now - 560}
        self.sealed = "kiwi-taken 1700"
        self.silent = {"papaya"}        # who does not answer this computer
        self.on = {}            # text in a script: what it does (raises, or answers)

    def remote(self, tgt, script, data=None, **kw):
        self.ran.append((tgt, script))
        if tgt == "core@papaya" and self.away:
            raise KiwiError("ssh: connect to host papaya port 22: No route to host")
        for part, do in self.on.items():
            if part in script:
                return do() or b""
        if "kiwi-now" in script:
            return "".join("kiwi-%s%s\n" % (k, "" if v is True else " %d" % v)
                           for k, v in dict(self.look, now=time.time()).items() if v).encode()
        if "kiwi-taken" in script:
            return (self.sealed + "\n").encode()
        return b""

    def go(self, *more, reports=""):
        out, err = io.StringIO(), io.StringIO()
        args = cli.build_parser().parse_args(["switchover", self.f.path, "vault", "papaya", "--gone"] + list(more))
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", self.remote), \
                mock.patch.object(remote, "answering", lambda h: None if h.name in self.silent else "core@%s" % h.name), \
                mock.patch.object(cli, "main", lambda argv: self.applied.append(argv) or 0), \
                mock.patch.object(cli, "changed_since_apply", lambda *a, **k: ["lychee", "papaya"]), \
                mock.patch.dict(os.environ, {"KIWI_AGENT_REPORTS": reports}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                args.fn(args)
                rc = 0
            except SystemExit as e:
                rc = e.code
            except KiwiError as e:
                rc = str(e)
        return rc, out.getvalue() + err.getvalue()

    def state(self):
        return cli.fleet_state(config.Fleet.load(self.f.path))

    def refused(self, *words):
        rc, said = self.go("--yes")
        self.assertEqual(rc, 1, said)
        for w in words:
            self.assertIn(w, said)
        self.assertEqual((util.read_text(self.f.path), self.state().get(ps.TAKEN), self.applied), (self.before, None, []))
        self.assertFalse([s for _t, s in self.ran if "kiwi-stack ready start" in s or ".taken.new" in s])
        return said

    def test_the_preview_says_how_old_the_copy_is_what_is_lost_and_what_never_happens_again(self):
        rc, said = self.go()
        self.assertEqual(rc, 0, said)
        at = ps.clock_words(self.now - 600)
        for w in ("Start vault on its warm standby lychee; papaya does not answer: it stays vault.papaya.kiwi",
                  "lychee's replica is from %s, 2 minutes before papaya was last heard" % at,
                  "lost: what was written on papaya after that. It is kept there for 14 days",
                  "the newest backup of papaya is from %s" % ps.clock_words(self.now - 40000),
                  "papaya does not start vault again when it comes back: it becomes its warm standby",
                  "vault may still run on papaya: switched off or only cut off looks the same from here. What is written there from now on is lost for vault on lychee. Switch papaya off first if you can", "--gone --yes"):
            self.assertIn(w, said)
        self.assertEqual((util.read_text(self.f.path), self.state().get(ps.TAKEN), self.applied), (self.before, None, []))

    def test_what_is_in_the_way_is_said_with_the_way_out(self):
        self.away = False
        self.refused("papaya answers: kiwi-server switchover", "moves vault with nothing lost")
        self.away = True
        # its agent reported a minute ago
        reports = os.path.join(self.tmp, "reports")
        write(os.path.join(reports, "papaya.txt"), "x")
        os.utime(os.path.join(reports, "papaya.txt"), (time.time() - 60,) * 2)
        rc, said = self.go("--yes", reports=reports)
        self.assertEqual(rc, 1)
        self.assertRegex(said, r"papaya's machine agent reported 6\d seconds ago: it is not gone")
        # ...it said that it restarts
        os.utime(os.path.join(reports, "papaya.txt"), (time.time() - 240,) * 2)
        write(os.path.join(reports, "papaya.last"), json.dumps({"reason": "reboot", "at": time.time() - 240}))
        self.assertIn("papaya said 4 minutes ago that it restarts", self.go("--yes", reports=reports)[1])
        # the standby still sees it
        self.look["sees"] = True
        self.refused("lychee still reaches papaya", "switch it off first")
        del self.look["sees"]
        way = "Its newest backup is from %s: kiwi-server move" % ps.clock_words(self.now - 40000)
        self.look["half"] = self.now - 600
        self.refused("lychee's replica of vault is broken: papaya fell silent while its database was copied", way, "papaya lychee --gone")
        del self.look["half"]
        # older than its newest backup: from there on the backup loses less
        self.look["ok"] = self.now - 50000
        self.refused("lychee's replica of vault is from %s, older than the newest backup" % ps.clock_words(self.now - 50000), way)
        self.look["ok"] = None
        self.refused("lychee has no whole replica of vault's data yet", way)

    def test_whoever_else_still_sees_it_keeps_the_app_where_it_is(self):
        """Its VPN is broken and its app runs on for everybody at home (backlog 291: never two running copies): the standby stands
        elsewhere and reaches nothing of it, a machine beside it does."""
        reports = os.path.join(self.tmp, "reports")
        write(os.path.join(reports, "papaya.txt"), "kiwi-engine site 51821 192.168.2.44\n")
        os.utime(os.path.join(reports, "papaya.txt"), (time.time() - 600,) * 2)
        asked = []

        def beside():
            asked.append(self.ran[-1])
            return b"kiwi-sees\n" if self.ran[-1][0] == "core@quince" else b""
        self.on["ping -c 2"] = lambda: beside() if self.ran[-1][0] == "core@quince" else self.look_says()
        rc, said = self.go("--yes", reports=reports)
        self.assertEqual((rc, self.applied, self.state().get(ps.TAKEN)), (1, [], None), said)
        self.assertIn("quince still reaches papaya: it runs, and vault may run on it for the people there", said)
        for a in ("192.168.2.30", "192.168.2.44", "10.8.0.9", "papaya.kiwi"):       # everywhere it may be, also where DHCP put it last
            self.assertIn(a, asked[0][1])
        # a master heard it on the VPN a minute ago
        self.on = {}
        key = "K" * 43 + "="
        write(os.path.join(self.tmp, "secrets", "wg-easy", "sorbet.json"),
              json.dumps({"server": {"publicKey": "S", "privateKey": "P", "address": "10.8.0.1"},
                          "clients": {"1": {"name": "papaya.kiwi", "publicKey": key, "address": "10.8.0.9", "enabled": True}}}))
        for ago, rc in ((60, 1), (ps.QUIET + 20, 0)):
            self.on = {careful.SHOOK_SCRIPT: lambda: ("up 9999\npeer %s %d\n" % (key, ago)).encode()}
            got, said = self.go()
            self.assertEqual((got, "sorbet heard papaya on the VPN 60 seconds ago" in said), (rc, rc == 1), said)

    def look_says(self):
        return "".join("kiwi-%s %d\n" % (k, v) for k, v in dict(self.look, now=time.time()).items() if v).encode()

    def test_one_that_answered_a_moment_ago_is_waited_for(self):
        """The plan said yes, and only the last step on the standby found it (the drill, 25 Dec 2026)."""
        self.look["seen"] = time.time() - 40
        self.assertRegex(self.refused("papaya answered 4"), r"papaya answered 4\d seconds ago: it may be back in a moment. When it stays silent, try again in 3 minutes")

    def test_files_that_came_in_part_are_said_before_the_start(self):
        self.look = {"ok": self.now - 600, "seen": self.now - 560, "files": self.now - 540}
        rc, said = self.go()
        self.assertEqual(rc, 0, said)
        self.assertIn("Its files were copied in part at %s" % ps.clock_words(self.now - 540), said)
        self.assertNotIn("newer than the database", said)
        self.assertEqual(self.go("--yes")[0], 0)

    def test_a_replica_from_the_future_has_no_age(self):
        """lychee's clock went back: its replica looked newer than every backup, and the question named a time to come (a review)."""
        self.look = {"ok": self.now + 4000, "seen": self.now - 560}
        self.refused("lychee's clock was set back since its last copy of vault")

    def test_a_standby_without_the_backup_app_promises_no_pair(self):
        """A replica goes by the backup app of the machine that runs the app: without it papaya would not become the standby."""
        self.f = self.network(papaya=self.f.raw["hosts"]["papaya"])
        cli.change_state(self.f, lambda s: s.update({ps.GATED: {"papaya": ["vault"]}}))
        rc, said = self.go()
        self.assertEqual((rc, "becomes its warm standby" in said, "kept there for 14 days" in said), (0, False, False), said)
        self.assertIn("what was written on papaya after that. It stays there, in the app's folders", said)
        self.assertIn("lychee has no backup app: after the switch nothing backs vault up", said)

    def test_a_whole_site_that_is_silent_is_said(self):
        """Its connection is down, perhaps, and everything there runs on: nobody can ask, so the person is told."""
        line = "nothing else at its site answers either"
        raw = self.f.raw["hosts"]
        self.f = self.network(papaya=raw["papaya"], lychee=dict(self.with_backup, network=dict(raw["lychee"]["network"], site="office")))
        cli.change_state(self.f, lambda s: s.update({ps.GATED: {"papaya": ["vault"]}, "seen_ok": {"papaya": self.now - 450}}))
        rc, said = self.go()
        self.assertEqual((rc, line in said), (0, False), said)              # quince beside it answers, and does not see it
        self.silent.add("quince")
        rc, said = self.go()
        self.assertEqual((rc, line in said), (0, True), said)

    def test_a_standby_that_could_not_be_told_is_named(self):
        """Nothing was started, and the standby may hold the app as taken: its copy would stand still without a word."""
        def gone():
            raise KiwiError("ssh: connection closed")
        self.on["kiwi-standby.lock"] = gone
        rc, said = self.go("--yes")
        self.assertIn("nothing was started on lychee. Apply lychee when it answers again: until then it may hold vault, and papaya does not start it", str(rc))
        self.assertEqual((self.state().get(ps.TAKEN), list(self.state()[ps.LEFT]), self.applied), (None, ["lychee"], []))
        # given again when it answers: nothing is in its way
        self.on.clear()
        rc, said = self.go("--yes")
        self.assertEqual(rc, 0, said)

    def test_a_machine_that_would_start_it_again_is_refused(self):
        cli.change_state(self.f, lambda s: s.pop(ps.GATED))
        self.refused("papaya would start vault again when it comes back, and it would run twice: it was not applied since vault got "
                     "its warm standby")

    def test_what_bash_reads_in_the_rendered_backup_script_is_what_is_read_here(self):
        """The script the module writes today, not one written down in a test: another form of it left every app without its folders
        (29 Dec 2026)."""
        raw = self.network().raw["hosts"]["lychee"]
        node = dict(raw["node"], modules=sorted(set(raw["node"]["modules"]) | {"backup", "vault", "cloud", "paste"}),
                    backup={"servers": ["https://backup.papaya.kiwi"]})
        f = self.network(lychee=dict(raw, node=node))
        fleet, roles, ms = cli.load(types.SimpleNamespace(fleet=f.path, roles_dir=None))
        for name in ("lychee",):
            _script, bundle = cli.Renderer(fleet, roles, os.path.join(self.tmp, "out"), None, ms).script(fleet.hosts[name])
            text = bundle.files["kiwi/backup.sh"][0]
            text = text.decode() if isinstance(text, bytes) else text
            lists = "\n".join(x for x in text.splitlines() if re.match(r"(FREEZE|FROZEN|BULK|ASIDE)\[", x))
            found = 0
            for app in re.findall(r"^BULK\[(.*?)\]=", lists, re.M):
                said = {n: subprocess.run(["bash", "-c", "declare -A FREEZE FROZEN BULK ASIDE\n%s\nprintf %%s \"${%s[%s]}\"" % (lists, n, app)],
                                          capture_output=True, text=True, check=True).stdout for n in ("FREEZE", "FROZEN", "BULK", "ASIDE")}
                want = [x.split(":")[0].rstrip("/") for n in ("FROZEN", "BULK") for x in said[n].split("\t") if x and "/kiwi/backup/dumps/" not in x]
                got = ps.folders(bundle, app)
                with self.subTest(host=name, app=app):
                    if said["ASIDE"]:
                        self.assertIsNone(got)
                        continue
                    self.assertEqual(sorted(want), sorted(got["frozen"] + got["bulk"] + got["volumes"]))
                    self.assertEqual(said["FREEZE"].split(), got["containers"])
                    found += len(want)
            self.assertGreater(found, 2, lists)

    def test_it_starts_there_and_the_machine_that_is_gone_is_remembered(self):
        seen = {}

        def sealing():
            seen["before"] = self.state()[ps.TAKEN]["papaya/vault"]
            seen["file"] = util.read_text(self.f.path)
            return b"kiwi-taken 1700\n"
        self.on[".taken.new"] = sealing
        self.on["kiwi-stack ready start"] = lambda: seen.setdefault("started", util.read_text(self.f.path)) and b""
        rc, said = self.go("--yes")
        self.assertEqual(rc, 0, said)
        # on the disk before the standby has it; the standby has it before the fleet file says so and before anything starts
        self.assertEqual({k: seen["before"][k] for k in ("to", "gone", "units", "tries")},
                         {"to": "lychee", "gone": True, "units": ["kn-vault"], "tries": 1})
        self.assertAlmostEqual(seen["before"]["copied"], self.now - 600, delta=5)
        self.assertEqual(seen["file"], self.before)
        self.assertNotEqual(seen["started"], self.before)
        after = yaml.safe_load(util.read_text(self.f.path))["hosts"]
        self.assertIn("vault", after["lychee"]["node"]["modules"])
        self.assertNotIn("vault", after["papaya"]["node"]["modules"])
        self.assertEqual((after["lychee"]["keep_ready"], after["papaya"].get("keep_ready")), ({"vault": "papaya"}, None))
        self.assertEqual(len([t for t, _s in self.ran if t == "core@papaya"]), 1)         # the one look whether it answers
        named = [a for argv in self.applied for a in argv[2:]]
        self.assertIn("lychee", named)
        self.assertNotIn("papaya", named)
        self.assertIn("vault runs on lychee now, as vault.papaya.kiwi, with the replica from %s. When papaya answers again it does not start "
                      "vault: it becomes its warm standby" % ps.clock_words(self.now - 600), said)
        self.assertIn("What papaya wrote after that is kept there for 14 days, beside the folders of vault: ", said)
        self.assertRegex(said, r"/kn-vault\S*\.kept-<date>")
        # remembered until papaya has its role without it
        rec = self.state()[ps.TAKEN]["papaya/vault"]
        self.assertEqual((rec.get("done"), rec.get("settled")), (True, None))
        self.assertFalse(ps.may_run(yaml.safe_load(self.before), self.state(), "papaya", "vault"))
        # started a second time: there is nothing to start
        self.applied[:] = []
        rc, said = self.go("--yes")
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.applied, [])

    def test_it_comes_back_while_it_is_started(self):
        """Its standby heard it a moment ago, under the lock of its copies: nothing is started, all is as before."""
        self.sealed = "kiwi-no papaya.kiwi answers again"
        rc, said = self.go("--yes")
        self.assertIn("papaya.kiwi answers again: nothing was started on lychee", rc)
        self.assertEqual((util.read_text(self.f.path), self.state().get(ps.TAKEN), self.applied), (self.before, None, []))
        self.assertTrue([s for t, s in self.ran if t == "core@lychee" and self.BACK in s])
        # its report came just before that was remembered, and was answered with "it may run"
        self.sealed, reports = "kiwi-taken 1700", os.path.join(self.tmp, "reports")
        real = ps.begin

        def reported(*a, **k):
            write(os.path.join(reports, "papaya.txt"), "x")
            return real(*a, **k)
        self.ran[:] = []
        with mock.patch.object(ps, "begin", reported):
            rc, said = self.go("--yes", reports=reports)
        self.assertIn("papaya answers again: nothing was started on lychee", rc)
        self.assertFalse([s for _t, s in self.ran if ".taken.new" in s])
        self.assertIsNone(self.state().get(ps.TAKEN))

    def test_the_same_command_while_it_runs(self):
        """Given twice at once: one of them does it, the other one changes nothing and undoes nothing."""
        got = []

        def second():
            self.on.clear()
            got.append(self.go("--yes"))
            return (self.sealed + "\n").encode()
        self.on = {".taken.new": second}
        rc, said = self.go("--yes")
        self.assertEqual((rc, got[0][0]), (0, "another switchover or move of vault is under way here: nothing was done"), said)
        self.assertFalse([s for _t, s in self.ran if self.BACK in s])         # (no way back was taken)
        self.assertTrue(self.state()[ps.TAKEN]["papaya/vault"]["done"])
        self.assertEqual(self.go()[0], "vault does not run on papaya: it runs on lychee")         # (given again later)

    def test_cut_off_in_its_middle_it_goes_on(self):
        class Cut(BaseException):
            pass

        def cut(*a, **k):
            raise Cut()
        # the power went after the standby had it, before the fleet file was written
        with mock.patch.object(partmove, "write_fleet", cut), self.assertRaises(Cut):
            self.go("--yes")
        rec = self.state()[ps.TAKEN]["papaya/vault"]
        self.assertEqual((rec.get("done"), util.read_text(self.f.path)), (None, self.before))
        # meanwhile an apply of either machine with this copy would stop the app or start it twice
        with self.assertRaisesRegex(KiwiError, "vault .*goes on with it"):
            args = cli.build_parser().parse_args(["apply", self.f.path, "lychee"])
            with contextlib.redirect_stdout(io.StringIO()):
                args.fn(args)
        # it goes on without asking whether papaya answers: it was decided, and papaya waits
        self.ran[:], self.away = [], False
        rc, said = self.go("--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("it was begun", said)
        self.assertFalse([s for t, s in self.ran if t == "core@papaya"])
        self.assertIn("vault", yaml.safe_load(util.read_text(self.f.path))["hosts"]["lychee"]["node"]["modules"])
        rec = self.state()[ps.TAKEN]["papaya/vault"]
        self.assertEqual((rec["done"], rec["tries"]), (True, 2))
        self.assertAlmostEqual(rec["copied"], self.now - 600, delta=5)

    def test_cut_off_before_the_standby_took_it_and_the_machine_is_back(self):
        """The control node went away between its note and the take: the start is called off, papaya has all its data."""
        class Cut(BaseException):
            pass

        def cut():
            raise Cut()
        self.on[".taken.new"] = cut
        with self.assertRaises(Cut):
            self.go("--yes")
        self.assertFalse(ps.there(self.state()[ps.TAKEN]["papaya/vault"]))
        self.on.clear()
        self.sealed = "kiwi-no papaya.kiwi answers again"
        rc, said = self.go("--yes")
        self.assertIn("papaya.kiwi answers again: nothing was started on lychee", str(rc))
        self.assertEqual((self.state().get(ps.TAKEN), util.read_text(self.f.path), self.applied), (None, self.before, []))
        # its answer was lost instead: it may have taken it, so the note stays, and the start goes on
        self.on[".taken.new"] = cut
        with self.assertRaises(Cut):
            self.go("--yes")

        def gone():
            raise KiwiError("ssh: connection closed")
        self.on[".taken.new"] = gone
        rc, said = self.go("--yes")
        self.assertIn("Nothing runs vault until this start is done", str(rc))
        self.assertIn("papaya/vault", self.state()[ps.TAKEN])

    def switch(self, *more):
        """An ordinary switchover of vault: (how it ended, what it said, what it did, in order)."""
        out = io.StringIO()
        args = cli.build_parser().parse_args(["switchover", self.f.path, "vault", "papaya", "--yes"] + list(more))
        self.ran[:], self.applied[:] = [], []
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", self.remote), \
                mock.patch.object(remote, "answering", lambda h: None if h.name in self.silent else "core@%s" % h.name), \
                mock.patch.object(cli, "changed_since_apply", lambda *a, **k: ["lychee", "papaya"]), \
                mock.patch.object(cli, "main", lambda argv: self.applied.append(argv) or 0), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                args.fn(args)
                rc = 0
            except SystemExit as e:
                rc = e.code
            except KiwiError as e:
                rc = str(e)
        words = [("back", self.BACK), ("take", ".taken.new"), ("fetch", "--last vault"), ("closed", "close vault"), ("start", "ready start"), ("stop", "systemctl stop"),
                 ("again", "systemctl start")]
        did = [next((w for w, text in words if text in s and (w not in ("stop", "again") or t == "core@papaya")), None) for t, s in self.ran]
        return rc, out.getvalue(), [w for w in did if w]

    def starts(self, at):
        """(once the fleet file has it there, lychee's apply starts it)"""
        self.assertEqual([a[2] for a in self.applied][:1], ["lychee"])
        return ["start"] if at[1] == "write_fleet" else []

    def cut_off(self, at):
        """One that was cut off at `at` (partmove.write_fleet: before the fleet file says so; cli._run_there: after it)."""
        class Cut(BaseException):
            pass

        def cut(*a, **k):
            raise Cut()
        cli.change_state(self.f, lambda s: s.pop(ps.TAKEN, None))
        write(self.f.path, self.before)
        self.on.clear()
        self.away, self.on[ps.AGE] = False, lambda: b"vault 20\n"
        with mock.patch.object(*at, cut), self.assertRaises(Cut):
            self.switch()
        rec = self.state()[ps.TAKEN]["papaya/vault"]
        self.assertEqual((rec["gone"], rec["sealed"], rec["when"], rec.get("done")), (False, True, 1700, None))
        self.on[ps.AGE] = lambda: b""               # (lychee has it: no replica is listed)
        self.on["echo kiwi-fetches"] = lambda: b"kiwi-fetches\n"

    def test_an_ordinary_one_takes_the_same_way(self):
        """On both machines' own disks: papaya knows that it went, lychee that it has it."""
        self.away, seen = False, {}
        self.on[".taken.new"] = lambda: seen.setdefault("rec", self.state()[ps.TAKEN]["papaya/vault"]) and b"kiwi-taken 1700\n"
        self.on[ps.AGE] = lambda: b"vault 20\n"
        rc, said, did = self.switch()
        self.assertEqual((rc, did), (0, ["stop", "fetch", "take", "closed", "start"]), said)
        self.assertEqual((seen["rec"]["gone"], seen["rec"]["sealed"], seen["rec"]["to"]), (False, False, "lychee"))
        self.assertTrue([s for t, s in self.ran if t == "core@papaya" and s.startswith("! grep -q '^vault ' /etc/kiwi-server/standby/gate.conf")
                         and s.endswith("close vault 'switched over to lychee' 1700")])
        self.assertEqual(self.state()[ps.KNOWN], {"vault": 1700})
        self.assertFalse(ps.may_run(yaml.safe_load(self.before), self.state(), "papaya", "vault"))
        self.assertIn("papaya", [a for argv in self.applied for a in argv[2:]])

    def test_an_ordinary_one_that_was_cut_off_is_given_again(self):
        """Nothing runs the app: the same command begins again from its stop, since papaya may have run it in the meantime."""
        for at in ((partmove, "write_fleet"), (cli, "_run_there")):
            with self.subTest(at=at[1]):
                self.cut_off(at)
                rc, said, did = self.switch()
                self.assertEqual((rc, did), (0, ["back", "stop", "fetch", "take", "closed"] + self.starts(at)), said)
                self.assertIn("it was begun", said)
                self.assertIn("vault", yaml.safe_load(util.read_text(self.f.path))["hosts"]["lychee"]["node"]["modules"])
                self.assertTrue(self.state()[ps.TAKEN]["papaya/vault"]["done"])

    def test_one_that_was_cut_off_and_the_machine_it_leaves_does_not_answer(self):
        """It was taken for stopped, and the app started on lychee: papaya had restarted and ran it (a review, 25 Dec 2026)."""
        for at in ((partmove, "write_fleet"), (cli, "_run_there")):
            with self.subTest(at=at[1]):
                self.cut_off(at)
                self.away = True
                rc, said, did = self.switch()
                self.assertEqual((rc, did, self.applied), (1, [], []), said)
                self.assertIn("papaya is unreachable", said)
                self.assertIn("With --gone it starts on lychee with the replica there", said)
                # a person starts it there: with the questions of any such start
                self.look = {"ok": self.now - 600, "seen": time.time() - 60}
                rc, said, did = self.switch("--gone")
                self.assertEqual((rc, did), (1, []), said)
                self.assertIn("it may be back in a moment", said)
                self.look = {"ok": self.now - 600, "seen": self.now - 560}
                rc, said, did = self.switch("--gone")
                self.assertEqual((rc, did), (0, ["take"] + self.starts(at)), said)
                self.assertIn("vault may still run on papaya", said)
                self.assertEqual([self.state()[ps.TAKEN]["papaya/vault"].get(k) for k in ("gone", "done")], [True, True])

    def test_one_that_was_cut_off_after_the_app_started_there(self):
        """What lychee's app wrote since is not fetched over, and papaya says that nothing of it runs there, or nothing goes on."""
        self.cut_off((cli, "_run_there"))
        self.on["kiwi-runs"] = lambda: b"kiwi-runs\n"

        def hangs():
            raise KiwiError("kiwi-standby: vault still runs here, it does not stop")
        self.on["close vault"] = hangs
        rc, said, did = self.switch()
        self.assertEqual(did, ["take", "closed"], said)
        self.assertIn("papaya: vault did not stop there (kiwi-standby: vault still runs here, it does not stop): it was not started on lychee", str(rc))
        self.assertFalse(self.state()[ps.TAKEN]["papaya/vault"].get("done"))
        del self.on["close vault"]
        rc, said, did = self.switch()
        self.assertEqual((rc, did), (0, ["take", "closed"]), said)

    def test_one_that_was_cut_off_when_papaya_had_noted_that_it_went(self):
        """Lychee was applied and restarted: it runs nothing yet and has no key for papaya any more. A last fetch failed on every
        try, and nothing ran the app (the drill, 25 Dec 2026). By papaya's own record nothing was written there since."""
        records = {"core@lychee": b"kiwi-record taken vault papaya.kiwi 1700 one\n", "core@papaya": b"kiwi-record went vault lychee 1700\n"}

        def cut(key=b""):
            self.cut_off((cli, "_run_there"))
            self.on["echo kiwi-fetches"] = lambda: key
            self.on["kiwi-record"] = lambda: records[self.ran[-1][0]]
        cut()
        rc, said, did = self.switch()
        self.assertEqual((rc, did), (0, ["take", "closed"]), said)
        self.assertTrue(self.state()[ps.TAKEN]["papaya/vault"]["done"])
        # while it has its key it fetches: papaya ran it for a moment, until the control node said no, and noted that again
        cut(b"kiwi-fetches\n")
        rc, said, did = self.switch()
        self.assertEqual((rc, did), (0, ["back", "stop", "fetch", "take", "closed"]), said)
        # a person started it on papaya again meanwhile (that takes the record back), or the record is an older one's: what was
        # written there would be lost without a word
        for there in (b"", b"kiwi-record went vault lychee 1600\n"):
            with self.subTest(there=there):
                records["core@papaya"] = there
                cut()
                rc, said, did = self.switch()
                self.assertEqual((did, self.applied), ([], []), said)
                self.assertIn("vault was started on papaya again after it had gone to lychee", str(rc))
                self.assertIn("sudo kiwi-standby close vault on papaya", str(rc))
        # the machines' own words for it
        m = Machine(self.tmp + "/m")
        write(os.path.join(m.t, "standby", "state", "vault.went"), "lychee 1700\n")
        said = m.sh(ps.RECORDS % {"dir": ps.DIR}).stdout
        self.assertEqual([ps.recorded(said, *x) for x in (("went", "vault", "lychee"), ("taken", "vault", "lychee"), ("went", "vault", "quince"))], [1700, 0, 0])
        ask = ps.FETCHES % {"dir": ps.DIR, "host": "papaya.kiwi"}
        self.assertEqual(m.sh(ask).stdout.strip(), "")
        write(os.path.join(m.t, "standby", "key"), "k")
        write(os.path.join(m.t, "standby", "known_hosts"), "papaya.kiwi.example ssh-ed25519 A\n")
        self.assertEqual(m.sh(ask).stdout.strip(), "")
        write(os.path.join(m.t, "standby", "known_hosts"), "papaya.kiwi ssh-ed25519 A\n")
        self.assertEqual(m.sh(ask).stdout.strip(), "kiwi-fetches")

    def test_when_the_last_copy_or_the_take_fails(self):
        """Papaya goes on with the app; once the fleet file says lychee, nothing runs it until the switchover is given again."""
        def no():
            raise KiwiError("not all of its data came")
        for at, how, back in ((None, "vault runs on papaya again, nothing was switched over", ["back", "again"]),
                              ((partmove, "write_fleet"), "vault runs on papaya again, nothing was switched over", ["back", "again"]),
                              ((cli, "_run_there"), "nothing runs vault until this switchover is done: try it again", ["back"])):
            for what, before in (("--last vault", ["fetch"]), (".taken.new", ["fetch", "take"])):
                with self.subTest(at=at, what=what):
                    if at:
                        self.cut_off(at)
                    else:
                        cli.change_state(self.f, lambda s: s.pop(ps.TAKEN, None))
                        self.away, self.on = False, {ps.AGE: lambda: b"vault 20\n"}
                    self.on[what] = no
                    rc, said, did = self.switch()
                    self.assertIn(how, str(rc) + said)
                    self.assertEqual((did, self.applied), ((["back"] if at else []) + ["stop"] + before + back, []))
                    rec = (self.state().get(ps.TAKEN) or {}).get("papaya/vault")
                    self.assertEqual((rec or {}).get("tries"), 2 if at == (cli, "_run_there") else None)           # (each try is counted)

    def test_a_copy_of_the_network_that_does_not_know_of_it(self):
        """Another computer's older copy, applied: it stopped the app where it runs and started it with old data (a review)."""
        records = {"core@lychee": b"kiwi-record taken vault papaya.kiwi 1700\n", "core@papaya": b"kiwi-record went vault lychee 1700\n"}
        ran = []

        def run(tgt, script, data=None, **kw):
            ran.append((tgt, script))
            return records[tgt] if "kiwi-record" in script else b""

        def refused(name):
            ran[:] = []
            with mock.patch.object(remote, "run", run):
                try:
                    cli.refuse_older_copy(self.f, self.f.hosts[name], "core@" + name)
                    return ""
                except KiwiError as e:
                    return str(e)
        self.assertIn("lychee: vault runs on lychee since", refused("lychee"))
        said = refused("papaya")
        self.assertIn("papaya: vault runs on lychee since", said)
        self.assertIn("this copy of the network does not know it: it is an older one, and nothing was changed", said)
        self.assertIn("kiwi-server switchover %s vault --gone --yes" % self.f.path, said)
        self.assertFalse([s for _t, s in ran if "rm -f" in s])
        # an apply asks that before anything else is done there
        with mock.patch.object(remote, "run", run), mock.patch.object(remote, "put", lambda *a, **k: ran.append(("put", a[2]))), \
                mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            ran[:] = []
            self.assertNotEqual(cli.main(["apply", self.f.path, "lychee"]) or 0, 0)
        self.assertIn("this copy of the network does not know it", err.getvalue())
        self.assertEqual([x for x, _s in ran if x == "put"], [])
        self.assertIn("kiwi-record", [s for t, s in ran if t == "core@lychee"][-1])
        # one that knows of it, and has the app elsewhere since: what the machine knew is over
        cli.change_state(self.f, lambda s: ps.know(s, "vault", 1700))
        self.assertEqual((refused("lychee"), refused("papaya")), ("", ""))
        self.assertTrue([s for t, s in ran if t == "core@papaya" and "for x in vault.went; do" in s])

    def test_an_older_copy_learns_it_with_the_command_it_is_told(self):
        """The copy that the app was switched over with is lost: papaya answers, and does not have it."""
        self.away = False
        self.on["kiwi-record"] = lambda: b"kiwi-record taken vault papaya.kiwi 1700\n"
        rc, said = self.go("--yes")
        self.assertEqual(rc, 0, said)
        self.assertIn("lychee has it since", said)
        self.assertIn("vault", yaml.safe_load(util.read_text(self.f.path))["hosts"]["lychee"]["node"]["modules"])
        self.assertEqual(self.state()[ps.KNOWN], {"vault": 1700})


class TestControlNode(Base):
    def setUp(self):
        super().setUp()
        d = {"defaults": self.base_defaults(), "hosts": {
            "quince": {"role": "node", "keep_ready": {"vault": "medlar"}, "node": {"modules": ["vault", "git"]}},
            "medlar": {"role": "node", "node": {"modules": []}}}}
        self.f = self.fleet(d)
        self.now = [1000000.0]
        self.c = controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: self.now[0])
        self.status = {"hosts": []}
        for name, value in (("locked", lambda *a: False), ("restored", lambda *a: None), ("_agent_keys", lambda *a: {"quince": KEY, "medlar": KEY}),
                            ("status", lambda *a, **k: self.status),
                            ("fleet_info", lambda *a, **k: {"hosts": [{"name": "quince", "hostname": "quince.home", "keep_ready": {"vault": "medlar"}}]})):
            p = mock.patch.object(self.c, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "lychee"})
        p.start()
        self.addCleanup(p.stop)

    def answer(self, name="quince", how="closed"):
        return [x.split() for x in self.c.standby_answer(name, ("up 1\ngate=vault %s medlar kn-vault\n" % how).encode())]

    def remember(self, **rec):
        fleetstate.change(self.c.fleet_dir, lambda s: ps.begin(s, "quince", "vault", **dict({"to": "medlar", "at": 1, "gone": True, "sealed": True}, **rec)))

    def test_what_a_machine_that_is_back_is_told(self):
        got = self.answer()
        self.assertEqual(got, [["standby", "vault", "may", "1000000", agent.standby_signature(KEY, "quince", "vault", "may", 1000000)]])
        self.assertEqual(self.answer(how="open"), [])                       # it runs: nothing to say
        self.assertEqual(self.c.standby_answer("quince", b"up 1\n"), [])
        # it was started on its standby: remembered on the disk, also when this node restarted with an older fleet file
        self.remember()
        self.assertEqual(self.answer(), [])                                 # it waits, and goes on waiting
        self.assertEqual([x[2] for x in self.answer(how="open")], ["no::medlar"])    # it never went down: it stops
        said = [e["what"] for e in self.c.audit_tail(10)]
        self.assertEqual(said, ["quince still runs vault, which runs on medlar now: told to stop it"])
        self.answer(how="open")
        self.assertEqual(len(self.c.audit_tail(10)), 1)                     # (said once)
        self.assertEqual(auditwords.said({"what": said[0], "host": "quince"})["title"], "vault ran twice")
        # that it stopped is said when that machine says that nothing of it runs any more, not when it was told to
        self.answer()
        self.answer()
        said = [e["what"] for e in self.c.audit_tail(10)]
        self.assertEqual((len(said), "quince stopped vault: it had run there and on medlar" in said), (2, True))
        self.assertEqual(auditwords.said({"what": "quince stopped vault: it had run there and on medlar", "host": "quince"})["title"], "vault stopped on quince")
        # and since when medlar has it, for that machine's own record
        fleetstate.change(self.c.fleet_dir, lambda st: ps.mark(st, "quince", "vault", "when", 77))
        self.assertEqual(self.answer(how="open")[0][2], "no:77:medlar")
        again = controlmod.Control(self.f.path, kiwi_cmd=["true"], run_dir=os.path.join(self.tmp, "ram2"))
        with mock.patch.object(again, "locked", lambda *a: False), mock.patch.object(again, "restored", lambda *a: None), \
                mock.patch.object(again, "_agent_keys", lambda *a: {"quince": KEY}):
            self.assertEqual(again.standby_answer("quince", b"gate=vault closed medlar kn-vault\n"), [])

    def test_a_start_that_was_cut_off_before_the_standby_took_the_app(self):
        """The note is there, and medlar took nothing: it tells quince that it may run it. With this node's no beside it the
        app started and stopped in turn (the drill, 25 Dec 2026)."""
        self.remember(sealed=None)
        self.assertEqual((self.answer(), self.answer(how="open")), ([], []))
        fleetstate.change(self.c.fleet_dir, lambda s: ps.mark(s, "quince", "vault", "sealed"))
        self.assertEqual([x[2] for x in self.answer(how="open")], ["no::medlar"])

    def test_a_node_that_cannot_know_says_nothing(self):
        for what, value in (("locked", lambda *a: True), ("restored", lambda *a: {"at": 1})):
            with mock.patch.object(self.c, what, value):
                self.assertEqual(self.answer(), [])
        with mock.patch.object(self.c.charge, "holds", lambda *a: "the spare took over"):
            self.assertEqual(self.answer(), [])
        # a network restored from a backup of before: the standby itself says that it has it
        self.status = {"hosts": [{"host": "medlar", "facts": {"standby_has": [{"part": "vault", "from": "quince.home"}]}}]}
        self.assertEqual(self.answer(), [])
        self.status = {"hosts": []}
        # its own machine was away with it: only one that its spare or its masters confirmed
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}):
            with mock.patch.object(self.c.charge, "asks", lambda *a: False):
                self.assertEqual(self.answer(), [])
            with mock.patch.object(self.c.charge, "asks", lambda *a: True):
                self.assertEqual(self.answer(), [])                         # (it has a spare, which did not confirm it yet)
                with mock.patch.object(self.c.charge, "holds", lambda *a: ""):
                    self.assertEqual([x[2] for x in self.answer()], ["may"])

    def test_one_that_was_cut_off_goes_on_three_times(self):
        started = []
        self.remember(tried=int(self.now[0]), tries=1)
        with mock.patch.object(self.c, "start", lambda *a, **k: started.append((a, k)) or "j1"), mock.patch.object(self.c, "jobs", lambda n: []):
            self.assertIsNone(self.c.standby_start_tick())                         # its job may still run
            self.now[0] += 301
            self.assertEqual(self.c.standby_start_tick(), "j1")
            self.assertEqual(started, [(("switch-gone", ["quince"]), {"user": "control", "module": "vault"})])
            self.remember(tried=1, tries=ps.TRIES)
            self.assertIsNone(self.c.standby_start_tick())                         # a person's again
            # an ordinary switchover: only while quince reports, which has to stop the app first
            self.remember(tried=1, tries=1, gone=False)
            self.assertIsNone(self.c.standby_start_tick())
            write(os.path.join(self.c.reports_dir, "quince.txt"), "up 1\n")
            self.assertEqual(self.c.standby_start_tick(), "j1")
            self.assertEqual(started.pop(), (("switch", ["quince"]), {"user": "control", "module": "vault"}))
            self.remember(tried=1, tries=1)
            fleetstate.change(self.c.fleet_dir, lambda s: ps.mark(s, "quince", "vault", "done"))
            self.assertIsNone(self.c.standby_start_tick())
            self.assertEqual(len(started), 1)
        self.assertEqual(self.c.argv("switch-gone", ["quince"], module="vault")[-6:], ["switch", self.f.path, "vault", "quince", "--yes", "--gone"])

    def test_the_end_of_its_job_lets_the_machine_that_was_gone_wait_for_its_apply(self):
        self.remember(tries=1)
        data = yaml.safe_load(util.read_text(self.f.path))
        partmove.write_fleet(self.f, partmove.changed_data(data, "vault", self.f.hosts["quince"], self.f.hosts["medlar"], swap_ready=True))
        meta = {"action": "switch-gone", "hosts": ["quince"], "module": "vault"}
        self.c._standby_ended(meta, True)
        self.assertTrue(ps.taken(fleetstate.read(self.c.fleet_dir), "quince", "vault")["done"])
        self.assertIn("quince", self.c.waiting())

    def test_a_standby_that_went_away_in_the_middle_of_it_is_applied_when_it_is_back(self):
        """Its power went right after it took the app, and nothing was started: it holds the app, so nobody would run it."""
        fleetstate.change(self.c.fleet_dir, lambda s: s.update({ps.LEFT: {"medlar": 1}}))
        self.c._standby_ended({"action": "switch-gone", "hosts": ["quince"], "module": "vault"}, False)
        self.assertEqual((list(self.c.waiting()), fleetstate.read(self.c.fleet_dir).get(ps.LEFT)), (["medlar"], None))

    def test_an_app_that_went_to_another_machine_than_its_standby(self):
        """The fleet file has it on lychee: told also while it waits, with where it runs, so that medlar's word does not start it."""
        data = yaml.safe_load(util.read_text(self.f.path))
        data["hosts"]["quince"]["node"]["modules"] = ["git"]
        del data["hosts"]["quince"]["keep_ready"]
        data["hosts"]["lychee"] = {"role": "node", "node": {"modules": ["vault"]}}
        write(self.f.path, yaml.safe_dump(data))
        fleetstate.change(self.c.fleet_dir, lambda s: s.update({ps.KNOWN: {"vault": 88}, ps.STALE: {"medlar": {"vault": "quince.home"}}}))
        self.assertEqual([x[2] for x in self.answer()], ["no:88:lychee"])
        # medlar hears it with its first report, before it says a word to quince; not when it is that machine's standby again
        for kept, told in (({}, [["standby", "vault", "leave:quince.home"]]), ({"vault": "medlar"}, [])):
            rows = {"hosts": [{"name": "quince", "hostname": "quince.home", "keep_ready": kept}, {"name": "medlar", "hostname": "medlar.home"}]}
            with mock.patch.object(self.c, "fleet_info", lambda *a, rows=rows, **k: rows):
                self.assertEqual([x.split()[:3] for x in self.c.standby_answer("medlar", b"up 1\n")], told)
                self.assertEqual(self.c.standby_answer("lychee", b"up 1\n"), [])
        self.c._standby_ended({"action": "move-gone", "hosts": ["quince", "lychee"], "module": "vault"}, True)
        self.assertIn("medlar", self.c.waiting())                       # its copying ends with an apply over SSH

    def test_another_machines_own_app_of_that_name_is_not_where_it_went(self):
        """lychee has a vault of its own. quince heard "it went to lychee" while medlar had it, and after that medlar's word did not
        start it on quince any more: nothing ran it (the drill, 25 Dec 2026)."""
        data = yaml.safe_load(util.read_text(self.f.path))
        data["hosts"]["lychee"] = {"role": "node", "node": {"modules": ["vault"]}}
        write(self.f.path, yaml.safe_dump(data))
        with mock.patch.object(self.c, "_standby_has", lambda *a: True):
            self.assertEqual([x[2] for x in self.answer(how="open")], ["no::medlar"])
            self.assertEqual(self.answer(), [])
        # moved to papaya: there, not on the first machine that has one
        data["hosts"]["papaya"] = {"role": "node", "node": {"modules": ["vault"]}}
        data["hosts"]["quince"]["node"]["modules"] = ["git"]
        del data["hosts"]["quince"]["keep_ready"]
        write(self.f.path, yaml.safe_dump(data))
        fleetstate.change(self.c.fleet_dir, lambda s: partmove.note_move(s, "vault", "quince", "papaya", 99))
        self.assertEqual([x[2] for x in self.answer()], ["no::papaya"])
        # an ordinary switchover to medlar
        data["hosts"]["medlar"]["node"]["modules"] = ["vault"]
        write(self.f.path, yaml.safe_dump(data))
        self.assertEqual([x[2] for x in self.answer(how="open")], ["no::medlar"])

    def test_no_order_starts_an_app_that_went_to_its_standby(self):
        """`kiwi-server service` refuses it; the API's order for the machine's agent did not (a review)."""
        self.remember(units=["kn-vault"], sealed=None)
        for what in ("start", "restart"):
            with self.assertRaisesRegex(KiwiError, "vault went to medlar: it does not start on quince"):
                self.c.order("quince", what, "kn-vault")
        self.assertEqual(self.c.order("quince", "stop", "kn-vault")["what"], "stop")
        self.assertEqual(self.c.order("quince", "restart", "kn-git")["what"], "restart")

    def test_where_the_old_data_is_kept_is_in_the_audit_log(self):
        path = "/srv/v.kept-20261223-1010"
        for _ in range(2):
            self.c._note_kept("quince", ("standby_kept=vault 1000000 %s\n" % path).encode())
        entries = self.c.audit_tail(10)
        self.assertEqual([(e["what"], e["host"]) for e in entries], [("quince keeps its own data of vault from before in " + path, "quince")])
        got = auditwords.said(entries[0])
        self.assertEqual((got["title"], got["line"], got["info"]), ("Old data kept", "vault on quince, for 14 days", path))
        self.c._note_kept("quince", b"up 1\n")
        self.assertNotIn("standby_kept", fleetstate.read(self.c.fleet_dir))

    def test_who_may_start_it(self):
        self.assertEqual((may.JOBS["switch-gone"], may.JOBS["service"]["start-anyway"]), ("settings", "settings"))


class TestAgent(Base):
    def setUp(self):
        super().setUp()
        self.gate = os.path.join(self.tmp, "gate")
        write(self.gate, '#!/bin/bash\necho "$*" >> %s/said\n[ "$1" != lines ] || echo "vault closed medlar kn-vault"\n' % self.tmp)
        os.chmod(self.gate, 0o755)
        commands(os.path.join(self.tmp, "bin"), logger="exit 0")

    def fn(self, name):
        return re.search(r"^%s\(\) \{.*?^\}$" % name, agent.SCRIPT, re.S | re.M).group(0)

    def word(self, what, at=None, key=KEY, name="quince", waited=0):
        at = int(at or time.time())
        write(self.tmp + "/answer", "standby vault %s %d %s\n" % (what, at, agent.standby_signature(key, name, "vault", what, at)))
        # (its sig with the HMAC it calls: the key never on a command line, unitsh.HMAC; as test_zone takes it)
        head = unitsh.HMAC + "\n" + re.search(r"(?m)^sig\(\) \{.*\}", agent.SCRIPT).group(0)
        write(self.tmp + "/key", KEY)
        r = subprocess.run(["bash", "-c", "NAME=quince\nd=%s\n" % self.tmp + head + "\n" +
                            "asked=$(($(cut -d. -f1 /proc/uptime) - %d))\n" % waited + self.fn("standby_word") + "\nstandby_word %s/answer" % self.tmp],
                           env=dict(os.environ, PATH=self.tmp + "/bin:" + os.environ["PATH"], KIWI_GATE_BIN=self.gate), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        p = self.tmp + "/said"
        out = util.read_text(p).splitlines() if os.path.exists(p) else []
        if out:
            os.remove(p)
        return out

    def test_only_a_fresh_word_signed_for_this_machine_counts(self):
        self.assertEqual(self.word("may"), ["open vault said by the control node"])
        self.assertEqual([x.strip() for x in self.word("no::")], ["close vault said by the control node"])
        self.assertEqual(self.word("no:77:lychee"), ["close vault said by the control node 77 lychee"])     # (since when it runs there)
        # an answer that lay here while an order ran: its standby may have the app since (a review, 25 Dec 2026). By this machine's
        # own uptime, and by the clocks as far as they go: in less than the three minutes of silence that a start there waits for
        self.assertEqual(self.word("may", at=time.time() - 200), [])
        self.assertEqual(self.word("may", waited=70), [])
        self.assertEqual(len(self.word("no::", at=time.time() - 200, waited=200)), 1)                  # (that it may not run is no danger)
        self.assertEqual(self.word("may", at=time.time() - 90, waited=30), ["open vault said by the control node"])
        self.assertEqual(self.word("may", key="another"), [])
        self.assertEqual(self.word("may", name="medlar"), [])
        self.assertEqual(self.word("maybe"), [])

    def test_pieces_from_before_the_take_do_not_stop_the_app_on_its_standby(self):
        """A control node that lost its last change has pieces that only keep the app ready there."""
        new = os.path.join(self.tmp, "new")
        os.makedirs(os.path.join(self.tmp, "standby", "state"))

        def refused(ready):
            write(os.path.join(new, "stack.sh"), "KS_STACK_READY=(%s)\n" % ready)
            r = subprocess.run(["bash", "-c", self.fn("before_take") + '\nbefore_take %s && echo "$engine_said"' % new],
                               env=dict(os.environ, KIWI_STANDBY_DIR=self.tmp + "/standby"), capture_output=True, text=True)
            return r.stdout.strip()
        self.assertEqual(refused("'kn-vault'"), "")
        write(os.path.join(self.tmp, "standby", "state", "vault.taken"), "quince.home 1 kn-vault\n")
        self.assertEqual(refused("'kn-git kn-vault'"), "they are from before vault was started here")
        self.assertEqual(refused("'kn-git'"), "")

    def test_the_standby_of_an_app_that_went_elsewhere_lets_go_of_it(self):
        pull = os.path.join(self.tmp, "pull")
        write(pull, '#!/bin/bash\necho "$*" >> %s/said\n' % self.tmp)
        os.chmod(pull, 0o755)
        with mock.patch.dict(os.environ, {"KIWI_PULL_BIN": pull}):
            self.assertEqual(self.word("leave:quince.home"), ["--leave vault quince.home"])
            self.assertEqual(self.word("leave:quince.home", key="another"), [])
            os.remove(self.gate)                        # (it has no gate of its own: none of its apps has a warm standby)
            self.assertEqual((self.word("leave:quince.home"), self.word("may"), self.word("no:5:medlar")), (["--leave vault quince.home"], [], []))
        text = agent.SCRIPT
        self.assertLess(text.index('standby_word "$resp"'), text.index('/heard"'))          # (heard: after it did what it was told)

    def test_pieces_that_do_not_know_where_an_app_went_are_left(self):
        """A control node restored from a network backup of before the warm standby: its pieces have the app on the machine it left, and
        nothing of it on the one that runs it (a review)."""
        on, new = os.path.join(self.tmp, "standby"), os.path.join(self.tmp, "new")
        os.makedirs(os.path.join(on, "state"))
        os.makedirs(new)

        def refused(runs):
            write(os.path.join(new, "stack.sh"), "KS_STACK_READY=()\nKS_STACK_SERVICES=(%s)\n" % runs)
            r = subprocess.run(["bash", "-c", self.fn("before_take") + '\nbefore_take %s && echo "$engine_said"' % new],
                               env=dict(os.environ, KIWI_STANDBY_DIR=on), capture_output=True, text=True)
            return r.stdout.strip()
        write(os.path.join(on, "state", "vault.taken"), "quince.home 1 kn-vault\n")
        self.assertEqual(refused("'kn-git'"), "")               # (no gate here: nobody could tell this machine that it went on from here)
        write(os.path.join(on, "gate.conf"), "runtime podman\nvault quince kn-vault\n")
        self.assertEqual(refused("'kn-git'"), "they are from before vault was started here")
        self.assertEqual(refused("'kn-git' 'kn-vault'"), "")
        os.remove(os.path.join(on, "state", "vault.taken"))
        write(os.path.join(on, "state", "vault.went"), "medlar 77 kn-vault\n")
        self.assertEqual(refused("'kn-git' 'kn-vault'"), "they are from before vault went to medlar")
        self.assertEqual(refused("'kn-git'"), "")


class TestAMoveBesideAStandby(Base):
    """An app with a warm standby goes to another machine than that (`kiwi-server move`)."""
    network = tk.TestRecovery.network

    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        raw = self.network().raw["hosts"]
        quince = dict(raw["quince"], node=dict(raw["quince"]["node"], modules=["vpn-client", "reverse-proxy", "backup"], backup={"servers": ["https://backup.lychee.kiwi"]}))
        self.f = self.network(papaya=dict(raw["papaya"], keep_ready={"vault": "medlar"}), quince=quince,
                              medlar={"network": {"address": "192.168.2.62/24"}, "role": "node", "node": dict(raw["quince"]["node"], modules=["vpn-client", "reverse-proxy"])})
        self.away, self.did, self.fails = {"papaya"}, [], ()

    def go(self, *more):
        def run(tgt, script, data=None, **kw):
            name = tgt[5:]
            if name in self.away:
                raise KiwiError("ssh: connect to host %s port 22: No route to host" % name)
            if "kiwi-gone" in script:
                self.did.append("%s leaves it" % name)
                return b"kiwi-gone\n"
            return b""

        def main(argv):
            self.did.append(" ".join(argv[:1] + argv[2:]))
            return 1 if argv[2:3] == list(self.fails) else 0
        out, err = io.StringIO(), io.StringIO()
        args = cli.build_parser().parse_args(["move", self.f.path, "vault", "papaya", "quince", "--gone"] + list(more))
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", run), \
                mock.patch.object(cli, "restore_from", lambda *a, **k: ""), mock.patch.object(cli, "main", main), \
                mock.patch.object(cli, "changed_since_apply", lambda *a, **k: []), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                args.fn(args)
            except (KiwiError, SystemExit) as e:
                self.did.append("failed: %s" % e)
        return out.getvalue()

    def stale(self):
        return cli.fleet_state(config.Fleet.load(self.f.path)).get(ps.STALE)

    def test_its_standby_lets_go_of_it_before_it_starts_elsewhere(self):
        self.go("--yes")
        self.assertEqual((self.did[:2], self.stale()), (["medlar leaves it", "apply quince"], None))

    def test_a_standby_that_is_away_too_is_said_and_waits_for_its_apply(self):
        self.away.add("medlar")
        self.assertIn("medlar, its warm standby, is unreachable too: apply it before papaya is back, or vault may start on papaya as well", self.go())
        self.assertEqual((self.did, self.stale()), ([], None))
        self.go("--yes")
        self.assertEqual((self.did[0], self.stale()), ("apply quince", {"medlar": {"vault": "papaya.kiwi"}}))
        # what its agent brings does not end its copying: it counts as changed until an apply over SSH did
        f = config.Fleet.load(self.f.path)
        r = cli.Renderer(f, self.roles, os.path.join(self.tmp, "out"), None, self.ms)
        with mock.patch.object(cli, "host_print", side_effect=KiwiError("as it is")):
            self.assertIn("medlar", cli.since_apply(f, self.roles, r)[0])
        cli.change_state(f, lambda s: ps.told(s, "medlar"))
        self.assertIsNone(self.stale())

    def test_a_move_that_fails_gives_the_standby_its_app_back(self):
        self.fails = ("quince",)
        self.go("--yes")
        self.assertEqual(self.did[:4], ["medlar leaves it", "apply quince", "apply quince", "apply medlar"])

    def test_a_machine_that_is_removed_was_a_warm_standby(self):
        """Its app started on medlar for good, then the dead machine goes: medlar kept naming it, and every apply was refused."""
        left = yaml.safe_load(cli.file_without(self.f, "medlar", {}))
        self.assertEqual((ps.errors(config.Fleet(self.f.path, left), self.roles), left["hosts"]["papaya"].get("keep_ready")), ([], None))

    def test_no_restore_over_what_is_still_to_be_kept(self):
        cli.change_state(self.f, lambda s: ps.begin(s, "papaya", "vault", to="medlar", at=1, gone=True, sealed=True))
        self.away = set()
        args = cli.build_parser().parse_args(["backups", self.f.path, "papaya", "vault", "--restore"])
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@x"), mock.patch.object(remote, "run", return_value=b""), \
                mock.patch.object(remote, "run_stream", lambda *a, **k: self.did.append("restored") or 0):
            with self.assertRaisesRegex(KiwiError, "vault went to medlar"):
                args.fn(args)
        self.assertEqual(self.did, [])

    def test_the_newest_backup_counts_by_this_clock(self):
        """papaya's clock is an hour behind: its backup of a minute ago passed for one from before the replica (a review)."""
        now = time.time()
        cli.record_backed_up(self.f, {"host": "papaya", "ok": True, "facts": {"backup": {"last": int(now - 3660), "age": 60}}})
        self.assertLess(abs(cli.fleet_state(self.f)["backup_last"]["papaya"] - (now - 60)), 10)


class TestWhatIsShown(unittest.TestCase):
    NOW = 1700000000

    def record(self, name, ok, listed=None, facts_=None, **said):
        row = dict({"role": "node", "phase": "applied", "applied": 1, "modules": ["vault"], "hostname": name + ".home"}, **(listed or {}))
        return ui.machine(name, row, dict({"ok": ok, "state": "ok" if ok else "down", "facts": facts_ or {}, "problems": [] if ok else [
            facts.problem("bad", "unreachable", "unreachable")]}, **said), last_seen=self.NOW - 600)

    def pair(self, copied=660, backup=40000, asks=("vault",), docker=False, half=False, other=True, **more):
        known = {"asks": list(asks), "docker": docker, "backup": self.NOW - backup if backup else None, "started": []}
        q = self.record("quince", False, {"keep_ready": {"vault": "medlar"}, "standby": dict(known, **more)})
        k = {"part": "vault", "age": 60, "copied": self.NOW - copied if copied else None}
        m = self.record("medlar", other, facts_={"standby": [dict(k, half=True) if half else k], "backup": {"last": None, "age": None}})
        q["starts"] = ps.offers(q, {"quince": q, "medlar": m}, now=self.NOW)
        return q, m

    def test_when_a_person_may_start_it_and_why_not(self):
        why = lambda **kw: (lambda x: (x["can"], x["why"]))(self.pair(**kw)[0]["starts"][0])                     # noqa: E731
        self.assertEqual(why(), (True, ""))
        self.assertEqual(why(backup=None), (True, ""))
        self.assertEqual(why(other=False)[1], "medlar is unreachable too")
        self.assertEqual(why(asks=())[1], "Not applied since it has one")
        self.assertEqual(why(docker=True)[1], "Docker starts it at every boot")
        self.assertEqual(why(copied=None)[1], "No whole replica on medlar")
        self.assertEqual(why(half=True)[1], "Its replica was cut off halfway")
        self.assertRegex(why(copied=50000)[1], r"^Replica from .+, older than the backup$")
        q, m = self.pair()
        self.assertEqual(ps.offers(dict(q, last_seen=self.NOW - 60), {"medlar": m}, now=self.NOW)[0]["why"], "Heard a moment ago")
        for still in ({"ok": True}, {"locked": True}, {"state": "restarting"}, {"answered": False}, {"phase": "install"}):
            self.assertEqual(ps.offers(dict(q, **still), {"medlar": m}, now=self.NOW), [], still)

    def test_the_button_asks_with_the_copys_age_and_what_is_lost(self):
        q, _m = self.pair()
        rows = next(p for p in ui.machine_overview(q) if p.get("key") == "standby")["rows"]
        b = rows[0]["buttons"][0]
        self.assertEqual((rows[0]["title"], b["label"], b["do"], b["ask"][0], b["ask"][2]),
                         ("vault", "Start on medlar", "switch-gone:vault:quince", "Start vault on medlar?", "Start"))
        self.assertEqual(b["ask"][1], "Its replica is from %s: what quince wrote after that is lost (kept there for 14 days). If vault still runs on "
                         "quince, switch quince off first: nobody can see that from here, and what it writes is lost. When quince answers, it "
                         "becomes the warm standby." % ps.clock_words(self.NOW - 660))
        self.assertEqual((rows[1]["title"], rows[1]["buttons"][0]["do"]), ("Newest backup", "move-gone:quince"))
        # a standby without the backup app: quince does not become its standby (as Kiwi Server has the machines too: by name, a report)
        bare = {"medlar": {"ok": True, "facts": {"standby": _m["facts"]["standby"]}}}
        said = ui.start_there(ps.offers(q, bare, now=self.NOW)[0])["ask"][1]
        self.assertIn("(it stays there)", said)
        self.assertIn("When quince answers, it no longer runs vault.", said)
        # the copy is no good: why, and the backup with its age beside it
        q, _m = self.pair(half=True)
        for parts, move in ((ui.machine_overview(q), 1), (ui.machine_backups(q, {"move_to": {"quince": ["medlar"]}}), 0)):   # (Move app is there)
            rows = next(p for p in parts if p.get("key") == "standby")["rows"]
            self.assertEqual([(r["title"], len(r.get("buttons") or [])) for r in rows], [("vault", 0), ("Newest backup", move)])
        own = next(p for p in ui.machine_backups(q, {}) if p.get("key") == "backups")["rows"]
        self.assertEqual([r["title"] for r in own], ["Backup from %s" % ps.clock_words(self.NOW - 40000)])       # (it said "Not backed up")
        form = next(p for p in ui.machine_backups(q, {"move_to": {"quince": ["medlar"]}}) if p.get("kind") == "form")
        self.assertTrue(next(f for f in form["fields"] if f["name"] == "gone")["value"])          # (the page's way from the backup)

    def test_files_that_came_in_part_are_in_the_row_and_in_the_question(self):
        q, m = self.pair()
        k = m["facts"]["standby"][0]
        for newer in (True, False):
            k.update(files=self.NOW - 600, newer=newer)
            x = ps.offers(q, {"medlar": m}, now=self.NOW)[0]
            at = ps.clock_words(self.NOW - 600)
            self.assertTrue(x["can"])
            self.assertEqual(ui.replica_line(x), "Replica from %s on medlar, files in part from %s" % (ps.clock_words(self.NOW - 660), at))
            self.assertIn(" Its files were copied in part at %s%s. If vault still runs" % (at, " and are newer than the database" if newer else ""), ui.start_there(x)["ask"][1])
        # as medlar reports it, by the clock here: its own is an hour behind
        f = facts.parse("now=1000\nstandby_files=vault 940 database\nstandby_files=git 930\nstandby=vault 100\nstandby=git 100\nstandby=mail 100\n", 4600)
        self.assertEqual([(x["part"], x.get("files"), x.get("newer")) for x in f["standby"]], [("vault", 4540, True), ("git", 4530, False), ("mail", None, None)])

    def test_overviews_row_has_it_too(self):
        q, m = self.pair()
        row = ui.problem_rows([("quince", q["problems"][0])], True, {"quince": q["starts"]})[0]
        self.assertEqual((row["buttons"][0]["label"], row["buttons"][0]["ask"][0]), ("Start vault…", "Start vault on medlar?"))     # (which app: said)
        two = q["starts"] + [dict(q["starts"][0], part="cloud")]
        self.assertEqual(ui.problem_rows([("quince", q["problems"][0])], True, {"quince": two})[0]["buttons"][0]["do"], "/hosts/quince")
        self.assertNotIn("Start vault", json.dumps(ui.problem_rows([("quince", q["problems"][0])], True, {"quince": [dict(q["starts"][0], can=False)]})))

    def test_one_that_was_started_and_one_that_was_cut_off(self):
        rec = {"part": "vault", "to": "medlar", "at": self.NOW, "copied": self.NOW - 660, "gone": True, "done": True, "tries": 1, "folders": ["/srv/v"]}
        rows = ui.standby_app_rows(self.pair(started=[rec])[0])
        self.assertEqual([(r["title"], r["go"]) for r in rows], [("vault on medlar", "/hosts/medlar")])
        self.assertIn("stays there, for 14 days at least", rows[0]["info"])
        rows = ui.standby_app_rows(self.pair(started=[dict(rec, done=None)])[0])
        self.assertEqual([(r["title"], r["sub"], r["buttons"]) for r in rows], [("vault: start cut off", "Nothing runs it now", rows[0]["buttons"])])
        self.assertEqual(rows[0]["buttons"][0]["do"], "switch-gone:vault:quince")               # (without a control node nobody else goes on with it)
        # an ordinary switchover waits for quince, which has to stop the app first; a person can start it all the same
        r = ui.standby_app_rows(self.pair(started=[dict(rec, done=None, gone=False)])[0])[0]
        self.assertEqual((r["title"], r["sub"], r["buttons"][0]["do"]), ("vault: switchover cut off", "Goes on when quince answers", "switch-gone:vault:quince"))
        self.assertEqual(r["buttons"][0]["ask"][1], "Its switchover was cut off, and what quince wrote after the last copy is lost. If vault still runs on "
                         "quince, switch quince off first: nobody can see that from here, and what it writes is lost.")
        m = self.pair(started=[dict(rec, done=None, gone=False)])[0]
        r = ui.standby_app_rows(dict(m, ok=True))[0]
        self.assertEqual((r["sub"], r["buttons"][0]["label"], r["buttons"][0]["do"]), ("Nothing runs it now", "Switch over", "switch:vault:quince"))

    def test_an_app_that_waits_is_said_with_its_button(self):
        text = "now=1700000000\nuptime=900\napplied=1 x\ngate=vault closed medlar kn-vault\n"
        f = facts.parse(text, local_now=1700000000)
        self.assertEqual(f["gate"], [{"part": "vault", "waits": True, "standby": "medlar", "containers": ["kn-vault"]}])
        state, problems, _notes = facts.assess(f)
        p = next(x for x in problems if x["key"] == "standby-waits")
        self.assertEqual((state, ui.in_words(p)), ("bad", "vault waits · Standby and control node silent"))
        b = ui.problem_actions("quince", p)[0]
        self.assertEqual((b["label"], b["do"], b["ask"][0]), ("Start anyway…", "container:start-anyway:kn-vault:quince", "Start vault on quince anyway?"))
        # it went to its standby: this machine's apply comes, and nobody should start it here
        f["gate"][0]["runs_on"] = "medlar"
        _state, problems, notes = facts.assess(f)
        self.assertNotIn("standby-waits", [x.get("key") for x in problems])
        self.assertIn("vault on medlar", [n["title"] for n in facts.details(notes)])

    def test_where_its_own_data_lies(self):
        f = facts.parse("now=1700000000\nuptime=90000\napplied=1 x\nstandby_kept=vault 1699990000 /srv/v.kept-20231114-1\n", local_now=1700000000)
        n = next(x for x in facts.details(facts.assess(f)[2]) if x["title"] == "Old data kept")
        self.assertEqual(n["info"], "/srv/v.kept-20231114-1")
        self.assertRegex(n["line"], r"^vault, until \d\d \w+$")

    def test_several_of_one_part_are_one_row(self):
        f = facts.parse("now=1700000000\nuptime=90000\napplied=1 x\nstandby_kept=vault 1699990000 /srv/v.kept-2\nstandby_kept=vault 1699500000 /srv/v.kept-1\n"
                        "standby_kept=paste 1699990000 /srv/p.kept-1\n", local_now=1700000000)
        notes = facts.assess(f)[2]
        rows = [x for x in facts.details(notes) if x["title"] == "Old data kept"]
        self.assertEqual([x["line"].split(",")[0] for x in rows], ["vault", "paste"])
        self.assertRegex(rows[0]["line"], r"^vault, 2 folders, the last until 2\d Nov$")
        self.assertRegex(rows[0]["info"], r"^/srv/v\.kept-1 until 2\d Nov, /srv/v\.kept-2 until 2\d Nov$")
        self.assertIn(rows[0]["info"], next(str(n) for n in notes if "vault" in n))


if __name__ == "__main__":
    unittest.main()
