"""An app started on its warm standby while its machine does not answer (`kiwi-server switchover --gone`, backlog 291), and
that it never runs twice (partstandby.py, "Never twice"): the gate on the machine it left, run here with stand-ins for
systemctl and ssh, in every order the two machines and the control node can come back in; what the command asks and
refuses; what the control node answers a machine that is back; what each place shows."""
import contextlib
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
                        partmove, partstandby as ps, remote, ui, util)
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
        commands(self.bin, logger="exit 0", systemctl='echo "$*" >> %s/said\n[ "$1" != is-active ] || cat %s/active 2>/dev/null' % (tmp, tmp))
        self.env = {"PATH": self.bin + ":/usr/bin:/bin", "KIWI_STANDBY_DIR": tmp + "/standby", "KIWI_GATE_RUN": self.run_dir,
                    "KIWI_SYSTEMD_DIR": self.units, "KIWI_PROFILE_DIR": tmp + "/profile.d"}

    def here(self, text):
        return (text.replace("/etc/kiwi-server/standby", self.t + "/standby").replace("/usr/local/sbin/kiwi-standby", self.t + "/sbin/kiwi-standby")
                .replace(ps.MAY, self.run_dir + "/may").replace("/run/kiwi-server", self.run_dir).replace("/run/kiwi-standby.lock", self.t + "/lock"))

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
        return out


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
        for bad in ("may vault; id", "may vault x", "start vault", "open vault", "may ../vault", "no"):
            self.assertNotEqual(ask(bad, "medlar"), 0, bad)
        self.assertFalse(self.m.starts("kn-vault"))
        self.assertEqual(ask("may vault", "medlar"), 0)
        self.assertTrue(self.m.starts("kn-vault"))
        self.assertEqual(ask("no vault", "medlar"), 0)
        self.assertFalse(self.m.starts("kn-vault"))

    def pull(self, ssh="exit 0", **env):
        commands(self.m.bin, ssh='echo "${@: -2}" >> %s/words\n%s' % (self.tmp, ssh), rsync='echo "${@: -1}" >> %s/copied\nsleep ${TAKES:-0}\nexit ${RC:-0}' % self.tmp)
        r = self.m.sh(ps.PULL, **env)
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
        self.assertLess(time.time() - int(util.read_text(self.state("vault.seen"))), 60)
        os.remove(self.state("vault.seen"))
        self.pull(ssh="exit 255", RC="255")
        self.assertFalse(os.path.exists(self.state("vault.seen")))         # it did not answer
        # taken: never again, nothing is fetched over the app, and the machine hears it until it has heard it
        write(self.state("vault.taken"), "quince.home 1 kn-vault\n")
        write(self.state("vault.tell"), "quince.home\n")
        self.assertEqual(self.pull(ssh="exit 255"), [["no vault"], []])
        self.assertEqual(self.pull(), [["no vault"], []])
        self.assertEqual(self.pull(), [[], []])
        self.assertTrue(os.path.exists(self.state("vault.taken")))

    def test_the_word_goes_on_while_a_big_one_is_copied(self):
        """The timer starts no second run while one goes on: a machine that came back waited for its word until another
        machine's big database was here (25 Dec 2026)."""
        write(self.tmp + "/standby/pull.conf", "cloud lime.home /srv/c %s/c bulk\nvault quince.home /srv/v %s/v bulk\n" % (self.tmp, self.tmp))
        words = self.pull(TAKES="1.2", KIWI_STANDBY_WORDS="0.3")[0]
        self.assertGreaterEqual(words.count("may vault"), 3, words)
        self.assertEqual(self.pull()[0], ["may cloud", "may vault"])             # (and nothing of it is left: the next one has the lock)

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

    def seal(self, ssh="exit 255", run="one"):
        commands(self.m.bin, ssh=ssh)
        r = self.m.sh(ps.seal_script("vault", "quince.home", ["kn-vault"], run))
        return r.stdout.strip()

    def test_the_take_is_one_step_under_the_lock_of_the_copies(self):
        conf = "vault quince.home /srv/v /srv/v bulk\ngit quince.home /srv/g /srv/g bulk\n"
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
        conf, taken = "vault quince.home /srv/v /srv/v bulk\n", self.state("vault.taken")
        write(self.tmp + "/standby/pull.conf", conf)
        write(self.state("vault.ok"), "%d\n" % (time.time() - 300))
        self.assertEqual(self.seal(run="one"), "kiwi-taken")
        self.assertEqual(self.m.sh(ps.unseal_script("vault", "two")).stdout.strip(), "kiwi-left")         # (not its own)
        self.assertTrue(os.path.exists(taken))
        self.assertEqual(self.seal(run="two"), "kiwi-taken")            # the same start again, after the first one was cut off
        self.assertEqual(self.m.sh(ps.unseal_script("vault", "one")).stdout.strip(), "kiwi-left")         # (the second one builds on it)
        self.assertEqual((os.path.exists(taken), util.read_text(self.tmp + "/standby/pull.conf")), (True, ""))
        os.remove(taken)
        # and one that comes while the first is in the middle of it, behind the lock: before pull.conf says no
        script = ps.seal_script("vault", "quince.home", ["kn-vault"], "two").replace(
            "flock -w 180 9 ||", "echo 'quince.home 1 kn-vault' > \"$d/state/$p.taken\"; echo one > \"$d/state/$p.run\"; flock -w 180 9 ||")
        self.assertEqual(self.m.sh(script).stdout.strip(), "kiwi-taken")
        self.assertEqual(util.read_text(self.state("vault.run")).split(), ["one", "two"])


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
    BACK = 'rm -f "$d/state/$p.tell" "$d/state/$p.lines" "$d/state/$p.taken"'          # (partstandby.UNSEAL)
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
        self.sealed = "kiwi-taken"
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
        self.assertFalse([s for _t, s in self.ran if "kiwi-stack ready start" in s or ".taken" in s and "kiwi-now" not in s])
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
                  "Then vault still runs there until it is reachable again", "--gone --yes"):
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
              json.dumps({"server": {"publicKey": "S"}, "clients": {"1": {"name": "papaya.kiwi", "publicKey": key}}}))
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
        self.assertEqual((self.state().get(ps.TAKEN), self.state().get(ps.LEFT), self.applied), (None, {"lychee": 1}, []))
        # given again when it answers: nothing is in its way
        self.on.clear()
        rc, said = self.go("--yes")
        self.assertEqual(rc, 0, said)

    def test_a_machine_that_would_start_it_again_is_refused(self):
        cli.change_state(self.f, lambda s: s.pop(ps.GATED))
        self.refused("papaya would start vault again when it comes back, and it would run twice: it was not applied since vault got "
                     "its warm standby")

    def test_it_starts_there_and_the_machine_that_is_gone_is_remembered(self):
        seen = {}

        def sealing():
            seen["before"] = self.state()[ps.TAKEN]["papaya/vault"]
            seen["file"] = util.read_text(self.f.path)
            return b"kiwi-taken\n"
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
        self.sealed, reports = "kiwi-taken", os.path.join(self.tmp, "reports")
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

    def test_an_ordinary_one_that_was_cut_off_is_given_again(self):
        """Its app is stopped and nothing runs it: the same command, with --gone or without it, brings it to its end."""
        class Cut(BaseException):
            pass

        def cut(*a, **k):
            raise Cut()

        def switch(*more):
            args = cli.build_parser().parse_args(["switchover", self.f.path, "vault", "papaya", "--yes"] + list(more))
            self.ran[:] = []
            with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", self.remote), \
                    mock.patch.object(cli, "changed_since_apply", lambda *a, **k: ["lychee", "papaya"]), \
                    mock.patch.object(cli, "main", lambda argv: self.applied.append(argv) or 0), contextlib.redirect_stdout(io.StringIO()):
                args.fn(args)
            return ["fetch" if "--last vault" in s else "stop" for t, s in self.ran if "--last vault" in s or t == "core@papaya" and "systemctl stop" in s]
        self.away = False
        self.on[ps.AGE] = lambda: b"vault 20\n"
        for more in ((), ("--gone",)):
            for ready, did in ((b"", ["stop", "fetch"]), (b"kiwi-not-ready\n", ["stop"])):
                with self.subTest(more=more, ready=ready):
                    cli.change_state(self.f, lambda s: s.pop(ps.TAKEN, None))
                    write(self.f.path, self.before)
                    self.on.pop("kiwi-not-ready", None)
                    with mock.patch.object(partmove, "write_fleet", cut), self.assertRaises(Cut):
                        switch()
                    self.on["kiwi-not-ready"] = lambda ready=ready: ready         # (does lychee still fetch it?)
                    self.assertEqual(switch(*more), did)
                    self.assertIn("vault", yaml.safe_load(util.read_text(self.f.path))["hosts"]["lychee"]["node"]["modules"])
                    self.assertTrue(self.state()[ps.TAKEN]["papaya/vault"]["done"])

    def test_an_ordinary_switchover_is_remembered_the_same(self):
        self.away, seen = False, {}
        self.on["sed -i '/^vault /d'"] = lambda: seen.setdefault("rec", self.state()[ps.TAKEN]["papaya/vault"]) and b""
        self.on[ps.AGE] = lambda: b"vault 20\n"
        args = cli.build_parser().parse_args(["switchover", self.f.path, "vault", "papaya", "--yes"])
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", self.remote), \
                mock.patch.object(cli, "changed_since_apply", lambda *a, **k: ["lychee", "papaya"]), \
                mock.patch.object(cli, "main", lambda argv: self.applied.append(argv) or 0), contextlib.redirect_stdout(io.StringIO()):
            args.fn(args)
        self.assertEqual((seen["rec"]["gone"], seen["rec"]["to"]), (False, "lychee"))
        self.assertFalse(ps.may_run(yaml.safe_load(self.before), self.state(), "papaya", "vault"))
        self.assertIn("papaya", [a for argv in self.applied for a in argv[2:]])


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
        self.assertEqual([x[2] for x in self.answer(how="open")], ["no"])    # it never went down: it stops
        said = [e["what"] for e in self.c.audit_tail(10)]
        self.assertEqual(said, ["quince still ran vault, which runs on medlar now: stopped there"])
        self.answer(how="open")
        self.assertEqual(len(self.c.audit_tail(10)), 1)                     # (said once)
        self.assertEqual(auditwords.said({"what": said[0], "host": "quince"})["title"], "vault ran twice")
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
        self.assertEqual([x[2] for x in self.answer(how="open")], ["no"])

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

    def word(self, what, at=None, key=KEY, name="quince"):
        at = int(at or time.time())
        write(self.tmp + "/answer", "standby vault %s %d %s\n" % (what, at, agent.standby_signature(key, name, "vault", what, at)))
        head = re.search(r"^sig\(\) \{.*\}$", agent.SCRIPT, re.M).group(0)
        write(self.tmp + "/key", KEY)
        r = subprocess.run(["bash", "-c", "NAME=quince\nd=%s\n" % self.tmp + head + "\n" +
                            self.fn("standby_word") + "\nstandby_word %s/answer" % self.tmp],
                           env=dict(os.environ, PATH=self.tmp + "/bin:" + os.environ["PATH"], KIWI_GATE_BIN=self.gate), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        p = self.tmp + "/said"
        out = util.read_text(p).splitlines() if os.path.exists(p) else []
        if out:
            os.remove(p)
        return out

    def test_only_a_fresh_word_signed_for_this_machine_counts(self):
        self.assertEqual(self.word("may"), ["open vault said by the control node"])
        self.assertEqual(self.word("no"), ["close vault said by the control node"])
        self.assertEqual(self.word("may", at=time.time() - 400), [])           # an answer of minutes ago, kept back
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
        self.assertEqual(b["ask"][1], "Its replica there is from %s, 60 s before quince was last heard. Lost: what was written on quince after "
                         "that (kept there for 14 days). Its newest backup is from %s. quince must not run vault again: when it answers, it "
                         "becomes the warm standby. If quince only lost its connection, vault still runs there: switch it off first."
                         % (ps.clock_words(self.NOW - 660), ps.clock_words(self.NOW - 40000)))
        self.assertEqual((rows[1]["title"], rows[1]["buttons"][0]["do"]), ("Newest backup", "move-gone:quince"))
        # a standby without the backup app: quince does not become its standby (as Kiwi Server has the machines too: by name, a report)
        bare = {"medlar": {"ok": True, "facts": {"standby": _m["facts"]["standby"]}}}
        said = ui.start_there(ps.offers(q, bare, now=self.NOW)[0])["ask"][1]
        self.assertIn("(it stays there)", said)
        self.assertNotIn("becomes the warm standby", said)
        # the copy is no good: why, and the backup with its age beside it
        q, _m = self.pair(half=True)
        for parts, move in ((ui.machine_overview(q), 1), (ui.machine_backups(q, {"move_to": {"quince": ["medlar"]}}), 0)):   # (Move app is there)
            rows = next(p for p in parts if p.get("key") == "standby")["rows"]
            self.assertEqual([(r["title"], len(r.get("buttons") or [])) for r in rows], [("vault", 0), ("Newest backup", move)])
        own = next(p for p in ui.machine_backups(q, {}) if p.get("key") == "backups")["rows"]
        self.assertEqual([r["title"] for r in own], ["Backup from %s" % ps.clock_words(self.NOW - 40000)])       # (it said "Not backed up")
        form = next(p for p in ui.machine_backups(q, {"move_to": {"quince": ["medlar"]}}) if p.get("kind") == "form")
        self.assertTrue(next(f for f in form["fields"] if f["name"] == "gone")["value"])          # (the page's way from the backup)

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
        self.assertEqual([(r["title"], r["sub"], r["buttons"]) for r in rows], [("vault: start cut off", "It goes on within minutes", [])])
        rows = ui.standby_app_rows(self.pair(started=[dict(rec, done=None, tries=ps.TRIES)])[0])
        self.assertEqual(rows[0]["buttons"][0]["do"], "switch-gone:vault:quince")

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


if __name__ == "__main__":
    unittest.main()
