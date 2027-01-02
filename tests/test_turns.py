"""Two masters in use, one after the other in their own maintenance windows (turns.py; backlog 211). The scripts run as bash with
stand-ins for podman and the clock; in network namespaces, with a real link: tests/drills/master-windows-netns.py."""
import os
import re
import subprocess
import sys
import unittest

import jinja2

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import careful, facts, roles as rolesmod, targets, turns, util, windows  # noqa: E402
from kiwiserver.targets.coreos import install as coreos  # noqa: E402
from test_firmware import BASE  # noqa: E402
from test_kiwiserver import Base, write  # noqa: E402

LIST = "at %d\\n10.8.0.5 1\\n10.8.0.6 20\\nend\\n"
PODMAN = r'''#!/bin/bash
# this master's containers; what the other one says lies in files: list, dns, leaving, turn
d=%s
echo "podman $*" >> $d/calls
case "$*" in
"inspect -f x km-pihole") exit $(cat $d/nodns 2>/dev/null || echo 0) ;;
"inspect -f {{.State.Running}} km-pihole") [ -e $d/stopped ] && echo false || echo true ;;
"exec km-vpn-server timeout"*) if [ -x $d/peer/tell ]; then $d/peer/tell; else printf "$(cat $d/list 2>/dev/null)"; fi ;;
"exec km-vpn-server cat /dev/shm/kiwi-masters/heard") if [ -x $d/tell ]; then $d/tell; else printf "$(cat $d/mine)"; fi ;;
"exec km-vpn-server cat /etc/wireguard/masters.state") cat $d/state 2>/dev/null ;;
*"dig "*" _kiwi-turn.kiwi @127.0.0.1") [ ! -e $d/mute ] && grep -h '^192' $d/docker/km-pihole/names/turn.hosts | cut -d' ' -f1 ;;
*"dig "*" _kiwi-turn-id.kiwi @"*) cat $d/turn_id 2>/dev/null ;;
*"dig "*" _kiwi-turn.kiwi @"*) [ ! -x $d/onturn ] || $d/onturn; cat $d/turn 2>/dev/null ;;
*"dig "*" pi.hole @"*) cat $d/dns 2>/dev/null ;;
*"dig "*" _kiwi-leaving.kiwi @"*) cat $d/leaving 2>/dev/null ;;
esac
'''


class TestTurns(Base):
    def net(self, masters=2, updates=None, gateb=None, target="debian", standby=False):
        gate = {"role": "master", "target": target, "master": self.master()}
        if standby:
            gate["standby"] = {"gate-c": {"endpoint": "203.0.113.9"}}
        hosts = {"gate": gate, "sh3": {"role": "bare", "target": target}}
        if masters == 2:
            hosts["gate-b"] = dict({"role": "master", "target": target, "master": self.master(mesh_subnet="10.9.0.0/16")}, **(gateb or {}))
        return self.fleet({"defaults": self.base_defaults(**({"updates": updates} if updates else {})), "hosts": hosts})

    def test_only_the_two_masters_in_use_wait_for_each_other(self):
        f = self.net(standby=True)
        self.assertEqual({n: getattr(turns.other(h), "name", None) for n, h in f.hosts.items()},
                         {"gate": "gate-b", "gate-b": "gate", "sh3": None, "gate-c": None})
        alone = self.net(masters=1).hosts["gate"]
        self.assertIsNone(turns.other(alone))
        run = subprocess.run(["bash", "-s", "restart", "0"], input=turns.script(alone), text=True, timeout=5)
        self.assertEqual(run.returncode, 0)
        for name, two in (("gate", True), ("gate-b", True), ("sh3", False), ("gate-c", False)):
            text = targets.window_restart_sh(f.hosts[name])
            self.assertEqual("master-turn.sh restart" in text, two, name)
            self.assertEqual(subprocess.run(["sh", "-n"], input=text, text=True).returncode, 0)
        # any other machine's script is the one it had: nothing of it waits for an apply
        self.assertEqual(targets.window_restart_sh(f.hosts["sh3"]), targets.window_restart_sh(self.net(masters=1).hosts["gate"]))
        self.assertIn('    [ -n "$who$job" ] || break\n', targets.window_restart_sh(f.hosts["sh3"]))
        self.assertIn("other=gate-b first=1 domain=kiwi last=2\n", turns.script(f.hosts["gate"]))
        self.assertIn("other=gate first=0 domain=kiwi last=22\n", turns.script(f.hosts["gate-b"]))

    def test_fedora_coreos_reboots_by_its_own_timer_there(self):
        """Zincati asks nobody whether the other master is up."""
        f = self.net(target="coreos")
        self.assertEqual({n: coreos.stages(h) for n, h in f.hosts.items()}, {"gate": True, "gate-b": True, "sh3": False})
        self.assertFalse(coreos.stages(self.net(masters=1, target="coreos").hosts["gate"]))

    def test_without_a_word_from_each_other_they_go_at_different_times(self):
        """The link between them is broken and both run: each takes the other one for gone."""
        def moments(f):
            return [windows.parse(h.updates())[1] + windows.parse(h.updates())[2] - turns.last(h) for h in (f.hosts["gate"], f.hosts["gate-b"])]
        a, b = moments(self.net())
        self.assertEqual((a - b), turns.APART)
        for time in ("03:30", "03:50", "03:52", "04:10", "03:10"):
            a, b = moments(self.net(gateb={"updates": {"time": time}}))
            self.assertGreaterEqual(abs(a - b), turns.APART, time)

    # ---- on the machine ------------------------------------------------------------------------------------------------
    def machine(self, name="gate", now=1_800_000_000, fast=1):
        """`fast`: each sleep of the script counts so many times (a whole window is 350 looks)."""
        d = self.d = os.path.join(self.tmp, name)
        for x in ("docker/km-pihole/names", "docker/km-vpn-server", "lib", "bin"):
            os.makedirs(os.path.join(d, x), exist_ok=True)
        write(d + "/stack.env", "STACK_DIR=%s/docker\nSTACK_PREFIX=km\nSTACK_RUNTIME=podman\n" % d)
        peer = ("gate-b", 2) if name == "gate" else ("gate", 1)
        write(d + "/docker/km-vpn-server/masters.conf", "# x\nname %s\naddress 10.8.0.%d\nendpoint b.example.org:51823\n" % peer)
        self.other_is(list=LIST % 500, dns="10.8.0.2\n", mine="at 9\n10.8.0.5 1\nend\n")
        write(d + "/now", str(now))
        for x, text in (("podman", PODMAN % d), ("date", "#!/bin/bash\ncat %s/now\n" % d),
                        ("sleep", "#!/bin/bash\necho $(( $(cat %s/now) + $1 * %d )) > %s/now\n[ ! -x %s/onsleep ] || %s/onsleep\n" % (d, fast, d, d, d)),
                        ("systemctl", "#!/bin/bash\necho \"systemctl $*\" >> %s/calls\n[ \"$1\" != is-active ]\n" % d),
                        ("systemd-run", "#!/bin/bash\necho \"systemd-run $*\" >> %s/calls\n" % d)):
            write(os.path.join(d, "bin", x), text)
            os.chmod(os.path.join(d, "bin", x), 0o755)
        write(d + "/script.sh", turns.script(self.net().hosts[name]).replace("/var/lib/kiwi-server", d + "/lib"))
        self.now = now

    def other_is(self, **files):
        for k, v in files.items():
            if v is None:
                if os.path.exists(os.path.join(self.d, k)):
                    os.remove(os.path.join(self.d, k))
            else:
                write(os.path.join(self.d, k), v)

    def then(self, hook, text):
        """`text` runs when the master sleeps (onsleep), or when it asks whether the other one has its turn (onturn)."""
        write(os.path.join(self.d, hook), "#!/bin/bash\ncd %s\n%s\n" % (self.d, text))
        os.chmod(os.path.join(self.d, hook), 0o755)

    def run_it(self, *words):
        r = subprocess.run(["bash", self.d + "/script.sh"] + [str(w) for w in words], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"], KIWI_STACK_ENV=self.d + "/stack.env",
                                    KIWI_AGENT_STATE=self.d))
        waits = r.stderr.strip().splitlines()
        if not r.returncode:
            self.assertEqual([x for x in waits if not x.startswith("waiting: ")], [])       # (nothing else goes wrong)
        return r.returncode, "\n".join(waits + r.stdout.strip().splitlines())

    def word(self):
        try:
            return "192.0.2.1 _kiwi-turn.kiwi" in util.read_text(self.d + "/docker/km-pihole/names/turn.hosts")
        except OSError:
            return False

    def waited(self):
        return int(util.read_text(self.d + "/now")) - self.now

    def linked(self, dns=False):
        """Use the rendered list writer on both sides of the simulated link."""
        template = os.path.join(os.path.dirname(__file__), "../modules/vpn-server/masters.sh.j2")
        for name, peer, ip in (("gate-b", "gate", "10.8.0.2"), ("gate", "gate-b", "10.8.0.1")):
            self.machine(name)
            if not dns:
                self.other_is(nodns="1", mute="")
                os.rmdir(self.d + "/docker/km-pihole/names")
            os.symlink(os.path.join(self.tmp, peer), self.d + "/peer")
            os.symlink("../script.sh", self.d + "/lib/master-turn.sh")
            script = jinja2.Template(util.read_text(template)).render(
                server_ip=ip, mesh_subnet="10.8.0.0/16", phones_subnet="", masters_port=51823, wg_mtu=1380, has_vpn_client=False)
            tell = script[script.index("tell()"):script.index("serving=''")]
            self.then("tell", """set -eu
run=$PWD home=$PWD conf=$PWD/docker/km-vpn-server/masters.conf SLOW=30
declare -A here=([10.8.0.5]=1) via=()
%s
tell 500
cat heard""" % tell)

    def controller(self):
        h = self.net().hosts[os.path.basename(self.d)]

        def run(tgt, text):
            if text.endswith(careful.TURN_SCRIPT):
                return subprocess.check_output(["sh", "-c", text.replace("/var/lib/kiwi-server", self.d + "/lib")],
                                               env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"],
                                                        KIWI_STACK_ENV=self.d + "/stack.env"))
            return b"bad\nstarted x\nshook 1\n" if text.endswith(careful.BACK_SCRIPT) else b"up 500\n"
        return careful.look(h, run, lambda m: m.name)

    def test_jobs_and_windows_see_the_same_turn_without_pihole(self):
        self.linked()
        gate = self.d
        self.assertEqual(self.run_it("claim", 90, "job-one"), (0, ""))
        self.assertIn("has a turn", self.controller())
        self.d = self.tmp + "/gate-b"
        self.then("onsleep", """[ "$(cat now)" -lt %d ] ||
            PATH=$PWD/peer/bin:$PATH KIWI_STACK_ENV=$PWD/peer/stack.env bash peer/script.sh done job-one""" % (self.now + 15))
        self.assertEqual(self.run_it("images"), (0, "waiting: gate reboots or updates"))
        self.assertEqual(self.waited(), 15)
        self.assertIn("has a turn", self.controller())
        self.d = gate
        self.assertEqual(self.controller(), "")
        self.assertEqual(self.run_it("restart", self.now + 120), (1, "gate-b reboots or updates"))
        self.d = self.tmp + "/gate-b"
        self.run_it("done", "images")
        self.d = gate
        self.assertEqual(self.run_it("restart", self.now + 5400), (0, ""))
        self.assertEqual(self.waited(), 0)

    def test_a_turn_is_visible_before_the_second_look(self):
        self.linked()
        self.other_is(mine="at 5\nturn -\n10.8.0.5 1\nend\n")
        os.rename(self.d + "/tell", self.d + "/later")
        self.then("onsleep", "if [ -f later ]; then grep -c 'exec km-vpn-server timeout' calls > looks; mv later tell; fi")
        self.assertEqual(self.run_it("restart", self.now + 150), (0, ""))
        self.assertEqual(self.waited(), 1)
        self.assertEqual(util.read_text(self.d + "/looks").strip(), "1")
        self.assertIn("has a turn", self.controller())
        self.run_it("done", "boot")
        self.assertIn("has a turn", self.controller())
        os.rename(self.d + "/tell", self.d + "/later")
        self.other_is(mine=util.read_text(self.d + "/heard"))
        self.run_it("done")
        self.assertEqual(self.waited(), 2)
        self.assertEqual(self.controller(), "")

    def test_a_competing_turn_during_publication_makes_the_second_master_back_off(self):
        self.linked()
        self.d = self.tmp + "/gate-b"
        self.other_is(mine="at 5\nturn -\n10.8.0.5 1\nend\n")
        os.rename(self.d + "/tell", self.d + "/later")
        self.then("onsleep", """
            if [ -f later ]; then
                mv later tell
                PATH=$PWD/peer/bin:$PATH KIWI_STACK_ENV=$PWD/peer/stack.env bash peer/script.sh claim 90 job-one
            else
                ./tell > waiting
                PATH=$PWD/peer/bin:$PATH KIWI_STACK_ENV=$PWD/peer/stack.env bash peer/script.sh done job-one
            fi""")
        self.assertEqual(self.run_it("restart", self.now + 1350), (0, "waiting: gate reboots or updates"))
        self.assertIn("turn -\n", util.read_text(self.d + "/waiting"))
        self.assertEqual(self.waited(), 16)

    def test_a_stalled_list_does_not_confirm_a_turn(self):
        self.machine()
        self.other_is(nodns="1", mine="at 5\nturn -\n10.8.0.5 1\nend\n")
        for args in (("claim", 90, "job-one"), ("restart", self.now + 120)):
            self.assertEqual(self.run_it(*args), (1, "The VPN server did not confirm the turn."))
            self.assertFalse(os.path.exists(self.d + "/lib/other-master-since.owner"))
        self.assertEqual(self.waited(), 20)
        self.then("onsleep", "echo 'at 6' > mine")
        self.assertEqual(self.run_it("claim", 90, "job-two"), (1, "The VPN server did not confirm the turn."))

    def test_a_controller_ignores_turns_in_another_stack(self):
        self.machine()
        self.then("bin/podman", """case "$*" in
            ps*) echo kn-vpn-server; echo kn-pihole ;;
            "exec kn-vpn-server "*) printf 'at 5\\nturn 127.1.2.3\\nend\\n' ;;
            "exec kn-pihole "*) echo 192.0.2.1 ;;
        esac""")
        self.assertEqual(self.controller(), "")

    def test_a_lost_timer_releases_the_listed_turn_only_after_two_idle_days(self):
        self.linked()
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.other_is(now=str(self.now + turns.AWAY - 1))
        self.assertIn("has a turn", self.controller())
        self.other_is(now=str(self.now + turns.AWAY))
        self.assertEqual(self.controller(), "")
        self.assertEqual(self.run_it("claim", 90, "job-two")[0], 0)

    def test_the_vpn_server_only_publishes_and_removes_its_own_file(self):
        self.linked(dns=True)
        path = self.d + "/docker/km-vpn-server/masters.turn"
        text = "127.1.2.3\nThis file belongs to someone else.\n"
        write(path, text)
        self.assertEqual(self.controller(), "")
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.assertTrue(self.word())
        self.run_it("done", "job-one")
        self.assertEqual(util.read_text(path), text)

    def test_a_new_turn_on_the_link_restarts_the_two_day_wait(self):
        self.linked()
        gate = self.d
        self.d = self.tmp + "/gate-b"
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.d = gate
        self.other_is(state="up 5 51823 gate-b\n")
        self.assertEqual(self.run_it("restart", self.now + 120), (1, "gate-b reboots or updates"))
        self.d = self.tmp + "/gate-b"
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.d = gate
        for days, result in ((1, 1), (2, 0)):
            later = self.now + days * turns.AWAY
            self.other_is(now=str(later))
            self.assertEqual(self.run_it("restart", later + 120)[0], result)

    def test_a_silent_master_without_pihole_still_gets_two_days(self):
        self.linked()
        os.unlink(self.d + "/peer")
        self.other_is(list="", state="down %d 51823 gate-b\n" % self.now)
        for age, result in ((turns.AWAY - 1, 1), (turns.AWAY, 0)):
            self.other_is(now=str(self.now + age))
            self.assertEqual(self.run_it("restart", self.now + age + 120)[0], result)

    def test_both_channels_work_during_a_module_update(self):
        self.linked(dns=True)
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.assertTrue(self.word())
        self.d = self.tmp + "/gate-b"
        self.assertEqual(self.run_it("restart", self.now), (1, "gate reboots or updates"))
        os.unlink(self.d + "/peer")
        self.other_is(turn="192.0.2.1\n")
        self.assertEqual(self.run_it("restart", self.now), (1, "gate reboots or updates"))

    def test_only_a_whole_list_from_this_networks_other_master_counts(self):
        self.machine()
        turn = "turn 127.1.2.3\n"
        for data in ("at 1\n" + turn, turn + "end\n", "at 1\nend\n" + turn, "at 1\n" + turn * 2 + "end\n",
                     "at 1\nturn 127.1.2.3 extra\nend\n", "at 1\nturn 127.256.2.3\nend\n", "at 1\nturn 10.1.2.3\nend\n"):
            self.other_is(list=data, mine=data)
            self.assertEqual(self.run_it("restart", self.now), (1, "gate-b does not answer"), data)
            self.assertEqual(self.controller(), "")
        self.other_is(list="at 1\n" + turn + "end\n")
        write(self.d + "/docker/km-vpn-server/masters.conf", "name elsewhere\naddress 10.8.0.3\n")
        self.assertEqual(self.run_it("restart", self.now), (1, "gate-b does not answer"))

    def test_it_goes_at_once_while_the_other_one_carries_the_network(self):
        self.machine()
        self.assertEqual(self.run_it("restart", self.now + 5400), (0, ""))
        self.assertEqual((self.word(), self.waited()), (True, 0))           # (its word stays: the other one waits from here on)
        self.assertEqual(self.run_it("done")[0], 0)
        self.assertFalse(self.word())

    def test_the_other_one_away_or_not_well_it_waits_and_stays_up(self):
        for files, why in (({"list": ""}, "gate-b does not answer"), ({"list": "at 500\\n10.8.0.5 1\\n"}, "gate-b does not answer"),
                           ({"dns": ""}, "the Pi-hole of gate-b does not answer"), ({"leaving": "192.0.2.1\n"}, "gate-b reboots or updates"),
                           ({"turn": "192.0.2.1\n"}, "gate-b reboots or updates"),
                           ({"list": "at 20\\n10.8.0.6 1\\nend\\n"}, "not every machine has reached gate-b again"),
                           ({"list": "at 900\\nend\\n"}, "not every machine has reached gate-b again")):
            self.machine(fast=8)
            self.other_is(state="up %d 51823 gate-b\n" % (self.now - 100), leaving=None, turn=None, **files) if not set(files) & {"leaving", "turn"} \
                else self.other_is(**files)
            rc, said = self.run_it("restart", self.now + 5400)
            self.assertEqual((rc, said.splitlines()[-1]), (1, why), files)
            self.assertFalse(self.word(), files)
            self.assertTrue(5400 - 120 <= self.waited() < 5400 - 60, self.waited())         # until shortly before its window ends
            self.other_is(leaving=None, turn=None)

    def test_it_goes_when_the_other_one_is_back(self):
        self.machine()
        self.other_is(list="")
        self.then("onsleep", "[ $(cat now) -lt %d ] || printf '%s' > list" % (self.now + 300, LIST % 10))
        rc, said = self.run_it("restart", self.now + 5400)
        self.assertEqual((rc, said), (0, "waiting: gate-b does not answer"))
        self.assertEqual(self.waited(), 300)
        self.assertFalse(os.path.exists(self.d + "/lib/other-master-since"))
        # one it hears itself is not there yet: until WireGuard has renewed every session, four minutes after its start
        self.machine()
        self.other_is(list="at 10\\n10.8.0.6 1\\nend\\n")
        self.then("onsleep", "printf \"at $(( ($(cat now) - %d) / 2 ))\\\\n10.8.0.6 1\\\\nend\\\\n\" > list" % self.now)
        self.assertEqual(self.run_it("restart", self.now + 5400), (0, "waiting: not every machine has reached gate-b again"))
        self.assertEqual(self.waited(), careful.LATE)

    def test_away_for_good_it_goes_at_the_end_of_its_window(self):
        for ago, rc in ((3600, 1), (turns.AWAY - 7000, 1), (turns.AWAY, 0), (30 * 86400, 0)):
            self.machine(fast=8)
            self.other_is(list="", state="down %d 51823 gate-b\n" % (self.now - ago))
            got = self.run_it("restart", self.now + 5400)
            self.assertEqual(got[0], rc, (ago, got))
            self.assertGreaterEqual(self.waited(), 5400 - 120)
            if rc == 0:
                self.assertIn("gate-b does not answer, for two days or longer: it goes without it", got[1])

    def test_its_own_update_broke_the_other_one_and_it_does_not_follow(self):
        """The other master went down in this very window. What was wrong a week ago does not count for it."""
        self.machine(fast=8)
        write(self.d + "/lib/other-master-since", "%d away\n" % (self.now - 7 * 86400))
        self.other_is(list="", state="down %d 51823 gate-b\n" % (self.now - 60))
        self.assertEqual(self.run_it("restart", self.now + 5400)[0], 1)
        # it answers over the link again and its Pi-hole does not: it rebooted in this window, so this may be the update's doing
        self.machine(fast=8)
        write(self.d + "/lib/other-master-since", "%d dns\n" % (self.now - 7 * 86400))
        self.other_is(dns="", state="up %d 51823 gate-b\n" % (self.now - 60))
        self.assertEqual(self.run_it("restart", self.now + 5400)[0], 1)
        # ...and one that has been like that since before the last window, without a reboot, holds up no update
        self.machine(fast=8)
        write(self.d + "/lib/other-master-since", "%d dns\n" % (self.now - 7 * 86400))
        self.other_is(dns="", state="up %d 51823 gate-b\n" % (self.now - 9 * 86400))
        self.assertEqual(self.run_it("restart", self.now + 5400)[0], 0)

    def test_both_at_once_the_first_one_goes(self):
        # each says that it wants its turn before it looks: here the other one said so in between
        self.machine()                                                      # the network's first master keeps its word
        self.then("onturn", "[ -e once ] || { grep -q '^192' docker/km-pihole/names/turn.hosts 2>/dev/null && echo 192.0.2.1 > turn && : > once; }")
        self.then("onsleep", "grep -q '^192' docker/km-pihole/names/turn.hosts && echo kept >> kept; [ $(cat now) -lt %d ] || rm -f turn" % (self.now + 45))
        self.assertEqual(self.run_it("restart", self.now + 5400), (0, "waiting: gate-b reboots or updates"))
        self.assertEqual(len(util.read_text(self.d + "/kept").split()), 3)
        self.machine("gate-b")                                              # the second one takes it back, and waits
        self.then("onturn", "[ -e once ] || { grep -q '^192' docker/km-pihole/names/turn.hosts 2>/dev/null && echo 192.0.2.1 > turn && : > once; }")
        self.then("onsleep", "grep -q '^192' docker/km-pihole/names/turn.hosts && echo kept >> kept; [ $(cat now) -lt %d ] || rm -f turn" % (self.now + 45))
        self.assertEqual(self.run_it("restart", self.now + 5400), (0, "waiting: gate reboots or updates"))
        self.assertFalse(os.path.exists(self.d + "/kept"))

    def test_a_word_nobody_can_hear_is_none(self):
        """Its own Pi-hole does not answer: it could not say that it goes, so it goes at its own moment at the end."""
        self.machine(fast=8)
        self.other_is(mute="")
        rc, said = self.run_it("restart", self.now + 5400)
        self.assertEqual((rc, said.splitlines()[-1]), (0, "its own Pi-hole does not answer: it goes without its word"))
        self.assertGreaterEqual(self.waited(), 5400 - 120)

    def test_the_weekly_image_update_asks_again_in_some_hours(self):
        self.machine()
        self.other_is(turn="192.0.2.1\n", state="up 5 51823 gate-b\n")
        self.assertEqual(self.run_it("images")[0], 1)
        self.assertTrue(1800 <= self.waited() < 1860 + 200, self.waited())
        self.assertIn("systemctl start --no-block kiwi-stack-update.service", util.read_text(self.d + "/calls"))

    def test_a_window_left_out_while_it_waits_for_its_turn(self):
        """Not this time, pressed while the other master updates: the weekly image update does not begin when that one is done."""
        self.machine()
        self.other_is(turn="192.0.2.1\n", state="up 5 51823 gate-b\n")
        self.then("onsleep", "echo %d > updates-skip; rm -f turn" % (self.now + 86400))
        self.assertEqual(self.run_it("images"), (1, "waiting: gate-b reboots or updates\nthis maintenance window is left out"))
        self.assertFalse(self.word())                                       # its turn is free again
        util.write_text(self.d + "/updates-skip", "%d\n" % (self.now - 1))  # over: as before
        self.assertEqual(self.run_it("images")[0], 0)

    def test_the_job_gives_its_turn_back_and_nobody_reads_it_any_more(self):
        """The control node asks this master right after `done` whether it has its turn (careful.look, before the other master's):
        its Pi-hole takes a moment to read the changed file, and the other master was left out for this job's own word."""
        self.machine()
        self.run_it("claim", 90)
        names = self.d + "/docker/km-pihole/names/"
        write(self.d + "/read", util.read_text(names + "turn.hosts"))
        path = self.d + "/bin/podman"           # its Pi-hole answers from what it read last, two seconds behind
        write(path, util.read_text(path).replace("grep -h '^192' $d/docker/km-pihole/names/turn.hosts", "grep -h '^192' $d/read"))
        self.then("onsleep", "[ $(cat now) -lt %d ] || cp docker/km-pihole/names/turn.hosts read" % (int(util.read_text(self.d + "/now")) + 2))
        self.run_it("done")
        self.assertNotIn("192.0.2.1", util.read_text(self.d + "/read"))
        # a Pi-hole that never reads it: it ends all the same
        self.run_it("claim", 90)
        write(self.d + "/read", "192.0.2.1 _kiwi-turn.kiwi\n")
        self.then("onsleep", ":")
        self.run_it("done")
        self.assertFalse(self.word())

    def test_a_word_that_could_not_be_taken_back_keeps_its_timer(self):
        """`done` stopped the timer first: with a full disk the word stayed for good, and the other master never had a turn."""
        self.machine()
        self.run_it("claim", 90)
        names, calls = self.d + "/docker/km-pihole/names", self.d + "/calls"
        write(self.d + "/bin/mktemp", "#!/bin/bash\nexit 1\n")
        os.chmod(self.d + "/bin/mktemp", 0o755)
        write(calls, "")
        self.assertEqual(self.run_it("done")[0], 0)
        self.assertTrue(self.word())
        self.assertNotIn("stop kiwi-master-turn-over-", util.read_text(calls))
        os.remove(self.d + "/bin/mktemp")
        self.run_it("done")
        self.assertFalse(self.word(), names)
        self.assertIn("stop kiwi-master-turn-over-", util.read_text(calls))

    def test_expiry_on_a_full_disk_does_not_leave_the_word_forever(self):
        self.machine()
        self.run_it("claim", 90, "job-one")
        timer = re.search(r"done idle (\S+)", util.read_text(self.d + "/calls")).group(1)
        self.then("bin/mktemp", "exit 1")
        self.run_it("done", "idle", timer)
        self.assertFalse(self.word())

    def test_a_long_apply_keeps_its_turn(self):
        self.machine()
        self.assertEqual(self.run_it("claim", 90)[0], 0)
        token = re.search(r"done idle (\S+)", util.read_text(self.d + "/calls")).group(1)
        self.then("bin/systemctl", 'if [ "$1" = is-active ] && [ ! -f looked ]; then touch looked; exit 0; fi; exit 1')
        self.assertEqual(self.run_it("done", "idle", token)[0], 0)
        self.assertGreater(self.waited(), 0)
        self.assertFalse(self.word())

    def test_the_timer_waits_for_an_update_started_by_the_agent(self):
        self.machine()
        self.run_it("claim", 90)
        token = re.search(r"done idle (\S+)", util.read_text(self.d + "/calls")).group(1)
        self.then("bin/systemctl", """case "$*" in
            is-active*"kiwi-order-*.service"*) [ -f looked ] || { touch looked; exit 0; } ;;
        esac
        exit 1""")
        self.run_it("done", "idle", token)
        self.assertGreater(self.waited(), 0)
        self.assertFalse(self.word())

    def test_a_late_timer_gives_back_no_later_claim(self):
        """The timer of a job's claim that waited for an apply gives back nothing that was claimed again since (Gemini A1)."""
        self.machine()
        self.run_it("claim", 90)
        old = re.search(r"done idle (\S+)", util.read_text(self.d + "/calls")).group(1)
        self.run_it("claim", 90)                # the next master's turn of the same job, or its own window: claimed again
        self.then("bin/systemctl", '[ "$1" != is-active ]')        # (no apply runs any more)
        self.assertEqual(self.run_it("done", "idle", old)[0], 0)
        self.assertTrue(self.word())

    def test_a_master_whose_pihole_is_stopped_takes_its_turn(self):
        """Update network goes on with a master whose own Pi-hole is stopped, as it did before the claim was strict (Gemini B2);
        one whose Pi-hole runs and does not answer still stops it."""
        self.machine()
        self.other_is(mute="")
        self.assertEqual(self.run_it("claim", 90)[0], 1)
        self.assertFalse(self.word())
        self.other_is(stopped="")
        rc, said = self.run_it("claim", 90)
        self.assertEqual(rc, 0, said)
        self.assertIn("Pi-hole", said)
        self.assertTrue(self.word())
        self.run_it("done")
        self.assertFalse(self.word())

    def test_no_pihole_container_can_still_take_a_timed_turn(self):
        self.machine()
        self.other_is(nodns="1", mute="")
        os.rmdir(self.d + "/docker/km-pihole/names")
        rc, said = self.run_it("claim", 90, "job-one")
        self.assertEqual(rc, 0, said)
        self.assertIn("without its word", said)
        self.assertIn("--on-active=90m", util.read_text(self.d + "/calls"))
        self.assertNotEqual(self.run_it("claim", 90, "job-two")[0], 0)
        self.run_it("done", "job-one")
        self.assertFalse(os.path.exists(self.d + "/lib/other-master-since.owner"))

    def test_restart_requires_a_numeric_end_and_at_least_one_minute(self):
        self.machine()
        for bad in ("", "later", "1+2", "-1", "3.5"):
            with self.subTest(bad=bad):
                self.assertNotEqual(self.run_it("restart", bad)[0], 0)
                self.assertFalse(self.word())
        self.assertFalse(os.path.exists(self.d + "/calls"))
        self.assertEqual(self.run_it("restart", self.now - 3600)[0], 0)
        self.assertIn("--on-active=1m ", util.read_text(self.d + "/calls"))

    def test_a_lost_timer_does_not_hold_the_other_master_forever(self):
        self.machine()
        self.other_is(turn="192.0.2.1\n", state="up 5 51823 gate-b\n", turn_id="127.1.2.3\n")
        self.assertEqual(self.run_it("restart", self.now + 120)[0], 1)
        later = self.now + turns.AWAY
        self.other_is(now=str(later), turn_id="127.4.5.6\n")
        self.assertEqual(self.run_it("restart", later + 120)[0], 1)  # a new turn
        later += turns.AWAY
        self.other_is(now=str(later), state="up %d 51823 gate-b\n" % (later - 60))
        self.assertEqual(self.run_it("restart", later + 120)[0], 1)  # the link just changed
        later += turns.AWAY
        self.other_is(now=str(later))
        rc, said = self.run_it("restart", later + 120)
        self.assertEqual(rc, 0, said)
        self.assertIn("two days", said)
        self.assertTrue(self.word())

    def test_a_renewal_changes_the_turn_id_that_the_other_master_sees(self):
        self.machine()
        def turn_id(prefix):
            self.then("bin/cat", 'if [ "$1" = /proc/sys/kernel/random/uuid ]; then echo %s00-aaaa-bbbb-cccc-123456789abc; else /bin/cat "$@"; fi' % prefix)
            self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
            text = util.read_text(self.d + "/docker/km-pihole/names/turn.hosts")
            return next(line for line in text.splitlines() if "_kiwi-turn-id.kiwi" in line)
        self.assertNotEqual(turn_id("123456"), turn_id("654321"))

    def test_a_job_can_clear_a_lost_timer_only_after_two_idle_days(self):
        self.machine()
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        write(self.d + "/lib/master-turn.sh", util.read_text(self.d + "/script.sh"))

        def check(age):
            self.other_is(now=str(self.now + age))
            script = careful.TURN_SCRIPT.replace("/var/lib/kiwi-server", self.d + "/lib")
            subprocess.run(["sh", "-c", script], check=True, env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"],
                           KIWI_STACK_ENV=self.d + "/stack.env"), capture_output=True)
            return self.word()

        self.then("bin/systemctl", """case "$*" in
            is-active*timer) test -f timer ;;
            is-active*) test -f running ;;
        esac""")
        self.assertTrue(check(turns.AWAY - 1))
        self.other_is(timer="")
        self.assertTrue(check(turns.AWAY))
        self.other_is(timer=None, running="")
        self.assertTrue(check(turns.AWAY))
        self.other_is(running=None)
        self.assertFalse(check(turns.AWAY))
        self.assertEqual(self.run_it("claim", 90, "job-two")[0], 0)

    def test_no_claim_without_its_timer(self):
        self.machine()
        self.then("bin/systemd-run", "exit 1")
        self.assertNotEqual(self.run_it("claim", 90)[0], 0)
        self.assertFalse(self.word())

    def test_image_service_cleanup_only_releases_its_own_invocation(self):
        from unittest import mock
        self.machine()
        with mock.patch.dict(os.environ, INVOCATION_ID="one"):
            self.assertEqual(self.run_it("images")[0], 0)
        with mock.patch.dict(os.environ, INVOCATION_ID="two"):
            self.run_it("done", "images")
            self.assertTrue(self.word())
        with mock.patch.dict(os.environ, INVOCATION_ID="one"):
            self.run_it("done", "images")
            self.assertFalse(self.word())

    def test_a_cut_connection_leaves_the_running_unit_protected(self):
        self.machine()
        self.then("bin/systemctl", '[ "$1" = is-active ] && [ -f running ]')
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.other_is(running="")
        self.run_it("done", "job-one")
        self.assertTrue(self.word())
        self.assertIn("--unit=kiwi-master-turn-idle-", util.read_text(self.d + "/calls"))
        self.other_is(running=None)
        timer = re.search(r"done idle (\S+)", util.read_text(self.d + "/calls")).group(1)
        self.run_it("done", "idle", timer)
        self.assertFalse(self.word())

    def test_the_first_job_upgrades_an_old_helper_and_obeys_its_answer(self):
        from unittest import mock
        self.machine()
        h = self.net().hosts["gate"]
        path = self.d + "/lib/master-turn.sh"
        def run(tgt, text):
            r = subprocess.run(["sh", "-c", text.replace("/var/lib/kiwi-server", self.d + "/lib")],
                               capture_output=True, env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"],
                                                            KIWI_STACK_ENV=self.d + "/stack.env"))
            if r.returncode:
                raise util.KiwiError(r.stderr.decode().strip())
            return r.stdout
        with careful.master_turn(h, run, lambda _: "gate") as take:
            take()              # first install, no window yet
        write(path, "# kiwi-master-turn 2\n# master-turn.sh claim MINUTES OWNER\nexit 0")
        with careful.master_turn(h, run, lambda _: "gate") as take:
            take()
            self.assertTrue(self.word())
            take()
        self.assertFalse(self.word())
        self.other_is(stopped="", mute="")
        with mock.patch.object(util, "warn") as warn, careful.master_turn(h, run, lambda _: "gate") as take:
            take()
        self.assertIn("without its word", warn.call_args.args[0])
        self.then("bin/systemd-run", "exit 1")
        with self.assertRaisesRegex(util.KiwiError, "gate could not claim its turn.*timer"), careful.master_turn(h, run, lambda _: "gate") as take:
            take()

    def test_stopping_the_job_returns_its_turn(self):
        # A separate process receives the same signal as a stopped control job.
        script = """
import signal
from types import SimpleNamespace
from kiwiserver import careful
def run(tgt, text):
    print(text.splitlines()[-1], flush=True)
try:
    with careful.master_turn(SimpleNamespace(name="gate"), run, lambda _: "gate") as take:
        take()
        signal.raise_signal(signal.SIGTERM)
except KeyboardInterrupt:
    print("stopped")
"""
        r = subprocess.run([sys.executable, "-c", script], env=dict(os.environ, PYTHONPATH=os.path.dirname(os.path.dirname(careful.__file__))),
                           capture_output=True, text=True)
        self.assertIn("master-turn.sh done job-", r.stdout, r.stderr)
        self.assertIn("stopped", r.stdout)

    def test_a_fresh_turn_is_not_overridden_by_an_old_wait(self):
        self.machine()
        self.other_is(turn="192.0.2.1\n", state="up 5 51823 gate-b\n")
        write(self.d + "/lib/other-master-since", "%d turn\n" % (self.now - 7 * 86400))
        self.assertEqual(self.run_it("restart", self.now + 120)[0], 1)
        self.assertFalse(self.word())

    def test_a_restart_in_progress_keeps_the_word_until_boot(self):
        self.machine()
        self.then("bin/systemctl", '[ "$1" = list-jobs ] && echo "99 reboot.target start waiting"')
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.run_it("done", "job-one")
        self.assertTrue(self.word())

    def test_a_job_a_window_and_another_job_cannot_release_each_other(self):
        self.machine()
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        for args in (("done",), ("done", "images"), ("done", "job-two"), ("done", "restart-1")):
            self.run_it(*args)
            self.assertTrue(self.word())
        for args in (("claim", 90, "job-two"), ("images",), ("restart", self.now + 5400, "restart-1")):
            self.assertNotEqual(self.run_it(*args)[0], 0)
            self.assertTrue(self.word())
        self.run_it("done", "job-one")
        self.assertFalse(self.word())
        self.assertEqual(self.run_it("restart", self.now + 5400, "restart-1")[0], 0)
        for owner in ("restart-2", "job-one", "images"):
            self.run_it("done", owner)
            self.assertTrue(self.word())
        self.run_it("done", "restart-1")
        self.assertFalse(self.word())

    def test_a_failed_confirmation_during_renewal_keeps_the_turn(self):
        self.machine()
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.other_is(mute="")
        self.assertEqual(self.run_it("claim", 90, "job-one")[0], 1)
        self.assertTrue(self.word())
        self.assertIn("job-one", util.read_text(self.d + "/lib/other-master-since.owner"))

    def test_the_first_timer_survives_a_failed_renewal(self):
        self.machine()
        self.run_it("claim", 90, "job-one")
        self.then("bin/systemd-run", "exit 1")
        self.assertNotEqual(self.run_it("claim", 90, "job-one")[0], 0)
        self.assertTrue(self.word())
        self.assertNotIn("systemctl stop", util.read_text(self.d + "/calls"))
        self.run_it("done", "job-one")
        for args in (("images",), ("restart", self.now + 5400)):
            self.assertNotEqual(self.run_it(*args)[0], 0)
            self.assertFalse(self.word())

    def test_a_turn_from_before_the_machines_start_is_over(self):
        self.machine()
        self.run_it("claim", 90)
        self.assertTrue(self.word())
        self.assertIn("--on-active=90m --unit=kiwi-master-turn-over", util.read_text(self.d + "/calls"))      # (its job broke off)
        self.run_it("done", "boot")
        self.assertTrue(self.word())                                        # (of this start: it stays)
        path = self.d + "/docker/km-pihole/names/turn.hosts"
        text = util.read_text(path)
        with open("/proc/sys/kernel/random/boot_id") as fh:
            write(path, text.replace(fh.read().strip(), "another-boot"))
        self.run_it("done", "boot")
        self.assertFalse(self.word())

    # ---- how it gets there, and who else asks ------------------------------------------------------------------------------
    def test_the_role_brings_it_and_takes_it_back(self):
        f = self.net()
        lines = "\n".join(rolesmod.window_file_lines(f.hosts["gate"]))
        for path in (turns.PATH, turns.IMAGES_DROPIN, turns.BOOT_DROPIN):
            self.assertIn("KS_WINDOW_FILES[%s]=" % path, lines)
        self.assertIn("ExecCondition=/bin/bash %s images" % turns.PATH, lines)
        # one master alone: written only where they are there already, and they wait for nothing
        rows = {x[0]: x for x in turns.files(self.net(masters=1).hosts["gate"])}
        self.assertEqual({x[4] for x in rows.values()}, {""})
        self.assertEqual(rows[turns.PATH][1], turns.NONE)
        self.assertNotIn("Exec", rows[turns.IMAGES_DROPIN][1] + rows[turns.BOOT_DROPIN][1])
        self.assertNotIn("master-turn", "\n".join(rolesmod.window_file_lines(f.hosts["sh3"])))      # (no other machine's role changes)

    def test_a_job_sees_that_the_other_master_goes_in_its_window(self):
        h, said = self.net().hosts["gate"], []

        def run(tgt, script, data=None):
            said.append(script)
            return b"turn\n" if "_kiwi-turn" in script else b"bad\nstarted x\nshook 0\n"
        self.assertEqual(careful.look(h, run, lambda x: "t"), "has a turn to restart or update and has not yet been confirmed back")
        self.assertEqual(careful.look(h, lambda t, s, data=None: b"bad\nstarted x\nshook 0\n", lambda x: "t"), "")

    def test_the_machine_says_why_its_reboot_waits(self):
        f = facts.parse(BASE + "reboot=yes\nrestart_held=900 master: gate-b does not answer\n", local_now=1000)
        p = next(x for x in facts.assess(f, now=1000)[1] if x["key"].startswith("restart-held"))
        self.assertEqual((p["key"], p["text"]), ("restart-held-master", "its reboot in the maintenance window was held back: gate-b does "
                                                                        "not answer, and it carries the network alone"))
        self.assertEqual(p["hint"], facts.HINTS["restart-held-master"])


if __name__ == "__main__":
    unittest.main()
