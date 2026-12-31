"""A VPN group's PCs and laptops unlock by themselves for some hours (backlog 460; docs/design/unlock.md): the Tang server ends the time
itself, by its machine's uptime; only the control node's word begins one; never a machine, never a computer of another group; a
Stop holds; nothing new where there is no such group; who may."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import test_kiwiserver as t  # noqa: E402
import test_unlock_set as us  # noqa: E402
from test_api_forms import FormsBase  # noqa: E402
from test_tang_keys import Sandbox  # noqa: E402
from kiwiserver import backup, clientagent, cli, config, control as controlmod, fleetstate, may, rings, roles as rolesmod, tangkeys, timeline, ui, unitsh, unlock, util  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

NOW = 1767000000                # the control node's time
HOUR = 3600


class TestTheTangServerEndsIt(unittest.TestCase):
    """SCRIPT in the Tang server's container, with an uptime of the test's own and a clock that is wrong."""

    def setUp(self):
        self.s = Sandbox(self)
        self.s.env["KT_UPTIME"] = os.path.join(self.s.root, "uptime")
        self.up(1000)
        self.clock(86400)                                       # (1970: a board without a battery)
        self.s.t("keys", "dev-1", "dev-2", "quince", "dev-1.now")

    def up(self, seconds):
        util.write_text(self.s.env["KT_UPTIME"], "%d.50 9.99\n" % seconds)
        self.at = seconds

    def clock(self, seconds):
        """`date +%s` there."""
        path = os.path.join(self.s.bin, "date")
        util.write_text(path, "#!/bin/sh\necho %d\n" % seconds)
        os.chmod(path, 0o755)

    def restart(self):
        shutil.rmtree(self.s.ram())
        os.makedirs(self.s.ram())

    def open(self, *names):
        return [n for n in names or ("dev-1", "dev-2", "quince") if self.s.answers(n)]

    def test_until_its_end_and_not_longer_without_the_control_node(self):
        self.s.t("may", "4", "dev-1@%d" % (NOW + 8 * HOUR), "quince", at=NOW)
        self.assertEqual(self.open(), ["dev-1", "quince"])
        self.assertFalse(self.s.answers("dev-1.now"))           # (the emergency key: only a person's Unlock disk)
        self.up(1000 + 8 * HOUR - 120)
        self.s.t("fill")
        self.assertEqual(self.open(), ["dev-1", "quince"])
        for clock in (86400, NOW - HOUR, NOW + 90 * HOUR):      # whatever its clock says
            self.clock(clock)
            self.up(1000 + 8 * HOUR - 60)                       # the last look before the end
            self.s.t("fill")
            self.assertEqual(self.open(), ["quince"])
        self.up(1000 + 20 * HOUR)
        self.s.t("fill")
        self.assertEqual(self.open(), ["quince"])

    def test_its_clock_ends_nothing_early(self):
        self.clock(NOW + 90 * HOUR)
        self.s.t("may", "4", "dev-1@%d" % (NOW + HOUR), at=NOW)
        self.s.t("fill")
        self.assertEqual(self.open(), ["dev-1"])

    def test_the_same_end_told_again_is_never_longer(self):
        end = "dev-1@%d" % (NOW + HOUR)
        self.s.t("may", "4", end, at=NOW)
        self.up(1000 + 1800)
        self.s.t("may", "4", end, at=NOW - 5 * HOUR)            # the control node's clock went back
        self.up(1000 + HOUR)
        self.s.t("fill")
        self.assertEqual(self.open(), [])
        self.s.t("may", "4", end, at=NOW - 5 * HOUR)            # ...and it says it once more after the end
        self.assertEqual(self.open(), [])
        self.s.t("may", "5", "dev-1@%d" % (NOW + 3 * HOUR), at=NOW + HOUR)      # a new time a person started
        self.assertEqual(self.open(), ["dev-1"])

    def test_stop(self):
        for until in (NOW + HOUR, 0):
            self.s.t("may", "4", "dev-1@%d" % until, "dev-2@%d" % until, "quince", at=NOW)
            self.assertEqual(self.open(), ["dev-1", "dev-2", "quince"])
            self.s.t("may", "5", "quince", at=NOW + 60)
            self.assertEqual(self.open(), ["quince"])
            shutil.rmtree(os.path.join(self.s.db(), "machines"))
            self.s.t("keys", "dev-1", "dev-2", "quince", "dev-1.now")

    def test_until_switched_off_has_no_end(self):
        self.s.t("may", "4", "dev-1@0", at=NOW)
        self.up(1000 + 900 * HOUR)
        self.s.t("fill")
        self.assertEqual(self.open(), ["dev-1"])

    def test_after_a_start_only_the_control_nodes_word_begins_it(self):
        """A Stop it slept through: by its own list, or another Tang host's, it would open what somebody stopped."""
        for until in (NOW + 8 * HOUR, 0):
            names = ("dev-1@%d" % until, "quince")
            self.s.t("may", "4", *names, at=NOW)
            self.restart()
            self.clock(int(os.stat(os.path.join(self.s.db(), "machines", "may")).st_mtime) + 300)      # (confirmed within a day)
            self.s.t("fill")
            self.assertEqual(self.open(), [])
            self.s.t("heard", "4", *names, at=NOW)                  # another Tang host holds the same list
            self.assertEqual(self.open(), ["quince"])
            self.restart()
            self.s.t("fill")
            self.up(self.at + tangkeys.ALONE + 5)
            self.assertIn("by its own list: quince", self.s.t("fill").stdout)
            self.assertEqual(self.open(), ["quince"])
            self.s.t("may", "4", *names, at=NOW + HOUR)             # the control node's answer
            self.assertEqual(self.open(), ["dev-1", "quince"])
        self.s.t("may", "9", "dev-1@%d" % (NOW + 8 * HOUR), at=NOW + 9 * HOUR)      # its end passed while it was off
        self.assertEqual(self.open(), [])

    def test_another_tang_host_can_tell_it_the_end_of_one(self):
        self.s.t("may", "4", "dev-1@0", "dev-2@0", at=NOW)
        self.s.t("heard", "5", "dev-2@0", "quince@0", at=NOW)
        self.assertEqual(self.open(), ["dev-2"])

    def test_no_time_is_longer_than_a_day(self):
        self.s.t("may", "4", "dev-1@%d" % (NOW + 30 * HOUR), "dev-2@x", "@5", "quince@", at=NOW)
        self.assertEqual(self.open(), [])
        self.assertEqual(self.s.t("may", "5", ok=False, at="soon").returncode, 2)

    def test_unlock_disk_beside_it_keeps_its_minutes(self):
        self.s.t("may", "4", "dev-1@%d" % (NOW + HOUR), at=NOW)
        self.assertEqual(self.open(), ["dev-1"])                    # (the group alone)
        self.s.t("open", "5", "dev-1")
        self.s.t("may", "5", at=NOW + 60)                           # Stop
        self.assertEqual(self.open(), ["dev-1"])
        self.up(1000 + 301)
        self.s.t("fill")
        self.assertEqual(self.open(), [])

    def test_one_name_is_never_another(self):
        """Another Tang host begins no time: also not of a name that a pattern would take for the one that has one."""
        self.s.t("keys", "a.b", "axb")
        self.s.t("may", "4", "axb@0", at=NOW)
        self.s.t("heard", "5", "a.b@0", "axb@0", at=NOW)
        self.assertEqual(self.open("a.b", "axb"), ["axb"])

    def test_a_list_without_times_ends_them_whoever_wrote_it(self):
        """A control node from before tells it over SSH with its own script, which knows no notes of times."""
        self.s.t("may", "4", "dev-1@%d" % (NOW + HOUR), "dev-2@0", "quince", at=NOW)
        self.assertEqual(self.open(), ["dev-1", "dev-2", "quince"])
        util.write_text(os.path.join(self.s.db(), "machines", "may"), "quince\n")
        self.s.t("fill")
        self.assertEqual(self.open(), ["quince"])

    def take(self, *lines, peer=False):
        path = os.path.join(self.s.root, "answer")
        util.write_text(path, "\n".join(lines) + "\n")
        if not peer:
            return self.s.h("take", path)
        util.write_text(os.path.join(self.s.root, "as-peer"), util.read_text(self.s.host).replace('take "$2"; keep "$2"', 'take "$2" peer'))
        return subprocess.run(["sh", os.path.join(self.s.root, "as-peer"), "take", path], text=True, capture_output=True, env=self.s.env, timeout=30)

    def both(self, number, *names, at=NOW):
        return tangkeys.lines("k-lychee", "lychee", "kn-tang-infra", number, names, at)

    def test_the_two_lines_of_a_list_and_their_signatures(self):
        end = "dev-1@%d" % (NOW + HOUR)
        plain, full = self.both(7, end, "quince")
        self.assertEqual((plain.split()[:5], full.split()[:6]), (["tang", "lychee", "kn-tang-infra", "7", "quince"],
                                                                 ["tang-until", "lychee", "kn-tang-infra", "7", end + ",quince", str(NOW)]))
        self.assertEqual(len(self.both(7, "quince")), 1)                            # no time runs: the line of every release, alone
        for bad in (full.replace(" %d " % NOW, " %d " % (NOW - 8 * HOUR)), full.replace(end, "dev-1@0"), full.replace(end, "dev-2@%d" % (NOW + HOUR)),
                    full.replace("tang-until", "tang"), full + " more", " ".join(plain.split()[:4] + [end + ",quince", plain.split()[5]])):
            self.take(bad)
            self.assertEqual(self.open(), [], bad)
        for n, lines in ((7, self.both(7, end, "quince")), (8, self.both(8, end, "quince")[::-1])):     # whichever comes first
            self.take(*lines)
            self.assertEqual(self.open(), ["dev-1", "quince"])
            self.assertEqual(util.read_text(os.path.join(self.s.db(), "machines", "may.n")), "%d\n" % n)
        self.take(plain, full, *self.both(9, "quince"))             # a newer one without times: Stop
        self.assertEqual(self.open(), ["quince"])

    def test_a_control_node_from_before_sends_only_the_first(self):
        self.take("tang lychee kn-tang-infra 7 dev-2,quince " + BEFORE_SIGNED)
        self.assertEqual(self.open(), ["dev-2", "quince"])

    def test_the_lists_of_several_other_tang_hosts(self):
        """One holds an older list with times, another the newer one without: the newer one counts."""
        self.take(*self.both(5, "dev-1@0", "quince"))
        self.assertEqual(self.open(), ["dev-1", "quince"])
        self.take(*(self.both(5, "dev-1@0", "quince") + self.both(6, "dev-2")), peer=True)
        self.assertEqual(self.open(), ["dev-2"])
        got = self.both(7, "dev-1@0", "quince")
        self.assertEqual(self.take(*[x.replace(" lychee ", " lime ") for x in got]).returncode, 0)
        self.assertEqual(util.read_text(os.path.join(self.s.root, "peer-lists")).splitlines(), [x.replace(" lychee ", " lime ") for x in got])     # (it serves both kinds)


# how a Tang server's machine reads the control node's answer with the script of 2.449.0, and what that release signs
BEFORE = r'''set -eu
%s
mac() { kiwi_hmac "$agent/key" 2>/dev/null; }
keys() { shift 2; echo "$*"; }
me=lychee run=rt containers=kn-tang-infra word=may agent=$2
while read -r kind host c n names s rest; do
    [ "$kind" = tang ] && [ "$host" = "$me" ] && [ -n "$s" ] && [ -z "$rest" ] || continue
    case " $containers " in *" $c "*) ;; *) continue ;; esac
    case $n in ""|*[!0-9]*) continue ;; esac
    case $names in ""|*[!a-z0-9.,-]*) continue ;; esac
    case ",$names," in *,-[!,]*|*,.*|*,,*) continue ;; esac
    if [ "$(printf 'tang\n%%s\n%%s\n%%s\n%%s' "$host" "$c" "$n" "$names" | mac)" != "$s" ]; then
        echo "$c: a list that the control node did not sign: left" >&2; continue
    fi
    [ "$names" != - ] || names=
    keys "$run" "$c" "$word" "$n" $(printf '%%s' "$names" | tr , ' ')
done < "$1"
''' % unitsh.HMAC
BEFORE_SIGNED = "532a4627c3cef41ec47bddddd517aed7f4347c3420eb4d443fa946a108a202da"


class TestAMachineNotAppliedYet(unittest.TestCase):
    def test_its_script_goes_on_reading_its_ordinary_lists(self):
        """A control node is updated first, its machines at their next apply. The script from before takes the list without the names that
        have an end, also while a time runs, and says nothing about the line it does not know."""
        d = tempfile.mkdtemp(prefix="unlock-groups-")
        self.addCleanup(shutil.rmtree, d, True)
        util.write_text(os.path.join(d, "key"), "k-lychee")
        for names, want in ((["quince", "papaya"], "may 7 papaya quince"), (["quince", "dev-1@%d" % NOW, "dev-2@0"], "may 7 quince"), (["dev-1@0"], "may 7"), ([], "may 7")):
            util.write_text(os.path.join(d, "answer"), "\n".join(tangkeys.lines("k-lychee", "lychee", "kn-tang-infra", 7, names, NOW)) + "\n")
            got = subprocess.run(["sh", "-s", "--", os.path.join(d, "answer"), d], input=BEFORE, text=True, capture_output=True, timeout=30)
            self.assertEqual((got.stdout.strip(), got.stderr), (want, ""), names)

    def test_a_script_that_ends_no_time_is_given_none(self):
        """The script that lies on the Tang server's machine ends the time. One from before this release has no such look: the
        computers stay silent there until its machine is applied."""
        d = tempfile.mkdtemp(prefix="unlock-groups-")
        self.addCleanup(shutil.rmtree, d, True)
        path, sent = os.path.join(d, "kiwi-tang-keys"), []
        server = types.SimpleNamespace(name="lime", role_settings={"runtime": "podman"}, module_settings={"tang": {}})
        with mock.patch.object(tangkeys, "PATH", path), mock.patch.object(tangkeys.remote, "reach", lambda s: "t"), \
                mock.patch("kiwiserver.rings.container", lambda s, r: "kn-tang-infra"), \
                mock.patch.object(tangkeys.remote, "run", lambda tgt, script, data: sent.append(script) or b""):
            tangkeys.ask(server, "infra", "may", ["dev-1@%d" % NOW, "quince"], number=7)
        for there, names in ((None, ["quince"]), ("fill() {\n}\n", ["quince"]), (tangkeys.HOST_SCRIPT, ["dev-1@%d" % NOW, "quince"])):
            if there:
                util.write_text(path, there)
            got = subprocess.run(["sh", "-c", sent[0]], input='echo "$@"', text=True, capture_output=True, timeout=30)
            words = got.stdout.split()
            self.assertEqual((words[:5], words[6:]), (["podman", "kn-tang-infra", "0", "may", "7"], names), got.stderr)


class Network(us.Controls):
    """papaya's Tang server infra unlocks lychee (a machine) and the PCs; sorbet is the master with two VPN groups."""
    PCS = {"dev-1": ("10.8.20.2", {"rings": ["infra"], "at_boot": "on-demand"}), "dev-2": ("10.8.20.3", {"rings": ["infra"]}),
           "dev-book": ("10.8.20.4", {}), "desk-1": ("10.8.30.2", {"rings": ["infra"], "at_boot": "on-demand"}),
           "alone": ("10.8.0.77", {"rings": ["infra"], "at_boot": "on-demand"})}

    def network(self, defaults=None, member_of=None, pcs=None, lychee=None, groups=True):
        raw = us.network(self, lychee=lychee).raw
        raw["defaults"].update(defaults or {})
        raw["hosts"]["sorbet"] = {"role": "master", "network": {"dhcp": True}, "disk": "/dev/sda", "master": {"vpn-server": dict(
            {"wg_host": "vpn.example.org"}, **({"groups": {"secure-dev": {"subnet": "10.8.20.0/24"}, "office": {"subnet": "10.8.30.0/24"},
                                                           "family": {"subnet": "10.8.40.0/24"}}} if groups else {}), **({"member_of": member_of} if member_of else {}))}}
        pcs = self.PCS if pcs is None else pcs
        raw["clients"] = {n: {"unlock": dict(u)} for n, (_a, u) in pcs.items()}
        for n, (address, _u) in pcs.items():
            t.write(os.path.join(self.tmp, "secrets", "devices", n + ".conf"), "[Interface]\nPrivateKey = x\nAddress = %s/32\n" % address)
        return self.fleet(raw)

    def give(self, f, group, hours=8, by="mira", now=NOW):
        return tangkeys.set_group_time(f, group, hours, by, now)

    def allowed(self, f, now=NOW, **k):
        return tangkeys.allowed(f, "infra", now=now, **k)


class TestWhoIsOpened(Network):
    def test_the_groups_computers_and_nobody_else(self):
        """Not a machine (one On demand whose address lies in the group, one that member_of names), not a PC of another group or of none."""
        f = self.network(member_of={"lychee": ["secure-dev"]}, lychee={"at_boot": "on-demand"})
        self.assertEqual(self.allowed(f), ["dev-2", "fig"])
        end = self.give(f, "secure-dev")["until"]
        self.assertEqual(end, NOW + 8 * HOUR)
        self.assertEqual(self.allowed(f), ["dev-1@%d" % end, "dev-2", "fig"])       # (dev-2: Automatic by its own At boot, without an end)
        self.assertEqual(self.allowed(f, stopped=True), [])                         # its Tang server switched off
        self.assertEqual(self.allowed(f, now=end), ["dev-2", "fig"])                # over
        self.assertEqual(self.allowed(f, now=NOW - HOUR), ["dev-2", "fig"])         # the clock went back: more left than was given
        self.assertTrue(tangkeys.stop_group_time(f, "secure-dev"))
        self.assertFalse(tangkeys.stop_group_time(f, "secure-dev"))
        self.assertEqual(self.allowed(f), ["dev-2", "fig"])

    def test_on_the_full_minute_and_for_a_day_at_most(self):
        f = self.network()
        self.assertEqual(self.give(f, "office", 1, now=NOW + 13)["until"], NOW + HOUR + 60)
        self.assertEqual(self.give(f, "office", 0)["until"], 0)
        for hours in (-1, 25, True, "8", 1.5, None):
            with self.assertRaises(KiwiError):
                self.give(f, "office", hours)
        fleetstate.change(f.dir, lambda s: s["unlock_groups"].update(office={"until": NOW + 99 * HOUR, "hours": 99}, x="y", family={"until": "0"},
                                                                     guests={"until": NOW + 60, "hours": 0}, routers={"until": 0, "hours": 8}))
        self.assertEqual(tangkeys.group_times(f, NOW), {})

    def test_in_several_groups_the_time_that_ends_last_counts(self):
        f = self.network(member_of={"dev-1": ["office", "secure-dev"]})
        first, last = self.give(f, "secure-dev", 1)["until"], self.give(f, "office", 4)["until"]
        self.assertIn("dev-1@%d" % last, self.allowed(f))
        tangkeys.stop_group_time(f, "office")
        self.assertIn("dev-1@%d" % first, self.allowed(f))
        self.give(f, "office", 0)
        self.assertIn("dev-1@0", self.allowed(f))

    def test_out_of_the_group_it_is_opened_no_longer(self):
        f = self.network()
        self.give(f, "secure-dev")
        self.assertTrue(any(n.startswith("dev-1@") for n in self.allowed(f)))
        f = self.network(member_of={"dev-1": []})
        self.assertFalse(any(n.startswith("dev-1") for n in self.allowed(f)))

    def test_a_computer_whose_groups_are_not_known_stays_closed(self):
        """Its VPN address cannot be read. It has no time then, and by a group's At boot it is not taken for one in no group."""
        def lost(**k):
            f = self.network(**k)
            os.remove(os.path.join(self.tmp, "secrets", "devices", "dev-2.conf"))
            return f
        f = lost()
        self.assertEqual(self.allowed(f), ["dev-2", "fig", "lychee"])               # (no group decides anything here)
        self.give(f, "secure-dev")
        self.assertIn("dev-2", self.allowed(f))
        self.assertIn("dev-2", tangkeys.computers(f))
        for groups, there in (({"office": "on-demand"}, False), ({"office": "planned", "family": "automatic"}, False), ({"office": "automatic"}, True)):
            f = lost(defaults={"unlock": {"groups": groups}})
            self.assertEqual("dev-2" in self.allowed(f), there, groups)
        f = lost(defaults={"unlock": {"at_boot": "on-demand", "groups": {"secure-dev": "automatic"}}})
        self.assertEqual([n.split("@")[0] for n in self.allowed(f)], ["dev-1"])     # (its time runs, and dev-2 is in that group too)
        pcs = dict(self.PCS, **{"dev-2": ("10.8.20.3", {"rings": ["infra"], "at_boot": "automatic"})})
        f = lost(defaults={"unlock": {"groups": {"office": "on-demand"}}}, pcs=pcs)
        self.assertIn("dev-2", self.allowed(f))                                     # its own At boot counts first
        said = []
        with mock.patch.object(tangkeys, "ask", lambda *a, **k: ""), mock.patch.object(util, "warn", said.append):
            tangkeys.settle(f, {"infra": (f.hosts["papaya"], 7500)})
        self.assertEqual(said, ["dev-2: its VPN address cannot be read, so its VPN groups are not known"])

    def test_the_vpn_apps_own_groups_count_whoever_loaded_the_fleet(self):
        """vpn-server.groups is not in the fleet file: `family` is the app's own. Every list is made from a fleet loaded anew."""
        f = self.network({"unlock": {"at_boot": "on-demand", "groups": {"family": "automatic"}}}, pcs={"den": ("10.8.5.3", {"rings": ["infra"]})}, groups=False)
        self.assertEqual((tangkeys.computers(f), self.allowed(f)), ({"den": ["family"]}, ["den"]))
        asked = []
        servers = unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))
        with mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, **k: asked.append(list(names)) or ""):
            cli._settle(f.path, {"infra": servers["infra"]})
            self.assertEqual(rings.switch(f, servers["infra"][0], "infra", "on", servers), "")
            with mock.patch.object(tangkeys, "install"):
                rings.after_apply(servers["infra"][0], None, config.Fleet.load(f.path), {"infra": servers["infra"]})
        self.assertEqual(asked, [["den"]] * 3)

    def test_groups_that_cannot_be_read_leave_the_lists_as_they_are(self):
        f = self.network({"unlock": {"groups": {"secure-dev": "on-demand"}}})
        f.masters()[0].role_settings_raw["vpn-server"]["groups"] = "secure-dev"
        with self.assertRaisesRegex(KiwiError, "the VPN groups cannot be read"):
            self.allowed(f)
        with mock.patch.object(tangkeys, "ask", lambda *a, **k: self.fail("a list was sent")):
            self.assertIn("the VPN groups cannot be read", "".join(tangkeys.settle(f, {"infra": (f.hosts["papaya"], 7500)}).values()))
        c = controlmod.Control(f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: NOW)
        said = []
        with mock.patch.object(tangkeys, "vpn_groups", mock.Mock(side_effect=KiwiError("the VPN groups cannot be read"))), mock.patch.object(util, "warn", said.append):
            self.assertEqual((c.tang_lines("papaya"), c.tang_lines("papaya")), ([], []))
        self.assertEqual(said, ["control: the Tang servers keep the lists they have: the VPN groups cannot be read"])

    def test_the_machines_show_also_when_the_groups_cannot_be_read(self):
        f, said, out = self.network(), [], []
        c = controlmod.Control(f.path, kiwi_cmd=[sys.executable, "-c", "pass"], run_dir=os.path.join(self.tmp, "ram"), clock=lambda: NOW)
        with mock.patch.object(tangkeys, "vpn_groups", mock.Mock(side_effect=KiwiError("the VPN groups cannot be read"))), \
                mock.patch.object(util, "warn", said.append), mock.patch("builtins.print", lambda *a, **k: out.append(a[0])), mock.patch.object(c, "locked", lambda: False):
            self.assertEqual(c.unlock_groups_shown(), [])
            self.assertFalse(cli.main(["unlock", f.path, "--porcelain"]))
        got = json.loads(out[-1])
        self.assertEqual(("lychee" in [m["name"] for m in got["machines"]], got["groups"]), (True, []))
        self.assertEqual(said, ["control: Disk unlock's VPN groups: the VPN groups cannot be read", "the VPN groups cannot be read"])

    def test_the_pause_leaves_a_time_a_person_started(self):
        f = self.network({"unlock": {"paused": True}})
        end = self.give(f, "secure-dev")["until"]
        self.assertEqual(self.allowed(f), ["dev-1@%d" % end, "dev-2@%d" % end])

    def test_the_computers_own_at_boot_then_its_groups_then_the_networks(self):
        f = self.network({"unlock": {"groups": {"secure-dev": "on-demand", "office": "automatic"}}}, member_of={"dev-2": ["office", "secure-dev"]})
        self.assertEqual(f.errors, [])
        self.assertEqual(self.allowed(f), ["fig", "lychee"])                        # several groups: the strictest; dev-1's, desk-1's own
        f = self.network({"unlock": {"at_boot": "on-demand", "groups": {"secure-dev": "automatic"}}})
        self.assertEqual(self.allowed(f), ["dev-2"])
        bad = self.network({"unlock": {"groups": {"office": "sometimes"}}})
        self.assertTrue(any("defaults.unlock.groups.office" in e for e in bad.errors))
        bad = self.network(lychee={"groups": {"office": "planned"}})
        self.assertTrue(any("goes under defaults:" in e for e in bad.hosts["lychee"].validate(self.roles)))

    def test_a_backup_brings_no_time_back(self):
        f = self.network()
        self.give(f, "secure-dev", 0)
        state = util.read_bytes(fleetstate.path(f.dir))
        self.assertNotIn(b"unlock_groups", fleetstate.restored(state))
        self.assertEqual(fleetstate.restored(b"no json"), b"no json")
        self.assertEqual(fleetstate.restored(b'{"applied": {}}'), b'{"applied": {}}')

    def test_another_copy_of_the_network_brings_none_to_the_control_node(self):
        """POST /api/v1/state: what an older copy remembers would start again what a person stopped, and nobody would read who did."""
        f = self.network()
        entry = {"until": 0, "hours": 0, "by": "mira"}
        state = fleetstate.receive(f.dir, [["set", ["unlock_groups"], {"office": entry}], ["set", ["unlock_groups", "secure-dev"], entry, NOW],
                                           ["set", ["applied", "papaya"], 5], "x"])
        self.assertEqual((state.get("unlock_groups"), state["applied"], tangkeys.group_times(f)), (None, {"papaya": 5}, {}))
        self.give(f, "secure-dev", 0)
        fleetstate.receive(f.dir, [["del", ["unlock_groups", "secure-dev"]]])
        self.assertEqual(list(tangkeys.group_times(f)), ["secure-dev"])


class TestOnTheControlNode(Network):
    def control(self, f, kiwi=(sys.executable, "-c", "pass"), log=False):
        c = controlmod.Control(f.path, kiwi_cmd=list(kiwi), run_dir=os.path.join(self.tmp, "ram"), clock=lambda: NOW)
        self.logged, self.settled = [], []
        for name, value in (("locked", lambda: False), ("_settle_tang", lambda: self.settled.append(self.allowed(config.Fleet.load(f.path)))),
                            *([] if log else [("audit", lambda user, what, **more: self.logged.append((user, what, more)))])):
            p = mock.patch.object(c, name, value)
            p.start()
            self.addCleanup(p.stop)
        return c

    def test_start_and_stop(self):
        f = self.network()
        c = self.control(f)
        self.assertEqual([(g["name"], [m["name"] for m in g["members"]], g["can"]) for g in c.unlock_groups()],
                         [("office", ["desk-1"], True), ("secure-dev", ["dev-1", "dev-2", "dev-book"], True)])
        got = c.unlock_group("secure-dev", 8, user="account:mira")
        self.assertEqual((got["until"], got["by"]), (NOW + 8 * HOUR, "mira"))
        self.assertEqual({r: n for _r, _c, names in c._tangs()["papaya"] for r, n in [("infra", names)]},
                         {"infra": ["dev-1@%d" % got["until"], "dev-2", "fig", "lychee"]})
        with c.lock:                                    # a job has the network's data: Stop does not wait for it
            self.assertIsNone(c.unlock_group("secure-dev", user="account:mira", stop=True)["until"])
        self.assertEqual(c._tangs()["papaya"][0][2], ["dev-2", "fig", "lychee"])
        self.assertEqual(self.logged, [("account:mira", "unlock-group", {"group": "secure-dev", "hours": 8, "until": NOW + 8 * HOUR}),
                                       ("account:mira", "unlock-group-stop", {"group": "secure-dev"})])
        self.assertEqual(self.settled, [["dev-1@%d" % got["until"], "dev-2", "fig", "lychee"], ["dev-2", "fig", "lychee"]])

    def test_a_file_that_cannot_be_read_never_holds_a_stop_back(self):
        f = self.network()
        c = self.control(f)
        c.unlock_group("secure-dev", 0, user="account:mira")
        broken = mock.Mock(side_effect=KiwiError("desk-1: its VPN address cannot be read"))
        with mock.patch.object(c, "unlock_groups", broken):
            self.assertRaises(KiwiError, c.unlock_group, "secure-dev", 8)
            self.assertIsNone(c.unlock_group("secure-dev", user="account:mira", stop=True)["until"])
        self.assertEqual(tangkeys.group_times(config.Fleet.load(f.path)), {})

    def test_the_answer_to_a_report_has_the_list_of_every_release_first(self):
        f = self.network()
        c = self.control(f)
        with mock.patch.object(c, "_agent_keys", lambda: {"papaya": "k-papaya"}), mock.patch.object(c, "_tang_peers", lambda: {}):
            before = c.tang_lines("papaya")
            self.assertEqual([x.split()[0] + " " + x.split()[4] for x in before], ["tang dev-2,fig,lychee"])
            end = c.unlock_group("secure-dev", 8)["until"]
            now = c.tang_lines("papaya")
        self.assertEqual([x.split()[0] + " " + x.split()[4] for x in now], ["tang dev-2,fig,lychee", "tang-until dev-1@%d,dev-2,fig,lychee" % end])
        self.assertEqual(now[0].split()[3], now[1].split()[3])                      # the same list, so the same number
        self.assertGreater(int(now[0].split()[3]), int(before[0].split()[3]))

    def test_activity_names_the_group_and_its_end(self):
        """What the control node writes for a start, a Stop and an At boot, as Activity shows it."""
        c = self.control(self.network(), log=True)
        c.unlock_group("secure-dev", 8, user="account:mira")
        c.unlock_group("secure-dev", user="account:mira", stop=True)
        job, end = c.start("at-boot", [], user="account:mira", at="on-demand", module="secure-dev"), time.time() + 60
        while (c.job(job) or {}).get("state") in ("waiting", "running") and time.time() < end:
            time.sleep(0.05)
        got = {i["action"]: (i["what"], i["line"], i["who"]) for i in (timeline._logged(e) for e in c.audit_tail(20)) if i}
        self.assertEqual(got["unlock-group"], ("Automatic unlock for a VPN group", "secure-dev · until %s" % util.at(NOW + 8 * HOUR, "%-d %b %H:%M"), "mira"))
        self.assertEqual(got["unlock-group-stop"], ("Stopped automatic unlock of a VPN group", "secure-dev", "mira"))
        self.assertEqual(got["at-boot"][1], "On demand for the VPN group secure-dev")

    def test_a_restored_network_starts_none_before_it_is_published(self):
        c = self.control(self.network())
        with mock.patch.object(c, "restored", lambda: {"at": None}), self.assertRaisesRegex(KiwiError, "Publish the restored network first"):
            c.unlock_group("secure-dev", 8)
        self.assertEqual((self.logged, self.settled, fleetstate.read(self.tmp).get("unlock_groups")), ([], [], None))

    def test_what_is_refused(self):
        c = self.control(self.network(pcs=dict(self.PCS, **{"den": ("10.8.40.2", {})})))
        for group, hours, stop, words in (("nobody", 8, False, "no VPN group nobody"), ("family", 8, False, "has a Tang server"),
                                          ("secure-dev", 25, False, "1 to 24 hours"), ("secure-dev", 0, True, "no time is running")):
            with self.assertRaisesRegex(KiwiError, words):
                c.unlock_group(group, hours, stop=stop)
        self.assertEqual((self.logged, self.settled, fleetstate.read(self.tmp).get("unlock_groups")), ([], [], None))

    def test_a_computer_that_changes_its_groups_is_told_to_the_tang_servers(self):
        kiwi = (os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin", "kiwi-server"),)
        c = self.control(self.network(), kiwi)
        c.set_device_groups("dev-1", ["family"])
        self.assertEqual(self.settled, [])                          # nothing of its groups decides how it unlocks
        end = c.unlock_group("office", 1)["until"]
        c.set_device_groups("dev-1", ["office"])
        c.set_device_groups("dev-1", [])
        self.assertEqual([[n for n in names if n.startswith("dev-1")] for names in self.settled], [[], ["dev-1@%d" % end], []])
        # ...and with a group that has an At boot of its own, while no time runs
        c = self.control(self.network({"unlock": {"groups": {"office": "on-demand"}}}), kiwi)
        fleetstate.change(self.tmp, lambda s: s.pop("unlock_groups"))
        c.set_device_groups("dev-2", ["office"])
        c.set_device_groups("dev-2", ["secure-dev"])
        c.set_device_groups("dev-book", ["office"])                 # (no Tang server)
        self.assertEqual(self.settled, [["fig", "lychee"], ["dev-2", "fig", "lychee"]])

    def test_a_computer_that_changes_its_tang_servers_too(self):
        c = self.control(self.network())
        with mock.patch.object(c, "save_fleet"):
            c.set_computer("dev-2", rings=[])
            c.set_computer("dev-2", managed=False)
        self.assertEqual(self.settled, [["fig", "lychee"]])

    def test_at_boot_of_a_group_is_a_job_of_who_may_change_settings(self):
        me = types.SimpleNamespace(kiwi=["kiwi-server"], fleet_path="f")
        self.assertEqual(controlmod.not_taken("at-boot", [], "on-demand", "secure-dev"), "")
        self.assertEqual(controlmod.Control.argv(me, "at-boot", [], "on-demand", "secure-dev"),
                         ["kiwi-server", "unlock", "f", "--group=secure-dev", "--at-boot", "on-demand"])
        for hosts, group in ((["lychee"], "secure-dev"), ([], "--all")):
            with self.assertRaises(KiwiError):
                controlmod.Control.argv(me, "at-boot", hosts, "on-demand", group)

    def test_who_may(self):
        """As Unlock disk: an operator. A viewer starts none and stops none."""
        for route in ("/unlock/group", "/api/unlock/group"):
            self.assertEqual(may.takes("POST", route), may.job_needs("unlock"))
        self.assertEqual([may.allows(r, may.takes("POST", "/unlock/group")) for r in may.ROLES], [False, True, True])
        self.assertEqual(may.takes("POST", "/unlock/at-boot"), "settings")


class TestTheCommandLine(Network):
    def run_cli(self, f, *args):
        said, asked = [], []
        with mock.patch.object(util, "say", said.append), mock.patch.object(util, "warn", said.append), \
                mock.patch.object(tangkeys, "ask", lambda s, r, cmd, names, **k: asked.append((r, cmd, list(names))) or ""), \
                mock.patch("getpass.getuser", lambda: "mira"):
            self.rc = cli.main(["unlock", f.path] + list(args))
        return said, asked

    def test_for_stop_and_at_boot(self):
        f = self.network()
        said, asked = self.run_cli(f, "--group", "secure-dev", "--for", "8h")
        self.assertRegex(said[-1], r"^secure-dev: 3 PCs · Automatic until (tomorrow )?\d\d:\d\d · mira$")
        until = tangkeys.group_times(f)["secure-dev"]["until"]
        self.assertAlmostEqual(until, time.time() + 8 * HOUR, delta=90)
        self.assertIn(("infra", "may", ["dev-1@%d" % until, "dev-2", "fig", "lychee"]), asked)
        said, asked = self.run_cli(f, "--group", "secure-dev", "--stop")
        self.assertIn(("infra", "may", ["dev-2", "fig", "lychee"]), asked)
        said, asked = self.run_cli(f, "--group", "secure-dev", "--at-boot", "on-demand")
        self.assertIn(("infra", "may", ["fig", "lychee"]), asked)
        self.assertEqual(config.Fleet.load(f.path).defaults["unlock"]["groups"], {"secure-dev": "on-demand"})
        self.run_cli(f, "--group", "secure-dev", "--for", "on")
        self.assertEqual(tangkeys.group_times(f)["secure-dev"]["until"], 0)

    def test_stop_with_a_file_that_cannot_be_read(self):
        f = self.network()
        self.run_cli(f, "--group", "secure-dev", "--for", "on")
        with mock.patch.object(unlock, "group_rows", mock.Mock(side_effect=KiwiError("desk-1: its VPN address cannot be read"))):
            said, _asked = self.run_cli(f, "--group", "secure-dev", "--stop")
        self.assertEqual((self.rc or 0, said[-1]), (0, "secure-dev: stopped"))
        self.assertEqual(tangkeys.group_times(config.Fleet.load(f.path)), {})

    def test_a_groups_at_boot_leaves_every_computers_own_one(self):
        own = {"rings": ["infra"], "at_boot": "automatic"}
        f = self.network(pcs={"dev-1": ("10.8.20.2", {"rings": ["infra"]}), "dev-2": ("10.8.20.3", own), "dev-book": ("10.8.20.4", {"rings": ["infra"]})})
        clients = config.Fleet.load(f.path).raw["clients"]
        for value, there in (("on-demand", ["dev-2", "fig", "lychee"]), ("planned", ["dev-2", "fig", "lychee"]), ("automatic", ["dev-1", "dev-2", "dev-book", "fig", "lychee"])):
            _said, asked = self.run_cli(f, "--group", "secure-dev", "--at-boot", value)
            self.assertIn(("infra", "may", there), asked)
            f = config.Fleet.load(f.path)
            self.assertEqual((f.raw["clients"], f.defaults["unlock"]["groups"]), (clients, {"secure-dev": value}))
        self.run_cli(f, "--group", "secure-dev", "--at-boot", "on-demand")
        f = config.Fleet.load(f.path)
        servers = unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))
        row = ui.unlock_group(unlock.groups_now(unlock.group_rows(f, servers), {})[0])
        self.assertEqual((row["sub"], [b["label"] for b in row["buttons"]], row["menu"][-1]["label"]),
                         ("3 PCs · 2 of 3 On demand", ["Automatic for 8 h"], "On demand"))

    def test_what_is_refused(self):
        f = self.network()
        for args in (["--group", "nobody", "--for", "8"], ["--group", "secure-dev"], ["--group", "secure-dev", "--for", "25h"], ["--for", "8"], ["--stop"],
                     ["lychee", "--group", "secure-dev", "--for", "8"], ["--group", "secure-dev", "--for", "8", "--stop"]):
            said, asked = self.run_cli(f, *args)
            self.assertTrue(self.rc, args)
            self.assertEqual(asked, [], args)
        self.assertEqual(tangkeys.group_times(f), {})


class TestTheRows(Network):
    def rows(self, f, said=None, now=NOW):
        servers = unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))
        return unlock.groups_now(unlock.group_rows(f, servers), tangkeys.group_times(f, now), said)

    def test_a_network_without_groups_or_computers_sees_nothing_new(self):
        for pcs in ({}, {"alone": self.PCS["alone"]}):
            self.assertEqual(self.rows(self.network(pcs=pcs)), [])
        machine = {"name": "lychee", "way": "by itself", "line": "via papaya", "chip": "Tang", "rings": [], "power_cut": "opens"}
        titles = [p.get("title") for p in ui.nbde([machine], ("ok", ""), groups=[])["parts"]]
        self.assertNotIn("VPN groups", titles)

    def test_a_computer_with_a_number_for_a_name(self):
        """YAML reads `123:` as a number."""
        f = self.network(pcs={})
        t.write(os.path.join(self.tmp, "secrets", "devices", "123.conf"), "[Interface]\nPrivateKey = x\nAddress = 10.8.20.9/32\n")
        text = util.read_text(f.path).replace("clients: {}", "clients:\n  123:\n    unlock: {rings: [infra], at_boot: on-demand}")
        util.write_text(f.path, text)
        f = config.Fleet.load(f.path)
        self.assertEqual(list(f.raw["clients"]), [123])
        self.assertEqual([(g["name"], [m["name"] for m in g["members"]], g["can"]) for g in self.rows(f)], [("secure-dev", ["123"], True)])
        self.give(f, "secure-dev", 0)
        self.assertIn("123@0", self.allowed(f))

    def test_a_repeated_server_counts_once_in_the_disk_records(self):
        from kiwiserver import machtable
        old = {"rings": ["home", "home"], "threshold": 2}
        f = self.network(pcs={"dev-1": ("10.8.20.2", old)})
        saved = machtable.desk_settings({"unlock": old}, rings=["home"], network_rings=["home"])
        for block in (tangkeys.blocks(f)["dev-1"], tangkeys.binding(old), saved["unlock"]):
            with self.subTest(block=block):
                self.assertEqual((block["rings"], block["threshold"]), (["home"], 1))
        shown = controlmod.Control.desk_settings_now(mock.Mock(fleet_path=f.path), "dev-1")
        self.assertEqual(shown["settings"]["rings"], ["home"])
        self.assertEqual(old["rings"], ["home", "home"])

    def test_removing_a_server_cannot_count_the_one_left_twice(self):
        f = self.network(lychee={"rings": ["home", "home", "infra"], "threshold": 2})
        server = f.hosts["papaya"]
        changes, warnings = rings.without(f, server, {"infra": (server, 7500)})
        self.assertNotIn("lychee", changes)
        self.assertTrue(any("lychee needs 2 Tang servers" in line for line in warnings))

    def test_how_many_tang_servers_its_disk_needs(self):
        """As its disk is bound (clientagent.unlock_tree): all that it names, unless its settings say fewer."""
        for more, off, can in (({}, ["infra"], False), ({}, [], True), ({"threshold": 1}, ["infra"], True), ({"threshold": 1}, ["infra", "home"], False),
                               ({"rings": ["infra", "gone"]}, [], False),
                               ({"rings": ["home", "home", "infra"], "threshold": 2}, ["infra"], False)):
            f = self.network(pcs={"dev-1": ("10.8.20.2", dict({"rings": ["infra", "home"], "at_boot": "on-demand"}, **more))})
            servers = unlock.ring_servers(f, lambda h: rolesmod.resolve_settings(self.roles[h.role], h, self.ms))
            for ring in off:
                servers[ring][0].module_settings["tang"]["stopped"] = [ring]
            g = unlock.groups_now(unlock.group_rows(f, servers), {})[0]
            self.assertEqual((g["members"][0]["chip"], g["can"]), ("Tang" if can else "Tang off", can), (more, off))
            tree = clientagent.unlock_tree("dev-1", {"unlock": {"rings": ["infra", "home"], "via": {"infra": "http://a", "home": "http://b"}, **{k: v for k, v in more.items() if k == "threshold"}}},
                                           servers, lambda *a: "{}")
            self.assertEqual(json.dumps(tree).count('"t": %d' % more.get("threshold", 2)) > 0, True, tree)

    def test_no_button_where_it_would_open_none(self):
        f = self.network()
        for said, chip in (({"crypt": 0}, "Not encrypted"), ({"crypt": 1, "clevis": 0}, "LUKS password")):
            g = self.rows(f, {n: said for n in self.PCS})[1]
            self.assertEqual(({m["chip"] for m in g["members"]}, g["can"]), ({chip}, False))
            r = ui.unlock_group(g)
            self.assertEqual((r.get("buttons") or [], [m["label"] for m in r.get("menu") or []]), ([], ["On demand"]))
        self.assertTrue(self.rows(f, {})[1]["can"])                                 # nothing said yet: not known, so it can be asked for
        for acts, words in (([""], "has a Tang server"), (["automatic", ""], "Automatic already"), (["on-demand", "automatic"], "unlocks none")):
            self.assertIn(words, unlock.group_cannot({"members": [{"acts": a} for a in acts]}))

    def group(self, **more):
        g = {"name": "secure-dev", "at_boot": "", "until": None, "hours": None, "by": "", "can": True, "members": [
            {"name": "dev-1", "kind": "PC", "chip": "Tang", "acts": "on-demand"}, {"name": "dev-2", "kind": "PC", "chip": "Tang off", "acts": "on-demand"},
            {"name": "dev-book", "kind": "laptop", "chip": "LUKS password", "acts": ""}]}
        return dict(g, **more)

    def test_the_approved_row(self):
        r = ui.unlock_group(self.group())
        self.assertEqual((r["title"], r["sub"]), ("secure-dev", "2 PCs, 1 laptop · On demand"))
        self.assertEqual([(b["label"], b["do"]) for b in r["buttons"]], [("Automatic for 8 h", "unlock-group:8:secure-dev")])
        self.assertEqual([m["label"] for m in r["menu"]], ["1 hour", "4 hours", "24 hours", "Until I switch it off"])
        self.assertEqual([(x["title"], x.get("sub") or "", x["pills"]) for x in r["expand"]],
                         [("dev-1", "", [("Tang", "acc")]), ("dev-2", "", [("Tang off", "dim")]), ("dev-book", "", [("LUKS password", "dim")])])
        with mock.patch.object(ui, "clock_at", lambda x: "17:12"):
            r = ui.unlock_group(self.group(until=NOW, by="mira"))
            self.assertEqual((r["sub"], [b["label"] for b in r["buttons"]], r.get("menu") or []), ("2 PCs, 1 laptop · Automatic until 17:12 · mira", ["Stop"], []))
            for by in ("mira", "a-person-with-a-very-long-account-name"):
                self.assertLessEqual(len(ui.unlock_group_line(self.group(until=NOW, by=by))), 50)
        self.assertEqual(ui.unlock_group_line(self.group(until=0, by="mira")), "2 PCs, 1 laptop · Automatic · mira")

    def test_what_its_computers_have_themselves(self):
        g = self.group(can=True)
        g["members"][0]["acts"] = "automatic"
        r = ui.unlock_group(g)
        self.assertEqual((r["sub"], r["menu"][-1]), ("2 PCs, 1 laptop · 1 of 2 On demand", {"label": "On demand", "do": "at-boot-group:on-demand:secure-dev"}))
        g["members"][1]["acts"] = "automatic"
        r = ui.unlock_group(dict(g, can=False))
        self.assertEqual((r["sub"], r.get("buttons") or [], [m["label"] for m in r["menu"]]), ("2 PCs, 1 laptop · Automatic", [], ["On demand"]))
        for m in g["members"]:
            m["acts"] = ""
        r = ui.unlock_group(dict(g, can=False))                     # none has a Tang server: nothing to press
        self.assertEqual((r["sub"], r.get("buttons") or [], r.get("menu") or []), ("2 PCs, 1 laptop", [], []))

    def test_a_laptop_and_its_chip_by_what_its_agent_said(self):
        line = next(x for x in clientagent.FACTS.splitlines() if "chassis_type" in x)
        for number, laptop in ((3, False), (10, True), (31, True), ("", False)):       # (desktop, notebook, convertible, no such file)
            path = os.path.join(self.tmp, "chassis_type")
            util.write_text(path, "%s\n" % number)
            got = subprocess.run(["sh", "-c", line.replace("/sys/class/dmi/id/chassis_type", path if number else path + "-none")], capture_output=True, text=True, timeout=30)
            self.assertEqual((clientagent.parse(got.stdout).get("chassis"), got.stderr), ("laptop" if laptop else None, ""), number)
        self.assertEqual(clientagent.parse("chassis laptop\ncrypt 1\nclevis 1\n")["chassis"], "laptop")
        self.assertNotIn("chassis", clientagent.parse("chassis spaceship\n"))
        got = {m["name"]: (m["kind"], m["chip"]) for m in self.rows(self.network(), {
            "dev-1": {"chassis": "laptop", "crypt": 1, "clevis": 0}, "dev-2": {"crypt": 1, "clevis": 1}, "dev-book": {"crypt": 0}})[1]["members"]}
        self.assertEqual(got, {"dev-1": ("laptop", "LUKS password"), "dev-2": ("PC", "Tang"), "dev-book": ("PC", "Not encrypted")})


class TestTheApi(FormsBase):
    PCS, network, allowed = Network.PCS, Network.network, Network.allowed

    def test_a_group_opened_and_stopped_over_it(self):
        """The whole way: the request, the control node's own method, and the list its Tang server would hear."""
        self.log_in()
        f, settled = self.network(), []
        with mock.patch.object(self.c, "_settle_tang", lambda: settled.append(self.allowed(config.Fleet.load(f.path), now=time.time()))):
            status, got, _h = self.call("POST", "/api/unlock/group", {"group": "secure-dev", "hours": 1})
            self.assertEqual((status, got["group"]["by"], got["group"]["hours"]), (200, "phone", 1), got)
            until = got["group"]["until"]
            status, got, _h = self.call("POST", "/api/unlock/group", {"group": "secure-dev", "stop": True})
            self.assertEqual((status, got["group"]["until"]), (200, None))
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "stop": True})[0], 409)
        self.assertEqual(settled, [["dev-1@%d" % until, "dev-2", "fig", "lychee"], ["dev-2", "fig", "lychee"]])

    def test_another_page_cannot_start_one_with_the_pages_login(self):
        """A browser that names no origin: the page's own mark, or Fetch Metadata that says it is the page (own_pages_only)."""
        self.log_in()
        asked, body = [], json.dumps({"group": "secure-dev", "hours": 8}).encode()

        def post(**headers):
            req = urllib.request.Request(self.url + "/api/unlock/group", data=body, headers=dict({"Cookie": self.cookie, "Content-Type": "application/json"}, **headers))
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                with e:
                    return e.code
        with mock.patch.object(self.c, "unlock_group", lambda *a: asked.append(a) or {}):
            for bad in ({}, {"Origin": "null"}, {"Origin": "null", "X-Kiwi-CSRF": "x"}, {"Origin": "https://cloud.papaya.example"}, {"Sec-Fetch-Site": "same-site"}):
                self.assertEqual((post(**bad), asked), (403, []), bad)
            for good in ({"Origin": self.url}, {"Origin": "null", "Sec-Fetch-Site": "same-origin"}, {"Origin": "null", "X-Kiwi-CSRF": self.c.csrf(self.cookie.partition("=")[2])}):
                self.assertEqual(post(**good), 200, good)
        self.assertEqual(len(asked), 3)

    def test_the_route(self):
        self.log_in()
        asked = []
        group = {"name": "secure-dev", "until": NOW, "members": []}
        with mock.patch.object(self.c, "unlock_group", lambda *a: asked.append(a) or group), \
                mock.patch.object(self.c, "unlock_picture", lambda: []), mock.patch.object(self.c, "unlock_groups", lambda: [group]), \
                mock.patch.object(self.c, "unlock_kit_state", lambda who: {}):
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "hours": 8})[:2], (200, {"group": group}))
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "stop": True})[0], 200)
            for bad in ({}, {"group": "secure-dev"}, {"group": "secure-dev", "hours": "8"}, {"group": "secure-dev", "hours": True}, {"group": "", "hours": 8},
                        {"group": "secure-dev", "hours": 8, "stop": True}, {"group": "secure-dev", "stop": False}, {"group": ["x"], "hours": 8}):
                self.assertEqual(self.call("POST", "/api/unlock/group", bad)[0], 400, bad)
            self.assertEqual(self.call("POST", "/api/unlock/group", {"group": "secure-dev", "hours": 8}, token="")[0], 401)
            got = self.call("GET", "/api/unlock")
            self.assertEqual((got[0], got[1].get("groups")), (200, [group]), got[1])
        self.assertEqual(asked, [("secure-dev", 8, "phone", False), ("secure-dev", 0, "phone", True)])


if __name__ == "__main__":
    unittest.main()
