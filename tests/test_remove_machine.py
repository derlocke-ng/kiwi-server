"""A machine leaves the network (`kiwi-server remove`, cli.cmd_remove): off the VPN server of every master in use, also when it was cut
off in between or a master did not answer; and what is refused is refused before anything of it changed."""
import contextlib
import io
import os
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import Base, write  # noqa: E402
from test_masters import FLEET  # noqa: E402
from kiwiserver import cli, clientagent, config, leaving, masters, remote, setup as setupmod, util, wgplain  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Cut(BaseException):
    """The power is gone: nothing catches it."""


class RemoveBase(Base):
    def setUp(self):
        super().setUp()
        self.on, self.silent = {}, set()            # {master: the wg0.conf it runs with}, the ones that do not answer

        def push(host, tgt, runner=None, loaded=None):
            if host.name in self.silent:
                raise KiwiError("%s is not reached" % host.name)
            self.on[host.name] = util.read_text(wgplain.conf_path(host.fleet, host.name))
            return True
        for target, name, new in ((setupmod, "meshes_in_use", lambda home=None: set()), (wgplain, "push", push),
                                  (remote, "reach", lambda h, ssh=None: h.name), (remote, "answering", lambda h: None),
                                  (remote, "run", lambda *a, **k: b""), (cli, "forward_to_control", lambda *a, **k: False)):
            self.enterContext(mock.patch.object(target, name, new))

    def network(self, text=None, two=True):
        """crumble and crumble-b, both masters in use, with papaya on the VPN of each."""
        self.path = os.path.join(self.tmp, "fleet.yaml")
        write(self.path, text or FLEET % "")
        if two:
            masters.in_use(config.Fleet.load(self.path), "crumble-b")
        f = self.load()
        for m in f.masters():
            m = cli._master_of(f, self.roles, self.ms, m.name)
            for n in (f.hosts["papaya"].hostname, "annas-phone"):
                if not wgplain.Peers(f, m).client(n):
                    wgplain.Peers(f, m).create(n)
            stem = cli.conf_stem(f, m, f.hosts["papaya"].hostname)
            write(f.resolve_path("secrets/%s.conf" % stem), "[Interface]\nAddress = 10.10.0.9/24\n")
            write(f.resolve_path("secrets/devices/%s.conf" % cli.conf_stem(f, m, "annas-phone")), "[Interface]\nAddress = 10.10.3.9/24\n")
            self.on[m.name] = util.read_text(wgplain.conf_path(f, m.name))
        cli.record_applied(f, *[m.name for m in f.masters()])           # (both run)
        return f

    def load(self):
        return config.Fleet.load(self.path)

    def cli(self, *args):
        out, quiet = io.StringIO(), util.QUIET
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(sys, "stdin", io.StringIO("")):
            try:
                rc = cli.main(list(args))
            except SystemExit as e:
                rc = e.code
            finally:
                util.QUIET = quiet
        return rc, out.getvalue()

    def remove(self, name="papaya"):
        return self.cli("remove", self.path, name, "--yes")

    def peers(self, f, master, name):
        return any(c.get("name") == name for c in wgplain.Peers(f, f.hosts[master]).clients())


class TestOffEveryMaster(RemoveBase):
    def test_a_machine_is_off_every_master_in_use(self):
        f = self.network()
        self.assertEqual(sorted(m.name for m in f.masters()), ["crumble", "crumble-b"])
        host = f.hosts["papaya"].hostname
        for m in ("crumble", "crumble-b"):
            self.assertIn(host, self.on[m])
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        self.assertNotIn("vpn_off", cli.fleet_state(self.load()))   # (nothing waits)
        for m in ("crumble", "crumble-b"):
            self.assertFalse(self.peers(f, m, host), m)             # its own record
            self.assertNotIn("# %s (" % host, self.on[m])           # and what it runs with
            self.assertIn("# annas-phone (", self.on[m])            # (the others stay)
        self.assertIn("its WireGuard key no longer works", said)
        self.assertEqual([x for x in os.listdir(f.resolve_path("secrets")) if x.startswith(host)], [])

    def test_who_left_while_a_master_was_updated_stays_off_it(self):
        """The role script holds the peers of the update's beginning and writes them minutes later: a lost phone was let in again."""
        f = self.network()
        brought = dict(self.on)
        rc, said = self.cli("device", "remove", self.path, "annas-phone")
        self.assertEqual(rc, 0, said)
        self.assertNotIn("# annas-phone (", self.on["crumble"], said)
        self.assertNotIn("vpn_off", cli.fleet_state(self.load()))   # (both said that it is off)
        self.on.update(brought)                                     # the role script, begun before
        f = self.load()
        for m in ("crumble", "crumble-b"):
            master, out = cli._master_of(f, self.roles, self.ms, m), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                cli.vpn_off_waiting(f, master, m)
            self.assertNotIn("# annas-phone (", self.on[m])
            self.assertIn("its VPN peers changed during the update", out.getvalue())
            self.assertIn("# %s (" % f.hosts["papaya"].hostname, self.on[m])
        self.silent, self.on["crumble"] = {"crumble"}, brought["crumble"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.vpn_off_waiting(f, cli._master_of(f, self.roles, self.ms, "crumble"), "crumble")
        self.assertIn("crumble: its VPN peers may be those from before the update until its next one", out.getvalue())
        # a config of one's own is left alone
        master = cli._master_of(f, self.roles, self.ms, "crumble")
        write(os.path.join(self.tmp, "mine.conf"), "[Interface]\n")
        master.module_settings["vpn-server"]["server_config"] = "mine.conf"
        self.silent = set()
        cli.vpn_off_waiting(f, master, "crumble")
        self.assertEqual(self.on["crumble"], brought["crumble"])

    def test_one_that_does_not_answer_is_said_and_gets_it_with_its_next_update(self):
        f, host = self.network(), "papaya.kiwi"
        self.silent = {"crumble-b"}
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        self.assertIn("crumble-b does not answer: it accepts the WireGuard key of %s until its next update" % f.hosts["papaya"].hostname, said)
        self.assertNotIn("no longer works", said)
        self.assertNotIn("# %s (" % host, self.on["crumble"])
        # what its next update carries, and any push: the network's data is without it
        self.assertNotIn(f.hosts["papaya"].hostname, util.read_text(wgplain.conf_path(f, "crumble-b")))
        self.assertEqual(list(cli.fleet_state(self.load())["vpn_off"]), ["crumble-b"])
        f = self.load()
        master = cli._master_of(f, self.roles, self.ms, "crumble-b")
        cli.vpn_off_waiting(f, master, "crumble-b")
        self.assertIn("crumble-b", cli.fleet_state(f)["vpn_off"])           # (silent still: it stays noted)
        self.silent, before = set(), dict(self.on)
        cli.vpn_off_waiting(f, master, "crumble-b")
        self.assertNotIn("# %s (" % host, self.on["crumble-b"])
        self.assertIn("# %s (" % host, before["crumble-b"])
        self.assertNotIn("vpn_off", cli.fleet_state(f))

    def test_cut_off_after_the_record_the_same_command_still_brings_it_to_the_masters(self):
        f = self.network()
        host = f.hosts["papaya"].hostname
        with mock.patch.object(wgplain, "push_all", side_effect=Cut):
            with self.assertRaises(Cut):
                self.remove()
        self.assertFalse(self.peers(f, "crumble", host))
        self.assertIn(host, self.on["crumble"])                     # its key works there yet
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        for m in ("crumble", "crumble-b"):
            self.assertNotIn("# %s (" % host, self.on[m])

    def test_a_phone_cut_off_after_the_record_too(self):
        f = self.network()
        with mock.patch.object(wgplain, "push_all", side_effect=Cut):
            with self.assertRaises(Cut):
                self.cli("device", "remove", self.path, "annas-phone")
        self.assertFalse(self.peers(f, "crumble", "annas-phone"))
        rc, said = self.cli("device", "remove", self.path, "annas-phone")
        self.assertEqual(rc, 0, said)
        for m in ("crumble", "crumble-b"):
            self.assertNotIn("annas-phone", self.on[m])

    def test_a_new_machine_of_the_same_name_keeps_its_key_when_the_master_answers_again(self):
        f = self.network(two=False)
        host, master = f.hosts["papaya"].hostname, f.hosts["crumble"]
        key = wgplain.Peers(f, master).client(host)["publicKey"]
        self.silent = {"crumble"}
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        self.assertIn("until its next update", said)
        f = self.load()
        master = cli._master_of(f, self.roles, self.ms, "crumble")
        self.assertIn("crumble", cli.fleet_state(f)["vpn_off"])
        new = wgplain.Peers(f, master).create(host)
        self.silent.clear()
        cli.vpn_off_waiting(f, master, "crumble")
        self.assertNotIn(key, self.on["crumble"])
        self.assertIn(new["publicKey"], self.on["crumble"])
        self.assertIn("annas-phone", self.on["crumble"])
        self.assertNotIn("vpn_off", cli.fleet_state(f))


class TestCheckedFirst(RemoveBase):
    def test_only_its_certificates_go_after_the_fleet_file_is_written(self):
        f = self.network()
        folder = f.resolve_path("secrets/ca/hosts")
        host = f.hosts["papaya"].hostname
        labels = [host, host + ".netboot", host + ".onion-services", host + ".more", host + "s"]
        for label in labels:
            write(os.path.join(folder, label, "privkey.pem"), label)
        save = util.write_text

        def cut(path, *args, **kw):
            if path == self.path:
                raise Cut
            save(path, *args, **kw)

        with mock.patch.object(util, "write_text", cut), self.assertRaises(Cut):
            self.remove()
        self.assertIn("papaya", self.load().hosts)
        self.assertCountEqual(os.listdir(folder), labels)
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        self.assertCountEqual(os.listdir(folder), labels[3:])

    def test_another_machine_can_have_the_netboot_name(self):
        f = self.network(FLEET % "" + "  pear: {role: bare, hostname: papaya.kiwi.netboot}\n")
        folder = f.resolve_path("secrets/ca/hosts")
        for h in ("papaya", "pear"):
            write(os.path.join(folder, f.hosts[h].hostname, "privkey.pem"), h)
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        self.assertEqual(os.listdir(folder), ["papaya.kiwi.netboot"])

    def snapshot(self):
        """Everything of the network's folder but its lock files."""
        out = {}
        for d, _dirs, files in os.walk(self.tmp):
            for n in files:
                if "lock" not in n:
                    with open(os.path.join(d, n), "rb") as fh:
                        out[os.path.relpath(os.path.join(d, n), self.tmp)] = fh.read()
        return out

    def test_a_name_in_quotes_is_taken_out(self):
        for q in ("'", '"'):
            self.network((FLEET % "").replace("  papaya:", "  %spapaya%s:" % (q, q)))
            rc, said = self.remove()
            self.assertEqual(rc, 0, said)
            self.assertNotIn("papaya", util.read_text(self.path))
            self.assertIn("# the first master", util.read_text(self.path))

    def test_what_cannot_be_taken_out_as_text_changes_nothing(self):
        self.network((FLEET % "").replace("  papaya:\n    role: node\n", "  ? papaya\n  : role: node\n"))
        self.load().machine_mark(self.load().hosts["papaya"])       # (its secret is there)
        before, on = self.snapshot(), dict(self.on)
        rc, said = self.remove()
        self.assertEqual(rc, 1, said)
        self.assertIn("by hand", said)
        self.assertEqual((self.snapshot(), self.on), (before, on))

    def test_a_master_with_a_standby_in_its_block_waits_for_that_one(self):
        more = "      crumble-c: {target: debian, endpoint: 45.0.0.9}"
        self.network(FLEET % more)
        f = self.load()
        self.assertEqual(sorted(f.hosts), ["crumble", "crumble-b", "crumble-c", "papaya"])
        key = f.resolve_path("secrets/ca/hosts/%s/privkey.pem" % f.hosts["crumble"].hostname)
        write(key, "shared")
        before = self.snapshot()
        rc, said = self.remove("crumble")
        self.assertEqual(rc, 1, said)
        self.assertIn("crumble has a standby master, crumble-c, which would go with it. Remove crumble-c first", said)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.remove("crumble-c")[0], 0)
        self.assertEqual(util.read_text(key), "shared")
        self.assertEqual(sorted(self.load().hosts), ["crumble", "crumble-b", "papaya"])

    def test_its_line_in_backup_hosts_goes_with_it(self):
        for names, left, said_ in ((["papaya", "crumble"], ["crumble"], "the network backup goes to crumble"),
                                   (["papaya"], None, "the network backup goes to every machine that is set up")):
            self.network((FLEET % "").replace("  domain: kiwi\n", "  domain: kiwi\n  backup:\n    hosts: [%s]    # mine\n    keep: 5\n" % ", ".join(names)))
            self.assertEqual(self.load().errors, [])
            rc, said = self.remove()
            self.assertEqual(rc, 0, said)
            self.assertIn(said_, said)
            self.assertEqual((self.load().errors, yaml.safe_load(util.read_text(self.path))["defaults"]["backup"].get("hosts")), ([], left))

    def test_the_keys_kept_under_its_name_go_with_it(self):
        """Backlog 646, 2.16: a new machine of that name took them over, and the removed one may still run with them."""
        f = self.network()
        files = ("ai/%s.key", "riseup/%s.ovpn", "openers/%s_ed25519", "openers/%s_ed25519.pub", "lease/%s_ed25519",
                 "lease/%s_ed25519.pub", "standby/%s_ed25519", "standby/%s_ed25519.pub", "standby/%s.hostkey", "standby/%s.volumes")
        theirs = ["secrets/" + p % n for p in files + ("admin.%s.password", "rescue/%s.password") for n in ("crumble", "papaya-2")]
        mine = ["secrets/" + p % "papaya" for p in files]
        console = ["secrets/admin.papaya.password", "secrets/rescue/papaya.password"]
        for p in theirs + mine + console:
            write(f.resolve_path(p), "x")
        rc, said = self.remove()
        self.assertEqual(rc, 0, said)
        self.assertEqual([p for p in mine if os.path.exists(f.resolve_path(p))], [])
        self.assertEqual([p for p in theirs if not os.path.exists(f.resolve_path(p))], [])
        self.assertEqual([p for p in console if not os.path.exists(f.resolve_path(p))], [])     # (its disk was not erased: they still log in there)

    def test_the_first_of_two_masters_goes_with_a_warning(self):
        """Backlog 649: the devices' WireGuard configs name it and nothing moves them to the second one. Said before the question and at the
        end, where "apply the other machines" would take their VPN away. Never refused; the second one goes as before."""
        f = self.network()
        said_first = "crumble is the first of the masters: the WireGuard configs of the machines, desktops and phones name it"
        rc, said = self.cli("remove", self.path, "crumble", "--dry-run")
        self.assertEqual(rc, 0, said)
        self.assertIn(said_first, said)
        self.assertIn("crumble-b does not take them over", said)
        rc, said = self.cli("remove", self.path, "crumble-b", "--dry-run")
        self.assertNotIn("first of the masters", said)
        rc, said = self.remove("crumble")
        self.assertEqual((rc, sorted(self.load().hosts)), (0, ["crumble-b", "papaya"]), said)
        self.assertIn(said_first, said)
        self.assertNotIn("Now apply the other machines", said)
        self.assertIn("Do not apply the other machines before each has a new WireGuard config from crumble-b", said)
        self.assertTrue(os.path.isfile(f.resolve_path("secrets/wg-easy/crumble.json")))       # (what the configs need to go on stays)

    def test_its_name_in_unlock_openers_goes_with_it(self):
        """Backlog 646, 2.12: it stayed there, and no apply of the other machine passed the check any more."""
        for opens, left in (("[papaya, crumble-b]", ["crumble-b"]), ("[papaya]", [])):          # (none left: nobody opens the way, never everybody)
            self.network()
            text = util.read_text(self.path)
            write(self.path, text.replace("  crumble:\n", "  crumble:\n    unlock:\n      openers: %s    # mine\n" % opens, 1))
            self.assertEqual(self.load().validate(self.roles), [])
            rc, said = self.remove()
            self.assertEqual(rc, 0, said)
            self.assertEqual(self.load().validate(self.roles), [])
            self.assertEqual(yaml.safe_load(util.read_text(self.path))["hosts"]["crumble"]["unlock"]["openers"], left)

    def test_a_machine_whose_settings_would_not_be_valid_without_it_is_refused_first(self):
        self.network()
        before, real = self.snapshot(), config.Host.validate

        def validate(host, roles):
            return real(host, roles) + (["%s: it needs papaya" % host.name] if host.name == "crumble" and "papaya" not in host.fleet.hosts else [])
        with mock.patch.object(config.Host, "validate", validate):
            rc, said = self.remove()
        self.assertEqual(rc, 1, said)
        self.assertIn("Without papaya the network's settings would not be valid: crumble: it needs papaya. Change that first", said)
        self.assertEqual(self.snapshot(), before)

    def test_a_network_that_would_not_be_valid_without_it_is_refused_first(self):
        self.network()
        before, real = self.snapshot(), config.Fleet

        class Without(real):
            def __init__(self, path, data, *a, **k):
                super().__init__(path, data, *a, **k)
                if "papaya" not in self.hosts:
                    self.errors.append("something needs papaya")
        with mock.patch.object(config, "Fleet", Without):
            rc, said = self.remove()
        self.assertEqual(rc, 1, said)
        self.assertIn("Without papaya the network's settings would not be valid: something needs papaya. Change that first", said)
        self.assertEqual(self.snapshot(), before)


if __name__ == "__main__":
    unittest.main()


class TestCutOffAtTheFleetFile(RemoveBase):
    """Backlog 722: the power went between the fleet file and the marks. The next one of that name got the old keys."""
    NET = FLEET % "" + "  fig: {role: bare}\nclients:\n  desk: {}\n  anna-pc: {}\n"

    def setUp(self):
        super().setUp()
        self.f = self.network(self.NET)
        self.f.seed()
        self.host = self.f.hosts["papaya"].hostname
        self.db, self.cert = self.host + "/immich/db_password", self.f.resolve_path("secrets/ca/hosts/%s/privkey.pem" % self.host)
        self.f.change_pins(lambda pins: pins.update({self.db: "old", ".signing-key/desktop/desk": "old"}))
        write(self.cert, "old")
        cli.record_applied(self.f, "papaya")

    def cut(self, after, *args):
        """The command, and the power gone at the write of the fleet file, before it or right `after`."""
        save = util.write_text

        def cut(path, *a, **kw):
            if path != self.path or after:
                save(path, *a, **kw)
            if path == self.path:
                raise Cut
        with mock.patch.object(util, "write_text", cut), self.assertRaises(Cut):
            self.cli(*args)
        self.assertTrue(leaving.waits(self.tmp))

    def left(self):
        """What is there by the name papaya."""
        pins = self.load().pins()
        return [x for x, there in ((self.db, self.db in pins), ("report key", ".again/machine/" + self.host not in pins), ("onion keys", ".again/onion/papaya" not in pins),
                                   ("certificate", os.path.exists(self.cert)), ("applied", "papaya" in cli.fleet_state(self.f).get("applied", {}))) if there]

    def test_a_machine(self):
        self.cut(True, "remove", self.path, "papaya", "--yes")
        self.assertNotIn("papaya", self.load().hosts)
        self.assertEqual(len(self.left()), 5)           # (the power was gone)
        self.assertEqual(self.cli("list", self.path)[0], 0)
        self.assertEqual(self.left(), [])
        self.assertFalse(leaving.waits(self.tmp))
        pins = self.load().pins()
        self.assertEqual([v for k, v in pins.items() if k.startswith("removed/") and k.endswith("/" + self.db)], ["old"])
        # and once only: one of its name that is added now keeps what it gets
        self.cli("list", self.path)
        self.assertEqual(self.load().pins(), pins)

    def test_a_second_or_standby_master_leaves_no_key(self):
        f = self.load()
        files = masters.files_of(f, "crumble-b")
        self.assertTrue(files)
        self.cut(True, "remove", self.path, "crumble-b", "--yes")
        self.assertEqual(self.cli("list", self.path)[0], 0)
        self.assertEqual([p for p in files if os.path.exists(p)], [])

    def test_a_desktop(self):
        kept = clientagent.disk_kept(self.load(), "desk")
        self.cut(True, "desktop", "remove", self.path, "desk")
        self.assertNotIn(".again/desktop/desk", self.load().pins())
        self.assertEqual(self.cli("list", self.path)[0], 0)
        pins = self.load().pins()
        self.assertIn(".again/desktop/desk", pins)
        self.assertNotIn(".signing-key/desktop/desk", pins)
        # the LUKS password its disk has is set aside, not one of the next desktop's
        aside = {k.split("/", 2)[2]: v for k, v in pins.items() if k.startswith("removed/")}
        self.assertEqual(aside, {k: clientagent._disk_text(v) for k, v in kept.items()})
        self.assertNotIn(".again/desktop/anna-pc", pins)

    def test_cut_off_before_it_changes_nothing_of_the_machine(self):
        for args in (("remove", self.path, "papaya", "--yes"), ("desktop", "remove", self.path, "desk")):
            self.cut(False, *args)
            was = self.load().pins()
            self.assertEqual(self.cli("list", self.path)[0], 0)
            self.assertFalse(leaving.waits(self.tmp))
            self.assertEqual(self.load().pins(), was)
        self.assertEqual(len(self.left()), 5)

    def test_a_removal_under_way_elsewhere_is_left_alone(self):
        import threading
        self.cut(True, "remove", self.path, "papaya", "--yes")
        held, done = threading.Event(), threading.Event()

        def other():
            with util.dir_lock(self.f.resolve_path("secrets")):
                held.set()
                done.wait(60)
        t = threading.Thread(target=other)
        t.start()
        self.addCleanup(t.join)
        self.addCleanup(done.set)
        held.wait(60)
        self.assertEqual(self.cli("list", self.path)[0], 0)
        self.assertTrue(leaving.waits(self.tmp))

    def test_a_copy_of_the_control_nodes_data_waits_for_the_control_node(self):
        """The marks are random: made here and there they would differ."""
        self.cut(True, "remove", self.path, "papaya", "--yes")
        with mock.patch.object(cli, "to_control_node", lambda _dir: True):
            self.assertEqual(self.cli("list", self.path)[0], 0)
        self.assertTrue(leaving.waits(self.tmp))
        self.assertEqual(len(self.left()), 5)
