"""A board that runs Debian or Armbian already, taken over (backlog 577): what adding two real boards on 27 Dec 2026 showed."""
import contextlib
import io
import os
import tempfile
import types
import unittest
from unittest import mock

from test_api_provision import SECRET, TestProvisionApi as _Provision
from test_kiwiserver import Base, KEY
from kiwiserver import addflow, adopt as adoptmod, cli, fleetstate, ui, util
from kiwiserver.util import KiwiError

BOARD = {"kind": "board", "address": "192.168.1.33", "login": "odroid", "password": SECRET, "name": "sloe", "plain": True,
         "preset": "minimal"}


class TestTheLastCheck(Base):
    """sshd has just read its settings again when the adoption looks whether the admin SSH key gets in."""

    def take(self, answers):
        d = self.base_defaults(target="debian")
        d.pop("disk")
        f = self.fleet({"defaults": d, "hosts": {"sloe": {"role": "node", "quiet": ["disk-plain"]}}})
        asked, noted = [], []

        def run_ok(tgt):
            asked.append(tgt)
            return answers[min(len(asked), len(answers)) - 1]
        with adoptmod.remote.setup_key("192.168.1.33", [KEY]), mock.patch.object(adoptmod, "bundle", lambda host: b"bundle"), \
                mock.patch.object(adoptmod.remote, "run_ok", run_ok), \
                mock.patch.object(adoptmod.remote, "KNOWN_HOSTS", ""), \
                mock.patch.object(adoptmod, "LOGIN_WAITS", (0, 0, 0), create=True):      # (a test before may have left its own record set)
            try:
                adoptmod.run(f.hosts["sloe"], "odroid@192.168.1.33", password="pw", taken=lambda: noted.append(1),
                             runner=lambda argv, **kw: types.SimpleNamespace(returncode=0, stdout=b"", stderr=b""))
            except KiwiError as e:
                return len(asked), noted, str(e)
        return len(asked), noted, ""

    def test_it_is_tried_again_before_it_gives_up(self):
        self.assertEqual(self.take([False, False, True]), (3, [1], ""))
        self.assertEqual(self.take([True]), (1, [1], ""))
        asked, noted, why = self.take([False])
        self.assertEqual((asked, noted), (4, [1]))              # noted as adopted: all of it is on the machine
        self.assertIn("does not let the admin SSH key in", why)


class TestTheLogin(Base):
    """The machine's own login may take the person's SSH key: a rented server is ordered with it."""

    def test_the_persons_keys_are_offered_beside_the_networks(self):
        f = self.fleet({"defaults": dict(self.base_defaults(target="debian"), disk=None), "hosts": {"sloe": {"role": "node", "quiet": ["disk-plain"]}}})
        home, said = self.enterContext(tempfile.TemporaryDirectory()), []
        os.makedirs(os.path.join(home, ".ssh"))
        network = f.hosts["sloe"].fleet.resolve_path("secrets/admin_ed25519")
        os.makedirs(os.path.dirname(network), exist_ok=True)
        for key in (network, os.path.join(home, ".ssh", "id_ed25519")):
            util.write_text(key, "a key\n")

        def runner(argv, **kw):
            said.append(argv)
            return types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"")
        with adoptmod.remote.setup_key("192.168.1.33", [KEY]), mock.patch.object(adoptmod, "bundle", lambda host: b"bundle"), mock.patch.dict(os.environ, HOME=home), \
                mock.patch.object(adoptmod.remote, "KNOWN_HOSTS", os.path.join(home, "known")), self.assertRaises(KiwiError):
            adoptmod.run(f.hosts["sloe"], "root@192.168.1.33", runner=runner)
        self.assertEqual([said[0][i + 1] for i, x in enumerate(said[0]) if x == "-i"], [network, os.path.join(home, ".ssh", "id_ed25519")])


class TestTheNextStep(_Provision):
    """An adopted machine is set up; nobody is told to make install media for it, which would erase it."""

    def adopt(self, **more):
        with mock.patch.object(self.c, "_run", lambda *a, **kw: None), contextlib.redirect_stderr(io.StringIO()):
            st, out, _h = self.call("POST", "/api/machines/adopt", dict(BOARD, **more))
        self.assertEqual(st, 200, out)
        return out

    def step(self, name="sloe"):
        self.c.fleet_info(fresh=True)
        return self.call("GET", "/api/steps?machine=" + name)[1]["steps"][0]

    def enrolled(self):
        """The master is set up. The folder the network's state is kept in."""
        folder = self.c.fleet_dir
        master = next(n for n, h in self.hosts().items() if h["role"] == "master")
        fleetstate.change(folder, lambda s: s.setdefault("applied", {}).update({master: 1}))
        return folder

    def test_mesh_among_the_apps_is_taken(self):
        self.network()
        self.adopt(modules=["mesh", "reverse-proxy"])
        self.assertEqual(self.hosts()["sloe"]["node"]["modules"], ["mesh", "reverse-proxy"])
        self.adopt(modules=["mesh"], name="damson", address="192.168.1.34")
        self.assertEqual(self.hosts()["damson"]["node"]["modules"], ["mesh"])       # the VPN alone, not the preset's apps
        st, out, _h = self.call("POST", "/api/machines/adopt", dict(BOARD, name="fig", address="192.168.1.35", modules=["mesh", "nonsense"]))
        self.assertEqual((st, out["error"]), (400, "Not an app a node runs here: nonsense."))

    def test_a_default_disk_does_not_make_it_a_machine_to_install(self):
        """kiwi2's file names a disk for every machine: the adopted board was one to install then."""
        self.network()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, util.read_text(path).replace("\ndefaults:\n", "\ndefaults:\n  disk: auto\n", 1), 0o600)
        self.enrolled()
        self.adopt()
        step = self.step()
        self.assertEqual((step["title"], [a["label"] for a in step["actions"]]), (ui.NOT_ADOPTED_WORDS[0], ["Adopt machine"]))

    def test_adopted_and_then_failed_its_step_is_set_up(self):
        self.network()
        folder = self.enrolled()
        self.adopt()
        fleetstate.change(folder, lambda s: s.setdefault("adopted", {}).update(sloe=5))
        info = self.c.fleet_info(fresh=True)
        row = next(h for h in info["hosts"] if h["name"] == "sloe")
        self.assertEqual(row["adopted"], 5)
        # (enrolled: its VPN config comes from a master that runs, which a test has not)
        rows = [dict(h, phase="install") if h["name"] == "sloe" else h for h in info["hosts"]]
        with mock.patch.object(self.c, "fleet_info", lambda *a, **kw: dict(info, hosts=rows)):
            step = self.call("GET", "/api/steps?machine=sloe")[1]["steps"][0]
            _s, page, _c = self.page("/hosts/sloe")
        self.assertEqual(step["title"], ui.ADOPTED_WORDS[0])
        self.assertEqual([a["label"] for a in step["actions"]], ["Set up", "Adopt again"])
        self.assertEqual(step["actions"][0]["job"], {"action": "setup", "hosts": ["sloe"], "only": True})
        self.assertIn(ui.ADOPTED_WORDS[0], page)
        self.assertNotIn("Make install media", page)
        with mock.patch.object(self.c, "fleet_info", lambda *a, **kw: dict(info, hosts=rows)):
            self.assertEqual(self.c._not_adopted_yet("192.168.1.33", "sloe"), "sloe")        # Adopt again finds it


# (the class it stands on has tests of its own: they run in their own file)
for _name in [n for n in dir(_Provision) if n.startswith("test_") and n not in vars(TestTheNextStep)]:
    setattr(TestTheNextStep, _name, None)
del _Provision


class TestWhatTheListSays(Base):
    def host(self, **over):
        d = self.base_defaults(target="debian")
        d.pop("disk")
        f = self.fleet({"defaults": d, "hosts": {"sloe": dict({
            "role": "node", "network": {"dhcp": False, "address": "192.168.1.33/24", "gateway": "192.168.1.1"}}, **over)}})
        return f, f.hosts["sloe"]

    def next(self, f, h):
        return cli.next_step(f, {}, h, [], types.SimpleNamespace(status=lambda: {"iso": ""}, iso="x.iso"))

    def test_the_phase_of_a_machine_taken_over_as_it_runs(self):
        f, h = self.host()
        phase, text = self.next(f, h)
        self.assertEqual(phase, "build")
        self.assertRegex(text, "(?i)adopt it")
        self.assertNotIn("install media", text)
        cli.record_adopted(f, "sloe")
        phase, text = self.next(f, h)
        self.assertEqual(phase, "install")
        self.assertRegex(text, "(?i)it is adopted.*set.?up")
        cli.record_applied(f, "sloe")
        self.assertEqual(self.next(f, h)[0], "applied")

    def test_one_that_is_installed_still_gets_its_media(self):
        f, h = self.host(disk="auto")
        cli.record_adopted(f, "sloe")
        self.assertIn("build", self.next(f, h)[0])

    def test_overview_names_no_install_media(self):
        row = {"name": "sloe", "role": "node", "target": "debian", "address": "192.168.1.33/24", "phase": "build"}
        for listed, title in ((row, "Not adopted"), (dict(row, phase="install", adopted=5), "Not set up")):
            got = ui.first_step(ui.machine("sloe", listed, None))["rows"][0]
            self.assertEqual(got["title"], title)
            self.assertNotIn("media", got["sub"])


class TestTheBoardsDns(unittest.TestCase):
    """Add machine > Board fills in the DNS server of the site whose router it fills in, not a gateway node's elsewhere."""
    HOSTS = [{"name": "mango", "role": "node", "phase": "applied", "modules": ["gateway"], "address": "192.168.7.5/24", "site": "office"},
             {"name": "lime", "role": "node", "phase": "applied", "modules": ["gateway"], "address": "192.168.2.20/24", "site": "home"}]
    DATA = {"hosts": {"quince": {"network": {"address": "192.168.2.9/24", "gateway": "192.168.2.1"}},
                      "lime": {"network": {"address": "192.168.2.20/24", "gateway": "192.168.2.1"}}}}

    def dns(self, hosts, data=None):
        return addflow.board_context(hosts, {}, data or self.DATA)["dns"]

    def test_a_gateway_node_of_another_site_is_not_suggested(self):
        self.assertEqual(self.dns(self.HOSTS), "192.168.2.20")
        self.assertEqual(self.dns(self.HOSTS[:1]), "")                      # its default gateway then
        same = [dict(self.HOSTS[0], address="192.168.2.5/24"), self.HOSTS[1]]       # two sites with one range
        self.assertEqual(self.dns(same), "192.168.2.20")


if __name__ == "__main__":
    unittest.main()
