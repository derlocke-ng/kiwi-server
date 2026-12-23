"""A network that is an older state of itself: restored from a network backup made between two rotations of the service secrets,
or taken over by a spare control node in the middle of one. Its machines have newer service secrets than it knows; Rotate
brings all of them onto one set again (docs/design/rotate-seed.md, "A network that is older than its machines"). The real `rotate
NETWORK seed` and `apply --no-run`; a machine is a stand-in that runs the real role script in its real order (the data disks' keys,
then the check of the seed), without what changes a system, and keeps what its databases, its apps' admins and its data disk have."""
import base64
import os
import re
import shutil
import subprocess
import unittest
from unittest import mock

import yaml

import test_kiwiserver as tk
import test_seed_kept as sk
from kiwimodules.machine import derive_secret, seed_id
from kiwiserver import cli, config, machineagent, masking, remote, rotate, seedline, store as storemod, util
from kiwiserver.util import KiwiError

DB = {"kn-immich-db": ("immich", "db_password"), "kn-paperless-db": ("paperless", "db_password")}
ADMIN = {"kn-immich": ("immich", "admin_password"), "kn-paperless": ("paperless", "admin_password")}


class Cut(BaseException):
    """The power goes out where the control node runs: what was not written to the disk is gone."""


# the end of a role script on a stand-in: its steps in their order, those that change the system left out. The check of the
# images comes right after the one of the seed: there the machine has taken the apply
ROLE = r'''
set +e
for f in ks_watchdog ks_journal_days ks_motd ks_stack_snapshot ks_took ks_ensure_user ks_ensure_podman ks_app_tools \
         ks_stack_host_prep ks_stack_hosts ks_local_cache ks_retire_docker mount systemctl cryptsetup; do eval "$f() { :; }"; done
ks_stack_preflight() { exit 0; }
findfs() { echo /dev/null; }; findmnt() { return 0; }
blkid() { [[ $* == *TYPE* ]] && echo crypto_LUKS || echo 1111-2222; }
KS_STACK_ENV=$KS_ETC/stack.env
ks_role_apply; exit 9
'''


class World(sk.Seeds):
    HOSTS = ("fig", "plum")

    def setUp(self):
        super().setUp()
        tk.write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        tk.write(os.path.join(self.tmp, "secrets", "known_hosts"), "")
        node = lambda ip, *mods: {"role": "node", "node": {     # noqa: E731
            "modules": ["vpn-client", *mods], "vpn_ip": ip, "vpn-client": {"wireguard_config": "secrets/wg.conf"}}}
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "fig": dict(node("10.8.0.25", "immich"), mounts=["LABEL=data /srv/data xfs"]), "plum": node("10.8.0.26", "paperless")}})
        self.m = {n: {"seed": "", "given": "", "has": {}, "data": {}} for n in self.HOSTS}
        self.off, self.broken, self.cut, self.n = set(), set(), 0, 0
        for target, new in ((remote, {"run": self.run_there, "put": self.put, "reach": lambda h, *_a, **_k: "core@" + h.name}),
                            (cli, {"share": lambda *_a: False, "out_dir_for": lambda *_a: os.path.join(self.tmp, "out")}),
                            (storemod.Store, {"exists": lambda _s: True, "is_open": lambda _s: True, "sync": self.sync})):
            for k, v in new.items():
                self.enterContext(mock.patch.object(target, k, v))
        self.sync()
        for n in self.HOSTS:
            self.assertEqual(self.apply(n), 0)

    # -- the control node: its open store, and what is on its disk
    def sync(self, *_a):
        self.step()
        self.save("disk")
        return True

    def save(self, name):
        shutil.rmtree(os.path.join(self.tmp, name), ignore_errors=True)
        shutil.copytree(os.path.join(self.tmp, "secrets"), os.path.join(self.tmp, name))

    def restore(self, name):
        shutil.rmtree(os.path.join(self.tmp, "secrets"))
        shutil.copytree(os.path.join(self.tmp, name), os.path.join(self.tmp, "secrets"))

    def step(self):
        self.n += 1
        if self.cut and self.n == self.cut:
            raise Cut()

    # -- a machine
    def put(self, tgt, data, path, *_a, **_k):
        self.sent = data.decode()

    def apply(self, n):
        """A plain apply: the real command makes and sends the role script, the machine takes it or not."""
        if n in self.off:
            return 1
        self.sent = ""
        rc, out, err = self.real("apply", self.f.path, n, "--no-run")
        self.said = out + err
        if rc:
            return rc
        var = lambda k: (re.findall(r"^%s='?([^'\n]*)'?$" % k, self.sent, re.M) or [""])[-1]      # noqa: E731
        m, g = self.m[n], self.now()
        h = g.hosts[n]
        r = self.role(n)
        self.said += r.stdout + r.stderr
        if r.returncode:
            self.assertEqual(r.returncode, 1, self.said)
            return 1
        self.step()
        given = re.findall(r"^KS_FILES\[stack/kiwi/env/given\]='?([^'\n]*)'?$", self.sent, re.M)
        m.update(seed=var("KS_SEED_ID"), given=base64.b64decode(given[0]).decode() if given else "", mods=list(h.modules))
        for c, (mod, key) in list(DB.items()) + list(ADMIN.items()):
            if mod in h.modules:
                m["has"][mod, key] = g.derive_secret(h.hostname, mod, key)      # its files
                m["data"].setdefault((mod, key), m["has"][mod, key])            # its first start
        if config.mounts_of(h.cfg):
            m["data"].setdefault("disk", m["has"]["disk"])
        self.step()
        return 0

    def role(self, n):
        """The role script that was sent, on this machine: what opens its data disk is in a file that the script writes."""
        etc, m = os.path.join(self.tmp, "etc-" + n), self.m[n]
        shutil.rmtree(etc, ignore_errors=True)
        os.makedirs(os.path.join(etc, "kiwi-server", "disks"))
        util.write_text(os.path.join(etc, "stack.env"), "STACK_SEED_ID=%s\n" % m["seed"])
        at = next((at for _d, at, _f, _e in config.mounts_of(self.now().hosts[n].cfg)), "/none")
        key = os.path.join(etc, "kiwi-server", "disks", "kiwi-data%s.key" % at.replace("/", "-"))
        if m["has"].get("disk"):
            util.write_text(key, m["has"]["disk"])
        script = os.path.join(etc, "role.sh")
        util.write_text(script, self.sent[:self.sent.rindex("if [[ ${1:-} == --window ]]")] + ROLE)
        r = subprocess.run(["bash", script], capture_output=True, text=True, env=dict(os.environ, KS_ETC=etc))
        if os.path.exists(key):
            m["has"]["disk"] = util.read_text(key)
        return r

    def run_there(self, tgt, script, data=None, **_kw):
        n = tgt.split("@")[-1]
        if n in self.off:
            raise KiwiError("%s: unreachable" % n)
        m = self.m[n]
        if "STACK_SEED_ID" in script:
            return ("%s\n%s" % (m["seed"], m["given"])).encode()
        if "exec -e NEW" not in script:
            return b""
        c = script.split("exec -e NEW -e OLD ")[1].split()[0].strip("'")
        new, old = (data.decode().split("\n") + [""])[:2]
        what = DB.get(c) or ADMIN.get(c)
        if what[0] not in m["mods"] or c in self.broken:
            raise KiwiError("no such container")
        self.step()
        if c in ADMIN and m["data"][what] not in (old, new):
            e = KiwiError("exit 77")
            e.status = 77
            raise e
        m["data"][what] = new
        self.step()
        return b""

    def real(self, *argv):
        return self.run_cli(*argv)

    def turn_all(self, *more, cut=0):
        real, self.n, self.cut = cli.main, 0, cut

        def main(argv=None):
            return self.apply(argv[2]) if argv and argv[0] == "apply" and "--no-run" not in argv else real(argv)
        with mock.patch.object(cli, "main", main):
            try:
                rc, out, err = self.run_cli("rotate", self.f.path, "seed", *more)
            except Cut:
                self.restore("disk")
                return "cut"
            finally:
                self.cut = 0
        self.out = out + err
        return rc or 0

    # -- what must hold
    def wrong(self, of=None):
        """What is not as it must be: a machine with another seed than the network's, files that are not what its data has, and
        what the network would give or show and the data does not have."""
        g, bad = self.now(), []
        for n in of or self.HOSTS:
            m, h = self.m[n], g.hosts[n]
            if m["seed"] != g.seed_id():
                bad.append("%s: another seed" % n)
            for what, v in m["data"].items():
                if what == "disk":
                    now = [g.derive_secret(h.hostname, "disk", at) for _d, at, _f, _e in config.mounts_of(h.cfg)]
                elif what[0] not in h.modules:
                    continue
                else:
                    now = [g.derive_secret(h.hostname, *what)]
                if now and now != [v]:
                    bad.append("%s: %s: the network has another one" % (n, what))
                if m["has"][what] != v:
                    bad.append("%s: %s: its files have another one" % (n, what))
        return bad

    def edit_host(self, n, change):
        d = yaml.safe_load(util.read_text(self.f.path))
        change(d["hosts"][n])
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)


class TestRestoredSeed(World):
    def between(self):
        """Two rotations, and the network as it was between them."""
        self.assertEqual(self.turn_all(), 0)
        self.save("backup")
        self.assertEqual(self.turn_all(), 0)
        self.assertEqual(self.wrong(), [])
        self.restore("backup")
        self.sync()

    def test_rotate_brings_every_machine_onto_one_set(self):
        self.between()
        before = {n: dict(self.m[n]["data"]) for n in self.HOSTS}
        for n in self.HOSTS:                                                # a plain apply goes on refusing, and changes nothing
            self.assertEqual(self.apply(n), 1, self.said)
        self.assertEqual({n: self.m[n]["data"] for n in self.HOSTS}, before)
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)
        for n in self.HOSTS:                                                # and new ones: not those from before
            for what, v in self.m[n]["data"].items():
                self.assertEqual(v == before[n][what], what == "disk", (n, what))
        self.assertEqual(self.apply("fig"), 0, self.said)
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [])

    def test_what_an_app_had_between_stays_known(self):
        """A backup of that time, restored later: the values of a seed this network never had were taken from the machine."""
        self.between()
        had = self.m["fig"]["data"]["immich", "admin_password"]
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertIn(had, self.now().older_secrets(self.now().hosts["fig"].hostname, "immich", "admin_password"))
        self.m["fig"]["data"]["immich", "admin_password"] = had
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)

    def test_a_machine_that_was_off_comes_in_with_its_next_apply(self):
        self.between()
        self.off = {"fig"}
        self.assertEqual(self.turn_all("--skip", "fig"), 0, self.out)
        self.off = set()
        self.assertEqual(self.apply("fig"), 0, self.said)
        self.assertEqual(self.wrong(), [])
        self.assertEqual(self.turn_all("--again"), 0, self.out)               # what its databases kept follows
        self.assertEqual((self.wrong(), rotate.stuck(self.now(), self.ms)), ([], []))

    def test_a_backup_from_the_middle_of_a_rotation(self):
        """The new seed of that rotation is one the machines have had and left since: another one is made."""
        self.off = {"plum"}
        self.assertEqual(self.turn_all(), 1, self.out)
        self.save("backup")
        left, self.off = self.now().seed_id(), set()
        for _ in range(2):
            self.assertEqual(self.turn_all(), 0, self.out)
        self.restore("backup")
        self.sync()
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)
        self.assertNotIn(left, [self.now().seed_id()])

    def test_a_spare_that_takes_over_in_the_middle(self):
        self.save("spare")
        self.off = {"plum"}
        self.assertEqual(self.turn_all(), 1, self.out)
        self.off = set()
        self.restore("spare")
        self.sync()
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)

    def test_a_power_cut_anywhere(self):
        """Rotate pressed again ends it, wherever the first one was cut off."""
        self.between()
        self.save("start")
        import copy
        there = copy.deepcopy(self.m)
        self.assertEqual(self.turn_all(), 0, self.out)
        steps = self.n
        self.assertGreater(steps, 10)
        for cut in range(1, steps + 1, 3):
            with self.subTest(cut):
                self.restore("start")
                self.m = copy.deepcopy(there)
                self.sync()
                self.assertEqual(self.turn_all(cut=cut), "cut")
                self.assertEqual(self.turn_all(), 0, self.out)
                self.assertEqual(self.wrong(), [], self.out)

    def test_an_apply_that_was_cut_off_between_its_files(self):
        """The machine's databases have the secrets of the later seed, and its stack.env still names the one before."""
        self.between()
        self.m["fig"]["seed"] = self.now().seed_id()
        self.assertEqual(self.apply("fig"), 1, self.said)
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)

    def test_what_a_machine_keeps_says_nothing_new_after_its_apply(self):
        """Else every machine would show changes that wait, right after an apply; and a preview names no secret of it."""
        self.between()
        self.assertEqual(self.turn_all(), 0, self.out)
        ms = cli.modset(self.now())
        for n in self.HOSTS:
            g = self.now()
            h = g.hosts[n]
            self.assertEqual(rotate.resolve(g, cli.rolesmod.discover(), ms), [])
            self.assertEqual(seedline.given_text(g, ms, h), self.m[n]["given"])
            ids, kept = seedline.parse(self.m[n]["given"])
            self.assertEqual((ids[0], bool(kept)), (g.seed_id(), True))
            self.assertLessEqual(set(kept.values()), set(masking.known(g, h, ms)))
            self.assertTrue(all(k.startswith(h.hostname + "/") for k in kept), kept)

    def test_only_a_machines_own_secrets_are_taken_from_it(self):
        self.between()
        self.m["plum"]["given"] += "x" * 32 + " fig/immich/db_password\n"
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertNotIn("x" * 32, self.now().pins().values())
        self.assertEqual(self.wrong(), [], self.out)

    def says(self, n, *lines, older=()):
        """What this machine says it has is written by somebody else: a later seed than the network's, and these secrets."""
        self.m[n]["given"] = "seed %s\n%s" % (" ".join([*older, self.now().seed_id()]), "".join("%s %s\n" % x for x in lines))

    def test_a_machine_says_only_what_it_is_given(self):
        """Whatever a machine names besides: it follows the network's seed at the next rotation, as everything of the others."""
        host, x = self.now().hosts["fig"].hostname, "x" * 32
        self.assertTrue([s for s in self.ms.get("vpn-client").settings if s.key == "wireguard_private_key" and s.type == "secret"])
        lies = [host + "/" + k for k in ("agent/key", "paperless/secret_key", "vpn-client/wireguard_private_key", "immich/any_name", "x/seed/ab", "disk/any",
                                         "immich/db_password/more", "nothing-like-it/key", "")] + ["seed", "box/salt", ".seed-from/ab",
                                                                                                  "onion/fig/web", "removed/x/seed/ab"]
        for n in range(2):
            self.says("fig", *[(x, k) for k in lies], (x + '"', host + "/disk//srv/data"), older=[("%04d" % n) * 3])
            agent = machineagent.key(self.now(), self.now().hosts["fig"])
            self.assertEqual(self.turn_all(), 0, self.out)
            g = self.now()
            self.assertEqual([k for k, v in g.pins().items() if x in str(v)], [])
            self.assertEqual(machineagent.key(g, g.hosts["fig"]), derive_secret(g.seed(), host, "agent", "key"))
            self.assertNotEqual(machineagent.key(g, g.hosts["fig"]), agent)
            self.assertEqual(self.wrong(), [], self.out)

    def test_a_kept_secret_with_seed_in_its_name_stops_no_rotation(self):
        """A data disk mounted under /srv/seed/…, taken out of the network: its key is set aside under that name."""
        host = self.now().hosts["fig"].hostname
        self.now().change_pins(lambda p: config.pin_aside(p, host + "/disk//srv/seed/data", "k" * 32))
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)
        old = config.old_seeds(self.now().pins())
        self.assertEqual([seed_id(bytes.fromhex(self.now().pins()[k])) for k in old], [k.split("/")[-1] for k in old])
        self.assertEqual(len(old), 1)

    def test_one_machine_starts_another_rotation_once(self):
        """plum is off; fig says at each press that it has a later seed than the network's, whether it has taken the last or not."""
        for refuses in (False, True):
            with self.subTest(refuses):
                self.off, seeds = {"plum"}, []
                for n in range(4):
                    self.assertEqual(self.turn_all(), 1, self.out)
                    seeds.append(self.now().seed_id())
                    self.says("fig", older=[("%d%03d" % (refuses, n)) * 3])
                    if refuses:
                        rotate._change(self.now(), lambda s: s["seed"]["done"].clear())
                self.assertEqual(len(set(seeds)), 2, seeds)
                self.off = set()
                if refuses:             # (it still says so: the others go on, and the next rotation takes it in)
                    self.assertEqual(self.turn_all(), 1, self.out)
                    self.assertIn("--skip fig", self.out)
                    self.assertEqual(self.turn_all("--skip", "fig"), 0, self.out)
                self.assertEqual(self.turn_all(), 0, self.out)
                self.assertEqual(self.turn_all(), 0, self.out)
                self.assertEqual(self.wrong(), [], self.out)

    def test_the_problem_a_machine_shows_until_then(self):
        self.between()
        def shown(n):       # noqa: E306
            m = {"seeds": seedline.parse(self.m[n]["given"])[0]}
            seedline.newer(self.now(), self.now().hosts[n], m)
            return m
        self.assertEqual([shown(n) for n in self.HOSTS], [{"newer_secrets": True}] * 2)
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual([shown(n) for n in self.HOSTS], [{}, {}])

    def test_a_seed_that_was_lost_and_made_anew_is_not_taken(self):
        """No proof: the machine's seed did not come from this one. Its secrets stay as they are."""
        import copy
        self.assertEqual(self.turn_all(), 0)
        self.save("backup")
        os.remove(os.path.join(self.tmp, "secrets", "seed"))
        self.now().seed()
        there, pins, seed = copy.deepcopy(self.m), self.now().pins(), self.now().seed_id()
        for off in (set(), {"plum"}):
            self.off = off
            for n in set(self.HOSTS) - off:                 # nothing is sent: not what opens its data disk either
                self.assertEqual((self.apply(n), len(self.sent)), (1, 0), self.said)
                self.assertIn("Restore that file from the network backup", self.said)
            self.assertEqual(self.turn_all(), 1, self.out)
            self.assertIn("of a seed this network does not know", self.out)
            self.assertIn("Restore that file from the network backup", self.out)
        self.assertEqual((self.m, self.now().seed_id()), (there, seed))
        self.assertEqual({k: v for k, v in self.now().pins().items() if not k.startswith(".")},     # (nothing kept is of that seed)
                         {k: v for k, v in pins.items() if not k.startswith(".")})
        self.off = set()                                                                            # so the file alone is enough
        shutil.copy(os.path.join(self.tmp, "backup", "seed"), os.path.join(self.tmp, "secrets", "seed"))
        for n in self.HOSTS:
            self.assertEqual(self.apply(n), 0, self.said)
        self.assertEqual(self.wrong(), [])
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertEqual(self.wrong(), [], self.out)

    def test_an_app_and_a_disk_added_after_the_backup_keep_what_they_have(self):
        """The restored network does not know them; when they are added again they open with what they had."""
        self.assertEqual(self.turn_all(), 0)
        fleet = util.read_text(self.f.path)
        self.save("backup")
        self.assertEqual(self.turn_all(), 0)
        self.edit_host("plum", lambda h: (h["node"]["modules"].append("immich"), h.update(mounts=["LABEL=more /srv/more xfs"])))
        self.assertEqual(self.apply("plum"), 0, self.said)
        self.assertEqual(self.wrong(), [])
        since = util.read_text(self.f.path)
        util.write_text(self.f.path, fleet, 0o600)
        self.restore("backup")
        self.sync()
        self.assertEqual(self.turn_all(), 0, self.out)
        self.assertIn("plum immich (switched off)", self.out)
        util.write_text(self.f.path, since, 0o600)
        self.assertEqual(self.apply("plum"), 0, self.said)
        self.assertEqual(self.wrong(), [])


del World


if __name__ == "__main__":
    unittest.main()
