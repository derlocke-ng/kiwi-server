"""A network that is an older state of itself: restored from a network backup made between two rotations of the service secrets,
or taken over by a spare control node in the middle of one. Its machines have newer service secrets than it knows; Rotate
brings all of them onto one set again (docs/design/rotate-seed.md, "A network that is older than its machines"). The real `rotate
NETWORK seed` and `apply --no-run`; a machine is a stand-in that asks the real lib.sh whether it takes the seed, and keeps what its
databases, its apps' admins and its data disk have."""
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
from kiwiserver import cli, config, masking, remote, rotate, seedline, store as storemod, util
from kiwiserver.util import KiwiError

DB = {"kn-immich-db": ("immich", "db_password"), "kn-paperless-db": ("paperless", "db_password")}
ADMIN = {"kn-immich": ("immich", "admin_password"), "kn-paperless": ("paperless", "admin_password")}


class Cut(BaseException):
    """The power goes out where the control node runs: what was not written to the disk is gone."""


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
        h, env = g.hosts[n], os.path.join(self.tmp, "stack.env")
        util.write_text(env, "STACK_SEED_ID=%s\n" % m["seed"])
        r = subprocess.run(["bash", "-c", '. "$1"; KS_STACK_ENV=$2 KS_SEED_ID=$3 KS_SEED_FROM=$4 KS_STACK_DIR=/nonexistent/x KS_STACK_USER=root '
                            'KS_STACK_RUNTIME=podman; ks_stack_preflight() { exit 0; }; ks_retire_docker() { :; }; ks_stack_unpack',
                            "x", sk.LIB, env, var("KS_SEED_ID"), var("KS_SEED_FROM")], capture_output=True, text=True)
        self.said += r.stdout + r.stderr
        if r.returncode:
            return 1
        self.step()
        given = re.findall(r"^KS_FILES\[stack/kiwi/env/given\]='?([^'\n]*)'?$", self.sent, re.M)
        m.update(seed=var("KS_SEED_ID"), given=base64.b64decode(given[0]).decode() if given else "", mods=list(h.modules))
        for c, (mod, key) in list(DB.items()) + list(ADMIN.items()):
            if mod in h.modules:
                m["has"][mod, key] = g.derive_secret(h.hostname, mod, key)      # its files
                m["data"].setdefault((mod, key), m["has"][mod, key])            # its first start
        for _d, at, _f, _e in config.mounts_of(h.cfg):
            m["has"]["disk"] = g.derive_secret(h.hostname, "disk", at)
            m["data"].setdefault("disk", m["has"]["disk"])
        self.step()
        return 0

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
        self.assertEqual(self.turn_all(), 0)
        self.assertEqual(self.turn_all(), 0)
        os.remove(os.path.join(self.tmp, "secrets", "seed"))
        self.now().seed()
        before = {n: dict(self.m[n]["data"]) for n in self.HOSTS}
        self.now().change_pins(lambda p: [p.pop(k) for k in list(p) if k.endswith("/seed/" + self.m["fig"]["seed"])])
        self.assertEqual(self.turn_all(), 1, self.out)
        self.assertIn("of a seed this network does not know", self.out)
        self.assertEqual({n: self.m[n]["data"] for n in self.HOSTS}, before)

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
