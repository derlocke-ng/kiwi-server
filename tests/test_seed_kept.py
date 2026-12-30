"""What a new seed (`rotate seed`) must not lose: a disk, an app's database, a desktop's LUKS password or a machine that was
away (docs/design/rotate-seed.md; the review of 22 Dec 2026). Machines, disks and containers are stand-ins."""
import contextlib
import io
import json
import os
import re
import subprocess
import threading
import unittest
from unittest import mock

import yaml

import test_kiwiserver as tk
import test_new_seed as tn
from kiwiserver import cli, clientagent, config, fleettext, masking, onion, partmove, roles as rolesmod, rotate, util
from kiwimodules.machine import derive_secret
from kiwiserver.util import KiwiError

LIB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "roles", "common", "lib.sh")


class Seeds(tk.TestRotate):
    """TestRotate's network, its machines' settings resolved as `rotate` has them."""

    def now(self):
        g = config.Fleet.load(self.f.path)
        for h in g.hosts.values():
            self.assertEqual(h.validate(self.roles), [])
            rolesmod.resolve_settings(self.roles[h.role], h, self.ms)
        return g

    def one(self, mods, **more):
        tk.write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        node = {"modules": ["vpn-client"] + mods, "vpn_ip": "10.8.0.25", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": dict({"role": "node", "node": node}, **more)}})

    def edit(self, change):
        d = yaml.safe_load(util.read_text(self.f.path))
        change(d["hosts"]["fig"])
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)

    run_cli = tk.TestManage.run_cli

    def fetches(self):
        """The control node makes this machine's pieces, which its agent takes."""
        rc, out, err = self.run_cli("pieces", self.f.path, "fig", "--out", os.path.join(self.tmp, "pieces"))
        self.assertEqual(rc, 0, out + err)

    def turn(self, apply=lambda n: 0, **kw):
        said = []
        kw.setdefault("say", said.append)
        return rotate.seed(self.now(), self.ms, apply, **kw), said

    def password(self):
        return self.now().hosts["fig"].module_settings["immich"]["db_password"]


class TestSeedKept(Seeds):
    def test_a_data_disk_that_is_out_of_the_fleet_file_keeps_its_key(self):
        self.one([], mounts=["LABEL=data /srv/data xfs"])
        key = lambda: self.now().derive_secret("fig.kiwi", "disk", "/srv/data")     # noqa: E731
        old, was = key(), []
        self.fetches()
        self.edit(lambda h: was.append(h.pop("mounts")))                    # (the disk is away for repair)
        for _ in range(2):
            self.assertEqual(self.turn()[0], [])
        self.edit(lambda h: h.update(mounts=was[0]))
        self.assertEqual(key(), old)

    def test_an_app_that_is_switched_off_comes_back_to_its_database(self):
        self.one(["immich"])
        old = self.password()
        self.fetches()
        self.edit(lambda h: h["node"]["modules"].remove("immich"))
        self.assertEqual(self.turn()[0], [])
        self.edit(lambda h: h["node"]["modules"].append("immich"))
        self.assertEqual(self.password(), old)
        # and once its database has a new password, the one from before is not brought back by a later seed
        h = self.now().hosts["fig"]
        rotate.in_place(self.now(), h, "core@fig", self.roles, self.ms, lambda _x: None, lambda *_a: None)
        new = self.password()
        self.assertNotEqual(new, old)
        self.fetches()
        self.edit(lambda h: h["node"]["modules"].remove("immich"))
        self.turn()
        self.edit(lambda h: h["node"]["modules"].append("immich"))
        self.assertEqual(self.password(), new)

    def test_every_seed_stays_in_the_store(self):
        self.one([])
        seeds = [util.read_bytes(os.path.join(self.tmp, "secrets", "seed"))]
        for _ in range(2):
            self.turn()
            seeds.append(util.read_bytes(os.path.join(self.tmp, "secrets", "seed")))
        kept = {k.rpartition("/")[2]: v for k, v in self.now().pins().items() if re.match(r"removed/\d{4}-\d\d-\d\d/seed/", k)}
        from kiwimodules.machine import seed_id
        self.assertEqual(kept, {seed_id(s): s.hex() for s in seeds[:2]})
        self.assertEqual(set(self.now().seed_from().split()), set(kept))

    def takes(self, has):
        """An apply of a machine whose stack is of the seed `has`: the real lib.sh."""
        env = os.path.join(self.tmp, "stack.env")
        util.write_text(env, "STACK_SEED_ID=%s\n" % has)
        g = self.now()
        return subprocess.run(["bash", "-c", '. "$1"; KS_STACK_ENV=$2 KS_SEED_ID=$3 KS_SEED_FROM=$4 KS_STACK_DIR=/nonexistent/x KS_STACK_USER=root '
                               'KS_STACK_RUNTIME=podman; ks_stack_preflight() { exit 0; }; ks_retire_docker() { :; }; ks_stack_unpack',
                               "x", LIB, env, g.seed_id(), g.seed_from()], capture_output=True, text=True).returncode

    def test_a_machine_that_was_skipped_comes_back_during_the_next_rotation(self):
        self.one(["immich"])
        first, db = self.now().seed_id(), [self.password()]
        self.turn(waive=["fig"])

        def before(_n):
            g = self.now()
            rotate.in_place(g, g.hosts["fig"], "core@fig", self.roles, self.ms, lambda _x: None,
                            lambda _t, _s, data: db.__setitem__(0, data.decode().split()[0]))
        self.assertEqual(self.turn(lambda _n: self.takes(first), before=before)[0], [])
        self.assertEqual(self.password(), db[0])

    def test_a_skipped_machine_is_not_said_to_run_with_the_new_secrets(self):
        tk.write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)
        node = lambda ip: {"role": "node", "node": {"modules": ["vpn-client"], "vpn_ip": ip,     # noqa: E731
                                                    "vpn-client": {"wireguard_config": "secrets/wg.conf"}}}
        self.f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": node("10.8.0.25"), "plum": node("10.8.0.26")}})
        left, said = self.turn(waive=["plum"])
        self.assertEqual(left, [])
        self.assertNotIn("every machine runs", " ".join(said))
        self.assertIn("every other machine runs with the new service secrets", " ".join(said))
        self.assertTrue([x for x in said if x.startswith("skipped, with their service secrets from before") and x.endswith(": plum")])
        said = self.turn(waive=["fig", "plum"])[1]
        self.assertIn("no machine runs yet with the new service secrets", " ".join(said))
        self.assertIn("every machine runs with the new service secrets", " ".join(self.turn()[1]))      # (the next one asks all)

    def test_nothing_is_changed_on_a_machine_that_would_refuse_the_apply(self):
        self.one(["immich"])
        tk.write(os.path.join(self.tmp, "secrets", "known_hosts"), "")
        ran, applied, has = [], [], ["0123456789ab"]

        def run(_t, script, data=None, **_kw):
            if "STACK_SEED_ID" in script:
                return ("kiwi-seed %s\n" % has[0]).encode()
            ran.append(script)
            return b""
        real = cli.main

        def main(argv):
            if argv[0] == "apply":
                applied.append(argv[2])
                return 0
            return real(argv)
        first = self.now().seed_id()
        with mock.patch.object(rotate.remote, "run", run), mock.patch.object(rotate.remote, "reach", lambda h, *a: "core@fig"), \
                mock.patch.object(cli, "main", main), mock.patch.object(cli, "share", lambda *_a, **_k: False):
            rc, out, err = self.run_cli("rotate", self.f.path, "seed")
            self.assertEqual((rc, ran, applied), (1, [], []), out + err)
            self.assertIn("of a seed this network does not know (0123456789ab)", out + err)
            has[0] = first
            rc, out, err = self.run_cli("rotate", self.f.path, "seed")
        self.assertEqual((rc, len(ran), applied), (0, 2, ["fig"]), out + err)               # (its admin's password and its database's)

    def test_a_password_changed_halfway_is_tried_again(self):
        self.f = self.seed_fleet()
        broken, ran = [True], []

        def run(tgt, script, _d):
            if tgt != "sh3":
                return
            ran.append(script.split(" sh -c ")[0].split()[-1])
            if ran[-1].endswith("-database") and broken[0]:
                raise KiwiError("exit 255: connection closed")

        def before(n):
            g = self.now()
            rotate.in_place(g, g.hosts[n], n, self.roles, self.ms, lambda _x: None, run)
        left, said = self.turn(before=before)
        self.assertEqual(left, ["sh3"])
        self.assertIn("sh3: waits: cloud.database_password", said)
        self.assertEqual(rotate.seed_pending(self.now()), ["sh3"])
        broken[0] = False
        self.assertEqual(self.turn(before=before)[0], [])
        self.assertEqual(len([x for x in ran if x.endswith("-database")]), 3)        # (twice while it does not work)
        self.assertNotIn("sh3.kiwi/cloud/database_password", self.now().pins())

    def changed(self, n="fig", run=lambda *_a: None):
        g = self.now()
        rotate.in_place(g, g.hosts[n], "core@" + n, self.roles, self.ms, lambda _x: None, run)

    def test_an_app_that_is_switched_off_before_its_files_came(self):
        """Its database has the new password, the apply never ran; another new seed while it is off."""
        self.one(["immich"])
        self.fetches()
        db = []
        rotate.seed_begin(self.now(), self.ms)
        self.changed(run=lambda _t, _s, data: db.append(data.decode().split()[0]))
        self.edit(lambda h: h["node"]["modules"].remove("immich"))
        self.assertEqual(self.turn()[0], [])
        self.assertEqual(self.turn()[0], [])
        self.edit(lambda h: h["node"]["modules"].append("immich"))
        self.assertEqual(self.password(), db[-1])

    def half(self):
        self.f = self.seed_fleet()

        def run(_t, script, _d):
            if script.split(" sh -c ")[0].endswith("-database"):
                raise KiwiError("exit 255: connection closed")
        self.assertEqual(self.turn(lambda n: 0, before=lambda n: self.changed(n, run) if n == "sh3" else None)[0], ["sh3"])

    def on_sh3(self, change):
        d = yaml.safe_load(util.read_text(self.f.path))
        change(d["hosts"]["sh3"])
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)

    def test_a_half_changed_app_that_is_switched_off_ends_the_rotation(self):
        self.half()
        self.on_sh3(lambda h: (h.pop("node-cloud"), h.update(role="node", node={
            "modules": ["vpn-client"], "vpn_ip": "10.8.0.25", "vpn-client": {"wireguard_config": "secrets/wg.conf"}})))
        left, said = self.turn()
        self.assertEqual(left, [])
        self.assertTrue(any("from before: sh3 cloud (switched off)" in x for x in said), said)

    def test_a_half_changed_password_that_is_typed_then_ends_the_rotation(self):
        self.half()
        self.on_sh3(lambda h: h["node-cloud"].setdefault("cloud", {}).update(database_password="typed-by-a-person"))
        self.assertEqual(self.turn()[0], [])

    def test_what_a_machine_was_given_is_no_conflict(self):
        """Two controllers, one behind the other: both noted another value; what a rotation kept is all there."""
        from kiwiserver import merge
        base, one = {".given/fig.kiwi/a/b": "0"}, {".given/fig.kiwi/a/b": "1", "fig.kiwi/disk//srv": "key"}
        two = {".given/fig.kiwi/a/b": "2", "x": "y"}
        for h, t in ((one, two), (two, one)):
            got = json.loads(merge.merge_json(*[json.dumps(x).encode() for x in (base, h, t)]))
            self.assertEqual({k: v for k, v in got.items() if not k.startswith(".given/")}, {"fig.kiwi/disk//srv": "key", "x": "y"})
            self.assertIn(got[".given/fig.kiwi/a/b"], ("1", "2"))
        self.assertIsNone(merge.merge_json(b'{"a": "0"}', b'{"a": "1"}', b'{"a": "2"}'))        # (any other key still is one)

    def test_an_app_that_was_off_is_named_until_it_was_rotated(self):
        self.one(["immich"])
        self.fetches()
        self.edit(lambda h: h["node"]["modules"].remove("immich"))
        said = self.turn()[1]
        self.assertTrue(any("from before: fig immich (switched off)" in x for x in said), said)
        self.assertEqual(rotate.left_behind(self.now(), self.ms), ["fig immich (switched off)"])
        self.edit(lambda h: h["node"]["modules"].append("immich"))
        self.assertEqual((rotate.left_behind(self.now(), self.ms), rotate.stuck(self.now(), self.ms)),
                         ([], [("fig", "immich.admin_password"), ("fig", "immich.db_password")]))
        self.changed()
        self.assertEqual((rotate.left_behind(self.now(), self.ms), rotate.stuck(self.now(), self.ms)), ([], []))

    # ---- an app's admin: the command ends with 77 when neither value signs in (kiwi-modules, docs/development.md)
    def admin(self):
        """Immich's admin password, changed where it lives, as its module says it."""
        s = next(s for s in self.ms.get("immich").settings if s.key == "admin_password")
        for k, v in (("rotate", "exec"), ("rotate_steps", [{"in": "immich", "name": "", "run": "change-password $NEW"}])):
            self.enterContext(mock.patch.object(s, k, v, create=True))
        self.one(["immich"])
        self.fetches()
        self.has, self.line = self.now().derive_secret("fig.kiwi", "immich", "admin_password"), True

        def run(_t, script, data):
            if "change-password" not in script:
                return
            new, old = data.decode().split()[:2]
            if self.has == old:
                self.has = new
            e = KiwiError("the command there")
            e.status = 255 if not self.line else 0 if self.has == new else 77
            if e.status:
                raise e
        return lambda n: self.changed(n, run)

    def again(self, before):
        said = []
        return rotate.seed_again(self.now(), self.ms, lambda _n: 0, before, say=said.append), said

    def test_an_admin_with_a_password_of_their_own_ends_the_rotation(self):
        before = self.admin()
        self.has = "a-person-s-own"
        said = self.turn(before=before)[1]
        self.assertTrue(any("another one than any the network had, look in the app: fig immich.admin_password" in x for x in said), said)
        self.assertEqual((self.has, rotate.stuck(self.now(), self.ms)), ("a-person-s-own", []))
        self.assertEqual(self.again(before)[0], [])
        # the generated one again, by the person: the next new seed looks once more
        self.has = self.now().derive_secret("fig.kiwi", "immich", "admin_password")
        said = self.turn(before=before)[1]
        self.assertEqual(self.has, self.now().derive_secret("fig.kiwi", "immich", "admin_password"))
        self.assertFalse(any("another one than any" in x for x in said), said)
        self.assertFalse([k for k in self.now().pins() if k.startswith((".tried/", ".theirs/"))])

    def test_a_password_that_was_set_and_whose_answer_never_came(self):
        """The line breaks after the change, both times, and another new seed comes before anybody tries again."""
        before = self.admin()
        self.line = False
        self.turn(before=before)
        self.turn(before=before)
        self.assertEqual(rotate.stuck(self.now(), self.ms), [("fig", "immich.admin_password")])
        self.line = True
        self.turn(before=before)
        self.assertEqual((self.has, rotate.stuck(self.now(), self.ms)),
                         (self.now().derive_secret("fig.kiwi", "immich", "admin_password"), []))

    def test_an_app_restored_from_a_backup_from_before_two_rotations(self):
        """Its admin has the password it had then: the next new seed knows that one too."""
        before = self.admin()
        first = self.has
        self.turn(before=before)
        self.turn(before=before)
        self.assertNotEqual(self.has, first)
        self.has = first                    # kiwi-stack restore immich
        said = self.turn(before=before)[1]
        self.assertEqual((self.has, rotate.stuck(self.now(), self.ms)),
                         (self.now().derive_secret("fig.kiwi", "immich", "admin_password"), []))
        self.assertFalse(any("another one than any" in x for x in said), said)

    def test_what_a_secret_was_before(self):
        """Each machine gets it for its apps: a restored one is changed from the value its backup had (kiwi-modules' backup.sh)."""
        self.one(["immich"])
        self.fetches()
        older = lambda n="fig": self.now().older_secrets(n + ".kiwi", "immich", "db_password")     # noqa: E731
        had = [self.password()]
        self.assertEqual(older(), [])
        for _ in range(2):
            self.turn(before=self.changed)
            self.assertEqual((sorted(older()), self.password() in older()), (sorted(had), False))
            had.append(self.password())
        self.turn()                                     # one whose database did not answer: the old one stays in force
        self.assertEqual(self.password(), had[-1])
        self.assertEqual(set(older()) - {self.now().pins()[k] for k in self.now().pins() if k.startswith(".tried/")}, set(had[:-1]))
        self.now().change_pins(lambda p: p.update({"fig.kiwi/immich/db_password": "typed-by-a-person"}))
        self.changed()                                  # (no seed gives that one: it is set aside)
        self.assertEqual(set(older()), {*had, "typed-by-a-person"})
        g = self.now()
        hidden = masking.known(g, g.hosts["fig"], self.ms)
        self.assertLessEqual({util.b64(x) for x in [self.password(), *older()]}, set(hidden))

    def test_what_a_secret_of_a_moved_app_was_before(self):
        """Its older backups have what it had on the machine it left: that came along. Nothing else of that machine's, and nothing
        for another one that runs an Immich of its own."""
        self.moved()
        first = self.there("plum")
        self.turn(before=self.changed)
        older = lambda n="plum": self.now().older_secrets(n + ".kiwi", "immich", "db_password")     # noqa: E731
        self.assertIn(first, older())
        second = self.there("plum")
        self.turn(before=self.changed)
        self.assertLessEqual({first, second}, set(older()))
        self.on("fig", "plum")                          # another Immich on fig, on the data it left there, then with one of its own
        self.assertEqual(self.there("fig"), first)
        self.now().change_pins(lambda p: [p.pop(k) for k in list(p) if k.startswith((".moved/", "fig.kiwi/"))])
        self.now().change_pins(lambda p: p.update({"removed/2026-01-01/fig.kiwi/immich/db_password": "of-fig-since"}))
        self.turn(before=self.changed)
        self.assertEqual({"of-fig-since", self.there("fig"), *older("fig")} & {self.there("plum"), *older()}, {first})      # (from the move)
        self.on("plum")
        self.assertNotIn("of-fig-since", older())

    def test_a_moved_app_takes_all_it_had_along_and_nobody_else_gets_it(self):
        keys = self.two()
        d = yaml.safe_load(util.read_text(self.f.path))
        d["hosts"]["sh3"] = {"role": "node", "node": dict(d["hosts"]["fig"]["node"], modules=["vpn-client", "immich"], vpn_ip="10.8.0.27")}
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)
        had = {k: [self.now().derive_secret("fig.kiwi", "immich", k)] for k in keys}
        for _ in range(2):
            self.turn(before=self.changed)
            for k in keys:
                had[k].append(self.now().derive_secret("fig.kiwi", "immich", k))
        was, g = self.now().pins(), self.now()
        self.assertEqual(len({v for vs in had.values() for v in vs}), 3 * len(keys))
        _n, before = partmove.pin_secrets(g, "immich", g.hosts["fig"], g.hosts["plum"], keys)
        of = lambda n, k: {self.now().derive_secret(n + ".kiwi", "immich", k), *self.now().older_secrets(n + ".kiwi", "immich", k)}     # noqa: E731
        for k in keys:
            self.assertLessEqual(set(had[k]), of("plum", k), k)
        partmove.put_back(self.now(), "immich", g.hosts["fig"], g.hosts["plum"], before)        # undone: plum has nothing of fig's then
        self.assertEqual({k: v for k, v in self.now().pins().items() if not k.startswith(".moved/")}, was)
        for k in keys:
            self.assertEqual(set(self.now().older_secrets("plum.kiwi", "immich", k)) & set(had[k]), set(), k)
        partmove.pin_secrets(g, "immich", g.hosts["fig"], g.hosts["plum"], keys)
        self.on("plum")
        partmove.leave_secrets(self.now(), "immich", g.hosts["fig"], keys)
        self.turn(before=self.changed)
        for k in keys:
            self.assertLessEqual(set(had[k]), of("plum", k), k)
            self.assertEqual(of("sh3", k) & (of("fig", k) | of("plum", k)), set(), k)

    # ---- an app that was moved (partmove)
    def two(self):
        self.one(["immich"])
        d = yaml.safe_load(util.read_text(self.f.path))
        d["hosts"]["plum"] = {"role": "node", "node": dict(d["hosts"]["fig"]["node"], modules=["vpn-client"], vpn_ip="10.8.0.26")}
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)
        self.fetches()
        return [s.key for s in self.ms.get("immich").settings if s.generate]

    def on(self, *names):
        d = yaml.safe_load(util.read_text(self.f.path))
        for n in ("fig", "plum"):
            d["hosts"][n]["node"]["modules"] = ["vpn-client"] + ["immich"] * (n in names)
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)

    def there(self, n):
        return self.now().hosts[n].module_settings["immich"]["db_password"]

    def test_an_app_that_was_moved_is_not_an_app_that_is_off(self):
        keys, old = self.two(), self.password()
        g = self.now()
        partmove.pin_secrets(g, "immich", g.hosts["fig"], g.hosts["plum"], keys)
        self.on("plum")
        partmove.leave_secrets(self.now(), "immich", g.hosts["fig"], keys)
        self.turn(before=self.changed)
        self.assertNotEqual(self.there("plum"), old)
        self.assertEqual((rotate.stuck(self.now(), self.ms), rotate.left_behind(self.now(), self.ms)), ([], []))
        # it comes back to fig with the data it left there: that opens, and counts as from before
        self.on("fig")
        self.assertEqual(self.there("fig"), old)
        rotate.note_given(self.now(), self.ms, [self.now().hosts["fig"]])
        self.assertIn(("fig", "immich.db_password"), rotate.stuck(self.now(), self.ms))
        self.changed()
        self.assertEqual([x for x in rotate.stuck(self.now(), self.ms) if x[0] == "fig"], [])
        self.assertNotEqual(self.there("fig"), old)

    def test_a_password_that_was_never_confirmed_moves_along(self):
        keys, g = self.two(), self.now()
        self.now().change_pins(lambda pins: pins.update({".tried/fig.kiwi/immich/admin_password": "between", ".theirs/fig.kiwi/immich/admin_password": "1"}))
        partmove.pin_secrets(g, "immich", g.hosts["fig"], g.hosts["plum"], keys)
        partmove.leave_secrets(self.now(), "immich", g.hosts["fig"], keys)
        self.assertEqual({k: v for k, v in self.now().pins().items() if k.startswith((".tried/", ".theirs/"))},
                         {".tried/plum.kiwi/immich/admin_password": "between"})

    def moved(self):
        keys, g = self.two(), self.now()
        partmove.pin_secrets(g, "immich", g.hosts["fig"], g.hosts["plum"], keys)
        self.on("plum")
        partmove.leave_secrets(self.now(), "immich", g.hosts["fig"], keys)
        rotate.note_given(self.now(), self.ms, list(self.now().hosts.values()))

    def test_a_moved_app_is_not_from_before_while_nothing_was_rotated(self):
        self.moved()
        nothing = lambda: self.assertEqual((rotate.stuck(self.now(), self.ms), rotate.lacking(self.now(), self.ms),      # noqa: E731
                                            rotate.lacking(self.now(), self.ms, ["plum"]), rotate.left_behind(self.now(), self.ms)), ([],) * 4)
        nothing()
        self.on()
        nothing()                                       # (switched off there: neither)
        self.on("plum")
        self.turn()                                     # a new seed, and its database did not answer
        self.assertEqual(rotate.stuck(self.now(), self.ms), [("plum", "immich.admin_password"), ("plum", "immich.db_password")])

    def test_back_after_a_move_and_a_new_seed_only_the_data_opens_with_what_it_had(self):
        """What a restart changes is the new one there too: nothing on the old machine's disk needs the one from before."""
        s = next(s for s in self.ms.get("immich").settings if s.key == "admin_password")
        for k, v in (("rotate", "restart"), ("rotate_steps", [])):
            self.enterContext(mock.patch.object(s, k, v, create=True))
        value = lambda key: self.now().derive_secret("fig.kiwi", "immich", key)     # noqa: E731
        self.moved()
        was = {k: value(k) for k in ("db_password", "admin_password")}
        self.turn(before=self.changed)
        self.on("fig")
        rotate.note_given(self.now(), self.ms, [self.now().hosts["fig"]])
        self.assertEqual({k: value(k) == v for k, v in was.items()}, {"db_password": True, "admin_password": False})
        self.assertIn(("fig", "immich.db_password"), rotate.stuck(self.now(), self.ms))

    def test_a_move_that_is_undone_gives_the_machine_its_own_back(self):
        keys = self.two()
        self.on("fig", "plum")                          # (plum had an Immich of its own once)
        own = "own-of-plum-from-before-a-seed"
        self.now().change_pins(lambda pins: pins.update({"plum.kiwi/immich/db_password": own}))
        self.on("fig")
        was, g = self.now().pins(), self.now()
        _n, before = partmove.pin_secrets(g, "immich", g.hosts["fig"], g.hosts["plum"], keys)
        self.assertEqual(self.now().pins()["plum.kiwi/immich/db_password"], self.password())
        self.assertIn(own, [v for k, v in self.now().pins().items() if k.startswith("removed/")])
        partmove.put_back(self.now(), "immich", g.hosts["fig"], g.hosts["plum"], before)
        now = self.now().pins()
        self.assertEqual({k: v for k, v in now.items() if not k.startswith(("removed/", ".moved/"))}, was)
        self.assertEqual(rotate.left_behind(self.now(), self.ms), ["plum immich (switched off)"])     # (its own, as before)

    def test_what_another_rotation_noted_meanwhile_stays(self):
        """A control node began one of the SSH keys while this one runs: its note is in rotation.json, not in the copy read
        at the start."""
        self.one(["immich"])
        self.fetches()

        def other(_n):
            rotate._change(self.now(), lambda s: s.update(other="begun there"))
        self.turn(before=other)
        self.assertEqual(rotate.load(self.now()).get("other"), "begun there")
        rotate._change(self.now(), lambda s: s.pop("other"))
        self.assertEqual(rotate.stuck(self.now(), self.ms), [("fig", "immich.admin_password"), ("fig", "immich.db_password")])
        rotate.seed_again(self.now(), self.ms, lambda _n: 0, other, say=lambda _x: None)
        self.assertEqual(rotate.load(self.now()).get("other"), "begun there")

    def test_the_side_that_rotated_last_knows_what_a_machine_was_given(self):
        from kiwiserver import merge
        behind = {".given/fig.kiwi/a/b": "old", "removed/2026-12-01/seed/1": "s"}
        ahead = {".given/fig.kiwi/a/b": "new", "removed/2026-12-01/seed/1": "s", "removed/2026-12-02/seed/2": "s"}
        for h, t in ((behind, ahead), (ahead, behind)):
            self.assertEqual(json.loads(merge.merge_json(b"{}", *[json.dumps(x).encode() for x in (h, t)]))[".given/fig.kiwi/a/b"], "new")

    def test_two_at_the_same_time_make_one_new_seed(self):
        self.one([], mounts=["LABEL=data /srv/data xfs"])
        save, others, seen = rotate._save, [], []

        def saved(fleet, state):
            if not others:
                t = threading.Thread(target=lambda: seen.append(rotate.seed_begin(self.now(), self.ms) and self.now().seed_id()))
                others.append(t)
                t.start()
                t.join(1)               # (it waits for this one)
            return save(fleet, state)
        with mock.patch.object(rotate, "_save", saved):
            rotate.seed_begin(self.now(), self.ms)
            others[0].join(30)
        self.assertEqual(seen, [self.now().seed_id()])

    def test_a_second_press_begins_no_second_rotation(self):
        """Its job waits behind the first one, which ends the rotation."""
        self.one([])
        for begun in (False, True):
            if begun:
                rotate.seed_begin(self.now(), self.ms)
            asked = rotate.seed_asked(self.now())
            self.assertEqual(self.turn(asked=asked)[0], [])
            was = self.now().seed_id()
            left, said = self.turn(asked=asked)
            self.assertEqual((left, self.now().seed_id()), ([], was))
            self.assertIn("no second new seed", said[0])
        self.assertEqual(self.turn(asked=rotate.seed_asked(self.now()))[0], [])       # asked for anew
        self.assertNotEqual(self.now().seed_id(), was)

    def test_a_machine_that_leaves_keeps_its_keys_set_aside(self):
        self.one(["immich"], mounts=["LABEL=data /srv/data xfs"])
        d = yaml.safe_load(util.read_text(self.f.path))
        d["hosts"]["plum"] = {"role": "bare"}
        d["hosts"]["fig"]["node"]["onion"] = {"services": {"immich": {"clients": ["anna"], "round": 2}}}
        util.write_text(self.f.path, yaml.safe_dump(d), 0o600)
        # its onion service's first address is on record since a new seed; it has the second one now. A machine whose name begins
        # with its name keeps its own
        self.now().change_pins(lambda pins: pins.update({"onion/fig/immich": "aa" * 32, ".given/onion/fig/old": "bb" * 32,
                                                         "onion/fig-b/immich": "cc" * 32}))
        disk, db = self.now().derive_secret("fig.kiwi", "disk", "/srv/data"), self.password()
        onions = onion.kept(self.now(), self.now().hosts["fig"])
        self.assertEqual(sorted(onions), ["onion/fig/immich/anna", "onion/fig/immich/round2"])
        rc, out, err = self.run_cli("remove", self.f.path, "fig", "--yes")
        self.assertEqual(rc, 0, out + err)
        pins = config.Fleet.load(self.f.path).pins()
        aside = {k.split("/", 2)[2]: v for k, v in pins.items() if k.startswith("removed/")}
        self.assertEqual((aside["fig.kiwi/disk//srv/data"], aside["fig.kiwi/immich/db_password"]), (disk, db))
        self.assertEqual({k: v for k, v in aside.items() if k.startswith("onion/")},
                         dict(onions, **{"onion/fig/immich": "aa" * 32, "onion/fig/old": "bb" * 32}))
        self.assertEqual([k for k in pins if k.startswith(("fig.kiwi/", ".given/", "onion/fig/"))], [])
        self.assertEqual(pins["onion/fig-b/immich"], "cc" * 32)

    def test_set_aside_twice_on_one_day(self):
        pins = {}
        for v in ("a", "a", "b", "c"):
            config.pin_aside(pins, "fig/disk//srv", v)
        self.assertEqual(sorted(pins.values()), ["a", "b", "c"])

    def test_a_manual_password_is_reconsidered_at_the_next_seed(self):
        before = self.admin()
        self.has = "set by the person"
        self.turn(before=before)
        marker = rotate.THEIRS + "fig.kiwi/immich/admin_password"
        self.assertIn(marker, self.now().pins())
        rotate.seed_begin(self.now(), self.ms)
        self.assertNotIn(marker, self.now().pins())
        self.assertIn(("fig", "immich.admin_password"), rotate.stuck(self.now(), self.ms))

    def test_an_explicit_password_refusal_tries_each_old_value_once(self):
        self.admin()
        f = self.now()
        rotate.seed_begin(f, self.ms)
        key = "fig.kiwi/immich/admin_password"
        old = f.pins()[key]
        new = derive_secret(f.seed(), "fig.kiwi", "immich", "admin_password")
        # A previous attempt ended before its answer came back.
        f.change_pins(lambda p: p.update({rotate.TRIED + key: " ".join([old, new, "unconfirmed"])}))
        tried = []

        def refused(_t, script, data):
            if "change-password" in script:
                tried.append(data.decode().splitlines()[1])
                e = KiwiError("not a password this app accepts")
                e.status = 77
                raise e
        self.changed(run=refused)
        self.assertEqual(tried, ["unconfirmed", old])
        self.assertEqual(f.pins()[key], old)
        self.assertIn(rotate.THEIRS + key, f.pins())

    def test_only_passwords_missing_from_the_old_seed_need_an_archive_entry(self):
        self.one(["immich"])
        g = self.now()
        rotate.seed_begin(g, self.ms)
        db = "fig.kiwi/immich/db_password"
        g.change_pins(lambda p: p.update({db: "from a restored database"}))
        self.changed()
        archived = {k.split("/", 2)[2]: v for k, v in g.pins().items() if k.startswith("removed/") and "/immich/" in k}
        self.assertEqual(archived, {db: "from a restored database"})
        self.assertIn("from a restored database", g.older_secrets("fig.kiwi", "immich", "db_password"))

    def test_a_returning_app_keeps_a_newer_password_on_the_same_machine(self):
        self.one(["immich"])
        f = self.now()
        key = "fig.kiwi/immich/db_password"
        f.change_pins(lambda p: p.update({config.MOVED + key: "before", key: "current"}))
        rotate._moved_back(f, [f.hosts["fig"]])
        self.assertEqual(f.pins()[key], "current")
        self.assertNotIn(config.MOVED + key, f.pins())

    def test_a_dormant_apps_current_pin_wins_over_its_last_delivery(self):
        self.one([])
        f = self.now()
        key = "fig.kiwi/immich/db_password"
        f.change_pins(lambda p: p.update({rotate.GIVEN + key: "delivered", key: "current"}))
        rotate.seed_begin(f, self.ms)
        self.assertEqual(f.pins()[key], "current")

    def test_a_disabled_app_is_reported_only_after_its_machine_resolves(self):
        self.one(["immich"])
        self.fetches()
        self.edit(lambda h: h["node"]["modules"].remove("immich"))
        self.turn()
        f = self.now()
        self.assertEqual(rotate.left_behind(f, self.ms, unknown=["fig"]), [])
        off = [state for what, state, _how in rotate.plan(f, (), self.ms) if what == "Passwords that no rotation reaches"]
        self.assertEqual(off, ["fig immich (switched off)"])


class TestDesktopKept(tn.TestDesktop):
    def refused(self, meanwhile):
        """A person's *Save* that is refused; `meanwhile` happens while it is checked."""
        calls = []

        def problems():
            calls.append(1)
            if len(calls) == 1:
                meanwhile()
                return ["hosts: a mistake"]
            return []
        with mock.patch.object(self.c, "_problems", problems), self.assertRaises(KiwiError):
            self.c.save_settings(None, {("timezone",): "Europe/Paris"})

    def opens(self):
        self.assertIn(self.c.desk_password(tn.NAME), self.desk.keys())

    def test_a_refused_save_leaves_an_enrolment(self):
        self.minute()

        def enrols():
            self.desk.installed(self.script())
            self.minute()
        self.refused(enrols)
        self.assertEqual(self.public_kept(), self.desk.public())
        self.minute()
        self.assertEqual(self.desk.answer()[:3], "200")

    def test_a_refused_save_leaves_a_rotation(self):
        self.minute()
        self.minute()
        self.refused(self.rotate)
        self.opens()
        for _ in range(3):
            self.minute()
        self.assertEqual(self.desk.answer()[:3], "200")
        self.opens()

    def test_a_refused_save_puts_its_own_pins_back(self):
        fleet = self.fleet_now()
        fleet.change_pins(lambda p: p.update({"notify/mail/password": "one", "x": "1"}))
        calls = []

        def run(argv, **kw):
            calls.append(argv)
            fleet.change_pins(lambda p: p.update({"notify/mail/password": "two", "x": "2"}))
            return subprocess.CompletedProcess(argv, 1, "", "error: no room")
        with mock.patch.object(self.c, "_problems", lambda: []), mock.patch("kiwiserver.control.subprocess.run", run), self.assertRaises(KiwiError):
            self.c.save_settings(None, {("notify", "mail", "password"): "two"})
        self.assertEqual(len(calls), 1)
        self.assertEqual({k: self.fleet_now().pins()[k] for k in ("notify/mail/password", "x")}, {"notify/mail/password": "one", "x": "2"})

    def test_remove_sets_aside_the_password_the_disk_has(self):
        for _ in range(3):
            self.minute()
        for rotated in (False, True):
            if rotated:
                self.rotate()
                self.minute()
                self.minute()
            path = self.fleet_now().resolve_path("secrets/pins.json")
            was = util.read_text(path) if os.path.isfile(path) else "{}"
            self.fleet_now().name_is_free("desktop", tn.NAME)
            aside = [v for k, v in self.fleet_now().pins().items() if k.startswith("removed/") and "/client-disk/" in k]
            self.assertTrue(set(aside) & set(self.desk.keys()), rotated)
            util.write_text(path, was, 0o600)

    def still_opens(self, reports):
        """What offboarding says of the desktop when its person keeps the LUKS password from now on."""
        from kiwiserver import offboard
        for _ in range(reports):
            self.minute()
        path = os.path.realpath(self.c.fleet_path)
        util.write_text(path, fleettext.put(util.read_text(path), ["clients"], {tn.NAME: {"install": {"disk_key": "own"}}}), 0o600)
        self.rotate()
        return [x for x in offboard.Offboarding(self.c)._stuck() if tn.NAME in x]

    def test_a_disk_that_had_the_networks_password_is_named(self):
        """The one from before is still on the disk, and nobody but its person takes it off."""
        self.assertEqual(self.still_opens(3), ["%s (LUKS password)" % tn.NAME])
        self.assertTrue(any("%s (LUKS password)" % tn.NAME in x for x in rotate.seed_kept_words(self.fleet_now(), cli.modset(self.fleet_now()))))
        self.fleet_now().name_is_free("desktop", tn.NAME)
        self.assertEqual(rotate.left_behind(self.fleet_now(), cli.modset(self.fleet_now())), [])

    def test_a_disk_that_never_had_one_is_not(self):
        self.desk.w("keys", "clevis-key\na-person-s-own\n", 0o600)
        self.desk.w("state/disk.key", "")
        self.assertEqual(self.still_opens(0), [])
        self.assertEqual(self.still_opens(2), [])

    def test_the_install_media_note_it(self):
        """A desktop that has not reported yet, and whose person keeps the LUKS password from now on."""
        class Media(Exception):
            pass

        def made(*a, **k):
            raise Media
        join = "echo eA== | base64 -d; curl https://control.home/api/client/join/%s" % ("a" * 32)
        with mock.patch("kiwiserver.clientiso.kickstart", made), mock.patch("sys.stdin", io.StringIO(join)), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Media):
                cli.main(["desktop", "iso", self.c.fleet_path, tn.NAME, "--output", os.path.join(self.tmp, "x.iso"), "--join-stdin"])
        self.assertEqual(self.still_opens(0), ["%s (LUKS password)" % tn.NAME])

    def test_a_password_said_to_be_the_persons_meanwhile(self):
        """Its form says user-set during the rotation, and its disk has the network's password all the same."""
        self.minute()
        self.minute()
        path = os.path.realpath(self.c.fleet_path)
        was = util.read_text(path)
        util.write_text(path, fleettext.put(was, ["clients"], {tn.NAME: {"install": {"disk_key": "own"}}}), 0o600)
        self.rotate()
        self.assertEqual(rotate.seed_desktops({k: v for k, v in self.fleet_now().pins().items() if not k.startswith(".old-key/")},
                                              clientagent.names(self.fleet_now())), [])         # (nobody waits for it)
        util.write_text(path, was, 0o600)
        self.opens()
        for _ in range(3):
            self.minute()
        self.opens()


for c in (Seeds, TestSeedKept, TestDesktopKept):          # (the tests of the classes they stand on run in their own files)
    for n in dir(c):
        if n.startswith("test_") and n not in vars(c):
            setattr(c, n, None)
del c, n


if __name__ == "__main__":
    unittest.main()
