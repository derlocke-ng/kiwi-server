"""Backups and restores that lose nothing and say what they did not do (26 Dec 2026): network backups stored at once by two,
a restore into a folder that holds files, a restore of several apps of which one server did not answer, a prune that found no
client, the copies of a master's state, a warm standby's copy and a move that stopped half way."""
import contextlib
import io
import json
import os
import re
import shlex
import subprocess
import tarfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock


import test_kiwiserver as tk
import test_moved_data as md
from kiwiserver import backup, cli, config, control as controlmod, facts, offsite, partstandby, remote, util, wgplain
from kiwiserver.targets.coreos_ram import live as ram_t
from kiwiserver.util import KiwiError
from test_kiwiserver import Base, StoreBase, have, write

PASSPHRASE = "correct horse battery 7"


def node(argv, input=None, capture_output=True, **_kw):
    """A script as a machine runs it, without ssh and sudo."""
    return subprocess.run(shlex.split(argv[-1])[1:], input=input, capture_output=True)


@unittest.skipUnless(have("flock"), "flock not installed")
class TestTwoAtOnce(Base):
    def test_two_network_backups_stored_at_once_leave_one(self):
        """keep 1, two controllers at once: each one pruned the other's, and none was left."""
        d = os.path.join(self.tmp, "on-the-node")
        write(os.path.join(d, "fleet-x-1.tar"), "old")
        slow = "sleep 1; " + backup._LIST            # (both look at the folder only after both have taken their names)
        out = {}

        def store(name):
            try:
                out[name] = backup.store_remote(name.encode(), "core@x", name, keep=1, runner=node)
            except KiwiError as e:
                out[name] = e
        with mock.patch.object(backup, "REMOTE_DIR", d), mock.patch.object(backup, "_LIST", slow):
            both = [threading.Thread(target=store, args=(n,)) for n in ("fleet-x-2.tar", "fleet-x-3.tar")]
            for t in both:
                t.start()
            for t in both:
                t.join(60)
        left = [n for n in os.listdir(d) if n.startswith("fleet-")]
        self.assertEqual(len(left), 1, (left, out))
        self.assertIn(left[0], ("fleet-x-2.tar", "fleet-x-3.tar"))

    def test_a_network_backup_for_the_offsite_host_takes_its_name_whole(self):
        d = os.path.join(self.tmp, "remote")
        with mock.patch.object(backup, "REMOTE_DIR", d), mock.patch.object(backup, "OFFSITE_DIR", d + "/offsite"):
            backup.store_offsite(b"old", "t", "20261224T030000Z.age", runner=node)

            def cut(argv, input=None, capture_output=True, **_kw):
                return node(argv, input[:3], capture_output)
            with self.assertRaisesRegex(KiwiError, "cut short"):
                backup.store_offsite(b"new and whole", "t", "20261225T030000Z.age", runner=cut)
            self.assertEqual(sorted(n for n in os.listdir(d + "/offsite") if not n.startswith(".")), ["20261224T030000Z.age"])
            # three newer ones there (a controller whose clock is behind): the one just stored stays all the same
            for n in ("20271201T030000Z.age", "20271202T030000Z.age", "20271203T030000Z.age"):
                write(os.path.join(d, "offsite", n), "later")
            kept = backup.store_offsite(b"new and whole", "t", "20261225T030000Z.age", runner=node)
            self.assertIn("20261225T030000Z.age", kept)
            self.assertEqual(len([n for n in kept if n.endswith(".age")]), backup.OFFSITE_KEEP)
            self.assertEqual(util.read_bytes(os.path.join(d, "offsite", "20261225T030000Z.age")), b"new and whole")

    def test_two_prunes_at_once_keep_both_records(self):
        """The control node prunes its backup servers side by side: one record was written over the other's."""
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}}})
        read = backup.read_prune

        def slow(fleet):
            got = read(fleet)
            time.sleep(0.3)
            return got
        with mock.patch.object(backup, "read_prune", slow):
            both = [threading.Thread(target=backup.record_prune, args=(f, [n], [])) for n in ("lychee", "quince")]
            for t in both:
                t.start()
            for t in both:
                t.join(30)
        self.assertEqual(sorted(backup.read_prune(f)["each"]), ["lychee", "quince"])


class TestRemoteStorage(Base):
    def setUp(self):
        super().setUp()
        self.here = os.path.join(self.tmp, "remote")
        self.away = os.path.join(self.here, "offsite")
        self.enterContext(mock.patch.multiple(backup, REMOTE_DIR=self.here, OFFSITE_DIR=self.away))

    def test_a_machine_without_any_archives_has_no_newest_one(self):
        with self.assertRaisesRegex(KiwiError, "keeps no network backups"):
            backup.fetch_remote("t", runner=node)

    def test_only_stale_uploads_are_cleaned_up(self):
        for store, folder, name in ((backup.store_remote, self.here, "fleet-new.tar"),
                                    (backup.store_offsite, self.away, "20261225T030000Z.age")):
            recent, old = (os.path.join(folder, ".incoming." + x) for x in ("Ab1234", "Cd5678"))
            write(recent, "still arriving")
            write(old, "interrupted")
            os.utime(old, (1, 1))
            store(b"new", "t", name, runner=node)
            self.assertFalse(os.path.exists(old))
            self.assertEqual(util.read_text(recent), "still arriving")

    def test_a_failed_sync_before_or_after_the_rename_prunes_nothing(self):
        sync = os.path.join(self.tmp, "bin", "sync")
        for store, folder, old, new in ((backup.store_remote, self.here, "fleet-old.tar", "fleet-new.tar"),
                                        (backup.store_offsite, self.away, "20261224T030000Z.age", "20261225T030000Z.age")):
            write(os.path.join(folder, old), "old")
            for after in (False, True):
                # Fail only the file sync, then only the filesystem sync.
                write(sync, '#!/bin/sh\n[ "$1" %s -f ]\n' % ("!=" if after else "="))
                os.chmod(sync, 0o755)
                with mock.patch.dict(os.environ, PATH=os.path.dirname(sync) + os.pathsep + os.environ["PATH"]), \
                        self.assertRaises(KiwiError):
                    store(b"new", "t", new, keep=1, runner=node)
                self.assertEqual(util.read_text(os.path.join(folder, old)), "old")
                self.assertEqual(os.path.exists(os.path.join(folder, new)), after)

    def test_a_keep_below_one_still_keeps_just_the_new_copy(self):
        write(os.path.join(self.here, "fleet-old.tar"), "old")
        self.assertEqual(backup.store_remote(b"new", "t", "fleet-new.tar", keep=-1, runner=node), ["fleet-new.tar"])

    def test_pruning_offsite_leaves_other_files_alone(self):
        write(os.path.join(self.away, "notes.age"), "mine")
        write(os.path.join(self.away, "20261224T030000Z.age"), "old")
        kept = backup.store_offsite(b"new", "t", "20261225T030000Z.age", keep=1, runner=node)
        self.assertEqual(sorted(kept), ["20261225T030000Z.age", "notes.age"])

    def test_an_offsite_copy_without_recipients_stops_before_encryption(self):
        with mock.patch.object(backup, "read_copy", return_value=({}, {})), \
                self.assertRaisesRegex(KiwiError, "names no keys"):
            backup.for_offsite(None, b"copy")

    def test_offsite_only_goes_to_active_servers_with_a_destination_and_set_up(self):
        def host(name, modules, url="https://example.org", standby=None):
            return types.SimpleNamespace(name=name, modules=modules, standby_of=standby,
                                         module_settings={"backup-server": {"offsite_url": url}})
        server = ["backup-server"]
        hosts = [host("a", server), host("b", server, standby="a"), host("c", server, ""), host("d", []), host("e", server)]
        fleet = types.SimpleNamespace(hosts={h.name: h for h in hosts})
        self.assertEqual(backup.offsite_hosts(fleet, {"a", "b", "c", "d"}), [hosts[0]])
        self.assertEqual(backup.offsite_hosts(fleet, set()), [])


@unittest.skipUnless(have("openssl"), "openssl not installed")
class TestRestoreIntoAFolder(Base):
    def older_kind(self, files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, (data, mode) in files.items():
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), mode
                tar.addfile(info, io.BytesIO(data))
        return backup.encrypt(buf.getvalue(), PASSPHRASE)

    def test_a_final_link_is_not_the_same_file_even_when_its_bytes_match(self):
        write(os.path.join(self.tmp, "other"), "mine")
        os.symlink("other", os.path.join(self.tmp, "fleet.yaml"))
        self.assertTrue(backup.differs(self.tmp, "fleet.yaml", b"mine"))

    def test_an_existing_folder_matches_only_a_folder(self):
        os.mkdir(os.path.join(self.tmp, "notes"))
        self.assertFalse(backup.differs(self.tmp, "notes", None))
        self.assertTrue(backup.differs(self.tmp, "notes", b""))
        write(os.path.join(self.tmp, "file"), "mine")
        self.assertTrue(backup.differs(self.tmp, "file", None))

    @unittest.skipIf(os.geteuid() == 0, "root can read the file")
    def test_a_file_that_cannot_be_compared_counts_as_another(self):
        path = os.path.join(self.tmp, "fleet.yaml")
        write(path, "mine")
        os.chmod(path, 0)
        self.assertTrue(backup.differs(self.tmp, "fleet.yaml", b"mine"))

    def test_an_unsafe_member_stops_the_restore_before_the_first_file(self):
        into = os.path.join(self.tmp, "back")
        data = self.older_kind({"fleet.yaml": (b"hosts: {}", 0o600), "../outside": (b"x", 0o600)})
        with self.assertRaisesRegex(KiwiError, "refusing archive member"):
            backup.restore(data, PASSPHRASE, into)
        self.assertFalse(os.path.exists(into))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "outside")))

    def test_a_restore_uses_the_data_filter_when_available(self):
        if not hasattr(tarfile, "data_filter"):
            self.skipTest("no tar data filter")
        data = self.older_kind({"fleet.yaml": (b"network", 0o600)})
        def fallback(member, path):
            self.fail("the restore left the filter to tarfile's default")
        with mock.patch.object(tarfile.TarFile, "extraction_filter", staticmethod(fallback)):
            backup.restore(data, PASSPHRASE, os.path.join(self.tmp, "back"))

    def test_what_is_there_is_not_written_over(self):
        """The older kind went over a folder's newer fleet file and gave every other file there 0600."""
        data = self.older_kind({"fleet.yaml": (b"hosts: {old: {}}\n", 0o600), "secrets/seed": (b"S" * 32, 0o600)})
        into = os.path.join(self.tmp, "here")
        write(os.path.join(into, "fleet.yaml"), "hosts: {newer: {}}\n")
        write(os.path.join(into, "tool.sh"), "#!/bin/sh\n")
        os.chmod(os.path.join(into, "tool.sh"), 0o755)
        with self.assertRaisesRegex(KiwiError, "holds a network already"):
            backup.restore(data, PASSPHRASE, into)
        self.assertEqual(util.read_text(os.path.join(into, "fleet.yaml")), "hosts: {newer: {}}\n")
        self.assertFalse(os.path.exists(os.path.join(into, "secrets")))
        # the same files there (one cut off before): it goes on, and what is not its own keeps its mode
        os.remove(os.path.join(into, "fleet.yaml"))
        write(os.path.join(into, "secrets", "seed"), "S" * 32)
        self.assertEqual(sorted(backup.restore(data, PASSPHRASE, into)), ["fleet.yaml", "secrets/seed"])
        self.assertEqual(os.stat(os.path.join(into, "tool.sh")).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(os.path.join(into, "fleet.yaml")).st_mode & 0o777, 0o600)

    def test_nothing_through_a_link_on_the_way(self):
        data = self.older_kind({"fleet.yaml": (b"hosts: {}\n", 0o600), "outside/notes/a.txt": (b"x", 0o600)})
        into, elsewhere = os.path.join(self.tmp, "here"), os.path.join(self.tmp, "elsewhere")
        os.makedirs(os.path.join(into, "outside"))
        os.makedirs(elsewhere)
        os.symlink(elsewhere, os.path.join(into, "outside", "notes"))
        with self.assertRaisesRegex(KiwiError, "holds a network already"):
            backup.restore(data, PASSPHRASE, into)
        self.assertEqual(os.listdir(elsewhere), [])
        self.assertTrue(backup.differs(into, "outside/notes/a.txt", b"x"))
        self.assertFalse(backup.differs(into, "outside/b.txt", b"x"))


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestTheStoreAsItRests(StoreBase):
    def test_roles_are_saved_before_a_restore_returns_even_when_the_fleet_is_unreadable(self):
        self.init()
        st = backup.storemod.Store.for_fleet(self.f.path)
        with mock.patch.object(util, "warn") as warned:
            self.assertEqual(backup.roles_restored(os.path.join(self.tmp, "missing.yaml"), st), "again")
        self.assertIn("could not be told", warned.call_args[0][0])
        self.assertEqual(json.loads(util.read_text(os.path.join(self.secrets, backup.WHOSE))), {"controllers": {}, "roles": True})
        self.assertFalse(st.changed())

    def test_a_bad_roles_record_gives_no_controller_a_role_and_stays_as_it_was(self):
        self.init()
        st = backup.storemod.Store.for_fleet(self.f.path)
        path = os.path.join(self.secrets, backup.WHOSE)
        for controllers, roles in (([], False), ({}, "off")):
            text = json.dumps({"controllers": controllers, "roles": roles})
            util.write_text(path, text, 0o600)
            self.assertEqual(backup.roles_restored(self.f.path, st), "again")
            self.assertEqual(util.read_text(path), text)

    def test_a_store_cut_short_on_the_disk_is_no_network_backup(self):
        """Unchanged in RAM, sync wrote nothing: the file on the disk went into the backup as it was, signed."""
        self.init()
        f = config.Fleet.load(self.f.path)
        backup.create_copy(f)
        st = backup.storemod.Store.for_fleet(f.path)
        whole = util.read_bytes(st.file)
        for bad in (b"", whole[:len(whole) // 2]):
            util.write_bytes(st.file, bad, 0o600)
            with self.assertRaisesRegex(KiwiError, "no network backup was made"):
                backup.create_copy(f)
        util.write_bytes(st.file, whole, 0o600)
        backup.read_copy(backup.create_copy(f))

    def test_a_restore_writes_nothing_through_a_link_in_its_folder(self):
        recovery = self.init()
        write(os.path.join(self.tmp, "notes", "router.txt"), "192.168.1.1\n")
        f = self.fleet({"defaults": self.base_defaults(backup={"extra": ["notes"]}), "hosts": {"a": {}}})
        data = backup.create_copy(f)
        into, elsewhere = os.path.join(self.tmp, "back"), os.path.join(self.tmp, "elsewhere")
        os.makedirs(into)
        os.makedirs(elsewhere)
        os.symlink(elsewhere, os.path.join(into, "notes"))
        with self.assertRaisesRegex(KiwiError, "holds a network already"):
            backup.restore_copy(data, recovery, into)
        self.assertEqual(os.listdir(elsewhere), [])
        os.remove(os.path.join(into, "notes"))
        self.assertIn("notes/router.txt", backup.restore_copy(data, recovery, into)[1])


class TestPruneFindsItsClients(Base):
    def test_a_failed_prune_is_shown_only_on_its_own_machine(self):
        fleet = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}, "b": {}}})
        self.assertEqual(backup.prune_words(fleet, "a"), ("Never pruned from here",))
        backup.record_prune(fleet, ["a", "b"], ["repo"], now=1000, failed_by={"a": ["repo"]})
        self.assertEqual(backup.prune_words(fleet, "a", now=1001), ("The last one failed, today",))
        self.assertEqual(backup.prune_words(fleet, "b", now=1001), ("Last pruned today",))

    def test_turning_off_a_timer_that_is_already_gone_leaves_other_units_alone(self):
        path = os.path.join(self.tmp, "other.timer")
        write(path, "another network")
        with mock.patch.object(backup, "_user_units", return_value=self.tmp):
            backup.prune_timer(os.path.join(self.tmp, "fleet.yaml"), "off", systemctl=mock.Mock())
        self.assertEqual(util.read_text(path), "another network")

    def test_a_timer_that_did_not_start_is_said_so(self):
        def systemctl(*args):
            return subprocess.CompletedProcess(args, int(args[0] == "enable"), "", "no user bus")
        with mock.patch.object(backup, "_user_units", return_value=self.tmp), \
                self.assertRaisesRegex(KiwiError, "timer did not start: no user bus"):
            backup.prune_timer(os.path.join(self.tmp, "fleet.yaml"), "week", systemctl=systemctl)

    def prune(self, backup_settings, asked=None):
        """`prune` of a backup server whose fleet file lists no client: whose repositories it looked at."""
        looked = []

        def prune_repository(tgt, runtime, repo, *a, **k):
            looked.append(repo.rsplit("/", 1)[-1])
            if asked is not None:
                asked.append((k["offsite"], k["lock"]))
            return {"kept": 1, "removed": 0, "freed": ""}
        n = {"vpn_ip": "10.8.0.9", "vpn-client": {"wireguard_config": "secrets/wg.conf"}}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "store": {"role": "node", "node": dict(n, docker_dir=self.tmp, modules=["vpn-client", "reverse-proxy", "backup-server"])},
            "quince": {"role": "node", "node": dict(n, vpn_ip="10.8.0.10", modules=["vpn-client", "reverse-proxy", "backup"],
                                                    backup=backup_settings)}}})
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@" + h.name), \
                mock.patch.object(backup, "prune_repository", prune_repository):
            rc, out, err = tk.TestManage.run_cli(self, "prune", f.path)
        self.assertEqual(rc, 0, out + err)
        return looked

    def test_a_prune_without_an_offsite_address(self):
        """The address was taken out, the script of the last apply is still there: it is told, and nobody's lock is waited for."""
        asked = []
        self.prune({"servers": ["https://backup.store.kiwi"]}, asked)
        self.assertEqual(asked, [(os.path.join(self.tmp, "kiwi", "backup-offsite.sh"), "")])

    def test_the_offsite_copy_notes_what_every_step_took(self):
        """Without those notes the copy takes what is missing for lost and fails, every night (kiwi-modules 0.243.0)."""
        said, repo, offsite = (os.path.join(self.tmp, n) for n in ("said", "quince.kiwi", "backup-offsite.sh"))
        os.makedirs(repo)
        restic = os.path.join(self.tmp, "restic")
        write(restic, """#!/bin/sh
cat > /dev/null
echo "$1" >> %s
[ "$1" != "$FAILS" ] || exit 3
case $1 in forget) echo '[{"tags":["app"],"host":"q","keep":[{"id":"a"}],"remove":[{"id":"b"}]}]' ;; prune) echo 'total prune: 3 blobs / 2 KiB' ;; esac
""" % said)
        os.chmod(restic, 0o755)

        def run(tgt, script, data=None, runner=None):
            r = subprocess.run(["sh", "-c", script], input=data, capture_output=True, env=dict(os.environ, FAILS=fails))
            if r.returncode:
                raise KiwiError("exit %d" % r.returncode)
            return r.stdout
        new, old = "# forgot NAME\necho $* >> %s; echo said; [ $1 != \"$FAILS\" ]\n" % said, "echo copies >> %s\n" % said
        whole = ["unlock", "pruning quince.kiwi", "forget", "forgot quince.kiwi", "prune", "pruned quince.kiwi"]
        for script, fails, dry, steps in (
                (new, "", False, whole),
                (new, "forget", False, whole[:4]),          # (what it took before it failed went on purpose too)
                (new, "prune", False, whole[:5]),           # (a pack is missing: nothing proves that the others went on purpose)
                (new, "pruning", False, whole),             # (a full disk is cleaned up all the same, and it is said)
                (new, "pruned", False, whole),
                (new, "", True, ["forget"]),
                (old, "", False, ["unlock", "forget", "prune"]),
                (None, "", False, ["unlock", "forget", "prune"])):
            with self.subTest(fails=fails, dry=dry, script=script), mock.patch.object(remote, "run", run), \
                    mock.patch.object(backup, "_restic", return_value=restic):
                open(said, "w").close()
                if script:
                    write(offsite, script)
                elif os.path.exists(offsite):
                    os.remove(offsite)
                if fails:
                    with self.assertRaises(KiwiError) as e:
                        backup.prune_repository("t", "podman", repo, "i", "pw", dry_run=dry, offsite=offsite)
                    self.assertEqual("backup-offsite.sh fewer quince.kiwi" in str(e.exception), fails.startswith("prun") and fails != "prune")
                else:
                    r = backup.prune_repository("t", "podman", repo, "i", "pw", dry_run=dry, offsite=offsite)
                    self.assertEqual((r["kept"], r["removed"], r["freed"]), (1, 1, "" if dry else "3 blobs / 2 KiB"))
                self.assertEqual(util.read_text(said).splitlines(), steps)

    def test_a_machine_that_names_the_server_is_pruned(self):
        """The setup names the server at the machine only: the render found it, the prune did not, and said it was done."""
        self.assertEqual(self.prune({"servers": ["https://backup.store.kiwi"]}), ["quince.kiwi"])
        self.assertEqual(self.prune({"server": "https://backup.store.kiwi"}), ["quince.kiwi"])
        self.assertEqual(cli.backup_clients_of(self.fleet({"defaults": self.base_defaults(), "hosts": {
            "store": {"role": "node", "node": {"modules": ["backup-server"]}},
            "quince": {"role": "node", "node": {"modules": ["backup"], "backup": {"server": "https://backup.store.kiwi"}}}}}).hosts["store"]),
            ["quince.kiwi"])

    def test_a_prune_that_did_not_finish_is_finished_by_the_next(self):
        """The prune after a forget waited for the offsite copy; the next forget found nothing, and the space was never freed."""
        ran = []

        def run(tgt, script, data=None, runner=None, **kw):
            ran.append(re.findall(r" --retry-lock 5m ([^;|\n]*[^;|\n ])", script)[-1])
            return b"[]" if " forget " in script else b"total prune: 1 MiB\n"
        with mock.patch.object(remote, "run", run):
            r = backup.prune_repository("core@x", "podman", "/srv/store/quince.kiwi", "restic", "pw")
            self.assertEqual((r["removed"], r["freed"]), (0, "1 MiB"))
            self.assertEqual(ran[-1], "prune")
            ran[:] = []
            backup.prune_repository("core@x", "podman", "/srv/store/quince.kiwi", "restic", "pw", dry_run=True)
            self.assertNotIn("prune", ran)


class TestRestoreSaysWhatIsNotBack(Base):
    network = tk.TestRecovery.network

    def ran(self, *argv, lines=()):
        f, ran, out, err = self.network(), [], io.StringIO(), io.StringIO()
        def listing():
            if isinstance(lines, Exception):
                raise lines
            return "".join(lines).encode()
        with mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), \
                mock.patch.object(remote, "run", lambda tgt, script, data=None, **k: listing() if "snapshots" in script else b""), \
                mock.patch.object(remote, "run_stream", lambda tgt, script, **k: ran.append(script) or 0), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["backups", f.path, "papaya"] + list(argv) + ["--restore"])
        return rc, ran, out.getvalue() + err.getvalue()

    @staticmethod
    def server(name, snaps=None):
        return "%s\t%s\n" % (name, json.dumps([{"short_id": "a%d" % i, "time": t, "tags": [m, "frozen"]}
                                               for i, (m, t) in enumerate(snaps)]) if snaps is not None else "")

    def test_restore_all_with_a_server_that_did_not_answer(self):
        old = ("vault", "2026-12-20T03:00:00Z")
        rc, ran, said = self.ran(lines=[self.server("backup.lychee.kiwi", [old]), self.server("backup.quince.kiwi")])
        self.assertEqual((rc, ran), (1, ["KIWI_RESTORE_ALL=1 kiwi-stack restore vault"]))      # what came back stays
        self.assertIn("backup.quince.kiwi did not answer", said)
        self.assertEqual(self.ran(lines=[self.server("backup.lychee.kiwi", [old])])[:2], (0, ["KIWI_RESTORE_ALL=1 kiwi-stack restore vault"]))

    def test_the_time_holds_for_what_was_not_seen(self):
        old = ("vault", "2026-12-20T03:00:00Z")
        before = ["--before", "2026-12-20T06:00:00Z"]
        # its server did not answer this time: what it keeps may be newer
        rc, ran, _said = self.ran("vault", *before, lines=[self.server("backup.lychee.kiwi", [old]), self.server("backup.quince.kiwi")])
        self.assertEqual((rc, ran), (0, ["kiwi-stack restore --at 2026-12-20T06:00:00Z vault"]))
        # not seen at all
        rc, ran, _said = self.ran("vault", *before, lines=[self.server("backup.lychee.kiwi", [("reverse-proxy", old[1])])])
        self.assertEqual((rc, ran), (0, ["kiwi-stack restore --at 2026-12-20T06:00:00Z vault"]))
        # A newer backup can arrive after this list was read. The machine needs the time even then.
        self.assertEqual(self.ran("vault", *before, lines=[self.server("backup.lychee.kiwi", [old])])[:2], (0, ["kiwi-stack restore --at 2026-12-20T06:00:00Z vault"]))

    def test_an_app_that_moved_here_is_restored_from_before_too(self):
        asked = []
        with mock.patch.object(cli, "broke_off_from", lambda h, parts, tgt: {"vault": "quince.kiwi"}), \
                mock.patch.object(cli, "restore_from", lambda *a, **k: asked.append(k.get("at")) or ""):
            rc, ran, said = self.ran("vault", "--before", "2026-12-20T06:00:00Z",
                                     lines=[self.server("backup.lychee.kiwi", [("vault", "2026-12-20T03:00:00Z")])])
        self.assertEqual((rc, ran, asked), (0, [], ["2026-12-20T06:00:00Z"]), said)

    def test_restore_all_tells_an_app_that_moved_here_too(self):
        """Restore all with an app whose move broke off: its restore from the other machine's backups went without
        KIWI_RESTORE_ALL, so the machine did not leave data that came another way and is newer (not_over)."""
        lines = [self.server("backup.lychee.kiwi", [("vault", "2026-12-20T03:00:00Z"), ("reverse-proxy", "2026-12-20T03:00:00Z")])]
        for argv, every, others in (((), True, ["KIWI_RESTORE_ALL=1 kiwi-stack restore reverse-proxy"]), (("vault",), False, [])):
            asked = []
            with mock.patch.object(cli, "broke_off_from", lambda h, parts, tgt: {"vault": "quince.kiwi"}), \
                    mock.patch.object(cli, "restore_from", lambda *a, **k: asked.append((a[5], k.get("every"))) or ""):
                rc, ran, said = self.ran(*argv, lines=lines)
            self.assertEqual((rc, ran, asked), (0, others, [(["vault"], every)]), said)

    def test_restore_even_when_the_destination_cannot_list_its_backups(self):
        with mock.patch.object(cli, "broke_off_from", return_value={"vault": "quince.kiwi"}), mock.patch.object(cli, "restore_from", return_value="") as restore:
            rc, ran, said = self.ran(lines=KiwiError("cannot list"))
        self.assertEqual(restore.call_count, 1)
        self.assertEqual((rc, ran), (1, []))             # nothing known about the other apps
        for word in ("vault", "quince", "cannot list"):
            self.assertIn(word, said)

    def test_before_with_only_later_backups_in_sight(self):
        at = "2026-12-20T06:00:00Z"
        rc, ran, said = self.ran("vault", "--before", at, lines=[self.server("one", [("vault", "2026-12-21T06:00:00Z")]), self.server("two")])
        self.assertEqual((rc, ran), (0, ["kiwi-stack restore --at %s vault" % at]), said)

    def test_restore_all_finds_an_app_with_only_the_previous_machines_backups(self):
        def marked(h, parts, tgt):
            return {"vault": "quince.kiwi"} if "vault" in parts else {}
        for own in ([], [("reverse-proxy", "2026-12-20T03:00:00Z")]):
            with mock.patch.object(cli, "broke_off_from", marked), mock.patch.object(cli, "restore_from", return_value="") as restore:
                rc, ran, said = self.ran(lines=[self.server("backup.lychee.kiwi", own)])
            self.assertEqual(rc, 0, said)
            self.assertEqual(ran, ["KIWI_RESTORE_ALL=1 kiwi-stack restore reverse-proxy"] if own else [])
            self.assertEqual(restore.call_args.args[4].name, "quince")
            self.assertEqual(restore.call_args.args[5], ["vault"])
            self.assertTrue(restore.call_args.kwargs["every"])

    def test_a_failed_source_does_not_stop_the_other_restores(self):
        def take(fleet, roles, ms, h, src, parts, **kw):
            if src.name == "lychee":
                raise KiwiError("lychee did not answer")
            return "back from %s" % src.name
        moved = {"vault": "lychee.kiwi", "cloud": "quince.kiwi"}
        with mock.patch.object(cli, "restorable", return_value={"vault", "cloud", "reverse-proxy"}), \
                mock.patch.object(cli, "broke_off_from", return_value=moved), mock.patch.object(cli, "restore_from", take):
            rc, ran, said = self.ran(lines=[self.server("backup.lychee.kiwi", [(m, "2026-12-20T03:00:00Z") for m in
                                                                               ("vault", "cloud", "reverse-proxy")])])
        self.assertIn("lychee did not answer", said)
        self.assertIn("back from quince", said)
        self.assertEqual((rc, ran), (1, ["KIWI_RESTORE_ALL=1 kiwi-stack restore reverse-proxy"]))

    def test_the_time_of_a_move_goes_to_the_previous_machine(self):
        at = "2026-12-19T06:00:00Z"
        for flag in ("--before", "--time"):
            with self.subTest(flag), mock.patch.object(cli, "broke_off_from", return_value={"vault": "quince.kiwi"}), \
                    mock.patch.object(cli, "restore_from", return_value="") as restore:
                rc, ran, said = self.ran("vault", flag, at, lines=[self.server("backup.lychee.kiwi", [("vault", "2026-12-20T03:00:00Z")])])
                self.assertEqual((rc, ran), (0, []), said)
                self.assertEqual((restore.call_args.args[4].name, restore.call_args.kwargs["at"]), ("quince", at))


class TestStandbyOfTwo(unittest.TestCase):
    def test_one_standby_keeps_an_app_ready_for_one_machine(self):
        def host(name, modules, keep=None):
            return types.SimpleNamespace(name=name, role="node", cfg={"keep_ready": keep} if keep else {},
                                         role_settings_raw={"modules": modules})
        fleet = types.SimpleNamespace(hosts={"a": host("a", ["vault"], {"vault": "c"}), "b": host("b", ["vault"], {"vault": "c"}),
                                             "c": host("c", [])})
        self.assertEqual(partstandby.errors(fleet, {}), ["b: keep_ready.vault: c keeps vault ready for a already"])
        fleet.hosts["b"].cfg = {}
        self.assertEqual(partstandby.errors(fleet, {}), [])


class TestReplicaOnTheDisk(unittest.TestCase):
    def test_a_copy_that_did_not_reach_the_disk_does_not_take_the_replicas_place(self):
        tmp = tempfile_dir()
        d, bindir, there, here = (os.path.join(tmp, n) for n in ("standby", "bin", "there", "db"))
        for x in (d, bindir, there):
            os.makedirs(x)
        with open(os.path.join(d, "pull.conf"), "w") as fh:
            fh.write("cloud quince.home /srv/db %s frozen\n" % here)
        for name, text in (("rsync", 'to=${@: -1}; cp --remove-destination %s/* "$to"\n' % there), ("logger", "exit 0\n"),
                           ("sync", '[ -z "$FAIL" ] || [ "$1" != -f ] || [[ $2 != *.kiwi-next ]] || exit 1\nexit 0\n')):
            with open(os.path.join(bindir, name), "w") as fh:
                fh.write("#!/bin/bash\n" + text)
            os.chmod(os.path.join(bindir, name), 0o755)
        script = partstandby.PULL.replace("d=/etc/kiwi-server/standby", "d=" + d).replace("/run/kiwi-standby.lock", tmp + "/lock")

        def run(**env):
            subprocess.run(["bash", "-c", script], env=dict({"PATH": bindir + ":/usr/bin:/bin"}, **env), capture_output=True)
        write(os.path.join(there, "one"), "1")
        run()
        first = util.read_text(os.path.join(d, "state", "cloud.ok"))
        write(os.path.join(there, "one"), "2")
        run(FAIL="1")
        self.assertEqual(util.read_text(os.path.join(here, "one")), "1")
        self.assertEqual(util.read_text(os.path.join(d, "state", "cloud.ok")), first)
        run()
        self.assertEqual(util.read_text(os.path.join(here, "one")), "2")


def tempfile_dir():
    import tempfile
    d = tempfile.mkdtemp()
    unittest.addModuleCleanup(subprocess.run, ["rm", "-rf", d])
    return d


class TestMastersState(Base):
    def bin(self, **tools):
        """A folder of stand-ins for the machine's commands."""
        d = os.path.join(self.tmp, "bin")
        for name, text in tools.items():
            write(os.path.join(d, name), "#!/bin/sh\n" + text)
            os.chmod(os.path.join(d, name), 0o755)
        return d

    def machine(self, bindir, tree="/nonexistent"):
        def run(argv, input=None, capture_output=True, **_kw):
            script = shlex.split(argv[-1])[-1].replace("cd /home/user/docker", "cd " + shlex.quote(tree))
            return subprocess.run(["sh", "-c", script], input=input, capture_output=True,
                                  env=dict(os.environ, PATH=bindir + ":" + os.environ["PATH"]))
        return run

    def test_a_ram_masters_copy_stays_when_its_tar_fails(self):
        h = types.SimpleNamespace(name="crumble", role_settings={}, fleet=None)
        path, tree = os.path.join(self.tmp, "kept.tar"), os.path.join(self.tmp, "stack")
        write(path, "the whole one")
        write(os.path.join(tree, "km-tang", "a.jwk"), "key")
        # a file it could not read: tar writes the rest and fails
        broken = self.machine(self.bin(tar='echo "part of it"\necho "tar: km-tang/a.jwk: Cannot open: Permission denied" >&2\nexit 2\n'), tree)
        with mock.patch.object(ram_t, "_kept_copy", lambda _h: path):
            with self.assertRaises(KiwiError):
                ram_t.keep(h, "core@crumble", runner=broken)
            self.assertEqual(util.read_text(path), "the whole one")
            self.assertTrue(ram_t.keep(h, "core@crumble", runner=self.machine(self.bin(tar='echo "all of it"\n'), tree)))
            self.assertEqual(util.read_text(path), "all of it\n")

    def vpn_copy(self, standby=False):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"b": {"role": "master", "standby": {"b2": {}}}}})
        master = f.hosts["b"]
        master.module_settings = {"vpn-server": {"server_ip": "10.8.0.1"}}
        peers = wgplain.Peers(f, master)
        if not peers.client("phone"):
            peers.create("phone")
        h = f.hosts["b2"] if standby else master
        h.role_settings = {"docker_dir": self.tmp}
        there = h, wgplain._conf_on(h)
        os.makedirs(os.path.dirname(there[1]), exist_ok=True)       # (its VPN server's folder, from its first apply)
        return there

    def test_existing_peers_stay_on_the_master_and_only_changed_peers_go_to_the_standby(self):
        master, path = self.vpn_copy()
        standby, _path = self.vpn_copy(standby=True)
        run = self.machine(self.bin(podman="exit 1\n", cmp='[ "$(cat "$2")" = "$(cat "$3")" ]\n'))
        self.assertTrue(wgplain.push(master, "t", runner=run))
        self.assertIn("# phone (", util.read_text(path))
        before = os.stat(path)
        self.assertFalse(wgplain.push(standby, "t", runner=run))
        self.assertTrue(os.path.samestat(before, os.stat(path)))
        self.assertFalse(os.path.exists(path + ".new"))
        wgplain.Peers(master.fleet, master).create("laptop")
        self.assertTrue(wgplain.push(standby, "t", runner=run))
        self.assertIn("# laptop (", util.read_text(path))
        self.assertIn("# phone (", util.read_text(path))

    def test_another_networks_vpn_server_keeps_its_data(self):
        """A made-up network's master had the name of a live one: its peers and its key went over the live server's (24 Dec 2026)."""
        master, path = self.vpn_copy()
        run = self.machine(self.bin(podman="exit 1\n", cmp='[ "$(cat "$2")" = "$(cat "$3")" ]\n'))
        for theirs in ("# Not to edit here\n[Interface]\nPrivateKey = " + "A" * 43 + "=\nAddress = 10.9.0.1/24\n", "[Interface]\nPrivateKey=" + "B" * 43 + "=\n"):
            write(path, theirs)
            with self.assertRaisesRegex(KiwiError, "a key this network does not know. Nothing was changed"):
                wgplain.push(master, "t", runner=run)
            self.assertEqual(util.read_text(path), theirs)
            self.assertFalse(os.path.exists(path + ".new"))
        # its own key switch puts another key there on purpose, and its own peers go on as before
        self.assertTrue(wgplain.push(master, "t", runner=run, state=wgplain.Peers(master.fleet, master).state))
        wgplain.Peers(master.fleet, master).create("laptop")
        self.assertTrue(wgplain.push(master, "t", runner=run))
        self.assertIn("# laptop (", util.read_text(path))
        # a standby that was away during a key switch has the network's key of before: it gets the new one
        old = util.read_text(path)
        wgplain.Peers(master.fleet, master).set_server_key(wgplain.new_key()[0])
        self.assertTrue(wgplain.push(master, "t", runner=run))
        self.assertNotEqual(wgplain.conf_key(util.read_text(path).encode()), wgplain.conf_key(old.encode()))

    def test_a_failed_write_never_moves_the_staging_path_into_place(self):
        for standby in (False, True):
            host, path = self.vpn_copy(standby)
            os.makedirs(path + ".new", exist_ok=True)
            write(path, "old")
            with self.assertRaises(KiwiError):
                wgplain.push(host, "t", runner=node)
            self.assertEqual(util.read_text(path), "old")

    def test_the_vpn_state_needs_a_list_of_clients_by_id(self):
        host, _path = self.vpn_copy()
        path = wgplain.state_path(host.fleet, host.name)
        for text in ("{", "{}", '{"clients": []}'):
            write(path, text)
            with self.assertRaisesRegex(KiwiError, "not a WireGuard state"):
                wgplain.Peers(host.fleet, host).create("new")
            self.assertEqual(util.read_text(path), text)

    def test_a_disabled_peer_changes_only_in_the_state_file(self):
        host, _path = self.vpn_copy()
        peers = wgplain.Peers(host.fleet, host)
        peers.state["clients"][peers.client("phone")["id"]]["enabled"] = False
        peers.save()
        conf = wgplain.conf_path(host.fleet, host.name)
        before = util.read_text(conf)
        key = wgplain.new_key()[1]
        peers.give_key("phone", "", key)
        self.assertEqual(wgplain.Peers(host.fleet, host).client("phone")["publicKey"], key)
        self.assertEqual(util.read_text(conf), before)

    def test_the_live_reload_waits_for_a_private_state_and_a_completed_configuration(self):
        host, path = self.vpn_copy()
        log = os.path.join(self.tmp, "seen")
        run = self.machine(self.bin(podman='stat -c %%a %s > %s; cat %s >> %s\n' % (path, log, path, log)))
        self.assertTrue(wgplain.push(host, "t", runner=run))
        self.assertEqual(util.read_text(log), "600\n" + util.read_text(wgplain.conf_path(host.fleet, host.name)))

    def test_a_key_whose_end_has_passed_starts_the_service_now(self):
        host, _path = self.vpn_copy()
        unit = backup.end_unit("phone")
        for now, expected in ((True, "start --no-block %s.service" % unit), (False, "restart %s.timer" % unit)):
            with mock.patch.object(remote, "run", return_value=b"ends\n") as run:
                backup.end_key_at(host, "t", "phone", "A" * 43 + "=", 2000000000, now=now)
            self.assertIn("systemctl %s && echo ends" % expected, run.call_args[0][1])

    def test_a_quiet_machine_confirms_neither_a_key_change_nor_its_end(self):
        host, _path = self.vpn_copy()
        wgplain.Peers(host.fleet, host).give_key("phone", "", wgplain.new_key()[1])
        with mock.patch.object(remote, "run", return_value=b""):
            with self.assertRaisesRegex(KiwiError, "did not confirm"):
                wgplain.push(host, "t")
            with self.assertRaisesRegex(KiwiError, "was not set there"):
                backup.end_key_at(host, "t", "phone", "A" * 43 + "=", 2000000000)

    def test_a_vpn_state_that_was_not_written_is_not_said_written(self):
        full = self.machine(self.bin(mv="echo 'mv: cannot move: No space left on device' >&2\nexit 1\n"))
        for standby in (False, True):
            host, path = self.vpn_copy(standby)
            write(path, "old")
            with self.assertRaises(KiwiError):
                wgplain.push(host, "t", runner=full)
            self.assertEqual(util.read_text(path), "old")

    def test_a_standby_gets_the_peers_even_if_the_master_does_not_answer(self):
        host, path = self.vpn_copy()
        run = self.machine(self.bin(podman="exit 1\n"))
        host.fleet.hosts["b2"].role_settings = host.role_settings
        with mock.patch.object(remote, "reach", side_effect=[None, "t"]):
            push = wgplain.push
            with mock.patch.object(wgplain, "push", lambda h, tgt, **kw: push(h, tgt, runner=run)):
                self.assertEqual(wgplain.push_all(host.fleet, host), ["b"])
        self.assertIn("# phone (", util.read_text(path))



class TestAMoveThatStopsHalfWay(Base):
    network = tk.TestRecovery.network
    moved_fleet = md.TestMoveLeavesARecord.moved_fleet

    def setUp(self):
        super().setUp()
        write(os.path.join(self.tmp, "secrets", "seed"), "S" * 32)

    def test_the_app_runs_again_where_it_was(self):
        f = self.moved_fleet()
        before, did = util.read_text(f.path), []

        def run(tgt, script, data=None, **kw):
            if script == "date +%s":
                raise KiwiError("ssh: connect to host papaya port 22: Connection timed out")
            for word in ("stop", "start"):
                if word in script and "echo runs" not in script:
                    did.append((tgt[5:], word))
            return b""
        with mock.patch.dict(os.environ, {md.partmove.JOB_ENV: "1"}), \
                mock.patch.object(remote, "reach", lambda h, ssh=None: "core@%s" % h.name), mock.patch.object(remote, "run", run), \
                mock.patch.object(remote, "run_stream", lambda tgt, script, **k: 0), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            args = cli.build_parser().parse_args(["move", f.path, "vault", "papaya", "quince", "--yes"])
            with mock.patch.object(cli, "main", lambda argv: 0), self.assertRaisesRegex(KiwiError, "vault runs there again"):
                args.fn(args)
        self.assertEqual(did[-1], ("papaya", "start"))
        self.assertIn(("papaya", "stop"), did)
        self.assertEqual(util.read_text(f.path), before)


class TestWhatIsSaid(Base):
    def test_a_restore_test_that_did_not_run_is_no_ok(self):
        now = 1000000
        base = "now=%d\napplied=x\nos=Debian\nclock=yes\nuptime=99999\nbackup=%d\n" % (now, now - 3 * 3600)
        un = "backup_test=%d cloud untested 0 %d cccccccc backup.lychee.home 0 0 - - no room in /var/tmp to restore its database part\n" % (
            now - 3600, now - 7200)
        _state, _problems, notes = facts.assess(facts.parse(base + un, local_now=now))
        self.assertFalse([x for x in notes if x.startswith("restore last tested")], notes)
        self.assertIn("restore test of cloud not run: no room in /var/tmp to restore its database part", notes)

    def test_a_fetched_network_backup_is_noted_with_its_own_key(self):
        noted = []
        me = types.SimpleNamespace(fleet_path=os.path.join(self.tmp, "f.yaml"))
        with mock.patch.object(config.Fleet, "load", lambda path: "fleet"), \
                mock.patch("kiwiserver.recovery.record_copy", lambda fleet, **k: noted.append(k)):
            controlmod.Control.network_copy_sent(me, b"the bytes that went out")
        self.assertEqual(noted, [{"fetched": True, "data": b"the bytes that went out"}])


class TestOffsiteLogin(unittest.TestCase):
    def test_a_redirect_keeps_the_login_to_its_own_origin(self):
        h = offsite._Redirect()

        def to(newurl, code=302):
            req = urllib.request.Request("https://dav.example.org/kiwi/network/x.age", headers={"Authorization": "Basic c2VjcmV0"})
            return h.redirect_request(req, io.BytesIO(), code, "Found", {}, newurl)
        self.assertEqual(to("https://dav.example.org/other/x.age").get_header("Authorization"), "Basic c2VjcmV0")
        self.assertIsNone(to("https://cdn.example.net/x.age").get_header("Authorization"))
        self.assertIsNone(to("https://dav.example.org:8443/x.age").get_header("Authorization"))
        with self.assertRaises(urllib.error.HTTPError):
            to("http://dav.example.org/x.age")

    def test_the_sftp_password_goes_through_the_launcher(self):
        import test_offsite_network as ton
        place = ton.Sftp({"20261225T030000Z.age": b"wrapped"})
        offsite.fetch(ton.TestOffsiteSftp.URL, "u1", "secret pw", host_key=ton.Sftp.KEY, runner=place)
        env = place.calls[-1][1]["env"]
        self.assertEqual(env["SSH_ASKPASS"], remote.launcher())
        self.assertTrue(env["KIWI_ASKPASS_FILE"])
        self.assertFalse(os.path.exists(env["KIWI_ASKPASS_FILE"]))          # (gone with its folder)

    def test_the_host_key_goes_into_the_restored_fleet_file_whatever_its_name(self):
        kept = []
        args = types.SimpleNamespace(archive=None, ssh=None, fetch=None, offsite="sftp://sftp.example.org:23/kiwi", offsite_user="u1",
                                     offsite_host_key="SHA256:right", list=False, name=None, offsite_ca=None, into="/tmp/x",
                                     recovery_file=None)
        with mock.patch.object(cli, "offsite_host_key", lambda url, said: "line"), \
                mock.patch.object(cli, "offsite_secrets", lambda f: ("KEY", "pw")), \
                mock.patch.object(offsite, "network_backup", lambda *a: ("20261225T030000Z.age", b"x")), \
                mock.patch.object(cli, "restore_copy", lambda a, n, d, into: os.path.join(into, "prod.yaml")), \
                mock.patch.object(cli, "keep_offsite_host_key", lambda path, url, line: kept.append(path)), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_restore(args)
        self.assertEqual(kept, ["/tmp/x/prod.yaml"])


class TestBackupInputs(Base):
    def test_stopping_a_restore_interrupts_it_and_puts_the_handler_back(self):
        import signal
        before = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(KeyboardInterrupt), backup.stopped_as_interrupt():
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    def test_a_signature_counts_only_for_its_own_key_and_list(self):
        manifest = {"fleet": "a.yaml"}
        manifest["signature"] = backup._signature("ours", manifest)
        self.assertTrue(backup.signed_with(manifest, "ours"))
        self.assertFalse(backup.signed_with(manifest, "another"))
        self.assertFalse(backup.signed_with(dict(manifest, fleet="b.yaml"), "ours"))
        self.assertFalse(backup.signed_with({}, "ours"))

    def test_a_network_without_a_store_needs_a_passphrase_copy(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {}}})
        with self.assertRaisesRegex(KiwiError, "no secret store"):
            backup.create_copy(f)

    def test_a_key_list_must_be_text(self):
        with self.assertRaisesRegex(KiwiError, "list of keys"):
            backup._check_recipients(b"age1" + b"a" * 58 + b"\n# \xff\n")

    def test_a_newer_copy_format_is_refused(self):
        with mock.patch.object(backup, "FORMAT", backup.FORMAT + 1):
            data = backup.pack("fleet.yaml", {})
        with self.assertRaisesRegex(KiwiError, "newer kiwi-server"):
            backup.read_copy(data)

    def test_a_tar_without_a_readable_file_list_is_no_copy(self):
        for contents in (None, b"{", b'{"format": 2, "fleet": "fleet.yaml"}'):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                if contents is not None:
                    info = tarfile.TarInfo(backup.MANIFEST)
                    info.size = len(contents)
                    tar.addfile(info, io.BytesIO(contents))
            with self.assertRaisesRegex(KiwiError, "no list of its files") as err:
                backup.read_copy(buf.getvalue())
            self.assertTrue(util.named(err.exception, "copy"))

    def test_a_file_named_in_the_list_may_not_be_missing(self):
        files = {"secrets.age": b"store", "secrets.recipients": b"age1" + b"a" * 58, "fleet.yaml.age": b"fleet"}
        data = backup.pack("fleet.yaml", dict(files, **{"notes.age": b"notes"}))
        # Rewrite the tar without the last member, keeping its original manifest.
        buf = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(data)) as src, tarfile.open(fileobj=buf, mode="w") as dst:
            for member in src:
                if member.name != "notes.age":
                    dst.addfile(member, src.extractfile(member))
        with self.assertRaisesRegex(KiwiError, "not the ones its list names"):
            backup.read_copy(buf.getvalue())

    def test_the_named_recovery_file_must_exist(self):
        with self.assertRaisesRegex(KiwiError, "recovery key file not found"):
            backup.recovery_key(os.path.join(self.tmp, "absent"))

    def test_no_recovery_prompt_without_a_terminal(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(backup.sys, "stdin", io.StringIO()), \
                mock.patch("getpass.getpass", side_effect=AssertionError("asked")):
            with self.assertRaisesRegex(KiwiError, "give --recovery-file"):
                backup.recovery_key()

    def test_the_recovery_key_in_the_environment_must_be_a_key(self):
        with mock.patch.dict(os.environ, {"KIWI_RECOVERY_KEY": "not a key"}):
            with self.assertRaisesRegex(KiwiError, "starts with AGE"):
                backup.recovery_key()

    def test_the_named_passphrase_file_must_exist(self):
        with self.assertRaisesRegex(KiwiError, "passphrase file not found"):
            backup.passphrase(path=os.path.join(self.tmp, "absent"))

    def test_an_empty_first_line_is_no_passphrase(self):
        path = os.path.join(self.tmp, "pass")
        for text in ("", "  \nsecond line\n"):
            write(path, text)
            with self.assertRaisesRegex(KiwiError, "file is empty"):
                backup.passphrase(path=path)

    def test_no_passphrase_prompt_without_a_terminal(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(backup.sys, "stdin", io.StringIO()), \
                mock.patch("getpass.getpass", side_effect=AssertionError("asked")):
            with self.assertRaisesRegex(KiwiError, "no backup passphrase"):
                backup.passphrase()

    def test_an_empty_typed_passphrase_is_refused(self):
        with mock.patch.dict(os.environ, {"KIWI_BACKUP_PASS": ""}), mock.patch.object(backup.sys.stdin, "isatty", return_value=True), \
                mock.patch("getpass.getpass", return_value=""):
            with self.assertRaisesRegex(KiwiError, "empty backup passphrase"):
                backup.passphrase(confirm=True)

    def test_the_two_typed_passphrases_must_match(self):
        with mock.patch.dict(os.environ, {"KIWI_BACKUP_PASS": ""}), mock.patch.object(backup.sys.stdin, "isatty", return_value=True), \
                mock.patch("getpass.getpass", side_effect=["one", "two"]):
            with self.assertRaisesRegex(KiwiError, "passphrases differ"):
                backup.passphrase(confirm=True)

    def test_an_unavailable_openssl_is_named(self):
        with mock.patch.dict(os.environ, {"PATH": self.tmp}):
            with self.assertRaisesRegex(KiwiError, "openssl is required"):
                backup.encrypt(b"network", PASSPHRASE)

    def test_a_failed_openssl_is_not_an_empty_backup(self):
        with self.assertRaisesRegex(KiwiError, "openssl:"):
            backup._openssl(["-no-such-option"], b"network", PASSPHRASE)

    def test_a_missing_gzip_trailer_stops_the_restore(self):
        import gzip
        data = gzip.compress(b"contents")
        with self.assertRaisesRegex(EOFError, "cut short"):
            backup._gunzip(data[:-1], 1000, KiwiError("large"))


if __name__ == "__main__":
    unittest.main()
