"""The disk and the containers that wait for it, from a render to a machine's report."""
import os
import shlex
import subprocess
import unittest
from types import SimpleNamespace

import test_datadisk_keys as keys
import test_datadisk_swapped as swapped
import test_kiwiserver
from test_kiwiserver import write
from kiwiserver import backup, facts, health, ui, util


class Render(test_kiwiserver.Base):
    def test_a_disk_inside_the_stack_directory(self):
        node = self.node_cloud(runtime="docker", modules=["vpn-client", "reverse-proxy", "cloud"])
        node["docker_dir"] = "/srv/stack"
        host = {"role": "node", "node": node, "mounts": ["LABEL=old /srv/stack/knnc-data/photos"]}
        fleet = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": host}})
        script, _ = self.full_script(fleet, "fig")
        line = next(s for s in script.splitlines() if s.strip().startswith("declare -A KS_DISK_APPS="))
        self.assertIn("['/srv/stack/knnc-data/photos']='cloud nextcloud-aio-apache,nextcloud-aio-nextcloud,nextcloud-aio-notify-push'", line)

    def test_the_containers_with_the_check_and_their_dependents_wait(self):
        node = self.node_cloud(runtime="docker", cloud={"admin_password": "a", "nextcloud_datadir": "/mnt/data/files",
                                                       "shared_folders": {"Photos": "/var/mnt/photos"}})
        node["modules"] = ["vpn-client", "reverse-proxy", "cloud", "backup-server"]
        node["backup-server"] = {"clients": ["other.kiwi"], "data_dir": "/mnt/photos/store"}
        host = {"role": "node", "node": node, "mounts": ["LABEL=old /mnt/data", "UUID=ab-cd /mnt/photos", "LABEL=two /mnt/dat"]}
        fleet = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": host}})
        script, _ = self.full_script(fleet, "fig")
        line = next(s for s in script.splitlines() if s.strip().startswith("declare -A KS_DISK_APPS="))
        waiting = "nextcloud-aio-apache,nextcloud-aio-nextcloud,nextcloud-aio-notify-push"
        self.assertIn("['/mnt/data']='cloud %s'" % waiting, line)
        self.assertIn("['/mnt/photos']='backup-server,cloud kn-backup-server,%s'" % waiting, line)
        self.assertNotIn("['/mnt/dat']=", line)

    def test_every_app_waits_for_the_disk_the_stack_is_on(self):
        node = {"vpn": False, "modules": ["reverse-proxy", "paste", "backup-server"], "docker_dir": "/var/mnt/data/docker",
                "backup-server": {"clients": ["other.kiwi"], "data_dir": "/mnt/data2/store"}}
        host = {"role": "node", "node": node, "mounts": ["LABEL=one /mnt/data", "LABEL=two /mnt/data2", "LABEL=three /mnt/data3"],
                "network": {"dhcp": False, "address": "192.168.1.30/24", "gateway": "192.168.1.1"}}
        script, _ = self.full_script(self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": host}}), "fig")
        line = next(s for s in script.splitlines() if s.strip().startswith("declare -A KS_DISK_APPS="))
        self.assertIn("['/mnt/data']='backup-server,paste,reverse-proxy kn-backup-server,kn-nginx,kn-paste'", line)
        self.assertIn("['/mnt/data2']='backup-server kn-backup-server'", line)
        self.assertNotIn("/mnt/data3'", line)


def probe(machine):
    text = facts.PROBE
    code = text[text.index("# its data disks as the role"):text.index("# its disks, as data")]
    script = 'kv() { printf "%s=%s\\n" "$1" "$2"; }\n' + machine.here(code).replace("/etc/fstab", machine.t + "/etc/fstab")
    return subprocess.check_output(["sh", "-c", script], env=machine.env, text=True)


class Report(keys.OnTheMachine):
    def test_apply_remembers_the_whole_disk_after_a_restart(self):
        at, other = self.p("data"), self.p("data2")
        self.put(a={"fs": "xfs", "fs_uuid": "1"}, b={"slots": ["key"], "fs": "ext4"})
        self.key_file(other, "key")
        rows = [(self.dev("a"), at, "", False), (self.dev("b"), other, "", True)]
        lsblk = self.t + "/bin/lsblk"
        write(lsblk, """#!/bin/bash
case ${!#} in
    */a) echo 'part 5000000000'; echo 'disk 2000000000000 Big Drive' ;;
    */b) echo 'disk 512000000000 Other Drive' ;;
esac
""")
        os.chmod(lsblk, 0o755)
        check = "check-vpn && /usr/local/bin/kiwi-stack mounted '%s/My files' && test -e %s" % (at, other)
        bundle = SimpleNamespace(module_services={"cloud": ["web", "db"]}, compose={"services": {
            "web": {"x-kiwi-check": check}, "db": {"volumes": [at + ":/files"]}}})
        script = self.role_script(rows, {other: "file"}, bundle)
        for _ in range(2):
            r = subprocess.run(["bash", "-c", script], env=self.env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            details = util.read_text(self.t + "/keys/details").splitlines()
            self.assertEqual(details[0].split()[1:], [at, "1", "2000000000000", "cloud", "web", "Big", "Drive"])
            self.assertEqual(details[1].split()[1:], [other, "uuid-b", "512000000000", "-", "-", "Other", "Drive"])
            write(lsblk, "#!/bin/sh\nexit 1\n")

        self.put(a={"gone": True}, b={"gone": True})
        os.unlink(self.dev("a"))
        os.unlink(self.t + "/mapper/" + keys.unlock.data_name(other))
        f = facts.parse("applied=yes\n" + probe(self))
        first, second = f["data_disks"]
        self.assertEqual((first["model"], first["size"]), ("Big Drive", 2000000000000))
        _, problems, _ = facts.assess(f)
        self.assertEqual(len(problems), 2)
        for p, model, size in zip(problems, ("Big Drive", "Other Drive"), ("2.0 TB", "512 GB")):
            for k in ("text", "line"):
                self.assertIn(model, p[k])
                self.assertIn(size, p[k])
        self.assertEqual(second["way"], "file")
        self.assertEqual(problems[0]["hint"], "Nextcloud is waiting.")
        self.assertFalse(problems[1]["hint"])

    def test_a_virtual_disk_without_a_model_keeps_the_size_it_reports_later(self):
        at = self.p("data")
        self.put(a={"fs": "xfs"})
        write(self.t + "/keys/details", "%s %s uuid-a 0 - - \n" % (self.dev("a"), at))
        lsblk = self.t + "/bin/lsblk"
        write(lsblk, "#!/bin/sh\necho 'disk 50000000000'\n")
        os.chmod(lsblk, 0o755)
        self.assertEqual(self.run_role([(self.dev("a"), at, "", False)], {}).returncode, 0)
        self.assertEqual(util.read_text(self.t + "/keys/details").split()[3:], ["50000000000", "-", "-"])
        os.unlink(self.dev("a"))
        disk, = facts.parse(probe(self))["data_disks"]
        self.assertEqual(disk.get("size"), 50000000000)
        self.assertNotIn("model", disk)

    def test_opener_and_report_agree_about_a_plain_disk_that_will_not_mount(self):
        at = self.p("data")
        self.table((at, "-", "plain"))
        self.put(a={"fs": "xfs"})
        dev = self.dev("a")
        self.env["KIWI_FSTAB"] = self.t + "/etc/fstab"
        write(self.t + "/bin/findfs", "#!/bin/sh\n[ \"$1\" = LABEL=data ] && echo %s\n" % dev)
        for source, state in ((dev, "unmounted"), ("LABEL=data", "unmounted"), ("LABEL=gone", "missing")):
            with self.subTest(source=source):
                write(self.env["KIWI_FSTAB"], "%s %s auto nofail 0 2\n" % (source, at))
                rc, lines, _ = keys.TestTheOpener.look(self, "--once")
                self.assertEqual((rc, lines), (0, ["%s %s plain" % (at, state)]))
                self.assertEqual(facts.parse(probe(self))["data_disks"], facts.data_disks_of("|".join(lines)))

    def test_states_are_live_and_only_the_app_that_waits_is_excused(self):
        at = self.p("data")
        self.table((at, "uuid-a", "tang"))
        write(self.t + "/keys/details", "%s %s uuid-a 1000000000 cloud,immich web,db Speed 1\n" % (self.dev("a"), at))
        for state in ("missing", "locked", "unmounted", "ok"):
            if state in ("missing", "locked"):
                self.put(a={"slots": ["key"], "fs": "xfs", "gone": state == "missing"})
            if state == "unmounted":
                write(self.t + "/mapper/" + keys.unlock.data_name(at), "")
            if state == "ok":
                self.put(a={"slots": ["key"], "fs": "xfs", "mounted": at})
            f = facts.parse("applied=yes\nservice=web inactive\nservice=vpn failed\n" + probe(self))
            self.assertEqual(f["data_disks"][0]["state"], state)
            _, problems, _ = facts.assess(f)
            self.assertEqual([p["target"] for p in problems if p["key"] == "service"], ["web", "vpn"] if state == "ok" else ["vpn"])
            warnings = [p for p in problems if p["key"] == "data-disk"]
            if state == "ok":
                self.assertFalse(warnings)
            else:
                p, = warnings
                row, = ui.problem_rows([("fig", p)], with_host=False)
                self.assertEqual(row["info"], "Nextcloud and Immich are waiting.")
                self.assertLessEqual(len(row["sub"]), 50)
                self.assertIn("not mounted" if state == "unmounted" else state, p["text"])

    def test_muting_the_disk_restores_the_stopped_app_warning(self):
        for state in ("missing", "locked", "unmounted"):
            with self.subTest(state=state):
                f = facts.parse("applied=yes\ndatadisks=/mnt/data %s tang|\ndatadetails=/mnt/data 0 cloud web|\n"
                                "service=web inactive\n" % state)
                level, problems, notes = facts.assess(f, quiet=("data-disk",))
                self.assertEqual(level, "bad")
                self.assertEqual([(p["key"], p["target"]) for p in problems], [("service", "web")])
                self.assertEqual([n.quiet for n in notes if n.quiet], ["data-disk"])

    STACK = ("applied=yes\ndatadisks=/var/mnt/data missing plain|/mnt/data2 %s plain|\n"
             "datadetails=/var/mnt/data 2000000000000 cloud,immich,paste web,page Big Drive|/mnt/data2 0 paste page|\n"
             "stack_dir=/mnt/data/docker\nstack_units=kn-nginx-logs.service kn-backup.service kn-backup.timer\n"
             "service=web inactive\nservice=page inactive\n"
             "failed=kiwi-stack.service kn-nginx-logs.service web.service other.service\n")

    def failed(self, text, quiet=()):
        return [p["line"] for p in facts.assess(facts.parse(text), quiet=quiet)[1] if p["key"] == "failed-units"]

    def test_what_needs_the_stacks_disk_is_no_second_problem_while_it_is_away(self):
        report = self.STACK % "ok"
        self.assertEqual(self.failed(report), ["other.service"])
        self.assertEqual(self.failed(report.replace(" other.service", "")), [])
        # the disk is there; only another disk is away; the warning of the disk is muted: every failed unit is named
        there = report.replace("missing plain", "ok plain")
        for text, quiet in ((there, ()), (there.replace("data2 ok", "data2 missing"), ()), (report, ("data-disk",))):
            self.assertIn("kiwi-stack.service", self.failed(text, quiet)[0])

    def test_no_backups_only_while_the_stacks_disk_is_away(self):
        hints = lambda text: {p["disk"]: p["hint"] for p in facts.assess(facts.parse(text))[1] if p["key"] == "data-disk"}
        both = hints(self.STACK % "missing")
        self.assertEqual(both["/var/mnt/data"], "Nextcloud, Immich and 1 more app are waiting. No backups until it is back.")
        self.assertEqual(both["/mnt/data2"], "PrivateBin is waiting.")
        self.assertIn("No backups until it is unlocked.", hints((self.STACK % "ok").replace("data missing", "data locked"))["/var/mnt/data"])
        self.assertNotIn("backups", hints((self.STACK % "ok").replace("kn-backup.service kn-backup.timer", ""))["/var/mnt/data"])
        f = facts.parse(self.STACK % "ok")
        p = next(p for p in facts.assess(f)[1] if p["key"] == "data-disk")
        row, = ui.problem_rows([("fig", p)], with_host=True)        # the page and the app
        self.assertTrue(row["info"].endswith("No backups until it is back."), row["info"])
        self.assertLessEqual(len(row["info"]), ui.TEXT_LIMITS["info"])
        event, = health.update({}, [{"name": "fig", "ok": True, "problems": [p]}], [], [], 100, after=0)        # a phone's message
        self.assertTrue(event["hint"].endswith("No backups until it is back."))

    def test_the_machine_reports_where_its_stack_is(self):
        code = facts.PROBE[facts.PROBE.index("    # which of its data disks the stack itself is on"):facts.PROBE.index("    # the Tang servers it runs: the thumbprints")]
        self.put(a={"fs": "xfs", "mounted": self.p("data")})
        self.table((self.p("data"), "-", "plain"))
        run = lambda: subprocess.check_output(["sh", "-c", 'kv() { echo "$1=$2"; }\nSTACK_DIR=/mnt/data/docker; STACK_UNITS="a.service b.timer"\n' + self.here(code)],
                                              env=self.env, text=True)
        self.assertEqual(run(), "stack_dir=/mnt/data/docker\nstack_units=a.service b.timer\n")
        os.unlink(self.t + "/keys/table")
        self.assertEqual(run(), "")

    def test_a_running_container_can_still_be_unhealthy(self):
        f = facts.parse("applied=yes\ndatadisks=/mnt/data missing plain|\ndatadetails=/mnt/data 0 cloud web|\n"
                        "service=web running\ncontainer=web|running|Up 3 days (unhealthy)|web\n")
        self.assertEqual([p["key"] for p in facts.assess(f)[1]], ["unhealthy", "data-disk"])


class Words(unittest.TestCase):
    def test_identical_disks_have_separate_messages_and_alerts(self):
        disks = [dict(at="/mnt/data%d" % n, state="missing", model="Big Drive", size=2000000000000) for n in (1, 2)]
        _, problems, _ = facts.assess({"applied": True, "data_disks": disks})
        events = health.update({}, [{"name": "fig", "ok": True, "problems": problems}], [], [], 100, after=0)
        with self.subTest("alerts"):
            self.assertEqual(len(events), 2)
        for disk, p in zip(disks, problems):
            for key in ("text", "line"):
                self.assertIn(disk["at"], p[key])
                self.assertIn("2.0 TB Big Drive", p[key])

    def test_an_unmounted_disk_is_already_unlocked(self):
        for way in ("plain", "tang"):
            with self.subTest(way=way):
                p = facts.data_disk_problem({"at": "/mnt/data", "state": "unmounted", "way": way})
                self.assertEqual([b["label"] for b in ui.problem_actions("fig", p)], ["Mute"])
        self.assertIn("not mounted", facts.QUIETABLE["data-disk"])

    def test_a_plain_disk_that_is_missing_has_nothing_to_unlock(self):
        plain, tang = (facts.data_disk_problem({"at": "/mnt/data", "state": "missing", "way": way}) for way in ("plain", "tang"))
        self.assertEqual([b["label"] for b in ui.problem_actions("fig", plain)], ["Mute"])
        self.assertIn("Unlock disk", [b["label"] for b in ui.problem_actions("fig", tang)])

    def test_the_place_is_the_one_of_the_settings_and_a_part_starts_a_sentence(self):
        p = facts.data_disk_problem({"at": "/var/mnt/data2", "state": "missing", "way": "tang", "apps": ["restic"]})
        self.assertIn(" at /mnt/data2 is missing", p["line"])
        self.assertEqual(p["hint"], "Restic is waiting.")
        self.assertEqual(p["disk"], "/var/mnt/data2")       # (what the machine itself calls it)

    def test_long_titles_are_whole(self):
        p = facts.data_disk_problem(dict(at="/mnt/archive", state="unmounted", model="Archive (SSD)",
                                         apps=["control", "downloader", "cloud"]))
        for text in (p["line"], p["text"], p["hint"]):
            self.assertEqual(text.count("("), text.count(")"))
        self.assertIn("kiwi-server", p["text"] + p["hint"])

    def problem(self, state, details="", at="/mnt/data"):
        f = facts.parse("applied=yes\ndatadisks=%s %s plain|\ndatadetails=%s\n" % (at, state, details))
        p, = facts.assess(f)[1]
        self.assertEqual(p["key"], "data-disk")
        self.assertLessEqual(len(p["title"].split()), 3)
        for side in ("page", "app"):
            self.assertEqual(ui.problem_words(p, side), (p["title"], p["line"]))
        self.assertLessEqual(len(p["line"]), 50)
        self.assertLessEqual(len(p["text"]), ui.TEXT_LIMITS["text"])
        self.assertLessEqual(len(p["hint"]), 50)
        self.assertTrue(p["line"].endswith("."))
        self.assertTrue(p["text"].endswith("."))
        return p

    def test_one_sentence_for_one_app_or_ten(self):
        for apps in ("cloud", "cloud,immich,one", "cloud,immich,one,two,three,four,five,six,seven,eight"):
            p = self.problem("unmounted", "/mnt/data 2000000000000 %s web Big Drive|" % apps)
            self.assertIn("2.0 TB Big Drive at /mnt/data is not mounted", p["text"])
            self.assertNotIn(". ", p["text"])
            self.assertIn("Nextcloud", p["hint"])
            self.assertIn("waiting", p["hint"])
            if "," in apps:
                self.assertIn("Immich", p["hint"])
                self.assertIn("1 more app " if apps.count(",") == 2 else "8 more apps ", p["hint"])
            else:
                self.assertIn("Nextcloud is waiting.", p["text"])

    def test_never_seen_and_bad_details(self):
        for details in ("", "/mnt/data -1 cloud bad <invented>|", "/other 10 cloud web Big Drive|"):
            self.assertEqual(self.problem("missing", details)["text"], "The data disk at /mnt/data is missing.")

    def test_long_names(self):
        at = "/" + "x" * 195
        self.problem("missing", at=at)
        self.problem("locked", "%s %s %s,immich,cloud web %s|" % (at, "1" * 20, "n" * 100, "M" * 80), at)


class Backup(keys.OnTheMachine):
    def test_even_a_leftover_repository_folder_cannot_be_pruned(self):
        at = self.p("data")
        repo = at + "/fig"
        os.makedirs(repo)
        self.table((at, "-", "plain"))
        self.env.update(KS_FSTAB=self.t + "/fstab", KS_MOUNTINFO=self.t + "/mountinfo")
        write(self.env["KS_FSTAB"], "LABEL=archive %s auto nofail 0 2\n" % at)
        installed = stack = os.path.join(keys.HERE, "../roles/common/kiwi-stack")

        def run(argv, **kwargs):
            script = shlex.split(argv[-1])[-1].replace("/etc/kiwi-server/disks", self.t + "/keys")
            # (/run first: this checkout can lie under /home/runner)
            script = script.replace("/run", self.t + "/run").replace("/usr/local/bin/kiwi-stack", shlex.quote(stack))
            script = 'docker() { read -r pw; echo "$pw $*" >> calls; }\n' + script
            return subprocess.run(["sh", "-c", script], env=self.env, cwd=self.t, **kwargs)

        def prune(dry=False):
            backup.prune_repository("fig", "docker", repo, "restic:1", "secret", dry_run=dry, runner=run)

        write(self.env["KS_MOUNTINFO"], "")
        for dry in (False, True):
            with self.assertRaisesRegex(util.KiwiError, r"not mounted\.$"):
                prune(dry)
            self.assertFalse(os.path.exists(self.t + "/calls"))
        write(self.env["KS_MOUNTINFO"], "1 0 8:1 / %s rw - ext4 /dev/x rw\n" % at)
        prune()
        ran = util.read_text(self.t + "/calls").splitlines()
        self.assertEqual(len(ran), 3)
        for line, step in zip(ran, ("unlock", "forget", "prune")):
            self.assertIn(step, line)
            self.assertTrue(line.startswith("secret "))
        with self.subTest("missing checker"):
            stack = self.t + "/missing"
            with self.assertRaisesRegex(util.KiwiError, "could not check"):
                prune()
        stack = installed
        os.unlink(self.t + "/keys/table")
        write(self.env["KS_MOUNTINFO"], "")
        for dry in (False, True):
            with self.subTest(manual=True, dry=dry), self.assertRaisesRegex(util.KiwiError, r"not mounted\.$"):
                prune(dry)
        self.assertEqual(util.read_text(self.t + "/calls").splitlines(), ran)
        write(self.env["KS_FSTAB"], "")
        prune(dry=True)


class Apply(swapped.Machine):
    def test_a_format_request_is_used_only_for_the_first_disk(self):
        for how, old in (("", False), ("file", False), ("tang", False), ("", True), ("file", True)):
            with self.subTest(way=how, old=old):
                at = self.p(how or "plain")
                self.put(a={"fs": "xfs", "slots": ["key"] if how else []})
                if how:
                    self.key_file(at, "key")
                r = self.role("a", how, at)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                if old:
                    os.unlink(self.t + "/keys/details")
                before = self.etc("fstab"), self.etc("crypttab"), util.read_text(self.t + "/keys/table")
                self.restart()
                self.put(a={})
                r = self.role("a", how, at)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("Take the old disk out of Data disks, apply, then choose Use for data.", r.stdout)
                self.assertFalse([c for c in self.calls() if c.startswith("mkfs") or "luksFormat" in c])
                self.assertEqual(before, (self.etc("fstab"), self.etc("crypttab"), util.read_text(self.t + "/keys/table")))

    def test_an_older_apply_can_also_show_which_device_changed(self):
        for way in ("", "file"):
            with self.subTest(way=way):
                self.put(a={"fs": "xfs", "slots": ["key"] if way else []}, b={})
                if way:
                    self.key_file(self.at, "key")
                self.assertEqual(self.role("a", way, dev=self.port("a") if way else None).returncode, 0)
                os.unlink(self.t + "/keys/details")
                self.restart("b")
                r = self.role("b", "")
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertEqual(self.disk("b")["mounted"], self.at)

    def test_a_format_interrupted_before_the_upgrade_can_finish(self):
        self.put(a={})
        self.cut_at("luks")
        self.assertNotEqual(self.role("a").returncode, 0)
        self.table((self.at, "uuid-old", "tang"))  # The old table stays until the new disk is mounted.
        r = self.role("a")
        self.assertEqual((r.returncode, self.disk("a")["mounted"]), (0, self.at), r.stdout + r.stderr)
