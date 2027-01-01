"""One ordinary apply with the data disk chosen before even the validation render."""
import os
import sys
import unittest
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_kiwiserver
from test_datadisk_surfaces import ANSWER, WD
from kiwiserver import cli, config, datadisk, remote, util


class FirstApply(test_kiwiserver.Base):
    run_cli = test_kiwiserver.TestManage.run_cli

    def setUp(self):
        super().setUp()
        self.node = self.node_gw()
        self.host = dict(role="node", node=self.node, auto_data_disk=True)
        self.net = {"defaults": self.base_defaults(disk="auto"), "hosts": {"pear": self.host}}
        self.f = self.fleet(self.net)
        self.asked = []
        self.probe = b"0 -\nuniform\n"

    def reply(self, tgt, script, **kwargs):
        self.asked.append((tgt, script, kwargs))
        if cli.DRIVES_MARK in script:
            return ANSWER
        self.assertIn("kiwi_look()", script)
        return self.probe

    def apply(self, *extra):
        class Rendered(Exception):
            pass

        def render(h):
            self.rendered = h
            raise Rendered

        with mock.patch.object(remote, "reach", lambda h, override: override), mock.patch.object(remote, "run", self.reply), \
                mock.patch.object(cli.Renderer, "script", side_effect=render):
            try:
                result = self.run_cli("apply", self.f.path, "pear", "--ssh", "core@pear", *extra)
            except Rendered:
                return yaml.safe_load(util.read_text(self.f.path))["hosts"]["pear"]
            self.fail(result)

    def test_largest_disk_before_render(self):
        del self.node["downloader"]["download_dir"]
        self.f = self.fleet(self.net)
        with mock.patch.object(cli, "proven_first", side_effect=lambda *a: self.assertFalse(self.asked)) as proven:
            got = self.apply()
            proven.assert_called_once()
        self.assertEqual(got["mounts"], ["/dev/disk/by-id/%s /mnt/data xfs" % WD])
        self.assertEqual(got["node"]["docker_dir"], "/mnt/data/docker")
        self.assertEqual(got["node"]["downloader"], dict(self.node["downloader"], download_dir="/mnt/data/downloads"))
        self.assertEqual(self.rendered.role_settings["docker_dir"], "/mnt/data/docker")
        self.assertEqual(self.rendered.module_settings["downloader"]["download_dir"], "/mnt/data/downloads")
        self.assertEqual(config.mounts_of(self.rendered.cfg)[0][:3], ("/dev/disk/by-id/" + WD, "/mnt/data", "xfs"))
        self.assertEqual([t for t, _, _ in self.asked], ["core@pear"] * 2)
        self.assertIn(WD, self.asked[1][1])

    def test_keep_download_dir(self):
        for where in (self.node, self.net["defaults"].setdefault("node", {})):
            with self.subTest(inherited=where is not self.node):
                self.node["downloader"].pop("download_dir", None)
                where.setdefault("downloader", {})["download_dir"] = "/mnt/mine"
                self.f = self.fleet(self.net)
                got = self.apply()
                self.assertIn("mounts", got)
                self.assertEqual(got["node"]["downloader"], self.node["downloader"])
                self.assertEqual(self.rendered.module_settings["downloader"]["download_dir"], "/mnt/mine")

    def test_own_docker_dir_skips_the_look(self):
        for where in (self.node, self.net["defaults"].setdefault("node", {})):
            with self.subTest(inherited=where is not self.node), mock.patch.object(util, "say") as say:
                self.node.pop("docker_dir", None)
                where["docker_dir"] = "/srv/apps"
                self.f = self.fleet(self.net)
                got = self.apply()
                self.assertNotIn("mounts", got)
                self.assertNotIn("auto_data_disk", got)
                self.assertEqual(got["node"], self.node)
                self.assertFalse(self.asked)
                say.assert_any_call("Kiwi left the disks on pear alone because you set docker_dir.")

    def test_no_downloader_and_larger_disk_not_empty(self):
        self.node["modules"].remove("downloader")
        del self.node["downloader"]
        self.f = self.fleet(self.net)
        run = self.reply
        def ask(tgt, script, **kwargs):
            self.probe = b"1 -\n" if WD in script else b"0 -\nuniform\n"
            return run(tgt, script, **kwargs)
        self.reply = ask
        got = self.apply()
        self.assertEqual(got["mounts"], ["/dev/disk/by-path/virtio-pci-0000:04:00.0 /mnt/data xfs"])
        self.assertNotIn("downloader", got["node"])

    def test_comments_survive_new_settings(self):
        del self.node["downloader"]
        for layout in ("missing", "inline", "inherited", "existing"):
            with self.subTest(layout=layout):
                if layout == "inherited":
                    self.net["defaults"]["node"] = self.host.pop("node")
                elif layout == "existing":
                    self.host["node"] = self.net["defaults"].pop("node")
                    self.node["downloader"] = {"transmission_user": "pat"}
                self.f = self.fleet(self.net)
                text = util.read_text(self.f.path).replace("role: node", "role: node  # This is our gateway.")
                if layout == "inline":
                    text = text.replace("    node:\n", "    node:\n      downloader: {}  # Keep this block.\n")
                util.write_text(self.f.path, "# Our network.\n" + text)
                got = self.apply()
                saved = util.read_text(self.f.path)
                self.assertEqual(got["node"]["downloader"]["download_dir"], "/mnt/data/downloads")
                self.assertTrue(saved.startswith("# Our network.\n"))
                self.assertIn("role: node  # This is our gateway.", saved)
                if layout == "inline":
                    self.assertIn("# Keep this block.", saved)

    def test_switch_comment_survives(self):
        text = util.read_text(self.f.path).replace("auto_data_disk: true", "auto_data_disk: true  # Check the spare disk.")
        util.write_text(self.f.path, text)
        self.assertNotIn("auto_data_disk", self.apply())
        self.assertIn("# Check the spare disk.", util.read_text(self.f.path))

    def test_downloader_without_network_defaults(self):
        del self.node["downloader"]
        self.host.update(self.base_defaults(role="node", disk="auto"))
        self.f = self.fleet({"hosts": {"pear": self.host}})
        util.write_text(self.f.path, "# Our network.\n" + util.read_text(self.f.path))
        got = self.apply()
        self.assertEqual(got["node"]["downloader"]["download_dir"], "/mnt/data/downloads")
        self.assertTrue(util.read_text(self.f.path).startswith("# Our network.\n"))

    def test_inline_machine_keeps_comments(self):
        self.net["defaults"]["node"] = self.host.pop("node")
        self.net["defaults"]["role"] = "node"
        self.f = self.fleet(self.net)
        text = util.read_text(self.f.path).split("hosts:\n")[0]
        for machine in ("pear: {role: node, auto_data_disk: true}  # Our gateway.",
                        "pear: {auto_data_disk: true,  # Our gateway.\n    role: node}",
                        "'pear':  # Our gateway.\n    auto_data_disk: true"):
            with self.subTest(machine=machine):
                util.write_text(self.f.path, text + "hosts:\n  " + machine + "\n")
                self.assertIn("mounts", self.apply())
                self.assertIn("# Our gateway.", util.read_text(self.f.path))

    def test_an_empty_block_and_a_loose_comma_are_followed(self):
        from kiwiserver import fleettext
        empty = "hosts:\n  pear:   # mine\n    role: node\n    node:\n  fig:\n    role: node\n"
        got = fleettext.change(empty, ["hosts", "pear", "node", "docker_dir"], "/mnt/data/docker")
        self.assertEqual(yaml.safe_load(got)["hosts"], {"pear": {"role": "node", "node": {"docker_dir": "/mnt/data/docker"}}, "fig": {"role": "node"}})
        self.assertIn("# mine", got)
        deep = fleettext.change(empty, ["hosts", "pear", "node", "downloader", "download_dir"], "/mnt/data/downloads")
        self.assertEqual(yaml.safe_load(deep)["hosts"]["pear"]["node"], {"downloader": {"download_dir": "/mnt/data/downloads"}})
        loose = "hosts:\n  pear: {auto_data_disk: true , role: node}   # mine\n"
        got = fleettext.change(loose, ["hosts", "pear", "auto_data_disk"], None)
        self.assertEqual(yaml.safe_load(got), {"hosts": {"pear": {"role": "node"}}})
        self.assertIn("# mine", got)

    def test_a_network_with_an_error_is_told_before_any_look(self):
        self.host["hostname"] = "not a name"
        self.f = self.fleet(self.net)
        before = util.read_text(self.f.path)
        with mock.patch.object(remote, "reach", lambda h, override: override), mock.patch.object(remote, "run", self.reply):
            self.run_cli("apply", self.f.path, "pear", "--ssh", "core@pear")
        self.assertEqual(self.asked, [])
        self.assertEqual(util.read_text(self.f.path), before)

    def test_a_standby_takes_no_switch_from_its_master(self):
        self.assertIn("auto_data_disk", config.Fleet.STANDBY_OWN)

    def test_bad_read_or_timeout_leaves_the_disk_alone(self):
        for result in (b"unreadable\n", util.KiwiError("time limit")):
            with self.subTest(result=result), mock.patch.object(util, "warn") as warn:
                def answer(tgt, script, timeout):
                    self.assertGreater(timeout, 0)
                    self.assertLessEqual(timeout, 30)
                    if cli.DRIVES_MARK in script:
                        return ANSWER
                    self.assertIn("timeout", script)
                    if isinstance(result, Exception):
                        raise result
                    return result

                self.f = self.fleet(self.net)
                self.reply = answer
                got = self.apply()
                self.assertNotIn("mounts", got)
                self.assertTrue(any("read" in str(call) for call in warn.call_args_list))

    def test_named_system_disk_is_never_chosen(self):
        long_id = "scsi-" + WD
        reply = self.reply
        def aliases(tgt, script, **kwargs):
            out = reply(tgt, script, **kwargs)
            if cli.DRIVES_MARK in script:
                out += ("bypath pci-42 /dev/sda\nbyid %s /dev/sda\n" % long_id).encode()
            return out
        self.reply = aliases
        for disk in ("/dev/sda", "/dev/disk/by-id/" + WD, "/dev/disk/by-path/pci-42", "/dev/disk/by-id/" + long_id):
            self.net["defaults"]["disk"] = disk
            self.f = self.fleet(self.net)
            self.assertIn("virtio-pci", self.apply()["mounts"][0])

    def test_only_the_system_disk_is_normal(self):
        import json
        from test_datadisk import LSBLK
        system = LSBLK["blockdevices"][0]
        for disk, row in ((system["path"], system), ("auto", dict(system, pttype="gpt"))):
            with self.subTest(disk=disk), mock.patch.object(util, "warn") as warn:
                self.net["defaults"]["disk"] = disk
                self.f = self.fleet(self.net)
                inventory = json.dumps({"blockdevices": [row]})
                self.reply = mock.Mock(return_value=(cli.DRIVES_MARK + "\n" + inventory).encode())
                self.assertNotIn("mounts", self.apply())
                self.assertEqual(self.reply.call_count, 1)
                warn.assert_not_called()

    def test_next_uses_the_new_host_key_for_the_probe(self):
        with mock.patch.object(cli.adoptmod, "forget_host_key", side_effect=lambda *a: self.assertFalse(self.asked)) as forget:
            self.assertIn("mounts", self.apply("--new-host-key"))
            forget.assert_called_once_with("core@pear")

    def test_local_apply_sends_the_edit_to_the_control_node(self):
        from kiwiserver import controlsync
        test_kiwiserver.write(os.path.join(self.f.dir, controlsync.REMOTE), '{"url":"https://control.x"}')
        sent = []

        def push(folder, name):
            sent.append(yaml.safe_load(util.read_text(os.path.join(folder, name)))["hosts"]["pear"])

        with mock.patch.object(controlsync, "push_api", push), mock.patch.object(cli.adoptmod, "forget_host_key"), \
                mock.patch.dict(os.environ, KIWI_CONTROL_HOST="", KIWI_NO_FORWARD=""):
            for probe in (b"0 -\nuniform\n", b"2 -\n"):
                with self.subTest(probe=probe):
                    self.probe = probe
                    self.f = self.fleet(self.net)
                    sent.clear()
                    got = self.apply("--new-host-key")
                    self.assertNotIn("auto_data_disk", got)
                    self.assertEqual(sent, [got])
                    self.apply()
                    self.assertEqual(sent, [got])
            for flag in ("KIWI_CONTROL_HOST", "KIWI_NO_FORWARD"):
                with mock.patch.dict(os.environ, {flag: "1"}):
                    self.f = self.fleet(self.net)
                    sent.clear()
                    self.apply()
                    self.assertFalse(sent)

    def test_before_the_first_ssh_connection_the_choice_stays_pending(self):
        with mock.patch.object(remote, "reach", return_value="core@pear"), \
                mock.patch.object(remote, "run", side_effect=remote.Unreachable("offline")), \
                mock.patch.object(cli.Renderer, "script") as rendered:
            rc, _, err = self.run_cli("apply", self.f.path, "pear", "--ssh", "core@pear")
            self.assertNotEqual(rc, 0)
            self.assertIn("offline", err)
            rendered.assert_not_called()
        self.assertIn("mounts", self.apply())

    def test_one_deadline_for_inventory_and_all_samples(self):
        with mock.patch.object(cli, "time", wraps=cli.time) as clock, mock.patch.object(util, "warn") as warn:
            clock.monotonic.side_effect = [0, 24, 31]
            self.probe = b"1 -\n"
            self.assertNotIn("mounts", self.apply())
            self.assertEqual(len(self.asked), 2)
            self.assertEqual(self.asked[-1][2]["timeout"], 6)
            self.assertIn("timeout -s KILL 6 ", self.asked[-1][1])
            self.assertIn("time", str(warn.call_args))

    def test_apps_started_writing_during_the_sample(self):
        self.probe = b"0 -\nuniform\nkiwi-occupied\n"
        self.assertNotIn("mounts", self.apply())
        self.assertIn("stack.env", self.asked[1][1])
        self.assertEqual(len(self.asked), 2)

    def test_a_holder_on_the_largest_disk_does_not_hide_the_next(self):
        reply = self.reply
        def answer(tgt, script, **kwargs):
            if WD in script:
                raise util.KiwiError("busy")
            return reply(tgt, script, **kwargs)
        self.reply = answer
        self.assertIn("by-path", self.apply()["mounts"][0])

    def test_only_internal_unused_disks(self):
        import json
        bad = [dict(tran="usb"), dict(rm=True), dict(tran="mmc"), dict(name="mmcblk0"), dict(pttype="gpt"),
               dict(model="SD Card Reader"), dict(vendor="CardReader"), dict(mountpoints=["/srv"]),
               dict(ptuuid="abc"), dict(fstype="xfs"), dict(ro=True), dict(mountpoints=["/"]),
               dict(children=[{"type": "lvm"}]), dict(children=[{"type": "part", "mountpoints": ["/boot"]}])]
        rows = [dict(dict(name="sd%d" % i, type="disk", size=10**10, rm=False), **x) for i, x in enumerate(bad)]
        whole = json.dumps({"blockdevices": rows}) + "\n" + "".join("byid disk-%d /dev/%s\n" % (i, d["name"]) for i, d in enumerate(rows))
        self.reply = mock.Mock(return_value=(cli.DRIVES_MARK + "\n" + whole).encode())
        self.assertNotIn("mounts", self.apply())
        self.assertEqual(self.reply.call_count, 1)

    def test_inventory_reads_only_requested_columns(self):
        from kiwiserver import facts
        columns = facts.DRIVES_LSBLK.split("-o ")[1].lower().split(",")
        used = set()

        class Row(dict):
            def get(self, key, default=None):
                used.add(key)
                return super().get(key, default)

        row = Row(name="sda", type="disk", size=10**10, rm=False)
        with mock.patch.object(facts.json, "loads", return_value={"blockdevices": [row]}):
            self.assertEqual(facts.disks_of("", internal=True)[0]["is"], "empty")
        self.assertEqual(used.difference(columns, {"children"}), set())

    def test_all_disk_links_count(self):
        reply = self.reply
        for alias in ("byid usb-Generic_External", "byid scsi-Multi_Card_Reader", "bypath pci-42-usb-0:1:1.0-scsi-0:0:0:0",
                      "bypath pci-42-usbv2-0:1:1.0-scsi-0:0:0:0", "bypath pci-42-SD_Reader"):
            with self.subTest(alias=alias):
                def answer(tgt, script, **kwargs):
                    out = reply(tgt, script, **kwargs)
                    if cli.DRIVES_MARK in script:
                        out += ("byid wwn-1 /dev/sda\nbypath pci-42 /dev/sda\n%s /dev/sda\n" % alias).encode()
                    return out
                self.reply = answer
                self.f = self.fleet(self.net)
                self.assertIn("virtio-pci", self.apply()["mounts"][0])

    def test_once_even_when_no_disk_and_in_the_same_write(self):
        for result in (b"0 -\nuniform\n", b"2 -\n"):
            self.f = self.fleet(self.net)
            self.probe = result
            with mock.patch.object(util, "write_text", wraps=util.write_text) as write:
                got = self.apply()
                self.assertNotIn("auto_data_disk", got)
                saved = [yaml.safe_load(c.args[1])["hosts"]["pear"] for c in write.call_args_list if c.args[0] == self.f.path]
                self.assertEqual(saved, [got])
            self.asked.clear()
            self.assertEqual(self.apply(), got)
            self.assertFalse(self.asked)

    def test_no_run_off_and_older_files_do_not_ask(self):
        self.assertEqual(self.apply("--no-run"), self.host)
        for flag in (False, None):
            self.host["auto_data_disk"] = flag
            if flag is None:
                del self.host["auto_data_disk"]
            self.f = self.fleet(self.net)
            self.assertEqual(self.apply(), self.host)
        self.assertFalse(self.asked)

    def test_ram_master_ignores_an_old_switch(self):
        self.net["hosts"]["pear"] = dict(role="master", target="coreos-ram", master=self.master(), auto_data_disk=True)
        self.f = self.fleet(self.net)
        self.assertNotIn("mounts", self.apply())
        self.assertFalse(self.asked)

    def test_ram_master_report_starts_no_check(self):
        import time
        from kiwiserver import control
        self.net["hosts"]["pear"] = dict(role="master", target="coreos-ram", master=self.master(), auto_data_disk=True)
        self.f = self.fleet(self.net)
        c = control.Control(self.f.path, kiwi_cmd=["kiwi-server"], run_dir=os.path.join(self.tmp, "run"))
        now = int(time.time())
        c._media_keep({"media": dict(host="pear", made=now)}, {})
        with mock.patch.object(c, "status", return_value={}), mock.patch.object(c, "_back") as back, \
                mock.patch("threading.Thread.start", lambda thread: thread.run()):
            c._take_report("pear", now, now, "boot", b"applied=2026-12-25\n")
        back.assert_called_once_with("pear", False)

    def test_bad_history_cannot_turn_an_existing_machine_into_a_new_one(self):
        util.write_text(cli._state_path(self.f), "{")
        with mock.patch.object(remote, "run") as run:
            rc, _, err = self.run_cli("apply", self.f.path, "pear", "--ssh", "core@pear")
            run.assert_not_called()
            self.assertNotEqual(rc, 0)
            self.assertIn("state", err)
            self.assertIn("auto_data_disk", util.read_text(self.f.path))

    def test_downloader_settings_must_be_a_mapping(self):
        for value in ("bad", ["downloads"], True, False, []):
            with self.subTest(value=value), mock.patch.object(remote, "run") as run:
                self.node["downloader"] = value
                self.f = self.fleet(self.net)
                before = util.read_text(self.f.path)
                rc, _, err = self.run_cli("apply", self.f.path, "pear", "--ssh", "core@pear")
                self.assertNotEqual(rc, 0)
                self.assertIn("pear: node.downloader must be a mapping", err)
                self.assertNotIn("Traceback", err)
                run.assert_not_called()
                self.assertEqual(util.read_text(self.f.path), before)

    def test_an_empty_downloader_block_gets_its_folder(self):
        self.node["downloader"] = None
        self.f = self.fleet(self.net)
        self.assertEqual(self.apply()["node"]["downloader"], {"download_dir": "/mnt/data/downloads"})

    def test_protected_machines_never_get_a_disk(self):
        cases = [{"applied": {"pear": 1}}, {"adopted": {"pear": 1}}, {"lost": {"pear": 1}},
                 {"backed_up": {"pear": 1}}, {"moved": {"cloud": {"2": {"from": "other", "to": "pear"}}}}]
        for state in cases:
            with self.subTest(state=state), mock.patch.object(cli, "fleet_state", return_value=state):
                self.f = self.fleet(self.net)
                got = self.apply()
                self.assertNotIn("mounts", got)
                self.assertEqual(got["node"], self.node)
        for block, mounts in ((self.host, []), (self.host, ["LABEL=photos /mnt/photos"]), (self.net["defaults"], ["LABEL=x /mnt/x"]),
                              (self.net["defaults"], [])):
            self.host.pop("mounts", None)
            block["mounts"] = mounts
            self.f = self.fleet(self.net)
            got = self.apply()
            self.assertEqual(got.get("mounts"), self.host.get("mounts"))
            self.assertEqual(got["node"], self.node)
        self.assertFalse(self.asked)

    def test_a_manual_edit_during_the_look_wins(self):
        def answer(tgt, script, **kwargs):
            if cli.DRIVES_MARK in script:
                return ANSWER
            self.host["mounts"] = ["LABEL=mine /mnt/mine"]
            self.fleet(self.net)
            return self.probe
        self.reply = answer
        self.assertEqual(self.apply()["mounts"], ["LABEL=mine /mnt/mine"])
        self.assertEqual(self.rendered.cfg["mounts"], ["LABEL=mine /mnt/mine"])

    def test_network_backup_cannot_restore_an_unused_switch(self):
        from kiwiserver import backup
        for files in (backup._fleet_files, backup._copy_files):
            saved = next(data for name, data, _, _ in backup._read(self.f, files)[0] if name == "fleet.yaml")
            self.assertNotIn("auto_data_disk", yaml.safe_load(saved)["hosts"]["pear"])
        self.assertIn("auto_data_disk", util.read_text(self.f.path))

    def test_files_in_either_app_folder_stop_the_look(self):
        import subprocess
        stack = os.path.join(self.tmp, "apps and files")
        downloads = os.path.join(self.tmp, "downloads")
        self.node.update(docker_dir=stack)
        self.node["downloader"]["download_dir"] = downloads
        os.makedirs(stack)
        os.makedirs(downloads)
        for folder in (stack, downloads):
            with self.subTest(folder=folder), open(os.path.join(folder, ".data"), "w"):
                self.f = self.fleet(self.net)
                guard = datadisk.app_check(self.f.hosts["pear"])
                self.assertEqual(subprocess.check_output(["sh", "-c", guard + "exit 5"]), b"kiwi-occupied\n")
            os.unlink(os.path.join(folder, ".data"))

    def test_first_media_report_uses_the_same_apply_once(self):
        import time
        from kiwiserver import control, machineagent
        c = control.Control(self.f.path, kiwi_cmd=["kiwi-server"], run_dir=os.path.join(self.tmp, "run"))
        boot, now = "01234567-0102-0304-0506-0123456789ab", int(time.time())
        key = machineagent.key(self.f, self.f.hosts["pear"])
        c._media_keep({"media": dict(host="pear", made=now)}, {})
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "refresh_status"), \
                mock.patch.object(c, "start") as start, mock.patch.object(c, "status", return_value={}), \
                mock.patch("threading.Thread.start", lambda thread: thread.run()):
            old_boot = "01234567-0102-0304-0506-0123456789aa"
            body, when = b"kiwi-last reboot\n", str(now - 1)
            sig = machineagent.signature(key, "pear", when, old_boot, body)
            self.assertIsNone(c.report("pear", when, old_boot, sig, body))
            self.assertIn("pear", c._media_open)
            start.assert_not_called()
            for i in range(3):
                if i == 2:
                    cli.change_state(self.f, lambda state: state.update(rendered={"pear": "earlier role"}))
                    c._media_keep({"later": dict(host="pear", made=now + 1)}, {})
                body, when = b"applied=2026-12-25\n", str(now + i)
                sig = machineagent.signature(key, "pear", when, boot, body)
                self.assertIsNone(c.report("pear", when, boot, sig, body))
                self.assertNotIn("pear", c._media_open)
        start.assert_called_once()
        (action, hosts), options = start.call_args
        self.assertEqual((action, hosts, options["user"]), ("apply", ["pear"], "control"))
        cmd = c.argv(action, hosts, why=options["why"])
        self.assertEqual(cmd[1:4], ["apply", self.f.path, "pear"])
        # The status check has now seen the role installed from media.
        cli.record_applied(self.f, "pear", only_new=True)
        with mock.patch.object(remote, "run") as run, mock.patch.dict(os.environ, KIWI_CONTROL_JOB=""):
            self.run_cli(*cmd[1:])
            run.assert_not_called()
        self.enterContext(mock.patch.dict(os.environ, KIWI_CONTROL_JOB="1"))
        self.assertIn("mounts", self.apply(*cmd[4:]))
        self.f = self.fleet(self.net)
        with mock.patch.object(remote, "reach", return_value="core@pear"), mock.patch.object(remote, "run", return_value=b"kiwi-occupied\n"), \
                mock.patch.object(cli.Renderer, "script") as rendered:
            rc, out, err = self.run_cli(*cmd[1:])
            self.assertEqual(rc, 0, err)
            rendered.assert_not_called()
            self.assertIn("app folders", out)
            self.assertNotIn("auto_data_disk", util.read_text(self.f.path))
            self.assertNotIn("mounts", util.read_text(self.f.path))

    def test_a_new_machine_gets_its_role_after_the_look_at_its_disks(self):
        """Its agent fetched the role made without the disk in the minute of its first report: the apps started on the system disk."""
        import time
        from kiwiserver import control, machineagent, pieces
        c = control.Control(self.f.path, kiwi_cmd=["kiwi-server"], run_dir=os.path.join(self.tmp, "run"))
        boot, now, jobs, tries = "01234567-0102-0304-0506-0123456789ab", int(time.time()), {}, iter(range(99))
        key = machineagent.key(self.f, self.f.hosts["pear"])
        sums = {"plain": "a" * 64, "secret": "b" * 64}

        def first():
            n = next(tries)
            c._media_keep({"media%d" % n: dict(host="pear", made=now + n)}, {})
            body, when = b"applied=2026-12-25\n", str(now + n)
            self.assertIsNone(c.report("pear", when, boot, machineagent.signature(key, "pear", when, boot, body), body))
            return c.want("pear")
        begun = []
        cli.record_applied(self.f, "pear", only_new=True)       # (a status check found it on SSH two seconds before its first report)
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(c, "publish"), mock.patch.object(c, "status", return_value={}), \
                mock.patch.object(pieces, "read_sums", return_value=sums), mock.patch.object(c, "_older_than_its_task", return_value=False), \
                mock.patch.object(c, "job", jobs.get), mock.patch.object(c, "refresh_status"), mock.patch.object(c, "start") as start, \
                mock.patch("threading.Thread.start", lambda thread: begun.append(thread)):
            start.return_value = "one"
            self.assertIsNone(first())          # (the answer to the report itself: its job has not begun yet)
            for state in ("waiting", "running"):
                jobs["one"] = {"state": state}
                for thread in begun:
                    thread.run()
                begun.clear()
                self.assertIsNone(c.want("pear"))
            for state in ("ok", "failed"):      # (failed: no login over SSH, its agent still brings the role)
                jobs["one"] = {"state": state}
                c._disks_first["pear"] = [time.monotonic() + 900, "one"]
                self.assertTrue(c.want("pear").startswith("want " + sums["plain"]))
                self.assertFalse(c._disks_first)
            start.side_effect = util.KiwiError("full")
            self.assertIsNone(first())
            begun.pop().run()
            self.assertTrue(c.want("pear"))     # (no job: nothing to wait for)
            c._disks_first["pear"] = [time.monotonic() - 1, None]
            self.assertTrue(c.want("pear"))
            cli.change_state(self.f, lambda state: state.update(applied={"pear": now}, rendered={"pear": "its role"}))
            self.assertTrue(first())            # (not new: its role is never held back)

    def test_only_the_files_from_the_media_are_ignored(self):
        import subprocess
        stack = os.path.join(self.tmp, "docker")
        os.makedirs(stack)
        env = os.path.join(self.tmp, "stack.env")
        util.write_text(env, 'STACK_DIR=%s\nSTACK_FILES="docker-compose.yml"\n' % stack)
        util.write_text(os.path.join(stack, "docker-compose.yml"), "services: {}")
        script = datadisk.NO_APP_DATA.replace("/etc/kiwi-server", self.tmp).replace("/var/lib", self.tmp)
        def empty():
            return subprocess.run(["bash", "-c", script, "bash", stack]).returncode == 0
        self.assertTrue(empty())
        # The runtime can keep a named volume outside the stack.
        volume = os.path.join(self.tmp, "containers/storage/volumes/app/_data")
        os.makedirs(volume)
        with open(os.path.join(volume, "entry"), "w"):
            self.assertFalse(empty())
        os.unlink(os.path.join(volume, "entry"))
        util.write_text(os.path.join(stack, "database"), "a record")
        self.assertFalse(empty())


class Samples(unittest.TestCase):
    def sample(self, size, data=(), fail=""):
        import subprocess
        import tempfile
        with tempfile.NamedTemporaryFile() as disk:
            disk.truncate(size)
            for offset, content in data:
                disk.seek(offset)
                disk.write(content)
            disk.flush()
            script = 'blockdev() { stat -c %s "$2"; }\nwipefs() { :; }\n' + datadisk.LOOK_SH + fail + datadisk.SAMPLE_SH
            return subprocess.run(["bash", "-c", script, "bash", disk.name], capture_output=True, timeout=30, text=True)

    def test_uniform_and_short_reads(self):
        size = 3 * 1048576 + 4096
        for changes in ([], [(0, b"\xff" * size)]):
            r = self.sample(size, changes)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "0 -\nuniform"), r.stderr)
        self.assertNotIn("uniform", self.sample(size, [(0, b"\xff" * 1048576)]).stdout)
        for error in ("return 0", "return 1"):
            r = self.sample(size, fail='dd() { case "$*" in *skip_bytes*) ' + error + ';; *) command $(command -v gnudd || echo dd) "$@";; esac; }\n')
            self.assertNotIn("uniform", r.stdout)
        r = self.sample(3 << 20, fail='dd() { case "$*" in *"skip=1 "*) return 0;; *) command $(command -v gnudd || echo dd) "$@";; esac; }\n')
        self.assertNotIn("uniform", r.stdout)

    def test_edges_and_interior_of_large_disk(self):
        # On a 1 TiB disk this interior sample falls between two of kiwi_look's reads.
        size = 1 << 40
        edge = 64 << 20
        for offset in (edge - 1, size - edge, 511 * (size // 1024) + 65535):
            with self.subTest(offset=offset):
                r = self.sample(size, [(offset, b"x")])
                self.assertEqual(r.stdout.strip(), "0 -", r.stderr)
        r = self.sample(size)
        self.assertEqual(r.stdout.strip(), "0 -\nuniform", r.stderr)

    def test_device_checks_and_deadline(self):
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            image = os.path.join(tmp, "disk")
            with open(image, "wb") as disk:
                disk.truncate(1048576)
            os.makedirs(image + "-sys/holders")
            script = datadisk.sample_script(dict(id=image, path=image, size=1048576), 2)
            def run():
                check = "blockdev() { stat -c %s \"$2\"; }\nwipefs() { :; }\n"
                cmd = script.replace('set -e\n', check + 'set -e\n').replace('/sys/class/block/${real##*/}', image + "-sys")
                return subprocess.run(["sh", "-c", cmd], capture_output=True, timeout=3).stdout
            self.assertIn(b"uniform", run())
            os.mkdir(image + "-sys/holders/dm-1")
            self.assertNotIn(b"uniform", run())


class Adding(test_kiwiserver.Base):
    run_cli = test_kiwiserver.TestManage.run_cli

    def test_switch_requires_a_boolean(self):
        for value in (True, False, "yes", "no", "false", 1, 0, None, [], {}):
            with self.subTest(value=value):
                f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {"auto_data_disk": value}}})
                errors = f.hosts["lime"].validate(self.roles)
                self.assertEqual(errors, [] if isinstance(value, bool) else ["lime: auto_data_disk must be true or false."])

    def test_ram_master_gets_no_switch(self):
        from kiwiserver import setup
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"lime": {"role": "node"}}})
        for name, target in (("gate", "coreos"), ("live", "coreos-ram")):
            setup.add_host(f.path, name, "master", target=target, auto_data_disk=True)
            host = config.Fleet.load(f.path).hosts[name]
            self.assertEqual("auto_data_disk" in host.overrides, name == "gate")

    def test_command_adds_the_switch_only_to_fresh_machines(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()}}})
        for name, args in (("lime", []), ("pear", ["--home"]), ("fig", ["--home", "--no-auto-data-disk"]),
                           ("mango", ["--auto-data-disk"]), ("apple", ["--no-auto-data-disk"])):
            rc, _, err = self.run_cli("add", f.path, "node", name, *args)
            self.assertEqual(rc, 0, err)
            row = config.Fleet.load(f.path).hosts[name]
            self.assertEqual(row.overrides.get("auto_data_disk"), None if name in ("fig", "apple") else True)
            self.assertEqual(row.validate(self.roles), [])
        with mock.patch.object(cli, "cmd_adopt") as adopt:
            rc, _, err = self.run_cli("add", f.path, "node", "date", "--take-over", "root@192.168.1.3", "--gateway", "192.168.1.1")
            self.assertEqual(rc, 0, err)
            adopt.assert_called_once()
        self.assertNotIn("auto_data_disk", config.Fleet.load(f.path).hosts["date"].overrides)

    def test_shared_add_form_and_kiwi_server_command(self):
        from kiwiserver import addflow, ui
        from test_add_steps import FILLED, PRESETS, fields_of
        for kind, way in (("home", "media"), ("board", "image"), ("rented", "elsewhere")):
            w = addflow.way(kind, way, alone=True)
            form = w["form"]
            fields = addflow.fields(form, presets=PRESETS)
            row = fields_of(ui.add_machine_place(kind, w, fields=fields))["auto_data_disk"]
            self.assertEqual((row["title"], row["field"]["kind"], row["field"]["value"]), ("Use empty disk", "switch", True))
            self.assertIn("largest empty internal disk", row["field"]["help"])
            for value in ("yes", None, False, "no", "false"):
                args, _ = addflow.command(form, dict(FILLED, auto_data_disk=value), kind)
                self.assertIs(cli.build_parser().parse_args(args).auto_data_disk, value == "yes")
        for form in ("stick", "debian", "bare", "standby"):
            self.assertNotIn("auto_data_disk", {f["name"] for f in addflow.fields(form)})
