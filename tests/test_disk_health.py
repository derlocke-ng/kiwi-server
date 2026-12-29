"""Disk health, from the machine's read-only report to Disks and Overview."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lib"))
from kiwiserver import facts, health, ui  # noqa: E402


# Public smartctl reports, kept as JSON without serial numbers, unrelated sections and attribute flags.
# SSD https://github.com/smartmontools/smartmontools/issues/468
# HDD https://github.com/prometheus-community/smartctl_exporter/issues/298
# NVMe https://github.com/smartmontools/smartmontools/issues/233
# USB https://github.com/AnalogJ/scrutiny/issues/775
def sample(name):
    return json.loads((HERE / "smartctl" / (name + ".json")).read_text())


def report(**drives):
    block = [{"name": name, "type": "disk", "size": 500000000000} for name in drives]
    lines = ["applied=yes", "blockdevs=" + json.dumps({"blockdevices": block})]
    for name, value in drives.items():
        if value is not None:
            lines.append("disk_health=%s %s" % (name, value if isinstance(value, str) else json.dumps(value)))
    return facts.parse("\n".join(lines))


def line(value):
    return ui.disks_group(report(sda=value)["drives"])["rows"][0]["sub"]


class DiskHealth(unittest.TestCase):
    def test_the_public_reports(self):
        self.assertIn("Health OK · 0 % worn · 40 °C", line(sample("ssd")))
        self.assertEqual(line(sample("hdd")), "sda · 500 GB · Health OK · 30 °C")    # exit 4, with a verdict
        self.assertIn("Health OK · 2 % worn · 45 °C", line(sample("nvme")))
        self.assertEqual(line(sample("usb")), line(None))

    def test_no_answer_is_no_verdict(self):
        for value in ("{", "[]", "null", {}, {"temperature": {"current": 42}}, {"smart_status": {"passed": "false"}},
                      {"smartctl": {"exit_status": 2}}, {"critical_warning": None}, {"ata_smart_attributes": {"table": [None]}},
                      {"nvme_smart_health_information_log": []}, "mmc 0x00 0xff|0x00"):
            self.assertEqual(line(value), "sda · 500 GB", value)
        g = ui.disks_group(report(sda=None)["drives"])
        for package in ("smartmontools", "nvme-cli"):
            self.assertIn(package, g["info"])

    def test_sectors_and_the_disks_own_verdict(self):
        for number, words in ((5, "2 reallocated sectors"), (197, "2 pending sectors"), (198, "2 uncorrectable sectors")):
            hdd = sample("hdd")
            next(a for a in hdd["ata_smart_attributes"]["table"] if a["id"] == number)["raw"]["value"] = 2
            self.assertIn(words, line(hdd))
            self.assertEqual("Replace it" in line(hdd), number != 5)
        self.assertIn("Replace it · Health check failed", line({"smart_status": {"passed": False}}))
        self.assertIn("Replace it · Health check failed", line({"smartctl": {"exit_status": 8}}))

    def test_ata_wear_has_a_direction_and_is_not_the_raw_erase_count(self):
        for name in ("Wear_Leveling_Count", "SSD_Life_Left", "Media_Wearout_Indicator", "Percent_Lifetime_Remain"):
            ssd = sample("ssd")
            a = ssd["ata_smart_attributes"]["table"][1]
            a.update(name=name, value=11, raw={"value": 721})
            self.assertIn("Health OK · 89 % worn", line(ssd))
            a["value"] = 10
            self.assertIn("Wears out · 90 % worn", line(ssd))
        a.update(name="Percent_Rated_Life_Used", raw={"value": 95})
        self.assertIn("Wears out · 95 % worn", line(ssd))
        a.update(name="Unknown_Attribute")
        self.assertNotIn("worn", line(ssd))
        # smartmontools.org's smartctl -H -A example has a levelling count at 100 and only 67% life left.
        ssd["ata_smart_attributes"]["table"] = [{"id": 169, "name": "Remaining_Lifetime_Perc", "value": 67},
                                                {"id": 177, "name": "Wear_Leveling_Count", "value": 100, "raw": {"value": 407}}]
        self.assertIn("33 % worn", line(ssd))

    def test_nvme_both_spellings_and_temperatures(self):
        log = {"critical_warning": 0, "percent_used": 12, "temperature": 307, "avail_spare": 10, "spare_thresh": 10}
        self.assertIn("Health OK · 12 % worn · 34 °C", line(log))
        self.assertIn("Wears out · 101 % worn", line(dict(log, percent_used=101)))
        self.assertIn("Replace it · Low spare space", line(dict(log, avail_spare=9)))
        self.assertIn("Replace it · Critical warning", line(dict(log, critical_warning=4)))
        nvme = sample("nvme")
        inner = nvme["nvme_smart_health_information_log"]
        inner.update(percentage_used=90, available_spare=9)
        self.assertIn("Replace it · Low spare space", line(nvme))
        inner.update(available_spare=10, critical_warning=1)
        self.assertIn("Replace it · Critical warning", line(nvme))

    def test_emmc_uses_the_more_worn_half_and_the_start_of_its_range(self):
        self.assertIn("Health OK · 80–90 % worn", line("mmc 0x09 0x02|0x01"))
        self.assertIn("Wears out · Few spare blocks", line("mmc |0x02"))
        self.assertIn("Wears out · 90–100 % worn", line("mmc 0x00 0x0a|0x01"))
        self.assertIn("Wears out · Over 100 % worn", line("mmc 0x0b 0x01|"))
        self.assertIn("Replace it · Urgent wear warning", line("mmc 0x01 0x02|0x03"))
        self.assertIn("Replace it", line("mmc |0x03"))

    def test_the_same_rows_and_one_message_per_disk_even_when_the_reason_changes(self):
        def machine(warning):
            f = report(nvme0n1=warning, nvme1n1=warning, sda={"percent_used": 90}, sdb=None)
            state, problems, _ = facts.assess(f)
            self.assertEqual((state, [p["level"] for p in problems]), ("warn", ["warn", "warn"]))
            return ui.machine("lime", {"phase": "applied"}, dict(ok=True, facts=f, state=state, problems=problems))
        m = machine({"critical_warning": 1})
        rows = next(g for g in ui.machine_overview(m) if g.get("title") == "Disks")["rows"]
        place = ui.machine_place({"machines": [m]}, "lime")
        page = ui.for_side(place["parts"], ("page", "controller"))
        self.assertEqual(next(g for g in page if g.get("title") == "Disks")["rows"], rows)
        self.assertEqual(["Replace it" in r["sub"] for r in rows], [True, True, False, False])
        self.assertIn("Wears out", rows[2]["sub"])
        problems = ui.home_json({"machines": [m]})["problems"]
        for n, p in enumerate(problems):
            self.assertIn("nvme%dn1" % n, p["text"])
            self.assertIn("Replace it", p["text"])
        state = {}
        self.assertEqual(health.update(state, [m], [], [], 1000), [])
        self.assertEqual([e["kind"] for e in health.update(state, [m], [], [], 1600)], ["wrong", "wrong"])
        again = machine({"avail_spare": 1, "spare_thresh": 5})
        self.assertEqual(health.update(state, [again], [], [], 1600 + 86400), [])
        self.assertEqual([e["kind"] for e in health.update(state, [dict(m, problems=[])], [], [], 90000)], ["fine", "fine"])


class MachineReport(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # No tool from the real machine may be asked for a disk.
        for tool in ("awk", "cat", "find", "flock", "head", "mkdir", "mv", "sed", "sh", "sha256sum", "sleep", "timeout", "touch", "tr"):
            (self.tmp / tool).symlink_to(shutil.which(tool))
        self.tool("lsblk", 'cat disks')
        self.disks = self.tmp / "disks"
        self.calls = self.tmp / "calls"
        self.calls.touch()
        self.disks.write_text("sda disk  A\nsda1 part  A\nnvme0n1 disk  N\nloop0 loop\nmmcblk0 disk  M\nmmcblk0boot0 disk\n")

    def tool(self, name, script):
        p = self.tmp / name
        p.write_text("#!/bin/sh\n" + script + "\n")
        p.chmod(0o755)

    def probe(self, shell="/bin/sh", together=False):
        probe = facts.diskhealth.PROBE
        self.assertIn(probe, facts.SCRIPT)
        if together:
            probe = "(" + probe + ") &\n" + probe + "\nwait"
        script = 'kv() { printf "%s=%s\\n" "$1" "$2"; }\n' + probe.replace("/var/lib/kiwi-server", str(self.tmp)).replace("/sys/block", str(self.tmp))
        return subprocess.run([shell, "-c", script], cwd=self.tmp, env={"PATH": str(self.tmp)}, timeout=7,
                              capture_output=True, text=True, check=True).stdout

    def test_only_reads_whole_disks_and_keeps_each_answer_for_a_day(self):
        self.assertEqual(self.probe(), "")
        self.tool("smartctl", 'echo "$*" >> calls\ncat ' + str(HERE / "smartctl/hdd.json") + '\nexit 4')
        self.tool("nvme", """echo "$*" >> calls
echo '{"critical_warning":0,"percent_used":12,"temperature":307}'""")
        dev = self.tmp / "mmcblk0/device"
        dev.mkdir(parents=True)
        (dev / "life_time").write_text("0x01 0x0a\n")
        (dev / "pre_eol_info").write_text("0x01\n")
        first = self.probe()
        self.assertCountEqual(self.calls.read_text().splitlines(), ["-j -n standby,2,2 -d sat -H -A /dev/sda",
                                                                  "smart-log -o json /dev/nvme0n1"])
        names = ("sda", "nvme0n1", "mmcblk0")
        devices = [{"name": n, "type": "disk"} for n in names]
        f = facts.parse("blockdevs=" + json.dumps({"blockdevices": devices}) + "\n" + first)
        self.assertEqual([ui.disk_health(d["health"]) for d in f["drives"]],
                         ["Health OK · 30 °C", "Health OK · 12 % worn · 34 °C", "Wears out · 90–100 % worn"])
        (dev / "pre_eol_info").write_text("0x03\n")
        self.assertEqual(self.probe("/bin/bash"), first)
        self.disks.write_text("sdb disk  A\nsda disk  NEW\n")
        self.assertIn("disk_health=sdb ", self.probe())     # the disk kept its answer after a rename
        self.assertEqual(len(self.calls.read_text().splitlines()), 3)
        yesterday = time.time() - 86500
        for path in self.tmp.glob("disk-health/*"):
            os.utime(path, (yesterday, yesterday))
        self.probe()
        self.assertEqual(len(self.calls.read_text().splitlines()), 5)

    def test_agent_and_ssh_ask_together(self):
        self.disks.write_text("sda disk A\n")
        self.tool("smartctl", """echo "$*" >> calls
sleep 0.2
echo '{"smart_status":{"passed":true}}'""")
        self.assertIn("disk_health=sda ", self.probe(together=True))
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)

    def test_a_large_answer_cannot_swallow_the_next_fact(self):
        self.disks.write_text("".join("sd%s disk %s\n" % (x, x) for x in "abcdef"))
        (self.tmp / "large").write_text(json.dumps({"extra": "x" * 30000, "smart_status": {"passed": True}}))
        self.tool("smartctl", "cat large")
        said = self.probe()
        self.assertLessEqual(len(said), 131072)
        self.assertEqual(facts.parse(said + "applied=yes\n")["applied"], "yes")

    def test_standby_failure_and_a_hang_are_also_only_asked_once(self):
        self.disks.write_text("sda disk A\nsdb disk B\nnvme0n1 disk N\n")
        self.tool("smartctl", """echo "$*" >> calls
case "$*" in
    */sda) echo '{"smartctl":{"exit_status":2},"power_mode":{"string":"STANDBY"}}'; exit 2 ;;
    */sdb) trap '' TERM; sleep 40 ;;
    */nvme0n1) echo '{"smart_status":{"passed":false}}'; exit 8 ;;
esac""")
        first = self.probe()
        self.assertEqual(self.probe(), first)
        self.assertEqual(len(self.calls.read_text().splitlines()), 3)
        self.assertIn("-j -n standby,2,2 -d nvme -H -A /dev/nvme0n1", self.calls.read_text())
        self.assertIn('disk_health=nvme0n1 {"smart_status":{"passed":false}}', first)
