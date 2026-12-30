"""Runs in the live installer before Subiquity reads /autoinstall.yaml again."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import yaml


MEDIA = Path("/cdrom/kiwi-server")


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def devices():
    run("udevadm", "settle", "--timeout=30")
    return json.loads(run("lsblk", "--json", "--tree", "--paths", "--output",
                          "NAME,TYPE,TRAN,RM,RO,MOUNTPOINTS,FSTYPE,LABEL,SERIAL,WWN,MAJ:MIN"))["blockdevices"]


def tree(d):
    yield d
    for child in d.get("children", []):
        yield from tree(child)


def select(disks, requested, data):
    if requested != "auto":
        requested = os.path.realpath(requested, strict=True)
    found = []
    for d in disks:
        path = d["name"]
        if d["type"] != "disk" or path in data or requested not in ("auto", path):
            continue
        if d["ro"] or d["rm"] or d["tran"] == "usb" or "/usb" in os.path.realpath("/sys/class/block/" + Path(path).name):
            continue
        if any(any(p["mountpoints"]) or p["fstype"] == "iso9660" for p in tree(d)):
            continue
        found.append(d)
    if len(found) != 1 or not re.fullmatch(r"/dev/[a-zA-Z0-9._-]+", found[0]["name"]):
        raise SystemExit("Kiwi needs exactly one eligible install disk. Nothing was erased.")
    if any(p["type"] not in ("disk", "part") for p in tree(found[0])):
        raise SystemExit("The install disk is in use. Nothing was erased.")
    return found[0]["name"]


def check_marker(device, media_id):
    with tempfile.TemporaryDirectory() as mount:
        run("mount", "-t", "ext4", "-o", "ro,noload,nosuid,nodev,noexec", device, mount)
        try:
            path = Path(mount, "kiwi-installed")
            try:
                mode = path.lstat().st_mode
            except FileNotFoundError:
                return
            if not stat.S_ISREG(mode):
                raise SystemExit("Kiwi cannot read the install marker.")
            with path.open() as stream:
                fields = stream.read(1024).split()
            if len(fields) != 3:
                raise SystemExit("Kiwi cannot read the install marker.")
            if fields[1] == media_id:
                print("This ISO already installed this machine. Remove it and boot from disk.", flush=True)
                run("poweroff")
                raise SystemExit("Kiwi refused to reinstall.")
        finally:
            run("umount", mount)


def resolve(a, disk, interface, efi):
    actions = a["storage"]["config"]
    drive, firmware = actions[:2]
    drive["path"] = disk
    drive["match"] = {"path": disk}
    if not efi:
        drive["grub_device"] = True
        firmware.update(flag="bios_grub", grub_device=False, size="1M")
        actions[:] = [x for x in actions if x["id"] not in ("efi-fs", "efi-mount")]
    interfaces = a["network"]["ethernets"]
    if "kiwi-auto" in interfaces:
        interfaces[interface] = interfaces.pop("kiwi-auto")


def main():
    os.umask(0o077)
    media_id = (MEDIA / "media-id").read_text().strip()
    if not re.fullmatch(r"[a-f0-9]{16}", media_id):
        raise SystemExit("The install media have no ID.")
    # Use only the checksummed answers. Never let a failed guard turn into a guided install.
    a = yaml.safe_load(Path("/cdrom/autoinstall.yaml").read_text())["autoinstall"]
    request = (MEDIA / "disk").read_text().removesuffix("\n")
    data = run("sh", MEDIA / "data-disks.sh").split()
    disks = devices()
    for d in disks:
        if d["type"] == "disk":
            for p in tree(d):
                if p["fstype"] == "ext4" or p["label"] == "kiwi-boot":
                    check_marker(p["name"], media_id)
    known = {d["name"] for d in disks if d["type"] == "disk"}
    if set(data) - known:
        raise SystemExit("Kiwi could not identify the data disks.")
    disk = select(disks, request, data)
    if not Path(disk).is_block_device():
        raise SystemExit("The install disk is missing.")
    names = [p.name for p in Path("/sys/class/net").iterdir() if (p / "device").exists()]
    iface, = a["network"]["ethernets"]
    if iface == "kiwi-auto":
        if len(names) != 1:
            raise SystemExit("Set network.interface to the name of one network card.")
        iface, = names
    if iface not in names:
        raise SystemExit("The chosen network card is missing.")
    resolve(a, disk, iface, Path("/sys/firmware/efi").is_dir())
    # A hot-plugged replacement can have the same /dev name as the disk we checked.
    def identity(snapshot):
        device = next(d for d in snapshot if d["name"] == disk)
        return device["serial"], device.get("wwn"), device.get("maj:min")

    current = devices()
    if select(current, request, data) != disk or identity(current) != identity(disks):
        raise SystemExit("The install disk changed.")
    Path("/run/kiwi-netplan.yaml").write_text(yaml.safe_dump(a["network"], sort_keys=False))
    path = Path("/autoinstall.yaml.new")
    path.write_text(yaml.safe_dump(a, sort_keys=False))
    path.replace(path.with_name("autoinstall.yaml"))


if __name__ == "__main__":
    main()
