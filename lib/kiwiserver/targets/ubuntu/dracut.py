#!/usr/bin/python3
"""Build on /boot, verify the candidate there and keep the last image that actually booted."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


BOOT = Path("/boot")
STATE = Path("/var/lib/kiwi-server")
CONF = Path("/etc/kiwi-boot")
RELAY = Path("/etc/kiwi-server/boot-relay")
LOCK = "/run/kiwi-dracut.lock"


def required(ssh, relay):
    paths = {"etc/cmdline.d/90-kiwi.conf", "etc/crypttab", "etc/kiwi-boot/id",
             "etc/systemd/system/kiwi-id.service", "etc/systemd/system/initrd.target.wants/kiwi-id.service",
             "usr/bin/clevis-decrypt-tang", "usr/bin/clevis-decrypt-sss",
             "etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf", "etc/kiwi-curl/.curlrc"}
    if ssh:
        paths.update({"usr/sbin/sshd", "etc/kiwi-boot/host", "etc/kiwi-boot/authorized_keys",
                      "etc/kiwi-boot/sshd_config", "usr/bin/kiwi-boot-unlock", "usr/lib/systemd/systemd-reply-password",
                      "etc/systemd/system/kiwi-sshd.service", "etc/systemd/system/initrd.target.wants/kiwi-sshd.service"})
        if relay:
            paths.update({"etc/kiwi-relay/key", "usr/bin/ssh", "etc/kiwi-relay/targets", "etc/kiwi-relay/run",
                          "etc/systemd/system/initrd.target.wants/kiwi-relay.service"})
    return paths


def content(image, name):
    return subprocess.check_output(["lsinitrd", "-f", name, image])


def image_id(image):
    return content(image, "etc/kiwi-boot/id").decode().strip()


def verify(image):
    listing = subprocess.check_output(["lsinitrd", image], text=True)
    words = set(listing.split())
    ssh = (CONF / "authorized_keys").exists()
    relay = ssh and (RELAY / "targets").exists()
    if not required(ssh, relay) <= words or not image_id(image):
        return False
    if any(n.endswith(("/luks.key", "/agent-install.key", "/role.sh")) or
           n.startswith("etc/ssh/ssh_host_") and n.endswith("_key") for n in words):
        return False
    if not ssh and {"usr/sbin/sshd", "etc/kiwi-boot/authorized_keys", "etc/kiwi-boot/host"} & words:
        return False
    if not relay and "etc/kiwi-relay/key" in words:
        return False
    if not {"systemd-cryptsetup", "clevis-luks-askpass.service", "lvm"} <= {os.path.basename(n) for n in words}:
        return False
    crypttab = [line.split() for line in content(image, "etc/crypttab").splitlines()]
    if not any(row[:1] == [b"kiwi-crypt"] and row[2:3] == [b"none"] for row in crypttab):
        return False
    if not any(s in listing for s in ("systemd-networkd", "nm-initrd-generator", "dhclient", "network-legacy")):
        return False
    copies = {"etc/cmdline.d/90-kiwi.conf": CONF / "cmdline",
              "etc/systemd/system/kiwi-id.service": CONF / "kiwi-id.service"}
    if ssh:
        copies["usr/bin/kiwi-boot-unlock"] = CONF / "unlock"
        copies["etc/systemd/system/kiwi-sshd.service"] = CONF / "kiwi-sshd.service"
        copies.update(("etc/kiwi-boot/" + f, CONF / f) for f in ("host", "authorized_keys", "sshd_config"))
    if relay:
        copies["etc/systemd/system/kiwi-relay.service"] = CONF / "kiwi-relay.service"
        copies.update(("etc/kiwi-relay/" + f, RELAY / f) for f in ("key", "targets", "run"))
    return all(content(image, name) == path.read_bytes() for name, path in copies.items())


def publish(src, dest):
    os.chmod(src, 0o600)
    with src.open("rb") as f:
        os.fsync(f.fileno())
    os.replace(src, dest)
    fd = os.open(dest.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(image, *, proven=False):
    folder = BOOT / "kiwi-previous"
    folder.mkdir(mode=0o700, exist_ok=True)
    backup = folder / image.name
    if image.is_file() and (proven or not backup.exists()):
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            path = Path(temp, "saved")
            shutil.copyfile(image, path)
            publish(path, backup)


def prove(kernel, running):
    image = BOOT / ("initrd.img-" + kernel)
    if running and image_id(image) == running and verify(image):
        save(image, proven=True)


def rebuild(kernel):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_~-]*", kernel):
        raise ValueError("Invalid kernel name.")
    live = BOOT / ("initrd.img-" + kernel)
    with tempfile.TemporaryDirectory(dir=BOOT, prefix=".kiwi-") as work:
        candidate = Path(work, "initrd")
        subprocess.run(["dracut", "-f", "--kver", kernel, str(candidate)], check=True)
        if not verify(candidate):
            raise ValueError("The boot image failed inspection.")
        save(live)
        publish(candidate, live)


def fingerprint():
    digest = hashlib.sha256()
    for path in [*sorted(CONF.glob("*")), *sorted(RELAY.glob("**/*")), Path("/etc/crypttab"),
                 Path("/usr/lib/dracut/modules.d/95kiwi/module-setup.sh"), Path("/etc/dracut.conf.d/90-kiwi.conf")]:
        if path.is_file() and path.name not in ("host", "key"):
            digest.update(os.fsencode(path) + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def build(kernel, force):
    live = BOOT / ("initrd.img-" + kernel)
    stamp = STATE / ("dracut-" + kernel)
    digest = fingerprint()
    if not force and stamp.is_file() and live.exists():
        try:
            if stamp.read_text() == digest + " " + image_id(live) and verify(live):
                return "ok"
        except subprocess.CalledProcessError:
            pass  # The distribution can have rebuilt the image without Kiwi's ID.
    rebuild(kernel)
    stamp.write_text(digest + " " + image_id(live))
    return "made"


def main(args):
    os.umask(0o077)
    if args[0] == "prove":
        prove(os.uname().release, Path("/run/kiwi-boot-id").read_text().strip())
        return
    cmdline = subprocess.check_output(["/usr/local/sbin/kiwi-netplan", "boot"])
    (CONF / "cmdline").write_bytes(cmdline)
    kernels = [p.name[8:] for p in BOOT.glob("vmlinuz-*")] if args[0] == "all" else args
    if not kernels:
        raise SystemExit("No installed kernel was found.")
    failed = False
    for kernel in kernels:
        try:
            if not Path("/lib/modules", kernel).is_dir():
                raise ValueError("The kernel modules are missing.")
            state = build(kernel, args[0] != "all")
            print("image", kernel, state)
        except (OSError, ValueError, subprocess.CalledProcessError) as e:
            print("image", kernel, "failed 0 - unmarked")
            print("Kiwi could not verify the new boot image for %s. %s" % (kernel, e), file=sys.stderr)
            failed = True
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1] == "--locked":
        main(sys.argv[2:])
    else:
        with open(LOCK, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            main(sys.argv[1:])
