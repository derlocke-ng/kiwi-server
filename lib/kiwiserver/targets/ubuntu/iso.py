"""Verify the live-server image and replay its hybrid boot layout with xorriso."""
import os
from pathlib import Path
import re
import shutil
import tempfile

from ... import iso, util
from ...util import KiwiError

BASE = "https://releases.ubuntu.com/26.04/"


def resolve(text):
    matches = re.findall(r"^([0-9a-f]{64}) +\*?(ubuntu-26\.04(?:\.\d+)?-live-server-amd64\.iso)$", text, re.M)
    if len(matches) != 1:
        raise KiwiError("The signed list must contain exactly one Ubuntu Server 26.04 ISO for amd64.")
    sha, name = matches[0]
    return name, sha


def base(tc, cfg, cache):
    url = cfg.get("iso_url")
    if url:
        if not re.fullmatch("[0-9a-fA-F]{64}", str(cfg.get("iso_sha256"))):
            raise KiwiError("Give the verified ISO checksum in ubuntu.iso_sha256.")
        local, sha = iso.manual_image(cfg, "iso")
        if local:
            return local
        if not url.startswith("https://"):
            raise KiwiError("Choose an existing ISO file or its HTTPS URL.")
    os.makedirs(cache, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as work:
        if url:
            name = iso.cache_name(url) + ".iso"
        else:
            trusted = cfg.get("keyring")
            if not trusted or not os.path.isfile(trusted):
                raise KiwiError("Set ubuntu.keyring to a trusted Ubuntu CD keyring or supply an ISO and its verified checksum.")
            ring = os.path.join(work, "cd.gpg")
            shutil.copyfile(trusted, ring)
            sums, sig = (os.path.join(work, n) for n in ("SHA256SUMS", "SHA256SUMS.gpg"))
            for path in (sums, sig):
                if not iso.fetch(tc, path, BASE + os.path.basename(path), saved=os.path.join(cache, "ubuntu-" + os.path.basename(path))):
                    raise KiwiError("Kiwi could not read Ubuntu’s signed checksums.")
            if tc.run(["gpgv", "--keyring", ring, sig, sums], mounts=[work], capture=True, check=False).returncode:
                raise KiwiError("The Ubuntu CD signature did not verify.")
            name, sha = resolve(util.read_text(sums))
            for path in (sums, sig):
                os.replace(path, os.path.join(cache, "ubuntu-" + os.path.basename(path)))
            url = BASE + name
        dest = os.path.join(cache, name)
        os.replace(iso.download_image(tc, work, url, dest, sha), dest)
        return dest


def build(tc, host, o, cache):
    files = Path(o.files)
    sums = files / "SHA256SUMS"
    paths = {p.name: p for p in files.iterdir()}
    if not {"guard.py", "disk", "data-disks.sh", "late.sh", sums.name} <= paths.keys():
        raise KiwiError("The install files changed. Render them again.")
    manifest = sums.read_text().splitlines()
    inputs = {"autoinstall.yaml": Path(o.autoinstall)}
    inputs.update(("kiwi-server/" + name, path) for name, path in paths.items() if path != sums)
    if (any(p.is_symlink() or not p.is_file() for p in [sums, *inputs.values()]) or
            sorted(manifest) != sorted("%s  %s" % (util.sha256_file(p), name) for name, p in inputs.items())):
        raise KiwiError("The install files changed. Render them again.")
    if (files / "disk").read_text() != host.cfg.get("disk") + "\n":
        raise KiwiError("The chosen install disk changed. Render the answers again.")
    stock = base(tc, host.cfg["ubuntu"], cache)
    mid = iso.media_id()
    util.write_text(str(files / "media-id"), mid + "\n", 0o644)
    manifest = [line for line in manifest if not line.endswith("  kiwi-server/media-id")]
    manifest.append(util.sha256_file(files / "media-id") + "  kiwi-server/media-id")
    util.write_text(str(files / "SHA256SUMS"), "\n".join(manifest) + "\n", 0o600)
    with tempfile.TemporaryDirectory(prefix=".work-", dir=o.media) as work:
        grub, sums, tmp = (os.path.join(work, f) for f in ("grub.cfg", "md5sum.txt", "out.iso"))
        info = os.path.join(work, "release")
        iso._extract(tc, stock, "/.disk/info", info)
        if not re.search(r"Ubuntu-Server 26\.04(?:\.\d+)? LTS .*amd64", util.read_text(info)):
            raise KiwiError("Use the Ubuntu Server 26.04 LTS ISO for amd64.")
        iso._extract(tc, stock, "/boot/grub/grub.cfg", grub)
        iso._extract(tc, stock, "/md5sum.txt", sums)
        original = util.read_text(grub)
        if "/casper/vmlinuz" not in original or "/casper/initrd" not in original:
            raise KiwiError("The ISO does not have the expected live-server boot menu.")
        util.write_text(grub, """set default=kiwi-auto
set timeout=1
menuentry 'Kiwi installs Ubuntu Server and erases the selected disk.' --id kiwi-auto {
    linux /casper/vmlinuz autoinstall ---
    initrd /casper/initrd
}
""")
        maps = {"/boot/grub/grub.cfg": grub, "/autoinstall.yaml": o.autoinstall, "/kiwi-server": o.files}
        changed = {"." + k: v for k, v in maps.items() if os.path.isfile(v)}
        changed.update({"./kiwi-server/" + p.name: str(p) for p in files.iterdir()})
        util.write_text(sums, iso.update_md5sums(util.read_text(sums), changed), 0o600)
        maps["/md5sum.txt"] = sums
        argv = ["xorriso", "-indev", stock, "-outdev", tmp, "-boot_image", "any", "replay"]
        for name, path in maps.items():
            argv += ["-map", path, name]
        tc.run(argv + ["-end"], mounts=[util.parent(stock), work, o.dir, o.files])
        os.chmod(tmp, 0o600)
        os.replace(tmp, o.iso)
    util.write_text(o.iso + ".id", mid + "\n", 0o644)
