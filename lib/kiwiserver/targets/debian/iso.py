"""Rebuild Debian netinst with its preseed in the initrd, replaying the stock BIOS and UEFI boot layout."""
import hashlib
import os
import re
import shutil
import tempfile

from ... import util
from ...util import KiwiError
from . import install as debian_target

DEBIAN_BASE = "https://cdimage.debian.org/debian-cd/current/%s/iso-cd/"
INSTALL_DIR = {"amd64": "/install.amd", "arm64": "/install.a64"}   # where each netinst keeps its installer


def _md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def debian_sums(tc, base, cache_dir, release=None, arch=None):
    from ... import iso as shared
    os.makedirs(cache_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache_dir) as work:
        sums, sig = os.path.join(work, "SHA256SUMS"), os.path.join(work, "signature")
        saved = os.path.join(cache_dir, shared.cache_name(base) + ".SHA256SUMS")
        if not shared.fetch(tc, sums, base + "SHA256SUMS", saved=None if release else saved):
            raise KiwiError("Could not fetch %sSHA256SUMS. Try again later" % base)
        if release:
            for root in dict.fromkeys((base.split("/main/installer-")[0], "https://deb.debian.org/debian/dists/%s" % release)):
                if shared.fetch(tc, sig, root + "/InRelease"):
                    text = shared.verify_signature(tc, work, "debian-archive", sig)
                    break
                path = os.path.join(work, "Release")
                if shared.fetch(tc, path, root + "/Release") and shared.fetch(tc, sig, root + "/Release.gpg"):
                    shared.verify_signature(tc, work, "debian-archive", sig, path)
                    text = util.read_text(path)
                    break
            else:
                raise KiwiError("Could not fetch Debian's release signature (InRelease, Release.gpg) for %s. Try again later" % release)
            fields = dict(line.split(": ", 1) for line in text.splitlines() if ": " in line)
            if release.isdecimal():
                matches = release == fields.get("Version", "").split(".")[0]
            else:
                matches = release in (fields.get("Codename"), fields.get("Suite"))
            if not matches:
                raise KiwiError("The mirror's signed release is not Debian %s. Check debian.mirror" % release)
            entry = [util.sha256_file(sums), str(os.path.getsize(sums)), "main/installer-%s/current/images/SHA256SUMS" % arch]
            if not any(line.split() == entry for line in text.splitlines()):
                raise KiwiError("Debian's signed checksum for SHA256SUMS does not match. Try another mirror.")
            return util.read_text(sums)
        if not shared.fetch(tc, sig, base + "SHA256SUMS.sign", saved=saved + ".sign"):
            raise KiwiError("Could not fetch %sSHA256SUMS.sign. Try again later" % base)
        shared.verify_signature(tc, work, "debian-cd", sig, sums)
        text = util.read_text(sums)
        os.replace(sig, saved + ".sign")
        os.replace(sums, saved)
        return text


def resolve_netinst(sha256sums_text, arch="amd64"):
    """(filename, sha256) of the netinst for `arch` listed in a SHA256SUMS file."""
    for line in sha256sums_text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].endswith("-%s-netinst.iso" % arch):
            return parts[1], parts[0]
    raise KiwiError("no *-%s-netinst.iso in SHA256SUMS" % arch)


CURRENT_RELEASES = ("stable", "trixie")   # what debian-cd/current/ holds


def debian_base_iso(tc, cfg, cache_dir):
    from ... import iso as shared
    os.makedirs(cache_dir, exist_ok=True)
    arch = cfg.get("arch") or "amd64"
    base = DEBIAN_BASE % arch
    url = cfg.get("iso_url")
    if url:
        local, sha = shared.manual_image(cfg, "iso")
        if local:
            return local
        name = shared.cache_name(url) + ".iso"
    elif str(cfg.get("release") or "stable") not in CURRENT_RELEASES:
        raise KiwiError("debian.release is %s but only the current stable (%s) is at %s — "
                        "set debian.iso_url to that release's netinst image"
                        % (cfg.get("release"), "/".join(CURRENT_RELEASES), base))
    else:
        name, sha = resolve_netinst(debian_sums(tc, base, cache_dir), arch)
        url = base + name
    path = os.path.join(cache_dir, name)
    with tempfile.TemporaryDirectory(dir=cache_dir) as work:
        image = shared.download_image(tc, work, url, path, sha)
        os.replace(image, path)
    return path


def _extract(tc, iso, iso_path, dest, required=True):
    r = tc.run(["xorriso", "-osirrox", "on", "-indev", iso, "-extract", iso_path, dest],
               mounts=[util.parent(iso), util.parent(dest)], capture=True, check=False)
    if r.returncode != 0 or not os.path.isfile(dest):
        if required:
            raise KiwiError("%s: cannot extract %s from the ISO" % (os.path.basename(iso), iso_path))
        return False
    os.chmod(dest, 0o644)
    return True


def rewrite_isolinux_cfg(text):
    """Boot our label directly after one second — no menu, no prompt."""
    out = []
    for ln in text.splitlines():
        if re.match(r"^\s*(default|timeout|prompt)\b", ln, re.I):
            continue
        out.append(ln)
    return "\n".join(out + ["default kiwi-auto", "prompt 0", "timeout 10", ""])


def auto_txt_cfg(original, title, inst="/install.amd"):
    entry = [
        "label kiwi-auto",
        "    menu label ^%s" % title,
        "    kernel %s/vmlinuz" % inst,
        "    append vga=788 initrd=%s/initrd.gz %s --- quiet" % (inst, debian_target.KERNEL_ARGS),
        "",
    ]
    return "\n".join(entry) + original


def auto_grub_cfg(original, title, inst="/install.amd"):
    body = [ln for ln in original.splitlines()
            if not re.match(r"^\s*set\s+(default|timeout)\s*=", ln)]
    entry = [
        "",
        "menuentry '%s' --id kiwi-auto {" % title,
        "    set background_color=black",
        "    linux    %s/vmlinuz%s %s --- quiet" % (inst, " vga=788" if inst == "/install.amd" else "",
                                                   debian_target.KERNEL_ARGS),
        "    initrd   %s/initrd.gz" % inst,
        "}",
        "",
    ]
    return "set default=kiwi-auto\nset timeout=1\n" + "\n".join(body) + "\n" + "\n".join(entry)


def update_md5sums(text, changed):
    """changed: iso path ('./install.amd/initrd.gz') -> local file."""
    lines = [ln for ln in text.splitlines()
             if not any(ln.rstrip().endswith(" " + p) for p in changed)]
    for p, local in sorted(changed.items()):
        lines.append("%s  %s" % (_md5(local), p))
    return "\n".join(lines) + "\n"


def debian_iso(tc, host, preseed_path, files_dir, out_iso, base_iso, workdir):
    if not host.cfg.get("disk"):
        raise KiwiError("%s: disk: is required to build its install media" % host.name)
    if os.path.isdir(workdir):
        shutil.rmtree(workdir)
    util.make_folder(workdir, 0o700)
    # this media's own id (a new one each time it is made): the installer leaves it on the installed
    # system, and its guard looks for it before anything is erased
    from ... import iso as shared
    mid = shared.media_id()
    util.write_text(os.path.join(files_dir, "media-id"), mid + "\n", 0o644)
    try:
        _debian_iso(tc, host, preseed_path, files_dir, out_iso, base_iso, workdir)
    finally:
        # the work directory holds a copy of the preseed (password hash, LUKS passphrase)
        shutil.rmtree(workdir, ignore_errors=True)
    if os.path.isfile(out_iso):
        os.chmod(out_iso, 0o600)
    util.write_text(out_iso + ".id", mid + "\n", 0o644)     # which media these are (vps install: not the same twice)
    return out_iso


def _debian_iso(tc, host, preseed_path, files_dir, out_iso, base_iso, workdir):
    title = "Install %s (kiwi-server, unattended: wipes %s)" % (
        host.hostname, "its disk" if host.cfg["disk"] == "auto" else host.cfg["disk"])

    inst = INSTALL_DIR[host.cfg["debian"].get("arch") or "amd64"]
    initrd_gz = os.path.join(workdir, "initrd.gz")
    _extract(tc, base_iso, inst + "/initrd.gz", initrd_gz)
    grub = os.path.join(workdir, "grub.cfg")
    _extract(tc, base_iso, "/boot/grub/grub.cfg", grub)
    isolinux = os.path.join(workdir, "isolinux.cfg")
    has_isolinux = _extract(tc, base_iso, "/isolinux/isolinux.cfg", isolinux, required=False)
    txt = os.path.join(workdir, "txt.cfg")
    if has_isolinux:
        _extract(tc, base_iso, "/isolinux/txt.cfg", txt, required=False) or util.write_text(txt, "")
    md5 = os.path.join(workdir, "md5sum.txt")
    has_md5 = _extract(tc, base_iso, "/md5sum.txt", md5, required=False)

    # preseed.cfg at the root of the initrd is read before any question is asked
    tc.run(["gzip", "-d", "-f", initrd_gz], mounts=[workdir])
    initrd = os.path.join(workdir, "initrd")
    util.write_text(os.path.join(workdir, "preseed.cfg"), util.read_text(preseed_path), 0o600)
    tc.run(["sh", "-c", "echo preseed.cfg | cpio -H newc -o -A -F initrd"], mounts=[workdir], cwd=workdir)
    tc.run(["gzip", "-9", "-f", initrd], mounts=[workdir])

    util.write_text(grub, auto_grub_cfg(util.read_text(grub), title, inst))
    maps = {inst + "/initrd.gz": initrd_gz, "/boot/grub/grub.cfg": grub,
            "/preseed.cfg": preseed_path, "/kiwi-server": files_dir}
    if has_isolinux:
        util.write_text(isolinux, rewrite_isolinux_cfg(util.read_text(isolinux)))
        util.write_text(txt, auto_txt_cfg(util.read_text(txt), title, inst))
        maps["/isolinux/isolinux.cfg"] = isolinux
        maps["/isolinux/txt.cfg"] = txt
    if has_md5:
        changed = {"./" + k.lstrip("/"): v for k, v in maps.items() if os.path.isfile(v)}
        for root, _dirs, files in os.walk(files_dir):
            for f in files:
                local = os.path.join(root, f)
                changed["./kiwi-server/" + os.path.relpath(local, files_dir)] = local
        util.write_text(md5, update_md5sums(util.read_text(md5), changed))
        maps["/md5sum.txt"] = md5

    argv = ["xorriso", "-indev", base_iso, "-outdev", out_iso, "-boot_image", "any", "replay"]
    for iso_path, local in maps.items():
        argv += ["-map", local, iso_path]
    argv += ["-end"]
    if os.path.exists(out_iso):
        os.unlink(out_iso)
    tc.run(argv, mounts=[util.parent(base_iso), util.parent(out_iso), workdir,
                         util.parent(preseed_path), files_dir])
