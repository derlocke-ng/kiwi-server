"""Debian installer, signed EFI loaders and HTTPS preseed."""
import gzip
import io
import os
import tarfile

from ... import iso as isomod, util
from ...util import KiwiError
from . import install as debian_t


def debian_piece(tc, host, preseed_text, files_dir, cache_dir, mac, https, ca_pem):
    """A Debian machine: Debian's netboot installer (its shim and GRUB for UEFI, signed for Secure Boot). Its
    public initrd adds the network's CA to the installer's certificates; the installer fetches its preseed over
    HTTPS (url=), and that preseed the ISO's /kiwi-server folder to the same place (/cdrom/kiwi-server, where
    its late command reads), then sets up the network again as the preseed says (a static address)."""
    from ...netboot import bootif, ca_hash, consoles, newc, scripts, shared
    d = host.cfg["debian"]
    arch = d.get("arch") or "amd64"
    release = str(d.get("release") or "stable")
    base = "https://%s%s/dists/%s/main/installer-%s/current/images/" % (
        d.get("mirror") or "deb.debian.org", (d.get("directory") or "/debian").rstrip("/"), release, arch)
    signed = isomod.debian_sums(tc, base, cache_dir, release, arch)
    sums = {}
    for line in signed.splitlines():
        parts = line.split()
        if len(parts) == 2:
            sums[parts[1].lstrip("./")] = parts[0]
    want = {k: "netboot/debian-installer/%s/%s" % (arch, f) for k, f in (
        ("kernel", "linux"), ("initrd", "initrd.gz"), ("shim", "bootnet%s.efi" % EFI_ARCH.get(arch, "x64")),
        ("grub", "grub%s.efi" % EFI_ARCH.get(arch, "x64")))}
    if any(w not in sums for w in want.values()):
        raise KiwiError("%sSHA256SUMS names no netboot installer for %s" % (base, arch))
    mid = isomod.media_id()
    # its own files: the ISO's /kiwi-server folder as a tar, and the preseed that fetches it first
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
        for root, _dirs, files in sorted(os.walk(files_dir)):
            for f in sorted(files):
                p = os.path.join(root, f)
                rel = os.path.relpath(p, files_dir)
                if rel == "media-id":
                    continue
                data = util.read_bytes(p)
                info = tarfile.TarInfo(rel)
                info.size, info.mode, info.mtime = len(data), os.stat(p).st_mode & 0o777, 0
                t.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo("media-id")
        info.size, info.mode = len(mid) + 1, 0o644
        t.addfile(info, io.BytesIO((mid + "\n").encode()))
    folder = "%s/m/%s/kiwi-server.tar" % (https, mac)
    own_preseed = preseed_text.rstrip("\n") + "\n\n### netboot: its files over HTTPS, then the network as above\n" + (
        "d-i preseed/early_command string mkdir -p %s && fetch-url %s /tmp/kiwi-server.tar && tar -xf /tmp/kiwi-server.tar "
        "-C %s && rm -f /tmp/kiwi-server.tar || %s; kill-all-dhcp; netcfg\n"       # (without them: no guard, and no late command)
        % (debian_t.CDROM_DIR, folder, debian_t.CDROM_DIR, debian_t._STOP % "its files could not be fetched from the netboot node"))
    # public: the network's CA among the installer's certificates (its wget checks the netboot node's against them)
    h = ca_hash(ca_pem)
    stub = gzip.compress(newc([("etc", None, 0o755), ("etc/ssl", None, 0o755), ("etc/ssl/certs", None, 0o755),
                               ("etc/ssl/certs/%s.0" % h, ca_pem, 0o644)]), 9)
    url = {k: base + w for k, w in want.items()}
    kargs = (debian_t.KERNEL_ARGS.split() + ["url=%s/m/%s/preseed.cfg" % (https, mac), bootif(mac)]
             + consoles(d.get("kernel_arguments")) + ["---"])
    ipxe, grub = scripts(host, "Debian %s" % release, shared(url["kernel"]), kargs,
                         [("initrd", shared(url["initrd"])), ("stub", "m/%s/stub.img" % mac)])
    return {"boot.ipxe": ipxe, "grub.cfg": grub, "id": mid, "loader": "debian", "https": https,
            "efi": {"shim": url["shim"], "grub": url["grub"]},
            "public": {"stub.img": stub}, "secret": {"preseed.cfg": own_preseed.encode(), "kiwi-server.tar": raw.getvalue()},
            "fetch": [{"url": url[k], "sha256": sums[want[k]]} for k in ("kernel", "initrd", "shim", "grub")]}


EFI_ARCH = {"amd64": "x64", "arm64": "aa64"}
