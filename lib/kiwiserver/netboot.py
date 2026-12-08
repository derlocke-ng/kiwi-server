"""Netboot: a machine at home reinstalls itself from the network (docs/design/local-first.md, 2).

A node of the machine's site runs the netboot module (kiwi-modules): proxy DHCP that answers the network
boot (PXE) of a machine only while it waits for a reinstall, iPXE, and an HTTP server that gives each
machine its installer by its MAC address. What it gets is what its install media carry, made by the same
functions: CoreOS's live PXE kernel and initramfs with the machine's own installer (`coreos-installer pxe
customize` with the options of `iso customize`), Debian's netboot installer with the machine's preseed and
files. Only the machine's own part (`config.img`: its Ignition or preseed, with secrets) goes to the
netboot node, into RAM there, served once and only to the MAC it is for; then the machine waits no more
and starts from its disk. The shared files (kernel, initramfs, root file system) the node fetches itself,
once, checked against the checksums Fedora's and Debian's servers publish.

    piece(...)   the machine's installer for the netboot node: boot.ipxe, piece.json, config.img
    tar(piece)   as the node's `netboot.py put MAC` takes it
"""
import gzip
import hashlib
import io
import json
import os
import re
import shlex
import tarfile
import time
from urllib.parse import urlparse

from . import iso as isomod, remote, util
from .targets import coreos as coreos_t, debian as debian_t
from .util import KiwiError

CONTAINER = "kn-netboot"
TOOL = "python3 /usr/local/bin/netboot.py"
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
HOURS = 24          # how long a machine waits for its reinstall; then its secrets go from the netboot node


def mac_of(fleet, host, given=None):
    """Its MAC: given, network.mac, else as an apply learned it (wake.py)."""
    from . import wake
    seen = wake.known(fleet).get(host.name) or {}
    mac = str(given or host.cfg["network"].get("mac") or seen.get("mac") or "").strip().lower().replace("-", ":")
    if not MAC.match(mac):
        raise KiwiError("%s: its MAC address is not known: give network.mac (aa:bb:cc:dd:ee:ff) or --mac; an apply also "
                        "learns it" % host.name)
    return mac


def nodes(fleet, host, modules_of, via=None):
    """The machines that serve netboot for it: --via, else those of its site with the netboot app."""
    if via:
        if via not in fleet.hosts:
            raise KiwiError("no machine called %s" % via)
        if "netboot" not in modules_of(fleet.hosts[via]):
            raise KiwiError("%s does not run the netboot app" % via)
        return [fleet.hosts[via]]
    site = str(host.cfg["network"].get("site") or "home")
    out = [h for h in fleet.hosts.values() if h.name != host.name and not h.standby_of
           and str(h.cfg["network"].get("site") or "home") == site and "netboot" in modules_of(h)]
    if not out:
        raise KiwiError("%s: no machine at its site (%s) runs the netboot app: add netboot to a node there" % (host.name, site))
    return out


def shared(url):
    """A shared file's path on the netboot node: files/<server>/<its path>, as the cache module keeps them."""
    u = urlparse(url)
    return "files/%s%s" % (u.netloc, u.path)


def newc(entries):
    """A cpio archive (newc, what the kernel unpacks from an initrd): [(path, bytes or None for a folder, mode)]."""
    out = bytearray()

    def add(name, data, mode, ino):
        nameb = name.encode() + b"\0"
        head = b"070701" + b"".join(b"%08X" % v for v in (ino, mode, 0, 0, 2 if data is None else 1, 0,
                                                            len(data or b""), 0, 0, 0, 0, len(nameb), 0))
        out.extend(head + nameb)
        out.extend(b"\0" * (-len(out) % 4))
        if data:
            out.extend(data)
            out.extend(b"\0" * (-len(out) % 4))

    for i, (name, data, mode) in enumerate(entries, 1):
        add(name, data, (0o040000 if data is None else 0o100000) | mode, i)
    add("TRAILER!!!", b"", 0, 0)
    out.extend(b"\0" * (-len(out) % 512))
    return bytes(out)


def _fetch(tc, url, path, sha256, cache_dir):
    """`url` into the build cache once (from the LAN's cache first), checked against its checksum."""
    if os.path.isfile(path) and util.sha256_file(path) == sha256:
        return path
    if not isomod.through_cache(tc, url, path, cache_dir):
        util.say("downloading %s" % url)
        tc.run(["curl", "-fL", "--retry", "3", "-o", path + ".part", url], mounts=[cache_dir])
        os.replace(path + ".part", path)
    if util.sha256_file(path) != sha256:
        os.unlink(path)
        raise KiwiError("checksum mismatch for %s: download corrupted?" % os.path.basename(path))
    return path


def fcos_pxe(tc, stream, cache_dir):
    """The stream's live PXE files: ({kernel, initramfs, rootfs: {location, sha256}}, its release)."""
    r = tc.run(["curl", "-fsSL", "--retry", "3", "https://builds.coreos.fedoraproject.org/streams/%s.json" % stream],
               mounts=[cache_dir], capture=True)
    try:
        metal = json.loads(r.stdout)["architectures"]["x86_64"]["artifacts"]["metal"]
        pxe = metal["formats"]["pxe"]
        return {k: {"location": pxe[k]["location"], "sha256": pxe[k]["sha256"]} for k in ("kernel", "initramfs", "rootfs")}, \
            metal.get("release", "")
    except (ValueError, KeyError, TypeError):
        raise KiwiError("Fedora CoreOS's stream %s names no live PXE files" % stream)


def tail_of(custom, stock, stock_sha256):
    """What `pxe customize` appended to the stock initramfs: the machine's own part. The stock one must be
    the start of it, byte for byte (its checksum), or the node's copy and this one would not fit together."""
    n = os.path.getsize(stock)
    h = hashlib.sha256()
    with open(custom, "rb") as f:
        left = n
        while left:
            chunk = f.read(min(left, 1 << 20))
            if not chunk:
                break
            h.update(chunk)
            left -= len(chunk)
        rest = f.read()
    if h.hexdigest() != stock_sha256 or not rest:
        raise KiwiError("coreos-installer pxe customize changed the initramfs itself, not only added to it: netboot cannot "
                        "send the machine's part alone")
    return rest


def consoles(kargs):
    return [str(k) for k in kargs or [] if str(k).startswith("console=")]


def script(host, what, kernel, kargs, initrds):
    """The machine's iPXE script. @BASE@ is the netboot node's own address, filled in when it is served."""
    L = ["#!ipxe",
         "# kiwi-server: %s (%s), its installer from the netboot node" % (host.name, host.target),
         "echo kiwi netboot: installing %s (%s), its disk is wiped" % (host.name, what),
         "kernel @BASE@/%s %s" % (kernel, " ".join(kargs))]
    L += ["initrd --name %s @BASE@/%s" % (name, path) for name, path in initrds]
    L += ["boot", ""]
    return "\n".join(L)


def coreos_piece(tc, host, ign_path, cache_dir, mac):
    """A CoreOS or uCore machine: Fedora CoreOS's live PXE system installs it, as its install media do."""
    arts, release = fcos_pxe(tc, host.cfg["coreos"]["stream"], cache_dir)
    os.makedirs(cache_dir, exist_ok=True)
    stock = _fetch(tc, arts["initramfs"]["location"], os.path.join(cache_dir, os.path.basename(urlparse(
        arts["initramfs"]["location"]).path)), arts["initramfs"]["sha256"], cache_dir)
    # the options of its install media, without their power-off: the machine starts from its disk afterwards
    # (the netboot node answers it no more), as nobody has to take a stick out
    opts, mid, live_bu = isomod.customize_args(host, ign_path, poweroff=False)
    live_ign = os.path.join(util.parent(ign_path), host.name + ".live.ign")
    coreos_t.to_ignition(tc, live_bu, live_ign)
    custom = os.path.join(util.parent(ign_path), host.name + ".pxe-initramfs.img")
    if os.path.exists(custom):
        os.unlink(custom)
    try:
        tc.run(["coreos-installer", "pxe", "customize"] + opts + ["--live-ignition", live_ign, "-o", custom, stock],
               mounts=[util.parent(ign_path), cache_dir])
        config = tail_of(custom, stock, arts["initramfs"]["sha256"])
    finally:
        if os.path.exists(custom):
            os.unlink(custom)
    kargs = ["initrd=main", "initrd=config", "coreos.live.rootfs_url=@BASE@/%s" % shared(arts["rootfs"]["location"]),
             "ignition.firstboot", "ignition.platform.id=metal", "console=tty0"]
    kargs += consoles(["console=%s" % host.cfg["coreos"]["console"]] if host.cfg["coreos"].get("console") else [])
    text = script(host, "Fedora CoreOS %s" % release, shared(arts["kernel"]["location"]), kargs,
                  [("main", shared(arts["initramfs"]["location"])), ("config", "m/%s/config.img" % mac)])
    return {"boot.ipxe": text, "config.img": config, "id": mid,
            "fetch": [{"url": arts[k]["location"], "sha256": arts[k]["sha256"]} for k in ("kernel", "initramfs", "rootfs")]}


def debian_piece(tc, host, preseed_text, files_dir, cache_dir, mac):
    """A Debian machine: Debian's netboot installer with its preseed and its files, the ISO's /kiwi-server
    folder at the same place in the installer's initrd (/cdrom/kiwi-server, where its late command reads)."""
    d = host.cfg["debian"]
    arch = d.get("arch") or "amd64"
    base = "https://%s%s/dists/%s/main/installer-%s/current/images/" % (
        d.get("mirror") or "deb.debian.org", (d.get("directory") or "/debian").rstrip("/"), d.get("release") or "stable", arch)
    r = tc.run(["curl", "-fsSL", "--retry", "3", base + "SHA256SUMS"], mounts=[cache_dir], capture=True)
    sums = {}
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            sums[parts[1].lstrip("./")] = parts[0]
    want = {k: "netboot/debian-installer/%s/%s" % (arch, f) for k, f in (("kernel", "linux"), ("initrd", "initrd.gz"))}
    if any(w not in sums for w in want.values()):
        raise KiwiError("%sSHA256SUMS names no netboot installer for %s" % (base, arch))
    mid = isomod.media_id()
    entries = [("preseed.cfg", preseed_text.encode(), 0o600), ("cdrom", None, 0o755),
               ("cdrom/" + os.path.basename(debian_t.CDROM_DIR), None, 0o700)]
    for root, _dirs, files in sorted(os.walk(files_dir)):
        for f in sorted(files):
            p = os.path.join(root, f)
            rel = os.path.relpath(p, files_dir)
            if rel == "media-id":
                continue
            with open(p, "rb") as fh:
                entries.append((debian_t.CDROM_DIR.lstrip("/") + "/" + rel, fh.read(), os.stat(p).st_mode & 0o777))
    entries.append((debian_t.CDROM_DIR.lstrip("/") + "/media-id", (mid + "\n").encode(), 0o644))
    config = gzip.compress(newc(entries), 9)
    url = {k: base + w for k, w in want.items()}
    kargs = ["initrd=initrd", "initrd=config"] + debian_t.KERNEL_ARGS.split() + consoles(d.get("kernel_arguments")) + ["---"]
    text = script(host, "Debian %s" % (d.get("release") or "stable"), shared(url["kernel"]), kargs,
                  [("initrd", shared(url["initrd"])), ("config", "m/%s/config.img" % mac)])
    return {"boot.ipxe": text, "config.img": config, "id": mid,
            "fetch": [{"url": url[k], "sha256": sums[want[k]]} for k in ("kernel", "initrd")]}


def tar(host, piece, hours=HOURS, clock=time.time):
    """The tar `netboot.py put` takes: boot.ipxe, piece.json, config.img (served once)."""
    now = int(clock())
    meta = {"name": host.name, "kind": host.target, "files": ["config.img"], "once": ["config.img"], "id": piece["id"],
            "fetch": piece["fetch"], "made": now, "expires": now + int(hours * 3600)}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in (("boot.ipxe", piece["boot.ipxe"].encode()), ("piece.json", json.dumps(meta, indent=1).encode()),
                           ("config.img", piece["config.img"])):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, now
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def put(node_tgt, mac, data, run=None):
    return (run or remote.run)(node_tgt, "podman exec -i %s %s put %s" % (CONTAINER, TOOL, shlex.quote(mac)), data)


def drop(node_tgt, mac, run=None):
    return (run or remote.run)(node_tgt, "podman exec %s %s drop %s" % (CONTAINER, TOOL, shlex.quote(mac)))


def listing(node_tgt, run=None):
    out = (run or remote.run)(node_tgt, "podman exec %s %s list" % (CONTAINER, TOOL), timeout=60)
    try:
        return json.loads(out.decode(errors="replace"))
    except ValueError:
        raise KiwiError("the netboot app answered no list")
