"""Netboot: a machine on site reinstalls itself from the network (docs/design/local-first.md, 2).

A node of the machine's site runs the netboot app (kiwi-modules): proxy DHCP that answers the network boot
(PXE) of a machine only while it waits for a reinstall (or Pi-hole's DHCP, where Pi-hole is the LAN's DHCP
server there), and HTTP and HTTPS servers that give each machine its installer by its MAC address. What it
gets is what its install media carry, made by the same functions: CoreOS's live PXE kernel and initramfs with
the machine's own Ignition (`coreos-installer pxe customize` with the options of `iso customize`), Debian's
netboot installer with the machine's preseed and files.

UEFI firmware starts through the operating system's signed loaders (shim, then GRUB: Secure Boot on or off),
BIOS firmware through iPXE. They fetch only public files over HTTP: the kernel, the initrd and a small initrd
of the machine's with the network's CA certificate and where its own file is. The machine's own file (its
Ignition or preseed: password hash, SSH keys, LUKS password) the installer itself fetches over HTTPS from the
netboot node, the certificate checked against that CA: Ignition from the live system's first stage, Debian's
installer with its own wget. It is in RAM there, given once and only to the address of its MAC.

A netboot node keeps other machines' own files (password hashes, SSH keys, LUKS passwords) for up to a day:
its disk must be encrypted and bound to Tang servers (holder_refusal). A plain disk accepted as it is for the
machine itself (quiet: [disk-plain]) is not enough for other machines' secrets.

    piece(...)   the machine's installer for the netboot node: its scripts, piece.json, its files
    tar(piece)   as the node's `netboot.py put MAC` takes it
"""
import base64
import gzip
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import shlex
import subprocess
import tarfile
import time
from urllib.parse import urlparse

from . import atrest, iso as isomod, remote, util
from .targets import coreos as coreos_t, debian as debian_t
from .util import KiwiError

CONTAINER = "kn-netboot"
TOOL = "python3 /usr/local/bin/netboot.py"
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
HOURS = 24          # how long a machine waits for its reinstall at most; then its secrets go from the netboot node
HTTPS_PORT = 8443   # the netboot app's https_port, by default
KINDS = ("coreos", "ucore", "debian")      # what it installs


def hours_of(hours):
    """How long a machine waits for its reinstall: more than 0 and at most HOURS (a day), as a float."""
    try:
        h = float(hours)
    except (TypeError, ValueError):
        h = float("nan")
    if not math.isfinite(h) or not 0 < h <= HOURS:
        raise KiwiError("how long it waits for its reinstall: more than 0 and at most %d hours (its own file waits on the "
                        "netboot node no longer than a day), not %s" % (HOURS, hours))
    return h


def lan_address(host):
    """A machine's static LAN address without its prefix, or None (it gets one by DHCP)."""
    net = host.cfg["network"]
    if net.get("dhcp", True) or not net.get("address"):
        return None
    return str(net["address"]).split("/")[0]


def https_of(node):
    """Where the netboot app of `node` serves the machines' own files: https://<its LAN address>:<port>. Its
    certificate names that address (the installers check it)."""
    at = lan_address(node)
    if not at:
        raise no("%s: the netboot app needs its machine's static LAN address (network.address): the installers "
                 "fetch a machine's own file from it over HTTPS, and its certificate names it" % node.name,
                 "%s has no static IP address" % node.name)
    port = int(((node.module_settings or {}).get("netboot") or {}).get("https_port") or HTTPS_PORT)
    return "https://%s:%d" % (at, port)


def no(message, line):
    """Why a machine cannot be reinstalled over the network: the sentence, and its few words for a machine's ⋮."""
    return util.NamedError("cannot-netboot", message, line)


def norm_mac(mac):
    return str(mac or "").strip().lower().replace("-", ":")


def mac_of(fleet, host, given=None):
    """Its MAC: given, network.mac, else as an apply learned it (wake.py). Never another machine's: the installer
    wipes the disk of whatever starts from the network with that MAC."""
    from . import wake
    learned = wake.known(fleet)
    seen = learned.get(host.name) or {}
    mac = norm_mac(given or host.cfg["network"].get("mac") or seen.get("mac"))
    if not MAC.match(mac):
        raise no("%s: its MAC address is not known: set it in its settings (network.mac, aa:bb:cc:dd:ee:ff), or "
                 "apply it once: an apply learns it" % host.name, "Set its MAC address in its settings first")
    for other in sorted(fleet.hosts):
        if other == host.name:
            continue
        if norm_mac(fleet.hosts[other].cfg["network"].get("mac")) == mac:
            raise no("%s is the MAC address of %s (its network.mac), not of %s: its disk would be wiped"
                     % (mac, other, host.name), "Its MAC address belongs to %s" % other)
        if norm_mac((learned.get(other) or {}).get("mac")) == mac:
            raise no("%s is the MAC address of %s (learned by an apply), not of %s: its disk would be wiped"
                     % (mac, other, host.name), "Its MAC address belongs to %s" % other)
    return mac


def holder_refusal(node, said=None, swap=None):
    """Why `node` may not hold other machines' installers, or None. Their own files (password hashes, SSH keys,
    LUKS passwords) wait on it for up to a day, so its disk must be encrypted and bound to Tang servers (the
    owner's rules: secrets enforced, encryption for all). A plain disk accepted for the machine itself
    (quiet: [disk-plain]) is not enough for other machines' secrets. They wait in RAM there, which a swap on a
    plain disk would write out: only no swap, zram or encrypted swap. `said`: what the machine says of its disk
    (bound, key, none, ram; "" unknown), `swap` of its swap (ok, "plain WHERE"; "" unknown); None: only as the
    network writes it."""
    from . import unlock
    other = "run the netboot app on a machine whose disk is encrypted and bound to Tang servers"
    if node.target == "coreos-ram":
        written = True          # in RAM only: nothing rests on a disk
    elif not atrest.written(node):
        return ("%s: its disk is not encrypted, so it holds no other machine's installer (their passwords and keys wait "
                "there for up to a day): install it again with an encrypted disk, or %s" % (node.name, other))
    else:
        written = unlock.wanted(node)
    if not written:
        return ("%s: its disk is bound to no Tang server (unlock.rings, opening by itself), so it holds no other machine's "
                "installer: bind it to Tang servers, or %s" % (node.name, other))
    if said == "none":
        return ("%s says its disk is not encrypted, so it holds no other machine's installer: install it again with an "
                "encrypted disk, or %s" % (node.name, other))
    if said == "key":
        return ("%s says its disk opens only with a typed LUKS password, bound to no Tang server, so it holds no other "
                "machine's installer: bind it to its Tang servers (an apply does), or %s" % (node.name, other))
    if said is not None and said not in ("bound", "ram"):
        return "%s: whether its disk is encrypted is not known yet (no word from it): it holds no installer until it says" % node.name
    if swap is None or swap == "ok":
        return None
    if str(swap).startswith("plain"):
        return ("%s swaps to a disk in the clear (%s): memory, other machines' passwords and keys among it, can land there, "
                "so it holds no other machine's installer: encrypt its swap, use zram, or turn swap off, or run the netboot "
                "app on another machine" % (node.name, str(swap)[5:].strip() or "a swap partition or file"))
    return "%s: whether its swap is encrypted is not known yet (no word from it): it holds no installer until it says" % node.name


def takes_noswap(host):
    """Whether the netboot app's RAM (its installers) is mounted noswap on this machine: its kernel (6.4 and newer)
    and podman (4.9 and newer) take it on Fedora CoreOS and uCore, and on Debian from 13 (trixie). Elsewhere the
    swap check (holder_refusal) keeps them off a plain disk."""
    if host.target in ("coreos", "ucore", "coreos-ram"):
        return True
    if host.target == "debian":
        release = str((host.cfg.get("debian") or {}).get("release") or "trixie").lower()
        return release not in ("bookworm", "bullseye", "buster", "stretch", "oldstable", "oldoldstable", "12", "11", "10", "9")
    return False


# The disk that holds /var/lib on a machine (where the netboot app and the machine agent keep their files): in
# LUKS, and how many Clevis bindings that LUKS device has (Tang servers, or a TPM); and its swap. The same reading
# as the machine's facts (atrest.HOLDS). POSIX sh, as root.
HOLDER_PROBE = atrest.HOLDS + r'''case $kiwi_disk in
    ram|none) echo "kiwi-disk $kiwi_disk" ;;
    *) n=$(clevis luks list -d "$kiwi_disk" 2>/dev/null | grep -c .)
       if [ "${n:-0}" -gt 0 ]; then echo "kiwi-disk bound"; else echo "kiwi-disk key"; fi ;;
esac
echo "kiwi-swap $kiwi_swap"
'''


def holder_said(text):
    """What HOLDER_PROBE's output says of the disk: bound, key, none, ram, or ""."""
    for line in (text.decode(errors="replace") if isinstance(text, bytes) else str(text or "")).splitlines():
        f = line.split()
        if f[:1] == ["kiwi-disk"] and len(f) > 1 and f[1] in ("bound", "key", "none", "ram"):
            return f[1]
    return ""


def swap_said(text):
    """What HOLDER_PROBE's output says of the swap: ok, "plain WHERE", or ""."""
    for line in (text.decode(errors="replace") if isinstance(text, bytes) else str(text or "")).splitlines():
        f = line.split(None, 1)
        if f[:1] == ["kiwi-swap"] and len(f) > 1 and (f[1].strip() == "ok" or f[1].startswith("plain")):
            return f[1].strip()[:200]
    return ""


def errors(host):
    """validate: the netboot app on a machine whose disk the network writes plain."""
    if "netboot" not in (host.modules or []):
        return []
    if host.target != "coreos-ram" and not atrest.written(host):
        return ["%s: the netboot app holds other machines' installers (their passwords and keys, for up to a day), so its "
                "machine needs an encrypted disk bound to Tang servers; this one is written without encryption%s. Run the "
                "netboot app on another machine, or install this one again encrypted"
                % (host.name, " (accepted as it is for itself, not for others' secrets)" if atrest.accepted(host) else "")]
    return []


def nodes(fleet, host, modules_of, via=None):
    """The machines that serve netboot for it: --via, else those of its site with the netboot app."""
    site = str(host.cfg["network"].get("site") or "home")
    itself = ("%s runs the netboot app itself: a machine cannot install itself. Add netboot to another node at its site (%s)"
              % (host.name, site))
    if via:
        if via not in fleet.hosts:
            raise KiwiError("no machine called %s" % via)
        if via == host.name:
            raise no(itself, "It runs the netboot app itself")
        if "netboot" not in modules_of(fleet.hosts[via]):
            raise KiwiError("%s does not run the netboot app" % via)
        return [fleet.hosts[via]]
    out = [h for h in fleet.hosts.values() if h.name != host.name and not h.standby_of
           and str(h.cfg["network"].get("site") or "home") == site and "netboot" in modules_of(h)]
    if not out and "netboot" in modules_of(host):
        raise no(itself, "It runs the netboot app itself")
    if not out:
        raise no("%s: no machine at its site (%s) runs the netboot app: add netboot to a node there" % (host.name, site),
                 "No machine at its site runs the netboot app")
    return out


def check(fleet, host, modules_of, mac=None, via=None, said=None):
    """(its netboot node, its MAC) when `host` can be reinstalled over the network as things are; else KiwiError
    with the reason. The checks `kiwi-server netboot` makes before it makes the installer, and the control node's
    `can` (GET /api/machines/NAME/netboot). `said(node)`: (what the node says of its disk, of its swap) for
    holder_refusal; None: not asked (a dry run, --out)."""
    if host.target not in KINDS:
        raise no("%s: netboot installs CoreOS, uCore and Debian machines; %s is not one" % (host.name, host.target),
                 "Not for its operating system")
    mac = mac_of(fleet, host, mac)
    node = nodes(fleet, host, modules_of, via)[0]
    if not host.cfg.get("disk"):
        raise no("%s: disk: is required (auto, or the disk its installer wipes)" % host.name, "Set its disk in its settings first")
    if said is not None:
        why = holder_refusal(node, *said(node))
        if why:
            raise no(why, "The disk of %s is not ready for it" % node.name)
    https_of(node)          # the installers fetch its own file from the node's static LAN address
    return node, mac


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


def fcos_pxe(tc, stream, cache_dir):
    """The stream's live PXE files: ({kernel, initramfs, rootfs: {location, sha256, signature}}, its release)."""
    r = tc.run(["curl", "-fsSL", "--retry", "5", "https://builds.coreos.fedoraproject.org/streams/%s.json" % stream],
               mounts=[cache_dir], capture=True)
    try:
        metal = json.loads(r.stdout)["architectures"]["x86_64"]["artifacts"]["metal"]
        pxe = metal["formats"]["pxe"]
        return {k: {"location": pxe[k]["location"], "sha256": pxe[k]["sha256"], "signature": pxe[k].get("signature") or
                    pxe[k]["location"] + ".sig"} for k in ("kernel", "initramfs", "rootfs")}, metal.get("release", "")
    except (ValueError, KeyError, TypeError):
        raise KiwiError("Fedora CoreOS's stream %s names no live PXE files" % stream)


def fcos_pxe_files(tc, stream, cache_dir, arts):
    """The live PXE files in the build cache, each checked against Fedora's signature by `coreos-installer download`
    (as the ISO of the install media is, fcos_base_iso), then against the stream's checksums: the checksums the
    netboot node checks its own copies against are Fedora's signed files. From the LAN's cache first, where
    coreos-installer finds them with their signatures. {kernel, initramfs, rootfs: path}."""
    os.makedirs(cache_dir, exist_ok=True)
    out = {k: os.path.join(cache_dir, os.path.basename(urlparse(a["location"]).path)) for k, a in arts.items()}
    if isomod.LAN_CACHE:
        for k, a in arts.items():
            if os.path.isfile(out[k]) and os.path.isfile(out[k] + ".sig"):
                continue
            if isomod.through_cache(tc, a["signature"], out[k] + ".sig", cache_dir) and \
                    not isomod.through_cache(tc, a["location"], out[k], cache_dir):
                os.unlink(out[k] + ".sig")
    r = isomod.fcos_download(tc, stream, "pxe", cache_dir)
    said = {os.path.basename(ln.strip()) for ln in (r.stdout or "").splitlines() if ln.strip()}
    for k, path in out.items():
        if os.path.basename(path) not in said or not os.path.isfile(path):
            raise KiwiError("coreos-installer download did not give Fedora CoreOS's %s (%s): stream %s changed? Try again"
                            % (k, os.path.basename(path), stream))
        if util.sha256_file(path) != arts[k]["sha256"]:
            raise KiwiError("Fedora CoreOS's %s (%s) is signed but not the one stream %s names: it changed in between? "
                            "Try again" % (k, os.path.basename(path), stream))
    return out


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


def bootif(mac):
    """The card it started from, as PXELINUX names it (BOOTIF=01-aa-bb-..): the installer's network comes up on
    that one (NetworkManager's and dracut's initrd, Debian's netcfg), not on another card of the machine. The
    script is the one of that MAC, so it is written in."""
    return "BOOTIF=01-" + mac.replace(":", "-")


def scripts(host, what, kernel, kargs, initrds):
    """The machine's iPXE script (BIOS, or a NIC's own iPXE) and its GRUB script (UEFI, after shim). @BASE@ is
    the netboot node's HTTP address (http://...), @GRUB@ the same as GRUB writes it ((http,...)); the node fills
    them in when it serves them. `initrds`: [(name, path under the node's HTTP root)]."""
    say = "kiwi netboot: installing %s (%s), its disk is wiped" % (host.name, what)
    ipxe = ["#!ipxe", "# kiwi-server: %s (%s), its installer from the netboot node" % (host.name, host.target),
            "echo %s" % say,
            "kernel @BASE@/%s %s" % (kernel, " ".join(["initrd=%s" % n for n, _p in initrds] + list(kargs)))]
    ipxe += ["initrd --name %s @BASE@/%s" % (name, path) for name, path in initrds]
    ipxe += ["boot", ""]
    grub = ["# kiwi-server: %s (%s), its installer from the netboot node" % (host.name, host.target),
            "echo '%s'" % say,
            "linux @GRUB@/%s %s" % (kernel, " ".join(kargs)),
            "initrd %s" % " ".join("@GRUB@/%s" % path for _n, path in initrds),
            "boot", ""]
    return "\n".join(ipxe), "\n".join(grub)


def ca_hash(ca_pem):
    """OpenSSL's subject hash of a CA certificate: its name in a folder of certificates (<hash>.0)."""
    r = subprocess.run(["openssl", "x509", "-noout", "-hash"], input=ca_pem, capture_output=True)
    h = r.stdout.decode().strip()
    if r.returncode != 0 or not re.fullmatch(r"[0-9a-f]{8}", h):
        raise KiwiError("the network's CA certificate could not be read")
    return h


def coreos_piece(tc, host, ign_path, cache_dir, mac, https, ca_pem):
    """A CoreOS or uCore machine: Fedora CoreOS's live PXE system installs it, as its install media do. Its
    live Ignition (made by `pxe customize`, with everything the install needs) is its own file, fetched by
    Ignition over HTTPS: the public stub tells it where, the checksum, and the network's CA."""
    arts, release = fcos_pxe(tc, host.cfg["coreos"]["stream"], cache_dir)
    stock = fcos_pxe_files(tc, host.cfg["coreos"]["stream"], cache_dir, arts)["initramfs"]
    # the options of its install media, without their power-off: the machine starts from its disk afterwards
    # (the netboot node answers it no more), as nobody has to take a stick out
    opts, mid, live_bu = isomod.customize_args(host, ign_path, poweroff=False)
    work = util.parent(ign_path)
    live_ign = os.path.join(work, host.name + ".live.ign")
    coreos_t.to_ignition(tc, live_bu, live_ign)
    custom = os.path.join(work, host.name + ".pxe-initramfs.img")
    tail, stub_ign, stub_img = (os.path.join(work, host.name + x) for x in (".pxe-own.img", ".pxe-stub.ign", ".pxe-stub.img"))
    for f in (custom, stub_img):
        if os.path.exists(f):
            os.unlink(f)
    try:
        tc.run(["coreos-installer", "pxe", "customize"] + opts + ["--live-ignition", live_ign, "-o", custom, stock],
               mounts=[work, cache_dir])
        util.write_bytes(tail, tail_of(custom, stock, arts["initramfs"]["sha256"]), 0o600)
        own = tc.run(["coreos-installer", "pxe", "ignition", "unwrap", tail], mounts=[work], capture=True).stdout
        own = own.encode() if isinstance(own, str) else own
        json.loads(own)
        url = "%s/m/%s/live.ign" % (https, mac)
        stub = {"ignition": {"version": "3.4.0",
                             "config": {"merge": [{"source": url, "verification": {
                                 "hash": "sha512-" + hashlib.sha512(own).hexdigest()}}]},
                             "security": {"tls": {"certificateAuthorities": [{
                                 "source": "data:;base64," + base64.b64encode(ca_pem).decode()}]}}}}
        util.write_text(stub_ign, json.dumps(stub), 0o644)
        tc.run(["coreos-installer", "pxe", "ignition", "wrap", "-i", stub_ign, "-o", stub_img], mounts=[work])
        stub_bytes = util.read_bytes(stub_img)
    finally:
        for f in (custom, tail, stub_ign, stub_img):
            if os.path.exists(f):
                os.unlink(f)
    kargs = ["coreos.live.rootfs_url=@BASE@/%s" % shared(arts["rootfs"]["location"]),
             "ignition.firstboot", "ignition.platform.id=metal", bootif(mac), "console=tty0"]
    kargs += consoles(["console=%s" % host.cfg["coreos"]["console"]] if host.cfg["coreos"].get("console") else [])
    ipxe, grub = scripts(host, "Fedora CoreOS %s" % release, shared(arts["kernel"]["location"]), kargs,
                         [("main", shared(arts["initramfs"]["location"])), ("stub", "m/%s/stub.img" % mac)])
    return {"boot.ipxe": ipxe, "grub.cfg": grub, "id": mid, "loader": "fedora", "https": https,
            "efi": {"rootfs": arts["rootfs"]["location"]},
            "public": {"stub.img": stub_bytes}, "secret": {"live.ign": own},
            "fetch": [{"url": arts[k]["location"], "sha256": arts[k]["sha256"]} for k in ("kernel", "initramfs", "rootfs")]}


def debian_piece(tc, host, preseed_text, files_dir, cache_dir, mac, https, ca_pem):
    """A Debian machine: Debian's netboot installer (its shim and GRUB for UEFI, signed for Secure Boot). Its
    public initrd adds the network's CA to the installer's certificates; the installer fetches its preseed over
    HTTPS (url=), and that preseed the ISO's /kiwi-server folder to the same place (/cdrom/kiwi-server, where
    its late command reads), then sets up the network again as the preseed says (a static address)."""
    d = host.cfg["debian"]
    arch = d.get("arch") or "amd64"
    base = "https://%s%s/dists/%s/main/installer-%s/current/images/" % (
        d.get("mirror") or "deb.debian.org", (d.get("directory") or "/debian").rstrip("/"), d.get("release") or "stable", arch)
    r = tc.run(["curl", "-fsSL", "--retry", "5", base + "SHA256SUMS"], mounts=[cache_dir], capture=True)
    sums = {}
    for line in (r.stdout or "").splitlines():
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
    ipxe, grub = scripts(host, "Debian %s" % (d.get("release") or "stable"), shared(url["kernel"]), kargs,
                         [("initrd", shared(url["initrd"])), ("stub", "m/%s/stub.img" % mac)])
    return {"boot.ipxe": ipxe, "grub.cfg": grub, "id": mid, "loader": "debian", "https": https,
            "efi": {"shim": url["shim"], "grub": url["grub"]},
            "public": {"stub.img": stub}, "secret": {"preseed.cfg": own_preseed.encode(), "kiwi-server.tar": raw.getvalue()},
            "fetch": [{"url": url[k], "sha256": sums[want[k]]} for k in ("kernel", "initrd", "shim", "grub")]}


EFI_ARCH = {"amd64": "x64", "arm64": "aa64"}


def tar(host, piece, hours=HOURS, clock=time.time, mac="", via=""):
    """The tar `netboot.py put` takes: its two scripts, piece.json, its public files and its own (secret) files.
    `hours`: how long it waits, at most a day (hours_of)."""
    hours = hours_of(hours)
    now = int(clock())
    meta = {"name": host.name, "kind": host.target, "id": piece["id"], "loader": piece.get("loader", ""),
            "efi": piece.get("efi") or {}, "https": piece.get("https", ""), "mac": mac, "via": via,
            "public": sorted(piece.get("public") or {}), "secret": sorted(piece.get("secret") or {}),
            "fetch": piece["fetch"], "made": now, "expires": now + int(hours * 3600)}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        files = [("boot.ipxe", piece["boot.ipxe"].encode()), ("grub.cfg", piece["grub.cfg"].encode()),
                 ("piece.json", json.dumps(meta, indent=1).encode())]
        files += sorted((piece.get("public") or {}).items()) + sorted((piece.get("secret") or {}).items())
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, now
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def meta_of(data):
    """piece.json of a tar `tar` made: {} when it is not one."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r") as t:
            return json.loads(t.extractfile("piece.json").read())
    except (tarfile.TarError, KeyError, AttributeError, ValueError):
        return {}


def app_exec(args, stdin=False):
    """A command in the netboot app's container, with podman or docker (whichever runs it), as root."""
    tail = "%s %s %s" % (CONTAINER, TOOL, args)
    i = "-i " if stdin else ""
    return ("if command -v podman >/dev/null 2>&1 && podman container exists %s 2>/dev/null; then podman exec %s%s; "
            "else docker exec %s%s; fi" % (CONTAINER, i, tail, i, tail))


def put(node_tgt, mac, data, run=None):
    return (run or remote.run)(node_tgt, app_exec("put %s" % shlex.quote(mac), stdin=True), data)


def drop(node_tgt, mac, run=None):
    return (run or remote.run)(node_tgt, app_exec("drop %s" % shlex.quote(mac)))


def listing(node_tgt, run=None):
    out = (run or remote.run)(node_tgt, app_exec("list"), timeout=60)
    try:
        return json.loads(out.decode(errors="replace"))
    except ValueError:
        raise KiwiError("the netboot app answered no list")


def measured(node_tgt, run=None):
    """What the netboot node says of its disk and its swap (HOLDER_PROBE): (bound, key, none, ram or ""; ok,
    "plain WHERE" or ""), "" for no answer."""
    try:
        out = (run or remote.run)(node_tgt, HOLDER_PROBE, timeout=60)
    except KiwiError:
        return "", ""
    return holder_said(out), swap_said(out)


# ---- with a control node: it keeps the installer, the netboot node's machine agent fetches it ----------
# The control node keeps a machine's installer (its secrets) in RAM, `queue`: <mac>.tar, until the netboot
# node says it holds it; then it is gone from the control node. What waits where is written on the control
# node's disk, `book` (no secret: the MAC, the machine, the installer's id and checksum, the netboot node, its
# time): the netboot node is told to keep what it holds after a restart of the control node, and an installer a
# restart lost before the netboot node fetched it is said in the audit log, never cancelled in silence.
NODE_WAIT = 1800    # seconds a restart waits for the netboot node to hold the installer (its first download of
                    # the installer's shared files, CoreOS's root file system among them, takes minutes)


def _book_path(book, mac):
    return os.path.join(book, mac + ".json")


def booked(book, clock=time.time):
    """{mac: record} of what waits (on the control node or held by its netboot node), not past its time."""
    out = {}
    try:
        names = sorted(os.listdir(book))
    except OSError:
        return out
    for n in names:
        if not n.endswith(".json") or not MAC.match(n[:-5]):
            continue
        try:
            rec = json.loads(util.read_text(os.path.join(book, n)))
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and float(rec.get("expires") or 0) >= clock():
            out[n[:-5]] = rec
    return out


def _book_put(book, mac, rec):
    os.makedirs(book, mode=0o700, exist_ok=True)
    util.write_text(_book_path(book, mac), json.dumps(rec, sort_keys=True) + "\n", 0o600)


def enqueue(queue, mac, data, book, clock=time.time):
    """The control node keeps a machine's installer for its netboot node: <mac>.tar in RAM, then its record on
    the disk (the job runs this, not the control node's own process: its sweep takes an installer without a record
    only after a minute, SWEEP_GRACE). One before it for the same MAC is replaced (the netboot node drops the old
    one). Its id."""
    os.makedirs(queue, mode=0o700, exist_ok=True)
    for x in (".waits", ".failed"):
        if os.path.exists(os.path.join(queue, mac + x)):
            os.unlink(os.path.join(queue, mac + x))
    util.write_bytes(os.path.join(queue, mac + ".tar"), data, 0o600)
    meta = meta_of(data)
    _book_put(book, mac, {"mac": mac, "name": meta.get("name", ""), "id": meta.get("id", ""), "via": meta.get("via", ""),
                          "sha": hashlib.sha256(data).hexdigest(), "made": meta.get("made", 0), "queued": int(clock()),
                          "expires": meta.get("expires", 0), "held": False})
    return meta.get("id", "")


def unqueue(queue, mac, book=None):
    """Gone from the control node: its record first (a sweep then takes no installer without one for lost), then
    its installer and its marks."""
    if book and os.path.exists(_book_path(book, mac)):
        os.unlink(_book_path(book, mac))
    for x in (".tar", ".waits", ".failed"):
        if os.path.exists(os.path.join(queue, mac + x)):
            os.unlink(os.path.join(queue, mac + x))


SWEEP_GRACE = 60    # seconds an installer without a record stays: enqueue writes the installer, then its record


def sweep(queue, book, clock=time.time, since=None):
    """What is over on the control node, also without a report of the netboot node: past its time (gone), and an
    installer that is not here any more though its netboot node never held it (this control node restarted and
    RAM lost it: only one queued before `since`, when this control node started). One its netboot node could not
    take (failed) goes at its time without a word: that was said. [(mac, record, "expired" | "lost")]."""
    out = []
    now = clock()
    try:
        names = sorted(os.listdir(book))
    except OSError:
        names = []
    for n in names:
        if not n.endswith(".json") or not MAC.match(n[:-5]):
            continue
        mac = n[:-5]
        try:
            rec = json.loads(util.read_text(os.path.join(book, n)))
        except (OSError, ValueError):
            rec = {}
        if not isinstance(rec, dict):
            rec = {}
        if float(rec.get("expires") or 0) < now:
            unqueue(queue, mac, book)
            if not rec.get("failed"):
                out.append((mac, rec, "expired"))
        elif rec.get("held") or rec.get("failed") or os.path.isfile(os.path.join(queue, mac + ".tar")):
            continue
        elif since is None or float(rec.get("queued") or rec.get("made") or 0) < since:
            unqueue(queue, mac, book)
            out.append((mac, rec, "lost"))
    try:
        tars = sorted(os.listdir(queue))
    except OSError:
        tars = []
    for n in tars:          # an installer here without a record (or past its time): its secrets go
        if n.endswith(".tar") and MAC.match(n[:-4]) and not os.path.isfile(_book_path(book, n[:-4])):
            try:
                if now - os.stat(os.path.join(queue, n)).st_mtime < SWEEP_GRACE:
                    continue        # (its record is being written)
            except OSError:
                continue
            unqueue(queue, n[:-4])
    return out


def wait_fetched_by_node(queue, mac, pid, seconds=None, sleep=time.sleep, clock=time.monotonic):
    """(True, "") once the netboot node said it holds this installer (its report: kiwi-netboot waits MAC ID);
    (False, why) when it said it could not take it, or it is gone, or the time is up."""
    end = clock() + (NODE_WAIT if seconds is None else seconds)
    while True:
        try:
            if util.read_text(os.path.join(queue, mac + ".waits")).strip() == pid:
                return True, ""
        except OSError:
            pass
        try:
            return False, util.read_text(os.path.join(queue, mac + ".failed")).strip() or "it could not take it"
        except OSError:
            pass
        if clock() >= end:
            return False, "not within %d minutes (is its machine agent reporting?)" % ((NODE_WAIT if seconds is None else seconds) // 60)
        sleep(3)


def answer_line(key, node, book, drops=(), clock=time.time):
    """The line a netboot node's machine agent is told with its report's answer: the installers it is to hold,
    MAC=checksum each, and MAC=- for one it holds that nothing here names (it drops that); "-": none. Signed
    with its key. Its agent fetches what it does not hold yet and drops what is no longer named."""
    from . import machineagent as agent
    mine = {m: rec for m, rec in booked(book, clock).items() if rec.get("via") == node}
    # (one it could not take is named no more: it does not fetch it again every minute, until a new request)
    listed = sorted("%s=%s" % (m, rec.get("sha", "")) for m, rec in mine.items() if not rec.get("failed"))
    listed += sorted("%s=-" % m for m in set(drops) if m not in mine and MAC.match(m))
    at = int(clock())
    listed = ",".join(listed) or "-"
    return "netboot %d %s %s" % (at, agent.netboot_signature(key, node, at, listed), listed)


ALARMS = ("again", "refused")
ALARMS_KEPT = 3 * 86400             # seconds an alarm is remembered as said: the node names it for two days


def _alarm(book, node, f, clock):
    """A netboot node's `kiwi-netboot again|refused MAC ID NAME TIME ADDRESS`: (mac, record, what) the first time it is
    named, else None. again: a machine's own file was asked for after it went (somebody else may have taken it first);
    refused: asked for by an address whose MAC is not the machine's."""
    if len(f) < 7 or not f[5].isdigit():
        return None
    what, mac, name, at = f[1], f[2], f[4], int(f[5])
    try:
        peer = str(ipaddress.ip_address(f[6]))
    except ValueError:
        peer = ""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name):
        return None                 # (its node writes the machine's name: anything else is no word of it)
    path = os.path.join(book, ".alarms.json")
    try:
        seen = json.loads(util.read_text(path))
        seen = seen if isinstance(seen, dict) else {}
    except (OSError, ValueError):
        seen = {}
    # once a day for each machine, whatever asks how often (an installer that tries again, a device that keeps asking)
    key = " ".join((node, what, mac, time.strftime("%Y-%m-%d", time.gmtime(at))))
    if key in seen:
        return None
    now = clock()
    seen = {k: t for k, t in seen.items() if isinstance(t, (int, float)) and now - t < ALARMS_KEPT}
    seen[key] = now
    os.makedirs(book, mode=0o700, exist_ok=True)
    util.write_text(path, json.dumps(seen, sort_keys=True) + "\n", 0o600)
    return mac, {"name": name, "mac": mac, "via": node, "peer": peer, "at": at, "id": f[3][:64]}, what


def told(queue, book, node, body, clock=time.time):
    """What the netboot node's report says (its kiwi-netboot lines). An installer it holds is marked held and
    gone from here (a restart may go on); one its machine fetched is over; one it held and no longer does (its
    app restarted, or its own time ran out; known when its app listed what it holds: "kiwi-netboot listed") is
    over too; one it could not take is marked failed; a request after a machine's file went, or from an address that
    is not the machine's, is said once (again, refused: _alarm). ([(mac, record, what)] of what changed, [macs it holds
    that nothing here names: it is told to drop them])."""
    text = body.decode(errors="replace") if isinstance(body, bytes) else str(body or "")
    mine = {m: rec for m, rec in booked(book, clock).items() if rec.get("via") == node}
    out, drops, holds, fetched = [], [], set(), set()
    for line in text.splitlines():
        f = line.split()
        if len(f) < 4 or f[0] != "kiwi-netboot" or not MAC.match(f[2]):
            continue
        what, mac, ident = f[1], f[2], f[3]
        rec = mine.get(mac)
        if what in ALARMS:
            alarm = _alarm(book, node, f, clock)
            if alarm:
                out.append(alarm)
        elif what == "waits":
            holds.add(mac)
            if rec is None:
                drops.append(mac)           # nothing here names it: cancelled, past its time, or never from here
            elif rec.get("id") == ident and not rec.get("held"):
                rec["held"] = True
                _book_put(book, mac, rec)
                util.write_text(os.path.join(queue, mac + ".waits"), ident + "\n", 0o600)
                if os.path.exists(os.path.join(queue, mac + ".tar")):
                    os.unlink(os.path.join(queue, mac + ".tar"))     # its secrets: on the netboot node only now
                out.append((mac, rec, "held"))
        elif what == "fetched" and rec is not None and rec.get("id") == ident:
            fetched.add(mac)
            unqueue(queue, mac, book)
            out.append((mac, rec, "fetched"))
        elif what == "failed" and rec is not None and ident == rec.get("sha") and not rec.get("held") \
                and not rec.get("failed"):
            # over for this request: no longer named, its secrets go from here; a new request starts again
            why = " ".join(f[4:])[:200] or "it could not take it"
            rec["failed"] = why
            _book_put(book, mac, rec)
            util.write_text(os.path.join(queue, mac + ".failed"), why + "\n", 0o600)
            if os.path.exists(os.path.join(queue, mac + ".tar")):
                os.unlink(os.path.join(queue, mac + ".tar"))
            out.append((mac, dict(rec, why=why), "failed"))
    listed = any(line.split()[:2] == ["kiwi-netboot", "listed"] for line in text.splitlines())
    for mac, rec in mine.items():       # (only when its app answered: a container that is starting is no word)
        if listed and rec.get("held") and mac not in holds and mac not in fetched:
            unqueue(queue, mac, book)
            out.append((mac, rec, "gone"))
    return out, sorted(set(drops))


def fetch(queue, book, node, mac, clock=time.time):
    """The tar of the installer that waits for `node`'s machine `mac`; None when there is none for it here."""
    rec = booked(book, clock).get(mac)
    if not rec or rec.get("via") != node or rec.get("held") or rec.get("failed"):
        return None
    try:
        data = util.read_bytes(os.path.join(queue, mac + ".tar"))
    except OSError:
        return None
    return data if hashlib.sha256(data).hexdigest() == rec.get("sha") else None


# ---- what a machine's reinstall is at, for the control page and Kiwi (GET /api/machines/NAME/netboot) --------
FETCHED_SHOWN = 3600                # seconds a machine is said to have fetched its installer (it installs itself)
JOB_FAILED_SHOWN = HOURS * 3600     # seconds a job that could not make its installer is said


def said_entry(what, rec, node, clock=time.time):
    """The control node's last word of a machine's reinstall (held, fetched, gone, failed, expired, lost), as
    `states` reads it. No secret: its MAC, its netboot node, times, the reason."""
    node = node or rec.get("via") or ""
    why = {"gone": "%s no longer holds its installer: its netboot app restarted, or its time ran out" % (node or "its netboot node"),
           "lost": "the control node restarted before %s fetched its installer" % (node or "its netboot node"),
           "failed": "%s could not take its installer: %s" % (node or "its netboot node", rec.get("why") or rec.get("failed") or "?"),
           }.get(what, "")
    return {"what": what, "t": round(clock(), 3), "node": node, "mac": rec.get("mac") or "",
            "expires": int(float(rec.get("expires") or 0)), "why": why[:300]}


def job_what(j):
    """reinstall or cancel: what a netboot job was asked (its `module`)."""
    return "cancel" if j.get("module") == "cancel" else "reinstall"


def states(recs, said, jobs, clock=time.time, job_said=None):
    """{machine: {state, until, node, mac, why, at, job}} of the machines whose reinstall over the network is under
    way or ended a short while ago; a machine not in it: none.
      waiting  its installer is being made (`job`), or it waits on the control node for its netboot node
      held     its netboot node holds it: the machine installs itself at its next network boot
      fetched  it fetched its installer and installs itself (for FETCHED_SHOWN)
      failed   it waits for no reinstall any more (`why`): its netboot node could not take the installer or no
               longer holds it, or a restart of the control node lost it (until the time it would have waited);
               or the job that makes it failed (for JOB_FAILED_SHOWN; `job_said(id)`: its log's last line)
    `recs`: booked(), `said`: {machine: said_entry}, `jobs`: the control node's newest jobs, newest first. `until`
    (how long it waits) and `at` (since when): seconds since 1970. `job`: a netboot job for it that waits or runs, or
    the one that failed."""
    now = clock()
    out = {}
    names = {r.get("name") for r in recs.values()} | set(said)
    names |= {j["hosts"][0] for j in jobs if j.get("action") == "netboot" and len(j.get("hosts") or []) == 1}
    for name in sorted(n for n in names if n):
        mine = [j for j in jobs if j.get("action") == "netboot" and j.get("hosts") == [name]]
        busy = next((j for j in mine if j.get("state") in ("waiting", "running")), None)
        rec = max((r for r in recs.values() if r.get("name") == name), key=lambda r: float(r.get("queued") or 0), default=None)
        row = {"state": "none", "until": None, "node": None, "mac": None, "why": None, "at": None, "job": None}
        if rec is not None:
            row.update(state="failed" if rec.get("failed") else "held" if rec.get("held") else "waiting",
                       until=int(float(rec.get("expires") or 0)) or None, node=rec.get("via") or None,
                       mac=rec.get("mac") or None, why=rec.get("failed") or None,
                       at=int(float(rec.get("queued") or rec.get("made") or 0)) or None)
        else:
            # what came last: the control node's word of it, or a job that ended (a cancel: nothing to say)
            last = said.get(name)
            ended = next((j for j in mine if j.get("state") in ("ok", "failed")), None)
            if ended is not None and (last is None or float(ended.get("ended") or 0) >= float(last.get("t") or 0)):
                if (ended.get("state") == "failed" and job_what(ended) == "reinstall"
                        and now - float(ended.get("ended") or 0) < JOB_FAILED_SHOWN):
                    row.update(state="failed", job=ended.get("id"), at=int(float(ended.get("ended") or 0)) or None,
                               why=(job_said(ended.get("id")) if job_said else "") or "its installer could not be made")
            elif last is not None:
                base = {"node": last.get("node") or None, "mac": last.get("mac") or None, "at": int(last.get("t") or 0) or None}
                if last.get("what") == "fetched" and now - float(last.get("t") or 0) < FETCHED_SHOWN:
                    row.update(state="fetched", **base)
                elif last.get("what") in ("gone", "lost") and now < float(last.get("expires") or 0):
                    row.update(state="failed", why=last.get("why") or None, **base)
        if busy is not None:
            row["job"] = busy.get("id")
            if job_what(busy) == "reinstall":       # a new request: its installer is being made
                row.update(state="waiting", why=None, until=None, at=None)
        if row["state"] != "none" or row["job"]:
            out[name] = row
    return out


# ---- a running UEFI machine starts from the network once (BootNext); its disk stays first -------------
BOOT_NEXT = r"""set -u
[ -d /sys/firmware/efi ] || { echo "kiwi-bootnext bios"; exit 0; }
command -v efibootmgr >/dev/null 2>&1 || { echo "kiwi-bootnext no-efibootmgr"; exit 0; }
if [ "%(on)s" = 1 ]; then
    e=$(efibootmgr -v 2>/dev/null | grep -i 'MAC(%(mac)s' | grep -i 'IPv4' | grep -v -i 'Uri(' | head -n 1 \
        | sed -n 's/^Boot\([0-9A-Fa-f]\{4\}\).*/\1/p')
    [ -n "$e" ] || { echo "kiwi-bootnext none"; exit 0; }
    efibootmgr --bootnext "$e" >/dev/null && echo "kiwi-bootnext $e"
else
    efibootmgr --delete-bootnext >/dev/null 2>&1; echo "kiwi-bootnext off"
fi
"""


def boot_next_script(mac, on=True):
    return BOOT_NEXT % {"on": 1 if on else 0, "mac": mac.replace(":", "").lower()}


def boot_next(host, mac, on=True, restart=False, run=None, say=util.say):
    """A one-time BootNext to the machine's network boot (its PXE entry for that MAC), when it runs and has
    UEFI: its next start installs it, and its disk stays first in its boot order. `restart`: now."""
    try:
        tgt = remote.reach(host)
        out = (run or remote.run)(tgt, boot_next_script(mac, on), timeout=60).decode(errors="replace")
    except KiwiError as e:
        if on:
            say("%s does not answer (%s): start it from the network yourself, or it installs itself at its next "
                "network boot" % (host.name, str(e)[:120]))
        return None
    m = re.search(r"kiwi-bootnext (\S+)", out)
    what = m.group(1) if m else ""
    if not on:
        return what
    if re.fullmatch(r"[0-9A-Fa-f]{4}", what):
        say("%s starts from the network once at its next start (BootNext Boot%s); its disk stays first" % (host.name, what))
    elif what == "bios":
        say("%s has BIOS firmware: it starts from the network only when its boot order puts the network first, or "
            "when it is chosen in its boot menu once" % host.name)
    else:
        say("%s has no network boot entry for %s (efibootmgr): turn on the network boot (PXE) in its firmware, or "
            "choose it in its boot menu once" % (host.name, mac))
    if restart:
        (run or remote.run)(tgt, "systemctl reboot --no-block", timeout=60)
        say("%s restarts" % host.name)
    return what

