"""Netboot: a machine at home reinstalls itself from the network (docs/design/local-first.md, 2).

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

    piece(...)   the machine's installer for the netboot node: its scripts, piece.json, its files
    tar(piece)   as the node's `netboot.py put MAC` takes it
"""
import base64
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import subprocess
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
HTTPS_PORT = 8443   # the netboot app's https_port, by default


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
        raise KiwiError("%s: the netboot app needs its machine's static LAN address (network.address): the installers "
                        "fetch a machine's own file from it over HTTPS, and its certificate names it" % node.name)
    port = int(((node.module_settings or {}).get("netboot") or {}).get("https_port") or HTTPS_PORT)
    return "https://%s:%d" % (at, port)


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
    os.makedirs(cache_dir, exist_ok=True)
    stock = _fetch(tc, arts["initramfs"]["location"], os.path.join(cache_dir, os.path.basename(urlparse(
        arts["initramfs"]["location"]).path)), arts["initramfs"]["sha256"], cache_dir)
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
             "ignition.firstboot", "ignition.platform.id=metal", "console=tty0"]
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
    r = tc.run(["curl", "-fsSL", "--retry", "3", base + "SHA256SUMS"], mounts=[cache_dir], capture=True)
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
        "-C %s && rm -f /tmp/kiwi-server.tar && kill-all-dhcp; netcfg\n" % (debian_t.CDROM_DIR, folder, debian_t.CDROM_DIR))
    # public: the network's CA among the installer's certificates (its wget checks the netboot node's against them)
    h = ca_hash(ca_pem)
    stub = gzip.compress(newc([("etc", None, 0o755), ("etc/ssl", None, 0o755), ("etc/ssl/certs", None, 0o755),
                               ("etc/ssl/certs/%s.0" % h, ca_pem, 0o644)]), 9)
    url = {k: base + w for k, w in want.items()}
    kargs = debian_t.KERNEL_ARGS.split() + ["url=%s/m/%s/preseed.cfg" % (https, mac)] + consoles(d.get("kernel_arguments")) + ["---"]
    ipxe, grub = scripts(host, "Debian %s" % (d.get("release") or "stable"), shared(url["kernel"]), kargs,
                         [("initrd", shared(url["initrd"])), ("stub", "m/%s/stub.img" % mac)])
    return {"boot.ipxe": ipxe, "grub.cfg": grub, "id": mid, "loader": "debian", "https": https,
            "efi": {"shim": url["shim"], "grub": url["grub"]},
            "public": {"stub.img": stub}, "secret": {"preseed.cfg": own_preseed.encode(), "kiwi-server.tar": raw.getvalue()},
            "fetch": [{"url": url[k], "sha256": sums[want[k]]} for k in ("kernel", "initrd", "shim", "grub")]}


EFI_ARCH = {"amd64": "x64", "arm64": "aa64"}


def tar(host, piece, hours=HOURS, clock=time.time, mac="", via=""):
    """The tar `netboot.py put` takes: its two scripts, piece.json, its public files and its own (secret) files."""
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


# ---- with a control node: it keeps the installer, the netboot node's machine agent fetches it ----------
NODE_WAIT = 180     # seconds a restart waits for the netboot node to have fetched the installer


def enqueue(queue, mac, data):
    """The control node keeps a machine's installer for its netboot node (in RAM: `queue` is the control
    node's run folder): <mac>.tar. Its id."""
    os.makedirs(queue, mode=0o700, exist_ok=True)
    for x in (".waits",):
        if os.path.exists(os.path.join(queue, mac + x)):
            os.unlink(os.path.join(queue, mac + x))
    util.write_bytes(os.path.join(queue, mac + ".tar"), data, 0o600)
    return meta_of(data).get("id", "")


def unqueue(queue, mac):
    for x in (".tar", ".waits"):
        if os.path.exists(os.path.join(queue, mac + x)):
            os.unlink(os.path.join(queue, mac + x))


def queued(queue, clock=time.time):
    """{mac: (piece.json, checksum of the tar)} of what waits on the control node; past their time: gone."""
    out = {}
    try:
        names = sorted(os.listdir(queue))
    except OSError:
        return out
    for n in names:
        if not n.endswith(".tar") or not MAC.match(n[:-4]):
            continue
        p = os.path.join(queue, n)
        try:
            data = util.read_bytes(p)
        except OSError:
            continue
        meta = meta_of(data)
        if not meta or float(meta.get("expires") or 0) < clock():
            unqueue(queue, n[:-4])
            continue
        out[n[:-4]] = (meta, hashlib.sha256(data).hexdigest())
    return out


def wait_fetched_by_node(queue, mac, pid, seconds=None, sleep=time.sleep, clock=time.monotonic):
    """True once the netboot node said it holds this installer (its report: kiwi-netboot waits MAC ID)."""
    end = clock() + (NODE_WAIT if seconds is None else seconds)
    while True:
        try:
            if util.read_text(os.path.join(queue, mac + ".waits")).strip() == pid:
                return True
        except OSError:
            pass
        if clock() >= end:
            return False
        sleep(3)


def answer_line(key, node, queue, clock=time.time):
    """The line a netboot node's machine agent is told with its report's answer: the installers that wait for
    it, MAC=checksum each ("-": none), signed with its key. Its agent fetches what it does not hold yet and
    drops what is no longer named."""
    from . import machineagent as agent
    mine = sorted("%s=%s" % (m, sha) for m, (meta, sha) in queued(queue, clock).items() if meta.get("via") == node)
    at = int(clock())
    listed = ",".join(mine) or "-"
    return "netboot %d %s %s" % (at, agent.netboot_signature(key, node, at, listed), listed)


def told(queue, node, body, clock=time.time):
    """What the netboot node's report says (its kiwi-netboot lines): an installer it holds is marked (a
    restart may go on), one fetched by its machine is gone from here. [(mac, name, what)] of what changed."""
    out = []
    mine = {m: meta for m, (meta, _sha) in queued(queue, clock).items() if meta.get("via") == node}
    for line in body.decode(errors="replace").splitlines() if isinstance(body, bytes) else body.splitlines():
        f = line.split()
        if len(f) < 5 or f[0] != "kiwi-netboot" or f[2] not in mine or mine[f[2]].get("id") != f[3]:
            continue
        mac, meta = f[2], mine[f[2]]
        if f[1] == "waits":
            p = os.path.join(queue, mac + ".waits")
            if not os.path.isfile(p):
                util.write_text(p, meta.get("id", "") + "\n", 0o600)
                out.append((mac, meta.get("name", ""), "waits"))
        elif f[1] == "fetched":
            unqueue(queue, mac)
            out.append((mac, meta.get("name", ""), "fetched"))
    return out


def fetch(queue, node, mac, clock=time.time):
    """The tar of the installer that waits for `node`'s machine `mac`; None when there is none for it."""
    got = queued(queue, clock).get(mac)
    if not got or got[0].get("via") != node:
        return None
    return util.read_bytes(os.path.join(queue, mac + ".tar"))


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

