"""Fedora CoreOS PXE installer and its authenticated Ignition download."""
import base64
import hashlib
import json
import os
import tempfile
from urllib.parse import urlparse

from ... import iso as isomod, util
from ...util import KiwiError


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


def coreos_piece(tc, host, ign_path, cache_dir, mac, https, ca_pem):
    """A CoreOS or uCore machine: Fedora CoreOS's live PXE system installs it, as its install media do. Its
    live Ignition (made by `pxe customize`, with everything the install needs) is its own file, fetched by
    Ignition over HTTPS: the public stub tells it where, the checksum, and the network's CA."""
    from ...netboot import bootif, consoles, scripts, shared
    arts, release = fcos_pxe(tc, host.cfg["coreos"]["stream"], cache_dir)
    stock = fcos_pxe_files(tc, host.cfg["coreos"]["stream"], cache_dir, arts)["initramfs"]
    # the options of its install media, without their power-off: the machine starts from its disk afterwards
    # (the netboot node answers it no more), as nobody has to take a stick out
    with tempfile.TemporaryDirectory(dir=util.parent(ign_path)) as work:
        opts, mid = isomod.customize_args(tc, host, ign_path, work, poweroff=False)
        custom = os.path.join(work, host.name + ".pxe-initramfs.img")
        tail, stub_ign, stub_img = (os.path.join(work, host.name + x) for x in (".pxe-own.img", ".pxe-stub.ign", ".pxe-stub.img"))
        tc.run(["coreos-installer", "pxe", "customize"] + opts + ["-o", custom, stock],
               mounts=[util.parent(ign_path), cache_dir])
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
    kargs = ["coreos.live.rootfs_url=@BASE@/%s" % shared(arts["rootfs"]["location"]),
             "ignition.firstboot", "ignition.platform.id=metal", bootif(mac), "console=tty0"]
    kargs += consoles(["console=%s" % host.cfg["coreos"]["console"]] if host.cfg["coreos"].get("console") else [])
    ipxe, grub = scripts(host, "Fedora CoreOS %s" % release, shared(arts["kernel"]["location"]), kargs,
                         [("main", shared(arts["initramfs"]["location"])), ("stub", "m/%s/stub.img" % mac)])
    return {"boot.ipxe": ipxe, "grub.cfg": grub, "id": mid, "loader": "fedora", "https": https,
            "efi": {"rootfs": arts["rootfs"]["location"]},
            "public": {"stub.img": stub_bytes}, "secret": {"live.ign": own},
            "fetch": [{"url": arts[k]["location"], "sha256": arts[k]["sha256"]} for k in ("kernel", "initramfs", "rootfs")]}
