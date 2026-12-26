#!/usr/bin/env python3
"""Write card… on a lab VM (backlog 542): ONLY on a throwaway VM whose USB card reader holds a card nobody needs.

    card-lab.py SSH_CONFIG HOST IMAGE.img.xz [CASE ...]

SSH_CONFIG names HOST (root by key, its host key pinned); the VM has a USB disk that lsblk lists as an SD card reader
(`-global scsi-hd.vendor=Generic -global scsi-hd.product=SD/MMC` on QEMU's command line, removable), a virtio data disk
mounted at /mnt/data, sudo, udisks2 and python3-gi. IMAGE: a made-up board image. Its cases, all by default:

  list      what is offered: the card, nothing internal; the card's by-id name, size, serial, what is on it
  refused   the card mounted elsewhere, a disk of the network's record, not as it was shown: nothing written (its first MiB
            the same before and after)
  write     written in the machine over its SSH (card.write_on), read back; the card's first bytes are the image's
  cut       the same write cut off half way (ssh killed): the card has no partition table left
  here      written on the VM itself through UDisks2 (card.write_here, as Kiwi Server on a PC), the card's partition
            automounted by udisksctl first (it is unmounted), read back

The card is erased in every case but list."""
import hashlib
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import card, remote, util  # noqa: E402

CONF, HOST, IMAGE = sys.argv[1:4]
CASES = sys.argv[4:] or ["list", "refused", "write", "cut", "here"]
remote.ssh_opts = lambda identities=True: ["-F", CONF]      # (the lab's own config: key, pinned host key, jump)
remote._strict = remote._reused = lambda opts: opts
results = []


def on(script, data=None):
    return subprocess.run(["ssh", "-F", CONF, HOST, script], input=data, capture_output=True, check=False)


def said(ok, what):
    results.append((ok, what))
    print("%s  %s" % ("ok  " if ok else "FAIL", what), flush=True)


def the_card():
    got = card.drives(*card.probe_on(HOST), need=card.unpacked_size(IMAGE))
    return got, next((d for d in got if d["kind"] == "card"), None)


def first_mib(dev):
    return on("dd if=%s bs=1M count=1 iflag=direct status=none | sha256sum | cut -c1-16" % dev).stdout.decode().strip()


def raw_sum():
    h = hashlib.sha256()
    g = card.image_chunks(IMAGE, card.unpacked_size(IMAGE))
    for chunk in g:
        h.update(chunk)
    return h.hexdigest()


total = card.unpacked_size(IMAGE)
RAW = raw_sum()
found, d = the_card()
if d is None:
    sys.exit("no SD card in %s's reader: %s" % (HOST, json.dumps(found)))
print("%s: %s, %s, %s, serial %s; image %s unpacks to %d bytes, SHA-256 %s" % (HOST, d["name"], d["id"], d["size_said"], d["serial"],
                                                                                os.path.basename(IMAGE), total, RAW))

if "list" in CASES:
    said([x["name"] for x in found] == [d["name"]], "only the card is listed, no internal disk: %s" % [x["name"] for x in found])
    said(d["refused"] == "" and d["ask"] == "", "a plain SD card: refused %r, asked %r" % (d["refused"], d["ask"]))
    print("    on it: %s" % card.on_it(d))

def old_card(dev):
    """An old card's contents: a partition table, a FAT file system OLDCARD, as the kernel sees it now."""
    on("printf 'label: dos\\nstart=2048, type=c\\n' | sfdisk -q %s && partprobe %s && udevadm settle && mkfs.vfat -n OLDCARD %s1 >/dev/null "
       "&& udevadm settle" % (dev, dev, dev))


if "refused" in CASES:
    old_card(d["dev"])
    _f, d = the_card()
    before = first_mib(d["dev"])
    mounted = on("mkdir -p /srv/c542 && mount %s1 /srv/c542" % d["dev"]).returncode == 0
    said(mounted, "the card's partition mounted at /srv/c542 (not a desktop's automount)")
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"])
        said(False, "mounted at /srv/c542: written")
    except util.KiwiError as e:
        said("Mounted at /srv/c542" in str(e), "mounted elsewhere: %s" % e)
    on("umount /srv/c542; rmdir /srv/c542")
    known = card.known_names({"hosts": {"lime": {"mounts": [{"device": d["id"], "at": "/mnt/backup"}]}}})
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"], known=known)
        said(False, "a disk of the record: written")
    except util.KiwiError as e:
        said("A disk of the network (lime)" in str(e), "a disk of the network's record: %s" % e)
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as="0" * 16)
        said(False, "not as shown: written")
    except util.KiwiError as e:
        said("not as it was shown" in str(e), "not as it was shown: %s" % e)
    try:
        card.write(IMAGE, "/dev/disk/by-id/virtio-C542DATA", tgt=HOST, where=HOST)
        said(False, "the data disk: written")
    except util.KiwiError as e:
        said("is no SD card or USB drive there" in str(e), "the VM's data disk (not offered at all): %s" % e)
    said(first_mib(d["dev"]) == before, "the card's first MiB is as it was: %s" % before)


def written_as_image():
    back = on("dd if=%s bs=1M iflag=direct,count_bytes count=%d status=none | sha256sum | cut -d' ' -f1" % (d["dev"], total)).stdout.decode().strip()
    return back == RAW, back


if "write" in CASES:
    _f, d = the_card()
    began = time.time()
    done = card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"],
                      progress=lambda n, t: print("    %d %%" % (n * 100 // t), flush=True) if n == t or n * 100 // t % 25 == 0 else None)
    said(done["raw"] == RAW, "written and read back over SSH in %.0f s: %s" % (time.time() - began, done["raw"][:16]))
    ok, back = written_as_image()
    said(ok, "the card holds the image, read again: %s" % back[:16])
    labels = on("partprobe %s 2>/dev/null; udevadm settle; lsblk -no NAME,LABEL %s" % (d["dev"], d["dev"])).stdout.decode()
    said("armbi_root" in labels, "its partitions: %s" % " ".join(labels.split()))

if "cut" in CASES:
    _f, d = the_card()
    real = subprocess.Popen

    class Cut:
        """ssh's stdin: the connection killed once 100 MB went through it (a line cut, a laptop shut)."""
        def __init__(self, p):
            self.p, self.inner, self.n = p, p.stdin, 0

        def write(self, b):
            self.n += len(b)
            if self.n > 100 * 2 ** 20:
                self.p.kill()
                self.p.wait()
            return self.inner.write(b)

        def close(self):
            self.inner.close()

    def popen(argv, **kw):
        p = real(argv, **kw)
        if "kiwi-card start" in argv[-1]:
            p.stdin = Cut(p)
        return p
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"], popen=popen)
        said(False, "the cut write ended as written")
    except util.KiwiError as e:
        said("broke off" in str(e), "cut off: %s" % e)
    time.sleep(3)
    table = on("sfdisk -d %s" % d["dev"])
    zero = on("cmp -n 1048576 %s /dev/zero" % d["dev"]).returncode == 0
    said(zero and table.returncode != 0, "no partition table left (first MiB zero: %s; sfdisk: %s)" % (
        zero, (table.stderr.decode().strip().splitlines() or ["a table"])[-1]))

if "here" in CASES:
    # the same tree and image on the VM, and card.write there as Kiwi Server runs it on a PC: through UDisks2
    on("rm -rf /root/c542 && mkdir -p /root/c542")
    tar = subprocess.run(["tar", "-C", ROOT, "-cf", "-", "lib"], capture_output=True, check=True).stdout
    on("tar -C /root/c542 -xf -", tar)
    subprocess.run(["scp", "-q", "-F", CONF, IMAGE, "%s:/root/c542/image.img.xz" % HOST], check=True)
    _f, d = the_card()
    # an old card again, automounted as a desktop does (udisksctl: UDisks2 mounts it under /media)
    old_card(d["dev"])
    on("udisksctl mount --no-user-interaction -b %s1" % d["dev"])
    _f, d = the_card()
    print("    the card now: %s; to unmount: %s" % (card.on_it(d), d["unmount"]))
    script = ("import sys; sys.path.insert(0, '/root/c542/lib'); from kiwiserver import card; "
              "d = [x for x in card.drives(*card.here()) if x['kind'] == 'card'][0]; "
              "r = card.write('/root/c542/image.img.xz', d['id'], seen_as=d['seen']); print('kiwi-lab', r['raw'], d['unmount'])")
    r = on("python3 -c %s" % json.dumps(script))
    line = next((l for l in r.stdout.decode().splitlines() if l.startswith("kiwi-lab ")), "")
    said(r.returncode == 0 and RAW in line, "written and read back through UDisks2: %s %s" % (
        line or "", (r.stderr.decode().strip().splitlines() or [""])[-1]))
    ok, back = written_as_image()
    said(ok and d["unmount"] != [], "the card holds the image, read again: %s (unmounted first: %s)" % (back[:16], d["unmount"]))
    on("rm -rf /root/c542")

bad = [w for ok, w in results if not ok]
print("%d ok, %d failed" % (len(results) - len(bad), len(bad)))
sys.exit(1 if bad else 0)
