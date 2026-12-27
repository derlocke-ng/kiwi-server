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
  unmount   an old card automounted there by UDisks2, written over SSH: the automount is unmounted there first
  report    the machine's own report (facts.PROBE, as its agent sends it) shows the card with the same mark as the
            writer's look: a card picked on the page is written
  open      the card held through the write: half way, opening it alone is refused there, and a second write of it
            writes nothing; the first one ends written and read back
  stop      the write there stopped half way (its writer sent SIGTERM, as Stop does): the card has no partition table
            left, neither at its start nor at its end
  swap      another card under the same name (CARD_SWAP: a command that takes the card out and puts another in with the
            same serial and size, its bytes 0xa5): a write with the first card's mark writes nothing to it; then the
            card swapped back the same way half way through a write: the write stops, and the card that came in is
            untouched. Last, as it leaves the second card in

The card is erased in every case but list and report."""
import hashlib
import os
import subprocess
import sys
import tempfile
import shlex
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import card, remote, util  # noqa: E402

CONF, HOST, IMAGE = sys.argv[1:4]
CASES = sys.argv[4:] or ["list", "refused", "write", "unmount", "report", "open", "cut", "stop", "here"] + (
    ["swap"] if os.environ.get("CARD_SWAP") else [])
remote.ssh_opts = lambda identities=True: ["-F", CONF]      # (the lab's own config: key, pinned host key, jump)
remote._strict = remote._reused = lambda opts: opts
results = []
# Only the disposable reader recorded for this drill. Never take the first drive that happens to look like a card.
with open(os.path.join(ROOT, "tests", "lsblk", "vm-plain.txt")) as fh:
    expected, = card.drives(*card.parse_probe(fh.read()))
pinned = None


def on(script, data=None):
    return subprocess.run(["ssh", "-F", CONF, HOST, script], input=data, capture_output=True, check=False)


def said(ok, what):
    results.append((ok, what))
    print("%s  %s" % ("ok  " if ok else "FAIL", what), flush=True)
    if not ok:
        sys.exit(1)


def the_card():
    got = card.drives(*card.probe_on(HOST), need=card.unpacked_size(IMAGE))
    if len(got) != 1:
        sys.exit("expected only the lab card")
    d = card.pick(got, expected["id"])
    card.allowed(d)
    if (d["kind"] != "card" or d["serial"] != expected["serial"] or d["size"] != expected["size"] or
            not d["diskseq"] or not d["boot_id"] or not d["number"]):
        sys.exit("not the lab card")
    if pinned and any(d[k] != pinned[k] for k in ("dev", "number", "boot_id", "diskseq")):
        sys.exit("the lab card changed")
    return got, d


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
pinned = d
print("%s: %s, %s, %s, serial %s; image %s unpacks to %d bytes, SHA-256 %s" % (HOST, d["name"], d["id"], d["size_said"], d["serial"],
                                                                                os.path.basename(IMAGE), total, RAW))

if "list" in CASES:
    said([x["name"] for x in found] == [d["name"]], "only the card is listed, no internal disk: %s" % [x["name"] for x in found])
    said(d["refused"] == "" and d["ask"] == "", "a plain SD card: refused %r, asked %r" % (d["refused"], d["ask"]))
    print("    on it: %s" % card.on_it(d))

def old_card():
    """Make the old layout on a file. Only the checked writer ever formats the card."""
    _, drive = the_card()
    result = on(r"""set -eu
image=$(mktemp)
trap 'rm -f "$image"' EXIT
truncate -s 32M "$image"
printf 'label: dos\nstart=2048, type=c\n' | sfdisk -q "$image" >&2
mkfs.vfat --offset 2048 -n OLDCARD "$image" >&2
cat "$image"
""")
    said(result.returncode == 0 and len(result.stdout) == 32 << 20, "old card image made")
    with tempfile.NamedTemporaryFile(suffix=".img") as fh:
        fh.write(result.stdout)
        fh.flush()
        card.write(fh.name, drive["id"], tgt=HOST, where=HOST, seen_as=drive["seen"])
    said(on("udevadm settle").returncode == 0, "old card ready")
    _, now = the_card()
    said(any(p["label"] == "OLDCARD" for p in now["parts"]), "the old card's FAT partition")


if "refused" in CASES:
    old_card()
    _f, d = the_card()
    before = first_mib(d["dev"])
    mounted = on("mkdir -p /srv/c542 && mount %s1 /srv/c542" % d["dev"]).returncode == 0
    said(mounted, "the card's partition mounted at /srv/c542 (not a desktop's automount)")
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"])
        said(False, "mounted at /srv/c542: written")
    except util.KiwiError as e:
        said("Mounted at /srv/c542" in str(e), "mounted elsewhere: %s" % e)
    said(on("umount /srv/c542 && rmdir /srv/c542").returncode == 0, "unmounted")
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
        card.write(IMAGE, "/dev/disk/by-id/virtio-C542DATA", tgt=HOST, where=HOST, seen_as=d["seen"])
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
    said(on("rm -rf /root/c542 && mkdir -p /root/c542").returncode == 0, "folder made")
    tar = subprocess.run(["tar", "-C", ROOT, "-cf", "-", "lib"], capture_output=True, check=True).stdout
    said(on("tar -C /root/c542 -xf -", tar).returncode == 0, "tree unpacked")
    subprocess.run(["scp", "-q", "-F", CONF, IMAGE, "%s:/root/c542/image.img.xz" % HOST], check=True)
    _f, d = the_card()
    # an old card again, automounted as a desktop does (udisksctl: UDisks2 mounts it under /media)
    old_card()
    said(on("udisksctl mount --no-user-interaction -b %s1" % d["dev"]).returncode == 0, "mounted by UDisks2")
    _f, d = the_card()
    print("    the card now: %s; to unmount: %s" % (card.on_it(d), d["unmount"]))
    script = ("import sys; sys.path.insert(0, '/root/c542/lib'); from kiwiserver import card; "
              "d = card.pick(card.drives(*card.here()), %r); " % d["id"] +
              "r = card.write('/root/c542/image.img.xz', d['id'], seen_as=%r); print('kiwi-lab', r['raw'], d['unmount'])" % d["seen"])
    r = on("python3 -c %s" % shlex.quote(script))
    line = next((l for l in r.stdout.decode().splitlines() if l.startswith("kiwi-lab ")), "")
    said(r.returncode == 0 and RAW in line, "written and read back through UDisks2: %s %s" % (
        line or "", (r.stderr.decode().strip().splitlines() or [""])[-1]))
    ok, back = written_as_image()
    said(ok and d["unmount"] != [], "the card holds the image, read again: %s (unmounted first: %s)" % (back[:16], d["unmount"]))
    on("rm -rf /root/c542")

if "unmount" in CASES:
    # an old card automounted on the machine (as its desktop does), written over SSH: unmounted there first
    old_card()
    _f, d = the_card()
    said(on("udisksctl mount --no-user-interaction -b %s1" % d["dev"]).returncode == 0, "mounted by UDisks2 there")
    _f, d = the_card()
    done = card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"])
    ok, back = written_as_image()
    said(done["raw"] == RAW and ok and d["unmount"] != [] and on("findmnt -S %s1" % d["dev"]).returncode != 0,
         "written over SSH after its automount %s was unmounted there: %s" % (d["unmount"], back[:16]))

if "report" in CASES:
    # the card as the machine's agent reports it (the page lists that) against the writer's own look right now
    from kiwiserver import facts  # noqa: E402
    _f, d = the_card()
    r = on("sh -c %s" % shlex.quote(facts.PROBE))
    cards = facts.parse(r.stdout.decode(errors="replace")).get("cards") or []
    shown = next((x for x in cards if x["id"] == d["id"]), None)
    said(shown is not None and shown["seen"] == d["seen"] and shown["diskseq"] == d["diskseq"],
         "the report's card is the look's: mark %s, %s; disk sequence %s" % (
             (shown or {}).get("seen"), d["seen"], d["diskseq"]))

if "open" in CASES:
    _f, d = the_card()
    while_open = []

    def half_way(n, t):
        if while_open or n * 2 < t:
            return
        alone = on("python3 -c %s" % shlex.quote("import os; os.open(%r, os.O_RDWR | os.O_EXCL)" % d["dev"]))
        while_open.append(alone.returncode != 0 and b"Device or resource busy" in alone.stderr)
        try:
            card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"])
            while_open.append("written twice")
        except util.KiwiError as e:
            while_open.append(str(e))
    done = card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"], progress=half_way)
    said(while_open[:1] == [True], "half way, the card cannot be opened alone there (EBUSY)")
    said(len(while_open) == 2 and "nothing was written" in while_open[1], "a second write meanwhile: %s" % while_open[1:])
    ok, back = written_as_image()
    said(done["raw"] == RAW and ok, "the first write ended written and read back: %s" % back[:16])

if "stop" in CASES:
    _f, d = the_card()
    stopped = []

    def stop(n, t):
        if not stopped and n * 3 >= t:          # ([_] keeps pkill from matching its own shell)
            stopped.append(on("pkill -TERM -f '[_]receive[(][)]'").returncode)
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"], progress=stop)
        said(False, "the stopped write ended as written")
    except util.KiwiError as e:
        said(stopped == [0] and "interrupted" in str(e) and "partition table was cleared" in str(e), "stopped there: %s" % e)
    ends = on("cmp -n 1048576 %s /dev/zero && dd if=%s bs=1M skip=$(( $(blockdev --getsize64 %s) / 1048576 - 1 )) count=1 "
              "status=none | cmp -n 1048576 - /dev/zero" % (d["dev"], d["dev"], d["dev"]))
    said(ends.returncode == 0, "its first and last MiB are zero")

if "swap" in CASES:
    _f, d = the_card()
    pattern = hashlib.sha256(b"\xa5" * (64 << 20)).hexdigest()

    def swap():
        r = subprocess.run(os.environ["CARD_SWAP"], shell=True, capture_output=True)
        time.sleep(5)
        return r.returncode == 0

    def untouched(dev):
        got = on("dd if=%s bs=1M count=64 iflag=direct status=none | sha256sum | cut -d' ' -f1" % dev).stdout.decode().strip()
        tail = on("dd if=%s bs=1M skip=$(( $(blockdev --getsize64 %s) / 1048576 - 64 )) count=64 iflag=direct status=none | "
                  "sha256sum | cut -d' ' -f1" % (dev, dev)).stdout.decode().strip()
        return got == pattern and tail == pattern
    said(swap(), "another card in the reader, the same serial and size")
    pinned = None
    _f, other = the_card()
    said(other["diskseq"] != d["diskseq"] and other["id"] == d["id"], "the same name %s, disk sequence %s, before %s" % (
        other["id"], other["diskseq"], d["diskseq"]))
    try:
        card.write(IMAGE, d["id"], tgt=HOST, where=HOST, seen_as=d["seen"])
        said(False, "written with the first card's mark")
    except util.KiwiError as e:
        said("not as it was shown" in str(e), "with the first card's mark: %s" % e)
    said(untouched(other["dev"]), "the card that came in is untouched")
    swapped = []

    def half_way(n, t):
        if not swapped and n * 2 >= t:
            swapped.append(swap())
    try:
        card.write(IMAGE, other["id"], tgt=HOST, where=HOST, seen_as=other["seen"], progress=half_way)
        said(False, "the write went on onto the card that came in")
    except util.KiwiError as e:
        said(swapped == [True] and "half written" in str(e), "swapped half way: %s" % e)
    _f, third = the_card()
    said(third["diskseq"] not in (d["diskseq"], other["diskseq"]) and untouched(third["dev"]),
         "the card that came in half way is untouched (disk sequence %s)" % third["diskseq"])

bad = [w for ok, w in results if not ok]
print("%d ok, %d failed" % (len(results) - len(bad), len(bad)))
sys.exit(1 if bad else 0)
