#!/usr/bin/env python3
"""A machine with a data disk, installed anew from its own install media (docs/design/disks.md): one virtual machine on
the VM host of data-disk-vm.py, with an app that keeps a file on the data disk.

    tests/drills/data-disk-anew.py debian13|debian12     every step below, in that order (about 100 minutes)
    tests/drills/data-disk-anew.py down                  the VM and its disks are gone
    KIWI_DRILL_RUNTIME=docker tests/drills/data-disk-anew.py debian13      the apps run with docker (else podman)

  install  install media made by `build` (disk: auto): the installer takes the system disk, never the data disk. The
           system disk is encrypted with the media's one-time password; at its first start the machine encrypts the data disk
  first    the first apply: the one-time password is replaced, the data disk bound, and an app whose folder is on it starts
  late     a restart while the Tang server is off: the app does not start and nothing is written at the disk's place;
           the Tang server comes back: the disk opens and the app runs, nobody asked
  wrong    the disks change places, and media that name the system disk as it was called before: the installer stops,
           says why, and the data disk is byte for byte as it was
  alone    the system disk is not there (it failed) and the media say disk: auto: the installer does not take the data disk
           for the one disk of the machine, it stops, and the data disk is byte for byte as it was
  anew     media made again (disk: auto): installed on the system disk. The role brings Clevis, which a new installation has
           not. The data disk is listed first now and opens with the password on record: the one-time password goes from the
           system disk all the same. The app has its file
  away     installed anew once more with the Tang server off: the apply stops and says so, `unlock --data` opens the
           disk with the LUKS password of the installation before, and the apply goes through
  error    a disk that gives read errors where its filesystem lies: the apply stops, nothing is written to it
  rotate   `rotate luks`: the system disk and the data disk have the new LUKS password, the old one opens neither
  erase    `remove --erase`, twice from the same state. With the data disk attached: its key slots go too. With it not
           attached: it is byte for byte as it was, and the LUKS password that opens it is set aside, not deleted

Stood in for: the Tang server runs on the VM (its keys are put back after each installation, as if it were another
machine), at an address of the VM's own; the drill hands its Clevis tree over (unlock.data_disks). The system disk is
not bound to it: the drill types its LUKS password at each start, over SSH in the boot system (`unlock --manual`).
"""
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("data_disk_vm", os.path.join(HERE, "data-disk-vm.py"))
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
on, vm, kiwi, say, check, wait, V, VM, D, HOST, FLEET, S, T = (d.on, d.vm, d.kiwi, d.say, d.check, d.wait, d.V, d.VM, d.D, d.HOST, d.FLEET, d.S, d.T)
TANG = "10.77.0.1"                  # the stand-in Tang server's address, the VM's own
KEYS = os.path.join(S, "tang-keys.tar")
AT = "/mnt/data"
APP, UNIT = "cache", "kn-cache-docker"
ISO12 = "https://cdimage.debian.org/cdimage/archive/12.12.0/amd64/iso-cd/debian-12.12.0-amd64-netinst.iso"
DATA = "/dev/disk/by-id/virtio-KIWIDATA1"


def secret(name):
    try:
        with open(os.path.join(S, "fleet", "secrets", "luks", HOST + "." + name)) as f:
            return f.read().strip()
    except OSError:
        return ""


def network(release):
    """A network of one machine that runs an app with its folder on the data disk."""
    import yaml
    d.make_fleet("debian13")
    doc = yaml.safe_load(open(FLEET))
    doc["hosts"][HOST] = {
        "role": "node", "target": "debian", "network": {"dhcp": True}, "disk": "auto", "install": {"on_done": "poweroff"},
        "debian": dict({"encrypt": True, "kernel_arguments": ["console=tty0", "console=ttyS0,115200n8"]},
                       **({"release": "bookworm", "iso_url": ISO12} if release == "debian12" else {})),
        "unlock": {"ssh": True, "rings": ["home"], "via": {"home": "http://%s:7500" % TANG}},
        "mounts": ["%s %s xfs" % (DATA, AT)], "updates": {"enabled": False},
        "node": {"vpn": False, "modules": ["reverse-proxy", APP], APP: {"data_dir": AT + "/cache", "registries": ["docker.io"], "apt": False, "files": False}}}
    if os.environ.get("KIWI_DRILL_RUNTIME"):
        doc["hosts"][HOST]["node"]["runtime"] = os.environ["KIWI_DRILL_RUNTIME"]
    with open(os.open(FLEET, os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
        f.write(yaml.safe_dump(doc, sort_keys=False))


def media():
    """The machine's install media, made anew by `build`, onto the VM host."""
    d.fleet_edit(lambda h, _d: h.__setitem__("network", {"dhcp": True}))
    build()


def build():
    """`build` on this computer, and the ISO copied to the VM host as anew.iso."""
    out = os.path.join(os.environ.get("KIWI_DRILL_DISK") or os.path.expanduser("~/kiwi-dev/hdisk"), "media")
    subprocess.run(["rm", "-rf", out])
    os.makedirs(out, mode=0o700)
    rc, said = kiwi("build", FLEET, HOST, "--output-dir", out)
    isos = [os.path.join(r, f) for r, _d, fs in os.walk(out) for f in fs if f.endswith(".iso")]
    if rc != 0 or not isos:
        raise SystemExit("no install media: " + said[-1500:])
    on("rm -f %s/anew.iso" % D)         # (after a run it belongs to libvirt)
    r = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", isos[0], "%s:%s/anew.iso" % (d.VMHOST, D)], capture_output=True, text=True)
    subprocess.run(["rm", "-rf", out])
    if r.returncode != 0:
        raise SystemExit("the media did not reach the VM host: " + r.stderr)


def start(disks, cd):
    """The VM with these disks in this order ([(file, serial)]: vda, vdb …), from its media or from its disks."""
    on("%s destroy %s >/dev/null 2>&1; %s undefine %s --nvram >/dev/null 2>&1; rm -f %s/console.log %s/serial" % (V, VM, V, VM, D, D))
    more = "".join(" --disk path=%s/%s.qcow2,bus=virtio,target.dev=vd%s,serial=%s%s" % (D, f, "abcdef"[i], serial, ",boot.order=2" if f == "system" else "")
                   for i, (f, serial) in enumerate(disks))
    if cd:
        more += " --disk path=%s/anew.iso,device=cdrom,bus=sata,boot.order=1" % D
    rc, out = on("virt-install --connect qemu:///system --name %s --memory 3072 --vcpus 2 --cpu host-passthrough --boot uefi --import %s "
                 "--osinfo linux2022 --graphics none --noautoconsole --network network=default,model=virtio,mac=%s "
                 "--serial unix,path=%s/serial,mode=bind >/dev/null" % (VM, more, d.MAC, D), 600)
    if rc != 0:
        raise SystemExit("the VM: " + out[-800:])
    d.record_console()


def console(lines=2500):
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", on("tail -c %d %s/console.log" % (lines, D))[1])


def off():
    return "shut off" in on("%s domstate %s" % (V, VM))[1]


def new_keys():
    for p in (os.path.join(S, "known_hosts"), os.path.join(S, "fleet", "secrets", "known_hosts")):
        if os.path.exists(p):
            os.remove(p)


def boot():
    """The VM started from its disks: its boot system asks for the LUKS password, which goes there over SSH."""
    if off():
        on("%s start %s >/dev/null" % (V, VM))
        d.record_console()
    began = time.time()
    while time.time() - began < 600:
        rc, out = on("%s domifaddr %s --source lease" % (V, VM))
        for a in re.findall(r"(\d+\.\d+\.\d+\.\d+)/", out)[::-1]:
            d.keep(address=a, system="debian")
            if vm("true", 12)[0] == 0:
                return round(time.time() - began)
            kiwi("unlock", FLEET, HOST, "--manual", "--no-tunnel", "--address", a, "--timeout", "20", timeout=120)
        time.sleep(3)
    raise SystemExit("the machine does not start: " + console())


def first_start():
    """A Debian runs its role at its first start, before any apply: what it said, once it is done."""
    log = "cat /var/log/kiwi-server-role.log 2>/dev/null"
    wait(lambda: "log: /var/log/kiwi-server-role.log" in vm(log)[1] or vm("systemctl is-failed -q kiwi-role.service")[0] == 0, 600, 5)
    return vm(log)[1]


def installed(disks, what):
    """An unattended installation from the media: it ends with the VM switched off."""
    new_keys()
    start(disks, cd=True)
    took = wait(off, 3000, 10)
    if not check(took is not None, "%s: installed from its media and switched off (%s s)" % (what, took), console()):
        raise SystemExit("not installed")
    start(disks, cd=False)
    boot()


def tang(run=True):
    """The stand-in Tang server on the VM, with the keys it had: what is another machine's in a real network."""
    # (Clevis with it: kiwi-server's binding of the system disk brings it, which this drill has not: unlock.bind)
    vm("ip addr add %s/32 dev lo 2>/dev/null; dpkg -s tang curl clevis clevis-luks >/dev/null 2>&1 || "
       "{ export DEBIAN_FRONTEND=noninteractive; apt-get update -q; apt-get install -y -q tang curl clevis clevis-luks; } >/dev/null 2>&1; "
       "printf '[Unit]\\nDescription=drill: an address for the Tang server\\n[Service]\\nType=oneshot\\nRemainAfterExit=yes\\nExecStart=-/usr/sbin/ip addr add %s/32 dev lo\\n"
       "[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/drill-address.service; systemctl enable -q drill-address.service; "
       "mkdir -p /etc/systemd/system/tangd.socket.d; printf '[Socket]\\nListenStream=\\nListenStream=7500\\n' > /etc/systemd/system/tangd.socket.d/port.conf; systemctl daemon-reload"
       % (TANG, TANG), 600)
    if os.path.exists(KEYS):
        with open(KEYS) as f:
            vm("rm -f /var/lib/tang/*; base64 -d | tar -x -C /var/lib/tang; chown -R --reference=/var/lib/tang /var/lib/tang/", stdin=f.read())
    vm("systemctl enable -q tangd.socket; systemctl restart tangd.socket" if run else "systemctl disable -q tangd.socket; systemctl stop tangd.socket 'tangd@*'")
    if not run:
        return None
    adv = [""]
    wait(lambda: adv.__setitem__(0, vm("curl -sf http://%s:7500/adv" % TANG)[1]) or adv[0].startswith("{"), 60, 3)
    if not os.path.exists(KEYS):
        with open(os.open(KEYS, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
            f.write(vm("tar -c -C /var/lib/tang . | base64")[1])
    return {"t": 1, "pins": {"tang": [{"url": "http://%s:7500" % TANG, "adv": json.loads(adv[0])}]}}


def part(serial):
    return vm("lsblk -rnpo NAME,FSTYPE /dev/disk/by-id/virtio-%s | awk '$2 == \"crypto_LUKS\" {print $1}'" % serial)[1]


def app_runs():
    return vm("docker ps --format '{{.Names}}' 2>/dev/null; podman ps --format '{{.Names}}' 2>/dev/null")[1].split().count(UNIT) == 1


def under():
    """What lies at the data disk's place on the system disk below it."""
    return vm("mkdir -p /run/drill-under; mount --bind /mnt /run/drill-under; find /run/drill-under/data -mindepth 1 | head; umount /run/drill-under")[1]


def states():
    return vm("cat /run/kiwi-server/data-disks")[1]


def apply():
    """(The app's address is one of the VM's own, 10.77.0.1: the NAT network is shared with other VMs, so no fixed address is taken
    in it. The media are made with DHCP.)"""
    d.fleet_edit(lambda h, _d: h.__setitem__("network", {"dhcp": False, "address": TANG + "/24", "gateway": "10.77.0.254"}))
    return kiwi("apply", FLEET, HOST, "--ssh", d.ssh_target(), "--new-host-key")


def data_copy():
    """A copy of the data disk on the VM host, while the VM is off."""
    rc, out = on("cp --sparse=always %s/data.qcow2 %s/data-before.qcow2" % (D, D), 600)
    if rc != 0:
        raise SystemExit("no copy of the data disk to compare with: " + out)


def as_copied():
    """(is the data disk what it was at data_copy(), what qemu-img says)"""
    rc, out = on("qemu-img compare %s/data.qcow2 %s/data-before.qcow2 2>&1" % (D, D), 600)
    on("rm -f %s/data-before.qcow2" % D)
    return rc == 0 and "identical" in out, out


def install():
    on("cd %s && rm -f system.qcow2 data.qcow2 && qemu-img create -q -f qcow2 system.qcow2 14G && qemu-img create -q -f qcow2 data.qcow2 10G" % D)
    media()
    installed([("system", "KIWISYSTEM"), ("data", "KIWIDATA1")], "a new machine (disk: auto, two empty disks)")
    check(part("KIWISYSTEM") and "crypt" in vm("lsblk -rnso TYPE $(findmnt -nro SOURCE /)")[1], "the installer took the system disk and encrypted it", vm("lsblk -f")[1])
    ran = first_start()
    check(" ok tang-file" in states() and not vm("ls /var/lib/kiwi-server/role.failed 2>/dev/null")[1], "the role ran at the first start and set the data disk up", ran)


def first():
    once = secret("once")
    tree = tang()
    rc, out = apply()
    check(rc == 0 and app_runs() and " ok tang-file" in states(), "the first apply: the data disk encrypted, the app runs with its folder on it", out[-1500:] + states())
    check(d.opens(part("KIWISYSTEM"), secret("key")) and not d.opens(part("KIWISYSTEM"), once), "the one-time password of the media is replaced", "")
    got = d.data_disks(tree)
    check("bound" in got.values() and " ok tang" in states() and "tang-file" not in states(), "the data disk is bound to the Tang server, no key file is left", (got, states()))
    vm("echo family > %s/cache/2019.jpg; sync" % AT)
    check("i" in vm("mkdir -p /run/u; mount --bind /mnt /run/u; lsattr -d /run/u/data | cut -d' ' -f1; umount /run/u")[1], "the place below the disk cannot be written into", "")


def late():
    tang(run=False)
    on("%s shutdown %s >/dev/null" % (V, VM))
    wait(off, 180, 3)
    boot()
    wait(lambda: " locked tang" in states(), 180, 5)
    wait(lambda: vm("systemctl show -p ActiveState --value kiwi-stack.service")[1] != "activating", 400, 5)
    time.sleep(100)             # (longer than systemd waits for a mount's device: 90 s)
    check(" locked tang" in states() and not app_runs(), "a restart while the Tang server is off: the disk is locked, and the app does not run",
          states() + vm("docker ps -a 2>/dev/null; podman ps -a 2>/dev/null")[1])
    check(not under(), "nothing was written at its place on the system disk", under())
    tang()
    took = wait(lambda: " ok tang" in states() and app_runs(), 420, 5)
    check(took is not None and vm("cat %s/cache/2019.jpg" % AT)[1] == "family", "the Tang server is back: the disk opens and the app runs, nobody asked (%s s)" % took,
          states() + vm("systemctl status kiwi-stack kiwi-data-disks --no-pager | tail -n 40; docker ps -a 2>/dev/null; podman ps -a 2>/dev/null")[1])
    check(not under(), "still nothing below the disk", under())


SWAPPED = [("data", "KIWIDATA1"), ("system", "KIWISYSTEM")]


def switch_off():
    on("%s shutdown %s >/dev/null" % (V, VM))
    if wait(off, 180, 3) is None:
        on("%s destroy %s >/dev/null" % (V, VM))


def wrong():
    switch_off()
    data_copy()
    d.fleet_edit(lambda h, _d: h.__setitem__("disk", "/dev/vda"))           # the system disk's name, until the disks changed places
    media()
    start(SWAPPED, cd=True)
    took = wait(off, 1500, 10)
    said = console(20000)
    check(took is not None and "is a data disk of this machine now" in said, "the disk named in the media is the data disk by now: the installer stops and says why", said[-1500:])
    on("%s destroy %s >/dev/null 2>&1" % (V, VM))
    same, said = as_copied()
    check(same, "the data disk is byte for byte as it was", said)
    d.fleet_edit(lambda h, _d: h.__setitem__("disk", "auto"))


def alone():
    switch_off()
    data_copy()
    d.fleet_edit(lambda h, _d: h.__setitem__("disk", "auto"))
    media()
    start([("data", "KIWIDATA1")], cd=True)
    took = wait(off, 1500, 10)
    said = console(20000)
    check(took is not None and "disk auto needs one disk beside its data disks" in said, "the data disk is the only disk there: the installer stops and says why", said[-1500:])
    on("%s destroy %s >/dev/null 2>&1" % (V, VM))
    same, said = as_copied()
    check(same, "the data disk is byte for byte as it was", said)


def again(what):
    """Installed anew on the same disks, the data disk first."""
    media()
    installed(SWAPPED, what)
    names = [part("KIWIDATA1"), part("KIWISYSTEM")]
    check(names[0] == "/dev/vda", "the data disk has the name that the system disk had (%s, the system %s)" % tuple(names), names)
    ran = first_start()
    check("installing Clevis" in ran, "the new installation had no Clevis: the role brought it at the first start", ran[-1500:])
    check("do not give its key from here now" in ran and part("KIWIDATA1"), "the Tang server is not there yet: the role leaves the data disk as it is and says why", ran[-1500:])
    return secret("once"), secret("key")


def after(once, before, out, rc, how):
    new = secret("key")
    sysdisk, data = part("KIWISYSTEM"), part("KIWIDATA1")
    check(rc == 0 and vm("cat %s/cache/2019.jpg" % AT)[1] == "family" and app_runs(), "%s: what is on the data disk is kept, and the app runs" % how, out[-1500:] + states())
    check(new != before and d.opens(sysdisk, new) and not d.opens(sysdisk, once), "the system disk has the new LUKS password, the one-time one opens it no longer", "")


def anew():
    once, before = again("installed anew (disk: auto, the data disk first)")
    tree = tang()
    rc, out = apply()
    after(once, before, out, rc, "the first apply")
    got = d.data_disks(tree)
    data = part("KIWIDATA1")
    check("bound" in got.values() and d.opens(data, secret("key")) and not d.opens(data, before), "the data disk has the new LUKS password in place of the old one", got)


def at_its_address(*args):
    """A command that has no --ssh, by the kiwi-server that reaches the machine at its address (control)."""
    d.control()
    e = dict(os.environ, KIWI_SSH_JUMP=d.VMHOST, KIWI_SSH_REUSE="0")
    e.pop("SSH_AUTH_SOCK", None)
    return subprocess.run([os.path.join(S, "kiwi-at"), *args], capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL, timeout=600)


def away():
    switch_off()
    once, before = again("installed anew once more")
    tang(run=False)
    rc, out = apply()
    check(rc != 0 and "do not give its key from here now" in out, "the Tang server off: the apply stops and says so", out[-900:])
    r = at_its_address("unlock", FLEET, HOST, "--data")
    check(r.returncode == 0 and "the next apply mounts it" in r.stdout + r.stderr, "`unlock MACHINE --data` opens it with the LUKS password of the installation before",
          (r.stdout + r.stderr)[-600:])
    rc, out = apply()
    after(once, before, out, rc, "the apply after it")
    d.data_disks(tang())
    check(d.opens(part("KIWIDATA1"), secret("key")) and not d.opens(part("KIWIDATA1"), before), "the data disk has the new LUKS password", "")


def error():
    """A disk with a filesystem on it that gives read errors where the filesystem's own marks lie."""
    vm("truncate -s 300M /var/tmp/bad.img; mkfs.ext4 -q -F /var/tmp/bad.img; sync")
    before = vm("sha256sum < /var/tmp/bad.img")[1]
    vm("l=$(losetup -f --show /var/tmp/bad.img); printf '0 2048 error\\n2048 612352 linear %s 2048\\n' $l | dmsetup create kiwibad; blockdev --flushbufs $l")
    look = vm("blkid -p /dev/mapper/kiwibad; echo \"blkid $?\"; wipefs -n /dev/mapper/kiwibad; echo \"wipefs $?\"; "
              "dd if=/dev/mapper/kiwibad of=/dev/null bs=1M count=8 iflag=direct 2>/dev/null; echo \"dd $?\"")[1]
    say("     what the tools say of it: " + " | ".join(look.splitlines()))
    d.fleet_edit(lambda h, _d: h["mounts"].append("/dev/mapper/kiwibad /mnt/data2 xfs"))
    rc, out = apply()
    vm("sync; dmsetup remove kiwibad")
    check(rc != 0 and "cannot be read: nothing was done to it" in out, "a disk that gives read errors: the apply stops and says so", out[-800:])
    check(vm("sha256sum < /var/tmp/bad.img")[1] == before, "not a byte of it is changed", "")
    d.fleet_edit(lambda h, _d: h["mounts"].pop())


def rotate():
    old, disks = secret("key"), [part("KIWISYSTEM"), part("KIWIDATA1")]
    r = at_its_address("rotate", FLEET, "luks", HOST)
    new = secret("key")
    check(r.returncode == 0 and new and new != old, "rotate luks: a new LUKS password is on record", (r.stdout + r.stderr)[-800:])
    check(all(disks) and all(d.opens(x, new) and not d.opens(x, old) for x in disks), "it opens the system disk and the data disk, the old one opens neither",
          [(x, d.opens(x, new), d.opens(x, old)) for x in disks])
    check(not secret("before"), "no earlier password is kept on record", "")
    switch_off()
    boot()
    check(wait(lambda: " ok tang" in states() and app_runs(), 300, 5) is not None, "a restart afterwards: the system disk opens with it, the data disk with its Tang server, "
          "and the app runs", states())


def data_slots():
    """How many key slots the data disk's LUKS header has, read on the VM host while the VM is off (LUKS2: its JSON begins at 4096)."""
    head = on("qemu-img dd -f qcow2 -O raw bs=4096 count=4 if=%s/data.qcow2 of=%s/head.raw >/dev/null && tail -c +4097 %s/head.raw | tr -d '\\0'; rm -f %s/head.raw" % (D, D, D, D))[1]
    try:
        return len(json.JSONDecoder().raw_decode(head)[0]["keyslots"])
    except (ValueError, KeyError):
        return head[:200]


def erase():
    d.fleet_edit(lambda _h, doc: doc["hosts"].setdefault("plum", {"role": "bare", "target": "debian", "network": {"dhcp": True}, "updates": {"enabled": False}}))
    password, here, kept = secret("key"), os.path.join(S, "fleet"), os.path.join(S, "fleet-before")
    switch_off()
    shutil.rmtree(kept, ignore_errors=True)
    shutil.copytree(here, kept, symlinks=True)
    rc, out = on("cp --sparse=always %s/system.qcow2 %s/system-before.qcow2" % (D, D), 900)
    if rc != 0:
        raise SystemExit("no copy of the system disk to go back to: " + out)
    data_copy()
    before = data_slots()
    check(before == 2, "before: the data disk has two key slots (its Tang servers, the LUKS password)", before)
    for attached in (False, True):
        start([("system", "KIWISYSTEM")] + ([("data", "KIWIDATA1")] if attached else []), cd=False)
        boot()
        if attached:
            wait(lambda: " ok tang" in states(), 300, 5)
        r = at_its_address("remove", FLEET, HOST, "--erase", "", "--dry-run", "--porcelain")
        try:
            q = json.loads(r.stdout)
        except ValueError:
            raise SystemExit("no question: " + (r.stdout + r.stderr)[-1500:])
        r = at_its_address("remove", FLEET, HOST, "--erase", HOST, "--lose", ",".join(x["what"] for x in q["lost"]))
        said = r.stdout + r.stderr
        gone = wait(off, 120, 3) is not None
        aside = []
        for f, _dirs, names in os.walk(os.path.join(here, "secrets", "luks")):
            for n in names:
                if n == HOST + ".key":
                    with open(os.path.join(f, n)) as x:
                        aside.append((os.path.relpath(f, os.path.join(here, "secrets", "luks")).split(os.sep)[0], x.read().strip() == password))
        if attached:
            check(r.returncode == 0 and gone and "the LUKS keys of 2 disks are gone" in said and data_slots() == 0,
                  "erased with the data disk attached: the key slots of both disks are gone, the machine is off", (said[-1200:], data_slots()))
            check(aside == [], "no LUKS disk of it is left: its LUKS password is deleted", aside)
        else:
            check(r.returncode == 0 and gone and "Not attached, so not erased: the data disk at %s" % AT in said and "the LUKS keys of 1 disk are gone" in said,
                  "erased without the data disk: said as not erased, the machine is off", said[-1200:])
            check(aside == [("removed", True)], "the LUKS password that opens the data disk is set aside, not deleted", aside)
            same, words = as_copied()
            check(same, "the data disk is byte for byte as it was", words)
            on("rm -f %s/system.qcow2; mv %s/system-before.qcow2 %s/system.qcow2" % (D, D, D))
            shutil.rmtree(here)
            shutil.move(kept, here)


def main(argv):
    what = argv[0] if argv else ""
    steps = [install, first, late, wrong, alone, anew, away, error, rotate, erase]
    if what == "down":
        d.down()
        on("rm -f %s/anew.iso %s/data.qcow2 %s/data-before.qcow2 %s/system-before.qcow2" % (D, D, D, D))
    elif what in ("debian13", "debian12"):
        only = argv[1:]
        if not only or "install" in only:       # (a new network with it)
            d.down(quiet=True)
            T.clear()
            if os.path.exists(KEYS):
                os.remove(KEYS)
            network(what)
        else:
            boot()
        for f in steps:
            if only and f.__name__ not in only:
                continue
            say("---- %s" % f.__name__)
            f()
    else:
        raise SystemExit(__doc__)
    if d.fails:
        raise SystemExit("%d FAILED: %s" % (len(d.fails), "; ".join(d.fails)))


if __name__ == "__main__":
    main(sys.argv[1:])
