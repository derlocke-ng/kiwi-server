#!/usr/bin/env python3
"""The network backup on the boot partition, on real machines (backlog 365, piece 3; docs/design/emergency-recovery.md).

Two throwaway VMs on a VM host, on its NAT network `default`:
  kiwi-lab-365-core   Fedora CoreOS from the lab's image (its /boot is a partition of its own, mounted read-only),
                      updated twice
  kiwi-lab-365-deb    Debian 13's cloud image (no boot partition of its own), and a small ext4 file system that stands in
                      for one, to see Debian's own tools (dash, mawk) do it
A made-up network in a folder in RAM here: its secret store (hybrid keys with age 1.3 or later), an emergency key split
into 3 parts. Its network backup goes to the machines with backup.store_boot, the script that kiwi-server sends; only the
ssh around it is the drill's own (a key of its own, through the VM host).

Checked on CoreOS: /boot read-only before and after for everybody else, also when the write is killed half way; one copy,
root's only; too little room keeps none; two updates staged by rpm-ostree and written to /boot at the next shutdown
(ostree-finalize-staged) go through with the copy there, and boot, the second on a /boot with two deployments; the copy read back opens with two of the parts.
On Debian: nothing written without a boot partition of its own; on an ext4 stand-in: written, one that comes late leaves the
newer one, read-only by mount(2) handled (its file system read-only again after it) and read-only for everybody else after it, a file system that is read-only beneath a
writable mount or mounted twice left alone, the biggest file's room; on a vfat stand-in: written and read back.

    PATH=~/kiwi-dev/lem-lab/bin:$PATH python3 tests/drills/boot-copy-vm.py lemlab WORKDIR [--keep]

WORKDIR: a folder of its own for the VMs' SSH key and known hosts (made 0700). VM host folder:
/mnt/nvme_2tb/share/virt/kiwi-lab-365 (made and removed); base images from ../kiwi-lab. 4 threads, 5 GB of memory.
The VMs and their folder are removed at the end unless --keep. Prints facts, never a key or a part. Exit 1 when one of them
is not so. Downloads: the CoreOS update, by rpm-ostree on the VM from Fedora's own servers.
"""
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib"))
from kiwiserver import backup, config, emergency, remote, store, util     # noqa: E402

VMHOST, WORK = sys.argv[1], os.path.abspath(sys.argv[2])
KEEP = "--keep" in sys.argv
D = "/mnt/nvme_2tb/share/virt/kiwi-lab-365"
BASE = "/mnt/nvme_2tb/share/virt/kiwi-lab"
V = "virsh -c qemu:///system"
VMS = {"core": ("52:54:00:36:50:01", 3072), "deb": ("52:54:00:36:50:02", 2048)}
failed = []


def say(text):
    print("%s %s" % (time.strftime("%H:%M:%S"), text), flush=True)


def check(what, ok):
    say("%s  %s" % ("ok  " if ok else "FAIL", what))
    if not ok:
        failed.append(what)
    return ok


def host(cmd, timeout=600, check_rc=True):
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", VMHOST, cmd], capture_output=True, text=True, timeout=timeout)
    if check_rc and r.returncode:
        raise SystemExit("the VM host said: %s" % (r.stderr.strip() or r.stdout.strip())[-400:])
    return r.stdout


def ssh_argv(addr, user):
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
            "-i", os.path.join(WORK, "key"), "-o", "UserKnownHostsFile=" + os.path.join(WORK, "known_hosts"),
            "-o", "StrictHostKeyChecking=accept-new", "-o", "ProxyCommand=ssh -o BatchMode=yes %s -W %%h:%%p" % VMHOST,
            "%s@%s" % (user, addr)]


class Vm:
    def __init__(self, name, user):
        self.name, self.user, self.addr = name, user, None

    def sh(self, cmd, data=None, timeout=300, ok=(0,)):
        r = subprocess.run(ssh_argv(self.addr, self.user) + ["sudo sh -c " + shlex.quote(cmd)], input=data, capture_output=True, timeout=timeout)
        if r.returncode not in ok:
            raise util.KiwiError("%s: exit %d: %s" % (self.name, r.returncode, r.stderr.decode(errors="replace").strip()[-300:]))
        return r.stdout.decode(errors="replace")

    def runner(self, prefix=""):
        """remote.run's runner: its ssh line, with the drill's own ssh in front of the command it sends."""
        def run(argv, input=None, capture_output=True, timeout=None):
            cmd = argv[-1]
            if prefix:
                assert cmd.startswith("sudo sh -c ")
                cmd = "sudo " + prefix + " sh -c " + cmd[len("sudo sh -c "):]
            return subprocess.run(ssh_argv(self.addr, self.user) + [cmd], input=input, capture_output=True, timeout=timeout or 300)
        return run

    def store(self, data, name, prefix="", **over):
        with mock.patch.multiple(backup, **over) if over else mock.patch.object(backup, "BOOT", backup.BOOT):
            return backup.store_boot(data, self.user + "@" + self.addr, name, runner=self.runner(prefix))

    def wait(self, minutes=6):
        mac = VMS[self.name][0]
        until = time.time() + minutes * 60
        while time.time() < until:
            # every lease of its MAC, newest first: Debian asks with a DUID of its machine id, so a new VM gets a new address
            # while the leases of an earlier run's VM stay
            out = host("%s net-dhcp-leases default --mac %s 2>/dev/null | awk '$5 ~ /\\// {print $1 \" \" $2, $5}' | sort -r"
                       % (V, mac), check_rc=False)
            for line in out.splitlines():
                self.addr = line.split()[-1].split("/")[0]
                try:
                    if self.sh("echo up", timeout=30).strip() == "up":
                        return True
                except (util.KiwiError, subprocess.TimeoutExpired):
                    pass
            time.sleep(10)
        return False

    def boot_options(self):
        return self.sh("findmnt -n -o FSTYPE,OPTIONS --mountpoint /boot || true").strip()

    def ro_for_others(self):
        """/boot read-only for everybody else: its options say ro, and a write there is refused."""
        opts = self.boot_options()
        refused = self.sh("touch /boot/kiwi-drill-probe 2>/dev/null && { rm -f /boot/kiwi-drill-probe; echo written; } || echo refused").strip()
        return ",ro," in "," + opts.split(" ", 1)[-1] + ",", refused == "refused", opts


def make_vms():
    pub = util.read_text(os.path.join(WORK, "key.pub")).strip()
    ign = {"ignition": {"version": "3.4.0"}, "passwd": {"users": [{"name": "core", "sshAuthorizedKeys": [pub]}]},
           "systemd": {"units": [{"name": "zincati.service", "mask": True}]}}       # (no update of its own while the drill runs)
    user_data = "#cloud-config\ndisable_root: false\nusers:\n  - name: root\n    ssh_authorized_keys: [%s]\n" % json.dumps(pub)
    host("set -e; mkdir -p %s; cd %s; cat > core.ign <<'J'\n%s\nJ\nchmod 0644 core.ign; mkdir -p seed; cd seed; "
         "printf 'instance-id: kiwi-lab-365-deb\\nlocal-hostname: lab-365-deb\\n' > meta-data; cat > user-data <<'U'\n%sU\n"
         "xorriso -as mkisofs -quiet -output ../seed.iso -volid cidata -joliet -rock user-data meta-data; cd ..; rm -rf seed; "
         "cp --reflink=auto %s/fcos.qcow2 core.qcow2; cp --reflink=auto %s/debian-13.qcow2 deb.qcow2; qemu-img resize deb.qcow2 8G >/dev/null; "
         "printf '%%s\\n' 'kiwi-lab-365-core, kiwi-lab-365-deb, their disks and this folder: the drill boot-copy-vm.py (backlog 365)' > MADE.txt"
         % (D, D, json.dumps(ign), user_data, BASE, BASE))
    common = "--cpu host-passthrough --boot uefi --import --osinfo linux2022 --graphics none --noautoconsole --vcpus 2"
    host("cd %s && virt-install --connect qemu:///system --name kiwi-lab-365-core --memory %d %s --disk path=%s/core.qcow2,bus=virtio "
         "--network network=default,model=virtio,mac=%s --sysinfo type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=%s/core.ign >/dev/null"
         % (D, VMS["core"][1], common, D, VMS["core"][0], D))
    host("cd %s && virt-install --connect qemu:///system --name kiwi-lab-365-deb --memory %d %s --disk path=%s/deb.qcow2,bus=virtio "
         "--disk path=%s/seed.iso,device=cdrom --network network=default,model=virtio,mac=%s >/dev/null" % (D, VMS["deb"][1], common, D, D, VMS["deb"][0]))


def remove_vms():
    host("for d in kiwi-lab-365-core kiwi-lab-365-deb; do %s destroy $d >/dev/null 2>&1; %s undefine $d --nvram >/dev/null 2>&1 || "
         "%s undefine $d >/dev/null 2>&1; done; rm -rf %s; true" % (V, V, V, D), check_rc=False)


def network():
    """A made-up network with a store and an emergency key; (fleet, recovery key, made)."""
    net = os.path.join(run, "net")
    os.makedirs(os.path.join(net, "secrets"), mode=0o700)
    util.write_text(os.path.join(net, "secrets", "seed"), "S" * 32 + "\n", 0o600)
    util.write_text(os.path.join(net, "example.yaml"), "defaults:\n  target: ucore\n  role: bare\n  domain: example\n"
                                                       "  admin: {user: core}\nhosts:\n  alpha: {}\n")
    st = store.Store(net)
    with mock.patch.object(store, "keyring_put", lambda *_a: False):
        recovery, _saved = st.init(combined=store.makes_pq())
    if not st.is_open():
        st.unlock(recovery)
    made = emergency.make(st.pq())
    st.take_emergency(made.public, made.copy_key)
    say("age %s, the store's keys: %s" % (store.age_version(), store.kind(st.pq())))
    return config.Fleet.load(os.path.join(net, "example.yaml")), recovery, made


def opens_with_parts(data, made, data_before):
    identity = emergency.from_parts(made.parts[1:], made.pq)
    inner = backup.from_offsite(data, identity)
    backup.open_copy(inner, identity, emergency=True)
    return inner == data_before


os.makedirs(WORK, mode=0o700, exist_ok=True)
os.chmod(WORK, 0o700)
if not os.path.exists(os.path.join(WORK, "key")):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi-lab-365", "-f", os.path.join(WORK, "key")], check=True)
with open(os.path.join(WORK, "known_hosts"), "w"):     # (new VMs, new host keys: an address of the last run is no other machine's)
    pass
run = tempfile.mkdtemp(prefix="kiwi-boot-drill-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
os.environ["XDG_RUNTIME_DIR"] = run
core, deb = Vm("core", "core"), Vm("deb", "root")
slow = None
try:
    fleet, recovery, made = network()
    data = backup.create_copy(fleet)
    wrapped = backup.for_offsite(fleet, data)
    say("the network backup for the boot partitions: %d KB" % (len(wrapped) >> 10))

    remove_vms()
    make_vms()
    say("VMs started on %s: %s" % (VMHOST, host("cat %s/fcos.version" % BASE).strip()))
    if not (check("CoreOS answers", core.wait()) and check("Debian answers", deb.wait())):
        raise SystemExit(1)

    # ---- Fedora CoreOS
    ro, refused, opts = core.ro_for_others()
    say("CoreOS /boot: %s; %s" % (opts, core.sh("df -P -k /boot | tail -n 1").split()[1:4]))
    check("CoreOS: /boot is read-only before (%s)" % opts, ro and refused)
    n1 = backup.offsite_name(time.time() - 60)
    check("CoreOS: kept", core.store(wrapped, n1) == ("kept", n1))
    ro, refused, opts = core.ro_for_others()
    check("CoreOS: /boot read-only for everybody else after it (%s)" % opts, ro and refused)
    ls = core.sh("ls -la /boot/%s; stat -c '%%a %%U' /boot/%s /boot/%s/%s" % (backup.BOOT_FOLDER, backup.BOOT_FOLDER, backup.BOOT_FOLDER, n1))
    check("CoreOS: folder 700, file 600, root's", ls.split("\n")[-3:-1] == ["700 root", "600 root"])

    # killed half way: a sync that waits, then everything of it killed while the namespace has /boot writable
    core.sh("mkdir -p /run/kiwi-drill-slow; printf '#!/bin/sh\\nsleep 40\\nexec /usr/bin/sync \"$@\"\\n' > /run/kiwi-drill-slow/sync; "
            "chmod 0755 /run/kiwi-drill-slow/sync")
    n2 = backup.offsite_name(time.time() - 30)
    slow = subprocess.Popen(ssh_argv(core.addr, core.user) + ["sudo env PATH=/run/kiwi-drill-slow:/usr/sbin:/usr/bin sh -c " + shlex.quote(backup.boot_script(wrapped, n2))],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    slow.stdin.write(wrapped)
    slow.stdin.close()
    time.sleep(12)
    core.sh("pkill -9 -f '[k]iwi-boot-copy' ; true")
    ro, refused, opts = core.ro_for_others()
    check("CoreOS: killed half way, its sync still waiting in the namespace: /boot read-only for everybody else (%s)" % opts, ro and refused)
    core.sh("pkill -9 -f '[k]iwi-drill-slow' ; true")
    slow.wait(timeout=60)
    left = core.sh("ls -a /boot/%s" % backup.BOOT_FOLDER).split()
    ro, refused, opts = core.ro_for_others()
    check("CoreOS: ...and after it all ended (%s)" % opts, ro and refused)
    check("CoreOS: ...the copy before it is still there, a half-written one beside it (%s)" % " ".join(left[2:]),
          n1 in left and any(x.startswith(".incoming.") for x in left))
    core.sh("rm -rf /run/kiwi-drill-slow")
    n3 = backup.offsite_name(time.time() - 20)
    check("CoreOS: the next one is kept, the half-written one is gone",
          core.store(wrapped, n3) == ("kept", n3) and core.sh("ls -a /boot/%s" % backup.BOOT_FOLDER).split()[2:] == [n3])
    left = core.sh("ls -a /run | grep kiwi-boot-copy; true").split()
    # (a work folder goes ten minutes on: one younger can be a writer's that waits for the lock)
    check("CoreOS: ...and what the killed one left in /run (%s)" % " ".join(left), "kiwi-boot-copy.lock" in left and "kiwi-boot-copy-lifted" not in left)
    dev = core.sh("findmnt -n -r -o SOURCE --mountpoint /boot").strip()
    where = core.sh("findmnt -n -r -o TARGET,VFS-OPTIONS -S %s" % shlex.quote(dev)).strip().splitlines()
    say("CoreOS: its boot partition %s is mounted at: %s" % (dev, "; ".join(where)))
    older = backup.offsite_name(time.time() - 25)
    check("CoreOS: an older one that comes late leaves the newer one",
          core.store(wrapped, older) == ("kept", n3) and core.sh("ls -a /boot/%s" % backup.BOOT_FOLDER).split()[2:] == [n3])

    def boot_free():
        return int(core.sh("df -P -k /boot | awk 'NR == 2 {print $4}'")) * 1024

    free = boot_free()
    big = int(core.sh("find /boot -xdev -type f -printf '%s\\n' | sort -n | tail -n 1") or 0)
    say("CoreOS: %d MB free on /boot, its biggest file %d MB; an ostree /boot keeps %d MB free"
        % (free >> 20, big >> 20, backup.BOOT_ROOM_OSTREE >> 20))
    check("CoreOS: with too little room none is kept", core.store(wrapped, n3, BOOT_ROOM_OSTREE=free + (1 << 20)) == ("full", "")
          and core.sh("ls -a /boot/%s 2>/dev/null; true" % backup.BOOT_FOLDER).split()[2:] == [])
    n4 = backup.offsite_name(time.time() - 10)
    check("CoreOS: kept again", core.store(wrapped, n4) == ("kept", n4))

    # updates: staged now, written to /boot at the next shutdown (ostree-finalize-staged), twice: the second one comes to a
    # /boot that holds two deployments and the copy
    for turn in (1, 2):
        say("CoreOS, update %d: rpm-ostree upgrade (downloads from Fedora)" % turn)
        up = core.sh("rpm-ostree upgrade 2>&1", timeout=1800, ok=(0, 77))
        staged = [d for d in json.loads(core.sh("rpm-ostree status --json"))["deployments"] if d.get("staged")]
        how = "upgrade to %s" % (staged[0].get("version") if staged else "?")
        if not staged and turn == 2:
            # no newer release: an initramfs made on the machine, which is a new deployment with boot files of its own as big
            # as a release's (rpm-ostree initramfs --enable)
            say("CoreOS: no newer one (%s); rpm-ostree initramfs --enable instead" % up.strip().splitlines()[-1:])
            out = core.sh("rpm-ostree initramfs --enable 2>&1; echo \"exit $?\"", timeout=1800)
            say("CoreOS: %s" % " / ".join(out.strip().splitlines()[-2:]))
            staged = [d for d in json.loads(core.sh("rpm-ostree status --json"))["deployments"] if d.get("staged")]
            how = "its own initramfs"
        check("CoreOS, update %d: a new deployment waits for the next start (%s)" % (turn, how), bool(staged))
        n5 = backup.offsite_name(time.time())
        check("CoreOS, update %d: kept while it waits (%d MB free)" % (turn, boot_free() >> 20), core.store(wrapped, n5) == ("kept", n5))
        core.sh("systemctl reboot", ok=(0, 255))
        time.sleep(20)
        check("CoreOS, update %d: answers after the restart" % turn, core.wait(8))
        now = [d for d in json.loads(core.sh("rpm-ostree status --json"))["deployments"] if d.get("booted")][0]
        check("CoreOS, update %d: the new deployment runs (%s)" % (turn, now.get("version")),
              bool(staged) and now.get("checksum") == staged[0].get("checksum"))
        fin = core.sh("journalctl -b -1 -u ostree-finalize-staged.service -o cat --no-pager | tail -n 8")
        check("CoreOS, update %d: ostree-finalize-staged wrote /boot at the shutdown: %s" % (turn, fin.strip().splitlines()[-1:]),
              fin.strip() != "" and "fail" not in fin.lower() and "error" not in fin.lower())
        ro, refused, opts = core.ro_for_others()
        check("CoreOS, update %d: /boot read-only for everybody else (%s)" % (turn, opts), ro and refused)
        check("CoreOS, update %d: the copy is still there" % turn, core.sh("ls /boot/%s" % backup.BOOT_FOLDER).split() == [n5])
        say("CoreOS, update %d: %d MB free on /boot now, %s" % (turn, boot_free() >> 20,
            core.sh("ls /boot/ostree | wc -l").strip() + " deployments' boot folders"))
        n6 = backup.offsite_name(time.time() + 1)
        kept = core.store(wrapped, n6)
        free = boot_free()
        check("CoreOS, update %d: the next one is kept on it, %d MB free after it (at least %d)" % (turn, free >> 20, backup.BOOT_ROOM_OSTREE >> 20),
              kept == ("kept", n6) and free >= backup.BOOT_ROOM_OSTREE)
        time.sleep(2)
    r = subprocess.run(ssh_argv(core.addr, core.user) + ["sudo cat /boot/%s/%s" % (backup.BOOT_FOLDER, n6)], capture_output=True, timeout=60)
    check("CoreOS: read back, it is the same file and opens with parts 2 and 3", r.stdout == wrapped and opens_with_parts(r.stdout, made, data))

    # ---- Debian
    check("Debian (cloud image, no boot partition of its own, nothing mounted at /boot): nothing written",
          deb.store(wrapped, n1) == ("unseen", "") and deb.sh("ls /boot/%s 2>/dev/null; true" % backup.BOOT_FOLDER).strip() == "")
    def refused(at):
        return deb.sh("touch %s/kiwi-drill-probe 2>/dev/null && { rm -f %s/kiwi-drill-probe; echo written; } || echo refused" % (at, at)).strip() == "refused"

    def flags(at):
        return deb.sh("findmnt -n -r -o VFS-OPTIONS,FS-OPTIONS --mountpoint %s" % at).strip()

    def listed(at):
        return deb.sh("ls -a %s/%s 2>/dev/null; true" % (at, backup.BOOT_FOLDER)).split()[2:]

    # mount(2) with MS_RDONLY, as util-linux before its new mount API does it (Debian 12): the mount's own flag and the file
    # system's both read-only
    mount2 = ("python3 -c 'import ctypes, sys; l = ctypes.CDLL(None, use_errno=True); "
              "sys.exit(l.mount(sys.argv[1].encode(), sys.argv[2].encode(), b\"ext4\", int(sys.argv[3]), None) and ctypes.get_errno())'")
    dev = deb.sh("truncate -s 160M /root/boot.img && mkfs.ext4 -q -F /root/boot.img && mkdir -p /mnt/kiwi-boot /mnt/kiwi-boot2 "
                 "&& losetup -f --show /root/boot.img").strip()
    deb.sh("mount %s /mnt/kiwi-boot" % dev)
    on = {"BOOT": "/mnt/kiwi-boot"}
    check("Debian stand-in: kept", deb.store(wrapped, n1, **on) == ("kept", n1))
    check("Debian stand-in: an older one that comes late leaves the newer one",
          deb.store(wrapped, backup.offsite_name(time.time() - 3600), **on) == ("kept", n1) and listed("/mnt/kiwi-boot") == [n1])
    deb.sh("umount /mnt/kiwi-boot && %s %s /mnt/kiwi-boot 1" % (mount2, dev))
    say("Debian stand-in, read-only by mount(2): %s" % flags("/mnt/kiwi-boot"))
    check("Debian stand-in, read-only by mount(2): kept", deb.store(wrapped, n2, **on) == ("kept", n2))
    check("Debian stand-in: its file system read-only again (%s)" % flags("/mnt/kiwi-boot"), flags("/mnt/kiwi-boot").split()[-1].split(",")[0] == "ro")
    check("Debian stand-in: read-only for everybody else after it (%s)" % flags("/mnt/kiwi-boot"), refused("/mnt/kiwi-boot"))
    check("Debian stand-in: one copy", listed("/mnt/kiwi-boot") == [n2])
    # the same file system at a second place without a read-only flag of its own (mount --bind, then remount,ro of the first)
    deb.sh("umount /mnt/kiwi-boot && mount %s /mnt/kiwi-boot && mount --bind /mnt/kiwi-boot /mnt/kiwi-boot2 "
           "&& %s none /mnt/kiwi-boot 33" % (dev, mount2))                   # (MS_REMOUNT | MS_RDONLY)
    say("Debian stand-in, mounted twice: %s / %s" % (flags("/mnt/kiwi-boot"), flags("/mnt/kiwi-boot2")))
    check("Debian stand-in, read-only and mounted once more without ro: not written, both stay read-only",
          deb.store(wrapped, n3, **on) == ("read-only", "") and refused("/mnt/kiwi-boot") and refused("/mnt/kiwi-boot2"))
    check("Debian stand-in, read-only beneath a writable mount: not written, it stays read-only",
          deb.store(wrapped, n3, BOOT="/mnt/kiwi-boot2") == ("read-only", "") and refused("/mnt/kiwi-boot2"))
    deb.sh("umount /mnt/kiwi-boot2 && mount -o remount,rw /mnt/kiwi-boot")
    check("Debian stand-in: 160 MB with a 60 MB file in it keeps less than 64 MB beside it: none kept",
          deb.sh("head -c 60M /dev/zero > /mnt/kiwi-boot/initrd.img && echo done").strip() == "done"
          and deb.store(wrapped, n3, **on) == ("full", "") and listed("/mnt/kiwi-boot") == [])
    deb.sh("umount /mnt/kiwi-boot; losetup -d %s; rm -f /root/boot.img" % dev)

    # vfat: its modes are the mount's (fmask, dmask)
    if deb.sh("command -v mkfs.vfat || true").strip() == "":
        img = os.path.join(run, "vfat.img")
        subprocess.run(["mkfs.vfat", "-C", img, str(24 << 10)], check=True, capture_output=True)
        deb.sh("gzip -dc > /root/vfat.img", data=subprocess.run(["gzip", "-c", img], check=True, capture_output=True).stdout)
    else:
        deb.sh("rm -f /root/vfat.img && mkfs.vfat -C /root/vfat.img %d >/dev/null" % (24 << 10))
    deb.sh("mkdir -p /mnt/kiwi-vfat && mount -o loop /root/vfat.img /mnt/kiwi-vfat")
    say("Debian vfat stand-in: %s; install -d -m 0700 there: %s" % (flags("/mnt/kiwi-vfat"), deb.sh(
        "install -d -m 0700 /mnt/kiwi-vfat/probe 2>&1 && echo allowed; rm -rf /mnt/kiwi-vfat/probe; true").strip().splitlines()[-1:]))
    v = {"BOOT": "/mnt/kiwi-vfat", "BOOT_ROOM": 1 << 20}
    check("Debian vfat stand-in: kept", deb.store(wrapped, n4, **v) == ("kept", n4) and listed("/mnt/kiwi-vfat") == [n4])
    r = subprocess.run(ssh_argv(deb.addr, deb.user) + ["cat /mnt/kiwi-vfat/%s/%s" % (backup.BOOT_FOLDER, n4)], capture_output=True, timeout=60)
    check("Debian vfat stand-in: read back, the same file", r.stdout == wrapped)
    deb.sh("umount /mnt/kiwi-vfat; rm -f /root/vfat.img")
finally:
    if slow and slow.poll() is None:
        slow.kill()                     # (its ssh holds a session of the VM host's: a run cut off left it)
    if not KEEP:
        remove_vms()
        say("the VMs and %s on %s are removed" % (D, VMHOST))
    shutil.rmtree(run, ignore_errors=True)

print("FAILED: %d" % len(failed) if failed else "PASS")
sys.exit(1 if failed else 0)
