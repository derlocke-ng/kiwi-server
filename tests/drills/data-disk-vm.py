#!/usr/bin/env python3
"""Use for data… on real disks (docs/design/disks.md): one virtual machine with seven extra disks, on a VM host.

    tests/drills/data-disk-vm.py up debian13|debian12|ubuntu2604|coreos
    tests/drills/data-disk-vm.py report | empty | refuse | twice | cut | formatting | swap | again | boot | hidden | port |
                              key | tang | place | newkeys | rotate | back
    tests/drills/data-disk-vm.py all          every step above, in that order
    tests/drills/data-disk-vm.py down         the VM, its disks and the drill's network are gone (the images stay)

What each step proves, a PASS or FAIL line per check:
  report   the disks as the machine's report gives them against its own lsblk: each disk's name that stays is a link
           in /dev/disk/by-id that leads to it (the shortest one), model, serial number and size are lsblk's, and
           the mark of what is on a disk is the one the machine works out before it erases (review finding 1)
  empty    Use for data on an empty disk: its line, an apply, a filesystem, mounted; not encrypted on a machine
           whose system disk is not, and the sentence says so before (finding 6)
  refuse   a disk with a filesystem, in LUKS, with a partition table alone (finding 4), with an LVM member: never
           used as empty, never erased without its name, with a wrong name or without the mark; erased with both
  twice    a second Use for data for the same disk while the first one erases: refused, one line (findings 2, 3:
           no line carries an erase, and an apply erases nothing)
  cut      the power cut in the middle of an erase (the VM is killed): no line, the apply goes through, the disk
           is offered again as what it holds now, and is erased by its name (finding 5)
  formatting  the power cut while an apply formats a data disk: the next apply finishes it (also in `key` and `tang`:
           a LUKS header begun, the filesystem in it begun)
  swap     another disk under the same name between the look and the click: refused, nothing erased (finding 1)
  again    an apply after all of it erases nothing: a disk that got data again under a used name keeps it (finding 2), and an
           empty one is not formatted there until its line was out of the settings once
  boot     a restart: the data disks are mounted again, and a disk taken out is said as missing
  hidden   a disk whose only data is in its middle is not empty: not offered as such, not formatted by an apply, erased by its
           name; and a disk of which one partition belongs to a btrfs on two disks loses nothing of its other partition
  port     a disk without a serial number, named by its port: another disk in that port is neither mounted at a start nor
           formatted by an apply; the right one is mounted again when it is back
  key      a machine whose system disk is encrypted: the data disk in LUKS, its key in a file on the system disk
           and nowhere in the role script; the machine's LUKS password opens it too; a restart opens it
  tang     a machine that opens with Tang servers: the data disk bound to them and to the machine's LUKS password,
           the key file gone; a restart opens it after the network is up, also when the Tang server answers late
           while it is off: a person opens the disk with the machine's LUKS password (`unlock MACHINE --data`)
  place    another disk at the place of one that is in use: the apply stops and writes to neither; when nothing uses the
           first one it gives way, and it still opens with its own key when it is back
  newkeys  `rotate ring`: the data disk is bound to the new Tang keys before the old ones go, and opens at the next start
  rotate   `rotate luks`: the new LUKS password opens the data disks, the old one does not
  back     the way back after pieces that did not apply, to a role from before the data disks: none of them is taken out

The VM (hdisk-lab, 3 GB) is on libvirt's NAT network `default` of the VM host (VMHOST, default sh3); kiwi-server
reaches it through that host (KIWI_SSH_JUMP). The network is a throwaway one in $XDG_RUNTIME_DIR/kiwi-datadisk (keys as
plain files there: a test; it is in RAM and gone with the session). The images come from the systems' own download
servers, onto the VM host only, each once, checked against the checksums beside them.

Stood in for, because one VM has to start unattended and cannot be unlocked by a Tang server it runs itself:
  - the machine's encrypted system disk, in `key`, `tang` and `rotate`: a small LUKS volume with the machine's LUKS
    password (the cloud images' own system disk is not encrypted). kiwi-server's own steps run against it unchanged.
  - the Tang server's machine, in `tang`: a tangd on the VM itself, and the drill hands kiwi-server the Clevis tree
    made from it (unlock.data_disks), where `apply` would take it from the Tang server's own machine.
Not covered here: a system disk that the same Tang servers open in the initramfs (it takes a second machine).
"""
import json
import os
import re
import shlex
import subprocess
import sys
import time

VMHOST = os.environ.get("VMHOST", "sh3")
D = os.environ.get("KIWI_DATADISK_DIR", "/mnt/nvme_2tb/share/virt/hdisk-lab")
VM = "hdisk-lab"
MEMORY, SYSTEM = 3072, "12G"          # (data-disk-apps.py: another VM, with more of both)
S = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", "kiwi-datadisk")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KIWI = os.path.join(ROOT, "bin", "kiwi-server")
V = "virsh -c qemu:///system"
MAC = "52:54:00:d1:5c:01"
HOST = "guava"                      # the machine's name in the throwaway network
PW = "kiwitest23"                   # its LUKS password on record: a test value
# the extra disks: (target, bus, serial, wwn): by-id names of every kind, and one without any (by-path only)
DISKS = [("vdb", "virtio", "KIWIDATA1", ""), ("vdc", "virtio", "KIWIDATA2", ""), ("vdd", "virtio", "KIWIDATA3", ""),
         ("vde", "virtio", "", ""), ("sda", "scsi", "KIWISCSI1", "5000c500a1b2c3d4"), ("vdf", "virtio", "KIWISYSTEM", ""),
         ("vdg", "virtio", "KIWIDATA4", "")]
SIZES = {"KIWISYSTEM": "200M"}          # (the others: 2G)
IMAGES = {"debian13": ("debian-13.qcow2", "https://cloud.debian.org/images/cloud/trixie/latest", "debian-13-genericcloud-amd64.qcow2"),
          "debian12": ("debian-12.qcow2", "https://cloud.debian.org/images/cloud/bookworm/latest", "debian-12-genericcloud-amd64.qcow2"),
          "ubuntu2604": ("ubuntu-26.04.img", "https://cloud-images.ubuntu.com/releases/26.04/release", "ubuntu-26.04-server-cloudimg-amd64.img")}
os.makedirs(S, mode=0o700, exist_ok=True)
STATE = os.path.join(S, "state.json")
T = json.load(open(STATE)) if os.path.exists(STATE) else {}
FLEET = os.path.join(S, "fleet", "fleet.yaml")
KEY = os.path.join(S, "fleet", "secrets", "admin_ed25519")
t0 = time.time()
fails = []


def keep(**kw):
    T.update(kw)
    with open(os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(T, f)


def say(*a):
    print("%5d s " % (time.time() - t0), *a, flush=True)


def check(ok, what, more=""):
    say("PASS" if ok else "FAIL", what, ("" if ok else "\n         " + str(more)[:1500]))
    if not ok:
        fails.append(what)
    return bool(ok)


def on(cmd, timeout=900, stdin=None):
    """A command on the VM host."""
    # (errors: a VM's console holds bytes of its firmware and its boot menu that are no UTF-8)
    r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", VMHOST, cmd], capture_output=True, text=True,
                       errors="replace", timeout=timeout, input=stdin)
    return r.returncode, (r.stdout + r.stderr).strip()


def vm(script, timeout=600, stdin=None):
    """(exit code, output) of a shell script as root on the VM: by the network's admin key, through the VM host."""
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ProxyJump=" + VMHOST, "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + os.path.join(S, "known_hosts"),
            "-i", KEY, "core@" + T["address"], "sudo sh -c " + shlex.quote(script)]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=stdin)
    except subprocess.TimeoutExpired:
        return 124, ""
    return r.returncode, "\n".join(x for x in (r.stdout + r.stderr).splitlines() if "Permanently added" not in x).strip()


def tool():
    """This tree's kiwi-server. Once the machine's encrypted system disk is stood in for (encrypted_system), its answer whether
    that disk is encrypted is too: the cloud images' own is not, and no key of a data disk goes to such a one (atrest.check)."""
    if not T.get("encrypted"):
        return KIWI
    at = os.path.join(S, "kiwi-encrypted")
    with open(at, "w") as f:
        f.write("#!/usr/bin/env python3\nimport sys\nsys.path.insert(0, %r)\nfrom kiwiserver import atrest, cli\natrest.measured = lambda tgt: 'luks'\n"
                "sys.exit(cli.main(sys.argv[1:]))\n" % os.path.join(ROOT, "lib"))
    os.chmod(at, 0o700)
    return at


def kiwi(*args, timeout=1800, stdin=None, env=None):
    """(exit code, output) of this tree's kiwi-server on the throwaway network."""
    e = dict(os.environ, KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0", **(env or {}))
    e.pop("SSH_AUTH_SOCK", None)
    r = subprocess.run([tool(), *args], capture_output=True, text=True, timeout=timeout, env=e,
                       **({"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}))
    return r.returncode, (r.stdout + r.stderr).strip()


def wait(test, limit, every=5):
    began = time.time()
    while time.time() - began < limit:
        if test():
            return round(time.time() - began)
        time.sleep(every)
    return None


def ssh_target():
    return "core@" + T["address"]


def fleet_edit(change):
    """The throwaway network's file, changed by `change(the machine's entry, the whole file)`."""
    import yaml
    d = yaml.safe_load(open(FLEET))
    change(d["hosts"][HOST], d)
    with open(os.open(FLEET, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(yaml.safe_dump(d, sort_keys=False))


def mounts():
    import yaml
    return list((yaml.safe_load(open(FLEET))["hosts"][HOST]).get("mounts") or [])


def drives():
    """The machine's whole disks as `disks --porcelain` gives them (what every surface shows): {its typed name: drive}."""
    rc, out = kiwi("disks", FLEET, HOST, "--ssh", ssh_target(), "--porcelain")
    if rc != 0:
        raise SystemExit("disks failed: " + out[-800:])
    got = json.loads(out[out.index("{"):])
    return {d["type_name"] or d["path"]: d for d in got["drives"]}


def apply():
    rc, out = kiwi("apply", FLEET, HOST, "--ssh", ssh_target())
    return rc, out


# ---- the VM ------------------------------------------------------------------------------------------------------
def make_fleet(system):
    """A network of one machine at home and this one, by `init`; this one bare, reached by its address."""
    import yaml
    d = os.path.join(S, "fleet")
    subprocess.run(["rm", "-rf", d])
    os.makedirs(d, mode=0o700)
    answers = {"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "none",
               "lan_subnet": "192.168.122.0/24", "lan_gateway": "192.168.122.1",
               "nodes": [{"name": "feijoa", "preset": "minimal", "address": "192.168.122.3", "target": "coreos"}]}
    with open(os.path.join(S, "answers.json"), "w") as f:
        json.dump(answers, f)
    rc, out = kiwi("init", FLEET, "--answers", os.path.join(S, "answers.json"), "--no-store")
    if rc != 0:
        raise SystemExit("init failed: " + out[-800:])
    doc = yaml.safe_load(open(FLEET))
    # (feijoa is never set up: it is in the file as the machine that would run the Tang server `home`)
    doc["hosts"][HOST] = {"role": "bare", "target": "coreos" if system == "coreos" else "debian", "network": {"dhcp": True},
                          "quiet": ["disk-plain"], "updates": {"enabled": False}}
    if system != "coreos":
        doc["hosts"][HOST]["debian"] = {"encrypt": False}
    with open(os.open(FLEET, os.O_WRONLY | os.O_TRUNC, 0o600), "w") as f:
        f.write(yaml.safe_dump(doc, sort_keys=False))
    with open(os.path.join(d, "drills.yaml"), "w") as f:
        f.write("allowed: [%s]\n" % HOST)


def record_console():
    """The VM's console into a file of ours, from its start (the socket is qemu's)."""
    on("cd %s && { nohup python3 -c 'import socket,sys,time\ns=socket.socket(socket.AF_UNIX)\nfor i in range(50):\n    try: s.connect(sys.argv[1]); break\n"
       "    except OSError: time.sleep(0.2)\nf=open(sys.argv[2],\"ab\")\nwhile True:\n    d=s.recv(4096)\n    if not d: break\n    f.write(d); f.flush()' "
       "%s/serial %s/console.log & } >/dev/null 2>&1 </dev/null" % (D, D, D))      # (the braces: a shell left behind would hold this SSH session)


def up(system):
    if system != "coreos" and system not in IMAGES:
        raise SystemExit("up debian13 | debian12 | ubuntu2604 | coreos")
    down(quiet=True)
    T.clear()
    make_fleet(system)
    pub = open(KEY + ".pub").read().strip()
    if system == "coreos":
        image = "fcos.qcow2"
        rc, out = on("set -e; mkdir -p %s; cd %s; if [ ! -f fcos.qcow2 ]; then "
                     "read -r url sum <<<\"$(curl -fsSL https://builds.coreos.fedoraproject.org/streams/stable.json | python3 -c 'import json,sys; "
                     "d=json.load(sys.stdin)[\"architectures\"][\"x86_64\"][\"artifacts\"][\"qemu\"][\"formats\"][\"qcow2.xz\"][\"disk\"]; "
                     "print(d[\"location\"], d[\"sha256\"])')\"; curl -fsSLo fcos.qcow2.xz \"$url\"; "
                     "echo \"$sum  fcos.qcow2.xz\" | sha256sum -c - >/dev/null; xz -d fcos.qcow2.xz; basename \"$url\" > fcos.version; fi" % (D, D), 3600)
        ign = {"ignition": {"version": "3.3.0"},
               "passwd": {"users": [{"name": "core", "sshAuthorizedKeys": [pub]}]},
               "storage": {"files": [{"path": "/etc/hostname", "mode": 420, "contents": {"source": "data:,hdisk-lab"}}]}}
        seed = "--sysinfo type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=%s/vm.ign" % D
        on("cat > %s/vm.ign && chmod 0644 %s/vm.ign" % (D, D), stdin=json.dumps(ign))
    else:
        image, base, name = IMAGES[system]
        sums = "sha256sum" if system.startswith("ubuntu") else "sha512sum"
        rc, out = on("set -e; mkdir -p %s; cd %s; if [ ! -f %s ]; then curl -fsSLo SUMS-%s %s/%s; curl -fsSLo %s %s/%s; "
                     "grep '[ *]%s$' SUMS-%s | %s -c - >/dev/null; mv %s %s; fi"
                     % (D, D, image, system, base, sums.upper().replace("SUM", "SUMS"), name, base, name, name, system, sums, name, image), 3600)
        user = ("#cloud-config\nssh_pwauth: false\nusers:\n  - name: core\n    groups: [sudo]\n    shell: /bin/bash\n"
                "    sudo: \"ALL=(ALL) NOPASSWD:ALL\"\n    ssh_authorized_keys: [\"%s\"]\n" % pub)
        on("set -e; cd %s; rm -rf seed; mkdir seed; printf 'instance-id: %s-%d\\nlocal-hostname: %s\\n' > seed/meta-data; "
           "cat > seed/user-data; xorriso -as mkisofs -quiet -output seed.iso -volid cidata -joliet -rock seed/user-data seed/meta-data"
           % (D, VM, int(time.time()), VM), stdin=user)
        # (as a virtio disk: Debian 12's cloud kernel has no driver for a CD drive, and its first start found no seed)
        seed = "--disk path=%s/seed.iso,device=disk,bus=virtio,target.dev=vdz,readonly=on,serial=KIWISEED" % D
    if rc != 0:
        raise SystemExit("the image: " + out[-600:])
    # (Ubuntu 26.04 stopped after GRUB with Secure Boot on, under the firmware of Debian 12's VM host)
    firmware = "uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no" \
        if system.startswith("ubuntu") else "uefi"
    disks = ""
    for target, bus, serial, wwn in DISKS:
        size = SIZES.get(serial, "2G")
        on("qemu-img create -q -f qcow2 %s/%s.qcow2 %s" % (D, target, size))
        disks += " --disk path=%s/%s.qcow2,bus=%s,target.dev=%s%s%s" % (D, target, bus, target, ",serial=" + serial if serial else "",
                                                                         ",wwn=" + wwn if wwn else "")
    rc, out = on("set -e; cd %s; cp %s system.qcow2; qemu-img resize -q system.qcow2 %s; "
                 "virt-install --connect qemu:///system --name %s --memory %d --vcpus 2 --cpu host-passthrough --boot %s --import "
                 "--disk path=%s/system.qcow2,bus=virtio,target.dev=vda %s --controller scsi,model=virtio-scsi %s --osinfo linux2022 "
                 "--graphics none --noautoconsole --network network=default,model=virtio,mac=%s --serial unix,path=%s/serial,mode=bind >/dev/null"
                 % (D, image, SYSTEM, VM, MEMORY, firmware, D, disks, seed, MAC, D), 600)
    if rc != 0:
        raise SystemExit("the VM: " + out[-800:])
    record_console()
    say("the VM %s (%s, %d MB, %d extra disks) is started on %s" % (VM, system, MEMORY, len(DISKS), VMHOST))
    address = [None]
    try:
        os.remove(os.path.join(S, "known_hosts"))
    except OSError:
        pass

    def answers():      # (a VM made anew gets another lease, and the one before it is still listed: the one that answers)
        rc, out = on("%s domifaddr %s --source lease" % (V, VM))
        for a in re.findall(r"(\d+\.\d+\.\d+\.\d+)/", out)[::-1]:
            keep(address=a, system=system)
            if vm("true", 12)[0] == 0:
                address[0] = a
                return True
        return False
    if wait(answers, 420) is None:
        raise SystemExit("the VM does not answer SSH (its console: %s/console.log on %s)" % (D, VMHOST))
    if system == "coreos":      # the Ignition file is read at the first start only: out of the VM's definition
        on("%s dumpxml --inactive %s > /dev/shm/%s.xml && python3 -c 'import re,sys; p=sys.argv[1]; s=open(p).read(); "
           "open(p,\"w\").write(re.sub(r\"\\s*<sysinfo type=.fwcfg.>.*?</sysinfo>\", \"\", s, flags=re.S))' /dev/shm/%s.xml "
           "&& %s define /dev/shm/%s.xml >/dev/null; rm -f /dev/shm/%s.xml %s/vm.ign" % (V, VM, VM, VM, V, VM, VM, D))
        vm("systemctl mask --now zincati.service")      # (Kiwi's own media set its updates; here it fetched one and restarted in the middle of a step)
    else:
        vm("cloud-init status --wait >/dev/null 2>&1; true", 300)
        on("%s detach-disk %s vdz --live --config >/dev/null 2>&1; %s detach-disk %s vdz --config >/dev/null 2>&1" % (V, VM, V, VM))      # the seed: read, and out
        time.sleep(3)
    rc, out = vm(". /etc/os-release; echo \"$PRETTY_NAME\"; lsblk --version; cryptsetup --version | head -n 1")
    check(rc == 0, "the VM answers at %s: %s" % (address[0], " | ".join(out.splitlines())))


def down(quiet=False):
    on("%s destroy %s >/dev/null 2>&1; %s undefine %s --nvram >/dev/null 2>&1 || %s undefine %s >/dev/null 2>&1; "
       "cd %s 2>/dev/null && rm -rf system.qcow2 vd?.qcow2 sda.qcow2 swap-*.qcow2 seed seed.iso vm.ign console.log serial" % (V, VM, V, VM, V, VM, D))
    if not quiet:
        subprocess.run(["rm", "-rf", os.path.join(S, "fleet"), STATE, os.path.join(S, "known_hosts"), os.path.join(S, "answers.json")])
        say("the VM %s and its disks are gone (the images stay in %s on %s)" % (VM, D, VMHOST))


def restart(hard=False):
    """The VM started anew: by its own shutdown, or (`hard`) its power cut."""
    if hard:
        on("%s destroy %s >/dev/null" % (V, VM))
    else:
        on("%s shutdown %s >/dev/null" % (V, VM))
        if wait(lambda: "shut off" in on("%s domstate %s" % (V, VM))[1], 120, 3) is None:
            on("%s destroy %s >/dev/null" % (V, VM))
    on("%s start %s >/dev/null" % (V, VM))
    return wait(lambda: vm("true", 15)[0] == 0, 300, 3)


STEPS = {}


def step(f):
    STEPS[f.__name__] = f
    return f


def by_id(serial):
    return next(k for k, d in drives().items() if d.get("serial") == serial)


def use(name, *more, at=True):
    """`disks NETWORK MACHINE DISK --use …`: (exit code, what it said)."""
    return kiwi("disks", FLEET, HOST, name, "--use", *more, "--ssh", ssh_target())


# (the volume that stands in for the system's: / of a cloud image is not encrypted, so nothing would be its own disk)
STANDIN = "own_disks() { readlink -f /dev/disk/by-id/virtio-KIWISYSTEM; }\n"


def control():
    """The control node's own calls (Control.disks, Control.use_disk: what its page, its API and Kiwi Server's dialog
    call), in this process. The throwaway network has no secret store, so none is closed; its kiwi-server reaches the
    machine at its address, where a network knows it by its name."""
    sys.path.insert(0, os.path.join(ROOT, "lib"))
    os.environ.update(KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0")
    os.environ.pop("SSH_AUTH_SOCK", None)
    from kiwiserver import control as controlmod
    at = os.path.join(S, "kiwi-at")
    with open(at, "w") as f:
        f.write("#!/usr/bin/env python3\nimport sys\nsys.path.insert(0, %r)\nfrom kiwiserver import atrest, cli, luks, remote\n_reach = remote.reach\n"
                "remote.reach = lambda host, override=None: _reach(host, override or (%r if host.name == %r else None))\n"
                "if sys.argv[1:2] == ['remove']:        # (it asks first whether the machine answers, at the addresses a network knows)\n"
                "    remote.answering = lambda host: %r if host.name == %r else None\n"
                "%sluks.SWAP_SCRIPT = luks.SWAP_SCRIPT.replace(atrest.OWN_DISKS, atrest.OWN_DISKS + %r)\n"
                "sys.exit(cli.main(sys.argv[1:]))\n" % (os.path.join(ROOT, "lib"), ssh_target(), HOST, ssh_target(), HOST, "atrest.measured = lambda tgt: 'luks'\n" if T.get("encrypted") else "", STANDIN if T.get("encrypted") else ""))
    os.chmod(at, 0o700)
    c = controlmod.Control(FLEET, kiwi_cmd=[at], run_dir=os.path.join(S, "control-run"))
    c.locked = lambda: False
    return c


def many_parts(dev, n=100):
    """A disk with n small partitions, a signature on each: erasing it takes seconds, so there is a middle to it."""
    return vm("set -e; { echo 'label: gpt'; i=0; while [ $i -lt %d ]; do echo 'size=8M'; i=$((i + 1)); done; } | sfdisk -q %s; "
              "udevadm settle; for p in $(lsblk -rnpo NAME %s | tail -n +2); do mkswap -q $p >/dev/null; done; udevadm settle; "
              "lsblk -rno NAME %s | wc -l" % (n, dev, dev, dev), 600)


def slow(target, iops=300):
    """The virtual disk as slow as a tired one (so many operations a second; 0: as fast as it is), on the VM host:
    then an erase of a hundred partitions has a middle that a second click or a power cut can meet."""
    return on("%s blkdeviotune %s %s --total-iops-sec %d --live" % (V, VM, target, iops))


# all signatures off a device, and all of it zero: as a new disk is
CLEAN = "{ wipefs -qa %(dev)s; blkdiscard -f -z %(dev)s || dd if=/dev/zero of=%(dev)s bs=4M conv=fsync; udevadm settle; } 2>/dev/null"


def held(dev):
    """A sum of what a disk holds, all of it, worked out without kiwi-server."""
    return vm("dd if=%s bs=4M iflag=direct 2>/dev/null | sha256sum" % dev)[1].split()[0]


def free_disks(*serials):
    """These disks as they came: off the machine's Data disks, unmounted, closed, nothing on them. (The drill's own
    cleaning between steps, on the machine itself; Use for data never does this.)"""
    names = drives()
    ids = [k for k, d in names.items() if d.get("serial") in serials]
    fleet_edit(lambda h, _d: h.__setitem__("mounts", [m for m in h.get("mounts") or [] if os.path.basename(m.split()[0]) not in ids]))
    for k in ids:
        p = names[k]["path"]
        vm("for m in $(lsblk -rno MOUNTPOINTS %s | grep .); do umount $m; done; for c in $(lsblk -rno NAME,TYPE %s | awk '$2 == \"crypt\" {print $1}'); do "
           "cryptsetup close $c; done; vgchange -an >/dev/null 2>&1; for x in $(lsblk -rnpo NAME %s | sed '1!G;h;$!d'); do wipefs -qa $x; done; "
           "%s; true" % (p, p, p, CLEAN % {"dev": p}))
    apply()


@step
def report():
    """The report's disks against the machine's own lsblk and /dev/disk/by-id."""
    got = drives()
    check(len(got) >= len(DISKS) + 1, "the machine reports its disks (%d; with an lsblk without ID-LINK it showed none)" % len(got))
    rc, out = vm("for d in $(lsblk -dnpo NAME -e 7,11); do best=; for l in /dev/disk/by-id/*; do [ \"$(readlink -f $l)\" = $d ] || continue; n=${l##*/}; "
                 "case $n in *-part*) continue;; esac; if [ -z \"$best\" ] || [ ${#n} -lt ${#best} ]; then best=$n; fi; done; "
                 "echo \"$d|$best|$(lsblk -dbno SIZE $d)|$(lsblk -dno SERIAL $d)|$(lsblk -dno MODEL $d | sed 's/ *$//')|$(lsblk -dno ID-LINK $d 2>/dev/null)\"; done; "
                 "lsblk --version")
    real = {ln.split("|")[0]: ln.split("|")[1:] for ln in out.splitlines() if ln.startswith("/dev/")}
    has_link = "ID-LINK" in vm("lsblk --list-columns 2>/dev/null || lsblk --help")[1]
    wrong = []
    for d in got.values():
        best, size, serial, model, link = (real.get(d["path"]) or ["?"] * 5)[:5]
        named = os.path.basename(d["id"]) if "/by-id/" in d["id"] else ""
        if named != best or str(d["size"]) != size or d["serial"] != serial or d["model"] != model or (has_link and best and link != best):
            wrong.append((d["path"], d["id"], best, link, d["size"], size, d["serial"], serial, d["model"], model))
        if d["id"] and vm("readlink -f %s" % shlex.quote(d["id"]))[1] != d["path"]:
            wrong.append((d["path"], d["id"], "its name does not lead to it"))
    check(not wrong, "each disk's name that stays is the shortest link in /dev/disk/by-id that leads to it%s, and model, serial "
          "number and size are lsblk's (%s)" % (", as lsblk's own ID-LINK says" if has_link else " (this lsblk has no ID-LINK)",
                                               out.splitlines()[-1]), wrong)
    nameless = [d for d in got.values() if d["is"] != "system" and "/by-path/" in d["id"]]
    check(len(nameless) == 1 and nameless[0]["ways"] == ["use"], "a disk without a serial number is named by its by-path name", nameless)
    system = [d for d in got.values() if d["is"] == "system"]
    check(len(system) == 1 and not system[0]["ways"], "the system disk is the one it runs on, and is not offered", system)
    free = [d for d in got.values() if d.get("serial", "").startswith("KIWIDATA")]
    check(all(d["is"] == "empty" and d["mark"] == "" and d["ways"] == ["use"] for d in free), "the new disks are empty: no mark, Use only",
          [(d["path"], d["is"], d["mark"], d["ways"]) for d in free])


@step
def empty():
    """Use for data on an empty disk, on a machine whose system disk is not encrypted."""
    name = by_id("KIWIDATA1")
    rc, out = use(name, "--dry-run")
    check(rc == 0 and "Not encrypted: this machine's system disk is not." in out and "encrypted (LUKS" not in out and not mounts(),
          "before anything is written it says: not encrypted, this machine's system disk is not (finding 6)", out)
    rc, out = use("vdb")
    check(rc != 0 and "name the disk by the name of it that stays" in out, "/dev names are refused: the name that stays is asked for", out)
    rc, out = use(name)
    check(rc == 0 and mounts() == ["/dev/disk/by-id/%s /mnt/data xfs" % name], "its line is in the machine's Data disks", out + str(mounts()))
    rc, out = use(name)
    check(rc != 0 and "a data disk already" in out and len(mounts()) == 1, "a second Use for the same disk is refused", out)
    rc, out = apply()
    check(rc == 0, "the apply goes through", out[-1500:])
    rc, out = vm("findmnt -rno SOURCE,FSTYPE --target $(realpath -m /mnt/data); cat /run/kiwi-server/data-disks; lsblk -rno FSTYPE /dev/disk/by-id/%s; "
                 "ls /etc/kiwi-server/disks/" % name)
    check("xfs" in out and " ok plain" in out and "crypto_LUKS" not in out and ".key" not in out,
          "the disk has a filesystem and is mounted; not encrypted, and no key file is on the machine", out)
    rc, script = kiwi("script", FLEET, HOST)
    check(rc == 0 and "/mnt/data xfs 0 -" in script and "wipefs -a" not in script, "its role script holds no key and erases nothing", script[-300:])


def refusals(name, what, said):
    """A disk with data: never used as empty, never erased without its name and the mark of what was shown."""
    d = drives()[name]
    check(d["is"] == "has-data" and "erase" in d["ways"] and re.fullmatch(r"[0-9a-f]{16}", d["mark"] or "") and said in d["what"],
          "%s: shown as what it holds (%s), with a mark" % (what, d["what"]), d)
    before = held(d["path"])
    tries = [(("--use",), "is not empty"), (("--erase", ""), "needs its name typed"), (("--erase", "yes", "--mark", d["mark"]), "needs its name typed"),
             (("--erase", os.path.basename(d["path"]), "--mark", d["mark"]), "needs its name typed"),
             (("--erase", name.upper() if name != name.upper() else name.lower(), "--mark", d["mark"]), "needs its name typed"),
             (("--erase", name), "needs the mark of what was shown"), (("--erase", name, "--mark", "0123456789abcdef"), "holds something else now")]
    bad = []
    for more, why in tries:
        rc, out = kiwi("disks", FLEET, HOST, name, *(more if more[0] == "--use" else ("--use",) + more), "--ssh", ssh_target())
        if rc == 0 or why not in out:
            bad.append((more, out[-300:]))
    after = held(d["path"])
    check(not bad and before == after and name not in str(mounts()),
          "%s: refused as an empty disk, without its name, with another name, with /dev's name, in another case, without the mark and "
          "with another mark; nothing on it changed, no line" % what, bad or (before, after))
    return d


@step
def refuse():
    """A filesystem, LUKS, a partition table alone, an LVM member: each refused, then erased with its name."""
    name = by_id("KIWIDATA2")
    dev = drives()[name]["path"]
    if T["system"] != "coreos":
        vm("export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null 2>&1; apt-get install -y -q cryptsetup lvm2 xfsprogs >/dev/null 2>&1", 900)
    for what, make, said, in_use in (
            ("a disk with a filesystem", "mkfs.ext4 -q -L photos %s; mount %s /mnt; echo kept > /mnt/proof; umount /mnt" % (dev, dev), 'ext4 "photos"', ""),
            ("a disk in LUKS", "printf %%s drillsecret7 > /run/k; cryptsetup luksFormat --batch-mode --type luks2 --key-file /run/k %s; rm -f /run/k" % dev, "crypto_LUKS", ""),
            ("a disk with a partition table and no partition (finding 4)", "echo 'label: gpt' | sfdisk -q %s" % dev, "a partition table, no partition", ""),
            ("a disk that is an LVM member", "pvcreate -qq -ff -y %s; vgcreate -qq kiwidrill %s; lvcreate -qq -y -L 64M -n lv kiwidrill" % (dev, dev), "LVM2_member",
             "vgchange -an kiwidrill"),
            ("a disk full of data without a signature (a volume of VeraCrypt or plain dm-crypt)", "%s; dd if=/dev/urandom of=%s bs=1M count=64 conv=fsync 2>/dev/null; "
             "[ -z \"$(wipefs -n %s)$(blkid -p %s)\" ]" % (CLEAN % {"dev": dev}, dev, dev, dev), "data without a filesystem known here", "")):
        rc, out = vm("set -e; %s; udevadm settle" % make, 300)
        if rc != 0:
            check(False, "%s: made for the drill" % what, out)
            continue
        d = refusals(name, what, said)
        if in_use:      # its volume group is active: in use, so not even its name erases it
            rc, out = use(name, "--erase", name, "--mark", d["mark"])
            check(rc != 0 and "in use" in out and "LVM2_member" in vm("lsblk -rno FSTYPE %s" % dev)[1],
                  "%s, while its volume group is active: not erased with its name either (in use)" % what, out)
            vm(in_use)
            d = drives()[name]
        before = held(dev)
        rc, out = use(name, "--erase", name, "--mark", d["mark"], "--dry-run")
        check(rc == 0 and "is erased now: " in out and d["title"] in out and held(dev) == before,
              "%s: the dry run names it (model or name, size, serial number) and what is lost, and erases nothing" % what, out)
        rc, out = use(name, "--erase", name, "--mark", d["mark"])
        left = vm("wipefs -n %s; lsblk -rno NAME,FSTYPE %s | tail -n +2; { dd if=%s bs=1M count=8; dd if=%s bs=1M skip=2044; } 2>/dev/null | tr -d '\\0' | head -c 20 | od -c | head -n 1 | grep -v '^0000000$'"
                  % (dev, dev, dev, dev))[1]
        line = "/dev/disk/by-id/%s " % name
        check(rc == 0 and not left and any(m.startswith(line) for m in mounts()), "%s: erased with its name and the mark shown; its line "
              "is the line of an empty disk" % what, out + left)
        check(not any("erase" in m for m in mounts()), "no word of the erase is in the line (findings 2 and 3)", mounts())
        fleet_edit(lambda h, _d: h.__setitem__("mounts", [m for m in h["mounts"] if not m.startswith(line)]))
    rc, out = use(name)
    rc2, out2 = apply()
    check(rc == 0 and rc2 == 0 and " ok plain" in vm("cat /run/kiwi-server/data-disks | grep data2")[1], "the erased disk is used as an empty one: "
          "a filesystem, mounted at /mnt/data2", out + out2[-800:])


@step
def twice():
    """A second Use for data while the first one erases."""
    import threading
    name = by_id("KIWIDATA3")
    dev = drives()[name]["path"]
    rc, out = many_parts(dev)
    c = control()
    d = next(x for x in c.disks(HOST)["drives"] if x["type_name"] == name)
    check(d["is"] == "has-data" and d["what"].startswith("100 partitions: swap, 8 MB;") and d["what"].endswith("and more"),
          "a disk with 100 partitions, as the control node shows it: %s" % d["what"], d["what"])
    slow("vdd")
    said = {}

    def click(n):
        try:
            said[n] = ("ok", c.use_disk(HOST, name, "erase", typed=name, mark=d["mark"]))
        except Exception as e:      # noqa: BLE001
            said[n] = ("refused", str(e))
    began = time.time()
    first = threading.Thread(target=click, args=(1,))
    first.start()
    time.sleep(5)
    click(2)
    first.join()
    took = time.time() - began
    lines = [m for m in mounts() if name in m]
    check(said[1][0] == "ok" and said[2][0] == "refused" and "right now" in said[2][1] and len(lines) == 1,
          "the control node: the second click, 5 s into a Use for data of %.0f s, is refused; one line" % took, (said, lines))
    slow("vdd", 0)
    check(not vm("wipefs -n %s; lsblk -rno NAME %s | tail -n +2" % (dev, dev))[1], "the disk is erased once, in full", "")
    # without a control node: two commands at once, the machine lets one erase at a time
    fleet_edit(lambda h, _d: h.__setitem__("mounts", [m for m in h["mounts"] if name not in m]))
    many_parts(dev)
    mark = drives()[name]["mark"]
    slow("vdd")
    out2 = {}
    t = threading.Thread(target=lambda: out2.__setitem__(1, use(name, "--erase", name, "--mark", mark)))
    t.start()
    time.sleep(1.0)
    out2[2] = use(name, "--erase", name, "--mark", mark)
    t.join()
    slow("vdd", 0)
    lines = [m for m in mounts() if name in m]
    check(out2[1][0] == 0 and out2[2][0] != 0 and len(lines) == 1 and ("being erased right now" in out2[2][1] or "something else now" in out2[2][1]),
          "two commands at once: the second one erases nothing and writes no line (%s)" % out2[2][1].splitlines()[-1][:120], out2)
    rc, out = apply()
    check(rc == 0 and " ok plain" in vm("grep data3 /run/kiwi-server/data-disks")[1], "the apply makes it a data disk", out[-800:])


@step
def cut():
    """The power cut in the middle of an erase."""
    name = by_id("KIWIDATA4")
    dev = drives()[name]["path"]
    for attempt in (1, 2, 3):
        many_parts(dev)
        d = drives()[name]
        lines = list(mounts())
        slow("vdg")
        p = subprocess.Popen([KIWI, "disks", FLEET, HOST, name, "--use", "--erase", name, "--mark", d["mark"], "--ssh", ssh_target()],
                             env=dict(os.environ, KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0"), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        # (the power goes when the first partitions are erased, the last ones first: read from the disk itself. lsblk also shows fewer
        # for a moment when the erase has the partition table read again, before anything is written)
        wait(lambda: vm("[ -b %s97 ] && s=$(dd if=%s97 bs=4096 count=1 2>/dev/null | tail -c 10 | tr -d '\\0') && [ \"$s\" != SWAPSPACE2 ]" % (dev, dev), 20)[0] == 0, 120, 1)
        on("%s destroy %s >/dev/null" % (V, VM))
        out = p.communicate(timeout=120)[0]
        on("%s start %s >/dev/null" % (V, VM))
        if wait(lambda: vm("true", 15)[0] == 0, 300, 3) is None:
            return check(False, "the VM is back after its power cut", "")
        left = int(vm("lsblk -rno FSTYPE %s | grep -c swap" % dev)[1] or 0)
        say("     the power cut in the erase: %d of 100 partitions still hold their signature" % left)
        if 0 < left < 100:
            break
        # (too early or too late for a middle: as before the try, then once more)
        fleet_edit(lambda h, _d: h.__setitem__("mounts", [m for m in h.get("mounts") or [] if name not in m]))
    check(0 < left < 100, "the VM was killed in the middle of the erase (%d of 100 partitions not erased yet)" % left, out)
    check(p.returncode != 0 and mounts() == lines, "the command ended with an error and wrote no line", out[-400:])
    rc, out = apply()
    check(rc == 0, "the apply goes through: nothing is in its way (finding 5)", out[-800:])
    now = drives()[name]
    check(now["is"] == "has-data" and "erase" in now["ways"] and now["mark"] != d["mark"] and "%d partitions" % 100 in now["what"],
          "the disk is offered again as what it holds now, with another mark: %s" % now["what"][:80], now)
    rc, out = use(name, "--erase", name, "--mark", d["mark"])
    check(rc != 0 and "something else now" in out, "the mark of before the power cut erases nothing", out)
    rc, out = use(name, "--erase", name, "--mark", now["mark"])
    rc2, out2 = apply()
    at = vm("realpath -m %s" % next((m.split()[1] for m in mounts() if name in m), "/nonexistent"))[1]
    check(rc == 0 and rc2 == 0 and "%s ok plain" % at in vm("cat /run/kiwi-server/data-disks")[1],
          "erased again by its name, with what was shown now; the apply makes it a data disk", out + out2[-600:])


def as_installed_anew(places):
    """The system disk as a machine installed anew has it, for its data disks: closed, and nothing of them on it (no
    key file, no table, no line in fstab or crypttab, no unit). The data disks are not touched."""
    return vm("systemctl disable -q --now kiwi-data-disks.service 2>/dev/null; for at in %s; do umount $at; "
              "n=0; until cryptsetup close kiwi-data$(echo $at | tr / -) 2>/dev/null; do n=$((n + 1)); [ $n -lt 15 ] || { grep -l \" $at \" /proc/[0-9]*/mountinfo; break; }; sleep 1; done; done; "
              "sed -i '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/d' /etc/fstab /etc/crypttab; "
              "rm -rf /etc/kiwi-server/disks /run/kiwi-server/data-disks /etc/systemd/system/kiwi-data-disks.service /usr/local/sbin/kiwi-data-disks; "
              "systemctl daemon-reload; ls /dev/mapper" % " ".join(places))


def format_cuts(serial, target, way, moments):
    """The power cut while an apply formats a data disk: at each of `moments` (what the disk holds by then: words,
    a shell test on $dev and $name) the VM is killed, started again, and the next apply has to finish the disk. A third word: so many operations a
    second the disk makes meanwhile."""
    name = by_id(serial)
    for words, test, *iops in moments:
        free_disks(serial)
        dev = drives()[name]["path"]
        rc, out = use(name)
        at = vm("realpath -m %s" % next((m.split()[1] for m in mounts() if name in m), "/nonexistent"))[1]
        mapper = "kiwi-data" + at.replace("/", "-")
        vm("rm -f /etc/kiwi-server/disks/%s.*" % mapper)
        slow(target, *(iops or [40]))
        p = subprocess.Popen([tool(), "apply", FLEET, HOST, "--ssh", ssh_target()], env=dict(os.environ, KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0"),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        seen = vm("dev=%s name=%s; n=0; until %s; do n=$((n + 1)); [ $n -lt 9000 ] || exit 9; sleep 0.05; done 2>/dev/null" % (dev, mapper, test), 300)[0]
        on("%s destroy %s >/dev/null" % (V, VM))
        try:
            out = p.communicate(timeout=60)[0]
        except subprocess.TimeoutExpired:       # (its SSH session has nobody at the other end)
            p.kill()
            out = p.communicate()[0]
        on("%s start %s >/dev/null" % (V, VM))
        if wait(lambda: vm("true", 15)[0] == 0, 300, 3) is None:
            return check(False, "the VM is back after its power cut", "")
        dev = drives()[name]["path"]
        left = vm("blkid -p -o export %s | grep -E '^(TYPE|UUID)='; ls /etc/kiwi-server/disks/; "
                  "cryptsetup luksDump %s 2>/dev/null | grep -cE '^  [0-9]+: luks2'" % (dev, dev))[1]
        check(seen == 0 and p.returncode != 0 and ".making" in left, "the VM was killed in the middle of an apply that formats (%s): left on the disk: %s"
              % (words, " ".join(left.split()) or "nothing"), out[-400:])
        rc, out = apply()
        state = vm("cat /run/kiwi-server/data-disks; echo w > %s/proof && sync && cat %s/proof; ls /etc/kiwi-server/disks/" % (at, at))[1]
        check(rc == 0 and "%s ok %s" % (at, way) in state and "\nw" in "\n" + state and ".making" not in state,
              "the next apply finishes it: a filesystem, mounted at its place (cut: %s)" % words, out[-700:] + "\n" + state)
        rc, out = apply()
        check(rc == 0 and vm("cat %s/proof" % at)[1] == "w", "and the apply after that formats nothing: a file on it is still there", out[-400:])


# (the magic alone, read past nothing: a blkid in a loop took all the operations a slow disk has)
FS_THERE = "[ \"$(head -c 4 $dev | tr -d '\\0')\" = XFSB ]"
LUKS_THERE = "[ \"$(head -c 4 $dev | tr -d '\\0')\" = LUKS ]"
# (cryptsetup fills the place of the key slots with noise before it writes the header: nothing any tool knows)
NOISE_THERE = "[ \"$(dd if=$dev bs=4k skip=64 count=1 2>/dev/null | tr -d '\\0' | wc -c)\" != 0 ]"
# (its UUID is noted, and hardly anything of the filesystem is on the disk)
INNER_NOTED = "grep -q '^fs ' /etc/kiwi-server/disks/$name.making"
INNER_THERE = "[ -e /dev/mapper/$name ] && [ \"$(head -c 4 /dev/mapper/$name | tr -d '\\0')\" = XFSB ]"


@step
def formatting():
    """The power cut while an apply makes the filesystem, on a machine whose data disks are not encrypted."""
    format_cuts("KIWIDATA4", "vdg", "plain", [("xfs begun", FS_THERE, 15)])


@step
def swap():
    """Another disk under the same name between the look and the click."""
    name = by_id("KIWISCSI1")
    dev = drives()[name]["path"]
    vm("mkfs.ext4 -q -L old-backup %s; udevadm settle" % dev)
    shown = drives()[name]
    check(shown["is"] == "has-data" and 'ext4 "old-backup"' in shown["what"], "the look: %s" % shown["what"], shown)
    # the disk in that place is another one now, with the same WWN (a clone): the family's pictures
    rc, out = on("set -e; cd %s; qemu-img create -q -f qcow2 swap-sda.qcow2 2G; %s detach-disk %s sda --live >/dev/null; sleep 3; "
                 "%s attach-disk %s %s/swap-sda.qcow2 sda --targetbus scsi --driver qemu --subdriver qcow2 --wwn 5000c500a1b2c3d4 "
                 "--serial KIWISCSI1 --live >/dev/null" % (D, V, VM, V, VM, D))
    wait(lambda: vm("test -b /dev/disk/by-id/%s" % name)[0] == 0, 60, 2)
    dev = vm("readlink -f /dev/disk/by-id/%s" % name)[1]
    rc2, out2 = vm("mkfs.ext4 -q -L pictures %s && mount %s /mnt && echo family > /mnt/2019.jpg && umount /mnt; udevadm settle" % (dev, dev))
    check(rc == 0 and rc2 == 0, "another disk is in its place, under the same name (a hot swap on the VM host)", out + out2)
    before = vm("lsblk -rno FSTYPE,LABEL,UUID %s" % dev)[1]
    rc, out = use(name, "--erase", name, "--mark", shown["mark"])
    check(rc != 0 and "something else now than what was shown" in out and "Nothing was erased" in out
          and vm("lsblk -rno FSTYPE,LABEL,UUID %s" % dev)[1] == before and name not in str(mounts()),
          "the click with the name typed is refused: the disk holds something else than what was shown; nothing erased (finding 1)", out)
    c = control()
    try:
        c.use_disk(HOST, name, "erase", typed=name, mark=shown["mark"])
        said = "erased"
    except Exception as e:      # noqa: BLE001
        said = str(e)
    check("something else now than what was shown" in said and vm("lsblk -rno FSTYPE,LABEL,UUID %s" % dev)[1] == before,
          "the control node refuses the same click", said)
    # and where the surface was got around: the machine itself works the mark out once more
    sys.path.insert(0, os.path.join(ROOT, "lib"))
    from kiwiserver import datadisk
    rc, out = vm(datadisk.ERASE_SH % (shlex.quote("/dev/disk/by-id/" + name), shlex.quote(shown["mark"])))
    check("kiwi-erase: changed" in out and vm("lsblk -rno FSTYPE,LABEL,UUID %s" % dev)[1] == before,
          "the script on the machine erases nothing for the old mark", out)


@step
def again():
    """An apply erases nothing, whatever a data disk holds later (finding 2: a reverted snapshot, an image written back)."""
    name = by_id("KIWIDATA3")
    dev = drives()[name]["path"]
    at = vm("realpath -m /mnt/data3")[1]
    # what the disk held before its erase is on it again
    rc, out = vm("set -e; umount %s; wipefs -qa %s; mkfs.ext4 -q -L came-back %s; udevadm settle; n=0; until mount -t ext4 %s /mnt; do n=$((n + 1)); [ $n -lt 10 ]; sleep 1; done; echo old > /mnt/old-content; umount /mnt; udevadm settle" % (at, dev, dev, dev))
    rc2, out2 = apply()
    rc3, out3 = vm("cat %s/old-content; blkid -c /dev/null -o value -s TYPE -s LABEL %s" % (at, dev))         # (lsblk asks udev, which may be late)
    check(rc == 0 and rc2 == 0 and sorted(out3.split()) == ["came-back", "ext4", "old"],
          "the disk under a data disk's line holds other content again: the apply mounts it as it is and erases nothing", out + out2[-500:] + out3)
    rc, script = kiwi("script", FLEET, HOST)
    check("wipefs -a" not in script and "erase=" not in script and "mkfs" in script, "the role script erases nothing (no wipefs -a in it)", "")
    # an empty disk that is not empty for wipefs: the apply stops and says so, nothing is formatted
    vm("umount %s; wipefs -qa %s; echo 'label: gpt' | sfdisk -q %s; udevadm settle" % (at, dev, dev))
    rc, out = apply()
    check(rc != 0 and "is not empty and has no filesystem kiwi-server knows" in out and "gpt" in vm("wipefs -n %s" % dev)[1],
          "a partition table under a data disk's line: the apply stops and says so; nothing is formatted", out[-600:])
    # data without a signature under its line: nothing any tool knows, and no empty disk
    vm(CLEAN % {"dev": dev})                # (what it says is no part of the look below)
    rc, out = vm("dd if=/dev/urandom of=%s bs=1M count=64 conv=fsync 2>/dev/null; udevadm settle; wipefs -n %s; blkid -p %s" % (dev, dev, dev))
    before = held(dev)
    rc, said = apply()
    check(not out and rc != 0 and "is not empty and has no filesystem kiwi-server knows: nothing was done to it" in said and held(dev) == before,
          "data without a signature under a data disk's line: the apply stops and says so; the disk is byte for byte as before", out + said[-600:])
    vm(CLEAN % {"dev": dev})
    rc, out = apply()
    check(rc != 0 and "because a data disk used its name" in out and not vm("blkid -p %s" % dev)[1],
          "the disk empty under the name of a data disk that was used: the apply does not format it and says the way", out[-600:])
    fleet_edit(lambda h, _d: h.__setitem__("mounts", [m for m in h["mounts"] if name not in m]))
    rc, out = apply()
    rc2, out2 = use(name)
    rc3, out3 = apply()
    check(rc == 0 and rc2 == 0 and rc3 == 0 and vm("findmnt -no FSTYPE %s" % at)[1] == "xfs",
          "the way it says: out of Data disks, an apply, Use for data, an apply: an empty filesystem at the same place", out[-300:] + out2[-300:] + out3[-600:])


def facts_of():
    """The machine's report as kiwi-server reads it (facts.PROBE, facts.parse)."""
    sys.path.insert(0, os.path.join(ROOT, "lib"))
    from kiwiserver import facts
    rc, out = vm(facts.PROBE, 120)
    return facts.parse(out)


def once_mounted():
    """Each data disk is mounted once: systemd and Kiwi's own unit both mount it when its volume is there."""
    n = vm("cut -d' ' -f3 /etc/kiwi-server/disks/table | while read -r at; do echo $(grep -c \" $at \" /proc/self/mounts); done")[1].split()
    check(n and set(n) == {"1"}, "every data disk is mounted once, not one over the other", n)


@step
def boot():
    """A restart; and a data disk that is not there."""
    took = restart()
    wait(lambda: vm("systemctl is-active kiwi-data-disks.service")[1] == "active", 120, 3)       # (it starts after the network is up)
    rc, out = vm("cat /run/kiwi-server/data-disks; systemctl is-active kiwi-data-disks.service")
    places = [m.split()[1] for m in mounts()]
    once_mounted()
    check(took is not None and all("%s ok " % vm("realpath -m %s" % p)[1] in out for p in places) and out.endswith("active"),
          "after a restart (%s s) every data disk is mounted again: %s" % (took, ", ".join(places)), out)
    said = facts_of().get("data_disks")
    check(said and all(d["state"] == "ok" for d in said) and len(said) == len(places), "its report says so", said)
    # one taken out while it is off
    name = by_id("KIWIDATA4")
    on("%s shutdown %s >/dev/null" % (V, VM))
    wait(lambda: "shut off" in on("%s domstate %s" % (V, VM))[1], 120, 3)
    on("%s detach-disk %s vdg --config >/dev/null; %s start %s >/dev/null" % (V, VM, V, VM))
    wait(lambda: vm("true", 15)[0] == 0, 300, 3)
    wait(lambda: "missing" in vm("cat /run/kiwi-server/data-disks")[1], 120, 5)
    said = facts_of().get("data_disks") or []
    gone = [d for d in said if d["state"] == "missing"]
    check(len(gone) == 1 and gone[0]["at"].endswith("/mnt/data4") and all(d["state"] == "ok" for d in said if d is not gone[0]),
          "a data disk taken out: the machine starts, the others are mounted, its report says this one is missing", said)
    check(not vm("findmnt -rn $(realpath -m /mnt/data4)")[1], "nothing is mounted at its place", "")
    rc, out = apply()
    check(rc != 0 and "is not there" in out, "an apply stops and says the disk is not there", out[-500:])
    on("%s shutdown %s >/dev/null" % (V, VM))
    wait(lambda: "shut off" in on("%s domstate %s" % (V, VM))[1], 120, 3)
    on("%s attach-disk %s %s/vdg.qcow2 vdg --targetbus virtio --driver qemu --subdriver qcow2 --serial KIWIDATA4 --config >/dev/null; "
       "%s start %s >/dev/null" % (V, VM, D, V, VM))
    wait(lambda: vm("true", 15)[0] == 0, 300, 3)
    wait(lambda: vm("systemctl is-active kiwi-data-disks.service")[1] == "active", 120, 5)
    said = facts_of().get("data_disks") or []
    check(said and all(d["state"] == "ok" for d in said), "put back in: mounted again at the next start (%s)" % name, said)


@step
def hidden():
    """What a disk holds where no tool looks for a filesystem: in its middle, and in a partition of a btrfs that is mounted by its other disk."""
    free_disks("KIWIDATA3", "KIWISCSI1")
    name = by_id("KIWIDATA3")
    dev = drives()[name]["path"]
    vm("dd if=/dev/urandom of=%s bs=1M seek=900 count=64 conv=fsync 2>/dev/null" % dev)
    was, d = held(dev), drives()[name]
    check(d["is"] == "has-data" and d["ways"] == ["erase"], "64 MB of data in the middle of a disk, its first and last megabytes empty: it has data", d)
    rc, out = use(name)
    check(rc != 0 and "is not empty" in out and not [m for m in mounts() if name in m], "Use for data refuses it without its name", out)
    fleet_edit(lambda h, _d: h.setdefault("mounts", []).append("/dev/disk/by-id/%s /mnt/hidden xfs" % name))
    rc, out = apply()
    check(rc != 0 and "is not empty and has no filesystem kiwi-server knows: nothing was done to it" in out and held(dev) == was,
          "typed into the settings: the apply stops, and the disk holds what it held", out[-500:])
    fleet_edit(lambda h, _d: h.__setitem__("mounts", [m for m in h["mounts"] if name not in m]))
    rc, out = kiwi("disks", FLEET, HOST, name, "--ssh", ssh_target(), "--use", "--erase", name, "--mark", d["mark"], "--only-erase")
    check(rc == 0 and drives()[name]["is"] == "empty", "erased by its name: an empty disk", out[-400:])
    if vm("command -v mkfs.btrfs || { apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -y -q btrfs-progs; } >/dev/null 2>&1; command -v mkfs.btrfs && modprobe btrfs", 600)[0] != 0:
        say("this system has no btrfs: its part of the step is left out")
        return free_disks("KIWIDATA3", "KIWISCSI1")
    first = drives()[by_id("KIWISCSI1")]["path"]
    rc, out = vm("set -e; printf 'label: gpt\n,1G\n,\n' | sfdisk -q %s; udevadm settle; mkfs.btrfs -q -f %s %s1; mkfs.ext4 -q -F -L letters %s2; udevadm settle; mkdir -p /run/two; mount %s /run/two; echo here > /run/two/proof; sync"
                 % (dev, first, dev, dev, first))
    d = drives()[name]
    check(rc == 0 and d["is"] == "has-data" and d["ways"] == ["erase"], "a disk of two partitions: one of a btrfs that is mounted by its other disk, one with an ext4 (the report cannot tell the first is in use)", (out, d))
    rc, out = kiwi("disks", FLEET, HOST, name, "--ssh", ssh_target(), "--use", "--erase", name, "--mark", d["mark"], "--only-erase")
    left = vm("blkid -p -o value -s LABEL %s2; blkid -p -o value -s TYPE %s1; btrfs scrub start -B /run/two 2>&1 | grep -ic 'no errors found'" % (dev, dev))[1].split()
    check(rc != 0 and "nothing was erased: something on it is mounted or in use" in out and left == ["letters", "btrfs", "1"],
          "its erase is refused before anything is written: the ext4 beside it is there, the btrfs without an error", (out[-400:], left))
    vm("umount /run/two")
    free_disks("KIWIDATA3", "KIWISCSI1")


@step
def port():
    """A disk without a serial number has the name of its port, and so has every other disk in that port."""
    d = next(d for d in drives().values() if d["is"] == "empty" and "/by-path/" in d["id"])
    name, had = d["type_name"], mounts()
    rc, out = use(name)
    at = vm("realpath -m %s" % next(m.split()[1] for m in mounts() if m not in had))[1]
    rc, out = apply()
    line = vm("echo kept > %s/proof; sync; grep ' %s ' /etc/fstab" % (at, at))[1]
    check(rc == 0 and line.startswith("UUID="), "a disk named by its port: mounted at boot by its filesystem's UUID, not by the port", (out[-400:], line))

    def other(script):
        on("%s destroy %s >/dev/null; cd %s && %s; %s start %s >/dev/null" % (V, VM, D, script, V, VM))
        return wait(lambda: vm("true", 15)[0] == 0, 300, 3)
    took = other("mv vde.qcow2 first.qcow2 && qemu-img create -q -f qcow2 vde.qcow2 2G")
    dev = vm("readlink -f %s" % d["id"])[1]
    was = held(dev)
    check(took is not None and not vm("findmnt -rn %s" % at)[1], "another, empty disk in that port: the machine starts, nothing is mounted at the place", vm("findmnt %s" % at)[1])
    rc, out = apply()
    check(rc != 0 and "is another disk now" in out and held(dev) == was, "an apply stops there, and the other disk is as it was", out[-500:])
    took = other("mv vde.qcow2 second.qcow2 && mv first.qcow2 vde.qcow2")
    rc, out = apply()
    check(took is not None and rc == 0 and vm("cat %s/proof" % at)[1] == "kept", "the first one back in it: mounted, with what was on it", out[-500:])
    fleet_edit(lambda h, _d: h.__setitem__("mounts", had))
    dev = vm("readlink -f %s" % d["id"])[1]
    vm("umount %s; %s" % (at, CLEAN % {"dev": dev}))
    rc, out = apply()
    check(rc == 0 and not vm("cat /etc/kiwi-server/disks/ports 2>/dev/null")[1], "taken out of the settings: nothing of the port is left on the machine", out[-300:])
    on("rm -f %s/second.qcow2" % D)


def encrypted_system():
    """A machine with an encrypted system disk, stood in for: the tools such a machine has, a LUKS volume with the
    machine's LUKS password, and the network told so. Every data disk of the steps before is given back."""
    if T.get("encrypted"):
        return
    free_disks("KIWIDATA1", "KIWIDATA2", "KIWIDATA3", "KIWIDATA4", "KIWISCSI1")
    if T["system"] != "coreos":
        vm("export DEBIAN_FRONTEND=noninteractive; apt-get update -q >/dev/null 2>&1; apt-get install -y -q cryptsetup clevis clevis-luks tang curl >/dev/null 2>&1", 900)
    rc, out = vm("set -e; umask 077; printf %%s %s > /run/pw; cryptsetup luksFormat --batch-mode --type luks2 --key-file /run/pw "
                 "/dev/disk/by-id/virtio-KIWISYSTEM; rm -f /run/pw; cryptsetup --version | head -n 1; clevis luks list -h 2>&1 | head -n 2 | tail -n 1" % PW)
    check(rc == 0, "the stand-in for an encrypted system disk: a LUKS volume with the machine's LUKS password (%s)" % out.splitlines()[-2:], out)
    if T["system"] == "coreos":     # a CoreOS machine's LUKS password is on record in the network's secrets
        os.makedirs(os.path.join(S, "fleet", "secrets", "luks"), mode=0o700, exist_ok=True)
        with open(os.open(os.path.join(S, "fleet", "secrets", "luks", HOST + ".key"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(PW)
    else:
        fleet_edit(lambda h, _d: h.__setitem__("debian", {"encrypt": True, "passphrase": PW}))
    keep(encrypted=True)


def slots(dev):
    """(key slots, Clevis bindings) of a LUKS disk on the machine."""
    out = vm("cryptsetup luksDump %s | grep -cE '^  [0-9]+: luks2'; clevis luks list -d %s 2>/dev/null | grep -c ." % (dev, dev))[1].split()
    return int(out[0]), int(out[1]) if len(out) > 1 else 0


def opens(dev, password):
    return vm("umask 077; printf %%s %s > /run/try; cryptsetup open --test-passphrase --key-file /run/try %s; rc=$?; rm -f /run/try; exit $rc"
              % (shlex.quote(password), dev))[0] == 0


@step
def key():
    """A machine whose system disk is encrypted and that has no Tang server: a key file on the system disk."""
    encrypted_system()
    name = by_id("KIWIDATA1")
    dev = drives()[name]["path"]
    rc, out = use(name, "--dry-run")
    check(rc == 0 and "It is encrypted (LUKS: its key on the encrypted system disk)" in out, "before: encrypted, its key on the encrypted system disk", out)
    use(name)
    rc, script = kiwi("script", FLEET, HOST)
    sys.path.insert(0, os.path.join(ROOT, "lib"))
    import argparse
    from kiwiserver import cli, unlock, util
    fleet = cli.load(argparse.Namespace(fleet=FLEET))[0]
    secret = unlock.data_key(fleet.hosts[HOST], "/mnt/data")
    check(rc == 0 and "/mnt/data xfs 1 file" in script and secret not in script and util.b64(secret) not in script and "base64 -d" not in script[script.index("\nks_data_mounts() {"):script.rindex("\nKS_MOUNTS")],
          "the role script names how the key is kept (file) and holds no key, neither plain nor in base64", "")
    rc, out = apply()
    at = vm("realpath -m /mnt/data")[1]
    rc2, said = vm("lsblk -rno FSTYPE %s | head -n 1; findmnt -rno SOURCE,FSTYPE --target %s; stat -c '%%a %%U %%s' /etc/kiwi-server/disks/*.key; "
                   "grep -c kiwi-data /etc/crypttab; cat /run/kiwi-server/data-disks" % (dev, at))
    check(rc == 0 and "crypto_LUKS" in said and "/dev/mapper/kiwi-data" in said and "600 root 32" in said and " ok file" in said,
          "after the apply: in LUKS, a filesystem in it, mounted; its key file on the system disk (0600 root), a crypttab line", out[-600:] + said)
    check("the machine's LUKS password opens it now" in out and opens(dev, PW) and slots(dev) == (2, 0),
          "the machine's LUKS password opens it too: two key slots, no Tang binding", (out[-300:], slots(dev)))
    vm("echo kept > %s/proof; sync" % at)
    took = restart()
    said = wait(lambda: " ok file" in vm("cat /run/kiwi-server/data-disks")[1], 180, 5)
    kept = vm("cat %s/proof" % at)[1]           # (SSH answers before systemd has opened the disk: its lines say nofail)
    check(took is not None and kept == "kept" and said is not None,
          "a restart: opened with its key file and mounted (%s s)" % took, vm("cat /run/kiwi-server/data-disks; journalctl -b -u kiwi-data-disks --no-pager | tail -n 5")[1])
    once_mounted()
    rc, out = apply()
    check(rc == 0 and "key of its data disk" not in out and "LUKS password opens it now" not in out, "a second apply changes nothing on it", out[-500:])
    left = as_installed_anew([at])[1]
    rc, out = apply()
    said = vm("cat %s/proof; cat /run/kiwi-server/data-disks" % at)[1]
    check("kiwi-data" not in left and rc == 0 and said.startswith("kept") and " ok file" in said,
          "the system installed anew: the first apply brings the key again, opens the disk and keeps what is on it", (left, out[-500:], said))
    format_cuts("KIWIDATA4", "vdg", "file", [("before the LUKS header", NOISE_THERE), ("the LUKS header begun", LUKS_THERE),
                                             ("before the filesystem in it", INNER_NOTED, 8), ("the filesystem in it begun", INNER_THERE)])
    free_disks("KIWIDATA4")


def tang_tree():
    """A Tang server on the VM itself, and the Clevis tree kiwi-server would make from its machine's answer."""
    port = 7500
    if T["system"] == "coreos":
        vm("podman rm -f drill-tang >/dev/null 2>&1; mkdir -p /var/lib/drill-tang; podman run --rm --security-opt label=disable -v /var/lib/drill-tang:/db "
           "--entrypoint /bin/sh ghcr.io/derlocke-ng/tang:15-kiwi2 -c '[ -n \"$(ls /db)\" ] || /usr/libexec/tangd-keygen /db; chown -R 0:0 /db' >/dev/null 2>&1; "
           "podman create --name drill-tang --security-opt label=disable -p %d:7500 -v /var/lib/drill-tang:/db --entrypoint /usr/libexec/tangd "
           "ghcr.io/derlocke-ng/tang:15-kiwi2 -l -p 7500 /db >/dev/null; podman generate systemd --new --name drill-tang > /etc/systemd/system/drill-tang.service 2>/dev/null; "
           "podman rm -f drill-tang >/dev/null 2>&1; systemctl daemon-reload; systemctl enable -q --now drill-tang.service" % port, 600)
    else:
        vm("mkdir -p /etc/systemd/system/tangd.socket.d; printf '[Socket]\\nListenStream=\\nListenStream=%d\\n' > /etc/systemd/system/tangd.socket.d/port.conf; "
           "systemctl daemon-reload; systemctl enable -q tangd.socket; systemctl restart tangd.socket" % port)
    url = "http://%s:%d" % (T["address"], port)
    adv = [""]
    wait(lambda: adv.__setitem__(0, vm("curl -sf %s/adv" % url)[1]) or adv[0].startswith("{"), 120, 3)
    return url, {"t": 1, "pins": {"tang": [{"url": url, "adv": json.loads(adv[0])}]}}


def tang_new_keys():
    """New keys for the drill's Tang server, the old ones gone (the end of `rotate ring`). The tree with them."""
    if T["system"] == "coreos":
        vm("rm -f /var/lib/drill-tang/*.jwk /var/lib/drill-tang/.*.jwk; systemctl stop drill-tang.service")
    else:
        vm("rm -f /var/lib/tang/*.jwk /var/lib/tang/.*.jwk; $(command -v tangd-keygen || ls /usr/libexec/tangd-keygen /usr/lib/*/tangd-keygen 2>/dev/null | head -n 1) /var/lib/tang; "
           "chown -R --reference=/var/lib/tang /var/lib/tang/")
    return tang_tree()[1]


def tang_stop(stop=True):
    unit = "drill-tang.service" if T["system"] == "coreos" else "tangd.socket"
    vm("systemctl %s -q %s %s" % ("disable" if stop else "enable", "--now" if not stop or T["system"] == "coreos" else "", unit))
    if stop and T["system"] != "coreos":
        vm("systemctl stop tangd.socket 'tangd@*' 2>/dev/null; true")


def data_disks(tree):
    """unlock.data_disks, as the binding of the system disk calls it (unlock.bind), with the tree of the stand-in."""
    sys.path.insert(0, os.path.join(ROOT, "lib"))
    os.environ.update(KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0")
    os.environ.pop("SSH_AUTH_SOCK", None)
    import argparse
    from kiwiserver import cli, remote, roles as rolesmod, unlock
    fleet, roles, ms = cli.load(argparse.Namespace(fleet=FLEET))
    remote.configure(fleet.resolve_path("secrets/known_hosts"), cli.fleet_identities(fleet))
    h = fleet.hosts[HOST]
    rolesmod.resolve_settings(roles[h.role], h, ms)
    return unlock.data_disks(h, ssh_target(), wanted_tree=tree)


@step
def tang():
    """A machine that opens with Tang servers: bound to them and to the machine's LUKS password, no key file."""
    encrypted_system()
    url, tree = tang_tree()
    fleet_edit(lambda h, _d: h.__setitem__("unlock", {"rings": ["home"], "via": {"home": url}}))
    name = by_id("KIWIDATA2")
    dev = drives()[name]["path"]
    rc, out = use(name, "--dry-run")
    check(rc == 0 and "It is encrypted (LUKS: this machine's Tang servers open it, or its LUKS password)" in out,
          "before: encrypted, this machine's Tang servers open it, or its LUKS password", out)
    use(name)
    rc, script = kiwi("script", FLEET, HOST)
    check(rc == 0 and re.search(r"/mnt/data2? xfs 1 tang\n", script) and "base64 -d" not in script[script.index("\nks_data_mounts() {"):script.rindex("\nKS_MOUNTS")], "the role script says tang and holds no key", "")
    rc, out = apply()
    at = vm("realpath -m %s" % next(m.split()[1] for m in mounts() if name in m))[1]
    state = vm("cat /run/kiwi-server/data-disks")[1]
    check(rc == 0 and "%s ok tang-file" % at in state and "crypto_LUKS" in vm("lsblk -rno FSTYPE %s" % dev)[1],
          "after the apply (the Tang server's machine is not there to ask): in LUKS and mounted, a key file made on the machine opens it for now",
          out[-600:] + state)
    said = facts_of().get("data_disks") or []
    check(any(d["way"] == "tang-file" for d in said), "its report says which disk still waits for its Tang binding (the control node binds it then)", said)
    got = data_disks(tree)
    # (a key named by its sum, SUM.key, is of a disk that was at such a place before: it stays, and opens none of these)
    files = vm("cd /etc/kiwi-server/disks && ls; for k in *.key; do [ -s \"$k\" ] || continue; while read -r _ u _; do "
               "cryptsetup open --test-passphrase --key-file \"$k\" /dev/disk/by-uuid/$u 2>/dev/null && echo opens:$u; done < table; done")[1].split()
    state = vm("cat /run/kiwi-server/data-disks")[1]
    check(got.get("/mnt/data2", got.get(at)) == "bound" and not [f for f in files if f.startswith(("kiwi-data", "opens:"))] and " tang-file" not in state,
          "bound: every encrypted data disk opens with the Tang server and the machine's LUKS password; no key file on the machine opens one",
          (got, files, state))
    listing = vm("clevis luks list -d %s" % dev)[1]
    check(slots(dev) == (2, 1) and url in listing and opens(dev, PW), "two key slots: the Tang binding (%s) and the LUKS password" % url, (slots(dev), listing))
    other = drives()[by_id("KIWIDATA1")]["path"]
    check(slots(other) == (2, 1), "the data disk that had a key file (step key) is bound the same way, its key file's slot gone", slots(other))
    vm("echo kept > %s/proof; sync" % at)
    took = restart()
    opened = wait(lambda: "%s ok tang" % at in vm("cat /run/kiwi-server/data-disks")[1], 240, 5)
    check(took is not None and opened is not None and vm("cat %s/proof" % at)[1] == "kept" and "noauto" not in vm("grep %s /etc/fstab" % at)[1],
          "a restart: opened by the Tang server after the network is up, and mounted (%s s after it answered SSH)" % opened,
          vm("cat /run/kiwi-server/data-disks; journalctl -b -u kiwi-data-disks --no-pager | tail -n 8")[1])
    wait(lambda: " locked " not in vm("cat /run/kiwi-server/data-disks")[1], 120, 5)      # (each disk opens when its turn comes)
    places = [ln.split()[0] for ln in vm("cat /run/kiwi-server/data-disks")[1].splitlines() if " ok tang" in ln]
    left = as_installed_anew(places)[1]
    rc, out = apply()
    said = vm("cat %s/proof; cat /run/kiwi-server/data-disks; ls /etc/kiwi-server/disks/" % at)[1]
    check("kiwi-data" not in left and rc == 0 and said.startswith("kept") and said.count(" ok tang\n") == len(places) and ".key" not in said,
          "the system installed anew: at the first apply the Tang server opens the disks, what is on them is kept, no key file is made",
          (left, out[-500:], said))
    format_cuts("KIWISCSI1", "sda", "tang-file", [("before the LUKS header", NOISE_THERE), ("the LUKS header begun", LUKS_THERE)])
    free_disks("KIWISCSI1")
    # its Tang server has new keys and the old ones are gone, and the disk was not there for the rotation
    tree = tang_new_keys()
    before = vm("clevis luks list -d %s; cryptsetup luksDump %s | sha256sum" % (dev, dev))[1]
    got = data_disks(tree)
    vm("umount %s; m=$(lsblk -rno NAME,TYPE %s | awk '$2 == \"crypt\" {print $1}'); n=0; until cryptsetup close $m 2>/dev/null; do n=$((n + 1)); [ $n -lt 15 ] || break; "
       "sleep 1; done; [ ! -e /dev/mapper/$m ] && /usr/local/sbin/kiwi-data-disks --once" % (at, dev))
    state = vm("cat /run/kiwi-server/data-disks")[1]
    check(got.get(at, got.get("/mnt/data2")) == "bound" and "%s ok tang" % at in state and slots(dev) == (2, 1) and opens(dev, PW)
          and vm("cat %s/proof" % at)[1] == "kept" and vm("clevis luks list -d %s; cryptsetup luksDump %s | sha256sum" % (dev, dev))[1] != before,
          "the Tang server's keys are new and the old ones gone: the disk is bound anew to them, and opens with them", (got, state, slots(dev)))
    # the Tang server answers late
    tang_stop()
    restart()
    locked = wait(lambda: "%s locked tang" % at in vm("cat /run/kiwi-server/data-disks")[1], 120, 5)
    said = facts_of().get("data_disks") or []
    check(locked is not None and not vm("findmnt -rn %s" % at)[1] and any(d["state"] == "locked" for d in said),
          "a restart while the Tang server is off: the machine starts, the disk stays locked, nothing is mounted at its place, the report says locked", said)
    # a person's step meanwhile: the second key slot, by the LUKS password kiwi-server has on record
    control()                           # (writes the kiwi-server that reaches the machine at its address)
    had = slots(dev)
    e = dict(os.environ, KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0")
    e.pop("SSH_AUTH_SOCK", None)
    r = subprocess.run([os.path.join(S, "kiwi-at"), "unlock", FLEET, HOST, "--data"], capture_output=True, text=True, env=e,
                       stdin=subprocess.DEVNULL, timeout=300)
    state = vm("cat /run/kiwi-server/data-disks; ls -A /etc/kiwi-server/disks/; ls -d /run/kiwi-luks.* 2>/dev/null")[1]
    check(r.returncode == 0 and "%s ok tang" % at in state and vm("cat %s/proof" % at)[1] == "kept" and slots(dev) == had,
          "the Tang server still off: `unlock MACHINE --data` opens it with the machine's LUKS password and mounts it; its key slots are as before",
          (r.stdout + r.stderr)[-600:] + state)
    check("kiwi-data%s.key" % at.replace("/", "-") not in state and "kiwi-luks" not in state, "no key of it is on the machine's disk or in /run afterwards", state)
    restart()
    locked = wait(lambda: "%s locked tang" % at in vm("cat /run/kiwi-server/data-disks")[1], 120, 5)
    check(locked is not None, "a restart afterwards, the Tang server still off: locked again", vm("cat /run/kiwi-server/data-disks")[1])
    tang_stop(False)
    opened = wait(lambda: "%s ok tang" % at in vm("cat /run/kiwi-server/data-disks")[1], 300, 5)
    check(opened is not None and vm("cat %s/proof" % at)[1] == "kept", "the Tang server is back: the disk opens and is mounted within %s s, nobody asked" % opened,
          vm("cat /run/kiwi-server/data-disks; systemctl status kiwi-data-disks --no-pager | tail -n 6")[1])
    rc, out = apply()
    check(rc == 0 and " ok tang" in vm("cat /run/kiwi-server/data-disks")[1], "an apply afterwards goes through and leaves it so", out[-500:])


@step
def place():
    """Another disk at the place of one that is open there."""
    encrypted_system()
    free_disks("KIWIDATA4", "KIWISCSI1")
    a, b, had = by_id("KIWIDATA4"), by_id("KIWISCSI1"), mounts()
    paths = {n: drives()[n]["path"] for n in (a, b)}

    def line(n):
        return "/dev/disk/by-id/%s /mnt/shared xfs" % n
    at = vm("realpath -m /mnt/shared")[1]
    fleet_edit(lambda h, _d: h.__setitem__("mounts", had + [line(a)]))
    rc, out = apply()
    vm("echo first > %s/proof; sync; systemd-run -q --unit drill-holds --working-directory=%s sleep 3600" % (at, at))
    check(rc == 0 and slots(paths[a])[0] >= 1, "the first disk, encrypted and in use", out[-400:])
    was, table = held(paths[b]), vm("cat /etc/kiwi-server/disks/table")[1]
    fleet_edit(lambda h, _d: h.__setitem__("mounts", had + [line(b)]))
    rc, out = apply()
    check(rc != 0 and "another disk is still in use at %s" % at in out and held(paths[b]) == was and vm("cat %s/proof; cat /etc/kiwi-server/disks/table" % at)[1] == "first\n" + table,
          "another disk in the settings for its place: the apply stops, nothing is written to the other one, the first one stays mounted", out[-600:])
    vm("systemctl stop drill-holds")
    rc, out = apply()
    said = vm("ls -A %s; findmnt -rno SOURCE %s; cryptsetup status $(basename $(findmnt -rno SOURCE %s)) | grep device:" % (at, at, at))[1]
    check(rc == 0 and "is closed" in out and paths[b] in said and "proof" not in said, "nothing uses it any more: it is closed, and the other one is encrypted and mounted there", out[-500:] + said)
    tree = tang_tree()[1] if any(m for m in had if "KIWIDATA2" in m) else None
    if tree:            # (the other one is bound: its key file goes, and only its own)
        got = data_disks(tree)
        check(got.get("/mnt/shared", got.get(at)) == "bound", "the other one is bound to the Tang server; its key goes", got)
    fleet_edit(lambda h, _d: h.__setitem__("mounts", had + [line(a)]))
    rc, out = apply()
    check(rc == 0 and vm("cat %s/proof" % at)[1] == "first", "the first one at its place again: it opens with its own key, with what was on it",
          out[-600:] + vm("ls /etc/kiwi-server/disks; cat /etc/kiwi-server/disks/table")[1])
    free_disks("KIWIDATA4", "KIWISCSI1")


@step
def newkeys():
    """`rotate NETWORK ring`: new Tang keys, each machine bound to them, the old ones gone. The Tang server is the drill's own on
    the VM (tang), and the VM's system disk is not bound to it: what asks those is stood in for, the rest is cmd_rotate's."""
    encrypted_system()
    url, _tree = tang_tree()
    name = by_id("KIWIDATA2")
    dev = drives()[name]["path"]
    at = vm("realpath -m %s" % next(m.split()[1] for m in mounts() if name in m))[1]
    data_disks(_tree)
    check(slots(dev) == (2, 1), "before: bound to the Tang server", slots(dev))
    from unittest import mock
    from kiwiserver import cli, remote, unlock
    folder = "/var/lib/drill-tang" if T["system"] == "coreos" else "/var/lib/tang"
    keygen = ("podman exec drill-tang /usr/libexec/tangd-keygen /db" if T["system"] == "coreos" else
              "$(command -v tangd-keygen || ls /usr/libexec/tangd-keygen /usr/lib/*/tangd-keygen 2>/dev/null | head -n 1) %s; chown -R --reference=%s %s/" % (folder, folder, folder))
    new = "cd %s && for k in *.jwk; do mv $k .$k; done; %s" % (folder, keygen)
    done = []
    with mock.patch.object(unlock, "ring_servers", lambda *a, **k: {"home": (mock.Mock(), 7500)}), \
            mock.patch.object(unlock, "tree", lambda *a: tang_tree()[1]), mock.patch.object(unlock, "regen", lambda *a: 1), \
            mock.patch.object(unlock, "rotate_ring", lambda *a: done.append(vm(new)[0])), \
            mock.patch.object(unlock, "finish_ring", lambda *a: done.append(vm("rm -f %s/.*.jwk" % folder)[0])), \
            mock.patch.object(remote, "reach", lambda *a, **k: ssh_target()):
        cli.main(["rotate", FLEET, "ring", "home"])
    check(done == [0, 0], "rotate ring ran to its end: new Tang keys, the old ones gone", done)
    took = restart()
    opened = wait(lambda: "%s ok tang" % at in vm("cat /run/kiwi-server/data-disks")[1], 90, 5)
    check(took is not None and opened is not None and slots(dev) == (2, 1) and opens(dev, T.get("password") or PW),
          "a restart: the data disk opens with the new Tang keys", vm("cat /run/kiwi-server/data-disks")[1])


@step
def rotate():
    """rotate luks: the data disks take the machine's new LUKS password."""
    encrypted_system()
    control()                           # (writes the kiwi-server that reaches the machine at its address)
    devs = [d["path"] for d in drives().values() if d.get("serial") in ("KIWIDATA1", "KIWIDATA2", "KIWISYSTEM")]
    luks = [d for d in devs if "crypto_LUKS" in vm("lsblk -dno FSTYPE %s" % d)[1]]
    check(len(luks) >= 2 and all(opens(d, PW) for d in luks), "before: the machine's LUKS password opens its %d encrypted disks" % len(luks), luks)
    before = {d: slots(d) for d in luks}
    e = dict(os.environ, KIWI_SSH_JUMP=VMHOST, KIWI_SSH_REUSE="0")
    e.pop("SSH_AUTH_SOCK", None)
    r = subprocess.run([os.path.join(S, "kiwi-at"), "rotate", FLEET, "luks", HOST], capture_output=True, text=True, env=e, stdin=subprocess.DEVNULL, timeout=600)
    path = os.path.join(S, "fleet", "secrets", "luks", HOST + ".key")
    new = open(path).read().strip() if os.path.exists(path) else ""
    check(r.returncode == 0 and new and new != PW, "rotate luks: a new LUKS password is on record", (r.stdout + r.stderr)[-600:])
    check(all(opens(d, new) for d in luks) and not any(opens(d, PW) for d in luks) and {d: slots(d) for d in luks} == before,
          "the new one opens the system disk's stand-in and every data disk, the old one opens none; no key slot more or less",
          ({d: (opens(d, new), opens(d, PW), slots(d)) for d in luks}, before))
    check(not os.path.exists(os.path.join(S, "fleet", "secrets", "luks", HOST + ".before")), "no earlier password is kept on record: every disk took the new one", "")
    took = restart()
    check(took is not None and wait(lambda: "locked" not in vm("cat /run/kiwi-server/data-disks")[1] and " ok " in vm("cat /run/kiwi-server/data-disks")[1], 240, 5) is not None,
          "a restart afterwards: the data disks open as before", vm("cat /run/kiwi-server/data-disks")[1])
    keep(password=new)


@step
def back():
    """The way back after pieces that did not apply: a role from before the data disks runs again, and takes none out."""
    files = "/etc/fstab /etc/crypttab /etc/kiwi-server/disks/table"
    was, had = vm("cat " + files)[1], mounts()
    fleet_edit(lambda h, _d: h.pop("mounts", None))
    try:            # (what the agent runs then: machineagent.engine)
        r = subprocess.run([KIWI, "script", FLEET, HOST], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
        rc, out = vm("umask 077; cat > /run/before.sh; KS_WAY_BACK=1 bash /run/before.sh --force 2>&1; rc=$?; rm -f /run/before.sh; exit $rc", 1800, stdin=r.stdout)
    finally:
        fleet_edit(lambda h, _d: h.__setitem__("mounts", had))
    check(rc == 0 and "kiwi-data" in was and vm("cat " + files)[1] == was, "the way back to a role that knows no data disk: fstab, crypttab and the table are as before",
          (out[-800:], was, vm("cat " + files)[1]))
    took = restart()
    check(took is not None and wait(lambda: vm("cat /run/kiwi-server/data-disks")[1].count(" ok ") == len(had), 240, 5) is not None,
          "a restart after it: every data disk is mounted", vm("cat /run/kiwi-server/data-disks")[1])


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else ""
    if what == "up":
        up(sys.argv[2] if len(sys.argv) > 2 else "")
    elif what == "down":
        down()
    elif what == "all":
        for name, f in STEPS.items():
            say("---- %s" % name)
            try:
                f()
            except Exception as e:      # noqa: BLE001     (one step that broke off: the ones after it still run)
                check(False, "%s broke off" % name, repr(e))
    elif what in STEPS:
        STEPS[what]()
    else:
        raise SystemExit(__doc__)
    if fails:
        raise SystemExit("%d FAILED: %s" % (len(fails), "; ".join(fails)))
