#!/usr/bin/env bash
# A lab on a VM host for what Add a machine does to machines that run already (2 Dec 2026): an
# isolated network kiwi-lab (10.79.0.0/24, no forwarding, no route to the home LAN; the VM host at
# .254 is the jump host), an OpenWrt router in it (its LAN 10.79.0.1 serves DHCP there, its WAN on
# the host's NAT network `default` for the Internet) and a Debian 13 machine behind it (10.79.0.20,
# a root password and a sudo user `lab` with the same password). Nothing of it is on the home LAN.
#
#   tests/drills/lab-vm.sh up|down|status [VMHOST]
#   tests/drills/lab-vm.sh router|deb COMMAND [VMHOST]     (a command as root there, by its password)
#
# Then, from this computer, through the jump host:
#   KIWI_SSH_JUMP=sh3 kiwi-server openwrt FLEET --router lab-router --apply root@10.79.0.1 --password-stdin
#   KIWI_SSH_JUMP=sh3 kiwi-server add FLEET node labdeb --take-over lab@10.79.0.20 --password-stdin --gateway 10.79.0.1
# Tried 2 Dec 2026: the router onto the VPN (its LAN resolves and reaches the master), the Debian machine taken over.
# (the password on stdin: LAB_PASSWORD, a test value). `down` removes the VMs, their disks and the network.
# Downloads, onto the VM host only: OpenWrt's x86-64 image (~12 MB, downloads.openwrt.org) and Debian 13's
# cloud image (~350 MB, cloud.debian.org), each once.
set -u
cmd=${1:?up, down or status}; VMHOST=${2:-sh3}
D=/mnt/nvme_2tb/share/virt/kiwi-lab
PW=${LAB_PASSWORD:-kiwilab1}                  # a test value: short, the same on every keyboard layout
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
V="virsh -c qemu:///system"

case $cmd in
down)
    on "$V destroy kiwi-lab-router; $V undefine kiwi-lab-router --remove-all-storage; $V destroy kiwi-lab-deb; \
        $V undefine kiwi-lab-deb --remove-all-storage --nvram; $V net-destroy kiwi-lab; $V net-undefine kiwi-lab; \
        rm -f $D/router.qcow2 $D/deb.qcow2 $D/seed.iso $D/router.serial $D/deb.serial $D/deb.console" >/dev/null 2>&1
    say "the lab is gone (the downloaded images stay in $D on $VMHOST)"
    exit 0 ;;
status)
    on "$V net-info kiwi-lab 2>/dev/null | grep -E 'Name|Active'; $V list --all | grep kiwi-lab"
    exit 0 ;;
router|deb)
    # a command as root on the lab's router or Debian machine, by its password (LAB_PASSWORD) through the
    # launcher as askpass: never a terminal prompt, never the desktop's password dialog
    #   tests/drills/lab-vm.sh router 'wg show' [VMHOST]
    what=$cmd; cmd=${2:?a command}; VMHOST=${3:-sh3}
    addr=10.79.0.1; [ "$what" = deb ] && addr=10.79.0.20
    top=$(cd "$(dirname "$0")/../.." && pwd)
    printf '%s\n' "$PW" | env -u DISPLAY -u WAYLAND_DISPLAY KIWI_SERVER_BIN="$top/bin/kiwi-server" python3 - "$top" "$VMHOST" "$addr" "$cmd" <<'PY'
import sys, subprocess, tempfile
sys.path.insert(0, sys.argv[1] + "/lib")
from kiwiserver import remote
pw = sys.stdin.readline().rstrip("\n")
with tempfile.TemporaryDirectory(dir=remote.ram_folder()) as t:
    r = subprocess.run(["ssh", "-o", "ConnectTimeout=15", "-o", "ProxyJump=" + sys.argv[2], "-o", "StrictHostKeyChecking=accept-new",
                        "-o", "UserKnownHostsFile=" + t + "/kh", "-o", "NumberOfPasswordPrompts=1", "-o", "IdentitiesOnly=yes",
                        "-o", "PubkeyAuthentication=no", "root@" + sys.argv[3], sys.argv[4]],
                       env=remote.askpass_env(pw, t), stdin=subprocess.DEVNULL, timeout=300)
sys.exit(r.returncode)
PY
    exit $? ;;
up) ;;
*) echo "up, down, status, router or deb" >&2; exit 2 ;;
esac

on "mkdir -p $D" || exit 1
# ---- the network: isolated, the VM host in it, no DHCP of its own (the router serves it)
if ! on "$V net-info kiwi-lab" >/dev/null 2>&1; then
    on "cat > $D/net.xml <<'XML'
<network><name>kiwi-lab</name><bridge name='virbr-klab' stp='on' delay='0'/>
<ip address='10.79.0.254' netmask='255.255.255.0'/></network>
XML
$V net-define $D/net.xml >/dev/null && $V net-start kiwi-lab >/dev/null" || { say "FAIL the network kiwi-lab"; exit 1; }
fi
say "network kiwi-lab: 10.79.0.0/24, isolated; $VMHOST at 10.79.0.254"

# ---- the router: OpenWrt x86-64, the newest release
if ! on "$V dominfo kiwi-lab-router" >/dev/null 2>&1; then
    on "set -e; cd $D
        if [ ! -f openwrt.img ]; then
            v=\$(curl -fsS https://downloads.openwrt.org/releases/ | grep -o 'href=\"[0-9][0-9.]*/\"' | grep -o '[0-9][0-9.]*[0-9]' | sort -V | tail -n 1)
            curl -fsSLo openwrt.img.gz https://downloads.openwrt.org/releases/\$v/targets/x86/64/openwrt-\$v-x86-64-generic-ext4-combined.img.gz
            gunzip -f openwrt.img.gz || [ -s openwrt.img ]
            echo \$v > openwrt.version
        fi
        qemu-img convert -O qcow2 openwrt.img router.qcow2
        virt-install --connect qemu:///system --name kiwi-lab-router --memory 256 --vcpus 1 --import \
            --disk path=$D/router.qcow2,bus=virtio --osinfo linux2022 --graphics none --noautoconsole \
            --network network=kiwi-lab,model=virtio --network network=default,model=virtio \
            --serial unix,path=$D/router.serial,mode=bind >/dev/null" || { say "FAIL the router VM"; exit 1; }
    say "router: OpenWrt $(on "cat $D/openwrt.version") started; its LAN and root password set on its console"
    sleep 25
    # its console: Enter activates it, then the LAN address and the root password (lines typed, as a person would)
    on "python3 - $D/router.serial '$PW' <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); pw = sys.argv[2]
for line in ['', '', \"uci set network.lan.ipaddr='10.79.0.1'; uci set network.lan.netmask='255.255.255.0'; uci commit network\",
             \"printf '%s\\\\n%s\\\\n' '\" + pw + \"' '\" + pw + \"' | passwd root >/dev/null\", '/etc/init.d/network restart']:
    s.send((line + '\\n').encode()); time.sleep(2)
s.close()
PY" || { say "FAIL the router's console"; exit 1; }
    sleep 10
fi
if on "timeout 6 bash -c 'exec 3<>/dev/tcp/10.79.0.1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; then
    say "PASS the router answers SSH at 10.79.0.1"
else
    say "FAIL the router does not answer SSH at 10.79.0.1"; exit 1
fi

# ---- the Debian machine: Debian 13's cloud image, a NoCloud seed with its address and passwords
if ! on "$V dominfo kiwi-lab-deb" >/dev/null 2>&1; then
    on "set -e; cd $D
        [ -f debian-13.qcow2 ] || curl -fsSLo debian-13.qcow2 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
        cp debian-13.qcow2 deb.qcow2 && qemu-img resize deb.qcow2 20G >/dev/null
        mkdir -p seed && cd seed
        printf 'instance-id: kiwi-lab-deb\nlocal-hostname: labdeb\n' > meta-data
        cat > user-data <<UD
#cloud-config
ssh_pwauth: true
disable_root: false
users:
  - default
  - {name: lab, groups: [sudo], shell: /bin/bash, lock_passwd: false}
chpasswd:
  expire: false
  users:
    - {name: root, password: $PW, type: text}
    - {name: lab, password: $PW, type: text}
write_files:
  - {path: /etc/ssh/sshd_config.d/10-lab.conf, content: \"PermitRootLogin yes\nPasswordAuthentication yes\n\"}
runcmd:
  - [systemctl, restart, ssh]
UD
        cat > network-config <<NC
version: 2
ethernets:
  lab0:
    match: {name: \"e*\"}
    addresses: [10.79.0.20/24]
    routes: [{to: default, via: 10.79.0.1}]
    nameservers: {addresses: [10.79.0.1]}
NC
        xorriso -as mkisofs -quiet -output ../seed.iso -volid cidata -joliet -rock user-data meta-data network-config
        cd .. && virt-install --connect qemu:///system --name kiwi-lab-deb --memory 2048 --vcpus 2 --cpu host-passthrough --boot uefi --import \
            --disk path=$D/deb.qcow2,bus=virtio --disk path=$D/seed.iso,device=cdrom --osinfo linux2022 \
            --graphics none --noautoconsole --network network=kiwi-lab,model=virtio \
            --serial unix,path=$D/deb.serial,mode=bind >/dev/null
        # its console, recorded from its start into a file of ours (the socket is qemu's)
        nohup python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX)
for i in range(50):
    try: s.connect(sys.argv[1]); break
    except OSError: time.sleep(0.2)
f=open(sys.argv[2],\"ab\")
while True:
    d=s.recv(4096)
    if not d: break
    f.write(d); f.flush()' $D/deb.serial $D/deb.console >/dev/null 2>&1 &" || { say "FAIL the Debian VM"; exit 1; }
    say "Debian 13 started at 10.79.0.20"
fi
n=30
while [ "$n" -gt 0 ]; do
    on "timeout 6 bash -c 'exec 3<>/dev/tcp/10.79.0.20/22; head -c 4 <&3' 2>/dev/null | grep -q SSH" && break
    sleep 10; n=$((n - 1))
done
[ "$n" -gt 0 ] && say "PASS the Debian machine answers SSH at 10.79.0.20" || { say "FAIL the Debian machine does not answer at 10.79.0.20 (its console: $D/deb.console on $VMHOST)"; exit 1; }
say "the lab is up: KIWI_SSH_JUMP=$VMHOST; router root@10.79.0.1, Debian lab@10.79.0.20 / root@10.79.0.20 (LAB_PASSWORD)"
