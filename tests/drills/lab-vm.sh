#!/usr/bin/env bash
# A lab on a VM host for what kiwi-server does to machines that run already, and for the engine's proof
# (docs/design/engine.md): virtual machines only, nothing of it on the local network.
#
#   kiwi-lab     an isolated network, 10.79.0.0/24, no forwarding; the VM host at .254 is the jump host
#   router       OpenWrt: its LAN 10.79.0.1 serves DHCP in kiwi-lab, its WAN is on the host's NAT network
#                `default` (192.168.122.0/24) for the Internet
#   Debian 13    cloud images, each with a root password and a sudo user `lab` with the same password:
#                  gate   192.168.122.250   on `default`: the side a rented master stands on
#                  ctl    10.79.0.20        behind the router
#                  deb2   10.79.0.21        behind the router
#                (LAB_DEBS: "NAME:NETWORK:ADDRESS:GATEWAY:MEMORY-MB ...")
#
#   tests/drills/lab-vm.sh up|down|status [VMHOST]
#   tests/drills/lab-vm.sh core NAME ADDRESS IGNITION-FILE [VMHOST]   a Fedora CoreOS machine behind the router
#   tests/drills/lab-vm.sh armbian NAME ADDRESS [VMHOST]              an Armbian machine behind the router
#   tests/drills/lab-vm.sh desk NAME ISO [VMHOST]          a person's computer behind the router, from its install media
#   tests/drills/lab-vm.sh desk-start NAME [VMHOST]        ...started from its disk after the install (the stick out)
#   tests/drills/lab-vm.sh shot NAME [VMHOST]              its screen as NAME.png in the lab's folder on the VM host
#   tests/drills/lab-vm.sh sh ADDRESS COMMAND [VMHOST]     a command as root there, by its password
#   tests/drills/lab-vm.sh router COMMAND [VMHOST]         the same on the router
#
# From this computer everything goes through the jump host: KIWI_SSH_JUMP=sh3 kiwi-server ...
# The password (LAB_PASSWORD) is a test value. `down` removes the VMs, their disks and the network; the
# downloaded images stay. Downloads, onto the VM host only, each once: OpenWrt's x86-64 image (~12 MB,
# downloads.openwrt.org) and Debian 13's cloud image (~350 MB, cloud.debian.org).
# Tried 2 Dec 2026: the router onto a VPN (its LAN resolves and reaches the master), a Debian machine taken over.
set -u
cmd=${1:?up, down, status, core, armbian, sh or router}
D=/mnt/nvme_2tb/share/virt/kiwi-lab
PW=${LAB_PASSWORD:-kiwilab1}                  # a test value: short, the same on every keyboard layout
DEBS=${LAB_DEBS:-"gate:default:192.168.122.250:192.168.122.1:2048 ctl:kiwi-lab:10.79.0.20:10.79.0.1:3072 deb2:kiwi-lab:10.79.0.21:10.79.0.1:2048"}
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
V="virsh -c qemu:///system"

case $cmd in
sh|router)
    # a command as root on a lab machine, by its password through the launcher as askpass: never a
    # terminal prompt, never the desktop's password dialog
    if [ "$cmd" = router ]; then addr=10.79.0.1; run=${2:?a command}; VMHOST=${3:-sh3}
    else addr=${2:?its address}; run=${3:?a command}; VMHOST=${4:-sh3}; fi
    top=$(cd "$(dirname "$0")/../.." && pwd)
    prog=$(cat <<'PY'
import sys, subprocess, tempfile
sys.path.insert(0, sys.argv[1] + "/lib")
from kiwiserver import remote
pw = sys.stdin.readline().rstrip("\n")
with tempfile.TemporaryDirectory(dir=remote.ram_folder()) as t:
    r = subprocess.run(["ssh", "-o", "ConnectTimeout=15", "-o", "ProxyJump=" + sys.argv[2], "-o", "StrictHostKeyChecking=accept-new",
                        "-o", "UserKnownHostsFile=" + t + "/kh", "-o", "NumberOfPasswordPrompts=1", "-o", "IdentitiesOnly=yes",
                        "-o", "PubkeyAuthentication=no", "root@" + sys.argv[3], sys.argv[4]],
                       env=remote.askpass_env(pw, t), stdin=subprocess.DEVNULL, timeout=600)
sys.exit(r.returncode)
PY
)
    printf '%s\n' "$PW" | env -u DISPLAY -u WAYLAND_DISPLAY KIWI_SERVER_BIN="$top/bin/kiwi-server" python3 -c "$prog" "$top" "$VMHOST" "$addr" "$run"
    exit $? ;;
esac

if [ "$cmd" = core ]; then name=${2:?its name}; addr=${3:?its address}; ign=${4:?its Ignition file}; VMHOST=${5:-sh3}
elif [ "$cmd" = armbian ]; then name=${2:?its name}; addr=${3:?its address}; VMHOST=${4:-sh3}
else VMHOST=${2:-sh3}; fi
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
answers() { on "timeout 6 bash -c 'exec 3<>/dev/tcp/$1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; }

if [ "$cmd" = armbian ]; then
    # an Armbian machine behind the router, from Armbian's own image for UEFI PCs (the stand-in for a board:
    # the same system, on x86). Its first-login questions are answered beforehand by a preset file written
    # into the image (root and the user `lab` with LAB_PASSWORD, its fixed address), which Armbian reads
    # when root is logged in on its console at the first start. No Secure Boot: Armbian's bootloader is not
    # signed for it. The download, onto the VM host only, once: Armbian uefi-x86 trixie minimal (~500 MB,
    # dl.armbian.com), checked against the checksum beside it.
    on "set -e; cd $D
        if [ ! -f armbian.img ]; then
            u=\$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://dl.armbian.com/uefi-x86/Trixie_current_minimal)
            curl -fsSLo armbian.img.xz \"\$u\"; curl -fsSLo armbian.img.xz.sha \"\$u.sha\"
            [ \"\$(cut -d' ' -f1 armbian.img.xz.sha)\" = \"\$(sha256sum armbian.img.xz | cut -d' ' -f1)\" ]
            xz -d armbian.img.xz; basename \"\$u\" > armbian.version
        fi
        $V destroy kiwi-lab-$name >/dev/null 2>&1 || true
        $V undefine kiwi-lab-$name --remove-all-storage --nvram >/dev/null 2>&1 || true
        cp armbian.img $name.img
        printf '%s\n' 'PRESET_NET_CHANGE_DEFAULTS=\"1\"' 'PRESET_NET_ETHERNET_ENABLED=\"1\"' 'PRESET_NET_WIFI_ENABLED=\"0\"' \
            'PRESET_NET_USE_STATIC=\"1\"' 'PRESET_NET_STATIC_IP=\"$addr\"' 'PRESET_NET_STATIC_MASK=\"255.255.255.0\"' \
            'PRESET_NET_STATIC_GATEWAY=\"10.79.0.1\"' 'PRESET_NET_STATIC_DNS=\"10.79.0.1\"' 'SET_LANG_BASED_ON_LOCATION=\"n\"' \
            'PRESET_LOCALE=\"en_US.UTF-8\"' 'PRESET_TIMEZONE=\"Etc/UTC\"' 'PRESET_ROOT_PASSWORD=\"$PW\"' 'PRESET_USER_NAME=\"lab\"' \
            'PRESET_USER_PASSWORD=\"$PW\"' 'PRESET_DEFAULT_REALNAME=\"Lab\"' 'PRESET_USER_SHELL=\"bash\"' > $name.preset
        # its root filesystem is the image's last partition: the preset goes in without mounting anything
        off=\$(( \$(/sbin/sfdisk -l -o Start armbian.img | tail -n 1) * 512 ))
        /sbin/debugfs -w -R 'rm /root/.not_logged_in_yet' \"$name.img?offset=\$off\" >/dev/null 2>&1
        printf '%s\n' 'write $name.preset /root/.not_logged_in_yet' 'sif /root/.not_logged_in_yet uid 0' \
            'sif /root/.not_logged_in_yet gid 0' 'sif /root/.not_logged_in_yet mode 0100600' \
            | /sbin/debugfs -w -f - \"$name.img?offset=\$off\" >/dev/null 2>&1
        rm -f $name.preset
        qemu-img convert -f raw -O qcow2 $name.img $name.qcow2 && rm -f $name.img && qemu-img resize $name.qcow2 20G >/dev/null
        virt-install --connect qemu:///system --name kiwi-lab-$name --memory 2048 --vcpus 2 --cpu host-passthrough --import \
            --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no \
            --disk path=$D/$name.qcow2,bus=virtio --osinfo linux2022 --graphics none --noautoconsole \
            --network network=kiwi-lab,model=virtio --serial unix,path=$D/$name.serial,mode=bind >/dev/null" || { say "FAIL the Armbian VM $name"; exit 1; }
    say "Armbian '$name' ($(on "cat $D/armbian.version")) started; it sets itself up from its preset (some minutes)"
    n=60
    while [ "$n" -gt 0 ]; do answers "$addr" && break; sleep 10; n=$((n - 1)); done
    if [ "$n" -gt 0 ]; then say "PASS $name answers SSH at $addr (root or lab, LAB_PASSWORD)"; exit 0
    else say "FAIL $name does not answer at $addr"; exit 1; fi
fi

if [ "$cmd" = core ]; then
    # a Fedora CoreOS machine behind the router, from Fedora's own disk image and an Ignition file kiwi-server
    # rendered (`render FLEET NAME --bare`): its first start sets it up as an install from the media does,
    # root in LUKS with an emulated TPM standing in until the first apply. The download, onto the VM host
    # only, once: Fedora CoreOS stable, qemu image (~800 MB, builds.coreos.fedoraproject.org), its checksum
    # from the stream's own list.
    [ -f "$ign" ] || { echo "no Ignition file at $ign" >&2; exit 2; }
    on "mkdir -p $D && cat > $D/$name.ign && chmod 0644 $D/$name.ign" < "$ign" || exit 1
    on "set -e; cd $D
        if [ ! -f fcos.qcow2 ]; then
            read -r url sum <<<\"\$(curl -fsSL https://builds.coreos.fedoraproject.org/streams/stable.json | python3 -c 'import json,sys; d=json.load(sys.stdin)[\"architectures\"][\"x86_64\"][\"artifacts\"][\"qemu\"][\"formats\"][\"qcow2.xz\"][\"disk\"]; print(d[\"location\"], d[\"sha256\"])')\"
            curl -fsSLo fcos.qcow2.xz \"\$url\"
            echo \"\$sum  fcos.qcow2.xz\" | sha256sum -c - >/dev/null
            xz -d fcos.qcow2.xz
            basename \"\$url\" > fcos.version
        fi
        $V destroy kiwi-lab-$name >/dev/null 2>&1 || true
        $V undefine kiwi-lab-$name --remove-all-storage --nvram >/dev/null 2>&1 || true
        cp fcos.qcow2 $name.qcow2 && qemu-img resize $name.qcow2 20G >/dev/null
        virt-install --connect qemu:///system --name kiwi-lab-$name --memory 5120 --vcpus 2 --cpu host-passthrough --boot uefi --import \
            --disk path=$D/$name.qcow2,bus=virtio --osinfo linux2022 --graphics none --noautoconsole \
            --network network=kiwi-lab,model=virtio --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
            --sysinfo type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=$D/$name.ign \
            --serial unix,path=$D/$name.serial,mode=bind >/dev/null
        nohup python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX)
for i in range(50):
    try: s.connect(sys.argv[1]); break
    except OSError: time.sleep(0.2)
f=open(sys.argv[2],\"ab\")
while True:
    d=s.recv(4096)
    if not d: break
    f.write(d); f.flush()' $D/$name.serial $D/$name.console >/dev/null 2>&1 &" || { say "FAIL the CoreOS VM $name"; exit 1; }
    say "Fedora CoreOS '$name' ($(on "cat $D/fcos.version")) started; its first start encrypts its root (some minutes)"
    n=60
    while [ "$n" -gt 0 ]; do answers "$addr" && break; sleep 10; n=$((n - 1)); done
    if [ "$n" -gt 0 ]; then
        say "PASS $name answers SSH at $addr"
        # the Ignition file is read at the first start only: out of the VM's definition (it would not start
        # again without the file), then gone
        on "$V dumpxml --inactive kiwi-lab-$name > /dev/shm/kiwi-lab-$name.xml && python3 -c 'import re,sys; p=sys.argv[1]; s=open(p).read(); open(p,\"w\").write(re.sub(r\"\\s*<sysinfo type=.fwcfg.>.*?</sysinfo>\", \"\", s, flags=re.S))' /dev/shm/kiwi-lab-$name.xml \
            && $V define /dev/shm/kiwi-lab-$name.xml >/dev/null; rm -f /dev/shm/kiwi-lab-$name.xml $D/$name.ign"
        exit 0
    else say "FAIL $name does not answer at $addr (its console: $D/$name.console on $VMHOST)"; exit 1; fi
fi

case $cmd in
desk)
    # a person's computer behind the router, from install media made on its page (engine-lab.sh desk-media):
    # UEFI, 4 GB, a 40 GB disk; it installs from the stick and powers off; `desk-start` then starts it from its disk
    name=${2:?its name}; iso=${3:?its install media on the VM host}; VMHOST=${4:-sh3}
    on "$V destroy kiwi-lab-$name >/dev/null 2>&1; $V undefine kiwi-lab-$name --remove-all-storage --nvram >/dev/null 2>&1
        virt-install --connect qemu:///system --name kiwi-lab-$name --memory 4096 --vcpus 2 --cpu host-passthrough --boot uefi \
            --disk path=$D/$name.qcow2,size=40,bus=virtio --cdrom '$iso' --osinfo fedora-unknown \
            --graphics vnc,listen=127.0.0.1 --noautoconsole --network network=kiwi-lab,model=virtio >/dev/null && $V domstate kiwi-lab-$name"
    exit $? ;;
desk-start)
    # from its disk now: the stick out (as a person takes it out after the install powered the computer off)
    name=${2:?its name}; VMHOST=${3:-sh3}
    on "$V domstate kiwi-lab-$name; t=\$($V domblklist kiwi-lab-$name | awk '/\.iso/ {print \$1}'); [ -n \"\$t\" ] && $V change-media kiwi-lab-$name \$t --eject --config >/dev/null
        $V start kiwi-lab-$name >/dev/null && $V domstate kiwi-lab-$name"
    exit $? ;;
shot)
    # what its screen shows, as a picture on the VM host (NAME.png in the lab's folder)
    name=${2:?its name}; VMHOST=${3:-sh3}
    on "$V screenshot kiwi-lab-$name $D/$name.png >/dev/null && ls -la $D/$name.png"
    exit $? ;;
down)
    on "for d in \$($V list --all --name | grep '^kiwi-lab-'); do $V destroy \$d; $V undefine \$d --remove-all-storage --nvram || $V undefine \$d --remove-all-storage; done
        $V net-destroy kiwi-lab; $V net-undefine kiwi-lab
        rm -f $D/*.serial $D/*.console $D/seed*.iso $D/router.qcow2; rm -rf $D/seed $D/seed-*" >/dev/null 2>&1
    say "the lab is gone (the downloaded images stay in $D on $VMHOST)"
    exit 0 ;;
status)
    on "$V net-info kiwi-lab 2>/dev/null | grep -E 'Name|Active'; $V list --all | grep kiwi-lab"
    exit 0 ;;
up) ;;
*) echo "up, down, status, core, armbian, sh or router" >&2; exit 2 ;;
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
if answers 10.79.0.1; then say "PASS the router answers SSH at 10.79.0.1"; else say "FAIL the router does not answer SSH at 10.79.0.1"; exit 1; fi

# ---- the Debian machines: Debian 13's cloud image, a NoCloud seed with its address and passwords
on "set -e; cd $D; [ -f debian-13.qcow2 ] || curl -fsSLo debian-13.qcow2 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2" \
    || { say "FAIL Debian's image"; exit 1; }
for spec in $DEBS; do
    IFS=: read -r name net addr gw mem <<<"$spec"
    if ! on "$V dominfo kiwi-lab-$name" >/dev/null 2>&1; then
        on "set -e; cd $D
            cp debian-13.qcow2 $name.qcow2 && qemu-img resize $name.qcow2 20G >/dev/null
            rm -rf seed-$name && mkdir seed-$name && cd seed-$name
            printf 'instance-id: kiwi-lab-$name\nlocal-hostname: lab-$name\n' > meta-data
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
    addresses: [$addr/24]
    routes: [{to: default, via: $gw}]
    nameservers: {addresses: [$gw]}
NC
            xorriso -as mkisofs -quiet -output ../seed-$name.iso -volid cidata -joliet -rock user-data meta-data network-config
            cd .. && virt-install --connect qemu:///system --name kiwi-lab-$name --memory $mem --vcpus 2 --cpu host-passthrough --boot uefi --import \
                --disk path=$D/$name.qcow2,bus=virtio --disk path=$D/seed-$name.iso,device=cdrom --osinfo linux2022 \
                --graphics none --noautoconsole --network network=$net,model=virtio \
                --serial unix,path=$D/$name.serial,mode=bind >/dev/null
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
    f.write(d); f.flush()' $D/$name.serial $D/$name.console >/dev/null 2>&1 &" || { say "FAIL the Debian VM $name"; exit 1; }
        say "Debian 13 '$name' started at $addr ($net)"
    fi
done
for spec in $DEBS; do
    IFS=: read -r name net addr gw mem <<<"$spec"
    n=30
    while [ "$n" -gt 0 ]; do answers "$addr" && break; sleep 10; n=$((n - 1)); done
    if [ "$n" -gt 0 ]; then say "PASS $name answers SSH at $addr"
    else say "FAIL $name does not answer at $addr (its console: $D/$name.console on $VMHOST)"; exit 1; fi
done
say "the lab is up: KIWI_SSH_JUMP=$VMHOST; the router root@10.79.0.1, Debian lab@ADDRESS or root@ADDRESS (LAB_PASSWORD)"
