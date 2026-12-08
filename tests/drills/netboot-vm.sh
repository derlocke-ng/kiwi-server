#!/usr/bin/env bash
# Netboot in a lab on a VM host (docs/design/local-first.md, 2): the netboot module on a Debian VM answers
# the network boot (PXE) of empty VMs, which install themselves from it. Virtual machines only: nothing of
# it is on the home LAN, no DHCP or PXE answer ever reaches br0. UEFI VMs start through their operating
# system's signed shim and GRUB (uefi-sb: Secure Boot on, Microsoft's keys enrolled); a machine's own file
# goes over HTTPS, checked against the lab network's CA.
#
#   kpxe          a libvirt network of its own, 10.81.0.0/24, NAT like `default`. libvirt's DHCP hands out
#                 .100-.199 there, as a home router does: the netboot node hands out no addresses
#   kpxe-node     Debian 13 at 10.81.0.10, the netboot module's container: its image built there from
#                 kiwi-modules' images/netboot, its quadlet rendered by kiwi-modules (KIWI_MODULES, a checkout)
#   kpxe-NAME     an empty VM that starts from the network: bios (the NIC's iPXE), uefi (the firmware's own
#                 PXE: shim and GRUB by TFTP, as on a PC), uefi-sb (the same with Secure Boot on)
#
#   netboot-vm.sh up [VMHOST]
#   netboot-vm.sh put MAC TAR [VMHOST]            a machine's installer (kiwi-server netboot ... --out TAR) onto the node
#   netboot-vm.sh tls CHAIN KEY [VMHOST]         the netboot app's certificate (the lab network's CA) onto the node
#   netboot-vm.sh boot NAME bios|uefi|uefi-sb MAC [VMHOST] an empty VM with that MAC that starts from the network
#   netboot-vm.sh firmware NAME [VMHOST]          its firmware's Secure Boot state, as the installed system says it
#   netboot-vm.sh watch NAME TEXT [SECONDS] [VMHOST]  waits until its console shows TEXT
#   netboot-vm.sh node COMMAND [VMHOST]           a command as root on the node
#   netboot-vm.sh ssh ADDRESS COMMAND [VMHOST]    a command on an installed machine (core@, the lab key)
#   netboot-vm.sh status|down [VMHOST]
#
# The lab's key and known hosts are in RAM (KPXE_DIR, /run/user/1000/kpxe). `down` removes the VMs, their
# disks and the network; the downloaded image stays. Downloads: Debian 13's cloud image (~350 MB,
# cloud.debian.org) onto the VM host once (or the copy kiwi-lab has); Debian's packages (podman, dnsmasq,
# ipxe, python3) inside the node; the installers' files by the node itself, each once.
# A machine's installer: `kiwi-server netboot FLEET NAME --out TAR`, then `put`; or the netboot node as a machine of the
# lab's network (admin `debian`, its host key in its known_hosts) and `KIWI_SSH_JUMP=sh3 kiwi-server netboot FLEET NAME --yes`.
# Tried 8 Dec 2026 (kiwi-modules PR 249), first round: a CoreOS VM with BIOS installed itself, started from its disk
# and was reinstalled twice by `kiwi-server netboot ... --yes` and a restart; a CoreOS VM and an encrypted Debian VM
# with UEFI installed themselves. Second round (the same evening): with Secure Boot on (uefi-sb), a CoreOS VM through
# Fedora's shim and GRUB and an encrypted Debian VM through Debian's, each fetching its own file over HTTPS; the
# installed CoreOS says "Secure boot enabled". With the network first, UEFI waits minutes for its network boot
# options (PXE and HTTP, IPv4 and IPv6) before it starts from the disk: netboot-pull.sh's BootNext avoids that.
# With a control node and BootNext: tests/drills/netboot-pull.sh; Pi-hole as the DHCP server: netboot-pihole.sh.
set -u
cmd=${1:?up, put, boot, watch, node, ssh, status or down}
D=/mnt/nvme_2tb/share/virt/kpxe
L=${KPXE_DIR:-/run/user/1000/kpxe}
NODE=10.81.0.10
MODS=${KIWI_MODULES:-$(cd "$(dirname "$0")/../../../kiwi-modules" 2>/dev/null && pwd)}
IMAGE=${NETBOOT_IMAGE:-ghcr.io/derlocke-ng/netboot:1-kiwi1}
V="virsh -c qemu:///system"
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
case $cmd in
put|tls) VMHOST=${4:-sh3} ;; boot) VMHOST=${5:-sh3} ;; watch) VMHOST=${5:-sh3} ;; node) VMHOST=${3:-sh3} ;;
ssh|firmware) VMHOST=${4:-sh3} ;; *) VMHOST=${2:-sh3} ;;
esac
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
to() {  # ssh to a lab machine through the VM host, the lab's own key and known hosts
    local who=$1; shift
    ssh -o BatchMode=yes -o ConnectTimeout=15 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -i "$L/lab_ed25519" \
        -o UserKnownHostsFile="$L/known_hosts" -o StrictHostKeyChecking=accept-new "$who" "$@"
}
mkdir -p "$L" && chmod 0700 "$L"
[ -f "$L/lab_ed25519" ] || ssh-keygen -q -t ed25519 -N '' -C kpxe-lab -f "$L/lab_ed25519"

case $cmd in
node) to "root@$NODE" "${2:?a command}"; exit $? ;;
ssh) to "core@${2:?its address}" "${3:?a command}"; exit $? ;;
firmware)
    on "$V dumpxml kpxe-${2:?its name} | grep -E '<loader|<nvram|secure'" ; exit $? ;;
tls)
    chain=${2:?its certificate chain}; key=${3:?its key}
    { cat "$chain"; printf '\n--KEY--\n'; cat "$key"; } | to "root@$NODE" "set -e; umask 077; mkdir -p /srv/kiwi/kn-netboot/tls; cd /srv/kiwi/kn-netboot/tls
        awk '/^--KEY--\$/{k=1; next} { if (k) print > \"privkey.pem\"; else print > \"fullchain.pem\" }'
        chmod 0644 fullchain.pem; chmod 0600 privkey.pem; systemctl restart kn-netboot.service; sleep 3
        podman logs kn-netboot 2>&1 | grep 'HTTP at' | tail -n 1"
    exit $? ;;
put)
    mac=${2:?its MAC}; tar=${3:?the tar kiwi-server made}
    to "root@$NODE" "podman exec -i kn-netboot python3 /usr/local/bin/netboot.py put $mac" < "$tar"
    exit $? ;;
status)
    on "$V net-info kpxe 2>/dev/null | grep -E 'Name|Active'; $V list --all | grep kpxe-; $V net-dhcp-leases kpxe 2>/dev/null"
    exit 0 ;;
down)
    on "for d in \$($V list --all --name | grep '^kpxe-'); do $V destroy \$d; $V undefine \$d --remove-all-storage --nvram || $V undefine \$d --remove-all-storage; done
        $V net-destroy kpxe; $V net-undefine kpxe
        rm -f $D/*.serial $D/*.console $D/seed*.iso $D/*.qcow2.lab; rm -rf $D/seed-*" >/dev/null 2>&1
    rm -f "$L/known_hosts"
    say "the lab is gone (the downloaded image stays in $D on $VMHOST)"
    exit 0 ;;
watch)
    name=${2:?its name}; text=${3:?what to wait for}; n=${4:-900}
    while [ "$n" -gt 0 ]; do
        if on "grep -a -q -- '$text' $D/$name.console 2>/dev/null"; then say "PASS $name: '$text' on its console"; exit 0; fi
        sleep 10; n=$((n - 10))
    done
    say "FAIL $name: no '$text' on its console ($D/$name.console on $VMHOST)"; exit 1 ;;
boot)
    name=${2:?its name}; fw=${3:?bios or uefi}; mac=${4:?its MAC}
    case $fw in
    bios) boot="network,hd,bios.useserial=on"; rom="" ;;
    uefi) boot="uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no,network,hd"
          rom=",rom.bar=off" ;;  # no iPXE in the NIC: the firmware's own PXE, as a PC has
    uefi-sb) boot="uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes,network,hd"
          rom=",rom.bar=off" ;;  # Secure Boot on, Microsoft's keys enrolled (OVMF_CODE_4M.ms.fd / OVMF_VARS_4M.ms.fd)
    *) echo "bios, uefi or uefi-sb" >&2; exit 2 ;;
    esac
    on "set -e; mkdir -p $D; cd $D
        $V destroy kpxe-$name >/dev/null 2>&1 || true
        $V undefine kpxe-$name --remove-all-storage --nvram >/dev/null 2>&1 || true
        rm -f $name.console
        virt-install --connect qemu:///system --name kpxe-$name --memory 5120 --vcpus 2 --cpu host-passthrough \
            --import --boot $boot --disk path=$D/$name.qcow2,size=20,bus=virtio --osinfo linux2022 \
            --network network=kpxe,model=virtio,mac=$mac$rom --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
            --graphics vnc,listen=127.0.0.1 --noautoconsole --serial unix,path=$D/$name.serial,mode=bind >/dev/null
        nohup python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX)
for i in range(50):
    try: s.connect(sys.argv[1]); break
    except OSError: time.sleep(0.2)
f=open(sys.argv[2],\"ab\")
while True:
    d=s.recv(4096)
    if not d: break
    f.write(d); f.flush()' $D/$name.serial $D/$name.console >/dev/null 2>&1 &
        $V domstate kpxe-$name" || { say "FAIL the VM $name"; exit 1; }
    say "kpxe-$name ($fw, $mac) starts from the network; its console: $D/$name.console on $VMHOST"
    exit 0 ;;
up) ;;
*) echo "up, put, boot, watch, node, ssh, status or down" >&2; exit 2 ;;
esac

[ -d "$MODS/images/netboot" ] || { echo "no kiwi-modules checkout with images/netboot at $MODS (KIWI_MODULES)" >&2; exit 2; }
on "mkdir -p $D" || exit 1
# ---- the network: its own, NAT like `default`; libvirt's DHCP stands in for the home router
if ! on "$V net-info kpxe" >/dev/null 2>&1; then
    on "cat > $D/net.xml <<'XML'
<network><name>kpxe</name><forward mode='nat'/><bridge name='virbr-kpxe' stp='on' delay='0'/>
<ip address='10.81.0.1' netmask='255.255.255.0'><dhcp><range start='10.81.0.100' end='10.81.0.199'/></dhcp></ip></network>
XML
$V net-define $D/net.xml >/dev/null && $V net-start kpxe >/dev/null" || { say "FAIL the network kpxe"; exit 1; }
fi
say "network kpxe: 10.81.0.0/24, its router's DHCP .100-.199 (libvirt's), the netboot node at $NODE"

# ---- the netboot node: Debian 13's cloud image, the lab's key for root, a fixed address
pub=$(cat "$L/lab_ed25519.pub")
if ! on "$V dominfo kpxe-node" >/dev/null 2>&1; then
    on "set -e; cd $D
        if [ ! -f debian-13.qcow2 ]; then
            if [ -f ../kiwi-lab/debian-13.qcow2 ]; then cp ../kiwi-lab/debian-13.qcow2 .
            else curl -fsSLo debian-13.qcow2 https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2; fi
        fi
        cp debian-13.qcow2 node.qcow2 && qemu-img resize node.qcow2 20G >/dev/null
        rm -rf seed-node && mkdir seed-node && cd seed-node
        printf 'instance-id: kpxe-node\nlocal-hostname: kpxe-node\n' > meta-data
        cat > user-data <<UD
#cloud-config
disable_root: false
ssh_authorized_keys: ['$pub']
package_update: true
packages: [podman]
UD
        cat > network-config <<NC
version: 2
ethernets:
  lan0:
    match: {name: \"e*\"}
    addresses: [$NODE/24]
    routes: [{to: default, via: 10.81.0.1}]
    nameservers: {addresses: [10.81.0.1]}
NC
        xorriso -as mkisofs -quiet -output ../seed-node.iso -volid cidata -joliet -rock user-data meta-data network-config
        cd .. && virt-install --connect qemu:///system --name kpxe-node --memory 2048 --vcpus 2 --cpu host-passthrough --boot uefi --import \
            --disk path=$D/node.qcow2,bus=virtio --disk path=$D/seed-node.iso,device=cdrom --osinfo linux2022 \
            --graphics none --noautoconsole --network network=kpxe,model=virtio \
            --serial unix,path=$D/node.serial,mode=bind >/dev/null" || { say "FAIL the node VM"; exit 1; }
    say "Debian 13 'kpxe-node' started at $NODE; cloud-init installs podman"
fi
n=60
until to "root@$NODE" "command -v podman >/dev/null && cloud-init status 2>/dev/null | grep -q done" 2>/dev/null; do
    n=$((n - 1)); [ "$n" -gt 0 ] || { say "FAIL the node does not answer with podman at $NODE"; exit 1; }; sleep 10
done
say "PASS the node answers at $NODE, podman there"

# ---- the netboot module: its image built on the node, its quadlet as kiwi-modules renders it
(cd "$MODS/images/netboot" && tar -cf - .) | to "root@$NODE" "rm -rf /root/netboot-image && mkdir /root/netboot-image && tar -xf - -C /root/netboot-image \
    && podman build -q -t $IMAGE /root/netboot-image | tail -n 1" || { say "FAIL the netboot image"; exit 1; }
R=$(mktemp -d "$L/render.XXXX")
cat > "$R/node.yaml" <<EOF
name: node
domain: kpxe
target: debian
role: node
node:
  docker_dir: /srv/kiwi
  modules: [netboot]
EOF
"$MODS/bin/kiwi-modules" render "$R/node.yaml" -o "$R/out" >/dev/null || { say "FAIL rendering the netboot module"; exit 1; }
to "root@$NODE" "mkdir -p /etc/containers/systemd /srv/kiwi/kn-netboot && cat > /etc/containers/systemd/kn-netboot.container \
    && systemctl daemon-reload && systemctl restart kn-netboot.service && sleep 3 && systemctl is-active kn-netboot.service" \
    < "$R/out/quadlets/kn-netboot.container" || { rm -rf "$R"; say "FAIL starting the netboot container"; exit 1; }
rm -rf "$R"
say "PASS the netboot module runs on the node: $(to "root@$NODE" "podman logs kn-netboot 2>&1 | grep -m1 'HTTP at'")"
