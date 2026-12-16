#!/usr/bin/env bash
# Netboot in a lab on a VM host (docs/design/local-first.md, 2): the netboot module on a Debian VM answers
# the network boot (PXE) of empty VMs, which install themselves from it. Virtual machines only: nothing of
# it is on the local network, no DHCP or PXE answer ever reaches br0. UEFI VMs start through their operating
# system's signed shim and GRUB (uefi-sb: Secure Boot on, Microsoft's keys enrolled); a machine's own file
# goes over HTTPS, checked against the lab network's CA.
#
#   kpxe          a libvirt network of its own, 10.81.0.0/24, NAT like `default`. libvirt's DHCP hands out
#                 .100-.199 there, as a home router does: the netboot node hands out no addresses
#   kpxe-node     Debian 13 at 10.81.0.10, the netboot module's container: its image built there from
#                 kiwi-modules' images/netboot, its quadlet rendered by kiwi-modules (KIWI_MODULES, a checkout).
#                 NODE_OS=coreos: Fedora CoreOS instead, its root in LUKS bound to a Tang server and its TPM
#                 (NODE_MEMORY, 4096): kiwi-server hands other machines' installers only to such a node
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
#   netboot-vm.sh tls-wrong-ca CA [VMHOST]        Debian's installer (its own wget, from its netboot initrd) against the
#                                                 netboot app with the network's CA, and against a server of another CA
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
put|tls) VMHOST=${4:-sh3} ;; boot) VMHOST=${5:-sh3} ;; watch) VMHOST=${5:-sh3} ;; node|tls-wrong-ca) VMHOST=${3:-sh3} ;;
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
    on "[ -f $D/tang.pid ] && kill \$(cat $D/tang.pid) 2>/dev/null; rm -f $D/tang.pid $D/tang.adv $D/tang.log $D/node.ign $D/node.fcos.qcow2
        for d in \$($V list --all --name | grep '^kpxe-'); do $V destroy \$d; $V undefine \$d --remove-all-storage --nvram || $V undefine \$d --remove-all-storage; done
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
        virt-install --connect qemu:///system --name kpxe-$name --memory ${VM_MEMORY:-4096} --vcpus 2 --cpu host-passthrough \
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
tls-wrong-ca)
    # Debian's installer refuses a server whose certificate is not of the network's CA. Its own wget, out of
    # Debian's netboot initrd (fetched on the node, checked by SHA256SUMS), runs in a chroot of that initrd with
    # the network's CA where the public stub puts it (etc/ssl/certs/HASH.0): against the netboot app (its
    # certificate of the network's CA) it gets through TLS to an HTTP answer; against a server on the same address
    # with a certificate of another CA it gets nothing. Both certificates name the node's address. CA: the
    # network's CA certificate (kiwiCA.pem). The throwaway CA is made here, in RAM.
    ca=${2:?kiwiCA.pem, the CA certificate of the network}
    w=$L/wrongca; rm -rf "$w"; mkdir -p "$w" && chmod 0700 "$w"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=another CA" \
        -keyout "$w/ca.key" -out "$w/ca.pem" 2>/dev/null || exit 1
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$NODE" -keyout "$w/key.pem" -out "$w/req.pem" 2>/dev/null
    printf 'subjectAltName=IP:%s\n' "$NODE" > "$w/ext"
    openssl x509 -req -in "$w/req.pem" -CA "$w/ca.pem" -CAkey "$w/ca.key" -CAcreateserial -days 1 -extfile "$w/ext" \
        -out "$w/cert.pem" 2>/dev/null || exit 1
    h=$(openssl x509 -noout -hash -in "$ca")
    cp "$ca" "$w/network-ca.pem"
    tar -C "$w" -cf - cert.pem key.pem network-ca.pem | to "root@$NODE" "rm -rf /root/tlsca && mkdir -m 0700 /root/tlsca && tar -xf - -C /root/tlsca" || exit 1
    rm -rf "$w"
    to "root@$NODE" "set -e; cd /root/tlsca
        b=https://deb.debian.org/debian/dists/stable/main/installer-amd64/current/images
        curl -fsSL -o SHA256SUMS \$b/SHA256SUMS; curl -fsSL -o initrd.gz \$b/netboot/debian-installer/amd64/initrd.gz
        want=\$(awk '\$2 == \"./netboot/debian-installer/amd64/initrd.gz\" { print \$1 }' SHA256SUMS)
        [ \"\$(sha256sum initrd.gz | cut -d' ' -f1)\" = \"\$want\" ] || { echo 'initrd.gz: not the checksum of SHA256SUMS'; exit 1; }
        echo \"Debian's netboot initrd: \$(grep -m1 -o 'Debian-Installer[^ ]*' SHA256SUMS 2>/dev/null || echo checked)\"" || { say "FAIL Debian's initrd"; exit 1; }
    to "root@$NODE" "podman run --rm -v /root/tlsca:/w:z --entrypoint python3 $IMAGE -c '
import gzip, os, stat
data = gzip.open(\"/w/initrd.gz\").read(); pos = 0; root = \"/w/initrd\"
while True:
    h = data[pos:pos + 110]; mode, size, nlen = int(h[14:22], 16), int(h[54:62], 16), int(h[94:102], 16)
    name = data[pos + 110:pos + 110 + nlen - 1].decode(); start = pos + 110 + nlen; start += -start % 4
    body = data[start:start + size]; pos = start + size; pos += -pos % 4
    if name == \"TRAILER!!!\": break
    p = os.path.join(root, name.lstrip(\"./\"))
    if stat.S_ISDIR(mode): os.makedirs(p, exist_ok=True)
    elif stat.S_ISLNK(mode):
        os.makedirs(os.path.dirname(p), exist_ok=True); os.path.lexists(p) or os.symlink(body.decode(), p)
    elif stat.S_ISREG(mode):
        os.makedirs(os.path.dirname(p), exist_ok=True); open(p, \"wb\").write(body); os.chmod(p, mode & 0o7777)
os.makedirs(root + \"/etc/ssl/certs\", exist_ok=True); os.makedirs(root + \"/tmp\", exist_ok=True)
open(root + \"/etc/ssl/certs/$h.0\", \"w\").write(open(\"/w/network-ca.pem\").read())
'" || { say "FAIL unpacking the initrd"; exit 1; }
    to "root@$NODE" "podman rm -f kpxe-wrongca >/dev/null 2>&1; podman run -d --name kpxe-wrongca --network host -v /root/tlsca:/w:z \
        --entrypoint python3 $IMAGE -c '
import http.server, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(\"/w/cert.pem\", \"/w/key.pem\")
s = http.server.HTTPServer((\"$NODE\", 8444), http.server.SimpleHTTPRequestHandler); s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()' >/dev/null && sleep 2" || exit 1
    w1=$(to "root@$NODE" "ls -l /root/tlsca/initrd/usr/bin/wget /root/tlsca/initrd/bin/wget 2>/dev/null | sed 's/.* \\/root\\/tlsca\\/initrd//'")
    say "the installer's wget: $w1"
    run() { to "root@$NODE" "podman run --rm --network host -v /root/tlsca:/w:z --entrypoint chroot $IMAGE /w/initrd wget -O /tmp/got $1 2>&1; echo rc=\$?"; }
    right=$(run "https://$NODE:8443/m/52:54:00:81:00:99/preseed.cfg"); wrong=$(run "https://$NODE:8444/preseed.cfg")
    to "root@$NODE" "podman rm -f kpxe-wrongca >/dev/null; rm -rf /root/tlsca"
    printf '%s\n--- the network CA (the netboot app):\n%s\n--- another CA:\n%s\n' "" "$right" "$wrong" | sed 's/^/    /'
    if printf '%s' "$right" | grep -q '404' && ! printf '%s' "$wrong" | grep -q -e '404' -e 'rc=0'; then
        say "PASS Debian's installer fetches through TLS with the network's CA and refuses another CA's certificate"; exit 0
    fi
    say "FAIL see above"; exit 1 ;;
up) ;;
*) echo "up, put, boot, watch, node, ssh, tls-wrong-ca, status or down" >&2; exit 2 ;;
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

# ---- the netboot node, NODE_OS=coreos: Fedora CoreOS (the kiwi-lab's copy of Fedora's qemu image), its root
# in LUKS bound by Clevis to a Tang server and to its emulated TPM, any one of them opens it. kiwi-server hands
# other machines' installers only to a node whose disk is encrypted and bound to Tang servers. The Tang server's
# keys are the lab's (KPXE_DIR/tang, RAM), bound by its advertisement (no Tang server has to answer at the
# install); at boot the TPM opens the disk. Butane, jose and clevis come from the control image on this computer.
coreos_node() {
    local pub thp ign
    pub=$(cat "$L/lab_ed25519.pub")
    mkdir -p "$L/tang" && chmod 0700 "$L/tang"
    podman run --rm --network none -v "$L/tang:/t:z" --entrypoint sh "${CONTROL_IMAGE:-ghcr.io/derlocke-ng/kiwi-server-control:2}" -c '
        set -e; cd /t
        [ -f sig.jwk ] || jose jwk gen -i "{\"alg\":\"ES512\"}" -o sig.jwk
        [ -f exc.jwk ] || jose jwk gen -i "{\"alg\":\"ECMR\"}" -o exc.jwk
        jose jwk pub -i sig.jwk -o sig.pub; jose jwk pub -i exc.jwk -o exc.pub
        printf "{\"keys\":[%s,%s]}" "$(cat sig.pub)" "$(cat exc.pub)" > keys.json
        jose jws sig -I keys.json -k sig.jwk -s "{\"protected\":{\"cty\":\"jwk-set+json\"}}" -o adv.jws
        jose jwk thp -i sig.jwk > thp' || return 1
    thp=$(cat "$L/tang/thp")
    cat > "$L/node.bu" <<BU
variant: fcos
version: 1.5.0
passwd:
  users:
    - name: core
      ssh_authorized_keys: ["$pub"]
    - name: root
      ssh_authorized_keys: ["$pub"]
boot_device:
  luks:
    tpm2: true
    tang:
      - url: http://10.81.0.1:7500
        thumbprint: $thp
        advertisement: '$(cat "$L/tang/adv.jws")'
    threshold: 1
storage:
  files:
    - path: /etc/hostname
      mode: 0644
      contents: { inline: kpxe-node }
    - path: /etc/NetworkManager/system-connections/lan.nmconnection
      mode: 0600
      contents:
        inline: |
          [connection]
          id=lan
          type=ethernet
          [ipv4]
          method=manual
          addresses=$NODE/24
          gateway=10.81.0.1
          dns=10.81.0.1
          [ipv6]
          method=disabled
BU
    ign=$(podman run --rm --network none -i --entrypoint butane "${CONTROL_IMAGE:-ghcr.io/derlocke-ng/kiwi-server-control:2}" --strict < "$L/node.bu") \
        || { say "FAIL the node's Ignition"; return 1; }
    printf '%s\n' "$ign" | on "cat > $D/node.ign && chmod 0644 $D/node.ign" || return 1
    # Ignition (2.27) asks the Tang server for its advertisement at the install all the same (seen in the lab: GET
    # /adv, then clevis GET /adv/THP, and no install without an answer): the VM host answers for it on the lab's own
    # bridge address, only until the node runs
    on "cat > $D/tang.adv" < "$L/tang/adv.jws" || return 1
    on "cd $D || exit 1; setsid nohup python3 -c 'import http.server, sys
adv = open(sys.argv[1], \"rb\").read()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path == \"/adv\" or self.path.startswith(\"/adv/\")
        self.send_response(200 if ok else 404); self.send_header(\"Content-Type\", \"application/jose+json\")
        self.send_header(\"Content-Length\", str(len(adv) if ok else 0)); self.end_headers()
        if ok: self.wfile.write(adv)
http.server.HTTPServer((\"10.81.0.1\", 7500), H).serve_forever()' $D/tang.adv > $D/tang.log 2>&1 < /dev/null & echo \$! > $D/tang.pid" || return 1
    on "set -e; cd $D
        [ -f node.fcos.qcow2 ] || cp ../kiwi-lab/fcos.qcow2 node.fcos.qcow2
        rm -f node.console; cp node.fcos.qcow2 node.qcow2 && qemu-img resize node.qcow2 20G >/dev/null
        virt-install --connect qemu:///system --name kpxe-node --memory ${NODE_MEMORY:-4096} --vcpus 2 --cpu host-passthrough \
            --boot uefi --import --disk path=$D/node.qcow2,bus=virtio --osinfo linux2022 --graphics none --noautoconsole \
            --network network=kpxe,model=virtio --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
            --sysinfo type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=$D/node.ign \
            --serial unix,path=$D/node.serial,mode=bind >/dev/null
        nohup python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX)
for i in range(50):
    try: s.connect(sys.argv[1]); break
    except OSError: time.sleep(0.2)
f=open(sys.argv[2],\"ab\")
while True:
    d=s.recv(4096)
    if not d: break
    f.write(d); f.flush()' $D/node.serial $D/node.console >/dev/null 2>&1 &" || { say "FAIL the node VM"; return 1; }
    say "Fedora CoreOS 'kpxe-node' started at $NODE: its root goes into LUKS at its first start (some minutes)"
}

if [ "${NODE_OS:-debian}" = coreos ]; then
    if ! on "$V dominfo kpxe-node" >/dev/null 2>&1; then coreos_node || exit 1; fi
    n=60
    until to "root@$NODE" "command -v podman >/dev/null" 2>/dev/null; do
        n=$((n - 1)); [ "$n" -gt 0 ] || { say "FAIL the node does not answer at $NODE"; exit 1; }; sleep 10
    done
    on "[ -f $D/tang.pid ] && kill \$(cat $D/tang.pid) 2>/dev/null; rm -f $D/tang.pid $D/tang.adv" </dev/null
    say "PASS the node answers at $NODE, its root in LUKS: $(to "root@$NODE" 'clevis luks list -d "$(blkid -t TYPE=crypto_LUKS -o device | head -n 1)" | cut -c1-40')"
else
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
fi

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
