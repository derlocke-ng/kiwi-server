#!/usr/bin/env bash
# The unlock from away after a power cut that gave the home a new public address (docs/design/unlock-kit.md, *Allow once*),
# with real boot systems: a Debian machine (dropbear in its initramfs) and a CoreOS one (dracut-sshd), both with an encrypted
# root, wait at boot behind a home router and dial a master. The router gets another address; `kiwi-server unlock --addresses`
# names them, `--allow-address` lets one in, `kiwi-server unlock` opens the disk through the tunnel, from a computer on the VPN.
#
#   tests/drills/new-address-lab.sh all                 everything from nothing, then removed (about 30 minutes)
#   tests/drills/new-address-lab.sh up|trial [N...]|down    one step; `trial` again, or parts of it, on a lab that stands
#   tests/drills/new-address-lab.sh on NAME COMMAND     a command as root on a VM of it (master, damson, kumquat)
#
# Three VMs on VMHOST (default sh3) on a NAT network of their own (addr-lab, 10.81.0.0/24), files in /mnt/nvme_2tb/share/virt/addr-lab;
# LEFT_MB (default 6000) of memory have to be free there before each start. The network's data and the keys of this run lie in
# WORKDIR (default ~/kiwi-vm/new-address). Images: Debian 13's cloud image and Fedora CoreOS stable, as lab-vm.sh has them.
#
# The master VM carries the "Internet" too, a bridge with namespaces: `home` (the router: NAT, its public address changes),
# `thief` (another place, with a copy of damson's tunnel key), `ctl` (the computer on the VPN). Its sshd, the gate, the firewall
# table and the watch are the real ones, as kiwi-server sets them up. Stand-ins: the VPN server's container is a namespace with
# the kernel's WireGuard and the container's own rule for the tunnels (`podman` answers for it); the disks are encrypted by this
# script, not by an install; fig, the home's gateway, is a WireGuard peer in the router's namespace.
set -u
{
top=$(cd "$(dirname "$0")/../.." && pwd)
VMHOST=${VMHOST:-sh3} LEFT_MB=${LEFT_MB:-6000}
w=${WORKDIR:-$HOME/kiwi-vm/new-address}
D=/mnt/nvme_2tb/share/virt/addr-lab IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab
V="virsh -c qemu:///system" N=addr-lab
OLD=198.51.100.7 NEW=198.51.33.20 THIEF=192.0.2.66 MASTER=203.0.113.10
declare -A IP=([master]=10.81.0.10 [damson]=10.81.0.21 [kumquat]=10.81.0.22)
declare -A MAC=([master]=52:54:00:81:00:10 [damson]=52:54:00:81:00:21 [kumquat]=52:54:00:81:00:22)
fails=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; else say "FAIL $2"; fails=$((fails + 1)); fi; }
is() { if [ "$1" = "$2" ]; then say "PASS $3"; else say "FAIL $3: $2, not $1"; fails=$((fails + 1)); fi; }
vh() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
on() {  # NAME COMMAND: as root there (stdin goes along)
    local n=$1; shift
    ssh -o BatchMode=yes -o ConnectTimeout=8 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -o IdentityAgent=none -i "$w/fleet/secrets/admin_ed25519" \
        -o UserKnownHostsFile="$w/known" -o StrictHostKeyChecking=accept-new -o HostKeyAlias="$n" -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        -o LogLevel=ERROR "core@${IP[$n]}" "sudo bash -c $(printf %q "$*")"; }
m() { on master "$@"; }
ks() { m "ip netns exec ctl sudo -u core -H /home/core/kiwi-server/bin/kiwi-server $*"; }     # (the computer on the VPN)
F=/home/core/fleet/fleet.yaml
wait_for() {    # SECONDS COMMAND...: until it succeeds
    local end=$((SECONDS + $1)); shift
    while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 2; done; }
room() {
    local n=20; while [ $n -gt 0 ]; do
        vh "awk '/^MemAvailable/{exit !(\$2/1024 > $LEFT_MB)}' /proc/meminfo && awk '{exit !(\$1 < 16)}' /proc/loadavg" && return 0
        sleep 30; n=$((n - 1)); done
    say "FAIL no room on $VMHOST"; exit 1; }
start() { room; vh "$V start $N-$1 >/dev/null"; console "$1"; }
console() {     # NAME: its serial console from now on: what it says into NAME.console, what is written to NAME.type into it
    vh "cd $D; rm -f $1.type; mkfifo -m 600 $1.type; nohup python3 -c 'import os, select, socket, sys, time
s = socket.socket(socket.AF_UNIX)
for _ in range(100):
    try: s.connect(sys.argv[1] + \".serial\"); break
    except OSError: time.sleep(0.1)
t, f = os.open(sys.argv[1] + \".type\", os.O_RDWR), open(sys.argv[1] + \".console\", \"ab\", buffering=0)
while True:
    for x in select.select([s, t], [], [])[0]:
        d = os.read(x if x is t else s.fileno(), 4096)
        if not d: sys.exit()
        s.send(d) if x is t else f.write(d)' $1 >/dev/null 2>&1 </dev/null &"; }
off() { local n; for n in "$@"; do vh "$V destroy $N-$n >/dev/null 2>&1"; done; }     # (the power gone: no shutdown)
runs() { on "$1" 'sh -c "findmnt -no SOURCE /sysroot || findmnt -no SOURCE /"' | grep -q /dev/mapper; }

down() {
    vh "for n in master damson kumquat; do $V destroy $N-\$n; $V undefine $N-\$n --nvram --tpm; done; $V net-destroy $N; $V net-undefine $N; rm -rf $D" >/dev/null 2>&1
    rm -rf "$w"
    if vh "$V list --all --name | grep -q '^$N-' || $V net-info $N >/dev/null 2>&1 || test -e $D"; then say "FAIL something of the lab is left"; else say "PASS the lab is gone"; fi; }

vm() {  # NAME MB VIRT-INSTALL OPTIONS: a VM of the lab,
    local n=$1 mb=$2; shift 2; room
    vh "set -e; cd $D; echo '$N-$n' >> MADE.txt
        virt-install --connect qemu:///system --name $N-$n --memory $mb --vcpus 2 --cpu host-passthrough --import --osinfo linux2022 --graphics none --noautoconsole \
            --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no \
            --network network=$N,model=virtio,mac=${MAC[$n]} --serial unix,path=$D/$n.serial,mode=bind $* >/dev/null" || { say "FAIL the VM $n"; exit 1; }
    console "$n"; }

debian_seed() { # NAME: a cloud image's first start: the user core with this run's key
    vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 $1.qcow2; qemu-img resize $1.qcow2 12G >/dev/null; mkdir -p seed-$1; cd seed-$1
        printf 'instance-id: $N-$1\nlocal-hostname: $1\n' > meta-data
        cat > user-data; printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [${IP[$1]}/24]\n    routes: [{to: default, via: 10.81.0.1}]\n    nameservers: {addresses: [10.81.0.1]}\n' > network-config
        xorriso -as mkisofs -quiet -output ../seed-$1.iso -volid cidata -joliet -rock user-data meta-data network-config" <<UD
#cloud-config
users: [{name: core, shell: /bin/bash, sudo: "ALL=(ALL) NOPASSWD:ALL", ssh_authorized_keys: ["$(cat "$w/fleet/secrets/admin_ed25519.pub")"]}]
package_update: true
packages: [$2]
UD
}

# ---- the network's data: a master, two machines that wait at boot, the home's gateway -------------------------------------------
data() {
    rm -rf "$w"; mkdir -p "$w/fleet"; chmod 700 "$w"; cd "$w" || exit 1
    cat > answers.json <<JSON
{"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "vps", "master_name": "sorbet",
 "master_address": "$MASTER", "exit": "direct", "lan_subnet": "10.81.0.0/24", "lan_gateway": "10.81.0.254",
 "nodes": [{"name": "damson", "preset": "minimal", "address": "${IP[damson]}", "target": "debian"},
           {"name": "kumquat", "preset": "minimal", "address": "${IP[kumquat]}", "target": "coreos"},
           {"name": "fig", "preset": "minimal", "address": "10.81.0.23", "target": "debian"}]}
JSON
    "$top/bin/kiwi-server" init fleet/fleet.yaml --answers answers.json --no-store > init.log 2>&1 </dev/null || { say "FAIL init"; exit 1; }
    local n; for n in damson kumquat fig; do "$top/bin/kiwi-server" device add fleet/fleet.yaml $n >> init.log 2>&1 </dev/null; done
    mkdir -p fleet/secrets/luks; chmod 700 fleet/secrets/luks
    for n in damson kumquat; do (umask 077; od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > fleet/secrets/luks/$n.key); done
    python3 - fleet/fleet.yaml <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
for name, h in d["hosts"].items():      # unlocked by a person, with the LUKS password: what this is about
    h["unlock"] = {"ssh": True} if name in ("damson", "kumquat") else {}
    if name == "fig":
        h["debian"] = {"encrypt": False}
        h["node"]["modules"] = ["mesh", "gateway"]
    elif "node" in h:
        h["node"] = {"preset": "minimal"}
open(sys.argv[1], "w").write(yaml.safe_dump(d, sort_keys=False))
PY
    say "a network of a master, damson, kumquat and fig"; }

lab_net() {
    vh "mkdir -p $D && cd $D && echo 'the network $N, this folder' > MADE.txt && cat > net.xml && $V net-define net.xml >/dev/null && $V net-start $N >/dev/null" <<XML || { say "FAIL the network"; exit 1; }
<network xmlns:dnsmasq='http://libvirt.org/schemas/network/dnsmasq/1.0'><name>$N</name><forward mode='nat'/><bridge name='virbr-addr' stp='on' delay='0'/>
<ip address='10.81.0.1' netmask='255.255.255.0'><dhcp><range start='10.81.0.100' end='10.81.0.120'/>
<host mac='${MAC[damson]}' ip='${IP[damson]}'/><host mac='${MAC[kumquat]}' ip='${IP[kumquat]}'/></dhcp></ip>
<dnsmasq:options><dnsmasq:option value='dhcp-option=3,10.81.0.254'/></dnsmasq:options></network>
XML
}

code() { (cd "$top" && tar c bin lib modules roles kiwi.manifest VENDORED packaging examples) | m 'mkdir -p /home/core/kiwi-server && tar x -C /home/core/kiwi-server'; }     # (this checkout)

# ---- the master: its sshd is real; the Internet, the home's router and the computer on the VPN are namespaces of it ----------------
master() {
    debian_seed master "nftables, iptables, wireguard-tools, conntrack, python3-yaml, python3-jinja2, python3-cryptography, age, dropbear-bin, rsync, openssl"
    vm master 1024 --disk path=$D/master.qcow2,bus=virtio --disk path=$D/seed-master.iso,device=cdrom
    wait_for 240 m true || { say "FAIL the master does not answer"; exit 1; }
    m 'cloud-init status --wait >/dev/null'
    code
    (cd "$w" && tar c fleet) | m 'sh -c "tar x -C /home/core && chown -R core: /home/core"'
    # each peer of the VPN out of the network's data; ctl is one of this drill's own
    m 'tee /root/values.py >/dev/null' <<'PY'
import json, re, sys
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import bootrelay as b, config
f = config.Fleet.load("/home/core/fleet/fleet.yaml")
m = f.hosts["sorbet"]
ports = {n: p for n, p in b.participants(f).items() if n != "sorbet"}
s = open("/home/core/fleet/secrets/wg-easy/sorbet.conf").read()
open("/root/server.conf", "w").write("\n".join(ln for ln in s.splitlines() if not re.match(r"(Address|PostUp|PostDown|DNS) ", ln)) + "\n")
vpn = ".".join(m.role_settings_raw["mesh_subnet"].split(".")[:2])        # (init makes a range of its own for every network)
c = open("/home/core/fleet/secrets/fig.home.conf").read()
open("/root/fig.conf", "w").write(re.sub(r"(?m)^(Address|DNS|MTU) .*\n", "", c).replace("0.0.0.0/0, ::/0", vpn + ".0.0/16"))
fig = re.search(r"(?m)^Address = ([0-9.]+)", c).group(1)
print("LISTEN=%s FIG=%s VPN=%s" % (b.listen_address(m), fig, vpn))
print("PORTS='%s'" % " ".join("%s:%d:%s" % (n, p, b.boot_address(f.hosts[n])) for n, p in ports.items()))
PY
    m 'sh -c "umask 077; python3 /root/values.py > /root/values"' || { say "FAIL the values"; exit 1; }
    say "    $(m 'cat /root/values' | tr '\n' ' ')"
    m 'tee /root/net.sh >/dev/null' <<SH
#!/bin/bash
# the lab's Internet, made at every start of the master
set -e
. /root/values
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
eth=\$(ip -o -4 route show default | awk '{print \$5; exit}')
ip link add inet type bridge; ip addr add $MASTER/24 dev inet; ip link set inet up
for r in 198.51.0.0/16 192.0.2.0/24; do ip route add \$r dev inet; done
place() {   # NAME ADDRESS: a place on the Internet
    ip netns add \$1; ip -n \$1 link set lo up; ip link add i-\$1 type veth peer name wan0 netns \$1; ip link set i-\$1 master inet up
    ip -n \$1 addr add \$2/32 dev wan0; ip -n \$1 link set wan0 up; ip -n \$1 route add 203.0.113.0/24 dev wan0 src \$2; }
place home \$(cat /root/home-address 2>/dev/null || echo $OLD); place thief $THIEF; place ctl 192.0.2.50
# the home's router: its LAN side on the VMs' network
ip link add lan0 link \$eth type macvlan mode bridge; ip link set lan0 netns home
ip -n home addr add 10.81.0.254/24 dev lan0; ip -n home link set lan0 up; ip -n home route add default via 10.81.0.1
ip netns exec home sysctl -qw net.ipv4.ip_forward=1
ip netns exec home nft 'table ip nat { chain post { type nat hook postrouting priority 100; ip saddr 10.81.0.0/24 oifname "wan0" masquerade; ip saddr 10.81.0.0/24 ip daddr != 10.81.0.0/24 masquerade; }; }'
# the VPN server's container: its address on the stack network, WireGuard, the rule for the tunnels (modules/vpn-server/start.sh.j2)
ip netns add vpn; ip -n vpn link set lo up; ip link add stack0 type veth peer name eth0 netns vpn
ip addr add \$LISTEN/24 dev stack0; ip link set stack0 up
cip=\${LISTEN%.*}.2; ip -n vpn addr add \$cip/24 dev eth0; ip -n vpn link set eth0 up; ip -n vpn route add default via \$LISTEN
ip -n vpn link add wg0 type wireguard; ip netns exec vpn wg setconf wg0 /root/server.conf
[ -s /root/ctl.key ] || (umask 077; wg genkey > /root/ctl.key)
ip netns exec vpn wg set wg0 peer \$(wg pubkey < /root/ctl.key) allowed-ips \$VPN.0.200/32
ip -n vpn addr add \$VPN.0.1/16 dev wg0; ip -n vpn link set wg0 up; ip netns exec vpn sysctl -qw net.ipv4.ip_forward=1
for x in \$PORTS; do IFS=: read -r _n port boot <<<"\$x"; ip netns exec vpn iptables -t nat -A PREROUTING -p tcp -d \$boot -j DNAT --to-destination \$LISTEN:\$port; done
ip netns exec vpn iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
nft "table ip lab { chain pre { type nat hook prerouting priority -100; ip daddr $MASTER udp dport 51820 dnat to \$cip; }; }"
printf '#!/bin/sh\ncase \$1 in inspect) echo %s ;; exec) shift 2; exec ip netns exec vpn "\$@" ;; esac\n' \$cip > /usr/local/bin/podman; chmod 755 /usr/local/bin/podman
# the computer on the VPN
ip -n ctl link add wg0 type wireguard
ip netns exec ctl wg set wg0 private-key /root/ctl.key peer \$(sed -n 's/^PrivateKey = //p' /root/server.conf | wg pubkey) endpoint $MASTER:51820 allowed-ips \$VPN.0.0/16 persistent-keepalive 25
ip -n ctl addr add \$VPN.0.200/32 dev wg0; ip -n ctl link set wg0 up; ip -n ctl route add \$VPN.0.0/16 dev wg0
SH
    m 'tee /root/fig.sh >/dev/null' <<'SH'
#!/bin/bash
# fig, the home's gateway, on the VPN (on) or gone (off)
. /root/values
ip -n home link del fig0 2>/dev/null
[ "$1" = on ] || exit 0
ip -n home link add fig0 type wireguard; ip netns exec home wg setconf fig0 /root/fig.conf; ip -n home addr add $FIG/32 dev fig0; ip -n home link set fig0 up
ip netns exec home ping -c1 -W5 -I $FIG $VPN.0.1 >/dev/null 2>&1; ip -n home route add $VPN.0.1 dev fig0 2>/dev/null; ip netns exec home ping -c2 -W5 $VPN.0.1 >/dev/null
SH
    m 'tee /root/address.sh >/dev/null' <<'SH'
#!/bin/bash
# the home's router has another public address, and knows of no connection any more
echo "$1" > /root/home-address
ip -n home addr flush dev wan0; ip -n home addr add "$1/32" dev wan0; ip -n home route replace 203.0.113.0/24 dev wan0 src "$1"
ip netns exec home conntrack -F 2>/dev/null; true
SH
    m 'tee /etc/systemd/system/lab-net.service >/dev/null' <<'U'
[Unit]
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash /root/net.sh
[Install]
WantedBy=multi-user.target
U
    m 'systemctl enable --now -q lab-net.service' || { say "FAIL the lab's Internet"; m 'journalctl -u lab-net -n 20 --no-pager'; exit 1; }
    m 'bash /root/fig.sh on'
    m "sh -c 'ssh-keyscan -t ed25519 $MASTER 2>/dev/null | tee /home/core/fleet/secrets/known_hosts >/dev/null; chown core: /home/core/fleet/secrets/known_hosts'"
    ks "--version" >/dev/null; check $? "the master and the computer on the VPN run"
    m "bash -c '. /root/values; ip netns exec ctl ping -c2 -W3 \$VPN.0.1 >/dev/null; ip netns exec vpn ping -c2 -W3 \$FIG >/dev/null'"; check $? "the VPN carries"; }

# ---- damson: Debian's cloud image, moved onto an encrypted disk -----------------------------------------------------------------------
damson() {
    debian_seed damson "cryptsetup, cryptsetup-initramfs, dropbear-initramfs, rsync, gdisk, dosfstools, grub-efi-amd64-bin"
    vh "qemu-img create -q -f qcow2 $D/damson-luks.qcow2 8G"
    vm damson 1536 --disk path=$D/damson.qcow2,bus=virtio --disk path=$D/damson-luks.qcow2,bus=virtio --disk path=$D/seed-damson.iso,device=cdrom
    wait_for 240 on damson true || { say "FAIL damson does not answer"; exit 1; }
    on damson 'cloud-init status --wait >/dev/null'
    on damson 'tee /root/move.sh >/dev/null' <<'SH'
set -e
d=/dev/vdb
sgdisk -Z $d >/dev/null; sgdisk -n1:0:+200M -t1:ef00 -n2:0:+800M -n3:0:0 $d >/dev/null; udevadm settle
cryptsetup luksFormat -q --pbkdf-memory 262144 ${d}3 /dev/shm/k; cryptsetup open --key-file /dev/shm/k ${d}3 root_crypt; rm /dev/shm/k
mkfs.vfat -n LABEFI ${d}1 >/dev/null; mkfs.ext4 -q ${d}2; mkfs.ext4 -q /dev/mapper/root_crypt
mount /dev/mapper/root_crypt /mnt; mkdir -p /mnt/boot; mount ${d}2 /mnt/boot; mkdir -p /mnt/boot/efi; mount ${d}1 /mnt/boot/efi
rsync -aAXHx --exclude='/mnt/*' --exclude='/boot/efi/*' / /mnt/
u() { blkid -s UUID -o value $1; }
printf '/dev/mapper/root_crypt / ext4 defaults 0 1\nUUID=%s /boot ext4 defaults 0 2\nUUID=%s /boot/efi vfat umask=0077 0 1\n' $(u ${d}2) $(u ${d}1) > /mnt/etc/fstab
printf 'root_crypt UUID=%s none luks,discard,initramfs\n' $(u ${d}3) > /mnt/etc/crypttab
for x in dev proc sys run; do mount --rbind /$x /mnt/$x; done
touch /mnt/etc/cloud/cloud-init.disabled
rm -f /mnt/etc/netplan/*.yaml /mnt/etc/initramfs-tools/conf.d/resume
printf '[Match]\nName=e*\n[Network]\nAddress=10.81.0.21/24\nGateway=10.81.0.254\nDNS=10.81.0.1\n' > /mnt/etc/systemd/network/10-lan.network
chroot /mnt systemctl enable -q systemd-networkd ssh
sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200"/' /mnt/etc/default/grub; rm -f /mnt/etc/default/grub.d/*cloud*
chroot /mnt sh -c 'update-initramfs -u -k all && grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram /dev/vdb && update-grub'
sync
SH
    on damson 'sh -c "umask 077; cat > /dev/shm/k"' < "$w/fleet/secrets/luks/damson.key"
    on damson 'bash /root/move.sh' > "$w/damson-move.log" 2>&1; check $? "damson's system is on an encrypted disk"
    off damson; vh "$V undefine $N-damson --nvram >/dev/null; rm -f $D/damson.qcow2 $D/seed-damson.iso"
    vm damson 1024 --disk path=$D/damson-luks.qcow2,bus=virtio
    wait_for 90 vh "grep -aq 'unlock disk' $D/damson.console"; sleep 2; type_at damson "$w/fleet/secrets/luks/damson.key"
    wait_for 180 runs damson; check $? "damson starts from it, its LUKS password typed at its console"; }

type_at() { { cat "$2"; printf '\r'; } | vh "timeout 10 sh -c 'cat > $D/$1.type'"; }      # NAME FILE: a line typed on its console

# ---- kumquat: Fedora CoreOS, its root encrypted by its first start (a TPM stands in until the LUKS password is its key) -----------------
kumquat() {
    python3 - "$w/fleet/secrets/admin_ed25519.pub" <<'PY' | vh "cat > $D/kumquat.ign && chmod 644 $D/kumquat.ign && cp $IMAGES/fcos.qcow2 $D/kumquat.qcow2 && qemu-img resize $D/kumquat.qcow2 14G >/dev/null"
import json, sys
print(json.dumps({"ignition": {"version": "3.4.0"}, "passwd": {"users": [{"name": "core", "sshAuthorizedKeys": [open(sys.argv[1]).read().strip()]}]},
    "storage": {"files": [{"path": "/etc/hostname", "contents": {"source": "data:,kumquat"}, "mode": 420, "overwrite": True},
                          {"path": "/etc/zincati/config.d/90-off.toml", "contents": {"source": "data:,%5Bupdates%5D%0Aenabled%20%3D%20false%0A"}, "mode": 420}],
                "luks": [{"name": "root", "label": "luks-root", "device": "/dev/disk/by-label/root", "clevis": {"tpm2": True}, "wipeVolume": True}],
                "filesystems": [{"device": "/dev/mapper/root", "format": "xfs", "label": "root", "wipeFilesystem": True}]}}))
PY
    vm kumquat 3584 --disk path=$D/kumquat.qcow2,bus=virtio --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
        --sysinfo type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=$D/kumquat.ign
    wait_for 600 on kumquat true || { say "FAIL kumquat does not answer"; exit 1; }
    vh "$V dumpxml --inactive $N-kumquat > $D/k.xml && python3 -c 'import re,sys; p=sys.argv[1]; s=open(p).read(); open(p,\"w\").write(re.sub(r\"\\s*<sysinfo type=.fwcfg.>.*?</sysinfo>\", \"\", s, flags=re.S))' $D/k.xml && $V define $D/k.xml >/dev/null; rm -f $D/k.xml $D/kumquat.ign"
    on kumquat 'sh -c "umask 077; cat > /dev/shm/k"' < "$w/fleet/secrets/luks/kumquat.key"
    on kumquat 'bash -s' <<'SH' > "$w/kumquat-key.log" 2>&1
set -e
d=$(blkid -t TYPE=crypto_LUKS -o device | head -n 1); slot=$(clevis luks list -d $d | sed -n 's/^\([0-9]*\):.*/\1/p' | head -n 1)
clevis luks pass -d $d -s $slot > /dev/shm/old
cryptsetup luksAddKey -q --pbkdf-memory 262144 --key-file /dev/shm/old $d /dev/shm/k
cryptsetup token remove --token-id 0 $d; cryptsetup luksKillSlot -q --key-file /dev/shm/k $d $slot; rm -f /dev/shm/old /dev/shm/k
rpm-ostree kargs --append-if-missing=rd.neednet=1 --append-if-missing=ip=dhcp --append-if-missing=console=ttyS0,115200n8
SH
    check $? "kumquat's disk opens with its LUKS password"; }

# ---- the boot systems and the master's side, as kiwi-server sets them up ------------------------------------------------------------------
boot_systems() {
    # (its own apply does this in an update; here the step alone, over the machines' addresses on the lab's network)
    m 'tee /home/core/setup.py >/dev/null' <<'PY'
import sys, types
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import bootrelay, cli, unlock
at = types.SimpleNamespace(fleet="/home/core/fleet/fleet.yaml")
f = cli.load(at)[0]
for n in sys.argv[1:]:
    unlock._initramfs_ssh(f.hosts[n], "core@" + f.hosts[n].cfg["network"]["address"].split("/")[0], {})
f = cli.load(at)[0]                 # (its VPN server passes the ports on: said by the master's own apply otherwise)
bootrelay.setup_master(f.hosts["sorbet"], "core@203.0.113.10", vpn=[p for n, p in bootrelay.participants(f).items() if n != "sorbet"])
PY
    m "sh -c 'for a in ${IP[damson]} ${IP[kumquat]}; do ip netns exec home ssh-keyscan -t ed25519 \$a 2>/dev/null; done >> /home/core/fleet/secrets/known_hosts; chown core: /home/core/setup.py'"
    # (the computer reaches the home's machines by the router for this step only: from the VPN it has no way to them)
    local n; for n in damson kumquat; do
        # (Fedora's mirrors have a bad minute now and then: three tries)
        for _ in 1 2 3; do
            m "ip netns exec home sudo -u core -H env KIWI_SERVER_HOME=/home/core/kiwi-server python3 /home/core/setup.py $n" > "$w/setup-$n.log" 2>&1 && break
            sleep 60; false
        done
        check $? "$n's boot system dials the master (its initramfs made)"
    done
    m 'systemctl is-active -q kiwi-relay-gate.timer kiwi-relay-watch.service'; check $? "the gate and the watch run on the master"
    # (CoreOS writes its new boot system down as it shuts down: a clean restart first, no power cut)
    on kumquat 'systemctl reboot' >/dev/null 2>&1; wait_for 300 listed up kumquat; check $? "kumquat restarted: its boot system dials"
}

again_from_here() { code; m "ip netns exec home sudo -u core -H env KIWI_SERVER_HOME=/home/core/kiwi-server python3 /home/core/setup.py"; }     # (this checkout on a lab that stands)

up() {
    vh "$V net-info $N" >/dev/null 2>&1 && { echo "the lab stands already: down first" >&2; exit 2; }
    data; lab_net; master; damson; kumquat; boot_systems; }

# ---- the trial -----------------------------------------------------------------------------------------------------------------------------
gate() { m "/usr/local/sbin/kiwi-relay-gate $*"; }
listed() { gate list | grep -q "^$*"; }
dials_since() { gate list | awk -v s="$1" -v n="$2" -v a="$3" '$1 == "knock" && $2 == n && $3 == a && $5 > s { found = 1 } END { exit !found }'; }
asks() { ks unlock $F --addresses --porcelain; }
field() { python3 -c 'import json, sys
d = json.load(sys.stdin)
print(eval(sys.argv[1], {"d": d, "a": {(x["machine"], x["address"]): x for x in d["asks"]}}))' "$1"; }
boot_key() {    # NAME: the SSH host key that answers at its boot address, seen from the computer on the VPN
    m "bash -c '. /root/values; for x in \$PORTS; do IFS=: read -r n p b <<<\"\$x\"; [ \$n = $1 ] && ip netns exec ctl ssh-keyscan -T 4 -t ed25519 \$b 2>/dev/null | cut -d\" \" -f2,3; done'"; }
waits() { off "$1"; start "$1"; }       # its power gone and back: it waits at boot
again() {       # NAME...: nothing is allowed for them, and no address of before is known
    local n; for n in "$@"; do gate end "$n" >/dev/null; done; m 'rm -f /run/kiwi-relay.knocks /run/kiwi-relay.more /run/kiwi-relay.since'; }
opened() {      # NAME WHAT: Unlock disk through the tunnel, from the computer on the VPN
    ks unlock $F "$1" --manual --timeout 120 > "$w/unlock-$1.log" 2>&1; check $? "$2: Unlock disk opens $1's disk through the tunnel"
    wait_for 240 runs "$1"; check $? "$2: $1 runs"; }
let() { ks unlock $F "$1" --allow-address "$2" 2>&1 | tee -a "$w/allow.log" | grep -v '^$' | tail -n 1; }
logins() { m "pgrep -c -u kiwi-relay sshd"; }
from() { m "ss -Htn state established sport = :22 src $MASTER dst $1 | wc -l";
}

part1() {
    local t0 x; m "bash /root/address.sh $OLD"; say "1. as every day: the home's gateway is on the VPN, both wait at boot"
    m 'bash /root/fig.sh on'; again damson kumquat
    waits damson; waits kumquat
    for x in damson kumquat; do
        wait_for 240 listed up $x; check $? "$x's tunnel is open"
        boot_key $x > "$w/key-$x"; [ -s "$w/key-$x" ]; check $? "$x's boot system answers through it"
    done
    is "[]" "$(asks | field 'd["asks"]')" "nobody is asked anything"
}

part2() {
    local t0 x; say "2. a power cut: the gateway is gone, the router has another address"
    off damson kumquat; m 'bash /root/fig.sh off'; t0=$SECONDS; m "bash /root/address.sh $NEW"
    start damson; start kumquat
    wait_for 170 listed "knock damson $NEW"; check $? "the master notes damson at the new address ($((SECONDS - t0)) s after the cut)"
    if [ $((SECONDS - t0)) -lt 150 ]; then
        x=$(let damson $NEW); [[ $x == *"on the VPN from another address"* ]]; check $? "nothing is allowed yet, its site was on the VPN a moment ago ($x)"
    fi
    wait_for 240 listed "knock kumquat $NEW"; check $? "and kumquat"
    while [ $((SECONDS - t0)) -lt 200 ]; do sleep 5; done
    asks > "$w/asks.json"
    is "[('damson', '$NEW'), ('kumquat', '$NEW')]" "$(field 'sorted(a)' < "$w/asks.json")" "both are in the question, and nobody else"
    is "(['$OLD'], 'range', [], ['kumquat'], [], False, False)" "$(field 'tuple(a["damson", "'$NEW'"][k] for k in ("was", "near", "site", "beside", "others", "more", "up"))' < "$w/asks.json")" "what is said beside damson's address"
    ks unlock $F --addresses 2>&1 | sed 's/^/    /'
    x=$(ks status $F damson --porcelain 2>/dev/null); is "new-address" "$(python3 -c 'import json, sys; print(json.load(sys.stdin)["hosts"][0]["problems"][0]["key"])' <<<"$x")" "the status says it"
    [[ $x != *"$NEW"* && $x != *"$OLD"* ]]; check $? "and names no address"
    is "" "$(boot_key damson)" "nothing answers through the master before it is allowed"
    say "    $(let damson $NEW)"; t0=$SECONDS
    wait_for 60 listed up damson; check $? "allowed once: damson's tunnel is open ($((SECONDS - t0)) s)"
    ! listed up kumquat; check $? "kumquat's is not: it counts for one machine"
    is "$(cat "$w/key-damson")" "$(boot_key damson)" "damson's own boot system answers"
    opened damson "Debian"
    say "    $(let kumquat $NEW)"; wait_for 60 listed up kumquat; check $? "kumquat's tunnel is open"
    opened kumquat "CoreOS"
}

part3() {
    local t0 x; say "3. a copy of damson's disk at another place: the wrong address first, the right one after"
    runs damson || { waits damson; sleep 30; type_at damson "$w/fleet/secrets/luks/damson.key"; wait_for 60 runs damson; }
    on damson 'cat /etc/kiwi-server/boot-relay/key' | m 'sh -c "umask 077; cat > /root/t/key.db; rm -f /root/t/key; dropbearconvert dropbear openssh /root/t/key.db /root/t/key 2>/dev/null"'
    m 'cat > /root/t/thief.sh' <<SH
. /root/values
python3 -c 'import socket
s = socket.create_server(("127.0.0.1", 2222))
while True:
    c, _ = s.accept(); open("/root/t/came", "a").write("x\n"); c.sendall(b"SSH-2.0-other\r\n"); c.close()' &
p=\$(for x in \$PORTS; do case \$x in damson:*) x=\${x#*:}; echo \${x%%:*} ;; esac; done)
while :; do
    ssh -i /root/t/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/t/known -o ExitOnForwardFailure=yes \
        -o ServerAliveInterval=15 -N -R \$LISTEN:\$p:127.0.0.1:2222 kiwi-relay@$MASTER
    sleep 5
done
SH
    m 'bash /root/fig.sh off'; m "bash /root/address.sh $NEW"; again damson kumquat; waits damson
    m 'systemctl reset-failed thief 2>/dev/null; rm -f /root/t/came; touch /root/t/came; systemd-run -q --collect --unit thief ip netns exec thief bash /root/t/thief.sh'
    wait_for 240 listed "knock damson $NEW"; wait_for 60 listed "knock damson $THIEF"
    asks > "$w/asks.json"
    is "['$THIEF'] ['$NEW']" "$(field 'str(a["damson", "'$NEW'"]["others"]) + " " + str(a["damson", "'$THIEF'"]["others"])' < "$w/asks.json")" "both addresses are named, each with the other"
    ks unlock $F damson --addresses 2>&1 | grep -q 'may have been copied'; check $? "the command line says that the disk may have been copied"
    is "new-addresses" "$(ks status $F damson --porcelain 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)["hosts"][0]["problems"][0]["key"])')" "and the status"
    say "    $(let damson $THIEF)"
    wait_for 60 listed up damson; check $? "the wrong one allowed: its tunnel is open"
    [ "$(boot_key damson)" != "$(cat "$w/key-damson")" ]; check $? "and it is not damson that answers"
    is "new-addresses" "$(ks status $F damson --porcelain 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)["hosts"][0]["problems"][0]["key"])')" "the status warns while that tunnel is open"
    say "    $(let damson $NEW)"; t0=$SECONDS
    is 0 "$(from $THIEF)" "the right one allowed: no connection of the wrong one is left when the command is done"
    x=$(m 'wc -l < /root/t/came')
    wait_for 60 listed up damson; is "$(cat "$w/key-damson")" "$(boot_key damson)" "damson itself answers now ($((SECONDS - t0)) s)"
    opened damson "beside the copy"
    is "$x" "$(m 'wc -l < /root/t/came')" "nothing went to the wrong one since"
}

part4() {
    local t0 x; say "4. logins that may open nothing, 40 at a time for 30 s, with the copied key"
    m 'systemctl stop thief'; again damson
    m 'cat > /root/t/flood.sh' <<SH
for i in \$(seq 40); do ( end=\$((SECONDS + 30)); while [ \$SECONDS -lt \$end ]; do timeout 30 ssh -i /root/t/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile=/root/t/known -N kiwi-relay@$MASTER; done ) >/dev/null 2>&1 & done; wait
SH
    waits damson; wait_for 240 listed "knock damson $NEW"; let damson $NEW >/dev/null; wait_for 60 listed up damson
    m 'cat > /root/t/count.sh' <<'SH'
# 30 seconds of it, from the thief's place: the most logins open at a time, what sshd takes with them (MB), logins taken
since=$(date +%s); most=0 mb=0
ip netns exec thief bash /root/t/flood.sh &
while kill -0 $! 2>/dev/null; do
    n=$(pgrep -c -u kiwi-relay sshd); [ $n -le $most ] || most=$n
    k=$(ps -C sshd-session -o rss= | awk '{s += $1} END {print int(s / 1024)}'); [ $k -le $mb ] || mb=$k
    sleep 0.3
done
echo $most $mb $(journalctl -q -t sshd-session --since @$since | grep -c "Accepted publickey for kiwi-relay")
SH
    flood() { m 'bash /root/t/count.sh'; }
    x=$(flood); say "    with the watch: at most ${x%% *} logins open, $(cut_field "$x" 2) MB of sshd, $(cut_field "$x" 3) logins taken"
    [ "${x%% *}" -le 10 ]; check $? "they do not pile up"
    m 'systemctl is-active -q kiwi-relay-watch'; check $? "the watch still runs"
    listed up damson; check $? "damson's own tunnel stayed open"
    m 'systemctl stop kiwi-relay-watch'; x=$(flood); say "    without it: at most ${x%% *} open, $(cut_field "$x" 2) MB, $(cut_field "$x" 3) taken"
    sleep 45; is 1 "$(logins)" "without it the gate ends them (damson's tunnel is left)"
    m 'systemctl start kiwi-relay-watch'
}

part5() {
    local t0 x; say "5. its time ends (30 minutes, 90 s here), with the tunnel open"
    m "sh -c 'cp -a /usr/local/sbin/kiwi-relay-gate /root/t/gate; sed -i s/1740/90/g /usr/local/sbin/kiwi-relay-gate'"
    again damson; wait_for 90 listed "knock damson $NEW"; let damson $NEW >/dev/null; t0=$SECONDS
    wait_for 60 listed up damson; check $? "allowed, its tunnel is open"
    sleep 20; while [ "$(from $NEW)" != 0 ] && [ $((SECONDS - t0)) -lt 300 ]; do sleep 1; done
    x=$((SECONDS - t0)); [ $x -ge 85 ] && [ $x -le 125 ]; check $? "the open tunnel is cut after $x s"
    x=$(m 'date +%s'); wait_for 60 dials_since "$x" damson $NEW; check $? "and damson is a question again"
    ! listed up damson; check $? "with no tunnel"
    m 'cp -a /root/t/gate /usr/local/sbin/kiwi-relay-gate'
}

part6() {
    local t0 x; say "6. the master restarts while an address is allowed"
    let damson $NEW >/dev/null; wait_for 60 listed up damson; check $? "allowed, its tunnel is open"
    m "grep -c expiry-time /etc/ssh/kiwi-relay/authorized_keys" | grep -qx 1; check $? "its line is on the master's disk"
    x=$(m 'cat /proc/sys/kernel/random/boot_id'); m 'systemctl reboot' >/dev/null 2>&1
    wait_for 240 eval '[ -n "$(m "cat /proc/sys/kernel/random/boot_id")" ] && [ "$(m "cat /proc/sys/kernel/random/boot_id")" != "'"$x"'" ]'; check $? "the master is back"
    wait_for 60 eval '! m "grep -q expiry-time /etc/ssh/kiwi-relay/authorized_keys"'; check $? "the line is gone"
    m 'systemctl is-active -q kiwi-relay-gate.timer kiwi-relay-watch.service'; check $? "the gate and the watch run by themselves"
    wait_for 90 listed "knock damson $NEW"; check $? "damson is a question again"
    ! listed up damson; check $? "with no tunnel"
    let damson $NEW >/dev/null; wait_for 60 listed up damson; check $? "allowed again: its tunnel is open"
    opened damson "after the restart"
}

trial() { [ $# -gt 0 ] || set -- 1 2 3 4 5 6; m 'mkdir -p /root/t'; local n; for n in "$@"; do "part$n"; done; }
cut_field() { cut -d' ' -f"$2" <<<"$1"; }

case ${1:-} in
up) up ;;
trial) shift; trial "$@" ;;
down) down ;;
on) shift; on "$@"; exit $? ;;
part) shift; "$@" ;;
all) up; trial; down ;;
*) echo "all, up, trial, down, or on NAME COMMAND" >&2; exit 2 ;;
esac
say "$([ "$fails" = 0 ] && echo "all passed" || echo "$fails failed")"
exit "$fails"
}
