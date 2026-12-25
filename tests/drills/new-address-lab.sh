#!/usr/bin/env bash
# The unlock from away after a power cut that gave the home a new public address (docs/design/unlock-kit.md, *Allow once*),
# with real boot systems: a Debian machine (dropbear in its initramfs) and a CoreOS one (dracut-sshd), both with an encrypted
# root, wait at boot behind a home router and dial a master. The router gets another address; `kiwi-server unlock --addresses`
# names them, `--allow-address` lets one in, `kiwi-server unlock` opens the disk through the tunnel, from a computer on the VPN.
#
#   tests/drills/new-address-lab.sh all                 everything from nothing, then removed (about an hour)
#   tests/drills/new-address-lab.sh up|trial [N...]|second|down    one step; `trial` again, or parts of it, on a lab that stands
#   tests/drills/new-address-lab.sh on NAME COMMAND     a command as root on a VM of it (master, damson, kumquat)
#
# Three VMs on VMHOST (default sh3) on a NAT network of their own (addr-lab, 10.81.0.0/24), files in /mnt/nvme_2tb/share/virt/addr-lab;
# LEFT_MB (default 6000) of memory have to be free there before each start. The network's data and the keys of this run lie in
# WORKDIR (default ~/kiwi-vm/new-address). VMHOST=here: driven on the VMs' host itself, without the computer it was started from; the
# network's data needs PyYAML and is made elsewhere then (`part data`), WORKDIR copied there. Images: Debian 13's cloud image and Fedora CoreOS stable, as lab-vm.sh has them.
# Parts 1 to 6 have one master. `second` puts its standby master in kumquat's place (never more than three VMs), for 7 to 9: a whole
# copy of damson's disk that dials all the time, other nodes on the VPN, the control node.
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
OLD=198.51.100.7 NEW=198.51.33.20 THIEF=192.0.2.66 MASTER=203.0.113.10 STANDBY=203.0.113.20
declare -A IP=([master]=10.81.0.10 [standby]=10.81.0.11 [damson]=10.81.0.21 [kumquat]=10.81.0.22)
declare -A MAC=([master]=52:54:00:81:00:10 [standby]=52:54:00:81:00:11 [damson]=52:54:00:81:00:21 [kumquat]=52:54:00:81:00:22)
fails=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; else say "FAIL $2"; fails=$((fails + 1)); fi; }
is() { if [ "$1" = "$2" ]; then say "PASS $3"; else say "FAIL $3: $2, not $1"; fails=$((fails + 1)); fi; }
jump=(-o ProxyJump="$VMHOST")
vh() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
if [ "$VMHOST" = here ]; then jump=(); vh() { bash -c "$*"; }; fi       # (the VMs' host drives it itself)
on() {  # NAME COMMAND: as root there (stdin goes along)
    local n=$1; shift
    ssh -o BatchMode=yes -o ConnectTimeout=8 "${jump[@]}" -o IdentitiesOnly=yes -o IdentityAgent=none -i "$w/fleet/secrets/admin_ed25519" \
        -o UserKnownHostsFile="$w/known" -o StrictHostKeyChecking=accept-new -o HostKeyAlias="$n" -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        -o LogLevel=ERROR "core@${IP[$n]}" "sudo bash -c $(printf %q "$*")"; }
m() { on master "$@"; }
ks() {          # the computer on the VPN; once there is a control node it belongs to that one
    if [ -e "$w/control" ]; then kc "$@"; else m "ip netns exec ctl sudo -u core -H /home/core/kiwi-server/bin/kiwi-server $*"; fi; }
F=/home/core/fleet/fleet.yaml
fig() { m "bash /root/peer.sh fig home $1"; }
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
    vh "cd $D; rm -f $1.type; : > $1.console; mkfifo -m 600 $1.type; nohup python3 -c 'import os, select, socket, sys, time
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
    vh "for n in master standby damson kumquat; do $V destroy $N-\$n; $V undefine $N-\$n --nvram --tpm; done; $V net-destroy $N; $V net-undefine $N; rm -rf $D" >/dev/null 2>&1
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
           {"name": "fig", "preset": "minimal", "address": "10.81.0.23", "target": "debian"},
           {"name": "mango", "preset": "minimal", "address": "10.81.0.24", "target": "debian"},
           {"name": "nashi", "preset": "minimal", "address": "10.81.0.25", "target": "debian"}]}
JSON
    # (in a place with no network: its masters are not there yet, and nothing here is to be asked)
    unshare -rn "$top/bin/kiwi-server" init fleet/fleet.yaml --answers answers.json --no-store > init.log 2>&1 </dev/null || { say "FAIL init"; exit 1; }
    unshare -rn "$top/bin/kiwi-server" add fleet/fleet.yaml standby sorbet-b --address $STANDBY >> init.log 2>&1 </dev/null || { say "FAIL the standby master"; exit 1; }
    local n; for n in damson kumquat fig mango nashi; do unshare -rn "$top/bin/kiwi-server" device add fleet/fleet.yaml $n >> init.log 2>&1 </dev/null; done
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
    if name == "mango":                     # a rented node; its site was never set, so it says home, as nashi's, which stands elsewhere
        h["vps"] = {"provider": "netcup"}
    if name in ("mango", "nashi"):
        h["debian"] = {"encrypt": False}
open(sys.argv[1], "w").write(yaml.safe_dump(d, sort_keys=False))
PY
    say "a network of a master and its standby, damson, kumquat, fig, mango and nashi"; }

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
from kiwiserver import bootallow, bootrelay as b, config
f = config.Fleet.load("/home/core/fleet/fleet.yaml")
m = f.hosts["sorbet"]
ports = {n: p for n, p in b.participants(f).items() if n != "sorbet"}
s = open("/home/core/fleet/secrets/wg-easy/sorbet.conf").read()
open("/root/server.conf", "w").write("\n".join(ln for ln in s.splitlines() if not re.match(r"(Address|PostUp|PostDown|DNS) ", ln)) + "\n")
vpn = ".".join(m.role_settings_raw["mesh_subnet"].split(".")[:2])        # (init makes a range of its own for every network)
def peer(name):
    c = open("/home/core/fleet/secrets/%s.home.conf" % name).read()
    open("/root/%s.conf" % name, "w").write(re.sub(r"(?m)^(Address|DNS|MTU) .*\n", "", c).replace("0.0.0.0/0, ::/0", vpn + ".0.0/16"))
    return re.search(r"(?m)^Address = ([0-9.]+)", c).group(1)
print("LISTEN=%s FIG=%s MANGO=%s NASHI=%s VPN=%s" % (b.listen_address(m), peer("fig"), peer("mango"), peer("nashi"), vpn))
print("ALLOW=%s" % bootallow.address(f))
print("PORTS='%s'" % " ".join(["%s:%d:%s" % (n, p, b.boot_address(f.hosts[n])) for n, p in ports.items()] + ["allow:%d:%s" % (b.ALLOW_PORT, bootallow.address(f))]))
PY
    m 'sh -c "umask 077; python3 /root/values.py > /root/values"' || { say "FAIL the values"; exit 1; }
    say "    $(m 'cat /root/values' | tr '\n' ' ')"
    m 'sh -c "umask 077; wg genkey > /root/ctl.key; wg pubkey < /root/ctl.key > /root/ctl.pub"'
    m 'tee /root/vpn.sh >/dev/null' <<'SH'
#!/bin/bash
# ADDRESS: a master's VPN server
set -e
. /root/values
# the VPN server's container: its address on the stack network, WireGuard, the rule for the tunnels (modules/vpn-server/start.sh.j2)
ip netns add vpn; ip -n vpn link set lo up; ip link add stack0 type veth peer name eth0 netns vpn
ip addr add $LISTEN/24 dev stack0; ip link set stack0 up
cip=${LISTEN%.*}.2; ip -n vpn addr add $cip/24 dev eth0; ip -n vpn link set eth0 up; ip -n vpn route add default via $LISTEN
ip -n vpn link add wg0 type wireguard; ip netns exec vpn wg setconf wg0 /root/server.conf
ip netns exec vpn wg set wg0 peer $(cat /root/ctl.pub) allowed-ips $VPN.0.200/32
ip -n vpn addr add $VPN.0.1/16 dev wg0; ip -n vpn link set wg0 up; ip netns exec vpn sysctl -qw net.ipv4.ip_forward=1
for x in $PORTS; do IFS=: read -r _n port boot <<<"$x"; ip netns exec vpn iptables -t nat -A PREROUTING -p tcp -d $boot -j DNAT --to-destination $LISTEN:$port; done
ip netns exec vpn iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
nft "table ip lab { chain pre { type nat hook prerouting priority -100; ip daddr $1 udp dport 51820 dnat to $cip; }; }"
printf '#!/bin/sh\ncase $1 in inspect) echo %s ;; exec) shift 2; exec ip netns exec vpn "$@" ;; esac\n' $cip > /usr/local/bin/podman; chmod 755 /usr/local/bin/podman
SH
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
place home \$(cat /root/home-address 2>/dev/null || echo $OLD); place thief $THIEF; place ctl 192.0.2.50; place mango 192.0.2.80; place nashi 198.51.77.5
# the home's router: its LAN side on the VMs' network
ip link add lan0 link \$eth type macvlan mode bridge; ip link set lan0 netns home
ip -n home addr add 10.81.0.254/24 dev lan0; ip -n home link set lan0 up; ip -n home route add default via 10.81.0.1
ip netns exec home sysctl -qw net.ipv4.ip_forward=1
ip netns exec home nft 'table ip nat { chain post { type nat hook postrouting priority 100; ip saddr 10.81.0.0/24 oifname "wan0" masquerade; ip saddr 10.81.0.0/24 ip daddr != 10.81.0.0/24 masquerade; }; }'
bash /root/vpn.sh $MASTER
# the computer on the VPN
ip -n ctl link add wg0 type wireguard
ip netns exec ctl wg set wg0 private-key /root/ctl.key peer \$(sed -n 's/^PrivateKey = //p' /root/server.conf | wg pubkey) endpoint $MASTER:51820 allowed-ips \$VPN.0.0/16 persistent-keepalive 25
ip -n ctl addr add \$VPN.0.200/32 dev wg0; ip -n ctl link set wg0 up; ip -n ctl route add \$VPN.0.0/16 dev wg0
SH
    m 'tee /root/peer.sh >/dev/null' <<'SH'
#!/bin/bash
# NAME PLACE on|off: a node there on the VPN, or gone (fig: the home's gateway, in the router's place)
. /root/values
v=${1^^}; a=${!v}
ip -n $2 link del $1-wg 2>/dev/null
[ "$3" = on ] || exit 0
ip -n $2 link add $1-wg type wireguard; ip netns exec $2 wg setconf $1-wg /root/$1.conf; ip -n $2 addr add $a/32 dev $1-wg; ip -n $2 link set $1-wg up
ip -n $2 route add $VPN.0.1 dev $1-wg; for _ in 1 2 3; do ip netns exec $2 ping -c2 -W5 -I $a $VPN.0.1 >/dev/null && exit 0; done; exit 1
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
    fig on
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

setup() { m "ip netns exec home sudo -u core -H env KIWI_SERVER_HOME=/home/core/kiwi-server python3 /home/core/setup.py $*"; }  # MACHINE... @MASTER...

# ---- the boot systems and the master's side, as kiwi-server sets them up ------------------------------------------------------------------
boot_systems() {
    # (its own apply does this in an update; here the step alone, over the machines' addresses on the lab's network)
    m 'tee /home/core/setup.py >/dev/null' <<'PY'
import sys, types
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import bootrelay, cli, unlock
at = types.SimpleNamespace(fleet="/home/core/fleet/fleet.yaml")
f = cli.load(at)[0]
for n in [x for x in sys.argv[1:] if not x.startswith("@")]:
    unlock._initramfs_ssh(f.hosts[n], "core@" + f.hosts[n].cfg["network"]["address"].split("/")[0], {})
f = cli.load(at)[0]                 # (its VPN server passes the ports on: said by the master's own apply otherwise)
for m in [x[1:] for x in sys.argv[1:] if x.startswith("@")]:
    bootrelay.setup_master(f.hosts[m], "core@" + {"sorbet": "203.0.113.10", "sorbet-b": "203.0.113.20"}[m],
                           vpn=[p for n, p in bootrelay.participants(f).items() if n not in ("sorbet", "sorbet-b")])
PY
    m "sh -c 'for a in ${IP[damson]} ${IP[kumquat]}; do ip netns exec home ssh-keyscan -t ed25519 \$a 2>/dev/null; done >> /home/core/fleet/secrets/known_hosts; chown core: /home/core/setup.py'"
    # (the computer reaches the home's machines by the router for this step only: from the VPN it has no way to them)
    local n; for n in damson kumquat; do
        # (Fedora's mirrors have a bad minute now and then: three tries)
        for _ in 1 2 3; do
            setup $n @sorbet > "$w/setup-$n.log" 2>&1 && break
            sleep 60; false
        done
        check $? "$n's boot system dials the master (its initramfs made)"
    done
    m 'systemctl is-active -q kiwi-relay-gate.timer kiwi-relay-watch.service'; check $? "the gate and the watch run on the master"
    # (CoreOS writes its new boot system down as it shuts down: a clean restart first, no power cut)
    on kumquat 'systemctl reboot' >/dev/null 2>&1; wait_for 300 listed up kumquat; check $? "kumquat restarted: its boot system dials"
}

again_from_here() { code; setup @sorbet; }     # (this checkout on a lab that stands)

up() {
    vh "$V net-info $N" >/dev/null 2>&1 && { echo "the lab stands already: down first" >&2; exit 2; }
    [ -s "$w/fleet/fleet.yaml" ] || data
    lab_net; master; damson; kumquat; boot_systems; }

# ---- the trial -----------------------------------------------------------------------------------------------------------------------------
gate() { m "/usr/local/sbin/kiwi-relay-gate $*"; }
masters() { echo master; [ ! -e "$w/second" ] || echo standby; }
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
    local n x; for x in $(masters); do
        for n in "$@"; do on "$x" "/usr/local/sbin/kiwi-relay-gate end $n" >/dev/null; done; on "$x" 'rm -f /run/kiwi-relay.knocks /run/kiwi-relay.more; date +%s > /run/kiwi-relay.since'; done; }
opened() {      # NAME WHAT: Unlock disk through the tunnel, from the computer on the VPN
    ks unlock $F "$1" --manual --timeout 120 > "$w/unlock-$1.log" 2>&1; check $? "$2: Unlock disk opens $1's disk through the tunnel"
    wait_for 240 runs "$1"; check $? "$2: $1 runs"; }
let() { ks unlock $F "$1" --allow-address "$2" 2>&1 | tee -a "$w/allow.log" | grep -v '^$' | tail -n 1; }
logins() { m "pgrep -c -u kiwi-relay sshd"; }
port_of() { m "bash -c '. /root/values; for x in \$PORTS; do case \$x in $1:*) x=\${x#*:}; echo \${x%%:*} ;; esac; done'"; }
boot_address() { m "bash -c '. /root/values; for x in \$PORTS; do case \$x in $1:*) echo \${x##*:} ;; esac; done'"; }
holder() { m "ss -Hltnp sport = :$(port_of "$1")" | grep -o 'pid=[0-9]*'; }       # NAME: the process of sshd's that holds its port
brings_tang() {     # NAME: Unlock disk as it is while a Tang server is forwarded: it stays in the boot system until the disk opens. What
                    # it says goes into brings-NAME.log. (No Tang server here: the disk opens with its LUKS password meanwhile)
    m 'tee /home/core/brings.py >/dev/null' <<'PY'
import sys, types
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import cli, unlock
f = cli.load(types.SimpleNamespace(fleet="/home/core/fleet/fleet.yaml"))[0]
real = unlock._initramfs_ssh_argv
def argv(host, address, options, command, via=None):
    i = options.index("-R")
    return real(host, address, options[:i] + options[i + 2:], command, via)
unlock._forward, unlock._initramfs_ssh_argv, unlock.TANG_TAKES = lambda *a: ("fig", ""), argv, 600
unlock.open_disk(f.hosts[sys.argv[1]], {}, timeout=600)
PY
    m "ip netns exec ctl sudo -u core -H env KIWI_SERVER_HOME=/home/core/kiwi-server python3 -u /home/core/brings.py $1" > "$w/brings-$1.log" 2>&1 & }
says() { grep -c "$2" "$w/brings-$1.log"; }
lost_after_given() {    # NAME: Unlock disk with a wrong LUKS password, whose connection is lost as soon as the boot system has it: how often it
                        # was sent, and what is said in the end
    m 'tee /home/core/lost.py >/dev/null' <<'PY'
import subprocess, sys, types
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import cli, luks, unlock, util
f, sent = cli.load(types.SimpleNamespace(fleet="/home/core/fleet/fleet.yaml"))[0], []
def runner(argv, input=None, **kw):
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p.stdin.write(input); p.stdin.close()
    said = p.stdout.readline()
    sent.append(said.decode().strip())
    p.kill(); p.wait()
    return types.SimpleNamespace(returncode=255, stdout=said, stderr=b"")
luks.current_key = lambda h: "not the password"
try: unlock.type_key(f.hosts[sys.argv[1]], timeout=100, runner=runner)
except util.KiwiError as e: print("%d %s: %s" % (sent.count(unlock.GIVEN), type(e).__name__, e))
PY
    m "ip netns exec ctl sudo -u core -H env KIWI_SERVER_HOME=/home/core/kiwi-server python3 /home/core/lost.py $1" 2>/dev/null | tail -1; }
from() { m "ss -Htn state established sport = :22 src $MASTER dst $1 | wc -l";
}

part1() {
    local t0 x; m "bash /root/address.sh $OLD"; say "1. as every day: the home's gateway is on the VPN, both wait at boot"
    fig on; again damson kumquat
    waits damson; waits kumquat
    for x in damson kumquat; do
        wait_for 240 listed up $x; check $? "$x's tunnel is open"
        boot_key $x > "$w/key-$x"; [ -s "$w/key-$x" ]; check $? "$x's boot system answers through it"
    done
    is "[]" "$(asks | field 'd["asks"]')" "nobody is asked anything"
}

part2() {
    local t0 x; say "2. a power cut: the gateway is gone, the router has another address"
    off damson kumquat; fig off; t0=$SECONDS; m "bash /root/address.sh $NEW"
    start damson; start kumquat
    wait_for 170 listed "knock damson $NEW"; check $? "the master notes damson at the new address ($((SECONDS - t0)) s after the cut)"
    if [ $((SECONDS - t0)) -lt 150 ]; then
        x=$(let damson $NEW); [[ $x == *"fig was on the VPN from another address a moment ago: allow it from "* ]]; check $? "nothing is allowed yet, and it says from when on ($x)"
    fi
    wait_for 240 listed "knock kumquat $NEW"; check $? "and kumquat"
    while [ $((SECONDS - t0)) -lt 200 ]; do sleep 5; done
    asks > "$w/asks.json"
    is "[('damson', '$NEW'), ('kumquat', '$NEW')]" "$(field 'sorted(a)' < "$w/asks.json")" "both are in the question, and nobody else"
    is "(['$OLD'], 'range', [], ['kumquat'], [], 0, False, False)" "$(field 'tuple(a["damson", "'$NEW'"][k] for k in ("was", "near", "site", "beside", "others", "more", "copied", "changes"))' < "$w/asks.json")" "what is said beside damson's address"
    ks unlock $F --addresses 2>&1 | sed 's/^/    /'
    x=$(ks status $F damson --porcelain 2>/dev/null); is "new-address" "$(python3 -c 'import json, sys; print(json.load(sys.stdin)["hosts"][0]["problems"][0]["key"])' <<<"$x")" "the status says it"
    [[ $x != *"$NEW"* && $x != *"$OLD"* ]]; check $? "and names no address"
    is "" "$(boot_key damson)" "nothing answers through the master before it is allowed"
    say "    $(let damson $NEW)"; t0=$SECONDS
    wait_for 60 listed up damson; check $? "allowed once: damson's tunnel is open ($((SECONDS - t0)) s)"
    ! listed up kumquat; check $? "kumquat's is not: it counts for one machine"
    is "$(cat "$w/key-damson")" "$(boot_key damson)" "damson's own boot system answers"
    say "    $(let kumquat $NEW)"; wait_for 60 listed up kumquat; check $? "kumquat's tunnel is open"
    # the first one is unlocked, and its address ends while a disk is being opened through the other one's tunnel
    brings_tang kumquat; sleep 12; x=$(holder kumquat); brings_tang damson; sleep 12
    opened damson "Debian"; gate end damson >/dev/null
    is "$x" "$(holder kumquat)" "damson's address ended: kumquat keeps the connection it had ($x)"
    is 0 "$(says kumquat .connection.ended)" "and what goes through it is not disturbed"
    wait_for 90 says damson 'damson: the disk is open'; check $? "damson's disk is said to be open once its boot system stays away"
    # and when the tunnel itself is cut, that is no open disk
    gate cut; wait_for 60 says kumquat 'its disk may be locked still: its boot system answers still'; check $? "kumquat's tunnel is cut: it says so"
    is 0 "$(says kumquat 'the disk is open')" "and not that its disk is open"
    wait_for 60 listed up kumquat; sleep 12
    # the way to it is gone, and it still waits in its tunnel
    x=$(boot_address kumquat); m "ip -n ctl route add blackhole $x"; sleep 80
    is 0 "$(says kumquat 'the disk is open')" "no way to its boot name for 80 s: not said to be open"
    m "ip -n ctl route del blackhole $x"; sleep 15
    x=$(lost_after_given kumquat); [[ $x == "1 NotKnown: "*"has the LUKS password"*"answers still"* ]]; check $? "the connection lost after the password: sent once ($x)"
    opened kumquat "CoreOS, with the right one after it"
    wait_for 90 says kumquat 'the disk is open'; check $? "then it is said to be open"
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
    fig off; m "bash /root/address.sh $NEW"; again damson kumquat; waits damson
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
# 30 seconds of it, from the thief's place: the most logins open at a time, what sshd takes with them (MB), logins taken, and for how
# long (ms) there were more than ten without a pause
since=$(date +%s); most=0 mb=0 long=0 from=
ip netns exec thief bash /root/t/flood.sh &
while kill -0 $! 2>/dev/null; do
    n=$(pgrep -c -u kiwi-relay sshd); [ $n -le $most ] || most=$n
    now=$(date +%s%3N); if [ $n -gt 10 ]; then from=${from:-$now}; [ $((now - from)) -le $long ] || long=$((now - from)); else from=; fi
    k=$(ps -C sshd-session -o rss= | awk '{s += $1} END {print int(s / 1024)}'); [ $k -le $mb ] || mb=$k
    sleep 0.1
done
echo $most $mb $(journalctl -q -t sshd-session --since @$since | grep -c "Accepted publickey for kiwi-relay") $long
SH
    flood() { m 'bash /root/t/count.sh'; }
    x=$(flood); say "    with the watch: at most ${x%% *} logins open, $(cut_field "$x" 2) MB of sshd, $(cut_field "$x" 3) logins taken, more than ten for $(cut_field "$x" 4) ms"
    # (3 to 5 as a rule. On a busy VM the watch is late for a moment, and they were 41 for less than a second, 25 Dec 2026)
    [ "$(cut_field "$x" 3)" -gt 100 ] && [ "$(cut_field "$x" 4)" -lt 3000 ]; check $? "they do not pile up"
    m 'systemctl is-active -q kiwi-relay-watch'; check $? "the watch still runs"
    listed up damson; check $? "damson's own tunnel stayed open"
    m 'systemctl stop kiwi-relay-watch'; x=$(flood); say "    without it: at most ${x%% *} open, $(cut_field "$x" 2) MB, $(cut_field "$x" 3) taken, more than ten for $(cut_field "$x" 4) ms"
    [ "$(cut_field "$x" 4)" -gt 10000 ]; check $? "and without it they do"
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

# ---- the standby master, in kumquat's place ------------------------------------------------------------------------------------------------
second() {
    local x n; [ ! -e "$w/second" ] || return 0
    off kumquat; vh "$V undefine $N-kumquat --nvram --tpm >/dev/null; rm -f $D/kumquat.qcow2 $D/kumquat.type $D/kumquat.console"
    debian_seed standby "nftables, iptables, wireguard-tools, conntrack, openssl"
    vm standby 1024 --disk path=$D/standby.qcow2,bus=virtio --disk path=$D/seed-standby.iso,device=cdrom
    wait_for 240 on standby true || { say "FAIL the standby master does not answer"; exit 1; }
    on standby 'cloud-init status --wait >/dev/null'
    # its place on the Internet: a tunnel to the bridge the first one carries (packets of full size: what is around them is split)
    m "sh -c 'ip link del inet-b 2>/dev/null; ip link add inet-b mtu 1500 type vxlan id 81 remote ${IP[standby]} dstport 4789 && ip link set inet-b master inet up'"
    for x in values server.conf ctl.pub vpn.sh; do m "cat /root/$x" | on standby "sh -c 'umask 077; cat > /root/$x'"; done
    on standby 'tee /root/net.sh >/dev/null' <<SH
#!/bin/bash
set -e
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link add inet mtu 1500 type vxlan id 81 remote ${IP[master]} dstport 4789
ip addr add $STANDBY/24 dev inet; ip link set inet up
for r in 198.51.0.0/16 192.0.2.0/24; do ip route add \$r dev inet; done
bash /root/vpn.sh $STANDBY
SH
    m 'cat /etc/systemd/system/lab-net.service' | on standby 'tee /etc/systemd/system/lab-net.service >/dev/null'
    on standby 'systemctl enable --now -q lab-net.service' || { say "FAIL the standby's Internet"; on standby 'journalctl -u lab-net -n 20 --no-pager'; exit 1; }
    m "sh -c 'ip netns exec ctl ssh-keyscan -t ed25519 $STANDBY 2>/dev/null >> /home/core/fleet/secrets/known_hosts'"
    runs damson || { waits damson; type_when_asked damson; wait_for 180 runs damson; }
    runs damson; check $? "damson runs"
    code; touch "$w/second"
    setup damson @sorbet @sorbet-b > "$w/setup-second.log" 2>&1; check $? "a standby master beside the first, damson's boot system dials both"
    on standby 'systemctl is-active -q kiwi-relay-gate.timer kiwi-relay-watch.service'; check $? "the gate and the watch run on it"
    copy_of_damson; }

type_when_asked() { wait_for 90 vh "tail -c 4000 $D/$1.console | grep -aq 'unlock disk'"; sleep 2; type_at "$1" "$w/fleet/secrets/luks/$1.key"; }

copy_of_damson() {      # damson's disk copied, its part that is not encrypted: the tunnel's key, the boot system's host key and who may log in
    m 'mkdir -p /root/t'
    on damson 'cat /etc/kiwi-server/boot-relay/key' | m 'sh -c "umask 077; cat > /root/t/key.db"'
    on damson 'cat /etc/dropbear/initramfs/dropbear_ed25519_host_key' | m 'sh -c "umask 077; cat > /root/t/host.db"'
    on damson 'cat /etc/dropbear/initramfs/authorized_keys' | m 'sh -c "umask 077; grep -o \"ssh-ed25519 [^ ]*\" > /root/t/let"'
    m 'sh -c "umask 077; cd /root/t; rm -f key host; for x in key host; do dropbearconvert dropbear openssh \$x.db \$x 2>/dev/null; done; : > got"'
    # its boot system answers as damson's would, and keeps what is typed
    m 'tee /root/t/sshd.conf >/dev/null' <<'C'
ListenAddress 127.0.0.1:2222
HostKey /root/t/host
AuthorizedKeysFile /root/t/let
PasswordAuthentication no
UsePAM no
StrictModes no
PermitRootLogin yes
PidFile none
ForceCommand cat >> /root/t/got
C
    m 'tee /root/t/dial.sh >/dev/null' <<SH
# MASTER CLIENTS: that many of them dial it all the time, with no pause
. /root/values
p=\$(for x in \$PORTS; do case \$x in damson:*) x=\${x#*:}; echo \${x%%:*} ;; esac; done)
for i in \$(seq \$2); do ( while :; do ssh -i /root/t/key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/t/known.\$1 \
    -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -N -R \$LISTEN:\$p:127.0.0.1:2222 kiwi-relay@\$1 >/dev/null 2>&1; done ) & done; wait
SH
    # who holds the unlock tunnels' ports, seen without the gate: for some seconds, each address once
    local x; for x in $(masters); do on "$x" 'tee /root/holders.py >/dev/null' <<'PY'
import re, subprocess, sys, time
def ss(*a): return subprocess.run(["ss", "-Htnp"] + list(a), capture_output=True, text=True).stdout.splitlines()
end, seen = time.time() + float(sys.argv[1]), set()
while True:
    pids = {p for ln in ss("-l") if re.search(r":6[123]\d{3} ", ln) for p in re.findall(r"pid=(\d+)", ln)}
    for ln in ss("state", "established", "sport = :22"):
        if pids & set(re.findall(r"pid=(\d+)", ln)):
            seen.add(ln.split()[3].rsplit(":", 1)[0].strip("[]").replace("::ffff:", ""))
    if time.time() > end: break
    time.sleep(0.05)
print(" ".join(sorted(seen)))
PY
    done; }
holders() { on "$1" "python3 /root/holders.py $2"; }
held_by() { holders "$1" 0 | grep -qw "$2"; }
copy() {        # on|off: the copy at the thief's place, dialing both masters
    m 'systemctl stop copy dial-a dial-b 2>/dev/null; systemctl reset-failed copy dial-a dial-b 2>/dev/null; true'; [ "$1" = on ] || return 0
    m "sh -c 'systemd-run -q --collect --unit copy ip netns exec thief /usr/sbin/sshd -D -f /root/t/sshd.conf
        systemd-run -q --collect --unit dial-a ip netns exec thief bash /root/t/dial.sh $MASTER 8; systemd-run -q --collect --unit dial-b ip netns exec thief bash /root/t/dial.sh $STANDBY 4'"; }
got() { m 'wc -c < /root/t/got'; }
tunnel() { ks unlock $F damson --tunnel --porcelain "$@" | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["safe"], d["why"])'; }

part7() {
    local i x bad=0 held=0; say "7. two masters, and a whole copy of damson's disk that dials both all the time, 12 clients without a pause"
    fig off; m "bash /root/address.sh $NEW"; again damson; waits damson; copy on
    wait_for 240 listed "knock damson $NEW"; check $? "damson at its new address is named beside it"
    for i in $(seq "${ROUNDS:-12}"); do
        let damson $THIEF > "$w/let"; wait_for 25 held_by master $THIEF && held=$((held + 1))
        let damson $NEW >> "$w/let"
        for x in $(masters); do holders "$x" 4 > "$w/held.$x" & done; wait
        grep -qw $THIEF "$w"/held.* && { bad=$((bad + 1)); cat "$w/let"; }
    done
    is "${ROUNDS:-12}" "$held" "the copy was let in and held the port, each time"
    is 0 "$bad" "and right after the right address was allowed it held none, on no master, in ${ROUNDS:-12} rounds"
    wait_for 60 held_by master $NEW; wait_for 60 held_by standby $NEW; check $? "damson holds its port on both"
    is "True " "$(tunnel)" "the masters say so"
    is 0 "$(got)" "the copy was sent nothing"
    say "    a login the cut has not seen: the gate and the watch stand still, and its line goes with its tunnel left open"
    for x in $(masters); do on "$x" 'systemctl stop kiwi-relay-gate.timer kiwi-relay-watch'; done
    let damson $THIEF >/dev/null; wait_for 30 held_by master $THIEF; check $? "the copy holds the port"
    for x in $(masters); do on "$x" "sed -i s/$THIEF/$NEW/g /run/kiwi-relay.allowed /etc/ssh/kiwi-relay/authorized_keys"; done
    held_by master $THIEF; check $? "and still does with no line for it"
    ks unlock $F damson --manual --timeout 120 > "$w/unlock-doubt.log" 2>&1; check $? "Unlock disk opens damson's disk all the same"
    # (asked, the master ends the copy's login first, so there is none to name)
    grep -q 'nothing sent through a master: ' "$w/unlock-doubt.log"; check $? "it sent nothing before damson held the port"
    is 0 "$(got)" "nothing came to the copy"
    wait_for 240 runs damson; check $? "damson runs"
    for x in $(masters); do on "$x" 'systemctl start kiwi-relay-gate.timer kiwi-relay-watch'; done
    say "    one master away"
    again damson; waits damson; wait_for 240 listed "knock damson $NEW"; let damson $NEW >/dev/null; wait_for 60 held_by master $NEW; wait_for 60 held_by standby $NEW
    off standby
    x=$(let damson $THIEF); [[ $x == *"sorbet-b does not answer and may let damson in"* ]]; check $? "another address is not allowed meanwhile ($x)"
    is "False sorbet-b says nothing, so it is not known where its unlock tunnel comes from" "$(tunnel)" "a phone is told no"
    is "True " "$(tunnel --through sorbet)" "and yes for the master its VPN goes through"
    opened damson "one master away"
    is 0 "$(got)" "nothing came to the copy"
    start standby; wait_for 240 on standby true; wait_for 60 on standby 'systemctl is-active -q lab-net kiwi-relay-gate.timer kiwi-relay-watch.service'; check $? "it is back"
    say "    and what the copy is after: allowed by mistake, it gets the password"
    again damson; waits damson; wait_for 240 listed "knock damson $NEW"; let damson $THIEF >/dev/null; wait_for 30 held_by master $THIEF
    ks unlock $F damson --manual --timeout 25 > "$w/unlock-trap.log" 2>&1; [ "$(got)" -gt 0 ]; check $? "so this copy would have been believed"
    copy off; m ': > /root/t/got'
}

nashi_at() {    # [SITE]: said in the network's data, as a person does; none: never set
    m "python3 - ${1:-}" <<'PY'
import sys, yaml
p = "/home/core/fleet/fleet.yaml"
d = yaml.safe_load(open(p))
net = d["hosts"]["nashi"].setdefault("network", {})
net.pop("site", None)
net.update(site=sys.argv[1]) if sys.argv[1:] else None
open(p, "w").write(yaml.safe_dump(d, sort_keys=False))
PY
}

part8() {
    local x; say "8. other nodes on the VPN whose site was never set: mango is rented, nashi stands at a relative's place"
    nashi_at; fig off; m "bash /root/address.sh $NEW"; again damson; m 'bash /root/peer.sh mango mango on'; check $? "mango is on the VPN"
    waits damson; wait_for 240 listed "knock damson $NEW"; sleep 5
    is "[]" "$(asks | field 'a["damson", "'$NEW'"]["site"]')" "it says nothing about damson's place"
    let damson $NEW >/dev/null; wait_for 60 listed up damson; check $? "and damson's address is allowed"
    again damson; wait_for 60 listed "knock damson $NEW"; sleep 2; m 'bash /root/peer.sh nashi nashi on'; check $? "nashi comes on the VPN while damson waits"
    is "[{'machine': 'nashi', 'address': '198.51.77.5'}]" "$(asks | field 'a["damson", "'$NEW'"]["site"]')" "it speaks against the address, and is named"
    ks unlock $F damson --addresses 2>&1 | sed 's/^/    /'
    is "elsewhere" "$(ks status $F damson --porcelain 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)["hosts"][0]["problems"][0]["key"])')" "the status says it"
    x=$(let damson $NEW); [[ $x == *"nashi stands at the same place"* ]]; check $? "nothing is allowed ($x)"
    ! listed allowed damson; check $? "on the master neither"
    nashi_at mum
    is "[]" "$(asks | field 'a["damson", "'$NEW'"]["site"]')" "nashi has a site of its own: it counts at once, with no apply"
    let damson $NEW >/dev/null; wait_for 60 listed up damson; check $? "damson's address is allowed"
    opened damson "beside mango and nashi"
    m 'sh -c "bash /root/peer.sh mango mango off; bash /root/peer.sh nashi nashi off"'
    say "    the first master knows the home's new address by its gateway, the standby does not: a phone may come over the standby"
    again damson; fig on; waits damson; wait_for 60 listed "open damson $NEW"; wait_for 240 held_by master $NEW; check $? "the first one lets damson in by itself"
    wait_for 90 eval '[ "$(asks | field "a[\"damson\", \"'$NEW'\"][\"masters\"]" 2>/dev/null)" = "['"'sorbet-b'"']" ]'; check $? "the standby is still a question"
    is "['sorbet']" "$(asks | field 'a["damson", "'$NEW'"]["let"]')" "and it is said who lets it in already"
    x=$(let damson $NEW); [[ $x == *"allowed on sorbet-b until"* ]]; check $? "allowed there ($x)"
    wait_for 60 held_by standby $NEW; check $? "damson's tunnel is open on the standby too"
    is "True " "$(tunnel --through sorbet-b)" "a phone that comes over it may send"
    opened damson "with the gateway back"; fig off
}

control_node() {        # the network's data in a secret store, a copy of it with a control node of its own at 127.0.0.1:8740 of the computer's place
    m 'env DEBIAN_FRONTEND=noninteractive apt-get install -y -q age curl python3-fastapi python3-uvicorn python3-multipart >/dev/null 2>&1'
    m 'tee /home/core/k.sh >/dev/null' <<'SH'
# WHO COMMAND...: kiwi-server as the computer or as the node, each with a runtime folder of its own in RAM
umask 077; export KIWI_SERVER_HOME=/home/core/kiwi-server PYTHONPATH=/home/core/kiwi-server/lib XDG_RUNTIME_DIR=/dev/shm/kiwi/$1 KEYRING=/dev/shm/kiwi/keyring.$1
mkdir -p $XDG_RUNTIME_DIR; export PATH=/home/core/tools:$PATH; [ $1 = node ] && export KIWI_CONTROL_HOST=fig
shift; exec "$@"
SH
    m 'tee /home/core/control.sh >/dev/null' <<'SH'
set -e; umask 077
mkdir -p /dev/shm/kiwi /home/core/tools; f=/home/core/fleet/fleet.yaml; k="bash /home/core/k.sh computer /home/core/kiwi-server/bin/kiwi-server"
printf '#!/bin/sh\ncase $1 in store) cat > "$KEYRING" ;; lookup) [ -f "$KEYRING" ] && cat "$KEYRING" ;; esac\n' > /home/core/tools/secret-tool; chmod 755 /home/core/tools/secret-tool
head -c 18 /dev/urandom | base64 | tr -d '\n' > /dev/shm/kiwi/pw
$k ca $f; $k secrets init $f --classic-keys > /dev/shm/kiwi/recovery
(cat /dev/shm/kiwi/pw; echo) | $k serve $f --set-password
bash /home/core/k.sh computer python3 - <<'PY'
import subprocess, types
from kiwiserver import config, controlsync, remote
remote.run = lambda tgt, script, data=None, **kw: subprocess.run(["sh", "-c", script], input=data, capture_output=True, check=True).stdout
f = config.Fleet.load("/home/core/fleet/fleet.yaml")
h = types.SimpleNamespace(name="fig", role_settings={"docker_dir": "/home/core/node"})
controlsync.push(f, h, "here")
controlsync.remember(f.dir, "http://127.0.0.1:8740")
open("/home/core/node.dir", "w").write(controlsync.remote_dir(h))
PY
SH
    m 'chown core: /home/core/k.sh /home/core/control.sh; sudo -u core -H bash /home/core/control.sh' > "$w/control.log" 2>&1 || { say "FAIL the control node's data"; return 1; }
    serve; wait_for 60 login; check $? "a control node runs, its store open"; }
serve() { m 'systemd-run -q --collect --unit control ip netns exec ctl sudo -u core -H bash /home/core/k.sh node /home/core/kiwi-server/bin/kiwi-server serve $(cat /home/core/node.dir)/fleet.yaml --listen 127.0.0.1:8740'; }
login() { m "ip netns exec ctl curl -s -o /dev/null -w '%{http_code}' -c /dev/shm/kiwi/cookie -H 'Origin: null' --data-urlencode password@/dev/shm/kiwi/pw http://127.0.0.1:8740/login" | grep -qx 303; }
api() { m "ip netns exec ctl curl -s -b /dev/shm/kiwi/cookie http://127.0.0.1:8740$1"; }
kc() { m "ip netns exec ctl sudo -u core -H bash /home/core/k.sh computer /home/core/kiwi-server/bin/kiwi-server $*"; }     # (the computer that belongs to it)

part9() {
    local x; say "9. a control node that answers: an address is allowed there, from wherever it is asked for"
    [ -e "$w/control" ] || { control_node || return; touch "$w/control"; }
    fig off; m "bash /root/address.sh $NEW"; again damson; waits damson; wait_for 240 listed "knock damson $NEW"
    x=$(kc unlock $F damson --allow-address 192.0.2.99 2>&1); [ $? != 0 ] && [[ $x == *"the control node does it"*"does not dial from this address now"* && $x != *"from here"* ]]
    check $? "its no is the answer, nothing goes around it"
    x=$(kc unlock $F damson --allow-address $NEW 2>&1); check $? "the computer asks the control node, and it allows the address"
    [[ $x == *"the control node does it"* ]]; check $? "as a job there"
    x=$(kc control activity $F --porcelain | python3 -c 'import json, sys; print([(j["action"], j["hosts"], j["state"]) for j in json.loads(sys.stdin.read().strip().splitlines()[-1])["jobs"] if j["action"] == "address-allow"][:2])')
    is "[('address-allow', ['damson'], 'ok'), ('address-allow', ['damson'], 'failed')]" "$x" "both are in its activity"
    wait_for 60 held_by master $NEW; wait_for 60 held_by standby $NEW; check $? "damson's tunnel is open on both masters"
    is '{"safe":true,"why":""}' "$(api '/api/unlock/damson/tunnel?master=sorbet')" "a phone that asks the control node may send"
    is '404' "$(m "ip netns exec ctl curl -s -o /dev/null -w '%{http_code}' -b /dev/shm/kiwi/cookie http://127.0.0.1:8740/api/unlock/nobody/tunnel")" "no such machine"
    m 'systemctl stop control'; again damson; wait_for 240 listed "knock damson $NEW"
    x=$(kc unlock $F damson --allow-address $NEW 2>&1); check $? "the control node waits at boot itself: the computer allows it"
    [[ $x == *"the control node does not answer: allowed from here"* ]]; check $? "and says so"
    wait_for 60 held_by master $NEW; check $? "damson's tunnel is open"
    kc unlock $F damson --manual --timeout 120 > "$w/unlock-control.log" 2>&1; check $? "Unlock disk opens it"
    wait_for 240 runs damson; check $? "damson runs"
}

# ---- the masters' login for Allow once: an admin's phone, a plain SSH client at the VPN address .200 ---------------------------------------
phone_tools() {
    m 'tee /home/core/phone.py >/dev/null' <<'PY'
# control NAME: the control node's machine; key NAME: that controller has the phone's key and is an admin; no-key NAME; kit NAME: what its phone gets
import json, os, sys, yaml
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import bootallow, config, unlock
at, what, name = "/home/core/fleet/fleet.yaml", sys.argv[1], sys.argv[2]
if what == "control":
    d = yaml.safe_load(open(at))
    for n, h in d["hosts"].items():
        if "node" in h:
            mods = [x for x in h["node"].get("modules") or (["mesh"] if n == name else []) if x != "control"] + ["control"] * (n == name)
            h["node"].pop("modules", None)
            h["node"].update({"modules": mods} if mods else {})
    open(at, "w").write(yaml.safe_dump(d, sort_keys=False))
f = config.Fleet.load(at)
if what in ("key", "no-key"):
    unlock.set_controller_key(f, name, " ".join(open("/home/core/phone.pub").read().split()[:2]) if what == "key" else None)
    bootallow.set_may(f, [name] if what == "key" else [])
if what == "kit":
    got = bootallow.kit(f, name)
    open("/home/core/phone.hosts", "w").write("".join("kiwi-allow %s\n" % x["host_key"] for x in got["masters"]))
    print(got["address"], got["port"], got["user"], len(got["masters"]))
PY
    m 'sh -c "[ -e /home/core/phone ] || ssh-keygen -q -t ed25519 -N \"\" -f /home/core/phone; chown core: /home/core/phone*"'; }
ph() { m "sudo -u core python3 /home/core/phone.py $*"; }
phone() {       # REQUEST [SSH OPTION...]: as the phone asks, and what it hears
    local ask=$1; shift
    m "sh -c '. /root/values; ip netns exec ctl sudo -u core timeout 100 ssh -F none -n -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -i /home/core/phone \
        -o UserKnownHostsFile=/home/core/phone.hosts -o StrictHostKeyChecking=yes -o HostKeyAlias=kiwi-allow -o ConnectTimeout=10 $* kiwi-allow@\$ALLOW \"$ask\" 2>&1'"; }
said() { python3 -c 'import json, sys
d = json.loads(sys.stdin.read().strip().splitlines()[-1]); print(eval(sys.argv[1]))' "$1" 2>&1 | tail -n 1; }
heard() { gate list | awk -v n="$1" '$1 == "now" { t = $2 } $1 == "seen" && $2 == n && $4 > t - 30 { f = 1 } END { exit !f }'; }     # on the VPN just now
free() { [ "$(phone dials | said 'len(d["addresses"]) > 0 and not any(x["wait"] for x in d["addresses"])')" = True ]; }     # (three minutes after the gateway was last heard)
logins_now() { ks unlock $F --allow-logins > "$w/allow-logins.log" 2>&1; }

idle() { m "sh -c '. /root/values; ip netns exec ctl sudo -u core sh -c \"sleep 60 | ssh -F none -N -o BatchMode=yes -i /home/core/phone -o UserKnownHostsFile=/home/core/phone.hosts -o HostKeyAlias=kiwi-allow kiwi-allow@\$ALLOW\" >/dev/null 2>&1 &'"; }     # a login that asks nothing
none_open() { ! m 'pgrep -u kiwi-allow sshd >/dev/null'; }
part10() {
    local x; say "10. the control node (damson) waits at boot too: an admin's phone asks the master itself"
    phone_tools; ph control damson && ph key pixel && logins_now; check $? "the master has the login for the phone's key"
    say "    the kit: $(ph kit pixel)"
    m "bash /root/address.sh $OLD"; fig on; wait_for 60 heard fig; fig off; m "bash /root/address.sh $NEW"; again damson kumquat; waits damson; waits kumquat
    wait_for 240 listed "knock damson $NEW"; wait_for 240 listed "knock kumquat $NEW"
    x=$(phone dials); is "['damson', 'kumquat'] ['$NEW'] sorbet []" "$(said 'sorted(x["machine"] for x in d["addresses"]), sorted({x["address"] for x in d["addresses"]}), d["master"], d["silent"]' <<<"$x" | tr -d '(),' | sed "s/'sorbet'/sorbet/; s/'damson' 'kumquat'/'damson', 'kumquat'/")" "it sees who waits, from which address"
    say "    $(said '[w for x in d["addresses"] for w in x["words"]]' <<<"$x")"
    is "" "$(said 'd["control"]' <<<"$x")" "the control node is not on the VPN"
    x=$(phone "allow damson $NEW" | said 'd["error"]'); [[ $x == *"fig was on the VPN from another address a moment ago: allow it in "*" minute"* ]]; check $? "not before it is known that the gateway is gone ($x)"
    wait_for 240 free; check $? "then nothing speaks against it"
    is False "$(phone 'tunnel damson' | said 'd["safe"]')" "no password through the master yet"
    is "not a request" "$(phone id | said 'd["error"]')" "no other command"
    is "not a request" "$(phone "dials; id" | said 'd["error"]')" "nothing behind a request"
    x=$(phone dials -tt); [[ $x == *"PTY allocation request failed"* ]]; check $? "no terminal"
    x=$(m "sh -c '. /root/values; ip netns exec ctl sudo -u core timeout 15 ssh -F none -o BatchMode=yes -i /home/core/phone -o UserKnownHostsFile=/home/core/phone.hosts -o HostKeyAlias=kiwi-allow -W \$LISTEN:22 kiwi-allow@\$ALLOW </dev/null 2>&1'")
    [[ $x == *"administratively prohibited"* || $x == *"forwarding failed"* || $x == *"open failed"* ]]; check $? "no forwarding ($(tail -n 1 <<<"$x" | cut -c1-90))"
    x=$(m "ip netns exec thief timeout 8 bash -c 'exec 3<>/dev/tcp/$MASTER/63063' 2>&1"); [ $? != 0 ]; check $? "nothing of it from the Internet"
    x=$(m "ip netns exec ctl sudo -u core ssh -F none -n -o BatchMode=yes -o IdentitiesOnly=yes -i /home/core/phone -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null kiwi-allow@$MASTER dials 2>&1"); [[ $x == *"Permission denied"* ]]; check $? "the master's own SSH does not let the phone in"
    is "damson does not dial from this address now" "$(phone 'allow damson 192.0.2.99' | said 'd["error"].split(": ")[-1]')" "an address nobody dials from"
    x=$(phone "allow damson $NEW"); is "$NEW" "$(said 'd["allowed"]["address"]' <<<"$x")" "the phone allows damson's"
    is True "$(said '1500 < d["allowed"]["until"] - __import__("time").time() < 1830' <<<"$x")" "for 30 minutes at most"
    wait_for 60 listed up damson; check $? "damson's tunnel is open"
    is True "$(phone 'tunnel damson' | said 'd["safe"]')" "the password may go through the master now"
    is "$NEW" "$(phone "allow kumquat $NEW" | said 'd["allowed"]["address"]')" "and kumquat's"
    is "['damson', 'kumquat']" "$(ks unlock $F --allow-log --porcelain | said '[e["machine"] for e in d["entries"]]')" "who allowed it is written down for the audit log"
    ks unlock $F --allow-log sorbet=2 --porcelain >/dev/null; is "[]" "$(ks unlock $F --allow-log --porcelain | said 'd["entries"]')" "and is gone from the master once it is in there"
    opened damson "allowed by the phone"; opened kumquat "allowed by the phone"
    say "    the control node on the VPN (fig): it allows, not the phone"
    ph control fig && logins_now; m "bash /root/address.sh $OLD"; fig on; wait_for 60 heard fig
    is fig "$(phone dials | said 'd["control"]')" "the master sees it"
    x=$(phone "allow damson $NEW" | said 'd["error"]'); [[ $x == *"allow it there"* ]]; check $? "$x"
    say "    the phone's key goes"
    idle; sleep 3; m 'pgrep -u kiwi-allow sshd >/dev/null'; check $? "a login that asks nothing is open"
    wait_for 40 none_open; check $? "it is ended"
    idle
    sleep 3; m 'pgrep -u kiwi-allow sshd >/dev/null'; check $? "a login of it is open"
    ph no-key pixel && logins_now; check $? "it is taken away at the master"
    none_open; check $? "its open login has ended"
    x=$(phone dials); [ $? != 0 ]; check $? "it does not get in any more ($(tail -n 1 <<<"$x" | cut -c1-80))"
    m '[ ! -e /etc/ssh/kiwi-allow ] && [ ! -e /etc/sudoers.d/kiwi-allow ] && [ ! -e /usr/local/sbin/kiwi-allow ]'; check $? "nothing of the login is left"
    ph control nobody
}

part11() {      # (kumquat runs CoreOS: the login there, beside SELinux; it is no master, so its gate knows nobody)
    local x; say "11. the login on CoreOS"
    phone_tools; ph control damson; ph key pixel
    m 'tee /home/core/there.py >/dev/null' <<'PY'
import sys
sys.path.insert(0, "/home/core/kiwi-server/lib")
from kiwiserver import bootallow, bootrelay, config
f = config.Fleet.load("/home/core/fleet/fleet.yaml")
m = f.hosts["sorbet"]
open("/home/core/1.sh", "w").write("LISTEN=%s\n" % bootrelay.listen_address(m) + "ip netns add vpn; ip link add stack0 type veth peer name eth0 netns vpn; ip addr add $LISTEN/24 dev stack0; ip link set stack0 up\n"
                                   "ip -n vpn addr add ${LISTEN%.*}.2/24 dev eth0; ip -n vpn link set eth0 up\n"
                                   "printf '#!/bin/sh\\n[ $1 = inspect ] && echo %s\\n' ${LISTEN%.*}.2 > /usr/local/bin/podman; chmod 755 /usr/local/bin/podman\n")
open("/home/core/2.sh", "w").write(bootrelay.master_script(m))
open("/home/core/3.sh", "w").write(bootallow.SETUP)
open("/home/core/3.in", "w").write(bootallow._sent(m))
open("/home/core/listen", "w").write(bootrelay.listen_address(m))
PY
    m 'sudo -u core python3 /home/core/there.py'; m 'tar c -C /home/core 1.sh 2.sh 3.sh 3.in phone listen' | on kumquat 'sh -c "mkdir -p /root/t && tar x -C /root/t"'
    on kumquat 'bash -c "cd /root/t && date +%s > since; ip netns del vpn 2>/dev/null; ip link del stack0 2>/dev/null; bash 1.sh; bash 2.sh </dev/null; sh 3.sh < 3.in"' > "$w/coreos-login.log" 2>&1; check $? "it is set up ($(tail -n 1 "$w/coreos-login.log" | cut -c1-80))"
    is Enforcing "$(on kumquat getenforce)" "SELinux is on"
    on kumquat 'tee /root/t/ask.sh >/dev/null' <<'SH'
# PORT WHERE: as the VPN server's container hands it on, or from the machine itself
l=$(cat /root/t/listen); o="-F none -n -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i /root/t/phone"
case $2 in vpn) ip netns exec vpn ssh $o -p "$1" "kiwi-allow@$l" dials ;; *) ssh $o -p "$1" "kiwi-allow@$2" dials ;; esac 2>&1
SH
    on kumquat 'tee /root/t/avc.sh >/dev/null' <<'SH'
journalctl -b --since "@$(cat /root/t/since)" --no-pager -o cat | grep 'avc: *denied' | grep -E 'sshd|sudo|kiwi|63063' | grep -v generator | tail -n 3 | cut -c1-300
SH
    x=$(on kumquat 'bash /root/t/ask.sh 63063 vpn')
    is "sorbet" "$(said 'd.get("master") or d' <<<"$x")" "it answers"
    x=$(on kumquat 'bash /root/t/ask.sh 22 '${IP[kumquat]}); [[ $x == *"Permission denied"* ]]; check $? "at the machine's own address it does not let the phone in"
    is "" "$(on kumquat 'bash /root/t/avc.sh')" "SELinux refused nothing of it"
    ph no-key pixel; ph control nobody
}

allowed_at() { on "$1" '/usr/local/sbin/kiwi-relay-gate list' | awk '$1 == "allowed" && $2 == "damson" { print $3 }'; }
part12() {
    local x one=198.51.44.20 two=198.51.60.9; say "12. two masters: the phone asks the one its VPN goes through"      # (addresses that no machine had)
    phone_tools; ph control fig && ph key pixel && logins_now; check $? "both masters have the login"
    say "    the kit: $(ph kit pixel)"
    fig off; m "bash /root/address.sh $one"; again damson; waits damson; wait_for 240 listed "knock damson $one"; wait_for 240 free; check $? "three minutes later nothing speaks against it"
    is "['sorbet', 'sorbet-b'] []" "$(phone dials | said '"%s %s" % (d["addresses"][0]["masters"], d["silent"])')" "it hears of both"
    on standby "/usr/local/sbin/kiwi-relay-gate allow damson $one -" >/dev/null; is "$one" "$(allowed_at standby)" "the other master lets the first address in"
    m "bash /root/address.sh $two"; wait_for 90 listed "knock damson $two"
    x=$(phone "allow damson $two"); is "$two []" "$(said '"%s %s" % (d["allowed"]["address"], d["silent"])' <<<"$x")" "another address is allowed at its master"
    is "$two/" "$(allowed_at master)/$(allowed_at standby)" "and no more the one before at the other"
    say "    two at once, one at each master"
    local n both=0; for n in 1 2 3 4 5; do
        again damson; m "bash /root/address.sh $one"; wait_for 90 listed "knock damson $one"; m "bash /root/address.sh $two"; wait_for 90 listed "knock damson $two"
        phone "allow damson $two" > "$w/one" & on standby "/usr/local/sbin/kiwi-allow pixel 'allow damson $one'" > "$w/other"; wait $!
        x="$(allowed_at master)/$(allowed_at standby)"; [[ $x == *$one* && $x == *$two* ]] && both=$((both + 1))
        say "    $n: allowed: $x ($(said 'd.get("error") or "allowed"' < "$w/one") / $(said 'd.get("error") or "allowed"' < "$w/other"))"
    done; is 0 $both "never two addresses"
    say "    the other master is silent"
    again damson; wait_for 90 listed "knock damson $two"; off standby
    is "$two ['sorbet-b']" "$(phone "allow damson $two" | said '"%s %s" % (d["allowed"]["address"], d["silent"])')" "the address is allowed, the silent one named"
    m "bash /root/address.sh $one"; wait_for 90 listed "knock damson $one"
    x=$(phone "allow damson $one" | said 'd["error"]'); [[ $x == "sorbet-b does not answer and may let damson in"* ]]; check $? "$x"
    start standby; wait_for 240 on standby true
    ph no-key pixel && logins_now; check $? "the key goes at both"
    ph control nobody; again damson; m "bash /root/address.sh $OLD"        # (the gateway stays away: part 7 starts with that)
}

trial() { [ $# -gt 0 ] || set -- 1 2 3 4 5 6; m 'mkdir -p /root/t'; local n; for n in "$@"; do "part$n"; done; }
cut_field() { cut -d' ' -f"$2" <<<"$1"; }

case ${1:-} in
up) up ;;
second) second ;;
trial) shift; trial "$@" ;;
down) down ;;
on) shift; on "$@"; exit $? ;;
part) shift; "$@" ;;
all) up; trial 1 2 3 4 5 6 10 11; second; trial 12 7 8 9; down ;;
*) echo "all, up, trial, second, down, or on NAME COMMAND" >&2; exit 2 ;;
esac
say "$([ "$fails" = 0 ] && echo "all passed" || echo "$fails failed")"
exit "$fails"
}
