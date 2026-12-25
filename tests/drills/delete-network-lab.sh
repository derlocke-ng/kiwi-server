#!/usr/bin/env bash
# A whole network deleted (`kiwi-server delete-network`, docs/machines-reference.md), with real machines: a rented master (sorbet),
# the control node at home (plum) and one more machine there (pear), each a Debian VM with its system in LUKS, applied by this
# checkout. The controller is the VM host itself, from the lab's folder: it is in the home's LAN, and it is what is left at the end.
#
#   tests/drills/delete-network-lab.sh all                  everything from nothing, then removed (about two hours)
#   tests/drills/delete-network-lab.sh up|trial [NAME...]|down     one step; `trial` again, or parts of it, on a lab that stands
#   tests/drills/delete-network-lab.sh on NAME COMMAND      a command as root on a machine of it (sorbet, plum, pear)
#   tests/drills/delete-network-lab.sh kiwi ARGS...         kiwi-server on its controller
#
# Three VMs of 2 GB on VMHOST (default sh3) on a NAT network of their own (delnet: 10.84.0.0/24 at home, 203.0.113.0/24 outside),
# files in /mnt/nvme_2tb/share/virt/delnet; LEFT_MB (default 10000) of memory have to be free there before each start. The
# controller's open secrets, its keyring (a stand-in for secret-tool) and the keys that are tried afterwards are in RAM there
# (/dev/shm/delnet). TOOLS (default ~/kiwi-dev/delnet/tools): `age` and `age-keygen` of the control image, `py` with PyYAML and Jinja2.
#
# LAB=two: a second lab of its own (delnet-two) with two masters in use, sorbet and plum, both rented, and pear at home, without a
# control node; the trials `peers` and `peersoff` are for it. Only one of the two labs is on at a time: they have the same addresses.
#
# What is no install of Kiwi's: the disks are encrypted by this script, with the one-time LUKS password that install media have;
# the first apply replaces it, as after an install. After a deletion each disk's LUKS header is tried on the VM host with what
# opened it before: its LUKS password, its recovery key, and what its Tang server gave.
set -u
{
top=${CODE:-$(cd "$(dirname "$0")/../.." && pwd)}         # (CODE: another checkout, whose code the controller and the control node run)
VMHOST=${VMHOST:-sh3} LEFT_MB=${LEFT_MB:-10000} TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
N=delnet BRIDGE=virbr-delnet; [ "${LAB:-}" != two ] || { N=delnet-two BRIDGE=virbr-delnet2; }
D=/mnt/nvme_2tb/share/virt/$N IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab R=/dev/shm/$N
V="virsh -c qemu:///system"
ALL="sorbet plum pear"
declare -A IP=([build]=10.84.0.9 [sorbet]=203.0.113.10 [plum]=10.84.0.20 [pear]=10.84.0.21)
declare -A MAC=([build]=52:54:00:84:00:09 [sorbet]=52:54:00:84:00:10 [plum]=52:54:00:84:00:20 [pear]=52:54:00:84:00:21)
[ "${LAB:-}" != two ] || { IP[plum]=203.0.113.11; for n in build sorbet plum pear; do MAC[$n]=${MAC[$n]/84:00/84:01}; done; }
LOGS=${LOGS:-$HOME/kiwi-dev/$N/logs}; mkdir -p "$LOGS"
fails=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; else say "FAIL $2"; fails=$((fails + 1)); fi; }
is() { if [ "$1" = "$2" ]; then say "PASS $3"; else say "FAIL $3: $2, not $1"; fails=$((fails + 1)); fi; }
# vh also runs in pipelines and $(...), sometimes with both outputs redirected.
# Report once in the main shell, before a caller can pass on an empty answer.
exec 3>&2
host_failed() { check 255 "the VM host does not answer (ssh exit 255)" >&3; say "$fails failed" >&3; exit 1; }
trap host_failed USR1
vh() {
    local rc
    ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; rc=$?
    [ "$rc" != 255 ] || kill -USR1 "$$"
    return "$rc"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 3; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=3"
on() {  # NAME COMMAND: as root there, from the VM host (stdin goes along)
    local n=$1; shift
    # A guest may be down on purpose. Reserve 255 for ssh to the VM host.
    vh "$SSH -i $R/admin -o UserKnownHostsFile=$R/known -o StrictHostKeyChecking=accept-new core@${IP[$n]} $(printf %q "sudo bash -c $(printf %q "$*")") || { rc=\$?; [ \$rc != 255 ] || exit 254; exit \$rc; }"; }
ENV="env -u SSH_AUTH_SOCK HOME=$D/ctl/home XDG_RUNTIME_DIR=$R XDG_CONFIG_HOME=$D/ctl/home/.config PYTHONPATH=$D/ctl/py PATH=$D/ctl/bin:/usr/sbin:/usr/bin:/sbin:/bin"
k() { vh "cd $D/ctl && $ENV $D/ctl/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }     # kiwi-server on the controller
F=net/fleet.yaml

room() {
    local n=20; while [ $n -gt 0 ]; do
        vh "awk '/^MemAvailable/{exit !(\$2/1024 > $LEFT_MB)}' /proc/meminfo && awk '{exit !(\$1 < 16)}' /proc/loadavg" && return 0
        sleep 30; n=$((n - 1)); done
    say "FAIL no room on $VMHOST"; exit 1; }
start() { local n; for n in "$@"; do room; vh "$V start $N-$n >/dev/null"; console "$n"; done; }
off() { local n; for n in "$@"; do vh "$V destroy $N-$n >/dev/null 2>&1"; done; true; }        # (the power gone: no shutdown)
console() {     # NAME: its serial console from now on: what it says into NAME.console, what is written to NAME.type into it
    vh "cd $D; rm -f $1.type; mkfifo -m 600 $1.type; nohup python3 -c 'import os, select, socket, sys, time
s = socket.socket(socket.AF_UNIX)
for _ in range(100):
    try: s.connect(sys.argv[1] + \".serial\"); break
    except OSError: time.sleep(0.1)
t, f = os.open(sys.argv[1] + \".type\", os.O_RDWR), open(sys.argv[1] + \".console\", \"wb\", buffering=0)
while True:
    for x in select.select([s, t], [], [])[0]:
        d = os.read(x if x is t else s.fileno(), 4096)
        if not d: sys.exit()
        s.send(d) if x is t else f.write(d)' $1 >/dev/null 2>&1 </dev/null &"; }
asks_for_it() { vh "grep -aq 'unlock disk' $D/$1.console"; }
type_at() { vh "{ tr -d '\n' < $2; printf '\r'; } | timeout 10 sh -c 'cat > $D/$1.type'"; }     # NAME FILE-THERE: typed on its console
typed() {       # NAME: it asks for its LUKS password, which is typed (again when the first one came too early for its boot system)
    wait_for 120 asks_for_it $1; sleep 10; type_at $1 $R/keys/$1.password; wait_for 120 runs $1 || { type_at $1 $R/keys/$1.password; wait_for 200 runs $1; }; }
runs() { on "$1" 'findmnt -no SOURCE /' 2>/dev/null | grep -q /dev/mapper; }
is_off() { [ "$(vh "$V domstate $N-$1" | head -1)" = "shut off" ]; }

down() {
    vh "for n in build $ALL; do $V destroy $N-\$n; $V undefine $N-\$n --nvram; done; $V net-destroy $N; $V net-undefine $N; $V pool-destroy $N; $V pool-undefine $N; rm -rf $D $R $R.net.tar $R.ram.tar" >/dev/null 2>&1      # (the pool: virt-install makes one for the folder)
    vh "$V list --all --name | grep -q '^$N-' || $V net-info $N >/dev/null 2>&1 || $V pool-info $N >/dev/null 2>&1 || test -e $D || test -e $R"
    case $? in
        1) say "PASS the lab is gone" ;;
        0) check 1 "something of the lab is left" ;;
        *) check 1 "could not check what is left of the lab" ;;
    esac; }

vm() {  # NAME MB VIRT-INSTALL OPTIONS
    local n=$1 mb=$2; shift 2; room
    vh "set -e; cd $D; echo 'the VM $N-$n' >> MADE.txt
        virt-install --connect qemu:///system --name $N-$n --memory $mb --vcpus 2 --cpu host-passthrough --import --osinfo linux2022 --graphics none --noautoconsole \
            --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no \
            --network network=$N,model=virtio,mac=${MAC[$n]} --serial unix,path=$D/$n.serial,mode=bind $* >/dev/null" || { say "FAIL the VM $n"; exit 1; }
    console "$n"; }

code() {        # this checkout on the controller, and its tools
    (cd "$top" && tar c --exclude=__pycache__ bin lib modules roles data kiwi.manifest VENDORED packaging examples) | vh "rm -rf $D/ctl/kiwi && mkdir -p $D/ctl/kiwi && tar x -C $D/ctl/kiwi"; }

controller() {
    vh "set -e; umask 077; mkdir -p $D $R/keyring; cd $D; echo 'the network $N, this folder, $R' > MADE.txt; mkdir -p ctl/bin ctl/home/.config; chmod 755 $D" || exit 1
    (cd "$TOOLS" && tar c age age-keygen py) | vh "cd $D/ctl && tar x && mv age age-keygen bin/"
    vh "cat > $D/ctl/bin/secret-tool && chmod 755 $D/ctl/bin/secret-tool" <<SH
#!/bin/sh
# the lab's keyring: a file for each key, in RAM
umask 077; what=\$1; for id; do :; done; f=$R/keyring/\$id
case \$what in store) cat > "\$f" ;; lookup) [ -f "\$f" ] && cat "\$f" ;; clear) rm -f "\$f" ;; esac
SH
    code; k --version; check $? "kiwi-server runs on the controller"; }

lab_net() {     # (the rented server gets its address at boot from its hoster, as they do: its boot system has no other way to one)
    vh "cd $D && cat > net.xml && $V net-define net.xml >/dev/null && $V net-start $N >/dev/null" <<XML || { say "FAIL the network"; exit 1; }
<network><name>$N</name><forward mode='nat'/><bridge name='$BRIDGE' stp='on' delay='0'/>
<ip address='10.84.0.1' netmask='255.255.255.0'/><ip address='203.0.113.1' netmask='255.255.255.0'>
<dhcp><range start='203.0.113.10' end='203.0.113.11'/><host mac='${MAC[sorbet]}' ip='${IP[sorbet]}'/>$([ "${LAB:-}" != two ] || echo "<host mac='${MAC[plum]}' ip='${IP[plum]}'/>")</dhcp></ip></network>
XML
}

# ---- the network's data -----------------------------------------------------------------------------------------------------------
data() {
    vh "mkdir -p $D/ctl/net && cat > $D/ctl/answers.json" <<JSON
{"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "vps", "master_name": "sorbet",
 "master_address": "${IP[sorbet]}", "exit": "direct", "lan_subnet": "10.84.0.0/24", "lan_gateway": "10.84.0.1", "accounts": false,
 "nodes": [$([ "${LAB:-}" = two ] || echo "{\"name\": \"plum\", \"preset\": \"minimal\", \"address\": \"${IP[plum]}\", \"target\": \"debian\"},")
           {"name": "pear", "apps": ["paste"], "address": "${IP[pear]}", "target": "debian"}], "backup": "$([ "${LAB:-}" = two ] && echo later || echo machine)"}
JSON
    k init $F --answers answers.json > /dev/shm/delnet-init.$$ 2>&1 </dev/null; local rc=$?
    # (the recovery key is shown once: it stays in RAM on the VM host, for the network backup that is opened with it)
    grep -v 'AGE-SECRET-KEY' /dev/shm/delnet-init.$$ | tail -n 5; grep -o 'AGE-SECRET-KEY[-A-Z0-9]*' /dev/shm/delnet-init.$$ | head -n 1 | vh "umask 077; cat > $R/recovery"; rm -f /dev/shm/delnet-init.$$
    [ $rc = 0 ] || { say "FAIL init"; exit 1; }
    [ "${LAB:-}" != two ] || { k add $F standby plum --address ${IP[plum]}; check $? "plum is added as a standby master"; }
    vh "cd $D/ctl && $ENV python3 - $F $ALL" <<'PY'
import os, secrets, sys, yaml
p = sys.argv[1]; d = yaml.safe_load(open(p))
if "plum" in d["hosts"]:                # (a second master is in the first one's block)
    n = d["hosts"]["plum"]["node"]
    n["modules"] = [m for m in n["modules"] if m != "control"] + [m for m in ("reverse-proxy", "control") if m not in n["modules"]]
    n.setdefault("control", {})["controller_lans"] = ["10.84.0.0/24"]
d["hosts"]["pear"]["mounts"] = ["/dev/disk/by-id/virtio-peardata /mnt/data ext4"]       # (empty: Kiwi encrypts and formats it)
open(p, "w").write(yaml.safe_dump(d, sort_keys=False))
os.makedirs("net/secrets/luks", mode=0o700, exist_ok=True)
for h in sys.argv[2:]:                  # what install media have in them: the one-time LUKS password
    fd = os.open("net/secrets/luks/%s.once" % h, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, "".join(secrets.choice("abcdefghijkmnpqrstuvwx23456789") for _ in range(14)).encode()); os.close(fd)
PY
    vh "umask 077; cp $D/ctl/net/secrets/admin_ed25519 $R/admin; : > $R/known"
    k validate $F; check $? "a network of a rented master, a control node and one more machine"; }

# ---- the machines: Debian's cloud image, onto an encrypted disk each -------------------------------------------------------------------
disks() {
    vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 build.qcow2; qemu-img resize build.qcow2 8G >/dev/null; for n in $ALL; do truncate -s 16G \$n.img; done; truncate -s 2G pear-data.img; rm -rf seed; mkdir seed; cd seed
        printf 'instance-id: $N-build\nlocal-hostname: build\n' > meta-data
        { printf '#cloud-config\nusers: [{name: core, shell: /bin/bash, sudo: \"ALL=(ALL) NOPASSWD:ALL\", ssh_authorized_keys: [\"%s\"]}]\npackage_update: true\npackages: [cryptsetup, cryptsetup-initramfs, systemd-cryptsetup, rsync, gdisk, dosfstools, grub-efi-amd64-bin]\n' \"\$(ssh-keygen -y -f $R/admin)\"; } > user-data
        printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [${IP[build]}/24]\n    routes: [{to: default, via: 10.84.0.1}]\n    nameservers: {addresses: [10.84.0.1]}\n' > network-config
        xorriso -as mkisofs -quiet -output ../seed.iso -volid cidata -joliet -rock user-data meta-data network-config" || { say "FAIL the build VM's files"; exit 1; }
    vm build 2048 --disk path=$D/build.qcow2,bus=virtio $(for n in $ALL; do echo "--disk path=$D/$n.img,format=raw,bus=virtio,serial=$n"; done) --disk path=$D/seed.iso,device=cdrom
    wait_for 240 on build true || { say "FAIL the build VM does not answer"; exit 1; }
    on build 'cloud-init status --wait >/dev/null; command -v cryptsetup rsync sgdisk >/dev/null'; check $? "the build VM has its tools"
    on build 'cat > /root/move.sh' <<'SH'
# NAME ADDRESS GATEWAY: this system onto that machine's disk, encrypted with the password in /dev/shm/k
set -e
n=$1; c=${n}_crypt; d=$(readlink -f /dev/disk/by-id/virtio-$n)
sgdisk -Z $d >/dev/null; sgdisk -n1:0:+200M -t1:ef00 -n2:0:+800M -n3:0:0 $d >/dev/null; udevadm settle
cryptsetup luksFormat -q --pbkdf-memory 262144 ${d}3 /dev/shm/k; cryptsetup open --key-file /dev/shm/k ${d}3 $c; rm /dev/shm/k
mkfs.vfat -n EFI-$n ${d}1 >/dev/null; mkfs.ext4 -q ${d}2; mkfs.ext4 -q /dev/mapper/$c
mount /dev/mapper/$c /mnt; mkdir -p /mnt/boot; mount ${d}2 /mnt/boot; mkdir -p /mnt/boot/efi; mount ${d}1 /mnt/boot/efi
rsync -aAXHx --exclude='/mnt/*' --exclude='/boot/efi/*' / /mnt/
u() { blkid -s UUID -o value $1; }
printf '/dev/mapper/%s / ext4 defaults 0 1\nUUID=%s /boot ext4 defaults 0 2\nUUID=%s /boot/efi vfat umask=0077 0 1\n' $c $(u ${d}2) $(u ${d}1) > /mnt/etc/fstab
printf '%s UUID=%s none luks,discard,initramfs\n' $c $(u ${d}3) > /mnt/etc/crypttab
for x in dev proc sys run; do mount --rbind /$x /mnt/$x; mount --make-rslave /mnt/$x; done
touch /mnt/etc/cloud/cloud-init.disabled; echo $n > /mnt/etc/hostname; : > /mnt/etc/machine-id
printf '127.0.0.1 localhost\n127.0.1.1 %s\n' $n > /mnt/etc/hosts
rm -f /mnt/etc/netplan/*.yaml /mnt/etc/initramfs-tools/conf.d/resume /mnt/etc/ssh/ssh_host_* /mnt/root/move.sh
printf '[Match]\nName=e*\n[Network]\nAddress=%s/24\nGateway=%s\nDNS=%s\n' $2 $3 $3 > /mnt/etc/systemd/network/10-lan.network
chroot /mnt sh -c 'ssh-keygen -A >/dev/null; systemctl enable -q systemd-networkd ssh'
sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200"/' /mnt/etc/default/grub; rm -f /mnt/etc/default/grub.d/*cloud*
chroot /mnt sh -c "update-initramfs -u -k all && grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram $d && update-grub"
sync; umount -R /mnt; cryptsetup close --deferred $c      # (a service's own mount namespace may hold it a while)
SH
    local n; for n in $ALL; do
        vh "cat $D/ctl/net/secrets/luks/$n.once" | on build 'umask 077; tr -d "\n" > /dev/shm/k'
        on build "bash /root/move.sh $n ${IP[$n]} $(case ${IP[$n]} in 203.*) echo 203.0.113.1 ;; *) echo 10.84.0.1 ;; esac)" > "/dev/shm/delnet-move.$$" 2>&1
        check $? "$n's system is on an encrypted disk" || true; [ $fails = 0 ] || { tail -n 15 "/dev/shm/delnet-move.$$"; exit 1; }
    done
    rm -f "/dev/shm/delnet-move.$$"; on build 'systemctl poweroff' >/dev/null 2>&1; wait_for 60 is_off build; off build
    vh "$V undefine $N-build --nvram >/dev/null; cd $D; rm -rf build.qcow2 build.serial build.console seed seed.iso; sed -i '/$N-build/d' MADE.txt"; }

machines() {
    local n; for n in $ALL; do vm $n 2048 --disk path=$D/$n.img,format=raw,bus=virtio $([ $n != pear ] || echo "--disk path=$D/pear-data.img,format=raw,bus=virtio,serial=peardata"); done
    for n in $ALL; do
        wait_for 120 asks_for_it $n; sleep 2; type_at $n $D/ctl/net/secrets/luks/$n.once
        wait_for 180 runs $n; check $? "$n starts from its encrypted disk, the one-time LUKS password typed at its console"
    done
    # (the controller knows each machine's SSH host key from its install; here from its first start)
    vh "for a in ${IP[sorbet]} ${IP[plum]} ${IP[pear]}; do ssh-keyscan -t ed25519 \$a 2>/dev/null; done >> $D/ctl/net/secrets/known_hosts"; }

ours() {        # the control node runs this checkout, not the release: our files over its image, under the same name
    (cd "$top" && tar c --exclude=__pycache__ bin lib roles modules data kiwi.manifest) | on plum 'set -e; rm -rf /root/ours; mkdir -p /root/ours/kiwi; tar x -C /root/ours/kiwi
        i=$(podman inspect kn-control --format "{{.ImageName}}")
        [ "$(podman image inspect "$i" --format "{{index .Config.Labels \"kiwi.lab\"}}")" = ours ] || podman tag "$i" localhost/released
        printf "FROM localhost/released\nLABEL kiwi.lab=ours\nCOPY kiwi /opt/kiwi-server\n" > /root/ours/Containerfile; podman build -q -t "$i" /root/ours >/dev/null; rm -rf /root/ours; systemctl restart kn-control'
    check $? "the control node runs this checkout"
    wait_for 120 on plum 'podman exec kn-control python3 -c "import urllib.request as u; u.urlopen(\"http://127.0.0.1:8740/login\", timeout=5)"'
    is "$(cat "$top"/lib/kiwiserver/wipe.py "$top"/lib/kiwiserver/cli.py | sha256sum | cut -c1-16)" "$(on plum 'podman exec kn-control sh -c "cat /opt/kiwi-server/lib/kiwiserver/wipe.py /opt/kiwi-server/lib/kiwiserver/cli.py" | sha256sum | cut -c1-16')" "it has the same files"
    login; }

two_masters() {
    step() { local what=$1; shift; k "$@" >> "$LOGS/two.log" 2>&1 </dev/null; check $? "$what"; [ $fails = 0 ] || { tail -n 25 "$LOGS/two.log"; exit 1; }; }
    : > "$LOGS/two.log"
    step "sorbet is set up" next $F sorbet --set-up --yes
    k device add $F pear </dev/null >> "$LOGS/two.log" 2>&1
    # (with its address: without it the step goes to the master in use, 25 Dec 2026)
    step "plum is set up as its standby master" next $F plum --set-up --yes --address ${IP[plum]}
    step "plum is a second master in use" masters $F plum --in-use --yes
    step "plum is applied" apply $F plum; step "sorbet is applied" apply $F sorbet
    step "every machine has a place on both" masters $F plum --places
    step "pear is set up" next $F pear --set-up --yes
    step "all are applied" apply $F sorbet plum pear; }
in_vpn() { on "$1" 'podman exec km-vpn-server wg show all allowed-ips 2>/dev/null; command -v wg >/dev/null && wg show all allowed-ips; true' | grep -v " failed$"; }
pears_keys() { on pear 'for i in $(ls /sys/class/net | grep kiwi-mesh); do wg show $i public-key; done; cat /etc/wireguard/*.pub 2>/dev/null; true' | sort -u; }
peers_of_pear() {       # MASTER: how many WireGuard peers pear has there now, and how many files there name one of its keys
    local key n=0 f=0 have; have=$(in_vpn $1)
    for key in $KEYS; do n=$((n + $(grep -cF -- "$key" <<< "$have")))
        f=$((f + $(on $1 "grep -rlsF -- '$key' /etc /home /var/lib/kiwi-server /opt 2>/dev/null | wc -l"))); done; echo "$n in use, $f in files"; }
both_run() { local m; for m in sorbet plum; do wait_for 300 on $m 'podman exec km-vpn-server wg show all allowed-ips | grep -q /'; check $? "the VPN server of $m runs"; done
    wait_for 120 on pear 'wg show all latest-handshakes | awk "\$3 > 0" | grep -c . | grep -q 2'; check $? "pear is connected to both"; }
t_peers() {
    local log=$LOGS/peers.log m; say "peers: pear is erased and removed; both masters answer"; both_run
    KEYS=$(pears_keys); say "    pear has $(wc -w <<< "$KEYS") WireGuard key(s)"
    for m in sorbet plum; do say "    before, on $m: $(peers_of_pear $m)"; done
    question; erase_pear > "$log" 2>&1 </dev/null; is 0 $? "Remove and erase ends well"; sed 's/^/      /' "$log"; all_off pear
    for m in sorbet plum; do is "0 in use, 0 in files" "$(peers_of_pear $m)" "after, on $m"; done; is "sorbet plum" "$(machines_left)" "pear is out of the network"; }
t_folder() {     # (LAB=two: no control node; this controller syncs the network through a folder, as a Nextcloud folder would)
    local log=$LOGS/folder.log name; say "folder: a network synced through a folder is deleted, the folder named at the end"
    vh "rm -rf $D/ctl/synced; mkdir -m 700 $D/ctl/synced"
    k control push $F --dir $D/ctl/synced > "$log.0" 2>&1 </dev/null; check $? "the network is in the synced folder"
    name=$(k delete-network $F --porcelain 2>/dev/null </dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)["name"])')
    gone --name "$name" --no-backup > "$log" 2>&1 </dev/null; is 0 $? "the network $name is deleted"; sed 's/^/      /' "$log"
    says "$log" "syncing this copy of the network"; all_off $ALL; closed $ALL
    say "    left in the fleet file, as erased: $(machines_left)"; vh "ls -la $D/ctl/synced" | sed 's/^/      /'; }
t_peersoff() {
    local log=$LOGS/peersoff.log m; say "peersoff: the same while plum, the second master, is off"; both_run
    KEYS=$(pears_keys); question; off plum; erase_pear > "$log" 2>&1 </dev/null; say "    ends with $?"; sed 's/^/      /' "$log"
    is "0 in use, 0 in files" "$(peers_of_pear sorbet)" "after, on sorbet"
    start plum; typed plum; check $? "plum runs again"; sleep 30
    say "    on plum, before its next apply: $(peers_of_pear plum)"
    k apply $F plum > "$log.2" 2>&1 </dev/null; check $? "plum is applied"; is "0 in use, 0 in files" "$(peers_of_pear plum)" "after, on plum"; }

# ---- set up by Kiwi, as a person does it ---------------------------------------------------------------------------------------------------
network() {
    local n; for n in $ALL; do
        [ $n = sorbet ] || k device add $F $n </dev/null >/dev/null 2>&1        # (enrolled at its master: the set-up does it too where it can)
        k next $F $n --set-up --yes > "$LOGS/setup-$n.log" 2>&1 </dev/null; check $? "$n is set up"; [ $fails = 0 ] || { tail -n 20 "$LOGS/setup-$n.log"; exit 1; }
    done
    first_push; }
first_push() {
    vh "umask 077; { head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; } > $R/password"
    vh "cd $D/ctl && $ENV kiwi/bin/kiwi-server serve $F --set-password < $R/password" >/dev/null; check $? "the network password is set"
    k control push $F --ssh "core@${IP[plum]}" </dev/null > "$LOGS/push.log" 2>&1; check $? "the network data is on the control node"
    login
    k control pull $F </dev/null > "$LOGS/pull.log" 2>&1; check $? "this controller syncs with the control node over the LAN"; }
login() {       # the first login after a start opens its secret store, as a person's does (from inside its container: no password on a command line)
    wait_for 120 on plum 'podman exec kn-control python3 -c "import urllib.request as u; u.urlopen(\"http://127.0.0.1:8740/login\", timeout=5)"'
    on plum 'cat > /dev/shm/login.py' <<'PY'
import sys, urllib.error, urllib.parse, urllib.request
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None
pw = open("/dev/shm/pw").readline().rstrip("\n")
req = urllib.request.Request("http://127.0.0.1:8740/login", data=urllib.parse.urlencode({"password": pw}).encode(), headers={"Origin": "null"})
try: urllib.request.build_opener(Stay).open(req, timeout=120); sys.exit("not logged in")
except urllib.error.HTTPError as e: sys.exit(0 if e.code == 303 and e.headers.get("set-cookie") else "not logged in: %s" % e.code)
PY
    vh "cat $R/password" | on plum 'umask 077; cat > /dev/shm/pw; podman cp /dev/shm/pw kn-control:/dev/shm/pw && podman cp /dev/shm/login.py kn-control:/dev/shm/login.py && podman exec kn-control python3 /dev/shm/login.py; rc=$?; podman exec kn-control rm -f /dev/shm/pw /dev/shm/login.py; rm -f /dev/shm/pw /dev/shm/login.py; exit $rc'
    check $? "a login opens the control node's secret store"; }

# (cryptsetup says it on its output, where the key is, when a machine has little memory left)
NOISE='s/^Warning: keyslot operation could fail as it requires more than available memory\.//'
keys() {        # what opens each disk now, kept in RAM on the VM host: its LUKS password, a recovery key, what its Tang server gives
    local n; vh "umask 077; mkdir -p $R/keys"
    for n in $ALL; do
        vh "umask 077; tr -d '\n' < $D/ctl/net/secrets/luks/$n.key > $R/keys/$n.password; [ -s $R/keys/$n.password ]"; check $? "$n has a LUKS password of its own since its first apply"
        vh "cat $R/keys/$n.password" | on $n 'umask 077; cat > /dev/shm/p; d=$(blkid -t TYPE=crypto_LUKS -o device | grep vda)
            head -c 24 /dev/urandom | base64 -w0 | tr -d "/+=" > /dev/shm/r; cryptsetup luksAddKey --pbkdf-memory 262144 --key-file /dev/shm/p $d /dev/shm/r >/dev/null && cat /dev/shm/r; rm -f /dev/shm/p /dev/shm/r' | vh "umask 077; cat > $R/keys/$n.recovery"
        on $n 'd=$(blkid -t TYPE=crypto_LUKS -o device | grep vda); for s in $(clevis luks list -d $d | cut -d: -f1); do clevis luks pass -d $d -s $s 2>/dev/null && break; done' | vh "umask 077; sed '$NOISE' | tr -d '\n' > $R/keys/$n.tang"
    done
    on pear 'cat /etc/kiwi-server/disks/*data*.key' | vh "umask 077; cat > $R/keys/data; [ -s $R/keys/data ]"; check $? "pear's data disk has a key of its own"
    on pear 'echo a file of somebody > /mnt/data/mine; sync'; }

opens() {       # NAME: which of them open its disk now, from its LUKS header, and how many key slots it has
    vh "cd $D; h=$R/header.$1; s=\$(partx -g -o START -n 3 $1.img | tr -d ' '); umask 077; dd if=$1.img of=\$h bs=1M skip=\$((s / 2048)) count=17 status=none
        for k in password recovery tang; do [ -s $R/keys/$1.\$k ] && /usr/sbin/cryptsetup open --test-passphrase --key-file $R/keys/$1.\$k \$h 2>/dev/null && printf '%s ' \$k; done
        printf '%s\n' \"\$(/usr/sbin/cryptsetup luksDump \$h | awk '/^Keyslots:/{k=1;next} /^[^ \t]/{k=0} k&&/^ +[0-9]+: /{n++} END{print n+0}') slots\"; rm -f \$h"; }
opens_data() {  # what opens pear's data disk now, and how many key slots it has
    vh "cd $D; h=$R/header.data; umask 077; dd if=pear-data.img of=\$h bs=1M count=17 status=none
        /usr/sbin/cryptsetup open --test-passphrase --key-file $R/keys/data \$h 2>/dev/null && printf 'key '
        for k in password recovery tang; do [ -s $R/keys/pear.\$k ] && /usr/sbin/cryptsetup open --test-passphrase --key-file $R/keys/pear.\$k \$h 2>/dev/null && printf '%s ' \$k; done
        printf '%s\n' \"\$(/usr/sbin/cryptsetup luksDump \$h | awk '/^Keyslots:/{k=1;next} /^[^ \t]/{k=0} k&&/^ +[0-9]+: /{n++} END{print n+0}') slots\"; rm -f \$h"; }
closed() { local n; for n in "$@"; do is "0 slots" "$(opens $n)" "nothing opens $n's disk any more"; done; }
still() {       # (the master's Tang key comes to it through SSH while it boots: its part is the count of its key slots)
    local n x want; for n in "$@"; do x=$(opens $n); want="password recovery tang 3 slots"; [ $n != sorbet ] || want="password recovery 3 slots"
        is "$want" "$x" "$n's disk opens as before"; done; }

freeze() {
    off $ALL; vh "set -e; cd $D; rm -rf kept; mkdir kept; cp --sparse=always *.img kept/
        umask 077; tar cf $R.net.tar -C $D/ctl net; tar cf $R.ram.tar --exclude='header.*' -C $R ."; check $? "the lab's state is kept"; }
fresh() {       # the network as it was when it was set up, everything on
    off $ALL; vh "set -e; cd $D; rm -f *.img; cp --sparse=always kept/*.img .; rm -rf ctl/net; tar xf $R.net.tar -C ctl; find $R -mindepth 1 -delete; tar xf $R.ram.tar -C $R" || { say "FAIL the kept state"; exit 1; }
    start $ALL; [ "${LAB:-}" != two ] || { local n; for n in $ALL; do wait_for 120 asks_for_it $n; sleep 3; runs $n || type_at $n $R/keys/$n.password; wait_for 200 runs $n || { say "FAIL $n does not start"; exit 1; }; done; return; }
    power_back plum sorbet pear
    # (pear's data disk opens at boot by its line in /etc/crypttab, as on a Debian from install media: Debian 13 reads that file
    # with systemd-cryptsetup, which the Debian installer brings and the build VM above installs. Without it the disk opened only
    # later, and one that comes between the look and pear's turn stops the deletion: two runs of `backupskip` on 25 Dec 2026)
    wait_for 60 on pear 'findmnt -n /mnt/data'
    check $? "pear's data disk is open"; ours; }
power_back() {  # NAME...: they were started: the first one's LUKS password is typed (the Tang servers wait for each other), the rest open by themselves
    local n first=$1; wait_for 120 asks_for_it $first; sleep 3; runs $first || type_at $first $R/keys/$first.password
    for n in "$@"; do wait_for 400 runs $n || { say "FAIL $n does not start"; exit 1; }; done
    wait_for 240 k control pull $F || say "    (the control node does not sync yet)"; }

# ---- the trials: each from the kept state -------------------------------------------------------------------------------------------------
gone() { k delete-network $F "$@"; }          # the command, as it is typed (its answers as options: nobody sits here)
machines_left() { vh "cd $D/ctl && $ENV python3 -c 'import yaml; print(*yaml.safe_load(open(\"$F\"))[\"hosts\"])'"; }
says() { grep -qF -- "$2" "$1"; check $? "it says: $2"; }
all_off() { local n; for n in "$@"; do wait_for 60 is_off $n; check $? "$n has powered off"; done; }
hold() {        # NAME before|after [DEV]: its next luksErase (of DEV) waits there, for a minute, before or after the keys go
    on $1 "mkdir -p /usr/local/sbin; cat > /usr/local/sbin/cryptsetup; chmod 755 /usr/local/sbin/cryptsetup; rm -f /run/held; /usr/local/sbin/cryptsetup --version >/dev/null" <<SH
#!/bin/sh
case "\$*" in luksErase*${3:-}*) ;; *) exec /usr/sbin/cryptsetup "\$@" ;; esac
[ $2 = after ] || { touch /run/held; sleep 60; }
/usr/sbin/cryptsetup "\$@"; rc=\$?
[ $2 = before ] || { sync; touch /run/held; sleep 60; }
exit \$rc
SH
}
cut_at() {      # NAME LOG OPTIONS...: the command, and the power of NAME cut while its erase is held
    local n=$1 log=$2 c; shift 2
    gone "$@" > "$log" 2>&1 </dev/null & c=$!
    wait_for 300 on $n 'test -e /run/held'; check $? "$n was told to erase its disk"
    off $n; wait $c; is 1 $? "the command ends with an error"; tail -n 2 "$log" | sed 's/^/      /'; }

t_words() {
    local log=$LOGS/words.log x; say "words: what is asked before, and what stops it. Nothing may change"
    gone --dry-run > "$log" 2>&1 </dev/null; is 0 $? "the dry run ends well"; sed 's/^/      /' "$log"
    gone --name home > "$log" 2>&1 </dev/null; is 1 $? "without a word on the backup it stops"; says "$log" "say what stays of the network"
    gone --no-backup --name hme > "$log" 2>&1 </dev/null; is 1 $? "with another name it stops"; says "$log" "not confirmed, nothing touched"
    gone --no-backup --yes > "$log" 2>&1 </dev/null; is 1 $? "--yes does not stand for the name"
    gone --name home --backup $D/ctl/net --skip-key > "$log" 2>&1 </dev/null; is 1 $? "no backup into the folder that goes"
    off pear; gone --name home --no-backup > "$log" 2>&1 </dev/null; is 1 $? "with a machine that is off it stops"; says "$log" "--leave pear"; tail -n 1 "$log" | sed 's/^/      /'
    is "sorbet plum pear" "$(machines_left)" "all three are still in the network"; start pear; wait_for 300 runs pear; check $? "pear unlocks through its Tang server and runs"
    still $ALL; }

gone_key() {    # KEY-COMMAND: deleted with a network backup, the recovery key on stdin from KEY-COMMAND on the VM host (it never comes here)
    vh "cd $D/ctl && { $1; } | $ENV $D/ctl/kiwi/bin/kiwi-server delete-network $F --name home --backup $D/ctl/keep --key-stdin"; }
no_key() {      # LOG...: the recovery key is in none of them, and in no file of the controller's network, its backup or its home
    local f; for f in "$@"; do vh "! grep -qF -f $R/recovery" < "$f"; check $? "the recovery key is not in $(basename "$f")"; done
    vh "! grep -rlqF -f $R/recovery $D/ctl/net $D/ctl/keep $D/ctl/home"; check $? "nor in a file of the controller"; }

t_backup() {
    local log=$LOGS/backup.log f; say "backup: the whole path, a network backup kept and checked with the recovery key before the first machine goes"
    vh "rm -rf $D/ctl/keep; mkdir -m 700 $D/ctl/keep"
    gone_key "bin/age-keygen 2>/dev/null | grep -o 'AGE-SECRET-KEY[-A-Z0-9]*'" > "$log.0" 2>&1 </dev/null; is 1 $? "with another key it stops"
    says "$log.0" "not this network's recovery key: nothing was erased"; still $ALL
    is "" "$(vh "ls $D/ctl/keep")" "no network backup was written"
    gone_key "cat $R/recovery" > "$log" 2>&1 </dev/null; is 0 $? "the network is deleted"; sed 's/^/      /' "$log"
    says "$log" "It was checked with the recovery key"
    grep -v "rented servers" "$log" | tail -n 1 | grep -q ": checked with the recovery key$"; check $? "its last line says so"
    no_key "$log.0" "$log"
    all_off $ALL; closed $ALL
    f=$(vh "ls $D/ctl/keep"); [ -n "$f" ]; check $? "the network backup is there ($f)"
    # (a tar of the network's files, each encrypted to the secret store's keys, the recovery key among them)
    vh "cd $D/ctl; set -o pipefail; for m in secrets.age fleet.yaml.age .kiwi-state.json.age; do tar xOf keep/* \$m | bin/age -d -i $R/recovery | wc -c | grep -qvx 0 || exit 1; done
        tar xOf keep/* secrets.age | bin/age -d -i $R/recovery | tar t" > "$LOGS/kept.txt" 2>&1; check $? "the recovery key opens it (a secret store of $(wc -l < "$LOGS/kept.txt") files, the fleet file, the state)"
    gone --name home --no-backup > "$log.2" 2>&1 </dev/null; say "    again: $? $(tail -n 1 "$log.2")"
    start plum; sleep 60; ! runs plum; check $? "started again, plum does not come up"; off plum; }

t_backupskip() {
    local log=$LOGS/backupskip.log; say "backupskip: a network backup kept, the recovery key left out on purpose"
    vh "rm -rf $D/ctl/keep; mkdir -m 700 $D/ctl/keep"
    gone --name home --backup $D/ctl/keep > "$log.0" 2>&1 </dev/null; is 1 $? "a script that says nothing of the key stops"
    says "$log.0" "--skip-key leaves that out"; still $ALL
    gone --name home --backup $D/ctl/keep --skip-key > "$log" 2>&1 </dev/null; is 0 $? "the network is deleted"; sed 's/^/      /' "$log"
    says "$log" "It was not checked with the recovery key"
    grep -v "rented servers" "$log" | tail -n 1 | grep -q ": not checked with the recovery key: this computer does not have it$"; check $? "its last line says so"
    all_off $ALL; closed $ALL; }

t_spaces() {    # (a terminal of its own on the VM host: the question is asked without echo, as a person sees it, each answer after it)
    local log=$LOGS/spaces.log; say "spaces: only spaces at the terminal's question are no key; it asks again, and the end of the input stops it"
    vh "rm -rf $D/ctl/keep; mkdir -m 700 $D/ctl/keep"
    vh "cd $D/ctl && $ENV python3 - $D/ctl/kiwi/bin/kiwi-server delete-network $F --name home --backup $D/ctl/keep" > "$log" 2>&1 <<'PY'
import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], sys.argv[1:])
said, sent, answers = b"", 0, [b"   \n", b"\x04"]       # (only spaces, then Ctrl+D)
while True:
    try:
        got = os.read(fd, 4096)
    except OSError:
        break
    if not got:
        break
    said += got
    sys.stdout.buffer.write(got)
    sys.stdout.flush()
    if sent < len(answers) and said.count(b"Enter alone skips this): ") > sent:     # (getpass has turned the echo off by then)
        os.write(fd, answers[sent])
        sent += 1
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
PY
    is 1 $? "it stops"; sed 's/^/      /' "$log"
    is 2 "$(grep -o "Recovery key, to check that it opens the network backup" "$log" | wc -l)" "asked again after the spaces"
    says "$log" "that is not this network's recovery key. Type it again, or press Enter alone to go on without it"
    says "$log" "no recovery key given: nothing was erased"
    is "" "$(vh "ls $D/ctl/keep")" "no network backup was written"; still $ALL; }

t_cuts() {
    local log=$LOGS/cuts.log; say "cuts: the power goes before the first machine, between two, and at the control node; the same command goes on"
    hold pear before; cut_at pear "$log.1" --name home --no-backup; still pear plum sorbet
    start pear; wait_for 300 runs pear; check $? "pear runs again"
    # between two machines: pear is gone, then the whole site and the controller lose their power before the master's turn
    hold sorbet before; cut_at sorbet "$log.2" --name home --no-backup; off plum; closed pear; still plum sorbet
    start plum sorbet; power_back plum sorbet; is "sorbet plum" "$(machines_left)" "a smaller network is left"
    on sorbet "wg show all allowed-ips 2>/dev/null; podman exec km-vpn-server wg show all allowed-ips 2>/dev/null; grep -rl pear /etc/kiwi-server /home/*/.ssh /etc/ssh 2>/dev/null; true" > "$LOGS/master-holds.txt" 2>&1; sed 's/^/      /' "$LOGS/master-holds.txt" | head -n 20
    # the control node: before its keys go
    hold plum before; cut_at plum "$log.3" --name home --no-backup; closed sorbet; still plum
    start plum; typed plum; check $? "plum runs again, its LUKS password typed: its Tang server is gone"
    wait_for 240 k control pull $F; check $? "the control node answers again"      # (before, its name led to another host's certificate)
    gone --name home --no-backup > "$log.4" 2>&1 </dev/null; is 0 $? "the same command ends it"; tail -n 4 "$log.4" | sed 's/^/      /'
    all_off $ALL; closed $ALL; }

t_answer() {
    local log=$LOGS/answer.log; say "answer: the power goes at the control node after its keys are gone, before it answers"
    hold plum after; cut_at plum "$log.1" --name home --no-backup; closed $ALL
    gone --name home --no-backup > "$log.2" 2>&1 </dev/null; is 1 $? "the same command again stops"; tail -n 3 "$log.2" | sed 's/^/      /'
    says "$log.2" "plum was told to erase its disks"; says "$log.2" "--leave plum"
    gone --name home --no-backup --leave plum > "$log.3" 2>&1 </dev/null; is 0 $? "with --leave plum it ends"; tail -n 3 "$log.3" | sed 's/^/      /'
    says "$log.3" "The erase of plum is not confirmed"; }

cut_ssh() {     # NAME N SECONDS: from its Nth look on (the list of its disks, blkid), new SSH connections to it are dropped for SECONDS; open ones go on
    on $1 "mkdir -p /usr/local/sbin; echo $2 > /run/looks-left; rm -f /run/ssh-cut; cat > /usr/local/sbin/blkid; chmod 755 /usr/local/sbin/blkid" <<SH
#!/bin/sh
if [ "\$*" = "-c /dev/null -o device" ] && [ -s /run/looks-left ]; then
    n=\$((\$(cat /run/looks-left) - 1)); echo \$n > /run/looks-left
    [ \$n != 0 ] || { rm -f /run/looks-left; setsid sh -c 'printf "%s\n" "table inet cutlab { chain cut { type filter hook input priority -10; tcp dport 22 ct state new drop; }; }" | nft -f - && touch /run/ssh-cut
        sleep $3; nft delete table inet cutlab; rm -f /run/ssh-cut' </dev/null >/dev/null 2>&1 & }
fi
exec /usr/sbin/blkid "\$@"
SH
}
state_of() { vh "cd $D/ctl && $ENV python3 -c 'import json; s = json.load(open(\"net/.kiwi-state.json\")); print(\"erase\", sorted((s.get(\"erase\") or {}).items()), \"off\", sorted(s.get(\"off\") or {}))'"; }

t_unreached() {
    local log=$LOGS/unreached.log; say "unreached: no SSH connection to the control node opens right before its erase; nothing is noted as told, the same command goes on"
    cut_ssh plum 3 240        # (its looks: the first question, the one right before the last ones, and the erase's own)
    gone --name home --no-backup > "$log.1" 2>&1 </dev/null; is 1 $? "the command stops at plum"; grep -E "not reached|Asked again|plum" "$log.1" | tail -n 6 | sed 's/^/      /'
    says "$log.1" "plum was not reached"; ! grep -q "plum was told to erase" "$log.1"; check $? "it does not say that plum was told"
    state_of | sed 's/^/      /'; ! state_of | grep -q "'plum'"; check $? "no record and no off mark of plum"
    closed sorbet pear; still plum
    sleep 200; wait_for 120 runs plum; check $? "plum answers again"
    gone --name home --no-backup > "$log.2" 2>&1 </dev/null; is 0 $? "the same command ends it"; tail -n 4 "$log.2" | sed 's/^/      /'
    says "$log.2" "the last master is erased: nothing joins the network any more"
    all_off $ALL; closed $ALL; }

dash_heredoc() {        # the outside review's claim 6.1, on a Debian machine of the lab: a value put into a here-doc is not run
    on pear 'rm -f /tmp/p1 /tmp/p2; cat > /tmp/dh.sh; dash /tmp/dh.sh; ls /tmp/p1 /tmp/p2 2>&1; readlink -f /bin/sh; rm -f /tmp/dh.sh' <<'X'
mounts='/dev/vda1 /media/$(touch /tmp/p1)
/dev/vdb1 /x/`touch /tmp/p2`'
while read -r src at; do echo "[$src] [$at]"; done <<EOF
$mounts
EOF
X
}

t_left() {
    local log=$LOGS/left.log; say "left: a machine that is off, named to be left out"
    off pear; gone --name home --no-backup --leave pear > "$log" 2>&1 </dev/null; is 0 $? "the rest is deleted"; sed 's/^/      /' "$log"
    all_off plum sorbet; closed plum sorbet; still pear; }

# ---- one machine: Remove and erase --------------------------------------------------------------------------------------------------------
question() {    # (synced first: what this controller changed the control node knows only then)
    [ "${LAB:-}" = two ] || k control push $F </dev/null > "$LOGS/push.log" 2>&1
    k remove $F pear --erase --dry-run --porcelain </dev/null 2>"$LOGS/question.err" > "$LOGS/question.json"; check $? "it says what is on pear"
    python3 - "$LOGS/question.json" <<'PY'
import json, sys
q = json.load(open(sys.argv[1]))
print("      can be erased:", not q["can"] or q["can"])
for d in q["disks"]: print("      shown: %(what)s %(dev)s %(at)s %(size)s: %(fate)s" % d)
for x in q["lost"]: print("      only there: %(what)s (%(why)s)" % x)
PY
    SEEN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["seen"])' "$LOGS/question.json")
    LOSE=$(python3 -c 'import json,sys; print(",".join(x["what"] for x in json.load(open(sys.argv[1]))["lost"]))' "$LOGS/question.json"); }
erase_pear() { k remove $F pear --erase pear --seen "$SEEN" --lose "$LOSE"; }
foreign() {     # a LUKS disk and a plain one of somebody's own, made on the VM host and plugged in while pear runs
    vh "set -e; cd $D; rm -f usb.img plain.img; truncate -s 64M usb.img; truncate -s 64M plain.img; umask 077; head -c 24 /dev/urandom | base64 -w0 > $R/keys/usb
        /usr/sbin/cryptsetup luksFormat -q --pbkdf-memory 65536 --key-file $R/keys/usb usb.img; /usr/sbin/mkfs.ext4 -q plain.img
        sha256sum usb.img plain.img > $R/keys/foreign.sha
        $V attach-disk $N-pear $D/usb.img vdc --targetbus virtio --serial somebodys --driver qemu --subdriver raw --live >/dev/null
        $V attach-disk $N-pear $D/plain.img vdd --targetbus virtio --serial plainone --driver qemu --subdriver raw --live >/dev/null"
    check $? "two disks are plugged in after the list was shown: one with LUKS, one plain"; sleep 3
    on pear 'lsblk -rno NAME,SIZE,FSTYPE /dev/vdc /dev/vdd' | sed 's/^/      /'; }
unchanged() { vh "cd $D && sha256sum -c --quiet $R/keys/foreign.sha"; check $? "both files on the VM host are bit for bit as before"
    vh "/usr/sbin/cryptsetup open --test-passphrase --key-file $R/keys/usb $D/usb.img"; check $? "the LUKS one opens with its own key"; }
header() {      # FILE OFFSET-IN-SECTORS: what is left in this LUKS header, read on the VM host: slots, tokens, and its key material
    vh "cd $D; s=$2; [ \"\$s\" != part ] || s=\$(partx -g -o START -n 3 $1 | tr -d ' '); umask 077; dd if=$1 of=$R/h bs=1M skip=\$((s / 2048)) count=17 status=none
        /usr/sbin/cryptsetup luksDump $R/h | awk '/^Keyslots:/{k=1} /^Tokens:/{k=2} /^Digests:/{k=3} k==1&&/^ +[0-9]+: /{a++} k==2&&/^ +[0-9]+: /{b++} END{printf \"key slots %d, tokens %d, \", a, b}'
        printf 'key material: %s bytes that are not zero of %s, sum %s\n' \$(dd if=$R/h bs=1024 skip=32 count=16352 status=none | tr -d '\\000' | wc -c) \$((16352 * 1024)) \$(dd if=$R/h bs=1024 skip=32 count=16352 status=none | sha256sum | cut -c1-12); rm -f $R/h"; }

material() {    # FILE KEY...: the slots of the header from before (the kept image) put back over what is on the disk now: do the old keys open it?
    local f=$1; shift
    vh "cd $D; umask 077; s=0; [ $f != pear.img ] || s=\$(partx -g -o START -n 3 $f | tr -d ' '); s=\$((s / 2048))
        dd if=$f of=$R/now bs=1M skip=\$s count=17 status=none; dd if=kept/$f of=$R/old bs=1M skip=\$s count=17 status=none
        cp $R/old $R/mixed; dd if=$R/now of=$R/mixed bs=1024 skip=32 seek=32 count=16352 conv=notrunc status=none
        for k in $*; do for h in old mixed; do /usr/sbin/cryptsetup open --test-passphrase --key-file $R/keys/\$k $R/\$h 2>/dev/null && printf '%s:%s ' \$h \$k; done; done
        for a in \$(/usr/sbin/cryptsetup luksDump $R/old | awk '/^Tokens:/{exit} /Area offset:/{sub(/.*offset:/, \"\"); print \$1 / 1024}'); do
            printf 'same bytes in the slot at %s KiB: %s of 258048; ' \$a \$((258048 - \$(cmp -l -n 258048 -i \$((a * 1024)) $R/old $R/now | wc -l))); done; echo; rm -f $R/old $R/now $R/mixed"; }

t_erase() {
    local log=$LOGS/erase.log; say "erase: pear with its system disk and a listed data disk; two more disks come after the list"
    question; is "password recovery tang 3 slots" "$(opens pear)" "before: the system disk"; is "key 1 slots" "$(opens_data)" "before: the data disk"
    say "    system header before: $(header pear.img part)"; say "    data header before:   $(header pear-data.img 0)"
    foreign
    erase_pear > "$log" 2>&1 </dev/null; is 0 $? "Remove and erase ends well"; sed 's/^/      /' "$log"
    all_off pear
    is "0 slots" "$(opens pear)" "the system disk: neither its LUKS password nor the recovery key nor Tang's answer opens it"
    is "0 slots" "$(opens_data)" "the data disk: its key does not open it"
    say "    system header after:  $(header pear.img part)"; say "    data header after:    $(header pear-data.img 0)"
    say "    system disk, with the header from before: $(material pear.img pear.password pear.recovery pear.tang)"
    say "    data disk, with the header from before:   $(material pear-data.img data)"
    unchanged; grep -q "vdc\|LUKS disk" "$log"; check $? "the LUKS one is named"; grep -q "vdd" "$log"; check $? "the plain one is named"
    is "sorbet plum" "$(machines_left)" "pear is out of the network"
    start pear; sleep 45; ! runs pear; check $? "started again, pear does not come up"; off pear; }

cut_pear() {    # LOG: Remove and erase, and pear's power cut while its erase is held
    { erase_pear > "$1" 2>&1 </dev/null; echo "ends with $?" >> "$1"; } & local c=$!
    wait_for 200 on pear 'test -e /run/held'; check $? "pear is held in its erase"; off pear; wait $c; say "    the command says:"; tail -n 3 "$1" | sed 's/^/      /'; }
t_erasecut() {
    local log=$LOGS/erasecut.log; say "erasecut: the power goes before the first key, then between the data disk and the system disk; the same command each time"
    question; hold pear before; cut_pear "$log.1"
    still pear; is "key 1 slots" "$(opens_data)" "the data disk opens as before"
    start pear; wait_for 300 runs pear; check $? "pear unlocks through its Tang server and runs"; wait_for 120 on pear 'findmnt /mnt/data'; check $? "its data disk is mounted"
    question; hold pear after; cut_pear "$log.2"
    is "0 slots" "$(opens_data)" "nothing opens the data disk"; still pear
    is "sorbet plum pear" "$(machines_left)" "pear is still in the network"
    start pear; wait_for 300 runs pear; check $? "pear starts all the same: its system disk is the last one"
    on pear 'ls -la --time-style=full-iso /etc/crypttab /etc/fstab; grep kiwi-data /etc/crypttab; journalctl -b --no-pager | grep -iE "kiwi-agent|role|crypt|vdb|mnt-data" | tail -n 40' > "$LOGS/erasecut.pear1" 2>&1
    question
    on pear 'ls -la --time-style=full-iso /etc/crypttab /etc/fstab; grep kiwi-data /etc/crypttab; journalctl -b --no-pager | grep -iE "kiwi-agent|role|crypt|vdb|mnt-data" | tail -n 60; ls -la --time-style=full-iso /var/log/kiwi* /var/lib/kiwi-server | tail -n 30' > "$LOGS/erasecut.pear2" 2>&1
    erase_pear > "$log.3" 2>&1 </dev/null; is 0 $? "the same command ends it"; grep -E "keys of|erased and out" "$log.3" | sed 's/^/      /'
    all_off pear; is "0 slots" "$(opens pear)" "nothing opens the system disk"; is "0 slots" "$(opens_data)" "nothing opens the data disk"
    is "sorbet plum" "$(machines_left)" "pear is out of the network"; }
t_erasecut2() {
    local log=$LOGS/erasecut2.log; say "erasecut2: the power goes after the last key, before pear says so"
    question; hold pear after vda; cut_pear "$log.1"
    is "0 slots" "$(opens pear)" "nothing opens the system disk"; is "0 slots" "$(opens_data)" "nothing opens the data disk"
    start pear; sleep 60; ! runs pear; check $? "pear does not start any more"
    question; erase_pear > "$log.2" 2>&1 </dev/null; echo "ends with $?" >> "$log.2"; say "    the same command, pear silent:"; tail -n 3 "$log.2" | sed 's/^/      /'; off pear
    k remove $F pear --yes > "$log.3" 2>&1 </dev/null; is 0 $? "Remove takes it out"; is "sorbet plum" "$(machines_left)" "pear is out of the network"; }

trial() {
    local t; [ $# -gt 0 ] || set -- words backup backupskip spaces cuts answer left
    for t in "$@"; do fresh; "t_$t"; done; }

up() {
    vh "$V net-info $N" >/dev/null 2>&1 && { echo "the lab stands already: down first" >&2; exit 2; }
    controller; lab_net; data; disks; machines
    [ "${LAB:-}" != two ] || { two_masters; copy_passwords; freeze; return; }
    network; keys; still $ALL; freeze; }
copy_passwords() { local n; vh "umask 077; mkdir -p $R/keys"; for n in $ALL; do vh "umask 077; tr -d '\n' < $D/ctl/net/secrets/luks/$n.key > $R/keys/$n.password; [ -s $R/keys/$n.password ]"; check $? "$n has a LUKS password of its own"; done; }

case ${1:-} in
all) up; [ $fails = 0 ] && { trial; down; } ;;
trial) shift; trial "$@" ;;
up) up ;;
down) down ;;
code) code ;;
on) shift; on "$@" ;;
kiwi) shift; k "$@" ;;
start|off|network|two_masters|copy_passwords|first_push|keys|still|closed|opens|freeze|fresh|dash_heredoc) "$@" ;;
*) echo "all | up | trial [NAME...] | down | code | on NAME COMMAND | kiwi ARGS" >&2; exit 2 ;;
esac
say "$fails failed"; [ $fails = 0 ]; exit
}
