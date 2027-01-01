#!/usr/bin/env bash
# Linked networks that have everything in common (backlog 797): the domain `home`, the network name, the folder, the VPN
# subnet, the machines' names. One VM on the lab's host holds it all and is the Internet, the routers and the administrators'
# computer; the networks' machines are VMs in it (nested KVM), so the lab's limits count one VM.
#
#   networks a, b: each the master `tarte` and the node `quince` (Pastebin, shared; 2FAuth, not); c: the same with a VPN subnet of its own
#   198.51.100.0/24 the Internet with the masters, 10.88.1.0/24 .2 .3 the sites behind NAT: nothing enters a site from outside
#   a device of each network is a network namespace in the VM (dev-a, dev-b, dev-c), which trusts its own network's CA alone
#
#   tests/drills/two-names.sh host               the VM (4 threads, 6 GB, 14 GB of disk) and what it needs
#   tests/drills/two-names.sh code               kiwi-server of this checkout into it (KM=CHECKOUT: with that kiwi-modules)
#   tests/drills/two-names.sh machines NAME...   am an bm bn cm cn: Debian 13 VMs
#   tests/drills/two-names.sh network a|b|c      the first-run questions, the master and the node adopted, a device
#   tests/drills/two-names.sh link one|files     a and b linked: on one computer, or by link files as two admins do; b (and a) share
#   tests/drills/two-names.sh check [X Y]        what the devices of X and Y (a b) reach of the other network, and what not
#   tests/drills/two-names.sh unlink [X Y]       the link ended on both sides, and what is left
#   tests/drills/two-names.sh reboot             both masters restarted: seconds until the link and the names are back
#   tests/drills/two-names.sh container          both VPN servers' containers restarted: the kernel settings inside, seconds until the names are back
#   tests/drills/two-names.sh docker             both masters changed from Podman to Docker
#   tests/drills/two-names.sh three              a linked to b and to c (link one a c first): who opens whose page
#   tests/drills/two-names.sh ca a|b             a new CA for that network, applied, finished; the names after each step
#   tests/drills/two-names.sh control a|b        that network gets a control node (this checkout) on its node
#   tests/drills/two-names.sh cloud a|b|c [IMAGES-FROM [LINKED]]   a Nextcloud on the network's node, with an account in it, open to the other network
#   tests/drills/two-names.sh kept make|open|ended|gone  shares that last: made, read, looked at after `unlink`, ended; `clouds` says which names both Nextclouds have
#   tests/drills/two-names.sh owner MACHINE      its 2FAuth, where another user has the ID 1000: the folders' owners, after an apply and a restart too
#   tests/drills/two-names.sh same               a second apply of both nodes changes nothing of their Nextclouds
#   tests/drills/two-names.sh share a|b|c [json|form [OTHER]]   that network's person shares a folder with the other's, who reads and writes in it, also once the token has run out
#   tests/drills/two-names.sh kiwi NET ARGS... | on NET-MACHINE CMD | dev NET CMD | sh CMD | status | down
#
# Lab on VMHOST (default lemlab: ~/kiwi-dev/LEM-LAB.md). Test values only: the lab's key in this computer's RAM, the networks'
# secrets in the VM. Nothing of them is printed, and no kiwi-server command of a made-up network runs on this computer.
set -u
{
top=$(cd "$(dirname "$0")/../.." && pwd)
export PATH=$HOME/kiwi-dev/lem-lab/bin:$PATH
VMHOST=${VMHOST:-lemlab} N=${N:-u797}
D=/mnt/nvme_2tb/share/virt/$N IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab HOST=10.97.0.10
K=${XDG_RUNTIME_DIR:?}/$N TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
LOGS=${LOGS:-$HOME/kiwi-dev/h-797/logs}; mkdir -p "$LOGS"; mkdir -p -m 700 "$K"
V="virsh -c qemu:///system"
[ $VMHOST != lemlab ] || { sed "s#^\( *ControlPath\).*#\1 $K/c-%C#" "$HOME/kiwi-dev/lem-lab/ssh.conf" > "$K/ssh.conf"; ssh() { /usr/bin/ssh -F "$K/ssh.conf" "$@"; }; SSHCONF="-F $K/ssh.conf"; }
declare -A IP=([am]=198.51.100.10 [bm]=198.51.100.20 [cm]=198.51.100.30 [an]=10.88.1.11 [bn]=10.88.2.11 [cn]=10.88.3.11)
declare -A MB=([am]=${MASTER_MB:-1100} [bm]=${MASTER_MB:-1100} [cm]=${MASTER_MB:-1200} [an]=${NODE_MB:-1100} [bn]=${NODE_MB:-1100} [cn]=900)
declare -A MESH=([a]=10.77.0.0/16 [b]=10.77.0.0/16 [c]=10.78.0.0/16)
M=tarte W=quince DOMAIN=home
declare -A WHO=([a]=nora [b]=sara [c]=mia)      # the person of each network
dom() { [ $1 = c ] && echo "${DOMAIN_C:-$DOMAIN}" || echo $DOMAIN; }    # NETWORK: its domain; DOMAIN_C=south.internal: c has another one than a and b
app() { echo paste.$W; }              # NETWORK: its shared page
all_of() { echo ${1}m ${1}n; }        # NETWORK: its machines
fails=0 passes=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; passes=$((passes + 1)); else say "FAIL $2"; fails=$((fails + 1)); return 1; fi; }
vh() { ssh -o ConnectTimeout=15 "$VMHOST" "$@"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 2; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=6"
h() { ${SSH/#ssh/ssh ${SSHCONF:-}} -o ProxyJump=$VMHOST -o ControlMaster=auto -o ControlPersist=10m -o ControlPath="$K/h-%C" -i "$K/lab" -o UserKnownHostsFile="$K/known" -o StrictHostKeyChecking=accept-new "root@$HOST" "$*"; }
fleet() { echo "/home/anna/$1/kiwi/fleet.yaml"; }       # (each in a folder called kiwi, as a second administrator's would be)
adm() { h "cd /home/anna && runuser -u anna -- env HOME=/home/anna XDG_CONFIG_HOME=/home/anna/.config XDG_RUNTIME_DIR=/run/anna PATH=/home/anna/bin:/usr/local/bin:/usr/bin:/bin $*"; }
k() { adm "/opt/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }
on() {          # MACHINE COMMAND: as root on it, by its network's own SSH key
    local m=$1 f=/home/anna/${1:0:1}/kiwi; shift
    h "runuser -u anna -- $SSH -i $f/secrets/admin_ed25519 -o UserKnownHostsFile=$f/secrets/known_hosts core@${IP[$m]} $(printf %q "sudo bash -c $(printf %q "$*")")"; }
dev() { local n=$1; shift; h "ip netns exec dev-$n bash -c $(printf %q "$*")"; }
answers() { h "timeout 6 bash -c 'exec 3<>/dev/tcp/$1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; }
tree() {        # this checkout as a tar (KM=CHECKOUT: with the modules of a kiwi-modules checkout, before they are vendored here)
    local d; d=$(mktemp -d -p "$LOGS"); chmod 755 "$d"; (cd "$top" && git ls-files -z -- . "$@" | tar c --null -T - 2>/dev/null) | tar x -C "$d"
    [ -z "${KM:-}" ] || { rm -rf "$d/modules" "$d/lib/kiwimodules"; (cd "$KM" && tar c --exclude __pycache__ modules lib/kiwimodules) | tar x -C "$d"; }
    tar c -C "$d" .; rm -rf "$d"; }
code() { tree | h 'rm -rf /opt/kiwi; mkdir -p /opt/kiwi; tar x -C /opt/kiwi --no-same-owner'; }
t_code() { local n; code; k --version; check $? "kiwi-server of this checkout runs in the lab's VM"
    for n in a b; do adm "grep -qs 'modules:.*control' $(fleet $n)" || continue; own_control $n && open_control $n; check $? "$n's control node runs it too, its store open"; done; }

t_host() {
    [ -s "$K/lab" ] || { ssh-keygen -q -t ed25519 -N '' -C $N -f "$K/lab"; : > "$K/known"; }
    if ! vh "$V dominfo $N-host" >/dev/null 2>&1; then
        "$HOME/kiwi-dev/tools/lemroom.sh" 4 6 || { say "FAIL no room"; exit 1; }
        vh "mkdir -p $D; $V net-info $N-net >/dev/null 2>&1 || { cat > $D/net.xml; $V net-define $D/net.xml && $V net-start $N-net; }" <<XML || { say "FAIL $N-net"; exit 1; }
<network><name>$N-net</name><forward mode='nat'/><bridge name='virbr-$N' stp='on' delay='0'/><ip address='${HOST%.*}.1' netmask='255.255.255.0'/></network>
XML
        vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 root.qcow2; qemu-img resize -q root.qcow2 4G; qemu-img create -q -f qcow2 vms.qcow2 10G; cp $IMAGES/debian-13.qcow2 base.qcow2
            rm -rf seed; mkdir seed; cd seed; printf 'instance-id: $N-host\nlocal-hostname: lab\n' > meta-data
            { printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n'; sed 's/^/  - /'; } > user-data
            printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [$HOST/24]\n    routes: [{to: default, via: ${HOST%.*}.1}]\n    nameservers: {addresses: [${HOST%.*}.1]}\n' > network-config
            xorriso -as mkisofs -quiet -output ../seed.iso -volid cidata -joliet -rock user-data meta-data network-config
            virt-install --connect qemu:///system --name $N-host --memory 6144 --vcpus 4 --cpu host-passthrough --osinfo linux2022 --graphics none --noautoconsole --import \
                --disk path=$D/root.qcow2,bus=virtio,discard=unmap --disk path=$D/vms.qcow2,bus=virtio,discard=unmap --disk path=$D/seed.iso,device=cdrom \
                --network network=$N-net,model=virtio >/dev/null" < "$K/lab.pub" || { say "FAIL the VM $N-host"; exit 1; }
    fi
    wait_for 180 h true; check $? "the lab's VM answers" || exit 1
    # (the machines' base image, given to the VM only once it is up: it has the same file system IDs as its own disk)
    h 'test -s /vms/base.qcow2 || test -b /dev/vdc' || vh "$V attach-disk $N-host $D/base.qcow2 vdc --driver qemu --subdriver qcow2 --mode readonly >/dev/null"
    h 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        apt-get -qq update; apt-get -qq install -y --no-install-recommends qemu-system-x86 qemu-utils btrfs-progs python3-yaml python3-jinja2 openssl xorriso cpio curl xz-utils wireguard-tools rsync git sudo dnsutils netcat-openbsd nftables iproute2 iputils-ping zstd >/dev/null
        apt-get clean
        # the machines disks: compressed, one base image under all; memory pages that are the same are kept once; what is over goes to compressed memory
        grep -q " /vms " /proc/mounts || { blkid /dev/vdb >/dev/null || mkfs.btrfs -q /dev/vdb; mkdir -p /vms; mount -o compress-force=zstd:3,noatime,discard=async /dev/vdb /vms; echo "/dev/vdb /vms btrfs compress-force=zstd:3,noatime,discard=async 0 0" >> /etc/fstab; }
        [ -s /vms/base.qcow2 ] || qemu-img convert -O qcow2 /dev/vdc /vms/base.qcow2
        cat > /etc/tmpfiles.d/adm.conf <<X
d /run/anna 0700 anna anna -
w /sys/kernel/mm/ksm/run - - - - 1
w /sys/kernel/mm/ksm/pages_to_scan - - - - 1000
X
        cat > /etc/sysctl.d/90-lab.conf <<X
net.ipv4.ip_forward = 1
vm.swappiness = 100
X
        sysctl -q --system
        [ -e /swap/f ] || { mkdir -p /swap; modprobe zram; }
        cat > /etc/systemd/system/lab-net.service <<X
[Unit]
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/lab-net
[Install]
WantedBy=multi-user.target
X
        cat > /usr/local/sbin/lab-net <<"X"
#!/bin/bash
# the bridges of the Internet and of the sites, and the way between them: a site gets out by NAT and nothing gets in
for b in out:198.51.100 a:10.88.1 b:10.88.2 c:10.88.3; do ip link add br-${b%:*} type bridge 2>/dev/null; ip addr replace ${b#*:}.1/24 dev br-${b%:*}; ip link set br-${b%:*} up; done
[ -e /dev/zram0 ] || modprobe zram; if ! grep -q zram0 /proc/swaps; then echo zstd > /sys/block/zram0/comp_algorithm; echo 3G > /sys/block/zram0/disksize; mkswap -q /dev/zram0; swapon -p 100 /dev/zram0; fi
nft -f - <<NFT
table ip lab
delete table ip lab
table ip lab {
  chain lab_dns { type nat hook prerouting priority dstnat; ip daddr { 198.51.100.1, 10.88.1.1, 10.88.2.1, 10.88.3.1 } meta l4proto { tcp, udp } th dport 53 dnat to 10.97.0.1; }
  chain lab_post { type nat hook postrouting priority srcnat; ip saddr 10.88.0.0/16 oifname { "br-out", "e*" } masquerade; ip saddr 198.51.100.0/24 oifname "e*" masquerade; }
  chain lab_fwd { type filter hook forward priority 0; ct state established,related accept; oifname { "br-a", "br-b", "br-c" } drop; }
}
NFT
X
        cat > /etc/systemd/system/vm@.service <<"X"
[Unit]
After=lab-net.service vms.mount
[Service]
EnvironmentFile=/vms/%i.env
ExecStart=/usr/bin/qemu-system-x86_64 -name %i -machine q35,accel=kvm,mem-merge=on -cpu host -smp 2 -m ${MB} -display none -serial file:/run/vm-%i.log -device virtio-balloon-pci,free-page-reporting=on -drive file=/vms/%i.qcow2,if=virtio,discard=unmap,cache=writeback -drive file=/vms/seed-%i.iso,if=virtio,format=raw,readonly=on -netdev tap,id=n0,ifname=tap-%i,script=/usr/local/sbin/lab-tap,downscript=no -device virtio-net-pci,netdev=n0,mac=${MAC} -device virtio-rng-pci
X
        printf "#!/bin/bash\n. /vms/\${1#tap-}.env; ip link set \$1 master br-\$NET up\n" > /usr/local/sbin/lab-tap
        chmod 755 /usr/local/sbin/lab-net /usr/local/sbin/lab-tap
        id anna >/dev/null 2>&1 || useradd -m -s /bin/bash anna
        mkdir -p /home/anna/bin; [ -s /home/anna/.ssh/id_ed25519 ] || runuser -u anna -- ssh-keygen -q -t ed25519 -N "" -C anna -f /home/anna/.ssh/id_ed25519
        cat > /home/anna/bin/secret-tool <<"X"
#!/bin/sh
# the lab keyring: a file for each key, in RAM
d=$XDG_RUNTIME_DIR/keyring; umask 077; mkdir -p "$d"; what=$1; for id; do :; done; f=$d/$(printf %s "$id" | tr / _)
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
X
        chmod 755 /home/anna/bin/secret-tool; chown -R anna: /home/anna; systemd-tmpfiles --create /etc/tmpfiles.d/adm.conf || true
        systemctl daemon-reload; systemctl enable -q --now lab-net.service' > "$LOGS/host.log" 2>&1; check $? "it has what kiwi-server and its machines need"
    (cd "$TOOLS" && tar c age age-keygen) | h 'tar x -C /usr/local/bin --no-same-owner && chmod 755 /usr/local/bin/age*'
    vh "! $V domblklist $N-host | grep -q vdc || { $V detach-disk $N-host vdc >/dev/null; sleep 2; rm -f $D/base.qcow2; }"
    t_code; h 'ls -l /dev/kvm; free -m; df -h / /vms; cat /sys/kernel/mm/ksm/run; swapon --show'; }

t_machines() {  # Debian 13 as a hoster or a stick leaves it; the lab's key and the administrators' computer's log in as root
    local m a; for m; do a=${IP[$m]}
        h "set -e; cd /vms; [ -s $m.qcow2 ] || { qemu-img create -q -f qcow2 -b base.qcow2 -F qcow2 $m.qcow2 20G; mkdir -p seed-$m; cd seed-$m
            printf 'instance-id: $m\nlocal-hostname: $([ ${m:1} = m ] && echo $M || echo $W)\n' > meta-data
            { printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n'; sed 's/^/  - /' /home/anna/.ssh/id_ed25519.pub /root/.ssh/authorized_keys; } > user-data
        $(cat "$top/tests/drills/seed-host-key.sh")
        cp fingerprint /vms/$m.fp
            printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [$a/24]\n    routes: [{to: default, via: ${a%.*}.1}]\n    nameservers: {addresses: [${a%.*}.1]}\n' > network-config
            xorriso -as mkisofs -quiet -output ../seed-$m.iso -volid cidata -joliet -rock user-data meta-data network-config 2>/dev/null; cd ..; rm -rf seed-$m; }
            printf 'MB=${MB[$m]}\nMAC=52:54:00:79:70:$(printf %02x $((16 * (${#MB[@]} + 1) + ${a##*.} + $(echo ${a%.*} | cut -d. -f3))))\nNET=$([ ${m:1} = m ] && echo out || echo ${m:0:1})\n' > $m.env; systemctl start vm@$m" || { check 1 "$m starts"; exit 1; }
        wait_for 240 answers "$a"; check $? "$m answers at $a"; h "ssh-keygen -q -f /run/anna/first -R $a 2>/dev/null; chown anna: /run/anna/first 2>/dev/null"     # (made anew: a new host key)
        # (Debian's cloud image has a user with the ID 1000: core gets 1001, and 2FAuth, which runs as 1000, starts since kiwi-modules' authenticator 1.0.4)
        h "runuser -u anna -- ssh -o BatchMode=yes -o LogLevel=ERROR -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/run/anna/first root@$a 'cloud-init status --wait >/dev/null; id -u debian | grep -qx 1000'"; check $? "$m has another user at the ID 1000"; done; }

images() {      # FROM TO: what FROM has and TO will need, inside the lab and not from the Internet again
    h "S='ssh -o BatchMode=yes -o LogLevel=ERROR -o IdentitiesOnly=yes'; F=/home/anna/${1:0:1}/kiwi; Q=\"runuser -u anna -- \$S -i \$F/secrets/admin_ed25519 -o UserKnownHostsFile=\$F/secrets/known_hosts core@${IP[$1]} sudo\"
        T=\"runuser -u anna -- \$S -i /home/anna/.ssh/id_ed25519 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/run/anna/first root@${IP[$2]}\"
        \$T 'command -v podman >/dev/null || { cloud-init status --wait >/dev/null; apt-get -qq update; DEBIAN_FRONTEND=noninteractive apt-get -qq install -y podman >/dev/null 2>&1; }' </dev/null
        for i in \$(\$Q podman images --format {{.Repository}}:{{.Tag}} </dev/null | grep -v none); do \$T podman image exists \$i </dev/null || \$Q podman save -q \$i </dev/null | \$T podman load -q >/dev/null; done
        \$T 'rm -rf /var/tmp/podman* /var/tmp/storage*; fstrim /' </dev/null"; check $? "$2 has the images of $1"; }

t_network() {   # NETWORK [IMAGES-FROM]
    local n=$1 from=${2:-} f; f=$(fleet $n)
    if ! adm "test -s $f"; then
        adm "tee /home/anna/answers-$n.json >/dev/null" <<JSON
{"network_label": "Berg", "domain": "$(dom $n)", "mesh": "${MESH[$n]}", "timezone": "Etc/UTC", "keyboard": "us", "locale": "en_US.UTF-8", "admin_account": "anna",
 "master_where": "vps", "master_name": "$M", "master_address": "${IP[${n}m]}", "exit": "direct", "nodes": [], "backup": "later"}
JSON
        adm "mkdir -p ${f%/*}"; k init $f --answers /home/anna/answers-$n.json 2>&1 | grep -v AGE-SECRET-KEY > "$LOGS/init-$n.log"
        # (a rented server that runs Debian already, its disk plain and accepted as it is)
        adm "sed -i 's/^    target: debian/&\n    quiet: [disk-plain]/; s/^      encrypt: true/      encrypt: false/' $f"
        adm "grep -q disk-plain $f"; check $? "$n: the first-run questions make the network" || exit 1
    fi
    [ -z "$from" ] || images ${from}m ${n}m
    k adopt $f $M --as "root@${IP[${n}m]}" --new-host-key --fingerprint "$(h "cat /vms/${n}m.fp")" > "$LOGS/adopt-${n}m.log" 2>&1 </dev/null; check $? "$n: the master $M is adopted" || exit 1
    adm "grep -q '^  $W:' $f || cat >> $f" <<YAML
  $W:
    role: node
    target: debian
    node:
      preset: minimal
      modules: [mesh, reverse-proxy, paste, authenticator]
      paste: { title: "Paste of $n" }
    network: { dhcp: false, address: ${IP[${n}n]}/24, gateway: ${IP[${n}n]%.*}.1 }
    quiet: [disk-plain]
YAML
    [ -z "$from" ] || images ${from}n ${n}n
    k adopt $f $W --as "root@${IP[${n}n]}" --new-host-key --fingerprint "$(h "cat /vms/${n}n.fp")" > "$LOGS/adopt-${n}n.log" 2>&1 </dev/null; check $? "$n: the node $W is adopted" || exit 1
    apply ${n}m; t_device $n; }         # (the master learns the node's names)

t_device() {    # NETWORK: a device of it as a network namespace, everything through the VPN; it trusts its own network's CA and no other
    local n=$1 a; a=/home/anna/$n/kiwi
    adm "test -s $a/secrets/devices/dev-$n.conf" || k device add $a/fleet.yaml dev-$n --group devices > "$LOGS/device-$n.log" 2>&1 </dev/null
    check $? "$n: the device dev-$n is on the VPN"
    h "set -e; mkdir -p /run/dev; cp $a/secrets/ca/kiwiCA.pem /run/dev/own-$n.pem; chmod 644 /run/dev/own-$n.pem
        c=$a/secrets/devices/dev-$n.conf; ip netns del dev-$n 2>/dev/null || true; ip netns add dev-$n; ip -n dev-$n link set lo up; ip link add wg-$n type wireguard
        umask 077; grep -vE '^ *(Address|DNS|MTU|PostUp|PreDown)' \$c > /run/dev/wg.conf; wg setconf wg-$n /run/dev/wg.conf; rm /run/dev/wg.conf; umask 022
        ip link set wg-$n netns dev-$n; for x in \$(sed -n 's/^ *Address *= *//p' \$c | tr ',' ' '); do ip -n dev-$n addr add \$x dev wg-$n; done
        ip -n dev-$n link set wg-$n mtu 1280 up; ip -n dev-$n route add default dev wg-$n
        mkdir -p /etc/netns/dev-$n; sed -n 's/^ *DNS *= *\([0-9.]*\).*/nameserver \1/p' \$c > /etc/netns/dev-$n/resolv.conf
        printf 'hosts: files dns\n' > /etc/netns/dev-$n/nsswitch.conf; printf '127.0.0.1 localhost\n' > /etc/netns/dev-$n/hosts" 2>> "$LOGS/device-$n.log"; check $? "$n: the device's namespace stands"
    wait_for 60 page_is $n $(app $n).$(dom $n) "Paste of $n"; check $? "$n: the device opens its own $(app $n).$(dom $n)"; }

page() { dev "$1" "curl -s -m 12 --cacert /run/dev/own-$1.pem https://$2/ | grep -o 'Paste of [a-z]' | head -n 1" 2>/dev/null; }     # DEVICE'S-NETWORK NAME: whose pastebin answers, its certificate checked with the own CA alone
page_is() { [ "$(page "$1" "$2")" = "$3" ]; }
code_of() {     # DEVICE'S-NETWORK NAME [ADDRESS]: the HTTP code and curl's exit code; at ADDRESS, whatever the name says
    dev "$1" "curl -s -m 12 -o /dev/null -w '%{http_code}' --cacert /run/dev/own-$1.pem ${3:+--connect-to ::$3:443} https://$2/; echo \" \$?\"" 2>/dev/null; }
ports() { local n=$1 a=$2; shift 2; dev "$n" "for p in $*; do (nc -z -w 4 $a \$p >/dev/null 2>&1 && echo \$p) & done; wait" 2>/dev/null | sort -n | tr '\n' ' '; }   # DEVICE'S-NETWORK ADDRESS PORT...: those that answer
vpn_of() { dev "$1" "dig +short +time=3 $2 | tail -n 1" 2>/dev/null; }
linked() {      # X Y [FIELD]: what X calls Y (its name; or a field of it: seen_as.domain), read from X's federation.yaml by Y's link address
    h "python3 -c 'import sys, yaml
for n, p in (yaml.safe_load(open(\"/home/anna/$1/kiwi/federation.yaml\")) or {}).items():
    if isinstance(p, dict) and p.get(\"endpoint\") == \"${IP[${2}m]}\": print({\"\": n, \"domain\": (p.get(\"seen_as\") or {}).get(\"domain\") or p.get(\"domain\"), \"mesh\": (p.get(\"seen_as\") or {}).get(\"mesh\") or p[\"mesh\"]}[\"${3:-}\"])' 2>/dev/null"; }
apply() {       # MACHINE...: each network's in their order, the networks beside each other
    local m n r=0; rm -f "$K"/applied-*
    for n in a b c; do ( for m; do [ ${m:0:1} = $n ] || continue
            k apply "$(fleet $n)" "$([ ${m:1} = m ] && echo $M || echo $W)" >> "$LOGS/apply-$m.log" 2>&1 </dev/null; echo $? > "$K/applied-$m"; done ) & done; wait
    for m; do [ "$(cat "$K/applied-$m")" = 0 ]; check $? "$m is applied" || r=1; done; return $r; }
share() { k access "$(fleet $1)" "$(linked $1 $2)" $(app $1) >> "$LOGS/link.log" 2>&1 </dev/null; check $? "$1 opens $(app $1) to $2 (as $(linked $1 $2))"; }

t_link() {      # one|files [X Y] [--no-share]
    local how=${1:-one} x=${2:-a} y=${3:-b} fx fy; fx=$(fleet $x) fy=$(fleet $y)
    if [ $how = one ]; then k link $fx $fy > "$LOGS/link.log" 2>&1 </dev/null; check $? "$x and $y are linked by one command" || { tail -n 3 "$LOGS/link.log"; exit 1; }
    else        # each administrator has their own fleet and gets the other's file; the answers with the signed certificates go back the same way
        local cx=/home/anna/$x/card.yaml dy=/home/anna/$y/in dx=/home/anna/$x/in; adm "rm -rf $dx $dy $cx"; adm "mkdir -p $dx $dy"
        k link $fx --invite $cx > "$LOGS/link.log" 2>&1 </dev/null; check $? "$x's link file"
        adm "cp $cx $dy/from-$x.yaml"; k link $fy --accept $dy/from-$x.yaml >> "$LOGS/link.log" 2>&1 </dev/null; check $? "$y takes it" || { tail -n 3 "$LOGS/link.log"; exit 1; }
        adm "cp $dy/*.card.yaml $dy/*.signed-for-*.yaml $dx/"; k link $fx --accept "$(adm "ls $dx/*.card.yaml")" >> "$LOGS/link.log" 2>&1 </dev/null; check $? "$x takes $y's"
        k link $fx --accept "$(adm "ls $dx/*.signed-for-$(linked $y $x).yaml")" >> "$LOGS/link.log" 2>&1 </dev/null; check $? "$x takes the certificates $y signed"
        adm "ls $dx/*.signed-for-$(linked $x $y).yaml >/dev/null" && adm "cp $dx/*.signed-for-$(linked $x $y).yaml $dy/back.yaml" && k link $fy --accept $dy/back.yaml >> "$LOGS/link.log" 2>&1 </dev/null; check $? "$y takes the certificates $x signed"
    fi
    say "SEEN $x sees $y as $(linked $x $y): $(linked $x $y domain), $(linked $x $y mesh); $y sees $x as $(linked $y $x): $(linked $y $x domain), $(linked $y $x mesh)"
    [ "${4:-}" = --no-share ] || { share $x $y; share $y $x; }
    # (another domain: its devices import the other network's CA too; docs/design/federation.md, Certificates)
    [ $(dom $x) = $(dom $y) ] || h "cd /home/anna; cat $x/kiwi/secrets/ca/kiwiCA.pem $y/kiwi/secrets/ca/kiwiCA.pem | tee /run/dev/own-$x.pem > /run/dev/own-$y.pem"
    apply $(all_of $x) $(all_of $y); wait_for 120 names $x $y; check $? "the names open on both sides"; }
names() { page_is $1 $(app $2).$(linked $1 $2 domain) "Paste of $2" && page_is $2 $(app $1).$(linked $2 $1 domain) "Paste of $1"; }

t_check() {     # [X Y]
    local pair x y d a own c p open want all="22 53 80 111 443 3306 5432 7510 8000 8080 8443 8740 9000 9443 11434"
    for pair in "${1:-a} ${2:-b}" "${2:-b} ${1:-a}"; do set -- $pair; x=$1 y=$2 d=$(linked $1 $2 domain); d=${d:-?}
        c=$(page $x $(app $y).$d); [ "$c" = "Paste of $y" ]; check $? "$x's device: https://$(app $y).$d is $y's, its certificate valid with $x's CA alone ('$c', $(code_of $x $(app $y).$d))"
        c=$(page $x $(app $x).$(dom $x)); [ "$c" = "Paste of $x" ]; check $? "$x's device: https://$(app $x).$(dom $x) is still $x's own ('$c')"
        own=$(vpn_of $x $(app $x).$(dom $x)) a=$(vpn_of $x $(app $y).$d); p=$(linked $x $y mesh); [ -n "$a" ] && [ "$own" != "$a" ] && [ "${a%.*.*}" = "${p%.*.*}" ]; check $? "the two names lead to two addresses (own $own, $y's $a in $p)"
        c=$(code_of $x $(app $y).$(dom $y) "${a:-192.0.2.1}"); [ "$c" = "000 60" ]; check $? "$y's own name at $y's address is not trusted by $x's device ($c: 60 = another CA)"
        for c in auth.$W $W status.$W pihole.$M $M control nobody.$W; do p=$(dev $x "curl -sk -m 12 -o /dev/null -w '%{http_code}' --connect-to ::${a:-192.0.2.1}:443 https://$c.$d/; echo \" \$?\"" 2>/dev/null)
            # (whatever its certificate says: 403, or the web server hangs up)
            case "$p" in 403*|"000 92"|"000 52") true ;; *) false ;; esac; check $? "$x's device does not open $c.$d ($p)"; done
        open=$(ports $x "${a:-192.0.2.1}" $all); want="443 "; [ "$open" = "$want" ]; check $? "$y's machine with the page answers $x's device on ${want% } and no other port (open: $open)"
        a=$(vpn_of $x $M.$d); [ -n "$a" ] || a=$(linked $x $y mesh | sed 's#\.0\.0/16#.0.1#'); open=$(ports $x "$a" $all 51821 51824)
        [ "$open" = "53 51824 " ]; check $? "$y's master answers $x's device with its DNS and what the masters tell each other, nothing else (${a:-?}, open: $open)"
        a=$(h "ip -n dev-$y -4 -o addr show wg-$y | awk '{print \$4}' | cut -d/ -f1"); p=$(linked $x $y mesh); a=${p%.*.*}.${a#*.*.}
        h "ip netns exec dev-$y timeout 20 nc -lk -p 8000 >/dev/null 2>&1 &"; sleep 1
        dev $y "nc -z -w 3 127.0.0.1 8000" 2>/dev/null && [ -z "$(ports $x "$a" 8000)" ] && ! dev $x "ping -c1 -W3 $a" >/dev/null 2>&1; check $? "$y's device ($a from $x) answers $x's neither on a port that is open there nor to ping"
        h "ip netns pids dev-$y | xargs -r kill 2>/dev/null; true"; done; }

left() {        # X Y: what is left of the link on X
    say "SEEN $1: names of $2: '$(vpn_of $1 "$(app $2).$3")'; wg-fed on its master: $(on ${1}m 'c=podman; systemctl cat km-vpn-server >/dev/null 2>&1 || c=docker; $c exec km-vpn-server wg show wg-fed peers 2>/dev/null | wc -l' </dev/null) peer(s); partners in federation.yaml: $(h "python3 -c 'import yaml; print(len(yaml.safe_load(open(\"/home/anna/$1/kiwi/federation.yaml\")) or {}))' 2>/dev/null || echo none"); link certificates: $(h "find /home/anna/$1/kiwi/secrets/ca -name 'alias-*' | wc -l")"; }
t_unlink() {    # [X Y]
    local x=${1:-a} y=${2:-b} dx dy; dx=$(linked $x $y domain) dy=$(linked $y $x domain)
    k link "$(fleet $x)" --end "$(linked $x $y)" --yes > "$LOGS/unlink.log" 2>&1 </dev/null; check $? "$x ends the link"
    k link "$(fleet $y)" --end "$(linked $y $x)" --yes >> "$LOGS/unlink.log" 2>&1 </dev/null; check $? "$y ends the link"
    apply $(all_of $x) $(all_of $y); sleep 5; left $x $y $dx; left $y $x $dy
    ! page_is $x $(app $y).$dx "Paste of $y" && ! page_is $y $(app $x).$dy "Paste of $x"; check $? "neither opens the other's any more"
    page_is $x $(app $x).$(dom $x) "Paste of $x" && page_is $y $(app $y).$(dom $y) "Paste of $y"; check $? "each still opens its own"; }

settings() {    # MASTER: what the kernel is told inside its VPN server's container
    on $1 'c=podman; systemctl cat km-vpn-server >/dev/null 2>&1 || c=docker; echo "$c: $($c exec km-vpn-server sh -c "cd /proc/sys/net/ipv4/conf; for i in all default eth0 wg0 wg-fed; do echo -n \"\$i accept_local \$(cat \$i/accept_local) rp_filter \$(cat \$i/rp_filter); \"; done")"' </dev/null; }
t_container() { # the VPN server's container restarted on both masters at once. (With Docker the whole stack: who shares its network by
                # network_mode stays in the old one after a plain `docker restart`, and no name answers, a linked network or not)
    local t m; say "SEEN am: $(settings am)"; say "SEEN bm: $(settings bm)"
    for m in am bm; do on $m 'if systemctl cat km-vpn-server >/dev/null 2>&1; then systemctl restart km-vpn-server; else kiwi-stack restart; fi' >/dev/null 2>&1 </dev/null & done; wait; t=$SECONDS
    wait_for 400 names a b; check $? "the names are back on both sides $((SECONDS - t)) s after both VPN servers' restart"; }
t_reboot() {    # both masters at once
    local t m; for m in am bm; do on $m 'systemctl reboot' >/dev/null 2>&1 </dev/null; done; t=$SECONDS; sleep 8
    for m in am bm; do wait_for 240 answers ${IP[$m]}; say "SEEN $m answers $((SECONDS - t)) s after the restart"; done
    wait_for 400 page_is a paste.$W.$DOMAIN "Paste of a"; say "SEEN a's device opens its own again after $((SECONDS - t)) s"
    wait_for 400 names a b; check $? "the link and the names are back on both sides $((SECONDS - t)) s after both masters' restart"; }
t_docker() {    # both masters from Podman to Docker
    local n; for n in a b; do adm "sed -i 's/^    master:\$/&\n      runtime: docker/' $(fleet $n)"; adm "grep -q '^      runtime: docker' $(fleet $n)" || { check 1 "$n's fleet file"; return 1; }; done
    apply am bm; }

t_three() {     # a is linked to b and to c, and all three are called home: who opens whose page, with the own CA alone
    local x y pair d c; for pair in "a b" "a c" "b a" "c a"; do set -- $pair; x=$1 y=$2 d=$(linked $1 $2 domain)
        c=$(page $x $(app $y).$d); [ "$c" = "Paste of $y" ]; check $? "$x's device: https://$(app $y).$d is $y's, its certificate valid with $x's CA alone ('$c', $(code_of $x $(app $y).$d))"; done
    for x in a b c; do page_is $x $(app $x).$(dom $x) "Paste of $x"; check $? "$x's device opens its own"; done
    for pair in "b c" "c b"; do set -- $pair; x=$1 y=$2 d=$(linked a $2 domain)
        ! page_is $x $(app $y).$d "Paste of $y"; check $? "$x's device does not open $(app $y).$d: $x and $y are not linked ('$(vpn_of $x $(app $y).$d)')"; done; }

t_ca() {        # X [Y]: a new CA for X, as its administrator rotates it; Y's names for X's devices after each step
    local x=${1:-a} y=${2:-b} f; f=$(fleet $x)
    k rotate $f ca > "$LOGS/ca-$x.log" 2>&1 </dev/null; check $? "$x has a new CA beside the old one"
    apply ${x}m ${x}n; names $x $y; check $? "during the rotation the names open on both sides ($x's device trusts the old CA alone)"
    k link $f "$(fleet $y)" >> "$LOGS/ca-$x.log" 2>&1 </dev/null; check $? "$x and $y linked again, so that the new CA signs $y's names"
    apply ${y}m ${y}n; names $x $y; check $? "the names still open for a device with the old CA (through the cross certificate)"
    # (with a control node it asks the linked network over the link first. One without a control node says what its master was given at its
    # last apply: that its machines show the new certificates only after the master was applied once more)
    ! adm "grep -q 'modules:.*control' $f" || adm "grep -q 'modules:.*control' $(fleet $y)" || apply ${y}m
    local t=$SECONDS; wait_for 600 k rotate $f ca --finish; check $? "$x's rotation is finished ($((SECONDS - t)) s after the last apply)"
    apply ${x}m ${x}n; h "cp /home/anna/$x/kiwi/secrets/ca/kiwiCA.pem /run/dev/own-$x.pem; chmod 644 /run/dev/own-$x.pem"
    names $x $y; check $? "with the new CA alone the names open on both sides"; }

own_control() { # NETWORK: its control node runs this checkout: the release's image with the checkout's files over it, by the same name
    tree ':!tests' ':!docs' ':!gui' ':!notes' | on ${1}n 'set -e; i=$(podman images --format "{{.Repository}}:{{.Tag}}" | grep server-control | head -n 1)
        d=$(mktemp -d -p /var/tmp); mkdir $d/t; tar x -C $d/t --no-same-owner; printf "FROM %s\nCOPY t /opt/kiwi-server\n" "$i" > $d/Containerfile
        podman build -q --pull=never -t "$i" $d >/dev/null; rm -rf $d; systemctl restart kn-control 2>/dev/null || podman restart kn-control >/dev/null'; }
open_control() {        # NETWORK: on a plain disk its store is closed after each start, until its page gets the network password (made up, in RAM; on its own localhost)
    h "cat /run/anna/netpw-$1" | on ${1}n "podman exec -i kn-control python3 -c 'import sys, time, urllib.error, urllib.parse, urllib.request as r
class Stay(r.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
pw = urllib.parse.urlencode({\"password\": sys.stdin.readline().strip()}).encode()
for _ in range(24):
    try: r.build_opener(Stay).open(\"http://127.0.0.1:8740/login\", pw, timeout=20); sys.exit(1)
    except urllib.error.HTTPError as e: sys.exit(0 if e.code == 303 else 1)
    except OSError: time.sleep(5)
sys.exit(1)'"; }
pc() {          # NETWORK: the administrators' computer is on its VPN, as `connect` puts it there (a split tunnel), and finds its control node
    local n=$1 c=/home/anna/$1/kiwi/secrets/devices/pc-$1.conf
    adm "test -s $c" || k device add $(fleet $n) pc-$n --group devices --split > "$LOGS/pc-$n.log" 2>&1 </dev/null
    h "set -e; ip link del pc 2>/dev/null || true; ip link add pc type wireguard; umask 077; grep -vE '^ *(Address|DNS|MTU|PostUp|PreDown)' $c > /run/dev/wg.conf; wg setconf pc /run/dev/wg.conf; rm /run/dev/wg.conf
        for x in \$(sed -n 's/^ *Address *= *//p' $c | tr ',' ' '); do ip addr add \$x dev pc; done; ip link set pc mtu 1280 up; ip route replace ${MESH[$n]} dev pc
        sed -i '/control.$DOMAIN/d' /etc/hosts; a=\$(dig +short +time=3 +tries=5 @\$(sed -n 's/^ *DNS *= *\([0-9.]*\).*/\1/p' $c) control.$DOMAIN | tail -n 1); test -n \"\$a\"; echo \"\$a control.$DOMAIN\" >> /etc/hosts" 2>> "$LOGS/pc-$n.log"
    check $? "$n: the administrators' computer is on its VPN and finds the control node"; }
t_control() {   # NETWORK (one of them: the computer is on one VPN at a time)
    local n=$1 f; f=$(fleet $1)
    adm "sed -i 's/reverse-proxy, paste, authenticator\]/reverse-proxy, paste, authenticator, control]/' $f"; apply ${n}n ${n}m
    h "umask 077; [ -s /run/anna/netpw-$n ] || head -c 15 /dev/urandom | base64 | tr -d '+/=' > /run/anna/netpw-$n; chown anna: /run/anna/netpw-$n"
    adm "sh -c 'cat /run/anna/netpw-$n /run/anna/netpw-$n | /opt/kiwi/bin/kiwi-server serve $f --set-password'" > "$LOGS/control-$n.log" 2>&1; check $? "$n: a network password"
    k control push $f >> "$LOGS/control-$n.log" 2>&1 </dev/null; check $? "$n's data is on its control node"
    own_control $n && open_control $n; check $? "$n's control node runs this checkout, its store open"; pc $n
    k control pull $f >> "$LOGS/control-$n.log" 2>&1 </dev/null; check $? "$n's administrator is in sync with it"; }

t_cloud() {     # NETWORK [IMAGES-FROM [LINKED-NETWORK]]: a Nextcloud on its node, open to the network it is linked to, with one person who has an account there
    local n=$1 from=${2:-} o=${3:-} f who; f=$(fleet $n) who=${WHO[$n]}; o=${o:-$([ $n = a ] && echo b || echo a)}
    adm "grep -q 'cloud: {' $f || sed -i 's/^\( *\)modules: \[mesh, reverse-proxy, paste\(.*\)\]/\1modules: [mesh, reverse-proxy, paste\2, cloud]\n\1cloud: { collabora: false, imaginary: false }/' $f"
    h "grep -q '^MB=${CLOUD_MB:-2000}\$' /vms/${n}n.env || { sed -i 's/^MB=.*/MB=${CLOUD_MB:-2000}/' /vms/${n}n.env; systemctl restart vm@${n}n; }"; wait_for 240 answers ${IP[${n}n]}; check $? "$n's node has ${CLOUD_MB:-2000} MB"
    ! adm "grep -q 'modules:.*control' $f" || { open_control $n; check $? "$n's control node has its store open again"; pc $n; }
    [ -z "$from" ] || images_from ${from}n ${n}n
    apply ${n}n ${n}m; wait_for 900 cloud_up $n; check $? "$n: https://cloud.$W.$(dom $n) answers ($(dev $n "curl -s -m 9 --cacert /run/dev/own-$n.pem https://cloud.$W.$(dom $n)/status.php"))"
    h "umask 077; touch /run/anna/people; grep -q '^$who ' /run/anna/people || echo \"$who \$(head -c 15 /dev/urandom | base64 | tr -d '+/=')\" >> /run/anna/people; sed -n 's/^$who //p' /run/anna/people" |
        on ${n}n "read -r p; podman exec -u 33 nextcloud-aio-nextcloud php occ user:info $who >/dev/null 2>&1 || podman exec -i -u 33 -e OC_PASS=\"\$p\" nextcloud-aio-nextcloud php occ user:add --password-from-env $who >/dev/null"; check $? "$n: $who has an account"
    k access $f "$(linked $n $o)" $(app $n) cloud.$W >> "$LOGS/link.log" 2>&1 </dev/null; check $? "$n opens cloud.$W to the other network"; apply ${n}n ${n}m; }
cloud_up() { dev $1 "curl -s -m 9 --cacert /run/dev/own-$1.pem https://cloud.$W.$(dom $1)/status.php" | grep -q '"installed":true'; }
images_from() { # NODE OTHER-NODE: OTHER-NODE reads NODE's images from a read-only layer of its disk. A second copy does not fit into the lab's 14 GB
    h "systemctl is-active -q vm@$1 && test ! -e /vms/$1-store.qcow2" && { on $1 'systemctl poweroff' </dev/null
        h "for i in \$(seq 1 90); do systemctl is-active -q vm@$1 || break; sleep 1; done; ! systemctl is-active -q vm@$1 && cd /vms && mv $1.qcow2 $1-store.qcow2 && chmod 444 $1-store.qcow2 &&
            qemu-img create -q -f qcow2 -b $1-store.qcow2 -F qcow2 $1.qcow2 && systemctl start vm@$1"; wait_for 240 answers ${IP[$1]}; check $? "$1 runs on a new layer of its disk"; }
    # its file system alone, without the partition table: both disks come from one image, so the partitions have the same IDs. Behind the network card, whose name the slot decides
    local at size; read -r at size < <(on $1 'sfdisk -d /dev/vda' </dev/null | sed -n 's/^.*vda1 : start= *\([0-9]*\), size= *\([0-9]*\).*/\1 \2/p'); [ -n "$size" ] || { check 1 "$1's partition table"; return; }
    h "u=/etc/systemd/system/vm@$2.service.d; test -s \$u/store.conf || { mkdir -p \$u; 
        { echo '[Service]'; echo ExecStart=; echo \"\$(sed -n 's|-drive file=/vms/%i.qcow2,if=virtio|-drive file=/vms/%i.qcow2,if=none,id=root|; /^ExecStart=/p' /etc/systemd/system/vm@.service) -device virtio-blk-pci,drive=root,bootindex=1 -blockdev driver=qcow2,node-name=stq,read-only=on,file.driver=file,file.filename=/vms/$1-store.qcow2,file.read-only=on -blockdev driver=raw,node-name=st,read-only=on,offset=$((at * 512)),size=$((size * 512)),file=stq -device virtio-blk-pci,drive=st,serial=store\"; } > \$u/store.conf
        systemctl daemon-reload; systemctl restart vm@$2; }"; wait_for 240 answers ${IP[$2]}
    on $2 'mountpoint -q /srv/store && exit; mkdir -p /srv/store; echo "/dev/disk/by-id/virtio-store /srv/store ext4 ro,noload 0 0" >> /etc/fstab; systemctl daemon-reload; mount /srv/store || exit
        printf "[storage]\ndriver = \"overlay\"\nrunroot = \"/run/containers/storage\"\ngraphroot = \"/var/lib/containers/storage\"\n[storage.options]\nadditionalimagestores = [ \"/srv/store/var/lib/containers/storage\" ]\n" > /etc/containers/storage.conf
        podman images 2>/dev/null | grep -q aio-nextcloud' </dev/null; check $? "$2 has the images of $1"; }
nc() {          # PERSON METHOD PATH [curl's arguments]: what a person does in their own cloud, from a device of their own network
    local who=$1 n x=; for n in a b c; do [ ${WHO[$n]} != $who ] || break; done; x="-X $2 https://cloud.$W.$(dom $n)$3"; shift 3; [ $# = 0 ] || x="$x $(printf '%q ' "$@")"
    h "umask 077; test -s /run/dev/$who.curl || sed -n 's/^$who \(.*\)/user = \"$who:\1\"/p' /run/anna/people > /run/dev/$who.curl
       ip netns exec dev-$n curl -s -m 90 --cacert /run/dev/own-$n.pem -K /run/dev/$who.curl -H 'OCS-APIRequest: true' -H 'Accept: application/json' $x"; }
nc_code() { nc "$@" -o /dev/null -w '%{http_code}_after_%{time_total}_s'; }
t_kept() {      # make|open|ended|gone: shares that last, each network's person with the other's; what they do while the link is there, and after its end
    local n o f t r id S=/ocs/v2.php/apps/files_sharing/api/v1
    for n in a b; do [ $n = a ] && { o=b f=nora t=sara; } || { o=a f=sara t=nora; }; case $1 in
        make) nc $f MKCOL /remote.php/dav/files/$f/kept-$n >/dev/null; nc $f PUT /remote.php/dav/files/$f/kept-$n/n.txt --data "of $f" >/dev/null
            nc $f POST $S/shares -H 'Content-Type: application/json' --data "{\"path\":\"/kept-$n\",\"shareType\":6,\"permissions\":31,\"shareWith\":\"$t@cloud.$W.$(linked $n $o).$DOMAIN\"}" | grep -q '"statuscode":200'; check $? "$f shares kept-$n"
            id=$(nc $t GET $S/remote_shares/pending | python3 -c "import json,sys; print(*[x['id'] for x in json.load(sys.stdin)['ocs']['data'] if x['name'].strip('/') == 'kept-$n'][:1])"); [ -n "$id" ] && nc $t POST $S/remote_shares/pending/$id >/dev/null; check $? "$t takes it" ;;
        open) r=$(nc $t GET /remote.php/dav/files/$t/$(kept_at $t $n)/n.txt); [ "$r" = "of $f" ]; check $? "$t reads kept-$n ($(tr -d '\n' <<< "$r" | tail -c 90))" ;;
        ended) say "SEEN $t opens kept-$n: $(nc_code $t GET /remote.php/dav/files/$t/$(kept_at $t $n)/n.txt); $t's list of files: $(nc_code $t PROPFIND /remote.php/dav/files/$t/ -H 'Depth: 1')"
            r=$(nc $f GET /remote.php/dav/files/$f/kept-$n/n.txt); [ "$r" = "of $f" ]; check $? "$f still has the folder"
            r=$(nc $f GET "$S/shares?path=/kept-$n&format=json" | python3 -c "import json,sys; print(*[x['share_with'] for x in json.load(sys.stdin)['ocs']['data']])"); say "SEEN $f's cloud still says that kept-$n is shared with: $r" ;;
        gone) id=$(nc $f GET "$S/shares?path=/kept-$n" | python3 -c "import json,sys; print(*[x['id'] for x in json.load(sys.stdin)['ocs']['data']][:1])"); say "SEEN $f ends kept-$n: $(nc_code $f DELETE $S/shares/$id)" ;;
        esac; done; }
kept_at() { nc $1 GET /ocs/v2.php/apps/files_sharing/api/v1/remote_shares | python3 -c "import json,sys; print(*[x['mountpoint'].strip('/').replace(' ', '%20') for x in json.load(sys.stdin)['ocs']['data'] if x['name'].strip('/') == 'kept-$2'][:1])"; }
cloud_is() {    # MACHINE: which names its Nextcloud has, how many answers of other servers it keeps, and since when what runs
    on $1 'o() { podman exec -u 33 nextcloud-aio-nextcloud php occ "$@"; }
        echo "asked by its own name it says $(curl -sk --resolve cloud.'$W.$(dom ${1:0:1})':443:127.0.0.1 https://cloud.'$W.$(dom ${1:0:1})'/.well-known/ocm | grep -o "cloud\.[a-z0-9.-]*" | sort -u | tr "\n" " ")"
        echo "OVERWRITEHOST: $(podman exec nextcloud-aio-nextcloud printenv OVERWRITEHOST || echo none)"
        x=$(o config:app:get core ocm_signed_request_identity_external) && echo "signs as: $x" || echo "signs as: no name set"
        echo "mark: $(podman exec nextcloud-aio-nextcloud cat config/kiwi-linked 2>/dev/null || echo none)"
        echo "answers kept: $(podman exec nextcloud-aio-redis sh -c "redis-cli -a \"\$REDIS_HOST_PASSWORD\" --no-auth-warning --scan --pattern \"*ocm-*\"" | wc -l)"
        echo "units: $(cd /etc/systemd/system; ls | grep cloud-.*linked | tr "\n" " "; ls -d /var/lib/kiwi-cloud 2>/dev/null)"
        echo "Nextcloud since $(podman inspect nextcloud-aio-nextcloud --format "{{.State.StartedAt}}" | cut -c12-19), the script since $(systemctl show -p ExecMainStartTimestamp --value kn-cloud-linked 2>/dev/null)"' </dev/null; }
t_same() {      # a second apply of both nodes: nothing of Nextcloud's restarts, and the script does not run
    # (how many answers of others it keeps changes by itself: they expire)
    local n x y; for n in ${*:-a b}; do x=$(cloud_is ${n}n | grep -v "^answers kept"); apply ${n}n; y=$(cloud_is ${n}n | grep -v "^answers kept"); [ "$x" = "$y" ] || diff <(echo "$x") <(echo "$y"); [ "$x" = "$y" ]; check $? "$n's Nextcloud is untouched by an apply without a change: $(tail -n 1 <<< "$x")"; done; }
t_owner() {     # MACHINE: 2FAuth runs as 1000, core has 1001
    local m=$1 x y see='d=$(ls -d /home/user/docker /home/core/docker 2>/dev/null | head -n 1)/kn-auth; echo "core is $(id -u core), 1000 is $(id -nu 1000)"; stat -c "%u:%g %a %n" $d $d/data $d/data/database.sqlite; stat -c "inside: %u:%g %a" $d/data/* | sort | uniq -c
        echo "debian reads it: $(runuser -u debian -- ls $d/data 2>&1 | head -n 1)"' up='systemctl is-active -q kn-auth && podman inspect kn-auth --format "{{.State.Health.Status}}" | grep -qx healthy'
    x=$(on $m "$see" </dev/null); say "SEEN $m:"; sed 's/^/    /' <<< "$x"; wait_for 120 on $m "$up"; check $? "$m's 2FAuth runs"
    x=$(on $m "$see; podman inspect kn-auth --format {{.State.StartedAt}}" </dev/null); apply $m; y=$(on $m "$see; podman inspect kn-auth --format {{.State.StartedAt}}" </dev/null); [ "$x" = "$y" ]; check $? "a second apply changes nothing" || diff <(echo "$x") <(echo "$y")
    h "systemctl restart vm@$m"; sleep 5; wait_for 240 answers ${IP[$m]}; wait_for 300 on $m "$up"; check $? "it runs after a restart of the machine"
    y=$(on $m "$see" </dev/null); [ "$(sed '$d' <<< "$x")" = "$y" ]; check $? "the owners are the same" || diff <(sed '$d' <<< "$x") <(echo "$y"); }
t_clouds() { local n; for n in ${*:-a b}; do say "SEEN ${n}n:"; cloud_is ${n}n | sed 's/^/    /'; done; }
t_share() {     # a|b [json|form [OTHER]]: that network's person shares a folder with the other network's, who takes it, reads and writes in it (json: as Nextcloud's page asks for it)
    local n=$1 how=${2:-form} o f t d=drill$(date +%s) r id here there S=/ocs/v2.php/apps/files_sharing/api/v1; o=${3:-$([ $n = a ] && echo b || echo a)} f=${WHO[$n]} t=${WHO[$o]}
    here=cloud.$W.$(linked $o $n domain) there=cloud.$W.$(linked $n $o domain)
    nc $f MKCOL /remote.php/dav/files/$f/$d; nc $f PUT /remote.php/dav/files/$f/$d/n.txt --data "of $f"; nc $f GET /remote.php/dav/files/$f/$d/n.txt | grep -qx "of $f"; check $? "$f has a folder with a file" || return
    # (somebody of the same name in the own cloud was offered it before kiwi-modules 0.255.0)
    on ${n}n "podman exec -u 33 nextcloud-aio-nextcloud php occ user:info $t >/dev/null 2>&1 || podman exec -u 33 -e OC_PASS=\$(head -c 15 /dev/urandom | base64) nextcloud-aio-nextcloud php occ user:add --password-from-env $t >/dev/null" </dev/null; check $? "there is a $t in $n's cloud too"
    if [ $how = json ]; then r=$(nc $f POST $S/shares -H 'Content-Type: application/json' --data "{\"path\":\"/$d\",\"shareType\":6,\"permissions\":31,\"shareWith\":\"$t@$there\",\"attributes\":\"[]\"}")
    else r=$(nc $f POST $S/shares --data-urlencode path=/$d --data shareType=6 --data permissions=31 --data-urlencode "shareWith=$t@$there"); fi
    grep -q '"statuscode":200' <<< "$r"; check $? "$f's cloud says that the folder is shared with $t@$there ($how)"
    id=$(sed -n 's/.*"data":{"id":"\([0-9]*\)".*/\1/p' <<< "$r")
    local offer; offer=$(nc $t GET $S/remote_shares/pending | python3 -c "import json, sys; print(*[x['id'] + ' ' + x['remote'] for x in json.load(sys.stdin)['ocs']['data'] if x['name'] == '/$d'])")
    [ "${offer#* }" = "https://$here/" ]; check $? "$t is offered it from https://$here/ (${offer:-nothing arrived})"
    r=$(on ${n}n "podman exec nextcloud-aio-database sh -c \"psql -At -U \\\$POSTGRES_USER \\\$POSTGRES_DB -c \\\"select count(*) from oc_share_external where name = '/$d'\\\"\"" </dev/null); [ "$r" = 0 ]; check $? "$n's own $t is offered nothing"
    [ -n "$offer" ] && nc $t POST $S/remote_shares/pending/${offer%% *} >/dev/null; r=$(nc $t GET /remote.php/dav/files/$t/Shared/$d/n.txt); [ "$r" = "of $f" ]; check $? "$t reads it ($(tr -d '\n' <<< "$r" | tail -c 90))"
    nc $t PUT /remote.php/dav/files/$t/Shared/$d/m.txt --data "of $t" >/dev/null; r=$(nc $f GET /remote.php/dav/files/$f/$d/m.txt); [ "$r" = "of $t" ]; check $? "$f reads what $t wrote there"
    # (its token lasts an hour, then the cloud asks for a new one: under its own name, as long as nothing tells it the other)
    on ${o}n "podman exec nextcloud-aio-database sh -c \"psql -q -U \\\$POSTGRES_USER \\\$POSTGRES_DB -c \\\"update oc_share_external set access_token = 'x.y.z', access_token_expires = 1 where name = '/$d'\\\"\"" </dev/null
    r=$(nc $t GET /remote.php/dav/files/$t/Shared/$d/n.txt); [ "$r" = "of $f" ]; check $? "$t reads it after the token has run out"
    [ -n "$id" ] && nc $f DELETE $S/shares/$id >/dev/null
    [ -n "$offer" ] && ! nc $t PROPFIND /remote.php/dav/files/$t/Shared/ -H 'Depth: 1' | grep -q "$d"; check $? "$f ends the share, and it is gone at $t"; }

t_down() {      # the VM, its disks and its network: all that this drill made on the lab's host, nothing else
    vh "$V destroy $N-host 2>/dev/null; $V undefine $N-host --nvram 2>/dev/null || $V undefine $N-host 2>/dev/null; $V net-destroy $N-net; $V net-undefine $N-net; cd ${D%/*} && rm -rf ./$N" >/dev/null
    ! vh "$V list --all --name; $V net-list --all --name; ls ${D%/*}" | grep -x -e "$N" -e "$N-host" -e "$N-net"; check $? "nothing of $N is left on the lab's host"; rm -rf "$K"; }

t_status() { h 'free -m; swapon --show; df -h / /vms | cat; systemctl list-units --no-legend "vm@*"; ip netns; echo "ksm: $(($(cat /sys/kernel/mm/ksm/pages_sharing) / 256)) MB saved"; uptime'; vh "du -sh $D; $V list --all"; "$HOME/kiwi-dev/tools/lemroom.sh" 0 0; }

case ${1:-} in
host|code|machines|network|device|link|check|unlink|reboot|container|docker|three|ca|control|cloud|share|kept|same|clouds|owner|down|status) c=$1; shift; "t_$c" "$@" ;;
sh) shift; h "$@"; exit ;;
on) shift; on "$@"; exit ;;
kiwi) n=$2; shift 2; k "$@"; exit ;;
dev) shift; dev "$@"; exit ;;
*) sed -n '2,/^#   .* down$/p' "$0"; exit 2 ;;
esac
say "$passes passed, $fails failed"
[ $fails = 0 ]; exit
}
