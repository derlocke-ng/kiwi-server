#!/usr/bin/env bash
# Two linked networks with a share between their two Nextclouds (backlog 608), in the lab on lemonaide, VMs only.
# Network north (domain north.internal): master tarte, node quince (Nextcloud, the control node, and a paste app it does not
# share). Network south (south.internal): master crostata, node medlar (Nextcloud, a paste app). Two administrators, anna and
# bert, each a user of the VM `ctl` with a network, a keyring and an SSH key of their own; one device of each network is a
# network namespace there (dev-north, dev-south) with that device's WireGuard config.
#
#   tests/drills/linked-clouds.sh vms          the lab networks and the five VMs (Debian 13)
#   tests/drills/linked-clouds.sh networks     both networks from the first-run questions, masters and nodes adopted
#   tests/drills/linked-clouds.sh link         linked as docs/network-reference.md says for two admins; each shares its cloud
#   tests/drills/linked-clouds.sh devices      a device in each network, which trusts both networks' CAs
#   tests/drills/linked-clouds.sh check        what each side reaches of the other, and what it does not
#   tests/drills/linked-clouds.sh share        the share between the two Nextclouds: a file, a folder, 300 MB, deleted, taken back
#   tests/drills/linked-clouds.sh again        check and share after a restart of every machine, a link cut for 15 minutes, and
#                                              new WireGuard keys on north's master   (CUT=SECONDS, STEPS="tarte cut keys ...")
#   tests/drills/linked-clouds.sh unlink       the link taken away on both sides, and what is left
#   tests/drills/linked-clouds.sh all          everything above, in this order
#   tests/drills/linked-clouds.sh on NAME CMD | kiwi north|south ARGS... | dev north|south CMD | status | stop | start | down
#
# Lab on VMHOST (default lemlab: ~/kiwi-dev/LEM-LAB.md). The host of the VMs is the router: lk-out (198.51.100.0/24) is "the
# Internet" with the masters, lk-north and lk-south are the two sites behind NAT; nothing enters a site from outside. Test values
# only: the lab's key in this computer's RAM, the networks' secrets in RAM on ctl. Nothing of them is printed.
set -u
{
top=$(cd "$(dirname "$0")/../.." && pwd)
export PATH=$HOME/kiwi-dev/lem-lab/bin:$PATH
VMHOST=${VMHOST:-lemlab} N=lk608
D=/mnt/nvme_2tb/share/virt/$N IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab
K=${XDG_RUNTIME_DIR:?}/$N TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
LOGS=${LOGS:-$HOME/kiwi-dev/h-608/logs}; mkdir -p "$LOGS"; mkdir -p -m 700 "$K"
V="virsh -c qemu:///system"
declare -A IP=([ctl]=198.51.100.5 [tarte]=198.51.100.10 [crostata]=198.51.100.20 [quince]=10.88.1.11 [medlar]=10.88.2.11)
declare -A NET=([ctl]=out [tarte]=out [crostata]=out [quince]=north [medlar]=south)
declare -A MB=([ctl]=2048 [tarte]=2048 [crostata]=2048 [quince]=6144 [medlar]=5120)
declare -A CPUS=([ctl]=2 [tarte]=1 [crostata]=1 [quince]=3 [medlar]=3)
declare -A GB=([ctl]=16 [tarte]=12 [crostata]=12 [quince]=30 [medlar]=30)
declare -A ADMIN=([north]=anna [south]=bert) OF=([tarte]=north [quince]=north [crostata]=south [medlar]=south)
declare -A MASTER=([north]=tarte [south]=crostata) NODE=([north]=quince [south]=medlar)
ALL="ctl tarte crostata quince medlar"
fails=0 passes=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; passes=$((passes + 1)); else say "FAIL $2"; fails=$((fails + 1)); return 1; fi; }
vh() { ssh -o ConnectTimeout=15 "$VMHOST" "$@"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 5; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=6"
ctl() { $SSH -o ProxyJump=$VMHOST -i "$K/lab" -o UserKnownHostsFile="$K/known" -o StrictHostKeyChecking=accept-new "root@${IP[ctl]}" "$*"; }
as() { local u=$1; shift; ctl "cd /home/$u && runuser -u $u -- env HOME=/home/$u XDG_CONFIG_HOME=/home/$u/.config XDG_RUNTIME_DIR=/run/lk/$u PATH=/home/$u/bin:/usr/local/bin:/usr/bin:/bin $*"; }
k() { local n=$1; shift; as "${ADMIN[$n]}" "/opt/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }     # kiwi-server as that network's admin
on() {          # NAME COMMAND: as root on a machine, by its network's own SSH key
    local n=$1; shift; [ "$n" != ctl ] || { ctl "$@"; return; }
    local u=${ADMIN[${OF[$n]}]} f=/home/${ADMIN[${OF[$n]}]}/${OF[$n]}
    ctl "runuser -u $u -- $SSH -i $f/secrets/admin_ed25519 -o UserKnownHostsFile=$f/secrets/known_hosts ${LOGIN:-core}@${IP[$n]} $(printf %q "sudo bash -c $(printf %q "$*")")"; }
dev() { local n=$1; shift; ctl "ip netns exec dev-$n bash -c $(printf %q "$*")"; }
answers() { vh "timeout 6 bash -c 'exec 3<>/dev/tcp/$1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; }
domstate() { vh "$V domstate $N-$1 2>/dev/null | head -1"; }
is_off() { [ "$(domstate "$1")" = "shut off" ]; }
room() { "$HOME/kiwi-dev/tools/lemroom.sh" "${CPUS[$1]}" $(((MB[$1] + 1023) / 1024)) || { say "FAIL no room for $1"; exit 1; }; }

nets() {        # three routed networks and the host's NAT between them (a table of its own beside the lab's fence)
    local n s; for n in out:198.51.100 north:10.88.1 south:10.88.2; do s=${n#*:} n=${n%:*}
        vh "$V net-info lk-$n >/dev/null 2>&1 || { cat > $D/net-$n.xml; $V net-define $D/net-$n.xml && $V net-start lk-$n; } >/dev/null" <<XML || { say "FAIL lk-$n"; exit 1; }
<network><name>lk-$n</name><forward mode='open'/><bridge name='virbr-lk$n' stp='on' delay='0'/><ip address='$s.1' netmask='255.255.255.0'/></network>
XML
    done
    vh "nft delete table ip lk608 2>/dev/null; nft -f -" <<'NFT'
table ip lk608 {
  chain lk_post { type nat hook postrouting priority 100; policy accept;
    ip saddr { 10.88.1.0/24, 10.88.2.0/24 } oifname != { "virbr-lknorth", "virbr-lksouth" } masquerade
    ip saddr 198.51.100.0/24 oifname != "virbr-lk*" masquerade
  }
  chain lk_fwd { type filter hook forward priority 0; policy accept;
    ct state established,related accept
    ip saddr 198.51.100.5 oifname "virbr-lk*" accept comment "ctl stands at both sites, as an admin at home does"
    oifname { "virbr-lknorth", "virbr-lksouth" } drop
  }
  chain lk_cut { type filter hook forward priority -5; policy accept;
  }
}
NFT
    check $? "the networks lk-out, lk-north, lk-south and their NAT"; }

vm() {          # NAME KEYS-FILE: a Debian 13 VM with its fixed address; the keys log in as root
    local n=$1 a=${IP[$1]}
    vh "$V dominfo $N-$n" >/dev/null 2>&1 && return 0
    room "$n"
    vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 $n.qcow2; qemu-img resize -q $n.qcow2 ${GB[$n]}G; rm -rf seed-$n; mkdir seed-$n; cd seed-$n
        printf 'instance-id: $N-$n\nlocal-hostname: $n\n' > meta-data
        { printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n'; sed 's/^/  - /'; } > user-data
        printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [$a/24]\n    routes: [{to: default, via: ${a%.*}.1}]\n    nameservers: {addresses: [${a%.*}.1]}\n' > network-config
        xorriso -as mkisofs -quiet -output ../seed-$n.iso -volid cidata -joliet -rock user-data meta-data network-config
        virt-install --connect qemu:///system --name $N-$n --memory ${MB[$n]} --vcpus ${CPUS[$n]} --cpu host-passthrough --osinfo linux2022 --graphics none \
            --noautoconsole --import --disk path=$D/$n.qcow2,bus=virtio,discard=unmap --disk path=$D/seed-$n.iso,device=cdrom \
            --network network=lk-${NET[$n]},model=virtio >/dev/null" < "$2" || { say "FAIL the VM $n"; exit 1; }
    wait_for 180 answers "$a"; check $? "$n answers at $a"; }

code() { git -C "$top" archive HEAD | ctl 'rm -rf /opt/kiwi; mkdir -p /opt/kiwi; tar x -C /opt/kiwi'; }

t_vms() {
    vh "mkdir -p $D"
    [ -s "$K/lab" ] || { ssh-keygen -q -t ed25519 -N '' -C lk608 -f "$K/lab"; : > "$K/known"; }
    nets; vm ctl "$K/lab.pub"
    ctl 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        apt-get -qq update; apt-get -qq install -y python3-yaml python3-jinja2 openssl xorriso cpio curl xz-utils wireguard-tools rsync git sudo dnsutils netcat-openbsd nftables >/dev/null
        printf "d /run/lk 0755 root root -\nd /run/lk/anna 0700 anna anna -\nd /run/lk/bert 0700 bert bert -\n" > /etc/tmpfiles.d/lk.conf
        for u in anna bert; do id $u >/dev/null 2>&1 || useradd -m -s /bin/bash $u; mkdir -p /home/$u/bin
            [ -s /home/$u/.ssh/id_ed25519 ] || runuser -u $u -- ssh-keygen -q -t ed25519 -N "" -C $u -f /home/$u/.ssh/id_ed25519
            cat > /home/$u/bin/secret-tool <<"SH"
#!/bin/sh
# the lab keyring of this user: a file for each key, in RAM
d=$XDG_RUNTIME_DIR/keyring; umask 077; mkdir -p "$d"; what=$1; for id; do :; done; f=$d/$(printf %s "$id" | tr / _)
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
SH
            chmod 755 /home/$u/bin/secret-tool; chown -R $u: /home/$u; done
        systemd-tmpfiles --create /etc/tmpfiles.d/lk.conf' > "$LOGS/ctl.log" 2>&1; check $? "ctl has what kiwi-server needs, for anna and for bert"
    (cd "$TOOLS" && tar c age age-keygen) | ctl 'tar x -C /usr/local/bin --no-same-owner && chmod 755 /usr/local/bin/age*'
    code; k north --version; check $? "kiwi-server of this checkout runs on ctl"
    local n u; for n in tarte quince crostata medlar; do u=${ADMIN[${OF[$n]}]}
        { cat "$K/lab.pub"; ctl "cat /home/$u/.ssh/id_ed25519.pub"; } > "$K/keys-$n"; vm "$n" "$K/keys-$n"; done; }

init() {        # NETWORK DOMAIN: the first-run questions, answered; the master's Debian is the rented server's own
    local n=$1; as "${ADMIN[$n]}" "test -s $n/fleet.yaml" && return 0
    as "${ADMIN[$n]}" "tee answers.json >/dev/null" <<JSON
{"domain": "$2", "timezone": "Etc/UTC", "keyboard": "us", "locale": "en_US.UTF-8", "admin_account": "${ADMIN[$n]}",
 "master_where": "vps", "master_name": "${MASTER[$n]}", "master_address": "${IP[${MASTER[$n]}]}", "exit": "direct",
 "nodes": [], "backup": "later"}
JSON
    # (a rented server that runs Debian already, its disk plain and accepted as it is)
    k "$n" init "$n/fleet.yaml" --answers answers.json 2>&1 | grep -v AGE-SECRET-KEY > "$LOGS/init-$n.log"
    as "${ADMIN[$n]}" "sed -i 's/^    target: debian/&\n    quiet: [disk-plain]/; s/^      encrypt: true/      encrypt: false/' $n/fleet.yaml"
    as "${ADMIN[$n]}" "grep -q disk-plain $n/fleet.yaml"; check $? "$n: the first-run questions make the network"; }

adopt() {       # NAME APPS: the node is added and adopted as its Debian runs, plain disk accepted
    local m=$1 n=${OF[$1]}
    printf '\n' | k "$n" add "$n/fleet.yaml" node "$m" --take-over "root@${IP[$m]}" --password-stdin --accept-plain-disk --default-gateway "${IP[$m]%.*}.1" --modules "$2" > "$LOGS/add-$m.log" 2>&1
    check $? "$n: the node $m is added and adopted"; }

t_networks() {
    local n; for n in north south; do init $n $n.internal
        k $n adopt $n/fleet.yaml "${MASTER[$n]}" --as "root@${IP[${MASTER[$n]}]}" > "$LOGS/adopt-${MASTER[$n]}.log" 2>&1 </dev/null
        check $? "$n: the master ${MASTER[$n]} is adopted"; done
    adopt quince reverse-proxy,cloud,paste,control; adopt medlar reverse-proxy,cloud,paste; }

t_status() { vh "$V list --all | grep -E 'Id|$N-'; du -sh $D"; "$HOME/kiwi-dev/tools/lemroom.sh" 1 1; }

case ${1:-} in
vms|networks|status) c=$1; shift; "t_$c" "$@" ;;
on) shift; on "$@"; exit ;;
kiwi) shift; k "$@"; exit ;;
dev) shift; dev "$@"; exit ;;
*) sed -n '2,26p' "$0"; exit 2 ;;
esac
say "$passes passed, $fails failed"
[ $fails = 0 ]; exit
}
