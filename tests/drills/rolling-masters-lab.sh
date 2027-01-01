#!/usr/bin/env bash
# Masters in turns on whole machines (docs/design/two-masters.md; backlog 576): a made-up network of virtual machines on which
# rolling-masters.sh runs. Two masters in use (fig runs Podman, plum Docker), a node with an app (sloe), the control node (rowan) and
# a plain WireGuard client (phone, in a network namespace on ctl, the administrator's computer).
#
#   tests/drills/rolling-masters-lab.sh up               the networks, the VMs, the network of this checkout, kept as `before`
#   tests/drills/rolling-masters-lab.sh keep|back NAME   every VM's disk kept as NAME; all of them put back to it
#   tests/drills/rolling-masters-lab.sh code             this checkout onto ctl and the control node (after a repair)
#   tests/drills/rolling-masters-lab.sh turns            1. Update network with a restart waiting on both masters
#   tests/drills/rolling-masters-lab.sh young            1b. the same, with sessions that are young when the first master goes
#   tests/drills/rolling-masters-lab.sh held             1c. a node does not get back to the first master: the second one is left alone
#   tests/drills/rolling-masters-lab.sh hangs            2. the first master stops in the middle of its turn and stays off, then comes back
#   tests/drills/rolling-masters-lab.sh backup|pihole    3. rolling-masters.sh's own steps, beside an Update network
#   tests/drills/rolling-masters-lab.sh control          4. the control node restarts in the middle of the first master's turn
#   tests/drills/rolling-masters-lab.sh byhand           5. a person's Reboot of the second master while the first is in its turn
#   tests/drills/rolling-masters-lab.sh windows MINUTES  6. both masters with the same maintenance window
#   tests/drills/rolling-masters-lab.sh return MASTER [TIMES]   a restart alone: how long until it hears each peer again
#   tests/drills/rolling-masters-lab.sh status | on NAME CMD | kiwi ARGS... | dev CMD | down
#
# N=NAME: the prefix of the VMs, their networks and their folder on VMHOST (default lemlab: ~/kiwi-dev/LEM-LAB.md). LOGS: a folder here.
# The host of the VMs is the router: out is "the Internet" (198.51.100.0/24) with the masters and ctl, home the nodes' site behind its NAT.
# The control node's image is the release's with this checkout's files over it, from a registry on ctl, as version 2.999.0: an update
# of the network pulls it there and never takes a real release over it. OVER=FOLDER: files put over the checkout (a module not vendored yet). Test values only, on throwaway disks; no secret is printed.
set -u
{
top=$(cd "$(dirname "$0")/../.." && pwd)
export PATH=$HOME/kiwi-dev/lem-lab/bin:$PATH
VMHOST=${VMHOST:-lemlab} N=${N:-turnslab} BASE=${BASE:-2.451.0} LAB_VERSION=2.999.0
D=/mnt/nvme_2tb/share/virt/$N IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab
K=${XDG_RUNTIME_DIR:?}/$N TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
LOGS=${LOGS:-$K/logs}; mkdir -p -m 700 "$K"; mkdir -p "$LOGS"
V="virsh -c qemu:///system"
[ "$VMHOST" != lemlab ] || { sed "s#^\( *ControlPath\).*#\1 $K/c-%C#" "$HOME/kiwi-dev/lem-lab/ssh.conf" > "$K/ssh.conf"; ssh() { /usr/bin/ssh -F "$K/ssh.conf" "$@"; }; SSHCONF="-F $K/ssh.conf"; }
declare -A IP=([ctl]=198.51.100.5 [fig]=198.51.100.10 [plum]=198.51.100.20 [rowan]=10.76.1.11 [sloe]=10.76.1.12)
declare -A NET=([ctl]=out [fig]=out [plum]=out [rowan]=home [sloe]=home)
declare -A MB=([ctl]=1536 [fig]=1536 [plum]=2048 [rowan]=3072 [sloe]=2048)
declare -A CPUS=([ctl]=1 [fig]=1 [plum]=1 [rowan]=2 [sloe]=1)
declare -A GB=([ctl]=14 [fig]=10 [plum]=12 [rowan]=20 [sloe]=12)
MACHINES="fig plum rowan sloe" ALL="ctl fig plum rowan sloe"
F=net/fleet.yaml DOMAIN=berry.internal IMAGE=derlocke-ng/kiwi-server-control
fails=0 passes=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; passes=$((passes + 1)); else say "FAIL $2"; fails=$((fails + 1)); return 1; fi; }
vh() { ssh -o ConnectTimeout=15 "$VMHOST" "$@"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 3; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=6"
ctl() { ${SSH/#ssh/ssh ${SSHCONF:-}} -o ProxyJump=$VMHOST -i "$K/lab" -o UserKnownHostsFile="$K/known" -o StrictHostKeyChecking=accept-new "root@${IP[ctl]}" "$*"; }
as() { ctl "cd /home/anna && runuser -u anna -- env HOME=/home/anna XDG_CONFIG_HOME=/home/anna/.config XDG_RUNTIME_DIR=/run/l5/anna PATH=/home/anna/bin:/usr/local/bin:/usr/bin:/bin $*"; }
k() { as "/opt/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }       # this checkout's kiwi-server, as the network's admin
on() {          # NAME COMMAND: as root on a machine, with the network's own admin login
    local n=$1 key=/home/anna/net/secrets/admin_ed25519; shift; [ "$n" != ctl ] || { ctl "$@"; return; }
    ctl "$SSH -i $key -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no core@${IP[$n]} $(printf %q "sudo bash -c $(printf %q "$*")")"; }
dev() { ctl "ip netns exec phone bash -c $(printf %q "$*")"; }
answers() { vh "timeout 6 bash -c 'exec 3<>/dev/tcp/$1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; }
domstate() { vh "$V domstate $N-$1 2>/dev/null | head -1"; }
is_off() { [ "$(domstate "$1")" = "shut off" ]; }
room() { "$HOME/kiwi-dev/tools/lemroom.sh" "${CPUS[$1]}" $(((MB[$1] + 1023) / 1024)) > "$K/room" || { cat "$K/room"; say "FAIL no room for $1"; exit 1; }; }

nets() {
    local n s; for n in out:198.51.100 home:10.76.1; do IFS=: read -r n s <<< "$n"
        vh "$V net-info $N-$n >/dev/null 2>&1 || { cat > $D/net-$n.xml; $V net-define $D/net-$n.xml && $V net-start $N-$n; } >/dev/null" <<XML || { say "FAIL $N-$n"; exit 1; }
<network><name>$N-$n</name><forward mode='open'/><bridge name='virbr-t5$n' stp='on' delay='0'/><ip address='$s.1' netmask='255.255.255.0'></ip></network>
XML
    done
    vh "nft delete table inet $N 2>/dev/null; nft -f -" <<NFT
table inet $N {
  chain l5_post { type nat hook postrouting priority 100; policy accept;
    ip saddr 10.76.1.0/24 oifname != "virbr-t5home" masquerade
    ip saddr 198.51.100.0/24 oifname != "virbr-t5*" masquerade
  }
  chain l5_fwd { type filter hook forward priority 0; policy accept;
    ct state established,related accept
    ip saddr ${IP[ctl]} oifname "virbr-t5*" accept comment "ctl stands at the site, as an admin at home does"
    iifname "virbr-t5home" oifname "virbr-t5home" accept
    oifname "virbr-t5home" drop
  }
}
NFT
    check $? "the networks out and home, and the NAT between them"; }

vm() {          # NAME KEYS-FILE: a Debian 13 VM with its address; the keys log in as root
    local n=$1 a=${IP[$1]} mac; mac=$(printf '52:54:00:76:%02x:%02x' "${a##*.}" "$(cut -d. -f3 <<< "$a")")
    vh "$V dominfo $N-$n" >/dev/null 2>&1 && return 0
    room "$n"
    vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 $n.qcow2; qemu-img resize -q $n.qcow2 ${GB[$n]}G; rm -rf seed-$n; mkdir seed-$n; cd seed-$n
        printf 'instance-id: $N-$n\nlocal-hostname: $n\n' > meta-data
        { printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n'; sed 's/^/  - /'; } > user-data
        $(cat "$top/tests/drills/seed-host-key.sh")
        printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [$a/24]\n    routes: [{to: default, via: ${a%.*}.1}]\n    nameservers: {addresses: [${a%.*}.1]}\n' > network-config
        xorriso -as mkisofs -quiet -output ../seed-$n.iso -volid cidata -joliet -rock user-data meta-data network-config
        virt-install --connect qemu:///system --name $N-$n --memory ${MB[$n]} --vcpus ${CPUS[$n]} --cpu host-passthrough --osinfo linux2022 --graphics none \
            --noautoconsole --import --disk path=$D/$n.qcow2,bus=virtio,discard=unmap --disk path=$D/seed-$n.iso,device=cdrom \
            --network network=$N-${NET[$n]},model=virtio,mac=$mac >/dev/null" < "$2" || { say "FAIL the VM $n"; exit 1; }
    wait_for 180 answers "$a"; check $? "$n answers at $a"; }

t_code() {      # this checkout on ctl, and as the control node's image in ctl's registry
    (cd "$top" && git ls-files -z | tar c --null -T - 2>/dev/null) | ctl "rm -rf /opt/kiwi-next; mkdir -p /opt/kiwi-next; tar x -C /opt/kiwi-next --no-same-owner"
    [ -z "${OVER:-}" ] || tar c -C "$OVER" . | ctl 'tar x -C /opt/kiwi-next --no-same-owner'
    ctl "sed -i 's/^VERSION = .*/VERSION = \"$LAB_VERSION\"/' /opt/kiwi-next/lib/kiwiserver/__init__.py; rm -rf /opt/kiwi; mv /opt/kiwi-next /opt/kiwi"
    k --version > "$LOGS/version.log" 2>&1; check $? "kiwi-server on ctl: $(tail -n 1 "$LOGS/version.log")"
    ctl "set -e; d=\$(mktemp -d -p /var/tmp); mkdir \$d/t; tar c -C /opt/kiwi --exclude=./tests --exclude=./docs --exclude=./gui . | tar x -C \$d/t
        printf 'FROM ghcr.io/$IMAGE:$BASE\nRUN rm -rf /opt/kiwi-server\nCOPY t /opt/kiwi-server\n' > \$d/Containerfile
        podman build -q -t lab-control \$d; rm -rf \$d; for t in $LAB_VERSION 2; do podman push -q --tls-verify=false lab-control docker://127.0.0.1:5000/$IMAGE:\$t; done" > "$LOGS/image.log" 2>&1; check $? "the control node's image is in ctl's registry"; }

t_vms() {
    vh "mkdir -p $D"; [ -s "$K/lab" ] || { ssh-keygen -q -t ed25519 -N '' -C "$N" -f "$K/lab"; : > "$K/known"; }
    nets; vm ctl "$K/lab.pub"
    ctl 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        apt-get -qq update; apt-get -qq install -y python3-yaml python3-jinja2 openssl xorriso cpio curl xz-utils wireguard-tools rsync git sudo dnsutils podman docker-registry >/dev/null
        sed -i "/^auth:/,/^[^ ]/{/^auth:/d; /^ /d}" /etc/docker/registry/config.yml; systemctl enable -q docker-registry; systemctl restart docker-registry
        printf "d /run/l5 0755 root root -\nd /run/l5/anna 0700 anna anna -\n" > /etc/tmpfiles.d/l5.conf
        id anna >/dev/null 2>&1 || useradd -m -s /bin/bash anna; mkdir -p /home/anna/bin
        [ -s /home/anna/.ssh/id_ed25519 ] || runuser -u anna -- ssh-keygen -q -t ed25519 -N "" -C anna -f /home/anna/.ssh/id_ed25519
        cat > /home/anna/bin/secret-tool <<"SH"
#!/bin/sh
# the lab keyring of this user: a file for each key (on this throwaway disk: the lab keeps and puts back whole machines)
d=$HOME/.keyring; umask 077; mkdir -p "$d"; what=$1; for id; do :; done; f=$d/$(printf %s "$id" | tr / _)
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
SH
        chmod 755 /home/anna/bin/secret-tool; chown -R anna: /home/anna; systemd-tmpfiles --create /etc/tmpfiles.d/l5.conf' > "$LOGS/ctl.log" 2>&1; check $? "ctl has what kiwi-server needs"
    (cd "$TOOLS" && tar c age age-keygen) | ctl 'tar x -C /usr/local/bin --no-same-owner && chmod 755 /usr/local/bin/age*'
    t_code; { cat "$K/lab.pub"; ctl "cat /home/anna/.ssh/id_ed25519.pub"; } > "$K/keys"
    local n; for n in $MACHINES; do vm "$n" "$K/keys"; done
    ctl "printf '[[registry]]\nprefix = \"ghcr.io/$IMAGE\"\nlocation = \"${IP[ctl]}:5000/$IMAGE\"\ninsecure = true\n' > /var/tmp/99-lab.conf; for i in 1 2 3 4 5; do runuser -u anna -- $SSH -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@${IP[rowan]} 'mkdir -p /etc/containers/registries.conf.d; cat > /etc/containers/registries.conf.d/99-lab.conf' < /var/tmp/99-lab.conf && exit 0; sleep 5; done; exit 1"; check $? "rowan pulls the control node's image from ctl"; }

# ---- the network ---------------------------------------------------------------------------------------------------------------------
init() {        # the first-run questions, answered; the masters' Debian is the rented servers' own, their plain disks accepted
    as "test -s $F" && return 0
    as "tee answers.json >/dev/null" <<JSON
{"domain": "$DOMAIN", "timezone": "Etc/UTC", "keyboard": "us", "locale": "en_US.UTF-8", "admin_account": "anna",
 "master_where": "vps", "master_name": "fig", "master_address": "${IP[fig]}", "mesh": "10.57.0.0/16", "exit": "direct", "nodes": [], "backup": "later"}
JSON
    k init $F --answers answers.json 2>&1 | grep -v AGE-SECRET-KEY > "$LOGS/init.log"
    # plum, Docker: a standby master in the file, made a second master in use before its first apply
    as "python3 -" <<PY
import re
f = "$F"; t = open(f).read()
t = re.sub(r"(?m)^(    target: debian)$", r"\1\n    quiet: [disk-plain]\n    standby:\n      plum: { target: debian, endpoint: ${IP[plum]}, quiet: [disk-plain], network: { dhcp: false, address: ${IP[plum]}/24, gateway: 198.51.100.1 } }", t, count=1)
open(f, "w").write(t.replace("      encrypt: true", "      encrypt: false"))
PY
    k masters $F plum --in-use --yes > "$LOGS/in-use.log" 2>&1 </dev/null; check $? "two masters in use"
    as "python3 -" <<PY
import re
f = "$F"; t = open(f).read()
head, rest = t.split("\n  plum:\n", 1); rest = re.sub(r"(?m)^    master:\n", "    master:\n      runtime: docker\n", rest, count=1)
open(f, "w").write(head + "\n  plum:\n" + rest)
PY
    as "grep -c 'runtime: docker' $F" | grep -qx 1; check $? "the network's file: fig with Podman, plum with Docker"; }
node() {        # NAME APPS: written into the network's file, then adopted as its Debian runs
    local x=$1; ctl "grep -q '^  $x:' /home/anna/$F || cat >> /home/anna/$F" <<YAML
  $x:
    role: node
    target: debian
    node:
      preset: minimal
      modules: [$2]
    network: { dhcp: false, address: ${IP[$x]}/24, gateway: ${IP[$x]%.*}.1 }
    quiet: [disk-plain]
YAML
    adopt "$x"; }
adopt() { k adopt $F "$1" --as "root@${IP[$1]}" --new-host-key --fingerprint "$(vh "cat $D/seed-$1/fingerprint")" > "$LOGS/adopt-$1.log" 2>&1 </dev/null; check $? "$1 is adopted"; }
apply() { k apply $F "$@" > "$LOGS/apply-$(date +%H%M%S)-${1:-}.log" 2>&1 </dev/null; }
first_names() { # Docker, a second master: Pi-hole's first start waits for a name it can only ask itself (repaired with backlog 271)
    on plum 'docker exec km-pihole test -s /etc/pihole/gravity.db && exit 0; docker exec km-vpn-server iptables -t nat -I KIWI_OUTPUT -d 127.0.0.11 -j RETURN; docker restart km-pihole >/dev/null
        for _ in $(seq 30); do sleep 5; docker exec km-pihole test -s /etc/pihole/gravity.db && exit 0; done; exit 1' </dev/null; }

open_control() {        # its store is closed after each start (plain disks here), until the page gets the network password, on its own localhost
    ctl "cat /home/anna/.netpw" | on rowan "podman exec -i kn-control python3 -c 'import sys, time, urllib.error, urllib.parse, urllib.request as r
class Stay(r.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
pw = urllib.parse.urlencode({\"password\": sys.stdin.readline().strip()}).encode()
for _ in range(36):
    try: r.build_opener(Stay).open(\"http://127.0.0.1:8740/login\", pw, timeout=20); sys.exit(1)
    except urllib.error.HTTPError as e: sys.exit(0 if e.code == 303 else 1)
    except OSError: time.sleep(5)
sys.exit(1)'"; }
control() {     # its data on the control node, as the administrator gives it there (a made-up network password)
    ctl 'umask 077; p=/home/anna/.netpw; [ -s $p ] && exit 1; { head -c 15 /dev/urandom | base64 | tr -d "+/=" > $p; chown anna: $p; }; cat $p $p' > "$K/netpw" &&
        k serve $F --set-password < "$K/netpw" > "$LOGS/control.log" 2>&1; rm -f "$K/netpw"
    k control push $F >> "$LOGS/control.log" 2>&1 </dev/null; open_control; check $? "the control node holds its network, its store open"; }
phone() {       # a device's WireGuard config in a network namespace on ctl (its tunnel leaves by ctl's line), and the drill's script
    as "test -s net/secrets/devices/phone.conf" || k device add $F phone --group devices > "$LOGS/device-phone.log" 2>&1 </dev/null
    ctl "set -e; c=/home/anna/net/secrets/devices/phone.conf; ip netns del phone 2>/dev/null || true; ip link del wg-phone 2>/dev/null || true
        ip netns add phone; ip -n phone link set lo up; ip link add wg-phone type wireguard; umask 077
        grep -vE '^ *(Address|DNS|MTU|PostUp|PreDown|Table)' \$c > /run/l5/wg.conf; wg setconf wg-phone /run/l5/wg.conf; rm /run/l5/wg.conf; umask 022
        ip link set wg-phone netns phone; for a in \$(sed -n 's/^ *Address *= *//p' \$c | tr ',' ' '); do ip -n phone addr add \$a dev wg-phone; done
        ip -n phone link set wg-phone mtu 1280 up
        for r in \$(sed -n 's/^ *AllowedIPs *= *//p' \$c | tr ',' ' '); do ip -n phone route replace \$r dev wg-phone; done
        mkdir -p /etc/netns/phone; { sed -n 's/^ *DNS *= *//p' \$c | tr ',' '\n' | sed 's/^ */nameserver /'; echo 'options timeout:1 attempts:1'; } > /etc/netns/phone/resolv.conf
        printf 'hosts: files dns\n' > /etc/netns/phone/nsswitch.conf; printf '127.0.0.1 localhost\n' > /etc/netns/phone/hosts"; check $? "the phone is on the VPN"; }
pc() {          # the administrator's computer (ctl) is on the VPN, split, and finds the control page: how the jobs reach it
    as "test -s net/secrets/devices/pc.conf" || k device add $F pc --group devices --split > "$LOGS/device-pc.log" 2>&1 </dev/null
    ctl "set -e; c=/home/anna/net/secrets/devices/pc.conf; ip link del wg-pc 2>/dev/null || true; ip link add wg-pc type wireguard; umask 077
        grep -vE '^ *(Address|DNS|MTU|PostUp|PreDown|Table)' \$c > /run/l5/wg.conf; wg setconf wg-pc /run/l5/wg.conf; rm /run/l5/wg.conf; umask 022
        for a in \$(sed -n 's/^ *Address *= *//p' \$c | tr ',' ' '); do ip addr add \$a dev wg-pc; done; ip link set wg-pc mtu 1280 up
        for r in \$(sed -n 's/^ *AllowedIPs *= *//p' \$c | tr ',' ' '); do ip route replace \$r dev wg-pc; done
        d=\$(sed -n 's/^ *DNS *= *\([0-9.]*\).*/\1/p' \$c); for i in \$(seq 20); do a=\$(dig +short +time=2 +tries=1 @\$d control.$DOMAIN A | tail -n 1); [ -z \"\$a\" ] || break; sleep 2; done
        sed -i '/$DOMAIN/d' /etc/hosts; echo \"\$a control.$DOMAIN\" >> /etc/hosts; grep -q '^[0-9]' <<< \"\$a\"" 2>> "$LOGS/pc.log"; check $? "the administrator's computer is on the VPN"; }
t_network() {
    init; adopt plum; first_names; adopt fig; apply plum; check $? "both masters know each other"
    node rowan "mesh, reverse-proxy, control"; node sloe "mesh, reverse-proxy, paste"
    k masters $F plum --places > "$LOGS/places.log" 2>&1 </dev/null; check $? "every machine has a place on plum"
    apply rowan sloe fig plum; check $? "applied again, all four"; control; pc; phone; k control push $F >> "$LOGS/control.log" 2>&1 </dev/null; check $? "the control node has it all"; }

t_keep() {      # NAME: the machines off, their disks kept, on again
    local n; for n in $ALL; do vh "$V shutdown $N-$n >/dev/null 2>&1"; done; for n in $ALL; do wait_for 120 is_off "$n" || vh "$V destroy $N-$n >/dev/null 2>&1"; done
    vh "set -e; mkdir -p $D/kept-$1; for n in $ALL; do cp --reflink=auto $D/\$n.qcow2 $D/kept-$1/; done"; check $? "every disk kept as $1"; starts; }
t_back() {
    local n; vh "test -d $D/kept-$1" || { say "no kept $1"; exit 2; }
    for n in $ALL; do vh "$V destroy $N-$n >/dev/null 2>&1; cp --reflink=auto $D/kept-$1/$n.qcow2 $D/$n.qcow2"; done; starts; }
starts() {
    local n; for n in $ALL; do vh "$V start $N-$n >/dev/null 2>&1"; done; for n in $ALL; do wait_for 180 answers "${IP[$n]}" || say "FAIL $n does not answer"; done
    ctl 'systemd-tmpfiles --create /etc/tmpfiles.d/l5.conf'; k secrets open $F > "$LOGS/open.log" 2>&1 </dev/null; check $? "the administrator's store is open"
    wait_for 240 open_control; check $? "the control node's store is open"; pc; phone; }

# ---- what the steps use --------------------------------------------------------------------------------------------------------------
boot() { on "$1" 'cat /proc/sys/kernel/random/boot_id' </dev/null 2>/dev/null; }
due() { local n; for n in "$@"; do on "$n" 'touch /run/reboot-required' </dev/null; done; }     # an OS update waits for a restart there
is_due() { on "$1" 'test -e /run/reboot-required' </dev/null; }
page_way() {    # the administrator's computer finds the control page through the first master that answers
    ctl "for d in \$(sed -n 's/^ *DNS *= *//p' /home/anna/net/secrets/devices/pc.conf | tr ',' ' '); do a=\$(dig +short +time=2 +tries=1 @\$d control.$DOMAIN A | grep -E '^[0-9.]+\$' | tail -n 1)
        [ -z \"\$a\" ] || ! curl -sk -o /dev/null -m 5 --resolve control.$DOMAIN:443:\$a https://control.$DOMAIN/ || { sed -i '/$DOMAIN/d' /etc/hosts; echo \"\$a control.$DOMAIN\" >> /etc/hosts; exit 0; }; done; exit 1"; }
job() {         # ACTION [MACHINE...]: a person's job through the page's API, followed in the background; its ID into $J
    local out; page_way || say "SEEN no way to the control page"; out=$LOGS/run-$(date +%H%M%S)-$1.log; k control run $F "$@" > "$out" 2>&1 </dev/null &
    FOLLOWS=$!; wait_for 60 grep -q ', as job ' "$out" || { say "FAIL the job $* did not start: $(tail -n 1 "$out")"; fails=$((fails + 1)); return 1; }
    J=$(sed -n 's/.*, as job \([0-9a-z-]*\).*/\1/p' "$out" | head -n 1); say "$* is job $J"; }
look() {        # JOB: its log so far, its state and what its page says, from the control node's own files
    on rowan "podman exec -i kn-control python3 - $1" > "$K/look" 2>/dev/null <<'PY'
import glob, json, sys
j = sys.argv[1]
def first(*names): return next((x for y in names for x in sorted(glob.glob(y % j))), None)
log = first("/run/kiwi/*/jobs/%s.log", "/store-ram/logs/%s.log", "/store-ram/*/logs/%s.log")
sys.stdout.write(open(log).read() if log else "")
rec = first("/run/kiwi/*/jobs/%s.json", "/fleet/control/jobs/%s.json")
rec = json.load(open(rec)) if rec else {}
print("\njob %s: %s, %s" % (j, rec.get("state"), json.dumps({k: rec[k] for k in ("waits", "error", "said", "summary") if rec.get(k)})))
PY
    [ -s "$K/look" ] && cp "$K/look" "$LOGS/job-$1.log"; }
state() { look "$1"; sed -n "s/^job $1: \([a-z]*\),.*/\1/p" "$K/look"; }
line() { look "$1"; grep -Eq "$2" "$K/look"; }
over() { case $(state "$1") in ''|waiting|running) return 1 ;; esac; }
followed() { ! kill -0 "$FOLLOWS" 2>/dev/null; }
ended() {       # JOB SECONDS STATE: it ends within that time, and so
    wait_for "$2" over "$1"; local s; s=$(state "$1"); wait_for 90 followed    # (its last step takes the network's files back here)
    [ "$s" = "$3" ]; check $? "the job $1 ended: ${s:-no answer}${4:+ ($4)}"
    grep -E '^(error|warning):|one after the other|not rebooted|rebooting|back from|skipped' "$LOGS/job-$1.log" | cut -c1-300 | sed 's/^/    /'; }
dns_of() { ctl "sed -n 's/^ *DNS *= *//p' /home/anna/net/secrets/devices/phone.conf | tr ',' ' '"; }
watch() {       # rolling-masters.sh: "both" and "client" on the phone, "client" on sloe, until `seen`
    local d n=$DOMAIN; d=$(dns_of); say "both masters' DNS servers, as the phone has them: $d"
    ctl 'cat > /var/tmp/rm.sh; rm -f /run/l5/stop' < "$top/tests/drills/rolling-masters.sh"
    on sloe 'cat > /var/tmp/rm.sh; rm -f /run/l5-stop' < "$top/tests/drills/rolling-masters.sh"
    ctl "systemd-run -q --collect --unit l5-both -p StandardOutput=truncate:/var/tmp/both.txt -E STOP=/run/l5/stop ip netns exec phone bash /var/tmp/rm.sh both 14400 $d
        systemd-run -q --collect --unit l5-client -p StandardOutput=truncate:/var/tmp/client.txt -E STOP=/run/l5/stop ip netns exec phone bash /var/tmp/rm.sh client 14400 https://paste.sloe.$n/ https://status.rowan.$n/"
    on sloe "systemd-run -q --collect --unit l5-both -p StandardOutput=truncate:/var/tmp/both.txt -E STOP=/run/l5-stop bash /var/tmp/rm.sh both 14400 $d
        systemd-run -q --collect --unit l5-client -p StandardOutput=truncate:/var/tmp/client.txt -E STOP=/run/l5-stop bash /var/tmp/rm.sh client 14400 https://control.$n/ https://status.rowan.$n/" </dev/null
    WATCHED=$(date +%H%M%S); }
seen() {        # WHAT: what they saw; fails when both masters were away at once
    ctl 'touch /run/l5/stop; while systemctl is-active -q l5-both l5-client; do sleep 1; done; cat /var/tmp/both.txt; echo "the phone:"; cat /var/tmp/client.txt' > "$LOGS/seen-$WATCHED.txt"
    on sloe 'touch /run/l5-stop; while systemctl is-active -q l5-both l5-client; do sleep 1; done; echo "sloe:"; cat /var/tmp/both.txt /var/tmp/client.txt' </dev/null >> "$LOGS/seen-$WATCHED.txt"
    sed 's/^/    /' "$LOGS/seen-$WATCHED.txt"; [ "$(grep -c '^both away: 0 spans' "$LOGS/seen-$WATCHED.txt")" = 2 ]; check $? "$1: never both masters away"; }
boots() { B_fig=$(boot fig) B_plum=$(boot plum); [ -n "$B_fig" ] && [ -n "$B_plum" ]; check $? "both masters answer"; }
rebooting() { wait_for 1800 line "$1" "^:: $2: .*rebooting"; check $? "$2 is in the middle of its turn: it reboots"; }

t_turns() {     # 1. one after the other, never both away
    boots; due fig plum; watch; job update || return; ended "$J" 2700 ok
    [ "$(boot fig)" != "$B_fig" ] && [ "$(boot plum)" != "$B_plum" ]; check $? "both masters restarted"; seen "Update network"; }

young() {       # the nodes' sessions with fig are new as it goes: WireGuard keeps such a one for 180 s, whatever became of fig
    local n; for n in rowan sloe; do on $n 'i=kiwi-mesh-a; k=$(wg show $i peers); conf=$(wg showconf $i | sed -n "/^\[Peer\]/,\$p"); wg set $i peer "$k" remove; wg addconf $i <(echo "$conf")
        for _ in 1 2 3 4 5 6; do sleep 1; at=$(wg show $i latest-handshakes | cut -f 2); [ "$at" = 0 ] || break; done; date -d "@$at" "+$(hostname -s): a new session with fig from %T"' </dev/null | sed 's/^/    /'; done; }
t_young() {     # 1b. as 1., with sessions that are young when the first master goes: its peers come back as late as they can
    boots; due fig plum; watch; job update || return; rebooting "$J" fig; young; ended "$J" 2700 ok
    [ "$(boot fig)" != "$B_fig" ] && [ "$(boot plum)" != "$B_plum" ]; check $? "both masters restarted"
    on fig 'journalctl -b -u km-vpn-server -o short --no-pager | grep "heard here"' </dev/null | sed 's/^/    fig: /'; grep 'peers' "$LOGS/job-$J.log" | sed 's/^/    /'; seen "Update network, young sessions"; }

t_held() {      # 1c. sloe no longer gets to fig after its restart (its packets are dropped on the way): plum is left as it is, and sloe is named
    boots; due fig plum; watch; job update || return; rebooting "$J" fig; vh "nft insert rule inet $N l5_fwd ip saddr ${IP[sloe]} ip daddr ${IP[fig]} udp dport 51820 drop"
    ended "$J" 2700 stopped "sloe is on plum only"; line "$J" '^warning: plum is needed by sloe: skipped'; check $? "the job names sloe"; [ "$(boot plum)" = "$B_plum" ]; check $? "plum was not touched"
    sleep 120; [ "$(boot plum)" = "$B_plum" ]; check $? "nor later, by the control node"; seen "sloe is on plum only"; nets; sleep 30; watch; job update || return; ended "$J" 2700 ok "sloe is on both again"
    [ "$(boot plum)" != "$B_plum" ]; check $? "plum had its restart"; seen "the update after it"; }

t_return() {    # MASTER [TIMES]: it restarts, the nodes' sessions with it are new: seconds from its VPN server's start to each peer's first handshake
    local m=$1 i t0; for i in $(seq "${2:-1}"); do
        [ "$m" != fig ] || young; t0=$(boot "$m"); on "$m" 'systemctl reboot' </dev/null >/dev/null 2>&1; sleep 10; wait_for 240 answers "${IP[$m]}"
        say "SEEN $m ($i), first handshakes after: $(on "$m" "bash -s ${RETURN_WAIT:-200}" <<'SH'
end=$(( $(date +%s) + $1 )); rt=podman; systemctl cat km-vpn-server.service >/dev/null 2>&1 || rt=docker; declare -A first
while (( $(date +%s) < end )); do
    while read -r k at; do [ "${at:-0}" = 0 ] || [ -n "${first[$k]:-}" ] || first[$k]=$at; done < <($rt exec km-vpn-server wg show wg0 latest-handshakes 2>/dev/null)
    sleep 2; done
up=$($rt inspect -f '{{.State.StartedAt}}' km-vpn-server | sed 's/ +0000 UTC$/Z/; s/ /T/'); up=$(date -d "$up" +%s)
while read -r k ips; do echo -n "${ips%%/*} $([ -n "${first[$k]:-}" ] && echo "$(( first[$k] - up )) s" || echo never), "; done < <($rt exec km-vpn-server wg show wg0 allowed-ips)
SH
        )"; [ "$(boot "$m")" != "$t0" ]; check $? "$m restarted ($i)"; done; }

t_hangs() {     # 2. the first master is switched off in its restart and stays off; then it comes back
    boots; due fig plum; watch; job update || return; rebooting "$J" fig; vh "$V destroy $N-fig" >/dev/null; say "fig is off"; ended "$J" 2700 failed "fig hangs"
    [ "$(boot plum)" = "$B_plum" ] && is_due plum; check $? "plum was not touched and still waits for its restart"
    say "again, with fig still off"; job update || return; ended "$J" 2700 failed "fig is off"; [ "$(boot plum)" = "$B_plum" ]; check $? "plum carries the network and stays up"
    vh "$V start $N-fig" >/dev/null; wait_for 300 answers "${IP[fig]}"; check $? "fig is back"; sleep 60; seen "a master that hangs, and an update beside it"
    watch; job update || return; ended "$J" 2700 ok "fig is back"; [ "$(boot plum)" != "$B_plum" ]; check $? "plum had its restart"; seen "the update after it"; }

t_backup() {    # 3. a backup runs as the restart comes: rolling-masters.sh backup (a stand-in unit of the backup's name: this network has no backup server)
    boots; due fig; on fig 'printf "[Service]\nType=oneshot\nExecStart=/bin/sleep 420\n" > /etc/systemd/system/kn-backup.service; systemctl daemon-reload' </dev/null
    on fig 'cat > /var/tmp/rm.sh' < "$top/tests/drills/rolling-masters.sh"
    watch; job update || return; wait_for 1800 line "$J" '^:: fig: sending the role'; check $? "fig's turn began"
    on fig 'bash /var/tmp/rm.sh backup 400' </dev/null; check $? "rolling-masters.sh backup"; ended "$J" 2700 "${BACKUP_ENDS:-failed}" "the restart waits"; [ "$(boot fig)" = "$B_fig" ]; check $? "fig did not restart in its backup"
    wait_for 600 on fig '[ "$(systemctl show -p ActiveState --value kn-backup.service)" = inactive ]' </dev/null; check $? "the backup is over"
    on fig 'rm -f /etc/systemd/system/kn-backup.service; systemctl daemon-reload' </dev/null; job update || return; ended "$J" 2700 ok "after the backup"; [ "$(boot fig)" != "$B_fig" ]; check $? "fig had its restart"; seen "a backup in the way"; }

t_pihole() {    # 3. the first master's own Pi-hole is stopped as its turn comes
    boots; due plum; local d; d=$(dns_of); on fig 'cat > /var/tmp/rm.sh' < "$top/tests/drills/rolling-masters.sh"
    watch; job update || return; wait_for 1800 line "$J" '^:: sloe: (its [0-9]* service|update complete)'; check $? "the nodes are done, fig is next"
    on fig "bash /var/tmp/rm.sh pihole ${PIHOLE_FOR:-300} ${d##* }" </dev/null; check $? "rolling-masters.sh pihole"
    ended "$J" 2700 ok "without fig's word"; line "$J" 'fig: .*without its word'; check $? "the job says that fig takes its turn without its word"
    [ "$(boot plum)" != "$B_plum" ]; check $? "plum had its turn after it"; seen "Pi-hole stopped"; }

t_control() {   # 4. the control node restarts in the middle of the first master's turn
    boots; due fig plum; watch; job update || return; rebooting "$J" fig; vh "$V destroy $N-fig" >/dev/null; say "fig is off"; local cut=$J
    on rowan 'systemctl reboot' </dev/null >/dev/null 2>&1; sleep 20; wait_for 300 answers "${IP[rowan]}"; wait_for 240 open_control; check $? "the control node is back, its store open"
    say "the cut job $cut is $(state "$cut")"; sleep 90; [ "$(boot plum)" = "$B_plum" ]; check $? "plum was not touched"
    job update || return; ended "$J" 2700 failed "fig is still off"; [ "$(boot plum)" = "$B_plum" ]; check $? "plum was not touched before fig is back"
    vh "$V start $N-fig" >/dev/null; wait_for 300 answers "${IP[fig]}"; check $? "fig is back"; sleep 60; job update || return; ended "$J" 2700 ok "fig is back"
    [ "$(boot plum)" != "$B_plum" ]; check $? "plum had its restart"; seen "the control node restarted in fig's turn"; }

t_byhand() {    # 5. a person's Reboot of the second master while the first one is in its turn
    boots; due fig; watch; job update || return; rebooting "$J" fig; local first=$J; job reboot plum || return
    local _; for _ in 1 2 3; do say "the update is $(state "$first"), the reboot of plum $(state "$J")"; sleep 20; done
    ended "$first" 2700 ok "the update"; ended "$J" 1500 ok "the reboot by hand"; wait_for 300 answers "${IP[plum]}"; sleep 60; [ "$(boot plum)" != "$B_plum" ]; check $? "plum restarted"
    [ "$(boot fig)" != "$B_fig" ]; check $? "fig restarted"; seen "Reboot of plum in fig's turn"; }

t_windows() {   # MINUTES: 6. both masters with the same maintenance window, a restart waiting on both
    local min=$1 at n; boots; at=$(date -u -d "+${AHEAD:-6} minutes" +%H:%M)
    as "python3 - $at $min" <<PY
import re, sys
f = "$F"; t = open(f).read()
t, n = re.subn(r"(?m)^( +)updates:.*\n(?:\1 +.*\n)*", lambda m: "%supdates: { days: [], time: \"%s\", length_minutes: %s }\n" % (m[1], sys.argv[1], sys.argv[2]), t, count=1)
open(f, "w").write(t); sys.exit(0 if n else "no updates: in the network's file")
PY
    say "the window of every machine: $at UTC, $min minutes"; k validate $F > "$LOGS/validate-$min.log" 2>&1 </dev/null; grep -iE 'window|restart' "$LOGS/validate-$min.log" | sed 's/^/    /'
    job apply fig plum || return; ended "$J" 900 ok "the window is on both"; due fig plum; watch
    sleep $(( $(date -u -d "today $at" +%s) + min * 60 + 240 - $(date +%s) ))
    for n in fig plum; do local was=$B_fig; [ $n = fig ] || was=$B_plum
        if [ "$(boot $n)" != "$was" ]; then say "$n: restarted, up since $(on $n 'uptime -s' </dev/null)"
        else say "$n: did not restart: $(on $n 'cat /run/kiwi-server/restart-held 2>/dev/null; journalctl -b -u kiwi-staged-reboot --no-pager -o cat | tail -n 3 | tr "\n" ";"' </dev/null)"; fi; done
    seen "the same window of $min minutes"; }

[ "${1:-}" != status ] || [ -n "${2:-}" ] || { vh "$V list --all | grep $N-; du -sh $D"; exit 0; }
case ${1:-} in
up) t_vms; t_network; t_keep before ;;
keep) t_keep "${2:?a name}" ;;
back) t_back "${2:?a name}" ;;
code) t_code; on rowan "podman pull -q ghcr.io/$IMAGE:$LAB_VERSION >/dev/null; systemctl restart kn-control 2>/dev/null || podman restart kn-control >/dev/null"; wait_for 240 open_control; check $? "the control node runs this checkout" ;;
turns|young|held|hangs|backup|pihole|control|byhand) "t_$1" ;;
windows) t_windows "${2:?minutes}" ;;
return) t_return "${2:?which master}" "${3:-1}" ;;
on) shift; on "$@" ;;
dev) shift; dev "$@" ;;
kiwi) shift; k "$@" ;;
call) shift; "$@" ;;
down)
    vh "for n in $ALL; do $V destroy $N-\$n; $V undefine $N-\$n; done; for n in out home; do $V net-destroy $N-\$n; $V net-undefine $N-\$n; done; nft delete table inet $N; rm -rf $D" >/dev/null 2>&1
    vh "! $V list --all | grep -q $N-"; check $? "the VMs $N-*, their networks and $D are deleted"; rm -rf "$K" ;;
*) sed -n '2,23p' "$0"; exit 2 ;;
esac
say "$passes passed, $fails failed"
[ "$fails" = 0 ]; exit
}
