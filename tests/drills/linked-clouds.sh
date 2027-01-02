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
#   tests/drills/linked-clouds.sh unlink       the link ended on north, then on south, and what is left
#   tests/drills/linked-clouds.sh pc | seen    kiwi-server on ctl as this checkout has it; what each side's report says of the other
#   tests/drills/linked-clouds.sh on NAME CMD | kiwi north|south ARGS... | dev north|south CMD | status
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
# (a connection of this drill's own to the VM host: the shared one takes ten sessions for everybody)
[ $VMHOST != lemlab ] || { sed "s#^\( *ControlPath\).*#\1 $K/c-%C#" "$HOME/kiwi-dev/lem-lab/ssh.conf" > "$K/ssh.conf"; ssh() { /usr/bin/ssh -F "$K/ssh.conf" "$@"; }; SSHCONF="-F $K/ssh.conf"; }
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
ctl() { ${SSH/#ssh/ssh ${SSHCONF:-}} -o ProxyJump=$VMHOST -i "$K/lab" -o UserKnownHostsFile="$K/known" -o StrictHostKeyChecking=accept-new "root@${IP[ctl]}" "$*"; }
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
        $(cat "$top/tests/drills/seed-host-key.sh")
        printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [$a/24]\n    routes: [{to: default, via: ${a%.*}.1}]\n    nameservers: {addresses: [${a%.*}.1]}\n' > network-config
        xorriso -as mkisofs -quiet -output ../seed-$n.iso -volid cidata -joliet -rock user-data meta-data network-config
        virt-install --connect qemu:///system --name $N-$n --memory ${MB[$n]} --vcpus ${CPUS[$n]} --cpu host-passthrough --osinfo linux2022 --graphics none \
            --noautoconsole --import --disk path=$D/$n.qcow2,bus=virtio,discard=unmap --disk path=$D/seed-$n.iso,device=cdrom \
            --network network=lk-${NET[$n]},model=virtio >/dev/null" < "$2" || { say "FAIL the VM $n"; exit 1; }
    wait_for 180 answers "$a"; check $? "$n answers at $a"; }

code() { (cd "$top" && git ls-files -z | tar c --null -T - 2>/dev/null) | ctl 'rm -rf /opt/kiwi; mkdir -p /opt/kiwi; tar x -C /opt/kiwi --no-same-owner'; }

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

adopt() {       # NAME APPS: the node written into the fleet file (its plain disk accepted; no Collabora, no Imaginary: the lab's
                # room), then adopted as its Debian runs. Images the other node has are copied inside the lab, not pulled again
    local m=$1 n=${OF[$1]} f="/home/${ADMIN[${OF[$1]}]}/${OF[$1]}/fleet.yaml"
    ctl "grep -q '^  $m:' $f || cat >> $f" <<YAML
  $m:
    role: node
    target: debian
    node:
      preset: minimal
      modules: [$2]
      cloud: { collabora: false, imaginary: false }
    network: { dhcp: false, address: ${IP[$m]}/24, gateway: ${IP[$m]%.*}.1 }
    quiet: [disk-plain]
YAML
    k "$n" adopt "$n/fleet.yaml" "$m" --as "root@${IP[$m]}" --new-host-key --fingerprint "$(vh "cat $D/seed-$m/fingerprint")" > "$LOGS/add-$m.log" 2>&1 </dev/null
    check $? "$n: the node $m is adopted"; }

images() {      # what quince has and medlar will need
    ctl 'S="ssh -o BatchMode=yes -o LogLevel=ERROR"; M="runuser -u bert -- $S -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/run/lk/bert/known root@10.88.2.11"
        Q="runuser -u anna -- $S -o IdentitiesOnly=yes -i /home/anna/north/secrets/admin_ed25519 -o UserKnownHostsFile=/home/anna/north/secrets/known_hosts core@10.88.1.11 sudo"
        $M "command -v podman >/dev/null || { cloud-init status --wait >/dev/null; apt-get -qq update; DEBIAN_FRONTEND=noninteractive apt-get -qq install -y podman >/dev/null 2>&1; }"
        for i in $($Q podman images --format {{.Repository}}:{{.Tag}} | grep -v -e none -e collabora -e imaginary); do $M podman image exists "$i" || $Q podman save -q "$i" | $M podman load -q >/dev/null; done
        $M "rm -rf /var/tmp/podman* /var/tmp/storage*; fstrim /"'; check $? "medlar has quince's images"; }

own_control() { # NODE: its control node runs this checkout: the release's image with the checkout's files over it, by the same name
    local m=$1; (cd "$top" && git ls-files -z -- . ':!tests' ':!docs' ':!gui' ':!notes' | tar c --null -T - 2>/dev/null) | on $m 'set -e; i=$(podman images --format "{{.Repository}}:{{.Tag}}" | grep server-control | head -n 1)
        d=$(mktemp -d -p /var/tmp); mkdir $d/t; tar x -C $d/t --no-same-owner; printf "FROM %s\nCOPY t /opt/kiwi-server\n" "$i" > $d/Containerfile
        podman build -q --pull=never -t "$i" $d >/dev/null; rm -rf $d; systemctl restart kn-control 2>/dev/null || podman restart kn-control >/dev/null'; }

open_control() {        # NETWORK. The control nodes stand on plain disks here: the store is closed after each start, until the page gets the
                # network password (its own page on its own localhost, the lab's made-up password from RAM)
    ctl "cat /run/lk/${ADMIN[$1]}/netpw" | on ${NODE[$1]} "podman exec -i kn-control python3 -c 'import sys, time, urllib.error, urllib.parse, urllib.request as r
class Stay(r.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
pw = urllib.parse.urlencode({\"password\": sys.stdin.readline().strip()}).encode()
for _ in range(24):
    try: r.build_opener(Stay).open(\"http://127.0.0.1:8740/login\", pw, timeout=20); sys.exit(1)
    except urllib.error.HTTPError as e: sys.exit(0 if e.code == 303 else 1)
    except OSError: time.sleep(5)
sys.exit(1)'"; }

control() {     # NETWORK: its data on its control node, as its administrator gives it there (a made-up network password, in RAM)
    local n=$1 u=${ADMIN[$1]}
    ctl "umask 077; p=/run/lk/$u/netpw; [ -s \$p ] && exit 1; { head -c 15 /dev/urandom | base64 | tr -d '+/=' > \$p; chown $u: \$p; }; cat \$p \$p" > "$K/netpw" &&
        k $n serve $n/fleet.yaml --set-password < "$K/netpw" > "$LOGS/control-$n.log" 2>&1; rm -f "$K/netpw"       # (once: another time is a new key)
    k $n control push $n/fleet.yaml >> "$LOGS/control-$n.log" 2>&1 </dev/null
    own_control ${NODE[$n]} && open_control $n; check $? "$n's control node runs this checkout and holds its network, its store open"; }

by_control() {  # NETWORK MACHINE...: applied by the network's control node, as Apply on its page
    local n=$1; shift; k $n control run $n/fleet.yaml apply "$@" >> "$LOGS/apply-$n.log" 2>&1 </dev/null; }

t_networks() {
    local n; for n in north south; do init $n $n.internal
        k $n adopt $n/fleet.yaml "${MASTER[$n]}" --as "root@${IP[${MASTER[$n]}]}" --fingerprint "$(vh "cat $D/seed-${MASTER[$n]}/fingerprint")" > "$LOGS/adopt-${MASTER[$n]}.log" 2>&1 </dev/null
        check $? "$n: the master ${MASTER[$n]} is adopted"; done
    adopt quince "mesh, reverse-proxy, cloud, paste, control"; images; adopt medlar "mesh, reverse-proxy, cloud, paste, control"
    control north; control south; }

other() { [ "$1" = north ] && echo south || echo north; }
apply() { local m=$1; k "${OF[$m]}" apply "${OF[$m]}/fleet.yaml" "$m" >> "$LOGS/apply-$m.log" 2>&1 </dev/null || k "${OF[$m]}" apply "${OF[$m]}/fleet.yaml" "$m" >> "$LOGS/apply-$m.log" 2>&1 </dev/null; }

pc() {          # the administrators' computer is on both VPNs, as `connect` puts it (split tunnels), and finds north's control node
    local n; for n in north south; do
        as "${ADMIN[$n]}" "test -s $n/secrets/devices/pc-$n.conf" || k $n device add $n/fleet.yaml pc-$n --group devices --split > "$LOGS/pc-$n.log" 2>&1 </dev/null
        ctl "set -e; c=/home/${ADMIN[$n]}/$n/secrets/devices/pc-$n.conf; ip link del pc-$n 2>/dev/null || true; ip link add pc-$n type wireguard; umask 077
            grep -vE '^ *(Address|DNS|MTU|PostUp|PreDown)' \$c > /run/lk/wg.conf; wg setconf pc-$n /run/lk/wg.conf; rm /run/lk/wg.conf
            for x in \$(sed -n 's/^ *Address *= *//p' \$c | tr ',' ' '); do ip addr add \$x dev pc-$n; done; ip link set pc-$n mtu 1280 up
            ip route replace \$(sed -n 's/^ *Address *= *\([0-9]*\.[0-9]*\).*/\1/p' \$c | head -n 1).0.0/16 dev pc-$n
            sed -i '/$n.internal/d' /etc/hosts; d=\$(sed -n 's/^ *DNS *= *\([0-9.]*\).*/\1/p' \$c)
            for x in control.$n.internal; do a=\$(dig +short +time=3 @\$d \$x | tail -n 1); [ -z \"\$a\" ] || echo \"\$a \$x\" >> /etc/hosts; done" 2>> "$LOGS/pc-$n.log"
        check $? "$n: the administrator's computer is on its VPN"; done; }

t_link() {      # two admins, a link file each (docs/network-reference.md, Linked networks)
    k north link north/fleet.yaml --invite north.card.yaml > "$LOGS/link.log" 2>&1 </dev/null; check $? "anna writes north's link file"
    ctl 'install -o bert -m 644 /home/anna/north.card.yaml /home/bert/north.card.yaml'
    k south link south/fleet.yaml --accept north.card.yaml >> "$LOGS/link.log" 2>&1 </dev/null; check $? "bert takes it, and south's link file is written beside it"
    ctl 'install -o anna -m 644 /home/bert/south.card.yaml /home/anna/south.card.yaml'
    k north link north/fleet.yaml --accept south.card.yaml >> "$LOGS/link.log" 2>&1 </dev/null; check $? "anna takes south's link file"
    ctl 'grep -ciE "private|secret|BEGIN .*KEY" /home/anna/north.card.yaml /home/bert/south.card.yaml' >> "$LOGS/link.log"
    k north access north/fleet.yaml south cloud.quince >> "$LOGS/link.log" 2>&1 </dev/null; check $? "north opens cloud.quince to south"
    k south access south/fleet.yaml north cloud.medlar >> "$LOGS/link.log" 2>&1 </dev/null; check $? "south opens cloud.medlar to north"
    local m; for m in tarte crostata quince medlar; do apply $m; check $? "$m is applied"; done
    wait_for 120 linked; check $? "the link shook hands"; }
linked() { on tarte 'podman exec km-vpn-server sh -c "[ \$((\$(date +%s) - \$(wg show wg-fed latest-handshakes | cut -f2))) -lt 180 ]"'; }

t_devices() {   # a device of each network as a network namespace on ctl; it trusts its own network's CA and, offered by link --ca, the other's
    local n c a; for n in north south; do
        as "${ADMIN[$n]}" "test -s $n/secrets/devices/dev-$n.conf" || k $n device add $n/fleet.yaml dev-$n --group devices > "$LOGS/device-$n.log" 2>&1 </dev/null
        check $? "$n: the device dev-$n is on the VPN"
        k $n link $n/fleet.yaml --ca "$(other $n)" > "$K/ca-of-$(other $n)" 2> "$LOGS/ca-$n.log" </dev/null; check $? "$n: link --ca gives the CA of $(other $n)"
        ctl "mkdir -p /run/lk/dev; cat > /run/lk/dev/$(other $n)-for-$n.pem" < "$K/ca-of-$(other $n)"
        a=/home/${ADMIN[$n]}/$n
        ctl "set -e; cp $a/secrets/ca/kiwiCA.pem /run/lk/dev/own-$n.pem; cat /run/lk/dev/own-$n.pem /run/lk/dev/$(other $n)-for-$n.pem > /run/lk/dev/both-$n.pem
            c=$a/secrets/devices/dev-$n.conf; ip netns del dev-$n 2>/dev/null || true; ip netns add dev-$n; ip -n dev-$n link set lo up; ip link add wg-$n type wireguard
            umask 077; grep -vE '^ *(Address|DNS|MTU|PostUp|PreDown)' \$c > /run/lk/dev/wg.conf; wg setconf wg-$n /run/lk/dev/wg.conf; rm /run/lk/dev/wg.conf; umask 022
            ip link set wg-$n netns dev-$n; for x in \$(sed -n 's/^ *Address *= *//p' \$c | tr ',' ' '); do ip -n dev-$n addr add \$x dev wg-$n; done
            ip -n dev-$n link set wg-$n mtu 1280 up; ip -n dev-$n route add default dev wg-$n
            mkdir -p /etc/netns/dev-$n; sed -n 's/^ *DNS *= *\([0-9.]*\).*/nameserver \1/p' \$c > /etc/netns/dev-$n/resolv.conf
            printf 'hosts: files dns\n' > /etc/netns/dev-$n/nsswitch.conf; printf '127.0.0.1 localhost\n' > /etc/netns/dev-$n/hosts" 2>> "$LOGS/device-$n.log"; check $? "$n: the device's namespace stands"
        wait_for 60 dev $n "dig +short +time=2 cloud.${NODE[$n]}.$n.internal | grep -q ."; check $? "$n: the device resolves its own cloud"; done; }

code_of() {     # DEVICE'S-NETWORK URL [CA own|both] [ADDRESS]: the HTTP code and curl's exit code; at ADDRESS, whatever the name says
    dev "$1" "curl -s -m 12 -o /dev/null -w '%{http_code}' --cacert /run/lk/dev/${3:-both}-$1.pem ${4:+--connect-to ::$4:443} $2; echo \" \$?\"" 2>/dev/null; }
ports() { local n=$1 a=$2; shift 2; dev "$n" "for p in $*; do (nc -z -w 4 $a \$p >/dev/null 2>&1 && echo \$p) & done; wait" 2>/dev/null | sort -n | tr '\n' ' '; }   # DEVICE'S-NETWORK ADDRESS PORT...: those that answer
vpn_of() { dev "$1" "dig +short +time=3 $2.$1.internal | tail -n 1" 2>/dev/null; }

t_check() {
    local n o m c a p open; for n in north south; do o=$(other $n) m=${NODE[$(other $n)]}
        c=$(code_of $n https://cloud.$m.$o.internal/status.php); [ "$c" = "200 0" ]; check $? "$n's device opens $o's cloud by name, certificate checked ($c)"
        c=$(code_of $n https://cloud.$m.$o.internal/status.php own); [ "$c" = "000 60" ]; check $? "without $o's CA the certificate is refused ($c: 60 = not trusted)"
        a=$(vpn_of $o $m)
        for c in paste.$m status.$m pihole.$m control.$m control nobody.$m; do p=$(code_of $n https://$c.$o.internal/ both "$a")
            # (000 92: no such name there, the web server hangs up; 000 60: a name its certificate does not have)
            case "$p" in 403*|"000 92"|"000 60"|"000 52") true ;; *) false ;; esac; check $? "$n's device does not open $c.$o.internal, asked at $m's address ($p)"; done
        open=$(ports $n "$a" 22 53 80 111 443 3306 5432 7510 8080 8443 8740 9000 9443 11434)
        [ "$open" = "443 " ]; check $? "$m answers $n's device on 443 and no other port (VPN address ${a:-?}, open: $open)"
        a=$(vpn_of $o "${MASTER[$o]}"); open=$(ports $n "$a" 22 53 80 443 8740 9443 51824)
        [ "$open" = "53 51824 " ]; check $? "$o's master answers $n's device with its DNS and what the masters tell each other, nothing else (${a:-?}, open: $open)"
        a=$(ctl "ip -n dev-$o -4 -o addr show wg-$o | awk '{print \$4}' | cut -d/ -f1"); ctl "ip netns exec dev-$o timeout 20 nc -lk -p 8000 >/dev/null 2>&1 &"; sleep 1
        dev $o "nc -z -w 3 127.0.0.1 8000" 2>/dev/null && [ -z "$(ports $n "$a" 8000)" ] && ! dev $n "ping -c1 -W3 $a" >/dev/null 2>&1
        check $? "$o's device at $a answers $n's device neither on a port that is open there nor to ping"
        ctl "ip netns pids dev-$o | xargs -r kill 2>/dev/null; true"
    done; }

occ() { local m=$1; shift; on $m "podman exec -u www-data -e OC_PASS nextcloud-aio-nextcloud php /var/www/html/occ $*"; }
people() {      # nora and nils on north's cloud, sara and sven on south's, by Nextcloud's own command; their passwords made up, in RAM
    ctl 'umask 077; [ -s /run/lk/people ] || for p in nora nils sara sven; do echo "$p $(head -c 15 /dev/urandom | base64 | tr -d +/=)"; done > /run/lk/people'
    local x m u; for x in quince:nora quince:nils medlar:sara medlar:sven; do m=${x%:*} u=${x#*:}
        occ $m user:info $u >/dev/null 2>&1 </dev/null && continue
        ctl "sed -n 's/^$u //p' /run/lk/people" | on $m "read -r OC_PASS; export OC_PASS; podman exec -u www-data -e OC_PASS nextcloud-aio-nextcloud php /var/www/html/occ user:add --password-from-env $u" >/dev/null 2>&1
        check $? "$u has an account on $m's cloud"; done
    # Nextcloud 35 takes five new shares in 20 minutes from one other cloud and refuses the next with 429 (the giver reads
    # "Failed to create share"). This drill makes more, so the limit is off in the lab
    for m in quince medlar; do occ $m config:system:set ratelimit.protection.enabled --type=boolean --value=false >/dev/null 2>&1 </dev/null; check $? "$m's cloud takes as many shares as the drill makes"; done; }

t_share() {     # [--big MB] [--keep]
    people
    ctl 'cat > /run/lk/share.py' < "$top/tests/drills/linked-clouds-share.py"
    ctl "python3 /run/lk/share.py $*"; check $? "the share between the two clouds"; }

seen_by() {     # what a person of one network sees of the other cloud without an account there
    local n o m x c; for n in north south; do o=$(other $n) m=${NODE[$(other $n)]} x=$([ $n = north ] && echo sara || echo nora)
        for c in index.php/u/$x index.php/avatar/$x/64 ocs/v2.php/cloud/users remote.php/dav/addressbooks/users/$x/ remote.php/dav/addressbooks/system/system/system/ login status.php; do
            say "SEEN $n's device, no login: cloud.$m/$c: $(dev $n "curl -s -m 12 -o /dev/null -w '%{http_code} %{size_download} bytes' -H 'OCS-APIRequest: true' --cacert /run/lk/dev/both-$n.pem https://cloud.$m.$o.internal/$c" 2>/dev/null)"; done; done; }

works() { ctl "python3 /run/lk/share.py --look" >/dev/null 2>&1; }      # the share that stands (share --keep): changed by sara, read by nora
back() {        # SECONDS WHAT: how long until the share that stands works again. When somebody asks for it while the link is away,
                # Nextcloud leaves it alone for up to 20 minutes, however soon the link is back (its Availability wrapper: 600 s,
                # and the last look noted 600 s ahead). A new share works at once
    local t=$SECONDS; wait_for "$1" works; check $? "$2: the share that stood works again ($((SECONDS - t)) s after)"; }

both_ways() { [ "$(code_of north https://cloud.medlar.south.internal/status.php)" = "200 0" ] && [ "$(code_of south https://cloud.quince.north.internal/status.php)" = "200 0" ]; }
restart() {     # MACHINE: restarted. A control node's store stays closed then (plain disks here); the share must not need it
    local m=$1 t; vh "$V reboot $N-$m >/dev/null"; t=$SECONDS; sleep 20; wait_for 240 answers ${IP[$m]}; check $? "$m is up again ($((SECONDS - t)) s)"
    # (a node's tunnel comes back up to three minutes after its master's restart: WireGuard's own time for a peer that forgot it)
    wait_for 400 both_ways; check $? "both devices open the other cloud ($((SECONDS - t)) s after the restart)"
    back 1500 "$m restarted, nobody asked for the share meanwhile"; }

cut() {         # the link away for CUT seconds: nothing passes between the two masters
    local s=${CUT:-900}; vh "nft -f -" <<NFT
table bridge lk608 {
  chain lk_cut { type filter hook forward priority 0;
    ip saddr { ${IP[tarte]}, ${IP[crostata]} } ip daddr { ${IP[tarte]}, ${IP[crostata]} } drop
  }
}
NFT
    check $? "the link is cut"; sleep 30
    say "SEEN during the cut: $(ctl "python3 /run/lk/share.py --while-cut" 2>&1 | tr '\n' ' ')"
    ! works; check $? "the share does not work while the link is away"
    sleep $((s > 90 ? s - 90 : 1)); vh "nft delete table bridge lk608"; back 1500 "the link was away for $s s"; }

keys() {        # a new WireGuard key on north's master: announced, then switched. The lab's devices take their configs again after it
    local f=north/fleet.yaml l=$LOGS/keys.log
    { k north rotate $f wireguard tarte && k north apply $f tarte quince && k north rotate $f wireguard tarte --switch --anyway; } > "$l" 2>&1 </dev/null
    check $? "north's master has a new WireGuard key"
    ctl "rm -f /home/anna/north/secrets/devices/dev-north.conf.old"; k north device add $f dev-north --reuse-peer >> "$l" 2>&1 </dev/null; k north device add $f pc-north --split --reuse-peer >> "$l" 2>&1 </dev/null
    pc >/dev/null; t_devices >/dev/null; back 1500 "new WireGuard key on tarte"; }

t_again() {
    local x; people; ctl 'cat > /run/lk/share.py; rm -f /run/lk/kept' < "$top/tests/drills/linked-clouds-share.py"
    wait_for 400 ctl 'python3 /run/lk/share.py --keep'; ctl 'test -s /run/lk/kept'; check $? "a share that stands"
    for x in ${STEPS:-tarte crostata quince medlar cut keys}; do say "==== $x"
        case $x in cut|keys) $x ;; *) restart $x ;; esac
        t_check; t_share --big 0; done
    open_control north; open_control south; }

t_unlink() {    # `link --end` on one side first: its machines let go of the link and the other side is told; then there
    local n m o; people; ctl 'cat > /run/lk/share.py' < "$top/tests/drills/linked-clouds-share.py"; ctl 'python3 /run/lk/share.py --keep' | grep FAIL
    for n in north south; do o=$(other $n)
        k $n link $n/fleet.yaml --end $o --yes > "$LOGS/unlink-$n.log" 2>&1 </dev/null; check $? "$n no longer has $o as a linked network"
        for m in ${MASTER[$n]} ${NODE[$n]}; do by_control $n $m; done; sleep 60; on ${NODE[$n]} 'kiwi-stack held' >/dev/null 2>&1 </dev/null; sleep 60
        say "==== after $n unlinked"; left
        [ $n = south ] || { k south control pull south/fleet.yaml > /dev/null 2>&1 </dev/null
            as bert "grep -c '^  ended:' south/federation.yaml" 2>/dev/null </dev/null | grep -qx 1; check $? "south was told that north ended the link"; }
    done; }

left() {        # what is left of the link, on each side
    local n o m; for n in north south; do o=$(other $n) m=${NODE[$n]}
        say "SEEN $n: its device and $o's cloud: name '$(dev $n "dig +short +time=3 cloud.${NODE[$o]}.$o.internal" 2>/dev/null | tail -n 1)', answer $(code_of $n https://cloud.${NODE[$o]}.$o.internal/status.php)"
        say "SEEN $n: on ${MASTER[$n]} wg-fed: $(on ${MASTER[$n]} 'podman exec km-vpn-server wg show wg-fed peers 2>/dev/null | wc -l' </dev/null) peer line(s); on $m: $(on $m 'ip route | grep -c "kiwi-mesh-a.*proto static scope link src"; ls /home/user/docker/kiwi/ca' </dev/null | tr '\n' ' ')"; done
    say "SEEN sara: $(ctl 'python3 /run/lk/share.py --while-cut' 2>&1 | tr '\n' ' ')"
    say "SEEN nora still has it shared with: $(occ quince sharing:list 2>/dev/null </dev/null | grep -c sara) share(s) in her cloud's list"; }

t_seen() { seen_by; }

t_status() { vh "$V list --all | grep -E 'Id|$N-'; du -sh $D"; "$HOME/kiwi-dev/tools/lemroom.sh" 1 1; }

t_pc() { pc; }

case ${1:-} in
vms|networks|pc|link|devices|check|share|again|seen|unlink|status) c=$1; shift; "t_$c" "$@" ;;
on) shift; on "$@"; exit ;;
kiwi) shift; k "$@"; exit ;;
dev) shift; dev "$@"; exit ;;
*) sed -n '2,26p' "$0"; exit 2 ;;
esac
say "$passes passed, $fails failed"
[ $fails = 0 ]; exit
}
