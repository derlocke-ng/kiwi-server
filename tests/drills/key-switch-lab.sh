#!/usr/bin/env bash
# A master's WireGuard key switched in a real network with two masters (docs/design/rotate-ca-vpn.md; backlog 566 and 704), VMs only:
# the masters tarte and crostata, the node quince (control node) and the node medlar (paste) on both, a desktop with Kiwi Agent that is
# away from home, a stand-in for a phone with Kiwi (ph.py: a network namespace on ctl with the phone's own config and key), later
# strudel, the standby master of tarte. ctl is the admin's computer: on the home LAN, and the phone's network is its uplink.
#
#   tests/drills/key-switch-lab.sh vms         the two lab networks and the VMs (Debian 13)
#   tests/drills/key-switch-lab.sh network     the network from the first-run questions, the masters and nodes adopted, the control node
#   tests/drills/key-switch-lab.sh devices     the desktop joins at home and goes away; the phone joins and gets its config
#   tests/drills/key-switch-lab.sh standby     strudel, tarte's standby master
#   tests/drills/key-switch-lab.sh case NAME   one case: see its function t_NAME below   (RUN=LABEL: goes into the log's name,
#                                              LOGS=FOLDER: where the logs go; /var/tmp/kiwi-key-switch)
#   tests/drills/key-switch-lab.sh status | on NAME CMD | kiwi ARGS... | down
#
# Lab on VMHOST (default lemlab). The host of the VMs is the router: kiwi-lab-out (198.51.100.0/24) is "the Internet" with the
# masters, kiwi-lab-home (10.88.1.0/24) the site behind NAT; nothing enters it from outside. Test values only: the lab's key in this
# computer's RAM, the network's secrets in RAM or on the VM ctl. Nothing of them is printed.
set -u
{
top=$(cd "$(dirname "$0")/../.." && pwd)
export PATH=$HOME/kiwi-dev/lem-lab/bin:$PATH
VMHOST=${VMHOST:-lemlab} N=kiwi-lab
D=/mnt/nvme_2tb/share/virt/kiwi-lab-keys IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab
K=${XDG_RUNTIME_DIR:?}/kiwi-lab-keys TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
LOGS=${LOGS:-/var/tmp/kiwi-key-switch}; mkdir -p "$LOGS"; mkdir -p -m 700 "$K"
V="virsh -c qemu:///system"
# (a connection of this drill's own to the VM host: the shared one takes ten sessions for everybody)
[ "$VMHOST" != lemlab ] || { sed "s#^\( *ControlPath\).*#\1 $K/c-%C#" "$HOME/kiwi-dev/lem-lab/ssh.conf" > "$K/ssh.conf"; ssh() { /usr/bin/ssh -F "$K/ssh.conf" "$@"; }; SSHCONF="-F $K/ssh.conf"; }
declare -A IP=([ctl]=198.51.100.5 [tarte]=198.51.100.10 [strudel]=198.51.100.11 [crostata]=198.51.100.20 [desk]=198.51.100.21 [quince]=10.88.1.11 [medlar]=10.88.1.12)
declare -A MB=([ctl]=1536 [tarte]=1792 [strudel]=1536 [crostata]=1792 [desk]=1280 [quince]=3072 [medlar]=1536)
declare -A CPUS=([ctl]=2 [tarte]=1 [strudel]=1 [crostata]=1 [desk]=1 [quince]=3 [medlar]=1)
DOM=lab.internal F=/home/anna/lab/fleet.yaml F2=/home/anna/lab
fails=0 passes=0 RUN=${RUN:+-$RUN}
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; passes=$((passes + 1)); else say "FAIL $2"; fails=$((fails + 1)); return 1; fi; }
vh() { ssh -o ConnectTimeout=15 "$VMHOST" "$@"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 5; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=6"
ctl() { ${SSH/#ssh/ssh ${SSHCONF:-}} -o ProxyJump="$VMHOST" -o ControlMaster=auto -o ControlPath="$K/ctl" -o ControlPersist=10m -i "$K/lab" -o UserKnownHostsFile="$K/known" -o StrictHostKeyChecking=accept-new "root@${IP[ctl]}" "$*"; }
as() { ctl "cd /home/anna && runuser -u anna -- env HOME=/home/anna XDG_CONFIG_HOME=/home/anna/.config XDG_RUNTIME_DIR=/run/lk/anna PATH=/home/anna/bin:/usr/local/bin:/usr/bin:/bin $*"; }
k() { as "/opt/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }       # kiwi-server as the admin, on her computer
on() {          # NAME COMMAND: as root on a machine, by the network's own SSH key (the desktop: by the drill's)
    local n=$1; shift; [ "$n" != ctl ] || { ctl "$@"; return; }
    [ "$n" != desk ] || { ctl "runuser -u anna -- $SSH -o UserKnownHostsFile=/run/lk/anna/known -o StrictHostKeyChecking=accept-new root@${IP[desk]} $(printf %q "$*")"; return; }
    ctl "runuser -u anna -- $SSH -i /home/anna/lab/secrets/admin_ed25519 -o UserKnownHostsFile=/home/anna/lab/secrets/known_hosts core@${IP[$n]} $(printf %q "sudo bash -c $(printf %q "$*")")"; }
answers() { vh "timeout 6 bash -c 'exec 3<>/dev/tcp/$1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; }
room() { "$HOME/kiwi-dev/tools/lemroom.sh" "${CPUS[$1]}" $(((MB[$1] + 1023) / 1024)) || { say "FAIL no room for $1"; exit 1; }; }

nets() {        # two routed networks and the host's NAT between them (a table of its own beside the lab's fence)
    local n s; for n in out:198.51.100 home:10.88.1; do s=${n#*:} n=${n%:*}
        vh "$V net-info $N-$n >/dev/null 2>&1 || { cat > $D/net-$n.xml; $V net-define $D/net-$n.xml && $V net-start $N-$n; } >/dev/null" <<XML || { say "FAIL $N-$n"; exit 1; }
<network><name>$N-$n</name><forward mode='open'/><bridge name='virbr-kl$n' stp='on' delay='0'/><ip address='$s.1' netmask='255.255.255.0'/></network>
XML
    done
    vh "nft delete table ip kl_keys 2>/dev/null; nft -f -" <<'NFT'
table ip kl_keys {
  chain kl_post { type nat hook postrouting priority 100; policy accept;
    ip saddr 10.88.1.0/24 oifname != "virbr-klhome" masquerade
    ip saddr 198.51.100.0/24 oifname != "virbr-kl*" masquerade
  }
  chain kl_door { type filter hook forward priority -5; policy accept;
  }
  chain kl_fwd { type filter hook forward priority 0; policy accept;
    ct state established,related accept
    iifname "virbr-klhome" oifname "virbr-klhome" accept
    oifname "virbr-klhome" drop
  }
}
NFT
    check $? "the networks $N-out and $N-home and their NAT"; }

vm() {          # NAME KEYS-FILE: a Debian 13 VM with its fixed address; the keys log in as root. ctl has a leg in both networks
    local n=$1 a=${IP[$1]} net=out m2="" x2="" mac; mac=52:54:00:70:04:$(printf %02d "${a##*.}"); case $n in quince|medlar) net=home ;; strudel) mac=${mac/:04:/:05:} ;; esac
    vh "$V dominfo $N-$n" >/dev/null 2>&1 && return 0
    room "$n"
    [ "$n" != ctl ] || { m2="  home:\n    match: {macaddress: \"52:54:00:70:04:99\"}\n    addresses: [10.88.1.5/24]\n"; x2="--network network=$N-home,model=virtio,mac=52:54:00:70:04:99"; }
    vh "set -e; cd $D; qemu-img create -q -f qcow2 -b $IMAGES/debian-13.qcow2 -F qcow2 $n.qcow2 24G; rm -rf seed-$n; mkdir seed-$n; cd seed-$n
        printf 'instance-id: $N-$n\nlocal-hostname: $n\n' > meta-data
        { printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys:\n'; sed 's/^/  - /'; } > user-data
        $(cat "$top/tests/drills/seed-host-key.sh")
        printf 'version: 2\nethernets:\n  lan:\n    match: {macaddress: \"$mac\"}\n    addresses: [$a/24]\n    routes: [{to: default, via: ${a%.*}.1}]\n    nameservers: {addresses: [${a%.*}.1]}\n$m2' > network-config
        xorriso -as mkisofs -quiet -output ../seed-$n.iso -volid cidata -joliet -rock user-data meta-data network-config
        virt-install --connect qemu:///system --name $N-$n --memory ${MB[$n]} --vcpus ${CPUS[$n]} --cpu host-passthrough --osinfo linux2022 --graphics none \
            --noautoconsole --import --disk path=$D/$n.qcow2,bus=virtio,discard=unmap --disk path=$D/seed-$n.iso,device=cdrom \
            --network network=$N-$net,model=virtio,mac=$mac $x2 >/dev/null" < "$2" || { say "FAIL the VM $n"; exit 1; }
    wait_for 180 answers "$a"; check $? "$n answers at $a"; }

code() { (cd "$top" && git ls-files -z | tar c --null -T - 2>/dev/null) | ctl 'rm -rf /opt/kiwi; mkdir -p /opt/kiwi; tar x -C /opt/kiwi --no-same-owner'; }

keys_for() { { cat "$K/lab.pub"; ctl "cat /home/anna/.ssh/id_ed25519.pub"; } > "$K/keys-$1"; }

t_vms() {
    vh "mkdir -p $D"
    [ -s "$K/lab" ] || { ssh-keygen -q -t ed25519 -N '' -C kiwi-lab -f "$K/lab"; : > "$K/known"; }
    nets; vm ctl "$K/lab.pub"
    ctl 'grep -qs MaxSessions /etc/ssh/sshd_config.d/lab.conf || { echo "MaxSessions 100" > /etc/ssh/sshd_config.d/lab.conf; systemctl reload ssh; }'; /usr/bin/ssh -o ControlPath="$K/ctl" -O exit ctl 2>/dev/null
    ctl 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        apt-get -qq update; apt-get -qq install -y --no-install-recommends python3-yaml python3-jinja2 openssl xorriso cpio curl xz-utils wireguard-tools rsync git sudo dnsutils netcat-openbsd nftables >/dev/null
        printf "d /run/lk 0755 root root -\nd /run/lk/anna 0700 anna anna -\n" > /etc/tmpfiles.d/lk.conf
        id anna >/dev/null 2>&1 || useradd -m -s /bin/bash anna; mkdir -p /home/anna/bin
        [ -s /home/anna/.ssh/id_ed25519 ] || runuser -u anna -- ssh-keygen -q -t ed25519 -N "" -C anna -f /home/anna/.ssh/id_ed25519
        cat > /home/anna/bin/secret-tool <<"SH"
#!/bin/sh
# the lab keyring of this user: a file for each key, in RAM
d=$XDG_RUNTIME_DIR/keyring; umask 077; mkdir -p "$d"; what=$1; for id; do :; done; f=$d/$(printf %s "$id" | tr / _)
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
SH
        chmod 755 /home/anna/bin/secret-tool; chown -R anna: /home/anna
        systemd-tmpfiles --create /etc/tmpfiles.d/lk.conf; apt-get clean' > "$LOGS/ctl.log" 2>&1; check $? "ctl has what kiwi-server needs" || exit 1
    (cd "$TOOLS" && tar c age age-keygen) | ctl 'tar x -C /usr/local/bin --no-same-owner && chmod 755 /usr/local/bin/age*'
    code; k --version; check $? "kiwi-server of this checkout runs on ctl" || exit 1
    local n; for n in tarte crostata quince medlar desk; do keys_for $n; vm "$n" "$K/keys-$n"; done; }

t_network() {
    as "test -s $F" || {
        as "tee answers.json >/dev/null" <<JSON
{"domain": "$DOM", "timezone": "Etc/UTC", "keyboard": "us", "locale": "en_US.UTF-8", "admin_account": "anna",
 "master_where": "vps", "master_name": "tarte", "master_address": "${IP[tarte]}", "exit": "direct", "nodes": [], "backup": "later"}
JSON
        k init lab/fleet.yaml --answers answers.json 2>&1 | grep -v AGE-SECRET-KEY > "$LOGS/init.log"
        # (a rented server that runs Debian already, its disk plain and accepted as it is; crostata beside it, a second master in use)
        as "python3 - $F" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
t = re.sub(r"(?m)^    target: debian$", "    target: debian\n    quiet: [disk-plain]\n    standby:\n      crostata:\n        target: debian\n        quiet: [disk-plain]\n"
           "        network: { dhcp: false, address: 198.51.100.20/24, gateway: 198.51.100.1 }", t, count=1)
t = t.replace("      encrypt: true", "      encrypt: false")
open(p, "w").write(t)
PY
        k masters $F crostata --in-use > "$LOGS/in-use.log" 2>&1 </dev/null; check $? "tarte and crostata are the network's two masters in use"; }
    local m; for m in tarte crostata; do adopted $m; done
    node quince "mesh, reverse-proxy, control" lan; adopted quince
    node medlar "mesh, reverse-proxy, paste"; adopted medlar
    k apply $F tarte crostata > "$LOGS/apply-masters.log" 2>&1 </dev/null; check $? "both masters know each other"
    k masters $F crostata --places > "$LOGS/places.log" 2>&1 </dev/null; check $? "every machine has a place on crostata too"
    k apply $F quince medlar > "$LOGS/apply-nodes.log" 2>&1 </dev/null; check $? "the nodes are on both masters"
    control; }

node() {        # NAME MODULES [lan]: written into the fleet file (lan: the admin at home reaches its control page from the LAN too)
    ctl "grep -q '^  $1:' $F || cat >> $F" <<YAML
  $1:
    role: node
    target: debian
    node:
      preset: minimal
      modules: [$2]${3:+
      control: { controller_lans: [10.88.1.0/24] \}}
    network: { dhcp: false, address: ${IP[$1]}/24, gateway: 10.88.1.1 }
    quiet: [disk-plain]
YAML
}
adopted() { on "$1" 'test -d /home/user/docker' >/dev/null 2>&1 || k adopt $F "$1" --as "root@${IP[$1]}" --new-host-key --fingerprint "$(vh "cat $D/seed-$1/fingerprint")" > "$LOGS/adopt-$1.log" 2>&1 </dev/null; check $? "$1 is adopted"; }

own_control() { # quince's control node runs this checkout: the release's image with the checkout's files over it, by the same name
    (cd "$top" && git ls-files -z -- . ':!tests' ':!docs' ':!gui' ':!notes' | tar c --null -T - 2>/dev/null) | on quince 'set -e; i=$(podman images --format "{{.Repository}}:{{.Tag}}" | grep server-control | head -n 1)
        d=$(mktemp -d -p /var/tmp); mkdir $d/t; tar x -C $d/t --no-same-owner; printf "FROM %s\nCOPY t /opt/kiwi-server\n" "$i" > $d/Containerfile
        podman build -q --pull=never -t "$i" $d >/dev/null; rm -rf $d; podman image prune -f >/dev/null; systemctl restart kn-control 2>/dev/null || podman restart kn-control >/dev/null'; }

open_control() { # the control node stands on a plain disk here: its store is closed after each start, until the page gets the network password
    ctl "cat /run/lk/anna/netpw" | on quince "podman exec -i kn-control python3 -c 'import sys, time, urllib.error, urllib.parse, urllib.request as r
class Stay(r.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
pw = urllib.parse.urlencode({\"password\": sys.stdin.readline().strip()}).encode()
for _ in range(48):
    try: r.build_opener(Stay).open(\"http://127.0.0.1:8740/login\", pw, timeout=20); sys.exit(1)
    except urllib.error.HTTPError as e: sys.exit(0 if e.code == 303 else 1)
    except OSError: time.sleep(2.5)
sys.exit(1)'"; }

control() {     # the network's data on its control node, as its administrator gives it there (a made-up network password, in RAM)
    ctl "umask 077; p=/run/lk/anna/netpw; [ -s \$p ] && exit 1; { head -c 15 /dev/urandom | base64 | tr -d '+/=' > \$p; chown anna: \$p; }; cat \$p \$p" > "$K/netpw" &&
        k serve $F --set-password < "$K/netpw" > "$LOGS/control.log" 2>&1; rm -f "$K/netpw"       # (once: another time is a new key)
    k control push $F >> "$LOGS/control.log" 2>&1 </dev/null
    ctl "grep -q control.quince /etc/hosts || echo '10.88.1.11 control.quince.$DOM control.$DOM' >> /etc/hosts"
    own_control && open_control; check $? "the control node runs this checkout and holds the network, its store open"; }

desk_home() {   # on|off: the desktop at home (a leg in the site's LAN), or away (only the Internet)
    if [ "$1" = on ]; then vh "$V attach-interface $N-desk network $N-home --model virtio --mac 52:54:00:70:04:98 --live" >/dev/null
        on desk 'sleep 3; i=$(grep -l 52:54:00:70:04:98 /sys/class/net/*/address | cut -d/ -f5); ip addr add 10.88.1.21/24 dev $i; ip link set $i up' </dev/null
    else vh "$V detach-interface $N-desk network --mac 52:54:00:70:04:98 --live" >/dev/null; fi; }

t_devices() {
    ctl 'cat > /usr/local/lib/ph.py' < "$top/tests/drills/key-switch-ph.py"; ctl 'cat > /usr/local/lib/way.py' < "$top/tests/drills/key-switch-way.py"
    local link c n
    ctl 'test -e /run/lk/ph/joined' || {
        # (its one-time place, as the QR code of Add smartphone has one: here a device of its own, gone once the phone has its own key)
        k device add $F ph-first --group devices --split > "$LOGS/ph.log" 2>&1 </dev/null; k control push $F >> "$LOGS/ph.log" 2>&1 </dev/null; ctl "umask 077; mkdir -p /run/lk/ph; cp $F2/secrets/devices/ph-first.conf /run/lk/ph/wg.conf; python3 /usr/local/lib/ph.py up"
        link=$(k control invite $F 2>> "$LOGS/ph.log" </dev/null | grep -oE 'https?://[^ ]*#[^ ]+' | head -n 1)
        ctl "ip netns exec ph python3 /usr/local/lib/ph.py join '$link'" >> "$LOGS/ph.log" 2>&1
        ctl "ip netns exec ph python3 /usr/local/lib/ph.py place && touch /run/lk/ph/joined" >> "$LOGS/ph.log" 2>&1; for c in "control pull" "device remove" "control push"; do k $c $F $([ "$c" != "device remove" ] || echo ph-first) >> "$LOGS/ph.log" 2>&1 </dev/null; done; ctl 'test -e /run/lk/ph/joined'; }
    check $? "the phone has joined, with its own key and a place on both masters"
    ctl 'touch /run/lk/ph/open; python3 /usr/local/lib/ph.py up'; wait_for 60 ctl 'python3 /usr/local/lib/ph.py fetch'; check $? "Kiwi on the phone asks the control node through its tunnel"
    on desk 'test -s /etc/kiwi-client/sign.pem' >/dev/null 2>&1 || {
        on desk 'export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null; apt-get -qq update; apt-get -qq install -y --no-install-recommends network-manager systemd-resolved wireguard-tools curl openssl dnsutils iputils-ping >/dev/null
            printf "[keyfile]\nunmanaged-devices=type:ethernet\n" > /etc/NetworkManager/conf.d/lab.conf; systemctl restart NetworkManager; apt-get clean' > "$LOGS/desk.log" 2>&1 </dev/null
        k client add $F desk --vpn >> "$LOGS/desk.log" 2>&1 </dev/null && k control push $F >> "$LOGS/desk.log" 2>&1 </dev/null
        desk_home on; on desk "echo '${IP[quince]} control.quince.$DOM control.$DOM # joins at home' >> /etc/hosts" </dev/null
        c=$(k client invite $F desk 2>> "$LOGS/desk.log" </dev/null | grep -m 1 'sudo sh')
        on desk "$c" >> "$LOGS/desk.log" 2>&1 </dev/null; }
    wait_for 240 on desk 'nmcli -t -f NAME connection show --active | grep -c kiwi-lab | grep -q 2' </dev/null; check $? "the desktop's Kiwi Agent has its two VPN connections"
    on desk "sed -i '/joins at home/d' /etc/hosts" </dev/null; desk_home off
    wait_for 120 on desk "curl -sk -m 5 https://paste.medlar.$DOM/ -o /dev/null" </dev/null; check $? "away from home it opens the paste app by name through the VPN"; }

t_down() {      # everything this drill made, and only that
    local n; for n in ctl tarte strudel crostata desk quince medlar; do vh "$V destroy $N-$n; $V undefine $N-$n" >/dev/null 2>&1; done
    vh "for n in out home; do $V net-destroy $N-\$n; $V net-undefine $N-\$n; done; nft delete table ip kl_keys; rm -rf $D" >/dev/null 2>&1
    /usr/bin/ssh -F "$K/ssh.conf" -O exit "$VMHOST" 2>/dev/null; rm -rf "$K"; say "gone: the VMs, the two networks, the NAT table, $D and $K"; }

# ---- what the cases are made of
page() { ctl "cat /run/lk/anna/netpw" | on quince "podman cp /run/key-page.py kn-control:/tmp/page.py; podman exec -i kn-control python3 /tmp/page.py $*"; }
helpers() { on quince 'cat > /run/key-page.py' < "$top/tests/drills/key-switch-page.py"; ctl 'cat > /usr/local/lib/ph.py' < "$top/tests/drills/key-switch-ph.py"; ctl 'cat > /usr/local/lib/way.py' < "$top/tests/drills/key-switch-way.py"
    local n; for n in medlar desk; do on $n 'cat > /usr/local/lib/way.py' < "$top/tests/drills/key-switch-way.py"; done; }
running() { on "$1" 'podman exec km-vpn-server wg show wg0 public-key' </dev/null 2>/dev/null; }                                # the key a master runs with
notes() {       # KEY of tarte's entry in the control node's record (put: with what is in it), or of its data: "data" = the key the network names
    on quince "podman exec kn-control python3 -c 'import json, sys
e = (json.load(open(\"/fleet/secrets/rotation.json\")).get(\"wireguard\") or {}).get(\"tarte\") or {}
print(json.load(open(\"/fleet/secrets/wg-easy/tarte.json\"))[\"server\"][\"publicKey\"] if sys.argv[1] == \"data\" else e.get(sys.argv[1]) or \"\")' $1" </dev/null 2>/dev/null; }
row() { k rotate $F --porcelain 2>/dev/null </dev/null | python3 -c 'import json, sys
w = next((w for w in json.load(sys.stdin).get("wireguard") or [] if w.get("name") == "tarte"), {})
if sys.argv[1] == "all": print("API:", json.dumps({k: w.get(k) for k in ("begun", "switched", "cut_off", "switch_waits", "switches_words", "waits", "finishes_words", "devices") if w.get(k)}))
else: print("".join(x["name"] + " " for x in sorted(w[sys.argv[1]], key=lambda x: x["name"])) if w.get("begun") else "?")' "$1"; }
look() { { page look tarte 2>&1; row all; } | cut -c1-900 | sed 's/^/  /'; }
waiting() { row switch_waits; }
nobody_waits() { [ -z "$(waiting)" ]; }
job_state() { on quince "podman exec kn-control sh -c 'cat /run/kiwi/kiwi-control-*/jobs/$1.json /run/kiwi/kiwi-control-*/jobs/$1/meta.json 2>/dev/null'" </dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin).get("state"))' 2>/dev/null; }
audit() { on quince "podman exec kn-control sh -c 'tail -n ${1:-8} /fleet/control/audit.jsonl /data/audit.jsonl /run/kiwi/kiwi-control-*/audit.jsonl 2>/dev/null'" </dev/null | cut -c1-400; }

ways() {        # start FILE | stop | gaps FILE [SINCE]: from the phone, medlar and the desktop, each way once a second
    local w=$1 f=/run/way-${2:-x}.log s=${3:-0} n; case $w in
    start) ways stop
        ctl "rm -f $f; setsid ip netns exec ph python3 /usr/local/lib/way.py watch $f A=ping:10.106.0.1 B=ping:10.107.0.1 pasteA=web:paste.medlar.$DOM@$(vpn_of medlar) pasteB=web:paste.medlar.$DOM@$(vpn_of medlar | sed s/10.106/10.107/) >/dev/null 2>&1 </dev/null &"
        on medlar "rm -f $f; setsid python3 /usr/local/lib/way.py watch $f A=ping:10.106.0.1 B=ping:10.106.0.2 quince=ping:10.106.0.3 >/dev/null 2>&1 </dev/null &" </dev/null
        on desk "rm -f $f; setsid python3 /usr/local/lib/way.py watch $f A=ping:10.106.0.1 paste=web:paste.medlar.$DOM >/dev/null 2>&1 </dev/null &" </dev/null ;;
    stop) for n in ctl medlar desk; do on $n 'pkill -f way.p[y]' </dev/null >/dev/null 2>&1; done; true ;;
    gaps) for n in ctl medlar desk; do on $n "python3 /usr/local/lib/way.py gaps $f $s" </dev/null 2>/dev/null | sed "s/^/  $([ $n = ctl ] && echo phone || echo $n)  /"; done ;; esac; }
vpn_of() { ctl "sed -n 's/^ *Address *= *\([0-9.]*\).*/\1/p' $F2/secrets/$1.$DOM.conf | head -n 1"; }
names_key() {   # WHO KEY: does its tunnel to tarte name this key now?
    case $1 in ph) ctl 'python3 /usr/local/lib/ph.py keys' ;; desk) on desk 'cat /etc/NetworkManager/system-connections/kiwi-*.nmconnection' ;; *) on "$1" 'wg show all peers; cat /home/user/docker/kn-vpn-client/wg0.conf 2>/dev/null' ;; esac </dev/null 2>/dev/null | grep -qF "$2"; }
follow() {      # KEY SECONDS WHO...: until each one's tunnel names it, how long each took
    local key=$1 lim=$2 t=$SECONDS w left; shift 2; left="$*"
    while [ -n "$left" ] && [ $((SECONDS - t)) -lt "$lim" ]; do for w in $left; do names_key $w "$key" && { say "  $w names the new key ($((SECONDS - t)) s)"; left=$(echo " $left " | sed "s/ $w / /;s/^ *//;s/ *$//"); }; done; [ -z "$left" ] || sleep 5; done
    [ -z "$left" ]; check $? "on tarte's key ${key:0:8}: $*${left:+ (NOT: $left)}"; }

# ---- the cases: announce, switch, finish; cut HOW BY; unfetched [alone]; cancel; only
t_announce() {  # a new key for tarte: who has fetched it, on the page, over the API and by the command
    local t=$SECONDS w last=- old new l=$LOGS/announce$RUN.log; helpers; old=$(running tarte)
    k rotate $F wireguard tarte > "$l" 2>&1 </dev/null; check $? "tarte's new WireGuard key is announced"; look
    k rotate $F wireguard tarte --switch > "$l.refused" 2>&1 </dev/null; [ $? != 0 ] && grep -q "Not fetched yet" "$l.refused"; check $? "the command does not switch at once: $(grep -h 'Not fetched' "$l.refused" | cut -c1-250)"
    while ! nobody_waits && [ $((SECONDS - t)) -lt 900 ]; do w=$(waiting); [ "$w" = "$last" ] || say "  the switch waits for: ${w:-?}"; last=$w; sleep 8; done
    nobody_waits; check $? "nobody is waited for any more ($((SECONDS - t)) s after)"; look
    new=$(notes new); [ "$(running tarte)" = "$old" ] && [ "$(notes data)" = "$old" ] && [ "$new" != "$old" ]; check $? "tarte still runs with its old key ${old:0:8}, the new one is ${new:0:8}"
    ctl "grep -qF '$new' /run/lk/ph/next"; check $? "the phone really has it"
    on desk "grep -rqF '$new' /var/lib/kiwi-client/vpn-next" </dev/null; check $? "the desktop really has it"
    for w in quince medlar crostata; do on $w "grep -rqF '$new' /var/lib/kiwi-server/engine 2>/dev/null" </dev/null; check $? "$w really has it"; done; }

link_up() { on crostata 'n=$(date +%s); podman exec km-vpn-server wg show wg-masters latest-handshakes | while read -r _k t; do [ $((n - t)) -ge 150 ] || echo up; done | grep -q up' </dev/null; }
t_switch() {    # tarte takes it while crostata runs
    local old new t0 t l=$LOGS/switch$RUN.log; old=$(running tarte) new=$(notes new); [ -n "$new" ] || { check 1 "a key is announced"; return; }
    ways start "sw$RUN"; sleep 12; t0=$(ctl 'date +%s'); t=$SECONDS
    k rotate $F wireguard tarte --switch > "$l" 2>&1 </dev/null; check $? "the command says the switch went well ($((SECONDS - t)) s)"
    [ "$(running tarte)" = "$new" ] && [ "$(notes data)" = "$new" ] && [ -z "$(notes put)" ] && [ -n "$(notes switched)" ]; check $? "tarte runs with it, and the network's data and record say the same"
    follow "$new" 420 quince medlar desk ph; wait_for 200 link_up; check $? "the link between the two masters is up ($((SECONDS - t)) s after)"
    sleep 45; ways gaps "sw$RUN" "$t0"; ways stop; look; }

t_finish() {    # the announcement goes; refused while somebody is on the old key
    local t=$SECONDS; until [ -z "$(row waits)" ]; do [ $((SECONDS - t)) -lt 600 ] || break; sleep 10; done
    k rotate $F wireguard tarte --finish > "$LOGS/finish$RUN.log" 2>&1 </dev/null; check $? "finished ($((SECONDS - t)) s): $(tail -n 1 "$LOGS/finish$RUN.log" | cut -c1-200)"
    [ -z "$(notes new)" ]; check $? "no rotation is noted any more"; }

announced() {   # quietly: a key announced and fetched by everybody, or by all but the one given
    local t=$SECONDS; [ -n "$(notes new)" ] && [ -z "$(notes switched)" ] || k rotate $F wireguard tarte > "$LOGS/announce$RUN.log" 2>&1 </dev/null
    until [ "$(waiting)" = "${1:+$1 }" ]; do [ $((SECONDS - t)) -lt 900 ] || break; sleep 8; done
    say "  announced; the switch waits for: $(waiting)($((SECONDS - t)) s)"; }
window_now() {  # the control node's own switch: tarte has no maintenance window any more, so it switches as soon as nobody is waited for. off: as before
    ctl "sed -i '/# no window/d' $F"; [ "${1:-}" = off ] || ctl "sed -i 's/^  tarte:\$/&\n    updates: { enabled: false }  # no window/' $F"
    k control push $F > "$LOGS/window.log" 2>&1 </dev/null || { k control pull $F --keep there; window_now "$@"; } >> "$LOGS/window.log" 2>&1; }
cut_door() {    # tarte hears nobody by SSH (but ctl) from the moment its VPN server has another key than now: the switch's answer is lost
    on tarte "cat > /run/door.sh; nft delete table inet lab_cut 2>/dev/null; setsid bash /run/door.sh $(running tarte) >/dev/null 2>&1 </dev/null &" <<'DOOR'
podman exec km-vpn-server sh -c "while [ \"\$(wg show wg0 public-key)\" = \"$1\" ]; do :; done"
nft 'add table inet lab_cut; add chain inet lab_cut in { type filter hook input priority -10; }; add rule inet lab_cut in tcp dport 22 ip saddr != 198.51.100.5 drop'
DOOR
}
door_lifted() { on tarte 'nft delete table inet lab_cut' </dev/null; }
desk_off() { vh "$V shutdown $N-desk >/dev/null 2>&1; for i in \$(seq 30); do [ \"\$($V domstate $N-desk)\" = 'shut off' ] && exit 0; sleep 1; done; $V destroy $N-desk >/dev/null"; }
desk_on() { vh "$V start $N-desk >/dev/null 2>&1"; wait_for 120 on desk true </dev/null; }
ends_itself() { [ -n "$(notes switched)" ] && [ -z "$(notes put)" ] && [ "$(notes data)" = "$1" ]; }
standing() { say "  $1: tarte runs ${2:-$(running tarte | cut -c1-8)}, the data name $(notes data | cut -c1-8), put: $(notes put), switched: $(notes switched)"; }

t_cut() {       # HOW (kill: the job; power: the control node's VM) BY (hand: the page's Switch now; back: the same after a Use old key, so that
                # nothing but a person switches; window: the control node itself)
    local how=$1 by=$2 old new t t0 id=""; helpers; announced; new=$(notes new)
    if [ "$by" = back ]; then page press switch tarte >/dev/null; wait_for 200 ends_itself "$new"; follow "$new" 420 quince medlar desk ph; page press back tarte >/dev/null
        wait_for 200 eval '[ "$(notes data)" != "$new" ] && [ -z "$(notes put)" ]'; check $? "tarte is back on its old key by a person: $(notes switch)"; follow "$(notes old)" 420 quince medlar desk ph; by=hand; fi
    old=$(running tarte); say "== cut off by $how, switched by $by: ${old:0:8} -> ${new:0:8}"
    ways start "cut$RUN"; ctl 'python3 /usr/local/lib/ph.py down'; desk_off; say "  the desktop and the phone are off"; cut_door; sleep 3; t0=$(ctl 'date +%s')
    if [ "$by" = hand ]; then id=$(page press switch tarte); say "  the page: $id"; id=${id#TASK }; else k control pull $F >/dev/null 2>&1 </dev/null; window_now; fi
    t=$SECONDS; until [ "$(running tarte)" = "$new" ] || [ $((SECONDS - t)) -gt 400 ]; do sleep 1; done; sleep 2; standing "cut"
    [ "$(running tarte)" = "$new" ] && [ "$(notes data)" = "$old" ] && [ -n "$(notes put)" ] && [ -z "$(notes switched)" ]; check $? "cut off in between: tarte has the new key, the network's data the old one" || { door_lifted; return; }
    if [ "$how" = kill ]; then on quince "pkill -9 -f '[r]otate .*wireguard'" </dev/null; sleep 5
    else vh "$V destroy $N-quince >/dev/null; sleep 5; $V start $N-quince >/dev/null"; wait_for 180 on quince 'podman exec kn-control true' </dev/null; open_control; check $? "the control node runs again, its store opened by a person"; helpers 2>/dev/null; fi
    door_lifted; t=$SECONDS; [ -z "$id" ] || say "  the task: $(job_state "$id")"; look
    page look tarte | grep -q 'did not end'; check $? "the page says that the last change did not end"; standing "tarte can be reached again"
    until ends_itself "$new" || [ $((SECONDS - t)) -gt 2400 ]; do sleep 10; done; ends_itself "$new"; check $? "the switch ended by itself on the new key ($((SECONDS - t)) s after tarte could be reached again)"; standing "ended"
    [ "$(running tarte)" = "$new" ]; check $? "tarte runs with it"; look; audit 60 | grep -iE 'wireguard' | tail -n 4 | cut -c1-300
    t=$SECONDS; desk_on; ctl 'python3 /usr/local/lib/ph.py up'; follow "$new" 600 medlar quince desk ph
    wait_for 200 on desk "ping -c1 -W2 10.106.0.1 && curl -sk -m 5 -o /dev/null https://paste.medlar.$DOM/" </dev/null; check $? "the desktop is on again, through tarte too ($((SECONDS - t)) s after it was switched on)"
    wait_for 200 ctl 'ip netns exec ph ping -c1 -W2 10.106.0.1'; check $? "the phone is on again, through tarte too ($((SECONDS - t)) s)"; ways gaps "cut$RUN" "$t0" | grep medlar; ways stop
    [ "$by" = hand ] || { k control pull $F >/dev/null 2>&1 </dev/null; window_now off; }; }

t_unfetched() { # [alone]: the phone's Kiwi was not open since the key was announced. alone: crostata's VPN server is off, so the phone has no other way
    local new t t0; helpers; ctl 'rm -f /run/lk/ph/open; sleep 25; echo "[]" > /run/lk/ph/next'; [ -z "$(notes new)" ] || { check 1 "no rotation is under way"; return; }
    announced ph; new=$(notes new); [ "$(waiting)" = "ph " ]; check $? "the phone alone is named before the switch"; look
    say "  bare switch, as a page that knew of nobody: $(page press bare-switch tarte)"; [ "$(running tarte)" != "$new" ]; check $? "refused, tarte keeps its key"
    k rotate $F wireguard tarte --switch > "$LOGS/unf$RUN.log" 2>&1 </dev/null; [ $? != 0 ] && grep -q '\bph\b' "$LOGS/unf$RUN.log"; check $? "the command names it: $(grep -h 'Not fetched' "$LOGS/unf$RUN.log" | cut -c1-250)"
    [ "${1:-}" != alone ] || on crostata 'systemctl stop km-vpn-server' </dev/null; ways start "unf$RUN"; sleep 12; t0=$(ctl 'date +%s')
    say "  Switch now, confirmed: $(page press switch tarte)"; t=$SECONDS; until ends_itself "$new" || [ $((SECONDS - t)) -gt 400 ]; do sleep 3; done; ends_itself "$new"; check $? "switched ($((SECONDS - t)) s)"
    follow "$new" 420 medlar quince desk; sleep 200; ! names_key ph "$new" && ! ctl 'ip netns exec ph ping -c2 -W2 10.106.0.1' >/dev/null; check $? "the phone is cut off from tarte: it knows of no new key"; look
    t=$SECONDS; ctl 'touch /run/lk/ph/open'
    if [ "${1:-}" = alone ]; then sleep 60; say "  Kiwi opened away from home: $(ctl 'python3 /usr/local/lib/ph.py fetch' 2>&1 | cut -c1-200)"; say "  it comes home: $(ctl "python3 /usr/local/lib/ph.py home ${IP[quince]}" 2>&1 | cut -c1-200)"; fi
    follow "$new" 420 ph; wait_for 60 ctl 'ip netns exec ph ping -c1 -W2 10.106.0.1'; check $? "the phone is on tarte again ($((SECONDS - t)) s after Kiwi was opened)"
    [ "${1:-}" != alone ] || on crostata 'systemctl start km-vpn-server' </dev/null; ways gaps "unf$RUN" "$t0"; ways stop; ctl 'grep Kiwi /run/lk/ph/log | tail -n 3'; }

t_cancel() {    # before the switch: forgotten. While the master's answer is lost: refused, whichever way it is asked
    local old new t; helpers; announced; old=$(running tarte)
    say "  Cancel before the switch: $(page press cancel tarte)"; wait_for 60 eval '[ -z "$(notes new)" ]'; check $? "forgotten"; [ "$(running tarte)" = "$old" ] && [ "$(notes data)" = "$old" ]; check $? "tarte and the data keep the old key"
    announced; new=$(notes new); cut_door; sleep 3; say "  Switch now: $(page press switch tarte)"; t=$SECONDS; until [ "$(running tarte)" = "$new" ] || [ $((SECONDS - t)) -gt 200 ]; do sleep 1; done; sleep 2; standing "the answer is lost"
    ( timeout 100 bash "$0" kiwi rotate $F wireguard tarte --cancel 2>&1 | tail -n 2 | cut -c1-300 | sed 's/^/  Cancel by the command, the switch still asking: /' ); [ -n "$(notes new)" ] && [ -n "$(notes put)" ]; check $? "nothing is forgotten"
    on quince "pkill -9 -f '[r]otate .*wireguard'" </dev/null; sleep 5; k rotate $F wireguard tarte --cancel > "$LOGS/cancel$RUN.log" 2>&1 </dev/null; [ $? != 0 ]; check $? "Cancel is refused after the switch was cut off: $(tail -n 1 "$LOGS/cancel$RUN.log" | cut -c1-250)"
    say "  the page's Cancel: $(page press cancel tarte)"; sleep 10; [ "$(notes new)" = "$new" ]; check $? "the new key is still known"; look
    door_lifted; say "  Use old key: $(page press back tarte)"; t=$SECONDS; until [ "$(running tarte)" = "$old" ] && [ -z "$(notes put)" ] || [ $((SECONDS - t)) -gt 400 ]; do sleep 3; done; standing "Use old key"
    [ "$(running tarte)" = "$old" ] && [ "$(notes data)" = "$old" ] && [ -z "$(notes put)" ]; check $? "tarte, data and record are on the old key again ($((SECONDS - t)) s)"
    say "  Cancel now: $(page press cancel tarte)"; wait_for 60 eval '[ -z "$(notes new)" ]'; check $? "now it is forgotten"; }

t_goback() {    # the switch is cut off for so long that everybody has turned to the new key; then Use old key, and Cancel right after it: the
                # announcement is gone before anybody could turn back. Nobody may stay on the key that is forgotten
    local old new t w left; helpers; announced; old=$(running tarte) new=$(notes new); cut_door; sleep 3; say "  Switch now: $(page press switch tarte)"; t=$SECONDS; until [ "$(running tarte)" = "$new" ] || [ $((SECONDS - t)) -gt 200 ]; do sleep 1; done; sleep 2
    on quince "pkill -9 -f '[r]otate .*wireguard'" </dev/null; standing "cut off"; follow "$new" 420 quince medlar desk ph; standing "everybody has turned"
    door_lifted; say "  Use old key: $(page press back tarte)"; wait_for 200 eval '[ "$(running tarte)" = "$old" ] && [ -z "$(notes put)" ]'; say "  Cancel: $(page press cancel tarte)"; wait_for 60 eval '[ -z "$(notes new)" ]'; check $? "back on the old key, and the new one is forgotten"
    t=$SECONDS; left="quince medlar desk ph"; while [ -n "$left" ] && [ $((SECONDS - t)) -lt 900 ]; do for w in $left; do names_key $w "$new" || { say "  $w has left the forgotten key ($((SECONDS - t)) s)"; left=$(echo " $left " | sed "s/ $w / /;s/^ *//;s/ *$//"); }; done; [ -z "$left" ] || sleep 10; done
    [ -z "$left" ]; check $? "nobody stays on the forgotten key${left:+ (STILL ON IT after $((SECONDS - t)) s: $left)}"; follow "$old" 60 quince medlar desk ph
    wait_for 200 on desk "ping -c1 -W2 -I kiwi-lab 10.106.0.1" </dev/null; check $? "the desktop reaches tarte"; }

only_way() {    # the way the control node takes to tarte
    on quince "podman exec kn-control python3 -c 'import sys; sys.path.insert(0, \"/opt/kiwi-server/lib\")
from kiwiserver import cli, config, remote
f = config.Fleet.load(\"/fleet/fleet.yaml\"); remote.configure(f.resolve_path(\"secrets/known_hosts\"), cli.fleet_identities(f)); t = remote.reach(f.hosts[\"tarte\"]); print(t, \"hears\", remote.run(t, \"ss -Htn state established sport = :22\").decode().split())'" </dev/null 2>&1 | tail -n 1; }
only_tunnel() { # on|off: quince's SSH to tarte's public address goes into its tunnel to tarte, as with a full tunnel; the Internet has no way to it.
                # (a master's SSH does not answer at its VPN address, and there is no setting for this: the lab routes it by hand and keeps it so)
    on quince "pkill -f way704; ip rule del table 704 2>/dev/null; ip route flush table 704 2>/dev/null; true" </dev/null >/dev/null 2>&1; [ "$1" = on ] || return 0
    on quince 'cat > /run/way704.sh; ip route add 198.51.100.10/32 dev kiwi-mesh-a src 10.106.0.3 table 704; ip rule add to 198.51.100.10/32 ipproto tcp dport 22 table 704; setsid bash /run/way704.sh >/dev/null 2>&1 </dev/null &' <<'WAY'
while sleep 1; do wg show kiwi-mesh-a allowed-ips | while read -r p a; do case "$a" in *10.106.0.0/16*) case "$a" in *198.51.100.10*) ;; *) wg set kiwi-mesh-a peer "$p" allowed-ips "$(echo "$a" | tr ' ' ',' ),198.51.100.10/32" ;; esac ;; esac; done; done
WAY
}
t_only() {      # the control node reaches tarte through tarte's own VPN alone
    local new t t0; helpers; announced; new=$(notes new); on crostata 'systemctl stop km-vpn-server' </dev/null; only_tunnel on
    vh "nft add rule ip kl_keys kl_door ip saddr 10.88.1.0/24 ip daddr ${IP[tarte]} tcp dport 22 drop"; sleep 60; say "  crostata's VPN server is off; the control node reaches tarte at $(only_way)"
    only_way | grep -qE "hears.*'(10\.106\.0\.3|198\.18\.[0-9.]+):"; check $? "tarte hears the control node through its own tunnel"; ways start "only$RUN"; sleep 12; t0=$(ctl 'date +%s'); t=$SECONDS
    say "  Switch now: $(page press switch tarte)"; until ends_itself "$new" || [ $((SECONDS - t)) -gt 900 ]; do sleep 3; done; ends_itself "$new" && [ "$(running tarte)" = "$new" ]; check $? "switched, and the network's data follow ($((SECONDS - t)) s)"
    look; follow "$new" 420 quince medlar desk ph; sleep 30; ways gaps "only$RUN" "$t0"; ways stop
    only_tunnel off; vh "nft flush chain ip kl_keys kl_door"; on crostata 'systemctl start km-vpn-server' </dev/null; }

t_standby() {   # strudel, tarte's standby master, and the nodes that know of it
    keys_for strudel; vm strudel "$K/keys-strudel"; k control pull $F > "$LOGS/standby.log" 2>&1 </dev/null
    as "python3 - $F" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
if "strudel" not in t:
    t = re.sub(r"(?m)^  tarte:$", "  tarte:\n    standby:\n      strudel:\n        target: debian\n        quiet: [disk-plain]\n"
               "        network: { dhcp: false, address: 198.51.100.11/24, gateway: 198.51.100.1 }", t, count=1)
    open(p, "w").write(t)
PY
    k validate $F >> "$LOGS/standby.log" 2>&1 </dev/null; check $? "the network has a standby master of tarte"; k control push $F >> "$LOGS/standby.log" 2>&1 </dev/null; adopted strudel
    k apply $F tarte crostata quince medlar >> "$LOGS/standby.log" 2>&1 </dev/null; check $? "the masters and the nodes know it"; }
at_strudel() { on "$1" 'wg show kiwi-mesh-a endpoints | grep -q 198.51.100.11 && t=$(wg show kiwi-mesh-a latest-handshakes | cut -f2) && [ $(($(date +%s) - t)) -lt 150 ]' </dev/null; }
t_takeover() {  # the switch reaches the standby master; tarte goes, and its standby master carries on with the new key
    local new t t0 n; helpers; announced; new=$(notes new); k rotate $F wireguard tarte --switch > "$LOGS/takeover$RUN.log" 2>&1 </dev/null; check $? "switched"; grep -h strudel "$LOGS/takeover$RUN.log"
    [ "$(on strudel "sed -n 's/^PrivateKey *= *//p' /home/user/docker/km-vpn-server/wg0.conf | podman exec -i km-vpn-server wg pubkey" </dev/null)" = "$new" ]; check $? "strudel's wg0.conf has the new key"; say "  strudel runs: $(running strudel | cut -c1-8)"
    follow "$new" 420 quince medlar desk; ways start "take$RUN"; sleep 12; t0=$(ctl 'date +%s'); vh "$V destroy $N-tarte" >/dev/null; t=$SECONDS; say "  tarte is off"
    for n in quince medlar; do wait_for 600 at_strudel $n; check $? "$n's tunnel goes to strudel, with the new key ($((SECONDS - t)) s after tarte went)"; done
    on medlar "ping -c2 -W2 -I kiwi-mesh-a 10.106.0.1" </dev/null >/dev/null; check $? "tarte's VPN address answers there"; ways gaps "take$RUN" "$t0"
    vh "$V start $N-tarte" >/dev/null; t=$SECONDS; wait_for 1500 eval '! at_strudel medlar && ! at_strudel quince && on medlar "ping -c2 -W2 -I kiwi-mesh-a 10.106.0.1"'; check $? "tarte is back, and the nodes are on it again ($((SECONDS - t)) s after its start)"; [ "$(running tarte)" = "$new" ]; check $? "tarte runs with the new key"; ways stop; }

clocks() {      # after a pause of the VMs their clocks are behind, and a signed request from the past is refused
    local n off; for n in ctl tarte crostata quince medlar; do off=$(($(on $n 'date +%s' </dev/null 2>/dev/null) - $(date +%s)))
        [ "$off" -ge -3 ] && [ "$off" -le 3 ] || { on $n "date -s @$(date +%s) >/dev/null" </dev/null; say "  $n's clock was $off s off: set"; }; done; }
fits() {        # the lab folder is shared, and at its limit every VM in it is paused: no case from 147 GB on
    local g; g=$("$HOME/kiwi-dev/tools/lemroom.sh" 0 0 2>/dev/null | grep -oE 'folder [0-9]+' | tr -dc 0-9); say "  the lab folder: ${g:-?} GB"; [ "${g:-999}" -lt 147 ]; }
undisturbed() { # SINCE: was no VM paused by the lab's guard since then? A case it hit does not count
    vh "[ -z \"\$(journalctl --since @$1 -o cat -q --no-pager | grep 'suspended $N-')\" ]"; }

t_status() { vh "$V list --all | grep -E 'Id|$N-'; du -sh $D; du -sh $D/* | sort -h | tail -8"; "$HOME/kiwi-dev/tools/lemroom.sh" 1 1; }

case ${1:-} in
vms|network|devices|standby|status|down) c=$1; shift; "t_$c" "$@" ;;
case) c=$2; shift 2; fits || { say "FAIL no room for a case"; exit 1; }; clocks; since=$(vh 'date +%s'); 
    ! on desk "timeout 5 bash -c 'exec 3<>/dev/tcp/${IP[quince]}/443'" </dev/null >/dev/null 2>&1; check $? "the desktop is away: nothing of the site answers it outside the VPN"; "t_$c" "$@"
    undisturbed "$since"; check $? "no VM was paused meanwhile (else this run does not count)" ;;
do) shift; "$@" ;;
on) shift; on "$@"; exit ;;
kiwi) shift; k "$@"; exit ;;
*) sed -n '2,20p' "$0"; exit 2 ;;
esac
say "$passes passed, $fails failed"
[ $fails = 0 ]; exit
}
