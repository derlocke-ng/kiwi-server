#!/usr/bin/env bash
# A whole network of one shape, simulated in the lab on lemonaide (backlog 510): two rented masters, and at home a gateway that
# is also the control node and a Tang server (loquat), a cloud node (sapote: Nextcloud, Paperless, OpenCloud, Immich, Firefox
# sync, git, backups, a Tang server), a backup node that is woken and copies offsite over WebDAV (pomelo), a mini node that is a
# Tang server only (sudachi), four admins' PCs and three PCs of one person. Built with the product's own flows from this
# checkout, as docs/first-network.md leads a person: the questions on the admin's Linux PC (admin1), install media for every
# machine, Set up; then Add for what comes later.
#
#   tests/drills/sim-network.sh lab                 the lab: its networks, the home's router, the WebDAV stand-in, admin1
#   tests/drills/sim-network.sh STAGE               one stage, in this order: code toolchain questions master vpn home dhcp
#                                                   pcvm pcs (NAMES) second minivm mini switch backups accounts managed
#                                                   powercut; each again on a lab that stands
#   tests/drills/sim-network.sh stop|start          every VM shut down in order, its definition kept in the folder / started again
#   tests/drills/sim-network.sh down                everything of it removed (the list printed first)
#   tests/drills/sim-network.sh on NAME COMMAND     a command as root on one of its machines
#   tests/drills/sim-network.sh kiwi ARGS...        kiwi-server on admin1, in the network's folder
#   tests/drills/sim-network.sh status              what runs, and the room left in the lab
#
# Lab on VMHOST (default lemlab: ~/kiwi-dev/LEM-LAB.md), files in /mnt/nvme_2tb/share/virt/sim, VMs sim-*, networks sim-out
# (203.0.113.0/24, NAT: "the Internet", where the masters and the WebDAV stand-in are) and sim-home (10.86.0.0/24, isolated:
# the home; its router, an OpenWrt VM, leads it out to sim-out with NAT; the VM host at .254 is the jump host only). Domain
# `internal` (the questions' safe choice).
# Lab secrets are test values: the lab's SSH key and the controller's keyring in RAM on the VM host (/dev/shm/sim) and on
# admin1 (/run/sim), a copy in this computer's RAM ($XDG_RUNTIME_DIR/kiwi-sim) so that a start after the VM host's restart works.
# Nothing is printed. Wake-on-LAN: a VM does not start from a magic packet; a listener on the home's bridge stands in for the
# firmware (it starts the VM whose MAC the packet names). What it does not prove: that a real network card does it.
set -u
{
top=$(cd "$(dirname "$0")/../.." && pwd)
export PATH=$HOME/kiwi-dev/lem-lab/bin:$PATH
VMHOST=${VMHOST:-lemlab} N=sim
D=/mnt/nvme_2tb/share/virt/$N IMAGES=/mnt/nvme_2tb/share/virt/kiwi-lab R=/dev/shm/$N
K=${XDG_RUNTIME_DIR:?}/kiwi-sim TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
LOGS=${LOGS:-$HOME/kiwi-dev/sim/logs}; mkdir -p "$LOGS"; mkdir -p -m 700 "$K"
V="virsh -c qemu:///system"
# name: network address MB vCPUs disk-GB [extra disk GB]   (an address on sim-home is the machine's own; dhcp: the router's)
declare -A IP=([router]=10.86.0.1 [pavlova]=203.0.113.10 [parfait]=203.0.113.11 [dav]=203.0.113.30
    [loquat]=10.86.0.10 [sapote]=10.86.0.11 [pomelo]=10.86.0.12 [sudachi]=10.86.0.13 [admin1]=10.86.0.50)
declare -A MAC=([router]=52:54:00:86:00:01 [routerwan]=52:54:00:86:01:02 [pavlova]=52:54:00:86:01:10 [parfait]=52:54:00:86:01:11
    [dav]=52:54:00:86:01:30 [loquat]=52:54:00:86:00:10 [sapote]=52:54:00:86:00:11 [pomelo]=52:54:00:86:00:12
    [sudachi]=52:54:00:86:00:13 [admin1]=52:54:00:86:00:50 [admin2]=52:54:00:86:00:52 [admin3]=52:54:00:86:00:53
    [admin4]=52:54:00:86:00:54 [user1]=52:54:00:86:00:61 [user2]=52:54:00:86:00:62 [user3]=52:54:00:86:00:63)
declare -A MB=([router]=256 [pavlova]=2048 [parfait]=2048 [dav]=512 [loquat]=4096 [sapote]=10240 [pomelo]=4096 [sudachi]=1024
    [admin1]=3072 [admin2]=1024 [admin3]=1024 [admin4]=1024 [user1]=1024 [user2]=1024 [user3]=4096)
declare -A CPUS=([router]=1 [pavlova]=1 [parfait]=1 [dav]=1 [loquat]=2 [sapote]=3 [pomelo]=1 [sudachi]=1 [admin1]=2
    [admin2]=1 [admin3]=1 [admin4]=1 [user1]=1 [user2]=1 [user3]=2)
declare -A GB=([pavlova]=20 [parfait]=20 [dav]=8 [loquat]=40 [sapote]=60 [pomelo]=20 [sudachi]=12 [admin1]=40
    [admin2]=12 [admin3]=12 [admin4]=12 [user1]=12 [user2]=12 [user3]=40)
SERVERS="pavlova parfait loquat sapote pomelo sudachi"
PCS="admin2 admin3 admin4 user1 user2 user3"
ORDER_DOWN="user3 user2 user1 admin4 admin3 admin2 dav pomelo sapote sudachi loquat parfait pavlova admin1 router"
F=sim/fleet.yaml
fails=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; else say "FAIL $2"; fails=$((fails + 1)); return 1; fi; }
vh() { ssh -o ConnectTimeout=15 "$VMHOST" "$@"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 5; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=3"
# a lab VM (router, dav, the PCs) by the lab's key, from the VM host; a machine of the network from admin1, by the network's key
# (the VM host has no SSH client: this computer goes to them through it, as a jump host)
lab() { local n=$1 a; shift; a=$(addr $n); $SSH -o ProxyJump=$VMHOST -i "$K/lab" -o UserKnownHostsFile="$K/known" -o StrictHostKeyChecking=accept-new "root@$a" "$*"; }
addr() { if [ -n "${IP[$1]:-}" ]; then echo "${IP[$1]}"; else vh "cat $D/$1.ip 2>/dev/null" </dev/null; fi; }   # (not its stdin: that is the command's)
a1() { lab admin1 "$@"; }
k() { a1 "cd /home/admin && runuser -u admin -- env XDG_RUNTIME_DIR=/run/user/1001 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus HOME=/home/admin PATH=/home/admin/bin:/usr/local/bin:/usr/bin:/bin /home/admin/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }
on() {
    local n=$1; shift
    case $n in router|dav|admin*|user*) lab "$n" "$@" ;;
    *) a1 "runuser -u admin -- $SSH -i /home/admin/sim/secrets/admin_ed25519 -o UserKnownHostsFile=/home/admin/sim/secrets/known_hosts core@$(addr $n) $(printf %q "sudo bash -c $(printf %q "$*")")" ;; esac; }
state() { printf '%s %s\n' "$(LC_ALL=C date '+%d %b %H:%M')" "$*" >> "$HOME/kiwi-dev/sim/STATE.md"; }

room() {        # VMHOST has room for NAME, by the lab's limits (lemroom.sh), or it waits up to ten minutes
    local n=20; while [ $n -gt 0 ]; do
        "$HOME/kiwi-dev/tools/lemroom.sh" "${CPUS[$1]}" $(( (MB[$1] + 1023) / 1024 )) >/dev/null 2>&1 && return 0
        sleep 30; n=$((n - 1)); done
    "$HOME/kiwi-dev/tools/lemroom.sh" "${CPUS[$1]}" $(( (MB[$1] + 1023) / 1024 )); say "FAIL no room for $1"; exit 1; }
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
type_at() { vh "{ tr -d '\n' < $2; printf '\r'; } | timeout 10 sh -c 'cat > $D/$1.type'"; }     # NAME FILE-THERE: typed on its console
domstate() { vh "$V domstate $N-$1 2>/dev/null | head -1"; }
start() { local n; for n in "$@"; do [ "$(domstate $n)" = running ] && continue; room $n; vh "$V start $N-$n >/dev/null" || { say "FAIL $n does not start"; exit 1; }; console $n; done; }
answers() { vh "timeout 6 bash -c 'exec 3<>/dev/tcp/$1/22; head -c 4 <&3' 2>/dev/null | grep -q SSH"; }

vm() {  # NAME NETWORK [VIRT-INSTALL OPTIONS]: defined and started (UEFI, its variables in the folder: they outlive the container;
        # the router boots as OpenWrt's x86 image wants, by BIOS)
    local n=$1 net=$2 boot; shift 2; room $n
    boot="--boot uefi,nvram=$D/$n.vars.fd,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no"
    [ $n != router ] || boot=""
    vh "set -e; cd $D; echo 'the VM $N-$n' >> MADE.txt
        virt-install --connect qemu:///system --name $N-$n --memory ${MB[$n]} --vcpus ${CPUS[$n]} --cpu host-passthrough --osinfo linux2022 --graphics none --noautoconsole \
            $boot \
            --network network=$net,model=virtio,mac=${MAC[$n]} --serial unix,path=$D/$n.serial,mode=bind $* >/dev/null" || { say "FAIL the VM $n"; exit 1; }
    console $n; }

keys() {        # the lab's own SSH key (root of its lab VMs), in this computer's RAM; its public half on the VM host
    [ -s "$K/lab" ] || { ssh-keygen -q -t ed25519 -N '' -C sim-lab -f "$K/lab"; : > "$K/known"; }
    ssh-keygen -y -f "$K/lab" | vh "umask 077; mkdir -p $R; cat > $R/lab.pub"; }

nets() {
    vh "$V net-info $N-out" >/dev/null 2>&1 || vh "cd $D && cat > net-out.xml && $V net-define net-out.xml >/dev/null && $V net-start $N-out >/dev/null" <<XML || { say "FAIL the network $N-out"; exit 1; }
<network><name>$N-out</name><forward mode='nat'/><bridge name='virbr-simout' stp='on' delay='0'/>
<ip address='203.0.113.1' netmask='255.255.255.0'><dhcp><range start='203.0.113.2' end='203.0.113.40'/>
<host mac='${MAC[routerwan]}' ip='203.0.113.2'/><host mac='${MAC[pavlova]}' ip='${IP[pavlova]}'/>
<host mac='${MAC[parfait]}' ip='${IP[parfait]}'/><host mac='${MAC[dav]}' ip='${IP[dav]}'/></dhcp></ip></network>
XML
    vh "$V net-info $N-home" >/dev/null 2>&1 || vh "cd $D && cat > net-home.xml && $V net-define net-home.xml >/dev/null && $V net-start $N-home >/dev/null" <<XML || { say "FAIL the network $N-home"; exit 1; }
<network><name>$N-home</name><bridge name='virbr-simhome' stp='on' delay='0'/><ip address='10.86.0.254' netmask='255.255.255.0'/></network>
XML
    check 0 "the networks $N-out (203.0.113.0/24, NAT) and $N-home (10.86.0.0/24, isolated)"; }

router() {      # OpenWrt: LAN 10.86.0.1 in the home with its DHCP server, WAN on sim-out by DHCP (203.0.113.2), the lab's key for root
    if ! vh "$V dominfo $N-router" >/dev/null 2>&1; then
        vh "cd $D && qemu-img convert -O qcow2 $IMAGES/openwrt.img router.qcow2" || exit 1
        vm router $N-home --import --disk path=$D/router.qcow2,bus=virtio --network network=$N-out,model=virtio,mac=${MAC[routerwan]}
        sleep 25
        vh "python3 - $D/router.type $R/lab.pub" <<'PY' || { say "FAIL the router's console"; exit 1; }
import sys, time
t, pub = sys.argv[1], open(sys.argv[2]).read().strip()
with open(t, "w") as f:
    for line in ["", "", "uci set network.lan.ipaddr='10.86.0.1'; uci set network.lan.netmask='255.255.255.0'; uci commit network",
                 "echo '%s' > /etc/dropbear/authorized_keys; chmod 600 /etc/dropbear/authorized_keys" % pub, "/etc/init.d/network restart"]:
        f.write(line + "\n"); f.flush(); time.sleep(2)
PY
    fi
    wait_for 120 answers 10.86.0.1; check $? "the router answers at 10.86.0.1"
    lab router 'ping -c1 -W3 203.0.113.1 >/dev/null && nslookup deb.debian.org >/dev/null'; check $? "the router reaches the Internet"; }

debian() {      # NAME NETWORK: Debian 13's cloud image with the lab's key for root; fixed address where IP names one, else DHCP
    local n=$1 net=$2 nc
    vh "$V dominfo $N-$n" >/dev/null 2>&1 && return 0
    if [ -n "${IP[$n]:-}" ] && [ "$net" = $N-home ]; then
        nc="version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [${IP[$n]}/24]\n    routes: [{to: default, via: 10.86.0.1}]\n    nameservers: {addresses: [10.86.0.1]}\n"
    else nc="version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    dhcp4: true\n"; fi
    vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 $n.qcow2; qemu-img resize -q $n.qcow2 ${GB[$n]}G; rm -rf seed-$n; mkdir seed-$n; cd seed-$n
        printf 'instance-id: $N-$n\nlocal-hostname: $n\n' > meta-data
        printf '#cloud-config\ndisable_root: false\nssh_pwauth: false\nssh_authorized_keys: [\"%s\"]\n' \"\$(cat $R/lab.pub)\" > user-data
        printf '$nc' > network-config
        xorriso -as mkisofs -quiet -output ../seed-$n.iso -volid cidata -joliet -rock user-data meta-data network-config" || { say "FAIL $n's files"; exit 1; }
    vm $n $net --import --disk path=$D/$n.qcow2,bus=virtio --disk path=$D/seed-$n.iso,device=cdrom; }

lease() {       # NAME: the address the router's DHCP gave it, kept in the folder
    local ip; ip=$(lab router "awk '\$2 == \"${MAC[$1]}\" {print \$3}' /tmp/dhcp.leases" | tail -n 1)
    [ -n "$ip" ] && vh "echo $ip > $D/$1.ip"; }

controller() {  # admin1: the admin's Linux PC, kiwi-server of this checkout, what docs/install.md lists, a keyring in RAM
    a1 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        # (NetworkManager as on the PC of a person, for the VPN only: the LAN stays with networkd)
        mkdir -p /etc/NetworkManager/conf.d; printf "[keyfile]\nunmanaged-devices=interface-name:enp*\n" > /etc/NetworkManager/conf.d/10-lab.conf
        # (and polkit lets admin change it over SSH, as the person at the keyboard may)
        mkdir -p /etc/polkit-1/rules.d; printf "polkit.addRule(function(a, s) { if (a.id.indexOf(\"org.freedesktop.NetworkManager.\") == 0 && s.user == \"admin\") return polkit.Result.YES; });\n" > /etc/polkit-1/rules.d/50-lab.rules
        apt-get -qq update && apt-get -qq install -y network-manager python3-yaml python3-jinja2 openssl xorriso cpio curl xz-utils podman wireguard-tools rsync git sudo >/dev/null
        id admin >/dev/null 2>&1 || useradd -m -s /bin/bash admin; echo "admin ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/admin
        mkdir -p /home/admin/bin; printf "d /run/sim 0700 admin admin -\n" > /etc/tmpfiles.d/sim.conf; systemd-tmpfiles --create /etc/tmpfiles.d/sim.conf
        loginctl enable-linger admin' > "$LOGS/controller.log" 2>&1; check $? "admin1 has what kiwi-server needs"
    (cd "$TOOLS" && tar c age age-keygen) | a1 'tar x -C /usr/local/bin --no-same-owner && chmod 755 /usr/local/bin/age /usr/local/bin/age-keygen'
    a1 'cat > /home/admin/bin/secret-tool && chmod 755 /home/admin/bin/secret-tool' <<'SH'
#!/bin/sh
# the lab's keyring: a file for each key, in RAM (/run/sim/keyring)
umask 077; mkdir -p /run/sim/keyring; what=$1; for id; do :; done; f=/run/sim/keyring/$id
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
SH
    code; k --version; check $? "kiwi-server of this checkout runs on admin1"; }

code() {        # this checkout on admin1
    (cd "$top" && tar c --exclude=__pycache__ bin lib modules roles data container kiwi.manifest VENDORED packaging examples) \
        | a1 'rm -rf /home/admin/kiwi && mkdir -p /home/admin/kiwi && tar x -C /home/admin/kiwi --no-same-owner && chown -R admin: /home/admin'; }

keyring_out() {  # its copy here, in RAM; kept as it was when admin1 does not answer or its keyring is empty (26 Dec: a stop lost it)
    (umask 077; a1 'cd /run/sim 2>/dev/null && test -n "$(ls keyring)" && tar c keyring 2>/dev/null' > "$K/keyring.new") && [ -s "$K/keyring.new" ] && mv "$K/keyring.new" "$K/keyring.tar"; rm -f "$K/keyring.new"; }
keyring_in() { [ -s "$K/keyring.tar" ] && a1 'mkdir -p /run/sim && cd /run/sim && tar x && chown -R admin: /run/sim' < "$K/keyring.tar"; true; }

dav() {         # the outside provider: a WebDAV folder over HTTPS (rclone), its own CA; user and password in RAM on the VM host
    debian dav $N-out; wait_for 240 answers ${IP[dav]}; check $? "dav answers at ${IP[dav]}"
    lab dav 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        apt-get -qq update && apt-get -qq install -y rclone openssl >/dev/null; mkdir -p -m 700 /etc/dav /srv/dav; cd /etc/dav
        [ -s ca.pem ] || { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=sim-dav-ca -keyout ca.key -out ca.pem 2>/dev/null
            openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=203.0.113.30 -keyout dav.key -out dav.csr 2>/dev/null
            printf "subjectAltName=IP:203.0.113.30\n" > ext; openssl x509 -req -in dav.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile ext -out dav.pem 2>/dev/null; }
        [ -s pw ] || { head -c 18 /dev/urandom | base64 | tr -d "+/=" > pw; }
        cat > /etc/systemd/system/sim-dav.service <<UNIT
[Unit]
Description=the lab'"'"'s WebDAV stand-in for an outside provider
After=network-online.target
[Service]
ExecStart=/bin/sh -c "exec rclone serve webdav /srv/dav --addr :443 --cert /etc/dav/dav.pem --key /etc/dav/dav.key --user kiwi --pass \$(cat /etc/dav/pw)"
[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload; systemctl enable -q --now sim-dav' > "$LOGS/dav.log" 2>&1; check $? "dav serves WebDAV at https://${IP[dav]}/"
    lab dav 'cat /etc/dav/pw' | vh "umask 077; cat > $R/dav.pw"; lab dav 'cat /etc/dav/ca.pem' | vh "cat > $D/dav-ca.pem"; }

t_lab() {
    vh "mkdir -p $D && chmod 755 $D && cd $D && { test -f MADE.txt || echo 'the lab sim (backlog 510): this folder, /dev/shm/sim, the networks sim-out and sim-home, the VMs sim-*' > MADE.txt; }" || exit 1
    keys; nets; router
    debian admin1 $N-home; wait_for 240 answers ${IP[admin1]}; check $? "admin1 answers at ${IP[admin1]}"
    controller; dav
    state "stage lab: networks sim-out/sim-home, router 10.86.0.1, admin1 10.86.0.50 (kiwi-server $(k --version 2>/dev/null | tail -n 1)), dav 203.0.113.30. Reach: tests/drills/sim-network.sh on NAME CMD / kiwi ARGS"; }

t_code() { code; k --version; check $? "admin1 has this checkout"; }
t_toolchain() { k toolchain build > "$LOGS/toolchain.log" 2>&1; check $? "the build tools' image on admin1 (kiwi-server toolchain build)"; k toolchain | tail -n 12 | sed 's/^/    /'; }

# ---- the questions, on admin1, as docs/first-network.md answers them -------------------------------------------------------------
t_questions() {
    # (the questions' Apps: what the presets tick and what is ticked beside them; the backup server comes with the answer
    # "Another machine on site"; the Tang servers and Accounts are put in by the questions themselves)
    a1 'cat > /home/admin/answers.json && chown admin: /home/admin/answers.json' <<JSON
{"domain": "internal", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "admin_account": "alex",
 "master_where": "vps", "master_name": "pavlova", "master_address": "${IP[pavlova]}", "exit": "direct",
 "lan_subnet": "10.86.0.0/24", "lan_gateway": "10.86.0.1",
 "nodes": [{"name": "loquat", "preset": "gateway", "address": "${IP[loquat]}",
            "apps": ["dns", "dhcp-relay", "reverse-proxy", "gateway", "portainer", "control"]},
           {"name": "sapote", "preset": "cloud", "address": "${IP[sapote]}",
            "apps": ["reverse-proxy", "cloud", "vault", "portainer", "immich", "paperless", "opencloud", "firefox-sync", "git"]},
           {"name": "pomelo", "preset": "minimal", "address": "${IP[pomelo]}", "apps": ["reverse-proxy", "backup-server"]}],
 "backup": "machine"}
JSON
    k init $F --check /home/admin/answers.json > "$LOGS/questions.check" 2>&1; local bad; bad=$(cat "$LOGS/questions.check")
    [ "$bad" = "{}" ]; check $? "the answers are taken as they are ($bad)"
    k init $F --answers /home/admin/answers.json > "/dev/shm/sim-init.$$" 2>&1; local rc=$?
    # (the recovery key is shown once: it goes into RAM on the VM host and here, never into a log)
    grep -v 'AGE-SECRET-KEY' "/dev/shm/sim-init.$$" > "$LOGS/questions.log"
    grep -o 'AGE-SECRET-KEY[-A-Z0-9]*' "/dev/shm/sim-init.$$" | head -n 1 | tee "$K/recovery" | vh "umask 077; cat > $R/recovery"; chmod 600 "$K/recovery"
    rm -f "/dev/shm/sim-init.$$"; check $rc "kiwi-server init with the answers"; [ $rc = 0 ] || { tail -n 20 "$LOGS/questions.log"; exit 1; }
    tail -n 12 "$LOGS/questions.log" | sed 's/^/    /'
    k validate $F > "$LOGS/validate.log" 2>&1; check $? "the network validates"
    keyring_out
    state "stage questions: init on admin1 (answers in $LOGS/questions.log); masters/unlock as written: $(k unlock $F 2>&1 | tr '\n' ' ' | cut -c1-400)"; }

# ---- machines from their install media ------------------------------------------------------------------------------------------------
fetch() {       # NAME: its install media from admin1 into the lab's folder (admin1 serves the file once, the VM host takes it), checked
    local n=$1 iso sum
    iso=$(a1 "ls /home/admin/sim/output/$n/$n.iso") || { say "FAIL no install media of $n"; exit 1; }
    sum=$(a1 "sha256sum $iso | cut -c1-64")
    a1 "cd /home/admin/sim/output/$n && (timeout 300 python3 -m http.server 8086 --bind ${IP[admin1]} >/dev/null 2>&1 &) ; sleep 1"
    vh "cd $D && curl -fsS -o $n.iso http://${IP[admin1]}:8086/$n.iso && echo '$sum  $n.iso' | sha256sum -c --quiet -"; local rc=$?
    a1 "pkill -f 'http.server 808[6]' ; true"; check $rc "$n's install media are in the lab ($(vh "du -h $D/$n.iso | cut -f1"))"; [ $rc = 0 ] || exit 1; }
media() {       # NAME NETWORK: started from its install media; it installs itself and powers off; the media out, started again
    local n=$1 net=$2
    if ! vh "$V dominfo $N-$n" >/dev/null 2>&1; then
        fetch $n
        vm $n $net --disk path=$D/$n.qcow2,size=${GB[$n]},bus=virtio,format=qcow2 --cdrom $D/$n.iso
        say "    $n installs from its media"
    fi
    vh "test -e $D/$n.installed" && { start $n; return; }
    [ "$(domstate $n)" = running ] && { wait_for 2400 is_off $n; check $? "$n installed itself and powered off"; }
    vh "t=\$($V domblklist $N-$n | awk '/\.iso/ {print \$1}'); [ -z \"\$t\" ] || $V change-media $N-$n \$t --eject --config >/dev/null"
    start $n; check $? "$n starts from its disk, the media out"; vh "touch $D/$n.installed"; }
next_yes() {    # what `kiwi-server next` says, into the log; its end in the output
    local log=$LOGS/$1.log; shift; k next $F "$@" --yes > "$log" 2>&1 </dev/null; local rc=$?; grep '^::' "$log" | tail -n 6 | sed 's/^/    /'; return $rc; }

made() {        # NAME: `next` again until its install media are made (each run does one step)
    local i=0; while ! a1 "test -s /home/admin/sim/output/$1/$1.iso"; do
        [ $i -lt 5 ] || { say "FAIL no install media of $1 after five steps"; exit 1; }
        next_yes $1-media-$i $1 || { say "FAIL a step of $1"; exit 1; }; i=$((i + 1)); done
    check 0 "$1's install media are made"; }
t_master() {
    made pavlova
    media pavlova $N-out
    sleep 30; next_yes pavlova-setup pavlova --set-up; check $? "Set up of pavlova"
    k status $F pavlova > "$LOGS/pavlova-status.log" 2>&1; check $? "pavlova's status"; tail -n 8 "$LOGS/pavlova-status.log" | sed 's/^/    /'
    state "stage master: pavlova 203.0.113.10 (Debian, from its ISO, encrypted, Set up): $(tail -n 3 "$LOGS/pavlova-status.log" | tr '\n' ' ' | cut -c1-300)"; }

t_vpn() {       # step 3 of the guide: this computer onto the VPN, before the machine on site
    k connect $F --no-trust $(a1 "test -s /home/admin/sim/secrets/devices/admin1.conf" && echo --reuse-peer) > "$LOGS/vpn.log" 2>&1 </dev/null; check $? "admin1 is on the VPN (kiwi-server connect)"
    tail -n 4 "$LOGS/vpn.log" | sed 's/^/    /'
    a1 'wg show all latest-handshakes 2>/dev/null | awk "\$3 > 0" | grep -q .'; check $? "admin1's tunnel has a handshake"
    state "stage vpn: admin1 connected ($(a1 'ip -br a | grep -v "^lo\|^enp" | tr -s " " | tr "\n" ";"'))"; }

t_home() {      # the machines on site, from their install media, all three at once; then Set up, one after the other
    local n
    for n in loquat sapote pomelo; do made $n; done
    for n in loquat sapote pomelo; do
        vh "$V dominfo $N-$n" >/dev/null 2>&1 && continue
        fetch $n; vm $n $N-home --disk path=$D/$n.qcow2,size=${GB[$n]},bus=virtio,format=qcow2 --cdrom $D/$n.iso     # (one disk each: `disk: auto`)
        say "    $n installs from its media"
    done
    for n in loquat sapote pomelo; do media $n $N-home; done
    sleep 30
    for n in loquat sapote pomelo; do next_yes $n-setup $n --set-up; check $? "Set up of $n"; done
    k status $F > "$LOGS/home-status.log" 2>&1; check $? "the network's status"; sed 's/^/    /' "$LOGS/home-status.log" | tail -n 20
    keyring_out
    state "stage home: loquat, sapote, pomelo from their media (uCore), Set up: $(tr '\n' ' ' < "$LOGS/home-status.log" | cut -c1-500)"; }

t_second() {    # the second master: added as a standby master, set up, then a second master in use (docs/network-reference.md)
    step() { local what=$1; shift; k "$@" >> "$LOGS/second.log" 2>&1 </dev/null; check $? "$what"; [ $fails = 0 ] || { tail -n 25 "$LOGS/second.log"; exit 1; }; }
    k masters $F 2>/dev/null | grep -qw parfait || step "parfait is added as a standby master" add $F standby parfait --address ${IP[parfait]}
    made parfait; media parfait $N-out; sleep 30
    step "parfait is set up" next $F parfait --set-up --yes --address ${IP[parfait]}
    k masters $F parfait --in-use --dry-run > "$LOGS/second-preview.log" 2>&1; sed 's/^/    /' "$LOGS/second-preview.log" | tail -n 15
    step "parfait is a second master in use" masters $F parfait --in-use --yes
    step "parfait is applied" apply $F parfait; step "pavlova is applied" apply $F pavlova
    step "every machine has a place on both" masters $F parfait --places
    step "the machines at home are applied" apply $F loquat sapote pomelo
    k masters $F > "$LOGS/masters.log" 2>&1; sed 's/^/    /' "$LOGS/masters.log"
    keyring_out
    state "second: parfait 203.0.113.11 added as standby, set up, made a second master in use: $(tr '\n' ' ' < "$LOGS/masters.log" | cut -c1-300)"; }

t_minivm() {    # sudachi's VM: Debian 13 with its root password, a test value in RAM here and on the VM host; its seed in RAM, gone after
    # the first start
    if ! vh "$V dominfo $N-sudachi" >/dev/null 2>&1; then
        [ -s "$K/sudachi.pw" ] || { (umask 077; head -c 12 /dev/urandom | base64 | tr -d '+/=' > "$K/sudachi.pw"); }
        vh "umask 077; cat > $R/sudachi.pw" < "$K/sudachi.pw"
        vh "set -e; cd $D; cp $IMAGES/debian-13.qcow2 sudachi.qcow2; qemu-img resize -q sudachi.qcow2 ${GB[sudachi]}G; umask 077; rm -rf $R/seed; mkdir $R/seed; cd $R/seed
            printf 'instance-id: $N-sudachi\nlocal-hostname: sudachi\n' > meta-data
            printf '#cloud-config\ndisable_root: false\nssh_pwauth: true\nchpasswd: {expire: false, users: [{name: root, password: \"%s\", type: text}]}\nwrite_files: [{path: /etc/ssh/sshd_config.d/10-lab.conf, content: \"PermitRootLogin yes\\\\nPasswordAuthentication yes\\\\n\"}]\nruncmd: [[systemctl, restart, ssh]]\n' \"\$(cat $R/sudachi.pw)\" > user-data
        $(cat "$top/tests/drills/seed-host-key.sh")
        cp fingerprint $D/sudachi.fp
            printf 'version: 2\nethernets:\n  lan:\n    match: {name: \"e*\"}\n    addresses: [${IP[sudachi]}/24]\n    routes: [{to: default, via: 10.86.0.1}]\n    nameservers: {addresses: [10.86.0.1]}\n' > network-config
            xorriso -as mkisofs -quiet -output $R/seed-sudachi.iso -volid cidata -joliet -rock user-data meta-data network-config; rm -rf $R/seed" 2>/dev/null || { say "FAIL sudachi's files"; exit 1; }
        vm sudachi $N-home --import --disk path=$D/sudachi.qcow2,bus=virtio --disk path=$R/seed-sudachi.iso,device=cdrom
        wait_for 300 answers ${IP[sudachi]}; check $? "sudachi answers at ${IP[sudachi]}"; sleep 30
        vh "t=\$($V domblklist $N-sudachi | awk '/seed-sudachi/ {print \$1}'); [ -z \"\$t\" ] || $V change-media $N-sudachi \$t --eject --config >/dev/null; rm -f $R/seed-sudachi.iso"
    fi
}

t_mini() {      # sudachi: a mini PC with a plain disk that just starts, Debian 13 with its root password; adopted by Add
    # (Add's way for a machine that runs Debian already, with *Accept unencrypted disk*: the media way has no plain disk),
    # the tang app only
    t_minivm
    k add $F node sudachi --take-over root@${IP[sudachi]} --fingerprint "$(vh "cat $D/sudachi.fp")" --password-stdin --accept-plain-disk --modules tang < "$K/sudachi.pw" > "$LOGS/mini.log" 2>&1
    check $? "sudachi is adopted by Add (Debian, Accept unencrypted disk, the tang app)"; grep '^::\|error' "$LOGS/mini.log" | tail -n 8 | sed 's/^/    /'
    k unlock $F > "$LOGS/mini-unlock.log" 2>&1; sed 's/^/    /' "$LOGS/mini-unlock.log" | head -n 30
    keyring_out
    state "mini: sudachi ${IP[sudachi]} adopted by Add ($(grep '^::' "$LOGS/mini.log" | tail -n 2 | tr '\n' ' ' | cut -c1-200)); Disk unlock: $(tr '\n' ' ' < "$LOGS/mini-unlock.log" | cut -c1-400)"; }

t_switch() {    # sudachi's Tang servers as the product has "off until a person starts it": a dedicated Tang server on sudachi for each
    # machine at home (Settings: Dedicated Tang server, unlock.switch), stopped (`ring NAME off`); its unlock window starts it a while
    local log=$LOGS/switch.log n
    settings sudachi '{"node.tang.rings": {"sw-loquat": "7510", "sw-sapote": "7511", "sw-pomelo": "7512"}}'; check $? "sudachi serves sw-loquat, sw-sapote, sw-pomelo"
    for n in loquat sapote pomelo; do settings $n "{\"unlock.switch\": \"sw-$n\"}"; check $? "$n's Dedicated Tang server is sw-$n"; done
    k control pull $F > "$log" 2>&1
    k apply $F sudachi >> "$log" 2>&1 </dev/null; check $? "sudachi is applied"
    k apply $F loquat sapote pomelo >> "$log" 2>&1 </dev/null; check $? "loquat, sapote, pomelo are applied (bound to their Tang servers AND their dedicated one)"
    for n in loquat sapote pomelo; do k ring $F sw-$n off >> "$log" 2>&1 </dev/null; check $? "sw-$n is stopped (ring off)"; done
    k unlock $F > "$LOGS/switch-unlock.log" 2>&1; sed 's/^/    /' "$LOGS/switch-unlock.log"
    state "switch: sudachi's dedicated Tang servers sw-loquat/sw-sapote/sw-pomelo, stopped. Disk unlock says: $(tr '\n' ' ' < "$LOGS/switch-unlock.log" | cut -c1-500)"; }

t_accounts() {  # the Accounts app on sapote (ticked off in the questions by their Apps), the first admin, and the one person with
    # three PCs; the link that sets her password is a one-time value: into RAM here, not into a log
    local log=$LOGS/accounts.log mods
    mods=$(a1 "cd /home/admin/sim && python3 -c 'import json, yaml; print(json.dumps(yaml.safe_load(open(\"fleet.yaml\"))[\"hosts\"][\"sapote\"][\"node\"][\"modules\"]))'")
    case $mods in *'"accounts"'*) ;; *) settings sapote "{\"node.modules\": $(python3 -c 'import json, sys; m = json.loads(sys.argv[1]); print(json.dumps(m + ["accounts"]))' "$mods")}"
        check $? "sapote runs the Accounts app (Settings, Apps)" ;; esac
    k control pull $F > "$log" 2>&1; k apply $F sapote >> "$log" 2>&1 </dev/null; check $? "sapote is applied"
    wait_for 600 k accounts $F list; check $? "the accounts answer"
    k accounts $F list 2>&1 | grep -q '"alex"'; check $? "the first admin alex is there (control node, first_admin_tick)"
    k accounts $F list 2>&1 | grep -q '"mira"' || { k accounts $F create mira "Mira Example" > "$K/mira.link" 2>&1; check $? "the person mira has an account (her link to set the password: in RAM)"; }
    k accounts $F desktop mira on >> "$log" 2>&1; check $? "mira may log in to the managed desktops"
    k accounts $F list > "$LOGS/accounts-list.log" 2>&1; sed 's/^/    /' "$LOGS/accounts-list.log" | cut -c1-200
    state "accounts: the Accounts app on sapote, accounts: $(grep -o '"name": *"[^"]*"' "$LOGS/accounts-list.log" | tr '\n' ' ')"; }

dk() {          # METHOD PATH [JSON]: the control page's API as this controller (admin1) calls it; FETCH PATH FILE fetches a file
    a1 "cd /home/admin && runuser -u admin -- env XDG_RUNTIME_DIR=/run/user/1001 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus HOME=/home/admin PATH=/home/admin/bin:/usr/bin:/bin python3 /home/admin/bin/desk.py $(printf '%q ' "$@")"; }

desk_luks() {   # NAME: a desktop's LUKS password, as the network keeps it (its page shows it to an admin), typed on its keyboard
    local n=$1
    typer
    a1 "cd /home/admin/sim && runuser -u admin -- env XDG_RUNTIME_DIR=/run/user/1001 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1001/bus HOME=/home/admin PATH=/home/admin/bin:/usr/bin:/bin PYTHONPATH=/home/admin/kiwi/lib python3 -c 'import sys; from kiwiserver import config, clientagent; sys.stdout.write(clientagent.disk_password(config.Fleet.load(\"fleet.yaml\"), \"$n\"))'" \
        | vh "umask 077; cat > $R/$n.luks; python3 $D/sim-type.py $N-$n $R/$n.luks; rm -f $R/$n.luks"
}

t_managed() {   # user3, the person's third PC, as a *Managed desktop*: added, its media made by the control node with the defaults its
    # Installation shows, fetched, installed with nobody at the keyboard (UEFI, Secure Boot, a TPM, as a PC has), joined by itself
    local n=user3 job st
    a1 "test -s /home/admin/bin/desk.py" || a1 "cat > /home/admin/bin/desk.py; chown admin: /home/admin/bin/desk.py" <<'PY'
import json, re, sys
sys.path.insert(0, "/home/admin/kiwi/lib")
from kiwiserver import controlsync
api = controlsync.api_for("/home/admin/sim", timeout=120)[0]
method, path = sys.argv[1], sys.argv[2]
if method == "FETCH":
    api.fetch(path, sys.argv[3]); print("fetched"); sys.exit(0)
s, got = api.call(method, path, json.loads(sys.argv[3]) if len(sys.argv) > 3 else None)
print(s, re.sub(r"/[0-9A-Z]{5}(-[0-9A-Z]{5}){4}", "/<join code>", json.dumps(got))[:3000])     # (a join code is a one-time value)
PY
    dk GET /api/desktops/$n/install | grep -q '^200' || { dk POST /api/add "{\"kind\": \"managed\", \"name\": \"$n\", \"group\": \"family\", \"vpn\": true}" | grep -q '^200'; check $? "$n is added as a managed desktop (group family)"; }
    dk GET /api/desktops/$n/install | sed 's/^/    /' | cut -c1-260
    if ! vh "test -e $D/$n.installed"; then
        st=$(dk GET "/api/desktops/$n/media?info=1")
        case $st in *'"state": "ready"'*|*'"state": "building"'*) ;; *)
            job=$(dk POST /api/desktops/$n/media '{"what": "make"}' | grep -o '"job": "[^"]*"' | cut -d'"' -f4) ;; esac
        wait_for 3600 eval "dk GET '/api/desktops/$n/media?info=1' | grep -qv '\"state\": \"building\"'"
        st=$(dk GET "/api/desktops/$n/media?info=1")
        case $st in *'"state": "ready"'*) say "PASS the control node made $n's install media" ;;
            *) say "FAIL the control node made $n's install media: $st"; return 1 ;; esac
        dk FETCH /api/desktops/$n/media /home/admin/sim/$n.iso; check $? "its media are fetched by this controller" || return 1
        a1 "cat /home/admin/sim/$n.iso" | vh "umask 077; cat > $D/$n.iso"; st=$?; a1 "rm -f /home/admin/sim/$n.iso"
        [ $st = 0 ] && vh "test -s $D/$n.iso"; check $? "its media are in the lab ($(vh "du -h $D/$n.iso | cut -f1"))" || return 1
        vh "cd $D && qemu-img create -q -f qcow2 $n.qcow2 ${GB[$n]}G && echo 'the disk $n.qcow2' >> MADE.txt
            virt-install --connect qemu:///system --name $N-$n --memory ${MB[$n]} --vcpus ${CPUS[$n]} --cpu host-passthrough --osinfo detect=off,require=off \
              --machine q35 --boot hd,cdrom,loader.secure=yes,firmware=efi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=yes \
              --features smm.state=on --disk path=$D/$n.qcow2,bus=virtio --disk path=$D/$n.iso,device=cdrom,bus=sata,readonly=on \
              --network network=$N-home,model=virtio,mac=${MAC[$n]} --graphics vnc,listen=127.0.0.1 --video virtio --input tablet,bus=usb \
              --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb --rng /dev/urandom --noautoconsole --import >/dev/null && echo 'the VM $N-$n' >> MADE.txt"
        check $? "$n starts from its media"
        wait_for 5400 is_off $n; check $? "$n installed itself with nobody at the keyboard and switched off"
        vh "$V change-media $N-$n sda --eject --config >/dev/null; rm -f $D/$n.iso; touch $D/$n.installed"   # (its media carry its join code)
        vh "$V start $N-$n >/dev/null"; check $? "$n starts from its disk, the media out"
    fi
    # Bluefin Classic (the default) has no Clevis binding at the install: its first start asks for the LUKS password the network
    # keeps (the desktop's page shows it to an admin). Typed on its keyboard here as an admin would, never printed
    if ! wait_for 240 eval "k desktop list $F | grep -qE '^$n +on'"; then
        desk_luks $n
        say "    $n asked for its LUKS password at its first start: typed (the network keeps it)"
    fi
    wait_for 1200 eval "k desktop list $F | grep -qE '^$n +on'"; check $? "$n enrolled by itself and reports"
    k desktop list $F | grep -E "^$n " | sed 's/^/    /'
    state "managed: $n a managed desktop (the Installation's defaults: Bluefin Classic, disk all, LUKS password kept by the network, DHCP), installed with nobody at the keyboard; its first start asked for the LUKS password (finding 20): $(k desktop list $F | grep -E "^$n " | tr -s ' ')"; }

pc() {          # NAME: a light PC of the home (Debian 13, no desktop session), its address from the home's DHCP server, NetworkManager
    local n=$1
    debian $n $N-home
    wait_for 240 lease $n; check $? "$n has an address from the home's DHCP server ($(addr $n))"
    wait_for 240 answers "$(addr $n)" || { say "FAIL $n does not answer"; exit 1; }
    lab $n 'set -e; export DEBIAN_FRONTEND=noninteractive; cloud-init status --wait >/dev/null || true
        mkdir -p /etc/NetworkManager/conf.d; printf "[keyfile]\nunmanaged-devices=interface-name:enp*\n" > /etc/NetworkManager/conf.d/10-lab.conf
        apt-get -qq update && apt-get -qq install -y network-manager curl ca-certificates sudo >/dev/null' > "$LOGS/pc-$n.log" 2>&1
    check $? "$n has NetworkManager, as a PC has"; }

t_pcvm() { local n; for n in "$@"; do pc $n; done; }
push() { local i; for i in 1 2 3; do k control push $F > "$LOGS/push.log" 2>&1 </dev/null && return 0; sleep 10; done; tail -n 3 "$LOGS/push.log"; return 1; }
t_pcs() {       # PCS...: the PCs as *Desktop* (PC or laptop, Desktop: enrolment from a controller, docs/machines-reference.md), one after
    # the other: the admins' in the group devices, the person's in the group family
    local n group
    for n in ${*:-admin2 user1}; do
        pc $n
        case $n in admin*) group=devices ;; *) group=family ;; esac
        k client list $F 2>/dev/null | grep -qw $n || { k client add $F $n --vpn --group $group 2>&1 </dev/null | sed -E 's#/[0-9A-Z]{5}(-[0-9A-Z]{5}){4}#/<join code>#g' > "$LOGS/client-$n.log"
            check ${PIPESTATUS[0]} "$n is added as a desktop (group $group)"; }      # (its join code is a one-time value: not into the log)
        # (the command as the control page shows it, run on the PC as the person there would paste it: a one-time value, in RAM, never printed)
        push; k client invite $F $n > "$K/invite" 2>&1 </dev/null; check $? "$n's one-time enrolment command"
        grep -v '^::' "$K/invite" | grep -m1 . | lab $n 'bash -s' > "$LOGS/enrol-$n.log" 2>&1
        check $? "$n runs it: its machine agent is installed"; grep -c . "$K/invite" >/dev/null; rm -f "$K/invite"
        wait_for 180 lab $n 'nmcli -t -f NAME,TYPE con show --active | grep -q wireguard'; check $? "$n has its VPN connection"
    done
    k client list $F > "$LOGS/clients.log" 2>&1; sed 's/^/    /' "$LOGS/clients.log"
    state "pcs: ${*:-admin2 user1} as Desktop: $(tr '\n' ' ' < "$LOGS/clients.log" | cut -c1-400)"; }

t_dhcp() {      # the guide's last part, the first way: the router names the gateway (loquat) as DNS server and default gateway, and
    # advertises no IPv6 any more; the PCs then renew their lease
    lab router "uci -q delete dhcp.lan.dhcp_option; uci add_list dhcp.lan.dhcp_option='3,${IP[loquat]}'; uci add_list dhcp.lan.dhcp_option='6,${IP[loquat]}'
        uci set dhcp.lan.ra='disabled'; uci set dhcp.lan.dhcpv6='disabled'; uci -q delete network.lan.ip6assign; uci commit dhcp; uci commit network
        /etc/init.d/odhcpd restart; /etc/init.d/dnsmasq restart; /etc/init.d/network reload" >/dev/null 2>&1
    check $? "the router hands out loquat (${IP[loquat]}) as DNS server and default gateway, and no IPv6"
    local n; for n in ${*:-admin2 user1}; do
        vh "$V domstate $N-$n" 2>/dev/null </dev/null | grep -q running || continue
        lab $n 'networkctl renew enp1s0 2>/dev/null || dhclient -r; sleep 5; resolvectl dns enp1s0 2>/dev/null | head -n 1' > "$LOGS/dhcp-$n.log" 2>&1
        lab $n 'getent hosts control.internal >/dev/null'; check $? "$n resolves control.internal through the gateway ($(tr '\n' ' ' < "$LOGS/dhcp-$n.log"))"
    done
    state "dhcp: the router names loquat as DNS and default gateway (docs/first-network.md, last part, first way); its IPv6 RA off"; }

settings() {    # HOST JSON-VALUES: changed settings to the control node, as its Settings saves them (`control settings`)
    printf '{"changes": [{"host": "%s", "values": %s}]}' "$1" "$2" | k control settings $F > "$LOGS/settings-$1.log" 2>&1; local rc=$?
    tail -n 3 "$LOGS/settings-$1.log" | sed 's/^/    /'; return $rc; }

t_backups() {   # sapote's and loquat's backups to pomelo too; pomelo's offsite copy to dav over WebDAV; pomelo woken over the LAN
    local log=$LOGS/backups.log
    wake_on
    for n in sapote loquat; do k backups $F $n --to pomelo >> "$log" 2>&1 </dev/null; check $? "$n backs up to pomelo too (Back up to pomelo)"; done
    # (the provider's password and CA: test values of the stand-in, from RAM on the VM host into the settings, never printed)
    local pw ca; pw=$(vh "cat $R/dav.pw") ca=$(vh "cat $D/dav-ca.pem")
    settings pomelo "$(python3 -c 'import json, sys; print(json.dumps({"node.backup-server.offsite_url": "https://%s/kiwi" % sys.argv[1],
        "node.backup-server.offsite_user": "kiwi", "node.backup-server.offsite_password": sys.argv[2], "node.backup-server.offsite_ca": sys.argv[3],
        "network.wol": True}))' "${IP[dav]}" "$pw" "$ca")"; check $? "pomelo's offsite copy goes to dav, and it may be woken (Settings)"
    pw=""; k control pull $F >> "$log" 2>&1; k apply $F pomelo sapote loquat >> "$log" 2>&1 </dev/null; check $? "pomelo, sapote, loquat are applied"
    k backups $F sapote --now >> "$log" 2>&1 </dev/null; check $? "Back up now for sapote"
    k backups $F pomelo >> "$log" 2>&1 </dev/null; grep -v '^\s*$' "$log" | tail -n 12 | sed 's/^/    /'
    # Wake-on-LAN: pomelo off, then woken by a machine of its LAN; the stand-in starts the VM when the packet comes
    k power $F pomelo off --yes >> "$log" 2>&1 </dev/null; wait_for 300 is_off pomelo; check $? "pomelo is switched off (Power off)"
    k wake $F pomelo > "$LOGS/wake.log" 2>&1 </dev/null; check $? "kiwi-server wake pomelo"; sed 's/^/    /' "$LOGS/wake.log" | tail -n 4
    wait_for 60 vh "grep -q 'pomelo.*start ok' $D/wake.log"; check $? "the magic packet reached the home's bridge: $(vh "tail -n 1 $D/wake.log")"
    console pomelo; wait_for 600 answers ${IP[pomelo]}; check $? "pomelo runs again, its disk unlocked by its Tang servers"
    state "backups: sapote and loquat back up to pomelo too; pomelo's offsite copy to https://${IP[dav]}/kiwi (dav); pomelo off, woken by \`kiwi-server wake\` (the lab's stand-in started the VM on the magic packet): $(vh "tail -n 1 $D/wake.log")"; }

typer() {       # sim-type.py VM FILE on the VM host: FILE's first line typed on the VM's keyboard, then Enter (letters and digits only)
    vh "cat > $D/sim-type.py" <<'PY'
import subprocess, sys
text = open(sys.argv[2]).read().strip()
assert text.isalnum(), "letters and digits only"
for key in ["KEY_" + c.upper() for c in text] + ["KEY_ENTER"]:
    subprocess.run(["virsh", "-c", "qemu:///system", "send-key", sys.argv[1], key], check=True, capture_output=True)
PY
}

wake_on() {     # the stand-in for a network card's firmware: a magic packet for a VM's MAC on the home's bridge starts that VM
    vh "test -s $R/wake.pid && kill -0 \$(cat $R/wake.pid) 2>/dev/null" && return 0
    vh "cat > $D/sim-wake.py" <<'PY'
# sim-wake.py BRIDGE LOG MAC=DOMAIN...: a magic packet (6 x ff, then the MAC 16 times) seen on BRIDGE, in any frame, starts
# DOMAIN (shut off: virsh start; suspended to RAM: virsh dompmwakeup). The bridge is put into promiscuous mode for it.
import socket, struct, subprocess, sys, time
br, log, want = sys.argv[1], sys.argv[2], dict(a.lower().split("=") for a in sys.argv[3:])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind((br, 0))
s.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(br), 1, 0, b""))      # SOL_PACKET, PACKET_ADD_MEMBERSHIP, PROMISC
seen = {}
while True:
    f = s.recv(2048)
    for mac, dom in want.items():
        m = bytes.fromhex(mac.replace(":", ""))
        if b"\xff" * 6 + m * 16 in f and time.time() - seen.get(mac, 0) > 30:
            seen[mac] = time.time()
            st = subprocess.run(["virsh", "-c", "qemu:///system", "domstate", dom], capture_output=True, text=True).stdout.strip()
            act = "start" if st == "shut off" else "dompmwakeup" if st == "pmsuspended" else ""
            r = subprocess.run(["virsh", "-c", "qemu:///system", act, dom], capture_output=True, text=True) if act else None
            with open(log, "a") as o:
                o.write("%s magic packet for %s (%s, %s): %s\n" % (time.strftime("%H:%M:%S"), mac, dom, st, act + (" ok" if r and r.returncode == 0 else " -" if not r else " failed")))
PY
    vh "cd $D; nohup python3 sim-wake.py virbr-simhome $D/wake.log ${MAC[pomelo]}=$N-pomelo >/dev/null 2>&1 </dev/null & echo \$! > $R/wake.pid" >/dev/null 2>&1 </dev/null
    sleep 1; vh "kill -0 \$(cat $R/wake.pid)"; check $? "the Wake-on-LAN stand-in listens on the home's bridge"; }

# ---- stop, start, down -------------------------------------------------------------------------------------------------------------
t_stop() {      # shut down in order, at most five minutes each, then off; the definitions kept in the folder
    local n
    keyring_out
    for n in $ORDER_DOWN; do
        vh "$V dominfo $N-$n" >/dev/null 2>&1 || continue
        vh "$V dumpxml --inactive $N-$n > $D/$n.xml"
        [ "$(domstate $n)" = "shut off" ] && continue
        vh "$V shutdown $N-$n >/dev/null 2>&1"
        wait_for 300 is_off $n || { say "    $n did not shut down in five minutes: switched off"; vh "$V destroy $N-$n >/dev/null 2>&1"; }
    done
    vh "$V list --all | grep ' $N-'"; vh "! $V list --state-running --name | grep -q '^$N-'"; check $? "every VM of the lab is off"; }
is_off() { [ "$(domstate $1)" = "shut off" ]; }
t_start() {     # defined again from the folder if the container was made anew, then started: router, admin1, the servers
    local n x
    keys; vh "$V net-info $N-out >/dev/null 2>&1 || $V net-define $D/net-out.xml >/dev/null; $V net-info $N-home >/dev/null 2>&1 || $V net-define $D/net-home.xml >/dev/null
        $V net-start $N-out >/dev/null 2>&1; $V net-start $N-home >/dev/null 2>&1; for x in $D/*.xml; do case \$x in */net-*) continue ;; esac
        $V dominfo $N-\$(basename \$x .xml) >/dev/null 2>&1 || $V define \$x >/dev/null; done; true"
    start router admin1; wait_for 120 answers ${IP[admin1]}; keyring_in
    for n in ${*:-dav sudachi loquat sapote pavlova parfait pomelo}; do vh "$V dominfo $N-$n" >/dev/null 2>&1 && start $n; done
    check 0 "started: router admin1 ${*:-the servers}"
    k secrets open $F > "$LOGS/start.log" 2>&1 </dev/null; check $? "admin1's secret store opens from its keyring"
    [ -n "${*:-}" ] && return
    wake_on
    wait_for 300 answers ${IP[sudachi]}; sleep 200; answers ${IP[loquat]} && answers ${IP[sapote]} && answers ${IP[pomelo]} || reopen "$LOGS/start.log"
    # parfait, the second master, has no Tang server: Disk unlock says "Manual: Unlock disk or LUKS password"
    wait_for 120 answers ${IP[pavlova]}; check $? "pavlova opens through its tunnel to loquat and sapote"
    # (26 Dec: `unlock parfait` said "its boot system has no SSH (unlock.ssh): type the LUKS password at its console", finding 27)
    answers ${IP[parfait]} || { k unlock $F parfait >> "$LOGS/start.log" 2>&1 </dev/null || { typer
        a1 "cat /home/admin/sim/secrets/luks/parfait.key" | vh "umask 077; cat > $R/parfait.luks; python3 $D/sim-type.py $N-parfait $R/parfait.luks; rm -f $R/parfait.luks"; }
        wait_for 180 answers ${IP[parfait]}; check $? "parfait runs (its LUKS password typed at its console)"; }
    for n in $PCS; do vh "$V dominfo $N-$n" >/dev/null 2>&1 && start $n; done
    # user3 (Bluefin Classic) asks for its LUKS password at every start, also with rings=home (finding 28)
    if vh "$V dominfo $N-user3" >/dev/null 2>&1 && ! wait_for 240 eval "k desktop list $F | grep -qE '^user3 +on'"; then
        desk_luks user3; wait_for 300 eval "k desktop list $F | grep -qE '^user3 +on'"; check $? "user3 reports again (its LUKS password typed)"; fi
    state "start: the lab runs again ($(who_runs pavlova parfait loquat sapote pomelo sudachi))"; }
who_runs() {    # NAME...: "NAME runs" or "NAME waits" (no sshd on 22: its disk is not open), one line
    local n out=""; for n in "$@"; do if answers ${IP[$n]}; then out+="$n runs, "; else out+="$n waits, "; fi; done; echo "${out%, }"; }

reopen() {      # LOG: what a person does when the home waits at boot (the power cut drill's way): sw-loquat for a while from this
    # controller, else loquat's LUKS password at its console; then the control page starts the others' dedicated Tang servers
    local log=$1 n
    k ring $F sw-loquat window >> "$log" 2>&1 </dev/null; check $? "a person starts sw-loquat for a while from a controller (ring window)"
    if wait_for 120 answers ${IP[loquat]}; then say "    loquat opened with sw-loquat running"; else
        say "    loquat still waits with sw-loquat running: it needs sapote's Tang server house too, and sapote needs loquat's (finding 21)"
        k unlock $F loquat >> "$log" 2>&1 </dev/null; say "    unlock loquat from admin1: $(tail -n 2 "$log" | tr '\n' ' ' | cut -c1-400)"
        typer; a1 "cat /home/admin/sim/secrets/luks/loquat.key" | vh "umask 077; cat > $R/loquat.luks; python3 $D/sim-type.py $N-loquat $R/loquat.luks; rm -f $R/loquat.luks"
        wait_for 180 answers ${IP[loquat]}; check $? "loquat opens with its LUKS password typed at its console (secrets/luks/loquat.key)"; fi
    wait_for 300 eval "lab admin1 \"curl -sS -m 10 -o /dev/null --cacert /home/admin/sim/control/ca.pem https://control.internal/\""; check $? "the control page answers"
    say "    then: $(who_runs loquat sapote pomelo sudachi)"
    for n in sapote pomelo; do answers ${IP[$n]} && continue
        dk POST /api/jobs "{\"action\": \"ring-window\", \"module\": \"sw-$n\"}" >> "$log" 2>&1; check $? "the control page starts sw-$n for a while"; done
    for n in sapote pomelo; do wait_for 300 answers ${IP[$n]}; check $? "$n opens by itself within the window"; done
}

t_powercut() {  # a power cut at home: every VM there loses power at once (the rented masters stay on), the power comes back and all
    # start together. sudachi has no disk encryption and starts by itself, its dedicated Tang servers stopped; who waits; then a
    # person: the controller's way first (ring window, then `unlock`), the LUKS password at the console where the product says so,
    # then the control page's "Start for a while" (job ring-window) for the others. Run 26 Dec 01:04: see STATE.md, findings 21-24
    local home="router loquat sapote pomelo sudachi admin1 admin2 admin3 admin4 user1 user2" servers="loquat sapote pomelo sudachi" n log=$LOGS/powercut.log
    vh "$V dominfo $N-user3" >/dev/null 2>&1 && home+=" user3"
    keyring_out; : > "$log"
    for n in $home; do vh "$V destroy $N-$n >/dev/null 2>&1"; done
    vh "! $V list --state-running --name | grep -qE '^$N-($(echo $home | tr ' ' '|'))\$'"; check $? "the power is gone at home: $home off"
    sleep 10
    for n in $home; do vh "$V start $N-$n >/dev/null"; done; check $? "the power is back: they all start at once"
    wait_for 120 answers ${IP[admin1]}; keyring_in
    k secrets open $F >> "$log" 2>&1 </dev/null; check $? "admin1's secret store opens again from its keyring"
    wait_for 300 answers ${IP[sudachi]}; check $? "sudachi starts by itself (no disk encryption)"
    sleep 20; on sudachi "kiwi-stack status 2>&1 | grep -i switched" > "$LOGS/powercut-tang.log" 2>&1
    grep -q 'switched off: kn-tang-sw-loquat, kn-tang-sw-sapote, kn-tang-sw-pomelo' "$LOGS/powercut-tang.log"; check $? "its dedicated Tang servers stay stopped: $(cat "$LOGS/powercut-tang.log")"
    sleep 220
    say "    after 4 minutes: $(who_runs $servers)"
    k unlock $F > "$LOGS/powercut-unlock.log" 2>&1; sed 's/^/    /' "$LOGS/powercut-unlock.log"
    say "    the control page from admin1: $(lab admin1 "curl -sS -m 20 -o /dev/null -w '%{http_code}' --cacert /home/admin/sim/control/ca.pem https://control.internal/" 2>&1)"
    reopen "$log"
    sleep 330; on sudachi "kiwi-stack status 2>&1 | grep -i switched" > "$LOGS/powercut-tang2.log" 2>&1
    grep -q 'switched off: kn-tang-sw-loquat, kn-tang-sw-sapote, kn-tang-sw-pomelo' "$LOGS/powercut-tang2.log"; check $? "the windows closed by themselves"
    k desktop list $F | sed 's/^/    /'
    state "powercut: home off and on; sudachi up by itself with its dedicated Tang servers stopped; then: $(who_runs $servers)"; }

t_down() {
    say "removes on $VMHOST: $(vh "$V list --all --name | grep '^$N-' | tr '\n' ' '") the networks $N-out $N-home, $D, $R"
    vh "for d in \$($V list --all --name | grep '^$N-'); do $V destroy \$d; $V undefine \$d --nvram || $V undefine \$d; done
        $V net-destroy $N-out; $V net-undefine $N-out; $V net-destroy $N-home; $V net-undefine $N-home; $V pool-destroy $N; $V pool-undefine $N
        test -s $R/wake.pid && kill \$(cat $R/wake.pid); rm -rf $D $R" >/dev/null 2>&1
    rm -rf "$K"
    if vh "$V list --all --name | grep -q '^$N-' || $V net-info $N-out >/dev/null 2>&1 || $V net-info $N-home >/dev/null 2>&1 || test -e $D || test -e $R"
    then say "FAIL something of the lab is left"; else say "PASS the lab is gone"; fi; }
t_status() {
    vh "$V list --all | grep ' $N-'; $V net-list --all | grep ' $N-'; du -sh $D 2>/dev/null"; "$HOME/kiwi-dev/tools/lemroom.sh" 0 0; }

case ${1:-} in
on) shift; on "$@"; exit $? ;;
kiwi) shift; k "$@"; exit $? ;;
lab|stop|start|down|status) t=$1; shift; t_$t "$@" ;;
*) declare -F "t_${1:-}" >/dev/null || { sed -n '9,19p' "$0"; exit 2; }; t=$1; shift; t_$t "$@" ;;
esac
[ $fails = 0 ]; exit
}
