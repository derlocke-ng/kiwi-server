#!/usr/bin/env bash
# A Debian 13 machine from Kiwi's own install media, with a data disk from Use for data, restarted (backlog 507): its data disk
# opens at boot by its line in /etc/crypttab, before the apps start; without systemd-cryptsetup it opens all the same, later, by
# kiwi-data-disks.service; and Remove and erase sees it as the data disk however it was opened.
#
#   tests/drills/debian-data-disk-vm.sh all          everything from nothing, then removed (about 15 minutes)
#   tests/drills/debian-data-disk-vm.sh up|install|first|data|boot|nopkg|states|down     one step
#   tests/drills/debian-data-disk-vm.sh on COMMAND   a command as root on the machine
#
# One VM of 2 GB on VMHOST (default sh3) on a NAT network of its own (10.85.7.0/24), files in /mnt/nvme_2tb/share/virt/$N
# (N, default debdisk). 10 GB of memory have to be available there and its load under 16 before each start. The controller
# is the VM host itself; the network's file and keys are in RAM there (/dev/shm/$N): a test. TOOLS (default
# ~/kiwi-dev/delnet/tools): `age`, `age-keygen` and `py` with PyYAML and Jinja2, as tests/drills/delete-network-lab.sh.
#
# What a person does: a network of one machine at home (init, the defaults: system disk encrypted, Boot SSH for its LUKS
# password, no Tang server), its install media (build), installed; an empty second disk plugged in; Use for data, apply.
# The LUKS password is typed at its serial console at each start, as at a screen.
set -u
{
top=${CODE:-$(cd "$(dirname "$0")/../.." && pwd)}
VMHOST=${VMHOST:-sh3} N=${N:-debdisk} TOOLS=${TOOLS:-$HOME/kiwi-dev/delnet/tools}
VMN=$N-deb NET=$N-net BRIDGE=virbr-$N
D=/mnt/nvme_2tb/share/virt/$N R=/dev/shm/$N
V="virsh -c qemu:///system"
IP=10.85.7.21 MAC=52:54:00:85:07:21 HOST=rowan AT=/mnt/data DATA=/dev/disk/by-id/virtio-KIWIDATA
LOGS=${LOGS:-$HOME/kiwi-dev/$N/logs}; mkdir -p "$LOGS"
fails=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; else say "FAIL $2"; fails=$((fails + 1)); fi; }
is() { if [ "$1" = "$2" ]; then say "PASS $3"; else say "FAIL $3: $2, not $1"; fails=$((fails + 1)); fi; }
vh() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
wait_for() { local end=$((SECONDS + $1)); shift; while ! "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || return 1; sleep 3; done; }
SSH="ssh -o BatchMode=yes -o ConnectTimeout=8 -o IdentitiesOnly=yes -o IdentityAgent=none -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=3"
on() { vh "$SSH -i $R/admin -o UserKnownHostsFile=$R/known -o StrictHostKeyChecking=accept-new core@$IP $(printf %q "sudo bash -c $(printf %q "$*")")"; }
ENV="env -u SSH_AUTH_SOCK HOME=$D/ctl/home XDG_RUNTIME_DIR=$R XDG_CONFIG_HOME=$D/ctl/home/.config PYTHONPATH=$D/ctl/py PATH=$D/ctl/bin:/usr/sbin:/usr/bin:/sbin:/bin"
k() { vh "cd $R && $ENV $D/ctl/kiwi/bin/kiwi-server $(printf '%q ' "$@")"; }     # kiwi-server on the controller
F=net/fleet.yaml

room() { vh "awk '/^MemAvailable/{exit !(\$2/1024/1024 >= 10)}' /proc/meminfo && awk '{exit !(\$1 < 16)}' /proc/loadavg" || { say "FAIL no room on $VMHOST"; exit 1; }; }
is_off() { [ "$(vh "$V domstate $VMN" | head -1)" = "shut off" ]; }
console() {     # its serial console from now on: what it says into vm.console, what is written to vm.type into it
    vh "cd $D; [ ! -s console.pid ] || kill \$(cat console.pid) 2>/dev/null; rm -f vm.type; mkfifo -m 600 vm.type; nohup python3 -c 'import os, select, socket, sys, time
s = socket.socket(socket.AF_UNIX)
for _ in range(100):
    try: s.connect(\"$D/vm.serial\"); break
    except OSError: time.sleep(0.1)
t, f = os.open(\"$D/vm.type\", os.O_RDWR), open(\"$D/vm.console\", \"ab\", buffering=0)
while True:
    for x in select.select([s, t], [], [])[0]:
        d = os.read(x if x is t else s.fileno(), 4096)
        if not d: sys.exit()
        s.send(d) if x is t else f.write(d)' >/dev/null 2>&1 </dev/null & echo \$! > console.pid"; }
asks() { vh "tail -c 3000 $D/vm.console | grep -aq 'unlock disk'"; }
type_pw() { vh "{ tr -d '\n' < $1; printf '\r'; } | timeout 10 sh -c 'cat > $D/vm.type'"; }
runs() { on 'findmnt -no SOURCE /' 2>/dev/null | grep -q /dev/mapper; }
unlock() {      # its LUKS password typed at its console: the one on record, before the first apply the one-time one
    local pw=$R/net/secrets/luks/$HOST.key; vh "test -s $pw" || pw=$R/net/secrets/luks/$HOST.once
    wait_for 240 asks || return 1
    sleep 5; type_pw $pw; wait_for 240 runs || { type_pw $pw; wait_for 200 runs; }; }

up() {
    room
    vh "set -e; umask 077; mkdir -p $D/ctl/bin $D/ctl/home/.config $R; chmod 755 $D; cd $D
        echo 'the drill debian-data-disk-vm.sh: this folder; network $NET; VM $VMN; RAM folder $R' > MADE.txt
        printf '%s\n' \"<network><name>$NET</name><forward mode='nat'/><bridge name='$BRIDGE' stp='on' delay='0'/>\" \
            \"<ip address='10.85.7.1' netmask='255.255.255.0'><dhcp><range start='10.85.7.100' end='10.85.7.120'/><host mac='$MAC' ip='$IP'/></dhcp></ip></network>\" > net.xml
        $V net-define net.xml >/dev/null; $V net-start $NET >/dev/null"; check $? "a NAT network of its own"
    (cd "$TOOLS" && tar c age age-keygen py) | vh "cd $D/ctl && tar x && mv age age-keygen bin/"
    (cd "$top" && tar c --exclude=__pycache__ bin lib modules roles data kiwi.manifest VENDORED packaging examples 2>/dev/null) | vh "mkdir -p $D/ctl/kiwi && tar x -C $D/ctl/kiwi"
    vh "cat > $R/answers.json" <<JSON
{"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "none",
 "lan_subnet": "10.85.7.0/24", "lan_gateway": "10.85.7.1", "accounts": false,
 "nodes": [{"name": "$HOST", "preset": "minimal", "address": "$IP", "target": "debian"}]}
JSON
    k init $F --answers answers.json --no-store > "$LOGS/init.log" 2>&1 </dev/null; check $? "a network of one Debian machine at home (init)"
    # (its kernel speaks on the serial console too, where the drill types; no updates while it runs)
    vh "cd $R && $ENV python3 - $F $HOST" <<'PY'
import sys, yaml
p, name = sys.argv[1:]; d = yaml.safe_load(open(p)); h = d["hosts"][name]
h["install"] = {"on_done": "poweroff"}; h["updates"] = {"enabled": False}
h.setdefault("debian", {})["kernel_arguments"] = ["console=tty0", "console=ttyS0,115200n8"]
open(p, "w").write(yaml.safe_dump(d, sort_keys=False))
PY
    vh "umask 077; cp $R/net/secrets/admin_ed25519 $R/admin; : > $R/known"
    k validate $F >/dev/null; check $? "its file validates"; }

install() {
    k build $F $HOST --output-dir $D/media > "$LOGS/build.log" 2>&1 </dev/null; check $? "its install media (build)"
    vh "set -e; cd $D; mv \"\$(find media -name '*.iso' | head -1)\" media.iso; rm -rf media; qemu-img create -q -f qcow2 system.qcow2 12G; qemu-img create -q -f qcow2 data.qcow2 2G" || exit 1
    room
    vh "cd $D; echo 'the VM $VMN' >> MADE.txt; : > vm.console
        virt-install --connect qemu:///system --name $VMN --memory 2048 --vcpus 2 --cpu host-passthrough --osinfo linux2022 --graphics none --noautoconsole \
            --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no \
            --network network=$NET,model=virtio,mac=$MAC --serial unix,path=$D/vm.serial,mode=bind \
            --disk path=$D/system.qcow2,bus=virtio,serial=SYSTEM,boot.order=2 --disk path=$D/media.iso,device=cdrom,bus=sata,boot.order=1 --import >/dev/null" || { say "FAIL the VM"; exit 1; }
    console
    wait_for 3000 is_off; check $? "installed from its media, then switched off"
    # (an empty second disk, plugged in after the install as a person adds one; the media are out)
    vh "$V detach-disk $VMN sda --config >/dev/null 2>&1; $V attach-disk $VMN $D/data.qcow2 vdb --targetbus virtio --serial KIWIDATA --driver qemu --subdriver qcow2 --config >/dev/null"
    check $? "an empty second disk plugged in"; }

first() {
    room; vh ": > $D/vm.console; $V start $VMN >/dev/null"; console
    unlock; check $? "it starts from its encrypted disk, its one-time LUKS password typed at the console"
    wait_for 900 on 'test -e /var/lib/kiwi-server/role.done'; check $? "its role ran at its first start"
    is "ii" "$(on "dpkg-query -W -f '\${db:Status-Abbrev}' systemd-cryptsetup" | cut -c1-2)" "the Debian installer brought systemd-cryptsetup"; }

data() {
    k disks $F $HOST /dev/disk/by-id/virtio-KIWIDATA --use --format ext4 --yes > "$LOGS/use.log" 2>&1 </dev/null; check $? "Use for data on the empty disk"
    k apply $F $HOST > "$LOGS/apply.log" 2>&1 </dev/null; check $? "the apply"
    on "grep -q '^kiwi-data-mnt-data UUID=.* /etc/kiwi-server/disks/kiwi-data-mnt-data.key luks,nofail$' /etc/crypttab"; check $? "its line in /etc/crypttab: opened by its key file"
    is "file" "$(on "awk '\$3 == \"$AT\" {print \$4}' /etc/kiwi-server/disks/table")" "the role's table says so"
    on "findmnt -n $AT >/dev/null && echo hello > $AT/drill"; check $? "it is mounted at $AT, and a file is written there"; }

after_start() {     # WHO: a restart; the data disk is mounted before the stack, opened by WHO
    local who=$1 unit
    vh ": > $D/vm.console"; on 'systemctl reboot' >/dev/null 2>&1; sleep 15        # (its console from now: no prompt of the start before)
    unlock; check $? "it starts again, its LUKS password typed"
    wait_for 120 on "findmnt -n $AT"; check $? "$AT is mounted, nobody asked"
    is hello "$(on "cat $AT/drill")" "with the file on it"
    unit="systemd-cryptsetup@\$(systemd-escape kiwi-data-mnt-data).service"
    if [ "$who" = crypttab ]; then is active "$(on "systemctl is-active $unit")" "opened by its line in /etc/crypttab (systemd-cryptsetup)"
    else is "inactive ok file " "$(on "systemctl is-active $unit; awk '\$1 == \"$AT\" {print \$2, \$3}' /run/kiwi-server/data-disks" | tr '\n' ' ')" "opened by kiwi-data-disks.service"; fi
    on "m=\$(systemctl show -p ActiveEnterTimestampMonotonic --value mnt-data.mount)
        s=\$(systemctl show -p InactiveExitTimestampMonotonic --value kiwi-stack.service); [ \"\$m\" -gt 0 ] && [ \"\$m\" -le \"\$s\" ]"
    check $? "mounted before the stack started"
    on "journalctl -b --no-pager -o short-monotonic | grep -v 'sudo\[' | grep -iE 'kiwi-data|mnt-data|Timed out'" > "$LOGS/boot-$who.$(date +%H%M%S)" 2>&1; }

boot() { after_start crypttab; after_start crypttab; }

nopkg() {       # what a Debian without systemd-cryptsetup does (the Delete network lab's machine had none until 25 Dec 2026)
    on 'DEBIAN_FRONTEND=noninteractive apt-get remove -y -q systemd-cryptsetup >/dev/null 2>&1; ! test -e /usr/lib/systemd/system-generators/systemd-cryptsetup-generator'
    check $? "systemd-cryptsetup is gone"
    after_start opener
    on 'DEBIAN_FRONTEND=noninteractive apt-get install -y -q systemd-cryptsetup >/dev/null 2>&1 && systemctl daemon-reload'; check $? "systemd-cryptsetup is back"; }

states() {      # Remove and erase's look (wipe.LOOK, which changes nothing) in each state of the data disk: how it was opened says nothing
    PYTHONPATH=$top/lib python3 -c 'from kiwiserver import wipe; print(wipe.LOOK)' | on 'cat > /root/look.sh'
    on 'cp -p /etc/crypttab /root/crypttab.kept; cp -p /etc/kiwi-server/disks/table /root/table.kept'
    local kf=/etc/kiwi-server/disks/kiwi-data-mnt-data.key id
    id=$(on "awk '\$3 == \"$AT\" {print \$2}' /etc/kiwi-server/disks/table")
    # (systemd's units stopped first: a volume closed behind their back leaves them active, and the next start waits for nothing)
    closed='systemctl stop mnt-data.mount "systemd-cryptsetup@$(systemd-escape kiwi-data-mnt-data).service" 2>/dev/null; umount /mnt/data /media/x 2>/dev/null
        for n in kiwi-data-mnt-data handmade; do cryptsetup close $n 2>/dev/null; done; true'
    back='cp -p /root/crypttab.kept /etc/crypttab; cp -p /root/table.kept /etc/kiwi-server/disks/table'
    marks='sed -i "/^kiwi-data-mnt-data /d" /etc/crypttab'; table=': > /etc/kiwi-server/disks/table'
    own="cryptsetup open --key-file $kf /dev/vdb handmade 2>/dev/null"
    seen() {    # WANT WHAT STATE...: what the look says of the data disk in that state
        local want=$1 what=$2; shift 2
        is "$want" "$(on "$closed; $*; { head -n 1 /var/lib/kiwi-server/whose; printf '$AT\t$DATA\t\n'; } | sh /root/look.sh 2>/dev/null | grep -E '^(data|other|missing|twice) ' | sed 's| [0-9]* $AT\$| $AT|' | tr '\n' ';'; $back")" "$what"; }
    local data="data /dev/vdb $id $AT;"
    seen "$data" "opened by systemd at boot: the data disk" "systemctl start mnt-data.mount"
    seen "$data" "closed: the data disk" true
    seen "$data" "opened by hand as crypttab says (cryptdisks_start): the data disk" "cryptdisks_start kiwi-data-mnt-data >/dev/null 2>&1; mount $AT"
    seen "$data" "opened under another name, mounted at its place: the data disk" "$own; mount /dev/mapper/handmade $AT"
    seen "$data" "opened under another name, mounted elsewhere: the data disk" "mkdir -p /media/x; $own; mount /dev/mapper/handmade /media/x"
    seen "$data" "its crypttab line gone (an apply on the way back): the data disk, by the role's table" "$marks"
    seen "$data" "the role's table gone: the data disk, by its crypttab line" "$table"
    seen "other /dev/vdb $id 2G $AT;" "neither: a LUKS disk Kiwi does not know, mounted there, stays" "$marks; $table; $own; mount /dev/mapper/handmade $AT"
    seen "missing $AT;other /dev/vdb $id 2G -;" "neither, closed: it stays, and the place is said as missing" "$marks; $table"
    on "$closed; $back; systemctl start mnt-data.mount; findmnt -n $AT >/dev/null && cmp -s /etc/crypttab /root/crypttab.kept && rm -f /root/look.sh /root/*.kept"
    check $? "the machine is as before"; }

down() {
    say "to be removed on $VMHOST: the VM $VMN, the network $NET, $D, $R"
    vh "$V destroy $VMN >/dev/null 2>&1; $V undefine $VMN --nvram >/dev/null 2>&1; $V net-destroy $NET >/dev/null 2>&1; $V net-undefine $NET >/dev/null 2>&1
        [ ! -s $D/console.pid ] || kill \$(cat $D/console.pid) 2>/dev/null; rm -rf $D $R"
    if vh "$V list --all --name | grep -qx $VMN || $V net-info $NET >/dev/null 2>&1 || test -e $D || test -e $R"; then say "FAIL something of the lab is left"; else say "PASS the lab is gone"; fi; }

case ${1:-} in
    all) down; up; install; first; data; boot; nopkg; states; down ;;
    up|install|first|data|boot|nopkg|states|down) "$1" ;;
    on) shift; on "$*" ;;
    *) sed -n '2,15p' "$0"; exit 2 ;;
esac
say "$([ $fails = 0 ] && echo "all passed" || echo "$fails failed")"
[ $fails = 0 ]
}
