#!/usr/bin/env bash
# The VPN on a Fedora CoreOS machine installed just now. CoreOS has no systemd-networkd, and up to kiwi-modules 0.230.0
# the mesh app needed it: the machine had no tunnel to any master (found on the first uCore machine, 24 Dec 2026).
#
# A throwaway network of a master and a node, the node's media, a VM on VMHOST (an ssh name; empty: here), its role by apply.
# The master is not installed: a WireGuard peer with its key stands in for it, in a network namespace of the VM, at the
# master's public address. After the install: the mesh app runs without networkd, its tunnel has a handshake with that peer
# and carries packets both ways; the same after a restart of the machine; nothing of it has failed.
#
#   VMHOST=sh3 tests/drills/mesh-coreos-vm.sh [WORKDIR]
#
# Touches no fleet but its own (WORKDIR/fleet, keys as plain files: a test) and no machine but its VM
# (VMHOST:/mnt/nvme_2tb/share/virt/kiwi-mesh-coreos, or WORKDIR/vm here). About 3 minutes. One PASS or FAIL line per check.
set -u
{
here=$(cd "$(dirname "$0")/../.." && pwd)
w=${1:-$HOME/kiwi-vm/mesh-coreos}
VMHOST=${VMHOST:-}
VD=${VD:-$([ -n "$VMHOST" ] && echo "/mnt/nvme_2tb/share/virt/kiwi-mesh-coreos" || echo "$w/vm")}
PSSH=${PSSH:-18347}
mkdir -p "$w"; cd "$w" || exit 2
ks=("$here/bin/kiwi-server")
admin=core; KEY=$w/fleet/secrets/admin_ed25519; MASTER=203.0.113.40
# shellcheck source=tests/drills/lib-desktop-vm.sh
. "$here/tests/drills/lib-desktop-vm.sh"
trap 'vm_stop' EXIT
vh_prepare || { say "FAIL no UEFI firmware on ${VMHOST:-this computer}"; exit 1; }
ask() {     # COMMAND: its output; asked again for two minutes while the machine gives no answer
    local out rc n=24
    while [ "$n" -gt 0 ]; do
        out=$(vssh "$1" 2>/dev/null); rc=$?
        [ "$rc" != 255 ] && { printf '%s' "$out"; return 0; }
        sleep 5; n=$((n - 1))
    done
    return 1
}
wait_for() {    # SECONDS COMMAND: until it succeeds on the VM
    local n=$1; while [ "$n" -gt 0 ]; do vssh "$2" >/dev/null 2>&1 && return 0; sleep 5; n=$((n - 5)); done; return 1
}
off_within() { local n=$1; while [ "$n" -gt 0 ] && vm_running; do sleep 5; n=$((n - 5)); done; ! vm_running; }

# ---- a network of two, the node's media ------------------------------------------------------
rm -rf fleet; mkdir -p fleet
cat > answers.json <<JSON
{"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "vps", "master_name": "sorbet",
 "master_address": "$MASTER", "exit": "direct", "lan_subnet": "10.0.2.0/24", "lan_gateway": "10.0.2.2",
 "nodes": [{"name": "kumquat", "preset": "minimal", "address": "10.0.2.15", "target": "coreos"}]}
JSON
"${ks[@]}" init fleet/fleet.yaml --answers answers.json --no-store >init.log 2>&1; check $? "a network of a master and a node made (init)"
python3 - fleet/fleet.yaml <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
h = d["hosts"]["kumquat"]
h["encryption"] = False                     # the VPN is what is tried here: a test machine with a plain disk, accepted
h["quiet"] = ["disk-plain"]
h.pop("unlock", None)
h.setdefault("network", {})["dns"] = ["10.0.2.3"]
h.setdefault("coreos", {})["console"] = "ttyS0,115200n8"
open(sys.argv[1], "w").write(yaml.safe_dump(d, sort_keys=False))
PY
"${ks[@]}" device add fleet/fleet.yaml kumquat >add.log 2>&1; check $? "the node has its place on the VPN"
"${ks[@]}" build fleet/fleet.yaml kumquat >build.log 2>&1; check $? "the node's media"
iso=$(find fleet -name "kumquat*.iso" | head -1)
[ -s "${iso:-}" ] || { say "FAIL no media ($(grep -v '^::' build.log | tail -3))"; exit 1; }
vh_put "$iso" media.iso; check $? "it is on ${VMHOST:-this computer}"

# ---- installed, started ------------------------------------------------------------------------
vh "rm -f disk.qcow2 vars.fd; qemu-img create -q -f qcow2 disk.qcow2 30G; cp '${OVMF_PAIR##*:}' vars.fd"
t0=$(date +%s)
vm_start install.log -drive if=none,id=cd,format=raw,readonly=on,file=media.iso -device ide-cd,drive=cd,bootindex=0
off_within 1500; check $? "installed from the media ($(( $(date +%s) - t0 )) s)"
vm_start first.log
up_within 900; check $? "it starts from its disk and answers"
say "    $(ask '. /etc/os-release; echo "$PRETTY_NAME, $(uname -r)"')"
! ask 'systemctl cat systemd-networkd.service >/dev/null 2>&1 && echo there' | grep -q there; check $? "it has no systemd-networkd"
KIWI_SSH_JUMP=$VMHOST timeout 1500 "${ks[@]}" apply fleet/fleet.yaml kumquat --ssh "ssh://$admin@127.0.0.1:$PSSH" --new-host-key --yes >apply.log 2>&1; check $? "its role applied"
wait_for 300 'systemctl is-active -q kn-mesh'; check $? "the mesh app runs"

# ---- the master's stand-in -----------------------------------------------------------------------
sed -n 's/^PrivateKey = //p' fleet/secrets/wg-easy/sorbet.conf | head -n 1 | vssh 'sudo sh -c "umask 077; cat > /run/standin.key"'
vssh 'sudo sh -c "umask 077; cat > /run/standin.sh"' <<SH
set -e
ip netns del standin 2>/dev/null || true
i=\$(ip -br link | sed -n 's/^\(kiwi-mesh[^ @]*\).*/\1/p' | head -n 1)
a=\$(ip -4 -o addr show dev "\$i" | awk '{sub(/\/.*/, "", \$4); print \$4; exit}')
ip netns add standin
ip link add si0 type veth peer name si1 netns standin
ip addr add 203.0.113.1/24 dev si0; ip link set si0 up
ip -n standin addr add $MASTER/24 dev si1; ip -n standin link set si1 up; ip -n standin link set lo up
ip -n standin link add wg0 type wireguard
ip netns exec standin wg set wg0 listen-port 51820 private-key /run/standin.key peer "\$(wg show "\$i" public-key)" allowed-ips "\$a/32"
m=\$(wg show "\$i" preshared-keys | awk '{print \$2; exit}'); [ "\$m" = "(none)" ] || { umask 077; echo "\$m" > /run/standin.psk; ip netns exec standin wg set wg0 peer "\$(wg show "\$i" public-key)" preshared-key /run/standin.psk; rm -f /run/standin.psk; }
s=\$(sed -n 's/^ *server_ip: *//p' /run/standin.ip); ip -n standin addr add "\$s/32" dev wg0; ip -n standin link set wg0 up; ip -n standin route add "\$a/32" dev wg0
echo "\$i \$a \$s"
SH
python3 -c 'import sys, yaml; print("server_ip:", yaml.safe_load(open(sys.argv[1]))["defaults"]["master"]["vpn-server"]["server_ip"])' fleet/fleet.yaml | vssh 'sudo tee /run/standin.ip >/dev/null'
proves() {  # WHEN: a handshake, and packets both ways
    local o; o=$(ask 'sudo bash /run/standin.sh 2>&1 | tail -n 1'); say "    $o"
    set -- "$1" $o
    [ $# = 4 ] || { check 1 "$1: the stand-in is up"; return; }
    wait_for 60 "ping -c 1 -W 2 -I $2 $4"; check $? "$1: the node reaches the master through its tunnel"
    ask "sudo ip netns exec standin ping -c 2 -W 2 -q $3 >/dev/null && echo yes" | grep -q yes; check $? "$1: the master reaches the node"
    [ "$(ask "sudo wg show $2 latest-handshakes | awk '{print (\$2 > 0)}' | head -n 1")" = 1 ]; check $? "$1: the tunnel has a handshake"
    [ -z "$(ask 'systemctl --failed --no-legend --plain | cut -d" " -f1' | tee failed.txt)" ]; check $? "$1: no unit failed ($(tr '\n' ' ' < failed.txt))"
}
proves "installed"

# ---- the machine restarted -----------------------------------------------------------------------
b=$(ask 'cat /proc/sys/kernel/random/boot_id'); ask 'sudo cp /run/standin.* /var/tmp/' >/dev/null; vssh 'sudo systemctl reboot' >/dev/null 2>&1
n=60; until c=$(vssh 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [ -n "$c" ] && [ "$c" != "$b" ]; do sleep 5; n=$((n - 1)); [ "$n" -gt 0 ] || break; done
[ "$n" -gt 0 ]; check $? "restarted"
wait_for 300 'systemctl is-active -q kn-mesh'; check $? "the mesh app runs again by itself"
ask 'sudo sh -c "mv /var/tmp/standin.* /run/"' >/dev/null
proves "restarted"
vm_stop
say "$([ "$fails" = 0 ] && echo "all passed" || echo "$fails failed")"
exit "$fails"
}
