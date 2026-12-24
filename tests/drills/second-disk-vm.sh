#!/usr/bin/env bash
# A second disk with another Linux system in the machine: the CoreOS install media refuse, name the disk and leave both
# disks alone (iso.py, OTHER_DISKS_SCRIPT). At its first boot CoreOS takes partitions by their name, so it could erase it.
#
# A throwaway network of one, its media built from this tree with the disk named, a VM on VMHOST (an ssh name; empty: here):
#   1. with the second disk (a partition named and labelled root): it says which disk it is and installs nothing;
#      the second disk is as it was, byte for byte, and the first one still empty
#   2. without it: the same media install, and the machine starts from its disk
#
#   VMHOST=sh3 tests/drills/second-disk-vm.sh [uefi|bios] [WORKDIR]
#
# Touches no fleet but its own (WORKDIR/fleet, keys as plain files: a test) and no machine but its VM
# (VMHOST:/mnt/nvme_2tb/share/virt/kiwi-second-disk-FW, or WORKDIR/vm here). About 10 minutes. One PASS or FAIL line per check.
set -u
{
here=$(cd "$(dirname "$0")/../.." && pwd)
target=coreos; fw=${1:-uefi}
w=${2:-$HOME/kiwi-vm/second-disk-$fw}
VMHOST=${VMHOST:-}
VD=${VD:-$([ -n "$VMHOST" ] && echo "/mnt/nvme_2tb/share/virt/kiwi-second-disk-$fw" || echo "$w/vm")}
PSSH=${PSSH:-18343}
mkdir -p "$w"; cd "$w" || exit 2
ks=("$here/bin/kiwi-server")
admin=core; KEY=$w/fleet/secrets/admin_ed25519
# shellcheck source=tests/drills/lib-desktop-vm.sh
. "$here/tests/drills/lib-desktop-vm.sh"
trap 'vm_stop' EXIT
vh_prepare || { say "FAIL no UEFI firmware on ${VMHOST:-this computer}"; exit 1; }
start() {   # LOG media|disk [other]: with the media first, and with the second disk
    local log=$1 cd="" other="" firm
    [ "${3:-}" = other ] && other="-drive if=none,id=other,format=raw,file=other.raw -device virtio-blk-pci,drive=other"
    [ "$2" = media ] && cd="-drive if=none,id=cd,format=raw,readonly=on,file=media.iso -device ide-cd,drive=cd,bootindex=0"
    if [ "$fw" = uefi ]; then
        firm="-drive if=pflash,format=raw,readonly=on,file=${OVMF_PAIR%%:*} -drive if=pflash,format=raw,file=vars.fd"
    else
        firm=""
    fi
    vm_stop
    vh "rm -f '$log' serial.sock; qemu-system-x86_64 -enable-kvm -machine q35 -cpu host -smp 2 -m 4096 $firm $cd \
        -drive if=none,id=disk,format=qcow2,file=disk.qcow2 -device virtio-blk-pci,drive=disk,bootindex=1 \
        $other \
        -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$PSSH-:22 \
        -display none -chardev socket,id=s0,path=serial.sock,server=on,wait=off,logfile='$log' -serial chardev:s0 \
        -monitor unix:monitor.sock,server=on,wait=off -daemonize -pidfile qemu.pid"
}
# A uCore machine restarts twice by itself in its first minutes (its image is changed over): a
# question asked in such a moment gets no answer. Asked again until one comes.
ask() {     # COMMAND: its output; fails only when no answer came within two minutes
    local out rc n=24
    while [ "$n" -gt 0 ]; do
        out=$(vssh "$1" 2>/dev/null); rc=$?
        [ "$rc" != 255 ] && { printf '%s' "$out"; return 0; }
        sleep 5; n=$((n - 1))
    done
    return 1
}
settled() { # the first start's own restarts are over: up for two minutes in one piece
    local n=120 up
    while [ "$n" -gt 0 ]; do
        up=$(vssh 'cut -d. -f1 /proc/uptime' 2>/dev/null)
        [ "${up:-0}" -ge 120 ] && return 0
        sleep 10; n=$((n - 1))
    done
    return 1
}
off_within() { local n=$1; while [ "$n" -gt 0 ] && vm_running; do sleep 10; n=$((n - 10)); done; ! vm_running; }
build() {   # the media, from the fleet as it is: a new id each time
    "${ks[@]}" build fleet/fleet.yaml kumquat >build.log 2>&1 || return 1
    iso=$(find fleet -name "kumquat*.iso" | head -1)
    [ -s "$iso" ] && vh_put "$iso" media.iso
}

# ---- a network of one, its media ------------------------------------------------------------
rm -rf fleet; mkdir -p fleet
cat > answers.json <<EOF
{"domain": "home", "timezone": "UTC", "keyboard": "us", "locale": "en_US.UTF-8", "master_where": "none",
 "lan_subnet": "10.0.2.0/24", "lan_gateway": "10.0.2.2",
 "nodes": [{"name": "kumquat", "preset": "minimal", "address": "10.0.2.15", "target": "$target"}]}
EOF
"${ks[@]}" init fleet/fleet.yaml --answers answers.json --no-store >init.log 2>&1; check $? "a network of one made (init)"
python3 - fleet/fleet.yaml "$target" <<'EOF'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
h = d["hosts"]["kumquat"]
h["install"] = {"on_done": "poweroff"}
h["encryption"] = False                     # the refusal is what is tried here: no key, no TPM
h["disk"] = "/dev/vda"                      # named: with auto two disks stop the install anyway
h.setdefault("network", {})["dns"] = ["10.0.2.3"]      # QEMU's own network answers names there, not at its gateway
if sys.argv[2] == "coreos":
    h.setdefault("coreos", {})["console"] = "ttyS0,115200n8"
open(sys.argv[1], "w").write(yaml.safe_dump(d, sort_keys=False))
EOF
admin=$(python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["defaults"]["admin"]["user"])' fleet/fleet.yaml)
build; check $? "its install media built and on ${VMHOST:-this computer}"
[ -s "${iso:-}" ] || { say "FAIL no media ($(tail -3 build.log))"; exit 1; }

# ---- 1. with another system's disk in it -------------------------------------------------------
vh "rm -f disk.qcow2 vars.fd other.raw; qemu-img create -q -f qcow2 disk.qcow2 20G; [ '$fw' != uefi ] || cp '${OVMF_PAIR##*:}' vars.fd
    PATH=\$PATH:/usr/sbin:/sbin; mkdir -p files && echo kept > files/marker && truncate -s 1G other.raw \
    && printf 'label: gpt\nstart=2048, size=1998848, name=root\n' | sfdisk -q other.raw \
    && mke2fs -q -t ext4 -L root -d files -E offset=1048576 other.raw 999424k"
check $? "a second disk with a partition named root"
sum=$(vh "sha256sum other.raw"); empty=$(vh "qemu-img info -U disk.qcow2 | grep 'disk size'")
start refused.log media other
n=90; until vh "grep -qa 'is not installed: /dev/vdb has a boot or root partition' refused.log" || [ "$n" = 0 ]; do sleep 5; n=$((n - 1)); done
[ "$n" -gt 0 ]; check $? "the media name the second disk and stop"
vh "grep -a 'kiwi-server:' refused.log | tail -2" | cut -c1-200 | sed 's/^/    /'
sleep 60; ! vh "grep -qaiE 'Install complete|Writing Fedora CoreOS|Installing Fedora CoreOS' refused.log"; check $? "a minute later nothing was installed"
vm_stop
[ "$(vh "sha256sum other.raw")" = "$sum" ]; check $? "the second disk is as it was"
[ "$(vh "qemu-img info disk.qcow2 | grep 'disk size'")" = "$empty" ]; check $? "the first disk is still empty"

# ---- 2. without it -----------------------------------------------------------------------------
t0=$(date +%s)
start install.log media
off_within 2400; check $? "without the second disk the same media install ($(( $(date +%s) - t0 )) s)"
start first.log disk
up_within 900; check $? "it starts from its disk and answers"
vm_stop
say "$([ "$fails" = 0 ] && echo "all passed" || echo "$fails failed")"
exit "$fails"
}
