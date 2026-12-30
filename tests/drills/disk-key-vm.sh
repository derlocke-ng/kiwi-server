#!/usr/bin/env bash
# A data disk's key on a real machine (roles.mount_lines, ks_data_mounts): a disk in LUKS in a VM of its own, real restarts, and the
# power gone at a step. What must hold: the disk opens at every start, whatever key an apply brought.
#
#   tests/drills/disk-key-vm.sh [VMHOST]      (default sh3; TREE=another checkout: its roles in place of this one's;
#                                             NAME=another name for the VM: a VM and a folder of that name are removed first)
#
# The VM is `disk-key-lab`: Debian 13, 1.5 GB, on the VM host's NAT network, an empty second disk of 1 GB. Its files lie in
# /mnt/nvme_2tb/share/virt/disk-key-lab; both are removed at the end (KEEP=1: they stay). Debian's cloud image is the one that
# lab-vm.sh downloaded. A power cut is the kernel's restart at once, without a sync (sysrq b): what was not written is gone.
# The way in is a key made for this run.
set -u
host=${1:-sh3} name=${NAME:-disk-key-lab}
top=$(cd "$(dirname "$0")/../.." && pwd); tree=${TREE:-$top}
D=/mnt/nvme_2tb/share/virt/$name image=/mnt/nvme_2tb/share/virt/kiwi-lab/debian-13.qcow2
V="virsh -c qemu:///system"
t=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/disk-key.XXXXXX") fails=0
on() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$host" "$@"; }
gone() { on "$V destroy $name; $V undefine $name --nvram; rm -rf $D" >/dev/null 2>&1; }
trap '[[ -n ${KEEP:-} ]] || gone; rm -rf "$t"' EXIT
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
is() { # WANT GOT WHAT
    if [[ $1 == "$2" ]]; then say "PASS $3"; else say "FAIL $3: $2, not $1"; fails=$((fails + 1)); fi; }

gone
ssh-keygen -q -t ed25519 -N '' -f "$t/key"
on "set -e; mkdir -p $D; cd $D; cp $image disk.qcow2; qemu-img resize disk.qcow2 8G >/dev/null; qemu-img create -f qcow2 data.qcow2 1G >/dev/null
    printf 'instance-id: $name\nlocal-hostname: $name\n' > meta-data
    cat > user-data <<'UD'
#cloud-config
disable_root: false
users: [{name: root, ssh_authorized_keys: [\"$(< "$t/key.pub")\"]}]
package_update: true
packages: [cryptsetup, systemd-cryptsetup, xfsprogs]
UD
    xorriso -as mkisofs -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data
    virt-install --connect qemu:///system --name $name --memory 1536 --vcpus 2 --cpu host-passthrough --boot uefi --import --osinfo linux2022 \
        --disk path=$D/disk.qcow2,bus=virtio --disk path=$D/data.qcow2,bus=virtio,serial=drill --disk path=$D/seed.iso,device=cdrom \
        --graphics none --noautoconsole --network network=default,model=virtio >/dev/null" || { say "FAIL the VM"; exit 1; }
addr=
for _ in $(seq 60); do
    addr=$(on "$V domifaddr $name" | grep -oE '([0-9]+\.){3}[0-9]+' | head -n 1); [[ -z $addr ]] || break; sleep 3
done
[[ -n $addr ]] || { say "FAIL the VM has no address"; exit 1; }
vm() { ssh -o BatchMode=yes -o ConnectTimeout=10 -o ProxyJump="$host" -o IdentitiesOnly=yes -o IdentityAgent=none -i "$t/key" -o UserKnownHostsFile="$t/known" \
    -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=5 -o ServerAliveCountMax=2 -o LogLevel=ERROR "root@$addr" "$@"; }
up() { # [the start it was in]: until it runs, in a later start
    # (with a wrong key the boot goes on, and systemd waits for a passphrase for the disk: "running" never comes)
    local i id; for ((i = 0; i < 60; i++)); do
        id=$(vm 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null)
        if [[ -n $id && $id != "${1:-}" ]]; then vm 'timeout 45 systemctl is-system-running --wait >/dev/null 2>&1'; return 0; fi
        sleep 3
    done; say "FAIL the VM does not answer"; exit 1; }
up; vm 'cloud-init status --wait >/dev/null'
vm 'command -v cryptsetup mkfs.xfs >/dev/null && test -b /dev/disk/by-id/virtio-drill' || { say "FAIL the VM's tools or its disk"; exit 1; }
say "a Debian VM at $addr on $host, its second disk empty; the roles of $tree"
vm 'cat > /root/lib.sh' < "$tree/roles/common/lib.sh"

A=$(printf 'A%.0s' {1..32}) B=$(printf 'B%.0s' {1..32}) C=$(printf 'C%.0s' {1..32}) D=$(printf 'D%.0s' {1..32})      # (test values: four networks' keys)
apply() { # KEY [SHELL LINES run first]: this step of an apply, with this key from the network. What it said is in $said
    # (the key goes first, on stdin, as an apply sends it: unlock.put_data_keys)
    PYTHONPATH=$tree/lib python3 -c 'from kiwiserver import unlock; print(unlock.PUT_KEYS_SCRIPT)' > "$t/put.sh" || exit 1
    vm 'cat > /root/put.sh' < "$t/put.sh"; printf '/srv/data %s\n' "$(printf %s "$1" | base64)" | vm 'bash /root/put.sh' >/dev/null
    PYTHONPATH=$tree/lib python3 -c 'import sys
from kiwiserver import roles
at = "/srv/data"
print(". /root/lib.sh\nset +eu\n" + sys.argv[1] + "\n" + "\n".join(roles.mount_lines([("/dev/disk/by-id/virtio-drill", at, "xfs", True)], {at: "file"})) + "\nks_data_mounts")' \
        "${2:-}" > "$t/part.sh" || exit 1
    said=$(vm 'cat > /root/part.sh; bash /root/part.sh 2>&1' < "$t/part.sh"); }
kf=/etc/kiwi-server/disks/kiwi-data-srv-data.key
key() { vm "cut -c1 $kf 2>/dev/null; true"; }
there() { vm 'findmnt -rn /srv/data >/dev/null && cat /srv/data/here 2>/dev/null || echo "not there"'; }
opens() { vm "cryptsetup open --test-passphrase --key-file $kf /dev/disk/by-id/virtio-drill >/dev/null 2>&1 && echo yes || echo no"; }
again() { local was; was=$(vm 'cat /proc/sys/kernel/random/boot_id'); vm 'systemctl reboot' >/dev/null 2>&1; up "$was"; }
slots() { # KEY [cut]: what the control node does after a role with this key from the network. cut: the power goes with the old slot
    local was; was=$(vm 'cat /proc/sys/kernel/random/boot_id')
    PYTHONPATH=$tree/lib python3 -c 'from kiwiserver import unlock; print(unlock.DATA_SCRIPT)' > "$t/slots.sh" || exit 1
    vm 'cat > /root/slots.sh; mkdir -p /root/cut; mount -o remount,commit=300 /
        printf "#!/bin/sh\n/usr/sbin/cryptsetup \"\$@\"; rc=\$?\ncase \$1 in luksRemoveKey) echo b > /proc/sysrq-trigger; sleep 60 ;; esac\nexit \$rc\n" > /root/cut/cryptsetup
        chmod 755 /root/cut/cryptsetup; sync' < "$t/slots.sh"
    said=$(printf '\n0\n\n\n\n/srv/data file %s\n' "$(printf %s "$1" | base64)" | vm "${2:+PATH=/root/cut:\$PATH }sh /root/slots.sh" 2>&1)
    [[ -z ${2:-} ]] || up "$was"; }
CUT='cut_off() { echo b > /proc/sysrq-trigger; sleep 60; }'
cut() { # KEY SHELL LINES: an apply that ends with the power
    local was; was=$(vm 'cat /proc/sys/kernel/random/boot_id'); apply "$1" "$CUT"$'\n'"$2"
    if [[ $(vm 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) == "$was" ]]; then
        is cut "none: this apply does not come to that step" "the power cut of the next line"
        vm 'echo b > /proc/sysrq-trigger' >/dev/null 2>&1
    fi
    up "$was"; }

apply "$A"
vm 'echo "the data" > /srv/data/here; sync'
is "crypto_LUKS the data yes" "$(vm 'blkid -o value -s TYPE /dev/disk/by-id/virtio-drill') $(there) $(opens)" "the empty disk is in LUKS and mounted"
again
is "the data" "$(there)" "it opens at a start"

apply "$B"
is "A yes" "$(key) $(opens)" "another key comes while the disk is open: the one here stays"
is yes "$([[ $said == *"has another key for the data disk"*"the key here stays"* ]] && echo yes || echo "$said")" "and the apply says so"
again
is "the data" "$(there)" "it opens at the next start"

vm 'umount /srv/data; cryptsetup close kiwi-data-srv-data'
apply "$B"
is "A the data" "$(key) $(there)" "another key comes while the disk is closed: it opens with the one here"

vm "printf %s $B > $kf; sync"; again
is "not there" "$(there)" "a wrong key in the file (what an apply before left): the disk stays closed"
apply "$C"
is "B not there" "$(key) $(there)" "neither opens it: nothing changes"
apply "$A"
is "A the data" "$(key) $(there)" "the right one comes: it opens"
again
is "the data" "$(there)" "and at the next start"

cut "$B" 'rm() { cut_off; }'
is "A the data" "$(key) $(there)" "power cut before the other key is dropped: the disk opens at the start"
vm "printf %s $B > $kf; sync"
cut "$A" 'mv() { [[ $* != *.key* ]] || cut_off; command mv "$@"; }'
is "B not there" "$(key) $(there)" "power cut before the right key takes its place: the file is whole, the wrong one"
apply "$A"
is "A the data" "$(key) $(there)" "the next apply ends it"
vm "printf %s $C > /root/c; cryptsetup luksAddKey --key-file $kf /dev/disk/by-id/virtio-drill /root/c; printf %s $B > $kf; sync"
cut "$C" 'mv() { command mv "$@"; [[ $* != *.key* ]] || cut_off; }'
# (its new name may not be on the disk yet: then the old file is there, whole)
k=$(key); is "$([[ $k == C ]] && echo "C the data" || echo "B not there")" "$k $(there)" "power cut right after the new key took the place of one that opens nothing: the file is whole, the one or the other"
apply "$C"
is "C the data" "$(key) $(there)" "the next apply ends it"
vm "printf %s $B > $kf; sync"
cut "$C" 'sync() { command sync "$@"; [[ $* != */kiwi-server/disks ]] || cut_off; }'
is "C the data" "$(key) $(there)" "power cut once it is there for good: the disk opens at the start"
# a new seed: the control node changes the key slots after the role (unlock.data_disks), and the power goes as soon as the old
# key's slot is gone. The system disk's journal waits for minutes, so nothing that was not synced is there afterwards
slots "$D" cut
is "D the data" "$(key) $(there)" "power cut right after the old key's slot went: the new one is in the file and opens the disk at the start"
slots "$C"
is "C yes" "$(key) $(opens)" "and changed back, without a cut"
cut "$C" 'trap cut_off EXIT'
is "C the data" "$(key) $(there)" "power cut right at the end of an apply"
apply "$C"
is "" "$(vm "ls /etc/kiwi-server/disks | grep -vx -e kiwi-data-srv-data.key -e table; ls /etc | grep kiwi-new")" "nothing is left lying"
say "$fails wrong"
exit "$((fails > 0))"
