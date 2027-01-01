#!/usr/bin/env bash
# Disk unlock on real machines (docs/design/unlock.md): a key for each machine on each Tang server, At boot, Unlock disk, Pause,
# Planned restarts, the control node's LUKS password over Boot SSH, and the Tang host's report of a machine that asked in vain.
# Three Debian 13 VMs on a VM host, in a NAT network of their own; the network's commands run from this checkout in a container here
# that has no network, which stands in for the control node (it runs the same code: `unlock`, `ring`, `reboot`, `recover`).
#
#   PREFIX-tang    10.85.0.10   our Tang image in podman, the Tang server t1, kiwi-tang-keys and its timer (apply's own steps)
#   PREFIX-tang2   10.85.0.11   the same, Tang server t2
#   PREFIX-m       10.85.0.20   its root in LUKS (copied from the cloud image onto a second disk), bound by apply's own steps
#                               (unlock.bind: its own key on each Tang server, Boot SSH in its initramfs)
#
#   tests/drills/disk-unlock-lab.sh up       the VMs and the network's folder (about 10 minutes the first time)
#   tests/drills/disk-unlock-lab.sh prove    every step; one PASS or FAIL line each, the number of FAILs as exit status
#   tests/drills/disk-unlock-lab.sh STEP     one step of `prove` (its names: `steps`)
#   tests/drills/disk-unlock-lab.sh core     a fourth VM, PREFIX-core (SUBNET.30, 5 GB): Fedora CoreOS, its root bound to t1 by Ignition. Boot SSH
#                                            until Tang opened it at a start, out, and out again after a rollback (rpm-ostree, about 15 minutes)
#   tests/drills/disk-unlock-lab.sh core_way   the same machine: a new way to its Tang server, a power cut while Boot SSH is only staged
#   tests/drills/disk-unlock-lab.sh net_up     after `up`: the same machines as a whole network by real applies, without a master, with a
#                                            control node on PREFIX-ctl (SUBNET.40) that runs this checkout; then these steps, on its page:
#                                            (`image` puts a later checkout on it) agent_keys emergency_start ring_moves giver_alone ring_lost tang_keep tang_off tang_lost data_new data_cut add_page pc_up lookup pc_older pc_cut pc_old_away pc_unbound_cut pc_bound_cut pc_unbind
#   LONE=1 tests/drills/disk-unlock-lab.sh lone media_disk down     the control node alone; a machine added on its page and installed from
#                                            its media, with an empty second disk (Use empty disk): two VMs, 2 and 3 GB, about 25 minutes
#   LONE=1 ... media_keep, then media_again media_busy media_noted media_no_ssh     the same machine's first contact as often as wanted, about 7
#                                            minutes each: both VMs are kept right after the install. As it is; while another job has the control
#                                            node; after the status check noted the machine; without SSH to it. media_code: this checkout's code on
#                                            the kept control node. (PREFIX-kiwi is removed after `lone`: nothing here needs it then)
#   ONE_TANG=1 tests/drills/disk-unlock-lab.sh up      without PREFIX-tang2 (enough for the step `groups`)
#   tests/drills/disk-unlock-lab.sh down     the VMs, their disks, the network and the network's folder gone
#   tests/drills/disk-unlock-lab.sh kiwi ARGS...   kiwi-server from this checkout on the lab's network
#
# VMHOST (default lemlab, ~/kiwi-dev/LEM-LAB.md: ssh `lemlab` is root in the VM host's container) needs virsh, qemu-img and
# xorriso, and Debian's cloud image in /mnt/nvme_2tb/share/virt/kiwi-lab/debian-13.qcow2 (lab-vm.sh downloads it); another
# VM host (VMHOST=sh3: virsh as its user) is asked for room itself before each new VM (room: ROOM_GB, ROOM_LOAD). PREFIX
# (default u458) names the VMs, the network (PREFIX-net, SUBNET.0/24, default 10.85.0, NAT) and the folder on the VM host. CPUS: a VM's (2). The network's folder
# is in RAM here (KIWI_LAB_DIR, default $XDG_RUNTIME_DIR/PREFIX-lab), keys as plain files, nothing in this computer's keyring.
# The container (PREFIX-kiwi, BOX_IMAGE: a control image) sees that folder and this checkout and has no network: the VMs answer it
# through one SSH connection to the VM host that this script keeps open, by their addresses in SUBNET alone (its ssh refuses every
# other address and every name: the VM host itself is on somebody's local network).
# The LUKS password and the console password are test values (LAB_PASSWORD).
set -u
VMHOST=${VMHOST:-lemlab}
P=${PREFIX:-u458}
D=${LAB_DIR:-/mnt/nvme_2tb/share/virt/$P-lab}
NET=$P-net
L=${KIWI_LAB_DIR:-${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/$P-lab}
PW=${LAB_PASSWORD:-kiwilab1}             # a test value: short, the same on every keyboard layout
N=${SUBNET:-10.85.0} CPUS=${CPUS:-2}
T1=$N.10 T2=$N.11 M=$N.20 C=$N.30
top=$(cd "$(dirname "$0")/../.." && pwd)
V="virsh -c qemu:///system"
fails=0
say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
check() { if [ "$1" = 0 ]; then say "PASS $2"; else say "FAIL $2"; fails=$((fails + 1)); fi; }
host() { ssh -o BatchMode=yes -o ConnectTimeout=15 "$VMHOST" "$@"; }
# kiwi-server of this checkout on the lab's network, in a container without a network: it knows the VM host by $L/jump alone, a
# connection that stands already (ssh's ControlPath), and every ssh goes through that
BOX=${BOX:-$P-kiwi} BOX_IMAGE=${BOX_IMAGE:-$(podman images --sort created --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -m 1 '/kiwi-server-control:')}
# Its ssh: a way through the VM host leads to SUBNET.* only, and the VM host itself is asked nothing but whether a port there answers
FENCE='#!/bin/bash
for a; do
    case $w in 1) case $a in "[SUBNET."*"]":*|"SUBNET."*:*) w=ok ;; *) w=no; break ;; esac ;; esac
    case $a in -W) w=1 ;; VMHOST) host=1 ;; *"/dev/tcp/SUBNET."*) port=1 ;; esac
done
if [ "$w" = no ] || { [ -n "$host" ] && [ "$w" != ok ] && [ -z "$port" ]; }; then echo "outside the lab: $*" >&2; exit 255; fi
exec -a ssh /usr/bin/ssh.real "$@"      # (named ssh: its own ProxyJump calls that name again, so this)'
box_up() {
    ssh -O check -S "$L/jump" "$VMHOST" 2>/dev/null || { rm -f "$L/jump"; ssh -M -S "$L/jump" -o ControlPersist=yes -o BatchMode=yes -fN "$VMHOST" < /dev/null > /dev/null 2>&1; }
    [ "$(podman inspect -f '{{.State.Running}}' "$BOX" 2>/dev/null)" = true ] && return 0
    podman rm -f -i "$BOX" >/dev/null 2>&1
    podman run -d --init --name "$BOX" --network none --security-opt label=disable -v "$L:$L" -v "$top:$top:ro" --entrypoint sleep "$BOX_IMAGE" infinity >/dev/null \
        && podman exec "$BOX" sh -c "mkdir -p -m 700 /root/.ssh && printf 'Host %s\n  ControlPath %s\n  ControlMaster no\n' '$VMHOST' '$L/jump' > /root/.ssh/config
            mv /usr/bin/ssh /usr/bin/ssh.real" \
        && sed "s/SUBNET/$N/g; s/VMHOST/$VMHOST/g" <<<"$FENCE" | podman exec -i "$BOX" sh -c 'cat > /usr/bin/ssh && chmod 755 /usr/bin/ssh' \
        || { say "FAIL no container for kiwi-server ($BOX_IMAGE)" >&2; return 1; }
}
lab() {         # [NAME=VALUE...] COMMAND: in that container
    box_up < /dev/null || return 1      # (what comes on stdin is for the command)
    podman exec -i -e XDG_CONFIG_HOME="$L/config" -e KIWI_SSH_JUMP="$VMHOST" -e PYTHONDONTWRITEBYTECODE=1 -w "$L" "$BOX" env "$@"
}
kiwi() {        # (ON_CTL=1: on the lab's control node, step_net_up; its network's folder is /fleet)
    [ -z "${ON_CTL:-}" ] || { local a q=; for a; do q+=" $(printf %q "${a/#$L\/fleet.yaml//fleet/fleet.yaml}")"; done; on $CTL "podman exec -i kn-control python3 -m kiwiserver$q"; return; }
    lab ${REPORTS:+KIWI_AGENT_REPORTS="$REPORTS"} bash "$top/bin/kiwi-server" "$@"; }
on() {          # ADDRESS COMMAND: as root on a lab machine, with the network's admin key (a machine switched off meanwhile: given up after 30 s)
    ssh -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -o ProxyJump="$VMHOST" -o IdentitiesOnly=yes -o IdentityAgent=none -i "$L/secrets/admin_ed25519" \
        -o UserKnownHostsFile="$L/secrets/known_hosts" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR "core@$1" "sudo sh -c $(printf %q "$2")"; }
console() { host "tail -c ${2:-4000} $D/$1.console 2>/dev/null" | tr -d '\r' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g'; }

case ${1:-} in
kiwi) shift; kiwi "$@"; exit $? ;;
esac

# ---- the VM host's side -------------------------------------------------------------------------------------------------------
# each VM's serial console: kept in NAME.console on the VM host, and what is put into NAME.keys is typed there (the LUKS password
# at the first start, before Boot SSH exists). Again after every start of the VM.
CON='import os, socket, sys, time
sock, log, keys = sys.argv[1:4]
while True:
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(sock)
    except OSError:
        time.sleep(0.5)
        continue
    s.settimeout(0.2)
    with open(log, "ab") as f:
        while True:
            try:
                d = s.recv(4096)
                if not d:
                    break
                f.write(d)
                f.flush()
            except socket.timeout:
                pass
            except OSError:
                break
            if os.path.exists(keys):
                with open(keys, "rb") as k:
                    data = k.read()
                os.unlink(keys)
                s.sendall(data)
    s.close()
    time.sleep(0.5)'
vmhost_up() {
    host "mkdir -p $D && test -f /mnt/nvme_2tb/share/virt/kiwi-lab/debian-13.qcow2" || { say "FAIL no Debian image on $VMHOST"; return 1; }
    host "cat > $D/con.py" <<<"$CON"
    if ! host "$V net-info $NET" >/dev/null 2>&1; then
        host "cat > $D/net.xml <<'XML'
<network><name>$NET</name><forward mode='nat'/><bridge name='virbr-$P' stp='on' delay='0'/>
<ip address='$N.1' netmask='255.255.255.0'/></network>
XML
$V net-define $D/net.xml >/dev/null && $V net-start $NET >/dev/null" || { say "FAIL the network $NET"; return 1; }
    fi
}
room() {        # GB: room for a VM of that memory on VMHOST: lemonaide's lab by its limits (lemroom.sh); another VM host by
    # ROOM_GB of memory available (default 10) and a load under ROOM_LOAD (default 16), waited for up to 30 minutes
    [ "$VMHOST" = lemlab ] && { ~/kiwi-dev/tools/lemroom.sh "$CPUS" "$1" >/dev/null; return; }
    local i r
    for i in $(seq 60); do
        r=$(host "awk '/^MemAvailable/ { print int(\$2 / 1048576) }' /proc/meminfo; cut -d' ' -f1 /proc/loadavg" | tr '\n' ' ')
        set -- "$1" $r
        [ "${2:-0}" -ge "${ROOM_GB:-10}" ] && awk -v l="${3:-99}" -v m="${ROOM_LOAD:-16}" 'BEGIN { exit !(l < m) }' && return 0
        [ "$i" = 1 ] && say "$VMHOST: ${2:-?} GB available, load ${3:-?}: waiting for ${ROOM_GB:-10} GB and a load under ${ROOM_LOAD:-16}"
        sleep 30
    done; return 1
}
vm_make() {      # NAME ADDRESS MEMORY-MB [EXTRA-DISK-GB]
    local name=$1 addr=$2 mem=$3 extra=${4:-}
    host "$V dominfo $P-$name" >/dev/null 2>&1 && return 0
    ssh-keygen -q -R "$addr" -f "$L/secrets/known_hosts" >/dev/null 2>&1      # (a new machine at that address)
    room $(( (mem + 1023) / 1024 )) || { say "FAIL no room for $P-$name on $VMHOST"; return 1; }
    host "set -e; cd $D
        cp --reflink=auto /mnt/nvme_2tb/share/virt/kiwi-lab/debian-13.qcow2 $name.qcow2 && qemu-img resize -q $name.qcow2 12G
        ${extra:+qemu-img create -q -f qcow2 $name-luks.qcow2 ${extra}G}
        rm -rf seed-$name && mkdir seed-$name && cd seed-$name
        printf 'instance-id: $P-$name\nlocal-hostname: $P-$name\n' > meta-data
        cat > user-data <<UD
#cloud-config
users:
  - {name: core, groups: [sudo], shell: /bin/bash, sudo: 'ALL=(ALL) NOPASSWD:ALL', lock_passwd: true, ssh_authorized_keys: ['$(cat "$L/secrets/admin_ed25519.pub")']}
chpasswd:
  expire: false
  users:
    - {name: root, password: $PW, type: text}
ssh_pwauth: false
UD
        $(cat "$top/tests/drills/seed-host-key.sh")
        cat > network-config <<NC
version: 2
ethernets:
  lab0:
    match: {name: \"e*\"}
    addresses: [$addr/24]
    routes: [{to: default, via: $N.1}]
    nameservers: {addresses: [$N.1]}
NC
        xorriso -as mkisofs -quiet -output ../seed-$name.iso -volid cidata -joliet -rock user-data meta-data network-config
        cd .. && virt-install --connect qemu:///system --name $P-$name --memory $mem --vcpus $CPUS --cpu host-passthrough --boot uefi --import \
            --disk path=$D/$name.qcow2,bus=virtio ${extra:+--disk path=$D/$name-luks.qcow2,bus=virtio} --disk path=$D/seed-$name.iso,device=cdrom \
            --osinfo linux2022 --graphics none --noautoconsole --network network=$NET,model=virtio \
            --serial unix,path=$D/$name.serial,mode=bind >/dev/null
        setsid nohup python3 $D/con.py $D/$name.serial $D/$name.console $D/$name.keys >/dev/null 2>&1 < /dev/null & echo \$! > $D/$name.con.pid" \
        || { say "FAIL the VM $P-$name"; return 1; }
}
answers() {     # ADDRESS SECONDS: its SSH answers (the system, not the boot system: that one has no core)
    local n=$(( ${2:-300} / 3 ))
    while [ "$n" -gt 0 ]; do on "$1" true 2>/dev/null && return 0; sleep 3; n=$((n - 1)); done
    return 1
}

# ---- the network's folder here ------------------------------------------------------------------------------------------------
IMAGE=$(sed -n 's/^ *default: \(ghcr.io.*tang:.*\)/\1/p' "$top/modules/tang/module.yaml")
fleet_up() {
    [ -f "$L/fleet.yaml" ] && return 0
    mkdir -p "$L/secrets/luks" "$L/config" && chmod 700 "$L" "$L/secrets"
    ssh-keygen -q -t ed25519 -N '' -C "$P-lab" -f "$L/secrets/admin_ed25519"
    printf '%s' "$PW" > "$L/secrets/luks/$P-m.key" && chmod 600 "$L/secrets/luks/$P-m.key"
    cat > "$L/fleet.yaml" <<YAML
# the lab of tests/drills/disk-unlock-lab.sh: three machines, two Tang servers
domain: lab.internal
defaults:
  admin: {user: core, ssh_keys: [secrets/admin_ed25519.pub]}
hosts:
  $P-tang:
    role: node
    target: debian
    network: {address: $T1/24, gateway: $N.1, dhcp: false}
    node:
      modules: [tang]
      tang:
        rings: {t1: '7500'}
  $P-tang2:
    role: node
    target: debian
    network: {address: $T2/24, gateway: $N.1, dhcp: false}
    node:
      modules: [tang]
      tang:
        rings: {t2: '7500'}
  $P-m:
    role: node
    target: debian
    network: {address: $M/24, gateway: $N.1, dhcp: false}
    unlock:
      rings: [t1]
      minutes: 1
YAML
}
# Python with this checkout's code and the lab's network: `fleet`, `roles`, `ms`, `servers` (as the commands have them), `h(NAME)`
kpy() {         # (ON_CTL=1: on the lab's control node)
    local lib=${KPY_TOP:-$top}/lib; [ -z "${ON_CTL:-}" ] || lib=/opt/kiwi-server/lib
    kpy_in <<PY
import argparse, sys
sys.path.insert(0, "$lib")
from kiwiserver import cli, config, remote, rings, roles as rolesmod, tangkeys, unlock, util  # noqa
fleet, roles, ms = cli.load(argparse.Namespace(fleet=sys.argv[1]))
P = sys.argv[2]
def resolve(x):         # (as the commands do it; here a machine that does not resolve is a fault of the lab: said)
    try:
        rolesmod.resolve_settings(roles[x.role], x, ms)
    except util.KiwiError as e:
        print("%s: %s" % (x.name, e), file=sys.stderr)
        raise
servers = unlock.ring_servers(fleet, resolve)
def h(n): return fleet.hosts[P + "-" + n]
def tgt(n): return remote.reach(h(n))
$1
PY
}

kpy_in() { if [ -n "${ON_CTL:-}" ]; then on $CTL "podman exec -i kn-control python3 - /fleet/fleet.yaml $P"; else lab python3 - "$L/fleet.yaml" "$P"; fi; }

# ---- a Tang host: podman, our Tang image, the Tang server, then apply's own step for it (rings.after_apply: kiwi-tang-keys,
# its timer, the lists). The container as the tang module has it: kn-tang-RING, its keys in DOCKERDIR/kn-tang/RING.
tang_host() {   # NAME ADDRESS RING
    answers "$2" 300 || { say "FAIL $P-$1 does not answer at $2"; return 1; }
    on "$2" "set -e; command -v podman >/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman >/dev/null; }
        systemctl enable -q podman-restart.service
        mkdir -p /etc/kiwi-server; echo STACK_RUNTIME=podman > /etc/kiwi-server/stack.env     # (as kiwi-stack has it: the report reads it)
        podman container exists kn-tang-$3 || { mkdir -p /opt/kn/kn-tang/$3; podman pull -q $IMAGE >/dev/null
            podman run -d -q --name kn-tang-$3 --restart=always -p 7500:7500 -v /opt/kn/kn-tang/$3:/db:z $IMAGE >/dev/null; }
        for i in \$(seq 30); do curl -sf -o /dev/null http://127.0.0.1:7500/adv && exit 0; sleep 1; done; exit 1" \
        || { say "FAIL the Tang server $3 on $P-$1"; return 1; }
    # the machine agent's name and key, as an enrolled machine has them: kiwi-tang-keys takes the signed lists with them
    [ -s "$L/secrets/agent-$1.key" ] || { openssl rand -hex 32 > "$L/secrets/agent-$1.key"; chmod 600 "$L/secrets/agent-$1.key"; }
    on "$2" "umask 077; mkdir -p /etc/kiwi-server/agent; tr -d '\n' > /etc/kiwi-server/agent/key; echo NAME=$P-$1 > /etc/kiwi-server/agent/conf" \
        < "$L/secrets/agent-$1.key" || return 1
    kpy "rings.after_apply(h('$1'), tgt('$1'), fleet, servers); print('$P-$1: kiwi-tang-keys and its timer, the lists told')" \
        || { say "FAIL apply's step for the Tang host $P-$1"; return 1; }
    on "$2" "systemctl is-active -q kiwi-tang-keys.timer" || { say "FAIL $P-$1 has no timer kiwi-tang-keys"; return 1; }
}

# ---- the encrypted machine: the cloud image's system copied onto its second disk, root in LUKS (stdin: the LUKS password), then
# started from that disk alone; its first start is opened at its console. After that apply's own step (unlock.bind): Clevis and
# the network in its initramfs, its own key on its Tang servers, Boot SSH.
MC=m            # (which machine: `core` sets another)
# Its LUKS header as a new installation makes it (luks.FORMAT_OPTIONS). HEADER= for cryptsetup's own, 16 KB: an adopted machine's, where two
# bindings with an emergency key do not fit side by side: an apply lets them change places, the machine agent says "Run Apply"
HEADER=${HEADER---luks2-metadata-size 64k --luks2-keyslots-size 16646144}
ENCRYPT='set -eu
IFS= read -r pw
d=/dev/vdb m=/mnt/lab
[ -b $d ] || { echo "no second disk" >&2; exit 1; }
umount -R -l $m 2>/dev/null || true; cryptsetup close lab-root 2>/dev/null || true; wipefs -q -a ${d}3 ${d}2 ${d}1 $d 2>/dev/null || true
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cryptsetup cryptsetup-initramfs rsync dosfstools zstd >/dev/null
sfdisk -q $d <<P
label: gpt
size=256M, type=uefi
size=768M, type=linux
type=linux
P
udevadm settle
umask 077; k=$(mktemp /run/k.XXXXXX); printf %s "$pw" > $k
cryptsetup luksFormat -q --type luks2 HEADER --pbkdf argon2id --pbkdf-memory 262144 --key-file $k ${d}3
cryptsetup open --key-file $k ${d}3 lab-root; rm -f $k
mkfs.vfat -n EFI ${d}1 >/dev/null; mkfs.ext4 -q -L boot ${d}2; mkfs.ext4 -q -L root /dev/mapper/lab-root
mkdir -p $m; mount /dev/mapper/lab-root $m; mkdir -p $m/boot; mount ${d}2 $m/boot; mkdir -p $m/boot/efi; mount ${d}1 $m/boot/efi
rsync -aHAXx --exclude=/boot/efi/ / $m/; rsync -aHAX /boot/efi/ $m/boot/efi/
u() { blkid -s UUID -o value "$1"; }
printf "UUID=%s / ext4 errors=remount-ro 0 1\nUUID=%s /boot ext4 defaults 0 2\nUUID=%s /boot/efi vfat umask=0077 0 1\n" \
    "$(u /dev/mapper/lab-root)" "$(u ${d}2)" "$(u ${d}1)" > $m/etc/fstab
printf "lab-root UUID=%s none luks,discard,initramfs\n" "$(u ${d}3)" > $m/etc/crypttab
echo "CRYPTSETUP=y" >> $m/etc/cryptsetup-initramfs/conf-hook
touch $m/etc/cloud/cloud-init.disabled
# (the cloud image boots root=PARTUUID=: the root in LUKS has none, so by its mapped name)
printf "GRUB_DISABLE_LINUX_PARTUUID=true\nGRUB_DISABLE_LINUX_UUID=true\n" > $m/etc/default/grub.d/zz-lab.cfg
for x in dev proc sys run; do mount --rbind /$x $m/$x; done
chroot $m sh -c "update-initramfs -u -k all >/dev/null 2>&1; grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram >/dev/null 2>&1; update-grub >/dev/null 2>&1"
lsinitramfs $m/boot/initrd.img-$(uname -r) | grep -q cryptsetup || { echo "no cryptsetup in its initramfs" >&2; exit 1; }
umount -R -l $m; sleep 1; cryptsetup close lab-root
echo encrypted'
encrypted_up() {      # (MC and M: which machine; DISK_PW: its LUKS password)
    answers $M 300 || { say "FAIL $P-$MC does not answer at $M"; return 1; }
    if ! host "$V domblklist $P-$MC" | grep -q " vda .*/$MC.qcow2"; then
        say "$P-$MC runs from its encrypted disk already"
    else
        printf '%s\n' "${DISK_PW:-$PW}" | on $M "${ENCRYPT/HEADER/$HEADER}" || { say "FAIL $P-$MC: its system onto an encrypted disk"; return 1; }
        on $M "sync; systemctl poweroff" >/dev/null 2>&1
        # (its last step can hang on the copy's lazy unmounts: off after a minute)
        host "for i in \$(seq 30); do [ \"\$($V domstate $P-$MC)\" = 'shut off' ] && break; sleep 2; done; $V destroy $P-$MC >/dev/null 2>&1
            $V detach-disk $P-$MC vda --config >/dev/null && $V detach-disk $P-$MC sda --config >/dev/null 2>&1; $V domblklist $P-$MC" | sed 's/^/    /'
        host "$V start $P-$MC >/dev/null" || return 1
        typed=
        for i in $(seq 60); do
            if console $MC 600 | grep -q "Please unlock disk lab-root"; then
                host "printf '%s\n' '${DISK_PW:-$PW}' > $D/$MC.keys"; typed=1; break
            fi; sleep 3
        done
        [ -n "$typed" ] || { say "FAIL $P-$MC asked for no LUKS password at its console"; console $MC 1500; return 1; }
        answers $M 180 || { say "FAIL $P-$MC did not start from its encrypted disk"; console $MC 1500; return 1; }
        host "rm -f $D/$MC.qcow2 $D/seed-$MC.iso"
    fi
    [ "$(on $M "lsblk -no TYPE \$(findmnt -no SOURCE /) | head -1")" = crypt ] || { say "FAIL $P-$MC: its root is not in LUKS"; return 1; }
}
machine_up() {
    encrypted_up || return 1
    # apply's own step for its disk
    kpy "unlock.bind(h('m'), tgt('m'), servers); print(unlock.rings_bound(h('m'), tgt('m')))" || { say "FAIL apply's step for $P-m's disk"; return 1; }
}

down() {
    host "for d in $P-tang $P-tang2 $P-m $P-core $P-ctl $P-n; do $V destroy \$d; $V undefine \$d --nvram; done
        for f in $D/*.con.pid; do [ -f \"\$f\" ] && kill \$(cat \"\$f\"); done
        $V net-destroy $NET; $V net-undefine $NET; rm -rf $D" >/dev/null 2>&1
    ssh -O exit -S "$L/jump" "$VMHOST" 2>/dev/null; podman rm -f -i "$BOX" >/dev/null
    rm -rf "$L"
    say "the lab is gone: $P-tang, $P-tang2, $P-m, $P-core, $P-ctl, $NET, $D on $VMHOST, $L here"
}

# ---- the steps ------------------------------------------------------------------------------------------------------------------
# A power cut is the VM destroyed and started again. "Waits" means: its boot system answers at Boot SSH's port (2222) and its
# system does not, for so long; "opens": its system answers. The Tang servers' word on whom they answer for: kiwi-tang-keys `said`.
said() { on "${1:-$T1}" "/usr/local/sbin/kiwi-tang-keys podman kn-tang-${2:-t1} 0 said" 2>/dev/null; }
always() { said "$@" | grep -q "always:\([^ ]*,\)\?${WHO:-$P-m},"; }         # it answers for the machine after every restart
now_open() { said "$@" | grep -q "now:\([^ ]*,\)\?${WHO:-$P-m},"; }           # its key is in the Tang server's memory now
boot_waits() { host "timeout 4 bash -c 'exec 3<>/dev/tcp/$M/2222; head -c 4 <&3' 2>/dev/null" | grep -q SSH; }
up_now() { on $M true 2>/dev/null; }
cut() { host "$V destroy $P-$1 >/dev/null 2>&1; $V start $P-$1 >/dev/null"; }
boot_id() { on $M "cat /proc/sys/kernel/random/boot_id" 2>/dev/null; }
down_now() { local i; for i in $(seq 30); do up_now || return 0; sleep 2; done; return 1; }      # its system went away (a restart)
opens() {       # SECONDS [BOOT-ID BEFORE]: its system answers within (a new start of it); says after how long
    local t0; t0=$(date +%s)
    while [ $(($(date +%s) - t0)) -lt "$1" ]; do
        if up_now && [ "$(boot_id)" != "${2:-}" ]; then echo "$(($(date +%s) - t0)) s"; return 0; fi; sleep 2
    done
    echo "not within $1 s"; return 1
}
waits() {       # SECONDS: it reaches its boot system (within 2 minutes) and is still there that long after
    local t0; t0=$(date +%s)
    until boot_waits; do up_now && { echo "it is up"; return 1; }; [ $(($(date +%s) - t0)) -lt 120 ] || { echo "no boot system"; return 1; }; sleep 2; done
    t0=$(date +%s)
    while [ $(($(date +%s) - t0)) -lt "$1" ]; do up_now && { echo "up after $(($(date +%s) - t0)) s"; return 1; }; sleep 5; done
    boot_waits && { echo "waits"; return 0; }; echo "gone from its boot system"; return 1
}
thp() { on $T1 "podman exec kn-tang-t1 cat /db/machines/${KEY:-$P-m}.thp" 2>/dev/null; }     # (KEY=$P-m.now: its emergency key)
asked() {       # RESULT (200|404) [SINCE]: the machine's boot system asked t1 for this key (KEY, else its own), and t1 answers for
    # it now (200) or not (404). tangd's log cannot say which request got which answer: two requests at once share a line, and
    # jose's error for a key out of the memory cuts them (seen here, 25 Dec 2026). So the request from the log, the answer from
    # whether its key is in the memory, as the Tang host's report does it (facts.py)
    local t i; t=$(thp)
    for i in 1 2 3 4 5; do         # (its log comes a moment after the answer)
        on $T1 "podman logs --since ${2:-3m} kn-tang-t1 2>&1" > "$L/tang.log"
        if grep -q "POST /rec/$t" "$L/tang.log"; then
            if on $T1 "podman exec kn-tang-t1 test -e /db/.$t.jwk"; then [ "$1" = 200 ]; else [ "$1" = 404 ]; fi; return
        fi
        sleep 3
    done; return 1
}
tang_asks() {   # what t1's machine reports of the machines that asked in vain (facts: tang_asks)
    kpy "
from kiwiserver import facts
out = remote.run(tgt('tang'), facts.SCRIPT).decode(errors='replace')
print(' '.join(l for l in out.splitlines() if l.startswith('tang_asks')))"
}
setm() {        # PYTHON-DICT: these settings into the unlock block of the machine MC (None: out), then every Tang server told
    kpy "
import yaml
from kiwiserver import fleettext
text = open(fleet.path).read()
b = dict(yaml.safe_load(text)['hosts'][P + '-$MC'].get('unlock') or {})
for k, v in ($1).items():
    if v is None: b.pop(k, None)
    else: b[k] = v
util.write_text(fleet.path, fleettext.put(text, ('hosts', P + '-$MC', 'unlock'), b), 0o600)" && kiwi unlock "$L/fleet.yaml" --settle --quiet >/dev/null
}
unlocked() {    # makes sure it runs (Unlock disk when it waits) and that its minutes are over, for the next step
    up_now || { kiwi unlock "$L/fleet.yaml" $P-m --quiet >/dev/null 2>&1; opens 120 >/dev/null; }
    closed_again 150
}
closed_again() { # SECONDS: its minutes are over within, and no key of it is in the Tang server's memory
    local t0; t0=$(date +%s)
    while [ $(($(date +%s) - t0)) -lt "$1" ]; do now_open || return 0; sleep 5; done; return 1
}

# ---- a VPN group's PCs (docs/design/unlock.md, "A VPN group for some hours"; backlog 460): the encrypted VM is the PC PREFIX-pc then, its
# disk bound as Kiwi Agent binds one (clientagent.unlock_tree). A second PC, PREFIX-auto, has only its key on t1 and is Automatic. No
# control node runs: what one would do, this computer does. "Its answer" is what Control.tang_lines gives for t1's report, handed to
# kiwi-tang-keys as the machine agent hands it on
OLD_REF=${OLD_REF:-v2.449.0}            # the last release whose Tang host script knows no times
group() { kiwi unlock "$L/fleet.yaml" --group secure-dev "$@" 2>&1 | sed 's/^/    /'; }
answer() {      # the control node's answer to t1's report, as the release in $KPY_TOP writes it; the kinds of its lines
    kpy "
from kiwiserver import control as controlmod
key = open('$L/secrets/agent-tang.key').read().strip()
c = controlmod.Control(fleet.path, run_dir='$L/run')
c._agent_keys, c._tang_peers = (lambda: {P + '-tang': key}), (lambda: {})
print('\n'.join(c.tang_lines(P + '-tang')))" > "$L/answer" || return 1
    on $T1 "cat > /run/kiwi-answer; /usr/local/sbin/kiwi-tang-keys take /run/kiwi-answer; rm -f /run/kiwi-answer" < "$L/answer" 2>&1 | sed 's/^/    /'
    kinds < "$L/answer"
}
kinds() { awk '{ printf "%s%s %s", (NR > 1 ? ", " : ""), $1, $4 } END { print "" }'; }
short_time() {  # SECONDS: a time of 1 hour that a person started so long ago that only this much of it is left. Its end
    kpy "
import time
print(tangkeys.set_group_time(fleet, 'secure-dev', 1, 'drill', now=time.time() - 3600 + $1)['until'])"
}
tang_again() {  # t1's machine loses its power and starts; its Tang server answers
    local b0 i; b0=$(on $T1 "cat /proc/sys/kernel/random/boot_id")
    cut tang; sleep 5
    for i in $(seq 40); do on $T1 "curl -sf -o /dev/null http://127.0.0.1:7500/adv" 2>/dev/null && break; sleep 3; done
    [ "$(on $T1 "cat /proc/sys/kernel/random/boot_id")" != "$b0" ]; check $? "t1's machine started again after a power cut ($(said))"
}
groups_network() {      # the network with a master (no VM), a VPN group and the two PCs; the encrypted VM's own unlock block goes
    cp "$L/fleet.yaml" "$L/fleet.before-groups"
    mkdir -p "$L/secrets/devices"
    printf '[Interface]\nPrivateKey = x\nAddress = 10.8.20.2/32\n' > "$L/secrets/devices/$P-pc.conf"
    printf '[Interface]\nPrivateKey = x\nAddress = 10.8.30.2/32\n' > "$L/secrets/devices/$P-auto.conf"
    kpy "
import yaml
raw = yaml.safe_load(open(fleet.path))
raw['hosts'][P + '-m'].pop('unlock', None)
raw['hosts'].pop(P + '-tang2')          # (not needed here, and with ONE_TANG=1 it does not run)
raw['hosts'][P + '-master'] = {'role': 'master', 'target': 'debian', 'network': {'dhcp': True}, 'master': {'vpn-server': {
    'wg_host': '198.51.100.7', 'groups': {'secure-dev': {'subnet': '10.8.20.0/24'}, 'office': {'subnet': '10.8.30.0/24'}}}}}
raw['clients'] = {P + '-pc': {'unlock': {'rings': ['t1'], 'at_boot': 'on-demand'}}, P + '-auto': {'unlock': {'rings': ['t1'], 'at_boot': 'automatic'}}}
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)"
}

step_groups() {
    say "== A VPN group's PC: Automatic for an hour, Stop, the end without a control node, a Tang host that restarts, one with the script from before"
    local o w end t n i ran
    local WHO=$P-pc
    unlocked || true
    groups_network; check $? "the network has the VPN group secure-dev with the PC $P-pc, and $P-auto in another one"
    kpy "
import json
from kiwiserver import clientagent
adv = cli._pc_adv(fleet)
adv(servers['t1'][0], 't1', P + '-auto')
print(json.dumps(clientagent.unlock_tree(P + '-pc', fleet.raw['clients'][P + '-pc'], servers, adv)))" > "$L/pc.json" && grep -q '"url"' "$L/pc.json"
    check $? "its policy, as Kiwi Agent gets it"
    { printf '%s\n' "$PW"; cat "$L/pc.json"; } | on $M 'set -e; IFS= read -r pw; cfg=$(cat); d=$(lsblk -pnlo NAME,FSTYPE | awk "\$2 == \"crypto_LUKS\" { print \$1; exit }")
        for s in $(clevis luks list -d "$d" | cut -d: -f1); do clevis luks unbind -d "$d" -s "$s" -f >/dev/null 2>&1; done
        printf %s "$pw" | clevis luks bind -y -k - -d "$d" sss "$cfg" >/dev/null 2>&1; update-initramfs -u -k all >/dev/null 2>&1; clevis luks list -d "$d" | cut -c1-60; sync' 2>&1 | sed 's/^/    /'
    kiwi unlock "$L/fleet.yaml" --settle --quiet
    ! now_open && WHO=$P-auto always; check $? "t1 answers for $P-auto and not for $P-pc ($(said))"
    cut m; w=$(waits 60); check $? "On demand, a power cut: the PC waits ($w)"

    say "-- 1 hour"
    group --for 1h
    o=$(opens 90); check $? "the PC that waited runs by itself ($o)"
    cut m; o=$(opens 150); check $? "it restarts and unlocks by itself ($o)"
    KEY=$P-pc asked 200; check $? "...by its own key on t1"
    ! said | grep -q "now:[^ ]*$P-pc.now"; check $? "its emergency key is not in t1's memory"

    say "-- Stop"
    group --stop
    ! now_open && WHO=$P-auto now_open; check $? "t1 no longer answers for the PC, and goes on for $P-auto ($(said))"
    cut m; w=$(waits 75); check $? "it restarts and waits ($w)"

    say "-- the end while the control node is off, on a Tang host whose clock is three hours behind"
    on $T1 "systemctl stop systemd-timesyncd chrony 2>/dev/null; date -s @$(($(date +%s) - 10800)) >/dev/null"
    ran=$(on $T1 "cut -d. -f1 /proc/uptime"); ran=$(($(date +%s) - ran))
    end=$(short_time 300); kiwi unlock "$L/fleet.yaml" --settle --quiet
    o=$(opens 90); check $? "$((end - $(date +%s))) s before the end the PC runs by itself ($o)"
    while now_open && [ "$(date +%s)" -lt $((end + 200)) ]; do sleep 2; done; t=$(date +%s)
    [ $((end - t)) -ge 0 ] && [ $((end - t)) -le 75 ]; check $? "t1 ended it $((end - t)) s before its end, told by nobody ($(said))"
    i=$(($(date +%s) - $(on $T1 "cut -d. -f1 /proc/uptime") - ran))
    [ "$i" -le 3 ] || say "     ($VMHOST paused t1's VM for $i s meanwhile, which its uptime does not count: this case again)"
    [ "$(date +%s)" -ge "$end" ] || sleep $((end - $(date +%s) + 1))
    cut m; w=$(waits 75); check $? "after the end it restarts and waits ($w)"
    on $T1 "date -s @$(date +%s) >/dev/null; systemctl start systemd-timesyncd 2>/dev/null"

    say "-- t1's machine restarts while a time runs"
    group --for 1h; o=$(opens 90); check $? "a new hour: the PC runs ($o)"
    tang_again
    for i in $(seq 50); do said | grep -q "^always:" && break; sleep 4; done
    ! now_open && WHO=$P-auto now_open; check $? "without the control node, by its own list: $P-auto, not the PC ($(said))"
    cut m; w=$(waits 60); check $? "the PC restarts and waits ($w)"
    n=$(answer); check $? "the control node's answer comes ($n)"
    o=$(opens 90); check $? "the PC that waited runs by itself ($o)"
    tang_again; n=$(answer); now_open; check $? "t1 restarted again, the answer comes within its first minute: it answers for the PC ($n)"
    cut m; o=$(opens 150); check $? "the PC restarts and unlocks by itself ($o)"

    say "-- t1's machine still has the script of $OLD_REF, a time runs"
    [ -d "$L/old/lib" ] || { mkdir -p "$L/old"; git -C "$top" archive "$OLD_REF" lib roles modules bin | tar -x -C "$L/old"; }
    KPY_TOP=$L/old kpy "rings.after_apply(h('tang'), tgt('tang'), fleet, servers)" && ! on $T1 "grep -q '^timed()' /usr/local/sbin/kiwi-tang-keys"
    check $? "it has it, and its own release's list"
    answer > "$L/kinds"; n=$(awk 'NR == 1 { print $4 }' "$L/answer")
    [ "$(wc -l < "$L/answer")" = 2 ] && said | grep -q " n:$n\$" && WHO=$P-auto now_open && ! now_open
    check $? "it takes the first line of the answer ($(cat "$L/kinds")): $P-auto, not the PC ($(said))"
    kiwi unlock "$L/fleet.yaml" --settle --quiet; WHO=$P-auto now_open && ! now_open; check $? "over SSH the same ($(said))"
    tang_again; answer >/dev/null; WHO=$P-auto now_open && ! now_open; check $? "after its restart the answer counts: $P-auto, not the PC ($(said))"
    cut m; w=$(waits 60); check $? "the PC restarts and waits ($w)"
    kpy "rings.after_apply(h('tang'), tgt('tang'), fleet, servers)"; o=$(opens 90); check $? "t1's machine gets its apply: the PC that waited runs by itself ($o)"

    say "-- the other way round: the script of now, a control node of $OLD_REF"
    n=$(KPY_TOP=$L/old answer); [ "$(wc -l < "$L/answer")" = 1 ] && WHO=$P-auto now_open && ! now_open
    check $? "its list counts, and it has no times ($n; $(said))"
    group --stop
    cp "$L/fleet.before-groups" "$L/fleet.yaml"; rm -f "$L/fleet.before-groups"
    unlocked; kiwi unlock "$L/fleet.yaml" $P-m --bind --quiet 2>&1 | sed 's/^/    /'
}

NET_STEPS="net_up agent_keys emergency_start ring_moves giver_alone ring_lost tang_keep tang_off tang_off_away tang_lost data_new data_cut add_page pc_up lookup pc_older pc_cut pc_old_away pc_unbound_cut pc_bound_cut pc_unbind public_up public public_cut public_tang_cut"        # (a network with its control node: net_up first)
STEPS="bound boot_ssh boot_ssh_gone boot_ssh_way boot_ssh_switch automatic on_demand data_locked unlock_disk twice tang_cut tang_alone lists peers planned pause person fallback not_sent two two_proof two_rotate rotate rotate_one removed data_disk groups"

# ---- a data disk of the machine (docs/design/disks.md): a third disk, in LUKS with its LUKS password, in its role's table as the
# role writes it; the network's settings name it. Its binding is made by data_disks, as an apply makes it
DD=/dev/disk/by-id/virtio-kiwidata
kids_of() {     # DEVICE on the machine: the keys its Clevis bindings are made with (each Tang JWE's kid)
    on $M "python3 -c '
import base64, json, subprocess
meta = json.loads(subprocess.run([\"cryptsetup\", \"luksDump\", \"--dump-json-metadata\", \"$1\"], capture_output=True, text=True).stdout)
def b64(x): return base64.urlsafe_b64decode(x + \"=\" * (-len(x) % 4))
kids = []
def walk(jwe):
    h = json.loads(b64(jwe.split(\".\")[0]))
    if h.get(\"kid\"): kids.append(h[\"kid\"])
    for inner in ((h.get(\"clevis\") or {}).get(\"sss\") or {}).get(\"jwe\") or []: walk(inner)
for t in meta[\"tokens\"].values():
    if t.get(\"type\") == \"clevis\": walk(t[\"jwe\"][\"protected\"] + \".\")
print(\" \".join(kids))'"
}
header_sum() { on $M "cryptsetup luksDump --dump-json-metadata $DD | sha256sum | head -c 16"; }
data_opens() {  # its data disk opens with what its Tang servers give for it now (clevis luks pass, no LUKS password)
    on $M "s=\$(clevis luks list -d $DD | sed -n 's/^\([0-9]*\): .*/\\1/p' | head -n 1); k=\$(mktemp /run/k.XXXXXX)
        timeout 40 clevis luks pass -d $DD -s \"\$s\" 2>/dev/null | tail -n 1 > \$k; cryptsetup open --test-passphrase --key-file=\$k $DD 2>/dev/null; r=\$?; rm -f \$k; exit \$r"
}
data_disks() { kpy "print(unlock.data_disks(h('m'), tgt('m'), servers=servers).get('/mnt/data'))" | tail -n 1; }
mounts_m() {    # PYTHON-LIST: the machine's data disks in the network's settings (None: none)
    kpy "
import yaml
from kiwiserver import fleettext
text = open(fleet.path).read()
util.write_text(fleet.path, fleettext.put(text, ('hosts', P + '-m', 'mounts'), $1), 0o600)"
}

step_data_disk() {
    say "== A data disk: bound to the machine's own key, left alone while that is silent, on the new keys after a rotation"
    local t n a b w o
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    unlocked
    host "[ -e $D/data.qcow2 ] || qemu-img create -q -f qcow2 $D/data.qcow2 256M
        $V domblklist $P-m | grep -q data.qcow2 || $V attach-disk $P-m $D/data.qcow2 vdc --driver qemu --subdriver qcow2 --targetbus virtio --serial kiwidata --persistent >/dev/null"
    printf '%s\n' "$PW" | on $M 'set -eu; IFS= read -r pw
        for i in $(seq 30); do [ -e '$DD' ] && break; sleep 1; done
        if ! cryptsetup isLuks '$DD'; then k=$(mktemp /run/k.XXXXXX); printf %s "$pw" > $k
            cryptsetup luksFormat -q --type luks2 --pbkdf argon2id --pbkdf-memory 262144 --key-file $k '$DD'; rm -f $k; fi
        umask 077; mkdir -p /etc/kiwi-server/disks
        echo "kiwi-data-mnt-data $(blkid -s UUID -o value '$DD') /mnt/data tang" > /etc/kiwi-server/disks/table'
    check $? "$P-m has a data disk in LUKS, in its role's table"
    mounts_m "['$DD /mnt/data ext4']"
    [ "$(kpy "print(unlock.data_rows(h('m')))")" = "[('/mnt/data', 'tang')]" ]; check $? "its settings name it, bound to its Tang servers"
    a=$(data_disks); [ "$a" = bound ]; check $? "an apply binds it ($a)"
    t=$(thp); [ "$(kids_of $DD)" = "$t" ]; check $? "its binding is to $P-m's own key on t1 (${t:0:12}…), as its system disk's"
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet
    closed_again 90; ! now_open; check $? "On demand: t1 is silent for $P-m now"
    a=$(header_sum); o=$(data_disks); b=$(header_sum)
    [ "$o" = bound ] && [ "$a" = "$b" ]; check $? "an apply while t1 is silent for it: bound, its LUKS header untouched ($o)"
    ! data_opens; check $? "...and what t1 gives for it opens nothing now"
    kiwi rotate "$L/fleet.yaml" ring t1 2>&1 | sed 's/^/    /'
    n=$(thp)
    [ -n "$n" ] && [ "$n" != "$t" ] && [ "$(kids_of $DD)" = "$n" ]; check $? "Rotate keys of t1 while On demand: its data disk is on the new key (${n:0:12}…)"
    ! on $T1 "podman exec kn-tang-t1 sh -c 'ls -d /db/machines/$P-m.old.* /db/.$t.jwk'" >/dev/null 2>&1; check $? "its key before is gone from t1"
    closed_again 30; check $? "t1 is silent for $P-m again after the rotation"
    cut m; w=$(waits 45); check $? "a power cut: it waits ($w)"
    kiwi unlock "$L/fleet.yaml" $P-m --quiet >/dev/null 2>&1; o=$(opens 120); check $? "Unlock disk: it runs ($o)"
    kiwi unlock "$L/fleet.yaml" $P-m --quiet >/dev/null 2>&1
    data_opens; check $? "while its minutes last, the new key opens its data disk"
    # as it was: no data disk, Automatic
    mounts_m None
    on $M "rm -f /etc/kiwi-server/disks/table"
    host "$V detach-disk $P-m vdc --persistent >/dev/null; rm -f $D/data.qcow2"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    unlocked
}

step_rotate() {
    say "== Rotate keys of t1: a new key of its own, its disk bound to it with its LUKS password, the key before gone"
    local t n o
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    unlocked
    t=$(thp)
    kiwi rotate "$L/fleet.yaml" ring t1 2>&1 | sed 's/^/    /'
    n=$(thp)
    [ -n "$n" ] && [ "$n" != "$t" ]; check $? "t1 has a new key for $P-m (${t:0:12}… -> ${n:0:12}…)"
    ! on $T1 "podman exec kn-tang-t1 sh -c 'ls -d /db/machines/$P-m.old.* /db/.$t.jwk'" >/dev/null 2>&1; check $? "its key before is gone from t1, file and link"
    on $T1 "podman exec kn-tang-t1 sh -c 'for k in /db/.*.jwk; do [ -L \"\$k\" ] || [ ! -e \"\$k\" ] || exit 1; done; test -L /db/.$n.jwk'"
    check $? "t1's folder: no hidden general key of before is left, the link of $P-m's own key is there"
    step_bound
    cut m; o=$(opens 150); check $? "a power cut after the rotation: it unlocked by itself ($o)"
}

step_rotate_one() {
    say "== A new Tang key for $P-m alone (rotate tang): its disk bound to it, the key before gone, it opens after a power cut"
    local t n o
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    unlocked
    t=$(thp)
    kiwi rotate "$L/fleet.yaml" tang $P-m 2>&1 | sed 's/^/    /'
    n=$(thp)
    [ -n "$n" ] && [ "$n" != "$t" ]; check $? "t1 has a new key for $P-m (${t:0:12}… -> ${n:0:12}…)"
    ! on $T1 "podman exec kn-tang-t1 sh -c 'ls -d /db/machines/$P-m.old.* /db/.$t.jwk'" >/dev/null 2>&1; check $? "its key before is gone from t1"
    step_bound
    cut m; o=$(opens 150); check $? "a power cut after it: it unlocked by itself ($o)"
}

step_removed() {
    say "== A machine removed: its own keys go from every Tang server, and a new one of its name gets other keys"
    local a b
    a=$(kpy "import hashlib; print(hashlib.sha256(tangkeys.advs(fleet, h('tang'), 't1', ['ghost'])['ghost'].encode()).hexdigest())")
    on $T1 "podman exec kn-tang-t1 test -s /db/machines/ghost.adv"; check $? "t1 made a key for a machine named ghost"
    kpy "print(tangkeys.forget_machine(fleet, servers, 'ghost'))" | sed 's/^/    /'
    ! on $T1 "podman exec kn-tang-t1 sh -c 'ls /db/machines/ghost.*'" >/dev/null 2>&1; check $? "ghost removed: no key of it is left on t1"
    b=$(kpy "import hashlib; tangkeys.forget_heard(); print(hashlib.sha256(tangkeys.advs(fleet, h('tang'), 't1', ['ghost'])['ghost'].encode()).hexdigest())")
    [ -n "$b" ] && [ "$a" != "$b" ]; check $? "a new ghost gets a key of its own, not the removed one's"
    kpy "tangkeys.forget_machine(fleet, servers, 'ghost')" >/dev/null
}

step_bound() {
    say "== its disk bound to a key of its own on its Tang server (unlock.bind, as apply binds it)"
    local t k
    t=$(thp)
    [ -n "$t" ]; check $? "t1 has a key for $P-m (thumbprint ${t:0:12}…)"
    on $T1 "podman exec kn-tang-t1 readlink /db/.$t.jwk" | grep -qx "/dev/shm/kiwi/$P-m.jwk"; check $? "t1 answers for that key only from its memory (/db/.THUMBPRINT.jwk -> /dev/shm/kiwi)"
    # the Clevis binding names the key it was made with (each Tang JWE's kid): the machine's own, never the general one
    k=$(on $M "python3 -c '
import base64, json, subprocess, sys
dev = subprocess.run([\"blkid\", \"-t\", \"TYPE=crypto_LUKS\", \"-o\", \"device\"], capture_output=True, text=True).stdout.split()[0]
meta = json.loads(subprocess.run([\"cryptsetup\", \"luksDump\", \"--dump-json-metadata\", dev], capture_output=True, text=True).stdout)
def b64(x): return base64.urlsafe_b64decode(x + \"=\" * (-len(x) % 4))
kids = []
def walk(jwe):
    h = json.loads(b64(jwe.split(\".\")[0]))
    if h.get(\"kid\"): kids.append(h[\"kid\"])
    for inner in ((h.get(\"clevis\") or {}).get(\"sss\") or {}).get(\"jwe\") or []: walk(inner)
for t in meta[\"tokens\"].values():
    if t.get(\"type\") == \"clevis\": walk(t[\"jwe\"][\"protected\"] + \".\")
print(\" \".join(kids))'")
    [ "$k" = "$t" ]; check $? "its Clevis binding is to that key (kid $k)"
}

# ---- Boot SSH where Tang does it alone (backlog 535): kept until Tang opened the disk at a start, then out with the next apply ----
apply_disk() {  # an apply's own steps for the machine's disk (cmd_apply): the binding, Boot SSH in or out, and what it does when that fails
    kpy "
m = h('$MC')
unlock.forget_images(m)
try:
    unlock.bind(m, tgt('$MC'), servers)
except util.KiwiError as e:
    cli.tang_away(m, tgt('$MC'), servers, e)
print('done' if not m.boot_ssh_failed and not unlock.images_left(m)[0] else 'NOT DONE')" 2>&1 | sed 's/^/    /' | tee "$L/apply-$MC.txt"; tail -n 1 "$L/apply-$MC.txt" | grep -qx ' *done'; }
rings_both() { setm "{'ssh': $1, 'rings': ['t1', 't2']}"; kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; }     # either one opens it
recorded() { kpy "print(unlock.boot_ssh_word(fleet, P + '-$MC')[0] or 'unknown', unlock.takes_password(h('$MC')))"; }     # (its word: unlock.BOOT_SSH)
images_ssh() {  # how many of its kernels' boot systems have the SSH server, of how many; and whether its package is there
    on $M 'n=0 all=0; for f in /boot/initrd.img-*; do all=$((all + 1)); if lsinitramfs "$f" | grep -x usr/sbin/dropbear >/dev/null; then n=$((n + 1)); fi; done
        echo "$n of $all, dropbear-initramfs: $(dpkg-query -W -f="\${db:Status-Status}" dropbear-initramfs 2>/dev/null || echo none)"'; }
there() { local r i; r=$(recorded) i=$(images_ssh); echo "$i; on record: $r"; [[ $i != "0 of"* && $i == *": installed" && $r == "there True" ]]; }
gone() { local r i; r=$(recorded) i=$(images_ssh); echo "$i; on record: $r"; [[ $i == "0 of"* && $i != *": installed" && $r == "gone False" ]]; }
by_tang() { [ "$(kpy "print(remote.run(tgt('$MC'), unlock.OPENED_BY_TANG).decode().split()[:1] or 'no')")" = "['tang']" ]; }
watch_cut() {   # its power cut; whether an SSH server answered at port 2222 before its system came: "SSH at boot" or "no SSH at boot"
    cut $MC
    host "s=; for i in \$(seq 600); do timeout 1 bash -c 'exec 3<>/dev/tcp/$M/2222; head -c 4 <&3' 2>/dev/null | grep -q SSH && s=1
        timeout 1 bash -c 'exec 3<>/dev/tcp/$M/22; head -c 4 <&3' 2>/dev/null | grep -q SSH && break; sleep 0.2; done; [ -n \"\$s\" ] && echo 'SSH at boot' || echo 'no SSH at boot'"
}
tangs() {       # stop|start|back both Tang servers; back: nobody tells them the newest list (the control node, else): silent for 90 s after their
    # start, then by their own (step_tang_alone)
    local a=$1; [ "$a" != back ] || a=start
    on $T1 "podman $a kn-tang-t1 >/dev/null"; on $T2 "podman $a kn-tang-t2 >/dev/null"
    [ "$1" != start ] || { sleep 3; kiwi unlock "$L/fleet.yaml" --settle --quiet; }; }
console_asks() { local i; for i in $(seq 60); do console m 900 | grep -q "Please unlock disk lab-root" && return 0; sleep 2; done; return 1; }
first_bound() { # as a machine that was never bound: no Clevis binding, nothing known of its Boot SSH
    kpy "
from kiwiserver import luks
remote.run(tgt('m'), unlock.UNBIND_SCRIPT, data=luks.current_key(h('m')).encode())
unlock._boot_ssh_is(h('m'), '')
print('bound to', unlock.rings_bound(h('m'), tgt('m')))" | sed 's/^/    /'; }

runs() { up_now || { kiwi unlock "$L/fleet.yaml" $P-m --quiet >/dev/null 2>&1; opens 120 >/dev/null; }; }      # (unlocked waits for the end of its minutes too)

step_boot_ssh() {
    say "== Boot SSH, nobody's choice: there until Tang opened the disk at a start, out with the next apply, then no SSH at boot"
    local o w s
    tangs start; runs; rings_both None; first_bound
    apply_disk; check $? "bound for the first time: the apply is done"
    s=$(there); check $? "Boot SSH is there ($s)"
    apply_disk; s=$(there); check $? "a second apply before any restart: still there ($s)"

    say "-- both Tang servers off at a start"
    tangs stop; cut m; w=$(waits 20); check $? "it waits at Boot SSH ($w)"
    console_asks; check $? "...and at its console"
    kiwi unlock "$L/fleet.yaml" $P-m --manual 2>&1 | sed 's/^/    /'; o=$(opens 90); check $? "its LUKS password over Boot SSH: it runs ($o)"
    tangs start
    ! by_tang; check $? "that start does not count as Tang's"
    apply_disk; s=$(there); check $? "an apply with both Tang servers back: Boot SSH stays ($s)"

    say "-- a start that Tang opens"
    s=$(watch_cut); o=$(opens 150) && [ "$s" = "SSH at boot" ]; check $? "a power cut: it unlocked by itself ($o), $s"
    by_tang; check $? "the machine says that Clevis opened it"
    apply_disk; check $? "the next apply is done"
    s=$(gone); check $? "Boot SSH is out of every kernel's boot system ($s)"
    ! on $M "ls -d /etc/dropbear/initramfs /etc/kiwi-server/boot-relay /etc/initramfs-tools/*/*relay* 2>/dev/null" | grep .; check $? "its login keys and its host key are gone from the disk"
    s=$(watch_cut); o=$(opens 150) && [ "$s" = "no SSH at boot" ]; check $? "a power cut: Tang unlocked it again ($o), $s"
    apply_disk; s=$(gone); check $? "one more apply: nothing comes back ($s)"
}

step_boot_ssh_gone() {
    say "== Boot SSH out and no Tang server: it waits, is shown, and opens once they are back or by its password at its console"
    local o s t0
    kpy "cli.change_state(fleet, lambda st: st.setdefault('applied', {}).__setitem__(P + '-m', __import__('time').time()))"
    s=$(gone); check $? "Boot SSH is out ($s)"
    tangs stop; cut m; console_asks; check $? "it asks for its LUKS password at its console"
    sleep 45; ! up_now && ! boot_waits; check $? "45 s later it waits, and nothing answers at Boot SSH's port"
    kiwi status "$L/fleet.yaml" $P-m --porcelain 2>/dev/null | python3 -c "
import json, sys
p = [x['text'] for h in json.load(sys.stdin)['hosts'] for x in h['problems']]
print('    status: ' + ' | '.join(p)); sys.exit('may wait for its Tang servers' not in ' '.join(p))"; check $? "the status says that it may wait for its Tang servers"
    kiwi unlock "$L/fleet.yaml" $P-m --quiet 2>&1 | sed 's/^/    /' | tee "$L/said.txt"; grep -q "LUKS password at its screen" "$L/said.txt"; check $? "Unlock disk says where the password goes"
    tangs back; t0=$(date +%s); o=$(opens 240); check $? "the Tang servers are back: it runs $(($(date +%s) - t0)) s later, nobody did anything ($o)"

    say "-- On demand: it asks in vain, unlock --all names it"
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet; closed_again 90
    cut m; console_asks; sleep 20; ! up_now; check $? "On demand, a power cut: it waits"
    mkdir -p "$L/reports"; kpy "
from kiwiserver import facts
print(remote.run(tgt('tang'), facts.SCRIPT).decode(errors='replace'))" > "$L/reports/$P-tang.txt"      # (what t1's machine agent reports)
    REPORTS=$L/reports kiwi unlock "$L/fleet.yaml" --all 2>&1 | sed 's/^/    /' | tee "$L/said.txt"
    grep -q "$P-m" "$L/said.txt"; check $? "unlock --all takes it"
    o=$(opens 90); check $? "...and it runs ($o)"

    say "-- no Tang server, its LUKS password at the console"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    tangs stop; cut m; console_asks; host "printf '%s\n' '$PW' > $D/m.keys"; o=$(opens 120); check $? "typed at its console: it runs ($o)"
    tangs start; apply_disk; s=$(gone); check $? "an apply after it: Boot SSH does not come back for that ($s)"
}

step_boot_ssh_way() {
    say "== A new binding: new Tang keys, and Tang servers at another address"
    local o s n t
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; runs
    s=$(gone); check $? "Boot SSH is out ($s)"
    t=$(thp); kiwi rotate "$L/fleet.yaml" ring t1 2>&1 | sed 's/^/    /'; n=$(thp)
    [ -n "$n" ] && [ "$n" != "$t" ] && s=$(gone); check $? "new keys on t1 at the same address: Boot SSH stays out ($s)"
    s=$(watch_cut); o=$(opens 150); check $? "a power cut: the new key opened it ($o), $s"
    say "-- t1 at another address"
    on $T1 "ip addr add $N.12/24 dev \$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)"
    setm "{'via': {'t1': 'http://$N.12:7500'}}"
    apply_disk; s=$(there); check $? "bound to the new address: Boot SSH is back first ($s)"
    grep -n "Boot SSH is back" "$L/apply-m.txt" >/dev/null; check $? "...and the apply says so"
    s=$(watch_cut); o=$(opens 150) && [ "$s" = "SSH at boot" ]; check $? "a power cut: it unlocked by itself ($o), $s"
    apply_disk; s=$(gone); check $? "the next apply takes it out ($s)"
    setm "{'via': None}"; apply_disk; s=$(there); check $? "back to the address before: Boot SSH is there until the next start ($s)"
    t=$(thp); kiwi rotate "$L/fleet.yaml" ring t1 2>&1 | sed 's/^/    /'; n=$(thp)
    apply_disk; [ "$n" != "$t" ] && s=$(there); check $? "new keys on t1 while Boot SSH is there: it waits for the next start ($s)"
    cut m; o=$(opens 150); apply_disk; s=$(gone); check $? "a start by the new key ($o), an apply: out ($s)"
}

step_boot_ssh_switch() {
    say "== A person's switch: On comes back and works, Off is gone at once"
    local o w s
    runs; rings_both True
    apply_disk; s=$(images_ssh); [[ $s != "0 of"* ]]; check $? "switched on: it is back ($s)"
    cut m; o=$(opens 150); by_tang; check $? "a start that Tang opened ($o)"
    apply_disk; s=$(images_ssh); [[ $s != "0 of"* ]]; check $? "switched on, an apply after it leaves it there ($s)"
    tangs stop; cut m; w=$(waits 20); check $? "both Tang servers off: it waits at Boot SSH ($w)"
    kiwi unlock "$L/fleet.yaml" $P-m --manual 2>&1 | sed 's/^/    /'; o=$(opens 90); check $? "its LUKS password over Boot SSH: it runs ($o)"
    setm "{'ssh': False}"; apply_disk; s=$(gone); check $? "switched off, the Tang servers still away, a start that Tang did not open: gone at once ($s)"
    tangs start; s=$(watch_cut); o=$(opens 150) && [ "$s" = "no SSH at boot" ]; check $? "a power cut: Tang unlocked it ($o), $s"
    setm "{'ssh': True, 'rings': ['t1']}"; apply_disk; s=$(images_ssh); [[ $s != "0 of"* ]]; check $? "the lab as it was: t1 alone, Boot SSH on ($s)"
}

# ---- the same on Fedora CoreOS (its boot system: dracut, sshd; Clevis's word from the journal) --------------------------------------
core_up() {     # the disk image's first start with an Ignition file as an install has it: its root in LUKS, bound to its own key on t1
    host "$V dominfo $P-core" >/dev/null 2>&1 && return 0
    host "test -f /mnt/nvme_2tb/share/virt/kiwi-lab/fcos.qcow2" || { say "FAIL no Fedora CoreOS image on $VMHOST"; return 1; }
    kpy "
import yaml
raw = yaml.safe_load(open(fleet.path))
raw['hosts'][P + '-core'] = {'role': 'node', 'target': 'coreos', 'unlock': {'rings': ['t1'], 'at_boot': 'automatic'},
                             'network': {'address': '$C/24', 'gateway': '$N.1', 'dhcp': False, 'dns': ['$N.1']}}
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)" || return 1
    kpy "
import json
from kiwiserver.targets.coreos import boot
c = h('core')
pin, = unlock.pins(c, servers)
clevis = {'threshold': 1, 'tang': [{'url': pin['url'], 'thumbprint': pin['thp'], 'advertisement': pin['adv'] if isinstance(pin['adv'], str) else json.dumps(pin['adv'])}]}
disk = '/dev/disk/by-partlabel/root'
print(json.dumps({
    'ignition': {'version': '3.4.0'}, 'kernelArguments': {'shouldExist': boot.boot_network_kargs(c)},
    'passwd': {'users': [{'name': 'core', 'sshAuthorizedKeys': c.ssh_keys()}]},
    'systemd': {'units': [{'name': 'zincati.service', 'mask': True}]},        # (no OS update of its own meanwhile)
    'storage': {'luks': [{'name': 'root', 'label': 'luks-root', 'device': disk, 'wipeVolume': True, 'discard': True, 'clevis': clevis}],
                'filesystems': [{'device': '/dev/mapper/root', 'format': 'xfs', 'label': 'root', 'wipeFilesystem': True}],
                'files': [{'path': '/etc/hostname', 'mode': 420, 'contents': {'source': 'data:,' + c.name}}]}}))" > "$L/core.ign" || return 1
    kiwi unlock "$L/fleet.yaml" --settle --quiet
    ssh-keygen -q -R "$C" -f "$L/secrets/known_hosts" >/dev/null 2>&1
    room 5 || { say "FAIL no room for $P-core on $VMHOST"; return 1; }
    host "cat > $D/core.ign && chmod 0644 $D/core.ign" < "$L/core.ign"
    host "set -e; cd $D; cp --reflink=auto /mnt/nvme_2tb/share/virt/kiwi-lab/fcos.qcow2 core.qcow2; qemu-img resize -q core.qcow2 20G
        virt-install --connect qemu:///system --name $P-core --memory 5120 --vcpus $CPUS --cpu host-passthrough --boot uefi --import \
            --disk path=$D/core.qcow2,bus=virtio --osinfo linux2022 --graphics none --noautoconsole --network network=$NET,model=virtio \
            --sysinfo type=fwcfg,entry0.name=opt/com.coreos/config,entry0.file=$D/core.ign --serial unix,path=$D/core.serial,mode=bind >/dev/null
        setsid nohup python3 $D/con.py $D/core.serial $D/core.console $D/core.keys >/dev/null 2>&1 < /dev/null & echo \$! > $D/core.con.pid" \
        || { say "FAIL the VM $P-core"; return 1; }
    answers $C 600 || { say "FAIL $P-core does not answer at $C"; console core 2500; return 1; }
    # (the Ignition file is read at the first start only)
    host "cd $D; $V dumpxml --inactive $P-core > core.xml; python3 -c 'import re, sys; p = sys.argv[1]; s = open(p).read()
open(p, \"w\").write(re.sub(r\"\\s*<sysinfo type=.fwcfg.>.*?</sysinfo>\", \"\", s, flags=re.S))' core.xml; $V define core.xml >/dev/null; rm -f core.xml core.ign"
    say "$P-core runs at $C ($(host "cat /mnt/nvme_2tb/share/virt/kiwi-lab/fcos.version"))"
}
core_ssh() {    # booted|next: does its boot system have the SSH server? The booted one by its image, the next one by what rpm-ostree makes it with
    [ "$1" = booted ] || { on $C "rpm-ostree status --jsonpath '\$.deployments[0]' | tr -d ' \n' | grep -E 'dracut-sshd|kiwi-boot-unlock' >/dev/null && echo ssh || echo none"; return; }
    on $C "b=\$(sed -n 's/^BOOT_IMAGE=([^)]*)\([^ ]*\)\/vmlinuz.*/\1/p' /proc/cmdline); lsinitrd /boot\$b/initramfs-*.img > /run/initrd.txt && [ -s /run/initrd.txt ] || exit 1
        if grep -E 'root/.ssh/authorized_keys|kiwi-boot-unlock' /run/initrd.txt >/dev/null; then echo ssh; else echo none; fi"; }
core_restart() { local b; b=$(on $C "cat /proc/sys/kernel/random/boot_id"); on $C "systemctl reboot" >/dev/null 2>&1; local i
    for i in $(seq 100); do sleep 3; [ -n "$(on $C "cat /proc/sys/kernel/random/boot_id" 2>/dev/null | grep -v "$b")" ] && return 0; done; return 1; }

step_core() {
    say "== Fedora CoreOS: Boot SSH until Tang opened the disk at a start, then out; a rollback brings it back, the next apply takes it out"
    local MC=core s
    core_up || { check 1 "the machine $P-core"; return 1; }
    if [[ $(recorded) == "unknown"* ]]; then
        apply_disk; check $? "its first apply is done"
        s=$(recorded); [ "$s" = "install True" ] && [ "$(core_ssh next)" = ssh ]; check $? "Boot SSH is in the boot system of its next start (on record: $s)"
        cut core; answers $C 300; [ "$(core_ssh booted)" = none ]; check $? "a power cut: it started with the deployment of before"
        s=$(recorded); apply_disk; [ "$s $(recorded)" = "install True install True" ] && [ "$(core_ssh next)" = ssh ]; check $? "...and the next apply does not take Boot SSH for there"
        core_restart; check $? "a restart: Tang unlocked it"
    fi
    [ "$(core_ssh booted)" = ssh ] && by_tang; check $? "...started with Boot SSH there, and its journal says that Clevis opened it"
    apply_disk; s=$(recorded); [ "$s" = "there True" ]; check $? "the next apply confirms it (on record: $s)"
    apply_disk; s=$(recorded); [ "$s" = "out True" ] && [ "$(core_ssh next)" = none ]; check $? "one more takes it out of its next start (on record: $s)"
    core_restart; check $? "a restart: Tang unlocked it"
    [ "$(core_ssh booted)" = none ] && by_tang; check $? "...without an SSH server in its boot system"
    apply_disk; s=$(recorded); [ "$s" = "gone False" ] && [ "$(core_ssh next)" = none ]; check $? "one more apply changes nothing (on record: $s)"
    say "-- the deployment of before, back after a rollback"
    on $C "rpm-ostree status | grep -E '^ *(●|ostree|Initramfs|LayeredP|Version)'" | sed 's/^/    /'
    on $C "rpm-ostree rollback" >/dev/null 2>&1; core_restart; check $? "rolled back, a restart: Tang unlocked it"
    s=$(core_ssh booted); say "     its boot system: $s"
    apply_disk; s=$(core_ssh next); [ "$s" = none ]; check $? "the next apply takes it out of its next start again ($s)"
}

bound_urls() { on "$1" "for d in \$(blkid -t TYPE=crypto_LUKS -o device); do clevis luks list -d \$d; done" | grep -o 'http://[0-9.:]*' | sort -u | tr '\n' ' '; }
control_round() {       # the control node's look at the machine and its round for bindings (Control.bind_tick), the task it starts run to its end
    kiwi status "$L/fleet.yaml" "$P-$MC" --porcelain > "$L/status.json" 2>/dev/null
    kpy "
import json, time
from kiwiserver import control
c = control.Control(fleet.path, kiwi_cmd=['bash', '$top/bin/kiwi-server'], run_dir='$L/run')
c.locked = c.store.locked       # (this lab keeps its secrets in plain files)
c.status = lambda: json.load(open('$L/status.json'))
c._tang_there = lambda places: any(remote._through_jump(a, p, 3) for a, p in places)      # (asked from the VM host: this container has no network)
jid = c.bind_tick()
if jid is None:
    print('no task')
    sys.exit(0)
for _ in range(900):
    job = c.job(jid)
    if job['state'] not in ('running', 'waiting'): break
    time.sleep(1)
print('\n'.join(c._log_lines(job)[-12:])); print(job['state'])" 2>&1 | sed 's/^/    /' | tee "$L/round.txt"; tail -n 1 "$L/round.txt" | grep -qx ' *ok'; }

step_core_way() {
    say "== Fedora CoreOS: a new way to its Tang server while Boot SSH is only staged, a power cut before the restart"
    local MC=core s old new b
    core_up || { check 1 "the machine $P-core"; return 1; }
    on $T1 "ip addr show | grep -q ' $N.12/' || ip addr add $N.12/24 dev \$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)"
    old=$(bound_urls $C); case $old in *"$N.12:"*) new="http://$N.10:7500 "; b="{'via': None}" ;; *) new="http://$N.12:7500 "; b="{'via': {'t1': 'http://$N.12:7500'}}" ;; esac
    say "     bound to $old(on record: $(recorded)), its settings say $new now"
    [ "$(core_ssh booted) $(core_ssh next)" = "none none" ]; check $? "it runs without Boot SSH, and none is staged"
    setm "$b"
    apply_disk; check $? "the apply is done"
    s=$(recorded); [ "$s" = "replace True" ] && [ "$(core_ssh next)" = ssh ] && [ "$(bound_urls $C)" = "$old" ]; check $? "Boot SSH is staged, the old binding is left (on record: $s, bound to $(bound_urls $C))"
    cut core; answers $C 300 && by_tang; check $? "a power cut before the restart: the old binding opened it"
    [ "$(core_ssh booted)" = none ] && [ "$(bound_urls $C)" = "$old" ]; check $? "...started with the deployment of before, without Boot SSH, still bound to $(bound_urls $C)"
    control_round; s=$(recorded); [ "$s" = "replace True" ] && [ "$(core_ssh next)" = ssh ] && [ "$(bound_urls $C)" = "$old" ]
    check $? "the control node's round: Boot SSH staged once more, the old binding left (on record: $s)"
    core_restart && by_tang; check $? "a restart: the old binding opened it"
    [ "$(core_ssh booted)" = ssh ] && [ "$(bound_urls $C)" = "$old" ]; check $? "...with Boot SSH in its boot system, bound to $(bound_urls $C)"
    control_round; check $? "the control node's round after it has its task done"
    s=$(recorded); [ "$s" = "there True" ] && [ "$(bound_urls $C)" = "$new" ]; check $? "bound to $(bound_urls $C)alone, Boot SSH on record as there ($s)"
    cut core; answers $C 300 && by_tang; check $? "a power cut: the new binding opened it"
    apply_disk; s=$(recorded); [ "$s" = "out True" ] && [ "$(core_ssh next)" = none ]; check $? "the next apply takes Boot SSH out of its next start (on record: $s)"
    core_restart && by_tang && [ "$(core_ssh booted)" = none ]; check $? "a restart: Tang opened it, no SSH server in its boot system"
    control_round; s=$(recorded); [ "$s" = "gone False" ]; check $? "the control node's round notes that it is out (on record: $s)"
}

step_core_index() {
    say "== Fedora CoreOS: what rpm-ostree answers for each deployment (booted_state and os_back_ssh go by it)"
    local a n
    a=$(on $C 'for n in 0 1 2 3; do rpm-ostree status --jsonpath "\$.deployments[$n]" 2>/dev/null | tr -d " \n" | grep -oE "^\[\]\$|^\[\{|\"(staged|booted)\":(true|false)" | tr "\n" " "; echo; done')
    sed 's/^/    /' <<<"$a"
    n=$(on $C "ostree admin status | grep -c '^[* ] [^ ]'")
    [ "$(grep -c '^\[{ .*"booted"' <<<"$a")" = "$n" ] && [ "$(grep -c '"booted":true' <<<"$a")" = 1 ] && [ "$(sed -n "$((n + 1))p" <<<"$a")" = "[] " ]
    check $? "$n deployments, each index an array of one, one of them booted, and [] past the last"
    on $C "$(kpy "from kiwiserver.targets.coreos import boot; print(boot.NEXT_DEPLOYMENT)")
echo \"next: \$(deployment_state \"\$(next_deployment)\"); running, without a sum: \$(booted_state); with one: \$(booted_state 0123)\"" | sed 's/^/    /'
}

step_automatic() {
    say "== Automatic: unlocks without a person after every restart, a power cut too"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    always; check $? "t1 answers for $P-m after every restart (its list)"
    unlocked; cut m
    local o; o=$(opens 150); check $? "a power cut: it unlocked by itself ($o)"
    asked 200; check $? "t1's log: its boot system asked for its own key, which is in the memory"
    ! tang_asks | grep -q "$P-m,"; check $? "t1's machine does not report it as one that asked in vain (its emergency key is out: not counted)"
}

# A disposable image file inside the guest. Only the new file gets a LUKS header. A loop device presents
# it as a data disk, including at the next boot. The read-only test image holds one file called proof.
data_up() {
    local uuid
    uuid=$(printf '%s' "$PW" | on $M 'set -eu
        test ! -e /etc/kiwi-server/disks/table
        test ! -e /etc/systemd/system/kiwi-data-disks.service
        test ! -e /usr/local/sbin/kiwi-data-disks
        test ! -e /dev/mapper/kiwi-data-mnt-data
        umask 077; mkdir /var/lib/kiwi-lab-data /mnt/data
        cd /var/lib/kiwi-lab-data; truncate -s 64M volume.img
        test -f volume.img
        cryptsetup luksFormat -q --type luks2 --luks2-metadata-size 64k --luks2-keyslots-size 16646144 --sector-size 512 --pbkdf argon2id --pbkdf-memory 262144 --key-file=- volume.img      # (as luks.FORMAT_OPTIONS; an ISO does not mount on sectors of 4096)
        dev=$(losetup --find --show volume.img)
        udevadm settle
        uuid=$(cryptsetup luksUUID "$dev")
        mkdir -p /etc/kiwi-server/disks
        echo "kiwi-data-mnt-data $uuid /mnt/data tang" > /etc/kiwi-server/disks/table
        echo "$uuid"') || return 1
    [[ $uuid =~ ^[0-9a-f-]{36}$ ]] && mounts_m "['UUID=$uuid /mnt/data']" && [ "$(data_disks)" = bound ] || return 1
    on $M "clevis luks unlock -d /dev/disk/by-uuid/$uuid -n kiwi-data-mnt-data" || return 1
    (set -o pipefail; host "cd $D && echo kiwi-data > proof && xorriso -as mkisofs -quiet -o - -r -J proof" |
        on $M 'set -e
            dev=$(losetup -j /var/lib/kiwi-lab-data/volume.img | cut -d: -f1)
            test -b "$dev" && cryptsetup status kiwi-data-mnt-data | grep -qw "$dev" || exit 1
            cat > /dev/mapper/kiwi-data-mnt-data
            echo "/dev/mapper/kiwi-data-mnt-data /mnt/data iso9660 ro,nofail,x-systemd.device-timeout=5s 0 0 # kiwi-lab" >> /etc/fstab
            mount /mnt/data; grep -qx kiwi-data /mnt/data/proof') || return 1
    kpy "remote.run(tgt('m'), 'set -e\nsbin=/usr/local/sbin\n' + '\n'.join(rolesmod._opener_lines()) + '''
mkdir /etc/systemd/system/kiwi-data-disks.service.d
printf '%s\n' '[Service]' 'ExecStartPre=/usr/sbin/losetup --find --nooverlap /var/lib/kiwi-lab-data/volume.img' > /etc/systemd/system/kiwi-data-disks.service.d/lab.conf
systemctl daemon-reload
systemctl enable -q kiwi-data-disks.service
sync
''')"
}
data_down() {
    on $M 'set -e; if systemctl cat kiwi-data-disks.service >/dev/null 2>&1; then systemctl disable --now kiwi-data-disks.service; fi
        if mountpoint -q /mnt/data; then umount /mnt/data; fi
        if [ -e /dev/mapper/kiwi-data-mnt-data ]; then cryptsetup close kiwi-data-mnt-data; fi
        image=/var/lib/kiwi-lab-data/volume.img
        losetup -j "$image" | cut -d: -f1 | xargs -r losetup -d
        sed -i "/ # kiwi-lab$/d" /etc/fstab
        rm -f /etc/systemd/system/kiwi-data-disks.service.d/lab.conf /etc/systemd/system/kiwi-data-disks.service
        rm -f /usr/local/sbin/kiwi-data-disks /run/kiwi-server/data-disks /etc/kiwi-server/disks/table "$image"
        [ ! -d /etc/systemd/system/kiwi-data-disks.service.d ] || rmdir /etc/systemd/system/kiwi-data-disks.service.d
        rmdir /var/lib/kiwi-lab-data /mnt/data
        systemctl daemon-reload' && mounts_m None
}

data_job() {    # ok|failed: the control node's own unlock of the data disks after a report of the machine: one job, that ends so, and no second one
    kpy "
import time
from kiwiserver import control, facts
c = control.Control(fleet.path, kiwi_cmd=['$top/bin/kiwi-server'], run_dir='$L/run')
c.locked = c.store.locked     # This lab keeps its secrets in plain files.
target = tgt('m')
boot = remote.run(target, 'cat /proc/sys/kernel/random/boot_id').decode().strip()
body = remote.run(target, facts.SCRIPT)
assert facts.parse(body.decode(errors='replace'))['data_disks'] == [dict(at='/mnt/data', state='locked', way='tang')]
now = int(time.time())
c._reported_boot(h('m').name, now, now, boot, body)
job, = c.data_tick()
for _ in range(120):
    result = c.job(job)
    if result['state'] not in ('running', 'waiting'): break
    time.sleep(1)
assert result['state'] == '$1', c._log_lines(result)
assert not c.data_tick()"
}
data_said() {   # the data disk service's word on the disk, within 90 s
    on $M "for i in \$(seq 90); do grep -qx '/mnt/data $1 tang' /run/kiwi-server/data-disks 2>/dev/null && exit 0; sleep 1; done; exit 1"; }
data_warns() {  # its status names the locked data disk, with Unlock disk as the button
    kiwi status "$L/fleet.yaml" $P-m --porcelain 2>/dev/null > "$L/status.json"
    kpy "
import json
from kiwiserver import facts
got = [p for x in json.load(open('$L/status.json'))['hosts'] for p in x['problems'] if p['key'] == 'data-disk']
print([(p['text'], [a['label'] for a in facts.actions(p['key'])]) for p in got])"; }
data_key() {    # FROM TO: the data disk's LUKS password, test values
    printf '%s\n%s\n' "$1" "$2" | on $M 'set -e; umask 077; IFS= read -r a; IFS= read -r b; o=$(mktemp /run/k.XXXXXX) n=$(mktemp /run/k.XXXXXX); printf %s "$a" > $o; printf %s "$b" > $n
        cryptsetup luksChangeKey --batch-mode --key-file=$o "$(losetup -j /var/lib/kiwi-lab-data/volume.img | cut -d: -f1)" $n; rm -f $o $n'; }

step_data_locked() {
    say "== A data disk that does not open after a start a person opened: tried once, a warning with Unlock disk, and that opens it"
    local s
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; runs
    data_up || { check 1 "The lab could not prepare the encrypted data disk."; return 1; }
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet; closed_again 90
    cut m; waits 10 >/dev/null; kiwi unlock "$L/fleet.yaml" $P-m --manual >/dev/null 2>&1; opens 120 >/dev/null && data_said locked
    check $? "its LUKS password over Boot SSH started $P-m, its data disk stays locked"
    s=$(data_warns); [[ $s == *"/mnt/data is locked"*"Unlock disk"* ]]; check $? "its status warns ($s)"
    data_key "$PW" "${PW}x"; data_job failed; check $? "its LUKS password is another one: the control node tries it once, and not again at this start"
    s=$(data_warns); [[ $s == *"/mnt/data is locked"*"Unlock disk"* ]]; check $? "the warning stays ($s)"
    data_key "${PW}x" "$PW"; kiwi unlock "$L/fleet.yaml" $P-m --data 2>&1 | sed 's/^/    /'
    on $M 'grep -qx kiwi-data /mnt/data/proof'; check $? "the password right again, Unlock disk: its file is readable"
    s=$(data_warns); [ "$s" = "[]" ]; check $? "the warning is gone ($s)"
    data_down; check $? "The lab detached the data disk."
}

step_on_demand() {
    say "== On demand: it waits, and the Tang host reports that it asked in vain"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    unlocked
    data_up || { check 1 "The lab could not prepare the encrypted data disk."; return 1; }
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet
    ! always; check $? "t1 no longer answers for it after a restart; nothing on its disk changed"
    unlocked; cut m
    local w; w=$(waits 75); check $? "a power cut: it waits at boot ($w, 75 s)"
    asked 404; check $? "t1's log: its boot system asked for its own key, which is out of the memory"
    tang_asks > "$L/asks.txt"; grep -q "t1 $P-m," "$L/asks.txt"; check $? "t1's machine reports $P-m as one that asked in vain ($(cat "$L/asks.txt"))"
    kiwi unlock "$L/fleet.yaml" $P-m --manual && opens 120 && ! now_open
    check $? "The LUKS password started $P-m while t1 stayed closed."
    on $M 'for i in $(seq 90); do
        grep -qx "/mnt/data locked tang" /run/kiwi-server/data-disks 2>/dev/null && exit 0
        sleep 1
    done; exit 1'
    check $? "The data disk service found the disk locked."
    data_job ok
    check $? "The control node saw the locked data disk and opened it once."
    on $M 'findmnt -rn -S /dev/mapper/kiwi-data-mnt-data -M /mnt/data && grep -qx kiwi-data /mnt/data/proof' && ! now_open
    check $? "The file on the mounted data disk is readable while t1 is still closed."
    data_down; check $? "The lab detached the data disk."
}

step_unlock_disk() {
    say "== Unlock disk: it opens within seconds, its minutes end and it is closed again"
    boot_waits || { cut m; waits 10 >/dev/null; }
    local t0 o; t0=$(date +%s)
    kiwi unlock "$L/fleet.yaml" $P-m --minutes 1 2>&1 | sed 's/^/    /'
    o=$(opens 60); check $? "Unlock disk: it runs $(($(date +%s) - t0)) s after the click"
    asked 200 1m; check $? "...by Tang: its boot system asked t1 for its key, which was in the memory"
    closed_again 150; check $? "the minute is over: its key is out of t1's memory again"
    # (the minute's end is noted beside the key, and t1's own timer of every minute may take the key out a few seconds before
    # the minutes' timer fires: that one goes once it ran)
    r=1; for i in $(seq 0 10); do
        on $T1 "systemctl list-units --all --plain --no-legend 'kiwi-tang-kn-tang-t1-$P-m*'" | grep -q . || { r=0; break; }; sleep 3
    done
    check $r "no timer of it is left on t1 (after $((i * 3)) s more)"
    cut m; w=$(waits 60); check $? "a power cut after the minutes: it waits again ($w)"
}

step_twice() {
    say "== Unlock disk twice in a row, pressed while it runs: it unlocks at its next start"
    unlocked
    kiwi unlock "$L/fleet.yaml" $P-m --minutes 2 2>&1 | sed 's/^/    /'
    kiwi unlock "$L/fleet.yaml" $P-m --minutes 2 2>&1 | sed 's/^/    /'
    [ "$(on $T1 "systemctl list-timers --all --plain --no-legend 'kiwi-tang-kn-tang-t1-$P-m*'" | wc -l)" = 1 ]; check $? "one timer for its minutes on t1, not two"
    now_open; check $? "t1 answers for it now"
    cut m; o=$(opens 120); check $? "a power cut within the minutes: it unlocked by itself ($o)"
    closed_again 180; check $? "...and closed again when the minutes were over"
}

step_tang_cut() {
    say "== A power cut of the Tang host inside the minutes ends them"
    unlocked
    kiwi unlock "$L/fleet.yaml" $P-m --minutes 10 --quiet >/dev/null 2>&1
    now_open; check $? "Unlock disk: t1 answers for it for 10 minutes"
    local b0; b0=$(on $T1 "cat /proc/sys/kernel/random/boot_id")
    cut tang; sleep 5
    for i in $(seq 40); do on $T1 "curl -sf -o /dev/null http://127.0.0.1:7500/adv" 2>/dev/null && break; sleep 3; done
    [ "$(on $T1 "cat /proc/sys/kernel/random/boot_id")" != "$b0" ] && said | grep -q " n:" && ! now_open
    check $? "t1's machine started again and its Tang server answers: its memory is empty, its key is not there"
    cut m; w=$(waits 75); check $? "a power cut of $P-m inside its 10 minutes: it waits ($w)"
}

step_tang_alone() {
    say "== A Tang host that starts and hears nobody: silent for 90 s, then by its own list (confirmed within a day)"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; unlocked
    local b0 t0; b0=$(on $T1 "cat /proc/sys/kernel/random/boot_id")
    cut tang; t0=$(date +%s); sleep 5
    for i in $(seq 40); do on $T1 "curl -sf -o /dev/null http://127.0.0.1:7500/adv" 2>/dev/null && break; sleep 3; done
    [ "$(on $T1 "cat /proc/sys/kernel/random/boot_id")" != "$b0" ] && said | grep -q "^silent"
    check $? "t1 started again ($(($(date +%s) - t0)) s after its power cut): silent, it waits for the newest list"
    cut m
    o=$(opens 240); check $? "$P-m (Automatic) cut too: it unlocked once t1 went by its own list, $(($(date +%s) - t0)) s after t1's cut ($o)"
    on $T1 "journalctl -u kiwi-tang-keys.service --no-pager -o cat | grep 'by its own list' | tail -n 1" | sed 's/^/    /'
}

step_lists() {
    say "== The lists are numbered and signed: an older or unsigned one is refused"
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet          # (its list without the machine: the forged ones name it)
    local n; n=$(said | sed -n 's/.* n:\([0-9]*\).*/\1/p')
    [ -n "$n" ] && [ "$n" -gt 0 ]; check $? "t1 has list number $n"
    kpy "
import os
key = open(os.path.join(os.path.dirname(fleet.path), 'secrets/agent-tang.key')).read().strip()
lines = [tangkeys.line(key, P + '-tang', 'kn-tang-t1', $n - 1, [P + '-m']),                   # older, signed
         'tang %s-tang kn-tang-t1 %d %s-m %s' % (P, $n + 1, P, '0' * 64)]                     # newer, not signed
util.write_text(os.path.join(os.path.dirname(fleet.path), 'take.txt'), '\n'.join(lines) + '\n', 0o600)"
    on $T1 "cat > /run/take.txt; /usr/local/sbin/kiwi-tang-keys take /run/take.txt; rm -f /run/take.txt" < "$L/take.txt" 2>&1 | sed 's/^/    /'
    [ "$(said | sed -n 's/.* n:\([0-9]*\).*/\1/p')" = "$n" ] && ! always; check $? "t1 keeps list $n: the older one and the unsigned newer one were refused"
    kpy "
import os
key = open(os.path.join(os.path.dirname(fleet.path), 'secrets/agent-tang.key')).read().strip()
util.write_text(os.path.join(os.path.dirname(fleet.path), 'take.txt'), tangkeys.line(key, P + '-tang', 'kn-tang-t1', $n + 1, [P + '-m']) + '\n', 0o600)"
    on $T1 "cat > /run/take.txt; /usr/local/sbin/kiwi-tang-keys take /run/take.txt; rm -f /run/take.txt" < "$L/take.txt"
    always; check $? "a newer signed one is taken"
    kiwi unlock "$L/fleet.yaml" --settle --quiet
    ! always && [ "$(said | sed -n 's/.* n:\([0-9]*\).*/\1/p')" -gt $((n + 1)) ]
    check $? "the control node's list again: settle counted on above the number t1 had"
}

step_peers() {
    say "== A Tang host that starts while the control node is away takes its newest list from the other Tang host of its site"
    on $T1 "systemctl is-active -q kiwi-tang-lists.socket" && on $T2 "systemctl is-active -q kiwi-tang-lists.socket"
    check $? "each Tang host gives out the lists it holds for the other one (kiwi-tang-lists.socket)"
    on $T2 "grep -qx 'peers=\"$T1\"' /etc/kiwi-server/tang-keys.conf"; check $? "...to $P-tang alone (t2's settings name its address)"
    ! host "timeout 5 bash -c 'exec 3<>/dev/tcp/$T2/7591; head -c 64 <&3' 2>/dev/null" | grep -q .
    check $? "...and the VM host, no Tang host of the site, gets nothing there"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; unlocked
    always; check $? "t1 answers for $P-m after every restart ($(said))"
    host "$V destroy $P-tang >/dev/null 2>&1"
    # a change while t1 is off. The control node numbers t1's new list, and with every answer to t2's report gives it to t2
    # (control.tang_lines): the drill has no control node, so it gives t2 that answer as the agent there hands it on
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet 2>&1 | sed 's/^/    /'
    kpy "
key = open('$L/secrets/agent-tang.key').read().strip()
names = tangkeys.allowed(fleet, 't1', False)
print(tangkeys.line(key, h('tang').name, 'kn-tang-t1', tangkeys.numbered(fleet, h('tang'), 't1', names), names))" > "$L/t1.line"
    local n; n=$(awk '{ print $4 }' "$L/t1.line")          # (not cut: that is this drill's power cut)
    on $T2 "cat > /run/kiwi-answer; /usr/local/sbin/kiwi-tang-keys take /run/kiwi-answer; rm -f /run/kiwi-answer
        grep -c '^tang $P-tang kn-tang-t1 $n ' /var/lib/kiwi-tang-lists/lists" < "$L/t1.line" | grep -qx 1
    check $? "t2 keeps t1's new list (number $n), as the control node's answer gives it"
    host "$V start $P-tang >/dev/null"; local t0 i s; t0=$(date +%s)
    answers $T1 300 >/dev/null
    for i in $(seq 40); do s=$(said); case $s in always:*) break ;; esac; sleep 2; done
    echo "$s" | grep -q " n:$n\$" && ! always
    check $? "t1 started and took it from t2 ($(($(date +%s) - t0)) s after its start, its own list would have come after 90 s): it does not answer for $P-m ($s)"
    cut m; local w; w=$(waits 75); check $? "a power cut of $P-m: it waits ($w), as its newest setting says"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
}

step_planned() {
    say "== Planned restarts: an update's restart unlocks, a power cut waits"
    kiwi unlock "$L/fleet.yaml" --at-boot planned $P-m --quiet
    ! always; check $? "t1 does not answer for it after every restart"
    unlocked
    b=$(boot_id); kpy "print('planned_open:', cli.planned_open(fleet, roles, ms, h('m')))" | grep -q True; check $? "before an update's restart the control node opens its key (cli.planned_open, no emergency key)"
    on $M "systemctl reboot" >/dev/null 2>&1
    o=$(opens 150 "$b"); check $? "the update's restart: it unlocked by itself ($o)"
    kpy "cli.planned_over(fleet, roles, ms, h('m'))"        # (as the update does once it runs again)
    ! now_open; check $? "it runs: the control node took its planned minutes back (cli.planned_over), t1 no longer answers for it"
    cut m; w=$(waits 75); check $? "a power cut: it waits ($w)"
}

step_pause() {
    say "== Pause automatic unlock: an Automatic machine unlocks after planned restarts only"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; kiwi unlock "$L/fleet.yaml" --pause on --quiet
    ! always; check $? "paused: t1 does not answer for it after every restart; its At boot stays Automatic"
    grep -q "at_boot: automatic" "$L/fleet.yaml"; check $? "its setting is unchanged in the fleet file"
    unlocked; cut m; w=$(waits 75); check $? "paused, a power cut: it waits ($w)"
    unlocked
    b=$(boot_id); kpy "print(cli.planned_open(fleet, roles, ms, h('m')))" | grep -q True; on $M "systemctl reboot" >/dev/null 2>&1
    o=$(opens 150 "$b"); check $? "paused, an update's restart: it unlocked by itself ($o)"
    kpy "cli.planned_over(fleet, roles, ms, h('m'))"        # (as in step_planned)
    kiwi unlock "$L/fleet.yaml" --pause off --quiet
    always; check $? "the pause off: t1 answers for it after every restart again"
}

step_person() {
    say "== Restart by a person: Unlock it too, also for On demand; --no-unlock waits"
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet; unlocked
    b=$(boot_id); kiwi power "$L/fleet.yaml" $P-m restart --yes 2>&1 | sed 's/^/    /'
    o=$(opens 150 "$b"); check $? "Reboot with Unlock it too: an On demand machine unlocked ($o)"
    closed_again 150
    kiwi power "$L/fleet.yaml" $P-m restart --yes --no-unlock 2>&1 | sed 's/^/    /'; down_now
    w=$(waits 75); check $? "Reboot without it: it waits ($w)"
}

fallback_run() {   # the control node's look and its runbook, as it runs them after every look (cmd_recover); the last line said
    kiwi status "$L/fleet.yaml" --porcelain > "$L/status.json" 2>/dev/null
    kiwi runbook "$L/fleet.yaml" --status "$L/status.json" 2>&1 | tail -n 3 | sed 's/^/    /'
}
step_fallback() {
    say "== Automatic and Tang silent: the control node sends its LUKS password over Boot SSH"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    kpy "cli.change_state(fleet, lambda st: st.setdefault('applied', {}).__setitem__(P + '-m', __import__('time').time()))"
    unlocked
    # a look while it runs, as the control node's every minute: a wait seen in an earlier step (no look saw it up since) ends
    fallback_run >/dev/null
    on $T1 "podman stop -t 2 kn-tang-t1 >/dev/null"; cut m
    w=$(waits 20); check $? "t1 is silent (stopped): it waits ($w)"
    fallback_run
    up_now && r=1 || r=0; check $r "the first look: nothing sent, its Tang servers get a minute first"
    python3 -c "import json, sys; sys.exit(0 if any(h.get('host') == sys.argv[2] and h.get('locked') for h in json.load(open(sys.argv[1])).get('hosts') or []) else 1)" \
        "$L/status.json" $P-m
    check $? "the control node's look sees it waiting for unlock (status: locked)"
    sleep 65; fallback_run
    o=$(opens 60); check $? "after the minute: the control node sent its LUKS password over Boot SSH, it runs ($o)"
    on $T1 "podman start kn-tang-t1 >/dev/null"
}

not_sent() {       # WHAT: with t1 silent and the machine waiting, the control node sends nothing
    unlocked; on $T1 "podman stop -t 2 kn-tang-t1 >/dev/null"; cut m; waits 5 >/dev/null
    fallback_run; sleep 65; fallback_run > "$L/runbook.txt"; cat "$L/runbook.txt"
    w=$(waits 20); check $? "$1: nothing sent, it waits ($w)"
    on $T1 "podman start kn-tang-t1 >/dev/null"; sleep 3
}
step_not_sent() {
    say "== The four cases where the control node sends nothing"
    kpy "cli.change_state(fleet, lambda st: st.setdefault('applied', {}).__setitem__(P + '-m', __import__('time').time()))"
    kiwi unlock "$L/fleet.yaml" --at-boot on-demand $P-m --quiet; not_sent "At boot On demand"
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet
    setm "{'leash': 10}"; not_sent "a leash (Reboot on Tang loss)"; setm "{'leash': None}"
    setm "{'rings': ['t1', 't2'], 'threshold': 2}"; not_sent "two Tang servers required"; setm "{'rings': ['t1'], 'threshold': None}"
    unlocked; kiwi ring "$L/fleet.yaml" t1 off --quiet 2>&1 | sed 's/^/    /'
    ! always; check $? "t1 switched off by a person: it answers for nobody"
    cut m; waits 5 >/dev/null; fallback_run; sleep 65; fallback_run
    w=$(waits 20); check $? "t1 switched off: nothing sent, it waits ($w)"
    kiwi ring "$L/fleet.yaml" t1 on --quiet 2>&1 | sed 's/^/    /'
}

step_two() {
    say "== Two Tang servers required: the emergency key opens only on a person's Unlock disk"
    unlocked
    setm "{'rings': ['t1', 't2'], 'threshold': 2, 'at_boot': 'planned'}"
    kiwi unlock "$L/fleet.yaml" $P-m --bind 2>&1 | sed 's/^/    /'
    on $T2 "podman stop -t 2 kn-tang-t2 >/dev/null"
    kpy "print(cli.planned_open(fleet, roles, ms, h('m')))" >/dev/null
    on $M "systemctl reboot" >/dev/null 2>&1; down_now
    w=$(waits 75); check $? "a planned restart with t2 away: it waits, the emergency key stays shut ($w)"
    kiwi unlock "$L/fleet.yaml" $P-m 2>&1 | sed 's/^/    /'
    o=$(opens 90); check $? "Unlock disk by a person with t2 away: it runs ($o)"
    KEY=$P-m.now asked 200 3m; check $? "...by its emergency key on t1 (asked for, in the memory; with t2 away its own key is one share of two)"
    on $T2 "podman start kn-tang-t2 >/dev/null"
    setm "{'rings': ['t1'], 'threshold': None, 'at_boot': 'automatic'}"
    kiwi unlock "$L/fleet.yaml" $P-m --bind --quiet 2>&1 | sed 's/^/    /'
}

# ---- a new binding counts when all the Tang servers it requires opened the disk, not when an emergency key did (backlog 779) --------------
# t2 there or away, the emergency key open (a person's Unlock disk) or closed; its system disk and a data disk, by an apply's steps and by the
# machine agent's own. Each case ends with a power cut. RELEASE=FOLDER: another checkout's lib, to see what it does in the last case
bindings() {    # sys|data: "old" (t1 alone), "new" (both required, or the emergency key on either), or how many keys its bindings have. By its
    # tokens: Debian 13's `clevis luks list` shows the emergency part of such a policy only
    local d n; d=$(on $M "if [ $1 = sys ]; then blkid -t TYPE=crypto_LUKS -o device | grep -v loop; else losetup -j /var/lib/kiwi-lab-data/volume.img | cut -d: -f1; fi")
    n=$(kids_of "$d" | wc -w); case $n in 1) echo old ;; 4) echo new ;; *) echo "$n keys" ;; esac
}
both_are() { local s d; s=$(bindings sys) d=$(bindings data); echo "system disk: $s, data disk: $d"; [ "$s$d" = "$1$1" ]; }
data_open() { on $M 'for i in $(seq 40); do grep -qx kiwi-data /mnt/data/proof 2>/dev/null && exit 0; sleep 1; done; exit 1'; }
emergency() {   # open: a person's Unlock disk (its minutes; t1 has the emergency key of the way its settings name). shut
    if [ "$1" = open ]; then kiwi unlock "$L/fleet.yaml" $P-m --quiet >/dev/null 2>&1; said | grep -q "now:[^ ]*$P-m.now,"
    else on $T1 "/usr/local/sbin/kiwi-tang-keys podman kn-tang-t1 0 close $P-m $P-m.now" >/dev/null; ! said | grep -q "$P-m.now,"; fi; }
# away: the machine does not reach t2, in its boot system neither, while the control node still asks it over SSH. (With its container off an apply
# stops before it binds: it asks every Tang server first)
t2_is() {
    on $T2 "nft delete table inet kiwi_lab 2>/dev/null; podman start kn-tang-t2 >/dev/null"
    if [ "$1" = away ]; then on $T2 "nft add table inet kiwi_lab && nft add chain inet kiwi_lab in '{ type filter hook prerouting priority -300; }' && nft add rule inet kiwi_lab in ip saddr $M tcp dport 7500 drop"
        ! on $M "timeout 4 bash -c 'exec 3<>/dev/tcp/$T2/7500'" 2>/dev/null
    else on $M "timeout 4 bash -c 'exec 3<>/dev/tcp/$T2/7500'"; fi; }
agent_binds() { # the machine agent's own step (machineagent.SCRIPT, rings) with the files that its pieces have
    kpy "
import os, re
from kiwiserver import luks, machineagent
os.environ['KIWI_AGENT_REPORTS'] = '1'
m, eng = h('m'), '/var/lib/kiwi-lab-engine'
files = cli.ring_tree_files(fleet, roles, ms, m)
s = machineagent.SCRIPT
body = luks.TANG_ROOM + '\n'.join(re.search(r'^%s\(\) \{.*?^\}' % f, s, re.S | re.M).group(0) for f in ('own_disks', 'apply_lock', 'ring_bind', 'rings'))
put = ''.join('cat > %s/a-b/%s <<\'X\'\n%sX\n' % (eng, name, text.decode()) for name, (text, _mode) in files.items())
print(remote.run(tgt('m'), 'rm -rf %s; mkdir -p %s/a-b/kiwi/unlock; echo a b > %s/current; cd /\n%seng=%s\n' % (eng, eng, eng, put, eng)
                 + 'cat > /run/kiwi-lab-agent <<\'AGENT\'\neng=%s\n%s\nrings\nAGENT\nbash /run/kiwi-lab-agent >/dev/null 2>&1 </dev/null; cat %s/rings' % (eng, body, eng)).decode().strip())" | tail -n 1; }
start_over() {  # both disks on t1 alone, both servers there
    t2_is there; emergency shut; setm "{'rings': ['t1'], 'threshold': None, 'minutes': 5, 'ssh': True, 'at_boot': 'automatic'}"; apply_disk >/dev/null; both_are old; }

step_two_proof() {
    say "== Two Tang servers required: a new binding is proven by both, never by the emergency key (779)"
    local t2 key who o want
    kiwi unlock "$L/fleet.yaml" --at-boot automatic $P-m --quiet; runs
    on $M "test -e /var/lib/kiwi-lab-data" && data_down
    data_up || { check 1 "The lab could not prepare the encrypted data disk."; return 1; }
    for who in apply agent; do for t2 in there away; do for key in shut open; do
        want=new; [ $t2 = there ] || want=old
        say "-- by the $([ $who = apply ] && echo 'control node' || echo "machine's agent"), t2 $t2, the emergency key $key"
        o=$(start_over); check $? "both disks are bound to t1 alone ($o)"
        setm "{'rings': ['t1', 't2'], 'threshold': 2}"
        [ $t2 = there ] || { t2_is away; check $? "$P-m does not reach t2"; }
        if [ $key = open ]; then emergency open; check $? "Unlock disk opened its emergency key on t1"; fi
        if [ $who = apply ]; then o=$(apply_disk | grep -E "opens as before|binding|did not open|unlocked by" | sed 's/^ *//' | command cut -c1-170); else o=$(agent_binds); fi
        [ $key = shut ] || said | grep -q "$P-m.now,"; check $? "the emergency key was $key all the time"
        [ -z "$o" ] || sed 's/^/     /' <<<"$o"
        o=$(both_are $want); check $? "$want ones: $o"
        emergency shut; o=$(tang_start) && by_tang; check $? "a power cut$([ $t2 = there ] || echo ', t2 still away'): Tang opened it ($o)"
        data_open; check $? "its data disk is open"
    done; done; done
    t2_is there
    if [ -n "${RELEASE:-}" ]; then
        say "-- the same with $RELEASE: t2 away, the emergency key open"
        start_over >/dev/null; setm "{'rings': ['t1', 't2'], 'threshold': 2}"; t2_is away; emergency open
        KPY_TOP=$RELEASE apply_disk >/dev/null; o=$(both_are old); say "     $o"
        emergency shut; cut m; o=$(waits 45); check $? "a power cut: it waits ($o)"
        t2_is there; o=$(opens 120); check $? "t2 is back: it runs ($o)"
    fi
}

step_two_rotate() {
    say "== Two Tang servers required, one away: a rotation waits and says so, a new LUKS password does not"
    local o k n
    runs; on $M "test -e /var/lib/kiwi-lab-data" || data_up || { check 1 "The lab could not prepare the encrypted data disk."; return 1; }
    start_over >/dev/null; setm "{'rings': ['t1', 't2'], 'threshold': 2}"; apply_disk >/dev/null; o=$(both_are new); check $? "both disks need both ($o)"
    k=$(thp); t2_is away; emergency open
    kiwi rotate "$L/fleet.yaml" ring t1 > "$L/rotate.txt" 2>&1; n=$?; sed 's/^/    /' "$L/rotate.txt"
    [ "$n" != 0 ] && [ "$(grep -c "$P-m waits: " "$L/rotate.txt")" = 1 ]; check $? "Rotate keys of t1 with t2 away and the emergency key open: $P-m waits, said once"
    [[ " $(kids_m) " == *" $k "* ]] && [ "$(thp)" != "$k" ]; check $? "it is bound to its key before, and t1 has a new one"
    kiwi rotate "$L/fleet.yaml" luks $P-m 2>&1 | sed 's/^/    /'
    kpy "
from kiwiserver import luks
print(remote.run(tgt('m'), '''k=\$(mktemp /run/k.XXXXXX); cat > \$k
for d in \$(blkid -t TYPE=crypto_LUKS -o device); do cryptsetup open --test-passphrase --key-file=\$k \$d && echo opens; done; rm -f \$k''', data=luks.current_key(h('m')).encode()).decode().count('opens'))" | grep -qx 2
    check $? "Rotate LUKS password with t2 away: the new one opens both disks"
    emergency shut; t2_is there; o=$(tang_start) && by_tang; check $? "t2 is back, a power cut: opened by the binding of before ($o)"
    kiwi rotate "$L/fleet.yaml" ring t1 2>&1 | sed 's/^/    /'; n=$(thp)
    [[ " $(kids_m) " == *" $n "* && " $(kids_m) " != *" $k "* ]]; check $? "the same rotation again: bound to the new key (${k:0:12}… -> ${n:0:12}…)"
    o=$(both_are new); check $? "$o"
    o=$(tang_start) && by_tang; check $? "a power cut: the new keys opened it ($o)"; data_open; check $? "its data disk is open"
    data_down; check $? "The lab detached the data disk."
}

# ---- a whole network without a master, its control node on a fourth VM (PREFIX-ctl, SUBNET.40, 2 GB) on this checkout -------------------
# Everything of it is made by real applies: the machines adopted from here, the network then given to its control node, whose page does
# the rest (lab-page.py, as a person presses its buttons). ON_CTL=1 points kiwi and kpy there: the network's data in the control node's RAM.
CTL=$N.40 NL=$L/net
nk() { lab PATH="$NL/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin" XDG_CONFIG_HOME="$NL/config" bash "$top/bin/kiwi-server" "$@"; }     # as the administrator, here
# (`command cut`: cut alone is this drill's power cut)
nk_said() { nk "$@" > "$L/nk.txt" 2>&1; local r=$?; grep -vE '^(::|$)|AGE-SECRET-KEY' "$L/nk.txt" | tail -n "${LINES_SAID:-4}" | command cut -c1-300 | sed 's/^/    /'; return $r; }
page() {        # the control page: run ACTION..., post PATH..., jobs, say PATH (lab-page.py). What it says is in $L/page.txt
    on $CTL "podman cp /run/lab-page.py kn-control:/tmp/lab-page.py >/dev/null; podman exec -i kn-control python3 /tmp/lab-page.py$(printf ' %q' "$@")" < "$NL/netpw" > "$L/page.txt" 2>&1
    local r=$?; grep -vE '^(::|$)' "$L/page.txt" | tail -n "${LINES_SAID:-12}" | command cut -c1-400 | sed 's/^/    /'; return $r; }
net_fleet() {   # the fleet file and the keys, as its administrator's computer has them
    [ -f "$NL/fleet.yaml" ] && return 0
    mkdir -p "$NL/secrets/luks" "$NL/bin" "$NL/config" && chmod 700 "$NL" "$NL/secrets"
    cat > "$NL/bin/secret-tool" <<'TOOL'
#!/bin/sh
# this lab's keyring: a file for each key, in RAM
d=${XDG_CONFIG_HOME%/config}/keyring; umask 077; mkdir -p "$d"; what=$1; for id; do :; done; f=$d/$(printf %s "$id" | tr / _)
case $what in store) cat > "$f" ;; lookup) [ -f "$f" ] && cat "$f" ;; clear) rm -f "$f" ;; esac
TOOL
    chmod 755 "$NL/bin/secret-tool"
    cp -p "$L/secrets/admin_ed25519" "$L/secrets/admin_ed25519.pub" "$NL/secrets/"
    printf '%s' "$PW" > "$NL/secrets/luks/$P-m.key"; chmod 600 "$NL/secrets/luks/$P-m.key"
    (umask 077; head -c 15 /dev/urandom | base64 | tr -d '+/=\n' > "$NL/netpw"; echo >> "$NL/netpw")
    cat > "$NL/fleet.yaml" <<YAML
# the lab of tests/drills/disk-unlock-lab.sh with its control node: no master, two Tang servers, one encrypted machine
domain: lab.internal
defaults:
  admin: {user: core, ssh_keys: [secrets/admin_ed25519.pub]}
hosts:
  $P-ctl:
    role: node
    target: debian
    network: {address: $CTL/24, gateway: $N.1, dhcp: false}
    quiet: [disk-plain]
    node:
      preset: minimal
      vpn: false
      modules: [reverse-proxy, control]
  $P-tang:
    role: node
    target: debian
    network: {address: $T1/24, gateway: $N.1, dhcp: false}
    quiet: [disk-plain]
    node:
      preset: minimal
      vpn: false
      modules: [tang]
      tang:
        rings: {t1: '7500'}
  $P-tang2:
    role: node
    target: debian
    network: {address: $T2/24, gateway: $N.1, dhcp: false}
    quiet: [disk-plain]
    node:
      preset: minimal
      vpn: false
      modules: [tang]
      tang:
        rings: {t2: '7500'}
  $P-m:
    role: node
    target: debian
    network: {address: $M/24, gateway: $N.1, dhcp: false}
    debian: {encrypt: true}
    node:
      preset: minimal
      vpn: false
      modules: []
    unlock:
      rings: [t1]
      at_boot: automatic
      minutes: 1
YAML
}
own_control() {  # its control node runs this checkout: the image it runs with the checkout's files over it, by the same name, and by the one
    # that an Apply of the control node asks for (the checkout's version: else Apply all brings the released code back)
    (cd "$top" && tar c --exclude=__pycache__ bin lib roles modules data kiwi.manifest 2>/dev/null) | on $CTL 'set -e; i=$(podman inspect -f "{{.ImageName}}" kn-control); [ -n "$i" ]
        d=$(mktemp -d -p /var/tmp); mkdir $d/t; tar x -C $d/t --no-same-owner; printf "FROM %s\nCOPY t /opt/kiwi-server\n" "$i" > $d/Containerfile
        v=$(sed -n "s/^VERSION = \"\(.*\)\"$/\1/p" $d/t/lib/kiwiserver/__init__.py); [ -n "$v" ]
        podman build -q --pull=never -t "$i" -t "${i%:*}:$v" $d >/dev/null; rm -rf $d; systemctl restart kn-control 2>/dev/null || podman restart kn-control >/dev/null' || return 1
    on $CTL 'cat > /run/lab-page.py' < "$top/tests/drills/lab-page.py"
    [ "$(on $CTL "podman exec kn-control cat /opt/kiwi-server/lib/kiwiserver/clientagent.py" | sha256sum)" = "$(sha256sum < "$top/lib/kiwiserver/clientagent.py")" ] || return 1
    local i; for i in $(seq 40); do LINES_SAID=1 page say /machines > "$L/said.txt" && ! grep -q "not logged in\|Error" "$L/said.txt" && return 0; sleep 3; done; return 1; }      # (a login opens its store)
step_net_up() {
    say "== A network without a master and its control node, by real applies"
    local n a
    net_fleet || { check 1 "the network's folder"; return 1; }
    local all="ctl:$CTL tang:$T1 tang2:$T2 m:$M"
    if [ -n "${LONE:-}" ]; then
        all=ctl:$CTL; vm_make ctl $CTL 2048 || return 1
        python3 -c 'import sys, yaml; p = sys.argv[1]; d = yaml.safe_load(open(p)); d["hosts"] = {k: v for k, v in d["hosts"].items() if k.endswith("-ctl")}; open(p, "w").write(yaml.safe_dump(d, sort_keys=False))' "$NL/fleet.yaml"
    else vm_make ctl $CTL 2048 && vm_make tang $T1 1024 && vm_make tang2 $T2 1024 || return 1; fi
    for a in $all; do a=${a#*:}; answers "$a" 300 || { check 1 "$a answers"; return 1; }; on "$a" "cloud-init status --wait >/dev/null 2>&1; true"; done
    for n in $all; do
        on "${n#*:}" "test -e /var/lib/kiwi-server/role.done" 2>/dev/null || nk_said adopt "$NL/fleet.yaml" "$P-${n%%:*}" --as "core@${n#*:}" --new-host-key --fingerprint "$(host "cat $D/seed-${n%%:*}/fingerprint")"
        check $? "$P-${n%%:*} is adopted and applied"
    done
    nk_said secrets init "$NL/fleet.yaml" && grep -c AGE-SECRET-KEY "$L/nk.txt" >/dev/null; rm -f "$L/nk.txt"        # (its recovery key was in there)
    cat "$NL/netpw" "$NL/netpw" | nk serve "$NL/fleet.yaml" --set-password > "$L/nk.txt" 2>&1; check $? "the network has its password"
    nk_said control push "$NL/fleet.yaml"; check $? "the network is on its control node"
    own_control; check $? "the control node runs this checkout, its store open"
}

kids_m() { local d; d=$(on $M "blkid -t TYPE=crypto_LUKS -o device" | grep -v loop | head -n 1); kids_of "$d"; }        # the keys its system disk's binding is made with
key_of() { on "$1" "podman exec kn-tang-$2 cat /db/machines/$P-m.thp" 2>/dev/null; }                     # ADDRESS RING: the machine's own key there
apply_page() { local n a=(); for n; do a+=("$P-$n"); done; page run apply "${a[@]}"; }                       # Apply on these machines' pages, or Apply all
tang_start() { cut $MC; opens "${1:-200}"; }                                                                    # a power cut of the machine: it opens by itself
settled() {     # it was opened by Tang and applied until Boot SSH is out: where these steps begin
    local i; for i in 1 2 3; do
        gone >/dev/null && ! boot_waits && up_now && return 0
        apply_page m >/dev/null; gone >/dev/null && return 0; tang_start >/dev/null
    done; return 1; }
machine_mark() { on $M "test -e /var/lib/kiwi-server/engine/boot-ssh.out"; }
door() {        # shut|open: the control node reaches the machine by SSH or not (its agent goes on; a restart opens it)
    if [ "$1" = shut ]; then on $M "nft add table inet lab_door; nft add chain inet lab_door in '{ type filter hook input priority -300; }'; nft add rule inet lab_door in ip saddr $CTL tcp dport 22 drop"
    else on $M "nft delete table inet lab_door 2>/dev/null; true"; fi; }
agent_says() { on $M "cat /var/lib/kiwi-server/engine/rings 2>/dev/null" | head -n 1; }
pieces_have() { on $M 'e=/var/lib/kiwi-server/engine; ls $e/$(tr " " - < $e/current)/kiwi/unlock 2>/dev/null | tr "\n" " "'; }
within() { local t0; t0=$(date +%s); while [ $(($(date +%s) - t0)) -lt "$1" ]; do "${@:2}" && { echo "$(($(date +%s) - t0)) s"; return 0; }; sleep 5; done; echo "not within $1 s"; return 1; }
bound_to_key() { [ -n "$1" ] && [ "$(kids_m)" = "$1" ]; }
says_wait() { [[ $(agent_says) == "waits Its Tang binding changes"*"Run Apply"* ]]; }
rings_on() {    # PYTHON over `raw` (the fleet file): changed on the control node, as its Settings save it
    kpy "
import yaml
raw = yaml.safe_load(open(fleet.path))
hosts = raw['hosts']
$1
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)"; }

step_agent_keys() {
    say "== The machine's agent binds: new keys only while Boot SSH is out, by the control node's word and by the mark on the machine"
    local ON_CTL=1 t n o s
    settled; s=$(gone); check $? "Boot SSH is out ($s)"
    machine_mark; check $? "the machine has the mark of it (engine/boot-ssh.out)"

    say "-- new keys on t1 while the control node does not reach the machine by SSH"
    t=$(key_of $T1 t1); door shut
    page run rotate-ring module=t1; n=$(key_of $T1 t1)
    [ -n "$n" ] && [ "$n" != "$t" ]; check $? "t1 has a new key for it (${t:0:12}… -> ${n:0:12}…)"
    o=$(within 600 bound_to_key "$n"); check $? "its agent bound its disk to the new key by itself ($o)"
    s=$(pieces_have); [[ $s == *keys.json* && $s != *tree.json* ]]; check $? "...from keys.json, the file for new keys only ($s)"
    s=$(gone); check $? "Boot SSH stays out ($s)"; machine_mark; check $? "the mark stays"
    o=$(tang_start) && by_tang; check $? "a power cut: the new key opened it ($o)"

    say "-- another way (t1 or t2), the same"
    door shut; rings_on "hosts[P + '-m']['unlock']['rings'] = ['t1', 't2']"
    kpy "tangkeys.advs(fleet, h('tang2'), 't2', [P + '-m', P + '-m.now'])"      # (t2 has made its key for it: without one its agent is given no way at all)
    o=$(within 600 says_wait); check $? "its agent does not take it: $(agent_says) ($o)"
    [ "$(bound_urls $M)" = "http://$T1:7500 " ]; check $? "still bound to $(bound_urls $M)"

    say "-- an older copy of the network (Boot SSH there, on record): the mark on the machine holds"
    kpy "unlock._boot_ssh_is(h('m'), unlock.THERE)"
    rings_on "hosts[P + '-m']['unlock']['minutes'] = 2"        # (a change of the network, or a task's end, has the machines' files made anew)
    o=$(within 600 has_tree); check $? "it is given tree.json, the file for any way ($(pieces_have), $o)"
    sleep 75; says_wait; check $? "its agent does not take that either: $(agent_says)"
    [ "$(bound_urls $M)" = "http://$T1:7500 " ]; check $? "still bound to $(bound_urls $M)"
    kpy "unlock._boot_ssh_is(h('m'), unlock.GONE)"
    o=$(tang_start) && by_tang; check $? "a power cut: the binding of before opened it ($o)"

    say "-- the control node reaches it again"
    apply_page m; check $? "Apply is done"
    s=$(there); check $? "Boot SSH is back ($s)"
    [ "$(bound_urls $M)" = "http://$T1:7500 http://$T2:7500 " ]; check $? "...and it is bound to $(bound_urls $M)"
    ! machine_mark; check $? "the mark is gone"

    say "-- a removal that finds a new binding stops"
    on $M "test -e /run/kiwi-server/bound-anew"; check $? "the machine notes that it was bound anew since its start"
    kpy "print(unlock.boot_ssh_off(h('m'), tgt('m'), proven=True))" 2>&1 | tee "$L/off.txt" | sed 's/^/    /'
    tail -n 1 "$L/off.txt" | grep -qx False && grep -q "it was bound anew just now" "$L/off.txt"; check $? "a removal by the proof of the start before leaves Boot SSH where it is"
    s=$(there) && ! machine_mark; check $? "...in every boot system, and takes its mark back ($s)"
    o=$(tang_start) && by_tang; check $? "a power cut: the new binding opened it ($o)"
    apply_page m; s=$(gone); check $? "the next Apply takes Boot SSH out ($s)"
    o=$(tang_start) && by_tang; check $? "a power cut: Tang opened it again ($o)"
}
has_tree() { [[ $(pieces_have) == *tree.json* ]]; }

step_emergency_start() {
    say "== Two Tang servers required, a start opened by the emergency key: Boot SSH stays after it (771)"
    local ON_CTL=1 o s w n
    settled || true
    rings_on "hosts[P + '-m']['unlock'].update(rings=['t1', 't2'], threshold=2)"
    apply_page m; check $? "Apply is done"
    s=$(there); check $? "Boot SSH is back ($s)"
    host "$V destroy $P-tang2 >/dev/null"         # (its container alone would be started again by its machine)
    cut m; w=$(waits 45); check $? "t2's machine is off, a power cut: it waits ($w)"
    page run unlock $P-m; o=$(opens 120); check $? "Unlock disk: it runs ($o)"
    n=$(on $T1 "podman exec kn-tang-t1 cat /db/machines/$P-m.now.thp"); on $T1 "podman logs --since 1m kn-tang-t1 2>&1" | grep -q "POST /rec/$n"; check $? "...by its emergency key on t1 (asked for while t2 was off)"
    host "$V start $P-tang2 >/dev/null"; answers $T2 200; within 200 t2_opens >/dev/null; check $? "t2 is back"
    apply_page m; s=$(there); check $? "an Apply after that start: Boot SSH stays ($s)"
    grep -o "Boot SSH stays until Tang.*" "$L/page.txt" | head -n 1 | sed 's/^/    /'
    grep -q "without its emergency key" "$L/page.txt"; check $? "...and it says why"
    within 200 emergency_shut >/dev/null; check $? "the minutes of Unlock disk are over"
    o=$(tang_start) && by_tang; check $? "a power cut: both opened it ($o)"
    apply_page m; s=$(gone); check $? "the next Apply takes Boot SSH out ($s)"
    rings_on "hosts[P + '-m']['unlock'].pop('threshold'); hosts[P + '-m']['unlock']['rings'] = ['t1']"
    apply_page m; check $? "bound to t1 alone again ($(bound_urls $M))"; settled
    o=$(tang_start) && by_tang; check $? "a power cut: t1 opened it ($o)"
}

t2_opens() { said $T2 t2 | grep -q "now:\([^ ]*,\)\?$P-m,"; }
emergency_shut() { ! said | grep -q "$P-m.now,"; }

t1_to() {       # tang|tang2: the settings let t1 run there (t2 stays on tang2)
    if [ "$1" = tang2 ]; then rings_on "hosts[P + '-tang']['node'].update(modules=[]); hosts[P + '-tang']['node'].pop('tang', None); hosts[P + '-tang2']['node']['tang'] = {'rings': {'t2': '7500', 't1': '7501'}}"
    else rings_on "hosts[P + '-tang']['node'].update(modules=['tang'], tang={'rings': {'t1': '7500'}}); hosts[P + '-tang2']['node']['tang'] = {'rings': {'t2': '7500'}}"; fi; }
# Its agent took what the pieces name for the binding there is: the one an apply made (step_tang_keep), or its own
agent_bound() { on $M 'e=/var/lib/kiwi-server/engine; f=$e/$(tr " " "-" < $e/current)/kiwi/unlock/tree.json; [ -s "$f" ] && [ "$(tr -d "\n" < "$f" | sha256sum | cut -c1-32)" = "$(cat $e/rings.sum)" ]'; }
runs_t1() { on "$1" "podman ps --format '{{.Names}}'" | grep -qx kn-tang-t1; }
step_ring_moves() {
    say "== The Tang server t1 moves to another machine with Apply all"
    local ON_CTL=1 o s a k
    settled; s=$(gone); check $? "Boot SSH is out ($s); bound to $(bound_urls $M)"
    t1_to tang2; MOST=20000 LINES_SAID=30 apply_page ctl tang tang2 m; check $? "Apply all is done"
    runs_t1 $T2 && ! runs_t1 $T1; check $? "t1 runs on $P-tang2 and no more on $P-tang"
    k=$(key_of $T2 t1)      # (for some seconds two of that key: the agent, which bound one before, makes its own of what the apply bound)
    within 60 bound_to_key "$k" >/dev/null; s=$(bound_urls $M) a=$(kids_m)
    [ "$s" = "http://$T2:7501 " ] && [ -n "$k" ] && [ "$a" = "$k" ]; check $? "$P-m is bound to its own key there ($s, ${a:0:12}…, there: ${k:0:12}…)"
    s=$(there); check $? "Boot SSH is back until Tang opened it at a start ($s)"
    o=$(within 120 agent_bound); check $? "its agent has made that binding its own ($o)"
    o=$(tang_start) && by_tang; check $? "a power cut: t1 on $P-tang2 opened it ($o)"

    say "-- back to $P-tang while $P-m is off"
    apply_page m >/dev/null; s=$(gone); check $? "Boot SSH is out ($s)"
    host "$V shutdown $P-m >/dev/null; for i in \$(seq 40); do [ \"\$($V domstate $P-m)\" = 'shut off' ] && exit 0; sleep 2; done; $V destroy $P-m >/dev/null"
    t1_to tang; MOST=20000 LINES_SAID=30 apply_page ctl tang tang2 m; s=$?; say "     the task: $([ $s = 0 ] && echo ok || echo failed)"
    grep -E "$P-tang2.*($P-m|still unlocks|opens)" "$L/page.txt" | head -n 3 | sed 's/^/    /'
    grep -qE "$P-tang2.*$P-m" "$L/page.txt"; check $? "the apply names $P-tang2 and the machine it still unlocks"
    runs_t1 $T1 && runs_t1 $T2; check $? "t1 runs on $P-tang, and still on $P-tang2"
    host "$V start $P-m >/dev/null"; o=$(opens 240) && by_tang; check $? "$P-m is switched on: $P-tang2 opened it ($o, bound to $(bound_urls $M))"
    MOST=20000 LINES_SAID=30 apply_page ctl tang tang2 m; check $? "Apply all once more is done"
    runs_t1 $T1 && ! runs_t1 $T2; check $? "t1 runs on $P-tang alone"
    [ "$(bound_urls $M)" = "http://$T1:7500 " ]; check $? "$P-m is bound to $(bound_urls $M)"
    o=$(tang_start) && by_tang; check $? "a power cut: t1 on $P-tang opened it ($o)"
}

step_giver_alone() {
    say "== Only the machine that gives t1 up is applied"
    local ON_CTL=1 o s w
    settled; s=$(gone); check $? "Boot SSH is out ($s); bound to $(bound_urls $M)"
    t1_to tang2; LINES_SAID=20 apply_page tang; check $? "Apply on $P-tang alone is done"
    ! runs_t1 $T1; check $? "t1 is gone from $P-tang"
    grep -n "Boot SSH is back" "$L/page.txt" | head -n 1 | sed 's/^/    /'
    s=$(there); check $? "Boot SSH went into $P-m first ($s)"
    cut m; w=$(waits 45); check $? "a power cut: nothing opens it, it waits at Boot SSH ($w)"
    page run unlock $P-m; o=$(opens 150); check $? "Unlock disk brings its LUKS password over Boot SSH: it runs ($o)"
    LINES_SAID=20 apply_page tang2 m; check $? "Apply on $P-tang2 and $P-m is done"
    [ "$(bound_urls $M)" = "http://$T2:7501 " ]; check $? "bound to $(bound_urls $M)"
    o=$(tang_start) && by_tang; check $? "a power cut: t1 on $P-tang2 opened it ($o)"
    t1_to tang; LINES_SAID=6 apply_page ctl tang tang2 m; check $? "t1 back on $P-tang (Apply all)"
    o=$(tang_start) && by_tang; check $? "a power cut: t1 on $P-tang opened it ($o)"
}

step_ring_lost() {
    say "== t1 loses its keys (its folder emptied): the control node binds the disk anew"
    local ON_CTL=1 o s t n
    settled; s=$(gone); check $? "Boot SSH is out ($s)"
    t=$(key_of $T1 t1)
    on $T1 'd=$(podman inspect -f "{{range .Mounts}}{{if eq .Destination \"/db\"}}{{.Source}}{{end}}{{end}}" kn-tang-t1); case $d in */kn-tang/t1) ;; *) exit 1 ;; esac
        podman stop -t 2 kn-tang-t1 >/dev/null; find "$d" -mindepth 1 -delete' && within 90 on $T1 'podman exec kn-tang-t1 true 2>/dev/null' >/dev/null
    check $? "t1's folder is emptied, t1 runs again"        # (its machine starts a stopped container itself)
    o=$(within 1200 new_key_bound "$t"); check $? "bound to the new key, nobody pressed anything ($o)"
    page jobs 6
    n=$(key_of $T1 t1); [ -n "$n" ] && [ "$n" != "$t" ]; check $? "its key on t1: ${t:0:12}… -> ${n:0:12}…"
    say "     Boot SSH: $(recorded); $(images_ssh)"
    o=$(tang_start) && by_tang; check $? "a power cut: the new key opened it ($o)"
    page run apply $P-m; s=$(gone); check $? "an Apply after it: Boot SSH is out ($s)"
}
new_key_bound() { local n; n=$(key_of $T1 t1); [ -n "$n" ] && [ "$n" != "$1" ] && bound_to_key "$n"; }

# ---- a binding that is right is left alone (backlog 793), and a Tang server that lost its keys is noticed whatever At boot says (794) ------
epoch() { on $M "cryptsetup luksDump \$(blkid -t TYPE=crypto_LUKS -o device | grep -v loop | head -n 1) | sed -n 's/^Epoch:[[:space:]]*//p'"; }      # one more with every change of its LUKS header
idle() { page jobs 5 >/dev/null; ! grep -qw running "$L/page.txt"; }                                            # no task runs on the control node
noted() {   # is the binding on its disk the very one that the control node made last (unlock.bound_note)? One made by its agent has another token
    on $M ". /dev/stdin; d=\$(blkid -t TYPE=crypto_LUKS -o device | grep -v loop | head -n 1); s=\$(clevis luks list -d \$d | cut -d: -f1); read -r _ k < /var/lib/kiwi-server/engine/rings.bound; [ -n \"\$k\" ] && [ \"\$(token_sum \$d \$s)\" = \"\$k\" ]" < <(python3 -c "import sys; sys.path.insert(0, '$top/lib'); from kiwiserver import luks; print(luks.TANG_ROOM)"); }
still() {   # SECONDS: nobody changes its disk's header, while its agent comes round every minute. (A task that still runs may: it ends first)
    local a b; within 180 idle >/dev/null; a=$(epoch); sleep "$1"; b=$(epoch); echo "in $1 s: header $a -> $b, its agent: $(agent_says)"; [ -n "$a" ] && [ "$a" = "$b" ] && [[ $(agent_says) != waits* ]]; }
binds_run() { page jobs 60 >/dev/null; grep -c nbde-bind "$L/page.txt"; }                                       # the control node's own bindings so far
keys_there() { [ "$(kids_m | wc -w)" = "$1" ]; }                                                              # with how many keys it is bound
has_key() { [[ " $(kids_m) " == *" $1 "* ]]; }
now_shut() { ! { on $T1 "/usr/local/sbin/kiwi-tang-keys podman kn-tang-t1 0 said"; on $T2 "/usr/local/sbin/kiwi-tang-keys podman kn-tang-t2 0 said"; } | grep -q "$P-m.now,"; }
way_m() {   # AT_BOOT THRESHOLD: both Tang servers in its settings, applied until Boot SSH is out
    within 400 now_shut >/dev/null      # (the minutes of an Unlock disk before: a start in them may be the emergency key's, and does not count)
    rings_on "hosts[P + '-m']['unlock'].update(rings=['t1', 't2'], threshold=$2, at_boot='automatic', minutes=5)"
    apply_page m >/dev/null; settled; local r=$?
    [ "$1" = automatic ] || { rings_on "hosts[P + '-m']['unlock']['at_boot'] = '$1'"; apply_page m >/dev/null || r=1; }
    return $r; }
lose_t1() {     # its folder emptied, as by an installation without its keys. (Its machine starts a stopped container itself)
    on $T1 'd=$(podman inspect -f "{{range .Mounts}}{{if eq .Destination \"/db\"}}{{.Source}}{{end}}{{end}}" kn-tang-t1); case $d in */kn-tang/t1) ;; *) exit 1 ;; esac
        podman stop -t 2 kn-tang-t1 >/dev/null; find "$d" -mindepth 1 -delete' && within 90 on $T1 'podman exec kn-tang-t1 true 2>/dev/null' >/dev/null; }
new_key_in() { local n; n=$(key_of $T1 t1); [ -n "$n" ] && [ "$n" != "$1" ] && has_key "$n"; }
start_as() {    # AT_BOOT: a power cut; On demand it waits until somebody presses Unlock disk
    local o w; if [ "$1" = automatic ]; then o=$(tang_start) && by_tang; local r=$?; echo "$o"; return $r; fi
    cut m; w=$(boot_only 60); page run unlock $P-m >/dev/null; o=$(opens 150) && by_tang; local r=$?; echo "it waited: $w; Unlock disk: $o"; [[ $r = 0 && $w == waits ]]; }
boot_only() {   # SECONDS: its system does not come within, whether its boot system has an SSH server or not
    local i; for i in $(seq $(($1 / 5))); do sleep 5; up_now && { echo "runs after $((i * 5)) s"; return 1; }; done; echo waits; }

step_tang_keep() {
    say "== A binding that an Apply made is left alone by the machine's agent"
    local ON_CTL=1 o s n k mode
    rings_on "hosts[P + '-m']['unlock'].update(rings=['t1'], threshold=1, at_boot='automatic', minutes=5)"; apply_page m >/dev/null
    page run rotate-ring module=t1 >/dev/null       # (a rotation that an earlier step left half done ends with this one)
    settled; check $? "bound to t1 alone, Boot SSH out"
    rings_on "hosts[P + '-m']['unlock'].update(rings=['t1', 't2'], threshold=2)"; apply_page m >/dev/null; keys_there 4; check $? "an Apply bound it to both, with the emergency key ($(kids_m | wc -w) keys)"
    s=$(there); check $? "Boot SSH is back for it ($s)"
    o=$(tang_start) && by_tang; check $? "a power cut right after that Apply: Tang opened it ($o)"
    o=$(still 200); check $? "$o"
    by_tang; check $? "that start still counts"
    apply_page m >/dev/null; s=$(gone); check $? "so the next Apply takes Boot SSH out ($s)"
    for mode in automatic on-demand; do
        say "-- $mode"
        rings_on "hosts[P + '-m']['unlock']['at_boot'] = '$mode'"; apply_page m >/dev/null; o=$(still 130); check $? "after an Apply: $o"
        n=$(epoch); apply_page m >/dev/null; apply_page m >/dev/null; [ "$n" = "$(epoch)" ]; check $? "two more, with nothing changed: header $n -> $(epoch)"
        k=$(key_of $T1 t1); page run rotate-ring module=t1 >/dev/null; n=$(key_of $T1 t1)
        [ "$n" != "$k" ] && has_key "$n" && keys_there 4; check $? "Rotate keys of t1: bound to the new one (${k:0:12}… -> ${n:0:12}…)"
        k=$(binds_run); o=$(still 260); check $? "after it: $o"; [ "$k" = "$(binds_run)" ]; check $? "...and the control node started no binding"
        o=$(start_as $mode); check $? "a power cut: $o"
    done
}

ring_runs() { [ "$(on $T1 "podman inspect -f '{{.State.Running}}' kn-tang-t1" 2>/dev/null)" = true ]; }
pressed() {     # a power cut of the machine: it waits, and Unlock disk on its page opens it by its Tang server
    local o w; closed_again 150; cut m; w=$(boot_only 60); page run unlock $P-m >/dev/null; o=$(opens 150) && by_tang; local r=$?; echo "it ${w}; Unlock disk: $o"; [[ $r = 0 && $w == waits ]]; }
step_tang_off() {
    say "== A Tang server that is switched off runs on after an Apply: Unlock disk needs it"
    local ON_CTL=1 o
    rings_on "hosts[P + '-m']['unlock'].update(rings=['t1'], threshold=1, at_boot='automatic', minutes=1)"; apply_page tang >/dev/null
    for o in 1 2 3; do apply_page m >/dev/null; settled; keys_there 1 && break; tang_start >/dev/null; done
    keys_there 1 && bound_to_key "$(key_of $T1 t1)"; check $? "bound to t1 alone, Boot SSH out"       # (else t2's emergency key opens it, and nothing is proven)
    kiwi ring "$L/fleet.yaml" t1 off 2>&1 | tail -n 1 | command cut -c1-200; { ring_runs && ! always; }; check $? "t1 is switched off: it runs and answers for nobody"
    o=$(pressed); check $? "before any Apply: $o"
    apply_page tang; check $? "Apply on its machine is done"
    { ring_runs && ! always; }; check $? "it runs still, and answers for nobody ($(on $T1 "podman ps -a --format '{{.Names}} {{.Status}}'" | grep tang | tr '\n' ' '))"
    o=$(pressed); check $? "after the Apply: $o"
    cut tang; answers $T1 200 >/dev/null; within 120 ring_runs >/dev/null; sleep 100; { ring_runs && ! always; }; check $? "its machine lost its power: it runs again and answers for nobody, after 100 s too"   # (90 s: by its own list)
    o=$(pressed); check $? "after that: $o"
    apply_page >/dev/null; { ring_runs && ! always; }; check $? "Apply all: the same"
    kiwi ring "$L/fleet.yaml" t1 on 2>&1 | tail -n 1 | command cut -c1-200; o=$(start_as automatic); check $? "switched on again: $o"
}
off_now() { host "$V destroy $P-$1 >/dev/null 2>&1; true"; }
step_tang_off_away() {
    say "== A Tang server is switched off while the machine is off, and while the Tang server's own machine is"
    local ON_CTL=1 o w
    keys_there 1 && bound_to_key "$(key_of $T1 t1)"; check $? "bound to t1 alone (tang_off before)"
    kiwi ring "$L/fleet.yaml" t1 on >/dev/null 2>&1; closed_again 150; off_now m
    kiwi ring "$L/fleet.yaml" t1 off 2>&1 | tail -n 1 | command cut -c1-200; sleep 100       # (its machine's agent has run its new pieces)
    o=$(pressed); check $? "the machine was off meanwhile: $o"
    kiwi ring "$L/fleet.yaml" t1 on >/dev/null 2>&1; closed_again 150; within 60 always >/dev/null; off_now tang; off_now m
    kiwi ring "$L/fleet.yaml" t1 off 2>&1 | tail -n 1 | command cut -c1-250; cut tang; cut m; answers $T1 200 >/dev/null
    w=$(boot_only 200); check $? "the Tang server's machine was off meanwhile, both start: the machine ${w} (200 s)"
    { ring_runs && ! always; }; check $? "t1 runs and has heard it: it answers for nobody"
    page run unlock $P-m >/dev/null; o=$(opens 150) && by_tang; check $? "Unlock disk: $o"
    kiwi ring "$L/fleet.yaml" t1 on >/dev/null 2>&1; o=$(start_as automatic); check $? "switched on again: $o"
}
step_tang_lost() {
    say "== t1 loses its keys: noticed and bound anew, On demand too"
    local ON_CTL=1 o s t n b mode t2
    for mode in ${MODES:-automatic on-demand}; do for t2 in ${T2S:-there away}; do
        say "-- $mode, one of two required, t2 $t2"
        t2_net there; way_m $mode 1; check $? "bound to both ($(kids_m | wc -w) keys), Boot SSH out"
        [ $t2 = there ] || t2_net away; check $? "t2 is $t2 for the machine"
        # (a report from after the last binding: without one the control node takes this for the same trouble, and waits half an hour. Three
        # minutes also show an emergency key from before that nothing uses now: once it was missed on t1 again and again)
        b=$(binds_run); sleep 190; [ "$b" = "$(binds_run)" ]; check $? "nothing is wrong: the control node starts no binding"
        t=$(key_of $T1 t1); lose_t1; check $? "t1's folder is emptied, t1 runs again"
        o=$(within 1200 new_key_in "$t"); check $? "bound to its new key on t1 ($o)"
        say "     Boot SSH: $(recorded); $(images_ssh)"
        o=$(still 200); check $? "after it: $o"; noted; check $? "...and the binding is the control node's own"
        n=$(binds_run); [ $((n - b)) = 1 ]; check $? "the control node bound it once ($((n - b)))"
        o=$(start_as $mode); check $? "a power cut: $o"
    done; done
    t2_net there; say "-- both required, and t2's machine off while t1 loses its keys"
    way_m automatic 2; check $? "bound to both with the emergency key, Boot SSH out"; sleep 150
    host "$V destroy $P-tang2 >/dev/null"; t=$(key_of $T1 t1); b=$(binds_run); n=$(epoch); lose_t1; check $? "t2's machine is off, t1's folder is emptied"
    sleep 400; [ "$n" = "$(epoch)" ]; check $? "nothing changed on its disk while t2 is away (header $n -> $(epoch))"
    say "     its agent: $(agent_says); bindings started by the control node: $(($(binds_run) - b))"
    host "$V start $P-tang2 >/dev/null"; o=$(within 2400 new_key_in "$t"); check $? "t2 is back: bound to its new key on t1 ($o)"
    o=$(tang_start) && by_tang; check $? "a power cut: Tang opened it ($o)"
}
t2_net() {      # there|away: as t2_is, on the network with a control node
    on $T2 "nft delete table inet kiwi_lab 2>/dev/null; true"; [ "$1" = away ] || return 0
    on $T2 "nft add table inet kiwi_lab && nft add chain inet kiwi_lab in '{ type filter hook prerouting priority -300; }' && nft add rule inet kiwi_lab in ip saddr $M tcp dport 7500 drop"
    ! on $M "timeout 4 bash -c 'exec 3<>/dev/tcp/$T2/7500'" 2>/dev/null; }

# ---- a data disk's new binding cut off in the middle, and the control node without its lookup of the Tang keys (backlog 801) -----------------
data_attach() { host "[ -e $D/data.qcow2 ] || qemu-img create -q -f qcow2 $D/data.qcow2 512M
        $V domblklist $P-m | grep -q data.qcow2 || $V attach-disk $P-m $D/data.qcow2 vdc --driver qemu --subdriver qcow2 --targetbus virtio --serial kiwidata --persistent >/dev/null"; }
data_slots() { on $M "clevis luks list -d $DD | cut -d: -f1 | tr '\n' ' '"; }
data_files() { on $M "ls /etc/kiwi-server/disks/ | grep -c key"; }
data_said() { grep -o "data disk at /mnt/data[^<]*" "$L/page.txt" | tail -n 1; }
cutter() {      # WHEN|"" [any]: the machine's power goes in the new binding of its data disk, or of any: "bind" when Clevis has made it, "unbind"
    # when it has removed the old one, else so many seconds after Clevis began to make it
    printf '%s %s' "$1" "${2:-$DD}" | on $M 'cat > /etc/kiwi-lab-cut; cat > /usr/local/sbin/clevis <<"X"
#!/bin/sh
read -r at dev < /etc/kiwi-lab-cut; [ "$dev" = any ] || dev=" $(readlink -f "$dev") "
case "$* " in *"${dev#any}"*) ;; *) at= ;; esac
case "$at $1 $2" in "bind luks bind"|"unbind luks unbind"|[0-9]*" luks bind") : > /etc/kiwi-lab-cut; sync ;; esac     # (once)
case "$at $1 $2" in
"bind luks bind"|"unbind luks unbind") /usr/bin/clevis "$@"; echo b > /proc/sysrq-trigger; sleep 9 ;;
[0-9]*" luks bind") (sleep "$at"; echo b > /proc/sysrq-trigger) & ;;
esac
exec /usr/bin/clevis "$@"
X
chmod 755 /usr/local/sbin/clevis; [ "$(head -c 1 /etc/kiwi-lab-cut)" != " " ] || rm -f /usr/local/sbin/clevis /etc/kiwi-lab-cut; sync'; }

step_data_new() {
    say "== A new data disk on a machine that needs both its Tang servers"
    local ON_CTL=1 o s a b at
    t2_net there; way_m automatic 2; check $? "bound to both with the emergency key, Boot SSH out"
    t2_net away; check $? "t2 is away for the machine"
    data_attach; mounts_m "['$DD /mnt/data ext4']"; MOST=20000 LINES_SAID=2 apply_page m; say "     the page: $(data_said)"
    s=$(data_slots); [ -z "$s" ] && [ "$(data_files)" != 0 ]; check $? "no binding that is not proven (slots: ${s:-none}), its key file stays ($(data_files))"
    on $M 'mountpoint -q /mnt/data && echo kiwi-data > /mnt/data/proof && sync'; check $? "it is there and takes a file"
    a=$(header_sum); MOST=20000 LINES_SAID=1 apply_page m >/dev/null; b=$(header_sum); [ -n "$a" ] && [ "$a" = "$b" ]; check $? "another Apply while t2 is away writes nothing to its LUKS header"
    t2_net there; MOST=20000 LINES_SAID=2 apply_page m; check $? "t2 is back, an Apply"; say "     the page: $(data_said)"
    s=$(data_slots); [ "$(wc -w <<< "$s")" = 1 ] && [ "$(kids_of $DD | wc -w)" = 4 ]; check $? "bound once, to both with the emergency key (slot $s)"
    [ "$(data_files)" = 0 ]; check $? "its key file is gone"
    o=$(tang_start) && by_tang; check $? "a power cut: Tang opened it ($o)"; data_open; check $? "its data disk is open, the file is there"
    a=$(header_sum); MOST=20000 LINES_SAID=1 apply_page m >/dev/null; b=$(header_sum); [ "$a" = "$b" ]; check $? "one more Apply leaves its LUKS header as it is"
}

step_data_cut() {
    say "== Power cuts in the middle of a data disk's new binding"
    local ON_CTL=1 o s a at
    for at in ${CUTS:-bind unbind 0.3 0.8 1.5 2.5}; do
        cutter "$at"; a=$(kids_of $DD); o=$(boot_id)
        kpy "print(unlock.data_disks(h('m'), tgt('m'), servers=servers, anew=True))" > "$L/cut.txt" 2>&1
        s=$(opens 200 "$o"); check $? "cut at $at: it is up again ($s)"; data_open; check $? "   its data disk is open, the file is there"
        cutter ""; say "     slots $(data_slots)"
        MOST=20000 LINES_SAID=1 apply_page m >/dev/null; check $? "   the Apply after it"
        s=$(data_slots); [ "$(wc -w <<< "$s")" = 1 ] && [ "$(kids_of $DD | wc -w)" = 4 ]; check $? "   one binding, to both (slot $s; $(data_said))"
        a=$(header_sum); LINES_SAID=1 apply_page m >/dev/null; [ "$a" = "$(header_sum)" ]; check $? "   and the next one leaves it"
    done
    o=$(tang_start) && by_tang; check $? "a power cut: Tang opened it ($o)"; data_open; check $? "its data disk is open"
}

PC=$N.50        # a PC with Kiwi Agent, on the VM that add_page made
pc() { on $PC "$@"; }
pc_now() { pc "rm -f /run/kiwi-client-agent.last; /usr/local/sbin/kiwi-client-agent now >/dev/null 2>&1; true"; }
pc_state() { pc 's=/var/lib/kiwi-client; echo "slot $(cat $s/unlock.slot), on the disk $(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | cut -d: -f1 | tr "\n" " "), header $(cryptsetup luksDump $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | sed -n "s/^Epoch:[[:space:]]*//p"), hold $([ -e $s/unlock.hold ] && echo yes || echo no), agent $(sed -n "s/^VERSION=//p" /usr/local/sbin/kiwi-client-agent | head -n 1)"'; }
pc_agent() { python3 -c "import sys; sys.path.insert(0, '$1/lib'); from kiwiserver import clientagent as c; print(c.SCRIPT % {'dir': c.DIR, 'version': c.VERSION, 'cil': c.CIL}, end='')" | pc "install -m 0755 /dev/stdin /usr/local/sbin/kiwi-client-agent"; }      # TREE: the agent of that checkout
pc_starts() { host "$V destroy $P-n >/dev/null 2>&1; $V start $P-n >/dev/null"; M=$PC opens 200; }
lookup() {      # broken|right: the control node cannot say which keys the Tang servers have: it does not reach them, was restarted, and has no copy of what they said
    if [ "$1" = broken ]; then
        on $CTL "nft add table inet kiwi_lab; for h in output forward; do nft add chain inet kiwi_lab \$h \"{ type filter hook \$h priority -300; }\"; nft add rule inet kiwi_lab \$h ip daddr { $T1, $T2 } drop; done
            podman restart kn-control >/dev/null"
        within 90 page say /machines >/dev/null
        on $CTL "podman exec kn-control sh -c 'mv /fleet/secrets/tang_adv.json /fleet/secrets/tang_adv.lab; rm -f /run/kiwi/*/client-unlock/*'"
        ! kiwi client policy "$L/fleet.yaml" $P-pc >/dev/null 2>&1
    else on $CTL "nft delete table inet kiwi_lab; podman exec kn-control sh -c 'mv /fleet/secrets/tang_adv.lab /fleet/secrets/tang_adv.json'"; kiwi client policy "$L/fleet.yaml" $P-pc >/dev/null 2>&1; fi; }

step_pc_up() {
    say "== A PC with Kiwi Agent, its disk bound to t1 and t2"
    local ON_CTL=1 s
    host "$V start $P-n >/dev/null 2>&1"; M=$PC opens 200 >/dev/null; check $? "the VM runs"
    # (a light key slot in place of its own: that one needs more than 1 GB of memory, and such a VM may have no more)
    { echo "$PW"; on $CTL "podman exec kn-control sh -c 'cat /fleet/secrets/luks/$P-n.key'"; echo; } | pc 'IFS= read -r b; IFS= read -r a; umask 077; d=$(blkid -t TYPE=crypto_LUKS -o device | head -n 1)
        systemctl disable --now kiwi-agent.timer kiwi-agent.service >/dev/null 2>&1; rm -rf /var/lib/kiwi-server/engine
        for s in $(clevis luks list -d $d | cut -d: -f1); do clevis luks unbind -f -d $d -s $s; done
        printf %s "$a" > /run/a; printf %s "$b" > /run/b
        if cryptsetup open --test-passphrase --key-file /run/a $d; then cryptsetup luksAddKey -q --pbkdf pbkdf2 --key-file /run/a $d /run/b && cryptsetup luksRemoveKey -q $d /run/a; fi
        cryptsetup open --test-passphrase --key-file /run/b $d; r=$?; rm -f /run/a /run/b; exit $r'
    check $? "a machine of the network no more: its bindings are gone, the lab's LUKS password alone opens it"
    kpy "
import yaml
raw = yaml.safe_load(open(fleet.path)); raw['hosts'].pop(P + '-n', None)
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)"
    kiwi client add "$L/fleet.yaml" $P-pc > "$L/pc.txt" 2>&1 || grep -q "is a desktop already" "$L/pc.txt"; check $? "$P-pc is a computer of the network"; rm -f "$L/pc.txt"
    kpy "
import yaml
raw = yaml.safe_load(open(fleet.path)); raw['clients'][P + '-pc'] = dict(raw['clients'].get(P + '-pc') or {}, unlock={'rings': ['t1', 't2']})
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)"
    # its enrolment code from its page, used as its person's Kiwi Agent would (the code is on no screen here)
    LINES_SAID=0 page find /desktops/$P-pc/join '([0-9A-Z]{5}-){4}[0-9A-Z]{5}'; { cat "$L/page.txt"; echo; } | pc "umask 077; IFS= read -r code; grep -q ' control.home' /etc/hosts || echo '$CTL control.home' >> /etc/hosts
        curl -sS --fail --cacert /usr/local/share/ca-certificates/kiwiCA.crt https://control.home/api/client/join/\$code > /run/pc.sh && bash /run/pc.sh > /run/pc.log 2>&1 </dev/null; r=\$?; rm -f /run/pc.sh; exit \$r"
    check $? "Kiwi Agent is on it, enrolled"; rm -f "$L/page.txt"
    s=$(within 300 pc_waits); check $? "its agent has its profile with the Clevis policy ($s)"
    printf '%s' "$PW" | pc "/usr/local/sbin/kiwi-client-agent bind --stdin >/run/pc.log 2>&1"; check $? "its person binds it: $(pc_state)"
    within 200 pc_always >/dev/null; s=$(pc_starts); check $? "a power cut: it starts without a password ($s)"
}
pc_always() { WHO=$P-pc always && WHO=$P-pc always $T2 t2; }
pc_waits() { pc_now; pc "test -s /var/lib/kiwi-client/unlock.json"; }

step_lookup() {
    say "== The control node cannot say which keys the Tang servers have: neither a PC nor a machine loses its binding"
    local ON_CTL=1 o s a b c
    a=$(pc_state); b=$(epoch); say "     before: PC $a; $P-m header $b"
    lookup broken; check $? "the control node does not reach t1 and t2, was restarted and knows no key of theirs"
    pc_now; sleep 400; pc_now; s=$(pc_state); say "     after 7 min: PC $s"
    [ "${a%%, hold*}" = "${s%%, hold*}" ]; check $? "the PC's binding is as it was"
    on $CTL "podman logs --since 9m kn-control 2>&1 | grep -i 'policy' | sort | uniq -c | tail -n 3 | cut -c1-200" | sed 's/^/     /'
    MOST=20000 LINES_SAID=3 apply_page m; [ "$b" = "$(epoch)" ]; check $? "the machine's is, after an Apply too (its agent: $(agent_says))"
    o=$(pc_starts); check $? "a power cut of the PC: it starts without a password ($o)"
    o=$(tang_start) && by_tang; check $? "...and of the machine: Tang opened it ($o)"
    lookup right; check $? "the control node reaches them again"
    s=$(within 600 pc_right); check $? "the PC has its policy and this agent ($s): $(pc_state)"
    [ "$b" = "$(epoch)" ]; check $? "the machine's binding was not touched"
    o=$(pc_starts); check $? "a power cut of the PC ($o)"
}
pc_right() { pc_now; local s; s=$(pc_state); [[ $s == *"hold no, agent 75"* ]]; }

step_pc_older() {
    say "== The same with an agent from before 75 on the PC (OLD_AGENT: a checkout that has it)"
    local ON_CTL=1 o s a
    [ -d "${OLD_AGENT:-}" ] || { say "     not tried: OLD_AGENT names no checkout"; return 0; }
    pc_to "'t1', 't2'" "http://$T1 http://$T2 "; check $? "bound to one of t1 and t2: $(pc_state)"
    lookup broken; check $? "the control node does not reach t1 and t2, was restarted and knows no key of theirs"
    a=$(pc_state); pc_now; sleep 20; pc_now; s=$(pc_state); [ "${a%%, hold*}" = "${s%%, hold*}" ] && [[ $s == *"hold yes"* ]]; check $? "this agent keeps its binding ($s)"
    pc_agent "$OLD_AGENT"; pc "rm -f /var/lib/kiwi-client/unlock.hold /var/lib/kiwi-client/profile.sum"; s=$(pc_state); [[ $s != *"agent 75" ]]; check $? "the older one is on it ($s)"
    s=$(within 600 pc_newer); check $? "it gets its profile and with it this agent, the keys still unknown ($s): $(pc_state 2>/dev/null)"
    lookup right; check $? "the control node reaches them again"
    s=$(within 900 pc_named "http://$T1 http://$T2 "); check $? "the PC has its policy ($s)"; pc_binds; s=$(within 700 pc_one); check $? "bound ($s): $(pc_state)"
    o=$(pc_starts); check $? "a power cut: it starts without a password ($o)"
}
pc_newer() { pc_now; [[ $(pc_state 2>/dev/null) == *"agent 75" ]]; }

step_pc_cut() {
    say "== A PC goes off in the middle of a new binding (its settings name other Tang servers; Rotate keys leaves a PC's keys)"
    local ON_CTL=1 at s o a now="'t1', 't2'"
    # (two required with the emergency key, 9 KB, leave no room for another binding in this VM's 16 KB header: its person binds it to one of the two first)
    pc_rings "$now"; s=$(within 900 pc_told); check $? "its settings need one of t1 and t2 ($s)"
    pc 'd=$(blkid -t TYPE=crypto_LUKS -o device | head -n 1); for s in $(clevis luks list -d $d | cut -d: -f1); do clevis luks unbind -f -d $d -s $s; done; rm -f /var/lib/kiwi-client/unlock.slot'
    printf '%s' "$PW" | pc "/usr/local/sbin/kiwi-client-agent bind --stdin >/run/pc.log 2>&1"; check $? "its person binds it: $(pc_state)"; now="'t1'"
    for at in ${CUTS:-bind unbind}; do
        pc "systemctl stop kiwi-client-agent.timer"; a=$(pc_state)
        M=$PC cutter "$at" any
        o=$(M=$PC boot_id); pc_rings "$now"; [ "$now" = "'t1'" ] && now="'t1', 't2'" || now="'t1'"
        for i in $(seq 40); do      # (not waited for: its SSH connection would stand after the cut)
            [ "$(M=$PC boot_id)" = "$o" ] || break
            pc "rm -f /run/kiwi-client-agent.last; systemctl start --no-block kiwi-client-agent.service"; sleep 15; done
        s=$(M=$PC opens 200 "$o"); check $? "off at $at: it starts without a password ($s): $(pc_state)"
        M=$PC cutter ""
        s=$(within 700 pc_one); check $? "   one binding, the one its agent knows ($s): $a -> $(pc_state)"
        o=$(pc_starts); check $? "   a power cut: it starts without a password ($o)"
    done
}
pc_rings() { kpy "
import yaml
raw = yaml.safe_load(open(fleet.path)); raw['clients'][P + '-pc']['unlock'] = {'rings': [$1], 'threshold': 1}
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)"; }
pc_told() { pc_now; pc 'f=/var/lib/kiwi-client/unlock.json; ! grep -q "\"sss\"" $f && [ "$(grep -o "\"url\"" $f | wc -l)" = 2 ]'; }        # (one of two: no emergency part)
pc_one() { pc_now; pc 's=/var/lib/kiwi-client; [ "$(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | cut -d: -f1)" = "$(cat $s/unlock.slot)" ] && [ "$(sha256sum < $s/unlock.json | cut -d" " -f1)" = "$(cat $s/unlock.sum)" ] && [ ! -e $s/unlock.before ]'; }

pc_named() { pc_now; [ "$(pc 'grep -oE "http://[0-9.]+" /var/lib/kiwi-client/unlock.json | sort -u | tr "\n" " "')" = "$1" ]; }
pc_to() {       # RINGS "URL URL ": its settings name these, and its disk is bound to them (by its person where its agent cannot)
    pc_rings "$1"; within 900 pc_named "$2" >/dev/null || return 1
    pc_binds; within 700 pc_one; }
pc_binds() { [ -n "$(pc 'cat /var/lib/kiwi-client/unlock.slot 2>/dev/null')" ] || { printf '%s' "$PW" | pc "/usr/local/sbin/kiwi-client-agent bind --stdin >/run/pc.log 2>&1" && say "     (its person bound it)"; }; }
pc_off() {      # WHEN COMMAND...: it goes off at that step of the change that COMMAND makes
    local o; M=$PC cutter "$1" any; o=$(M=$PC boot_id); shift; "$@"
    for i in $(seq 40); do [ "$(M=$PC boot_id)" = "$o" ] || return 0; pc "rm -f /run/kiwi-client-agent.last; systemctl start --no-block kiwi-client-agent.service"; sleep 15; done; return 1; }
pc_no_rings() { kpy "
import yaml
raw = yaml.safe_load(open(fleet.path)); raw['clients'][P + '-pc'].pop('unlock', None)
util.write_text(fleet.path, yaml.safe_dump(raw, sort_keys=False), 0o600)"; }

step_pc_old_away() {
    say "== A PC goes off in the middle of a new binding, and its old Tang server is gone when it starts"
    local ON_CTL=1 o
    pc_to "'t1'" "http://$T1 "; check $? "bound to t1 alone: $(pc_state)"
    pc_off bind pc_rings "'t1', 't2'"; check $? "off after the new binding, to one of t1 and t2"
    host "$V destroy $P-tang >/dev/null"; o=$(pc_starts); check $? "t1's machine is off: it starts without a password, by t2 ($o): $(pc_state)"
    o=$(within 700 pc_one); check $? "   one binding, the one its agent knows ($o): $(pc_state)"
    o=$(pc_starts); check $? "   a power cut, t1 still off: it starts without a password ($o)"
    host "$V start $P-tang >/dev/null"; within 120 on $T1 true >/dev/null; check $? "t1 is back"
}

step_pc_unbound_cut() {
    say "== A PC goes off right after its disk was unbound, and its settings name the same Tang server again"
    local ON_CTL=1 o
    pc_to "'t2'" "http://$T2 "; check $? "before: bound to t2: $(pc_state)"
    pc_off unbind pc_no_rings; check $? "off right after its disk was unbound"
    pc_rings "'t2'"         # (before it is up again: it hears no second time that it is to unbind)
    host "$V destroy $P-n >/dev/null 2>&1; $V start $P-n >/dev/null"; sleep 30; ! M=$PC up_now; check $? "it waits for its LUKS password: no binding is left"
    printf '%s\n' "$PW" | host "cat > $D/n.keys.new && mv $D/n.keys.new $D/n.keys"
    o=$(M=$PC opens 120); check $? "its password opens it ($o): $(pc_state 2>/dev/null)"
    o=$(within 300 pc_unnoted); check $? "its agent knows that the binding is gone ($o): $(pc_state 2>/dev/null)"
    pc_binds; o=$(within 700 pc_one); check $? "bound to t2 again ($o): $(pc_state)"
    o=$(pc_starts); check $? "a power cut: it starts without a password ($o)"
}
pc_unnoted() { pc_now; [ "$(pc 'cat /var/lib/kiwi-client/unlock.slot 2>/dev/null; clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | wc -l')" = 0 ] || pc_one; }

step_pc_bound_cut() {
    say "== A PC goes off as soon as its person has bound it"
    local ON_CTL=1 o
    pc_no_rings; o=$(within 400 pc_free); check $? "before: no binding ($o): $(pc_state)"
    pc_rings "'t2'"; o=$(within 300 pc_waits); check $? "its settings name t2 ($o)"
    pc_binds; o=$(pc_starts); check $? "a power cut at once: it starts without a password ($o)"
    pc '[ "$(cat /var/lib/kiwi-client/unlock.slot)" = "$(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | cut -d: -f1)" ]'
    check $? "its agent knows the binding: $(pc_state)"
}
step_pc_unbind() {
    say "== The PC's settings name no Tang server any more"
    local ON_CTL=1 s
    pc_no_rings
    s=$(within 400 pc_free); check $? "its agent unbinds its disk ($s): $(pc_state)"
    ! pc "ls /var/lib/kiwi-client | grep '^unlock' | grep -vE 'told|tried'"; check $? "and keeps no file of it"
}
MA=$N.60 AWAY=vpn.example.org     # the lab's master, by a name that the lab's own network answers
pc_type() { host "printf '%s\\n' '$PW' > $D/n.keys"; }                                      # the LUKS password at its console
pc_slots() { pc 's=/var/lib/kiwi-client; echo "home $(cat $s/unlock.slot 2>/dev/null), away $(cat $s/away.slot 2>/dev/null), on the disk $(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | sed "s/:.*http:../=/; s/\".*//" | tr "\n" " ")"'; }
home_port() {   # shut|open: the PC's network cards reach the Tang server for home or not (it is somewhere else then)
    if [ "$1" = shut ]; then on $N.20 "nft add table inet lab_home; nft add chain inet lab_home in '{ type filter hook prerouting priority -350; }'; nft add rule inet lab_home in ip saddr { $PC, $N.100-$N.150 } tcp dport 7500 drop"
    else on $N.20 "nft delete table inet lab_home 2>/dev/null; true"; fi; }
step_public_up() {
    say "== A master with a public address, a Tang server at home on the encrypted machine, and a PC that is bound to it"
    local ON_CTL=1 s
    host "$V net-update $NET add dns-host \"<host ip='$MA'><hostname>$AWAY</hostname></host>\" --live; $V net-update $NET add ip-dhcp-range \"<range start='$N.100' end='$N.150'/>\" --live" >/dev/null 2>&1
    vm_make ma $MA 1024 && answers $MA 300; check $? "the master's VM answers"; on $MA "cloud-init status --wait >/dev/null 2>&1; true"
    rings_on "net = {'address': '$MA/24', 'gateway': '$N.1', 'dhcp': False}
hosts[P + '-ma'] = {'role': 'master', 'target': 'debian', 'network': net, 'quiet': ['disk-plain'], 'master': {'modules': ['vpn-server', 'dns'], 'vpn-server': {'wg_host': '$AWAY'}, 'dns': {'mullvad_socks': False}}}
hosts[P + '-m']['node'].update(vpn=True, modules=['mesh', 'tang'], tang={'rings': {'home': '7500'}})"; check $? "both are in the network's settings"
    if on $MA "test -e /var/lib/kiwi-server/role.done" 2>/dev/null; then apply_page ma; else kiwi adopt "$L/fleet.yaml" $P-ma --as core@$MA --new-host-key --fingerprint "$(host "cat $D/seed-ma/fingerprint")" 2>&1 | tail -n 3 | command cut -c1-250; [ "${PIPESTATUS[0]}" = 0 ]; fi; check $? "$P-ma is adopted and applied"
    page run setup only=1 $P-m; apply_page m; check $? "Connect to VPN, then Apply on $P-m"
    s=$(within 120 on $M "podman exec kn-tang-home true 2>/dev/null; ping -c 1 -W 2 10.8.0.1 >/dev/null"); check $? "it has a Tang server, and reaches the master through the VPN ($s)"
    rings_on "raw['clients'][P + '-pc'] = dict(raw['clients'].get(P + '-pc') or {}, unlock={'rings': ['home']})"
    pc "rm -f /etc/initramfs-tools/conf.d/kiwi-unlock"        # (from its time as a machine of the network: a fixed address without DNS)
    s=$(within 300 pc_waits); check $? "its agent has its profile with the Clevis policy ($s)"
    printf '%s' "$PW" | pc "/usr/local/sbin/kiwi-client-agent bind --stdin >/run/pc.log 2>&1"; check $? "its person binds it: $(pc_slots)"
}
pub_port() { kpy "
from kiwiserver import away
print(away.port_of('home-public'))" | tail -n 1; }
stranger() {    # PATH [PORT]: what somebody without a VPN gets from the master's public port (an HTTP status, 000: nothing there)
    on $CTL "curl -s -m 5 -o /run/stranger -w '%{http_code}' http://$MA:${2:-$PORT}/$1"; }
pc_cut() { M=$PC; host "$V destroy $P-n >/dev/null 2>&1; $V start $P-n >/dev/null"; }
pc_by() { pc "cat /run/kiwi-away/*.log 2>/dev/null" | grep -o "unlocked by slot [0-9]*" | tail -n 1; }
pc_two() { pc_now; pc 's=/var/lib/kiwi-client; [ -s $s/away.slot ] && [ "$(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | wc -l)" = 2 ] && [ -s $s/boot.sum ]'; }
pc_one_slot() { pc_now; pc 's=/var/lib/kiwi-client; [ ! -s $s/away.slot ] && [ "$(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | wc -l)" = 1 ]'; }
page_waits() { LINES_SAID=0 page say /desktops/$P-pc >/dev/null; grep -o "[A-Z][a-z ]*unlock, away from home" "$L/page.txt" | head -n 1 > "$L/waits.txt"; [ -s "$L/waits.txt" ]; }
pc_key() { on $N.20 "podman exec kn-tang-$1 sh -c 'cat /db/machines/$P-pc.thp; echo; ls /db/machines | grep -c \"^$P-pc.old\"'" 2>/dev/null | tr '\n' ' '; }      # RING: its key there, and how many files of the one before
pc_finished() { pc_finished_at home "$1"; }
no_home() { [ "$(pc "curl -s -m 3 -o /dev/null -w '%{http_code}' http://$N.20:7500/adv")" = 000 ]; }
pub_watch() {   # the seconds from the public part's first answer for the PC to its key being gone there, into $L/watch.txt
    on $N.20 "a=; for i in \$(seq 600); do
        [ -n \"\$a\" ] || ! podman logs --since 3s kn-tang-home-public 2>&1 | grep -q '/rec/.* 200' || a=\$(date +%s)
        if [ -n \"\$a\" ] && ! /usr/local/sbin/kiwi-tang-keys podman kn-tang-home-public 0 said | grep -q 'now:[^ ]*$P-pc,'; then echo \$((\$(date +%s) - a)); exit 0; fi
        sleep 0.5; done; echo 'not within 300 s'; exit 1" > "$L/watch.txt" 2>/dev/null; }
pc_waits_away() {       # it is somewhere else, waits, and only Unlock disk opens it
    local o w p; pc_cut; w=$(boot_only 60); p=$(within 120 page_waits); (pub_watch &); kiwi unlock "$L/fleet.yaml" $P-pc >/dev/null 2>&1
    o=$(opens 120); local r=$?; echo "it ${w}; the page says \"$(cat "$L/waits.txt")\" ($p); Unlock disk: $o, $(pc_by)"; [[ $r = 0 && $w == waits ]] && no_home; }        # (by which loop: Clevis's own or ours, both ask on)
pc_renew() {    # its agent has this checkout's version by now, maybe not its text: it fetches it as an older one
    pc "sed -i 's/^VERSION=[0-9]*$/VERSION=75/' /usr/local/sbin/kiwi-client-agent; sed -n 's/^echo \"agent \([0-9]*\)\"$/\1/p' /etc/kiwi-client/facts.sh > /var/lib/kiwi-client/agent.want"; local s; s=$(within 300 pc_new_text); check $? "its agent is this checkout's ($s)"; }
pc_asked() { on $N.20 "podman logs --since ${1}s kn-tang-home-public 2>&1 | grep -c '/rec/'"; }        # SECONDS: how often a computer asked the public part for its key
pc_order() { pc 'LC_ALL=C cryptsetup luksDump $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | sed -n "/^Tokens:/,/^Digests:/s/^.*Keyslot: *//p" | tr "\n" " "'; }       # its slots as Debian's boot system asks them
step_public() {
    say "== Publicly available: a laptop away from home, the whole way"
    local ON_CTL=1 M=$PC PORT o s k
    home_port open; PORT=$(pub_port); M=$PC opens 60 >/dev/null || pc_type
    if [ "$(stranger adv)" = 200 ]; then kiwi unlock "$L/fleet.yaml" $P-pc --away off >/dev/null 2>&1; within 300 pc_one_slot >/dev/null; kiwi ring "$L/fleet.yaml" home private >/dev/null 2>&1; fi      # (from an earlier run)
    pc_renew
    s=$(stranger adv); [ "$s" = 000 ]; check $? "before: nothing at the master's port $PORT ($s)"
    kiwi ring "$L/fleet.yaml" home public 2>&1 | tail -n 4 | command cut -c1-200; on $N.20 "podman ps --format '{{.Names}}'" | grep -qx kn-tang-home-public; check $? "Publicly available is on: its second container runs"
    s=$(stranger adv); [ "$s" = 200 ]; check $? "a stranger gets the public part's signing keys ($s)"
    s=$(stranger adv 7500); [ "$s" = 000 ]; check $? "...and nothing at the port of the machines ($s)"
    apply_page ma; s=$(stranger adv); [ "$s" = 200 ]; check $? "an Apply of the master alone leaves the port open ($s)"
    kiwi unlock "$L/fleet.yaml" $P-pc --away on-demand 2>&1 | tail -n 1 | command cut -c1-160
    s=$(within 400 pc_two); check $? "its agent binds the second slot and puts its part into the boot system ($s): $(pc_slots)"
    pc_cut; o=$(opens 120); check $? "at home: it opens by itself ($o; $(pc_by))"
    home_port shut; o=$(pc_waits_away); check $? "away, On demand: $o"
    within 60 test -s "$L/watch.txt" >/dev/null; s=$(cat "$L/watch.txt"); [[ $s =~ ^[0-9]+$ && $s -le 30 ]]; check $? "...and its key is gone from the public part $s s after the first answer"
    home_port open; pc_cut; o=$(opens 120); s=$(pc_asked 25); [ "$s" = 0 ]; check $? "back at home: it opens by itself ($o), the public part was asked $s times"; home_port shut
    kiwi unlock "$L/fleet.yaml" $P-pc --away automatic 2>&1 | tail -n 1 | command cut -c1-160; sleep 5
    pc_cut; o=$(opens 120); s=$(pc_by); no_home; check $? "away, Automatic: it opens by itself ($o; ${s:-by the loop of Clevis})"
    home_port open; o=$(pc_slots) k=$(pc_key home); kiwi rotate "$L/fleet.yaml" tang $P-pc 2>&1 | tail -n 2 | command cut -c1-200; s=$(within 500 pc_rotated "$o"); check $? "a new Tang key for it: both slots are bound anew ($s): $(pc_slots)"
    s=$(within 200 pc_finished "$k"); check $? "...and the key before is gone at the Tang server ($s)"
    s=$(pc_order); [ "${s%% *}" = "$(pc 'cat /var/lib/kiwi-client/unlock.slot')" ]; check $? "its boot system asks for home's binding first (slots $s)"
    sleep 30; pc_cut; o=$(opens 120); s=$(pc_asked 29); [ "$s" = 0 ]; check $? "at home after that: $o, the public part was asked $s times"
    home_port shut; pc_cut; o=$(opens 120); check $? "away after that: $o, $(pc_by), the public part was asked $(pc_asked 60) times"
    home_port open; k=$(pc_key home); kiwi rotate "$L/fleet.yaml" tang $P-pc >/dev/null 2>&1       # (and Away from home is Off before its agent reports again)
    kiwi unlock "$L/fleet.yaml" $P-pc --away off 2>&1 | tail -n 1 | command cut -c1-160; s=$(within 300 pc_one_slot); check $? "Off: the second slot goes ($s): $(pc_slots)"
    s=$(within 900 pc_finished "$k"); check $? "the new key of just before is not left half done: the one before is gone ($s)"
    home_port shut; pc_cut; o=$(boot_only 60); check $? "away with Off: it ${o}"; pc_type; opens 60 >/dev/null; check $? "...and its LUKS password opens it"
    home_port open; kiwi ring "$L/fleet.yaml" home private 2>&1 | tail -n 2 | command cut -c1-200; s=$(stranger adv); [ "$s" = 000 ]; check $? "Publicly available is off: nothing at the port ($s)"
    ! on $N.20 "podman ps -a --format '{{.Names}}'" | grep -qx kn-tang-home-public; check $? "its container is gone"
    pc_cut; o=$(opens 120); check $? "at home: it opens by itself ($o)"
    s=$(away_left); [ -z "$s" ]; check $? "nothing of it is left on the PC, the Tang server, the master and the control node${s:+: $s}"
}
away_left() {   # what the four still have of a laptop's unlock away from home after Off and Publicly available off (the public part's folder stays, with its signing keys)
    pc 'ls /var/lib/kiwi-client | grep "^away\." | sed "s/^/PC: /"; [ "$(clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1) | wc -l)" = 1 ] || echo "PC: more than one binding"; grep -l "away@" /var/lib/kiwi-client/*.json 2>/dev/null | sed "s/^/PC: /"'
    on $N.20 "podman ps -a --format '{{.Names}}' | grep -- -public | sed 's/^/Tang server: /'; find / -xdev -path '*tang/home-public/*' -name '$P-pc*' | sed 's/^/Tang server: /'; ss -ltnH 'sport = :7590' | sed 's/^/Tang server: /'"
    on $MA "find / -xdev -name public.ports -not -path '*/engine/*' -exec cat {} + | grep . | sed 's/^/master, its ports: /'; c=\$(podman ps --format '{{.Names}}' | grep -E 'vpn|wg' | head -n 1); podman exec \$c iptables-save 2>/dev/null | grep -E 'dport $PORT' | sed 's/^/master: /'"
    kpy "
import json, os
at = os.path.dirname(fleet.path)
c = (fleet.raw.get('clients') or {}).get(P + '-pc') or {}
if 'away' in (c.get('unlock') or {}): print('control node: its settings', c['unlock'])
if (((fleet.raw['hosts'][P + '-m']['node'].get('tang')) or {}).get('public')): print('control node: tang.public')
for dirpath, _dirs, files in os.walk(at + '/secrets'):
    for n in files:
        if n.startswith(('tang_', 'unlock_')) and n.endswith('.json') or n == 'unlock_away':
            try: d = json.load(open(os.path.join(dirpath, n)))
            except ValueError: continue
            for k, v in (d.items() if isinstance(d, dict) else []):
                if n in ('tang_ports.json',) and v or n in ('tang_gone.json',) and P + '-pc' in json.dumps(v) or n == 'tang_renewed.json' and k == P + '-pc' or 'public' in str(k) and P + '-pc' in json.dumps(v):
                    print('control node:', n, k, json.dumps(v)[:80])
" | grep '^control node' || true; } 2>/dev/null
# the PC's own clevis, which stops at the binding that goes (/run/cut-here: before|after, its slot). The next start knows nothing of it
pc_hook() {     # before|after SLOT
    pc "printf '%s\n' '#!/bin/bash' 'read -r at old 2>/dev/null < /run/cut-here || exec /usr/bin/clevis \"\$@\"' \
        'if [[ \"\$* \" == \"luks unbind \"*\" -s \$old \"* ]]; then [ \$at = before ] || /usr/bin/clevis \"\$@\" </dev/null; : > /run/at-cut; sleep 3000; fi' \
        'exec /usr/bin/clevis \"\$@\"' > /usr/local/sbin/clevis; chmod 0755 /usr/local/sbin/clevis; echo '$1 $2' > /run/cut-here"; }
step_public_cut() {
    say "== A power cut while the binding for away from home is replaced"
    local ON_CTL=1 M=$PC PORT at o s k old
    home_port open; PORT=$(pub_port); M=$PC opens 60 >/dev/null || pc_type
    pc_renew
    [ "$(stranger adv)" = 200 ] || kiwi ring "$L/fleet.yaml" home public 2>&1 | tail -n 1 | command cut -c1-200
    kiwi unlock "$L/fleet.yaml" $P-pc --away automatic 2>&1 | tail -n 1 | command cut -c1-160; s=$(within 500 pc_two); check $? "Away from home is Automatic ($s): $(pc_slots)"
    for at in before after; do
        old=$(pc 'cat /var/lib/kiwi-client/away.slot'); o=$(pc_slots) k=$(pc_key home-public); pc_hook $at "$old"
        kiwi rotate "$L/fleet.yaml" tang $P-pc 2>&1 | tail -n 1 | command cut -c1-200
        s=$(within 500 pc "test -e /run/at-cut"); check $? "a new Tang key for it: its agent is at the old binding, slot $old ($s, $at it goes)"
        echo "     $(pc_slots); noted: $(pc "head -n 1 /var/lib/kiwi-client/away.rollback")"
        pc_cut; s=$(opens 200); check $? "power off and on, at home: it opens by itself ($s)"
        s=$(within 500 pc_rotated "$o"); check $? "its agent comes to an end: one for home, one for away ($s): $(pc_slots)"
        pc '! test -e /var/lib/kiwi-client/away.rollback'; check $? "...and nothing is left to settle"
        s=$(within 900 pc_finished_at home-public "$k"); check $? "the key before is gone at the public part ($s)"
        home_port shut; pc_cut; s=$(opens 200); check $? "away from home it opens by itself ($s, $(pc_by))"; home_port open
    done
    pc "rm -f /usr/local/sbin/clevis"
    kiwi unlock "$L/fleet.yaml" $P-pc --away off 2>&1 | tail -n 1 | command cut -c1-160; s=$(within 300 pc_one_slot); check $? "Off: one binding is left ($s): $(pc_slots)"
    kiwi ring "$L/fleet.yaml" home private >/dev/null 2>&1; pc_cut; s=$(opens 120); check $? "at home it opens by itself ($s)"
}
step_public_tang_cut() {
    say "== The Tang server's own machine loses its power while Publicly available is applied to it"
    local ON_CTL=1 M=$PC PORT o s k j
    home_port open; PORT=$(pub_port); M=$PC opens 60 >/dev/null || pc_type
    [ "$(stranger adv)" = 000 ] && ! on $N.20 "podman container exists kn-tang-home-public"; check $? "before: not publicly available"
    k=$(pc_key home); kiwi ring "$L/fleet.yaml" home public > "$L/ring.txt" 2>&1 & j=$!
    s=$(date +%s); on $N.20 'for i in $(seq 1500); do podman container exists kn-tang-home-public && exit 0; sleep 0.2; done; exit 1'; check $? "its second container is just made ($(($(date +%s) - s)) s): power off"
    host "$V destroy $P-m >/dev/null 2>&1; $V start $P-m >/dev/null"
    wait $j; say "     the switch says: $(grep -v '^::' "$L/ring.txt" | tail -n 2 | tr '\n' ' ' | command cut -c1-300)"
    sleep 20; host "printf '%s\\n' '$PW' > $D/m.keys"; s=$(M=$N.20 opens 200); check $? "it starts again with its LUKS password ($s)"
    s=$(within 200 on $N.20 "podman exec kn-tang-home true 2>/dev/null"); check $? "its Tang server for home runs ($s)"
    [ "$(pc_key home)" = "$k" ]; check $? "...with the PC's key as it was"
    pc_cut; o=$(opens 200); check $? "the PC at home: it opens by itself ($o)"
    say "     a stranger at the port now: $(stranger adv)"
    apply_page m; kiwi ring "$L/fleet.yaml" home public 2>&1 | tail -n 2 | command cut -c1-200; s=$(stranger adv); [ "$s" = 200 ]; check $? "after an Apply it is publicly available ($s)"
    kiwi unlock "$L/fleet.yaml" $P-pc --away automatic 2>&1 | tail -n 1 | command cut -c1-160; s=$(within 500 pc_two); check $? "Away from home is Automatic ($s): $(pc_slots)"
    home_port shut; pc_cut; s=$(opens 200); check $? "away from home it opens by itself ($s, $(pc_by))"; home_port open
    kiwi unlock "$L/fleet.yaml" $P-pc --away off 2>&1 | tail -n 1 | command cut -c1-160; s=$(within 300 pc_one_slot); check $? "Off: one binding is left ($s): $(pc_slots)"
    kiwi ring "$L/fleet.yaml" home private >/dev/null 2>&1; pc_cut; s=$(opens 120); check $? "at home it opens by itself ($s)"
}
pc_new_text() { pc_now; [ "$(pc "sha256sum < /usr/local/sbin/kiwi-client-agent")" = "$(python3 -B -c "import sys; sys.path.insert(0, '$top/lib'); from kiwiserver import clientagent as c; print(c.SCRIPT % {'dir': c.DIR, 'version': c.VERSION, 'cil': c.CIL}, end='')" | sha256sum)" ]; }
pc_finished_at() { [[ $(pc_key "$1") == *" 0 " && $(pc_key "$1") != "$2" ]]; }
pc_rotated() { pc_two || return 1; local n; n=$(pc 's=/var/lib/kiwi-client; cat $s/unlock.slot $s/away.slot | tr "\n" " "'); [[ $1 != "home ${n%% *}, "* && $1 != *", away $(echo $n | command cut -d' ' -f2), "* ]]; }
pc_free() { pc_now; [ -z "$(pc 'clevis luks list -d $(blkid -t TYPE=crypto_LUKS -o device | head -n 1)')" ]; }

step_add_page() {
    say "== A machine added on the page (770): what its settings say of Boot SSH, and its Boot SSH after its first restarts"
    local ON_CTL=1 MC=n M=$N.50 s o DISK_PW
    rings_on "hosts[P + '-tang2']['node']['tang'] = {'rings': {'t2': '7500', 'home': '7502'}}"      # (the name Add looks for)
    LINES_SAID=3 apply_page tang2; check $? "$P-tang2 runs the Tang server home"
    page post /machines/add preset=minimal "address=$M" "name=$P-n" target=debian "gateway=$N.1"
    s=$(kpy "
import yaml
print(yaml.safe_load(open(fleet.path))['hosts'][P + '-n'].get('unlock'), '|', h('n').cfg['unlock'].get('ssh'), h('n').boot_ssh_reason or 'no reason', '|', unlock.takes_password(h('n')))")
    [[ $s == "{'rings': ['home']} |"* ]]; check $? "its settings: rings home, no word about Boot SSH ($s)"
    # its installation, by this drill instead of its media: Debian with its root in LUKS, opened by the password its media would set
    kiwi render "$L/fleet.yaml" $P-n >/dev/null 2>&1
    DISK_PW=$(on $CTL "podman exec kn-control cat /fleet/secrets/luks/$P-n.once"); [ -n "$DISK_PW" ]; check $? "its one-time LUKS password is made"
    host "$V shutdown $P-m >/dev/null 2>&1; for i in \$(seq 40); do [ \"\$($V domstate $P-m)\" = 'shut off' ] && exit 0; sleep 2; done; $V destroy $P-m >/dev/null"
    vm_make n $M 2048 8 && encrypted_up; check $? "$P-n runs from its encrypted disk" || true
    page run setup only=1 $P-n; check $? "Set up on its page is done"
    s=$(there); check $? "Boot SSH is there ($s)"
    say "     bound to $(bound_urls $M); its LUKS password is $(on $CTL "podman exec kn-control sh -c 'test -e /fleet/secrets/luks/$P-n.once && echo still the one-time one || echo its own'")"
    o=$(tang_start) && by_tang; check $? "its first restart (a power cut): Tang opened it ($o)"
    apply_page n; s=$(gone); check $? "the next Apply takes Boot SSH out ($s)"
    s=$(watch_cut); o=$(opens 200) && by_tang && [ "$s" = "no SSH at boot" ]; check $? "its second restart: Tang opened it ($o), $s"
    apply_page n; s=$(gone); check $? "one more Apply changes nothing ($s)"
}

media_made() {
    say "== Use empty disk from install media: a machine added on the page, with an empty second disk in it"
    local s f t0
    page post /machines/add preset=minimal parts_shown=1 modules=reverse-proxy modules=paste "address=$M" "name=$P-n" target=debian "gateway=$N.1" auto_data_disk=1
    s=$(kpy "
import yaml
h = yaml.safe_load(open(fleet.path))['hosts'][P + '-n']
print(h.get('auto_data_disk'), h.get('mounts'), ','.join(h['node']['modules']))"); say "     its settings: $s"
    [[ $s == "True None "*paste* ]]; check $? "added with Use empty disk on, no data disk yet"
    rings_on "hosts[P + '-n'].update(install={'on_done': 'poweroff'}, updates={'enabled': False}, disk='/dev/disk/by-id/virtio-SYSTEM'); hosts[P + '-n'].setdefault('debian', {})['kernel_arguments'] = ['console=tty0', 'console=ttyS0,115200n8']"
    # (with `disk: auto` and two disks Debian's installer asks for the system disk at its console: docs/getting-started-reference.md)
    LINES_SAID=3 page run build $P-n; check $? "its install media are made on the control node"
    f=$(on $CTL "podman exec kn-control sh -c 'ls /run/kiwi/*/media/$P-n/$P-n.iso | head -n 1'"); [ -n "$f" ] || { check 1 "where they are"; return 1; }
    on $CTL "podman exec kn-control cat '$f'" | host "cat > $D/n.iso"
    room 3 || { check 1 "room on $VMHOST"; return 1; }
    host "set -e; cd $D; qemu-img create -q -f qcow2 n.qcow2 16G; qemu-img create -q -f qcow2 n-data.qcow2 3G
        virt-install --connect qemu:///system --name $P-n --memory 3072 --vcpus $CPUS --cpu host-passthrough --osinfo linux2022 --graphics none --noautoconsole \
            --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no \
            --network network=$NET,model=virtio --serial unix,path=$D/n.serial,mode=bind --disk path=$D/n.qcow2,bus=virtio,serial=SYSTEM,boot.order=2 \
            --disk path=$D/n-data.qcow2,bus=virtio,serial=KIWIEMPTY --disk path=$D/n.iso,device=cdrom,bus=sata,boot.order=1 --import >/dev/null
        setsid nohup python3 $D/con.py $D/n.serial $D/n.console $D/n.keys >/dev/null 2>&1 < /dev/null & echo \$! > $D/n.con.pid"; check $? "the VM $P-n starts from them, an empty second disk in it"
    t0=$(date +%s); s=; while [ $(($(date +%s) - t0)) -lt 3600 ]; do s=$(host "$V domstate $P-n" | head -n 1); [ "$s" = "shut off" ] && break; sleep 10; done
    [ "$s" = "shut off" ]; check $? "installed, switched off ($(($(date +%s) - t0)) s)"
    host "$V detach-disk $P-n sda --config >/dev/null; rm -f $D/n.iso"
}
media_keep() {  # the control node (memory and disk) and the machine's two disks as they are before its first start: the media's id counts once there
    host "set -e; cd $D; rm -rf keep; mkdir keep; $V save $P-ctl $D/keep/ctl.save >/dev/null; cp --reflink=auto ctl.qcow2 n.qcow2 n-data.qcow2 keep/; $V restore $D/keep/ctl.save >/dev/null"
    check $? "the control node and the machine's disks are kept"; media_clock; }
media_clock() { answers $CTL 60 && on $CTL "date -s @$(date +%s) >/dev/null"; check $? "the control node goes on, with the time of now"; }
media_back() {  # both as they were kept
    room 2 || { check 1 "room on $VMHOST"; return 1; }
    host "$V destroy $P-n >/dev/null 2>&1; $V destroy $P-ctl >/dev/null 2>&1; set -e; cd $D; rm -f ctl.qcow2 n.qcow2 n-data.qcow2; cp --reflink=auto keep/ctl.qcow2 keep/n.qcow2 keep/n-data.qcow2 .; $V restore $D/keep/ctl.save >/dev/null"
    check $? "the control node and the machine are back where they were kept"; media_clock; }
media_start() { # its first start, the one-time LUKS password typed; what is in the old folder of the apps is watched from its first SSH answer
    local s
    room 3 || { check 1 "room on $VMHOST"; return 1; }
    host "kill \$(cat $D/n.con.pid) 2>/dev/null; rm -f $D/n.serial $D/n.keys; : > $D/n.console; $V start $P-n >/dev/null
        setsid nohup python3 $D/con.py $D/n.serial $D/n.console $D/n.keys >/dev/null 2>&1 < /dev/null & echo \$! > $D/n.con.pid"
    ssh-keygen -q -R $M -f "$L/secrets/known_hosts" >/dev/null 2>&1
    for s in $(seq 80); do console n 900 | grep -q "Please unlock disk" && break; sleep 3; done
    sleep 4
    on $CTL "podman exec kn-control cat /fleet/secrets/luks/$P-n.once; echo" | host "cat > $D/n.keys.new && mv $D/n.keys.new $D/n.keys"
    answers $M 400; check $? "its first start, its one-time LUKS password typed"
    [ -z "${1:-}" ] || "$1"                     # (what has to run at its first report, some seconds from here)
    on $M "systemd-run -q --unit drill-watch sh -c 'while :; do [ -z \"\$(find /home/user/docker -type f 2>/dev/null | head -n 1)\" ] || date +%T.%N >> /run/drill-seen; sleep 0.3; done'"; check $? "the old folder of its apps is watched"; }
media_set() { kpy "
import yaml
h = yaml.safe_load(open(fleet.path))['hosts'][P + '-n']
print(h.get('auto_data_disk'), h.get('mounts'), h['node'].get('docker_dir'))"; }
media_job() {   # the control node's own job for the machine: STATE SECONDS-AFTER-THE-FIRST-REPORT it began and ended
    on $CTL "podman exec kn-control sh -c 'cat /run/kiwi/*/jobs/*.json'" | python3 -c '
import json, sys
first, name, text, at, d = float(sys.argv[1]), sys.argv[2], sys.stdin.read(), 0, json.JSONDecoder()
while at < len(text):
    j, at = d.raw_decode(text, at)
    while at < len(text) and text[at].isspace(): at += 1
    if name in j["hosts"] and j["user"] == "control": print(j["state"], *[round(j[k] - first) if j.get(k) else "-" for k in ("asked", "started", "ended")])' "$1" "$P-n" | tail -n 1; }
media_first() { # the seconds from its first report, and what it ran when
    on $M "journalctl -b -o short-unix -u kiwi-agent.service | grep -m 1 Starting | sed 's/[. ].*//'"; }
media_starts() { # the first start of each app's container: SECONDS after the first report
    on $M "podman events --since 2h --stream=false --filter event=start --filter event=create --format json" | python3 -c '
import json, sys
seen = {}
for x in sys.stdin:
    if x.strip():
        e = json.loads(x); n = e.get("Name") or ""
        if n.startswith("kn-"): seen.setdefault(n, []).append("%s %d s" % (e["Status"], int(e["time"]) - int(float(sys.argv[1]))))
print("; ".join("%s: %s" % (n, ", ".join(v)) for n, v in sorted(seen.items())))' "$1"; }
media_whole() { [ "$(on $M "findmnt -no FSTYPE /mnt/data; podman inspect -f '{{.State.Status}}' kn-paste kn-nginx 2>/dev/null; test -e /mnt/data/docker/kn-paste/conf.php && echo there" | tr '\n' ' ')" = "xfs running running there " ]; }
media_contact() {       # the first contact: the empty disk is taken before its role comes, and the apps never ran on the system disk
    local s first ran
    s=$(within 1500 media_whole); check $? "its apps run with their folders on the data disk ($s)"
    first=$(media_first); ran=$(on $M "podman inspect -f '{{.State.StartedAt}}' kn-paste kn-nginx | sort | tail -n 1")
    say "     first report $(date -d "@$first" +%T), the last app started $(($(date -d "${ran% *}" +%s) - first)) s after it"
    say "     containers, from the first report: $(media_starts "$first")"
    for s in $(seq 60); do [[ $(media_job "$first") == waiting* || $(media_job "$first") == running* ]] || break; sleep 5; done
    s=$(media_job "$first"); say "     the control node's job (state; asked, began, ended in s after the first report): $s"; [[ $s == ok* ]]; check $? "it ended well"
    s=$(media_set); say "     its settings: $s"; [[ $s == "None ['/dev/disk/by-id/virtio-KIWIEMPTY /mnt/data xfs'] /mnt/data/docker" ]]; check $? "the disk is taken, the switch used up"
    ran=$(on $M "podman inspect -f '{{.Id}} {{.State.StartedAt}}' kn-paste kn-nginx")
    sleep 200                   # (its agent hears of its role again once the job is over: the older one must not come over the applied one)
    [ "$(on $M "podman inspect -f '{{.Id}} {{.State.StartedAt}}' kn-paste kn-nginx")" = "$ran" ] && media_whole; check $? "200 s after the job: the same containers, still on the data disk"
    on $M "journalctl -b -o short -u kiwi-agent.service | grep 'runs the pieces\|pieces wait' | tail -n 4" | sed 's/^/     /'
    s=$(on $M "cat /run/drill-seen 2>/dev/null | wc -l; find /home/user/docker -type f 2>/dev/null | wc -l; systemctl is-active drill-watch" | tr '\n' ' '); [ "$s" = "0 0 active " ]; check $? "no file of an app was in /home/user/docker, at any time ($s)"
    s=$(on $M "date -d \"\$(systemctl show -p ActiveEnterTimestamp --value mnt-data.mount)\" +%s"); say "     /mnt/data mounted $((s - first)) s after the first report"
    s=$(media_starts "$s"); [[ $s == *kn-nginx*kn-paste* && $s != *" -"* ]]; check $? "no container was made before the data disk was mounted (from then: $s)"; }
step_media_disk() {
    local ON_CTL=1 MC=n M=$N.50 s E=/dev/disk/by-id/virtio-KIWIEMPTY
    media_made && media_start || return 1
    media_contact
    page jobs 8
    on $M "lsblk -no NAME,FSTYPE,MOUNTPOINT $E; cat /etc/kiwi-server/disks/details; df -h / /mnt/data | tail -n 2; findmnt -no SOURCE /"
    s=$(on $M "blkid -c /dev/null -o value -s UUID $E"); on $M "echo kept > /mnt/data/docker/proof; sync"
    LINES_SAID=3 apply_page n; [ "$(on $M "blkid -c /dev/null -o value -s UUID $E; cat /mnt/data/docker/proof" | tr '\n' ' ')" = "$s kept " ]; check $? "one more Apply: the same filesystem, the data on it"
}
step_media_keep() {     # made and installed once, for as many first contacts as wanted (media_again)
    local ON_CTL=1 MC=n M=$N.50
    media_made && media_keep; }
step_media_code() {     # the kept control node with this checkout's code from now on
    local ON_CTL=1 MC=n M=$N.50
    media_back && own_control; check $? "the kept control node runs this checkout, its store open" || return 1
    media_keep; }
step_media_again() { local ON_CTL=1 MC=n M=$N.50; media_back && media_start && media_contact; }
step_media_busy() {     # another job has the control node when the first report comes
    local ON_CTL=1 MC=n M=$N.50 first s
    media_back || return 1; media_busy() { (page run apply "$P-ctl" >/dev/null 2>&1 &); }
    media_start media_busy || return 1
    sleep 30; first=$(media_first); s=$(on $CTL "podman exec kn-control sh -c 'cat /run/kiwi/*/jobs/*.json'" | python3 -c '
import json, sys
text, first = sys.stdin.read().replace("}{", "}\n{"), float(sys.argv[1])
js = [j for j in map(json.loads, text.split("\n")) if j["hosts"] == [sys.argv[2]] and j["action"] == "apply"]
j = max(js, key=lambda j: j["started"] or 0); print(round(j["started"] - first), round((j["ended"] or first + 9999) - first))' "$first" "$P-ctl")
    say "     the Apply on the control node began and ended (s after the first report): $s"; [ "${s% *}" -le 0 ] && [ "${s#* }" -ge 1 ]; check $? "it had the control node at the first report"
    media_contact; }
step_media_noted() {    # the status check found the machine, with the bare role from its media, before its first report
    local ON_CTL=1 MC=n M=$N.50 first s
    media_back || return 1; media_found() { kpy "cli.record_applied(fleet, P + '-n', only_new=True)"; }
    media_start media_found || return 1
    sleep 30; first=$(media_first); s=$(kpy "
from kiwiserver import fleetstate
print((fleetstate.read(fleet.dir).get('applied') or {}).get(P + '-n') or 0)")
    say "     the state had it as applied $((s - first)) s after the first report"; [ "$s" -gt 0 ] && [ "$s" -lt "$first" ]; check $? "noted as applied before its first report"
    media_contact; }
step_media_no_ssh() {   # the control node cannot log in: the role still comes, and the apps run on the system disk
    local ON_CTL=1 MC=n M=$N.50 s first
    media_back || return 1; on $CTL "nft add table inet drill; for c in output forward; do nft add chain inet drill \$c \"{ type filter hook \$c priority -10; }\"; nft add rule inet drill \$c ip daddr $M tcp dport 22 drop; done"; check $? "the control node cannot reach its SSH"
    media_start || return 1
    lone_system() { [ "$(on $M "podman inspect -f '{{.State.Status}}' kn-paste kn-nginx 2>/dev/null; sed -n 's/^STACK_DIR=//p' /etc/kiwi-server/stack.env 2>/dev/null" | tr '\n' ' ')" = "running running /home/user/docker " ]; }
    s=$(within 1800 lone_system); check $? "its role came, the apps run on the system disk ($s)"
    first=$(media_first); say "     containers, from the first report ($(date -d "@$first" +%T)): $(media_starts "$first")"
    say "     the control node's job (state; asked, began, ended in s after the first report): $(media_job "$first")"
    say "     its settings: $(media_set)"; on $M "lsblk -no NAME,FSTYPE,MOUNTPOINT /dev/disk/by-id/virtio-KIWIEMPTY" | sed 's/^/     /'; }

# ---- what to do -----------------------------------------------------------------------------------------------------------------
case ${1:-} in
up)
    fleet_up && vmhost_up || exit 1
    vm_make tang $T1 1536 && { [ -n "${ONE_TANG:-}" ] || vm_make tang2 $T2 1536; } && vm_make m $M 2048 8 || exit 1
    tang_host tang $T1 t1 && { [ -n "${ONE_TANG:-}" ] || tang_host tang2 $T2 t2; } && machine_up || exit 1
    setm "{'ssh': True}"         # (the steps after boot_ssh's wait at Boot SSH: a person's choice, or an apply would take it out)
    say "the lab is up: $P-tang $T1, $P-tang2 $T2, $P-m $M (the network's folder: $L)" ;;
down) down ;;
again)          # a running lab after a change of the checkout: apply's step for each Tang host again (kiwi-tang-keys as it is now)
    tang_host tang $T1 t1 && tang_host tang2 $T2 t2 ;;
steps) echo $STEPS ;;
lone) LONE=1; fleet_up && vmhost_up || exit 1; for s in net_up "${@:2}"; do if [ "$s" = down ]; then down; else "step_$s"; fi; done; say "$fails FAIL"; exit $fails ;;
nk) shift; net_fleet && nk "$@"; exit $? ;;          # kiwi-server on the administrator's copy of that network
kpy) kpy "$(cat)"; exit $? ;;                        # Python there (stdin)
page) shift; page "$@"; exit $? ;;
image) own_control; check $? "the control node runs this checkout, its store open"; exit $fails ;;
prove)
    for s in $STEPS; do "step_$s"; done
    say "$fails FAIL"; exit $fails ;;
*)
    if [ -n "${1:-}" ] && [[ " $STEPS core core_way core_index $NET_STEPS media_disk media_keep media_code media_again media_busy media_noted media_no_ssh " == *" $1 "* ]]; then "step_$1"; say "$fails FAIL"; exit $fails; fi
    echo "up, again, prove, down, steps, a step, or kiwi ARGS" >&2; exit 2 ;;
esac
