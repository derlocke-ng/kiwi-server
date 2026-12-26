#!/usr/bin/env bash
# Boot SSH in every kernel's boot system (backlog 535, docs/design/unlock.md "What there is"): a Debian 13 machine with two
# kernels, then three, in the lab of tests/drills/disk-unlock-lab.sh (only PREFIX-tang and PREFIX-m, no tang2). That drill's
# file up to "what to do" is read in here; VMHOST and the room rules are its own.
#   tests/drills/boot-images-lab.sh up kernel2 heal a b c down     (each a case; `kernels` and `probe` only look)
#   up       the lab; kernel2: a second kernel beside the cloud image's (K=PACKAGE, default the newer cloud kernel)
#   heal     a machine an older release left with Boot SSH in the newest kernel's boot system only: put right by an apply
#   a        Boot SSH off + apply, on + apply: every kernel's boot system has it, or none
#   b        the older kernel picked at GRUB's menu, On demand, a power cut: Unlock disk over Boot SSH opens it
#   c        a third kernel with a bigger boot system, /boot too full for it: said by its kernel, the others made
# First run: 26 Dec 2026, Debian 13 with 6.12.118 and 6.12.122 (cloud) and 6.12.122 (generic): every case passed.
set -u
WT=$(cd "$(dirname "$0")/../.." && pwd)
export VMHOST=${VMHOST:-lemlab} PREFIX=${PREFIX:-bootimg}
# shellcheck disable=SC1090
source <(sed -e '/^# ---- what to do/,$d' -e "s|^top=.*|top=$WT|" "$WT/tests/drills/disk-unlock-lab.sh")
F="$L/fleet.yaml"
out() { sed 's/^/    /'; }

SSH_RE='usr/sbin/dropbear|authorized_keys|kiwi-relay|kiwi-loopback|cryptroot-unlock'
initrd_m() {    # every kernel's initramfs, read with lsinitramfs: Boot SSH's files, the time limits (.curlrc), our mark
    on $M "for i in \$(ls /boot/initrd.img-* | sort -V); do echo \"== \$i \$(stat -c '%y %s' \$i)\"; lsinitramfs \$i > /run/ls.txt || echo 'lsinitramfs FAILED';
        echo \"   ssh: \$(grep -Ec '$SSH_RE' /run/ls.txt)  curlrc: \$(grep -c 'curlrc' /run/ls.txt)  dropbear: \$(grep -c '^usr/sbin/dropbear\$' /run/ls.txt)  files: \$(wc -l < /run/ls.txt)\";
        grep -E 'kiwi-boot/|authorized_keys\$' /run/ls.txt | sed 's/^/   /'; done; rm -f /run/ls.txt"
}
each_has_ssh() { initrd_m | awk '/^== /{n++} / dropbear: 1 /{d++} END{exit !(n >= 2 && n == d)}'; }   # (2 kernels or more, each)
none_has_ssh() { initrd_m | awk '/^== /{n++} / dropbear: 0 /{d++} END{exit !(n >= 2 && n == d)}'; }
apply_unlock() {    # what an apply runs for the machine's disk (cmd_apply after the role), with what it says
    kpy "
x, t = h('${1:-m}'), tgt('${1:-m}')
if unlock.wanted(x):
    print('bind:', unlock.bind(x, t, servers))
if unlock.ssh_only(x):
    unlock.boot_ssh(x, t)
elif not unlock.wanted(x):
    print('boot_ssh_off:', unlock.boot_ssh_off(x, t))" 2>&1 | out
}

case_up() {
    fleet_up && vmhost_up || return 1
    kpy "
from kiwiserver import fleettext
text = open(fleet.path).read()
if P + '-tang2' in fleet.hosts:
    util.write_text(fleet.path, fleettext.drop(text, ('hosts', P + '-tang2')), 0o600)" || return 1
    vm_make tang $T1 1536 && vm_make m $M 2048 8 || return 1
    tang_host tang $T1 t1 && machine_up || return 1
    say "the lab is up: $P-tang $T1, $P-m $M (the network's folder: $L)"
}
case_kernels() {    # a second kernel beside the cloud image's: what apt offers
    on $M "uname -r; ls /boot; df -k /boot | tail -1; apt-get update -qq; apt-cache policy linux-image-cloud-amd64 linux-image-amd64 | grep -E '^[a-z]|Installed|Candidate'"
}
case_kernel2() {    # K=KERNEL-PACKAGE: installed (its postinst makes its initramfs), grub's menu with both
    on $M "DEBIAN_FRONTEND=noninteractive apt-get install -y -q ${K:-linux-image-cloud-amd64} >/dev/null 2>&1; ls -l /boot; df -k /boot | tail -1; grep -E \"menuentry '|submenu\" /boot/grub/grub.cfg | cut -c1-120"
}
case_probe() {      # the real tools: what update-initramfs and lsinitramfs say and do, for the stand-ins of the unit tests
    on $M "set -x; update-initramfs -h 2>&1 | head -30; cat /etc/initramfs-tools/update-initramfs.conf | grep -v '^#'; ls /var/lib/initramfs-tools;
        lsinitramfs /boot/initrd.img-\$(uname -r) | head -5; lsinitramfs /boot/initrd.img-\$(uname -r) | grep -E 'curlrc|dropbear\$|^etc/dropbear' | head;
        update-initramfs -u -k nonexistent-1.0; echo rc=\$?" 2>&1
}

case_heal() {
    say "== HEAL: the machine as the release before left it (6.12.122 with Boot SSH, 6.12.118 without): an apply, no setting touched"
    initrd_m | grep -E '^==|ssh:' | out
    local t0; t0=$(date +%s); apply_unlock m > "$L/heal.txt"; cat "$L/heal.txt"; say "   (the apply's steps took $(($(date +%s) - t0)) s)"
    initrd_m | out; each_has_ssh; check $? "the next apply: EVERY initramfs has Boot SSH"
    on $M "cat /var/lib/kiwi-server/boot-images; ls -l /etc/initramfs-tools/hooks/" | out
    t0=$(date +%s); apply_unlock m > "$L/heal2.txt"; cat "$L/heal2.txt"; say "   (a second apply took $(($(date +%s) - t0)) s)"
    ! grep -q "warning" "$L/heal2.txt"; check $? "...a second apply: nothing said"
}

case_a() {
    say "== A: Boot SSH on (the default), two kernels: off + apply, on + apply"
    kpy "print('unlock.ssh as the fleet has it:', h('m').cfg['unlock'].get('ssh'))" | out
    say "-- before"; initrd_m | out
    setm "{'ssh': False}"
    local t0; t0=$(date +%s); apply_unlock m; say "   (the apply's steps took $(($(date +%s) - t0)) s)"
    initrd_m | out; none_has_ssh; check $? "off + apply: no initramfs has Boot SSH"
    setm "{'ssh': None}"
    t0=$(date +%s); apply_unlock m; say "   (the apply's steps took $(($(date +%s) - t0)) s)"
    initrd_m | out; each_has_ssh; check $? "on + apply: EVERY initramfs has Boot SSH"
    t0=$(date +%s); apply_unlock m > "$L/a-again.txt"; cat "$L/a-again.txt"
    say "   (a second apply took $(($(date +%s) - t0)) s)"
    each_has_ssh; check $? "a second apply: every initramfs still has it"
}

# the older kernel from grub's menu, picked there as a person does: its keys pressed (virsh send-key). The cloud image's GRUB
# waits 0 s and took neither grub-reboot's next_entry nor a GRUB_DEFAULT here (Secure Boot: "prohibited by secure boot policy",
# seen in the first run): the lab gives the menu 10 s
older_next() {
    on $M "printf 'GRUB_TIMEOUT=10\n' > /etc/default/grub.d/zz-lab-older.cfg; grub-editenv - unset next_entry; update-grub >/dev/null 2>&1
        grep -n \"timeout=\\|menuentry '\\|submenu '\" /boot/grub/grub.cfg | sed 's/ --class.*//' | head -12"
}
older_off() { on $M "rm -f /etc/default/grub.d/zz-lab-older.cfg; update-grub >/dev/null 2>&1; grep -c 'timeout=10' /boot/grub/grub.cfg"; }
cut_to_older() {    # a power cut, and at grub's menu: Advanced options, then the older kernel (the 5th entry there)
    local n; n=$(host "grep -ac 'BdsDxe: starting' $D/m.console")
    cut m
    for i in $(seq 60); do [ "$(host "grep -ac 'BdsDxe: starting' $D/m.console")" -gt "$n" ] && break; sleep 1; done
    sleep 4
    host "for k in KEY_DOWN KEY_ENTER KEY_DOWN KEY_DOWN KEY_DOWN KEY_DOWN KEY_ENTER; do $V send-key $P-m \$k >/dev/null; sleep 0.7; done"
    sleep 3; console m 3000 | grep -a "Booting \`\|Loading Linux" | tail -2
}
case_b() {
    say "== B: the older kernel from the menu, On demand, a power cut: Unlock disk over Boot SSH opens it"
    kiwi unlock "$F" --at-boot on-demand $P-m --quiet; unlocked
    older_next | out
    cut_to_older | out; w=$(waits 30); check $? "On demand, a power cut, the older kernel: it waits at boot, Boot SSH answers at 2222 ($w)"
    local t0; t0=$(date +%s); kiwi unlock "$F" $P-m --manual 2>&1 | out
    o=$(opens 120); check $? "Unlock disk over Boot SSH (--manual: its LUKS password, no Tang): it runs $(($(date +%s) - t0)) s after the command ($o)"
    on $M "uname -r; ls /boot/vmlinuz-* | sort -V | head -1" | out
    [ "$(on $M 'uname -r')" = "$(on $M "ls /boot/vmlinuz-* | sed 's|/boot/vmlinuz-||' | sort -V | head -1")" ]; check $? "...it runs the older kernel"
    older_off | out
    kiwi unlock "$F" --at-boot automatic $P-m --quiet
}

fill_m() {      # /boot with room for the cloud kernels' boot systems, not for the generic one's (each is written beside the
    # old one, then moved over it; measured: a 26 MB image was made with 42 MB free, not with 40). The room root has counts
    on $M "rm -f /boot/kiwi-lab-fill; b=\$(ls -S /boot/initrd.img-* | head -1); set -- \$(stat -f -c '%f %S' /boot/); free=\$(( \$1 * \$2 / 1024 ))
        want=\$(( \$(stat -c %s \$b) * 120 / 102400 )); fill=\$(( free - want )); echo \"big \$b \$(stat -c %s \$b), free \$free KB, left free \$want KB\"
        fallocate -l \${fill}K /boot/kiwi-lab-fill; stat -f -c 'free %f blocks of %S' /boot/"
}
unfill_m() { on $M "rm -f /boot/kiwi-lab-fill; df -k /boot | tail -1"; }
case_c() {
    say "== C: /boot too full for one image: said by its kernel, the others made all the same"
    on $M "ls /boot/initrd.img-6.12.122+deb13-amd64 >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q linux-image-amd64 >/dev/null 2>&1; ls -l /boot/initrd.img-*" | out
    initrd_m | grep -E '^==|ssh:' | out
    big=$(on $M "ls -S /boot/initrd.img-* | head -1 | sed 's|/boot/initrd.img-||'")
    say "-- off, /boot full"; fill_m | out
    setm "{'ssh': False}"
    apply_unlock m > "$L/c-off.txt" 2>&1; cat "$L/c-off.txt"
    initrd_m | grep -E '^==|ssh:' | out
    grep -q "its boot system for kernel $big was not made anew (/boot has [0-9]* MB free): started with that kernel, it may still have Boot SSH" "$L/c-off.txt" \
        && ! grep -q "Boot SSH is out of its boot system" "$L/c-off.txt"; check $? "off, /boot too full for $big: said by its kernel, not called out of it"
    [ "$(grep -c 'was not made anew' "$L/c-off.txt")" = 1 ]; check $? "...only that kernel named"
    [ "$(initrd_m | grep -c ' dropbear: 0 ')" = 2 ]; check $? "...the other two made without Boot SSH"
    say "-- room again: the next apply"; unfill_m | out
    apply_unlock m > "$L/c-off2.txt" 2>&1; cat "$L/c-off2.txt"
    grep -q "Boot SSH is out of its boot system" "$L/c-off2.txt" && ! grep -q warning "$L/c-off2.txt"; check $? "...said out of it now, nothing else"
    [ "$(initrd_m | grep -c ' dropbear: 0 ')" = 3 ]; check $? "...all three without Boot SSH"
    say "-- on, /boot full"; fill_m | out
    setm "{'ssh': None}"
    apply_unlock m > "$L/c-on.txt" 2>&1; cat "$L/c-on.txt"
    initrd_m | grep -E '^==|ssh:' | out
    grep -q "its boot system for kernel $big was not made anew (/boot has [0-9]* MB free): started with that kernel, Unlock disk may not reach it" "$L/c-on.txt"
    check $? "on, /boot too full for $big: said by its kernel"
    [ "$(grep -c 'was not made anew' "$L/c-on.txt")" = 1 ]; check $? "...only that kernel named"
    [ "$(initrd_m | grep -c ' dropbear: 1 ')" = 2 ]; check $? "...the other two made with Boot SSH"
    say "-- room again: the next apply"; unfill_m | out
    apply_unlock m > "$L/c-again.txt" 2>&1; cat "$L/c-again.txt"
    ! grep -q "warning" "$L/c-again.txt"; check $? "room again, the next apply: nothing said"
    [ "$(initrd_m | grep -c ' dropbear: 1 ')" = 3 ]; check $? "...every one of the three initramfs has Boot SSH"
    on $M "dpkg --audit; dpkg -s dropbear-initramfs initramfs-tools | grep Status" | out
}

case_down() {
    host "$V destroy $P-tang; $V undefine $P-tang --nvram; $V destroy $P-m; $V undefine $P-m --nvram
        for f in $D/*.con.pid; do [ -f \"\$f\" ] && kill \$(cat \"\$f\"); done
        $V net-destroy $NET; $V net-undefine $NET; rm -rf $D" 2>&1 | out
    rm -rf "$L"
    say "the lab is gone: $P-tang, $P-m, $NET, $D on $VMHOST, $L here"
}

for c in "$@"; do "case_$c"; done
say "$fails FAIL"; exit $fails
