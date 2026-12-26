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
#   d        /boot too full for any image: each said, the apply's end takes the machine as not applied, tried again
#   e        an apply cut off while it writes the image of the kernel it starts, then a power cut: it starts, the next apply heals
#   f        two applies at once, and apt's own update-initramfs during an apply: one at a time (the lock)
#   g        backup_initramfs=yes: turned off, no .bak copy keeps Boot SSH
#   h        Armbian's own post-update hook (tests/drills/armbian-99-uboot) on this VM: /boot/uInitrd is the kernel's it starts
# First run: 26 Dec 2026, Debian 13 with 6.12.118 and 6.12.122 (cloud) and 6.12.122 (generic): every case passed. d-h: the review
# round of #1277, 26 Dec 2026.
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
apply_unlock() {    # what an apply runs for the machine's disk (cmd_apply after the role), with what it says, and what the
    # apply's end takes from it (unlock.images_left: a kernel's boot system not as set, the machine not counted as applied)
    kpy "
x, t = h('${1:-m}'), tgt('${1:-m}')
unlock.forget_images(x)
if unlock.wanted(x):
    print('bind:', unlock.bind(x, t, servers))
if unlock.ssh_only(x):
    unlock.boot_ssh(x, t)
elif not unlock.wanted(x):
    print('boot_ssh_off:', unlock.boot_ssh_off(x, t))
print('images_left:', unlock.images_left(x))" 2>&1 | out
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
older_next() {      # the next start takes the older kernel's entry (Advanced options, by its place there: grub-reboot; the keys
    # sent at the menu were lost now and then, 26 Dec 2026; sync: the power cut after it lost grubenv in the page cache)
    on $M "printf 'GRUB_TIMEOUT=10\n' > /etc/default/grub.d/zz-lab-older.cfg; update-grub >/dev/null 2>&1
        old=\$(ls /boot/vmlinuz-* | sed 's|/boot/vmlinuz-||' | sort -V | head -1)
        n=\$(awk -v k=\"with Linux \$old'\" '/^submenu /{s=1;next} s && /^\tmenuentry /{ if (index(\$0, k)) { print i; exit }; i++ }' /boot/grub/grub.cfg)
        grub-reboot \"1>\$n\"; sync; grub-editenv list; grep -n \"timeout=\\|menuentry '\\|submenu '\" /boot/grub/grub.cfg | sed 's/ --class.*//' | head -12"
}
older_off() { on $M "rm -f /etc/default/grub.d/zz-lab-older.cfg; grub-editenv - unset next_entry; update-grub >/dev/null 2>&1; grep -c 'timeout=10' /boot/grub/grub.cfg"; }
cut_to_older() {    # a power cut; grub starts the entry older_next set
    cut m
    sleep 20; console m 3000 | grep -a "Booting \`\|Loading Linux" | tail -2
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
    grep -q "its boot system for kernel $big was not made anew: the boot partition is full ([0-9]* MB free). Started with that kernel, it still has Boot SSH" "$L/c-off.txt" \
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
    grep -q "its boot system for kernel $big was not made anew: the boot partition is full ([0-9]* MB free). Started with that kernel, Unlock disk may not reach it" "$L/c-on.txt"
    check $? "on, /boot too full for $big: said by its kernel"
    [ "$(grep -c 'was not made anew' "$L/c-on.txt")" = 1 ]; check $? "...only that kernel named"
    [ "$(initrd_m | grep -c ' dropbear: 1 ')" = 2 ]; check $? "...the other two made with Boot SSH"
    say "-- room again: the next apply"; unfill_m | out
    apply_unlock m > "$L/c-again.txt" 2>&1; cat "$L/c-again.txt"
    ! grep -q "warning" "$L/c-again.txt"; check $? "room again, the next apply: nothing said"
    [ "$(initrd_m | grep -c ' dropbear: 1 ')" = 3 ]; check $? "...every one of the three initramfs has Boot SSH"
    on $M "dpkg --audit; dpkg -s dropbear-initramfs initramfs-tools | grep Status" | out
}

# ---- the outside reviews of #1277 (26 Dec 2026): failures for real ---------------------------------------------------------
kernels_m() { on $M "ls /boot/vmlinuz-* | sed 's|/boot/vmlinuz-||' | sort -V"; }
fill_to() {     # KB: /boot with about that much room left (fallocate a little less each time it does not fit)
    on $M "rm -f /boot/kiwi-lab-fill; set -- \$(stat -f -c '%f %S' /boot/); n=\$(( \$1 * \$2 / 1024 - $1 ))
        while [ \$n -gt 0 ] && ! fallocate -l \${n}K /boot/kiwi-lab-fill 2>/dev/null; do rm -f /boot/kiwi-lab-fill; n=\$((n - 4096)); done
        df -k /boot | tail -1"
}
whole_m() {     # every kernel's image read whole by lsinitramfs (its exit status), and its sum
    on $M "for i in \$(ls /boot/initrd.img-* | grep -v '\\.new\$' | sort -V); do lsinitramfs \$i >/dev/null 2>&1; echo \"\$i rc=\$? \$(sha256sum < \$i | cut -c1-16)\"; done"
}
case_d() {
    say "== D: /boot too full for any image: each kernel's said, the apply's end takes the machine as not applied, tried again"
    setm "{'ssh': False}"; apply_unlock m > "$L/d0.txt"; none_has_ssh; check $? "off, with room: no image has Boot SSH"
    whole_m > "$L/d-before.txt"; fill_to 20000 | out
    setm "{'ssh': None}"
    local t0; t0=$(date +%s); apply_unlock m > "$L/d1.txt"; cat "$L/d1.txt"; say "   (the apply's steps took $(($(date +%s) - t0)) s)"
    [ "$(grep -c 'was not made anew: the boot partition is full ([0-9]* MB free). Started with that kernel, Unlock disk may not reach it' "$L/d1.txt")" = 2 ]
    check $? "on, /boot full: each of the two kernels said by its name, with why"
    grep -q "images_left: (\['$(kernels_m | head -1)', '$(kernels_m | tail -1)'\], True)" "$L/d1.txt"
    check $? "...the apply's end takes both as not made, the one it starts among them (not counted as applied)"
    whole_m | diff - "$L/d-before.txt" >/dev/null; check $? "...the images before stay as they were, read whole"
    on $M "cat /var/lib/kiwi-server/boot-images; ls /boot | grep -c '\\.new\$'" | out
    apply_unlock m > "$L/d2.txt"; cat "$L/d2.txt"
    [ "$(grep -c 'was not made anew' "$L/d2.txt")" = 2 ]; check $? "...the next apply, still full: tried again, said again"
    on $M "rm -f /boot/kiwi-lab-fill"
    t0=$(date +%s); apply_unlock m > "$L/d3.txt"; cat "$L/d3.txt"; say "   (with room: $(($(date +%s) - t0)) s)"
    grep -q "images_left: (\[\], False)" "$L/d3.txt" && ! grep -q warning "$L/d3.txt"; check $? "room again, the next apply: made, nothing said"
    each_has_ssh; check $? "...every image has Boot SSH"
}

case_e() {
    say "== E: an apply cut off while it makes the image of the kernel the machine starts; then a power cut"
    local newest; newest=$(kernels_m | tail -1)
    each_has_ssh; check $? "before: every image has Boot SSH"
    whole_m > "$L/e-before.txt"; out < "$L/e-before.txt"
    # boot_images as every apply runs it, on the machine itself, with one more file in what goes into a boot system (every
    # image made again), killed with its children while it writes the image of the kernel the machine starts
    kpy "print(unlock.BOOT_IMAGES + chr(10) + 'boot_images')" > "$L/images.sh"
    on $M "cat > /root/lab-images.sh; echo '# lab' > /etc/initramfs-tools/conf.d/kiwi-lab" < "$L/images.sh"
    on $M "setsid sh /root/lab-images.sh > /root/lab-images.log 2>&1 < /dev/null & echo \$! > /root/lab-images.pid"
    local i; for i in $(seq 600); do on $M "test -s '/boot/initrd.img-$newest.new'" && break; sleep 0.5; done
    on $M "ls -l '/boot/initrd.img-$newest.new'; p=\$(cat /root/lab-images.pid); kill -9 -\$p; sleep 1
        echo \"mkinitramfs running after the kill: \$(ps -eo args | grep -c '^[/a-z]*mkinitramfs')\"; cat /root/lab-images.log" | out
    whole_m > "$L/e-cut.txt"; out < "$L/e-cut.txt"
    local was; was=$(grep "initrd.img-$newest " "$L/e-before.txt" | awk '{ print $3 }')
    grep -q "initrd.img-$newest rc=0 $was" "$L/e-cut.txt" && grep -q "initrd.img-$newest.new" <(on $M "ls /boot")
    check $? "cut off while its IMAGE.new was written: the image of the kernel it starts is the one before, whole; the half one beside it"
    say "-- a power cut now: it starts with that image"
    local b; b=$(boot_id); cut m; o=$(opens 180 "$b"); check $? "...it starts and opens by its Tang server ($o)"
    on $M "uname -r; rm -f /etc/initramfs-tools/conf.d/kiwi-lab /root/lab-images.sh /root/lab-images.log /root/lab-images.pid"
    say "-- the next apply: makes what the cut left"
    apply_unlock m > "$L/e1.txt"; cat "$L/e1.txt"
    [ "$(on $M "ls /boot | grep -c '\\.new\$'")" = 0 ]; check $? "...no IMAGE.new left on the boot partition"
    each_has_ssh && grep -q "images_left: (\[\], False)" "$L/e1.txt"; check $? "...every image has Boot SSH, all as set"
}

case_f() {
    say "== F: two applies at once, and apt's own update-initramfs during an apply: one at a time"
    local older; older=$(kernels_m | head -1)
    setm "{'ssh': False}"
    local t0; t0=$(date +%s)
    apply_unlock m > "$L/f1.txt" & local a=$!
    sleep 2
    apply_unlock m > "$L/f2.txt" & local b=$!
    local held=0; for i in $(seq 20); do on $M "flock -n /var/lib/kiwi-server/boot-images.lock true" || held=$((held + 1)); sleep 1; done
    wait $a $b; say "   (both together took $(($(date +%s) - t0)) s; the lock was held at $held of 20 looks)"
    cat "$L/f1.txt" "$L/f2.txt"
    [ "$(cat "$L/f1.txt" "$L/f2.txt" | grep -c 'Boot SSH is out of its boot system')" = 1 ] && ! grep -q warning "$L/f1.txt" "$L/f2.txt"
    check $? "two applies at once (off): said once, by the one that made them, nothing failed"
    none_has_ssh && [ "$(whole_m | grep -c 'rc=0')" = 2 ]; check $? "...no image has Boot SSH, each read whole"
    say "-- apt's own update-initramfs (not kiwi-server's) for $older, and an apply turning Boot SSH on while it runs"
    on $M "setsid update-initramfs -u -k '$older' > /root/apt-like.log 2>&1 < /dev/null & sleep 2; flock -n /var/lib/kiwi-server/boot-images.lock true; echo \"lock free while it runs: \$?\""  | out
    setm "{'ssh': None}"
    t0=$(date +%s); apply_unlock m > "$L/f3.txt"; cat "$L/f3.txt"; say "   (the apply took $(($(date +%s) - t0)) s)"
    on $M "cat /root/apt-like.log | tail -2" | out
    each_has_ssh && [ "$(whole_m | grep -c 'rc=0')" = 2 ] && grep -q "images_left: (\[\], False)" "$L/f3.txt"
    check $? "...after both: every image has Boot SSH, read whole, all as set"
}

case_g() {
    say "== G: backup_initramfs=yes: update-initramfs keeps a copy of the image before (.bak); turned off, none keeps Boot SSH"
    local newest; newest=$(kernels_m | tail -1)
    on $M "sed -i 's/^backup_initramfs=no/backup_initramfs=yes/' /etc/initramfs-tools/update-initramfs.conf; rm -f /boot/initrd.img-*.bak
        update-initramfs -u -k '$newest' >/dev/null 2>&1; ls -l /boot | grep initrd" | out
    [ "$(on $M "for f in /boot/initrd.img-*.bak; do lsinitramfs \$f | grep -qx usr/sbin/dropbear && echo \$f; done" | grep -c .)" = 1 ]
    check $? "with Boot SSH on, update-initramfs itself left $newest's image before as .bak, with Boot SSH's server"
    setm "{'ssh': False}"; apply_unlock m > "$L/g1.txt"; cat "$L/g1.txt"
    on $M "ls -l /boot | grep initrd" | out
    [ "$(on $M "for f in /boot/initrd.img-*; do lsinitramfs \$f | grep -qx usr/sbin/dropbear && echo \$f; done" | grep -c .)" = 0 ] \
        && grep -q "Boot SSH is out of its boot system" "$L/g1.txt"
    check $? "off: no image and no copy on the boot partition has its SSH server, and it is said"
    on $M "sed -i 's/^backup_initramfs=yes/backup_initramfs=no/' /etc/initramfs-tools/update-initramfs.conf"
    setm "{'ssh': None}"; apply_unlock m > "$L/g2.txt"; each_has_ssh; check $? "on again (backup_initramfs=no): every image has it"
}

case_h() {
    say "== H: Armbian's own post-update hook (99-uboot as an Orange Pi 4 LTS has it), its uInitrd and /boot/Image, on this VM"
    local older newer; older=$(kernels_m | head -1) newer=$(kernels_m | tail -1)
    on $M "DEBIAN_FRONTEND=noninteractive apt-get install -y -q u-boot-tools >/dev/null 2>&1; command -v mkimage" | out
    on $M "mkdir -p /etc/initramfs/post-update.d; cat > /etc/initramfs/post-update.d/99-uboot; chmod 0755 /etc/initramfs/post-update.d/99-uboot; printf 'INITRD_ARCH=x86_64\n' > /etc/armbian-release
        ln -sfn 'vmlinuz-$older' /boot/Image; ls -l /boot/Image" < "$top/tests/drills/armbian-99-uboot" | out
    local t0; t0=$(date +%s); apply_unlock m > "$L/h1.txt"; cat "$L/h1.txt"; say "   (the apply's steps took $(($(date +%s) - t0)) s)"
    uok() { on $M "for v in $older $newer; do tail -c +65 /boot/uInitrd-\$v | cmp -s - /boot/initrd.img-\$v && echo \"\$v whole\"; done; readlink /boot/uInitrd"; }
    uok | out
    [ "$(uok | tail -1)" = "uInitrd-$older" ] && [ "$(uok | grep -c whole)" = 2 ]
    check $? "the board starts $older (its /boot/Image): /boot/uInitrd is that kernel's, each uInitrd is its image"
    on $M "truncate -s 1M /boot/uInitrd-$newer"
    apply_unlock m > "$L/h2.txt"; cat "$L/h2.txt"; uok | out
    [ "$(uok | tail -1)" = "uInitrd-$older" ] && [ "$(uok | grep -c whole)" = 2 ]
    check $? "...only $newer's made again (its uInitrd cut short): /boot/uInitrd back at $older's"
    on $M "rm -f /etc/initramfs/post-update.d/99-uboot /etc/armbian-release /boot/Image /boot/uInitrd /boot/uInitrd-*
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -q u-boot-tools >/dev/null 2>&1; ls /boot" | out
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
