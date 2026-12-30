#!/bin/bash
# This module runs in dracut's builder. Only the dedicated boot identity goes into the image.
check() { return 0; }
depends() { echo "systemd network crypt lvm clevis"; }

install() {
    local d=/etc/kiwi-boot r=/etc/kiwi-server/boot-relay file
    local units="$initdir/etc/systemd/system"
    mkdir -p "$units/initrd.target.wants" "$initdir$d" || return 1
    inst_multiple cp grep sed sleep || return 1
    inst_simple "$d/cmdline" /etc/cmdline.d/90-kiwi.conf || return 1
    inst_simple /etc/crypttab || return 1
    inst_simple /etc/kiwi-curl/.curlrc || return 1
    inst_simple /etc/systemd/system/clevis-luks-askpass.service.d/kiwi.conf || return 1
    inst_simple "$d/kiwi-id.service" /etc/systemd/system/kiwi-id.service || return 1
    ln -sf ../kiwi-id.service "$units/initrd.target.wants/kiwi-id.service" || return 1
    cat /proc/sys/kernel/random/uuid > "$initdir$d/id" || return 1
    if [[ -s $d/authorized_keys ]]; then
        inst_multiple /usr/sbin/sshd /usr/lib/systemd/systemd-reply-password /bin/sh || return 1
        for file in /usr/{lib/openssh,libexec/openssh,libexec}/{sshd-session,sshd-auth}; do
            if [[ -x $file ]]; then inst_binary "$file" || return 1; fi
        done
        for file in host authorized_keys sshd_config; do
            inst_simple "$d/$file" || return 1
        done
        inst_simple "$d/unlock" /usr/bin/kiwi-boot-unlock || return 1
        inst_simple "$d/kiwi-sshd.service" /etc/systemd/system/kiwi-sshd.service || return 1
        ln -sf ../kiwi-sshd.service "$units/initrd.target.wants/kiwi-sshd.service" || return 1
        # Privilege separation needs the sshd account. Never copy the machine's shadow file.
        grep -q '^sshd:' "$initdir/etc/passwd" || grep '^sshd:' /etc/passwd >> "$initdir/etc/passwd" || return 1
        grep -q '^root:' "$initdir/etc/passwd" || echo 'root:x:0:0:root:/root:/bin/sh' >> "$initdir/etc/passwd"
        printf 'root:*:19000:0:99999:7:::\n' > "$initdir/etc/shadow" || return 1
        chmod 0600 "$initdir/etc/shadow" "$initdir$d/host" || return 1
        if [[ -s $r/targets && -s $d/kiwi-relay.service ]]; then
            inst_multiple ssh || return 1
            mkdir -p "$initdir/etc/kiwi-relay" || return 1
            cp -a "$r"/{hosts,targets,run,key} "$initdir/etc/kiwi-relay/" || return 1
            inst_simple "$d/kiwi-relay.service" /etc/systemd/system/kiwi-relay.service || return 1
            ln -sf ../kiwi-relay.service "$units/initrd.target.wants/kiwi-relay.service" || return 1
        fi
    fi
}
