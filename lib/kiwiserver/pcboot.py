"""Boot SSH for PCs and laptops. The agent installs the files on the PC."""
import base64
import re
import shlex

from . import awayboot
from .targets import _bootimages as images, _bootssh as ssh


def setting(block):
    """Only this PC's own unlock settings can turn Boot SSH on."""
    unlock = block.get("unlock") if isinstance(block, dict) else None
    return isinstance(unlock, dict) and unlock.get("ssh") is True


def problems(clients):
    out = []
    for name, block in (clients.items() if isinstance(clients, dict) else ()):
        unlock = block.get("unlock") if isinstance(block, dict) else None
        if isinstance(unlock, dict) and "ssh" in unlock and not isinstance(unlock["ssh"], bool):
            out.append("Use true or false for clients.%s.unlock.ssh." % name)
    return out


# Like awayboot, render (path, chmod mode, contents) for the builder. The PC supplies
# its own private host_key in SOURCE. Nothing here installs the files or starts SSH.
SOURCE = "/etc/kiwi-client/boot"
BOOT = images.MARKS
PORT = 2222
LOCK = "/var/lib/kiwi-client/boot-images.lock"
NAME = "kiwi-pc-ssh"
DATA = "ca.pem page addresses root"


def _authorized(keys, controller_line):
    """The control node and every controller get the same forced command."""
    lines = []
    for key in keys:
        fields = key.split() if isinstance(key, str) and key.splitlines() == [key] else []
        if len(fields) < 2 or fields[0] != "ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/]{68}", fields[1]):
            raise ValueError("Supply one Ed25519 public key per line.")
        if not base64.b64decode(fields[1]).startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 "):
            raise ValueError("Supply a complete Ed25519 public key.")
        line = controller_line(key)
        if line in lines:
            raise ValueError("List each unlock key only once.")
        lines.append(line)
    if not lines:
        raise ValueError("Supply at least one unlock key.")
    return "\n".join(lines) + "\n"


_DIRECTORIES = r"""command install -d -m 0700 "$d@BOOT@" "$d/root" "$d/root/.ssh" || return 1
    command install -d -m 0711 "$d/var/empty/sshd" || return 1
    chown 0:0 "$d/var/empty/sshd" || return 1"""


HOOK = r'''#!/bin/sh
case ${1:-} in prereqs) echo; exit 0 ;; esac
d=${DESTDIR:?}
s=@SOURCE@
keys=$d/root/.ssh/authorized_keys
stop=$d/scripts/local-bottom/kiwi-pc-ssh

# Restore account files to their lengths before this hook appended root entries.
restore() {
    case $2 in
        absent) rm -f "$1" ;;
        "") ;;
        *) truncate -s "$2" "$1" ;;
    esac
}
rollback() {
    restore "$d/etc/passwd" "$passwd_size"
    restore "$d/etc/group" "$group_size"
    rm -f "$d/usr/sbin/dropbear" "$keys" "$d@BOOT@/host_key" "$stop"
    for f in @DATA@ ip; do rm -f "$d@BOOT@/$f"; done
    if [ -n "$added_reader" ]; then rm -f "$d/usr/bin/dropbearkey"; fi
    if [ -n "$added_unlock" ]; then rm -f "$d/bin/cryptroot-unlock"; fi
}
kiwi_install() (
    . /usr/share/initramfs-tools/hook-functions
    if [ -f "$s/kernels" ]; then grep -qxF -e all -e "${version:-}" "$s/kernels" || return 1; fi
    for f in @DATA@ ip; do [ ! -e "$d@BOOT@/$f" ] && [ ! -L "$d@BOOT@/$f" ] || return 1; done
    for f in "$d/usr/sbin/dropbear" "$d/usr/sbin/sshd" "$keys" "$d@BOOT@/host_key" "$stop"; do
        [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
    done
    [ -x "$d/lib/cryptsetup/askpass" ] && [ -x "$d/bin/busybox" ] || return 1
    # Check the installed build for hybrid key exchange before packaging it.
    LC_ALL=C grep -aqE 'sntrup761x25519-sha512|mlkem768x25519-sha256' /usr/sbin/dropbear || return 1
    public=$(dropbearkey -y -f "$s/host_key") || return 1
    printf '%s\n' "$public" | grep -q '^ssh-ed25519 .' || return 1

    added_unlock='' added_reader='' passwd_size='' group_size=''
    trap rollback EXIT
    copy_exec /usr/sbin/dropbear || return 1
    if [ ! -x "$d/usr/bin/dropbearkey" ]; then
        [ ! -e "$d/usr/bin/dropbearkey" ] && [ ! -L "$d/usr/bin/dropbearkey" ] || return 1
        added_reader=yes
        copy_exec /usr/bin/dropbearkey || return 1
    fi
    # BusyBox ip cannot always list a card's global addresses on one line.
    copy_exec "$(command -v ip)" @BOOT@/ip || return 1
    if [ ! -x "$d/bin/cryptroot-unlock" ]; then
        [ ! -e "$d/bin/cryptroot-unlock" ] && [ ! -L "$d/bin/cryptroot-unlock" ] || return 1
        added_unlock=yes
        copy_file script /usr/share/cryptsetup/initramfs/bin/cryptroot-unlock /bin/cryptroot-unlock || return 1
    fi
    [ -x "$d/usr/sbin/dropbear" ] && [ -x "$d/bin/cryptroot-unlock" ] || return 1
    @DIRECTORIES@
    for f in @DATA@; do
        command install -m 0600 "$s/$f" "$d@BOOT@/$f" || return 1
    done
    install -m 0600 "$s/host_key" "$d@BOOT@/host_key" || return 1
    install -m 0600 "$s/authorized_keys" "$keys" || return 1
    install -D -m 0755 "$s/local-bottom" "$stop" || return 1
    if ! grep -qs '^root:' "$d/etc/passwd"; then
        passwd_size=absent
        [ ! -e "$d/etc/passwd" ] || passwd_size=$(stat -c %s "$d/etc/passwd") || return 1
        echo 'root:*:0:0::/root:/bin/sh' >> "$d/etc/passwd" || return 1
    fi
    grep -qs '^root:[^:]*:0:0:[^:]*:/root:/bin/sh$' "$d/etc/passwd" || return 1
    if ! grep -qs '^root:' "$d/etc/group"; then
        group_size=absent
        [ ! -e "$d/etc/group" ] || group_size=$(stat -c %s "$d/etc/group") || return 1
        echo 'root:!:0:' >> "$d/etc/group" || return 1
    fi
    sh "$s/mark" || return 1
    trap - EXIT
)
# mkinitramfs copies conf.d before running hooks. The lock and umask are only for the builder.
rm -f "$d/conf/conf.d/kiwi-pc-ssh"
if ! kiwi_install 2>/dev/null; then
    echo "Boot SSH is unavailable in this image, so use the console to unlock the disk." >&2
fi
exit 0
'''.replace("@DATA@", DATA).replace("@DIRECTORIES@", _DIRECTORIES).replace("@SOURCE@", SOURCE).replace("@BOOT@", BOOT)

BOTTOM = r'''#!/bin/sh
case ${1:-} in prereqs) echo; exit 0 ;; esac
# Stop the listener and its sessions. The real root may already cover /root.
for signal in TERM KILL; do
    found=
    for p in /proc/[0-9]*; do
        [ "$p/exe" -ef /usr/sbin/dropbear ] || continue
        kill -"$signal" "${p##*/}" 2>/dev/null && found=yes
    done
    [ "$signal" = TERM ] && [ -n "$found" ] || break
    sleep 1
done
rm -f /run/kiwi-pc-ssh.pid
exit 0
'''


HOME_INPUTS = " ".join(SOURCE + "/" + name for name in DATA.split()) + " " + awayboot.DIR + "/loop"


def _debian(authorized):
    tools = awayboot.TOOLS
    inputs = f"{SOURCE}/authorized_keys {tools}/hooks/{NAME} {SOURCE}/local-bottom {tools}/conf.d/{NAME}"
    mark = images.sum_hook(inputs + " " + HOME_INPUTS, SOURCE + "/host_key")
    return ((SOURCE + "/authorized_keys", 600, authorized),
            (tools + "/hooks/" + NAME, 755, HOOK),
            (SOURCE + "/local-bottom", 755, BOTTOM),
            (SOURCE + "/mark", 755, mark),
            (tools + "/conf.d/" + NAME, 644, images.DEBIAN_CONF + images.lock_conf(LOCK)))


# A host-only image may already have a locked root entry. Give just this
# service the same root entry that the server uses, leaving the console alone.
SERVICE = """[Unit]
Description=The PC waits for its disk password.
DefaultDependencies=no
ConditionPathExists=/etc/initrd-release
BindsTo=kiwi-away.service
After=systemd-journald.socket kiwi-away.service
Before=initrd-switch-root.target
Conflicts=initrd-switch-root.target shutdown.target

[Service]
TimeoutStopSec=5s
BindReadOnlyPaths=/etc/kiwi-shadow:/etc/shadow
ExecStart=/usr/sbin/sshd -D -e -f %s/sshd_config -o ListenAddress=%%i
""" % BOOT

MODULE = r'''#!/bin/bash
check() {
    require_binaries nmcli sshd ssh ssh-keygen /usr/libexec/openssh/sshd-session @REPLY@ || {
        echo "Dracut skipped Boot SSH because a required program is missing." >&2
        return 1
    }
}
depends() { echo systemd network-manager; }
install() {
    if ! dracut_module_included network-manager; then
        echo "Dracut skipped Boot SSH because the network-manager module is missing." >&2
    elif ! kiwi_install 2>/dev/null; then
        echo "Dracut skipped Boot SSH, so use the console to unlock the disk." >&2
    fi
}
kiwi_install() (
    local d=$initdir s=@SOURCE@ shell public f output=${outfile:-}
    if [ -f "$s/kernels" ]; then grep -qxF -e all -e "${kernel:-}" "$s/kernels" || return 1; fi
    # A rescue image can outlive every key in it.
    case ${kernel:-} in 0-rescue-*) return 1 ;; esac
    case ${output##*/} in 0-rescue-*|initramfs-0-rescue-*|*kdump.img) return 1 ;; esac
    dracut_module_included rescue && return 1
    dracut_module_included kdumpbase && return 1
    dracut_module_included sshd && return 1
    set -- "$d@BOOT@/host_key" "$d@BOOT@/authorized_keys" "$d@BOOT@/sshd_config" \
        "$d/etc/kiwi-shadow" "$d@UNLOCK@" "$d/etc/systemd/system/kiwi-pc-ssh@.service"
    for f in @DATA@; do set -- "$@" "$d@BOOT@/$f"; done
    for f in "$d/usr/sbin/sshd" "$d/usr/sbin/dropbear" "$@"; do
        [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
    done
    public=$(ssh-keygen -y -P "" -f "$s/host_key") || return 1
    case $public in "ssh-ed25519 "?*) ;; *) return 1 ;; esac
    shell=$(sed -n 's/^root:.*://p' "$d/etc/passwd" 2>/dev/null)
    case $shell in
        ""|/bin/sh) ;;
        */nologin|*/false) return 1 ;;
        /*) [ -x "$d$shell" ] || return 1 ;;
        *) return 1 ;;
    esac
    inst_multiple /usr/sbin/sshd /usr/libexec/openssh/sshd-session \
        @REPLY@ /bin/sh grep sed sleep cat stat || return 1
    if require_binaries /usr/libexec/openssh/sshd-auth; then
        inst_multiple /usr/libexec/openssh/sshd-auth || return 1
    fi
    trap 'rm -f "$@"' EXIT
    @DIRECTORIES@
    # Fedora's sshd does not start without this one, the empty directory that it is built with.
    command install -d -m 0711 "$d/usr/share/empty.sshd" || return 1
    for f in @DATA@; do
        command install -m 0600 "$s/$f" "$d@BOOT@/$f" || return 1
    done
    mkdir -p "$d/etc/systemd/system" || return 1
    grep -qs '^root:' "$d/etc/passwd" || echo 'root:x:0:0::/root:/bin/sh' >> "$d/etc/passwd" || return 1
    grep -qs '^root:' "$d/etc/group" || echo 'root:x:0:' >> "$d/etc/group" || return 1
    grep -qs '^sshd:' "$d/etc/passwd" || grep '^sshd:' /etc/passwd >> "$d/etc/passwd" || return 1
    grep -qs '^sshd:' "$d/etc/group" || grep '^sshd:' /etc/group >> "$d/etc/group" || return 1
    inst_simple "$s/kiwi-shadow" /etc/kiwi-shadow || return 1
    inst_simple "$s/kiwi-boot-unlock" @UNLOCK@ || return 1
    inst_simple "$s/kiwi-pc-ssh@.service" /etc/systemd/system/kiwi-pc-ssh@.service || return 1
    command install -m 0600 "$s/authorized_keys" "$s/sshd_config" "$d@BOOT@/" || return 1
    # OpenSSH 9.8 has sshd-session but does not recognize ML-KEM.
    if ! ssh -Q kex | grep -qx mlkem768x25519-sha256; then
        sed -i 's/^KexAlgorithms mlkem768x25519-sha256,/KexAlgorithms /' "$d@BOOT@/sshd_config" || return 1
    fi
    command install -m 0600 "$s/host_key" "$d@BOOT@/" || return 1
    DESTDIR=$d sh "$s/mark" || return 1
    trap - EXIT
)
'''.replace("@DATA@", DATA).replace("@DIRECTORIES@", _DIRECTORIES).replace("@SOURCE@", SOURCE).replace("@BOOT@", BOOT).replace(
    "@REPLY@", ssh.REPLY).replace("@UNLOCK@", ssh.UNLOCK_PATH)


def _fedora(authorized, source, mapper):
    name = r"[A-Za-z0-9_+-][A-Za-z0-9._+-]*"
    if not re.fullmatch(rf"/dev/(?:{name}/)*{name}", source or "") or not re.fullmatch(rf"/dev/mapper/{name}", mapper or ""):
        raise ValueError("Supply the encrypted root device and its mapper path.")
    config = ssh.sshd_config(BOOT + "/authorized_keys", host_key=BOOT + "/host_key", port=PORT)
    config += "PidFile none\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n"
    files = (("authorized_keys", 600, authorized),
             ("sshd_config", 600, config), ("kiwi-shadow", 600, ssh.SHADOW + "\n"),
             ("kiwi-boot-unlock", 755, ssh.boot_unlock(source, mapper) + "\n"), (NAME + "@.service", 644, SERVICE))
    module = "/usr/lib/dracut/modules.d/91kiwi-pc/module-setup.sh"
    conf = "/etc/dracut.conf.d/kiwi-pc.conf"
    inputs = conf + " " + module + " " + " ".join(SOURCE + "/" + name for name, _, _ in files)
    mark = images.sum_hook(inputs + " " + HOME_INPUTS, SOURCE + "/host_key", public='ssh-keygen -y -P "" -f "$k"')
    # Dracut discovers the installed module. An explicit add would make a missing dependency fatal.
    return tuple((SOURCE + "/" + name, mode, text) for name, mode, text in files) + (
        (SOURCE + "/mark", 755, mark),
        (conf, 644, images.lock_conf(LOCK)),
        (module, 755, MODULE))


def render(system, keys, *, source=None, mapper=None, network_manager=False):
    """Render a PC's boot files from its complete set of public unlock keys."""
    if system not in {"debian", "fedora"} or (system == "fedora" and network_manager is not True):
        raise ValueError("This PC cannot use Boot SSH with its boot system.")
    if system == "fedora":
        return _fedora(_authorized(keys, ssh.openssh_controller), source, mapper)
    return _debian(_authorized(keys, ssh.dropbear_controller))


# The first 19 decoded bytes name the algorithm and the 32-byte public key.
PUBLIC = r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}"
REPORT = {
    "boot_ssh": "off|waiting|installed|on|removing|failed",
    "boot_ssh_key": PUBLIC,
    "boot_ssh_keys": "[0-9a-f]{64}",
    "boot_ssh_why": "profile|image|boot-system|no-disk|other-ssh|room|packages|build",
}

_STATUS = r'''
    echo "boot_ssh $(cat /var/lib/kiwi-client/ssh.state)"
    [ ! -s /var/lib/kiwi-client/ssh.public ] || echo "boot_ssh_key $(cat /var/lib/kiwi-client/ssh.public)"
    [ ! -s /var/lib/kiwi-client/ssh.digest ] || echo "boot_ssh_keys $(cat /var/lib/kiwi-client/ssh.digest)"
    [ ! -s /var/lib/kiwi-client/ssh.why ] || echo "boot_ssh_why $(cat /var/lib/kiwi-client/ssh.why)"
'''

FACTS = r'''
if [ -s /var/lib/kiwi-client/ssh.report ]; then
    cat /var/lib/kiwi-client/ssh.report
elif [ -s /var/lib/kiwi-client/ssh.state ]; then
''' + _STATUS + r'''
elif [ -s /var/lib/kiwi-client/ssh.pending ] || [ -s /var/lib/kiwi-client/ssh.request ]; then
    echo "boot_ssh waiting"
fi
'''

_AGENT = r'''
pc_status() {
    if [ ! -s "$st/ssh.state" ]; then echo "boot_ssh waiting"; return; fi
''' + _STATUS + r'''
}
pc_note() {     # NAME VALUE, including multi-line values
    local path=$st/ssh.$1
    [ -f "$path" ] && [ "$(cat "$path")" = "$2" ] && return 0
    printf '%s\n' "$2" > "$path.new" && put "$path"
}
pc_bare() { [[ $1 =~ ^@PUBLIC@$ ]]; }
pc_keys() {
    local keys key sorted
    [[ $1 =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || return 1
    keys=$(printf %s "$1" | base64 -d) || return 1
    # Round-trip the bytes. Bash cannot represent an embedded NUL.
    [ "$(printf '%s\n' "$keys" | base64 -w0)" = "$1" ] || [ "$(printf %s "$keys" | base64 -w0)" = "$1" ] || return 1
    while IFS= read -r key; do pc_bare "$key" || return 1; done <<< "$keys"
    sorted=$(sort -u <<< "$keys") || return 1
    [ "${#keys}" = "${#sorted}" ] && printf '%s\n' "$sorted"
}
pc_control() {
    local field addr
    local -a candidates
    while read -r field page addresses || [ -n "$field" ]; do
        [ "$field" = control ] && pc_page "$page" || continue
        read -ra candidates <<< "$addresses"
        for addr in "${candidates[@]}"; do pc_address "$addr" && return 0; done
    done < "$1"
    return 1
}
pc_request() {  # Read just the signed Boot SSH section. Nothing here is sourced.
    local line wish='' keys='' pin='' page addresses profile ca=''
    while IFS= read -r line; do
        case $line in
            "boot_ssh on"|"boot_ssh off") [ -z "$wish" ] || return 1; wish=${line#* } ;;
            "boot_ssh_keys "*) [ -z "$keys" ] && keys=$(pc_keys "${line#* }") || return 1 ;;
            "boot_ssh_pin "*)
                [ -z "$pin" ] || return 1
                pin=${line#* }
                [[ $pin =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || return 1 ;;
            *) return 1 ;;
        esac
    done < <(grep '^boot_ssh' "$1")
    case $wish in
        on) [ -n "$keys" ] && pc_control "$1" && ca=$(base64 -w0 < "$d/ca.pem") || return 1 ;;
        off) [ -z "$keys$pin" ] || return 1 ;;
        *) return 1 ;;
    esac
    profile=$(sha256sum < "$1") || return 1
    printf '%s\n' "$wish" "${profile%% *}" "$pin" "$page" "$addresses" "$ca" "$keys"
}
pc_profile() (
    export LC_ALL=C
    umask 077
    grep -Eq '^boot_ssh(_keys|_pin)?([[:space:]]|$)' "$1" || exit 0
    local request
    if ! request=$(pc_request "$1" 2>/dev/null); then
        request=$(sha256sum < "$1") || exit 1
        pc_note pending $'invalid\n'"${request%% *}"
        exit
    fi
    if [[ $request == off$'\n'* ]] && ! pc_present; then
        rm -f "$st/ssh.why" "$st/ssh.state"; exit
    fi
    pc_note pending "$request"
)
pc_resume() {
    local request=$st/ssh.request
    [ -s "$request" ] || return 0
    if [ "$(head -n 1 "$request")" = invalid ]; then
        rm -f "$st/ssh.want" && pc_note why profile
        return
    fi
    if [ "$(sed -n 2p "$request")" != "$(cat "$st/ssh.profile" 2>/dev/null)" ] || grep -qsx profile "$st/ssh.why"; then
        rm -f "$st/ssh.why" "$st/ssh.tried" || return 1
    fi
    pc_note ca "$(sed -n 6p "$request")" && pc_note keys "$(sed 1,6d "$request")" && pc_note pin "$(sed -n 3p "$request")" &&
        pc_note control "$(sed -n '4,5p' "$request")" && pc_note want "$(head -n 1 "$request")" &&
        pc_note profile "$(sed -n 2p "$request")" || return 1
    # A previous off note may predate a partly completed reinstallation.
    if grep -qx off "$st/ssh.want"; then pc_note state removing || return 1; fi
    return 0
}
pc_system() {
    reason=image
    if command -v rpm-ostree >/dev/null || command -v bootc >/dev/null; then return 1; fi
    reason="boot-system"
    if [ -e /usr/share/initramfs-tools/hook-functions ] && command -v mkinitramfs >/dev/null && command -v lsinitramfs >/dev/null; then
        system=debian prefix=initrd.img- suffix=
    elif [ -d /usr/lib/dracut/modules.d ] && command -v dracut >/dev/null && command -v lsinitrd >/dev/null && command -v nmcli >/dev/null; then
        system=fedora prefix=initramfs- suffix=.img
    else return 1; fi
}
pc_package() {
    local output rc
    output=$(timeout -k 30 600 "$@" 2>&1) && return 0
    rc=$?
    local busy='(could not|failed to|unable to) (get |obtain |acquire )?.*lock|lock.*(held|busy)|another (app|process)|waiting for process'
    if [ "$rc" = 200 ] || grep -Eqi "$busy" <<< "$output"; then
        reason=busy
    fi
    return 1
}
pc_fedora_network() {     # dracut's NetworkManager module is in a package of its own, which a stock Fedora does not have
    compgen -G '/usr/lib/dracut/modules.d/*network-manager' >/dev/null && return 0
    pc_package dnf -y -q --setopt=exit_on_lock=True install dracut-network || return 1
    reason="boot-system"
    compgen -G '/usr/lib/dracut/modules.d/*network-manager' >/dev/null
}
pc_fedora_package() {
    local unit rc=0
    local -a disabled=() stopped=()
    rpm -q openssh-server >/dev/null && return 0
    for unit in sshd.socket sshd.service; do
        systemctl is-enabled --quiet "$unit" || disabled+=("$unit")
        systemctl is-active --quiet "$unit" || stopped+=("$unit")
    done
    if ! pc_package dnf -y -q --setopt=exit_on_lock=True install openssh-server; then
        [ "$reason" != busy ] && rpm -q openssh-server >/dev/null || return 1
        rc=1
    fi
    # A preset can enable the socket independently of the service.
    for unit in "${stopped[@]}"; do
        if systemctl is-active --quiet "$unit"; then systemctl stop "$unit" || rc=1; fi
    done
    for unit in "${disabled[@]}"; do
        if systemctl is-enabled --quiet "$unit"; then systemctl disable "$unit" || rc=1; fi
    done
    return "$rc"
}
pc_preflight() {
    local dev uuid free path
    pc_system || return 1
    reason="no-disk"
    dev=$(own_disks)
    [[ $dev == /dev/* && $dev != *$'\n'* ]] && uuid=$(cryptsetup luksUUID "$dev") && [[ $uuid =~ ^[a-fA-F0-9-]+$ ]] || return 1
    source=/dev/disk/by-uuid/$uuid
    if [ "$system" = fedora ]; then
        mapper=$(lsblk -nrpo NAME,TYPE "$dev" | awk '$2=="crypt" {print $1}' | sort -u)
        [[ $mapper =~ ^/dev/mapper/[a-zA-Z0-9_+-][a-zA-Z0-9._+-]*$ ]] || return 1
    fi
    reason="other-ssh"
    if dpkg-query -W -f='${db:Status-Status}' dropbear-initramfs 2>/dev/null | grep -qx installed ||
            rpm -q dracut-sshd >/dev/null 2>&1 || compgen -G '/usr/lib/dracut/modules.d/[0-9]*sshd' >/dev/null ||
            [ -e /usr/share/initramfs-tools/hooks/dropbear ]; then return 1; fi
    reason=room
    # A cut can leave the private image taking up the very space needed to retry.
    if [ -e "$st/ssh.active" ] && compgen -G '/boot/.kiwi-boot.????????' >/dev/null; then
        (boot_lock && pc_discard) || { reason=busy; return 1; }
    fi
    # The current image stays in place. Allow 32 MiB for the network and SSH.
    free=$(room) && [ "$free" -ge 32768 ] || return 1
    for path in /boot/"$prefix"*"$suffix"; do
        [ -f "$path" ] && [ ! -L "$path" ] || continue
        local version=${path##*/}
        version=${version#"$prefix"}; version=${version%"$suffix"}
        case $version in 0-rescue-*|*kdump|*.new) continue ;; esac
        pc_modules "$version" || continue
        [ "$free" -ge "$(pc_need "$path")" ] || return 1
    done
    reason=packages
    if [ "$system" = debian ]; then
        dpkg-query -W -f='${db:Status-Status}' dropbear-bin 2>/dev/null | grep -qx installed ||
            DEBIAN_FRONTEND=noninteractive pc_package apt-get -o DPkg::Lock::Timeout=0 install -y -q --no-install-recommends dropbear-bin || return 1
    else
        pc_fedora_network && reason=packages && pc_fedora_package || return 1
    fi
    reason=build
}
pc_host() {
    local key=$pc/host_key output
    install -d -m 0700 "$pc" || return 1
    if [ ! -e "$key" ]; then
        rm -f "$key.new" "$key.new.pub" || return 1
        if [ "$system" = debian ]; then dropbearkey -t ed25519 -f "$key.new" || return 1
        else ssh-keygen -q -t ed25519 -N "" -f "$key.new" || return 1; fi
        rm -f "$key.new.pub"
        chmod 0600 "$key.new" && put "$key" || return 1
    fi
    if [ "$system" = debian ]; then output=$(dropbearkey -y -f "$key") || return 1
    else output=$(ssh-keygen -y -P "" -f "$key") || return 1; fi
    public=$(awk '$1=="ssh-ed25519" {print $1, $2}' <<< "$output")
    pc_bare "$public" && pc_note public "$public" || return 1
    fingerprint=$(printf %s "${public#* }" | base64 -d | openssl dgst -sha256 -binary | base64 | tr -d '=') || return 1
    [ "${#fingerprint}" = 43 ]
}
pc_authorized() {
    local key restriction
    if [ "$system" = debian ]; then restriction=@DROPBEAR@
    else restriction=@OPENSSH@; fi
    while IFS= read -r key; do
        pc_bare "$key" || return 1
        printf '%s %s\n' "$restriction" "$key" || return 1
    done < "$st/ssh.keys"
}
pc_install() {
    pc_preflight && pc_host || return 1
    state=waiting
    if [ "$(cat "$st/ssh.pin")" != "SHA256:$fingerprint" ]; then rm -f "$st/ssh.digest"; return; fi
    pc_images
}
pc_inputs() {
    {
        echo "$VERSION"
        cat /proc/sys/kernel/random/boot_id
        if [ "${1:-}" = queued ] && [ -s "$st/ssh.pending" ]; then cat "$st/ssh.pending"
        elif [ -s "$st/ssh.request" ]; then cat "$st/ssh.request"
        else cat "$st/ssh.want" "$st/ssh.profile"; fi
        if [ -s /run/kiwi-pc-ssh/ready ]; then cat /run/kiwi-pc-ssh/ready; fi
        if [ "${1:-}" = queued ] && [ -s "$st/ssh.network" ]; then cat "$st/ssh.network"
        elif [ -s "$st/ssh.away" ]; then cat "$st/ssh.away"; fi
    } | sha256sum
}
pc_tree() {
    find /boot/ -mindepth 1 -maxdepth 1 -printf '%f %s %T@\0' | sort -z | sha256sum
}
pc_retry_later() {
    [ -e "$st/ssh.tried" ] && [ "$1" = "$(cat "$st/ssh.done" 2>/dev/null)" ] || return 1
    if grep -qsx room "$st/ssh.failure"; then
        [ -n "$(find "$st/ssh.tried" -mmin -60)" ] && [ "$(room)" -le "$(cat "$st/ssh.free")" ] &&
            [ "$(pc_tree)" = "$(cat "$st/ssh.tree")" ]
    else
        [ -n "$(find "$st/ssh.tried" -mmin -1440)" ]
    fi
}
pc_failed() {
    if ! grep -qsx "$reason" "$st/ssh.failure"; then
        say "Boot SSH could not finish ($reason)."
        pc_note failure "$reason" || return 1
    fi
    if [ "$reason" = room ]; then pc_note free "$(room)" || return 1; fi
    touch "$st/ssh.tried"
}
pc_current() {
    [ ! -s "$st/ssh.pending" ] || [ "$(cat "$st/ssh.pending")" = "$(cat "$st/ssh.request" 2>/dev/null)" ]
}
pc_requested() {
    [ -s "$st/ssh.pending" ] || [ -s "$st/ssh.want" ] || [ -s "$st/ssh.request" ] || [ -s "$st/ssh.network" ] || [ -s "$st/ssh.away" ]
}
pc_present() {
    pc_requested || [ -e "$st/ssh.active" ] || [ -e @SOURCE@/host_key ]
}
pc_job() (
    pc_requested || exit 0
    export LC_ALL=C
    set -o pipefail
    exec 8>/run/kiwi-client-boot-ssh.lock && flock -n 8 || exit 0
    local inputs
    inputs=$(pc_inputs queued) || exit 0
    if [ "$inputs" = "$(cat "$st/ssh.done" 2>/dev/null)" ]; then
        if [ -e "$st/ssh.tried" ]; then pc_retry_later "$inputs" && exit 0
        elif [ "$(pc_tree)" = "$(cat "$st/ssh.tree" 2>/dev/null)" ]; then exit 0; fi
    fi
    exec 8>&-
    systemd-run --quiet --collect --unit=kiwi-client-boot-ssh "$0" boot-ssh >/dev/null 2>&1 || true
)
pc_reconcile() (
    umask 077
    export LC_ALL=C
    local pc=@SOURCE@ system prefix suffix source mapper public fingerprint reason=build state=failed
    local t inputs tree err=$st/ssh.err
    set -o pipefail
    if [ "${1:-}" != leave ]; then
        exec 8>/run/kiwi-client-boot-ssh.lock && flock -n 8 || exit 0
    fi
    pc_requested || exit 0
    # Reports read a single snapshot while a build changes the individual notes.
    [ -s "$st/ssh.report" ] || pc_note report "$(pc_status)" || exit 1
    if [ -s "$st/ssh.pending" ]; then mv -f "$st/ssh.pending" "$st/ssh.request" || exit 1; fi
    if [ -s "$st/ssh.network" ]; then mv -f "$st/ssh.network" "$st/ssh.away" || exit 1; fi
    inputs=$(pc_inputs) || exit 1
    pc_retry_later "$inputs" && exit 0
    rm -f "$st/ssh.done" || exit 1
    pc_resume || exit 1
    if grep -qsx profile "$st/ssh.why"; then
        state=failed reason=profile
    elif grep -qsx off "$st/ssh.want"; then
        state=removing
        pc_remove || { [ "$reason" != busy ] || exit 0; }
    elif ! pc_install; then
        [ "$reason" != busy ] || exit 0
        rm -f "$st/ssh.digest"
        pc_note why "$reason" || exit 1
        state=failed
    fi
    pc_current || exit 0
    if [ -s "$st/ssh.away" ] && [ "$state" != failed ] && [ "$state" != removing ]; then
        if away_boot "$(cat "$st/ssh.away")" worker; then
            rm -f "$st/ssh.away" "$err" || exit 1
            inputs=$(pc_inputs) || exit 1
        else
            [ "$?" != 75 ] || exit 0
            reason=build state=failed
            pc_note why "$reason" || exit 1
        fi
    fi
    case $state in
        failed|removing) pc_failed || exit 1 ;;
        *) rm -f "$st"/ssh.{why,tried,failure,free} || exit 1 ;;
    esac
    pc_note state "$state" && pc_note report "$(pc_status)" || exit 1
    tree=$(pc_tree) && pc_note tree "$tree" && pc_note "done" "$inputs"
) </dev/null >/dev/null 2>&1
'''

SH = (images.room("/boot") + awayboot.CONTROL + _AGENT.replace("@SOURCE@", SOURCE).replace("@PUBLIC@", PUBLIC.replace(" ", r"\ "))
      .replace("@DROPBEAR@", shlex.quote(ssh.dropbear_controller("").rstrip())).replace("@OPENSSH@", shlex.quote(ssh.openssh_controller("").rstrip())))


def _agent_files(files):
    # The first file is made from the validated keys. Publish the builder last.
    static = [f for f in files[1:] if not f[0].endswith("kiwi-boot-unlock")]
    script = awayboot._write(sorted(static, key=lambda f: f[0].endswith((NAME, "module-setup.sh")) and f[1] == 755))
    for path, mode, text in files:
        if path.endswith("kiwi-boot-unlock"):
            # Only the two device names validated in pc_preflight vary.
            script = (r"""    sed "s|/dev/KIWI_SOURCE|$source|g; s|/dev/mapper/KIWI_MAPPER|$mapper|g" <<'KIWI-UNLOCK' | away_file 755 """
                      + path + " || return 1\n" + text + "KIWI-UNLOCK\n" + script)
    return script


_DEBIAN = _debian("")
_FEDORA = _fedora("", "/dev/KIWI_SOURCE", "/dev/mapper/KIWI_MAPPER")

_IMAGES = r'''
boot_lock() {
    [ -z "${KIWI_BOOT_LOCKED:-}" ] || return 0
    exec 9>>@LOCK@ || return 1
    flock -n 9 || { reason=busy; return 1; }
    export KIWI_BOOT_LOCKED=1
}
pc_files() {
    local page addresses
    pc_note active "$system" || return 1
    if [ "$system" = debian ]; then away_debian || return 1
    else away_fedora || return 1; fi
    page=$(head -n 1 "$st/ssh.control")
    addresses=$(sed -n 2p "$st/ssh.control")
    away_file 600 "$pc/root" <<< "$source" && away_file 600 "$pc/page" <<< "$page" && away_file 600 "$pc/addresses" <<< "$addresses" &&
        base64 -d < "$st/ssh.ca" | away_file 600 "$pc/ca.pem" || return 1
    local lines
    lines=$(pc_authorized) && [ -n "$lines" ] && away_file 600 "$pc/authorized_keys" <<< "$lines" || return 1
    if [ "$system" = debian ]; then
@DEBIAN@    else
@FEDORA@    fi
}
pc_list() {     # Normalize the two archive readers. A partial listing proves nothing.
    if [ "$system" = debian ]; then lsinitramfs "$1" | sed 's|^\./||'
    else lsinitrd "$1" | awk '/^-/ {sub(/^\.\//,"",$NF); print $NF}'; fi
}
pc_console() {
    if [ "$system" = debian ]; then grep -qxE '(usr/)?lib/cryptsetup/askpass' <<< "$listing"
    else
        # (since systemd 262 the program is in usr/bin and the other path is a link, which pc_list leaves out)
        grep -qxE 'usr/(bin|lib/systemd)/systemd-cryptsetup' <<< "$listing" &&
            grep -qE '/systemd-(tty-ask-password-agent|ask-password-console(\.service)?)$' <<< "$listing"
    fi
}
pc_found() {
    # Not our conf.d file: mkinitramfs copies it into every image while it is there, also into the one without SSH.
    grep -qE '^etc/kiwi-boot/|^(scripts|etc/systemd)/.*kiwi-pc-ssh' <<< "$listing"
}
pc_inspect() {  # path: none, network alone, old, or the actual mark
    local listing mark
    listing=$(pc_list "$1") && [ -n "$listing" ] || return 1
    if ! pc_found; then
        if grep -qxF etc/kiwi-away/loop <<< "$listing"; then echo network; else echo none; fi
        return
    fi
    mark=$(sed -n 's|^etc/kiwi-boot/\([0-9a-f]\{32\}\)$|\1|p' <<< "$listing")
    if [[ $mark =~ ^[0-9a-f]{32}$ ]] && pc_console && grep -qxF etc/kiwi-boot/host_key <<< "$listing" &&
            grep -qxF etc/kiwi-away/loop <<< "$listing"; then echo "$mark"; else echo old; fi
}
pc_verified() {
    local listing
    [ "$(stat -c %a "$1")" = 600 ] || return 1
    listing=$(pc_list "$1") && pc_console || return 1
    if [ -z "${pc_removing:-}" ] || away_bound; then grep -qxF etc/kiwi-away/loop <<< "$listing" || return 1
    elif grep -qxF etc/kiwi-away/loop <<< "$listing"; then return 1; fi
    if [ "$now" = 0 ]; then
        ! pc_found || return 1
        echo etc/kiwi-boot/0
    else
        pc_current && grep -qxF etc/kiwi-boot/host_key <<< "$listing" && printf '%s\n' "$listing"
    fi
}
pc_make() {
    if [ "$system" = debian ]; then timeout -k 30 900 mkinitramfs -o "$i" "$v"
    elif [[ $i == *kdump.img ]]; then timeout -k 30 900 dracut -f "$i" "$v" --add kdumpbase
    else timeout -k 30 900 dracut -f "$i" "$v"; fi
}
pc_need() {
    local bytes=0
    if [ -f "$1" ]; then bytes=$(stat -c %s "$1") || return 1; fi
    local extra=32768
    if [ -n "${pc_removing:-}" ]; then extra=4096; fi
    echo $(((bytes + 1023) / 1024 + extra))
}
pc_discard() {
    # As in private_build, only while holding boot_lock.
    rm -rf -- /boot/.kiwi-boot.????????
}
pc_modules() {
    [ -d "/lib/modules/$1" ] || [ -d "/usr/lib/modules/$1" ]
}
pc_orphan() {  # VERSION IMAGE. Only a complete listing can identify a stranded key.
    local path=$2 listing sig kernel
    [ -f "$path" ] && [ ! -L "$path" ] || return 0
    [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._+~-]*$ ]] || return 1
    sig=$(stat -c '%d:%i:%s:%y:%z' "$path") || return 1
    listing=$(pc_list "$path") && [ -n "$listing" ] || return 1
    grep -qxF etc/kiwi-boot/host_key <<< "$listing" || return 0
    for kernel in /boot/{vmlinuz,vmlinux,Image}-"$1"{,.bak,.dpkg-bak,.dpkg-old,.old-dkms}; do
        if [ -e "$kernel" ] || [ -L "$kernel" ]; then
            grep -qsxF "$path" "$st/ssh.blocked" || say "Boot SSH kept $path because its kernel has no modules."
            blocked+="$path"$'\n'
            return 0
        fi
    done
    ! pc_modules "$1" && [ "$sig" = "$(stat -c '%d:%i:%s:%y:%z' "$path")" ] || return 1
    rm -- "$path" && sync -f /boot/ || return 1
    say "Boot SSH removed $path because its kernel and modules are gone."
}
pc_kdump() {
    local path name version listing
    for path in /boot/initramfs-*kdump.img; do
        [ -f "$path" ] && [ ! -L "$path" ] || continue
        name=${path##*/}; name=${name#initramfs-}
        version=${name%kdump.img}; version=${version%-}
        case $version in 0-rescue-*) continue ;; esac
        if ! pc_modules "$version"; then pc_orphan "$version" "$path" || return 1; continue; fi
        listing=$(pc_list "$path") && [ -n "$listing" ] || return 1
        grep -qxF etc/kiwi-boot/host_key <<< "$listing" || continue
        # Queue the cleanup after pc_files has replaced any older dracut module.
        backup[$name]=$version
        echo "$name" >> "$t/all" || return 1
    done
}
pc_scan() {
    local boots='' f v path sig result cache
    # The lock covers both users of this scratch directory, even after a cut.
    t=$st/ssh.scan
    pc_discard && mkdir -p "$t" && rm -f "$t"/{all,order,seen} || return 1
    trap 'rm -rf -- "$t"' EXIT
    if [ "$system" = debian ]; then
@DEB_KERNELS@    else
@RPM_KERNELS@    fi
    kernels || return 1
    newest=
    while IFS= read -r v; do
        case $v in 0-rescue-*|*kdump) continue ;; esac
        path=/boot/$prefix$v$suffix
        [ ! -L "$path" ] || continue
        if ! pc_modules "$v"; then pc_orphan "$v" "$path" || return 1; continue; fi
        newest=$v
        echo "$v" || return 1
    done < "$t/order" > "$t/all"
    # Package updates can leave bootable copies, including hard links.
    for f in /boot/"$prefix"*"$suffix".{bak,dpkg-bak,dpkg-old,old-dkms}; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        v=${f##*/}; v=${v#"$prefix"}
        f=${v%.*}; f=${f%"$suffix"}
        case $f in 0-rescue-*|*kdump) continue ;; esac
        if ! pc_modules "$f"; then pc_orphan "$f" "/boot/$prefix$v" || return 1; continue; fi
        backup[$v]=$f
        echo "$v" >> "$t/all" || return 1
    done
    if [ "$system" = fedora ]; then pc_kdump || return 1; fi
    if [ -n "$blocked" ]; then pc_note blocked "${blocked%$'\n'}" || return 1
    else rm -f "$st/ssh.blocked"; fi
    cache=$(cat "$st/ssh.seen" 2>/dev/null)
    while IFS= read -r v; do
        [[ $v =~ ^[A-Za-z0-9][A-Za-z0-9._+~-]*$ ]] || return 1
        if [[ $system == fedora && $v == *kdump.img ]]; then have[$v]=old; continue; fi
        path=/boot/$prefix$v
        [ -n "${backup[$v]:-}" ] || path+=$suffix
        if [ ! -e "$path" ]; then have[$v]=none; continue; fi
        [ -f "$path" ] && [ ! -L "$path" ] || return 1
        # Package builders also replace images. Reuse a full read only for an unchanged file.
        sig=$(stat -c '%d:%i:%s:%y:%z' "$path" | sha256sum | cut -d' ' -f1) || return 1
        result=$(awk -v sig="$sig" '$1==sig {print $2; exit}' <<< "$cache")
        [ -n "$result" ] || result=$(pc_inspect "$path") || return 1
        have[$v]=$result
        echo "$sig $result" >> "$t/seen" || return 1
    done < "$t/all"
    mv -f "$t/order" "$t/known" && pc_note seen "$(cat "$t/seen" 2>/dev/null)"
}
pc_stable() {
    # A package can put down another kernel before its image builder takes the lock.
    kernels || return 1
    if grep -qvxFf "$t/known" "$t/order"; then reason=busy; return 1; fi
}
pc_has_ssh() {
    case ${have[$1]} in none|network) return 1 ;; *) return 0 ;; esac
}
pc_build() {
    local v name need expected failed=
    for v in "$@"; do
        expected=$mark
        if [[ $system == fedora && $v == *kdump.img ]]; then expected=0; fi
        if [ -n "${backup[$v]:-}" ]; then name=$prefix$v; v=${backup[$v]}
        else name=$prefix$v$suffix; fi
        need=$(pc_need "/boot/$name") || return 1
        if [ "$(room)" -lt "$need" ]; then reason=room; failed=yes
        elif ! build_image "$v" "$name" "$need" "$expected"; then failed=yes; fi
    done
    [ -z "$failed" ]
}
pc_images() {
    local newest mark boot tried built trial v allowed digest proved=
    local blocked=
    local -A have=() backup=()
    local -a todo=()
    boot_lock || return 1
    pc_scan && [ -n "$newest" ] || return 1
    boot=$(cat /proc/sys/kernel/random/boot_id) && [ -n "$boot" ] || return 1
    read -r built tried trial 2>/dev/null < "$st/ssh.built"
    if [ "$trial" != "$newest" ]; then
        trial=$newest
        grep -qsx all "$pc/kernels" || tried=
    fi
    allowed=$trial
    for v in "${!have[@]}"; do
        [[ $system != fedora || $v != *kdump.img ]] || continue
        if pc_has_ssh "$v" && [ "$v" != "$trial" ]; then allowed+=$'\n'${backup[$v]:-$v}; fi
    done
    # Package-triggered builds must also leave the fallback kernels alone.
    if grep -qsx all "$pc/kernels"; then allowed=all
    else away_file 600 "$pc/kernels" <<< "$allowed" || return 1; fi
    pc_files || return 1
    mark=$(sh "$pc/mark" sum) && [[ $mark =~ ^[a-f0-9]{32}$ ]] || return 1
    if [ "$built" != "$mark" ] || [ -z "$tried" ]; then
        # Record the boot before publishing. A cut after rename cannot lose the identity of the builder.
        pc_note built "$mark $boot $trial" || return 1
    elif [ "$tried" != "$boot" ] && [ "$(cat /run/kiwi-pc-ssh/ready 2>/dev/null)" = "$mark" ]; then
        proved=yes allowed=all
        away_file 600 "$pc/kernels" <<< all && sync -f "$pc" || return 1
    fi
    while IFS= read -r v; do
        [ "${have[$v]}" != "$mark" ] || continue
        [ -z "${backup[$v]:-}" ] || pc_has_ssh "$v" || continue
        if [ "$allowed" = all ] || [ "$v" = "$trial" ] || pc_has_ssh "$v"; then todo+=("$v"); fi
    done < "$t/all"
    if [ "${#todo[@]}" -gt 0 ]; then
        rm -f "$st/ssh.digest" && sync -f "$st" && pc_build "${todo[@]}" || return 1
    fi
    [ -z "$blocked" ] && pc_stable || return 1
    digest=$(sha256sum < "$st/ssh.keys") && pc_note digest "${digest%% *}" || return 1
    if [ -n "$proved" ]; then state=on; else state=installed; fi
}
'''

SH += (images.private_build("/boot", "pc_make", "pc_verified")
       + _IMAGES.replace("@LOCK@", LOCK).replace("@DEBIAN@", _agent_files(_DEBIAN)).replace("@FEDORA@", _agent_files(_FEDORA))
       .replace("@DEB_KERNELS@", images.kernels("/boot", "initrd.img-"))
       .replace("@RPM_KERNELS@", images.kernels("/boot", "initramfs-", ".img")))


def _remove_files(files):
    # Keep the package lock until no image contains our host key.
    return " ".join(path + "{,.kiwi-new}" for path, _, _ in files if "/conf.d/" not in path and "/dracut.conf.d/" not in path)


SH += r'''
pc_clean_images() {
    local mark=0 v newest pc_removing=yes
    local blocked=
    local -A have=() backup=()
    local -a todo=()
    pc_system && [ "$(cat "$st/ssh.active")" = "$system" ] && boot_lock || return 1
    reason=build
    if [ "$system" = debian ]; then rm -f @DEBIAN@ || return 1
    else rm -f @FEDORA@ || return 1; rmdir /usr/lib/dracut/modules.d/91kiwi-pc 2>/dev/null; fi
    rm -f "$pc"/{page,addresses,ca.pem,root,kernels} || return 1
    if away_bound; then
        "away_$system" || return 1
    else
        away_files_gone && rm -f "$st"/boot.{sum,tried,failed,none} || return 1
    fi
    sync -f "$d" && pc_scan || return 1
    while IFS= read -r v; do
        if pc_has_ssh "$v" || { [ "${have[$v]}" = network ] && ! away_bound; }; then todo+=("$v"); fi
    done < "$t/all"
    pc_build "${todo[@]}" && [ -z "$blocked" ] && pc_stable || return 1
    if [ "$system" = debian ]; then rm -f /etc/initramfs-tools/conf.d/kiwi-pc-ssh{,.kiwi-new} || return 1
    else rm -f /etc/dracut.conf.d/kiwi-pc.conf{,.kiwi-new} || return 1; fi
    rm -f "$st/ssh.active" && sync -f "$st"
}
pc_remove() {
    pc_note state removing && rm -f "$st/ssh.digest" "$st/ssh.why" || return 1
    if [ -n "${leaving:-}" ] && [ ! -e "$st/ssh.active" ] && [ -f "$pc/host_key" ]; then
        pc_system && pc_note active "$system" || return 1
    fi
    [ ! -e "$st/ssh.active" ] || pc_clean_images || return 1
    rm -f "$st"/ssh.{keys,pin,ca,control,built,seen,public} || return 1
    rm -f "$pc"/*.kiwi-new "$pc"/{kernels,host_key.new,host_key.new.pub,host_key} || return 1
    rmdir "$pc" 2>/dev/null
    state=off
}
pc_leave() (
    pc_present || return 0
    exec 8>/run/kiwi-client-boot-ssh.lock && flock 8 || exit 1
    local leaving=yes
    pc_note pending $'off\nleave' && rm -f "$st/ssh.tried" "$st/ssh.network" "$st/ssh.away" && pc_reconcile leave &&
        grep -qx off "$st/ssh.state" && [ ! -e "$st/ssh.active" ]
)
'''.replace("@DEBIAN@", _remove_files(_DEBIAN)).replace("@FEDORA@", _remove_files(_FEDORA))

# away_boot owns the network files. While SSH is installed it uses the same
# private builder so an unavailable SSH hook cannot replace a working image.
SH += r'''
pc_away() (
    local system prefix suffix newest v mark expected t reason pc=@SOURCE@
    local blocked=
    local -A have=() backup=()
    local -a with=() without=()
    umask 077
    export LC_ALL=C
    set -o pipefail
    pc_system || exit 1
    boot_lock || exit 75
    [ "$(cat "$st/ssh.active")" = "$system" ] || exit 1
    if grep -qsx removing "$st/ssh.state"; then
        local pc_removing=yes
        if away_bound; then "away_$system" || exit 1
        else away_files_gone || exit 1; fi
        pc_scan || exit 1
        mapfile -t without < "$t/all"
        mark=0
        pc_build "${without[@]}"
        exit
    fi
    pc_scan && "away_$system" || exit 1
    expected=$(sh "$pc/mark" sum) && [[ $expected =~ ^[0-9a-f]{32}$ ]] || exit 1
    while IFS= read -r v; do
        if [[ $system == fedora && $v == *kdump.img ]]; then without+=("$v"); continue; fi
        [ -z "${backup[$v]:-}" ] || continue
        if grep -qxF -e all -e "$v" "$pc/kernels"; then with+=("$v")
        elif pc_has_ssh "$v"; then exit 1
        else without+=("$v"); fi
    done < "$t/all"
    mark=0
    pc_build "${without[@]}" || exit 1
    mark=$expected
    pc_build "${with[@]}"
) </dev/null >/dev/null 2>&1
'''.replace("@SOURCE@", SOURCE)
