"""Boot SSH for PCs and laptops. Only the setting is read by the fleet."""
import base64
import re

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
start=$d/scripts/init-premount/kiwi-pc-ssh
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
    rm -f "$d/usr/sbin/dropbear" "$keys" "$d@BOOT@/host_key" "$start" "$stop"
    if [ -n "$added_unlock" ]; then rm -f "$d/bin/cryptroot-unlock"; fi
}
kiwi_install() (
    . /usr/share/initramfs-tools/hook-functions
    for f in "$d/usr/sbin/dropbear" "$d/usr/sbin/sshd" "$keys" "$d@BOOT@/host_key" "$start" "$stop"; do
        [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
    done
    [ -x "$d/lib/cryptsetup/askpass" ] && [ -x "$d/bin/busybox" ] || return 1
    # Check the installed build for hybrid key exchange before packaging it.
    LC_ALL=C grep -aqE 'sntrup761x25519-sha512|mlkem768x25519-sha256' /usr/sbin/dropbear || return 1
    public=$(dropbearkey -y -f "$s/host_key") || return 1
    printf '%s\n' "$public" | grep -q '^ssh-ed25519 .' || return 1

    added_unlock= passwd_size= group_size=
    trap rollback EXIT
    copy_exec /usr/sbin/dropbear || return 1
    if [ ! -x "$d/bin/cryptroot-unlock" ]; then
        [ ! -e "$d/bin/cryptroot-unlock" ] && [ ! -L "$d/bin/cryptroot-unlock" ] || return 1
        added_unlock=yes
        copy_file script /usr/share/cryptsetup/initramfs/bin/cryptroot-unlock /bin/cryptroot-unlock || return 1
    fi
    [ -x "$d/usr/sbin/dropbear" ] && [ -x "$d/bin/cryptroot-unlock" ] || return 1
    @DIRECTORIES@
    install -m 0600 "$s/host_key" "$d@BOOT@/host_key" || return 1
    install -m 0600 "$s/authorized_keys" "$keys" || return 1
    install -D -m 0755 "$s/init-premount" "$start" || return 1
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
'''.replace("@DIRECTORIES@", _DIRECTORIES).replace("@SOURCE@", SOURCE).replace("@BOOT@", BOOT)

PREMOUNT = r'''#!/bin/sh
case ${1:-} in prereqs) echo; exit 0 ;; esac
/usr/sbin/dropbear -F -P /run/kiwi-pc-ssh.pid @OPTIONS@ </dev/null >/dev/null 2>&1 &
'''.replace("@OPTIONS@", ssh.dropbear_options(PORT, BOOT + "/host_key"))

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


def _debian(keys):
    tools = awayboot.TOOLS
    inputs = f"{SOURCE}/authorized_keys {tools}/hooks/{NAME} {SOURCE}/init-premount {SOURCE}/local-bottom {tools}/conf.d/{NAME}"
    mark = images.sum_hook(inputs, SOURCE + "/host_key")
    return ((SOURCE + "/authorized_keys", 600, _authorized(keys, ssh.dropbear_controller)),
            (tools + "/hooks/" + NAME, 755, HOOK),
            (SOURCE + "/init-premount", 755, PREMOUNT),
            (SOURCE + "/local-bottom", 755, BOTTOM),
            (SOURCE + "/mark", 755, mark),
            (tools + "/conf.d/" + NAME, 644, images.DEBIAN_CONF + images.lock_conf(LOCK)))


# A host-only image may already have a locked root entry. Give just this
# service the same root entry that the server uses, leaving the console alone.
SERVICE = """[Unit]
Description=The PC waits for its disk password.
DefaultDependencies=no
ConditionPathExists=/etc/initrd-release
After=systemd-journald.socket
Before=initrd-switch-root.target
Conflicts=initrd-switch-root.target shutdown.target

[Service]
TimeoutStopSec=5s
BindReadOnlyPaths=/etc/kiwi-shadow:/etc/shadow
ExecStart=/usr/sbin/sshd -D -e -f %s/sshd_config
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
    local link=$d/etc/systemd/system/sysinit.target.wants/kiwi-pc-ssh.service
    # A rescue image can outlive every key in it.
    case ${kernel:-} in 0-rescue-*) return 1 ;; esac
    case ${output##*/} in 0-rescue-*|initramfs-0-rescue-*) return 1 ;; esac
    dracut_module_included rescue && return 1
    dracut_module_included sshd && return 1
    set -- "$d@BOOT@/host_key" "$d@BOOT@/authorized_keys" "$d@BOOT@/sshd_config" \
        "$d/etc/kiwi-shadow" "$d@UNLOCK@" "$d/etc/systemd/system/kiwi-pc-ssh.service" "$link"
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
    @DIRECTORIES@
    mkdir -p "$d/etc/systemd/system/sysinit.target.wants" || return 1
    grep -qs '^root:' "$d/etc/passwd" || echo 'root:x:0:0::/root:/bin/sh' >> "$d/etc/passwd" || return 1
    grep -qs '^root:' "$d/etc/group" || echo 'root:x:0:' >> "$d/etc/group" || return 1
    grep -qs '^sshd:' "$d/etc/passwd" || grep '^sshd:' /etc/passwd >> "$d/etc/passwd" || return 1
    grep -qs '^sshd:' "$d/etc/group" || grep '^sshd:' /etc/group >> "$d/etc/group" || return 1
    trap 'rm -f "$@"' EXIT
    inst_simple "$s/kiwi-shadow" /etc/kiwi-shadow || return 1
    inst_simple "$s/kiwi-boot-unlock" @UNLOCK@ || return 1
    inst_simple "$s/kiwi-pc-ssh.service" /etc/systemd/system/kiwi-pc-ssh.service || return 1
    command install -m 0600 "$s/authorized_keys" "$s/sshd_config" "$d@BOOT@/" || return 1
    # OpenSSH 9.8 has sshd-session but does not recognize ML-KEM.
    if ! ssh -Q kex | grep -qx mlkem768x25519-sha256; then
        sed -i 's/^KexAlgorithms mlkem768x25519-sha256,/KexAlgorithms /' "$d@BOOT@/sshd_config" || return 1
    fi
    command install -m 0600 "$s/host_key" "$d@BOOT@/" || return 1
    ln -s ../kiwi-pc-ssh.service "$link" || return 1
    DESTDIR=$d sh "$s/mark" || return 1
    trap - EXIT
)
'''.replace("@DIRECTORIES@", _DIRECTORIES).replace("@SOURCE@", SOURCE).replace("@BOOT@", BOOT).replace(
    "@REPLY@", ssh.REPLY).replace("@UNLOCK@", ssh.UNLOCK_PATH)


def _fedora(keys, source, mapper):
    name = r"[A-Za-z0-9_+-][A-Za-z0-9._+-]*"
    if not re.fullmatch(rf"/dev/(?:{name}/)*{name}", source or "") or not re.fullmatch(rf"/dev/mapper/{name}", mapper or ""):
        raise ValueError("Supply the encrypted root device and its mapper path.")
    config = ssh.sshd_config(BOOT + "/authorized_keys", host_key=BOOT + "/host_key", port=PORT)
    config += "PidFile none\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n"
    files = (("authorized_keys", 600, _authorized(keys, ssh.openssh_controller)),
             ("sshd_config", 600, config), ("kiwi-shadow", 600, ssh.SHADOW + "\n"),
             ("kiwi-boot-unlock", 755, ssh.boot_unlock(source, mapper) + "\n"), (NAME + ".service", 644, SERVICE))
    module = "/usr/lib/dracut/modules.d/91kiwi-pc/module-setup.sh"
    inputs = module + " " + " ".join(SOURCE + "/" + name for name, _, _ in files)
    mark = images.sum_hook(inputs, SOURCE + "/host_key", public='ssh-keygen -y -P "" -f "$k"')
    # Dracut discovers the installed module. An explicit add would make a missing dependency fatal.
    return tuple((SOURCE + "/" + name, mode, text) for name, mode, text in files) + (
        (SOURCE + "/mark", 755, mark),
        (module, 755, MODULE))


def render(system, keys, *, source=None, mapper=None, network_manager=False):
    """Render a PC's boot files from its complete set of public unlock keys."""
    if system not in {"debian", "fedora"} or (system == "fedora" and network_manager is not True):
        raise ValueError("This PC cannot use Boot SSH with its boot system.")
    if system == "fedora":
        return _fedora(keys, source, mapper)
    return _debian(keys)
