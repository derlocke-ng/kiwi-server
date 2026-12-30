"""Ubuntu's systemd-based Dracut uses the existing OpenSSH unlock protocol."""
from ..coreos.boot import (NAME, SERVER, SSH_PORT, SEPARATE_PORT, authorized_line, controller_line, opener_line,  # noqa: F401
                           pq_kex, removal_warning, self_unlock, ssh_nets)

from pathlib import Path

PACKAGES = ["dracut", "dracut-network", "cryptsetup", "clevis", "clevis-luks", "clevis-dracut", "openssh-server"]

SSHD = """HostKey /etc/kiwi-boot/host
AuthorizedKeysFile /etc/kiwi-boot/authorized_keys
PermitRootLogin forced-commands-only
AllowUsers root
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitTTY no
X11Forwarding no
PermitTunnel no
PermitUserRC no
AllowAgentForwarding no
AllowStreamLocalForwarding no
AllowTcpForwarding remote
GatewayPorts no
LoginGraceTime 20
MaxAuthTries 3
"""

EARLY = """[Unit]
DefaultDependencies=no
Conflicts=initrd-switch-root.target
Before=initrd-switch-root.target

[Service]
"""
SSH_SERVICE = EARLY + """RuntimeDirectory=sshd
ExecStart=/usr/sbin/sshd -D -e -f /etc/kiwi-boot/sshd_config
Restart=on-failure
"""
ID_SERVICE = EARLY + """Type=oneshot
ExecStart=/bin/sh -c 'cp /etc/kiwi-boot/id /run/kiwi-boot-id'
"""
PROVEN = """[Unit]
Description=Keep the boot image that started this machine
After=network-online.target ssh.service ssh.socket
ConditionPathExists=/run/kiwi-boot-id

[Service]
Type=oneshot
ExecCondition=/bin/sh -c 'systemctl is-active --quiet ssh.service || systemctl is-active --quiet ssh.socket'
ExecStart=/usr/local/sbin/kiwi-dracut prove

[Install]
WantedBy=multi-user.target
"""
POSTINST = '''#!/bin/sh
set -eu
exec /usr/local/sbin/kiwi-dracut "$1"
'''
CONF = '''add_dracutmodules+=" systemd network crypt lvm clevis kiwi "
'''
SETUP = r'''set -eu
umask 077
exec 9>/run/kiwi-dracut.lock
flock -w 900 9
d=/etc/kiwi-boot
install -d -m 0700 "$d" /var/lib/kiwi-server
put() {
    [ -d "$(dirname "$1")" ] || install -d -m 0755 "$(dirname "$1")"
    cat > "$1.new"
    chmod "$2" "$1.new"
    mv -f "$1.new" "$1"
}
'''
KEYS = r'''
k=$d/host
if [ ! -e "$k" ]; then ssh-keygen -q -t ed25519 -N '' -C kiwi-boot -f "$k" </dev/null; fi
chmod 0600 "$k"
ssh-keygen -y -f "$k" </dev/null > "$k.pub.new"
mv -f "$k.pub.new" "$k.pub"
cat > "$d/authorized_keys.new"
test -s "$d/authorized_keys.new"
chmod 0600 "$d/authorized_keys.new"
mv -f "$d/authorized_keys.new" "$d/authorized_keys"
'''
OFF = r'''
if [ -e "$d/authorized_keys" ]; then echo removed; fi
rm -f "$d/authorized_keys" "$d/kiwi-relay.service"
rm -f /etc/kiwi-server/boot-relay/targets /etc/kiwi-server/boot-relay/run
'''


def prepare(host, relay):
    from ... import bootrelay
    from ..coreos.boot import BOOT_UNLOCK, RING_TIMEOUT_FILES
    on = host.cfg["unlock"].get("ssh")
    files = {
        "/usr/local/sbin/kiwi-dracut": (Path(__file__).with_name("dracut.py").read_text(), "0755"),
        "/usr/lib/dracut/modules.d/95kiwi/module-setup.sh": (Path(__file__).with_name("module-setup.sh").read_text(), "0755"),
        "/etc/kiwi-boot/kiwi-id.service": (ID_SERVICE, "0644"),
        "/etc/systemd/system/kiwi-boot-proven.service": (PROVEN, "0644"),
        "/etc/kernel/postinst.d/zz-kiwi-dracut": (POSTINST, "0755"),
        "/etc/dracut.conf.d/90-kiwi.conf": (CONF, "0644"),
    }
    if on:
        files.update({
            "/etc/kiwi-boot/kiwi-sshd.service": (SSH_SERVICE, "0644"),
            "/etc/kiwi-boot/sshd_config": (SSHD, "0600"),
            "/etc/kiwi-boot/unlock": (BOOT_UNLOCK.replace("/dev/mapper/root", "/dev/mapper/kiwi-crypt"), "0755"),
        })
    body = SETUP + RING_TIMEOUT_FILES + "\n"
    for path, (text, mode) in files.items():
        body += "put %s %s <<'KIWI_FILE'\n%s\nKIWI_FILE\n" % (path, mode, text.rstrip("\n"))
    if on:
        part, say = bootrelay.coreos_part(host, relay)
        body += KEYS + part + "\n" + say + "\n"
    else:
        body += OFF
    body += "systemctl enable kiwi-boot-proven.service\n/usr/local/sbin/kiwi-dracut --locked all\n"
    if on:
        body += "cut -d' ' -f1,2 $k.pub\n"
    return body


def before_bind(host, tgt, said):
    from ... import unlock
    # The installer supplies the native packages. Never replace a running machine's initramfs manager.
    unlock._boot_run(host, tgt, "set -eu\nfor c in clevis dracut lsinitrd; do command -v $c >/dev/null; done\n"
                               "test -x /usr/lib/dracut/modules.d/95kiwi/module-setup.sh\n"
                               "/usr/local/sbin/kiwi-dracut all\n")


def install_ssh(host, tgt, script, keys, images):
    from ... import unlock
    raw = unlock._boot_run(host, tgt, script, keys)
    return raw, unlock.images_said(host, raw, images)[0]


def remove(host, tgt, images):
    return install_ssh(host, tgt, prepare(host, []), None, images)


def removal_note(out):
    return ". The recovery image may still accept the previous keys until the new image boots"
