"""The Debian files and first-boot script, also used by Armbian."""
import shlex

from ... import config
from . import install as debian

# the files of a fresh install that matter on a running system
_FILES = ("kiwi-reboot-if-required.service", "kiwi-reboot-if-required.timer", "window-restart.sh", "sshd-kiwi.conf",
          "sudoers-kiwi", "authorized_keys", "motd", "20auto-upgrades", "52kiwi-updates")

_SCRIPT = r"""
set -e
D=$(dirname "$0")
U=%(user)s
[ -f /etc/debian_version ] || { echo "not a Debian system: adopt takes Debian and its derivatives" >&2; exit 3; }
export DEBIAN_FRONTEND=noninteractive
hostnamectl set-hostname %(short)s 2>/dev/null || echo %(short)s > /etc/hostname
if grep -q '^127\.0\.1\.1' /etc/hosts; then
    sed -i 's/^127\.0\.1\.1.*/127.0.1.1\t%(fqdn)s %(short)s/' /etc/hosts
else
    printf '127.0.1.1\t%%s %%s\n' %(fqdn)s %(short)s >> /etc/hosts
fi
id -u "$U" >/dev/null 2>&1 || useradd -m -s /bin/bash "$U"
usermod -aG sudo "$U"
for g in %(groups)s; do getent group "$g" >/dev/null && usermod -aG "$g" "$U"; done
%(password)s
H=$(getent passwd "$U" | cut -d: -f6)
install -d -m 0700 -o "$U" -g "$U" "$H/.ssh"
install -m 0600 -o "$U" -g "$U" "$D/authorized_keys" "$H/.ssh/authorized_keys"
command -v sudo >/dev/null || apt-get -y -q install sudo
install -m 0440 "$D/sudoers-kiwi" /etc/sudoers.d/kiwi-admin
# our file only: a board's own file with loose permissions fails the whole check (Armbian's
# armbian-newt-colors, 0644, 23 Nov 2026), and sudo itself reads ours anyway
visudo -cqf /etc/sudoers.d/kiwi-admin
install -d /etc/ssh/sshd_config.d
grep -qi '^Include /etc/ssh/sshd_config.d/' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
install -m 0644 "$D/sshd-kiwi.conf" /etc/ssh/sshd_config.d/50-kiwi.conf
[ -s "$D/motd" ] && install -m 0644 "$D/motd" /etc/motd
install -m 0644 "$D/kiwi-reboot-if-required.service" "$D/kiwi-reboot-if-required.timer" /etc/systemd/system/
install -d -m 0700 %(role_dir)s
install -m 0755 "$D/window-restart.sh" %(role_dir)s/window-restart.sh
%(updates)s
%(lock_root)s
%(network)s
systemctl daemon-reload
sshd -t
systemctl reload ssh 2>/dev/null || systemctl reload sshd
echo "adopted: $U has the fleet's keys"
"""

_UPDATES_ON = """apt-get -y -q update
apt-get -y -q install unattended-upgrades
install -m 0644 "$D/20auto-upgrades" "$D/52kiwi-updates" /etc/apt/apt.conf.d/
systemctl enable kiwi-reboot-if-required.timer"""


# The board's fixed address (network.address), for the network service the board runs. A file of
# systemd-networkd's that sorts before netplan's own (10-netplan-*), or the connection NetworkManager
# has for the card. On an image's first start it takes effect at once; on a running board that is
# being adopted over SSH with the next restart, so the session and the apply after it stay.
_NETWORK = r"""
dev=%(iface)s
[ -n "$dev" ] || dev=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
if [ -n "$dev" ] && systemctl is-active -q systemd-networkd; then
    install -d /etc/systemd/network
    printf '%%s\n' '# kiwi-server: the fixed address of this machine, as the fleet file says (network.address)' \
        '[Match]' "Name=$dev" '' '[Network]' 'Address=%(address)s' 'Gateway=%(gateway)s' %(dns)s 'DHCP=no' \
        > /etc/systemd/network/05-kiwi-static.network
    chmod 0644 /etc/systemd/network/05-kiwi-static.network
    %(now)s
    echo "its fixed address %(address)s is set (systemd-networkd, $dev)%(later)s"
elif [ -n "$dev" ] && systemctl is-active -q NetworkManager && con=$(nmcli -g GENERAL.CONNECTION device show "$dev" 2>/dev/null) && [ -n "$con" ]; then
    nmcli connection modify "$con" ipv4.method manual ipv4.addresses %(address)s ipv4.gateway %(gateway)s ipv4.dns %(dns_nm)s
    %(now_nm)s
    echo "its fixed address %(address)s is set (NetworkManager, $con)%(later)s"
else
    echo "its fixed address %(address)s is NOT set: neither systemd-networkd nor NetworkManager runs its card. Set it by hand" >&2
fi
"""


def network_script(host, now=False):
    """The lines that give a board its fixed address, or "" for one on DHCP."""
    net = host.cfg.get("network") or {}
    if net.get("dhcp", True) or not net.get("address") or not net.get("gateway"):
        return ""
    dns = config.dns_servers(net)
    return _NETWORK % {
        # the card the fleet file names (network.interface: a board with two ports), else the one of
        # the default route
        "iface": shlex.quote(str(net.get("interface") or "")),
        "address": shlex.quote(str(net["address"])), "gateway": shlex.quote(str(net["gateway"])),
        "dns": " ".join(shlex.quote("DNS=" + d) for d in dns), "dns_nm": shlex.quote(" ".join(dns)),
        "now": "networkctl reload 2>/dev/null || systemctl restart systemd-networkd" if now else ":",
        "now_nm": 'nmcli connection up "$con" >/dev/null 2>&1 || true' if now else ":",
        "later": "" if now else ": it takes it with its next reboot"}


def script(host, lock_root=False):
    a = host.admin
    pw = host.password_hash()
    return _SCRIPT % {
        "user": shlex.quote(a["user"]),
        "short": shlex.quote(host.hostname.split(".", 1)[0]),
        "fqdn": shlex.quote(host.hostname),
        "groups": " ".join(shlex.quote(str(g)) for g in (a.get("groups") or []) if str(g) not in ("sudo", "docker")),
        "password": ("usermod -p %s \"$U\"" % shlex.quote(pw)) if pw else "",
        "role_dir": debian.ROLE_DIR,
        "updates": _UPDATES_ON if host.updates()["enabled"] else "",
        # an image's root has the maker's well-known password (Armbian: 1234); a running board's is the owner's
        "lock_root": ("passwd -l root >/dev/null\n"
                      "grep -ls -- '--autologin root' /etc/systemd/system/*getty@.service.d/*.conf | xargs -r rm -f")
                     if lock_root else "",
        # lock_root is an image's first start: its address at once; a running board with its next restart
        "network": network_script(host, now=lock_root),
    }


def bundle_files(host, lock_root=False):
    """The script and its files: name -> (text, mode)."""
    files = debian.iso_files(host, "")
    out = {"adopt.sh": (script(host, lock_root), 0o700)}
    out.update((f, files[f]) for f in _FILES)
    return out
