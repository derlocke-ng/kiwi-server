"""One Ethernet identity before and after the board opens its disk."""

RULE = "/etc/udev/rules.d/70-kiwi-mac.rules"
PROGRAM = "/etc/kiwi-server/wired-mac"
HOOK = "/etc/initramfs-tools/hooks/kiwi-mac"

# PROGRAM runs before 80-net-setup-link.rules can replace a random address.
RULE_TEXT = '''# Some boards have no permanent Ethernet address. Give each such port the
# same MAC in the initramfs and the running system so DHCP gives it one lease.
ACTION=="add", SUBSYSTEM=="net", ATTR{addr_assign_type}=="1", PROGRAM=="/etc/kiwi-server/wired-mac %k", ENV{KIWI_WIRED_MAC}="1"
'''

SCRIPT = r'''#!/bin/sh
# A random MAC would give Boot SSH and the running board different DHCP leases.
# Use the hardware path and port because udev may rename the same card.
case "$1" in eth*|en*) ;; *) exit 1 ;; esac
d=/sys$DEVPATH
[ -d "$d/device" ] && [ ! -d "$d/wireless" ] && [ ! -e "$d/phy80211" ] || exit 1
read -r type < "$d/type" && [ "$type" = 1 ] || exit 1
read -r kind < "$d/addr_assign_type" && [ "$kind" = 1 ] || exit 1
port=0
if [ -r "$d/dev_port" ]; then read -r port < "$d/dev_port" || exit 1; fi
sum=$(printf '%s\n' '@BOARD@' "${DEVPATH%/net/*}" "$port" | sha256sum) || exit 1
mac=02
for n in 1 2 3 4 5; do
    mac=$mac:${sum%"${sum#??}"}
    sum=${sum#??}
done
ip link set dev "$1" address "$mac"
'''

COPY = '''#!/bin/sh
[ "$1" = prereqs ] && exit 0
. /usr/share/initramfs-tools/hook-functions
copy_file config /etc/udev/rules.d/70-kiwi-mac.rules
copy_file script /etc/kiwi-server/wired-mac
copy_exec "$(command -v sha256sum)"
copy_exec "$(command -v ip)"
'''


def files(host):
    board = host.fleet.derive_secret("armbian", host.name, "wired-mac")
    return {RULE: (RULE_TEXT, 0o644), PROGRAM: (SCRIPT.replace("@BOARD@", board), 0o755), HOOK: (COPY, 0o755)}
