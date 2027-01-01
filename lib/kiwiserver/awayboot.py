"""The part of a PC's boot system that brings the network for its Tang servers and unlocks a laptop's disk away from home (away.py;
docs/design/unlock.md, "Away from home"). Kiwi Agent puts it into every PC whose disk is bound to a Tang server and takes it out with that
binding. A PC that never leaves home needs it too: Fedora's boot system has no network of its own without a kernel argument, so its disk never
opened by itself (lab, Fedora 45, 30 Dec 2026).

Clevis tries one slot after the other, and away from home the one for home first: its LAN address leads nowhere there, which takes minutes. So a loop
beside Clevis's own asks for the second slot alone, each second, from the moment the disk's password is asked for. It answers the prompt as Clevis
does; a typed LUKS password is taken all the while and waits for nothing here.

- **At home it asks nothing:** while a Tang server for home answers from where the laptop is, that one decides.
- **A cable:** the address that Clevis asked for (Debian), or one that this asks for when the cable came later.
- **A phone's USB tethering** never takes the network of home away (backlog 411): Debian's DHCP client takes the first answer from any card, so a
  phone's cards have a network namespace of their own, with a loop of its own. It waits for what the cable's loop found out. A LAN adapter may have the
  same driver as a phone (cdc_ncm), so the loop there tries the slots for home too, when their Tang server answers there. On Fedora, NetworkManager
  gives a phone's card the way out only where no other card has one.
- **Fedora at home:** Clevis starts with the prompt. The helper also tries the home slot as soon as the LAN is ready.
- **At home nothing depends on the masters or the Internet:** the second slot is left alone while the LAN may still come (a card that has no link yet: 6 s, one
  with a cable in and no address: 15 s, on Debian 20 s; then a phone's turn comes). Clevis's own loop tries both slots in turn and can stand still at a master that
  does not answer: this one tries the home's slot meanwhile."""
import hashlib

DIR = "/etc/kiwi-away"
DRIVERS = ("rndis_host", "cdc_ether", "cdc_ncm")
MARK = "http://away@"               # how the address of a public part begins in a disk's binding (away.policy)

LOOP = r'''#!/bin/bash
# Kiwi Agent: in the boot system. While this disk's password is asked for: the network for its Tang servers, and the one away from home is asked too
# (kiwi-server's awayboot.py).
#   loop lan      Debian: by the cable       loop phone    Debian: by a phone's USB tethering, in a network namespace of its own
#   loop nm       Fedora: by either, through NetworkManager       loop stop     that network is taken down
# shellcheck disable=SC1091
how=${1:-nm}; W=/run/kiwi-away
cards() { local d; for d in /sys/class/net/*; do [ ! -e "$d/device" ] || echo "${d##*/}"; done; }
plugged() { [ "$(cat "/sys/class/net/$1/carrier" 2>/dev/null)" = 1 ]; }
lan_comes() {   # SECONDS since the start: may a LAN card still get its address? (one without a link: for 6 s, a link takes some)
    local c d
    for c in $(cards); do
        d=$(readlink "/sys/class/net/$c/device/driver"); case ${d##*/} in @DRIVERS@) continue ;; esac
        [ ! -e "/sys/class/net/$c/phy80211" ] && ! has_address dev "$c" || continue
        if plugged "$c" || [ "$1" -lt 6 ]; then return 0; fi
    done; return 1
}
mkdir -p "$W"
up() { local t; read -r t _ < /proc/uptime; echo "${t%%.*}"; }
say() { echo "kiwi-away $how, $(up) s: $*"; }
root_by_network() {
    grep -qsE ' /sysroot[^ ]* (nfs|cifs|smb3|ceph|glusterfs|fuse.glusterfs)' /proc/mounts || [ -n "$(ls /sys/class/iscsi_session 2>/dev/null)" ] ||
        grep -qsxE 'tcp|rdma|fc' /sys/class/nvme/*/transport || [ -n "$(ls /sys/block/nbd*/pid 2>/dev/null)" ]
}
if [ "$how" = stop ]; then
    [ -e "$W/nm" ] || exit 0
    rm -f "$W/nm"; ! root_by_network || exit 0
    timeout 5 nmcli connection delete kiwi-away-lan kiwi-away-phone >/dev/null 2>&1
    rm -f /run/NetworkManager/system-connections/kiwi-away-*.nmconnection
    # systemd ends this NetworkManager at the same time and mostly first, and it leaves its cards as they are. The system's own NetworkManager
    # took such a card for somebody else's: no DNS servers, and its person's own profile unused (lab, 2 Jan 2027). Its notes name the cards
    for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ "$(systemctl show -P ActiveState nm-initrd.service 2>/dev/null)" = deactivating ] || break; sleep .1; done
    for n in $(grep -lsxE 'connection-uuid=5d0b8f3e-0c7e-4f0e-9a52-4b1f0a46146[01]' /run/NetworkManager/devices/*); do
        for c in $(cards); do
            [ "$(cat "/sys/class/net/$c/ifindex" 2>/dev/null)" = "${n##*/}" ] && ip addr flush dev "$c" && rm -f "$n"     # (with its link: a new one takes seconds)
        done
    done; exit 0
fi
. clevis-luks-common-functions
set +e
askers() { ps -o pid,args 2>/dev/null | awk '/cryptsetup\/askpass|plymouth ask-for-password/ && !/awk/ {print $1}'; }
asked() {       # the disks whose password is asked for now
    local q
    if [ -d /run/systemd/ask-password ]; then sed -n 's/^Id=cryptsetup://p' /run/systemd/ask-password/ask.* 2>/dev/null
    else for q in $(askers); do tr '\0' '\n' < "/proc/$q/environ" 2>/dev/null | sed -n 's/^CRYPTTAB_SOURCE=//p'; done; fi | sort -u
}
answer() {      # DISK: the key on stdin, to whoever asks for that disk's
    local q id s pass; pass=$(cat)
    if [ -d /run/systemd/ask-password ]; then
        for q in /run/systemd/ask-password/ask.*; do
            id=$(sed -n 's/^Id=cryptsetup://p' "$q" 2>/dev/null); s=$(sed -n 's/^Socket=//p' "$q" 2>/dev/null)
            [ -n "$id" ] && [ "$id" = "$1" ] && [ -S "$s" ] && printf %s "$pass" | /usr/lib/systemd/systemd-reply-password 1 "$s" && return 0
        done
    elif [ -p /lib/cryptsetup/passfifo ] && asked | grep -qxF "$1"; then      # (nobody reads it any more: the key waits for no other question)
        printf %s "$pass" | timeout 2 sh -c 'cat > /lib/cryptsetup/passfifo' && return 0
    fi
    return 1
}
try() {         # DISK SLOT: once
    local key
    key=$(timeout 15 bash -c '. clevis-luks-common-functions; clevis_luks_unlock_device_by_slot "$1" "$2" skip-check' - "$1" "$2" 2>/dev/null)
    [ -n "$key" ] && printf %s "$key" | answer "$1" && say "$1 unlocked by slot $2"
}
declare -A again home homes aways busy
known() {       # DISK: its Clevis slots, read until they come: `aways` for away from home alone (away.policy), `homes` the others, with their addresses
    local list line url urls far
    [ -n "${aways[$1]+there}" ] && return 0
    list=$(clevis luks list -d "$1" 2>/dev/null) && [[ $list == *'"url":'* ]] || return 0
    homes[$1]=; aways[$1]=
    while IFS= read -r line; do
        [[ $line == *'"url":'* ]] || continue
        urls=$(grep -oE '"url":"[^"]*"' <<< "$line" | cut -d'"' -f4 | tr '\n' ' ') far=yes
        for url in $urls; do [[ $url == @MARK@* ]] || far=; done
        if [ -n "$far" ]; then aways[$1]+=" ${line%%:*}"; else homes[$1]+=" ${line%%:*}"; home[urls]+=" $urls"; fi
    done <<< "$list"
}
at_home() {     # does a Tang server for home answer from here? Asked again after 30 s, in the first minute after 5 s while none does
    local u p; local -a pids=()
    [ -n "${home[urls]:-}" ] || return 1        # (its slots could not be read yet: no answer to keep)
    [ "$(up)" -lt "${home[next]:-0}" ] && return "${home[no]}"
    home[no]=1
    for u in ${home[urls]}; do curl -sg -o /dev/null --connect-timeout 2 --max-time 3 "$u/adv" 2>/dev/null & pids+=($!); done
    for p in "${pids[@]}"; do wait "$p" && home[no]=0; done
    home[next]=$(($(up) + (home[no] && $(up) - first < 60 ? 5 : 30))); return "${home[no]}"
}
address() {     # CARD: one by DHCP, with its way out and DNS (@DIR@/dhcp)
    local c=udhcpc; [ ! -x @DIR@/busybox ] || c="@DIR@/busybox udhcpc"
    $c -i "$1" -n -q -t 3 -T 1 -s @DIR@/dhcp >/dev/null 2>&1 && say "$1 has an address"
}
has_address() {
    [ -n "$(ip -4 -o addr show "$@" scope global 2>/dev/null)" ] || [ -n "$(ip -6 -o addr show "$@" scope global 2>/dev/null)" ]
}
way_out() { [ -n "$(ip -4 route show default)" ] || [ -n "$(ip -6 route show default 2>/dev/null)" ]; }
network() {     # what is missing for a way out is asked for first
    local c i now state; now=$(up)
    case $how in
    nm) if [ ! -e "$W/nm" ]; then
            mkdir -p /run/NetworkManager/initrd /run/NetworkManager/system-connections; : > "$W/nm"
            for c in lan phone; do ( umask 077; cat "@DIR@/$c.nmconnection" > "/run/NetworkManager/system-connections/kiwi-away-$c.nmconnection" ); done
            : > /run/NetworkManager/initrd/neednet
            if nmcli general status >/dev/null 2>&1; then nmcli connection reload; else systemctl start --no-block nm-initrd.service; fi
        fi
        if [ $((now - first)) -lt 15 ] && lan_comes $((now - first)); then return 1; fi ;;
    phone) for c in $(cards); do        # (by its number: a card that was pulled and put in again is another one)
            i=$(cat "/sys/class/net/$c/ifindex" 2>/dev/null); [ -n "$i" ] && [ "$now" -ge "${again[$i]:-0}" ] || continue
            ip link set "$c" up; again[$i]=$((now + 5)); address "$c" && again[$i]=$((now + 600))
        done ;;
    lan) # Clevis asks for an address where a cable is in when it starts, and tells its DNS servers here. A cable that comes later is ours
        state=none
        for c in $(cards); do ip link set "$c" up 2>/dev/null; plugged "$c" && state=cable; done
        [ "$state" = cable ] || [ $((now - first)) -ge 6 ] || ! lan_comes $((now - first)) || state=cable
        if way_out || has_address; then
            grep -qs '^nameserver' /etc/resolv.conf || sed -n "s/^IPV4DNS[01]='*\([0-9.]*\)'*$/nameserver \1/p" /run/net-*.conf 2>/dev/null | grep -v ' 0\.0\.0\.0$' >> /etc/resolv.conf
            if at_home; then state=home; else state=away; fi
        elif [ "$state" = cable ] && [ $((now - first)) -ge 20 ]; then
            state=away
            pidof ipconfig >/dev/null || for c in $(cards); do
                plugged "$c" && [ "$now" -ge "${again[$c]:-0}" ] || continue
                again[$c]=$((now + 10)); address "$c" && echo "$c" >> "$W/lan"
            done
        fi
        echo "$state" > "$W/state.new" && mv -f "$W/state.new" "$W/state" ;;      # (for the phone's loop: it asks only when this one is not at home)
    esac
    # A directly connected Tang server needs no gateway. Only the public slot needs a way out.
    if ! way_out; then has_address && at_home; return; fi
    at_home; return 0       # (here, and not first in which: what it finds out would be gone with that one's shell)
}
which() {       # DISK: the slots to try from here
    # (phone: a LAN adapter with that driver. Debian by the cable: Clevis's own loop has the first 15 s, and may stand still at a master after that)
    if at_home; then if [ "$how" != lan ] || [ $(($(up) - first)) -ge 15 ]; then echo "${homes[$1]}"; fi
    elif [ "$how" != phone ]; then echo "${aways[$1]}"
    else case $(cat "$W/state" 2>/dev/null) in none|away) echo "${aways[$1]}" ;; esac; fi
}
if [ "$how" = phone ]; then     # (this namespace's own cards, and DNS servers of its own)
    mount -t sysfs sysfs /sys; : > "$W/phone.resolv"; [ -e /etc/resolv.conf ] || : > /etc/resolv.conf; mount --bind "$W/phone.resolv" /etc/resolv.conf
fi
first='' pause=1
while sleep "$pause"; do
    disks=$(asked); [ -n "$disks" ] || continue
    first=${first:-$(up)}; [ $(($(up) - first)) -lt 300 ] || pause=5
    for d in $disks; do known "$d"; done
    network || continue
    for d in $disks; do
        for s in $(which "$d"); do      # (each by itself: the one that leads nowhere holds up no other)
            if [ -n "${busy[$d $s]:-}" ] && kill -0 "${busy[$d $s]}" 2>/dev/null; then continue; fi
            try "$d" "$s" & busy[$d $s]=$!
        done
    done
done
'''.replace("@MARK@", MARK).replace("@DIR@", DIR).replace("@DRIVERS@", "|".join(DRIVERS))

DHCP = r'''#!/bin/sh
# udhcpc's script (loop): the address of a card, its way out and its DNS servers
# shellcheck disable=SC2154
case ${1:-} in bound|renew) ;; *) exit 0 ;; esac
ip -4 addr flush dev "$interface"; ip addr add "$ip/${mask:-24}" dev "$interface"
[ -z "${router:-}" ] || ip route replace default via "${router%% *}" dev "$interface" metric "$((100 + $(cat "/sys/class/net/$interface/ifindex")))"
[ -z "${dns:-}" ] || for d in $dns; do echo "nameserver $d"; done > /etc/resolv.conf
'''

CARD = r'''#!/bin/sh
# In the boot system (Debian): a phone's USB network cards into the namespace of its loop. [CARD], from udev
p=$(cat /run/kiwi-away/phone.pid 2>/dev/null) && [ -d "/proc/$p" ] || exit 0
[ $# -gt 0 ] || { cd /sys/class/net && set -- *; }
for c in "$@"; do
    case $(basename "$(readlink "/sys/class/net/$c/device/driver")") in @DRIVERS@) ip link set "$c" netns "$p" ;; esac
done
'''.replace("@DRIVERS@", "|".join(DRIVERS))

RULES = '''# in the boot system only (Kiwi Agent): a phone's USB tethering stays apart from the computer's own network
ACTION=="add", SUBSYSTEM=="net", DRIVERS=="%s", RUN+="%s/card $name"
''' % ("|".join(DRIVERS), DIR)

HOOK = r'''#!/bin/sh
# initramfs-tools (Kiwi Agent): what unlocks this disk away from home, beside clevis-initramfs
case ${1:-} in prereqs) echo clevis; exit 0 ;; esac
. /usr/share/initramfs-tools/hook-functions
manual_add_modules xhci-pci ehci-pci @DRIVERS@      # MODULES=dep leaves them out, the USB controller too
for f in bash timeout unshare curl; do copy_exec "/usr/bin/$f"; done
for f in loop dhcp card; do copy_file script "@DIR@/$f"; done
# Ubuntu 24.04's busybox for boot systems has no udhcpc, its other one has (looked at in its image, 1 Jan 2027): the loop takes that one
b=/usr/lib/initramfs-tools/bin/busybox
if [ -x $b ] && ! $b --list | grep -qx udhcpc && /usr/bin/busybox --list 2>/dev/null | grep -qx udhcpc; then copy_exec /usr/bin/busybox @DIR@/busybox; fi
mkdir -p "$DESTDIR/usr/lib/udev/rules.d"; cp -p "@DIR@/91-kiwi-away.rules" "$DESTDIR/usr/lib/udev/rules.d/"
'''.replace("@DRIVERS@", " ".join(DRIVERS)).replace("@DIR@", DIR)

PREMOUNT = r'''#!/bin/sh
# initramfs-tools (Kiwi Agent): both loops start, the phone's in a network namespace of its own. Nothing here is waited for
case ${1:-} in prereqs) echo udev; exit 0 ;; esac
mkdir -p /run/kiwi-away
@DIR@/loop lan </dev/null >/run/kiwi-away/lan.log 2>&1 &
echo $! > /run/kiwi-away/lan.pid
unshare -n -m --propagation private @DIR@/loop phone </dev/null >/run/kiwi-away/phone.log 2>&1 &
p=$!
(   i=0
    while [ "$(readlink /proc/$p/ns/net)" = "$(readlink /proc/1/ns/net)" ] && [ $i -lt 50 ]; do sleep .1; i=$((i + 1)); done
    [ $i -lt 50 ] || exit 0
    echo $p > /run/kiwi-away/phone.pid
    @DIR@/card          # the cards that are there already; later ones come from udev
) </dev/null >/dev/null 2>&1 &
exit 0
'''.replace("@DIR@", DIR)

BOTTOM = r'''#!/bin/sh
# initramfs-tools (Kiwi Agent): the disk is open: the loops end, and with the last process of the phone's namespace that too. Its cards are the
# system's again then
case ${1:-} in prereqs) echo; exit 0 ;; esac
p=$(cat /run/kiwi-away/phone.pid 2>/dev/null) && n=$(readlink "/proc/$p/ns/net") && [ "$n" != "$(readlink /proc/1/ns/net)" ] &&
    for q in /proc/[0-9]*; do [ "$(readlink "$q/ns/net")" != "$n" ] || kill -9 "${q#/proc/}"; done
kill "$(cat /run/kiwi-away/lan.pid)" 2>/dev/null
for c in $(cat /run/kiwi-away/lan 2>/dev/null); do ip addr flush dev "$c"; ip link set "$c" down; done
exit 0
'''

SERVICE = '''[Unit]
Description=The network for this disk's Tang servers (Kiwi Agent)
DefaultDependencies=no
ConditionPathExists=/etc/initrd-release
After=systemd-journald.socket systemd-udevd.service
Before=initrd-switch-root.target
Conflicts=initrd-switch-root.target shutdown.target

[Service]
ExecStart=%s/loop nm
ExecStopPost=-%s/loop stop
''' % (DIR, DIR)

WAITS = "/etc/systemd/system/clevis-luks-askpass.service.d/kiwi-away.conf"

LAN = '''[connection]
id=kiwi-away-lan
uuid=5d0b8f3e-0c7e-4f0e-9a52-4b1f0a461460
type=ethernet
autoconnect-priority=-100
multi-connect=3

[ipv4]
method=auto
may-fail=true

[ipv6]
method=auto
may-fail=true
'''

PHONE = '''[connection]
id=kiwi-away-phone
uuid=5d0b8f3e-0c7e-4f0e-9a52-4b1f0a461461
type=ethernet
autoconnect-priority=100
multi-connect=3

[match]
driver=%s;

[ipv4]
method=auto
route-metric=5000
may-fail=true

[ipv6]
method=auto
route-metric=5000
may-fail=true
''' % ";".join(DRIVERS)

WANTS = "/etc/systemd/system/sysinit.target.wants/kiwi-away.service"
UNIT = "/etc/systemd/system/kiwi-away.service"
DRACUT = '''# Kiwi Agent: what unlocks this disk away from home (%s)
add_dracutmodules+=" network-manager clevis clevis-pin-tang clevis-pin-sss "
add_drivers+=" usbnet %s "
install_items+=" %s/loop %s/lan.nmconnection %s/phone.nmconnection %s %s "
install_items+=" bash awk cat curl cut grep ip mv nmcli ps readlink rm sed sleep sort timeout tr "
''' % (DIR, " ".join(DRIVERS), DIR, DIR, DIR, UNIT, WANTS)

TOOLS = "/etc/initramfs-tools"
DEBIAN = ((DIR + "/loop", 755, LOOP), (DIR + "/dhcp", 755, DHCP), (DIR + "/card", 755, CARD), (DIR + "/91-kiwi-away.rules", 644, RULES),
          (TOOLS + "/hooks/kiwi-away", 755, HOOK), (TOOLS + "/scripts/init-premount/kiwi-away", 755, PREMOUNT), (TOOLS + "/scripts/local-bottom/kiwi-away", 755, BOTTOM))
FEDORA = ((DIR + "/loop", 755, LOOP), (DIR + "/lan.nmconnection", 600, LAN), (DIR + "/phone.nmconnection", 600, PHONE), (UNIT, 644, SERVICE),
          ("/etc/dracut.conf.d/kiwi-away.conf", 644, DRACUT))
SUM = hashlib.sha256(repr((DEBIAN, FEDORA)).encode()).hexdigest()[:16]
_END = "KIWI-AWAY-END"


def _write(files):
    return "".join("    away_file %d %s <<'%s' || return 1\n%s%s\n" % (mode, path, _END, text, _END) for path, mode, text in files)


# In Kiwi Agent (clientagent.SCRIPT): `away_boot on` where the disk has its second slot, `off` where it has none
SH = r'''
AWAY_BOOT=@SUM@
away_file() {   # MODE PATH: from stdin
    mkdir -p "${2%/*}" && cat > "$2.kiwi-new" && chmod "$1" "$2.kiwi-new" && mv -f "$2.kiwi-new" "$2"
}
away_debian() {
@DEBIAN@}
away_fedora() {
    rm -f @WAITS@ || return 1
@FEDORA@    mkdir -p @WANTSDIR@ && ln -sfn ../kiwi-away.service @WANTS@
}
away_files_gone() {
    rm -f @FILES@ || return 1
    rmdir @DIR@ @WAITSDIR@ 2>/dev/null; return 0
}
away_boot() {   # on|off: the part of the boot system that brings the network for its Tang servers and asks away from home (awayboot.py), from the next start on
    local make dev
    if [ "$1" = off ] && [ ! -e "$st/boot.sum" ] && [ ! -e "$st/boot.failed" ]; then rm -f "$st/boot.none"; return 0; fi
    [ "$1" = off ] || : > "$st/boot.tried"
    # (an OS image, as Bluefin's, keeps the boot system it came with, and its disk gets no slot for away from home: away())
    if command -v rpm-ostree >/dev/null 2>&1; then [ "$1" != off ]; return
    elif [ -e /usr/share/initramfs-tools/hook-functions ] && command -v update-initramfs >/dev/null 2>&1; then make="update-initramfs -u -k all"
    elif [ -d /usr/lib/dracut/modules.d ] && command -v dracut >/dev/null 2>&1 && command -v nmcli >/dev/null 2>&1; then make="dracut -f --regenerate-all"
    else        # (no part for a boot system of another kind: its disk gets no slot for away from home either, and it is said as for an OS image)
        [ "$1" != off ] || return 1
        : > "$st/boot.none"; dev=$(luks)
        [ -z "$dev" ] || away_gone "$dev" || say "The disk still has its binding for away from home."
        return 0
    fi
    if [ "$1" = off ]; then
        away_files_gone && $make >/dev/null 2>"$err" || { say "The boot update failed ($(tail -n 1 "$err" | cut -c1-90))."; return 1; }
        rm -f "$st/boot.sum" "$st/boot.tried" "$st/boot.failed" "$st/boot.none"; return
    fi
    if { if [ "${make%% *}" = dracut ]; then away_fedora; else away_debian; fi; } && $make >/dev/null 2>"$err"; then
        echo "$AWAY_BOOT" > "$st/boot.sum"; rm -f "$st/boot.tried" "$st/boot.failed" "$st/boot.none"; say "its boot system brings the network for its Tang servers from its next start"
    else        # (never a boot system with half of it)
        say "its boot system could not be made with the network for its Tang servers: $(tail -n 1 "$err" | cut -c1-120)"
        : > "$st/boot.failed"
        away_files_gone && $make >/dev/null 2>&1
        rm -f "$st/boot.sum"
        dev=$(luks)
        [ -z "$dev" ] || away_gone "$dev" || say "The disk still has its binding for away from home."
        return 1
    fi
}
'''.replace("@DEBIAN@", _write(DEBIAN)).replace("@FEDORA@", _write(FEDORA)).replace("@SUM@", SUM).replace("@WANTSDIR@", WANTS.rsplit("/", 1)[0]).replace("@WAITSDIR@", WAITS.rsplit("/", 1)[0]) \
    .replace("@WAITS@", WAITS).replace("@WANTS@", WANTS).replace("@FILES@", " ".join(sorted({p for p, _m, _t in DEBIAN + FEDORA} | {WANTS, WAITS}))).replace("@DIR@", DIR)
