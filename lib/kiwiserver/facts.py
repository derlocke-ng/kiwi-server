"""What a running machine says about itself, as data.

One read-only shell script, plain sh, so it runs on Debian and on CoreOS alike.
It prints key=value lines and nothing that is a secret: the WireGuard peers come
from latest-handshakes and allowed-ips, public keys only, never `wg show dump`, which
carries the private one. `kiwi-server status --porcelain` parses this and says
what is wrong; the app shows that and decides nothing of its own.
"""
import ipaddress
import json
import re
import time
from . import applyask, atrest, bootopen, card, config, datadisk, diskhealth, firmware, luks, osimage, selfunlock, util, volumeleft

MARK = "--- kiwi-facts ---"
MARK_LINE = "^" + MARK + r"(?:\r?\n|\Z)"

# what `kiwi-server status` has always printed for a person
HUMAN = ("v=$(head -n1 /etc/kiwi-server/stack.env 2>/dev/null | sed -n 's/^# written by kiwi-server \\([^ ]*\\) .*/\\1/p'); "
         "echo \"applied: $(cat /var/lib/kiwi-server/role.done 2>/dev/null || echo never)${v:+ with kiwi-server $v}\"; "
         "if [ -f /var/lib/kiwi-server/role.failed ]; then echo 'ROLE FAILED:'; "
         "sed 's/^/  /' /var/lib/kiwi-server/role.failed; fi; "
         "echo \"uptime: $(uptime -p 2>/dev/null || uptime)\"; "
         # (20 s: until 0.9.81 it waited a minute for a service that is stopped, the rest of the answer came too late, and the page
         # said "no role has been applied here yet", 19 Dec 2026)
         "if [ -x /usr/local/bin/kiwi-stack ]; then timeout 20 /usr/local/bin/kiwi-stack status 2>&1 || true; else echo 'no stack'; fi")

# its disk: the one that holds /var/lib (not just the first LUKS device of the machine: a plain system disk beside
# an encrypted data disk is plain), in LUKS with how many Clevis bindings (ram, none; Self-unlock's own is not one: it goes
# with the next start); its swap (ok, plain WHERE)
DISK = atrest.HOLDS + selfunlock.BINDINGS + r"""case $kiwi_disk in
    ram|none) kv luks "$kiwi_disk" ;;
    *) kiwi_bound=$(bindings "$kiwi_disk")
       kv luks "$(printf '%s' "$kiwi_bound" | grep -c .)"
       kv luks_tang "$(printf '%s\n' "$kiwi_bound" | grep -o '"url":"[^"]*"' | cut -d'"' -f4 | sort -u | tr '\n' ' ')" ;;
esac
kv swap "$kiwi_swap"
kiwi_area=$(
""" + luks.SYSTEM_METADATA + r""")
case $kiwi_area in ''|*[!0-9]*) ;; *) kv luks_metadata_size "$kiwi_area" ;; esac
"""

# a machine's whole disks with what is on each (disks_of reads it). UUID and PTUUID: what datadisk.mark_of marks.
# No ID-LINK: that column came with util-linux 2.39, and with an older lsblk (Debian 12) the whole answer was an
# error and the machine showed no disk at all. The by-id names are read from /dev/disk/by-id (DRIVES_BYID).
DRIVES_LSBLK = "lsblk -J -b -o " + card.COLUMNS
DRIVES_BYID = 'for p in /dev/disk/by-id/*; do [ -e "$p" ] && %s "${p##*/} $(readlink -f "$p")"; done 2>/dev/null'

# The machine's wired cards beside $1 (its default route's), one line each: `other NAME LINK LAN WOL SUPPORTED MAC ADDRESS`. LINK:
# 1 with a cable in it. LAN: 1 on the same subnet as $1 (or in $1's bridge), 0 on another, - without an address: not known from
# here. Hardware only (`device`), so no bridge, container, VLAN or VPN; no wireless card, no virtual function of a card.
OTHER_CARDS = r"""other_cards() {
    subnet() { ip -4 route show dev "$1" proto kernel scope link 2>/dev/null | awk '{print $1; exit}'; }
    home=$(subnet "$1")
    for d in /sys/class/net/*; do
        c=${d##*/}
        [ "$c" != "$1" ] && [ -e "$d/device" ] && [ ! -e "$d/device/physfn" ] && [ ! -d "$d/wireless" ] && [ ! -e "$d/phy80211" ] || continue
        [ "$(cat "$d/type" 2>/dev/null)" = 1 ] || continue
        up=$(readlink "$d/master" 2>/dev/null); up=${up##*/}; at=$(subnet "${up:-$c}")
        if [ "$up" = "$1" ] || { [ -n "$at" ] && [ "$at" = "$home" ]; }; then on=1; elif [ -n "$at" ]; then on=0; else on=-; fi
        wo=$(ethtool "$c" 2>/dev/null | awk '/^[[:space:]]*Supports Wake-on:/ {s = $3} /^[[:space:]]*Wake-on:/ {w = $2} END {print (w == "" ? "-" : w), (s == "" ? "-" : s)}')
        link=$(cat "$d/carrier" 2>/dev/null) || link=0
        echo "other $c ${link:-0} $on $wo $(cat "$d/address" 2>/dev/null) $(ip -o -4 addr show dev "${up:-$c}" scope global 2>/dev/null | awk '{print $4; exit}')"
    done
}"""
# wg0 only. Its two public lists must agree: a peer may have come or gone between the two reads. The count on
# its own still says how many tunnels are up when the addresses could not be read.
VPN_PEERS = r"""
server=${STACK_PREFIX:-km}-vpn-server
if shook=$("$rt" exec "$server" wg show wg0 latest-handshakes 2>/dev/null); then
    printf '%s\n' "$shook" | awk -v now="$(date +%s)" 'NF==2{t++; if ($2>0 && now-$2<=180) r++} END{print "peers=" t+0, r+0}'
    if ips=$("$rt" exec "$server" wg show wg0 allowed-ips 2>/dev/null); then
        printf '%s\n' "$shook" | sed '/^$/d; s/^/vpn_handshake=/'
        printf '%s\n' "$ips" | sed '/^$/d; s/^/vpn_ips=/'
    else echo vpn_failed=addresses
    fi
else echo vpn_failed=handshakes
fi
"""
# The first certificate is the CA that signs now, even while the old one is still trusted (ks_trust_ca).
CA_EXPIRY = r"""
for c in /etc/pki/ca-trust/source/anchors/kiwiCA.pem /usr/local/share/ca-certificates/kiwiCA.crt; do
    [ -s "$c" ] || continue
    end=$(openssl x509 -enddate -noout -in "$c" 2>/dev/null) || continue
    kv ca_expires "$(date -d "${end#notAfter=}" +%s 2>/dev/null)"
    break
done
"""
PROBE = r"""
kv() { printf '%s=%s\n' "$1" "$2"; }
kv now "$(date +%s)"
# its SSH host key (public): the control node signs it into its pieces (sshca.host_cert, docs/design/engine.md)
[ -r /etc/ssh/ssh_host_ed25519_key.pub ] && kv sshhostkey "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"
kv applied "$(cat /var/lib/kiwi-server/role.done 2>/dev/null)"
if [ -f /var/lib/kiwi-server/role.failed ]; then
    kv role_failed "$(head -n 3 /var/lib/kiwi-server/role.failed | tr '\n' ' ' | cut -c1-300)"
fi
# Folders kept after a runtime change and what the last apply asked a person.
""" + volumeleft.PROBE + applyask.SAYS + r"""apply_asks
(. /etc/os-release 2>/dev/null; kv os "${PRETTY_NAME:-}")
# the box, summed as the network's clients sum theirs (docs/design/clients.md): a person's system
# booted on this hardware (a pentest SSD) is shown on it. Only with the agent's salt: x86 boards
# the card it reaches the world by, as its LAN sees it: a client's kill switch trusts a gateway of
# the network by its address and this (kiwi-killswitch, docs/design/clients.md)
dev=$(ip -o route get 1.1.1.1 2>/dev/null | grep -o 'dev [^ ]*' | cut -d' ' -f2)
[ -n "$dev" ] && [ -r "/sys/class/net/$dev/address" ] && kv mac "$(cat "/sys/class/net/$dev/address")"
# where it stands (docs/design/ui.md, "Sites"): its router's card, and its own, each summed with the
# network's salt, so a sum says nothing outside the network. Machines that see the same router stand
# at the same place; a machine whose router is a gateway node stands where that node stands. The
# main table: a VPN that takes all traffic routes it by rules, the site's router stays there.
gw=$(ip -4 route show default table main 2>/dev/null | awk '$1 == "default" && $2 == "via" {print $3; exit}')
# its address on that LAN, when it is a private one: where the site's cache is found (cli.lan_seen)
ld=$(ip -4 route show default table main 2>/dev/null | awk '$1 == "default" {for (i = 2; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
la=$([ -n "$ld" ] && ip -4 -o address show dev "$ld" scope global 2>/dev/null | awk '{sub("/.*", "", $4); print $4; exit}')
case $la in 10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) kv lan "$la" ;; esac
# that card's Wake-on-LAN, as ethtool says it: what it wakes on now and what it can (Power on, wake.able); Wi-Fi: wifi
if [ -n "$ld" ] && [ -d "/sys/class/net/$ld/wireless" ]; then
    kv wol wifi
elif [ -n "$ld" ] && command -v ethtool >/dev/null 2>&1; then
    wo=$(ethtool "$ld" 2>/dev/null | awk '/^[[:space:]]*Supports Wake-on:/ {s = $3} /^[[:space:]]*Wake-on:/ {w = $2} END {if (w != "") print w, s}')
    [ -n "$wo" ] && kv wol "$wo"
fi
# its other wired cards, where that one cannot wake it (wake.pick): name link lan wol supported, no MAC in a report
""" + OTHER_CARDS + r"""
[ -n "$ld" ] && kv wolcards "$ld$(other_cards "$ld" | awk '{printf ";%s %s %s %s %s", $2, $3, $4, $5, $6}')"
gm=$([ -n "$gw" ] && ip neigh show "$gw" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "lladdr") {print tolower($(i + 1)); exit}}')
if [ -r /etc/kiwi-server/agent/salt ]; then
    [ -n "$gm" ] && kv place "$(printf '%s\n%s' "$(cat /etc/kiwi-server/agent/salt)" "$gm" | sha256sum | cut -c1-16)"
    [ -n "$dev" ] && [ -r "/sys/class/net/$dev/address" ] && \
        kv here "$(printf '%s\n%s' "$(cat /etc/kiwi-server/agent/salt)" "$(tr 'A-F' 'a-f' < "/sys/class/net/$dev/address")" | sha256sum | cut -c1-16)"
else
    # no agent (a network without a control node): asked over SSH by kiwi-server, which sums it with the
    # network's salt itself and keeps only the sum (place_from_raw)
    [ -n "$gm" ] && kv gwmac "$gm"
fi
# a site's gateway that hears an IPv6 router beside itself (docs/design/ipv6.md, "Until it is built"): a default route learnt
# from a router advertisement. The gateway carries IPv4 only: what has no VPN there sends its IPv6 by that router
if systemctl is-active -q kn-gateway.service 2>/dev/null && [ -n "$(ip -6 route show default table main proto ra 2>/dev/null)" ]; then
    kv ipv6_beside yes
fi
uuid=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null | tr -d ' \n' | grep -viE '^[0-]*$|^[f-]*$')
if [ -r /etc/kiwi-server/agent/salt ] && [ -n "$uuid" ]; then
    kv box "$(printf '%s\n%s' "$(cat /etc/kiwi-server/agent/salt)" "$uuid" | sha256sum | cut -c1-16)"
fi
kv kernel "$(uname -r)"
kv uptime "$(cut -d. -f1 /proc/uptime)"
kv load "$(cut -d' ' -f1-3 /proc/loadavg)"
kv cpus "$(nproc 2>/dev/null)"
kv mem "$(awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} END{print t, a}' /proc/meminfo)"
# /var, not /: a CoreOS root is a read-only image that is always 100% full
df -kP /var /var/mnt/data /mnt/data 2>/dev/null | awk 'NR>1{print "disk=" $6, $2, $3}'
kv clock "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
# A clock set back: WireGuard takes no handshake dated before the last one it took, so a tunnel
# stays down until the time has caught up. The moment the kernel says it started moves when the
# clock is set: compared with the last look's, kept in /run (gone at a restart).
bt=$(awk '/^btime /{print $2}' /proc/stat 2>/dev/null)
if [ -n "$bt" ] && mkdir -p /run/kiwi-server 2>/dev/null && [ -w /run/kiwi-server ]; then
    was=$(cat /run/kiwi-server/btime 2>/dev/null)
    # when: by the time the machine has been up, not by the clock that is in doubt
    if [ -n "$was" ] && [ $((was - bt)) -ge 5 ]; then echo "$(cut -d. -f1 /proc/uptime) $((was - bt))" > /run/kiwi-server/clock-back; fi
    echo "$bt" > /run/kiwi-server/btime
    if read -r at by < /run/kiwi-server/clock-back 2>/dev/null; then kv clock_back "$(( $(cut -d. -f1 /proc/uptime) - at )) $by"; fi
fi
# with two masters in use: the one its mesh app gets no answer from while the other one answers, and for how long (kiwi-modules' mesh.sh)
sed -n 's/^away \([0-9.]*\) \([0-9][0-9]*\)$/\1 \2/p' "${KIWI_MESH_STATE:-/run/kiwi-mesh/site}" 2>/dev/null | head -n 2 |
    while read -r ip since; do kv master_away "$ip $(( $(date +%s) - since ))"; done
# its runbook went back to the OS image before, and holds OS updates (runbook.py): since when (an age)
if [ -s /var/lib/kiwi-server/runbook/os.hold ]; then
    kv os_held "$(( $(date +%s) - $(cat /var/lib/kiwi-server/runbook/os.hold) ))"
fi
if [ -e /run/reboot-required ] || [ -e /run/ostree/staged-deployment ]; then
    kv reboot yes
    # since when, by its own clock against itself (an age, not a time): since this probe first saw it after the last
    # boot (the marks are written anew with each newer update: their times kept the age young; the review of 13 Dec)
    if mkdir -p /run/kiwi-server 2>/dev/null && [ -w /run/kiwi-server ]; then
        [ -s /run/kiwi-server/reboot-since ] || date +%s > /run/kiwi-server/reboot-since
        since=$(cat /run/kiwi-server/reboot-since 2>/dev/null)
    else
        since=$(stat -c %Y /run/reboot-required /run/ostree/staged-deployment 2>/dev/null | sort -n | head -n 1)
    fi
    case $since in '' | *[!0-9]*) ;; *) kv reboot_age "$(( $(date +%s) - since ))" ;; esac
else
    rm -f /run/kiwi-server/reboot-since 2>/dev/null
fi
# its last update of the apps did not finish (kiwi-stack 0.9.54): postponed (a registry away), or images a full disk missed
[ -e /run/kiwi-stack/update-postponed ] && kv update_postponed "$(cat /run/kiwi-stack/update-postponed 2>/dev/null)"
[ -s /run/kiwi-stack/update-not-done ] && kv update_missed "$(tr '\n' ' ' < /run/kiwi-stack/update-not-done 2>/dev/null)"
# what its updates found (kiwi-stack 0.9.63, "NAME REF NEW OLD WHEN KIND WHY" a line): a container that went back to its
# earlier image, one not well on its new image (the earlier one kept), one that starts its earlier image at its next start.
# At most 20, each cut, printable only, "|" between them (went_back_of reads them; it trusts none of it)
if [ -s /var/lib/kiwi-server/update-went-back ]; then
    kv went_back "$(head -n 20 /var/lib/kiwi-server/update-went-back | cut -c1-400 | tr -cd '[:print:]\n' | tr -d '|' | tr '\n' '|')"
fi
# its update window's restart was held back to the window's end by fwupd's lock or a backup job: when, and whose (targets.HELD_FILE)
if [ -f /run/kiwi-server/restart-held ]; then kv restart_held "$(head -c 200 /run/kiwi-server/restart-held | tr '\n' ' ')"; fi
# what kiwi-stack keeps out of its log (kiwi-stack 0.9.74, ks_silence): NAME SINCE MESSAGE a line, tested again at each apply
if [ -s /etc/kiwi-server/silenced ]; then
    grep -v '^#' /etc/kiwi-server/silenced | head -n 5 | cut -c1-300 | tr -cd '[:print:]\n' | while read -r line; do kv silenced "$line"; done
fi
# (podman's health checks are transient units of their own: one left failed by a container's restart is not the machine's.
# A login that ended before systemd had made its scope is no service: session-N.scope)
kv failed "$(systemctl --failed --no-legend --plain 2>/dev/null | awk '$1 !~ /^session-.*[.]scope$/ && !/\[systemd-run\] .*podman .*healthcheck run/ {print $1}' | tr '\n' ' ')"
# bootupd holds the bootloader back when Secure Boot's db lacks Microsoft's 2023 UEFI CA (23 Nov 2026)
kv secureboot_ca "$(systemctl is-failed -q bootloader-update.service 2>/dev/null && journalctl -b -u bootloader-update.service -o cat 2>/dev/null | grep -q 'UEFI CA 2023' && echo missing)"
""" + CA_EXPIRY + firmware.PROBE + osimage.PROBE + r"""kv kiwi_units "$(systemctl list-units --all --no-legend --plain --type=service 'kiwi-*' 2>/dev/null | awk '{print $1":"$3":"$4}' | tr '\n' ' ')"
""" + DISK + selfunlock.PROBE + bootopen.PROBE + r"""# the data disks kiwi-server mounts (fleet.yaml mounts) that are not in LUKS
kv plaindata "$(sed -n '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/p' /etc/fstab 2>/dev/null | grep -v '^#' | grep -vc '^/dev/mapper/kiwi-data')"
# its data disks as the role set them up (roles.mount_lines: NAME LUKS-UUID PLACE WAY a line), each as it is now:
# "PLACE STATE WAY", "|" between them. STATE: ok (mounted), missing (not plugged in), locked (in LUKS and not opened) or
# unmounted. WAY: plain, file, tang, or tang-file (to be bound to its Tang servers: a key file still opens it)
if [ -s /etc/kiwi-server/disks/table ]; then
""" + datadisk.PLAIN_THERE + r"""    kv datadisks "$(head -n 20 /etc/kiwi-server/disks/table | tr -cd '[:print:]\n' | tr -d '|' | while read -r name uuid at way; do
        [ -n "$way" ] || continue
        if findmnt -rn "$at" >/dev/null 2>&1; then st=ok
        elif [ "$uuid" != - ] && ! blkid -c /dev/null -U "$uuid" >/dev/null 2>&1; then st=missing
        elif [ "$uuid" != - ] && [ ! -e "/dev/mapper/$name" ]; then st=locked
        elif [ "$uuid" = - ] && ! plain_there "$at"; then st=missing
        else st=unmounted; fi
        if [ "$way" = tang ] && [ -s "/etc/kiwi-server/disks/$name.key" ]; then way=tang-file; fi
        printf '%s %s %s|' "$at" "$st" "$way"
    done)"
    if [ -s /etc/kiwi-server/disks/details ]; then
        kv datadetails "$(head -n 20 /etc/kiwi-server/disks/details | cut -d' ' -f2,4- | tr -cd '[:print:]\n' | tr -d '|' | tr '\n' '|')"
    fi
fi
# its disks, as data (docs/design/disks.md): each whole disk with what is on it, and the name of it that does not change
# (by-id, else by-path: a virtual disk without a serial)
if command -v lsblk >/dev/null 2>&1; then
    """ + card.WRITER + card.GENERATIONS + r"""
    kv blockdevs "$(""" + DRIVES_LSBLK + r""" 2>/dev/null | tr -d '\n' | tr -s ' ')"
    for p in /dev/disk/by-path/*; do [ -e "$p" ] && kv bypath "${p##*/} $(readlink -f "$p")"; done 2>/dev/null
    """ + DRIVES_BYID % "kv byid" + r"""
    printf '%s\n' "$kiwi_cards"
""" + diskhealth.PROBE + r"""
fi
if [ -s /var/lib/kiwi-server/engine/rings ]; then kv engine_rings "$(head -c 300 /var/lib/kiwi-server/engine/rings | tr '\n' ' ')"; fi
if [ -f /etc/kiwi-server/stack.env ]; then
    # shellcheck disable=SC1091
    . /etc/kiwi-server/stack.env
    rt=${STACK_RUNTIME:-podman}
    kv runtime "$rt"
    # which of its data disks the stack itself is on, and the units beside its containers: none of it starts without that disk
    [ ! -s /etc/kiwi-server/disks/table ] || kv stack_dir "${STACK_DIR:-}"
    [ ! -s /etc/kiwi-server/disks/table ] || kv stack_units "${STACK_UNITS:-}"
    # the Tang servers it runs: the thumbprints of their signing keys (public), which the bundles of the machines they
    # open name, so that those bind their disks by themselves (docs/design/engine.md, "Tang servers")
    for c in $("$rt" ps --format '{{.Names}}' 2>/dev/null | grep -E '^k[mn]-tang-[a-z0-9-]+$'); do
        tp=$("$rt" exec "$c" printenv TANG_PORT 2>/dev/null); case $tp in ""|*[!0-9]*) tp=7500 ;; esac
        kv tang_keys "${c#k?-tang-} $(timeout 10 "$rt" exec "$c" tang-show-keys "$tp" 2>/dev/null | grep -E '^[A-Za-z0-9_-]{20,}$' | tr '\n' ',' | sed 's/,$//')"
        # whom it answers for: its list's number, and the machines open now (tangkeys.PATH, SCRIPT's `said`)
        [ ! -x /usr/local/sbin/kiwi-tang-keys ] || kv tang_said "${c#k?-tang-} $(timeout 10 /usr/local/sbin/kiwi-tang-keys "$rt" "$c" 0 said keys 2>/dev/null | head -n 1 | cut -c1-20000)"
        # ...and the machines whose boot system asked in the last minutes and got no answer: they wait for unlock now
        # tangd's log cannot say which request got which answer: its lines are cut by jose's errors and by other requests (seen
        # in the lab, 25 Dec 2026), and every request names every key whose link leads nowhere. So: the keys asked for in these
        # minutes whose link leads nowhere now (not in the memory: tangkeys.py), as the container sees them
        asks=$(timeout 10 "$rt" logs --since 3m --tail 300 "$c" 2>&1 | awk '{ s = $0; while (match(s, /POST \/rec\/[A-Za-z0-9_-]+/)) {
            t = substr(s, RSTART + 10, RLENGTH - 10); s = substr(s, RSTART + RLENGTH)
            if (s ~ /^ load JSON file/) t = substr(t, 1, length(t) - 6)       # (its "Cannot load JSON file" right after it)
            if (length(t) >= 20) print t } }' | sort -u | head -n 300)
        # the keys of no machine go before the 20 are counted: requests for keys nobody has hid the real ones (the outside
        # review, 7.2). Anyone on the LAN can ask for a machine's key: a machine that is off shows as waiting then, and so does
        # one that asked within these 3 minutes and went off again; Unlock disk is a person's look at it first
        [ -z "$asks" ] || asks=$(timeout 10 "$rt" exec "$c" sh -c 'cd /db/machines && for t; do [ -e "/db/.$t.jwk" ] || ! grep -qsx "$t" *.thp || echo "$t"; done' sh $asks 2>/dev/null | head -n 20)
        [ -z "$asks" ] || [ ! -x /usr/local/sbin/kiwi-tang-keys ] || kv tang_asks "${c#k?-tang-} $(timeout 10 /usr/local/sbin/kiwi-tang-keys "$rt" "$c" 0 whose $asks 2>/dev/null | head -n 1 | cut -c1-1000)"
""" + bootopen.TANG + r"""    done
    # the seed its files are of and the ones before it, by their ids (seedline.py): a network restored from an older backup
    # does not know them
    kv seeds "$(head -n 1 "${STACK_DIR:-}/kiwi/env/given" 2>/dev/null | cut -c1-1000)"
    if [ -x "${STACK_DIR:-}/kiwi/backup.sh" ]; then
        kv backup "$(stat -c %Y "$STACK_DIR/kiwi/backup/last-success" 2>/dev/null || echo 0)"
        if [ -f "$STACK_DIR/kiwi/backup/held" ]; then kv backup_held "$(head -c 300 "$STACK_DIR/kiwi/backup/held" | tr '\n' ' ')"; fi
        # the apps kept down after a restore that broke off, and their services: down on purpose, not one by one
        kv backup_not_back "$(ls "$STACK_DIR/kiwi/backup/not-back" 2>/dev/null | tr '\n' ' ')"
        kv backup_kept_down "$(cat "$STACK_DIR"/kiwi/backup/not-back/* 2>/dev/null | tr '\n' ' ')"
        # the restored apps that did not take the service secrets in force yet: their next start or backup tries again
        kv backup_not_set "$(cat "$STACK_DIR/kiwi/backup/not-set" 2>/dev/null | tr ' \n' '. ')"
        for f in "$STACK_DIR"/kiwi/backup/last-success.*; do
            [ -f "$f" ] && kv backup_copy "${f##*/last-success.} $(stat -c %Y "$f")"
        done
        # the restore test (backup.restore_test), only while its timer is set up: each part's last result,
        # in counts and fixed words, for the parts the machine still backs up; and a turn it missed
        if [ "$(systemctl is-enabled kn-backup-test.timer 2>/dev/null)" = enabled ]; then
            kv backup_test_on yes
            mods=" $(sed -n 's/^MODULES=(\(.*\))$/\1/p' "$STACK_DIR/kiwi/backup.sh") "
            if [ -f "$STACK_DIR/kiwi/backup/restore-test" ]; then
                head -n 40 "$STACK_DIR/kiwi/backup/restore-test" | cut -c1-300 | while read -r line; do
                    p=$(echo "$line" | cut -d' ' -f2)
                    case "$mods" in *" $p "*) kv backup_test "$line" ;; esac
                done
            fi
            if [ -f "$STACK_DIR/kiwi/backup/restore-test.missed" ]; then kv backup_test_missed "$(head -c 60 "$STACK_DIR/kiwi/backup/restore-test.missed")"; fi
        else
            kv backup_test_on no
        fi
    fi
    df -kP "${STACK_DIR:-/var}" 2>/dev/null | awk 'NR>1{print "disk=" $6, $2, $3}'
    # a backup node: what each machine keeps here, and how fast it grew in the last week (new
    # packs; a prune rewrites some, so this errs on the side of too fast)
    store=$("$rt" inspect "${STACK_PREFIX:-km}-backup-server" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' 2>/dev/null)
    if [ -n "$store" ] && [ -d "$store" ]; then
        df -kP "$store" | awk 'NR>1{print "disk=" $6, $2, $3; print "backup_store=" $6, $4}'
        # when its offsite copy was last brought up to date (0: never), where one is set up
        [ -f "$STACK_DIR/kiwi/backup-offsite.sh" ] && kv backup_offsite "$(stat -c %Y "$STACK_DIR/${STACK_PREFIX:-km}-backup-server/offsite-last" 2>/dev/null || echo 0)"
        # how its last run ended (done, clock, full, failed), what of the store is there, how full the offsite host is
        [ -f "$STACK_DIR/kiwi/backup-offsite.sh" ] && kv backup_offsite_state "$(head -c 400 "$STACK_DIR/${STACK_PREFIX:-km}-backup-server/offsite-state" 2>/dev/null | head -n 1)"
        for repo in "$store"/*/; do
            [ -d "$repo/snapshots" ] || continue
            kv backup_repo "$(basename "$repo") $(du -sk "$repo" | cut -f1) $(ls "$repo/snapshots" | wc -l) $(find "$repo/data" -type f -mtime -7 -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print int(s/1024)}')"
        done
    fi
    # the parts this machine keeps ready for another one: how old each one's copy is (-1: none yet),
    # and what the last fetch that failed said
    if [ -f /etc/kiwi-server/standby/pull.conf ]; then
        for p in $(awk '{print $1}' /etc/kiwi-server/standby/pull.conf | sort -u); do
            ok=$(cat "/etc/kiwi-server/standby/state/$p.ok" 2>/dev/null); age=-1
            [ -n "$ok" ] && age=$(( $(date +%s) - ok ))
            kv standby_pause "$p $(cat "/etc/kiwi-server/standby/state/$p.pause" 2>/dev/null || echo 0)"
            [ ! -s "/etc/kiwi-server/standby/state/$p.half" ] || kv standby_half "$p"
            [ ! -s "/etc/kiwi-server/standby/state/$p.files" ] || kv standby_files "$p $(head -c 40 "/etc/kiwi-server/standby/state/$p.files")"
            kv standby "$p $age $(head -c 160 "/etc/kiwi-server/standby/state/$p.said" 2>/dev/null | tr '\n' ' ')"
        done
        # what this machine held itself when it began to keep a part ready, beside the copy for 14 days (partstandby.PULL)
        awk '{print $1, $4 ? $4 : $3}' /etc/kiwi-server/standby/pull.conf | while read -r p h; do
            for k in "$h".kept-* "$h"/.kiwi-kept-*; do [ -e "$k" ] && kv standby_kept "$p $(stat -c %Y "$k") $k"; done
        done | head -n 20
    fi
    # the parts it took over from a machine that was away (kiwi-server switchover --gone), and its own parts that another
    # machine keeps ready: whether each may run here since the last boot (kiwi-standby, partstandby.py)
    for f in /etc/kiwi-server/standby/state/*.taken; do
        [ -s "$f" ] && kv standby_has "$(basename "$f" .taken) $(head -c 200 "$f" | cut -d' ' -f1)"
    done
    if [ -x /usr/local/sbin/kiwi-standby ]; then
        /usr/local/sbin/kiwi-standby lines 2>/dev/null | head -n 40 | while read -r line; do kv gate "$line"; done
    fi
    for c in "${STACK_DIR:-}/${STACK_PREFIX:-km}-nginx/acme"/*/fullchain.pem; do
        [ -f "$c" ] || continue
        kv certificate "$(basename "$(dirname "$c")") $(date -d "$(openssl x509 -enddate -noout -in "$c" 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null)"
    done
    # the certificates its nginx shows linked networks' devices (linkinfo.py), as the container has them now
    for c in "${STACK_DIR:-}/${STACK_PREFIX:-km}-nginx"/alias-*.pem; do
        [ -f "$c" ] || continue
        ac=$(timeout 8 "$rt" exec "${STACK_PREFIX:-km}-nginx" cat "/etc/nginx/${c##*/}" </dev/null 2>/dev/null \
            | openssl x509 -outform DER 2>/dev/null | sha256sum)
        kv alias_cert "${ac%% *}"
    done
    # the local AI with Unsloth Studio: the models it has, and what its machine's load after a start did, as
    # kn-ai-model.service last asked it (the ai app; backlog 41, 18 Dec 2026). Names only, no key
    if [ -s /run/kiwi-server/ai/models.json ]; then kv ai_models "$(head -c 30000 /run/kiwi-server/ai/models.json | tr -d '\n')"; fi
    if [ -s /run/kiwi-server/ai/said ]; then kv ai_said "$(head -n 1 /run/kiwi-server/ai/said | cut -c1-240 | tr -cd '[:print:]')"; fi
    # the hidden services, as the onion part's self-check last asked them through Tor
    if [ -f "${STACK_DIR:-}/${STACK_PREFIX:-km}-onion/var/kiwi-check" ]; then
        while read -r line; do kv onion_check "$line"; done < "${STACK_DIR}/${STACK_PREFIX:-km}-onion/var/kiwi-check"
    fi
    # a master: what each linked network opens to this one, as that network's DNS says over the
    # link (a TXT record it keeps for this network's mesh; empty: it does not say, "-": nothing)
    if [ -f "${STACK_DIR:-}/kiwi/federation-ask" ]; then
        while read -r pn pd lb; do
            [ -n "$lb" ] || continue
            kv opened "$pn $(timeout 8 "$rt" exec "${STACK_PREFIX:-km}-pihole" dig +short +time=2 +tries=1 @127.0.0.1 TXT \
                "$lb._kiwi-share.$pd" </dev/null 2>/dev/null | tr -d '"' | tr '\n' ' ')"
            kv partner_master "$pn $(timeout 8 "$rt" exec "${STACK_PREFIX:-km}-pihole" dig +short +time=2 +tries=1 @127.0.0.1 TXT \
                "_kiwi-master.$pd" </dev/null 2>/dev/null | tr -d '"' | head -n 1)"
        done < "${STACK_DIR}/kiwi/federation-ask"
    fi
    # and what each linked network's master says over the link (its CA, certificates; vpn-server's fed-link, linkinfo.py):
    # when it says something else than before, and every ten minutes. 300000 characters of it fit in a report
    if [ -f "${STACK_DIR:-}/${STACK_PREFIX:-km}-vpn-server/fed-link/fed-link.json" ] && mkdir -p /run/kiwi-server/links 2>/dev/null; then
        left=300000
        timeout 15 "$rt" exec "${STACK_PREFIX:-km}-fed-link" python3 /app/fed-link.py ask </dev/null 2>/dev/null | while read -r pn said; do
            case $pn in ""|.*|*[!A-Za-z0-9._-]*) continue ;; esac
            had=/run/kiwi-server/links/$pn
            if [ -z "$(find "$had" -mmin -10 2>/dev/null)" ] || [ "$(cat "$had" 2>/dev/null)" != "$said" ]; then
                if [ "${#said}" -gt 300000 ]; then kv link_info "$pn -"; continue; fi
                [ "${#said}" -le "$left" ] || continue      # (the next report has room for it)
                left=$((left - ${#said}))
                kv link_info "$pn $said"
                printf '%s\n' "$said" > "$had"
            fi
        done
    fi
    "$rt" ps -a --format 'container={{.Names}}|{{.State}}|{{.Status}}|{{.Image}}' 2>/dev/null
    for s in ${STACK_SERVICES:-}; do
        if [ -e "/run/kiwi-stack/sleeping/$s" ]; then
            kv service "$s sleeping"        # a game server nobody plays on: the first player wakes it
        elif [ "$rt" = podman ]; then
            kv service "$s $(systemctl is-active "$s.service" 2>/dev/null)"
        else
            kv service "$s $(docker inspect -f '{{.State.Status}}' "$s" 2>/dev/null || echo missing)"
        fi
    done
    # a container that restarts again and again (it crashes at its start): systemd and docker go on
    # restarting it for ever, so the count of its restarts is kept here, and how many came in the
    # last ten minutes is said (a crash loop is told, docs/design/runbook.md)
    rs=/run/kiwi-server/restarts
    if mkdir -p "$rs" 2>/dev/null; then
        now_s=$(date +%s)
        for s in ${STACK_SERVICES:-}; do
            case $s in *[!A-Za-z0-9_.-]*|"") continue ;; esac
            if [ "$rt" = podman ]; then n=$(systemctl show -p NRestarts --value "$s.service" 2>/dev/null)
            else n=$(docker inspect -f '{{.RestartCount}}' "$s" 2>/dev/null); fi
            case $n in ''|*[!0-9]*) continue ;; esac
            { awk -v t=$((now_s - 900)) '$1 >= t' "$rs/$s" 2>/dev/null; echo "$now_s $n"; } > "$rs/$s.new" && mv "$rs/$s.new" "$rs/$s"
            first=$(awk -v t=$((now_s - 600)) '$1 >= t {print $2; exit}' "$rs/$s")
            [ -n "$first" ] && [ "$n" -gt "$first" ] && kv restarts "$s $((n - first))"
        done
    fi
    # the site's moving address (the vip module): this machine holds it or waits for it
    if "$rt" inspect "${STACK_PREFIX:-km}-vip" >/dev/null 2>&1; then
        va=$("$rt" inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "${STACK_PREFIX:-km}-vip" 2>/dev/null \
             | sed -n 's/^VIP_ADDRESS=//p' | cut -d/ -f1 | head -n 1)
        if [ -n "$va" ]; then
            if ip -4 -o addr show 2>/dev/null | grep -q " $va/"; then kv vip "$va holds"; else kv vip "$va waits"; fi
        fi
    fi
    # what this machine's runbook did in the last hour (runbook.py): when, and what
    if [ -f /var/lib/kiwi-server/runbook/log ]; then
        t0=$(( $(date +%s) - 3600 ))
        tail -n 8 /var/lib/kiwi-server/runbook/log | while read -r t rest; do
            case $t in *[!0-9]*|"") continue ;; esac
            [ "$t" -ge "$t0" ] && kv runbook "$t $(printf '%s' "$rest" | head -c 160)"
        done
    fi
    if "$rt" inspect "${STACK_PREFIX:-km}-fail2ban" >/dev/null 2>&1; then
        # how many addresses are shut out right now, over all its jails
        kv banned "$("$rt" exec "${STACK_PREFIX:-km}-fail2ban" fail2ban-client banned 2>/dev/null | grep -oE "'[0-9a-fA-F.:]+'" | sort -u | wc -l)"
    fi
    if [ -n "${STACK_VPN_CONTAINER:-}" ]; then
        kv vpn "$STACK_VPN_CONTAINER"
        kv tunnel "$("$rt" exec "$STACK_VPN_CONTAINER" ip -o link show tun0 2>/dev/null | sed -n 's/.* mtu \([0-9]*\) .*/\1/p')"
        kv forward "$("$rt" exec "$STACK_VPN_CONTAINER" cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
    fi
    if "$rt" inspect "${STACK_PREFIX:-km}-vpn-server" >/dev/null 2>&1; then
""" + VPN_PEERS + r"""
    fi
    # with two masters in use: no link to the other one, for how long, over which port, its name (kiwi-modules' masters.sh)
    sed -n 's/^down \([0-9][0-9]*\) \([0-9][0-9]*\) \([A-Za-z0-9-]*\)$/\1 \2 \3/p' "${STACK_DIR:-}/${STACK_PREFIX:-km}-vpn-server/masters.state" 2>/dev/null | head -n 1 |
        while read -r since port name; do kv masters_link "$(( $(date +%s) - since )) $port $name"; done
    # its firewall's rules: refused as a whole, or for some groups or links, for how long (kiwi-modules' start.sh)
    sed -n 's/^closed \([0-9][0-9]*\)$/\1 closed/p; s/^open \([0-9][0-9]*\) \([A-Za-z0-9 =,._-]*\)$/\1 \2/p' "${STACK_DIR:-}/${STACK_PREFIX:-km}-vpn-server/firewall.state" 2>/dev/null | head -n 1 |
        while read -r since what; do kv vpn_firewall "$(( $(date +%s) - since )) $what"; done
fi
# a master: what its gate for the unlock tunnels knows, for the machines that dial from an address it does not (bootrelay.GATE)
sed 's/^/boot_gate=/' /run/kiwi-relay.list 2>/dev/null
# A CPU stuck in the kernel (its watchdog's soft lockup, a stall RCU sees): said again and again while it lasts, at least
# every minute. Once is no fault: a virtual machine that was paused says so when it goes on. How long ago the last one
# was and how many, when they are half a minute apart, from the last ten minutes
kv kernel_stuck "$(dmesg 2>/dev/null | awk -F'[][]' -v now="$(cut -d. -f1 /proc/uptime)" '
    /soft lockup - CPU#|self-detected stall on CPU|detected stalls on CPUs/ { t = $2 + 0; if (now - t < 600) { if (!n++) first = t; last = t } }
    END { if (n > 1 && last - first >= 30) { ago = int(now - last); print (ago > 0 ? ago : 0), n } }')"
# Packets cut into pieces: a tunnel's MTU is larger than its path carries. The kernel counts
# the pieces it made and the packets it put together again (IPv4), here and inside the VPN's
# containers; what the count grew by since the last look is kept in /run with its time.
frag_of() { awk '/^Ip:/{ if (!h) { for (i = 1; i <= NF; i++) n[i] = $i; h = 1 } else for (i = 1; i <= NF; i++) if (n[i] == "FragCreates" || n[i] == "ReasmOKs") s += $i } END { print s + 0 }'; }
if [ -w /run/kiwi-server ]; then
    fr=$(frag_of < /proc/net/snmp)
    seen=""
    for c in "${STACK_VPN_CONTAINER:-}" "${STACK_PREFIX:-km}-vpn-server"; do
        case " $seen " in *" $c "*) continue ;; esac
        seen="$seen $c"
        if [ -n "$c" ] && [ -n "${rt:-}" ]; then fr=$((fr + $("$rt" exec "$c" cat /proc/net/snmp 2>/dev/null | frag_of))); fi
    done
    was=$(cat /run/kiwi-server/frag 2>/dev/null)
    if [ -n "$was" ] && [ "$fr" -gt "$was" ]; then echo "$(cut -d. -f1 /proc/uptime) $((fr - was))" > /run/kiwi-server/frag-seen; fi
    echo "$fr" > /run/kiwi-server/frag
    if read -r at by < /run/kiwi-server/frag-seen 2>/dev/null; then kv fragmented "$(( $(cut -d. -f1 /proc/uptime) - at )) $by"; fi
fi
"""

SCRIPT = HUMAN + "\necho\necho '" + MARK + "'\n" + PROBE

_HEALTH = re.compile(r"\((?:health: )?(healthy|unhealthy|starting)\)")
# podman's healthchecks are transient units named after their container: <64 hex>-<16 hex> (podman 4.6 to 5),
# <64 hex> before, libpod-healthcheck-<64 hex>-<16 hex> since 6, with -startup for a startup check. One that fails
# while its container starts or restarts is not a broken machine, and the container says so itself (backlog 93;
# the facts script leaves them out by their description, "[systemd-run] /usr/bin/podman healthcheck run", too)
_HEALTHCHECK_UNIT = re.compile(r"^(libpod-healthcheck-)?[0-9a-f]{64}(-startup)?(-[0-9a-f]+)?\.(service|timer)$")
_SESSION_UNIT = re.compile(r"^session-.*\.scope$")       # a login, ended before systemd had made its scope (backlog 712; the script too)
RUNNING = ("active", "running")
BOOTING = 300     # seconds after boot in which a stack that is not up yet is only late
BACKUP_LATE = 36 * 3600      # a nightly backup that missed a night
BACKUP_BAD = 3 * 86400       # three nights missed: as Overview says it (one judge for every place: the research of 13 Dec 2026,
                             # Overview said bad after 3 days and the machine after 7)
CLOCK_MARGIN = 600                 # seconds a set-back clock is still named after the time has caught up
STUCK_SHOWN = 600                   # seconds after the kernel's last word of a stuck CPU for which it is named
FRAGMENT_SHOWN = 3600              # seconds for which packets cut into pieces are named
BACKUP_FULL_SOON = 30              # days of free space left on a backup node before it is a problem
CERTIFICATE_LATE = 21 * 86400    # renewal starts at 30 days: this many left and it has been failing
CERTIFICATE_BAD = 7 * 86400
# the network's own CA: every machine reports it, so no warning for a whole year; each device needs the new one before the end
CA_NOTED, CA_WARNED = 365 * 86400, 90 * 86400
STANDBY_LATE = 600               # seconds: a copy kept ready is fetched every minute


def human(kib):
    """1.5 GB, 120 MB: sizes for a person."""
    for unit, size in (("TB", 1 << 30), ("GB", 1 << 20), ("MB", 1 << 10)):
        if kib >= size:
            return ("%.1f %s" % (kib / size, unit)).replace(".0 ", " ")
    return "%d KB" % kib


OFFSITE_ENDS = ("done", "clock", "full", "failed")
OFFSITE_FULL = .9           # the offsite host this full: a word on the page and one notification
OFFSITE_BEHIND = 7 * 86400  # no complete copy for this long (a store that grows faster than its window): a warning


def offsite_run(line):
    """The last offsite copy's run, from its offsite-state line (backup-offsite.sh's tell): {result, at, copied, total, used,
    size, networks, complete, begun}, a number or None each (complete: when a run last brought everything there; begun: the
    first run), and network: ok, missing (the newest network backup is not there), none (none here yet); None without a
    line it wrote."""
    pairs = dict(x.split("=", 1) for x in str(line or "").split() if "=" in x)
    if pairs.get("result") not in OFFSITE_ENDS:
        return None
    num = lambda k: int(pairs[k]) if pairs.get(k, "").isdigit() else None       # noqa: E731
    return {"result": pairs["result"], "at": num("at"), "copied": num("copied"), "total": num("total"), "used": num("used"),
            "size": num("size"), "networks": num("networks"), "complete": num("complete"), "begun": num("begun"),
            "network": pairs.get("network") if pairs.get("network") in ("ok", "missing", "none") else None}


def lasts(days):
    return util.count(days, "day") if days < 60 else util.count(days / 7, "week") if days < 730 else "years"


def directives(body):
    """Just the probe and agent lines. Some callers already have those, without the human output."""
    return re.split(MARK_LINE.encode() if isinstance(body, bytes) else MARK_LINE, body, flags=re.M)[-1]


def split(text):
    """(what `status` shows a person, the probe's lines). An answer that was cut off before those still says since when the
    role is applied: without it the page called a running machine one that was never set up (19 Dec 2026)."""
    parts = re.split(MARK_LINE, text, maxsplit=1, flags=re.M)
    if len(parts) == 2:
        return parts[0], parts[1]
    since = re.match(r"applied: (\d{4}-\d\S+)", text)
    return text, "applied=%s\n" % since.group(1) if since else ""


def _int(value, default=0):
    try:
        return int(str(value).strip())
    except ValueError:
        return default


def _pair(value, word, now):
    """"AGO N" (seconds ago, a number) as {"at": when by this computer's clock, word: N}, or None."""
    parts = str(value or "").split()
    if len(parts) != 2 or not all(x.isdigit() for x in parts):
        return None
    return {"at": int(now) - int(parts[0]), word: int(parts[1])}


def lasts_s(seconds):
    """90 s, 12 minutes, 3 hours: a length of time in the unit one would say it in."""
    s = int(seconds)
    return (util.count(s, "second") if s < 120 else util.count(s // 60, "minute") if s < 7200
            else util.count(s // 3600, "hour") if s < 172800 else util.count(s // 86400, "day"))


def place_from_raw(measured, salt):
    """A machine without the agent says its router's card as it is (`gwmac`) and its own (`mac`): they are
    summed here with the network's salt, as the agent sums them, and the raw router card is dropped.
    Changes `measured` in place."""
    import hashlib
    gm = str(measured.pop("gwmac", "") or "").strip().lower()
    if not salt:
        return measured
    def summed(mac):
        return hashlib.sha256(("%s\n%s" % (salt, mac)).encode()).hexdigest()[:16]
    if gm and not measured.get("place"):
        measured["place"] = summed(gm)
    own = str(measured.get("mac") or "").strip().lower()
    if own and not measured.get("here"):
        measured["here"] = summed(own)
    return measured


SYSTEM_MOUNTS = ("/", "/boot", "/boot/efi", "/efi", "/sysroot", "/usr", "/var", "/etc", "/home", "/var/home", "/var/home/user",
                 "/home/user", "[SWAP]")


DATA_STATES = ("ok", "missing", "locked", "unmounted")
DATA_WAYS = ("plain", "file", "tang", "tang-file")


def data_disks_of(text, details=""):
    """At most 20 known states and ways. Optional details are PLACE SIZE APPS SERVICES MODEL,
    matched by place so a truncated or older report cannot move one disk's name to another."""
    out = []
    for part in str(text or "").split("|")[:20]:
        words = part.split()
        if len(words) == 3 and re.fullmatch(r"/[A-Za-z0-9._/-]{1,200}", words[0]) and words[1] in DATA_STATES and words[2] in DATA_WAYS:
            out.append({"at": words[0], "state": words[1], "way": words[2]})
    by_place = {d["at"]: d for d in out}
    for part in str(details or "").split("|", 20)[:20]:
        fields = part.split(None, 4)
        if len(fields) < 4:
            continue
        at, size, apps, services = fields[:4]
        if at not in by_place or not re.fullmatch(r"[0-9]{1,20}", size):
            continue
        disk = by_place[at]
        if int(size):
            disk["size"] = int(size)
        if len(fields) == 5 and re.fullmatch(r"[a-zA-Z0-9_ .()+,/-]{1,80}", fields[4]):
            disk["model"] = fields[4]
        for key, names in (("apps", apps), ("services", services)):
            if names != "-" and re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}(,[a-zA-Z0-9_.-]{1,100}){0,99}", names):
                disk[key] = names.split(",")
    return out


def by_id(pairs):
    """{/dev/NAME: its by-id name} from (name, device) pairs of /dev/disk/by-id: for each whole disk the shortest
    name, as lsblk's ID-LINK picks it (of two as short, the first in the alphabet). No partition's name."""
    out = {}
    for name, dev in pairs:
        if name and dev.startswith("/dev/") and "-part" not in name and (
                dev not in out or (len(name), name) < (len(out[dev]), out[dev])):
            out[dev] = name
    return out


def disks_of(text, bypath=None, signs=None, byid=None, internal=False, links=None):
    """Each whole disk a machine has, from its lsblk report (docs/design/disks.md): {name, path, id, size, model,
    serial, wwn, tran, usb, is, mounts, parts, holds, mark}. `is`: system (it carries what the machine runs on), data (a
    filesystem of it is mounted elsewhere: a data disk), empty (no partition, no filesystem, no partition table:
    nothing with a UUID; and, where the disk itself was read, `signs`: {path: what datadisk.LOOK_SH said of it}, no
    signature and nothing in what is read of it), has-data (anything else that is not mounted), unreadable (it gives
    read errors, or was not read where the others were: never offered), or usb (a stick: not offered). `id`:
    /dev/disk/by-id/… or /dev/disk/by-path/…, the name that stays; "" when it has none. `holds`: its partitions and
    filesystems, [{name, type, fstype, label, size, uuid}]; `table`: it has a partition table; `mark`: the mark of what
    is on it (datadisk.mark_of). Not loop, zram, CD drives or device-mapper devices themselves."""
    try:
        devs = json.loads(text).get("blockdevices") or []
    except (ValueError, AttributeError):
        return []

    def walk(d):
        yield d
        for c in d.get("children") or []:
            yield from walk(c)
    out = []
    for d in devs:
        if d.get("type") != "disk" or str(d.get("name") or "").startswith(("zram", "loop", "sr", "ram")):
            continue
        path = str(d.get("path") or "/dev/" + str(d.get("name") or ""))
        if internal:
            name = str(d.get("name") or "")
            aliases = (links or {}).get(path) or [(byid or {}).get(path, ""), (bypath or {}).get(path, "")]
            model = " ".join(str(d.get(k) or "") for k in ("vendor", "model"))
            words = re.sub(r"[_/-]", " ", model + " " + " ".join(aliases))
            if (d.get("pttype") or d.get("ro") or d.get("rm") is None
                    or d.get("tran") in ("mmc", "sd", "usb") or name.startswith("mmcblk") or card.NOT_DRIVES.fullmatch(name)
                    or re.search(r"\busb(?:v?\d+)?\b", words, re.I) or card.CARD_WORDS.search(words)):
                continue
        all_ = list(walk(d))
        mounts = [m for x in all_ for m in (x.get("mountpoints") or []) if m]
        fs = [x.get("fstype") for x in all_ if x.get("fstype")]
        ids = [v for x in all_ for v in (x.get("uuid"), x.get("ptuuid")) if v]
        usb = d.get("tran") == "usb" or bool(d.get("rm"))
        look = datadisk.look_of((signs or {}).get(path))
        if any(m in SYSTEM_MOUNTS or m.startswith("/sysroot") for m in mounts):
            is_ = "system"
        elif usb:
            is_ = "usb"
        elif mounts:
            is_ = "data"
        elif signs is not None and look is None:
            is_ = "unreadable"      # (it gives read errors, and then shows nothing, as an empty one does)
        elif len(all_) == 1 and not fs and not ids and look in (None, (0, "")):
            is_ = "empty"           # (as the role tells an empty disk; look None: the report does not read the disk)
        else:
            is_ = "has-data"
        ident = ("/dev/disk/by-id/" + byid[path]) if path in (byid or {}) else (
            "/dev/disk/by-path/" + (bypath or {})[path]) if path in (bypath or {}) else ""
        out.append({"name": d.get("name") or "", "path": path, "id": ident, "size": int(d.get("size") or 0),
                    "model": str(d.get("model") or "").strip(), "tran": d.get("tran") or "", "usb": usb, "is": is_,
                    "serial": str(d.get("serial") or "").strip(), "wwn": str(d.get("wwn") or "").strip(),
                    "mounts": [m for m in mounts if m != "[SWAP]"][:6],
                    "parts": len([x for x in all_ if x.get("type") == "part"]),     # (all of them: `holds` is cut at 32)
                    "holds": [{"name": str(x.get("name") or ""), "type": str(x.get("type") or ""),
                               "fstype": str(x.get("fstype") or ""), "label": str(x.get("label") or ""),
                               "size": int(x.get("size") or 0), "uuid": str(x.get("uuid") or "")}
                              for x in all_ if x is not d or x.get("fstype")][:32],
                    "table": bool(d.get("ptuuid")), "mark": datadisk.mark_of(ids, look)})
    return out


# kiwi-stack's notes of what its updates found (update-went-back, "NAME REF NEW OLD WHEN KIND WHY" a line): back, it went
# back to its earlier image; kept, not well on its new one, the earlier one kept for a go-back; moved, it starts its
# earlier image at its next start (another container of its image went back). A container of the stack by its name:
# the one name a button may carry (cli.service_script takes no other for going back)
WENT_BACK_KINDS = ("back", "kept", "moved")
WENT_BACK_MOST = 20
CONTAINER = re.compile(r"^k[nm]-[a-z0-9][a-z0-9-]{0,40}$")
# the problems whose words start with a container's name: named under its part (cli.name_under_parts)
CONTAINER_KEYS = ("service", "unhealthy", "went-back", "image-kept", "image-moved")
_NOTE_FIELD = re.compile(r"[A-Za-z0-9._:/@-]{1,255}")
_NOTE_WHY = re.compile(r"[^A-Za-z0-9 ._:;,/@()+'-]")
_SILENCED_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
SILENCED_MOST = 5


def part_word(name):
    """A container of the stack by its part's short name, as the shared places name parts: kn-vault -> vault."""
    return re.sub(r"^k[nm]-", "", str(name or ""))


def why_words(why):
    """kiwi-stack's reason for a note in the places' words: parts by their short names, a version, stopped. ("not
    running" is a container that is down, which the shared places say their own way, ui.PLAIN.)"""
    why = re.sub(r"(k[nm]-[a-z0-9-]+) uses the same image name and keeps data", r"\1 runs the same version and keeps data", why)
    why = re.sub(r"\bk[nm]-(?=[a-z0-9])", "", why.replace("not running", "stopped"))
    return re.sub(r"\bimage name\b|\bimage\b", "version", why)


def reason(why):
    """kiwi-stack's reason why an update did not hold, as a problem's line; None: none of its own."""
    low = str(why or "").lower()
    return ("It reported unhealthy after the update" if "unhealthy" in low else "It did not start after the update"
            if re.search(r"not running|did not start|stopped|exited", low) else None)


def disk_word(mount):
    """A mounted disk as a person says it: the system disk, or a data disk by its name."""
    if mount in ("/", "/var", "/sysroot"):
        return "System disk"
    name = str(mount).rstrip("/").rsplit("/", 1)[-1]
    return "Data disk" + ("" if name in ("", "data") else " " + name)


def server_word(name):
    """A backup server by its machine's name: backup.lychee.example -> lychee."""
    name = str(name or "")
    return name.split(".")[1] if name.startswith("backup.") and "." in name[7:] else name


def name_line(name, more=""):
    """A web address in a line, with what follows it; a longer one without its domain."""
    name = str(name or "")
    return (name if len(name + more) <= 50 else name.split(".")[0]) + more


def went_back_of(value):
    """The went_back line of the probe as [{name, ref, new, old, when, kind, why}], at most WENT_BACK_MOST: names, image
    names, IDs and times of the plain characters they are made of only, WHY's words cut short; a line that is not such a
    note is left out (the file is the machine's, the words are shown on the page)."""
    out = []
    for line in str(value or "").split("|")[:WENT_BACK_MOST]:
        p = line.split(None, 6)
        if len(p) < 6 or p[5] not in WENT_BACK_KINDS or not all(_NOTE_FIELD.fullmatch(x) for x in p[:5]):
            continue
        why = " ".join(_NOTE_WHY.sub("", p[6] if len(p) > 6 else "").split())
        out.append(dict(zip(("name", "ref", "new", "old", "when", "kind"), p[:6]),
                        why=why if len(why) <= 100 else why[:99].rstrip() + "…"))
    return out


AI_MOST = 60       # models of a local AI shown at most (each quant of one counts once)
_AI_QUANT = re.compile(r"[A-Za-z0-9._-]{1,60}")


def ai_of(models, said, now=0):
    """The local AI as its machine says it (kn-ai-model.service, the ai app with Unsloth Studio): {models: Studio's
    /v1/models as ai.listing gives it (id, quants, quant, loaded, context), said: what its load after a start did
    ({age, ok, text}) or None}. What Studio wrote is checked: a name that is no model's name is left out (backlog 41,
    18 Dec 2026)."""
    from . import ai
    entries = []
    try:
        data = (json.loads(models) or {}).get("data") if models else None
    except (ValueError, AttributeError):
        data = None
    for e in ai.listing(data if isinstance(data, list) else [])[:AI_MOST]:
        if not ai.MODEL.match(e["id"].split(":")[0]):
            continue
        quants = [q for q in e["quants"] if _AI_QUANT.fullmatch(q)]
        entries.append({"id": e["id"], "quants": quants, "quant": e["quant"] if e["quant"] in quants else (quants[0] if quants else ""),
                        "loaded": bool(e["loaded"]), "context": e["context"] if isinstance(e["context"], int) else None})
    out = {"models": entries, "listed": data is not None, "said": None}
    p = (said or "").split(" ", 2)
    if len(p) == 3 and p[0].isdigit() and p[1] in ("loaded", "failed", "refused"):
        out["said"] = {"age": max(0, now - int(p[0])) if now else None, "ok": p[1] == "loaded", "what": p[1], "text": p[2].strip()[:200]}
    return out


def _private(said):
    """A machine's word for its LAN address, when it is an IPv4 address of a private network; "" for anything else (it goes
    into other machines' settings as where the site's cache is: cli.lan_seen)."""
    try:
        ip = ipaddress.IPv4Address(str(said).strip())
    except ValueError:
        return ""
    return str(ip) if any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) else ""


VPN_FAILED = "VPN peer check failed. The master did not report all its VPN peers."


def vpn_peers(handshakes, addresses, total):
    """Public keys with their latest handshake (0: never) and first VPN address. A desktop at home may have none."""
    from . import wgconf
    if len(handshakes) != total or len(addresses) != total:
        return None
    try:
        times = dict(line.split() for line in handshakes)
        ips = dict(line.split(None, 1) for line in addresses)
        if len(times) != total or times.keys() != ips.keys():
            return None
        out = []
        for key, when in times.items():
            if not wgconf.is_public_key(key) or not re.fullmatch(r"[0-9]{1,10}", when):
                return None
            nets = [] if ips[key] == "(none)" else [ipaddress.ip_interface(x) for x in ips[key].split()]
            ip = next((str(x.ip) for x in nets if x.network.num_addresses == 1), str(nets[0]) if nets else "")
            out.append({"key": key, "address": ip, "handshake": int(when)})
        return out
    except ValueError:
        return None


def valid_peers(peers):
    """A cached report must still have every field the page and validation use."""
    from . import wgconf
    if not isinstance(peers, list):
        return False
    try:
        for p in peers:
            if not (wgconf.is_public_key(p["key"]) or p.get("remove") is False and re.fullmatch(r"[A-Za-z0-9+/]{8}", p["key"])):
                return False
            if type(p["handshake"]) is not int or not 0 <= p["handshake"] < 10**10 or not isinstance(p["address"], str):
                return False
            if p["address"]:
                ipaddress.ip_interface(p["address"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return True


def peer_line(peer):
    heard = util.at(peer["handshake"], "%d %b %Y %H:%M") if peer["handshake"] else "never"
    return "%s · Latest handshake %s" % (peer["address"] or "No VPN address", heard)


def parse(data, local_now=None):
    """The probe's lines as a dict."""
    raw, disks, containers, units, certificates, repos, copies, onion, opened, partner_masters = {}, {}, {}, [], [], [], [], [], {}, {}
    kept, stood, acted, restarts, out_extra, tests, firmware_found = [], {}, [], {}, {}, [], []
    half, files, own_data, took, gate = set(), {}, [], [], []       # the parts another machine keeps ready, and those kept ready here
    silenced = []                   # what kiwi-stack keeps out of its log: [{name, since, message}]
    tang_keys = {}                  # the Tang servers it runs: {ring: [thumbprints of their signing keys]}
    tang_said = {}                  # ...and whom they answer for: {ring: {silent, always, now, n}} (tangkeys.py)
    tang_at = {}                    # {Tang server: those of them}
    tang_asks = set()               # ...and the machines whose boot system asks them in vain now: they wait for unlock
    bypath = {}                     # /dev/NAME -> its by-path name
    disk_health = {}                # whole disk name -> smartctl, nvme or eMMC answer
    cardseq = []
    byid_pairs = []                 # (a by-id name, its device): by_id picks one for each disk
    boot_lines, tang_opened = [], []        # the logins to its boot system; when its Tang servers opened a disk (bootopen.py)
    near = {}                       # the machines at its site: {name: "direct" or "master"} (near.py; its agent's lines)
    masters_away = []               # the master in use it does not reach: [{address, at}] (named by cli.name_masters_away)
    vpn_firewall = {}               # a master whose VPN server's rules were refused: {closed, groups, links, without, at} (kiwi-modules' start.sh)
    masters_link = {}               # the other master in use a master has no link to: {name, port, at} (the same)
    handshakes, addresses = [], []
    left = []
    asked = []                      # what its last apply asked a person (applyask.py)
    here_now = int(local_now if local_now is not None else time.time())
    for line in directives(data).splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            if line.startswith("kiwi-engine near "):
                words = line.split()
                if len(words) == 4 and words[3] in ("direct", "master"):
                    near[words[2][:63]] = words[3]
            continue
        if key in ("apply_ask", "backup_waits"):
            asked.append(line)
        elif key == "volume_left":
            left.append(value)
        elif key == "vpn_handshake":
            handshakes.append(value)
        elif key == "vpn_ips":
            addresses.append(value)
        elif key == "disk":
            parts = value.split()
            if len(parts) == 3:       # one line per mount, however many paths named it
                disks[parts[0]] = {"mount": parts[0], "size": _int(parts[1]), "used": _int(parts[2])}
        elif key == "container":
            parts = value.split("|", 3)
            if len(parts) == 4:
                containers[parts[0]] = parts
        elif key == "service":
            name, _, state = value.partition(" ")
            units.append((name, state.strip() or "unknown"))
        elif key == "cardseq":
            cardseq.append(value)
        elif key == "disk_health":
            name, _, answer = value.partition(" ")
            disk_health[name] = answer
        elif key == "byid":
            name, _, dev = value.partition(" ")
            byid_pairs.append((name, dev))
        elif key == "bypath":
            name, _, dev = value.partition(" ")
            if name and dev.startswith("/dev/") and dev not in bypath and "-part" not in name:
                bypath[dev] = name
        elif key == "boot_line":
            boot_lines += [value] if len(boot_lines) < bootopen.MOST else []
        elif key == "tang_opened":
            name, _, at = value.partition(" ")
            if at.isdigit() and len(tang_opened) < 10 * bootopen.MOST:
                tang_opened.append((name, int(at)))
        elif key == "tang_asks":
            ring, _, who = value.partition(" ")
            if re.fullmatch(r"[a-z0-9-]+", ring):
                asks_now = {x for x in who.strip().split(",") if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", x)}
                tang_asks |= asks_now
                if asks_now:
                    tang_at[ring[:70]] = sorted(asks_now)[:50]
        elif key == "tang_said":
            ring, _, said = value.partition(" ")
            said, _, has = said.partition(" keys:")
            got = re.fullmatch(r"(?:always:([a-z0-9.,-]*)|silent) now:([a-z0-9.,-]*) n:([0-9]{1,16})", said.strip())
            if re.fullmatch(r"[a-z0-9-]+", ring) and got and len(tang_said) < 20:
                tang_said[ring] = {"silent": got.group(1) is None, "always": [x for x in (got.group(1) or "").split(",") if x],
                                   "now": [x for x in got.group(2).split(",") if x], "n": int(got.group(3))}
                if re.fullmatch(r"([a-z0-9.-]{1,72}:[A-Za-z0-9_-]{16},)*\.", has):       # (without its end: cut off, or a script from before)
                    tang_said[ring].update(keys=dict(x.split(":") for x in has.split(",")[:-1]), at=here_now)
        elif key == "tang_keys":
            ring, _, prints = value.partition(" ")
            if re.fullmatch(r"[a-z0-9-]+", ring):
                tang_keys[ring] = [p for p in prints.split(",") if re.fullmatch(r"[A-Za-z0-9_-]{20,}", p)]
        elif key == "master_away":
            ip, _, age = value.partition(" ")
            if re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", ip) and age.isdigit() and len(masters_away) < 2:
                masters_away.append({"address": ip, "at": here_now - int(age)})
        elif key == "masters_link":
            m = re.fullmatch(r"([0-9]{1,10}) ([0-9]{1,5}) ([A-Za-z0-9-]{1,63})", value)
            if m:
                masters_link = {"name": m.group(3), "port": int(m.group(2)), "at": here_now - int(m.group(1))}
        elif key == "vpn_firewall":
            age, _, what = value.partition(" ")
            words = what.split()
            if age.isdigit() and len(age) <= 10 and words:
                vpn_firewall = {"closed": words == ["closed"], "at": here_now - int(age),
                                "groups": [g for w in words if w.startswith("groups=") for g in w[7:].split(",") if g],
                                "links": [w for w in words if w in ("wg-fed", "wg-masters")],
                                "without": [p for w in words if w.startswith("without=") for p in w[8:].split(",") if p]}
        elif key == "backup_copy":
            name, _, at = value.partition(" ")
            copies.append({"server": name, "last": _int(at)})
        elif key == "backup_test":
            # TESTED PART ok|failed|untested FAILS SNAPSHOT-TIME IDS SERVER FILES BYTES restored|read whole|- [WHY]
            p = value.split(" ", 11)
            if len(p) >= 11 and p[0].isdigit() and p[2] in ("ok", "failed", "untested"):
                tests.append({"at": int(p[0]), "part": p[1], "ok": p[2] == "ok", "untested": p[2] == "untested",
                              "fails": _int(p[3]), "snapshot": _int(p[4]),
                              "ids": [] if p[5] == "-" else p[5].split(","), "server": "" if p[6] == "-" else p[6],
                              "files": _int(p[7]), "bytes": _int(p[8]), "read": p[9] == "read", "dump": p[10] == "whole",
                              "why": p[11].strip() if len(p) > 11 else ""})
        elif key == "backup_repo":
            parts = value.split()
            if len(parts) == 4:
                repos.append({"client": parts[0], "kib": _int(parts[1]), "snapshots": _int(parts[2]), "week_kib": _int(parts[3])})
        elif key == "onion_check":
            parts = value.split()
            if len(parts) == 4 and parts[1].endswith(".onion"):
                onion.append({"service": parts[0], "address": parts[1], "code": parts[2], "ok": parts[2] != "000",
                              "at": _int(parts[3])})
        elif key == "opened":
            name, _, what = value.partition(" ")
            words = what.split()
            opened[name] = None if not words else [w for w in words if w != "-"]
        elif key in ("link_info", "alias_cert"):
            pass                    # (linkinfo: the control node takes them from the report)
        elif key == "partner_master":
            name, _, master = value.partition(" ")
            if master.strip():
                partner_masters[name] = master.strip()
        elif key == "certificate":
            name, _, expires = value.partition(" ")
            certificates.append({"name": name, "expires": _int(expires)})
        elif key == "vip":
            a, _sp, st = value.partition(" ")
            if a and st.strip() in ("holds", "waits"):
                raw_vip = {"address": a, "holds": st.strip() == "holds"}
                out_extra["vip"] = raw_vip
        elif key == "restarts":
            name, _sp, n = value.partition(" ")
            if n.strip().isdigit() and int(n) > 0:
                restarts[name] = int(n)
        elif key == "runbook":
            t, _sp, what = value.partition(" ")
            if t.isdigit() and what.strip():
                acted.append({"at": int(t), "what": what.strip()})
        elif key == "firmware":       # an update fwupd offers: ID|PLUGIN|RESTART|ITS VERSION|THE NEWEST|NAME (firmware.py)
            u = firmware.parse_line(value)
            if u and len(firmware_found) < 20:
                firmware_found.append(u)
        elif key == "silenced":     # NAME SINCE MESSAGE (kiwi-stack's ks_silence): the file is the machine's, the words are shown
            p = value.split(" ", 2)
            if (len(p) == 3 and _SILENCED_NAME.fullmatch(p[0]) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", p[1])
                    and p[2].strip() and len(silenced) < SILENCED_MOST):
                said = " ".join(p[2].split())
                silenced.append({"name": p[0], "since": p[1], "message": said if len(said) <= 160 else said[:159].rstrip() + "…"})
        elif key == "standby_pause":            # (before the part's own line) how long it stood still for its replica, in ms
            p = value.split()
            if len(p) == 2 and p[1].isdigit():
                stood[p[0]] = int(p[1])
        elif key == "standby_half":             # (before the part's own line) its database was cut off while it was written
            half.add(value.strip())
        elif key == "standby_files":            # (before the part's own line) PART WHEN [database]: a copy of its files was cut off
            p = value.split()
            if len(p) in (2, 3) and p[1].isdigit():
                files[p[0]] = (int(p[1]), len(p) == 3)
        elif key == "standby_kept":             # PART WHEN PATH: what it held itself before it kept the part ready
            p = value.split(" ", 2)
            if len(p) == 3 and p[1].isdigit() and p[2].startswith("/") and len(own_data) < 20:
                own_data.append({"part": p[0], "at": int(p[1]), "path": p[2].strip()[:300]})
        elif key == "standby_has":              # PART HOSTNAME: taken over from a machine that was away
            p = value.split()
            if len(p) == 2:
                took.append({"part": p[0], "from": p[1]})
        elif key == "gate":                     # PART open|closed STANDBY CONTAINER...: may it run here since the last boot?
            p = value.split()
            if len(p) >= 4 and p[1] in ("open", "closed"):
                gate.append({"part": p[0], "waits": p[1] == "closed", "standby": p[2], "containers": p[3:]})
        elif key == "standby":
            p = value.split(" ", 2)
            if len(p) >= 2 and p[1].lstrip("-").isdigit():
                kept.append({"part": p[0], "age": int(p[1]) if int(p[1]) >= 0 else None, "said": (p[2] if len(p) > 2 else "").strip(),
                             "pause": stood.get(p[0], 0), **({"half": True} if p[0] in half else {}),
                             **({"files": files[p[0]][0], "newer": files[p[0]][1]} if p[0] in files else {})})
        else:
            raw[key] = value.strip()
    services = []

    def entry(name, state, c):
        status = c[2] if c else ""
        health = _HEALTH.search(status)
        return {"name": name, "state": state, "running": state in RUNNING, "status": status,
                "image": c[3] if c else "", "health": health.group(1) if health else "", "asleep": state == "sleeping"}
    for name, state in units:
        services.append(dict(entry(name, state, containers.pop(name, None)), stack=True))
    for name, c in sorted(containers.items()):     # started by hand: shown, never counted as missing
        services.append(dict(entry(name, c[1], c), stack=False))
    mem = [_int(x) for x in raw.get("mem", "").split()]
    load = raw.get("load", "").split()
    peers = [_int(x) for x in raw.get("peers", "").split()]
    remote_now = _int(raw.get("now"))
    out = {
        "applied": raw.get("applied", ""),
        "role_failed": raw.get("role_failed", ""),
        **({"volume_left": volumeleft.read(left)} if left else {}),
        "asks": applyask.raw_read("\n".join(asked + ["apply_asks_by=" + raw.get("apply_asks_by", "")])),
        "os": raw.get("os", ""),
        "box": raw.get("box", ""),
        "mac": raw.get("mac", ""),
        **({"near": near} if near else {}),     # how it reaches the machines at its site (docs/design/one-address.md)
        **({"masters_away": masters_away} if masters_away else {}),
        **({"masters_link": masters_link} if masters_link else {}),
        **({"vpn_firewall": vpn_firewall} if vpn_firewall else {}),
        "place": raw.get("place", "")[:16],     # its router's card, summed (machtable.where)
        "lan": _private(raw.get("lan", "")),    # its address on its LAN, a private one (cli.lan_seen)
        "wolcards": raw.get("wolcards", "")[:400],      # the default route's card, then its other wired ones: "enp7s0;eno1 0 - g pumbg"
        "wol": raw.get("wol", "")[:40],         # that card's Wake-on-LAN: "g pumbg" (now, supported), "wifi" (wake.heard)
        "here": raw.get("here", "")[:16],       # its own card, summed: the router of what stands behind it
        # (and its router's card unsummed, from a machine without the agent: place_from_raw sums it and drops it)
        **({"gwmac": raw["gwmac"][:17]} if raw.get("gwmac") else {}),
        "kernel": raw.get("kernel", ""),
        "uptime": _int(raw.get("uptime")),
        "load": [float(x) for x in load] if len(load) == 3 else [],
        "cpus": _int(raw.get("cpus")),
        "memory": {"total": mem[0], "available": mem[1]} if len(mem) == 2 else {},
        "disks": list(disks.values()),
        "clock_synced": raw.get("clock") == "yes",
        **({"os_held": int(local_now if local_now is not None else time.time()) - int(raw["os_held"])}     # when, by this computer's clock
           if str(raw.get("os_held") or "").isdigit() else {}),
        # the clock was set back (when, by how many seconds); packets were cut into pieces (when, how many)
        "clock_back": _pair(raw.get("clock_back"), "by", local_now if local_now is not None else time.time()),
        "fragmented": _pair(raw.get("fragmented"), "count", local_now if local_now is not None else time.time()),
        "kernel_stuck": _pair(raw.get("kernel_stuck"), "count", local_now if local_now is not None else time.time()),
        "skew": remote_now - int(local_now if local_now is not None else time.time()) if remote_now else 0,
        "reboot": raw.get("reboot") == "yes",
        "reboot_age": int(raw["reboot_age"]) if str(raw.get("reboot_age") or "").isdigit() else None,
        # its apps' last update did not finish: when it was postponed (a registry away), the images it missed
        "update_postponed": raw.get("update_postponed") or "",
        "update_missed": (raw.get("update_missed") or "").split(),
        # what its updates found: a container that went back to its earlier image, or is not well on its new one
        "went_back": went_back_of(raw.get("went_back")),
        # a game server asleep whose stop ended with an error code of its own is no failure (Zandronum)
        "failed_units": [u for u in raw.get("failed", "").split() if not _HEALTHCHECK_UNIT.match(u) and not _SESSION_UNIT.match(u)
                         and u[:-len(".service")] not in {s["name"] for s in services if s["asleep"]}
                         and not (u == "bootloader-update.service" and raw.get("secureboot_ca") == "missing")],
        # its own problem below, with the way out, not a bare failed unit
        "secureboot_ca_missing": raw.get("secureboot_ca") == "missing",
        # kiwi's own units on the machine (the update, the runbook, the role): name, active, sub
        "kiwi_units": [{"name": u.split(":")[0][:-len(".service")], "active": u.split(":")[1], "sub": u.split(":")[2]}
                       for u in raw.get("kiwi_units", "").split() if u.count(":") == 2 and u.split(":")[0].endswith(".service")
                       and u.split(":")[0] not in ("kiwi-firmware-look.service", "kiwi-image-look.service")],     # (looks, for a moment)
        "runtime": raw.get("runtime", ""),
        # a master: what each linked network opens to this one ({name: [names]}; None: it does not say)
        "opened": opened,
        "partner_masters": partner_masters,     # and the name of each one's master
        "services": services,
        "kept_down": [s["name"] for s in services if s["name"] in raw.get("backup_kept_down", "").split() and not s["running"]],
        "running": sum(1 for s in services if s["stack"] and s["running"]),
        "expected": sum(1 for s in services if s["stack"] and not s["asleep"]),     # asleep: not missing
        "asleep": [s["name"] for s in services if s["asleep"]],
    }
    if re.fullmatch(r"seed( [0-9a-f]{6,64})+", raw.get("seeds", "").strip()):
        out["seeds"] = raw["seeds"].split()[1:]
    if "backup" in raw:
        last = _int(raw["backup"])
        out["backup"] = {"last": last, "age": remote_now - last if last and remote_now else None,
                         "held": raw.get("backup_held", "").replace("backup: ", "", 1),
                         "not_back": [x for x in raw.get("backup_not_back", "").split() if re.fullmatch(r"[a-z0-9-]+", x)],       # kept down: their restore broke off
                         # [app, setting, waits | unknown]: the service secrets that a restored app has not taken
                         "not_set": [x.split(".") for x in raw.get("backup_not_set", "").split()
                                     if re.fullmatch(r"[a-z0-9-]+\.[a-z0-9_]+\.(waits|unknown)", x)],
                         "copies": [dict(c, age=remote_now - c["last"] if c["last"] and remote_now else None) for c in copies]}
        if tests:
            out["backup"]["tests"] = [dict(t, age=remote_now - t["at"] if remote_now else None) for t in tests]
        if raw.get("backup_test_on") in ("yes", "no"):
            out["backup"]["test_on"] = raw["backup_test_on"] == "yes"
        missed = raw.get("backup_test_missed", "").split()
        if len(missed) == 2 and missed[0].isdigit() and missed[1] in ("waited", "stopped") and remote_now:
            out["backup"]["test_missed"] = {"age": remote_now - int(missed[0]), "how": missed[1]}
    store = raw.get("backup_store", "").split()
    if len(store) == 2:
        out["backup_store"] = {"mount": store[0], "free_kib": _int(store[1]), "repos": repos}
        if raw.get("backup_offsite", "").isdigit():
            last = int(raw["backup_offsite"])
            out["backup_store"]["offsite"] = {"last": last, "age": remote_now - last if last and remote_now else None}
            run = offsite_run(raw.get("backup_offsite_state", ""))
            if run:
                out["backup_store"]["offsite"]["run"] = run
    if onion:
        out["onion"] = onion
    if remote_now and _int(raw.get("ca_expires")):
        out["ca_left"] = _int(raw["ca_expires"]) - remote_now
    if certificates:
        out["certificates"] = [dict(c, left=c["expires"] - remote_now) for c in certificates if c["expires"] and remote_now]
    if kept:            # (copied: when its copying began, by the clock here, as every other time it is compared with)
        out["standby"] = [dict(k, **({"copied": here_now - k["age"]} if remote_now and k["age"] is not None else {}),
                               **({"files": here_now - (remote_now - k["files"])} if remote_now and k.get("files") else {})) for k in kept]
    if gate:
        out["gate"] = gate
    if took:
        out["standby_has"] = took
    if own_data:
        out["standby_kept"] = own_data
    if acted:
        out["runbook"] = acted
    if restarts:
        out["restarts"] = restarts
    out.update(out_extra)
    if raw.get("banned", "").isdigit():
        out["banned"] = int(raw["banned"])
    held = raw.get("restart_held", "").split(" ", 1)
    if held[0].isdigit():               # its window's restart was held back (targets.window_restart_sh): when, by whom
        out["restart_held"] = {"age": remote_now - int(held[0]) if remote_now else None,
                               "who": (held[1] if len(held) > 1 else "").strip()[:120]}
    image = osimage.of(raw, local_now if local_now is not None else time.time())
    if image:                           # it runs from RAM: its OS image, how old it is, a newer one (osimage.py)
        out["image"] = image
    if raw.get("fwupd") == "yes":       # fwupd is there: the firmware updates it offers (firmware.py), maybe none
        out["fwupd"] = True
        out["firmware"] = firmware_found
        # what restarts it after an install: its window (and only while its rings answer), its key, or nothing
        out["firmware_restart"] = raw.get("firmware_restart", "")[:20]
    if raw.get("ipv6_beside") == "yes":     # a site's gateway: the site's router advertises IPv6
        out["ipv6_beside"] = True
    if _int(raw.get("plaindata")):
        out["plain_data_disks"] = _int(raw["plaindata"])
    if raw.get("luks"):
        out["encryption"] = (raw["luks"] if raw["luks"] in ("none", "ram")
                             else ("bound" if _int(raw["luks"]) else "key"))
    booted = bootopen.boot_of(raw.get("boot_took"), raw.get("boot_log"), boot_lines, raw.get("boot_clevis"), _int(raw.get("uptime")),
                              local_now if local_now is not None else time.time())
    if booted:                          # who opened its disk at this start, as far as it knows (Control.opened)
        out["boot"] = booted
    if tang_opened and remote_now:      # by this computer's clock
        out["tang_opened"] = [{"ring": n, "at": int(local_now if local_now is not None else time.time()) - (remote_now - t)}
                              for n, t in tang_opened]
    out.update(selfunlock.said(raw, remote_now, int(local_now if local_now is not None else time.time())))
    area = luks.metadata_bytes(raw.get("luks_metadata_size"))
    if area:
        out["luks_metadata_size"] = area
    if "luks_tang" in raw:              # the Tang servers it is bound to, as its boot system asks them (Control.bind_tick)
        out["tang_urls"] = raw["luks_tang"].split()[:20]
    if raw.get("datadisks"):            # its data disks as it has them now: [{at, state, way}]
        out["data_disks"] = data_disks_of(raw["datadisks"], raw.get("datadetails"))
        place = lambda at: config.same_place(at).rstrip("/") + "/"
        under = [d for d in out["data_disks"] if place(raw.get("stack_dir") or "-").startswith(place(d["at"]))]
        if under:                       # (a disk mounted on another: the lower one)
            out["stack_units"] = raw.get("stack_units", "").split()[:200]
            max(under, key=lambda d: len(place(d["at"])))["stack"] = "backup" if "kn-backup.service" in out["stack_units"] else "yes"
    if raw.get("blockdevs"):            # (not "disks": that is its filesystems and how full they are)
        out["drives"] = disks_of(raw["blockdevs"], bypath, None, by_id(byid_pairs))
        # its SD cards and USB drives, and what card.py makes of each (Write card…, backlog 542); the network's own disks
        # are refused where they are listed (card.known_names), and a write looks at the drive again before its first byte
        links = {}
        for name, dev in byid_pairs:
            links.setdefault(dev, []).append(name)
        try:
            text = card.generations(raw["blockdevs"], cardseq, raw.get("card_python"))
            disks = {d.get("name"): d for d in json.loads(text).get("blockdevices") or []}
        except (ValueError, KeyError, TypeError, AttributeError):
            text, disks = raw["blockdevs"], {}
        for drive in out["drives"]:     # (every name of each partition: holds is for the page, cut at 32)
            if drive["name"] in disk_health:
                reading = diskhealth.reading(disk_health[drive["name"]])
                if reading:
                    drive["health"] = reading
            if drive["is"] in ("system", "data") and drive["name"] in disks:
                drive["aliases"] = card.report_aliases(drive["is"], disks[drive["name"]], links)
        out["cards"] = card.drives(text, links)
    if raw.get("engine_rings"):         # ok, bound AT, or waits WHY: its agent and the Tang servers its pieces name
        out["rings_bind"] = raw["engine_rings"].strip()[:300]
    if raw.get("swap"):                 # ok, or "plain WHERE": memory can land on a disk in the clear there
        out["swap"] = raw["swap"][:200]
    if raw.get("vpn"):
        container = next((s for s in services if s["name"] == raw["vpn"]), None)
        out["tunnel"] = {"container": raw["vpn"], "running": bool(container and container["running"]),
                         "mtu": _int(raw.get("tunnel")), "forward": raw.get("forward") == "1"}
    if len(peers) == 2:
        out["peers"] = {"total": peers[0], "recent": peers[1]}
    if "peers" in raw or handshakes or addresses or "vpn_failed" in raw:
        valid = re.fullmatch(r"[0-9]+\s+[0-9]+", raw.get("peers", "")) and peers[1] <= peers[0] and "vpn_failed" not in raw
        running = vpn_peers(handshakes, addresses, peers[0]) if valid else None
        if running is None:
            out["vpn_error"] = VPN_FAILED
        else:
            out["vpn_peers"] = running
    if tang_keys:
        out["tang_keys"] = tang_keys
    if tang_said:
        out["tang_said"] = tang_said
    if tang_asks:
        out["tang_asks"], out["tang_asks_at"] = sorted(tang_asks)[:50], tang_at
    if silenced:
        out["silenced"] = silenced
    if raw.get("ai_models") or raw.get("ai_said"):     # its local AI's models and its load after a start (backlog 41)
        out["ai"] = ai_of(raw.get("ai_models"), raw.get("ai_said"), remote_now)
    return out


# what a person can do about each kind of problem: with it in the app, on the page and in messages
HINTS = {
    "disk-password": luks.ADVICE,
    "unreachable": "Is it on and on the network? Look at its screen or reboot it.",
    "locked": "Its disk waits for its LUKS password, or for the Tang servers it is bound to.",
    "boot-key": "Its boot system shows an SSH key the network has not on record: installed anew, or another machine at its "
                "address. Its LUKS password is not sent there until its key is checked.",
    "new-address": "It dials a master from an address that is not known, as after a power cut. Compare it before you allow it.",
    "new-addresses": "Its key is used at several addresses at once: its disk may have been copied. Allow none that you cannot place.",
    "elsewhere": "A machine of its place is on the VPN from another address: it was taken away, or that machine stands elsewhere.",
    "rebuilt": "When it is installed and on, unlock its disk if it is encrypted, then apply it.",
    "backup-waits": "It stays on the version it runs. Repair the backup and apply again, or update without one.",
    "which-data": "The container runtime changes, and the new one has data of the same apps. What you do not choose is kept.",
    "role-failed": "The output of its last apply says where it stopped (its Details). Apply it again.",
    "not-applied": "Apply it.",
    "one-admin-device": "Once it is lost, only the recovery key opens the closed secret store. A second phone or computer opens it too.",
    "service": "Restart it; its log says why it stopped.",
    "unhealthy": "Its log says why; a restart often helps.",
    "tunnel": "Apply the machine. If it stays, read the VPN client's log.",
    "master-away": "The master answers others. Check the router at this machine: its firewall may drop the VPN's UDP packets to that master.",
    "vpn-firewall": "An apply writes the rules anew. The VPN server's log names the refused rule.",
    "master-link": "Both masters answer, but not each other. Open the UDP port in the firewall of the provider or router in front of one of the two. "
                   "Without the link, a machine that reaches one master only is unreachable through the other one.",
    "secureboot-ca": "The firmware updater fwupd brings the certificate: its update of the Secure Boot Signature "
                     "Database, installed on the machine, then a reboot. A firmware (BIOS) update does too. It adds "
                     "the 2023 certificate and keeps the 2011 one. When fwupd's write is refused (Permission denied), "
                     "the firmware takes changes signed by its maker only (its KEK has no Microsoft key, an ASUS "
                     "board, 23 Nov 2026): in its setup, Secure Boot, Key Management, Restore Factory Keys after a "
                     "BIOS update, or append the certificate to db from a USB stick.",
    "restart-held": "Try Reboot again once the machine is ready.",
    "restart-held-backup": "The next window does not wait for backups. To reboot sooner, choose Reboot when the backup finishes.",
    "restart-held-master": "One of two masters stays up. It reboots in its next window, also without the other one once that is away for two days.",
    "restart-held-standby": "Check the connection to the warm standby or the control node and try Reboot again.",
    "os-held": "Apps that ran before the update did not run in the new OS image: its runbook asked to go back (its Log says which). "
               "It takes OS updates again on that day.",
    "self-unlock-stuck": "It tries again every minute. Off removes the key slot; the machine's log says why it stays.",
    "reboot-waits": "Its maintenance window did not reboot it. Reboot it when it suits; its Details say what held it.",
    "image-waits": "It starts from the same OS image every time. Make its install media again and start it from them.",
    "image-failed": "It went back to its OS image from before. Update tries the newer one again.",
    "failed-units": "Their log and a restart are with the machine's systemd units.",
    "update-missed": "Its containers keep running on the images they have. The machine tries again by itself; "
                     "Update network does it now.",
    "went-back": "Next update tries newer versions. Try again after a fix.",
    "image-kept": "See its log. Go back: previous version. Keep: if it needs time.",
    "image-moved": "Restart now to roll back, else at the next reboot.",
    "crash-loop": "Its log says why it stops: a setting, a full disk or its data.",
    "kernel-stuck": "Reboot it. If it does not come back, switch it off and on. Its kernel log (dmesg) names the fault.",
    "disk-full": "Remove what is not needed there, or give the machine a bigger disk.",
    "disk-health": "Back up the disk now and replace it.",
    "backup-store-full": "Prune removes old backups; or give the backup server more space.",
    "offsite-full": "More space at the offsite host, or a larger Offsite space: the next night goes on.",
    "offsite-nearly-full": "More space at the offsite host, or a larger Offsite space, before the copy stops.",
    "offsite-behind": "A later Copy until or a higher Bandwidth limit, so that a night brings it all there.",
    "offsite-network": "It is tried again at the next copy. Its log says why it did not get there.",
    "memory": "Fewer apps on it, or more memory.",
    "clock": "Apply the machine: its time service is set up again.",
    "clock-back": "It passes automatically at the time named. Sooner: restart the VPN at the other end (the master's VPN server, or this machine's VPN client).",
    "backups-held": "What holds them is said with its backups: restore them, or back up without restoring.",
    "restore-broke": "Only a part of its data came back, so it was not started. Nothing of it is backed up until then.",
    "restore-secrets": "Its database or admin still has a password from its backup. Its next backup tries again to set the one shown here.",
    "restore-unknown": "Its restore brought back a password the network never had. Set the one shown here in the app and back it up, or rotate the service secrets.",
    "newer-secrets": "This network was restored from an older backup. Rotate the service secrets: every machine then has the same ones.",
    "backup-none": "Check that the backup server is reachable.",
    "backup-old": "Check that the backup server is reachable.",
    "copy-old": "Check that this backup server is reachable; the next backup goes there again.",
    "restore-test": "Its backups may not restore that app. An app whose test failed once is tested again the next day.",
    "ca-certificate": "In Rotate keys, start the change while machines still trust the old CA.",
    "certificate": "Apply the machine to renew it. A public name: its DNS record must point at the master.",
    "standby-old": "Check that the machine that runs the app is reachable; its next apply sets up fetching the replica again.",
    "standby-waits": "It starts when its standby or the control node says that it runs nowhere else. Start anyway: only if you know that.",
    "disk-plain": "Whoever takes its disk can read its passwords and keys. Install it again with an encrypted disk, or mute "
                  "this warning.",
    "data-disk-plain": "Its data disk is encrypted when it is set up again empty, or mute this warning.",
    "swap-plain": "Put its swap on the encrypted disk, use zram, or turn swap off; or mute this warning.",
    "erased": "Its disks have no LUKS keys any more. It is still in the network: Remove takes it out.",
    "erase-sent": "It was told to erase its disks, and did not confirm it.",
    "erase-part": "Its provider's part of the erase is not done: its server snapshots there can still hold its disks as they were.",
    "erase-kept": "Its system disk has no LUKS keys any more. A data disk of it may still have them: erase that disk yourself. Remove takes it out.",
    "rings-bind": "Apply it: the control node binds its disk with its LUKS password.",
}
# What a person can do about a problem, beside the hint: [{label, page, app, run}]. `page`: a
# page of the control page; `app`: the app's own action for it; `run`: a job for this machine
# (the page's /run, the app's command). One table for the page, the app and the phone.
_BREAKS = {"label": "Recovery plan", "page": "/recovery", "app": "recovery"}
_UNLOCK = {"label": "Unlock disk", "run": "unlock"}
_RINGS = {"label": "Disk unlock", "page": "/unlock", "app": "unlock-picture"}
_BACKUPS = {"label": "Backups", "page": "/backups", "app": "backups"}
# fwupd's firmware updates on the machine (firmware.py): with the Secure Boot problem only while fwupd offers
# the update of its signature database; the page and the app ask first, with the updates and what restarts
FIRMWARE = {"label": "Install firmware updates", "run": "firmware"}
SECUREBOOT_OFFERED = ("fwupd, the firmware updater, offers the certificate: its update of the Secure Boot Signature "
                      "Database. Install firmware updates on its page, then a reboot. " + HINTS["secureboot-ca"].split(
                          "then a reboot. ", 1)[1])
# `do`: what the button does in kiwiserver.ui's words ({host} the machine, {target} the container): Kiwi Server and the
# control page draw it as a button (the UX review of 8 Dec 2026: a hint names no place a person has to walk to); an
# entry with `do` only is the shared places' alone
_BACK_UP = {"label": "Back up now", "do": "backup-now:{host}"}
_ITS_BACKUPS = {"label": "Its backups", "do": "/hosts/{host}?tab=backups"}
_OFFSITE_SET = {"label": "Offsite copy", "do": "/hosts/{host}?tab=settings&section=mod:backup-server"}
_CONTAINERS = {"label": "Containers", "do": "/hosts/{host}?tab=services#containers"}
ACTIONS = {
    # an app kept down on half of its data ({target}: the app): from its backup again, or on what is there (backlog 251)
    "restore-broke": [{"label": "Restore again", "do": "restore-app:{target}:{host}",
                       "ask": ["Restore {who} again?", "Its newest backup replaces what is there now, then {who} starts.", "Restore"]},
                      {"label": "Start anyway", "do": "start-anyway:{target}:{host}",
                       "ask": ["Start {who} on half of its data?", "Files that did not come back are missing. Computers and phones that sync "
                                                                   "with it may delete theirs too.", "Start anyway"]},
                      dict(_ITS_BACKUPS, more=True)],
    "restore-secrets": [_BACK_UP],
    "restore-unknown": [_BACK_UP, {"label": "Rotate keys", "do": "lost"}],
    "newer-secrets": [{"label": "Rotate keys", "do": "lost"}],
    "unreachable": [_BREAKS],
    "service": [{"label": "Restart", "do": "container:restart:{target}:{host}"}, {"label": "Log", "do": "container:logs:{target}:{host}"}],
    "unhealthy": [{"label": "Restart", "do": "container:restart:{target}:{host}"}, {"label": "Log", "do": "container:logs:{target}:{host}"}],
    "crash-loop": [_CONTAINERS], "failed-units": [_CONTAINERS], "update-missed": [],
    # what its updates found (went_back_of): kiwi-stack update --go-back or --forget on the machine, asked first
    # (the first is the row's button; those marked `more` are under the row's ⋮: ui.problem_menu)
    "went-back": [{"label": "Try again…", "do": "container:forget:{target}:{host}",
                   "ask": ["Try the new version of {who} again?", "The next update of {host} starts {who} on the newest "
                                                                  "version.", "Try again"]}],
    "image-kept": [{"label": "Go back…", "do": "container:go-back:{target}:{host}",
                    "ask": ["Go back to the earlier version of {who}?", "{host} restarts {who} on the version it had "
                                                                        "before its update.", "Go back"]},
                   # (only while it runs on the new version: it lets the earlier one go, the one way back; assess)
                   {"label": "Keep new version…", "do": "container:forget:{target}:{host}", "more": True, "keep": True,
                    "ask": ["Keep the new version of {who}?", "{host} lets go of the earlier version; the next update "
                                                              "takes the newest one.", "Keep"]},
                   {"label": "Restart", "do": "container:restart:{target}:{host}", "more": True},
                   {"label": "Log", "do": "container:logs:{target}:{host}", "more": True}],
    "image-moved": [{"label": "Restart", "do": "container:restart:{target}:{host}"}],
    # an app with a warm standby after a restart, and nobody says that it still runs here (partstandby.py, "Never twice")
    "standby-waits": [{"label": "Start anyway…", "do": "container:start-anyway:{target}:{host}",
                       "ask": ["Start {who} on {host} anyway?", "Only if it does not run on its warm standby. If it runs on both, the "
                                                                 "changes of one are lost.", "Start"]}],
    "restart-held": [{"label": "Reboot…", "do": "machine:reboot:{host}"}],
    "self-unlock-stuck": [{"label": "Turn off", "do": "run:self-unlock-off:{host}"}],
    "restart-held-backup": [{"label": "Reboot…", "do": "machine:reboot:{host}"}],
    "restart-held-master": [{"label": "Reboot…", "do": "machine:reboot:{host}"}],
    "restart-held-standby": [{"label": "Reboot…", "do": "machine:reboot:{host}"}],
    "reboot-waits": [{"label": "Reboot…", "do": "machine:reboot:{host}"}],
    "image-failed": [{"label": "Update…", "do": "machine:update:{host}"}],     # (image-waits too, where Update can: renew.told)
    "kernel-stuck": [{"label": "Reboot…", "do": "machine:reboot:{host}"}],
    "locked": [_UNLOCK, _RINGS, _BREAKS],
    "data-disk": [dict(_UNLOCK, at="data", do="unlock-data:{host}")],
    "boot-key": [_BREAKS],
    "new-address": [{"label": "New address…", "do": "machine:new-address:{host}"}, _BREAKS],
    "new-addresses": [{"label": "New address…", "do": "machine:new-address:{host}"}, _BREAKS],
    "elsewhere": [{"label": "New address…", "do": "machine:new-address:{host}"}, _BREAKS],
    "erased": [{"label": "Remove…", "do": "machine:remove:{host}"}],
    "erase-sent": [{"label": "Remove…", "do": "machine:remove:{host}"}],
    "erase-part": [{"label": "Remove…", "do": "machine:remove:{host}"}],
    "erase-kept": [{"label": "Remove…", "do": "machine:remove:{host}"}],
    "rebuilt": [_UNLOCK, _RINGS, _BREAKS],
    "role-failed": [{"label": "Apply", "run": "apply"}],
    "rings-bind": [{"label": "Apply", "run": "apply"}],
    "not-applied": [{"label": "Apply", "run": "apply"}],
    # what an apply asked (applyask.py; {target}: the whole answer): one for one apply, asked first
    "backup-waits": [{"label": "Update without backup…", "do": "answer:{target}:{host}",
                      "ask": ["Update {who} without a backup?", "{who} on {host} gets its new version now. Its data has no copy from right before.",
                              "Update"]}],
    "which-data": [{"label": "Choose data…", "do": "choose-data:{host}"}],
    "one-admin-device": [{"label": "Controllers", "page": "/controllers", "app": "controllers"}],
    "tunnel": [{"label": "Apply", "run": "apply"}],
    "clock": [{"label": "Apply", "run": "apply"}],
    "ca-certificate": [{"label": "Rotate keys", "do": "lost"}],
    "certificate": [{"label": "Apply", "run": "apply"}],
    "backups-held": [_ITS_BACKUPS, _BACKUPS], "backup-none": [_BACK_UP, _BACKUPS], "backup-old": [_BACK_UP, _BACKUPS],
    "backup-store-full": [{"label": "Prune now…", "do": "prune:{host}"}, _BACKUPS], "copy-old": [_BACK_UP],
    "offsite-full": [_OFFSITE_SET], "offsite-nearly-full": [_OFFSITE_SET], "offsite-behind": [_OFFSITE_SET], "offsite-network": [_OFFSITE_SET],
    "restore-test": [_BREAKS, _BACKUPS],
}


def actions(key):
    return [dict(a) for a in ACTIONS.get(key or "", [])]


# the warnings a machine may leave out (its setting `quiet`): never one that says something is broken
REBOOT_WAITS = 14 * 86400      # an update that has waited this long for a reboot is a warning, not a note

QUIETABLE = {"disk-plain": "Disk not encrypted", "data-disk-plain": "A data disk is not encrypted",
             "data-disk": "A data disk is locked, missing or not mounted",
             "swap-plain": "Swap in the clear",
             "clock": "The clock", "memory": "Little free memory", "failed-units": "Failed systemd units",
             "update-missed": "Apps not updated", "crash-loop": "A container that does not stay up",
             "unhealthy": "A container reports unhealthy", "not-applied": "No role applied yet",
             "reboot-waits": "An update waits for a reboot", "image-waits": "A newer OS image is out",
             "image-failed": "An OS image did not work", "master-away": "A master it does not reach",
             "vpn-firewall": "Firewall rules of the VPN were refused", "master-link": "No link to the other master",
             "one-admin-device": "Only one admin device",
             "no-backup": "Its data is not backed up"}      # (Overview's row, no problem of the machine: ui.unbacked_part)
# ... and that no phone gets a message about: nothing happened, it stands on the pages until somebody acts or mutes it
UNTOLD = ("one-admin-device",)
MASTER_AWAY = 300              # seconds without an answer from one of two masters before it is said: longer than its restart


CRASH_LOOP = 3       # restarts in ten minutes that make a crash loop
# the backup jobs a window's restart waits for (targets.BACKUP_JOBS), as a person says them
BACKUP_JOBS = {"kn-backup.service": "its backup", "kn-backup-test.service": "its restore test", "offsite": "its offsite copy"}


# What a problem is called and the line under it: two texts, each written for its place, never one cut in two (the owner,
# 22 Dec 2026). The title three words at most, the line one fact; {who}: the app or container. `text` is the sentence of
# the command line and of messages.
WORDS = {
    "disk-password": ("LUKS password", "The saved one does not open the disk"),
    "unreachable": ("Unreachable", "Check power and network"),
    "locked": ("Waits for unlock", "Its disk is locked"),
    "boot-key": ("Unknown boot key", "Check it before you unlock the disk"),
    "new-address": ("New address", "Waits for unlock: allow its address first"),
    "new-addresses": ("Several addresses", "Its disk may have been copied"),
    "elsewhere": ("Unknown address", "It waits for unlock, not at its site's address"),
    "role-failed": ("Apply failed", "Its last apply stopped half way"),
    "backup-waits": ("{who} not updated", "The backup before its new version failed"),
    "which-data": ("Apply stopped", "Docker and Podman both have data of {who}"),
    "vpn-peers": ("VPN peer check failed", "Check the VPN server"),
    "not-applied": ("Not applied yet", "Apply sets it up"),
    "one-admin-device": ("One admin device", "Add a second phone or computer"),
    "service": ("{who} stopped", "Its container does not run"),
    "unhealthy": ("{who} unhealthy", "Its health check fails"),
    "tunnel": ("No VPN tunnel", "Its VPN client has no connection"),
    "master-away": ("{who} unreachable", "The VPN goes through the other master"),
    "vpn-firewall": ("VPN partly closed", "Firewall rules were refused"),
    "master-link": ("Master link down", "Its UDP port has to be open at one of the two masters"),
    "failed-units": ("Failed units", ""),
    "update-missed": ("Apps not updated", "Tried again in 6 h"),
    "went-back": ("{who} rolled back", "The update failed"),
    "image-kept": ("{who} update failed", "The earlier version is kept"),
    "image-moved": ("{who} rolls back", "At its next restart"),
    "secureboot-ca": ("Secure Boot certificate", "Microsoft's 2023 certificate is missing"),
    "crash-loop": ("Crash loop", ""),
    "kernel-stuck": ("Kernel stuck", ""),
    "disk-full": ("Disk almost full", ""),
    "disk-health": ("{who} · Replace it", ""),
    "backup-store-full": ("Backup space low", ""),
    "offsite-full": ("Offsite host full", ""),
    "offsite-nearly-full": ("Offsite host almost full", ""),
    "offsite-behind": ("Offsite copy behind", ""),
    "offsite-network": ("Network backup not offsite", ""),
    "memory": ("Memory low", ""),
    "clock": ("Clock not synchronised", "Its time service gets no answer"),
    "clock-back": ("Clock set back", ""),
    "restart-held": ("Reboot postponed", "It waits for the next maintenance window"),
    "restart-held-backup": ("Reboot postponed", ""),
    "restart-held-master": ("Reboot postponed", ""),
    "restart-held-standby": ("Reboot postponed", "Warm standby and control node silent"),
    "os-held": ("OS update failed", ""),
    "self-unlock-stuck": ("Self-unlock still on", "Its TPM still unlocks the disk"),
    "reboot-waits": ("Reboot overdue", ""),
    "image-waits": ("Update overdue", ""),
    "image-failed": ("OS update failed", ""),
    "restore-broke": ("{who} stays down", "Its restore broke off"),
    "restore-secrets": ("{who}: older secrets", "Its restore brought them back"),
    "restore-unknown": ("{who}: unknown password", "Set the one shown here in the app"),
    "newer-secrets": ("Newer service secrets", "Rotate them: no apply works before"),
    "backups-held": ("Backups on hold", "Restore, or back up without restoring"),
    "backup-none": ("No backup yet", "None has succeeded so far"),
    "backup-old": ("Backup too old", ""),
    "copy-old": ("Copy too old", ""),
    "restore-test": ("Restore test failed", ""),
    "ca-certificate": ("CA certificate", ""),
    "certificate": ("Certificate expires", ""),
    "standby-old": ("Replica too old", ""),
    "standby-waits": ("{who} waits", "Standby and control node silent"),
    "disk-plain": ("Disk not encrypted", "Readable by whoever has it"),
    "data-disk-plain": ("Data disk unencrypted", "Readable by whoever takes it"),
    "data-disk": ("Data disk locked", ""),
    "swap-plain": ("Swap not encrypted", "Memory can land on the disk in the clear"),
    "rings-bind": ("Tang binding waits", "Not bound as its settings say yet"),
    "erased": ("Erased", "Remove it to finish"),        # (wipe.shown: an erase that was cut off)
    "erase-sent": ("Erase not confirmed", "Erase it again"),
    "erase-part": ("Erase not finished", "Erase it again"),
    "erase-kept": ("Disk not erased", "Erase it yourself, then remove it"),
    "rebuilt": ("Being installed", ""),             # (lifecycle.story's own words)
}


IPV6_BESIDE = ("Devices without the VPN send IPv6 by the site's router, not through the gateway: switch off IPv6 router "
               "advertisement on that router.")


def update_waits(f):
    """How long an OS update has been there without being in use (seconds): it waits for a reboot, or a newer OS image is out
    than the one the machine starts from (in RAM). 0: none waits."""
    image = f.get("image") or {}
    return max(f.get("reboot_age") or 0 if f.get("reboot") else 0, image.get("waits") or 0 if image.get("newer") else 0)


def _left_out(who):
    """(how many windows in a row, [(app, its standby's machine)], the check's exit status where it failed, else "") of a
    restart-held "standby N BEGIN APP:STANDBY..." or "standby N BEGIN failed STATUS" line (targets.WINDOW_RESTART)."""
    words = str(who).split()
    n = int(words[1]) if len(words) > 1 and words[1].isdigit() else 1
    if len(words) > 3 and words[3] == "failed":
        return n, [], words[4] if len(words) > 4 else "?"
    return n, [tuple(w.split(":", 1)) for w in words[3:] if ":" in w], ""


def _and_words(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""


def _for(seconds):
    """How long, in the largest whole unit: "3 days", "5 hours", ""."""
    if not isinstance(seconds, (int, float)) or seconds < 60:
        return ""
    s = int(seconds)
    return util.count(s // 86400, "day") if s >= 172800 else util.count(s // 3600, "hour") if s >= 5400 else util.count(s // 60, "minute")


def problem(level, text, key, line=None, who="", title=None, **more):
    """One problem: {level, key, text (a sentence), title, line, hint, actions}. `who`: the app or container it is about."""
    a, b = WORDS[key]
    return dict({"level": level, "text": text, "key": key, "title": title or a.format(who=who).strip(), "line": b if line is None else line,
                 "hint": HINTS.get(key, ""), "actions": actions(key)}, **more)


class Note(str):
    """A machine's note: a sentence (the command line, messages), and what the places show: a title, a line, an ⓘ.
    `shown` False: another part of the page says it already. `go`: where what it states is set (514 step 2); `quiet`:
    the key of a warning muted by the machine's setting `quiet` (its Unmute)."""

    def __new__(cls, text, title, line="", info="", shown=True, go="", quiet=""):
        n = str.__new__(cls, text)
        n.title, n.line, n.info, n.shown, n.go, n.quiet = title, line, info, shown, go, quiet
        return n


def details(notes):
    """The notes as rows of a machine's page: [{title, line, info}, with go and quiet where they have them]."""
    return [dict({"title": n.title, "line": n.line, "info": n.info}, **{k: v for k, v in (("go", n.go), ("quiet", n.quiet)) if v})
            for n in notes if isinstance(n, Note) and n.shown]


def listed(names, most=50):
    """Names in one line of at most `most` characters: all of them, or the first ones "and 3 more"."""
    names = [str(n) for n in names if n]
    for n in range(len(names), 0, -1):
        said = ", ".join(names[:n]) + (" and %d more" % (len(names) - n) if n < len(names) else "")
        if len(said) <= most:
            return said
    return str(len(names)) if names else ""


def volume_left_words(folders):
    return "Switching between Docker and Podman left %s (%s). %s %s." % (
        util.count(len(folders), "folder"), human(sum(f["kib"] for f in folders)),
        "The folder is" if len(folders) == 1 else "The folders are", applyask.names(f["path"] for f in folders))


def asked_of(asks):
    """What the last apply asked a person, as problems with their answer (applyask.py)."""
    out = []
    for b in (asks or {}).get("backup") or []:
        app, had = b["app"], applyask.parse(asks["had"])
        p = dict(problem("bad" if b["stops"] else "warn", "%s: the backup before its new version failed%s" % (
            app, ": " + b["why"] if b["why"] else ", and the apply stopped"), "backup-waits", who=app), who=app)
        p["target"] = applyask.spec(applyask.full(asks, dict(applyask.none(), without_backup=[app])))
        if b["stops"] and applyask.spec(had):         # (that apply had answers already: the next one stops there without them)
            title, body, yes = p["actions"][0]["ask"]
            p["actions"][0]["ask"] = [title, "%s As in the last apply: %s." % (body, applyask.said(had)), yes]
        out.append(p)
    if (asks or {}).get("data"):
        who = applyask.names([d["app"] for d in asks["data"]])
        out.append(dict(problem("bad", applyask.which_data(asks["data"]), "which-data", WORDS["which-data"][1].format(who=who)), who=who))
    return out


NO_BACKUPS = {"missing": "No backups until it is back.", "locked": "No backups until it is unlocked.",
              "unmounted": "No backups until it is mounted."}


def data_disk_problem(disk):
    from . import titles

    state = disk["state"]
    title = "Disk not mounted" if state == "unmounted" else "Data disk " + state
    at = config.same_place(disk["at"])      # (as its line in the settings says it: CoreOS reports /var/mnt/data)
    size = datadisk._size(disk["size"]) + " " if disk.get("size") else ""
    status = "not mounted" if state == "unmounted" else state

    def description(limit):
        # Keep the model whole and leave room for the end of the mount path.
        for name in (size + (disk.get("model") or "data disk"), size + "data disk", "disk"):
            room = limit - len("The %s at  is %s." % (name, status))
            if room >= min(10, len(at)):
                place = at if len(at) <= room else "…" + at[1 - room:]
                return "The %s at %s is %s." % (name, place, status)

    line, text, hint = description(50), description(80), ""
    apps = disk.get("apps") or []
    if apps:
        names = [titles.title(a) for a in apps[:2]]
        names = [n.partition(" (")[2].removesuffix(")") or n for n in names]
        names = [n[:1].upper() + n[1:] if n == a else n for n, a in zip(names, apps)]       # (restic: a part without a title)
        verb = "is" if len(apps) == 1 else "are"
        while names:
            more = [util.count(len(apps) - len(names), "more app")] if len(apps) > len(names) else []
            hint = "%s %s waiting." % (applyask.names(names + more), verb)
            if len(hint) <= 50:
                break
            names.pop()
        else:
            hint = "%s %s waiting." % (util.count(len(apps), "app"), verb)
        if len(text) + 4 + len(hint) <= 80:
            text = text[:-1] + ", so " + hint
    if disk.get("stack") == "backup":      # the nightly run's script lies on it: systemd skips it, and nothing else would say so
        hint = (hint + " " + NO_BACKUPS[state]).strip()
    p = problem("warn", text, "data-disk", line, title=title, disk=disk["at"], hint=hint)
    if state == "unmounted" or disk.get("way") == "plain":      # (nothing to unlock)
        p["actions"] = []
    return p


def assess(f, quiet=(), now=None):
    """(state, problems, notes). state: ok, warn or bad; a problem is problem()'s, a note a Note.
    `quiet`: the keys of warnings this machine leaves out (QUIETABLE): they become notes."""
    bad = lambda text, key, line=None, **kw: problem("bad", text, key, line, **kw)        # noqa: E731
    warn = lambda text, key, line=None, **kw: problem("warn", text, key, line, **kw)      # noqa: E731
    problems, notes = [], []
    booting = 0 < f.get("uptime", 0) < BOOTING
    if f.get("vpn_error"):
        problems.append(warn(f["vpn_error"], "vpn-peers", f["vpn_error"].partition(". ")[2]))
    if f.get("role_failed"):
        problems.append(bad("the role failed: %s" % f["role_failed"], "role-failed"))
    elif not f.get("applied"):
        problems.append(warn("no role has been applied here yet", "not-applied"))
    problems += asked_of(f.get("asks"))
    if f.get("volume_left"):
        notes.append(Note(volume_left_words(f["volume_left"]), "Old app data", shown=False))
    waiting = {c for g in f.get("gate") or [] if g["waits"] for c in g["containers"]}
    unavailable = [d for d in f.get("data_disks") or [] if d["state"] in ("missing", "locked", "unmounted")]
    if "data-disk" not in quiet:
        waiting.update(s for d in unavailable for s in d.get("services", []))
    for g in f.get("gate") or []:       # (the word comes within the first minute, normally)
        if g.get("runs_on"):
            notes.append(Note("%s runs on %s now: this machine becomes its warm standby with its next apply" % (g["part"], g["runs_on"]),
                              "%s on %s" % (g["part"], g["runs_on"]), "Its next apply makes it the warm standby"))
        elif g["waits"]:
            said = "%s waits: neither %s, its warm standby, nor the control node has said that it still runs here" % (g["part"], g["standby"])
            if booting:
                notes.append(Note(said, "%s starting" % g["part"], "It asks %s and the control node first" % g["standby"]))
            else:
                problems.append(dict(bad(said, "standby-waits", who=g["part"], target=g["containers"][0]), who=g["part"]))
    for s in f.get("services", []):
        if s["name"] in waiting and not s["running"]:
            continue
        if s.get("asleep"):
            notes.append(Note("%s is idle until a player comes" % s["name"], "%s idle" % part_word(s["name"]), "Starts for a player"))
        elif s["name"] in (f.get("kept_down") or ()):
            continue                        # its app stays down after a restore that broke off: said once, below
        elif s["stack"] and not s["running"]:
            if booting and s["state"] in ("inactive", "activating", "created", "missing"):
                notes.append(Note("%s has not started yet: the machine just booted" % s["name"], "%s starting" % part_word(s["name"]), "The machine just booted"))
            else:
                problems.append(bad("%s is not running (%s)" % (s["name"], s["state"]), "service", who=part_word(s["name"]), target=s["name"]))
        elif s["health"] == "unhealthy":
            problems.append(warn("%s reports unhealthy" % s["name"], "unhealthy", who=part_word(s["name"]), target=s["name"]))
        elif s["health"] == "starting":
            notes.append(Note("%s is still starting" % s["name"], "%s starting" % part_word(s["name"]), "Its health check runs"))
    t = f.get("tunnel")
    if t and t["running"]:
        if not t["mtu"]:
            problems.append(bad("the VPN client %s has no tunnel" % t["container"], "tunnel"))
        if not t["forward"]:
            problems.append(bad("the VPN client %s does not forward: the machines and devices behind it have no internet" % t["container"], "tunnel",
                                "No internet for what is behind it", title="VPN not forwarding"))
    for x in f.get("masters_away") or []:
        if x.get("lan"):            # (its VPN server is a LAN address this machine's site does not reach: the cause, no time)
            problems.append(warn("%s is reached through %s only: its address %s is a LAN address this machine's site cannot reach. "
                                 "With %s off, this machine is cut off from the VPN" % (x["name"], x["other"], x["lan"], x["other"]),
                                 "master-away", "%s is a LAN address" % x["lan"], who=x["name"],
                                 title="Only through %s" % x["other"],
                                 hint="Give %s an address the Internet reaches, with UDP %d forwarded to it." % (x["name"], x["port"])))
        elif x.get("name"):         # (named: it answers elsewhere, and has not here for a while; cli.name_masters_away)
            problems.append(warn("no answer from the master %s since %s: its VPN goes through %s" % (
                                     x["name"], util.at(x["at"], "%d %b %H:%M"), x["other"]),
                                 "master-away", "The VPN goes through %s" % x["other"], who=x["name"]))
    x = f.get("vpn_firewall") or {}
    if x.get("closed"):             # (the VPN's names, the admins' way to the control node and SSH work: kiwi-modules' start.sh)
        problems.append(bad("the VPN server's firewall rules were refused at %s: only names, the admins' way to the control node and SSH "
                            "work over the VPN" % util.at(x["at"], "%d %b %H:%M"), "vpn-firewall",
                            "Only names, the control node for admins and SSH work", title="VPN closed",
                            hint="The VPN server tries again every minute. Its log names the refused rule."))
    elif x:
        closed = (["all VPN groups"] if x["groups"] == ["all"] else ["the group %s" % g for g in x["groups"]]) + [
            {"wg-fed": "the linked networks", "wg-masters": "the link to the other master"}[n] for n in x["links"]]
        if closed:
            problems.append(bad("firewall rules refused since %s: closed are %s" % (util.at(x["at"], "%d %b %H:%M"), ", ".join(closed)),
                                "vpn-firewall", "Closed: %s" % ", ".join(closed), title="VPN partly closed"))
        if x["without"]:            # (parts of the rules by the names start.sh gives them: internet, relay, mss, log ...)
            problems.append(warn("firewall rules refused since %s: left out are %s" % (util.at(x["at"], "%d %b %H:%M"), ", ".join(x["without"])),
                                 "vpn-firewall", "Left out: %s" % ", ".join(x["without"]), title="VPN rules left out"))
    x = f.get("masters_link") or {}
    if x.get("named"):              # (the other one answers, and the link is down for a while; cli.name_masters_away)
        problems.append(warn("no link to the master %s since %s: UDP %d has to be open at one of the two masters" % (
                                 x["name"], util.at(x["at"], "%d %b %H:%M"), x["port"]),
                             "master-link", "UDP %d has to be open here or at %s" % (x["port"], x["name"])))
    failed = f.get("failed_units") or []
    if "data-disk" not in quiet and any(d.get("stack") for d in unavailable):      # what needs that disk is down with it: said once
        needs = {"kiwi-stack.service", "kiwi-stack-update.service", *f.get("stack_units", []), *(s["name"] + ".service" for s in f.get("services", []) if s["stack"])}
        failed = [u for u in failed if u not in needs]
    if failed:
        problems.append(warn("failed units: %s" % ", ".join(failed), "failed-units", listed(failed)))
    # an update of its apps that did not finish (the research of 13 Dec 2026: a postponed one was told to nobody)
    if f.get("update_missed"):
        problems.append(warn("apps not updated: %s (the pull failed, tried again in 6 h)"
                             % ", ".join(i.rsplit("/", 1)[-1] for i in f["update_missed"]), "update-missed",
                             "The pull failed. Tried again in 6 h"))
    elif f.get("update_postponed"):
        problems.append(warn("apps not updated: a registry did not answer (tried again in 6 h)", "update-missed",
                             "A registry did not answer. Tried again in 6 h"))
    # a container its update did not leave well (kiwi-stack 0.9.63): back on its earlier image, not well on the new one
    # with the earlier one kept, or on its way back at its next start. The buttons name the container (CONTAINER only).
    # One row per container (backlog 109): its report that it is down or unhealthy goes into the note's row, the note's
    # words first, with how it is now, the worse level, and the buttons of both
    said_now = {p["target"]: p for p in problems if p["key"] in ("service", "unhealthy") and p.get("target")}
    running = {s["name"] for s in f.get("services") or [] if s.get("running")}
    for n in f.get("went_back") or []:
        # the part by its short name (vault, not kn-vault; cli.name_under_parts puts its module's name), a version in
        # its words (why_words); the images' IDs only in the hint
        who, short = n["name"], part_word(n["name"])
        why = " (%s)" % why_words(n["why"]) if n.get("why") else ""
        if n["kind"] == "back":
            p = warn("%s rolled back: update failed%s" % (short, why), "went-back", reason(n["why"]))
            p["hint"] += " Its new image: %s." % n["new"][:12]
        elif n["kind"] == "kept":
            p = bad("%s failing after update; previous version kept%s" % (short, why), "image-kept", reason(n["why"]))
            p["hint"] += " Its earlier image: %s." % n["old"][:12]
            if who not in running:          # (down: Keep would let go of the one way back)
                p["actions"] = [a for a in p["actions"] if not a.get("keep")]
        else:
            by = re.fullmatch(r"podman put the name back for (k[nm]-[a-z0-9-]+)", n.get("why") or "")
            p = warn("%s: rollback on restart%s"
                     % (short, ", as %s did (they run the same version)" % part_word(by.group(1)) if by else ""), "image-moved",
                     "At its next restart, as %s did" % part_word(by.group(1)) if by else None)
            p["hint"] += " Its earlier image: %s." % n["old"][:12]
        p.update(container=who, who=short, title=WORDS[p["key"]][0].format(who=short))
        if CONTAINER.match(who):
            p["target"] = who
        else:
            p["actions"] = []
        report = said_now.pop(who, None)
        if report:
            problems.remove(report)
            if report["key"] == "service":
                p["line"] = "Its container does not run"
                p["text"] += "; now it is stopped%s" % (re.search(r" \([^()]*\)$", report["text"]) or [""])[0]
            elif n["kind"] != "kept":           # (kept: "not well on its new image" says it already)
                p["text"] += "; now it reports unhealthy"
            p["level"] = "bad" if "bad" in (p["level"], report["level"]) else p["level"]
            p["target"] = who
            p["actions"] += [dict(a, more=True) for a in report["actions"] if a["do"] not in {x["do"] for x in p["actions"]}]
        problems.append(p)
    if f.get("secureboot_ca_missing"):
        problems.append(warn("Secure Boot: the firmware lacks Microsoft's 2023 UEFI certificate, so the bootloader is "
                             "not updated (it still starts)", "secureboot-ca"))
        if any(firmware.is_db(u) for u in f.get("firmware") or []):     # fwupd offers it now: its button
            problems[-1]["actions"] = [dict(FIRMWARE)] + problems[-1]["actions"]
            problems[-1]["hint"] = SECUREBOOT_OFFERED
    loops = sorted(((n, s) for s, n in (f.get("restarts") or {}).items() if n >= CRASH_LOOP), reverse=True)
    if loops:
        # restarted again and again by systemd or docker: it does not stay up (a setting, a disk, its data)
        problems.append(warn("%s: restarted again and again in the last ten minutes, it does not stay up" % (
            ", ".join("%s (%d times)" % (s, n) for n, s in loops)), "crash-loop",
            listed("%s %d×" % (part_word(s), n) for n, s in loops)))
    for drive in f.get("drives", []):
        reading = drive.get("health") or {}
        if reading.get("state") == "Replace it":
            name = drive["name"]
            problems.append(warn("%s · Replace it · %s" % (name, reading["reason"]), "disk-health", reading["reason"], who=name,
                                 disk=drive.get("wwn") or drive.get("serial") or name))
    for d in f.get("disks", []):
        used = d["used"] / d["size"] if d["size"] else 0
        if used >= .85:
            problems.append((bad if used >= .95 else warn)("%s is %d%% full" % (d["mount"], used * 100), "disk-full",
                                                           "%s: %d %% used" % (disk_word(d["mount"]), used * 100)))
    if f.get("disks"):
        sizes = [(d["mount"], 100 * d["used"] / d["size"], human(d["size"])) for d in f["disks"] if d["size"]]
        notes.append(Note("disk " + ", ".join("%s %d%% of %s" % x for x in sizes), "Disk space",
                          listed("%s %d %% of %s" % ((disk_word(m),) + tuple(x)) for m, *x in sizes)))
    st = f.get("backup_store")
    if st:
        repos = st["repos"]
        week = sum(r["week_kib"] for r in repos)
        days = st["free_kib"] / (week / 7) if week else None
        notes.append(Note("backups here: %s; %s free%s" % (
            ", ".join("%s %s in %s" % (r["client"], human(r["kib"]), util.count(r["snapshots"], "backup")) for r in repos) or "none yet",
            human(st["free_kib"]), ", about %s at last week's rate" % lasts(days) if days is not None else ""), "Backups here", shown=False))
        if days is not None and days < BACKUP_FULL_SOON:
            problems.append((bad if days < 7 else warn)(
                "the backups fill %s in about %s at last week's rate" % (st["mount"], lasts(days)), "backup-store-full",
                "Full in about %s" % lasts(days)))
    run = ((st or {}).get("offsite") or {}).get("run") or {}
    if run.get("result") == "full":         # a person has to act: more room there, or less here
        problems.append(bad("its offsite host is full: the offsite copy stopped, and what is new is not there", "offsite-full",
                            "Offsite host full: copy stopped"))
    elif run.get("used") and run.get("size") and run["used"] >= OFFSITE_FULL * run["size"]:
        problems.append(warn("its offsite host is %d%% full: the offsite copy stops before it is full" % (100 * run["used"] // run["size"]),
                             "offsite-nearly-full", "Offsite host %d %% full" % (100 * run["used"] // run["size"])))
    if run.get("network") == "missing":     # the offsite host alone does not bring the network back then
        problems.append(warn("the newest network backup is not at its offsite host: the offsite host alone does not bring the network back",
                             "offsite-network", "Network backup not there"))
    since = run.get("complete") or run.get("begun")
    late = int(now if now is not None else time.time()) - since if since and run.get("result") != "full" else 0
    if late > OFFSITE_BEHIND:               # every night "rest next night": what is new never gets there
        problems.append(warn("its offsite copy was not complete for %d days: what is new is not at the offsite host" % (late // 86400),
                             "offsite-behind", "Not complete for %d days" % (late // 86400)))
    m = f.get("memory") or {}
    if m.get("total") and m["available"] / m["total"] < .05:
        problems.append(warn("only %d MiB of memory free" % (m["available"] / 1024), "memory", "%d MiB free" % (m["available"] / 1024)))
    if f.get("os") and not f.get("clock_synced"):
        problems.append(warn("the clock is not synchronised", "clock"))
    if abs(f.get("skew", 0)) > 30:
        problems.append(warn("the clock is %+d s off from this computer's" % f["skew"], "clock", "%+d s" % f["skew"], title="Clock is off"))
    now = int(now if now is not None else time.time())
    back = f.get("clock_back")         # its times: this computer's (the machine says how long ago, by its uptime)
    if back and now < back["at"] + back["by"] + CLOCK_MARGIN:
        # WireGuard refuses handshakes dated before the last one it took: until the time has caught up
        problems.append(warn("its clock was set back %s at %s: until %s the VPN's other ends may refuse it"
                             % (lasts_s(back["by"]), util.at(back["at"]),
                                util.at(back["at"] + back["by"])), "clock-back",
                             "The VPN may refuse it until %s" % util.at(back["at"] + back["by"])))
    stuck = f.get("kernel_stuck")
    if stuck and now - stuck["at"] < STUCK_SHOWN:
        problems.append(bad("a CPU is stuck in the kernel (last at %s): parts of the machine stand still until it is rebooted" % util.at(stuck["at"]),
                            "kernel-stuck", "Last at %s" % util.at(stuck["at"])))
    frag = f.get("fragmented")
    if frag and now - frag["at"] < FRAGMENT_SHOWN:
        last = util.at(frag["at"])
        notes.append(Note("fragmented packets here (%d, last at %s): a tunnel's MTU is larger than its path carries; "
                          "Measure the MTU, under the machine's ⋮, measures it" % (frag["count"], last), "Fragmented packets",
                          "%d, last at %s" % (frag["count"], last), "A tunnel's MTU is larger than its path carries. Measure MTU is under ⋮."))
    held = f.get("restart_held") or {}
    held_by, age = str(held.get("who") or ""), held.get("age")
    job = BACKUP_JOBS.get(re.sub(r"^.*-backup-offsite\.service$", "offsite", held_by))
    if held_by.startswith("now: ") and (f.get("reboot") or age is not None and 0 <= age < 86400):
        problems.append(warn("It did not restart because %s." % held_by[5:].rstrip("."), "restart-held", "Try again when it is ready"))
    elif held and f.get("reboot") and job:
        problems.append(warn("its reboot in the maintenance window was held back: %s ran through the window" % job,
                             "restart-held-backup", "%s ran through the window" % (job[:1].upper() + job[1:])))
    elif held and f.get("reboot") and held_by.startswith("master: "):       # two masters: never both down (turns.py)
        why = held_by[len("master: "):]
        problems.append(warn("its reboot in the maintenance window was held back: %s, and it carries the network alone" % why,
                             "restart-held-master", why[:1].upper() + why[1:] if why.split(" ")[0] in ("the", "not", "its") else why))
    elif held and f.get("reboot") and held_by.startswith("standby "):
        # an app with a warm standby: neither its standby's machine nor the control node answered, or the check failed
        # (targets.WINDOW_RESTART). Said after the window, gone with the next boot or an answer; from the second window in a
        # row with how long since the first window was left out, also where the check failed (nobody stays without updates
        # unseen)
        n, apps, failed = _left_out(held_by)
        by = {}
        for a, s in apps:
            by.setdefault(s, []).append(a)
        who = _and_words(["%s, the warm standby of %s," % (s, _and_words(a)) for s, a in by.items()]) or "its warm standby"
        if failed:
            text = "its reboot in the maintenance window was left out: the check whether its warm standby or the control node " \
                   "answers failed (kiwi-standby heard: exit %s)" % failed
            line = "Warm standby check failed"
        else:
            text = "its reboot in the maintenance window was left out: neither %s nor the control node answered" % who
            line = None
        if n >= 2:
            since = _for(held.get("age"))
            text += " (%d windows in a row%s)" % (n, ", for " + since if since else "")
            line = "%s%d windows left out%s" % ("Check failed: " if failed else "", n, ", for " + since if since else "")
        problems.append(warn(text, "restart-held-standby", line))
    elif held and f.get("reboot"):      # never silent: who held its window's restart back, while the update still waits
        problems.append(warn("its reboot in the maintenance window was held back until the window's end by %s: the update "
                             "waits for the next window" % (held.get("who") or "a lock"), "restart-held"))
    self_on = f.get("self_unlock") or {}
    if self_on.get("stuck"):
        problems.append(bad("Self-unlock is still on: its TPM's key slot was not removed", "self-unlock-stuck"))
    elif self_on:
        notes.append(Note("Self-unlock until %s" % util.at(self_on["until"]), "Self-unlock", "Until %s" % util.at(self_on["until"]), selfunlock.INFO,
                          go="/unlock"))
    if f.get("os_held"):
        problems.append(warn("an OS update failed: OS updates wait until %s"
                             % util.at(f["os_held"] + 7 * 86400, "%d %b"), "os-held",
                             "No OS updates until %s" % util.at(f["os_held"] + 7 * 86400, "%d %b")))
    if f.get("reboot") and (f.get("reboot_age") or 0) >= REBOOT_WAITS:
        # weeks: its window did not take it (a guard, a lock, no window); the research of 13 Dec 2026: only a note
        problems.append(warn("an update has waited %d days for a reboot" % (f["reboot_age"] // 86400), "reboot-waits",
                             "An update has waited %d days" % (f["reboot_age"] // 86400)))
    elif f.get("reboot"):
        notes.append(Note("an update is waiting for a reboot", "Reboot pending", "An update waits for it"))
    image = f.get("image")          # a master in RAM: no reboot brings it a newer image, so it said nothing (backlog 332)
    if image and image["newer"] and image["waits"] >= REBOOT_WAITS:
        problems.append(warn("an update has waited %d days: its OS image is %s old, %s is out" % (
            image["waits"] // 86400, util.count(image["days"], "day"), image["newer"]), "image-waits",
            "An update has waited %d days" % (image["waits"] // 86400)))
    elif image and image["newer"]:
        notes.append(Note("a newer OS image is out (%s)" % image["newer"], "Update pending", "%s is out" % image["newer"]))
    if image:
        notes.append(Note("OS image %s" % osimage.line(image), "OS image", osimage.line(image)))
    if f.get("firmware"):
        notes.append(Note("%s: %s" % (util.count(len(f["firmware"]), "firmware update"), firmware.listed(f["firmware"])),
                          "Firmware updates", listed(u["name"] for u in f["firmware"])))
    if f.get("banned"):
        notes.append(Note("fail2ban keeps %d %s out right now" % (f["banned"], "address" if f["banned"] == 1 else "addresses"),
                          "Fail2ban", "%s blocked now" % util.count(f["banned"], "address", "addresses")))
    if f.get("vip"):
        notes.append(Note("%s the virtual IP %s" % ("holds" if f["vip"]["holds"] else "waits for", f["vip"]["address"]),
                          "Virtual IP", "%s %s" % ("Holds" if f["vip"]["holds"] else "Waits for", f["vip"]["address"])))
    if f.get("ipv6_beside"):        # (a note: the site's router is a person's to set, and some have no switch for it)
        notes.append(Note("IPv6 bypasses the VPN at its site: the site's router advertises IPv6, and devices without the VPN use it",
                          "IPv6 bypasses VPN", "The site's router advertises IPv6", IPV6_BESIDE))
    if f.get("near"):               # the machines at its site: reached directly, or through a master while the LAN does not carry it
        direct = sorted(n for n, way in f["near"].items() if way == "direct")
        through = sorted(n for n, way in f["near"].items() if way != "direct")
        if direct:
            notes.append(Note("direct connection to %s" % ", ".join(direct), "Direct connection", "To %s" % listed(direct)))
        if through:
            notes.append(Note("through a master to %s at its site: no answer on the LAN" % ", ".join(through),
                              "Through a master", "To %s: no answer on the LAN" % listed(through)))
    for a in f.get("runbook") or []:     # what its runbook did by itself, as the admins wrote it (the last hour)
        at, what = util.at(a["at"]), str(a["what"])
        notes.append(Note("the runbook, %s: %s" % (at, what), "Runbook, %s" % at, *((what,) if len(what) <= 50 else ("An act ran", what))))
    b = f.get("backup")
    for part in (b or {}).get("not_back") or []:
        problems.append(bad("%s stays down: its restore broke off" % part, "restore-broke", who=part, target=part))
    not_set = (b or {}).get("not_set") or []
    for part in dict.fromkeys(m for m, _k, why in not_set if why == "waits"):
        problems.append(warn("%s was restored and has not taken the service secrets in force yet" % part, "restore-secrets", who=part, target=part))
    for part in dict.fromkeys(m for m, _k, why in not_set if why == "unknown"):
        problems.append(warn("%s was restored and has another %s than any the network had: set the one shown here in the app"
                             % (part, " and ".join(k for m, k, why in not_set if (m, why) == (part, "unknown"))),
                             "restore-unknown", who=part, target=part))
    if f.get("newer_secrets"):          # (seedline.newer: measured against the network's own)
        problems.append(bad("newer service secrets than this network, which was restored from an older backup: rotate the service secrets",
                            "newer-secrets"))
    if b:
        if b.get("held"):
            problems.append(warn("backups are held: %s" % b["held"], "backups-held"))
        elif not b["last"]:
            # the first run follows the first apply: late only once the machine has been up a while
            (notes.append(Note("no backup yet", "Backup", "None yet")) if booting else problems.append(warn("no backup has succeeded yet", "backup-none")))
        elif b["age"] is not None and b["age"] > BACKUP_BAD:
            problems.append(bad("backup %d days old" % (b["age"] / 86400), "backup-old", "The last one was %d days ago" % (b["age"] / 86400)))
        elif b["age"] is not None and b["age"] > BACKUP_LATE:
            problems.append(warn("backup %d hours old" % (b["age"] / 3600), "backup-old", "The last one was %d h ago" % (b["age"] / 3600)))
        elif b["age"] is not None:
            notes.append(Note("last backup %d h ago" % (b["age"] / 3600), "Backup", "%d h ago" % (b["age"] / 3600), shown=False))
        copies = b.get("copies") or []
        if len(copies) > 1:
            each = [(c["server"], "%d h ago" % (c["age"] / 3600) if c["age"] is not None else "never") for c in copies]
            notes.append(Note("copies: " + ", ".join("%s %s" % x for x in each), "Backup copies",
                              listed("%s %s" % (server_word(n), ago) for n, ago in each)))
        for c in copies:
            if c["age"] is not None and c["age"] > BACKUP_LATE and b["age"] is not None and b["age"] <= BACKUP_LATE:
                problems.append(warn("the last backup to %s is %d hours old" % (c["server"], c["age"] / 3600), "copy-old",
                                     "Last to %s %d h ago" % (server_word(c["server"]), c["age"] / 3600)))
        # the restore test (backup.restore_test): a part whose last test failed may not come back
        tests = b.get("tests") or []
        for t in tests:
            if t.get("untested"):       # no room to test: not a fault of the backups
                notes.append(Note("restore test of %s not run%s" % (t["part"], ": " + t["why"] if t["why"] else ""),
                                  "Restore test", "Not run for %s" % t["part"], "No room for it on the disk."))
            elif not t["ok"]:
                problems.append(warn("the restore test of %s failed%s" % (t["part"], ": " + t["why"] if t["why"] else ""),
                                     "restore-test", "Of %s" % t["part"]))
        done = [t for t in tests if t["ok"] and t["age"] is not None]        # (one that did not run proves nothing: recovery.py says so too)
        if done and all(t["ok"] or t.get("untested") for t in tests):
            ago = lasts_s(min(t["age"] for t in done))
            notes.append(Note("restore last tested %s ago" % ago, "Restore test", "OK, %s ago" % ago))
    if "ca_left" in f and f["ca_left"] <= CA_NOTED:
        left = f["ca_left"]
        when = "has expired" if left <= 0 else "expires in %s" % util.count(int(left / 86400), "day")
        if left <= CA_WARNED:
            problems.append(problem("bad" if left < CERTIFICATE_BAD else "warn",
                                    "the network's CA certificate %s" % when, "ca-certificate", when.capitalize()))
        else:
            notes.append(Note("the network's CA certificate %s" % when, "CA certificate", when.capitalize()))
    for c in f.get("certificates", []):
        days = int(c["left"] / 86400)
        if c["left"] < CERTIFICATE_BAD:
            problems.append(bad("the certificate of %s %s" % (c["name"], "has expired" if c["left"] < 0 else "expires in %s" % util.count(days, "day")), "certificate",
                                *((name_line(c["name"]),) if c["left"] < 0 else (name_line(c["name"], ", in %s" % util.count(days, "day")),)),
                                title="Certificate expired" if c["left"] < 0 else None))
        elif c["left"] < CERTIFICATE_LATE:
            problems.append(warn("the certificate of %s expires in %s: it should have been renewed" % (c["name"], util.count(days, "day")), "certificate",
                                 name_line(c["name"], ", in %s" % util.count(days, "day"))))
    for k in f.get("standby") or []:
        # (partstandby.PULL: fifty times the pause, an hour at most)
        every = min(3600, k.get("pause", 0) // 20)
        if every > 60:
            notes.append(Note("its replica of %s (warm standby) is fetched every %s: %s stands still for %s each time" % (
                k["part"], lasts_s(every), k["part"], lasts_s(k["pause"] // 1000)), "Replica of %s" % k["part"], "Fetched every %s" % lasts_s(every),
                "%s stands still for %s each time." % (k["part"], lasts_s(k["pause"] // 1000))))
        # a copy that is not fresh is what a switch by itself would start with
        if k["age"] is None:
            problems.append(warn("no replica yet of %s, its warm standby%s" % (k["part"], ": " + k["said"] if k["said"] else ""), "standby-old",
                                 "Warm standby of %s" % k["part"], title="No replica yet"))
        elif k["age"] > max(STANDBY_LATE, every + 900):         # (its age counts from the start of a copy, which takes minutes for a big one)
            problems.append(warn("its replica of %s (warm standby) is %s old%s" % (
                k["part"], lasts_s(k["age"]), ": " + k["said"] if k["said"] else ""), "standby-old",
                "%s, fetched %s ago" % (k["part"], lasts_s(k["age"]))))
    # what this machine wrote before a part went to the other one, beside the copy it keeps now (partstandby.PULL): one row for each part
    for part in dict.fromkeys(k["part"] for k in f.get("standby_kept") or []):
        kept = sorted((k["at"], k["path"]) for k in f["standby_kept"] if k["part"] == part)
        places = ["%s until %s" % (path, util.at(at + 14 * 86400, "%d %b")) for at, path in kept]
        last = util.at(kept[-1][0] + 14 * 86400, "%d %b")
        notes.append(Note("its own data of %s from before the switchover is in %s" % (part, ", ".join(places)), "Old data kept",
                          "%s, until %s" % (part, last) if len(kept) == 1 else "%s, %d folders, the last until %s" % (part, len(kept), last),
                          kept[0][1] if len(kept) == 1 else ", ".join(places)))
    for o in f.get("onion") or []:
        if not o["ok"]:
            notes.append(Note("the onion service %s did not answer through Tor at the last status check" % o["service"],
                              "Onion service", "%s did not answer through Tor" % o["service"]))
    if f.get("certificates"):
        good = int(min(c["left"] for c in f["certificates"]) / 86400)
        notes.append(Note("certificates good for %d days" % good, "Certificates", "Valid for %s" % util.count(good, "day")))
    if (f.get("luks_tried") or {}).get("rejected"):
        problems.append(warn(luks.REJECTED, "disk-password"))
    encryption = f.get("encryption")
    if encryption == "none":    # encrypted is the default: a machine without it says so, every time
        problems.append(warn("disk not encrypted: readable by whoever has it", "disk-plain"))
    elif encryption == "key":
        notes.append(Note("the disk unlocks only with a typed LUKS password", "Disk encryption", "Unlocks with its LUKS password only",
                          go="/unlock"))          # (its Tang servers are switched on there)
    elif encryption == "ram":
        notes.append(Note("in RAM only: nothing stays on a disk", "Runs in memory", "Nothing stays on a disk"))
    swap = str(f.get("swap") or "")
    if encryption not in (None, "", "none") and swap.startswith("plain"):
        # (an encrypted disk with a swap beside it in the clear: what is in memory, passwords among it, can land there)
        problems.append(warn("it swaps to a disk in the clear (%s): what is in its memory can land there"
                             % (swap[5:].strip() or "a swap partition or file"), "swap-plain"))
    rb = str(f.get("rings_bind") or "")
    if rb.startswith("waits "):     # its pieces name other Tang servers, and it could not bind its disk to them itself
        problems.append(warn(rb[6:].strip(), "rings-bind"))
    problems.extend(data_disk_problem(d) for d in unavailable)
    if f.get("plain_data_disks"):
        n = f["plain_data_disks"]
        problems.append(warn("%s not encrypted: whoever takes %s can read everything on %s"
                             % ("a data disk is" if n == 1 else "%d data disks are" % n, "it" if n == 1 else "them",
                                "it" if n == 1 else "them"), "data-disk-plain",
                             None if n == 1 else "%d disks: readable by whoever takes them" % n))
    if "admin_device" in f:         # (the control node's own machine: Control.lone_admin_device)
        problems.append(warn("%s is the only admin device: once it is lost, only the recovery key opens the closed secret store" % f["admin_device"],
                             "one-admin-device") if f["admin_device"] else
                        warn("no admin device is left: only the recovery key opens the closed secret store", "one-admin-device",
                             "Add a phone or computer", title="No admin device"))
    kept = []
    for p in problems:      # what this machine leaves out on purpose stays visible, as a note
        if p["level"] == "warn" and p["key"] in quiet:
            notes.append(Note("muted: " + p["text"], "Muted: %s" % p["title"], p["line"], quiet=p["key"]))
        else:
            kept.append(p)
    problems = kept
    levels = {p["level"] for p in problems}
    return ("bad" if "bad" in levels else "warn" if "warn" in levels else "ok"), problems, notes
