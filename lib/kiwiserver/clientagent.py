"""The agent on a person's computer (docs/design/clients.md): a desktop, a laptop, a pentest system
on a portable SSD. Once a minute it tells the control node how the computer is: the box it runs on
(a sum of the board's id, salted for this network), its system, its VPN, its disk, its updates.
Signed with a key pair of its own, made on the computer: the control node has the public half only
(from the first contact after an enrolment code). Sent over the network's own HTTPS. Nothing
listens on the computer. A client is the installed system, not the
box: the same SSD booted on two machines is one client on two boxes.

The agent checks the control node's signatures before it applies a new profile or runs an order.
"""
import base64
import hashlib
import hmac
import os
import re
import shlex
import subprocess
import tempfile
import time

from . import atrest, awayboot, luks, machineagent, pcboot, unitsh, util
from .util import KiwiError

DIR = "/etc/kiwi-client"
SCRIPT_PATH = "/usr/local/sbin/kiwi-client-agent"
UNIT = "kiwi-client-agent"
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
FRESH = 150         # seconds a report counts as how the computer is now
SKEW = 300
LIMIT = 64 * 1024
# 32: Auto-connect with two masters (backlog 196, 18 Dec 2026): a watch of its own (kiwi-client-watch) follows NetworkManager,
# moves the Internet between the masters within seconds, checks the network's gateways itself, and writes kiwi-killswitch's
# network file version 2, which lets every master's connection be up at once
# 34: the disk its system starts from is the one bound and unbound, and a new VPN profile goes in before the old one goes
# 39: kiwi-killswitch's network file version 2 only, with one master as with two: the masters'
# connections are the agent's, a gateway stands in for the VPN only on a LAN the agent checked, the kill switch's status is read
# when it signals (D-Bus), `leave` takes the file away (22 Dec 2026)
# 40: its report says when its kill switch refused the network's file, and why, and when a managed desktop has none
# 41: it needs kiwi-killswitch 0.4.5, told by `version` in its status; its record of a checked LAN names how often the card
# lost its link (`link_losses`), and the check is repeated every 60 s while the record stands
# 42: without kiwi-killswitch, the VPN connection that carries the Internet has an unreachable IPv6 route while it is up
# 43: the kill switch's file is compared itself and mended; a VPN connection NetworkManager lost is made again from the last
# profile, kept here; a master that answers three echoes in a row not, 2 s apart, gives the Internet to the other; the check
# of a LAN is repeated every 20 s, and an answer without the network's certificate ends its record at once
# 44: after the full test on a managed desktop (22 Dec 2026): a master's connection that is not as its profile made it is made
# again; in off every master's connection goes down; a kill switch that is stopped or set aside is in its report, and started
# again on a managed computer; no move to the other master when neither answers; a managed computer runs no Tailscale; its
# watch runs with Auto-connect off too, and Auto-connect only decides whether its VPN is moved
# 45: a managed desktop's agent installs kiwi-killswitch itself, from its signed release, and updates one that is too old
# 46: a managed desktop's tunnel is full or split as an admin set it, with or without its person's choice; its report names the
# tunnel in force and whether its person may change it (kiwi-killswitch's network_mode, network_choice)
# 47: a managed desktop takes "enforce": its kill switch, set aside by root's panic or stopped, runs and applies the network's
# settings again
# 49: its profile names the control page's address: a new one is asked first and counts once it took a report
# 50: one address on both masters (docs/design/one-address.md): its connections carry it alone, and where a master is asked is
# told by the profile, never read from a route
# 53: the control node's answers are signed with a key pair; the desktop has the public half
# 54: on a LAN it checked it reaches the nodes there directly, over the LAN (docs/design/one-address.md, "A PC at home"); without
# a kill switch it checks the LAN too, for that alone
# 55: at home the site's node is the other end of its VPN, found by its handshake, and no LAN is trusted any more; the kill
# switch's file names the nodes; every name is asked inside WireGuard (docs/design/pc-at-home.md)
# 57: without kiwi-killswitch, IPv6 beside a VPN that carries the Internet is refused by policy rules, not by routes: they are gone
# with the connection also after NetworkManager was restarted
# 59: a master by a DNS name is followed to a new address, both masters: while it is silent its name is asked through the other
# master, else outside the VPN, and its connection is made anew from the last profile (backlog 478)
# 60: with the kill switch armed, a master's new address that the kill switch found (kiwi-killswitch 0.8.0, network_master_found) is
# taken; its file names each master's server (backlog 517 a). One wrong answer for a silent master's name no longer keeps the right
# address shut for ten minutes, and a key that wg_next turned stays turned there too
# 61: the keys' HMACs by kiwi_hmac (unitsh.HMAC), never on a command line (hardening)
# 62: the watch stays awake when the bus goes just as a round ends
# 64: each answer signed for its request, and the result of an update once it ends
# 65: read the answer's headers in any case and keep whole letters in the result of an update
# 67: leave takes the locks of a managed computer away too; its logins and sudo stay
# 68: says that it is a laptop (Disk unlock names a VPN group's PCs and laptops, backlog 460); leave waits for a run under way, and switches
#     a kill switch off that the network had switched on (on its own word alone)
# 69: a connection that wg_next turned to a key the network has forgotten since is made anew from its profile
# 70: the name of its VPN connection is written in one step: a power cut left an empty file, and Auto-connect did nothing from then on
# 71: check the space for a Tang binding and prove its replacement before removing it
# 72: the network's old LUKS password goes off the disk only once another way in is proven, and the agent says so
# 73: the signed disk reply can also carry passwords in groups of five
# 75: a disk whose Tang server lost its keys is bound anew with the LUKS password that the network keeps; only "unbind yes" unbinds it, and
# the network's old LUKS password goes only where the required Tang servers open the disk
# 76: says which Clevis policies its disk is bound to, so that the network takes an old Tang key out only once a new one opens the disk;
# its boot system brings the network for its Tang servers; a slot of its own for away from home
# 77: asks the required Tang servers before writing a replacement binding to the disk
# 78: a Fedora PC has its own network again after its boot system brought it up
# 79: Boot SSH on the wired home network, with a trial image before updating the remaining kernels
# 80: a managed desktop can give up network logins after checking local access
# 81: an OS image whose boot system starts the network itself keeps no kernel arguments for it
# 82: Boot SSH off: the copy of its settings that Debian puts into an image is not its SSH server
# 83: leaving with the network logins compares their files without diff
# 84: a stock Fedora gets dracut's NetworkManager module for Boot SSH
VERSION = 84        # a desktop fetches a changed agent by this number only (tests/test_client_agent_version.py)
ORDERS = ("update", "profile", "restart", "enforce")     # what a client's agent takes (restart, enforce: a managed desktop's); nothing else, never a command
RESTARTS = 23                       # the first agent that takes a restart
ENFORCES = 47                       # and the first that starts a stopped kill switch and ends its set-aside (`kiwi-killswitch panic`)
WATCH_UNIT = "kiwi-client-watch"

FACTS = r'''
# what the control node keeps of this computer, one fact a line
# a board without an id of its own (all zeros or all F: many cheap ones, a VM without one) has no box
uuid=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null | tr -d ' \n' | grep -viE '^[0-]*$|^[f-]*$')
[ -n "$uuid" ] && echo "box $(printf '%%s\n%%s' "$(cat "$d/salt")" "$uuid" | sha256sum | cut -c1-16)"
if [ -r /etc/os-release ]; then . /etc/os-release; echo "os ${PRETTY_NAME:-$ID}"; echo "os_id ${ID:-} ${VERSION_ID:-}"; fi
echo "kernel $(uname -r)"
echo "uptime $(cut -d. -f1 /proc/uptime)"
c=$(timedatectl show -p NTPSynchronized --value 2>/dev/null); [ -n "$c" ] && echo "clock $c"        # kept right by a time server? (agent 21)
echo "hostname $(cat /proc/sys/kernel/hostname)"
case $(cat /sys/class/dmi/id/chassis_type 2>/dev/null) in 8|9|10|11|14|30|31|32) echo "chassis laptop" ;; esac      # (SMBIOS: portable to detachable)
for i in $(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1); do
    echo "vpn $i $(ip -o -4 addr show dev "$i" 2>/dev/null | awk '{print $4}' | head -n 1)"
done
r=$(ip -o route get 1.1.1.1 2>/dev/null | grep -o 'dev [^ ]*' | cut -d' ' -f2); [ -n "$r" ] && echo "route $r"
# where it stands: its router's card summed as the network's machines sum theirs (the main table: a VPN
# that takes all traffic routes it by rules, the site's router stays there). No router (only a tunnel): none
gw=$(ip -4 route show default table main 2>/dev/null | awk '$1 == "default" && $2 == "via" {print $3; exit}')
gm=$([ -n "$gw" ] && ip neigh show "$gw" 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "lladdr") {print tolower($(i + 1)); exit}}')
[ -n "$gm" ] && echo "place $(printf '%%s\n%%s' "$(cat "$d/salt")" "$gm" | sha256sum | cut -c1-16)"
echo "crypt $(lsblk -rno TYPE 2>/dev/null | grep -c '^crypt$')"
if command -v clevis >/dev/null 2>&1; then
    n=0; for dev in $(lsblk -rpno NAME,FSTYPE 2>/dev/null | awk '$2 == "crypto_LUKS" {print $1}'); do
        clevis luks list -d "$dev" 2>/dev/null | grep -q . && n=$((n + 1))
    done; echo "clevis $n"
fi
if command -v rpm-ostree >/dev/null 2>&1; then
    rpm-ostree status --json 2>/dev/null | tr -d ' \n' | grep -q '"staged":true' && echo "updates staged" || echo "updates none-staged"
elif command -v apt-get >/dev/null 2>&1; then
    echo "updates $(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep -c '^Inst ')"
fi
[ -s /var/lib/kiwi-client/profile.sum ] && echo "profile $(cut -c1-12 /var/lib/kiwi-client/profile.sum)"
[ -s /var/lib/kiwi-client/joined ] && echo "joined $(cat /var/lib/kiwi-client/joined)"     # the one-time VPN address it came in with (agent 25)
[ -e /var/lib/kiwi-client/ca.none ] && echo "trust none"       # its system has no place for the network's CA (agent 24)
[ -s /var/lib/kiwi-client/kind ] && echo "kind $(cat /var/lib/kiwi-client/kind)"
if [ -s /var/lib/kiwi-client/unlock.json ]; then [ -s /var/lib/kiwi-client/unlock.slot ] && echo "unlock bound" || echo "unlock waits"
elif [ ! -s /var/lib/kiwi-client/unlock.slot ]; then echo "unlock unbound"; fi
[ ! -s /var/lib/kiwi-client/unlock.slot ] || [ ! -s /var/lib/kiwi-client/unlock.sum ] || echo "bound_to $(cut -c1-12 /var/lib/kiwi-client/unlock.sum)"
[ ! -s /var/lib/kiwi-client/away.slot ] || [ ! -s /var/lib/kiwi-client/away.sum ] || echo "away_to $(cut -c1-12 /var/lib/kiwi-client/away.sum)"
# this start had Kiwi Agent's part of the boot system, or the next one has it, or its OS image brings a boot system without it, or there is none for it
[ ! -e /var/lib/kiwi-client/boot.none ] || echo "away_boot none"
[ -s /var/lib/kiwi-client/boot.sum ] || command -v rpm-ostree >/dev/null 2>&1 && echo "away_boot $(if [ -d /run/kiwi-away ]; then echo ready; elif [ -s /var/lib/kiwi-client/boot.sum ]; then echo next; else echo image; fi)"
[ ! -s /var/lib/kiwi-client/away.full ] || [ "$(cat /var/lib/kiwi-client/away.full)" != "$(sha256sum < /var/lib/kiwi-client/away.json 2>/dev/null | cut -d' ' -f1)" ] || echo "away_full $(cut -c1-12 /var/lib/kiwi-client/away.full)"
# two masters, everything through the VPN: which one carries its Internet now (a: its first connection, b: its
# second), and where that connection asks its master for names, which is the master itself (its first DNS server):
# which master is first goes by its group's exit, so only the address names it (agent 18; 48: no longer the first
# address of a route, which is the desktop's own group's with one address on both masters)
# At home with full tunnel the site's node does (exit_gateway, its name). none: no master (split tunnel, or the kill switch's
# own or off)
x=$(cat /var/lib/kiwi-client/exit 2>/dev/null)
if [ -s /var/lib/kiwi-client/vpn-b.sum ]; then
    if [ "$x" != none ] && [ -s /run/kiwi-client-watch/home ]; then echo "exit_gateway $(cut -d' ' -f2 /run/kiwi-client-watch/home)"
    elif [ "$x" != none ]; then
        echo "exit ${x:-a}"
        c=$(cat /var/lib/kiwi-client/vpn.name 2>/dev/null); [ "$x" = b ] && c=$c-b
        n=$([ -n "$c" ] && nmcli -g ipv4.dns connection show "$c" 2>/dev/null | cut -d, -f1 | tr -d ' ')
        case $n in ""|*[!0-9.]*) ;; *) echo "exit_via $n" ;; esac
    fi
fi
# Auto-connect on: the control node gives it its tickets and the network's gateway nodes; and the one that is the other end of its
# VPN now, whose site's nodes it is named then (docs/design/pc-at-home.md; agent 55)
[ "$(cat /var/lib/kiwi-client/auto 2>/dev/null)" = on ] && echo "near on"
[ -s /run/kiwi-client-watch/home ] && echo "home $(cut -d' ' -f2 /run/kiwi-client-watch/home)"
[ -s /var/lib/kiwi-client/auto ] && echo "auto_connect $(cat /var/lib/kiwi-client/auto)"        # on or off (agent 32; one master too: 39)
# its kill switch, when something is wrong with it: none on a managed desktop, which has the network's locked file and its
# Internet beside the VPN (backlog 274, found on a freshly installed one, 22 Dec 2026); a network file it refused, with its
# reason (its status's network_error); one older than this agent needs (agent 39; the first two: 40). A managed desktop's
# agent installs and updates it itself (ks_job), and says why it could not (agent 45)
why=$([ -s /var/lib/kiwi-client/ks.why ] && printf ': %%s' "$(head -c 160 /var/lib/kiwi-client/ks.why | tr -cd ' -~')")
half=   # (its installer failed or was cut after some of its files)
if [ ! -e /var/lib/kiwi-client/ks.old ] && { [ -e /var/lib/kiwi-client/ks.going ] || { [ -n "$why" ] && [ ! -e /var/lib/kiwi-client/ks.ok ]; }; }; then half=1; fi
if [ "$(cat /var/lib/kiwi-client/kind 2>/dev/null)" = managed ] && [ -s /var/lib/kiwi-client/ks.json ] && { [ ! -x /usr/local/sbin/kiwi-killswitchd ] || [ -n "$half" ]; }; then
    echo "killswitch missing$why"
elif [ -e /var/lib/kiwi-client/ks.stopped ]; then echo "killswitch stopped"         # (its service does not run: agent 44)
elif [ -s /var/lib/kiwi-client/ks.error ]; then echo "killswitch refused$(sed 's/^/-/' /var/lib/kiwi-client/ks.stands 2>/dev/null) $(head -c 160 /var/lib/kiwi-client/ks.error | tr -cd ' -~')"
elif [ -s /var/lib/kiwi-client/ks.aside ]; then echo "killswitch aside $(cut -d' ' -f2 /var/lib/kiwi-client/ks.aside | tr -cd '0-9')"   # (root's panic, since when: 44)
elif [ -e /var/lib/kiwi-client/ks.old ]; then echo "killswitch old$why"; fi
# the tunnel in force, and whether its person may change it, as the kill switch's status says (agent 46): `network_choice`
# is there from kiwi-killswitch 0.5.0 on
[ -s /var/lib/kiwi-client/ks.tunnel ] && [ ! -e /var/lib/kiwi-client/ks.stopped ] && grep -xE 'network_mode (full|network|own|off)|network_choice (true|false)' /var/lib/kiwi-client/ks.tunnel
# what a rotation of the CA or a master's WireGuard key waits for (docs/design/rotate-ca-vpn.md): the CA it checks the
# control node with (its certificates' SHA-256 fingerprints), the master keys its VPN connections name, and the new ones
# its profile announced (agent 20). Public things only
[ -s "$d/ca.pem" ] && echo "ca $(awk '/-----BEGIN CERTIFICATE-----/ {c = ""} {c = c $0 "\n"} /-----END CERTIFICATE-----/ {
    cmd = "openssl x509 -noout -fingerprint -sha256"; printf "%%s", c | cmd; close(cmd) }' "$d/ca.pem" 2>/dev/null \
    | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f' | tr '\n' ' ')"
c=$(cat /var/lib/kiwi-client/vpn.name 2>/dev/null); k=""
if [ -n "$c" ] && command -v nmcli >/dev/null 2>&1; then
    for n in "$c" "$c-b"; do
        f=$(nmcli -t -f NAME,FILENAME connection show 2>/dev/null | awk -F: -v n="$n" '$1 == n {print $2; exit}')
        [ -n "$f" ] && [ -f "$f" ] && k="$k $(sed -n 's/^\[wireguard-peer\.\([A-Za-z0-9+/=]*\)\]$/\1/p' "$f" | head -n 1)"
    done
fi
echo "wg$k"
echo "next$(awk '{printf " %%s", $4}' /var/lib/kiwi-client/vpn-next 2>/dev/null)"
# which LUKS password its disk takes, the network's one or the one before (agent 27): a sum, not the password
[ -s /var/lib/kiwi-client/disk.sum ] && echo "disk $(cut -c1-16 /var/lib/kiwi-client/disk.sum)"
''' + pcboot.FACTS.replace("%", "%%") + r'''
echo "agent %(version)s"
'''

# SELinux for the network's accounts on a managed desktop (see managed() below)
CIL = """(type kanidm_unixd_var_run_t)
(roletype object_r kanidm_unixd_var_run_t)
(typeattributeset file_type (kanidm_unixd_var_run_t))
(typeattributeset non_security_file_type (kanidm_unixd_var_run_t))
(typeattributeset pidfile (kanidm_unixd_var_run_t))
(filecon "/run/kanidm-unixd(/.*)?" any (system_u object_r kanidm_unixd_var_run_t ((s0) (s0))))
(allow nsswitch_domain kanidm_unixd_var_run_t (dir (getattr search open)))
(allow nsswitch_domain kanidm_unixd_var_run_t (sock_file (getattr open read write append)))
(allow nsswitch_domain unconfined_service_t (unix_stream_socket (connectto)))
"""

DISK_RESULT = {
    "proof": "The agent is waiting for Tang or your disk password through sudo kiwi-client-agent prove-disk.",
    "busy": "The computer must finish updating or restarting first.",
    "disk": "The agent could not verify the disk and its key slots.",
    "last": "The old password is the only way to open the disk.",
    "backup": "The agent could not copy the disk header into memory.",
    "restored": "The agent restored the disk header after a failed check.",
    "recovery": "Keep the computer on and ask an administrator to check the disk header.",
    "channel": "The agent could not verify the network's reply.",
    "done": "The old network password no longer opens the disk.",
}
DISK_WORDS = "disk_words() { case $1 in\n" + "".join(
    "%s) echo %s ;;\n" % (key, shlex.quote(words)) for key, words in DISK_RESULT.items()) + "esac; }\n"


# The body of a separate signed answer stays in the shell. Never put it in
# the saved profile, report response, status, environment or a command line.
RETIRE = luks.TANG_ROOM + atrest.OWN_DISKS.partition("boot_disks()")[0] + r'''
disk_idle() {
    local jobs state
    [ ! -e /run/systemd/shutdown/scheduled ] && [ ! -e /system-update ] || return 1
    ! grep -Eq '^order [^ ]+ (update|restart) ' "$resp" || return 1
    state=$(systemctl is-system-running 2>/dev/null)
    case $state in running|degraded) ;; *) return 1 ;; esac
    jobs=$(systemctl list-units --no-legend --state=activating,active,deactivating 'kiwi-order-*' kiwi-update-now.service \
        kiwi-staged-reboot.service kiwi-reboot-if-required.service rpm-ostreed-automatic.service \
        apt-daily-upgrade.service dnf-automatic.service shutdown.target reboot.target 2>/dev/null) && [ -z "$jobs" ]
}
disk_slots() {   # Active slots only. A partial or unfamiliar dump gives no permission to write.
    awk '/^Version:/ {v=$2}
        /^Key Slot [0-7]: ENABLED/ && v==1 {print substr($3,1,1)}
        /^Keyslots:/ {k=1} /^Tokens:/ {k=0;t=1} /^Digests:/ {d=1}
        k && /^  [0-9]+: / {if ($2!="luks2") exit 1; sub(":","",$1); if (NF==2) print $1}     # ("(unbound)": it opens nothing)
        END {if (v!=1 && !(v==2 && t && d)) exit 1}'
}
away_slots() { sed -sn 1p "$st/away.slot" "$st/away.rollback" 2>/dev/null; }      # the slots for away from home
can_unbind() {  # DEVICE SLOT...: with the network password gone, Tang might be the only slot. One for away from home is no other way in: On demand
    # nothing answers for it, and it goes with its switch
    local head active n
    head=$(LC_ALL=C cryptsetup luksDump "$1" 2>/dev/null) && active=$(printf '%s\n' "$head" | disk_slots) || return 1
    shift
    for n; do grep -qx "$n" <<< "$active" || return 1; done
    grep -qvxFf <(printf '%s\n' "$@"; away_slots) <<< "$active"
}
slot_gone() {   # DEVICE SLOT: the header was read, and that binding is not in it (its number may be a password's by now). One that cannot be read is no proof
    local head active
    head=$(LC_ALL=C cryptsetup luksDump "$1" 2>/dev/null) && active=$(printf '%s\n' "$head" | disk_slots) && [ -n "$active" ] || return 1
    grep -qx "$2" <<< "$active" || return 0
    grep -Eq '^Version:[[:space:]]+2[[:space:]]*$' <<< "$head" && ! grep -Eq "^[[:space:]]+Keyslot:[[:space:]]+$2[[:space:]]*$" <<< "$head"
}
token_slot() {  # (LUKS1 has no tokens in its header: Clevis says which slots are its own)
    grep -Eq "^[[:space:]]+Keyslot:[[:space:]]+$1[[:space:]]*$" <<< "$head" || clevis luks list -d "$dev" </dev/null 2>/dev/null | grep -q "^$1:"
}
disk_test() {   # SLOT, with the password on stdin
    cryptsetup open --test-passphrase --key-slot "$1" --key-file=- "$dev" >/dev/null 2>&1
}
tang_password() {
    local key
    key=$(timeout "${KIWI_CLEVIS_WAIT:-20}" clevis luks pass -d "$1" -s "$2" </dev/null 2>/dev/null) || return 1
    key=${key##*$'\n'}   # A memory warning can precede the key (unlock.ADD_KEY_SCRIPT).
    [ -n "$key" ] && printf %s "$key"
}
disk_proof() {
    local slot uptime cache line unit keys
    # The network keeps this disk's password: the new one, tried on its own slot, is the other way in.
    if [ "${current:-own}" != own ]; then
        proof=$(cat "$st/disk.key")
        for slot in $active; do
            [ -z "${drop[$slot]:-}" ] && ! token_slot "$slot" || continue
            if printf %s "$proof" | disk_test "$slot"; then survivor=$slot; return 0; fi
        done
    fi
    proof=
    if [ "$1" = prove-disk ]; then
        printf 'Type your own disk password: ' >&2
        IFS= read -rs proof || return 1
        printf '\n' >&2
    else
        # systemd-cryptsetup caches typed passphrases briefly in the kernel.
        # Only at this start, and only a single answer, tested again below.
        read -r uptime _ < /proc/uptime
        if [ "${uptime%%.*}" -lt 150 ] && unit=$(systemd-escape --template=systemd-cryptsetup@.service "luks-$uuid") &&
                systemctl is-active -q "$unit" && cache=$(keyctl search @u user cryptsetup 2>/dev/null); then
            mapfile -d '' -t keys < <(keyctl pipe "$cache" 2>/dev/null)
            [ "${#keys[@]}" = 1 ] && proof=${keys[0]}
        fi
    fi
    if [ -n "$proof" ] && [ "$proof" != "$(cat "$st/disk.key" 2>/dev/null)" ]; then
        for slot in $active; do
            [ -z "${drop[$slot]:-}" ] && ! token_slot "$slot" || continue
            if printf %s "$proof" | disk_test "$slot"; then survivor=$slot; return 0; fi
        done
    fi
    while read -r slot line; do
        [[ $slot =~ ^[0-9]+:$ ]] || continue
        case $line in
            tang\ *) ;;
            sss\ *'"tang"'*)
                # Only a tree of Tang pins. A mixed tree might have opened locally.
                if grep -Eo '"[^"]+"[[:space:]]*:' <<< "$line" | grep -Evq '^"(t|pins|sss|tang|url|thp)"'; then continue; fi ;;
            *) continue ;;
        esac
        slot=${slot%:}
        grep -qx "$slot" <<< "$active" && ! grep -qx "$slot" <(away_slots) || continue
        proof=$(tang_password "$dev" "$slot") || continue
        if printf %s "$proof" | disk_test "$slot" && required_open "$dev" "$slot"; then survivor=$slot; return 0; fi
    done < <(clevis luks list -d "$dev" </dev/null 2>/dev/null)
    return 1
}
retire_slots() (
    set +ax
    ulimit -c 0
    export -n old password proof keys key    # even if the caller exported variables with these names
    umask 077
    export LC_ALL=C
    stop_disk() { echo "$1"; exit 0; }
    disk_idle || stop_disk busy
    dev=$(own_disks)
    [ -n "$dev" ] && [[ $dev != *$'\n'* ]] || stop_disk disk
    uuid=$(cryptsetup luksUUID "$dev" 2>/dev/null) && [ -n "$uuid" ] || stop_disk disk
    [ ! -s "$st/unlock.uuid" ] || [ "$uuid" = "$(cat "$st/unlock.uuid")" ] || stop_disk disk
    network_opens() {
        [ "${current:-own}" = own ] || { [ "$current" = "$(disksum "$st/disk.key")" ] &&
            cryptsetup open --test-passphrase --key-file "$st/disk.key" "$dev" >/dev/null 2>&1; }
    }
    network_opens || stop_disk disk
    head=$(cryptsetup luksDump "$dev" 2>/dev/null) || stop_disk disk
    active=$(printf '%s\n' "$head" | disk_slots) && [ -n "$active" ] || stop_disk disk
    # Match each pinned password to a specific slot. 2 means a rejected
    # passphrase. Other errors are not evidence that a password is absent.
    drop=()
    for password in $old; do
        match=
        for slot in $active; do
            if printf %s "$password" | disk_test "$slot"; then
                [ -z "$match" ] && ! token_slot "$slot" || stop_disk disk
                match=$slot
            else [ "$?" = 2 ] || stop_disk disk; fi
        done
        [ -z "$match" ] || drop[$match]=$password
    done
    [ "${#drop[@]}" -lt "$(grep -c . <<< "$active")" ] || stop_disk last
    disk_proof "${1:-}" && [ -z "${drop[$survivor]:-}" ] || stop_disk proof
    [ "${#drop[@]}" != 0 ] || stop_disk "done"     # cut off after the change, before its report
    [ "$(stat -f -c %T /dev/shm)" = tmpfs ] || stop_disk backup
    ram=$(mktemp -d /dev/shm/kiwi-disk.XXXXXX) || stop_disk backup
    trap 'rm -f "$ram/header"; rmdir "$ram"' EXIT
    cryptsetup luksHeaderBackup "$dev" --header-backup-file "$ram/header" >/dev/null 2>&1 && [ -s "$ram/header" ] || stop_disk backup
    same_disk() { [ "$dev" = "$(own_disks)" ] && [ "$uuid" = "$(cryptsetup luksUUID "$dev" 2>/dev/null)" ]; }
    rollback() {
        same_disk && cryptsetup luksHeaderRestore --batch-mode "$dev" --header-backup-file "$ram/header" >/dev/null 2>&1 \
            && printf %s "$proof" | disk_test "$survivor" && stop_disk restored
        trap - EXIT     # Leave the private RAM copy for recovery.
        stop_disk recovery
    }
    for slot in "${!drop[@]}"; do
        printf %s "${drop[$slot]}" | disk_test "$slot" || stop_disk disk
        printf %s "$proof" | disk_test "$survivor" || stop_disk proof
        disk_idle || stop_disk busy
        same_disk && [ "$head" = "$(cryptsetup luksDump "$dev" 2>/dev/null)" ] || stop_disk disk
        printf %s "$proof" | cryptsetup luksKillSlot --batch-mode --key-file=- "$dev" "$slot" >/dev/null 2>&1 || rollback
        head=$(cryptsetup luksDump "$dev" 2>/dev/null) || rollback
        active=$(printf '%s\n' "$head" | disk_slots) && ! grep -qx "$slot" <<< "$active" \
            && printf %s "$proof" | disk_test "$survivor" && network_opens || rollback
    done
    stop_disk "done"
)
'''

LOGINS = r'''
# This record outlives enrolment, including a leave interrupted after the profile switch.
lg=$st-logins
login_profile=/etc/authselect/custom/kanidm
login_rule=/etc/sudoers.d/kiwi-network
login_files=("$login_rule" /etc/kanidm/config /etc/kanidm/unixd /etc/kanidm/ca.pem)
login_units=(kanidm-unixd.service kanidm-unixd-tasks.service)

unix_pam() {
    awk '
        $1~/^(auth|account)$/ && $2~/^(sufficient|required|requisite)$/ {
            if ($3=="pam_unix.so") unix_ok[$1]=1
            if ($2=="sufficient" && unix_ok[$1] && $3~/^pam_(unix|localuser)\.so$/) done[$1]=1
            if ($2!="sufficient" && $3=="pam_deny.so" && !done[$1]) exit 1
        }
        END {if (!unix_ok["auth"] || !unix_ok["account"]) exit 1}' "$@" 2>/dev/null
}
local_names() {
    awk '{sub(/#.*/, "")}
        $1~/^(passwd|group|shadow|initgroups|sudoers):$/ {
            for (i=2; i<=NF; i++) {
                if ($i=="files") {ok[$1]=1; break}
                if (tolower($i)~/=return/) exit 1
            }
            if (!ok[$1]) exit 1
        }
        END {if (!ok["passwd:"] || !ok["group:"]) exit 1}' "$@"
}
login_stack() {
    authselect check >/dev/null 2>&1 && unix_pam /etc/pam.d/system-auth &&
        unix_pam /etc/pam.d/password-auth && local_names /etc/nsswitch.conf
}
login_put() {
    local name=$1
    shift
    sync -f "$lg" && mv -T "$@" "$lg/$name.new" "$lg/$name" && sync -f "$lg"
}
login_before() {
    # Never infer the previous profile from the distribution or from an old backup.
    local old f other
    [ ! -L "$lg" ] || return 1
    # A new enrolment supersedes the stub. Keep a previous enrolment's evidence.
    if [ -f "$lg/retry" ]; then rm -f "$lg/retry" && rmdir "$lg" 2>/dev/null; fi
    old=$(authselect current --raw 2>/dev/null) || return 1
    if [ -e "$lg" ]; then
        # A missing hash file cannot turn an existing snapshot into a first installation.
        if [ -e "$lg/active" ] || [ -d "$lg/saved" ]; then login_ours; return; fi
        if [ -s "$lg/before" ]; then
            [ "$old" = "$(cat "$lg/before")" ]
            return
        fi
        # A cut before the first rename can leave only temporary files.
        other=$(find "$lg" -mindepth 1 -maxdepth 1 ! \( -type f -name '*.new' -links 1 \) -print -quit) || return 1
        [ -z "$other" ] || return 1
    fi
    # Older agents can still update their profile, but there is no record to authorise its removal.
    [ "${old%% *}" != custom/kanidm ] || return 1
    [ -n "$old" ] && authselect check >/dev/null || return 1
    for f in "$login_profile" "${login_files[@]}"; do
        [ ! -e "$f" ] && [ ! -L "$f" ] || return 1
    done
    mkdir -p -m 0700 "$lg" && printf '%s\n' "$old" > "$lg/before.new" && login_put before
}
login_saved() {
    local new=$lg/saved.new
    [ -s "$lg/before" ] && [ "$(authselect current --raw)" = custom/kanidm ] || return 1
    rm -rf "$new" && mkdir "$new" && cp -a "${login_files[@]}" "$login_profile" "$new/" &&
        login_files_ours "$new" || return 1
    if [ -d "$lg/saved" ]; then
        login_put saved --exchange && rm -rf "$new" || return 1
    else login_put saved || return 1; fi
    login_stamp active
}
login_stamp() {
    sha256sum /etc/pam.d/{system-auth,password-auth} /etc/nsswitch.conf > "$lg/$1.new" 2>/dev/null &&
        login_put "$1"
}
login_systemctl() { systemctl "$@" >/dev/null 2>&1; }
login_enabled() {   # By the word, not the exit code: Kanidm's second service is a static one, which is-enabled takes for enabled and nothing
    # switches off (Fedora 45, lab, 2 Jan 2027). A word that is not known here counts as enabled
    case $(systemctl is-enabled "$1" 2>/dev/null) in static|indirect|disabled|masked|masked-runtime|not-found) return 1 ;; esac
}
login_module() {
    local modules
    modules=$(LC_ALL=C semodule -l --checksum 2>/dev/null) || return 1
    awk '$1=="kiwi-kanidm2" {if (NF < 2) exit 1; print}' <<< "$modules"
}
login_sum() {   # FILE or FOLDER: every name in it, its kind, where a link leads and every file's content, as one checksum
    local names contents
    [ -e "$1" ] || [ -L "$1" ] || return 1
    names=$(find "$1" -printf '%P %y %l\n') && names=$(LC_ALL=C sort <<< "$names") &&
        contents=$(set -o pipefail; find "$1" -type f -print0 | LC_ALL=C sort -z | xargs -0r sha256sum | cut -c1-64) || return 1
    printf '%s\n%s' "$names" "$contents" | sha256sum
}
login_same() {  # (without diff: a small system may have none)
    local sum
    sum=$(login_sum "$1") && [ -n "$sum" ] && [ "$sum" = "$(login_sum "$2")" ]
}
login_files_ours() {
    local f saved=${1:-$lg/saved}
    for f in "$login_profile" "${login_files[@]}"; do
        if [ -f "$lg/moving" ] && [ ! -e "$f" ] && [ ! -L "$f" ]; then continue; fi
        [ ! -L "$f" ] && login_same "$saved/${f##*/}" "$f" || return 1
    done
}
login_ours() {
    local current module
    current=$(authselect current --raw) && authselect check >/dev/null || return 1
    if [ "$current" = custom/kanidm ]; then
        sha256sum --status -c "$lg/active" 2>/dev/null || return 1
    else
        [ -f "$lg/moving" ] && [ "$current" = "$(cat "$lg/before")" ] || return 1
        [ ! -e "$lg/switched" ] || sha256sum --status -c "$lg/switched" 2>/dev/null || return 1
    fi
    if [ -f "$lg/module" ]; then
        module=$(login_module) && [ -s "$lg/module" ] || return 1
        [ -z "$module" ] && [ -f "$lg/moving" ] || [ "$module" = "$(cat "$lg/module")" ] || return 1
    elif [ -f "$lg/kiwi-kanidm2.cil" ]; then return 1; fi
    login_files_ours
}
login_target() {    # Ask authselect to render each file separately. One complete PAM stack cannot stand in for the other.
    local pam rendered
    target_lock=
    read -ra previous < "$lg/before" && [[ ${previous[0]} =~ ^[a-zA-Z0-9] ]] || return 1
    for pam in system-auth password-auth; do
        rendered=$(authselect test "${previous[@]}" "--$pam") && unix_pam <<< "$rendered" &&
            ! grep -qw pam_kanidm.so <<< "$rendered" || return 1
        if grep -qw pam_faillock.so <<< "$rendered"; then target_lock=yes; fi
    done
    rendered=$(authselect test "${previous[@]}" --nsswitch) && local_names <<< "$rendered" &&
        ! grep -Eq '^(passwd|group):.*\bkanidm\b' <<< "$rendered"
}
password_set() {
    # Never ask NSS about a password or put a hash on a command line. Reject unknown or truncated hashes.
    awk -F: -v u="$1" -v now="$(($(date +%s)/86400))" '
        function hash(s, a,n,len) {
            if (s !~ /^\$[a-zA-Z0-9]+\$[^:]+\$[.\/a-zA-Z0-9]+$/) return 0
            n=split(s,a,/\$/); len=length(a[n])
            return (a[2]=="6" && len==86) || (a[2]=="5" && len==43) || (a[2]=="1" && len==22) ||
                   (a[2]~/^[gy]$/ && n==5 && len==43) || (a[2]~/^2[aby]$/ && len==53)
        }
        $1==u && hash($2) && ($8=="" || ($8~/^[0-9]+$/ && $8+0>now)) &&
        ($3=="" || ($3~/^[0-9]+$/ && $3>0 && ($5=="" || ($5~/^[0-9]+$/ && $3+$5>now)))) {ok=1}
        END {exit !ok}' /etc/shadow
}
login_pam() {
    awk '
        $1~/^(auth|account)$/ {
            if ($2~/^(include|substack)$/ && $3~/^(system|password)-auth$/) ok[$1]=1
            if ($2~/^(required|requisite|sufficient)$/ && $3=="pam_unix.so") ok[$1]=1
            if ($2~/^(required|requisite)$/ && $3=="pam_deny.so") exit 1
        }
        END {if (!ok["auth"] || !ok["account"]) exit 1}' "$1" 2>/dev/null
}
local_sudo() {
    local group rule grants parsed
    login_pam /etc/pam.d/sudo && parsed=$(LC_ALL=C visudo -c) || return 1
    for group in wheel sudo; do
        awk -F: -v g="$group" -v id="$2" -v u="$1" '
            $1==g && $3~/^[0-9]+$/ && ($3==id || index("," $4 ",", "," u ",")) {ok=1} END {exit !ok}' /etc/group || continue
        # sudo -l alone might be answering from the network. Require an independent local grant too.
        for rule in /etc/sudoers /etc/sudoers.d/*; do
            [ -f "$rule" ] && [ "$rule" != "$login_rule" ] || continue
            case "${rule##*/}" in *.*|*~) continue ;; esac
            [ "$rule" = /etc/sudoers ] || grep -Fxq "$rule: parsed OK" <<< "$parsed" || continue
            grep -Eq "^[[:space:]]*%$group[[:space:]]+ALL[[:space:]]*=[[:space:]]*$all_root" "$rule" || continue
            grants=$(LC_ALL=C sudo -n -l -U "$1") && grep -Eq "^[[:space:]]*$all_root" <<< "$grants" &&
                ! grep -Eq '(^|[ ,])(rootpw|runaspw|targetpw)([ ,]|$)|^[[:space:]]*\(.*\).*!' <<< "$grants" && return 0
        done
    done
    return 1
}
local_admin() {
    local user field uid gid shell line tty tally check_lock=$target_lock
    local all_root='\((ALL|root)([[:space:]]*:[[:space:]]*ALL)?\)[[:space:]]*((NO)?PASSWD:[[:space:]]+)?ALL[[:space:]]*(#.*)?$'
    login_pam /etc/pam.d/login || return 1
    if grep -qsw pam_faillock.so /etc/pam.d/{login,sudo,system-auth,password-auth}; then check_lock=yes; fi
    while IFS=: read -r user field uid gid _ _ shell; do
        [ "$field" = x ] || continue
        [[ $uid =~ ^[0-9]+$ && $gid =~ ^[0-9]+$ ]] || continue
        [[ $user =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] && [ -x "$shell" ] && grep -Fxq "$shell" /etc/shells || continue
        case "$shell" in */false|*/nologin|*/sync|*/shutdown|*/halt) continue ;; esac
        password_set "$user" || continue
        # A previous profile can turn lockout back on. Do not rely on an account with outstanding failures.
        if [ -n "$check_lock" ]; then
            tally=$(LC_ALL=C faillock --user "$user") && ! grep -Eq '[[:space:]]V[[:space:]]*$' <<< "$tally" || continue
        fi
        line=$(getent passwd "$user") && [ "$(cut -d: -f1,3,4,7 <<< "$line")" = "$user:$uid:$gid:$shell" ] || continue
        if [ "$user:$uid" = root:0 ]; then
            for tty in tty{1..6}; do
                [ ! -e /etc/securetty ] || grep -qx "$tty" /etc/securetty || continue
                login_systemctl is-active --quiet "getty@$tty.service" && return 0
            done
        elif [ "$uid" -gt 0 ] && [ ! -e /etc/nologin ] && [ ! -e /run/nologin ] && local_sudo "$user" "$gid"; then
            return 0
        fi
    done < /etc/passwd
    return 1
}
local_access() {
    [ "$(authselect current --raw)" = "$1" ] && login_stack && local_admin &&
        { grep -Eqs 'pam_kanidm|^(passwd|group):.*\bkanidm\b' /etc/pam.d/{system-auth,password-auth} /etc/nsswitch.conf; [ "$?" = 1 ]; }     # (2: a file is gone)
}
login_question() {
    local user home sessions
    sessions=$({
        loginctl list-sessions --no-legend 2>/dev/null | awk '{print $3}'
        [ -z "${SUDO_USER:-}" ] || echo "$SUDO_USER"
        [[ ${PKEXEC_UID:-} =~ ^[0-9]+$ ]] && getent passwd "$PKEXEC_UID" | cut -d: -f1
    } | sort -u)
    echo "All home folders and their files will stay on this computer."
    {
        getent -s kanidm passwd
        # Some NSS clients only answer for a single name. managed() sets home_alias to name.
        for home in /home/*; do
            [ ! -d "$home" ] || getent -s kanidm passwd -- "${home##*/}"
        done
        while read -r user; do
            [ -z "$user" ] || getent -s kanidm passwd -- "$user"
        done <<< "$sessions"
    } 2>/dev/null | sort -u -t: -k1,1 | while IFS=: read -r user _ _ _ _ home _; do
        [[ $user =~ ^[a-zA-Z0-9_.@-]{1,80}$ ]] && ! cut -d: -f1 /etc/passwd | grep -Fxq -- "$user" || continue
        [ ! -d "$home" ] || echo "The home folder for $user will stay."
        if grep -Fxq -- "$user" <<< "$sessions"; then
            echo "If you remove network logins, $user cannot log in here again."
            echo "The current session stays open."
        fi
    done
    echo "Remove network logins and admin rights from this computer?"
}
login_begin() {
    # Never replace the rollback record on a second run.
    [ ! -f "$lg/moving" ] || return 0
    local unit mods
    {
        if [ -f "$lg/module" ]; then
            mods=$(semodule -l 2>/dev/null) || return 1
            if grep -qx kiwi-kanidm2 <<< "$mods"; then echo module || return 1; fi
        fi
        for unit in "${login_units[@]}"; do
            if login_enabled "$unit"; then echo "enable $unit" || return 1; fi
            if login_systemctl is-active --quiet "$unit"; then echo "start $unit" || return 1; fi
        done
    } > "$lg/moving.new" && login_put moving
}
login_restore() {
    local f unit mods tmp saved failed=
    # A failed sync after the rename must never leave a receipt for a change we roll back.
    if [ -f "$lg/removed" ]; then rm -f "$lg/removed" && sync -f "$lg" || return 1; fi
    if grep -qx module "$lg/moving"; then
        if ! mods=$(semodule -l 2>/dev/null); then failed=1
        elif ! grep -qx kiwi-kanidm2 <<< "$mods"; then semodule -i "$lg/kiwi-kanidm2.cil" >/dev/null 2>&1 || failed=1
        fi
        [ "$(login_module)" = "$(cat "$lg/module")" ] || failed=1
    fi
    for f in "${login_files[@]}" "$login_profile"; do
        saved=$lg/saved/${f##*/}
        if [ ! -e "$f" ] && [ ! -L "$f" ]; then
            # A cut during the copy must not leave a partial file that looks like a hand edit.
            tmp=$(mktemp -d "${f%/*}/.kiwi.XXXXXXXX") || return 1
            cp -a "$saved" "$tmp/item" && login_same "$saved" "$tmp/item" &&
                sync -f "$tmp" && mv -nT "$tmp/item" "$f" || failed=1
            rmdir "$tmp" 2>/dev/null || rm -rf "$tmp"
        fi
        login_same "$saved" "$f" || failed=1
    done
    for unit in "${login_units[@]}"; do
        if grep -Fxq "enable $unit" "$lg/moving"; then login_systemctl enable -q "$unit" || failed=1; fi
        if grep -Fxq "start $unit" "$lg/moving"; then login_systemctl start "$unit" || failed=1; fi
    done
    # The providers and their files must be back before NSS or PAM can depend on them.
    [ -z "$failed" ] && sync || return 1
    if [ "$(authselect current --raw)" = "$(cat "$lg/before")" ]; then
        authselect select custom/kanidm >/dev/null || return 1
    fi
    [ "$(authselect current --raw)" = custom/kanidm ] && login_stack && login_stamp active &&
        rm -f "$lg/switched" "$lg/moving"
}
login_remove() {
    local unit old mods f tmp
    [ -n "$retry" ] || [ "$(cat "$st/kind")" = managed ] || return 1
    login_ours && login_stack && login_target && local_admin && login_begin || return 1
    old="${previous[*]}"
    if [ "$(authselect current --raw)" = custom/kanidm ]; then
        authselect select "${previous[@]}" >/dev/null || return 1
    fi
    # Make the verified local path durable before retiring either network facility.
    local_access "$old" && sync -f /etc/nsswitch.conf && login_stamp switched || return 1
    login_files_ours && rm -f "$login_rule" && [ ! -e "$login_rule" ] && local_access "$old" || return 1
    login_systemctl disable --now -q "${login_units[@]}" && local_access "$old" || return 1
    for unit in "${login_units[@]}"; do
        if login_systemctl is-active --quiet "$unit" || login_enabled "$unit"; then return 1; fi
    done
    login_files_ours && rm -f "${login_files[@]:1}" && local_access "$old" || return 1
    for f in "${login_files[@]:1}"; do [ ! -e "$f" ] || return 1; done
    if grep -qx module "$lg/moving"; then
        mods=$(semodule -l 2>/dev/null) || return 1
        if grep -qx kiwi-kanidm2 <<< "$mods"; then
            [ "$(login_module)" = "$(cat "$lg/module")" ] && semodule -r kiwi-kanidm2 >/dev/null 2>&1 || return 1
        fi
        mods=$(semodule -l 2>/dev/null) && ! grep -qx kiwi-kanidm2 <<< "$mods" && local_access "$old" || return 1
    fi
    login_ours || return 1
    if [ -d "$login_profile" ]; then
        # Retire the entire profile before deleting any part of it.
        tmp=$(mktemp -d "${login_profile%/*}/.kiwi.XXXXXXXX") &&
            mv -T "$login_profile" "$tmp/profile" && sync -f "$tmp" && rm -rf "$tmp" || return 1
    fi
    for f in "$login_profile" "${login_files[@]}"; do [ ! -e "$f" ] && [ ! -L "$f" ] || return 1; done
    local_access "$old" && sync && : > "$lg/removed.new" && login_put removed
}
login_decide() {
    local reply rc verified=
    choice= preview= explained=
    case $# in
        0) ;;
        1) [ "$1" = --check-logins ] && preview=yes || return 2 ;;
        2) [ "$1" = --logins ] && [[ $2 = remove || $2 = keep ]] && choice=$2 || return 2 ;;
        *) return 2 ;;
    esac
    if [ -z "$retry" ] && { [ "$(cat "$st/kind" 2>/dev/null)" != managed ] ||
        { [ ! -d "$lg" ] && [ ! -f "$login_rule" ] && [ ! -d "$login_profile" ]; }; }; then
        choice=none
        return 0
    fi
    if [ -f "$lg/removed" ]; then choice=done; return 0; fi
    if login_ours 2>/dev/null && login_target 2>/dev/null && login_stack 2>/dev/null; then verified=yes; fi
    if [ -z "$verified" ]; then
        [ -z "$preview" ] || echo keep
        echo "Network logins and admin rights stay because the login settings changed or the original settings could not be verified."
        choice=keep explained=yes
        [ -f "$lg/moving" ] || choice=unrecorded
    elif ! local_admin 2>/dev/null; then
        [ -z "$preview" ] || echo keep
        echo "Network logins and admin rights stay because the agent could not verify a local administrator with a password."
        echo "Give a local administrator a password, then run sudo kiwi-client-agent leave again."
        choice=keep explained=yes
    elif [ -n "$preview" ]; then
        echo ask
        login_question
    elif [ -z "$choice" ]; then
        # A report may run while the person decides. login_remove verifies again under the lock.
        exec 9>&-
        held=
        local advice="Give a local administrator a password if needed, then run sudo kiwi-client-agent leave in a terminal."
        if [ -t 0 ] && [ -z "${PKEXEC_UID:-}" ]; then
            login_question
            while [ -z "$choice" ]; do
                echo "Answer yes or no."
                IFS= read -r reply || return 1
                case "${reply,,}" in yes|y) choice=remove ;; no|n|"") choice=keep ;; esac
            done
        elif [[ ${PKEXEC_UID:-} =~ ^[1-9][0-9]*$ ]]; then
            # Kiwi Agent invokes leave through polkit. Run the dialog in that user's session.
            if ! command -v zenity >/dev/null; then
                choice=keep
                echo "The agent could not ask you."
                echo "$advice"
                return 0
            fi
            reply=$(systemd-run --user --machine="$PKEXEC_UID@.host" --quiet --collect --wait --pipe \
                zenity --question --no-markup --default-cancel --title="Leave network" --text="$(login_question)" \
                --ok-label=Remove --cancel-label=Cancel --extra-button=Keep); rc=$?
            if [ "$reply" = Keep ]; then choice=keep
            elif [ "$rc" = 0 ] && [ -z "$reply" ]; then choice=remove
            else echo "Nothing changed. Run sudo kiwi-client-agent leave in a terminal to choose again."; return 1; fi
        else
            echo "Nothing changed because the agent could not ask you."
            echo "$advice"
            return 1
        fi
    fi
}
login_finish() {
    if [ "$choice" = remove ]; then
        if ! login_remove; then
            if [ ! -f "$lg/moving" ]; then echo "The login settings changed before removal. They stayed in place."
            elif login_restore; then echo "A check failed. The agent restored network logins and admin rights."
            else echo "The agent could not restore all login settings. Stay logged in and check the login settings now."; fi
            return 1
        fi
        [ -n "$only_logins" ] || echo "The agent removed network logins and admin rights. All home folders are still here."
    elif [ "$choice" = keep ]; then
        if [ -f "$lg/moving" ]; then
            login_ours && login_restore || { echo "The interrupted change needs review. Stay logged in and check the login settings now."; return 1; }
        fi
        [ -n "$explained" ] || echo "Network logins and admin rights stay on this computer."
    fi
}
login_lock() {
    # $1: leaving is decided. Only then a report that hangs is ended.
    exec 9>/run/kiwi-client-agent.lock
    ! flock -w 60 9 || { held=yes; return 0; }
    [ -n "$1" ] || return 1
    systemctl stop -q kiwi-client-agent.service 2>/dev/null
    flock -w 10 9 && held=yes
}
login_start() {
    [ "$(id -u)" = 0 ] || { echo "as root: sudo $0 leave" >&2; exit 2; }
    only_logins= held=
    if [ -z "$retry" ] && [ "$#" = 4 ] && [ "$2" = --logins ] && [ "$3" = remove ] && [ "$4" = --only-logins ]; then
        only_logins=yes
        set -- leave --logins remove
    fi
    # Read a complete record, even when a report is replacing it. What may still end without leaving never stops the agent.
    if [ -n "$only_logins" ] || [ "${2:-}" = --check-logins ] || { [ "$#" = 1 ] && [ -d "$lg" ]; }; then
        login_lock "" || { echo "The agent is busy. Run leave again in a minute." >&2; exit 1; }
    elif [ -d "$lg" ]; then
        login_lock yes || { echo "The agent is busy. Run leave again in a minute." >&2; exit 1; }
    fi
    login_decide "${@:2}" || { rc=$?; [ "$rc" != 2 ] || echo "Choose --logins remove or --logins keep." >&2; exit "$rc"; }
    if [ -n "$preview" ]; then
        if [ "$choice" = none ] && { [ -f "$login_rule" ] || [ -d "$login_profile" ]; }; then
            echo keep
        elif [ "$choice" = none ] || [ "$choice" = done ]; then echo "$choice"; fi
        exit 0
    fi
    if [ -n "$only_logins" ]; then
        case "$choice" in
        remove|done) return 0 ;;
        none) [ ! -f "$login_rule" ] && [ ! -d "$login_profile" ] || exit 1; only_logins=none; return 0 ;;       # (nothing to take away)
        *) exit 1 ;;
        esac
    fi
    # Only after the answer may we stop a report that would put the settings back.
    [ -n "$held" ] || login_lock yes || [ "$choice" = none ] || { echo "The agent is busy. Run leave again in a minute."; exit 1; }
    # A removal could have completed while the question was on screen.
    [ ! -f "$lg/removed" ] || choice=done
    if [ -n "$retry" ]; then
        login_finish || exit 1
        [ "$choice" = keep ] || { rm -rf "$lg"; rm -f "$0" "$0.new"; }
        exit 0
    fi
}
# End of login cleanup.

'''

SCRIPT = r'''#!/bin/bash
# kiwi-server: this computer's agent (docs/design/clients.md). Every minute it tells the control
# node how this computer is. Signed with a key pair of its own (sign.pem, which never leaves it), sent
# over the network's own HTTPS. Away from the network it says nothing and tries again a minute later.
# The control node's answer says which profile is this computer's (the network's CA, its VPN, how
# names are asked) and may carry orders, both signed with the key it has for this computer (key):
# update the system now, apply the profile now. Nothing else: never a command.
d=%(dir)s
VERSION=%(version)s
KS_NEEDS=0.7.0          # the kiwi-killswitch it works with, or a later one (clientagent.KS_NEEDS)
KS_MANAGED=0.7.0        # and on a managed computer: its app and switch for everybody (clientagent.KS_MANAGED)
st=/var/lib/kiwi-client
retry=
if [ -f "$d/conf" ]; then
    . "$d/conf" || exit 0
    if [ "${1:-}" != leave ]; then
        [ ! -f "$st-logins/moving" ] || exit 0
        mkdir -p -m 0700 "$st" 2>/dev/null
    fi
elif [ -f "$st-logins/retry" ] && [ "${1:-}" = "leave" ]; then retry=yes
else exit 0; fi
''' + LOGINS.replace("%", "%%") + r'''
[ -z "$retry" ] || login_start "$@"

say() { logger -t kiwi-client-agent "$*"; }
disksay() {     # WORDS: said once, not with every report while it is tried again
    [ "$(cat "$st/disk.said" 2>/dev/null)" = "$1" ] && return 0
    printf '%%s\n' "$1" > "$st/disk.said"; say "$1"
}
ks_needs() { if [ "$(cat "$st/kind" 2>/dev/null)" = managed ]; then echo "$KS_MANAGED"; else echo "$KS_NEEDS"; fi; }
ks_new() { local n; n=$(ks_needs); [ -n "$1" ] && [ "$(printf '%%s\n%%s\n' "$n" "$1" | sort -V | head -n 1)" = "$n" ]; }      # VERSION: new enough
# With the kill switch in full, the control node's LAN address is not reached (the LAN is closed): its VPN address is, at home too
''' + machineagent.WAYS.strip("\n").replace("%", "%%") + "\n" + unitsh.HMAC.strip("\n").replace("%", "%%") + r'''
''' + (DISK_WORDS + RETIRE).replace("%", "%%") + r'''
luks() {        # the LUKS disk the system starts from (under /sysroot on Fedora Atomic, else /), and once bound the one with
    # its UUID: not the first one lsblk lists, which may be a stick or a second encrypted disk (the outside review of
    # 20 Dec 2026, L1: its slot was unbound on whatever disk came first)
    local m src u
    u=$(cat "$st/unlock.uuid" 2>/dev/null)
    if [ -n "$u" ]; then [ -e "/dev/disk/by-uuid/$u" ] && readlink -f "/dev/disk/by-uuid/$u"; return 0; fi
    for m in /sysroot /; do
        src=$(findmnt -nvo SOURCE "$m" 2>/dev/null | head -n 1)
        case $src in /dev/*) lsblk -sprno NAME,FSTYPE "$src" 2>/dev/null | awk '$2 == "crypto_LUKS" {print $1; exit}'; return 0 ;; esac
    done
    # no device under the system's root to be seen (a container, an odd mount): only a single LUKS disk is taken
    lsblk -rpno NAME,FSTYPE 2>/dev/null | awk '$2 == "crypto_LUKS" {n++; d = $1} END {if (n == 1) print d}'
}
slots() { clevis luks list -d "$1" 2>/dev/null | cut -d: -f1 | sort; }
put() { sync "$1.new" 2>/dev/null; mv -f "$1.new" "$1" && { sync -f "$1" 2>/dev/null || true; }; }     # FILE.new becomes FILE in one step, for good
tang_opens() {  # SLOT of $dev: its Tang servers give its key now, all that it requires
    local k
    k=$(tang_password "$dev" "$1") && printf '%%s' "$k" | disk_test "$1" && required_open "$dev" "$1"
}
left_over() {   # what a new binding that did not come to its end left on $dev beside $slot: the slots that were not there before it, and the one that
    # it replaces (unlock.before: the slots before it, the sum of its policy, the one it replaces). Status 1: they cannot be read now.
    # Never one for away from home: it would be taken for the home's, or the home's go for it
    local was= old= here n
    [ -s "$st/unlock.before" ] || return 0
    here=$(clevis luks list -d "$dev" </dev/null 2>/dev/null) || return 1
    { IFS= read -r was; IFS= read -r n; IFS= read -r old; } < "$st/unlock.before"
    for n in $(cut -d: -f1 <<< "$here" | grep -vxFf <(away_slots)); do
        [ "$n" != "$slot" ] || continue
        [ "$n" != "$old" ] && [[ " $was " == *" $n "* ]] || echo "$n"
    done
}
# Away from home (kiwi-server's away.py): a LUKS slot of its own beside the one for home, bound to its key behind the masters' public port.
# It is the highest free one: Clevis tries them in their order, and at home the first one opens without the Internet
away_free() {   # DEV: that slot. None where the header or its bindings cannot be read whole: somebody else's would pass for a free one
    local head listed
    head=$(LC_ALL=C cryptsetup luksDump "$1" </dev/null 2>/dev/null) && disk_slots <<< "$head" >/dev/null &&
        listed=$(clevis luks list -d "$1" </dev/null 2>/dev/null) || return 1
    awk '/^Version:/ {v=$2} /^Key Slot [0-7]: ENABLED/ {u[substr($3,1,1)+0]=1} /^[0-9]+: / {sub(":","",$1); u[$1+0]=1}
        /^Keyslots:/ {k=1} /^Digests:/ {k=0} k && /^  [0-9]+: / {sub(":","",$1); u[$1+0]=1}      # (and the numbers of the tokens)
        END {for (i=(v==1 ? 7 : 31); i>0; i--) if (!(i in u)) {print i; exit 0}; exit 1}' <<< "$head"$'\n'"$listed"
}
away_urls() { grep -oE '"url":[[:space:]]*"[^"]*"' | cut -d'"' -f4 | sort -u; }        # the Tang servers of a policy, or of a binding as Clevis lists it
away_noted() {  # DEV SLOT SUM: the binding for away from home, and its token's sum: its number may be somebody else's later. The slot last (bound_by)
    local t; t=$(token_sum "$1" "$2") || return 1
    echo "$3" > "$st/away.sum.new" && put "$st/away.sum" && echo "$t" > "$st/away.token.new" && put "$st/away.token" &&
        echo "$2" > "$st/away.slot.new" && put "$st/away.slot"
}
away_unbind() {     # DEV SLOT: a missing slot is already gone. Keep the home slot and the last way in.
    local listed
    [ -n "$1" ] && [[ $2 =~ ^[0-9]+$ ]] && [ "$2" != "$(cat "$st/unlock.slot" 2>/dev/null)" ] || return 1
    listed=$(clevis luks list -d "$1" 2>/dev/null) || return 1
    grep -q "^$2:" <<< "$listed" || return 0
    can_unbind "$1" "$2" && clevis luks unbind -d "$1" -s "$2" -f </dev/null >/dev/null 2>&1
}
away_rollback() {   # DEV: what a new binding left that did not come to its end (away.rollback: its slot, the sum of its policy, its Tang servers)
    local new sum listed
    [ -s "$st/away.rollback" ] || return 0
    { IFS= read -r new; IFS= read -r sum; } < "$st/away.rollback"
    if [ "$new" != "$(cat "$st/away.slot" 2>/dev/null)" ] && listed=$(clevis luks list -d "$1" </dev/null 2>/dev/null); then
        listed=$(grep "^$new:" <<< "$listed")
        # (not made, or somebody else's by now: only what this agent made goes)
        if [ -z "$listed" ] || [ "$(away_urls <<< "$listed")" != "$(sed 1,2d "$st/away.rollback")" ]; then new=
        # Shut off after the one before went: this is the only one for away from home, and the next may have to wait for its Tang servers
        elif [ -s "$st/away.slot" ] && slot_gone "$1" "$(cat "$st/away.slot")"; then away_noted "$1" "$new" "$sum" && new=
        elif away_unbind "$1" "$new"; then new=; fi
    elif [ "$new" = "$(cat "$st/away.slot" 2>/dev/null)" ]; then new=; fi
    [ -n "$new" ] || { rm -f "$st/away.rollback"; return; }
    disksay "The disk still has both bindings for away from home. The agent will try again."
    return 1
}
away_old() {    # DEV: the noted one goes, as long as it is the one that this agent made. Status 1: it is still there, or cannot be read now
    local n t
    n=$(cat "$st/away.slot" 2>/dev/null); [ -n "$n" ] || return 0
    ! slot_gone "$1" "$n" || return 0
    t=$(token_sum "$1" "$n") && [ -s "$st/away.token" ] || return 1
    if [ "$t" = "$(cat "$st/away.token")" ]; then away_unbind "$1" "$n"
    else disksay "Slot $n of the disk has another binding than the agent's. It stays."; fi
}
away_gone() {
    away_rollback "$1" && away_old "$1" || return 1
    rm -f "$st/away.slot" "$st/away.sum" "$st/away.token"
}
away_asked() {  # POLICY [signed]: does one of its addresses answer from here? `signed`: with the key that signed the policy's advertisement. On demand
    # it gives nothing else until a person unlocks
    local url adv got
    while IFS= read -r url && IFS= read -r adv; do
        got=$(curl -sfg -m 8 "$url/adv" </dev/null 2>/dev/null) && [ -n "$got" ] || continue
        [ -n "${2:-}" ] || return 0
        jose fmt -j "$got" -Og payload -SyOg keys -AUo- 2>/dev/null | jose jwk use -i- -r -u verify -o- 2>/dev/null | jose jws ver -i "$adv" -k- >/dev/null 2>&1 && return 0
    done < <(sed 's/{"adv":/\n&/g' <<< "$1" | sed -n 's/^{"adv":\(.*\),"url":"\([^"]*\)"}.*$/\2\n\1/p')
    return 1
}
away_answers() { if [ -e "$st/away.auto" ]; then tang_answers "$1"; else away_asked "$1" signed; fi; }        # POLICY
away_bytes() {  # DEV: what the one for away from home takes of a LUKS2 header: its token, and at least 200 for its slot
    local id
    id=$(LC_ALL=C cryptsetup luksDump "$1" </dev/null 2>/dev/null | awk -v s="$(cat "$st/away.slot")" '/^Tokens:/ {t=1} /^Digests:/ {t=0}
        t && /^  [0-9]+: / {id=$1; sub(":","",id)} t && $1=="Keyslot:" && $2==s {print id; exit}') && [ -n "$id" ] || return 1
    id=$(cryptsetup token export --token-id "$id" "$1" </dev/null 2>/dev/null) && [ -n "$id" ] && echo $((${#id} + 200))
}
fits() {        # DEV POLICY [PROOF], once a key of the disk is proven: room for one more binding in the LUKS header (0; 4: none). The one for away from
    # home makes room, when there is one and that is enough, and when the Tang servers of the new one answer with its key (5: not now)
    local rc more; tang_fits "$1" "$2" && return 0; rc=$?
    [ "$rc" = 4 ] && [ -s "$st/away.slot" ] && more=$(away_bytes "$1") && tang_fits "$1" "$2" "$more" || return "$rc"
    "${3:-tang_answers}" "$2" || return 5
    away_gone "$1" || return "$rc"
    tang_fits "$1" "$2"
}
''' + (awayboot.SH + pcboot.SH).strip("\n").replace("%", "%%") + r'''
image_now() {   # Whether the OS image that runs brings Kiwi Agent's part of the boot system and is the one of the next start: with an update staged, or
    # an older image chosen, the kernel arguments are the other one's, which may need them
    [ -e /run/ostree-booted ] && [ -d /run/kiwi-away ] && [ ! -e /run/ostree/staged-deployment ] && [[ $(ostree admin status 2>/dev/null) = "* "* ]]
}
if [ "${1:-}" = boot-ssh ]; then pc_reconcile; exit; fi
if [ "${1:-}" = prove-disk ]; then
    [ "$(id -u)" = 0 ] || { echo "Run sudo kiwi-client-agent prove-disk on this computer." >&2; exit 2; }
fi
if [ "${1:-}" = bind ] || [ "${1:-}" = update ]; then
    exec 6>/run/kiwi-client-disk.lock && flock -w 60 6 || exit 1
fi
if [ "${1:-}" = bind ]; then
    # once, by the person at the computer: its disk bound to the network's rings (its profile's
    # policy), beside its passphrase, which keeps working. clevis asks for that passphrase.
    [ "$(id -u)" = 0 ] || { echo "as root: sudo $0 bind" >&2; exit 2; }
    [ -s "$st/unlock.json" ] || { echo "this computer's profile has no Clevis policy: the network's settings give it one (unlock: rings: under its name in clients:); then wait a minute and run this again" >&2; exit 2; }
    dev=$(luks); [ -n "$dev" ] || { echo "no encrypted disk here: nothing to bind" >&2; exit 2; }
    if command -v rpm-ostree >/dev/null 2>&1 && command -v clevis >/dev/null 2>&1 \
        && { lsinitrd -m 2>/dev/null; lsinitrd -m "/usr/lib/modules/$(uname -r)/initramfs.img" 2>/dev/null; } | grep -qx clevis; then
        # an image with clevis in its boot system (phoenix-desktop): nothing to layer, no local boot system
        echo "clevis is in the OS image and its initramfs already"
        # (its boot system starts the network itself where it has Kiwi Agent's part: image_kargs)
        image_now || grep -qw rd.neednet=1 /proc/cmdline || { rpm-ostree kargs --append-if-missing=rd.neednet=1 --append-if-missing=ip=dhcp >/dev/null || exit 1
            rm -f "$st/kargs.off"
            echo "the network at boot counts from the next start"; }
    elif command -v rpm-ostree >/dev/null 2>&1; then
        echo "clevis into the OS image and its initramfs, and the network at boot (rpm-ostree)"
        rpm-ostree install -y --idempotent clevis clevis-luks clevis-dracut >/dev/null || exit 1
        rpm-ostree initramfs --enable --arg=-a --arg=clevis --arg=-a --arg=clevis-pin-tang --arg=-a --arg=clevis-pin-sss >/dev/null || exit 1
        rpm-ostree kargs --append-if-missing=rd.neednet=1 --append-if-missing=ip=dhcp >/dev/null || exit 1
        command -v clevis >/dev/null 2>&1 || { echo "that counts from the next start: reboot the computer, then run this again"; exit 0; }
    elif command -v apt-get >/dev/null 2>&1; then
        echo "clevis and its initramfs part (apt)"
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q clevis clevis-luks clevis-initramfs >/dev/null || exit 1
        # No ip= for the kernel: clevis-initramfs asks for an address by itself where a cable is plugged in. With one, a laptop
        # without a network waited for DHCP after its typed password too, more than five minutes (lab, Debian 13, 29 Dec 2026)
        if [ -e /etc/default/grub.d/kiwi-clevis.cfg ]; then rm -f /etc/default/grub.d/kiwi-clevis.cfg; update-grub >/dev/null 2>&1; fi
    else
        command -v clevis >/dev/null 2>&1 || { echo "no rpm-ostree, no apt-get here: install clevis with its initramfs part, then run this again" >&2; exit 2; }
    fi
    cfg=$(cat "$st/unlock.json")
    if [ "${2:-}" = --stdin ]; then pass=$(cat)     # the app: the passphrase on stdin, from its own field
    else printf "the disk's LUKS password now (%%s): " "$dev" >&2; IFS= read -rs pass; echo >&2; fi
    # (proven before anything on the disk changes: the one for away from home may have to make room)
    printf '%%s' "$pass" | cryptsetup open --test-passphrase --key-file=- "$dev" >/dev/null 2>&1 || { echo "That password does not open the disk." >&2; exit 1; }
    fits "$dev" "$cfg" || {
        case $? in
            4) echo "$no_room" >&2; exit 4 ;;
            5) echo "$no_room The binding for away from home goes for it, once its Tang servers answer: not now." >&2; exit 4 ;;
        esac
        echo "$unknown_room" >&2; exit 1
    }
    before=$(slots "$dev")
    printf '%%s' "$pass" | clevis luks bind -y -k - -d "$dev" sss "$cfg" || exit 1
    pass=
    slots "$dev" | comm -13 <(printf '%%s\n' "$before") - | head -n 1 > "$st/unlock.slot"
    cryptsetup luksUUID "$dev" > "$st/unlock.uuid" 2>/dev/null || rm -f "$st/unlock.uuid"
    rm -f "$st/unlock.sum"; sha256sum < "$st/unlock.json" | cut -d' ' -f1 > "$st/unlock.unproved"
    sync -f "$st" 2>/dev/null       # (a power cut seconds later left a bound disk of which nobody here knew: it was never unbound. Lab, 31 Dec 2026)
    # Reported once its Tang servers open the disk: the control node takes the key before this one away on that word. On demand, and where they are
    # away, that is later (unlocked)
    if tang_opens "$(cat "$st/unlock.slot")"; then mv -f "$st/unlock.unproved" "$st/unlock.sum"; sync -f "$st" 2>/dev/null; fi
    command -v update-initramfs >/dev/null 2>&1 && update-initramfs -u -k all >/dev/null 2>&1
    echo "bound: from the next start the disk unlocks by the network's Tang servers, and still by its LUKS password"
    exit 0
fi
if [ "${1:-}" = update ]; then          # the system's update now, as the order does (the app's button)
    [ "$(id -u)" = 0 ] || { echo "as root: sudo $0 update" >&2; exit 2; }
    if command -v rpm-ostree >/dev/null 2>&1; then exec systemd-run --quiet --collect --unit=kiwi-update-now --wait rpm-ostree upgrade
    elif command -v apt-get >/dev/null 2>&1; then exec systemd-run --quiet --collect --unit=kiwi-update-now --wait \
        --setenv=DEBIAN_FRONTEND=noninteractive sh -c 'apt-get update -q && apt-get upgrade -y -q'
    fi
    echo "no rpm-ostree, no apt-get here" >&2; exit 2
fi
if [ "${1:-}" = apps ]; then            # a managed computer's apps as its profile lists them (apps.want): run by apps_job
    exec 8>/run/kiwi-client-apps.lock; flock -n 8 || exit 0
    [ -f "$st/apps.want" ] && err=$(mktemp) || exit 0; trap 'rm -f "$err"' EXIT
    say() { logger -t kiwi-client-agent "$*"; }
    apps=$(cat "$st/apps.want"); left=
    # an app taken off the list goes, when it was this that put it here; what its people saved in it stays in their home
    for a in $(cat "$st/apps" 2>/dev/null); do
        case ",$apps," in *",$a,"*) continue ;; esac
        if ! flatpak info --system "$a" >/dev/null 2>&1 || flatpak uninstall --system -y --noninteractive "$a" >/dev/null 2>"$err"; then
            grep -vx "$a" "$st/apps" > "$st/apps.new"; mv -f "$st/apps.new" "$st/apps"; say "$a is off this computer (it left the list)"
        else left=yes; say "$a did not go: $(tail -n 1 "$err" | cut -c1-120)"; fi
    done
    [ -z "$apps" ] || flatpak remote-add --system --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo >/dev/null 2>&1
    for a in $(printf '%%s' "$apps" | tr ',' ' '); do
        flatpak info --system "$a" >/dev/null 2>&1 && continue
        if flatpak install --system -y --noninteractive flathub "$a" >/dev/null 2>"$err"; then echo "$a" >> "$st/apps"; say "$a is on it now (Flathub, for everyone)"
        else left=yes; say "$a did not install: $(tail -n 1 "$err" | cut -c1-120)"; fi
    done
    # done, unless something is left or the list changed meanwhile: then it runs again
    [ "$(cat "$st/apps.want")" = "$apps" ] || { rm -f "$st/apps.tried"; left=yes; }
    [ -n "$left" ] || rm -f "$st/apps.want"
    exit 0
fi
ks_gui() {      # kiwi-killswitch's installer puts its app and its Quick Settings switch here for everybody while this file is there: made
    # before root's kiwi installs or updates it (its own word, 22 Dec 2026; older releases than 0.5.0 take no notice). Noted when
    # it is this agent's (ks.gui): any admin may make that file, and theirs stays
    [ -f /etc/kiwi-killswitch/gui-for-all ] && return 0
    mkdir -p -m 0755 /etc/kiwi-killswitch; : > "$st/ks.gui"; : > /etc/kiwi-killswitch/gui-for-all; chmod 0644 /etc/kiwi-killswitch/gui-for-all
}
ks_gui_off() {  # the file goes again, when this agent made it
    [ ! -e "$st/ks.gui" ] || rm -f /etc/kiwi-killswitch/gui-for-all "$st/ks.gui"
}
going() {       # FILE: an installer starts: noted on the disk with this boot, until it has ended well. One that failed or was cut (a power
    # cut, a restart) left some of its files, the first of them the program itself: that it is there says nothing
    cat /proc/sys/kernel/random/boot_id > "$st/$1" 2>/dev/null; sync -f "$st/$1" 2>/dev/null
}
if [ "${1:-}" = ks-install ]; then
    # a managed computer's kiwi-killswitch from its signed release, or a newer one when the one here is too old (ks_job
    # runs this as root). kiwi (kiwi-updater) installs it: root's part of kiwi first when it is not here, from a copy in
    # the OS image without asking the network, else from its own repository, its newest release checked against its
    # release key before anything of it runs. In kiwi's timer mode: root's own timer keeps both up to date from then on,
    # and nothing a user process starts makes root run kiwi. Never on a person's own computer
    [ "$(id -u)" = 0 ] || { echo "as root: sudo $0 ks-install" >&2; exit 2; }
    [ "$(cat "$st/kind" 2>/dev/null)" = managed ] || { echo "only on a managed computer: on your own, kiwi install kiwi-killswitch" >&2; exit 2; }
    exec 8>/run/kiwi-client-ks-install.lock; flock -n 8 || exit 0
    say() { logger -t kiwi-client-agent "$*"; }
    out=$(mktemp) || exit 0; tmp=
    trap 'rm -f "$out"; [ -z "$tmp" ] || rm -rf "$tmp"' EXIT
    # the key kiwi-updater's and kiwi-killswitch's releases are signed with (.github/allowed_signers in both)
    key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOgQc/J6GUopStnNbqhY0QM/k5krVteKyWj4e6qyZX+r'
    fail() {    # WORDS: what did not work, with the last line it said. Into its report (killswitch missing: WORDS) and its
        # journal; ks_job tries again an hour later, or `soon` 10 minutes later: a new desktop whose network was not up yet
        # has its Internet beside the VPN until then
        local last again="an hour"
        if [ -n "${soon:-}" ]; then again="10 minutes"; touch -d "50 minutes ago" "$st/ks.tried"; fi
        last=$(grep -v '^[[:space:]]*$' "$out" 2>/dev/null | tail -n 1 | sed "s/^\(error\|warning\|fatal\): //; s/ '[^']*'//" | tr -cd ' -~' | cut -c1-100)
        printf '%%s\n' "$1${last:+ ($last)}" > "$st/ks.why"
        say "its kill switch waits: $(cat "$st/ks.why"). Tried again in $again"
        exit 1
    }
    # (its timer's units are its installer's last files; kiwi.going: that one did not end)
    if [ ! -x /usr/local/bin/kiwi ] || [ ! -e /etc/systemd/system/kiwi-updater-root.timer ] || [ -e "$st/kiwi.going" ]; then
        going kiwi.going
        if [ -f /usr/share/kiwi-updater/install.sh ]; then
            bash /usr/share/kiwi-updater/install.sh install --with-system=timer --from-copy > "$out" 2>&1 < /dev/null \
                || fail "kiwi did not install from the copy in the OS image"
        else
            for t in git ssh-keygen; do command -v "$t" >/dev/null 2>&1 || fail "this computer has no $t"; done
            # (in the agent's own folder: root's, and nobody else writes there, as kiwi's installer asks of a copy)
            tmp=$(mktemp -d "$st/kiwi-updater.XXXXXX") || fail "no folder for kiwi's copy"
            GIT_TERMINAL_PROMPT=0 git -c credential.helper= -c core.hooksPath=/dev/null -c transfer.fsckObjects=true \
                clone -q https://github.com/derlocke-ng/kiwi-updater.git "$tmp/src" > "$out" 2>&1 || { soon=1; fail "kiwi could not be fetched"; }
            : > "$out"
            tag=$(git -C "$tmp/src" tag -l 2>/dev/null | grep -E '^v[0-9]+(\.[0-9]+){0,3}$' | sort -V | tail -n 1)
            # (a signed tag counts only as the release its own header names, as kiwi checks it)
            hdr=$(git -C "$tmp/src" cat-file tag "refs/tags/$tag" 2>/dev/null | sed -n '1,/^$/p')
            printf 'kiwi-updater namespaces="git" %%s\n' "$key" > "$tmp/signers"
            [ -n "$tag" ] && [ "$(printf '%%s\n' "$hdr" | sed -n 's/^tag //p')" = "$tag" ] && [ "$(printf '%%s\n' "$hdr" | sed -n 's/^type //p')" = commit ] \
                && git -C "$tmp/src" -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$tmp/signers" verify-tag -- "$tag" >/dev/null 2>&1 \
                || fail "kiwi's newest release ${tag:-(none)} is not signed with its release key"
            git -C "$tmp/src" -c advice.detachedHead=false checkout -q "$tag" > "$out" 2>&1 || fail "kiwi $tag could not be checked out"
            bash "$tmp/src/install.sh" install --with-system=timer --from-copy > "$out" 2>&1 < /dev/null || fail "kiwi $tag did not install"
        fi
        : > "$out"; [ -x /usr/local/bin/kiwi ] || fail "kiwi is not there after its install"
        sync; rm -f "$st/kiwi.going"            # (what it installed is on the disk before its mark goes)
        say "kiwi (kiwi-updater) is installed for root, with root's own update timer"
    fi
    # its release key pinned before the first install: root's kiwi then takes no release signed with another key, and none
    # that is not signed (--signed-only). A key root pinned already is left as it is
    if [ ! -s /etc/kiwi-updater/signers/kiwi-killswitch ]; then
        mkdir -p -m 0755 /etc/kiwi-updater/signers
        printf 'kiwi-killswitch namespaces="git" %%s\n' "$key" > /etc/kiwi-updater/signers/kiwi-killswitch.new \
            && chmod 0644 /etc/kiwi-updater/signers/kiwi-killswitch.new \
            && mv -f /etc/kiwi-updater/signers/kiwi-killswitch.new /etc/kiwi-updater/signers/kiwi-killswitch
    fi
    # (by root itself, never through `kiwi` as a person: without a terminal that takes pkexec, and fails)
    # Always `install`: it updates one that is there, and `update` does nothing for one kiwi has no record of (an install that was cut)
    ks_gui; going ks.going
    /usr/local/bin/kiwi install --system --signed-only kiwi-killswitch > "$out" 2>&1 < /dev/null || fail "kiwi-killswitch did not install"
    : > "$out"; [ -x /usr/local/sbin/kiwi-killswitchd ] || fail "kiwi-killswitch is not there after its install"
    v=$(kiwi-killswitch status 2>/dev/null | sed -n 's/^version = //p' | head -n 1 | tr -cd '0-9.')
    [ -n "$v" ] || fail "kiwi-killswitch does not answer after its install"
    sync; rm -f "$st/ks.going"              # (its installer ended well, whatever its version, and is on the disk)
    ks_new "$v" || fail "its newest release, $v, is older than $(ks_needs)"
    : > "$st/ks.ok"; rm -f "$st/ks.why"
    say "kiwi-killswitch $v is on this computer, from its signed release"
    exit 0
fi
if [ "${1:-}" = now ]; then             # report now, not with the next minute (the app's Refresh)
    exec systemctl start kiwi-client-agent.service
fi
if [ "${1:-}" = leave ]; then
    # this computer leaves the network: everything the agent put on it goes, the agent last
    login_start "$@"
    err=$(mktemp) || exit 1; trap 'rm -f "$err"' EXIT
    dev=$(luks); slot=$(cat "$st/unlock.slot" 2>/dev/null)
    if [ -n "$dev" ]; then                  # (and what a new binding left that did not come to its end)
        left=$(left_over) || { echo "The disk's Tang bindings cannot be read now. Run leave again." >&2; exit 1; }
        slot=$(echo $left $slot)
    fi
    # Do not take away the boot network if the disk can only open through it. (Without that part a person leaves whatever the disk says)
    if [ -e "$st/boot.sum" ] || [ -s "$st/away.slot" ] || [ -s "$st/away.rollback" ]; then
        [ -n "$dev" ] && head=$(LC_ALL=C cryptsetup luksDump "$dev" 2>/dev/null) && active=$(disk_slots <<< "$head") &&
            grep -qvxFf <(printf '%%s\n' $slot; away_slots) <<< "$active" ||
            { echo "The agent cannot confirm another way to open the disk. Check the disk before leaving." >&2; exit 1; }
    fi
    login_finish || exit 1
    if [ -n "$only_logins" ]; then
        [ "$only_logins" = none ] || [ -f "$lg/removed" ] || exit 1
        echo done
        exit 0
    fi
    if [ "$choice" = keep ]; then
        mkdir -p -m 0700 "$lg" && : > "$lg/retry" && sync -f "$lg" || exit 1
    fi
    pc_leave || { echo "Boot SSH is still being removed, so the agent will stay installed until you run leave again." >&2; exit 1; }
    away_boot off || { echo "The boot system could not be updated. Run leave again after fixing it." >&2; exit 1; }
    if [ -s "$st/away.slot" ] || [ -s "$st/away.rollback" ]; then
        [ -n "$dev" ] && away_gone "$dev" || { echo "The disk still has its binding for away from home. The agent stays installed." >&2; exit 1; }
    fi
    if [ -n "$slot" ] && [ -n "$dev" ]; then
        if can_unbind "$dev" $slot; then
            for n in $slot; do clevis luks unbind -d "$dev" -s "$n" -f </dev/null >/dev/null 2>&1 && slot=${slot#"$n"} && slot=${slot# } || break; done
            [ -n "$slot" ] && echo "The disk keeps its binding to the network's Tang servers (slot $slot): it could not be removed." ||
                echo "The network's Tang servers no longer unlock the disk."
        else echo "The disk still unlocks through the network's Tang servers. It has no other way in."; fi
    fi
    systemctl disable --now -q kiwi-client-agent.timer 2>/dev/null; systemctl disable --now -q kiwi-client-watch.service 2>/dev/null
    nft delete table ip kiwi_client_near 2>/dev/null; nft delete table ip kiwi_client_way 2>/dev/null; ip route flush proto 76 2>/dev/null
    con=$(cat "$st/vpn.name" 2>/dev/null)     # the one it made, not one of the same name made by hand
    if [ -n "$con" ] && [ -f "$st/vpn.sum" ] && nmcli connection delete "$con" >/dev/null 2>&1; then echo "its VPN connection $con is gone"; fi
    if [ -n "$con" ] && [ -f "$st/vpn-b.sum" ] && nmcli connection delete "$con-b" >/dev/null 2>&1; then echo "its VPN connection $con-b is gone"; fi
    # the kill switch's network file, after the connections it names (backlog 217). Left on without the network's VPN, the kill switch blocks
    # everything: what the network had switched on goes with it. A connection of the person's own in it, or a mode picked here, stays
    if [ -f "$st/killswitch.sum" ] && [ -e /etc/kiwi-killswitch/network.json ]; then
        ks_is() { printf '%%s\n' "$1" | sed -n "s/^$2 = //p" | head -n 1; }
        ks_yes() { [ "$(ks_is "$1" "$2" | tr 'A-Z' 'a-z')" = true ]; }
        was=$(kiwi-killswitch status 2>/dev/null); now=$was
        rm -f /etc/kiwi-killswitch/network.json
        echo "the kill switch no longer has the network's policy: its own settings apply again"
        # (turned off only on its own word that it is on without a network and without a connection of the person's: no answer is none)
        if [ -z "$(ks_is "$was" armed)" ]; then echo "the kill switch did not say whether it is on. If it blocks everything: sudo kiwi-killswitch disarm"
        elif ks_yes "$was" armed; then
            for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do        # (it sees a moment later that the file is gone)
                now=$(kiwi-killswitch status 2>/dev/null); [ -n "$(ks_is "$now" armed)" ] && [ -z "$(ks_is "$now" network)" ] && break; sleep 1
            done
            own=$(ks_is "$now" vpn)
            if [ -z "$(ks_is "$now" armed)" ] || [ -n "$(ks_is "$now" network)" ]; then
                echo "the kill switch did not say that the network's policy is gone, and stays on. If it blocks everything: sudo kiwi-killswitch disarm"
            elif ! ks_yes "$now" armed; then :
            elif [ -z "$(ks_is "$was" network)" ]; then echo "the kill switch stays on: the network's policy was not in force, it was turned on here (kiwi-killswitch disarm turns it off)"
            elif [ -n "$own" ]; then echo "the kill switch stays on for your own connection $own: it blocks while that is not up, until you turn it off (kiwi-killswitch disarm)"
            elif ! ks_yes "$was" network_locked && [ "$(ks_is "$was" network_mode)" != "$(ks_is "$was" network_default)" ]; then
                echo "the kill switch stays on, as it was set here: it blocks until you pick a connection or turn it off (kiwi-killswitch disarm)"
            elif kiwi-killswitch disarm >/dev/null 2>&1; then echo "the kill switch is off: the network had switched it on"
            else echo "the kill switch is still on and blocks everything: sudo kiwi-killswitch disarm"; fi
        fi
    fi
    for f in /etc/pki/ca-trust/source/anchors/kiwi-*.pem /usr/local/share/ca-certificates/kiwi-*.crt; do
        [ -f "$f" ] || continue
        rm -f "$f"; echo "the network's CA is no longer trusted ($f)"
        update-ca-trust >/dev/null 2>&1 || update-ca-certificates >/dev/null 2>&1
    done
    for f in /var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/*/stable/policies /etc/firefox/policies; do
        ls "$f"/kiwi-*.pem >/dev/null 2>&1 || continue
        rm -f "$f"/kiwi-*.pem; grep -q '"[^"]*/policies/kiwi-[a-z0-9-]*\.pem"\]}' "$f/policies.json" 2>/dev/null && rm -f "$f/policies.json"
    done
    ks_gui_off
    if [ -f /etc/dconf/db/local.d/40-kiwi-killswitch ]; then rm -f /etc/dconf/db/local.d/40-kiwi-killswitch; dconf update 2>/dev/null; fi
    # what only restricts a managed computer's people goes (software, roles, desktop)
    rm -f /etc/polkit-1/rules.d/49-kiwi-managed.rules /etc/polkit-1/rules.d/49-kiwi-kvm.rules
    if [ -f /etc/fapolicyd/rules.d/05-kiwi-roles.rules ]; then     # (stopped first, where the agent started it: without them it denies more)
        [ -e "$st/fapolicyd.on" ] && systemctl disable --now -q fapolicyd 2>/dev/null
        rm -f /etc/fapolicyd/rules.d/05-kiwi-roles.rules; fagenrules --load >/dev/null 2>&1
        echo "its people's programs are as the system has them again (no roles)"
    fi
    if [ -f /etc/dconf/db/local.d/50-kiwi ] || [ -f /etc/dconf/db/local.d/locks/50-kiwi ]; then
        rm -f /etc/dconf/db/local.d/50-kiwi /etc/dconf/db/local.d/locks/50-kiwi; dconf update 2>/dev/null
        echo "its desktop settings are its people's again"
    fi
    if [ "$choice" = none ] && [ -f "$login_rule" ]; then
        echo "The logins with the network's accounts and its admins' sudo stay on this computer."
    fi
    if [ -e "$st/tailscale.off" ] && systemctl unmask -q tailscaled.service 2>/dev/null; then echo "Tailscale is no longer masked (not started)"; fi
    rm -f /etc/default/grub.d/kiwi-clevis.cfg
    rm -rf "$d" "$st" /etc/systemd/system/kiwi-client-agent.service /etc/systemd/system/kiwi-client-agent.timer \
        /etc/systemd/system/kiwi-client-watch.service /run/kiwi-client-watch
    systemctl daemon-reload
    echo "this computer is unenrolled; the network's own list loses it with kiwi-server desktop remove, or Remove on the page"
    case "$choice" in done|remove|unrecorded) rm -rf "$lg" ;; esac
    if [ "$choice" = keep ]; then
        # The installed command can now only finish leave. The full script also handles a cut before this rename.
        { echo '#!/bin/bash'
          declare -p d st
          echo '[ "${1:-}" = leave ] && [ ! -f "$d/conf" ] && [ -f "$st-logins/retry" ] || exit 0'
          echo 'retry=yes'
          sed -n '/^# This record outlives enrolment/,/^# End of login cleanup/p' "$0" &&
              echo 'login_start "$@"'
        } > "$0.new" && grep -q '^login_start()' "$0.new" && bash -n "$0.new" &&
            chmod 0755 "$0.new" && sync "$0.new" && mv -f "$0.new" "$0"
    else rm -f "$0" "$0.new"; fi       # (the second one: left by a power cut right after a leave that kept the logins)
    exit 0
fi
if [ "${1:-}" = watch ] || [ "${1:-}" = look ] || [ "${1:-}" = forget ]; then
    # Auto-connect's watch, beside the minute's report and never waiting for it (backlog 196, 18 Dec 2026)
    err=$(mktemp) || exit 1; trap 'rm -f "$err"' EXIT
else
    exec 9>/run/kiwi-client-agent.lock
    if [ "${1:-}" = prove-disk ]; then flock -w 60 9 || { echo "The agent is busy. Try again in a minute."; exit 1; }
    else flock -n 9 || exit 0; fi
    # Leave may have begun after this report read conf but before it acquired the lock.
    [ -f "$d/conf" ] && [ ! -f "$lg/moving" ] || exit 0
    body=$(mktemp) || exit 0; resp=$(mktemp) || exit 0; err=$(mktemp) || exit 0; trap 'rm -f "$body" "$resp" "$err"' EXIT
fi
held=$(cat "$d/answers.pub" 2>/dev/null)        # the public half of the key the control node signs its answers with; a new one comes with the profile
hs=$(printf 'kiwi-answers\n%%s' "$held" | sha256sum | cut -c1-16)
by_control() {  # SIGNATURE, and on stdin what was signed: is it the control node's?
    local key sig rc; key=$(mktemp) && sig=$(mktemp) || return 1
    printf -- '-----BEGIN PUBLIC KEY-----\n%%s\n-----END PUBLIC KEY-----\n' "$(printf '%%s' "$held" | fold -w 64)" > "$key"
    printf '%%s' "$1" | base64 -d > "$sig" 2>/dev/null && openssl dgst -sha256 -verify "$key" -signature "$sig" >/dev/null 2>&1; rc=$?
    rm -f "$key" "$sig"; return $rc
}
asks() {        # WHAT [SUM OF THE BODY]: a request's headers (hdr), signed with this computer's own key. They say which key it
    # checks the answer with
    local when sig; when=$(date +%%s)
    sig=$(printf 'client-%%s\n%%s\n%%s\n%%s\n%%s' "$1" "$NAME" "$when" "$hs" "${2:--}" | openssl dgst -sha256 -sign "$d/sign.pem" 2>/dev/null | base64 | tr -d '\n')
    nonce=$sig          # openssl makes a fresh signature even for two questions in the same second
    hdr=(-H "X-Kiwi-Client: $NAME" -H "X-Kiwi-Time: $when" -H "X-Kiwi-Answers: $hs" -H "X-Kiwi-Sign: $sig"); [ -n "$sig" ]
}
answered() {    # WHAT HEADERS SUM: the answer to this request, including every line that came with a report
    local got
    got=$(kiwi_header reply "$2")
    [ -n "$nonce" ] && [ -n "$got" ] && printf 'client-%%s-is\n%%s\n%%s\n%%s' "$1" "$NAME" "$nonce" "$3" | by_control "$got" || return 1
    [ "$1" != report ] || return 0
    got=$(kiwi_header sign "$2")
    printf 'client-%%s-is\n%%s\n%%s' "$1" "$NAME" "$3" | by_control "$got"
}
# NAME FILE: its VPN connection anew from FILE, beside the one it has, which carries the computer until the new one is in;
# then the old one goes, by its UUID, and NetworkManager takes the new one at once. The old one went first, and an import
# that failed left the computer without its VPN (the outside review of 20 Dec 2026, L3; tried on NetworkManager 22 Dec)
con_swap() {
    local old new u
    old=$(nmcli -t -f UUID,NAME connection show 2>/dev/null | sed -n "s/^\([0-9a-f-]\{36\}\):$1\$/\1/p")
    new=$(LC_ALL=C nmcli connection import type wireguard file "$2" 2>"$err") || return 1
    new=$(printf '%%s' "$new" | sed -n 's/.*(\([0-9a-f-]\{36\}\)).*/\1/p' | head -n 1)
    for u in $old; do [ "$u" = "$new" ] || nmcli connection delete uuid "$u" >/dev/null 2>&1; done
    return 0
}
bound_by() {    # SLOT [SUM of its policy]: noted, on the disk before anything older is forgotten (a power cut brought the old number back, lab,
    # 31 Dec 2026). The sum first: a new number beside the sum before it would pass for the policy before
    if [ -n "${2:-}" ]; then echo "$2" > "$st/unlock.sum.new" && put "$st/unlock.sum" || return 1; else rm -f "$st/unlock.sum"; fi
    echo "$1" > "$st/unlock.slot.new" && put "$st/unlock.slot" && rm -f "$st/unlock.unproved"
}
all_settled() { # the note goes only when nothing is left over. Status 1: it stays, and is looked at again in five minutes
    local left
    left=$(left_over) && [ -z "$left" ] && rm -f "$st/unlock.before" && return 0
    : > "$st/unlock.tried"; return 1
}
settle() {      # Shut off in the middle of a new binding: which of the two stays (with both there is no room for another in a small header). The new
    # one when the old one is gone, that went only after the proof, or when its Tang servers open the disk now: the old ones may be what went away.
    # Else the old one, when that opens it. Neither now: both stay, asked again in five minutes. Sets $slot. Status 1: not settled yet
    local new left made old
    [ -n "$slot" ] && [ -s "$st/unlock.before" ] || return 0
    left=$(left_over) || { : > "$st/unlock.tried"; return 1; }
    made=$(sed -n 2p "$st/unlock.before") old=$(sed -n 3p "$st/unlock.before")
    for new in $left; do
        if slot_gone "$dev" "$slot"; then
            [ "$new" != "$old" ] || made=       # (the replaced one is all there is, by a header put back: it stays, and is bound anew)
            slot=$new; bound_by "$slot" "$made" || return 1
        elif [ "$new" = "$old" ]; then clevis luks unbind -d "$dev" -s "$new" -f </dev/null >/dev/null 2>&1      # (replaced, by $slot)
        elif tang_opens "$new"; then
            clevis luks unbind -d "$dev" -s "$slot" -f </dev/null >/dev/null 2>&1
            slot=$new; bound_by "$slot" "$made" || return 1
        elif tang_password "$dev" "$slot" >/dev/null; then clevis luks unbind -d "$dev" -s "$new" -f </dev/null >/dev/null 2>&1
        else
            : > "$st/unlock.tried"; say "Two Tang bindings are on the disk after an interruption, and neither opens it now. Both stay."; return 1
        fi
    done
    all_settled
}
unlocked() {    # POLICY or an explicit request to unbind
    local cfg=$1 dev slot key new sum before
    [ -n "$cfg" ] || [ "${2:-}" = unbind ] || return 0
    dev=$(luks); slot=$(cat "$st/unlock.slot" 2>/dev/null)
    if [ "${2:-}" = unbind ]; then
        if [ -n "$slot" ]; then
            # (shut off before: what it left of a new binding goes too, and a binding that is gone already has only its notes left)
            [ -n "$dev" ] && new=$(left_over) || new=unknown
            [ "$new" = unknown ] || ! slot_gone "$dev" "$slot" || slot=
            if [ "$new" = unknown ] || { [ -n "$new$slot" ] && ! can_unbind "$dev" $new $slot; }; then
                disksay "The disk keeps its Tang binding because another way to open it could not be confirmed."
                return 0
            fi
            for key in $new $slot; do clevis luks unbind -d "$dev" -s "$key" -f </dev/null >/dev/null 2>&1 || return 0; done
            say "The profile no longer requests Tang servers. The disk binding was removed."
        fi
        rm -f "$st/unlock.json" "$st/unlock.slot" "$st/unlock.sum" "$st/unlock.uuid" "$st/unlock.hold" "$st/unlock.before" "$st/unlock.unproved"; away_boot off; return 0
    fi
    rm -f "$st/unlock.hold"
    printf '%%s' "$cfg" > "$st/unlock.json"
    sum=$(sha256sum < "$st/unlock.json" | cut -d' ' -f1)
    [ -n "$dev" ] || return 0
    settle || return 0
    # (shut off after it was unbound and before its notes went: this policy is bound like a first one)
    if [ -n "$slot" ] && slot_gone "$dev" "$slot"; then rm -f "$st/unlock.slot" "$st/unlock.sum" "$st/unlock.uuid" "$st/unlock.told" "$st/unlock.unproved"; slot=; fi
    if [ -z "$slot" ]; then
        # (the network keeps its key: the agent binds it itself, disk_network; else its person does, once)
        [ -f "$st/unlock.told" ] || [ -n "${NETKEY:-}" ] || { say "its disk waits for its Clevis binding to the network's Tang servers: sudo kiwi-client-agent bind, once, at the computer (it asks for the disk's LUKS password)"; : > "$st/unlock.told"; }
        return 0
    fi
    [ "$sum" = "$(cat "$st/unlock.sum" 2>/dev/null)" ] && return 0
    # the policy changed (another ring, a new key): bound anew from the binding it has, no passphrase;
    # its rings must answer now, else it is tried again with the next report
    # (20 s: servers that cannot be reached held every report for over two minutes, 19 Dec 2026)
    : > "$st/unlock.tried"
    if [ "$sum" = "$(cat "$st/unlock.unproved" 2>/dev/null)" ]; then       # (bound to it by hand: reported as soon as they open the disk)
        ! tang_opens "$slot" || bound_by "$slot" "$sum"; return 0
    fi
    # What it is bound to may open it no more (a Tang server installed anew, without its keys): then with the LUKS password that the network
    # keeps here, once the Tang servers of the new policy answer for this computer. The new binding has to open it all the same
    key=$(tang_password "$dev" "$slot") || {
        [ -s "$st/disk.key" ] && cryptsetup open --test-passphrase --key-file "$st/disk.key" "$dev" </dev/null >/dev/null 2>&1 && key=$(cat "$st/disk.key")
    } || { disksay "its disk's new Clevis policy waits: its Tang servers do not open the disk now"; return 0; }
    # fits may remove the slot for away from home to make room.
    tang_answers "$cfg" "${KIWI_CLEVIS_WAIT:-20}" || {
        disksay "The new Clevis policy waits because the required Tang servers do not answer. The old binding stays."
        return 0
    }
    fits "$dev" "$cfg" true || {       # The policy just passed the check.
        case $? in
            4) say "$no_room The old binding stays." ;;
            5) say "its disk's new Clevis policy waits: its Tang servers do not open the disk now" ;;
            *) say "$unknown_room The old binding stays." ;;
        esac
        return 0
    }
    before=$(slots "$dev" | tr '\n' ' ')
    [[ " $before" == *" $slot "* ]] || { say "The bindings on the disk could not be read. The old binding stays."; return 0; }
    printf '%%s\n' "$before" "$sum" "$slot" > "$st/unlock.before.new" && put "$st/unlock.before" || return 0
    if printf '%%s' "$key" | clevis luks bind -y -k - -d "$dev" sss "$cfg" >/dev/null 2>"$err"; then
        new=$(new_sss_slot "$dev" "$before $slot")
        if [ -z "$new" ]; then
            : > "$st/unlock.tried"; say "The new binding could not be found on the disk. It is looked for again in five minutes."; return 0
        elif ! tang_opens "$new"; then
            clevis luks unbind -d "$dev" -s "$new" -f </dev/null >/dev/null 2>&1
            all_settled; say "The new binding did not open the disk from here. The old binding stays."
            return 0
        fi
        clevis luks unbind -d "$dev" -s "$slot" -f </dev/null >/dev/null 2>&1
        slot=$new; bound_by "$slot" "$sum" || return 0
        rm -f "$st/disk.said" "$st/away.full"   # (there may be room now for the one for away from home)
        say "its disk unlocks by the network's Tang servers as they are now (slot $new)"
    else
        say "its disk could not be bound anew: $(tr '\n' ' ' < "$err" | cut -c1-160)"
    fi
    all_settled
    key=
}
away_stays="The disk keeps its previous binding for away from home: the new one does not open it."
image_kargs() { # That part starts the network itself: the two kernel arguments of the install media or of `bind` go, once (a person who sets them again
    # keeps them). With them every start waits for a network after the typed LUKS password too, 94 s with a cable that gives no address. They can be
    # there twice, and one call takes one of each
    local args last= done=
    : > "$st/kargs.tried" || return 1
    while args=$(rpm-ostree kargs 2>"$err"); do
        if [[ ! " $args " =~ " "(rd\.neednet=1|ip=dhcp)" " ]]; then
            : > "$st/kargs.off"
            [ -z "$done" ] || say "its boot no longer waits for a network after the LUKS password, from its next start on"
            return 0
        fi
        [ "$args" != "$last" ] || { echo "rpm-ostree kept them" > "$err"; break; }
        last=$args
        rpm-ostree kargs --delete-if-present=rd.neednet=1 --delete-if-present=ip=dhcp >/dev/null 2>"$err" || break
        done=1
    done
    say "its boot still waits for a network without one: $(tail -n 1 "$err" | cut -c1-120)"
    return 1
}
away_image() { [ -e "$st/boot.none" ] || { command -v rpm-ostree >/dev/null 2>&1 && [ ! -d /run/kiwi-away ]; }; }
away() {        # POLICY or nothing: its disk bound to its key behind the masters' public port, or unbound. Nothing answers for that key now (On
    # demand: only a person opens it), so the first Unlock disk away from home is what proves it. The slot for home never changes here
    local cfg=${1:-} dev sum key slot new last
    dev=$(luks)
    if [ $# = 0 ]; then         # (only the profile's own word: a file that is empty, or cannot be read, is none)
        : > "$st/away.off"; rm -f "$st/away.json"
        if [ -s "$st/away.slot" ] || [ -s "$st/away.rollback" ]; then
            away_gone "$dev" || { disksay "The disk still has its binding for away from home."; return 1; }
            say "its disk no longer unlocks away from home"
        fi
        rm -f "$st"/away.*; return 0
    fi
    [ -n "$cfg" ] && printf '%%s' "$cfg" > "$st/away.json.new" && put "$st/away.json" && rm -f "$st/away.off" || return 1
    away_rollback "$dev" || { : > "$st/away.tried"; return 1; }
    if away_image; then
        # an OS image whose boot system is without the loop (awayboot.py): Clevis asks for both slots in turn there, the first time before there
        # is a network: at home the public port opened the disk, or a silent master holds it up (lab, 30 Dec 2026). Looked at again, for a newer image
        : > "$st/away.tried"
        if [ -s "$st/away.slot" ]; then [ -n "$dev" ] && away_gone "$dev" || return 0; fi
        [ -e "$st/away.image" ] || say "its $([ -e "$st/boot.none" ] || echo "OS image's ")boot system does not unlock it away from home: the LUKS password does"
        : > "$st/away.image"; return 0
    fi
    [ ! -e "$st/boot.failed" ] || return 0
    rm -f "$st/away.image"
    # The part of the boot system first: a start with the slot and without it asked for both in turn at home (the outside review, 1 Jan 2027)
    [ -s "$st/boot.sum" ] || command -v rpm-ostree >/dev/null 2>&1 || return 0
    sum=$(sha256sum < "$st/away.json" | cut -d' ' -f1)
    [ -n "$dev" ] && [ -s "$st/unlock.slot" ] || return 0            # (the binding for home comes first)
    [ -s "$st/away.slot" ] && [ "$sum" = "$(cat "$st/away.sum" 2>/dev/null)" ] && return 0
    [ "$sum" != "$(cat "$st/away.full" 2>/dev/null)" ] || return 0
    : > "$st/away.tried"
    if [ -s "$st/disk.key" ] && cryptsetup open --test-passphrase --key-file "$st/disk.key" "$dev" >/dev/null 2>&1; then key=$(cat "$st/disk.key")
    else key=$(tang_password "$dev" "$(cat "$st/unlock.slot")") || { say "its disk's binding for away from home waits: its Tang servers do not answer now"; return 0; }; fi
    slot=$(cat "$st/away.slot" 2>/dev/null)
    # Automatic answers at any time. Where its address answers from here and its new key does not open, the one before stays, and nothing is written
    if [ -n "$slot" ] && [ -e "$st/away.auto" ] && ! tang_answers "$cfg" && away_asked "$cfg"; then
        disksay "$away_stays"; return 0
    fi
    fits "$dev" "$cfg" away_answers || {
        case $? in
            4) echo "$sum" > "$st/away.full"; say "$no_room It does not unlock away from home." ;;
            5) disksay "its disk's binding for away from home waits: its Tang servers do not answer now" ;;
            *) say "$unknown_room" ;;
        esac
        return 0
    }
    # Its slot is noted before it is made, and on the disk with each step: a power cut left one that nobody knew
    new=$(away_free "$dev") && { echo "$new"; echo "$sum"; away_urls < "$st/away.json"; } > "$st/away.rollback.new" && put "$st/away.rollback" || return 1
    # (its token has that number too: Debian's boot system asks in the order of the tokens, and after a new key for home it asked this one first)
    last=(); ! LC_ALL=C cryptsetup luksDump "$dev" </dev/null 2>/dev/null | grep -Eq '^Version:[[:space:]]+2[[:space:]]*$' || last=(-t "$new")
    printf '%%s' "$key" | clevis luks bind -y -k - -s "$new" "${last[@]}" -d "$dev" sss "$cfg" >/dev/null 2>"$err" || {
        say "its disk could not be bound for away from home: $(tr '\n' ' ' < "$err" | cut -c1-160)"; away_rollback "$dev"; return 0; }
    key=
    slots "$dev" | grep -qx "$new" || return 1
    slot=$(cat "$st/away.slot" 2>/dev/null)
    if [ -n "$slot" ] && [ -e "$st/away.auto" ] && ! tang_opens "$new" && away_asked "$cfg"; then
        away_rollback "$dev" || return 1
        disksay "$away_stays"; return 0
    fi
    # (the same number: the one before went at a cut, and this is the new one)
    if [ -n "$slot" ] && [ "$slot" != "$new" ] && ! away_old "$dev"; then
        away_rollback "$dev" || return 1
        say "The disk kept its previous binding for away from home."
        return 0
    fi
    away_noted "$dev" "$new" "$sum" && rm -f "$st/away.rollback" "$st/away.full" && sync -f "$st" 2>/dev/null || return 1
    say "its disk unlocks away from home too, by its key at the network's Tang server (slot $new)"
}
toml_list() { printf '%%s' "$1" | tr ',' '\n' | grep -v '^$' | sed 's/.*/"&"/' | paste -sd, - | sed 's/,/, /g; s/^/[/; s/$/]/'; }
managed() {     # PROFILE: a managed computer: its people log in with the network's accounts (Kanidm's
    # kanidm-unixd, kept for when it is away), and the network's admins get sudo here
    local p=$1 idm login admins conf unixd sudo_rules want prof record=
    idm=$(sed -n 's/^accounts //p' "$p"); [ -n "$idm" ] || return 0
    login=$(sed -n 's/^login_groups //p' "$p"); admins=$(sed -n 's/^admin_groups //p' "$p")
    if ! command -v kanidm_unixd >/dev/null 2>&1 && [ ! -x /usr/sbin/kanidm_unixd ]; then
        if command -v rpm-ostree >/dev/null 2>&1; then
            if ! rpm-ostree status 2>/dev/null | grep -q kanidm-unixd-clients; then
                rpm-ostree install -y --idempotent kanidm-unixd-clients >/dev/null 2>"$err" \
                    || { say "kanidm-unixd could not be layered: $(tail -n 1 "$err" | cut -c1-160)"; return 1; }
            fi
            # it comes with the next start: now, while nobody is logged in; else at the next restart
            if loginctl list-sessions --no-legend 2>/dev/null | awk '{print $3}' | grep -qv '^gdm\|^$'; then
                say "kanidm-unixd is layered: logins with the network's accounts from the next start"
            else
                say "kanidm-unixd is layered: rebooting now, nobody is logged in"; systemctl reboot
            fi
            return 0
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q kanidm-unixd-clients >/dev/null 2>"$err" || { say "kanidm-unixd did not install: $(tail -n 1 "$err" | cut -c1-160)"; return 1; }
        else
            say "logins with the network's accounts are for Fedora-based computers (kanidm-unixd): not on this one"; return 0
        fi
    fi
    # A mismatch rules out updating the record for leave, never a change of CA, groups or sudo rights.
    login_before 2>/dev/null && record=yes
    mkdir -p /etc/kanidm
    [ -f /etc/kanidm/ca.pem ] && cmp -s "$d/ca.pem" /etc/kanidm/ca.pem || install -m 0644 "$d/ca.pem" /etc/kanidm/ca.pem
    conf=$(printf 'uri = "%%s"\nca_path = "/etc/kanidm/ca.pem"' "$idm")
    unixd=$(printf "version = '2'\ndefault_shell = \"/bin/bash\"\nhome_alias = \"name\"\nuid_attr_map = \"name\"\ngid_attr_map = \"name\"\n\n[kanidm]\npam_allowed_login_groups = %%s" "$(toml_list "${login:-computers}")")
    changed=
    [ "$(cat /etc/kanidm/config 2>/dev/null)" = "$conf" ] || { printf '%%s\n' "$conf" > /etc/kanidm/config; changed=1; }
    [ "$(cat /etc/kanidm/unixd 2>/dev/null)" = "$unixd" ] || { printf '%%s\n' "$unixd" > /etc/kanidm/unixd; changed=1; }
    # PAM and nsswitch through Kanidm: authselect's own way, a profile of the sssd one (Kanidm's book)
    if [ "$(authselect current --raw 2>/dev/null | cut -d' ' -f1)" != custom/kanidm ]; then
        prof=/etc/authselect/custom/kanidm
        [ -d "$prof" ] || authselect create-profile kanidm -b sssd >/dev/null 2>&1 || { say "authselect could not make its profile"; return 1; }
        for f in system-auth password-auth; do
            sed -i -e 's/^auth\([[:space:]]\+\)sufficient\([[:space:]]\+\)pam_sss\.so.*/auth        sufficient                                   pam_kanidm.so ignore_unknown_user/' \
                   -e 's/^account\([[:space:]]\+\).*pam_sss\.so.*/account     sufficient                                   pam_kanidm.so ignore_unknown_user/' \
                   -e '/^password.*pam_sss\.so/d' -e '/pam_sss_gss\.so/d' \
                   -e 's/^session\([[:space:]]\+\)optional\([[:space:]]\+\)pam_sss\.so.*/session     optional                                     pam_kanidm.so/' "$prof/$f"
        done
        authselect select custom/kanidm --force >/dev/null 2>"$err" || { say "authselect: $(tail -n 1 "$err" | cut -c1-160)"; return 1; }
        changed=1
    fi
    # names through Kanidm: every sss of the profile's lines, not only the first (that one stands in authselect's
    # with-tlog branch, and the lines in use kept sss: the network's people were not found, lab 7 Dec 2026). A
    # profile made so by an older agent is repaired the same way
    prof=/etc/authselect/custom/kanidm
    fix=
    if grep -Eq '^(passwd|group):.*[^a-z_]sss([^a-z_]|$)' "$prof/nsswitch.conf" 2>/dev/null; then
        sed -i -e '/^\(passwd\|group\):/ s/\bsss\b/kanidm/g' -e '/^\(passwd\|group\):/! { s/{if [^}:]*:sss }//g; s/ sss\b//g; }' "$prof/nsswitch.conf"
        fix=1
    fi
    # who may log in: the computer's own accounts by pam_unix, the network's by pam_kanidm and its allowed groups,
    # nobody else (Kanidm's book). sssd's lines had pam_unix required, which refuses every network account (no
    # shadow entry), and pam_permit last, which would let in a network account outside the allowed groups
    for f in system-auth password-auth; do
        if grep -Eq '^account[[:space:]]+required[[:space:]]+pam_(unix|permit)\.so' "$prof/$f" 2>/dev/null; then
            sed -i -e 's/^account\([[:space:]]\+\)required\([[:space:]]\+\)pam_unix\.so/account\1sufficient\2pam_unix.so/' \
                   -e 's/^account\([[:space:]]\+\)required\([[:space:]]\+\)pam_permit\.so/account\1required\2pam_deny.so/' "$prof/$f"
            fix=1
        fi
    done
    if [ -n "$fix" ]; then
        authselect apply-changes >/dev/null 2>"$err" || { say "authselect: $(tail -n 1 "$err" | cut -c1-160)"; return 1; }
        changed=1
    fi
    # SELinux (Fedora): what looks up users (sshd, GDM, sudo: nsswitch_domain) may not reach kanidm-unixd's socket without
    # a rule, and Kanidm brings none. The connection alone (agent 10) let people in by SSH, but the login screen may not
    # write to a socket with the general label of /run either, and is refused without a word in the log (a managed
    # desktop's first login, 16 Dec 2026). So the socket has a type of its own, as Fedora's policy does it for SSSD.
    # phoenix-desktop has this module in its image (build/kiwi-kanidm2.cil: the same text)
    mods=$(semodule -l 2>/dev/null)
    if command -v semodule >/dev/null 2>&1 && ! printf '%%s\n' "$mods" | grep -qx kiwi-kanidm2; then
        cil=$(mktemp -d) && cat > "$cil/kiwi-kanidm2.cil" <<'KIWI_CIL'
%(cil)sKIWI_CIL
        if semodule -i "$cil/kiwi-kanidm2.cil" 2>"$err"; then
            if [ -n "$record" ]; then
                cp "$cil/kiwi-kanidm2.cil" "$lg/kiwi-kanidm2.cil.new" && login_put kiwi-kanidm2.cil &&
                    login_module > "$lg/module.new" && [ -s "$lg/module.new" ] && login_put module || record=
            fi
            changed=1; printf '%%s\n' "$mods" | grep -qx kiwi-kanidm && semodule -r kiwi-kanidm 2>/dev/null
        else say "SELinux's rule for Kanidm's client did not go in: $(tail -n 1 "$err" | cut -c1-160)"; fi
        rm -rf "$cil"
    fi
    systemctl enable -q --now kanidm-unixd.service kanidm-unixd-tasks.service 2>/dev/null
    [ -n "$changed" ] && systemctl restart kanidm-unixd.service kanidm-unixd-tasks.service 2>/dev/null
    # sudo for the network's admins, here: their groups as Kanidm names them
    sudo_rules=$(printf '%%s' "${admins:-admins}" | tr ',' '\n' | grep -v '^$' | sed 's/.*/%%& ALL=(ALL) ALL/')
    want="# kiwi-server: the network's admins on this computer (its profile)
$sudo_rules"
    if [ "$(cat /etc/sudoers.d/kiwi-network 2>/dev/null)" != "$want" ]; then
        printf '%%s\n' "$want" > /etc/sudoers.d/kiwi-network.new && chmod 0440 /etc/sudoers.d/kiwi-network.new
        if visudo -cf /etc/sudoers.d/kiwi-network.new >/dev/null 2>&1; then mv -f /etc/sudoers.d/kiwi-network.new /etc/sudoers.d/kiwi-network
        else rm -f /etc/sudoers.d/kiwi-network.new; say "the sudo rule for the network's admins did not pass visudo: left out"; fi
    fi
    if [ -n "$record" ]; then login_saved 2>/dev/null || record=; fi
    if [ -z "$record" ] && [ ! -s "$lg/active" ] && [ ! -e "$st/logins.said" ]; then
        say "The agent could not record the login settings for a later departure."
        : > "$st/logins.said"
    fi
    [ -n "$changed" ] && say "logins with the network's accounts ($idm; groups: ${login:-computers}; sudo: ${admins:-admins})"
    return 0
}
software() {    # PROFILE: a managed computer's software: the Flatpaks it should have (apps.want), and who may install
    local p=$1 apps lock admins rules want g
    apps=$(sed -n 's/^apps //p' "$p"); lock=$(sed -n 's/^lock_software //p' "$p"); admins=$(sed -n 's/^admin_groups //p' "$p")
    # the apps themselves: a job of their own, after everything else (apps_job)
    if command -v flatpak >/dev/null 2>&1; then
        printf '%%s\n' "$apps" > "$st/apps.want.new" && mv -f "$st/apps.want.new" "$st/apps.want"; rm -f "$st/apps.tried"
    fi
    rules=/etc/polkit-1/rules.d/49-kiwi-managed.rules
    if [ "$lock" = yes ]; then
        # only the network's admins (and wheel) install or remove software for the whole computer
        g=$(printf '%%s' "wheel,${admins:-admins}" | tr ',' '\n' | grep -v '^$' | sed 's/.*/subject.isInGroup("&")/' | paste -sd'|' - | sed 's/|/ || /g')
        want="// kiwi-server: on this managed computer only the network's admins install or remove software (its profile)
polkit.addRule(function(action, subject) {
    var software = action.id.indexOf(\"org.freedesktop.Flatpak.\") == 0 ||
                   action.id.indexOf(\"org.projectatomic.rpmostree1.\") == 0 ||
                   action.id.indexOf(\"org.freedesktop.packagekit.\") == 0;
    if (software && !($g)) {
        return polkit.Result.NO;
    }
});"
        if [ "$(cat "$rules" 2>/dev/null)" != "$want" ]; then
            printf '%%s\n' "$want" > "$rules" && chmod 0644 "$rules" && say "only the network's admins install software here now"
        fi
    elif [ -f "$rules" ]; then
        rm -f "$rules"; say "installing software is as the system has it again"
    fi
}
roles() {       # [PROFILE]: a managed computer's roles (backlog 186): its people (login groups) no terminal, no programs or
    # scripts of their own; tech (tech groups) a terminal, their own scripts and KVM; admins (admin groups, wheel) everything.
    # fapolicyd allows by group (supplementary groups count), polkit gives KVM. Without a profile, or with lock_software
    # off: what this put here goes again
    local p=${1:-} lock admins tech login kvm rules conf want x t terms
    kvm=/etc/polkit-1/rules.d/49-kiwi-kvm.rules; rules=/etc/fapolicyd/rules.d/05-kiwi-roles.rules; conf=/etc/fapolicyd/fapolicyd.conf
    [ -n "$p" ] && lock=$(sed -n 's/^lock_software //p' "$p") || lock=
    # (its groups kept: a group the accounts make later, tech, counts from the next report on: roles_again)
    if [ "$lock" = yes ] && [ "$p" != "$st/roles.in" ]; then grep -E '^(lock_software|admin_groups|tech_groups|login_groups) ' "$p" > "$st/roles.in"
    elif [ "$lock" != yes ]; then rm -f "$st/roles.in" "$st/roles.gids"; fi
    if [ "$lock" != yes ]; then
        [ -f "$kvm" ] && rm -f "$kvm"
        if [ -f "$rules" ]; then
            rm -f "$rules"; fagenrules --load >/dev/null 2>&1
            [ -e "$st/fapolicyd.on" ] && systemctl disable --now -q fapolicyd 2>/dev/null; rm -f "$st/fapolicyd.on"
            say "its people's programs are as the system has them again (no roles)"
        fi
        return 0
    fi
    admins=$(sed -n 's/^admin_groups //p' "$p"); tech=$(sed -n 's/^tech_groups //p' "$p"); login=$(sed -n 's/^login_groups //p' "$p")
    x=$(printf '%%s' "wheel,${admins:-admins},${tech:-tech}" | tr ',' '\n' | grep -v '^$' | sed 's/.*/subject.isInGroup("&")/' | paste -sd'|' - | sed 's/|/ || /g')
    want="// kiwi-server: on this managed computer KVM (libvirt's system connection) is for its tech and admins (its profile)
polkit.addRule(function(action, subject) {
    if (action.id == \"org.libvirt.unix.manage\" || action.id == \"org.libvirt.unix.monitor\") {
        return ($x) ? polkit.Result.YES : polkit.Result.NO;
    }
});"
    if [ "$(cat "$kvm" 2>/dev/null)" != "$want" ]; then printf '%%s\n' "$want" > "$kvm" && chmod 0644 "$kvm" && say "KVM is for its tech and admins now"; fi
    if ! command -v fapolicyd >/dev/null 2>&1; then
        [ -e "$st/fapolicyd.none" ] || { : > "$st/fapolicyd.none"; say "no fapolicyd here: its people's own programs and scripts are not blocked (the phoenix image brings it)"; }
        return 0
    fi
    rm -f "$st/fapolicyd.none"
    gids() { for x in $(printf '%%s' "$1" | tr ',' ' '); do getent group "$x" 2>/dev/null | cut -d: -f3; done; }
    role_gids > "$st/roles.gids"
    terms=; for t in ptyxis gnome-terminal kgx konsole xterm foot alacritty kitty xfce4-terminal tilix terminator; do
        [ -x "/usr/bin/$t" ] && terms="$terms /usr/bin/$t"
    done
    # (first match counts: root and admins first, then the terminals, then what the system and its Flatpaks are; /usr is
    # the read-only image, /var/usrlocal (/usr/local), /var/opt and /var/lib/flatpak only root writes)
    want="# kiwi-server: this managed computer's roles (its profile; backlog 186)
allow perm=any uid=0 : all"
    for x in $(gids "wheel,${admins:-admins}"); do want="$want
allow perm=any gid=$x : all"; done
    for x in $(gids "${tech:-tech}"); do
        for t in $terms; do want="$want
allow perm=execute gid=$x : path=$t"; done
        want="$want
allow perm=any gid=$x : ftype=text/x-shellscript"
    done
    for x in $(gids "${login:-computers}"); do
        for t in $terms; do want="$want
deny_audit perm=execute gid=$x : path=$t"; done
    done
    want="$want
allow perm=any all : dir=/usr/
allow perm=any all : dir=/var/usrlocal/
allow perm=any all : dir=/var/opt/
allow perm=any all : dir=/var/lib/flatpak/"
    for x in $(gids "${login:-computers}"); do want="$want
deny_audit perm=any gid=$x : ftype=text/x-shellscript trust=0"; done
    changed=; restart=
    if [ "$(cat "$rules" 2>/dev/null)" != "$want" ]; then
        mkdir -p /etc/fapolicyd/rules.d && printf '%%s\n' "$want" > "$rules" && chmod 0644 "$rules"; changed=1
    fi
    # the read-only image is an overlay (composefs): fapolicyd looks at it only when told so
    if [ "$(findmnt -no FSTYPE / 2>/dev/null)" = overlay ] && ! grep -qE '^watch_fs *=.*\boverlay\b' "$conf" 2>/dev/null; then
        sed -i 's/^\(watch_fs *=.*\)$/\1,overlay/' "$conf" && changed=1 && restart=1
    fi
    # new rules for a running fapolicyd: loaded in place (a restart denies for a moment; agent 30, backlog 191)
    if [ -n "$changed" ] && [ -z "$restart" ] && systemctl is-active -q fapolicyd && [ -e "$st/fapolicyd.on" ] &&
        fagenrules >/dev/null 2>&1 && fapolicyd-cli --reload-rules >/dev/null 2>&1; then
        say "its roles' rules are loaded anew"
    elif [ -n "$changed" ] || ! systemctl is-active -q fapolicyd; then
        fagenrules >/dev/null 2>&1
        if systemctl enable -q fapolicyd 2>/dev/null && systemctl restart fapolicyd; then
            : > "$st/fapolicyd.on"; say "its roles hold: people without a terminal or programs of their own, tech with a terminal and KVM"
        else
            say "fapolicyd did not start: its roles' rules wait ($(systemctl is-failed fapolicyd 2>/dev/null))"
        fi
    fi
}
role_gids() {   # the ids of the role groups as this computer knows them now (kanidm-unixd), one line
    local g; g=$(sed -n 's/^\(admin_groups\|tech_groups\|login_groups\) //p' "$st/roles.in" 2>/dev/null | tr ',\n' '  ')
    for g in wheel $g; do getent group "$g" 2>/dev/null | cut -d: -f3; done | tr '\n' ' '
}
roles_again() { # a role group the computer did not know at the last apply, or another id: the rules anew
    [ -s "$st/roles.in" ] || return 0
    [ "$(role_gids)" = "$(cat "$st/roles.gids" 2>/dev/null)" ] || roles "$st/roles.in"
}
desktop() {     # PROFILE: a managed computer's GNOME settings, and the ones its people may not change
    local p=$1 keys locks changed=
    keys=$(sed -n 's/^dconf //p' "$p" | base64 -d 2>/dev/null); locks=$(sed -n 's/^dconf_locks //p' "$p" | base64 -d 2>/dev/null)
    command -v dconf >/dev/null 2>&1 || return 0
    if [ -z "$keys$locks" ]; then
        if [ -f /etc/dconf/db/local.d/50-kiwi ] || [ -f /etc/dconf/db/local.d/locks/50-kiwi ]; then
            rm -f /etc/dconf/db/local.d/50-kiwi /etc/dconf/db/local.d/locks/50-kiwi; dconf update; say "its desktop settings are its people's again"
        fi
        return 0
    fi
    mkdir -p /etc/dconf/profile /etc/dconf/db/local.d/locks
    # the system database `local` read under each person's own (Fedora has none by default)
    grep -q '^system-db:local' /etc/dconf/profile/user 2>/dev/null || { printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user; changed=1; }
    [ "$(cat /etc/dconf/db/local.d/50-kiwi 2>/dev/null)" = "$keys" ] || { printf '%%s\n' "$keys" > /etc/dconf/db/local.d/50-kiwi; changed=1; }
    [ "$(cat /etc/dconf/db/local.d/locks/50-kiwi 2>/dev/null)" = "$locks" ] || { printf '%%s\n' "$locks" > /etc/dconf/db/local.d/locks/50-kiwi; changed=1; }
    if [ -n "$changed" ]; then dconf update && say "its desktop settings are the network's now (dconf, locked: $(printf '%%s' "$locks" | grep -c .))"; fi
}
ks_shell() {    # no|yes: on a managed computer kiwi-killswitch's app and its switch in GNOME's Quick Settings are for everybody, one copy
    # under /usr/local: its people run no scripts from their own folders. Root's installer puts it there, and again with each
    # release, while the file gui-for-all is there (from kiwi-killswitch 0.5.0 on; ks_gui). Here the extension is turned
    # on: GNOME's list as the system has it, with this one, in dconf's system database. Before 50-kiwi, so a list the
    # network sets itself counts. A person with a list of their own (one switched on or off) keeps theirs
    local f=/etc/dconf/db/local.d/40-kiwi-killswitch uuid=kiwi-killswitch@kiwi-network.eu have want
    if [ "$1" = no ]; then
        ks_gui_off; rm -f "$st/ks.shell"
        [ ! -f "$f" ] || { rm -f "$f"; dconf update 2>/dev/null; }
        return 0
    fi
    ks_gui
    [ -d "/usr/local/share/gnome-shell/extensions/$uuid" ] && command -v dconf >/dev/null 2>&1 && command -v gsettings >/dev/null 2>&1 || return 0
    # (once for each start: an update of the system may bring another list. Read without any database: not root's own)
    [ "$(cat "$st/ks.shell" 2>/dev/null)" != "$(boot_now)" ] || [ ! -f "$f" ] || return 0
    have=$(GSETTINGS_BACKEND=memory gsettings get org.gnome.shell enabled-extensions 2>/dev/null) || return 0
    case $have in *"'$uuid'"*) want=$have ;; "["*"'"*"]") want="${have%%]}, '$uuid']" ;; "[]"|"@as []") want="['$uuid']" ;; *) return 0 ;; esac
    want="# kiwi-server: the kill switch's switch in the Quick Settings
[org/gnome/shell]
enabled-extensions=$want"
    if [ "$(cat "$f" 2>/dev/null)" != "$want" ]; then
        mkdir -p /etc/dconf/profile /etc/dconf/db/local.d
        grep -q '^system-db:local' /etc/dconf/profile/user 2>/dev/null || printf 'user-db:user\nsystem-db:local\n' > /etc/dconf/profile/user
        printf '%%s\n' "$want" > "$f"; dconf update && say "the kill switch's switch is in the Quick Settings of everybody on this computer"
    fi
    boot_now > "$st/ks.shell"
}
tailscale() {   # no|yes: a managed computer runs no Tailscale. Bluefin brings tailscaled, which tries its servers and asks the router
    # for a port (NAT-PMP) from the LAN address every few seconds: it was what left the desktop whenever the firewall was
    # open (the full test of 22 Dec 2026; the owner wants none). Stopped and masked, once; a person's own computer is
    # left alone, and on one that is managed no more it is unmasked, and starts when its person says so
    if [ "$1" = no ]; then
        [ -e "$st/tailscale.off" ] && return 0
        systemctl cat tailscaled.service >/dev/null 2>&1 || return 0
        systemctl disable -q --now tailscaled.service 2>/dev/null
        systemctl mask -q tailscaled.service 2>/dev/null && : > "$st/tailscale.off" \
            && say "Tailscale is stopped and masked on this managed computer (tailscaled.service)"
    elif [ -e "$st/tailscale.off" ]; then
        systemctl unmask -q tailscaled.service 2>/dev/null; rm -f "$st/tailscale.off"
        say "Tailscale is no longer masked here: this computer is not managed any more (not started)"
    fi
    return 0
}
killswitch() {  # [quiet]: kiwi-killswitch's network file (version 2, its docs/network-masters.md: the modes, the masters, the
    # network's gateways); it enforces it. One writer at a time, and the text made inside the lock: the minute's report and
    # the watch both write it, and a text made before could bring back a record the watch has just taken away (review of
    # 18 Dec 2026)
    ( flock -w 10 6; ks_put "$(ks_text)" "$@" ) 6>/run/kiwi-client-ks.lock
}
ks_put() {      # POLICY [quiet]: written whole, by a rename, and only when the file is not this text: every write makes the kill
    # switch look at everything again. The file itself is compared, not what this agent remembers of it: one that was
    # changed, made writable for others or replaced by a link is written again with this agent's next run (the kill
    # switch's drills, 22 Dec 2026: another valid file, and a link, stayed). It is never taken away while the network has
    # a policy: the kill switch forgets its person's mode with the file
    local want=$1 f=/etc/kiwi-killswitch/network.json sum was own=
    # (the first one: only once the masters' connections are made, with their mark and up by themselves. A kill switch that refuses
    # its first file closes the computer but for WireGuard's packets with the marks of the connections there are, and only through
    # those comes a file it takes; docs/design/pc-at-home.md)
    if [ -n "$want" ] && [ ! -e "$f" ] && [ ! -e "$st/vpn.ready" ]; then return 0; fi
    if [ -z "$want" ]; then
        if [ -f "$st/killswitch.sum" ]; then rm -f "$f" "$st/killswitch.sum"; say "the kill switch's network policy is gone"; fi
        return 0
    fi
    if [ -f "$f" ] && [ ! -L "$f" ] && [ "$(stat -c '%%u %%a' "$f" 2>/dev/null)" = "$(id -u) 600" ] \
        && [ "$(printf '%%s\n' "$want" | sha256sum | cut -d' ' -f1)" = "$(sha256sum < "$f" | cut -d' ' -f1)" ]; then return 0; fi
    sum=$(printf '%%s' "$want" | sha256sum | cut -d' ' -f1); was=$(cat "$st/killswitch.sum" 2>/dev/null)
    # set aside by root's `kiwi-killswitch panic` (ks_seen): it ends with any other file, also one that differs only in
    # this agent's own part (a checked LAN, the master that answers). So the file stays byte for byte as it was written
    # while the network's part of it is the same: the network's changed settings end it, not a look
    if [ -s "$st/ks.aside" ] && [ -f "$f" ] && [ ! -L "$f" ] && [ "$(sha256sum < "$st/ks.json" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$st/ks.aside")" ] \
        && [ "$(printf '%%s' "$(cat "$f")" | sha256sum | cut -d' ' -f1)" = "$was" ]; then
        [ "$(stat -c '%%a' "$f")" = 600 ] || chmod 0600 "$f"       # (a new mode is a change for `same`, also one that is none)
        return
    fi
    # (ks_afresh's: the same text with one more line end; or an agent's before 77, which everybody here could read. Nothing to tell)
    [ -f "$f" ] && [ ! -L "$f" ] && case "$(stat -c '%%u %%a' "$f" 2>/dev/null)" in "$(id -u) 600"|"$(id -u) 644") ;; *) false ;; esac \
        && [ "$(printf '%%s' "$(cat "$f")" | sha256sum | cut -d' ' -f1)" = "$was" ] && own=yes
    mkdir -p -m 0755 /etc/kiwi-killswitch
    # (never written through a link, nor into a folder of that name)
    if [ -L "$f" ] || { [ -e "$f" ] && [ ! -f "$f" ]; }; then rm -rf "$f"; fi
    rm -f "$f.new" && ( umask 077; printf '%%s\n' "$want" > "$f.new" ) && chmod 0600 "$f.new" && mv -fT "$f.new" "$f" || return 1
    echo "$sum" > "$st/killswitch.sum"
    if [ "$sum" = "$was" ] && [ -z "$own" ]; then say "the kill switch's network file was not as this agent wrote it: written again"
    elif [ -z "${2:-}" ]; then say "the kill switch's network policy is in place$([ -x /usr/local/sbin/kiwi-killswitchd ] || echo ' (kiwi-killswitch is not installed: kiwi install kiwi-killswitch)')"; fi
}
ks_afresh() {   # the network's file again, one line end longer: the kill switch takes other bytes as new settings, and a set-aside
    # ends (never `kiwi-killswitch mode`: that keeps the network's default as its person's pick, and a default the network
    # changes later would not count here). ks_put leaves the longer file while it is set aside, and writes its own after that
    ( flock -w 10 6; ks_put "$(ks_text)" quiet; f=/etc/kiwi-killswitch/network.json
      umask 077
      rm -f "$f.new" && { cat "$f" && echo; } > "$f.new" && chmod 0600 "$f.new" && mv -fT "$f.new" "$f" ) 6>/run/kiwi-client-ks.lock
}
# ---- Its VPN and the kill switch (backlog 196, 18 Dec 2026; with one master as with two since agent 39). The masters'
# connections are this agent's: up when the kill switch is set to full or network, the Internet through the first master that
# answers, and at home through the site's node, inside WireGuard too. The kill switch reads it all from its network
# file and only protects: it changes none of the masters' connections (kiwi-killswitch's docs/network-masters.md). With
# Auto-connect (the owner: "if we change location it can properly enable the VPN and change the kill switch properly") a
# watch (kiwi-client-watch.service, `watch`) does so at once, told by NetworkManager and by the kill switch; with Auto-connect
# off the minute's report looks
wst=/run/kiwi-client-watch          # what the watch keeps between two looks: in RAM
ks_status() { kiwi-killswitch status 2>/dev/null; }
ks_seen() {     # STATUS: whether the kill switch here is one this agent works with: 0.7.0 or later (ks_needs). Its status says
    # so (`version`, there from its start on, also before it has read the network's file; one without it is older). An older
    # one is told plainly, once here and in each report
    local v e t c m
    [ -n "$1" ] || return 0
    # a file it refused (network_error: it keeps the last good one, or has none): said once for each reason, and in each report
    e=$(printf '%%s\n' "$1" | ks_key network_error | tr -cd ' -~' | cut -c1-160)
    # (and how the computer stands meanwhile, network_refused: closed; or open, which with split tunnel is what the last good file
    # says, and in any other mode means that nothing is protected. One before 0.7.0 without a good file: `armed` false and no mode)
    c=$(printf '%%s\n' "$1" | ks_key network_refused); m=$(printf '%%s\n' "$1" | ks_key network_mode)
    [ -n "$c" ] || [ -z "$e" ] || [ -n "$m" ] || [ "$(printf '%%s\n' "$1" | ks_key armed | tr 'A-Z' 'a-z')" = true ] || c=open
    case $e:$c:$m in :*) c= ;; *:closed:*) c=closed ;; *:open:network) c= ;; *:open:*) c=open ;; *) c= ;; esac
    if [ -n "$c" ]; then note "$st/ks.stands" "$c"; else rm -f "$st/ks.stands"; fi
    if [ -z "$e" ]; then rm -f "$st/ks.error"
    elif [ "$e" != "$(cat "$st/ks.error" 2>/dev/null)" ]; then
        printf '%%s\n' "$e" > "$st/ks.error"; say "the kill switch refused the network's file: $e"
    fi
    # the tunnel in force and whether its person may change it (network_mode, network_choice), for the report
    t=$(printf '%%s\n' "$1" | sed -n 's/^\(network_mode\|network_choice\) = \(.*\)/\1 \2/p' | tr 'A-Z' 'a-z')
    [ "$t" = "$(cat "$st/ks.tunnel" 2>/dev/null)" ] || printf '%%s\n' "$t" > "$st/ks.tunnel"
    auto_own "$1"
    # set aside by root's `kiwi-killswitch panic` (network_aside): no protection until the network sends changed settings.
    # Root's way out of a file that locks a computer out, so the agent does not undo it; it says so, here and in each report
    if [ "$(printf '%%s\n' "$1" | ks_key network_aside | tr 'A-Z' 'a-z')" = true ]; then
        [ -s "$st/ks.aside" ] || { echo "$(sha256sum < "$st/ks.json" | cut -d' ' -f1) $(date +%%s)" > "$st/ks.aside"
            say "the kill switch is set aside on this computer (kiwi-killswitch panic): nothing protects it until the network sends changed settings"; }
    else rm -f "$st/ks.aside"; fi
    v=$(printf '%%s\n' "$1" | ks_key version | tr -cd '0-9.')
    if ks_new "$v"; then
        rm -f "$st/ks.old"; [ -e "$st/ks.ok" ] || : > "$st/ks.ok"
    else
        rm -f "$st/ks.ok"
        [ -e "$st/ks.old" ] || { : > "$st/ks.old"; say "kiwi-killswitch here is too old for the network's policy: it needs $(ks_needs) or later. Update it: kiwi update kiwi-killswitch"; }
    fi
}
ks_now() {      # STAT: the kill switch's status (GetStatus, by its own command). The watch keeps what it read and reads again
    # after each of the kill switch's signals (events), every 5 minutes, and with every look while it gets no signals; a
    # look without the watch reads each time. Nothing without a kill switch here, or while it does not answer
    if [ ! -x /usr/local/sbin/kiwi-killswitchd ]; then STAT= KS_AT=; auto_own ""; rm -f "$st/ks.ok" "$st/ks.old" "$st/ks.error" "$st/ks.stands" "$st/ks.aside" "$st/ks.tunnel"; return 0; fi
    if [ -z "${KS_LISTENS:-}" ] || [ -n "${KS_NEW:-}" ] || [ -z "${KS_STAT:-}" ] || [ $((SECONDS - ${KS_AT:-0})) -ge "${KIWI_KS_POLL:-300}" ]; then
        KS_STAT=$(ks_status); KS_AT=$SECONDS; KS_NEW=
    fi
    STAT=$KS_STAT; ks_seen "$STAT"
}
ks_key() { sed -n "s/^$1 = //p" | head -n 1; }                      # KEY: its value in the kill switch's status (stdin)
mode_of() {     # the mode that counts now, from STAT: the kill switch's (full, network, own, off: its person's pick, or the network's
    # on a managed computer). Without a kill switch here: how this computer was added, or what the network set (its profile: full, off, or
    # network for split). Nothing while a kill switch that is here does not say. One that refused its first file is closed and names
    # no mode: full then, so that the masters' connections come up, by which alone a better file comes (a real boot, 24 Dec 2026:
    # left as they were, down since the last "off", the computer was shut out for good)
    if [ -x /usr/local/sbin/kiwi-killswitchd ]; then
        m=$(printf '%%s\n' "$STAT" | ks_key network_mode)
        [ -n "$m" ] || [ "$(printf '%%s\n' "$STAT" | ks_key network_refused)" != closed ] || m=full
        echo "$m"
    elif m=$(cat "$st/vpn.mode" 2>/dev/null) && { [ "$m" = full ] || [ "$m" = off ]; }; then echo "$m"
    else echo network; fi
}
boot_now() { cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
watch_set() {   # yes|no: its watch enabled and running, or not; true when that changed it
    if [ "$1" = yes ]; then
        systemctl is-enabled -q kiwi-client-watch.service 2>/dev/null && return 1
        systemctl enable -q --now kiwi-client-watch.service 2>/dev/null
    else
        systemctl is-enabled -q kiwi-client-watch.service 2>/dev/null || return 1
        systemctl disable -q --now kiwi-client-watch.service 2>/dev/null
    fi
}
auto_of() {     # PROFILE: its masters and the kill switch's file, kept for every look; and Auto-connect. Its
    # watch runs with a place on the VPN, on or off: the kill switch's mode is followed at once in both. Auto-connect
    # (off: `auto_connect off`, the choice made for this computer) only decides whether its VPN is moved: to the other
    # master, and at home to the site's node (the owner, 22 Dec 2026)
    local p=$1
    sed -n 's/^master //p' "$p" > "$st/masters.new" && mv -f "$st/masters.new" "$st/masters"
    sed -n 's/^killswitch //p' "$p" | base64 -d > "$st/ks.json.new" 2>/dev/null && mv -f "$st/ks.json.new" "$st/ks.json"
    rm -f "$st/ks.json.new"
    if [ ! -s "$st/masters" ]; then         # no place on the VPN (any more): nothing to look at
        rm -f "$st/vpn.ready" "$st/masters" "$st/ks.json" "$st/prefer" "$st/ksmode" "$st/exit" "$st/auto" "$st/auto.set" "$st/auto.own" "$st/near"
        watch_set no; return 0
    fi
    grep -q '^b ' "$st/masters" || rm -f "$st/prefer"
    if [ "$(sed -n 's/^auto_connect //p' "$p")" = off ]; then echo off > "$st/auto.set"; else echo on > "$st/auto.set"; fi
    auto_now
    watch_set yes
    return 0
}
auto_now() {    # Auto-connect as it counts ($st/auto): what the network set; or its person's own choice (auto_own), where the network
    # leaves the tunnel to them: a computer that is not managed, or a managed one with `tunnel_choice` (the network's file says so)
    local was now
    line was "$st/auto"; line now "$st/auto.set"
    if [ -s "$st/auto.own" ] && grep -Eq '"locked": *false|"choice": *true' "$st/ks.json" 2>/dev/null; then line now "$st/auto.own"; fi
    [ -n "$now" ] && [ "$now" != "$was" ] || return 0
    echo "$now" > "$st/auto"
    if [ "$now" = off ]; then say "Auto-connect is off: its VPN stays with its first master, on every LAN"
    elif [ -n "$was" ]; then say "Auto-connect is on: its VPN follows where it is"; fi
}
auto_own() {    # STATUS: its person's own choice, which the kill switch keeps (network_auto_connect: on or off; none without it)
    local x= was
    case $'\n'${1,,}$'\n' in *$'\nnetwork_auto_connect = on\n'*) x=on ;; *$'\nnetwork_auto_connect = off\n'*) x=off ;; esac
    line was "$st/auto.own"; [ "$x" != "$was" ] || return 0
    if [ -n "$x" ]; then echo "$x" > "$st/auto.own"; else rm -f "$st/auto.own"; fi
    [ ! -s "$st/masters" ] || auto_now
}
ks_text() {     # the kill switch's file: the network's (its profile), `prefer` the master that answers, the nodes this computer may
    # try as the other end of its VPN (`nodes`: WireGuard's own packets get out to these, on any LAN), and at home the
    # site's DNS server before the master's, in that master's own list (docs/design/pc-at-home.md)
    local j m k v l n=0 out= seen=" "
    j=$(cat "$st/ks.json" 2>/dev/null); [ -n "$j" ] || return 0
    if [ "$(cat "$st/prefer" 2>/dev/null)" = b ] && m=$(master_name b) && [ -n "$m" ]; then
        j=$(printf '%%s' "$j" | sed "s/\"prefer\": \"[^\"]*\"/\"prefer\": \"$m\"/")
    fi
    line v "$wst/home.dns"
    if [ -n "$v" ]; then        # (LETTER ADDRESS [later]; the masters stand in the file in their letters' order. One without a server: left)
        read -r l v m <<< "$v"; if [ "$l" = b ]; then l=2; else l=1; fi
        case $m$j in
            *'"dns": []'*) ;;
            later*) j=$(printf '%%s' "$j" | sed "s/\"dns\": \[\([^]]*\)\]/\"dns\": [\1, \"$v\"]/$l") ;;
            *) j=$(printf '%%s' "$j" | sed "s/\"dns\": \[/&\"$v\", /$l") ;;
        esac
    fi
    if [ "$(cat "$st/auto" 2>/dev/null)" != off ] && [ -s "$st/near" ]; then
        while read -r m k _ _ v _; do
            case $m${v%%%%:*} in *[!A-Za-z0-9.-]*) continue ;; esac
            case $k in *[!A-Za-z0-9+/=]*) continue ;; esac
            case $v in 10.*:*|192.168.*:*|172.1[6-9].*:*|172.2[0-9].*:*|172.3[01].*:*) ;; *) continue ;; esac
            case $seen in *" $k "*) continue ;; esac
            seen="$seen$k "; n=$((n + 1)); [ "$n" -le 256 ] || break
            out="$out${out:+, }{\"name\": \"$m\", \"key\": \"$k\", \"endpoint\": \"$v\"}"
        done < "$st/near"
    fi
    [ -z "$out" ] || j="${j%%\}}, \"nodes\": [$out]}"
    printf '%%s' "$j"
}
ks_again() { [ -s "$st/ks.json" ] && killswitch quiet; }
ks_look() {     # the peers changed: the kill switch looks every 15 s only, and at once when its file is written. The same bytes, so
    # that a set-aside stays
    ks_again
    ( flock -w 10 6; f=/etc/kiwi-killswitch/network.json
      umask 077
      [ -s "$f" ] && [ ! -L "$f" ] && rm -f "$f.new" && cat "$f" > "$f.new" && chmod 0600 "$f.new" && mv -fT "$f.new" "$f" ) 6>/run/kiwi-client-ks.lock
}
forget() {      # the masters are the other end of its VPN again: when its watch starts and when it stops (no peer of a node outlives it)
    mkdir -m 0700 "$wst" 2>/dev/null
    masters_read; home_off "its watch starts or stops"; near_off; near_tell; near_ways_off
    rm -f "${wst:?}/near.took"              # (this run knows none of the nodes yet: the file is read anew, also after a watch that was killed)
    ks_again
}
# The watch is this agent's one part that never rests, and each program it starts costs a laptop's battery 1 to 10 ms of CPU time:
# 5 %% of a core with agent 49. What it does every 2 s starts none but the echo: `clock`, `line` and `masters_read` are the
# shell's own, and what they find goes into a variable, not through a subshell
clock() { printf -v NOW '%%(%%s)T' -1; }                               # NOW: the time in seconds
line() { local l_=; [ ! -e "$2" ] || IFS= read -r l_ 2>/dev/null < "$2"; printf -v "$1" %%s "$l_"; }       # VAR FILE: its first line
one_step() { [ "$(cat "$1" 2>/dev/null)" = "$2" ] || { printf '%%s\n' "$2" > "$1.new" && put "$1"; }; }     # FILE WORD: the same, never left empty by a cut
note() { local n_; line n_ "$1"; [ "$n_" = "$2" ] || echo "$2" > "$1"; }                                       # FILE WORD: written only when it is another
declare -A MN=() MA=() MH=() MC=()
masters_read() { # the masters of its profile, each by its letter: MN its name, MC its connection, MA its address there (a second master's is in its
    # range for phones), MH its own VPN address: at home everything asks it there, a node that has no way to it goes through the other one
    local l n a h c
    MN=() MA=() MH=() MC=(); line c "$st/vpn.name"; MC[a]=$c MC[b]=$c-b
    [ -e "$st/masters" ] || return 0
    while read -r l n _ _ a h _; do
        case $l in a|b) [ -n "${MN[$l]:-}" ] || { MN[$l]=$n; MA[$l]=$a; MH[$l]=$h; } ;; esac
    done 2>/dev/null < "$st/masters"
}
conn_of() { local c; c=$(cat "$st/vpn.name" 2>/dev/null); [ "$1" = b ] && c=$c-b; echo "$c"; }       # LETTER: its connection
master_name() { awk -v l="$1" '$1 == l {print $2; exit}' "$st/masters" 2>/dev/null; }                # LETTER: its master
asked_of() {    # CONNECTION: where it asks its master for names, which is the master itself: the first DNS server of the
    # config that master issued. (Not the first address of a range routed into it: a desktop has one address on both
    # masters, so its own group's range is routed into both; docs/design/one-address.md)
    local a; a=$(nmcli -g ipv4.dns connection show "$1" 2>/dev/null | cut -d, -f1 | tr -d ' ')
    case $a in ""|*[!0-9.]*) return 0 ;; esac
    echo "$a"
}
active() {      # CONNECTION: up now, as NetworkManager said at this look (ACTIVE: asked once a look, and again after a change)
    [ -n "${ACTIVE+x}" ] || ACTIVE=$(nmcli -t -f NAME connection show --active 2>/dev/null)
    case $'\n'$ACTIVE$'\n' in *$'\n'"$1"$'\n'*) return 0 ;; esac
    return 1
}
dns_of() {      # LETTER: its master's DNS server (the profile's), else its connection's own
    local ip
    ip=$(awk -v l="$1" '$1 == l {print $3; exit}' "$st/masters" 2>/dev/null | cut -d, -f1)
    if [ -n "$ip" ] && [ "$ip" != - ]; then echo "$ip"; return 0; fi
    asked_of "$(conn_of "$1")"
}
echoes() {      # LETTER: its master answers an ICMP echo at its address there, through its own connection, within a second. An
    # echo and nothing else: a check that falls back to TCP takes a refusal for an answer (kiwi-app's finding). Every group
    # of the VPN may ping its master (kiwi-modules' vpn-server)
    # (MISS: asked in this very turn already, without an answer: still)
    local ip=${MA[$1]:-}
    if [ "${MISS:-}" = "$1" ]; then MISS=; return 1; fi
    case $ip in ""|*[!0-9.]*) return 1 ;; esac
    ping -n -q -c 1 -W 1 -I "${MC[$1]}" "$ip" >/dev/null 2>&1
}
leaves() {      # LETTER: its master says that it stops in a moment (kiwi-stack's ks_leave, 22 Dec 2026): its DNS server answers
    # _kiwi-leaving.DOMAIN then, and nothing at any other time. (the question by way of a file: one write, one packet).
    # Asked only of a master that answers no echo (pick): it answers none while it is about to stop (kiwi-stack 0.9.86),
    # and a question with every look would fill Pi-hole's log, which keeps 91 days, with 32 MB for each desktop
    local ip dom l q got
    ip=$(dns_of "$1"); dom=$(awk -v l="$1" '$1 == l {print $4; exit}' "$st/masters" 2>/dev/null)
    [ -n "$ip" ] && [ -n "$dom" ] || return 1
    q='\114\151\001\000\000\001\000\000\000\000\000\000\015_kiwi-leaving'
    for l in $(echo "$dom" | tr . ' '); do q=$q$(printf '\\%%03o' "${#l}")$l; done
    # shellcheck disable=SC2059
    printf "$q"'\000\000\001\000\001' > "$wst/leaves.q"
    { exec 6<>"/dev/udp/$ip/53"; } 2>/dev/null || return 1
    cat "$wst/leaves.q" >&6 2>/dev/null
    got=$(timeout 1 head -c 8 <&6 2>/dev/null | od -An -tu1 | awk '{print $7 * 256 + $8}')      # (the reply's number of answers)
    exec 6>&-
    [ "${got:-0}" -gt 0 ]
}
pick() {        # exit|prefer: PICK, a or b (after masters_read), the master that carries the Internet (exit) or answers every name while none carries it
    # (prefer: split tunnel, the gateway's LAN). The one now while it answers: an echo with every look, 2 s apart, and after
    # three in a row without an answer the other one takes over if it answers one (a master gone without a word took 30 s
    # and more by the tunnels' byte counters; the kill switch's drills, 22 Dec 2026). Back to a, its group's exit, once a
    # answers again (asked every 30 s). A whole look asks one that answers no echo whether it stops in a moment (leaves):
    # the other one at once then, not after the third
    local k=$1 m cur other now last what n why
    PICK=a; [ -n "${MN[b]:-}" ] || return 0             # (one master: nothing to pick)
    what="its Internet goes through"; [ "$k" = prefer ] && what="its names are asked at"
    m=${wst:?}/$k                   # (what it keeps of each)
    line cur "$st/$k"; case $cur in b) other=a ;; *) cur=a; other=b ;; esac
    PICK=$cur
    if echoes "$cur"; then
        # (SAME: what the watch goes by between two whole looks: how long it was silent is said in /run/kiwi-client/connect)
        if [ -e "$m.missed" ] || [ -e "$m.quiet" ]; then rm -f "$m.missed" "$m.quiet"; SAME=; fi
        clock; now=$NOW
    else
        clock; now=$NOW
        line n "$m.missed"; case $n in ""|*[!0-9]*) n=0 ;; esac
        n=$((n + 1)); echo "$n" > "$m.missed"
        [ -s "$m.quiet" ] || { echo "$now" > "$m.quiet"; SAME=; }   # (since when it is silent: for Kiwi Agent)
        why=
        if [ -n "${WHOLE:-}" ] && leaves "$cur"; then why="stops in a moment"
        elif [ "$n" -ge 3 ]; then why="does not answer"; fi
        if [ -n "$why" ]; then
            if echoes "$other"; then
                rm -f "$m.missed" "$m.quiet"; echo "$now" > "$m.back"
                say "its master ${MN[$cur]} $why: $what ${MN[$other]} now"
                PICK=$other; SAME=; return 0
            fi
            # neither answers: the card has no link, the LAN no Internet. Counted from the start again, so that after
            # the link is back this master has three echoes' time to answer before it is taken for gone: it was left
            # 1.4 s after the link came back, and taken again 30 s later (the full test of 22 Dec 2026, B1)
            [ "$n" -lt 3 ] || echo 0 > "$m.missed"
        fi
    fi
    if [ "$cur" = b ] && [ ! -e "$m.missed" ]; then          # (back to a only while b itself answers)
        line last "$m.back"
        if [ -z "$last" ] || [ "$((now - last))" -ge 30 ]; then
            echo "$now" > "$m.back"
            if echoes a; then
                say "its master ${MN[a]} answers again: $what it again"
                PICK=a; SAME=; return 0
            fi
        fi
    fi
    return 0
}
v6_args() {     # yes|no (its never-default): V6, the IPv6 part of a master's connection. The network's VPN carries IPv4 only, so IPv6 is
    # disabled on it. With kiwi-killswitch here nothing more (it blocks IPv6 itself). Without it, the connection that carries
    # the Internet refuses all other IPv6 while it is up: a program gets "network unreachable" at once and takes IPv4, and
    # nothing leaves by IPv6 beside the VPN. Two policy rules: the LAN's own routes first, then no way. (Not a route shorter
    # than /7: one for the Internet in pieces, such as 2000::/3, is no LAN's.) Another VPN's own rules come before them when
    # it starts later, and behind them when it was up first (wg-quick takes the next free priority). They are in the
    # connection's own profile: NetworkManager sets them and takes them away
    # with the connection, also while this agent does not run. Rules, not unreachable routes: a NetworkManager that
    # was restarted or died with the connection up took its rules away with it afterwards, and left the routes: a computer
    # without IPv6 until its next start (NetworkManager 1.58, tests/drills/desktop-ipv6.py, 25 Dec 2026)
    # (never-default for either master's connection: NetworkManager's own rules for a config that names ::/0 would come first)
    V6=(ipv6.method disabled ipv6.never-default no ipv6.routes "" ipv6.routing-rules "") V6_SHUT=
    [ ! -x /usr/local/sbin/kiwi-killswitchd ] && [ ! -e "$st/v6.none" ] || return 0
    V6[3]=yes
    [ "$1" = yes ] || V6_SHUT=1 V6[7]="priority 32700 from ::/0 table 254 suppress_prefixlength 6, priority 32701 from ::/0 type unreachable"
}
v6_none() {     # CONNECTION: NetworkManager here does not take these rules (an old one). Said once; its
    # IPv6 is as before, and it is tried again with the next profile
    [ -e "$st/v6.none" ] || say "NetworkManager does not take an unreachable IPv6 rule for its VPN connection $1 ($(tr '\n' ' ' < "$err" | cut -c1-120)): its IPv6 stays as it was"
    : > "$st/v6.none"
}
exit_set() {    # a, b, gw or none: the masters' connection with the default route (a: its first, b: its second; gw: neither, the
    # network's gateway carries it on a LAN this agent checked; none: neither). Each connection is asked, not taken as last
    # set: one that both lost (an apply between two looks) gets it back (review of 18 Dec 2026). The one that takes it first,
    # then the one that gives it away: never a moment without (the kill switch takes either master as the exit)
    # (By its UUID: of two connections of one name nmcli answers for both, and what it said was never what was wanted. And what
    # was just set and does not hold is set again only after a pause: again_ok)
    local x c u nd first=a second=b
    [ "$1" = b ] && first=b second=a
    conn_files
    for x in $first $second; do
        [ -n "$(master_name "$x")" ] || continue             # (one master: no second connection)
        c=$(conn_of "$x"); nd=yes; [ "$x" = "$1" ] && nd=no
        v6_args "$nd"                                       # (its IPv6 part goes with it: asked and set together)
        u=$(conn_uuid "$c"); u=(${u:+uuid} "${u:-$c}")
        case $(nmcli -g ipv4.never-default,ipv6.never-default,ipv6.routing-rules connection show "${u[@]}" 2>/dev/null | tr '\n' ' ') in
            "$nd ${V6[3]} "*unreachable*) [ -z "$V6_SHUT" ] || continue ;;
            "$nd ${V6[3]} "*) [ -n "$V6_SHUT" ] || continue ;;
        esac
        # (the one that is to take it waits: the other keeps it so long)
        again_ok "$c" "never-default $nd" || { [ "$nd" = yes ] && continue; break; }
        if [ -n "$V6_SHUT" ] && ! nmcli connection modify "${u[@]}" "${V6[@]}" >/dev/null 2>"$err"; then v6_none "$c"; v6_args "$nd"; fi
        nmcli connection modify "${u[@]}" ipv4.never-default $nd "${V6[@]}" >/dev/null 2>&1
        # up again, not `device reapply`: a reapply drops the peer's preshared key (lab, 7 Dec 2026)
        if active "$c"; then nmcli -w 15 connection up "${u[@]}" >/dev/null 2>&1; unset ACTIVE; fi
    done
    if [ "$1" = a ]; then rm -f "$st/exit"; else note "$st/exit" "$1"; fi
}
again_ok() {    # KEY WHAT: may WHAT be done to KEY now? Something else: at once. The same as the last time, which then did not hold: after
    # 15 s, then 30 s, 60 s, ... up to 15 minutes. Each change makes NetworkManager say so, which starts the next look: without
    # a pause a change that does not hold went round once a second, its connection down and up each time (backlog 337)
    local last pause was next=15
    clock; { read -r last pause was < "$wst/again.$1"; } 2>/dev/null
    case $last$pause in ""|*[!0-9]*) last=0 pause=0 was= ;; esac
    if [ "$was" = "$2" ] && [ "$NOW" -ge "$last" ]; then
        if [ $((NOW - last)) -lt "$pause" ]; then AGAIN_DUE=1; return 1; fi
        if [ $((NOW - last)) -lt 120 ] || [ $((NOW - last)) -lt $((2 * pause)) ]; then next=$((2 * pause)); fi
        [ "$next" -le 900 ] || next=900
    fi
    echo "$NOW $next $2" > "$wst/again.$1"
}
prefer_set() {  # a|b: the master that answers every name while none carries the Internet, the kill switch's `prefer`; written
    # only when it changes (review of 18 Dec 2026: with split tunnel and on the gateway's LAN, names failed with master a)
    local was
    case $1 in a|b) ;; *) return 0 ;; esac
    was=$(cat "$st/prefer" 2>/dev/null); [ "$1" = "${was:-a}" ] && return 0
    if [ "$1" = a ]; then rm -f "$st/prefer"; else echo b > "$st/prefer"; fi
    ks_again
}
conn_files() {  # FILES: NetworkManager's connections with the UUID and the file of each, asked once a look; false when it does not answer
    [ -n "${FILES+x}" ] && return 0
    FILES=$(nmcli -t -f NAME,UUID,FILENAME connection show 2>/dev/null) || { unset FILES; return 1; }
}
conn_file() {   # CONNECTION: the file NetworkManager keeps it in; nothing when it has none of that name (after conn_files)
    printf '%%s\n' "${FILES:-}" | awk -F: -v n="$1" '$1 == n {print $3; exit}'
}
conn_uuid() { printf '%%s\n' "${FILES:-}" | awk -F: -v n="$1" '$1 == n {print $2; exit}'; }       # CONNECTION: its UUID, likewise
conn_one() {    # CONNECTION MADE: NetworkManager has one of this name (after conn_files). Two stand side by side when the computer went
    # off between the import of a new one and the end of the old one (con_swap). The one that stays: as its profile made it
    # (the sum in MADE), else the one that is up; the others go, by their UUIDs
    local n u f up sum keep= best=-1 p all=
    [ "$(printf '%%s\n' "$FILES" | awk -F: -v n="$1" '$1 == n' | wc -l)" -gt 1 ] || return 0
    up=" $(nmcli -t -f UUID connection show --active 2>/dev/null | tr '\n' ' ') "; sum=$(cat "$2" 2>/dev/null)
    while IFS=: read -r n u f; do
        [ "$n" = "$1" ] && [ -n "$u" ] || continue
        all="$all $u"; p=0; f=${f//\\/}
        [ -n "$sum" ] && [ -f "$f" ] && [ "$(conn_sum "$f")" = "$sum" ] && p=2
        case $up in *" $u "*) p=$((p + 1)) ;; esac
        [ "$p" -le "$best" ] || { best=$p; keep=$u; }
    done <<< "$FILES"
    for u in $all; do
        [ "$u" != "$keep" ] && nmcli connection delete uuid "$u" >/dev/null 2>&1 \
            && say "NetworkManager had two VPN connections of the name $1: one is left, as its profile made it"
    done
    rm -f "$wst/up.$1"                                      # (the one that is left comes up at once)
    unset ACTIVE FILES; conn_files
}
conn_sum() {    # FILE: a sum of what makes a master's connection the profile's: its own key, the master's key and server, the
    # ranges sent into it, its pre-shared key and the mark the kill switch knows its packets by. Not what the looks
    # change (never-default, autoconnect, the IPv6 part)
    grep -E '^(\[wireguard-peer\.|endpoint=|allowed-ips=|preshared-key=|private-key=|fwmark=)' "$1" 2>/dev/null | sha256sum | cut -d' ' -f1
}
conn_keep() {   # CONNECTION LETTER: what it is now is what its profile made (vpn_part, and wg_next after a master's new key)
    local f s=vpn.made; [ "$2" = b ] && s=vpn-b.made
    unset FILES; conn_files || return 0; f=$(conn_file "$1")
    if [ -n "$f" ] && [ -f "$f" ]; then conn_sum "$f" > "$st/$s"; else rm -f "$st/$s"; fi
}
conns_again() { # a master's connection that NetworkManager no longer has (deleted by hand, its file lost), or that is not as its
    # profile made it (its server set to another address: WireGuard packets went there while the kill switch said
    # protected; the full test of 22 Dec 2026, F4), is made again from what the last profile brought, kept here
    # (vpn_part): without the control node, which may be reachable only through that very connection. Away from home the
    # desktop had no Internet until it was back on the network's own LAN (the kill switch's drills, 22 Dec 2026)
    local l c f s gone= other=
    [ -s "$st/vpn.profile" ] || return 0
    conn_files || return 0                                  # (NetworkManager does not answer now: nothing known)
    for l in a b; do
        [ -n "$(master_name "$l")" ] || continue
        c=$(conn_of "$l"); s=vpn.made; [ "$l" = b ] && s=vpn-b.made
        conn_one "$c" "$st/$s" || return 0
        f=$(conn_file "$c")
        if [ -z "$f" ]; then gone="$gone $c"
        elif [ -s "$st/$s" ] && [ -f "$f" ] && [ "$(conn_sum "$f")" != "$(cat "$st/$s")" ]; then
            other="$other $c"; rm -f "$st/${s%%.made}.sum"
        fi
    done
    [ -n "$gone$other" ] || return 0
    [ -z "$gone" ] || say "its VPN connection$gone is gone from NetworkManager: made again from its last profile"
    [ -z "$other" ] || say "its VPN connection$other is not as its profile made it (its keys, its master's server, its ranges or its mark): made again"
    vpn_part "$st/vpn.profile" again
    unset ACTIVE FILES
}
masters_set() { # yes|no [OWN]: the masters' connections up (and up by themselves after a resume) or down. Down only when the
    # kill switch is set to own or off, once: what its person does with them afterwards is theirs, and OWN (the connection they
    # protect in own) is never touched (review of 18 Dec 2026)
    local l c f now last
    now=$(date +%%s)
    for l in a b; do
        [ -n "$(master_name "$l")" ] || continue             # (one master: no second connection)
        c=$(conn_of "$l")
        [ "$1" = no ] && [ "$c" = "${2:-}" ] && continue
        # (up: asked of its file with every look, not taken as last set: one somebody set to "no" stayed so, F4. Down: once)
        if [ "$1" = yes ]; then
            conn_files; f=$(conn_file "$c")
            if [ -n "$f" ] && grep -qx 'autoconnect=false' "$f" 2>/dev/null && again_ok "$c.auto" yes; then
                nmcli connection modify "$c" connection.autoconnect yes >/dev/null 2>&1; unset FILES
            fi
        else nmcli connection modify "$c" connection.autoconnect no >/dev/null 2>&1; fi
        if [ "$1" = no ]; then
            if active "$c"; then
                nmcli connection down "$c" >/dev/null 2>&1 && say "its VPN connection $c is down: the kill switch is set to its own connection or off"
                unset ACTIVE
            fi
        elif ! active "$c"; then
            last=$(cat "$wst/up.$c" 2>/dev/null)                # (tried again every 30 s, not with every look)
            if [ -z "$last" ] || [ "$((now - last))" -ge 30 ]; then
                echo "$now" > "$wst/up.$c"
                nmcli -w 15 connection up "$c" >/dev/null 2>&1 || say "its VPN connection $c did not come up now: tried again in 30 s"
                unset ACTIVE
            fi
        fi
    done
}
# ---- At home the site's node is the other end of its VPN (docs/design/pc-at-home.md; backlog 389). The control node names every
# gateway node of the network with its LAN address ($st/near, a line with its LAN's router at the end), and gives a ticket for each
# master and site with each report. On a LAN with such an address the agent makes that node one more WireGuard peer of the
# connection its key belongs to, first without an address. Home is where it completes a handshake, which only the node's key
# can, whichever machine is the LAN's gateway; no LAN is trusted. Then the masters get their tickets, each through its own
# tunnel, and the node takes over the ranges of every master, with full tunnel the Internet too. The masters' peers stay, with
# their server's address alone: made anew without ranges and without a keepalive, so that no session of before says anything
# and the next handshake means that this computer is elsewhere. The other nodes there become peers of their own for their one
# VPN address (near_turn). Every turn asks the node for an echo; when it is silent, or the LAN is another one, the masters are
# the other end again within seconds. Nothing here goes past WireGuard but, with split tunnel, the Internet: through the
# LAN's own router, also where DHCP names the node (home_ways)
declare -A NN=() NP=() NK=() NX=() NL=() ND=()  # by VPN address: name, public key, pre-shared key, address at the second master, LAN address; a gateway node's router (or -)
declare -A NG=() NT=() NW=() NR=() NQ=() NEAR_LAN=()  # and: "try" or "direct", when it is tried next, tries so far, bytes received and sent, the LAN it was tried on
declare -A NEAR_LEFT=()                         # to be told that this computer is reached through the master again: its interface
declare -A HM=() HT=() HP=() HB=() HW=()       # at home, by the master's letter: echoes missed, when its ticket is renewed, when it is given again, the pause for that, the ticket's end
NEAR_IF='' NEAR_TX=0 NEAR_LEFT_N=0 NEAR_ASKED=0 NEAR_TOLD='' NEAR_MORE=0 NEAR_AT=0 NEAR_TRIES=''
HOME_V='' HOME_LAN='' HOME_DEV='' HOME_L='' HOME_N=0 HOME_LIST='' SHUT=none HOME_MUTE=0
declare -A HOLD=() HOLD_N=() HOLD_LAN=()        # by VPN address: a node through which no master answered is left alone until then, how often so far, on this LAN
declare -A NO=()                                # by VPN address: a node that is not on this LAN, or has no router beside it (ways_shut)
HOME_ROUTES=76                                  # the mark (`proto`) of the routes it sets, by which they go again
lan_of() {      # ADDRESS: DEV, the card on whose LAN it is, by the kernel's routes (/proc/net/route); nothing: none. The shell's own
    local d to gw fl _r _u _m mask _x n o=$IFS
    DEV=; IFS=.; set -- $1; IFS=$o; [ $# = 4 ] || return 0
    n=$(( $1 | $2 << 8 | $3 << 16 | $4 << 24 ))
    while read -r d to gw fl _r _u _m mask _x; do
        case $d in Iface|"${MC[a]:-}"|"${MC[b]:-}") continue ;; esac
        [ "$gw$to" != 0000000000000000 ] && [ "$gw" = 00000000 ] && [ "$mask" != FFFFFFFF ] && [ $((16#$fl & 1)) = 1 ] || continue
        if [ $((n & 16#$mask)) = $((16#$to)) ]; then DEV=$d; return 0; fi
    done 2>/dev/null < /proc/net/route
}
lan_now() {     # DEVICE: LAN_IS, the card with how often it, and what lies directly under it (a bridge's, a bond's cards), lost its link since
    # it exists (a cable moved within seconds is no new activation to NetworkManager). Another word: another LAN
    local f x n=0 i
    line i "/sys/class/net/$1/ifindex"
    for f in "/sys/class/net/$1/carrier_down_count" "/sys/class/net/$1"/lower_*/carrier_down_count; do line x "$f"; n=$((n + ${x:-0})); done
    LAN_IS="$1|$i|$n"
}
near_ask() {    # at home, or not any more: its report tells the control node now, not with the next minute's. Again after 12 s, twice at
    # most, while no report said so (near_said): one that ran already had been written before
    local x=- y; [ -z "$HOME_V" ] || x=${NN[$HOME_V]}
    line y "$wst/near.said"; [ -n "$y" ] || y=-
    if [ "$x" = "$y" ]; then NEAR_TOLD=$x; return 0; fi
    if [ "$x" != "$NEAR_TOLD" ]; then NEAR_TOLD=$x NEAR_MORE=2
    elif [ "$NEAR_MORE" -gt 0 ] && [ $((SECONDS - NEAR_ASKED)) -ge 12 ]; then NEAR_MORE=$((NEAR_MORE - 1))
    else return 0; fi
    NEAR_ASKED=$SECONDS
    systemctl start --no-block kiwi-client-agent.service 2>/dev/null
}
near_said() {   # the control node took the report in $body: which node it named, or none; and its tickets are in the answer ($resp): "home MASTER
    # PC UNTIL NODES SIGNATURE" a line. In RAM: each counts for an hour
    local x
    [ -d "$wst" ] || mkdir -m 0700 "$wst" 2>/dev/null
    x=$(sed -n 's/^home //p' "$body" | head -n 1); echo "${x:--}" > "$wst/near.said"
    (umask 077; grep -xE 'home [0-9.]+ [0-9.]+ [0-9]+ [0-9.,]+ [0-9a-f]+' "$resp" > "$wst/tickets.new"); mv -f "$wst/tickets.new" "$wst/tickets"
}
ticket() {      # LETTER ADDRESS: TK, what that master is given so that it moves this computer's address to the node with this VPN address, and
    # TK_ENDS; nothing: no ticket that counts for two more minutes
    local k ask pc until nodes sign
    TK= TK_ENDS=0; clock
    while read -r k ask pc until nodes sign; do
        [ "$k" = home ] && [ "$ask" = "${MA[$1]:-}" ] && [ "$until" -gt $((NOW + 120)) ] && [ "$until" -gt "$TK_ENDS" ] || continue
        case ",$nodes," in *",$2,"*) TK="$2 $pc $until $nodes $sign" TK_ENDS=$until ;; esac
    done 2>/dev/null < "$wst/tickets"
}
hand() {        # LETTER ADDRESS: the ticket in TK to this master, at MA through its own connection, at MH through the node; its answer in hand.LETTER
    # shellcheck disable=SC2016
    timeout 2 bash -c 'exec 8<>"/dev/tcp/$1/51826" && printf "%%s\n" "$2" >&8 && IFS= read -r x <&8 && printf "%%s\n" "$x"' _ "$2" "$TK" > "$wst/hand.$1" 2>/dev/null
}
master_keep() { # LETTER: this master's peer as it is now, kept for the way back ($wst/home.LETTER: CONNECTION KEY ENDPOINT RANGES, its
    # pre-shared key in $wst/psk.LETTER). 1: no such peer
    local key psk ep ip _h _r _t _k nodes=" ${NP[*]} "
    while read -r key psk ep ip _h _r _t _k; do
        [ -n "$_k" ] && [ "$ip" != "(none)" ] || continue           # (its own line, and a peer without ranges)
        case $nodes in *" $key "*) continue ;; esac
        (umask 077; if [ "$psk" = "(none)" ]; then : > "$wst/psk.$1"; else printf '%%s\n' "$psk" > "$wst/psk.$1"; fi)
        echo "${MC[$1]} $key $ep $ip" > "$wst/home.$1"
        return 0
    done < <(wg show "${MC[$1]}" dump 2>/dev/null)
    return 1
}
master_same() { # LETTER: is its peer still the one that was kept: that key and pre-shared key, with no network it did not have then? 1: its
    # connection was made anew meanwhile (the master's new WireGuard key, a new profile, the PC joined again)
    local ifc key ep ip was k psk r x; line was "$wst/psk.$1"
    read -r ifc key ep ip 2>/dev/null < "$wst/home.$1" || return 1
    while read -r k psk _ r _; do
        [ "$k" = "$key" ] || continue
        [ "${psk/#(none)/}" = "$was" ] || return 1
        for x in ${r//,/ }; do case ",$ip,(none)," in *",$x,"*) ;; *) case $x in */32) ;; *) return 1 ;; esac ;; esac; done     # (/32: a ticket on its way)
        return 0
    done < <(wg show "$ifc" dump 2>/dev/null)
    return 1
}
master_peer() { # LETTER [RANGES [KEEPALIVE]]: this master's peer made anew: with its server's address, and these ranges or none. (Made anew: a new
    # peer has no session and no timer of before.) One that is not the kept one any more stays as it is, with the networks its new
    # connection gave it: the old key, put back beside it, took them all, and no packet reached that master (the lab, 31 Dec 2026)
    local ifc key ep _ip a=()
    read -r ifc key ep _ip 2>/dev/null < "$wst/home.$1" || return 1
    master_same "$1" || return 0
    [ ! -s "$wst/psk.$1" ] || a=(preshared-key "$wst/psk.$1")
    [ "$ep" = "(none)" ] || a+=(endpoint "$ep")
    [ -z "${3:-}" ] || a+=(persistent-keepalive "$3")
    wg set "$ifc" peer "$key" remove peer "$key" ${a[@]+"${a[@]}"} allowed-ips "${2:-}" 2>/dev/null
}
home_ranges() { # HOME_ALL: the ranges of every master, with the Internet in full tunnel; HOME_OTHER: those of the other master's connection
    local l r _i _k _e mode; line mode "$wst/mode"
    HOME_ALL= HOME_OTHER=
    for l in a b; do
        read -r _i _k _e r 2>/dev/null < "$wst/home.$l" || continue
        for r in ${r//,/ }; do
            case $r in 0.0.0.0/0) continue ;; *:*) continue ;; esac
            case ",$HOME_ALL," in *",$r,"*) continue ;; esac
            HOME_ALL="$HOME_ALL${HOME_ALL:+,}$r"; [ "$l" = "$HOME_L" ] || HOME_OTHER="$HOME_OTHER $r"
        done
    done
    [ "$mode" != full ] || HOME_ALL="$HOME_ALL,0.0.0.0/0"
}
home_ways() {   # ADDRESS DEVICE: the masters' servers through the LAN's real router, which the control node knows: a node that is the LAN's
    # gateway takes the way to them with it when it goes. With split tunnel the Internet goes there too, where DHCP names another gateway (the
    # node, which sends its LAN out through a master). Traffic alone: every name is asked inside WireGuard. They stay while this LAN does
    local r=${ND[$1]:--} l ep _x mode d gw at def=
    [ "$r" != - ] || return 0
    lan_of "$r"; [ "$DEV" = "$2" ] && [ "$r" != "${NL[$1]%%:*}" ] || return 0
    line mode "$wst/mode"
    for l in a b; do
        read -r _x _x ep _x 2>/dev/null < "$wst/home.$l" || continue
        case $ep in *.*.*.*:*) ip route replace "${ep%%:*}/32" via "$r" dev "$2" proto "$HOME_ROUTES" metric 1 2>/dev/null ;; esac
    done
    if [ "$mode" = network ]; then
        read -r gw d < <(ip -4 route show default dev "$2" 2>/dev/null | awk '!/ proto '"$HOME_ROUTES"' / && $2 == "via" {print $3; exit}')
        [ -z "$gw" ] || [ "$gw" = "$r" ] || def=1
    fi
    if [ -n "$def" ]; then
        if [ -n "$(ip route show default proto "$HOME_ROUTES" dev "$2" 2>/dev/null)" ]; then return 0; fi
        (echo > "/dev/udp/$r/9") 2>/dev/null; sleep 0.2                       # (is there one? The kernel asks for its MAC address)
        case $(ip neigh show "$r" dev "$2" 2>/dev/null) in
            *lladdr*) ip route replace default via "$r" dev "$2" proto "$HOME_ROUTES" metric 1 2>/dev/null && say "split tunnel: the Internet goes through this LAN's router $r, not through the node $gw" ;;
            *) say "this LAN's router $r does not answer: the Internet stays with the gateway DHCP named ($gw)"; NO[$1]=1; ways_shut ;;
        esac
    else ip route del default proto "$HOME_ROUTES" 2>/dev/null; fi
    return 0
}
ways_shut() {   # split tunnel never sends the Internet to a node that DHCP names as the gateway, also not in the second before home is proven
    # and home_ways put the LAN's router in its place (measured, 24 Dec 2026: 20 to 33 packets each time). So whatever has a node as
    # its next hop is dropped and sent again by its program; not what goes to the node itself, nor WireGuard's packets, known by the
    # mark they carry as WireGuard says it (nmcli's 51820 is 0x51820 there: written here as a number it shut the masters out, 24 Dec
    # 2026). No mark: no rule. It stays while this agent does not run. Lifted for a node that did not shake hands on this LAN (another LAN with these addresses), or that has
    # no router beside it
    local v x a= m=
    if near_want; then
        for x in a b; do
            [ -n "${MN[$x]:-}" ] || continue
            v=$(wg show "${MC[$x]}" fwmark 2>/dev/null)
            case $v in 0x*) case ", $m, " in *", $v, "*) ;; *) m="$m${m:+, }$v" ;; esac ;; *) m=; break ;; esac
        done
        for v in $HOME_LIST; do
            [ -n "${NL[$v]:-}" ] || continue
            [ "${ND[$v]}" = - ] || [ -n "${NO[$v]:-}" ] || a="$a${a:+, }${NL[$v]%%%%:*}"
        done
    fi
    [ -n "$m" ] || a=
    [ "$a" != "$SHUT" ] || return 0
    SHUT=$a
    if [ -z "$a" ]; then nft delete table ip kiwi_client_way 2>/dev/null; return 0; fi
    nft -f - 2>/dev/null <<N || SHUT=none
table ip kiwi_client_way
delete table ip kiwi_client_way
table ip kiwi_client_way {
    set nodes { type ipv4_addr; elements = { $a }; }
    chain out { type filter hook output priority -5; policy accept; meta mark { $m } accept; rt nexthop @nodes ip daddr != @nodes drop; }
    chain on { type filter hook forward priority -5; policy accept; rt nexthop @nodes ip daddr != @nodes drop; }
}
N
}
names_at() {    # ADDRESS: does a DNS server answer there for the network's domain? (a question by way of a file: one write, one packet)
    local dom q l got
    dom=$(awk '{print $4; exit}' "$st/masters" 2>/dev/null); [ -n "$dom" ] || return 1
    q='\114\152\001\000\000\001\000\000\000\000\000\000'
    for l in $(echo "$dom" | tr . ' '); do q=$q$(printf '\\%%03o' "${#l}")$l; done
    # shellcheck disable=SC2059
    printf "$q"'\000\000\006\000\001' > "$wst/names.q"
    { exec 6<>"/dev/udp/$1/53"; } 2>/dev/null || return 1
    cat "$wst/names.q" >&6 2>/dev/null
    got=$(timeout 1 head -c 4 <&6 2>/dev/null | od -An -tu1 | awk 'NF >= 4 {print $4 %% 16}')
    exec 6>&-
    [ "$got" = 0 ] || [ "$got" = 3 ]
}
names_go() {    # [ADDRESS [later]]: at home, where every name is asked: the site's DNS server there first, then the master's, both through the
    # node; `later`: the master's first. The kill switch lets questions out to the servers in its file alone, so the site's is in it
    # before it is asked whether it answers (names_first). Not at home (no HOME_V): each connection's own again. The kill switch
    # sets it from its file (ks_text); without it here. The other connection's link reaches no server at home
    local l s
    if [ -n "$HOME_V" ] && [ -n "${1:-}" ]; then note "$wst/home.dns" "$HOME_L $1${2:+ $2}"; else rm -f "${wst:?}/home.dns"; fi
    [ ! -x /usr/local/sbin/kiwi-killswitchd ] && command -v resolvectl >/dev/null 2>&1 || return 0
    for l in a b; do
        [ -n "${MN[$l]:-}" ] || continue
        s=$(dns_of "$l")
        if [ -n "$HOME_V" ]; then if [ "$l" != "$HOME_L" ]; then s=; elif [ -n "${2:-}" ]; then s="$s ${1:-}"; else s="${1:-} $s"; fi; fi
        # shellcheck disable=SC2086
        resolvectl dns "${MC[$l]}" ${s:-""} >/dev/null 2>&1
    done
}
names_first() { # at home: the site's DNS server goes to the front once it answers, and back behind the master's when it answers no more.
    # systemd-resolved goes on with the server it asked last while that one is in the new list too: the site's is given alone for a moment
    local l v how
    command -v resolvectl >/dev/null 2>&1 || return 0
    read -r l v how 2>/dev/null < "$wst/home.dns" || { names_go "$HOME_V" later; ks_again; return 0; }
    if [ -z "$how" ]; then
        case $'\n'$(resolvectl status "$NEAR_IF" 2>/dev/null | tr -d ' ')$'\n' in *$'\n'"CurrentDNSServer:$v"$'\n'*) return 0 ;; esac
    fi
    if ! names_at "$v"; then [ -n "$how" ] || { names_go "$v" later; ks_again; }; return 0; fi
    [ -z "$how" ] || { names_go "$v"; ks_again; say "its names are asked at ${NN[$v]:-$v} first"; }
    resolvectl dns "$NEAR_IF" "$v" >/dev/null 2>&1
    # shellcheck disable=SC2046
    resolvectl dns "$NEAR_IF" "$v" $(dns_of "$HOME_L") >/dev/null 2>&1
}
home_on() {     # ADDRESS DEVICE: the node there has shaken hands and answered: the masters get their tickets, and it becomes the other end. 1: not now
    local l x v=$1 ok= no= key=${NP[$1]}; local -A p=() ends=() t=()
    HOME_L=a; [ "${MC[a]:-}" = "$NEAR_IF" ] || HOME_L=b
    # full tunnel, and the other master's connection has the default route (this one's was silent): this one takes it, which makes
    # its peers anew: tried again with the next turn
    line x "$wst/mode"; [ "$x" != full ] || { line x "$st/exit"; [ "${x:-a}" = "$HOME_L" ] || { exit_set "$HOME_L"; NEAR_LAN[$v]=; return 1; }; }
    for l in a b; do
        [ -n "${MN[$l]:-}" ] || continue
        ticket "$l" "$v"
        if [ -z "$TK" ]; then           # (none yet, or too old: they come with a report)
            if [ $((SECONDS - ${HOME_ASKED:--99})) -ge 20 ]; then HOME_ASKED=$SECONDS; systemctl start --no-block kiwi-client-agent.service 2>/dev/null; fi
            return 1
        fi
        t[$l]=$TK ends[$l]=$TK_ENDS
    done
    for l in "${!t[@]}"; do master_keep "$l" || { rm -f "${wst:?}"/home.[ab] "${wst:?}"/psk.[ab]; return 1; }; done
    for l in "${!t[@]}"; do TK=${t[$l]}; rm -f "${wst:?}/hand.$l"; hand "$l" "${MA[$l]}" & p[$l]=$!; done
    for l in "${!p[@]}"; do
        wait "${p[$l]}"; line x "$wst/hand.$l"
        case $x in
            "ok "*) ok="$ok$l" ;;
            "") ! echoes "$l" || { no="$no$l"; note "$wst/home.no" "the master ${MN[$l]} takes no tickets"; } ;;     # (it is away: the node goes on without it)
            *) no="$no$l"; note "$wst/home.no" "the master ${MN[$l]} refuses the ticket: ${x:0:60}" ;;
        esac
    done
    line x "$wst/home.no"; [ -z "$no" ] || [ "$x" = "${HOME_NO:-}" ] || { HOME_NO=$x; say "$x: its VPN stays with the masters"; }
    if [ -z "$ok" ] || [ -n "$no" ]; then
        for l in a b; do case $ok in *$l*) read -r _ _ _ x < "$wst/home.$l"; master_peer "$l" "$x" 25 ;; esac; done      # (a handshake: its address comes back)
        rm -f "${wst:?}"/home.[ab] "${wst:?}"/psk.[ab]; return 1
    fi
    rm -f "${wst:?}/home.no"; HOME_NO=
    HOME_V=$v HOME_DEV=$2 HOME_N=0 HOME_LAN=${NEAR_LAN[$v]}               # (the LAN as it was when the node was tried: a cable moved since counts)
    home_ways "$v" "$2"; echo "$HOME_LAN ${ND[$v]:--}" > "$wst/lan"
    home_ranges
    wg set "$NEAR_IF" peer "$key" allowed-ips "$v/32,$HOME_ALL" 2>/dev/null || { home_off "WireGuard took no ranges for ${NN[$v]}"; return 1; }
    for l in "${!p[@]}"; do master_peer "$l"; done
    for x in $HOME_OTHER; do ip route replace "$x" dev "$NEAR_IF" proto "$HOME_ROUTES" metric 1 2>/dev/null; done
    echo "$HOME_L ${NN[$v]} $v $key $NEAR_IF" > "$wst/home"; HOME_MUTE=0
    HM=() HT=() HP=() HB=() HW=(); for l in "${!p[@]}"; do case $ok in *$l*) HM[$l]=0 ;; *) HM[$l]=2 ;; esac; HW[$l]=${ends[$l]}; HT[$l]=$((SECONDS + 600)); done
    prefer_set "$HOME_L"
    names_go "$v" later; near_names; ks_look
    say "at home: ${NN[$v]} is the other end of its VPN, on $2"
    home_state; near_ask
    return 0
}
home_off() {    # WHY: the masters are the other end again. Their peers are made anew with the ranges they had, which takes these from the
    # node's peer, and shake hands at once: each master takes this computer's address back then
    local l x _i _k _e key ifc name
    [ -s "$wst/home" ] || [ -e "$wst/home.a" ] || [ -e "$wst/home.b" ] || return 0
    for l in a b; do
        read -r _i _k _e x 2>/dev/null < "$wst/home.$l" || continue
        master_peer "$l" "$x" 25
    done
    if read -r l name _ key ifc 2>/dev/null < "$wst/home"; then
        wg set "$ifc" peer "$key" remove 2>/dev/null
        ip route flush proto "$HOME_ROUTES" dev "$ifc" 2>/dev/null
        say "the masters are the other end of its VPN: $1 (it was $name)"
    fi
    rm -f "${wst:?}/home" "${wst:?}"/home.[ab] "${wst:?}"/psk.[ab]
    x=$HOME_V; HOME_V= HOME_LAN= HOME_DEV=
    names_go; near_off; near_names; ks_look
    [ -z "$x" ] || { NEAR_LEFT[$x]=$ifc; NEAR_LEFT_N=10; }              # (it answers this computer where it heard it last: it is told, near_tell)
    home_state; near_ask
}
home_state() { local m; line m "$wst/mode"; [ -z "$m" ] || connect_state "$m"; }
home_stays() {  # is the node still the other end? An echo to it, one to a master through it, what WireGuard says; HOME_WHY when not. A node
    # that answers and passes nothing on (its firewall, no way to a master of its own) is none: the PC would be shut in there
    local l m= x v=$HOME_V key=${NP[$HOME_V]:-} p q=
    HOME_WHY=; HOME_N=$((HOME_N + 1))
    [ "$HOME_N" -lt 300 ] || unset "HOLD_N[$v]"
    lan_now "$HOME_DEV"; if [ "$LAN_IS" != "$HOME_LAN" ]; then HOME_WHY="another LAN"; return 1; fi
    lan_of "${NL[$v]%%:*}"; if [ "$DEV" != "$HOME_DEV" ]; then HOME_WHY="not on that LAN any more"; return 1; fi
    near_dump
    case ,${DA[$key]:-}, in *,"$v"/32,*/*) ;; *) HOME_WHY="its connection was made anew"; return 1 ;; esac
    if [ $((HOME_N %% 2)) = 0 ] && [ -n "${MN[b]:-}" ]; then m=b; else m=a; fi
    ping -n -q -c 1 -W 1 -I "$NEAR_IF" "$v" >/dev/null 2>&1 & p=$!
    ping -n -q -c 1 -W 1 -I "$NEAR_IF" "${MH[$m]}" >/dev/null 2>&1 & q=$!
    if ! wait "$p"; then
        near_ping 56 3 0.5 "$v"
        case $SAID in *" $v "*) ;; *) wait "$q"; HOME_WHY="${NN[$v]} does not answer"; return 1 ;; esac
    fi
    if wait "$q"; then
        HM[$m]=0 HP[$m]= HOME_MUTE=0
        # a newer ticket the same way, through the node, every ten minutes: the last one ends an hour after it was made
        if [ "$SECONDS" -ge "${HT[$m]:-0}" ]; then
            HT[$m]=$((SECONDS + 60)); ticket "$m" "$v"
            if [ "$TK_ENDS" -gt "${HW[$m]:-0}" ]; then hand "$m" "${MH[$m]}"; line x "$wst/hand.$m"; case $x in "ok "*) HW[$m]=$TK_ENDS HT[$m]=$((SECONDS + 600)) ;; esac; fi
        fi
    else
        HM[$m]=$((${HM[$m]:-0} + 1)); HOME_MUTE=$((HOME_MUTE + 1))
        # (just come home: every master is asked at once, so that a node that passes nothing on is left with the first look)
        if [ "$HOME_N" = 1 ]; then near_ping 56 3 0.5 "${MH[a]}" ${MN[b]:+"${MH[b]}"}; if [ "$SAID" = " " ]; then HOME_MUTE=2; else HOME_MUTE=0; fi; fi
    fi
    # a master that does not answer through the node while the node does: it is away, or it started anew and knows no ticket. It is given
    # one through its own tunnel, which carries its own address alone meanwhile; the pause between two tries doubles, up to five minutes
    for l in a b; do
        [ -n "${MN[$l]:-}" ] && { [ "${HM[$l]:-0}" -ge 2 ] || [ "$HOME_MUTE" -ge 2 ]; } && [ "$SECONDS" -ge "${HP[$l]:-0}" ] || continue
        ticket "$l" "$v"; [ -n "$TK" ] || continue
        [ "$l" = "$HOME_L" ] || ip route replace "${MA[$l]}/32" dev "${MC[$l]}" proto "$HOME_ROUTES" metric 1 2>/dev/null
        master_peer "$l" "${MA[$l]}/32"; hand "$l" "${MA[$l]}"; line x "$wst/hand.$l"; master_peer "$l"
        wg set "$NEAR_IF" peer "$key" allowed-ips "${DA[$key]}" 2>/dev/null
        [ "$l" = "$HOME_L" ] || ip route del "${MA[$l]}/32" dev "${MC[$l]}" proto "$HOME_ROUTES" 2>/dev/null
        # (it takes the ticket, so it is there: does it answer through the node now? Its address moves within a second)
        case $x in "ok "*) near_ping 56 7 0.5 "${MH[$l]}"; case $SAID in *" ${MH[$l]} "*) ;; *)
            if [ "$HOME_MUTE" -ge 2 ]; then
                HOLD_N[$v]=$((${HOLD_N[$v]:-0} + 1)); x=$((60 << (HOLD_N[$v] < 5 ? HOLD_N[$v] - 1 : 4))); clock
                HOLD[$v]=$((NOW + x)); HOLD_LAN[$v]=$HOME_LAN; HOME_WHY="no master answers through ${NN[$v]}, tried again in $((x / 60)) min"
                return 1
            fi
            x= ;; esac ;; esac
        case $x in
            "ok "*) HM[$l]=0 HOME_MUTE=0 HW[$l]=$TK_ENDS HT[$l]=$((SECONDS + 600)); say "the master ${MN[$l]} has its ticket again" ;;
            *) x=${HB[$l]:-10}; HP[$l]=$((SECONDS + x)); x=$((x * 2)); [ "$x" -le 300 ] || x=300; HB[$l]=$x; break ;;
        esac
        HB[$l]=10; break                        # (one a turn: the node is to be asked again soon)
    done
    return 0
}
home_find() {   # is a gateway node of the network on a LAN this computer is on? Each is tried at once on a LAN that is new, then after a pause
    # (near_later)
    local v x new= there= m w
    NEAR_TRIES=
    for v in $HOME_LIST; do
        lan_of "${NL[$v]%%:*}"
        if [ -z "$DEV" ]; then          # (not on such a LAN: what was lifted for one before is shut again, also before a sleep)
            [ -z "${NG[$v]:-}" ] || near_out "$v"
            [ -z "${NO[$v]:-}" ] || { NO[$v]=; NEAR_LAN[$v]=; ways_shut; }
            continue
        fi
        NEAR_TRIES=1; lan_now "$DEV"
        if [ "$LAN_IS" != "${NEAR_LAN[$v]:-}" ]; then NEAR_LAN[$v]=$LAN_IS; NT[$v]=0; NW[$v]=0; [ -z "${NO[$v]:-}" ] || { NO[$v]=; ways_shut; }; fi
        [ "$LAN_IS" = "${HOLD_LAN[$v]:-}" ] || unset "HOLD[$v]" "HOLD_N[$v]" "HOLD_LAN[$v]"
        clock; [ "$NOW" -ge "${HOLD[$v]:-0}" ] || continue
        if [ -z "${NG[$v]:-}" ]; then
            [ "$NOW" -ge "${NT[$v]:-0}" ] || continue
            wg set "$NEAR_IF" peer "${NP[$v]}" preshared-key <(printf '%%s\n' "${NK[$v]}") endpoint "${NL[$v]}" persistent-keepalive 25 allowed-ips "" 2>/dev/null || { near_later "$v"; continue; }
            NG[$v]=try NT[$v]=$NOW new=1
        fi
        there="$there $v"
    done
    [ -n "$there" ] || return 1
    [ -z "$new" ] || { near_keep; sleep 0.3; }
    near_dump; clock
    for v in $there; do
        x=${NP[$v]}
        if [ "${DH[$x]:-0}" = 0 ]; then
            [ $((NOW - NT[$v])) -lt 6 ] || { near_out "$v"; near_later "$v"; NO[$v]=1; ways_shut; }
            continue
        fi
        wg set "$NEAR_IF" peer "$x" allowed-ips "$v/32" 2>/dev/null || continue
        line m "/sys/class/net/$NEAR_IF/mtu"; m=${m:-1280}
        near_ping $((m - 28)) 1 1 "$v"; lan_of "${NL[$v]%%:*}"; w=$DEV
        case $SAID in *" $v "*) home_ways "$v" "$w"; echo "${NEAR_LAN[$v]} ${ND[$v]:--}" > "$wst/lan"; if home_on "$v" "$w"; then for m in $there; do [ "$m" = "$v" ] || near_out "$m"; done; near_keep; return 0; fi ;; esac
        near_out "$v"; near_later "$v"
    done
    return 1
}
near_want() {   # Auto-connect on, the kill switch's mode full or network, the network's nodes known? The shell's own, no program
    [ -s "$st/near" ] && near_mode
}
near_mode() {   # the first two of it
    local v
    line v "$st/auto"; [ "$v" != off ] || return 1
    line v "$wst/mode"; case $v in full|network) return 0 ;; esac
    return 1
}
near_keep() {   # which peers it added, for a run of this agent that knows nothing of them (forget): "INTERFACE KEY ADDRESS"
    local v
    if [ -z "${!NG[*]}" ]; then rm -f "${wst:?}/near.on"; return 0; fi
    for v in "${!NG[@]}"; do [ "$v" = "$HOME_V" ] || echo "$NEAR_IF ${NP[$v]} $v"; done > "$wst/near.on"
    [ -s "$wst/near.on" ] || rm -f "${wst:?}/near.on"
}
near_out() {    # ADDRESS: its peer goes; the master carries it from the next packet on
    wg set "$NEAR_IF" peer "${NP[$1]}" remove 2>/dev/null
    [ "${NG[$1]:-}" != direct ] || { NEAR_LEFT[$1]=$NEAR_IF; NEAR_LEFT_N=10; }
    unset "NG[$1]" "NR[$1]" "NQ[$1]"
}
near_off() {    # none any more: not at home any more, Auto-connect off, the watch stops
    local ifc pub v
    [ -n "$NEAR_IF${!NP[*]}" ] || [ -s "$wst/near.on" ] || return 0             # (none known: nothing is started for that every 2 s)
    if [ -s "$wst/near.on" ]; then
        while read -r ifc pub v; do
            wg set "$ifc" peer "$pub" remove 2>/dev/null
            [ "${NG[$v]:-direct}" != direct ] || { NEAR_LEFT[$v]=$ifc; NEAR_LEFT_N=10; }     # (forget knows no NG: each is told)
        done < "$wst/near.on"
        rm -f "${wst:?}/near.on"
        NG=(); near_names
    fi
    NN=() NP=() NK=() NX=() NL=() ND=() NG=() NT=() NW=() NR=() NQ=() NEAR_LAN=(); NEAR_IF= NEAR_TRIES=; rm -f "${wst:?}/near.took"
}
near_tell() {   # a node answers where it heard this computer last: one ping through the master to each that was reached directly,
    # again with the next turns while it does not answer (no network yet), ten at most
    local v; local -A p=()
    [ -n "${!NEAR_LEFT[*]}" ] || return 0
    for v in "${!NEAR_LEFT[@]}"; do ping -n -q -c 1 -W 1 -I "${NEAR_LEFT[$v]}" "$v" >/dev/null 2>&1 & p[$v]=$!; done
    for v in "${!p[@]}"; do if wait "${p[$v]}"; then unset "NEAR_LEFT[$v]"; fi; done
    NEAR_LEFT_N=$((NEAR_LEFT_N - 1)); [ "$NEAR_LEFT_N" -gt 0 ] || NEAR_LEFT=()
}
near_names() {  # a second master gives a node's name an address of its own range (NX), which only that master knows: it means the
    # node's VPN address while the node is reached directly. The chains stay once they were made, with a rule that needs connection
    # tracking: without both the kernel translates an open connection no more either, and it breaks (lab, 24 Dec 2026)
    local v r=
    for v in "${!NG[@]}"; do { [ "${NG[$v]}" = direct ] || [ "$v" = "$HOME_V" ]; } && [ "${NX[$v]:--}" != - ] && r="$r ip daddr ${NX[$v]} dnat to $v;"; done
    [ -n "$r" ] || nft list table ip kiwi_client_near >/dev/null 2>&1 || return 0
    # (a connection that is open already is never translated: it stays with the second master, which translates it)
    r=" tcp flags & syn != syn accept;$r"
    nft -f - 2>/dev/null <<N
table ip kiwi_client_near
delete table ip kiwi_client_near
table ip kiwi_client_near {
    chain out { type nat hook output priority -110; policy accept;$r ct state new accept; }
    chain pre { type nat hook prerouting priority -110; policy accept;$r ct state new accept; }
}
N
}
near_ready() {  # the nodes the control node named, and the connection that leads to them
    local name pub psk vpn lan way x o v; local -A seen=()
    if [ ! -e "$wst/near.took" ] || [ "$st/near" -nt "$wst/near.took" ]; then
        : > "$wst/near.took"
        while read -r name pub psk vpn lan way; do
            o=-; case $vpn in *,*) o=${vpn#*,}; vpn=${vpn%%%%,*} ;; esac
            case $vpn$o$lan$way in *[!0-9.:-]*) continue ;; esac
            case $vpn/$lan in *.*.*.*/*.*.*.*:*) ;; *) continue ;; esac
            seen[$vpn]=1; x="${NP[$vpn]:-} ${NK[$vpn]:-} ${NL[$vpn]:-}"
            if [ "$x" != "$pub $psk $lan" ]; then
                if [ "$vpn" = "$HOME_V" ]; then home_off "$name has another key or address"
                elif [ -n "${NG[$vpn]:-}" ]; then near_out "$vpn"; fi
                NT[$vpn]=0; NW[$vpn]=0
            fi
            NN[$vpn]=$name NP[$vpn]=$pub NK[$vpn]=$psk NX[$vpn]=$o NL[$vpn]=$lan
            if [ -n "$way" ]; then ND[$vpn]=$way; else unset "ND[$vpn]"; fi
        done < "$st/near"
        for v in "${!NP[@]}"; do
            [ -z "${seen[$v]:-}" ] || continue
            if [ "$v" = "$HOME_V" ]; then home_off "it is named no more"; elif [ -n "${NG[$v]:-}" ]; then near_out "$v"; fi
            unset "NN[$v]" "NP[$v]" "NK[$v]" "NX[$v]" "NL[$v]" "ND[$v]" "NT[$v]" "NW[$v]" "NEAR_LAN[$v]"
        done
        HOME_LIST=$(printf '%%s\n' "${!ND[@]}" | LC_ALL=C sort | tr '\n' ' ')
        near_keep; ks_again                     # (the kill switch lets WireGuard's packets out to the ones in its file)
    fi
    [ -n "${!NP[*]}" ] || return 1
    if [ -n "${WHOLE_TURN:-}" ] || [ "$SHUT" = none ]; then ways_shut; fi          # (its connection may be up only now: the mark is known then)
    if ! command -v wg >/dev/null 2>&1; then
        [ -e "$st/near.none" ] || { : > "$st/near.none"; say "wireguard-tools is not installed: the masters stay the other end of its VPN at home too"; }
        return 1
    fi
    if [ -z "$NEAR_IF" ] || { [ -n "${WHOLE_TURN:-}" ] && [ -z "$HOME_V" ]; }; then
        for v in "${!NP[@]}"; do break; done
        x=$(ip -o route get "$v" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')
        case $x in "${MC[a]:-}"|"${MC[b]:-}") ;; *) x= ;; esac                  # (its connection is down)
        if [ "$x" != "$NEAR_IF" ]; then for v in "${!NG[@]}"; do near_out "$v"; done; NEAR_IF=$x; near_keep; fi
    fi
    [ -n "$NEAR_IF" ]
}
declare -A DH=() DR=() DT=() DA=()
near_dump() {   # what WireGuard says of its peers: the last handshake, bytes received and sent, the addresses, each by its key
    local pub ip hs rx tx
    DH=() DR=() DT=() DA=()
    while read -r pub _ _ ip hs rx tx _; do [ -n "$tx" ] && DH[$pub]=$hs DR[$pub]=$rx DT[$pub]=$tx DA[$pub]=$ip; done < <(wg show "$NEAR_IF" dump 2>/dev/null)
}
near_ping() {   # SIZE PACKETS SECONDS ADDRESS ...: SAID, the ones that answered in time
    local v s=$1 n=$2 w=$3; local -A p=(); shift 3; SAID=" "
    for v; do ping -n -q -c "$n" -i 0.2 -W "$w" -M "do" -s "$s" -I "$NEAR_IF" "$v" >/dev/null 2>&1 & p[$v]=$!; done
    for v in "${!p[@]}"; do if wait "${p[$v]}"; then SAID="$SAID$v "; fi; done
}
near_later() {  # ADDRESS: tried again after 10 s, for two minutes (the node hears of this computer with its next report), then after a
    # pause that doubles, up to 15 minutes
    local n=$((${NW[$1]:-0} + 1)) p=10
    NW[$1]=$n; [ "$n" -le 12 ] || { n=$((n - 12)); [ "$n" -le 7 ] || n=7; p=$((10 << n)); [ "$p" -le 900 ] || p=900; }
    clock; NT[$1]=$((NOW + p))
}
near_turn() {   # [quick]: after a look. At home the node is asked for an echo, and the other nodes there are looked at; else a node is looked for
    # on the LANs it is on. A quick one starts no program while no LAN here has one that is due
    local v x due='' odd='' ok='' new='' was m
    LOST=
    if ! near_want; then line x "$st/auto"; if [ "$x" = off ]; then x="Auto-connect is off"; else x="its VPN is not in use"; fi; home_off "$x"; near_off; near_ways_off; ways_shut; near_ask; near_tell; return 0; fi
    WHOLE_TURN=; [ "${1:-}" = quick ] || WHOLE_TURN=1
    if ! near_ready; then home_off "no connection leads to the nodes"; near_tell; return 0; fi
    if [ -n "$HOME_V" ] && ! home_stays; then home_off "$HOME_WHY"; near_ready || return 0; fi
    near_ways_off
    if [ -z "$HOME_V" ] && ! home_find; then near_ask; near_tell; return 0; fi
    near_ask
    if [ -n "$WHOLE_TURN" ]; then           # (NetworkManager gives the links their DNS servers again with every change)
        home_ways "$HOME_V" "$HOME_DEV"
        x= m=; read -r _ x m 2>/dev/null < "$wst/home.dns"; names_go "$x" ${m:+later}
    fi
    line x "$wst/home.dns"
    case $x in *" later") [ "$HOME_N" -le 5 ] || x= ;; *) x= ;; esac
    if [ -n "$WHOLE_TURN$x" ]; then names_first; fi
    # ---- the other nodes at home, each a peer for its one address; without one the node that is the other end carries it. While something is
    # sent to it and nothing comes back it is asked, and goes when it does not answer
    clock; was="${!NG[*]} ${NG[*]}"
    for v in "${!NP[@]}"; do
        [ -z "${ND[$v]:-}" ] || continue
        case ${NG[$v]:-} in try) due=1 ;; "") [ "$NOW" -lt "${NT[$v]:-0}" ] || due=1 ;; esac
    done
    line x "/sys/class/net/$NEAR_IF/statistics/tx_packets"; x=${x:-0}
    [ $((x - NEAR_TX)) -lt 4 ] && [ "$x" -ge "$NEAR_TX" ] || due=1
    NEAR_TX=$x
    if [ -z "$due$WHOLE_TURN" ]; then near_tell; return 0; fi
    near_dump
    for v in "${!NP[@]}"; do
        [ -z "${ND[$v]:-}" ] || continue
        x=${NP[$v]}
        if [ "${NG[$v]:-}" = direct ]; then
            if [ "${DA[$x]:-}" != "$v/32" ]; then unset "NG[$v]"; NT[$v]=0 NW[$v]=0       # (the connection was made anew)
                        # (nothing came since the last look; or that one is a while ago, and what came may be from before)
            elif [ $((${DT[$x]} - ${NQ[$v]:-0})) -gt 40 ] && { [ "${DR[$x]}" = "${NR[$v]:-}" ] || [ $((SECONDS - NEAR_AT)) -gt 3 ]; }; then odd="$odd $v"; fi
            NR[$v]=${DR[$x]:-} NQ[$v]=${DT[$x]:-0}
        fi
        if [ -z "${NG[$v]:-}" ] && [ "$NOW" -ge "${NT[$v]:-0}" ]; then
            lan_of "${NL[$v]%%%%:*}"; [ "$DEV" = "$HOME_DEV" ] || { near_later "$v"; continue; }
            wg set "$NEAR_IF" peer "$x" preshared-key <(printf '%%s\n' "${NK[$v]}") endpoint "${NL[$v]}" persistent-keepalive 25 allowed-ips "" 2>/dev/null || { near_later "$v"; continue; }
            NG[$v]=try NT[$v]=$NOW new=1
        fi
    done
    NEAR_AT=$SECONDS
    [ -z "$new" ] || { near_keep; sleep 0.3; near_dump; }           # (a handshake in a LAN takes a few milliseconds)
    clock
    for v in "${!NG[@]}"; do
        [ "${NG[$v]}" = try ] && [ -z "${ND[$v]:-}" ] || continue
        x=${NP[$v]}
        if [ "${DH[$x]:-0}" != 0 ] && [ $((NOW - DH[$x])) -lt 150 ] && wg set "$NEAR_IF" peer "$x" allowed-ips "$v/32" 2>/dev/null; then ok="$ok $v"
        elif [ $((NOW - NT[$v])) -ge 6 ]; then near_out "$v"; near_later "$v"; fi
    done
    if [ -n "$ok" ]; then
        line m "/sys/class/net/$NEAR_IF/mtu"; m=${m:-1280}
        # shellcheck disable=SC2086
        near_ping $((m - 28)) 1 1 $ok
        x=
        for v in $ok; do
            NG[$v]=direct
            case $SAID in *" $v "*) NW[$v]=0 NR[$v]=0 NQ[$v]=0; unset "NEAR_LEFT[$v]"; x="$x ${NN[$v]}" ;;
                *) near_out "$v"; near_later "$v" ;; esac
        done
        [ -z "$x" ] || say "reaches directly over this LAN:$x"
    fi
    if [ -n "$odd" ]; then
        # shellcheck disable=SC2086
        near_ping 56 3 0.5 $odd
        for v in $odd; do
            case $SAID in *" $v "*) continue ;; esac
            near_out "$v"; near_later "$v"; say "${NN[$v]} does not answer over this LAN: through ${NN[$HOME_V]:-its master}"
        done
    fi
    [ "$was" = "${!NG[*]} ${NG[*]}" ] || { near_keep; near_names; }
    near_tell
}
near_ways_off() {       # the ways through a LAN's router (home_ways) go when that LAN is another one, or its card is gone
    # (or its router is on none of this card's networks any more: another address on the same card, without a lost link)
    local x r=-; read -r x r 2>/dev/null < "$wst/lan" || return 0
    lan_now "${x%%%%|*}"; DEV=${x%%%%|*}; [ "$r" = - ] || lan_of "$r"
    # (not because no node is named now: without the way by its router the Internet of split tunnel went to the node that DHCP names,
    # 1523 packets while the control node had left a silent one out; drill, 24 Dec 2026)
    if [ "$LAN_IS" != "$x" ] || [ "$DEV" != "${x%%%%|*}" ] || ! near_mode; then rm -f "${wst:?}/lan"; ip route flush proto "$HOME_ROUTES" 2>/dev/null; fi
    return 0
}
connect_state() {       # MODE: what the agent does with its VPN now, for Kiwi Agent and anyone who looks; no secret in it
    local x c l pf n
    DOWN=; for l in a b; do [ -z "$(master_name "$l")" ] || active "$(conn_of "$l")" || DOWN=1; done      # (one of them is not up: still looked after)
    x=$(cat "$st/exit" 2>/dev/null); x=${x:-a}
    pf=$(cat "$st/prefer" 2>/dev/null); pf=${pf:-a}
    mkdir -m 0755 /run/kiwi-client 2>/dev/null
    {   echo "auto $(cat "$st/auto" 2>/dev/null || echo on)"; echo "mode ${1:-unknown}"
        n=; line n "$wst/home"; read -r _ n _ <<< "$n"          # (at home: the node that is the other end)
        case $x${n:+-home} in
            a-home|b-home) echo "exit node $n" ;;
            a|b) echo "exit master $(master_name "$x")" ;;
            *) echo "exit none" ;;
        esac
        echo "prefer $(master_name "$pf")"
        [ -z "$n" ] || echo "home $n"
        for l in a b; do
            [ -n "$(master_name "$l")" ] || continue
            c=$(conn_of "$l"); echo "master $l $c $(active "$c" && echo up || echo down) $(master_name "$l")"
        done
        for l in exit prefer; do
            if [ -s "$wst/$l.quiet" ]; then echo "silent_since $(cat "$wst/$l.quiet")"; break; fi
        done
    } > /run/kiwi-client/connect.new 2>/dev/null || return 0
    if [ "$(cat /run/kiwi-client/connect.new)" = "$(cat /run/kiwi-client/connect 2>/dev/null)" ]; then rm -f /run/kiwi-client/connect.new
    else chmod 0644 /run/kiwi-client/connect.new && mv -f /run/kiwi-client/connect.new /run/kiwi-client/connect; fi
}
look() {        # [quick]: one look: the mode, the masters' connections with it, the master that
    # carries the Internet, the master that answers every name; what it found in /run/kiwi-client/connect. Quick (two
    # masters): only whether the master in use still answers (its byte counters), with what the last whole look found;
    # nothing else is asked then, so that a laptop's watch costs next to nothing between two changes. One at a time with the
    # profile's apply, which changes the same connections (the lock, review of 18 Dec 2026)
    LOOKED=
    [ -s "$st/masters" ] && { [ -s "$st/vpn.name" ] || [ -s "$st/vpn.sum" ]; } && command -v nmcli >/dev/null 2>&1 || return 0
    [ -d "$wst" ] || mkdir -m 0700 "$wst" 2>/dev/null
    exec 7>"$wst/lock"; flock -n 7 || return 0
    # (its connection was made and the name is empty: a power cut in an agent before 70)
    [ -s "$st/vpn.name" ] || one_step "$st/vpn.name" "$(sed -n 's/^connection //p' "$st/vpn.profile" 2>/dev/null | head -n 1)"
    [ -s "$st/vpn.name" ] || { exec 7>&-; return 0; }
    looked "${1:-}"
    exec 7>&-                               # (closed is given back: nothing it started goes on)
}
looked() {      # [quick]: the look itself, by whoever holds the lock
    # LOOKED: a whole look came to its end (the kill switch said its mode, and everything was asked)
    local mode last want was home=
    masters_read
    # (WHOLE: of this look only. The watch is one process, and a quick look after its first whole one asked a master that
    # answers no echo whether it stops, 2 s each time: found with two real masters, 22 Dec 2026)
    unset ACTIVE FILES WHOLE
    if [ "${1:-}" = quick ] && [ -e "$wst/mode" ]; then
        line was "$st/auto"; [ "$was" != off ] || return 0              # (Auto-connect off: its VPN is not moved)
        [ ! -s "$wst/home" ] || return 0                                # (at home the node carries it: near_turn)
        line mode "$wst/mode"
        case $mode in
            full)
                pick exit; want=$PICK; line was "$st/exit"
                if [ "$want" != "${was:-a}" ]; then exit_set "$want"; prefer_set "$want"; connect_state full; fi ;;
            network)
                pick prefer; want=$PICK; line was "$st/prefer"
                if [ "$want" != "${was:-a}" ]; then prefer_set "$want"; connect_state "$mode"; fi ;;
        esac
        return 0
    fi
    WHOLE=1
    ks_now
    ks_again                                    # (its file as this agent wrote it: mended here too, not only with the report)
    mode=$(mode_of); last=$(cat "$st/ksmode" 2>/dev/null)
    case $mode in
        own|off)
            # set so just now: the masters' connections down, once. In own not the one its person protects (the status's
            # `vpn`). In off every one: there `vpn` names the first master's connection, which stayed up and carried the
            # Internet beside a kill switch that was off (the full test of 22 Dec 2026, F2)
            case $last in own|off) ;; *) masters_set no "$([ "$mode" != own ] || printf '%%s\n' "$STAT" | ks_key vpn)" ;; esac
            note "$st/ksmode" "$mode"; note "$st/exit" none
            connect_state "$mode"; echo "$mode" > "$wst/mode"; LOOKED=1
            return 0 ;;
        full|network)
            note "$st/ksmode" "$mode"
            conns_again
            masters_read                                    # (conns_again may have made them anew)
            ks_moved; masters_read
            masters_set yes
            if [ "$(cat "$st/auto" 2>/dev/null)" = off ]; then
                # Auto-connect off: its VPN is not moved. Its first master carries the Internet (or none, with the
                # network only) and answers every name, on every LAN
                want=a; [ "$mode" = full ] || want=none
                prefer_set a; exit_set "$want"; connect_state "$mode"; echo "$mode" > "$wst/mode"; LOOKED=1
                return 0
            fi
            line home "$wst/home"; home=${home%%%% *}
            if [ -n "$home" ]; then             # at home: the connection the node's key belongs to
                want=$home; [ "$mode" = full ] || want=none
                prefer_set "$home"
            elif [ "$mode" = network ]; then want=none; pick prefer; prefer_set "$PICK"
            else pick exit; want=$PICK; prefer_set "$want"; fi ;;
        *) return 0 ;;                          # a kill switch that is here says nothing now: everything stays as it is
    esac
    exit_set "$want"
    connect_state "$mode"
    # what the quick looks go by: the exit (full tunnel through a master), else the master that answers every name
    echo "$mode" > "$wst/mode"
    LOOKED=1
}
still() {       # two masters: the turn between two whole looks while nothing is wrong. An echo to the master in use, and nothing else
    # started, written or locked. False (ASK: a quick look then): it did not answer (MISS: pick counts it), one is being counted already, or the first
    # master's turn to be asked again has come (pick). Neither has answered for a minute (no Internet here): the echoes as pick
    # asks them, the other master with every third, and a look when one of them answers
    local k cur v other=b
    ASK=
    [ -z "$HOME_V" ] || return 0                                        # (at home near_turn asks)
    masters_read; [ -n "${MN[b]:-}" ] || return 0
    line v "$st/auto"; [ "$v" != off ] || return 0
    line v "$wst/mode"; case $v in full) k=exit ;; network) k=prefer ;; *) return 0 ;; esac
    ASK=1
    line cur "$st/$k"
    if [ -e "$wst/$k.missed" ]; then
        line v "$wst/$k.quiet"; clock
        case $v in ""|*[!0-9]*) return 1 ;; esac
        [ $((NOW - v)) -ge 60 ] || return 1
        if [ "$cur" = b ]; then other=a; else cur=a; fi
        ! echoes "$cur" || return 1
        TURN=$((${TURN:-0} + 1))
        if [ $((TURN %% 3)) = 0 ] && echoes "$other"; then echo 2 > "$wst/$k.missed"; return 1; fi     # (this look is its third)
        ASK=; return 0
    fi
    if [ "$cur" = b ]; then
        line v "$wst/$k.back"; clock
        case $v in ""|*[!0-9]*) return 1 ;; esac
        [ $((NOW - v)) -lt 30 ] || return 1
    else cur=a; fi
    MISS=; if echoes "$cur"; then ASK=; return 0; fi
    MISS=$cur; return 1
}
state_now() {   # NOW_IS: what a whole look goes by, as the kernel and the files say it now; one program (stat). The files a look reads
    # and mends (another content, owner or mode: another ctime), NetworkManager's files of its connections and its run (its
    # process), the default routes with their router's MAC address, how often those cards lost their link, the masters'
    # interfaces. Nothing when a part cannot be read: a whole look then
    local dev to gw mask m ip hw mac x f ways=
    NOW_IS=
    { read -r x < /proc/net/route; } 2>/dev/null || return 0
    while read -r dev to gw _ _ _ m mask _; do
        [ "$to$mask" = 0000000000000000 ] && [ "$gw" != 00000000 ] || continue
        printf -v ip '%%d.%%d.%%d.%%d' "0x${gw:6:2}" "0x${gw:4:2}" "0x${gw:2:2}" "0x${gw:0:2}"
        mac=; while read -r x _ hw to _ f; do [ "$x $f" != "$ip $dev" ] || mac="$hw $to"; done 2>/dev/null < /proc/net/arp
        ways="$ways|$dev $ip $m $mac"
        for f in "/sys/class/net/$dev/carrier_down_count" "/sys/class/net/$dev"/lower_*/carrier_down_count; do line x "$f"; ways="$ways $x"; done
    done 2>/dev/null < /proc/net/route
    for x in a b; do [ -z "${MN[$x]:-}" ] || { line f "/sys/class/net/${MC[$x]}/ifindex"; ways="$ways|$f"; }; done
    line x /sys/fs/cgroup/system.slice/NetworkManager.service/cgroup.procs
    [ ! -x /usr/local/sbin/kiwi-killswitchd ] || x="$x ks"
    NOW_IS="$ways|$x|$(stat -c '%%n %%i %%a %%u %%s %%z' /etc/kiwi-killswitch/network.json "$st"/{masters,ks.json,auto,exit,prefer,near} \
        "$st"/{vpn.name,vpn.mode,vpn.profile,vpn.made,vpn-b.made,killswitch.sum,ks.aside,v6.none} "$wst"/{home,home.dns} ${CONN_FILES[@]+"${CONN_FILES[@]}"} 2>/dev/null)"
}
same() {        # is everything as the last whole look left it (SAME: what state_now said before it)? The master in use is asked its echo.
    # False: a whole look
    ASK=
    [ -n "${SAME:-}" ] && [ -n "${KS_LISTENS:-}" ] && [ -z "${KS_NEW:-}" ] && [ $((SECONDS - ${KS_AT:-$WHOLE_AT})) -lt "${KIWI_KS_POLL:-300}" ] || return 1
    masters_read; state_now
    [ "$NOW_IS" = "$SAME" ] || return 1
    still
}
whole() {       # a whole look, and whether the next ones may be spared (same). Not while something is not as it should be: the kill
    # switch said nothing, a master's connection is down, what was set does not hold (again_ok), the master in use is silent since
    # less than a minute (a whole look asks it whether it stops)
    local was k v l f
    masters_read; state_now; was=$NOW_IS; WHOLE_AT=$SECONDS SAME= AGAIN_DUE=
    look
    [ -n "$LOOKED" ] || return 0
    # (its files after the look: the first time they are not in `was`, and the next look is a whole one once more)
    CONN_FILES=(); [ -n "${FILES+x}" ] || conn_files
    while IFS= read -r l; do
        f=${l#*:*:}; l=${l%%%%:*}
        if [ -n "$f" ] && { [ "$l" = "${MC[a]}" ] || [ "$l" = "${MC[b]}" ]; }; then CONN_FILES+=("${f//\\/}"); fi
    done <<< "${FILES:-}"
    line v "$wst/mode"
    case $v in
        full|network)
            [ -z "$DOWN$AGAIN_DUE" ] && [ "${#CONN_FILES[@]}" -gt 0 ] || return 0
            k=prefer; [ "$v" != full ] || k=exit
            line v "$wst/$k.quiet"; clock
            case $v in *[!0-9]*) return 0 ;; ?*) [ $((NOW - v)) -ge 60 ] || return 0 ;; esac ;;
    esac
    SAME=$was
}
events() {      # what the watch waits for, a word a line. nm: NetworkManager says something changed (a Wi-Fi, a cable, a resume), or
    # the system bus says that one of its connections was changed, added or removed.
    # ks: the kill switch does: its signal Changed on the system bus, sent after each change of its status (its mode, its
    # exit, a gateway it trusts no more), and its bus name with a new owner or none (it started, it stopped). ks-gone: the
    # bus is not followed any more; ks-none: it cannot be (no busctl). It ends with NetworkManager's monitor, and is
    # started again
    trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM
    if command -v busctl >/dev/null 2>&1; then
        busctl --system monitor \
            --match "type='signal',path='/eu/kiwinetwork/KillSwitch',interface='eu.kiwinetwork.KillSwitch',member='Changed'" \
            --match "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='eu.kiwinetwork.KillSwitch'" \
            --match "type='signal',path_namespace='/org/freedesktop/NetworkManager/Settings'" \
            2>/dev/null | { while read -r l; do case $l in *Path=/org/freedesktop/NetworkManager*) echo nm ;; *Member=*) echo ks ;; esac; done; echo ks-gone; } &
    else echo ks-none; fi
    nmcli monitor 2>/dev/null | while read -r _; do echo nm; done &
    wait $!
    kill $(jobs -p) 2>/dev/null
}
ms_now() { MS=${EPOCHREALTIME/[.,]/}; MS=$((MS / 1000)); }                # MS: the time in milliseconds
watch() {       # the watch (kiwi-client-watch.service): a whole look at once when NetworkManager or the kill switch says something
    # changed (events), and every 15 s one unless everything is as the last one left it (same: the kernel's and the files' own
    # word, next to no CPU time). At home, and while a node is looked for, a turn every 2 s (near_turn). A whole look every 5 minutes anyway, and every 15 s while the events are not followed: they are started
    # again 30 s after their last start. With two masters the echo to the master in use in between, 2 s after the last turn
    # began (still). The kill switch's status is read when it signals, not with every look (ks_now). What was checked
    # before it ran counts not
    local w rc n how= what part born= last=0 t0 left every i
    MISS= SAME= ASK= BUS_GONE= LOST= CONN_FILES=() WHOLE_AT=0 DOWN= LOOKED= AGAIN_DUE=
    forget
    while :; do
        if [ ! -s "$st/masters" ]; then sleep 60; continue; fi
        # the bus alone is gone: both started again
        if [ -n "$BUS_GONE" ] && [ $((SECONDS - born)) -ge "${KIWI_WATCH_AGAIN:-30}" ]; then kill "$EV_PID" 2>/dev/null; wait "$EV_PID" 2>/dev/null; EV_PID=; fi
        if [ -z "${EV_PID:-}" ] || ! kill -0 "$EV_PID" 2>/dev/null; then
            KS_LISTENS= BUS_GONE= SAME=
            if [ -z "$born" ] || [ $((SECONDS - born)) -ge "${KIWI_WATCH_AGAIN:-30}" ]; then      # (started again 30 s after the last start at the earliest)
                coproc EV { events; } 2>/dev/null
                born=$SECONDS; KS_LISTENS=1; KS_NEW=1; how=
            fi
        fi
        ms_now; t0=$MS
        if [ "$how" = near ]; then near_turn quick
        elif [ "$how" = quick ]; then still || look quick; near_turn quick
        elif same; then last=$SECONDS; near_turn quick
        elif [ -n "$ASK" ]; then look quick; last=$SECONDS; near_turn quick     # (everything the same, only the echo missing: counted as in between)
        else whole; last=$SECONDS; near_turn; fi
        MISS=
        [ -z "$LOST" ] || { SAME= last=0; }
        every=${KIWI_WATCH_EVERY:-15}
        left=$(( (last + every - SECONDS) * 1000 )); how=
        if [ -n "${MN[b]:-}" ]; then
            ms_now; n=$(( 2000 - MS + t0 ))
            if [ "$n" -lt "$left" ]; then left=$n; how=quick; fi
        # one master: every 2 s at home and while a node that was just found is tried, every 5 s while one is looked for on this LAN
        elif [ -n "$HOME_V$NEAR_TRIES" ] || [ -n "${!NEAR_LEFT[*]}" ]; then
            n=5000; [ -z "$HOME_V${!NG[*]}" ] || { ms_now; n=$(( 2000 - MS + t0 )); }
            if [ "$left" -gt "$n" ]; then left=$n; how=near; fi
        fi
        [ "$left" -ge 100 ] || left=100
        printf -v n '%%d.%%03d' $((left / 1000)) $((left %% 1000))
        w=${EV[0]:-}
        if [ -z "$w" ]; then sleep "$n"; continue; fi
        part=
        for ((i=0; i<=50; i++)); do             # (the rest of what came at once)
            what=
            read -r -t "$n" -u "$w" what 2>/dev/null; rc=$?
            # A wait can end in the middle of a word. Its rest is there at once: both are one word
            if [ "$rc" -gt 128 ] && [ -n "$what" ]; then part=$part$what; n=0.5; continue; fi
            what=$part$what; part=
            if [ "$rc" != 0 ] && [ -z "$what" ]; then
                if [ "$i" = 0 ] && [ "$rc" -le 128 ]; then sleep 3; fi     # (the monitors are gone: started again)
                break
            fi
            # (a piece whose rest did not come may be all we see of ks-gone: the bus is followed anew)
            case $rc:$what in 0:nm) ;; 0:ks) KS_NEW=1 ;; 0:ks-none) KS_LISTENS= ;; *) KS_LISTENS= BUS_GONE=1 ;; esac
            how= SAME=
            [ "$rc" = 0 ] || break
            n=0.5
        done
    done
}
disksum() { printf 'kiwi-disk\n%%s' "$(cat "$1")" | sha256sum | cut -c1-16; }     # FILE: what its report says of it
disk_known() {  # $st/disk.sum: the sum of the LUKS password its disk takes, or "unknown" when the one here does not open it
    local dev; dev=$(luks); [ -n "$dev" ] && [ -s "$st/disk.key" ] || return 0
    if cryptsetup open --test-passphrase --key-file "$st/disk.key" "$dev" >/dev/null 2>&1; then disksum "$st/disk.key" > "$st/disk.sum"
    else echo unknown > "$st/disk.sum"; fi
}
newkey() {      # Add and prove the replacement. Its predecessor stays in the network's store until retirement, and in
    # $st/disk.old: a network restored from an older backup does not have it
    local dev=$1 new was
    new=$(mktemp /run/kiwi-disk.XXXXXX) || return 1
    printf '%%s' "$2" > "$new"
    if cryptsetup open --test-passphrase --key-file "$new" "$dev" >/dev/null 2>&1; then :     # it has it (cut off after adding it)
    elif ! cryptsetup open --test-passphrase --key-file "$st/disk.key" "$dev" >/dev/null 2>&1; then
        rm -f "$new"; disksay "its disk takes neither its LUKS password of before nor its new one: both left as they are"; return 1
    elif ! cryptsetup luksAddKey --batch-mode --key-file "$st/disk.key" "$dev" "$new" >/dev/null 2>"$err" \
            || ! cryptsetup open --test-passphrase --key-file "$new" "$dev" >/dev/null 2>&1; then
        rm -f "$new"; disksay "its disk did not take its new LUKS password: $(tail -n 1 "$err" | cut -c1-120)"; return 1
    fi
    ( umask 077; for was in $(cat "$st/disk.old" "$st/disk.key" 2>/dev/null); do [ "$was" = "$2" ] || echo "$was"; done | sort -u > "$st/disk.old.new" ) \
        && put "$st/disk.old" || { rm -f "$new"; return 1; }
    rm -f "$st/disk.sum"            # (cut off here: the next run works it out from the password it finds)
    ( umask 077; cat "$new" > "$st/disk.key.new" ) && put "$st/disk.key" || { rm -f "$new"; return 1; }
    disksum "$new" > "$st/disk.sum"; rm -f "$new" "$st/disk.said"
    say "its disk has its new LUKS password"
    AGAIN=1                         # (its next report says so at once)
}
retire_disk() ( # ID, agent command. Only the HTTP headers go to a file.
    set +ax
    export -n reply old
    ulimit -c 0
    asks disk || exit 1
    h=$(mktemp) || exit 1
    trap 'rm -f "$h"' EXIT
    reply=$(curl -q -fsS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -D "$h" "${hdr[@]}" "$URL/api/client/disk" 2>/dev/null) || exit 1
    sum=$(printf '%%s' "$reply" | sha256sum | cut -d' ' -f1)
    [ "$sum" = "$1" ] && answered disk "$h" "$sum" || exit 1
    [[ $reply =~ ^[0-9a-f]{64}\ (own|[0-9a-f]{16})(\ ([a-z2-9]{16}|''' + util.TYPED_PASSWORD + r'''))+$ ]] || exit 1
    reply=${reply#* }
    current=${reply%%%% *}
    old="${reply#* } $(cat "$st/disk.old" 2>/dev/null)"
    retire_slots "$2"
)
retire_own() (  # agent command. The network took the new password and knows no earlier one: what is left is noted here alone.
    set +ax
    export -n old
    current=$(disksum "$st/disk.key")
    old=$(cat "$st/disk.old")
    retire_slots "$1"
)
disk_network() {        # [PROFILE]: its disk bound to the rings with its LUKS password, which the network keeps
    local key dev pw="$st/disk.key" boot
    dev=$(luks)
    if [ -n "${1:-}" ]; then        # (kept inside the encrypted disk itself, for a bind after the next start)
        key=$(sed -n 's/^disk_password //p' "$1" | head -n 1)
        if [ -z "$key" ]; then rm -f "$pw" "$st/disk.sum" "$st/disk.old"; return 0; fi
        # a new one (New LUKS password, or a desktop of its name was removed before): its disk takes it first, with the
        # one it has; until it did, that one stays here, and the profile counts as not applied: tried with every report
        if [ -s "$pw" ] && [ "$(cat "$pw")" != "$key" ]; then
            if [ -n "$dev" ] && newkey "$dev" "$key"; then :
            # (no encrypted disk, or one the network's password never opened: nothing waits for it)
            elif [ -z "$dev" ] || [ "$(cat "$st/disk.sum" 2>/dev/null)" = unknown ]; then return 0
            else DISK_WAITS=1; return 0; fi
        elif [ ! -s "$pw" ]; then ( umask 077; printf '%%s' "$key" > "$pw.new" ) && put "$pw"; fi
    fi
    [ -s "$pw" ] || return 0
    [ -n "$dev" ] || return 0
    [ -s "$st/disk.sum" ] || disk_known            # which one its disk takes (its report says it)
    # a system that needs clevis layered first (Bluefin) binds after its next start; until then it is not asked again
    boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    if [ ! -e "$st/unlock.hold" ] && [ -s "$st/unlock.json" ] && [ ! -s "$st/unlock.slot" ] && [ "$(cat "$st/bind.boot" 2>/dev/null)" != "$boot" ]; then
        if "$0" bind --stdin < "$pw" >> "$st/bind.log" 2>&1 && [ -s "$st/unlock.slot" ]; then
            say "its disk opens by the network's rings from its next start"
        else
            if [ "$?" = 4 ]; then say "$(tail -n 1 "$st/bind.log")"
            else say "its disk is bound to the rings after its next start (clevis comes with it)"; fi
            echo "$boot" > "$st/bind.boot"
        fi
    fi
}
browsers() {    # CA-FILE PROFILE: the network's CA for Firefox, which has a list of its own beside the system's
    # A Flatpak's Firefox reads its policies from the folder of its `systemconfig` extension, /app/etc/firefox for it;
    # Debian's and Mozilla's own from /etc/firefox. A policies.json that is not ours is left as it is, and said once.
    # A managed computer's Firefox also sends nothing to Mozilla and takes no extensions but the admins' (the owner,
    # 18 Dec 2026, backlog 37): ExtensionSettings "*" blocked removes the ones its people added.
    local ca=$1 p=${2:-} way dir in want more=
    if [ -n "$p" ] && [ "$(sed -n 's/^kind //p' "$p")" = managed ]; then
        more=", \"DisableTelemetry\": true, \"DisableFirefoxStudies\": true, \"ExtensionSettings\": {\"*\": {\"installation_mode\": \"blocked\", \"blocked_install_message\": \"On this managed computer the network's admins choose the extensions.\"}}"
    fi
    for way in flatpak system; do
        if [ "$way" = flatpak ]; then
            command -v flatpak >/dev/null 2>&1 || continue
            dir=/var/lib/flatpak/extension/org.mozilla.firefox.systemconfig/$(uname -m)/stable; in=/app/etc/firefox
        else
            command -v firefox >/dev/null 2>&1 || command -v firefox-esr >/dev/null 2>&1 || continue
            dir=/etc/firefox; in=/etc/firefox
        fi
        want="{\"policies\": {\"Certificates\": {\"Install\": [\"$in/policies/kiwi-$NETWORK.pem\"]}$more}}"
        # ours: the one that installs the network's CA file (a managed computer's says more after it)
        if [ -s "$dir/policies/policies.json" ] && ! grep -q '"[^"]*/policies/kiwi-[a-z0-9-]*\.pem"\]}' "$dir/policies/policies.json"; then
            [ -e "$st/browsers.other" ] || { : > "$st/browsers.other"; say "Firefox has policies of its own here ($dir/policies/policies.json): the network's CA is not added to them"; }
            continue
        fi
        cmp -s "$ca" "$dir/policies/kiwi-$NETWORK.pem" && [ "$(cat "$dir/policies/policies.json" 2>/dev/null)" = "$want" ] && continue
        mkdir -p "$dir/policies" && install -m 0644 "$ca" "$dir/policies/kiwi-$NETWORK.pem" \
            && printf '%%s\n' "$want" > "$dir/policies/policies.json" && chmod 0644 "$dir/policies/policies.json" \
            && say "Firefox trusts the network's CA from its next start ($dir)"
    done
}
apply() {       # PROFILE: the network's CA into the system's trust, the VPN as a NetworkManager connection
    local p=$1 ca f upd policy more vpn
    ca=$(sed -n 's/^ca //p' "$p" | base64 -d 2>/dev/null)
    if [ -n "$ca" ]; then
        if [ -d /etc/pki/ca-trust/source/anchors ]; then f=/etc/pki/ca-trust/source/anchors/kiwi-$NETWORK.pem; upd=update-ca-trust
        elif [ -d /usr/local/share/ca-certificates ]; then f=/usr/local/share/ca-certificates/kiwi-$NETWORK.crt; upd=update-ca-certificates
        fi
        # (a system that keeps its CAs elsewhere, as NixOS does: said here and in its report, not passed over)
        if [ -n "${f:-}" ]; then rm -f "$st/ca.none"
        elif [ ! -e "$st/ca.none" ]; then : > "$st/ca.none"; say "the network's CA is not trusted: this system has no folder for CAs that its agent knows"; fi
        if [ -n "${f:-}" ] && [ "$(cat "$f" 2>/dev/null)" != "$ca" ]; then
            printf '%%s\n' "$ca" > "$f" && chmod 0644 "$f" && $upd >/dev/null 2>&1 && say "the network's CA is trusted by the system now ($f)"
        fi
        [ -n "${f:-}" ] && [ -s "$f" ] && browsers "$f" "$p"
    fi
    # the CA it checks the control node with: the profile's, which came over a connection that CA's predecessor
    # checked (a rotated CA: both while the rotation is under way, then the new one; agent 19)
    if [ -n "$ca" ] && [ "$(cat "$d/ca.pem" 2>/dev/null)" != "$ca" ]; then
        printf '%%s\n' "$ca" > "$d/ca.pem.new" && mv -f "$d/ca.pem.new" "$d/ca.pem" && say "it checks the control node with the network's CA of now"
    fi
    # a master's new WireGuard key, announced: "a|b ADDRESS OLD NEW" a line (wg_next)
    sed -n 's/^vpn_next //p' "$p" > "$st/vpn-next.new" && mv -f "$st/vpn-next.new" "$st/vpn-next"
    NETKEY=$(sed -n 's/^disk_password //p' "$p" | head -n 1 | cut -c1-1)
    # (the one for away from home: off first, on last, so that the way in for home stays. Neither line: not known now, it stays as it is)
    more=$(sed -n 's/^unlock_away //p' "$p" | base64 -d 2>/dev/null)
    ! grep -qx 'unbind_away yes' "$p" || away
    if policy=$(sed -n 's/^unlock //p' "$p" | base64 -d 2>/dev/null) && [ -n "$policy" ]; then
        unlocked "$policy"
    else
        [ ! -s "$st/unlock.json" ] || : > "$st/unlock.hold"     # (the policy before is not tried again while this one is not known)
        grep -qx 'unbind yes' "$p" && unlocked "" unbind
    fi
    disk_network "$p"
    if [ -n "$more" ]; then
        if grep -qx 'away_automatic yes' "$p"; then : > "$st/away.auto"; else rm -f "$st/away.auto"; fi
        away "$more"
    fi
    if [ "$(sed -n 's/^kind //p' "$p")" = managed ]; then echo managed > "$st/kind"; managed "$p"; software "$p"; desktop "$p"; roles "$p"; tailscale no
    else rm -f "$st/kind"; roles; tailscale yes; ks_shell no; fi
    # its VPN, one at a time with Auto-connect's watch: both change the masters' connections (review of 18 Dec 2026)
    mkdir -m 0700 "$wst" 2>/dev/null
    ( flock -w 30 7 || say "its VPN waited 30 s for Auto-connect's watch, and is set up all the same"; vpn_part "$p" ) 7>"$wst/lock"
    vpn=$?
    # Last, whatever became of the VPN: a boot image takes minutes, and one that cannot be built holds nothing else up
    pc_profile "$p" || return 1
    return "$vpn"
}
peer_key() {    # CONNECTION: the WireGuard key of its master as NetworkManager has it now (wg_next may have turned it), or nothing
    local kf; kf=$(nmcli -t -f NAME,FILENAME connection show 2>/dev/null | awk -F: -v n="$1" '$1 == n {print $2; exit}')
    [ -n "$kf" ] && [ -f "$kf" ] && sed -n 's/^\[wireguard-peer\.\([A-Za-z0-9+/=]*\)\]$/\1/p' "$kf" | head -n 1
}
forgotten_key() { # CONNECTION LETTER VPN: does it name a master's key that neither its profile's config (VPN, base64) nor an announcement
    # names? wg_next turned it, and the network went back and forgot that key: the config is the one of before, so nothing else puts it right
    local k; k=$(peer_key "$1"); [ -n "$k" ] || return 1
    awk -v l="$2" -v k="$k" '$1 == l && ($3 == k || $4 == k) {f = 1} END {exit !f}' "$st/vpn-next" 2>/dev/null && return 1
    ! printf '%%s' "$3" | base64 -d 2>/dev/null | grep -E '^[[:space:]]*PublicKey[[:space:]]*=' | tr -d ' \t' | grep -qxF "PublicKey=$k"
}
vpn_part() {    # PROFILE [again [LETTERS]]: its VPN as NetworkManager connections, one for each master, and the kill switch's file with them.
    # `again`: from what it kept of its last profile, inside a look (conns_again); LETTERS: these masters' connections are made anew at
    # the address follow found, all else as it was
    local p=$1 again=${2:-} anew=${3:-} rec recb con vpn vpnb conb mode search tmp on own first sum ep eph epp epi made='' madeb='' upa='' upb=''
    con=$(sed -n 's/^connection //p' "$p"); vpn=$(sed -n 's/^vpn //p' "$p"); vpnb=$(sed -n 's/^vpn_b //p' "$p"); conb=$con-b
    rm -f "$st/v6.none"
    # what makes its connections, kept for conns_again. Root's only, on the computer's own disk: NetworkManager keeps the
    # same WireGuard keys in its connection files
    if [ -z "$again" ] && [ -n "$vpn" ]; then
        ( umask 077; grep -E '^(connection|vpn|vpn_b|vpn_mode|search|master|gateway|killswitch|auto_connect) ' "$p" > "$st/vpn.profile.new" ) \
            && mv -f "$st/vpn.profile.new" "$st/vpn.profile"
    elif [ -z "$again" ]; then rm -f "$st/vpn.profile"; fi
    # its masters and Auto-connect; then the connection of a master that goes; then the kill switch's file: a master is brought
    # down before the file stops naming it, and named there before its connection comes up, whose handshake needs the kill
    # switch to know the master (kiwi-killswitch's docs/network-masters.md; backlog 196, 18 Dec 2026)
    auto_of "$p"
    if [ -z "$vpnb" ] && [ -f "$st/vpn-b.sum" ] && [ -n "$con" ]; then
        nmcli connection delete "$conb" >/dev/null 2>&1; rm -f "$st/vpn-b.sum" "$st/vpn-b.made" "$st/vpn-b.endpoint"; say "its VPN connection $conb is gone: the profile has none"
        [ "$(cat "$st/exit" 2>/dev/null)" = b ] && rm -f "$st/exit"
    fi
    if [ -z "$vpn" ] && [ -f "$st/vpn.sum" ] && [ -n "$con" ]; then      # none (any more): a connection this agent made goes
        nmcli connection delete "$con" >/dev/null 2>&1; rm -f "$st/vpn.sum" "$st/vpn.made" "$st/vpn.endpoint"; say "its VPN connection $con is gone: the profile has none"
    fi
    killswitch
    [ -n "$vpn" ] || return 0
    command -v nmcli >/dev/null 2>&1 || { say "no NetworkManager here: the profile's VPN is not set up"; return 1; }
    mode=$(sed -n 's/^vpn_mode //p' "$p"); search=$(sed -n 's/^search //p' "$p"); one_step "$st/vpn.mode" "$mode"
    # (the mode and the connection its person protects in own, asked once; which were up before)
    unset ACTIVE FILES; ks_now; first=$(mode_of); own=; [ "$first" != own ] || own=$(printf '%%s\n' "$STAT" | ks_key vpn)
    on=yes; case $first in own|off) on=no ;; esac
    active "$con" && upa=1; active "$conb" && upb=1
    # new on the VPN: its connection takes the Internet only when everything is to go through it (a kill switch that is here
    # and says nothing yet: as this computer was added); each look decides from then on
    if [ ! -e "$st/vpn.sum" ] && [ ! -s "$st/exit" ]; then
        [ -n "$first" ] || { [ "$mode" = full ] && first=full; }
        [ "$first" = full ] || echo none > "$st/exit"
    fi
    sum=$(printf '%%s%%s' "$vpn" v2 | sha256sum | cut -d' ' -f1)
    forgotten_key "$con" a "$vpn" && anew=${anew}a
    if [ "$sum" != "$(cat "$st/vpn.sum" 2>/dev/null)" ] || [ -n "${anew//[!a]/}" ] || ! nmcli -t -f NAME connection show | grep -qx "$con"; then
        tmp=$(mktemp -d /run/kiwi-client.XXXXXX) || return 1       # nmcli names the connection after the file; in memory only
        printf '%%s' "$vpn" | base64 -d > "$tmp/$con.conf" && chmod 0600 "$tmp/$con.conf"
        every_way "$tmp/$con.conf"
        # a master that is named: its address goes into the connection, asked now, while the connection there is
        # still up. With every name asked through the VPN, a connection made anew while the tunnel was down could
        # not ask for it and stayed without its master (lab, 7 Dec 2026). The name is asked again with every report
        ep=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$tmp/$con.conf" | head -n 1 | tr -d ' ')
        eph=${ep%%%%:*}; epp=${ep##*:}; rec=
        # (what it dials, kept once the connection is made: "NAME ADDRESS", "NAME -" while the name gives none, for follow)
        case $eph in
            \[*) ;;                                                     # (an IPv6 address)
            ""|*[!0-9.]*)
                epi=; [ -z "$eph" ] || epi=$(master_ip a "$eph")
                # (the name gives none now, with every name asked through the VPN that is being made: its address of before)
                [ -n "$epi" ] || epi=$(awk -v n="$eph" '$1 == n && $2 != "-" {print $2; exit}' "$st/vpn.endpoint" 2>/dev/null)
                if [ -n "$eph" ] && [ -n "$epi" ]; then
                    sed -i "s|^\([[:space:]]*Endpoint[[:space:]]*=[[:space:]]*\).*|\1$epi:$epp|" "$tmp/$con.conf"
                    rec="$eph $epi"
                elif [ -n "$eph" ]; then
                    say "its master's name $eph has no address now: the connection asks for it itself"; rec="$eph -"
                fi ;;
        esac
        if ! con_swap "$con" "$tmp/$con.conf"; then
            say "its VPN connection could not be made: $(tr '\n' ' ' < "$err" | cut -c1-160)"; rm -rf "$tmp"; return 1
        fi
        rm -rf "$tmp"
        if [ -n "$rec" ]; then printf '%%s\n' "$rec" > "$st/vpn.endpoint"; else rm -f "$st/vpn.endpoint"; fi
        # another first connection (its group's exit changed, the order of its masters with it): the Internet goes
        # through it, not through the one that was the second while the first did not answer (agent 18)
        [ "$sum" != "$(cat "$st/vpn.sum" 2>/dev/null)" ] && [ "$(cat "$st/exit" 2>/dev/null)" = b ] && rm -f "$st/exit"
        one_step "$st/vpn.name" "$con"; echo "$sum" > "$st/vpn.sum"
        say "its VPN connection $con is made"; made=1
    fi
    # (`again`: only the one that was made anew is set and brought up; the other is as the looks keep it)
    [ -n "$again" ] && [ -z "$made" ] || conn_set "$con" a "$made" "$upa"
    [ -z "$made" ] && [ -s "$st/vpn.made" ] || conn_keep "$con" a
    # the accounts' client started without this connection and asks its server again only after minutes: until then the login
    # screen of a new desktop knew nobody (17 Dec 2026)
    [ -n "$made" ] && [ "$(cat "$st/kind" 2>/dev/null)" = managed ] && systemctl try-restart kanidm-unixd.service 2>/dev/null
    # the second master in use (docs/design/two-masters.md): a connection of its own to its range, its DNS asked as
    # the first one's (the same priority: a negative one shuts every other link's DNS out). When one master is
    # gone, the other answers, and its answers lead through it
    if [ -n "$vpnb" ]; then
        sum=$(printf '%%s%%s%%s' "$vpnb" "$mode" v2 | sha256sum | cut -d' ' -f1)
        forgotten_key "$conb" b "$vpnb" && anew=${anew}b
        if [ "$sum" != "$(cat "$st/vpn-b.sum" 2>/dev/null)" ] || [ -n "${anew//[!b]/}" ] || ! nmcli -t -f NAME connection show | grep -qx "$conb"; then
            tmp=$(mktemp -d /run/kiwi-client.XXXXXX) || return 1
            printf '%%s' "$vpnb" | base64 -d > "$tmp/$conb.conf" && chmod 0600 "$tmp/$conb.conf"
            every_way "$tmp/$conb.conf"
            ep=$(sed -n 's/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*//p' "$tmp/$conb.conf" | head -n 1 | tr -d ' ')
            eph=${ep%%%%:*}; epp=${ep##*:}; recb=
            case $eph in
                \[*) ;;
                ""|*[!0-9.]*)
                    epi=; [ -z "$eph" ] || epi=$(master_ip b "$eph")
                    [ -n "$epi" ] || epi=$(awk -v n="$eph" '$1 == n && $2 != "-" {print $2; exit}' "$st/vpn-b.endpoint" 2>/dev/null)
                    if [ -n "$eph" ] && [ -n "$epi" ]; then
                        sed -i "s|^\([[:space:]]*Endpoint[[:space:]]*=[[:space:]]*\).*|\1$epi:$epp|" "$tmp/$conb.conf"
                        recb="$eph $epi"
                    elif [ -n "$eph" ]; then recb="$eph -"; fi ;;
            esac
            if ! con_swap "$conb" "$tmp/$conb.conf"; then
                say "its VPN connection $conb could not be made: $(tr '\n' ' ' < "$err" | cut -c1-160)"; rm -rf "$tmp"
                : > "$st/vpn.ready"; killswitch; return 1       # (the first one is there: it is protected now, and a better file comes through that one)
            fi
            rm -rf "$tmp"
            if [ -n "$recb" ]; then printf '%%s\n' "$recb" > "$st/vpn-b.endpoint"; else rm -f "$st/vpn-b.endpoint"; fi
            echo "$sum" > "$st/vpn-b.sum"
            say "its VPN connection $conb is made"; madeb=1
        fi
        [ -n "$again" ] && [ -z "$madeb" ] || conn_set "$conb" b "$madeb" "$upb"
        [ -z "$madeb" ] && [ -s "$st/vpn-b.made" ] || conn_keep "$conb" b
    fi
    : > "$st/vpn.ready"; killswitch         # (the first file waited for them: ks_put)
    # one look now, under this lock: the exit, the names and the LAN as they are (`again`: the look that called goes on)
    [ -n "$again" ] || { [ -s "$st/masters" ] && looked; }
    return 0
}
conn_set() {    # CONNECTION LETTER [MADE] [WAS-UP]: a master's connection, which is this agent's: the Internet through it when it is
    # the exit, a port of its own, every name at the network's DNS (its blocklist) and only there (-50), up when the mode is
    # full or network. Set to own or off, nothing about its being up or down changes (that is its person's), the one they
    # protect in own is not touched at all, and one made anew is up only when it was before (review of 18 Dec 2026)
    local c=$1 nd=yes ac=()
    case $2 in a) [ -s "$st/exit" ] || nd=no ;; b) [ "$(cat "$st/exit" 2>/dev/null)" = b ] && nd=no ;; esac
    [ "$on" = no ] && [ "$c" = "$own" ] && return 0
    if [ "$on" = yes ]; then ac=(connection.autoconnect yes); elif [ -n "${3:-}" ]; then ac=(connection.autoconnect no); fi
    v6_args "$nd"
    if [ -n "$V6_SHUT" ] && ! nmcli connection modify "$c" "${V6[@]}" >/dev/null 2>"$err"; then v6_none "$c"; v6_args "$nd"; fi
    nmcli connection modify "$c" ipv4.never-default $nd ipv4.dns-search "~.,$search" ipv4.dns-priority -50 \
        "${V6[@]}" wireguard.fwmark 51820 wireguard.listen-port 0 "${ac[@]}"
    if [ "$on" = yes ]; then nmcli connection up "$c" >/dev/null 2>&1 || say "its VPN connection $c did not come up now: NetworkManager tries again"
    elif [ -n "${3:-}" ] && [ -n "${4:-}" ]; then nmcli connection up "$c" >/dev/null 2>&1
    elif [ -n "${3:-}" ]; then nmcli connection down "$c" >/dev/null 2>&1; fi
}
every_way() {   # FILE: a master's config: its ranges and the Internet (never-default decides whether it takes it), and a
    # keepalive, so that the kill switch says when its master has no session (backlog 196, 18 Dec 2026)
    grep -q '^[[:space:]]*AllowedIPs[[:space:]]*=.*0\.0\.0\.0/0' "$1" || sed -i 's|^\([[:space:]]*AllowedIPs[[:space:]]*=.*\)$|\1, 0.0.0.0/0|' "$1"
    grep -qi '^[[:space:]]*PersistentKeepalive' "$1" || sed -i 's|^[[:space:]]*AllowedIPs[[:space:]]*=.*$|&\nPersistentKeepalive = 25|' "$1"
}
renew() {       # VERSION: a newer agent from the control node, signed for this computer, installs itself
    local p h code sum hdr version
    p=$(mktemp); h=$(mktemp); asks agent
    code=$(curl -sS "${lan_opt[@]}" --max-time 30 --cacert "$d/ca.pem" -o "$p" -D "$h" -w '%%{http_code}' "${hdr[@]}" "$URL/api/client/agent" 2>/dev/null)
    sum=$(sha256sum < "$p" | cut -d' ' -f1)
    if [ "$code" != 200 ]; then say "its new agent ($1): $code"
    elif ! answered agent "$h" "$sum"; then say "its new agent is not signed by the control node: left"
    elif ! version=$(sed -n 's/^VERSION=\([0-9][0-9]*\)$/\1/p' "$p") || ! [ "$version" -ge "$1" ] 2>/dev/null; then say "its new agent needs to be version $1 or later"
    elif sh "$p" < /dev/null > "$err" 2>&1; then           # (it keeps the keys it has)
        say "its agent is version $version now (it was $VERSION)"
        rm -f "$st/profile.sum"     # the new agent applies the profile once more: what it does better counts at once
    else say "its new agent did not install: $(tail -n 2 "$err" | tr '\n' ' ' | cut -c1-160)"; fi
    rm -f "$p" "$h"
}
page_ok() {     # URL ADDRESSES: an https address of a name, and IP addresses: they go into $d/conf, which this script reads as shell
    case $1 in https://*[!A-Za-z0-9.:-]*|https://) return 1 ;; https://*) ;; *) return 1 ;; esac
    case $2 in *[!0-9a-fA-F.:\ ]*) return 1 ;; esac
}
page_said() {   # PROFILE: where it says the control page is now, when that is not what this agent's settings have: tried with each report (report)
    local to at
    read -r to at <<< "$(sed -n 's/^control //p' "$1" | head -n 1)"
    if [ -z "$to" ] || [ "$to $at" = "$(. "$d/conf"; printf '%%s' "$URL ${AT:-}")" ] || ! page_ok "$to" "$at"; then rm -f "$st/control.next"; return 0; fi
    printf '%%s\n' "$to $at" > "$st/control.next.new" && put "$st/control.next"
}
page_at() {     # URL ADDRESSES: ask there from now on in this run
    URL=$1 AT=$2
    case " $AT " in *" ${at:-none} "*) ;; *) at= ;; esac
    way "$at"
}
report() {      # its report, into $out. The control page has another address (its name changed): asked there first, with the same CA
    # and the same signatures. The one before counts until the new one took a report; the control node serves it until then
    local to ats first url=$URL was=${AT:-}
    if [ -s "$st/control.next" ] && read -r to ats < "$st/control.next" && page_ok "$to" "$ats"; then
        page_at "$to" "$ats"; by send
        if [ "$out" = 200 ]; then
            (umask 077; printf 'URL=%%s\nNAME=%%s\nAT="%%s"\n' "$URL" "$NAME" "$AT" > "$d/conf.new") && put "$d/conf" && rm -f "$st/control.next"
            [ "$URL" = "$url" ] || { printf '%%s\n' "$url $was" > "$st/control.before.new" && put "$st/control.before"; }
            [ "$URL" = "$url" ] || say "the control page is at $URL now (it was at $url)"
            return 0
        fi
        page_at "$url" "$was"
    fi
    by send
    # nobody there: a network backup from before the page's name changed was restored, say, and the page has the former name
    # again. Asked there too, every ten minutes; its signed profile says which one counts (page_said). First whether it is a
    # control page at all: another app may have that name now, and this computer's report is not for it
    case $out in ""|000|404|421|50[0-9]) ;; *) return 0 ;; esac
    [ -s "$st/control.before" ] && [ -z "$(find "$st/control.asked" -mmin -10 2>/dev/null)" ] || return 0
    read -r to ats < "$st/control.before" && page_ok "$to" "$ats" && [ "$to" != "$url" ] || return 0
    : > "$st/control.asked"; first=$out
    page_at "$to" "$ats"; by page_ca
    if [ "$out" = 200 ] && grep -q 'BEGIN CERTIFICATE' "$resp"; then by send; [ "$out" != 200 ] || return 0; fi
    page_at "$url" "$was"; out=$first
}
page_ca() { curl -sS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -o "$resp" -w '%%{http_code}' "$URL/api/client/ca" 2>"$err"; }
profile() {     # the profile from the control node, signed for this computer; applied when it is new
    local p h code sum hdr ak av DISK_WAITS= rc=1
    PROFILE_WHY=
    p=$(mktemp); h=$(mktemp); asks profile
    code=$(curl -sS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -o "$p" -D "$h" -w '%%{http_code}' "${hdr[@]}" "$URL/api/client/profile" 2>/dev/null)
    sum=$(sha256sum < "$p" | cut -d' ' -f1)
    if [ "$code" != 200 ]; then PROFILE_WHY="its profile: $code"
    elif ! answered profile "$h" "$sum"; then PROFILE_WHY="its profile is not signed by the control node: left"
    elif [ -n "${1:-}" ] && [ "$sum" != "$1" ]; then PROFILE_WHY="the profile changed before it arrived"
    else
        # the service secrets were rotated: another key for the control node's answers, from the next run on, and that at once
        ak=$(sed -n 's/^answers_key //p' "$p" | head -n 1 | tr -cd 'A-Za-z0-9+/=')
        if [ -n "$ak" ] && [ "$ak" != "$held" ]; then (umask 077; printf '%%s' "$ak" > "$d/answers.pub.new") && put "$d/answers.pub" && AGAIN=1; fi
        page_said "$p"
        NETWORK=$(sed -n 's/^network //p' "$p" | tr -cd 'a-z0-9-'); NETWORK=${NETWORK:-kiwi}
        # (while it is applied, none counts as applied: shut off in the middle, half of it was in place and the sum was the one before's. The
        # settings taken back then brought that one again, and this computer kept the half: lab, 31 Dec 2026)
        rm -f "$st/profile.sum"; sync -f "$st" 2>/dev/null
        if ! apply "$p"; then PROFILE_WHY="the profile could not be applied"
        elif [ -n "$DISK_WAITS" ]; then PROFILE_WHY="the disk still needs its new LUKS password"
        elif echo "$sum" > "$st/profile.sum"; then rc=0; say "its profile is applied (${sum:0:12})"
        else PROFILE_WHY="the profile was applied but its checksum could not be saved"; fi
        av=$(sed -n 's/^agent_version //p' "$p" | tr -cd '0-9')
        # the newer agent its profile names: asked for now, and with every report until it runs (a fetch that
        # failed once, the control node restarting, was not asked again while the profile stayed the same)
        if [ -n "$av" ] && [ "$av" -gt "$VERSION" ]; then echo "$av" > "$st/agent.want"; renew "$av"; else rm -f "$st/agent.want"; fi
    fi
    [ -z "$PROFILE_WHY" ] || say "$PROFILE_WHY"
    rm -f "$p" "$h"
    return "$rc"
}
people() {      # who is logged in at its screen (the login screen itself is none)
    loginctl list-sessions --no-legend 2>/dev/null | while read -r s _uid who _rest; do
        case $(loginctl show-session "$s" -p Class --value 2>/dev/null) in user|user-early) ;; *) continue ;; esac
        [ -n "$(loginctl show-session "$s" -p Seat --value 2>/dev/null)" ] && echo "$who"
    done | sort -u
}
notice() {      # a notification on each of their desktops
    local who uid
    people | while read -r who; do
        uid=$(id -u "$who" 2>/dev/null) || continue
        [ -S "/run/user/$uid/bus" ] || continue
        runuser -u "$who" -- env "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus" \
            notify-send -a "Kiwi Agent" -u critical -i system-reboot-symbolic "$1" "$2" >/dev/null 2>&1
    done
}
near_take() {   # the nodes at its site, named by the control node's answer ("near SUM", "-" for none): fetched, signed for this computer,
    # kept for the watch (near_turn). Root's alone: each line holds a pre-shared key
    local want p h code sum hdr
    want=$(sed -n 's/^near //p' "$1" | head -n 1)
    case $want in
        "") return 0 ;;
        -) rm -f "$st/near"; return 0 ;;
        *[!0-9a-f]*) return 0 ;;
    esac
    [ -s "$st/near" ] && [ "$(sha256sum < "$st/near" | cut -d' ' -f1)" = "$want" ] && return 0
    p=$st/near.new; h=$(mktemp); asks near; rm -f "$p"
    code=$(umask 077; curl -sS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -o "$p" -D "$h" -w '%%{http_code}' "${hdr[@]}" "$URL/api/client/near" 2>/dev/null)
    if [ "$code" = 200 ] && sum=$(sha256sum < "$p" | cut -d' ' -f1) && answered near "$h" "$sum"; then
        if [ "$sum" = "$want" ]; then chmod 0600 "$p" && put "$st/near"
        else rm -f "$p"; say "the nodes at its site changed before the answer arrived"; fi
    else rm -f "$p"; [ "$code" != 200 ] || say "the nodes at its site are not signed by the control node: left"; fi
    rm -f "$h"
}
orders() {      # the control node's answer: lines "order ID WHAT - AT SIGNATURE"
    local kind id what target at sign said rc now mode
    while read -r kind id what target at sign; do
        [ "$kind" = order ] || continue
        case $id in ""|*[!A-Za-z0-9-]*) continue ;; esac
        case $at in ""|*[!0-9]*) continue ;; esac
        grep -qx "$id" "$st/done" 2>/dev/null && continue             # done once, never again
        if ! printf 'client-order\n%%s\n%%s\n%%s\n%%s\n%%s' "$NAME" "$id" "$what" "$target" "$at" | by_control "$sign"; then
            say "order $id is not signed by the control node: left"; continue
        fi
        echo "$id" >> "$st/done"
        now=$(date +%%s)
        if [ $((now - at)) -gt 900 ] || [ $((at - now)) -gt 300 ]; then echo "kiwi-done $id 2 too old" >> "$st/told"; continue; fi
        case $what in
            update)
                local upgrade=()
                if command -v rpm-ostree >/dev/null 2>&1; then upgrade=(rpm-ostree upgrade)
                elif command -v apt-get >/dev/null 2>&1; then upgrade=(sh -c 'apt-get update -q && apt-get upgrade -y -q')
                else said="no rpm-ostree, no apt-get here"; rc=2; fi
                if [ "${#upgrade[@]}" != 0 ]; then
                    # Only the unit knows how the update ended. systemd turns $$ into $.
                    said=$(systemd-run --quiet --collect --unit="kiwi-order-$id" --setenv=DEBIAN_FRONTEND=noninteractive bash -c '
                        f=$$1/update-$$2; id=$$2; shift 2
                        "$$@" 2>&1 | tee "$$f.log"
                        rc=$${PIPESTATUS[0]}
                        LC_ALL=C.UTF-8          # cut can split a letter in two
                        last=$$(tail -n 1 "$$f.log")
                        echo "kiwi-done $$id $$rc $${last:0:90} (journalctl -u kiwi-order-$$id). A new OS image takes effect at the next start." > "$$f.new" && mv "$$f.new" "$$f.done"
                        rm -f "$$f.log"
                        exit "$$rc"
                    ' bash "$st" "$id" "${upgrade[@]}" 2>&1); rc=$?
                    [ $rc != 0 ] || continue
                fi ;;
            profile)
                rm -f "$st/profile.sum"; profile "${want:-}"; rc=$?; said=${PROFILE_WHY:-applied again} ;;
            restart)        # a managed desktop's only. Whoever is logged in is told and has five minutes to save
                if [ "$(cat "$st/kind" 2>/dev/null)" != managed ]; then said="only a managed desktop restarts from here"; rc=2
                elif [ -n "$(people)" ]; then
                    said=$(shutdown -r +5 "The network restarts this computer in 5 minutes" 2>&1); rc=$?
                    if [ $rc = 0 ]; then
                        notice "This computer restarts in 5 minutes" "Your administrator asked for it. Save your work now."
                        said="restarts in 5 minutes: $(people | tr '\n' ' ')is logged in"
                    fi
                else        # in a minute: the report that says so goes out first
                    said=$(shutdown -r +1 2>&1); rc=$?; [ $rc = 0 ] && said="restarts in a minute: nobody is logged in"
                fi ;;
            enforce)        # a managed desktop's only: on a person's own the kill switch is theirs. Its kill switch was set aside by
                # root's panic: the network's file written afresh ends that (ks_afresh), and what its person picked stays. A
                # service that is stopped is started first, also without its firewall table, which the report alone leaves stopped
                if [ "$(cat "$st/kind" 2>/dev/null)" != managed ]; then said="only on a managed desktop"; rc=2
                elif [ ! -x /usr/local/sbin/kiwi-killswitchd ]; then said="no kiwi-killswitch here"; rc=2
                else
                    systemctl start kiwi-killswitchd.service 2>/dev/null
                    for _ in 1 2 3 4 5; do now=$(ks_status); [ -n "$now" ] && break; sleep 1; done
                    mode=$(printf '%%s\n' "$now" | ks_key network_default); ks_seen "$now"
                    if [ -z "$mode" ]; then said="kiwi-killswitch does not answer, or has no settings of the network"; rc=1
                    elif [ ! -e "$st/ks.aside" ]; then
                        rm -f "$st/ks.stopped"; rc=0; said="the kill switch runs and applies the network's settings ($(printf '%%s\n' "$now" | ks_key network_mode))"
                    else
                        rm -f "$st/ks.stopped"
                        ks_afresh
                        for _ in 1 2 3 4 5 6 7 8 9 10; do now=$(ks_status); ks_seen "$now"; [ -e "$st/ks.aside" ] || break; sleep 1; done
                        if [ -e "$st/ks.aside" ]; then rc=1; said="still set aside: the kill switch did not take the network's settings"
                        else rc=0; ks_again; said="the kill switch applies the network's settings again ($(printf '%%s\n' "$now" | ks_key network_mode))"; fi
                    fi
                fi ;;
            *) echo "kiwi-done $id 2 not an order this agent takes: $what" >> "$st/told"; continue ;;
        esac
        say "order $id from the control node: $what: exit $rc"
        echo "kiwi-done $id $rc $(printf '%%s' "$said" | tr '\n' ' ' | cut -c1-200)" >> "$st/told"
    done < "$1"
    if [ -f "$st/done" ]; then tail -n 200 "$st/done" > "$st/done.new" && mv -f "$st/done.new" "$st/done"; fi
}
# (before the watch starts below: its looks make a connection anew too, conns_again, and found no master_ip there)
declare -A FOUND=() LEFT=()     # by a master's letter: the address follow found for it just now, and the one it leaves
master_ip() {   # LETTER NAME: the address its master's connection is made with: the one follow found, else the system resolver's first
    if [ -n "${FOUND[$1]:-}" ]; then echo "${FOUND[$1]}"; return 0; fi
    name_ips "$2" | cut -d' ' -f1
}
v4s() {         # (stdin, an answer a line, the address first) the IPv4 addresses a computer may dial, sorted: never 0/8, 127/8, multicast
    LC_ALL=C awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {split($1, o, ".")
        if (o[1] > 0 && o[1] != 127 && o[1] < 224 && o[2] < 256 && o[3] < 256 && o[4] < 256) print $1}' | LC_ALL=C sort -u
}
name_ips() {    # NAME: its IPv4 addresses, a space after each, as the system's resolver gives them: through the VPN, where every name goes.
    # None when the lookup failed or took longer than 6 s: what it printed until then is not taken
    local got
    got=$(LC_ALL=C timeout 6 getent ahostsv4 "$1" 2>/dev/null) || return 0
    printf '%%s\n' "$got" | v4s | tr '\n' ' '
}
name_on() {     # NAME CARD...: the same, as the DNS servers of each card give them, the first card that has servers of its own and gives
    # any (systemd-resolved; a card without its own would be answered by the system's, which are the VPN's)
    local c got
    command -v resolvectl >/dev/null 2>&1 || return 0
    for c in "${@:2}"; do
        LC_ALL=C timeout 3 resolvectl dns "$c" 2>/dev/null | grep -q ': *[0-9a-f]' || continue
        got=$(LC_ALL=C timeout 6 resolvectl query -4 --legend=no -i "$c" "$1" 2>/dev/null) || continue
        got=$(printf '%%s\n' "$got" | awk -v n="$1:" '$1 == n {$1 = ""} {print}' | v4s | tr '\n' ' ')
        [ -z "$got" ] || { echo "$got"; return 0; }
    done
}
cards_out() {   # CARDS: the cards with a default route that are none of the masters' connections, by the kernel's routes
    local d to _g _f _r _u _m mask _x
    CARDS=
    while read -r d to _g _f _r _u _m mask _x; do
        case $d in Iface|"${MC[a]:-}"|"${MC[b]:-}") continue ;; esac
        [ "$to$mask" = 0000000000000000 ] || continue
        case " $CARDS " in *" $d "*) ;; *) CARDS="$CARDS${CARDS:+ }$d" ;; esac
    done 2>/dev/null < /proc/net/route
}
ks_found() {    # LETTER NAME: the address the kill switch found for this master (from STAT): kiwi-killswitch 0.8.0 asks a master's `server` itself,
    # past the VPN, once no master has had a session for 20 s, and says `network_master_found = NAME ADDRESS[, NAME ADDRESS]`, NAME
    # the master's in its file (or its server)
    local x n a _x
    x=$(printf '%%s\n' "$STAT" | ks_key network_master_found)
    [ -n "$x" ] || return 0
    while read -r n a _x; do
        [ "$n" = "${MN[$1]:-}" ] || [ "$n" = "$2" ] || continue
        a=$(printf '%%s\n' "$a" | v4s); [ -z "$a" ] || { echo "$a"; return 0; }
    done <<< "${x//, /$'\n'}"
}
ks_moved() {    # by whoever holds the watch's lock: the masters whose new address the kill switch found, made anew at it (as follow does)
    local l f eph epi a again=; local -A WAS=()
    [ -s "$st/vpn.profile" ] && [ ! -s "$wst/home" ] || return 0
    for l in a b; do
        f=$st/vpn.endpoint; [ "$l" = a ] || f=$st/vpn-b.endpoint
        [ -n "${MN[$l]:-}" ] && read -r eph epi 2>/dev/null < "$f" && [ -n "$eph" ] || continue
        a=$(ks_found "$l" "$eph"); [ -n "$a" ] && [ "$a" != "$epi" ] || continue
        say "the kill switch found its master $eph at $a (was $epi): its VPN connection ${MC[$l]} is made anew"
        FOUND[$l]=$a; WAS[$l]=$epi; again=$again$l
    done
    [ -n "$again" ] || return 0
    made_anew "$again"; FOUND=(); unset ACTIVE FILES
}
made_anew() {   # LETTERS, by whoever holds the watch's lock: these masters' connections made anew from the last profile at the address in
    # FOUND, all else as it was. A key that wg_next turned stays turned (the profile's other one, as its announcement says); the address
    # each leaves (WAS) is not taken again for ten minutes (vpn-L.left), and the one it takes is silent from now until it answers
    # (vpn-L.silent, vpn-L.moved): the next report without an answer there asks again, a minute between moves
    local l key x rc=0 now; local -A KEY=(); now=$(date +%%s)
    for l in a b; do case $1 in *$l*) KEY[$l]=$(peer_key "${MC[$l]}") ;; esac; done
    vpn_part "$st/vpn.profile" again "$1" || rc=1
    for l in a b; do
        case $1 in *$l*) ;; *) continue ;; esac
        key=$(peer_key "${MC[$l]}")
        if [ -n "${KEY[$l]}" ] && [ -n "$key" ] && [ "$key" != "${KEY[$l]}" ] && awk -v l="$l" -v k="${KEY[$l]}" -v o="$key" '$1 == l && (($3 == o && $4 == k) || ($3 == k && $4 == o)) {f = 1} END {exit !f}' "$st/vpn-next" 2>/dev/null; then
            x=$(nmcli -t -f NAME,FILENAME connection show 2>/dev/null | awk -F: -v n="${MC[$l]}" '$1 == n {print $2; exit}')
            [ -n "$x" ] && [ -f "$x" ] && sed -i "s|^\[wireguard-peer\.$key\]\$|[wireguard-peer.${KEY[$l]}]|" "$x" && nmcli connection reload >/dev/null 2>&1 \
                && conn_keep "${MC[$l]}" "$l" && { nmcli -w 15 connection up "${MC[$l]}" >/dev/null 2>&1 || true; }
        fi
        [ "$rc" = 0 ] || continue
        if [ -n "${WAS[$l]:-}" ] && [ "${WAS[$l]}" != - ]; then
            printf '%%s %%s\n' "${WAS[$l]}" "$now" >> "$st/vpn-$l.left"; tail -n 8 "$st/vpn-$l.left" > "$st/vpn-$l.left.new" && mv -f "$st/vpn-$l.left.new" "$st/vpn-$l.left"
        fi
        echo "$now $now" > "$st/vpn-$l.silent"; echo "${FOUND[$l]}" > "$st/vpn-$l.moved"
    done
    ks_look
    return "$rc"
}
follow() {      # a master by a DNS name (one at home, whose line gets a new address) is followed to its new address (backlog 478).
    # One that answers through its connection: its name as the VPN gives it; one of several addresses of the name is no move then.
    # One that has been silent since the report before (a minute; two lost pings alone are no silence): every name goes into a tunnel
    # that ends at its address of before, so the name is asked through the other master's connection, else at the DNS servers of
    # the cards outside the VPN, and only then; with the kill switch armed not there (it drops them). A silent master whose name still
    # gives its address of before goes to another address the name gives. An address it left is not taken again for ten minutes: two
    # answers by turns move it once; but not while it is silent at an address follow took that never answered since (vpn-L.moved):
    # one wrong answer (a captive portal's) is undone with the next report. The connection is made anew from the last profile,
    # without the control node, which may be reachable only through it, under the watch's lock (else the next report), as it was but for its master's address: which master
    # carries the Internet stays the looks' choice, and a key that wg_next turned stays turned. Not at home, and not in own or off,
    # where the connections are its person's
    local l o f eph epi all via again= now since pick x t left
    local -A WAS=()
    [ -s "$st/vpn.profile" ] && command -v nmcli >/dev/null 2>&1 || return 0
    [ ! -s "$wst/home" ] || return 0        # (at home the masters are sent nothing: their silence says nothing)
    # (the kill switch's status as it is, read here without ks_seen, whose notes are the report's)
    local STAT=${STAT:-}; [ -n "$STAT" ] || [ ! -x /usr/local/sbin/kiwi-killswitchd ] || STAT=$(ks_status)
    case $(mode_of) in full|network) ;; *) return 0 ;; esac
    masters_read; unset ACTIVE; now=$(date +%%s)
    for l in a b; do
        f=$st/vpn.endpoint; o=b; t=$st/vpn-$l
        if [ "$l" = b ]; then f=$st/vpn-b.endpoint o=a; [ -n "${MN[b]:-}" ] || continue; fi
        read -r eph epi 2>/dev/null < "$f" && [ -n "$eph" ] && [ -n "$epi" ] || continue
        if ! [[ ${MA[$l]:-} =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || ! active "${MC[$l]}" \
                || { ping -n -q -c 2 -W 2 -I "${MC[$l]}" "${MA[$l]}" >/dev/null 2>&1 && rm -f "$t.moved"; }; then
            rm -f "$t.silent"; all=$(name_ips "$eph"); since=
        else
            # (SINCE LAST: silent since, and at the report before; one from before a sleep, a shutdown or a stay at home is
            # no silence: a new one starts)
            read -r since x 2>/dev/null < "$t.silent"
            case $since$x in ""|*[!0-9]*) since=$now ;; *) [ $((now - x)) -le 180 ] || since=$now ;; esac
            echo "$since $now" > "$t.silent"
            [ $((now - since)) -ge 50 ] || continue
            via=; [ -n "${MN[$o]:-}" ] && active "${MC[$o]}" && via=${MC[$o]}
            CARDS=; [ "$(printf '%%s\n' "$STAT" | ks_key armed | tr 'A-Z' 'a-z')" = true ] || cards_out
            # shellcheck disable=SC2086 # (cards, a space between)
            all=$(name_on "$eph" $via $CARDS)
            [ -n "$all" ] || all=$(ks_found "$l" "$eph")         # (what the kill switch found: there only while no master has a session)
        fi
        [ -n "$all" ] || continue
        case " $all " in *" $epi "*) [ -n "$since" ] || continue ;; esac
        left=$(awk -v t="$now" '$2 > t - 600 {print $1}' "$t.left" 2>/dev/null | tr '\n' ' ')
        [ -z "$since" ] || [ "$(cat "$t.moved" 2>/dev/null)" != "$epi" ] || left=
        pick=; for x in $all; do case " $left $epi " in *" $x "*) ;; *) pick=$x; break ;; esac; done
        [ -n "$pick" ] || continue
        say "its master $eph is at $pick now (was $epi): its VPN connection ${MC[$l]} is made anew"
        FOUND[$l]=$pick; WAS[$l]=$epi; again="$again$l"
    done
    [ -n "$again" ] || return 0
    mkdir -m 0700 "$wst" 2>/dev/null
    ( flock -w "${KIWI_FOLLOW_WAIT:-30}" 7 || { say "its VPN waits for Auto-connect's watch: its master's new address is set with the next report"; exit 1; }
      [ ! -s "$wst/home" ] || exit 1          # (at home since the look above: the node carries it)
      # (own or off since the look above: the connections are its person's; one made anew meanwhile, by the kill switch's
      # find, stays as it is)
      [ ! -x /usr/local/sbin/kiwi-killswitchd ] || STAT=$(ks_status)
      case $(mode_of) in full|network) ;; *) exit 1 ;; esac
      x=; for l in a b; do
          case $again in *$l*) ;; *) continue ;; esac
          f=$st/vpn.endpoint; [ "$l" = a ] || f=$st/vpn-b.endpoint
          read -r eph epi 2>/dev/null < "$f" && [ "$epi" = "${WAS[$l]}" ] && x=$x$l
      done
      [ -n "$x" ] && made_anew "$x" ) 7>"$wst/lock"
    FOUND=()
}
if [ "${1:-}" = watch ]; then watch; exit 0; fi
if [ "${1:-}" = forget ]; then forget; exit 0; fi          # its watch stopped (ExecStopPost): nothing it checked counts any more
if [ "${1:-}" = look ]; then look "${2:-}"; cat /run/kiwi-client/connect 2>/dev/null; exit 0; fi       # one look now, and what it found
# a managed computer keeps its time: its time service was off. (A person's own is theirs: it only says so.) A clock that is
# off has its reports refused, and the VPN's other end may refuse it too
if [ "$(cat "$st/kind" 2>/dev/null)" = managed ] && [ "$(timedatectl show -p NTP --value 2>/dev/null)" = no ]; then
    timedatectl set-ntp true >/dev/null 2>&1 && say "the time service was off: on from now on"
fi
# which LUKS password its disk takes, known before the report: a new agent's first report said nothing of it, and the page took
# the network's new one for the one that opens the disk (17 Dec 2026). Asked once; "unknown" when its password does not open it
[ -s "$st/disk.key" ] && [ ! -s "$st/disk.sum" ] && disk_known
# its kill switch's service stopped (systemd starts no service again that was stopped on purpose; its rules stay loaded, and
# nothing said so: the full test of 22 Dec 2026, F11): in this report, and on a managed computer started again with the next
# one, while its firewall table is still loaded. Without the table it is left stopped: `kiwi-killswitch panic` takes the table
# away, and one that could not be saved (a full or read-only disk) leaves the service stopped as root's way out. Not at once
# either: panic stops the service first and takes the table away after that
case $([ -x /usr/local/sbin/kiwi-killswitchd ] && systemctl is-active kiwi-killswitchd.service 2>/dev/null) in
    inactive|failed)
        if [ ! -e "$st/ks.stopped" ]; then
            : > "$st/ks.stopped"; say "kiwi-killswitch does not run on this computer (kiwi-killswitchd.service)"
        elif [ "$(cat "$st/kind" 2>/dev/null)" = managed ] && nft list table inet kiwi_ks >/dev/null 2>&1 \
                && systemctl start kiwi-killswitchd.service 2>/dev/null; then
            rm -f "$st/ks.stopped"; say "kiwi-killswitch is started again: on a managed computer it runs"
        fi ;;
    *) rm -f "$st/ks.stopped" ;;
esac
# a LAN checked before this boot or this run of NetworkManager counts no more: out of the kill switch's file, also while the watch
# does not run (written only when that changes it; review of 18 Dec 2026)
ks_again
# A rollback can change the boot image without changing the profile or reaching the control node.
if [ -s "$st/away.rollback" ]; then away_rollback "$(luks)"; fi
if [ -s "$st/away.slot" ] && { away_image || [ -e "$st/boot.failed" ] || [ -e "$st/away.off" ]; }; then
    dev=$(luks)
    [ -n "$dev" ] && away_gone "$dev" || disksay "The disk still has its binding for away from home."
fi
pc_reporting=yes
d="$d" timeout 45 bash "$d/facts.sh" > "$body" 2>/dev/null
echo >> "$body" || exit 1
# Only those results that went with this report can go once the control node answers.
updates=()
for f in "$st"/update-*.done; do
    [ -s "$f" ] || continue
    cat "$f" >> "$body" || exit 1
    updates+=("$f")
done
if [ -s "$st/disk.result" ]; then cat "$st/disk.result" >> "$body" || exit 1; fi
if [ -s "$st/told" ]; then cat "$st/told" >> "$body" || exit 1; fi
now=$(date +%%s)
sum=$(sha256sum "$body" | cut -d' ' -f1)
send() {        # its report: the answer's code
    local h code
    asks report "$sum" || { echo "no signature (is openssl there?)"; return 0; }
    h=$(mktemp) || return 1
    code=$(curl -sS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -o "$resp" -D "$h" -w '%%{http_code}' -X POST -H "Content-Type: text/plain" \
        "${hdr[@]}" -H "X-Kiwi-Orders: 1" --data-binary @"$body" "$URL/api/client/report" 2>"$err")
    if [ "$code" = 200 ] && ! answered report "$h" "$(sha256sum < "$resp" | cut -d' ' -f1)"; then
        echo "the answer to its report is not signed by the control node" > "$err"; code=000
    fi
    rm -f "$h"; echo "$code"
}
first() {       # the first contact, with its public half ($pub), signed with the one-time key its enrolment code brought: the answer's code
    curl -sS "${lan_opt[@]}" --max-time 20 --cacert "$d/ca.pem" -o "$resp" -w '%%{http_code}' -X POST -H "Content-Type: text/plain" \
        -H "X-Kiwi-Client: $NAME" -H "X-Kiwi-Sign: $(printf 'client-first-key\n%%s\n%%s' "$NAME" "$pub" | kiwi_hmac "$d/first" 2>/dev/null)" \
        --data-binary "$pub" "$URL/api/client/first-key" 2>"$err"
}
enrolled() {    # does it have a signing key the control node knows? An enrolment code brought a one-time key ($d/first): a new
    # pair is made here (sign.next, on the disk before its public half goes out), and counts (sign.pem) once the control node
    # has it. Cut off anywhere, the next minute goes on with the same pair; the one it had signs until then
    local pub
    if [ -s "$d/first" ]; then
        [ -s "$d/sign.next" ] || { (umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$d/sign.next.new" 2>/dev/null) && put "$d/sign.next"; }
        pub=$(openssl ec -in "$d/sign.next" -pubout -outform DER 2>/dev/null | base64 | tr -d '\n')
        if [ -z "$pub" ]; then out="no signing key could be made (is openssl there?)"; rm -f "$d/sign.next"
        else by first; fi
        case $out in
            200) rm -f "$d/first"; sync "$d" 2>/dev/null ;;
            410) rm -f "$d/sign.next"; rm -f "$d/first"             # (that pair counts nowhere)
                 say "its enrolment code is used up or too old: a new one is needed" ;;
        esac
    fi
    if [ ! -e "$d/first" ] && [ -s "$d/sign.next" ]; then
        mv -f "$d/sign.next" "$d/sign.pem" && { sync -f "$d/sign.pem" 2>/dev/null; say "it is enrolled: the control node knows its signing key"; }
    fi
    [ -s "$d/sign.pem" ]
}
out=
if enrolled; then report
elif [ -z "$out" ]; then out="no signing key: this computer needs an enrolment code (the control page, its page, Enrolment code)"; fi
# refused: the control node's reason with it (a clock that is off, a key that is not this client's, a code used up);
# not reached: curl's own (no name, no route, a certificate it does not trust)
case $out in 200) ;; 000|"") out="000 $(tr '\n' ' ' < "$err" | cut -c1-160)" ;; no*) ;;
    *) out="$out $(head -c 160 "$resp" | tr -d '\n')" ;; esac
[ "$out" = "$(cat /run/kiwi-client-agent.last 2>/dev/null)" ] || { say "report to $URL: $out"; echo "$out" > /run/kiwi-client-agent.last; }
wg_next() {     # a master's new WireGuard key, announced in the profile (docs/design/rotate-ca-vpn.md): while the master
    # does not answer through its connection for 150 s, the connection takes the other of the two keys (in its own
    # NetworkManager file, its other settings as they are) and comes up again: forward when the master switched, back
    # when it went back. When it names another key than the one it last answered with (a new profile brought the new
    # one), it only comes up again. The control node may be reachable only through that very connection
    local letter addr old new con kf k to now since good
    [ -s "$st/vpn-next" ] || { rm -f "$st"/wgn-*; return 0; }
    [ ! -s "$wst/home" ] || { rm -f "$st"/wgn-silent.*; return 0; }      # (at home it sends the masters nothing: their silence says nothing)
    command -v nmcli >/dev/null 2>&1 || return 0
    while read -r letter addr old new; do
        con=$(cat "$st/vpn.name" 2>/dev/null); [ -n "$con" ] || continue
        case $letter in a) ;; b) con=$con-b ;; *) continue ;; esac
        case $addr in ""|*[!0-9.]*) continue ;; esac
        case "$old$new" in ""|*[!A-Za-z0-9+/=]*) continue ;; esac
        kf=$(nmcli -t -f NAME,FILENAME connection show 2>/dev/null | awk -F: -v n="$con" '$1 == n {print $2; exit}')
        [ -n "$kf" ] && [ -f "$kf" ] || continue
        k=$(sed -n 's/^\[wireguard-peer\.\([A-Za-z0-9+/=]*\)\]$/\1/p' "$kf" | head -n 1)
        [ "$k" = "$old" ] || [ "$k" = "$new" ] || continue
        now=$(date +%%s)
        if ping -c 2 -W 2 -I "$con" "$addr" >/dev/null 2>&1; then echo "$k" > "$st/wgn-good.$letter"; rm -f "$st/wgn-silent.$letter"; continue; fi
        since=$(cat "$st/wgn-silent.$letter" 2>/dev/null)
        case $since in ""|*[!0-9]*) echo "$now" > "$st/wgn-silent.$letter"; continue ;; esac
        [ $((now - since)) -ge 150 ] || continue
        echo "$now" > "$st/wgn-silent.$letter"                  # the next step only after another 150 s
        good=$(cat "$st/wgn-good.$letter" 2>/dev/null)
        if [ -n "$good" ] && [ "$good" != "$k" ]; then
            say "its master at $addr has not answered for 150 s: its VPN connection $con comes up again with the WireGuard key its profile names"
        else
            to=$new; [ "$k" = "$new" ] && to=$old
            sed -i "s|^\[wireguard-peer\.$k\]\$|[wireguard-peer.$to]|" "$kf" && nmcli connection reload >/dev/null 2>&1
            conn_keep "$con" "$letter"
            say "its master at $addr has not answered for 150 s: its VPN connection $con takes the master's other WireGuard key now"
        fi
        nmcli connection up "$con" >/dev/null 2>&1 || say "its VPN connection $con did not come up now: NetworkManager tries again"
    done < "$st/vpn-next"
}
# how it is, for the app on this computer (kiwi-desktop) and anyone who looks: no secret in it
mkdir -p -m 0755 /run/kiwi-client 2>/dev/null
ok=$(sed -n 's/^ok //p' /run/kiwi-client/status 2>/dev/null); [ "$out" = 200 ] && ok=$now
{ echo "name $NAME"; echo "control $URL"; echo "asked $now"; echo "answer $out"; [ -n "$ok" ] && echo "ok $ok"
  grep -v '^kiwi-done ' "$body"; } > /run/kiwi-client/status.new 2>/dev/null && chmod 0644 /run/kiwi-client/status.new \
  && mv -f /run/kiwi-client/status.new /run/kiwi-client/status
joined_over_vpn() {      # its install media's one-time way onto the VPN (kiwi-join) goes, once its own connection leads to the control node
    local con kf=/etc/NetworkManager/system-connections/kiwi-join.nmconnection came
    [ -e "$kf" ] || return 0
    came=$(sed -n 's/^address1=\([0-9.]*\).*/\1/p' "$kf" | head -n 1)
    con=$(cat "$st/vpn.name" 2>/dev/null)
    [ -n "$con" ] && nmcli -t -f NAME connection show --active 2>/dev/null | grep -qx "$con" || return 0
    nmcli connection down kiwi-join >/dev/null 2>&1
    if curl -sS "${lan_opt[@]}" --connect-timeout 5 --max-time 10 --cacert "$d/ca.pem" -o /dev/null "$URL/api/client/ca" 2>/dev/null; then
        nmcli connection delete kiwi-join >/dev/null 2>&1 && echo "$came" > "$st/joined" && say "its one-time way onto the VPN is gone: its own connection $con works"
    else nmcli connection up kiwi-join >/dev/null 2>&1; fi
}
apps_job() {    # its apps, last and apart: a download keeps neither its VPN nor its people nor a report waiting (a desktop on a
    # slow line had no logins for as long as LibreOffice took, 17 Dec 2026). What failed is tried again after ten minutes
    [ -f "$st/apps.want" ] && [ -z "$(find "$st/apps.tried" -mmin -10 2>/dev/null)" ] || return 0
    : > "$st/apps.tried"
    systemd-run --quiet --collect --unit=kiwi-client-apps "$0" apps >/dev/null 2>&1
}
ks_job() {      # a managed computer with the network's file and no kiwi-killswitch, or one too old: installed or updated apart from
    # the report (ks-install). Once an hour while it does not work (10 minutes after it could not fetch kiwi), and its report says why (ks.why)
    # Done is what answered (ks.ok: it stays while root stopped it, whose way out that is) with no installer that did not end well
    # (ks.going, kiwi.going). After a restart in the middle of one at once, not an hour later
    [ "$(cat "$st/kind" 2>/dev/null)" = managed ] && [ -s "$st/ks.json" ] || { rm -f "$st/ks.why" "$st/ks.tried" "$st/ks.going"; return 0; }
    ks_shell yes
    if [ -x /usr/local/sbin/kiwi-killswitchd ] && [ -e "$st/ks.ok" ] && [ ! -e "$st/ks.old" ] && [ ! -e "$st/ks.going" ] && [ ! -e "$st/kiwi.going" ]; then
        rm -f "$st/ks.why"; return 0
    fi
    for g in ks.going kiwi.going; do [ ! -e "$st/$g" ] || [ -s "$st/ks.why" ] || [ "$(cat "$st/$g")" = "$(boot_now)" ] || rm -f "$st/ks.tried"; done
    [ -z "$(find "$st/ks.tried" -mmin -60 2>/dev/null)" ] || return 0
    : > "$st/ks.tried"
    systemd-run --quiet --collect --unit=kiwi-client-killswitch "$0" ks-install >/dev/null 2>&1
}
wg_next
# (not when this report brought a new profile: that one is applied below)
[ "$out" = 200 ] && w=$(sed -n 's/^profile //p' "$resp" | head -n 1) && [ -n "$w" ] && [ "$w" != "$(cat "$st/profile.sum" 2>/dev/null)" ] || follow
# with Auto-connect its watch looks within seconds; this minute's look only when the watch does not run (Auto-connect off)
systemctl is-active -q kiwi-client-watch.service 2>/dev/null || look
joined_over_vpn
if [ "${1:-}" = prove-disk ] && [ "$out" != 200 ]; then echo "The computer could not reach the control node."; exit 1; fi
if [ "$out" = 200 ]; then
    : > "$st/told"
    [ "${#updates[@]}" = 0 ] || rm -f "${updates[@]}"
    retire=$(sed -n 's/^retire //p' "$resp")
    if [ "${KIWI_AGENT_AGAIN:-}" = disk ] && grep -q "^retired $retire " "$body"; then
        :   # This run just delivered the result. Retry at the next regular report.
    elif [[ $retire =~ ^[0-9a-f]{64}$ ]]; then
        result=$( (if flock -n 6; then retire_disk "$retire" "${1:-}"; else echo busy; fi) 6>/run/kiwi-client-disk.lock ) || result=channel
        words=$(disk_words "$result")
        if [ "$result" = done ]; then rm -f "$st/disk.old" "$st/disk.said"
        else disksay "$words"; fi
        [ "${1:-}" != prove-disk ] || { echo "$words"; [ "$result" = done ] || UNPROVED=1; }
        if ! grep -qx "retired $retire $result" "$body"; then
            echo "retired $retire $result" > "$st/disk.result.new" && put "$st/disk.result" && DISK_AGAIN=1
        fi
    else
        [ ! -s "$st/disk.result" ] || rm -f "$st/disk.result" "$st/disk.said"
        if [ -s "$st/disk.old" ] && [ -s "$st/disk.key" ] && grep -qx "disk $(disksum "$st/disk.key")" "$body"; then
            result=$( (if flock -n 6; then retire_own "${1:-}"; else echo busy; fi) 6>/run/kiwi-client-disk.lock ) || result=disk
            if [ "$result" = done ]; then rm -f "$st/disk.old" "$st/disk.said"; else disksay "$(disk_words "$result")"; fi
        fi
        [ "${1:-}" != prove-disk ] || echo "The network has not asked to remove an old disk password."
    fi
    want=$(sed -n 's/^profile //p' "$resp" | head -n 1)
    if [ -n "$want" ] && [ "$want" != "$(cat "$st/profile.sum" 2>/dev/null)" ]; then profile "$want"
    # (every five minutes: what comes after it, a new agent too, has its turn in between)
    elif [ ! -e "$st/unlock.hold" ] && [ -s "$st/unlock.slot" ] && [ -s "$st/unlock.json" ] && [ -z "$(find "$st/unlock.tried" -mmin -5 2>/dev/null)" ] \
            && { [ -s "$st/unlock.before" ] || [ "$(sha256sum < "$st/unlock.json" | cut -d' ' -f1)" != "$(cat "$st/unlock.sum" 2>/dev/null)" ]; }; then
        unlocked "$(cat "$st/unlock.json")"      # a new policy that waited for its rings, or what a power cut left
    elif [ -s "$st/unlock.slot" ] && [ "$(cat "$st/boot.sum" 2>/dev/null)" != "$AWAY_BOOT" ] && [ -z "$(find "$st/boot.tried" -mmin -1440 2>/dev/null)" ]; then
        away_boot on                            # what its boot system needs for its Tang servers, once a slot is there
    elif [ -s "$st/away.json" ] && [ ! -e "$st/boot.failed" ] && [ -s "$st/unlock.slot" ] && [ -z "$(find "$st/away.tried" -mmin -5 2>/dev/null)" ] \
            && ! { [ -s "$st/away.slot" ] && [ "$(sha256sum < "$st/away.json" | cut -d' ' -f1)" = "$(cat "$st/away.sum" 2>/dev/null)" ]; } \
            && [ "$(sha256sum < "$st/away.json" | cut -d' ' -f1)" != "$(cat "$st/away.full" 2>/dev/null)" ]; then
        away "$(cat "$st/away.json")"            # the same, for away from home
    elif [ -e /etc/default/grub.d/kiwi-clevis.cfg ] && [ -z "$(find "$st/grub.tried" -mmin -1440 2>/dev/null)" ]; then
        # bound before agent 76: its kernel argument for the network made a laptop away from home wait more than five minutes for DHCP
        # after its typed LUKS password too. clevis-initramfs asks for an address by itself
        : > "$st/grub.tried"
        if mv -f /etc/default/grub.d/kiwi-clevis.cfg "$st/kiwi-clevis.cfg" && update-grub >/dev/null 2>"$err"; then
            rm -f "$st/kiwi-clevis.cfg" "$st/grub.tried"; say "its boot no longer waits for a network after the LUKS password"
        else
            mv -f "$st/kiwi-clevis.cfg" /etc/default/grub.d/kiwi-clevis.cfg; say "its boot still waits for a network without one: $(tail -n 1 "$err" | cut -c1-120)"
        fi
    elif [ -s "$st/unlock.slot" ] && [ ! -e "$st/kargs.off" ] && command -v rpm-ostree >/dev/null 2>&1 && grep -Eq '(^| )rd\.neednet=1( |$)' /proc/cmdline \
            && [ "$(tr ' ' '\n' < /proc/cmdline | grep '^ip=' | sort -u)" = ip=dhcp ] \
            && [ -z "$(find "$st/kargs.tried" -mmin -1440 2>/dev/null)" ] && image_now && disk_idle; then     # (the two that the agent and its media set)
        image_kargs
    elif [ -s "$st/agent.want" ] && [ "$(tr -cd '0-9' < "$st/agent.want")" -gt "$VERSION" ] 2>/dev/null; then
        renew "$(tr -cd '0-9' < "$st/agent.want")"
    elif [ -s "$st/disk.key" ] && [ -s "$st/unlock.json" ] && [ ! -s "$st/unlock.slot" ] \
            && [ "$(cat "$st/bind.boot" 2>/dev/null)" != "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" ]; then
        disk_network                            # the bind that waited for this start (clevis layered before it)
    fi
    near_said; near_take "$resp"
    orders "$resp"
    roles_again
    # an order ran, or its disk has a new LUKS password: that goes at once, not with the next minute's report (once)
    # A replacement can take three reports: the old password, the new one,
    # then confirmation that the old slot is gone. Bound retries even on error.
    [ -z "${UNPROVED:-}" ] || exit 1
    if [ -n "${DISK_AGAIN:-}" ] && [ "${KIWI_AGENT_AGAIN:-}" != disk ]; then
        case $0 in */kiwi-client-agent) exec 9>&-; KIWI_AGENT_AGAIN=disk exec "$0" ;; esac
    fi
    if { [ -s "$st/told" ] || [ -n "${AGAIN:-}" ]; } && [ -z "${KIWI_AGENT_AGAIN:-}" ]; then
        case $0 in */kiwi-client-agent) exec 9>&-; KIWI_AGENT_AGAIN=1 exec "$0" ;; esac
    fi
fi
apps_job
ks_job
pc_job
'''
SERVICE = ("[Unit]\nDescription=kiwi-server: tell the network's control node how this computer is\n"
           "After=network-online.target\n\n[Service]\nType=oneshot\nExecStart=%s\n" % SCRIPT_PATH)
# A disk that waited for its password for longer than OnBootSec: the first report came at once, before Debian had an address, the next one a
# minute later, and Unlock disk waits for it (lab, 1 Jan 2027). OnActiveSec counts from the system's own start
TIMER = ("[Unit]\nDescription=kiwi-server: report to the control node every minute\n\n[Timer]\nOnBootSec=30s\nOnActiveSec=20s\n"
         "OnUnitActiveSec=1min\nAccuracySec=5s\n\n[Install]\nWantedBy=timers.target\n")
# Auto-connect's watch (backlog 196, 18 Dec 2026): installed with every agent, enabled by its profile (a place on the VPN,
# Auto-connect not off)
WATCH = ("[Unit]\nDescription=kiwi-server: the VPN follows the kill switch's mode and, with Auto-connect, where this computer is\n"
         "After=NetworkManager.service\n\n[Service]\nExecStart=%s watch\nExecStopPost=%s forget\nRestart=always\nRestartSec=10\n\n"
         "[Install]\nWantedBy=multi-user.target\n" % (SCRIPT_PATH, SCRIPT_PATH))
# on stdin what an enrolment brings: "ONE-TIME-KEY PUBLIC-KEY-OF-THE-ANSWERS", never part of a command line; the computer makes its own
# signing key with it (enrolled). Nothing: a newer agent on a computer that is enrolled, which keeps its keys
INSTALL = "set -eu\n" + unitsh.PRELUDE + r'''
for t in curl openssl sha256sum flock ip lsblk base64; do command -v "$t" >/dev/null || { echo "this computer has no $t" >&2; exit 3; }; done
install -d -m 0700 %(dir)s
key=$(cat)
umask 077
if [ -n "$key" ]; then
    printf '%%s' "${key#* }" | kiwi_put %(dir)s/answers.pub 0600
    rm -f %(dir)s/sign.next         # (a pair made for an earlier code: every code makes a new one)
    printf '%%s' "${key%%%% *}" | kiwi_put %(dir)s/first 0600
    lg=/var/lib/kiwi-client-logins
    if [ ! -L "$lg" ] && { [ -f "$lg/removed" ] || [ -f "$lg/moving" ]; }; then
        # Reapply even an unchanged profile. An interrupted removal leaves a snapshot
        # without its hashes so login_before cannot claim the replacement files.
        rm -f /var/lib/kiwi-client/profile.sum
        if [ -f "$lg/removed" ]; then rm -rf "$lg"
        else rm -f "$lg/before" "$lg/active" "$lg/moving"; fi
    fi
fi
if [ -n "$key" ] || ! grep -q '^URL=https://.' %(dir)s/conf 2>/dev/null; then       # (a newer agent keeps the address that took its reports)
    kiwi_put %(dir)s/conf 0600 <<'KIWI_EOF'
URL=%(url)s
NAME=%(name)s
AT="%(at)s"
KIWI_EOF
    rm -f /var/lib/kiwi-client/control.next /var/lib/kiwi-client/control.before
fi
kiwi_put %(dir)s/salt 0600 <<'KIWI_EOF'
%(salt)s
KIWI_EOF
kiwi_put %(dir)s/ca.pem 0600 <<'KIWI_EOF'
%(ca)sKIWI_EOF
kiwi_put %(dir)s/facts.sh 0600 <<'KIWI_FACTS_EOF'
%(facts)s
KIWI_FACTS_EOF
kiwi_sync %(dir)s
umask 022
mkdir -p "$(dirname %(path)s)"
kiwi_put %(path)s 0755 <<'KIWI_EOF'
%(script)sKIWI_EOF
kiwi_sync "$(dirname %(path)s)"
kiwi_unit %(unit)s.service <<'KIWI_EOF'
%(service)sKIWI_EOF
kiwi_unit %(unit)s.timer <<'KIWI_EOF'
%(timer)sKIWI_EOF
kiwi_unit %(watch_unit)s.service <<'KIWI_EOF'
%(watch)sKIWI_EOF
kiwi_reload
kiwi_enable %(unit)s.timer
systemctl restart %(unit)s.timer
systemctl try-restart %(watch_unit)s.service
systemctl start --no-block %(unit)s.service
'''
LEAVE_UNIT = "kiwi-client-leave"


def leave_there(name, url="", ca="", logins=""):
    """For `desktop remove --ssh`, on that computer: its own `leave`, when it says that it is this desktop. "leaves"; "is NAME": another
    one, nothing is touched; "other URL": one of that name in another network; "": no agent of a network there; "old": an agent that
    would take `leave` for a report. In a unit of its own: the SSH connection may come over the VPN that goes with it.
    Another network: it knows neither this one's control page (`url`) nor its CA. One of them alone may have changed while it was off."""
    lines = [c.split()[-2] for c in re.findall("BEGIN CERTIFICATE-+(.*?)-+END", ca, re.S) if len(c.split()) > 1]    # (of its signature)
    if logins == "check":     # Older agents ignore extra arguments to leave. Never probe one by running it.
        action = ("grep -qF -- '--check-logins' %s || { echo legacy; exit 0; }\n"
                  "%s leave --check-logins\n" % (SCRIPT_PATH, SCRIPT_PATH))
    else:
        if logins not in ("", "keep", "remove", "done"):
            raise KiwiError("Choose --logins remove or --logins keep.")
        action = ""
        if logins in ("remove", "done"):
            # The service survives a lost connection. Wait for the agent's receipt before detaching anything.
            command = ("systemd-run --quiet --collect --wait --pipe --unit=%s-logins %s leave --logins remove --only-logins"
                       % (LEAVE_UNIT, SCRIPT_PATH) if logins == "remove" else SCRIPT_PATH + " leave --check-logins")
            action = ("grep -qF -- '--only-logins' %s || { echo old; exit 0; }\n"
                      "reply=$(%s </dev/null) || { [ -z \"$reply\" ] || echo \"$reply\" >&2; exit 1; }\n"
                      "[ \"$reply\" = done ] || { echo 'The agent could not confirm removal of network logins.' >&2; exit 1; }\n"
                      % (SCRIPT_PATH, command))
        action += "systemd-run --quiet --collect --unit=%s %s leave%s || exit\necho leaves\n" % (
            LEAVE_UNIT, SCRIPT_PATH, " --logins keep" if logins == "keep" else " --logins remove" if logins else "")
    return ("is=$(sed -n 's/^NAME=//p' %(dir)s/conf 2>/dev/null | head -n 1); [ -n \"$is\" ] || exit 0\n"
            "[ \"$is\" = %(name)s ] || { echo \"is $is\"; exit 0; }\n"
            "at=$(sed -n 's/^URL=//p' %(dir)s/conf | head -n 1)\n%(same)s"
            "[ -x %(script)s ] && grep -qF '= leave ]' %(script)s 2>/dev/null || { echo old; exit 0; }\n"
            "%(action)s"
            % {"dir": DIR, "name": shlex.quote(name), "script": SCRIPT_PATH, "action": action,
               "same": "[ \"$at\" = %s ] || grep -qsxF %s %s/ca.pem || { echo \"other $at\"; exit 0; }\n" % (
                   shlex.quote(url), " ".join("-e " + shlex.quote(x) for x in lines), DIR) if url and lines else ""})


def names(fleet):
    """The fleet's clients: {name: its block} from `clients:` at the top of the fleet file."""
    raw = (getattr(fleet, "raw", None) or {}).get("clients")
    if raw is None:
        raw = {}            # (`clients:` with nothing behind it yet)
    if not isinstance(raw, dict):
        raise KiwiError("clients: must be a mapping of a name to its settings")
    out = {}
    for n, block in raw.items():
        if not NAME.match(str(n)):
            raise KiwiError("clients: %r is not a plain name (lowercase letters, digits and hyphens)" % n)
        if str(n) in fleet.hosts:
            raise KiwiError("clients: %s is a machine of the network already" % n)
        out[str(n)] = block if isinstance(block, dict) else {}
    return out


SIGNING = ".signing-key/desktop/%s"     # in secrets/pins.json: the public half of a desktop's signing key
ENROL = ".enrol/desktop/%s"             # and the one-time key of its enrolment code, with the time it ends
P256 = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")      # how a P-256 public key begins (DER)
CODE_USED = "this enrolment code is used up, too old or unknown: make a new one on the control page (the desktop's page, Enrolment code)"


def held_sum(key_text):
    """How a desktop's requests name the public key it checks the answers with (answers.py)."""
    return hashlib.sha256(("kiwi-answers\n%s" % key_text).encode()).hexdigest()[:16]


def public_key(text):
    """A signing key's public half as it is kept (one line of base64), or None for anything but a P-256 one."""
    try:
        raw = base64.b64decode((text.decode("ascii") if isinstance(text, bytes) else str(text)).strip(), validate=True)
    except (ValueError, UnicodeDecodeError):
        return None
    return base64.b64encode(raw).decode() if len(raw) == len(P256) + 64 and raw.startswith(P256) else None


def first_signature(one_time, name, public):
    """What signs the first contact after an enrolment code: with the code's one-time key, the public half it registers."""
    return hmac.new(one_time.encode(), ("client-first-key\n%s\n%s" % (name, public)).encode(), hashlib.sha256).hexdigest()


def enrol_begin(fleet, name, until):
    """A one-time key for the desktop that uses its enrolment code now, good until `until`; an earlier one ends."""
    import secrets as pysecrets
    one_time = pysecrets.token_hex(32)

    def begin(pins):
        for k in [k for k, v in pins.items() if k.startswith(ENROL % "") and int(v.split(" ")[0]) < time.time()]:
            del pins[k]
        pins[ENROL % name] = "%d %s" % (until, one_time)
    fleet.change_pins(begin)
    return one_time


def enrol(fleet, name, public, sign, now):
    """The first contact: the public half of the desktop's new signing key takes the place of the one before. None when it is
    kept, also for the same one again (its answer went missing); else why not. The one-time key is used up with it."""
    public, why = public_key(public), []
    if public is None:
        return "that is no signing key"

    def take(pins):
        until, _, one_time = str(pins.get(ENROL % name) or "").partition(" ")
        if pins.get(SIGNING % name) == public:
            return
        good = first_signature(one_time, name, public).encode()
        if not one_time or int(until) < now or not hmac.compare_digest(good, str(sign or "").strip().lower().encode()):
            why.append(CODE_USED)
            return
        pins[SIGNING % name] = public
        del pins[ENROL % name]
    fleet.change_pins(take)
    return why[0] if why else None


def salt(fleet):
    """What the board's id is summed with: one for the network, so the sum means nothing outside it."""
    return fleet.derive_secret("box", "salt", length=16)


def request_text(what, name, when, held, body=None):
    """What a desktop signs (`what`: report, profile, agent): 'client-' first, so it never passes for a machine's; `held`: which
    key it checks the answer with (held_sum)."""
    return "client-%s\n%s\n%s\n%s\n%s" % (what, name, when, held, "-" if body is None else hashlib.sha256(body).hexdigest())


def signed(public, text, sign):
    """Is `sign` (base64) the signature of `text` by the key pair with this public half (public_key)?"""
    try:
        raw = base64.b64decode(str(sign or "").strip(), validate=True)
    except ValueError:
        return False
    if not public or not 8 <= len(raw) <= 80:       # (a P-256 signature: two numbers of up to 33 bytes)
        return False
    with tempfile.TemporaryDirectory(prefix="kiwi-sign-") as d:
        key, sig = os.path.join(d, "key"), os.path.join(d, "sign")
        util.write_text(key, "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n"
                        % "\n".join(public[i:i + 64] for i in range(0, len(public), 64)), 0o600)
        util.write_bytes(sig, raw, 0o600)
        try:
            r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", key, "-signature", sig], input=text.encode(),
                               capture_output=True, timeout=20)
        except FileNotFoundError:
            raise KiwiError("openssl is required to check a desktop's signature")
        except subprocess.TimeoutExpired:
            return False
    return r.returncode == 0


def check(public, what, name, when, held, sign, body=None, now=None):
    """None when the request is this client's and of now; else why not."""
    try:
        t = int(when)
    except (TypeError, ValueError):
        return "no time"
    if abs((now if now is not None else time.time()) - t) > SKEW:
        return "its clock and this one's are more than %d minutes apart" % (SKEW // 60)
    if len(body or b"") > LIMIT:
        return "too big"
    if not signed(public, request_text(what, name, when, held, body), sign):
        return "the signature is not this client's"
    return None


def install_script(fleet, name, url, ca):
    """The script that puts the agent on the computer, run there as root; what an enrolment brings goes on its stdin (INSTALL)."""
    if not url:
        raise KiwiError("the network has no control node: a desktop reports to one")
    if not ca.strip():
        raise KiwiError("the network's CA is not there (secrets/ca/kiwiCA.pem): render or apply once first")
    facts = FACTS % {"version": VERSION}
    script = SCRIPT % {"dir": DIR, "version": VERSION, "cil": CIL}
    return INSTALL % {"dir": DIR, "url": url, "name": name, "at": " ".join(machineagent.addresses(fleet)),
                      "salt": salt(fleet), "ca": ca if ca.endswith("\n") else ca + "\n",
                      "facts": facts, "path": SCRIPT_PATH, "script": script, "unit": UNIT, "service": SERVICE, "timer": TIMER,
                      "watch_unit": WATCH_UNIT, "watch": WATCH}


def clock_off(public, name, when, held, sign, body, now=None):
    """Seconds this client's clock is ahead (or behind, below 0) when its report is its own and refused for its clock
    only; else 0. It was "Away" then, with nothing that said why (the owner, 15 Dec 2026: proper time everywhere)."""
    try:
        off = int(when) - int(now if now is not None else time.time())
    except (TypeError, ValueError):
        return 0
    return off if abs(off) > SKEW and len(body) <= LIMIT \
        and signed(public, request_text("report", name, when, held, body), sign) else 0


def clock_path(folder, name):
    return os.path.join(folder, "clients", name + ".clock")


def enrol_path(folder, name):
    """There while this desktop checks the answers with a key that the network does not have (it was restored from an older network
    backup): the sum of the LUKS password its disk takes, as its last refused report said."""
    return os.path.join(folder, "clients", name + ".enrol")


def enrol_words(row):
    """(words, level, what to do) when only a new enrolment brings a desktop back, for its row on every surface; else None.
    `row`: one of rows()."""
    return ("Enrol it again", "bad", "The network was restored from an older backup. Make an enrolment code; until then the LUKS password "
            "here may not open its disk.") if (row or {}).get("enrol") else None


def clock_words(row):
    """(words, level) when a client's clock needs a look, for its row on every surface; else None. `row`: one of rows()."""
    off = (row or {}).get("clock_off") or 0
    if off:
        m = abs(off) // 60
        long = "%d minutes" % m if m < 120 else "%d hours" % (m // 60) if m < 2880 else "%d days" % (m // 1440)
        return "Clock %s %s" % (long, "ahead" if off > 0 else "behind"), "bad"
    if (row or {}).get("state") == "on" and ((row or {}).get("facts") or {}).get("clock") == "no":
        return "Clock not synchronised", "warn"
    return None


def killswitch_words(row):
    """(words, level, info) when a desktop's kill switch needs a look, for its row on every surface; else None. `row`: one of
    rows(). Its report says it (`killswitch`): none on a managed desktop, a network file it refused, one too old; and, on
    a managed desktop, why its machine agent could not install or update it."""
    said = str(((row or {}).get("facts") or {}).get("killswitch") or "")
    managed = (row or {}).get("kind") == "managed"          # (Enforce again is a managed desktop's)
    what, _sep, why = said.partition(": ")
    if what == "missing":
        if why:
            return ("Kill switch missing: %s" % why, "bad",
                    "Its machine agent could not install kiwi-killswitch and tries again. Nothing keeps its Internet in the VPN.")
        return "Kill switch missing", "bad", "This managed desktop has no kiwi-killswitch: nothing keeps its Internet in the VPN. Its machine agent installs it."
    if said.startswith("refused-open "):
        return ("Kill switch off, it refused the network's file: %s" % said[len("refused-open "):], "bad",
                "Nothing keeps this computer's Internet and DNS in the VPN.")
    if said.startswith("refused-closed "):
        return ("Kill switch refused the network's file: %s" % said[len("refused-closed "):], "bad",
                "The computer is closed: only its VPN gets out. New settings have no effect until the kill switch takes them.")
    if said.startswith("refused "):
        return ("Kill switch refused the network's file: %s" % said[len("refused "):], "bad",
                "The rules of the last good file count. New settings have no effect until the kill switch takes them.")
    if what == "old":
        info = "Its machine agent needs kiwi-killswitch %s or later for the network's policy." % (
            KS_MANAGED if (row or {}).get("kind") == "managed" else KS_NEEDS)
        if why:
            return "Kill switch too old: %s" % why, "warn", info + " It could not update it and tries again."
        return "Kill switch too old", "warn", info
    if said == "stopped":
        return ("Kill switch not running", "bad",
                "Its service was stopped there. " + ("Its agent starts it while its firewall rules are loaded, else Enforce again does."
                                                     if managed else "Its person starts it: sudo systemctl start kiwi-killswitchd"))
    if said.startswith("aside"):          # (since when, by the agent's clock: the rest of the fact, for whoever shows a time)
        return ("Kill switch set aside", "bad",
                "Root ran kiwi-killswitch panic there: nothing protects it. " + (
                    "Enforce again ends that." if managed else "A mode picked in the kill switch ends that."))
    return None


def killswitch_off(row):
    """Whether a desktop's kill switch enforces nothing until somebody acts: set aside by root's panic, or stopped."""
    return str(((row or {}).get("facts") or {}).get("killswitch") or "").startswith(("aside", "stopped"))


def killswitch_aside(row):
    """Since when (epoch seconds, by its own clock) a desktop's kill switch is set aside by root's panic; 0 when it is
    and its report does not say since when; None when it is not."""
    said = str(((row or {}).get("facts") or {}).get("killswitch") or "")
    return int(said.partition(" ")[2] or 0) if said.startswith("aside") else None


TUNNEL_WORDS = {"full": "Full tunnel", "split": "Split tunnel", "off": "Off", "network": "Split tunnel", "own": "A VPN of their own"}


def tunnel_words(row, block):
    """The tunnel in force on a desktop and who sets it, for its page on every surface; "" when its report does not say.
    `row`: one of rows(); `block`: the desktop's in the fleet file."""
    facts = (row or {}).get("facts") or {}
    mode = facts.get("network_mode")
    if not mode:
        return ""
    words, policy = TUNNEL_WORDS[mode], tunnel_shown(block)
    if policy is None:
        return words + ", set by its person"
    if TUNNEL_WORDS[mode] != TUNNEL_WORDS[policy[0]] and not (policy[1] and mode in ("full", "network")):
        # (not what the network set: root's panic there, or settings its profile did not bring yet)
        here = " on the computer itself" if str(facts.get("killswitch") or "").startswith("aside") else ""
        return "%s%s, the network set %s" % (words, here, TUNNEL_WORDS[policy[0]].lower())
    if not policy[1]:
        return words + ", set by the network"
    if facts.get("network_choice"):
        return words + ", its person may change it"
    return words + ", its person may change it after the desktop's next kill switch update" if "network_choice" not in facts \
        else words + ", its person may change it once its profile is applied"


def parse(text):
    """A report's facts: {box, os, os_id, kernel, uptime, hostname, vpn: [(link, address)], route,
    crypt, clevis, updates, agent, exit, exit_via, exit_gateway, auto_connect, killswitch, network_mode, network_choice, ca, wg, next}."""
    out = {"vpn": []}
    seen_ssh = set()

    def plain(v):               # free text without control characters: it is printed as it came, in a terminal too
        return re.sub(r"[\x00-\x1f\x7f-\x9f]", "", v)
    for line in (text or "").splitlines():
        k, _sp, v = line.partition(" ")
        if k in pcboot.REPORT:
            if k in seen_ssh or not re.fullmatch(pcboot.REPORT[k], v):
                out.pop(k, None)
            else:
                out[k] = v
            seen_ssh.add(k)
            continue
        v = v.strip()
        if k == "vpn":
            link, _sp, addr = plain(v).partition(" ")
            out["vpn"].append({"link": link[:32], "address": addr[:64]})
        elif k in ("uptime", "crypt", "clevis") and v.isdigit():
            out[k] = int(v)
        elif k in ("box", "os", "os_id", "kernel", "hostname", "route", "updates", "agent", "profile", "unlock", "kind", "place", "clock", "trust", "joined"):
            out[k] = plain(v)[:200]
        # the sums of the Clevis policies its disk is bound to, for home and for away from home; and the one that found no room (agent 76)
        elif k in ("bound_to", "away_to", "away_full") and re.fullmatch(r"[0-9a-f]{12}", v) or k == "away_boot" and v in ("ready", "next", "image", "none"):
            out[k] = v
        elif k == "chassis" and v == "laptop":     # (agent 68)
            out[k] = v
        elif k == "exit" and v in ("a", "b"):      # two masters: the one that carries its Internet now
            out[k] = v
        elif k == "exit_gateway" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .:()-]{0,79}", v):     # or the node at home (agent 55)
            out[k] = v
        elif k == "auto_connect" and v in ("on", "off"):      # Auto-connect (agent 32)
            out[k] = v
        elif k == "near" and v == "on":           # Auto-connect on: it takes tickets and nodes (agent 55, near.py)
            out[k] = v
        elif k == "home" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", v):      # the node that is the other end of its VPN now (agent 55)
            out[k] = v
        elif k == "killswitch" and (v in ("old", "missing", "stopped")
                                    or re.fullmatch(r"(refused|refused-open|refused-closed|missing:|old:) [ -~]{1,160}|aside( [0-9]{1,12})?", v)):
            # what is wrong with its kill switch (agent 39: old; 40: missing, refused with its reason; 44: stopped, set
            # aside by root's panic and since when; 45: why a managed desktop's agent could not install or update it)
            out[k] = v
        elif k == "network_mode" and v in ("full", "network", "own", "off"):     # the tunnel in force (agent 46)
            out[k] = v
        elif k == "network_choice" and v in ("true", "false"):   # its person may change it (kiwi-killswitch 0.5.0)
            out[k] = v == "true"
        elif k == "exit_via" and re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", v):     # and its address (agent 18)
            out[k] = v
        elif k == "retired" and re.fullmatch(r"[0-9a-f]{64} [a-z]{1,16}", v):
            out[k] = v
        elif k == "disk" and re.fullmatch(r"[0-9a-f]{16}", v):     # which LUKS password its disk takes (agent 27)
            out[k] = v
        elif k in ("ca", "wg", "next"):         # what a rotation waits for (agent 20): fingerprints, WireGuard keys
            out[k] = v.split()[:20]
    return out


def report_path(folder, name):
    return os.path.join(folder, "clients", name + ".txt")


def read_report(path):
    """An update can say something outside UTF-8. Keep the rest of the report readable."""
    return util.read_bytes(path).decode(errors="replace")


def keep(folder, name, body):
    """The report, kept as the client's state: the last one only."""
    path = report_path(folder, name)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    util.write_bytes(path, body, 0o600)


def rows(folder, clients, boxes=None, now=None):
    """[{name, state, seen, facts, box_of, kind}] for the page and `kiwi-server clients`: its last report,
    whether it is of now, and the machine of the fleet whose box it runs on (`boxes`: {sum: name})."""
    now = now if now is not None else time.time()
    out = []

    def kind(name):             # "managed", or "" (its block in the fleet file)
        block = clients.get(name) if isinstance(clients, dict) else None
        return str((block or {}).get("kind") or "") if isinstance(block, dict) else ""
    def off(name):              # its last try, refused for its clock (clock_off), as long as it is of now
        try:
            path = clock_path(folder, name)
            return int(util.read_text(path)) if now - os.path.getmtime(path) <= FRESH else 0
        except (OSError, ValueError):
            return 0

    def refused(name):
        return dict({"clock_off": off(name)} if off(name) else {}, **({"enrol": True} if os.path.exists(enrol_path(folder, name)) else {}))
    for name in sorted(clients):
        path = report_path(folder, name)
        try:
            came = os.path.getmtime(path)
            facts = parse(read_report(path))
        except OSError:
            out.append({"name": name, "state": "never", "seen": None, "facts": {}, "box_of": None, "kind": kind(name),
                        **refused(name)})
            continue
        out.append({"name": name, "state": "on" if now - came <= FRESH else "away", "seen": int(came), "facts": facts,
                    "box_of": (boxes or {}).get(facts.get("box")), "kind": kind(name),
                    **refused(name)})
    return out


def waits_for_unlock(row, asked):
    """Does this computer (a row of rows()) wait for unlock at boot now? `asked`: when a Tang server's machine said last that it asks in
    vain (cli.tang_asked); None: it does not. That holds for three minutes after it asked (facts.py), so one that has reported since,
    or up to one report before, runs."""
    return asked is not None and (row.get("seen") or 0) < asked - 90


def answer_text(what, name, body, nonce=""):
    """The answer for this desktop. Its request signature as nonce ties the answer to this one question."""
    return "client-%s-is\n%s\n%s%s" % (what, name, nonce + "\n" if nonce else "", hashlib.sha256(body).hexdigest())


def order_text(name, oid, what, target, at):
    """What it signs with an order for a client."""
    return "client-order\n%s\n%s\n%s\n%s\n%s" % (name, oid, what, target, at)


def vpn_conf_path(fleet, name):
    """The client's place on the VPN, when it has one: a device of the same name (`client add --vpn`)."""
    return fleet.resolve_path("secrets/devices/%s.conf" % name)


# what a managed desktop's settings offer to tick: apps that Flathub lists as published by their own makers (checked 16 Dec 2026)
APPS = (("org.mozilla.firefox", "Firefox", "Web browser"), ("org.mozilla.thunderbird", "Thunderbird", "Email and calendar"),
        ("org.libreoffice.LibreOffice", "LibreOffice", "Documents, spreadsheets, slides"),
        ("org.onlyoffice.desktopeditors", "ONLYOFFICE", "Documents in Microsoft's formats"),
        ("com.nextcloud.desktopclient.nextcloud", "Nextcloud", "Keeps a folder in step with Nextcloud"),
        ("org.keepassxc.KeePassXC", "KeePassXC", "Passwords in a file"), ("com.bitwarden.desktop", "Bitwarden", "Passwords, works with Vaultwarden"),
        ("org.gnome.SimpleScan", "Document Scanner", "Scans to PDF"), ("org.remmina.Remmina", "Remmina", "Remote desktop, RDP and VNC"),
        ("org.gimp.GIMP", "GIMP", "Photos and images"))


# what a new managed desktop starts with: the image brings a file manager and a store that its people may not use, and no browser to
# open the network's services with (the test drive, 17 Dec 2026). Its settings change it
FIRST_APPS = ("org.mozilla.firefox", "org.libreoffice.LibreOffice")


def app_ids(apps):
    """A managed desktop's Flatpak apps as a list of ids, each checked (a list, or one text with commas, blanks or lines between)."""
    out = []
    for a in (re.split(r"[\s,]+", apps.strip()) if isinstance(apps, str) else apps or []):
        if not a or a in out:
            continue
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,}", str(a)):
            raise KiwiError("apps: %r is not a Flatpak app id (like org.mozilla.firefox)" % a)
        out.append(str(a))
    return out


def managed_of(block, accounts_url):
    """A managed computer's part of its profile: where its people's accounts are, who may log in,
    who gets sudo. None for a personal one, or without the network's accounts."""
    if str((block or {}).get("kind") or "personal") != "managed":
        return None
    if not accounts_url:
        raise KiwiError("a managed desktop needs the network's accounts (the `accounts` app) for its logins")

    def groups(key, default):
        got = block.get(key) or [default]
        got = [got] if isinstance(got, str) else got
        for g in got:
            if not NAME.match(str(g)):
                raise KiwiError("%s: %r is not a plain group name" % (key, g))
        return [str(g) for g in got]
    apps = app_ids(block.get("apps"))
    return {"accounts": accounts_url, "login": groups("login_groups", "computers"), "admins": groups("admin_groups", "admins"),
            "tech": groups("tech_groups", "tech"),
            "apps": apps, "lock": block.get("lock_software", True) is not False,
            "dconf": dconf_files(block)}


# kiwi-killswitch's modes with the network's file (docs/design/clients.md): `full` everything through
# the VPN; `network` only the network, the Internet the computer's own way; every name at the network's
# DNS (its blocklist) in both; `off` none of it
MODES = ("full", "network", "off")
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def tunnel_of(block):
    """(tunnel, choice) of a managed desktop, None on any other (the owner, 22 Dec 2026: an admin sets it for each device,
    and whether its person may change it). `tunnel` in its block: full (unless said) everything through the VPN and out at
    a master, so that everyone has the network's addresses; split only the network; off no VPN. `tunnel_choice`: its person
    may change it between full and split; off unless said."""
    block = block or {}
    if str(block.get("kind") or "") != "managed":
        return None
    tunnel, choice = block.get("tunnel"), block.get("tunnel_choice", False)
    tunnel = "off" if tunnel is False else str(tunnel or "full")        # (a bare `off` is false in YAML)
    if tunnel not in ("full", "split", "off"):
        raise KiwiError("tunnel: one of full, split, off")
    if choice not in (True, False):
        raise KiwiError("tunnel_choice: true or false")
    return tunnel, choice and tunnel != "off"


def tunnel_shown(block):
    """tunnel_of for a page: a value nobody knows (written by hand; `validate` refuses it) shows as the default, so that the
    desktop's Settings can still be opened and saved."""
    try:
        return tunnel_of(block)
    except KiwiError:
        return "full", False


def tunnel_problems(clients):
    """What is wrong with the desktops' `tunnel`, `tunnel_choice` and `lan_allow` in the fleet file, for `validate`: [words]."""
    out = []
    for name, block in clients.items() if isinstance(clients, dict) else ():
        for check in (tunnel_of, lan_allow):
            try:
                check(block if isinstance(block, dict) else {})
            except KiwiError as e:
                out.append("clients.%s.%s" % (name, e))
    return out


def _ks_modes(block, conf_text):
    """(modes, default, locked, choice) of kiwi-killswitch's network file. A person's own computer: every mode is its
    person's to pick, it starts as it was added (`conf_text`, its first VPN config: everything through it or the network
    only). A managed one: the network decides (tunnel_of), locked; with its choice, its person picks between full and
    network and nothing else (`choice`, from kiwi-killswitch 0.5.0 on: an older one takes no notice and stays locked)."""
    block = block or {}
    full = any(re.match(r"\s*AllowedIPs\s*=.*\b0\.0\.0\.0/0", line) for line in conf_text.splitlines())
    managed = tunnel_of(block)
    if managed:
        default = {"split": "network"}.get(managed[0], managed[0])
        return (["full", "network"] if managed[1] else [default]), default, True, managed[1]
    return list(MODES), "full" if full else "network", False, False     # a client added with --full starts with everything


def auto_connect_own(block):
    """Is Auto-connect its person's own choice (the owner, 23 Dec 2026)? On a computer that is not managed; on a managed one where
    the admin allows it, with the tunnel: one permission, `tunnel_choice`. The agent's auto_now says the same."""
    tunnel = tunnel_shown(block)
    return tunnel is None or tunnel[1]


def auto_connect(block):
    """Auto-connect (backlog 196, 18 Dec 2026, the owner: "enabled by default"): the machine agent's watch moves the VPN
    with this computer at once (Wi-Fi, cable, resume, the kill switch's mode), the Internet to the master that answers,
    and checks the network's gateways. On unless the desktop's block says `auto_connect: false`: the agent looks once a
    minute then."""
    return (block or {}).get("auto_connect", True) is not False


# the kiwi-killswitch a desktop's machine agent works with (the script's ks_seen says the same), and what it takes in its
# network file (its docs/network.md and docs/network-masters.md): masters, ranges and resolvers for each master, nodes, devices
# on the LAN, and the file's size. One list over its limit and it refuses the whole file, and
# a computer whose first file is refused is protected by nothing: the file is never written over them
# (killswitch_masters), and the network is told (killswitch_problems). The one place for these numbers
KS_NEEDS = "0.7.0"          # (the nodes in its file: pc-at-home.md)
KS_MANAGED = "0.7.0"        # on a managed desktop, whose agent installs and updates it
KS_MASTERS, KS_RANGES, KS_RESOLVERS, KS_NODES, KS_ALLOW = 8, 64, 8, 256, 64      # (KS_NODES: the agent writes the nodes, ks_text)
KS_BYTES = 256 * 1024


def _conf_lists(text):
    """(ranges, DNS servers) a WireGuard config names, IPv4 only, without the ones for everything (/0)."""
    mesh, dns = [], []
    for line in text.splitlines():
        key, _eq, value = line.partition("=")
        key = key.strip().lower()
        if key == "allowedips":
            mesh += [v.strip() for v in value.split(",") if v.strip() and ":" not in v and not v.strip().endswith("/0")]
        elif key == "dns":
            dns += [v.strip() for v in value.split(",") if v.strip() and ":" not in v]
    return mesh, dns


_SERVER = re.compile(r"^(?=.{1,253}$)(?!.*\.\.)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$")


def _conf_server(text):
    """The DNS name a WireGuard config's master is dialled by (its Endpoint without the port), or "" for an address or none. The kill
    switch looks it up itself while no master has a session (kiwi-killswitch 0.8.0, `server`; backlog 517)."""
    for line in text.splitlines():
        key, _eq, value = line.partition("=")
        if key.strip().lower() == "endpoint":
            host = value.strip().rpartition(":")[0]
            return host if _SERVER.match(host) and not re.fullmatch(r"[0-9.]+", host) else ""
    return ""


def killswitch_masters(network, block, masters):
    """kiwi-killswitch's /etc/kiwi-killswitch/network.json, version 2 (its docs/network-masters.md), for a desktop with a
    place on the VPN: the modes it may use and its default, its masters, what a managed one may reach on the LAN. `masters`: [(name,
    connection, WireGuard config, its VPN subnet)] in the profile's order, the first its group's exit (`prefer`); one or
    two. Each master's ranges are its VPN subnet and those its config routes; one another master has is left out (the
    kill switch takes no range twice), and each master's own VPN subnet is its own before any config names it. A master
    whose VPN subnet lies in another's has no range and is left out (config refuses such a network). Its resolvers are
    the config's, inside its ranges; `server`, the name a master is dialled by, where it is one. No master has domains of its own: each one's DNS answers every name of the network
    with addresses in its own VPN subnet (two-masters.md), so a name tied to one master would go with it; the connections
    carry them (`search`). No LAN is trusted (pc-at-home.md): `gateways` is empty (the kill switch wants the field), and the agent adds the network's
    nodes, whose handshake it may try (ks_text), as it has them from the control node. Never more of anything than the kill
    switch takes (KS_…): the first of each list. None without a master.
    A person's own computer: every mode is its person's to pick, it starts as it was added. A managed one: the network
    decides (tunnel_of), locked; its people change nothing, or between full and split where it lets them."""
    import ipaddress
    masters = list(masters)[:KS_MASTERS]
    if not masters:
        return None
    modes, default, managed, choice = _ks_modes(block, masters[0][2])
    own, taken = [], []
    for _name, _conn, _text, subnet in masters:
        try:
            n = ipaddress.ip_network(str(subnet), strict=False)
        except ValueError:
            n = None
        if n is not None and any(n.overlaps(t) for t in taken):
            n = None
        own.append(n)
        taken += [n] if n is not None else []
    out = []
    for (name, conn, text, _subnet), mine in zip(masters, own):
        if mine is None:
            continue
        mesh, dns = _conf_lists(text)
        nets = [mine]
        for m in mesh:
            try:
                n = ipaddress.ip_network(m, strict=False)
            except ValueError:
                continue
            if len(nets) < KS_RANGES and not any(n.overlaps(t) for t in taken):
                nets.append(n)
                taken.append(n)
        ips = []
        for r in dns:
            try:
                ip = ipaddress.ip_address(r)
            except ValueError:
                continue
            if any(ip in n for n in nets) and str(ip) not in ips and len(ips) < KS_RESOLVERS:
                ips.append(str(ip))
        out.append(dict({"name": name, "vpn": conn, "mesh": [str(n) for n in nets], "dns": ips, "domains": []},
                        **({"server": _conf_server(text)} if _conf_server(text) else {})))
    if not out:
        return None
    allow = lan_allow(block) if managed else []
    return dict({"version": 2, "network": network, "modes": modes, "default": default, "locked": managed, "masters": out,
                 "prefer": out[0]["name"], "gateways": [], "auto_connect": auto_connect(block)}, **({"choice": True} if choice else {}),
                **({"lan_allow": allow} if allow else {}))


def lan_allow(block):
    """What a managed desktop may reach on the LAN with full tunnel, beside WireGuard (`lan_allow` in its block; pc-at-home.md):
    [{name, address, anywhere?}], as the kill switch's file takes it. An address or a network of a private range; counted at
    home alone, unless `anywhere: true`. A KiwiError says what is wrong with it."""
    import ipaddress
    given, out = (block or {}).get("lan_allow") or [], []
    if not isinstance(given, list) or len(given) > KS_ALLOW:
        raise KiwiError("lan_allow: a list of {name, address}, %d at most" % KS_ALLOW)
    for a in given:
        name, address = (str(a.get(k) or "") for k in ("name", "address")) if isinstance(a, dict) else ("", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}", name):
            raise KiwiError("lan_allow: each device needs a name (letters, digits, spaces), like Printer")
        try:
            net = ipaddress.ip_network(address, strict=False)
        except ValueError:
            net = None
        if net is None or net.version != 4 or not any(net.subnet_of(ipaddress.ip_network(n)) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise KiwiError("lan_allow: %s: a private address or network, like 192.168.1.50" % name)
        if a.get("anywhere", False) not in (True, False) or set(a) - {"name", "address", "anywhere"}:
            raise KiwiError("lan_allow: %s: name, address and anywhere (true or false), nothing else" % name)
        out.append(dict({"name": name, "address": address}, **({"anywhere": True} if a.get("anywhere") else {})))
    return out


def gateway_hosts(fleet):
    """[(name, apps, LAN address, moving address)] of every machine, to know the gateway nodes: its apps, or its preset's when it
    names none (a gateway by its preset alone was never listed: kiwi2's mango, 18 Dec 2026)."""
    from . import setup as setupmod
    out, presets = [], {}
    for h in fleet.hosts.values():
        node = h.cfg.get(h.role) or {}
        apps = node.get("modules")
        if not apps:
            preset = node.get("preset") or (fleet.defaults.get(h.role) or {}).get("preset")
            if preset and h.role == "node" and preset not in presets:
                try:
                    presets[preset] = setupmod.preset_modules(preset)
                except (KeyError, OSError, TypeError):
                    presets[preset] = []
            apps = presets.get(preset, []) if h.role == "node" else []
        out.append((h.name, list(apps or []), str((h.cfg.get("network") or {}).get("address") or "").split("/")[0],
                    str((node.get("vip") or {}).get("address") or "").split("/")[0]))
    return out


def killswitch_over(fleet):
    """_over_limits. [] where a setting is written wrong (`vip: 10.0.0.5`): the network's check says that one, and the list
    of its machines, which the page and the app read, goes on."""
    try:
        return _over_limits(fleet)
    except (AttributeError, KeyError, TypeError, ValueError):
        return []


def _over_limits(fleet):
    """What the network has more of than kiwi-killswitch takes in a desktop's file: which list, how many, the limit, as
    [{title, line, info, text}]: a row of Overview on every surface (title, line, info), and `validate`'s sentence (text). The
    file is written all the same, with the first of each (killswitch_masters): never one it would refuse. [] for a network
    without desktops."""
    desks = names(fleet)
    if not desks:
        return []
    out = []

    def over(title, n, what, most, info, text):
        out.append({"title": title, "line": "%d %s, the kill switch takes %d" % (n, what, most), "info": info, "text": text})
    masters = fleet.masters() if hasattr(fleet, "masters") else []
    if len(masters) > KS_MASTERS:
        over("Masters", len(masters), "masters", KS_MASTERS, "A desktop uses the first ones only.",
             "the network has more than %d masters in use, and kiwi-killswitch takes %d in a desktop's file"
             % (KS_MASTERS, KS_MASTERS))
    # what a desktop's own WireGuard config brings (its ranges: the VPN subnet and the linked networks'; its DNS servers): the
    # desktop with the most of each. No config here (no place on the VPN, the store closed): nothing is known of it
    most = {"ranges": (0, ""), "resolvers": (0, "")}
    for name in sorted(desks):
        path = vpn_conf_path(fleet, name)
        for i, m in enumerate(masters[:2] or [None]):
            at = path if not i else "%s@%s.conf" % (path[:-len(".conf")], m.name)
            try:
                mesh, dns = _conf_lists(util.read_text(at))
            except (OSError, ValueError):
                continue
            try:
                mesh = set(mesh) | ({str(fleet.mesh_of(m))} if m is not None else set())
            except (AttributeError, KeyError, TypeError, ValueError):
                mesh = set(mesh)
            for key, got in (("ranges", len(mesh)), ("resolvers", len(set(dns)))):
                most[key] = max(most[key], (got, name))
    for key, title, what, limit, info, left in (
            ("ranges", "Subnets", "subnets", KS_RANGES, "The kill switch knows only the first ones in its WireGuard config.",
             "it knows only the first ones"),
            ("resolvers", "DNS servers", "DNS servers", KS_RESOLVERS, "The kill switch knows only the first ones in its WireGuard config.",
             "it knows only the first ones")):
        n, name = most[key]
        if n > limit:
            over(title, n, what, limit, info, "the desktop %s has %d %s for one master in its WireGuard config, and kiwi-killswitch takes %d: "
                 "%s" % (name, n, what, limit, left))
    return out


def killswitch_problems(fleet):
    """killswitch_over's sentences, for `validate`."""
    return [x["text"] for x in killswitch_over(fleet)]


DCONF_PATH = re.compile(r"^[a-z0-9][a-z0-9.-]*(/[a-zA-Z0-9.-]+)+$")
DCONF_KEY = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def dconf_files(block):
    """(keyfile, locks) for a managed computer's GNOME (dconf's system database `local`), or None:
    `desktop_settings` {path: {key: GVariant text}}, `desktop_locks` [/path/key] its people may not
    change."""
    settings = (block or {}).get("desktop_settings") or {}
    locks = (block or {}).get("desktop_locks") or []
    if not settings and not locks:
        return None
    if not isinstance(settings, dict) or not isinstance(locks, list):
        raise KiwiError("desktop_settings is a mapping of dconf paths, desktop_locks a list of keys")
    out = ["# kiwi-server: this managed desktop's settings (its profile)"]
    for path, keys in sorted(settings.items()):
        if not DCONF_PATH.match(str(path).strip("/")) or not isinstance(keys, dict):
            raise KiwiError("desktop_settings: %r is not a dconf path with its keys (org/gnome/desktop/screensaver)" % path)
        out.append("[%s]" % str(path).strip("/"))
        for key, value in sorted(keys.items()):
            text = str(value).lower() if isinstance(value, bool) else str(value)
            if not DCONF_KEY.match(str(key)) or "\n" in text:
                raise KiwiError("desktop_settings: %s/%s is not a key with a value on one line" % (path, key))
            out.append("%s=%s" % (key, text))
    lock_lines = []
    for lock in locks:
        if not DCONF_PATH.match(str(lock).strip("/")):
            raise KiwiError("desktop_locks: %r is not a dconf key (/org/gnome/desktop/screensaver/lock-enabled)" % lock)
        lock_lines.append("/" + str(lock).strip("/"))
    return "\n".join(out) + "\n", "\n".join(lock_lines) + ("\n" if lock_lines else "")


LUKS_LETTERS = "abcdefghijkmnpqrstuvwx23456789"     # existing disks, including the i
DISK_STEP = ".luks/desktop/%s"
DISK_DOTS = ".luks/dots/%s"     # first step with dots, absent until a new password is actually taken


DISK_AGENT = 27     # the agent that gives its disk a new LUKS password itself (disk_network); older ones keep theirs
RETIRE_AGENT = 75   # Retirement needs proof without the emergency key.


def disk_step(fleet, name):
    """How often this desktop got a new LUKS password (New LUKS password): 0 at first."""
    try:
        return max(0, int(fleet.pins().get(DISK_STEP % name) or 0))
    except (TypeError, ValueError):
        return 0


def disk_password(fleet, name, step=None, first=False):
    """A desktop's LUKS password when the network keeps it (install: disk_key: network, the default).
    The install media set it, the agent binds the rings with it, and it opens the disk at its screen when no ring answers.
    Made from the seed, its name, what tells it from an earlier desktop of that name (config.Fleet.name_mark)
    and how often it got a new one (disk_step): by its name alone, a desktop added under the name of a removed
    one had that one's password (17 Dec 2026). `first`: by its name alone, as agents before 27 have it."""
    parts = (name, "client-disk", "luks") if first else _disk_parts(fleet, name, disk_step(fleet, name) if step is None else step)
    return _disk_text(fleet.derive_secret(*parts), parts[-1])


def _disk_text(derived, key):
    """The last part of the pin identifies the format even after the desktop is gone."""
    raw = hashlib.sha256(derived.encode()).digest()
    if re.fullmatch(r"dots[0-9]+", key.rsplit("/", 1)[-1]):
        return util.typed_password(int.from_bytes(raw, "big"))
    return "".join(LUKS_LETTERS[b % len(LUKS_LETTERS)] for b in raw[:16])


def disk_aside(pins, keys):
    """Kept LUKS passwords (disk_kept) that no disk should need any more: under removed/ with the date, as they are typed."""
    from . import config
    for k in keys:
        config.pin_aside(pins, k, _disk_text(pins.pop(k), k))


def disk_kept(fleet, name):
    """{pin: value}: the password the network wants on its disk now, kept (secrets/pins.json) before it wants another one or
    gets a new seed, until its agent confirms that the old password is gone (Control._has_new)."""
    parts = _disk_parts(fleet, name, disk_step(fleet, name))
    return {"/".join(parts): fleet.derive_secret(*parts)}


def disk_older(fleet, name, disk):
    """The pins of the LUKS passwords that are older than the one with this sum (disk_sum), which a signed report says its disk
    takes: [] for a sum that is none of the network's."""
    step = disk_step(fleet, name)
    has = next((n for n in range(step, -1, -1) if disk_sum(disk_password(fleet, name, n)) == disk), 0)
    return ["/".join(_disk_parts(fleet, name, n)) for n in range(has)]


def _disk_parts(fleet, name, step):
    parts = (name, "client-disk", "luks") + tuple(fleet.name_mark("desktop", name))
    dots = fleet.pins().get(DISK_DOTS % name)
    if dots is not None and step >= int(dots):
        return parts + ("dots%d" % step,)
    return parts + (("n%d" % step,) if step else ())


def disk_sum(password):
    """What its agent reports of the LUKS password its disk takes (agent 27): which one it is, not the password."""
    return hashlib.sha256(("kiwi-disk\n%s" % password).encode()).hexdigest()[:16]


def disk_password_for(fleet, name, agent=None):
    """The LUKS password its profile carries: the network's one, but by its name alone for an agent before 27, which
    would keep a new one without giving it to its disk."""
    return disk_password(fleet, name, first=bool(agent) and agent < DISK_AGENT)


def disk_password_now(fleet, name, facts=None):
    """(the LUKS password that opens its disk as far as the network knows, whether that is the one the network wants on
    it). By its last report: the sum of the one its disk takes (agent 27), else an older agent's by its name alone; no
    report here (the control node started since): the last one confirmed, else the oldest one still kept, else the one
    its install media set. A sum the network does not know (an earlier desktop of that name had the disk): (the network's
    one, False), which its agent gives the disk at its next report."""
    want, facts = disk_password(fleet, name), facts or {}
    before = range(disk_step(fleet, name))
    if facts.get("disk"):
        for pw in [want] + [disk_password(fleet, name, n) for n in before] + [disk_password(fleet, name, first=True)]:
            if disk_sum(pw) == facts["disk"]:
                return pw, pw == want
        return want, False
    kept = fleet.pins() if not facts else {}
    confirmed = kept.get(HAD_DISK % name)
    if confirmed and confirmed != "1":
        # The control node restarted after taking a report and before the
        # agent confirmed removal. The oldest pin might no longer open it.
        return disk_password_now(fleet, name, {"disk": confirmed})
    for n in before:
        if "/".join(_disk_parts(fleet, name, n)) in kept:
            return disk_password(fleet, name, n), False
    agent = str(facts.get("agent") or "")
    if agent.isdigit() and int(agent) < DISK_AGENT:
        first = disk_password(fleet, name, first=True)
        return first, first == want
    return want, True


def disk_added(pins, name):
    """A new desktop, including one added under a name last used before step numbers were cleared on removal."""
    pins.pop(DISK_STEP % name, None)
    pins[DISK_DOTS % name] = "0"


def disk_advance(pins, name, step):
    """Keep the first dotted step together with the new step, for both kinds of rotation."""
    pins.setdefault(DISK_DOTS % name, str(step))
    pins[DISK_STEP % name] = str(step)


def disk_renew(fleet, name):
    """New LUKS password: the next one (disk_step + 1); its agent gives its disk that one, with the one it has."""
    def renew(pins):
        for k, v in disk_kept(fleet, name).items():
            pins.setdefault(k, v)
        disk_advance(pins, name, disk_step(fleet, name) + 1)
    fleet.change_pins(renew)


HAD_DISK = ".had-disk/desktop/%s"        # in secrets/pins.json: its disk takes a LUKS password of the network's (note_disk)


def note_disk(fleet, name):
    """This desktop's disk takes a LUKS password of the network's: with its install media, or its report said so. The note stays
    until the agent confirms removal when the person keeps the password later."""
    pin = HAD_DISK % name
    if pin not in fleet.pins():
        fleet.change_pins(lambda pins: pins.update({pin: "1"}))


def can_retire(facts):
    agent = str(facts.get("agent") or "")
    return agent.isdecimal() and int(agent) >= RETIRE_AGENT


def disk_retirement(fleet, name, facts):
    """(pins, private reply) for this enrolment and rotation. Only a signed report
    of a newer working password permits retiring earlier ones on a network disk."""
    block = names(fleet).get(name)
    if block is None or not can_retire(facts):
        return {}, b""
    pins = fleet.pins()
    network = disk_by_network(block)
    if network:
        if not facts.get("disk") or pins.get(HAD_DISK % name) != facts["disk"]:
            return {}, b""
        candidates = disk_older(fleet, name, facts["disk"])
    elif HAD_DISK % name in pins:
        candidates = ["/".join(_disk_parts(fleet, name, n)) for n in range(disk_step(fleet, name))]
    else:
        return {}, b""
    kept = {k: pins[k] for k in candidates if k in pins}
    if not kept:
        return {}, b""
    current = facts["disk"] if network else "own"
    context = "%s %s %s %s" % (name, pins.get(SIGNING % name), disk_step(fleet, name), current)
    words = [hashlib.sha256(context.encode()).hexdigest(), current] + [_disk_text(v, k) for k, v in kept.items()]
    return kept, " ".join(words).encode()


def disk_waits(fleet, folder=None, now=None, reports=None):
    """One sentence per pending disk. Only a fresh report about these exact pins can explain a wait."""
    pins = fleet.pins()
    desks = names(fleet)
    disks = {k.split("/")[0] for k in pins if k.split("/")[1:2] == ["client-disk"]}
    pending = {n for n in disks & desks.keys() if disk_by_network(desks[n]) or HAD_DISK % n in pins}
    if reports is None:
        reports = rows(folder, pending, now=now) if folder else []
    reports = {r["name"]: r for r in reports}
    waits = {}
    for name in sorted(pending):
        report = reports.get(name) or {}
        facts = report.get("facts") or {}
        if facts and not facts.get("disk") and disk_by_network(desks[name]) and HAD_DISK % name not in pins:
            continue        # (no encrypted disk: also while it is off)
        if report.get("enrol"):
            why = "The computer needs to be enrolled again."
        elif report.get("state") == "away":
            why = "The computer is offline."
        elif not facts:
            why = "The network is waiting for the computer to report."
        else:
            _, body = disk_retirement(fleet, name, facts)
            tag, _, status = (facts.get("retired") or "").partition(" ")
            if not can_retire(facts):
                why = "The computer needs to update its agent."
            elif body and tag == hashlib.sha256(body).hexdigest() and status in DISK_RESULT and status != "done":
                why = DISK_RESULT[status]
            elif not body and disk_by_network(desks[name]):
                why = "The computer needs to confirm its new disk password."
            else:
                why = "The agent is checking how to open the disk."
        waits[name] = why
    return waits


def tang_waits(fleet, reports):
    """{PC: one sentence} for those whose disk is still bound to the Tang key before (`rotate tang`; tangkeys.renewed)."""
    from . import tangkeys
    waits, said = {}, {r["name"]: r for r in reports}
    for name in tangkeys.renewed(fleet):
        r = said.get(name) or {}
        f = r.get("facts") or {}
        waits[name] = ("The computer is offline." if r.get("state") == "away" else "The network is waiting for the computer to report." if not f else
                       "The computer needs to update its agent." if not f.get("bound_to") and not unproved(f) else "Its disk takes the new key within minutes.")
    return waits


def unproved(facts):
    """Was this computer's disk bound by hand, and its Tang servers have not opened it since (agent 76 says `bound_to` only then)?"""
    agent = str(facts.get("agent") or "")
    return facts.get("unlock") == "bound" and not facts.get("bound_to") and agent.isdigit() and int(agent) >= 76


def disk_by_network(block):
    """Does the network keep this desktop's LUKS password (the default), or its person (install: disk_key: own)?"""
    inst = (block or {}).get("install") if isinstance((block or {}).get("install"), dict) else {}
    return inst.get("disk_key", "network") != "own"


def one_address(data):
    """A config with the computer's one address alone (/32), not the /24 its master writes: it has the same address on both
    masters, and two connections with the same /24 would each have a route to it. What went to an address of its own
    group's range could leave through the second master's connection, whose peer does not carry the VPN subnet, and be
    dropped. What each connection carries is its AllowedIPs."""
    return re.sub(rb"(?m)^(\s*Address\s*=\s*[0-9.]+)/\d+", rb"\1/32", data)


def with_range(data, mesh):
    """A config whose AllowedIPs name its master's range too: a connection that sends everything keeps the
    route to its own range while it does not carry the Internet (the other master does, the network's gateway
    on its LAN does, or the kill switch is set to the network only: the agent decides, looked), so the network
    stays reachable and its master can be asked whether it answers."""
    if not mesh:
        return data
    out = []
    for line in data.decode(errors="replace").splitlines():
        m = re.match(r"(\s*AllowedIPs\s*=\s*)(.*)$", line)
        if m and mesh not in [x.strip() for x in m.group(2).split(",")]:
            line = "%s%s, %s" % (m.group(1), mesh, m.group(2).strip())
        out.append(line)
    return ("\n".join(out) + "\n").encode()


def master_address(fleet, master):
    """Where a desktop's own connection reaches a master (cli.master_asked): the first master at its own VPN address, a second
    one at that address's place in its own range. A desktop's agent sends its echoes there (the script's `echoes`), and its tickets
    when it comes home. Through a node at home it asks each at its own VPN address (cli.master_address)."""
    from . import cli
    try:
        return cli.master_asked(fleet, master)
    except (AttributeError, IndexError, KiwiError, ValueError):
        return ""


UNBIND = object()  # None means the policy is unknown.


def policy_bytes(policy):
    """The bytes whose checksum the laptop reports for each binding."""
    import json
    return json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()


def profile(fleet, name, linked=(), unlock=None, managed=None, agent=None, page=None, away=None):
    """The client's profile, as the agent reads it: one fact a line. The network's CA; its VPN (a
    WireGuard config, as NetworkManager imports it) when it has a place on the VPN, with how much
    goes through it: `split` only the network, `full` everything (the config's own AllowedIPs say
    which); every name is asked at the network's DNS in both."""
    from . import answers, away as awaymod, connect as connectmod
    domain = str(fleet.defaults.get("domain") or "home")
    tls = fleet.defaults.get("tls") or {}
    ca_path = os.path.join(fleet.resolve_path(tls.get("ca_dir") or "secrets/ca"), "kiwiCA.pem")
    lines = ["profile 1", "network %s" % re.sub(r"[^a-z0-9-]", "", domain.split(".")[0].lower()),
             "connection %s" % connectmod.connection_name(domain), "agent_version %d" % VERSION] + ["answers_key " + half for half in [answers.public(fleet)] if half]
    if page and page[0]:        # (where the control page is now, with its addresses: agent 49 goes there once it answered)
        lines.append("control " + " ".join([page[0]] + list(page[1])))
    if os.path.isfile(ca_path):
        lines.append("ca " + base64.b64encode(util.read_bytes(ca_path)).decode())
    conf = vpn_conf_path(fleet, name)
    every = fleet.masters() if hasattr(fleet, "masters") else []
    at = lambda m: conf if m is every[0] else "%s@%s.conf" % (conf[:-len(".conf")], m.name)      # noqa: E731
    order = every
    if len(every) > 1 and os.path.isfile(conf) and hasattr(fleet, "exit_order"):
        # its first connection goes to the master its Internet goes through: its group's exit (vpn-server.groups.NAME
        # .exit), else the network's first master; the agent moves the Internet to the other when that one is gone
        from . import access as accessmod
        order = fleet.exit_order(accessmod.device_address(util.read_text(conf), fleet.mesh_of(every[0])), name)
        if not os.path.isfile(at(order[0])):
            order = every           # no place on its exit yet: as before
    first = at(order[0]) if order else conf
    if os.path.isfile(first):
        data = util.read_bytes(first)
        full = any(re.match(r"\s*AllowedIPs\s*=.*\b0\.0\.0\.0/0", line) for line in data.decode(errors="replace").splitlines())
        policy = tunnel_of(names(fleet).get(name))      # (managed: the network's, whatever its config was made with)
        if order:
            data = with_range(data, fleet.mesh_of(order[0]))
        if len(every) > 1:
            data = one_address(data)
        lines += ["vpn " + base64.b64encode(data).decode(), "vpn_mode " + (policy[0] if policy else "full" if full else "split"),
                  "search " + ",".join(["~" + domain] + ["~" + d for d in sorted(set(linked)) if d and d != domain])]
    if len(every) > 1:          # the second master in use: its own connection (docs/design/two-masters.md)
        conf_b = at(order[1])
        if os.path.isfile(conf_b):
            lines.append("vpn_b " + base64.b64encode(one_address(with_range(util.read_bytes(conf_b), fleet.mesh_of(order[1])))).decode())
    # a master's new WireGuard key, announced (docs/design/rotate-ca-vpn.md): its connection (a: the first, b: the
    # second) takes it by itself when that master stays silent
    if os.path.isfile(first):
        from . import rotate as rotatemod
        try:
            under = rotatemod.wireguard_under_way(fleet)
        except (OSError, ValueError, AttributeError):
            under = {}
        for letter, m in zip("ab", list(order)[:2]):
            e = under.get(m.name)
            if e:       # (the master where this computer's connection reaches it: a second master in its own range)
                lines.append("vpn_next %s %s %s %s" % (letter, master_address(fleet, m) or e["address"], e["old"], e["new"]))
    if os.path.isfile(first):
        # its masters (a: `vpn`, b: `vpn_b`) with their resolvers, and
        # kiwi-killswitch's network file (version 2; backlog 196, 18 Dec 2026): the agent keeps the masters' connections,
        # the kill switch protects. With one master as with two (22 Dec 2026)
        import json
        block = names(fleet).get(name) or {}
        net = re.sub(r"[^a-z0-9-]", "", domain.split(".")[0].lower())
        conn = connectmod.connection_name(domain)
        mine = [m for m in list(order)[:2] if os.path.isfile(at(m))]
        if mine:
            texts = [with_range(util.read_bytes(at(m)), fleet.mesh_of(m)).decode(errors="replace") for m in mine]
            policy = killswitch_masters(net, block, [(m.name, conn + ("-b" if i else ""), t, fleet.mesh_of(m))
                                                    for i, (m, t) in enumerate(zip(mine, texts))])
            from . import cli
            at_vpn = {m.name: (master_address(fleet, m), cli.master_address(fleet, m)) for m in mine}
            for letter, m in zip("ab", policy["masters"]):
                # (the network's domain: the agent asks each master's DNS server whether it stops in a moment, `leaves`;
                # where the agent's echoes go, `echoes`; and its own VPN address, where a node at home reaches it too)
                lines.append(" ".join(["master", letter, m["name"], ",".join(m["dns"]) or "-", domain] + [a or "-" for a in at_vpn[m["name"]]]))
            lines.append("killswitch " + base64.b64encode(json.dumps(policy, sort_keys=True).encode()).decode())
            if len(policy["masters"]) < len(mine):      # (a master the file leaves out: no connection to it either)
                lines = [x for x in lines if not x.startswith(("vpn_b ", "vpn_next b "))]
            if not auto_connect(block):
                lines.append("auto_connect off")
    if managed:         # a managed computer: logins with the network's accounts, sudo for its admins
        lines += ["kind managed", "accounts " + managed["accounts"], "login_groups " + ",".join(managed["login"]),
                  "admin_groups " + ",".join(managed["admins"]), "tech_groups " + ",".join(managed.get("tech") or ["tech"]),
                  "lock_software " + ("yes" if managed.get("lock", True) else "no")]
        if managed.get("apps"):
            lines.append("apps " + ",".join(managed["apps"]))
        if managed.get("dconf"):
            keyfile, locks = managed["dconf"]
            lines += ["dconf " + base64.b64encode(keyfile.encode()).decode(), "dconf_locks " + base64.b64encode(locks.encode()).decode()]
    if unlock is UNBIND:
        lines.append("unbind yes")
    elif unlock:        # its disk's policy (unlock_tree): kept bound by the agent once a person bound it
        lines.append("unlock " + base64.b64encode(policy_bytes(unlock)).decode())
    if away is UNBIND:  # the same for away from home, a slot of its own (away.policy; agent 76)
        lines.append("unbind_away yes")
    elif away and unlock and unlock is not UNBIND:
        lines.append("unlock_away " + base64.b64encode(policy_bytes(away)).decode())
        if awaymod.setting(names(fleet).get(name) or {}) == "automatic":        # (then a new key there is proven before the one before it goes)
            lines.append("away_automatic yes")
    if disk_by_network(names(fleet).get(name) or {}):
        # its LUKS password, which the network keeps: the agent binds the rings with it, so nobody types anything
        lines.append("disk_password " + disk_password_for(fleet, name, agent))
    return ("\n".join(lines) + "\n").encode()


def join_script(fleet, name, url, ca, one_time):
    """The install script for a computer that joins by a one-time code, with that code's one-time key (enrol_begin) in it: it
    goes through the pipe into `sudo sh` and lies on no disk. The computer makes its signing key itself."""
    from . import answers
    brings = "%s %s" % (one_time, answers.public(fleet))
    if not re.fullmatch(r"[A-Za-z0-9]+ [A-Za-z0-9+/]+=*", brings):
        raise KiwiError("the control node has no key for its answers to desktops yet")
    script = install_script(fleet, name, url, ca)
    return script.replace("key=$(cat)\n", "key='%s'\n" % brings, 1)


# ---- the join code: what a person types (or pastes) into Kiwi Agent, instead of a command -------
# Twenty-five characters in five groups (125 bits, made by the control node, one use). The code proves
# the control page to the computer: the page's answer carries the network's CA and a sum of it made
# with the code, which only the two of them know. So the code needs no CA in it, and stays short.
CODE_LETTERS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"      # no I, L, O, U: none is taken for another


def new_code():
    """A new join code, as it is shown: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX."""
    import secrets as pysecrets
    raw = "".join(pysecrets.choice(CODE_LETTERS) for _ in range(25))
    return "-".join(raw[i:i + 5] for i in range(0, 25, 5))


def plain_code(text):
    """A join code as it is kept and compared (25 characters, no dashes), however it was typed: lower
    case, spaces, O for 0, I or L for 1. None for anything that is not one."""
    t = re.sub(r"[\s-]", "", str(text or "")).upper().replace("O", "0").replace("I", "1").replace("L", "1")
    return t if len(t) == 25 and all(c in CODE_LETTERS for c in t) else None


def code_id(code):
    """What a computer asks the control page with before it trusts it: not the code, a sum of it."""
    return hashlib.sha256(b"kiwi-join-id\n" + plain_code(code).encode()).hexdigest()[:32]


def code_mac(code, ca_pem):
    """The sum that proves a CA to the holder of the code: HMAC-SHA256 of the CA with the code as key."""
    ca = ca_pem.encode() if isinstance(ca_pem, str) else ca_pem
    return hmac.new(plain_code(code).encode(), b"kiwi-join-ca\n" + ca, hashlib.sha256).hexdigest()


def join_code(url, code):
    """What the page and the app show: the control page's name and the code, one line to copy."""
    return "%s/%s" % (re.sub(r"^https?://", "", str(url).rstrip("/")), code)


def join_link(url, code, ca_pem):
    """The short form for Kiwi Agent (and `kiwi-agent join`): the join address, and after `#ca=` the
    SHA-256 of the network's CA. The app fetches the CA from the control page, checks it against that
    sum, and fetches the agent with it."""
    return "%s/api/client/join/%s#ca=%s" % (url, code, hashlib.sha256(ca_pem.encode() if isinstance(ca_pem, str) else ca_pem).hexdigest())


def join_command(url, code, ca_b64):
    """The one command a person runs on the computer: the network's CA travels with it, so the
    download is checked against it; then the script, as root."""
    # the script (with the key) only in a variable and the pipe; a code used up says why, and fails
    return ("c=$(mktemp); echo %s | base64 -d > \"$c\"; s=$(curl -sS --fail-with-body --cacert \"$c\" %s/api/client/join/%s); "
            "r=$?; rm -f \"$c\"; if [ $r = 0 ]; then printf '%%s\\n' \"$s\" | sudo sh; else printf '%%s\\n' \"$s\" >&2; false; fi"
            % (ca_b64, url, code))


def unlock_tree(name, block, servers, adv):
    """The clevis policy of a client's disk (docs/design/unlock.md, PCs): every Tang server it names (or `threshold` of them),
    each with the PC's own key there, and where more than one is required its emergency key on any one of them. When they
    answer for it is At boot's, the Tang servers' folder (tangkeys.py), not the disk's. None without rings.
    `servers`: unlock.ring_servers; `adv(server, ring, key)`: the advertisement of that key (tangkeys.advs). A computer finds
    a ring at boot at its machine's fixed address at home, one on the master at the master's public address, or where
    `unlock.via` says."""
    import json
    from . import config, unlock as unlockmod
    u = config.disk_unlock((block or {}).get("unlock") or {})
    rings = [str(r) for r in (u.get("rings") or [])]
    if not rings:
        return None
    via = u.get("via") or {}

    def pin(ring, key=name):
        if ring not in servers:
            raise KiwiError("%s: no machine of this network runs the Tang server %s (the `tang` app's Tang servers)" % (name, ring))
        server, port = servers[ring]
        if isinstance(server, unlockmod.OperatorRing):
            raise KiwiError("%s: a desktop unlocks with the network's Tang servers, not with the controller Tang server" % name)
        lan = unlockmod._lan(server)
        if via.get(ring):
            where = str(via[ring])
        elif lan and unlockmod._site(server) == str(u.get("site") or "home"):
            where = "http://%s:%d" % (util.bracketed(lan.ip), port)
        elif "vpn-server" in (getattr(server, "modules", None) or []) and \
                ((server.module_settings or {}).get("vpn-server") or {}).get("wg_host"):
            # one on the master: at its public address, as for a machine at another site (unlock.url). Its port answers
            # only the addresses that the network's own computers last connected from
            where = "http://%s:%d" % (util.bracketed(server.module_settings["vpn-server"]["wg_host"]), port)
        else:
            raise KiwiError("%s: the Tang server %s is on %s, which has no static IP address on site: unlock.via says where "
                            "the desktop finds it at boot" % (name, ring, server.name))
        return {"url": where, "adv": json.loads(adv(server, ring, key))}
    t = int(u.get("threshold") or len(rings))
    if not 1 <= t <= len(rings):
        raise KiwiError("%s: unlock.threshold is between 1 and %d, its Tang servers" % (name, len(rings)))
    main = [pin(r) for r in rings]
    return unlockmod.tree_of(main, t, [pin(r, name + ".now") for r in rings] if t > 1 and len(rings) > 1 else None)
