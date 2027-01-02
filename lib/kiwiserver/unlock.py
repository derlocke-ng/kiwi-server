"""A machine's disk, opened at boot by its Tang rings.

The host's `unlock:` block names the rings, the `tang` module on another host serves
them, and this binds the disk with Clevis after the role has run. The key a person can
type stays in its own keyslot: a ring that is gone costs a console, not the disk.

The thumbprint comes from the ring's host over SSH, so the machine being bound does not
have to trust whatever answered at that address. Design: docs/design/control-plane.md,
Unlock.
"""
import atexit
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
import urllib.parse

from . import targets as systems
from . import atrest, bootopen, bootrelay, fleetstate, luks, remote, selfunlock, unitsh, util  # noqa: F401
from .targets._boot import CONNECTED as _CONNECTED
from .targets.coreos import boot as _dracut
from .targets.debian import boot as _initramfs
# Keep the existing script and helper imports for installers, callers and boot drills.
from .targets.debian.boot import DEVICE as _DEVICE, PQ_DROPBEAR, _ip_setting, dropbear_conf, pq_kex  # noqa: F401
from .targets.debian.initramfs import (BOOT_IMAGES, BOOT_LOCK, BOOT_SEEN, DEBIAN_PACKAGES, IMAGE_WHY, LOCK_CONF,  # noqa: F401
                                       LOCK_CONF_PATH, LOOPBACK_HOOK, LOOPBACK_PATH, NOT_LOOKED, PREPARE_DEBIAN,
                                       PREPARE_DROPBEAR, REMOVE_DROPBEAR, SUM_HOOK, SUM_HOOK_PATH, images_said)
from .targets.coreos.boot import (BOOT_NETWORK_COREOS, BOOT_UNLOCK, GIVEN, NEXT_DEPLOYMENT, OSTREE_WAITS,  # noqa: F401
                                  PREPARE_DRACUT_SSHD, REMOVE_DRACUT_SSHD, RING_TIMEOUT_FILES, RING_TIMEOUTS_COREOS,
                                  boot_network_kargs)
from .targets.armbian.grow import GROW_SCRIPT, grow  # noqa: F401
from .targets.coreos.slots import ADD_KEY_SCRIPT, DROP_TPM_SCRIPT, _coreos_key, drop_standin  # noqa: F401
from .util import KiwiError

# stdin: the disk's key, what it opened the last time (luks.known_opens, may be empty). stdout:
# `device DEV`, `header SUM` and what is bound to it, or none; several DEV...: its system is on more than one (atrest.OWN_DISKS).
LIST_SCRIPT = luks._PRELUDE + atrest.OWN_DISKS + r'''
IFS= read -r key; IFS= read -r known
printf %s "$key" > "$d/key"
''' + luks.HEADSUM + selfunlock.BINDINGS + r'''
own_disk
if still; then echo "device $dev"; echo "header $ksum"
elif cryptsetup open --test-passphrase --key-file="$d/key" "$dev" >/dev/null 2>&1; then echo "device $dev"; echo "header $(headsum "$dev")"
else echo none; exit 0; fi
bindings "$dev"
# the keys each Clevis binding is made with: its token, public (the advertisements it was bound to), one a line (_bound_keys)
cryptsetup luksDump "$dev" 2>/dev/null </dev/null | sed -n '/^Tokens:/,/^Digests:/s/^  \([0-9][0-9]*\): clevis$/\1/p' | while read -r t; do
    printf 'token %s\n' "$(cryptsetup token export --token-id "$t" "$dev" 2>/dev/null </dev/null | tr -d '\n')"
done
exit 0
'''

# One proof for existing, new and replacement bindings: the slot gives its key, and not only by its emergency key (luks.TANG_ROOM,
# required_open). The password stays on the machine.
_PROVE_SLOT = luks._PRELUDE + r'''
opens_slot() {
    [ -n "$2" ] && timeout 40 clevis luks pass -d "$1" -s "$2" </dev/null > "$d/said" 2>/dev/null \
        && tail -n 1 "$d/said" > "$d/new" && [ -s "$d/new" ] \
        && cryptsetup open --test-passphrase --key-slot "$2" --key-file="$d/new" "$1" >/dev/null 2>&1 && required_open "$1" "$2"
}
'''
VERIFY_SCRIPT = _PROVE_SLOT + luks.TANG_ROOM + r'''
IFS= read -r dev; IFS= read -r slot
opens_slot "$dev" "$slot" && echo "proven $slot"
exit 0
'''

# Did a Tang server open its disk at this start, by the binding it still has? The running system proves less: it may reach over the VPN or a
# later LAN what its boot system never can (ChatGPT's look, 30 Dec 2026). Clevis's word as bootopen.py has it. Not when its TPM did or could
# have (Self-unlock), and not after a new binding: "tang" and the seconds since it started, or nothing. Clevis does not say which part of the
# binding it was: with an emergency key the Tang servers say whether that one could answer since then (_proven).
OPENED_BY_TANG = r'''
[ ! -e /run/kiwi-server/bound-anew ] && [ ! -s SELF_STARTED ] || exit 0
t="tang $(cut -d. -f1 /proc/uptime)"
if [ -s OPENED ]; then grep -qxE '[0-9]+([.][0-9]+)?' OPENED && echo "$t"
elif journalctl -b -q --no-pager -o cat _RUNTIME_SCOPE=initrd _UID=0 _SYSTEMD_UNIT=clevis-luks-askpass.service 2>/dev/null | grep -q '^Unlocked /dev/'; then echo "$t"; fi
exit 0
'''.replace("SELF_STARTED", selfunlock.STARTED).replace("OPENED", bootopen.OPENED)

# stdin: the disk's key, device, Clevis tree, old slots, proof mode, then a smaller tree, "keep" or nothing.
# Always prove a replacement. "prove" checks a first binding too.
# 3: proof failed, 4: no room. A good single route can stay in either case.
BIND_SCRIPT = _PROVE_SLOT + luks.TANG_ROOM + r'''
IFS= read -r key; IFS= read -r dev; IFS= read -r tree; IFS= read -r old; IFS= read -r mode; IFS= read -r fallback || fallback=
printf %s "$key" > "$d/key"
slots() { clevis luks list -d "$1" </dev/null | sed -n 's/^\([0-9]*\): sss .*/\1/p' | tr '\n' ' '; }
fits() {
    tang_fits "$1" "$2" && return 0
    [ $? = 4 ] || no "$unknown_room" 1
    return 1
}
fit() {
    took=$tree
    if ! fits "$1" "$tree"; then
        [ -n "$fallback" ] && [ "$fallback" != keep ] || return 1
        took=$fallback
        fits "$1" "$took" || return 1
    fi
    clevis luks bind -y -k "$d/key" -d "$1" sss "$took" </dev/null || no "The new binding could not be added." 1
}
proven() { # DEVICE KNOWN: the slot that is not among KNOWN gives a key for exactly that slot
    new=$(new_sss_slot "$1" "$2")
    opens_slot "$1" "$new"
}
no() {
    if [ -n "$old" ]; then echo "$1 The old binding stays." >&2; else echo "$1" >&2; fi
    exit "$2"
}
# this start was not opened by the binding that is there from now on (OPENED_BY_TANG)
anew() { mkdir -p /run/kiwi-server && : > /run/kiwi-server/bound-anew; rm -f /var/lib/kiwi-server/engine/rings.way; }
before=$(slots "$dev")
if fit "$dev"; then
    anew
    if [ -n "$old" ] || [ "$mode" = prove ]; then
        if proven "$dev" "$before $old"; then
            echo "proven $new"
        elif [ -n "$old" ]; then
            [ -z "$new" ] || clevis luks unbind -f -d "$dev" -s "$new" </dev/null >/dev/null 2>&1
            no "The new binding did not open the disk from here." 3
        fi
    fi
    for s in $old; do clevis luks unbind -f -d "$dev" -s "$s" || exit 1; done
else
    # A small header can sometimes hold both keyslots but just one token.
    # Free only that token on a copy in RAM. The new slot must be free on both.
    [ -n "$old" ] && [ "$fallback" != keep ] || no "$no_room" 4
    cryptsetup luksHeaderBackup "$dev" --header-backup-file "$d/header" >/dev/null 2>&1 || no "$unknown_room" 1
    chmod u+w "$d/header" || no "$unknown_room" 1
    dump=$(LC_ALL=C cryptsetup luksDump "$d/header") || no "$unknown_room" 1
    token_for() {
        printf '%s\n' "$1" | awk -v slot="$2" '/^Tokens:/ {t=1} /^Digests:/ {t=0}
            t && /^  [0-9]+:/ {id=$1; sub(":", "", id); kind=$2}
            t && $1=="Keyslot:" {refs[id]++; if ($2==slot) {n++; if (kind=="clevis") found=id}}
            END {if (n==1 && refs[found]==1) print found}'
    }
    # (two old ones, left by a renewal that was cut off: both tokens go on the copy, and the first gives its place)
    ids=
    for s in $old; do
        one=$(token_for "$dump" "$s")
        case $one in ''|*[!0-9]*) no "$no_room" 4 ;; esac
        cryptsetup token remove --token-id "$one" "$d/header" || no "$unknown_room" 1
        ids="$ids $one"
    done
    ids=${ids# }; id=${ids%% *}; first=${old%% *}
    known="$before $old"; whole=
    if ! fits "$d/header" "$tree"; then     # (full to the brim: the old key slot has to go first as well)
        whole=1
        for s in $old; do cryptsetup luksKillSlot --batch-mode --key-file="$d/key" "$d/header" "$s" || no "$unknown_room" 1; done
        known=$(slots "$d/header")
    fi
    fit "$d/header" || no "$no_room" 4
    proven "$d/header" "$known" || no "The new binding did not open the disk from here." 3
    next=$(token_for "$(LC_ALL=C cryptsetup luksDump "$d/header")" "$new")
    [ -n "$next" ] || no "$unknown_room" 1
    cryptsetup token export --token-id "$next" "$d/header" > "$d/token" || no "$unknown_room" 1

    rm -f "$d/header"

    # Install exactly the key and token that passed. The first old one opens the disk until the new token takes its
    # place in one metadata update. Tried on a second copy first: only a header without room for that goes the other way.
    others=; for s in $old; do [ "$s" = "$first" ] || others="$others $s"; done
    add() { cryptsetup luksAddKey --batch-mode --key-file="$d/key" --key-slot "$new" --pbkdf pbkdf2 --pbkdf-force-iterations 1000 "$1" "$d/new" &&
        cryptsetup open --test-passphrase --key-slot "$new" --key-file="$d/new" "$1" >/dev/null 2>&1; }
    kill_slots() { local at=$1 s; shift; for s; do cryptsetup luksKillSlot --batch-mode --key-file="$d/key" "$at" "$s" || return 1; done; }
    drop_tokens() { local at=$1 t; shift; for t; do cryptsetup token remove --token-id "$t" "$at" || return 1; done; }
    swap() {
        for one in $ids; do [ "$one" = "$id" ] || drop_tokens "$1" "$one" || return 1; done
        kill_slots "$1" $others && add "$1" && cryptsetup token import --token-id "$id" --token-replace "$1" < "$d/token"
    }
    if [ -z "$whole" ]; then
        { cryptsetup luksHeaderBackup "$dev" --header-backup-file "$d/try" && chmod u+w "$d/try"; } >/dev/null 2>&1 || no "$unknown_room" 1
        swap "$d/try" 2>/dev/null || whole=1
        rm -f "$d/try"
    fi
    [ "$dump" = "$(LC_ALL=C cryptsetup luksDump "$dev")" ] || no "The disk changed during the check." 1
    alone() { echo "The disk opens only with its LUKS password now. Run Apply again." >&2; exit 1; }
    if [ -n "$whole" ]; then
        # The old ones before the new one: seconds in which the LUKS password opens the disk. All of it has worked on the copy.
        trap '' HUP PIPE        # (a lost connection does not end it between the two)
        anew; drop_tokens "$dev" $ids && kill_slots "$dev" $old && add "$dev" && cryptsetup token import --token-id "$id" "$dev" < "$d/token" || alone
    elif anew; ! swap "$dev"; then
        if [ "$(token_for "$(LC_ALL=C cryptsetup luksDump "$dev")" "$first")" = "$id" ]; then
            kill_slots "$dev" "$new" 2>/dev/null
            no "The new binding could not be added." 1
        fi
        echo "The disk could not confirm the new binding. Both key slots were kept." >&2
        exit 1
    fi
    if ! cryptsetup token export --token-id "$id" "$dev" > "$d/check" || [ "$(cat "$d/token")" != "$(cat "$d/check")" ]; then
        [ -z "$whole" ] || alone
        echo "The disk could not confirm the new binding. Both key slots were kept." >&2
        exit 1
    fi
    [ -n "$whole" ] || kill_slots "$dev" "$first" || exit 1
    echo "proven $new"
fi
[ "$took" = "$tree" ] || echo "one way only"
'''


# A machine whose disk opens through unlock rings must not restart by itself while too few
# of them answer: it would wait at boot, locked, until someone comes (seen for real: a
# machine restarted for a kernel update in the night its only ring's machine was being
# installed anew). The update reboots ask this first. Exit 0: go ahead.
RINGS_ANSWER_PATH = "/usr/local/sbin/kiwi-rings-answer"
# Both guards below (a disk with Tang servers, one with its LUKS password only) ask this first: did the control node say in the
# last five minutes that it opens this disk at boot? It says so with the answer to each of the machine's reports, signed
# (machineagent.py, opener_take; Control.opens_line)
OPENER = r'''opener=${KIWI_OPENER:-/run/kiwi-server/opener}
opener_there() {
    at=$(head -c 20 "$opener" 2>/dev/null | tr -cd 0-9); now=$(date +%s)
    [ -n "$at" ] && [ $((now - at)) -le 300 ] && [ $((at - now)) -le 120 ]
}
'''
RINGS_ANSWER = r'''#!/bin/sh
# kiwi-server: can the unlock rings of this machine's disks open them right now?
# 0: yes, or no disk that opens at its boot does so through a ring (somebody's own LUKS disks here do not count). 1: one cannot; a restart would leave it waiting locked.
# Proved where clevis can: its rings give the disk's key now (clevis luks pass, the key thrown away at once). A Tang
# server that only answers proved nothing: one that made new keys after a power cut answers and opens nothing (the
# research of 13 Dec 2026). Without clevis-luks-pass: as before, enough of them answer.
# A Tang server someone forwards to it at boot (its address is this machine itself) cannot be asked from here: the control
# node forwards it, and says with every report's answer that it would do so now (machineagent.py, opener_take). One that
# said so in the last five minutes is there.
# Self-unlock is on (selfunlock.py): the disk its TPM opens at the next restart is not asked, every other one is. With
# Self-unlock for updates the window's restart has it turned on first and asks this again, so an ExecCondition (the one with
# an argument) lets it through.
# An argument: for that many seconds it keeps asking, every 30 s, before it says no. The update window's restart asks
# so: a Tang server whose own machine restarts in the same window is back in minutes, and the restart waited a week.
KIWI_OPENER_THERE
KIWI_OWN_DISKS
KIWI_REQUIRED_OPEN
if [ "${2:-}" = window ] && SELF_SWITCH; then exit 0; fi
check() {
self=$(SELF_READY) || self=
for disk in $(boot_disks); do
    [ "$disk" != "$(readlink -f "${self:-/}")" ] || continue
    list=$(clevis luks list -d "$disk" 2>/dev/null) || echo "The disk bindings could not be checked." >&2
    list=$(printf '%s\n' "$list" | grep tang) || continue
    fine=0
    for slot in $(printf '%s\n' "$list" | cut -d: -f1); do
        if command -v clevis-luks-pass >/dev/null 2>&1; then
            timeout 40 clevis luks pass -d "$disk" -s "$slot" >/dev/null 2>&1 || continue
            if required_open "$disk" "$slot"; then fine=1; break
            elif [ "$?" = 2 ]; then
                echo "The required Tang servers could not be checked separately. Clevis returned the disk key." >&2
                fine=1; break
            fi
            fine=failed    # A forwarded server cannot override a failed proof.
        else
            line=$(printf '%s\n' "$list" | grep "^$slot:")
            # The emergency key and the ways through the masters have t=1. The largest t is Required.
            # Some versions list only the emergency tree. Without Required a restart has to wait.
            need=$(printf '%s' "$line" | grep -o '"t":[0-9]*' | cut -d: -f2 | sort -rn | head -n 1)
            case $line in *'"sss"'*) [ "${need:-1}" -gt 1 ] || continue ;; esac
            # One line per child of the Required policy. A nested child lists alternative routes.
            ok=$(printf '%s' "$line" | grep -Eo '[{}]|"t":[0-9]+|"url":"[^"]*"' | awk '
                /^{/ { parent[++n]=node; node=n }
                /^}/ { node=parent[node] }
                /^"t"/ && substr($0,5)+0 > 1 { main=node }
                /^"url"/ { url[node]=substr($0,8,length($0)-8) }
                END {
                    for (i in url) {
                        policy=parent[parent[i]]
                        if (!main || policy==main) print url[i]
                        else if (parent[parent[policy]]==main) ways[policy]=ways[policy] " " url[i]
                    }
                    for (i in ways) print ways[i]
                }' | while read -r ways; do
                for url in $ways; do
                    if adv=$(curl -fs --max-time 5 "$url/adv") && [ -n "$adv" ]; then echo yes; break; fi
                done
            done | wc -l)
            if [ "$ok" -ge "${need:-1}" ]; then fine=1; break; fi
        fi
    done
    case $list in *'"url":"http://127.0.0.1:'*) if [ "$fine" = 0 ] && opener_there; then fine=1; fi ;; esac
    [ "$fine" = 1 ] && continue
    said="kiwi-server: the unlock rings of $disk cannot open it now: no restart now, it would wait locked"
    return 1
done
return 0
}
deadline=$(( $(date +%s) + ${1:-0} ))
said=""; asked=
until check; do
    if [ "$(date +%s)" -ge "$deadline" ]; then echo "$said"; exit 1; fi
    # (the window's restart, silent for Planned restarts: its report asks the control node to let them answer, as the window's
    # script does; this guard runs before that script, so it asks here first)
    if [ "${2:-}" = window ] && [ -z "$asked" ]; then
        trap 'exit 1' TERM INT HUP
        trap 'mv -f TANG_ASK TANG_ASK.over && systemctl start --no-block kiwi-agent.service 2>/dev/null' EXIT
        mkdir -p /run/kiwi-server && cat /proc/sys/kernel/random/uuid > TANG_ASK && asked=1
        systemctl start --no-block kiwi-agent.service 2>/dev/null || true
    fi
    sleep 30
done
if [ -n "$asked" ]; then
    mv -f TANG_ASK TANG_ASK.pending || exit 1
    trap - EXIT
fi
exit 0
'''.replace("KIWI_OPENER_THERE\n", OPENER).replace("TANG_ASK", "/run/kiwi-server/tang.ask").replace("KIWI_OWN_DISKS\n", atrest.OWN_DISKS) \
    .replace("SELF_READY", selfunlock.READY).replace("SELF_SWITCH", selfunlock.SWITCH).replace("KIWI_REQUIRED_OPEN\n", luks.REQUIRED_OPEN)
INSTALL_RINGS_ANSWER = ("set -eu\n" + unitsh.PRELUDE + r'''
install -d /usr/local/sbin
cat > %(path)s.new
chmod 0755 %(path)s.new
mv %(path)s.new %(path)s
rm -f /var/lib/kiwi-server/engine/rings*.tried
# (which way its disk is bound: its agent, which cannot tell, binds new keys only for exactly this one while Boot SSH is out)
if [ -n "${KIWI_WAY:-}" ]; then mkdir -p /var/lib/kiwi-server/engine && printf '%%s\n' "$KIWI_WAY" > /var/lib/kiwi-server/engine/rings.way; fi
# (and with which keys, by its very token: that binding it leaves alone, bound_note)
if [ -n "${KIWI_BOUND:-}" ]; then mkdir -p /var/lib/kiwi-server/engine && printf '%%s\n' "$KIWI_BOUND" > /var/lib/kiwi-server/engine/rings.bound; fi
for unit in kiwi-staged-reboot kiwi-reboot-if-required; do
    # (asked for up to 30 minutes: its Tang servers' machine may restart in the same window)
    printf '[Service]\n# no restart for updates while the disk could not be opened again\nExecCondition=%(path)s 1800 window\n' | kiwi_unit $unit.service.d/rings.conf
done
kiwi_reload
''') % {"path": RINGS_ANSWER_PATH}

def images_left(host):
    """After an apply's steps for its disk: the kernels whose boot system the last look found not as set ("-": not looked at),
    and whether the one it starts by default is among them. ([], False) on a machine whose boot systems were not to be made."""
    return getattr(host, "_boot_left", None) or ([], False)


def not_as_set(host):
    """After an apply's steps for its disk: what of its boot systems was not made, so that the next apply tries again: the kernels, or its
    Boot SSH. What only waits for its next start (next_start) is no such thing."""
    return images_left(host)[0] or (["Boot SSH"] if host.boot_ssh_failed else [])


def forget_images(host):
    """Before an apply's steps for its disk (images_left)."""
    host._boot_left = None
    host.boot_ssh_failed, host.boot_ssh_next = False, ""


def _boot_run(host, tgt, script, data=None):
    """remote.run of a script with BOOT_IMAGES: one that fails leaves its boot systems not looked at (images_left)."""
    try:
        return remote.run(tgt, script, data)
    except KiwiError:
        host._boot_left = (["-"], True)
        raise


def debian_like(host):
    """Debian's way of unlocking at boot (initramfs-tools, dropbear, clevis-initramfs): Debian, and
    an Armbian board whose image was built encrypted (armbian.encrypt)."""
    return systems.get(host.target).boot is _initramfs


def ssh_port(host):
    return systems.get(host.target).boot.SSH_PORT


OPERATOR = "operator"
OPERATOR_IMAGE = "ghcr.io/derlocke-ng/tang:15-kiwi2"


class OperatorRing:
    """The ring on the operator's own machine, for what nothing else can open: a master that
    has no other machine it could rely on, the machine that serves the other rings. Its keys
    are in the secret store. It runs only while kiwi-server needs it, on a port of its own,
    so it answers nobody else, and a store that is locked means it cannot run at all. podman is this computer's
    (util.on_host: from the Flatpak too; its folder and its port are the same there)."""
    name = "this controller"

    def __init__(self, fleet, run=subprocess.run):
        self.fleet, self.run, self.port, self.container = fleet, run, None, None

    def _db(self):
        return self.fleet.resolve_path("secrets/tang/operator")

    def start(self):
        if self.port:
            return self.port
        db = self._db()
        util.make_folder(db)
        # root in a rootless container is this user: the keys stay readable for the store
        base = util.on_host(["podman"]) + ["run", "--rm", "--security-opt", "label=disable", "-v", "%s:/db" % db]
        if not [f for f in os.listdir(db) if not f.startswith(".")]:
            # tangd-keygen gives the keys to the image's tang user, whom this user cannot read as
            r = self.run(base + ["--entrypoint", "/bin/sh", OPERATOR_IMAGE, "-c", "/usr/libexec/tangd-keygen /db && chown -R 0:0 /db"],
                         capture_output=True)
            if r.returncode != 0:
                raise KiwiError("the controller Tang server's Tang keys could not be made: %s" % r.stderr.decode(errors="replace").strip()[-200:])
        port = remote.free_port()
        name = "kiwi-tang-operator-%d" % port
        at = base.index("run") + 1
        r = self.run(base[:at] + ["-d", "--name", name, "-p", "127.0.0.1:%d:7500" % port] + base[at:]
                     + ["--entrypoint", "/usr/libexec/tangd", OPERATOR_IMAGE, "-l", "-p", "7500", "/db"], capture_output=True)
        if r.returncode != 0:
            raise KiwiError("the controller Tang server did not start: %s" % r.stderr.decode(errors="replace").strip()[-200:])
        self.container, self.port = name, port
        atexit.register(self.stop)
        for _ in range(40):
            if remote._answers("127.0.0.1", port) and self.advertisement(quiet=True):
                return port
            time.sleep(0.25)
        raise KiwiError("the controller Tang server started but does not answer")

    def stop(self):
        if self.container:
            self.run(util.on_host(["podman", "rm", "-f", self.container]), capture_output=True)
            self.container, self.port = None, None

    def _exec(self, *command):
        return self.run(util.on_host(["podman", "exec", self.container, *command]), capture_output=True)

    def thumbprint(self):
        out = self._exec("tang-show-keys", "7500").stdout.decode(errors="replace").split()
        if not out:
            raise KiwiError("the controller Tang server reports no Tang key")
        return out[0]

    def advertisement(self, quiet=False):
        text = self._exec("curl", "-sf", "http://localhost:7500/adv").stdout.decode(errors="replace").strip()
        try:
            json.loads(text)
        except ValueError:
            if quiet:
                return ""
            raise KiwiError("the controller Tang server gave no advertisement")
        return text


def wanted(host):
    """Its disk is bound to Tang servers: it names some. Whether they answer for it is At boot's (tangkeys.py), not the disk's."""
    return bool(host.cfg["unlock"].get("rings"))


def ssh_only(host):
    """Encrypted, no ring, its LUKS password over SSH at boot: its boot system's key goes on record at
    every apply, as for a machine with rings (kiwi2, 13 Dec 2026: crumble-b's was from before its reinstall)."""
    return (bool(host.cfg["unlock"].get("ssh")) and not wanted(host) and bool(systems.get(host.target).boot.SERVER)
            and _way(host) != "not encrypted")


def waits_for_a_person(host):
    """After a restart nobody planned it waits for Unlock disk: its At boot says so (planned, on-demand), or the pause does."""
    from . import tangkeys
    return tangkeys.acts(getattr(host, "fleet", None), host.cfg.get("unlock") or {}) != "automatic"


def control_rings(host):
    """The rings that open the control node's keys after a restart (`unlock.control`): one name,
    or several, any one of which opens them."""
    got = (host.cfg.get("unlock") or {}).get("control")
    if isinstance(got, str):
        got = got.replace(",", " ").split()
    return [str(r) for r in (got or []) if str(r).strip()]


def ring_servers(fleet, resolve, missing=None):
    """ring -> (host, port), for every ring a host of this fleet serves, and the operator's.
    `resolve(host)` fills in its settings; a host that cannot be resolved serves nothing. `missing`: a list that gets each of those, with why:
    what is not in the answer may be there all the same."""
    out = {OPERATOR: (OperatorRing(fleet), 0)}
    for h in fleet.hosts.values():
        try:
            resolve(h)
        except KiwiError as e:
            if missing is not None:
                why = str(e).splitlines()[0]
                missing.append(why if why.startswith(h.name + ":") else "%s: %s" % (h.name, why))
            continue
        if "tang" not in h.modules:
            continue
        for ring, port in h.module_settings["tang"]["rings"].items():
            if ring in out:
                raise KiwiError("the Tang server %s runs on both %s and %s" % (ring, out[ring][0].name, h.name))
            out[ring] = (h, int(port))
    return out


def _lan(host):
    net = host.cfg["network"]
    if net.get("dhcp", True) or not net.get("address"):
        return None
    try:
        return ipaddress.ip_interface(str(net["address"]))
    except ValueError:
        return None


def _site(host, written=False):
    """Where a machine stands (cli.site_of: where it reports from, else `network.site`): a LAN with the same numbers at
    another site is not this one. `written`: its settings' site only."""
    from .cli import site_of
    return site_of(host, written)


def url(client, ring, server, port):
    """Where this machine's initramfs finds the ring: it has plain network and nothing else.
    `unlock.via` names the way when it is not the LAN: a relay, a forwarded port."""
    via = client.cfg["unlock"].get("via") or {}
    if via.get(ring):
        return str(via[ring])
    mine, theirs = _lan(client), _lan(server)
    if mine and theirs and theirs.ip in mine.network and _site(client) == _site(server):
        return "http://%s:%d" % (util.bracketed(theirs.ip), port)
    mods = getattr(server, "modules", None) or []
    if "vpn-server" in mods and "tang" in mods:      # a ring on the master (away): its public address, gated
        public = (server.module_settings.get("vpn-server") or {}).get("wg_host")
        if public:
            return "http://%s:%d" % (util.bracketed(public), port)
    raise KiwiError("%s cannot reach the Tang server on %s at boot: they are not on one LAN with static IP addresses at one "
                    "site, and the network has no master for a Tang port forward (unlock.via says where else to find it)"
                    % (client.name, server.name))


RELAY_BASE, RELAY_SPAN = 7600, 200


def relay_port(ring):
    """The master's public port that relays a ring: fixed by its name, as the machines' disks keep
    the address they were bound with."""
    import zlib
    return RELAY_BASE + zlib.crc32(str(ring).encode()) % RELAY_SPAN


def one_lan(client, server, written=False):
    """Does the machine reach the ring's machine on their LAN at boot (fixed addresses, one site)? By where each reports
    from; `written`: by their settings' sites, as a binding made before a move was seen has it."""
    mine, theirs = _lan(client), _lan(server)
    return bool(mine and theirs and theirs.ip in mine.network and _site(client, written) == _site(server, written))


def _bound_before_move(client, server, moved, applied):
    """Its disk's binding is older than the move of it or of the ring's machine (`moved`: cli.reported_sites, `applied`:
    the fleet's state): it names the ring as their settings' sites had it until its next apply."""
    since = max([int((moved.get(x.name) or {}).get("since") or 0) for x in (client, server) if getattr(x, "name", None)] or [0])
    at = applied.get(client.name)
    return not since or not isinstance(at, (int, float)) or at < since


def relays(fleet, servers, mesh_ip):
    """The rings machines reach at boot only through the master (another site, no shared LAN):
    {ring: {port, to, clients, kept}}. The master passes the port on over the mesh to the ring's
    machine and keeps no key (docs/security.md); a machine that names the way itself
    (unlock.via) is left out. `mesh_ip(host)`: a machine's address on the mesh. The sites are
    where the machines report from (site_of): a client's binding takes that at its next apply.
    Until then the binding it has may name the forward its settings' site needed: the port is
    offered too (`kept`, no client of it)."""
    from .cli import fleet_state, reported_sites
    moved = reported_sites(fleet)
    applied = (fleet_state(fleet).get("applied") or {}) if moved else {}
    out, ipv6 = {}, set()
    for h in fleet.hosts.values():
        if h.standby_of:
            continue
        via = h.cfg["unlock"].get("via") or {}
        for ring in h.cfg["unlock"].get("rings") or []:
            if via.get(ring) or ring not in servers:
                continue
            server, port = servers[ring]
            if isinstance(server, OperatorRing) or server is h or _on_master(server):
                continue
            kept = one_lan(h, server)
            if kept and (not moved or one_lan(h, server, written=True) or not _bound_before_move(h, server, moved, applied)):
                continue
            ip = mesh_ip(server)
            if not ip:
                continue
            if ":" in str(ip):          # (the master forwards with an IPv4 DNAT rule, vpn-server's start.sh: no binding to a forward it cannot make)
                if ring not in ipv6:
                    util.warn("%s: no Tang port forward through the master: its VPN address %s is IPv6, and the forward is IPv4 only" % (ring, ip))
                    ipv6.add(ring)
                continue
            e = out.setdefault(ring, {"port": relay_port(ring), "to": "%s:%d" % (ip, int(port)), "clients": [], "kept": []})
            e["kept" if kept else "clients"].append(h)
    taken = {}
    for ring, e in sorted(out.items()):
        if e["port"] in taken:
            raise KiwiError("the Tang servers %s and %s would share the master's Tang port forward %d: give one of them unlock.via and "
                            "vpn-server.unlock_relay by hand" % (taken[e["port"]], ring, e["port"]))
        taken[e["port"]] = ring
    return out


def thumbprint(server, ring, port):
    """The ring's signing key, as its own host reports it."""
    out = _in_ring(server, ring, "tang-show-keys %d" % _inner_port(server, ring))
    for line in out.split():
        return line
    raise KiwiError("%s: the Tang server %s reports no Tang key — is its container running?" % (server.name, ring))


def advertisement(server, ring):
    """What the ring offers, from its own host: a binding must not need to reach it at
    bind time, as `via` may name a port that exists only while it is being forwarded."""
    out = _in_ring(server, ring, "curl -sf http://localhost:%d/adv" % _inner_port(server, ring)).strip()
    try:
        json.loads(out)
    except ValueError:
        raise KiwiError("%s: the Tang server %s gave no advertisement — is its container running?" % (server.name, ring))
    return out


# A ring's key and what it offers, asked once per run and in one call: an apply of several machines
# asked every ring twice for each of them (four rings, eight calls and four seconds per machine).
_RING_FACTS, _RING_LOCK, _RING_TTL = {}, threading.Lock(), 120


def ring_facts(server, ring):
    """(thumbprint, advertisement) of a ring, from its own host."""
    key, now = (server.name, ring), time.monotonic()
    with _RING_LOCK:
        got = _RING_FACTS.get(key)
    if got and now - got[0] < _RING_TTL:
        return got[1], got[2]
    port = _inner_port(server, ring)
    out = _in_ring(server, ring, "sh -c 'tang-show-keys %d; echo; curl -sf http://localhost:%d/adv'" % (port, port))
    thp, _nl, adv = out.strip().partition("\n")
    thp, adv = (thp.split() or [""])[0], adv.strip()
    if not thp:
        raise KiwiError("%s: the Tang server %s reports no Tang key — is its container running?" % (server.name, ring))
    try:
        json.loads(adv)
    except ValueError:
        raise KiwiError("%s: the Tang server %s gave no advertisement — is its container running?" % (server.name, ring))
    with _RING_LOCK:
        _RING_FACTS[key] = (now, thp, adv)
    return thp, adv


def _forget_ring(server, ring):
    with _RING_LOCK:
        _RING_FACTS.pop((server.name, ring), None)


def _on_master(server):
    return "vpn-server" in (getattr(server, "modules", None) or [])


def _inner_port(server, ring):
    """Where the ring listens in its container: 7500, or on a master (in the VPN server's
    namespace) its own port."""
    if _on_master(server):
        return int(((server.module_settings.get("tang") or {}).get("rings") or {}).get(ring) or 7500)
    return 7500


def rotate_ring(server, ring, names=()):
    """New keys for a ring on its machine: its general ones (the control node's secret store, unlock.control), and a new key
    for each of `names` (machines, NAME.now their emergency keys: tangkeys.py `new`). The old ones stay and answer as before,
    so what is bound to them still opens until `retire` (a machine bound anew) or `finish_ring`."""
    from . import tangkeys
    # what tangd-rotate-keys does, which not every tang image has: the keys hidden, new ones made. ./ before a name: a
    # thumbprint may begin with "-", which mv took for its options (the lab, 25 Dec 2026: "-5nVDo….jwk", the rotation stopped)
    _in_ring(server, ring, "sh -c 'set -e; o=$(stat -c %u:%g /db); cd /db; for k in *.jwk; do [ -e \"$k\" ] && mv \"./$k\" \"./.$k\"; done; "
                           "g=$(command -v tangd-keygen || echo /usr/libexec/tangd-keygen); \"$g\" /db; chown -R \"$o\" /db'")
    renew(server, ring, names)
    _forget_ring(server, ring)


def renew(server, ring, names):
    """A new key of its own for each of these machines on that ring; the one before answers as it did until `retire`."""
    from . import tangkeys
    if names:
        tangkeys.ask(server, ring, "new", names)
    tangkeys.forget_heard(server)


def retire(server, ring, names):
    """The keys before a rotation of these machines gone from that ring: their disks are bound to the new ones."""
    from . import tangkeys
    if names:
        tangkeys.ask(server, ring, "done", names)
    tangkeys.forget_heard(server)


def finish_ring(server, ring, names=()):
    """The hidden old general keys of a ring gone, and the old keys of `names`: only the new ones open anything from now on.
    The links of the machines' own keys (/db/.THUMBPRINT.jwk, tangkeys.py) are links, and stay."""
    _in_ring(server, ring, "sh -c 'for k in /db/.*.jwk; do [ -L \"$k\" ] || [ ! -f \"$k\" ] || rm -f \"$k\"; done'")
    retire(server, ring, names)
    _forget_ring(server, ring)


def _in_ring(server, ring, command):
    runtime = shlex.quote(server.role_settings.get("runtime") or "podman")
    prefix = "km" if _on_master(server) else "kn"
    return remote.run(remote.reach(server), "%s exec %s-tang-%s %s" % (runtime, prefix, ring, command)).decode(errors="replace")


def tang_pin(host, ring, server, port, adv):
    """One Tang server, with the same key through either master's port forward."""
    pin = {"url": url(host, ring, server, port), "adv": adv}
    also = getattr(host, "relay_urls", {}).get(ring)
    if also:
        pin["also"] = also
    return pin


def pins(host, servers, rings=None, key=None, fresh=False):
    """Where this host finds each of its rings, and the key each must answer with: the machine's own key there (tangkeys.py),
    `key` another one of its own (NAME.now, its emergency key). The controller's Tang server: its general key."""
    from . import tangkeys
    out = []
    for ring in (host.cfg["unlock"]["rings"] if rings is None else rings):
        if ring not in servers:
            raise KiwiError("%s: no machine of this network runs the Tang server %s (the `tang` app's Tang servers)" % (host.name, ring))
        server, port = servers[ring]
        if isinstance(server, OperatorRing):
            if not (host.cfg["unlock"].get("via") or {}).get(ring):
                raise KiwiError("%s: the controller Tang server is reached through a forwarded port: unlock.via needs it" % host.name)
            server.start()
            out.append({"url": url(host, ring, server, port), "thp": server.thumbprint(), "adv": server.advertisement()})
            continue
        if server is host:
            raise KiwiError("%s cannot be unlocked by the Tang server %s: it runs that Tang server itself" % (host.name, ring))
        thp, _general = ring_facts(server, ring)
        name = key or host.name
        adv = tangkeys.advs(host.fleet, server, ring, [name], fresh=fresh)[name]
        out.append(dict(tang_pin(host, ring, server, port, adv), thp=thp))
    return out


def tree(host, servers, fresh=False):
    """The Clevis configuration for this host's rings: N of them, each with the machine's own key. Where more than one is
    required: those, or its emergency key on any one of them (silent but for the minutes after Unlock disk)."""
    return tree_of(*_tree_pins(host, servers, fresh))


def _tree_pins(host, servers, fresh):
    now = pins(host, servers, key=host.name + ".now", fresh=fresh) if emergency(host) else None
    return pins(host, servers, fresh=fresh), int(host.cfg["unlock"]["threshold"]), now


def emergency(host):
    """Does its disk have an emergency key: more than one of its Tang servers must answer, and none is the controller's."""
    u = host.cfg["unlock"]
    return int(u.get("threshold") or 1) > 1 and len(u.get("rings") or []) > 1 and OPERATOR not in [str(r) for r in u["rings"]]


def tree_of(main, n, now=None, route=None):
    """[{url, adv}] of its Tang servers, how many must answer, and the emergency key's where that is more than one: Clevis's sss tree."""
    def policy(group, need):
        pins = {}
        for p in group:
            adv = json.loads(p["adv"]) if isinstance(p["adv"], str) else p["adv"]
            urls = [p["url"]] + p.get("also", [])
            ways = [{"url": u, "adv": adv} for u in (urls if route is None else [urls[route]])]
            if need > 1 and len(ways) > 1:      # two ways to one Tang server still give only one response
                pins.setdefault("sss", []).append({"t": 1, "pins": {"tang": ways}})
            else:
                pins.setdefault("tang", []).extend(ways)
        return {"t": need, "pins": pins}
    base = policy(main, int(n))
    if not now or int(n) < 2:       # (one of them is enough: no emergency key beside it. luks.required_open knows the two parts apart by that)
        return base
    return {"t": 1, "pins": {"sss": [base, policy(now, 1)]}}


def tang_urls(cfg):
    """Every tang URL in a clevis sss tree, nested or not."""
    pins_ = (cfg or {}).get("pins") or {}
    out = [p["url"] for p in pins_.get("tang") or [] if isinstance(p, dict) and p.get("url")]
    subs = pins_.get("sss") or []
    for s in (subs if isinstance(subs, list) else [subs]):
        out += tang_urls(s)
    return sorted(out)


def _sig(cfg, keys=False):
    """A clevis sss tree in a form two of them compare by: threshold, tang URLs, sub-trees. `keys`: each URL with the exchange
    keys of its advertisement, so that a disk bound to another key of the same Tang server (the general one, a key before a
    rotation, one of a Tang server made anew) is told from one bound to the machine's own key now."""
    pins_ = (cfg or {}).get("pins") or {}
    subs = pins_.get("sss") or []
    tang = [p for p in pins_.get("tang") or [] if isinstance(p, dict)]
    return (int(cfg.get("t", 1)), tuple(sorted((p["url"], _exchange(p.get("adv"))) if keys else p["url"] for p in tang)),
            tuple(sorted(_sig(s, keys) for s in (subs if isinstance(subs, list) else [subs]))))


def _b64json(text):
    text = str(text or "")
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


def _exchange(adv):
    """The exchange keys (ECMR, deriveKey) of a Tang advertisement, as a JWS or as its key set: what a binding is made with."""
    try:
        if isinstance(adv, str):
            adv = json.loads(adv)
        if isinstance(adv, dict) and "payload" in adv:
            adv = _b64json(adv["payload"])
        return tuple(sorted("%s:%s:%s" % (k.get("crv"), k.get("x"), k.get("y")) for k in (adv or {}).get("keys") or []
                            if isinstance(k, dict) and "deriveKey" in (k.get("key_ops") or [])))
    except (ValueError, TypeError, AttributeError):
        return ()


def _jwe_sig(header):
    """_sig(keys=True) of a binding, from the protected header of its JWE (Clevis's token): the tree it was made with."""
    c = (header or {}).get("clevis") or {}
    if c.get("pin") == "tang":
        return None
    sss = c.get("sss") or {}
    tang, subs = [], []
    for compact in sss.get("jwe") or []:
        h = _b64json(str(compact).split(".", 1)[0])
        inner = h.get("clevis") or {}
        if inner.get("pin") == "tang":
            tang.append(((inner.get("tang") or {}).get("url"), _exchange((inner.get("tang") or {}).get("adv"))))
        elif inner.get("pin") == "sss":
            subs.append(_jwe_sig(h))
        else:
            return None                 # (another pin, a TPM's: no Tang tree)
    return (int(sss.get("t", 1)), tuple(sorted(tang)), tuple(sorted(subs)))


def _bound_keys(listing):
    """{slot: _sig(keys=True)} of each Clevis binding whose token LIST_SCRIPT gave."""
    out = {}
    for m in re.finditer(r"^token (\{.*\})\s*$", listing, re.M):
        try:
            tok = json.loads(m.group(1))
            got = _jwe_sig(_b64json((tok.get("jwe") or {}).get("protected")))
        except (ValueError, TypeError, AttributeError, KeyError):
            continue
        for slot in tok.get("keyslots") or []:
            out[str(slot)] = got
    return out


def _right(listing, wanted_tree):
    """Is the disk bound as wanted, and to the keys wanted: one binding, the same tree, each Tang server with the key the
    tree names (by the tokens; without them, by the tree alone). The tokens decide where each binding has one: `clevis luks
    list` gives one sub-tree per kind of pin, so a tree with the emergency key (two sss beside each other) never matched its
    listing and was bound anew at every apply (the lab, 25 Dec 2026)."""
    slots = [b[0] for b in _bound(listing)]
    keys = _bound_keys(listing)
    if len(slots) == 1 and slots[0] in keys:
        return keys[slots[0]] == _sig(wanted_tree, keys=True)
    if _bound_sigs(listing) != [_sig(wanted_tree)]:
        return False
    return not keys or all(keys.get(s) == _sig(wanted_tree, keys=True) for s in slots)


def _other_ways(listing, trees):
    """[(slot, t, urls)] of the bindings that are not to the Tang servers, addresses and threshold of one of `trees`, whatever their keys
    are now: each is a way into the disk of its own, a TPM's too."""
    def way(sig):
        return sig and (sig[0], tuple(sorted(u for u, _keys in sig[1])), tuple(sorted(way(x) for x in sig[2])))
    wanted, keys, listed = [_sig(t) for t in trees], _bound_keys(listing), _listed_sigs(listing)
    return [b for b in _bound(listing) if (way(keys[b[0]]) if keys.get(b[0]) else listed.get(b[0])) not in wanted]


def tree_text(tree_):
    """A tree as Clevis is given it, and as a machine's pieces name it (cli.ring_tree_files): the same tree, the same text."""
    return json.dumps(tree_, separators=(",", ":"), sort_keys=True)


def bound_note(listing, *trees):
    """What its machine agent is told of a disk: which of these trees its one binding is made with, by the keys in its token, and the sum
    of that very token (luks.TANG_ROOM, token_sum). "" where that is not known. The agent leaves such a binding alone without asking a
    Tang server, which may be silent for it now; the next binding, whoever makes it, has another token."""
    slots, text, mine = [b[0] for b in _bound(listing)], next((tree_text(t) for t in trees if _right(listing, t)), ""), []
    for x in re.findall(r"^token (\{.*\})\s*$", listing, re.M) if text and len(slots) == 1 else []:
        try:
            token = json.loads(x)
            if slots[0] in [str(s) for s in token.get("keyslots") or []]:
                mine.append(str((token.get("jwe") or {}).get("protected") or ""))
        except (ValueError, TypeError, AttributeError):     # (another program's: not this one)
            continue
    return " ".join(hashlib.sha256(x.encode()).hexdigest()[:32] for x in (text, mine[0])) if len(mine) == 1 and mine[0] else ""


def way_print(tree_):
    """One word for how a disk is bound: its Tang servers, their addresses and how many must answer, without their keys."""
    return hashlib.sha256(json.dumps(_sig(tree_)).encode()).hexdigest()[:32]


def _bound_sigs(listing):
    """The shape of each binding on the disk (_sig), in the order of _bound."""
    return list(_listed_sigs(listing).values())


def _listed_sigs(listing):
    out = {}
    for m in re.finditer(r"^(\d+): (sss|tpm2) '(\{.*\})'\s*$", listing, re.M):
        try:
            cfg = json.loads(m.group(3))
        except ValueError:
            continue
        out[m.group(1)] = None if m.group(2) == "tpm2" or "tpm2" in cfg.get("pins", {}) else _sig(cfg)
    return out


def _bound(listing):
    """[(slot, t, urls)] of what `clevis luks list` shows as an sss tree of tang pins. A TPM's
    binding (the starter's stand-in) is there as urls ["tpm2"], so a rebind removes it."""
    out = []
    for m in re.finditer(r"^(\d+): (sss|tpm2) '(\{.*\})'\s*$", listing, re.M):
        try:
            cfg = json.loads(m.group(3))
            if m.group(2) == "tpm2" or "tpm2" in cfg.get("pins", {}):
                out.append((m.group(1), int(cfg.get("t", 1)), ["tpm2"]))
            else:
                out.append((m.group(1), int(cfg["t"]), tang_urls(cfg)))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return out


# A disk that opens only with a key typed at its screen (no ring, no TPM): the machine must not
# restart by itself for updates, or it waits at boot until someone comes. Updates are fetched and
# staged; they start with the next restart, which is someone's (with the key at the screen). Unless the control node sends
# the LUKS password to its boot system by itself (a master of every first network): then it restarts in its window while the
# control node says that it is there (OPENER). Until 2.371.0 such a master never restarted for its updates.
KEY_ONLY_PATH = "/usr/local/sbin/kiwi-key-only"
INSTALL_KEY_ONLY = r'''
set -eu
install -d /usr/local/sbin
cat > %(path)s.new <<'KIWI_EOF'
#!/bin/sh
# kiwi-server: may this machine restart by itself? Its disk opens with its LUKS password only: yes while the control node says
# that it sends it (exit 0), no otherwise (exit 1)
# or while Self-unlock is on, unless another disk that has to open at boot needs a person. An argument: its window's restart,
# which has Self-unlock for updates turned on first
%(opener)sopener_there && exit 0
if [ "${1:-}" = window ] && %(switch)s; then exit 0; fi
if self=$(%(ready)s); then
    while read -r _ disk key how _; do
        case $disk in '') continue ;; *=*) disk=$(blkid -c /dev/null -t "$disk" -o device | head -n 1) ;; esac
        case $key in ''|none|-) ;; *) continue ;; esac      # (a key file: on the system's disk)
        case ",$how," in *,noauto,*|*,nofail,*) continue ;; esac
        [ "$(readlink -f "$disk")" != "$(readlink -f "$self")" ] || continue
        for slot in $(clevis luks list -d "$disk" 2>/dev/null </dev/null | cut -d: -f1); do
            if timeout 40 clevis luks pass -d "$disk" -s "$slot" >/dev/null 2>&1 </dev/null; then continue 2; fi
        done
        echo "kiwi-server: $disk needs its LUKS password at boot: no restart for updates by itself"; exit 1
    done <<X
$(grep -v '^[[:space:]]*#' /etc/crypttab 2>/dev/null)
X
    exit 0
fi
echo "kiwi-server: this disk opens with its LUKS password only, and the control node does not say that it sends it: no restart for updates by itself"
exit 1
KIWI_EOF
chmod 0755 %(path)s.new
mv %(path)s.new %(path)s
changed=
for unit in kiwi-staged-reboot kiwi-reboot-if-required; do
    d=/etc/systemd/system/$unit.service.d
    grep -qsx 'ExecCondition=%(path)s window' $d/key-only.conf && continue
    mkdir -p $d
    printf '[Service]\nExecCondition=%(path)s window\n' > $d/key-only.conf
    changed=1
done
systemctl daemon-reload
# CoreOS: Zincati would restart for updates by itself. rpm-ostree stages them instead; the next
# restart (someone's, with the key) starts the new system
if systemctl is-enabled -q zincati.service 2>/dev/null; then systemctl disable --now zincati.service; changed=1; fi
if [ -f /etc/rpm-ostreed.conf ] && ! grep -q '^AutomaticUpdatePolicy=stage' /etc/rpm-ostreed.conf; then
    if grep -q '^#\?AutomaticUpdatePolicy=' /etc/rpm-ostreed.conf; then
        sed -i 's/^#\?AutomaticUpdatePolicy=.*/AutomaticUpdatePolicy=stage/' /etc/rpm-ostreed.conf
    else
        printf '[Daemon]\nAutomaticUpdatePolicy=stage\n' >> /etc/rpm-ostreed.conf
    fi
    systemctl reload rpm-ostreed.service 2>/dev/null || true
    systemctl enable --now rpm-ostreed-automatic.timer
    changed=1
fi
[ -z "$changed" ] || echo guarded
''' % {"path": KEY_ONLY_PATH, "opener": OPENER, "ready": selfunlock.READY, "switch": selfunlock.SWITCH}
# a disk that opens by itself again (bound to its rings): it restarts for updates in its window again
REMOVE_KEY_ONLY = ("removed=; for unit in kiwi-staged-reboot kiwi-reboot-if-required; do "
                   "f=/etc/systemd/system/$unit.service.d/key-only.conf; [ -f $f ] && { rm -f $f; removed=1; }; done; "
                   "rm -f %s; [ -z \"$removed\" ] || { systemctl daemon-reload; echo removed; }; true" % KEY_ONLY_PATH)


# stdin: the disk's key. Every ring binding (sss, tang) goes from the disks that key opens; a disk
# it does not open keeps what it has, so no disk is left without a way in. A machine whose rings
# were taken out of the fleet opens with its key only, as the fleet file says (19 Nov 2026: damson
# kept its binding to a ring on the master after the ring was taken out of its unlock.rings).
#
# binds DEV: "bound", "free", or "unknown". Clevis lists nothing also where it could not look: only a LUKS2 header without a token of its
# own beside those it listed says "free" (LUKS1 has no tokens: Clevis's word alone)
BINDS = r'''
binds() {
    local got head
    if ! got=$(clevis luks list -d "$1" 2>/dev/null </dev/null); then got=; fi
    if printf '%s\n' "$got" | grep -qE '^[0-9]+: (sss|tang) '; then echo bound; return 0; fi
    head=$(LC_ALL=C cryptsetup luksDump "$1" 2>/dev/null </dev/null) || head=
    if printf '%s\n' "$head" | grep -qE '^Version:[[:space:]]+1$'; then echo free
    elif printf '%s\n' "$head" | grep -qE '^Version:[[:space:]]+2$' \
            && [ "$(printf '%s\n' "$head" | sed -n '/^Tokens:/,/^Digests:/p' | grep -cE '^ +[0-9]+: clevis$')" = "$(printf '%s\n' "$got" | grep -cE '^[0-9]+: ')" ]; then
        echo free
    else echo unknown; fi
}
'''
UNBIND_SCRIPT = atrest.OWN_DISKS + BINDS + r'''
set -eu
key=$(cat)
for d in $(own_disks); do
    printf '%s' "$key" | cryptsetup open --test-passphrase "$d" --key-file - 2>/dev/null || continue
    for s in $(clevis luks list -d "$d" 2>/dev/null | sed -n 's/^\([0-9]*\): \(sss\|tang\) .*/\1/p'); do
        clevis luks unbind -f -d "$d" -s "$s" >/dev/null 2>&1 && echo "unbound $d $s"
    done
    [ "$(binds "$d")" = free ] || echo "left $d"
done
true
'''
BOUND_SCRIPT = atrest.OWN_DISKS + BINDS + 'for d in $(own_disks); do echo "$(binds "$d") $d"; done; true'


def tang_bound(host, tgt):
    """Is one of its disks bound to Tang servers? None: not known, which is no "no"."""
    said = [ln.split()[0] for ln in remote.run(tgt, BOUND_SCRIPT).decode(errors="replace").splitlines() if ln.strip()]
    return True if "bound" in said else False if said and set(said) == {"free"} else None


def unbind_rings(host, tgt):
    """A machine that names no ring (any more): what its disks are still bound to goes, with the
    key on record checked first on each disk. True when something went."""
    if wanted(host):
        return False
    key = luks.current_key(host) or luks.one_time_key(host)
    if not key:
        if tang_bound(host, tgt):
            util.warn("%s: its disk still has Clevis bindings to Tang servers it no longer names, and its LUKS password is not on record "
                      "here to check before they go" % host.name)
        return False
    out = remote.run(tgt, UNBIND_SCRIPT, data=key.encode()).decode(errors="replace")
    if [ln for ln in out.splitlines() if ln.startswith("left ")]:       # (its Tang servers go on answering for it)
        raise KiwiError("%s: its disk may still have a Clevis binding to Tang servers it no longer names" % host.name)
    from . import tangkeys
    tangkeys.applied_now(host.fleet, host.name, None)
    gone = [ln for ln in out.splitlines() if ln.startswith("unbound ")]
    if gone:
        util.say("%s: it names no Tang server any more: %d Clevis binding(s) removed; its disk unlocks with its LUKS password"
                 % (host.name, len(gone)))
    return bool(gone)


def _unlock_key(fleet):
    """A key for the initramfs and for nothing else: what a person does with it there is
    limited by its line in authorized_keys, and it opens no running machine."""
    return util.ssh_key(fleet.resolve_path(UNLOCK_KEY), "kiwi-unlock")


def authorized_line(host):
    """That key's line in the initramfs: as tight as the server there can make it.
    Dropbear ignores a key with an option it does not know, so it gets only what it knows."""
    public = " ".join(util.read_bytes(_unlock_key(host.fleet) + ".pub").decode().split()[:2])
    return systems.for_boot_disk(host.target).boot.authorized_line(host, public, _forwarded_rings(host))


# ---- the unlock kit: what a controller's phone needs to open a waiting machine by itself (docs/design/unlock-kit.md) ----
# The owner, 13 Dec 2026: the one machine on site, also the control node, waited at boot and neither the page nor Kiwi
# could send its LUKS password ("android can do ssh too you know"). A controller's phone keeps an SSH key of its own
# in the boot systems, and a kit: where each machine waits, the key its boot system shows, its LUKS password.
CONTROLLER_KEYS = "secrets/unlock_controllers.json"                 # {controller: "ssh-ed25519 AAAA…"}, in the secret store
# {machine: [key prints its boot system has]}; none of them once Boot SSH was seen out of it. A machine that is not in it: not known, which
# counts as "without this key" for a controller's kit. Whether Boot SSH itself is there says BOOT_SSH
CONTROLLER_KEYS_IN = "secrets/unlock_controllers.installed.json"
# {key print: {name, device, still}}: the controllers' keys that went, whose they were, while a boot system still has one of them.
# `still`: the machines that were away then, as the audit log named them
CONTROLLER_KEYS_GONE = "secrets/unlock_controllers.gone.json"
RECORDS = "secrets/unlock_records.d"        # one writer at a time of these, of BOOT_DROPBEAR and of the boot systems' known_hosts (_recording)
BOOT_DROPBEAR = "secrets/boot_dropbear.json"                          # {machine: dropbear's version in its boot system}
_SSH_PUBLIC = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]{60,80}={0,2}$")


def _json_at(fleet, rel):
    try:
        got = json.loads(util.read_text(fleet.resolve_path(rel)))
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def _json_whole(fleet, rel):
    """The same for whoever writes it back: {} only where there is no such file. One that cannot be read would lose every machine in it."""
    try:
        got = json.loads(util.read_text(fleet.resolve_path(rel)))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        got = None
    if not isinstance(got, dict):
        raise KiwiError("Cannot read %s. Put it back from a network backup." % rel)
    return got


def _recording(fleet):
    """One writer at a time of what is on record of the boot systems: each file has every machine in it, and jobs of several machines run
    side by side. Only these files are read and written inside, never a machine asked. The lock is the kernel's: it ends with its process."""
    return util.dir_lock(fleet.resolve_path(RECORDS), timeout=30, busy="another job writes down what the boot systems have: try again")


def controller_keys(fleet):
    """{controller: its SSH public key for the boot systems}."""
    return {str(k): str(v) for k, v in _json_at(fleet, CONTROLLER_KEYS).items() if _SSH_PUBLIC.match(str(v))}


def _keep_json(fleet, rel, got):
    util.write_text(fleet.resolve_path(rel), json.dumps(got, indent=1, sort_keys=True) + "\n", 0o600)


# The same installed-key record as a server's. A PC reports one digest for all
# its images. Until the first confirmation keep the key sent with the profile.
# The PC can go offline between installing that key and sending its report.
PC_KEYS = "desktop/"
UNLOCK_KEY = "secrets/unlock_ed25519"


def _pc_keys(path):
    from . import pcboot
    public = " ".join(util.read_text(path + ".pub").split()[:2])
    if not re.fullmatch(pcboot.PUBLIC, public):
        raise KiwiError("The network needs an Ed25519 unlock key.")
    return (public + "\n").encode()


def pc_profile(fleet, name, block, state):
    """Append only to the profile the control node signs for this PC."""
    from . import config, pcboot
    if pcboot.setting(block):
        keys = _pc_keys(_unlock_key(fleet))
        lines = b"boot_ssh on\nboot_ssh_keys " + base64.b64encode(keys) + b"\n"
        host = fleet.pins().get(config.PC_BOOT_KEY % name)
        if host:
            lines += ("boot_ssh_pin %s\n" % ssh_fingerprint(host)).encode()
        return lines
    if state and state != "off" or pc_recorded(fleet, name):
        return b"boot_ssh off\n"
    return b""


def pc_recorded(fleet, name):
    return PC_KEYS + name in _json_at(fleet, CONTROLLER_KEYS_IN)


def forget_pc_keys(fleet, name, reports):
    """Drop the installed-key record and address with the old enrolment. A record that cannot be written stops no removal and no enrolment: what
    is left of it only asks a PC of that name to take out a Boot SSH that it does not have."""
    try:
        if pc_recorded(fleet, name):
            note_pc_keys(fleet, name, {"boot_ssh": "off"})
    except (KiwiError, OSError) as e:
        util.warn("The Boot SSH record of %s stays: %s" % (name, e))
    if reports:
        with contextlib.suppress(FileNotFoundError):
            os.remove(pc_source(reports, name))


def pc_removals(fleet, rows):
    """The PC can have received the profile without having reported its first state yet."""
    have = _json_at(fleet, CONTROLLER_KEYS_IN)
    for row in rows:
        if PC_KEYS + row["name"] in have and row["facts"].get("boot_ssh") in (None, "off"):
            row["boot_ssh_pending"] = True


def _pc_digest(fleet):
    path = fleet.resolve_path(UNLOCK_KEY)
    return hashlib.sha256(_pc_keys(path)).hexdigest() if util.there(path + ".pub") else ""


def pc_keys_left(fleet):
    """PCs that still need an older network key, including PCs that are off."""
    from . import tangkeys
    clients = tangkeys.clients(fleet)
    if not clients:
        return []
    have = _json_at(fleet, CONTROLLER_KEYS_IN)
    pcs = [n for n in clients if have.get(PC_KEYS + n)]
    if not pcs:
        return []
    now = _pc_digest(fleet)
    return sorted(n for n in pcs if have[PC_KEYS + n] != [now])


def pc_identity(fleet, name):
    """Use exactly the key the PC last confirmed."""
    have = _json_whole(fleet, CONTROLLER_KEYS_IN).get(PC_KEYS + name)
    path = fleet.resolve_path(UNLOCK_KEY)
    if have and have != [_pc_digest(fleet)]:
        if not re.fullmatch("[0-9a-f]{64}", have[0]):
            raise KiwiError("The PC's unlock key is unknown.")
        return path + "." + have[0]
    return path


def note_pc_keys(fleet, name, facts, offered=False):
    """Keep the confirmed private identity across replacements of the network key.
    A failed or partial rebuild never releases the previous one."""
    key = PC_KEYS + name
    with _recording(fleet):
        have = _json_whole(fleet, CONTROLLER_KEYS_IN)
        before = have.get(key)
        digest = facts.get("boot_ssh_keys")
        if facts.get("boot_ssh") == "off":
            have.pop(key, None)
        elif digest or offered and not before:
            now = _pc_digest(fleet)
            digest = digest or now
            if now and digest == now:
                path = fleet.resolve_path(UNLOCK_KEY)
                if not util.there(path + "." + digest):
                    util.write_bytes(path + "." + digest, util.read_bytes(path), 0o600)
                have[key] = [digest]
            elif digest and (not before or util.there(fleet.resolve_path(UNLOCK_KEY + "." + digest))):
                # Another key that is kept here counts more than what was only sent. One that nobody knows replaces no key that is known:
                # the last one that may open this PC's boot system would go.
                have[key] = [digest]
        else:
            have.setdefault(key, [])
        if before == have.get(key):
            return False
        _keep_json(fleet, CONTROLLER_KEYS_IN, have)
        if before and before not in have.values() and re.fullmatch("[0-9a-f]{64}", before[0]):
            old = fleet.resolve_path(UNLOCK_KEY + "." + before[0])
            if util.there(old):
                os.remove(old)
        return True


def boot_keys_left(fleet, names):
    """{machine: {"go": [who], "come": [who]}} of `names`: the boot systems that do not have the controllers' SSH keys of now, by the
    record of what each has (_initramfs_ssh writes it with every set-up of a boot system, so a machine installed anew or restored is
    judged by its new one). go: a key that went is still in it, by the controllers and devices it was of ("?": not known). One that was
    being made is looked at again: it may have keys that are not on record yet, and only that look says that Boot SSH is there. One that
    was taken out and is to be there now gets it back, whether there is a controller with a key or not (boot_ssh_missing)."""
    now = {key_print(k): n for n, k in controller_keys(fleet).items()}
    has, gone, out = _json_at(fleet, CONTROLLER_KEYS_IN), _json_at(fleet, CONTROLLER_KEYS_GONE), {}
    for m in names:
        there = set(has.get(m) or [])
        if there != set(now) or boot_ssh_word(fleet, m)[0] in ("try", "install", "keys") or m in fleet.hosts and boot_ssh_missing(fleet.hosts[m]):
            whose = [gone.get(p) or {"name": "?"} for p in there - set(now)]
            out[m] = {"go": sorted({w[k] for w in whose for k in ("name", "device") if w.get(k)}), "come": sorted(now[p] for p in set(now) - there)}
    return out


def boot_keys_out(fleet):
    """The keys that went, looked through again: [(whose, machine)] of those that are out of a boot system that was named with them
    (`still`). A key that no machine of the network has any more is forgotten."""
    with _recording(fleet):
        has, gone, out = _json_whole(fleet, CONTROLLER_KEYS_IN), _json_whole(fleet, CONTROLLER_KEYS_GONE), []
        keep = {}
        for p, e in gone.items():
            # A missing entry cannot settle a notice made while the key was still there.
            there = [m for m in fleet.hosts if p in (has.get(m) or []) or (m not in has and m in (e.get("still") or []))]
            out += [(e.get("name") or "", m) for m in e.get("still") or [] if m in fleet.hosts and m not in there]
            if there:
                keep[p] = dict(e, still=[m for m in e.get("still") or [] if m in there])
        if keep != gone:
            _keep_json(fleet, CONTROLLER_KEYS_GONE, keep)
    return sorted(set(out))


def _removed_keys(fleet, machines, gone):
    """Each removed controller's key and the machines whose boot systems still have it, including those already named."""
    has, now = _json_at(fleet, CONTROLLER_KEYS_IN), controller_keys(fleet)
    for p, e in gone.items():
        if e.get("name") not in now:
            yield e, [m for m in machines if p in (has.get(m) or [])]


def unlock_keys_left(fleet, machines):
    """The list for GET /api/controllers. Reading it leaves the notices for the audit log alone."""
    left = {}
    for e, there in _removed_keys(fleet, machines, _json_at(fleet, CONTROLLER_KEYS_GONE)):
        if there and e.get("name"):
            left.setdefault(e["name"], set()).update(there)
    return [{"controller": name, "machines": sorted(left[name])} for name in sorted(left)]


def boot_keys_named(fleet, machines, who=None):
    """Which of `machines` still have a key that went (`who`: that controller's or device's), noted: the audit log names them, and says it
    when the key is out (boot_keys_out). [(whose, machine)] of those not noted before. A controller that only has another key now is none."""
    with _recording(fleet):
        gone, new = _json_whole(fleet, CONTROLLER_KEYS_GONE), []
        for e, machines_left in _removed_keys(fleet, machines, gone):
            noted = e.get("still") or []
            there = [m for m in machines_left if m not in noted]
            if there and (who is None or who in (e.get("name"), e.get("device"))):
                e["still"] = sorted(noted + there)
                new += [(e.get("name") or "", m) for m in there]
        if new:
            _keep_json(fleet, CONTROLLER_KEYS_GONE, gone)
    return sorted(set(new))


def still_in(machines):
    """"Its key is still in node1's boot system", or "" for none."""
    from . import facts
    if not machines:
        return ""
    return "Its key is still in %s's boot system" % machines[0] if len(machines) == 1 else \
        "Its key is still in the boot systems of %s" % facts.listed(machines, 60)


def set_controller_key(fleet, name, public, device=""):
    """A controller's SSH key for the boot systems (None: it goes). True when something changed. Only an Ed25519
    public key, as OpenSSH writes it: the line goes into authorized_keys files. `device`: the controller's own device, for what is
    said of a key that went (CONTROLLER_KEYS_GONE)."""
    if public is not None:
        one = str(public).strip()
        public = " ".join(one.split()[:2])              # (its comment is not kept)
        if "\n" in one or "\r" in one or not _SSH_PUBLIC.match(public):
            raise KiwiError("not an Ed25519 SSH public key (ssh-ed25519 AAAA…)")
    with _recording(fleet):
        keys = controller_keys(fleet)
        if keys.get(name) == public or (public is None and name not in keys):
            return False
        was, gone = keys.get(name), _json_at(fleet, CONTROLLER_KEYS_GONE)
        before = dict(gone)
        if was and any(key_print(was) in (x or []) for x in _json_at(fleet, CONTROLLER_KEYS_IN).values()):
            gone[key_print(was)] = {"name": name, "device": device or "", "still": []}
        if public is not None:
            gone.pop(key_print(public), None)           # (it is back)
        if gone != before:      # (before the keys: a cut between the two names a key that is still one of the network's, which nobody asks about)
            _keep_json(fleet, CONTROLLER_KEYS_GONE, gone)
        if public is None:
            del keys[name]
        else:
            keys[name] = public
        _keep_json(fleet, CONTROLLER_KEYS, keys)
    return True


# what the fleet's unlock key and a controller's may do in CoreOS's boot system: hand over the LUKS password, or wait
_COREOS_COMMAND = _dracut.COMMAND


def key_print(public):
    return hashlib.sha256(" ".join(str(public).split()[:2]).encode()).hexdigest()[:16]


def controller_line(public, coreos=False, allowed=()):
    """A controller's line in a boot system: the command `unlock` and nothing else, never a forwarding. `allowed`: its Allowed
    networks (unlock.ssh_from, CoreOS), as for the fleet's unlock key: a controller's key sends the LUKS password too."""
    return (_dracut if coreos else _initramfs).controller_line(public, allowed)


def password_over_ssh(host):
    """Does this machine's boot system take its LUKS password over SSH, and is one on record? (With unlock.ssh: also one
    with Tang servers, for when none of them answers.)"""
    return takes_password(host) and bool(luks.current_key(host))


def minutes_until(state, name):
    """Until when this machine may unlock, by the fleet's state: a person's Unlock disk or a planned restart, whichever ends later. 0: neither."""
    return max((state.get(k) or {}).get(name) or 0 for k in ("unlock_windows", "unlock_planned"))


RESTART_REFUSED = "Kiwi could not verify the boot key and unlock request for %s."


def window_lock(fleet, name):
    """Serialize changes to one machine's window with the handover of its password."""
    return util.dir_lock(fleet.resolve_path("output"), ".unlock-" + name)


def restart_until(state, name, fleet):
    """Only the person's original window can authorize this restart."""
    from . import tangkeys
    request = (state.get("unlock_restarts") or {}).get(name) or {}
    until = (state.get("unlock_windows") or {}).get(name)
    if (until and request.get("until") == until and until > time.time()
            and (state.get("off") or {}).get(name) in (None, request.get("off"))
            and (request.get("paused") or not tangkeys.paused(fleet))):
        return until
    return 0


def end_restart(state, name, until=None):
    """End the request without closing any window that replaced it."""
    requests = state.get("unlock_restarts") or {}
    request = requests.get(name)
    if not request or until is not None and request.get("until") != until:
        return False
    del requests[name]
    windows = state.get("unlock_windows") or {}
    if name in windows and windows[name] == request.get("until"):
        del windows[name]
    return True


def tang_only(host):
    """Boot SSH is off because Tang should suffice. Only a live proof may take it out."""
    return getattr(host, "boot_ssh_reason", None) == "" and host.boot_ssh_disk and wanted(host) and not host.cfg["unlock"].get("ssh")


def install_ssh(host):
    """An encrypted install still needs its first boots before an apply can prove Tang."""
    return bool(host.cfg["unlock"].get("ssh")) or tang_only(host)


def takes_password(host):
    """Can its boot system take the LUKS password over SSH: where Tang is to do, until an apply has taken Boot SSH out. New install media
    bring it back: a machine installed from them may wait before any apply has seen it."""
    boot = systems.get(host.target).boot
    if not boot.SERVER:
        return False
    if host.cfg["unlock"].get("ssh"):
        return True
    word = boot_ssh_word(host.fleet, host.name)[0]
    if tang_only(host):
        return word != GONE or any(luks.on_media(host))
    # (switched off: the deployment that runs has it until the next start, so nobody waits there unseen)
    return boot is _dracut and word not in ("", GONE)


def password_reaches(host):
    """takes_password, by what was seen and not by the settings alone: not where Boot SSH is to be there and an apply took it out before."""
    return takes_password(host) and (not _boot_ssh_out(host) or any(luks.on_media(host)))


# Is Boot SSH in the boot system that a machine starts now? {machine: "WORD SECONDS"} in what the network remembers (fleetstate). It is
# there only when the running boot system was looked at and had it (THERE), and out only when it was seen out (GONE). Every other word, no
# word, and a file that cannot be read mean "not sure": then its agent binds new keys only, no old way into its disk goes, and Boot SSH is
# not taken out. An attempt writes its word before it begins, so one that failed or was cut off has left "not sure" behind; only a look
# that confirms it takes that away. A restored network knows nothing of it (fleetstate.restored).
#   try      being installed, or an installation that failed or was cut off
#   off      being taken out, the same
# CoreOS and uCore put a changed boot system beside the one that runs, and a power cut before it is written loses it: only a start shows
# that it is there. The apply is done, and its page says what waits (NEXT_START_WORDS); SECONDS is the time of that apply. After that
# start an apply has to finish some of it (NEXT_START_APPLY; cli.next_start_note).
BOOT_SSH = "boot_ssh"
THERE, GONE = "there", "gone"
# The same on the machine itself, for its agent: Boot SSH was taken out here because Tang does it alone. What the network remembers, and the
# files the agent was given by it, can be older than that (a spare control node that took over with its copy, a file fetched right before):
# with this mark it binds new keys only, whatever they say (machineagent.RINGS). Written before anything goes, and not taken away before Boot
# SSH was seen in the boot system that runs. The agent notes a new binding before it makes one, and looks for the mark after that, so one of
# the two always sees the other: a removal that finds a new binding leaves Boot SSH where it is. (With the mark there already the agent can
# only have bound new keys, and a boot system of before that is back is cleaned all the same)
BOOT_SSH_OUT = "/var/lib/kiwi-server/engine/boot-ssh.out"
MARK_OUT = r'''
out_mark=OUT_MARK new_mark=
[ -e "$out_mark" ] || { new_mark=1; mkdir -p "${out_mark%/*}" && : > "$out_mark" && sync "$out_mark" "${out_mark%/*}"; } || { echo "$out_mark could not be written" >&2; exit 1; }
if [ -n "$new_mark" ] && [ -e /run/kiwi-server/bound-anew ]; then rm -f "$out_mark"; echo bound-anew; exit 0; fi
'''.replace("OUT_MARK", BOOT_SSH_OUT)
NEXT_START_WORDS = {
    "install": ("Boot SSH", "Starts with its next reboot", ""),
    "keys": ("Boot SSH", "Updated with its next reboot", ""),
    "out": ("Boot SSH", "Goes with its next reboot", ""),
    "replace": ("Old Tang binding", "Stays until its next reboot", "Boot SSH has to start once first. Its disk is bound anew after that."),
    "tpm": ("TPM binding", "Stays until its next reboot", "Boot SSH has to start once first. The TPM binding is removed after that."),
    "remove": ("Old Tang binding", "Stays until its next reboot", "Boot SSH has to start once first. The binding is removed after that.")}
NEXT_START_APPLY = ("out", "replace", "tpm", "remove")
OLD_WAY_STAYS = ("replace", "tpm", "remove")
_SAID = re.compile(r"(%s) (\d+)" % "|".join((THERE, GONE, "try", "off") + tuple(NEXT_START_WORDS)))


def _remembers(fleet):
    """The folder with what the network remembers."""
    return os.path.dirname(os.path.abspath(fleet.resolve_path(fleetstate.FILE)))


def boot_ssh_word(fleet, name):
    """(the word, since when), or ("", 0): nothing on record, or a record that cannot be read."""
    if fleet is None:
        return "", 0
    try:
        got = _SAID.fullmatch(str((fleetstate.read(_remembers(fleet), strict=True).get(BOOT_SSH) or {}).get(name)))
    except KiwiError:
        return "", 0
    return (got.group(1), int(got.group(2))) if got else ("", 0)


def boot_ssh_there(host):
    return boot_ssh_word(host.fleet, host.name)[0] == THERE


def _boot_ssh_out(host):
    return boot_ssh_word(host.fleet, host.name)[0] == GONE


def _boot_ssh_is(host, word):
    """On record from now on; "": not known. A record that cannot be read is not written over (KiwiError)."""
    def note(state):
        if word:
            state.setdefault(BOOT_SSH, {})[host.name] = "%s %d" % (word, time.time())
        else:
            (state.get(BOOT_SSH) or {}).pop(host.name, None)
    if word not in (THERE, GONE) or boot_ssh_word(host.fleet, host.name)[0] != word:
        fleetstate.change(_remembers(host.fleet), note)


def _boot_ssh_next(host, word):
    """This start does not have it yet: noted for its page, and for the steps of this apply that follow."""
    host.boot_ssh_next = word
    _boot_ssh_is(host, word)


def next_start(fleet, name):
    """(what waits for the machine's next start: a key of NEXT_START_WORDS, since when), or ("", 0)."""
    word, since = boot_ssh_word(fleet, name)
    return (word, since) if word in NEXT_START_WORDS else ("", 0)


def boot_ssh_missing(host):
    """Is Boot SSH to be there whatever Tang does, and an apply took it out, or began to? A spare that became the control node, the last Tang
    server gone, At boot no longer Automatic: no apply may come for weeks."""
    return host.boot_ssh_disk and bool(host.cfg["unlock"].get("ssh")) and boot_ssh_word(host.fleet, host.name)[0] in (GONE, "off", "out")


def agent_may_move(host):
    """May its machine agent bind its disk to other Tang servers by itself? Not where Boot SSH has to be there first (_rebind) and is
    not known to be."""
    return not (install_ssh(host) and systems.get(host.target).boot.SERVER) or boot_ssh_there(host)


def boot_ssh_anew(host):
    """A machine that is new under this name has shown itself (its first report from install media, its first apply): what was seen of the
    one before says nothing of it. Not when its media are made: until then the old one runs, or may."""
    with _recording(host.fleet):
        got = _json_whole(host.fleet, CONTROLLER_KEYS_IN)
        if got.pop(host.name, None) is not None:
            _keep_json(host.fleet, CONTROLLER_KEYS_IN, got)
    if boot_ssh_word(host.fleet, host.name)[0]:
        _boot_ssh_is(host, "")


def _boot_key_of(host):
    """The SSH host key its boot system showed at its last apply ("ssh-ed25519 AAAA…"), or ""."""
    path = _known_hosts(host)
    lines = util.read_text(path).splitlines() if os.path.isfile(path) else []
    for address in remote.addresses(host):
        name = "[%s]:%d " % (address, ssh_port(host))
        for ln in lines:
            if ln.startswith(name):
                return " ".join(ln[len(name):].split()[:2])
    return ""


def kit(fleet, controller):
    """{made, sum, machines: [{name, addresses, port, host_key, password, ready, dropbear, pq, boot}], allow} for one
    controller. `allow`: the masters' login for Allow once (bootallow.kit), null when it may not use it. The machines: the machines whose boot system takes the LUKS password over SSH. `addresses`, `port`: its boot system on
    its own LAN, which needs no master and no VPN. `boot`: {name, address, port}, where the same boot system, with the
    same host key, answers through a master on the VPN while it waits (bootrelay.boot: its NAME-boot); null for a
    machine no master carries a tunnel for. `ready`: that controller's SSH key is in the machine's boot system. `sum`
    changes when anything in it does (not the time)."""
    from . import bootallow, bootrelay
    mine = controller_keys(fleet).get(controller) or ""
    installed = _json_at(fleet, CONTROLLER_KEYS_IN)
    versions = _json_at(fleet, BOOT_DROPBEAR)
    machines = []
    for h in fleet.hosts.values():
        try:
            if not password_over_ssh(h):
                continue
        except (KiwiError, KeyError, TypeError):        # (a machine the fleet file gets wrong: not in the kit)
            continue
        machines.append({"name": h.name, "addresses": remote.addresses(h), "port": ssh_port(h), "host_key": _boot_key_of(h),
                         "password": luks.current_key(h),
                         "ready": bool(mine) and key_print(mine) in (installed.get(h.name) or []),
                         # its boot system's dropbear, and whether it offers a hybrid post-quantum key exchange
                         # (CoreOS's is OpenSSH, which prefers one)
                         "dropbear": str(versions.get(h.name) or ""), "pq": systems.get(h.target).boot.pq_kex(versions.get(h.name)),
                         # from outside its LAN: its boot name, through a master, on the VPN, with the same host key
                         "boot": bootrelay.boot(h)})
    machines.sort(key=lambda m: m["name"])
    allow = bootallow.kit(fleet, controller)
    total = hashlib.sha256(json.dumps([machines, mine, allow], sort_keys=True).encode()).hexdigest()[:32]
    return {"made": int(time.time()), "sum": total, "machines": machines, "allow": allow}


def initramfs_ip(host):
    """The IP= for Debian's initramfs, with IFACE for the interface of the default route."""
    return _ip_setting(host)


def _known_hosts(host):
    return host.fleet.resolve_path("secrets/known_hosts.initramfs")


def boot_ssh(host, tgt):
    """SSH in the boot system of a machine without Tang servers (ssh_only). CoreOS brings up no network there unless its
    boot is told to."""
    _ssh_network(host, tgt)
    _initramfs_ssh(host, tgt)


def _ssh_network(host, tgt):
    boot = systems.for_boot_disk(host.target).boot
    if hasattr(boot, "network"):
        boot.network(host, tgt)


def _initramfs_ssh(host, tgt, servers=None, images=None, only_keys=False):
    """SSH in the initramfs, and its host key on record while the machine can vouch for it:
    the boot partition is not encrypted, so that key is the only proof of who answers. The kernels whose boot system was not
    made with it (Debian, Armbian; images_said, `images` as there). `only_keys`: the SSH keys alone are written anew, and what an
    apply left waiting for the next start still waits, since when it did."""
    from . import bootrelay
    # the masters its boot system dials, so that it is reached from outside its LAN too (backlog 209, 18 Dec 2026)
    relay = bootrelay.boot_targets(host)
    boot = systems.for_boot_disk(host.target).boot
    script = boot.prepare(host, relay)
    _json_whole(host.fleet, CONTROLLER_KEYS)    # (one that cannot be read is no empty one: no phone would unlock it any more)
    mine = controller_keys(host.fleet)          # (read once: one that goes meanwhile is in its boot system, and on record so)
    now = sorted(key_print(k) for k in mine.values())
    keys = ("\n".join(authorized_lines(host, servers, mine)) + "\n").encode()
    had = boot_ssh_word(host.fleet, host.name)[0]
    host.boot_ssh_next = ""
    if had not in OLD_WAY_STAYS:        # (those say "not sure" already, and what an apply has to finish)
        _boot_ssh_is(host, "try")
    raw, left = boot.install_ssh(host, tgt, script, keys, images)
    out = raw.decode(errors="replace").splitlines()
    key = next((ln.strip() for ln in out if ln.startswith("ssh-ed25519 ")), "")
    if not key:
        raise KiwiError("%s: the initramfs has no SSH host key" % host.name)
    said = next((ln.split(None, 1)[1].strip() for ln in out if ln.startswith("dropbear ") and len(ln.split()) > 1), "")
    # (running: what is staged is an OS update, and the boot system of now has exactly this already)
    waits = "boot-pending" in out and "boot-running" not in out
    with _recording(host.fleet):
        if said:                # which key exchanges its boot system offers (the unlock kit's `pq`)
            got = _json_whole(host.fleet, BOOT_DROPBEAR)
            if got.get(host.name) != said:
                _keep_json(host.fleet, BOOT_DROPBEAR, dict(got, **{host.name: said}))
        path = _known_hosts(host)
        lines = util.read_bytes(path).decode().splitlines() if os.path.isfile(path) else []
        for address in remote.addresses(host):
            name = "[%s]:%d" % (address, ssh_port(host))
            lines = [ln for ln in lines if not ln.startswith(name + " ")] + ["%s %s" % (name, key)]
        lines = bootrelay.named(host, lines, key)   # and under its boot name (docs/design/one-address.md)
        util.write_bytes(path, ("\n".join(lines) + "\n").encode(), 0o600)
        # which controllers' keys its boot system has now: the kit says `ready` by it (a kernel's that was not made has the ones of
        # before, and may still let a controller in that is gone)
        got = _json_whole(host.fleet, CONTROLLER_KEYS_IN)
        if not waits and install_ssh(host):
            if not left and got.get(host.name) != now:
                _keep_json(host.fleet, CONTROLLER_KEYS_IN, dict(got, **{host.name: now}))
            elif left and had == GONE and host.name in got:     # (in some of its kernels again)
                _keep_json(host.fleet, CONTROLLER_KEYS_IN, {m: k for m, k in got.items() if m != host.name})
    # last, when all of that is written: is it in the boot system that runs?
    if waits:
        if had == THERE and "boot-asis" in out:         # (nothing was changed: an OS update waits there, and brings it along)
            _boot_ssh_is(host, THERE)
        elif only_keys and had in OLD_WAY_STAYS:
            host.boot_ssh_next = had
        else:
            _boot_ssh_next(host, "keys" if had in (THERE, "keys") or "boot-older" in out else "install")
    elif not left or not images_left(host)[1]:          # (an older kernel's that was not made: only a person at its screen starts it)
        if not (only_keys and had in OLD_WAY_STAYS):
            if had != THERE:                            # (before the word: cut off between the two, the next look does both again)
                remote.run(tgt, "rm -f " + BOOT_SSH_OUT)
            _boot_ssh_is(host, THERE)
    # its tunnel key on record, and on the masters it dials (backlog 209)
    bootrelay.took(host, out, relay)
    return left


LEASH_PATH = "/usr/local/sbin/kiwi-leash"
LEASH_SCRIPT = r'''#!/bin/sh
# kiwi-server's leash (docs/design/control-plane.md): this machine saw the rings of its own site
# since boot and has not reached them for MINUTES minutes: it was carried off, or the house is
# without its network. It restarts into its locked state. Opened by hand without them, it never
# saw them, and stays.
urls="URLS"; minutes=MINUTES
seen=/run/kiwi-leash.seen; gone=/run/kiwi-leash.gone
for u in $urls; do
    if curl -fs --max-time 5 -o /dev/null "$u/adv"; then
        : > "$seen"; rm -f "$gone"; exit 0
    fi
done
[ -f "$seen" ] || exit 0
now=$(date +%s)
[ -f "$gone" ] || { echo "$now" > "$gone"; exit 0; }
since=$(cat "$gone")
[ $((now - since)) -ge $((minutes * 60)) ] || exit 0
logger -t kiwi-leash "the rings of this machine's site ($urls) have not answered for $minutes minutes: restarting into the locked state"
[ ! -x SELF_PATH ] || SELF_PATH off >/dev/null || exit 0       # (it would unlock itself again: tried again in a minute)
mkdir -p /run/kiwi-server && echo "the leash: its site's rings did not answer for $minutes minutes" > /run/kiwi-server/going-down
systemctl reboot
'''.replace("SELF_PATH", selfunlock.PATH)
INSTALL_LEASH = ("set -eu\n" + unitsh.PRELUDE + r'''
install -d /usr/local/sbin
cat > %(path)s.new
chmod 0755 %(path)s.new
mv %(path)s.new %(path)s
kiwi_unit kiwi-leash.service <<'UNIT'
[Unit]
Description=kiwi-server: lock again when the Tang servers of this site are gone (the leash)

[Service]
Type=oneshot
ExecStart=%(path)s
UNIT
kiwi_unit kiwi-leash.timer <<'UNIT'
[Unit]
Description=kiwi-server: the leash, every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min

[Install]
WantedBy=timers.target
UNIT
kiwi_reload
kiwi_enable --now kiwi-leash.timer
''') % {"path": LEASH_PATH}
REMOVE_LEASH = """
if [ -f /etc/systemd/system/kiwi-leash.timer ]; then
    systemctl disable -q --now kiwi-leash.timer 2>/dev/null || true
    rm -f /etc/systemd/system/kiwi-leash.timer /etc/systemd/system/kiwi-leash.service %s /run/kiwi-leash.seen /run/kiwi-leash.gone
    systemctl daemon-reload
    echo removed
fi
""" % LEASH_PATH


def leash_urls(host, wanted_tree):
    """The ring URLs at the machine's own site (its LAN), out of the rings it is bound to."""
    mine = _lan(host)
    out = []
    subs = ((wanted_tree or {}).get("pins") or {}).get("sss")
    # with a switch ring: its usual rings only; the switch ring is stopped on purpose (auto-unlock off)
    urls = sorted(u for s in subs for u in tang_urls(s)) if subs and wanted_tree.get("t") == 1 else tang_urls(wanted_tree)
    for p in [{"url": u} for u in urls]:
        try:
            h = urllib.parse.urlsplit(p["url"]).hostname
            if mine and h and ipaddress.ip_address(h) in mine.network:
                out.append(p["url"])
        except ValueError:
            continue
    return out


def leash_script(host, wanted_tree):
    """The leash for this machine, or None without one. KiwiError: wanted, but no ring at its site."""
    got = host.cfg["unlock"].get("leash")
    minutes = 10 if got is True else int(got or 0)          # leash: true is the design's ten minutes
    if minutes <= 0:
        return None
    urls = leash_urls(host, wanted_tree)
    if not urls:
        raise KiwiError("%s: unlock.leash needs a Tang server at its own site (on its LAN, a static IP address): it locks the "
                        "machine when that Tang server is gone" % host.name)
    return LEASH_SCRIPT.replace("URLS", " ".join(urls)).replace("MINUTES", str(max(minutes, 5)))


def _proven(host, failed):
    """May what opened its disk, at its start and just now, count as its Tang servers? `failed`: {(Tang server, its machine): why it could
    not be asked, or could not say that no emergency key answered since that start (tangkeys.lend)}. Where one of them is enough,
    whichever answered will do. With an emergency key, any one of them may have opened it with that alone: each has to say it did not."""
    return not emergency(host) or not {str(r) for r, _m in failed} & {str(r) for r in host.cfg["unlock"]["rings"]}


def _ways_of(host, servers):
    """The trees that its settings name, with one way to each Tang server or two, without their keys: known also while none of them answers.
    () where the way to one cannot be told."""
    u, main = host.cfg["unlock"], []
    for ring in u["rings"]:
        if ring not in (servers or {}) and not (u.get("via") or {}).get(ring):
            return ()
        try:
            main.append(tang_pin(host, ring, *(servers or {}).get(ring, (None, 0)), {}))
        except KiwiError:
            return ()
    now = main if emergency(host) else None
    return tuple(tree_of(main, int(u["threshold"]), now, route=route) for route in (None, 0, -1))


def another_way(host, tgt, servers):
    """Does its disk open otherwise than its settings say: with other Tang servers, at other addresses, with another number of them, with
    keys that its Tang server lost, or with none of them? By its disk; by the record of its last binding where the disk or the settings' way
    cannot be told."""
    from . import tangkeys
    if tangkeys.lost(host.fleet, host.name):
        return True
    trees = _ways_of(host, servers)
    try:
        listing = _listing(host, tgt, luks.current_key(host))
    except KiwiError:
        listing = None
    if trees and listing is not None:
        return not _bound(listing) or bool(_other_ways(listing, trees))
    return tangkeys.applied(host.fleet).get(host.name) != tangkeys.binding(host.cfg["unlock"])


def keep_boot_ssh(host, tgt, servers=None, images=None):
    """Tang is to do, and has not been seen to: Boot SSH is kept up to date meanwhile, as with the switch on (the controllers' keys of now,
    every kernel). That is no unfinished apply: a restart that Tang opened may be weeks away, and the apply after it takes Boot SSH out.
    Out already, it stays out, unless its disk still opens otherwise than its settings say: the Tang servers it is bound to may go now."""
    back = _boot_ssh_out(host)
    if back and not another_way(host, tgt, servers):
        return
    try:
        _ssh_network(host, tgt)
        _initramfs_ssh(host, tgt, servers, images)
        if back and images_left(host)[1]:
            raise KiwiError("A boot image could not be updated.")
    except KiwiError as e:
        host.boot_ssh_failed = True
        util.warn("%s: Boot SSH could not be brought up to date. Apply will try again. %s" % (host.name, str(e).splitlines()[-1][:160]))
        return
    if back:
        util.say(BOOT_SSH_BACK % host.name)
        return
    util.say("%s: Boot SSH stays until Tang has unlocked the disk at a start%s"
             % (host.name, " without its emergency key" if emergency(host) else ""))


def boot_ssh_off(host, tgt, images=None, proven=False):
    """Remove Boot SSH and its tunnel key. An explicit switch needs no Tang proof."""
    if tang_only(host) and not proven:
        return False
    from . import bootrelay
    boot = systems.get(host.target).boot
    if host.cfg["unlock"].get("ssh") or not boot.SERVER or _way(host) == "not encrypted":
        return False            # (a disk that is not encrypted never had it)
    had = boot_ssh_word(host.fleet, host.name)[0]
    try:
        if had not in (GONE, "out"):    # (out before: only looked at again, and a look that fails brings nothing back)
            _boot_ssh_is(host, "off")
        out, left = boot.remove(host, tgt, images, MARK_OUT if proven else "rm -f %s\n" % BOOT_SSH_OUT)
        went = b"removed" in out.splitlines()
    except KiwiError as e:
        host.boot_ssh_failed = True
        util.warn("%s: its Boot SSH is off, but still in its boot system: %s. The next apply tries again" % (host.name, str(e).splitlines()[-1][:160]))
        return False
    if b"bound-anew" in out.splitlines():       # (its agent bound it since that start was looked at: that binding has opened none)
        if had == THERE:
            _boot_ssh_is(host, THERE)
        if had != GONE:
            util.say("%s: Boot SSH stays until Tang has unlocked the disk at a start: it was bound anew just now" % host.name)
        return False
    if b"boot-pending" in out.splitlines() and b"boot-clean" not in out.splitlines():      # (clean: the staged one is an OS update)
        if went or had != GONE:         # (a deployment of before that is back has it, whatever was seen before)
            _boot_ssh_next(host, "out")
        if went:
            util.say("%s will stop using Boot SSH when the new deployment starts." % host.name)
        return went
    bootrelay.no_boot_ssh(host)
    if left:
        host.boot_ssh_failed = True
        return False          # a failed purge or an old boot image can still let those controllers in
    with _recording(host.fleet):
        got = _json_whole(host.fleet, CONTROLLER_KEYS_IN)       # (no controller's key is in its boot system any more)
        if got.get(host.name) != []:
            _keep_json(host.fleet, CONTROLLER_KEYS_IN, dict(got, **{host.name: []}))
    _boot_ssh_is(host, GONE)
    if went:
        util.say("%s: Boot SSH is out of its boot system%s" % (host.name, boot.removal_note(out)))
    return went


BOOT_SSH_BACK = "%s: Boot SSH is back until Tang has unlocked the disk at a start: the way to its Tang servers is a new one"


class BootSSHFailed(KiwiError):
    """The boot system could not be updated."""


class BootSSHWaits(KiwiError):
    """Its boot system with Boot SSH is there from its next start on: what would replace the way in of now waits for that."""


def waits(binding):
    """What a person does about it: the control node finishes it by itself after that start (Control.bind_tick)."""
    return "The %s stays until it has started with Boot SSH. %s" % (
        binding, "Reboot it." if os.environ.get("KIWI_CONTROL_HOST") else "Reboot it, then apply again.")


TPM_STAYS = "The TPM binding stays. "


def select_relays(host, area):
    # Two required servers, each over two masters, plus the emergency key take
    # about 24 KiB. The default 16 KiB area holds only 12 KiB of JSON.
    host.relay_urls = host.extra_relays if luks.metadata_bytes(area) >= 32768 else {}


def _binding_trees(host, servers, fresh=False):
    if not getattr(host, "relay_urls", None):
        return tree(host, servers, fresh), ()
    keys = _tree_pins(host, servers, fresh)
    return tree_of(*keys), (tree_of(*keys, route=0), tree_of(*keys, route=-1))


def _boot_ssh_first(host, tgt, servers, images=None):
    """Boot SSH in its boot system, before its binding changes. An older kernel's that was not made does not hold the binding up: only
    a person at its screen starts that one. (`boot_ssh_next` is "install" then where only its next boot system has it.)"""
    try:
        _ssh_network(host, tgt)
        if _initramfs_ssh(host, tgt, servers, images) and images_left(host)[1]:
            raise KiwiError("A boot image could not be updated.")
    except KiwiError as e:
        host.boot_ssh_failed = True
        raise BootSSHFailed(str(e)) from e


def bind(host, tgt, servers, force=False):
    """Bind the disk to the host's rings; what is already right stays as it is. `force`: bound
    again even so, to the rings' keys as they are now (a ring's keys were rotated)."""
    from . import rings as ringsmod
    system = systems.for_boot_disk(host.target)
    boot = system.boot
    if hasattr(system.disk, "console_key"):
        system.disk.console_key(host, tgt, servers)
    key = luks.current_key(host)
    if not key:
        raise KiwiError("%s: unlock: is set but its LUKS password is not on record (secrets/luks/%s.key)" % (host.name, host.name))
    if isinstance(getattr(host, "extra_relays", None), dict):
        # The installed disk may have changed since the last report.
        select_relays(host, remote.run(tgt, luks.SYSTEM_METADATA).decode(errors="replace").strip())
    wanted_tree, singles = _binding_trees(host, servers, force)
    leash = leash_script(host, wanted_tree)     # (a leash that cannot work is refused before the disk changes)
    said = set()        # the kernels whose boot system was not made, said once
    if hasattr(boot, "before_bind"):
        boot.before_bind(host, tgt, said)
    # Boot SSH first, whoever wants it: after another binding it is the only way in until that one has opened a start
    ssh, failed = bool(host.cfg["unlock"].get("ssh")), None
    if ssh:
        try:
            _boot_ssh_first(host, tgt, servers, said)
        except BootSSHFailed as e:
            if getattr(host, "boot_ssh_reason", "") != "set":
                raise
            failed = e          # (a first binding is one way more, and new keys are no new way: made all the same, and this said at the end)
    # (asked only while there is a Boot SSH to take out, or one half out, and before a new binding: that one has opened no start yet. Not
    # while a person has to open it: automatic unlock is paused, or its Tang servers are switched off)
    alone = tang_only(host)
    now, proof, start = time.monotonic(), None, None
    if alone and boot_ssh_word(host.fleet, host.name)[0] in (THERE, "off", "out") \
            and not waits_for_a_person(host) and not ringsmod.held_off(host):
        word = remote.run(tgt, OPENED_BY_TANG).split()
        if word[:1] == [b"tang"] and word[1:] and word[1].isdigit():
            proof, start = [], now - int(word[1]) if emergency(host) else None
    changed = _rebind(host, tgt, key, wanted_tree, force=force, servers=servers, singles=singles, proof=proof, failed=failed, start=start)
    if not ssh and hasattr(boot, "after_bind"):
        boot.after_bind(host, tgt)
    # (CoreOS too: one that stood alone first opened with its password only, and never rebooted for updates again once it
    # had Tang servers; the first-use walk, 16 December 2026)
    if b"removed" in remote.run(tgt, REMOVE_KEY_ONLY):
        util.say("%s: its disk unlocks automatically again: it reboots for updates in its maintenance window again" % host.name)
    if hasattr(system.disk, "after_binding"):
        system.disk.after_binding(host, tgt, key)
    if forwarded(host) and not opened_unasked(host) and not selfunlock.updates(host):
        # it waits at boot for someone to forward the ring: it must not reboot unasked
        remote.run(tgt, "systemctl disable --now kiwi-reboot-if-required.timer kiwi-staged-reboot.timer zincati.service 2>/dev/null || true")
    # and no machine restarts for updates while the rings that open it do not answer
    remote.run(tgt, "KIWI_WAY=%s KIWI_BOUND='%s'\n%s" % (getattr(host, "bound_way", ""), getattr(host, "bound_note", ""), INSTALL_RINGS_ANSWER),
               RINGS_ANSWER.encode())
    if leash:
        remote.run(tgt, INSTALL_LEASH, leash.encode())
        util.say("%s: the leash is on: when the Tang servers of its site are gone for a while it reboots locked" % host.name)
    elif b"removed" in remote.run(tgt, REMOVE_LEASH):
        util.say("%s: the leash is off" % host.name)
    if not ssh and not alone:
        boot_ssh_off(host, tgt, said)
        if hasattr(boot, "timeouts"):
            boot.timeouts(host, tgt)
    if failed:
        raise failed
    if ssh and hasattr(boot, "ssh_installed"):
        boot.ssh_installed(host)
    try:        # its data disks: bound to the same keys, its LUKS password in a second key slot
        got = data_disks(host, tgt, wanted_tree, servers=servers, anew=force, singles=singles)
    except KiwiError as e:
        if force:
            raise
        util.warn("%s: the key slots of its data disks were not looked at: %s" % (host.name, str(e).splitlines()[-1][:160]))
        got = {}
    # Keep the old keys and servers until every disk has the new binding.
    # (one that came with a filesystem of its own has no key slots)
    left = [at for at, way in data_rows(host) if got.get(at) not in ("bound" if way == "tang" else "file", "plain")]
    # (new keys wait for no disk that is not there, a second backup disk in a drawer: its LUKS password opens it once it is back; nor for
    # one the role has not set up yet)
    there = [at for at in left if got.get(at) not in ("missing", "absent")]
    if force and there:
        raise KiwiError("%s: its data disk at %s is still bound to the old Tang keys: %s" % (host.name, there[0], got.get(there[0]) or "not looked at"))
    if not left:
        from . import tangkeys
        tangkeys.applied_now(host.fleet, host.name, tangkeys.named_on(host.fleet, host.cfg["unlock"]))
    if alone:
        removed = False
        # (out before: looked at again, as with the switch off. A deployment of before that is back has it, with the keys of then)
        # (not known to be there: put in once more first, and the apply after that start takes it out)
        if _boot_ssh_out(host) or proof and not there and not images_left(host)[0]:
            removed = boot_ssh_off(host, tgt, said, proven=True)
        else:
            keep_boot_ssh(host, tgt, servers, said)
        if (removed or _boot_ssh_out(host)) and hasattr(boot, "timeouts"):
            boot.timeouts(host, tgt)
    return changed


# ---- data disks (docs/design/disks.md, "How a data disk is keyed") -----------------------------------------------
def data_way(host):
    """How a data disk of this machine is keyed when it is encrypted: "tang" (its disk opens with Tang servers it
    reaches by itself: the data disk is bound to the same ones, and has the machine's LUKS password in a second key
    slot; no key file), "file" (its system disk is encrypted and it has no such Tang servers: a key from the seed, in a
    file on the system disk), or "" (its system disk is not encrypted: no key may lie there, so its data disks are
    not encrypted either). A Tang server somebody forwards to its boot system answers nothing once the machine runs:
    such a machine keeps the key file."""
    if plain_system(host) or host.cfg.get("encryption", True) is False:
        return ""
    return "tang" if wanted(host) and not forwarded(host) else "file"


def data_name(at):
    """A data disk's name on its machine (its device-mapper name and its key file's) from the place it is mounted at,
    as the role makes it (roles.mount_lines). On CoreOS /mnt is /var/mnt: the scripts there ask the machine."""
    return "kiwi-data" + str(at).replace("/", "-")


def data_key(host, at):
    """The key of the data disk at `at` (a machine that keeps a key file): from the seed, so a machine installed
    anew opens the disk again."""
    return host.secrets.derive_secret(host.hostname, "disk", at)


def data_rows(host):
    """[(place, way)] of this machine's data disks that are encrypted (their lines in `mounts`)."""
    from . import config
    if not host.cfg.get("mounts"):
        return []
    way = data_way(host)
    return [(at, way) for _d, at, _f, enc in config.mounts_of(host.cfg, system_plain=not way) if enc and way]


# Before the role, on a machine that keeps key files: the key of each data disk into its file, where there is none yet
# (the role encrypts an empty disk with it, and opens one with it). Never over another key that is there: that one may be
# the only thing that opens its disk (a new seed gives a new key: DATA_SCRIPT changes it on the disk first). The network's
# goes beside it then (NAME.key.net), and the role takes it when it opens the disk and the one there does not.
# stdin: "PLACE KEY" a line, the key in base64. The file lies on the system disk, which is encrypted (atrest.check).
PUT_KEYS_SCRIPT = r"""
set -eu
umask 077
mkdir -p /etc/kiwi-server/disks && chmod 0700 /etc/kiwi-server/disks       # (its folder alone: /etc/kiwi-server stays as it is)
while read -r at key; do
    [ -n "$at" ] || continue
    name=kiwi-data$(realpath -m "$at" | tr / -); kf=/etc/kiwi-server/disks/$name.key
    # (a disk that came with a filesystem of its own is not in LUKS: the role's table says so, and it needs no key)
    [ "$(awk -v n="$name" '$1 == n {print $4; exit}' %s 2>/dev/null)" = plain ] && continue
    printf '%%s' "$key" | base64 -d > "$kf.new" && sync "$kf.new"
    if [ ! -s "$kf" ]; then mv "$kf.new" "$kf"; echo "key $at"
    elif [ "$(sha256sum < "$kf")" = "$(sha256sum < "$kf.new")" ]; then rm -f "$kf.new" "$kf.net"
    else mv "$kf.new" "$kf.net"; fi
done
""" % luks.DATA_TABLE


def put_data_keys(host, tgt):
    """The keys of this machine's data disks into their files on its system disk, before its role runs (a machine
    that keeps key files, data_way). Over SSH on stdin: never in the role script."""
    rows = [(at, way) for at, way in data_rows(host) if way == "file"]
    if not rows:
        return 0
    data = "".join("%s %s\n" % (at, util.b64(data_key(host, at))) for at, _w in rows)
    return remote.run(tgt, PUT_KEYS_SCRIPT, data.encode()).decode(errors="replace").count("key ")


# After the role: each encrypted data disk gets the key slots its machine's way asks for. stdin: the machine's LUKS
# password (an empty line: none on record), how many earlier ones follow and those (a `rotate luks` that a disk
# missed), the Clevis tree (after a tab, the same without extra ways), its outer threshold and its Tang URLs (empty lines: the machine keeps key files), then
# "PLACE WAY KEY" a line (KEY: the key file's content in base64, or -).
#
# Every step is made with something that opens the disk now, and the new way in is tried before an old one goes, so a
# run that is cut off leaves a disk that opens, and the next run goes on. In order:
#   1. the LUKS password: in place of an earlier one, or added (opened with the key file or the Tang binding);
#   2. tang: bound to the tree when it is bound otherwise, or to Tang keys that are gone; then, only when the Tang servers gave the key from this
#      machine just now and the LUKS password opens it, the key file's slot and the key file go;
#      file: the key file opens it (a new key from a new seed is added, the file changed, the old key's slot removed),
#      and no Tang binding stays on it.
# stdout, a line per disk: "data PLACE STATE…": bound | file (its way is in place), waits WHY (it opens as before),
# plain (not in LUKS), absent (the role has not set it up yet), missing (not plugged in), locked (nothing here opens it), failed WHAT.
DATA_SCRIPT = luks._PRELUDE + luks.TANG_ROOM + BINDS + r"""
table=%s eng=${KIWI_AGENT_ENGINE:-/var/lib/kiwi-server/engine}
IFS= read -r pw; IFS= read -r nold
printf %%s "$pw" > "$d/pw"
i=0; while [ "$i" -lt "${nold:-0}" ]; do i=$((i + 1)); IFS= read -r o; printf %%s "$o" > "$d/old$i"; done
IFS="$(printf '\t')" read -r tree plain; IFS= read -r want_t; IFS= read -r want_u
exec 3<&0 </dev/null        # (the disks' lines on a descriptor of their own: no tool below may read them away)
while read -r at way key <&3; do
    [ -n "$at" ] || continue
    rm -f "$d/kf" "$d/kf.old" "$d/cl" "$d/said" "$d/err"
    # (the place stays as the settings name it, whoever asked looks it up by that: /mnt is /var/mnt on CoreOS)
    real=$(realpath -m "$at"); name=kiwi-data$(printf %%s "$real" | tr / -)
    uuid=$(awk -v n="$name" '$1 == n {print $2; exit}' "$table" 2>/dev/null)
    case $uuid in '') echo "data $at absent"; continue ;; -) echo "data $at plain"; continue ;; esac
    dev=$(blkid -c /dev/null -U "$uuid" 2>/dev/null) || dev=
    [ -b "$dev" ] || { echo "data $at missing"; continue; }
    kf=/etc/kiwi-server/disks/$name.key
    opens() { cryptsetup open --test-passphrase --key-file="$1" ${2:+--key-slot "$2"} "$dev" >/dev/null 2>&1; }
    same() { [ -e "$1" ] && [ -e "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
    # (no list is no proof that it has no binding. A LUKS1 disk without one has none: Clevis fails there)
    listing=
    if [ "$way" = tang ] || { [ "$way" = file ] && command -v clevis >/dev/null; }; then
        listing=$(clevis luks list -d "$dev" 2>/dev/null) || listing=
        case "$(binds "$dev") $listing" in unknown*|"bound ") echo "data $at failed The bindings in the LUKS header could not be checked."; continue ;; esac
    fi
    by_tang() {     # [SLOT]: the key its Tang servers give for it (in that slot), from this machine, now: into $d/cl
        : > "$d/cl"
        for x in ${1:-$sss}; do
            # (the last line: cryptsetup's warning on a machine low on memory comes before the key, ADD_KEY_SCRIPT)
            timeout 40 clevis luks pass -d "$dev" -s "$x" 2>/dev/null > "$d/said" && tail -n 1 "$d/said" > "$d/cl" && [ -s "$d/cl" ] && opens "$d/cl" "$x" && return 0
            : > "$d/cl"
        done
        return 1
    }
    # (and not only by its emergency key, before what else opens it goes; $x: the slot that gave its key)
    by_required() { by_tang ${1:+"$1"} && required_open "$dev" "$x"; }
    auth=
    if [ -s "$d/pw" ] && opens "$d/pw"; then auth=$d/pw; fi
    i=0
    while [ "$i" -lt "${nold:-0}" ]; do         # an earlier LUKS password of the machine: out, the present one in its place
        i=$((i + 1))
        [ -s "$d/pw" ] && opens "$d/old$i" || continue
        if [ -n "$auth" ]; then cryptsetup luksRemoveKey --batch-mode "$dev" "$d/old$i" || { echo "data $at failed its earlier LUKS password stays"; continue 2; }
        else cryptsetup luksChangeKey --batch-mode --key-file="$d/old$i" "$dev" "$d/pw" && opens "$d/pw" \
                || { echo "data $at failed its LUKS password was not replaced"; continue 2; }
             auth=$d/pw
        fi
        echo "data $at password replaced"
    done
    if [ -z "$auth" ] && [ -s "$kf" ] && opens "$kf"; then auth=$kf; fi
    if [ -z "$auth" ] && [ "$way" = password ]; then
        listing=$(clevis luks list -d "$dev" 2>/dev/null) || { echo "data $at locked"; continue; }
    fi
    sss=$(printf '%%s\n' "$listing" | sed -n 's/^\([0-9][0-9]*\): sss .*/\1/p')
    if [ -z "$auth" ] && by_tang; then auth=$d/cl; fi
    [ -n "$auth" ] || { echo "data $at locked"; continue; }
    if [ -s "$d/pw" ] && [ "$auth" != "$d/pw" ]; then
        cryptsetup luksAddKey --batch-mode --key-file="$auth" "$dev" "$d/pw" && opens "$d/pw" || { echo "data $at failed its LUKS password was not added"; continue; }
        auth=$d/pw
        echo "data $at password added"
    fi
    [ "$auth" != "$d/pw" ] || echo "data $at opens $uuid"       # (kept on record: luks.data_ids)
    if [ "$way" = password ]; then      # (`rotate luks`: its LUKS password alone)
        echo "data $at password"
    elif [ "$way" = tang ]; then
        [ -n "$tree" ] || { echo "data $at waits its Tang servers were not asked"; continue; }
        # (more than one binding: the power went after the new one was made and before the old one was gone. One that opens the disk now stays:
        # with both there is no room for another in a small header, at no apply any more)
        if [ "$(printf '%%s' "$sss" | wc -w)" -gt 1 ]; then
            for slot in $sss; do
                by_required "$slot" || continue
                for x in $sss; do [ "$x" = "$slot" ] || clevis luks unbind -f -d "$dev" -s "$x" >/dev/null 2>&1 || true; done
                listing=$(clevis luks list -d "$dev" 2>/dev/null) || listing=
                sss=$(printf '%%s\n' "$listing" | sed -n 's/^\([0-9][0-9]*\): sss .*/\1/p')
                [ "$sss" = "$slot" ] || { echo "data $at failed The bindings in the LUKS header could not be checked."; continue 2; }
                break
            done
        fi
        slots=$(printf '%%s\n' "$listing" | sed -n 's/^\([0-9]*\): .*/\1/p' | tr '\n' ' ')
        have_t=$(printf '%%s\n' "$listing" | head -n 1 | sed -n "s/^[0-9]*: sss '{\"t\":\([0-9]*\).*/\1/p")
        have_u=$(printf '%%s\n' "$listing" | grep -o '"url":"[^"]*"' | cut -d'"' -f4 | LC_ALL=C sort -u | tr '\n' ' ')
        stale=; short=; is=
        if [ "$key" = stale ] || [ "$(printf '%%s' "$slots" | wc -w)" != 1 ] || [ "$have_t" != "$want_t" ] || [ "$have_u" != "$want_u" ]; then stale=1
        elif [ "$key" = right ]; then
            is=$tree   # (bound to the keys wanted, as its token says: a Tang server may be silent for this machine now, by its At boot)
        elif ! by_tang; then
            # the same Tang servers and no key: away, or its binding is to Tang keys that are gone (the disk was not
            # plugged in while they were rotated). When one answers, it is bound anew to the keys they have now
            for u in $want_u; do timeout 15 curl -sf "$u/adv" >/dev/null 2>&1 && stale=1 && break; done
            [ -n "$stale" ] || { echo "data $at waits its Tang servers do not give its key from this machine now"; continue; }
        fi
        if [ -n "$stale" ]; then
            take=$tree
            tang_fits "$dev" "$tree" || {
                [ "$?" = 4 ] || { echo "data $at failed $unknown_room"; continue; }
                if [ "$key" = plain ]; then stale=
                elif [ -z "$plain" ]; then echo "data $at failed $no_room"; continue
                else
                    take=$plain
                    tang_fits "$dev" "$take" || {
                        if [ "$?" = 4 ]; then echo "data $at failed $no_room"; else echo "data $at failed $unknown_room"; fi
                        continue
                    }
                fi
                short=1
            }
            if [ -n "$stale" ] && ! tang_answers "$take"; then
                echo "data $at waits its new Tang servers do not give its key from this machine now"; continue
            fi
            if [ -n "$stale" ] && ! clevis luks bind -y -k "$auth" -d "$dev" sss "$take" >/dev/null 2>"$d/err"; then
                echo "data $at failed it was not bound to the Tang servers: $(tail -n 1 "$d/err" | cut -c1-120)"; continue
            fi
        fi
        if [ -n "$stale" ]; then
            fresh=$(new_sss_slot "$dev" "$slots")
            [ -n "$fresh" ] || { echo "data $at failed The new slot could not be identified."; continue; }
            # (not proven, it goes again, the first one too: the next apply would take it for right and have no Tang server answer)
            if ! by_required "$fresh"; then
                clevis luks unbind -f -d "$dev" -s "$fresh" >/dev/null 2>&1
                echo "data $at waits its new Tang servers do not give its key from this machine now"; continue
            fi
            sss=$fresh
            for slot in $slots; do clevis luks unbind -f -d "$dev" -s "$slot" >/dev/null 2>&1 || true; done
            is=$take slots=$fresh
            echo "data $at bound now"
        fi
        [ -z "$short" ] || echo "data $at one way only"
        if [ -s "$kf" ]; then
            [ -s "$d/pw" ] || { echo "data $at waits the machine has no LUKS password on record"; continue; }
            by_required || { echo "data $at waits its Tang servers do not give its key from this machine now"; continue; }
            if opens "$kf"; then cryptsetup luksRemoveKey --batch-mode "$dev" "$kf" || { echo "data $at failed its key file's slot stays"; continue; }; fi
            rm -f "$kf"; sync /etc/kiwi-server/disks 2>/dev/null || true
        fi
        # (the same key under the disk's own name, roles.ks_own_key; one that is another disk's stays)
        own=/etc/kiwi-server/disks/$uuid.key
        if [ -s "$own" ] && [ -s "$d/pw" ] && by_required && { ! opens "$own" || cryptsetup luksRemoveKey --batch-mode "$dev" "$own"; }; then
            rm -f "$own"; sync /etc/kiwi-server/disks 2>/dev/null || true
        fi
        # (as bound_note for its system disk: with these keys, by its very token)
        if [ -n "$is" ] && [ -d "$eng" ] && t=$(token_sum "$dev" "${slots%% }") && [ -n "$t" ]; then
            echo "$(printf %%s "$is" | sha256sum | cut -c1-32) $t" > "$eng/rings.$uuid.bound"
        fi
        echo "data $at bound"
    else
        if [ "$key" != - ]; then
            printf '%%s' "$key" | base64 -d > "$d/kf"
            if ! opens "$d/kf"; then
                cryptsetup luksAddKey --batch-mode --key-file="$auth" "$dev" "$d/kf" && opens "$d/kf" || { echo "data $at failed its key was not added"; continue; }
            fi
            if ! same "$d/kf" "$kf"; then
                [ -s "$kf" ] && cp "$kf" "$d/kf.old"
                install -d -m 0700 /etc/kiwi-server/disks
                # (in its place for good before a slot goes: after a power cut the file could be the old one again, and open nothing)
                (umask 077; cat "$d/kf" > "$kf.new" && sync "$kf.new" && mv "$kf.new" "$kf" && sync /etc/kiwi-server/disks) || { echo "data $at failed its key file was not written"; continue; }
                # the key the file held before goes from the disk: never the one that is in the file now
                if [ -s "$d/kf.old" ] && ! same "$d/kf.old" "$d/kf" && opens "$d/kf.old"; then cryptsetup luksRemoveKey --batch-mode "$dev" "$d/kf.old" || true; fi
                echo "data $at key changed"
            fi
        fi
        [ -s "$kf" ] && opens "$kf" || { echo "data $at waits its key file does not open it"; continue; }
        own=/etc/kiwi-server/disks/$uuid.key       # (what the machine made while it had Tang servers)
        if [ -s "$own" ] && { same "$own" "$kf" || ! opens "$own" || cryptsetup luksRemoveKey --batch-mode "$dev" "$own"; }; then rm -f "$own"; fi
        for slot in $(printf '%%s\n' "$listing" | sed -n 's/^\([0-9]*\): \(sss\|tang\) .*/\1/p'); do
            clevis luks unbind -f -d "$dev" -s "$slot" >/dev/null 2>&1 && echo "data $at unbound"
        done
        echo "data $at file"
    fi
done
[ -x %s ] && %s --once >/dev/null 2>&1       # what its report says of them, as they are now
true
""" % (luks.DATA_TABLE, luks.DATA_OPENER, luks.DATA_OPENER)


DATA_FINE = ("bound", "file", "password", "plain", "absent")     # DATA_SCRIPT's last word of a disk that needs nothing more

# The Clevis tokens of its data disks: public, the advertisements each binding was made with (_bound_keys). stdin: a place a
# line. stdout: "data PLACE token JSON" for each binding of a disk that is there
DATA_TOKENS = r"""
table=%s
while read -r at; do
    [ -n "$at" ] || continue
    real=$(realpath -m "$at"); name=kiwi-data$(printf %%s "$real" | tr / -)
    uuid=$(awk -v n="$name" '$1 == n {print $2; exit}' "$table" 2>/dev/null)
    case $uuid in ''|-) continue ;; esac
    dev=$(blkid -c /dev/null -U "$uuid" 2>/dev/null </dev/null) || continue
    [ -b "$dev" ] || continue
    cryptsetup luksDump "$dev" 2>/dev/null </dev/null | sed -n '/^Tokens:/,/^Digests:/s/^  \([0-9][0-9]*\): clevis$/\1/p' | while read -r t; do
        printf 'data %%s token %%s\n' "$at" "$(cryptsetup token export --token-id "$t" "$dev" 2>/dev/null </dev/null | tr -d '\n')"
    done
done
true
""" % luks.DATA_TABLE


def _data_marks(host, tgt, rows, wanted_tree, singles=()):
    """{place: "right", "plain" or "stale"}: is each data disk bound to the keys of `wanted_tree`, by its Clevis tokens, without asking
    a Tang server. A machine's own key is silent while its At boot says so (tangkeys.py): a binding that gave no key counted
    as one to keys that are gone, and was made anew at every apply. A disk whose tokens say nothing is left out: DATA_SCRIPT
    asks its Tang servers then."""
    said = remote.run(tgt, DATA_TOKENS, ("\n".join(at for at, _w in rows) + "\n").encode()).decode(errors="replace")
    lines = {}
    for ln in said.splitlines():
        parts = ln.split(" ", 3)
        if len(parts) == 4 and parts[0] == "data" and parts[2] == "token":
            lines.setdefault(parts[1], []).append("token " + parts[3])
    want, out = _sig(wanted_tree, keys=True), {}
    single = {_sig(t, keys=True) for t in singles}
    for at, got in lines.items():
        keys = _bound_keys("\n".join(got))
        if keys:
            out[at] = "stale"
            if len(got) == 1 and set(keys.values()) == {want}:
                out[at] = "right"
            elif len(got) == 1 and set(keys.values()) <= single:
                out[at] = "plain"
    return out


def data_disks(host, tgt, wanted_tree=None, servers=None, password_only=False, anew=False, singles=()):
    """The key slots of this machine's encrypted data disks, as its way asks for them (data_way, DATA_SCRIPT), after
    its role. `wanted_tree`: the Clevis tree its system disk is bound to (bind hands it over), else worked out from
    `servers` (ring_servers). `password_only`: its LUKS password alone (`rotate luks`): in place of the ones it had
    before (luks.earlier_keys). `anew`: bound again even where the binding is right and opens the disk: its Tang servers have
    new keys, and the ones it is bound to go. What each disk is now: {place: words}, the last of them "bound", "file" or "password"
    when it is as it should be. A disk that could not be changed opens as before, and its line says why. No disks: {}."""
    rows = data_rows(host)
    if not rows:
        return {}
    way = "password" if password_only else rows[0][1]
    rows = [(at, way) for at, _w in rows]
    pw = luks.current_key(host)
    before = [p for p in luks.earlier_keys(host) if p and p != pw]
    tree_line = want_t = want_u = ""
    if way == "tang":
        try:
            if wanted_tree is None and servers is not None:
                wanted_tree, singles = _binding_trees(host, servers, anew)
        except KiwiError as e:      # (a Tang server's machine is away: the disks open as before until it answers)
            util.warn("%s: its data disks were not bound to its Tang servers: %s" % (host.name, str(e).splitlines()[-1][:160]))
        if wanted_tree is not None:
            tree_line = tree_text(wanted_tree)
            if singles:
                tree_line += "\t" + tree_text(singles[0])
            want_t, want_u = str(int(wanted_tree.get("t", 1))), "".join(u + " " for u in sorted(set(tang_urls(wanted_tree))))
            if anew:                    # (no binding it has is the one that is wanted)
                want_t = "anew"
    marks, prove = {}, False
    if tree_line:
        marks = _data_marks(host, tgt, rows, wanted_tree, () if anew else singles)
        # a binding is proven, the first one too, before the ones it had go: its Tang servers answer for it these minutes (without its
        # emergency key), as for the system disk (_rebind), and no longer. One that it reaches by a forwarded port alone adds nothing: there
        # are enough without it (data_way)
        prove = (want_t == "anew" or any(marks.get(at) != "right" for at, _w in rows)) and servers is not None
    head = [pw, str(len(before))] + before + [tree_line, want_t, want_u]
    lines = ["%s %s %s" % (at, w, util.b64(data_key(host, at)) if w == "file" else marks.get(at, "-")) for at, w in rows]
    from . import tangkeys
    if prove:
        tangkeys.lend(host.fleet, servers, [host.name], 2)
    try:
        said = remote.run(tgt, DATA_SCRIPT, ("\n".join(head + lines) + "\n").encode()).decode(errors="replace")
    finally:
        if prove:
            tangkeys.unlend(host.fleet, servers, [host.name])
    out, has_it = {}, []
    for ln in said.splitlines():
        if not ln.startswith("data "):
            continue
        _d, at, words = (ln.split(" ", 2) + ["", ""])[:3]
        if words.startswith("opens "):
            has_it.append(words.split(" ", 1)[1].strip())
            continue
        out[at] = words
        if words in ("password added", "password replaced", "bound now", "key changed", "unbound"):
            util.say("%s: its data disk at %s: %s" % (host.name, at, {
                "password added": "the machine's LUKS password opens it now",
                "password replaced": "the machine's new LUKS password in place of the earlier one",
                "bound now": "bound to its Tang servers", "key changed": "a new key in its key file",
                "unbound": "its Clevis binding removed (the machine names no Tang server)"}[words]))
        elif words == "one way only":
            util.warn("%s: The data disk at %s is bound through one master only." % (host.name, at))
        elif words.startswith("failed The "):
            util.warn("%s: The data disk at %s keeps its current bindings. %s" % (host.name, at, words[7:]))
        elif words.startswith(("waits", "failed", "locked", "missing")):
            util.warn("%s: its data disk at %s %s" % (host.name, at, {
                "locked": "opens with nothing on record here (not its LUKS password, its key file or its Tang servers)",
                "missing": "is not there: its key slots stay as they are until it is"}.get(words, words.replace(
                    "waits ", "opens as before for now: ", 1).replace("failed ", "was not changed: ", 1))))
    luks.note_data(host, [u for u in has_it if re.fullmatch(r"[0-9a-fA-F-]{8,64}", u)])
    # no disk of it has an earlier LUKS password any more. (One the role has not set up yet may be the data disk of the
    # installation before, with the password that one had)
    if before and all(w in DATA_FINE and w != "absent" for w in out.values()):
        luks.forget_earlier(host)
    return out


# A person's step on a machine that runs, while its Tang servers are away: its locked data disks opened with its LUKS
# password. stdin: as DATA_SCRIPT's first lines (the password, how many earlier ones, those). Nothing of a disk's key
# slots changes and nothing is kept on the machine. After them "PLACE DISK" a line, as the machine's settings name its data
# disks: one installed anew has no table before its first role, which has to find the disk open when its Tang servers are
# away. stdout, a line per locked disk: "data PLACE opened|refused|missing", then "now PLACE STATE WAY" of every data disk
# (STATE open: opened, and mounted by the next apply). "opened N": with the password of line N, 0 the present one.
OPEN_DATA_SCRIPT = luks._PRELUDE + r"""
table=%s
IFS= read -r pw; IFS= read -r nold
printf %%s "$pw" > "$d/pw0"
i=0; while [ "$i" -lt "${nold:-0}" ]; do i=$((i + 1)); IFS= read -r o; printf %%s "$o" > "$d/pw$i"; done
cat > "$d/named"
exec </dev/null
: > "$d/rows"
[ ! -s "$table" ] || cat "$table" > "$d/rows"
while read -r at disk; do
    [ -n "$disk" ] || continue
    at=$(realpath -m "$at"); name=kiwi-data$(printf %%s "$at" | tr / -)
    awk -v n="$name" '$1 == n {f = 1} END {exit !f}' "$d/rows" && continue
    case $disk in /dev/*) dev=$disk ;; *) dev=$(findfs "$disk" 2>/dev/null) ;; esac
    if [ ! -b "$dev" ]; then echo "$name none $at new" >> "$d/rows"; continue; fi
    [ "$(blkid -c /dev/null -o value -s TYPE "$dev" 2>/dev/null)" = crypto_LUKS ] || continue
    echo "$name $(blkid -c /dev/null -o value -s UUID "$dev") $at new" >> "$d/rows"
done < "$d/named"
while read -r name uuid at way <&3; do
    if [ -z "$name" ] || [ "$uuid" = - ] || [ -e "/dev/mapper/$name" ]; then continue; fi
    dev=$(blkid -c /dev/null -U "$uuid" 2>/dev/null) || dev=
    [ -b "$dev" ] || { echo "data $at missing"; [ "$way" != new ] || echo "now $at missing new"; continue; }
    said=refused i=0
    while [ "$i" -le "${nold:-0}" ]; do
        if [ -s "$d/pw$i" ] && cryptsetup open --key-file="$d/pw$i" "$dev" "$name" >/dev/null 2>&1; then said="opened $i"; break; fi
        i=$((i + 1))
    done
    echo "data $at $said"
    [ "$way" != new ] || echo "now $at $([ "$said" != refused ] && echo open || echo locked) new"
done 3< "$d/rows"
%s --once >/dev/null 2>&1
sed 's/^/now /' /run/kiwi-server/data-disks 2>/dev/null
true
""" % (luks.DATA_TABLE, luks.DATA_OPENER)


def open_data(host, tgt, keep=lambda: None):
    """The locked data disks of a running machine, opened with its LUKS password and mounted. How many were opened.
    A disk that is still locked then is an error, with its place. The passwords it had before are tried too, those set
    aside last (luks.aside_keys): one that opens a disk counts as an earlier one again, so the next apply gives the disk
    the present one (`keep` writes the store to the disk here)."""
    pw = luks.current_key(host)
    if not pw:
        raise KiwiError("The LUKS password for %s is not on record (secrets/luks/%s.key)." % (host.name, host.name))
    before = [p for p in luks.earlier_keys(host) if p and p != pw]
    before += [p for p in luks.aside_keys(host) if p != pw and p not in before]
    from . import config
    way = data_way(host)
    named = ["%s %s" % (at, dev) for dev, at, _f, enc in config.mounts_of(host.cfg, system_plain=not way) if enc and way]
    said = remote.run(tgt, OPEN_DATA_SCRIPT, ("\n".join([pw, str(len(before))] + before + named) + "\n").encode()).decode(errors="replace")
    rows = [ln.split() for ln in said.splitlines()]
    opened = [r[1] for r in rows if r[:1] == ["data"] and r[2:3] == ["opened"]]
    for r in rows:
        if r[:1] == ["data"] and r[2:3] == ["opened"] and r[3:] and 0 < int(r[3]) <= len(before):
            luks.keep_earlier(host, before[int(r[3]) - 1])
            keep()
    for at in opened:
        pending = " and the next apply mounts it" if ["now", at, "open", "new"] in rows else ""
        util.say("The data disk at %s is open on %s%s." % (at, host.name, pending))
    bad = ["%s %s" % (r[1], {"locked": "does not open with its LUKS password", "missing": "is not there",
                             "unmounted": "is open and does not mount"}.get(r[2], r[2]))
           for r in rows if r[:1] == ["now"] and len(r) > 2 and r[2] not in ("ok", "open")]
    if bad:
        raise KiwiError(" ".join("On %s, the data disk at %s." % (host.name, disk) for disk in bad))
    if not opened:
        util.say("On %s, none of its data disks is locked." % host.name)
    return len(opened)


def rings_bound(host, tgt):
    """[(slot, t, urls)] of the rings the disk is bound to now (no TPM), read on the machine with
    the key on record; [] when none or no key."""
    key = luks.current_key(host)
    if not key:
        return []
    return [b for b in _bound(_listing(host, tgt, key)) if b[2] != ["tpm2"]]


def _listing(host, tgt, key):
    """LIST_SCRIPT's answer, with what the key opened the last time, and kept for the next. KiwiError: no such disk, or its header names
    a Clevis binding to Tang servers that Clevis did not list. That is no disk without one."""
    listing = remote.run(tgt, LIST_SCRIPT, ("%s\n%s\n" % (key, luks.known_opens(host, key))).encode()).decode(errors="replace")
    luks.several(host, listing)
    luks.keep_opens(host, key, listing)
    if not listing.startswith("device "):
        raise KiwiError("%s: no disk on the machine opens with the LUKS password on record" % host.name)
    if {s for s, sig in _bound_keys(listing).items() if sig} - set(re.findall(r"^(\d+): ", listing, re.M)):
        raise KiwiError("%s: Clevis did not list all bindings of its disk" % host.name)
    return listing


def _rebind(host, tgt, key, wanted_tree, force=False, servers=None, singles=(), proof=None, failed=None, start=None):
    """Return whether the binding changed. If asked, report only a matching slot opened here on this call. `failed`: why its Boot SSH is
    not in its boot system. `start`: when it started, where an emergency key may have opened it (tangkeys.lend)."""
    listing = _listing(host, tgt, key)
    dev = listing.split()[1]
    host.bound_way, host.bound_note = way_print(wanted_tree), bound_note(listing, wanted_tree, *singles)
    verify = not force and _right(listing, wanted_tree)
    if verify and proof is None:
        return False
    old = " ".join(b[0] for b in _bound(listing))
    from . import tangkeys
    # its Tang servers answer for it these minutes, where they can be asked from the machine now (not the controller's own)
    lend = (bool(old) or proof is not None) and servers is not None
    options = []
    if lend and proof is None:     # a forwarded answer cannot prove that the disk opens without Boot SSH
        for ring in _forwarded_rings(host):
            try:        # (one that is off brings nothing: whether the others open the disk says the proof)
                options.extend(["-R", _forward(host, servers, ring)[1]])
            except KiwiError as e:
                util.warn("%s: %s" % (host.name, str(e).splitlines()[-1][:160]))
    keep = bool(old) and not force and any(_right(listing, t) for t in singles)
    go = _other_ways(listing, (wanted_tree,) + tuple(singles))
    ssh = bool(host.cfg["unlock"].get("ssh"))
    # (its Tang server was installed anew without its keys: new ones for the same way, and none that opens it until then)
    dead = bool(tangkeys.lost(host.fleet, host.name))
    if install_ssh(host) and (go or (dead or not old) and _boot_ssh_out(host)):
        # no start has shown that its boot system reaches them there: until one has, Boot SSH is the way in. It has to be there before
        # an old way goes, a Tang binding or its TPM's, and in the boot system that runs too: a power cut brings that one back
        if not ssh:
            if _boot_ssh_out(host):
                util.say(BOOT_SSH_BACK % host.name)
            try:
                _boot_ssh_first(host, tgt, servers)
            except BootSSHFailed as e:
                failed = e
        tpm = all(b[2] == ["tpm2"] for b in go)
        if failed and dead and not go:          # (what it is bound to opens nothing: bound all the same, and Boot SSH tried again)
            host.boot_ssh_failed = True
            util.warn("%s: %s" % (host.name, str(failed).splitlines()[-1][:200]))
        elif failed and (go or not ssh):        # (nothing to lose, and switched on: bound, and tried again by the next apply)
            raise BootSSHFailed("%s%s" % ("" if not go else TPM_STAYS if tpm else "The old Tang binding stays. ", failed)) from failed
        if go and not boot_ssh_there(host):
            _boot_ssh_next(host, "tpm" if tpm else "replace")
            raise BootSSHWaits(waits("TPM binding" if tpm else "old Tang binding"))
    lines = [key, dev, tree_text(wanted_tree), old, "prove" if lend else "", "keep" if keep else tree_text(singles[0]) if singles else ""]
    unasked = tangkeys.lend(host.fleet, servers, [host.name], 2, **({} if start is None else {"start": start})) if lend else {}
    stays = verify
    try:
        if not verify:
            try:
                said = remote.run(tgt, BIND_SCRIPT, ("\n".join(lines) + "\n").encode(), **({"options": options} if options else {}))
            except KiwiError as e:
                if not keep or getattr(e, "status", None) not in (3, 4):
                    raise
                util.warn("%s: The second route to the Tang servers was not added. %s" % (host.name, str(e).splitlines()[-1][:160]))
                stays = True
        if stays:
            said = remote.run(tgt, VERIFY_SCRIPT, ("%s\n%s\n" % (dev, old)).encode()) if proof is not None else b""
    finally:
        if lend:        # (an emergency key that either of the two calls saw open counts, whatever the other one says)
            ended = tangkeys.unlend(host.fleet, servers, [host.name])
            unasked = {**ended, **unasked, **{k: why for k, why in ended.items() if why == tangkeys.EMERGENCY_OPEN}}
    if stays:
        if not verify:          # (one way of two: the second one had no room)
            host.bound_way = next((way_print(t) for t in singles if _right(listing, t)), "")
        if proof is not None and old and _proven(host, unasked) and ("proven " + old).encode() in said.splitlines():
            proof.append(old)
        return False
    if b"one way only" in said:
        wanted_tree = singles[0]
        host.bound_way = way_print(wanted_tree)
        util.warn("%s: The disk is bound through the first master only. Its LUKS header has no room for both routes." % host.name)
    after = _listing(host, tgt, key)        # (by the tokens: which keys it is bound to now, without asking a Tang server)
    if _bound_keys(after) and not _right(after, wanted_tree):
        raise KiwiError("%s: its disk is not bound to the keys its Tang servers have for it now" % host.name)
    host.bound_note = bound_note(after, wanted_tree)
    util.say("%s: its disk is unlocked by %d of the Tang servers %s%s; its LUKS password stays for the console"
             % (host.name, int(host.cfg["unlock"].get("threshold") or 1), ", ".join(host.cfg["unlock"]["rings"]),
                ", or its emergency key on any one of them after Unlock disk" if emergency(host) else ""))
    return True



def forwarded(host):
    """Does opening this disk take a ring that someone has to forward in? Rings it reaches
    by itself may be enough for the threshold, and then nobody has to be there."""
    cfg = host.cfg["unlock"]
    return len(cfg["rings"]) - len(_forwarded_rings(host)) < int(cfg["threshold"])


_AT_HOME = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def reached_at_boot(host, control):
    """Can the control node reach this machine's boot system by itself? Its automatic unlock takes no tunnel (ways_in), and at
    boot a machine has neither its name (that leads to its VPN address) nor the VPN: an address of its own has to be known,
    a public one or one in the control node's LAN. nashi, behind another router, waited for a person while everything here
    counted on the control node, its maintenance window too (tried on kiwi2, 20 Dec 2026)."""
    lan = _lan(control)
    vpn = {str(a).split("/")[0] for a in [host.cfg.get("vpn_ip"), getattr(host, "vpn_ip", None)] if a}
    for a, _port, _via in ways_in(host, tunnels=False):
        try:
            ip = ipaddress.ip_address(str(a))
        except ValueError:
            if a != host.hostname:
                return True                 # (a name of its own in the settings, a rented server's)
            continue
        if str(ip) in vpn:
            continue
        if not any(ip in n for n in _AT_HOME) or lan is None or ip in lan.network:      # (the control node's own LAN not known: as before)
            return True
    return False


def on_control_lan(host, control):
    """Does the control node reach this machine's boot system on its own LAN, by an address at home that is not its VPN one,
    without a tunnel? Where its LAN is not known (the control node on DHCP): an address at home. Never a public one. A machine
    with Tang servers is sent its LUKS password by the control node only so (docs/design/unlock.md, the outside review 5.3).
    `control` None (no control node, a controller runs the watchdog): its LAN is not known either."""
    return bool(lan_ways(host, control))


def lan_ways(host, control):
    """on_control_lan's ways: [(address, port, None)] of its boot system on the control node's own LAN. The control node's
    LUKS password to a machine with Tang servers goes there only, never to another address of it (the review of 26 Dec 2026)."""
    lan = _lan(control) if control is not None else None
    # (its VPN address as remote.addresses has it too: from its role's settings, or the mesh's)
    try:
        mesh = (getattr(host, "role_settings", None) or {}).get("vpn_ip") or remote._mesh_address(host)
    except (KiwiError, OSError, AttributeError, KeyError, TypeError, ValueError):
        mesh = None
    vpn = {str(a).split("/")[0] for a in [host.cfg.get("vpn_ip"), getattr(host, "vpn_ip", None), mesh] if a}
    out = []
    for a, port, via in ways_in(host, tunnels=False):
        try:
            ip = ipaddress.ip_address(str(a))
        except ValueError:
            continue                    # (a name: where it leads at boot is not known)
        if via is None and str(ip) not in vpn and any(ip in n for n in _AT_HOME) and (lan is None or ip in lan.network):
            out.append((a, port, via))
    return out


def over_the_internet(host, control):
    """The control node sends this machine its LUKS password at boot, and not on its own LAN: a master at a hosting provider
    without Tang servers (opened_unasked), to its boot system's SSH host key on record."""
    return not (host.cfg.get("unlock") or {}).get("rings") and control_sends(host, control) and not on_control_lan(host, control)


def opened_unasked(host):
    """Does someone open this disk at boot without being asked: bring the Tang server that is forwarded to it, or send its
    LUKS password to its boot system? The network's control node does (watchdog.step), unless the network or this machine
    says that a person opens it. Such a machine may restart for its updates while the control node says it is there for it
    (Control.opens_line): a master, the machine on the Internet, kept them waiting for good."""
    from . import machineagent, watchdog
    fleet = getattr(host, "fleet", None)
    return (fleet is not None and machineagent.control_host(fleet) not in (None, host)
            and not watchdog._waits_for_a_person(host)
            and (not ssh_only(host) or reached_at_boot(host, machineagent.control_host(fleet))))


def control_sends(host, control):
    """Does the control node send this machine its LUKS password over Boot SSH by itself where its Tang servers are silent
    (docs/design/unlock.md, "Automatic without Tang"): on its own LAN, never through a tunnel, and not where its At boot or the
    pause says wait, more than one Tang server is required, a person switched them off, or it has a leash. A machine without
    Tang servers (the master of a first network): as opened_unasked says, over the Internet too (over_the_internet)."""
    from . import rings as ringsmod
    u = host.cfg.get("unlock") or {}
    if control is None or control is host or not takes_password(host) or waits_for_a_person(host):
        return False
    if not u.get("rings"):
        return opened_unasked(host)
    return (int(u.get("threshold") or 1) <= 1 and not u.get("leash") and not ringsmod.held_off(host) and not _forwarded_rings(host)
            and on_control_lan(host, control))


def locked_advice(host, fleet_path, app=None):
    """What to do about a machine that waits at boot with its disk locked, in a sentence.
    A ring this computer can forward: Unlock disk (in a terminal: the unlock command). Rings at home that are away:
    say which machines serve them, since the waiting machine opens by itself when one is back. `app`: the words of
    the apps' buttons, not commands (util.from_an_app() unless said)."""
    app = util.from_an_app() if app is None else app
    ssh = takes_password(host)          # its boot system takes the password over SSH
    if _forwarded_rings(host):
        return "Unlock disk opens it" if app else "kiwi-server unlock %s %s" % (util.typed_path(fleet_path), host.name)
    if app:
        typed = "Unlock disk sends its LUKS password" if ssh else "type its LUKS password at its screen"
    else:
        typed = ("kiwi-server unlock %s %s --manual sends its LUKS password" % (util.typed_path(fleet_path), host.name) if ssh
                 else "type the LUKS password in secrets/luks/%s.key at its console" % host.name)
    if not host.cfg["unlock"].get("rings"):
        return typed if typed.startswith("kiwi-server ") else typed[0].upper() + typed[1:]     # (a command as it is typed)
    if waits_for_a_person(host):
        # its Tang servers are silent for it on purpose: nobody has to power anything on (the lab, 26 Dec 2026: an On demand
        # machine was told its machines were unreachable)
        from . import tangkeys
        why = {"on-demand": "At boot: On demand", "planned": "At boot: Planned restarts"}.get(
            tangkeys.mode(host.cfg.get("unlock"), getattr(host.fleet, "defaults", None)), "automatic unlock is paused")
        return "it waits for a person (%s): %s" % (why, "Unlock disk opens it" if app else
                                                    "kiwi-server unlock %s %s opens it" % (util.typed_path(fleet_path), host.name))
    who = []
    try:
        servers = ring_servers(host.fleet, lambda x: None)
        who = ["%s (%s)" % (servers[r][0].name, r) for r in host.cfg["unlock"].get("rings") or []
               if r in servers and not isinstance(servers[r][0], OperatorRing)]
    except (KiwiError, KeyError, AttributeError, TypeError):
        pass
    return ("the machines that unlock it are unreachable%s. Power one of them on and it unlocks automatically within a minute; "
            "or %s" % (": " + ", ".join(who) if who else "", typed))


def _forwarded_rings(host):
    via = host.cfg["unlock"].get("via") or {}
    return [r for r in host.cfg["unlock"]["rings"] if str(via.get(r) or "").startswith("http://127.0.0.1:")]


def _forward(host, servers, ring=None):
    """(ring, what ssh -R needs) for a ring this operator's machine can reach."""
    name, inside = forwarded_ring(host, ring)
    if name not in servers:
        raise KiwiError("no machine of this network runs the Tang server %s" % name)
    server, port = servers[name]
    if isinstance(server, OperatorRing):
        return name, "127.0.0.1:%d:127.0.0.1:%d" % (inside, server.start())
    ring_at = next((a for a in remote.addresses(server) if remote._answers(a, port)), None)
    if not ring_at:
        raise KiwiError("the Tang server %s on %s does not answer from this controller" % (name, server.name))
    return name, "127.0.0.1:%d:%s:%d" % (inside, util.bracketed(ring_at), port)


class NotKnown(KiwiError):
    """The connection to a waiting boot system ended, and whether its disk is open is not known."""


class NotForwarded(KiwiError):
    """None of a machine's Tang servers is forwarded to it (unlock.via): this computer cannot bring one to its boot
    system. Usual for a machine whose Tang servers are elsewhere, or whose own one is switched off on purpose."""


def forwarded_ring(host, ring=None):
    """(ring, port inside the initramfs) of a ring reached through a forwarded port."""
    via = host.cfg["unlock"].get("via") or {}
    choices = _forwarded_rings(host)
    if ring and ring not in choices:
        raise KiwiError("%s: unlock.via does not forward the Tang server %s to 127.0.0.1" % (host.name, ring))
    if not choices:
        raise NotForwarded("%s: this controller cannot unlock it (none of its Tang servers is forwarded, unlock.via): %s"
                        % (host.name, locked_advice(host, host.fleet.path)))
    name = ring or choices[0]
    return name, urllib.parse.urlsplit(str(via[name])).port


def _initramfs_ssh_argv(host, address, options=(), command=(), via=None):
    """ssh into the initramfs: its own known_hosts, and the first option given is the one that
    counts. Before the first apply nothing can have vouched for the host key, and what goes
    over that session is a key that dies at that apply. `via`: its boot name, through a master (backlog 209), where only
    the key on record counts."""
    remote._guard(host)
    strict = "accept-new" if luks.at_first_boot(host) and not via else "yes"
    opts = list(options or ["-p", str(ssh_port(host))])
    port = opts[opts.index("-p") + 1] if "-p" in opts[:-1] else str(ssh_port(host))
    alias = _tunnel_alias(host) if via else _alias(host, address, port)
    return (["ssh", "-o", "UserKnownHostsFile=%s" % _known_hosts(host), "-o", "StrictHostKeyChecking=%s" % strict,
             "-o", "IdentitiesOnly=yes", "-i", _unlock_key(host.fleet)] + alias + remote.ssh_opts(identities=False)
            + opts + ["root@%s" % address] + list(command))


def _tunnel_alias(host):
    """Through a master the boot system answers at its boot address: ssh checks its key under its boot name, where it is
    on record with it (bootrelay.named), else under [LAN address]:boot port, as _initramfs_ssh wrote it."""
    from . import bootrelay
    try:
        known = {e for line in util.read_text(_known_hosts(host)).splitlines() if line.strip() for e in line.split(" ", 1)[0].split(",")}
    except OSError:
        return []
    if bootrelay.boot_name(host) in known:
        return ["-o", "HostKeyAlias=%s" % bootrelay.boot_name(host)]
    for name in remote.addresses(host):
        tag = "[%s]:%d" % (name, ssh_port(host))
        if tag in known:
            return ["-o", "HostKeyAlias=%s" % tag]
    return []


def ways_in(host, address=None, port=None, tunnels=True):
    """[(address, port, name)]: where its boot system may answer. Its LAN first (name: None), then its boot name's
    address, port 22, which every master that carries its tunnel passes on (name: its NAME-boot). An address given: that
    one only. `tunnels` False: never through a master (the watchdog's automatic unlock: a tunnel proves where it comes
    from, not which disk answers)."""
    if address:
        return [(address, int(port or ssh_port(host)), None)]
    from . import bootrelay
    out = [(a, int(port or ssh_port(host)), None) for a in remote.addresses(host)]
    try:
        b = bootrelay.boot(host) if tunnels else None
        if b:
            out.append((b["address"], int(b["port"]), b["name"]))
    except (KiwiError, OSError, AttributeError, TypeError, ValueError):
        pass
    return out


def _proves_boot_key(host, address, port, runner=subprocess.run):
    """Does the boot system there hold this machine's boot key, proven by a key exchange (ssh-keyscan checks no signature:
    anyone could show the public key)? It logs in with nothing, so only a server whose key checked out gets as far as
    "Permission denied" (the review of 18 Dec 2026)."""
    alias = _tunnel_alias(host)
    if not alias:
        return False
    argv = (["ssh", "-o", "UserKnownHostsFile=%s" % _known_hosts(host), "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes"]
            + alias + ["-o", "PubkeyAuthentication=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                       "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no", "-o", "ConnectTimeout=8"]
            + remote.ssh_opts(identities=False) + ["-p", str(port), "root@%s" % address, "true"])
    try:
        r = runner(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 255 and "Permission denied" in (r.stderr or b"").decode(errors="replace")


def _alias(host, address, port):
    """An address of its own given (`unlock --address`: a machine behind another site's NAT, reached through a jump host):
    its boot key is on record under its name, so ssh checks it there. Before, it was "not on record" (nashi, 17 Dec 2026)."""
    own = remote.addresses(host)
    if address in own:
        if str(port) != "22":       # (ssh looks for [address]:port itself then)
            return []
        own = [address]
    try:
        known = {line.split(" ", 1)[0] for line in util.read_text(_known_hosts(host)).splitlines() if line.strip()}
    except OSError:
        return []
    for name in own:
        # (written with its port, 22 too, as _boot_key_of reads it: ssh itself would look for the bare address there, and no
        # CoreOS machine, whose boot system has SSH on 22, could be sent its password: lemonaide, 24 Dec 2026)
        for tag in ["[%s]:%s" % (name, port)] + ([name] if str(port) == "22" else []):
            if any(tag in entry.split(",") for entry in known):
                return ["-o", "HostKeyAlias=%s" % tag]
    return []


def boot_names(host, address, port):
    """The names this machine's boot key is on record under in known_hosts.initramfs, as _initramfs_ssh and _alias write and
    read them: [ADDRESS]:PORT for the address asked and each of its own, and the bare ones on port 22."""
    out = []
    for n in [address] + [a for a in remote.addresses(host) if a != address]:
        out += ["[%s]:%s" % (n, port)] + ([n] if str(port) == "22" else [])
    return out


def _known_boot_key(host, address, port, runner):
    names = boot_names(host, address, port)
    if remote.shows_key_from(address, port, _known_hosts(host), runner, names):
        return True
    path = luks.install_boot_file(host)
    return os.path.isfile(path) and remote.shows_key_from(address, port, path, runner, names)


def waiting_place(host, runner=subprocess.run, tunnels=True):
    """(address, port, master) where this machine's initramfs waits for its key, or None; master None on its LAN. It is
    known by the key it shows, without logging in: a port that merely answers could be the system. Through a tunnel the
    key has to be proven (_proves_boot_key)."""
    if not takes_password(host):
        return None
    for a, port, via in ways_in(host, tunnels=tunnels):
        if via is None and remote._answers(a, port) and _known_boot_key(host, a, port, runner):
            return a, port, None
        if via is not None and remote._answers(a, port) and _proves_boot_key(host, a, port, runner):
            return a, port, via
    return None


def place_text(place):
    """Where it waits, in words: its address on its LAN, or its boot name, which answers through a master."""
    a, _port, via = place
    return via or a


def waiting_at(host, runner=subprocess.run, tunnels=True):
    """The address where this machine's initramfs is waiting for its key (place_text), or None."""
    place = waiting_place(host, runner, tunnels)
    return place_text(place) if place else None


def boot_key_unknown(host, runner=subprocess.run):
    """The address where this machine's boot system answers with an SSH key that is not on record, or None: it was
    installed anew, or another machine answers there. Unlock sends such a one only the one-time key, never the disk's,
    so it is not "waiting for unlock" as the network can help, and not unreachable either (kiwi2, 13 Dec 2026:
    crumble-b waited at boot for hours, the page said unreachable). Debian's boot system only: on CoreOS the port is
    the system's own SSH too."""
    if not takes_password(host) or not systems.get(host.target).boot.SEPARATE_PORT:
        return None
    port = ssh_port(host)
    for a in remote.addresses(host):
        if remote._answers(a, port) and not _known_boot_key(host, a, port, runner) \
                and remote.speaks_ssh(a, port):
            return a
    return None


def ssh_fingerprint(key):
    """An SSH public key's SHA256 fingerprint, as ssh-keygen -l prints it."""
    blob = base64.b64decode(str(key).split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def boot_key_seen(host, runner=subprocess.run):
    """The boot system that answers with an SSH key not on record (boot_key_unknown): {address, port, key,
    fingerprint}, or None. For the person who installed it anew to compare and accept (the research of 13 Dec 2026)."""
    at = boot_key_unknown(host, runner)
    if not at:
        return None
    port = ssh_port(host)
    try:
        r = runner(["ssh-keyscan", "-T", "4", "-t", "ed25519", "-p", str(port), at], capture_output=True)
        for ln in (r.stdout or b"").decode(errors="replace").splitlines():
            f = ln.split()
            if not r.returncode and len(f) >= 3 and f[1] == "ssh-ed25519":
                blob = base64.b64decode(f[2], validate=True)
                if len(blob) == 51 and blob.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 "):
                    key = "%s %s" % (f[1], f[2])
                    return {"address": at, "port": port, "key": key, "fingerprint": ssh_fingerprint(key)}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    raise KiwiError("%s showed an unknown Boot SSH key but it could not be read. Try again." % host.name)


def accept_boot_key(host, fingerprint, runner=subprocess.run):
    """The boot system's key on record, when it is the one with that fingerprint (the one the person saw): Unlock then
    sends this machine its disk's key again. Nothing is accepted when the key there is another one by now."""
    seen = boot_key_seen(host, runner)
    if not seen:
        raise KiwiError("%s shows no boot key that is not on record now: nothing accepted" % host.name)
    if seen["fingerprint"] != fingerprint:
        raise KiwiError("%s's boot system now shows %s, not the key shown before: nothing accepted" % (host.name, seen["fingerprint"]))
    # While install media wait, the accepted key may be the new installation's or the installed disk's own, made anew. Unlock
    # sends it the media's password first. The installed disk's follows only when that one is refused, and the Tang tunnel
    # only once the disk is open (_as_new_installation).
    names = ["[%s]:%d" % (a, seen["port"]) for a in dict.fromkeys(list(remote.addresses(host)) + [seen["address"]])]
    entries = ["%s %s" % (n, seen["key"]) for n in names]
    if luks.supplied_key(host) or (luks.one_time_key(host) and luks.current_key(host)):
        util.write_text(luks.install_boot_file(host), "\n".join(entries) + "\n", 0o600)
    else:
        record_boot_key(host, entries)
    return seen


def record_boot_key(host, entries):
    """Keep the accepted key with the disk whose password Unlock sends, even if the role later fails."""
    from . import bootrelay
    entries = [" ".join(e.split()) for e in entries if len(e.split()) >= 3]       # (an Apply that changed the disk's password never ends at an empty line)
    if not entries:
        return
    path, names = _known_hosts(host), {e.split(" ", 1)[0] for e in entries}
    with _recording(host.fleet):
        lines = util.read_text(path).splitlines() if os.path.isfile(path) else []
        lines = [ln for ln in lines if ln.split(" ", 1)[0] not in names] + entries
        lines = bootrelay.named(host, lines, entries[0].split(" ", 1)[1])
        util.write_text(path, "\n".join(lines) + "\n", 0o600)


def _key_not_on_record(r):
    """ssh refused the session because the host key differs from the one pinned."""
    text = (r.stderr or b"").decode(errors="replace")
    return r.returncode == 255 and ("REMOTE HOST IDENTIFICATION HAS CHANGED" in text or "Host key verification failed" in text)


def _last_words(r, sent=""):
    text = (r.stderr or b"").decode(errors="replace")
    if sent:              # Even the space at the end can be part of the password. A colour change can split it too.
        text = re.sub(r"\033\[[0-9;:]*m", "", text.replace(sent, "********")).replace(sent, "********")
    lines = text.strip().splitlines()
    return lines[-1] if lines else "no message"


class NoPrompt(KiwiError):
    """The boot system never reached the password prompt."""


def _askpass_timeout(said):
    return re.search(r"\btimeout\b.*\baskpass\b", said, re.I)


def _timeout(r, sent):
    said = _last_words(r, sent)
    return "Timeout reached" in said or bool(_askpass_timeout(said))


_NO_PROMPT = "The boot system did not ask for the disk password. No password was tried."


def _device_reply(host, output):
    """Only the boot system can tell whether the encrypted device exists. One that is there says nothing here: the disk may have
    been opened another way in that very moment (the caller asks _over)."""
    for line in (output or b"").splitlines():
        if line == (_DEVICE + " missing unknown").encode():
            # A UUID does not identify the medium. Armbian images go on SD cards by default.
            disk = host.cfg.get("disk") or "auto"
            card = disk.startswith("/dev/mmcblk") or (disk == "auto" and systems.get(host.target).MEDIA == "board")
        elif line == (_DEVICE + " missing mmc").encode():
            card = True
        elif line == (_DEVICE + " missing disk").encode():
            card = False
        else:
            continue
        if card:
            raise NoPrompt("The board does not see its SD card. Take it out and put it back in, or try another card.")
        raise NoPrompt("The board does not see its disk. Take it out and put it back in, or try another disk.")


def _send_password(host, runner, argv, key):
    try:
        return runner(argv, input=key.encode(), capture_output=True, timeout=TYPED_TAKES)
    except subprocess.TimeoutExpired:
        raise KiwiError("%s: its boot system took the connection and did not open the disk within %d s: type the LUKS "
                        "password at its console, then update it" % (getattr(host, "name", host), TYPED_TAKES))


def pc_source(folder, name):
    return os.path.join(folder, "clients", name + ".from")


def pc_lan(fleet, name, facts, folder):
    """The peer of the last accepted report. A hint only, never a proof of identity."""
    try:
        ip = ipaddress.ip_address(util.read_text(pc_source(folder, name)).strip())
        if not ip.is_private or ip.is_link_local or not any(ip in net for net in _AT_HOME):
            return ""
        ranges = [fleet.vpn_subnet()] + [fleet.mesh_of(m) for m in fleet.masters()]
        if any(ip in ipaddress.ip_network(net, strict=False) for net in ranges):
            return ""
        with contextlib.suppress(KiwiError):      # A PC need not have a place on the VPN.
            if str(ip) == fleet.device_ips([name]).get(name):
                return ""
        for link in facts.get("vpn", []):
            if link["address"] and ip == ipaddress.ip_interface(link["address"]).ip:
                return ""
        return str(ip)
    except (OSError, ValueError):
        return ""


# ssh's own words for a session that stood and then ended from the other side. Debian's boot system ends so each time as the disk opens
# (lab, 1 Jan 2027): its SSH server goes with it, before the command there has said how it went. Not for a connection that never was a session
_SESSION_ENDED = re.compile(rb"^(Connection to \S+ closed by remote host|Timeout, server \S+ not responding)", re.M)


NO_REPORT = "%s has not reported yet. Check its screen."


def send_pc_password(fleet, name, facts, folder):
    """One SSH session, with only the boot pin and the network's confirmed identity. Nothing from the remote command, even its last
    error, goes to a job log. ("" when the boot system took the password, else what to say; was it asked at all)"""
    silent = "%s does not answer over SSH. Type its LUKS password at its screen." % name
    from . import clientagent, config, pcboot
    address = pc_lan(fleet, name, facts, folder)
    host = fleet.pins().get(config.PC_BOOT_KEY % name) or ""
    if not address or not re.fullmatch(pcboot.PUBLIC, host) or facts.get("boot_ssh_key", host) != host:
        return silent, False
    identity = pc_identity(fleet, name)
    if not util.there(identity):
        return silent, False
    try:
        password, _current = clientagent.disk_password_now(fleet, name, facts)
    except KiwiError as e:
        return str(e), False
    if facts.get("disk") and clientagent.disk_sum(password) != facts["disk"]:
        return "Type the LUKS password at the PC's screen.", False
    with tempfile.TemporaryDirectory() as work:
        path = os.path.join(work, "known_hosts")
        util.write_text(path, "kiwi-boot %s\n" % host, 0o600)
        argv = (["ssh", "-F", "/dev/null", "-T", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes",
                 "-o", "CertificateFile=none", "-o", "PreferredAuthentications=publickey", "-i", identity] + remote.SSH_OPTS
                + remote._only_known(path, "kiwi-boot") + ["-p", str(pcboot.PORT), "root@" + address, "unlock"])
        try:
            result = _send_password(name, subprocess.run, argv, password)
        except (OSError, KiwiError, subprocess.SubprocessError):
            result = None
    if result is not None and _key_not_on_record(result):
        raise KiwiError("Another SSH host key answers at %s." % address)
    if result is not None and result.returncode == 255 and _SESSION_ENDED.search(result.stderr or b""):
        return NO_REPORT % name, True       # (so said only when no report follows, which says whether the disk is open)
    if result is None or result.returncode == 255:      # (255: ssh itself, not the command there)
        return silent, True
    return "%s did not open its disk over SSH. Type its LUKS password at its screen." % name if result.returncode else "", True


def _as_new_installation(host, address, port, runner):
    """Only a one-time password may go to an unknown boot system. A supplied password stays on the new disk,
    so its boot system must prove it holds the key the person accepted for that install.
    (its answer, the password it got, whether that was the installed disk's own: once the disk is open, that key counts)"""
    remote._guard(host)
    once, supplied = luks.on_media(host)
    key = once or supplied or luks.one_time_key(host)
    if not key:
        raise KiwiError("%s: its initramfs at %s shows an SSH host key that is not on record and there is no one-time LUKS "
                        "password (%s) for a new installation: if it was reinstalled, build its install media again" % (host.name, address, luks.once_file(host)))
    pinned = luks.install_boot_file(host)
    accepted = os.path.isfile(pinned)
    if supplied and not accepted:
        raise KiwiError("%s: check and accept the new Boot SSH key before unlocking, or type the LUKS password at the console" % host.name)
    with tempfile.TemporaryDirectory() as d:
        def send(words, path=None):
            argv = (["ssh", "-o", "UserKnownHostsFile=%s" % (path or os.path.join(d, "known_hosts")),
                     "-o", "StrictHostKeyChecking=%s" % ("yes" if path else "accept-new"), "-o", "GlobalKnownHostsFile=/dev/null",
                     "-o", "IdentitiesOnly=yes", "-i", _unlock_key(host.fleet)] + remote.ssh_opts(identities=False)
                    + ["-p", str(port), "root@%s" % address, "unlock"])
            return _send_password(host, runner, argv, words)
        r = send(key, pinned) if accepted else None
        if r is None or not supplied and _key_not_on_record(r):     # (or a later image than the one whose key was accepted)
            accepted = False
            util.say("%s: its initramfs shows an SSH host key that is not on record: a new installation, it gets the one-time LUKS password"
                     % host.name)
            r = send(key)
        # A person accepted this boot system. It can be the installed disk's own, whose SSH key was made anew, while an image waits.
        now = luks.current_key(host)
        if accepted and now and now != key and r.returncode not in (0, 255) and not _timeout(r, key):
            util.say("%s: its disk does not have the password of its install media: it gets the LUKS password on record" % host.name)
            again = send(now, pinned)
            # (Debian's script waits for its own end and may say so although the disk is open)
            given = again.returncode == 0 or GIVEN.encode() in (again.stdout or b"") or "Timeout reached" in _last_words(again, now)
            if given or again.returncode != 255:
                return again, now, given
        return r, key, False


QUIET, QUIET_THROUGH = 10, 40       # seconds without an answer, on its LAN and through a master (bootrelay.RETRY: 20 s)
LOOKS = 90          # seconds a boot system is looked at after its session ended, at least
ANSWERS = "its boot system answers still"


def _waits_at(host, address, port, via, used=False):
    """Does its boot system answer there now? Through a master something has to speak: one takes a connection for a tunnel
    that is dead already. Elsewhere its boot key says it, because on CoreOS the running system has the same port; where a
    session went before (`used`), on Debian's own port, any answer does."""
    if via:
        return remote.speaks_ssh(address, port)
    return remote._answers(address, port) and (
        used and systems.get(host.target).boot.SEPARATE_PORT or remote.shows_key_from(address, port, _known_hosts(host), names=boot_names(host, address, port)))


def _over(host, used, deadline, clock=time.monotonic, sleep=time.sleep, again=False):
    """After a session with a boot system that was given what opens its disk: "" when the disk is open, else why that is not
    known. The end of a session alone says nothing: the LAN, a master or the VPN can end it too. Looked at until `deadline`.
    Open: its boot system answers nowhere any more, for QUIET seconds (QUIET_THROUGH through a master), and the masters hear
    nothing of it; or the machine is on the VPN. `used`: where the session went, as ways_in() has it. `again`: it is said at
    once when the boot system is back, for a caller that may bring its Tang server once more."""
    from . import bootrelay
    via, others = used[2], [w for w in ways_in(host) if w != used]
    began, since, end = clock(), time.time(), max(deadline, clock() + LOOKS)
    quiet, why, held = None, ANSWERS, False
    while True:
        there, wait = _waits_at(host, *used, used=True) or any(_waits_at(host, *w) for w in others), 3
        now = clock()
        if there:
            if again and (quiet is not None or now - began > 60):
                return ANSWERS
            quiet, since, why, held = None, time.time(), ANSWERS, False
        elif quiet is None:
            quiet = now
        if quiet is not None and now - quiet >= (QUIET_THROUGH if via else QUIET):
            state, said = bootrelay.heard_since(host, since, within=bootrelay.ASKED if via else 20)
            # (on its LAN a master that says nothing is no doubt: at home it works without the Internet)
            if state == "runs" or not held and (not state or state == "silent" and not via):
                return ""
            # a tunnel that nobody closed: its line went, not its boot system. Only the VPN says then that the machine runs
            held = held or state == "up" and clock() - quiet >= QUIET_THROUGH
            why, wait = said or why, 15
        if clock() >= end:
            return why
        sleep(wait)


TYPED_TAKES = 150    # seconds a boot system gets to open the disk with the password it was sent (it gives up itself after 90)


DOUBTED = 45        # seconds a tunnel through a master may stay unproven: the boot system dials again within 20 s


def _not_sure(host, a, sshport, doubts, clock, retry=False):
    """Before anything goes through a master: do the masters say that the connection which holds this machine's tunnel comes
    from an address that is let in (bootrelay.tunnel_doubt)? True: not now, nothing may be sent there; asked again after a
    while. `doubts`: {(address, port): (since, asked, why)}."""
    from . import bootrelay
    since, asked, _why = doubts.get((a, sshport)) or (None, None, "")
    if asked is not None and (clock() - asked < 10 or not retry and asked - since > DOUBTED):
        return True
    why = bootrelay.tunnel_doubt(host, a, sshport)
    if not why:
        doubts.pop((a, sshport), None)
        return False
    if asked is None:
        util.warn("%s: nothing sent through a master: %s" % (host.name, why))
    now = clock()           # (since the first answer: a master may take a minute for it)
    doubts[(a, sshport)] = (now if since is None else since, now, why)
    return True


LAN_STILL = 60      # seconds its LAN is tried on once no tunnel is left


def _until(ways, wrong, doubts, deadline):
    """Until when to go on: a tunnel that stayed unproven or shows another key is not tried again, the other ways are. With
    no way left: no longer; with its LAN alone, after a tunnel that stayed unproven: LAN_STILL more at most."""
    over = {k for k, (since, asked, _why) in doubts.items() if asked - since > DOUBTED}
    left = [via for a, p, via in ways if (a, p) not in over and (a, p) not in wrong]
    if (over or wrong) and not left:
        return float("-inf")
    if over and not any(left):
        return min(deadline, max(doubts[k][1] for k in over) + LAN_STILL)
    return deadline


def _send_restart(host, runner, argv, key, until):
    """Only one job can use the request. A lost session counts once the boot system confirms delivery."""
    def attempt(*args, **kwargs):
        try:
            return runner(*args, **kwargs)
        except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(e.cmd, 255, e.output, e.stderr)

    from . import config
    # A lock of its own: a boot system that hangs holds it for minutes, and a person's Unlock disk or Reboot must not wait for that.
    with util.dir_lock(host.fleet.resolve_path("output"), ".unlock-send-" + host.name):
        with window_lock(host.fleet, host.name):
            # The tunnel check can take minutes. A later pause or power off wins.
            fleet = config.Fleet.load(host.fleet.path)
            current = fleet.hosts.get(host.name)
            if current is None or not ssh_only(current) or restart_until(fleetstate.read(fleet.dir), host.name, fleet) != until:
                fleetstate.change(fleet.dir, lambda st: end_restart(st, host.name, until))
                raise KiwiError(RESTART_REFUSED % host.name)
        result = _send_password(host, attempt, argv, key)
        if result.returncode != 255 or GIVEN.encode() in (result.stdout or b""):
            with window_lock(fleet, host.name):
                fleetstate.change(fleet.dir, lambda st: end_restart(st, host.name, until))
        return result


def type_key(host, address=None, port=None, timeout=300, runner=subprocess.run, clock=time.monotonic, sleep=time.sleep,
             tunnels=True, ways=None, restart=None):
    """The disk's key, handed to the initramfs over SSH, for when no ring can help. It goes
    on stdin without a line end: Debian passes stdin to cryptsetup as it is. `tunnels` False: never through a master.
    `ways` limits the routes. A restart request lasts until delivery or the end of its window."""
    # A reinstall can have both an old host key on record and new media. The usual host key checks below still apply.
    if not takes_password(host) and not (tang_only(host) and any(luks.on_media(host))):
        raise KiwiError("%s: its boot system has no SSH (unlock.ssh): type the LUKS password at its console" % host.name)
    key = luks.shown_key(host) or luks.one_time_key(host)
    if not key:
        raise KiwiError("%s: its LUKS password is not on record (secrets/luks/%s.key)" % (host.name, host.name))
    if ways is not None and not ways:
        raise KiwiError("%s: its boot system is not on the control node's LAN: its LUKS password is not sent" % host.name)
    ways = list(ways) if ways is not None else ways_in(host, address, port, tunnels)
    deadline, last = clock() + timeout, ""
    # on the control node, for a machine at another site: its boot system has no VPN, so nothing at this site reaches it
    # behind that site's router. Said after a short look instead of 300 s (nashi, 17 Dec 2026). Not when it has a tunnel
    # through a master: that reaches it from anywhere on the VPN (backlog 209)
    fleet = getattr(host, "fleet", None)
    me = (fleet.hosts.get(os.environ.get("KIWI_CONTROL_HOST") or "") if fleet is not None and not address
          and not os.environ.get("KIWI_SSH_JUMP") else None)
    elsewhere = (me is not None and me.name != host.name and _site(me) != _site(host)
                 and not any(via for _a, _p, via in ways))
    if elsewhere and restart is None:
        deadline = min(deadline, clock() + 30)
    # tunnels where another key answered: nothing sent there, and not asked again; the others and the LAN are tried on,
    # one wrong tunnel does not stop the unlock (the review of 18 Dec 2026). So on its LAN too: its name answered with the key of
    # another machine (the lab, 26 Dec 2026: NAME.home led to `::`, the host's own port 2222), and its fixed address is tried on.
    # A new installation of it gets the one-time password there, once no way of it answers with the key on record
    wrong, doubts, strangers = {}, {}, []

    def took(r, a, sshport, via, sent=key):
        """True: the disk is open; None: no try was counted, go on; else raises."""
        nonlocal last
        if r.returncode == 0:
            util.say("%s: the disk is open; the machine goes on booting" % host.name)
            return True
        if r.returncode == 255 and GIVEN.encode() in (r.stdout or b""):
            # CoreOS: it handed over to the system, and took the session with it, before the last word came. Or the
            # connection was lost: its boot system has the password and counts the tries, so it is never sent twice
            why = _over(host, (a, sshport, via), deadline, clock, sleep)
            if why:
                raise _not_known(host, why, "its boot system has the LUKS password")
            util.say("%s: the disk is open; the machine goes on booting" % host.name)
            return True
        # A boot system can echo what it was given. Its error goes into the job log.
        said = _last_words(r, sent)
        if r.returncode == 255:         # ssh's own failure: no session, so no try was counted
            last = said
            return None
        no_prompt = _askpass_timeout(said) and debian_like(host)
        if no_prompt:
            _device_reply(host, r.stdout)
        # Debian 13's cryptroot-unlock can give up waiting for its own helper after the disk
        # opened (an Armbian board, 23 Nov 2026: "Timeout reached while waiting for PID"):
        # a boot system that goes away has opened the disk
        if "Timeout reached" in said and not _over(host, (a, sshport, via), clock(), clock, sleep):
            util.say("%s: the disk is open; the machine goes on booting" % host.name)
            return True
        if no_prompt:
            raise NoPrompt(_NO_PROMPT)
        raise KiwiError("%s: the initramfs did not take the LUKS password (%s) — it counts tries; see the console before trying again"
                        % (host.name, said))
    while clock() < (deadline if restart is not None else _until(ways, wrong, doubts, deadline)):
        if restart is not None and (not restart or restart_until(fleetstate.read(fleet.dir), host.name, fleet) != restart):
            raise KiwiError(RESTART_REFUSED % host.name)
        answered = False
        for a, sshport, via in ways:
            if (restart is None and (a, sshport) in wrong) or not remote._answers(a, sshport):
                continue
            if restart is not None and via and not _proves_boot_key(host, a, sshport, runner):
                continue
            if via and _not_sure(host, a, sshport, doubts, clock, retry=restart is not None):
                continue
            argv = _initramfs_ssh_argv(host, a, ["-p", str(sshport)], ["unlock"], via)
            # With more than one installer, try the known boot key first. A new one gets only its one-time password below.
            # (the first of an option counts: remote.ssh_opts brings accept-new again, for the running system)
            strict = next((i for i, x in enumerate(argv) if x.startswith("StrictHostKeyChecking=")), 0)
            pinned = _known_hosts(host)
            if (systems.get(host.target).PASSWORD_ON_MEDIA and os.path.isfile(pinned)
                    and (luks.supplied_key(host) or luks.current_key(host) or luks.earlier_keys(host))):
                argv[strict] = "StrictHostKeyChecking=yes"
            on_record, first_meeting = (argv[strict] == "StrictHostKeyChecking=" + x for x in ("yes", "accept-new"))
            sent, seen = key, []
            if restart is not None:
                if not on_record:
                    raise KiwiError(RESTART_REFUSED % host.name)
                r = _send_restart(host, runner, argv, sent, restart)
            elif first_meeting:
                # Whoever answers first is only on record once this password opened the disk: else the next try would take a
                # stranger for the machine and give it the others.
                with tempfile.TemporaryDirectory() as d:
                    met = os.path.join(d, "known_hosts")
                    before = util.read_text(pinned) if os.path.isfile(pinned) else ""
                    util.write_text(met, before, 0o600)
                    argv[argv.index("UserKnownHostsFile=%s" % pinned)] = "UserKnownHostsFile=%s" % met
                    r = _send_password(host, runner, argv, sent)
                    seen = [x for x in util.read_text(met).splitlines() if x not in before.splitlines()]
            else:
                r = _send_password(host, runner, argv, sent)
            # Never give another password to a boot key that SSH just accepted for the first time.
            if restart is None and on_record and r.returncode not in (0, 255):
                others = [luks.pending_key(host)]           # (a change that was cut off: the disk has it, or the one just sent)
                if systems.get(host.target).PASSWORD_ON_MEDIA:
                    others += [luks.current_key(host), luks.supplied_key(host), luks.one_time_key(host)] + luks.earlier_keys(host)[::-1]
                for other in dict.fromkeys(others):
                    if r.returncode in (0, 255) or _timeout(r, sent):
                        break
                    if other and other != key:
                        sent = other
                        r = _send_password(host, runner, argv, sent)
            if _key_not_on_record(r):
                # (through a tunnel only the boot key on record: a stranger there gets nothing, not even the one-time key)
                if (a, sshport) in wrong:
                    continue
                wrong[(a, sshport)] = via or a
                if not via and restart is None:
                    strangers.append((a, sshport))
                util.warn("%s: at %s an SSH host key that is not on record answers: nothing sent there" % (host.name, via or a))
                continue
            answered = True
            if took(r, a, sshport, via, sent):
                record_boot_key(host, seen)
                return True
        if strangers and not answered and (luks.one_time_key(host) or luks.supplied_key(host)):
            a, sshport = strangers.pop(0)
            r, sent, installed = _as_new_installation(host, a, sshport, runner)
            if took(r, a, sshport, None, sent):
                if installed:           # (only now: a boot system that says "Timeout reached" may have opened nothing)
                    pinned = luks.install_boot_file(host)
                    record_boot_key(host, util.read_text(pinned).splitlines())
                    os.remove(pinned)
                return True
        sleep(3)
    if doubts:
        raise KiwiError("%s: nothing sent: %s" % (host.name, next(iter(doubts.values()))[2]))
    if wrong:
        raise KiwiError("%s: at %s an SSH host key that is not on record answered, and nowhere else did its boot system: "
                        "nothing sent%s" % (host.name, " and ".join(sorted(set(wrong.values()))),
                                            "" if not strangers or luks.one_time_key(host) else
                                            ". If it was reinstalled, build its install media again: there is no one-time LUKS "
                                            "password (%s) for a new installation" % luks.once_file(host)))
    if elsewhere:
        raise util.NamedError("boot-unreachable", "%s: boot system unreachable from the control node (site %s). Unlock it from "
                              "its site, via a Tang server, or at its console." % (host.name, _site(host)))
    raise KiwiError("%s: no initramfs answered within %d s%s" % (host.name, timeout, " (ssh: %s)" % last if last else ""))


def _not_known(host, why, before="the connection to its boot system ended"):
    return NotKnown("%s: %s, and whether its disk is open is not known: %s. See the console before trying again" % (host.name, before, why))


TANG_TAKES = 90     # seconds a Tang server that is there gets to open a disk: the boot system asks it every few seconds


def open_disk(host, servers, ring=None, address=None, port=None, timeout=300, runner=subprocess.run, clock=time.monotonic, sleep=time.sleep,
              tunnels=True):
    """Forward a ring into a machine's initramfs and stay until the disk has opened, which
    is when the initramfs and its SSH server go away. The machine learns nothing it can
    use, and needs no key or tunnel of its own on the unencrypted boot partition. A disk that is not bound to that Tang
    server (set up before it ran, or its Tang keys are others) never opens so: after TANG_TAKES that is said, where its LUKS
    password can be sent instead, and after `timeout` in any case (the lab, 16 Dec 2026: a new master waited for good, the
    control node holding the line). Never before its first apply: its host key is on nobody's record yet, and its disk is bound
    to no Tang server (docs/security-reference.md); type_key gives it the one-time password then."""
    if luks.at_first_boot(host):
        raise KiwiError("%s: no Tang server is forwarded to it before its first apply: its one-time LUKS password opens it" % host.name)
    name, forward = _forward(host, servers, ring)
    util.say("%s: waiting for its initramfs; forwarding the Tang server %s" % (host.name, name))
    ways = ways_in(host, address, port, tunnels)
    # The key's forced command prints a marker once it is in and the port is forwarded. It
    # ends when the initramfs does, which can be seconds later: how long it lasted says nothing.
    command = ["wait"]
    deadline, last = clock() + timeout, ""
    wrong, doubts, unsure = {}, {}, ""      # tunnels where another key answered: no Tang server forwarded there, the others tried on
    while clock() < _until(ways, wrong, doubts, deadline):
        for a, sshport, via in ways:
            if (a, sshport) in wrong or not remote._answers(a, sshport):
                continue
            if via and _not_sure(host, a, sshport, doubts, clock):
                continue
            options = ["-p", str(sshport), "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
                       "-R", forward]
            stay = max(5, min(deadline - clock(), TANG_TAKES if password_over_ssh(host) else timeout))
            try:
                r = runner(_initramfs_ssh_argv(host, a, options, command, via), stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=stay)
            except subprocess.TimeoutExpired:
                raise KiwiError("%s: the Tang server %s was there for %d s and its disk did not open: it is not bound to it"
                                % (host.name, name, stay))
            if _key_not_on_record(r) and via:
                wrong[(a, sshport)] = via
                util.warn("%s: at %s an SSH host key that is not on record answers: no Tang server forwarded there"
                          % (host.name, via))
                continue
            if _key_not_on_record(r):
                # with a ring, a machine that cannot prove which it is could open the real one's disk
                raise util.Worded("%s: its initramfs at %s shows an SSH host key that is not on record, so no Tang server is forwarded to it. "
                                  "A reinstalled machine unlocks with kiwi-server unlock %s %s --manual until its first apply"
                                  % (host.name, a, os.path.basename(host.fleet.path), host.name),
                                  "%s: its boot system at %s shows an SSH key that is not on record, so no Tang server is forwarded "
                                  "to it. Installed anew by you: Boot key, on its page, puts its key on record" % (host.name, a))
            if r.returncode == 255:
                last = _last_words(r)
            if _CONNECTED.encode() in r.stdout:         # (it was forwarded: whether that opened the disk, its boot system shows)
                unsure = _over(host, (a, sshport, via), deadline, clock, sleep, again=True)
                if not unsure:
                    util.say("%s: the disk is open; the machine goes on booting" % host.name)
                    return True
                util.warn("%s: the connection ended, and its disk may be locked still: %s" % (host.name, unsure))
        sleep(3)
    if unsure:
        raise _not_known(host, unsure)
    if doubts:
        raise KiwiError("%s: no Tang server forwarded: %s" % (host.name, next(iter(doubts.values()))[2]))
    if wrong:
        raise KiwiError("%s: through %s an SSH host key that is not on record answered, and nowhere else did its boot system: "
                        "no Tang server forwarded" % (host.name, " and ".join(sorted(set(wrong.values())))))
    raise KiwiError("%s: no initramfs answered within %d s%s" % (host.name, timeout, " (ssh: %s)" % last if last else ""))


# ---- who opens whom (docs/design/unlock.md) ---------------------------------------------------
def _way(host):
    """How a machine's disk opens at boot, from the fleet: by itself (rings), by a person (a key
    and no ring), in RAM (nothing on a disk), or not at all (not encrypted)."""
    cfg = host.cfg.get("unlock") or {}
    if systems.get(host.target).IN_RAM:
        return "in RAM"
    if cfg.get("rings"):
        return "by itself"
    if systems.get(host.target).disk.password_at_boot(host):
        return "by a person"
    return "not encrypted"


def plain_system(host):
    """The machine's system disk is not encrypted: nothing secret may lie on it, a data disk's key among it. A CoreOS or uCore
    machine that was never applied has no LUKS password on record yet and is encrypted all the same, as its settings say: its
    first role made its data disk without encryption, for good. (One whose plain disk a person accepted is not.)"""
    return _way(host) == "not encrypted" and systems.get(host.target).disk.plain_without_password(host)


def _password_on_record(host):
    """Is there a LUKS password of this machine in the network's secrets (asked of the file's name, not read)?"""
    try:
        return os.path.isfile(luks.key_file(host))
    except (AttributeError, TypeError):         # (a machine no fleet holds: a test's, a sketch's)
        return False


def _ssh_nets(fleet, host):
    """The networks Boot SSH may be limited to from Disk unlock, each with its word: the VPN and the machine's LAN. CoreOS and
    uCore only (Dropbear on Debian has no such limit: form.py's Allowed networks)."""
    return systems.get(host.target).boot.ssh_nets(fleet, host)


def picture(fleet, roles, ms, new=()):
    """Who opens whom, one row per machine: {name, way, threshold, rings: [{ring, server, path}],
    openers, needs, power_cut}. The same rows for the CLI, the page and the apps. Reads the
    fleet only; asks no machine. `new`: the machines never installed (cli.not_installed): `new` in their row, and nothing
    said of a disk that is not there yet."""
    from . import recovery as recmod, rings as ringsmod, roles as rolesmod
    hosts = {h.name: h for h in fleet.hosts.values() if h.role in roles}

    def resolve(x):
        if x.name not in hosts:
            raise KiwiError("not here")
        rolesmod.resolve_settings(roles[x.role], x, ms)
    resolved = set()
    for h in hosts.values():
        try:
            resolve(h)
            resolved.add(h.name)
        except KiwiError:
            pass

    def known(x):
        if x.name not in resolved:
            raise KiwiError("not resolved")
    servers = ring_servers(fleet, known)
    # The renderer adds the master's automatic forwards to unlock.via only at apply time.
    try:
        forwards = relays(fleet, servers, lambda s: s.role_settings.get("vpn_ip")) if fleet.masters() else {}
    except KiwiError:
        forwards = None       # A relay conflict says nothing about a missing address.
    control = next((h for h in hosts.values() if "control" in (h.modules or [])), None)
    up, stuck = recmod.start_alone(fleet, hosts, servers, off=new)
    first = recmod.passwords(fleet, hosts, servers, stuck, off=new) if stuck else []
    helpers = sorted({s[0].name for s in servers.values() if not isinstance(s[0], OperatorRing)}
                     | ({control.name} if control else set()))
    needs = {}
    for m in helpers:
        for lost in recmod.start_alone(fleet, hosts, servers, off=(m, *new))[1]:
            if lost != m:
                needs.setdefault(lost, []).append(m)
    from . import tangkeys
    rows = []
    for h in sorted(hosts.values(), key=lambda x: x.name):
        cfg = h.cfg.get("unlock") or {}
        via_ssh = set(_forwarded_rings(h)) if cfg.get("rings") else set()
        rings, who_opens = [], []
        for r in cfg.get("rings") or []:
            server = servers.get(r, (None, 0))[0]
            if server is None:
                path = "nobody serves it"
            elif isinstance(server, OperatorRing):
                path = "the controller with kiwi-server, by hand"
            elif r in via_ssh:
                own = any(op is server and ring == r for op, ring, _v, _p in openers(h, servers))
                path = "a tunnel %s opens" % ("its own machine or the control node" if own and control is not None
                                              else "its own machine" if own else "the control node")
                for who in ([server.name] if own else []) + ([control.name] if control is not None else []):
                    if who not in who_opens:
                        who_opens.append(who)
            elif one_lan(h, server):
                path = "the LAN"
            else:
                path = "the master's Tang port forward"
            rings.append({"ring": r, "server": getattr(server, "name", None) if not isinstance(server, OperatorRing)
                          else "operator", "path": path, "on": not ringsmod.is_stopped(servers, r)})
            if server and not isinstance(server, OperatorRing) and forwards is not None and h not in forwards.get(r, {}).get("clients", ()):
                try:
                    url(h, r, *servers[r])     # unlock.via or a master's public address can still reach it
                except KiwiError:
                    rings[-1]["no_address"] = True
        way, at_boot = _way(h), tangkeys.mode(cfg)
        acts = tangkeys.acts(fleet, cfg)
        off = bool(rings) and ringsmod.switched_off(fleet, h, servers)
        sends = control is not None and control_sends(h, control)
        # after a restart nobody planned: `opens` by itself; `waits` for a machine that could unlock it and is not up;
        # `you`: a person unlocks it (its At boot, the pause, a Tang server switched off, no Tang server and nobody who sends
        # its LUKS password); `empty`: in memory; "": nothing to unlock (the owner, 12 Dec 2026: no green for what is not true)
        if way == "in RAM":
            after = "empty"
        elif way == "not encrypted":
            after = ""
        elif acts != "automatic" or off or (not rings and not sends) or (rings and all(x["server"] == "operator" for x in rings) and not sends):
            after = "you"
        else:
            after = "waits" if h.name in stuck else "opens"
        rows.append({"name": h.name, "way": way, "at_boot": at_boot, "acts": acts, "paused": tangkeys.paused(fleet),
                     "off": off, "by_control": sends, "minutes": int(cfg.get("minutes") or 5),
                     "internet": bool(sends) and over_the_internet(h, control),
                     "self_unlock": selfunlock.settings(h),
                     "over_ssh": password_reaches(h), "ssh_reason": getattr(h, "boot_ssh_reason", "set"),
                     "luks_kept": _password_on_record(h), "leash": bool(cfg.get("leash")),
                     # (what Disk unlock's controls set, as its Settings tab has them: unlockset.py)
                     "target": h.target, "ssh": bool(systems.get(h.target).boot.SERVER and cfg.get("ssh")),
                     "ssh_from": [str(x) for x in cfg.get("ssh_from") or []],
                     "ssh_nets": _ssh_nets(fleet, h), "leash_min": 10 if cfg.get("leash") is True else int(cfg.get("leash") or 0),
                     "leash_can": any(x["path"] == "the LAN" for x in rings),
                     "threshold": int(cfg.get("threshold") or 1) if rings else 0, "emergency": bool(rings) and emergency(h),
                     "tunnel": bool(via_ssh) and forwarded(h),
                     "rings": rings, "openers": who_opens, "needs": sorted(needs.get(h.name, [])),
                     "power_cut": after, "refill": control.name if control is not None else "",
                     "is_control": h is control})
    # the Tang servers themselves, on the machine that runs them: one row each, with its switch (the owner, 20 Dec 2026: "just
    # disable the Tang server"); who waits while it is off; a disk that is not encrypted, where its Tang keys lie readable
    byname = {r["name"]: r for r in rows}
    from . import away
    for ring, (server, _port) in servers.items():
        if isinstance(server, OperatorRing) or server.name not in byname:
            continue
        on, who = not ringsmod.is_stopped(servers, ring), ringsmod.bound(fleet, ring)
        alone = [n for n in who if n in byname and sum(1 for x in byname[n]["rings"] if x["ring"] != ring and x["on"])
                 < max(1, byname[n]["threshold"])]
        public = ring in away.of(server)
        byname[server.name].setdefault("serves", []).append({"ring": ring, "on": on, "unlocks": who, "alone": alone, "public": {
            "on": public, "why": "" if public else away.switch_cannot(fleet, servers, ring), "masters": [m.name for m, _a in away.ways(fleet, server)]},
                                                             "plain": byname[server.name]["way"] == "not encrypted",
                                                             "rented": bool(server.provider())})
    could = ringsmod.plan(fleet, servers)["by"]         # (no Tang server yet, and one at home could: Disk unlock offers it)
    for r in rows:
        if could.get(r["name"]):
            r["could"] = could[r["name"]]
        if r["name"] in stuck:
            r["first"] = first          # a person unlocks those after a restart, and this one follows
        r["attention"] = r["power_cut"] == "waits" and not r.get("first")
        if r["name"] in new:
            r.update(new=True, attention=False, power_cut="", needs=[])
            for key in ("could", "first", "serves"):
                r.pop(key, None)
        else:
            for x in r.get("serves") or []:
                x["unlocks"] = [n for n in x["unlocks"] if n not in new]
            by_ = [x["server"] for x in r["rings"] if x["server"]] or ([r["refill"]] if r["by_control"] else [])
            if by_ and all(n in new for n in by_):          # (the machine that will unlock it is not there yet)
                r["later"] = list(dict.fromkeys(by_))
        r["chip"], r["line"] = by(r)
        r["more"] = more(r)
    return rows


def group_rows(fleet, servers):
    """The VPN groups that have PCs or laptops with Kiwi Agent, for Disk unlock (backlog 460): [{name, at_boot: the group's own
    ("": none), members: [{name, rings: Tang servers its disk is bound to, off: too few of them are on, acts}]}]. Machines are never in
    it. groups_now() adds what changes by the minute."""
    from . import config, rings as ringsmod, tangkeys
    modes, blocks, out = tangkeys.group_modes(fleet), tangkeys.clients(fleet), {}
    for name, groups in sorted(tangkeys.computers(fleet).items()):
        u = config.disk_unlock(blocks[name]["unlock"]) if isinstance(blocks[name].get("unlock"), dict) else {}
        named = [str(r) for r in u.get("rings") or []]
        rings = [r for r in named if r in servers]
        on = [r for r in rings if not ringsmod.is_stopped(servers, r)]
        for g in groups or []:          # (a PC's disk needs every Tang server it names, unless its settings say fewer: clientagent.unlock_tree)
            out.setdefault(g, []).append({"name": name, "rings": len(rings), "off": len(on) < int(u.get("threshold") or len(named)),
                                          "acts": tangkeys.acts(fleet, u, groups)})
    return [{"name": g, "at_boot": modes.get(g, ""), "members": out[g]} for g in sorted(out)]


def groups_now(rows, times, said=None):
    """group_rows with what is true now: `times` (tangkeys.group_times) and what Kiwi Agent said of each computer (`said`: {name:
    facts}). Each group: until (None: no time runs, 0: until switched off), hours, by, can (a computer there would be opened by it: Tang
    is its chip, and it does not unlock by itself already).
    Each computer: kind (PC or laptop) and its chip: Tang, Tang off, LUKS password, or Not encrypted."""
    out = []
    for g in rows:
        members = []
        for m in g["members"]:
            f = (said or {}).get(m["name"]) or {}
            bound = m["rings"] and f.get("clevis") != 0
            chip = "Not encrypted" if f.get("crypt") == 0 else PASSWORD if not bound else "Tang off" if m["off"] else TANG
            members.append({"name": m["name"], "kind": "laptop" if f.get("chassis") == "laptop" else "PC", "chip": chip,
                            "acts": m["acts"] if m["rings"] else ""})
        t = times.get(g["name"]) or {}
        out.append({"name": g["name"], "at_boot": g["at_boot"], "members": members, "until": t.get("until"), "hours": t.get("hours"),
                    "by": t.get("by") or "", "can": any(m["chip"] == TANG and m["acts"] not in ("", "automatic") for m in members)})
    return out


def pc_ssh_offered(block, facts):
    from . import pcboot
    agent = str(facts.get("agent") or "")
    # (a PC whose person keeps its LUKS password to themselves: the control node has nothing to send)
    from . import clientagent
    return pcboot.setting(block) or agent.isdigit() and int(agent) >= 79 and bool(facts.get("crypt")) and clientagent.disk_by_network(block)


def pc_ssh_state(enabled, facts, pending=False):
    state = facts.get("boot_ssh")
    if not enabled:
        return "removing" if pending or state and state != "off" else "off"
    return state if state and state != "off" else "waiting"


def pc_rows(fleet, servers):
    """Every PC and laptop with Kiwi Agent, for Disk unlock: [{name, groups: its VPN groups (None: not known), acts, rings: [{ring,
    server, on}], threshold, off: too few of them are on, minutes}]. Never a machine. pcs_now() adds what changes by the minute."""
    from . import clientagent, config, pcboot, rings as ringsmod, tangkeys
    blocks, out = tangkeys.clients(fleet), []
    for name, groups in sorted(tangkeys.computers(fleet).items()):
        u = config.disk_unlock(blocks[name]["unlock"]) if isinstance(blocks[name].get("unlock"), dict) else {}
        named = [str(r) for r in u.get("rings") or []]
        rings = [{"ring": r, "server": servers[r][0].name, "on": not ringsmod.is_stopped(servers, r)} for r in named
                 if r in servers and not isinstance(servers[r][0], OperatorRing)]
        need = int(u.get("threshold") or len(named))        # (it needs every Tang server it names, unless its settings say fewer)
        out.append({"name": name, "groups": groups, "ssh": pcboot.setting(blocks[name]), "sends": clientagent.disk_by_network(blocks[name]), "acts": tangkeys.acts(fleet, u, groups), "rings": rings, "threshold": need,
                    "off": sum(1 for r in rings if r["on"]) < need, "minutes": int(u.get("minutes") or 5)})
    return out


def pcs_now(rows, times, said=None):
    """pc_rows with what is true now: `times` (tangkeys.group_times) and Kiwi Agent's last word (`said`: {name: its row of
    clientagent.rows}). Each: kind (PC or laptop), chip and line in the words of a machine's (by), until (a VPN group's time runs; 0:
    until switched off), waits: it waits for unlock at boot now (waits_away: and it is not at home), can: Unlock disk opens it, away: how it
    unlocks away from home (away.shown_now), None while no Tang server is publicly available."""
    from . import tangkeys
    out = []
    for r in rows:
        row = (said or {}).get(r["name"]) or {}
        f = row.get("facts") or {}
        until = tangkeys.ends_last(times, r["groups"] or [])
        bound = bool(r["rings"]) and f.get("clevis") != 0
        chip, text = by(dict(r, way="not encrypted" if f.get("crypt") == 0 else "", rings=r["rings"] if bound else [], over_ssh=False,
                             acts="automatic" if until is not None else r["acts"]))
        if r["rings"] and not bound and chip:
            text = "Its disk is not bound to Tang yet"
        ssh = pc_ssh_state(r.get("ssh"), f, row.get("boot_ssh_pending"))
        out.append(dict(r, boot_ssh=ssh, boot_ssh_why=f.get("boot_ssh_why", ""),
                        kind="laptop" if f.get("chassis") == "laptop" else "PC", chip=chip, line=text, until=until,
                        waits=bool(row.get("waits")), waits_away=bool(row.get("waits_away")), away=row.get("away"),
                        can=chip == TANG or ssh in ("installed", "on") and f.get("crypt") != 0 and r.get("sends", True)))
    return out


def group_cannot(g):
    """Why hours of Automatic would open none of a group's computers (its `can` is false), for one who asks for them."""
    acts = [m["acts"] for m in g["members"] if m["acts"]]
    return ("none of its computers has a Tang server" if not acts else "its computers are Automatic already" if set(acts) == {"automatic"}
            else "Tang unlocks none of its computers now")


def group_acts(g):
    """How a group's computers with a Tang server unlock while no time runs: At boot's word, "2 of 3 On demand" where they differ (the
    strictest is counted), "" when none has one."""
    acts = [m["acts"] for m in g["members"] if m["acts"]]
    if not acts:
        return ""
    words = {v: label for v, label, _line in AT_BOOT}
    most = max(acts, key=[v for v, _l, _s in AT_BOOT].index)
    n = acts.count(most)
    return words[most] if n == len(acts) else "%d of %d %s" % (n, len(acts), words[most])


def capital(text):
    return text[:1].upper() + text[1:]


def _either(names, word="or"):
    names = list(names)
    return names[0] if len(names) == 1 else "%s %s %s" % (", ".join(names[:-1]), word, names[-1])


TANG, SSH, PASSWORD, SELF = "Tang", "Boot SSH", "LUKS password", "Self-unlock"
CHIPS = {"automatic": TANG, "planned": "Planned restarts", "on-demand": "On demand"}
BY_YOU, WAITING = "By you", "Waiting for unlock"
AT_BOOT = (("automatic", "Automatic", "Unlocks without a person"),
           ("planned", "Planned restarts", "Unlocks after restarts Kiwi made"),
           ("on-demand", "On demand", "Waits until you press Unlock disk"))


def by(r):
    """(chip, line) of a machine's disk (docs/design/unlock.md, part 9 of the owner's words of 25 Dec 2026): who unlocks it and
    how, in one line of 50 characters at most; the machines, never their Tang servers' names; the chip says when."""
    way = r["way"]
    if r.get("new"):                # (what its disk does is seen once it is installed: no judgement before)
        return "", "Not installed yet"
    if way == "not encrypted":
        return "", "Not encrypted"
    if way == "in RAM":
        return "", "Runs in RAM"
    if r.get("later"):
        return (TANG if r["rings"] else SSH), "Once %s installed" % ("%s is" % r["later"][0] if len(r["later"]) == 1 else "%s are" % _either(r["later"], "and"))
    # what acts, not what is set: with the pause on an Automatic machine unlocks after planned restarts only, and says so
    # (the setting's own word, before who does it; the chip says Tang or Boot SSH already: the owner, 29 Dec 2026, on "when you allow")
    acts = r.get("acts") or r.get("at_boot") or "automatic"
    when = {"planned": "Planned restarts", "on-demand": CHIPS["on-demand"]}.get(acts, "")
    if acts == "on-demand" and (r.get("self_unlock") or {}).get("updates"):
        # On demand and Self-unlock for updates both: Self-unlock wins for an update's restart, its TPM opens it; every other
        # restart waits for Unlock disk (the owner, 25 Dec 2026: "self-unlock should win in that case", a rare case at all)
        when += ", updates by TPM"
    who = list(dict.fromkeys("this controller" if x["server"] == "operator" else x["server"] for x in r["rings"] if x["server"]))
    if who:
        n = int(r.get("threshold") or 1)
        if r.get("off"):           # (the ones switched off, not every one it has: lime off said "lime and medlar is off")
            off = list(dict.fromkeys(x["server"] for x in r["rings"] if x["server"] and x.get("on") is False)) or who
            return TANG, ("%s off: waits for Unlock disk" % _either(off, "and"))[:50]
        text = "via " + needed(who, n, short=True)
        if r.get("tunnel") and not when:
            text += ", by tunnel"
        text = when + " · " + text if when else text
        # (50 characters; then how many there are)
        few = "%d Tang servers%s" % (len(who), ", %d needed" % n if n > 1 else "")
        return TANG, text if len(text) <= 50 else (when + " · " + few if when else few)[:50]
    if r.get("by_control"):
        if when:            # (50 characters)
            return SSH, ("%s · via %s" % (when, r.get("refill") or "the control node"))[:50]
        text = "via %s" % (r.get("refill") or "the control node")
        if r.get("internet"):
            text += ", over the Internet"
        return SSH, text[:50]
    if r.get("over_ssh", True):
        return SSH, when or "Manual"
    return PASSWORD, "Typed at its screen"


def needed(who, n, short=False):
    """The machines whose Tang servers unlock a disk, and how many of them it takes: "lychee or lime", "lime and medlar, both
    needed" (`short`, a row's line: "lime and medlar", "2 of lychee, lime and medlar")."""
    if n <= 1 or len(who) <= 1:
        return _either(who, "or")
    count = ("both" if len(who) == 2 else "all") if n >= len(who) else "%d" % n
    if short:
        return ("" if n >= len(who) else "%d of " % n) + _either(who, "and")
    return "%s, %s needed" % (_either(who, "and"), count)


def line(r):
    """What a machine's row says, the line under its name."""
    return by(r)[1]


def more(r):
    """What the line of a machine's disk leaves out, for its row's ⓘ."""
    if r.get("emergency"):
        return "All its Tang servers must answer; after Unlock disk any one of them is enough."
    return ""


def restart_words(rows):
    """What a restart of every machine at once does, in one line under "After a restart": "Tang unlocks 4. quince waits for
    you." (the owner's words, 25 Dec 2026), and what follows, for its ⓘ."""
    there = [r for r in rows if not r.get("new")]
    if rows and not there:
        return "No machine is installed yet", ""
    s = lambda xs: "s" if len(xs) == 1 else ""          # noqa: E731
    first = [n for n in next((r["first"] for r in there if r.get("first")), []) if n in [r["name"] for r in there]]
    follow = [r["name"] for r in there if r.get("first") and r["name"] not in first]
    tang = [r["name"] for r in there if r.get("power_cut") == "opens" and r["rings"]]
    sent = [r["name"] for r in there if r.get("power_cut") == "opens" and not r["rings"]]
    you = [r["name"] for r in there if (r.get("power_cut") == "you" or r["name"] in first or
                                        (r.get("power_cut") == "waits" and not r.get("first"))) and r["name"] not in follow]
    unlocks = ("Tang unlocks %d%s." % (len(tang), ", Boot SSH %d" % len(sent) if sent else "") if tang else
               "Boot SSH unlocks %d." % len(sent) if sent else "")
    said = [x for x in (unlocks,) if x]
    if you:
        said.append("%s wait%s for you." % (_either(you, "and") if len(you) < 3 else "%d machines" % len(you), s(you)))
        if len(" ".join(said)) > 50:            # (a line under a title: 50 characters at most)
            said[-1] = "%d machines wait for you." % len(you) if len(you) > 1 else said[-1]
    if not said:
        said.append("Nothing to unlock.")
    return " ".join(said), ("Then %s unlock%s by Tang." % (_either(follow, "and"), s(follow)) if follow else "")


def in_ram(rows):
    """[(machine, who sets it up again or "")] of the machines that run in RAM and start empty after a restart."""
    return [(r["name"], r.get("refill") or "") for r in rows if r.get("power_cut") == "empty" and not r.get("new")]


def ram_words(rows):
    """A sentence for each machine in RAM, naming who sets it up again: the only place that says one stays empty (the
    review of 25 Dec 2026 put it back; 4adfe3b5 had dropped it)."""
    return ["%s runs in RAM: %s sets it up again." % (n, who or "nothing") for n, who in in_ram(rows)]


def summary(rows):
    """(state, sentence): what a restart of every machine at once does, for the whole network. `bad` only when a machine that
    should unlock by itself cannot; `warn` when a machine in RAM is set up again by nothing; a machine that waits for a person
    by its settings is his choice and no warning (the owner, 19 Dec 2026: "why is it orange?"); `new` when none is installed
    yet."""
    if rows and all(r.get("new") for r in rows):
        return "new", "No machine is installed yet."
    words, then = restart_words(rows)
    stuck = [r for r in rows if r.get("power_cut") == "waits" and not r.get("first")]
    state = "bad" if stuck else "warn" if any(not who for _n, who in in_ram(rows)) else "ok"
    return state, " ".join(["After a restart: " + words + (" " + then if then else "")] + ram_words(rows))


def say_picture(rows, groups=(), out=print, pcs=()):
    """The rows in words: one line per machine with its chip, each PC and laptop, each VPN group with computers, and what a restart does."""
    width = max([len(r["name"]) for r in rows] + [len(p["name"]) for p in pcs] + [6])
    for r in rows:
        ssh = ""
        if "ssh" in r and systems.get(r.get("target")).boot.SERVER and r.get("way") not in ("in RAM", "not encrypted"):
            ssh = "  [Boot SSH %s]" % ("on" if r["ssh"] else "off")
        chip = r.get("chip")
        if ssh and chip == SSH:
            chip = ""
        out("%-*s  %s%s%s" % (width, r["name"], r["line"], "  [%s]" % chip if chip else "", ssh))
    if pcs:
        from . import ui
        out("")
        out("PCs and laptops")
        for p in pcs:
            out("%-*s  %s%s" % (width, p["name"], ui.unlock_pc_line(p), "  [%s]" % p["chip"] if p["chip"] else ""))
    if groups:
        from . import ui
        out("")
        for g in groups:
            out("VPN group %s: %s" % (g["name"], ui.unlock_group_line(g)))
            for m in g["members"]:
                out("  %s  [%s]" % (m["name"], m["chip"]))
    paused = any(r.get("paused") for r in rows)
    out("")
    if paused:
        out("Automatic unlock is paused: machines unlock after planned restarts only.")
    out(summary(rows)[1])


# ---- openers (docs/design/unlock.md): who opens the way for a machine away from home ------------
def _encrypted(host):
    return _way(host).startswith(("by itself", "by a person"))      # auto-unlock off is still encrypted


def openers(host, servers):
    """[(opener, ring, via_port, ring_port)]: the machines that open the way into this one's boot
    system for a ring of theirs, by themselves, when it waits (a master at a hoster reaches no ring
    at home). Each ring's own machine for its own ring, if its disk is encrypted (the key it holds
    for this lies on its disk), and if `unlock.openers` names it when that is set."""
    cfg = host.cfg.get("unlock") or {}
    chosen = cfg.get("openers")
    out = []
    for r in _forwarded_rings(host) if wanted(host) else []:       # (automated unlocking off: nobody opens the way)
        server, port = servers.get(r, (None, 0))
        if server is None or isinstance(server, OperatorRing) or server is host or not _encrypted(server):
            continue
        if chosen is not None and server.name not in [str(x) for x in chosen]:
            continue
        out.append((server, r, forwarded_ring(host, r)[1], int(port)))
    return out


def opener_key(fleet, name):
    """The key an opener uses to reach a waiting machine's boot system: one per opener, made on
    first use, kept in the fleet's secrets."""
    return util.ssh_key(fleet.resolve_path("secrets/openers/%s_ed25519" % name), "kiwi-opener-%s" % name)


def opener_line(host, opener, via_port):
    """An opener's line in the waiting machine's boot system: it may offer one port there, and
    nothing else (no shell, no password prompt: a forced command that only waits)."""
    public = " ".join(util.read_bytes(opener_key(host.fleet, opener.name) + ".pub").decode().split()[:2])
    return systems.for_boot_disk(host.target).boot.opener_line(public, via_port)


def authorized_lines(host, servers=None, controllers=None):
    """Every line of the boot system's authorized_keys: the fleet's unlock key, one per opener, and one per controller (`controllers`: their
    keys as the caller read them, controller_keys)."""
    lines = [authorized_line(host)]
    for opener, _ring, via, _port in (openers(host, servers) if servers else []):
        lines.append(opener_line(host, opener, via))
    # each controller phone's own key: the command `unlock` only (the unlock kit)
    lines += [systems.for_boot_disk(host.target).boot.controller_line(k, allowed=host.cfg["unlock"].get("ssh_from") or [])
              for _n, k in sorted((controller_keys(host.fleet) if controllers is None else controllers).items())]
    return lines
