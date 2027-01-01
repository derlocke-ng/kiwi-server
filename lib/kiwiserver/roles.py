"""Roles: what a machine becomes after the base install.

A role is a directory under roles/ with two files:

    role.yaml   name, description, supported targets, a settings schema and —
                for a *module role* — the list of kiwi-v2 modules it deploys
    apply.sh    bash defining `ks_role_apply()`; it runs as root, once, on
                the first boot of the installed system (and can be re-run by
                hand on any machine)

A module role's settings come from two places: the role's own (the stack:
docker directory, service user, VPN address …) and each enabled module's
`settings:` in its module.yaml. In the fleet file that looks like

    node-cloud:
      vpn_ip: 10.8.0.25
      cloud:      { nc_hostname: cloud.sh3.kiwi }

The rendered script is self-contained: generated settings as KS_* variables,
embedded files (the rendered stack among them), the common library
(roles/common/lib.sh), the role body, and a footer that runs it. Secrets are
inside it, so it is written mode 0600.
"""
import base64
import collections
import hashlib
import json
import os
import re
import threading

import yaml

from kiwimodules import manifest as _manifest, profiles as _profiles, resolver as _resolver
from kiwimodules.manifest import _bash_var, _q, stack_vars  # noqa: F401  (re-exported)
from kiwimodules.resolver import (_mesh_address_from_wireguard, service_user,  # noqa: F401
                                  stack_spec)

from . import targets as systems
from . import baseline as baselinemod, datadisk, privacy, riseup, util
from .util import KiwiError

# where a role script that lies in a machine's pieces finds kiwi-stack and its library (render_script, folder)
FOLDER_CLI = "role/kiwi-stack"
FOLDER_LIB = "role/lib.sh"


def names_view_line(bundle):
    """KS_STACK_NAMES_VIEW for a stack whose Pi-hole answers the network's names from the zone its agent holds (zone.view,
    Renderer.bundle), None for every other: its script and its pieces stay as they were (backlog 4, 18 Dec 2026)."""
    view = getattr(bundle, "names_view", "") if bundle is not None else ""
    return _bash_var("KS_STACK_NAMES_VIEW", view) if view else None


def names_ask_line(bundle):
    """KS_STACK_NAMES_ASK for a stack whose machine asks the network's DNS servers for its names (zone.asks,
    Renderer.bundle), None for every other: its script and its pieces stay as they were (backlog 4, 18 Dec 2026)."""
    ask = getattr(bundle, "names_ask", "") if bundle is not None else ""
    return _bash_var("KS_STACK_NAMES_ASK", ask) if ask else None


def names_lines(bundle):
    """The lines a stack gets about the network's names (names_view_line, names_ask_line): none for most."""
    return [x for x in (names_view_line(bundle), names_ask_line(bundle)) if x]


def seed_lines(host):
    """KS_SEED_FROM for a machine that had a seed which only it knew of (seedline.take): the ones before this one, and that one.
    After kiwi-modules' line, whose place it takes. None for every other machine."""
    from . import seedline
    had = seedline.had(host.secrets, host.hostname) if host.secrets.has_seed() else []
    return [_bash_var("KS_SEED_FROM", " ".join(dict.fromkeys(host.secrets.seed_from().split() + had)))] if had else []


def stack_manifest(host, profile, version, bundle):
    """kiwi-modules' stack.sh (`kiwi-stack apply DIR`), with how its Pi-hole answers the network's names, whom its
    machine asks for them (names_lines), and a seed only this machine had (seed_lines)."""
    text = _manifest.stack_manifest(host, profile, version, bundle)
    return text + "".join(x + "\n" for x in names_lines(bundle) + seed_lines(host))


def resolve_settings(role, host, modset=None):
    """kiwimodules' resolver, after what kiwi-server gives a block itself: Riseup as a VPN
    client's exit becomes the custom OpenVPN config it fetched (riseup.py). Then the days its
    parts keep their logs, from privacy: (privacy.py)."""
    riseup.settle(host)
    try:
        out = _resolver.resolve_settings(role, host, modset)
    except KiwiError as e:
        no = re.search(r"(vpn-client\.wireguard_config|mesh\.config_[ab]): file not found", str(e))
        if no:      # (its master issues it: the first set-up; or it runs, and the network has a second master since)
            raise util.NamedError(util.NOT_INSTALLED, str(e), "%s has no address on the second master yet: Give addresses on that master comes first" % host.name
                                  if no[1] == "mesh.config_b" else "%s is not installed yet" % host.name)
        raise
    # A blank or the words "its public address or name" passed the module's required check and went into every WireGuard config.
    if re.search(r"\s", (host.module_settings.get("vpn-server") or {}).get("wg_host") or ""):
        raise KiwiError("%s: vpn-server.wg_host needs the master's IP address or name" % host.name)
    privacy.fill(host)
    return out


class Role(_profiles.Profile):
    """A profile plus the install side: the targets it runs on and apply.sh."""

    def __init__(self, path, roles_root):
        super().__init__(path, roles_root)
        meta = yaml.safe_load(util.read_text(os.path.join(path, "role.yaml"))) or {}
        # Expand compatibility here, keeping standalone kiwi-modules profiles independent.
        if not meta.get("targets"):
            self.targets = [s.NAME for s in systems.every() if not s.LIKE]
        for system in systems.every():
            if system.LIKE:
                system.extend_role(self)
        for setting in self.settings:
            if setting.key == "wg_mtu" and "(WG_MTU)" in setting.help:
                setting.help = "The MTU of the VPN client, the server's wg0 and device configs." + setting.help.partition("(WG_MTU);")[2]
        self.apply_path = os.path.join(path, "apply.sh")
        if not os.path.isfile(self.apply_path):
            raise KiwiError("%s: apply.sh is missing" % self.name)

    def as_dict(self, modset=None):
        d = super().as_dict(modset)
        d["targets"] = self.targets
        return d


def roles_dir():
    return os.environ.get("KIWI_SERVER_ROLES") or os.path.join(util.home_dir(), "roles")


def discover(path=None):
    path = path or roles_dir()
    if not os.path.isdir(path):
        raise KiwiError("roles directory not found: %s" % path)
    out = {}
    for name in sorted(os.listdir(path)):
        d = os.path.join(path, name)
        if os.path.isfile(os.path.join(d, "role.yaml")):
            out[name] = Role(d, path)
    if not out:
        raise KiwiError("no roles found in %s" % path)
    return out


def common_lib(path=None):
    p = os.path.join(path or roles_dir(), "common", "lib.sh")
    if not os.path.isfile(p):
        raise KiwiError("roles/common/lib.sh is missing")
    return util.read_text(p)


# ---- settings ---------------------------------------------------------------

def stack_cli(path=None):
    p = os.path.join(path or roles_dir(), "common", "kiwi-stack")
    if not os.path.isfile(p):
        raise util.Worded("roles/common/kiwi-stack is missing", "this Kiwi Server is incomplete: its roles lack the stack's program")
    return util.read_text(p)


WHOSE = "/var/lib/kiwi-server/whose"        # which machine of which network this is (Fleet.machine_mark)


def whose_lines(host):
    """The machine's own mark, written by every apply before anything else changes: what cannot be taken back asks for it
    first (wipe.py: an address or a name can lead to another network's machine). No setting: not in the data print."""
    mark = host.secrets.machine_mark(host)
    return ["# ---- which machine of which network this is ------------------------------",
            "ks_whose() {"] + (["    printf '%%s\\n' %s | ks_write \"$KS_STATE_DIR/whose\" 0600" % _q(mark)] if mark else ["    :"]) + ["}", ""]


# On the machine: each data disk opened and mounted, and how each is. The role writes it (mount_lines) and its unit starts
# it at boot, after the network: a disk bound to Tang servers opens when they answer, so it asks again. No key is in it.
DATA_OPENER_SH = r"""#!/bin/sh
# kiwi-server: this machine's data disks (docs/design/disks.md). Each one opened and mounted, and how each is, a line
# each in /run/kiwi-server/data-disks: PLACE STATE WAY. STATE: ok, missing (not plugged in), locked (nothing here opens
# it now) or unmounted. WAY: plain, file (a key file on the system disk opens it), tang (its Tang servers do) or
# tang-file (to be bound to its Tang servers: a key file opens it until the control node has done that).
# A disk bound to Tang servers opens when they answer: this asks every 10 s for 5 minutes, then its unit starts it again
# each minute. --once: one look, nothing waited for.
# While a disk is not mounted its place is an empty folder that nothing can be written into (the role, ks_place). The apps
# whose folders are on it wait for it, and start when it is mounted: kiwi-stack looks for the disks /etc/fstab names.
table=${KIWI_DATA_TABLE:-/etc/kiwi-server/disks/table}; keys=${KIWI_DATA_KEYS:-/etc/kiwi-server/disks}
run=${KIWI_DATA_RUN:-/run/kiwi-server}
""" + datadisk.PLAIN_THERE + r"""look() {
    left=0; out=
    while read -r name uuid at way; do
        [ -n "$name" ] || continue
        state=ok
        if [ "$uuid" != - ]; then
            kf=$keys/$name.key
            if [ "$way" = tang ] && [ -s "$kf" ]; then way=tang-file; fi
            if [ ! -e "/dev/mapper/$name" ]; then
                dev=$(blkid -c /dev/null -U "$uuid" 2>/dev/null) || dev=
                if [ ! -b "$dev" ]; then state=missing
                elif [ -s "$kf" ] && cryptsetup open --key-file "$kf" "$dev" "$name" >/dev/null 2>&1; then :
                elif command -v clevis >/dev/null 2>&1 && timeout 60 clevis luks unlock -d "$dev" -n "$name" >/dev/null 2>&1; then :
                elif sleep 1; [ -e "/dev/mapper/$name" ]; then :        # (an apply, or a person, opened it in this moment)
                else state=locked; fi
            fi
        fi
        if [ "$state" = ok ] && ! findmnt -rn "$at" >/dev/null 2>&1; then
            # by systemd's unit for it: systemd mounts it too in the moment its volume is there, and with a mount of our own
            # beside that one the disk was mounted twice, one over the other (a VM, 25 Dec 2026)
            timeout 40 systemctl start "$(systemd-escape --path --suffix=mount "$at" 2>/dev/null)" >/dev/null 2>&1
            if ! findmnt -rn "$at" >/dev/null 2>&1 && ! mount "$at" >/dev/null 2>&1 && ! findmnt -rn "$at" >/dev/null 2>&1; then
                if [ "$uuid" = - ] && ! plain_there "$at"; then state=missing; else state=unmounted; fi
            fi
        fi
        out="$out$at $state $way
"
        [ "$state" = ok ] || left=1
    done < "$table"
    mkdir -p "$run" && printf '%s' "$out" > "$run/data-disks.new" && mv -f "$run/data-disks.new" "$run/data-disks"
    return $left
}
[ -s "$table" ] || { rm -f "$run/data-disks"; exit 0; }
if [ "${1:-}" = --once ]; then look; exit 0; fi
n=0
until look; do
    n=$((n + 1))
    [ "$n" -lt 30 ] || { echo "kiwi-server: a data disk is not there or does not open: $(grep -v ' ok ' "$run/data-disks" | tr '\n' ';')"; exit 1; }
    sleep 10
done
exit 0
"""
DATA_OPENER_UNIT = """[Unit]
Description=Kiwi Server: data disks opened and mounted
Wants=network-online.target
After=network-online.target local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s
TimeoutStartSec=1800
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
"""


# The folder a data disk is mounted at, on the disk below it: empty, and nothing can be written into it (chattr +i) while
# the data disk is not mounted. docker makes a missing folder and starts the app on it, and the disk hid what the app
# wrote there once it came (the review of #1003). Seen through a bind mount of its parent, which shows the folder itself
# and never the disk mounted on it: at a start the disk may be mounted in the same moment.
PLACE_LINES = [
    "    ks_place() {        # +i|-i PLACE [DISK]",
    "        local seen=${KS_PLACE_DIR:-/run/kiwi-place} f=${2##*/} up=${2%/*} n",
    "        [[ -d $2 ]] || { [[ $1 == +i ]] && install -d \"$2\"; } || return 0",
    "        for n in 1 2 3 4 5; do findmnt -rn \"$seen\" >/dev/null && umount \"$seen\" || break; done      # (an apply that was killed here left it)",
    "        mkdir -p \"$seen\"; mount --bind \"${up:-/}\" \"$seen\" || { rmdir \"$seen\" || true; return 0; }",
    "        if [[ $1 == +i && -n $(ls -A \"$seen/$f\") ]] && ! findmnt -rn \"$2\" >/dev/null; then",
    "            umount \"$seen\"; rmdir \"$seen\" || true",
    "            ks_die \"$2 holds files on the system disk, and the data disk $3 would hide them: move them away first\"",
    "        fi",
    "        chattr \"$1\" \"$seen/$f\" 2>/dev/null || true",
    "        umount \"$seen\"; rmdir \"$seen\" || true",
    "    }"]


# details: DEVICE PLACE UUID BYTES APPS SERVICES MODEL. Follow a partition to its whole disk.
DISK_DETAILS = r"""    ks_disk_details() {
        local size model found previous
        found=$(lsblk -s -l -n -b -o TYPE,SIZE,MODEL "$real" 2>/dev/null |
            LC_ALL=C awk '$1 == "disk" && $2 ~ /^[0-9]+$/ && !seen++ {
                n=$2; $1=$2=""; sub(/^ +/, ""); gsub(/[^[:print:]]|[|]/, ""); print n, substr($0,1,80)
            }') || found=
        read -r size model <<< "$found"
        if [[ -z $model && -s $disks/details ]]; then
            previous=$(awk -v d="$dev" -v p="$at" -v u="${now:--}" '$1==d && $2==p && $3==u {
                n=$4; $1=$2=$3=$4=$5=$6=""; print n, $0
            }' "$disks/details") || previous=
            read -r previous model <<< "$previous"
            size=${size:-$previous}
        fi
        printf '%s %s %s %s %s %s\n' "$dev" "$at" "${now:--}" "${size:-0}" "$apps" "$model" >> "$disks/details.kiwi-new"
    }"""


def mount_lines(mounts, ways=None, bundle=None, stack=""):
    """The role script's part for the data disks (fleet.yaml `mounts`): each in /etc/fstab
    (and, with a key file, /etc/crypttab) between two marks, so a disk taken out of the fleet file
    leaves the files again, and mounted before the role's own steps. A new, empty disk is put
    in LUKS first unless its entry says otherwise. A disk that is not there, or has no filesystem
    where none may be made, ends the script with what to do: services writing into an empty folder
    on the system disk would look like lost data later.

    No key is in the script. `ways`: {where: how its key is kept} (unlock.data_way):
    - file: a key from the seed in a file on the system disk, which is encrypted itself. It comes before the role
      (unlock.put_data_keys over SSH) or with the machine's pieces (kiwi/disks/NAME.key in its secrets bundle), so a
      machine installed anew opens the disk again. systemd opens the disk at boot (crypttab).
    - tang: the machine's disk opens with Tang servers. An empty disk is encrypted with a key made here, in a file
      on the system disk, and only until the control node has bound the disk to the same Tang servers and given it
      the machine's LUKS password (unlock.data_disks): then the file and its key slot go. No crypttab line: the
      disk opens after the network is up (DATA_OPENER_SH).
    - none (`-`): not encrypted, or the machine's system disk is not, so no key may lie there. No key file; a disk
      found in LUKS ends the script.

    Nothing here erases: a disk with data is erased by Use for data… alone, once, at the moment a person typed its
    name (datadisk.erase)."""
    from . import luks
    ways = ways or {}
    if not mounts:
        return no_mount_lines()
    out = ["# ---- data disks (fleet.yaml mounts) --------------------------------------",
           "ks_data_mounts() {",
           "    " + _bash_var("KS_DISK_APPS", datadisk.waiters(mounts, bundle, stack) if bundle else {}),
           "    local apps f dev at fmt enc way real state fs name kf mk made half src uuid opts piece port now was disks etc=${KS_ETC:-/etc} sbin=${KS_SBIN:-/usr/local/sbin}",
           "    disks=$etc/kiwi-server/disks",
           "    ks_mkfs() {     # FORMAT DEVICE [again]: the tool comes along where a small system has none (Debian: xfsprogs)",
           "        local o=(-q)",
           "        if ! command -v \"mkfs.$1\" >/dev/null && command -v apt-get >/dev/null; then",
           "            DEBIAN_FRONTEND=noninteractive apt-get install -y -q \"$([[ $1 == xfs ]] && echo xfsprogs || echo e2fsprogs)\" >/dev/null </dev/null",
           "        fi",
           "        ks_making fs \"${uuid#-}\"",
           "        if [[ $1 == xfs ]]; then o+=(-m \"uuid=$made\"); else o+=(-U \"$made\"); fi",
           "        [[ -z ${3:-} ]] || if [[ $1 == xfs ]]; then o+=(-f); else o+=(-F); fi",
           "        \"mkfs.$1\" \"${o[@]}\" \"$2\" || ks_die \"no $1 filesystem could be made on $2\"",
           "        sync \"$2\"; rm -f \"$mk\"; sync \"$etc/kiwi-server/disks\"",
           "    }",
           "    # A power cut while a disk is formatted leaves a LUKS header without a key slot, or a filesystem that does not",
           "    # mount, and that passed for data: no apply went on, ever (tests/drills/data-disk-vm.py). So what is made gets a",
           "    # UUID that is noted here before (NAME.making). What bears that UUID and is not finished was never used, and is",
           "    # made again; nothing else ever is. The note, a line each:",
           "    #   luks|fs UUID    what is made now",
           "    #   on SIZE DISK    the disk, which was empty then: cut before the UUID was on it, it holds a piece of a header",
           "    #   in UUID         the LUKS volume a filesystem is made in",
           "    ks_making() {   # luks|fs [LUKS-UUID]: the UUID of what is made now, into $made and the note, on the disk before anything else",
           "        made=$(cat /proc/sys/kernel/random/uuid)",
           "        { echo \"$1 $made\"; echo \"on $(blockdev --getsize64 \"$real\") $dev\"; [[ -z ${2:-} ]] || echo \"in $2\"; } > \"$mk.new\" \\",
           "            && sync \"$mk.new\" && mv \"$mk.new\" \"$mk\" && sync \"$etc/kiwi-server/disks\" || ks_die \"$mk was not written\"",
           "    }",
           "    ks_noted() { grep -qsxF -- \"$1\" \"$mk\"; }        # LINE: is it in the note",
           "    ks_half_made() {    # luks|fs DEVICE: is what is on it ours, and not finished",
           "        local id t rc=0",
           "        [[ -s $mk ]] && id=$(blkid -c /dev/null -o value -s UUID \"$2\" 2>/dev/null) && [[ -n $id ]] && ks_noted \"$1 $id\" || return 1",
           "        if [[ $1 == luks ]]; then       # one key slot, and it is finished; a header that cannot be read says nothing",
           "            t=$(cryptsetup luksDump \"$2\" 2>/dev/null) || return 1",
           "            [[ ! $t =~ [0-9]+:\\ luks2 ]]      # (no pipe: a SIGPIPE would say unfinished)",
           "        else                            # it mounts, and it is finished",
           "            t=$(mktemp -d); if mount -o ro \"$2\" \"$t\" 2>/dev/null; then umount \"$t\"; rc=1; fi; rmdir \"$t\"; return $rc",
           "        fi",
           "    }",
           ] + ["    " + ln for ln in datadisk.LOOK_SH.rstrip("\n").split("\n")] + [
           "    ks_clevis() {       # Clevis opens a disk bound to Tang servers. A Debian installed anew has none yet: the binding of its",
           "        # system disk brings it, after this script",
           "        command -v clevis >/dev/null && command -v clevis-luks-unlock >/dev/null && return 0",
           "        command -v apt-get >/dev/null || return 1",
           "        ks_say \"installing Clevis, which opens the data disk\"",
           "        { DEBIAN_FRONTEND=noninteractive apt-get install -y -q clevis clevis-luks \\",
           "            || { apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -y -q clevis clevis-luks; }; } >/dev/null 2>&1 </dev/null",
           "    }",
           "    ks_disk_there() {   # DISK: the device it is now, or nothing. A /dev name must be a block device: findfs gives",
           "        # such a name back unasked, and a disk that was taken out counted as an empty one (seen on a VM, 22 Dec 2026)",
           "        if [[ $1 == /dev/* ]]; then [[ -b $1 ]] && echo \"$1\"; else findfs \"$1\" 2>/dev/null; fi; true",
           "    }",
           ] + PLACE_LINES + DISK_DETAILS.splitlines() + [
           "    [[ -f $etc/fstab ]] || install -m 0644 /dev/null $etc/fstab      # CoreOS comes without one",
           "    [[ -f $etc/crypttab ]] || install -m 0600 /dev/null $etc/crypttab",
           "    # The way back after pieces that did not apply (KS_WAY_BACK, machineagent.engine): this role can be older than a data",
           "    # disk of the network's settings. The disks that the table has keep their lines as they are; only an apply takes one out",
           "    ks_row() { awk -v n=\"$1\" -v p=\"$2\" '$p == n {f = 1} END {exit !f}' \"$3\" 2>/dev/null; }      # WORD COLUMN FILE: a line of it has this word there",
           "    ks_stays() { [[ ${KS_WAY_BACK:-0} == 1 ]] && ks_row \"kiwi-data$(realpath -m \"$1\" | tr / -)\" 1 $etc/kiwi-server/disks/table; }",
           "    # every disk first: one that is not there changes nothing. Then the new lines go into copies, which take the",
           "    # files' places at the end: a stop half-way left the boot configuration half written (the outside review of",
           "    # 20 Dec 2026, L2: the disks after the missing one were gone from it at the next start)",
           "    while read -r dev at fmt enc way; do",
           "        [[ -n $dev ]] && ! ks_stays \"$at\" || continue",
           "        real=$(ks_disk_there \"$dev\")",
           "        [[ -n $real ]] || ks_die \"the data disk $dev is not there: plug it in, or take it out of mounts in the fleet file (nothing changed)\"",
           "    done <<'KS_MOUNTS'"] + mount_rows(mounts, ways) + ["KS_MOUNTS",
           "    sed '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/d' $etc/fstab > $etc/fstab.kiwi-new",
           "    sed '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/d' $etc/crypttab > $etc/crypttab.kiwi-new",
           "    chmod 0644 $etc/fstab.kiwi-new; chmod 0600 $etc/crypttab.kiwi-new",
           "    echo '# kiwi-server mounts: begin (from the fleet file: change them there)' | tee -a $etc/fstab.kiwi-new >> $etc/crypttab.kiwi-new",
           "    install -d -m 0700 $etc/kiwi-server/disks",
           "    : > $disks/details.kiwi-new",
           "    : > $etc/kiwi-server/disks/table.kiwi-new",
           "    : > $etc/kiwi-server/disks/ports.kiwi-new",
           "    : > $etc/kiwi-server/disks/devices.kiwi-new",
           "    " + luks.DISK_ID,
           "    if [[ ${KS_WAY_BACK:-0} == 1 && -s $etc/kiwi-server/disks/table ]]; then",
           "        ks_say 'its data disks stay as they are: this goes back to what ran before'",
           "        [[ ! -e $disks/details ]] || cat $disks/details >> $disks/details.kiwi-new",
           "        cat $etc/kiwi-server/disks/table >> $etc/kiwi-server/disks/table.kiwi-new",
           "        cat $etc/kiwi-server/disks/ports >> $etc/kiwi-server/disks/ports.kiwi-new 2>/dev/null || true",
           "        [[ ! -e $etc/kiwi-server/disks/devices ]] || cat $etc/kiwi-server/disks/devices >> $etc/kiwi-server/disks/devices.kiwi-new",
           "        for f in fstab crypttab; do",
           "            sed -n '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/{/^# kiwi-server mounts: /!p}' $etc/$f >> $etc/$f.kiwi-new",
           "        done",
           "    fi",
           "    while read -r dev at fmt enc way; do",
           "        [[ -n $dev ]] && ! ks_stays \"$at\" || continue",
           "        [[ $fmt == - ]] && fmt=",
           "        apps=${KS_DISK_APPS[$at]:-- -}",
           "        piece=${KS_BUNDLE_DIR:-/nonexistent}/kiwi/disks/kiwi-data$(tr / - <<< \"$at\").key      # (its key, with its pieces)",
           "        at=$(realpath -m \"$at\")          # /mnt is /var/mnt on CoreOS: the path as the system has it",
           "        real=$(ks_disk_there \"$dev\")",
           "        [[ -n $real ]] || ks_die \"the data disk $dev is not there: plug it in, or take it out of mounts in the fleet file\"",
           "        name=kiwi-data$(tr / - <<< \"$at\")",
           "        kf=$etc/kiwi-server/disks/$name.key mk=$etc/kiwi-server/disks/$name.making half=",
           "        # A name of a port (by-path), or one that changes, says nothing about the disk: another one can be there now. So what",
           "        # was on it when it was set up is noted (ports: NAME DISK UUID), and an apply that finds something else there stops",
           "        port=; [[ $dev == *=* || $dev == /dev/disk/by-id/* ]] || port=1",
           "        now=$(blkid -c /dev/null -o value -s UUID \"$real\" 2>/dev/null || true)",
           "        was=$(awk -v n=\"$name\" -v d=\"$dev\" '$1 == n && $2 == d {print $3; exit}' $etc/kiwi-server/disks/ports 2>/dev/null || true)",
           "        [[ -z $port || -z $was || $was == \"${now:--}\" ]] || ks_die \"the data disk at $at is another disk now: $dev is the name of a port, and it does not hold what it held at the last apply. Nothing was done to it. Put the disk back that was there; or take $at out of Data disks and apply, then Use for data shows this one\"",
           "        if [[ $dev == UUID=* || $dev == LABEL=* ]] && ! findmnt -rn \"$at\" >/dev/null && [[ $(blkid -c /dev/null -o value -s TYPE \"$real\" 2>/dev/null || true) != btrfs ]] \\",
           "            && [[ $(blkid -c /dev/null -o device -t \"$dev\" 2>/dev/null | wc -l || true) -gt 1 ]]; then",
           "            ks_die \"two disks have $dev, one is a copy: unplug the one that is not the data disk at $at, then apply again\"",
           "        fi",
           "        ks_same() { [[ -s $1 && $(sha256sum < \"$1\") == \"$(sha256sum < \"$2\")\" ]]; }     # (no cmp: not on every machine)",
           "        ks_opens() { cryptsetup open --test-passphrase --key-file \"$1\" \"$real\" 2>/dev/null; }     # KEY-FILE",
           "        ks_disk_key() {     # its key file, where this machine keeps one: the network's key, from its pieces or beside the",
           "            # file (unlock.put_data_keys). A key that is there gives way only when it does not open the disk and the network's",
           "            # does: it may be the only one that does (a seed made anew; unlock.data_disks changes the disk first then). And",
           "            # one that does not open a disk in LUKS is no key of it: a disk that was bound to Tang servers has no such key yet",
           "            [[ $way == file ]] || return 0",
           "            [[ ! -s $kf.net ]] || piece=$kf.net",
           "            [[ -s $piece ]] || return 0",
           "            if [[ $fs == crypto_LUKS ]]; then",
           "                [[ ! -s $kf || $(sha256sum < \"$kf\") != \"$(sha256sum < \"$piece\")\" ]] || return 0",
           "                if { [[ -s $kf ]] && ks_opens \"$kf\"; } || ! ks_opens \"$piece\"; then",
           "                    [[ ! -s $kf ]] || ks_say \"the network has another key for the data disk $dev: the key here stays\"",
           "                    return 0",
           "                fi",
           "            elif [[ -s $kf ]]; then return 0",
           "            fi",
           "            (umask 077; cat \"$piece\" > \"$kf.new\" && sync \"$kf.new\" && mv \"$kf.new\" \"$kf\" && sync $disks) || ks_die \"the key of the data disk $dev was not written\"",
           "        }",
           "        # With Tang servers the key of a new disk is made here, and is its only one until the control node has seen the disk.",
           "        # It belongs to that disk, not to the place: it is kept under the disk's LUKS UUID (UUID.key), and $kf is a copy of",
           "        # the one whose disk is at this place now. Both go when the disk is bound (unlock.data_disks)",
           "        ks_key_aside() {    # $kf is another disk's: the only copy of a key is never written over",
           "            local k",
           "            [[ -s $kf ]] || return 0",
           "            for k in $disks/*.key; do [[ $k == \"$kf\" ]] || ! ks_same \"$k\" \"$kf\" || { rm -f \"$kf\"; return 0; }; done",
           "            mv \"$kf\" \"$disks/$(sha256sum < \"$kf\" | cut -c1-16).key\" && sync $disks || ks_die \"the key of the data disk that was at $at was not kept\"",
           "        }",
           "        ks_own_key() {      # the key of the LUKS volume $uuid, which is at this place now",
           "            local k",
           "            [[ $way != file ]] || return 0        # (from the network's seed: the same for every disk at this place)",
           "            if [[ -s $disks/$uuid.key ]]; then k=$disks/$uuid.key",
           "            else",
           "                [[ ! -s $kf ]] || ! ks_opens \"$kf\" || return 0",
           "                for k in $disks/*.key; do [[ -s $k ]] && ks_opens \"$k\" && break; k=; done",
           "            fi",
           "            if [[ -n $k && $k != \"$kf\" ]] && { [[ ! -s $kf ]] || ! ks_same \"$k\" \"$kf\"; }; then",
           "                ks_key_aside",
           "                (umask 077; cat \"$k\" > \"$kf.new\" && sync \"$kf.new\" && mv \"$kf.new\" \"$kf\" && sync $disks) || ks_die \"the key of the data disk $dev was not written\"",
           "            fi",
           "        }",
           "        ks_free() {     # nothing of another disk is open or mounted at this place. The volume's name comes from the place: one that",
           "            # was open there passed for this disk's, and the apply wrote to one disk while the apps used the other",
           "            local on=$(dmsetup info -c --noheadings -o uuid \"$name\" 2>/dev/null || true) at_=$(findmnt -rno SOURCE \"$at\" 2>/dev/null | tail -n 1 || true) want=$real",
           "            at_=${at_%%\\[*}",
           "            [[ $fs != crypto_LUKS ]] || want=/dev/mapper/$name",
           "            if [[ -z $on || ( $fs == crypto_LUKS && $on == CRYPT-*-${uuid//-/}-$name ) ]]; then",
           "                [[ -n $at_ && $fs != btrfs && $(readlink -f \"$at_\") != \"$(readlink -f \"$want\")\" ]] || return 0",
           "            fi",
           "            ks_row \"$name\" 1 $etc/kiwi-server/disks/table || ks_die \"something else is open or mounted at $at${at_:+ ($at_)}: nothing was done to the data disk $dev\"",
           "            if { [[ -z $at_ ]] || umount \"$at\" 2>/dev/null; } && { [[ -z $on ]] || cryptsetup close \"$name\" 2>/dev/null; }; then",
           "                ks_say \"the data disk that was at $at before is closed\"",
           "            else",
           "                ks_die \"another disk is still in use at $at, the one that was there before: nothing was done to $dev. Take $at out of Data disks, apply and restart the machine; then add $dev\"",
           "            fi",
           "        }",
           "        uuid=-",
           "        fs=$(blkid -c /dev/null -o value -s TYPE \"$real\" 2>/dev/null || true)",
           "        [[ $fs != crypto_LUKS ]] || uuid=$now",
           "        if [[ -n $fs && -n $fmt ]] && ks_half_made \"$([[ $fs == crypto_LUKS ]] && echo luks || echo fs)\" \"$real\"; then",
           "            ks_say \"the data disk $dev was being formatted when this machine stopped: made again\"",
           "            fs= half=again uuid=-",
           "        fi",
           "        [[ -z $fs ]] || ks_free",
           "        if [[ -z $fs ]]; then",
           "            [[ -n $fmt ]] || ks_die \"the data disk $dev has no filesystem: format: xfs in its mounts entry makes one\"",
           "            state=$(kiwi_look \"$real\")",
           "            [[ $state != unreadable ]] || ks_die \"the data disk $dev cannot be read: nothing was done to it. Check the disk and its cable\"",
           "            # (an encryption writes its header, 16 MB, and nothing behind it: what lies there is somebody's)",
           "            if [[ -z $half && $state == 0\\ [0-9a-f]* && $dev == /dev/disk/by-id/* ]] && ks_noted \"on $(blockdev --getsize64 \"$real\") $dev\" \\",
           "                && { ! grep -qs '^luks ' \"$mk\" || [[ $(kiwi_look \"$real\" 32) == '0 -' ]]; }; then",
           "                ks_say \"the data disk $dev was being formatted when this machine stopped: made again\"",
           "                half=again",
           "            fi",
           "            [[ -n $half || $state == '0 -' ]] || ks_die \"the data disk $dev is not empty and has no filesystem kiwi-server knows: nothing was done to it. Take it out of Data disks, then Use for data shows what is on it\"",
           "            # A device name can be reused. Only a change of device in the settings asks for a new disk here.",
           "            if [[ -z $half ]] && ks_row \"$name\" 1 $disks/table; then",
           "                was=$(awk -v p=\"$at\" '$2==p {print $1; exit}' $disks/details 2>/dev/null || true)",
           "                # Before details, ports named a device too, and fstab named a plain disk.",
           "                [[ -n $was ]] || was=$(awk -v n=\"$name\" '$1==n {print $2; exit}' $disks/ports 2>/dev/null || true)",
           "                if [[ -z $was ]] && grep -qsxF \"$name - $at plain\" $disks/table; then",
           "                    was=$(awk -v p=\"$at\" '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/ {if ($2==p) {print $1; exit}}' $etc/fstab)",
           "                fi",
           "                [[ -n $was && $dev != \"$was\" ]] || ks_die 'Kiwi did not format this disk because a data disk used its name. Take the old disk out of Data disks, apply, then choose Use for data.'",
           "            fi",
           "            ks_free",
           "            if [[ $enc == 1 ]]; then",
           "                [[ -z $half || $way != tang ]] || now=$(awk '$1 == \"luks\" {print $2; exit}' \"$mk\")      # (the key of what was cut off opens nothing)",
           "                ks_disk_key; ks_making luks",
           "                if [[ $way == tang ]]; then",
           "                    # made here, never sent anywhere: it opens the disk until the control node has bound the disk to",
           "                    # this machine's Tang servers and given it the machine's LUKS password; then it goes",
           "                    [[ -z $half || -z $now ]] || { [[ ! -s $kf ]] || ! ks_same \"$disks/$now.key\" \"$kf\" || rm -f \"$kf\"; rm -f \"$disks/$now.key\"; }",
           "                    ks_key_aside",
           "                    (umask 077; head -c 32 /dev/urandom | base64 > \"$disks/$made.key\" && cat \"$disks/$made.key\" > \"$kf.new\" \\",
           "                        && sync \"$disks/$made.key\" \"$kf.new\" && mv \"$kf.new\" \"$kf\" && sync $disks) || ks_die \"no key could be made for the data disk $dev\"",
           "                fi",
           "                [[ -s $kf ]] || ks_die \"the key of the data disk $dev is not on this machine yet: an apply from the control node brings it\"",
           "                ks_say \"encrypting the empty disk $dev (LUKS), a filesystem ($fmt) in it\"",
           "                cryptsetup luksFormat --batch-mode --type luks2 --uuid \"$made\" " + luks.FORMAT_OPTIONS + " --key-file \"$kf\" \"$real\" || ks_die \"the data disk $dev could not be encrypted\"",
           "                fs=crypto_LUKS",
           "            else",
           "                ks_say \"making a filesystem ($fmt) on the empty disk $dev\"",
           "                ks_mkfs \"$fmt\" \"$real\" \"$half\"",
           "            fi",
           "        fi",
           "        # (never noauto: kiwi-stack and the backup look for the disks this file names, and take one that is noauto for none:",
           "        # an app would start on the empty folder, and the backup would keep that)",
           "        src=$dev opts=nofail,x-systemd.device-timeout=30s,x-systemd.before=kiwi-stack.service",
           "        if [[ $fs == crypto_LUKS ]]; then",
           "            [[ $way != - ]] || ks_die \"the data disk $dev is encrypted, and this machine keeps no key for it (its system disk is not encrypted, or its entry says plain)\"",
           "            uuid=$(blkid -c /dev/null -o value -s UUID \"$real\")",
           "            ks_disk_key; ks_own_key",
           "            if [[ ! -e /dev/mapper/$name ]]; then      # with its key file, or by the Tang servers it is bound to",
           "                if [[ -s $kf ]] && cryptsetup open --key-file \"$kf\" \"$real\" \"$name\" 2>/dev/null; then :",
           "                elif [[ $way == tang ]] && ! ks_clevis; then ks_die \"the data disk $dev does not open: Clevis could not be installed\"",
           "                elif command -v clevis >/dev/null 2>&1 && timeout 60 clevis luks unlock -d \"$real\" -n \"$name\" >/dev/null 2>&1 </dev/null; then :",
           "                elif sleep 1; [[ -e /dev/mapper/$name ]]; then :       # (right after a start the unit opens it too, and was first)",
           "                elif [[ -s $kf || ( $way == file && -s $piece ) ]]; then ks_die \"the data disk $dev does not open with its key. kiwi-server unlock NETWORK MACHINE --data opens it with the machine's LUKS password, then apply again; where that does not open it, another network encrypted it\"",
           "                elif [[ $way == tang ]]; then ks_die \"the data disk $dev does not open: its Tang servers do not give its key from here now. kiwi-server unlock NETWORK MACHINE --data opens it with the LUKS password, then apply again\"",
           "                else ks_die \"the key of the data disk $dev is not on this machine yet: an apply from the control node brings it\"",
           "                fi",
           "            fi",
           "            half=",
           "            if [[ -n $fmt ]] && ks_half_made fs \"/dev/mapper/$name\"; then",
           "                ks_say \"the filesystem of the data disk $dev was being made when this machine stopped: made again\"",
           "                half=again",
           "            fi",
           "            if [[ -n $half || -z $(blkid -c /dev/null -o value -s TYPE \"/dev/mapper/$name\" 2>/dev/null) ]]; then",
           "                # only in what was encrypted here and is not finished: nothing readable in anything else says nothing about it",
           "                [[ -n $half ]] || { [[ -n $fmt ]] && { ks_noted \"luks $uuid\" || ks_noted \"in $uuid\"; }; } \\",
           "                    || ks_die \"nothing kiwi-server knows is in the encrypted data disk $dev, or it cannot be read: nothing was done to it\"",
           "                [[ -n $half || $(kiwi_look \"/dev/mapper/$name\") == '0 '* ]] || ks_die \"the data disk $dev cannot be read: nothing was done to it\"",
           "                ks_mkfs \"$fmt\" \"/dev/mapper/$name\" \"$half\"",
           "            fi",
           "            src=/dev/mapper/$name",
           "            [[ $way != file ]] || grep -qsxF -- \"$name $uuid $at file\" $etc/kiwi-server/disks/table || { [[ -s $kf ]] && ks_opens \"$kf\"; } || way=tang    # (bound to Tang servers still: until the control node gave it its key)",
           "            if [[ $way == file ]]; then     # opened at every start by its key file on the system disk",
           "                echo \"$name UUID=$uuid $kf luks,nofail\" >> $etc/crypttab.kiwi-new",
           "            fi                              # (else after the network is up, by its Tang servers: " + os.path.basename(luks.DATA_OPENER) + ")",
           "        else",
           "            ks_key_aside",
           "            way=plain",
           "            now=$(blkid -c /dev/null -o value -s UUID \"$real\" 2>/dev/null || true)",
           "            [[ -z $port || -z $now ]] || src=UUID=$now      # (at boot too: never what is in that port then)",
           "        fi",
           "        now=$(blkid -c /dev/null -o value -s UUID \"$real\" 2>/dev/null || true)",
           "        ks_disk_details",
           "        [[ -z $port ]] || echo \"$name $dev ${now:--}\" >> $etc/kiwi-server/disks/ports.kiwi-new",
           "        rm -f \"$kf.net\"",
           "        echo \"$src $at auto $opts 0 2\" >> $etc/fstab.kiwi-new",
           "        echo \"$name $uuid $at $way\" >> $etc/kiwi-server/disks/table.kiwi-new",
           "        # which disk it is: a copy of it has the same LUKS id. The one that is open there, whatever else came since; when it does not say it now, as noted",
           "        now=$real; [[ ! -e /dev/mapper/$name ]] || now=/dev/mapper/$name",
           "        now=$(disk_id \"$now\") || now=",
           "        [[ -n $now ]] || now=$(awk -v n=\"$name\" -v u=\"$uuid\" '$1 == n && $2 == u { print $3; exit }' $etc/kiwi-server/disks/devices 2>/dev/null || true)",
           "        [[ $fs != crypto_LUKS || -z $now ]] || echo \"$name $uuid $now\" >> $etc/kiwi-server/disks/devices.kiwi-new",
           "        [[ ! -e $mk ]] || { rm -f \"$mk\"; sync \"$etc/kiwi-server/disks\"; }       # (gone for good before anything is written there)",
           "        ks_place +i \"$at\" \"$dev\"",
           "        findmnt -rn \"$at\" >/dev/null || mount \"$src\" \"$at\" || findmnt -rn \"$at\" >/dev/null || ks_die \"the data disk $dev does not mount at $at\"",
           "        ks_say \"data disk $dev is at $at$([[ $fs == crypto_LUKS ]] && echo ', encrypted')\"",
           "    done <<'KS_MOUNTS'"]
    out += mount_rows(mounts, ways)
    out += ["KS_MOUNTS",
            "    echo '# kiwi-server mounts: end' | tee -a $etc/fstab.kiwi-new >> $etc/crypttab.kiwi-new",
            "    sync $etc/fstab.kiwi-new $etc/crypttab.kiwi-new $disks/details.kiwi-new $etc/kiwi-server/disks/table.kiwi-new $etc/kiwi-server/disks/ports.kiwi-new $etc/kiwi-server/disks/devices.kiwi-new 2>/dev/null",
            "    while read -r _ _ at _; do      # a disk that is no data disk any more: its place is an ordinary folder again",
            "        [[ -z $at ]] || ks_row \"$at\" 3 $etc/kiwi-server/disks/table.kiwi-new || ks_place -i \"$at\"",
            "    done < <(cat $etc/kiwi-server/disks/table 2>/dev/null || true)",
            "    mv -f $etc/crypttab.kiwi-new $etc/crypttab && mv -f $etc/fstab.kiwi-new $etc/fstab \\",
            "        && mv -f $etc/kiwi-server/disks/ports.kiwi-new $etc/kiwi-server/disks/ports \\",
            "        && mv -f $disks/details.kiwi-new $disks/details \\",
            "        && mv -f $etc/kiwi-server/disks/table.kiwi-new $etc/kiwi-server/disks/table \\",
            "        && mv -f $etc/kiwi-server/disks/devices.kiwi-new $etc/kiwi-server/disks/devices || ks_die 'the lines of its data disks were not written: apply again'",
            "    for f in ports devices; do [[ -s $etc/kiwi-server/disks/$f ]] || rm -f $etc/kiwi-server/disks/$f; done",
           "    # (what is left of these notes is of a disk that is in the settings no more: somebody can have used it since)",
           "    [[ ${KS_WAY_BACK:-0} == 1 ]] || rm -f $etc/kiwi-server/disks/*.making"]
    out += _opener_lines()
    out += ["    systemctl daemon-reload",
            "    systemctl enable -q kiwi-data-disks.service 2>/dev/null || true",
            "    KIWI_DATA_TABLE=$etc/kiwi-server/disks/table KIWI_DATA_KEYS=$etc/kiwi-server/disks \"$sbin/kiwi-data-disks\" --once || true",
            "}", ""]
    return out


def _opener_lines():
    """What puts DATA_OPENER_SH and its unit on the machine, as lines of ks_data_mounts."""
    from . import luks
    return (["    install -d \"$sbin\" \"${KS_SYSTEMD_DIR:-/etc/systemd/system}\"",
             "    cat > \"$sbin/kiwi-data-disks.new\" <<'KS_DATA_OPENER'"] + DATA_OPENER_SH.rstrip("\n").split("\n") + ["KS_DATA_OPENER",
             "    chmod 0755 \"$sbin/kiwi-data-disks.new\" && mv -f \"$sbin/kiwi-data-disks.new\" \"$sbin/kiwi-data-disks\"",
             "    cat > \"${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-data-disks.service\" <<'KS_DATA_UNIT'"]
            + (DATA_OPENER_UNIT % luks.DATA_OPENER).rstrip("\n").split("\n") + ["KS_DATA_UNIT"])


def no_mount_lines():
    """The role script's part for a machine without data disks: what an earlier role put there for them goes (its
    lines in fstab and crypttab, the table, the unit), each looked for by itself: a stop between two of them leaves
    the rest for the next apply. The key files stay: a disk taken out of the fleet file by mistake opens again with its
    line back."""
    return ["# ---- data disks (fleet.yaml mounts): none, and none left from before -----",
            "ks_data_mounts() {"] + PLACE_LINES + [
            "    local f etc=${KS_ETC:-/etc} unit=${KS_SYSTEMD_DIR:-/etc/systemd/system}/kiwi-data-disks.service left=",
            "    # (the way back after pieces that did not apply: this role can be older than a data disk of the network's settings)",
            "    if [[ ${KS_WAY_BACK:-0} == 1 ]]; then",
            "        [[ ! -s $etc/kiwi-server/disks/table ]] || ks_say 'its data disks stay as they are: this goes back to what ran before'",
            "        return 0",
            "    fi",
            "    rm -f $etc/kiwi-server/disks/*.making $etc/kiwi-server/disks/details",
            "    for f in crypttab fstab; do",
            "        grep -q '^# kiwi-server mounts: begin' $etc/$f 2>/dev/null || continue",
            "        cp -p $etc/$f $etc/$f.kiwi-new",
            "        sed '/^# kiwi-server mounts: begin/,/^# kiwi-server mounts: end/d' $etc/$f > $etc/$f.kiwi-new",
            "        sync $etc/$f.kiwi-new 2>/dev/null",
            "        mv -f $etc/$f.kiwi-new $etc/$f; left=1",
            "    done",
            "    if [[ -e $etc/kiwi-server/disks/table || -e $unit ]]; then",
            "        while read -r _ _ f _; do [[ -z $f ]] || ks_place -i \"$f\"; done < <(cat $etc/kiwi-server/disks/table 2>/dev/null || true)",
            "        systemctl disable -q kiwi-data-disks.service 2>/dev/null || true",
            "        rm -f \"$unit\" ${KS_SBIN:-/usr/local/sbin}/kiwi-data-disks /run/kiwi-server/data-disks $etc/kiwi-server/disks/table $etc/kiwi-server/disks/ports $etc/kiwi-server/disks/devices; left=1",
            "    fi",
            "    [[ -z $left ]] || systemctl daemon-reload",
            "}", ""]


def mount_rows(mounts, ways=None):
    """The data disks as mount_lines hands them to its loop: one line each, the last word how its key is kept (file,
    tang), or - for one that is not encrypted. Never a key."""
    ways = ways or {}
    return ["%s %s %s %d %s" % (dev, at, fmt or "-", 1 if enc and ways.get(at) else 0, (ways.get(at) if enc else None) or "-")
            for dev, at, fmt, enc in mounts]


def watchdog_lines():
    """The role script's part for the hardware watchdog. systemd feeds it while it lives; a
    machine that hangs is reset after a minute, one that hangs in a restart or shutdown
    after ten (seen: a machine that hung in its update reboot for 39 minutes, until someone
    reset it). Where there is no such device, or `watchdog: false`, nothing is set."""
    conf = "/etc/systemd/system.conf.d/50-kiwi-watchdog.conf"
    return ["# ---- hardware watchdog (fleet.yaml watchdog) --------------------------------",
            "ks_watchdog() {",
            "    if [[ $KS_WATCHDOG == 1 && -e /dev/watchdog ]]; then",
            "        install -d /etc/systemd/system.conf.d",
            "        if ! grep -qs '^RebootWatchdogSec=10min' %s; then" % conf,
            "            printf '[Manager]\\nRuntimeWatchdogSec=60s\\nRebootWatchdogSec=10min\\n' > %s" % conf,
            "            systemctl daemon-reexec || true",
            "            ks_say \"hardware watchdog: a hang resets this machine after a minute, a hung restart after ten\"",
            "        fi",
            "    elif [[ -e %s ]]; then" % conf,
            "        rm -f %s" % conf,
            "        systemctl daemon-reexec || true",
            "    fi",
            "}", ""]


def journal_lines():
    """The role script's part for how long the journal keeps its lines (privacy.logs_days): a
    journald drop-in, then journald deletes what is older. A new journal file every day, or a
    month's file would stay until its last line is that old. With podman the containers' output
    is in the journal too. Not set: no drop-in, the journal as the system keeps it."""
    conf = "/etc/systemd/journald.conf.d/50-kiwi-privacy.conf"
    return ["# ---- how long the journal keeps its lines (fleet.yaml privacy.logs_days) -----------",
            "ks_journal_days() {",
            "    local jconf=%s jwant='' jhave=''" % conf,
            "    [[ -z $KS_LOGS_DAYS ]] || jwant=$(printf '[Journal]\\nMaxRetentionSec=%sday\\nMaxFileSec=1day' \"$KS_LOGS_DAYS\")",
            "    if [[ -f $jconf ]]; then jhave=$(<\"$jconf\"); fi",
            "    [[ $jhave != \"$jwant\" ]] || return 0",
            "    if [[ -n $jwant ]]; then",
            "        install -d /etc/systemd/journald.conf.d",
            "        printf '%s\\n' \"$jwant\" > \"$jconf\"",
            "    else",
            "        rm -f \"$jconf\"",
            "    fi",
            "    systemctl restart systemd-journald || true",
            "    if [[ -n $jwant ]]; then",
            "        journalctl --rotate >/dev/null 2>&1 || true",
            "        journalctl --vacuum-time=\"${KS_LOGS_DAYS}d\" >/dev/null 2>&1 || true",
            "        ks_say \"the journal keeps $KS_LOGS_DAYS days\"",
            "    else",
            "        ks_say \"the journal keeps its lines as the system does\"",
            "    fi",
            "}", ""]


def motd_lines():
    """The role script's part for the message of the day (fleet.yaml motd): /etc/motd, the file the install
    writes, at every apply, so that a changed message reaches the machine. Not set: the file is left as it
    is (the system's own), unless it still holds the message the network wrote last; that one is taken
    back. KS_MOTD_FILE and KS_MOTD_OWNER: another file and owner, for the tests (they run as no root: a file
    that must be root's would never be "as it is already")."""
    return ["# ---- message of the day (fleet.yaml motd) ----------------------------------",
            "ks_motd() {",
            "    local f=${KS_MOTD_FILE:-/etc/motd} sum=$KS_STATE_DIR/motd.sum owner=${KS_MOTD_OWNER:-root:root} have",
            "    if [[ -n ${KS_MOTD:-} ]]; then",
            "        ks_write \"$f\" 0644 \"$owner\" <<< \"$KS_MOTD\"     # (in this shell: KS_WROTE says whether it changed)",
            "        (( KS_WROTE == 0 )) || ks_say \"message of the day written\"",
            "        have=$(sha256sum < \"$f\")",
            "        ks_write \"$sum\" 0600 \"$owner\" <<< \"$have\"",
            "    elif [[ -f $sum && -f $f && $(sha256sum < \"$f\") == \"$(<\"$sum\")\" ]]; then",
            "        : > \"$f\"",
            "        rm -f \"$sum\"",
            "        ks_say \"message of the day taken back: none is set\"",
            "    fi",
            "}", ""]


def _ansi_c(text):
    """A text as one line of bash: $'...' with its line breaks, backslashes and quotes escaped. Plain text, not
    base64: Inspect's masking takes a long base64 run for key material."""
    return "$'" + text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\t", "\\t") \
        .replace("\r", "\\r") + "'"


def window_timer(host):
    """(its reboot timer, whether the window step turns it on: "1", off: "0", or leaves it as it is: "-"). Off when its
    updates are; on when they are, unless unlock switched it off on purpose: a disk that waits at boot for a Tang
    server a person forwards in must not restart unasked (unlock.bind, the same condition)."""
    from . import selfunlock, unlock
    from .targets import window_files
    timer = next((unit for _p, _t, _m, unit, _b in window_files(host) if unit.endswith(".timer")), "")
    if not host.updates()["enabled"]:
        return timer, "0"
    try:
        held = (unlock.wanted(host) and unlock.forwarded(host) and not unlock.opened_unasked(host)
                and not selfunlock.updates(host))
    except (KeyError, TypeError, ValueError):
        held = True             # (settings nobody can read: validate says so; the timer is left as it is)
    return timer, "-" if held else "1"


def window_file_lines(host):
    """Its maintenance window's files (targets.window_files) as the window step reads them, one line each:
    KS_WINDOW_FILES[path]=$'its text', KS_WINDOW_HOW[path]='MODE UNIT BESIDE', the order they are written in
    (KS_WINDOW_ORDER: a script before the unit that runs it); and its reboot timer, on or off (window_timer).
    Then how its OS updates are installed (targets.os_updates): KS_WINDOW_UPDATES, and KS_WINDOW_APT[path]=$'its text'.
    Left out of the role's own fingerprint (cli._system_print) with KS_UPDATES_*: a window moved alone, or updates
    switched on or off, runs these small steps, not the whole role."""
    from . import turns, updateskip, windows
    from .targets import os_updates, window_files
    files = updateskip.services(host) + window_files(host)
    if (getattr(host, "role_settings", None) or {}).get("weekly_update"):
        # its apps' weekly image update inside its maintenance window (windows.images): a drop-in for kiwi-stack's timer,
        # made where that timer is; one that changes nothing only where a drop-in is there already
        text, make = windows.images_dropin(host)
        files = files + [(windows.IMAGES_DROPIN, text, 0o644, "kiwi-stack-update.timer", windows.IMAGES_TIMER if make else "")]
    if host.role == "master":           # two masters in use, one after the other (turns.py): nothing, where they are not there
        files = files + turns.files(host)
    out = ["declare -A KS_WINDOW_FILES=() KS_WINDOW_HOW=() KS_WINDOW_APT=()",
           "KS_WINDOW_ORDER=(%s)" % " ".join(_q(path) for path, *_rest in files)]
    for path, text, mode, unit, beside in files:
        out.append("KS_WINDOW_HOW[%s]=%s" % (path, _q("%04o %s %s" % (mode, unit or "-", beside or "-"))))
        out.append("KS_WINDOW_FILES[%s]=%s" % (path, _ansi_c(text)))
    timer, on = window_timer(host)
    out += ["KS_WINDOW_TIMER=%s" % _q(timer), "KS_WINDOW_ON=%s" % _q(on)]
    how, files = os_updates(host)       # (its OS updates themselves: os_updates_lines)
    out.append("KS_WINDOW_UPDATES=%s" % _q(how))
    out += ["KS_WINDOW_APT[%s]=%s" % (path, _ansi_c(text)) for path, text in files]
    return out


def window_lines():
    """The role script's part for its maintenance window (fleet.yaml updates; windows.py): the files of its window's
    restart, or Zincati's strategy, as its install media write them (KS_WINDOW_FILES), written anew where they are
    there and differ; then systemd reads them again and the timer, or Zincati, takes the new time (try-restart: one
    that is off stays off). A file that is not there is left: a machine set up another way. Only the script of its
    restart is written where the unit that runs it is (KS_WINDOW_HOW's BESIDE), before that unit: a machine installed
    before 2.338.0 restarted at once, in one line of its unit, with no script (targets.window_files). A file that
    could not be written stops the step (the next run tries again). Nothing is started: the restart's own unit is
    never restarted. A timer whose time changed never runs at once for it: systemd counts a timer from its last run
    with the calendar it has now, so its own unit is disabled before systemd reads the new one and enabled after, and
    a persistent timer's drop-in is written while it is stopped, its stamp set to now (both proven with a real
    systemd: tests/drills/image-timer-systemd.sh). Its own small step: it runs after every apply, the stack's steps
    alone too (the end of the script), and the machine agent runs it with `--window` after a stack of its pieces. Its
    reboot timer is switched off while its updates are, and on again (KS_WINDOW_ON, window_timer). KS_WINDOW_ROOT:
    another root, for the tests."""
    return ["# ---- its maintenance window (fleet.yaml updates; roles.window_lines) ----------------",
            "ks_update_window() {",
            "    local root=${KS_WINDOW_ROOT:-} path mode unit beside f reload=0 units=() stamped=() anew=() u en ac settled=0",
            "    [[ -n $root || $EUID -eq 0 ]] || return 0",
            '    for path in "${KS_WINDOW_ORDER[@]}"; do',
            '        read -r mode unit beside <<< "${KS_WINDOW_HOW[$path]:-0644 - -}"',
            "        f=$root$path",
            "        # A vendor unit may also be installed under /lib, or replaced under /etc.",
            '        if [[ $beside == /usr/lib/systemd/system/*.service && ! -f $root$beside ]]; then',
            '            beside=/lib/systemd/system/${beside##*/}',
            '            [[ -f $root$beside ]] || beside=/etc/systemd/system/${beside##*/}',
            '        fi',
            '        [[ -f $f || ( $beside != - && -f $root$beside ) ]] || continue',
            "        # (a unit's drop-in: its folder is made with it)",
            '        [[ $path != /etc/systemd/system/*.d/* || -d ${f%/*} ]] || mkdir -p "${f%/*}" || break',
            "        # one that could not be written: the rest waits for the next run (a unit never runs a script that is not there)",
            '        printf %s "${KS_WINDOW_FILES[$path]}" > "$f.kiwi-new" || { rm -f "$f.kiwi-new"; break; }',
            '        if [[ -f $f && $(sha256sum < "$f.kiwi-new") == "$(sha256sum < "$f")" ]]; then rm -f "$f.kiwi-new"; continue; fi',
            "        # a timer's drop-in (kiwi-stack's weekly image update, Persistent=true): systemd counts such a timer from its",
            "        # last run with the calendar it has now. Last run Sunday, a window set to Wednesday on a Friday: Wednesday",
            "        # was missed, and the update started at once, at the reload, in the middle of the day (a review, 22 Dec",
            "        # 2026; tests/drills/image-timer-systemd.sh). So the timer is stopped before systemd reads its new",
            "        # calendar, and started again below with its stamp set to now: its next run is the next time in the window",
            '        if [[ $path == /etc/systemd/system/*.timer.d/* && $unit != - ]] && systemctl is-active -q "$unit" 2>/dev/null; then',
            '            systemctl stop "$unit" || true',
            '            stamped+=("$unit")',
            "        fi",
            "        # a timer's own unit (the window's restart; not persistent): systemd counts such a timer from its last run, or",
            "        # from when it was started, and keeps that across a stop. Its window moved to a time between then and now, and",
            "        # the machine restarted at once (tests/drills/image-timer-systemd.sh: try-restart and stop/start both did).",
            "        # Disabled before systemd reads the new unit, it is dropped at the reload, and counts from now when it is",
            "        # enabled again below",
            '        if [[ $path == /etc/systemd/system/*.timer && $unit == *.timer ]]; then',
            "            en=0; ac=0",
            '            if systemctl is-enabled -q "$unit" 2>/dev/null; then en=1; fi',
            '            if systemctl is-active -q "$unit" 2>/dev/null; then ac=1; fi',
            '            if (( en || ac )); then systemctl disable --now "$unit" || true; anew+=("$unit:$en:$ac"); fi',
            "        fi",
            "        # on the disk before it takes the old one's place: a power cut must not leave an empty unit",
            '        { chmod "$mode" "$f.kiwi-new" && { sync "$f.kiwi-new" 2>/dev/null || sync; } && mv -f "$f.kiwi-new" "$f"; } \\',
            '            || { rm -f "$f.kiwi-new"; break; }',
            '        ks_say "its maintenance window as the network sets it now: ${path##*/}"',
            "        [[ $path != /etc/systemd/system/* ]] || reload=1",
            '        [[ $unit == - ]] || units+=("$unit")',
            "    done",
            "    (( reload == 0 )) || systemctl daemon-reload || true",
            '    for u in "${anew[@]}"; do          # (the timers disabled above)',
            '        IFS=: read -r u en ac <<< "$u"',
            '        if [[ $u == "${KS_WINDOW_TIMER:-}" && ${KS_WINDOW_ON:-} == [01] ]]; then',
            "            settled=1                       # its reboot timer, on or off as its updates are (KS_WINDOW_ON)",
            '            if [[ $KS_WINDOW_ON == 1 ]]; then systemctl enable --now "$u" || true; fi',
            "            (( en == KS_WINDOW_ON )) || ks_say \"its updates are $([[ $KS_WINDOW_ON == 1 ]] && echo 'on: its maintenance window reboots it again' || echo 'off: its maintenance window reboots it no more')\"",
            "            continue",
            "        fi",
            "        # any other one: as it was",
            '        if (( en && ac )); then systemctl enable --now "$u" || true',
            '        elif (( en )); then systemctl enable "$u" || true',
            '        else systemctl start "$u" || true; fi',
            "    done",
            '    if (( ! settled )) && [[ -n ${KS_WINDOW_TIMER:-} && -f $root/etc/systemd/system/$KS_WINDOW_TIMER ]]; then',
            '        if [[ ${KS_WINDOW_ON:-} == 0 ]] && systemctl is-enabled -q "$KS_WINDOW_TIMER" 2>/dev/null; then',
            '            systemctl disable --now "$KS_WINDOW_TIMER" || true',
            '            ks_say "its updates are off: its maintenance window reboots it no more"',
            '        elif [[ ${KS_WINDOW_ON:-} == 1 ]] && ! systemctl is-enabled -q "$KS_WINDOW_TIMER" 2>/dev/null; then',
            '            systemctl enable --now "$KS_WINDOW_TIMER" || true',
            '            ks_say "its updates are on: its maintenance window reboots it again"',
            "        fi",
            "    fi",
            '    for u in "${stamped[@]}"; do      # (the timers stopped above)',
            '        [[ ! -e $root/var/lib/systemd/timers/stamp-$u ]] || touch "$root/var/lib/systemd/timers/stamp-$u" || true',
            '        systemctl start "$u" || true',
            "    done",
            '    for u in "${units[@]}"; do',
            '        [[ " ${stamped[*]} " == *" $u "* || " ${anew[*]} " == *" $u:"* ]] || systemctl try-restart "$u" || true',
            "    done",
            "}", ""]


def os_updates_lines():
    """The role script's step for its OS updates themselves (fleet.yaml updates.enabled; targets.os_updates), beside
    the window's and run with it: what its install media did, for updates switched on or off after the install.
    Debian, Armbian: on, unattended-upgrades is installed (ks_apt: the LAN's package cache, the lock timeout) and its
    apt settings written where they differ; off, 20auto-upgrades says it runs no more where the file is there (the
    package stays installed). uCore: rpm-ostreed-automatic.timer, which stages them, enabled or disabled. Nothing
    restarts here: unattended-upgrades never reboots (52kiwi-updates) and rpm-ostree only stages, so the condition that
    holds the reboot timer back (window_timer) has nothing to hold. A machine set up another way (no apt settings
    folder, no such timer) is left as it is. KS_WINDOW_ROOT: another root, for the tests."""
    return ["ks_os_updates() {",
            "    local root=${KS_WINDOW_ROOT:-} on=${KS_UPDATES_ENABLED:-0} how=${KS_WINDOW_UPDATES:-} path f t=rpm-ostreed-automatic.timer",
            "    [[ -n $root || $EUID -eq 0 ]] || return 0",
            "    if [[ $how == instead-of-zincati ]]; then",
            "        # Fedora CoreOS whose disk opens through Tang servers: rpm-ostree stages, the window's own timer reboots",
            "        how=rpm-ostree; f=$root%s" % "/etc/rpm-ostreed.conf",
            "        if ! grep -qs '^AutomaticUpdatePolicy=stage' \"$f\"; then",
            "            if grep -qsE '^#?AutomaticUpdatePolicy=' \"$f\"; then sed -i -E 's/^#?AutomaticUpdatePolicy=.*/AutomaticUpdatePolicy=stage/' \"$f\"",
            "            else mkdir -p \"${f%/*}\" && printf '[Daemon]\\nAutomaticUpdatePolicy=stage\\n' >> \"$f\"; fi",
            "            systemctl try-restart rpm-ostreed.service || true",
            "        fi",
            "        if systemctl is-enabled -q zincati.service 2>/dev/null; then",
            "            systemctl disable --now zincati.service || true",
            '            ks_say "its OS updates wait for its Tang servers now: rpm-ostree stages them, its maintenance window reboots it"',
            "        fi",
            "    fi",
            "    if [[ $how == apt && -d $root/etc/apt/apt.conf.d ]]; then",
            "        if [[ $on == 1 && $(dpkg-query -W -f '${Status}' unattended-upgrades 2>/dev/null) != *'ok installed' ]]; then",
            "            [[ ${KS_OS:-other} != other ]] || KS_OS=$(ks_detect_os)",
            "            if ! (ks_apt unattended-upgrades); then",
            '                ks_warn "unattended-upgrades did not install: the next apply tries again"',
            "                return 0",
            "            fi",
            '            ks_say "its updates are on: unattended-upgrades installs them"',
            "        fi",
            '        for path in "${!KS_WINDOW_APT[@]}"; do',
            "            f=$root$path",
            "            [[ $on == 1 || -f $f ]] || continue        # off: only a file that is there",
            '            printf %s "${KS_WINDOW_APT[$path]}" > "$f.kiwi-new" || { rm -f "$f.kiwi-new"; continue; }',
            '            if [[ -f $f && $(sha256sum < "$f.kiwi-new") == "$(sha256sum < "$f")" ]]; then rm -f "$f.kiwi-new"; continue; fi',
            '            { chmod 0644 "$f.kiwi-new" && mv -f "$f.kiwi-new" "$f"; } || { rm -f "$f.kiwi-new"; continue; }',
            '            ks_say "its OS updates as the network sets them now: ${path##*/}"',
            "        done",
            "    elif [[ $how == rpm-ostree && ( -f $root/usr/lib/systemd/system/$t || -f $root/etc/systemd/system/$t ) ]]; then",
            '        if [[ $on == 1 ]] && ! systemctl is-enabled -q "$t" 2>/dev/null; then',
            '            systemctl enable --now "$t" || true',
            '            ks_say "its updates are on: rpm-ostree fetches and stages them again"',
            '        elif [[ $on != 1 ]] && systemctl is-enabled -q "$t" 2>/dev/null; then',
            '            systemctl disable --now "$t" || true',
            '            ks_say "its updates are off: rpm-ostree fetches none"',
            "        fi",
            "    fi",
            "}", ""]


def baseline_setting_lines(host, bundle):
    """Its security baseline's texts as the baseline step reads them (baseline.py). Every server gets KS_BASELINE_SYSCTL.
    Beside it, the ports to open in firewalld on uCore, the nftables rules and their settings elsewhere. Left out of
    the role's own fingerprint (cli._system_print) as the window's lines are: firewall: false alone runs the small steps,
    not the whole role."""
    lines = systems.get(host.target).baseline_settings(host, bundle)
    sysctl = baselinemod.sysctl_text(host)
    if sysctl:
        lines.append("KS_BASELINE_SYSCTL=%s" % _ansi_c(sysctl))
    return lines


def firewalld_lines():
    """The ports a uCore machine's settings open in firewalld for services of a person's own (open_ports). What this
    step opened and the settings no longer name is closed again (kept in firewall.ports); a port one of its apps needs
    stays, and so does whatever a person opened there by hand."""
    return ["ks_baseline_ports() {",
            "    local f=${KS_BASELINE_ROOT:-}/etc/kiwi-server/firewall.ports p was='' ports=\" ${KS_BASELINE_PORTS:-} \"",
            "    [[ -f $f || -n ${KS_BASELINE_PORTS:-} ]] || return 0",
            "    systemctl is-active -q firewalld 2>/dev/null || return 0",
            "    [[ ! -f $f ]] || was=\" $(paste -sd' ' \"$f\") \"",
            "    for p in $was; do",
            "        [[ $p =~ ^[0-9-]+/(tcp|udp)$ && $ports != *\" $p \"* ]] || continue",
            "        [[ \" ${KS_BASELINE_OPEN:-} \" != *\" ${p#*/}:${p%/*} \"* ]] || continue",
            "        firewall-cmd -q --permanent --remove-port=\"$p\" || true; firewall-cmd -q --remove-port=\"$p\" || true",
            '        ks_say "its firewall closes $p again: its settings no longer open it"',
            "    done",
            "    for p in $ports; do",
            "        [[ $was != *\" $p \"* ]] || continue",
            "        if firewall-cmd -q --permanent --add-port=\"$p\" && firewall-cmd -q --add-port=\"$p\"; then",
            '            ks_say "its firewall opens $p, as its settings say"',
            '        else ks_warn "firewalld did not open $p"; ports=${ports/ $p / }; fi',
            "    done",
            "    if [[ -n ${ports// /} ]]; then mkdir -p \"${f%/*}\" && printf '%s\\n' $ports > \"$f\"; else rm -f \"$f\"; fi",
            "    return 0",
            "}", ""]


def goodbye_lines(folder):
    """A master's step before its stack: a linked network that the new stack has no more is told so while the link is there
    (linkinfo.GOODBYE)."""
    from . import linkinfo
    read = 'cat "$KS_BUNDLE_DIR/$fed" 2>/dev/null || true' if folder else 'printf %s "${KS_FILES[stack/$fed]:-}" | base64 -d'
    # (nothing read means "no linked network any more" only where the rest of the VPN server is found: else nobody is told anything)
    there = '[ -s "$KS_BUNDLE_DIR/$vpn/start.sh" ]' if folder else '[ -n "${KS_FILES[stack/$vpn/start.sh]:-}" ]'
    return linkinfo.GOODBYE.strip("\n").split("\n") + [
        "ks_goodbye() {", "    local vpn=$KS_STACK_PREFIX-vpn-server", "    local fed=$vpn/fed-link/fed-link.json", "    %s || return 0" % there,
        '    { %s; } | link_goodbye "$KS_STACK_DIR" "$KS_STACK_PREFIX" "$KS_STACK_RUNTIME" || true' % read, "}", ""]


def baseline_lines(firewalld=False):
    """The role script's step for its security baseline (fleet.yaml firewall; baseline.py, docs/design/debian-baseline.md),
    after the window's and run with it, the machine agent's `--window` too: so the firewall follows every apply, the
    stack's steps alone too. Its sysctl file first, even on uCore when there are no ports to open in firewalld.

    The firewall never shuts SSH out: the ports sshd listens on now join the network's own (a port on the move, one set
    by hand, 22 when sshd cannot say); new rules are checked (nft -c) and loaded in one transaction, and rules that do
    not load leave the ones it had. At boot kiwi-firewall.service loads the file; a file that does not load leaves the
    machine open, as before. firewall: false, or firewalld or ufw running, take the network's table away. When it comes
    on, what listens there already and is no app's (a service of a person's own) is noted in firewall.own and stays
    open: no apply shuts out what worked. Nothing in it fails the role. KS_BASELINE_ROOT: another root, and KS_SYSCTL_TOOL another loader, for the tests."""
    lines = [
            "# ---- its security baseline (fleet.yaml firewall; baseline.py) --------------------------",
            "ks_baseline() {",
            "    # (a test that puts the window's files elsewhere, KS_WINDOW_ROOT, never reaches the computer's own firewall)",
            "    [[ -n ${KS_BASELINE_ROOT:-} ]] || [[ $EUID -eq 0 && -z ${KS_WINDOW_ROOT:-} ]] || return 0",
            "    ks_baseline_sysctl || true",
            "    ks_baseline_ports || true" if firewalld else "    ks_baseline_firewall || true",
            "    return 0",
            "}",
            "ks_baseline_sysctl() {",
            "    local f=${KS_BASELINE_ROOT:-}%s tool=${KS_SYSCTL_TOOL:-} t" % baselinemod.SYSCTL_PATH,
            "    [[ -n ${KS_BASELINE_SYSCTL:-} ]] || return 0",
            '    mkdir -p "${f%/*}" || return 0',
            '    printf %s "$KS_BASELINE_SYSCTL" > "$f.kiwi-new" || { rm -f "$f.kiwi-new"; return 0; }',
            '    if [[ -f $f && $(sha256sum < "$f.kiwi-new") == "$(sha256sum < "$f")" ]]; then rm -f "$f.kiwi-new"; return 0; fi',
            '    { chmod 0644 "$f.kiwi-new" && mv -f "$f.kiwi-new" "$f"; } || { rm -f "$f.kiwi-new"; return 0; }',
            "    if [[ -z $tool ]]; then",
            "        tool=sysctl",
            "        for t in /usr/lib/systemd/systemd-sysctl /lib/systemd/systemd-sysctl; do",
            "            if [[ -x $t ]]; then tool=$t; break; fi",
            "        done",
            "    fi",
            "    if [[ $tool == sysctl ]]; then",
            '        sysctl -q -p "$f" >/dev/null || ks_warn "a value of its sysctl baseline did not take: sysctl -p $f says which"',
            "    else",
            '        "$tool" "$f" || ks_warn "a value of its sysctl baseline did not take: $tool $f says which"',
            "    fi",
            '    ks_say "its sysctl baseline as the network sets it now (${f##*/})"',
            "}"]
    if firewalld:
        return lines + firewalld_lines()
    return lines + [
            "ks_baseline_firewall() {",
            "    local root=${KS_BASELINE_ROOT:-} f unit own why='' nft live list text closed want p",
            "    own=$root%s" % baselinemod.OWN_PATH,
            "    f=$root%s" % baselinemod.NFT_PATH,
            "    unit=$root/etc/systemd/system/%s" % baselinemod.UNIT,
            "    [[ -n ${KS_BASELINE_NFT:-} ]] || return 0",
            "    if [[ ${KS_BASELINE_FIREWALL:-1} != 1 ]]; then why='firewall: false in its settings'",
            "    elif systemctl is-active -q firewalld 2>/dev/null; then why='firewalld keeps it'",
            "    elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then why='ufw keeps it'",
            "    fi",
            "    if [[ -n $why ]]; then",
            '        [[ -f $f || -f $unit ]] || return 0',
            "        nft delete table %s 2>/dev/null || true" % baselinemod.TABLE,
            "        systemctl disable -q %s 2>/dev/null || true" % baselinemod.UNIT,
            '        rm -f "$f" "$unit" "$own"',
            "        systemctl daemon-reload 2>/dev/null || true",
            '        ks_say "its firewall from the network is gone ($why)"',
            "        return 0",
            "    fi",
            "    if ! command -v nft >/dev/null 2>&1; then",
            "        [[ ${KS_OS:-other} != other ]] || KS_OS=$(ks_detect_os)",
            "        (ks_apt nftables) || true",
            "        if ! command -v nft >/dev/null 2>&1; then",
            '            ks_warn "no nft here, and nftables did not install: no firewall on it yet, the next apply tries again"',
            "            return 0",
            "        fi",
            "    fi",
            "    nft=$(command -v nft)",
            "    # SSH: the network's port and every port sshd listens on now (a port on the move, one set by hand)",
            "    live=$(sshd -T 2>/dev/null | awk '$1 == \"port\" {print $2}' || true)",
            "    [[ -n $live ]] || live=22",
            '    list=$(printf \'%s\\n\' "${KS_BASELINE_SSH:-22}" "$live" | grep -E \'^[0-9]+$\' | sort -nu | paste -sd, - | sed \'s/,/, /g\' || true)',
            "    [[ -n $list ]] || list=22",
            "    text=${KS_BASELINE_NFT//%s/$list}" % baselinemod.SSH_PORTS,
            '    mkdir -p "${f%/*}" || return 0',
            "    # its firewall comes on now: what listens here already stays open",
            "    if [[ ! -f $f ]]; then",
            '        ks_baseline_closed "$list" | sed "s/, /\\n/g" | sed -n "s/^\\(tcp\\|udp\\) \\([0-9]*\\)$/\\1:\\2/p" > "$own" || true',
            '        [[ -s $own ]] || rm -f "$own"',
            "    fi",
            "    want=''",
            "    if [[ -f $own ]]; then",
            "        while read -r p; do",
            '            [[ $p =~ ^(tcp|udp):([0-9]{1,5})$ ]] || continue',
            '            want+="        ${BASH_REMATCH[1]} dport ${BASH_REMATCH[2]} accept comment \\"listened here before its firewall\\""$\'\\n\'',
            '            KS_BASELINE_OPEN+=" $p"',
            '        done < "$own"',
            "    fi",
            "    text=${text/%s$'\\n'/$want}" % _q(baselinemod.OWN_PORTS),
            '    printf %s "$text" > "$f.kiwi-new" || { rm -f "$f.kiwi-new"; return 0; }',
            '    if [[ -f $f && $(sha256sum < "$f.kiwi-new") == "$(sha256sum < "$f")" ]] && nft list table %s >/dev/null 2>&1; then'
            % baselinemod.TABLE,
            '        rm -f "$f.kiwi-new"',
            "    else",
            "        # checked, then loaded in one transaction: rules that do not load leave the ones it had",
            '        if ! nft -c -f "$f.kiwi-new" || ! nft -f "$f.kiwi-new"; then',
            '            rm -f "$f.kiwi-new"',
            '            ks_warn "its firewall\'s new rules do not load (nft says why above): the rules it had stay"',
            "            return 0",
            "        fi",
            '        { chmod 0644 "$f.kiwi-new" && mv -f "$f.kiwi-new" "$f"; } || rm -f "$f.kiwi-new"',
            '        ks_say "its firewall as the network sets it now: SSH on $list, and what its apps need (nftables table kiwi)"',
            '        [[ ! -f $own ]] || ks_say "its firewall leaves open what listened here before it: $(paste -sd, "$own" | sed "s/,/, /g; s/:/ /g")"',
            '        closed=$(ks_baseline_closed "$list")',
            '        [[ -z $closed ]] || ks_warn "these listen here for the network, and its firewall keeps them closed: $closed (Open ports in its settings opens them)"',
            "    fi",
            "    # at every boot: before the network is up, after Debian's own nftables.service (which empties every table)",
            "    want=$(printf '%s\\n' '[Unit]' 'Description=kiwi-server: what may reach this machine (its firewall)' \\",
            "        'DefaultDependencies=no' 'After=nftables.service' 'Before=network-pre.target' 'Wants=network-pre.target' '' \\",
            "        '[Service]' 'Type=oneshot' 'RemainAfterExit=yes' \"ExecStart=$nft -f ${f#\"$root\"}\" '' \\",
            "        '[Install]' 'WantedBy=multi-user.target')",
            '    if [[ ! -f $unit || $(<"$unit") != "$want" ]]; then',
            '        if mkdir -p "${unit%/*}" && printf \'%s\\n\' "$want" > "$unit"; then systemctl daemon-reload 2>/dev/null || true; fi',
            "    fi",
            "    systemctl is-enabled -q %s 2>/dev/null || systemctl enable -q %s 2>/dev/null || true" % (baselinemod.UNIT, baselinemod.UNIT),
            "}",
            "ks_baseline_closed() { # SSH_PORTS — what listens here for the network and is not open: \"tcp 8123, udp 5353\"",
            '    local open=" ${KS_BASELINE_OPEN:-} " p',
            "    for p in ${1//,/ }; do open+=\"tcp:$p \"; done",
            "    # (published container ports are DNAT'd past this firewall; their placeholders are conmon's or docker-proxy's.",
            "    # Without a process: WireGuard in the kernel, which is answered. rpcbind: NFS's, systemd-resolve: names asked",
            "    # around the LAN (LLMNR, mDNS), which the network's DNS answers: no services of a person's.",
            "    # High UDP ports: a program's own questions)",
            "    ss -Hlntup 2>/dev/null | awk -v open=\"$open\" '",
            "        /\"(conmon|docker-proxy|rootlessport|aardvark-dns|rpcbind|rpc.statd|systemd-resolve)\"/ || !/users:/ { next }",
            "        {",
            "            n = split($5, a, \":\"); port = a[n]; addr = substr($5, 1, length($5) - length(port) - 1)",
            "            if (addr ~ /^(127\\.|\\[::1\\]|\\[::ffff:127\\.)/) next",
            "            if ($1 == \"udp\" && (port == 68 || port == 546 || port >= 32768)) next",
            "            hit = 0; m = split(open, o, \" \")",
            "            for (i = 1; i <= m; i++) {",
            "                split(o[i], b, \":\"); r = split(b[2], c, \"-\")",
            "                if (b[1] == $1 && port + 0 >= c[1] + 0 && port + 0 <= c[r] + 0) { hit = 1; break }",
            "            }",
            "            if (!hit && !seen[$1 \" \" port]++) out = out (out == \"\" ? \"\" : \", \") $1 \" \" port",
            "        }",
            "        END { print out }' || true",
            "}", ""]


_DATA_PRINTS = collections.OrderedDict()      # sha256 of a role script -> its data print, the newest ones
_DATA_KEPT = 4096
_data_lock = threading.Lock()


# A plain WireGuard master's wg0.conf (vpn-server's server_config): its peers reach the master at once, by a push of
# the conf and by its pieces (wgplain.push_all), so they are no change to apply. Without them in the prints, adding or
# removing a device left the master listed as changed every time (backlog 181).
_SERVER_CONF = re.compile(r"^[^/]+-vpn-server/wg0\.conf$")
_SERVER_CONF_LINE = re.compile(r"^(KS_FILES\[stack/[^/\]]+-vpn-server/wg0\.conf\]=)'([A-Za-z0-9+/=]*)'$", re.M)


def peerless(conf):
    """A WireGuard config without its [Peer] sections (and the comment line wgplain writes above each)."""
    text = conf.decode(errors="replace") if isinstance(conf, bytes) else str(conf)
    out, skip = [], False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            skip = s.lower() == "[peer]"
            if skip and out and out[-1].startswith("# "):
                out.pop()
            if skip:
                continue
        if not skip:
            out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return "\n".join(out) + "\n"


_CACHE_AT_LINE = re.compile(r"^KS_ROLE_CACHE_AT=.*$\n?", re.M)


def without_peers(text):
    """A role script's text with its master's wg0.conf peerless, and without where the site's cache was seen last (its machines
    ask it themselves): what its fingerprint is taken of (cli._fingerprint)."""
    def one(m):
        try:
            conf = base64.b64decode(m.group(2))
        except (ValueError, TypeError):
            return m.group(0)
        return "%s'%s'" % (m.group(1), base64.b64encode(peerless(conf).encode()).decode())
    return _CACHE_AT_LINE.sub("", _SERVER_CONF_LINE.sub(one, text))


def data_print_of(script):
    """The data print of a role script render_script made in this run, "" for another: a fingerprint of
    what the network says in it, taken from the parts it was made of (its settings, files, data disks and
    post script), never from its text: without the version, kiwi-stack and its library, the role's steps
    and the steps kiwi-server adds. The same, and the script is another: a newer release alone made it
    so (cli.since_apply)."""
    text = script if isinstance(script, bytes) else str(script).encode()
    with _data_lock:
        return _DATA_PRINTS.get(hashlib.sha256(text).hexdigest(), "")


def render_script(host, role, version, lib_text=None, bundle=None, ca_cert=None, folder=False):
    """A machine's role script (and its data print, data_print_of). `folder`: the script as its pieces
    carry it (pieces.py): no file inside, every file read from the folder the script lies in (kiwi-stack
    and its library under role/ there)."""
    lib_text = lib_text if lib_text is not None else common_lib()
    # the control page's image as this render names it, and as its settings do (Renderer.bundle): the
    # same image, so in the data print it is the settings' name, on the control node only
    pinned, named = getattr(host, "release_image", None) or ("", "")

    def same(x):
        if not pinned or pinned == named:
            return x
        return x.replace(pinned.encode(), named.encode()) if isinstance(x, bytes) else x.replace(pinned, named)
    data = []

    def file(key, content):
        content = same(content if isinstance(content, (bytes, str)) else str(content))
        data.append("%s %s" % (key, hashlib.sha256(content if isinstance(content, bytes) else content.encode()).hexdigest()))
    body = util.read_text(role.apply_path)
    if role.name == "master":
        body = body.replace("wg.$KS_HOSTNAME and ", "").replace("; ssh -L 51821:127.0.0.1:51821 otherwise", "")
    if "ks_role_apply()" not in body and "ks_role_apply ()" not in body:
        raise KiwiError("%s/apply.sh must define ks_role_apply()" % role.name)
    from . import windows
    errors = windows.problems(host.cfg["updates"])
    if errors:
        raise KiwiError("%s: %s" % (host.name, ", ".join(errors)))
    u = host.updates()
    lines = [
        "#!/usr/bin/env bash",
        "# kiwi-server %s — role script for host %s" % (version, host.name),
        "#   role:   %s (%s)" % (role.name, role.title),
        "#   target: %s    hostname: %s" % (host.target, host.hostname),
    ]
    if host.modules:
        lines.append("#   modules: %s" % ", ".join(host.modules))
    settings = [
        _bash_var("KS_HOST", host.name),
        _bash_var("KS_HOSTNAME", host.hostname),
        _bash_var("KS_DOMAIN", host.domain),
        _bash_var("KS_TARGET", host.target),
        _bash_var("KS_ROLE", role.name),
        _bash_var("KS_ADMIN_USER", host.admin["user"]),
        _bash_var("KS_TIMEZONE", host.cfg["timezone"]),
        _bash_var("KS_UPDATES_ENABLED", bool(u["enabled"])),
        _bash_var("KS_UPDATES_DAYS", u["days"]),
        _bash_var("KS_UPDATES_TIME", u["time"]),
        _bash_var("KS_WATCHDOG", bool(host.cfg.get("watchdog", True))),
        _bash_var("KS_LOGS_DAYS", privacy.days(host.cfg, "logs_days") or ""),
    ]
    motd = str(host.cfg.get("motd") or "").rstrip("\n")
    if motd:        # (only when set: a machine without one keeps its data print)
        settings.append(_bash_var("KS_MOTD", motd))
    if host.cfg["network"].get("wol"):          # (only when set, as the message)
        settings.append(_bash_var("KS_WOL", True))
    data += settings
    # its security baseline: what the network says in it is its modules' ports and admin.ssh_port,
    # in the data print already, and `firewall: false`, which only when set (a machine with its firewall keeps its print)
    base = baseline_setting_lines(host, bundle)
    if baselinemod.applies(host) and not baselinemod.firewall_on(host):
        data.append("KS_BASELINE_FIREWALL=0")
    if baselinemod.own_ports(host):
        data.append("open_ports %s" % " ".join("%s/%s" % p for p in baselinemod.own_ports(host)))
    lines += [
        "#",
        "# Runs as root, once, on the first boot of the installed system "
        "(kiwi-role.service), and can be run again by hand on any machine:",
        "#   sudo bash %s.role.sh" % host.name,
        "# It embeds this host's secrets — keep it private (mode 0600).",
        "#",
        "# shellcheck disable=SC2034   # generated settings are read by the role body",
        "set +x      # never traced: the lines below hold this host's secrets, a trace would print them",
        "set -euo pipefail",
        "umask 022",
        "export LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive",
        "",
        "# ---- generated settings ----------------------------------------------",
        "KS_VERSION=%s" % _q(version)] + settings + [
        "declare -A KS_FILES=()",
    ] + window_file_lines(host) + base
    if folder:
        lines += ['KS_BUNDLE_DIR=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")',
                  "KS_STACK_SELF=$KS_BUNDLE_DIR/%s" % FOLDER_CLI,
                  "KS_STACK_LIB_SELF=$KS_BUNDLE_DIR/%s" % FOLDER_LIB]
    else:
        for key, content in sorted(host.role_files.items()):
            lines.append("KS_FILES[%s]=%s" % (key, _q(util.b64(content))))
            file(key, content)
        if ca_cert:
            lines.append("KS_FILES[ca_cert]=%s" % _q(util.b64(ca_cert)))
            file("ca_cert", ca_cert)
    for s in role.settings:
        lines.append(_bash_var("KS_ROLE_" + s.key.upper(), host.role_settings.get(s.key)))
        data.append(same(lines[-1]))
    if host.role_settings.get("cache_at"):      # (in no fingerprint: a cache with another DHCP address leaves nobody waiting for an apply)
        lines.append(_bash_var("KS_ROLE_CACHE_AT", list(host.role_settings["cache_at"])))
    lines.append(_bash_var("KS_STACK", bool(bundle)))
    data.append(lines[-1])
    if bundle is not None:
        for line in stack_vars(host, bundle):
            lines.append(line)
            # (one image by two names would be two in the list, and one after `same`)
            data.append(_bash_var("KS_STACK_IMAGES", sorted({same(str(i)) for i in getattr(bundle, "images", [])}))
                        if line.startswith("KS_STACK_IMAGES=") else same(line))
        for line in names_lines(bundle) + seed_lines(host):
            lines.append(line)
            data.append(line)
    if bundle is not None and not folder:
        lines.append("KS_FILES[kiwi-stack]=%s" % _q(util.b64(stack_cli())))
        lines.append("KS_FILES[kiwi-stack-lib]=%s" % _q(util.b64(lib_text)))
        for rel, (content, _mode) in sorted(bundle.files.items()):
            lines.append("KS_FILES[stack/%s]=%s" % (rel, _q(util.b64(content))))
            file("stack/" + rel, peerless(content) if _SERVER_CONF.match(rel) else content)
        for name, text in sorted(bundle.units.items()):
            lines.append("KS_FILES[unit/%s]=%s" % (name, _q(util.b64(text))))
            file("unit/" + name, text)
        for name, text in sorted(getattr(bundle, "quadlets", {}).items()):
            lines.append("KS_FILES[quadlet/%s]=%s" % (name, _q(util.b64(text))))
            file("quadlet/" + name, text)
    from . import config
    from . import asleep, unlock, wake
    mounts = config.mounts_of(host.cfg, system_plain=unlock.plain_system(host))
    # the role's own steps come after the machine's: the watchdog, and the data disks its services need
    body = body.replace("ks_role_apply ()", "ks_role_apply()", 1).replace("ks_role_apply()", "ks_role_apply_role()", 1)
    lines += ["", "# ---- common library (roles/common/lib.sh) ------------------------------",
              '. "$KS_BUNDLE_DIR/%s"' % FOLDER_LIB if folder else lib_text.rstrip("\n"), "",
              "# ---- role: %s (roles/%s/apply.sh) --------------------------------" % (role.name, role.name),
              body.rstrip("\n"), ""]
    lines += whose_lines(host)
    lines += watchdog_lines()
    lines += journal_lines()
    lines += motd_lines()
    lines += wake.role_lines()
    lines += asleep.role_lines(host)
    if asleep.window(host):
        data.append("asleep %s %s" % asleep.window(host))
    lines += window_lines()
    lines += os_updates_lines()
    if base:
        lines += systems.get(host.target).baseline_lines()
    if mounts:
        # how each data disk's key is kept (never the key: it comes before the role, or with the machine's pieces)
        ways = {at: unlock.data_way(host) for _d, at, _f, e in mounts if e}
        lines += mount_lines(mounts, ways, bundle, host.role_settings.get("docker_dir") or "/home/user/docker")
        data += ["disk " + row for row in mount_rows(mounts, ways)]
    else:
        lines += mount_lines([])        # the last one that left the fleet file leaves the machine's files too
    master = bundle is not None and role.node_type == "master"
    if master:
        lines += goodbye_lines(folder)
    lines += ["ks_role_apply() {"] + (["    ks_goodbye"] if master else []) + ["    ks_whose", "    ks_watchdog", "    ks_journal_days", "    ks_motd", "    ks_wol", "    ks_asleep", "    ks_data_mounts",
              "    ks_role_apply_role", "}", ""]
    lines += [
              "# ---- post script (fleet.yaml post_script) -----------------------------",
              "ks_post_script() {"]
    post = (host.cfg.get("post_script") or "").rstrip("\n")
    # pasted as written: indenting it would break a heredoc whose terminator must start the line
    lines += (post.splitlines() if post.strip() else ["    :"])
    # its maintenance window, its OS updates and its security baseline: alone (the machine agent, after a
    # stack of its pieces), and after every apply
    after = ["ks_update_window", "ks_os_updates"] + (["ks_baseline"] if base else [])
    lines += ["}", "", "if [[ ${1:-} == --window ]]; then %s; exit 0; fi" % "; ".join(after),
              "ks_main \"$@\""] + after + [""]
    data.append("post %s" % post)
    out = "\n".join(lines)
    # each part as one JSON string: a value with a line break in it stays one part
    with _data_lock:
        _DATA_PRINTS[hashlib.sha256(out.encode()).hexdigest()] = "d1:" + hashlib.sha256(json.dumps(data).encode()).hexdigest()
        while len(_DATA_PRINTS) > _DATA_KEPT:
            _DATA_PRINTS.popitem(last=False)
    return out
