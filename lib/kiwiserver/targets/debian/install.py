"""Debian stable: a preseed plus a small directory of files the ISO carries.

The preseed answers every installer question. At the end it runs
/cdrom/kiwi-server/late.sh, which copies the role script, the first-boot unit,
the update policy and the admin's SSH keys into the installed system. Keeping
those as files instead of one giant late_command line keeps the preseed
readable — and the same directory is what `render` leaves next to it.
"""
import ipaddress
import shlex

from ... import bootrelay, datadisk, luks, unlock
from .. import AGENT_INSTALL, AGENT_INSTALL_KEY, REBOOT_UNIT, ROLE_DIR, ROLE_SCRIPT, WINDOW_SCRIPT, agent_files, on_calendar, role_unit, window_restart_sh

CDROM_DIR = "/cdrom/kiwi-server"
KERNEL_ARGS = "auto=true priority=critical"


def _ssh_at_boot(host):
    """SSH in the initramfs from the first boot on, for a disk nobody can type a key at."""
    d = host.cfg["debian"]
    return unlock.install_ssh(host) and bool(d.get("encrypt") or d.get("partitioning") == "crypto")


def _netmask(cidr):
    return str(ipaddress.ip_interface(cidr).network.netmask)


def preseed(host, version, poweroff=None):
    """poweroff: whether the installer switches the machine off when it is done; None: as install.on_done says
    (netboot: never, nobody has a stick to take out)."""
    c = host.cfg
    d = c["debian"]
    # the site's package cache, when it answers for this mirror at partitioning (the network is up then, the base
    # system not fetched yet); else straight to the mirror (local-first.md, backlog 43)
    cache = getattr(host, "install_cache", None)
    probe = ("P=%s; if http_proxy=$P wget -q -T 5 -O /dev/null http://%s%s/dists/%s/Release; then debconf-set mirror/http/proxy $P/; fi; "
             % (cache, d["mirror"], d["directory"], d["release"])) if cache and not d.get("proxy") else ""
    data = datadisk.media_sh(host)
    crypto = d.get("encrypt") or d["partitioning"] == "crypto"
    # partman-crypto has no debconf setting for format options. Change only its ordinary
    # luksFormat call in the installer's RAM. Never try to redo it in the late command.
    header = ("f=/lib/partman/lib/crypto-base.sh; "
              "sed -i 's/luksFormat [$]device/luksFormat %s $device/' $f && "
              "grep -q 'luksFormat %s ' $f || logger -t kiwi-server "
              "'This installer could not set the LUKS metadata size. It will use its own default.'"
              % (luks.FORMAT_OPTIONS, luks.FORMAT_OPTIONS)) if crypto else ""
    a = host.admin
    u = host.updates()
    net = host.static_network()
    short, domain = host.short_name, host.domain
    L = [
        "# kiwi-server %s — Debian preseed for host %s (%s)" % (version, host.name, host.hostname),
        "# Made for the ISO built next to it: the late command reads %s." % CDROM_DIR,
        "",
        "### localisation",
        "d-i debian-installer/locale string %s" % c["locale"],
        "d-i keyboard-configuration/xkb-keymap select %s" % c["keyboard"],
        "d-i hw-detect/load_firmware boolean true",
        "",
        "### network",
        "d-i netcfg/enable boolean true",
        "d-i netcfg/choose_interface select %s" % (c["network"].get("interface") or "auto"),
        "d-i netcfg/link_wait_timeout string 15",
        "d-i netcfg/dhcp_timeout string 60",
        "d-i netcfg/wireless_wep string",
    ]
    if net:
        L += [
            "d-i netcfg/disable_autoconfig boolean true",
            "d-i netcfg/get_ipaddress string %s" % str(net["address"]).split("/")[0],
            "d-i netcfg/get_netmask string %s" % _netmask(net["address"]),
            "d-i netcfg/get_gateway string %s" % net["gateway"],
            "d-i netcfg/get_nameservers string %s" % " ".join(net["dns"] or [net["gateway"]]),
            "d-i netcfg/confirm_static boolean true",
        ]
    L += [
        "d-i netcfg/get_hostname string %s" % short,
        "d-i netcfg/get_domain string %s" % domain,
        "d-i netcfg/hostname string %s" % short,
        "",
        "### mirror",
        "d-i mirror/country string manual",
        "d-i mirror/http/hostname string %s" % d["mirror"],
        "d-i mirror/http/directory string %s" % d["directory"],
        ("d-i mirror/http/proxy string %s" % (d.get("proxy") or "")).rstrip(),
        "d-i mirror/suite string %s" % d["release"],
        "",
        "### accounts — root is disabled; the admin user has passwordless sudo,",
        "### the same as the core user on Fedora CoreOS",
        "d-i passwd/root-login boolean false",
        "d-i passwd/user-fullname string %s" % a["user"],
        "d-i passwd/username string %s" % a["user"],
        "d-i passwd/user-password-crypted password %s" % (host.password_hash() or "!"),
        # admin.groups too; docker does not exist yet — the role adds it when docker is installed
        "d-i passwd/user-default-groups string %s" % " ".join(
            ["sudo"] + [str(g) for g in (a.get("groups") or []) if str(g) not in ("sudo", "docker")]),
        "d-i user-setup/allow-password-weak boolean true",
        "",
        "### clock",
        "d-i clock-setup/utc boolean true",
        "d-i time/zone string %s" % c["timezone"],
        "d-i clock-setup/ntp boolean true",
        "",
        "### partitioning — THE WHOLE DISK IS WIPED WITHOUT ASKING",
        # first of all the guard: this install media installed the machine already? Then nothing is erased. Nor when the guard
        # cannot be read or run (the installer itself goes on after an early command that failed)
        "d-i partman/early_command string " + "; ".join(x for x in ("[ -s %s/guard.sh ] && sh %s/guard.sh || %s" % (CDROM_DIR, CDROM_DIR, _STOP % NO_GUARD), probe.rstrip("; "), install_disk_command(c.get("disk"), bool(data)), header) if x),
        *([] if c.get("disk") == "auto" else ["d-i partman-auto/disk string %s" % (c.get("disk") or "/dev/sda")]),
        "d-i partman-auto/method string %s" % ("crypto" if d.get("encrypt") else d["partitioning"]),
        "d-i partman-auto-lvm/guided_size string max",
        "d-i partman-lvm/device_remove_lvm boolean true",
        "d-i partman-md/device_remove_md boolean true",
        "d-i partman-lvm/confirm boolean true",
        "d-i partman-lvm/confirm_nooverwrite boolean true",
        "d-i partman-auto/choose_recipe select atomic",
        "d-i partman-partitioning/confirm_write_new_label boolean true",
        "d-i partman/choose_partition select finish",
        "d-i partman/confirm boolean true",
        "d-i partman/confirm_nooverwrite boolean true",
        "d-i partman-efi/non_efi_system boolean true",
    ]
    if crypto:
        key = luks.install_key(host)
        L += [
            "d-i partman-crypto/passphrase password %s" % key,
            "d-i partman-crypto/passphrase-again password %s" % key,
            "d-i partman-auto-crypto/erase_disks boolean false",
        ]
    pkgs = ["sudo", "curl", "ca-certificates", "git", "gnupg", "openssh-server"]
    pkgs += [str(p) for p in (d.get("packages") or []) if str(p) not in pkgs]
    if _ssh_at_boot(host):
        pkgs.append("dropbear-initramfs")
    if getattr(host, "join_conf", None):        # install.over_vpn: its first way onto the VPN
        pkgs.append("wireguard-tools")
    L += [
        "",
        "### packages",
        "d-i base-installer/kernel/image string linux-image-%s" % d.get("arch", "amd64"),
        "d-i apt-setup/non-free-firmware boolean %s" % ("true" if d.get("non_free_firmware", True) else "false"),
        "d-i apt-setup/services-select multiselect security, updates",
        "d-i apt-setup/security_host string security.debian.org",
        "tasksel tasksel/first multiselect standard, ssh-server",
        "d-i pkgsel/include string %s" % " ".join(pkgs),
        "d-i pkgsel/upgrade select full-upgrade",
        "d-i pkgsel/update-policy select %s" % ("unattended-upgrades" if u["enabled"] else "none"),
        "popularity-contest popularity-contest/participate boolean false",
        "",
        "### boot loader",
        "d-i grub-installer/only_debian boolean true",
        "d-i grub-installer/with_other_os boolean false",
        "d-i grub-installer/bootdev string %s" % ("default" if c.get("disk") in (None, "", "auto") else c["disk"]),
    ]
    kargs = [str(k) for k in (d.get("kernel_arguments") or [])]
    if kargs:
        L.append("d-i debian-installer/add-kernel-opts string %s" % " ".join(kargs))
    L += [
        "",
        "### finish — role script, first-boot unit, ssh keys, update policy",
        "d-i preseed/late_command string sh %s/late.sh" % CDROM_DIR,
        "d-i finish-install/reboot_in_progress note",
        "d-i cdrom-detect/eject boolean true",
    ]
    if poweroff is None:
        poweroff = (c.get("install") or {}).get("on_done", "poweroff") == "poweroff"
    if poweroff:
        # the machine turns off when the install is done: remove the stick or
        # the provider's ISO, then power it on — media left first in the boot
        # order would reinstall on every boot (install.on_done: reboot keeps the reboot)
        L.append("d-i debian-installer/exit/poweroff boolean true")
    L.append("")
    return "\n".join(L)


def late_script(host):
    a = host.admin
    u = host.updates()
    L = [
        "#!/bin/sh",
        "# kiwi-server late command — runs inside the installer, /target is the new system",
        "set -e",
        "S=%s" % CDROM_DIR,
        "T=/target",
        "U=%s" % a["user"],
        "",
        "mkdir -p $T%s" % ROLE_DIR,
        "cp $S/role.sh $T%s" % ROLE_SCRIPT,
        "chmod 0700 $T%s $T%s" % (ROLE_DIR, ROLE_SCRIPT),
        # its machine agent, put in place once after the first role (kiwi-role.service)
        "if [ -f $S/agent-install.sh ]; then cp $S/agent-install.sh $T%s; cp $S/agent-install.key $T%s; chmod 0700 $T%s; chmod 0600 $T%s; fi"
        % (AGENT_INSTALL, AGENT_INSTALL_KEY, AGENT_INSTALL, AGENT_INSTALL_KEY),
        "cp $S/kiwi-role.service $T/etc/systemd/system/kiwi-role.service",
        "cp $S/kiwi-reboot-if-required.service $T/etc/systemd/system/",
        "cp $S/kiwi-reboot-if-required.timer $T/etc/systemd/system/",
        "cp $S/window-restart.sh $T%s" % WINDOW_SCRIPT,
        "chmod 0755 $T%s" % WINDOW_SCRIPT,
        "cp $S/sshd-kiwi.conf $T/etc/ssh/sshd_config.d/50-kiwi.conf",
        "cp $S/sudoers-kiwi $T/etc/sudoers.d/kiwi-admin",
        "chmod 0440 $T/etc/sudoers.d/kiwi-admin",
    ]
    if getattr(host, "install_cache", None) and not host.cfg["debian"].get("proxy"):
        # the installer's own way through the cache stays out of the system: its role asks the cache each time
        # and goes direct while it is off (ks_apt_proxy); a fixed proxy here would stop apt then
        L += ["if [ -f $T/etc/apt/apt.conf ]; then sed -i '/^Acquire::http::Proxy /d' $T/etc/apt/apt.conf; fi"]
    L += [
        "if [ -s $S/motd ]; then cp $S/motd $T/etc/motd; fi",
        "if [ -s $S/authorized_keys ]; then",
        "    mkdir -p $T/home/$U/.ssh",
        "    cp $S/authorized_keys $T/home/$U/.ssh/authorized_keys",
        "    chmod 0700 $T/home/$U/.ssh",
        "    chmod 0600 $T/home/$U/.ssh/authorized_keys",
        "    in-target chown -R \"$U:$U\" \"/home/$U/.ssh\"",
        "fi",
    ]
    if u["enabled"]:
        L += [
            "cp $S/20auto-upgrades $T/etc/apt/apt.conf.d/20auto-upgrades",
            "cp $S/52kiwi-updates $T/etc/apt/apt.conf.d/52kiwi-updates",
            "in-target systemctl enable kiwi-reboot-if-required.timer",
        ]
    d = host.cfg["debian"]
    if d.get("encrypt") or d.get("partitioning") == "crypto":
        # the LUKS prompt lives in the initramfs, which does not load the console
        # keymap unless told: a German keyboard typed its passphrase as US (y/z
        # swapped, no dash) on the first encrypted VM
        L.append("sed -i 's/^KEYMAP=.*/KEYMAP=y/' $T/etc/initramfs-tools/initramfs.conf")
        if _ssh_at_boot(host):
            L += [
                "in-target sh -ec %s" % shlex.quote(bootrelay.DEBIAN_PRIVATE),
                "D=$T/etc/dropbear/initramfs",
                "cp $S/dropbear-authorized_keys $D/authorized_keys",
                "chmod 0600 $D/authorized_keys",
                "cp $S/dropbear.conf $D/dropbear.conf",
                "cp $S/kiwi-loopback $T%s" % unlock.LOOPBACK_PATH,
                "chmod 0755 $T%s" % unlock.LOOPBACK_PATH,
                # (network.interface, as unlock.PREPARE_DEBIAN takes it: with several cards the default route can be another one's)
                "dev=%s" % shlex.quote(str(host.cfg["network"].get("interface") or "")),
                "case \"$dev\" in *[!A-Za-z0-9._:-]*) dev= ;; esac",          # (no name of a card: it would break the line below)
                "[ -n \"$dev\" ] || dev=$(ip -4 route show default | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -1)",
                "sed \"s/IFACE/$dev/\" $S/kiwi-unlock-ip > $T/etc/initramfs-tools/conf.d/kiwi-unlock",
            ]
        L.append("in-target update-initramfs -u")
    if getattr(host, "join_conf", None):
        # install.over_vpn: on the VPN by itself at first boot, for its first apply over the mesh
        L += ["install -d -m 0700 $T/etc/wireguard",
              "install -m 0600 $S/kiwi-join.conf $T/etc/wireguard/kiwi-join.conf",
              "in-target systemctl enable wg-quick@kiwi-join.service"]
    L += ["in-target systemctl enable kiwi-role.service",
          "# this media's id on the installed system's /boot: its guard finds it when the media starts here again",
          "if [ -s $S/media-id ]; then echo \"%s $(cat $S/media-id) $(date -u +%%Y-%%m-%%dT%%H:%%MZ)\" > $T/boot/%s || true; fi" % (host.name, MARK),
          "exit 0", ""]
    return "\n".join(L)


MARK = "kiwi-installed"         # iso.MARK: the same file name on a uCore machine's boot partition


# the installer goes no further: said on its consoles, switched off, and never a step on
_STOP = ("{ for t in /dev/console /dev/tty1 /dev/ttyS0; do echo 'kiwi-server: not installed: %s. Nothing was erased.' > $t; done 2>/dev/null; "
         "sleep 60; poweroff -f; while :; do sleep 60; done; }")
NO_GUARD = "its install files cannot be read"


def install_disk_command(disk, data):
    """The shell of the installer's early command that settles which disk is erased, after the guard: a named one, or `disk: auto`.
    `data`: the machine has data disks. data-disks.sh says which those are, and stops when it cannot tell; it is asked for its yes here too, so one that is
    missing or fails stops the installer as well.

    disk: auto is the one disk that holds no mounted file system (the install media does), is not on USB (a backup disk left
    plugged in) and is none of the data disks. With none the installer stops: it would take the one disk it sees, the USB disk or
    the data disk (its system disk failed, say). With several it asks at its console, and stops where one can be a data disk."""
    if disk != "auto":
        disk = str(disk or "/dev/sda")
        told = "sh %s/data-disks.sh %s > /dev/null || %s" % (
            CDROM_DIR, shlex.quote(disk), _STOP % "its data disks could not be told from the disk to install on") if data else ""
        # Debian's partitioner knows the disks as /dev/sda. With a name that stays (/dev/disk/by-id/…) it found none of them and
        # waited at its console with "No root file system is defined"
        real = ("D=$(readlink -f %s); [ -b \"$D\" ] && debconf-set partman-auto/disk \"$D\" && debconf-set grub-installer/bootdev \"$D\" || %s"
                % (shlex.quote(disk), _STOP % "its system disk is not there")) if disk.startswith("/dev/disk/") else ""
        return "; ".join(x for x in (told, real) if x)
    return ((("X=$(sh %s/data-disks.sh auto) && [ -n \"$X\" ] || %s; " % (CDROM_DIR, _STOP % "its data disks could not be told from the other disks"))
             if data else "")
            + "D=$(for d in $(list-devices disk); do " + ("case \"$X\" in *\" $d \"*) continue ;; esac; " if data else "")
            + "grep -q \"^$d\" /proc/mounts || readlink -f /sys/block/${d##*/} | grep -q /usb || echo $d; done); "
            "case $(echo $D | wc -w) in 1) debconf-set partman-auto/disk \"$D\" && debconf-set grub-installer/bootdev \"$D\" ;; "
            + ("*) %s ;; esac" % _STOP % "disk auto needs one disk beside its data disks and USB disks" if data else
               "0) %s ;; esac" % _STOP % "disk auto found no disk, USB disks do not count"))


def data_disks_script(host):
    """Run by the installer before it partitions, with the disk it is to install on (or auto): the machine's data disks
    on stdout, " /dev/sda ". Is the disk one of them, or cannot that be told, nothing is erased: the consoles say why and
    the machine is switched off, as the guard does (datadisk.MEDIA_SH)."""
    return "\n".join([
        "#!/bin/sh",
        "# kiwi-server: this machine's data disks. The installer never erases one of them.",
        datadisk.media_sh(host).rstrip("\n"),
        "if kiwi_data_disks \"$1\"; then echo \"$KIWI_DATA\"; exit 0; fi",
        "logger -t kiwi-server \"not installed: $KIWI_WHY\"",
        "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do",
        "    for t in /dev/console /dev/tty1 /dev/ttyS0; do",
        "        printf '\\n\\nkiwi-server: %s is not installed: %%s.\\n%s.\\nIt is switched off in a minute.\\n' \"$KIWI_WHY\" > $t 2>/dev/null || true"
        % (host.name, datadisk.MEDIA_TODO % host.name),
        "    done",
        "    sleep 5",
        "done",
        "sync",
        "poweroff -f 2>/dev/null || echo o > /proc/sysrq-trigger",
        "while :; do sleep 3600; done",
        "",
    ])


def guard_script(host):
    """Run by the installer before it partitions (partman/early_command), in its small shell: install
    media left in a machine must not install it again (iso.py says more). The media's id is on the
    media (media-id); the installer left it on the installed system's /boot. Found there: nothing
    is erased, the machine is told why and switched off. Nothing found, or nothing readable: the
    install goes on as it always did."""
    return "\n".join([
        "#!/bin/sh",
        "# kiwi-server: the guard. This install media installed this machine already: not again.",
        "S=%s" % CDROM_DIR,
        "[ -e $S/media-id ] || exit 0",
        "id=$(cat $S/media-id) && [ -n \"$id\" ] || exit 1",
        "case \" $(cat /proc/cmdline) \" in *\" kiwi.reinstall \"*) exit 0 ;; esac",
        "modprobe ext4 2>/dev/null || true",
        "m=/tmp/kiwi-guard; mkdir -p $m",
        "hit=",
        "for p in $(list-devices partition 2>/dev/null); do",
        "    grep -q \"^$p \" /proc/mounts && continue",
        "    mount -t ext4 -o ro \"$p\" $m 2>/dev/null || continue",
        "    for f in $m/%s $m/boot/%s; do" % (MARK, MARK),
        "        if [ -f \"$f\" ] && grep -q \" $id \" \"$f\"; then hit=$(head -n 1 \"$f\"); fi",
        "    done",
        "    umount $m 2>/dev/null || true",
        "    [ -n \"$hit\" ] && break",
        "done",
        "[ -n \"$hit\" ] || exit 0",
        "logger -t kiwi-server \"%s is installed already (${hit##* }) by this install media: nothing is installed again\"" % host.name,
        "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do",
        "    for t in /dev/console /dev/tty1 /dev/ttyS0; do",
        "        printf '\\n\\nkiwi-server: %s is installed already (%%s), by this install media: nothing is installed again.\\n"
        "Take the install media out, then switch the machine on. It is switched off in a minute.\\n"
        "To install it again on purpose: make the install media again.\\n' \"${hit##* }\" > $t 2>/dev/null || true" % host.name,
        "    done",
        "    sleep 5",
        "done",
        "sync",
        "poweroff -f 2>/dev/null || echo o > /proc/sysrq-trigger",
        "sleep 3600",
        "",
    ])


# the restart in its update window: a script of its own (targets.window_restart_sh), with its timer's name
REBOOT_SERVICE = ("[Unit]\nDescription=Kiwi Server: reboot if an update requires it\n\n"
                  "[Service]\nType=oneshot\nExecStart=/bin/sh %s kiwi-reboot-if-required\n" % WINDOW_SCRIPT)


def reboot_units(host):
    u = host.updates()
    svc = REBOOT_SERVICE
    timer = ("[Unit]\nDescription=Kiwi Server: update reboot window\n\n"
             "[Timer]\nOnCalendar=%s\nPersistent=false\nRandomizedDelaySec=%dmin\n\n"
             "[Install]\nWantedBy=timers.target\n" % (on_calendar(u["days"], u["time"]), max(0, min(5, int(u["length_minutes"]) - 1))))
    return svc, timer


def window_files(host):
    """targets.window_files, for Debian and Armbian. A machine installed before 2.338.0 has a unit that restarts at once, in
    one line, and no script (two of kiwi2's, 14 Dec 2026): it gets the script, then the unit that runs it. Its guards are the
    unit's drop-ins (unlock.py's rings and key-only), which stay."""
    svc, timer = reboot_units(host)
    return [(WINDOW_SCRIPT, window_restart_sh(host), 0o755, "", REBOOT_UNIT),
            (REBOOT_UNIT, svc, 0o644, "", ""),
            ("/etc/systemd/system/kiwi-reboot-if-required.timer", timer, 0o644, "kiwi-reboot-if-required.timer", "")]


# its OS updates: unattended-upgrades installs them every day (late_script with updates on, adopt), never reboots
AUTO_UPGRADES = ("APT::Periodic::Update-Package-Lists \"1\";\n"
                 "APT::Periodic::Unattended-Upgrade \"1\";\n"
                 "APT::Periodic::AutocleanInterval \"7\";\n")
KIWI_UPDATES = ("// kiwi-server: updates install daily; the reboot happens in the\n"
                "// fleet's window (kiwi-reboot-if-required.timer), not here.\n"
                "Unattended-Upgrade::Automatic-Reboot \"false\";\n"
                "Unattended-Upgrade::Remove-Unused-Dependencies \"true\";\n"
                "Unattended-Upgrade::Remove-New-Unused-Dependencies \"true\";\n"
                "Unattended-Upgrade::Remove-Unused-Kernel-Packages \"true\";\n")
# updates switched off on a machine that had them (roles.os_updates_lines): unattended-upgrades stays installed, idle
AUTO_UPGRADES_OFF = ("// kiwi-server: OS updates are off (updates.enabled: false): unattended-upgrades does not run.\n"
                     "APT::Periodic::Update-Package-Lists \"0\";\n"
                     "APT::Periodic::Unattended-Upgrade \"0\";\n")
APT_CONF = "/etc/apt/apt.conf.d"


def update_files(host):
    """[(path, text)]: its OS updates' apt settings as the role keeps them (roles.os_updates_lines). On: the files an
    install with updates on writes (20auto-upgrades, 52kiwi-updates); off: 20auto-upgrades with nothing to run."""
    if host.updates()["enabled"]:
        return [(APT_CONF + "/20auto-upgrades", AUTO_UPGRADES), (APT_CONF + "/52kiwi-updates", KIWI_UPDATES)]
    return [(APT_CONF + "/20auto-upgrades", AUTO_UPGRADES_OFF)]


def iso_files(host, role_script):
    """Everything under /kiwi-server on the ISO: relpath -> (text, mode)."""
    a = host.admin
    svc, timer = reboot_units(host)
    sshd = ["# kiwi-server", "PermitRootLogin no",
            "PasswordAuthentication %s" % ("yes" if a.get("ssh_password_auth") else "no"), ""]
    ssh_files = {}
    if _ssh_at_boot(host):
        ssh_files = {"dropbear-authorized_keys": (unlock.authorized_line(host) + "\n", 0o600),
                     "dropbear.conf": (unlock.dropbear_conf(host) + "\n", 0o644),
                     "kiwi-loopback": (unlock.LOOPBACK_HOOK + "\n", 0o755),
                     "kiwi-unlock-ip": ("IP=%s\n" % unlock.initramfs_ip(host), 0o644)}
    if getattr(host, "join_conf", None):
        ssh_files["kiwi-join.conf"] = (host.join_conf, 0o600)
    out = {
        **ssh_files,
        "late.sh": (late_script(host), 0o755),
        "guard.sh": (guard_script(host), 0o755),
        **({"data-disks.sh": (data_disks_script(host), 0o755)} if datadisk.media_sh(host) else {}),
        "role.sh": (role_script, 0o600),
        **{("agent-install.key" if p.endswith(".key") else "agent-install.sh"): (t, 0o600) for p, (t, _m) in agent_files(host).items()},
        "kiwi-role.service": (role_unit(host), 0o644),
        "kiwi-reboot-if-required.service": (svc, 0o644),
        "kiwi-reboot-if-required.timer": (timer, 0o644),
        "window-restart.sh": (window_restart_sh(host), 0o755),
        "sshd-kiwi.conf": ("\n".join(sshd), 0o644),
        "sudoers-kiwi": ("%s ALL=(ALL) NOPASSWD: ALL\n" % a["user"], 0o644),
        "authorized_keys": ("".join(k + "\n" for k in host.ssh_keys()), 0o600),
        "motd": ((str(host.cfg.get("motd") or "").rstrip("\n") + "\n") if host.cfg.get("motd") else "", 0o644),
        "20auto-upgrades": (AUTO_UPGRADES, 0o644),
        "52kiwi-updates": (KIWI_UPDATES, 0o644),
    }
    return out
