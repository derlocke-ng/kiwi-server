"""Fedora CoreOS and uCore: a Butane config per host, converted to Ignition.

uCore is plain Fedora CoreOS at install time. The Ignition config carries the
two autorebase units from the uCore project (unsigned image first, then the
signed one), and the role unit waits for the second rebase to finish before it
runs — so the role script always runs on the final image.
"""
import ipaddress

import yaml

from ... import unlock, util
from ...util import KiwiError
from ...config import DAYS
from .. import ROLE_DIR, ROLE_SCRIPT, agent_files, get, on_calendar, role_unit, window_restart_sh

BUTANE_VARIANT = "fcos"
BUTANE_VERSION = "1.6.0"

# simple names people type in coreos.services -> the unit to enable
SERVICE_MAP = {
    "docker": "docker.socket", "podman": "podman.socket", "cockpit": "cockpit.socket",
    "tailscale": "tailscaled.service", "nfs": "nfs-server.service", "samba": "smb.service",
    "libvirtd": "libvirtd.socket", "sshd": "sshd.service",
}

UCORE_SIGNED_MARKER = "/etc/ucore-autorebase/signed"


def _str_presenter(dumper, data):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


class _Dumper(yaml.SafeDumper):
    pass


_Dumper.add_representer(str, _str_presenter)


def to_yaml(obj):
    return yaml.dump(obj, Dumper=_Dumper, default_flow_style=False, sort_keys=False,
                     width=1000, allow_unicode=True)


def zincati_config(host):
    """Reboots only inside the configured window. Zincati fetches and stages
    updates continuously; `periodic` only decides when it may finalize."""
    u = host.updates()
    if not u["enabled"]:
        return "[updates]\nenabled = false\n"
    # an empty days list means every day — still only inside the window
    days = ", ".join('"%s"' % d for d in (u["days"] or list(DAYS)))
    return (
        "[updates]\nstrategy = \"periodic\"\n\n"
        "[updates.periodic]\ntime_zone = \"local\"\n\n"
        "[[updates.periodic.window]]\ndays = [ %s ]\nstart_time = \"%s\"\nlength_minutes = %d\n"
        % (days, u["time"], int(u["length_minutes"]))
    )


def nm_keyfile(host):
    net = host.static_network()
    if not net:
        return None
    iface = net["interface"]
    lines = ["[connection]", "id=kiwi-static", "type=ethernet"]
    if iface:
        lines.append("interface-name=%s" % iface)
    lines.append("autoconnect=true")
    if not iface:
        # a phone on a USB cable is an Ethernet card too, and got the machine's address (backlog 411). cdc_ether and cdc_ncm can be the
        # machine's own card: `kiwi-stack address` leaves those out as well, once it runs there and sees the card
        lines += ["", "[match]", "driver=!rndis_host;!ipheth;"]
    lines += ["", "[ipv4]", "method=manual",
              "address1=%s,%s" % (net["address"], net["gateway"] or "")]
    if net["dns"]:
        lines.append("dns=%s;" % ";".join(net["dns"]))
    lines += ["may-fail=false", "", "[ipv6]", "method=auto", ""]
    return "\n".join(lines)


def ucore_units(image):
    """Verbatim from ublue-os/ucore examples/ucore-autorebase.butane."""
    def unit(name, desc, conds, cmd, marker):
        return {"name": name, "enabled": True, "contents": (
            "[Unit]\nDescription=%s\n%s"
            "After=network-online.target\nWants=network-online.target\n\n"
            # (not in ublue's example: without a retry one name lookup that fails at boot left a
            # test machine on the unverified image for good)
            "[Service]\nType=oneshot\nStandardOutput=journal+console\nRestart=on-failure\nRestartSec=30\n"
            "ExecStart=/usr/bin/rpm-ostree rebase --bypass-driver %s\n"
            "ExecStart=/usr/bin/touch %s\n"
            "ExecStart=/usr/bin/systemctl disable %s\n"
            "ExecStart=/usr/bin/systemctl reboot\n\n"
            "[Install]\nWantedBy=multi-user.target\n"
            % (desc, "".join("ConditionPathExists=%s\n" % c for c in conds), cmd, marker, name))}
    return [
        unit("ucore-unsigned-autorebase.service", "uCore autorebase to unsigned OCI and reboot",
             ["!/etc/ucore-autorebase/unverified", "!/etc/ucore-autorebase/signed"],
             "ostree-unverified-registry:%s" % image, "/etc/ucore-autorebase/unverified"),
        unit("ucore-signed-autorebase.service", "uCore autorebase to signed OCI and reboot",
             ["/etc/ucore-autorebase/unverified", "!/etc/ucore-autorebase/signed"],
             "ostree-image-signed:docker://%s" % image, "/etc/ucore-autorebase/signed"),
    ]


# on the machine: is it still on its way from Fedora CoreOS to uCore, and did a step fail?
_SWITCH = ("if test -d /etc/ucore-autorebase && ! test -e /etc/ucore-autorebase/signed; then echo switching; "
           "for u in ucore-unsigned-autorebase ucore-signed-autorebase; do "
           "systemctl is-failed -q $u.service && echo failed $u; done; fi; true")


def wait_for_ucore(name, tgt, say=util.say, run=None, sleep=None, tries=120, pause=15):
    """A machine installed as uCore starts as Fedora CoreOS and switches by itself in two
    steps, each ending in a restart (the units above). An apply in between is cut off by the
    restart, and what it left half done broke the second step on a test machine. So an apply
    waits until the switch is through. True when it had to wait."""
    import time
    from ... import remote
    run, sleep = run or remote.run, sleep or time.sleep
    waited = False
    for _ in range(tries):
        try:
            out = run(tgt, _SWITCH).decode(errors="replace")
        except KiwiError:
            if not waited:
                raise                       # it never answered: not a restart, it is not there
            out = "switching"               # it does not answer any more: in the middle of a restart
        if "failed" in out:
            unit = out.split("failed", 1)[1].split()[0]
            raise util.Worded("its switch to uCore stopped (%s failed). On the machine: sudo systemctl restart %s, "
                              "and journalctl -u %s says why" % (unit, unit, unit),
                              "its switch to uCore stopped: %s failed on the machine" % unit)
        if "switching" not in out:
            return waited
        if not waited:
            say("%s is still switching to uCore (after an install it reboots twice automatically): waiting for it" % name)
            waited = True
        sleep(pause)
    raise KiwiError("it is still switching to uCore after %d minutes: look at its screen, then try again"
                    % (tries * pause // 60))


ZINCATI_WINDOW = "/etc/zincati/config.d/55-updates-strategy.toml"
RPM_OSTREED = "/etc/rpm-ostreed.conf"
def stages(host):
    """Its OS updates go uCore's way: rpm-ostree stages them, and its own timer reboots into them in its window, with the
    guards every other machine has (the Tang servers that open its disk answer, no firmware update and no backup job
    runs). uCore; and Fedora CoreOS whose disk opens through Tang servers (backlog 70): Zincati asks nobody whether
    they answer, and a reboot while they do not leaves the machine waiting for its LUKS password. With Self-unlock for
    updates too: its window has it turned on right before the restart. And one of two masters in use: nor does it ask
    whether the other one is up (turns.py). And one that runs an app with a warm standby (keep_ready): nor does it ask
    whether that standby's machine or the control node answers, which the app waits for after the boot (backlog 481)."""
    from ... import partstandby, selfunlock, turns, unlock
    how = get(host.target).UPDATES
    return how == "rpm-ostree" or (how == "zincati" and (unlock.wanted(host) or selfunlock.updates(host) or turns.other(host) is not None
                                                         or bool(partstandby.kept(host))))

STAGED_REBOOT_SCRIPT = ROLE_DIR + "/staged-reboot.sh"
def staged_reboot_sh(host):
    """uCore's restart in its update window (targets.window_restart_sh): into a staged deployment, or for an
    update that waits for a restart (firmware fwupd installed); not while fwupd writes; never after the window."""
    return window_restart_sh(host)

def staged_reboot_units(host):
    """uCore disables Zincati and stages updates with rpm-ostreed-automatic
    (AutomaticUpdatePolicy=stage). Nothing reboots into them by itself, so
    this timer does, in the fleet's window, when a deployment is staged."""
    u = host.updates()
    svc = ("[Unit]\nDescription=Kiwi Server: reboot into a staged rpm-ostree update\n\n"
           "[Service]\nType=oneshot\nExecStart=/usr/bin/bash %s\n" % STAGED_REBOOT_SCRIPT)
    timer = ("[Unit]\nDescription=Kiwi Server: update reboot window\n\n"
             "[Timer]\nOnCalendar=%s\nPersistent=false\nRandomizedDelaySec=%dmin\n\n"
             "[Install]\nWantedBy=timers.target\n" % (on_calendar(u["days"], u["time"]), max(0, min(5, int(u["length_minutes"]) - 1))))
    return [
        {"name": "kiwi-staged-reboot.service", "contents": svc},
        {"name": "kiwi-staged-reboot.timer", "enabled": bool(u["enabled"]), "contents": timer},
    ]


def window_files(host):
    """targets.window_files, for Fedora CoreOS and uCore."""
    if get(host.target).UPDATES == "rpm-ostree":
        timer = next(u["contents"] for u in staged_reboot_units(host) if u["name"] == "kiwi-staged-reboot.timer")
        return [("/etc/systemd/system/kiwi-staged-reboot.timer", timer, 0o644, "kiwi-staged-reboot.timer", ""),
                (STAGED_REBOOT_SCRIPT, staged_reboot_sh(host), 0o755, "", "")]
    if stages(host):
        # Fedora CoreOS whose disk opens through Tang servers. One installed before it had any ran under Zincati: what
        # takes its place is written beside Zincati's own file, each beside the one before it
        units = {u["name"]: u["contents"] for u in staged_reboot_units(host)}
        service, timer = "/etc/systemd/system/kiwi-staged-reboot.service", "/etc/systemd/system/kiwi-staged-reboot.timer"
        return [(STAGED_REBOOT_SCRIPT, staged_reboot_sh(host), 0o755, "", ZINCATI_WINDOW),
                (service, units["kiwi-staged-reboot.service"], 0o644, "", STAGED_REBOOT_SCRIPT),
                (timer, units["kiwi-staged-reboot.timer"], 0o644, "kiwi-staged-reboot.timer", service)]
    return [(ZINCATI_WINDOW, zincati_config(host), 0o644, "zincati.service", "")]


def _file(path, contents, mode=0o644, overwrite=True):
    return {"path": path, "mode": mode, "overwrite": overwrite, "contents": {"inline": contents}}


def _sized_by_ignition():
    """The first boot grows the root partition, and growing a LUKS root takes the ring. A
    ring behind a forwarded port is not there yet, so Ignition sizes the partition instead,
    and the growing steps aside."""
    return [{"device": "/dev/disk/by-id/coreos-boot-disk",
             "partitions": [{"label": "root", "number": 4, "size_mib": 0, "resize": True}]}]


def _unlock_kargs(host, pins):
    """A disk that needs Tang needs the network before the root is there."""
    if not pins:
        return []
    net = host.static_network()
    if not net:
        return ["rd.neednet=1"]
    # no interface named: the setting is for the machine's wired card, whichever it is (with
    # several cards, network.interface says which one)
    addr = ipaddress.ip_interface(net["address"])
    # the connection made here stays the machine's connection once it has booted, so it has
    # to carry the DNS servers too (found: without them an encrypted machine with a fixed
    # address resolved no name, and never finished its switch to uCore)
    dns = "".join(":%s" % d for d in (net.get("dns") or [])[:2])
    return ["rd.neednet=1", "ip=%s::%s:%s::%s:none%s" % (addr.ip, net["gateway"] or "", addr.netmask, net["interface"], dns)]


def admin_user(host):
    """The admin user: keys, the console password, sudo through wheel unless it is core."""
    a = host.admin
    user = {"name": a["user"]}
    keys = host.ssh_keys()
    if keys:
        user["ssh_authorized_keys"] = keys
    ph = host.password_hash()
    if ph:
        user["password_hash"] = ph
    groups = list(a.get("groups") or [])
    if a["user"] != "core":
        groups = ["wheel", "sudo"] + [g for g in groups if g not in ("wheel", "sudo")]
    if groups:
        user["groups"] = groups
    return user


def base_system(host, files, links):
    """Hostname, motd, time zone, a static address, SSH passwords if asked for."""
    c = host.cfg
    files.append(_file("/etc/hostname", host.hostname + "\n"))
    if c.get("motd"):
        files.append(_file("/etc/motd", str(c["motd"]).rstrip("\n") + "\n"))
    tz = c.get("timezone") or "UTC"
    if tz != "UTC":
        links.append({"path": "/etc/localtime", "target": "../usr/share/zoneinfo/%s" % tz,
                      "overwrite": True})
    km = nm_keyfile(host)
    if km:
        files.append(_file("/etc/NetworkManager/system-connections/kiwi-static.nmconnection",
                           km, mode=0o600))
    if host.admin.get("ssh_password_auth"):
        files.append(_file("/etc/ssh/sshd_config.d/20-kiwi-passwords.conf",
                           "PasswordAuthentication yes\n"))


def passthrough(co, files, dirs, units):
    """coreos.services, units, files and directories: plain Butane fields."""
    for svc in co.get("services") or []:
        units.append({"name": SERVICE_MAP.get(str(svc), str(svc)), "enabled": True})
    for unit in co.get("units") or []:
        units.append(dict(unit))
    for f in co.get("files") or []:
        f = dict(f)
        contents = f.pop("contents", "")
        entry = {"path": f.pop("path"), "mode": int(f.pop("mode", 0o644)),
                 "overwrite": bool(f.pop("overwrite", True))}
        entry["contents"] = contents if isinstance(contents, dict) else {"inline": str(contents)}
        entry.update(f)
        files.append(entry)
    for d in co.get("directories") or []:
        dirs.append({"path": d["path"], "mode": int(d.get("mode", 0o755))})


def assemble(user, files, dirs, links, units):
    storage = {}
    if dirs:
        storage["directories"] = dirs
    if files:
        storage["files"] = files
    if links:
        storage["links"] = links
    return {"variant": BUTANE_VARIANT, "version": BUTANE_VERSION, "passwd": {"users": [user]},
            "storage": storage, "systemd": {"units": units}}


def build_butane(host, role_script):
    c = host.cfg
    pins = getattr(host, "unlock_pins", None)
    ucore = get(host.target).SWITCHES
    files, dirs, links, units = [], [], [], []

    user = admin_user(host)
    base_system(host, files, links)

    # ---- updates ----------------------------------------------------------------
    u = host.updates()
    if stages(host):
        if not u["enabled"]:
            units.append({"name": "rpm-ostreed-automatic.timer", "enabled": False})
        if not ucore:           # (uCore's image has both already)
            units.append({"name": "zincati.service", "enabled": False})
            files.append(_file(RPM_OSTREED, "[Daemon]\nAutomaticUpdatePolicy=stage\n"))
            if u["enabled"]:
                units.append({"name": "rpm-ostreed-automatic.timer", "enabled": True})
        files.append(_file(STAGED_REBOOT_SCRIPT, staged_reboot_sh(host), mode=0o755))
        units += staged_reboot_units(host)
    else:
        files.append(_file(ZINCATI_WINDOW, zincati_config(host)))

    # ---- uCore autorebase ------------------------------------------------------
    if ucore:
        dirs.append({"path": "/etc/ucore-autorebase", "mode": 0o754})
        units += ucore_units(c["ucore"]["image"])

    # ---- the role -----------------------------------------------------------------
    dirs.append({"path": ROLE_DIR, "mode": 0o700})
    files.append(_file(ROLE_SCRIPT, role_script, mode=0o700))
    for path, (text, mode) in agent_files(host).items():
        files.append(_file(path, text, mode=mode))
    units.append({"name": "kiwi-role.service", "enabled": True,
                  "contents": role_unit(host, extra_conditions=[UCORE_SIGNED_MARKER] if ucore else [])})

    if getattr(host, "join_conf", None):
        # install.over_vpn: on the VPN by itself at first boot, for its first apply over the mesh
        files.append(_file("/etc/wireguard/kiwi-join.conf", host.join_conf, mode=0o600))
        units.append({"name": "wg-quick@kiwi-join.service", "enabled": True})

    once = getattr(host, "unlock_once", None)
    if once:
        from ... import reinstall
        more, unit = reinstall.first_login_files(once["number"])
        for path, (text, mode) in more.items():
            files.append(_file(path, text, mode=mode))
        units.append(unit)

    co = c["coreos"]
    passthrough(co, files, dirs, units)
    bu = assemble(user, files, dirs, links, units)
    storage = bu["storage"]
    if co.get("luks"):
        storage["luks"] = co["luks"] if isinstance(co["luks"], list) else [co["luks"]]
    kargs = [str(k) for k in (co.get("kernel_arguments") or [])] + _unlock_kargs(host, pins)
    if kargs:
        bu["kernel_arguments"] = {"should_exist": kargs}
    if co.get("boot_device"):
        bu["boot_device"] = co["boot_device"]
    elif once and once["key"]:
        # no TPM there and no ring it reaches: a one-time password, which the installer puts on the boot partition too (iso.once_script)
        storage["luks"] = [{"name": "root", "label": "luks-root", "device": "/dev/disk/by-partlabel/root", "uuid": once["uuid"],
                            "key_file": {"inline": once["key"]}, "discard": True, "wipe_volume": True}]
        storage["filesystems"] = [{"device": "/dev/mapper/root", "format": "xfs", "label": "root", "wipe_filesystem": True}]
        storage["disks"] = _sized_by_ignition()         # (CoreOS's own growing opens a disk through Clevis only)
    elif not pins and getattr(host, "unlock_standin", False):
        # no ring answers yet: the machine's TPM stands in (the install checks there is one), and the
        # first apply puts the rings or the key for its screen in its place and removes it
        bu["boot_device"] = {"luks": {"tpm2": True, "discard": True}}
    elif pins:
        bu["boot_device"] = {"luks": {"tang": [{"url": p["url"], "thumbprint": p["thp"], "advertisement": p["adv"]} for p in pins],
                                      "threshold": int(c["unlock"]["threshold"]), "discard": True}}
        if unlock.forwarded(host):
            storage["disks"] = _sized_by_ignition()
    return bu


def render(host, role_script):
    return to_yaml(build_butane(host, role_script))


def to_ignition(tc, bu_path, ign_path):
    """butane --strict: an unknown key is an error, never a silent no-op."""
    tc.run(["butane", "--strict", "--pretty", "-o", ign_path, bu_path],
           mounts=[util.parent(bu_path), util.parent(ign_path)])
