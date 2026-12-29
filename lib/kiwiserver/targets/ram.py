"""coreos-ram: a master that lives in RAM only (docs/design/ram-master.md).

The Fedora CoreOS live ISO with the host's live Ignition: every boot starts from the image,
everything written stays in RAM, no disk is touched. The image holds no role. It carries its own
console password hash and the machine's SSH host key (signed by the fleet's SSH CA when there is one), so home
knows it is talking to this master. After every boot the master waits with SSH only, and home
pushes: `kiwi-server watch` sees a blank master and runs apply, which sends the role and puts
back what the fleet keeps of the master (the WireGuard identity, the Let's Encrypt state).
"""
import glob
import hashlib
import json
import os
import shlex
import subprocess
import time

from .. import baseline, remote, sshca, util
from ..util import KiwiError
from . import ROLE_DIR, ROLE_MARKER, ROLE_SCRIPT
from . import coreos as coreos_t

FROMRAM = "coreos.liveiso.fromram"
HOST_KEY = "/etc/ssh/ssh_host_ed25519_key"
SSHD_DROP_IN = "/etc/ssh/sshd_config.d/30-kiwi-ram.conf"
DEFAULT_STACK_DIR = "/home/user/docker"
# what the fleet keeps of a RAM master beside its WireGuard identity: a public site's
# certificates and ACME account (asking again is limited to a few a week)
KEPT = ("km-nginx/letsencrypt", "km-nginx/acme", "km-tang")     # km-tang: a ring here (away), its keys
KEEP_EVERY = 3600       # watch refreshes the fleet's copies of a running master this often


def settings(host):
    r = host.cfg.get("ram") or {}
    return {"copy_to_ram": bool(r.get("copy_to_ram")), "scratch_disk": str(r.get("scratch_disk") or "").strip()}


# ---- the scratch disk: room for the container images, nothing at rest -------------------
# The owner, 13 Dec 2026: crumble's 2 GB of RAM had no room for a newer Tor image ("no space left"), and its rented
# server has a disk nobody used. At every boot the disk is erased and opened with a key from /dev/urandom that only RAM
# holds (dm-crypt plain): the container images and podman's downloads go there. After a reboot, or to whoever takes
# the disk, it is noise, as RAM is. Secrets and the stack's files (/home/user/docker) stay in RAM.
SCRATCH_UNIT = "kiwi-scratch.service"
SCRATCH_SCRIPT_PATH = "/usr/local/libexec/kiwi-scratch"
SCRATCH_SCRIPT = r"""#!/bin/bash
# kiwi-server: the scratch disk of a RAM master (docs/design/ram-master.md). Erased at every boot.
set -eu
dev=%s
for _ in $(seq 1 30); do [ -b "$dev" ] && break; sleep 1; done
if [ ! -b "$dev" ]; then echo "kiwi-scratch: no $dev: the container images stay in RAM"; exit 0; fi
if lsblk -nro MOUNTPOINTS "$dev" | grep -q . || [ "$(lsblk -ndo TYPE "$dev")" != disk ] || [ "$(lsblk -ndo RO "$dev")" = 1 ]; then
    echo "kiwi-scratch: $dev is in use, read-only or no disk: left alone, the container images stay in RAM"; exit 0
fi
# what an earlier install left on it (crumble, 13 Dec 2026: a Debian's LVM, switched on at boot, held the disk): off
for vg in $(pvs --noheadings -o vg_name 2>/dev/null | sort -u); do
    if pvs --noheadings -o pv_name,vg_name 2>/dev/null | awk -v vg="$vg" '$2==vg {print $1}' | grep -q "^$dev"; then
        vgchange -an "$vg" >/dev/null 2>&1 || true
    fi
done
cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 --key-file /dev/urandom "$dev" kiwi-scratch
mkfs.xfs -q -f /dev/mapper/kiwi-scratch
mkdir -p /run/kiwi-scratch
mount -o noatime /dev/mapper/kiwi-scratch /run/kiwi-scratch
mkdir -p /run/kiwi-scratch/containers /run/kiwi-scratch/tmp /var/lib/containers
chmod 1777 /run/kiwi-scratch/tmp
mount --bind /run/kiwi-scratch/containers /var/lib/containers
mount --bind /run/kiwi-scratch/tmp /var/tmp
restorecon -R /var/lib/containers /var/tmp 2>/dev/null || true
echo "kiwi-scratch: $dev erased and encrypted with a key only RAM holds; the container images are there"
"""


def scratch_unit():
    return ("[Unit]\nDescription=kiwi-server: the scratch disk, erased and encrypted anew at every boot\n"
            "After=local-fs.target systemd-udev-settle.service\nBefore=podman.service podman.socket multi-user.target\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=%s\n[Install]\nWantedBy=multi-user.target\n"
            % SCRATCH_SCRIPT_PATH)


# ---- the machine's host key and each image's console password -------------------------

def key_dir(host):
    return host.fleet.resolve_path("secrets/ram/%s" % host.name)


def console_file(host, mid):
    return os.path.join(key_dir(host), "console-%s.json" % mid)


def consoles(host):
    for path in sorted(glob.glob(os.path.join(glob.escape(key_dir(host)), "console-*.json"))):
        try:
            yield path, json.loads(util.read_text(path))
        except FileNotFoundError:       # the previous image went away meanwhile
            pass


def temporary_console(host, mid, key):
    # Only the updater's temporary ISO has no other copy. A person may still have the media they made.
    path = console_file(host, mid)
    if os.path.isfile(path):
        record = json.loads(util.read_text(path))
        util.write_text(path, json.dumps(dict(record, temporary=key)), 0o600)


def retired(host, key):
    for path, record in consoles(host):
        if key and record.get("temporary") == key:
            os.unlink(path)


def host_key(host):
    """(private, public) of the machine's SSH host key, made once and kept in the fleet's
    secrets. A new one (delete the directory, build again) revokes every image built before."""
    d = key_dir(host)
    key = os.path.join(d, "ssh_host_ed25519_key")
    if not os.path.isfile(key):
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "%s host" % host.hostname, "-f", key],
                               capture_output=True, text=True)
        except FileNotFoundError:
            raise KiwiError("ssh-keygen is not installed")
        if r.returncode != 0:
            raise KiwiError("ssh-keygen: %s" % r.stderr.strip()[:300])
        util.say("%s: made its SSH host key in %s; every OS image of it carries the SSH host key" % (host.name, d))
    return util.read_text(key), util.read_text(key + ".pub").strip()


def pin(host, public, known_hosts):
    """The key on record for the machine's names and addresses: home knows the image at first contact."""
    names = remote.addresses(host)
    line = "%s %s" % (",".join(names), " ".join(public.split()[:2]))
    old = util.read_text(known_hosts).splitlines() if os.path.isfile(known_hosts) else []
    if line in old:
        return False
    if os.path.isfile(known_hosts):
        for n in names:     # whatever key an earlier install of the machine showed
            subprocess.run(["ssh-keygen", "-R", n, "-f", known_hosts], capture_output=True)
        old = util.read_text(known_hosts).splitlines()
        if os.path.isfile(known_hosts + ".old"):
            os.remove(known_hosts + ".old")
    os.makedirs(os.path.dirname(os.path.abspath(known_hosts)), exist_ok=True)
    util.write_text(known_hosts, "\n".join(old + [line]) + "\n", 0o600)
    return True


# ---- the image ------------------------------------------------------------------------

ISSUE = ("This master lives in RAM. After every boot it waits for its role:\n"
         "kiwi-server watch (or apply) at home sends it.\n\n")


def build_butane(host):
    """The live system's Ignition: the base system and the host key, nothing of the role."""
    from .. import export, iso as isomod
    co = host.cfg["coreos"]
    files, dirs, links, units = [], [], [], []
    f = coreos_t._file
    # Two builds of the same CoreOS release can both boot. Show which one this is even before login.
    host.ram_id = isomod.media_id()
    password = export.password()
    for path, record in list(consoles(host)):       # a render that no image was made from: its files are written over now
        if not record.get("version"):
            os.unlink(path)
    user = coreos_t.admin_user(host, util.sha512_crypt(password, host.ram_id))
    coreos_t.base_system(host, files, links)
    # Nothing in /etc survives a restart. Give systemd-sysctl the file at boot, even before home sends the role.
    files.append(f(baseline.SYSCTL_PATH, baseline.sysctl_text(host)))
    private, public = host_key(host)
    files += [f(HOST_KEY, private, mode=0o600), f(HOST_KEY + ".pub", public + "\n"),
              # this key and no other: the ones the image would make at every boot would be new each time
              f(SSHD_DROP_IN, "HostKey %s\n" % HOST_KEY)]
    if sshca.exists(host.fleet):
        cert = sshca.sign(host.fleet, public, "%s host" % host.hostname, [host.name] + sshca._addresses(host),
                          sshca.HOST_DAYS, host=True)
        files += [f(sshca.HOST_CERT, cert.strip() + "\n"), f(sshca.USER_CA, sshca.public(host.fleet) + "\n"),
                  f(sshca.DROP_IN, "HostCertificate %s\nTrustedUserCAKeys %s\n" % (sshca.HOST_CERT, sshca.USER_CA))]
    # logs in RAM, and not much of it: gone at every reboot
    files.append(f("/etc/systemd/journald.conf.d/50-kiwi-ram.conf", "[Journal]\nStorage=volatile\nRuntimeMaxUse=64M\n"))
    files.append(f("/etc/issue.d/50-kiwi-ram.issue", ISSUE + "Image %s. Find its console password in Logins.\n" % host.ram_id))
    dirs.append({"path": ROLE_DIR, "mode": 0o700})
    disk = settings(host)["scratch_disk"]
    if disk:
        files.append(f(SCRATCH_SCRIPT_PATH, SCRATCH_SCRIPT % shlex.quote(disk), mode=0o755))
        units.append({"name": SCRATCH_UNIT, "enabled": True, "contents": scratch_unit()})
    coreos_t.passthrough(co, files, dirs, units)
    util.write_text(console_file(host, host.ram_id), json.dumps({"id": host.ram_id, "user": user["name"], "password": password}), 0o600)
    return coreos_t.assemble(user, files, dirs, links, units)


def render(host):
    pin(host, host_key(host)[1], host.fleet.resolve_path("secrets/known_hosts"))
    return coreos_t.to_yaml(build_butane(host))


def live_kargs(host):
    co = host.cfg["coreos"]
    kargs = [FROMRAM] if settings(host)["copy_to_ram"] else []
    kargs += [str(k) for k in (co.get("kernel_arguments") or [])]
    if co.get("console"):
        kargs.append("console=%s" % co["console"])
    return kargs


def iso(tc, host, ign_path, out_iso, cache_dir):
    """The stock live ISO with this host's live Ignition: the whole system, no installer."""
    from .. import iso as isomod, renew
    base = isomod.fcos_base_iso(tc, host.cfg["coreos"]["stream"], cache_dir)
    if getattr(host, "ram_id", None):
        path = console_file(host, host.ram_id)
        stock = renew.STOCK.match(os.path.basename(base))
        record = dict(json.loads(util.read_text(path)), version=stock.group(1) if stock else os.path.basename(base))
        util.write_text(path, json.dumps(record), 0o600)
    argv = ["coreos-installer", "iso", "customize", "--live-ignition", ign_path]
    for k in live_kargs(host):
        argv += ["--live-karg-append", k]
    isomod.customized(tc, argv, base, out_iso, [util.parent(ign_path), util.parent(out_iso), cache_dir])     # it carries the host key
    return out_iso


# ---- what the fleet keeps of a running master --------------------------------------------

def stack_dir(host):
    return str((host.role_settings or {}).get("docker_dir") or DEFAULT_STACK_DIR)


def _kept_copy(host):
    return os.path.join(key_dir(host), "kept.tar")


def keep(host, tgt, runner=subprocess.run):
    """KEPT, as one tar, into the fleet's secrets when it changed. True when it did. A tar that fails (a file that could not be
    read) is a KiwiError, and the copy here stays as it was: part of it would have replaced all of it."""
    d = shlex.quote(stack_dir(host))
    script = ('cd %s 2>/dev/null || exit 0\nset --\nfor p in %s; do [ -d "$p" ] && set -- "$@" "$p"; done\n'
              '[ $# -gt 0 ] || exit 0\nexec tar -cf - --sort=name "$@"' % (d, " ".join(KEPT)))
    out = remote.run(tgt, script, runner=runner)
    path = _kept_copy(host)
    if not out or (os.path.isfile(path) and util.read_bytes(path) == out):
        return False
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    util.write_bytes(path, out, 0o600)
    return True


def put_back(host, tgt, runner=subprocess.run):
    """The fleet's copy onto a master that booted without it. True when it was put back."""
    path = _kept_copy(host)
    if not os.path.isfile(path):
        return False
    d = shlex.quote(stack_dir(host))
    # any of KEPT there: the master did not boot empty, and its live copy wins (the research of 13 Dec 2026: only the
    # first was asked, so a master without public names had its Tang keys unpacked over the live ones at every apply)
    script = ('cd %s 2>/dev/null && for p in %s; do [ -e "$p" ] && { echo present; exit 0; }; done\n'
              'mkdir -p %s && cd %s && tar -xf - && echo restored' % (d, " ".join(KEPT), d, d))
    out = remote.run(tgt, script, util.read_bytes(path), runner=runner)
    return b"restored" in out


# ---- home pushes -------------------------------------------------------------------------

# [/]: the pattern must not find this probe's own command line
STATE_PROBE = ("if [ -f %s ]; then echo ready; elif pgrep -f '[/]%s' >/dev/null; then echo busy; else echo blank; fi"
               % (ROLE_MARKER, ROLE_SCRIPT.lstrip("/")))


def state(tgt, runner=subprocess.run):
    """ready, busy (a role is running), blank (booted, nothing sent yet) or unreachable."""
    try:
        out = remote.run(tgt, STATE_PROBE, runner=runner).decode(errors="replace").strip()
    except KiwiError:
        return "unreachable"
    return out if out in ("ready", "busy", "blank") else "unreachable"


def _watch_record(fleet):
    return fleet.resolve_path("output/watch.json")


def _record(fleet):
    try:
        return json.loads(util.read_text(_watch_record(fleet)))
    except (OSError, ValueError):
        return {}


def keep_due(fleet, host, now=None):
    return (now if now is not None else time.time()) - _record(fleet).get(host, 0) >= KEEP_EVERY


def kept_now(fleet, host, now=None):
    rec = _record(fleet)
    rec[host] = int(now if now is not None else time.time())
    os.makedirs(os.path.dirname(_watch_record(fleet)), exist_ok=True)
    util.write_text(_watch_record(fleet), json.dumps(rec, sort_keys=True), 0o600)


def _unit(fleet_path):
    return "kiwi-watch-%s" % hashlib.sha256(fleet_path.encode()).hexdigest()[:10]


def watch_timer(fleet_path, on, systemctl=None):
    """A timer on this computer that runs `watch --once` every minute, or none."""
    from .. import backup
    systemctl = systemctl or backup._systemctl_user
    unit, d = _unit(fleet_path), backup._user_units()
    if not on:
        systemctl("disable", "--now", unit + ".timer")
        for ext in (".service", ".timer"):
            if os.path.isfile(os.path.join(d, unit + ext)):
                os.remove(os.path.join(d, unit + ext))
        systemctl("daemon-reload")
        util.say("nothing watches the RAM masters of %s any more" % fleet_path)
        return
    os.makedirs(d, exist_ok=True)
    util.write_bytes(os.path.join(d, unit + ".service"), (     # (the Flatpak: flatpak run, util.self_command)
        "[Unit]\nDescription=Kiwi Network: the role to a RAM master of %s that booted\n\n"
        "[Service]\nType=oneshot\nExecStart=%s\n" % (util.unit_text(fleet_path),
                                                      util.unit_command(util.self_command() + ["watch", fleet_path, "--once"]))).encode(), 0o644)
    util.write_bytes(os.path.join(d, unit + ".timer"), (
        "[Unit]\nDescription=Kiwi Network: watch the RAM masters of %s\n\n"
        "[Timer]\nOnBootSec=1min\nOnUnitInactiveSec=1min\n\n[Install]\nWantedBy=timers.target\n" % util.unit_text(fleet_path)).encode(), 0o644)
    systemctl("daemon-reload")
    r = systemctl("enable", "--now", unit + ".timer")
    if r.returncode != 0:
        raise KiwiError("the timer did not start: %s" % (r.stderr.strip().splitlines() or ["systemctl failed"])[-1])
    util.say("%s.timer checks the RAM masters of %s every minute while this controller is on; "
             "journalctl --user -u %s" % (unit, fleet_path, unit))


def problems(host):
    """What cannot work on this target, as validate errors."""
    c = host.cfg
    errs = []
    if not isinstance((c.get("ram") or {}).get("copy_to_ram"), bool):
        errs.append("ram.copy_to_ram must be true or false")
    disk = (c.get("ram") or {}).get("scratch_disk")
    if disk and not (isinstance(disk, str) and disk.startswith("/dev/") and " " not in disk):
        errs.append("ram.scratch_disk: a whole disk, as /dev/vda")
    if (c.get("unlock") or {}).get("rings"):
        errs.append("unlock.rings: a coreos-ram master has no disk to unlock")
    for k in ("luks", "boot_device"):
        if c["coreos"].get(k):
            errs.append("coreos.%s: a coreos-ram master touches no disk" % k)
    return errs
