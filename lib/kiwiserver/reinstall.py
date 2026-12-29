"""Install at a hosting provider that has no drive for a machine's own install media: its API reinstalls the server with one of its
stock Linux systems and a start configuration (user data), and from there the machine's own ISO starts in RAM and installs as it
does at netcup. Design: docs/design/provider-install.md.

The company reads the start configuration, so nothing secret is in it: a public SSH key made for this install, and a number. With
the number the server proves its SSH host key at the first login (HMAC). Nothing goes there before the proof fits, and from then on
only that host key counts. The installed system does the same with a number of its own, which only its install media have."""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shlex
import subprocess
import tempfile
import time

from . import remote, targets as systems, thin, util
from .util import KiwiError

PROOF = "/run/kiwi-proof"
NUMBER = "/etc/kiwi-server/first-login"
UNIT = "kiwi-first-login.service"
START_WAIT = 900            # until the temporary system answers over SSH (a rebuild takes minutes, and cloud-init runs last)
RAM_WAIT = 2400             # until the installer has switched the server off
SYSTEM_WAIT = 1200          # until the installed system answers
MEMORY_MIB = 3400           # encrypting a CoreOS root copies it into memory at the first boot (iso.TPM_CHECK_SCRIPT has the same)

# One line per SSH host key: its type, and HMAC-SHA256(the number, "TYPE KEY"). No Python on CoreOS, OpenSSL everywhere.
PROOF_SH = r"""prove() {
    local f type key rest
    for f in /etc/ssh/ssh_host_*_key.pub; do
        read -r type key rest < "$f" || continue
        printf '%s %s\n' "$type" "$(printf '%s %s' "$type" "$key" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" | sed 's/.*= *//')"
    done > @PROOF@.new && chmod 0644 @PROOF@.new && mv @PROOF@.new @PROOF@
}
""".replace("@PROOF@", PROOF)

START_SH = r"""#!/bin/bash
# Kiwi Server: this system only starts the installer of the machine, which erases it.
umask 077
@PROOF_SH@
mkdir -p /root/.ssh /etc/ssh/sshd_config.d
printf '%s\n' @PUBLIC@ > /root/.ssh/authorized_keys
printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/00-kiwi.conf
chmod 0644 /etc/ssh/sshd_config.d/00-kiwi.conf
command -v restorecon >/dev/null && restorecon -R /root/.ssh /etc/ssh/sshd_config.d
# a stock system can give root a password that has to be changed first, and then lets no key in either
usermod -p '*' root; chage -E -1 -M -1 -I -1 -d "$(date +%F)" root
if ! command -v kexec >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    for i in 1 2 3 4 5; do apt-get -q -o DPkg::Lock::Timeout=300 update && apt-get -y -q -o DPkg::Lock::Timeout=300 install kexec-tools openssl && break; sleep 10; done
fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd
prove @NUMBER@
"""


def start_script(public, number):
    """What the temporary system runs once, as root."""
    return START_SH.replace("@PROOF_SH@", PROOF_SH).replace("@PUBLIC@", shlex.quote(public)).replace("@NUMBER@", number)


def start_config(public, number):
    """{form: text}: cloud-init runs a script as it is; CoreOS gets it as a unit, in Ignition. A plug-in takes the one its system reads."""
    script = start_script(public, number)
    unit = ("[Unit]\nAfter=sshd.service sshd-keygen.target network-online.target\nWants=network-online.target\n[Service]\nType=oneshot\n"
            "RemainAfterExit=yes\nExecStart=/bin/bash /etc/kiwi-start\n[Install]\nWantedBy=multi-user.target\n")
    ignition = {"ignition": {"version": "3.4.0"},
                "storage": {"files": [{"path": "/etc/kiwi-start", "mode": 0o700, "contents": {
                    "source": "data:;base64," + base64.b64encode(script.encode()).decode()}}]},
                # (its own update restarted it in the middle of an install: the lab, 29 Dec 2026)
                "systemd": {"units": [{"name": "kiwi-start.service", "enabled": True, "contents": unit}, {"name": "zincati.service", "mask": True}]}}
    return {"cloud-init": script, "ignition": json.dumps(ignition), "public": public}


def number():
    return secrets.token_hex(32)


def sealed(num, kind, key):
    return hmac.new(bytes.fromhex(num), ("%s %s" % (kind, key)).encode(), hashlib.sha256).hexdigest()


# ---- the installed system's own number ----
def number_path(host, media=False):
    """`media`: the one on its newest install media. Without: the one of the system that was just installed, until its first login."""
    return host.fleet.resolve_path("secrets/first-login/" + host.name + (".media" if media else ""))


def number_of(host, media=False):
    try:
        said = util.read_text(number_path(host, media)).strip()
    except (OSError, ValueError):
        return ""
    return said if re.fullmatch(r"[0-9a-f]{64}", said) else ""


def make_number(host):
    """The one for its install media, the same until they are used: they can be rendered again without an install. Never one of an
    install before, which may lie on a disk of the company's."""
    num = number_of(host, media=True)
    if not num:
        num = number()
        util.write_text(number_path(host, media=True), num + "\n", 0o600)
    return num


def expect(host):
    """The installer is done: from now on nothing goes to this machine before it has proven its host key. Media that only wait for a
    later install ask that of nobody: the machine that runs has not got their number."""
    num = number_of(host, media=True)
    if not num:
        raise KiwiError("%s: the number for its first login is gone. Make its install media again and install it again." % host.name)
    os.replace(number_path(host, media=True), number_path(host))


def first_login_files(num):
    """({path: (text, mode)}, unit) in the installed system: it proves its host keys until the first login takes this away."""
    script = "#!/bin/bash\n%sprove \"$(cat %s)\"\n" % (PROOF_SH, NUMBER)
    unit = {"name": UNIT, "enabled": True, "contents":
            "[Unit]\nDescription=Kiwi: proof of the SSH host keys for the first login\nConditionPathExists=%s\nAfter=sshd-keygen.target\n"
            "Before=sshd.service\n[Service]\nType=oneshot\nExecStart=/bin/bash /etc/kiwi-server/first-login.sh\n"
            "[Install]\nWantedBy=multi-user.target\n" % NUMBER}
    return {NUMBER: (num + "\n", 0o600), "/etc/kiwi-server/first-login.sh": (script, 0o700)}, unit


# ---- SSH ----
class NotYet(KiwiError):
    """No answer so far."""


class NoAddress(KiwiError):
    """The provider names no public address (yet)."""


class WrongKey(KiwiError):
    """Something answered that is not this server."""


def _ssh(opts, tgt, command, stdin=None, timeout=60, **kw):
    argv = ["ssh"] + list(opts) + [tgt, command]
    return subprocess.run(argv, stdin=stdin if stdin is not None else subprocess.DEVNULL, capture_output=True, timeout=timeout, **kw)


def proven(address, user, num, login, work, name="the server"):
    """The line for known_hosts of the server that answers at `address`, once its host key is proven. The first connection takes any
    host key and only reads: a wrong server learns a public key and nothing else."""
    seen = os.path.join(work, "seen")
    if os.path.exists(seen):
        os.remove(seen)
    opts = ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=%s" % seen, "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UpdateHostKeys=no", "-o", "HashKnownHosts=no", "-o", "HostKeyAlias=first-login", "-o", "ForwardAgent=no"] + list(login)
    try:
        r = _ssh(opts, "%s@%s" % (user, address), "cat " + PROOF)
    except subprocess.TimeoutExpired:
        raise NotYet("%s does not answer over SSH." % name) from None
    if r.returncode != 0:
        raise NotYet("%s does not let Kiwi in over SSH yet." % name)
    keys = [ln.split()[1:3] for ln in (util.read_text(seen).splitlines() if os.path.isfile(seen) else []) if ln.startswith("first-login ")]
    said = dict(ln.split() for ln in r.stdout.decode(errors="replace").splitlines() if len(ln.split()) == 2)
    if len(keys) != 1 or not hmac.compare_digest(said.get(keys[0][0], ""), sealed(num, *keys[0])):
        raise WrongKey("What answers at %s is not %s: its SSH host key is not proven. Nothing was sent to it." % (address, name))
    return "%s %s" % tuple(keys[0])


def wait_proven(address, user, num, login, work, seconds, name, sleep=time.sleep, clock=time.monotonic):
    """(the address, its line for known_hosts). A server that is being installed can answer with the system before: a wrong key counts
    only when it stays. `address()`: the provider can give it another one with another system."""
    until, last = clock() + seconds, None
    while True:
        try:
            at = address()
            return at, proven(at, user, num, login, work, name)
        except (NotYet, WrongKey, NoAddress) as e:
            last = e
        if clock() > until:
            raise last
        sleep(10)


def pin(path, address, key, port=22):
    """This host key and no other for that address, from now on."""
    names = [address] + (["[%s]:%d" % (address, port)] if port != 22 else [])
    old = util.read_text(path).splitlines() if os.path.isfile(path) else []
    lines = [ln for ln in old if not set(names) & set((ln.split(None, 1) or [""])[0].split(","))]
    util.write_text(path, "\n".join(lines + ["%s %s" % (n, key) for n in names]) + "\n", 0o600)


# ---- the temporary system ----
LOOK_SH = r"""
echo "arch $(uname -m)"
echo "memory $(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
lsblk -bdnrpo NAME,TYPE,SIZE,RO | awk '$2 == "disk" && $3 > 1073741824 && $4 == 0 { print "disk " $1 " " $3 }'
echo "free $(df -Pm /var/tmp | awk 'NR == 2 { print $4 }')"
command -v kexec >/dev/null && echo kexec yes
ip -4 -o addr show scope global | grep -q ' dynamic' && echo dhcp yes
ip -4 -o addr show scope global | awk '{ print "address " $4 }' | head -n 1
ip -4 route show default | awk '{ print "gateway " $3 }' | head -n 1
true
"""


def looked(text):
    out = {"disks": []}
    for ln in text.splitlines():
        w = ln.split()
        if w[:1] == ["disk"] and len(w) == 3:
            out["disks"].append(w[1])
        elif len(w) == 2:
            out[w[0]] = w[1]
    return out


def fits(host, there, mib):
    """Everything that would stop the installer in RAM, where nobody sees it: said now, while Kiwi still has a login."""
    arch = str(host.cfg.get("arch") or "x86_64")
    if there.get("arch") != {"amd64": "x86_64", "arm64": "aarch64"}.get(arch, arch):
        raise KiwiError("%s: the server has a %s processor, and its install media are for %s." % (host.name, there.get("arch"), arch))
    if int(there.get("memory") or 0) < MEMORY_MIB:
        raise KiwiError("%s: the server has %s MB of memory. The install needs 4 GB, because CoreOS encrypts its disk in memory."
                        % (host.name, there.get("memory")))
    disk, disks = str(host.cfg.get("disk") or "auto"), there["disks"]
    if disk == "auto" and len(disks) != 1:
        raise KiwiError("%s: the server has %d disks (%s). Set the disk for it in its settings." % (host.name, len(disks), ", ".join(disks)))
    if disk != "auto" and not disk.startswith("/dev/disk/") and disk not in disks:
        raise KiwiError("%s: its settings say disk %s, and the server has %s." % (host.name, disk, ", ".join(disks)))
    if there.get("kexec") != "yes":
        raise KiwiError("%s: the temporary system could not fetch the program that starts the installer (kexec-tools)." % host.name)
    if int(there.get("free") or 0) < 2 * mib + 200:
        raise KiwiError("%s: the server has %s MB free, and its install media need %d MB." % (host.name, there.get("free"), 2 * mib + 200))
    if (host.cfg.get("network") or {}).get("dhcp", True) and there.get("dhcp") != "yes":
        raise KiwiError("%s: the server gets no address over DHCP. Set its static address %s and the gateway %s in its settings."
                        % (host.name, there.get("address"), there.get("gateway")))


# Arguments: the sum. The ISO's own kernel, initrd, Ignition and root image, with the arguments its boot menu has. The root image goes
# into the initrd, so nothing is read from the disk any more once the installer runs.
RUN_SH = r"""set -eu
iso=/var/tmp/kiwi.iso; m=/run/kiwi-iso; initrd=/var/tmp/kiwi-initrd
printf '%s  %s\n' "$1" "$iso" | sha256sum -c --status || { echo "the install media did not arrive whole" >&2; exit 4; }
mkdir -p "$m"; mountpoint -q "$m" || mount -o loop,ro "$iso" "$m"
line=$(grep -h -m1 -E '^[[:space:]]*linux[[:space:]]' "$m/EFI/fedora/grub.cfg")
read -r -a words <<< "$line"
args=
for w in "${words[@]:2}"; do case $w in coreos.liveiso=*|\#*) ;; *) args+=" $w" ;; esac; done
p=$m/images
cat "$p/pxeboot/initrd.img" "$p/ignition.img" "$p/pxeboot/rootfs.img" > "$initrd"
umask 077
kexec -s -l "$p/pxeboot/vmlinuz" --initrd="$initrd" --command-line="${args# }" 2>/dev/null ||
    kexec -l "$p/pxeboot/vmlinuz" --initrd="$initrd" --command-line="${args# }"
sync
systemd-run --quiet --on-active=3 systemctl kexec
echo started
"""


def _copy(opts, tgt, iso_path, tries=3):
    size = thin.size(iso_path)
    for n in range(tries):
        with thin.open_media(iso_path) as f:
            proc = subprocess.Popen(["ssh"] + opts + [tgt, "umask 077; cat > /var/tmp/kiwi.iso; stat -c %s /var/tmp/kiwi.iso"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            try:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    proc.stdin.write(chunk)
                proc.stdin.close()
                if proc.stdout.read().split() == [str(size).encode()] and proc.wait() == 0:
                    return
            except OSError:         # the connection ended in the middle
                pass
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                proc.stdout.close()
        if n + 1 < tries:
            time.sleep(10)
    raise KiwiError("The install media did not reach the server: the SSH connection broke off %d times." % tries)


def refuse(host, client):
    """What cannot be installed this way, before anything is asked or erased."""
    if systems.get(host.target).IN_RAM:
        raise KiwiError("%s: a master in RAM needs its OS image at every boot, and %s has no drive for it. Choose CoreOS or uCore."
                        % (host.name, client.name))
    if systems.get(host.target).MEDIA != "ignition":
        raise KiwiError("%s: Kiwi installs CoreOS and uCore at %s, not yet Debian. Set its operating system to CoreOS or uCore."
                        % (host.name, client.name))


def reachable(server, client):
    """The public address to log in at: IPv4 first, a private one never (a stand-in of the API has a lab's own)."""
    out = []
    for a in server.get("addresses") or []:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if ip.is_global or getattr(client, "base", None):
            out.append((ip.version, a))
    if not out:
        raise NoAddress("Server %s has no public IP address to log in at." % server.get("id"))
    return sorted(out, key=lambda x: x[0])[0][1]


def start(client, host, server, iso_path, sha256, say, check, check_provider, at):
    """The server the person picked, erased with a stock system of the provider, then its own installer in RAM on it. `at` says how
    far it came: {} nothing asked for yet, erased: False while the provider has not confirmed it."""
    sid = server["id"]
    with tempfile.TemporaryDirectory(prefix="kiwi-install-", dir=util.ram_dir()) as work:
        key = util.ssh_key(os.path.join(work, "login"), "kiwi-install")
        public = " ".join(util.read_text(key + ".pub").split()[:2])
        num = number()
        check_provider()
        check()                 # a sync can arrive until the moment before
        say("erasing the server: %s puts a temporary system on it" % client.name)
        at["erased"] = False
        client.reinstall(sid, start_config(public, num))
        at["erased"] = True
        login = list(remote.SSH_OPTS) + remote.jump_opts() + ["-i", key, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"]
        say("waiting until it answers over SSH")
        try:
            address, proof = wait_proven(lambda: reachable(client.server(sid), client), "root", num, login, work, START_WAIT, "server %s" % sid)
        except NotYet as e:
            raise KiwiError("%s Is port 22 open for it in the firewall at %s?" % (e, client.name)) from e
        known = os.path.join(work, "known_hosts")
        pin(known, address, proof)
        opts = ["-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=%s" % known, "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no"] + login
        tgt = "root@" + address
        mib = thin.size(iso_path) >> 20
        r = _ssh(opts, tgt, LOOK_SH)
        if r.returncode != 0:
            raise KiwiError("Server %s stopped answering over SSH." % sid)
        fits(host, looked(r.stdout.decode(errors="replace")), mib)
        say("its SSH host key is proven: copying the install media (%d MB)" % mib)
        _copy(opts, tgt, iso_path)
        check()
        say("starting the installer from RAM")
        r = _ssh(opts, tgt, "bash -s -- " + sha256, stdin=_text(RUN_SH, work), timeout=600)
        if r.returncode != 0 or b"started" not in r.stdout:
            raise KiwiError("The installer did not start on server %s: %s" % (sid, (r.stderr.decode(errors="replace").strip().splitlines()
                                                                                   or ["no reason given"])[-1][:200]))


def _text(text, work):
    path = os.path.join(work, "run.sh")
    util.write_text(path, text, 0o600)
    return open(path, "rb")


def left(client, sid, sure=True):
    """After a failure: what is there, and that it costs money."""
    return (("Server %s at %s is erased and runs a temporary system." if sure else
             "Server %s at %s may be erased already and run a temporary system.") % (sid, client.name) +
            " It costs money until you delete it there. Install again starts from the beginning.")


def install(client, host, server, iso_path, sha256, say, check=lambda: None, check_provider=lambda restore=None: None,
            sleep=time.sleep, clock=time.monotonic):
    """The whole install, as install.install does it with a drive. The caller has recorded it already."""
    sid, at = server["id"], {}
    try:
        start(client, host, server, iso_path, sha256, say, check, check_provider, at)
        until = clock() + RAM_WAIT
        while client.state(sid) != "off":
            if clock() > until:
                raise KiwiError("The installer did not switch the server off within %d minutes. Its console at %s shows why."
                                % (RAM_WAIT / 60, client.name))
            sleep(15)
        say("installed: starting it from its disk")
        expect(host)
        client.power(sid, True)
    except (KiwiError, OSError, KeyboardInterrupt, subprocess.SubprocessError):
        if at:
            util.warn("%s: %s" % (host.name, left(client, sid, at.get("erased"))))
        raise


def first_login(host, address, seconds=0, sleep=time.sleep, clock=time.monotonic):
    """The installed system's host key onto record before anything of the network goes there. Its address (`address()` asks for it);
    "" when this machine has no number."""
    num = number_of(host)
    if not num or not remote.KNOWN_HOSTS:
        return ""
    ssh = list(remote.ssh_opts())
    with tempfile.TemporaryDirectory(prefix="kiwi-install-", dir=util.ram_dir()) as work:
        at, key = wait_proven(address, host.admin["user"], num, ssh, work, seconds, host.name, sleep, clock)
    pin(remote.KNOWN_HOSTS, at, key, remote.ssh_port(host))
    os.remove(number_path(host))
    return at
