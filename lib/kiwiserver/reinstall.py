"""Install at a hosting provider that has no drive for a machine's own install media: its API reinstalls the server with one of its
stock Linux systems and a start configuration (user data), and from there the machine's own ISO starts in RAM and installs as it
does at netcup. Design: docs/design/provider-install.md.

The company reads the start configuration, so nothing secret is in it: a public SSH key made for this install, and a number. With
the number the server proves its SSH host key at the first login (HMAC). Nothing goes there before the proof fits, and from then on
only that host key counts. The installed system does the same with a number of its own, which only its install media have.

The record of such an install (secrets/first-login/NAME) says what its media carried and how far it is, from the moment before the
server is erased until the first apply has cleaned up. That machine is dealt with by its record, not by today's settings."""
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

from . import fleetstate, providers, remote, targets as systems, thin, util
from .util import KiwiError

PROOF = "/run/kiwi-proof"
NUMBER = "/etc/kiwi-server/first-login"
UNIT = "kiwi-first-login.service"
START_WAIT = 900            # until the temporary system answers over SSH (a rebuild takes minutes, and cloud-init runs last)
RAM_WAIT = 2400             # until the installer has switched the server off
SYSTEM_WAIT = 1200          # until the installed system answers
MEMORY_MIB = 3400           # encrypting a CoreOS root copies it into memory at the first boot (iso.TPM_CHECK_SCRIPT has the same)
MEMORY_SOLD = 3500          # ...as the companies count it: the system itself sees a little less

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


# ---- the installed system's own number, and the record of its install ----
def _path(host, media=False):
    """`media`: the number on its newest install media. Without: the record of the install that was started."""
    return host.fleet.resolve_path("secrets/first-login/" + host.name + (".media" if media else ""))


def _number(said):
    return said if re.fullmatch(r"[0-9a-f]{64}", str(said)) else ""


def media_number(host):
    try:
        return _number(util.read_text(_path(host, media=True)).strip())
    except (OSError, ValueError):
        return ""


def make_number(host):
    """The one for its install media, the same until they are used: they can be rendered again without an install. Never one of an
    install before, which may lie on a disk of the company's."""
    num = media_number(host)
    if not num or num == peek(host).get("number"):
        num = number()
        util.write_text(_path(host, media=True), num + "\n", 0o600)
    return num


def _mark(*what):
    return hashlib.sha256("\n".join(map(str, what)).encode()).hexdigest()[:12]


def carries(host):
    """What the install media of such a machine have to agree on with the settings (install.matches), nothing secret; {} for every
    other machine. Media whose number or one-time password is gone are made again before anything is erased."""
    from . import luks
    if systems.get(host.target).MEDIA != "ignition" or not providers.reinstalls(host.provider()):
        return {}
    num, once = media_number(host), luks.opens_itself_once(host) and luks.one_time_key(host)
    return {"number": num and _mark(num), "once": _mark(once) if once else once, "on_done": on_done(host),
            "login": _mark(host.admin["user"], *host.ssh_keys()), "network": _mark(json.dumps(host.static_network(), sort_keys=True))}


def on_done(host):
    return str((host.cfg.get("install") or {}).get("on_done") or "poweroff")


ERASING, ERASED, INSTALLED, PROVEN = "erasing", "erased", "installed", "proven"


class NotProven(KiwiError):
    """Nothing is sent to it before its SSH host key is proven, or when nobody can tell any more."""


def record(host):
    """The record of an install that is not set up yet; {} for every other machine. One that is gone or cannot be read stops with a
    sentence: the machine that answers may be anybody's."""
    if not getattr(getattr(host, "fleet", None), "dir", None):
        return {}
    why, path = "cannot be read", _path(host)
    try:
        rec = json.loads(util.read_text(path))
        if (isinstance(rec, dict) and _number(rec.get("number")) and isinstance(rec.get("once"), bool) and isinstance(rec.get("server"), str)
                and rec.get("stage") in (ERASING, ERASED, INSTALLED, PROVEN) and (rec["stage"] != PROVEN or rec.get("keys"))):
            return rec
    except (FileNotFoundError, NotADirectoryError):
        if not providers.reinstalls(host.provider()) or not any(
                r.get("first") and r.get("name") == host.name for r in _installs(fleetstate.read(host.fleet.dir))):
            return {}
        why = "is gone"
    except (OSError, ValueError):
        pass
    raise NotProven("%s: the record of its install %s (%s). Without it Kiwi cannot tell whether that machine answers, so nothing is sent there. "
                    "Install it again." % (host.name, why, path))


def peek(host):
    """For words and lists: {} too where record() stops."""
    try:
        return record(host)
    except KiwiError:
        return {}


def guard(host):
    """Before anything goes to this machine (remote.target)."""
    rec = record(host)
    if rec and rec["stage"] != PROVEN:
        raise NotProven("The install of %s is not finished: its SSH host key is not proven yet, so nothing is sent there. Set up proves it first."
                        % host.name)


def _installs(state):
    return (state.get("server_installs") or {}).values()


def _save(host, rec, **more):
    rec.update(more)
    util.write_text(_path(host), json.dumps(rec, sort_keys=True) + "\n", 0o600)


def begin(host, server_key, once, noted=lambda: None):
    """Right before the server is erased. `noted` keeps in the network's state that there is a record. When it fails, nothing changed."""
    num, before = media_number(host), {p: util.read_text(p) for p in (_path(host), _path(host, media=True)) if os.path.isfile(p)}
    if not num:
        raise KiwiError("%s: the number for its first login is gone. Make its install media again. Nothing was erased." % host.name)
    try:
        _save(host, {}, number=num, once=bool(once), server=server_key, stage=ERASING)
        os.remove(_path(host, media=True))
        noted()
    except BaseException:
        if _path(host) not in before and os.path.isfile(_path(host)):
            os.remove(_path(host))
        for p, text in before.items():
            util.write_text(p, text, 0o600)
        raise


def _seen(host, over=False):
    """In the network's state: this install was seen to finish. `over`: nothing of it is left to do."""
    def note(state):
        for r in _installs(state):
            if r.get("name") == host.name and r.get("first"):
                r["pending"] = False
                for k in ("finished", "fallback", "replaces", "tried") + (("first",) if over else ()):
                    r.pop(k, None)
    fleetstate.change(host.fleet.dir, note)


def forget(host):
    _seen(host, over=True)          # (before the record: a state that knows of one that is gone stops everything)
    if os.path.isfile(_path(host)):
        os.remove(_path(host))


def finish(host, tgt):
    """In its first apply, once its disk has the password that stays: what the install left behind goes, and it is a machine as every
    other from then on. Cut off anywhere, the next apply does it."""
    from . import luks
    if record(host):
        luks.forget_boot_key(host, tgt)
        forget(host)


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


def proven(address, user, nums, login, work, name="the server"):
    """(the number it has, its host keys) of the server that answers at `address`, once its host key is proven with one of `nums`. The
    first connection takes any host key and only reads: a wrong server learns a public key and nothing else. All its proven keys are
    taken: with one of them on record, ssh takes another server's key of another type as a new one."""
    seen = os.path.join(work, "seen")
    if os.path.exists(seen):
        os.remove(seen)
    opts = ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=%s" % seen, "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UpdateHostKeys=no", "-o", "HashKnownHosts=no", "-o", "HostKeyAlias=first-login", "-o", "ForwardAgent=no"] + list(login)
    try:
        r = _ssh(opts, "%s@%s" % (user, address), "cat %s /etc/ssh/ssh_host_*_key.pub" % PROOF)
    except subprocess.TimeoutExpired:
        raise NotYet("%s does not answer over SSH." % name) from None
    if r.returncode != 0:
        raise NotYet("%s does not let Kiwi in over SSH yet." % name)
    shown = [tuple(ln.split()[1:3]) for ln in (util.read_text(seen).splitlines() if os.path.isfile(seen) else []) if ln.startswith("first-login ")]
    words = [ln.split() for ln in r.stdout.decode(errors="replace").splitlines()]
    said = {w[0]: w[1] for w in words if len(w) == 2 and re.fullmatch(r"[0-9a-f]{64}", w[1])}
    keys = [tuple(w[:2]) for w in words if len(w) >= 2 and w[1].startswith("AAAA")]
    for num in nums:
        good = [k for k in dict.fromkeys(shown + keys) if hmac.compare_digest(said.get(k[0], ""), sealed(num, *k))]
        if len(shown) == 1 and shown[0] in good:
            return num, ["%s %s" % k for k in good]
    raise WrongKey("What answers at %s is not %s: its SSH host key is not proven. Nothing was sent to it." % (address, name))


def wait_proven(address, user, nums, login, work, seconds, name, sleep=time.sleep, clock=time.monotonic):
    """(the address, the number it has, its host keys). A server that is being installed can answer with the system before: a wrong key
    counts only when it stays. `address()`: the provider can give it another one with another system."""
    until, last = clock() + seconds, None
    while True:
        try:
            at = address()
            return (at,) + proven(at, user, nums, login, work, name)
        except (NotYet, WrongKey, NoAddress) as e:
            last = e
        if clock() > until:
            raise last
        sleep(10)


def pin(path, addresses, keys, port=22):
    """These host keys and no others for those addresses, from now on."""
    names = [n for a in dict.fromkeys(addresses) for n in [a] + (["[%s]:%d" % (a, port)] if port != 22 else [])]
    with remote.writing(path):
        old = util.read_text(path).splitlines() if os.path.isfile(path) else []
        lines = [ln for ln in old if not set(names) & set((ln.split(None, 1) or [""])[0].split(","))]
        util.write_text(path, "\n".join(lines + ["%s %s" % (n, k) for n in names for k in keys]) + "\n", 0o600)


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


def _count(said):
    return int(said) if str(said).isdecimal() else 0


ALSO = "Nothing was erased."


def ready(host, client, server):
    """The one list of what has to hold before the server is erased: asked by `next` before its question, by the install, and on the
    company's newest answer right before the erase. What only a system on the server can say comes after (fits)."""
    refuse(host, client)
    sid, called = server["id"], "%s: server %s at %s" % (host.name, server["id"], client.name)
    if server.get("arch") not in (None, "AMD64"):
        raise KiwiError("%s has no x86-64 processor (%s), and Kiwi's install media are for that. Take another server. %s"
                        % (called, server["arch"], ALSO))
    if 0 < (server.get("memory_mb") or 0) < MEMORY_SOLD:
        raise KiwiError("%s has %d MB of memory, and the install needs 4 GB: it runs in memory. %s" % (called, server["memory_mb"], ALSO))
    try:
        at = reachable(server, client)
    except NoAddress as e:
        raise KiwiError("%s: %s Kiwi installs over SSH. %s" % (host.name, e, ALSO)) from None
    if on_done(host) != "poweroff":
        raise KiwiError("%s: Kiwi waits until the installer has switched the server off, and install.on_done says %s. Set it to poweroff. %s"
                        % (host.name, on_done(host), ALSO))
    if not host.ssh_keys():
        raise KiwiError("%s: its admin user has no SSH key (admin.ssh_keys), and Kiwi sets it up over SSH. %s" % (host.name, ALSO))
    disks = [str(d.get("name")) for d in server.get("disks") or []]
    if str(host.cfg.get("disk") or "auto") == "auto" and len(disks) > 1:
        raise KiwiError("%s has %d disks (%s). Set the disk for the system in the settings of %s. %s"
                        % (called, len(disks), ", ".join(disks), host.name, ALSO))
    net, own = server.get("network"), host.static_network()
    if net and (not own or own["address"] != net["address"] or own["gateway"] != net["gateway"]):
        raise KiwiError("%s has the address %s and the gateway %s, and no DHCP. The settings of %s say %s. %s" % (
            called, net["address"], net["gateway"], host.name,
            "%s and %s" % (own["address"], own["gateway"]) if own else "DHCP", ALSO))
    client.reinstall_ready(sid)
    return at


def fits(host, there, mib):
    """What only a system on the server can say, and what would stop the installer in RAM, where nobody sees it."""
    if there.get("arch") != "x86_64":
        raise KiwiError("%s: the server has a %s processor, and its install media are for x86_64." % (host.name, there.get("arch")))
    if _count(there.get("memory")) < MEMORY_MIB:
        raise KiwiError("%s: the server has %s MB of memory. The install needs 4 GB, because CoreOS encrypts its disk in memory."
                        % (host.name, there.get("memory")))
    disk, disks = str(host.cfg.get("disk") or "auto"), there["disks"]
    if disk == "auto" and len(disks) != 1:
        raise KiwiError("%s: the server has %d disks (%s). Set the disk for it in its settings." % (host.name, len(disks), ", ".join(disks)))
    if disk != "auto" and not disk.startswith("/dev/disk/") and disk not in disks:
        raise KiwiError("%s: its settings say disk %s, and the server has %s." % (host.name, disk, ", ".join(disks)))
    if there.get("kexec") != "yes":
        raise KiwiError("%s: the temporary system could not fetch the program that starts the installer (kexec-tools)." % host.name)
    if _count(there.get("free")) < 2 * mib + 200:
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
umask 077       # the initrd has the machine's Ignition in it, and that the one-time LUKS password
rm -f "$initrd"; cat "$p/pxeboot/initrd.img" "$p/ignition.img" "$p/pxeboot/rootfs.img" > "$initrd"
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


def start(client, host, server, iso_path, sha256, say, check, check_provider, begun, at, release):
    """The server the person picked, erased with a stock system of the provider, then its own installer in RAM on it. `begun` writes
    the record of the install. `at` says how far it came: {} nothing asked for yet, else {stage: …, made: what costs money besides}."""
    sid = server["id"]
    with tempfile.TemporaryDirectory(prefix="kiwi-install-", dir=util.ram_dir()) as work:
        key = util.ssh_key(os.path.join(work, "login"), "kiwi-install")
        public = " ".join(util.read_text(key + ".pub").split()[:2])
        num = number()
        check_provider()
        check()                 # a sync can arrive until the moment before
        begun()
        at["stage"] = ERASING
        say("erasing the server: %s puts a temporary system on it" % client.name)

        def made(what):
            at["made"] = what
            _save(host, record(host), made=what)
        client.reinstall(sid, start_config(public, num), made)
        at.pop("made", None)
        at["stage"] = ERASED
        _save(host, {k: v for k, v in record(host).items() if k != "made"}, stage=ERASED)
        login = list(remote.SSH_OPTS) + remote.jump_opts() + ["-i", key, "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"]
        say("waiting until it answers over SSH")
        try:
            address, _num, keys = wait_proven(lambda: reachable(client.server(sid), client), "root", [num], login, work, START_WAIT, "server %s" % sid)
        except NotYet as e:
            raise KiwiError("%s Is port 22 open for it in the firewall at %s?" % (e, client.name)) from e
        known = os.path.join(work, "known_hosts")
        pin(known, [address], keys)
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
        release()
        say("starting the installer from RAM")
        run = os.path.join(work, "run.sh")
        util.write_text(run, RUN_SH, 0o600)
        with open(run, "rb") as f:
            r = _ssh(opts, tgt, "bash -s -- " + shlex.quote(sha256), stdin=f, timeout=600)
        if r.returncode != 0 or b"started" not in r.stdout:
            raise KiwiError("The installer did not start on server %s: %s" % (sid, (r.stderr.decode(errors="replace").strip().splitlines()
                                                                                   or ["no reason given"])[-1][:200]))


LEFT = {ERASING: "may be erased already and run a temporary system.", ERASED: "is erased and runs a temporary system.",
        INSTALLED: "is installed, and its SSH host key is not proven yet."}


def left(client, sid, at):
    """After a failure: what is there, and that it costs money."""
    return ("Server %s at %s %s It costs money until you delete it there. " % (sid, client.name, LEFT[at["stage"]]) + (
        "The new %s may be left over from this install and costs money too. " % at["made"] if at.get("made") else "") +
        ("Set up tries again and erases nothing." if at["stage"] == INSTALLED else "Install again starts from the beginning."))


def install(client, host, server, iso_path, sha256, say, begun, check=lambda: None, check_provider=lambda restore=None: None,
            sleep=time.sleep, clock=time.monotonic, release=lambda: None):
    """The whole install, until the installed system has proven its SSH host key: its address."""
    sid, at = server["id"], {}
    try:
        start(client, host, server, iso_path, sha256, say, check, check_provider, begun, at, release)
        until = clock() + RAM_WAIT
        while client.state(sid) != "off":
            if clock() > until:
                raise KiwiError("The installer did not switch the server off within %d minutes. Its console at %s shows why."
                                % (RAM_WAIT / 60, client.name))
            sleep(15)
        say("installed: starting it from its disk")
        at["stage"] = INSTALLED
        _save(host, record(host), stage=INSTALLED)
        client.power(sid, True)
        say("waiting until the installed system answers over SSH")
        return first_login(host, lambda: reachable(client.server(sid), client), SYSTEM_WAIT, sleep, clock, server.get("addresses") or [])
    except (KiwiError, OSError, KeyboardInterrupt, subprocess.SubprocessError):
        if at:
            util.warn("%s: %s" % (host.name, left(client, sid, at)))
        raise


def _not_erased(host, address):
    """The provider did not confirm that it erases the server, and the system before is still there: only its own key counts."""
    try:
        at, port = address(), remote.ssh_port(host)
        if remote.recorded_as(at, port):
            remote.run(remote.with_port("%s@%s" % (host.admin["user"], at), port), "true", strict=True, timeout=30)
            return True
    except KiwiError:
        pass
    return False


def first_login(host, address, seconds=0, sleep=time.sleep, clock=time.monotonic, more=()):
    """The installed system's host keys onto record, for the address where it answers (`address()`) and for its others (`more`: the provider's), before
    anything of the network goes there; proven already: they count for this address too. "" for a machine without a record."""
    rec = record(host)
    if not rec or not remote.KNOWN_HOSTS:
        return ""
    if rec["stage"] == ERASING and _not_erased(host, address):
        forget(host)
        util.say("%s was not erased: it still answers with the SSH host key on record" % host.name)
        return address()
    at, newer = "", media_number(host)
    if rec["stage"] != PROVEN or newer:
        # (media made since the install, started by hand: the machine then has their number)
        nums = [n for n in ("" if rec["stage"] == PROVEN else rec["number"], newer) if n]
        with tempfile.TemporaryDirectory(prefix="kiwi-install-", dir=util.ram_dir()) as work:
            try:
                at, num, keys = wait_proven(address, host.admin["user"], nums, remote.ssh_opts(), work,
                                            0 if rec["stage"] == PROVEN else seconds, host.name, sleep, clock)
                if num == newer:
                    from . import luks
                    rec["once"] = bool(luks.opens_itself_once(host))
                    os.remove(_path(host, media=True))
                rec = {k: v for k, v in rec.items() if k != "made"}
                _save(host, rec, number=num, stage=PROVEN, keys=keys)
                _seen(host)
            except (NotYet, WrongKey):
                if rec["stage"] != PROVEN:
                    raise
    at = at or address()
    pin(remote.KNOWN_HOSTS, [at] + remote.addresses(host) + list(more), rec["keys"], remote.ssh_port(host))
    return at
