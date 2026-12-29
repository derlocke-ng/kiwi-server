"""The fleet's SSH certificate authority, `secrets/ssh_ca` beside the TLS CA: made with the network (setup.make), and
anew by a rotation of the SSH keys (rotate.py).

Machines show a host certificate signed by it, so a machine is known at any of its
addresses without trusting the first key it shows; and they accept user certificates
signed by it, so a key can be let in for a while without touching every machine's
authorized_keys. admin.ssh_keys keep working beside it.
"""
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import time

from . import facts, remote, util
from .util import KiwiError

CA = "secrets/ssh_ca"
HOST_DAYS = 730             # signed anew at every apply
USER_DAYS = 30
USER_CA = "/etc/ssh/kiwi-user-ca.pub"
HOST_CERT = "/etc/ssh/ssh_host_ed25519_key-cert.pub"
DROP_IN = "/etc/ssh/sshd_config.d/40-kiwi-ca.conf"
DROP_IN_TEXT = "HostCertificate %s\nTrustedUserCAKeys %s\n" % (HOST_CERT, USER_CA)
RENEW_DAYS = 60             # a certificate in a machine's pieces is signed anew this long before it ends
# in a machine's pieces (the folder its agent runs): the agent puts them into sshd (machineagent.SCRIPT, ssh_cert)
PIECE_CERT = "kiwi/ssh/host-cert.pub"
PIECE_USER_CA = "kiwi/ssh/user-ca.pub"


def path(fleet):
    return fleet.resolve_path(CA)


def exists(fleet):
    return os.path.isfile(path(fleet))


def public(fleet):
    return util.read_text(path(fleet) + ".pub").strip()


def _keygen(*argv):
    try:
        r = subprocess.run(["ssh-keygen"] + list(argv), capture_output=True, text=True)
    except FileNotFoundError:
        raise KiwiError("ssh-keygen is not installed")
    if r.returncode != 0:
        raise KiwiError("ssh-keygen: %s" % (r.stderr.strip() or r.stdout.strip())[:300])
    return r.stdout


def need(fleet):
    """Every network has its SSH CA from its first run: without the file nothing here works."""
    if not exists(fleet):
        raise KiwiError("the network's SSH CA is missing (%s)" % CA)


def init(fleet):
    """A new SSH CA (a rotation's: rotate.begin), trusted in the network's known_hosts."""
    if exists(fleet):
        raise KiwiError("%s exists already" % path(fleet))
    os.makedirs(os.path.dirname(path(fleet)), exist_ok=True)
    domain = (fleet.defaults or {}).get("domain") or "home"
    _keygen("-q", "-t", "ed25519", "-N", "", "-C", "kiwi ssh ca (%s)" % domain, "-f", path(fleet))
    os.chmod(path(fleet), 0o600)
    trust(fleet, fleet.resolve_path("secrets/known_hosts"))
    return public(fleet)


def fingerprint(fleet):
    return _keygen("-l", "-f", path(fleet) + ".pub").split()[1]


def sign(fleet, pubkey, identity, principals, days, host=False):
    """The certificate (text) for an OpenSSH public key (text)."""
    need(fleet)
    with tempfile.TemporaryDirectory() as d:
        key = os.path.join(d, "key.pub")
        util.write_text(key, pubkey.strip() + "\n", 0o600)
        _keygen("-q", "-s", path(fleet), "-I", identity, *(["-h"] if host else []),
                "-n", ",".join(principals), "-V", "-5m:+%dd" % days, key)
        return util.read_text(os.path.join(d, "key-cert.pub"))


# a certificate's identity: WHO and the controller's name ("control" for the control node), then / and the account that is
# logged in at that computer: it counts where the controller is shared (Control.set_person), as with its requests
WHO = "kiwi:"
OWN_HOURS = 24


def me(fleet):
    """Who uses the network's SSH key here: "control" on the control node, a controller's name there; "" for a computer
    that is none."""
    if os.environ.get("KIWI_CONTROL_HOST"):
        return "control"
    from . import controlsync
    try:
        name = str((controlsync.remote_of(os.path.dirname(os.path.abspath(fleet.path))) or {}).get("name") or "")
    except (OSError, ValueError):
        return ""
    account = controlsync.logged_in() if name else ""
    return "%s/%s" % (name, account) if account else name


def own_certificate(fleet, identity):
    """The certificate that says who logs in with the network's SSH key `identity`: every controller holds that key, so
    the machines' logs named nobody (backlog 184). Signed here, for a day, in RAM: with the network's SSH CA, which each
    controller holds too, so it tells people apart who use Kiwi Server as it is and is no proof against one who does not
    want to be named. "" where it cannot be made: the key alone still opens."""
    who = me(fleet)
    folder = remote.ram_folder()
    if not who or not folder or not hasattr(os, "getuid"):
        return ""
    try:
        users = sorted({str((h.admin or {}).get("user") or "core") for h in fleet.hosts.values()})
        pub = util.read_text(identity + ".pub")
        sum_ = hashlib.sha256("\n".join([pub, public(fleet), who] + users).encode()).hexdigest()[:24]
        d = os.path.join(folder, "kiwi-ssh-names-%d" % os.getuid())
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return ""
        path_ = os.path.join(d, sum_ + "-cert.pub")
        try:
            if 0 <= time.time() - os.path.getmtime(path_) < OWN_HOURS * 1800:       # (half its time is left)
                return path_
        except OSError:
            pass
        util.write_text(path_, sign(fleet, pub, WHO + who, users, 1), 0o600)
        return path_
    except (KiwiError, OSError, ValueError):
        return ""


def patterns(fleet):
    """Where the fleet's CA speaks for a machine: its domain and each machine's names and addresses."""
    domain = (fleet.defaults or {}).get("domain") or "home"
    found = ["*.%s" % domain]
    for h in fleet.hosts.values():
        for a in [h.name] + _addresses(h):
            if a not in found:
                found.append(a)
    return found


def _addresses(h):
    try:
        return remote.addresses(h)
    except (AttributeError, KeyError, TypeError):     # settings not resolved: the names alone
        return [h.hostname]


def trust(fleet, known_hosts):
    """The @cert-authority line in a known_hosts file, made anew when the fleet's names changed."""
    line = "@cert-authority %s %s" % (",".join(patterns(fleet)), public(fleet))
    ca = public(fleet).split()[1]
    old = util.read_text(known_hosts).splitlines() if os.path.isfile(known_hosts) else []
    keep = [x for x in old if not (x.startswith("@cert-authority ") and ca in x)]
    if line in old and len(keep) == len(old) - 1:
        return False
    os.makedirs(os.path.dirname(os.path.abspath(known_hosts)), exist_ok=True)
    util.write_text(known_hosts, "\n".join(keep + [line]) + "\n", 0o600)
    return True


def reported_key(text):
    """The SSH host key a machine's report says (facts' sshhostkey), "TYPE BASE64", or ""."""
    text = facts.directives(text or "")
    for line in (text.decode(errors="replace") if isinstance(text, bytes) else str(text or "")).splitlines():
        if line.startswith("sshhostkey="):
            bits = line[len("sshhostkey="):].split()
            if len(bits) >= 2 and bits[0] == "ssh-ed25519":
                return "%s %s" % (bits[0], bits[1])
    return ""


def host_cert(fleet, h, hostkey, cache, now=None):
    """The host certificate for a machine's reported SSH host key, for its pieces: the one signed before (kept in
    `cache`, a JSON file beside the pieces) as long as the key, the names it is for and the CA are the same and it
    has more than RENEW_DAYS left; else a new one. The same bytes each time, so the pieces stay the same."""
    now = time.time() if now is None else now
    principals = [h.name] + _addresses(h)
    ca = public(fleet)
    try:
        kept = json.loads(util.read_text(cache))
    except (OSError, ValueError):
        kept = {}
    e = kept.get(h.name) if isinstance(kept.get(h.name), dict) else {}
    if e.get("key") == hostkey and e.get("principals") == principals and e.get("ca") == ca and e.get("cert") \
            and (e.get("until") or 0) - now > RENEW_DAYS * 86400:
        return e["cert"]
    cert = sign(fleet, hostkey, "%s host" % h.hostname, principals, HOST_DAYS, host=True)
    kept[h.name] = {"key": hostkey, "principals": principals, "ca": ca, "cert": cert, "until": int(now + HOST_DAYS * 86400)}
    util.write_text(cache, json.dumps(kept, indent=1) + "\n", 0o600)
    return cert


def cert_key(cache, name):
    """The host key the kept certificate of a machine is for ("" without one): a report with another one has the
    control node make its pieces again."""
    try:
        e = json.loads(util.read_text(cache)).get(name) or {}
    except (OSError, ValueError, AttributeError):
        return ""
    return e.get("key") or "" if isinstance(e, dict) else ""


def install(fleet, h, tgt):
    """A host certificate for the machine and its sshd trusting the fleet's user certificates."""
    hostkey = remote.run(tgt, "cat /etc/ssh/ssh_host_ed25519_key.pub").decode().strip()
    reports = os.environ.get("KIWI_AGENT_REPORTS") or ""
    if reports:     # on the control node: the one its pieces carry (else each apply and the pieces swapped two certificates)
        cert = host_cert(fleet, h, " ".join(hostkey.split()[:2]), os.path.join(os.path.dirname(reports), "pieces", "ssh-certs.json"))
    else:
        cert = sign(fleet, hostkey, "%s host" % h.hostname, [h.name] + _addresses(h), HOST_DAYS, host=True)
    conf = DROP_IN_TEXT
    script = (
        "set -e\n"
        "umask 022\n"
        "printf '%%s\\n' %s > %s.new\n" % (_q(cert.strip()), HOST_CERT) +
        "printf '%%s\\n' %s > %s.new\n" % (_q(public(fleet)), USER_CA) +
        "printf '%%s' %s > %s.new\n" % (_q(conf), DROP_IN) +
        "mv %s.new %s; mv %s.new %s; mv %s.new %s\n" % (HOST_CERT, HOST_CERT, USER_CA, USER_CA, DROP_IN, DROP_IN) +
        "if ! sshd -t; then rm -f %s; echo 'sshd refused the CA settings: left out' >&2; exit 1; fi\n" % DROP_IN +
        "systemctl reload sshd 2>/dev/null || systemctl reload ssh\n")
    remote.run(tgt, script)
    trust(fleet, fleet.resolve_path("secrets/known_hosts"))


def _q(text):
    return "'" + text.replace("'", "'\\''") + "'"
