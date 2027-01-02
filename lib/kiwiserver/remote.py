"""Talking to a machine the fleet built: SSH as the admin user, sudo on the
other side. Everything that reaches a node goes through here — the fleet
backup, `apply`, `status` — so one place knows how a host is addressed and how a failure reads.
"""
import base64
import contextlib
import contextvars
import functools
import gzip
import hashlib
import hmac
import os
import re
import select
import shlex
import socket
import subprocess
import tempfile
import sys
import threading
import time

from . import util
from .util import KiwiError, NamedError

# ControlMaster=no: an operator's ~/.ssh/config often multiplexes sessions, and a
# channel-less `ssh -N -L` through an existing mux master ended with "Broken pipe"
# and exit 0 — the enroll tunnel died silently (found on hardware). Every
# connection kiwi-server opens is its own.
#
# ServerAlive: a machine switched off while a connection to it is open (a kept one above all,
# _reused) is noticed within half a minute; without it a call through that connection waited
# forever, and the control page stayed on "Checking your machines…" (lemonaide, 1 Dec 2026).
ALIVE = ["-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"]
# A takeover's script changes the network of its machine: a switch port or a board may say nothing for longer than half a minute then, and the
# session has to outlive that. Two minutes.
ALIVE_TAKEOVER = ["-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=12"]
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ControlMaster=no", "-o", "ControlPath=none"] + ALIVE
KNOWN_HOSTS = ""   # the fleet's own known_hosts (secrets/known_hosts): set by configure()
IDENTITIES = []    # private keys of the fleet's admin.ssh_keys that exist next to their .pub
CERTIFICATES = []  # and what says who uses them (sshca.own_certificate): the machines' sshd log its name


def configure(known_hosts, identities=(), certificates=()):
    """The fleet keeps the machines' host keys next to its other secrets: a
    fresh machine is accepted on first contact, a changed key (a reinstall)
    is refused with a message that says what to do. The machines trust the
    keys in admin.ssh_keys; when the private key of one lies next to its .pub
    (a key made for the fleet, under its directory), ssh uses those keys and
    no other — the operator's agent may hold keys the machines never saw."""
    global KNOWN_HOSTS, IDENTITIES, CERTIFICATES
    KNOWN_HOSTS = known_hosts or ""
    IDENTITIES = [str(i) for i in identities]
    CERTIFICATES = [str(c) for c in certificates if c]


def jump_opts():
    """KIWI_SSH_JUMP=HOST: every ssh goes through that jump host (machines in a lab network, or behind a
    bastion, that this computer reaches only through it; ssh's ProxyJump, with ssh's own config for it)."""
    j = os.environ.get("KIWI_SSH_JUMP", "").strip()
    return ["-o", "ProxyJump=%s" % j] if j else []


# A setup can move from port 22 to admin.ssh_port and run in an apply worker.
# Keep the proof across both connections, including a nested CLI load/configure.
_SETUP_KEYS = {}


@contextlib.contextmanager
def setup_key(address, keys):
    with tempfile.TemporaryDirectory(prefix="kiwi-setup-") as work:
        path = os.path.join(work, "known_hosts")
        util.write_text(path, "".join("kiwi-setup %s\n" % k for k in keys), 0o600)
        if address in _SETUP_KEYS:
            raise KiwiError("A setup is already running at %s." % address)
        _SETUP_KEYS[address] = path
        try:
            yield path
        finally:
            del _SETUP_KEYS[address]


def setup_opts(tgt):
    path = _SETUP_KEYS.get(address_of(tgt)) if tgt else None
    if not path:
        return []
    return _only_known(path)


def _only_known(path, alias="kiwi-setup"):
    return ["-o", "HostKeyAlias=" + alias, "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "KnownHostsCommand=none", "-o", "VerifyHostKeyDNS=no",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=%s" % path]


def ssh_opts(identities=True, tgt=None):
    opts = list(SSH_OPTS) + jump_opts()
    proof = setup_opts(tgt)
    if proof:
        opts += proof
    elif KNOWN_HOSTS:
        opts += ["-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=%s" % KNOWN_HOSTS]
    if IDENTITIES and identities:
        opts += ["-o", "IdentitiesOnly=yes"]
        for i in IDENTITIES:
            opts += ["-i", i]
        for c in CERTIFICATES:
            opts += ["-o", "CertificateFile=%s" % c]
    return opts


def _whose():
    """Which network's connection a kept one is: its known hosts and its login keys, as they are now. %C of ssh knows user, name
    and port only, so a command for one network's `lime.home` went through the connection kept for another's, which nothing checks
    again (24 Dec 2026). A key that was exchanged logs in anew too."""
    said = [KNOWN_HOSTS or ""]
    for i in IDENTITIES or []:
        try:
            st = os.stat(i)
            said.append("%s %d %d" % (i, st.st_ino, st.st_mtime_ns))
        except OSError:
            said.append(str(i))
    return hashlib.sha256("\n".join(said).encode()).hexdigest()[:10]


def _reused(opts):
    """`opts` with one connection per machine kept for two minutes (ControlMaster): an apply makes
    some twenty calls to one machine, and a login is most of each one's second. Only for the plain
    calls to a machine (run, run_stream, put); a probe, the boot system and a test of a new key
    each log in anew. KIWI_SSH_REUSE=0: never."""
    if "HostKeyAlias=kiwi-setup" in opts or os.environ.get("KIWI_SSH_REUSE", "1") == "0" or not hasattr(os, "getuid"):
        return opts
    d = os.path.join(tempfile.gettempdir(), "kiwi-ssh-%d" % os.getuid())
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        st = os.stat(d)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:     # someone else's, or open to others: not used
            return opts
    except OSError:
        return opts
    out = []
    for o in opts:          # ssh takes the first value of an option: the "no" ones are replaced, not followed
        out.append("ControlMaster=auto" if o == "ControlMaster=no" else "ControlPath=%s/%s-%%C" % (d, _whose()) if o == "ControlPath=none" else o)
    return out + ["-o", "ControlPersist=120"]


def checked(runner):
    """For a join, check the kept SSH connection before handing over the peer file.
    -O check only talks to the local process. A round trip catches a dead link even
    when a new TCP connection answers. Never time out or repeat the write itself."""
    def run(argv, **kwargs):
        if "ControlMaster=auto" in argv:
            ssh, tgt = argv[:-2], argv[-2]

            def answers(*args):
                return runner(ssh + list(args), stdin=subprocess.DEVNULL, capture_output=True, timeout=1 if args[0] == "-O" else 3).returncode == 0

            try:
                dead = answers("-O", "check", tgt) and not answers(tgt, "true")
            except subprocess.TimeoutExpired:
                dead = True
            if dead:
                # Stop accepting new sessions without interrupting existing ones.
                # If the local process itself is stuck, bypass its socket once.
                try:
                    stopped = answers("-O", "stop", tgt)
                except subprocess.TimeoutExpired:
                    stopped = False
                if not stopped:
                    argv = ["ssh"] + ssh_opts(tgt=tgt) + argv[-2:]
        return runner(argv, **kwargs)
    return run


def ssh_port(host):
    return int((host.admin or {}).get("ssh_port") or 22)


def with_port(tgt, port):
    """user@address on a port: ssh's own URI form, which every ssh call here takes."""
    user_host = tgt[len("ssh://"):] if tgt.startswith("ssh://") else tgt
    if user_host.count(":") > 1:
        user, sep, addr = user_host.rpartition("@")
        addr = addr[1:addr.index("]")] if addr.startswith("[") and "]" in addr else addr
        user_host = user + sep + (util.bracketed(addr) if int(port) != 22 else addr)
    if user_host.count(":") == 1 and "[" not in user_host:
        user_host = user_host.rsplit(":", 1)[0]
    return user_host if int(port) == 22 else "ssh://%s:%d" % (user_host, int(port))


def port_of(tgt):
    if tgt.startswith("ssh://") and tgt.count(":") >= 2:
        return int(tgt.rsplit(":", 1)[1])
    return 22


def address_of(tgt):
    rest = tgt[len("ssh://"):] if tgt.startswith("ssh://") else tgt
    rest = rest.rsplit("@", 1)[-1]
    if rest.startswith("[") and "]" in rest:
        return rest[1:rest.index("]")]
    return rest.rsplit(":", 1)[0] if tgt.startswith("ssh://") and rest.count(":") == 1 else rest


def _guard(host):
    """Nothing goes to a machine whose SSH host key an install has to prove first (reinstall.py)."""
    from . import reinstall
    reinstall.guard(host)


def target(host, override=None):
    """user@address: the admin user at the hostname, unless told otherwise; on admin.ssh_port."""
    _guard(host)
    if override:
        return override if override.startswith("ssh://") else with_port(override, ssh_port(host))
    return with_port("%s@%s" % (host.admin["user"], own_name(host)), ssh_port(host))


def own_name(host):
    """Where a machine is reached by name: its hostname; a standby's own address instead. A standby
    carries its master's hostname (it takes the master's name over when switched), so while the
    master runs that name, its public address and its mesh address all reach the master. Seen
    2 Dec 2026: an apply of the standby crumble-b, which was off, ran crumble-b's disk-key script on
    the master crumble; had it passed, the standby's role would have gone to the master."""
    if getattr(host, "standby_of", None):
        if not getattr(host, "standby_endpoint", ""):
            raise KiwiError("%s is the standby master of %s but has no address of its own: give it network.address, or "
                            "endpoint in its standby block" % (host.name, host.standby_of))
        return host.standby_endpoint
    return host.hostname


def _strict(opts):
    """Only a host key that is on record, or that the network's CA vouches for: no first contact. In front: ssh takes the first
    value of an option."""
    return ["-o", "StrictHostKeyChecking=yes"] + list(opts)


def proves(tgt, key, timeout=30):
    """Does a login there work when this is the only host key that counts? Nothing else may vouch for the machine, whatever this computer's
    own ssh settings say."""
    with tempfile.TemporaryDirectory(prefix="kiwi-key-") as work:
        path = os.path.join(work, "known_hosts")
        util.write_text(path, "kiwi-setup %s\n" % key, 0o600)
        only = _only_known(path)       # (in front: ssh takes the first)
        try:
            return subprocess.run(["ssh"] + only + ssh_opts(tgt=tgt) + [tgt, "true"], capture_output=True, timeout=timeout).returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False


def run_ok(tgt, timeout=30):
    """Does a login there work, the host key checked as everywhere?"""
    argv = ["ssh"] + ssh_opts(tgt=tgt) + ["-o", "ConnectTimeout=10", tgt, "true"]
    try:
        return subprocess.run(argv, capture_output=True, timeout=timeout).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _on_record(address, port=22):
    """Has this fleet met the machine at that address? ssh-keygen also reads hashed entries."""
    return bool(recorded_as(address, port))


def recorded_as(address, port=22):
    """The name its host key is on record under: "[address]:port", or the address itself, which ssh takes on another port too.
    "" for none. A HostKeyAlias is looked for as it is written, so it has to be this one (OpenSSH 10.6, 25 Dec 2026: an alias
    "[a]:2222" does not match a key on record for "a")."""
    if not KNOWN_HOSTS or not os.path.isfile(KNOWN_HOSTS):
        return ""
    names = [address] if int(port) == 22 else ["[%s]:%d" % (address, int(port)), address]
    for name in names:
        try:
            r = subprocess.run(["ssh-keygen", "-F", name, "-f", KNOWN_HOSTS], capture_output=True)
        except FileNotFoundError:
            return ""
        if r.returncode == 0 and r.stdout.strip():
            return name
    return ""


def own_key(host):
    """On the control node: its own machine's host key, on record for 127.0.0.1 since the starter's page took it over,
    counts for that machine's other addresses. It is the same machine, and its name leads back into this container:
    the control node could not log in to its own machine, whose status stayed "no role applied yet" (the first-use
    walk, 15 Dec 2026)."""
    if host.name == os.environ.get("KIWI_CONTROL_HOST"):
        same_key(host, "127.0.0.1")


def _keys_at(address, path=None, hashed_only=False):
    """The host keys on record for an address, as "type key"."""
    r = subprocess.run(["ssh-keygen", "-F", address, "-f", path or KNOWN_HOSTS], capture_output=True, text=True)
    return [" ".join(x.split()[1:3]) for x in r.stdout.splitlines() if x.strip() and not x.startswith(("#", "@"))
            and (not hashed_only or x.startswith("|1|"))]


def _is_one_of(entry, names):
    """Is this entry of known_hosts one of these names? A hashed one is "|1|salt|HMAC-SHA1 of the name" (sshd(8))."""
    if not entry.startswith("|1|"):
        return entry in names
    try:
        salt, digest = (base64.b64decode(x) for x in entry[3:].split("|"))
    except ValueError:
        return False
    return any(hmac.new(salt, n.encode(), "sha1").digest() == digest for n in names)


@contextlib.contextmanager
def writing(path=""):
    """One command at a time reads and writes that file of host keys: two at once lost each other's line. A lock that does not come
    within its minute stops nobody."""
    with contextlib.ExitStack() as stack:
        with contextlib.suppress(KiwiError, OSError):
            stack.enter_context(util.dir_lock(os.path.dirname(os.path.abspath(path or KNOWN_HOSTS))))
        yield


def _one_writer(f):
    @functools.wraps(f)
    def alone(*args, **kw):
        if not KNOWN_HOSTS or not os.path.isdir(os.path.dirname(os.path.abspath(KNOWN_HOSTS))):
            return f(*args, **kw)
        with writing():
            return f(*args, **kw)
    return alone


@_one_writer
def replace_key(names, old, new):
    """Where `old` is on record for one of these names, `new` is from now on. Other names in the same line keep it, every other line stays."""
    lines = util.read_text(KNOWN_HOSTS).splitlines()
    out = []
    for line in lines:
        fields = line.split()
        entries = fields[0].split(",") if len(fields) >= 3 and " ".join(fields[1:3]) == old else []
        mine = [n for n in entries if _is_one_of(n, names)]
        if not mine:
            out.append(line)
            continue
        rest = [n for n in entries if n not in mine]
        if rest:
            out.append(" ".join([",".join(rest)] + fields[1:]))
        now = "%s %s" % (",".join(mine), new)
        if now not in lines and now not in out:
            out.append(now)
    if out != lines:
        util.write_text(KNOWN_HOSTS, "\n".join(out) + "\n", 0o600)


@_one_writer
def forget(names):
    """These addresses' host keys off the record: a machine that is gone, whose address another one gets."""
    if not KNOWN_HOSTS or not os.path.isfile(KNOWN_HOSTS):
        return
    for name in names:
        subprocess.run(["ssh-keygen", "-R", name, "-f", KNOWN_HOSTS], capture_output=True)
    with contextlib.suppress(FileNotFoundError):
        os.remove(KNOWN_HOSTS + ".old")


@_one_writer
def same_key(host, met_at):
    """The host key on record for `met_at` counts for the machine's other addresses too: it is the same machine. The next
    login there still checks it, so an address that another machine has is refused. At its VPN address a key of another machine
    is an old one and goes: the network's own master gives that address to this machine's WireGuard key and to no other (nashi
    got the address of a machine removed earlier, and nobody could log in there, 17 Dec 2026). A LAN address may be anyone's."""
    if not _on_record(met_at):
        return
    keys, own = _keys_at(met_at), (host.role_settings or {}).get("vpn_ip") or _mesh_address(host)
    new = []
    for a in addresses(host):
        if a in ("127.0.0.1", "localhost", met_at):
            continue
        have = _keys_at(a) if _on_record(a) else []
        if have and keys and a == own and not set(have) & set(keys):
            forget([a])
            have = []
        if not have:
            new.append(a)
    if keys and new:
        with open(KNOWN_HOSTS, "a", encoding="utf-8") as f:
            f.write("".join("%s %s\n" % (a, k) for a in new for k in keys))


@_one_writer
def installed_anew(host, login):
    """A person just set this machine up at `login`: its host key counts for its name and its own addresses, and another key there is
    the one of the install before. Set up forgot that at the address it logged in at only, so no job reached the machine by its name
    any more (node1, 30 Dec 2026). An address another machine of the network has stays as it is. During a setup with a key that is
    proven already (setup_key) that key counts: what is on record for the address may be an older install's."""
    proven = _SETUP_KEYS.get(address_of(login))
    met_at = "" if proven else recorded_as(address_of(login), port_of(login))
    keys = _keys_at("kiwi-setup", proven) if proven else _keys_at(met_at) if met_at else []
    if not keys or not KNOWN_HOSTS:
        return
    others = {a for o in host.fleet.hosts.values() if o.name != host.name for a in addresses(o)}
    mine = [a for a in addresses(host) if a not in others and a not in ("127.0.0.1", "localhost", met_at)]
    names = [n for a in mine for n in (a, "[%s]:%d" % (a, ssh_port(host))) if n != met_at]
    forget([n for n in names if set(_keys_at(n)) and not set(keys) & set(_keys_at(n))])
    if not proven:
        same_key(host, met_at)
        return
    new = [a for a in mine if not _on_record(a, ssh_port(host))]
    with open(KNOWN_HOSTS, "a", encoding="utf-8") as f:
        f.write("".join("%s %s\n" % (a, k) for a in new for k in keys))


# Only the probes of this one call count. Several machines can be asked at once.
_failures = contextvars.ContextVar("ssh_failures", default=None)


def _connection_error(address, port, reason):
    if isinstance(reason, ConnectionRefusedError) or reason == "Connection refused":
        return "%s refused the SSH connection on port %s." % (address, port)
    if isinstance(reason, socket.timeout) or reason == "Connection timed out":
        return "The SSH connection to %s on port %s timed out." % (address, port)
    return "SSH could not reach %s on port %s." % (address, port)


def _through_jump(address, port, timeout, greeting=False):
    """With KIWI_SSH_JUMP: is the port open as the jump host sees it (and does SSH greet there)? None
    without a jump host. Where every login goes through it, "answers from where we are" means from there:
    asked from this computer, a machine in a lab network never answered and its name was tried instead,
    which the jump host cannot resolve (7 Dec 2026)."""
    jump = os.environ.get("KIWI_SSH_JUMP", "").strip()
    if not jump:
        return None
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", str(address or "")):
        return False
    probe = "exec 3<>/dev/tcp/%s/%d" % (address, int(port)) + ("; head -c 4 <&3 | grep -q SSH-" if greeting else "")
    try:
        r = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", jump,
                            "LC_ALL=C timeout %d bash -c %s" % (int(timeout) + 1, shlex.quote(probe))],
                           capture_output=True, timeout=int(timeout) + 15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    failed = _failures.get()
    if failed is not None and not greeting and r.returncode in (1, 124):
        reason = "Connection timed out" if r.returncode == 124 else "Connection refused" if b"Connection refused" in r.stderr else ""
        failed.setdefault(address, _connection_error(address, port, reason))
    return r.returncode == 0


NAME_WAIT = 3           # seconds a machine's name may take to resolve before its addresses are tried without it
_slow = {}              # name: when no DNS server answered it in time (for a minute it is not asked again)


def _lookup(name, wait=None):
    """The addresses a name resolves to ([]: no such name), or None when the DNS servers gave no answer within NAME_WAIT
    seconds. After a power cut at home every DNS server this computer knows waited too, and `ring` took 8 minutes before it
    reached a machine whose LAN address the network has (the simulated network, 26 Dec 2026): each try of the name waited
    for the resolver's own timeouts. A name without an answer in time is not asked again for a minute."""
    now = time.monotonic()
    if now - _slow.get(name, -60.0) < 60:
        return None
    got = []

    def ask():
        try:
            got.append([i[4][0].split("%")[0] for i in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)])
        except (OSError, UnicodeError):
            got.append([])
    t = threading.Thread(target=ask, daemon=True)
    t.start()
    t.join(NAME_WAIT if wait is None else wait)
    if not got:
        _slow[name] = now
        return None
    _slow.pop(name, None)
    return got[0]


def leads_nowhere(address):
    """Is this a name that leads back to this computer or to no address at all? A DNS server that blocks ads answers so
    for a name it does not know (:: or 0.0.0.0), and a login there knocked on this computer's own door (the first-use
    walk, 15 Dec 2026: "Permission denied" from a master that was not installed yet). A name no DNS server answers in
    time leads nowhere now (_lookup)."""
    import ipaddress
    try:
        ipaddress.ip_address(str(address).strip("[]"))
        return False                    # an address is what it is
    except ValueError:
        pass
    if str(address) in ("localhost", "localhost.localdomain"):
        return False
    got = _lookup(address)
    if got is None:
        return True
    return bool(got) and all(ipaddress.ip_address(g).is_unspecified or ipaddress.ip_address(g).is_loopback for g in got)


def _answers(address, port=22, timeout=2):
    via = _through_jump(address, port, timeout)
    if via is not None:
        return via
    if leads_nowhere(address):
        return False
    try:
        socket.create_connection((address, port), timeout=timeout).close()
        return True
    except OSError as e:
        failed = _failures.get()
        if failed is not None and not isinstance(e, socket.gaierror):
            failed.setdefault(address, _connection_error(address, port, e))
        return False


def speaks_ssh(address, port=22, timeout=4):
    """Does an SSH server answer there (its greeting, not only an open port)? A forwarding in
    between (QEMU's, a NAT) can take the connection although nothing listens behind it."""
    via = _through_jump(address, port, timeout, greeting=True)
    if via is not None:
        return via
    try:
        with socket.create_connection((address, port), timeout=timeout) as s:
            s.settimeout(timeout)
            return s.recv(64).startswith(b"SSH-")
    except OSError:
        return False


def _lan_address(host):
    net = host.cfg.get("network") or {}
    return str(net["address"]).split("/", 1)[0] if not net.get("dhcp", True) and net.get("address") else ""


def addresses(host):
    """Where this machine may answer, its name first. A standby: its own addresses only, never its
    master's name, public address or mesh address (own_name)."""
    fixed = _lan_address(host)
    if getattr(host, "standby_of", None):
        own = [getattr(host, "standby_endpoint", ""), fixed]
        return [a for i, a in enumerate(own) if a and a not in own[:i]]
    found = [host.hostname]
    if fixed:
        found.append(fixed)
    found.append((host.role_settings_raw.get("vpn-server") or {}).get("wg_host"))
    found.append((host.role_settings or {}).get("vpn_ip") or _mesh_address(host))
    return [a for i, a in enumerate(found) if a and a not in found[:i]]


def public_address(host):
    """A master's address on the Internet, or None. A standby carries its master's settings, `wg_host` with them: that is the
    running master's address, and its set-up, or an install at the hoster, would hit that one (a lab, 25 Dec 2026)."""
    if getattr(host, "standby_of", None):
        return getattr(host, "standby_endpoint", "") or None
    return ((host.role_settings_raw or {}).get("vpn-server") or {}).get("wg_host") or None


def _mesh_address(host):
    """A node's mesh address before its settings are resolved: the one written, else the Address
    of the WireGuard config the master gave it. A machine at another site is reached there before
    the home's DNS knows its name (`status` right after its first apply)."""
    raw = host.role_settings_raw or {}
    if raw.get("vpn_ip"):
        return str(raw["vpn_ip"])
    if "vpn-server" in raw or "vpn-server" in (raw.get("modules") or []) or not getattr(host, "fleet", None):
        return None         # a master's own client config is another network's (multi-hop)
    from .config import vpn_conf
    conf = vpn_conf(host)
    try:
        with open(host.fleet.resolve_path(conf), encoding="utf-8") as fh:
            for line in fh:
                key, _, value = line.partition("=")
                if key.strip() == "Address":
                    return value.strip().split(",")[0].split("/")[0].strip() or None
    except OSError:
        return None
    return None


class Unreachable(KiwiError):
    """No answer, as distinct from a machine that refuses a login or a command."""


def tried(host):
    """The usual answer and, if none, the first failure away from the VPN name (the LAN address first)."""
    failed = {}
    token = _failures.set(failed)
    try:
        there = answering(host)
    finally:
        _failures.reset(token)
    if there or not failed:
        return there, ""
    failed.pop(host.hostname, None)
    return None, failed.get(_lan_address(host)) or next(iter(failed.values()), "")


class _LastResort(str):
    """Keep trying the name as before. If that fails too, say what the address answered."""
    why = ""


def reach(host, override=None):
    """user@address, for an address that answers from where we are now.

    `.home` names only resolve on the mesh, so the fleet's other addresses for
    the machine are tried too, but only ones whose host key is already on
    record: an address on someone else's LAN must never get a role script
    because the first key it showed was accepted. Nothing on record: the name.
    """
    _guard(host)
    if override:
        if setup_opts(override):
            return override        # the port that proved the key, even if another one is open
        return target(host, override) if remote_port_answers(override, ssh_port(host)) else override
    there, why = tried(host)
    if there:
        return there
    last = target(host)
    if not os.environ.get("KIWI_SSH_JUMP", "").strip() and leads_nowhere(address_of(last)):
        raise Unreachable(why or "%s does not answer, and its name leads nowhere from here: is it set up, and on?" % host.name)
    led_elsewhere(host, last)
    if why:
        last = _LastResort(last)
        last.why = why
    return last


def answering(host):
    """reach() without the last resort: user@address where the machine answers now, or None when
    none of its addresses does (a machine that is off: no login is tried, it costs no minute)."""
    try:
        _guard(host)
    except KiwiError:
        return None
    user, port = host.admin["user"], ssh_port(host)
    own_key(host)
    for p in ([port, 22] if port != 22 else [22]):      # 22 still, while a move to another port is under way
        for address in addresses(host):
            if _on_record(address, p) and _answers(address, p):
                there = with_port("%s@%s" % (user, address), p)
                try:
                    led_elsewhere(host, there)
                except Unreachable:
                    continue            # (said by reach, when no other address answers)
                return there
        for address in addresses(host)[1:]:     # met nowhere yet: one whose certificate the fleet's CA signed
            if _ca_known() and _answers(address, p) and _certified(with_port("%s@%s" % (user, address), p)):
                return with_port("%s@%s" % (user, address), p)
    if not any(_on_record(a, p) for a in addresses(host) for p in {port, 22}):
        # met nowhere: its name is still worth a login (a fresh machine whose key is not on record)
        if any(_answers(a, port) for a in addresses(host)[:1]):
            try:
                led_elsewhere(host, target(host))
            except KiwiError:
                return None
            return target(host)
    return None


def _pinned(address, port):
    """Is a host key itself on record for it? The network's CA stands there for every name of the network, and says nothing of a machine
    without a certificate: its first key is taken as it comes (accept-new)."""
    name = recorded_as(address, port)
    if not name:
        return False
    r = subprocess.run(["ssh-keygen", "-F", name, "-f", KNOWN_HOSTS], capture_output=True, text=True)
    return any(ln.strip() and not ln.startswith(("#", "@")) for ln in (r.stdout or "").splitlines())


def led_elsewhere(host, tgt):
    """A machine never met here, whose name this computer's SSH config sends to an address its network does not name: it can be another
    network's machine of the same name, and the config has the key to it. A drill's made-up master wrote its VPN data onto a live one
    that way (24 Dec 2026). A person who means it gives the address (--ssh)."""
    if any(_pinned(a, p) for a in addresses(host) for p in {ssh_port(host), 22}):
        return              # (its host key is on record, and ssh asks for that one)
    try:
        r = subprocess.run(["ssh", "-G"] + ssh_opts(tgt=tgt) + [tgt], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        there = next((ln.split(None, 1)[1].strip() for ln in (r.stdout or "").splitlines() if ln.startswith("hostname ")), "")
    except (OSError, subprocess.TimeoutExpired, AttributeError, IndexError, TypeError):
        return
    name = address_of(tgt)
    if there and there.lower() != name.lower() and there not in addresses(host) and not (_ca_known() and _certified(tgt)):
        raise Unreachable("This computer's SSH config sends %s to %s, which is not an address of %s in this network. Nothing was sent. "
                          "If it is right: --ssh %s@%s" % (name, there, host.name, host.admin["user"], there))


def remote_port_answers(override, port):
    """Does the address of a given user@address answer on the port? Then that is where to go."""
    return int(port) != 22 and _answers(override.rsplit("@", 1)[-1], port)


def _ca_known():
    if not KNOWN_HOSTS or not os.path.isfile(KNOWN_HOSTS):
        return False
    with open(KNOWN_HOSTS) as fh:
        return "@cert-authority " in fh.read()


def _certified(tgt):
    """Does the machine there show a host certificate of the fleet's CA? Strict, so a key
    nobody vouches for is refused rather than recorded."""
    argv = ["ssh"] + _strict(ssh_opts(tgt=tgt)) + ["-o", "ConnectTimeout=8", tgt, "true"]
    try:
        return subprocess.run(argv, capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


_KIND = {"ssh-ed25519": "ed25519", "ssh-rsa": "rsa", "ecdsa-sha2-nistp256": "ecdsa", "ecdsa-sha2-nistp384": "ecdsa",
         "ecdsa-sha2-nistp521": "ecdsa"}       # a known_hosts key type: what ssh-keyscan -t calls it


def host_keys(host, port, runner=subprocess.run, timeout=15, jump=""):
    """Read public keys only. A lab jump host can reach machines on its private network."""
    cmd = ["ssh-keyscan", "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host]
    if jump:
        *before, last = jump.split(",")     # as ProxyJump takes them: [user@]host[:port], several with a comma
        if not last.startswith("ssh://") and re.search(r"(^|@)(\[[^]]*\]|[^:\[\]]*):\d+$", last):
            last = "ssh://" + last
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ControlPath=none"] + (["-J", ",".join(before)] if before else []) + ["--", last, shlex.join(cmd)]
    r = runner(cmd, capture_output=True, text=True, timeout=timeout)
    lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip() and not ln.startswith("#")]
    return fingerprints(lines, runner, timeout)


def fingerprints(lines, runner=subprocess.run, timeout=15):
    """Known hosts lines paired with the fingerprint ssh-keygen shows, Ed25519 first."""
    out = []
    for line in lines:
        f = runner(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], input=line + "\n", capture_output=True, text=True, timeout=timeout)
        got = re.search(r"(SHA256:[A-Za-z0-9+/=]+).*\((\w+)\)", f.stdout or "")
        if got:
            out.append((line, "%s (%s)" % (got.group(1), got.group(2))))
    order = ("(ED25519)", "(ECDSA)", "(RSA)")             # (the one a provider shows first, as a rule)
    return sorted(out, key=lambda x: next((i for i, t in enumerate(order) if x[1].endswith(t)), len(order)))


def _key_blobs(lines):
    return {f[2] for f in (line.split() for line in lines) if len(f) >= 3 and not f[0].startswith("#")}


def shows_key_from(address, port, known_hosts, runner=subprocess.run, names=None):
    """Does the SSH server there show a key from that known_hosts file? Nothing is logged into. `names`: only the keys on
    record under these (one machine's: unlock.boot_names), so that another machine's boot key at its address does not count
    (the outside review of 25 Dec 2026, 5.2)."""
    if not os.path.isfile(known_hosts):
        return False
    with open(known_hosts) as f:
        lines = f.read().splitlines()
    if names is not None:
        lines = [ln for ln in lines if ln.split() and set(ln.split()[0].split(",")) & set(names)]
    pinned = _key_blobs(lines)
    # only the kinds of key on record: one connection each. Every kind asked for meant six, some of
    # them a kind the server does not have, and fail2ban there (aggressive) banned whoever asked often
    kinds = sorted({_KIND.get(f[1], "") for f in (x.split() for x in lines) if len(f) >= 3 and not f[0].startswith("#")} - {""})
    jump = os.environ.get("KIWI_SSH_JUMP", "").strip()
    if jump and pinned:
        # (under the name it is on record with: ssh itself looks for the bare address on port 22, and a key on record as
        # [address]:22 was never found, so a CoreOS machine behind the jump host never showed as waiting)
        tags = [t for t in (names or ["[%s]:%s" % (address, port)]) if any(t in ln.split()[0].split(",") for ln in lines)]
        return _shows_key_through(jump, address, port, known_hosts, runner, alias=tags[0] if tags else None)
    try:
        r = runner(["ssh-keyscan", "-T", "4"] + (["-t", ",".join(kinds)] if kinds else []) + ["-p", str(port), address],
                   capture_output=True) if pinned else None
    except FileNotFoundError:
        return False
    return bool(r and pinned & _key_blobs((r.stdout or b"").decode(errors="replace").splitlines()))


def _shows_key_through(jump, address, port, known_hosts, runner, alias=None):
    """shows_key_from behind KIWI_SSH_JUMP: ssh-keyscan cannot go through it, so ssh itself checks the key against that file and
    offers no way to log in (a lab's boot system was never seen waiting: 25 Dec 2026)."""
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", str(address or "")):
        return False
    try:
        r = runner(["ssh", "-o", "ProxyJump=%s" % jump, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ControlPath=none",
                    "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=%s" % known_hosts, "-o", "GlobalKnownHostsFile=/dev/null",
                    "-o", "PreferredAuthentications=none", "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=/dev/null"]
                   + (["-o", "HostKeyAlias=%s" % alias] if alias else [])
                   + ["-p", str(int(port)), "kiwi-probe@%s" % address, "true"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    err = (r.stderr or b"").decode(errors="replace")
    return "Host key verification failed" not in err and "Permission denied" in err


# what ssh says when it did not get as far as a session (stdout empty): it was not connected, the host key was not the one, the
# login was refused. Once a session ran, a cut reads otherwise ("Connection to X closed by remote host", "client_loop: ...")
_UNOPENED = re.compile(r"ssh: connect to host |ssh: Could not resolve hostname |Host key verification failed|Permission denied \(|"
                       r"kex_exchange_identification|Connection (closed|reset) by \S+ port \d+|Connection timed out during banner exchange|"
                       r"stdio forwarding failed|REMOTE HOST IDENTIFICATION HAS CHANGED")


def never_opened(e):
    """Did the call that failed so (run's KiwiError) not open a connection at all, so that nothing was run there?"""
    return bool(getattr(e, "unopened", False))


def _fail(where, r):
    try:
        _fail_as(where, r)
    except KiwiError as e:
        text = (r.stderr or b"").decode(errors="replace")
        e.unopened = r.returncode == 255 and not (getattr(r, "stdout", b"") or b"").strip() and bool(_UNOPENED.search(text))
        raise


def _fail_as(where, r):
    text = (r.stderr or b"").decode(errors="replace")
    # ssh itself fails with 255; anything else is the command there, which may stop without a word
    lines = text.strip().splitlines() or ["ssh failed" if r.returncode == 255 else
                                          "the command there stopped (exit status %d) without saying why" % r.returncode]
    if re.search(r"sudo: (a terminal is required|a password is required|no tty present)", text):
        # the admin user's sudo wants a password: kiwi-server runs everything there as root, without one
        user = where.rsplit("@", 1)[0] if "@" in where else "the admin user"
        raise util.Worded("%s: sudo there wants a password for %s. kiwi-server needs sudo without one for its admin user: "
                          "on the machine, echo '%s ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/kiwi-server"
                          % (where, user, user),
                          "%s: %s needs a password for sudo. Kiwi Server needs its admin user to use it without one: allow "
                          "that on the machine, then try again" % (where, user))
    if "REMOTE HOST IDENTIFICATION HAS CHANGED" in text or "Host key verification failed" in text:
        host = where.rsplit("@", 1)[-1]
        # CoreOS: the initramfs answers on the system's port, with a key of its own
        if KNOWN_HOSTS and shows_key_from(host, 22, KNOWN_HOSTS + ".initramfs"):
            raise KiwiError("%s: the machine is waiting for its LUKS password, not reinstalled: %s"
                            % (where, "Unlock disk on its page" if util.from_an_app() else "kiwi-server unlock"))
        raise NamedError("host-key-changed", "%s: the machine's SSH host key is not the one on record (reinstalled?) — "
                         "when that is expected: ssh-keygen -R %s -f %s" % (where, host, KNOWN_HOSTS or "~/.ssh/known_hosts"))
    away = r.returncode == 255 and ("ssh: connect to host " in text or "ssh: Could not resolve hostname " in text)
    if r.returncode == 255 and getattr(where, "why", "") and "open failed: connect failed:" in text:
        away = True
    why = getattr(where, "why", "") if away else ""
    if not why and away and "ssh: Could not resolve hostname " in lines[-1]:
        earlier = re.search(r"ssh: connect to host (\S+) port (\d+): (.+)", text)
        if earlier:
            why = _connection_error(*earlier.groups())
    e = (Unreachable if away else KiwiError)(why or "%s: %s" % (where, lines[-1]))
    e.status = r.returncode         # (what the command there ended with)
    raise e


def _timed(tgt, script, began):
    """KIWI_APPLY_TIMES=1: each call to a machine with how long it took (where an apply's time goes)."""
    if os.environ.get("KIWI_APPLY_TIMES") == "1":
        first = next((l.strip() for l in script.splitlines() if l.strip() and not l.strip().startswith("#")), "")
        with _PRINT:
            print("[times] %5.1f s  %s  %s" % (time.time() - began, tgt, first[:90]), file=sys.stderr, flush=True)


MOST_ARGUMENT = 100 * 1000      # bytes of one argument from here. Linux takes 128 KiB, here for ssh and there for sudo, sh and a unit's bash


def fits(text):
    return len(text.encode("utf-8", "surrogateescape")) <= MOST_ARGUMENT


def packed(script):
    """`script` as a short one that unpacks it and runs it in the same shell: $0, its input, its `exit` and its exit status stay its own.
    What does not unpack whole runs not at all and says so. The unpacked text is never an argument of a new process (printf and eval are
    the shell's own), for the limit is the same there. The machine agent's script had grown past it, and an apply set no agent up any
    more (a lab, 30 Dec 2026). Byte for byte: $(…) takes the newlines at an end away, so a dot stands behind it, taken off again. The name
    is unset before the first line, on that line: what the script starts does not inherit it."""
    if "\0" in script:
        raise KiwiError("a script with a NUL byte cannot run on a machine: a shell leaves it out")
    text = base64.b64encode(gzip.compress(script.encode("utf-8", "surrogateescape"), mtime=0)).decode()
    return ('kiwi_script=$(printf %%s %s | base64 -d | { gzip -dc && echo .; }) && [ "$kiwi_script" != . ] || '
            '{ echo "the script did not arrive whole" >&2; exit 1; }\n'
            'eval "unset kiwi_script;${kiwi_script%%.}"' % text)


def unit_text(script):
    """`script` for the `bash -c` of a unit, without a $ or a %: systemd fills those in itself. $$ is its word for a $, and a command
    written so broke when systemd read its units again before this one started: bash got the $$ and stopped at it, and an apply ended
    with "the machine restarted" (the lab, 1 January 2027: the machine's own agent applied in that second). In braces, so that one
    that does not unpack whole runs not at all, and one that does not unpack ends as failed."""
    if "\0" in script:
        raise KiwiError("a script with a NUL byte cannot run on a machine: a shell leaves it out")
    text = base64.b64encode(gzip.compress(("{ " + script + "\n}").encode("utf-8", "surrogateescape"), mtime=0)).decode()
    said = 'eval "`echo %s | base64 -d | gzip -dc || echo exit 1`"' % text
    if not fits(said):
        raise KiwiError("a script of %d KB is too long for one command, packed too" % (len(script) // 1000))
    return said


def as_root(script):
    """The command that runs `script` as root on a machine: one argument for ssh, so a long one goes packed. What counts is what is sent,
    with each quote as the shell needs it."""
    said = "sudo sh -c " + shlex.quote(script)
    if fits(said):
        return said
    said = "sudo sh -c " + shlex.quote(packed(script))
    if not fits(said):
        raise KiwiError("a script of %d KB is too long for one command, packed too" % (len(script) // 1000))
    return said


def run(tgt, script, data=None, runner=subprocess.run, options=(), timeout=None, strict=False):
    """A shell script as root on the machine; stdout as bytes. `options` are more for ssh.
    `timeout`: seconds for all of it, then a KiwiError (a look at a machine must end). `strict`: a connection of its own, to a
    machine whose host key is on record already: for what cannot be taken back."""
    # with options of its own (a forward of a ring): a connection of its own, the forward ends with it
    opts = ssh_opts(tgt=tgt)
    opts = _strict(opts) if strict else opts if options else _reused(opts)
    argv = ["ssh"] + opts + list(options) + [tgt, as_root(script)]
    began = time.time()
    try:
        r = runner(argv, input=data, capture_output=True, **({"timeout": timeout} if timeout else {}))
    except FileNotFoundError:
        raise KiwiError("ssh is not installed")
    except subprocess.TimeoutExpired:
        raise KiwiError("%s did not answer within %d s" % (tgt, timeout))
    _timed(tgt, script, began)
    if r.returncode != 0:
        _fail(tgt, r)
    return r.stdout


_PRINT = threading.Lock()


def run_into(tgt, script, out, chunk=1 << 20, popen=subprocess.Popen):
    """Like run(), but its output goes into `out` (a binary file) as it comes: a large one (a person's files, for their
    export) never sits in memory here. The bytes written; a KiwiError with its last line of stderr when it fails."""
    argv = ["ssh"] + _reused(ssh_opts(tgt=tgt)) + [tgt, as_root(script)]
    try:
        p = popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise KiwiError("ssh is not installed")
    said = []
    told = threading.Thread(target=lambda: said.append(p.stderr.read()), daemon=True)      # (a full stderr pipe would stall it)
    told.start()
    n = 0
    try:
        while True:
            got = p.stdout.read(chunk)
            if not got:
                break
            out.write(got)
            n += len(got)
    except BaseException:
        p.kill()
        p.wait()
        raise
    rc = p.wait()
    told.join(10)
    if rc != 0:
        if rc == 255 and getattr(tgt, "why", "") and said and not n:
            _fail(tgt, subprocess.CompletedProcess(argv, rc, b"", said[0]))
        lines = (said[0] if said else b"").decode(errors="replace").strip().splitlines()
        raise KiwiError("%s: %s" % (tgt, lines[-1] if lines else "it ended with %d" % rc))
    return n


PIECE = 1 << 16         # bytes of an answer in memory here at a time (Pieces)
SAID = 1 << 14          # ...and of what it said last on stderr: what came before is dropped


class Silent(KiwiError):
    """No answer in the time it had."""


class Pieces:
    """What a script as root on the machine writes, as it comes: at most PIECE bytes at a time, never the whole of it here.

        with Pieces(tgt, script, data) as out:
            for piece in out: ...

    `data`: its standard input, which ends after it. `first`: seconds until the first byte, `quiet`: between two pieces,
    `total`: for all of it; then Silent. Its exit status counts once its output ended: a KiwiError after the last piece (its
    `status` the script's), so that who passes the pieces on can hold the last one back. However the block is left, ssh ends
    and is waited for: no process of it stays. A connection of its own, to a machine whose host key is on record (`strict` of
    run): one that other commands share would go on when this one ends."""

    def __init__(self, tgt, script, data=b"", first=180, quiet=60, total=20 * 3600, popen=subprocess.Popen):
        self.tgt, self.quiet, self.said, self.ended = tgt, quiet, b"", False
        argv = ["ssh"] + _strict(["-o", "ConnectTimeout=10"] + ssh_opts(tgt=tgt)) + [tgt, as_root(script)]
        now = time.monotonic()
        self.until, self.end = now + first, now + total
        try:
            self.p = popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except FileNotFoundError:
            raise KiwiError("ssh is not installed")
        self.errors = self.writes = None
        try:
            self.errors = threading.Thread(target=self._errors, daemon=True)        # (a full stderr pipe would stall the script)
            self.errors.start()
            self.writes = threading.Thread(target=self._write, args=(data,), daemon=True)      # (and one that never reads its input)
            self.writes.start()
        except BaseException:
            self.close()
            raise

    def _errors(self):
        with contextlib.suppress(OSError, ValueError):
            while True:
                got = self.p.stderr.read(4096)
                if not got:
                    return
                self.said = (self.said + got)[-SAID:]

    def _write(self, data):
        with contextlib.suppress(OSError, ValueError):      # (it ended before it read all: its status says why)
            left = memoryview(data)
            while left:
                left = left[self.p.stdin.write(left):]
        with contextlib.suppress(OSError, ValueError):
            self.p.stdin.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def __iter__(self):
        while True:
            left = min(self.until, self.end) - time.monotonic()
            if left <= 0 or not select.select([self.p.stdout], [], [], left)[0]:
                raise Silent("%s did not answer in time" % self.tgt)
            got = os.read(self.p.stdout.fileno(), PIECE)
            if not got:
                break
            yield got
            self.until = time.monotonic() + self.quiet      # (from here on: who takes the pieces slowly is not the machine's silence)
        try:
            rc = self.p.wait(max(1, min(self.quiet, self.end - time.monotonic())))
        except subprocess.TimeoutExpired:
            raise Silent("%s did not end in time" % self.tgt) from None
        self.ended = True
        self.errors.join(10)
        if rc != 0:
            _fail(self.tgt, subprocess.CompletedProcess(self.p.args, rc, b"", self.said))

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        for t in (self.errors, self.writes):
            if t is not None and t.ident is not None:
                t.join(10)
        for f in (self.p.stdin, self.p.stdout, self.p.stderr):
            with contextlib.suppress(OSError, ValueError):
                f.close()


def run_stream(tgt, script, runner=subprocess.run, prefix=""):
    """Like run(), but the output goes straight to the terminal (a role
    script takes minutes and talks). `prefix`: each line under the machine's name, for
    several machines at once."""
    argv = ["ssh"] + _reused(ssh_opts(tgt=tgt)) + [tgt, as_root(script)]
    if prefix:
        try:
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, errors="replace")
        except FileNotFoundError:
            raise KiwiError("ssh is not installed")
        began = time.time()
        for line in p.stdout:
            with _PRINT:
                print("%s | %s" % (prefix, line.rstrip("\n")), flush=True)
        rc = p.wait()
        _timed(tgt, script, began)
        return rc
    began = time.time()
    try:
        r = runner(argv, stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise KiwiError("ssh is not installed")
    _timed(tgt, script, began)
    return r.returncode


# ---- a long script as a unit of its own on the machine (backlog 69) ---------------------------------------------------
# An apply may restart what its own connection runs through (the VPN, the firewall, the network). Inside the SSH session
# the script stopped at its next line of output then, wherever it was. As a unit it goes on, its output and its end are
# kept in /run, and whoever asked finds it again.
UNITS = "/run/kiwi-server/units"
UNIT_END = "kiwi-unit-end"
START_UNIT = r"""set -e
install -d -m 0700 %(dir)s; umask 077
find %(dir)s -type f -mmin +1440 -delete 2>/dev/null || true
: > %(dir)s/%(id)s.log
systemd-run --quiet --collect %(status)s--unit=%(unit)s bash -c %(body)s
"""
# from line N on, until the unit has ended; then its exit status, or "gone" where nothing of it is left (a restart). Its log is
# there before it starts, and it counts as gone only once it runs no more: a follower that was faster than the log waited ten
# seconds and called a running apply "restarted", which stopped the network's update (crumble-b, 16 December 2026)
FOLLOW_UNIT = r"""f=%(dir)s/%(id)s
pid=$(systemctl show -p MainPID --value %(unit)s.service 2>/dev/null || echo 0)
while [ "${pid:-0}" = 0 ] && [ ! -e $f.rc ] && systemctl is-active -q %(unit)s.service; do
    sleep .1; pid=$(systemctl show -p MainPID --value %(unit)s.service 2>/dev/null || echo 0)
done
if [ -e $f.log ]; then
    if [ "${pid:-0}" -gt 0 ]; then tail -n +%(line)d -f --pid=$pid $f.log; else tail -n +%(line)d $f.log; fi
fi
while [ ! -e $f.rc ] && systemctl is-active -q %(unit)s.service; do sleep .2; done
printf '\n%(end)s %%s\n' "$(cat $f.rc 2>/dev/null || echo gone)"
"""
LOOK_AGAIN = 900        # seconds a machine may stay away before whoever asked gives up (its VPN, its network, a slow line)


def run_apart(tgt, script, prefix="", again=None, pause=5, clock=time.time, sleep=time.sleep, images=None, unit=None):
    """`script` as root on the machine, as a unit of its own: (exit status, the target that answers now). Its output goes to
    the terminal as it comes, each line under `prefix`. When the connection goes away the unit goes on; the machine
    is looked for again, at `again()` (its addresses may have changed), and followed from where the output stopped."""
    uid = "kiwi-apply-%s" % os.urandom(4).hex()
    names = {"dir": UNITS, "id": uid, "unit": unit or uid, "end": UNIT_END, "status": "--property=SuccessExitStatus=75 " if unit else ""}
    # A script ending with exit gets a shell of its own. kiwi-self-apply still speaks to its journal,
    # but only this run can write the answer we follow, even if another starts before we read it.
    path = "%s/%s" % (UNITS, uid)
    output = "2>&1 | tee %s.log; rc=${PIPESTATUS[0]}" if unit else "> %s.log 2>&1; rc=$?"
    body = "( %s\n) < /dev/null %s; echo $rc > %s.rc.new; mv %s.rc.new %s.rc" % (script, output % path, path, path, path)
    if unit:
        body += "; exit $rc"
    run(tgt, START_UNIT % dict(names, body=shlex.quote(unit_text(body))))
    seen, away, began = 0, None, time.time()
    while True:
        # (looked for again: a connection of its own, not the kept one, which may hang on the way that went away)
        argv = ["ssh"] + (_reused(ssh_opts(tgt=tgt)) if away is None else ssh_opts(tgt=tgt)) + [tgt, as_root(FOLLOW_UNIT % dict(names, line=seen + 1))]
        try:
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        except FileNotFoundError:
            raise KiwiError("ssh is not installed")
        end, blank = None, False
        for line in p.stdout:
            if not line.endswith("\n"):         # cut off in the middle: it comes whole the next time
                break
            if line.startswith(UNIT_END + " "):
                end = line[len(UNIT_END):].strip()
                break
            if blank:                           # (the empty line before the end is the follower's own)
                _line(prefix, "")
                seen += 1
            blank = line == "\n"
            if not blank:
                # Keep the machine's answer with this run, even when several machines speak at once.
                if images is not None and line.startswith("images: "):
                    images.append(line.strip())
                else:
                    _line(prefix, line.rstrip("\n"))
                seen += 1
            away = None
        p.stdout.close()
        p.wait()
        if end is not None:
            _timed(tgt, script, began)
            if end == "gone":
                raise KiwiError("the machine restarted before it was through: what it did until then is in its log")
            if not end.isdigit():
                raise KiwiError("the machine did not say how it ended: what it did is in its log")
            return int(end), tgt
        if away is None:
            away = clock()
            _line(prefix, "(the connection went away: the machine goes on by itself, and is looked for again)")
        elif clock() - away > LOOK_AGAIN:
            raise KiwiError("the machine has not answered for %d minutes; what it does goes on there" % (LOOK_AGAIN // 60))
        sleep(pause)
        if again:
            try:
                tgt = again() or tgt
            except KiwiError:
                pass                            # not there yet


def _line(prefix, text):
    with _PRINT:
        print("%s | %s" % (prefix, text) if prefix else text, flush=True)


def put(tgt, data, path, mode="0600", runner=subprocess.run):
    """A file onto the machine, written as root, atomically."""
    q = shlex.quote(path)
    script = ("set -e; umask 077; install -d -m 0700 \"$(dirname %s)\"; cat > %s.tmp; chmod %s %s.tmp; mv -f %s.tmp %s"
              % (q, q, shlex.quote(mode), q, q, q))
    run(tgt, script, data, runner)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def launcher():
    """The kiwi-server launcher (bin/kiwi-server), or "". It names itself in KIWI_SERVER_BIN; the control node starts
    Python without it, and no machine could be adopted from its page by its login's password (the first-use walk,
    15 Dec 2026): there it lies beside the library, as in a checkout or an install."""
    lib = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))       # …/lib, or …/lib/kiwi-server (installed)
    for path in (os.environ.get("KIWI_SERVER_BIN"), os.path.join(os.environ.get("KIWI_SERVER_HOME") or lib, "bin", "kiwi-server"),
                 os.path.join(lib, "..", "bin", "kiwi-server"), os.path.join(lib, "..", "..", "bin", "kiwi-server")):
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return os.path.abspath(path)
    return ""


def askpass_env(password, folder):
    """The environment for ssh with a password given once and no terminal (Add a machine: a machine's
    or a router's login): the password in a file of `folder` (in RAM, gone with it), read by the
    kiwi-server launcher as ssh's askpass (RAM folders are mounted noexec)."""
    secret = os.path.join(folder, "pw")
    with open(os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fh:
        fh.write(password)
    helper = launcher()
    if not helper:
        raise KiwiError("a password given once needs the kiwi-server launcher (KIWI_SERVER_BIN)")
    return dict(os.environ, SSH_ASKPASS=helper, SSH_ASKPASS_REQUIRE="force", KIWI_ASKPASS_FILE=secret,
                DISPLAY=os.environ.get("DISPLAY") or ":0")


def ram_folder():
    """Where a secret of one run may lie: RAM (XDG_RUNTIME_DIR, /dev/shm), else the system's temp."""
    return os.environ.get("XDG_RUNTIME_DIR") or ("/dev/shm" if os.path.isdir("/dev/shm") else None)


def no_desktop_askpass():
    """The environment for an ssh that may ask for a password: on its terminal, never through the
    desktop's own password dialog (SSH_ASKPASS of the session), which a run without a terminal
    popped up on the person's screen (2 Dec 2026)."""
    return dict(os.environ, SSH_ASKPASS_REQUIRE="never")
