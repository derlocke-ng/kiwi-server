"""Fetch the newest encrypted network backup from a machine that keeps it (docs/design/restore-from-a-machine.md).

The control node can derive one SSH key whenever the store is open and the older one when it knows the network
password too. Only their public lines are kept. Each lets a new machine run just kiwi-last-copy."""
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time

from . import remote, util
from .util import KiwiError

MARK = "kiwi-copy"                          # its line's comment in root's authorized_keys
SEND_PATH = "/usr/local/sbin/kiwi-last-copy"
SSHD = "/etc/ssh/sshd_config.d/00-kiwi-copy.conf"
FILE = "copy-login.json"                    # in secrets/: {"key": password line, "recovery": recovery line, "at": since when}
STATE = "copy_login"                        # in the network's state: {machine: the print of the key it lets in}
COPY_MAX = 64 << 20                         # bytes of a network backup taken over SSH
WAIT = 120                                  # seconds for all of it


def _seed(copy_key, password):
    key = str(copy_key).strip().encode()
    if password is None:
        return hmac.new(key, b"kiwi-server fetches a network backup 2", hashlib.sha256).digest()
    salt = hmac.new(key, b"kiwi-server fetches a network backup 1", hashlib.sha256).digest()
    return hashlib.scrypt(str(password).strip().encode(), salt=salt, n=1 << 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def _public(seed):
    """The public half of an Ed25519 seed (openssl: the standard library has no curve)."""
    der = bytes.fromhex("302e020100300506032b657004220420") + seed
    r = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der, capture_output=True)
    if r.returncode != 0 or len(r.stdout) != 44:
        raise KiwiError("openssl made no public key: %s" % r.stderr.decode(errors="replace").strip()[-200:])
    return r.stdout[-32:]


def _field(b):
    return struct.pack(">I", len(b)) + b


def pair(copy_key, password=None):
    """(the private key as OpenSSH reads it, its public line) for the copy key, with the password on older machines."""
    seed = _seed(copy_key, password)
    pub = _public(seed)
    blob = _field(b"ssh-ed25519") + _field(pub)
    body = b"kiwikiwi" + blob + _field(seed + pub) + _field(b"")      # (the check number twice: unencrypted, any will do)
    body += bytes(range(1, 1 + -len(body) % 8))
    whole = b"openssh-key-v1\0" + _field(b"none") * 2 + _field(b"") + struct.pack(">I", 1) + _field(blob) + _field(body)
    text = base64.b64encode(whole).decode()
    return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "".join(text[i:i + 70] + "\n" for i in range(0, len(text), 70))
            + "-----END OPENSSH PRIVATE KEY-----\n", "ssh-ed25519 %s" % base64.b64encode(blob).decode())


def key_print(public):
    return hashlib.sha256(str(public).encode()).hexdigest()[:16]


# ---- on the machines that keep network backups ----------------------------------------------------------------------
SEND = r'''#!/bin/sh
# kiwi-server: the newest network backup this machine keeps, encrypted as it lies here (copylogin.py)
f=$(ls -1t %(dir)s/fleet-*.tar 2>/dev/null | head -n 1)
[ -n "$f" ] || { echo "this machine keeps no network backup" >&2; exit 4; }
exec cat "$f"
'''
INSTALL = r'''set -eu
cat > %(send)s.new <<'KIWI_EOF'
%(script)sKIWI_EOF
chmod 0755 %(send)s.new && mv %(send)s.new %(send)s
install -d -m 0700 /root/.ssh
touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys
{ grep -v ' %(mark)s$' /root/.ssh/authorized_keys || true; cat; } > /root/.ssh/authorized_keys.new
chmod 600 /root/.ssh/authorized_keys.new && mv /root/.ssh/authorized_keys.new /root/.ssh/authorized_keys
command -v restorecon >/dev/null 2>&1 && restorecon -R /root/.ssh >/dev/null 2>&1 || true
if [ -d /etc/ssh/sshd_config.d ] && [ ! -f %(sshd)s ]; then
    printf '# kiwi-server: root may sign in only with a key that has a forced command (the network backup)\nPermitRootLogin forced-commands-only\n' > %(sshd)s
    systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true
fi
'''


def authorized_line(public):
    return 'command="%s",restrict %s %s' % (SEND_PATH, public, MARK)


def install(host, tgt, public, runner=None, recovery=None):
    """Replace all the copy logins, each restricted to the same command."""
    from . import backup
    lines = "".join(authorized_line(line) + "\n" for line in (recovery, public) if line)
    (runner or remote.run)(tgt, INSTALL % {"send": SEND_PATH, "script": SEND % {"dir": backup.REMOTE_DIR}, "mark": MARK, "sshd": SSHD},
                           lines.encode())


def read(secrets):
    """The public lines in the open store and when they changed. Older stores have only `key`."""
    try:
        got = json.loads(util.read_text(os.path.join(secrets, FILE)))
        return got if isinstance(got, dict) and (got.get("key") or got.get("recovery")) else {}
    except (OSError, ValueError):
        return {}


def note(secrets, public=None, now=None, recovery=None, alone=True):
    """`recovery`: the line of the recovery key alone, `alone`: whether it lets anybody in (only where admins have accounts: a network
    with one password asks for that too, the owner, 16 Dec 2026). A new recovery key ends the password's line of the old one."""
    was = read(secrets)
    before = dict(was)
    if recovery and was.get("recovery") not in (None, recovery):
        was.pop("key", None)
    if not alone:
        recovery = None
        was.pop("recovery", None)
    if public:
        was["key"] = public
    if recovery:
        was["recovery"] = recovery
    if was == before:
        return False
    was["at"] = int(time.time() if now is None else now)
    util.write_text(os.path.join(secrets, FILE), json.dumps(was) + "\n", 0o600)
    return True


def ready(mine, state, names):
    """Those of `names` from which a new machine can fetch the network backup now. `mine`: read(); `state`: the network's."""
    on = (state or {}).get(STATE) or {}
    prints = [key_print(mine[k]) for k in ("recovery", "key") if mine.get(k)]
    return [n for n in names if on.get(n) in prints]


def waits(mine, state):
    """Was no network backup stored since the key is another one? (One is made then; a machine that was off meanwhile
    gets the key with a later one.)"""
    kept = [t for t in (((state or {}).get("copy") or {}).get("hosts") or {}).values() if isinstance(t, (int, float))]
    return bool(mine.get("recovery") or mine.get("key")) and bool(kept) and max(kept) <= (mine.get("at") or 0)      # (the same second: not known)


def stored(state, name, public):
    state.setdefault(STATE, {})[name] = key_print(public)


# ---- on the new machine ---------------------------------------------------------------------------------------------
_ADDRESS = re.compile(r"^(?:\[(?P<six>[0-9A-Fa-f:.]+)\]|(?P<host>[A-Za-z0-9][A-Za-z0-9.-]{0,253})|(?P<bare>[0-9A-Fa-f]*:[0-9A-Fa-f:.]+))(?::(?P<port>\d{1,5}))?$")


def address_of(text):
    """(address, port) of what a person typed: a name, an IPv4 or an IPv6 address, with ":PORT" where SSH has another."""
    m = _ADDRESS.match(str(text or "").strip())
    port = int((m and m.group("port")) or 22)
    if not m or not 0 < port < 65536:
        raise util.NamedError("copy-address", "that is no address: 203.0.113.40, or 203.0.113.40:2222 where its SSH has another port")
    return m.group("six") or m.group("host") or m.group("bare"), port


def fetch(address, recovery, password=None, runner=subprocess.run):
    """The newest network backup a machine keeps (bytes). Who answers there needs no proof: what comes is checked against
    the recovery key before anything of it is used, and a key like this one tells a wrong machine nothing."""
    from . import store
    where, port = address_of(address)
    recovery = "".join((recovery or "").split()).upper()
    if not store.is_identity(recovery):
        raise util.NamedError("not-a-recovery-key", "that is not a recovery key: it starts with AGE-SECRET-KEY-")
    private, _public_line = pair(store.copy_key_from(recovery), password)
    d = tempfile.mkdtemp(prefix="kiwi-copy-", dir=remote.ram_folder())
    try:
        key = os.path.join(d, "key")
        util.write_bytes(key, private.encode(), 0o600)
        argv = ["ssh", "-F", "/dev/null", "-T", "-i", key, "-p", str(port)]
        for o in ("BatchMode=yes", "ConnectTimeout=15", "StrictHostKeyChecking=no", "UserKnownHostsFile=/dev/null", "GlobalKnownHostsFile=/dev/null",
                  "IdentitiesOnly=yes", "IdentityAgent=none", "PreferredAuthentications=publickey", "ControlPath=none", "LogLevel=ERROR",
                  "ServerAliveInterval=10", "ServerAliveCountMax=3"):
            argv += ["-o", o]
        try:
            r = runner(argv + ["-l", "root", "--", where, "kiwi-last-copy"], stdin=subprocess.DEVNULL, capture_output=True, timeout=WAIT)
        except FileNotFoundError:
            raise KiwiError("ssh is not installed")
        except subprocess.TimeoutExpired:
            raise util.NamedError("copy-unreachable", "%s did not send the network backup within %d s" % (where, WAIT))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    if r.returncode == 0 and r.stdout:
        if len(r.stdout) > COPY_MAX:
            raise util.NamedError("copy", "what %s sent is too large to be a network backup" % where)
        return r.stdout
    said = (r.stderr or b"").decode(errors="replace").strip().splitlines()[-1:] or ["nothing"]
    if r.returncode == 4:
        raise util.NamedError("copy-none", "%s keeps no network backup: try another machine of the network" % where)
    if r.returncode == 255 and re.search(r"^(?:root@.+: )?Permission denied(?: \([^)]+\))?\.?$", said[0]):
        if password is None:
            raise util.NamedError("copy-login-refused", "This machine refused the recovery key alone. Type the last network password too.")
        raise util.NamedError("copy-login-refused", "%s does not let this recovery key and this password in together. The password is the control "
                              "page's, as it was last, and empty if admins log in with accounts. If both are right, that machine keeps no network backup, or only one from before 2.370.0: "
                              "try another machine of the network, or restore from a file" % where)
    raise util.NamedError("copy-unreachable", "%s does not answer on SSH port %d (%s). Is the address right, and the machine on?"
                          % (where, port, said[0][:160]))
