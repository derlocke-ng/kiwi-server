"""The network backups at a backup server's offsite host, read from there with nothing else (backlog 473).

A backup server with an offsite copy (backup-server.offsite_url) gets the newest network backups for its offsite host too,
each encrypted once more for the recovery key (backup.for_offsite), and its backup-offsite.sh puts them into the folder
`network` of the offsite folder, outside the encryption of the store's copy, whose key is in them. So the offsite host's
address, its login and the recovery key bring the network back when every machine is gone: two separate things, and one
alone opens nothing.

This reads them from here without rclone: a WebDAV folder with plain HTTPS (PROPFIND, GET), an SFTP account with
OpenSSH's sftp. An SFTP server's host key is shown before the password goes there (host_keys), and only the one that was
confirmed is taken (fetch's host_key).
"""
import base64
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from . import backup as backupmod, remote, util
from .util import KiwiError

FOLDER = "network"                  # in the offsite folder, beside the copy of the store
MOST = 64 << 20                     # bytes of one network backup (a real one is a few hundred KB)
TIMEOUT = 60


def where(url):
    """(kind, host, port, path) of an offsite address: https://HOST[:PORT]/PATH or sftp://[USER@]HOST[:PORT]/FOLDER, as
    backup-server.offsite_url takes it. The folder of the network backups is PATH/network."""
    u = urllib.parse.urlsplit(str(url or "").strip())
    if u.scheme not in ("https", "sftp") or not u.hostname or u.query or u.fragment:
        raise util.NamedError("offsite-address", "that is no offsite address: it begins with https:// (WebDAV) or sftp://")
    if u.password is not None:
        raise util.NamedError("offsite-address", "no password in the offsite address: it goes in its own field")
    if u.hostname.startswith("-") or re.search(r"\s", str(url).strip()):     # (ssh-keyscan and sftp would read it as an option)
        raise util.NamedError("offsite-address", "that is no offsite address: its host begins with a letter or digit, and it holds no space")
    return u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 22), u.path.rstrip("/")


def newest(names):
    """The names of network backups, newest first."""
    return sorted((n for n in names if backupmod.OFFSITE_NAME.fullmatch(n)), reverse=True)


# ---- WebDAV --------------------------------------------------------------------------

def _context(ca):
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


class _Redirect(urllib.request.HTTPRedirectHandler):
    """A redirect keeps the login only to the same origin (scheme, host, port), and goes to HTTPS only: urllib's own carries the
    Authorization header to wherever the answer points."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        a, b = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(new.full_url)
        if b.scheme != "https":
            raise urllib.error.HTTPError(newurl, code, "a redirect away from HTTPS is not followed", headers, fp)
        if (a.scheme, a.hostname, a.port or 443) != (b.scheme, b.hostname, b.port or 443):
            for k in [k for k in new.headers if k.lower() == "authorization"]:
                del new.headers[k]
            new.unredirected_hdrs.pop("Authorization", None)
        return new


def _open(req, ctx):                # (a test puts its own here)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _Redirect())
    return opener.open(req, timeout=TIMEOUT)


def _dav(method, url, user, password, ca=None, headers=None, body=None):
    auth = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers or {}, Authorization="Basic " + auth))
    try:
        r = _open(req, _context(ca))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise util.NamedError("offsite-login", "the offsite host does not take that user name and password")
        if e.code == 404:
            raise util.NamedError("offsite-none", "the offsite host holds no network backup at that address (no folder %s)" % FOLDER)
        raise util.NamedError("offsite-answer", "the offsite host answered %s %s" % (e.code, e.reason))
    except (urllib.error.URLError, OSError) as e:
        raise util.NamedError("offsite-unreachable", "the offsite host does not answer: %s" % (getattr(e, "reason", None) or e))
    with r:
        data = r.read(MOST + 1)
    if len(data) > MOST:
        raise util.NamedError("copy", "the offsite host sent more than a network backup can be")
    return data


def _dav_names(url, user, password, ca=None):
    base = url.rstrip("/") + "/" + FOLDER + "/"
    body = b'<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>'
    raw = _dav("PROPFIND", base, user, password, ca, {"Depth": "1", "Content-Type": "application/xml"}, body)
    try:
        tree = ET.fromstring(raw)
    except ET.ParseError:
        raise util.NamedError("offsite-answer", "the offsite host's answer is no WebDAV listing")
    if tree.tag != "{DAV:}multistatus":         # (a provider's login page, say: that is not an empty folder)
        raise util.NamedError("offsite-answer", "the offsite host's answer is no WebDAV listing")
    names = []
    for href in tree.iter("{DAV:}href"):
        path = urllib.parse.unquote(urllib.parse.urlsplit((href.text or "").strip()).path).rstrip("/")
        names.append(path.rsplit("/", 1)[-1])
    return base, names


# ---- SFTP ----------------------------------------------------------------------------

def _entry(host, port):
    return host if port == 22 else "[%s]:%d" % (host, port)


def login(user):
    """The account's user name, as sftp gets it: never an option, one line."""
    user = str(user or "")
    if not user or user.startswith("-") or re.search(r"\s", user):
        raise util.NamedError("offsite-user", "that is no user name of an offsite account: it does not begin with - and holds no space")
    return user


def host_keys(url, runner=subprocess.run):
    """[(its known_hosts line, its fingerprint)] of an SFTP server, as it shows them now: confirmed before a password goes there."""
    _kind, host, port, _path = where(url)
    r = runner(["ssh-keyscan", "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host], capture_output=True, text=True, timeout=TIMEOUT)
    lines = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip() and not ln.startswith("#")]
    out = []
    for line in lines:
        f = runner(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], input=line + "\n", capture_output=True, text=True, timeout=TIMEOUT)
        got = re.search(r"(SHA256:[A-Za-z0-9+/=]+).*\((\w+)\)", f.stdout or "")
        if got:
            out.append((line, "%s (%s)" % (got.group(1), got.group(2))))
    if not out:
        raise util.NamedError("offsite-unreachable", "no host key from %s:%d: is it an SFTP server?" % (host, port))
    order = ("(ED25519)", "(ECDSA)", "(RSA)")             # (the one a provider shows first, as a rule)
    return sorted(out, key=lambda x: next((i for i, t in enumerate(order) if x[1].endswith(t)), len(order)))


def _sftp(url, user, password, host_key, commands, into, runner=subprocess.run):
    """sftp's answer to COMMANDS (its batch file), with the password from askpass and only the confirmed host key."""
    _kind, host, port, path = where(url)
    user = login(user)
    work = tempfile.mkdtemp(prefix="kiwi-offsite-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        known = os.path.join(work, "known_hosts")
        # the confirmed one, under the name ssh looks for: its type and key, from a line of host_keys or as "TYPE KEY"
        line = "%s %s" % (_entry(host, port), " ".join(host_key.split()[-2:]))
        util.write_text(known, line + "\n", 0o600)
        # (no -q: ssh then keeps "Permission denied" and a changed host key to itself, and all that is left is "Connection closed")
        argv = ["sftp", "-P", str(port), "-o", "LogLevel=ERROR", "-o", "UserKnownHostsFile=" + known, "-o", "StrictHostKeyChecking=yes",
                "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no",
                "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=20", "-o", "BatchMode=no", "-b", "-", "--", "%s@%s" % (user, host)]
        env = remote.askpass_env(password, work)        # (the launcher reads it: RAM folders are mounted noexec here and there)
        r = runner(argv, input="".join(c + "\n" for c in commands(path, into)), capture_output=True, text=True, env=env, timeout=TIMEOUT * 5)
        said = (r.stderr or "") + (r.stdout or "")
        if r.returncode != 0:
            if "Host key verification failed" in said or "REMOTE HOST IDENTIFICATION HAS CHANGED" in said:
                raise util.NamedError("offsite-host-key", "the SFTP server shows another host key than the one confirmed: nothing was sent there")
            if "Permission denied" in said:
                raise util.NamedError("offsite-login", "the offsite host does not take that user name and password")
            if "No such file" in said or "not found" in said:
                raise util.NamedError("offsite-none", "the offsite host holds no network backup at that address (no folder %s)" % FOLDER)
            why = [x for x in said.splitlines() if x.strip()] or ["it did not answer"]
            why = [x for x in why if not x.startswith("Connection closed")] or why       # (sftp's own last word, after ssh's reason)
            raise util.NamedError("offsite-unreachable", "sftp: %s" % why[-1].strip()[:200])
        return r.stdout or ""
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _quoted(path):
    return '"%s"' % path.replace("\\", "\\\\").replace('"', '\\"')


# ---- both ----------------------------------------------------------------------------

def names(url, user, password, ca=None, host_key=None, runner=subprocess.run):
    """The network backups at the offsite host, newest first."""
    kind, _host, _port, _path = where(url)
    if kind == "https":
        return newest(_dav_names(url, user, password, ca)[1])
    if not host_key:
        raise util.NamedError("offsite-host-key", "the SFTP server's host key is not confirmed yet")
    out = _sftp(url, user, password, host_key, lambda path, _into: ["ls -1 " + _quoted("%s/%s" % (path.lstrip("/") or ".", FOLDER))],
                None, runner)
    return newest(ln.strip().rsplit("/", 1)[-1] for ln in out.splitlines() if not ln.startswith("sftp>"))


def fetch(url, user, password, name=None, ca=None, host_key=None, runner=subprocess.run):
    """(name, bytes) of one network backup at the offsite host, the newest unless named; still encrypted (backup.from_offsite)."""
    kind, _host, _port, _path = where(url)
    if name is not None and not backupmod.OFFSITE_NAME.fullmatch(name):
        raise KiwiError("not a name of a network backup at an offsite host: %r" % name)
    there = names(url, user, password, ca, host_key, runner)
    if not there:
        raise util.NamedError("offsite-none", "the offsite host holds no network backup yet: the backup server puts the newest there "
                                              "at its next offsite copy")
    name = name or there[0]
    if name not in there:
        raise KiwiError("the offsite host holds no network backup %s" % name)
    if kind == "https":
        return name, _dav("GET", url.rstrip("/") + "/%s/%s" % (FOLDER, urllib.parse.quote(name)), user, password, ca)
    work = tempfile.mkdtemp(prefix="kiwi-offsite-", dir=os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm")
    try:
        got = os.path.join(work, name)
        _sftp(url, user, password, host_key,
              lambda path, into: ["get %s %s" % (_quoted("%s/%s/%s" % (path.lstrip("/") or ".", FOLDER, name)), _quoted(into))], got, runner)
        if os.path.getsize(got) > MOST:
            raise util.NamedError("copy", "the offsite host sent more than a network backup can be")
        return name, util.read_bytes(got)
    except OSError:
        raise KiwiError("sftp brought no network backup")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def network_backup(url, user, password, identity, name=None, ca=None, host_key=None, runner=subprocess.run):
    """(name, the network backup) from the offsite host, opened once with the recovery key: what restore takes."""
    name, data = fetch(url, user, password, name, ca, host_key, runner)
    return name, backupmod.from_offsite(data, identity)


def keep_host_key(text, url, line):
    """(the fleet file's text with Offsite host key set to `line` at each backup server whose Offsite URL is `url`, their names):
    the SFTP host key confirmed at a restore stays with the restored network. (None, names) when the text is laid out so that
    it cannot be changed in place (fleettext)."""
    import yaml
    from . import fleettext
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return None, []
    names = []
    for name, h in (raw.get("hosts") or {}).items():
        for role, body in (h.items() if isinstance(h, dict) else ()):
            bs = body.get("backup-server") if isinstance(body, dict) else None
            if isinstance(bs, dict) and str(bs.get("offsite_url") or "").rstrip("/") == str(url).rstrip("/"):
                text = fleettext.put(text, ["hosts", name, role, "backup-server", "offsite_host_key"], line) if text is not None else None
                names.append(name)
    return text, names
